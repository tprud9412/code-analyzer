"""작은 차이로 갈리는 판정들. 비슷하게 생긴 두 줄 가운데 하나만 위험하다.

1. obj[입력] = v 한 겹은 그 객체 하나의 원형만 바꾼다(참고 목록). obj[a][b] = v 나 cur = cur[k] 로 내려가며 쓰는 것은 모든 객체로 번진다.
2. 변수에 담긴 값을 부르는 것(const send = SENDERS[kind]; send(x))은 다른 파일에 있는 같은 이름의 함수를 부르는 것이 아니다.
3. 전역 가드가 둘이면 둘 다 본다. 횟수 제한 가드 하나만 보고 '로그인 없음' 이라고 하지 않는다.
4. AI 도구의 권한은 도구마다가 아니라, 부른 사람을 가려 쓰는 서버에서만 묻는다.
5. 챗봇의 도구가 '누구의 자료인가'를 AI 가 정한 값으로 받으면 남의 자료가 나온다. 로그인한 사람으로 정하면 괜찮다.
6. 도구가 받는 값의 이름은 언어마다 다르게 읽는다. 도구 이름(get_order_id)은 받는 값이 아니다.
7. 도구의 status · success 는 무엇을 할지 적은 말이다. confirmed 처럼 '사람이 확인했다'는 말을 AI 가 채우면 확인을 건너뛴다.
8. 파이썬의 형 표시 Optional[str] · Annotated[int, …] · Order(Enum) 은 값 하나다. 요청 본문 전체로 보지 않는다. Depends 로 넣어 주는 것은 보내는 값이 아니다.

표본은 이 시험을 위해 지어낸 것이다.

  python tests/fine_lines_test.py
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys

import tmpdir

ROOT = tmpdir.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer.code import gsnap  # noqa: E402
from analyzer.code.logic import LogicAnalyzer  # noqa: E402
sys.stdout.reconfigure(encoding="utf-8")

NEST = """import { Module, Injectable, CanActivate, ExecutionContext, UnauthorizedException, Controller, Get, Param } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { ThrottlerGuard } from '@nestjs/throttler';
@Injectable()
export class TokenGuard implements CanActivate {
  canActivate(context: ExecutionContext) {
    const req = context.switchToHttp().getRequest();
    if (!req.headers.authorization) throw new UnauthorizedException();
    req.user = verify(req.headers.authorization);
    return true;
  }
}
@Controller('notes')
export class NoteController {
  constructor(private readonly notes: NoteService) {}
  @Get(':id') one(@Param('id') id: string) { return this.notes.findOne(id); }
}
@Module({ controllers: [NoteController], providers: [%s] })
export class AppModule {}
"""
TOOLS_JS = """import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { db } from './db.js';
const server = new McpServer({ name: 'notes', version: '1.0.0' });
server.tool('read_note', { noteId: z.string() }, async ({ noteId }%s) => {
  const row = await db.query('SELECT body FROM notes WHERE id = $1%s);
  return { content: [{ type: 'text', text: row.rows[0].body }] };
});
server.tool('drop_note', { noteId: z.string() }, async ({ noteId }) => {
  await db.query('DELETE FROM notes WHERE id = $1', [noteId]);
  return { content: [{ type: 'text', text: 'ok' }] };
});
"""
DB_JS = "import pg from 'pg';\nexport const db = new pg.Pool();\n"
SRC = {
    "proto": {"package.json": '{"name":"proto","dependencies":{"express":"4.19.2"}}', "index.js": """const express = require('express');
const app = express();
app.use(express.json());
const STORE = {};
app.post('/one', (req, res) => { const box = {}; box[req.body.k] = req.body.v; res.json(box); });          // 낮음
app.post('/deep', (req, res) => { const tree = {}; tree[req.body.a][req.body.b] = req.body.v; res.json(tree); });          // PROTO
app.post('/walk', (req, res) => {
  let cur = STORE;
  for (const k of req.body.path) cur = cur[k];
  cur[req.body.last] = req.body.v;          // PROTO
  res.json({});
});
app.listen(3000);
"""},
    "held": {"package.json": '{"name":"held","dependencies":{"express":"4.19.2"}}', "index.js": """const express = require('express');
const { launch } = require('./tools/real');
const app = express();
app.use(express.json());
const SENDERS = { mail: (t) => t.length, push: (t) => t.trim() };
app.post('/send', (req, res) => {
  const deliver = SENDERS[req.body.kind];
  if (!deliver) return res.sendStatus(404);
  res.json({ n: deliver(req.body.text) });
});
app.post('/launch', (req, res) => { launch(req.body.text); res.json({}); });
app.listen(3000);
""", "tools/other.js": """const cp = require('child_process');
function deliver(text) { cp.exec(text); }          // 부르는 곳 없음
module.exports = { run: deliver };
""", "tools/real.js": """const cp = require('child_process');
function launch(text) { cp.exec(text); }          // CMDI
module.exports = { launch };
"""},
    "held_py": {"requirements.txt": "flask\n", "app.py": """from flask import Flask, request
from jobs import start
app = Flask(__name__)
HANDLERS = {"up": str.upper, "low": str.lower}


@app.post("/convert")
def convert():
    handle = HANDLERS.get(request.form["kind"])
    if handle is None:
        return "", 404
    return handle(request.form["text"])


@app.post("/start")
def begin():
    start(request.form["text"])
    return "ok"
""", "jobs.py": """import os


def handle(text):
    os.system(text)          # 부르는 곳 없음


def start(text):
    os.system(text)          # CMDI
"""},
    "nest_two": {"package.json": '{"name":"nest_two","dependencies":{"@nestjs/core":"10.0.0","@nestjs/common":"10.0.0","@nestjs/throttler":"5.0.0"}}',
                 "src/app.module.ts": NEST % "NoteService, { provide: APP_GUARD, useClass: ThrottlerGuard }, { provide: APP_GUARD, useClass: TokenGuard }"},
    "nest_one": {"package.json": '{"name":"nest_one","dependencies":{"@nestjs/core":"10.0.0","@nestjs/common":"10.0.0","@nestjs/throttler":"5.0.0"}}',
                 "src/app.module.ts": NEST % "NoteService, { provide: APP_GUARD, useClass: ThrottlerGuard }"},
    "tool_alone": {"requirements.txt": "mcp\n", "server.py": """from mcp.server.fastmcp import FastMCP
import store
mcp = FastMCP("notes")


@mcp.tool()
def read_note(note_id: str) -> str:
    return store.db.execute("SELECT body FROM notes WHERE id = ?", (note_id,)).fetchone()[0]


@mcp.tool()
def drop_note(note_id: str) -> str:
    store.db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    return "ok"


mcp.run(transport="stdio")
""", "store.py": "import sqlite3\ndb = sqlite3.connect('notes.db')\n"},
    "tool_users": {"requirements.txt": "mcp\n", "server.py": """from mcp.server.fastmcp import FastMCP
from mcp.server.auth.middleware.auth_context import get_access_token
import store
mcp = FastMCP("notes", token_verifier=store.Verifier())


@mcp.tool()
def read_note(note_id: str) -> str:
    who = get_access_token().client_id
    return store.db.execute("SELECT body FROM notes WHERE id = ? AND owner = ?", (note_id, who)).fetchone()[0]


@mcp.tool()
def drop_note(note_id: str) -> str:
    store.db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    return "ok"


mcp.run(transport="streamable-http")
""", "store.py": "import sqlite3\ndb = sqlite3.connect('notes.db')\n\n\nclass Verifier:\n    async def verify_token(self, token):\n        return check(token)\n"},
    "tool_alone_js": {"package.json": '{"name":"tool_alone_js","type":"module","dependencies":{"@modelcontextprotocol/sdk":"1.12.0","pg":"8.11.0"}}',
                      "server.js": TOOLS_JS % ("", "', [noteId]"), "db.js": DB_JS},
    "chat": {"package.json": '{"name":"chat","type":"module","dependencies":{"ai":"4.0.0","zod":"3.23.0","pg":"8.11.0","express":"4.19.2"}}', "db.js": DB_JS, "server.js": """import express from 'express';
import { streamText, tool } from 'ai';
import { z } from 'zod';
import { db } from './db.js';
const app = express();
app.post('/chat', async (req, res) => {
  if (!req.user) return res.sendStatus(401);
  const result = streamText({
    model, messages: req.body.messages,
    tools: {
      anyOrders: tool({
        description: 'orders of a customer', parameters: z.object({ customerId: z.string() }),
        execute: async ({ customerId }) => db.query('SELECT * FROM orders WHERE customer_id = $1', [customerId]),
      }),
      myOrders: tool({
        description: 'my orders', parameters: z.object({ page: z.number() }),
        execute: async ({ page }) => db.query('SELECT * FROM orders WHERE customer_id = $1 OFFSET $2', [req.user.id, page]),
      }),
    },
  });
  result.pipeDataStreamToResponse(res);
});
app.listen(3000);
"""},
    "ask": {"package.json": '{"name":"ask","type":"module","dependencies":{"@modelcontextprotocol/sdk":"1.12.0"}}', "bank.js": "export const bank = globalThis.bank;\n", "server.js": """import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { bank } from './bank.js';
const server = new McpServer({ name: 'bank', version: '1.0.0' });
server.tool('list_payments', { status: z.string(), success: z.boolean(), skip_reason: z.string() }, async ({ status, success, skip_reason }) => {
  let rows = await bank.list();
  if (skip_reason) rows = rows.filter((r) => r.why !== skip_reason);
  if (status) rows = rows.filter((r) => r.status === status);
  if (success !== undefined) rows = rows.filter((r) => r.ok === success);
  return { content: [{ type: 'text', text: JSON.stringify(rows) }] };
});
server.tool('send_payment', { to: z.string(), amount: z.number(), confirmed: z.boolean() }, async ({ to, amount, confirmed }) => {
  if (!confirmed) return { content: [{ type: 'text', text: 'ask the user first' }] };
  await bank.transfer(to, amount);
  return { content: [{ type: 'text', text: 'sent' }] };
});
"""},
    "names_ts": {"package.json": '{"name":"names_ts","type":"module","dependencies":{"@modelcontextprotocol/sdk":"1.12.0"}}', "server.ts": """import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { api } from './api.js';
const server = new McpServer({ name: 'n', version: '1' });
server.tool('get_order_id', { order: z.string(), size: z.number() }, async (args) => {
  const { size } = args;
  return api.find(args.order, size);
});
server.registerTool('whole', { inputSchema: { row: z.string() } }, async ({ row: line, mode = 'x' }) => {
  return api.show(line, mode);
});
"""},
    "names_go": {"go.mod": "module x\nrequire github.com/mark3labs/mcp-go v0.30.0\n", "main.go": """package main

import (
	"context"
	"os"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func readNote(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	id, err := request.RequireString("note_id")
	if err != nil {
		return nil, err
	}
	args := request.GetArguments()
	kind, _ := args["kind"].(string)
	data, _ := os.ReadFile("/notes/" + id + kind + request.GetString("ext", ".md"))
	return mcp.NewToolResultText(string(data)), nil
}

func main() {
	s := server.NewMCPServer("n", "1")
	s.AddTool(mcp.NewTool("read_by_id", mcp.WithString("note_id")), readNote)
	server.ServeStdio(s)
}
"""},
    "names_py": {"requirements.txt": "mcp\n", "server.py": """from mcp.server import Server
import store
app = Server("n")


@app.call_tool()
async def call_tool(name: str, arguments: dict):
    limit = arguments.get("limit", 10)
    return store.find(arguments["note_id"], limit)
"""},
    "fa_types": {"requirements.txt": "fastapi\n", "app.py": """from datetime import datetime
from enum import Enum
from typing import Annotated, List, Optional

from fastapi import BackgroundTasks, Depends, FastAPI, Query
from pydantic import BaseModel

from db import Note, session

app = FastAPI()


class Order(str, Enum):
    up = "up"


class NoteIn(BaseModel):
    title: str


def get_user():
    return session.user


@app.put("/notes/{note_id}")
def save(note_id: int, user: Annotated[dict, Depends(get_user)], tasks: BackgroundTasks, q: Optional[str] = None, when: "datetime | None" = None,
         size: Annotated[int, Query(ge=1)] = 1, order: Order = Order.up, ids: Optional[List[int]] = None, body: Optional[NoteIn] = None):
    session.merge(Note(**body.dict()))
"""},
    "tool_users_js": {"package.json": '{"name":"tool_users_js","type":"module","dependencies":{"@modelcontextprotocol/sdk":"1.12.0","pg":"8.11.0"}}',
                      "server.js": TOOLS_JS % (", extra", " AND owner = $2', [noteId, extra.authInfo?.clientId]"), "db.js": DB_JS},
}


def main() -> int:
    td, bad = tmpdir.make("ca_fine_"), []
    line = {}
    for name, files in SRC.items():
        for rel, text in files.items():
            p = td / "src" / name / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            for n, ln in enumerate(text.splitlines(), 1):
                for mark in ("낮음", "PROTO", "CMDI", "부르는 곳 없음"):
                    if ln.endswith(" " + mark):
                        line.setdefault(mark, set()).add((name, rel, n))
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr or "판정을 돕는 함수가" in r.stdout:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    main_, low = (json.loads((td / "o" / f).read_text(encoding="utf-8")) for f in ("candidates.json", "candidates_low.json"))
    at = lambda rows, cat, *prio: {(c["repo"], c["file"], c["line"]) for c in rows if c.get("cat") == cat and (not prio or c["priority"] in prio)}          # noqa: E731
    for what, got, want in (("여러 겹 대입", at(main_, "PROTO"), line["PROTO"]), ("한 겹 대입", at(low, "PROTO"), line["낮음"]), ("이어지는 명령 실행", at(main_, "CMDI", "P0", "P1"), line["CMDI"])):
        if got != want:
            bad.append(f"{what}: {sorted(got)} (맞는 답 {sorted(want)})")
    if hit := line["부르는 곳 없음"] & at(main_, "CMDI", "P0", "P1", "P2"):
        bad.append(f"변수에 담긴 값을 부른 것을 이름이 같은 함수로 이었다 {sorted(hit)}")
    with open(td / "o" / "entries.csv", encoding="utf-8-sig", newline="") as fh:
        auth = {(e["repo"], e["method"]): e["auth"] for e in csv.DictReader(fh) if e["repo"].startswith("nest")}
    if auth != {("nest_two", "GET"): "REQUIRED", ("nest_one", "GET"): auth.get(("nest_one", "GET"))} or auth[("nest_one", "GET")] == "REQUIRED":
        bad.append(f"전역 가드 둘: {auth}")
    asks = {(c["repo"], c["entry"]["path"].rsplit(":", 1)[-1]) for c in main_ if c["type"] == "AUTHZ" and c["repo"].startswith("tool_") and c["priority"] != "P3"}
    if asks != {("tool_users", "drop_note"), ("tool_users_js", "drop_note")}:
        bad.append(f"도구의 권한: {sorted(asks)}")
    said = {(c["repo"], c["line"]) for c in main_ if c["type"] == "AUTHZ" and c["repo"] == "chat" and c["priority"] in ("P1", "P2")}
    if said != {("chat", 13)}:
        bad.append(f"챗봇 도구가 AI 가 정한 고객 번호로 읽는 자리: {sorted(said)} (맞는 답 13째 줄 하나)")
    said = {(c["facts"]["input"]["name"], c["priority"]) for c in main_ if c["type"] == "CLIENT_STATE" and c["repo"] == "ask"}
    if said != {("confirmed", "P2")}:
        bad.append(f"도구가 받은 값으로 갈리는 자리: {sorted(said)} (맞는 답 confirmed 하나)")
    g = gsnap.load(td / "o", None)
    la = LogicAnalyzer(g)
    names = {(e["repo"], e["path"].rsplit(":", 1)[-1]): {i["name"] for i in la.inputs(f)} for f, e in g.entries.items() if e["repo"].startswith("names_")}
    if names != (right := {("names_ts", "get_order_id"): {"order", "size"}, ("names_ts", "whole"): {"row", "mode"}, ("names_go", "readNote"): {"note_id", "kind", "ext"},
                           ("names_py", "call_tool"): {"name", "arguments", "limit", "note_id"}}):
        bad.append(f"도구가 받는 값: {names} (맞는 답 {right})")
    got = {i["name"]: (i["where"], i["whole"]) for f, e in g.entries.items() if e["repo"] == "fa_types" for i in la.inputs(f)}
    if got != (right := {"note_id": ("path", False), "q": ("query", False), "when": ("query", False), "size": ("query", False), "order": ("query", False), "ids": ("body", False), "body": ("body", True)}):
        bad.append(f"FastAPI 인자: {got} (맞는 답 {right})")
    print("\n".join(bad))
    print(f"작은 차이로 갈리는 판정 {len(SRC)}개 표본, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
