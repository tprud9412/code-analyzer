"""AI 가 부르는 도구를 적어 둔 표를 읽는가 (analyzer/code/tooltables.py, frameworks.py 의 등록 감싸기).

도구 서버는 등록 함수에 처리 함수를 바로 넘기지 않고 표 · 클래스 · 만들어 주는 함수로 적어 두기도 한다.
  · 표본의 줄 끝에 적은 `//= 도구 이름` 자리의 함수만 도구로 올라와야 한다 (그 줄에서 시작하는 함수)
  · 도구로 올라온 함수의 인자는 부르는 쪽이 정한 값이다: 명령으로 흘러가면 P3 로 밀리지 않는다
  · 명령행 · 채팅방 명령처럼 생김새만 비슷한 표, AI 묶음을 쓰지 않는 저장소, 시험 코드는 도구가 아니다
표본은 이 시험을 위해 지어낸 것이다.

  python tests/tooltables_test.py
"""
from __future__ import annotations

import csv
import json
import re
import subprocess
import sys

from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
PKG = '{"name":"x","dependencies":{"@modelcontextprotocol/sdk":"1.20.0","zod":"3"}}'
SRC = {
    # 도구 한 줄: 화살표 · 메서드 · 이름 · 다른 파일 · 만들어 주는 함수 · 감싼 함수 · bind
    "rows": {
        "package.json": PKG,
        "src/tools.ts": """import { exec } from "child_process";
import { z } from "zod";
import { copySpace } from "./copy";
import { createExportTool } from "./export";
import { withErrors } from "./wrap";

const Schema = z.object({ host: z.string() });

async function ping(args: any) {  //= ping
  exec("ping " + args.host);
}
const remove = async (args: any) => {  //= remove
  exec("rm " + args.path);
};
const config = { token: process.env.TOKEN };

export const TOOLS = [
  { name: "list", description: "list files", inputSchema: Schema, execute: async (args: any) => {  //= list
      exec("ls " + args.dir);
  } },
  { name: "show", description: "show a file", inputSchema: Schema,
    async run(args: any) {  //= show
      exec("cat " + args.dir);
    } },
  { name: "ping", description: "ping a host", inputSchema: Schema, handler: ping },
  { name: "remove", description: "remove a file", inputSchema: Schema, handler: withErrors(remove) },
  { name: "copy", description: "copy a space", inputParams: Schema, tool: copySpace },
  { name: "export", description: "export a space", inputParams: Schema, tool: createExportTool(config) },
];
""",
        "src/copy.ts": """import { exec } from "child_process";
export async function copySpace(args: any) {  //= copy
  exec("cp " + args.from + " " + args.to);
}
""",
        "src/export.ts": """import { exec } from "child_process";
export function createExportTool(config: any) {
  const env = { ...process.env, TOKEN: config.token };
  return async (args: any) => {  //= export
    exec("export-space " + args.space, { env });
  };
}
""",
        "src/wrap.ts": """export function withErrors(fn: any) {
  return async (args: any) => { try { return await fn(args); } catch (e) { return { isError: true }; } };
}
""",
        "src/server.ts": """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { TOOLS } from "./tools";
const server = new McpServer({ name: "x", version: "1" });
for (const t of TOOLS) server.registerTool(t.name, { description: t.description }, (t.execute || t.handler || t.run || t.tool) as any);
""",
        "tests/tools.test.ts": """import { exec } from "child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const fake = { name: "fake", description: "for tests", inputSchema: {}, execute: async (args: any) => { exec(args.x); } };
""",
    },
    # 도구 클래스와, 이름으로 고르는 처리 함수 표
    "classes": {
        "package.json": PKG,
        "src/read.ts": """import { exec } from "child_process";
import { Tool } from "@modelcontextprotocol/sdk/types.js";

export class ReadDataTool implements Tool {
  [key: string]: any;
  name = "read_data";
  description = "Runs a query";
  inputSchema = { type: "object", properties: { query: { type: "string" } } } as any;

  async run(params: any) {  //= read_data
    exec("sqlcmd -Q " + params.query);
  }
}
""",
        "src/index.ts": """import { exec } from "child_process";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { ReadDataTool } from "./read";

const server = new Server({ name: "x", version: "1" }, { capabilities: { tools: {} } });
const read = new ReadDataTool();

async function getLogs(args: any) {  //= get_logs
  exec("kubectl logs " + args.pod);
}
const HANDLERS: Record<string, any> = {
  get_logs: getLogs,
  restart: async (args: any) => { exec("kubectl rollout restart " + args.name); },  //= restart
};
const LEVELS = { debug: getLevel, info: getLevel };
function getLevel(x: any) { return x; }

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const handler = HANDLERS[request.params.name];
  if (handler) return handler(request.params.arguments);
  return read.run(request.params.arguments);
});
""",
    },
    # 등록 함수를 감싸 쓰는 서버
    "wrapped": {
        "package.json": PKG,
        "src/index.js": """import { exec } from "child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "x", version: "1" });
function timed(name, fn) { return async (args) => { const t = Date.now(); const r = await fn(args); console.error(name, Date.now() - t); return r; }; }
function registerToolConditional(toolName, schema, handler) {
  if (process.env.DISABLED === toolName) return;
  server.registerTool(toolName, schema, (args) => timed(toolName, handler)(args));
}
registerToolConditional(
  "ssh_run",
  {
    description: "Run a command",
    inputSchema: {
      host: z.string().refine((v) => v.length > 0),
      command: z.string(),
    },
  },
  async ({ host, command }) => {  //= ssh_run
    exec(`ssh ${host} ${command}`);
  }
);
""",
    },
    # 파이썬: 도구를 적는 객체와 도구 클래스
    "py_rows": {
        "requirements.txt": "mcp\n",
        "tools.py": """import subprocess
from dataclasses import dataclass
from typing import Callable

from mcp.server import Server
from mcp.types import Tool


@dataclass
class ToolMetadata:
    name: str
    description: str
    input_schema: dict
    handler: Callable


class Registry:
    def __init__(self):
        self._tools = {
            "read_file": ToolMetadata(name="read_file", description="Read", input_schema={}, handler=self.read_file),
            "grep": ToolMetadata(name="grep", description="Search", input_schema={}, handler=self.grep),
        }

    async def read_file(self, path: str) -> str:  #= read_file
        return subprocess.check_output("cat " + path, shell=True).decode()

    async def grep(self, pattern: str) -> str:  #= grep
        return subprocess.check_output("grep " + pattern, shell=True).decode()

    async def other(self, pattern: str) -> str:
        return pattern


class ExecuteToolHandler:
    name = "shell_execute"
    description = "Execute a shell command"

    def get_tool_description(self) -> Tool:
        return Tool(name=self.name, description=self.description, inputSchema={})

    async def run_tool(self, arguments: dict):  #= shell_execute
        subprocess.run(arguments["command"], shell=True)
""",
    },
    # 같은 프로그램 안의 AI 가 부르는 함수 표
    "py_ai": {
        "requirements.txt": "openai\n",
        "chat.py": """import json
import subprocess

from openai import OpenAI

client = OpenAI()


def weather(city):  #= weather
    return subprocess.check_output("curl wttr.in/" + city, shell=True)


def run_report(name):  #= run_report
    return subprocess.check_output("report " + name, shell=True)


def on_exit(code):
    return code


FUNCS = {"weather": weather, "run_report": run_report}
SIGNALS = {"exit": on_exit, "stop": on_exit}


def ask(messages, tools):
    reply = client.chat.completions.create(model="x", messages=messages, tools=tools).choices[0].message
    for call in reply.tool_calls or []:
        function_name = call.function.name
        messages.append({"role": "tool", "content": str(FUNCS[function_name](**json.loads(call.function.arguments)))})
    return SIGNALS["exit"](0)
""",
    },
    # 생김새만 비슷한 표: 명령행 도구(AI 묶음 없음), 채팅방 명령(받는 값의 틀이 없다)
    "cli": {
        "package.json": '{"name":"c","dependencies":{"chalk":"5"}}',
        "commands.js": """const { exec } = require("child_process");
module.exports = [
  { name: "build", description: "build it", arguments: [{ name: "target" }], run: (args) => { exec("make " + args.target); } },
  { name: "clean", description: "clean it", arguments: [], handler: async (args) => { exec("rm -rf " + args.dir); } },
];
""",
    },
    "bot": {
        "package.json": '{"name":"b","dependencies":{"openai":"4","discord.js":"14"}}',
        "commands.js": """import OpenAI from "openai";
import { exec } from "child_process";
export const client = new OpenAI();
export const COMMANDS = {
  ping: { name: "ping", description: "ping", options: [], execute: async (interaction) => { exec("ping " + interaction.host); } },
};
const BY_TYPE = { a: (e) => e, b: (e) => e };
export function on(event) { return BY_TYPE[event.type](event); }
""",
    },
}
MARK = re.compile(r"  (?://|#)= (\w+)$")
KIND = {"py_ai": "TOOL"}


def main() -> int:
    td, want = tmpdir.make("ca_tooltables_"), {}
    for repo, files in SRC.items():
        for rel, text in files.items():
            p, lines = td / "src" / repo / rel, []
            for n, line in enumerate(text.split("\n"), 1):
                if m := MARK.search(line):
                    want[(repo, m[1])] = (rel, n)
                    line = line[:m.start()]                  # 표시는 떼고 적는다
                lines.append(line)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("\n".join(lines), encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr or "판정을 돕는 함수가" in r.stdout + r.stderr:
        print(r.stdout[-2500:], r.stderr[-1500:])
        return 1
    with open(td / "o" / "entries.csv", encoding="utf-8-sig", newline="") as fh:
        doors = [e for e in csv.DictReader(fh) if e["method"] in ("MCP", "TOOL")]
    got = {(e["repo"], n): e["method"] for e in doors if (n := e["path"].split(":")[-1]) != "CallTool"}          # CallTool: 이름을 받아 나눠 주는 처리기 자신
    bad = [f"도구로 올리지 못함 {k} {want[k]}" for k in sorted(set(want) - set(got))] + [f"도구가 아닌데 올림 {k}" for k in sorted(set(got) - set(want))]
    bad += [f"{k}: {v} (바라는 것 {KIND.get(k[0], 'MCP')})" for k, v in sorted(got.items()) if k in want and v != KIND.get(k[0], "MCP")]
    # 표시한 함수 안의 명령 실행은 도구 인자가 흘러온 것이다
    rows = json.loads((td / "o" / "candidates.json").read_text(encoding="utf-8"))
    runs = [c for c in rows if c["type"] == "INJECTION" and c["cat"] == "CMDI"]
    for (repo, name), (rel, n) in sorted(want.items()):
        hit = [c for c in runs if c["repo"] == repo and c["file"] == rel and n <= c["line"] <= n + 4]
        if not hit or any(c["priority"] == "P3" for c in hit):
            bad.append(f"도구 인자가 명령으로 흘러가는데 {'P3' if hit else '후보가 없음'}: {repo} {name} {rel}:{n}")
    bad += [f"부르는 곳이 없는 표인데 도구 인자로 봄 {c['repo']} {c['file']}:{c['line']}" for c in runs if c["repo"] in ("cli", "bot") and c["priority"] != "P3"]
    print("\n".join(bad))
    print(f"도구 표 표본 {len(SRC)}개: 올라와야 할 도구 {len(want)}개, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
