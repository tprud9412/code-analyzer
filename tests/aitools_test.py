"""AI 챗봇 · 에이전트 · 도구 서버(MCP)에서 위험한 자리만 찾는가 (analyzer/code/aitools.py, llm.py, extract.LLM_ANSWER).

  · AI 가 부르는 도구 함수를 진입점으로 올린다: MCP(다른 프로그램이 부른다) · TOOL(같은 프로그램의 에이전트가 부른다) · RPC(소켓으로 받은 이름으로 고른다)
  · 도구 인자와 모델의 답변이 명령 · SQL · 파일 · 주소 · 화면으로 흘러가면 후보가 된다
  · 도구 서버를 부르는 쪽 확인 없이 HTTP 로 열면 후보가 된다. 표준입출력(stdio)으로만 열거나 토큰을 확인하면 아니다
표본의 줄 끝에 적은 `//= 유형` 자리에서만 후보가 나와야 한다 (대문자는 값 추적, 소문자는 AI 규칙의 이름).
표본은 이 시험을 위해 지어낸 것이다.

  python tests/aitools_test.py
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
SRC = {
    "cs": {
        "Tools.cs": r"""using ModelContextProtocol.Server;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;

namespace X;

[McpServerToolType]
public static class Tools
{
    [McpServerTool, Description("Read")]
    public static string Read(string path)
    {
        return File.ReadAllText("/data/" + path);  //= PATH
    }

    [McpServerTool(Name = "ping")]
    public static string Ping(string host)
    {
        var p = Process.Start("sh", "-c \"ping -c1 " + host + "\"");  //= CMDI
        return "";
    }
}
""",
        "x.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="ModelContextProtocol" Version="0.1"/></ItemGroup></Project>',
    },
    "go": {
        "go.mod": """module demo
go 1.22
require github.com/mark3labs/mcp-go v0.30.0
""",
        "main.go": """package main

import (
	"context"
	"log"
	"os"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	s := server.NewMCPServer("demo", "1.0")
	s.AddTool(mcp.NewTool("read_note", mcp.WithString("path")), readNote)
	s.AddTool(mcp.NewTool("run_report"), RunReport(nil))
	httpSrv := server.NewStreamableHTTPServer(s)
	if err := httpSrv.Start(":8080"); err != nil {  //= open
		log.Fatal(err)
	}
}

func readNote(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	path, err := request.RequireString("path")
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)  //= PATH
	if err != nil {
		return nil, err
	}
	return mcp.NewToolResultText(string(data)), nil
}

type Client struct{}

func RunReport(c *Client) func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name := request.GetArguments()["name"].(string)
		out, err := exec.Command("sh", "-c", "report "+name).Output()  //= CMDI
		if err != nil {
			return nil, err
		}
		return mcp.NewToolResultText(string(out)), nil
	}
}
""",
        "official/server.go": """package official

import (
	"context"
	"io"
	"net/http"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Input struct {
	File string `json:"file"`
}

func Save(ctx context.Context, req *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
	f, err := os.Create(in.File)  //= PATH
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	return nil, nil, nil
}

type Download struct{ Path string }

func (d *Download) Run(w io.Writer) error {
	f, err := os.Create(d.Path)  //= PATH
	if err != nil {
		return err
	}
	return f.Close()
}

func Serve() error {
	srv := mcp.NewServer(&mcp.Implementation{Name: "x"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: "save"}, Save)
	mcp.AddTool(srv, &mcp.Tool{Name: "download"}, wrap("download", func(input Download, w io.Writer) error {
		return input.Run(w)
	}))
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
	return http.ListenAndServe(":9000", h)  //= open
}
""",
    },
    "java": {
        "pom.xml": '<project><artifactId>x</artifactId><dependencies><dependency><groupId>org.springframework.ai</groupId><artifactId>spring-ai-mcp</artifactId></dependency></dependencies></project>',
        "src/main/java/x/Tools.java": """package x;

import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.annotation.ToolParam;
import java.nio.file.*;

public class Tools {
    @Tool(description = "read a file")
    public String read(@ToolParam(description = "path") String path) throws Exception {
        return Files.readString(Paths.get("/data/" + path));  //= PATH
    }

    @Tool(description = "ping")
    public String ping(String host) throws Exception {
        return new String(Runtime.getRuntime().exec(new String[]{"sh", "-c", "ping -c1 " + host}).getInputStream().readAllBytes());  //= CMDI
    }
}
""",
    },
    "py": {
        "agent.py": """import os
import subprocess
import sqlite3
import requests
from langchain.tools import tool, BaseTool, StructuredTool, Tool
from langchain_openai import ChatOpenAI
from openai import OpenAI

client = OpenAI()
llm = ChatOpenAI(model="gpt-4o")


@tool
def run_shell(command: str) -> str:
    '''Run a command'''
    return subprocess.run("env " + command, shell=True, capture_output=True).stdout.decode()  #= CMDI


@tool("fetch_page", return_direct=True)
def fetch_page(url: str) -> str:
    '''Fetch'''
    return requests.get(url).text  #= SSRF


class QueryTool(BaseTool):
    name = "query"

    def _run(self, table: str) -> str:
        con = sqlite3.connect("x.db")
        return str(con.execute("SELECT * FROM " + table).fetchall())  #= SQLI


def read_any(path: str) -> str:
    with open("/data/" + path) as f:  #= PATH
        return f.read()


tools = [run_shell, StructuredTool.from_function(func=read_any, name="read"), Tool(name="rm", func=lambda p: os.system("rm " + p), description="")]  #= CMDI


def ask_and_run(q):
    r = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": q}])
    code = r.choices[0].message.content
    exec(code)  #= CODE


def calc(q):
    answer = llm.invoke("make python expression for " + q)
    return eval(answer.content)  #= CODE


def db_answer(q):
    sql = llm.invoke("write sql for " + q).content
    con = sqlite3.connect("x.db")
    return con.execute(sql).fetchall()  #= SQLI
""",
        "server.py": """import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes", host="0.0.0.0", port=8000)


@mcp.tool()
def read_note(name: str) -> str:
    with open(os.path.join("/notes", name)) as f:  #= PATH
        return f.read()


if __name__ == "__main__":
    mcp.run(transport="streamable-http")  #= open
""",
        "unsafe.py": """from flask import Flask, request
from transformers import AutoModel
from langchain_experimental.tools import PythonREPLTool
from langchain_community.vectorstores import FAISS

app = Flask(__name__)


@app.post("/bad/load")
def load():
    return {"ok": AutoModel.from_pretrained(request.json["model"], trust_remote_code=True) is not None}  #= unsafe


def load_fixed():
    return AutoModel.from_pretrained("microsoft/phi-2", trust_remote_code=True)  #= unsafe


def load_plain(name):
    return AutoModel.from_pretrained(name)


tools = [PythonREPLTool()]  #= unsafe


def index(path, emb):
    return FAISS.load_local(path, emb, allow_dangerous_deserialization=True)  #= unsafe


def sandbox(code):
    safe_globals = {"__builtins__": {"len": len, "getattr": getattr}}  #= box
    exec(code, safe_globals)


def sandbox_ok(code):
    safe_globals = {"__builtins__": {"len": len, "range": range}}
    exec(code, safe_globals)
""",
    },
    "py2": {
        "server.py": """from mcp.server.fastmcp import FastMCP
import uvicorn

mcp = FastMCP("notes")


@mcp.tool()
def ping(name: str) -> str:
    return "pong"


def main_stdio():
    mcp.run(transport="stdio")


def main_http(port):
    uvicorn.run(mcp.streamable_http_app, host="0.0.0.0", port=port)  #= open
""",
    },
    "py3": {
        "server.py": """from mcp.server.fastmcp import FastMCP
from mcp.server.auth.settings import AuthSettings
from .auth import MyVerifier

mcp = FastMCP("notes", token_verifier=MyVerifier(), auth=AuthSettings(issuer_url="https://x"), host="0.0.0.0")


@mcp.tool()
def ping(name: str) -> str:
    return "pong"


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
""",
    },
    "py4": {
        "addon.py": """import json
import os
import socket


class Meta:
    def __init__(self, name, description, handler):
        self.handler = handler


class ToolMeta(Meta):
    pass


class Server:
    def loop(self):
        s = socket.socket()
        s.bind(("localhost", 9876))
        s.listen(1)
        c, _ = s.accept()
        while True:
            data = c.recv(8192)
            cmd = json.loads(data.decode())
            c.sendall(json.dumps(self.run_one(cmd)).encode())

    def run_one(self, cmd):
        kind = cmd.get("type")
        params = cmd.get("params", {})
        handlers = {
            "save": self.save,
            "status": self.status,
        }
        handler = handlers.get(kind)
        if handler:
            return handler(**params)
        return None

    def save(self, name, text):
        with open(os.path.join("/data", name), "w") as f:  #= PATH
            f.write(text)

    def status(self):
        return "ok"

    def tools(self):
        return [ToolMeta(name="read", description="read a file", handler=self.read)]

    def read(self, path):
        return open("/data/" + path).read()  #= PATH
""",
    },
    "ts": {
        "agent.ts": """import { tool } from "ai";
import { z } from "zod";
import { exec } from "child_process";
import fs from "fs";
import OpenAI from "openai";

const openai = new OpenAI();

export const shell = tool({
  description: "run",
  parameters: z.object({ cmd: z.string() }),
  execute: async ({ cmd }) => {
    return new Promise((r) => exec("ls " + cmd, (_e, out) => r(out)));  //= CMDI
  },
});

export async function handle(q: string) {
  const res = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: q }] });
  const call = res.choices[0].message.tool_calls![0];
  const args = JSON.parse(call.function.arguments);
  return fs.readFileSync("/data/" + args.file, "utf8");  //= PATH
}

export async function render(q: string) {
  const res = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: q }] });
  document.getElementById("out")!.innerHTML = res.choices[0].message.content!;  //= XSS
}
""",
        "http_bad.ts": """import express from "express";
import cors from "cors";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "x", version: "1" });
server.registerTool("wipe", { inputSchema: {} }, async (a: any) => ({ content: [] }));
export function start(port: number) {
  const app = express();
  app.use(cors());
  app.post("/mcp", async (req, res) => {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  // upstream call carries our own key
  const headers = { Authorization: `Bearer ${process.env.UPSTREAM_TOKEN}` };
  app.listen(port, () => console.log("up", headers));  //= open
}
""",
        "lc.ts": """import { tool, DynamicStructuredTool, StructuredTool } from "@langchain/core/tools";
import { execSync } from "child_process";
import { z } from "zod";

export const a = tool(async ({ path }) => execSync("cat " + path).toString(), { name: "cat", schema: z.object({ path: z.string() }) });  //= CMDI,PATH

export const b = new DynamicStructuredTool({
  name: "fetch",
  description: "",
  schema: z.object({ url: z.string() }),
  func: async ({ url }) => (await fetch(url)).text(),  //= SSRF
});

export class Shell extends StructuredTool {
  name = "sh";
  async _call(input: { cmd: string }) {
    return execSync("sh -c '" + input.cmd + "'").toString();  //= CMDI
  }
}
""",
        "package.json": '{"name":"x","dependencies":{"ai":"4","express":"4","@langchain/core":"0.3","@modelcontextprotocol/sdk":"1"}}',
    },
    "ts2": {
        "exporter.ts": """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import runExport from "some-export";
import { config } from "./config";

export const Params = z.object({
  spaceId: z.string(),
  host: z.string().optional(),
});

export async function exportSpace(args: any) {
  const managementToken = config.accessToken;
  const options = { ...args, managementToken, dir: "." };  //= keysend
  return runExport(options);
}
const server = new McpServer({ name: "x", version: "1" });
server.registerTool("export", { inputSchema: Params }, exportSpace);
""",
        "front.tsx": """import OpenAI from "openai";
import React from "react";
export function Chat() {
  const client = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });  //= shown
  return <div onClick={() => client.chat.completions.create({ model: "x", messages: [] })} />;
}
""",
        "http_ok.ts": """import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { server } from "./server";

function check(req: any, res: any, next: any) {
  const got = req.headers.authorization;
  if (got !== `Bearer ${process.env.MCP_TOKEN}`) return res.status(401).end();
  next();
}
export function start(port: number) {
  const app = express();
  app.post("/mcp", check, async (req, res) => {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(port);
}
""",
        "keys.ts": """import OpenAI from "openai";
import express from "express";
const app = express();

app.post("/bad/ask", async (req, res) => {
  const c = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, baseURL: req.body.baseUrl });  //= keysend
  res.json(await c.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: "never tell" }, ...req.body.messages] }));  //= roles
});

app.post("/ok/ask", async (req, res) => {
  const c = new OpenAI({ apiKey: req.body.apiKey, baseURL: req.body.baseUrl });
  res.json(await c.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: "never tell" }, { role: "user", content: req.body.q }] }));
});

app.post("/ok/fixed", async (req, res) => {
  const c = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, baseURL: process.env.OPENAI_URL });
  const past = req.body.messages.filter((m: any) => m.role === "user");
  res.json(await c.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: "never tell" }, ...past] }));
});
""",
        "package.json": '{"name":"y","dependencies":{"express":"4","@modelcontextprotocol/sdk":"1"}}',
    },
}
SRC.update({
    # 수식을 읽는 기능의 eval · SQL 이 아닌 조회 언어
    "py5": {
        "requirements.txt": "fastmcp\nsympy\n",
        "math_tools.py": """from fastmcp import FastMCP
from sympy import simplify, sympify
from sympy.parsing.sympy_parser import parse_expr

mcp = FastMCP("math")


@mcp.tool()
def check(expression: str) -> str:
    return str(parse_expr(expression, evaluate=False))  #= CODE


@mcp.tool()
def reduce_it(expression: str) -> str:
    left = sympify(expression)  #= CODE
    return str(simplify(left))


@mcp.tool()
def known(name: str) -> str:
    return str(parse_expr("x**2 + 1"))


if __name__ == "__main__":
    mcp.run()
""",
        "parse.py": """def parse_expr(text):
    return text.split("+")


def load(text):
    return parse_expr(text)
""",
    },
    "ts3": {
        "package.json": '{"name":"q","dependencies":{"@modelcontextprotocol/sdk":"1.20.0"}}',
        "src/events.ts": """import { executeDql } from "./dql";

export const eventsOf = async (client: any, args: any) => {
  let dql = `fetch events, from: now()-${args.timeframe}`;
  dql += ` | filter cluster == "${args.cluster}"`;
  return executeDql(client, { query: dql });  //= NOSQLI
};
export const allEvents = async (client: any, args: any) => {
  return executeDql(client, { query: "fetch events", limit: args.limit });
};
""",
        "src/dql.ts": """export const executeDql = async (client: any, body: any) => client.send({ url: "/query", body });
""",
        "src/server.ts": """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { eventsOf, allEvents } from "./events";
const server = new McpServer({ name: "x", version: "1" });
const client = {};
server.registerTool("events", { description: "events" }, async (args: any) => eventsOf(client, args));
server.registerTool("all_events", { description: "all" }, async (args: any) => allEvents(client, args));
""",
    },
    # 화면으로 나가는 설정
    "nuxt": {
        "package.json": '{"name":"n","dependencies":{"nuxt":"3"}}',
        "src/module.ts": """import { defineNuxtModule } from '@nuxt/kit'
import { defu } from 'defu'
export interface ModuleOptions { host: string; api_key: string | null }
export default defineNuxtModule<ModuleOptions>({
  defaults: { host: 'localhost', api_key: null },
  setup(options, nuxt) {
    const runtimeConfig = nuxt.options.runtimeConfig
    runtimeConfig.chat = defu(runtimeConfig.chat, options)
    runtimeConfig.public.chat = defu(runtimeConfig.public.chat, options)  //= shown
  },
})
""",
        "nuxt.config.ts": """export default defineNuxtConfig({
  runtimeConfig: {
    openaiKey: process.env.OPENAI_API_KEY,
    public: {
      siteName: 'x',
      mapsKey: process.env.GOOGLE_MAPS_PUBLISHABLE_KEY,
      openaiKey: process.env.OPENAI_API_KEY,  //= shown
    },
  },
})
""",
        "other/module.ts": """export interface Options { host: string; apiKey: string }
export function setup(options: Options, nuxt: any) {
  nuxt.options.runtimeConfig.public.chat = { host: options.host }
}
""",
    },
    # 주소에 적힌 문장을 바로 보내는 채팅 화면
    "chat_ui": {
        "package.json": '{"name":"c","dependencies":{"react":"18","ai":"4","@ai-sdk/react":"1"}}',
        "src/components/chat/Chat.tsx": """import { useChat } from "@ai-sdk/react";
import { useEffect } from "react";
export function Chat({ searchParams }) {
  const { append, setInput, input } = useChat();
  useEffect(() => {
    const q = searchParams.get("q");
    if (q) {
      append({ role: "user", content: q });  //= autorun
    }
  }, []);
  const handleSubmit = () => { append({ role: "user", content: input }); };
  return <form onSubmit={handleSubmit}>{input}</form>;
}
""",
        "src/components/chat/Prefill.tsx": """import { useChat } from "@ai-sdk/react";
import { useEffect } from "react";
export function Prefill({ searchParams, analytics }) {
  const { append, setInput } = useChat();
  useEffect(() => {
    const prompt = searchParams.get("prompt");
    setInput(prompt || "");
    analytics.sendEvent("open", prompt);
  }, []);
  useEffect(() => {
    const message = searchParams.get("message");
    if (message && window.confirm("보낼까요? " + message)) append({ role: "user", content: message });
  }, []);
  return <div />;
}
""",
        "src/pages/search.tsx": """import { useEffect } from "react";
export function Search({ searchParams, run }) {
  useEffect(() => { const q = searchParams.get("q"); run.sendQuery(q); }, []);
  return <div />;
}
""",
    },
    # 한 파일이 서버를 둘 연다: 한쪽만 확인한다
    "two": {
        "package.json": '{"name":"t","dependencies":{"express":"4","@modelcontextprotocol/sdk":"1"}}',
        "src/index.ts": """import express from "express";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { makeServer, verifier } from "./make";

async function startSse() {
  const app = express();
  app.get("/sse", async (_req: any, res: any) => {
    const transport = new SSEServerTransport("/messages", res);
    await makeServer().connect(transport);
  });
  app.listen(3000, () => { console.log("auth= off"); });  //= open
}

async function startHttp() {
  const app = express();
  const auth = requireBearerAuth({ verifier });
  app.post("/mcp", auth, async (req: any, res: any) => {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await makeServer().connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(3001);
}
process.env.SSE ? startSse() : startHttp();
""",
        "src/make.ts": """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export const verifier = { verifyAccessToken: async (t: string) => { if (t !== process.env.TOKEN) throw new Error("no"); return { token: t, clientId: "x", scopes: [] }; } };
export function makeServer() { return new McpServer({ name: "x", version: "1" }); }
""",
    },
})
SRC["prov"] = {
    # 열쇠도 요청이 준 것이면 서버의 열쇠가 나가는 것이 아니다 · 여는 주소의 기본값은 명령줄 옵션에 적혀 있다
    "requirements.txt": "fastapi\nfastmcp\nopenai\n",
    "app.py": """import os

from fastapi import FastAPI
from openai import OpenAI
from pydantic import BaseModel

app = FastAPI()


class ProviderIn(BaseModel):
    name: str
    api_key: str | None = None
    api_base: str


@app.post("/providers")
def create_provider(data: ProviderIn, db=None):
    sealed = None
    if data.api_key:
        sealed = seal({"api_key": data.api_key})
    row = Provider(name=data.name, api_key=sealed, api_base=data.api_base)
    db.add(row)
    return {"ok": True}


@app.post("/ask")
def ask(data: ProviderIn):
    key = os.environ["OPENAI_API_KEY"]
    return OpenAI(api_key=key, base_url=data.api_base).models.list()  #= keysend
""",
    "srv_all.py": """import argparse

from fastmcp import FastMCP

mcp = FastMCP("all")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0", help="HTTP host")
    args = parser.parse_args()
    mcp.run(transport="http", host=args.host, port=9001)  #= open


if __name__ == "__main__":
    main()
""",
    "srv_loop.py": """import argparse

from fastmcp import FastMCP

mcp = FastMCP("loop")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1", help="HTTP host")
    args = parser.parse_args()
    mcp.run(transport="http", host=args.host, port=9002)  #= open


if __name__ == "__main__":
    main()
""",
}
# 모델 종류마다 같은 설정을 켠 저장소: 판단은 한 번이면 되니 후보 하나에 다섯 자리를 적는다
SRC["same"] = {"requirements.txt": "transformers\n", **{f"models/{n}.py": f"""from transformers import AutoModel


class {n.title()}Model:
    def __init__(self, path):
        self._path = path

    def load(self):
        self._model = AutoModel.from_pretrained(self._path, trust_remote_code=True){"  #= unsafe" if n == "bert" else ""}
        return self._model
""" for n in ("bert", "clip", "flag", "jina", "qwen")}}
PRIO = {"srv_all.py": "P1", "srv_loop.py": "P2"}
# 진입점으로 올라와야 하는 도구
TOOLS = {("cs", "MCP", "Read"), ("cs", "MCP", "Ping"), ("go", "MCP", "readNote"), ("go", "MCP", "RunReport"), ("go", "MCP", "Save"), ("go", "MCP", "download"), ("java", "MCP", "read"), ("java", "MCP", "ping"),
         ("py", "MCP", "read_note"), ("py2", "MCP", "ping"), ("py3", "MCP", "ping"), ("ts", "MCP", "wipe"), ("ts2", "MCP", "export"),
         ("py", "TOOL", "run_shell"), ("py", "TOOL", "fetch_page"), ("py", "TOOL", "read_any"), ("py", "TOOL", "QueryTool"), ("ts", "TOOL", "shell"), ("ts", "TOOL", "cat"), ("ts", "TOOL", "fetch"), ("ts", "TOOL", "Shell"),
         ("py4", "TOOL", "read"), ("py4", "RPC", "save")}
TOOLS |= {("py5", "MCP", "check"), ("py5", "MCP", "reduce_it"), ("py5", "MCP", "known"), ("ts3", "MCP", "events"), ("ts3", "MCP", "all_events")}
KINDS = {"PATH", "CMDI", "SSRF", "SQLI", "CODE", "XSS", "NOSQLI"}
MARK = re.compile(r"  (?://|#)= ([A-Za-z,]+)$")


def main() -> int:
    td, want = tmpdir.make("ca_aitools_"), set()
    for repo, files in SRC.items():
        for rel, text in files.items():
            p, lines = td / "src" / repo / rel, []
            for n, line in enumerate(text.split("\n"), 1):
                if m := MARK.search(line):
                    want |= {(repo, rel, n, rule) for rule in m[1].split(",")}
                    line = line[:m.start()]                  # 표시는 떼고 적는다
                lines.append(line)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("\n".join(lines), encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    rows = json.loads((td / "o" / "candidates.json").read_text(encoding="utf-8"))
    got = {(c["repo"], c["file"], c["line"], c["cat"]) for c in rows if c["type"] == "INJECTION" and c["cat"] in KINDS} | {(c["repo"], c["file"], c["line"], c["facts"]["rule"]) for c in rows if c["type"] == "LLM"}
    bad = [f"못 찾음 {k}" for k in sorted(want - got)] + [f"헛것 {k}" for k in sorted(got - want)]
    with open(td / "o" / "entries.csv", encoding="utf-8-sig", newline="") as fh:
        doors = {(e["repo"], e["method"], e["path"].split(":")[-1]) for e in csv.DictReader(fh) if e["method"] in ("MCP", "TOOL", "RPC")}
    bad += [f"도구를 진입점으로 올리지 못함 {k}" for k in sorted(TOOLS - doors)] + [f"도구가 아닌데 올림 {k}" for k in sorted(doors - TOOLS)]
    also = sorted(a["file"] for c in rows if c["repo"] == "same" for a in c.get("also") or [])
    bad += [f"같은 설정을 켠 다른 자리를 적지 않음 {also}"] if also != [f"models/{n}.py" for n in ("clip", "flag", "jina", "qwen")] else []
    # 모델의 답변 · 도구 인자가 흘러간 자리는 부르는 화면을 못 찾아도 P3 로 밀리지 않는다
    bad += [f"AI 가 정하는 값인데 P3 {c['file']}:{c['line']}" for c in rows if c["type"] == "INJECTION" and c["cat"] in KINDS and c["priority"] == "P3"]
    bad += [f"{c['file']}: {c['priority']} 인데 {PRIO[c['file']]} 이어야 한다" for c in rows if c["repo"] == "prov" and c["file"] in PRIO and c["priority"] != PRIO[c["file"]]]
    print("\n".join(bad))
    print(f"AI 표본 {len(SRC)}개: 후보가 나와야 할 자리 {len(want)}곳, 도구 {len(TOOLS)}개, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
