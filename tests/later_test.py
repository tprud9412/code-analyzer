"""지금 부르지 않는 함수를 지금 부른 것으로 읽지 않는가.

- 등록만 하는 콜백: `server.setRequestHandler(CallTool, f)` 의 f 는 도구를 부를 때 돈다. 그 안에서 나는 오류가 연결 주소(/sse)를 막는 로그인 확인처럼 보이면 안 된다.
- 이름만 같은 함수: 라이브러리 객체의 connect() 를 test/ · examples/ 에 있는 같은 이름의 함수로 잇지 않는다.

  python tests/later_test.py
"""
import contextlib
import io
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402
from analyzer.code import gsnap, run  # noqa: E402

SRC = {
    "l_mcp": {
        "package.json": '{"name": "l_mcp", "dependencies": {"express": "4", "@modelcontextprotocol/sdk": "1"}}',
        "index.ts": """import express, { Request, Response } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { AsyncLocalStorage } from "node:async_hooks";
import { orders } from "./orders.js";
const store = new AsyncLocalStorage<{ token: string }>();
function authHeaders(): Record<string, string> {
  const ctx = store.getStore();
  if (!ctx?.token) throw new Error("Unauthorized");
  return { Authorization: `Bearer ${ctx.token}` };
}
async function handleToolCall(params: any) {
  return { content: [{ type: "text", text: await orders.find(params.arguments.id, authHeaders()) }] };
}
function createServer(): McpServer {
  const server = new McpServer({ name: "x", version: "1" });
  server.server.setRequestHandler(CallToolRequestSchema, async (request) => {
    return handleToolCall(request.params);
  });
  return server;
}
const app = express();
app.get("/sse", async (_: Request, res: Response) => {
  const server = createServer();
  const transport = new SSEServerTransport("/messages", res);
  await server.connect(transport);
});
app.get("/closed", async (req: Request, res: Response) => {
  if (!req.headers.authorization || req.headers.authorization !== `Bearer ${process.env.TOKEN}`) {
    return res.status(401).end();
  }
  const server = createServer();
  const transport = new SSEServerTransport("/messages", res);
  await server.connect(transport);
});
app.listen(3000);
""",
        "orders.ts": "export const orders = { find: async (id: string, headers: any) => id };\n",
        "test/clients/client.ts": """import { spawn } from "child_process";
export async function connect(cmd: string) {
  spawn(cmd, { shell: true });
}
""",
        "examples/demo.ts": """export async function connect(cmd: string) {
  return cmd;
}
""",
    },
}


def main() -> int:
    td = tmpdir.make("ca_later_")
    for repo, files in SRC.items():
        for file, text in files.items():
            p = td / "src" / repo / file
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=1)
        g = gsnap.load(td / "out", None)
    bad = [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만"))]
    seen = {e["path"]: g.auth[f]["status"] for f, e in g.entries.items() if e.get("method") == "GET"}
    if seen.get("/sse") in ("REQUIRED", "LIKELY", None):
        bad.append(f"/sse 는 열려 있는데 {seen.get('/sse')}")
    if seen.get("/closed") != "REQUIRED":
        bad.append(f"/closed 는 토큰을 확인하는데 {seen.get('/closed')}")
    links = [e for es in g.fwd.values() for e in es if "/index.ts" in "/" + g.funcs[e["src"]]["file"] and g.funcs[e["dst"]]["file"].startswith(("test/", "examples/"))]
    bad += [f"제품 코드에서 시험 폴더로 이은 것: {e['src']} → {e['dst']}" for e in links]
    for x in bad:
        print("틀림", x)
    print(f"주소 {len(seen)}개 · 시험 폴더로 이은 것 {len(links)}건, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
