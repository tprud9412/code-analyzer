"""화면과 서버가 한 저장소에 있을 때: package.json 에 React 가 있다고 서버 코드의 취약점을 건너뛰지 않고, 브라우저에서 도는 코드를 서버 코드로 보지도 않는다.

  python tests/role_test.py

  각 줄 끝의 표시: IN 유형 = 그 유형의 후보가 나와야 한다 · NO = 후보가 없어야 한다
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import tmpdir

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.code.run import analyze  # noqa: E402

UI = '{"name": "ui", "dependencies": {"react": "18.3.1", "react-dom": "18.3.1"}}'
CODE = {
    # AI 도구 서버에 화면이 딸려 있다
    "mcpui/package.json": '{"name": "dig-mcp", "bin": {"dig-mcp": "dist/index.js"}, "dependencies": {"@modelcontextprotocol/sdk": "1.27.1", "react": "18.3.1", "vite": "7.0.0"}}',
    "mcpui/src/index.ts": '''
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { dig } from './capabilities/dig';
import { page } from './capabilities/page';

const server = new McpServer({ name: 'dig', version: '1.0.0' });
server.tool('dig', { host: z.string() }, async ({ host }) => dig(host));
server.tool('page', { url: z.string() }, async ({ url }) => page(url));
''',
    "mcpui/src/capabilities/dig.ts": '''
import { execSync } from 'child_process';

export function dig(host: string) {
  return execSync('dig ' + host).toString(); // IN CMDI
}
''',
    "mcpui/src/capabilities/page.ts": '''
export async function page(url: string) {
  const got = await fetch(url); // IN SSRF
  return got.text();
}
''',
    "mcpui/src/ui/App.tsx": '''
import React from 'react';
import { load } from './load';

export function App(props: { url: string }) {
  const [text, setText] = React.useState('');
  React.useEffect(() => { load(props.url).then(setText); }, [props.url]);
  return <pre>{text}</pre>;
}
''',
    "mcpui/src/ui/load.ts": '''
export async function load(url: string) {
  const got = await fetch(url); // NO
  return got.text();
}
''',
    "mcpui/vite.config.ts": '''
import { execSync } from 'child_process';
export default { define: { rev: execSync('git show ' + process.env.REV).toString() } }; // NO
''',
    # 이름을 모르는 프레임워크로 만든 서버들
    "phpshop/package.json": UI.replace("react-dom", "vue"),
    "phpshop/theme/main.js": "import React from 'react';\nexport default () => fetch(window.API + location.hash); // NO\n",
    "phpshop/front/list.php": '''<?php
$db = new mysqli('localhost', 'shop', '', 'shop');
$rows = $db->query("SELECT * FROM goods WHERE name = '" . $_GET['q'] . "'"); // IN SQLI
''',
    "javaapp/pom.xml": "<project><artifactId>shop</artifactId><dependencies><dependency><artifactId>inhouse-web</artifactId></dependency></dependencies></project>",
    "javaapp/web/package.json": '{"name": "web", "dependencies": {"@angular/core": "19.0.0"}}',
    "javaapp/web/src/a.ts": "export const a = 1;\n",
    "javaapp/web/src/b.ts": "export const b = (u: string) => fetch(u); // NO\n",
    "javaapp/src/main/java/shop/Ping.java": '''
package shop;
import javax.ws.rs.*;

@Path("/ping")
public class Ping {
    @GET
    public String ping(@QueryParam("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping " + host); // IN CMDI
        return "ok";
    }
}
''',
    "goapp/ui/package.json": UI,
    "goapp/ui/src/a.ts": "export const a = (u: string) => fetch(u); // NO\n",
    "goapp/ui/src/b.ts": "export const b = 1;\n",
    "goapp/main.go": '''
package main

import (
	"net/http"
	"os/exec"
)

func ping(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", "ping "+r.URL.Query().Get("host")).Run() // IN CMDI
}

func main() {
	http.HandleFunc("/ping", ping)
	http.ListenAndServe(":80", nil)
}
''',
    # 화면만 있는 저장소
    "webonly/package.json": UI,
    "webonly/src/api.ts": '''
export function get(url: string) {
  return fetch(url).then((r) => r.json()); // NO
}
''',
    "webonly/src/Page.jsx": '''
import React from 'react';
import { get } from './api';

export function Page() {
  const [rows, setRows] = React.useState([]);
  React.useEffect(() => { get(new URLSearchParams(location.search).get('next')).then(setRows); }, []);
  return rows.length;
}
''',
    # SvelteKit: 서버에서 도는 파일이 있을 때만 서버다
    "kitui/package.json": '{"name": "ui", "devDependencies": {"@sveltejs/kit": "2.5.0", "svelte": "4.2.0"}}',
    "kitui/src/lib/client.ts": '''
export async function call(path: string) {
  const got = await fetch(path); // NO
  return got.json();
}
''',
    "kitui/src/routes/+page.ts": '''
import { call } from '../lib/client';

export const load = ({ url }) => call('/api/list' + url.search);
''',
    "kitapp/package.json": '{"name": "app", "devDependencies": {"@sveltejs/kit": "2.5.0", "svelte": "4.2.0"}}',
    "kitapp/src/routes/preview/+server.ts": '''
import { look } from '../../lib/look';

export async function GET({ url }) {
  return new Response(await look(url.searchParams.get('at')));
}
''',
    "kitapp/src/lib/look.ts": '''
export async function look(at: string) {
  const got = await fetch(at); // IN SSRF
  return got.text();
}
''',
    # 서버에서 그리는 화면 틀: 'use client' 를 적은 파일은 브라우저에서 돈다
    "nextc/package.json": '{"name": "next-app", "dependencies": {"next": "15.0.0", "react": "19.0.0"}}',
    "nextc/app/report/actions.ts": '''
'use server';
import { build } from '../../lib/build';

export async function report(form: FormData) {
  return build(String(form.get('name')));
}
''',
    "nextc/lib/build.ts": '''
import { execSync } from 'node:child_process';

export function build(name: string) {
  return execSync('make-report ' + name).toString(); // IN CMDI
}
''',
    "nextc/app/panel.tsx": '''
'use client';
export function panel(url: string) {
  return fetch(url); // NO
}
''',
}


def main() -> int:
    td = tmpdir.make("ca_role_")
    want = {}
    for p, text in CODE.items():
        f = td / "src" / p
        f.parent.mkdir(parents=True, exist_ok=True)
        text = text.lstrip("\n")
        f.write_text(text, encoding="utf-8", newline="\n")
        repo, _, file = p.partition("/")
        for i, ln in enumerate(text.split("\n"), 1):
            if m := re.search(r"// (NO|IN (\w+))$", ln):
                want[(repo, file, i)] = m.group(2) or ""
    analyze(td / "src", td / "out", workers=1)
    got = {}
    for c in json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8")) + json.loads((td / "out" / "candidates_low.json").read_text(encoding="utf-8")):
        if c["type"] == "INJECTION" and c.get("cat") in ("CMDI", "SSRF", "SQLI", "PATH"):
            for x in (c, *(c.get("also") or [])):
                got.setdefault((c["repo"], x.get("file") or c["file"], x["line"]), set()).add(c["cat"])
    bad = [f"  틀림 {k}: 기대 {w or '없음'} 결과 {sorted(got.get(k, ()))}" for k, w in want.items() if (w not in got.get(k, ()) if w else got.get(k))]
    print("\n".join(bad))
    print(f"[role] 화면과 서버가 섞인 저장소 {len({k[0] for k in want})}개, 자리 {len(want)}곳 가운데 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
