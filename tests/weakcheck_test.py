"""있지만 뚫리는 검사(weakcheck)와, 화살표 함수가 잡아 쓴 바깥 인자의 추적.
규칙마다 취약한 모양은 잡고, 고친 모양은 잡지 않아야 한다.

  python tests/weakcheck_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer.code.weakcheck import scan  # noqa: E402

# (이름, 언어, 코드, 기대 규칙 또는 None)
CASES = [
    ("preg !== false", "php", "return preg_match('/^[a-z]+$/', $id) !== false;", "php-preg-match-not-false"),
    ("preg === 1", "php", "return preg_match('/^[a-z]+$/', $id) === 1;", None),
    ("preg != false (0 도 거름)", "php", "return preg_match('/^[a-z]+$/', $id) != false;", None),
    ("패턴 확인 관용구", "php", "if (preg_match($pattern, '') !== false) {", None),
    ("phar 대소문자", "php", "if (strpos($p, 'phar://') === 0) {", "php-phar-case-sensitive"),
    ("phar stripos", "php", "if (stripos($p, 'phar://') === 0) {", None),
    ("loopback 앞부분", "python", "return uri.startswith(\n    ('https://', 'http://localhost:')\n)", "loopback-url-prefix"),
    ("loopback go", "go", 'return strings.HasPrefix(origin, "http://localhost:")', "loopback-url-prefix"),
    ("loopback 슬래시까지", "python", "return uri.startswith('http://localhost/')", None),
    ("IP 검사", "go", "return ip.IsLoopback() ||\n ip.IsPrivate() ||\n ip.IsLinkLocalUnicast()", "ip-guard-no-transition"),
    ("IP 검사 + NAT64", "go", '// 64:ff9b::/96\nreturn nat.Contains(ip) || ip.IsLoopback() ||\n ip.IsPrivate() ||\n ip.IsLinkLocalUnicast()', None),
    ("비밀값 없음 → 통과", "php", "if (!$webhookSecret) {\n    return json_decode($body);\n}", "unset-secret-skips-verify"),
    ("비밀값 없음 → 거부", "php", "if (!$webhookSecret) {\n    throw new Exception('x');\n}\nreturn json_decode($body);", None),
    ("비밀값 없음 → False", "python", "if not secret:\n    return False\nreturn json.loads(body)", None),
    ("MCP HTTP", "js", "const t = new StreamableHTTPServerTransport({});\napp.listen(port);", "mcp-http-no-origin-check"),
    ("MCP HTTP + allowedHosts", "js", "const t = new StreamableHTTPServerTransport({ allowedHosts: h });\napp.listen(port);", None),
    ("자료로 import", "python", 'name = data["module"]\nm = importlib.import_module(name)\nreturn getattr(m, "f")', "py-import-from-data"),
    ("허용 목록 뒤 import", "python", 'name = data["module"]\nif name not in ALLOWED:\n    raise ValueError\nm = importlib.import_module(name)\nreturn getattr(m, "f")', None),
    ("kubeconfig", "go", "cfg, err := clientcmd.RESTConfigFromKubeConfig(data)", "kubeconfig-exec-provider"),
    ("kubeconfig + 비움", "go", "cfg, err := clientcmd.RESTConfigFromKubeConfig(data)\ncfg.ExecProvider = nil", None),
    ("Link 따라감", "go", 'link := resp.Header.Get("Link") // next', "link-header-follow"),
    ("Link + 호스트 비교", "go", 'link := resp.Header.Get("Link") // next\nif u.Hostname() != base.Hostname() {', None),
    ("rehypeRaw", "js", "<Markdown rehypePlugins={[rehypeRaw]}>", "markdown-raw-html"),
    ("rehypeRaw + sanitize", "js", "<Markdown rehypePlugins={[rehypeRaw, rehypeSanitize]}>", None),
    ("mermaid loose", "js", "mermaid.initialize({\n  securityLevel: 'loose',\n})", "mermaid-loose"),
    ("mermaid strict", "js", "mermaid.initialize({\n  securityLevel: 'strict',\n})", None),
    ("주석", "php", "// return preg_match('/a/', $id) !== false;", None),
]

INDEX = '''import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { handle } from "./h.js";
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  return handle(name, args);
});
'''
HANDLER = '''export async function handle(toolName: string, args: any) {
  return ctx.run({ toolName }, () => inner(toolName, args));
}
async function inner(toolName: string, args: any) {
  const res = await fetch(args.url, { redirect: "follow" });
  return res.text();
}
export async function fixed(toolName: string) {
  const where = "https://example.com/a";
  return ctx.run({ toolName }, () => get2(where));
}
async function get2(u: string) {
  return fetch(u);
}
'''


def main() -> int:
    bad = 0
    for name, lang, code, want in CASES:
        got = {x[1] for x in scan(lang, code.split("\n"))}
        ok = got == ({want} if want else set())
        bad += not ok
        print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" — 기대 {want}, 실제 {got}"))
    with tempfile.TemporaryDirectory() as d:
        r = Path(d) / "in" / "app" / "src"
        r.mkdir(parents=True)
        (r.parent / "package.json").write_text('{"name":"app","dependencies":{"@modelcontextprotocol/sdk":"1"}}', encoding="utf-8")
        (r / "index.ts").write_text(INDEX, encoding="utf-8")
        (r / "h.ts").write_text(HANDLER, encoding="utf-8")
        (r / "Session.php").write_text("<?php\nfunction ok($id) {\n  return preg_match('/^[a-z]+$/', $id) !== false;\n}\n", encoding="utf-8")
        (r / "wh.py").write_text('def add(client, name):\n    q = f"INSERT INTO t VALUES (\'{name}\')"\n    client.execute_statement(statement=q, warehouse_id=1)\n\n\n'
                                 'def fixed(client, name):\n    client.execute_statement(statement="INSERT INTO t VALUES (:n)", parameters=[name])\n', encoding="utf-8")
        out = Path(d) / "out"
        p = subprocess.run([sys.executable, "cli.py", "analyze", str(r.parent.parent), "--out", str(out), "--workers", "1"],
                           cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           env={**__import__("os").environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
        if p.returncode:
            print(p.stdout[-800:], p.stderr[-800:])
            return 1
        got = {(c["cat"], c["file"], c["line"]) for c in json.loads((out / "candidates.json").read_text(encoding="utf-8"))}
        for name, ok in (("화살표 함수가 잡아 쓴 바깥 인자 → fetch", ("SSRF", "src/h.ts", 5) in got),
                         ("화살표 함수로 상수만 넘기면 후보 아님", ("SSRF", "src/h.ts", 13) not in got),
                         ("관리형 DB API 에 조립한 SQL", ("SQLI", "src/wh.py", 3) in got),
                         ("매개변수로 넘기면 후보 아님", ("SQLI", "src/wh.py", 7) not in got),
                         ("약한 검사가 분석 결과에 나온다", ("TRUST", "src/Session.php", 3) in got)):
            bad += not ok
            print(("ok   " if ok else "FAIL ") + name)
        if bad:
            print(sorted(got))
    print("실패", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
