"""표준입력 JSON-RPC 서버 (MCP stdio 등, Go): 한 줄씩 읽어 JSON 으로 풀고 요청을 넘겨 부르는 루프.
요청을 받는 함수가 진입점이고, 요청 인자가 파일 경로로 가면 후보다. 같은 모양이라도 표준입력이 아닌 파일을 읽는 루프,
JSON 으로 푼 값을 넘기지 않는 호출은 진입점이 아니다. 인가(AUTHZ) 후보는 붙지 않는다.

  python tests/stdio_rpc_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = {
    "go.mod": "module demo\n\ngo 1.22\n",
    "server.go": '''package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
)

type request struct {
	Method string         `json:"method"`
	Params map[string]any `json:"params"`
}

type server struct {
	stdin io.Reader
}

func (s *server) run() {
	scanner := bufio.NewScanner(s.stdin)
	for scanner.Scan() {
		var req request
		if err := json.Unmarshal([]byte(scanner.Text()), &req); err != nil {
			continue
		}
		s.handleRequest(&req)
		s.logLine("got one")
	}
}

func (s *server) handleRequest(req *request) {
	if req.Method == "download" {
		s.download(req.Params)
	}
}

func (s *server) download(args map[string]any) {
	dest, _ := args["dest"].(string)
	f, _ := os.Create(dest)
	f.Close()
}

func (s *server) logLine(msg string) {
	f, _ := os.Create("/var/log/demo.log")
	f.WriteString(msg)
	f.Close()
}

func main() {
	s := &server{stdin: os.Stdin}
	s.run()
}
''',
    "batch.go": '''package main

import (
	"bufio"
	"encoding/json"
	"os"
)

type job struct {
	Out string `json:"out"`
}

func replay(path string) {
	fh, _ := os.Open("/etc/demo/jobs.jsonl")
	scanner := bufio.NewScanner(fh)
	for scanner.Scan() {
		var j job
		if err := json.Unmarshal([]byte(scanner.Text()), &j); err != nil {
			continue
		}
		writeJob(&j)
	}
}

func writeJob(j *job) {
	f, _ := os.Create(j.Out)
	f.Close()
}
''',
}


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        for rel, text in FILES.items():
            p = Path(td) / "src" / "grp" / "app" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        out = Path(td) / "out"
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                            "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not (out / "candidates.json").exists():
            print("FAIL 분석 실패:", r.stdout[-400:], r.stderr[-400:])
            return 1
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    got = sorted((c["file"].split("/")[-1], c.get("fn")) for c in cands if c.get("cat") == "PATH")
    want = [("server.go", "server.download")]
    authz = [c for c in cands if c.get("type") == "AUTHZ"]
    if got != want or authz:
        print(f"FAIL 표준입력 JSON-RPC: PATH {want} 이어야 한다 → {got}; 인가 후보 {len(authz)}개 (0 이어야 한다)")
        return 1
    print("OK 표준입력 JSON-RPC 진입점 (잡을 것 1, 상수 경로·파일을 읽는 루프 2는 제외, 인가 후보 없음)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
