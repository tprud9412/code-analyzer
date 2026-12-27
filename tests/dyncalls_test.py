"""부를 함수 · 다룰 표를 요청이 이름으로 고르는 자리를 가려내는가 (analyzer/code/dyncalls.py).

  · 결제사 · 지갑 · 데이터베이스 · 서버의 모듈에서 고르면 무엇에서 고르는지와 함께 나온다
  · 처리할 것을 적어 둔 표에서 고르거나, 허용한 이름인지 먼저 보거나, 정해진 이름만 부르면 나오지 않는다

  python tests/dyncalls_test.py [레포,…]
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT)]
import tmpdir  # noqa: E402
from dyncalls_samples import SRC  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")
KIND = {"critical": "system", "high": "client", "medium": "own"}


def main() -> int:
    pick = sys.argv[1].split(",") if len(sys.argv) > 1 else list(SRC)
    td, want = tmpdir.make("ca_dyn_"), {}
    for repo in pick:
        for f, text in SRC[repo].items():
            p, lines = td / "src" / repo / f, []
            for n, line in enumerate(text.split("\n"), 1):
                for mark in (" //= ", " #= "):
                    if mark in line:
                        line, _, kind = line.partition(mark)
                        want[(repo, f, n)] = kind.strip()
                lines.append(line)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "2"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    if r.returncode or "Traceback" in r.stdout + r.stderr or "실패해" in r.stdout:
        print(r.stdout[-2000:], r.stderr[-2000:])
        return 1
    got = {}
    for c in json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8")):
        rule = str(c["facts"].get("rule"))
        if "-dyn-" in rule or rule.endswith("-node-method") or rule.startswith(("cs-reflect-", "cs-assembly-load", "go-reflect-method", "go-plugin-open")):
            kind = "reflect" if rule.startswith(("cs-", "go-reflect", "go-plugin")) else "store" if rule.endswith("-store") else "node" if rule.endswith("-node-method") else KIND.get(c["facts"].get("sev"), "?")
            for line in [c["line"], *(a["line"] for a in c.get("also") or () if a.get("rule") == rule)]:
                got[(c["repo"], c["file"], line)] = kind
    # 정해진 메서드만 부르는 자리(stripe[x].list())는 고를 수 있는 것이 적어 한 단계 낮다
    bad = [f"{k} {w} 가 나와야 하는데 {got.get(k, '없음')}" for k, w in sorted(want.items()) if got.get(k) != w and not (w == "client" and got.get(k) == "own" and "[" in SRC[k[0]][k[1]].split("\n")[k[2] - 1] and "].list(" in SRC[k[0]][k[1]].split("\n")[k[2] - 1])]
    bad += [f"헛것 {k} {v}" for k, v in sorted(got.items()) if k not in want]
    for b in bad:
        print("FAIL", b)
    print(f"dyncalls_test: 나와야 할 자리 {len(want)}곳(저장소 {len(pick)}개), 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
