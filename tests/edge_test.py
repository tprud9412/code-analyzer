"""정한 폴더 안인지를 경로의 앞글자만으로 가리는 확인을 찾는가 (analyzer/code/prefixes.py, guards.py 의 edge).

/data/app 으로 시작하는지만 보면 /data/app-old 도 지나간다. 끝에 구분자를 붙이거나 마디로 견주는 것 · 이름을 줄여 보이려고 견주는 것은 나오지 않아야 한다.
표본(edge_samples.py)은 이 시험을 위해 지어낸 것이다.

  python tests/edge_test.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import tmpdir
from edge_samples import SRC

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
MARK = re.compile(r"\s*(?://|#)= (edge)$")


def main() -> int:
    td, want, rejects = tmpdir.make("ca_edge_"), set(), 0
    for repo, files in SRC.items():
        for rel, text in files.items():
            p, lines = td / "src" / repo / rel, []
            for n, line in enumerate(text.split("\n"), 1):
                if m := MARK.search(line):
                    want.add((repo, rel, n))
                    line = line[:m.start()]
                rejects += not m and any(w in line.lower() for w in ("startswith(", "start_with?(", "hasprefix(", "starts_with(", "strpos(", "relative_to(", "commonpath("))
                lines.append(line)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("\n".join(lines), encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or any(w in r.stdout + r.stderr for w in ("Traceback", "건너뜀:", "번 실패해")):
        print(r.stdout[-1500:], r.stderr[-2500:])
        return 1
    rows = [c for f in ("candidates.json", "candidates_low.json") for c in json.loads((td / "o" / f).read_text(encoding="utf-8")) if c["type"] == "GUARD" and c["facts"]["rule"] == "edge"]
    got = {(c["repo"], c["file"], c["line"]) for c in rows}
    bad = [f"못 찾음 {k}" for k in sorted(want - got)] + [f"헛것 {k}" for k in sorted(got - want)]
    bad += [f"두 번 나옴 {k}" for k in sorted(got) if sum((c["repo"], c["file"], c["line"]) == k for c in rows) > 1]
    print("\n".join(bad))
    print(f"폴더 확인 표본 {len(SRC)}개 언어: 지나갈 수 있는 자리 {len(want)}곳 · 바르게 막는 자리 {rejects}곳, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
