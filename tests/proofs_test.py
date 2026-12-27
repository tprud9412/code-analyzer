"""요청이 보낸 값이 서버의 비밀과 같아야 지나가는 자리를 바르게 읽는가 (analyzer/code/proofs.py · guards 의 omit).

  · 값을 보냈을 때만 맞는지 보는 자리는 후보로 나온다: 아예 빼고 보내면 지나간다
  · 빼도 틀려도 거절하는 자리에는 나오지 않고, 그 주소는 인가 후보에서도 빠진다 (열쇠를 아는 사람만 본다)
  · 비슷해 보이지만 맞는 것에는 나오지 않는다: 방에 암호가 있을 때만 묻기 · 먼저 고쳤는지 보는 번호 · 열쇠 아니면 로그인 · 로그인은 해도 되고 안 해도 되는 화면

  python tests/proofs_test.py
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
import marked  # noqa: E402
import tmpdir  # noqa: E402
from proofs_samples import SRC  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")


def main() -> int:
    td = tmpdir.make("ca_proofs_")
    marks, held = {}, {}
    for repo, files in SRC.items():
        for f, text in files.items():
            p = td / "src" / repo / f
            p.parent.mkdir(parents=True, exist_ok=True)
            lines = []
            for no, l in enumerate(text.split("\n"), 1):
                for m in ("//= ", "#= "):
                    if m in l:
                        l, _, what = l.partition(m)
                        (marks if what.strip() == "omit" else held)[(repo, f, no)] = what.strip()
                        l = l.rstrip()
                        break
                lines.append(l)
            p.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "2"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    if r.returncode:
        print(r.stdout[-2000:], r.stderr[-2000:])
        return 1
    bad = []
    rows = [c for n in ("candidates.json", "candidates_low.json") for c in json.loads((td / "out" / n).read_text(encoding="utf-8"))]
    got = {(c["repo"], c["file"], c["line"]): c for c in rows if (c.get("facts") or {}).get("rule") == "omit"}
    for k in sorted(marks):
        if k not in got:
            bad.append(f"놓침 {k[0]}/{k[1]}:{k[2]}")
    for k in sorted(got):
        if k not in marks:
            bad.append(f"틀림 {k[0]}/{k[1]}:{k[2]} {got[k]['title']}")
    shown = {(c["repo"], c["file"], c["line"]) for c in rows if c["type"] == "AUTHZ" and c["priority"] != "P3"}
    for repo, f, no in sorted(held):
        if hit := [x for x in shown if x[:2] == (repo, f) and abs(x[2] - no) <= 1]:
            bad.append(f"열쇠로 막힌 주소에 인가 후보가 나온다 {repo}/{f}:{no} {hit}")
    for b in bad:
        print("FAIL", b)
    print(f"proofs_test {'OK' if not bad else 'FAIL'} (값을 빼면 지나가는 자리 {len(marks)}곳, 열쇠로 막힌 주소 {len(held)}곳)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
