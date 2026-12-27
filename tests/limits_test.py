"""있지만 헛도는 요청 횟수 제한을 가려내는가 (analyzer/code/limits.py · guards 의 quota).

  · 셀지 말지 · 누구로 셀지를 보내는 쪽이 정하는 자리와, 틀린 시도를 세지 않는 자리는 까닭과 함께 나온다
  · 주소 · 설치 방식 · 로그인한 사람 · 서버가 가진 열쇠로 정하는 것과 접속 주소로 세는 것에는 나오지 않는다
  · 빼고 보내면 맞혀 볼 것이 없는 제한(!req.body.code → 세지 않는다)에도 나오지 않는다

  python tests/limits_test.py [레포,…]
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
from limits_samples import SRC  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")


def main() -> int:
    pick = sys.argv[1].split(",") if len(sys.argv) > 1 else list(SRC)
    td, marks = tmpdir.make("ca_limits_"), {}
    for repo in pick:
        for f, text in SRC[repo].items():
            p = td / "src" / repo / f
            p.parent.mkdir(parents=True, exist_ok=True)
            lines = []
            for no, l in enumerate(text.split("\n"), 1):
                for m in ("//= ", "#= "):
                    if m in l:
                        l, _, what = l.partition(m)
                        marks[(repo, f, no)] = what.strip()
                        l = l.rstrip()
                        break
                lines.append(l)
            p.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "2"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    if r.returncode or any(w in r.stdout + r.stderr for w in ("Traceback", "실패해", "건너뜀")):
        print(r.stdout[-2000:], r.stderr[-2000:])
        return 1
    rows = [c for n in ("candidates.json", "candidates_low.json") for c in json.loads((td / "out" / n).read_text(encoding="utf-8"))]
    got = {(c["repo"], c["file"], c["line"]): c for c in rows if (c.get("facts") or {}).get("rule") == "quota"}
    bad = [f"놓침 {k[0]}/{k[1]}:{k[2]} ({marks[k]})" for k in sorted(marks) if k not in got]
    bad += [f"틀림 {k[0]}/{k[1]}:{k[2]} {got[k]['title']} ({got[k]['facts'].get('how')})" for k in sorted(got) if k not in marks]
    bad += [f"까닭이 다름 {k[0]}/{k[1]}:{k[2]} {got[k]['facts'].get('how')} (맞는 것 {marks[k]})" for k in sorted(marks) if k in got and got[k]["facts"].get("how") != marks[k]]
    bad += [f"주소를 잇지 못함 {k[0]}/{k[1]}:{k[2]}" for k in sorted(got) if k in marks and k[0] not in ("gateway", "rails", "flask") and not (got[k].get("entry") or {}).get("path")]
    for b in bad:
        print("  ", b)
    print(f"limits_test: 헛도는 제한 {len(marks)}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
