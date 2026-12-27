"""받은 토큰이 우리 앱에 준 것인지 보지 않는 자리를 가려내는가 (analyzer/code/issued.py · guards 의 aud).

  · 앱이 보낸 소셜 토큰으로 로그인시키는 자리, 받는 쪽을 보지 않는 서명 확인, 토큰의 기록에 있는 '어느 서비스용' 칸을 보지 않는 자리
  · 서버가 코드로 직접 받아 온 토큰 · 앱 번호를 견주는 자리 · 우리가 서명한 토큰에는 나오지 않는다

  python tests/issued_test.py [레포,…]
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
from issued_samples import SRC  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")


def main() -> int:
    pick = sys.argv[1].split(",") if len(sys.argv) > 1 else list(SRC)
    td, want = tmpdir.make("ca_issued_"), {}
    for repo in pick:
        for f, text in SRC[repo].items():
            p, lines = td / "src" / repo / f, []
            for n, line in enumerate(text.split("\n"), 1):
                for mark in (" //= ", " #= "):
                    if mark in line:
                        line, _, kind = line.partition(mark)
                        want[(repo, f, n)] = kind.strip()
                lines.append(line.rstrip() if (repo, f, n) in want else line)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "2"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    if r.returncode or "Traceback" in r.stdout + r.stderr or "실패해" in r.stdout:
        print(r.stdout[-2000:], r.stderr[-2000:])
        return 1
    got = {}
    for c in json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8")):
        if c["type"] == "GUARD" and c["facts"].get("rule") == "aud":
            t = c["title"]
            got[(c["repo"], c["file"], c["line"])] = "link" if "연결한다" in t else "swap" + "?" * (c["priority"] != "P1") if "로그인시킨다" in t else "field" if "어느 서비스용" in t else "free"
    bad = [f"{k} {w} 가 나와야 하는데 {got.get(k, '없음')}" for k, w in sorted(want.items()) if got.get(k) != w] + [f"헛것 {k} {v}" for k, v in sorted(got.items()) if k not in want]
    for b in bad:
        print("FAIL", b)
    print(f"issued_test: 나와야 할 자리 {len(want)}곳(저장소 {len(pick)}개), 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
