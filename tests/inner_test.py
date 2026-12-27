"""안쪽 주소로 요청을 보내지 못하게 막는 확인에서 무엇이 빠졌는지 맞게 적는가 (analyzer/code/inner.py · guards 의 inner).

  · 빠진 갈래(메타데이터 주소 · 사설 대역의 일부 · 0.0.0.0 · IPv6 로 감싼 꼴 …)를 그대로 적는지 저장소마다 견준다
  · 요청한 쪽의 주소를 보는 자리 · 믿는 프록시 목록 · 개발 화면인지 보는 자리에는 나오지 않는다
  · 빠진 것이 NAT64 · 6to4 로 감싼 꼴뿐이면 참고 목록(candidates_low.json)에만 둔다

  python tests/inner_test.py [저장소,…]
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
from inner_samples import SRC, WANT  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")


def main() -> int:
    pick, td = sys.argv[1].split(",") if len(sys.argv) > 1 else list(SRC), Path(tmpdir.make("ca_inner_"))
    for repo in pick:
        for f, text in SRC[repo].items():
            p = td / "src" / repo / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "2"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    if r.returncode or "Traceback" in r.stdout + r.stderr or "실패해" in r.stdout:
        print(r.stdout[-2000:], r.stderr[-2000:])
        return 1
    got, low = {}, set()
    for name in ("candidates.json", "candidates_low.json"):
        for c in json.loads((td / "out" / name).read_text(encoding="utf-8")):
            if c["type"] == "GUARD" and c["facts"].get("rule") == "inner":
                got.setdefault((c["repo"], c["file"]), []).append(set(c["facts"]["gaps"]))
                if "low" in name:
                    low.add(c["repo"])
    want, bad = {(r, f): g for r in pick for f, g in WANT.get(r, {}).items()}, []
    for k in sorted(set(got) | set(want)):
        if k not in got:
            bad.append(f"{k} 놓침 {sorted(want[k])}")
        elif k not in want:
            bad.append(f"{k} 헛것 {[sorted(g) for g in got[k]]}")
        elif got[k] != [want[k]]:
            bad.append(f"{k} 더 적음 {[sorted(g - want[k]) for g in got[k]]} · 덜 적음 {[sorted(want[k] - g) for g in got[k]]}")
        elif (want[k] <= {"wrap", "link6"}) != (k[0] in low):
            bad.append(f"{k} 의 목록이 다르다: {'참고 목록' if k[0] in low else '후보'} 에 있다")
    for b in bad:
        print("FAIL", b)
    print(f"inner_test: 저장소 {len(pick)}개(빠진 대역이 있는 것 {len(want)}개), 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
