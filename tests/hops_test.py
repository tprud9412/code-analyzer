"""주소를 확인한 뒤 옮겨 가라는 답을 저절로 따라가는 자리를 짚는가 (analyzer/code/hops.py · guards 의 hop).

  · 도구마다 기본으로 따라가는지가 다르다: requests · axios · fetch · net/http 는 따라가고, httpx · cURL 은 켜야 따라간다
  · 끄는 설정 · 옮겨 갈 때마다 다시 보는 장치가 있으면 나오지 않는다. 서버가 글에 적혀 있거나 확인한 값이 아닌 것으로 보내면 나오지 않는다
  · 확인과 보내기가 다른 함수에 있어도 값이 이어지면 잇는다

  python tests/hops_test.py [저장소,…]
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
from hops_samples import SRC  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")


def main() -> int:
    pick, td, want = sys.argv[1].split(",") if len(sys.argv) > 1 else list(SRC), Path(tmpdir.make("ca_hops_")), {}
    for repo in pick:
        for f, text in SRC[repo].items():
            p = td / "src" / repo / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            for i, line in enumerate(text.split("\n"), 1):
                if "= hop" in line and line.rstrip().endswith(("#= hop", "//= hop", "//= hop?", "#= hop?")):
                    want[(repo, f, i)] = "P3" if line.rstrip().endswith("?") else "P2"
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "2"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    if r.returncode or "Traceback" in r.stdout + r.stderr or "실패해" in r.stdout:
        print(r.stdout[-2000:], r.stderr[-2000:])
        return 1
    got = {(c["repo"], c["file"], c["line"]): c["priority"] for c in json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8")) if c["type"] == "GUARD" and c["facts"].get("rule") == "hop"}
    bad = [f"놓침 {k}" for k in sorted(set(want) - set(got))] + [f"헛것 {k}" for k in sorted(set(got) - set(want))] + [f"{k} 는 {want[k]} 여야 하는데 {got[k]}" for k in sorted(set(want) & set(got)) if want[k] != got[k]]
    for b in bad:
        print("FAIL", b)
    print(f"hops_test: 저장소 {len(pick)}개, 나와야 할 자리 {len(want)}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
