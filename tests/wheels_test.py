"""내부망(오프라인) 설치 점검: requirements.txt 의 모든 패키지가 vendor/wheels 에 플랫폼별로 들어 있는지 파일 이름으로 확인한다.
네트워크·pip 을 쓰지 않는다. 패키지를 requirements.txt 에 추가하고 wheel 을 안 넣으면 내부망 설치가 통째로 실패하므로 커밋 전에 돌린다.

  python tests/wheels_test.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = ("310", "311", "312", "313", "314")
PLATFORMS = {"Windows x64": ("win_amd64",), "macOS arm64": ("arm64", "universal2"), "macOS Intel": ("macosx", "x86_64"),
             "Linux x86_64": ("manylinux", "x86_64")}


def _name(req: str) -> str:
    for sep in (">", "<", "=", "~", "!", "[", ";", " "):
        req = req.split(sep)[0]
    return req.strip().lower().replace("_", "-")


def _covers(tags: str, plat: str, py: str) -> bool:
    pytag, abi, platform = tags.split("-", 2)
    if platform == "any":
        return True
    want = PLATFORMS[plat]
    ok_plat = (want[0] in platform) if len(want) == 1 or plat == "macOS arm64" and any(w in platform for w in want) else \
        all(w in platform for w in want) or (plat == "macOS Intel" and "universal2" in platform)
    if plat == "macOS arm64":
        ok_plat = "macosx" in platform and any(w in platform for w in want)
    if not ok_plat:
        return False
    if abi == "abi3":                                  # cp39-abi3 → 3.9 이상 전부
        return int(pytag[2:]) <= int(py)
    return pytag == "cp" + py


def main() -> int:
    wheels: dict = {}
    for w in (ROOT / "vendor" / "wheels").glob("*.whl"):
        parts = w.name[:-4].split("-")
        wheels.setdefault(parts[0].lower().replace("_", "-"), []).append("-".join(parts[2:]))
    reqs = [_name(l) for l in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    bad = []
    for r in reqs:
        for plat in PLATFORMS:
            miss = [py for py in PY if not any(_covers(t, plat, py) for t in wheels.get(r, []))]
            if miss:
                bad.append(f"{r}: {plat} Python {', '.join('3.' + m[1:] for m in miss)}")
    for dep in ("certifi", "charset-normalizer", "idna", "urllib3"):      # requests 가 끌고 오는 패키지
        if dep not in wheels:
            bad.append(f"{dep}: requests 의 의존 패키지가 없다")
    if bad:
        print("FAIL vendor/wheels 에 없는 wheel:\n  " + "\n  ".join(bad))
        return 1
    print(f"OK 오프라인 설치용 wheel (패키지 {len(reqs)}개 × 플랫폼 {len(PLATFORMS)}개 × Python 3.10~3.14)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
