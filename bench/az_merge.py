"""레포별로 따로 돌린 분석 출력(part)들을 채점기가 읽는 한 폴더로 합친다.

usage: python az_merge.py <parts 폴더> <합칠 폴더>

run_cve2.sh 는 메모리 때문에 레포(CVE) 하나씩 별도 프로세스로 분석해
`<parts>/<CVE>/candidates.json` 처럼 쪼개 둔다. eval_cve2.py 는 `<out>/candidates.json`,
`<out>/findings.json` 한 쌍만 읽으므로 리스트를 이어 붙이기만 하면 된다.
(후보에 repo='grp/<CVE>' 가 들어 있어 합쳐도 CVE 구분이 유지된다.)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

FILES = ("candidates.json", "findings.json")


def load_list(p: Path) -> list:
    try:
        v = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        if p.exists():
            print(f"  ! 읽기 실패 {p}: {e}", file=sys.stderr)
        return []
    return v if isinstance(v, list) else []


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    parts, out = Path(sys.argv[1]), Path(sys.argv[2])
    if not parts.is_dir():
        print(f"parts 폴더 없음: {parts}", file=sys.stderr)
        return 1
    out.mkdir(parents=True, exist_ok=True)
    dirs = sorted(d for d in parts.iterdir() if d.is_dir())
    for name in FILES:
        rows, have = [], 0
        for d in dirs:
            r = load_list(d / name)
            if r or (d / name).exists():
                have += 1
            rows.extend(r)
        (out / name).write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
        print(f"{name}: {len(rows)}건 ({have}/{len(dirs)} part)")
    missing = [d.name for d in dirs if not (d / "candidates.json").exists()]
    if missing:
        print(f"candidates.json 없는 part {len(missing)}개: {' '.join(missing[:20])}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
