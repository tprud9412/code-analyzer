"""끝난 벤치의 결과 폴더 가운데 이제 쓰지 않는 것을 보여 준다. 지우려면 --do

  python bench/tidy.py                      무엇이 얼마나 자리를 차지하는지만 본다
  python bench/tidy.py --keep d101,d110 --do

벤치 스크립트가 만든 이름(sc_d125_real4 · c3_d101_pre · w3t_parts/d125)만 본다. 묶음마다 가장 새 판과 --keep 에 적은 판은 남긴다."""
import argparse, os, re, shutil, sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
MADE = re.compile(r"^(sc|c\d|w3t|w3h|ait|aih)_(d\d+)_(\w+)$")


def size(d: Path) -> int:
    return sum(os.path.getsize(os.path.join(r, f)) for r, _d, fs in os.walk(d) for f in fs)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(os.environ.get("CA_BENCH", "H:/ca-bench"), "bench_out"))
    ap.add_argument("--keep", default="d101,d104,d110", help="남길 판 (기준선)")
    ap.add_argument("--do", action="store_true", help="실제로 지운다. 되돌릴 수 없다")
    a = ap.parse_args()
    top, keep, sets = Path(a.out), set(a.keep.split(",")), {}
    for d in sorted(top.iterdir()) if top.is_dir() else ():
        if not d.is_dir():
            continue
        if m := MADE.match(d.name):
            sets.setdefault(m[1], {}).setdefault(m[2], []).append(d)
        elif d.name.endswith("_parts"):
            for t in d.iterdir():
                if t.is_dir() and re.fullmatch(r"d\d+", t.name):
                    sets.setdefault(d.name, {}).setdefault(t.name, []).append(t)
    old, total = [], 0
    for name, tags in sorted(sets.items()):
        newest = max(tags, key=lambda t: int(t[1:]))
        for t, ds in sorted(tags.items()):
            if t != newest and t not in keep:
                old += ds
    for d in old:
        n = size(d)
        total += n
        print(f"{n / 1e6:9.1f} MB  {d}")
        if a.do:
            shutil.rmtree(d)
    print(f"{'지움' if a.do else '지울 수 있음'}: {len(old)}개 폴더, {total / 1e9:.2f} GB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
