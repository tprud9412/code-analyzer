"""외부 입력이 확인되지 않은(source_confirmed=False) 약한 sink 규칙의 비중을 센다."""
import collections
import json
import sys

WEAK = ("py-reflect", "py-path-probe", "py-pathlib-probe")
f = json.loads(open(sys.argv[1], encoding="utf-8").read())
tot = len(f)
by = collections.Counter()
nosrc = collections.Counter()
for x in f:
    r = (x.get("sink") or {}).get("rule")
    by[r] += 1
    if not x.get("source_confirmed"):
        nosrc[r] += 1
print(f"findings 전체 {tot}건")
s_all = s_nosrc = 0
for r in WEAK:
    print(f"  {r:20} {by.get(r, 0):6}건 중 외부입력 미확인 {nosrc.get(r, 0):6}건")
    s_all += by.get(r, 0)
    s_nosrc += nosrc.get(r, 0)
print(f"  합계                  {s_all:6}건 중 미확인 {s_nosrc:6}건 "
      f"→ require_source 적용 시 전체의 {100 * s_nosrc / max(tot, 1):.1f}% 감소 예상")
print("\n외부입력 미확인 비중이 큰 다른 규칙 (상위 10):")
for r, n in nosrc.most_common(12):
    if r in WEAK:
        continue
    print(f"  {r:24} {n:6} / {by.get(r, 0):6} ({100 * n / max(by.get(r, 1), 1):.0f}%)")
