"""확인한 뒤 따로 바꾸는 자리와 막아 둔 자리를 가르는가 (analyzer/code/races.py · stores.py).

  if (c.used < c.max) { c.used++; save(c) }              RACE  나란히 온 요청이 모두 확인을 지나간다
  UPDATE … SET used = used + 1 WHERE used < max          CALM  바뀐 줄 수를 본다
  SELECT … FOR UPDATE 로 읽은 뒤 확인                    CALM  잠근 다음 읽는다. 읽은 뒤에 잠그면 RACE 다
  주문 줄만 잠그고 지갑의 잔액을 확인                    RACE  주문 번호를 바꾸면 서로 기다리지 않는다
  await token.transfer(to, n); used.add(nonce)           RACE  보내는 동안 같은 논스가 또 지나간다

표시(// RACE 이름 · # CALM 이름)는 함수의 줄에 있다. RACE 는 보이는 목록에 후보가 하나는 있어야 하고, CALM 은 하나도 없어야 한다.

  python tests/races_test.py [저장소 조각]
"""
import contextlib
import io
import json
import re
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402
from races_samples import SRC  # noqa: E402

from analyzer.code import gsnap, run  # noqa: E402

RULES = {"limit", "once", "state", "lost", "torn"}


def main() -> int:
    pick, td, want = sys.argv[1] if len(sys.argv) > 1 else "", tmpdir.make("ca_races_"), {}
    for repo, files in SRC.items():
        for rel, text in files.items() if pick in repo else ():
            p = td / "src" / repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            for no, line in enumerate(text.split("\n"), 1):
                if m := re.search(r"(?://|#) (RACE|CALM) (\w+)", line):
                    want[(repo, rel, no)] = m[1], m[2]
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
        g = gsnap.load(td / "out", None)
    bad = [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만"))]
    got, rules = {}, set()
    for c in json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8")):
        facts = c.get("facts") or {}
        if not (c["cat"] == "RACE" and facts.get("rule") in RULES or c["cat"] == "ABUSE" and facts.get("abuse") == "dup"):
            continue
        rules.add(facts.get("rule") or "dup")
        inside = [fn for fn in g.funcs_in_file(c["repo"], c["file"]) if fn["line"] <= c["line"] <= fn["end_line"]]
        for fn in [fn for fn in inside if fn["name"] != "<file>"] or inside:
            for k in want:
                if k[:2] == (c["repo"], c["file"]) and fn["line"] <= k[2] <= min(fn["end_line"], fn["line"] + 3):
                    got.setdefault(k, []).append((c["priority"], c["line"], c["title"].split("—")[-1].strip()))
    for k, (w, name) in want.items():
        if bool(got.get(k)) != (w == "RACE"):
            bad.append(f"{'놓침' if w == 'RACE' else '헛후보'} {k[0]}/{k[1]}:{k[2]} {name} {got.get(k, '')}")
    if not pick and rules != RULES | {"dup"}:
        bad.append(f"한 번도 나오지 않은 규칙: {sorted((RULES | {'dup'}) - rules)}")
    for x in bad:
        print("틀림", x)
    n = sum(w == "RACE" for w, _ in want.values())
    print(f"경쟁 조건: 끼어들 수 있는 자리 {n}곳 · 막아 둔 자리 {len(want) - n}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
