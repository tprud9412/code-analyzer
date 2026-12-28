"""모바일 앱의 결함을 잡고, 같은 일을 바르게 하는 코드는 지나치는가 (analyzer/code/mobile.py · origins.py).

표본(mobile_samples.py)은 풀어낸 앱(jadx 자바 · 되돌린 스위프트)과 소스 저장소(코틀린 · 스위프트)의 두 꼴이다.
  // HIT 규칙   그 함수에서 그 규칙이 나와야 한다           // OK   그 함수에서 모바일 후보가 하나도 나오면 안 된다

  python tests/mobile_test.py [저장소 조각]
"""
import contextlib
import io
import json
import re
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402
from mobile_samples import SRC  # noqa: E402

from analyzer.code import gsnap, run  # noqa: E402
from analyzer.code.mobile import Mobile  # noqa: E402


def main() -> int:
    pick, td, want = sys.argv[1] if len(sys.argv) > 1 else "", tmpdir.make("ca_mobile_"), {}
    for repo, files in SRC.items():
        for rel, text in files.items() if pick in repo else ():
            p = td / "src" / repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            for no, line in enumerate(text.split("\n"), 1):
                if m := re.search(r"// (?:HIT ([\w-]+)|OK)$", line):
                    want[(repo, rel, no)] = m[1] or ""
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
        g = gsnap.load(td / "out", None)
    bad = [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만"))]
    got, rules, stray = {}, set(), []
    rows = [c for f in ("candidates.json", "candidates_low.json") for c in json.loads((td / "out" / f).read_text(encoding="utf-8"))]
    for c in rows:
        if c["type"] != "MOBILE":
            continue
        rules.add(c["facts"]["rule"])
        fn = min((f for f in g.funcs_in_file(c["repo"], c["file"]) if f["line"] <= c["line"] <= f["end_line"] and f["name"] != "<file>"), key=lambda f: f["end_line"] - f["line"], default=None)
        k = (c["repo"], c["file"], c["line"]) if (c["repo"], c["file"], c["line"]) in want else next((k for k in want if fn and k[:2] == (c["repo"], c["file"]) and fn["line"] <= k[2] <= min(fn["end_line"], fn["line"] + 3)), None)
        got.setdefault(k, []).append(c["facts"]["rule"])
        if k is None:
            stray.append(f"표시가 없는 자리의 후보 {c['repo']}/{c['file']}:{c['line']} {c['facts']['rule']} {c['title']}")
    for k, rule in want.items():
        have = got.get(k, [])
        if rule and rule not in have or not rule and have:
            bad.append(f"{'놓침' if rule else '헛후보'} {k[0]}/{k[1]}:{k[2]} {rule} {have or ''}")
    if not pick and (never := set(Mobile.CWE) - rules):
        bad.append(f"한 번도 나오지 않은 규칙: {sorted(never)}")
    # 옛 규칙이 같은 자리를 또 적지 않는다
    old = {"android-prefs-secret", "java-hardcoded-key", "java-static-iv", "android-biometric-no-crypto", "swift-defaults-secret", "swift-trust-all", "android-handler-proceed", "android-log-secret"}
    bad += [f"겹침 {c['repo']}/{c['file']}:{c['line']} {c['facts']['rule']}" for c in rows if (c.get("facts") or {}).get("rule") in old and any(x["type"] == "MOBILE" and (x["repo"], x["file"], x["line"]) == (c["repo"], c["file"], c["line"]) for x in rows)]
    for x in bad + stray:
        print(x)
    n = sum(1 for r in want.values() if r)
    print(f"결함 {n}곳 · 바른 코드 {len(want) - n}곳, 틀린 것 {len(bad) + len(stray)}")
    return 1 if bad or stray else 0


if __name__ == "__main__":
    sys.exit(main())
