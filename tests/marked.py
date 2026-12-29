"""표시를 단 표본을 분석해 표시대로 나왔는지 본다 (checks_test · reach_test 가 함께 쓴다).

  // RUN:유형 이름     밖에서 보낸 값이 닿는 줄이다. 그 유형으로 나와야 한다
  // NOT:유형 이름     닿지 않는 줄이다. 그 유형으로 나오면 안 된다
  // SOFT:유형 이름    나오되 빗금(/)만 막은 것이라는 설명이 붙어야 한다
"""
import contextlib
import io
import json
import re

import tmpdir
from analyzer.code import graph, run

SAME = {"LFI": "PATH", "GOTO": "REDIRECT"}


def lock():
    """읽을 때 같은 목록은 한 벌만 둔다(graph._Once). 하나를 바꾸면 상관없는 기록까지 바뀌므로, 바꾸려는 코드가 있으면 여기서 예외가 나게 한다"""
    def no(*_a, **_k):
        raise TypeError("여럿이 함께 쓰는 목록을 바꾸려 했다")
    shut = {t: type("Shut", (t,), {n: no for n in names.split()} | {"__reduce__": lambda s, t=t: (t, (t(s),))}) for t, names in (
        (list, "append extend insert remove pop clear sort reverse __setitem__ __delitem__ __iadd__ __imul__"),
        (dict, "update pop popitem clear setdefault __setitem__ __delitem__ __ior__"))}

    class Once(graph._Once):
        def setdefault(self, k, v):
            return super().setdefault(k, shut[type(v)](v) if type(v) in shut else v)
    graph._Once, graph._EMPTY_LIST = Once, shut[list]()


lock()


def check(src: dict, prefix: str, known: dict | None = None, also=None) -> tuple[list, dict, int]:
    """(틀린 것들, {표시 자리: (표시, 이름)}, 알면서 둔 것의 수). also(결과 폴더) → 같은 결과에서 더 찾은 틀린 것들"""
    td, want, known = tmpdir.make(prefix), {}, known or {}
    for repo, files in src.items():
        for file, text in files.items():
            p = td / "src" / repo / file
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            for no, line in enumerate(text.split("\n"), 1):
                if m := re.search(r"(?://|#) (RUN|NOT|SOFT):(\w+) (\w+)", line):
                    want[(repo, file, no, m[2])] = m[1], m[3]
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
    bad = [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만"))]
    bad += also(td / "out") if also else []
    got, half = set(), set()
    for x in json.loads((td / "out" / "findings.json").read_text(encoding="utf-8")):
        s = x["sink"]
        if x["verdict"] != "SANITIZED" and x["source_confirmed"]:
            k = s["repo"], s["file"], s["line"], SAME.get(s["cat"], s["cat"])
            got.add(k)
            if any(st.get("half") for st in x["paths"][0]["steps"]):
                half.add(k)
    left = 0
    for k, (w, name) in want.items():
        wrong = (k in got) != (w != "NOT") or w == "SOFT" and k not in half or w == "RUN" and k in half
        if (k[0], name) in known:
            left += wrong
            if not wrong:
                bad.append(f"이제 맞는다. KNOWN 에서 뺄 것: {k[0]} {name}")
        elif wrong:
            bad.append(f"{'헛후보' if k in got and w == 'NOT' else '놓침' if k not in got else '설명이 다르다'} {k[0]}/{k[1]}:{k[2]} {k[3]} {name}")
    return bad, want, left
