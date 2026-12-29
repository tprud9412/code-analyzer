"""정규식을 돌리기 전에 '맞으려면 꼭 있어야 하는 낱말' 로 고르는 일이 결과를 바꾸지 않는가. 낱말을 잘못 뽑으면 맞을 줄을 건너뛰어 후보가 조용히 빠진다.

  규칙마다 맞는 글을 지어내어, 정규식이 맞는 글에는 그 낱말이 반드시 있는지 본다 (템플릿 규칙 모두 · 거부 문구)
  대소문자를 가리지 않는 정규식이 i 로 보는 글자(İ ı ſ K …)를 fold 도 같은 글자로 보는지 모든 글자로 본다

  python tests/words_test.py
"""
from __future__ import annotations

import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer.code import templates
from analyzer.code.logic import DENY_RE
from analyzer.code.words import _sre, fold, may, needed

sys.stdout.reconfigure(encoding="utf-8")
# 정규식 → 뽑아야 하는 낱말. 파이썬은 갈래의 같은 머리를 앞으로 뺀다: eval|exec → e(?:val|xec)
PLAIN = [(r"abc|abd", {"ab"}), (r"(?i)Forbid\w+", {"forbid"}), (r"x?y*", set()), (r"eval\s*\(|exec", {"val", "xec"}), (r"(?:ab){2}c", {"ab"}), (r"[Pp]assword", {"password"}), (r"a[bc]d", {"a"}), (r"(?=secret)\w+", {"secret"}), (r"(?!secret)\w+", set()), (r"(?:key)?=", {"="})]
ODD = "İıſKÅé한 "


def rules() -> list:
    """템플릿 모듈이 쓰는 정규식 모두와 거부 문구"""
    out, st, seen = [DENY_RE], [v for k, v in vars(templates).items() if not k.startswith("__")], set()
    while st:
        x = st.pop()
        if isinstance(x, re.Pattern):
            out.append(x)
        elif isinstance(x, (list, tuple, set, frozenset, dict)) and id(x) not in seen:
            seen.add(id(x))
            st += [*x, *x.values()] if isinstance(x, dict) else list(x)
    return list(dict.fromkeys(p for p in out if isinstance(p.pattern, str)))


def text(seq, rnd: random.Random, groups: dict, loose: bool) -> str:
    """이 정규식에 맞을 법한 글 하나"""
    out = []
    for op, av in seq:
        op = str(op)
        if op == "LITERAL":
            c = chr(av)
            out.append(rnd.choice((c.lower(), c.upper(), c)) if loose else c)
        elif op == "NOT_LITERAL":
            out.append("q" if av != ord("q") else "z")
        elif op == "ANY":
            out.append(rnd.choice("a_ 1(" + ODD))
        elif op == "IN":
            out.append(one(av, rnd))
        elif op == "BRANCH":
            out.append(text(rnd.choice(av[1]), rnd, groups, loose))
        elif op == "SUBPATTERN":
            s = text(av[-1], rnd, groups, loose)
            groups[av[0]] = s
            out.append(s)
        elif op == "ATOMIC_GROUP" or op == "ASSERT" and av[0] > 0:
            out.append(text(av if op == "ATOMIC_GROUP" else av[1], rnd, groups, loose))
        elif op.endswith("_REPEAT"):
            low, high, sub = av
            out += [text(sub, rnd, groups, loose) for _ in range(rnd.randint(low, max(low, min(int(high), low + 2))))]
        elif op == "GROUPREF":
            out.append(groups.get(av, ""))
    return "".join(out)


def one(av, rnd: random.Random) -> str:
    """[…] 에 드는 글자 하나"""
    no, ways = str(av[0][0]) == "NEGATE", []
    for op, v in av:
        op = str(op)
        ways += [chr(v)] if op == "LITERAL" else [chr(v[0]), chr(v[1])] if op == "RANGE" else {"CATEGORY_DIGIT": ["7"], "CATEGORY_SPACE": [" "], "CATEGORY_WORD": ["w", "_"]}.get(str(v), ["-"]) if op == "CATEGORY" else []
    if not no:
        return rnd.choice(ways)
    return rnd.choice([c for c in "aZ9 .-;/" if c not in ways] or ["~"])


def main() -> int:
    bad, rnd, tried, hit, skips = [], random.Random(7), 0, 0, 0
    for pat, want in PLAIN:
        if set(needed(re.compile(pat))) != want:
            bad.append(f"{pat}: 낱말 {needed(re.compile(pat))}, 있어야 할 것 {want}")
    rxs = rules()
    for rx in rxs:
        tree, loose, got = _sre.parse(rx.pattern, rx.flags), bool(rx.flags & re.I), 0
        skips += bool(needed(rx))
        for _ in range(120):
            s = text(tree, rnd, {}, loose)
            if loose and rnd.random() < .3:                  # 정규식이 같은 글자로 보는 다른 글자로 바꿔 본다
                s = s.translate({ord("i"): rnd.choice("ıİi"), ord("s"): rnd.choice("ſs"), ord("k"): rnd.choice("Kk")})
            tried += 1
            if rx.search(s):
                got += 1
                if not may(rx, fold(s)):
                    bad.append(f"맞는 글을 건너뛴다: {rx.pattern[:80]!r} ← {s[:80]!r}, 낱말 {needed(rx)[:6]}")
                    break
        hit += got
    if len(rxs) < 300 or hit < tried * .5 or skips < len(rxs) * .9:
        bad.append(f"시험이 비었다: 정규식 {len(rxs)}개 · 지어낸 글 {tried} · 맞은 글 {hit} · 낱말을 뽑은 정규식 {skips}")
    every = "".join(map(chr, [*range(1, 0xD800), *range(0xE000, 0x20000)]))
    for c in "abcdefghijklmnopqrstuvwxyz":
        for m in re.finditer(c, every, re.I):
            if fold(m.group()) != c:
                bad.append(f"fold({m.group()!r} U+{ord(m.group()):04X}) = {fold(m.group())!r}, 정규식은 {c!r} 로 본다")
    print("\n".join(bad) or f"통과: 정규식 {len(rxs)}개 (낱말이 있는 것 {skips}) · 맞는 글 {hit:,}개에서 건너뛴 것 0")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
