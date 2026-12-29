"""정규식이 맞으려면 글에 꼭 있어야 하는 낱말. 저장소의 모든 줄에 정규식을 돌리기 전에 그 낱말이 있는 파일만 고른다: 맞을 수 없는 곳만 건너뛰므로 결과는 같다."""
from __future__ import annotations

import functools

try:
    from re import _parser as _sre
except ImportError:                      # 파이썬 3.10
    import sre_parse as _sre


def fold(s: str) -> str:
    """대소문자를 가리지 않는 정규식이 같다고 보는 글자는 같은 글자로"""
    return s.lower() if s.isascii() else s.replace("İ", "i").casefold().replace("ı", "i")


def _must(seq) -> tuple:
    """정규식의 한 줄기 → 맞으려면 있어야 하는 낱말들(그 가운데 하나). 정할 수 없으면 ()"""
    best, run = (), ""
    for op, av in [*seq, ("", None)]:
        op, got = str(op), ()
        if op == "IN" and all(str(k) == "LITERAL" for k, _v in av) and len({chr(v).lower() for _k, v in av}) == 1:              # [Pp]
            op, av = "LITERAL", av[0][1]
        if op == "LITERAL" and av < 128:
            run += chr(av).lower()
            continue
        if op == "BRANCH":
            ways = [_must(p) for p in av[1]]
            got = tuple(dict.fromkeys(w for ws in ways for w in ws)) if all(ways) else ()
        elif op in ("SUBPATTERN", "ASSERT"):
            got = _must(av[-1])
        elif op == "ATOMIC_GROUP":
            got = _must(av)
        elif op.endswith("_REPEAT") and av[0]:
            got = _must(av[2])
        best = max(best, (run,) if run else (), got, key=lambda ws: (min(map(len, ws), default=0), -len(ws)))
        run = ""
    return best


@functools.lru_cache(maxsize=None)
def needed(rx) -> tuple:
    """이 정규식이 맞는 글에 꼭 들어 있는 낱말들 (그 가운데 하나, fold 한 꼴). 정할 수 없으면 ()"""
    try:
        return _must(_sre.parse(rx.pattern, rx.flags))
    except Exception:  # noqa: BLE001 - 파이썬 안쪽의 모양이 바뀌어도 규칙은 그대로 돈다
        return ()


def may(rx, low: str) -> bool:
    """fold 한 글에서 rx 가 맞을 수 있는가"""
    ws = needed(rx)
    return not ws or any(w in low for w in ws)
