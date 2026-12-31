"""보낸 번호가 여럿일 때, 그 가운데 하나만 자기 것이어도 지나가는 확인.

  const own = await prisma.note.findMany({ where: { id: { in: ids }, authorId: me } });
  if (own.length === 0) throw new NotFound();                          하나라도 있으면 지나간다
  await prisma.note.updateMany({ where: { id: { in: ids } }, … });     보낸 번호 모두를 바꾼다

찾은 수를 보낸 수와 견주거나(own.length !== ids.length), 빠진 번호를 가려내거나(ids.filter((id) => !mine.has(id))), 찾은 것만 바꾸면 괜찮다.
찾은 것과 보낸 번호를 함께 쓰는 식이 하나라도 있으면 말하지 않는다: 무엇을 하는지 모르면 그대로 둔다."""
from __future__ import annotations

from .anon import _CALL, _IF, _LAMBDA, _MEMBER, _NAME
from .keys import _words
from .whose import _MANY, FOUND, SOME, _leafs

_SIZES = frozenset(("length", "size", "count", "len", "empty", "any", "exists", "exist", "rows", "affected", "is", "not", "none", "null", "nil", "undefined", "present", "blank", "sizeof", "first", "async",
                    "doesnt", "collection", "utils", "zero", "positive", "number", "int", "row"))
_STOPS = ("abort", "throw", "assert", "invariant", "ensure", "require", "check")
_NOTES = frozenset(("log", "logger", "logging", "console", "audit", "metrics", "slog"))


def oneof(la, picked: list, rows: list) -> list:
    """picked: 요청이 보낸 번호만으로 고르는 자리들, rows: 이 기능에서 주인을 확인하는 줄들 [(파일, 줄)] → 하나만 자기 것이어도 지나가는 확인들"""
    many = {r["name"] for r in picked if _many(r["name"])}
    out, left = [], set(rows)
    for f, view in list(la.keys.eyes.items()) if many and rows else ():
        b, fn = view.body, view.fn
        for val, held, asks in _finds(b, view) if b is not None else ():
            ids = _from(view, b, val) & many
            a, z = val.start_point[0] + 1, val.end_point[0] + 1
            after = {r["name"] for r in picked if (r["line"] > z if r["fid"] == f else r["op"] == "write")} & ids
            lines = _only_any(view, b, val, held, asks, ids) if after else ()
            if lines:
                left -= {(fn["file"], no) for no in (*range(_top(b, val), z + 1), *lines)}
                out.append({"repo": fn["repo"], "file": fn["file"], "line": a, "code": " ".join(b.t(val).split())[:200], "top": 0, "end": 0, "past": True, "why": f"{', '.join(sorted(after))}{SOME}"})
    return out if not left else []                           # 다른 확인이 또 있으면 이것만으로 열렸다고 하지 않는다


def _many(nm: str) -> bool:
    w = _words(nm)
    return bool(w) and w[-1] in _MANY


def _names(b, n) -> dict:
    return {b.t(x).lstrip("$@&"): x for x in _leafs(n) if x.type in _NAME}


def _from(view, b, n) -> set:
    """이 식에 든 요청의 번호들. 그 번호로 찾아 온 것이면 찾은 번호"""
    return {y for x in _names(b, n).values() for y in _gives(view, x)}


def _gives(view, x) -> set:
    """이 이름과, 이 이름에서 꺼낸 칸이 담은 요청의 번호들: ids · body.Ids · dto.getIds()"""
    out = set()
    for _ in range(4):
        if isinstance(v := view.of(x), frozenset):
            out |= {y.lstrip(FOUND) for y in v}
        if x.parent is None or x.parent.type not in _MEMBER | _CALL or x.parent.start_byte != x.start_byte:
            break
        x = x.parent
    return out


def _finds(b, view):
    """로그인한 사람을 넣어 찾은 것들 → (찾는 식, 담은 이름들, 조건 안에서 바로 물었으면 그 조건)"""
    for p in b.puts:
        if not p.pair and p.val is not None and any(n.type in _CALL for n in (p.val, *p.val.named_children)) and view.me(b.t(p.val)):
            yield p.val, _plain(p.to), None
    stack = [b.node]
    while stack:                                             # if ((await Note.countDocuments({ _id: { $in: ids }, owner: me })) === 0) return res.sendStatus(404)
        n = stack.pop()
        stack += n.named_children
        cond = b.split(n)[0] if n.type in _IF else None
        c = _call_in(cond) if cond is not None and view.me(b.t(cond)) else None
        if c is not None:
            yield c, set(), cond


def _call_in(n):
    """조건에 바로 적은 부르기 하나: (await Note.exists({ … })) · !(await …) · count(…) === 0"""
    while n is not None and n.type not in _CALL:
        kids = [k for k in n.named_children if any(x.type in _NAME for x in _leafs(k))]
        n = kids[0] if len(kids) == 1 else None
    return n


def _plain(to: str) -> set:
    return {w for x in to.strip("[]{}() ").split(",") if (w := x.split(":")[-1].strip().lstrip("$@&")).isidentifier() and w != "_" and not w.lower().endswith("err")}


def _top(b, n) -> int:
    """그 식이 든 문장이 시작하는 줄"""
    while n.parent is not None and n.parent.id != b.node.id and "block" not in n.parent.type and "body" not in n.parent.type:
        n = n.parent
    return n.start_point[0] + 1


def _only_any(view, b, val, held: set, asks, ids: set) -> set:
    """찾은 것이 있는지만 묻고 보낸 번호와는 한 번도 견주지 않는가 → 그것을 묻는 줄들"""
    if asks is not None:
        rest = {w for x, n in _names(b, asks).items() if not val.start_byte <= n.start_byte < val.end_byte for w in _words(x)} - _SIZES
        return {asks.start_point[0] + 1} if not rest and _zero(b, asks, val) else set()
    for _ in range(2):                                       # const mine = new Set(own.map((n) => n.id))
        held = held | {w for q in b.puts if not q.pair and q.val is not None and q.val.start_byte > val.end_byte and held & set(_names(b, q.val)) for w in _plain(q.to)}
    sent = {x for x, n in _names(b, b.node).items() if x not in held and _gives(view, n) & ids}

    def both(n) -> bool:
        got = set(_names(b, n))
        return n.start_byte > val.end_byte and bool(got & held) and bool(got & sent)
    for c in b.calls:                                        # ids.every((id) => mine.has(id)) · difference(ids, own)
        wide = any(n.type in _LAMBDA for n in c.nodes) and not set(_words(c.recv)) & {w for x in held | sent for w in _words(x)}          # prisma.$transaction(async (tx) => { … }) 안의 것은 하나씩 본다
        if both(c.node) and not wide and not view._reply(c) and not _NOTES & set(_words(c.recv)):
            return set()
    if any(both(c.node) for c in b.cmps) or any(both(q.val) for q in b.puts if not q.pair and q.val is not None and q.val.type not in _LAMBDA) or any(
            box is not None and set(_names(b, box)) & (held | sent) and both(box.parent) for _nm, box in b.turns):
        return set()
    lines, stack = set(), [b.node]
    while stack:
        n = stack.pop()
        stack += n.named_children
        cond = b.split(n)[0] if n.type in _IF and n.start_byte > val.end_byte else None
        if cond is not None and _bare(b, cond, held):
            lines.add(cond.start_point[0] + 1)
    return lines | {c.line for c in b.calls if c.node.start_byte > val.end_byte and c.nodes and c.name.lower().startswith(_STOPS) and _bare(b, c.nodes[0], held)}


def _bare(b, cond, held: set) -> bool:
    """찾은 것이 있는지만 묻는 조건인가: own.length === 0 · !own.length · count($own) == 0 · not own"""
    names = _names(b, cond)
    return bool(set(names) & held) and not {w for x in names if x not in held for w in _words(x)} - _SIZES and _zero(b, cond)


def _zero(b, cond, inner=None) -> bool:
    """0 이나 1 과만 견주는가"""
    return all(b.t(x) in ("0", "1") for x in _leafs(cond) if b.t(x)[:1].isdigit() and not (inner is not None and inner.start_byte <= x.start_byte < inner.end_byte))
