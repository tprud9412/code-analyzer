"""여러 값을 한 묶음에 담아 넘길 때 칸마다 무엇이 들었는지 읽는다.

  orders.cancel(new CancelOrder(orderId, member.getId()))        만드는 차례가 곧 칸의 차례다 (자바 · 코틀린 · C# · PHP · TS)
  mediator.Send(new RenamePermit { Id = id, HolderId = Me })     칸의 이름을 적어 만든다
  CancelOrder.builder().orderId(id).memberId(me.getId()).build()
  CancelOrder.of(orderId, member.getId()) · request.toCommand(orderId, member.getId())          만들어 돌려주는 함수를 거친다
  DropNote(note_id=note_id, owner_id=user.id)                    파이썬
  q.GetOwnPlot(ctx, db.GetOwnPlotParams{ID: id, Holder: me})     Go

묶음을 한 덩어리로 보면 로그인한 사람의 값이 하나만 들어 있어도 번호까지 그 사람의 것으로 여긴다. 그러면 받는 쪽이 번호만 보고 일해도 조용하다."""
from __future__ import annotations

from .keys import _built, _name, _split, _struct
from .reqread import closing

_MADE = ("constructor", "__init__", "__construct", "initialize", "<init>")
_MAKES = ("of", "from", "to", "as", "create", "make", "build", "new")          # 묶음을 만들어 돌려주는 함수의 이름


class Parcels:
    def __init__(self, la):
        self.la, self.g = la, la.g
        self._said, self._slots, self._named = {}, {}, {}

    def of(self, fn: dict, text: str, deep: int = 0) -> list:
        """묶음을 만드는 글 → [(칸, 적은 값)]. 적은 값이 ""이면 무엇이 드는지 모르는 칸이다. 묶음이 아니면 빈 목록"""
        t = text.strip().rstrip(";").removeprefix("await ").strip()
        if not t or t[-1] not in ")}" or t[0] in "{[(\"'`!" or len(t) > 3000:
            return []
        k = (fn["id"], t)
        if k not in self._said:
            self._said[k] = []                               # 서로를 부르는 것
            self._said[k] = self._read(fn, t, deep)
        return self._said[k]

    def _read(self, fn: dict, t: str, deep: int) -> list:
        lang = fn["lang"]
        if lang == "go":
            return _struct(t)
        if "uilder()" in t:
            return [(k, v) for k, v in _built(t) or () if v and k.isidentifier() and k != "build"]
        new = t.startswith("new ")
        t = t[4:].lstrip() if new else t
        i = next((j for j, ch in enumerate(t) if ch in "({"), -1)
        head = t[:i].strip() if i > 0 else ""
        name = head.partition("<")[0].strip().replace("::", ".").replace("->", ".").replace("\\", ".")
        if not name or not name.lstrip("$").replace(".", "").replace("_", "").isalnum() or t[i] == "{" and not (new and lang == "csharp"):
            return []
        e = closing(t, i)
        args, more = (_split(t[i:e + 1]) if t[i] == "(" else []), t[i:] if t[i] == "{" else t[e + 1:].strip()
        if more and not (lang == "csharp" and more[0] == "{" and closing(more, 0) == len(more) - 1):          # 만든 것에 다시 무엇을 부른다
            return []
        last = name.rpartition(".")[2]
        if new or lang in ("python", "kotlin") and last[:1].isupper() and name == last:
            got = self._put(self.slots(fn["repo"], last, len(args)), args, lang)
            return got + [(k.strip(), v.strip()) for x in _split(more) for k, sep, v in [x.partition("=")] if sep and k.strip().isidentifier()] if more else got
        return self._through(fn, name, args) if deep < 3 and last.lower().startswith(_MAKES) else []

    def slots(self, repo: str, name: str, n: int = 0) -> list:
        """그 클래스를 만들 때 적는 차례대로의 칸들"""
        k = (repo, name, n)
        if k not in self._slots:
            c = self.g._class(repo, name)
            fields = list(c.get("fields") or ()) if c is not None else []
            made = [f for m in c["methods"] if (f := self.g.funcs.get(m)) and (f["name"] in _MADE or f["name"] == c["name"]) and len(f.get("params") or ()) >= n] if c is not None else []
            if made:
                f = min(made, key=lambda f: len(f["params"]))
                kept = {(a.get("text") or "").strip().lstrip("$"): v.removeprefix("this.").removeprefix("self.") for v, lst in (f.get("assigns") or {}).items() if v.startswith(("this.", "self.")) or v in fields for a in lst}
                said = {_low(x): x for x in fields}
                fields = [kept.get(p) or said.get(_low(p), p) for p in map(_name, f["params"])]
            self._slots[k] = fields if len(fields) >= n else []
        return self._slots[k]

    @staticmethod
    def _put(names: list, args: list, lang: str) -> list:
        """적은 차례와 이름으로 칸을 채운다"""
        out, by = [], {_low(x): x for x in names}
        for j, a in enumerate(args):
            k, sep, v = a.partition("=" if lang in ("python", "kotlin") else ":")
            if sep and k.strip().isidentifier() and v[:1] not in ("=", ":"):          # holderId: Me · owner_id=user.id
                out.append((by.get(_low(k.strip()), k.strip()), v.strip()))
            elif j < len(names):
                out.append((names[j], a.strip()))
            else:
                return []
        return out

    def _through(self, fn: dict, name: str, args: list) -> list:
        """만들어 돌려주기만 하는 함수를 거친 것. 자료를 찾는 함수면 아니다"""
        g, (recv, _dot, nm) = self.g, name.rpartition(".")
        if fn["id"] not in self._named:                      # 부르기가 수천 개인 함수도 있어 이름으로 한 번만 묶는다
            box = self._named[fn["id"]] = {}
            for c in g._calls_by_caller.get(fn["id"], ()):
                box.setdefault((c["name"].rpartition(".")[2], len(c["args"])), []).append(c)
        by = g.fwd_by_call(fn["id"])
        to = {e["dst"] for c in self._named[fn["id"]].get((nm, len(args)), ())[:20] for e in by.get(self.la.nos.of(c), ()) if e["type"] == "call"}
        f = g.funcs.get(next(iter(to))) if len(to) == 1 else None
        gives = [(a.get("text") or "").strip() for a in (f.get("assigns") or {}).get("<return>") or ()] if f is not None and f["id"] != fn["id"] else []
        if len(gives) != 1 or self.la.data_calls(f["id"]):
            return []
        put, own = dict(zip(map(_name, f.get("params") or ()), args)), {x for c in g.resolver.own_class(f)[:1] for x in c.get("fields") or ()}
        return [(k, _swap(v, put, recv, own)) for k, v in self.of(f, gives[0], 1)]


def _low(name: str) -> str:
    return name.lower().replace("_", "").lstrip("$")


def _swap(v: str, put: dict, recv: str, own: set) -> str:
    """만드는 함수 안의 이름을 부른 쪽이 넘긴 값으로 바꾼 글. 모르는 이름이 섞였으면 "" """
    out, i, n = [], 0, len(v)
    while i < n:
        j = i
        while j < n and (v[j].isalnum() or v[j] in "_$"):
            j += 1
        w = v[i:j].lstrip("$")
        if j == i:
            out.append(v[i])
            i += 1
            continue
        if not w or w[0].isdigit() or i and v[i - 1] in ".>:" or v[j:j + 1] == "(":          # 칸이나 메서드의 이름
            out.append(v[i:j])
        elif w in put:
            out.append(put[w])
        elif w == "this" and recv:
            out.append(recv)
        elif w in own and recv:
            out.append(f"{recv}.{w}")
        elif w not in ("null", "true", "false") and not w[:1].isupper():
            return ""
        else:
            out.append(v[i:j])
        i = j
    return "".join(out)
