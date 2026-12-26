"""객체를 만드는 곳과 생성자를 잇는다: new Job(q) · Job(q) · Job.new(q) · super(q) · : base(q) · : this(q, 1)

호출 그래프에는 넣지 않는다. 만들기만 하는 줄까지 '부른다' 로 치면 모든 기능이 자료를 다루는 것으로 보인다. 값이 어디서 왔는지 따라갈 때만 쓴다.
"""
from __future__ import annotations

from collections import defaultdict

BORN = {"python": "__init__", "javascript": "constructor", "typescript": "constructor", "tsx": "constructor", "php": "__construct", "ruby": "initialize", "swift": "init"}
_UP, _SAME = ("super", "base"), ("this",)


def is_born(fn: dict) -> bool:
    """생성자인가. 자바는 클래스와 이름이 같고, 코틀린의 둘째 생성자는 init 으로 적어 둔다"""
    return bool(fn.get("cls")) and (fn["name"] in ("<init>", BORN.get(fn["lang"])) or fn["name"] == fn["cls"] and fn["lang"] in ("java", "php") or fn["name"] == "init" and fn["lang"] == "kotlin")


class Made:
    def __init__(self, g):
        self.g, self.by, self.memo = g, None, {}

    def _class_of(self, fn: dict) -> dict | None:
        return next((c for c in self.g.classes.get((fn["repo"], fn["cls"])) or () if fn["id"] in c["methods"]), None)

    def ctors(self, c: dict) -> list:
        return [f for m in c["methods"] if (f := self.g.funcs.get(m)) and is_born(f)]

    def _index(self) -> dict:
        """클래스 이름 → 만드는 호출의 번호들"""
        g, by = self.g, defaultdict(list)
        names = {n for _r, n in g.classes}
        for i, c in enumerate(g.calls):
            nm = c["name"].split(".")[-1].split("\\")[-1]
            fn = g.funcs.get(c["caller"]) or {}
            if nm in _UP + _SAME and not c["recv"].strip() and is_born(fn):
                own = self._class_of(fn)
                for b in (own["bases"] if nm in _UP else [own["name"]]) if own else ():
                    by[b.split(".")[-1]].append(i)
            elif nm in names and (c["kind"] == "new" or fn.get("lang") in ("python", "kotlin", "swift") and c["kind"] == "call"):
                by[nm].append(i)
        return by

    def _heirs(self, c: dict, seen: set) -> list:
        """생성자를 따로 적지 않고 이 클래스를 물려받은 것들"""
        out = []
        for x in self.g.implementers.get(c["name"]) or ():
            if id(x) not in seen and x["repo"] == c["repo"] and not self.ctors(x):
                seen.add(id(x))
                out += [x, *self._heirs(x, seen)]
        return out

    def callers(self, fid: str) -> list:
        """이 생성자로 객체를 만드는 곳들 (호출 그래프의 간선과 같은 꼴)"""
        if fid not in self.memo:
            fn = self.g.funcs[fid]
            self.memo[fid] = self._callers(fn) if is_born(fn) else []
        return self.memo[fid]

    def _callers(self, fn: dict) -> list:
        g, c = self.g, self._class_of(fn)
        if c is None:
            return []
        if self.by is None:
            self.by = self._index()
        kin = {id(x): x for x in (c, *self._heirs(c, {id(c)}))}
        argc = sorted({len(f["params"]) for f in self.ctors(c)})
        out, seen = [], set()
        for x in kin.values():
            for i in self.by.get(x["name"], ()):
                call = g.calls[i]
                nm, who = call["name"].split(".")[-1].split("\\")[-1], g.funcs[call["caller"]]
                if i in seen or who["id"] == fn["id"]:
                    continue
                if nm in _UP + _SAME:
                    own = self._class_of(who)
                    ok = own is not None and (own is x if nm in _SAME else any(p is c for p in g._chain_of(own)[1:]))
                else:
                    ok = any(id(k) in kin for k in g.resolver.resolve_type(nm, who)) or self._dotted(call, who, x)
                n = len(call["args"])
                if ok and len(argc) > 1:                     # 생성자가 여럿이면 받는 수가 맞는 것
                    ok = len(fn["params"]) == (n if n in argc else min((a for a in argc if a > n), default=argc[-1]))
                if ok:
                    seen.add(i)
                    out.append({"type": "call", "src": who["id"], "dst": fn["id"], "call_idx": i, "file": who["file"], "line": call["line"], "code": call["code"],
                                "confidence": "high", "reason": f"{x['name']} 객체를 만들 때 부른다", "how": "constructor"})
        return out

    def _dotted(self, call: dict, who: dict, c: dict) -> bool:
        """jobs.Job(q) · new jobs.Job(q): 가져온 모듈의 클래스"""
        at = call["recv"].strip().removeprefix("new").strip() or ".".join(call["name"].split(".")[:-1])
        if not at or who["lang"] not in ("python", "javascript", "typescript", "tsx") or not at.replace(".", "").isidentifier():
            return False
        imp = (self.g.resolver.file_scope(who).get("imports") or {}).get(at.split(".")[0])
        mod = (imp or {}).get("mod") or at
        return any((r, f) == (c["repo"], c["file"]) for m in {mod, mod + "." + (imp or {}).get("name", ""), mod.rstrip(".") + "." + at} for r, f in self.g.resolver.resolve_module(who, m.strip(".") if m.strip(".") else m))
