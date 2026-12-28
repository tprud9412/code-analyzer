"""라우트에 적은 처리 함수의 이름이 어느 함수인지 정한다.

admin/BoatController.index 와 api/BoatController.index 처럼 이름이 같은 처리 함수는 흔하다. 이름만 보고 이으면 관리자 주소의 로그인 확인이
공개 주소에도 걸린 것으로 보이거나, 취약점이 엉뚱한 주소에 붙는다. 그래서 라우트를 적은 파일이 가져온 것(import · use · 패키지)과 네임스페이스를 따라간다."""
from __future__ import annotations

from .imported import FOLLOW, required


class Handlers:
    def __init__(self, g):
        self.g, self.res = g, g.resolver

    def find(self, r: dict) -> tuple[list, list]:
        """라우트 → ([함수], [클래스]). 확실하지 않으면 둘 다 비어 있다"""
        text, top = (r.get("handler") or "").strip(), self.g.funcs.get(self.g.file_scope.get((r["repo"], r["file"])) or "")
        lang = top["lang"] if top else ""
        if lang == "go" and "wraps" in r:
            return self._go(r), []
        if not text or not top:
            return [], []
        if lang in FOLLOW:
            return self._script(top, self._inside(r), text)
        if lang == "php":
            return self._methods(self._php(r, top, text), r.get("handler_ref") or "")
        if lang == "ruby":
            return self._methods(self._ruby(r["repo"], text), r.get("handler_ref") or "")
        return self._csharp(r, text) if lang == "csharp" else ([], [])

    def _go(self, r: dict) -> list:
        """감싼 것을 안에서부터 풀어 일하는 함수를 찾는다: auth(h.List) 는 h.List, auth(boat.List(svc)) 는 boat.List 가 돌려준 함수다. 그 바깥은 미들웨어다"""
        wraps, at = r["wraps"], self.g.funcs[r["at"]]
        for n, text in enumerate([r["handler"], *reversed(wraps)]):
            got = self.res.golang.handler(at, text, n > 0) if text else []
            if got is None:
                break
            if got:
                r["middlewares"] = r["middlewares"] + wraps[:len(wraps) - n]
                return got[:1]
        r["middlewares"] = r["middlewares"] + wraps
        return []

    def _inside(self, r: dict) -> dict | None:
        """이 라우트를 등록하는 줄이 든 함수 (가장 안쪽)"""
        got = [f for f in self.g.funcs_in_file(r["repo"], r["file"]) if f["kind"] not in ("file", "anon") and f["line"] <= r["line"] <= f.get("end_line", 0)]
        return min(got, key=lambda f: f["end_line"] - f["line"]) if got else None

    def _csharp(self, r: dict, text: str) -> tuple[list, list]:
        """List(같은 클래스의 메서드 · 이 파일의 지역 함수) · BoatEndpoints.List · handler.List(변수의 타입)"""
        at, (head, _dot, name) = self.g.funcs[r["at"]], text.rpartition(".")
        if not head:
            for c in (self.res.own_class(at) or [])[:1]:
                got, _c = self._methods([c], name)
                if got:
                    return got, []
            return [f for f in self.g.file_funcs.get((r["repo"], r["file"], name), []) if not self.g.funcs[f]["cls"]][:1], []
        cls = self.res.resolve_type(head.split(".")[-1], at) or (self.res.var_classes(head, at)[0] if head.isidentifier() else [])
        return self._methods(cls[:1], name)

    def _methods(self, classes: list, name: str) -> tuple[list, list]:
        """클래스(부모까지)의 그 메서드. 하나로 정해졌을 때만"""
        if len(classes) != 1:
            return [], []
        for c in self.res._chain(classes[0]):
            got = self.res._own_methods(c, name)
            if got:
                return got[:1], classes
        return [], classes

    # ------------------------------------------------------------ 파이썬 · 자바스크립트
    def _script(self, top: dict, at: dict | None, text: str) -> tuple[list, list]:
        """views.index · tide.views.Berth · ctl.open.list · require('./boat').list"""
        follow, g = self.res.imported, self.g
        if text.startswith("require("):
            imp = required(text)
            return follow.func(top, imp), [t[1] for t in follow.imported(top, imp) if t[0] == "cls"]
        segs = text.replace("?.", ".").split(".")
        if not all(s.replace("$", "_").isidentifier() for s in segs):
            return [], []
        name = segs[-1]
        if segs[0] in ("this", "self", "cls"):               # this.list · this.ctl.remove
            things = [("cls", c) for c in self.res.own_class(at) or []] if at and len(segs) > 1 else []
            for s in segs[1:-1]:
                things = follow.step(things, s)
            return follow.member(things, name)[:1], []
        if len(segs) == 1:
            own = [f for f in g.file_funcs.get((top["repo"], top["file"], name), []) if not g.funcs[f]["cls"]]
            imp = (top.get("imports") or {}).get(name)
            got = own[:1] if len(own) == 1 or not at else [f for f in own if at["line"] <= g.funcs[f]["line"] <= at["end_line"]][:1] or own[:1]
            mods = [imp] if imp and imp.get("mod") else [{"mod": m, "name": name} for m in top.get("export_all") or []]           # from .views import *
            return got or next((x for m in mods if (x := follow.func(top, m))), [])[:1], [t[1] for t in follow.named(top, name) if t[0] == "cls"][:1]
        things = follow.receiver(at, segs[:-1]) if at else []
        if not things:
            things = follow.named(top, segs[0])
            for s in segs[1:-1]:
                things = follow.step(things, s)
        ids = follow.member(things, name)
        free = [f for f in ids if not g.funcs[f]["cls"]]
        return (free if free and things and things[0][0] == "mod" else ids)[:1], [t[1] for t in follow.step(things, name) if t[0] == "cls"][:1]

    # ------------------------------------------------------------ PHP
    def _php(self, r: dict, top: dict, text: str) -> list:
        """AdminBoat · Admin\\BoatController · \\App\\Http\\Controllers\\Api\\BoatController · 'Api\\BoatController'(문자열은 기본 네임스페이스에서 센다)"""
        segs, full = text.strip("\\").split("\\"), text.startswith("\\")
        imp = (top.get("imports") or {}).get(segs[0]) or {}
        if imp.get("fqcn") and not full and not r.get("quoted"):
            segs, full = [*imp["fqcn"].strip("\\").split("\\"), *segs[1:]], True
        if r.get("quoted") and r.get("space"):               # Route::namespace('Admin')->group(…) 안의 'BoatController@index'
            segs = [*r["space"].strip("\\").split("\\"), *segs]
        same = [c for c in self.g.classes_by_name.get(segs[-1], []) if c["file"].endswith((".php", ".inc"))]
        same = [c for c in same if c["repo"] == r["repo"]] or same
        names = [(c, [*filter(None, (c.get("package") or "").split("\\")), c["name"]]) for c in same]
        if full:
            return self.res.closest([c for c, n in names if n == segs], top, once=True)[:1]
        tails = [(c, n) for c, n in names if n[-len(segs):] == segs]
        least = min((len(n) for _c, n in tails), default=0)  # 'BoatController' 는 하위 폴더의 것이 아니라 기본 네임스페이스에 바로 있는 것이다
        hit = [c for c, n in tails if len(n) == least]
        return hit if len(hit) == 1 else []

    # ------------------------------------------------------------ 레일즈
    def _ruby(self, repo: str, path: str) -> list:
        """admin/boats → Admin::BoatsController"""
        segs = ["".join(w[:1].upper() + w[1:] for w in s.split("_")) for s in path.strip("/").split("/")]
        want = "::".join(segs) + "Controller"
        same = [c for c in self.g.classes_by_name.get(segs[-1] + "Controller", []) if c["repo"] == repo and c["file"].endswith(".rb")]
        return [c for c in same if (c.get("fqn") or c["name"]).lower() == want.lower()][:1]
