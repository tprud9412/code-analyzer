"""다른 파일에서 가져온 이름이 무엇인지 따라간다 (자바스크립트·타입스크립트·파이썬).

import mail from './mail.service' 뒤의 mail.findAll() 은 함수 이름만으로는 어느 서비스의 findAll 인지 알 수 없다.
가져온 파일이 무엇을 내보내는지(객체 · 클래스로 만든 것 · 모듈 전체 · 다른 파일 것을 다시 내보낸 것)를 따라가면 하나로 정해진다.

따라간 결과는 다음 셋 중 하나다.
  ("mod", 파일)           모듈 전체
  ("cls", 클래스)         클래스나 그 클래스로 만든 것
  ("obj", 파일, 줄, 내용)  { find() {}, user: require('./user') } 같은 객체"""
from __future__ import annotations

import re

JS = ("javascript", "typescript", "tsx")
FOLLOW = (*JS, "python")          # 가져온 이름을 따라가는 언어


def family(lang: str) -> str:
    """같은 문법으로 읽는 언어들"""
    return "js" if lang in JS else "java" if lang == "kotlin" else lang


_NEW = re.compile(r"^new\s+([\w$.]+)")
_REQUIRE = re.compile(r"""^require\(\s*['"]([^'"]+)['"]\s*\)(?:\.(\w+))?$""")
_MADE = re.compile(r"^([A-Za-z_][\w.]*)\(")
_ONE = re.compile(r"^[A-Za-z_$][\w$]*$")
_DEEP = 7


def required(text: str) -> dict | None:
    """그 자리에서 가져다 쓴 것: require('./lock') · require('./lock').only · require('./lock')(app) → import 한 줄과 같은 꼴"""
    if not text.startswith("require("):
        return None
    mod, _, rest = text[8:].partition(")")
    return {"mod": mod.strip().strip("'\"`"), "name": rest.strip()[1:].split("(")[0].strip() if rest.strip().startswith(".") else "*"}


class Imported:
    def __init__(self, res):
        self.res, self.g, self.memo = res, res.g, {}
        self.outer = {c["target"]: c["caller"] for c in self.g.calls if c["kind"] == "inline"}          # 콜백 → 그 콜백을 적은 함수

    def top(self, repo: str, file: str) -> dict | None:
        return self.g.funcs.get(self.g.file_scope.get((repo, file)) or "")

    @staticmethod
    def _last(fn: dict, name: str) -> dict | None:
        return next((a for a in reversed(fn["assigns"].get(name) or []) if not a.get("dead") and not a.get("into")), None)          # router.put('/x', h) 의 h 는 router 에 붙은 식이 아니다

    # ------------------------------------------------------------ 이름 → 붙은 식
    def expr(self, top: dict | None, segs: list, depth: int = 0) -> tuple | None:
        """이름이 붙은 식 → (적힌 파일, 글, 줄). const requireMember = expressjwt({ … }) 처럼 함수로 적지 않은 것을 읽을 때 쓴다. 다른 파일에서 가져온 이름이면 그 파일을 본다"""
        if not top or not segs or len(segs) > 2 or depth > _DEEP:
            return None
        name, imp = segs[-1], (top.get("imports") or {}).get(segs[0]) or (top.get("reexports") or {}).get(segs[0])
        if imp and imp.get("mod"):
            want = imp.get("name") or "*"
            for f in filter(None, (self.top(*x) for x in self.res.resolve_module(top, imp["mod"]))):
                if len(segs) == 2:
                    got = self.expr(f, [name], depth + 1) if want in ("*", "default") else None
                elif want in ("*", "default"):
                    d = f.get("default") if want == "default" else None
                    d = d or self._last(f, "module.exports")
                    got = self._bound(f, d["text"], d["line"], depth + 1) if d else None
                else:
                    got = self.expr(f, [want], depth + 1)
                if got:
                    return got
            return None
        if len(segs) == 2:
            return None
        a = next((x for k in (name, "module.exports." + name, "exports." + name) if (x := self._last(top, k))), None)
        if a:
            return self._bound(top, a["text"], a["line"], depth + 1, name)
        alias = (top.get("exports") or {}).get(name)
        if alias and alias != name:
            return self.expr(top, [alias], depth + 1)
        for obj in ("module.exports", "default"):
            t = ((top.get("objs") or {}).get(obj) or {}).get(name)
            if t and t != name:
                return self._bound(top, t, (self._last(top, obj) or top.get(obj) or {}).get("line") or 1, depth + 1)
        return next((got for mod in top.get("export_all") or [] for f in filter(None, (self.top(*x) for x in self.res.resolve_module(top, mod))) if (got := self.expr(f, [name], depth + 1))), None)

    def _bound(self, top: dict, text: str, line: int, depth: int, name: str = "") -> tuple | None:
        text = text.strip().removeprefix("await ").rstrip("; \n")
        if _ONE.match(text):
            return self.expr(top, [text], depth) if text != name else None
        m = _REQUIRE.match(text)
        if not m:
            return top, text, line
        for f in filter(None, (self.top(*x) for x in self.res.resolve_module(top, m.group(1)))):
            d = self._last(f, "module.exports")
            got = self.expr(f, [m.group(2) or name], depth + 1) if m.group(2) or name else None
            got = got or (self._bound(f, d["text"], d["line"], depth + 1) if d else None)
            if got:
                return got
        return None

    # ------------------------------------------------------------ 이름 → 무엇
    def named(self, top: dict, name: str, depth: int = 0) -> list:
        """파일 맨 위에서 name 이 가리키는 것"""
        key = (top["id"], name)
        if key not in self.memo:
            self.memo[key] = []                              # 서로 가져오는 파일
            self.memo[key] = self._named(top, name, depth) if depth < _DEEP else []
        return self.memo[key]

    def _named(self, top: dict, name: str, depth: int) -> list:
        own = [("cls", c) for c in self.res.classes_in_file.get((top["repo"], top["file"]), []) if c["name"] == name]
        if own:
            return own
        imp = (top.get("imports") or {}).get(name) or (top.get("reexports") or {}).get(name)
        if imp and imp.get("mod"):
            return self.imported(top, imp, depth + 1)
        for key in (name, "exports." + name, "module.exports." + name) if top["lang"] in JS else (name,):
            a = self._last(top, key)
            got = self.value(top, a["text"], a["line"], depth, (top.get("objs") or {}).get(key)) if a else []
            if got:
                return got
        alias = (top.get("exports") or {}).get(name)         # export { svc as userService }
        if alias and alias != name:
            return self.named(top, alias, depth + 1)
        for obj in ("module.exports", "default"):            # module.exports = { user: require('./user') }
            text = ((top.get("objs") or {}).get(obj) or {}).get(name)
            if text and text != name:
                return self.value(top, text, top["line"], depth + 1)
        for mod in top.get("export_all") or []:
            got = self.imported(top, {"mod": mod, "name": name}, depth + 1)
            if got:
                return got
        return []

    def value(self, top: dict, text: str, line: int, depth: int, obj: dict | None = None) -> list:
        """식이 만드는 것: new UserService() · require('./user') · { … } · 다른 이름"""
        text = text.strip().removeprefix("await ").rstrip("; \n")
        m = _NEW.match(text)
        if m:
            return [("cls", c) for c in self.res.resolve_type(m.group(1).rsplit(".", 1)[-1], top)]
        if _ONE.match(text):
            return self.named(top, text, depth + 1)
        if top["lang"] == "python":
            m = _MADE.match(text)
            made = m.group(1).rsplit(".", 1)[-1] if m else ""
            return [("cls", c) for c in self.res.resolve_type(made, top)] if made[:1].isupper() else []
        m = _REQUIRE.match(text)
        if m:
            return self.imported(top, {"mod": m.group(1), "name": m.group(2) or "*"}, depth + 1)
        return [("obj", top, line, obj or {})] if text.startswith("{") else []

    def imported(self, top: dict, imp: dict, depth: int = 0) -> list:
        """import 한 줄이 가리키는 것"""
        want, mod, out = imp.get("name") or "*", imp["mod"], []
        if depth > _DEEP:
            return out
        if top["lang"] == "python" and want not in ("*", "default"):                                    # from app import auth → app/auth.py
            out = [("mod", f) for f in (self.top(*x) for x in self.res.resolve_module(top, mod + ("" if mod.endswith(".") else ".") + want)) if f]
            if out:
                return out
        for f in filter(None, (self.top(*x) for x in self.res.resolve_module(top, mod))):
            if top["lang"] == "python" or want not in ("*", "default"):
                out += [("mod", f)] if want == "*" else self.named(f, want, depth + 1)
                continue
            d = f.get("default") if want == "default" else None
            d = d or self._last(f, "module.exports")
            if d:
                out += self.value(f, d["text"], d["line"], depth + 1, (f.get("objs") or {}).get("default" if d is f.get("default") else "module.exports"))
            out.append(("mod", f))
        return out

    # ------------------------------------------------------------ 무엇 → 메서드
    def step(self, things: list, name: str) -> list:
        """crud.user 처럼 점으로 이어진 다음 이름"""
        out = []
        for t in things:
            if t[0] == "cls":
                out += [("cls", c) for c in self.res.field_type([t[1]], name)]
            elif t[0] == "obj":
                text = t[3].get(name)
                out += self.value(t[1], text, t[2], 1) if text else []
            else:
                if t[1]["file"].endswith("__init__.py"):
                    out += [("mod", f) for f in (self.top(*x) for x in self.res.resolve_module(t[1], "." + name)) if f]
                out += self.named(t[1], name, 1)
        return out

    def member(self, things: list, name: str) -> list:
        for t in things:
            if t[0] == "cls":
                got = self.res.methods_of([t[1]], name)
            else:
                got = self.g.file_funcs.get((t[1]["repo"], t[1]["file"], name), [])
                if t[0] == "obj":                            # 한 파일에 객체가 여럿이면 바로 뒤에 적힌 것
                    got = sorted((f for f in got if self.g.funcs[f]["line"] >= t[2]), key=lambda f: self.g.funcs[f]["line"])[:1]
            if got:
                return list(got)
        return []

    def hidden(self, caller: dict, name: str) -> dict | None:
        """name 이 파일 맨 위의 이름이 아니라 함수 안에서 새로 생긴 이름이면 그 대입 (인자면 빈 것). 안쪽 함수부터 바깥으로 본다"""
        fn, seen = caller, set()
        while fn and fn["kind"] != "file" and fn["id"] not in seen:          # 한 줄로 뭉친 코드에서는 콜백끼리 이름과 줄이 같아 서로를 감싸는 것으로 적힐 수 있다
            seen.add(fn["id"])
            if name in (fn.get("params") or []):
                return {}
            a = self._last(fn, name)
            if a:
                return a
            fn = self.g.funcs.get(self.outer.get(fn["id"]) or "")
        return None

    def receiver(self, caller: dict, segs: list) -> list:
        """부르는 자리에서 보이는 segs[0] 이 가리키는 것"""
        top, a = self.top(caller["repo"], caller["file"]), self.hidden(caller, segs[0])
        if top is None or a is not None and not (a and (_NEW.match(a["text"]) or _MADE.match(a["text"]))):
            return []                                        # 인자로 받은 것은 모른다
        things = self.value(top, a["text"], a["line"], 1) if a else self.named(top, segs[0])
        for s in segs[1:]:
            things = self.step(things, s)
        return things

    def func(self, top: dict, imp: dict, depth: int = 0) -> list:
        """가져온 이름이 함수일 때 그 함수. index.ts 처럼 다시 내보내기만 하는 파일은 지나간다"""
        want = imp.get("name") or "*"
        for f in filter(None, (self.top(*x) for x in self.res.resolve_module(top, imp["mod"]) if depth <= _DEEP)):
            name = want
            if want in ("*", "default"):
                d = f.get("default") if want == "default" else None
                d = d or self._last(f, "module.exports")
                name = d["text"].strip().rstrip(";") if d else ""
                if not _ONE.match(name):                     # module.exports = function (req, res, next) { … } · export default (req, res, next) => { … }
                    got = self.g.file_funcs.get((f["repo"], f["file"], "<anon>" if d else "exports")) or []
                    got = [x for x in got if not d or self.g.funcs[x]["line"] == d["line"] and name.startswith(("(", "async", "function")) or "=>" in name.split("(")[0]]
                    if got:
                        return [min(got, key=lambda x: self.g.funcs[x].get("col", 0))]
            name = (f.get("exports") or {}).get(name, name)
            got = self.g.file_funcs.get((f["repo"], f["file"], name))
            if got:
                return list(got)
            nxt = (f.get("reexports") or {}).get(name) or (f.get("imports") or {}).get(name)
            mods = [nxt] if nxt and nxt.get("mod") else [{"mod": m, "name": name} for m in f.get("export_all") or [] if name]
            for n in mods:
                got = self.func(f, n, depth + 1)
                if got:
                    return got
        return []
