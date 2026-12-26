"""주소에 적은 꼴이 정해 주는 값: /users/<int:id> · {id:[0-9]+} · {id:int} · /:id(\\d+) · ->where('id', '[0-9]+') · constraints: { id: /\\d+/ }

꼴에 맞지 않는 주소는 틀이 이 함수로 보내지 않는다. 함수를 등록한 주소 모두에서 그 이름이 정해져 있을 때만 친다.
"""
from __future__ import annotations

from . import charset
from .pathrules import close

_NUMS = frozenset(("int", "float", "uuid", "long", "bool", "datetime", "decimal", "double", "guid", "min", "max", "range", "any", "date"))
_SLUG = "".join(sorted(charset.KINDS["alnum"] | {"-", "_"}))
_WHERE = {"whereNumber": "0123456789", "whereAlpha": "".join(sorted(charset.KINDS["alpha"])), "whereAlphaNumeric": "".join(sorted(charset.KINDS["alnum"])), "whereUuid": _SLUG, "whereUlid": _SLUG, "whereIn": _SLUG}
# 주소에 없는 이름을 질의에서라도 채워 주는 틀: 등록한 주소마다 그 이름이 있어야 한다
_FILLS = ("spring", "aspnet", "fastendpoints", "fastapi", "jax-rs", "micronaut", "rails", "sinatra")
_CONVERT = ("fastapi/flask", "flask", "django", "starlette", "fastapi")


def _rx(text: str) -> list | None:
    got = charset.whole(text, True) if text and not text.isdigit() else None
    return None if got is None else ["".join(sorted(got))]


def _quoted(t: str, i: int) -> str:
    """t[i:] 에서 처음 나오는 따옴표 안의 글"""
    while i < len(t) and t[i] not in "'\"`)]}\n":
        i += 1
    if i >= len(t) or t[i] not in "'\"`":
        return ""
    end = t.find(t[i], i + 1)
    return t[i + 1:end] if end > 0 else ""


def form(name: str, text: str, fw: str) -> int | list | None:
    """이 주소에서 name 자리에 올 수 있는 것: 1 수 · 날짜 · 고유번호, [글자들] 그 글자들로만 된 글, None 아무 글"""
    s = text.replace("\\\\", "\\")
    if (i := s.find(":" + name + ">")) > 0 and (lt := s.rfind("<", 0, i)) >= 0:                               # <int:id>
        conv = s[lt + 1:i].split("(")[0].strip()
        return 1 if conv in _NUMS else [_SLUG] if conv == "slug" else None
    if (i := s.find("(?P<" + name + ">")) >= 0:                                                             # (?P<id>\d+)
        end = charset.end_of(s, i)
        return _rx(s[i + len(name) + 5:end]) if end > 0 else None
    i = -1
    while (i := s.find("{" + name, i + 1)) >= 0:
        rest = s[i + len(name) + 1:].lstrip()
        if rest[:1] == ":" and not fw.startswith("laravel"):                                                # {id:[0-9]+} · {id:int}
            spec = rest[1:close("{" + rest, 0) - 1].strip()
            if fw.startswith(("aspnet", "fastendpoints")):
                return _limits(spec)
            if spec in _NUMS:
                return 1
            return None if fw in _CONVERT or spec in ("path", "str", "string") else _rx(spec)
        if rest[:1] == "<":                                                                                 # {id<\d+>}
            end = min((x for x in (rest.find(">}"), rest.find(">?")) if x > 0), default=-1)
            return _rx(rest[1:end]) if end > 0 else None
    for mark, shut in ((":" + name + "(", ")"), (":" + name + "{", "}")):                                   # /:id(\d+) · /:id{[0-9]+}
        if (i := s.find(mark)) >= 0:
            at = i + len(mark) - 1
            end = charset.end_of(s, at) if shut == ")" else close(s, at)
            return _rx(s[at + 1:end]) if 0 < end < len(s) else None
    for w, left in _WHERE.items():                                                                          # ->whereNumber('id')
        if (i := s.find("->" + w + "(")) >= 0 and any(q + name + q in s[i:close(s, i + len(w) + 2)] for q in "'\""):
            return 1 if w == "whereNumber" else [left]
    for w in ("->where(", "requirements", "constraints", "setPatterns("):                                   # ->where('id', '[0-9]+') · requirements: ['id' => '\d+']
        i = s.find(w)
        for q in ("'", '"', ""):
            j = s.find((q + name + q) if q else name + ":", i + len(w)) if i >= 0 else -1
            if j > 0:
                return _after(s, j + len(name) + 2 * len(q))
    if fw == "rails":
        for w in (" " + name + ":", ":" + name + " =>"):                                                    # get 'c/:n', to: 'x#c', n: /[a-z]+/
            if (i := s.find(w)) >= 0 and (rx := s[i + len(w):].lstrip())[:1] == "/":
                return _slashed(rx)
    return None


def _slashed(t: str) -> list | None:
    i = 1
    while i < len(t) and t[i] != "/":
        i += 2 if t[i] == "\\" else 1
    return _rx(t[1:i]) if i < len(t) else None


def _after(s: str, i: int) -> list | None:
    """이름 뒤에 적은 정규식: 'id', '[0-9]+' · 'id' => '\\d+' · id: /\\d+/"""
    rest = s[i:].lstrip(" =>:,")
    return _slashed(rest) if rest[:1] == "/" else _rx(_quoted(rest, 0)) if rest[:1] in ("'", '"') else None


def _limits(spec: str) -> int | list | None:
    """ASP.NET: int · int:min(1) · alpha · regex(^\\d+$)"""
    spec = spec.replace("[[", "[").replace("]]", "]").replace("{{", "{").replace("}}", "}")
    if (i := spec.find("regex(")) >= 0:
        end = charset.end_of(spec, i + 5)
        got = charset.whole(spec[i + 6:end]) if end > 0 else None
        return None if got is None else ["".join(sorted(got))]
    words = {w.split("(")[0].strip().rstrip("?") for w in spec.split("=")[0].split(":")}
    return 1 if words & _NUMS else [_WHERE["whereAlpha"]] if "alpha" in words else None


class Forms:
    """처리 함수마다, 주소의 꼴로 정해지는 이름들"""

    def __init__(self, g):
        self.g, self.memo = g, {}

    def _text(self, fn: dict, e: dict) -> str:
        """주소와, 그것을 등록한 문장"""
        lines, i = self.g._file_lines(e["repo"], e["file"]) or [], max(int(e.get("line") or 1) - 1, 0)
        out, depth, begun = [e["path"]], 0, False
        for ln in lines[i:i + 12]:
            if begun and depth <= 0 and not ln.lstrip().startswith(("->", ".", ",")):
                break
            out.append(ln[:400])
            depth += sum(ln.count(c) for c in "([{") - sum(ln.count(c) for c in ")]}")
            begun |= "(" in ln or "'" in ln or '"' in ln
        if fn["lang"] == "csharp":                           # 주소의 꼴은 표시([HttpGet("{id:int}")] · [Route("…")])에 적는다
            c = self.g._class(fn["repo"], fn["cls"]) if fn.get("cls") else None
            out += [str(x) for a in (*fn["annotations"], *((c or {}).get("annotations") or ())) for x in a.get("args") or ()]
        return "\n".join(out)

    def of(self, fn: dict, name: str) -> list | None:
        """이 함수의 주소들에서 name 에 올 수 있는 것들. 하나라도 아무 글이나 되면 None"""
        k = (fn["id"], name)
        if k not in self.memo:
            self.memo[k] = self._of(fn, name)
        return self.memo[k]

    def _of(self, fn: dict, name: str) -> list | None:
        e, out = self.g.entries.get(fn["id"]), []
        for x in (e, *(e.get("alts") or ())) if e else ():
            path = x["path"]
            if not any(m in path for m in ("{" + name, ":" + name, "<" + name + ">")):
                if x["framework"].startswith(_FILLS):
                    return None
                continue
            got = form(name, self._text(fn, x), x["framework"])
            if got is None:
                return None
            out.append(got)
        return out or None
