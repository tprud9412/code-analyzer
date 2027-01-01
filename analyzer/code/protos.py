"""프로토타입 오염: base[key] = v 의 base 가 '키로 꺼낸 객체' 일 수 있는가.

table[key] = v 는 key 가 __proto__ 여도 table 하나의 원형만 바뀐다. 모든 객체로 번지려면 base 자체가 Object.prototype 이어야 하고,
그러려면 base 를 키로 꺼냈거나(cur = cur[k]) 그렇게 꺼낸 것을 넘겨받아야 한다(merge(target[key], source[key]))."""
from __future__ import annotations

_COUNTERS = frozenset(("i", "j", "n", "m", "idx", "index", "pos", "len", "length", "count", "offset", "row", "col", "ii", "jj"))
_FRESH = ("new ", "{", "[", "Object.create(", "Object.fromEntries(", "Object.keys(", "Object.values(", "Object.entries(", "Object.assign({", "Object.assign(Object.create(",
          "JSON.parse(", "structuredClone(", "Array(", "Array.", "function", "async ", "class ", "'", '"', "`", "/")
_GETTERS = frozenset(("get", "getin", "getpath", "getbypath", "getvalue", "getnested", "getproperty", "getprop", "getdeep", "deepget", "resolvepath", "dlv", "at", "path", "prop"))
_SELF = frozenset(("", "this", "self", "exports", "module.exports"))


def _pairs(text: str) -> list:
    """글에서 이름[키] 로 꺼내는 자리 [(이름, 키)]. 문자열 안은 보지 않는다"""
    out, quote, i = [], "", 0
    while i < len(text):
        ch = text[i]
        if quote:
            i += 1 if ch == "\\" else 0
            quote = "" if ch == quote else quote
        elif ch in "'\"`":
            quote = ch
        elif ch == "[":
            j = i - 1
            while j >= 0 and text[j] in "?. ":
                j -= 1
            if j >= 0 and (text[j].isalnum() or text[j] in "_$)]"):
                depth, e = 0, i
                while e < len(text):
                    depth += (text[e] == "[") - (text[e] == "]")
                    if not depth:
                        break
                    e += 1
                b = j
                while b >= 0 and (text[b].isalnum() or text[b] in "_$.?"):
                    b -= 1
                out.append((text[b + 1:j + 1].replace("?", ""), text[i + 1:e].strip()))
        i += 1
    return out


def _whole(text: str) -> str:
    """겉의 괄호 · await · 형 단언을 벗긴다"""
    t = text.strip()
    while True:
        if t.startswith("await "):
            t = t[6:].strip()
        elif t[:1] == "(" and t[-1:] == ")" and _shut(t) == len(t) - 1:
            t = t[1:-1].strip()
        elif " as " in t and _typed(t.rsplit(" as ", 1)[1]):
            t = t.rsplit(" as ", 1)[0].strip()
        else:
            return t.rstrip("!;").strip()


def _typed(tail: str) -> bool:
    """as 뒤가 형 이름뿐인가: Record<string, unknown> · Foo[] | undefined"""
    depth, bare = 0, []
    for ch in tail:
        depth += (ch == "<") - (ch == ">")
        if not depth and ch != ">":
            bare.append(ch)
    t = "".join(bare).replace("[]", "")
    return "||" not in t and "&&" not in t and not any(q in t for q in "([,?;=")


def _shut(t: str) -> int:
    depth = 0
    for i, ch in enumerate(t):
        depth += (ch in "([{") - (ch in ")]}")
        if not depth:
            return i
    return -1


def _ways(text: str) -> list:
    """a || b · a ?? b · c ? a : b 의 갈래들"""
    out, depth, start, i, asked = [], 0, 0, 0, False
    while i < len(text):
        ch = text[i]
        depth += (ch in "([{") - (ch in ")]}")
        if not depth:
            two = text[i:i + 2]
            if two in ("||", "??", "&&"):
                if two != "&&":
                    out.append(text[start:i])
                start = i = i + 2
                continue
            if ch == "?" and two != "?.":
                start, asked = i + 1, True
            elif ch == ":" and asked:
                out.append(text[start:i])
                start = i + 1
        i += 1
    return [x for t in out + [text[start:]] if (x := _whole(t))]


def _number(text: str) -> bool:
    """순번을 담는 값인가: 0 · parts.length - 1 · list.indexOf(x)"""
    return text.lstrip("-").isdigit() or text.endswith((".length", "++", "--")) or ".length" in text and text.rstrip("0123456789 ").endswith(("-", "+")) or \
        any(w in text for w in ("ndexOf(", "findIndex(", "findLastIndex(", "parseInt(", "Number("))


def _levels(text: str, i: int) -> int:
    """[a][b][c] = … : 이 자리부터 대괄호가 몇 겹 이어지는가. 사이에 이름이 끼면(box[a].b[c]) 세지 않는다"""
    n = 0
    while text[i:i + 1] == "[":
        depth = 0
        while i < len(text):
            depth += (text[i] == "[") - (text[i] == "]")
            i += 1
            if not depth:
                break
        n += 1
    return n if text[i:i + 1] == "=" else 0


class Looked:
    """이름이 키로 꺼낸 객체를 가리킬 수 있는지 함수·부르는 쪽·감싸는 함수까지 따라가 본다"""

    def __init__(self, g):
        self.g, self.memo, self.outs, self.own = g, {}, {}, {}

    def write(self, fn: dict, base: str) -> bool:
        return self._name(fn, base, 0, frozenset())

    def _outer(self, fn: dict):
        """이 콜백(안쪽 함수)을 감싸는 가장 가까운 함수"""
        if fn["id"] not in self.outs:
            up = None
            for e in self.g.rev.get(fn["id"], ()) if fn.get("kind") == "anon" else ():
                at = e.get("call_idx")
                if at is not None and self.g.calls[at].get("recv") == "<inline>":
                    up = self.g.funcs.get(e["src"])
                    break
            if up is None:
                size = lambda f: (f.get("end_line") or f["line"]) - f["line"]
                over = [f for f in self.g.funcs_in_file(fn["repo"], fn["file"]) if f.get("kind") != "file" and f["id"] != fn["id"] and f["line"] <= fn["line"]
                        and (fn.get("end_line") or fn["line"]) <= (f.get("end_line") or f["line"]) and size(f) > size(fn)]
                up = min(over, key=size) if over else None
            self.outs[fn["id"]] = up
        return self.outs[fn["id"]]

    def _params(self, fn: dict) -> list:
        return [str(p).lstrip(".").split("=")[0].split(":")[0].strip().rstrip("?") for p in fn.get("params") or ()]

    def _name(self, fn: dict, name: str, depth: int, seen: frozenset) -> bool:
        root = name.split(".")[0]
        key = (fn["id"], root if root not in ("this", "self") else name)
        if depth > 6 or key in seen:
            return False
        if key in self.memo:
            return self.memo[key]
        got = self._read(fn, *key[1:], depth + 1, seen | {key})
        if not seen:                                           # 돌아가는 길에서 얻은 답은 그 길에서만 맞다
            self.memo[key] = got
        return got

    def bare(self, fn: dict, name: str, code: str) -> bool:
        """원형 없이 만든 객체에 담는가: box = Object.create(null); box[k][a] = v. 세 겹째부터는 안쪽 객체의 원형이 나온다"""
        t = "".join(code.split())
        if not name or _levels(t, t.find(name + "[") + len(name)) not in (1, 2):
            return False
        if name[:5] == "this.":
            held = [a for f in self.g.funcs_in_file(fn["repo"], fn["file"]) for a in (f.get("assigns") or {}).get(name) or () if not a.get("into")]
        else:
            held, at = [], fn
            while at is not None and not held and name not in self._params(at):
                held, up = [a for a in (at.get("assigns") or {}).get(name) or () if not a.get("into")], self._outer(at)
                at = up or (self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"]), "")) if at.get("kind") != "file" else None)
        return bool(held) and all("".join((a.get("text") or "").split()).startswith("Object.create(null)") for a in held)

    def _read(self, fn: dict, name: str, depth: int, seen: frozenset) -> bool:
        held = [a for a in (fn.get("assigns") or {}).get(name) or () if not a.get("acc") and not a.get("into") and not a.get("handed")]
        if any(self._expr(fn, a.get("text") or "", depth, seen) for a in held):
            return True
        ps = self._params(fn)
        if name in ps:
            return self._given(fn, ps.index(name), depth, seen)
        if held or fn.get("kind") == "file" or name in ("this", "self") or name[:5] in ("this.", "self."):
            return False
        up = self._outer(fn)
        if up is not None:
            return self._name(up, name, depth, seen)
        top = self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"]), ""))
        return top is not None and self._name(top, name, depth, seen)

    def _given(self, fn: dict, at: int, depth: int, seen: frozenset) -> bool:
        """부르는 쪽이 이 자리에 키로 꺼낸 것을 넘기는가"""
        if fn.get("kind") == "anon":
            up = self._outer(fn)
            if at or up is None or not (fn.get("name") or "").rstrip(">").endswith((".reduce", ".reduceRight")):
                return False                                   # forEach((item) => …) 의 item 은 목록의 원소다
            if any(self._expr(fn, a.get("text") or "", depth, seen) for a in (fn.get("assigns") or {}).get("<return>") or ()):
                return True
            return any(self._expr(up, c["args"][1]["text"], depth, seen) for c in self.g.calls_in_file(fn["repo"], fn["file"])
                       if c["caller"] == up["id"] and c["name"] in ("reduce", "reduceRight") and c["line"] <= fn["line"] and len(c["args"]) > 1)
        for c in self.g.calls_in_file(fn["repo"], fn["file"]):                   # 제 자신을 다시 부르는 호출은 호출 그래프에 없다
            if c["name"] == fn["name"] and len(c["args"]) > at and again(fn, c) and (who := self._inside(c["caller"], fn)) is not None and \
                    self._expr(who, c["args"][at]["text"], depth, seen):
                return True
        for e in (self.g.rev.get(fn["id"]) or ())[:40]:
            c = self.g.calls[e["call_idx"]] if e.get("call_idx") is not None else None
            who = self.g.funcs.get(e["src"])
            if c and who and len(c["args"]) > at and self._expr(who, c["args"][at]["text"], depth, seen):
                return True
        return False

    def _inside(self, fid: str, fn: dict):
        """이 함수이거나 그 안에 적힌 콜백이면 그 함수"""
        f, hops = self.g.funcs.get(fid), 0
        first = f
        while f is not None and hops < 5:
            if f["id"] == fn["id"]:
                return first
            f, hops = self._outer(f), hops + 1
        return None

    def _expr(self, fn: dict, text: str, depth: int, seen: frozenset) -> bool:
        for t in _ways(_whole(text)):
            left, eq, right = t.partition(" = ")
            if eq and right[:1] != "=" and left.replace(".", "").replace("_", "a").replace("$", "a").isidentifier() or eq and left[-1:] == "]":
                if self._expr(fn, right, depth, seen) or self._pulled(fn, left):          # cur = cur[k] = cur[k] || {}
                    return True
                continue
            if t.startswith(_FRESH):
                continue
            if t[-1:] == ")":
                head = t[:t.rfind("(")] if "(" in t else t
                word = head.split("(")[0].split(".")[-1].lower()
                if word in _GETTERS and "," in t:
                    return True
                if self._returned(fn, t, depth, seen):
                    return True
                continue
            if self._pulled(fn, t):
                return True
            flat = t.replace(".", "").replace("?", "").replace("_", "a").replace("$", "a")
            if flat.isidentifier() and self._name(fn, t.replace("?", ""), depth, seen):
                return True
        return False

    def _returned(self, fn: dict, text: str, depth: int, seen: frozenset) -> bool:
        """저장소 안의 함수가 돌려주는 것이 키로 꺼낸 것인가"""
        name = text.split("(")[0].split(".")[-1].strip()
        if depth > 3:
            return False
        for e in self.g.fwd.get(fn["id"], ()):
            to = self.g.funcs.get(e["dst"])
            if to and to["name"] == name and e.get("call_idx") is not None and to["id"] != fn["id"] and (to["id"], "()") not in seen and \
                    any(self._expr(to, a.get("text") or "", depth + 1, seen | {(to["id"], "()")}) for a in (to.get("assigns") or {}).get("<return>") or ()):
                return True                                  # 서로를 돌려주는 두 함수가 있다: a() { return b() } · b() { return a() }
        return False

    def _pulled(self, fn: dict, text: str) -> bool:
        """이 글이 마지막에 키로 꺼낸 것인가: cur[k] · obj[a].b · tokens 의 순번은 아니다"""
        return any(self.keyed(fn, k) and owner not in self._listed(fn) for owner, k in _pairs(text))

    def keyed(self, fn: dict, key: str) -> bool:
        """이름을 고르는 키인가. 순번(rows[i])은 __proto__ 가 될 수 없다"""
        if not key or key[0] in "'\"0123456789-:" or ".length" in key or key in _COUNTERS:
            return False
        if key[0] == "`":
            return key.startswith("`${") and key.endswith("}`") and key.count("${") == 1
        if key.split(" ")[0] in _COUNTERS and not any(ch in key for ch in "[("):      # i + 1
            return False
        for f in (fn, self._outer(fn)):
            got = [a for a in ((f or {}).get("assigns") or {}).get(key) or () if not a.get("acc")]
            if got:
                return not all(_number((a.get("text") or "").strip()) for a in got)
        return True

    def _listed(self, fn: dict) -> set:
        """제 키를 돌며 꺼내는 객체들: for (k in obj) obj[k] · Object.keys(obj).forEach(k => obj[k]). 가진 키만 나오므로 원형이 나오지 않는다"""
        if fn["id"] not in self.own:
            out, f, hops = set(), fn, 0
            while f is not None and hops < 4:
                src = " ".join((self.g._fn_src(f) or "").split())
                for head in ("Object.keys(", "Object.entries(", "Object.getOwnPropertyNames(", "Reflect.ownKeys("):
                    at = src.find(head)
                    while at >= 0:
                        out.add(src[at + len(head):].split(")")[0].strip())
                        at = src.find(head, at + 1)
                at = src.find("for")
                while at >= 0:
                    seg = src[at + 3:at + 160].lstrip()
                    if seg[:1] == "(" and " in " in seg.split(")")[0] and ";" not in seg.split(")")[0]:
                        out.add(seg.split(" in ", 1)[1].split(")")[0].strip())
                    at = src.find("for", at + 3)
                f, hops = self._outer(f), hops + 1
            self.own[fn["id"]] = out
        return self.own[fn["id"]]


def again(fn: dict, call: dict) -> bool:
    """제 자신을 다시 부르는가: merge(…) · exports.merge(…) · _.merge(…). this.client.connect(…) 는 다른 객체의 것이다"""
    recv = (call.get("recv") or "").strip()
    if call["name"] != fn["name"]:
        return False
    if recv in _SELF or recv == fn.get("cls"):
        return True
    held = {str(p).lstrip(".").split("=")[0].split(":")[0].strip() for p in fn.get("params") or ()} | set(fn.get("assigns") or {})
    return recv.replace("$", "a").replace("_", "a").isidentifier() and recv not in held and not fn.get("cls")
