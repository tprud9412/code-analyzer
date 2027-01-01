"""위험한 곳을 스스로 막아 주는 도구로 부르는가: 받는 쪽(또는 함께 넘긴 통로)이 무엇으로 만들어졌는지 본다

  env = SandboxedEnvironment();  env.from_string(q)                      파이썬 안쪽 이름과 위험한 부르기에 이르지 못한다 (Jinja)
  $c = new NoPrivateNetworkHttpClient($http);  $c->request("GET", $u)    안쪽 주소로는 이어지지 않는다. 옮겨 간 곳에서도 다시 본다 (Symfony)
  fetch(u, { agent: useAgent(u) })                                       이어질 때 주소를 본다 (request-filtering-agent · ssrf-req-filter)
  async with Client(transport=…) as s;  s.execute(gql(q))                SQL 이 아니라 GraphQL 요청이다 (gql)

만든 자리를 모두 찾아 모두 그 도구일 때만 그렇다고 한다. 갈래(a ? b : c)가 있거나 만든 자리를 찾지 못하면 아니라고 한다. 도구 자체의 버전 문제는 라이브러리 점검이 본다.
"""
from __future__ import annotations

from .pathrules import close, split
from .queries import cells
from .reqread import family

_BOXED = frozenset(("SandboxedEnvironment", "ImmutableSandboxedEnvironment"))
_ENVS = _BOXED | {"Environment", "NativeEnvironment"}
_LOOSENS = ("is_safe_attribute", "is_safe_callable", "call", "getattr", "getitem", "unsafe_undefined")          # 고쳐 적으면 막던 것이 풀릴 수 있는 메서드
_AGENTS = {"request-filtering-agent": (), "ssrf-req-filter": (), "got-ssrf": ()}         # 이 꾸러미에서 가져온 것은 모두 주소를 보는 통로다
_NO_INNER = "안쪽 주소로는 이어지지 않는 도구로 부른다"
_ONES, _TWOS = ("agent", "dispatcher"), ("httpAgent", "httpsAgent")


def _head(text: str) -> tuple:
    """만든 식 → (이름, 인자들). new A\\B(x) · await m.B(x) · (B(x)). 부르기가 아니면 ("", [])"""
    s = text.strip()
    while True:
        for w in ("await ", "new ", "&"):
            s = s.removeprefix(w).lstrip()
        if not (s.startswith("(") and s.endswith(")") and close(s, 0) == len(s) - 1):
            break
        s = s[1:-1].strip()
    i = s.find("(")
    name = s[:i].strip() if i > 0 else ""
    if not name or not s.endswith(")") or close(s, i) != len(s) - 1 or not all(c.isalnum() or c in "_.$\\:" for c in name):
        return "", []
    return name.replace("\\", ".").replace("::", "."), split(s[i + 1:-1])


class Shields:
    def __init__(self, g):
        self.g, self._classes, self._of = g, {}, None

    def why(self, cat: str, fn: dict, call: dict) -> str:
        """막아 준다면 그 까닭. 아니거나 모르면 "" """
        fam = family(fn["lang"])
        if cat == "SSTI" and fam == "python":
            kind = self.env(fn, call.get("recv") or "")
            return f"막아 둔 환경({kind})에서 그린다: 파이썬 안쪽 이름과 위험한 부르기에 이르지 못한다" if kind and self._boxed(fn, kind) else ""
        if cat == "SQLI" and fam == "python" and self._all(fn, call.get("recv") or "", lambda name, _args: self._from(fn, name) == "gql"):
            return "GraphQL 요청을 보내는 도구(gql)다: 넘기는 것은 SQL 이 아니다"
        if cat in ("SSRF", "REQ_PATH") and fam == "php" and self._all(fn, call.get("recv") or "", self._symfony):
            return f"{_NO_INNER} (NoPrivateNetworkHttpClient)"
        if cat in ("SSRF", "REQ_PATH") and fam == "js":
            return self._agent(fn, call)
        return ""

    # ------------------------------------------------------------------ 무엇으로 만들었나
    def _puts(self, fn: dict, recv: str) -> list:
        """받는 쪽을 만든 식들: 이 함수 · 이 함수를 감싼 함수 · 파일의 맨 바깥, 필드면 그 클래스의 함수들에서 찾는다. 찾지 못하면 []"""
        s = recv.strip().replace("->", ".").replace("$", "")
        if "(" in s:
            return [recv]
        s = "this." + s[5:] if s.startswith(("self.", "this.")) else "this." + s[1:] if s.startswith("@") else s
        if s.startswith("this."):
            return [self._whole(f, a) for f in self._class_funcs(fn) for a in (f.get("assigns") or {}).get(s, ())] if s.count(".") == 1 else []
        at = fn if s.isidentifier() else None
        while at is not None:
            if (got := (at.get("assigns") or {}).get(s)):
                return [self._whole(at, a) for a in got]
            if s in (at.get("params") or ()) or at.get("kind") == "file":
                return []
            wrap = [f for f in self.g.funcs_in_file(at["repo"], at["file"]) if f.get("kind") != "file" and f["id"] != at["id"] and f["line"] <= at["line"] and at.get("end_line", at["line"]) <= f.get("end_line", 0)
                    and (f["line"], f["end_line"]) != (at["line"], at.get("end_line"))]
            at = min(wrap, key=lambda f: f["end_line"] - f["line"]) if wrap else self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"]), ""))
        return []

    def _whole(self, fn: dict, a: dict) -> str:
        """넣은 식의 글. 길어서 잘렸으면 소스에서 다시 읽는다"""
        t = a.get("text") or ""
        if len(t) not in (150, 300):
            return t
        src, i = "\n".join(self.g._file_lines(fn["repo"], fn["file"])[a["line"] - 1:a["line"] + 60]), t.find("(")
        at = src.find(t[:i + 1]) if i > 0 else -1
        return src[at:close(src, at + i) + 1] if at >= 0 else ""

    def _class_funcs(self, fn: dict) -> list:
        if self._of is None:
            self._of = {}
            for f in self.g.funcs.values():
                if f.get("cls"):
                    self._of.setdefault((f["repo"], f["cls"]), []).append(f)
        return self._of.get((fn["repo"], fn.get("cls")), [])

    def _all(self, fn: dict, recv: str, ok) -> bool:
        got = [_head(t) for t in self._puts(fn, recv)] if recv else []
        return bool(got) and all(name and ok(name, args) for name, args in got)

    def _imports(self, fn: dict) -> dict:
        return (self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"]), ""), {}).get("imports")) or {}

    def _from(self, fn: dict, name: str) -> str:
        """이름을 가져온 꾸러미의 맨 앞 이름"""
        imp = self._imports(fn).get(name.split(".")[0]) or {}
        return (imp.get("mod") or "").split(".")[0]

    # ------------------------------------------------------------------ Jinja
    def env(self, fn: dict, recv: str) -> str:
        """Jinja 환경이면 그 클래스 이름 (이 저장소가 물려받아 만든 것이면 그 이름). 만든 자리마다 다르면 "" """
        got = set()
        for t in self._puts(fn, recv):
            name = _head(t)[0]
            last = name.rpartition(".")[2]
            imp = self._imports(fn).get(name.split(".")[0]) or {}
            if "." not in name and imp.get("name") not in (None, "*", "default"):
                last = imp["name"]                           # from jinja2.sandbox import SandboxedEnvironment as Box
            if last in _ENVS and ((imp.get("mod") or "").startswith("jinja2") or "jinja2" in name) or self._line(fn, last):
                got.add(last)
            else:
                return ""
        return got.pop() if len(got) == 1 else ""

    def _line(self, fn: dict, name: str) -> list:
        """이 저장소의 클래스가 Jinja 환경을 물려받는가 → 거쳐 온 클래스들"""
        k = (fn["repo"], name)
        if k not in self._classes:
            chain = self.g._class_chain(fn["repo"], name) if name else []
            self._classes[k] = chain if any(b.rpartition(".")[2] in _ENVS for c in chain for b in c["bases"]) else []
        return self._classes[k]

    def _boxed(self, fn: dict, kind: str) -> bool:
        if kind in _ENVS:
            return kind in _BOXED
        chain = self._line(fn, kind)
        return any(b.rpartition(".")[2] in _BOXED for c in chain for b in c["bases"]) and not any(self.g.methods.get((c["repo"], c["name"], m)) for c in chain for m in _LOOSENS)

    # ------------------------------------------------------------------ 요청을 보내는 도구
    def _symfony(self, name: str, args: list, deep: int = 0) -> bool:
        """new NoPrivateNetworkHttpClient($c) · new Psr18Client(new NoPrivateNetworkHttpClient($c)). 막을 대역을 따로 적었으면 그것만 막는다"""
        last = name.rpartition(".")[2]
        if last == "NoPrivateNetworkHttpClient":
            return len(args) < 2 or args[1].strip() == "null" or "PRIVATE_SUBNETS" in args[1]
        return deep < 3 and last.endswith("Client") and bool(args) and (got := _head(args[0]))[0] != "" and self._symfony(*got, deep + 1)

    def _agent(self, fn: dict, call: dict) -> str:
        """주소를 보는 통로를 함께 넘기는가: { agent: useAgent(u) } · { httpAgent: …, httpsAgent: … }. axios 는 http 와 https 를 따로 받는다"""
        mine = {k: v.get("mod") for k, v in self._imports(fn).items() if isinstance(v, dict) and v.get("mod") in _AGENTS}
        if not mine:
            return ""
        said = call["name"] if not call.get("recv") else (call["recv"] or "").split(".")[0]
        if mine.get(said) == "got-ssrf":
            return f"{_NO_INNER} (got-ssrf)"

        def good(text: str) -> str:
            name = _head(text)[0] or text.strip()
            if name.isidentifier() and name not in mine and (puts := self._puts(fn, name)) and len(puts) == 1:
                name = _head(puts[0])[0]
            return mine.get(name.split(".")[0], "")

        for t in [*((a.get("text") or "") for a in call["args"]), *(t for t in self._puts(fn, call.get("recv") or "") for t in _head(t)[1])]:
            if t.strip().isidentifier() and len(puts := self._puts(fn, t.strip())) == 1:
                t = puts[0]
            have = {k: good(v) for k, v in cells(t)}
            if (mod := next((have[k] for k in _ONES if have.get(k)), "")) or all(have.get(k) for k in _TWOS) and (mod := have[_TWOS[0]]):
                return f"{_NO_INNER} ({mod})"
        return ""
