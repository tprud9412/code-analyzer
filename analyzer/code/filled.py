"""코드가 아니라 설정 파일이 채워 주는 필드의 값을 읽는다.

  @Value("${auth.open-paths}") private String[] open;                application.yml · .properties
  @ConfigurationProperties(prefix = "security") … List<String> permitAll
  <bean class="…AuthInterceptor"><property name="permittedURL"><set><value>/open/.*</value>
  <filter> … <init-param><param-name>excludes</param-name>           config.getInitParameter("excludes")

로그인 확인에서 빼 줄 주소를 이렇게 적는 곳이 많다. 못 읽으면 열려 있는 기능을 '로그인 필요' 로 보게 된다.
설정 파일이 여럿이면(application-dev.yml …) 이름이 짧은 것, 곧 모든 환경에 걸리는 것을 먼저 본다. 모르면 모른다고 답한다."""
from __future__ import annotations

from collections import defaultdict

from . import pathrules as PR
from .address import Lit

_SAME = frozenset(("toArray", "stream", "toTypedArray", "split", "clone", "asList", "toList", "collect", "trim", "iterator", "orElse"))
_WRAP = ("new ArrayList<>(", "new HashSet<>(", "new ArrayList<String>(", "new HashSet<String>(", "Arrays.asList(", "List.copyOf(", "Set.copyOf(", "Arrays.stream(", "Stream.of(", "List.of(", "Set.of(",
         "StringUtils.split(", "StringUtils.tokenizeToStringArray(", "StringUtils.commaDelimitedListToStringArray(")


_BINDS = frozenset(("Configure", "Bind", "BindConfiguration", "Get"))


def canon(key: str) -> str:
    """auth.open-paths · auth.openPaths · auth.open_paths 는 같은 설정이다"""
    return key.replace("-", "").replace("_", "").lower()


def _said(a: dict, *keys) -> str:
    v = next((a["kv"][k] for k in keys if k in (a.get("kv") or {})), None) or next(iter(a.get("args") or []), "")
    return str(v).strip().strip("\"'")


def _chain(t: str) -> list:
    """props.getOpen().toArray(new String[0]) → ['props', 'getOpen()', 'toArray(new String[0])']"""
    out, start, i = [], 0, 0
    while i < len(t):
        if t[i] in "([{":
            i = PR.close(t, i)
        elif t[i] in "\"'":
            i = max(t.find(t[i], i + 1), i)
        elif t[i] == ".":
            out.append(t[start:i].strip())
            start = i + 1
        i += 1
    return [x.rstrip("?!") for x in out + [t[start:].strip()]]


class Filled:
    def __init__(self, g, sv):
        self.g, self.sv, self.memo, self.flats, self._heads, self._beans = g, sv, {}, {}, None, None
        self.puts = None

    # ------------------------------------------------------------ 설정 파일
    def setting(self, repo: str, file: str, key: str, depth: int = 0, only: str = ""):
        """설정 이름 → 글 · 글의 목록 · None. file 과 같은 서비스의 설정 파일만 본다 (only: 파일 이름에 이 글자가 있는 것만)"""
        if repo not in self.flats:
            self.flats[repo] = [(rel, {canon(k): v for k, v in flat.items()}) for rel, flat in (self.g.xconf.get(repo) or {}).get("values") or []]
        key, near = canon(key), self.sv.near(repo, file)
        for rel, flat in sorted((x for x in self.flats[repo] if only in x[0].rsplit("/", 1)[-1] and self.sv.same(repo, x[0], file)), key=lambda x: self.sv.near(repo, x[0]) != near):
            if key in flat:
                return self.plain(repo, file, flat[key], depth)
            if key + "[0]" in flat:
                out = []
                while f"{key}[{len(out)}]" in flat:
                    out.append(self.plain(repo, file, flat[f"{key}[{len(out)}]"], depth))
                return None if None in out else out
        return None

    def plain(self, repo: str, file: str, text: str, depth: int = 0):
        """${이름:기본값} 을 값으로 바꾼 글. 모르는 이름이 있으면 None"""
        t, out = str(text).replace("\\$", "$"), []
        while (i := t.find("${")) >= 0:
            z = PR.close(t, i + 1)
            key, colon, default = t[i + 2:z].partition(":")
            v = self.setting(repo, file, key, depth + 1) if depth < 4 else None
            if v is None and colon:
                v = self.plain(repo, file, default, depth + 1) if depth < 4 else None
            if isinstance(v, list):
                return v if not t[:i].strip() and not t[z + 1:].strip() and not out else None
            if v is None:
                return None
            out += [t[:i], v]
            t = t[z + 1:]
        return "".join([*out, t])

    @staticmethod
    def cast(v, many: bool):
        """글 → 코드가 받는 모양. 목록을 받는 필드에는 쉼표로 나눠 들어간다"""
        if v is None:
            return None
        if isinstance(v, list):
            return tuple(Lit(x.strip()) for x in v)
        return tuple(Lit(x.strip()) for x in v.split(",") if x.strip()) if many else Lit(v.strip())

    # ------------------------------------------------------------ 필드
    def field(self, c: dict, name: str):
        """이 클래스의 필드에 밖에서 넣어 주는 값 → 글 · 글의 튜플 · None"""
        k = (c["repo"], c["file"], c["name"], name)
        if k not in self.memo:
            self.memo[k] = None                              # 서로를 가리키는 값
            self.memo[k] = self._field(c, name) if c["file"].endswith((".java", ".kt")) else None
        return self.memo[k]

    def _field(self, c: dict, name: str):
        repo, file = c["repo"], c["file"]
        many = self.many("\n".join((self.g._file_lines(repo, file) or [])[c["line"] - 1:c["line"] + 400]), name)
        for a in (c.get("field_annos") or {}).get(name) or ():
            if (got := self._told(repo, file, a, many)) is not None:
                return got
        for head in self.heads().get((repo, c["name"]), ()):
            if (v := self.setting(repo, file, f"{head}.{name}")) is not None:
                return self.cast(v, many)
        rows = self.beans().get((repo, c["name"]), {})
        if (v := rows.get(canon(name))) is not None:
            return self._xml(repo, file, v, many)
        return self._handed(c, name, many)

    def _told(self, repo: str, file: str, a: dict, many: bool):
        """@Value("${auth.open}") · @Value("#{'${auth.open}'.split(',')}") · @ConfigProperty(name = "auth.open", defaultValue = "/login")"""
        if a["name"] == "ConfigProperty":
            v = self.setting(repo, file, _said(a, "name"))
            return self.cast(v if v is not None else (a.get("kv") or {}).get("defaultValue"), many)
        if a["name"] not in ("Value", "Property"):
            return None
        t = (_said(a, "value") if a["name"] == "Value" else "${" + _said(a, "name") + "}").replace("\\$", "$")
        if t.startswith("#{"):
            i, j = t.find("${"), t.rfind("}'")
            if i < 0 or j < i or "split(" not in t[j:]:
                return None
            t, many = t[i:j + 1], True
        return self.cast(self.plain(repo, file, t), many)

    def heads(self) -> dict:
        """(레포, 클래스) → @ConfigurationProperties 가 정한 앞부분들. 안에 든 클래스는 필드 이름을 이어 붙인다"""
        if self._heads is None:
            out = self._heads = defaultdict(list)
            todo = [(c["repo"], c["name"], _said(a, "prefix", "value"), 0) for lst in self.g.classes.values() for c in lst for a in c.get("annotations") or [] if a["name"] in ("ConfigurationProperties", "ConfigMapping")]
            todo += [(f["repo"], str(f.get("ret") or ""), _said(a, "prefix", "value"), 0) for f in self.g.funcs.values() if f["kind"] != "file" for a in f["annotations"] if a["name"] == "ConfigurationProperties"]
            for x in self.g.calls:                           # services.Configure<AuthOptions>(configuration.GetSection("Auth")) · AddOptions<AuthOptions>().BindConfiguration("Auth")
                if x["name"] in _BINDS and x["code"].count("<") and (f := self.g.funcs.get(x["caller"])) and f["lang"] == "csharp":
                    kind, at = x["code"].split("<")[1].split(">")[0], max(x["code"].find("GetSection("), x["code"].find("BindConfiguration("))
                    if at >= 0 and PR.quoted(x["code"][at:]):
                        todo.append((f["repo"], kind.strip("?"), PR.quoted(x["code"][at:])[0].replace(":", "."), 0))
            while todo:
                repo, name, head, depth = todo.pop()
                if not name or head in out[(repo, name)] or depth > 3:
                    continue
                out[(repo, name)].append(head)
                for c in self.g.classes.get((repo, name)) or []:
                    todo += [(repo, t, f"{head}.{f}".lstrip("."), depth + 1) for f, t in (c.get("fields") or {}).items() if any(x["file"] == c["file"] for x in self.g.classes.get((repo, t)) or [])]
        return self._heads

    def beans(self) -> dict:
        """(레포, 클래스) → {속성: 값들}. 같은 클래스의 빈이 서로 다른 값을 받으면 모른다"""
        if self._beans is None:
            self._beans = defaultdict(dict)
            for repo, xc in self.g.xconf.items():
                for x in xc.get("bean_props") or []:
                    box, k = self._beans[(repo, x["cls"])], canon(x["name"])
                    box[k] = x["vals"] if k not in box or box[k] == x["vals"] else []
        return self._beans

    def _xml(self, repo: str, file: str, vals: list, many: bool):
        got = [self.plain(repo, file, v) for v in vals]
        if not got or None in got or any(isinstance(x, list) for x in got):
            return None
        return self.cast(got if len(got) > 1 else got[0], many)

    @staticmethod
    def many(text: str, name: str) -> bool:
        """그 이름을 목록으로 선언했는가: String[] open · List<String> open · val open: Array<String>"""
        i = text.find(name)
        while i >= 0:
            a, z = text[:i][-120:], text[i + len(name):][:80].lstrip(" ")
            if not (a[-1:].isalnum() or a[-1:] in "_$.") and z[:1] in (";", "=", ",", ")", ":", "[", "\n", "\r", ""):
                a = a.rstrip()
                if z[:1] == ":":
                    return "<" in z.split("=")[0].split(",")[0] and "Optional" not in z
                if a.endswith(("]", ">", "...")) or z[:1] == "[":
                    return not a.endswith("Optional<String>")
                if a[-1:].isalnum() and not a.endswith(("return", "in", "new")):
                    return False
            i = text.find(name, i + 1)
        return False

    # ------------------------------------------------------------ 생성자로 받은 것
    def _handed(self, c: dict, name: str, many: bool):
        """생성자가 받아 담아 둔 필드: @Value 를 파라미터에 적었거나, 만드는 곳(new LoginFilter(props.getOpen()))이 하나뿐이면 거기 적힌 값"""
        g = self.g
        makers = [f for m in c["methods"] if (f := g.funcs.get(m)) and f["name"] in (c["name"], "constructor", "<init>")]
        for f in makers:
            a = ((f.get("assigns") or {}).get("this." + name) or (f.get("assigns") or {}).get(name) or [None])[-1]
            if a is None or a["text"] not in f["params"]:
                continue
            i = f["params"].index(a["text"])
            src = g._fn_src(f) or ""
            args = PR.split(src[src.find("(") + 1:PR.close(src, src.find("("))]) if "(" in src else []
            if i < len(args) and "@Value(" in args[i]:
                at = args[i].index("@Value(") + 6
                return self._told(c["repo"], c["file"], {"name": "Value", "args": [args[i][at + 1:PR.close(args[i], at)]]}, self.many(args[i], a["text"]))
            return self._made(c, i, len(f["params"]))
        fields = list(c.get("fields") or {})
        if not makers and name in fields and any(a["name"] in ("RequiredArgsConstructor", "AllArgsConstructor") for a in c.get("annotations") or []):
            return self._made(c, fields.index(name), len(fields))
        return None

    def _puts(self, repo: str, kind: str, name: str) -> list:
        """이 저장소의 new 이름(…) 또는 addInitParameter(…) 와 그것을 적은 함수. 전체 호출은 한 번만 훑는다"""
        if self.puts is None:
            self.puts = {}
            for x in self.g.calls:
                if (x["kind"] == "new" or x["name"] == "addInitParameter") and (f := self.g.funcs.get(x["caller"])):
                    self.puts.setdefault((f["repo"], "new" if x["kind"] == "new" else "", x["name"]), []).append((x, f))
        return self.puts.get((repo, kind, name), [])

    def _made(self, c: dict, i: int, n: int):
        """이 클래스를 만드는 곳이 넘긴 i 번째 값"""
        got = [(f, x["args"][i]["text"]) for x, f in self._puts(c["repo"], "new", c["name"]) if len(x["args"]) == n]
        vals = {tuple(v) if (v := self.strings(f, t)) else None for f, t in got}
        return tuple(map(Lit, vals.pop())) if len(vals) == 1 and None not in vals else None

    # ------------------------------------------------------------ 이름 · 식
    def named(self, fn: dict, segs: list):
        """함수 안에서 쓴 이름(open · this.open · props.permitAll)에 설정이 채워 준 값"""
        if fn["lang"] not in ("java", "kotlin") or not fn.get("cls") or len(segs) > 3:
            return None
        segs = segs[1:] if segs[0] == "this" else segs
        mine = [cc for c in self.g.resolver.own_class(fn) or [] for cc in self.g._chain_of(c)]
        if len(segs) == 1:
            return next((v for cc in mine if (v := self.field(cc, segs[0])) is not None), None)
        return self._through(fn, mine, segs) if len(segs) == 2 else None

    def _through(self, fn: dict, mine: list, segs: list):
        """props.permitAll · props.getPermitAll(): 설정 객체의 필드"""
        kind = (fn.get("param_types") or {}).get(segs[0]) or (fn.get("local_types") or {}).get(segs[0]) or next((cc["fields"][segs[0]] for cc in mine if segs[0] in (cc.get("fields") or {})), None)
        return next((v for c in self.g.classes.get((fn["repo"], kind)) or [] if self.sv.same(fn["repo"], c["file"], fn["file"]) and (v := self.field(c, self.prop(segs[1]))) is not None), None) if kind else None

    @staticmethod
    def prop(name: str) -> str:
        """getPermitAll() → permitAll"""
        n = name.partition("(")[0]
        return n[3].lower() + n[4:] if "(" in name and n.startswith("get") and n[3:4].isupper() else n

    def param(self, fn: dict, key: str):
        """config.getInitParameter("excludes"): web.xml 의 <init-param> · @WebInitParam · FilterRegistrationBean.addInitParameter"""
        repo, cls, got = fn["repo"], fn.get("cls") or "", set()
        for x in (self.g.xconf.get(repo) or {}).get("init_params") or []:
            if x["cls"] == cls and key in x["params"]:
                got.add(x["params"][key])
        for c in self.g.classes.get((repo, cls)) or []:
            for a in c.get("annotations") or []:
                t = str((a.get("kv") or {}).get("initParams") or "")
                for p in t.split("WebInitParam")[1:]:
                    q = PR.quoted(p)
                    if len(q) > 1 and q[0] == key:
                        got.add(q[1])
        for x, f in self._puts(repo, "", "addInitParameter"):
            if len(x["args"]) == 2 and x["args"][0]["text"].strip("\"'") == key and cls in (self.g._fn_src(f) or ""):
                got.add(x["args"][1]["text"].strip("\"'"))
        return Lit(got.pop()) if len(got) == 1 else None

    def strings(self, fn: dict, expr: str, depth: int = 0) -> list | None:
        """자바 · 코틀린 식이 뜻하는 글들: whitelist · *open · props.getPermitAll().toArray(new String[0]) · urls.split(",")"""
        t = expr.strip().lstrip("*").strip()
        if not t or depth > 4 or fn["lang"] not in ("java", "kotlin"):
            return None
        if t[0] == '"' and PR.quoted(t) and len(PR.split(t)) == 1:
            return PR.quoted(t)[:1]
        w = next((w for w in _WRAP if t.startswith(w)), "")
        if w:
            got = [self.strings(fn, x, depth + 1) for x in PR.split(t[len(w):PR.close(t, len(w) - 1)])[:1 if w.startswith("StringUtils") else 80]]
            return None if not got or None in got else [y for x in got for y in (x if not w.startswith("StringUtils") else [z.strip() for s in x for z in s.split(",")])]
        segs = _chain(t.removeprefix("this."))
        cut = next((i for i, s in enumerate(segs) if i and s.partition("(")[0] in _SAME), len(segs))
        segs, rest = segs[:cut], segs[cut:]
        a = ((fn.get("assigns") or {}).get(segs[0]) or [None])[-1]
        mine = [cc for c in self.g.resolver.own_class(fn) or [] for cc in self.g._chain_of(c)]
        if len(segs) == 1 and a is not None and a["text"] != expr:
            got = self.strings(fn, a["text"], depth + 1)
        elif len(segs) == 2 and segs[1].partition("(")[0] in ("getProperty", "getRequiredProperty") and PR.quoted(segs[1]):             # env.getProperty("auth.open")
            v = self.setting(fn["repo"], fn["file"], PR.quoted(segs[1])[0])
            got = v if isinstance(v, list) else [v] if v is not None else None
        elif len(segs) == 1 and segs[0].endswith("()"):      # 이 클래스의 메서드가 돌려주는 것
            f = next((f for cc in mine for m in cc["methods"] if (f := self.g.funcs.get(m)) and f["name"] == segs[0][:-2]), None)
            back = (f["assigns"].get("<return>") or [None])[-1] if f else None
            got = self.strings(f, back["text"], depth + 1) if back else None
        else:
            v = self.named(fn, segs) if len(segs) == 1 else self._through(fn, mine, segs) if len(segs) == 2 else None
            got = list(map(str, v)) if isinstance(v, tuple) else [str(v)] if v is not None else None
        return [y.strip() for x in got for y in x.split(",") if y.strip()] if got and any(s.startswith("split") for s in rest) else got
