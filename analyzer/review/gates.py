"""요청이 지나는 문(인증·인가를 정하는 설정·필터·미들웨어)을 찾아, 스택별 안내와 함께 검토할 코드 옆에 붙인다.

왜: 인가 문제의 답은 대부분 컨트롤러가 아니라 보안 설정·게이트웨이·필터·프록시 설정에 있다. 판정하는 AI 가 그 파일을 찾아 열지 않으면
"미들웨어가 막을 것이다" 로 닫거나 "확인이 없다" 로 올린다. 그래서 코드로 할 수 있는 일을 먼저 해 둔다.
  1) 이 요청이 지날 만한 문을 찾아 바깥 → 안쪽 순서로 줄 번호와 함께 붙인다 (게이트웨이·프록시·Ingress 가 다른 레포에 있어도).
  2) 그 문에 나온 낱말(시그니처)에 맞는 안내 카드(skills/gates/*.md)만 골라 붙인다. 전부 붙이지 않는다 — 분량이 곧 비용이다.
판정은 하지 않는다. 어디를 읽고 무엇을 따질지만 정한다. 검토 팩(skills/review_pack.py)과 대시보드 AI 가 같이 쓴다.
"""
from __future__ import annotations

import importlib.util
import os
import threading
from functools import lru_cache
from pathlib import Path

from ..common import read_source, walk_files
from .settle import AUTH_CATS  # noqa: F401  (문과 안내를 붙이는 후보 유형)

SKILLS = Path(__file__).resolve().parents[2] / "skills"
MAX_BYTES = 600_000
MANIFEST = ("pom.xml", "build.gradle", "build.gradle.kts", "package.json", "go.mod", "requirements.txt", "pyproject.toml", "composer.json", "gemfile", "pipfile", "setup.py")
NOT_PRODUCT = {"test", "tests", "__tests__", "spec", "specs", "e2e", "testdata", "fixtures", "mocks", "examples", "example", "docs", "samples"}
EDGE = 3                                                      # 이 층까지는 서비스 바깥 (레포가 달라도 이 서비스로 오는 길이면 붙인다)
CONFIG_EXT = (".yml", ".yaml", ".tpl", ".json", ".toml", ".tf", ".conf", ".nginx", ".tmpl", ".template", ".vhost", ".htaccess", ".xml", ".ini", ".properties", ".cfg", ".config")
# 흔한 낱말이라 같은 파일에 이것도 있어야 문으로 친다
NEED = {"ports:": ("services:",), "functions:": ("provider:",), "gateway:": ("cloud:",), "function handle(": ("$next",), "export const config": ("matcher",),
        "@annotation(": ("@Around", "@Before"), ".apply(": ("forRoutes", "MiddlewareConsumer"), ".mount(": ("FastAPI", "Starlette", "APIRouter"),
        "process_request(": ("get_response", "MiddlewareMixin"), "process_view(": ("get_response", "MiddlewareMixin"), "GlobalFilter ": ("exchange", "chain"),
        "RouteLocator ": ("builder", "routes("), "type: LoadBalancer": ("kind: Service",), "type: NodePort": ("kind: Service",), "InvokeAsync(": ("HttpContext",),
        ".Route(": (".Use(", "chi."), "mount ": ("routes.draw",), "deny all": ("location", "<", "server"), "ProxyPass": ("ProxyPass",)}
# 이 낱말로 찾은 문은 인증과 상관없는 일이 많다 → 파일 안에 인증 낱말이 하나도 없으면 버린다
AUTH_WORDS = ("auth", "login", "token", "session", "role", "permission", "admin", "401", "403", "forbidden", "unauthor", "jwt", "principal", "guard", "credential",
              "signin", "acl", "deny", "whitelist", "allowlist", "member", "permit", "protect")
SURE = {"proxy", "kubernetes", "mesh-apigw", "spring-gateway", "spring-security", "shiro"}      # 스택 자체가 문이라 위 거르기를 하지 않는다
VERSION_KEYS = ("spring-boot", "spring-security", "spring-cloud", "spring-webmvc", "springframework", "shiro", "sa-token", "struts", "\"next\"", "\"express\"", "@nestjs/core", "\"fastify\"",
                "\"koa\"", "next-auth", "express-jwt", "passport", "django", "djangorestframework", "flask", "fastapi", "starlette", "laravel/framework", "symfony/", "codeigniter", "rails", "devise", "pundit",
                "gin-gonic/gin", "labstack/echo", "gofiber/fiber", "go-chi/chi", "gorilla/mux", "targetframework", "microsoft.aspnetcore", "egovframe", "\"php\"")
MAIN_FILE = ("security", "auth", "config", "app.", "main.", "server.", "index.", "kernel", "settings", "middleware", "urls", "routes", "web.", "program", "startup", "application", "interceptor", "filter", "guard")
COMMON_DIR = ("common", "core", "shared", "security", "framework", "infra", "base", "starter", "lib")
STOP = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "HTTP", "UNAUTHORIZED", "FORBIDDEN", "OK", "TRUE", "FALSE", "NULL", "JSON", "UTF_8", "AUTHORIZATION", "BEARER", "STATELESS"}


@lru_cache(maxsize=1)
def _lib():
    """카드 파일을 읽는 코드는 skills/skilllib.py 하나만 둔다 (스킬 폴더만 따로 쓰는 경우와 같은 형식)"""
    spec = importlib.util.spec_from_file_location("ca_skilllib", SKILLS / "skilllib.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@lru_cache(maxsize=1)
def stacks() -> dict:
    """스택 id → {title, exts, signals, doors, layer, order, cards: [...]}. 스킬 폴더가 없으면 빈 사전 (안내 없이 돌아간다)"""
    out = {}
    try:
        lib = _lib()
        for p in sorted((SKILLS / "gates").glob("*.md")):
            info, secs, _errs = lib.parse_gate(p)
            out[info["id"]] = {**info, "cards": secs}
    except (OSError, AttributeError, ImportError):
        return {}
    return out


# ------------------------------------------------------------------ 줄 묶음 찾기 (정규식 없이)
def _indent(s: str) -> int:
    return len(s) - len(s.lstrip())


def _code_of(line: str) -> str:
    """괄호를 셀 때 볼 글자만: 문자열 안과 줄 끝 주석은 뺀다"""
    out, q, i = [], "", 0
    while i < len(line):
        c = line[i]
        if q:
            if c == "\\":
                i += 1
            elif c == q:
                q = ""
        elif c in "\"'`":
            q = c
        elif line.startswith("//", i) and (i == 0 or line[i - 1] != ":"):
            break
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _balanced(ls: list, i: int, limit: int = 220) -> int:
    """i 줄에서 연 괄호가 다 닫히는 줄 (0부터). 다음 줄이 이어지는 꼴(`{`, `.x(`, `->x(`)이면 계속 간다"""
    depth, j, n = 0, i, len(ls)
    while j < n and j - i < limit:
        for c in _code_of(ls[j]):
            depth += c in "([{"
            depth -= c in ")]}"
        if depth <= 0:
            k = j + 1
            while k < n and not ls[k].strip():
                k += 1
            nx = ls[k].strip() if k < n else ""
            if not nx.startswith(("{", ".", "->", "?.", "=>")) or ls[j].rstrip().endswith(";"):
                return j
            j = k
            continue
        j += 1
    return min(n - 1, i + limit)


def _by_indent(ls: list, i: int, limit: int = 220) -> int:
    ind, j, end = _indent(ls[i]), i + 1, i
    while j < len(ls) and j - i < limit:
        t = ls[j].strip()
        if t and _indent(ls[j]) <= ind and not t.startswith((")", "]", "}")):
            break
        if t:
            end = j
        j += 1
    return end


def _notes_above(ls: list, i: int) -> int:
    """바로 위에 붙은 표시(@…, [Attribute], #[…]) 가 시작하는 줄"""
    j = i
    while j > 0 and i - j < 12:
        t = ls[j - 1].strip()
        if t.startswith(("@", "[", "#[")) or t.endswith(")") and j - 2 >= 0 and ls[j - 2].strip().startswith("@"):
            j -= 1
        else:
            break
    return j


def _trim(ls: list, a: int, b: int) -> tuple:
    while b > a and not ls[b].strip():
        b -= 1
    while a < b and not ls[a].strip():
        a += 1
    return a, b


def _yaml_doc(ls: list, i: int) -> tuple:
    a = i
    while a > 0 and not ls[a].startswith("---"):
        a -= 1
    b = i + 1
    while b < len(ls) and not ls[b].startswith("---"):
        b += 1
    if ls[a].startswith("---"):
        a += 1
    return _trim(ls, a, max(a, b - 1))


def block(ls: list, i: int, ext: str) -> tuple:
    """i 번째 줄(0부터)에 걸린 문 코드의 범위 (시작, 끝) — 함수·문장·설정 묶음"""
    n = len(ls)
    line = ls[i]
    t = line.strip()
    if ext in (".yml", ".yaml", ".tpl"):
        a, b = _yaml_doc(ls, i)
        if b - a < 70:
            return a, b
        p = i
        while p > 0 and (not ls[p].strip() or _indent(ls[p]) >= _indent(line)):
            p -= 1
        e = _by_indent(ls, p)
        return (p, e) if e - p < 60 else (i, _by_indent(ls, i))
    if ext in (".xml", ".config"):
        tag = t[1:].split(">")[0].split()[0] if t.startswith("<") else ""
        for j in range(i, min(n, i + 60)):
            if tag and f"</{tag}>" in ls[j]:
                return i, j
            if tag and j == i and t.endswith("/>"):
                break
        return max(0, i - 3), min(n - 1, i + 3)
    if ext == ".ini":
        j = i + 1
        while j < n and not ls[j].startswith("["):
            j += 1
        return i, j - 1
    if ext in (".properties", ".cfg"):
        return i, i
    if ext in (".conf", ".nginx", ".tmpl", ".template", ".vhost", ".htaccess", ".json", ".toml", ".tf"):
        if n <= 90 and ext != ".json":
            return _trim(ls, 0, n - 1)
        if "{" in line or t.startswith("<"):
            a = i
        else:                                                 # 지시어 한 줄이면 그것을 감싼 블록
            a, depth = i, 0
            while a > 0:
                a -= 1
                c = _code_of(ls[a])
                depth += c.count("}") - c.count("{")
                if depth < 0:
                    break
        if t.startswith("<"):
            return i, min(n - 1, i + 14)
        b = _balanced(ls, a)
        return (a, b) if b - a < 80 else (max(0, i - 6), min(n - 1, i + 6))
    if ext in (".py", ".rb", ".erb"):
        a = _notes_above(ls, i) if ext == ".py" else i
        if t.startswith("@"):
            j = i
            while j < n - 1 and ls[j].strip().startswith("@"):
                j = _balanced(ls, j) + 1
            return a, _by_indent(ls, min(j, n - 1))
        if t.startswith(("def ", "async def ", "class ")):
            e = _by_indent(ls, i)
            return a, min(n - 1, e + (1 if ext != ".py" else 0))
        e = _balanced(ls, i)
        while ext == ".rb" and e < n - 1 and ls[e].rstrip().endswith(","):
            e += 1
        return i, e
    return _notes_above(ls, i), _balanced(ls, i)


def heads(ls: list, i: int, ext: str) -> list:
    """i 줄을 감싼 묶음이 시작하는 줄들 (바깥부터, 최대 4). 클래스에 붙은 표시, 라우트 묶음, before_action 이 여기서 보인다"""
    out = []
    if ext in (".py", ".rb", ".yml", ".yaml"):
        ind = _indent(ls[i])
        for j in range(i - 1, -1, -1):
            if ls[j].strip() and _indent(ls[j]) < ind and not ls[j].lstrip().startswith(("#", "@", ")", "]")):
                ind = _indent(ls[j])
                out.append(j)
                if ind == 0:
                    break
    else:
        depth = 0
        for j in range(i - 1, max(-1, i - 3000), -1):
            c = _code_of(ls[j])
            for ch in reversed(c):
                if ch == "}":
                    depth += 1
                elif ch == "{":
                    depth -= 1
                    if depth < 0:
                        k = j
                        while k > 0 and ls[k].strip() in ("{", ""):
                            k -= 1
                        out.append(k)
                        depth = 0
                        break
    return sorted(set(out))[:4]


def merge(rs: list) -> list:
    out = []
    for a, b in sorted(rs):
        if out and a <= out[-1][1] + 2:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def squeeze(ls: list, rs: list, cap: int, words: tuple) -> list:
    """범위가 cap 줄을 넘으면 규칙이 적힌 줄(words 가 든 줄)과 그 둘레만 남긴다"""
    if sum(b - a + 1 for a, b in rs) <= cap:
        return rs
    keep, room = set(), cap
    for near in (1, 0):
        for a, b in rs:
            for n in [a, a + 1] + [n for n in range(a, b + 1) if any(w in ls[n] for w in words)]:
                for m in range(max(a, n - near), min(b, n + near) + 1):
                    if m not in keep and room > 0:
                        keep.add(m)
                        room -= 1
    for a, b in rs:                                           # 남은 자리는 앞에서부터 채운다
        for n in range(a, b + 1):
            if room <= 0:
                break
            if n not in keep:
                keep.add(n)
                room -= 1
    return merge([(n, n) for n in sorted(keep)])


# ------------------------------------------------------------------ 문 지도
def _parents(rel: str) -> list:
    """'a/b/c' → ['a', 'a/b']"""
    ps = rel.split("/")[:-1]
    return ["/".join(ps[:k]) for k in range(1, len(ps) + 1)]


COMMON_NAME = {"api", "web", "app", "apps", "server", "service", "services", "backend", "frontend", "front", "back", "main", "src", "user", "users", "auth", "admin", "common", "config",
               "gateway", "client", "test", "data", "site", "home", "root", "code", "public"}


def points(name: str, text: str) -> bool:
    """설정 글이 이 이름의 서비스를 가리키는가. 흔한 이름(api, user)과 짧은 이름은 주소나 이름 칸에 그대로 적혔을 때만"""
    if len(name) >= 4 and name not in COMMON_NAME:
        return name in text
    for lead in ("//", "name: ", "service: ", "servicename: ", "host: ", "server ", "backend: ", "upstream "):
        p = text.find(lead + name)
        while p >= 0:
            end = text[p + len(lead) + len(name):][:1]
            if not end.isalnum() and end not in ("-", "_"):
                return True
            p = text.find(lead + name, p + 1)
    return False


class Door:
    __slots__ = ("stack", "layer", "file", "module", "at", "title", "text")

    def __init__(self, stack, layer, file, module, at, title):
        self.stack, self.layer, self.file, self.module, self.at, self.title, self.text = stack, layer, file, module, at, title, None


def _ext(rel: str) -> str:
    base = rel.rsplit("/", 1)[-1].lower()
    return ".htaccess" if base == ".htaccess" else os.path.splitext(base)[1]


class GateMap:
    """소스 폴더 하나의 문 지도. 파일은 한 번만 훑고, 요청마다 거기서 고른다."""

    def __init__(self, root: Path, files: list | None = None, read=None):
        self.root, self._read, self._ls, self._defs = Path(root), read, {}, None
        self.files = files if files is not None else [f.relative_to(self.root).as_posix() for f in walk_files(self.root)]
        self.doors, self.found, self.modules, self.edge_text, self.versions_at = [], set(), {""}, {}, {}
        self._scan()

    def lines(self, rel: str) -> list:
        if rel not in self._ls:
            try:
                self._ls[rel] = (self._read(rel) if self._read else read_source(self.root / rel)).split("\n")
            except (OSError, ValueError):
                self._ls[rel] = []
        return self._ls[rel]

    def module(self, rel: str) -> str:
        d = rel.rsplit("/", 1)[0] if "/" in rel else ""
        while d and d not in self.modules:
            d = d.rsplit("/", 1)[0] if "/" in d else ""
        return d

    def _scan(self) -> None:
        st = stacks()
        by_ext: dict = {}
        for s in st.values():
            for e in s["exts"]:
                by_ext.setdefault(e, []).append(s)
        absent = {w for s in st.values() for c in s["cards"] for w in c["absent"]}
        todo = []
        for rel in self.files:
            base = rel.rsplit("/", 1)[-1].lower()
            if base in MANIFEST or base.endswith(".csproj"):
                self.modules.add(rel.rsplit("/", 1)[0] if "/" in rel else "")
                self.versions_at.setdefault(rel.rsplit("/", 1)[0] if "/" in rel else "", []).append(rel)
            if _ext(rel) in by_ext and not base.endswith((".min.js", ".d.ts", "-lock.json", ".lock")) and not NOT_PRODUCT & set(rel.lower().split("/")[:-1]):
                todo.append(rel)
        for rel in todo:
            try:
                if (self.root / rel).stat().st_size > MAX_BYTES:
                    continue
            except OSError:
                continue
            text = "\n".join(self.lines(rel))
            for w in absent - self.found:
                if w in text:
                    self.found.add(w)
            low = None
            for s in by_ext[_ext(rel)]:
                at = [w for w in s["doors"] if w in text and all_near(w, text)]
                if not at:
                    continue
                low = low if low is not None else text.lower()
                if s["id"] not in SURE and not any(w in low for w in AUTH_WORDS):
                    continue
                ls = self.lines(rel)
                hits = [i for i, l in enumerate(ls) if any(w in l for w in at) and not l.lstrip().startswith(("import ", "from ", "//", "*", "#", "/*", "using ", "package "))]
                if hits:
                    self.doors.append(Door(s["id"], s["layer"], rel, self.module(rel), hits[:60], s["title"]))
                    if s["layer"] <= EDGE:
                        self.edge_text[rel] = low
            if len(self._ls) > 400:                           # 문이 없는 파일의 글은 들고 있지 않는다
                keep = {d.file for d in self.doors}
                self._ls = {k: v for k, v in self._ls.items() if k in keep}

    # ---------------------------------------------------------- 요청 하나
    def _names(self, mod: str) -> list:
        """이 서비스가 프록시·게이트웨이·배포 설정에서 불릴 만한 이름"""
        out = []
        for part in [mod.rsplit("/", 1)[-1]] if mod else []:
            p = part.lower()
            out.append(p)
            for suf in ("-service", "-api", "-server", "-svc", "-backend", "-app", "_service", "_api"):
                if p.endswith(suf) and len(p) - len(suf) >= 3:
                    out.append(p[:-len(suf)])
        return [x for x in out if len(x) >= 2]

    def doors_for(self, rel: str, path: str = "", via: tuple = ()) -> list:
        """이 파일의 진입점으로 오는 요청이 지날 만한 문 (바깥 → 안쪽)"""
        mod = self.module(rel)
        own = [d for d in self.doors if d.layer > EDGE and d.module == mod]
        have = {d.stack for d in own}
        if not have & {"spring-security", "servlet", "shiro"} or mod == "":          # 보안 설정이 공통 모듈에 있는 경우
            top = mod.split("/")[0]
            own += [d for d in self.doors if d.layer > EDGE and d.module != mod and d not in own and
                    (any(w in d.module.lower().rsplit("/", 1)[-1] for w in COMMON_DIR) or mod == "" and not d.module) and (not top or d.file.split("/")[0] == top or "/" not in mod)]
            if not {d.stack for d in own} & (SURE | {"servlet"}) and mod:                # 라이브러리 모듈의 컨트롤러: 같은 프로젝트에서 보안 설정을 가진 모듈
                self.edges_to(mod)
                own += [d for d in self.doors if d.stack in ("spring-security", "shiro") and d not in own and self._home(d.file) == self._home(rel)]
        ext = _ext(rel)
        langs = {s["id"] for s in stacks().values() if ext in s["exts"] or "*" in s["exts"]}
        own = [d for d in own if d.stack in langs or _ext(d.file) in CONFIG_EXT]
        names = self._names(mod)
        seg = "/" + path.strip("/").split("/")[0].lower() if path.strip("/") else ""
        if seg[1:2] in ("{", ":", "<", "["):
            seg = ""

        def near(d) -> int:
            t = self.edge_text.get(d.file, "")
            return 4 * (d.file in via) + 2 * (d.module == mod and bool(mod)) + 2 * any(points(n, t) for n in names) + (1 if seg and seg in t else 0)
        got = sorted(self.edges_to(mod, via), key=lambda d: -near(d))[:8]
        if len(own) > 4:                                       # 앱 안의 문이 많으면(라우터 파일이 수십 개) 이 요청과 가까운 것만
            stem = rel.rsplit("/", 1)[-1].split(".")[0].lower()

            def close(d) -> int:
                t, base = self.text_of(d), d.file.rsplit("/", 1)[-1].lower()
                return (3 * (d.file == rel) + 3 * (len(stem) >= 4 and stem in t) + 2 * bool(seg and seg in t) + 2 * any(w in base for w in MAIN_FILE)
                        + (d.stack in SURE) + any(w in t for w in ("/**", "anyrequest", "anyexchange", "'*'", '"*"')))
            own = sorted(own, key=lambda d: (-close(d), d.file))[:4]
        return sorted(got, key=lambda d: (d.layer, d.file)) + sorted(own, key=lambda d: (d.layer, d.file == rel, d.stack, d.file))

    def edges_to(self, mod: str, via: tuple = ()) -> list:
        """이 서비스로 오는 길에 있는 바깥 문. 설정이 이 서비스를 이름으로 가리키는 것, 그것을 다시 가리키는 더 바깥의 것(Ingress → 게이트웨이 → 서비스),
        그리고 어디로 보내는지 이름으로 알 수 없는 것(127.0.0.1:8080)은 같은 프로젝트의 것이거나 옆에 있는 배포용 폴더의 것만"""
        edge = [d for d in self.doors if d.layer <= EDGE]
        if not hasattr(self, "_to"):
            mods = [(m, self._names(m)) for m in self.modules if m]
            self._to = {f: {m for m, ns in mods if any(points(n, t) for n in ns)} for f, t in self.edge_text.items()}
            gws = {d.module for d in edge if d.stack == "spring-gateway"}
            self._above = {p for m, _n in mods for p in _parents(m)}
            for m in gws:                                     # 게이트웨이의 필터 클래스에는 대상이 안 적혀 있다 → 같은 게이트웨이의 라우트 설정과 묶어 본다
                mine = [d.file for d in edge if d.stack == "spring-gateway" and d.module == m]
                to = set().union(*(self._to.get(f, set()) for f in mine)) - {m}
                self._to.update({f: to for f in mine})
            self._homes = {self._home(m + "/x") for m, _n in mods if m not in gws}
        top, reach, got = self._home(mod + "/x") if mod else "", {mod}, []
        for _ in range(3):
            for d in edge:
                to = self._to.get(d.file, set()) - {d.module}
                here = self._home(d.file)
                beside = here not in self._homes and (mod + "/").startswith(here.rsplit("/", 1)[0] + "/" if "/" in here else "")
                if d not in got and (d.file in via or to & reach or d.module == mod or not to and (here == top or mod == "" or d.stack == "spring-gateway" or beside)):
                    got.append(d)
                    if d.module:
                        reach.add(d.module)
        return got

    def _home(self, rel: str) -> str:
        """이 파일이 속한 프로젝트 폴더: 가장 바깥 매니페스트 폴더. 없으면 다른 프로젝트를 품지 않은 가장 바깥 폴더 (group/deploy-repo)"""
        for p in _parents(rel):
            if p in self.modules or p not in self._above:
                return p
        return ""

    def text_of(self, d: Door) -> str:
        if d.text is None:
            ls = self.lines(d.file)
            d.text = "\n".join("\n".join(ls[a:b + 1]) for a, b in merge([block(ls, i, _ext(d.file)) for i in d.at])).lower()
        return d.text

    def _constants(self, rel: str, ls: list, rs: list, mod: str) -> list:
        """문 안에서 쓰는 대문자 상수(WHITE_LIST …)가 정의된 줄 → [(파일, 시작, 끝)]"""
        names, out = [], []
        for a, b in rs:
            for n in range(a, b + 1):
                cur = ""
                for ch in ls[n] + " ":
                    if ch.isalnum() or ch == "_":
                        cur += ch
                    else:
                        if len(cur) >= 4 and cur.upper() == cur and any(c.isalpha() for c in cur) and cur not in STOP and cur not in names:
                            names.append(cur)
                        cur = ""
        for nm in names[:6]:
            hit = self._assign_of(rel, nm)
            if not hit:
                for d in {x.file for x in self.doors if x.module == mod} | {f for f in self.files if f.startswith(mod + "/" if mod else "") and _ext(f) == _ext(rel) and
                                                                          any(w in f.lower() for w in ("const", "secur", "auth", "config", "whitelist", "path"))}:
                    hit = self._assign_of(d, nm)
                    if hit:
                        break
            if hit and not any(hit[0] == rel and a <= hit[1] <= b for a, b in rs):
                out.append(hit)
        return out[:3]

    def _assign_of(self, rel: str, nm: str):
        ls = self.lines(rel)
        for i, l in enumerate(ls):
            p = l.find(nm)
            if p < 0 or (p and (l[p - 1].isalnum() or l[p - 1] in "_.")):
                continue
            rest = l[p + len(nm):].lstrip()
            if rest[:1] in ("=", ":") and not rest.startswith(("==", "::", "=>")) or rest.startswith("[]"):
                return rel, i, min(_balanced(ls, i, 30), i + 14)
        return None

    def shown(self, d: Door, cap: int, path: str, names: list) -> list:
        """이 문에서 보여 줄 줄 범위 [(시작, 끝)] (0부터)"""
        ls = self.lines(d.file)
        ext = _ext(d.file)
        rs = merge([block(ls, i, ext) for i in d.at])
        segs = [x for x in path.strip("/").split("/")[:2] if x and x[0] not in "{:<["]
        if len(rs) > 6 and ext in CONFIG_EXT:                  # 큰 설정 파일: 이 서비스나 주소가 나오는 묶음만
            hit = [r for r in rs if any(w in "\n".join(ls[r[0]:r[1] + 1]).lower() for w in names + [s.lower() for s in segs])]
            rs = hit or rs[:3]
        words = tuple(segs) + tuple(w for c in stacks()[d.stack]["cards"] for w in c["signals"]) + ("return", "permit", "deny", "next(")
        return squeeze(ls, rs, cap, words)

    # ---------------------------------------------------------- 이 라우트에 이름으로 붙은 검사
    def _index_defs(self) -> dict:
        """이름 → [(파일, 줄)]: 함수·클래스 정의. 라우트에 이름만 적힌 미들웨어·가드의 본문을 붙이는 데 쓴다"""
        if self._defs is None:
            self._defs = {}
            lead = ("def ", "async def ", "class ", "function ", "export function ", "export async function ", "async function ", "export default function ", "export class ",
                    "@Injectable() export class ", "func ", "public class ", "export const ", "const ", "public @interface ", "abstract class ", "final class ")
            for rel in self.files:
                if _ext(rel) not in (".py", ".js", ".ts", ".mjs", ".cjs", ".php", ".rb", ".go", ".cs", ".java", ".kt") or NOT_PRODUCT & set(rel.lower().split("/")[:-1]):
                    continue
                had = rel in self._ls
                for i, l in enumerate(self.lines(rel)):
                    t = l.strip()
                    w = next((x for x in lead if t.startswith(x)), None)
                    if not w:
                        if t.startswith(("@Service(\"", "@Component(\"", "@Named(\"")):          # 표현식에서 @ss.hasPermi(…) 로 부르는 빈
                            self._defs.setdefault("@" + t.split('"')[1], []).append((rel, i))
                        continue
                    r = t[len(w):]
                    if w == "func " and r.startswith("("):    # Go 메서드: func (h *Handler) Name(
                        r = r[r.find(")") + 1:].lstrip()
                    nm = ""
                    for ch in r:
                        if ch.isalnum() or ch in "_$!?":
                            nm += ch
                        else:
                            break
                    if w in ("const ", "export const ") and not any(x in t for x in ("=>", "function", "(")):
                        continue
                    if len(nm) >= 4:
                        self._defs.setdefault(nm, []).append((rel, i))
                if not had and len(self._ls) > 600:
                    self._ls.pop(rel, None)
        return self._defs

    def _alias(self, marks: list, mod: str) -> list:
        """Laravel 처럼 따옴표 안의 별명('role:admin')으로 붙인 미들웨어: 별명을 등록한 줄 (클래스 이름이 거기 있다)"""
        words = {q.split(":")[0] for l in marks for q in l.replace('"', "'").split("'")[1::2] if 3 <= len(q.split(":")[0]) <= 40}
        if not words:
            return []
        out = []
        for f in (x for x in self.files if x.startswith(mod + "/" if mod else "") and x.lower().endswith(("http/kernel.php", "bootstrap/app.php", "config/filters.php"))):
            for l in self.lines(f):
                t = l.replace('"', "'").replace(" ", "")
                if any(f"'{w}'=>" in t for w in words):
                    out.append(l)
        return out

    def _bean(self, marks: list) -> list:
        """@PreAuthorize("@ss.hasPermi('…')") → 그 빈의 메서드 [(이름, 파일, 시작, 끝)]"""
        for l in marks:
            p = l.find("@", l.find("(") + 1 or len(l))
            if p < 0:
                continue
            bean, _dot, rest = l[p + 1:].partition(".")
            fn = "".join(c if c.isalnum() or c == "_" else " " for c in rest).split(" ")[0]
            if not bean.isidentifier() or not fn:
                continue
            defs = self._index_defs()
            for f, i in defs.get("@" + bean, []) or defs.get(bean[:1].upper() + bean[1:], []):
                ls = self.lines(f)
                n = next((n for n in range(i, len(ls)) if f" {fn}(" in ls[n] and "public" in ls[n]), None)
                if n is not None:
                    return [(f"@{bean}.{fn}", f, n, _balanced(ls, n))]
        return []

    def guards(self, rel: str, marks: list, limit: int = 2) -> list:
        """표시·라우트 줄에 이름이 적힌 검사 함수·가드의 본문 → [(이름, 파일, 시작, 끝)]"""
        names, out = [], self._bean(marks)
        if rel.endswith(".php"):
            marks = marks + self._alias(marks, self.module(rel))
        for l in marks:
            cur = ""
            for ch in l + " ":
                if ch.isalnum() or ch in "_$!?":
                    cur += ch
                else:
                    if len(cur) >= 4 and cur not in names and any(w in cur.lower() for w in AUTH_WORDS + ("require", "ensure", "check", "verify", "only", "owner", "user")):
                        names.append(cur)
                    cur = ""
        if not names:
            return []
        defs, mod = self._index_defs(), self.module(rel)
        for nm in names:
            hits = [h for h in defs.get(nm, []) if self.module(h[0]) == mod] or defs.get(nm, [])[:1]
            for f, i in hits[:1]:
                ls = self.lines(f)
                a, b = block(ls, i, _ext(f))
                body = "\n".join(ls[a:b + 1]).lower()
                if b > a and any(w in body for w in AUTH_WORDS) and not any(f == x[1] and a <= x[3] and x[2] <= b for x in out):
                    out.append((nm, f, a, b))
        return out[:limit]

    def versions(self, rel: str) -> list:
        """판단이 갈리는 프레임워크 버전 줄 → ['파일:줄  글']"""
        out, d = [], self.module(rel)
        while True:
            for f in self.versions_at.get(d, []):
                ls = self.lines(f)
                for i, l in enumerate(ls):
                    low = l.lower()
                    if any(k in low for k in VERSION_KEYS) and len(out) < 6:
                        t = l.strip()
                        if "<artifactid>" in low or "<groupid>" in low:         # Maven 은 버전이 다음 줄에 있다
                            nx = next((x.strip() for x in ls[i + 1:i + 3] if "<version>" in x.lower()), "")
                            if not nx:
                                continue
                            t += " " + nx
                        out.append(f"{f}:{i + 1}  {t[:140]}")
            if out or not d:
                return out[:5]
            d = d.rsplit("/", 1)[0] if "/" in d else ""

    # ---------------------------------------------------------- 카드 고르기
    def cards(self, texts: dict, limit: int = 6) -> list:
        """texts: 스택 → 그 문에서 보여 준 글 ('' = 검토할 함수 자신). 신호가 실제로 보인 카드만 고른다"""
        own, ver = texts.get("", ""), texts.get("@버전", "").lower()
        picked = []
        for sid, s in stacks().items():
            seen = own + "\n" + texts.get(sid, "")
            on = sid in texts or any(w in own for w in s["signals"]) or "*" in s["exts"]
            if not on:
                continue
            for n, c in enumerate(s["cards"]):
                hit = [w for w in c["signals"] if w in seen or w.lower() in ver and any(k in w.lower() for k in VERSION_KEYS)]
                if not hit:
                    continue
                if c["absent"]:                                # '…가 없으면' 카드: 저장소에 그것이 있으면 이미 풀린 문제라 싣지 않는다
                    if any(w in self.found for w in c["absent"]):
                        continue
                    picked.append((0, s["layer"], n, c, "이 저장소 어디에서도 " + "·".join(f"`{w}`" for w in c["absent"][:3]) + " 을 찾지 못했다."))
                    continue
                share = min(sum(w in x["signals"] for x in s["cards"]) for w in hit)          # 그 스택의 여러 카드에 나오는 흔한 신호면 뒤로
                rank = 1 if share <= 1 else 2 if share == 2 else 3
                picked.append((rank + (2 if "*" in s["exts"] else 0), s["layer"], n, c, ""))
        picked.sort(key=lambda x: x[:3])
        by_stack: dict = {}
        for x in picked:
            by_stack.setdefault(x[3]["type"], []).append(x)
        got, turn = [], 0
        while len(got) < min(limit, len(picked)):              # 바깥 층의 카드가 자리를 다 차지하지 않게 스택마다 하나씩 돌아가며 고른다
            for sid in sorted(by_stack, key=lambda k: -by_stack[k][0][1]):
                if turn < len(by_stack[sid]) and len(got) < limit:
                    got.append(by_stack[sid][turn])
            turn += 1
        return [(c, note) for _r, _l, _n, c, note in sorted(got, key=lambda x: (x[1], x[2]))]


def all_near(w: str, text: str) -> bool:
    need = NEED.get(w)
    return not need or any(x in text for x in need)


def card_text(c: dict, note: str = "") -> str:
    f = c["text"]
    return (f"- **{c['title']}** [{c['id']}]" + (f" — {note}" if note else "") + f"\n  - 확인: {f.get('확인', '')}\n  - 뚫림: {f.get('뚫림', '')}\n  - 막힘: {f.get('막힘', '')}")


# ------------------------------------------------------------------ 문 하나를 통째로 보기: 이 문을 지나는 주소가 전부 제대로 막히는가
LIST = 40


def groups(gm: GateMap, entries: list, limit: int = 20, skip=lambda f: False) -> tuple:
    """entries [{method, path, file, line}] 가 지나는 문 묶음 → (목록, 넣지 못한 수). 문 하나 = 바깥 설정 파일 하나, 또는 한 서비스(게이트웨이) 안의 같은 스택"""
    by_mod, by_door, out = {}, {}, []
    for e in entries:
        by_mod.setdefault(gm.module(e["file"]), []).append(e)
    for d in gm.doors:
        if not (skip(d.file) and d.layer > EDGE):
            by_door.setdefault((d.stack, d.file if d.layer <= EDGE and d.stack != "spring-gateway" else d.module), []).append(d)
    for ds in by_door.values():
        mine = [e for m, es in by_mod.items() if any(d in gm.edges_to(m) for d in ds) for e in es] if ds[0].layer <= EDGE else by_mod.get(ds[0].module, [])
        if mine:                                              # 지나는 주소를 하나도 모르면 물을 것이 없다
            out.append((sorted(ds, key=lambda d: (-len(gm.text_of(d)), d.file))[:4], sorted(mine, key=lambda e: (e["method"] in ("GET", "HEAD"), e["path"], e["method"]))))
    out.sort(key=lambda g: (g[0][0].stack not in SURE, -min(60, len(g[1])), g[0][0].layer, g[0][0].file))
    return [_group(gm, ds, es) for ds, es in out[:limit]], max(0, len(out) - limit)


def _group(gm: GateMap, ds: list, es: list) -> dict:
    def text(rs_of):
        return "\n".join(gm.lines(f)[n] for f, rs in rs_of for a, b in rs for n in range(a, b + 1))
    d, words = ds[0], [w for w in {e["path"].strip("/").split("/")[0].lower() for e in es[:LIST]} if len(w) > 2]
    parts = [(x.title, x.file, gm.shown(x, 90 if len(ds) == 1 else 50, "", words)) for x in ds]
    extra = []
    for _t, f, rs in parts:
        if d.layer > 2:
            extra += [("위 문이 쓰는 목록", cf, a, b) for cf, a, b in gm._constants(f, gm.lines(f), rs, d.module)]
        if d.layer > EDGE:
            extra += [(f"검사 `{nm}` 의 본문", gf, a, b) for nm, gf, a, b in gm.guards(f, [gm.lines(f)[n] for a, b in rs for n in range(a, b + 1)], 3)]
    for t, f, a, b in extra[:6]:
        if not any(f == pf and x <= a and b <= y for _t, pf, rs in parts for x, y in rs):
            parts.append((t, f, squeeze(gm.lines(f), [(a, b)], 40, ("return", "throw", "raise", "next(", "40", "if"))))
    vers = gm.versions(d.file) or gm.versions(es[0]["file"])
    cards = gm.cards({d.stack: text([(f, rs) for _t, f, rs in parts]), "@버전": "\n".join(vers)}, 8)
    first = parts[0][2]
    return {"stack": d.stack, "title": d.title, "file": d.file, "start": first[0][0] + 1, "end": first[-1][1] + 1, "parts": parts, "vers": vers, "cards": cards, "entries": es,
            "cost": sum(b - a + 1 for _t, _f, rs in parts for a, b in rs) + min(LIST, len(es)) + 4 * len(cards)}


def group_text(gm: GateMap, g: dict) -> str:
    """문의 코드 + 이 문을 지나는 주소 + 문마다 확인할 것"""
    out = ["## 문의 코드"]
    for t, f, rs in g["parts"]:
        out += ["", f"**{t}** · `{f}`"] + _fence(gm.lines(f), rs)
    if g["vers"]:
        out += ["", "**버전** (동작이 버전에 따라 다르다): " + " / ".join(f"`{v}`" for v in g["vers"])]
    es = g["entries"]
    out += ["", f"## 이 문을 지나는 주소 {len(es)}개" + (f" (바꾸는 요청부터 {LIST}개만 적었다)" if len(es) > LIST else "")]
    out += [f"- `{e['method']} {e['path']}` · `{e['file']}:{e['line']}`" for e in es[:LIST]]
    if g["cards"]:
        out += ["", ASK.replace("이 요청의 메서드와 경로를", "위 주소를")] + [card_text(c, n) for c, n in g["cards"]]
    return "\n".join(out)


# ------------------------------------------------------------------ 대시보드
_LOCK = threading.Lock()


def for_state(state):
    """대시보드가 불러온 분석의 문 지도. 분석마다 한 번만 만든다"""
    with _LOCK:
        gm = getattr(state.g, "_gates", None)
        if gm is None:
            from .agent import Workspace
            gm = state.g._gates = GateMap(Path(state.root), [f"{r}/{f}" for r, f in Workspace(state)._texts()])
    return gm


def for_repo(state, repo: str, limit: int = 20) -> list:
    """이 레포로 오는 요청이 지나는 문 묶음 (바깥 문은 다른 레포에 있어도)"""
    es = [{"method": e.get("method") or "", "path": e.get("path") or "", "file": f"{e['repo']}/{e['file']}", "line": int(e.get("line") or 0)}
          for e in state.g.entries.values() if e.get("repo") == repo and e.get("file")]
    return groups(for_state(state), es, limit)[0] if es else []


def overview(state, repo: str) -> str:
    """레포 하나를 훑는 AI 에게 주는 문 목록과 뚫리는 경우 (코드는 싣지 않는다)"""
    out, cards = [], {}
    for g in for_repo(state, repo, 10):
        out.append(f"- {g['title']}: " + ", ".join(f"{f}:{rs[0][0] + 1}" for _t, f, rs in g["parts"] if rs) + f" — 지나는 주소 {len(g['entries'])}개")
        cards.update({c["id"]: c for c, _n in g["cards"][:4]})
    if not out:
        return ""
    return ("## 이 레포로 오는 요청이 지나는 문 (여기 빠진 곳이 있으면 여러 주소가 함께 열린다. 파일을 열어 주소를 하나씩 대 본다)\n" + "\n".join(out)
            + "".join(f"\n- 확인: {c['title']} — 뚫림: {c['text'].get('뚫림', '')}" for c in list(cards.values())[:10]))


def addendum(state, c: dict, doors: dict, log=lambda m: None) -> str:
    """인증·인가 후보의 자료 뒤에 붙일 글. 같은 문을 앞에서 이미 실었으면(doors) 코드는 다시 싣지 않는다. 다른 유형이면 빈 글"""
    if str(c.get("cat") or "").upper() not in AUTH_CATS and str(c.get("type") or "").upper() not in AUTH_CATS:
        return ""
    try:
        r = for_candidate(state, c)
        if not r:
            return ""
        was, sig = doors.get(r.sig(), ""), r.sig()
        doors.setdefault(sig, f"`{r.method} {r.path}` 후보" if r.path else "앞의 후보")
        return "\n\n" + r.text(was if sig else "")
    except Exception as e:  # noqa: BLE001
        log(f"  - 요청이 지나는 문을 붙이지 못함: {type(e).__name__}: {e}")
        return ""


def _entry_named(g, name: str) -> str:
    """'DELETE /orders/{id}' 라고 적힌 진입점의 함수"""
    m, _, p = str(name or "").strip().strip("`").partition(" ")
    p = p.strip().split(" ")[0] if p else ""
    return next((f for f, e in g.entries.items() if p and (e.get("method") or "").upper() == m.upper() and e.get("path") == p), "")


def for_candidate(state, c: dict):
    """후보나 발견 하나의 요청이 지나는 문과 안내 → Request. 문을 못 찾았으면 None"""
    g = state.g
    if isinstance(c.get("entry"), str):                       # AI 가 보고한 발견: 진입점이 글로 적혀 있다
        fid = c["fid"] if c.get("fid") in g.funcs else _entry_named(g, c["entry"])
        fn = g.funcs.get(fid) or {}
        c = {**c, "entry": None, "fid": fid, **({"repo": fn["repo"], "file": fn["file"], "line": fn["line"]} if fn else {})}
    fid = c.get("fid") or next((f for f, e in g.entries.items() if (e["repo"], e["file"]) == (c.get("repo"), c.get("file")) and
                                (g.funcs.get(f) or {}).get("line", 1 << 30) <= (c.get("line") or 0) <= (g.funcs.get(f) or {}).get("end_line", 0)), "")
    fn, e = g.funcs.get(fid) or {}, c.get("entry") or g.entries.get(fid) or {}
    repo, file, line = c.get("repo") or "", c.get("file") or "", int(c.get("line") or 1)
    if not file:
        return None
    here = (fn.get("repo"), fn.get("file")) == (repo, file) and fn.get("line")
    a, b = (fn["line"], fn.get("end_line") or line) if here else (line, line)
    route = (f"{e.get('repo') or repo}/{e['file']}", int(e.get("line") or 0)) if e.get("file") else ()
    via = tuple(f"{v['repo']}/{v['file']}" for v in e.get("via") or [] if isinstance(v, dict) and v.get("file"))
    return Request(for_state(state), f"{repo}/{file}", a, b, str(e.get("method") or ""), str(e.get("path") or ""), route, via) or None


NO_DOOR = """## 이 요청이 지나는 문{req}
**도구가 찾은 문이 없다.** 게이트웨이·프록시·보안 설정·필터·미들웨어·가드·함수에 붙은 표시를 저장소에서 찾아봤지만 없었다.
이 서비스를 시작하는 파일(앱을 만들고 라우트를 다는 곳)을 한 번 열어 정말 없는지 확인한다. 거기에도 없고 본문에도 검사가 없으면 **누구나 부를 수 있다**.
저장소 밖의 게이트웨이가 막아 줄지도 모른다는 것은 문제없다고 닫을 이유가 아니다 — 결론은 그대로 내고 그 조건을 함께 적는다."""
ASK = "### 문마다 확인할 것 — 이 요청의 메서드와 경로를 그대로 대 보고 줄 번호로 답한다"


def _fence(ls: list, rs: list, focus: set = frozenset()) -> list:
    out, prev = ["```"], None
    for a, b in rs:
        if prev is not None and a > prev + 1:
            out.append(f"      … ({a - prev - 1}줄 생략)")
        out += [f"{n + 1:>5}{'>' if n in focus else ' '} {ls[n][:200].rstrip()}" for n in range(a, b + 1) if n < len(ls)]
        prev = b
    return out + ["```"]


class Request:
    """요청 하나가 지나는 문과 안내. text() 가 검토할 코드 옆에 붙일 글이다"""

    def __init__(self, gm: GateMap, rel: str, start: int, end: int, method: str = "", path: str = "", route: tuple = (), via: tuple = (), room: int = 130, limit: int = 6):
        self.gm, self.rel, self.method, self.path = gm, rel, method, path
        ls = gm.lines(rel)
        ext = _ext(rel)
        i = min(max(0, start - 1), max(0, len(ls) - 1))
        texts, self.parts = {}, []
        marks, own, a = [], [], i
        if ls:
            a = _notes_above(ls, i)
            own = [(a, i)] if a < i else []
            for h in heads(ls, i, ext):
                own.append((_notes_above(ls, h), h))
                if ext in (".rb", ".php", ".java", ".kt", ".cs", ".ts", ".js"):       # 클래스 첫머리의 before_action · 생성자 미들웨어
                    own += [(n, _balanced(ls, n, 8)) for n in range(h + 1, min(len(ls), h + 60, i if ext != ".php" else h + 60))
                            if any(w in ls[n] for w in ("before_action", "skip_before_action", "->middleware(", "authorizeResource", "load_and_authorize_resource"))]
            marks += [ls[n] for x, y in own for n in range(x, min(y, x + 14) + 1)]
        body = "\n".join(ls[max(0, start - 1):end])
        texts[""] = body + "\n" + "\n".join(marks)
        rf, rl = route if route else ("", 0)
        rows = []
        if rf and rl and (rf != rel or not a < rl <= end) and gm.lines(rf):       # 라우트가 다른 자리에 선언된 경우
            rls, rx = gm.lines(rf), _ext(rf)
            k = min(rl - 1, len(rls) - 1)
            rr = merge([(k, _balanced(rls, k, 6))] + [(_notes_above(rls, h), h) for h in heads(rls, k, rx)])
            rows = [rls[n] for x, y in rr for n in range(x, y + 1)]
            texts[""] += "\n" + "\n".join(rows)
        if own:
            self.parts.append(("이 함수에 붙은 표시와 감싼 묶음", rel, merge(own), 90))
        if rows:
            self.parts.append(("라우트를 단 자리", rf, rr, 80))
        named = gm.guards(rel, marks + rows + body.split("\n")[:1])
        names, left = gm._names(gm.module(rel)), room
        ds = gm.doors_for(rel, path, via)
        for k, d in enumerate(ds):
            if left < 6:
                break
            share = max(12, min(60, left // max(1, min(3, len(ds) - k))))
            rs = gm.shown(d, share, path, names)
            dl = gm.lines(d.file)
            if d.file == rel:                                  # 검토할 함수 자신은 이미 실려 있다
                rs = [r for r in rs if not (start - 1 <= r[0] and r[1] <= end - 1)]
            if not rs:
                continue
            left -= sum(y - x + 1 for x, y in rs)
            self.parts.append((d.title, d.file, rs, d.layer * 10 + 5))
            t = "\n".join(dl[n] for x, y in rs for n in range(x, y + 1))
            for cf, cx, cy in gm._constants(d.file, dl, rs, d.module) if d.layer > 2 else []:
                self.parts.append(("위 문이 쓰는 목록", cf, [(cx, cy)], d.layer * 10 + 6))
                t += "\n" + "\n".join(gm.lines(cf)[cx:cy + 1])
                left -= cy - cx + 1
            texts[d.stack] = texts.get(d.stack, "") + "\n" + t
            if d.layer > EDGE and d.stack not in ("spring-security", "shiro", "servlet", "dotnet"):         # app.use(requireLogin) 처럼 이름만 적힌 검사
                named += [g for g in gm.guards(d.file, t.split("\n"), 2) if g not in named]
        for nm, f, x, y in named[:4]:
            self.parts.append((f"검사 `{nm}` 의 본문", f, squeeze(gm.lines(f), [(x, y)], 34, ("return", "throw", "raise", "next(", "40", "role", "if")), 85))
            texts[""] += "\n" + "\n".join(gm.lines(f)[x:y + 1])
        self.parts.sort(key=lambda p: p[3])
        shown, keep = {}, []
        for title, f, rs, order in self.parts:                 # 앞에서 보인 줄은 다시 싣지 않는다
            was = shown.setdefault(f, set())
            left_ = merge([(n, n) for x, y in rs for n in range(x, y + 1) if n not in was]) if was else rs
            if left_:
                keep.append((title, f, left_, order))
                was.update(n for x, y in left_ for n in range(x, y + 1))
        self.parts = keep
        self.vers = gm.versions(rel)
        texts["@버전"] = "\n".join(self.vers)
        self.cards = gm.cards(texts, limit)

    def __bool__(self) -> bool:
        return bool(self.gm.lines(self.rel))

    def sig(self) -> str:
        """같은 문을 다시 실었는지 보는 지문 (함수 자신에 붙은 것은 뺀다)"""
        return "|".join(f"{f}:{rs[0][0]}-{rs[-1][1]}" for _t, f, rs, order in self.parts if order < 80)

    def text(self, seen: str = "") -> str:
        """seen: 같은 문의 코드를 앞에서 이미 실은 묶음 이름 — 그러면 코드 대신 자리만, 안내도 뚫리는 경우만 적는다"""
        req = f" — 요청: `{self.method} {self.path}`".replace("` ", "`") if self.path else ""
        if not self.parts:
            return NO_DOOR.format(req=req)
        out = [f"## 이 요청이 지나는 문 (바깥 → 안쪽){req}",
               "처리 코드에 닿기 전에 지나는 설정·필터를 코드로 찾아 붙였다. 빠진 문이 있을 수 있으니, 여기 없는 설정이 의심되면 파일을 찾아 연다."]
        for n, (title, f, rs, order) in enumerate(self.parts, 1):
            at = ", ".join(f"{a + 1}-{b + 1}" if b > a else str(a + 1) for a, b in rs[:8])
            out += ["", f"**문 {n} · {title}** · `{f}:{at}`"]
            if seen and order < 80:
                out[-1] += f" — 코드는 {seen} 에 실은 것과 같다"
            else:
                out += _fence(self.gm.lines(f), rs)
        if self.vers:
            out += ["", "**버전** (동작이 버전에 따라 다르다): " + " / ".join(f"`{v}`" for v in self.vers)]
        if self.cards:
            out += ["", ASK] + [f"- **{c['title']}** [{c['id']}] — 뚫림: {c['text'].get('뚫림', '')}" + (f" {note}" if note else "") if seen else card_text(c, note) for c, note in self.cards]
        return "\n".join(out)
