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

from ..common import is_test_file, read_source, walk_files
from . import setting_lines
from .settle import AUTH_CATS  # noqa: F401  (문과 안내를 붙이는 후보 유형)

SKILLS = Path(__file__).resolve().parents[2] / "skills"
MAX_BYTES = 600_000
MANIFEST = ("pom.xml", "build.gradle", "build.gradle.kts", "package.json", "go.mod", "requirements.txt", "pyproject.toml", "composer.json", "gemfile", "pipfile", "setup.py")
NOT_PRODUCT = {"test", "tests", "__tests__", "__test__", "spec", "specs", "e2e", "testdata", "fixtures", "mocks", "__mocks__", "__snapshots__", "snapshots", "cypress", "playwright", "examples", "example", "docs", "samples",
               ".github", ".gitlab", ".circleci", ".storybook"}
EDGE = 3                                                      # 이 층까지는 서비스 바깥 (레포가 달라도 이 서비스로 오는 길이면 붙인다)
JS = (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")
STARTS = ("server", "app", "index", "main", "middleware", "proxy", "hooks", "www", "start", "bootstrap", "instrumentation", "_middleware")          # 들여오는 곳이 없어도 도는 파일
CODE_EXT = (".py", ".js", ".ts", ".mjs", ".cjs", ".php", ".rb", ".go", ".cs", ".java", ".kt")
USED, ASKED, GONE = "위 문이 쓰는 목록", "위 문이 묻는 설정", "저장소의 설정 파일에서 못 찾은 설정"          # 묶음에 적는 제목. 안내 카드의 신호로도 쓴다
LIST_WIDE = 700                                               # 주소 목록은 한 줄에 길게 적는 일이 많다
CONFIG_EXT = (".yml", ".yaml", ".tpl", ".json", ".toml", ".tf", ".conf", ".nginx", ".tmpl", ".template", ".vhost", ".htaccess", ".xml", ".ini", ".properties", ".cfg", ".config")
CDK = ("aws-cdk", "aws_cdk", "pulumi", "constructs", "apigateway", "apigw")
LABELS = ("traefik.http.routers", "forwardAuth")              # 배포 설정에만 적는 말. 코드에 나오면 그 제품이 배포 도구라서다
LABEL_EXT = (".yml", ".yaml", ".toml", ".tf", ".conf")
# 흔한 낱말이라 같은 파일에 이것도 있어야 문으로 친다
NEED = {"ports:": ("services:",), "functions:": ("provider:",), "gateway:": ("cloud:",), "function handle(": ("$next",), "export const config": ("matcher",),
        "@annotation(": ("@Around", "@Before"), ".apply(": ("forRoutes", "MiddlewareConsumer"), ".mount(": ("FastAPI", "Starlette", "APIRouter"),
        "process_request(": ("get_response", "MiddlewareMixin"), "process_view(": ("get_response", "MiddlewareMixin"), "GlobalFilter ": ("exchange", "chain"),
        "RouteLocator ": ("builder", "routes("), "type: LoadBalancer": ("kind: Service",), "type: NodePort": ("kind: Service",), "InvokeAsync(": ("HttpContext",),
        "addMethod(": CDK, "addRoutes(": CDK, "addHook(": ("onRequest", "preHandler", "preValidation", "preParsing", "onRoute"), ".Route(": (".Use(", "chi."), "mount ": ("routes.draw",), "deny all": ("location", "<", "server"), "ProxyPass": ("ProxyPass",)}
# 이 낱말로 찾은 문은 인증과 상관없는 일이 많다 → 파일 안에 인증 낱말이 하나도 없으면 버린다
AUTH_WORDS = ("auth", "login", "token", "session", "role", "permission", "admin", "401", "403", "forbidden", "unauthor", "jwt", "principal", "guard", "credential",
              "signin", "acl", "deny", "whitelist", "allowlist", "member", "permit", "protect")
SURE = {"proxy", "kubernetes", "mesh-apigw", "spring-gateway", "spring-security", "shiro"}      # 스택 자체가 문이라 위 거르기를 하지 않는다
VERSION_KEYS = ("spring-boot", "spring-security", "spring-cloud", "spring-webmvc", "springframework", "shiro", "sa-token", "struts", "\"next\"", "\"express\"", "@nestjs/core", "\"fastify\"",
                "\"koa\"", "next-auth", "express-jwt", "passport", "django", "djangorestframework", "flask", "fastapi", "starlette", "laravel/framework", "symfony/", "codeigniter", "rails", "devise", "pundit",
                "gin-gonic/gin", "labstack/echo", "gofiber/fiber", "go-chi/chi", "gorilla/mux", "targetframework", "microsoft.aspnetcore", "egovframe", "\"php\"")
MAIN_FILE = ("security", "auth", "config", "app.", "main.", "server.", "index.", "kernel", "settings", "middleware", "urls", "routes", "web.", "program", "startup", "application", "interceptor", "filter", "guard")
# 검사를 거는 자리에 나오는 말: 여기 적힌 이름은 인증 낱말이 없어도(gate, Gate) 본문을 찾아본다
REGISTERS = (".use(", "middleware", "addinterceptor(", "before_action", "depends(", "useguards(", "addfilterbefore(", "addfilterafter(", "setfilter(", ".with(", "prehandler", "onrequest", "app_guard", "before_request")
# 아무 요청도 거절하지 않는 흔한 익스프레스 부품
PLAIN = ("compression(", "cors(", "helmet", "cookieparser(", "bodyparser", "express.json(", "express.urlencoded(", "express.text(", "express.raw(", "express.static(", "morgan(", "favicon(", "i18n", "robots(",
         "methodoverride(", "responsetime(", "servestatic(", "featurepolicy(", "logger(")
PORTS = "컨테이너 배포 설정 (밖에 연 포트)"
# 요청을 받는 앱이 아니라 자료를 담거나 개발할 때만 띄우는 것
STORES = ("postgres", "postgis", "pgvector", "timescale", "mysql", "mariadb", "mongo", "redis", "valkey", "keydb", "dragonfly", "memcached", "rabbitmq", "kafka", "zookeeper", "nats", "elasticsearch", "opensearch", "minio", "clickhouse", "cassandra",
          "cockroach", "mssql", "oracle", "mailhog", "mailpit", "maildev", "mailcatcher", "adminer", "pgadmin", "phpmyadmin", "localstack", "jaeger", "prometheus", "grafana", "loki", "selenium", "qdrant", "weaviate", "meilisearch")
# 앞단이 넘겨준 것을 믿는 코드: 앱 포트로 곧장 들어오면 손님이 직접 채운다
HANDED = ("x-user", "x-member", "x-role", "x-auth", "x-account", "x-remote", "x-forwarded", "x-employee", "x-login", "x-real-ip", "x-client", "x-internal", "x-gateway", "getremoteaddr", "remote_addr", "remoteaddr", "req.ip", "request.ip",
          "clientip", "client_ip", "remoteipaddress")
KEYWORDS = {"role", "roles", "admin", "header", "secret", "key", "token", "allow", "allowed", "white", "whitelist", "public", "skip", "exclude", "open", "path", "paths", "url", "urls", "permit", "anonymous", "ip", "ips",
            "host", "hosts", "internal", "bypass", "algorithm", "issuer", "cookie", "session", "auth"}
NOUNS = ("user", "users", "session", "token", "login", "logout", "member", "username", "password")          # 검사 이름이 아니라 값의 이름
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
def _index() -> dict:
    return _lib().load()


def guide(c: dict) -> str:
    """이 후보를 낸 규칙을 다루는 안내 카드 한 장(skills/types)과 그 유형에서 막는 것으로 세는 것 · 세지 않는 것. 그 규칙의 카드가 없으면 빈 글"""
    rule, cat = str((c.get("facts") or {}).get("rule") or ""), str(c.get("cat") or c.get("type") or "").lower()
    if not rule:
        return ""
    try:
        idx = _index()
        inv = idx["inv"]["rule"]
        sid = next((s for key in (f"{cat}/{rule}", rule) for k in sorted(inv) if key == k or k.endswith("-") and key.startswith(k) for s in sorted(inv[k])), "")
        if not sid:
            return ""
        t = next(t for t in idx["types"] if t["id"] == idx["sections"][sid]["type"])
        body = [ln for ln in _lib().section_text(idx, sid).split("\n") if ln.startswith(("- **이슈**", "- **볼 것**", "- **AI 지시**", "- **오탐 구분**"))]
    except (OSError, ValueError, KeyError, StopIteration):          # 스킬 폴더가 없거나 색인이 옛것이면 안내 없이 본다
        return ""
    return f"\n\n## 이 규칙을 볼 때 — {idx['sections'][sid]['title']}\n" + "\n".join(body) + "".join(
        f"\n- **{name}**: {t[k]}" for name, k in (("방어로 세지 않는 것", "not_defense"), ("방어로 세는 것", "defense")) if t.get(k))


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
            if not nx.startswith(("{", ".", "->", "?.", "=>", "throws ")) or ls[j].rstrip().endswith(";"):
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
    """바로 위에 붙은 표시(@…, [Attribute], #[…]) 가 시작하는 줄. 여러 줄로 풀어 적은 것(@Operation(…), @ResolveField(() => X, {…}))도 넘어간다"""
    j = i
    while j > 0 and i - j < 80:
        t = ls[j - 1].strip()
        if t.startswith(("@", "[", "#[")):
            j -= 1
            continue
        if not t.endswith((")", "]")):
            break
        depth, k = 0, j - 1
        while k >= 0 and j - k < 50:
            c = _code_of(ls[k])
            depth += sum(ch in ")]}" for ch in c) - sum(ch in "([{" for ch in c)
            if depth <= 0:
                break
            k -= 1
        if depth or k < 0 or not ls[k].strip().startswith(("@", "[", "#[")):
            break
        j = k
    return j


def _notes(ls: list, i: int) -> list:
    """i 줄에 붙은 표시들과 그 줄 [(시작, 끝)]. 여러 줄짜리 설명(@Operation(description = …))은 첫 줄만 남긴다"""
    out, n = [], _notes_above(ls, i)
    while n < i:
        b = min(i - 1, _balanced(ls, n, 50))
        low = "\n".join(ls[n:b + 1]).lower()
        out.append((n, b) if b - n < 3 or any(w in low for w in AUTH_WORDS) else (n, n))
        n = b + 1
    return out + [(i, i)]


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


# ------------------------------------------------------------------ 함수의 범위
@lru_cache(maxsize=2048)
def functions(root: str, rel: str) -> tuple:
    """분석기가 구문을 읽어 안 함수들 (시작 줄, 끝 줄, 이름). 줄 모양으로 찾으면 인자를 여러 줄로 풀어 적은 함수와 이름 없는 콜백을 놓친다"""
    from ..code.extract import extract_file
    try:
        got = extract_file("", Path(root), Path(root) / rel) or {}
    except (OSError, ValueError):
        got = {}
    return tuple(sorted(((f["line"], f["end_line"], f["name"]) for f in got.get("functions") or () if f.get("kind") != "file"), key=lambda x: (x[0], -x[1])))


def _began(ls: list, i: int) -> int:
    """i 줄(0부터)이 든 문장이 시작하는 줄: .mutation(async (…) => { 에서 deletePost: procedure 까지 거슬러 올라간다"""
    at, depth = i, 0
    for j in range(i - 1, max(-1, i - 90), -1):
        for ch in reversed(_code_of(ls[j])):
            if ch in ")]}":
                depth += 1
            elif ch in "([{":
                depth -= 1
                if depth < 0:
                    if ch == "{":
                        return at
                    at, depth = j, 0                          # 이 줄에서 연 괄호 안이었다
        if depth or at == j:
            continue
        if not ls[at].lstrip().startswith((".", "?.", ")", "]", "}")) and ls[j].strip():
            return at
        at = j if ls[j].strip() else at
    return at


def around(root, rel: str, ls: list, line: int, most: int = 150) -> tuple | None:
    """그 줄이 든 함수 (시작, 끝, 이름): 이름이 있는 가장 안쪽 것. 이름 없는 콜백뿐이면 가장 바깥 것을 그것이 든 문장의 첫 줄부터. 모르면 None"""
    got = [x for x in functions(str(root), rel) if x[0] <= line <= x[1]]
    short = [x for x in got if x[1] - x[0] < most] or got[-1:]
    if not short:
        return None
    a, b, nm = next((x for x in reversed(short) if not x[2].startswith("<")), short[0])
    if nm.startswith("<"):
        a = _began(ls, a - 1) + 1
        head = ls[a - 1].strip().removeprefix("export ").removeprefix("default ").removeprefix("const ").removeprefix("let ").removeprefix("var ")
        word = head.replace("=", ":").partition(":")[0].strip().strip("'\"")
        nm = word if word.isidentifier() else nm
    return a, b, nm


# ------------------------------------------------------------------ 문 지도
def _parents(rel: str) -> list:
    """'a/b/c' → ['a', 'a/b']"""
    ps = rel.split("/")[:-1]
    return ["/".join(ps[:k]) for k in range(1, len(ps) + 1)]


COMMON_NAME = {"api", "web", "app", "apps", "server", "service", "services", "backend", "frontend", "front", "back", "main", "src", "user", "users", "auth", "admin", "common", "config",
               "gateway", "client", "test", "data", "site", "home", "root", "code", "public"}


def points(names: list, text: str) -> bool:
    """설정 글이 이 서비스를 가리키는가. names: _names 의 결과 — 맨 앞이 폴더 이름, 뒤는 -api·-service 를 뗀 이름"""
    return bool(names) and (_named(names[0], text) or any(_called(n, text) for n in names[1:]))


def _named(name: str, text: str) -> bool:
    if len(name) >= 4 and name not in COMMON_NAME:
        p = text.find(name)
        while p >= 0:
            end = p + len(name)
            if not (p and text[p - 1].isalnum()) and not text[end:end + 1].isalnum():
                return True
            p = text.find(name, p + 1)
        return False
    return _called(name, text)


def _called(name: str, text: str) -> bool:
    """흔한 이름(api, user)·짧은 이름·뒤를 뗀 이름은 주소나 이름 칸에 그대로 적혔을 때만"""
    for lead in ("//", "name: ", "service: ", "servicename: ", "host: ", "server ", "backend: ", "upstream "):
        p = text.find(lead + name)
        while p >= 0:
            end = text[p + len(lead) + len(name):][:1]
            if not end.isalnum() and end not in ("-", "_"):
                return True
            p = text.find(lead + name, p + 1)
    return False


def _seg(path: str) -> str:
    """주소의 첫 마디 (/orders). 변수면 빈 글"""
    p = path.strip("/").split("/")[0].lower()
    return "" if not p or p[0] in "{:<[" else "/" + p


def _telling(name: str, rows: list) -> bool:
    """문이 쓰는 상수 가운데 판단에 도움이 되는 것인가: 주소나 목록, 역할·헤더·비밀값의 이름. 안내 문장(TOKEN_EXPIRED = "Token has expired!")과 숫자는 아니다"""
    said = [q for r in rows for q in r.replace('"', "'").replace("`", "'").split("'")[1::2]]
    if any("/" in q for q in said) or len([q for q in said if q.strip()]) > 1:
        return True
    return bool(said) and not any(q.strip().count(" ") > 1 for q in said) and any(w in KEYWORDS for w in name.lower().split("_"))


def _over(mount: str, path: str) -> bool:
    """앞부분 mount 에 단 것이 주소 path 에 걸릴 만한가. 하위 라우터 안의 앞부분은 주소의 가운데에 나올 수 있어, 이어진 조각으로 들어 있으면 그렇다고 본다"""
    end = min((i for i in (mount.find(c) for c in "(*+?[$") if i >= 0), default=len(mount))
    want = [s for s in mount[:end].lower().split("/") if s]
    have = [s for s in path.lower().split("/") if s]
    free = lambda s: s[:1] in ":{<[*" or s == "*"  # noqa: E731
    return any(all(free(w) or free(h) or w == h or i == len(want) - 1 and end < len(mount) and h.startswith(w) for i, (w, h) in enumerate(zip(want, have[k:])))
               for k in range(max(1, len(have) - len(want) + 1))) and len(want) <= len(have) if want else True


class Door:
    __slots__ = ("stack", "layer", "file", "module", "at", "title", "text", "guards")

    def __init__(self, stack, layer, file, module, at, title, guards=()):
        self.stack, self.layer, self.file, self.module, self.at, self.title, self.text, self.guards = stack, layer, file, module, at, title, None, guards


EVERY = "모든 요청에 도는 가드 `{}`"


def _published(ls: list, at: list) -> list:
    """docker-compose 에서 앱이 밖에 연 포트: 서비스 이름 줄과 ports 줄들. 자료를 담는 서비스(postgres, redis)는 뺀다"""
    out = []
    for i in at:
        ind, top = _indent(ls[i]), i
        while top > 0 and (not ls[top].strip() or ls[top].lstrip().startswith("#") or _indent(ls[top]) >= ind):
            top -= 1
        end = _by_indent(ls, top, 120)
        img = next((l.split("image:", 1)[1].strip().strip("'\"").lower().rsplit("/", 1)[-1] for l in ls[top:end + 1] if l.lstrip().startswith("image:")), "")
        if top < i and not (img or ls[top].strip().lower()).startswith(STORES) and not ls[i].lstrip().startswith("#"):
            out += [(top, top), (i, min(end, _by_indent(ls, i, 12) if ls[i].rstrip().endswith("ports:") else i))]
    return merge(out)


def _step(line: str, text: str) -> bool:
    """웹 요청마다 도는 미들웨어가 아닌 .use( 인가: 절차 하나에만 거는 것(protectedProcedure.use(withPermission(…))), 웹소켓 · 이벤트에 거는 것(io.use((socket, next) …), db.use('query', …))"""
    if ".use(" not in line or "interceptors." in line:         # axios 의 interceptors.request.use 는 이 서버가 남에게 보내는 요청에 건다
        return ".use(" in line
    a = line.partition(".use(")[2].lstrip().removeprefix("async").lstrip()
    if a.startswith(("(socket", "socket ", "socket,")) or a[:1] in ("'", '"') and a[1:].partition(a[0])[0].isidentifier():
        return True
    return "rocedure" in line or line.lstrip().startswith(".use(") and ("rocedure" in text or "trpc" in text.lower())


def _made(t: str) -> bool:
    """함수 안에서 const 이름 = … 으로 적은 것이 함수를 만드는가. 값을 담은 지역 변수(const isAdmin = await find(…))는 검사가 아니다"""
    r = t.partition("=")[2].lstrip()
    if r.startswith((">", "async", "function")) or r.startswith("(") and r.endswith(("(", ",")):
        return True
    return "=>" in r and (r.startswith("(") or r.partition("=>")[0].strip().isidentifier() or any(w in r for w in ("(req", "(ctx", "(context", "next)")))


def _ext(rel: str) -> str:
    base = rel.rsplit("/", 1)[-1].lower()
    return ".htaccess" if base == ".htaccess" else os.path.splitext(base)[1]


class GateMap:
    """소스 폴더 하나의 문 지도. 파일은 한 번만 훑고, 요청마다 거기서 고른다."""

    def __init__(self, root: Path, files: list | None = None, read=None):
        self.root, self._read, self._ls, self._defs, self._beans = Path(root), read, {}, None, None
        self.files = files if files is not None else [f.relative_to(self.root).as_posix() for f in walk_files(self.root)]
        self._have, self._brings, self._loads = set(self.files), set(), set()
        self.doors, self.found, self.modules, self.edge_text, self.versions_at, self._everywhere = [], set(), {""}, {}, {}, []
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
            if _ext(rel) in by_ext and not base.endswith((".min.js", ".d.ts", "-lock.json", ".lock")) and not NOT_PRODUCT & set(rel.lower().split("/")[:-1]) and not is_test_file(rel):
                todo.append(rel)
        unsure = []                                            # 거는 줄은 있는데 이 파일만으로는 인증과 상관있는지 모르는 것: app.use(gate)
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
            if rel.endswith(JS):                               # 어느 파일이 어느 파일을 들여오나
                loose = any(w in text for w in ("require.context(", "import.meta.glob", "require-all", "require-dir", "autoload", "consign("))
                for l in self.lines(rel):
                    for w in ("require(", " from ", "import(", "import "):
                        p = l.find(w)
                        q = l[p + len(w):].lstrip() if p >= 0 else ""
                        if q[:1] in ("'", '"', "`") and "${" not in q:
                            self._brings.add(q[1:].split(q[0])[0].rsplit("/", 1)[-1].removesuffix(".js").removesuffix(".ts"))
                        elif q and w in ("require(", "import(") and q[0] not in "[)*" and not l.lstrip().startswith(("//", "*")):
                            loose = loose or any(x in text for x in ("readdir", "glob(", "glob.sync", "globby", "fast-glob"))
                if loose:                                      # 폴더를 읽어 한꺼번에 들여온다: 이 파일 아래에 있는 것은 이름이 안 나와도 쓰일 수 있다
                    self._loads.add(rel.rpartition("/")[0])
            low = None
            if "APP_GUARD" in text or "useGlobalGuards(" in text:                    # NestJS: 모든 요청에 거는 가드의 이름이 적힌 자리
                ls = self.lines(rel)
                self._everywhere += [text] if "useGlobalGuards(" in text else ["\n".join(ls[max(0, i - 3):i + 7]) for i, l in enumerate(ls) if "APP_GUARD" in l and not l.lstrip().startswith("import")]
            for s in by_ext[_ext(rel)]:
                at = [w for w in s["doors"] if w in text and all_near(w, text) and (w not in LABELS or _ext(rel) in LABEL_EXT)]
                if not at:
                    continue
                low = low if low is not None else text.lower()
                blind = s["id"] not in SURE and not any(w in low for w in AUTH_WORDS)
                if blind and _ext(rel) not in CODE_EXT:
                    continue
                ls = self.lines(rel)
                hits = [i for i, l in enumerate(ls) if any(w in l for w in at) and not l.lstrip().startswith(("import ", "from ", "//", "*", "#", "/*", "using ", "package ")) and not _step(l, text)]
                if blind:
                    said = [ls[i] for i in hits if any(w in ls[i].lower() for w in REGISTERS)]
                    unsure += [(s, rel, hits, said)] if said else []
                elif hits:
                    if at == ["ports:"] and not _published(ls, hits):
                        continue
                    gs = tuple(w for l in ls if "class " in l for w in [l.partition("class ")[2].split("(")[0].split("{")[0].split(" ")[0].strip()] if w.isidentifier()) if at == ["canActivate("] else ()
                    self.doors.append(Door(s["id"], s["layer"], rel, self.module(rel), hits[:60], PORTS if at == ["ports:"] else EVERY.format(next((x for x in gs if "guard" in x.lower()), gs[0])) if gs else s["title"], gs))
                    if s["layer"] <= EDGE:
                        self.edge_text[rel] = low
            if len(self._ls) > 400:                           # 문이 없는 파일의 글은 들고 있지 않는다
                keep = {d.file for d in self.doors}
                self._ls = {k: v for k, v in self._ls.items() if k in keep}
        for s, rel, hits, said in unsure[:300]:                # 거기 적힌 이름의 본문에 인증 낱말이 있으면 문이다
            if self.guards(rel, said, 1):
                self.doors.append(Door(s["id"], s["layer"], rel, self.module(rel), hits[:60], s["title"]))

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

    def inner(self, rel: str) -> list:
        """이 파일이 든 서비스가 제 안에서 거는 문"""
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
        own = [d for d in own if not d.guards or any(w in t for w in d.guards for t in self._everywhere)]          # 가드는 모든 요청에 걸었거나 이 요청에 이름을 적었을 때만 돈다. 이름을 적은 것은 guards() 가 붙인다
        used = [d for d in own if not self._idle(d)]
        own = used if any(d.stack == "node" for d in used) else own
        ext = _ext(rel)
        langs = {s["id"] for s in stacks().values() if ext in s["exts"] or "*" in s["exts"]}
        return [d for d in own if d.stack in langs or _ext(d.file) in CONFIG_EXT]

    def _idle(self, d: Door) -> bool:
        """어느 파일도 들여오지 않는 JS·TS 파일의 app.use(…) 인가 (문서에 싣는 조각, 옛 예제). 폴더를 읽어 한꺼번에 들여오는 서비스에서는 알 수 없다"""
        if d.stack != "node" or not d.file.endswith(JS) or any(not x or d.file.startswith(x + "/") for x in self._loads):
            return False
        folder, base = d.file.rpartition("/")[::2]
        stem = base.rsplit(".", 1)[0]
        if stem in self._brings or stem == "index" and folder.rsplit("/", 1)[-1] in self._brings or stem.lower().startswith(STARTS):
            return False
        text = "\n".join(self.lines(d.file))
        return not any(w in text for w in (".listen(", "createServer(", "NestFactory.", "serverless(", "defineEventHandler")) and \
            stem not in "\n".join(l for l in self.lines((d.module + "/" if d.module else "") + "package.json") if ".js" in l or ".ts" in l)

    def doors_for(self, rel: str, path: str = "", via: tuple = ()) -> list:
        """이 파일의 진입점으로 오는 요청이 지날 만한 문 (바깥 → 안쪽)"""
        mod, own = self.module(rel), self.inner(rel)
        near, seg = self.nearness(mod, via, [{"path": path}]), _seg(path)
        got = sorted(self.edges_to(mod, via), key=lambda d: -near(d))[:8]
        if len(own) > 4:                                       # 앱 안의 문이 많으면(라우터 파일이 수십 개) 이 요청과 가까운 것만
            stem = rel.rsplit("/", 1)[-1].split(".")[0].lower()

            def close(d) -> int:
                t, base = self.text_of(d), d.file.rsplit("/", 1)[-1].lower()
                return (3 * (d.file == rel) + 3 * (len(stem) >= 4 and stem in t) + 2 * bool(seg and seg in t) + 2 * any(w in base for w in MAIN_FILE)
                        + (d.stack in SURE) + any(w in t for w in ("/**", "anyrequest", "anyexchange", "'*'", '"*"')))
            own = sorted(own, key=lambda d: (-close(d), d.file))[:4]
        return sorted(got, key=lambda d: (d.layer, d.file)) + sorted(own, key=lambda d: (d.layer, d.file == rel, d.stack, d.file))

    def fronted(self, ds: list, said: str = "") -> list:
        """밖에 연 포트는 앞단을 거치지 않는 길이 있는지 볼 때만 뜻이 있다: 앞단 설정이 있거나, 앱이 앞단에서 넘긴 헤더 · 주소를 믿을 때"""
        if any(d.layer <= EDGE and d.title != PORTS for d in ds) or not any(d.title == PORTS for d in ds):
            return ds
        low = said.lower() + "\n".join(self.text_of(d) for d in ds if d.layer > EDGE)
        return ds if any(w in low for w in HANDED) else [d for d in ds if d.title != PORTS]

    def nearness(self, mod: str, via: tuple, es: list):
        """바깥 문이 이 서비스·주소와 얼마나 가까운지 재는 함수"""
        names, segs = self._names(mod), {x for x in (_seg(e["path"]) for e in es) if x}

        def near(d) -> int:
            t = self.edge_text.get(d.file, "")
            return 4 * (d.file in via) + 2 * (d.module == mod and bool(mod)) + 2 * points(names, t) + any(x in t for x in segs)
        return near

    def edges_to(self, mod: str, via: tuple = ()) -> list:
        """이 서비스로 오는 길에 있는 바깥 문. 설정이 이 서비스를 이름으로 가리키는 것, 그것을 다시 가리키는 더 바깥의 것(Ingress → 게이트웨이 → 서비스),
        그리고 어디로 보내는지 이름으로 알 수 없는 것(127.0.0.1:8080)은 같은 프로젝트의 것이거나 옆에 있는 배포용 폴더의 것만. via: 분석기가 이 길에서 읽은 설정 파일"""
        edge = [d for d in self.doors if d.layer <= EDGE]
        if not hasattr(self, "_to"):
            mods = [(m, self._names(m)) for m in self.modules if m]
            self._to = {}
            for f, t in self.edge_text.items():
                by: dict = {}
                for m, ns in mods:
                    if points(ns, t):
                        by.setdefault(m.rsplit("/", 1)[-1], []).append(m)
                near = lambda m: len(os.path.commonprefix([f.split("/"), m.split("/")]))  # noqa: E731
                self._to[f] = {m for ms in by.values() for m in ms if near(m) == max(map(near, ms))}       # 같은 이름의 서비스가 여러 묶음에 있으면 가까운 폴더의 것
            gws = {d.module for d in edge if d.stack == "spring-gateway"}
            self._above = {p for m, _n in mods for p in _parents(m)}
            for m in gws:                                     # 게이트웨이의 필터 클래스에는 대상이 안 적혀 있다 → 같은 게이트웨이의 라우트 설정과 묶어 본다
                mine = [d.file for d in edge if d.stack == "spring-gateway" and d.module == m]
                to = set().union(*(self._to.get(f, set()) for f in mine)) - {m}
                self._to.update({f: to for f in mine})
            self._homes = {self._home(m + "/x") for m, _n in mods if m not in gws}
            coded: dict = {}
            for f in self.files:
                if _ext(f) in CODE_EXT and "/" in f:
                    for h in {self._home(f), f.split("/")[0]}:
                        coded[h] = coded.get(h, 0) + 1
            self._coded = {h for h, n in coded.items() if h and n > 9}                    # 코드가 든 폴더는 배포 설정만 모아 둔 곳이 아니라 다른 서비스다 (매니페스트가 없는 PHP 저장소)
        top, reach, got = self._home(mod + "/x") if mod else "", {mod}, []
        for _ in range(3):
            for d in edge:
                to = self._to.get(d.file, set()) - {d.module}
                here = self._home(d.file)
                first = d.file.split("/")[0]
                other = here in self._coded or here == "" and "/" in d.file and first in self._coded and first != mod.split("/")[0]
                beside = here not in self._homes and not other and (mod + "/").startswith(here.rsplit("/", 1)[0] + "/" if "/" in here else "")
                if d.title == PORTS and not to and d.module and not (mod + "/").startswith(d.module + "/") and d.file not in via:      # 옆 서비스만 띄우는 배포 설정
                    continue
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
                for d in sorted({x.file for x in self.doors if x.module == mod} | {f for f in self.files if f.startswith(mod + "/" if mod else "") and _ext(f) == _ext(rel) and not NOT_PRODUCT & set(f.lower().split("/")[:-1]) and
                                                                          any(w in f.lower() for w in ("const", "secur", "auth", "config", "whitelist", "path"))}):
                    hit = self._assign_of(d, nm)
                    if hit:
                        break
            if hit and not any(hit[0] == rel and a <= hit[1] <= b for a, b in rs) and _telling(nm, self.lines(hit[0])[hit[1]:hit[2] + 1]):
                out.append(hit)
        return out[:3]

    def _told(self, rel: str, rs: list, mod: str, lost: list) -> list:
        """문의 코드가 이름으로 묻는 설정(@Value("${auth.open}") · config('gate.open'))이 적힌 자리 → [(파일, 시작, 끝)]. 같은 서비스 것만. 못 찾은 이름은 lost 에 담는다"""
        got, gone = setting_lines.told([f for f in self.files if self.module(f) in (mod, "")], self.lines, rel, rs)
        lost += [x for x in gone if x not in lost]
        return [x for x in got if "origin" not in self.lines(x[0])[x[1]].lower()]          # 다른 사이트를 허용하는 목록(CORS)은 주소 목록이 아니다

    def asks(self, rel: str, rs: list, mod: str, lost: list) -> list:
        """이 코드가 이름으로만 가리키는 목록과 설정 → [(제목, 파일, 시작, 끝)]"""
        got = [(USED, *x) for x in self._constants(rel, self.lines(rel), rs, mod)] + [(ASKED, *x) for x in self._told(rel, rs, mod, lost)]
        if rel.endswith((".java", ".kt")):
            if self._beans is None:
                self._beans = setting_lines.beans(self.files, self.lines)
            got += [(ASKED, *x) for x in setting_lines._bare(self.lines, [x for x in self._beans.get(rel.rsplit("/", 1)[-1].rsplit(".", 1)[0], []) if self.module(x[0]) == mod][:2])]
        return got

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

    def _reaches(self, d: Door, i: int, paths: list) -> bool:
        """app.use('/admin', …) 처럼 앞부분을 두고 단 줄이 이 주소들 가운데 하나에라도 걸릴 만한가. 모르면 그렇다고 본다"""
        l = self.lines(d.file)[i]
        p = l.find(".use(") if d.stack == "node" else -1
        q = l[p + 5:].lstrip() if p >= 0 else ""
        if q.lower().startswith(PLAIN) and not any(w in q.lower() for w in ("auth", "login", "admin")):
            return False
        if q[:1] not in ("'", '"', "`") or not any(paths):
            return True
        return any(_over(q[1:].split(q[0])[0], x) for x in paths)

    def shown(self, d: Door, cap: int, path: str, names: list, paths: list | None = None) -> tuple:
        """이 문에서 보여 줄 줄 범위 [(시작, 끝)] (0부터), 다른 주소에만 걸리거나 로그인과 상관없는 것이라 뺀 줄의 수"""
        ls = self.lines(d.file)
        ext = _ext(d.file)
        if d.title == PORTS:
            return _published(ls, d.at), 0
        at = [i for i in d.at if self._reaches(d, i, paths or [path])]
        rs = merge([block(ls, i, ext) for i in at])
        segs = [x for x in path.strip("/").split("/")[:2] if x and x[0] not in "{:<["]
        if len(rs) > 6 and ext in CONFIG_EXT:                  # 큰 설정 파일: 이 서비스나 주소가 나오는 묶음만
            hit = [r for r in rs if any(w in "\n".join(ls[r[0]:r[1] + 1]).lower() for w in names + [s.lower() for s in segs])]
            rs = hit or rs[:3]
        words = tuple(segs) + tuple(w for c in stacks()[d.stack]["cards"] for w in c["signals"]) + ("return", "permit", "deny", "next(")
        return squeeze(ls, rs, cap, words), len(d.at) - len(at)

    # ---------------------------------------------------------- 이 라우트에 이름으로 붙은 검사
    def _index_defs(self) -> dict:
        """이름 → [(파일, 줄)]: 함수·클래스 정의. 라우트에 이름만 적힌 미들웨어·가드의 본문을 붙이는 데 쓴다"""
        if self._defs is None:
            self._defs = {}
            lead = ("def ", "async def ", "class ", "function ", "export function ", "export async function ", "async function ", "export default function ", "export class ",
                    "@Injectable() export class ", "func ", "public class ", "export const ", "const ", "public @interface ", "abstract class ", "final class ", "module.exports.", "exports.")
            for rel in self.files:
                if _ext(rel) not in CODE_EXT or NOT_PRODUCT & set(rel.lower().split("/")[:-1]):
                    continue
                had = rel in self._ls
                rows = self.lines(rel)
                for i, l in enumerate(rows):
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
                    chained = i + 1 < len(rows) and rows[i + 1].lstrip().startswith(".use(")          # const adminProcedure = t.procedure 다음 줄부터 .use(isAdmin)
                    if w in ("const ", "export const ") and not any(x in t for x in ("=>", "function", "(")) and not chained or w == "const " and l[:1] in " \t" and not _made(t):
                        continue
                    if len(nm) >= 4:
                        self._defs.setdefault(nm, []).append((rel, i))
                if not had and len(self._ls) > 600:
                    self._ls.pop(rel, None)
        return self._defs

    def _brought(self, rel: str, nm: str) -> list:
        """const gate = require('./gate') · import gate from './gate' 로 들여온, 이름 없이 내보낸 함수 → [(파일, 줄)]"""
        for l in self.lines(rel)[:200]:
            t = l.strip()
            if not t.startswith((f"const {nm} ", f"let {nm} ", f"var {nm} ", f"import {nm} ")) or "require(" not in t and " from " not in t:
                continue
            at = t.replace('"', "'").replace("`", "'").split("'")[1::2]
            if not at or not at[-1].startswith("."):
                continue
            base = os.path.normpath(os.path.join(os.path.dirname(rel), at[-1])).replace("\\", "/")
            for f in (base, *(base + x for x in (".js", ".ts", ".mjs", ".cjs", "/index.js", "/index.ts"))):
                if f in self._have:
                    return [(f, i) for i, x in enumerate(self.lines(f)) if x.startswith(("module.exports =", "export default", "exports = module.exports ="))][:1]
        return []

    def _beside(self, f: str, rel: str) -> bool:
        """다른 모듈의 파일 f 가 rel 이 쓰는 것일 만한가: 같은 저장소이거나 공통 모듈이다. 여러 저장소를 한 폴더에 모아 볼 때 이름만 같은 남의 함수를 붙이지 않는다"""
        return f.split("/")[0] == rel.split("/")[0] or self._home(f) == self._home(rel) or any(w in p.lower() for p in f.split("/")[:-1][:3] for w in COMMON_DIR)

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
        names, out, more = [], self._bean(marks), []
        made = {l.partition(w)[2].partition(" ")[0].rstrip(":") for l in marks for w in ("const ", "let ", "var ") if l.lstrip().startswith(w)}
        if rel.endswith(".php"):
            marks = marks + self._alias(marks, self.module(rel))
        for l in marks:
            on = any(w in l.lower() for w in REGISTERS)
            cur = ""
            for ch in l + " ":
                if ch.isalnum() or ch in "_$!?":
                    cur += ch
                else:
                    if cur.lower() in NOUNS or ch == "." and f"{cur}.class" not in l:       # security.isAuthorized() 의 security 는 묶음 이름이다
                        cur = ""
                    if any(w in cur.lower() for w in ("throttl", "ratelimit", "rate_limit")) or cur in made:          # 횟수 제한은 누구인지를 보지 않고, 여기서 담은 값은 다른 곳의 검사가 아니다
                        cur = ""
                    if len(cur) >= 4 and cur not in names and any(w in cur.lower() for w in AUTH_WORDS + ("require", "ensure", "check", "verify", "only", "owner", "user", "procedure")):
                        names.append(cur)
                    elif on and len(cur) >= 4 and cur not in more:                      # app.use(gate): 이름만으로는 모르지만 거는 자리에 적혀 있다
                        more.append(cur)
                    cur = ""
        dotted = [q for l in marks for q in l.replace('"', "'").split("'")[1::2] if "." in q and all(x.isidentifier() for x in q.split("."))] if rel.endswith(".py") else []
        if not names and not more and not dotted:
            return []
        defs, mod = self._index_defs(), self.module(rel)
        for nm in names + more if rel.endswith((".js", ".ts", ".mjs", ".cjs")) else []:
            got = self._brought(rel, nm)
            defs = {**defs, nm: got} if got else defs
        for q in dotted:                                       # settings.py 의 MIDDLEWARE = ['shop.gate.Gate']
            where, _dot, nm = q.rpartition(".")
            for f, i in defs.get(nm, []):
                if f"/{f}".endswith(f"/{where.replace('.', '/')}.py"):
                    a, b = block(self.lines(f), i, ".py")
                    out += [(nm, f, a, b)] if any(w in "\n".join(self.lines(f)[a:b + 1]).lower() for w in AUTH_WORDS) else []
        for nm in names + more:
            hits = [h for h in defs.get(nm, []) if self.module(h[0]) == mod] or ([h for h in defs.get(nm, []) if self._beside(h[0], rel)][:1] if nm not in more else [])
            for f, i in hits[:1]:
                ls = self.lines(f)
                a, b = block(ls, i, _ext(f))
                body = "\n".join(ls[a:b + 1]).lower()
                if (b > a or "=>" in body or "return" in body) and any(w in body for w in AUTH_WORDS) and not any(f == x[1] and a <= x[3] and x[2] <= b for x in out):
                    out.append((nm, f, a, b))
        return out[:limit]

    def parents(self, rel: str, marks: list) -> list:
        """@ResolveField 가 든 @Resolver(() => X): X 를 돌려주는 질의 · 변경이 적힌 자리 → [(파일, 시작, 끝)]"""
        kind = next((w for l in marks if "@Resolver(" in l for w in ["".join(c if c.isalnum() or c == "_" else " " for c in l.partition("@Resolver(")[2].rpartition(">")[2]).split(" ")] for w in w if w), "")
        out = []
        for f in [rel] + [f for f in self.files if f != rel and "resolver" in f.lower() and self.module(f) == self.module(rel)] if kind else []:
            ls = self.lines(f)
            for i, l in enumerate(ls):
                t = l.strip()
                if t.startswith(("@Query(", "@Mutation(")) and kind in "".join(c if c.isalnum() or c == "_" else " " for c in t.partition("(")[2].partition("{")[0]).split(" ") and "[" not in t:
                    b = _balanced(ls, i, 12)
                    while b + 1 < len(ls) and ls[b + 1].lstrip().startswith("@") and b - i < 14:
                        b = _balanced(ls, b + 1, 8)
                    out.append((f, i, min(b, i + 16)))
            if out:
                break
        return out[:3]

    def inside(self, rel: str, text: str) -> list:
        """그 코드가 같은 파일의 다른 메서드에 맡긴 판단: return this.permissionCheck(context) → [(이름, 파일, 시작, 끝)]"""
        said = {w for lead in ("this.", "self.", "$this->") for part in text.split(lead)[1:] for w, p, _x in [part[:80].partition("(")] if p and w.isidentifier() and any(k in w.lower() for k in AUTH_WORDS + ("check", "verify", "ensure", "require", "valid"))}
        return [(nm.rsplit(".", 1)[-1], rel, a - 1, b - 1) for a, b, nm in functions(str(self.root), rel) if nm.rsplit(".", 1)[-1] in said and b - a < 80][:2] if said else []

    def versions(self, rel: str) -> list:
        """판단이 갈리는 프레임워크 버전 줄 → ['파일:줄  글']"""
        out, d = [], self.module(rel)
        while True:
            for f in self.versions_at.get(d, []):
                ls = self.lines(f)
                for i, l in enumerate(ls):
                    low = l.lower()
                    if any(k in low for k in VERSION_KEYS) and len(out) < 4:
                        t = l.strip()
                        if "<artifactid>" in low or "<groupid>" in low:         # Maven 은 버전이 다음 줄에 있다
                            nx = next((x.strip() for x in ls[i + 1:i + 3] if "<version>" in x.lower()), "")
                            if not nx:
                                continue
                            t += " " + nx
                        if any(c.isdigit() for c in t):          # 버전이 안 적힌 줄은 알려 주는 것이 없다
                            out.append(f"{f}:{i + 1}  {t[:140]}")
            if out or not d:
                return out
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
                if not hit or any(w in own for w in c["not"]):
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


# ------------------------------------------------------------------ 서비스 하나로 오는 요청이 지나는 문을 한꺼번에 보기
LIST, DOORS, CODE = 40, 6, 130                                # 묶음 하나에 적는 주소 · 문 · 문 코드의 줄 수
# 규칙을 적은 것이 아니라 코드로 정하는 문: 무엇을 빼 주는지는 읽어 봐야 안다
CUSTOM = ("getheader", "headers", ".startswith(", ".endswith(", ".contains(", ".includes(", ".indexof(", ".matches(", "strpos(", "str_starts_with(", "requesturi", "request_uri", "req.path",
          "req.url", "request.path", "getservletpath", "antpathmatcher", "skip", "exclude", "whitelist", "white_list", "allowlist", "anonymous",
          "->is(", "::is(", "$except", "->path(", "getpathinfo", "routeis(", "url.path", "fullpath()", "startswithsegments", "request.endpoint", "controller_name", "action_name", ASKED, GONE)
BLOCKED = ("REQUIRED", "LIKELY")


def facts_of(g, fid: str) -> list:
    """진입점 하나를 분석기가 본 결과를 주소마다 하나씩: 인증 판정과 그 근거 줄, 바깥 길, 적혀 있지만 돌지 않는 검사. 파일은 '레포/파일'"""
    def at(x):
        return f"{x['repo']}/{x['file']}:{x.get('line') or 0}" if x.get("repo") and x.get("file") else ""

    tricks = getattr(g, "_trick_of", None)
    if tricks is None:                                        # 검사 → 기능들 을 기능 → 검사들 로 뒤집어 둔다
        tricks = g._trick_of = {}
        for (repo, file, line), t in (getattr(g, "tricks", None) or {}).items():
            for f, m, sent in t["eps"]:
                tricks.setdefault(f, []).append({"at": f"{repo}/{file}:{line}", "sent": f"{m} {sent}"})

    def one(e, a):
        d = a.get("decisive") or {}
        ms = by.get((e.get("method"), e.get("path")), (getattr(g, "ways", None) or {}).get(fid) or [])
        return {"repo": e["repo"], "method": e.get("method") or "", "path": e.get("path") or "", "file": e["file"], "line": int(e.get("line") or 0),
                "auth": a.get("sub") or a.get("status") or "UNKNOWN", "why": str(d.get("detail") or "")[:160], "at": at(d),
                "ways": [{"kind": m["route"]["kind"], "at": at(m["route"]), "path": m.get("outer") or m["route"]["path"], "auth": m["route"].get("auth") or []} for m in ms],
                "off": [{"what": x["detail"], "at": at(x)} for x in e.get("gate_off") or []], "trick": tricks.get(fid, []) if e is top else []}
    top, a, by = g.entries[fid], g.auth.get(fid) or {}, (getattr(g, "addr_ways", None) or {}).get(fid) or {}
    return [one(top, a)] + [one(x, x.get("judged") or a) for x in top.get("alts") or ()]


def _seen_files(es: list) -> tuple:
    """분석기가 이 주소들의 길에서 읽은 파일 (근거 줄 · 바깥 설정 · 돌지 않는 검사)"""
    out = {}
    for e in es:
        for a in [e.get("at")] + [w["at"] for w in e.get("ways") or []] + [x["at"] for x in e.get("off") or []]:
            if a:
                out[a.rpartition(":")[0]] = 1
    return tuple(out)


def groups(gm: GateMap, entries: list, lines: int = 6000, skip=lambda f: False) -> tuple:
    """entries [{method, path, file, line} 와 facts_of 의 결과] 를 서비스마다 모으고, 거기로 오는 요청이 지나는 문을 바깥 → 안쪽 순서로 붙인다
    → (묶음, 분량이 넘어 넣지 못한 수, 물을 것이 없어 뺀 수). 여러 서비스가 같이 지나는 게이트웨이의 필터 코드는 따로 한 묶음.
    분석기가 "막는다" 고 본 주소가 하나도 없는 서비스는 뺀다: 나머지 주소는 이미 후보로 올라가 있고 거기에 같은 문이 붙는다"""
    by_mod: dict = {}
    for e in entries:
        by_mod.setdefault(gm.module(e["file"]), []).append(e)
    seen = {m: _seen_files(es) for m, es in by_mod.items()}
    outer = {m: [d for d in gm.edges_to(m, seen[m]) if not (skip(d.file) and d.file not in seen[m])] for m in by_mod}
    behind: dict = {}
    for m, ds in outer.items():
        for d in ds:
            if d.stack == "spring-gateway" and d.module != m:
                behind.setdefault(d.module, {})[m] = 1
    behind = {gw: list(ms) for gw, ms in behind.items() if len(ms) > 1 and any(d.module == gw and _ext(d.file) not in CONFIG_EXT for d in gm.doors)}
    out, quiet = [], 0
    for gw, ms in behind.items():
        ds = sorted((d for d in gm.doors if d.module == gw), key=lambda d: (_ext(d.file) in CONFIG_EXT, -len(gm.text_of(d)), d.file))[:DOORS]
        es = [e for m in ms for e in by_mod[m]]
        if _held(es):
            out.append(_group(gm, f"게이트웨이 `{gw}` 의 필터", ds, es, []))
        else:
            quiet += 1
    for m, es in by_mod.items():
        ds = [d for d in gm.fronted(outer[m] + gm.inner(es[0]["file"])) if d.layer <= EDGE and (d.module not in behind or _ext(d.file) in CONFIG_EXT)]
        near = gm.nearness(m, seen[m], es)
        ds = sorted(sorted(ds, key=lambda d: (-near(d), d.file))[:DOORS], key=lambda d: (d.layer, d.file))
        own = sorted((d for d in gm.inner(es[0]["file"]) if not skip(d.file)), key=lambda d: (-_weight(gm, d, seen[m]), d.file))[:DOORS]
        if not ds and not own:                                # 문이 하나도 없는 서비스의 주소는 인가 후보가 따로 묻는다
            continue
        if not _held(es):
            quiet += 1
            continue
        g = _group(gm, f"`{m or '이 저장소'}` 로 오는 요청이 지나는 문", ds + sorted(own, key=lambda d: (d.layer, d.file)), es, [gw for gw, ms in behind.items() if m in ms])
        if g["cards"] or g["custom"]:
            out.append(g)
        else:
            quiet += 1
    out.sort(key=lambda g: (-g["rank"], g["file"]))
    used = n = 0
    for n, g in enumerate(out, 1):
        used += g["cost"]
        if used > lines and n > 20:
            return out[:n - 1], len(out) - n + 1, quiet
    return out, 0, quiet


def _held(es: list) -> bool:
    """분석기가 막는다고 본 주소가 있는가 (본 결과가 없는 목록이면 모두 본다)"""
    return any(e.get("auth") in BLOCKED and not e.get("off") or not e.get("auth") for e in es)


def _weight(gm: GateMap, d: Door, seen: tuple) -> int:
    """앱 안의 문이 많을 때 무엇을 먼저 싣나: 분석기가 근거로 든 파일, 보안 설정, 직접 짠 검사, 앱을 시작하는 파일"""
    t, base = gm.text_of(d), d.file.rsplit("/", 1)[-1].lower()
    return 5 * (d.file in seen) + 3 * (d.stack in SURE) + 2 * any(w in t for w in CUSTOM) + 2 * any(w in base for w in MAIN_FILE) + any(w in t for w in ("/**", "anyrequest", "'*'", '"*"'))


def _group(gm: GateMap, title: str, ds: list, es: list, gws: list) -> dict:
    def text(rs_of):
        return "\n".join(gm.lines(f)[n] for f, rs in rs_of for a, b in rs for n in range(a, b + 1))
    es = sorted(es, key=lambda e: (e["method"] in ("GET", "HEAD"), e["path"], e["method"]))
    words = [w for w in {e["path"].strip("/").split("/")[0].lower() for e in es[:LIST]} if len(w) > 2] + gm._names(gm.module(es[0]["file"]))
    parts, extra, texts, room, lost = [], [], {}, CODE, []
    for k, d in enumerate(ds):
        rs, off = gm.shown(d, max(14, min(60, room // max(1, min(3, len(ds) - k)))), "", words, [e["path"] for e in es])
        same = next((p for p in parts if p[1] == d.file), None)          # 한 파일이 두 가지 문이면(docker-compose 의 nginx 와 Traefik) 한 번만 싣는다
        rs = [(a, b) for a, b in rs if not same or not any(x <= a and b <= y for x, y in same[2])]
        t = text([(d.file, rs or (same[2] if same else []))])
        if rs and _twin(parts, gm, t, d.file):
            continue
        room -= sum(b - a + 1 for a, b in rs)
        if rs:
            parts.append((d.title + (ELSEWHERE.format(off) if off else ""), d.file, rs))
        elif not same:
            continue
        texts[d.stack] = texts.get(d.stack, "") + "\n" + t
        if d.layer > 2:
            extra += gm.asks(d.file, rs, d.module, lost)
        if d.layer > EDGE:
            for nm, gf, a, b in gm.guards(d.file, t.split("\n"), 3):
                extra += [(f"검사 `{nm}` 의 본문", gf, a, b)] + gm.asks(gf, [(a, b)], gm.module(gf), lost)
        if room < 6:
            break
    for t, f, a, b in extra[:8]:
        was = {n for _t, pf, rs in parts if pf == f for x, y in rs for n in range(x, y + 1)}
        left = merge([(n, n) for n in range(a, b + 1) if n not in was]) if was else [(a, b)]       # 앞에서 보인 줄은 다시 싣지 않는다
        if any(gm.lines(f)[n].strip(" \t}])>;") for x, y in left for n in range(x, y + 1)):
            parts.append((t, f, squeeze(gm.lines(f), left, 40, ("return", "throw", "raise", "next(", "40", "if"))))
            texts[""] = texts.get("", "") + "\n" + text([parts[-1][1:]])
    texts[""] = texts.get("", "") + f"\n{ASKED}" * any(p[0] == ASKED for p in parts) + f"\n{GONE}" * bool(lost)
    vers = gm.versions(es[0]["file"]) or gm.versions(ds[0].file)
    cards = gm.cards({**texts, "@버전": "\n".join(vers)}, 8)
    low = "\n".join(texts.values()).lower()
    first = parts[0][2]
    g = {"stack": ds[0].stack, "title": title, "file": ds[0].file, "start": first[0][0] + 1, "end": first[-1][1] + 1, "parts": parts, "vers": vers, "cards": cards, "entries": es, "gws": gws, "lost": lost,
         "custom": any(w in low for w in CUSTOM)}
    # 무엇을 먼저 묻나: 직접 짠 검사가 있는 것, 막는다고 본 바꾸는 요청이 많은 것 (그 판단이 틀렸으면 아무 후보도 없다), 문이 여러 겹인 것
    g["rank"] = 5 * g["custom"] + min(5, sum(e.get("auth") in BLOCKED and e["method"] not in ("GET", "HEAD") for e in es)) + min(4, len(cards)) + len({d.layer for d in ds}) + 3 * (len(gws) == 0 and title.startswith("게이트웨이"))
    g["cost"] = group_text(gm, g).count("\n")
    return g


ELSEWHERE = " (다른 주소에 달았거나 로그인과 상관없는 {}줄은 뺐다)"


def _twin(parts: list, gm: GateMap, text: str, rel: str) -> bool:
    """앞에 실은 것과 글자까지 같은 설정인가 (환경마다 복사해 둔 docker-compose). 그러면 다시 싣지 않고 앞의 것에 파일 이름만 덧붙인다"""
    flat = "".join(text.split())
    for k, p in enumerate(parts):
        if p[1] != rel and flat == "".join("".join(gm.lines(p[1])[n].split()) for a, b in p[2] for n in range(a, b + 1)):
            parts[k] = (f"{p[0]} (`{rel}` 도 같은 내용)", *p[1:])
            return True
    return False


def _value(ls: list, title: str, f: str, rs: list) -> list:
    """문이 이름으로만 가리키는 값. 문이 아니라서 번호를 매기지 않고, 한 줄짜리는 한 줄로 적는다"""
    a, b = rs[0][0], rs[-1][1]
    if a == b and "`" not in ls[a] and len(ls[a]) <= 200:
        return ["", f"{title} · `{f}:{a + 1}` · `{ls[a].strip()}`"]
    return ["", f"**{title}** · `{f}:{a + 1}`"] + _fence(ls, rs, wide=LIST_WIDE)


def group_text(gm: GateMap, g: dict) -> str:
    """문의 코드 + 이 문을 지나는 주소와 분석기가 본 결과 + 문마다 확인할 것"""
    out, n = ["## 문의 코드 (바깥 → 안쪽)"], 0
    for t, f, rs in g["parts"]:
        n += t not in (ASKED, USED)
        out += _value(gm.lines(f), t, f, rs) if t in (ASKED, USED) else ["", f"**문 {n} · {t}** · `{f}`"] + _fence(gm.lines(f), rs, wide=200)
    if g["gws"]:
        out += ["", "바깥에 있는 게이트웨이 " + ", ".join(f"`{x}`" for x in g["gws"]) + " 의 필터 코드는 따로 한 묶음으로 본다. 여기서는 이 서비스로 오는 라우트만 본다."]
    if g["vers"]:
        out += ["", "**버전** (동작이 버전에 따라 다르다): " + " / ".join(f"`{v}`" for v in g["vers"])]
    if g["lost"]:
        out += ["", LOST.format(", ".join(f"`{x}`" for x in g["lost"]))]
    out += ["", f"## 이 문을 지나는 주소 {len(g['entries'])}개"] + judged(g["entries"])
    if g["cards"]:
        out += ["", ASK.replace("이 요청의 메서드와 경로를", "위 주소를")] + [card_text(c, n) for c, n in g["cards"]]
    return "\n".join(out)


def judged(es: list) -> list:
    """주소를 분석기가 본 결과로 묶어 적는다. 결과가 없으면(다른 도구가 만든 목록) 주소만"""
    def line(e, more=""):
        out = [w["path"] for w in e.get("ways") or [] if w["path"] and w["path"] != e["path"]]
        return f"- `{e['method']} {e['path']}` · `{e['file']}:{e['line']}`" + (f" · 바깥 주소 `{out[0]}`" if out else "") + more
    if not any(e.get("auth") for e in es):
        return [line(e) for e in es[:LIST]] + ([f"- … 외 {len(es) - LIST}개"] if len(es) > LIST else [])
    off = [e for e in es if e.get("off")]
    rest = [e for e in es if not e.get("off")]
    held: dict = {}
    for e in rest:
        if e["auth"] in BLOCKED:
            held.setdefault((e.get("at") or "", e.get("why") or ""), []).append(e)
    free = [e for e in rest if e["auth"] not in BLOCKED and e["auth"] != "N/A"]
    out = ["분석기가 설정과 검사 코드를 주소마다 대 본 결과다. **읽지 못한 검사, 손님이 적을 수 있는 헤더를 믿는 것, 로그인만 보고 권한은 보지 않는 것, 저장소 밖의 앞단은 분석기가 판단하지 못한다** — "
           "그것을 찾고, 막는다고 본 것이 정말 막는지 줄 번호로 확인하는 것이 이 묶음의 일이다."]
    room = LIST
    for (at, why), xs in sorted(held.items(), key=lambda x: -len(x[1])):
        n = max(3, min(len(xs), room))
        out += ["", "**막는다고 본 것** — " + (f"`{at}` " if at else "") + why] + [line(e) for e in xs[:n]] + ([f"- … 외 {len(xs) - n}개"] if len(xs) > n else [])
        ways = [t for e in xs for t in e.get("trick") or []]
        if ways:
            out.append(f"  - ⚠ 이 검사는 주소를 다르게 적으면 지나간다: `{ways[0]['sent']}` (분석기가 검사 코드에 이 주소를 넣어 보았다. 따로 후보로 올라가 있다)")
        room = max(0, room - n)
    if off:
        out += ["", "**적혀 있지만 이 주소에는 돌지 않는다고 확인한 검사** (따로 후보로 올라가 있다. 여기서 다시 판정하지 않는다)"]
        out += [line(e, " — " + e["off"][0]["what"] + (f" (`{e['off'][0]['at']}`)" if e["off"][0]["at"] else "")) for e in off[:12]] + ([f"- … 외 {len(off) - 12}개"] if len(off) > 12 else [])
    if free:
        n = max(5, min(len(free), room))
        out += ["", "**막는 것을 찾지 못한 것** (공개해도 되는 기능이 아니면 따로 후보로 올라가 있다)"] + [line(e) for e in free[:n]] + ([f"- … 외 {len(free) - n}개"] if len(free) > n else [])
    return out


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


def for_repo(state, repo: str) -> list:
    """이 레포로 오는 요청이 지나는 문 묶음 (바깥 문은 다른 레포에 있어도)"""
    es = [x for fid, e in state.g.entries.items() if e.get("repo") == repo and e.get("file") for x in facts_of(state.g, fid)]
    return groups(for_state(state), [{**e, "file": f"{e['repo']}/{e['file']}"} for e in es])[0] if es else []


def overview(state, repo: str) -> str:
    """레포 하나를 훑는 AI 에게 주는 문 목록과 뚫리는 경우 (코드는 싣지 않는다)"""
    out, cards = [], {}
    for g in for_repo(state, repo)[:10]:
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


NOT_ENTRY = """## 이 요청이 지나는 문
도구는 이 함수에 바로 이어진 주소를 찾지 못했다. 다른 코드가 부르는 함수라면 `이 함수를 부르는 곳` 에서 거슬러 올라가, 어떤 요청이 어떤 검사를 거쳐 여기에 오는지 적는다.
주소에 바로 이어진 처리 함수라면(라우트를 다는 곳에 이 이름이 있다) 그 자리에서 앞서 걸리는 검사를 찾는다."""
NO_DOOR = """## 이 요청이 지나는 문{req}
**도구가 찾은 문이 없다.** 게이트웨이·프록시·보안 설정·필터·미들웨어·가드·함수에 붙은 표시를 저장소에서 찾아봤지만 없었다.
이 서비스를 시작하는 파일(앱을 만들고 라우트를 다는 곳)을 한 번 열어 정말 없는지 확인한다. 거기에도 없고 본문에도 검사가 없으면 **누구나 부를 수 있다**.
저장소 밖의 게이트웨이가 막아 줄지도 모른다는 것은 문제없다고 닫을 이유가 아니다 — 결론은 그대로 내고 그 조건을 함께 적는다."""
LOST = (f"**{GONE}**: {{}} — 문의 코드가 이 이름으로 주소 목록을 묻는다. 코드에 기본값이 적혀 있으면 그것이 쓰이고, 없으면 배포 환경에만 있는 값이라 "
        "무엇이 열려 있는지 여기서는 알 수 없다. 모르는 채로 '막힌다' 고 적지 말고, 확인할 것으로 남긴다.")
ASK = "### 문마다 확인할 것 — 이 요청의 메서드와 경로를 그대로 대 보고 줄 번호로 답한다"


def _fence(ls: list, rs: list, focus: set = frozenset(), wide: int = 200) -> list:
    """코드 줄을 번호와 함께. 너무 긴 줄은 자르되 잘랐다고 적는다 (뒤에 무엇이 더 있는지 모르고 답하지 않게)"""
    def cut(s: str) -> str:
        return s.rstrip() if len(s) <= wide else f"{s[:wide].rstrip()} …(뒤 {len(s) - wide}자 생략)"
    out, prev = ["```"], None
    for a, b in rs:
        if prev is not None and a > prev + 1:
            out.append(f"      … ({a - prev - 1}줄 생략)")
        out += [f"{n + 1:>5}{'>' if n in focus else ' '} {cut(ls[n])}" for n in range(a, b + 1) if n < len(ls)]
        prev = b
    return out + ["```"]


MARKED = "이 함수에 붙은 표시와 감싼 묶음"
PARENT = "이 필드를 품은 값을 돌려주는 질의 (GraphQL 의 필드는 이런 질의를 지나야 닿는다)"


class Request:
    """요청 하나가 지나는 문과 안내. text() 가 검토할 코드 옆에 붙일 글이다"""

    def __init__(self, gm: GateMap, rel: str, start: int, end: int, method: str = "", path: str = "", route: tuple = (), via: tuple = (), room: int = 130, limit: int = 6):
        self.gm, self.rel, self.method, self.path, self.lost, self.entry = gm, rel, method, path, [], bool(path or route and route[0])
        ls = gm.lines(rel)
        ext = _ext(rel)
        i = min(max(0, start - 1), max(0, len(ls) - 1))
        texts, self.parts = {}, []
        marks, own, a = [], [], i
        if ls:
            a = _notes_above(ls, i)
            own = _notes(ls, i) if a < i else []
            for h in heads(ls, i, ext):
                own += _notes(ls, h)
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
            rr = merge([(k, _balanced(rls, k, 6))] + [x for h in heads(rls, k, rx) for x in _notes(rls, h)])
            rows = [rls[n] for x, y in rr for n in range(x, y + 1)]
            texts[""] += "\n" + "\n".join(rows)
        if own:
            self.parts.append((MARKED, rel, merge(own), 90))
        if rows:
            self.parts.append(("라우트를 단 자리", rf, rr, 80))
        up = gm.parents(rel, marks) if any("@ResolveField" in l for l in marks) else []
        for f, x, y in up:
            self.parts.append((PARENT, f, [(x, y)], 84))
            rows += gm.lines(f)[x:y + 1]
        texts[""] += "\n".join(["", *rows]) if up else ""
        lines = body.split("\n")                              # 절차를 이어 적은 줄: deletePost: protectedProcedure.use(withPermission(…))
        named = [x for x in gm.guards(rel, marks + rows + lines[:1] + [l for l in lines[1:40] if ".use(" in l or "rocedure" in l], 4)
                 if not (x[1] == rel and (start - 1 <= x[2] and x[3] <= end or x[2] < start - 1 <= x[3]))][:3]      # 검토할 함수 자신은 이미 실려 있고, 그것이 든 클래스는 검사가 아니다
        named += [y for x in named for t in ["\n".join(gm.lines(x[1])[x[2]:x[3] + 1])]                   # @Auth() = applyDecorators(UseGuards(JwtGuard)), t.procedure.use(isAuthed), return this.permissionCheck(…)
                  for y in gm.guards(x[1], [l for l in t.split("\n") if "UseGuards(" in l or ".use(" in l], 2) + gm.inside(x[1], t) if y not in named and not (y[1] == x[1] and x[2] <= y[2] <= x[3])]
        names, left = gm._names(gm.module(rel)), room
        ds = gm.fronted(gm.doors_for(rel, path, via), texts[""])
        for k, d in enumerate(ds):
            if left < 6:
                break
            share = max(12, min(60, left // max(1, min(3, len(ds) - k))))
            rs, off = gm.shown(d, share, path, names)
            dl = gm.lines(d.file)
            if d.file == rel:                                  # 검토할 함수 자신은 이미 실려 있다
                rs = [r for r in rs if not (start - 1 <= r[0] and r[1] <= end - 1)]
            if not rs:
                continue
            t = "\n".join(dl[n] for x, y in rs for n in range(x, y + 1))
            if _twin(self.parts, gm, t, d.file):
                continue
            left -= sum(y - x + 1 for x, y in rs)
            self.parts.append((d.title + (ELSEWHERE.format(off) if off else ""), d.file, rs, d.layer * 10 + 5))
            for said, cf, cx, cy in gm.asks(d.file, rs, d.module, self.lost) if d.layer > 2 else []:
                self.parts.append((said, cf, [(cx, cy)], d.layer * 10 + 6))
                t += "\n" + "\n".join(gm.lines(cf)[cx:cy + 1])
                left -= cy - cx + 1
            texts[d.stack] = texts.get(d.stack, "") + "\n" + t
            if d.layer > EDGE and d.stack not in ("spring-security", "shiro", "servlet", "dotnet"):         # app.use(requireLogin) 처럼 이름만 적힌 검사
                named += [g for g in gm.guards(d.file, t.split("\n"), 2) + gm.inside(d.file, t) if g not in named and not (g[1] == rel and start - 1 <= g[2] and g[3] <= end)]
        for nm, f, x, y in named[:5]:
            self.parts.append((f"검사 `{nm}` 의 본문", f, squeeze(gm.lines(f), [(x, y)], 34, ("return", "throw", "raise", "next(", "40", "role", "if")), 85))
            texts[""] += "\n" + "\n".join(gm.lines(f)[x:y + 1])
            for said, cf, cx, cy in gm.asks(f, [(x, y)], gm.module(f), self.lost):
                self.parts.append((said, cf, [(cx, cy)], 86))
                texts[""] += "\n" + "\n".join(gm.lines(cf)[cx:cy + 1])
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
        texts[""] += f"\n{ASKED}" * any(p[0] == ASKED for p in self.parts) + f"\n{GONE}" * bool(self.lost)
        self.cards = gm.cards(texts, limit)

    def __bool__(self) -> bool:
        return bool(self.gm.lines(self.rel))

    def sig(self) -> str:
        """같은 문을 다시 실었는지 보는 지문 (함수 자신에 붙은 것은 뺀다)"""
        return "|".join(f"{f}:{rs[0][0]}-{rs[-1][1]}" for _t, f, rs, order in self.parts if order < 80)

    def text(self, seen: str = "") -> str:
        """seen: 같은 문의 코드를 앞에서 이미 실은 묶음 이름 — 그러면 코드 대신 자리만, 안내도 뚫리는 경우만 적는다"""
        req = f" — 요청: `{self.method} {self.path}`".replace("` ", "`") if self.path else ""
        if not self.parts and self.entry:
            return NO_DOOR.format(req=req)
        if not self.parts:
            return "\n".join([NOT_ENTRY] + (["", ASK] + [card_text(c, note) for c, note in self.cards] if self.cards else []))
        out = [f"## 이 요청이 지나는 문 (바깥 → 안쪽){req}",
               "처리 코드에 닿기 전에 지나는 설정·필터를 코드로 찾아 붙였다. 빠진 문이 있을 수 있으니, 여기 없는 설정이 의심되면 파일을 찾아 연다."]
        n = 0
        for title, f, rs, order in self.parts:
            if title in (ASKED, USED):
                out += [] if seen and order < 80 else _value(self.gm.lines(f), title, f, rs)
                continue
            n += 1
            at = ", ".join(f"{a + 1}-{b + 1}" if b > a else str(a + 1) for a, b in rs[:8])
            out += ["", f"**문 {n} · {title}** · `{f}:{at}`"]
            if seen and order < 80:
                out[-1] += f" — 코드는 {seen} 에 실은 것과 같다"
            else:
                out += _fence(self.gm.lines(f), rs, wide=200)
        if self.vers:
            out += ["", "**버전** (동작이 버전에 따라 다르다): " + " / ".join(f"`{v}`" for v in self.vers)]
        if self.lost:
            out += ["", LOST.format(", ".join(f"`{x}`" for x in self.lost))]
        if self.cards:
            out += ["", ASK] + [f"- **{c['title']}** [{c['id']}] — 뚫림: {c['text'].get('뚫림', '')}" + (f" {note}" if note else "") if seen else card_text(c, note) for c, note in self.cards]
        return "\n".join(out)
