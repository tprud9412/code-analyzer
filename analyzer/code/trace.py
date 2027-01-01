"""sink 에서 시작해 외부 진입점까지 거꾸로 추적한다.

각 단계에서 '어떤 값이 어떤 파라미터로 흘러왔는지'를 계산해서
  - 호출부가 상수만 넘기면 그 경로는 제외 (pruned)
  - sanitizer(숫자 변환, escape, basename 등)를 거친 값은 그 카테고리에 대해 제외 → SANITIZED 로 근거와 함께 보고
  - 외부입력 패턴(request.getParameter, $_GET, req.body...)을 만나면 source 확인
  - 진입점(라우트 핸들러)에 닿으면 외부 노출 여부(게이트웨이/Ingress)와 인증 여부를 붙인다
  - 진입점이 내부 전용이면 그 엔드포인트를 HTTP/메시지로 부르는 다른 서비스로 계속 거슬러 올라간다
"""
from __future__ import annotations

import json
import re
from collections import defaultdict, deque

from ..common import fault, is_test_code, unshipped
from . import charset, checks, each, lastpart, outgoing, queries, quoting, reach, reqread, turned
from . import sinks as S
from .bound import bound_of
from .carried import Carried
from .callbacks import Handed
from .conds import Reader
from .graph import Graph
from .lookups import Lookups
from .made import Made, is_born
from .pathrules import close, split
from .respbody import Bodies

CONF_RANK = {"high": 3, "medium": 2, "low": 1}
VERDICT_RANK = {"STORED": 6, "CONFIG": 3, "CLIENT_SIDE": 5, "EXTERNAL": 7, "FRONTEND_CALLED": 6, "DIRECT_FILE": 5, "EXPOSURE_UNKNOWN": 5, "INTERNAL_ENTRY": 4, "NOT_ROUTED": 4,
                "NO_CALLER": 2, "SANITIZED": 1, "LIMIT": 0}
VERDICT_WEIGHT = {"STORED": 2.4, "CONFIG": 0.9, "CLIENT_SIDE": 2.0, "EXTERNAL": 3.0, "FRONTEND_CALLED": 2.6, "DIRECT_FILE": 2.4, "EXPOSURE_UNKNOWN": 2.2, "INTERNAL_ENTRY": 1.5,
                  "NOT_ROUTED": 1.4, "NO_CALLER": 0.8, "SANITIZED": 0.3, "LIMIT": 0.8}
VERDICT_LABEL = {
    "EXTERNAL": "외부 노출 경로로 도달",
    "FRONTEND_CALLED": "프론트엔드가 호출 (게이트웨이 경유 추정)",
    "DIRECT_FILE": "파일 직접 접근 (PHP · JSP)",
    "INTERNAL_ENTRY": "내부 전용 진입점까지 도달",
    "NOT_ROUTED": "서비스는 라우팅되나 이 경로는 미포함",
    "EXPOSURE_UNKNOWN": "진입점까지 도달 (라우팅 설정이 없어 외부 노출 여부 미확인)",
    "CLIENT_SIDE": "브라우저 코드 (사용자 입력이 그대로 화면/이동에 사용)",
    "CONFIG": "보안 설정 점검 대상 (값 추적 없음)",
    "STORED": "저장형 (외부 값 저장 → 다른 곳에서 출력)",
    "NO_CALLER": "호출자 없음 (끊긴 체인)",
    "SANITIZED": "모든 경로가 sanitizer 를 거침",
    "LIMIT": "탐색 한도 도달",
}
AUTH_WEIGHT = {"REQUIRED": 0.55, "LIKELY": 0.75, "UNKNOWN": 1.0, "PUBLIC": 1.15}
AUTH_LABEL = {"REQUIRED": "인증 필요", "LIKELY": "인증 추정", "UNKNOWN": "인증 미확인", "PUBLIC": "인증 없음(공개)",
              "NONE": "인증 장치 없음", "N/A": "해당 없음(비 HTTP·테스트)", "UNPROTECTED": "인증 미적용(공개 추정)"}
MAX_DEPTH = 25
MAX_STATES = 3000
MAX_TERMINALS = 40


def _min_conf(a: str, b: str) -> str:
    return a if CONF_RANK.get(a, 0) <= CONF_RANK.get(b, 0) else b


def _param_index(fn: dict, name: str) -> int | None:
    for i, p in enumerate(fn["params"]):
        if p == name or (p[:1] in "{[" and re.search(rf"\b{re.escape(name)}\b", p)):
            return i
    return None


# 값 자체가 숫자/날짜/UUID 로 바인딩되는 파라미터 타입 (문자열 조작이 불가능 → 주입 경로 아님)
SAFE_PARAM_TYPES = {"int", "long", "short", "byte", "double", "float", "boolean", "char", "Integer", "Long", "Short", "Byte",
                    "Double", "Float", "Boolean", "BigDecimal", "BigInteger", "Number", "UUID", "LocalDate", "LocalDateTime",
                    "LocalTime", "Instant", "ZonedDateTime", "OffsetDateTime", "Date", "Timestamp", "Duration", "Year",
                    "YearMonth", "bool", "Decimal", "datetime", "date", "PositiveInt", "NonNegativeInt", "conint",
                    "StrictInt", "StrictBool", "UUID4", "UUID1"}
# 데이터가 아닌 이름 (모듈/전역 객체): '출처 미확인' 으로 보지 않는다
NON_DATA = {"os", "sys", "path", "json", "re", "math", "time", "datetime", "logging", "logger", "log", "shutil", "subprocess",
            "Math", "JSON", "console", "process", "window", "document", "Object", "Array", "String", "Number", "Promise",
            "__dirname", "__filename", "module", "exports", "require", "settings", "config", "app", "np", "pd", "fs",
            "util", "crypto", "Buffer", "global", "globalThis"}
_G = None   # Tracer 가 지정 (도우미 함수 반환값 추적용)
_HOOK_VERBS = {"perform_create(...)": ("POST",), "create(...)": ("POST",), "perform_update(...)": ("PUT", "PATCH"), "update(...)": ("PUT", "PATCH"), "perform_destroy(...)": ("DELETE",)}
_OWN_ARGS = frozenset(("self", "cls", "view", "queryset", "qs", "instance", "obj", "object", "model", "user"))          # 틀이 부르며 넣지만 보낸 값이 아닌 것
_LOOKS: dict = {}


SAFE_PARAM_ANNOS = {"ParseIntPipe", "ParseFloatPipe", "ParseBoolPipe", "ParseUUIDPipe", "ParseEnumPipe", "Min", "Max",
                    "Positive", "PositiveOrZero", "Negative", "Digits", "Pattern", "Email", "IsInt", "IsNumber", "IsUUID",
                    "IsIn", "IsEnum", "IsBoolean", "IsDate", "IsDateString", "IsPositive", "IsMongoId", "Matches",
                    "IsNumberString", "IsAlphanumeric", "IsAlpha", "IsEmail", "IsISO8601", "Range", "DecimalMin",
                    "DecimalMax", "AssertTrue", "AssertFalse", "Future", "Past", "URL"}


def _config_field(fn: dict, name: str) -> bool:
    """메서드가 속한 클래스의 필드 name 이 설정 주입(@Value / @ConfigurationProperties 클래스) 인지"""
    if _G is None or not fn.get("cls"):
        return False
    c = _G._class(fn["repo"], fn["cls"])
    if not c:
        return False
    field = name[5:] if name.startswith("this.") else name
    ann = {a.get("name") for a in (c.get("field_annos") or {}).get(field, [])}
    return bool(ann & {"Value", "ConfigProperty"}) or \
        (field in (c.get("fields") or {}) and any(a.get("name") == "ConfigurationProperties" for a in c.get("annotations", [])))


# 꼴은 보지만 위험한 글자도 지나가는 확인: 메일 주소의 앞부분에는 ' ` $ | / 를 쓸 수 있고, 주소(URL)에는 거의 다 쓸 수 있다
_LOOSE = {"URL": (), "Email": ("XSS", "HEADER", "SSRF", "REDIRECT", "GOTO"), "IsEmail": ("XSS", "HEADER", "SSRF", "REDIRECT", "GOTO")}


def _vouched(marks: set, held, cat: str) -> bool:
    """값을 제한하는 표시(@IsInt · @Min · @Pattern)가 그 유형까지 막는가. 정규식을 읽었으면 그 정규식으로 가린다"""
    marks = marks & SAFE_PARAM_ANNOS - ({"Pattern", "Matches"} if isinstance(held, list) else set())
    return any(cat in _LOOSE[m] if m in _LOOSE else True for m in marks)


def _holds(repo: str, held, cat: str) -> bool:
    return held is not None and _G is not None and cat not in ("DOS", "RACE", "MEMORY") and _looks().enums.sure(repo, held, cat)


def _safe_field(fn: dict, pname: str, field: str, cat: str = "") -> bool:
    """dto.age 의 age 필드에 @IsInt/@Min/@Pattern 같은 값 제한 검증이 붙어 있거나 형이 값을 정하는지"""
    if _G is None:
        return False
    t = (fn.get("param_types") or {}).get(pname) or (fn.get("local_types") or {}).get(pname)
    if not t:
        return False
    c = _G._class(fn["repo"], re.sub(r"<.*", "", str(t)).split(".")[-1])
    if not c:
        return False
    ann = {a.get("name") for a in (c.get("field_annos") or {}).get(field, [])}
    kind, held = (c.get("fields") or {}).get(field, ""), (c.get("holds") or {}).get(field)
    if held is not None and c.get("lang", fn["lang"]) == "python" and ({"TypedDict", "NamedTuple"} & set(c.get("bases") or ()) or any(a.get("name") in ("dataclass", "define", "frozen", "s") for a in c.get("annotations") or ())):
        held = None                                          # 적기만 하고 확인하지 않는 것
    return _vouched(ann, held, cat) or kind in SAFE_PARAM_TYPES or _holds(fn["repo"], kind if held is None else held, cat)


_DERIVE_RX = re.compile(r"(?i)\b(gethostbyname|getaddrinfo|ip_address|getByName|getAllByName|lookup|LookupIP|LookupHost|parse_url|urlparse|urlsplit|urlparse\w*|URL|URI|parse|Path|PurePath|resolve|normpath|realpath|abspath|"
                        r"basename|unquote\w*|create|of|valueOf|toURI|getHost|netloc)\s*\(")


_PIECE_RX = re.compile(r"(?i)\bpath\.parse\(|basename|extname|splitext|getExtension|getFileName|PATHINFO_|\)\.(name|stem|suffix|suffixes|ext|base)\b")          # 경로의 한 조각: 그 조각을 확인해도 경로는 확인되지 않았다
_NOT_HOST_RX = re.compile(r"(?i)scheme|protocol|\bport\b|\.path|getPath|_PATH|\.query|getQuery|_QUERY|\.hash\b|fragment")
_UNPACKS = re.compile(r"(?i)unquote|urldecode|rawurldecode|decodeURI|b64decode|base64_decode|URLDecoder\.decode|html_entity_decode|unescape")
_NORM_RX = re.compile(r"(?i)realpath|normalize|normpath|getCanonical\w*|canonical(Path|File)|toRealPath|abspath|resolve\(|GetFullPath|expand_path|EvalSymlinks|filepath\.(Clean|Join|Abs|Rel)")
_JOIN_RX = re.compile(r"\bpath\.(join|Join|Clean)\(")         # Node 와 Go 의 path.join 은 .. 을 풀어 준다 (파이썬은 아니다)
_BEGINS = re.compile(r"(?i)starts?_?with|hasprefix|strpos|strncmp|indexOf\(|is_relative_to|\brelative_to\(|commonpath|commonprefix|\bin \w+\.parents")          # 앞부분만 견준다. 자바의 Path.startsWith 나 파이썬의 is_relative_to 도 .. 을 풀지 않는다
_JVM = ("java", "kotlin", "scala", "groovy")


def _solves(lang: str, text: str) -> bool:
    """.. 을 풀어 주는 식인가. 자바의 root.resolve(n) 은 이어 붙이기만 한다"""
    return bool(_NORM_RX.search(text.replace("resolve(", "(") if lang in _JVM else text) or lang not in ("python", "ruby") and _JOIN_RX.search(text))


_GLUES = frozenset(("join", "joinpath", "path", "purepath", "file", "resolve", "get", "of", "combine", "format", "sprintf", "concat", "str", "string", "tostring", "getparameter", "query", "params", "args", "form", "header", "append",
                    "param", "queryparam", "formvalue", "getheader", "topath", "tofile"))          # 이어 붙이거나 읽어 올 뿐 .. 을 풀지 않는 부르기


def _unsolved(fn: dict, name: str) -> bool:
    """보낸 값을 이어 붙이기만 한 경로인 것이 뻔한가. 우리가 모르는 함수를 거쳤거나 넘겨받은 것이면 풀려 있을 수도 있으니 아니라고 한다"""
    rows = (fn.get("assigns") or {}).get(name) or ()
    return bool(rows) and not any(_solves(fn["lang"], a.get("text", "")) or any(c["name"].lower().replace("_", "") not in _GLUES or c["name"] == "resolve" and fn["lang"] not in _JVM for c in a.get("calls") or ()) for a in rows)


def _weak_guard(fn: dict, gd: dict, cat: str) -> bool:
    """검증처럼 보이지만 우회되는 검사:
    - 경로를 정규화하지 않은 채 접두사만 확인 (startsWith("/tmp/files/") → /tmp/files/../../etc/passwd)
    - 끝 앵커 없는 정규식 / Matcher.find() / re.search 로 '포함' 여부만 확인하는 검증 함수 (뒤에 ;id 를 붙이면 통과)"""
    t = gd.get("text", "")
    # 검증 뒤 같은 변수를 디코딩해 다시 대입: if not validate(x): ...; x = unquote(x) → 검증 무효
    for a in (fn.get("assigns") or {}).get(gd["var"], []):
        if a.get("line", 0) > gd.get("line", 0) and _UNPACKS.search(a.get("text", "")):
            return True
    # SSRF: 스킴(http/https)만 확인하고 호스트는 제한하지 않음 → 내부 주소·메타데이터 그대로 요청 가능
    # 호스트 '존재' 확인(not parsed.netloc / !url.host)은 호스트 제한이 아니다 — 비교/허용 목록만 제한으로 본다
    t_host = re.sub(r"(?i)(\bnot\s+|!\s*)[\w$.]+\.(netloc|hostname|host)\b(\(\))?|\b(len|empty|isset|is_?empty)\(\s*[\w$.]+\.(netloc|hostname|host)\s*\)",
                    " ", t)
    if cat == "SSRF" and re.search(r"(?i)scheme|protocol|https\?|startsWith\(\s*['\"]https?|startswith\(\s*\(?['\"]https?|^\W*/\^https", t) and \
            not re.search(r"(?i)host(name)?\s*(not\s+)?in\b|netloc\s*(not\s+)?in\b|allow\w*host|host\w*allow|whitelist|allowlist|"
                          r"endsWith\(|endswith\(|\.host\s*[!=]==?|hostname\s*[!=]==?|is_?private|isPrivate|ip_address|"
                          r"getHost\(\)|\.host\b|\bhostname\b|\.netloc\b|\bHOSTS?\b|\w*HOSTS\w*", t_host):
        return True
    # 허용 문자 정규식이 유형에 비해 넓음: eval 앞 /^[\w\s+\-*\/().,]+$/ 는 문자+괄호 → 함수 호출 가능 (system(...))
    rx = re.search(r"""(preg_match|re\.(?:fullmatch|match|search)|matches|test|match)\s*\(\s*[r]?(['"/])(.*?)\2""", t)
    if rx and cat in ("CODE", "SSTI", "CMDI"):
        cls = "".join(re.findall(r"\[([^\]]*)\]", rx.group(3))) + (" \\w" if "\\w" in rx.group(3) else "")
        letters = bool(re.search(r"\\w|a-z|A-Z", cls))
        if cat in ("CODE", "SSTI") and letters and "(" in cls:
            return True
        if cat == "CMDI" and re.search(r"[;|&`$]", cls):
            return True
    if cat in _PATHS and _BEGINS.search(t) and ".." not in t:
        if not any(_solves(fn["lang"], x) for x in (t, *(a.get("text", "") for a in (fn.get("assigns") or {}).get(gd["var"], [])))):
            return True
    if _G is None:
        return False
    for m in re.finditer(r"\b(is[A-Z]\w*|isValid\w*|is_valid\w*|validate\w*|check\w*|verify\w*)\s*\(", t):
        for fid in (_G.by_name.get((fn["repo"], m.group(1))) or [])[:2]:
            h = _G.funcs.get(fid)
            if not h:
                continue
            body = _G._fn_src(h) if hasattr(_G, "_fn_src") else ""
            if re.search(r"\.find\(\s*\)", body) and not re.search(r"\.matches\(", body):
                return True
            for pm in re.finditer(r"""re\.(search|match)\(\s*r?(['"])(.*?)\2""", body):
                if not re.search(r"\$|\\Z|\\z", pm.group(3)):
                    return True
    return False


_PATHS = ("PATH", "LFI", "PATH~")                            # PATH~: 윈도우가 아닌 서버에서만 막히는가를 물을 때
_HOW = ("%", "&", "*")                                       # 확인한 다음에 풀어 쓰는 값 (_opened)
_FENCED = frozenset(("SQLI", "CMDI", "XPATH", "XSS", "CODE", "SSTI", "NOSQLI", "NOQL"))


def _fenced(fn: dict, name: str, q: str, line) -> bool:
    """이 줄에서 name 을 모두 q 로 묶은 자리에 쓰는가: "… = '$q'" · "… = '" + q + "'" · `'${q}'`"""
    if line is None or _G is None:
        return False
    name = name.lstrip("$@")
    texts = [a.get("text") or "" for lst in (fn.get("assigns") or {}).values() for a in lst if a.get("line") == line and name.split(".")[0] in {str(i).split(".")[0] for i in a.get("idents") or ()}]
    if not texts or any(len(t) in (150, 300) for t in texts):
        texts = [" ".join(_G._file_lines(fn["repo"], fn["file"])[line - 1:line + 3])]
    seen = 0
    for t in texts:
        i = t.find(name)
        while i >= 0:
            j, k = i - 1, i + len(name)
            if not (j >= 0 and (t[j].isalnum() or t[j] in "_.") or k < len(t) and (t[k].isalnum() or t[k] == "_")):
                glued = False
                while j >= 0 and t[j] in " \t{$(#@+.&":
                    glued |= t[j] in "+.&"
                    j -= 1
                if glued and j > 0 and t[j] in "\"'`":           # 이어 붙인 글의 닫는 따옴표를 지나 그 안쪽
                    j -= 1
                if j < 0 or t[j] != q:
                    return False
                seen += 1
            i = t.find(name, k)
    return seen > 0


_HOST_PARTS = frozenset(("hostname", "host", "netloc", "origin", "domain", "authority"))


def _ours(fn: dict, name: str) -> bool:
    """보낸 쪽이 넣은 것이 아닌 값인가: 받은 인자도 요청에서 읽은 것도 아니다"""
    root, asg = name.split(".")[0].split("(")[0].split("[")[0], fn.get("assigns") or {}
    ps = {str(p).lstrip("$&*.").split("=")[0].split(":")[0].strip() for p in fn.get("params") or ()}
    if root in ps or root in ("req", "request", "params", "ctx", "_GET", "_POST", "_REQUEST", "_COOKIE", "this") or fn["lang"] == "csharp" and root == "Request":
        return False
    return bool(asg.get(root)) and all(not a.get("sources") and a.get("idents") and not any(i.split(".")[0] in ps for i in a["idents"]) and not any(c.get("src") for c in a.get("calls") or ()) for a in asg[root])


def _theirs(fn: dict, text: str) -> bool:
    """이 식에 보낸 쪽이 넣은 것이 보이는가: 요청에서 읽은 것 · 처리 함수가 받은 인자"""
    asg, ps = fn.get("assigns") or {}, [str(p).lstrip("$&*.").split("=")[0].split(":")[0].strip() for p in fn.get("params") or ()]
    door = _G is not None and fn["id"] in _G.entries
    return any(checks.says(text, x) for x in ("req", "request", "params", "_GET", "_POST", "_REQUEST", "_COOKIE", *(ps if door else ()))) or \
        any(checks.says(text, k) and any(a.get("sources") or any(c.get("src") for c in a.get("calls") or ()) or door and any(i.split(".")[0] in ps for i in a.get("idents") or ()) for a in v) for k, v in asg.items())


def _covers(g: dict, line) -> bool:
    """이 줄이 그 확인을 지나야만 이르는 곳인가"""
    at = g.get("scope")
    if line is None or not at:
        return not at or bool(g.get("past"))
    return at[0] <= int(line) <= at[1] and not any(a <= int(line) <= z for a, z in g.get("out") or ())


def _unread(fn: dict, r: dict, cat: str, deep: int) -> bool:
    """값을 묶기는 하는데 무엇으로 묶는지 읽지 못한 기록인가"""
    k = r["kind"]
    return k in ("any", "table", "same") or k == "by" and _sworn(fn, r, cat, deep) is None or k == "or" and any(_unread(fn, x, cat, deep) for side in _sides(r) for x in side)


def _sides(g: dict) -> list:
    """둘 가운데 하나는 맞다는 기록의 두 쪽. 이름과 자리는 바깥 기록의 것이다"""
    about = {x: g[x] for x in ("var", "line", "text") if x in g}
    return [[{**about, **r} for r in side] for side in g["of"]]


def _sworn(fn: dict, g: dict, cat: str, deep: int) -> bool | None:
    """확인해 주는 함수가 그 답을 냈다면 넘긴 값은 안전한가. False = 다 읽었는데 이 유형에는 모자란다: 허용한 글자에 ; 가 있다.
    그 함수를 찾지 못하거나 무엇을 보는지 읽지 못하면 None"""
    if _G is None or deep > 3 or (dst := _judge_of(fn, g)) is None:
        return None
    f, i, want, nth = _G.funcs[dst], g["at"], g["want"], g.get("nth", 0)
    ps = f.get("params") or []
    if i >= len(ps):
        return None
    raw = cat in _PATHS and not g.get("solved") and _unsolved(fn, str(g["var"]).split(".")[0])
    k = (id(_G), "sworn", dst, i, want, nth, cat, raw)
    if k in _ENC_CACHE:
        return _ENC_CACHE[k]
    _ENC_CACHE[k] = None                                     # 자기를 다시 부르는 함수
    p, backs = str(ps[i]).lstrip("$&*.").split("=")[0].split(":")[0].strip(), f.get("back") or []
    if want is None:                                         # 멈추지 않고 돌아왔다
        rows = [(ln, None) for ln in dict.fromkeys([r[0] for r in backs] + [f["end_line"] + (f["lang"] == "python")])]
    else:
        rows = [(r[0], r[1 if want else 2]) for r in backs if r[3] == nth and r[1 if want else 2] != 0]
    short, dark = False, not rows
    for ln, have in rows:
        recs = [{"var": x, "line": ln, **r} for x, rs in have.items() for r in rs] if isinstance(have, dict) else []
        if raw and any(r["kind"] == "path" for r in recs):   # return p.startsWith(BASE): 넘긴 값도 여기서도 .. 을 풀지 않았으면 앞부분만 견준 것이다
            said = " ".join(_G._file_lines(f["repo"], f["file"])[ln - 1:ln])
            recs = [{**r, "text": said} if r["kind"] == "path" else r for r in recs]
        near = [x if raw or x["kind"] != "path" else {a: b for a, b in x.items() if a != "text"} for x in f.get("guards") or () if _covers(x, ln)]          # 부르는 쪽이 이미 .. 을 풀어서 넘겼다
        if recs and _among(f, recs, p, cat, p, deep + 1, ln) or near and _among(f, near, p, cat, p, deep + 1, ln):
            continue
        recs = [r for r in recs + [x for x in f.get("guards") or () if _covers(x, ln)] if r["var"] == p]
        if not recs or any(_unread(f, r, cat, deep + 1) for r in recs):
            dark = True
        else:
            short = True
    got = False if short else None if dark else True
    _ENC_CACHE[k] = got
    return got


_HOST_TEST = re.compile(r"(?i)private|loopback|internal|unicast|127\.|169\.254|localhost|allow|white|block|deny|black|is_?global|gethostby|getaddrinfo|inetaddress|dns")
_HOST_WORD = re.compile(r"(?i)host|netloc|domain|origin|authority")
_COMPARES = re.compile(r"(?i)[=!]=|\bin\b|includes|contains|ends_?with|starts_?with|suffix|prefix|match|test\(|equals|\bhas\(|in_array|\[")
_TO_EMPTY = re.compile(r"[=!]==? ?(\"\"|''|null|None|nil|undefined)")
_WORD_TEST = (re.compile(r"(?i)\.test\(|match|regex|pattern|\bre\.|preg_|includes|indexof|contains|\bin\b|\bhas|in_array|isset|exists|switch|\bcase\b|==|equals|\.\.|starts_?with|hasprefix"),
              re.compile(r"(?i)alnum|digit|alpha|numeric|integer|isnan|uuid|enum|allow|white|black|schema|valid|parse(int|float)|\bint\(|number\(|filter_var|ctype"),
              re.compile(r"(?i)every\(|\ball\(|letter|clean|normal|resolve|real"))


_CLAUSE = re.compile(r"[;\n{}]|&&|\|\||\band\b|\bor\b")
_EXT_READ = re.compile(r"""(?i)splitext|extname|extension|suffix|\bexts?\b|\.ext\(|ends_?with|\\\.[(\[]|split\( ?['"]\.['"]|(index_?of|lastindex|rfind|rindex|strrchr|strrpos|partition)\((\$?\w{1,40}, ?)?['"]\.['"]""")
_JUST_THERE = re.compile(r"""^for\b|['"]\.['"] (not )?in\b|(includes|contains|index_?of|strpos|find|include\?)\((\$?\w{1,40}, ?)?['"]\.['"]\)|[!=]==? ?(null|none|nil|undefined|true|false|-1|0|''|"")|\bis (not )?none\b|\bisset\(""", re.I)


def _only_ext(body: str) -> bool:
    """본문이 확장자만 보는가: "." in name and name.rsplit(".", 1)[1].lower() in OK. 폴더 밖을 가리키는지도, 다른 글이 섞였는지도 보지 않는다"""
    seen = 0
    for c in _CLAUSE.split(body):
        c = " ".join(c.split())
        if _EXT_READ.search(c) and ("^" not in c or "^.*" in c or "^.+" in c) and ".." not in c:
            seen += 1
        elif _WORD_TEST[0].search(c) and not _JUST_THERE.search(c):
            return False
    return seen > 0


def _body_of(dst: str) -> str:
    """함수의 본문. 함수 이름과 인자 이름은 세지 않는다"""
    f, t = _G.funcs[dst], _G._fn_src(_G.funcs[dst]) or ""
    return t[t.find("{") + 1:] if "{" in t and f["lang"] not in ("python", "ruby") else t.partition("\n")[2] or t


def _ext_said(fn: dict, c: dict, line) -> bool:
    """확장자만 보는 확인을 거친 이름에서 꺼내는가: if not allowed_file(name): abort() … name.rsplit(".", 1)[1]"""
    who = (c.get("recv") or "").strip().lstrip("$")
    return any(g["kind"] == "by" and g["var"] == who and g.get("want") is not False and _covers(g, line) and (dst := _judge_of(fn, g)) and _only_ext(_body_of(dst)) for g in fn.get("guards") or ())


def _looks_at(fn: dict, g: dict, cat: str, deep: int = 0) -> bool:
    """이름으로 믿으려는 확인 함수의 본문이 이 유형에 필요한 것을 보기는 하는가. isValidUrl 이 주소의 꼴만 보면 어느 서버로 갈지는 확인하지 않은 것이다"""
    dst = _judge_of(fn, g)
    if dst is None:
        return True
    k = (id(_G), "looks", dst, cat in ("SSRF", "REDIRECT", "GOTO"))
    if k not in _ENC_CACHE:
        body = _body_of(dst)
        _ENC_CACHE[k] = not body.strip() or bool(any(rx.search(body) for rx in _WORD_TEST) and not _only_ext(body) if not k[3] else _HOST_TEST.search(body) or any(
            _HOST_WORD.search(ln) and _COMPARES.search(_TO_EMPTY.sub("", ln.replace("all([", "").replace("any([", ""))) for ln in body.split("\n")))
        if not _ENC_CACHE[k] and k[3] and not deep:          # 견주는 일을 다시 다른 함수에 맡겼다: return isOurHost(host, "example.org")
            f = _G.funcs[dst]
            _ENC_CACHE[k] = any(any(_HOST_WORD.search(x.get("text") or "") for x in c["args"]) and _callee_of(f, c)[0] not in (None, dst) and _looks_at(f, c, cat, 1) for c in _G._calls_by_caller.get(dst, ())[:20])
    return _ENC_CACHE[k]


def _any_holds(fn: dict, recs, cat: str, deep: int) -> bool:
    """이 가운데 하나라도 그 유형을 막는가. 남는 글자는 모두 겹쳐서 본다"""
    left, cut = None, set()
    for r in recs:
        if r["kind"] == "left":
            left = set(r["left"]) if left is None else left & set(r["left"])
        elif r["kind"] == "lacks" and cat in _PATHS:
            cut.add(r["s"])
        elif _holds_up(fn, r, cat, deep):
            return True
    return _no_way_up(left, cut, cat) or left is not None and charset.safe("".join(sorted(left)), cat)


def _no_way_up(left, cut: set, cat: str) -> bool:
    """빠져 있는 조각들(cut)과 남는 글자(left)로 보아 위 폴더로 올라갈 수 없는가"""
    if not cut:
        return False
    if ".." in cut or cat == "PATH~":
        return True
    slash, back = "../" in cut or left is not None and "/" not in left, "..\\" in cut or left is not None and "\\" not in left
    return slash and back


def _holds_up(fn: dict, g: dict, cat: str, deep: int = 0) -> bool:
    """확인 하나가 그 유형을 막는가 (analyzer/code/checks.py 의 kind)"""
    k = g["kind"]
    if k == "one":
        return True
    if k == "left":
        return charset.safe(g["left"], cat)
    if k == "mark":
        return _vouched({g["is"]}, None, cat)
    if k == "table":
        return bool(_looks().known(fn, g["table"]))
    if k == "or":
        return all(_any_holds(fn, side, cat, deep) for side in _sides(g))
    if k == "by":
        said = _sworn(fn, g, cat, deep)
        return bool(said) or said is None and bool(g.get("else")) and _looks_at(fn, g, cat) and any(_holds_up(fn, {**g, **r}, cat, deep) for r in g["else"])
    if k == "site":
        return cat in ("SSRF", "REDIRECT", "GOTO")
    if k == "lacks":
        return cat in _PATHS and _no_way_up(None, {g["s"]}, cat)
    if k == "text":
        return cat == "NOSQLI"
    if k == "stay":
        return cat in _PATHS or cat == "REFLECT" and bool(g["bare"]) and fn["lang"] in ("javascript", "typescript", "tsx")          # 꾸러미 이름으로는 설치해 둔 것만 불러온다
    if k == "quote":                                         # 어디에 쓰는지까지 봐야 안다 (_among)
        return False
    if k == "same":                                          # 우리가 가진 값과 같다: if (q !== session.cmd) return
        return _ours(fn, g["of"])
    if k == "under":                                         # 바로 위 폴더가 정해 둔 곳이다: if (path.dirname(file) !== DIR) throw
        return cat in _PATHS and not _theirs(fn, g["of"])
    return (k == "any" and cat[-1:] not in _HOW or k == "path" and cat in _PATHS or k == "redirect" and cat in ("REDIRECT", "GOTO")) and not ("text" in g and _weak_guard(fn, g, cat))


def _guarded(fn: dict, var: str, cat: str, use_line=None, whole: str = "", deep: int = 0):
    """이 줄에서 var 는 그 유형에 안전한 값으로 확인되어 있는가 → 확인한 기록. whole: 점까지 붙인 이름 (dto.cmd)"""
    rows = [g for g in fn.get("guards") or () if _covers(g, use_line)]
    return _among(fn, rows, var, cat, whole or var, deep, use_line) if rows else None


_OUTSIDE = "안쪽 주소를 걸러 냄"
_NEXT = "만든 뒤에 확인하고 씀"
_BUILDS = frozenset(("resolve", "join", "normalize", "File", "Path", "PurePath", "joinpath", "Combine", "Join", "FileInfo", "DirectoryInfo", "SplFileInfo"))          # 경로를 만들기만 하는 부르기. 아직 아무것도 열지 않는다
_LOOKS_ON = frozenset(("startswith", "endswith", "equals", "contains", "includes", "indexof", "compareto", "dirname", "basename", "extname", "relative", "relativeto", "relativize", "isrelativeto", "isabsolute", "isabs", "hasprefix",
                       "strpos", "strncmp", "strstartswith", "commonpath", "commonprefix", "rel", "ext", "base", "dir", "clean", "abs", "abspath", "realpath", "normpath", "normalize", "resolve", "str", "string", "len",
                       "inarray", "log", "debug", "info", "warn", "warning", "error", "trace", "print", "println", "printf", "format", "sprintf", "errorf"))          # 넘겨받아도 열지 않는다
_ASKED = re.compile(r"(?i)^(get|is|has|to)_?(name|path|parent|parent_?file|canonical_?\w*|absolute_?\w*|real_?path|file|directory|dir|string|relative_?to|root|extension|uri|url|symlink)$|^(length|size|parts|suffix|stem|parent|name)$")          # 스스로에 대해 묻는다


def _checked_next(fn: dict, sink: dict, cat: str) -> dict | None:
    """경로를 만들기만 한 자리인데, 만든 것을 확인한 다음에야 쓰는가: const file = path.resolve(DIR, id); if (path.dirname(file) !== DIR) throw …; read(file) → 확인한 기록"""
    if _G is None or not fn.get("guards"):
        return None
    mine = _G._calls_by_caller.get(fn["id"], ())
    at = {c.get("cid") for c in mine if c["line"] == sink["line"] and (c["name"] in _BUILDS or c["name"] in ("get", "of") and c.get("recv") in ("Paths", "Path"))}
    held = [(v, a) for v, rows in (fn.get("assigns") or {}).items() for a in rows if v != "<return>" and not a.get("acc") and any(c.get("cid") in at for c in a.get("calls") or ())]
    if not at or len({v for v, _a in held}) != 1:
        return None
    v, a = held[0]
    named, hit = lambda ids: any(i.split(".")[0] == v for i in ids or ()), None
    if len(fn["assigns"][v]) > 1:
        return None
    uses = [c["line"] for c in mine if c["line"] >= a["line"] and c.get("cid") not in at and c["name"].lower().replace("_", "") not in _LOOKS_ON and not c["name"].endswith(("Error", "Exception")) and
            (any(named(x.get("idents")) for x in c["args"]) or str(c.get("recv") or "").split(".")[0] == v and not _ASKED.search(c["name"]))]
    uses += [x["line"] for k, rows in fn["assigns"].items() for x in rows if k == "<return>" and named(x.get("idents")) and x["line"] > a["line"]]
    for no in uses:
        hit = _guarded(fn, v, cat, no)
        if hit is None:
            return None
    return hit


def _to_outside(fn: dict, g: dict, deep: int = 0) -> bool:
    """안쪽 주소인지만 보는 확인인가. 지나온 뒤에도 서버는 보낸 쪽이 고르지만 바깥의 서버라, 그 안의 어느 경로인지는 우리 서비스의 일이 아니다"""
    if g.get("open"):
        return True
    if g["kind"] != "by" or deep > 3 or _G is None:
        return False
    if any(w in g["name"].lower().replace("_", "") for w in ("private", "internal", "loopback", "reserved", "public", "global")):
        return True
    dst = _judge_of(fn, g)
    if dst is None:
        return False
    f = _G.funcs[dst]
    return any(_to_outside(f, x, deep + 1) for x in f.get("guards") or () if x.get("past")) or \
        any(_to_outside(f, r, deep + 1) for b in f.get("back") or () for h in b[1:3] if isinstance(h, dict) for rs in h.values() for r in rs)


def _among(fn: dict, rows: list, var: str, cat: str, whole: str, deep: int, at=None):
    """확인한 기록들 가운데 var 를 그 유형에 안전하게 만드는 것. at: 쓰는 줄"""
    left, last, site, cut = None, None, cat in _SITES or cat == "REDIRECT", {}
    for gd in rows:
        name = gd["var"]
        if name != var and name != whole:
            root, _, part = name.rpartition(".")
            if site and root and root in (var, whole) and part.lower() in _HOST_PARTS and gd["kind"] in ("one", "site", "any", "by") and _holds_up(fn, gd, cat, deep):
                return gd                                    # u.hostname 을 확인했으면 u 로 보내는 요청은 그 서버로 간다
            continue
        if gd["kind"] == "left":
            left, last = set(gd["left"]) if left is None else left & set(gd["left"]), last or gd
        elif gd["kind"] == "lacks" and cat in _PATHS:
            cut[gd["s"]] = gd
        elif gd["kind"] == "quote":
            if cat in _FENCED and _fenced(fn, whole or var, gd["s"], at):
                return gd
        elif _holds_up(fn, gd, cat, deep):
            return gd
    if _no_way_up(left, set(cut), cat):
        return next(iter(cut.values()))
    if left is not None and charset.safe("".join(sorted(left)), cat):
        return last
    # 파생 변수 검사: u = urlparse(x); if u.netloc not in ALLOWED: return → x 도 검증된 값
    for gd in rows:
        root, _, part = gd["var"].rpartition(".")
        host = root and part.lower() in _HOST_PARTS
        if host and not site or gd["kind"] == "left":
            continue
        if (via := _made_from(fn, root if host else gd["var"], var, whole, site and not host, gd.get("line", 1 << 30))) and _holds_up(fn, gd, cat, deep):
            return {**gd, "text": f"{gd.get('text', '')} (← {via[:60]})"}
    return None


def _off_slash(t: str) -> str:
    """Go 에서 앞의 / 만 떼거나 구분자만 바꾼 식이면 그 이름: filepath.FromSlash(strings.TrimPrefix(p, "/")) → p. filepath.Join 은 앞의 / 를 가리지 않으므로 떼어 낸 것에 한 확인이 원래 값에도 맞다"""
    t = "".join(t.split())
    while t[-1:] == ")":
        head, _, rest = t.partition("(")
        if head in ("filepath.FromSlash", "filepath.ToSlash", "filepath.Clean", "path.Clean"):
            t = rest[:-1]
        elif head in ("strings.TrimPrefix", "strings.TrimLeft") and rest.endswith(',"/")'):
            t = rest[:-5]
        else:
            return ""
    return t if t.isidentifier() else ""


def _host_of(t: str, i: str) -> bool:
    """이 식이 i 의 서버 이름인가. 다듬기만 한 것도 된다: url.hostname · url.hostname.replace(/^\\[|\\]$/g, "") · (p.hostname or "").lower()"""
    t = t.strip()
    if t[:1] == "(" and (e := outgoing.close(t, 0)) > 0 and (t[e + 1:e + 2] or ".") == ".":
        t = t[1:e] + t[e + 1:]
    p = max((p for p in _HOST_PARTS if t.startswith(f"{i}.{p}")), key=len, default="")          # hostname 은 host 로도 시작한다
    rest = t[len(i) + 1 + len(p):] if p else "?"
    for w in (" or ''", ' or ""', " || ''", ' || ""', " ?? ''", ' ?? ""'):
        rest = rest.removeprefix(w)
    while rest[:1] == "." and (e := outgoing.close(rest, rest.find("("))) > 0 and rest[1:rest.find("(")].lower() in ("replace", "replaceall", "tolowercase", "tolocalelowercase", "trim", "strip", "lstrip", "rstrip", "lower"):
        rest = rest[e + 1:]
    return not rest


_TRIMS = frozenset(("trim", "strip", "tolowercase", "touppercase", "lower", "downcase", "tolower", "tolowerinvariant", "trimstart", "trimend", "lstrip", "rstrip", "trimspace", "strtolower", "casefold", "tostring"))


def _tidied(t: str) -> str:
    """통째로 다듬기만 했거나 서버 이름을 꺼낸 식이면 그 이름: raw.trim().toLowerCase() → raw · extractHost(raw) → raw · str(x or "").strip() → x.
    일부를 꺼낸 것은 아니다: path.extname(p).toLowerCase() · parts[0].toLowerCase() · strtolower(substr($u, 0, 4)) 를 확인해도 p · parts · $u 는 확인되지 않았다"""
    t, left, done = "".join(t.split()).removesuffix(";").removeprefix("await").replace("?.", "."), 8, False
    while left:
        left -= 1
        for w in ("||''", '||""', "??''", '??""', "or''", 'or""', "?:''", '?:""'):
            t = t.removesuffix(w)
        if t[:1] == "(" and outgoing.close(t, 0) == len(t) - 1:
            t = t[1:-1]
            continue
        if t[-1:] != ")":
            if t.rpartition(".")[2].lower() not in _TRIMS or "." not in t:
                break
            t, done = t.rpartition(".")[0], True             # 루비: k.strip.downcase
            continue
        at = next((i for i, c in enumerate(t) if c == "(" and outgoing.close(t, i) == len(t) - 1), -1)
        if at < 1:
            return ""
        (recv, dot, name), args = t[:at].replace("->", ".").replace("::", ".").rpartition("."), t[at + 1:-1]
        low = name.lower().replace("_", "")
        host = "host" in low and not low.startswith(("is", "has", "check", "valid", "allow"))
        if low not in _TRIMS and low not in ("string", "str") and not host:
            return ""
        t, done = recv if dot and (not args or args[:1] in "'\"" or "Locale" in args) else args, done or low not in ("string", "str")
    return t if done and t.replace(".", "").replace("$", "").replace("@", "").isidentifier() else ""


def _made_from(fn: dict, name: str, var: str, whole: str, site: bool, line: int) -> str:
    """name 이 var 를 읽어 만든 것이면 그 식: p = urlparse(u) · host = urlparse(u).hostname → ip = gethostbyname(host). site: 서버 이름이 아닌 조각이면 안 된다"""
    asg, todo, seen = fn.get("assigns") or {}, [(name, "")], set()
    while todo and len(seen) < 8:
        who, said = todo.pop(0)
        if who in seen:
            continue
        seen.add(who)
        for a in asg.get(who, [])[:3]:
            t, ids = a.get("text", ""), a.get("idents") or ()
            if one := _tidied(t):
                ids = (one.lstrip("$"),)
            if not _DERIVE_RX.search(t) and not one and not (fn["lang"] == "go" and _off_slash(t)) and not (said and any(_host_of(t, i.rpartition(".")[0] if i.rpartition(".")[2] in _HOST_PARTS else i) for i in ids)) or _PIECE_RX.search(t) or a.get("line", 0) > line or site and _NOT_HOST_RX.search(t):
                continue
            if var in ids or whole in ids or any(i.rpartition(".")[0] in (var, whole) and i.rpartition(".")[2] in _HOST_PARTS for i in ids):          # lookup(url.hostname) 은 url 에서 나온 것이다
                return said or t
            todo += [(i.split(".")[0], said or t) for i in ids if i[:2] != "()"]
    return ""


def _opened(a: dict) -> dict:
    """이 식에서 풀어 쓰는 이름 → 어떻게 푸는가: unquote(q) → {"q": "%"}. 풀기 전에 한 확인은 푼 다음의 글에는 맞지 않는다 (%2e%2e → ..)"""
    return {x: how for c in a.get("calls") or () if (how := turned.opens(c)) for x in c.get("idents") or () if x[:2] != "()"}


def _later(fn: dict, var: str, gd: dict, line) -> list:
    """확인한 뒤에 새로 넣은 것들"""
    at = gd.get("scope")
    if not at:
        return []
    lo = at[0] + 1 if (gd["past"] == 1 if gd.get("past") else at[0] <= gd["line"]) else at[0]
    return [a for a in (fn.get("assigns") or {}).get(var, []) if lo <= a.get("line", 0) and (line is None or a["line"] < line) and not a.get("dead")]


def _told(fn: dict, a: dict, cat: str, line) -> tuple | None:
    """이 식에서 바로 읽은 요청 값(req.query.q)이 모두 확인된 것인가 → (확인한 기록, 확인한 것을 지운 글)"""
    text = a.get("text") or ""
    rows = [g for g in fn.get("guards") or () if ("." in g["var"] or "(" in g["var"]) and g["var"][:5] != "this." and _covers(g, line)]
    if not rows or len(text) in (150, 300):
        return None
    t, hit = checks.plain(text), None
    for name in sorted({g["var"] for g in rows}, key=lambda x: (-len(x), x)):
        if checks.says(t, name) and (gd := _guarded(fn, name, cat, line)):
            t, hit = checks.without(t, name), gd
    srcs = [*(a.get("sources") or ()), *(s for c in a.get("calls") or () for s in c.get("src") or ())]
    return (hit, t) if hit and not any(checks.plain(s).strip("(.") in t for s in srcs) else None


def _is_const(fn: dict, name: str) -> bool:
    """클래스 상수 (static final String baseQuery = "...") 이면 True"""
    if _G is None or not fn.get("cls"):
        return False
    for c in _G._class_chain(fn["repo"], fn["cls"]):
        if name in (c.get("consts") or {}):
            return True
    return False


def _is_module(fn: dict, name: str) -> bool:
    """파일에서 import 한 모듈/클래스 이름 (import os / from psycopg2 import sql / const fs = require('fs'))"""
    if _G is None:
        return False
    fs = _G.funcs.get(_G.file_scope.get((fn["repo"], fn["file"]), ""), {})
    imp = (fs.get("imports") or {}).get(name)
    return bool(imp) and (imp.get("name") in ("*", None, "default") or bool(imp.get("fqcn")) or
                          (imp.get("name") or "")[:1].islower() and fn["lang"] == "python")


# 조회를 짜거나 DB 에 잇는 도구. 넘겨받은 값이 아니다: function byName(QueryBuilder $qb, $term) 의 $qb->getRootAliases()
_TOOL_TYPES = frozenset(("QueryBuilder", "SelectQueryBuilder", "EntityManager", "EntityManagerInterface", "ObjectManager", "ManagerRegistry", "EntityRepository", "Connection", "PDO", "mysqli", "DataSource", "JdbcTemplate",
                         "NamedParameterJdbcTemplate", "CriteriaBuilder", "CriteriaQuery", "Root", "SqlSession", "AsyncSession", "DbConnection", "IDbConnection", "SqlConnection", "SqlTransaction", "DbContext", "Knex", "Sequelize",
                         "gorm.DB", "sql.DB", "sql.Tx", "sqlx.DB", "sqlx.Tx", "pgxpool.Pool", "pgx.Conn", "pgx.Tx"))


def _is_tool(t) -> bool:
    t = str(t or "").strip().lstrip("*?\\&").split("<")[0].split("[")[0].split("|")[0].strip()
    return t in _TOOL_TYPES or t.replace("\\", ".").rpartition(".")[2] in _TOOL_TYPES


def _safe_param(fn: dict, name: str, cat: str = "") -> bool:
    if cat in ("DOS", "RACE", "MEMORY"):
        return False                      # 숫자여도 크기/반복 횟수를 정할 수 있음
    if cat in ("SQLI", "NOQL") and _is_tool((fn.get("param_types") or {}).get(name)):
        return True
    try:
        i = fn["params"].index(name)
        if _vouched(set((fn.get("param_annos") or [[]] * 99)[i] if i < len(fn.get("param_annos") or []) else []), (fn.get("holds") or {}).get(name), cat):
            return True
    except ValueError:
        pass
    kind, held = (fn.get("param_types") or {}).get(name, ""), (fn.get("holds") or {}).get(name)
    if held == 0:                                            # []byte · char[]: 아무 글이나 담는다
        return False
    if fn["lang"] not in ("javascript", "typescript", "tsx") and _routed(fn, name, cat):
        return True
    return _safe_type(kind) or fn["lang"] not in ("javascript", "typescript", "tsx") and _holds(fn["repo"], kind if held is None else held, cat)


def _safe_type(t) -> bool:
    if re.search(r"\b(byte|char|Byte|Character|sbyte)\s*\[\s*\]|\[\]\s*(byte|rune)\b", str(t)):
        return False                      # byte[] / char[] / []byte 는 임의 데이터 (역직렬화·XML·파일 내용)
    t = re.sub(r"^(Optional|Annotated|Mono|List)\[|\]$", "", str(t)).split("[")[0].split("<")[0].strip()
    return t in SAFE_PARAM_TYPES


def _bound(fn: dict, name: str) -> tuple | None:
    """요청이 채워 주는 필드인가 (Struts 액션의 setter · @QueryParam 필드 · [BindProperty] · Livewire 의 public 속성) → (어디서, 형, 어떻게, 요청에서의 이름)"""
    if _G is None or not fn.get("cls") or fn["lang"] not in ("java", "kotlin", "csharp") and not (fn["lang"] == "php" and name.startswith("this.")):
        return None
    return bound_of(_G).of(fn, name.removeprefix("this.").split(".")[0].split("->")[0])


def _from_bound(res: dict, fn: dict, v: str, bd: tuple, cat: str) -> None:
    name = v.removeprefix("this.").split(".")[0].split("->")[0]
    if name == v.removeprefix("this.") and cat not in ("DOS", "RACE", "MEMORY") and _safe_type(bd[1]):
        res["sanitized"].append({"var": v, "line": fn["line"], "text": f"{name}: {bd[1]}", "names": ["타입 변환"]})
    else:
        res["sources"].add(f"{name} — {bd[2]}")


_RESPONSE = frozenset(("res", "resp", "response", "reply", "httpservletresponse", "servletresponse", "httpresponse"))
_REQUEST = frozenset(("req", "request", "_req", "_request", "_", "__", "httprequest", "httpservletrequest", "servletrequest"))
_RESPONSE_TYPES = frozenset(("HttpServletResponse", "ServletResponse", "HttpServletResponseWrapper", "NextApiResponse", "FastifyReply", "ServerResponse", "ResponseWriter", "ServerHttpResponse", "HttpResponse"))


def _is_response(fn: dict, i: int) -> bool:
    """i 번째 파라미터가 보낼 응답 객체인가 (서버 처리 함수의 res). 받은 응답(fetch(…).then(res => …))은 아니다"""
    ps = fn.get("params") or []
    t = str((fn.get("param_types") or {}).get(ps[i], "")).lstrip("*").split("<")[0].split("[")[0].split(".")[-1].strip()
    return t in _RESPONSE_TYPES or i > 0 and ps[i].lstrip("$").lower() in _RESPONSE and ps[i - 1].lstrip("$").lower() in _REQUEST


# 객체에 무엇을 넣는 것이 아니라 묻거나 적기만 하는 호출
_ASKS = re.compile(r"(?i)^(get|is|has|equals|contains|includes|index_?of|last_?index_?of|starts_?with|ends_?with|compare|match|find|test|length|size|count|to_?string|hash_?code|"
                   r"log|debug|info|warn|error|trace|print|printf|println|console|assert|require|check|valid|verify|exists|instance_?of)")


def _root(name: str) -> str:
    return re.split(r"\.|->|\[", name.lstrip("$&*"), maxsplit=1)[0]


def _inner(f: dict) -> list:
    """이 함수 안에 적힌 함수들 (콜백 · 중첩 함수)"""
    key = (id(_G), f["repo"], f["file"], "inner")
    if key not in _ENC_CACHE:
        idx = _ENC_CACHE[key] = {}
        for x in _G.funcs_in_file(f["repo"], f["file"]) if _G is not None else ():
            if (e := _enclosing(x)):
                idx.setdefault(e["id"], []).append(x)
    out, todo = [], [f["id"]]
    while todo and len(out) < 40:
        new = _ENC_CACHE[key].get(todo.pop(), [])
        out += new
        todo += [x["id"] for x in new]
    return out


def _filled(f: dict, objs: set) -> list:
    """이 객체들에 채워 넣은 값들 [(줄, [식…])]: o.name = x · o["name"] = x · $o->name = $x · o.setName(x) · copyProperties(form, o)"""
    out = [(a["line"], [a]) for k, lst in (f.get("assigns") or {}).items() if _root(k) != k and _root(k) in objs for a in lst if not a.get("dead")]
    for c in _G._calls_by_caller.get(f["id"], []) if _G is not None else ():
        if not c["args"] or _ASKS.search(c["name"]):
            continue
        if _root(c["recv"] or "") in objs:
            out.append((c["line"], c["args"]))
        elif len(c["args"]) > 1 and any(a["text"].strip().lstrip("$&") in objs for a in c["args"]):
            out.append((c["line"], [a for a in c["args"] if a["text"].strip().lstrip("$&") not in objs]))
    return out


def _ret_closure(f: dict, cat: str, depth: int) -> dict | None:
    """돌려주는 값이 어디서 왔는지. 객체를 만들어 채운 뒤 돌려주면 채운 값까지. open = 여기 적힌 것만으로는 다 알 수 없다"""
    ret = [a for a in f.get("assigns", {}).get("<return>") or () if not a.get("dead")]
    if not ret:
        return None
    own = set(f.get("params") or [])

    def follow(args, line=None, seat=None):
        ids, srcs, cut = [], [], False
        for a in args:
            i, s_, _ = _carried(f, a, cat)
            cut |= _brings_more(f, a, cat)
            ids += i
            srcs += s_
        more = closure(f, ids, srcs, cat, _depth=depth, use_line=line, seat=seat)
        more["cut"] |= cut
        return more, {_root(x) for x in (*ids, *(v["var"] for v in more["via"])) if not x.startswith(("this", "()"))} - own
    if f.get("guards") and len(ret) < 40:                    # if (!ALLOWED.includes(x)) return "ls"; return x: 확인한 것은 돌려주는 자리마다 다르다
        cl, new = follow(ret[:1], seat=ret[0]["line"])
        for a in ret[1:]:
            more, objs = follow([a], seat=a["line"])
            new |= objs
            _join(cl, more)
    else:
        cl, new = follow(ret)
    cl["open"] = any((a.get("text") or "").strip(" ;()") in ("this", "self", "$this", "@") for a in ret)     # 받은 객체를 그대로 돌려준다 (이어 부르기)
    seen: set = set()
    while new - seen and len(seen) < 60:
        new -= seen
        new |= {k for k, lst in f["assigns"].items() if k not in seen and k not in own and _root(k) == k and any(new.intersection(map(_root, a.get("idents") or ())) for a in lst)}   # d = c · t = c.getTags()
        seen |= new
        for line, args in _filled(f, new):
            more, objs = follow(args, line)
            new = new | objs
            for k in ("params", "sources", "fields", "unknown", "cut"):
                cl[k] |= more[k]
    if seen and not cl["open"] and f["lang"] in ("javascript", "typescript", "tsx", "python", "php"):
        # 콜백 · 중첩 함수 안에서 바깥 목록에 담는다: names.forEach((n) => out.push(n))
        for x in _inner(f):
            objs = seen - set(x.get("params") or [])
            if any(k in objs and any(a.get("idents") or a.get("sources") for a in lst) for k, lst in x["assigns"].items()) or any(a.get("idents") or a.get("sources") for _, args in _filled(x, objs) for a in args):
                cl["open"] = True
                break
    cl["mixed"] = cl["open"] or any(k.startswith("this.") for k in f["assigns"])      # 받은 값이 params 에 적히지 않고도 나올 수 있다
    cl["open"] |= cl["cut"]
    return cl


_RET_SRC: dict = {}
_RET_LEFT: dict = {}            # 같은 열쇠 → 돌려주는 값을 담아 둔 함수와 그 인자 번호
_NOW = [None]                   # 전역 변수를 따라 다른 파일로 건너갔을 때, 거기까지 함께 도는 화면들 (held.both)
_HALF = [0]                     # 아직 셈하는 중인 함수를 '모름' 으로 읽은 횟수. 늘었으면 그 결과는 반쪽이라 적어 두지 않는다


def _return_sources(fid: str, cat: str, depth: int = 0) -> tuple[set, bool]:
    """함수의 반환값이 외부 입력에서 오는지 (sources, 데이터 있음 여부)"""
    k = (fid, cat, depth, _NOW[0])
    if k in _RET_SRC:                                        # 같은 도우미를 부르는 자리마다 다시 셈하면 갈래마다 곱으로 불어난다
        return _RET_SRC[k]
    g, half = _G, _HALF[0]
    f = g.funcs.get(fid) if g else None
    cl = _ret_closure(f, cat, depth + 1) if f and depth <= 2 else None
    out = (set(), False) if cl is None else (set(cl["sources"]), bool(cl["sources"] or cl["fields"] or cl["unknown"] or cl["params"]))
    if _HALF[0] == half:
        _RET_SRC[k] = out
    if cl is not None and cl["left"]:
        _RET_LEFT[k] = {w: cl["outer"][w] for w in sorted(cl["left"]) if w in cl["outer"]}
    return out


def _got_back(res: dict, fid: str, cat: str, depth: int) -> None:
    """static function get() { return self::$cmd; }: 돌려준 값을 담은 함수에서부터 이어 간다"""
    for w, ps in _RET_LEFT.get((fid, cat, depth, _NOW[0]), {}).items():
        res["outer"].setdefault(w, set()).update(ps)
        res["left"].add(w)
        for pi in ps:
            _take(res, pi, ("",), w)


_CONST_RET: dict = {}
# Java 완전한 이름(org.owasp.x.Utils.DIR, java.io.File)의 패키지 조각은 변수가 아니다
_JAVA_PKG_ROOTS = {"java", "javax", "jakarta", "org", "com", "net", "io", "sun", "android", "androidx", "kotlin", "lombok",
                   "edu", "gov", "kr", "jp", "cn", "de", "uk", "fr"}


_PKG_CACHE: dict = {}


def _java_pkg_token(fn: dict, name: str) -> bool:
    """선언되지 않은 소문자 이름이 함수 안에서 늘 'a.b.Class' 같은 패키지 경로 조각으로만 쓰이면 변수가 아니다"""
    k = (fn["id"], name)
    if k in _PKG_CACHE:
        return _PKG_CACHE[k]
    texts = [a.get("text", "") for lst in (fn.get("assigns") or {}).values() for a in lst]
    if _G is not None:
        texts += [c["code"] for c in _G._calls_by_caller.get(fn["id"], [])][:400]
    seen = pkg = 0
    rx_any = re.compile(r"(?<![\w$])" + re.escape(name) + r"\b")
    rx_pkg = re.compile(r"(?:[a-z_]\w*\s*\.\s*)*(?<![\w$])" + re.escape(name) + r"(?:\s*\.\s*[a-z_]\w*)*\s*\.\s*[A-Z]")
    rx_mid = re.compile(r"[a-z_]\w*\s*\.\s*" + re.escape(name) + r"\s*\.")
    # 줄바꿈으로 끊긴 완전한 이름 (org.owasp ↵ .benchmark.Utils): 패키지 루트 뒤에 오는 소문자 조각
    rx_root = re.compile(r"(?<![\w$.])(?:" + "|".join(sorted(_JAVA_PKG_ROOTS)) + r")\s*\.\s*(?:[a-z_]\w*\s*\.\s*)*" + re.escape(name) + r"\b")
    for t in texts:
        for m in rx_any.finditer(t):
            seen += 1
            seg = t[max(0, m.start() - 60):m.end() + 60]
            if rx_pkg.search(seg) or rx_mid.search(seg) or rx_root.search(seg):
                pkg += 1
    r = seen > 0 and pkg == seen
    _PKG_CACHE[k] = r
    return r


def _const_return(repo: str, name: str, cat: str) -> bool:
    """같은 레포의 이 이름 함수들이 모두 상수/내부 값만 돌려주는지 (반환값에 외부 입력·파라미터·필드가 없음)."""
    if _G is None or not name:
        return False
    k = (repo, name, cat)
    if k in _CONST_RET:
        _HALF[0] += _CONST_RET[k] is None
        return bool(_CONST_RET[k])
    _CONST_RET[k] = None       # 재귀 방지 (셈하는 중)
    cands = _G.by_name.get((repo, name), [])
    ok = 0 < len(cands) <= 4
    for cf in cands if ok else []:
        f = _G.funcs.get(cf)
        cl = _ret_closure(f, cat, 2) if f else None
        if cl is None or cl["open"] or cl["sources"] or cl["fields"] or cl["unknown"] or cl["params"]:
            ok = False
            break
    _CONST_RET[k] = ok
    return ok


_DOING = object()
_RET_FLOW: dict = {}
_RET_MORE: dict = {}            # 같은 열쇠 → 돌려주는 값에 외부입력이나 필드가 섞이는가
_RET_ONLY: dict = {}            # 같은 열쇠 → 받은 값 가운데 돌려주는 값에 들어가는 것은 params 에 적힌 것뿐인가
_CALLEE_IDX: dict = {}      # fid -> {cid: [(dst, call)]} (_callee_of 색인)


def _ret_flow(fid: str, cat: str):
    """반환값 요약: (반환에 흘러드는 파라미터 번호 집합, 외부입력/필드/미확인 포함 여부) / 계산 불가면 None"""
    k = (fid, cat)
    if k in _RET_FLOW:
        _HALF[0] += _RET_FLOW[k] is _DOING
        return None if _RET_FLOW[k] is _DOING else _RET_FLOW[k]
    _RET_FLOW[k] = _DOING          # 재귀 방지 (계산 중엔 모름)
    f = _G.funcs.get(fid) if _G is not None else None
    cl = _ret_closure(f, cat, 2) if f and f.get("kind") not in ("mybatis", "procedure", "file") else None
    if cl is None:
        _RET_FLOW[k] = None
        return None
    _RET_MORE[k] = bool(cl["sources"] or cl["fields"] or cl["cut"])
    _RET_ONLY[k] = not cl["mixed"]
    r = (frozenset(cl["params"]), bool(cl["open"] or cl["sources"] or cl["fields"] or cl["unknown"]))
    _RET_FLOW[k] = r
    return r


def _callee_of(fn: dict, c: dict):
    """식 안의 호출 c 가 정적으로 연결된 대상 함수(1개일 때만)와 호출 기록. 이름이나 줄이 아니라 소스 안 위치(cid)로 짝을 짓는다 —
    같은 이름의 다른 호출(ESAPI 의 encodeForHTML 과 Utils.encodeForHTML)을 섞지 않는다"""
    if _G is None or not c.get("cid"):
        return None, None
    idx = _CALLEE_IDX.get(fn["id"])
    if idx is None:                                          # 허브 함수(엣지 수천 개)를 조회마다 훑지 않도록 함수마다 한 번만 만든다
        idx = _CALLEE_IDX[fn["id"]] = {}
        for e in _G.fwd.get(fn["id"], []):
            ci = e.get("call_idx")
            if e.get("type") == "call" and isinstance(ci, int) and 0 <= ci < len(_G.calls):
                idx.setdefault(_G.calls[ci].get("cid"), []).append((e["dst"], _G.calls[ci]))
    hits = idx.get(c["cid"], ())
    return hits[0] if len({h[0] for h in hits}) == 1 else (None, None)


def _judge_of(fn: dict, g: dict) -> str | None:
    """확인을 맡긴 함수. 콜백 안에서 물은 것도 된다: rows.some((r) => inner(r.address)). 값을 따라갈 때 쓰면 안 된다 —
    콜백의 인자 r 은 이 함수의 이름이 아니라서 rows.map((r) => shape(r)) 에서 rows 를 잃는다"""
    dst = _callee_of(fn, g)[0]
    if dst or _G is None or not g.get("cid") or fn["lang"] not in ("javascript", "typescript", "tsx"):
        return dst
    k = (id(_G), "inner", fn["repo"], fn["file"])
    if k not in _ENC_CACHE:
        got = _ENC_CACHE[k] = {}
        for f in _G.funcs_in_file(fn["repo"], fn["file"]):
            for e in _G.fwd.get(f["id"], ()) if f.get("kind") == "anon" else ():
                ci = e.get("call_idx")
                if e.get("type") == "call" and isinstance(ci, int) and 0 <= ci < len(_G.calls):
                    got.setdefault(_G.calls[ci].get("cid"), set()).add(e["dst"])
    hits = _ENC_CACHE[k].get(g["cid"], ())
    return next(iter(hits)) if len(hits) == 1 else None


def _from_library(fn: dict, name: str, cid: str = "") -> bool:
    """라이브러리의 것이라고 풀린 호출인가. 저장소에 같은 이름의 함수가 있어도 그것이 아니다"""
    if _G is None:
        return False
    k = (id(_G), "library", fn["id"])
    if k not in _ENC_CACHE:
        _ENC_CACHE[k] = {x for c in _G._calls_by_caller.get(fn["id"], []) if c.get("ext") for x in (c.get("cid"), c["name"])}
    return (cid or name) in _ENC_CACHE[k]


def _flowing_args(cf: dict, idx, args: list) -> list:
    """도우미 함수의 idx 번째 파라미터들이 받은 인자들. 이름을 붙인 인자(b=q) · 남는 인자를 모으는 마지막 파라미터(*v · ...v · **kw)까지"""
    params = cf.get("params") or []
    off = 1 if cf.get("lang") == "python" and params[:1] in (["self"], ["cls"]) else 0
    plain = [a for a in args if not a.get("name")]
    out = [a for a in args if a.get("name") and a["name"] not in params]                       # 이름이 없는 것은 **kw 로 간다
    for i in idx:
        out += [a for a in args if a.get("name") and i < len(params) and a["name"] == params[i]]
        if 0 <= i - off < len(plain):
            out += plain[i - off:] if i == len(params) - 1 else [plain[i - off]]
    return out


def _brings_more(fn: dict, a: dict, cat: str) -> bool:
    """식 안의 호출이 넣은 값 말고 외부입력이나 필드도 가져오는가"""
    for c in a.get("calls") or ():
        callee, _ = _callee_of(fn, c)
        if callee and _ret_flow(callee, cat) is not None and _RET_MORE.get((callee, cat)):
            return True
    return False


def _const_call_idents(fn: dict, a: dict, ids: list, srcs: list, cat: str) -> tuple[list, list]:
    """식 안의 호출 중 넣은 값을 돌려주지 않는 것(getTheValue() → return "bar", kind(q) → "A" 아니면 "B")과 그 안쪽에만 있는 식별자·외부입력은 제외."""
    calls = a.get("calls") or []
    if not calls or fn["lang"] in ("c", "cpp"):
        return ids, srcs
    gone, keep, keep_src, more = set(), set(), set(), []     # gone: 넣은 값이 결과로 나오지 않는 호출의 번호
    for n, c in enumerate(calls):
        if not c.get("name"):
            continue
        gm = re.match(r"^(get|is)([A-Z]\w*)$", c["name"])
        if gm and re.match(r"^[A-Za-z_]\w*$", c.get("recv") or "") and \
                _safe_field(fn, c["recv"], gm.group(2)[:1].lower() + gm.group(2)[1:], cat):
            gone.add(n)                                      # dto.getAge() 인데 age 에 @Min/@Pattern 등 검증이 있음
            continue
        callee, rec = _callee_of(fn, c)
        rf = _ret_flow(callee, cat) if callee else None
        # 이동(GOTO)은 값을 받는 함수일 때만: 객체에서 꺼내는 것($returnUrl->escapeXSS())은 그 객체에 담긴 값이다
        if rf is not None and (not rf[1] or _RET_ONLY.get((callee, cat)) and (cat == "SSRF" or cat == "GOTO" and rec.get("args") and (c.get("recv") or "").split(".")[0].split("->")[0] not in ids)):
            # 주소를 만드는 함수는 서버 이름을 설정에서 가져와도 넣은 값(번호 · 경로)은 뒤에 붙을 뿐이다: apiUrl(id) → `${base()}/items/${id}`
            if rf[1]:
                more.append("()" + c["name"])
            # 반환값이 특정 파라미터에서만 온다 → 그 인자만 남기고 나머지(수신자, 다른 인자)는 버림.
            # 넣은 값이 아니라 부르는 것 자체가 외부입력이면($this->request->getWrap("q")) 남긴다
            keep_src.update(set(c.get("src") or ()).difference(*(x.get("sources") or () for x in rec.get("args") or [])))
            for x in _flowing_args(_G.funcs.get(callee, {}), rf[0], rec.get("args") or []):
                keep.update(x.get("idents") or [])
                keep_src.update(x.get("sources") or [])
            gone.add(n)
        elif callee is None and not _from_library(fn, c["name"], c.get("cid") or "") and _const_return(fn["repo"], c["name"], cat):
            gone.add(n)
    if not gone:
        return ids, srcs
    rest = [c for n, c in enumerate(calls) if n not in gone and not gone.intersection(S.outer_calls(calls, n))]
    left = keep.union(a.get("free") or (), *(c.get("idents") or () for c in rest))
    if srcs and len(calls) < 24:                             # 호출이 너무 많아 잘린 식은 외부입력이 어느 호출의 것인지 다 알 수 없다
        got = keep_src.union(a.get("free_src") or (), *(c.get("src") or () for c in rest))
        srcs = [x for x in srcs if x in got]
    return [i for i in ids if i in left] + [x for x in dict.fromkeys(more) if x not in ids], srcs


# 글을 다듬거나 잇기만 하는 부르기. 이것 말고 다른 것을 부르는 함수는 그 안에서 거를 수 있으니 판단하지 않는다
_SHAPERS = frozenset(("strip", "trim", "lstrip", "rstrip", "join", "format", "append", "push", "sprintf", "concat", "lower", "upper", "tolowercase", "touppercase", "str", "string", "tostring", "len", "implode"))


def _only_builds(fn: dict, call: dict, cat: str) -> bool:
    """이름은 라이브러리의 안전한 함수와 같지만 저장소가 만든 것이고, 받은 값을 거르지 않고 글에 이어 붙여 돌려주기만 하는가: def where(name): return f"name = '{name}'" """
    fid, _ = _callee_of(fn, call)
    if not fid or fid == fn["id"]:
        return False
    k = (fid, cat, "builds")
    if k not in _ENC_CACHE:
        f, flow = _G.funcs[fid], _ret_flow(fid, cat)
        ok = bool(flow and flow[0]) and all(c["name"].split(".")[-1].split("->")[-1].lower() in _SHAPERS for c in _G._calls_by_caller.get(fid, ()))
        if ok and _joined_at(f, flow[0]):
            b = _ENC_CACHE.setdefault((id(_G), "reader"), Reader(_G, 8)).of(f)
            ok = b is not None and not b.cmps              # 견주는 곳이 있으면 허용 목록일 수 있다
        else:
            ok = False
        if flow is None:
            return False                                       # 아직 셈하는 중이다
        _ENC_CACHE[k] = ok
    return _ENC_CACHE[k]


def _undone(fn: dict, c: dict, kind: str, cat: str) -> bool:
    """base64 · 16진수 · 주소용으로 적은 것을 이 함수가 도로 푸는가: 푸는 자리가 적은 자리를 감싸거나 그 뒤에 있다"""
    if _G is None:
        return False
    k = (id(_G), "undone", fn["id"])
    if k not in _ENC_CACHE:                                  # 셸이 푸는 것: echo <base64> | base64 -d | sh
        _ENC_CACHE[k] = turned.undone(_G._fn_src(fn))
    if cat in ("CMDI", "CODE") and _ENC_CACHE[k]:
        return True
    at = int(c["cid"].split(":")[0]) if (c.get("cid") or "").split(":")[0].isdigit() else 0
    ends = [(x.get("cid") or "").rstrip("'").rpartition(":")[2] for x in _G._calls_by_caller.get(fn["id"], ()) if turned.undoes(x, kind)] if _ENC_CACHE[k] or fn["lang"] in ("java", "kotlin", "csharp", "go", "ruby") else ()
    return any(not e.isdigit() or int(e) >= at for e in ends)


def _routed(fn: dict, name: str, cat: str) -> bool:
    """이 함수로 오는 주소 모두에서 name 자리의 꼴이 값을 정하는가"""
    if _G is None or fn["id"] not in _G.entries or cat in ("DOS", "RACE", "MEMORY"):
        return False
    held = _looks().forms.of(fn, name)
    return held is not None and all(_holds(fn["repo"], x, cat) for x in held)


_ASKERS = frozenset(("req", "request", "_req", "ctx", "context", "c", "r", "params", "vars", "this", "self", "mux", "chi"))
_PATH_BOX = ("mux.vars(r)", "mux.vars(req)", "req.params", "request.params", "ctx.params", "context.params", "self.kwargs", "request.path_params")


def _by_route(fn: dict, text: str, part: str, cat: str) -> bool:
    """주소에서 이름으로 꺼낸 값이고 그 꼴이 값을 정하는가: mux.Vars(r)["id"] · req.params.id · const { id } = req.params"""
    if _G is None or fn["id"] not in _G.entries:
        return False
    if part and text.lower() in _PATH_BOX:
        return _routed(fn, part, cat)
    got = reqread.named(text, fn["lang"]) if len(text) < 300 else []
    return bool(got) and all((w == "path" or fn["lang"] == "ruby" and _G.entries[fn["id"]]["framework"] == "rails") and _routed(fn, n, cat) for n, w in got)


def _gives_plain(fn: dict, c: dict, cat: str) -> dict | None:
    """돌려주는 형이 값을 정하는 부르기인가: Color.valueOf(q) · Color(q) · int parsePage(q)"""
    if _G is None or cat in ("DOS", "RACE", "MEMORY") or fn["lang"] in ("javascript", "typescript", "tsx"):
        return None
    name, own = c.get("name") or "", (c.get("recv") or "").replace("::", ".").rpartition(".")[2]
    if _holds(fn["repo"], c.get("holds"), cat):              # q.Value<int>("x")
        ok = True
    elif name in _TO_ENUM and own and _looks().enums.has(fn["repo"], own) or not own and fn["lang"] == "python" and _looks().enums.has(fn["repo"], name):
        ok = True
    else:
        fid, _ = _callee_of(fn, c) if c.get("cid") else (None, None)
        f = _G.funcs.get(fid) if fid else None
        ok = f is not None and _holds(f["repo"], (f.get("holds") or {}).get("()", f.get("ret")), cat)
    return {"id": "typed", "names": {name}, "cats": {cat}, "why": "돌려주는 형이 값을 정함"} if ok else None


_TO_ENUM = frozenset(("valueOf", "from", "tryFrom", "fromString", "fromOptionalString", "fromValue"))


_LAST_PART = "경로의 마지막 조각만 꺼냄"


def _last_part(fn: dict, a: dict, c: dict, cat: str) -> dict | None:
    if cat in _PATHS and (lastpart.taken(a, c, fam := S.family(fn["lang"])) or lastpart.taken(a, c, fam, lastpart.DOTS) and _ext_said(fn, c, a.get("line") or c.get("line"))):
        return {"id": "lastpart", "names": {c["name"]}, "cats": {cat}, "why": _LAST_PART}
    return None


def _looks() -> Lookups:
    if _LOOKS.get("g") is not _G:
        _LOOKS.update(g=_G, at=Lookups(_G), handed=Handed(_G, _enclosing))
    return _LOOKS["at"]


def _handed() -> Handed:
    _looks()
    return _LOOKS["handed"]


def _esc_fn(fid: str, cat: str) -> str | None:
    """돌려주는 값마다 안의 따옴표를 바꿔 적은 함수 → 바꾼 따옴표와 방법. 따옴표까지 붙여 돌려주면 "*" (숫자와 정해진 글은 어느 쪽에나 맞는다). 아니면 None"""
    k = (id(_G), "esc", fid, cat)
    if k in _ENC_CACHE:
        return _ENC_CACHE[k]
    _ENC_CACHE[k] = None                                     # 자기를 다시 부르는 함수
    f, got = _G.funcs[fid], set()
    for r in (f.get("assigns") or {}).get("<return>", ()):
        ids = [i for i in r.get("idents") or () if i[:2] != "()"]
        if not (ids or r.get("sources")) or ids and not r.get("sources") and all(_plain_number(f, i, r.get("line")) for i in ids):
            continue
        got.add(_esc_of(f, r, cat) or _self_quoted(f, r, cat))
    out = next(iter(got)) if len(got) == 1 else None
    _ENC_CACHE[k] = out
    return out


def _plain_number(fn: dict, name: str, line) -> bool:
    """수라고 확인한 갈래 안인가: if isinstance(value, (int, float)): return str(value)"""
    return any(g["var"] == name and g["kind"] == "left" and charset.safe(g["left"], "SQLI") for g in fn.get("guards") or () if _covers(g, line))


def _esc_of(fn: dict, a: dict, cat: str) -> str | None:
    """식 전체가 바꿔 적은 값인가: q.replace(…) · esc(q) · names.map(esc)"""
    t = " ".join((a.get("text") or "").split()).removeprefix("await ")
    c = next((c for c in a.get("calls") or () if c.get("up") is None and " ".join(c["text"].split())[:80] == t[:80] and not t[len(" ".join(c["text"].split())):].strip(" ;)")), None)
    if c is None:
        return None
    if c.get("esc"):
        return c["esc"]
    if c["name"] in ("map", "array_map", "collect") and _G is not None:          # 함수를 넘긴 부르기는 그 함수를 부른 것으로도 이어져 있다
        rec = next((x for x in _G._calls_by_caller.get(fn["id"], ()) if x.get("cid") == c.get("cid") or x.get("mref") and x["line"] == a.get("line") and x["name"] in c["text"]), None)
        to = {e["dst"] for e in _G.fwd.get(fn["id"], ()) if e.get("type") == "call" and e.get("line") == a.get("line") and _G.funcs[e["dst"]]["name"] in c["text"]} if rec else ()
        return _esc_fn(next(iter(to)), cat) if len(to) == 1 else None
    dst = _callee_of(fn, c)[0]
    return _esc_fn(dst, cat) if dst else None


def _self_quoted(fn: dict, a: dict, cat: str) -> str | None:
    """바꿔 적은 값에 그 따옴표를 붙인 식인가: "'" + v.replace("'", "\'\'") + "'" """
    ids, srcs, hit = S.effective(a, fn["lang"], cat, lambda c, s: _only_builds(fn, c, cat) or s["id"] == "coded" and _undone(fn, c, s["of"], cat), lambda c: _quoted(fn, a, c, cat))
    return "*" if hit and not srcs and not [i for i in ids if i[:2] != "()" and i not in NON_DATA] else None


def _quoted(fn: dict, a: dict, c: dict, cat: str) -> dict | None:
    """안의 따옴표를 바꿔 적었고 바로 그 따옴표 안에 놓은 부르기인가"""
    if _G is None or cat not in quoting.GOOD:
        return None
    esc = c.get("esc") or ((dst := _callee_of(fn, c)[0]) and _esc_fn(dst, cat) if c.get("cid") else None)
    if not esc or esc != "*" and not (_no_slash(fn, esc, cat) and quoting.fenced(a.get("text") or "", c["text"][:120], esc, cat, reqread.family(fn["lang"]))):
        return None
    return {"id": "quoted", "names": {c["name"]}, "cats": {cat}, "why": "따옴표를 벗어날 수 없게 바꿔 적음"}


def _no_slash(fn: dict, esc: str, cat: str) -> bool:
    """MySQL 은 \\' 도 따옴표로 읽는다: ' 를 두 번 적기만 해서는 \\'' 로 빠져나온다"""
    return cat != "SQLI" or "s" in esc[1::2] or "mysql" not in "\n".join(_G._file_lines(fn["repo"], fn["file"])).lower()


def _esc_name(fn: dict, a: dict, name: str, cat: str) -> dict | None:
    """바꿔 적은 값을 담아 둔 이름을 그 따옴표 안에 놓았는가: const n = esc(q); … `name == "${n}"` """
    asg = [x for x in (fn.get("assigns") or {}).get(name, ()) if not x.get("dead")]
    got = {_esc_of(fn, x, cat) or _self_quoted(fn, x, cat) for x in asg} if asg and len(asg) < 5 and not any(x.get("acc") for x in asg) else {None}
    esc = got.pop() if len(got) == 1 else None
    if not esc or esc != "*" and not (_no_slash(fn, esc, cat) and quoting.fenced(a.get("text") or "", name, esc, cat, reqread.family(fn["lang"]))):
        return None
    return {"name": "따옴표를 벗어날 수 없게 바꿔 적음", "rule": "quoted", "text": asg[0].get("text") or "", "idents": [name]}


def _effective(fn: dict, a: dict, cat: str, line=None) -> tuple[list, list, list]:
    ids, srcs, san = S.effective(a, fn["lang"], cat, lambda c, s: _only_builds(fn, c, cat) or s["id"] == "coded" and _undone(fn, c, s["of"], cat), lambda c: _gives_plain(fn, c, cat) or _quoted(fn, a, c, cat) or _last_part(fn, a, c, cat))
    if ids and cat in _PATHS:
        held = [i for i in ids if i[:2] != "()" and lastpart.name_of(fn, a, i.split(".")[0], S.family(fn["lang"]), a.get("line") or line)]
        ids, san = [i for i in ids if i not in held], san + [{"name": _LAST_PART, "rule": "lastpart", "text": a["text"], "idents": [i]} for i in held]
    if ids and _G is not None and cat in quoting.GOOD:
        held = {i: x for i in ids if i.isidentifier() and (x := _esc_name(fn, a, i, cat))}
        ids, san = [i for i in ids if i not in held], san + list(held.values())
    if (srcs or ids) and _by_route(fn, a.get("text") or "", a.get("part") or "", cat):
        ids, srcs, san = [i for i in ids if i[:2] != "()" and i.split(".")[0] not in _ASKERS], [], san + [{"name": "주소의 꼴이 값을 정함", "rule": "route", "text": a.get("text") or "", "idents": []}]
    if srcs and (hit := _told(fn, a, cat, line or a.get("line"))):
        ids, srcs = [i for i in ids if i[:2] != "()" and checks.says(hit[1], i.split(".")[0].lstrip("$"))], []
        san = san + [{"name": _OUTSIDE if cat == "SSRF" and _to_outside(fn, hit[0]) else "조건 검사", "rule": "check", "text": hit[0]["text"], "idents": []}]
    if cat == "NOSQLI" and (ids or srcs) and fn["lang"] in ("javascript", "typescript", "tsx") and (kept := queries.loose(a.get("text") or "")) is not None:          # { $eq: x } 안의 값 · `${x}` 는 연산자로 읽히지 않는다
        out = [i for i in (*ids, *srcs) if reqread.has(a["text"], i.lstrip("$")) and not any(reqread.has(k, i.lstrip("$")) for k in kept)]
        if out:
            san = san + [{"name": "연산자로 읽히지 않는 자리", "rule": "query", "text": a["text"], "idents": [i for i in ids if i in out]}]
            ids, srcs = [i for i in ids if i not in out], [s for s in srcs if s not in out]
    if (p := a.get("picks")) and (ids or srcs) and _G is not None:
        # COLS[입력]: 나오는 값은 입력이 아니라 표에 적힌 것이다. 표가 고정됐을 때만 키를 뺀다
        got = [(x, _looks().known(fn, x[0])) for x in p["of"]]          # [표, 키의 이름들, 키의 외부입력, 표의 이름들, 표의 외부입력]
        if any(k for _x, k in got):
            held = [x[0] + "[" for x, k in got if k]         # $GLOBALS["cfg"][$a]["x"][$b]: 바깥 표에 적힌 $a 는 안쪽 표의 키다
            left, left_src = (set(p["rest"][i]).union(*(x[i + 1] for x, k in got if not k), *(x[i + 3] for x, k in got if k < 2 and not (k and x[0].startswith(tuple(held))))) for i in (0, 1))
            ids2, srcs2 = [i for i in ids if i in left], [s for s in srcs if s in left_src]
            if (ids2, srcs2) != (ids, srcs):
                san = san + [{"name": "고정된 표에서 고름", "rule": "table", "text": next(x[0] for x, k in got if k), "idents": [i for i in ids if i not in left]}]
            ids, srcs = ids2, srcs2
    return ids, srcs, san


def _carried(fn: dict, a: dict, cat: str, whole: bool = False, line=None) -> tuple[list, list, list]:
    """식의 값에 실려 나오는 (식별자, 외부입력, 거친 sanitizer). whole: 주소의 앞부분만이 아니라 전부 본다"""
    ids, srcs, san = _effective(fn, a, cat, line)
    ids, srcs = _const_call_idents(fn, a, ids, srcs, cat)
    if not whole and (ids or srcs) and cat in _SITES and (got := outgoing.read(a.get("text") or "", fn["lang"], lambda name: _always(fn, name), cat == "GOTO")):
        hs, end, cut = got                                   # 잘린 뒤쪽에만 나오는 이름은 서버가 정해진 다음에 붙는 것이다
        if hs and cat == "SSRF":                             # `https://s3.${region}.amazonaws.com` 의 region 에 / : @ 가 들지 못하면 서버는 그 도메인 안이다
            out = {x for x in outgoing.labels(a.get("text") or "", fn["lang"], lambda name: _always(fn, name), lambda name: _any_of(fn, name)) if _label(fn, x.lstrip("$"), line or a.get("line"))}
            hs = [x for x in hs if x not in out]
        ids2, srcs2 = ([x for x in xs if any(outgoing.named(x, h) for h in hs) or not (end and cut or outgoing.named(x, a["text"]))] for xs in (ids, srcs))
        if (ids2, srcs2) != (ids, srcs):
            san = san + [{"name": HOST_SET if cat == "SSRF" else SITE_SET, "rule": "", "text": a["text"], "idents": ids}]
        ids, srcs = ids2, srcs2
    return ids, srcs, san


def _any_of(fn: dict, name: str) -> list:
    """이 이름에 들 수 있는 글자들을 모두 적어 두었으면 그 목록: domain = cn ? "amazonaws.com.cn" : "amazonaws.com" """
    name = name.lstrip("$")
    rows = (fn.get("assigns") or {}).get(name) or () if name not in (fn.get("params") or ()) else ()
    got = [outgoing.choices(a.get("text") or "", fn["lang"]) for a in rows]
    return [x for g in got for x in g] if got and all(got) else [one] if (one := _always(fn, name)) else []


def _label(fn: dict, x: str, line) -> bool:
    """서버 이름의 한 마디로 쓰는 값에 / : @ 처럼 서버를 바꾸는 글자가 들지 못하는가. 이 저장소의 함수가 확인하고 돌려준 값이어도 된다"""
    if not x.replace("_", "a").replace(".", "a").replace("$", "a").isalnum():
        return False
    if _guarded(fn, x.split(".")[0], "LABEL", line, x):
        return True
    cl = closure(fn, [x], [], "LABEL", use_line=line)
    return bool(cl["sanitized"] or cl["via"]) and not _has(cl) and not cl["outer"] and not cl["cut"] and not cl["half"]


def _hosts(fn: dict, a: dict, cat: str) -> list | None:
    """요청의 주소를 적은 식에서 어느 서버로 갈지를 정하는 부분들. 주소가 아니거나 읽지 못하면 None"""
    return outgoing.heads(a.get("text") or "", fn["lang"], lambda name: _always(fn, name), cat == "GOTO") if cat in _SITES else None


# 주소가 아니라 글 전체가 위험한 자리: 그려 줄 HTML · 뒤에 붙인 설정까지 읽는 jdbc 주소. 이동(REDIRECT)은 주소의 앞부분만 본다
# 조건을 글로 적는 조회 언어와 $where 의 코드(NOQL)는 값이 글이어도 위험하다. 객체를 넣어 연산자로 읽히게 하는 것(NOSQLI)과 막는 방법이 다르다
_IN_CODE = frozenset(("js-mongo-where", "js-mongo-js-op", "py-mongo-where"))
_READ_AS = {"js-headless-setcontent": "XSS", "js-wkhtml": "XSS", "java-jdbc-url": "REQ_PATH", **dict.fromkeys(outgoing.GOES, "GOTO"),
            **dict.fromkeys((*_IN_CODE, "java-cypher", "java-n1ql", "java-mongo-where", "java-mongo-where-obj", *(f"{f}-querylang" for f in ("js", "python", "java", "go", "csharp", "php", "ruby"))), "NOQL")}
_SITES = frozenset(("SSRF", "GOTO"))                         # 주소의 앞부분(어느 서버 · 어느 사이트)만 보는 유형


def _member(a: dict, key: str) -> dict:
    """req := &Req{URL: base + p, Body: b} 뒤의 req.URL: 그 자리에 넣은 식만"""
    x = outgoing.member(a.get("text") or "", key)
    return a if x is None else _part(a, x)


def _part(a: dict, x: str) -> dict:
    """식 a 에서 x 라고 적은 곳만"""
    whole, calls = "".join(x.split()), a.get("calls") or []
    at = [n for n, c in enumerate(calls) if "".join(c["text"].split())[:80] in whole]
    some = [{**{k: v for k, v in calls[n].items() if k != "up"}, **({"up": at.index(calls[n]["up"])} if calls[n].get("up") in at else {})} for n in at]
    return {**a, "text": x, "calls": some, **{k: [i for i in a.get(k) or () if outgoing.named(i, x)] for k in ("idents", "sources", "free", "free_src") if k in a}}


def _hosting(fn: dict, v: str, asg: list, go: bool = False) -> list:
    """이 변수에 넣은 것들 가운데 서버를 바꿀 수 있는 것. 주소가 이미 정해졌으면 뒤에 덧붙인 것(url += "&q=" + q · url.searchParams.set("q", q))은 뺀다"""
    if "." in v and not v.startswith("this."):
        asg = [_member(a, v.split(".")[1].split("(")[0].split("[")[0]) for a in asg]
    first = [a for a in asg if not a.get("acc")]
    if len(first) < len(asg) and _settled(fn, first, go):
        asg = [a for a in asg if not a.get("acc") or _to_host(a)]
    more = [a for k in (".host", ".hostname", ".href", ".Host", "[1]") for a in fn["assigns"].get(v + k) or ()]          # u.hostname = req.query.h · parts[1] = h
    return asg + more if more else asg


_NOTHING = frozenset(("", "''", '""', "``", "null", "undefined", "None", "nil"))


def _settled(fn: dict, first: list, go: bool = False) -> bool:
    """주소가 이미 정해졌는가: new URL(BASE + "/items") · BASE + "?a=" """
    first = [a for a in first if (a.get("text") or "").strip().rstrip(";") not in _NOTHING]          # let url: URL; — 이름만 먼저 적은 것
    return bool(first) and all(outgoing.built(a.get("text") or "") or outgoing.shut(a.get("text") or "", fn["lang"], lambda name: _always(fn, name), go) for a in first)


def _to_host(a: dict) -> bool:
    """덧붙인 것이 어느 서버로 갈지를 바꾸는가: b.setHost(h)"""
    return str(a.get("key") or "").lower() in ("host", "hostname", "href", "url", "uri", "authority", "netloc", "baseurl", "baseuri")


SITE_SET = "이동할 곳이 이 사이트 안으로 정해져 있음"
HOST_SET, HOST_NOTE = "호스트 고정", outgoing.HOST_NOTE
PATH_NOTE = " · 호스트는 고정이지만 그 안의 경로를 보낸 쪽이 통째로 고른다 (같은 서버의 다른 기능이나 내부용 주소로 보낼 수 있다)"
_PATH_NAMES = frozenset(("path", "url", "uri", "endpoint", "route", "href", "pathname", "urlpath", "uripath", "apipath", "requestpath", "subpath", "fullpath", "relativepath", "apiendpoint", "proxypath", "targetpath"))


def _always(fn: dict, name: str, depth: int = 0) -> str | None:
    """이 이름에 늘 같은 글자가 들어 있으면 그 글자: const API = "https://api.x.com/v1"."""
    if not name.replace("_", "a").replace(".", "a").isalnum() or depth > 2:
        return None
    asg = (fn.get("assigns") or {}).get(name)
    if not asg and _G is not None and fn.get("kind") != "file" and "." not in name:
        top = _G.funcs.get(_G.file_scope.get((fn["repo"], fn["file"]), "")) or {}
        asg = (top.get("assigns") or {}).get(name)
    if not asg or name in (fn.get("params") or ()):
        return None
    got = {(a.get("text") or "").strip().rstrip(";") for a in asg}
    t = got.pop() if len(got) == 1 else ""
    return t[1:-1] if len(t) > 2 and t[0] in "'\"`" and t[-1] == t[0] and t[0] not in t[1:-1] and "${" not in t and not asg[0].get("idents") else None


_GET_RX = re.compile(r"^\s*\(?\s*(?:\([\w.<>\[\]]+\)\s*)?([A-Za-z_$][\w$]*)\.(get|elementAt|getOrDefault)\(\s*([^,()]+?)\s*(?:,[^()]*)?\)\s*\)?\s*;?\s*$")


def _unq(t: str):
    t = (t or "").strip()
    if len(t) >= 2 and t[0] in "\"'" and t[-1] == t[0]:
        return ("s", t[1:-1])
    if re.fullmatch(r"-?\d+", t):
        return ("i", int(t))
    return None


_SUB_RX = re.compile(r"^\s*([A-Za-z_]\w*)\[\s*(['\"][^'\"]*['\"]|-?\d+)\s*\]\s*;?\s*$")


def _collection_get(fn: dict, a: dict):
    """bar = map.get("keyA") / bar = list.get(1) 를 같은 함수의 put/add/remove 순서로 계산.
    반환: 실제로 꺼낸 값의 인자 정보 dict, 값 없음이면 {} , 계산 불가면 None"""
    m = _GET_RX.match(a.get("text") or "")
    m2 = re.match(r"^\s*\(?\s*(?:\([\w.<>\[\]]+\)\s*)?([A-Za-z_$][\w$]*)\.(get|getint|getboolean|getfloat)\(\s*(['\"][^'\"]*['\"])\s*,\s*(['\"][^'\"]*['\"])\s*\)\s*\)?\s*;?\s*$",
                  a.get("text") or "")
    if m2:                                   # configparser: conf.get(section, key) ← conf.set(section, key, value)
        var, key2 = m2.group(1), (_unq(m2.group(3)), _unq(m2.group(4)))
        ops = [o for o in (fn.get("coll_ops") or {}).get(var, []) if o["line"] <= a["line"]]
        if not ops:
            return None
        val = None
        for o in sorted(ops, key=lambda o: o["line"]):
            if o["op"] == "set" and len(o["args"]) >= 3:
                k = (_unq(o["args"][0].get("text")), _unq(o["args"][1].get("text")))
                if None in k:
                    return None
                if k == key2:
                    val = o["args"][2]
            elif o["op"] not in ("set",):
                continue
        return val or {}
    if m:
        var, _, key = m.group(1), m.group(2), _unq(m.group(3))
    else:
        m = _SUB_RX.match(a.get("text") or "")        # 파이썬/JS m['k'], arr[0]
        if not m:
            return None
        var, key = m.group(1), _unq(m.group(2))
    ops = [o for o in (fn.get("coll_ops") or {}).get(var, []) if o["line"] <= a["line"]]
    if not ops or key is None:
        return None
    if any(o["op"] in ("put", "putIfAbsent", "putAll") for o in ops):
        val = None
        for o in sorted(ops, key=lambda o: o["line"]):
            if o["op"] == "putAll" or len(o["args"]) < 2 and o["op"] != "clear":
                return None
            if o["op"] == "clear":
                val = None
            elif o["op"] in ("put", "putIfAbsent"):
                k = _unq(o["args"][0].get("text"))
                if k is None:
                    return None
                if k == key and not (o["op"] == "putIfAbsent" and val is not None):
                    val = o["args"][1]
            elif o["op"] == "remove":
                k = _unq(o["args"][0].get("text")) if o["args"] else None
                if k is None:
                    return None
                if k == key:
                    val = None
        return val or {}
    if key[0] != "i":
        return None
    lst = []
    for o in sorted(ops, key=lambda o: o["line"]):
        op, args = o["op"], o["args"]
        if op in ("add", "addLast", "push", "append", "offer") and len(args) == 1:
            lst.append(args[0])
        elif op in ("add", "insert") and len(args) == 2 and _unq(args[0].get("text")) and _unq(args[0].get("text"))[0] == "i":
            lst.insert(_unq(args[0]["text"])[1], args[1])
        elif op in ("addFirst", "unshift") and len(args) == 1:
            lst.insert(0, args[0])
        elif op == "remove" and len(args) == 1 and _unq(args[0].get("text")) and _unq(args[0].get("text"))[0] == "i":
            i = _unq(args[0]["text"])[1]
            if not 0 <= i < len(lst):
                return None
            lst.pop(i)
        elif op in ("poll", "shift", "removeFirst") and not args:
            if lst:
                lst.pop(0)
        elif op in ("pop", "removeLast") and not args:
            if lst:
                lst.pop()
        elif op == "pop" and len(args) == 1 and _unq(args[0].get("text")) and _unq(args[0].get("text"))[0] == "i":
            i = _unq(args[0]["text"])[1]
            if not -len(lst) <= i < len(lst):
                return None
            lst.pop(i)
        elif op == "clear":
            lst = []
        elif op == "set" and len(args) == 2 and _unq(args[0].get("text")) and _unq(args[0].get("text"))[0] == "i":
            i = _unq(args[0]["text"])[1]
            if not 0 <= i < len(lst):
                return None
            lst[i] = args[1]
        else:
            return None
    i = key[1]
    return lst[i] if 0 <= i < len(lst) else {}


def _empty():
    # outer: 화살표/중첩 함수 안에서 쓴 값이 바깥 함수의 인자였을 때 {바깥 함수 id: 인자 번호들}. 그 함수의 호출자로 이어 간다
    # shown: 값을 담는 곳이 클래스 안에 없는 C# 속성(설정 객체일 때가 많다)이나 처음 값이 적혀 있는 필드. 밖에서 보낸 값을 담는 곳이 있을 때만 따라간다
    # half: 윈도우가 아닌 서버에서만 막히는 확인 (빗금만 막고 역빗금은 막지 않는다)
    # cut: 도우미 함수를 너무 깊이 따라가지 않으려고 멈춘 곳이 있다 (여기 적힌 것이 전부가 아니다)
    # left: outer 가운데 객체 없이 담아 둔 값을 담은 함수들 (_left_there)
    return {"params": set(), "sources": set(), "fields": set(), "unknown": set(), "via": [], "sanitized": [], "outer": {}, "cut": False, "spots": {}, "shown": set(), "half": [], "left": set()}


def _join(cl: dict, more: dict) -> None:
    """같은 함수의 다른 자리에서 알아낸 것을 더한다"""
    for k in ("params", "sources", "fields", "unknown", "shown"):
        cl[k] |= more[k]
    for k in ("via", "sanitized", "half"):
        cl[k] += more[k]
    cl["cut"] |= more["cut"]
    cl["left"] |= more["left"]
    for k, ps in more["outer"].items():
        cl["outer"].setdefault(k, set()).update(ps)
    for (k, pi), s in more["spots"].items():
        _take(cl, pi, s, k)


def _has(cl) -> bool:
    return bool(cl["params"] or cl["sources"] or cl["fields"] or cl["unknown"])


def _ctl_key(ctl) -> tuple:
    return tuple(tuple(x) if isinstance(x, list) else x for x in ctl) if ctl else ()


def _dominating(asg: list, use_line, use_ctl=None):
    """사용 위치(use_line) 기준으로 살아 있는 대입만: 사용 이후 대입 제외, 반드시 실행되는 이후 재대입이 덮어쓴 이전 대입 제외"""
    if not asg:
        return asg
    # 사용 위치의 값은 그 줄 '이전' 대입에서 온다 (x = f(x) 의 오른쪽 x 는 이전 값)
    cand = [a for a in asg if use_line is None or a.get("line", 0) < use_line or a.get("here") and a["line"] == use_line] or asg          # here: 반복문·콜백이 담아 준 이름은 같은 줄에서 쓴다
    real = [a for a in cand if not a.get("acc") and not a.get("dead")]
    # e 는 뒤에 오는 L 이 (1) e 와 같은(또는 바깥) 영역에서 실행되거나 (2) 사용 위치로 가는 모든 경로에 있으면 덮어써진다.
    # 어느 쪽이든 '그런 L 중 가장 늦은 줄'이 e 보다 뒤인지만 보면 된다 — 대입이 수백 번인 변수에서 모든 쌍을 비교하지 않는다.
    last: dict = {}                      # 영역(ctl) → 그 영역 대입의 가장 늦은 줄
    on_path = None                       # (2) 에 해당하는 대입의 가장 늦은 줄
    use = _ctl_key(use_ctl) if use_ctl is not None and use_line is not None else None
    for L in real:
        ln, lc = L.get("line", 0), _ctl_key(L.get("ctl"))
        if ln > last.get(lc, -1):
            last[lc] = ln
        if use is not None and (ln < use_line or L.get("here") and ln == use_line) and use[:len(lc)] == lc and (on_path is None or ln > on_path):
            on_path = ln
    out = []
    for e in cand:
        el, ec = e.get("line", 0), _ctl_key(e.get("ctl"))
        if on_path is not None and on_path > el:
            continue
        if any(last.get(ec[:i], -1) > el for i in range(len(ec) + 1)):
            continue
        out.append(e)
    return out or cand


def _alive(fn: dict, asg: list, line, ctl, slot: str = "") -> list:
    """그 줄에 이르렀을 때 살아 있는 대입만. 갈래를 읽지 못한 함수와, 다 읽은 뒤에 보탠 대입은 적힌 차례로 가린다"""
    if line is None or "stay" not in fn:
        return _dominating(asg, line, ctl)
    out = [a for a in asg if not a.get("late") and reach.alive(a, line, slot)]
    if any(a.get("late") for a in asg):
        out += [a for a in _dominating(asg, line, ctl) if a.get("late")]
    return out


_PATH_SRC = re.compile(r"(request|req)\.(path|url_rule|script_root|route)\b|getServletPath|getContextPath|request\.matchdict")


def _static_route_src(fn: dict, src: str) -> bool:
    """고정 경로 라우트(변수 구간 없음)의 request.path 는 라우팅으로 정해진 값 → 외부에서 바꿀 수 없음"""
    if _G is None or not _PATH_SRC.search(src or ""):
        return False
    e = _G.entries.get(fn["id"])
    if not e:
        return False
    paths = [e.get("path", "")] + [p for _m, p in (e.get("alt_paths") or [])]
    return all(p and not re.search(r"[{<*:]|\(", p) for p in paths)


_FW_CACHE: dict = {}


def _field_writes(fn: dict, fname: str) -> list:
    """같은 파일·같은 클래스 메서드에서 필드 fname 에 대입한 (함수, 대입) 목록"""
    if _G is None or not fn.get("cls"):
        return []
    key = (id(_G), fn["repo"], fn["file"], fn["cls"])
    if key not in _FW_CACHE:
        idx = defaultdict(list)
        for f in _G.funcs_in_file(fn["repo"], fn["file"]):
            if f.get("cls") == fn["cls"]:
                for k, lst in (f.get("assigns") or {}).items():
                    k2 = k[5:] if k.startswith("this.") else k
                    if "." in k2 or "[" in k2:
                        continue
                    for a in lst:
                        if k.startswith("this.") or (k2 not in (f.get("params") or []) and k2 not in (f.get("local_types") or {})):
                            idx[k2].append((f, a))
        _FW_CACHE[key] = idx
    ws = _FW_CACHE[key].get(fname, [])
    # 지역 변수 이름과 겹치면 (그 함수 안에서 선언된 같은 이름) 필드로 보지 않는다
    return [(f, a) for f, a in ws if f["id"] != fn["id"] or a.get("text") is None]


_ENC_CACHE: dict = {}
_LEFT_CACHE: dict = {}                   # (담은 함수, 담은 기록, 유형, 깊이, 함께 도는 화면들) → _put_in 의 답 (읽기만 한다)
_DOM_CACHE: dict = {}                    # (함수, 변수, 사용 줄, 영역) → 살아 있는 대입 목록 (읽기만 한다)


def _module_literal(fn: dict, name: str) -> bool:
    """이 함수 안에서 대입되지 않는 이름이 같은 파일의 최상위에서 리터럴로만 대입된다 (식별자·호출·입력원이 없는 값)."""
    if _G is None or fn.get("kind") == "file":
        return False
    key = (id(_G), fn["repo"], fn["file"], "file")
    if key not in _ENC_CACHE:
        _ENC_CACHE[key] = [f for f in _G.funcs_in_file(fn["repo"], fn["file"]) if f.get("kind") == "file"]
    for f in _ENC_CACHE[key]:
        asg = (f.get("assigns") or {}).get(name)
        if asg:
            return all((a.get("text") or "").strip() and not a.get("idents") and not a.get("sources") and not a.get("calls")
                       for a in asg)
    return False


def _enclosing(fn: dict):
    """같은 파일에서 이 함수(콜백/중첩 함수)를 감싸는 가장 가까운 함수"""
    if _G is None or fn.get("kind") == "file" or fn["lang"] not in ("javascript", "typescript", "tsx", "python", "php", "kotlin", "swift") and (fn.get("kind") != "anon" or fn["lang"] not in ("ruby", "csharp", "go")):
        return None
    done = (id(_G), "enclosing", fn["id"])
    if done in _ENC_CACHE:
        return _ENC_CACHE[done]
    for e in _G.rev.get(fn["id"], []) if fn.get("kind") == "anon" else ():        # 콜백은 어느 함수 안에 적혔는지 추출할 때 적어 둔다 (한 줄에 다 적은 코드는 줄 번호로 못 가린다)
        c = _G.calls[e["call_idx"]] if isinstance(e.get("call_idx"), int) and 0 <= e["call_idx"] < len(_G.calls) else {}
        if c.get("recv") == "<inline>" and _G.funcs[e["src"]].get("kind") != "file":
            _ENC_CACHE[done] = _G.funcs[e["src"]]
            return _ENC_CACHE[done]
    key = (id(_G), fn["repo"], fn["file"])
    if key not in _ENC_CACHE:
        _ENC_CACHE[key] = [f for f in _G.funcs_in_file(fn["repo"], fn["file"]) if f.get("end_line")]
    best = None
    for f in _ENC_CACHE[key]:
        if f["id"] == fn["id"] or f.get("kind") == "file":
            continue
        if f["line"] <= fn["line"] and fn.get("end_line", fn["line"]) <= f["end_line"] and (f["line"], f["end_line"]) != (fn["line"], fn.get("end_line")):
            if best is None or (f["end_line"] - f["line"]) < (best["end_line"] - best["line"]):
                best = f
    _ENC_CACHE[done] = best
    return best


_GIVEN_BOXES = frozenset(("this", "self", "req", "request", "res", "response", "ctx", "context", "window", "document", "process", "module", "exports", "location", "app", "server"))


_COOKIE_SIDE = frozenset(("path", "domain", "maxage", "secure", "httponly", "version", "comment", "samesite", "expires"))       # cookie.setPath(…): 쿠키의 값이 아니다


def _slots(at: dict | None, name: str) -> list:
    """이 이름에서 꺼내는 칸들: o.a + o.b 이면 [a, b], 통째로 쓰면 [""]"""
    return ((at or {}).get(name) or "").split("|")


def _take(res: dict, pi: int, slots, of: str = "") -> None:
    """이 파라미터에서 쓰는 칸들을 적어 둔다. "" 는 통째로 쓴다는 뜻. of: 안쪽 함수가 잡아 쓰는 바깥 함수"""
    res["spots"].setdefault((of, pi), set()).update(slots)


def _param_slot(p: str, v: str, base: str, key: str, lang: str) -> str:
    """파라미터의 어느 칸인가: o.cmd → cmd · ({ cmd: line }) 의 line → cmd · ({ opts }) 의 opts.cmd, ({ opts: { cmd } }) 의 cmd → opts. 모르면 빈 글(통째로)"""
    if p[:1] == "[":
        return ""
    if p[:1] != "{":
        return key if v == base else each.slot(v[len(base) + 1:].split(".")[0].split("(")[0].split("[")[0], lang)
    for one in split(p[1:close(p, 0)]):
        name, colon, rest = one.partition(":")
        name, rest = name.partition("=")[0].strip(), rest.strip()
        if (rest.partition("=")[0].strip() if colon else name) == base or rest[:1] in ("{", "[") and re.search(rf"\b{re.escape(base)}\b", rest):
            return name if name.replace("$", "a").isidentifier() else ""
    return ""


def _pins(cl: dict, of: str = "") -> tuple:
    """칸을 골라 쓰는 파라미터 ((번호, "cmd|note"), …). 통째로 쓰는 것은 적지 않는다"""
    return tuple(sorted((pi, "|".join(sorted(s))) for (o, pi), s in cl["spots"].items() if o == of and s and "" not in s))


def _narrow(a: dict, ks: str | None) -> list:
    """받는 쪽이 이 인자에서 쓰는 칸만 남긴다: run({ cmd: 'ls', note: q }) 에서 o.cmd 만 쓰면 'ls' 만 넘긴 것이다. 고정된 값만 남으면 빈 목록"""
    if not ks:
        return [a]
    box, want = a.get("fields"), ks.split("|")
    if box is not None:
        if any(each.bare(k) not in box and (k[-1:] == "?" or "" in box) for k in want):
            return [a]                                       # 적지 않은 칸도 값을 가질 수 있다 (객체)
        return [{"text": "", "idents": [], "sources": [], "calls": [], "free": [], **box[k], "literal": not (box[k].get("idents") or box[k].get("sources") or box[k].get("calls"))}
                for k in dict.fromkeys(each.bare(x) for x in want) if box.get(k)]
    name = (a.get("text") or "").strip().lstrip("$&*")
    return [{**a, "at": {name: ks}}] if a.get("idents") == [name] and not (a.get("at") or {}).get(name) else [a]


def _computed(fn: dict, base: str, k: str) -> bool:
    """다른 칸들로 만들어 돌려주는 칸인가: getFull() { return cmd + " " + note; } · @property def full(self)"""
    t = str((fn.get("local_types") or {}).get(base) or (fn.get("param_types") or {}).get(base) or
            next((s[4:].split("(")[0].split("{")[0] for a in fn["assigns"].get(base) or () if (s := (a.get("text") or "").strip()).startswith("new ")), "")).split("<")[0].split(".")[-1].strip("*&? ")
    if not t or _G is None:
        return False
    if any(k in (c.get("computed") or ()) for c in _G.classes.get((fn["repo"], t)) or ()):
        return True
    for name in (k, "get" + k[:1].upper() + k[1:]):
        for fid in _G.methods.get((fn["repo"], t, name)) or ():
            for a in (_G.funcs[fid].get("assigns") or {}).get("<return>") or ():
                if (a.get("text") or "").strip().removeprefix("$").removeprefix("this").removeprefix("self").lstrip(".->_").lower() != k.lower():
                    return True
    return False


def _stored(fn: dict, v: str, base: str, key: str, cat: str) -> list | None:
    """이 이름에 담은 것들. 칸(o["cmd"] · o.cmd · o.getCmd())을 골라 꺼내면 다른 칸에 담은 것은 뺀다. 이 함수에서 담은 적이 없으면 None"""
    own = fn["assigns"]
    if got := own.get(v) if v != base else own.get(f"{base}.{each.bare(key)}") if key else None:
        up = _stored({**fn, "assigns": {base: own[base]}}, v, base, key, cat) if "stay" in fn and base != v[:len(base) + 1] and own.get(base) and base[:5] != "this." else None
        return [*got, *up] if up else got                    # const o = req.body; if (!o.cmd) o.cmd = "ls": 처음부터 들어 있던 것도
    asg = own.get(base)
    if v != base and v.startswith(base + "."):
        key = each.slot(v[len(base) + 1:].split(".")[0].split("(")[0].split("[")[0], fn["lang"])
    k = each.bare(key)
    if k and k != each.KEYS and asg and _computed(fn, base, k):
        key = k = ""
    if asg and k == each.KEYS:                                    # 이름표만 꺼낸다. 적어 둔 이름은 보낸 값이 아니다
        return [{**{x: y for x, y in a.items() if x not in ("fields", "free_src", "picks", "at", "from_cid", "named", "dull")}, **a["named"], "calls": [], "free": a["named"]["idents"]} if a.get("named") else a
                for a in asg if a.get("named") or not a.get("key") and (not a.get("fields") or "" in a["fields"])]
    if asg and k and any(a.get("key") or a.get("fields") for a in asg) and (key[-1:] != "?" or any(a.get("key") == k or k in (a.get("fields") or ()) for a in asg)):
        out = []
        for a in asg:
            if a.get("key", k) != k:
                continue
            box = a.get("fields") if not a.get("key") else None
            if box is None or k not in box and "" in box:
                out.append(a)
            elif k in box:
                out.append({**{x: y for x, y in a.items() if x not in ("fields", "free_src", "picks", "at", "from_cid", "dull")}, **box[k]})
        return out
    if key and not (cat in _SITES and key.lower() in ("href", "origin", "host")) or base in _GIVEN_BOXES:          # u.hostname = h 뒤의 u.href 에는 h 가 들어 있다
        return asg
    done = (id(_G), "members", fn["id"])                     # 통째로 쓴다: o.cmd = req.body.cmd; run(JSON.stringify(o))
    if done not in _ENC_CACHE:
        box = _ENC_CACHE[done] = {}
        for name, lst in own.items():
            to, dot, one = name.partition(".")
            if dot and to not in _GIVEN_BOXES and one.replace("_", "a").replace("$", "a").isalnum():
                box.setdefault(to, []).extend({**a, "acc": True, "key": one} for a in lst)
    more = _ENC_CACHE[done].get(base) or []
    if more and cat in _SITES:                               # 요청의 설정 묶음에서는 어디로 보낼지를 정하는 칸만 본다
        more = [a for a in more if a["key"].lower() in ("url", "uri", "baseurl", "host", "hostname", "href")]
    return [*(asg or ()), *more] if more else asg


def _bare_escape(text: str, name: str) -> bool:
    """따옴표를 두르지 않은 자리에 거른 값을 이었는가: '… id = ' . pSQL($id). "… = '" . pSQL($id) . "'" 는 두른 것이다"""
    i = text.find(name + "(")
    while i > 0:
        left = text[:i].rstrip("\\$>-:_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789").rstrip()
        if left.endswith("."):
            left = left[:-1].rstrip()
            said = left[:-1].rstrip().lower() if left[-1:] in ("'", '"') else ""
            if said.endswith(("=", "<", ">", "(", ",", " limit", " offset", " by")):
                return True
        i = text.find(name + "(", i + 1)
    return False


def _of_outer(fn: dict, name: str) -> bool:
    """콜백이 쓰는 이름이 바깥 함수의 변수인가"""
    up = _enclosing(fn)
    while up is not None:
        if name in (up.get("assigns") or {}) or name in (up.get("params") or ()):
            return True
        up = _enclosing(up) if up.get("kind") == "anon" else None
    return False


def _written_inside(fn: dict, name: str) -> list:
    """이 함수의 변수에 안쪽 콜백이 담는 값 [(콜백, 대입)]: items.forEach((x) => { parts.push(x) }) · let cmd; q.then((v) => { cmd = v })"""
    key = (id(_G), fn["repo"], fn["file"], "inside")
    if key not in _ENC_CACHE:
        idx = _ENC_CACHE[key] = {}
        for f in _G.funcs_in_file(fn["repo"], fn["file"]):
            if f.get("kind") != "anon":
                continue
            mine = {str(p).lstrip("$&*. ").split("=")[0].split(":")[0].strip() for p in f.get("params") or ()} | set(f.get("own") or ())
            for k, lst in (f.get("assigns") or {}).items():
                if k in mine or not k.isidentifier() or any(a.get("handed") for a in lst):
                    continue
                if not all(a.get("acc") for a in lst) and f["lang"] not in ("javascript", "typescript", "tsx", "ruby"):       # 콜백이 스스로 만든 이름인지 모른다
                    continue
                up, hops = _enclosing(f), 0
                while up is not None and hops < 6 and k not in (up.get("assigns") or {}) and k not in (up.get("own") or ()):
                    up, hops = _enclosing(up) if up.get("kind") == "anon" else None, hops + 1
                if up is not None and hops < 6:
                    idx.setdefault((up["id"], k), []).extend((f, a) for a in lst if not a.get("dead"))
    return _ENC_CACHE[key].get((fn["id"], name), [])


def _put_in(wf: dict, a: dict, cat: str, depth: int = 0, ctl=None) -> dict:
    """다른 함수가 필드나 바깥 변수에 담은 값의 출처. 담을 때 수로 바꾸거나 거른 것은 따라가지 않는다"""
    ids, srcs, san = _effective(wf, a, cat)
    c2 = closure(wf, ids, srcs, cat, _depth=depth, use_line=a.get("line", 0) + (0.5 if "stay" in wf else 1), use_ctl=ctl, at=a.get("at"))
    if san:
        c2["sanitized"].append({"var": "(담은 값)", "line": a.get("line", 0), "text": a.get("text", ""), "names": [x["name"] for x in san]})
    return c2


def _from_inside(res: dict, fn: dict, name: str, cat: str, depth: int, uline: int | None) -> None:
    inside = _written_inside(fn, name)[:8]
    if inside and cat in _SITES and _settled(fn, [a for a in fn["assigns"].get(name) or () if not a.get("acc") and not a.get("dead")], cat == "GOTO"):
        inside = [x for x in inside if not x[1].get("acc") or _to_host(x[1])]           # forEach(([k, v]) => url.searchParams.append(k, v))
    for wf, a in inside:
        if uline is not None and (a["line"] > uline or reach.lost(fn, name, wf["id"], uline)):
            continue
        c2 = _put_in(wf, a, cat, depth + 1, a.get("ctl"))
        mine = c2["outer"].get(fn["id"]) or set()
        if c2["sources"] or mine:
            res["sources"].update(c2["sources"])
            res["params"].update(mine)
            for pi in sorted(mine):
                _take(res, pi, c2["spots"].get((fn["id"], pi)) or ("",))
            res["via"].append({"var": name, "line": a["line"], "text": a["text"], "calls": a.get("calls")})
            res["via"].extend(c2["via"][:4])
        for k, ps in c2["outer"].items():
            if k != fn["id"]:
                res["outer"].setdefault(k, set()).update(ps)
                for pi in ps:
                    _take(res, pi, c2["spots"].get((k, pi)) or ("",), k)


def _left_there(res: dict, fn: dict, name: str, key: str, cat: str, depth: int) -> bool:
    """객체 없이 담아 둔 값(PHP 의 정적 속성 · 전역 변수): 담은 함수에서 출처를 본다. 여기서 다 알아냈으면 True"""
    if fn["lang"] != "php" or _G is None or depth >= 3 or (rows := _looks().held.puts(fn, name, key, _NOW[0])) is None:
        return False
    was = _NOW[0]
    for wf, a in rows:
        now = was if "::" in name else _looks().held.both(fn, wf, was)
        k = (id(_G), wf["id"], id(a), cat, depth, now)       # 전역 변수를 주고받는 화면들은 같은 자리를 서로 거쳐 수백만 번 다시 묻는다
        if k not in _LEFT_CACHE:
            if len(_LEFT_CACHE) > 20_000:
                _LEFT_CACHE.clear()
            _NOW[0] = now
            try:
                _LEFT_CACHE[k] = _put_in(wf, a, cat, depth + 1, a.get("ctl"))
            finally:
                _NOW[0] = was
        c2 = _LEFT_CACHE[k]
        if not (_has(c2) or c2["outer"]):
            continue
        for k in ("sources", "sanitized", "half"):
            res[k] = res[k] | c2[k] if k == "sources" else res[k] + c2[k]
        res["via"].append({"var": name, "line": a["line"], "text": f"({wf['file'].rpartition('/')[2]} 의 {wf['name']} 에서 담은 값: {a['text'][:60]})", "calls": a.get("calls")})
        res["left"] |= c2["left"]
        if c2["params"]:
            res["left"].add(wf["id"])
            res["outer"].setdefault(wf["id"], set()).update(c2["params"])
            for pi in c2["params"]:
                _take(res, pi, c2["spots"].get(("", pi)) or ("",), wf["id"])
        for k, ps in c2["outer"].items():
            res["outer"].setdefault(k, set()).update(ps)
            for pi in ps:
                _take(res, pi, c2["spots"].get((k, pi)) or ("",), k)
        if c2["params"] or c2["unknown"] or c2["fields"]:
            res["unknown"].add(name)
    return "::" in name and bool(rows or (fn["repo"], name.partition("::")[0]) in _G.classes)


def _this_of(fn: dict) -> dict | None:
    """콜백 안의 this 가 가리키는 객체의 메서드. () => exec(this.cmd) · function ($x) { system($this->cmd); } · 안쪽 def 의 self"""
    if fn.get("own_this") or fn.get("kind") != "anon" and (fn.get("cls") or fn["lang"] != "python"):
        return None
    return _enclosing(fn)


def _from_outer(res: dict, fn: dict, enc: dict, v: str, key: str, cat: str, depth: int) -> None:
    """콜백이 바깥 함수의 변수나 this 를 그대로 쓴다: 바깥 함수의 그 줄에서 이어 본다"""
    c2 = closure(enc, [v], [], cat, _depth=depth + 1, use_line=fn["line"], at={v: key})
    res["sources"].update(c2["sources"])
    res["sanitized"].extend(c2["sanitized"])
    res["half"].extend(c2["half"])
    res["via"].append({"var": v, "line": fn["line"], "text": f"(바깥 함수 {enc['name']} 의 {'객체' if v.startswith('this.') else '변수'})"})
    res["via"].extend(c2["via"][:4])
    if c2["fields"] and not c2["params"] and not c2["unknown"]:
        res["fields"].update(c2["fields"])
        res["home"] = c2.get("home") or enc["id"]            # 이 필드들은 바깥 메서드가 속한 객체의 것이다
    elif c2["params"] or c2["unknown"]:
        res["unknown"].add(v)
    if c2["params"]:
        res["outer"].setdefault(enc["id"], set()).update(c2["params"])
    for k, ps in c2["outer"].items():
        res["outer"].setdefault(k, set()).update(ps)
    for (k, pi), s in c2["spots"].items():
        _take(res, pi, s, k or enc["id"])


def _from_callback(res: dict, fn: dict, name: str, uline, cat: str, depth: int) -> bool:
    """람다가 받는 이름. with(cmd, x -> run(x)) 의 x 는 with 안에서 f.accept(c) 에 적은 c 이고, 그 c 는 이 줄에서 넘긴 cmd 다"""
    rows = _handed().into(fn, name, uline) if depth < 3 and _G is not None and fn["lang"] in ("java", "kotlin", "python", "swift") else ()
    for k, skip, at, only in rows[:8]:
        call = _G.calls[k]
        got = _args_closure(_G.funcs[call["caller"]], call["args"][skip:][at:at + 1], cat, call["line"], depth + 1)
        res["via"].append({"var": name, "line": call["line"], "text": f"({_G.funcs[call['caller']]['name']} 이(가) 콜백에 넘긴 값)"})
        here = call["caller"]                                # 지금 값을 보고 있는 함수
        for i in only:
            outer, call, inside = _G.calls[i], _G.calls[i], {here}
            while (up := _enclosing(_G.funcs[here])) is not None and up["id"] not in inside:
                here = up["id"]
                inside.add(here)
            tos = [e["dst"] for e in _G.fwd.get(outer["caller"], ()) if e.get("call_idx") == i]
            home, here = next((d for d in tos if d in inside), tos[0] if len(tos) == 1 else ""), outer["caller"]          # 이름이 같은 함수가 여럿이면 콜백을 받은 바로 그것
            for x in ("sources", "sanitized", "half"):
                res[x] = res[x] | got[x] if x == "sources" else res[x] + got[x]
            ps = got["outer"].get(home) or got["params"]
            if not ps or not home:
                break
            args = [a for p in sorted(ps) if (a := _handed()._arg(call, _G.funcs[home], p)) is not None]
            got = _args_closure(_G.funcs[outer["caller"]], args, cat, outer["line"], depth + 1)
        else:
            for x in ("sources", "params", "fields", "unknown"):
                res[x] |= got[x]
            for x in ("sanitized", "half", "via"):
                res[x] += got[x][:4]
            for o, ps in got["outer"].items():
                res["outer"].setdefault(o, set()).update(ps)
            for (o, pi), s in got["spots"].items():
                _take(res, pi, s, o)
    return bool(rows)


def closure(fn: dict, idents: list[str], sources: list[str], cat: str = "", _depth: int = 0, use_line: int | None = None,
            use_ctl=None, at: dict | None = None, seat: int | None = None, raw: dict | None = None) -> dict:
    """함수 안에서 식별자들이 어디서 왔는지 (파라미터/외부입력/필드/미확인) 대입식을 따라 계산. at: 이름 → 그 이름에서 꺼내는 칸.
    seat: 앞에 넣은 것을 가리지 않으면서(use_line 없이) 값을 확인했는지만 볼 때의 줄. raw: 풀어서 쓰는 이름 (_opened)
    sanitizer 를 거친 대입은 따라가지 않고 sanitized 에 근거를 남긴다."""
    res = _empty()
    res["sources"].update(sources)
    loose = {(i, use_line): how for i, how in (raw or {}).items()}
    chopped: set = set()                                     # 앞을 잘라 낸 글을 이루는 이름들: 앞에 적어 둔 서버 이름이 남아 있지 않다
    seen, work = set(), [(i, use_line, tuple(use_ctl) if use_ctl else None, k) for i in idents for k in _slots(at, i)]
    while work:
        v, uline, uctl, key = work.pop()
        if (v, uline, key) in seen:
            continue
        if len(seen) > 1500:
            res["unknown"].add("(추적 한도 초과)")
            break
        seen.add((v, uline, key))
        if v.startswith("()"):
            # 도우미 함수 호출 결과: 같은 레포의 그 함수가 외부 입력을 돌려주면 외부 입력으로 본다
            name = v[2:].lstrip("$")
            if name in fn["assigns"]:                        # const r = make(q); r() — 변수에 든 함수를 부른다
                work.append((name, uline, uctl, ""))
            elif _depth >= 2:
                res["cut"] |= _G is not None and bool(_G.by_name.get((fn["repo"], name))) and not _from_library(fn, name)
            elif _G is not None and not _from_library(fn, name):
                cands = _G.by_name.get((fn["repo"], name), [])
                if fn.get("cls") and fn["lang"] in ("ruby", "java", "kotlin", "csharp"):               # 받는 쪽 없이 부르면 자기 클래스의 것이 먼저다
                    cands = [c for c in cands if _G.funcs[c].get("cls") == fn["cls"] and _G.funcs[c]["file"] == fn["file"]] or cands
                for cf in cands[:4]:
                    srcs, has = _return_sources(cf, cat, _depth)
                    _got_back(res, cf, cat, _depth)
                    if srcs:
                        res["sources"].update(f"{name}() 반환값 ← {x}" for x in sorted(srcs)[:2])   # set 순서 고정
                    elif has:
                        res["unknown"].add(f"{name}() 반환값")
            continue
        base = v.split(".")[0].split("[")[0] if not v.startswith("this.") else v
        if v[:5] != "this." and (key or "." in v) and any(x["text"].lstrip("$") == "this" for x in (fn.get("assigns") or {}).get(base) or ()):          # const self = this; … self.cmd
            work.extend([("this." + v.partition(".")[2], uline, uctl, key)] if "." in v else [("this." + k, uline, uctl, "") for k in key.split("|")])
            continue
        whole = f"{v}.{key}" if key and "." not in v and "|" not in key else v
        gd, held = _guarded(fn, base, cat + (how := loose.get((v, uline), "")), seat if uline is None else uline, whole), None
        if gd is None and not how and cat in ("PATH", "LFI") and (soft := _guarded(fn, base, "PATH~", seat if uline is None else uline, whole)):
            res["half"].append({"line": soft["line"], "text": soft.get("text", "")[:120]})
        if gd:
            res["sanitized"].append({"var": v, "line": gd["line"], "text": gd["text"], "names": [_OUTSIDE if cat == "SSRF" and _to_outside(fn, gd) else "조건 검사"]})
            if not (held := _later(fn, base, gd, uline)):
                continue                                     # 확인한 뒤에 새로 넣은 것이 있으면 그것만 본다
        if "." in v and not v.startswith("this.") and _safe_field(fn, base, v.split(".")[1].split("(")[0], cat) or key and "." not in v and all(_safe_field(fn, v, k, cat) for k in key.split("|")):
            res["sanitized"].append({"var": v, "line": fn["line"], "text": v, "names": ["필드 검증"]})
            continue
        asg0 = _stored(fn, v, base, key, cat)
        if asg0 and cat == "HEADER":
            asg0 = [a for a in asg0 if (a.get("key") or "").lower() not in _COOKIE_SIDE]
        if asg0 is not None and not asg0 and fn["assigns"].get(base):
            continue                                         # 이 칸에는 담은 것이 없다
        if held:
            asg0 = [a for a in asg0 or () if any(a["line"] == x["line"] and a["text"] == x["text"] for x in held)]
            if not asg0:
                continue
        elif _depth < 3 and _G is not None and fn.get("kind") != "file" and not v.startswith("this."):
            _from_inside(res, fn, base, cat, _depth, uline)
        asg = [a for a in asg0 if not a.get("dead")] if asg0 else asg0
        spot = v[len(base) + 1:].split(".")[0].split("(")[0].split("[")[0] if v != base else each.bare(key)
        cell = f"{base}.{spot}" if spot and (f"{base}.{spot}" in fn["assigns"] or any(a.get("key") == spot for a in fn["assigns"].get(base) or ())) else base
        read = uline is not None and "stay" in fn            # 갈래를 읽은 함수: 어느 대입이 여기까지 닿는지 적혀 있다
        came = not read or reach.given(fn, cell, uline)      # 담기 전부터 있던 값이 남아 있는가
        if asg and not v.startswith("this."):
            dk = (id(_G), fn["id"], v, key, cat in _SITES, uline, None if uctl is None else _ctl_key(uctl))
            hit = _DOM_CACHE.get(dk)
            if hit is None:
                hit = _alive(fn, asg, uline, uctl, spot)
                if not hit and not (came and _param_index(fn, base) is not None):          # 앞서 담은 것이 하나도 없다: 받은 인자 그대로다
                    hit = _dominating(asg, uline, uctl)
                _DOM_CACHE[dk] = hit
            asg = hit
        if asg0 and not asg and all(a.get("dead") for a in asg0):
            res["sanitized"].append({"var": v, "line": asg0[0]["line"], "text": asg0[0]["text"], "names": ["실행되지 않는 분기 (상수 조건)"]})
            continue
        if asg and all(a.get("guarded") for a in asg):
            res["sanitized"].append({"var": v, "line": asg[0]["line"], "text": asg[0]["text"], "names": ["허용 목록"]})
            continue
        if asg and cat in _SITES and v not in chopped:
            asg = _hosting(fn, v, asg, cat == "GOTO")
        if asg:
            # 마지막 대입이 sanitizer 를 거친 재대입이면 (p = basename(p)) 그 이전 값은 덮어쓴 것으로 본다
            last = max(asg, key=lambda a: a["line"])
            ids_l, srcs_l, san_l = _effective(fn, last, cat)
            lc = list(last.get("ctl") or [])
            # 그 재대입이 사용 위치로 가는 모든 경로에 있음. 사용 위치의 ctl 이 없다는 것은 '함수 최상위'라는 뜻이다 (조건 안이 아님) —
            # 전에는 None 을 '모름 → 지배한다' 로 읽어, if 안에서만 basename 을 거친 값도 살균된 것으로 처리했다 (Kubeshark CVE-2026-129235)
            dominates = list(uctl or [])[:len(lc)] == lc
            only_last = bool(san_l) and len(asg) > 1 and dominates and not read
            for a in ([last] if only_last else asg):
                cg = _collection_get(fn, a)
                if cg is not None:
                    # 컬렉션에서 꺼낸 값: 실제로 그 키/인덱스에 넣은 값만 따라간다
                    res["via"].append({"var": v, "line": a["line"], "text": a["text"]})
                    if not cg or cg.get("literal") or not (cg.get("idents") or cg.get("sources")):
                        res["sanitized"].append({"var": v, "line": a["line"], "text": a["text"], "names": ["컬렉션 상수 값"]})
                        continue
                    pa = {"idents": cg.get("idents") or [], "sources": cg.get("sources") or [], "text": cg.get("text") or "",
                          "calls": cg.get("calls") or [], "free": cg.get("free") or [], "free_src": cg.get("free_src"), "line": a["line"]}
                    ids, srcs, san = _effective(fn, pa, cat)
                    if san:
                        res["sanitized"].append({"var": v, "line": a["line"], "text": pa["text"], "names": [x["name"] for x in san]})
                    res["sources"].update(srcs)
                    work.extend((i, a["line"], tuple(a.get("ctl") or ()), "") for i in ids)
                    continue
                ids, srcs, san = _carried(fn, a, cat, v in chopped)
                if cat in _SITES:
                    chopped |= {i for i in ids if v in chopped or outgoing.chopped(i, a.get("text") or "")}
                res["cut"] |= _depth > 0 and _brings_more(fn, a, cat)
                if _depth < 2 and all(x["name"] in (HOST_SET, SITE_SET) for x in san):
                    # 연결된 프로젝트 함수/메서드가 외부 입력을 돌려주면 그 값도 출처 (wrapped.get_form_parameter(..) 같은 래퍼)
                    hs = _hosts(fn, a, cat)
                    for c in (a.get("calls") or [])[:6]:
                        callee, _rec = _callee_of(fn, c) if hs is None or any(c["name"] in h for h in hs) else (None, None)
                        if callee:
                            rs, _h = _return_sources(callee, cat, _depth)
                            _got_back(res, callee, cat, _depth)
                            if rs:
                                srcs = list(srcs) + [f"{c['name']}() 반환값 ← {x}" for x in sorted(rs)[:2]]
                if san:
                    res["sanitized"].append({"var": v, "line": a["line"], "text": a["text"],
                                             "names": [s["name"] for s in san]})
                res["via"].append({"var": v, "line": a["line"], "text": a["text"], "calls": a.get("calls")})
                res["sources"].update(srcs)
                loose.update({(i, a["line"]): h for i, h in _opened(a).items()})
                spot = a.get("at") or ({a["text"]: a["part"].split(".")[0]} if a.get("part") and a["part"][:1] != "?" else {})          # const { cmd } = o 는 o.cmd 다
                work.extend((i, a["line"], tuple(a.get("ctl") or ()), k) for i in ids for k in _slots(spot, i))
            if held:
                continue
            pi = _param_index(fn, base)
            all_san = all(_effective(fn, a, cat)[2] for a in asg)
            if pi is not None and any(a.get("handed") for a in asg):
                pass                                         # 콜백의 인자: 무엇을 받는지 위에서 따라갔다
            elif pi is not None and came and not (only_last or all_san) and not _safe_param(fn, fn["params"][pi], cat):
                res["params"].add(pi)
                _take(res, pi, (_param_slot(fn["params"][pi], v, base, key, fn["lang"]),))
            elif pi is None and (bd := _bound(fn, v if v.startswith("this.") else base)) and not (not came if read and not v.startswith("this.") else any(          # if (sort == null) sort = "id": 보낸 값이 있으면 그 값이 그대로 남는다
                    not a.get("acc") and (uline is None or a["line"] < uline) and list(uctl or ())[:len(a.get("ctl") or ())] == list(a.get("ctl") or ()) for a in asg0)):
                _from_bound(res, fn, v, bd, cat)
            elif pi is None and came:
                _left_there(res, fn, base, key, cat, _depth)
            continue
        if _left_there(res, fn, base, key, cat, _depth):
            continue
        pi = _param_index(fn, base)
        if pi is not None and v == base and _is_response(fn, pi):
            continue                                         # res.__("글") · res.encodeURL(…): 응답 객체에는 받은 값이 들어 있지 않다 (res.locals 는 따로 적힌다)
        if pi is not None:
            if _safe_param(fn, fn["params"][pi], cat):
                res["sanitized"].append({"var": v, "line": fn["line"], "text": f"{fn['params'][pi]}: "
                                         f"{(fn.get('param_types') or {}).get(fn['params'][pi])}", "names": ["타입 변환"]})
            else:
                res["params"].add(pi)
                _take(res, pi, (_param_slot(fn["params"][pi], v, base, key, fn["lang"]),))
        elif bd := _bound(fn, v if v.startswith("this.") else base):
            _from_bound(res, fn, v, bd, cat)
        elif _depth < 3 and (v.startswith("this.") or fn["lang"] == "csharp" and fn.get("kind") == "anon") and (enc := _this_of(fn)) is not None and (
                v.startswith("this.") or base in (enc.get("assigns") or {}) or base in (enc.get("params") or [])):
            _from_outer(res, fn, enc, v, key, cat, _depth)
        elif (v.startswith("this.") or (fn["lang"] in ("java", "kotlin", "csharp") and fn.get("cls") and (re.match(r"^[a-z_]\w*$", base) or fn["lang"] == "csharp")
                                          and base not in (fn.get("params") or []))) and _depth < 3 and _field_writes(fn, base if not v.startswith("this.") else v[5:].split(".")[0]):
            fname = base if not v.startswith("this.") else v[5:].split(".")[0]
            writes = _field_writes(fn, fname)
            lit_only = all(re.match(r"""^\s*(["'].*["']|-?\d+(\.\d+)?|null|None|true|false|"")\s*$""", a.get("text", "")) for _, a in writes)
            if lit_only:
                res["sanitized"].append({"var": v, "line": writes[0][1].get("line", 0), "text": writes[0][1].get("text", ""),
                                         "names": ["상수만 대입되는 필드"]})
            else:
                for wf, a in writes[:6]:
                    c2 = _put_in(wf, a, cat, _depth + 1)
                    res["sources"].update(c2["sources"])
                    res["sanitized"].extend(c2["sanitized"])
                    res["half"].extend(c2["half"])
                    if c2["params"] or c2["unknown"] or c2["fields"]:
                        res["fields"].add(v)
                res["via"].append({"var": v, "line": writes[0][1].get("line", 0), "text": f"(필드 {fname} 에 대입된 값)"})
        elif v.startswith("this."):
            res["fields"].add(v)
        elif v == base and _is_const(fn, base):
            res["shown"].add("this." + base)                 # var cmd = "ls": 밖에서 j.cmd = q 로 바꿀 수 있다
        elif base in NON_DATA or base.startswith("__") or _is_const(fn, base) or _is_module(fn, base) or                 (fn["lang"] in ("java", "kotlin") and (base in _JAVA_PKG_ROOTS or _java_pkg_token(fn, base))):
            continue
        elif v == base and fn["lang"] in ("java", "kotlin", "csharp") and _G is not None and fn.get("cls") and base in ((_G._class(fn["repo"], fn["cls"]) or {}).get("fields") or ()) and not _config_field(fn, base):
            res["shown" if fn["lang"] == "csharp" and base[:1].isupper() else "fields"].add("this." + base)
        elif fn["lang"] == "ruby" and v == base and _G is not None and fn.get("cls") and base in ((_G._class(fn["repo"], fn["cls"]) or {}).get("fields") or ()):
            work.append(("this." + base, uline, uctl, key))  # attr_reader :cmd → cmd 는 @cmd 다
        elif fn["lang"] == "ruby" and v == base and _G is not None and _G.by_name.get((fn["repo"], base)) and (fn.get("kind") != "anon" or not _of_outer(fn, base)):
            work.append(("()" + base, uline, uctl, ""))      # 루비는 괄호 없이 부른다: system(order_params[:cmd])
        elif not (base[:1].isupper()):
            enc = _enclosing(fn) if _depth < 3 else None
            if enc is not None and (base in (enc.get("assigns") or {}) or base in (enc.get("params") or [])):
                _from_outer(res, fn, enc, v, key, cat, _depth)
            elif _module_literal(fn, base):
                continue        # 파일 수준에서 리터럴로만 정해지는 이름 (const grepBin = '/usr/bin/grep'): 외부 값이 아니다
            elif _config_field(fn, base):
                continue        # @Value("${...}") / @ConfigurationProperties 로 주입된 설정값: 요청 입력이 아님
            elif _from_callback(res, fn, base, uline, cat, _depth):
                continue
            elif fn["lang"] in ("c", "cpp"):
                continue        # C/C++: 파라미터도 지역 대입도 아닌 이름(전역·매크로·정적 설정)은 근거가 없다 → 따라가지 않음
            else:
                res["unknown"].add(v)
    if res["sources"] and any(_static_route_src(fn, x) for x in res["sources"]):
        res["sources"] = {x for x in res["sources"] if not _static_route_src(fn, x)}
    return res


def _flow_text(fn: dict, cl: dict) -> str:
    parts = []
    if cl["sources"]:
        parts.append("외부입력 " + ", ".join(sorted(cl["sources"]))[:120])
    if cl["params"]:
        parts.append("파라미터 " + ", ".join(f"{fn['params'][i]}(#{i})" for i in sorted(cl["params"])
                                           if i < len(fn["params"])))
    if cl["fields"]:
        parts.append("필드 " + ", ".join(sorted(cl["fields"]))[:80])
    if cl["unknown"] and not (cl["params"] or cl["sources"]):
        parts.append("출처 미확인 " + ", ".join(sorted(cl["unknown"]))[:80])
    if cl["via"]:
        parts.append("경유: " + " ← ".join(f"{v['var']}(L{v['line']})" for v in cl["via"][:4]))
    if cl.get("sanitized"):
        parts.append("sanitizer: " + ", ".join(f"{'/'.join(s['names'])}(L{s['line']})" for s in cl["sanitized"][:3]))
    return " / ".join(parts)


def _picks_path(res: dict, funcs: dict) -> bool:
    """이름이 경로인 값을 보낸 쪽이 정하는가: 도구의 인자 path · req.query.endpoint. 받은 요청의 주소(req.path)를 그대로 넘기는 중계는 세지 않는다"""
    st = next((st for st in reversed(res["paths"][0]["steps"]) if st.get("flow")), None) if res.get("paths") and res["verdict"] not in ("NO_CALLER", "LIMIT", "CLIENT_SIDE", "SANITIZED") else None
    if st is None:
        return False
    said, asg, names = st["flow"].split(" / "), (funcs.get(st.get("fid")) or {}).get("assigns") or {}, []
    srcs = [x for p in said if p.startswith("외부입력 ") for x in p[5:].split(", ") if not outgoing._asked_path(x)]
    for p in said:
        if p.startswith("파라미터 "):
            names += [x.split("(#")[0] for x in p[5:].split(", ")]
        elif p.startswith("경유: ") and srcs:                # const { path } = req.query · p = request.args.get("path")
            for v in (x.split("(L")[0] for x in p[4:].split(" ← ")):
                for t in (a.get("text") or "" for a in asg.get(v) or () if a.get("sources")):
                    if not any(c in t for c in "+`%{") and any(t.startswith(s) for s in srcs):
                        names += [v, *(w for s in srcs for w in _next_word(t, s))]
    names += srcs + [w for s in srcs for w in _next_word(st.get("code") or "", s)]
    return any(x.strip("$*& ").rsplit(".", 1)[-1].lower().replace("_", "") in _PATH_NAMES for x in names)


def _next_word(text: str, src: str) -> list:
    """글에서 이 입력 바로 뒤에 적은 이름: req.query.path · request.args.get("path") · $_GET['path'] → ["path"]"""
    out, i = [], text.find(src)
    while i >= 0:
        words, buf = [], ""
        for c in text[i + len(src):i + len(src) + 60] + " ":
            if c.isalnum() or c == "_":
                buf += c
            else:
                words += [buf] if buf else []
                buf = ""
                if c not in ".[]()'\"?!" or words and words[-1].lower() not in ("get", "getfirst", "getlist", "fetch", "value"):
                    break
        out += words[-1:]
        i = text.find(src, i + 1)
    return out


def _glued(text: str) -> bool:
    """글과 값을 이어 붙이는 식인가: ` -u${user}` · "SELECT " + x · fmt.Sprintf("…%s", x) · path.join(dir, name). 값을 담기만 하는 것({"user": u} · o["user"])은 아니다"""
    t = (text or "").strip()
    low = t.lower()
    if any(w in low for w in ("join(", "resolve(", "paths.get(", "new file(")):
        return True
    if t[:1] in "{[" or not any(q in t for q in "\"'`"):
        return False
    for a, b in (('["', '"]'), ("['", "']"), ('("', '")'), ("('", "')")):      # o["user"] · o.get("user") 는 꺼내는 것이다
        while a in t and b in t[t.index(a):]:
            i = t.index(a)
            t = t[:i] + t[t.index(b, i) + 2:]
    return any(q in t for q in "\"'`") and any(w in t for w in ("+", "{", "%", "$", " . ", "format(", "rintf(", "oncat("))


def _joined_at(f: dict, idx) -> dict | None:
    """받은 값(idx 번째 파라미터)이 이 함수 안에서 글과 처음 이어 붙는 대입"""
    asg, names = f.get("assigns") or {}, set()

    def has(a):
        return any(r and (r in names or _param_index(f, r) in idx) for r in map(_root, a.get("idents") or ()))
    for _ in range(4):
        new = {k for k, lst in asg.items() if k not in names and any(has(a) for a in lst)}
        if not new:
            break
        names |= new
    rows = [a for lst in asg.values() for a in lst if not a.get("dead") and a.get("line") and has(a) and _glued(a.get("text"))]
    return min(rows, key=lambda a: a["line"]) if rows else None


def _composers(fn: dict, calls, cat: str) -> list[dict]:
    """넘긴 값을 글로 엮어 돌려준 도우미 함수들: exec(buildDump(options)). 잘못 이어 붙이는 자리는 부른 곳이 아니라 그 함수 안에 있다"""
    out, seen = [], set()
    for c in calls:
        fid, rec = _callee_of(fn, c)
        f = _G.funcs.get(fid) if fid and fid not in seen else None
        if f is None or fid == fn["id"]:
            continue
        seen.add(fid)
        flow = _ret_flow(fid, cat)
        idx = {i for i in (flow[0] if flow else ()) if any(not a.get("literal") for a in _flowing_args(f, [i], rec["args"]))}      # 고정된 글을 넘긴 자리는 뺀다
        at = _joined_at(f, idx) if idx else None
        if at:
            ls = _G._file_lines(f["repo"], f["file"])
            out.append({"kind": "made", "fid": fid, "repo": f["repo"], "file": f["file"], "line": at["line"], "confidence": "high",
                        "code": ls[at["line"] - 1].strip()[:200] if at["line"] <= len(ls) else at["text"], "label": f["name"],
                        "flow": "받은 값 " + ", ".join(f["params"][i][:60] for i in sorted(idx) if i < len(f["params"])) + " 을(를) 여기서 이어 붙여 돌려준다"})
            if len(out) == 4:                                 # 갈래마다 다른 도우미 (MySQL · PostgreSQL · MongoDB …)
                break
    return out


def _spots(args: list) -> dict:
    """여러 식을 함께 볼 때 이름마다 꺼내는 칸들. 통째로 쓰는 식이 하나라도 있으면 통째로 본다"""
    out: dict = {}
    for a in args:
        for i in a.get("idents") or ():
            out.setdefault(i, []).extend(_slots(a.get("at"), i))
    return {i: "" if "" in ks else "|".join(dict.fromkeys(ks)) for i, ks in out.items()}


def _args_closure(fn: dict, args: list[dict], cat: str, line: int, depth: int = 0) -> dict:
    ids, srcs, sans = [], [], []
    for a in args:
        i, s, san = _carried(fn, a, cat, line=line)
        ids += i
        srcs += s
        sans += san
    cl = closure(fn, ids, srcs, cat, _depth=depth, use_line=line, at=_spots(args), raw={k: h for a in args for k, h in _opened(a).items()})
    for s in sans:
        cl["sanitized"].append({"var": "(인자)", "line": line, "text": s["text"], "names": [s["name"]]})
    cl["calls"] = [c for a in args for c in a.get("calls") or ()]
    return cl


class Tracer:
    def __init__(self, g: Graph):
        global _G
        _CONST_RET.clear()
        _RET_FLOW.clear()
        _RET_MORE.clear()
        _RET_ONLY.clear()
        _RET_SRC.clear()
        _RET_LEFT.clear()
        _NOW[0] = None
        _ENC_CACHE.clear()
        _DOM_CACHE.clear()
        _LEFT_CACHE.clear()
        _CALLEE_IDX.clear()
        _PKG_CACHE.clear()
        self.g, self.made, self.carried = g, Made(g), Carried(g)
        self.bodies, self._page_kind, self._flat = Bodies(g), None, False
        self.idle_callers = []
        _G = g
        S.QUOTE_FNS = self._quote_fns(g)
        if S.QUOTE_FNS:                      # 그 함수 자신의 `…->prepare($p)` 는 SQL 실행이 아니라 따옴표 처리다
            own = {f["id"] for f in g.funcs.values() if f["lang"] == "php" and not f.get("cls") and f["name"] in S.QUOTE_FNS}
            g.dropped += [g._drop_rec(s, "sink", "본문이 드라이버의 quote() 호출뿐인 함수 (SQL 실행이 아님)") for s in g.sinks
                          if s["fid"] in own and s["cat"] == "SQLI"]
            g.sinks = [s for s in g.sinks if not (s["fid"] in own and s["cat"] == "SQLI")]

    @staticmethod
    def _quote_fns(g) -> set:
        """인자를 따옴표로 감싸는 드라이버 함수(PDO::quote)에 그대로 넘겨 돌려주기만 하는 PHP 전역 함수 이름.
        같은 이름의 전역 함수가 여럿이면 모두 그래야 인정한다. 중간에 메서드를 한 번 거치는 것(최대 2단계)까지 따라간다."""
        def inner_call(fid: str):
            fn = g.funcs[fid]
            rets = (fn.get("assigns") or {}).get("<return>", [])
            if fn["lang"] != "php" or not fn.get("params") or len(rets) != 1 or len(fn["assigns"]) != 1:
                return None
            t = " ".join((rets[0].get("text") or "").split())
            p = "$" + fn["params"][0].lstrip("$&")
            for arg in ("(string) " + p, "(string)" + p, p):
                if t.endswith("(" + arg + ")"):
                    head = t[:-len(arg) - 2]
                    k = head.rfind("->")
                    name = head[k + 2:] if k >= 0 else ""
                    return name if name.isidentifier() and "$" not in head[:k].replace("$this", "") else None
            return None

        def quotes(fid: str, depth: int) -> bool:
            name = inner_call(fid)
            if name == "quote":
                return True
            if not name or depth >= 2:
                return False
            to = [u for u in g.by_name.get((g.funcs[fid]["repo"], name), []) if g.funcs[u].get("cls") and u != fid]
            return bool(to) and all(quotes(u, depth + 1) for u in to)

        cand: dict = {}
        for fid, fn in g.funcs.items():
            if fn["lang"] == "php" and not fn.get("cls") and fn.get("kind") != "file" and fn["name"].isidentifier():
                cand.setdefault(fn["name"], []).append(fid)
        return {n for n, ids in cand.items() if all(quotes(i, 0) for i in ids)}

    def _fn_label(self, fid: str) -> str:
        fn = self.g.funcs.get(fid)
        if not fn:
            return fid
        return f"{fn['cls'] + '.' if fn['cls'] else ''}{fn['name']}"

    def _auth(self, fid: str) -> dict:
        return self.g.auth.get(fid) or {"status": "UNKNOWN", "decisive": None, "evidence": []}

    def _by_hook(self, fid: str, path: list) -> int:
        """perform_create 는 만드는 요청에서만 돈다: 기본 동작 하나에 걸린 여러 주소 가운데 그 메서드의 것 (없으면 대표 주소)"""
        code = (path[-1].get("code") or "") if path and path[-1].get("kind") == "call" else ""
        want = _HOOK_VERBS.get(code) or (("POST", "PUT", "PATCH") if code.startswith("validate") and code.endswith("(...)") else ())
        e = self.g.entries[fid]
        return next((i for i, a in enumerate(e.get("alts") or ()) if a["method"] in want), -1) if want and e["method"] not in want else -1

    def _entry_terminal(self, fid: str, alt: int = -1) -> tuple[str, list[dict]]:
        """alt: 대표 주소가 아니라 이 함수를 등록한 다른 주소"""
        e = self.g.entries[fid]
        ex = self.g.exposure.get(fid, {"status": "INTERNAL", "matches": []})
        au = self._auth(fid)
        if alt >= 0:
            e, au = e["alts"][alt], e["alts"][alt].get("judged") or au
        ad = au.get("decisive") or {}
        steps = [{"kind": "entry", "fid": fid, "repo": e["repo"], "file": e["file"], "line": e["line"],
                  "code": e["code"], "confidence": e["confidence"],
                  "label": f"{e['method']} {e['path']}",
                  "detail": f"{e['framework']} 진입점" + (f" / {e['note']}" if e["note"] else ""),
                  "auth": au["status"], "auth_sub": au.get("sub"), "auth_detail": ad.get("detail", ""),
                  "auth_evidence": au.get("evidence", [])}]
        status = ex["status"]
        if status == "EXTERNAL" and not ex.get("matches"):
            # 모바일(딥링크/Intent/WebView 메시지): 라우팅 설정 없이 외부(다른 앱/웹 페이지)에서 직접 들어옴
            steps.append({"kind": "internet", "label": "외부 앱/웹 (딥링크·Intent·URL 스킴)" if e["framework"] in ("android", "ios")
                          else "외부 (Internet)"})
        elif status == "EXTERNAL":
            m = ex["matches"][0]
            r = m["route"]
            steps.append({"kind": "route", "repo": r["repo"], "file": r["file"], "line": 0,
                          "code": f"{r['kind']}: {r['path']} → {r['target']}", "confidence": "high",
                          "label": f"{r['kind']} {r['path']}",
                          "detail": " / ".join(x for x in [f"백엔드 prefix {m['backend_prefix']}", m["transform"],
                                                           m["via"], f"필터: {r.get('filters')}" if r.get("filters")
                                                           else ""] if x),
                          "alternatives": [f"{x['route']['kind']} {x['route']['path']} ({x['route']['repo']})"
                                           for x in ex["matches"][1:]]})
            steps.append({"kind": "internet", "label": "외부 (Internet)"})
        elif status == "FRONTEND_CALLED":
            fe = ex["frontend_callers"][0]
            steps.append({"kind": "frontend", "fid": fe["src"], "repo": fe["repo"], "file": fe["file"],
                          "line": fe["line"], "code": fe["code"], "confidence": fe["confidence"],
                          "label": "프론트엔드 호출 " + self._fn_label(fe["src"]), "detail": fe["reason"]})
            steps.append({"kind": "internet", "label": "브라우저 (외부)"})
        elif status == "DIRECT_FILE":
            steps.append({"kind": "internet", "label": "외부 (웹서버 직접 접근 추정)"})
            return "DIRECT_FILE", steps
        if status == "UNKNOWN":
            return "EXPOSURE_UNKNOWN", steps
        if status in ("INTERNAL", "NOT_ROUTED"):
            return ("NOT_ROUTED" if status == "NOT_ROUTED" else "INTERNAL_ENTRY"), steps
        return status, steps

    def trace(self, start_fid: str, first_step: dict, idents: list[str], sources: list[str],
              cat: str = "", params: set | None = None, pre_sanitized: list | None = None, given: list | None = None, at: dict | None = None,
              raw: dict | None = None) -> dict | None:
        """given = sink 인자에 적힌 호출들: run(buildDump(o)). raw = 인자 안에서 풀어 쓰는 이름 (_opened)"""
        g = self.g
        fn = g.funcs[start_fid]
        if params is not None:
            cl = _empty()
            cl["params"] = set(params)
            cl["sources"] = set(sources)
        else:
            cl = closure(fn, idents, sources, cat, use_line=first_step.get("line"), use_ctl=first_step.get("ctl"), at=at, raw=raw)
        cl["sanitized"] = (pre_sanitized or []) + cl["sanitized"]
        if not _has(cl) and cl["shown"] and self._put_outside(fn, cl["shown"], cat):
            cl["fields"] = cl["shown"]
        terminals, pruned = [], []
        if not _has(cl):
            if cl["sanitized"]:
                s0 = cl["sanitized"][0]
                return self._finalize([{"verdict": "SANITIZED", "confidence": "high", "source": False, "steps": [
                    {**first_step, "flow": _flow_text(fn, cl)},
                    {"kind": "sanitizer", "repo": fn["repo"], "file": fn["file"], "line": s0["line"],
                     "code": s0["text"], "label": "sanitizer " + "/".join(s0["names"]), "confidence": "high",
                     "detail": f"'{s0['var']}' 값이 {'/'.join(s0['names'])} 를 거침 ({cat} 기준 안전 처리)"}]}], [], 1)
            return None
        first_step = {**first_step, "flow": _flow_text(fn, cl), "by": self._calls_in(cl, given), **({"half": cl["half"][0]} if cl["half"] else {})}
        q = deque()

        def push(fid, ncl, path, conf, src_hit, only=()):
            # 한 겹 대입(out[k] = v)은 잇지 않는다: 도구 분배 함수 하나로 모두 걸려 검토만 늘었다
            if not (ncl["sources"] or src_hit) and not self._flat:
                for oid in sorted(ncl["outer"]):          # 화살표 함수가 잡아 쓴 바깥 함수의 인자: 그 함수에서부터 이어 간다
                    ofn = g.funcs[oid]
                    names = ", ".join(ofn["params"][i] for i in sorted(ncl["outer"][oid]) if i < len(ofn["params"]))
                    inner = g.funcs[fid]
                    wraps = ofn["file"] == inner["file"] and ofn["line"] <= inner["line"] <= inner.get("end_line", inner["line"]) <= ofn.get("end_line", 0)
                    q.append((oid, "taint", frozenset(ncl["outer"][oid]), path + [{
                        "kind": "closure" if wraps else "held", "fid": oid, "repo": ofn["repo"], "file": ofn["file"], "line": ofn["line"], "code": "",
                        "confidence": "high", "label": self._fn_label(oid), "flow": f"안쪽 함수가 바깥 함수의 인자를 그대로 씀: {names}" if wraps else f"이 함수가 받은 값을 담아 두고 앞의 함수가 꺼내 씀: {names}"}],
                        conf, False, _pins(ncl, oid), only))
            if ncl["sources"] or src_hit:
                q.append((fid, "reach", frozenset(), path, conf, True, (), only))
            elif ncl["params"]:
                q.append((fid, "taint", frozenset(ncl["params"]), path, conf, False, _pins(ncl), only))
            elif ncl["fields"] or ncl["unknown"]:
                home = ncl.get("home") or fid
                while ncl["fields"] and g.funcs[home].get("kind") == "anon" and (up := _this_of(g.funcs[home])) is not None:
                    home = up["id"]                          # 콜백 안의 필드는 바깥 메서드가 속한 객체의 것이다
                made = self._makers(home, ncl["fields"], cat) if ncl["fields"] and not ncl["unknown"] else frozenset()
                if made and home != fid:
                    f, fid = g.funcs[home], home
                    path = path + [{"kind": "closure", "fid": home, "repo": f["repo"], "file": f["file"], "line": f["line"], "code": "", "confidence": "high", "label": self._fn_label(home),
                                    "flow": f"안쪽 함수가 이 객체에 담긴 값을 씀: {', '.join(sorted(ncl['fields']))[:80]}"}]
                q.append((fid, "made" if made else "reach", made, path, _min_conf(conf, "low"), False, (), only))
            else:
                q.append((fid, "reach", frozenset(), path, conf, False, (), only))

        push(start_fid, cl, [first_step], "high", False)
        seen = set()
        states = 0
        while q and len(terminals) < MAX_TERMINALS:
            fid, mode, idx, path, conf, src_hit, pins, only = q.popleft()          # only: 콜백을 넘긴 바로 그 호출로만 거슬러 올라간다 (callbacks.py)
            # 출처를 모르는 채 지나간 함수라도, 보낸 값이 확인된 길은 다시 본다: run(name); run(req.query.cmd)
            if any((fid, mode, idx, p, s, o) in seen for p in {pins, ()} for s in {src_hit, True} for o in {only, ()}):
                continue
            seen.add((fid, mode, idx, pins, src_hit, only))
            states += 1
            if states > MAX_STATES or len(path) > MAX_DEPTH:
                terminals.append({"verdict": "LIMIT", "steps": path, "confidence": conf, "source": src_hit})
                continue
            cur = g.funcs[fid]
            ours = self.carried.told(fid, idx, pins, path, "" if fid in g.entries else (g.before.get(fid) or {}).get("eid", "")) if mode == "taint" and not src_hit and (fid in g.entries or fid in g.before) else ""
            if fid in g.entries:
                verdict, tsteps = self._entry_terminal(fid, self._by_hook(fid, path))
                if ours:
                    tsteps[0] = {**tsteps[0], "ours": ours}
                terminals.append({"verdict": verdict, "steps": path + tsteps,
                                  "confidence": min([conf] + [s.get("confidence", "high") for s in tsteps],
                                                    key=lambda c: CONF_RANK.get(c, 3)),
                                  "source": not ours and (src_hit or mode == "taint" or bool(idx) and mode != "made"),
                                  "auth": tsteps[0].get("auth", "UNKNOWN"), "auth_sub": tsteps[0].get("auth_sub")})
                if verdict in ("EXTERNAL", "FRONTEND_CALLED", "DIRECT_FILE"):
                    continue
                callers = [e for e in g.rev.get(fid, []) if e["type"] in ("http", "event")]
                path = path + [tsteps[0]]
            else:
                callers = g.rev.get(fid, []) + self.made.callers(fid)
                if only and (via := [e for e in callers if e.get("call_idx") == only[0]]):
                    callers, only = via, only[1:]
                elif (told := _handed().callers(fid)) and (mode == "taint" or cur.get("kind") != "anon"):
                    callers = [e for e in callers if e.get("how") != "inline"] + told
                elif mode == "taint" and cur.get("kind") == "anon" and any(e.get("how") != "inline" for e in callers):          # 변수에 담아 부르기만 하는 함수: 적은 줄에서 부르는 것이 아니다
                    callers = [e for e in callers if e.get("how") != "inline" or not g.calls[e["call_idx"]].get("idle")]
                if (ahead := g.before.get(fid)) and ahead["eid"] in g.entries and not (mode == "taint" and idx and idx <= ahead["own"]):          # next 는 틀이 넣어 준다
                    verdict, tsteps = self._entry_terminal(ahead["eid"], ahead["alt"])
                    if ahead["pre"] and tsteps[0]["auth"] in ("REQUIRED", "LIKELY"):
                        tsteps[0] = {**tsteps[0], "auth": "PUBLIC", "auth_sub": None, "auth_detail": "로그인을 확인하는 함수 안이라 로그인하지 않은 요청도 여기까지 온다"}
                    if ours:
                        tsteps[0] = {**tsteps[0], "ours": ours}
                    if ahead["path"]:
                        tsteps[0] = {**tsteps[0], "label": f"ANY {ahead['path']}", "file": ahead["file"], "line": ahead["line"], "code": ahead["code"], "auth": "UNKNOWN", "auth_sub": None, "auth_detail": ""}
                    many = f" — 이 주소를 비롯해 {ahead['n']}곳" if ahead["n"] > 1 else "" if ahead["sure"] or ahead["path"] else " — 걸리는 주소를 다 알 수 없어 보기로 든 주소입니다"
                    terminals.append({"verdict": verdict, "confidence": _min_conf(conf, "high" if ahead["sure"] else "medium"), "source": not ours and (src_hit or mode == "taint" or bool(idx) and mode != "made"),
                                      "auth": tsteps[0].get("auth", "UNKNOWN"), "auth_sub": tsteps[0].get("auth_sub"), "steps": path + [{
                                          "kind": "before", "hook": fid, "eid": ahead["eid"], "repo": ahead["repo"], "file": ahead["file"], "line": ahead["line"], "code": ahead["code"], "confidence": "high" if ahead["sure"] else "medium",
                                          "label": ahead["why"], "detail": f"부르는 줄은 저장소에 없고 틀이 부른다{many}"}] + tsteps})
                    if all(e["type"] == "call" and g.funcs[e["src"]]["kind"] == "file" for e in callers if e["src"] in g.funcs):
                        continue                         # 걸어 둔 파일이 부르는 쪽으로 적혀 있을 뿐이다
            if mode == "taint" and cur.get("kind") == "anon" and (self._LOCAL_LIST.search(cur.get("name", "")) or
                                                                 self._local_list_callback(cur)):
                continue                         # fs.readdirSync(__dirname).forEach(f => ...) : 로컬 파일 목록 (외부 값 아님)
            if len(callers) > MAX_TERMINALS:                 # 시험이 부르는 곳이 많으면 서비스가 부르는 곳까지 못 갈 수 있다
                callers = sorted(callers, key=lambda e: is_test_code((g.funcs.get(e["src"]) or cur)["file"]))
            if not callers:
                if fid not in g.entries:
                    terminals.append({"verdict": "NO_CALLER", "steps": path + [{
                        "kind": "stop", "label": "호출자 없음", "repo": cur["repo"], "file": cur["file"],
                        "line": cur["line"],
                        "detail": "정적으로 찾은 호출자가 없음: 미사용 코드, 리플렉션/DI/이벤트로 호출, 마이그레이션 중 "
                                  "끊긴 연결, 또는 아직 지원하지 않는 프레임워크의 진입점일 수 있음"}],
                                      "confidence": conf, "source": src_hit})
                continue
            if len(callers) > 60:
                def _prio(e):
                    if e["src"] in g.entries or e["type"] in ("http", "event"):
                        return 0
                    c = g.calls[e["call_idx"]] if e.get("call_idx") is not None else None
                    if c is None or any(not a["literal"] for a in c["args"]):
                        return 1
                    return 2
                callers = sorted(callers, key=_prio)
                if len(callers) > 400:
                    terminals.append({"verdict": "LIMIT", "confidence": _min_conf(conf, "low"), "source": src_hit,
                                      "steps": path + [{"kind": "stop", "label": f"호출자 {len(callers)}개 중 400개만 확인",
                                                        "repo": cur["repo"], "file": cur["file"], "line": cur["line"],
                                                        "detail": "호출하는 곳이 너무 많아 일부만 추적함 (외부 값을 넘기는 호출부 우선)"}]})
                    callers = callers[:400]
            for e in callers:
                caller = g.funcs.get(e["src"])
                if caller is None:
                    continue
                new_conf = _min_conf(conf, e.get("confidence", "medium"))
                if self._page_kind and fid == self._page_kind[0] and self.bodies.handed(cur, self._page_kind[1], e) is True:
                    pruned.append({"fid": e["src"], "file": e["file"], "line": e["line"], "code": e["code"], "why": "HTML 이 아닌 형식으로 보내는 호출"})
                    continue
                if mode == "made" and (got := self._made_with(cur, caller, e, idx, cat)) is not None:
                    if not _has(got):
                        pruned.append({"fid": e["src"], "file": e["file"], "line": e["line"], "code": e["code"], "why": "객체를 만들 때 상수만 넣음"})
                        continue
                    push(e["src"], got, path + [{"kind": e["type"], "fid": e["src"], "repo": caller["repo"], "file": e["file"], "line": e["line"], "code": e["code"], "confidence": e.get("confidence", "medium"),
                                                 "label": self._fn_label(e["src"]), "reason": e.get("reason", ""), "flow": _flow_text(caller, got) + f" — {cur['cls']} 객체를 만들 때 넣은 값"}],
                         e.get("confidence", "medium"), False)
                    continue
                if mode in ("reach", "made"):
                    ncl = _empty()
                    flow = "도달성만 추적 (값 흐름은 이미 확인됨)" if src_hit else "도달성만 추적"
                    if mode == "made" and (given := self._given_object(cur, caller, e, cat)):
                        q.append((e["src"], "reach", frozenset(), path + [{
                            "kind": e["type"], "fid": e["src"], "repo": caller["repo"], "file": e["file"], "line": e["line"], "code": e["code"],
                            "confidence": e.get("confidence", "medium"), "label": self._fn_label(e["src"]), "reason": e.get("reason", ""), "flow": given}],
                            e.get("confidence", "medium"), True, (), only))
                        continue
                else:
                    call = g.calls[e["call_idx"]] if e.get("call_idx") is not None else None
                    if e.get("skip"):                        # cb.call(this, x)
                        call = {**call, "args": call["args"][e["skip"]:]}
                    if call is None and e.get("how") == "framework":          # 틀이 부르며 넣어 준다: perform_create(serializer) · validate_name(value) 은 보낸 값, get_queryset 의 것은 아니다
                        ncl = _empty()
                        if given := [p for i in sorted(idx) if (p := str(cur["params"][i]) if i < len(cur["params"]) else "") and p.lower() not in _OWN_ARGS]:
                            ncl["sources"] = {f"{given[0]} (요청의 값을 틀이 넣어 준다)"}
                    elif e.get("all_params") or call is None:
                        ncl = _empty()
                        ncl["params"] = set(range(len(caller["params"])))
                        if not ncl["params"]:
                            ncl["unknown"] = {"?"}
                    else:
                        args, spots, fixed = [], dict(pins), False
                        if e["type"] in ("http", "event") or e.get("args_all"):
                            args = call["args"]
                        elif e.get("mybatis_args_from"):
                            args = call["args"][e["mybatis_args_from"]:]
                        else:
                            for i in idx:
                                pname = cur["params"][i] if i < len(cur["params"]) else None
                                named = [a for a in call["args"] if a.get("name") and a.get("name") == pname]
                                if not named and (cur.get("param_types") or {}).get(pname) == "**":          # def run(**opts): run(cmd=q, note="x")
                                    rest = [a for a in call["args"] if a.get("name") and a["name"] not in cur["params"]]
                                    named = [a for a in rest if a["name"] in spots.get(i, "").split("|")] if spots.get(i) and rest else rest
                                    fixed |= bool(rest) and not named
                                    args += named
                                    continue
                                if not named and i < len(call["args"]) and not call["args"][i].get("name"):
                                    named = [call["args"][i]]
                                kept = [x for a in named for x in _narrow(a, spots.get(i))]
                                fixed |= bool(named) and not kept
                                args += kept
                        if not args and fixed:
                            pruned.append({"fid": e["src"], "file": e["file"], "line": e["line"], "code": e["code"], "why": "쓰는 칸에는 고정값만 넘긴다"})
                            continue
                        if not args:
                            ncl = _empty()
                            ncl["unknown"] = {"?"}
                        elif all(a["literal"] for a in args):
                            pruned.append({"fid": e["src"], "file": e["file"], "line": e["line"], "code": e["code"],
                                           "why": "상수만 전달"})
                            continue
                        else:
                            ncl = _args_closure(caller, args, cat, e["line"])
                    flow = _flow_text(caller, ncl)
                    if not _has(ncl):
                        if ncl["sanitized"]:
                            s0 = ncl["sanitized"][0]
                            terminals.append({"verdict": "SANITIZED", "confidence": new_conf, "source": False,
                                              "steps": path + [{
                                                  "kind": e["type"], "fid": e["src"], "repo": caller["repo"],
                                                  "file": e["file"], "line": e["line"], "code": e["code"],
                                                  "confidence": e.get("confidence", "medium"),
                                                  "label": self._fn_label(e["src"]), "reason": e.get("reason", ""),
                                                  "flow": flow}, {
                                                  "kind": "sanitizer", "repo": caller["repo"], "file": caller["file"],
                                                  "line": s0["line"], "code": s0["text"], "confidence": "high",
                                                  "label": "sanitizer " + "/".join(s0["names"]),
                                                  "detail": f"'{s0['var']}' 값이 {'/'.join(s0['names'])} 를 거침"}]})
                        else:
                            pruned.append({"fid": e["src"], "file": e["file"], "line": e["line"], "code": e["code"],
                                           "why": "상수/지역 상수만 전달"})
                        continue
                step = {"kind": e["type"], "fid": e["src"], "repo": caller["repo"], "file": e["file"],
                        "line": e["line"], "code": e["code"], "confidence": e.get("confidence", "medium"),
                        "label": self._fn_label(e["src"]), "reason": e.get("reason", ""), "flow": flow}
                if mode in ("taint", "made") and ncl["half"]:
                    step["half"] = ncl["half"][0]
                if mode in ("taint", "made"):
                    step["by"] = self._calls_in(ncl, ncl.get("calls"))
                if mode in ("reach", "made"):
                    q.append((e["src"], "reach", frozenset(), path + [step], new_conf, src_hit, (), (*e.get("only", ()), *only)))
                else:
                    push(e["src"], ncl, path + [step], new_conf, False, (*e.get("only", ()), *only))
        return self._finalize(self._served(terminals), pruned, states, cat)

    @staticmethod
    def _served(terminals: list) -> list:
        """서비스가 부르는 길이 모두 확인을 거쳤으면 그 길들만. 시험이나 예제가 확인 없이 바로 부르는 것은 서비스의 일이 아니다. 서비스의 길에서 값이 어디서 왔는지 못 찾았으면 그대로 둔다.
        시험이 바로 부르는 그 함수를 서비스의 길도 지나가야 한다. 시험만 부르는 공개 함수라면 그 인자는 쓰는 쪽이 정한다"""
        mine, near = [], set()
        for t in terminals:
            i = next((k for k, st in enumerate(t["steps"][1:], 1) if (f := st.get("file")) and (is_test_code(f) or unshipped(f))), 0)
            if i:
                near.add(t["steps"][i - 1].get("fid"))
            else:
                mine.append(t)
        if not near or not mine or len(terminals) >= MAX_TERMINALS or max(VERDICT_RANK[t["verdict"]] for t in mine) != VERDICT_RANK["SANITIZED"]:
            return terminals                             # 다 보지 못하고 멈췄으면 모두 거쳤다고 말할 수 없다
        return mine if near <= {st.get("fid") for t in mine for st in t["steps"]} else terminals

    @staticmethod
    def _calls_in(cl: dict, more) -> list:
        """값이 지나온 식에 들어 있는 호출들. 어떤 함수가 값을 엮었는지는 경로를 고른 뒤에 본다"""
        return [*(more or ()), *(c for v in cl["via"] for c in v.get("calls") or ())][:24]

    def _with_composers(self, steps: list, cat: str) -> list:
        out, seen = [], {st.get("fid") for st in steps}
        for st in steps:
            by = st.get("by")
            out.append({k: v for k, v in st.items() if k != "by"} if "by" in st else st)
            for x in _composers(self.g.funcs[st["fid"]], by, cat) if by else ():
                if x["fid"] not in seen:
                    seen.add(x["fid"])
                    out.append(x)
        return out

    def _makers(self, fid: str, fields: set, cat: str) -> frozenset:
        """이 필드들에 값을 담는 자리들: (함수, 받는 자리) — def __init__(self, base): self.base = base · setBase(base), 그리고 밖에서 바로 담을 수 있는 필드의 이름"""
        fn, got = self.g.funcs[fid], set()
        for x in fields:
            name = x.removeprefix("this.").split(".")[0]
            got.add(name)
            for wf, a in _field_writes(fn, name):
                c2 = _put_in(wf, a, cat)
                if wf.get("cls") != fn.get("cls") or c2["sources"] or c2["fields"] or c2["unknown"]:
                    return frozenset()
                got |= {(wf["id"], pi) for pi in c2["params"]}
        return frozenset(got)

    def _put_outside(self, fn: dict, fields: set, cat: str) -> bool:
        """new Job { Cmd = q }.Run(): 부르는 쪽이 보낸 값을 이 속성에 담는 곳이 있는가"""
        made = self._makers(fn["id"], fields, cat)
        for e in self.g.rev.get(fn["id"], [])[:200] if made else ():
            who = self.g.funcs.get(e["src"])
            if who is not None and (got := self._made_with(fn, who, e, made, cat)) is not None and _has(got):
                return True
        return False

    def _made_with(self, cur: dict, caller: dict, e: dict, idx, cat: str) -> dict | None:
        """메서드를 부른 객체에 넣어 둔 값의 출처: Client(request.args["base"]).item(3) · j.setCmd(q); j.run() · j.cmd = q. 무엇을 넣었는지 모르면 None"""
        g, call = self.g, self.g.calls[e["call_idx"]] if e.get("call_idx") is not None else {}

        def born(fn: dict, cid) -> dict | None:
            i = g.resolver.cid_index.get((fn["repo"], fn["file"], cid)) if cid else None
            c = g.calls[i] if i is not None else {}
            return c if c.get("name", "").split(".")[-1].split("\\")[-1] == cur.get("cls") else None

        name, where = (call.get("recv") or "").lstrip("$&*"), []
        if call.get("recv_cid"):
            where = [(caller, born(caller, call["recv_cid"]))]
        elif name.isidentifier() and name not in ("this", "self"):
            where = [(caller, born(caller, a.get("from_cid"))) for a in (caller.get("assigns") or {}).get(name) or ()]
        put, args, made = [], [], [x for x in idx if isinstance(x, tuple)]
        if name.isidentifier() and name not in ("this", "self"):
            asg = caller.get("assigns") or {}
            for f in (x for x in idx if isinstance(x, str)):
                put += [a for k in (f"{name}.{f}", f"{name}->{f}") for a in asg.get(k) or () if a["line"] <= e["line"]]                          # j.cmd = q
                put += [a["fields"][f] for a in asg.get(name) or () if f in (a.get("fields") or ())]        # new Job { Cmd = q }
            for w, pi in (x for x in made if not is_born(g.funcs[x[0]])):
                for x in g.rev.get(w, []):                   # j.setCmd(q)
                    c = g.calls[x["call_idx"]] if x["src"] == caller["id"] and x.get("call_idx") is not None else None
                    if c and (c.get("recv") or "").lstrip("$&*") == name and c["line"] <= e["line"]:
                        put += _flowing_args(g.funcs[w], (pi,), c["args"])
        makers = sorted({w for w, _pi in made if is_born(g.funcs[w])}) if where and all(c is not None for _, c in where) else []
        for w in makers:
            for _, c in where:
                if len(makers) < 2 or len(c["args"]) == len(g.funcs[w]["params"]):
                    args += _flowing_args(g.funcs[w], sorted(pi for x, pi in made if x == w), c["args"])
        if not args + put:
            return None
        got = _args_closure(caller, args + put, cat, e["line"])
        return got if _has(got) or args and all(is_born(g.funcs[w]) for w, _pi in made) else None           # 다른 메서드도 채우는 필드라면 여기서 고정값만 보였다고 뺄 수 없다

    def _given_object(self, cur: dict, caller: dict, e: dict, cat: str) -> str:
        """받은 값을 담은 객체의 메서드를 부르는가: func(input Download) { input.Run() } — Run 안의 d.Path 는 보낸 값이다. 그렇다면 흐름 설명"""
        call = self.g.calls[e["call_idx"]] if e.get("call_idx") is not None else {}
        name = (call.get("recv") or "").lstrip("$&*")
        if not name.isidentifier() or name in ("this", "self") or not cur.get("cls"):
            return ""
        t = str((caller.get("param_types") or {}).get(name) or (caller.get("local_types") or {}).get(name) or "")
        if t.lstrip("*&").split("<")[0].split(".")[-1].strip() != cur["cls"]:
            return ""
        pi = _param_index(caller, name)
        if pi is not None and caller["id"] in self.g.entries and not (caller.get("assigns") or {}).get(name):
            return f"파라미터 {name}(#{pi}) — 받은 값이 담긴 객체의 메서드를 부른다"
        cl = closure(caller, [name], [], cat, use_line=e["line"]) if (caller.get("assigns") or {}).get(name) else _empty()
        return _flow_text(caller, cl) if cl["sources"] else ""

    def _finalize(self, terminals, pruned, states, cat=""):
        if not terminals:
            self.idle_callers = self.idle_callers or pruned
            return None
        terminals.sort(key=lambda t: (VERDICT_RANK[t["verdict"]], t["source"], not any(st.get("half") for st in t["steps"]), CONF_RANK.get(t["confidence"], 0),
                                      -AUTH_WEIGHT.get(t.get("auth", "UNKNOWN"), 1) * -1, -len(t["steps"])),
                       reverse=True)
        best = terminals[0]
        return {"verdict": best["verdict"], "verdict_label": VERDICT_LABEL[best["verdict"]],
                "confidence": best["confidence"], "source_confirmed": any(t["source"] for t in terminals),
                "auth": best.get("auth", "UNKNOWN"), "auth_sub": best.get("auth_sub"),
                "auth_label": AUTH_LABEL.get(best.get("auth_sub") or best.get("auth", "UNKNOWN")),
                "sanitized_paths": sum(1 for t in terminals if t["verdict"] == "SANITIZED"),
                "paths": [{**t, "steps": self._with_composers(t["steps"], cat)} for t in terminals[:12]], "path_count": len(terminals), "pruned": pruned[:20],
                "pruned_count": len(pruned), "states": states, **self._tried(terminals, pruned)}

    @staticmethod
    def _tried(terminals: list, pruned: list) -> dict:
        """부르는 곳이 시험이나 예제뿐인데 거기서 안전한 값을 넘겼는가 → 그 파일들. 이 함수가 안전하다는 근거가 못 된다"""
        def aside(f) -> bool:
            return bool(f) and (runs_once(f) or unshipped(f))
        if aside(terminals[0]["steps"][0].get("file")):      # 시험이나 초기 데이터 파일 안의 일이다
            return {}
        by = [next((st["file"] for st in t["steps"][1:] if aside(st.get("file"))), "") for t in terminals if t["verdict"] == "SANITIZED"]
        return {"tried": list(dict.fromkeys(by))[:3]} if len(by) == len(terminals) and all(by) and all(aside(x["file"]) for x in pruned) else {}

    def trace_sink(self, sink: dict) -> dict | None:
        fn = self.g.funcs[sink["fid"]]
        self._page_kind = (sink["fid"], sink["ctype"]) if sink.get("ctype") is not None else None
        self._flat = bool(sink.get("one_level"))
        self.idle_callers = []                 # 길이 하나도 없을 때: 고정값만 넘겨서 뺀 호출자들
        if sink.get("rule") in ("stored-xss", "log-view-xss", "stored-sqli", "stored-cmdi"):
            lv = sink["rule"] == "log-view-xss"
            kind = {"stored-sqli": "2차 SQL 인젝션", "stored-cmdi": "2차 명령 인젝션"}.get(sink["rule"])
            steps = [{"kind": "sink", "fid": sink["fid"], "repo": sink["repo"], "file": sink["file"], "line": sink["line"],
                      "code": sink["code"], "confidence": "medium",
                      "label": f"[{kind}] {self._fn_label(sink['fid'])}" if kind else
                      f"[XSS {'로그 뷰어' if lv else '저장형'}] {self._fn_label(sink['fid'])}",
                      "detail": sink["detail"]}]
            for w in sink.get("stored_from") or []:
                steps.append({"kind": "store", "fid": w.get("fid"), "repo": w["repo"], "file": w["file"], "line": w["line"],
                              "code": w["code"], "confidence": "medium",
                              "label": "외부 값을 로그에 기록" if lv else "외부 값 저장 (INSERT/UPDATE)",
                              "detail": "이 저장 지점의 외부 입력이 출력 지점까지 이어짐"})
            ent = next((self._entry_terminal(w["fid"]) for w in sink.get("stored_from") or [] if w.get("fid") in self.g.entries), None)
            verdict = ent[0] if ent else "STORED"
            if ent:
                steps += ent[1]
            return {"id": f"{sink['repo']}:{sink['file']}:{sink['line']}:{sink['rule']}", "sink": sink,
                    "category": kind or ("로그 뷰어 2차 XSS" if lv else "저장형 XSS"),
                    "score": round(S.SEV_WEIGHT[sink.get("sev") or "high"] * VERDICT_WEIGHT.get(verdict, 2.0), 2), "verdict": verdict,
                    "verdict_label": VERDICT_LABEL.get(verdict, verdict), "confidence": "medium", "source_confirmed": bool(ent),
                    "auth": "UNKNOWN", "auth_label": AUTH_LABEL["UNKNOWN"], "sanitized_paths": 0,
                    "paths": [{"verdict": verdict, "confidence": "medium", "source": bool(ent), "steps": steps}], "path_count": 1,
                    "pruned": [], "pruned_count": 0, "states": 0, "fn_label": self._fn_label(sink["fid"]), "lang": fn["lang"]}
        if (sink.get("local_proof") or sink["cat"] in ("CONFIG", "AUTH") and sink.get("rule") != "java-trust-boundary" and not sink.get("require_source") or sink.get("rule") == "client-token-check" or sink.get("rule") in ("redos-pattern", "proto-gadget", "js-proto-destructure-gadget", "js-proto-inherited-descend", "java-jackson-typeinfo", "java-yaml-new", "java-ois-external",
                                                                        "java-rmi-invoker", "java-jackson-typing")) and \
                S.CATEGORIES.get(sink["cat"]):
            step = {"kind": "sink", "fid": sink["fid"], "repo": sink["repo"], "file": sink["file"], "line": sink["line"],
                    "code": sink["code"], "confidence": "high", "label": f"[{sink['cat']}] {self._fn_label(sink['fid'])}",
                    "detail": sink["detail"]}
            return {"id": f"{sink['repo']}:{sink['file']}:{sink['line']}:{sink['rule']}", "sink": sink,
                    "category": S.CATEGORIES[sink["cat"]], "score": round(S.SEV_WEIGHT.get(sink["sev"], 1) * 0.9, 2),
                    "verdict": "CONFIG", "verdict_label": VERDICT_LABEL["CONFIG"], "confidence": "high",
                    "source_confirmed": False, "auth": "UNKNOWN", "auth_label": AUTH_LABEL["UNKNOWN"], "sanitized_paths": 0,
                    "paths": [{"verdict": "CONFIG", "confidence": "high", "source": False, "steps": [step]}],
                    "path_count": 1, "pruned": [], "pruned_count": 0, "states": 0, "fn_label": self._fn_label(sink["fid"]),
                    "lang": fn["lang"]}
        first = {"kind": "sink", "fid": sink["fid"], "repo": sink["repo"], "file": sink["file"], "line": sink["line"],
                 "code": sink["code"], "confidence": "high", "label": f"[{sink['cat']}] {self._fn_label(sink['fid'])}",
                 "detail": sink["detail"], "ctl": sink.get("ctl")}
        cat = _READ_AS.get(sink.get("rule"), sink["cat"])
        if sink.get("taint_params") is not None:
            tp = set(sink["taint_params"]) or set(range(len(fn["params"])))
            res = self.trace(sink["fid"], first, [], [], cat, params=tp)
        else:
            ids, srcs, sans = [], [], []
            for a in sink["args"]:
                if sink.get("rule") in _IN_CODE and (code := queries.scripts(a.get("text") or "")) is not None:          # 코드로 읽히는 칸만. 옆 칸의 값은 다른 규칙이 본다
                    a = _part(a, " ".join(code))
                i, s, san = _carried(fn, a, cat, line=sink["line"])
                ids, srcs, sans = ids + i, srcs + s, sans + san
            if cat in _PATHS and (ids or srcs) and (gd := _checked_next(fn, sink, cat)):
                ids, srcs, sans = [], [], [{"name": _NEXT, "text": gd.get("text", "")}]
            pre = [{"var": "(sink 인자)", "line": sink["line"], "text": x["text"], "names": [x["name"]]} for x in sans]
            res = self.trace(sink["fid"], first, ids, srcs, cat, pre_sanitized=pre, given=[c for a in sink["args"] for c in a.get("calls") or ()], at=_spots(sink["args"]),
                             raw={k: h for a in sink["args"] for k, h in _opened(a).items()})
        outside = cat == "SSRF" and res is not None and res["verdict"] == "SANITIZED" and all(p["steps"][-1].get("label") == "sanitizer " + _OUTSIDE for p in res["paths"])
        if cat == "SSRF" and not outside and (res is None or res["verdict"] == "SANITIZED" or not res["source_confirmed"] and self._own_host(fn, sink["args"])):
            # 서버 이름 자리에 외부 값이 닿는 것을 확인하지 못했다: 경로에만 닿는지 다시 본다
            low = self.trace_sink({**sink, "cat": "REQ_PATH", "sev": "low", "detail": sink["detail"] + HOST_NOTE})
            if low is not None and low["verdict"] != "SANITIZED":
                return low
        if HOST_NOTE in sink["detail"] and res is not None and _picks_path(res, self.g.funcs):
            # 번호 하나를 끼우는 것(/users/${id})과 달리 어느 주소든 부르게 할 수 있다
            res = self.trace_sink({**sink, "sev": "medium", "detail": sink["detail"].replace(HOST_NOTE, PATH_NOTE), "path_only": True})
            res["sink"]["cat"], res["category"] = "SSRF", S.CATEGORIES["SSRF"]
            top = res["paths"][0]["steps"][0]
            top["label"] = top["label"].replace("[REQ_PATH]", "[SSRF]")
            return res
        if cat == "GOTO" and (res is None or res["verdict"] == "SANITIZED" or not res["source_confirmed"] and self._own_host(fn, sink["args"], True)):
            said = [a.get("text") or "" for a in sink["args"]]
            if outgoing.by_host(said + [x.get("text") or "" for t in said for x in (fn.get("assigns") or {}).get(t.strip().lstrip("$")) or ()]):          # 낮은 등급으로만 남긴다
                return self.trace_sink({**sink, "rule": "host-redirect", "sev": "low", "detail": "보내는 쪽이 적는 Host 머리글로 이동할 주소를 만든다: 앞단이 Host 를 확인하지 않으면 다른 사이트로 보낸다 (캐시에 남으면 다른 사람도 그리로 간다)"})
            if res is None or res["verdict"] != "SANITIZED" or self._own_host(fn, sink["args"], True):
                return None                                  # 설정에 적어 둔 우리 주소로 보낸다
        if res is not None and res["verdict"] == "SANITIZED" and cat == "SQLI" and sink.get("taint_params") is None:
            res = self._unquoted_escape_retry(sink, fn, first, res) or res
        if res is None:
            return None
        if res["verdict"] in ("NO_CALLER", "LIMIT") and self.g.role(sink["repo"], sink["file"]) == "frontend" and \
                not self.g._SERVER_FILE.search(sink["file"]) and sink["cat"] in ("XSS", "REDIRECT", "CODE", "PROTO"):
            res["verdict"], res["verdict_label"] = "CLIENT_SIDE", VERDICT_LABEL["CLIENT_SIDE"]
        score = S.SEV_WEIGHT.get(sink["sev"], 2) * VERDICT_WEIGHT[res["verdict"]] * \
            (1.3 if res["source_confirmed"] else 1.0) * {"high": 1.0, "medium": 0.85, "low": 0.65}[res["confidence"]] * \
            AUTH_WEIGHT.get(res["auth"], 1.0)
        return {"id": f"{sink['repo']}:{sink['file']}:{sink['line']}:{sink['rule']}", "sink": sink,
                "category": S.CATEGORIES.get(sink["cat"], sink["cat"]), "score": round(score, 2), **res,
                "fn_label": self._fn_label(sink["fid"]), "lang": fn["lang"]}

    def _own_host(self, fn: dict, args: list, go: bool = False) -> bool:
        """서버 이름 자리에 있는 것이 우리가 정해 둔 주소인가: this.baseUrl · settings.PARTNER_URL · config("x.url")"""
        todo, seen, own = [a.get("text") or "" for a in args], set(), 0
        while todo:
            t = todo.pop()
            if t in seen or len(seen) > 20:
                continue
            seen.add(t)
            hs = outgoing.heads(t, fn["lang"], lambda name: _always(fn, name), go)
            if hs is None:
                return False
            own += t not in hs
            for h in hs:
                asg = (fn.get("assigns") or {}).get(h.lstrip("$")) or ()
                if h != t or asg:
                    todo += [a.get("text") or "" for a in asg] or ([] if outgoing.ours(h) else ["?"])
                elif not outgoing.ours(h):
                    return False
        return "?" not in seen and own > 0

    def _unquoted_escape_retry(self, sink, fn, first, res):
        """escape 계열(따옴표 안에서만 안전)로만 막혔는데 쿼리에서 따옴표 없이 쓰였으면(= $id, IN ($ids)) escape 무효로 다시 추적"""
        names = {n.split(" ")[0] for st in (res.get("paths") or [{}])[0].get("steps", []) if st.get("kind") == "sanitizer"
                 for n in re.findall(r"[\w]+", st.get("label", ""))}
        esc = names & S.ESCAPE_ONLY
        if not esc:
            return None
        texts = [a.get("text", "") for a in sink["args"]]
        for a in sink["args"]:
            t = (a.get("text") or "").strip()
            if re.match(r"^\$?[A-Za-z_]\w*$", t):
                texts += [x.get("text", "") for x in (fn.get("assigns") or {}).get(t.lstrip("$"), []) + (fn.get("assigns") or {}).get(t, [])]
        unq = any(re.search(r"(=|<|>|\bIN\s*\(|\bLIMIT|\bOFFSET|\bBY)\s*[\"']?\s*\.?\s*\{?\$\w+(?![\w'\"])", t, re.I) and
                  not re.search(r"(=|\bIN\s*\()\s*'\s*\{?\$\w+", t, re.I) or any(_bare_escape(t, n) for n in esc) for t in texts)
        if not unq:
            return None
        S.DISABLED_SANITIZERS.update(esc)
        try:
            ids, srcs, sans = [], [], []
            for a in sink["args"]:
                i, s_, san = _effective(fn, a, "SQLI")
                ids, srcs, sans = ids + i, srcs + s_, sans + san
            r2 = self.trace(sink["fid"], first, ids, srcs, "SQLI")
        finally:
            S.DISABLED_SANITIZERS.difference_update(esc)
        if r2 and r2["verdict"] != "SANITIZED":
            for p in r2.get("paths", [])[:1]:
                if p.get("steps"):
                    p["steps"][0]["detail"] = (p["steps"][0].get("detail", "") +
                                               f" · {'/'.join(sorted(esc))} 는 따옴표 안에서만 안전한데 쿼리에서 따옴표 없이 사용 (숫자 문맥 우회)")
            return r2
        return None

    _LOCAL_LIST = re.compile(r"(readdirSync|readdir|listdir|scandir|globSync|glob\.sync|readdirSync\w*|walkSync|iterdir|os\.walk)\(\s*"
                             r"(__dirname|__file__|path\.(join|resolve)\(\s*__dirname[^)]*\)|os\.path\.dirname\(__file__\)|['\"][^'\"]*['\"])")

    def _local_list_callback(self, anon: dict) -> bool:
        """익명 콜백이 넘겨진 호출의 수신자가 로컬 디렉터리 목록인지 (같은 파일, 콜백 시작 줄 근처의 반복 호출)"""
        for c in self.g.calls_in_file(anon["repo"], anon["file"]):     # sink 마다 전체 호출을 훑지 않도록
            if c["name"] in ("forEach", "map", "filter", "reduce", "some", "every", "flatMap", "find", "each") and \
                    c["line"] <= anon["line"] <= c["line"] + 2 and self._LOCAL_LIST.search(c.get("recv") or c.get("code") or ""):
                return True
        return False

    def trace_location(self, repo: str, file: str, line: int) -> dict | None:
        """사용자가 지정한 위치(repo/file:line)를 sink로 보고 추적."""
        # 분석기가 이미 위험 지점으로 아는 줄이면 그 지점을 추적한다: 다르게 추적하면 같은 줄인데 결과가 달라진다
        # (MyBatis ${} 처럼 호출이 아닌 자리는 아예 '결과 없음'이 됐다)
        known = [self.trace_sink(dict(s)) for s in self.g.sinks if s["line"] == line and s["file"] == file and s["repo"] == repo]
        if known := [r for r in known if r]:
            return max(known, key=lambda r: r.get("score", 0))
        cands = [f for f in self.g.funcs_in_file(repo, file)
                 if f["line"] <= line <= f["end_line"]]
        if not cands:
            return None
        fn = min(cands, key=lambda f: f["end_line"] - f["line"])
        call = next((c for c in self.g._calls_by_caller.get(fn["id"], []) if c["line"] == line), None)
        code = call["code"] if call else ""
        sink = {"fid": fn["id"], "rule": "manual", "cat": "CUSTOM", "sev": "high", "file": file, "line": line,
                "code": code, "repo": repo, "args": [a for a in (call["args"] if call else []) if not a["literal"]],
                "detail": "사용자 지정 위치"}
        if not sink["args"]:
            sink["taint_params"] = list(range(len(fn["params"])))
        return self.trace_sink(sink)


def wrapper_candidates(g: Graph, findings: list[dict]) -> list[dict]:
    """sink 를 감싸는 래퍼 함수 후보: 파라미터가 그대로 sink 로 가고, 호출자가 여러 곳."""
    out = {}
    for f in findings:
        s0 = f["paths"][0]["steps"][0]
        fid = s0.get("fid")
        fn = g.funcs.get(fid) if fid else None
        if not fn or fn["kind"] in ("file", "anon", "mybatis", "procedure") or "파라미터" not in (s0.get("flow") or ""):
            continue
        callers = {e["src"] for e in g.rev.get(fid, []) if e["type"] == "call"}
        if len(callers) < 2:
            continue
        m = re.search(r"#(\d+)", s0.get("flow", ""))
        fam = S.family(fn["lang"])
        o = out.setdefault(fid, {"fid": fid, "repo": fn["repo"], "file": fn["file"], "line": fn["line"],
                                 "label": (fn["cls"] + "." if fn["cls"] else "") + fn["name"], "cat": f["sink"]["cat"],
                                 "callers": len(callers), "sink_code": f["sink"]["code"],
                                 "yaml": (f"- id: wrapper-{fn['name'].lower()}\n  cat: {f['sink']['cat']}\n  sev: "
                                          f"{f['sink']['sev']}\n  fam: {fam}\n  names: [{fn['name']}]\n"
                                          + (f"  recv: \"(?i){fn['cls']}\"\n" if fn["cls"] else "")
                                          + f"  args: [{m.group(1) if m else 0}]\n")})
        o["callers"] = max(o["callers"], len(callers))
    return sorted(out.values(), key=lambda x: -x["callers"])


_GADGETS = [
    (re.compile(r"^(render|renderFile|compile)$"), re.compile(r"(?i)ejs|pug|jade|handlebars|hbs|nunjucks|lodash|_|dot"),
     "템플릿 엔진 옵션 (ejs outputFunctionName / pug / handlebars) → 원격 코드 실행"),
    (re.compile(r"^(spawn|spawnSync|exec|execSync|fork|execFile)$"), re.compile(r"(?i)child|cp|^$"),
     "child_process 옵션(shell/env/NODE_OPTIONS) → 명령 실행"),
    (re.compile(r"^(findAll|findOne|findAndCountAll|update|destroy|where|find|query|raw|select)$"),
     re.compile(r"(?i)^[A-Z]\w*$|model|repo|knex|db|sequelize|prisma|qb|query"),
     "ORM/쿼리 빌더가 옵션 객체를 읽음 (where/replacements/raw 등 기본값 오염 → SQLi/권한 우회)"),
    (re.compile(r"^(sign|verify)$"), re.compile(r"(?i)jwt"), "JWT 옵션 (algorithms 등) 오염 → 인증 우회"),
    (re.compile(r"^(request|get|post|fetch|axios)$"), re.compile(r"(?i)axios|http|got|request|^$"), "HTTP 클라이언트 옵션 (proxy/baseURL) → SSRF"),
]


def _proto_gadgets(g, findings):
    """프로토타입 오염 결과에, 같은 레포에서 오염된 기본값을 읽어 위험 동작으로 이어질 수 있는 가젯 목록을 붙인다"""
    by_repo = {}
    for f in findings:
        if f["sink"]["cat"] == "PROTO":
            by_repo.setdefault(f["sink"]["repo"], []).append(f)
    for repo, fl in by_repo.items():
        gadgets = []
        for c in g.calls_in_repo(repo):
            fn = g.funcs[c["caller"]]
            for nrx, rrx, desc in _GADGETS:
                if nrx.match(c["name"]) and rrx.search(c["recv"] or ""):
                    gadgets.append(f"{desc} @ {fn['file']}:{c['line']}")
                    break
            if len(gadgets) >= 8:
                break
        if gadgets:
            for f in fl:
                f["sink"]["detail"] += " | 같은 레포의 오염 가젯 후보: " + "; ".join(dict.fromkeys(gadgets[:5]))
                f["sink"]["sev"] = "high"
                f["gadgets"] = gadgets[:8]
                f["score"] = round(f["score"] * 1.4, 2)




_LIB_PARSER_RULES = frozenset(("java-xxe-dom", "java-xxe-stax", "java-xxe-dom4j", "java-xxe-jdom", "java-xxe-dom4j-text"))


def _lib_parser_param(g, sink: dict) -> bool:
    """XML 파서 sink 의 인자가 그 함수의 매개변수이고, 함수가 공개(public/protected) 메서드인가. 파일에 보호 설정이 있으면
    규칙 단계(unless_file)에서 이미 빠지므로 여기 오는 것은 기본 설정 파서다."""
    if sink.get("rule") not in _LIB_PARSER_RULES:
        return False
    fn = g.funcs.get(sink.get("fid"))
    if not fn or fn.get("kind") == "file" or unshipped(fn["file"]):
        return False
    params = set(fn.get("params") or [])
    ids = {i for a in (sink.get("args") or []) for i in (a.get("idents") or [])}
    if not params or not (ids & params):
        return False
    head = (g._fn_src(fn) or "").split("{", 1)[0]
    return "public" in head or "protected" in head


_TAINT_WORD = ("untrusted", "tainted", "attacker")
_TAINT_AFTER_USER = ("input", "path", "url", "file", "data", "supplied", "controlled", "provided")


def _declared_taint_param(r: dict) -> bool:
    """호출자 없는 함수의 sink 에 닿는 매개변수 이름이 '사용자 입력'이라고 적혀 있다 (user_input, userPath, untrusted…).
    작성자가 외부 값이라고 밝힌 것이므로 호출 경로가 없어도 입력원으로 본다 (이름으로 함수를 고르는 동적 호출, 공개 API)."""
    steps = ((r.get("paths") or [{}])[0] or {}).get("steps") or [{}]
    fl = (steps[0] or {}).get("flow") or ""
    if not fl.startswith("파라미터"):
        return False
    for raw in fl[len("파라미터"):].split(" / ")[0].split(","):
        n = raw.split("(")[0].strip().lower().replace("_", "")
        if any(w in n for w in _TAINT_WORD):
            return True
        i = n.find("user")
        if i >= 0 and n[i + 4:].startswith(_TAINT_AFTER_USER):
            return True
    return False


def _followed(t, s: dict) -> tuple:
    """위험한 호출 하나를 따라간다 → (결과, 실패했는가). 예상 못 한 코드를 만나 실패하면 그 자리만 '끝까지 보지 못함' 으로 남기고 나머지를 계속한다"""
    try:
        return t.trace_sink(s), False
    except Exception as e:  # noqa: BLE001
        fault("추적", e, s)
        r = _no_caller_result(t, s)
        r["verdict"] = r["paths"][0]["verdict"] = "LIMIT"
        r["verdict_label"] = "분석기가 여기로 오는 값을 따라가다 실패함 — 직접 확인"
        r["paths"][0]["steps"][0]["detail"] = s["detail"]
        return r, True


def _no_caller_result(t, sink: dict) -> dict:
    fn = t.g.funcs[sink["fid"]]
    step = {"kind": "sink", "fid": sink["fid"], "repo": sink["repo"], "file": sink["file"], "line": sink["line"],
            "code": sink["code"], "confidence": "medium", "label": f"[{sink['cat']}] {t._fn_label(sink['fid'])}",
            "detail": sink["detail"] + " · 호출자 없음 (라이브러리 공개 함수라면 호출하는 쪽 입력이 곧 출처)"}
    return {"id": f"{sink['repo']}:{sink['file']}:{sink['line']}:{sink['rule']}", "sink": sink,
            "category": S.CATEGORIES.get(sink["cat"], sink["cat"]), "score": round(S.SEV_WEIGHT.get(sink["sev"], 1) * VERDICT_WEIGHT["NO_CALLER"], 2),
            "verdict": "NO_CALLER", "verdict_label": VERDICT_LABEL["NO_CALLER"], "confidence": "medium", "source_confirmed": False,
            "auth": "UNKNOWN", "auth_label": AUTH_LABEL["UNKNOWN"], "sanitized_paths": 0,
            "paths": [{"verdict": "NO_CALLER", "confidence": "medium", "source": False, "steps": [step]}], "path_count": 1,
            "pruned": [], "pruned_count": 0, "states": 0, "fn_label": t._fn_label(sink["fid"]), "lang": fn["lang"]}


_ONCE = frozenset(("seed", "seeds", "seeder", "seeders", "seeding", "fixture", "fixtures", "migration", "migrations", "migrate", "populate", "initdb", "dbinit", "dbseed", "dbsetup", "setupdb", "createdb"))
_DB_STEP = frozenset(("init", "initialize", "initializer", "initialise", "setup", "create", "reset", "bootstrap", "load"))


def runs_once(file: str) -> bool:
    """서비스가 도는 동안의 요청과 무관하게 한 번 돌리는 파일: 시험 · 초기 데이터 · 표 만들기 (DatabaseSeeder.php · db_init.py · migrations/0002_users.py)"""
    if is_test_code(file):
        return True
    where, name = ([w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+", s)] for s in (file, file.rsplit("/", 1)[-1]))
    return any(w in _ONCE for w in where) or any({"db", "database"} & {a, b} and _DB_STEP & {a, b} for a, b in zip(name, name[1:]))


_CFG_IDENT_WORDS = ("table", "schema", "keyspace", "collection", "db_name", "database", "index_name", "namespace")


def _only_config_idents(sink: dict) -> bool:
    """sink 인자의 식별자가 모두 '설정 식별자' 인가: self.sessions_table · table_name · SCHEMA · placeholders."""
    ids = [i for a in (sink.get("args") or []) for i in (a.get("idents") or [])]
    if not ids:
        return False
    for i in ids:
        leaf = i[5:] if i.startswith("this.") else i
        leaf = leaf.lstrip("$_")
        if not leaf or "." in leaf or "[" in leaf or "(" in leaf:
            return False
        low = leaf.lower()
        if low in ("placeholders", "placeholder") or (leaf.upper() == leaf and leaf[:1].isalpha() and len(leaf) > 1):
            continue
        if any(w in low for w in _CFG_IDENT_WORDS):
            continue
        return False
    return True


def trace_all(g: Graph, ckpt_dir=None) -> list[dict]:
    """ckpt_dir: 출력 폴더 — 주면 sink 결과를 500개 단위로 trace_ckpt.sqlite 에 저장하고, 다시 돌릴 때 이어서 한다"""
    from .ckpt import open_checkpoint
    t = Tracer(g)
    out = []
    ck, keys = open_checkpoint(ckpt_dir, g, g.sinks)
    if ck is not None:
        if ck.done:
            print(f"[trace] 중간 저장에서 이어서 진행: {len(ck.done):,}/{len(g.sinks):,}개 완료분 재사용 ({ck.path.name})")
        if ck.prev_current:
            try:
                cur = json.loads(ck.prev_current.split("#")[0])
                print(f"[trace] 이전 실행이 멈췄던 sink 부터 다시 추적: {cur[0]}/{cur[1]}:{cur[3]} ({cur[4]})")
            except (ValueError, IndexError):
                pass
    reused = 0
    dropped = getattr(g, "dropped", None)
    if dropped is None:
        dropped = g.dropped = []
    for i, s in enumerate(g.sinks):
        hit, r = ck.get(keys[i]) if ck is not None else (False, None)
        drop = None
        if hit:
            reused += 1
            if isinstance(r, dict) and "_drop" in r:
                drop, r = r["_drop"], None
            elif r is None:
                drop = {"reason": "탈락 (이전 버전 저장분 — 사유 미기록)"}
            elif r.pop("_own", False):                       # 처음 돌릴 때 결과의 sink 가 곧 그래프의 sink 였다. 다시 이어 두어야 추적하며 덧붙이는 설명이 양쪽에 남는다
                s.update({k: v for k, v in r["sink"].items() if isinstance(v, (str, int, float))})
                r["sink"] = s
        else:
            if ck is not None:
                ck.start(keys[i])
            r, failed = _followed(t, s)
            if r is not None and (by := r.pop("tried", None)):
                r = _no_caller_result(t, s)
                r["only_from"] = by
            if r is None and s.get("lib_fallback"):
                r = _no_caller_result(t, s)          # 라이브러리 내부 함수: 호출자가 없어도 위치를 남김 (공개 함수가 곧 입력 지점)
            if r is None and t.idle_callers and all(runs_once(x["file"]) for x in t.idle_callers):
                # 부르는 곳이 시험이나 초기 데이터를 넣는 파일뿐이면 거기서 넘긴 고정값은 이 함수가 안전하다는 근거가 못 된다: 호출자가 없는 함수와 같다
                r = _no_caller_result(t, s)
                r["only_from"] = list(dict.fromkeys(x["file"] for x in t.idle_callers))[:3]
            if r is None and _lib_parser_param(g, s):
                # 라이브러리 공개 메서드가 자기 매개변수(스트림·리더)를 보호 설정 없는 XML 파서로 파싱: 그 매개변수가 곧 입력이다.
                # (XDocReport CVE-2025-65482 — 문서 서식 안의 XML. 호출자 쪽은 내부 값뿐이라 경로가 없어 버려졌다)
                s["lib_fallback"] = True
                s["detail"] = s["detail"] + " · 공개 메서드가 매개변수를 보호 설정 없는 파서로 파싱"
                r = _no_caller_result(t, s)
            if r is None:
                drop = {"reason": "외부 입력이 닿는 경로를 찾지 못함 (상수·내부 값만 도달하거나 호출자 없음)"}
            if r and s.get("require_source") and not r.get("source_confirmed") and \
                    not (s.get("lib_fallback") and r.get("verdict") == "NO_CALLER") and \
                    not (r.get("verdict") == "NO_CALLER" and _declared_taint_param(r)) and \
                    not (r.get("verdict") == "SANITIZED" and r.get("sanitized_paths")) and \
                    not (s["cat"] == "XSS" and any(st.get("ours") for st in r["paths"][0]["steps"]) and t.carried.written(r["paths"][0]["steps"])):
                # SANITIZED = 외부 입력이 살균을 거쳐 도달 → 소스가 있었던 경우라 감사 기록으로 남긴다
                # XSS 출력/echo 류: 외부 입력이 확인될 때만 보고 (DB 값/상수 출력 노이즈 방지) — 판정 요약은 보관
                p0 = (r.get("paths") or [{}])[0]
                drop = {"reason": "분석기가 값을 따라가다 실패함 (직접 확인)" if failed else "출력류 sink 인데 외부 입력이 확인되지 않음 (외부 입력 확인 시에만 보고)",
                        "verdict": r.get("verdict"), "confidence": r.get("confidence"), "fn": r.get("fn_label"),
                        "path": [st.get("label", "")[:80] for st in (p0.get("steps") or [])[:6]]}
                r = None
            if r and s.get("cat") == "SQLI" and r.get("verdict") == "NO_CALLER" and _only_config_idents(s):
                # 호출자가 없고 끼워진 것이 설정에서 온 식별자(테이블·스키마 이름, 자리표시자 목록)뿐: 외부가 정할 수 없는 값이다.
                # 호출자가 있거나 외부 입력이 확인되면 여기 오지 않는다 (테이블 이름을 요청에서 받는 경우는 그대로 보고).
                drop = {"reason": "SQL 에 끼워진 값이 설정 식별자(테이블·스키마 이름)뿐이고 호출자가 없음", "verdict": r.get("verdict")}
                r = None
            if ck is not None and not failed:                # 실패한 자리는 다음에 다시 따라간다
                ck.add(keys[i], {**r, "_own": r["sink"] is s} if r is not None else {"_drop": drop})
        if r:
            out.append(r)
        elif drop is not None:
            dropped.append(g._drop_rec(s, "trace", drop.pop("reason"), **drop))
        if (i + 1) % 500 == 0:
            print(f"[trace] {i + 1:,}/{len(g.sinks):,}" + (f"  (저장분 재사용 {reused:,} · 이번 실행에서 추적 {i + 1 - reused:,})" if reused else ""))
    if ck is not None:
        ck.finish()
    _proto_gadgets(g, out)
    out.sort(key=lambda f: f["score"], reverse=True)
    cnt: dict[str, int] = defaultdict(int)
    au: dict[str, int] = defaultdict(int)
    for f in out:
        cnt[f["verdict"]] += 1
        au[f["auth"]] += 1
    g.wrappers = wrapper_candidates(g, out)
    print(f"[trace] 결과 {len(out)}건 {dict(cnt)} / 인증 {dict(au)} / 래퍼 후보 {len(g.wrappers)}개")
    from . import coverage
    g.coverage = coverage.compute(g, out)
    coverage.print_summary(g.coverage)
    return out
