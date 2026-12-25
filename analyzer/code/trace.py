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

from . import sinks as S
from .bound import bound_of
from .graph import Graph

CONF_RANK = {"high": 3, "medium": 2, "low": 1}
VERDICT_RANK = {"STORED": 6, "CONFIG": 3, "CLIENT_SIDE": 5, "EXTERNAL": 7, "FRONTEND_CALLED": 6, "DIRECT_FILE": 5, "EXPOSURE_UNKNOWN": 5, "INTERNAL_ENTRY": 4, "NOT_ROUTED": 4,
                "NO_CALLER": 2, "SANITIZED": 1, "LIMIT": 0}
VERDICT_WEIGHT = {"STORED": 2.4, "CONFIG": 0.9, "CLIENT_SIDE": 2.0, "EXTERNAL": 3.0, "FRONTEND_CALLED": 2.6, "DIRECT_FILE": 2.4, "EXPOSURE_UNKNOWN": 2.2, "INTERNAL_ENTRY": 1.5,
                  "NOT_ROUTED": 1.4, "NO_CALLER": 0.8, "SANITIZED": 0.3, "LIMIT": 0.8}
VERDICT_LABEL = {
    "EXTERNAL": "외부 노출 경로로 도달",
    "FRONTEND_CALLED": "프론트엔드가 호출 (게이트웨이 경유 추정)",
    "DIRECT_FILE": "PHP 파일 직접 접근",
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


def _safe_field(fn: dict, pname: str, field: str) -> bool:
    """dto.age 의 age 필드에 @IsInt/@Min/@Pattern 같은 값 제한 검증이 붙어 있는지"""
    if _G is None:
        return False
    t = (fn.get("param_types") or {}).get(pname) or (fn.get("local_types") or {}).get(pname)
    if not t:
        return False
    c = _G._class(fn["repo"], re.sub(r"<.*", "", str(t)).split(".")[-1])
    if not c:
        return False
    ann = {a.get("name") for a in (c.get("field_annos") or {}).get(field, [])}
    return bool(ann & SAFE_PARAM_ANNOS) or (c.get("fields") or {}).get(field, "") in SAFE_PARAM_TYPES


_DERIVE_RX = re.compile(r"(?i)\b(urlparse|urlsplit|urlparse\w*|URL|URI|parse|Path|PurePath|resolve|normpath|realpath|abspath|"
                        r"basename|unquote\w*|create|of|valueOf|toURI|getHost|netloc)\s*\(")


_NORM_RX = re.compile(r"(?i)realpath|normalize|normpath|commonpath|getCanonical\w*|toRealPath|abspath|is_relative_to|resolve\(")


def _weak_guard(fn: dict, gd: dict, cat: str) -> bool:
    """검증처럼 보이지만 우회되는 검사:
    - 경로를 정규화하지 않은 채 접두사만 확인 (startsWith("/tmp/files/") → /tmp/files/../../etc/passwd)
    - 끝 앵커 없는 정규식 / Matcher.find() / re.search 로 '포함' 여부만 확인하는 검증 함수 (뒤에 ;id 를 붙이면 통과)"""
    t = gd.get("text", "")
    # 검증 뒤 같은 변수를 디코딩해 다시 대입: if not validate(x): ...; x = unquote(x) → 검증 무효
    for a in (fn.get("assigns") or {}).get(gd["var"], []):
        if a.get("line", 0) > gd.get("line", 0) and re.search(r"(?i)unquote|urldecode|rawurldecode|decodeURI|b64decode|base64_decode|"
                                                              r"URLDecoder\.decode|html_entity_decode|unescape", a.get("text", "")):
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
    if cat in ("PATH", "LFI") and re.search(r"(?i)starts?with", t) and not _NORM_RX.search(t):
        if not any(_NORM_RX.search(a.get("text", "")) for a in (fn.get("assigns") or {}).get(gd["var"], [])):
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


def _guarded(fn: dict, var: str, cat: str, use_line=None):
    guards = [g for g in (fn.get("guards") or []) if not g.get("scope") or
              (use_line is not None and g["scope"][0] <= use_line <= g["scope"][1])]
    guards = [g for g in guards if not _weak_guard(fn, g, cat)]
    for gd in guards:
        if gd["var"] == var and (gd["kind"] == "any" or cat in ("PATH", "LFI") and gd["kind"] == "path" or
                                 cat == "REDIRECT" and gd["kind"] == "redirect"):
            return gd
    # 파생 변수 검사: u = urlparse(x); if u.netloc not in ALLOWED: return → x 도 검증된 값
    for gd in guards:
        if not (gd["kind"] == "any" or cat in ("PATH", "LFI") and gd["kind"] == "path" or cat == "REDIRECT" and gd["kind"] == "redirect"):
            continue
        for a in (fn.get("assigns") or {}).get(gd["var"], [])[:3]:
            if var in (a.get("idents") or []) and _DERIVE_RX.search(a.get("text", "")) and a.get("line", 0) <= gd.get("line", 0):
                return {**gd, "text": f"{gd['text']} (← {a.get('text', '')[:60]})"}
    return None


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


def _safe_param(fn: dict, name: str, cat: str = "") -> bool:
    if cat in ("DOS", "RACE", "MEMORY"):
        return False                      # 숫자여도 크기/반복 횟수를 정할 수 있음
    try:
        i = fn["params"].index(name)
        if set((fn.get("param_annos") or [[]] * 99)[i] if i < len(fn.get("param_annos") or []) else []) & SAFE_PARAM_ANNOS:
            return True
    except ValueError:
        pass
    return _safe_type((fn.get("param_types") or {}).get(name, ""))


def _safe_type(t) -> bool:
    if re.search(r"\b(byte|char|Byte|Character|sbyte)\s*\[\s*\]|\[\]\s*(byte|rune)\b", str(t)):
        return False                      # byte[] / char[] / []byte 는 임의 데이터 (역직렬화·XML·파일 내용)
    t = re.sub(r"^(Optional|Annotated|Mono|List)\[|\]$", "", str(t)).split("[")[0].split("<")[0].strip()
    return t in SAFE_PARAM_TYPES


def _bound(fn: dict, name: str) -> tuple | None:
    """요청이 채워 주는 필드인가 (Struts 액션의 setter · @QueryParam 필드 · [BindProperty]) → (어디서, 형, 어떻게, 요청에서의 이름)"""
    return bound_of(_G).of(fn, name.removeprefix("this.").split(".")[0]) if _G is not None and fn.get("cls") and fn["lang"] in ("java", "kotlin", "csharp") else None


def _from_bound(res: dict, fn: dict, v: str, bd: tuple, cat: str) -> None:
    name = v.removeprefix("this.").split(".")[0]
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
        for x in _G.funcs.values() if _G is not None else ():
            if x["repo"] == f["repo"] and x["file"] == f["file"] and (e := _enclosing(x)):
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

    def follow(args, line=None):
        ids, srcs, cut = [], [], False
        for a in args:
            i, s_, _ = _carried(f, a, cat)
            cut |= _brings_more(f, a, cat)
            ids += i
            srcs += s_
        more = closure(f, ids, srcs, cat, _depth=depth, use_line=line)
        more["cut"] |= cut
        return more, {_root(x) for x in (*ids, *(v["var"] for v in more["via"])) if not x.startswith(("this", "()"))} - own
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
    cl["open"] |= cl["cut"]
    if seen and not cl["open"] and f["lang"] in ("javascript", "typescript", "tsx", "python", "php"):
        # 콜백 · 중첩 함수 안에서 바깥 목록에 담는다: names.forEach((n) => out.push(n))
        for x in _inner(f):
            objs = seen - set(x.get("params") or [])
            if any(k in objs and any(a.get("idents") or a.get("sources") for a in lst) for k, lst in x["assigns"].items()) or any(a.get("idents") or a.get("sources") for _, args in _filled(x, objs) for a in args):
                cl["open"] = True
                break
    return cl


def _return_sources(fid: str, cat: str, depth: int = 0) -> tuple[set, bool]:
    """함수의 반환값이 외부 입력에서 오는지 (sources, 데이터 있음 여부)"""
    g = _G
    f = g.funcs.get(fid) if g else None
    cl = _ret_closure(f, cat, depth + 1) if f and depth <= 2 else None
    if cl is None:
        return set(), False
    return set(cl["sources"]), bool(cl["sources"] or cl["fields"] or cl["unknown"] or cl["params"])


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
        return _CONST_RET[k]
    _CONST_RET[k] = False      # 재귀 방지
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


_RET_FLOW: dict = {}
_RET_MORE: dict = {}            # 같은 열쇠 → 돌려주는 값에 외부입력이나 필드가 섞이는가
_CALLEE_IDX: dict = {}      # fid -> {cid: [(dst, call)]} (_callee_of 색인)


def _ret_flow(fid: str, cat: str):
    """반환값 요약: (반환에 흘러드는 파라미터 번호 집합, 외부입력/필드/미확인 포함 여부) / 계산 불가면 None"""
    k = (fid, cat)
    if k in _RET_FLOW:
        return _RET_FLOW[k]
    _RET_FLOW[k] = None            # 재귀 방지 (계산 중엔 모름)
    f = _G.funcs.get(fid) if _G is not None else None
    cl = _ret_closure(f, cat, 2) if f and f.get("kind") not in ("mybatis", "procedure", "file") else None
    if cl is None:
        return None
    _RET_MORE[k] = bool(cl["sources"] or cl["fields"] or cl["cut"])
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
    if not calls or fn["lang"] not in ("java", "kotlin", "swift", "python", "php", "javascript", "typescript", "tsx"):
        return ids, srcs
    gone, keep, keep_src = set(), set(), set()               # gone: 넣은 값이 결과로 나오지 않는 호출의 번호
    for n, c in enumerate(calls):
        if not c.get("name"):
            continue
        gm = re.match(r"^(get|is)([A-Z]\w*)$", c["name"])
        if gm and re.match(r"^[A-Za-z_]\w*$", c.get("recv") or "") and \
                _safe_field(fn, c["recv"], gm.group(2)[:1].lower() + gm.group(2)[1:]):
            gone.add(n)                                      # dto.getAge() 인데 age 에 @Min/@Pattern 등 검증이 있음
            continue
        callee, rec = _callee_of(fn, c)
        rf = _ret_flow(callee, cat) if callee else None
        if rf is not None and not rf[1]:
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
    return [i for i in ids if i in left], srcs


def _carried(fn: dict, a: dict, cat: str) -> tuple[list, list, list]:
    """식의 값에 실려 나오는 (식별자, 외부입력, 거친 sanitizer)"""
    ids, srcs, san = S.effective(a, fn["lang"], cat)
    return (*_const_call_idents(fn, a, ids, srcs, cat), san)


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
    # cut: 도우미 함수를 너무 깊이 따라가지 않으려고 멈춘 곳이 있다 (여기 적힌 것이 전부가 아니다)
    return {"params": set(), "sources": set(), "fields": set(), "unknown": set(), "via": [], "sanitized": [], "outer": {}, "cut": False}


def _has(cl) -> bool:
    return bool(cl["params"] or cl["sources"] or cl["fields"] or cl["unknown"])


def _ctl_key(ctl) -> tuple:
    return tuple(tuple(x) if isinstance(x, list) else x for x in ctl) if ctl else ()


def _dominating(asg: list, use_line, use_ctl=None):
    """사용 위치(use_line) 기준으로 살아 있는 대입만: 사용 이후 대입 제외, 반드시 실행되는 이후 재대입이 덮어쓴 이전 대입 제외"""
    if not asg:
        return asg
    # 사용 위치의 값은 그 줄 '이전' 대입에서 온다 (x = f(x) 의 오른쪽 x 는 이전 값)
    cand = [a for a in asg if use_line is None or a.get("line", 0) < use_line] or asg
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
        if use is not None and ln < use_line and use[:len(lc)] == lc and (on_path is None or ln > on_path):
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
        for f in _G.funcs.values():
            if f["repo"] == fn["repo"] and f["file"] == fn["file"] and f.get("cls") == fn["cls"]:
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
_DOM_CACHE: dict = {}                    # (함수, 변수, 사용 줄, 영역) → 살아 있는 대입 목록 (읽기만 한다)


def _module_literal(fn: dict, name: str) -> bool:
    """이 함수 안에서 대입되지 않는 이름이 같은 파일의 최상위에서 리터럴로만 대입된다 (식별자·호출·입력원이 없는 값)."""
    if _G is None or fn.get("kind") == "file":
        return False
    key = (id(_G), fn["repo"], fn["file"], "file")
    if key not in _ENC_CACHE:
        _ENC_CACHE[key] = [f for f in _G.funcs.values() if f["repo"] == fn["repo"] and f["file"] == fn["file"] and f.get("kind") == "file"]
    for f in _ENC_CACHE[key]:
        asg = (f.get("assigns") or {}).get(name)
        if asg:
            return all((a.get("text") or "").strip() and not a.get("idents") and not a.get("sources") and not a.get("calls")
                       for a in asg)
    return False


def _enclosing(fn: dict):
    """같은 파일에서 이 함수(콜백/중첩 함수)를 감싸는 가장 가까운 함수"""
    if _G is None or fn.get("kind") == "file" or fn["lang"] not in ("javascript", "typescript", "tsx", "python", "php", "kotlin", "swift"):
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
        _ENC_CACHE[key] = [f for f in _G.funcs.values() if f["repo"] == fn["repo"] and f["file"] == fn["file"] and f.get("end_line")]
    best = None
    for f in _ENC_CACHE[key]:
        if f["id"] == fn["id"] or f.get("kind") == "file":
            continue
        if f["line"] <= fn["line"] and fn.get("end_line", fn["line"]) <= f["end_line"] and (f["line"], f["end_line"]) != (fn["line"], fn.get("end_line")):
            if best is None or (f["end_line"] - f["line"]) < (best["end_line"] - best["line"]):
                best = f
    _ENC_CACHE[done] = best
    return best


def closure(fn: dict, idents: list[str], sources: list[str], cat: str = "", _depth: int = 0, use_line: int | None = None,
            use_ctl=None) -> dict:
    """함수 안에서 식별자들이 어디서 왔는지 (파라미터/외부입력/필드/미확인) 대입식을 따라 계산.
    sanitizer 를 거친 대입은 따라가지 않고 sanitized 에 근거를 남긴다."""
    res = _empty()
    res["sources"].update(sources)
    seen, work = set(), [(i, use_line, tuple(use_ctl) if use_ctl else None) for i in idents]
    while work:
        v, uline, uctl = work.pop()
        if (v, uline) in seen:
            continue
        if len(seen) > 1500:
            res["unknown"].add("(추적 한도 초과)")
            break
        seen.add((v, uline))
        if v.startswith("()"):
            # 도우미 함수 호출 결과: 같은 레포의 그 함수가 외부 입력을 돌려주면 외부 입력으로 본다
            name = v[2:].lstrip("$")
            if name in fn["assigns"]:                        # const r = make(q); r() — 변수에 든 함수를 부른다
                work.append((name, uline, uctl))
            elif _depth >= 2:
                res["cut"] |= _G is not None and bool(_G.by_name.get((fn["repo"], name))) and not _from_library(fn, name)
            elif _G is not None and not _from_library(fn, name):
                cands = _G.by_name.get((fn["repo"], name), [])[:4]
                for cf in cands:
                    srcs, has = _return_sources(cf, cat, _depth)
                    if srcs:
                        res["sources"].update(f"{name}() 반환값 ← {x}" for x in sorted(srcs)[:2])   # set 순서 고정
                    elif has:
                        res["unknown"].add(f"{name}() 반환값")
            continue
        base = v.split(".")[0].split("[")[0] if not v.startswith("this.") else v
        gd = _guarded(fn, base, cat, uline)
        if gd:
            res["sanitized"].append({"var": v, "line": gd["line"], "text": gd["text"], "names": ["조건 검사"]})
            continue
        if "." in v and not v.startswith("this.") and _safe_field(fn, base, v.split(".")[1].split("(")[0]):
            res["sanitized"].append({"var": v, "line": fn["line"], "text": v, "names": ["필드 검증"]})
            continue
        asg0 = fn["assigns"].get(v) or fn["assigns"].get(base)
        asg = [a for a in asg0 if not a.get("dead")] if asg0 else asg0
        if asg and not v.startswith("this."):
            dk = (id(_G), fn["id"], v if fn["assigns"].get(v) else base, uline, None if uctl is None else _ctl_key(uctl))
            hit = _DOM_CACHE.get(dk)
            if hit is None:
                hit = _DOM_CACHE[dk] = _dominating(asg, uline, uctl)
            asg = hit
        if asg0 and not asg:
            res["sanitized"].append({"var": v, "line": asg0[0]["line"], "text": asg0[0]["text"], "names": ["실행되지 않는 분기 (상수 조건)"]})
            continue
        if asg and all(a.get("guarded") for a in asg):
            res["sanitized"].append({"var": v, "line": asg[0]["line"], "text": asg[0]["text"], "names": ["허용 목록"]})
            continue
        if asg:
            # 마지막 대입이 sanitizer 를 거친 재대입이면 (p = basename(p)) 그 이전 값은 덮어쓴 것으로 본다
            last = max(asg, key=lambda a: a["line"])
            ids_l, srcs_l, san_l = S.effective(last, fn["lang"], cat)
            lc = list(last.get("ctl") or [])
            # 그 재대입이 사용 위치로 가는 모든 경로에 있음. 사용 위치의 ctl 이 없다는 것은 '함수 최상위'라는 뜻이다 (조건 안이 아님) —
            # 전에는 None 을 '모름 → 지배한다' 로 읽어, if 안에서만 basename 을 거친 값도 살균된 것으로 처리했다 (Kubeshark CVE-2026-129235)
            dominates = list(uctl or [])[:len(lc)] == lc
            only_last = bool(san_l) and len(asg) > 1 and dominates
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
                    ids, srcs, san = S.effective(pa, fn["lang"], cat)
                    if san:
                        res["sanitized"].append({"var": v, "line": a["line"], "text": pa["text"], "names": [x["name"] for x in san]})
                    res["sources"].update(srcs)
                    work.extend((i, a["line"], tuple(a.get("ctl") or ())) for i in ids)
                    continue
                ids, srcs, san = _carried(fn, a, cat)
                res["cut"] |= _depth > 0 and _brings_more(fn, a, cat)
                if _depth < 2 and not san:
                    # 연결된 프로젝트 함수/메서드가 외부 입력을 돌려주면 그 값도 출처 (wrapped.get_form_parameter(..) 같은 래퍼)
                    for c in (a.get("calls") or [])[:6]:
                        callee, _rec = _callee_of(fn, c)
                        if callee:
                            rs, _h = _return_sources(callee, cat, _depth)
                            if rs:
                                srcs = list(srcs) + [f"{c['name']}() 반환값 ← {x}" for x in sorted(rs)[:2]]
                if san:
                    res["sanitized"].append({"var": v, "line": a["line"], "text": a["text"],
                                             "names": [s["name"] for s in san]})
                res["via"].append({"var": v, "line": a["line"], "text": a["text"]})
                res["sources"].update(srcs)
                work.extend((i, a["line"], tuple(a.get("ctl") or ())) for i in ids)
            pi = _param_index(fn, base)
            all_san = all(S.effective(a, fn["lang"], cat)[2] for a in asg)
            if pi is not None and not (only_last or all_san) and not _safe_param(fn, fn["params"][pi], cat):
                res["params"].add(pi)
            elif pi is None and (bd := _bound(fn, v if v.startswith("this.") else base)) and not any(          # if (sort == null) sort = "id": 보낸 값이 있으면 그 값이 그대로 남는다
                    not a.get("acc") and (uline is None or a["line"] < uline) and list(uctl or ())[:len(a.get("ctl") or ())] == list(a.get("ctl") or ()) for a in asg0):
                _from_bound(res, fn, v, bd, cat)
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
        elif bd := _bound(fn, v if v.startswith("this.") else base):
            _from_bound(res, fn, v, bd, cat)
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
                    c2 = closure(wf, list(a.get("idents") or []), list(a.get("sources") or []), cat, _depth=_depth + 1, use_line=a.get("line", 0) + 1)
                    res["sources"].update(c2["sources"])
                    res["sanitized"].extend(c2["sanitized"])
                    if c2["params"] or c2["unknown"] or c2["fields"]:
                        res["fields"].add(v)
                res["via"].append({"var": v, "line": writes[0][1].get("line", 0), "text": f"(필드 {fname} 에 대입된 값)"})
        elif v.startswith("this."):
            res["fields"].add(v)
        elif base in NON_DATA or base.startswith("__") or _is_const(fn, base) or _is_module(fn, base) or                 (fn["lang"] in ("java", "kotlin") and (base in _JAVA_PKG_ROOTS or _java_pkg_token(fn, base))):
            continue
        elif not (base[:1].isupper()):
            enc = _enclosing(fn) if _depth < 3 else None
            if enc is not None and (base in (enc.get("assigns") or {}) or base in (enc.get("params") or [])):
                c2 = closure(enc, [v], [], cat, _depth=_depth + 1, use_line=fn["line"])     # 바깥 함수의 변수 (클로저)
                res["sources"].update(c2["sources"])
                res["sanitized"].extend(c2["sanitized"])
                res["via"].append({"var": v, "line": fn["line"], "text": f"(바깥 함수 {enc['name']} 의 변수)"})
                res["via"].extend(c2["via"][:4])
                if c2["params"] or c2["unknown"]:
                    res["unknown"].add(v)
                if c2["params"]:
                    res["outer"].setdefault(enc["id"], set()).update(c2["params"])
                for k, ps in c2["outer"].items():
                    res["outer"].setdefault(k, set()).update(ps)
            elif _module_literal(fn, base):
                continue        # 파일 수준에서 리터럴로만 정해지는 이름 (const grepBin = '/usr/bin/grep'): 외부 값이 아니다
            elif _config_field(fn, base):
                continue        # @Value("${...}") / @ConfigurationProperties 로 주입된 설정값: 요청 입력이 아님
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


def _args_closure(fn: dict, args: list[dict], cat: str, line: int) -> dict:
    ids, srcs, sans = [], [], []
    for a in args:
        i, s, san = _carried(fn, a, cat)
        ids += i
        srcs += s
        sans += san
    cl = closure(fn, ids, srcs, cat, use_line=line)
    for s in sans:
        cl["sanitized"].append({"var": "(인자)", "line": line, "text": s["text"], "names": [s["name"]]})
    return cl


class Tracer:
    def __init__(self, g: Graph):
        global _G
        _CONST_RET.clear()
        _RET_FLOW.clear()
        _RET_MORE.clear()
        _ENC_CACHE.clear()
        _DOM_CACHE.clear()
        _CALLEE_IDX.clear()
        _PKG_CACHE.clear()
        self.g = g
        _G = g
        S.CONST_MAP_NAMES = self._const_map_names(g)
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

    @staticmethod
    def _const_map_names(g) -> set:
        """모듈 수준에서 사전 리터럴로만 정의되고 어떤 함수에서도 다시 대입되지 않는 Python 대문자 이름 (허용 목록 매핑용 상수)."""
        ok, bad = set(), set()
        for fn in g.funcs.values():
            if fn.get("lang") != "python":
                continue
            for name, asg in (fn.get("assigns") or {}).items():
                if not (name[:1].isupper() and name.upper() == name and len(name) >= 2):
                    continue
                if fn.get("kind") == "file" and asg and all((x.get("text") or "").lstrip().startswith("{") for x in asg):
                    ok.add(name)
                else:
                    bad.add(name)
        return ok - bad

    def _fn_label(self, fid: str) -> str:
        fn = self.g.funcs.get(fid)
        if not fn:
            return fid
        return f"{fn['cls'] + '.' if fn['cls'] else ''}{fn['name']}"

    def _auth(self, fid: str) -> dict:
        return self.g.auth.get(fid) or {"status": "UNKNOWN", "decisive": None, "evidence": []}

    def _entry_terminal(self, fid: str) -> tuple[str, list[dict]]:
        e = self.g.entries[fid]
        ex = self.g.exposure.get(fid, {"status": "INTERNAL", "matches": []})
        au = self._auth(fid)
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
              cat: str = "", params: set | None = None, pre_sanitized: list | None = None) -> dict | None:
        g = self.g
        fn = g.funcs[start_fid]
        if params is not None:
            cl = _empty()
            cl["params"] = set(params)
            cl["sources"] = set(sources)
        else:
            cl = closure(fn, idents, sources, cat, use_line=first_step.get("line"), use_ctl=first_step.get("ctl"))
        cl["sanitized"] = (pre_sanitized or []) + cl["sanitized"]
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
        first_step = {**first_step, "flow": _flow_text(fn, cl)}
        q = deque()

        def push(fid, ncl, path, conf, src_hit):
            # PROTO 는 잇지 않는다: 도구 분배 함수 하나로 `out[k] = v` 같은 한 겹 대입이 모두 걸려 검토만 늘었다
            if not (ncl["sources"] or src_hit) and cat != "PROTO":
                for oid in sorted(ncl["outer"]):          # 화살표 함수가 잡아 쓴 바깥 함수의 인자: 그 함수에서부터 이어 간다
                    ofn = g.funcs[oid]
                    names = ", ".join(ofn["params"][i] for i in sorted(ncl["outer"][oid]) if i < len(ofn["params"]))
                    q.append((oid, "taint", frozenset(ncl["outer"][oid]), path + [{
                        "kind": "closure", "fid": oid, "repo": ofn["repo"], "file": ofn["file"], "line": ofn["line"], "code": "",
                        "confidence": "high", "label": self._fn_label(oid), "flow": f"안쪽 함수가 바깥 함수의 인자를 그대로 씀: {names}"}],
                        conf, False))
            if ncl["sources"] or src_hit:
                q.append((fid, "reach", frozenset(), path, conf, True))
            elif ncl["params"]:
                q.append((fid, "taint", frozenset(ncl["params"]), path, conf, False))
            elif ncl["fields"] or ncl["unknown"]:
                q.append((fid, "reach", frozenset(), path, _min_conf(conf, "low"), False))
            else:
                q.append((fid, "reach", frozenset(), path, conf, False))

        push(start_fid, cl, [first_step], "high", False)
        seen = set()
        states = 0
        while q and len(terminals) < MAX_TERMINALS:
            fid, mode, idx, path, conf, src_hit = q.popleft()
            key = (fid, mode, idx)
            if key in seen:
                continue
            seen.add(key)
            states += 1
            if states > MAX_STATES or len(path) > MAX_DEPTH:
                terminals.append({"verdict": "LIMIT", "steps": path, "confidence": conf, "source": src_hit})
                continue
            cur = g.funcs[fid]
            if fid in g.entries:
                verdict, tsteps = self._entry_terminal(fid)
                terminals.append({"verdict": verdict, "steps": path + tsteps,
                                  "confidence": min([conf] + [s.get("confidence", "high") for s in tsteps],
                                                    key=lambda c: CONF_RANK.get(c, 3)),
                                  "source": src_hit or bool(idx) or mode == "taint",
                                  "auth": tsteps[0].get("auth", "UNKNOWN"), "auth_sub": tsteps[0].get("auth_sub")})
                if verdict in ("EXTERNAL", "FRONTEND_CALLED", "DIRECT_FILE"):
                    continue
                callers = [e for e in g.rev.get(fid, []) if e["type"] in ("http", "event")]
                path = path + [tsteps[0]]
            else:
                callers = g.rev.get(fid, [])
            if mode == "taint" and cur.get("kind") == "anon" and (self._LOCAL_LIST.search(cur.get("name", "")) or
                                                                 self._local_list_callback(cur)):
                continue                         # fs.readdirSync(__dirname).forEach(f => ...) : 로컬 파일 목록 (외부 값 아님)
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
                    c = g.calls[e["call_idx"]] if "call_idx" in e else None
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
                if mode == "reach":
                    ncl = _empty()
                    flow = "도달성만 추적 (값 흐름은 이미 확인됨)" if src_hit else "도달성만 추적"
                else:
                    call = g.calls[e["call_idx"]] if "call_idx" in e else None
                    if e.get("all_params") or call is None:
                        ncl = _empty()
                        ncl["params"] = set(range(len(caller["params"])))
                        if not ncl["params"]:
                            ncl["unknown"] = {"?"}
                    else:
                        args = []
                        if e["type"] in ("http", "event") or e.get("args_all"):
                            args = call["args"]
                        elif e.get("mybatis_args_from"):
                            args = call["args"][e["mybatis_args_from"]:]
                        else:
                            for i in idx:
                                pname = cur["params"][i] if i < len(cur["params"]) else None
                                named = [a for a in call["args"] if a.get("name") and a.get("name") == pname]
                                if named:
                                    args += named
                                elif i < len(call["args"]) and not call["args"][i].get("name"):
                                    args.append(call["args"][i])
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
                if mode == "reach":
                    q.append((e["src"], "reach", frozenset(), path + [step], new_conf, src_hit))
                else:
                    push(e["src"], ncl, path + [step], new_conf, False)
        return self._finalize(terminals, pruned, states)

    @staticmethod
    def _finalize(terminals, pruned, states):
        if not terminals:
            return None
        terminals.sort(key=lambda t: (VERDICT_RANK[t["verdict"]], t["source"], CONF_RANK.get(t["confidence"], 0),
                                      -AUTH_WEIGHT.get(t.get("auth", "UNKNOWN"), 1) * -1, -len(t["steps"])),
                       reverse=True)
        best = terminals[0]
        return {"verdict": best["verdict"], "verdict_label": VERDICT_LABEL[best["verdict"]],
                "confidence": best["confidence"], "source_confirmed": any(t["source"] for t in terminals),
                "auth": best.get("auth", "UNKNOWN"), "auth_sub": best.get("auth_sub"),
                "auth_label": AUTH_LABEL.get(best.get("auth_sub") or best.get("auth", "UNKNOWN")),
                "sanitized_paths": sum(1 for t in terminals if t["verdict"] == "SANITIZED"),
                "paths": terminals[:12], "path_count": len(terminals), "pruned": pruned[:20],
                "pruned_count": len(pruned), "states": states}

    def trace_sink(self, sink: dict) -> dict | None:
        fn = self.g.funcs[sink["fid"]]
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
        cat = sink["cat"]
        if sink.get("taint_params") is not None:
            tp = set(sink["taint_params"]) or set(range(len(fn["params"])))
            res = self.trace(sink["fid"], first, [], [], cat, params=tp)
        else:
            ids, srcs, sans = [], [], []
            for a in sink["args"]:
                i, s, san = _carried(fn, a, cat)
                ids, srcs, sans = ids + i, srcs + s, sans + san
            pre = [{"var": "(sink 인자)", "line": sink["line"], "text": x["text"], "names": [x["name"]]} for x in sans]
            res = self.trace(sink["fid"], first, ids, srcs, cat, pre_sanitized=pre)
        if res is not None and res["verdict"] == "SANITIZED" and cat == "SQLI" and sink.get("taint_params") is None:
            res = self._unquoted_escape_retry(sink, fn, first, res) or res
        if res is None:
            return None
        if res["verdict"] in ("NO_CALLER", "LIMIT") and self.g.role(sink["repo"]) == "frontend" and \
                not self.g._SERVER_FILE.search(sink["file"]) and sink["cat"] in ("XSS", "REDIRECT", "CODE", "PROTO"):
            res["verdict"], res["verdict_label"] = "CLIENT_SIDE", VERDICT_LABEL["CLIENT_SIDE"]
        score = S.SEV_WEIGHT.get(sink["sev"], 2) * VERDICT_WEIGHT[res["verdict"]] * \
            (1.3 if res["source_confirmed"] else 1.0) * {"high": 1.0, "medium": 0.85, "low": 0.65}[res["confidence"]] * \
            AUTH_WEIGHT.get(res["auth"], 1.0)
        return {"id": f"{sink['repo']}:{sink['file']}:{sink['line']}:{sink['rule']}", "sink": sink,
                "category": S.CATEGORIES.get(sink["cat"], sink["cat"]), "score": round(score, 2), **res,
                "fn_label": self._fn_label(sink["fid"]), "lang": fn["lang"]}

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
                  not re.search(r"(=|\bIN\s*\()\s*'\s*\{?\$\w+", t, re.I) for t in texts)
        if not unq:
            return None
        S.DISABLED_SANITIZERS.update(esc)
        try:
            ids, srcs, sans = [], [], []
            for a in sink["args"]:
                i, s_, san = S.effective(a, fn["lang"], "SQLI")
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
    if not fn or fn.get("kind") == "file" or g._NONPROD_PATH.search(fn["file"]):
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
        else:
            if ck is not None:
                ck.start(keys[i])
            r = t.trace_sink(s)
            if r is None and s.get("lib_fallback"):
                r = _no_caller_result(t, s)          # 라이브러리 내부 함수: 호출자가 없어도 위치를 남김 (공개 함수가 곧 입력 지점)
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
                    not (r.get("verdict") == "SANITIZED" and r.get("sanitized_paths")):
                # SANITIZED = 외부 입력이 살균을 거쳐 도달 → 소스가 있었던 경우라 감사 기록으로 남긴다
                # XSS 출력/echo 류: 외부 입력이 확인될 때만 보고 (DB 값/상수 출력 노이즈 방지) — 판정 요약은 보관
                p0 = (r.get("paths") or [{}])[0]
                drop = {"reason": "출력류 sink 인데 외부 입력이 확인되지 않음 (외부 입력 확인 시에만 보고)",
                        "verdict": r.get("verdict"), "confidence": r.get("confidence"), "fn": r.get("fn_label"),
                        "path": [st.get("label", "")[:80] for st in (p0.get("steps") or [])[:6]]}
                r = None
            if r and s.get("cat") == "SQLI" and r.get("verdict") == "NO_CALLER" and _only_config_idents(s):
                # 호출자가 없고 끼워진 것이 설정에서 온 식별자(테이블·스키마 이름, 자리표시자 목록)뿐: 외부가 정할 수 없는 값이다.
                # 호출자가 있거나 외부 입력이 확인되면 여기 오지 않는다 (테이블 이름을 요청에서 받는 경우는 그대로 보고).
                drop = {"reason": "SQL 에 끼워진 값이 설정 식별자(테이블·스키마 이름)뿐이고 호출자가 없음", "verdict": r.get("verdict")}
                r = None
            if ck is not None:
                ck.add(keys[i], r if r is not None else {"_drop": drop})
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
