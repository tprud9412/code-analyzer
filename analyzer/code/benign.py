"""위험해 보이지만 모양만으로 문제가 아님을 알 수 있는 값 (규칙들이 같이 쓰는 거르개).

기준: 저장소 이름·경로 관습이 아니라 **값과 이름의 모양**으로만 판단한다. 요청에서 온 값이 보이면 거르지 않는다.
정규식을 쓰지 않는다 (낱말 집합과 문자열 검사만).
"""
from __future__ import annotations

from .abuse import _words_of

# 상수 이름이 이 낱말로 끝나면 값은 비밀이 아니라 '이름·자리·종류' 다 (apiKeyFieldID, ClientSecretCol, InstallSecretFileName, privateKeyPath)
_LABEL_TAIL = frozenset(("col", "column", "table", "name", "filename", "path", "file", "prefix", "suffix", "type", "field", "header", "param",
                         "label", "title", "placeholder", "hint", "message", "msg", "template", "tmpl", "selector", "route", "endpoint", "event",
                         "sequence", "url", "uri", "algorithm", "algo"))
_LABEL_HEAD = frozenset(("tmpl", "template", "msg", "message", "err", "error", "label", "query", "event", "column", "table"))
# 입력 검증 규칙·자료형·속성 이름 (Laravel 'required|min:8', 스키마 "TEXT", 설정 종류 'readonly')
_RULE_WORDS = frozenset(("required", "nullable", "sometimes", "confirmed", "filled", "present", "string", "numeric", "integer", "boolean", "hashed",
                         "encrypted", "bcrypt", "readonly", "writable", "text", "varchar", "number", "optional", "object", "array"))
_FILE_EXT = (".asc", ".pem", ".key", ".crt", ".cer", ".json", ".yml", ".yaml", ".txt", ".html", ".tmpl", ".p12", ".jks", ".env", ".conf", ".ini",
             ".pub", ".db", ".toml")
# 이 폴더의 계정·비밀번호는 시험·부하 측정·개발용 컨테이너의 것이다
_DEV_DIRS = frozenset((".devcontainer", ".circleci", ".github", ".gitlab", "behat", "benchmark", "benchmarks", "load-test", "loadtest", "load_test",
                       "demodata", "test-utils", "test_utils", "testutils", "stories", "storybook", "mirage"))


def dev_only_path(rel: str) -> bool:
    parts = (rel or "").replace(chr(92), "/").lower().split("/")
    return any(p in _DEV_DIRS for p in parts[:-1]) or parts[-1].endswith((".stories.ts", ".stories.js", ".stories.tsx"))


def _tail_word(name: str) -> tuple[str, str]:
    """이름의 (첫 낱말, 끝 낱말). 끝의 ID 는 앞 낱말까지 본다 (passwordFieldID → field)"""
    s, out, cur = name or "", [], ""
    for i, ch in enumerate(s):
        if ch in "_-.":
            if cur:
                out.append(cur)
            cur = ""
        elif ch.isupper() and cur and (not cur[-1].isupper() or s[i + 1:i + 2].islower()):
            out.append(cur)
            cur = ch
        else:
            cur += ch
    if cur:
        out.append(cur)
    out = [w.lower() for w in out]
    if len(out) >= 2 and out[-1] == "id" and out[-2] in _LABEL_TAIL:
        out.pop()
    return (out[0], out[-1]) if out else ("", "")


def label_not_secret(name: str, v: str) -> bool:
    """name = "v" 가 비밀값이 아니라 이름표·경로·검증 규칙·선택자인가"""
    if not v:
        return False
    first, last = _tail_word(name)
    digits = sum(ch.isdigit() for ch in v)
    # 이름이 이름표라고 말하고, 값도 난수처럼 보이지 않는다 (숫자 섞인 긴 값이면 그대로 올린다)
    if (last in _LABEL_TAIL or first in _LABEL_HEAD) and digits <= 3:
        return True
    if "passwordless" in name.lower().replace("_", "") and digits <= 3:
        return True
    low = v.lower()
    if any(seg.split(":", 1)[0] in _RULE_WORDS for seg in low.split("|")) and ("|" in v or low in _RULE_WORDS):
        return True
    if v[0] == "[" and v[-1] == "]" or v[0] == "%" and v[-1] == "%" and len(v) > 2 or v[0] == "#" and v.count("_") >= 2 and not digits:
        return True
    if v[-1] in ":/." and v[:-1].replace("-", "").replace("_", "").replace("/", "").replace(".", "").isalpha():
        return True                                            # 저장소 키 앞머리 ("saml-session:", "secret_id_local/")
    if low.endswith(_FILE_EXT) and digits <= 3:
        return True
    return "abcdefghijklmnopqrstuvwxyz" in low                 # 인코딩 표 (base64 알파벳)


def wordy_key(name: str, v: str) -> bool:
    """이름이 '키' 라고만 할 뿐 비밀이라는 말이 없고, 값이 낱말을 이은 것 (localStorage 키 'admin.v1.dataBrowser.search')"""
    low = (name or "").lower()
    if "public" in low or "publishable" in low or "sitekey" in low.replace("_", ""):
        return True                                            # 공개하라고 만든 키
    if any(w in low for w in ("secret", "passw", "private", "apikey", "api_key", "encrypt", "sign", "access")):
        return False
    segs = [s for s in v.replace("-", ".").replace("_", ".").split(".") if s]
    if len(segs) < 2 or sum(ch.isdigit() for ch in v) > 3:
        return False
    return all(s.isalpha() or len(s) <= 8 for s in segs) and max(len(s) for s in segs) <= 32


def fixed_include(text: str) -> bool:
    """include/require 대상이 '기준 폴더 + 고정 파일 이름' 인가: $global['systemRootPath'] . 'objects/video.php',
    $this->getProjectDir() . '/vendor/autoload.php'. 앞부분이 폴더를 뜻하는 이름이고 뒤가 리터럴 하나일 때만."""
    t = (text or "").strip().rstrip(";").strip()
    while t.startswith("(") and t.endswith(")"):
        t = t[1:-1].strip()
    for kw in ("include_once", "require_once", "include", "require"):
        if t.startswith(kw):
            t = t[len(kw):].strip()
            break
    if t.startswith("(") and t.endswith(")"):
        t = t[1:-1].strip()
    if not t or t[-1] not in "'\"" or any(w in t for w in ("$_", "request", "Request", "input(")):
        return False
    q = t[-1]
    i = t.rfind(q, 0, len(t) - 1)
    lit = t[i + 1:-1]
    base = t[:i].rstrip()
    if i <= 0 or not base.endswith(".") or "$" in lit and q == '"' or "{" in lit or "/" not in lit or not lit.endswith((".php", ".inc", ".phtml")):
        return False
    base = base[:-1].strip()
    if base.count("$") > 1 or " . " in base or "?" in base:
        return False
    w = _words_of(base.replace("[", "/").replace("]", "/").replace("'", "/").replace('"', "/").replace("$", "/").replace("->", "/").replace("(", "/")
                  .replace(")", "/"))
    return bool(w & {"root", "rootpath", "basepath", "abspath", "basedir", "rootdir", "projectdir", "docroot", "documentroot", "homedir"})


_TAGS = frozenset(("a", "abbr", "article", "aside", "audio", "b", "base", "blockquote", "body", "br", "button", "canvas", "caption", "center", "code",
                   "dd", "details", "div", "dl", "dt", "em", "embed", "fieldset", "figure", "font", "footer", "form", "frame", "h1", "h2", "h3", "h4", "h5",
                   "h6", "head", "header", "hr", "html", "i", "iframe", "img", "input", "label", "legend", "li", "link", "main", "marquee", "math", "meta",
                   "nav", "object", "ol", "option", "p", "pre", "s", "script", "section", "select", "small", "span", "strong", "style", "sub", "sup", "svg",
                   "table", "tbody", "td", "template", "textarea", "tfoot", "th", "thead", "title", "tr", "tt", "u", "ul", "video", "!doctype"))


def html_literal(text: str) -> bool:
    """문자열 리터럴 안에 HTML 태그가 있는가. 타입 인자(useSWR<Type>, new ArrayList<String>())·정규식(/</g)·JSX 는 문자열이 아니다."""
    t, i, n = text or "", 0, len(text or "")
    while i < n:
        q = t[i]
        if q not in "'\"`":
            i += 1
            continue
        j = i + 1
        while j < n and t[j] != q:
            j += 2 if t[j] == chr(92) else 1
        seg, k = t[i + 1:j], 0
        while True:
            k = seg.find("<", k)
            if k < 0:
                break
            m = k + 1
            while m < len(seg) and seg[m] in " /":
                m += 1
            e = m
            while e < len(seg) and (seg[e].isalnum() or seg[e] == "!"):
                e += 1
            if seg[m:e].lower() in _TAGS and (e >= len(seg) or not seg[e] in "-_.:"):
                return True
            k += 1
        i = j + 1
    return False


# 동사 뒤에 오면 상태 변경이 아니라 이름·판별인 낱말
_NOT_ACT = {"issue": {"state", "type", "assign", "list", "count", "label", "labels", "id", "tracker", "template", "index", "comment", "comments", "link",
                      "url", "key", "number"},
            "accept": {"header", "headers", "json", "language", "languages", "encoding", "type", "types", "html", "loop"},
            "mark": {"modified", "dirty", "up", "position", "event", "line", "text"},
            "complete": {"at", "date", "path", "name", "list", "ness"}, "cancel": {"button", "url", "able", "animation", "frame"},
            "publish": {"date", "at", "url", "event", "events"}, "pay": {"load"}, "ship": {"date"}, "transfer": {"encoding", "size"},
            "verify": {"connect", "credential", "yaml", "json", "xml", "config", "format", "schema", "input", "param", "path", "url", "host", "access", "permission", "integrity", "version", "size"},
            "reject": {"unknown", "invalid", "unsupported", "malformed"}, "unlock": {"osthread"}}
_SAME_STEM = ("markdown", "marker", "market", "markup", "payload", "issuer", "shipment", "transferr", "accepts", "acceptable", "acceptor", "issues",
              "publisher", "verifier", "completion", "activated", "completed", "canceled", "cancelled", "publication", "charger", "charges")


def not_state_change(c: dict, lang: str = "") -> bool:
    """승인·취소·발행으로 읽히지만 업무 상태를 바꾸는 호출이 아닌 것: acceptsJson(), Markdown2HTML(), defer cancel(), mu.Unlock()"""
    n, code = c.get("name") or "", (c.get("code") or "").strip()
    low, args, recv = n.lower(), c.get("args") or [], c.get("recv") or ""
    if low.startswith(_SAME_STEM):
        return True
    for v, tails in _NOT_ACT.items():
        if low.startswith(v) and low[len(v):].lstrip("_").startswith(tuple(t for t in tails if len(t) > 2)) and len(low) > len(v):
            return True
    if low == "cancel" and not args and (not recv or code.startswith("defer ")) or low == "settle" and not recv:
        return True                                            # context 취소 함수 · Promise 마무리 콜백
    if low in ("unlock", "runlock") and not args or code.startswith("defer ") and low in ("unlock", "runlock", "cancel"):
        return True                                            # 뮤텍스
    if low == "accept" and lang in ("java", "kotlin"):
        return True                                            # Consumer.accept
    if low == "confirm" and args and str(args[0].get("text") or "")[:1] in "'\"`" and lang in ("php", "js", "ts", "javascript", "typescript"):
        return True                                            # 묻는 창 confirm("지울까요?")
    return False
