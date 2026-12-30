"""알려진 취약 함수의 복제본 탐지 (패치 서명 방식 — VUDDY / MOVERY / FIRE 의 생각을 줄 단위로 옮긴 것).

서명 하나 = 어떤 CVE 의 패치 전 함수 + 패치가 지운 줄 + 패치가 넣은 줄.
검사 대상 함수가 아래를 모두 만족할 때만 보고한다.
  1) 패치가 지운 줄 가운데 의미 있는 줄(essential)이 전부 들어 있다
  2) 패치가 넣은 줄이 하나도 없다 (이미 고친 함수는 보고하지 않는다)
  3) 패치 전 함수와 줄 단위로 충분히 닮았다 (Jaccard ≥ SIM_MIN)

정규화는 VUDDY 수준이다: 주석과 공백을 지우고, 식별자·리터럴은 그대로 둔다 (추상화 없음).
줄은 원본의 줄이 아니라 문장 단위로 다시 자른다 (중괄호 언어는 ; { } 에서, Python 은 논리 줄에서) —
줄바꿈·들여쓰기를 바꾼 복사본도 같은 줄 집합이 되게 하려는 것이다.

정확도가 우선이다: 애매하면 보고하지 않는다. 서명 쪽 조건(_sig_ok)과 대상 쪽 조건(match) 둘 다 보수적으로 잡았다.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

SIM_MIN = 0.5          # 패치 전 함수와의 줄 Jaccard 하한
TOK_MIN = 0.4          # 토큰 Jaccard 사전 거름 (줄 Jaccard 보다 싸고 항상 더 느슨하다)
MIN_LINES = 5          # FIRE: 정규화 후 5줄 미만 함수는 서명도 대상도 되지 않는다
MAX_LINES = 300        # 서명으로 삼는 함수의 최대 줄 수 (원본 기준)
DEFAULT_DB = Path(__file__).resolve().parent / "data" / "clone_signatures.json"
ENV_DB = "CA_CLONE_SIGS"   # 서명 파일 경로를 바꾼다. "off" 면 끈다

_FAMILY = {
    "python": "python", "py": "python",
    "java": "java", "kotlin": "kotlin", "kt": "kotlin",
    "php": "php",
    "js": "js", "ts": "js", "javascript": "js", "typescript": "js", "tsx": "js", "jsx": "js",
    "go": "go", "c": "c", "cpp": "c", "c++": "c", "csharp": "cs", "cs": "cs", "ruby": "ruby", "rb": "ruby",
    "swift": "swift", "rust": "rust",
}
_EXT_FAMILY = {
    ".py": "python", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".php": "php", ".phtml": "php", ".inc": "php",
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js",
    ".go": "go", ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c", ".cs": "cs", ".swift": "swift", ".rs": "rust",
}
# 줄바꿈이 문장 끝이 될 수 있는 중괄호 언어
_NL_FAMS = {"js", "go", "kotlin", "swift"}
# 정규화를 지원하는 언어 (Ruby 등 end 로 닫는 언어는 뺀다)
SUPPORTED = {"python", "java", "kotlin", "php", "js", "go", "c", "cs", "swift", "rust"}

# redos.analyze → SAFE 확인 (tests/clone_test.py 가 매번 다시 확인한다)
RE_WORD = r"[A-Za-z_$][A-Za-z0-9_$]*"
_WORD = re.compile(RE_WORD)

_WORDCH = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_CONT_END = frozenset(",.+-*/%=&|?:<>!^~([")
_CONT_START = frozenset(".?:&|,=)]")

# 그 자체로는 아무것도 가리키지 못하는 낱말 — 이런 낱말만으로 된 줄은 essential 이 될 수 없다
_KEYWORDS = frozenset("""
return else break continue pass try finally do end null none true false nil undefined default this self void
if elif endif fi then catch except throw raise new var let const final static public private protected async await
function def func fn exit die case switch while for in of yield is not and or int string bool boolean err error e ex
ok res result ret response data value val i j k n x y s tmp temp next done callback cb args kwargs len
""".split())
# 줄 전체가 로그/출력 호출 하나뿐이면 essential 이 아니다 (어디에나 있는 줄)
_LOG_PREFIX = (
    "console.", "log.", "logger.", "logging.", "_logger.", "self.logger.", "self.log.", "self._logger.", "this.logger.",
    "this.log.", "$this->logger->", "$this->log->", "$logger->", "system.out.", "system.err.", "print(", "println(",
    "printf(", "fmt.print", "fmt.fprint", "error_log(", "var_dump(", "print_r(", "debug(", "slog.", "klog.", "logrus.",
    "glog.", "zap.", "log::", "timber.", "trigger_error(", "e.printstacktrace(", "warn(", "syslog(",
)
_IMPORT_PREFIX = ("import ", "from ", "use ", "package ", "#include", "require(", "require_once", "include_once", "namespace ",
                  "export*", "export{")


def family(lang: str | None, path: str = "") -> str:
    """분석기/진실 파일의 언어 이름 → 비교 단위(계열). 확장자가 있으면 확장자가 우선."""
    dot = path.rfind(".")
    if dot >= 0:
        f = _EXT_FAMILY.get(path[dot:].lower())
        if f:
            return f
    return _FAMILY.get((lang or "").lower(), (lang or "").lower())


def norm_lines(src: str, fam: str) -> list[tuple[str, int]]:
    """소스 → [(정규화한 문장, 그 문장이 시작하는 줄 번호(0 부터))].

    주석 제거, 공백 제거 (두 낱말 사이의 공백 하나만 남긴다), 문자열 리터럴은 그대로.
    기호만 있는 문장(}, ); 등)과 문서 문자열만 있는 문장은 버린다. 문장 끝의 ; 는 뗀다.
    """
    py = fam == "python"
    php = fam == "php"
    nl_stmt = fam in _NL_FAMS
    out: list[tuple[str, int]] = []
    cur: list[str] = []
    state = {"line0": 0, "ncode": 0, "nstr": 0}
    n = len(src)
    i = 0
    line = 0
    depth = 0
    stack: list[int] = []
    space = False

    def flush() -> None:
        if cur:
            t = "".join(cur)
            while t.endswith(";"):
                t = t[:-1]
            only_str = py and state["nstr"] == 1 and state["ncode"] == 0
            if not only_str and any(ch.isalnum() for ch in t):
                out.append((t, state["line0"]))
            cur.clear()
        state["ncode"] = 0
        state["nstr"] = 0

    def put(piece: str, is_str: bool = False) -> None:
        nonlocal space
        if not cur:
            state["line0"] = line
        elif space and piece[0] in _WORDCH and cur[-1][-1] in _WORDCH:
            cur.append(" ")
        space = False
        cur.append(piece)
        if is_str:
            state["nstr"] += 1
        else:
            state["ncode"] += 1

    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            space = True
            if py:
                if depth == 0:
                    flush()
            elif nl_stmt and depth == 0 and cur:
                last = cur[-1]
                cont = last[-1] in _CONT_END and not (last[-1] in "+-" and len(cur) > 1 and cur[-2][-1] == last[-1])
                if not cont:
                    j = i
                    while j < n and src[j] in " \t\r\n":
                        j += 1
                    nx = src[j] if j < n else ""
                    nx2 = src[j + 1] if j + 1 < n else ""
                    if nx in _CONT_START or (nx in "+-" and nx2 != nx) or (nx == "{"):
                        cont = True
                if not cont:
                    flush()
            continue
        if c in " \t\r\f\v":
            space = True
            i += 1
            continue
        if py and c == "\\" and i + 1 < n and src[i + 1] in "\r\n":
            i += 1                                  # 줄 잇기: 다음 줄바꿈은 공백으로
            while i < n and src[i] != "\n":
                i += 1
            if i < n:
                i += 1
                line += 1
            space = True
            continue
        # 주석
        if (py and c == "#") or (php and c == "#" and src[i + 1:i + 2] != "["):
            while i < n and src[i] != "\n":
                i += 1
            continue
        if not py and c == "/" and i + 1 < n:
            d = src[i + 1]
            if d == "/":
                while i < n and src[i] != "\n":
                    i += 1
                continue
            if d == "*":
                j = src.find("*/", i + 2)
                j = n if j < 0 else j + 2
                line += src.count("\n", i, j)
                i = j
                space = True
                continue
        # 문자열
        if c in "\"'" or (c == "`" and not py and not php):
            if py and src.startswith(c * 3, i):
                j = src.find(c * 3, i + 3)
                while j > 0 and src[j - 1] == "\\" and src[j - 2:j - 1] != "\\":
                    j = src.find(c * 3, j + 1)
                j = n if j < 0 else j + 3
            else:
                multi = php or c == "`"
                j = i + 1
                while j < n:
                    ch = src[j]
                    if ch == "\\":
                        j += 2
                        continue
                    if ch == c:
                        j += 1
                        break
                    if ch == "\n" and not multi:
                        break
                    j += 1
                j = min(j, n)
            lit = src[i:j]
            put(lit, True)
            line += lit.count("\n")
            i = j
            continue
        if c in "([" or (py and c == "{"):
            depth += 1
            put(c)
            i += 1
            continue
        if c in ")]" or (py and c == "}"):
            depth = depth - 1 if depth > 0 else 0
            put(c)
            i += 1
            continue
        if not py:
            if c == "{":
                j = i + 1
                while j < n and src[j] in " \t\r\n":
                    j += 1
                if j < n and src[j] == "}":         # 빈 {} 는 값이다 (문장 경계가 아니다)
                    put("{}")
                    line += src.count("\n", i, j)
                    i = j + 1
                    continue
                put(c)
                flush()
                stack.append(depth)
                depth = 0
                i += 1
                continue
            if c == "}":
                flush()
                depth = stack.pop() if stack else 0
                i += 1
                continue
        if c == ";" and depth == 0:
            flush()
            i += 1
            continue
        # 낱말은 통째로 (속도)
        if c in _WORDCH:
            j = i + 1
            while j < n and src[j] in _WORDCH:
                j += 1
            put(src[i:j])
            i = j
            continue
        put(c)
        i += 1
    flush()
    return out


def words(text: str) -> list[str]:
    return _WORD.findall(text)


def is_trivial(line: str) -> bool:
    """서명의 근거가 될 수 없는 줄: 낱말이 없거나, 흔한 낱말뿐이거나, 로그 호출·import 한 줄."""
    ws = words(line)
    if not ws:
        return True
    low = line.lower()
    if low.startswith(_LOG_PREFIX) or low.startswith(_IMPORT_PREFIX):
        return True
    if all(w.lower() in _KEYWORDS for w in ws):
        return True
    return len(line) < 8


def _strong(line: str) -> bool:
    ws = [w for w in words(line) if w.lower() not in _KEYWORDS]
    return len(ws) >= 3 and len(words(line)) >= 4 and len(line) >= 16


def essential_ok(ess: list[str]) -> bool:
    """서명의 취약 줄이 충분히 특징적인가. 낱말 4개 이상인 줄이 하나는 있어야 하고,
    그런 줄이 하나뿐이면 그 줄이 길어야 한다 (짧은 한 줄짜리 서명은 무관한 코드와 맞기 쉽다)."""
    strong = [l for l in ess if _strong(l)]
    if not strong:
        return False
    if len(strong) >= 2:
        return True
    return len(strong[0]) >= 24 and len(set(words(strong[0]))) >= 4


def diff_lines(pre: list[str], post: list[str]) -> tuple[list[str], list[str]]:
    """정규화한 줄 집합의 차이 → (패치가 지운 줄, 패치가 넣은 줄). 순서 유지, 중복 제거."""
    spre, spost = set(pre), set(post)
    deleted, added, seen = [], [], set()
    for l in pre:
        if l not in spost and l not in seen:
            seen.add(l)
            deleted.append(l)
    seen = set()
    for l in post:
        if l not in spre and l not in seen:
            seen.add(l)
            added.append(l)
    return deleted, added


def make_signature(pre_src: str, post_src: str, lang: str, **meta) -> tuple[dict | None, str]:
    """패치 전/후 함수 소스 → (서명 | None, 버린 이유). 서명은 JSON 으로 그대로 저장할 수 있다."""
    fam = family(lang, meta.get("path", ""))
    if fam not in SUPPORTED:
        return None, "unsupported-lang"
    pre = [t for t, _ in norm_lines(pre_src, fam)]
    post = [t for t, _ in norm_lines(post_src, fam)]
    if len(pre) < MIN_LINES:
        return None, "short"
    deleted, added = diff_lines(pre, post)
    if not deleted:
        return None, "add-only"
    ess = [l for l in deleted if not is_trivial(l)]
    if not ess:
        return None, "trivial-deleted"
    if not essential_ok(ess):
        return None, "generic-essential"
    sig = {"id": meta.get("id", ""), "lang": fam, "name": meta.get("name", ""), "cat": meta.get("cat", "CUSTOM"),
           "url": meta.get("url", ""), "repo": meta.get("repo", ""), "path": meta.get("path", ""),
           "lines": pre, "del": ess, "add": [l for l in added if not is_trivial(l)]}
    return sig, ""


def _jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    return inter / (len(a) + len(b) - inter)


class CloneDB:
    """서명 모음. 언어별로, 그리고 가장 드문 취약 줄(key)별로 찾아볼 수 있게 묶어 둔다."""

    def __init__(self, sigs: list[dict]):
        self.sigs: list[dict] = []
        self.by_key: dict[tuple[str, str], list[dict]] = {}
        self.by_lang: dict[str, list[dict]] = {}
        df: dict[tuple[str, str], int] = {}
        good = []
        for s in sigs:
            fam = family(s.get("lang"))
            lines = [l for l in (s.get("lines") or []) if isinstance(l, str)]
            ess = [l for l in (s.get("del") or []) if isinstance(l, str) and not is_trivial(l)]
            if fam not in SUPPORTED or len(lines) < MIN_LINES or not ess or not essential_ok(ess):
                continue                        # 손으로 고친 서명 파일도 같은 조건으로 다시 거른다
            lset = set(lines)
            if not all(l in lset for l in ess):
                continue
            g = dict(s)
            g.update(lang=fam, _lines=lset, _ess=ess, _add=[l for l in (s.get("add") or []) if not is_trivial(l)],
                     _toks=set(w for l in lines for w in words(l)))
            good.append(g)
            for l in lset:
                df[(fam, l)] = df.get((fam, l), 0) + 1
        for g in good:
            fam = g["lang"]
            # 가장 드문(같으면 가장 긴) 취약 줄 하나로 색인한다
            key = min(g["_ess"], key=lambda l: (df.get((fam, l), 0), -len(l)))
            g["_key"] = key
            self.by_key.setdefault((fam, key), []).append(g)
            # 사전 거름: 그 줄의 긴 낱말 몇 개가 원문에 다 있어야 한다 (낱말은 정규화해도 바뀌지 않으므로 놓치는 것이 없다)
            g["_anchors"] = sorted(set(words(key)), key=lambda w: (-len(w), w))[:4]
            self.by_lang.setdefault(fam, []).append(g)
            self.sigs.append(g)
        self.langs = set(g["lang"] for g in self.sigs)

    def __len__(self) -> int:
        return len(self.sigs)

    def candidates(self, fam: str, text: str, among: list[dict] | None = None) -> list[dict]:
        """원문(파일이나 함수)에 대표 낱말이 다 들어 있는 서명만. 정규화보다 훨씬 싸다."""
        pool = self.by_lang.get(fam, ()) if among is None else among
        return [g for g in pool if all(a in text for a in g["_anchors"])]

    def match(self, src: str, lang: str, path: str = "", among: list[dict] | None = None) -> list[dict]:
        """함수 소스 하나 → 맞는 서명들 [{sig, sim, line_off, matched}]. 닮은 순.
        among 을 주면 (파일 단위로 미리 거른 서명들) 그 안에서만 찾는다."""
        fam = family(lang, path)
        if fam not in self.langs:
            return []
        if not self.candidates(fam, src, among):
            return []
        nl = norm_lines(src, fam)
        return self.match_lines(nl, fam)

    def match_lines(self, nl: list[tuple[str, int]], fam: str) -> list[dict]:
        if len(nl) < MIN_LINES:
            return []
        lset = set(t for t, _ in nl)
        cands: list[dict] = []
        seen = set()
        for l in dict.fromkeys(t for t, _ in nl):
            for g in self.by_key.get((fam, l), ()):
                if id(g) not in seen:
                    seen.add(id(g))
                    cands.append(g)
        if not cands:
            return []
        toks = None
        out = []
        for g in cands:
            if toks is None:
                toks = set(w for l in lset for w in words(l))
            if _jaccard(toks, g["_toks"]) < TOK_MIN:
                continue
            if not all(l in lset for l in g["_ess"]):
                continue
            if any(l in lset for l in g["_add"]):
                continue                        # 패치가 넣은 줄이 있다 → 이미 고친 함수
            sim = _jaccard(lset, g["_lines"])
            if sim < SIM_MIN:
                continue
            off = min((ln for t, ln in nl if t in g["_ess"]), default=0)
            out.append({"sig": g, "sim": sim, "line_off": off, "matched": len(g["_ess"])})
        out.sort(key=lambda m: -m["sim"])
        return out


_DB_CACHE: dict[str, CloneDB | None] = {}


def load_db(path: str | os.PathLike | None = None) -> CloneDB | None:
    """서명 파일을 읽는다. 없거나 깨졌으면 None (탐지를 조용히 건너뛴다)."""
    p = str(path or os.environ.get(ENV_DB) or DEFAULT_DB)
    if p.lower() == "off":
        return None
    if p not in _DB_CACHE:
        try:
            with open(p, encoding="utf-8") as fh:
                data = json.load(fh)
            sigs = data.get("signatures") if isinstance(data, dict) else data
            _DB_CACHE[p] = CloneDB(sigs or [])
        except (OSError, ValueError, AttributeError):
            _DB_CACHE[p] = None
    return _DB_CACHE[p]
