"""AI 가 분석 결과를 적는 법과, 적은 것을 읽기 쉬운 모양으로 나누는 일.

요약(summary)은 처음 보는 사람이 읽는 글이라 코드 위치를 넣지 않는다. 위치는 locations, 들어가는 길은 access, 보낼 요청은 request 에 따로 둔다.
스킬 지시문 · 대시보드 AI · 채팅이 모두 여기 적힌 규칙을 쓴다.
"""
from __future__ import annotations

import json

RULES = """## 기록하는 법 (읽는 사람은 이 코드를 처음 보는 담당자다)

- `summary` — **쉬운 말로 두세 문장.** 누가 무엇을 하면 무슨 일이 생기는지, 그래서 어떤 피해가 있는지 적는다.
  파일 이름, 줄 번호, 함수 이름, 코드 조각은 **적지 않는다**. 전문 용어는 풀어 쓴다.
  나쁜 예: "OrderDao.java:42 의 `sql += sort` 로 source→sink taint 가 성립하며 sanitizer 부재"
  좋은 예: "주문 목록의 정렬 기준 값을 바꿔 보내면 데이터베이스 명령을 끼워 넣을 수 있습니다. 로그인한 사용자라면 누구나 다른 고객의 주문까지 볼 수 있습니다."
- `locations` — 코드 위치만 모은다: `[{"file": "src/OrderDao.java", "line": 42, "what": "값을 그대로 이어 붙이는 곳"}]`
- `why` — 자세한 설명. 여기에는 줄 번호와 코드를 섞어도 된다.
- `access` — 이 기능에 들어가는 길: `{"menu": "주문 관리 > 주문 목록", "url": "/order/list", "action": "정렬 버튼을 누른다"}`.
  화면 코드(메뉴 정의, 라우터, JSP·HTML 의 링크와 폼, 버튼의 동작)에서 확인한 것만 적는다. 확인하지 못하면 `{"menu": ""}` 로 두고 추측하지 않는다.
- `request` — Burp 에 붙여 넣어 **세션만 바꾸면 바로 보낼 수 있는 요청 원문**. 메뉴를 못 찾았으면 반드시 적는다.
  첫 줄 `POST /실제/경로 HTTP/1.1`, 다음 줄부터 머리글, 빈 줄, 본문 순서다. 코드가 실제로 읽는 필드와 머리글을 빠짐없이 넣고, `Content-Type` 은 코드가 받는 형식에 맞춘다.
  바꿀 곳은 이 표시로만 적는다: `{{HOST}}` 주소, `{{SESSION}}` 세션 쿠키 값, `{{TOKEN}}` 로그인 토큰, `{{CSRF}}` CSRF 토큰, `{{SNAPSHOT}}` Livewire 화면의 wire:snapshot 값. `...` 로 줄이거나 설명을 섞지 않는다.
"""
APP_RULES = """
앱이면 이렇게 적는다:
- `access` — 화면 이름을 순서대로 적는다: `{"menu": "더보기 > 보안 설정 > 앱 잠금", "url": "", "action": "PIN 을 다섯 번 틀린다"}`. 딥링크로 열리면 `url` 에 `scheme://host/path?값` 을 적는다.
- `request` — 재현할 때 그대로 쓸 한 줄. 링크나 다른 앱으로 여는 문제면 `adb shell am start -a android.intent.action.VIEW -d "scheme://host/path?url=https://attacker.example"` 처럼 적고,
  서버로 직접 보내는 문제면 위의 요청 원문으로 적는다. 기기를 만지거나 파일을 열어야 하는 문제면 비우고 방법을 `why` 에 적는다.
"""
SHORT = """
[기록하는 법] reason 은 자세한 설명이고, summary 는 이 코드를 처음 보는 담당자가 읽는 글이다.
- summary: 쉬운 말로 두세 문장. 누가 무엇을 하면 무슨 일이 생기고 어떤 피해가 있는지. 파일 이름·줄 번호·함수 이름·코드 조각은 넣지 않고 전문 용어는 풀어 쓴다.
- 코드 위치는 evidence 에만 모은다 (note 에 그 자리가 하는 일).
- access: 화면 코드에서 확인한 메뉴와 버튼만 적는다. 못 찾으면 비워 둔다. 추측하지 않는다.
- 보낼 요청은 Burp 에 붙여 넣어 세션만 바꾸면 바로 보낼 수 있는 원문 전체다: 첫 줄 "POST /경로 HTTP/1.1", 머리글, 빈 줄, 본문.
  코드가 읽는 필드와 머리글을 모두 넣고 Content-Type 을 맞춘다. 바꿀 곳은 {{HOST}} {{SESSION}} {{TOKEN}} {{CSRF}} (Livewire 는 {{SNAPSHOT}} 도) 로만 적고 설명을 섞지 않는다.
  후보에 request_template 이 있으면 그것을 고쳐 쓴다."""
PROPS = {"summary": {"type": "string", "description": "처음 보는 사람도 아는 쉬운 말 두세 문장. 파일·줄·함수 이름 금지"},
         "access": {"type": "object", "description": "화면 코드에서 확인한 들어가는 길. 못 찾으면 비움",
                    "properties": {"menu": {"type": "string"}, "url": {"type": "string"}, "action": {"type": "string"}}}}
DOES = {"read_file": "파일 읽기", "get_function": "함수 보기", "find_function": "함수 찾기", "callers": "이 함수를 부르는 곳", "callees": "이 함수가 부르는 곳",
        "search_code": "코드에서 찾기", "entry_profile": "들어오는 길 확인", "find_routes": "주소로 찾기", "list_files": "파일 목록", "search_candidates": "검토 대상에서 찾기",
        "get_candidate": "검토 대상 보기", "repo_overview": "레포 요약", "record_verdict": "판정 저장", "add_candidate": "검토 대상 추가", "propose_correction": "연결 보정 제안",
        "propose_link": "레포 연결 제안", "propose_alias": "서비스 이름 제안", "propose_edge": "호출 연결 제안"}


def step(name: str, args: dict | None) -> str:
    """AI 가 도구를 쓴 것을 화면에 보이는 한 줄로: 코드에서 찾기: executeQuery"""
    say = [str(v).strip() for k, v in (args or {}).items() if isinstance(v, (str, int)) and str(v).strip() and k not in ("reason", "summary", "confidence", "verdict", "test_request")]
    return DOES.get(name, name) + (": " + " · ".join(say)[:140] if say else "")


_EXT = (".java", ".kt", ".js", ".jsx", ".ts", ".tsx", ".py", ".php", ".go", ".rb", ".cs", ".vue", ".jsp", ".html", ".xml", ".sql", ".yml", ".yaml", ".c", ".cpp", ".h",
        ".rs", ".scala", ".swift", ".m", ".ejs", ".mjs", ".svelte", ".properties", ".json")
_HIT = "가능합니다. 막는 처리가 코드에서 보이지 않습니다."
CAT = {"SQLI": "보내는 값에 데이터베이스 명령을 끼워 넣어 다른 데이터를 보거나 바꾸는 것이 " + _HIT,
       "NOSQLI": "보내는 값으로 데이터 조회 조건을 바꿔 허용되지 않은 데이터를 보는 것이 " + _HIT,
       "CMDI": "보내는 값에 서버 명령을 끼워 넣어 서버에서 실행시키는 것이 " + _HIT, "CODE": "보내는 값이 서버에서 프로그램 코드로 실행되게 하는 것이 " + _HIT,
       "SSRF": "서버가 공격자가 고른 주소로 대신 접속하게 만들어 내부 시스템에 닿는 것이 " + _HIT, "PATH": "파일 이름을 바꿔 허용되지 않은 파일을 읽거나 쓰는 것이 " + _HIT,
       "XSS": "다른 사용자의 화면에서 공격자의 스크립트가 실행되게 하는 것이 " + _HIT, "REDIRECT": "정상 주소처럼 보이는 링크로 사용자를 다른 사이트에 보내는 것이 " + _HIT,
       "IDOR": "번호만 바꿔 다른 사용자의 데이터를 보거나 바꾸는 것이 " + _HIT, "AUTHZ": "권한이 없는 사용자가 이 기능을 쓰는 것이 " + _HIT,
       "DESER": "조작한 데이터를 보내 서버가 원하지 않는 동작을 하게 만드는 것이 " + _HIT, "XXE": "조작한 XML 을 보내 서버의 파일을 읽는 것이 " + _HIT,
       "SEND": "문자나 메일을 제한 없이 계속 보내게 만드는 것이 " + _HIT, "GUESS": "비밀번호나 인증번호를 제한 없이 계속 넣어 보는 것이 " + _HIT,
       "ONCE": "한 번만 되어야 하는 처리를 여러 번 되게 하는 것이 " + _HIT, "STEP": "앞 단계를 거치지 않고 뒷 단계를 바로 하는 것이 " + _HIT,
       "TRUST": "요청에 적은 값만으로 다른 사용자인 것처럼 처리되는 것이 " + _HIT, "MASS_ASSIGN": "화면에 없는 값을 더 보내 권한이나 금액을 바꾸는 것이 " + _HIT}


def is_loc(w: str) -> bool:
    """낱말이 코드 위치인가: src/a.java:12 · a.py · 42행 · L42"""
    w = w.strip("`'\"()[],.;·")
    if "://" in w:
        return False
    head = w.split(":")[0].lower()
    if head.endswith(_EXT) and len(head) > 3:
        return True
    num = w.rstrip("행줄에의을를은는과와이가에서")
    return num != w and num.replace("-", "").replace("~", "").isdigit() and w[len(num)] in "행줄" or w[:1] == "L" and w[1:].isdigit()


def tidy(s: str) -> str:
    """요약에 섞인 코드 위치를 걷어 낸다. 괄호 안이 위치면 괄호째 지운다"""
    out, i = "", 0
    while i < len(s):
        if s[i] in "([" and (j := s.find(")" if s[i] == "(" else "]", i)) > 0 and any(is_loc(w) for w in s[i + 1:j].split()):
            i, out = j + 1, out.rstrip()
            continue
        out += s[i]
        i += 1
    return " ".join("해당 코드" + ("" if w[-1:].isalnum() or w[-1:] in "`)" else w[-1:]) if is_loc(w) else w for w in out.replace("`", "").split(" ")).strip()


def _s(v, n) -> str:
    return text(v)[:n]


# ----------------------------------------------------------------------------- 모델이 적은 값 → 정해진 모양
# 작은 모델은 신뢰도를 0.9 로, 줄을 "12-20" 으로, 근거를 글 한 줄로 적는다. 뜻이 통하면 받아들인다
_TEXT = {"verdict": 60, "title": 300, "repo": 300, "file": 500, "cat": 40, "type": 40, "fid": 600, "reason": 12_000, "summary": 4000, "entry": 400, "exposure": 60,
         "auth": 60, "test_request": 8000, "request_template": 8000, "payload_hint": 2000, "duplicate_of": 60, "candidate_key": 60, "verdict_hint": 40, "role": 200}
_LISTS = ("questions", "key_conditions", "corrections", "custom_sanitizers", "relations")
_CONF = {"높음": "high", "중간": "medium", "보통": "medium", "낮음": "low"}


def text(v) -> str:
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return "\n".join(v)
    return v if isinstance(v, str) else "" if v is None else json.dumps(v, ensure_ascii=False, default=str)


def num(v, default: int = 0) -> int:
    """12 · "12-20" · "src/a.py:12" · "L12" · "8/10" → 앞의 정수. 숫자로 시작하지 않으면 default"""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return int(v) if abs(v) < 1e9 else default
    t = str(v or "").rpartition(":")[2].strip("`~# ").lower().removeprefix("line").removeprefix("l").strip()
    d = t[:len(t) - len(t.lstrip("0123456789"))]
    return int(d) if d and len(d) < 10 else default


def confidence(v) -> str:
    t = text(v).strip().lower()
    try:
        x = float(t.rstrip("%"))
        return "high" if x >= 80 or .8 <= x <= 1 else "medium" if x >= 50 or .5 <= x < .8 else "low"
    except ValueError:
        return _CONF.get(t, t)[:10]


def _at(v) -> tuple[str, int]:
    """"src/a.py:12-20" → ("src/a.py", 12)"""
    t = text(v).strip().strip("`").replace("\\", "/")
    f, _, ln = t.rpartition(":")
    return (f, num(ln)) if f and ln[:1].isdigit() else (t, 0)


def evidence(v) -> list[dict]:
    """근거 목록: [{"repo", "file", "line", "note"}]. 글로 적은 근거도 받는다"""
    out = []
    for x in v if isinstance(v, list) else [v] if v else []:
        if isinstance(x, dict):
            f, ln = _at(x.get("file"))
            e = {**{k: text(y)[:2000] for k, y in x.items() if y is not None}, "file": f[:500], "line": num(x.get("line")) or ln}
            e["note"] = e.get("note") or e.get("what") or e.get("detail") or ""
        elif isinstance(x, str) and x.strip():
            at, _, what = x.strip().partition(" ")
            f, ln = _at(at.rstrip(":,"))
            e = {"file": f[:500], "line": ln, "note": what.strip(" -—:")[:2000]} if ln else {"file": "", "line": 0, "note": x.strip()[:2000]}
        else:
            continue
        if e["file"] or e["note"]:
            out.append(e)
    return out[:30]


def clean(a) -> dict:
    """모델이 넘긴 인자 하나 → 글은 글, 줄은 숫자, 목록은 목록"""
    a = dict(a) if isinstance(a, dict) else {}
    for k, n in _TEXT.items():
        if k in a:
            a[k] = text(a[k])[:n].strip()
    for k in _LISTS:
        if k in a:
            a[k] = a[k] if isinstance(a[k], list) else [a[k]] if a[k] else []
    if "file" in a:
        a["file"], ln = _at(a["file"])
        a["line"] = num(a.get("line")) or ln
    if "confidence" in a:
        a["confidence"] = confidence(a["confidence"])
    if "priority" in a:
        p = text(a["priority"]).strip().upper()
        a["priority"] = "P" + p if p in ("1", "2", "3") else p[:10]
    if "evidence" in a:
        a["evidence"] = evidence(a["evidence"])
    return a


def _locs(v) -> list[dict]:
    return [{"file": e["file"][:400], "line": e["line"], "what": e["note"][:300], **({"repo": e["repo"][:200]} if e.get("repo") else {})}
            for e in evidence(v) if e["file"]][:20]


def _access(v) -> dict:
    if isinstance(v, str):
        v = {"menu": v}
    if not isinstance(v, dict):
        return {}
    r = {k: _s(v.get(k), 300).strip() for k in ("menu", "url", "action")}
    r["url"] = r["url"] or _s(v.get("screen"), 300)
    return r if any(r.values()) else {}


def raw_request(v) -> str:
    """요청 원문만 남긴다. 첫 줄이 '메서드 경로' 가 아니면 요청이 아니다 (앱을 여는 adb 명령은 그대로 둔다)"""
    t = _s(v, 8000).strip("\n ")
    if t.startswith("```"):
        t = t.split("\n", 1)[-1].rsplit("```", 1)[0].strip("\n")
    w = t.split("\n", 1)[0].split()
    if w[:2] == ["adb", "shell"]:
        return t
    if len(w) < 2 or not (w[0].isupper() and w[0].isalpha()) or not w[1].startswith(("/", "http")):
        return ""
    if len(w) == 2:
        t = t.replace(w[1], w[1] + " HTTP/1.1", 1)
    return t


def fields(a: dict, f: dict | None = None) -> dict:
    """답 하나 → 기록에 넣을 {summary, locations, access, request}. 없는 것은 넣지 않는다"""
    f = f or {}

    def g(*ks):
        return next((d[k] for k in ks for d in (f, a) if d.get(k)), None)
    s = tidy(_s(g("summary"), 1200))
    out = {"summary": s, "locations": _locs(g("locations")), "access": _access(g("access")), "request": raw_request(g("request", "test_request", "request_template"))}
    return {k: v for k, v in out.items() if v}


def problems(a: dict) -> list[str]:
    """저장하기 전에 AI 에게 돌려줄 고칠 점"""
    f = a.get("finding") if isinstance(a.get("finding"), dict) else {}
    s, out = _s(f.get("summary") or a.get("summary"), 2000), []
    if not s.strip():
        out.append("summary 가 없다 (쉬운 말 두세 문장)")
    elif any(is_loc(w) for w in s.split()):
        out.append("summary 에 코드 위치가 있다 (locations 로 옮긴다)")
    r = f.get("request") or a.get("request")
    if r and not raw_request(r):
        out.append("request 의 첫 줄이 'POST /경로 HTTP/1.1' 이나 'adb shell …' 꼴이 아니다")
    return out


def auto(cat: str) -> str:
    return CAT.get((cat or "").upper(), "")
