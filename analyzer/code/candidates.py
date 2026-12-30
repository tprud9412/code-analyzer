"""검토 대상(후보) 통합 + 사각지대 + AI 용 내보내기.

후보 = 주입형 sink 역추적 결과(판정 전부) + 템플릿 출력 + 로직(인가/필드 추가/상태).
'걸러내기'가 아니라 '우선순위 정렬'만 한다. 낮은 우선순위도 전부 남긴다.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

from ..common import FAULTS, dumps_line, in_dirs, spared, write_json
from .before import ON_ERROR
from .carried import only_ours
from .claims import logged
from .extract import is_answer
from .logic import SourceCache, _ev, _key, analyze_logic
from .stores import MONEY, SPARE

PRIO_BY_VERDICT = {"STORED": "P1", "CONFIG": "P3", "CLIENT_SIDE": "P2", "EXTERNAL": "P1", "FRONTEND_CALLED": "P1", "DIRECT_FILE": "P1", "EXPOSURE_UNKNOWN": "P1", "INTERNAL_ENTRY": "P2",
                   "NOT_ROUTED": "P2", "LIMIT": "P2", "NO_CALLER": "P3", "SANITIZED": "P3"}
TYPE_LABEL = {"ABUSE": "남용 (횟수 제한 · 중복 처리)", "PAY": "결제·지갑 (금액 · 서명 · 중복 처리)", "CONTRACT": "스마트 컨트랙트", "LLM": "AI 챗봇·도구", "GUARD": "지나갈 수 있는 확인", "MOBILE": "모바일 앱 (열쇠 · 생체 인증 · 저장)", "RACE": "경쟁 조건 / 트랜잭션", "INJECTION": "주입/위험 함수", "TEMPLATE": "템플릿 출력", "AUTHZ": "인증·인가", "MASS_ASSIGN": "필드 추가 요청",
              "CLIENT_STATE": "클라이언트 상태값", "STATE_SKIP": "단계 우회", "STATE_FLOW": "단계 흐름"}
QUESTIONS = {
    "INJECTION": ["경로의 각 단계가 실제 호출 관계인가? (특히 confidence medium/low 엣지)",
                  "중간에 검증/이스케이프/타입 변환이 있는가? 우회 가능한가?",
                  "진입점까지 외부 입력이 실제로 도달하는가? (게이트웨이 라우팅, 인증 포함)"],
    "TEMPLATE": ["출력되는 값이 사용자 입력에서 오는가? (컨트롤러/모델 속성 추적)",
                 "서버/프레임워크 수준 이스케이프가 따로 적용되는가?"],
}


_ANSWER_RUNS = frozenset(("CODE", "CMDI", "SQLI", "SSTI", "DESER", "SSRF", "PATH", "XSS"))


def _outside(flow: str) -> list:
    """'외부입력 a, b / 지역변수 c' → [a, b]"""
    return [t.strip() for t in flow[len("외부입력"):].split(" / ")[0].split(",") if t.strip()] if flow.startswith("외부입력") else []


def _injection_candidates(g, findings) -> list[dict]:
    out = []
    for fi, f in enumerate(findings):
        with spared("후보 만들기", f["sink"]):
            s = f["sink"]
            prio = PRIO_BY_VERDICT.get(f["verdict"], "P2")
            if f["verdict"] == "SANITIZED":
                continue        # 분석기가 안전 처리됨으로 결론 낸 sink — 검토 후보가 아니다 (findings.json 에는 남는다)
            if f["verdict"] == "NO_CALLER" and s.get("sev") == "low":
                continue        # 영향이 낮은 유형인데 도달하는 진입점도 없다 — 검토 후보가 아니다 (findings.json 에는 남는다)
            if s.get("cat") == "LOG":
                prio = "P3"     # 로그 위조 단독은 영향이 낮음(정보성). Log4Shell 은 JNDI 규칙으로 따로 잡는다
            if s.get("local_proof"):
                prio = "P2"     # 함수 안에서 확정된 결함(해제 후 사용·이중 해제): 값 추적은 없지만 설정 점검(P3)보다 위
            if prio == "P3" and s.get("lib_fallback") and s.get("sev") in ("high", "critical") and f["verdict"] in ("CONFIG", "NO_CALLER"):
                prio = "P2"     # 값 추적이 아니라 구조(형제 메서드와 다른 권한 검사 누락 등)를 근거로 한 탐지 — 진입점 도달 여부로 깎지 않는다
            if s.get("path_only") and prio == "P1":
                prio = "P2"     # 서버는 정해져 있고 그 안의 경로만 고른다
            ahead = next((st for st in (f["paths"][0]["steps"] if f.get("paths") else ()) if st["kind"] == "before"), None)
            thrown = bool(ahead and ahead["label"] == ON_ERROR and f.get("source_confirmed") and not any("외부입력" in (st.get("flow") or "") for st in f["paths"][0]["steps"]))
            if ahead and prio == "P1" and (thrown or not f.get("source_confirmed")):
                prio = "P2" if thrown else "P3"     # 틀이 부르는 함수가 돈다는 것만 알 뿐, 요청의 값이 들어온다고 확인하지 못했다
            walk = f["paths"][0]["steps"] if f.get("paths") and not f.get("source_confirmed") else ()
            ours = next((st["ours"] for st in walk if st.get("ours")), "") or only_ours(next((st["flow"] for st in reversed(walk) if st.get("flow")), ""))
            if ours and prio in ("P1", "P2"):
                prio = "P3" if s["cat"] == "XSS" else "P2"     # 요청에 실린 값이 아니라 서버가 채운 값이다 (carried.py). 화면에 내보내는 것은 가입할 때 적은 글이 남아 있을 때만 위험하다
            half = next((st["half"] for st in (f["paths"][0]["steps"] if f.get("paths") else ()) if st.get("half")), None)
            if half and prio in ("P1", "P2"):
                prio = "P2" if s["file"].endswith((".cs", ".cshtml", ".vb", ".aspx", ".ashx")) else "P3"      # 닷넷은 윈도우 서버에서 도는 일이 흔하다
            steps = []
            for st in (f["paths"][0]["steps"] if f.get("paths") else []):
                steps.append({k: st.get(k) for k in ("kind", "label", "repo", "file", "line", "reason", "flow", "confidence", "code", *(("detail", "hook", "eid") if st["kind"] == "before" else ()))
                              if st.get(k) not in (None, "")})
            answer = f.get("source_confirmed") and any(is_answer(x) for st in steps for x in _outside(st.get("flow") or ""))
            if answer and prio == "P3" and f["verdict"] == "NO_CALLER" and s["cat"] in _ANSWER_RUNS:
                prio = "P2"     # 부르는 화면을 못 찾았을 뿐, 바깥 값(모델의 답변)은 이 함수 안에서 들어온다
            ev = [_ev("sink", s.get("detail", ""), s["repo"], s["file"], s["line"], s.get("code", ""))]
            for st in steps:
                if st.get("file"):
                    ev.append(_ev("path:" + st["kind"], (st.get("label") or "") + (f" — {st['reason']}" if st.get("reason") else ""),
                                  st.get("repo", ""), st["file"], st.get("line") or 0, st.get("code", "")))
            out.append({
                "key": _key("INJECTION", s["repo"], s["file"], f.get("fn_label", ""), s["cat"], (s.get("code") or "").strip()),
                "type": "INJECTION", "cat": s["cat"], "priority": prio, "score": round(f.get("score", 0), 2),
                "title": f"{s['cat']} — {f.get('fn_label', '')} ({f.get('verdict_label', f['verdict'])})",
                "repo": s["repo"], "file": s["file"], "line": s["line"], "fid": s.get("fid") or f.get("fid", ""),
                "fn": f.get("fn_label", ""), "finding_idx": fi,
                "entry": None, "flags": [f"판정 {f['verdict']}", f"신뢰도 {f['confidence']}", f"경로 {f.get('path_count', 0)}개"] +
                ([f"인증 {f['auth']}"] if f.get("auth") else []) + ([f"검증 거친 경로 {f['sanitized_paths']}개"] if f.get("sanitized_paths") else []) +
                ([f"지금 부르는 곳은 시험 · 초기 데이터 파일뿐이고 고정값만 넘긴다 ({', '.join(f['only_from'])}): 서비스 코드가 부르기 시작하면 위험해진다"] if f.get("only_from") else []) +
                ([f"빗금(`/`)만 막는다({half['line']}행 `{half['text'][:60]}`): 리눅스 서버라면 위 폴더로 나가지 못하고, 윈도우 서버라면 `..\\` 로 지나간다"] if half else []) +
                ([f"보낸 값이 아니라 서버가 채운 `{ours[:60]}` 에서 온다: 가입 · 프로필 화면에서 정할 수 있는 글이면 위험하고, 번호나 서버가 만든 값이면 아니다"] if ours else []) +
                (["값이 오류 객체에서 온다 — 오류 글에 보낸 값이 들어가는 경우(형 변환 실패 · 없는 이름)에만 위험하다"] if thrown else []) +
                (["입력원이 AI 모델의 답변이다 — 대화 상대의 말이나 모델이 읽은 글(웹 쪽 · 메일 · 문서)이 답변을 조종할 수 있다 (프롬프트 인젝션)"] if answer else []),
                "evidence": ev, "facts": {"verdict": f["verdict"], "confidence": f["confidence"], "rule": s.get("rule"),
                                          "sev": s.get("sev"), "source_confirmed": f.get("source_confirmed"), "auth": f.get("auth"),
                                          "structural": bool(s.get("lib_fallback")), **({"one_level": True} if s.get("one_level") else {}), **({"half": True} if half and prio == "P3" else {}), **({"ours": ours} if ours else {}),
                                          "path_count": f.get("path_count"), "path": steps},
                "questions": QUESTIONS["INJECTION"], "request_template": "",
            })
    return out


def _template_candidates(g) -> list[dict]:
    out = []
    for t in g.templates:
        with spared("후보 만들기", t):
            # Ruby/Go/C# 소스는 값 추적 엔진이 sanitizer·바인딩까지 보고 판정한다 → 줄 단위 Semgrep 템플릿의 같은 유형은 쓰지 않음
            # (where("x LIKE ?", …) / Shellwords.escape 를 줄 정규식이 오탐하던 문제)
            if t["file"].endswith((".rb", ".go", ".cs")) and t["rule"].startswith(("sg-", "rb-", "go-", "cs-")) and \
                    t["cat"] in ("SQLI", "CMDI", "PATH", "LFI", "SSRF", "XSS", "DESER", "REDIRECT", "CODE", "SSTI", "XXE", "NOSQLI"):
                continue
            prio = "P1" if "request" in t["rule"] or "param" in t["rule"] or t["cat"] == "SSTI" else "P2"
            if t["rule"] == "jsp-scriptlet":
                prio = "P3"
            if t.get("prio"):
                prio = t["prio"]              # 규칙이 정한 우선순위 (바이너리 요약 등)
            extra = []
            if t["cat"] in ("MASS_ASSIGN", "AUTHZ") and prio != "P3":
                # 역할(관리자) 검사가 있는 진입점 안의 권한 필드 지정은 의도된 관리 기능 (POST /admin/users/:id/role + requireAdmin)
                la = getattr(g, "_logic", None)
                enc = [f for f in g.funcs_in_file(t["repo"], t["file"]) if f.get("kind") != "file"
                       and f["line"] <= t["line"] <= (f.get("end_line") or f["line"])]
                enc.sort(key=lambda f: (f.get("end_line") or f["line"]) - f["line"])
                prof = (getattr(la, "_profiles", {}) or {}).get(enc[0]["id"]) if (la and enc) else None
                # 관리자/스태프 역할 검사만 인정 (소유자 확인 뒤 403 거부는 역할 검사가 아님: crAPI 주문 수정)
                admin_role = prof and any(r.get("kind") != "deny" and re.search(r"(?i)admin|staff|superuser|manager|operator",
                                                                               (r.get("detail") or "") + " " + (r.get("code") or ""))
                                          for r in prof["role"])
                if admin_role:
                    prio = "P3"
                    extra = ["역할/권한 검사가 있는 진입점 안 (의도된 관리 기능일 가능성)"]
            out.append({
                "key": _key("TEMPLATE", t["repo"], t["file"], t["rule"], t["code"].strip()),
                "type": "TEMPLATE", "cat": t["cat"], "priority": prio, "score": 5 if prio == "P1" else 3 if prio == "P2" else 1,
                "title": f"{t['cat']} — {t['desc']}", "repo": t["repo"], "file": t["file"], "line": t["line"], "fid": "",
                "fn": t["file"].split("/")[-1], "entry": None, "flags": [t["desc"]] + extra,
                "evidence": [_ev("template", t["desc"], t["repo"], t["file"], t["line"], t["code"])],
                "facts": {"rule": t["rule"]}, "questions": QUESTIONS["TEMPLATE"], "request_template": "",
            })
    return out


def outside(c: dict) -> dict:
    """밖에서 부르는 주소의 정보. 안쪽 서비스의 결함이면 그것을 대신 불러 주는 맨 앞 서비스의 주소다"""
    e = c.get("entry") or {}
    front = e.get("from") or {}
    return front if front.get("first") else e


def _front(g, c: dict, profiles: dict) -> str | None:
    """다른 서비스가 대신 불러 여기까지 오는 길이면 맨 앞의 진입점: POST /users/report → (http) → GET /internal/report"""
    path = c["facts"].get("path") or []
    inner = next((i for i, st in enumerate(path) if st.get("kind") == "entry"), len(path))
    if not any(st.get("kind") == "http" for st in path[inner:]):
        return None
    for st in reversed([st for st in path[inner + 1:] if st.get("kind") == "entry"]):
        for f in g.entries_by_label(st.get("label") or ""):
            if f in profiles and g.funcs[f]["repo"] == st.get("repo") and g.entries[f].get("file") == st.get("file"):
                return f
    return None


def _attach_requests(g, cands):
    """주입/템플릿 후보에 진입점 기준 요청 템플릿과 외부 입력 목록을 붙인다 (DAST 가 바로 쓰도록)"""
    la = getattr(g, "_logic", None)
    profiles = getattr(g, "entry_profiles", None) or {}
    if la is None:
        return
    for c in cands:
        with spared("요청 원문 붙이기", c):
            if c["type"] != "INJECTION":
                continue
            ent = next((st for st in (c["facts"].get("path") or []) if st.get("kind") == "entry"), None)
            efid = next((st.get("fid") for st in (c["facts"].get("path") or []) if st.get("kind") in ("entry",) and st.get("fid")), None)
            if efid is None and ent is not None:
                efid = next(iter(g.entries_by_label(ent.get("label") or "")), None)
            ahead = next((st for st in c["facts"].get("path") or [] if st["kind"] == "before" and st.get("hook") in g.funcs), None)          # 미들웨어 · 가드 안: 값은 그 함수가 읽는다
            efid = ahead["eid"] if ahead else efid
            p = profiles.get(efid)
            if not p:
                continue
            if ahead:
                named = {i["name"] for i in p["inputs"]}
                verb, _, path = (ent or {}).get("label", "").partition(" ")          # 대표 주소가 아니라 그 함수가 도는 주소
                p = {**p, "inputs": p["inputs"] + [i for i in la.inputs(ahead["hook"]) if i["name"] not in named], "entry": {**p["entry"], **({"method": verb, "path": path} if path else {})}}
            c["entry"] = la._entry_info(efid, p)
            if ahead:
                c["entry"]["auth"], c["entry"]["others"] = c["facts"].get("auth") or c["entry"].get("auth"), []          # 처리 함수의 다른 주소에는 이 함수가 걸려 있지 않을 수 있다
            if (front := _front(g, c, profiles)) and front != efid:
                q = profiles[front]
                info = la._entry_info(front, q)
                c["entry"]["from"] = {**{k: v for k, v in info.items() if k not in ("others", "via")}, "repo": g.funcs[front]["repo"], "fid": front}
                if not (p["ext_paths"] or p["exposure"] == "EXTERNAL") and (q["ext_paths"] or q["exposure"] == "EXTERNAL"):          # 안쪽 주소는 밖에서 부를 수 없다
                    c["entry"]["from"]["first"], efid, p = True, front, q
            c["facts"]["inputs"] = p["inputs"]
            try:
                c["request_template"] = la._request(efid, p, mode="plain")
            except Exception:  # noqa: BLE001
                pass


# 값도 동작도 클라이언트가 고르지 않는 수명주기·DOM 이벤트 (stream.on('data'), process.on('SIGINT'), el.on('click'))
_LIFECYCLE_EVENTS = frozenset((
    "error", "close", "end", "finish", "exit", "ready", "open", "connect", "disconnect", "drain", "timeout", "listening",
    "SIGINT", "SIGTERM", "SIGHUP", "unhandledRejection", "uncaughtException", "data", "response",
    "load", "click", "change", "submit", "keydown", "keyup", "resize", "scroll"))


def _mcp_inventory_noise(c: dict) -> bool:
    """인가 경계가 아닌 진입점에 HTTP 기준으로 붙는 업무 로직 후보를 뺀다. 값 추적(INJECTION) 후보는 건드리지 않는다.
    - MCP 도구/리소스 핸들러: 인증은 전송 계층에서 한 번 하고 경로마다 인가를 붙이는 구조가 아니다. '인증 미확인'·'webhook 서명 없음'
      같은 HTTP 문구는 근거가 못 된다 → 같은 서버의 다른 도구에는 권한 검사가 있는데 여기만 없다는 사실(siblings)이 있을 때만 남긴다.
    - grpc-gateway 가 만든 전달 코드(*.pb.gw.go): 요청을 그대로 gRPC 서비스로 넘긴다. 확인은 그 서비스가 하고, 서비스의 메서드는 따로 진입점이 된다.
    - 수명주기·DOM 이벤트 리스너: 프로세스 안에서 불리는 콜백이라 호출자를 가릴 대상이 없다."""
    e = c.get("entry") or {}
    if c.get("type") in ("AUTHZ", "STATE_SKIP", "MASS_ASSIGN", "RACE") and str(c.get("file")).endswith(".pb.gw.go"):
        return True
    if e.get("method") == "EVENT" and c.get("type") in ("AUTHZ", "RACE", "STATE_SKIP"):
        p = e.get("path") or ""
        return p.startswith("emit:") and p[5:] in _LIFECYCLE_EVENTS
    if e.get("method") not in ("MCP", "TOOL"):
        return False
    if c.get("type") in ("STATE_SKIP", "MASS_ASSIGN", "RACE"):
        return True
    return c.get("type") == "AUTHZ" and not (c.get("facts") or {}).get("siblings")


# 매개변수 이름이 그 sink 에 '당연한' 이름이면 (run(cmd) → exec(cmd)) 취약점이 아니라 그 함수의 용도다. 경로 sink 에는 쓰지 않는다
# (Fluffy 측정에서 경로는 이름 일치의 정밀도가 0.22 로 낮았다). 호출자가 있어 외부 입력이 닿는 경우는 해당하지 않는다.
_EXPECTED_PARAM = {
    "CMDI": re.compile(r"(?i)^(cmd|command|commands|args|argv|exec|execute|script|shell)$|(cmd|command)$"),
    "CODE": re.compile(r"(?i)^(code|eval|execute|compile|render|callback|function|fn|func|script|expr|expression|source|src)$"),
    "SSTI": re.compile(r"(?i)^(template|tpl|tmpl|source|src|render)$"),
}
_FLOW_PARAMS = re.compile(r"파라미터 ([^/]+)")
_PARAM_IDX = re.compile(r"\(#\d+\)")


def _expected_param(c: dict) -> bool:
    rx = _EXPECTED_PARAM.get(c.get("cat"))
    if rx is None:
        return False
    fl = (((c.get("facts") or {}).get("path") or [{}])[0].get("flow") or "")
    m = _FLOW_PARAMS.match(fl)
    if not m:
        return False
    names = [_PARAM_IDX.sub("", n).strip() for n in m.group(1).split(",")]
    return bool(names) and all(rx.search(n) for n in names)


_WEAK_AUTHZ_FLAGS = ("같은 클래스의 다른 진입점", "관리 기능으로 보이는", "같은 내부 함수(", "같은 라우터의 다른 라우트")


# 실행한 사람이 주는 입력 (명령행 인자·환경변수). 원격 공격자가 정할 수 없다 — CodeQL 위협 모델의 기본값(remote 만)과 같은 구분.
# C/C++·셸은 예외: setuid 프로그램·CI 스크립트에서는 바로 이 입력이 공격면이다.
_LOCAL_SRC = ("process.argv", "sys.argv", "os.Args", "process.env", "os.environ", "os.getenv", "getenv", "argv", "flag.", "$argv", "$_ENV",
              "System.getenv", "System.getProperty", "os.Getenv", "ENV[", "ARGV")
_NATIVE_EXT = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".sh", ".bash", ".zsh", ".ksh")


def _flow_sources(c: dict) -> list:
    return _outside((((c.get("facts") or {}).get("path") or [{}])[0] or {}).get("flow") or "")


def _local_source_only(c: dict) -> bool:
    f = c.get("facts") or {}
    s = ((f.get("path") or [{}])[0] or {}).get("flow") or ""
    if not s.startswith("외부입력") or (c.get("file") or "").lower().endswith(_NATIVE_EXT):
        return False
    srcs = _outside(s)
    return bool(srcs) and all(t.startswith(_LOCAL_SRC) for t in srcs)


_SECRET_LHS = ("token", "secret", "passw", "pwd", "nonce", "salt", "otp", "session", "csrf", "apikey", "api_key", "key", "captcha",
               "code", "pin")
_HASH_WRAP = ("hashlib", "hexdigest", "md5(", "sha1(", "sha256(", "b64encode", "hmac")


def _secret_statement(c: dict) -> bool:
    """약한 난수가 바로 그 문장에서 비밀값이 된다: 해시·인코딩으로 감싸거나 (sha256(str(random…))), 대입받는 이름이 token·otp·salt·key 등."""
    code = (((c.get("evidence") or [{}])[0].get("code")) or "").lower()
    if any(h in code for h in _HASH_WRAP):
        return True
    head = code.split("=", 1)[0] if "=" in code else ""
    if not head.strip() or head.rstrip().endswith(("!", "<", ">")) or "(" in head:
        return False
    return any(w in head.strip().split()[-1] for w in _SECRET_LHS)


def _relative_update(g, c: dict) -> bool:
    """쓰기 가운데 돈·수량의 SQL 상대 갱신 (SET balance = balance - ?) 이 있다: 여러 문장으로 옮기는 코드라
    트랜잭션 없이 중간에 실패하면 값이 어긋난다. '잠금이 안 보인다'뿐인 후보와 달리 근거가 있다. 시도 횟수나 번호표를 하나씩 올리는 것은 아니다."""
    for e in c.get("evidence") or []:
        if e.get("kind") != "data-write" or not e.get("file"):
            continue
        try:
            ls = g._file_lines(e.get("repo") or c["repo"], e["file"]) or []
        except Exception:
            ls = []
        ln = e.get("line") or 1
        for raw in ls[max(0, ln - 12):ln + 1]:
            low = raw.lower()
            if "set " not in low and "update" not in low:
                continue
            parts = low.replace("`", "").replace('"', " ").split("=")
            for i in range(len(parts) - 1):
                l, r = parts[i].split(), parts[i + 1].split()
                if l and len(r) >= 2 and r[0].isidentifier() and l[-1].split(".")[-1] == r[0] and r[1][:1] in ("+", "-") and set(r[0].split("_")) & (MONEY | SPARE | {"amount"}):
                    return True
    return False


_TEST_DIRS = frozenset(("test", "tests", "__tests__", "spec", "specs", "testdata", "test_data", "fixtures", "mocks", "__mocks__", "e2e"))
_TEST_STEM_END = ("_test", ".test", ".spec", "_spec", ".e2e", "_bench")


def _test_code(path: str) -> bool:
    """테스트 코드 파일인가: 테스트 폴더 안이거나 이름이 `x_test.go`, `x.spec.ts`, `test_x.py`, `XTest.java`, `XTests.cs` 꼴."""
    if in_dirs(str(path or ""), _TEST_DIRS):
        return True
    stem = str(path or "").replace(chr(92), "/").rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return stem.lower().endswith(_TEST_STEM_END) or stem.lower().startswith("test_") or stem.endswith(("Test", "Tests")) and stem[:1].isupper()


def _hashed_bundle(path) -> bool:
    """내용 해시가 이름에 붙은 빌드 산출물인가 (widgetbar.10d04c0fb606f5b980e3.js)."""
    for part in str(path or "").replace(chr(92), "/").rsplit("/", 1)[-1].split("."):
        if len(part) >= 16 and all(ch in "0123456789abcdef" for ch in part):
            return True
    return False


# 받은 이름의 파일을 그대로 내려보내는 말. 폴더 밖으로 나가지 못해도 그 폴더의 아무 파일이나 받아 간다
_SERVES = ("sendfile", "download", "servefile", "fileresponse", "readfile", "passthru", "attachment", "physicalfile", "staticfile", "sendfromdirectory")


def _typed_only(f: dict) -> bool:
    """입력원이 화면의 입력 칸뿐인가"""
    said = [x.strip() for st in f.get("path") or () for x in (st.get("flow") or "").split(" / ") if x.strip().startswith("외부입력")]
    return bool(said) and all(all(".getText" in y or y.strip().endswith(".text") for y in x[4:].split(", ")) for x in said)


def _no_door(c: dict) -> str:
    """로그인을 요구할 자리가 아니면 그 까닭 (auth._not_applicable 이 적은 것). 밖에서 직접 부르는 웹소켓 · 챗봇 · 앱의 화면은 물을 자리다"""
    x = next((x for x in c.get("evidence") or () if x.get("kind") in ("auth:test-code", "auth:php-direct-guard", "auth:php-mvc-file", "auth:non-http")), None)
    e = c.get("entry") or {}
    if x is None or x["kind"] == "auth:non-http" and (e.get("framework") not in ("message", "cli") or str(e.get("path")).startswith("emit:")):
        return ""
    return x["detail"]


def _low_tier(c: dict, g=None) -> str:
    """검토 대기열에서 빼 candidates_low.json 으로 보낼 이유(없으면 빈 문자열). 지우는 게 아니라 뒤로 미룬다.
    세 검증 세트(163개 저장소)에서 후보만으로 채점했을 때 이 분류를 빼도 잃는 정답이 없었고, 후보는 30~40% 줄었다.
    테스트 코드 분류는 뒤에 더했다: 네 CVE 세트 후보 12,888개 중 729개, 그 안의 정답 겹침은 테스트 파일이 패치에 함께 든 것뿐이었다.
    RACE·설정 위생은 정답표에 해당 유형이 없어 측정되지 않은 판단이다 (표본을 읽어 보고 정함)."""
    t, f = c.get("type"), c.get("facts") or {}
    if _test_code(c.get("file")):
        return "테스트 코드 안의 후보 — 제품에 실려 나가지 않고, 값은 테스트가 직접 넣는다"
    if t == "MASS_ASSIGN" and not any("전달됨" in x or "엔티티" in x or "프론트는 안 보냄" in x or "whitelist" in x for x in c.get("flags") or ()):
        return "요청 폼에 그런 필드가 있다는 것뿐 — 폼을 통째로 저장하는 곳이 보이지 않는다"
    if t == "RACE":
        if f.get("rule") or g is not None and _relative_update(g, c):          # 확인하는 줄과 바꾸는 줄을 짝지은 것 (races.py)
            return ""
        return "동시성 추정 (잠금이 안 보인다는 것 외에 근거 없음)"
    if t == "INJECTION":
        # 푼 모바일 앱: 저장·로그·웹뷰 설정·인증서 검증 같은 "설정" 항목이 곧 점검 대상이다 (서버 코드의 설정 위생과 다르다) → 미루지 않는다
        mobile = g is not None and c.get("repo") in (getattr(g, "app_surface", None) or {}) and \
            (f.get("rule") or "").startswith(("android-", "java-hardcoded-key", "java-static-iv", "java-trust", "java-weak-tls"))
        if c.get("cat") == "REFLECT" and f.get("verdict") == "NO_CALLER" and g is not None and                 c.get("repo") in (getattr(g, "app_surface", None) or {}):
            return "푼 모바일 앱에서 바깥 입력이 닿지 않는 리플렉션 — 보호 솔루션이 API 호출을 리플렉션 뒤에 숨긴 흔적이 대부분이다"
        if g is not None and c.get("repo") in (getattr(g, "app_surface", None) or {}) and                 str(c.get("file") or "").lower().endswith((".js", ".mjs", ".cjs", ".ts")):
            if c.get("cat") == "NOSQLI":
                return "푼 모바일 앱 안의 웹 자산 — 웹뷰에서 도는 화면 코드라 NoSQL 질의가 없다 (.find() 는 배열·모델 조회)"
            if f.get("verdict") == "NO_CALLER" and _hashed_bundle(c.get("file")):
                return "푼 모바일 앱 안의 압축된 빌드 묶음(내용 해시 이름)에서 호출자를 못 찾은 항목 — 한 줄로 합쳐진 라이브러리 코드"
        if f.get("sev") == "low" and not mobile:
            if "weak-random" in (f.get("rule") or "") and _secret_statement(c):
                return ""
            return "영향이 낮은 유형 (존재 확인·반복 횟수 등)"
        if f.get("rule") == "android-prefs-tainted" and _typed_only(f):
            return "화면에 직접 적은 값을 자기 앱의 설정에 저장한다 — 다른 앱이나 링크가 넣은 값이 아니다"
        if f.get("half") and not any(w in "".join(e.get("code") or "" for e in c["evidence"][:1]).lower().replace("_", "") for w in _SERVES):
            return "빗금(/)이나 ../ 를 막아 두어 리눅스 서버라면 위 폴더로 나가지 못한다 — 윈도우 서버에서만 ..\\ 로 지나간다"
        if f.get("one_level"):
            return "한 겹 대입 obj[key] = v — key 가 __proto__ 여도 그 객체 하나의 원형만 바뀌고 다른 객체로 번지지 않는다"
        if c.get("cat") == "PROTO" and not f.get("source_confirmed") and g is not None and g.role(c["repo"], c.get("file") or "") == "frontend":
            return "브라우저에서만 도는 화면 코드이고 키가 바깥에서 온다는 근거가 없다 — 바뀌어도 자기 화면의 객체뿐이다"
        if f.get("verdict") == "CONFIG" and c.get("cat") in ("CONFIG", "LOG") and not mobile:
            return "설정 위생 점검 (약한 해시·쿠키 속성·로그 등, 값 추적 없음)"
        if c.get("cat") == "NOSQLI" and f.get("ours") and not (f.get("rule") or "").endswith("-querylang"):
            return "보낸 값이 아니라 서버가 채운 값(로그인 정보)이다 — 글자로 굳어 있어 연산자 객체({$ne: …})가 될 수 없다"
        if c.get("cat") == "NOSQLI" and not (f.get("rule") or "").endswith("-querylang") and _flow_sources(c) and all(t.startswith(("req.params", "request.params", "ctx.params"))
                                                                 for t in _flow_sources(c)):
            return "입력원이 경로 매개변수뿐 — 라우터가 항상 문자열로 주므로 연산자 객체({$ne: …})를 넣을 수 없다"
        if not f.get("structural") and _local_source_only(c):
            return "입력원이 명령행 인자·환경변수뿐 — 실행한 사람이 주는 값이라 원격에서 정할 수 없다 (CodeQL 위협 모델 기본값)"
        if f.get("verdict") == "NO_CALLER" and not f.get("structural") and _expected_param(c):
            return "호출자 없는 함수가 이름부터 명령·코드·템플릿인 매개변수를 실행 — 그렇게 쓰라고 만든 API (CodeQL 라이브러리 입력 예외, Fluffy)"
    if t == "GUARD" and f.get("rule") == "inner" and set(f.get("gaps") or ("",)) <= {"wrap", "link6"}:
        return "안쪽 주소를 막는 확인에서 빠진 것이 NAT64 · 6to4 로 감싼 꼴과 같은 망 안의 IPv6 주소뿐이다 — 그런 변환기가 있는 망에서만 통한다"
    if t == "AUTHZ" and (why := _no_door(c)):
        return why
    if t == "AUTHZ" and not f.get("baseline"):
        fl = c.get("flags") or []
        if fl and all(x.startswith(_WEAK_AUTHZ_FLAGS) for x in fl):
            return "이웃과의 비교만으로 든 인가 의심 (데이터 접근·식별자 근거 없음)"
    return ""


def _address(c: dict) -> tuple:
    """이름 없는 처리 함수(app.get('/a', (req, res) => …))는 파일 안에서 이름이 모두 같다. 주소가 다르면 다른 기능이다"""
    e = c.get("entry") or {}
    return (e.get("method"), e.get("path")) if "<" in (c.get("fn") or "") and c["fn"] != "<file>" and e.get("path") else ()


def _merge_same_function(cands: list[dict]) -> list[dict]:
    """한 함수 안에서 같은 유형·같은 판정으로 여러 줄이 잡히면 검토는 함수 단위로 한 번이면 된다 — 맨 앞(우선순위·점수 순) 하나만 남기고
    나머지 위치는 그 후보의 also 에 적는다. 위치 정보는 버리지 않는다. (세 검증 세트에서 잃는 정답 없이 후보 7~11% 감소)"""
    head, out = {}, []
    for c in cands:
        if c.get("type") != "INJECTION" or not c.get("fn"):
            out.append(c)
            continue
        k = (c["repo"], c["file"], c["fn"], c.get("cat"), (c.get("facts") or {}).get("verdict"), _address(c))
        h = head.get(k)
        if h is None:
            head[k] = c
            out.append(c)
            continue
        h.setdefault("also", []).extend([_also(c)] + (c.get("also") or []))
    for h in out:
        if h.get("also"):
            ln = sorted({a["line"] for a in h["also"]} - {h["line"]})
            what = "같은 함수에 같은 유형" if h["type"] == "INJECTION" else "이 파일에 똑같은 코드"
            h["flags"] = list(h.get("flags") or []) + [f"{what} {len(h['also'])}곳 더 ({', '.join(map(str, ln[:8]))}{' …' if len(ln) > 8 else ''}행)"]
    return out


_ONE_CALL = {("LLM", "unsafe"), ("GUARD", "fetch")}          # 한 번 판단하면 되는 것: 같은 설정을 켠 자리들


def _merge_same_setting(cands: list[dict]) -> list[dict]:
    """같은 설정을 여러 파일에서 켰고(모델 종류마다 trust_remote_code=True) 어느 주소에서 오는지 이어지지 않으면 판단은 저장소에 한 번이면 된다.
    셋이 넘으면 맨 앞 하나만 남기고 나머지 자리는 그 후보에 적는다"""
    by: dict = {}
    for c in cands:
        rule = (c.get("facts") or {}).get("rule")
        if (c.get("type"), rule) in _ONE_CALL and not (c.get("entry") or {}).get("path") or rule == "inner" and c["priority"] == "P3":          # 덜 급한 같은 빈틈: 고칠 곳도 하나다
            by.setdefault((c["repo"], rule, c["priority"], "" if rule == "inner" else c["title"].rpartition(" — ")[2]), []).append(c)
    gone = set()
    for (_repo, rule, *_x), (h, *rest) in by.items():
        if len(rest) < (1 if rule == "inner" else 2):
            continue
        gone |= {id(c) for c in rest}
        h["also"] = [{**_also(c), "file": c["file"], "fn": c.get("fn") or ""} for c in rest]
        h["flags"] = list(h.get("flags") or []) + [f"같은 것이 {len(rest)}곳 더 있다 — 함께 판단하면 된다: " + ", ".join(f"{c['file'].rpartition('/')[2]}:{c['line']}" for c in rest[:8]) + (" …" if len(rest) > 8 else "")]
        h["evidence"] = list(h.get("evidence") or []) + [{**(c.get("evidence") or [{}])[0], "kind": "same", "detail": "같은 것이 있는 다른 곳", "repo": c["repo"], "file": c["file"], "line": c["line"]} for c in rest[:12]]
    return [c for c in cands if id(c) not in gone]


def _also(c: dict, same: bool = False) -> dict:
    ev = (c.get("evidence") or [{}])[0]
    return {"line": c["line"], "rule": (c.get("facts") or {}).get("rule"), "code": (ev.get("code") or "")[:200], "detail": (ev.get("detail") or "")[:200],
            **({"same": True} if same else {})}


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _review_order(cands: list[dict]) -> list[dict]:
    """검토 순서. 진입점 도달 여부(P1~P3)만으로 줄을 세우면 정답이 뒤에 묻힌다 — 세 검증 세트에서 정답의 대부분이 P3 였다.
    통계 순위(z-ranking: Kremenek & Engler)의 생각을 쓴다: 한 저장소에서 같은 규칙이 수십 번 걸리면 그 코드베이스의 관용 패턴일
    가능성이 높고, 한두 번만 걸리는 규칙이 일탈이다. 순서 = 구조 근거 탐지 → 저장소 안 드묾(≤3, ≤10, 그 밖) → 심각도 → 기존 우선순위·점수.
    (정답이 상위 5건 안에 드는 CVE: cve2 22→42/53, cve3 6→10/14, cve4 6→8/11. 지우는 것은 없다 — 순서만 바꾼다.)"""
    n = {}
    for c in cands:
        if c.get("type") == "INJECTION":
            k = (c["repo"], (c.get("facts") or {}).get("rule"))
            n[k] = n.get(k, 0) + 1 + sum(not a.get("same") for a in c.get("also") or [])
    rank = {"P1": 0, "P2": 1, "P3": 2}

    def key(c):
        f = c.get("facts") or {}
        tail = (rank.get(c["priority"], 3), -float(c.get("score") or 0), c["repo"], c["file"], c["line"])
        if c.get("type") == "INJECTION":
            if f.get("structural"):
                return (0, 0, 0, 0) + tail
            m = n.get((c["repo"], f.get("rule")), 1)
            c["rule_hits_in_repo"] = m
            # 값의 출처: 매개변수·외부 입력에서 온 값이 필드·출처 미확인 값보다 먼저 (호출자가 값을 정할 수 있다)
            fl = ((f.get("path") or [{}])[0].get("flow") or "")
            weak_src = 0 if (not fl or fl.startswith(("파라미터", "외부입력"))) else 1
            if f.get("verdict") == "NO_CALLER" and fl.startswith("파라미터") and not c.get("_lib_flag"):
                c["_lib_flag"] = True
                c["flags"] = list(c.get("flags") or []) + ["호출자 없는 함수의 매개변수가 입력원 — 라이브러리 공개 API 라면 호출하는 쪽 입력"]
            return (1, 0 if m <= 3 else 1 if m <= 10 else 2, _SEV_RANK.get(f.get("sev"), 2), weak_src) + tail
        return (1, 2, 2, 0) + tail
    out = sorted(cands, key=key)
    for i, c in enumerate(out, 1):
        c["review_rank"] = i
        c.pop("_lib_flag", None)
    return out


# 모바일 규칙이 값의 출처까지 따라가 적은 자리를 글자만 보고 적은 옛 규칙들
_MOBILE_OLD = {
    "store-plain": ("android-prefs-secret", "swift-defaults-secret", "swift-plaintext-store", "android-sql-secret"), "store-shared": ("android-temp-external",), "key-fixed": ("java-hardcoded-key", "java-static-iv", "java-hardcoded-cred"), "iv-fixed": ("java-static-iv",),
    "bio-bool": ("android-biometric-no-crypto",), "bio-key-free": ("android-biometric-no-crypto",), "tls-any": ("android-trust-all", "android-handler-proceed", "java-trust-all", "java-trust-all-mgr", "swift-trust-all", "android-hostname-verify-true"),
    "leak-log": ("android-log-secret", "android-log-secret2", "android-log-secret-var", "swift-log-secret"), "secret-local": ("android-client-compare", "android-client-const-compare", "java-hardcoded-compare"),
    "pin-local": ("android-client-compare",), "keychain-open": ("swift-keychain-always",), "seed-fixed": ("java-weak-random",)}


def _without_mobile_twins(cands: list[dict]) -> list[dict]:
    """같은 함수(또는 두 줄 안)를 두 규칙이 함께 적었으면 자세한 쪽만 남긴다"""
    told = {(c["repo"], c["file"], old, k) for c in cands if c["type"] == "MOBILE" for old in _MOBILE_OLD.get(c["facts"]["rule"], ())
            for at in [c["line"], *(e["line"] for e in c["evidence"] if c["facts"]["rule"] == "store-plain" and e["file"] == c["file"])] for k in (c["fid"], *range(at - 2, at + 3))}
    return [c for c in cands if c["type"] == "MOBILE" or not told & {(c["repo"], c["file"], (c.get("facts") or {}).get("rule"), k) for k in (c.get("fid") or "-", c["line"])}] if told else cands


def _is_inventory(c: dict) -> bool:
    return c.get("type") == "AUTHZ" and bool((c.get("facts") or {}).get("baseline"))


def build_candidates(g, findings, ckpt_dir=None) -> list[dict]:
    from .screens import Screens, attach
    try:
        g._ui = Screens(g)
    except Exception as e:  # noqa: BLE001 — 화면을 못 읽어도 분석은 계속
        print(f"[screens] 화면 코드를 읽지 못함: {e}")
        g._ui = None
    logic = analyze_logic(g, ckpt_dir)
    inj = _injection_candidates(g, findings)
    _attach_requests(g, inj)
    told = getattr(g, "claim_lines", None) or ()              # 쿠키·헤더로 신원을 정하는 줄은 인가 후보가 요청 원문까지 갖춰 적었다
    cands = inj + [c for c in _template_candidates(g) if (c.get("facts") or {}).get("rule") != "trusted-identity-header" or (c["repo"], c["file"], c["line"]) not in told and
                   not logged(c["evidence"][0]["code"])] + logic
    # 결제 · 웹훅의 '서명 확인을 건너뛴다' 후보가 같은 자리를 더 자세히(어느 주소가 풀리는지까지) 적었으면 일반 규칙의 것은 되풀이다
    skips = {(c["repo"], c["file"], k) for c in logic if c["type"] == "PAY" and c["facts"].get("rule") == "skip" for k in (c["line"], c["fid"]) if k}
    again = ("optional-signature-check", "unset-secret-skips-verify")
    cands = [c for c in cands if (c.get("facts") or {}).get("rule") not in again and c["type"] != "GUARD" or not skips & {(c["repo"], c["file"], c["line"]), (c["repo"], c["file"], c.get("fid"))}]
    cands = _without_mobile_twins(cands)
    rank = {"P1": 0, "P2": 1, "P3": 2}
    seen, out = {}, []
    for c in sorted(cands, key=lambda c: (rank.get(c["priority"], 3), -float(c.get("score") or 0), c["repo"], c["file"], c["line"])):
        if (h := seen.get(c["key"])) and c["type"] == "INJECTION" and _address(c) != _address(h):          # 코드 줄이 똑같은 다른 주소 (먼저 온 것은 열쇠를 그대로 둔다 — 전에 남긴 판정이 이어진다)
            c["key"] = _key(c["key"], *_address(c))
        if h := seen.get(c["key"]):
            if c["type"] in ("INJECTION", "TEMPLATE") and c["line"] != h["line"]:          # 똑같은 코드가 또 있다: 줄 번호는 남긴다
                h.setdefault("also", []).append(_also(c, same=True))
            continue
        if _mcp_inventory_noise(c):
            continue
        seen[c["key"]] = c
        out.append(c)
    # 근거 없는 '기본 인가 확인' (진입점마다 하나씩 생기는 전수 점검 목록) 은 검토 대기열이 아니라 목록이다 — 따로 둔다.
    # 검토 후보의 약 20% 였고, 세 검증 세트에서 정답에 닿은 것이 하나도 없었다. DAST 전수 점검(dast_targets_all.json)에는 계속 쓴다.
    g.authz_inventory = [c for c in out if _is_inventory(c)]
    out = [c for c in out if not _is_inventory(c)]
    out = _merge_same_setting(_merge_same_function(out))
    low = []
    for c in out:
        why = ""
        with spared("참고 목록 가르기", c):
            why = _low_tier(c, g)
        if why:
            c["tier"], c["tier_reason"] = "low", why
            low.append(c)
    g.candidates_low = low
    out = [c for c in out if c.get("tier") != "low"]
    out = _review_order(out)
    if g._ui is not None:
        try:
            attach(g, out + low)
        except Exception as e:  # noqa: BLE001
            print(f"[screens] 메뉴 경로를 붙이지 못함: {e}")
    g._ui = None
    g.candidates = out
    return out


# ----------------------------------------------------------------------------- 사각지대
def blind_spots(g, findings) -> dict:
    """정적 분석이 '못 본 곳'. AI/사람이 따로 확인해야 하는 목록."""
    per_repo = defaultdict(lambda: {"parsed_files": 0, "skipped": {}, "unsupported": {}, "unresolved_calls": 0,
                                    "http_unlinked": 0, "unmatched_routes": 0, "not_routed_entries": 0,
                                    "limit_findings": 0, "entries": 0, "resolve_rate": None})
    for repo, b in g.blind.items():
        r = per_repo[repo]
        r["parsed_files"] = b.get("parsed_files", 0)
        r["skipped"] = b.get("skipped_count", {})
        r["unsupported"] = b.get("unsupported", {})
    for u in g.unresolved:
        fn = g.funcs.get(u.get("caller") or u.get("fid") or "", {})
        per_repo[u.get("repo") or fn.get("repo", "?")]["unresolved_calls"] += 1
    for h in g.http_unlinked:
        per_repo[h["repo"]]["http_unlinked"] += 1
    for u in g.unmatched_routes:
        per_repo[u["repo"]]["unmatched_routes"] += 1
    for fid, e in g.entries.items():
        per_repo[e["repo"]]["entries"] += 1
        if (g.exposure.get(fid) or {}).get("status") == "NOT_ROUTED":
            per_repo[e["repo"]]["not_routed_entries"] += 1
    for f in findings:
        if f["verdict"] == "LIMIT":
            per_repo[f["sink"]["repo"]]["limit_findings"] += 1
    cov = getattr(g, "coverage", None) or {}
    for row in cov.get("repos", []) if isinstance(cov.get("repos"), list) else []:
        if row.get("repo") in per_repo:
            per_repo[row["repo"]]["resolve_rate"] = row.get("rate")
    notes = []
    faults = list(dict.fromkeys([*getattr(g, "faults", ()), *FAULTS]))
    if faults:
        print(f"[blind] 분석기가 코드를 읽다가 실패해 건너뛴 자리 {len(faults)}곳 (그 자리에는 후보가 없어도 안전하다는 뜻이 아니다): " + " · ".join(x[:160] for x in faults[:3]))
        notes.append({"repo": "", "level": "high", "msg": f"분석기가 코드를 읽다가 실패해 건너뛴 자리 {len(faults)}곳. 그 자리에는 후보가 없어도 안전하다는 뜻이 아니다"})
        notes += [{"repo": x.rpartition(" — ")[2] if " — " in x else "", "level": "mid", "msg": x.rpartition(" — ")[0] or x} for x in faults[:30]]
    for repo, r in per_repo.items():
        if r["unsupported"] and not r["parsed_files"]:
            notes.append({"repo": repo, "level": "high", "msg": f"지원 안 되는 언어만 있음: {r['unsupported']} → 코드 분석 결과 없음"})
        elif r["unsupported"]:
            notes.append({"repo": repo, "level": "mid", "msg": f"일부 파일 미지원: {r['unsupported']}"})
        if r["skipped"]:
            notes.append({"repo": repo, "level": "mid", "msg": f"건너뛴 파일: {r['skipped']}"})
        if r["parsed_files"] and not r["entries"] and g.role(repo) not in ("frontend", "gateway", "proxy", "infra", "library", "ci", "database", "scripts", "config", "static", "docs"):
            notes.append({"repo": repo, "level": "low", "msg": "진입점을 못 찾음 (라이브러리이거나 지원 안 되는 프레임워크)"})
    try:
        from .modules import analyze_modules_and_specs
        ms = analyze_modules_and_specs(g, g.root)
    except Exception as e:  # noqa: BLE001
        print(f"[modules] 모듈/OpenAPI 분석 실패: {e}")
        ms = {"modules": {}, "openapi": {}}
    for repo, sp in ms["openapi"].items():
        if sp["spec_only"]:
            notes.append({"repo": repo, "level": "high", "msg": f"OpenAPI 스펙에는 있는데 코드에서 진입점을 못 찾은 API {len(sp['spec_only'])}개 "
                          f"(예: {', '.join(o['method'] + ' ' + o['path'] for o in sp['spec_only'][:3])})"})
        if sp["code_only"]:
            notes.append({"repo": repo, "level": "low", "msg": f"스펙에 없는(문서화 안 된) 진입점 {len(sp['code_only'])}개"})
    for repo, mods in ms["modules"].items():
        if repo in per_repo:
            per_repo[repo]["modules"] = len(mods)
    return {"repos": dict(sorted(per_repo.items())), "notes": notes, "modules": ms["modules"], "openapi": ms["openapi"],
            "http_unlinked": g.http_unlinked[:5000], "unmatched_routes": g.unmatched_routes[:2000],
            "unresolved_sample": g.unresolved[:2000], "faults": faults[:300],
            "summary": {"repos": len(per_repo), "faults": len(faults), "unsupported_files": sum(sum(r["unsupported"].values()) for r in per_repo.values()),
                        "skipped_files": sum(sum(r["skipped"].values()) for r in per_repo.values()),
                        "unresolved_calls": len(g.unresolved), "http_unlinked": len(g.http_unlinked),
                        "unmatched_routes": len(g.unmatched_routes),
                        "not_routed_entries": sum(r["not_routed_entries"] for r in per_repo.values())}}


# ----------------------------------------------------------------------------- AI 내보내기
def _snippets(src: SourceCache, c: dict, ctx=6, max_blocks=10) -> list[dict]:
    blocks, seen = [], set()
    locs = [(c["repo"], c["file"], c["line"])] + [(e.get("repo"), e.get("file"), e.get("line")) for e in c.get("evidence", [])]
    for repo, file, line in locs:
        if not repo or not file or not line or (repo, file, line // (ctx * 2)) in seen:
            continue
        seen.add((repo, file, line // (ctx * 2)))
        ls = src.lines(repo, file)
        if not ls:
            continue
        s, e = max(1, line - ctx), min(len(ls), line + ctx)
        blocks.append({"repo": repo, "file": file, "start": s, "focus": line,
                       "code": "\n".join(f"{i:>5}{'>' if i == line else ' '} {ls[i - 1]}" for i in range(s, e + 1))})
        if len(blocks) >= max_blocks:
            break
    return blocks


def write_ai_export(g, cands: list[dict], blind: dict, out: Path) -> None:
    ai = out / "ai"
    ai.mkdir(parents=True, exist_ok=True)
    src = SourceCache(g.root)
    with open(ai / "candidates.jsonl", "w", encoding="utf-8") as fh:
        for c in cands:
            fh.write(dumps_line({**c, "type_label": TYPE_LABEL.get(c["type"], c["type"]), "snippets": _snippets(src, c)}) + "\n")
    with open(ai / "entries.jsonl", "w", encoding="utf-8") as fh:
        for fid, p in (getattr(g, "entry_profiles", None) or {}).items():
            fh.write(dumps_line({"fid": fid, "method": p["entry"].get("method"), "path": p["entry"].get("path"),
                                 "repo": p["entry"].get("repo"), "file": p["entry"].get("file"), "line": p["entry"].get("line"),
                                 "framework": p["entry"].get("framework"), "exposure": p["exposure"], "external_paths": p["ext_paths"],
                                 "auth": p["auth"]["status"], "auth_evidence": (p["auth"].get("evidence") or [])[:3],
                                 "inputs": p["inputs"], "role_checks": p["role"][:5], "principal_uses": p["principal"][:5],
                                 "owner_compares": p["owner_cmp"][:5], "data": [{k: v for k, v in d.items() if k != "fid"} for d in p["data"][:20]],
                                 "state_actions": p["state_actions"][:10], "session_reads": p["sess_r"][:10],
                                 "session_writes": p["sess_w"][:10], "siblings": p.get("siblings", [])}) + "\n")
    with open(ai / "functions.jsonl", "w", encoding="utf-8") as fh:
        for fid, fn in g.funcs.items():
            fh.write(dumps_line({"id": fid, "repo": fn["repo"], "file": fn["file"], "line": fn["line"], "end_line": fn.get("end_line"),
                                 "name": fn["name"], "cls": fn.get("cls"), "kind": fn["kind"], "lang": fn["lang"],
                                 "params": fn.get("params"), "entry": bool(g.entries.get(fid))}) + "\n")
    with open(ai / "edges.jsonl", "w", encoding="utf-8") as fh:
        for e in g.edges:
            fh.write(dumps_line({k: e.get(k) for k in ("src", "dst", "type", "confidence", "reason", "how", "repo", "file", "line", "code")
                                 if e.get(k) not in (None, "")}) + "\n")
    with open(ai / "unresolved.jsonl", "w", encoding="utf-8") as fh:
        for u in g.unresolved:
            fh.write(dumps_line(u) + "\n")
    with open(ai / "dropped.jsonl", "w", encoding="utf-8") as fh:      # 후보에서 빠진 항목 (다시 확인용)
        for d in getattr(g, "dropped", None) or []:
            fh.write(dumps_line(d) + "\n")
    write_json(ai / "blindspots.json", blind)
    try:                                                  # 남용 검토용 기능 목록 (skills/feature_pack.py 가 읽는다). 실패해도 분석 결과는 남긴다
        from .features import feature_list
        from .logic import LogicAnalyzer
        write_json(ai / "features.json", feature_list(getattr(g, "_logic", None) or LogicAnalyzer(g)))          # 저장소를 다 읽는 일이라 후보를 만들 때 쓴 것을 다시 쓴다
    except Exception as e:  # noqa: BLE001
        print(f"[ai] 기능 목록을 만들지 못함: {type(e).__name__}: {e}")
    guide = (Path(__file__).resolve().parent.parent / "review" / "AI_GUIDE.md")
    if guide.exists():
        (ai / "AI_GUIDE.md").write_text(guide.read_text(encoding="utf-8"), encoding="utf-8")
    (ai / "verdicts.example.jsonl").write_text(json.dumps({
        "key": cands[0]["key"] if cands else "<후보 key>", "verdict": "CONFIRMED", "confidence": "high",
        "reason": "근거 요약", "evidence": [{"repo": "...", "file": "...", "line": 1, "note": "..."}],
        "corrections": [{"op": "add_edge", "src": "<repo::file::Cls.method>", "dst": "<repo::file::Cls.method>",
                         "reason": "리플렉션으로 호출됨", "file": "...", "line": 1}], "by": "my-ai"}, ensure_ascii=False) + "\n",
        encoding="utf-8")
    print(f"[ai] AI 검증용 데이터 → {ai} (후보 {len(cands)}개, 함수 {len(g.funcs):,}, 엣지 {len(g.edges):,})")
