"""인가 경계가 아닌 진입점(MCP 도구, 수명주기 이벤트 리스너)에 붙는 업무 로직 후보 필터의 단위 테스트.
값 추적(INJECTION) 후보와 근거 있는 인가 후보는 남아야 한다."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer.code.candidates import _mcp_inventory_noise as drop  # noqa: E402

MCP = {"method": "MCP", "path": "mcp:tool:ssh_tail"}
SIB = [{"kind": "same-class", "other_route": "MCP mcp:tool:ssh_execute"}]
CASES = [
    # (후보, 버려야 하는가)
    ({"type": "AUTHZ", "entry": MCP, "facts": {"baseline": True}}, True),
    ({"type": "AUTHZ", "entry": MCP, "facts": {"baseline": False, "siblings": []}}, True),      # HTTP 문구뿐
    ({"type": "AUTHZ", "entry": MCP, "facts": {"baseline": False, "siblings": SIB}}, False),    # 다른 도구에는 검사가 있음
    ({"type": "RACE", "entry": MCP, "facts": {}}, True),
    ({"type": "INJECTION", "entry": MCP, "facts": {}}, False),
    ({"type": "AUTHZ", "entry": {"method": "EVENT", "path": "emit:data"}, "facts": {}}, True),
    ({"type": "AUTHZ", "entry": {"method": "EVENT", "path": "emit:SIGINT"}, "facts": {}}, True),
    ({"type": "INJECTION", "entry": {"method": "EVENT", "path": "emit:data"}, "facts": {}}, False),
    ({"type": "AUTHZ", "entry": {"method": "EVENT", "path": "emit:message"}, "facts": {}}, False),          # 웹소켓 메시지
    ({"type": "AUTHZ", "entry": {"method": "EVENT", "path": "emit:deleteUser"}, "facts": {}}, False),       # socket.io 사용자 정의 이벤트
    ({"type": "AUTHZ", "entry": {"method": "EVENT", "path": "celery:send_report"}, "facts": {}}, False),
    ({"type": "AUTHZ", "entry": {"method": "GET", "path": "/admin/users"}, "facts": {"baseline": True}}, False),
    ({"type": "AUTHZ", "entry": None, "facts": {}}, False),
]


# 검토 대기열에서 뒤로 미루는 분류 (candidates_low.json). 값 추적·구조 근거가 있는 후보는 대기열에 남아야 한다.
from analyzer.code.candidates import _low_tier  # noqa: E402

LOW_CASES = [
    # (후보, 뒤로 미뤄야 하는가)
    ({"type": "RACE", "facts": {}, "flags": ["한정 자원 값을 읽고 계산한 뒤 저장"]}, True),
    ({"type": "INJECTION", "cat": "PATH", "facts": {"sev": "low", "verdict": "EXTERNAL"}}, True),
    ({"type": "INJECTION", "cat": "CONFIG", "facts": {"sev": "medium", "verdict": "CONFIG", "rule": "py-weak-hash"}}, True),
    ({"type": "INJECTION", "cat": "AUTH", "facts": {"sev": "high", "verdict": "CONFIG", "rule": "sibling-missing-authz"}}, False),
    ({"type": "INJECTION", "cat": "SQLI", "facts": {"sev": "critical", "verdict": "NO_CALLER"}}, False),
    ({"type": "INJECTION", "cat": "CMDI", "facts": {"sev": "critical", "verdict": "EXTERNAL"}}, False),
    ({"type": "AUTHZ", "facts": {}, "flags": ["같은 클래스의 다른 진입점(GET /a)에는 권한 검사가 있음"]}, True),
    ({"type": "AUTHZ", "facts": {}, "flags": ["관리 기능으로 보이는 경로/클래스인데 역할(권한) 검사가 보이지 않음"]}, True),
    ({"type": "AUTHZ", "facts": {}, "flags": ["같은 내부 함수(Svc.save, Svc.send)를 부르는 다른 진입점에는 권한 검사가 있는데 여기에는 없음"]}, True),
    ({"type": "INJECTION", "file": "bin/run.js", "facts": {"sev": "high", "verdict": "EXTERNAL", "path": [{"flow": "외부입력 process.argv / 경유: a(L3)"}]}}, True),
    ({"type": "INJECTION", "file": "bin/run.js", "facts": {"sev": "high", "verdict": "EXTERNAL", "path": [{"flow": "외부입력 process.argv, req.query / 경유: a(L3)"}]}}, False),
    ({"type": "INJECTION", "cat": "NOSQLI", "file": "r.js", "facts": {"sev": "medium", "verdict": "EXTERNAL", "path": [{"flow": "외부입력 req.params / 파라미터 req(#0)"}]}}, True),
    ({"type": "INJECTION", "cat": "NOSQLI", "file": "r.js", "facts": {"sev": "medium", "verdict": "EXTERNAL", "path": [{"flow": "외부입력 req.params, req.body / 파라미터 req(#0)"}]}}, False),
    ({"type": "INJECTION", "cat": "SQLI", "file": "r.js", "facts": {"sev": "high", "verdict": "EXTERNAL", "path": [{"flow": "외부입력 req.params / 파라미터 req(#0)"}]}}, False),
    ({"type": "INJECTION", "file": "src/tool.c", "facts": {"sev": "high", "verdict": "EXTERNAL", "path": [{"flow": "외부입력 argv / 경유: a(L3)"}]}}, False),
    ({"type": "AUTHZ", "facts": {}, "flags": ["인증 미확인 상태로 데이터 변경까지 도달", "같은 클래스의 다른 진입점(GET /a)에는 권한 검사가 있음"]}, False),
    ({"type": "AUTHZ", "facts": {}, "flags": ["식별자 입력이 데이터 접근까지 가는데 로그인 사용자 사용/비교가 보이지 않음 (IDOR 의심)"]}, False),
    ({"type": "AUTHZ", "facts": {}, "flags": []}, False),
    ({"type": "MASS_ASSIGN", "facts": {}, "flags": []}, True),
    ({"type": "MASS_ASSIGN", "facts": {}, "flags": ["민감해 보이는 필드를 받을 수 있음: status"]}, True),
    ({"type": "MASS_ASSIGN", "facts": {}, "flags": ["민감해 보이는 필드를 받을 수 있음 (프론트는 안 보냄): role"]}, False),
    ({"type": "MASS_ASSIGN", "facts": {}, "flags": ["요청 객체 전체가 저장/복사 호출로 전달됨: save"]}, False),
    # 이름부터 명령인 매개변수를 실행하는 호출자 없는 함수: 그 함수의 용도 (뒤로). 다른 이름·호출자 있는 경우·경로 sink 는 대기열에 남는다
    ({"type": "INJECTION", "cat": "CMDI", "facts": {"sev": "critical", "verdict": "NO_CALLER", "path": [{"flow": "파라미터 cmd(#0)"}]}}, True),
    ({"type": "INJECTION", "cat": "CMDI", "facts": {"sev": "critical", "verdict": "NO_CALLER", "path": [{"flow": "파라미터 shellCommand(#1) / 경유: c(L3)"}]}}, True),
    ({"type": "INJECTION", "cat": "CMDI", "facts": {"sev": "critical", "verdict": "NO_CALLER", "path": [{"flow": "파라미터 branch(#0)"}]}}, False),
    ({"type": "INJECTION", "cat": "CMDI", "facts": {"sev": "critical", "verdict": "NO_CALLER", "path": [{"flow": "파라미터 cmd(#0), branch(#1)"}]}}, False),
    ({"type": "INJECTION", "cat": "CMDI", "facts": {"sev": "critical", "verdict": "EXTERNAL", "path": [{"flow": "파라미터 cmd(#0)"}]}}, False),
    ({"type": "INJECTION", "cat": "PATH", "facts": {"sev": "high", "verdict": "NO_CALLER", "path": [{"flow": "파라미터 path(#0)"}]}}, False),
    ({"type": "INJECTION", "cat": "CODE", "facts": {"sev": "critical", "verdict": "NO_CALLER", "path": [{"flow": "파라미터 code(#0)"}]}}, True),
    ({"type": "TEMPLATE", "cat": "XSS", "facts": {}, "flags": ["Blade {!! !!}"]}, False),
]


def main() -> int:
    bad = [i for i, (c, want) in enumerate(CASES) if bool(drop(c)) != want]
    if bad:
        print("FAIL 후보 필터:", [CASES[i] for i in bad])
        return 1
    bad = [i for i, (c, want) in enumerate(LOW_CASES) if bool(_low_tier(c)) != want]
    if bad:
        print("FAIL 뒤로 미루기:", [LOW_CASES[i] for i in bad])
        return 1
    print(f"OK 뒤로 미루기 {len(LOW_CASES)}건")
    from analyzer.code.candidates import _merge_same_function

    def mk(line, fn="f", cat="SQLI", verdict="EXTERNAL", t="INJECTION", file="a.py"):
        return {"type": t, "repo": "r", "file": file, "fn": fn, "cat": cat, "line": line, "flags": [], "facts": {"verdict": verdict, "rule": "x"},
                "evidence": [{"code": f"q({line})", "detail": ""}]}
    m = _merge_same_function([mk(1), mk(2), mk(3), mk(4, cat="CMDI"), mk(5, fn="g"), mk(6, verdict="NO_CALLER"), mk(7, t="AUTHZ"),
                              mk(8, t="AUTHZ"), mk(9, file="b.py")])
    ok = [c["line"] for c in m] == [1, 4, 5, 6, 7, 8, 9] and [x["line"] for x in m[0]["also"]] == [2, 3] and         any("2곳 더" in f for f in m[0]["flags"]) and not any(c.get("also") for c in m[1:])
    if not ok:
        print("FAIL 같은 함수 병합:", [(c["line"], c.get("also")) for c in m])
        return 1
    print("OK 같은 함수 병합")
    from analyzer.code.candidates import _review_order

    def rc(line, rule, prio="P3", sev="high", structural=False, t="INJECTION"):
        return {"type": t, "repo": "r", "file": "a.py", "line": line, "priority": prio, "score": 1,
                "facts": {"rule": rule, "sev": sev, "structural": structural}}
    q = [rc(i, "common", prio="P1") for i in range(1, 13)] + [rc(20, "rare", sev="medium"), rc(21, "rare-crit", sev="critical"),
                                                               rc(22, "sibling", structural=True), rc(23, None, prio="P1", t="AUTHZ")]
    o = [c["line"] for c in _review_order(q)]
    if o[:3] != [22, 21, 20] or o[-1] != 23 or [c["review_rank"] for c in _review_order(q)] != list(range(1, 17)):
        print("FAIL 검토 순서:", o)
        return 1
    print("OK 검토 순서 (구조 근거 → 드문 규칙 → 흔한 규칙)")
    print(f"OK 후보 필터 {len(CASES)}건")
    return 0


if __name__ == "__main__":
    sys.exit(main())
