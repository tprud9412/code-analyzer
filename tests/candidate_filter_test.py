"""인가 경계가 아닌 진입점(MCP 도구, 수명주기 이벤트 리스너)에 붙는 업무 로직 후보 필터의 단위 테스트.
값 추적(INJECTION) 후보와 근거 있는 인가 후보는 남아야 한다."""
import sys
import tempfile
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
    # gRPC 도구가 만든 전달 코드: 확인은 뒤의 서비스가 한다. 값이 흘러드는 후보와 사람이 쓴 코드는 남는다
    ({"type": "AUTHZ", "file": "g/api/order.pb.gw.go", "entry": {"method": "DELETE", "path": "/{pattern_Orders_Delete_0}"}, "facts": {"siblings": SIB}}, True),
    ({"type": "STATE_SKIP", "file": "g/api/order.pb.gw.go", "entry": {"method": "POST", "path": "/{pattern_Orders_Pay_0}"}, "facts": {}}, True),
    ({"type": "INJECTION", "file": "g/api/order.pb.gw.go", "entry": {"method": "POST", "path": "/{pattern_Orders_Pay_0}"}, "facts": {}}, False),
    ({"type": "AUTHZ", "file": "g/api/order.go", "entry": {"method": "GRPC", "path": "/Orders/Delete"}, "facts": {}}, False),
]


# 검토 대기열에서 뒤로 미루는 분류 (candidates_low.json). 값 추적·구조 근거가 있는 후보는 대기열에 남아야 한다.
from analyzer.code.candidates import _low_tier  # noqa: E402

def away(kind, fw, path, **kw):
    return {"type": "AUTHZ", "facts": {}, "flags": ["인증 미확인 상태로 데이터 변경까지 도달"], "evidence": [{"kind": "auth:" + kind, "detail": "까닭"}], "entry": {"framework": fw, "path": path}, **kw}


# 폴더 이름이 시험 · 예제를 뜻하는 자리와 그렇지 않은 자리
from analyzer.common import is_test_file, trial, unshipped, walk_files  # noqa: E402
from analyzer.repos import repo_fingerprint  # noqa: E402

PLACES = [
    # (파일, 시험 코드의 자리, 운영 코드가 아닌 자리, 이름이 시험 코드)
    ("src/main/java/com/insure/coverage/CoverageController.java", 0, 0, 0),              # 보험의 보장. 시험 결과 폴더가 아니다
    ("src/main/java/com/bank/test/TestController.java", 0, 0, 0),
    ("src/main/java/com/example/demo/OrderController.java", 0, 0, 0),                    # 스프링이 처음 만들어 주는 패키지 이름
    ("coverage/lcov-report/index.js", 1, 1, 0),
    ("modules/coverage/coverage.service.ts", 0, 0, 0),
    ("src/test/java/com/bank/OrderIT.java", 1, 1, 0),
    ("spec/src/main/java/org/x/spec/Scheme.java", 0, 0, 0), ("coverage/src/main/java/com/insure/A.java", 0, 0, 0),     # 모듈 이름
    ("examples/shop/src/main/java/A.java", 0, 0, 0),
    ("order-test/src/main/java/com/x/test/Fake.java", 1, 0, 0), ("tests/src/main/java/com/x/Util.java", 1, 0, 0),      # 시험을 돕는 모듈
    ("tests/src/Main/Classes/ThemeCase.php", 1, 1, 0), ("src/Main/Models/Theme.php", 0, 0, 0),                      # 메이븐이 아니라 모듈 이름
    ("WebContent/test/run.jsp", 0, 0, 0), ("src/main/webapp/test/run.jsp", 0, 0, 0),     # 웹 폴더에 남은 시험 페이지는 주소로 열린다
    ("htdocs/test/run.php", 0, 0, 0), ("WebContent/js/test/run.js", 1, 1, 0),
    ("tests/run.php", 1, 1, 0), ("samples/Basic/01.php", 0, 1, 0), ("app/samples/List.php", 0, 0, 0),
    ("packages/kit/examples/a.ts", 0, 1, 0), ("src/main/webapp/app/order.spec.ts", 1, 1, 1),
    ("web/mail_test.php", 0, 0, 0), ("web/test_upload.jsp", 0, 0, 0), ("app/latest.php", 0, 0, 0), ("src/OrderTest.php", 0, 0, 1),
    ("a/Contest.java", 0, 0, 0), ("a/OrderTests.cs", 0, 0, 1), ("a/api_test.go", 0, 0, 1), ("a/test_api.py", 0, 1, 1),
]

LOW_CASES = [
    # (후보, 뒤로 미뤄야 하는가)
    (away("test-code", "php-file", "/samples/Basic/01.php"), True),                    # 라이브러리의 예제
    (away("php-direct-guard", "php-file", "/inc/save.php"), True),                     # 다른 파일이 불러 쓰는 조각
    (away("non-http", "message", "celery:send_report"), True),                         # 일을 맡긴 쪽이 확인한다
    (away("non-http", "message", "kafka:order.paid"), True),
    (away("non-http", "message", "emit:deleteUser"), False),                           # socket.io: 브라우저가 직접 보낸다
    (away("non-http", "chatbot", "/reset"), False),                                    # 누구나 말을 걸 수 있다
    (away("non-http", "android", "com.x.PayActivity"), False),                         # 다른 앱이 부른다
    (away("php-page", "php-file", "/save.php"), False),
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
    with tempfile.TemporaryDirectory() as d:                              # vendor: 외부 라이브러리인가, 판매자 기능인가
        for f in (*(own := ("a/src/main/java/com/shop/vendor/web/VendorController.java", "b/src/kr/co/shop/vendor/VendorDao.java", "c/src/vendor/vendor.controller.ts",
                            "d/shop/vendor/views.py", "e/WebContent/WEB-INF/jsp/vendor/list.jsp", "b/src/kr/co/shop/target/TargetDao.java", "c/src/coverage/coverage.service.ts")),
                  "vendor/acme/lib/A.php", "f/vendor/github.com/x/y.go", "g/static/vendor/jquery.js", "h/vendor/java/com/lib/Util.java", "a/src/main/java/com/shop/node_modules/x.js",
                  "a/target/classes/A.java", "c/dist/controllers/pay.controller.js", "c/coverage/coverage.service.ts.html", "d/build/lib/shop/views.py", "f/out/routes.js", "f/dist/distributor.controller.js"):
            (Path(d) / f).parent.mkdir(parents=True, exist_ok=True)
            (Path(d) / f).write_text("x", encoding="utf-8")
        got = {p.relative_to(d).as_posix() for p in walk_files(Path(d))}
        assert got == set(own), got ^ set(own)
        before = repo_fingerprint(Path(d))
        (Path(d) / "vendor/acme/lib/A.php").write_text("xx", encoding="utf-8")
        assert repo_fingerprint(Path(d)) == before
        (Path(d) / own[1]).write_text("xx", encoding="utf-8")
        assert repo_fingerprint(Path(d)) != before                       # 읽는 파일이 바뀌면 저장해 둔 결과를 다시 만든다
    bad = [(f, got) for f, *want in PLACES if (got := [int(x(f)) for x in (trial, unshipped, is_test_file)]) != want]
    if bad:
        print("FAIL 폴더 이름:", bad)
        return 1
    print(f"OK 시험 · 예제 자리 {len(PLACES)}건")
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
