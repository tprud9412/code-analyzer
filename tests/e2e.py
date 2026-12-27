"""설치 검증용 통합 테스트: tests/fixture 의 가짜 서비스 묶음을 분석해서 기대 결과와 비교.

  python tests/e2e.py          (.venv 의 python 으로 실행)
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

EXPECTED = {
    # (레포, 파일 끝부분, 카테고리) -> 판정
    ("grp/user-service", "UserMapper.xml", "SQLI"): "EXTERNAL",        # 게이트웨이 → 컨트롤러 → 서비스 → MyBatis ${}
    ("grp/user-service", "UserController.java", "REQ_PATH"): "EXTERNAL",   # @Value URL + 파라미터: 서버는 설정으로 정해져 있어 쿼리만 바꿀 수 있다 (SSRF 아님)
    ("grp/report-service", "main.py", "CMDI"): "EXTERNAL",             # 내부 API지만 user-service가 HTTP로 중계
    ("grp/file-svc", "routes.ts", "PATH"): "EXTERNAL",
    ("grp/file-svc", "routes.ts", "CMDI"): "EXTERNAL",
    ("grp/board-php", "list.php", "SQLI"): "DIRECT_FILE",
    ("grp/board-php", "Admin.php", "PATH"): "INTERNAL_ENTRY",
    ("grp/legacy-batch", "OldJob.java", "SQLI"): "NO_CALLER",
    ("grp/order-service", "OrderRepository.java", "SQLI"): "EXTERNAL",   # search(): permitAll 경로 (아래 인증 검사)
    ("grp/billing-service", "BillingListener.java", "CMDI"): "EXTERNAL",  # Kafka 소비자 ← order-service 생산자
    ("grp/db-scripts", "sp_find_order.sql", "SQLI"): "EXTERNAL",         # 프로시저 내부 EXEC(@sql)
    ("grp/py-api", "items.py", "SQLI"): "EXTERNAL",                      # Java DSL 게이트웨이 + aliases.yml(inventory-api)
    ("grp/node-api", "products.ts", "SQLI"): "INTERNAL_ENTRY",           # TypeORM where(`${}`)
    ("grp/legacy-web", "DownloadServlet.java", "PATH"): "INTERNAL_ENTRY",  # web.xml 서블릿 매핑
}
# 같은 파일에 sink 가 여러 개인 경우: (레포, 파일, 라인) -> 판정
EXPECTED_LINE = {
    ("grp/order-service", "OrderRepository.java", 13): "SANITIZED",      # Long.parseLong 거친 id
    ("grp/node-api", "products.ts", 7): "SANITIZED",                      # parseInt 거친 id
    # --- 해석 정확도 (resolve-lab: 같은 이름의 미끼 클래스/함수가 있음)
    ("grp/resolve-lab", "Helper.java@a", 5): "INTERNAL_ENTRY",           # import com.ex.a.Helper → a 패키지
    ("grp/resolve-lab", "Helper.java@b", 5): "NO_CALLER",                # 미끼: import 안 된 b 패키지
    ("grp/resolve-lab", "Executor.java", 5): "INTERNAL_ENTRY",           # 체인/대입/Lombok getter 반환 타입
    ("grp/resolve-lab", "shell.ts", 4): "INTERNAL_ENTRY",                # tsconfig 별칭 @/util/shell
    ("grp/resolve-lab", "cmd.py", 5): "INTERNAL_ENTRY",                  # from app.services.cmd import
    ("grp/resolve-lab", "Runner.php@A", 5): "INTERNAL_ENTRY",            # use App\A\Runner
    ("grp/resolve-lab", "Runner.php@B", 5): "NO_CALLER",                 # 미끼
    # --- FastAPI: 화이트리스트 사전(.get / [])·placeholder 목록으로 만든 f-string SQL, 상수 호스트 + 카탈로그 경로
    ("grp/fastapi-svc", "items.py", 15): "SANITIZED",
    ("grp/fastapi-svc", "items.py", 20): "SANITIZED",
    ("grp/fastapi-svc", "pricing.py", 13): "SANITIZED",
}
# 경로에 반드시 등장해야 하는 진입점 (파일, 라인) -> {라벨}
EXPECTED_PATH_ENTRIES = {
    ("grp/resolve-lab", "Executor.java", 5): {"GET /lab/chain", "GET /lab/local", "GET /lab/lombok"},
    ("grp/resolve-lab", "Helper.java@a", 5): {"GET /lab/a"},
    ("grp/report-service", "main.py", 8): {"GET /products/price"},   # deploy-config 의 PRICE_API 환경변수로 호스트 해석
}
# 시스템 묶음 / 대상 미확인 라우트
EXPECTED_SAME_SYSTEM = [("grp/user-service", "grp/report-service"), ("grp/java-gateway", "grp/py-api"),
                        ("grp/order-service", "grp/billing-service"), ("grp/deploy-config", "grp/node-api")]
EXPECTED_ISOLATED = {"grp/legacy-batch"}
EXPECTED_UNMATCHED_HOSTS = {"ghost-service"}
# 최고 신뢰도가 high 여야 하는 결과 (이름 기반 추정이 아니라 import 근거)
EXPECTED_HIGH = {("grp/resolve-lab", "shell.ts", 4), ("grp/resolve-lab", "cmd.py", 5),
                 ("grp/resolve-lab", "Helper.java@a", 5), ("grp/resolve-lab", "Runner.php@A", 5)}
EXPECTED_AUTH = {
    ("grp/order-service", "OrderRepository.java", 9): "PUBLIC",          # requestMatchers(...).permitAll()
    ("grp/billing-service", "BillingListener.java", 7): "REQUIRED",       # 생산자 쪽 진입점 anyRequest().authenticated()
    ("grp/py-api", "items.py", 8): "REQUIRED",                            # Depends(get_current_user)
    ("grp/file-svc", "routes.ts", 10): "REQUIRED",                        # router.get(..., auth, ...)
    # FastAPI 라우터 단위 의존성: APIRouter(dependencies=[Depends(get_current_user)]) 에 include_router 된 하위 모듈 라우터
    ("grp/fastapi-svc", "items.py", 24): "REQUIRED",
    ("grp/fastapi-svc", "pricing.py", 18): "REQUIRED",
}
EXPECTED_ENTRY = {("grp/legacy-web", "/download", "servlet(web.xml)")}


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        repos = Path(tmp) / "repos"
        shutil.copytree(HERE / "fixture", repos)
        for d in (repos / "grp").iterdir():
            subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        out = Path(tmp) / "out"
        subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", "--root", str(repos), "--out", str(out),
                        "--workers", "2"], check=True)
        findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        got, by_line, auth, entries_in, conf = {}, {}, {}, {}, {}

        def short(path: str) -> str:
            # 같은 파일 이름이 여러 개인 경우 상위 폴더로 구분: com/ex/a/Helper.java -> Helper.java@a
            parts = path.split("/")
            if parts[-1] in ("Helper.java", "Runner.php") and len(parts) > 1:
                return f"{parts[-1]}@{parts[-2]}"
            return parts[-1]
        for f in findings:
            s = f["sink"]
            lk = (s["repo"], short(s["file"]), s["line"])
            entries_in[lk] = {st["label"] for p in f["paths"] for st in p["steps"] if st["kind"] == "entry"}
            conf[lk] = f["confidence"]
            k = (s["repo"], s["file"].split("/")[-1], s["cat"])
            # 같은 키가 여러 개면 가장 높은 판정을 사용
            if k not in got or f["verdict"] != "SANITIZED":
                got[k] = got.get(k) if got.get(k) not in (None, "SANITIZED") else f["verdict"]
            by_line[lk] = f["verdict"]
            auth[lk] = f.get("auth")
        fails = 0
        for k, v in EXPECTED.items():
            ok = got.get(k) == v
            fails += not ok
            print(f"{'OK  ' if ok else 'FAIL'} {k[0]}/{k[1]} [{k[2]}] 기대={v} 결과={got.get(k)}")
        for k, v in EXPECTED_LINE.items():
            ok = by_line.get(k) == v
            fails += not ok
            print(f"{'OK  ' if ok else 'FAIL'} {k[0]}/{k[1]}:{k[2]} 기대={v} 결과={by_line.get(k)}")
        for k, v in EXPECTED_PATH_ENTRIES.items():
            ok = v <= entries_in.get(k, set())
            fails += not ok
            print(f"{'OK  ' if ok else 'FAIL'} 경로 진입점 {k[1]}:{k[2]} 기대⊇{sorted(v)} 결과={sorted(entries_in.get(k, []))}")
        for k in EXPECTED_HIGH:
            ok = conf.get(k) == "high"
            fails += not ok
            print(f"{'OK  ' if ok else 'FAIL'} 신뢰도 high {k[1]}:{k[2]} 결과={conf.get(k)}")
        for k, v in EXPECTED_AUTH.items():
            ok = auth.get(k) == v
            fails += not ok
            print(f"{'OK  ' if ok else 'FAIL'} 인증 {k[0]}/{k[1]}:{k[2]} 기대={v} 결과={auth.get(k)}")
        import csv
        with open(out / "entries.csv", encoding="utf-8-sig") as fh:
            ents = {(r["repo"], r["path"], r["framework"]) for r in csv.DictReader(fh)}
        for k in EXPECTED_ENTRY:
            ok = k in ents
            fails += not ok
            print(f"{'OK  ' if ok else 'FAIL'} 진입점 {k}")
        if (k := ("grp/user-service", "UserServiceImpl.java", "SQLI")) in got:
            print(f"FAIL 상수만 전달되는 jdbcTemplate 호출이 보고됨: {got[k]}")
            fails += 1
        with open(out / "systems.csv", encoding="utf-8-sig") as fh:
            sysmap = {r["repo"]: r["system"] for r in csv.DictReader(fh)}
        for a, b in EXPECTED_SAME_SYSTEM:
            ok = sysmap.get(a) and sysmap.get(a) == sysmap.get(b) and sysmap.get(a) != "독립"
            fails += not ok
            print(f"{'OK  ' if ok else 'FAIL'} 같은 시스템 {a} / {b} ({sysmap.get(a)} / {sysmap.get(b)})")
        for r in EXPECTED_ISOLATED:
            ok = sysmap.get(r) == "독립"
            fails += not ok
            print(f"{'OK  ' if ok else 'FAIL'} 독립 레포 {r} ({sysmap.get(r)})")
        with open(out / "unmatched_routes.csv", encoding="utf-8-sig") as fh:
            hosts = {r["host"] for r in csv.DictReader(fh)}
        ok = EXPECTED_UNMATCHED_HOSTS <= hosts and "inventory-api" not in hosts
        fails += not ok
        print(f"{'OK  ' if ok else 'FAIL'} 대상 미확인 라우트 {sorted(hosts)} (inventory-api 는 aliases.yml 로 해결돼야 함)")
        with open(out / "wrapper_candidates.csv", encoding="utf-8-sig") as fh:
            wr = [r["function"] for r in csv.DictReader(fh)]
        ok = "CommonDao.runSql" in wr
        fails += not ok
        print(f"{'OK  ' if ok else 'FAIL'} 래퍼 후보 CommonDao.runSql (결과 {wr})")
        # ---------------- 로직 후보 (인가 / 필드 추가 / 상태)
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
        # 근거 없는 진입점별 기본 인가 확인은 검토 후보가 아니라 목록으로 따로 나온다
        inv = json.loads((out / "authz_inventory.json").read_text(encoding="utf-8"))
        # 근거가 약해 뒤로 미룬 후보 (동시성 추정·설정 위생·이웃 비교뿐인 인가 의심·영향 낮은 유형)
        low = json.loads((out / "candidates_low.json").read_text(encoding="utf-8"))

        def cand(t, path=None, file=None):
            return [c for c in cands if c["type"] == t and (path is None or (c.get("entry") or {}).get("path") == path)
                    and (file is None or c["file"].endswith(file))]

        def chk(ok, msg):
            nonlocal_fails[0] += not ok
            print(f"{'OK  ' if ok else 'FAIL'} {msg}")
        nonlocal_fails = [0]
        ma = cand("MASS_ASSIGN", "/members/me")
        chk(ma and set(ma[0]["facts"]["not_sent_by_frontend"]) == {"role", "point"} and
            {x["field"] for x in ma[0]["facts"]["excluded"]} == {"internalNote", "ownerId"} and
            "BeanUtils.copyProperties" in ma[0]["facts"]["flows_to"] and ma[0]["priority"] == "P1",
            f"필드 추가: PUT /members/me → 프론트가 안 보내는 role, point / @JsonIgnore·READ_ONLY 제외 / copyProperties 까지 추적"
            f" ({ma[0]['facts'] if ma else None})" if not ma or ma[0]["priority"] != "P1" else
            "필드 추가: PUT /members/me → 프론트(.ts/.vue)가 안 보내는 role, point / @JsonIgnore·READ_ONLY 제외 / copyProperties 까지 추적")
        mp = [c for c in low if c["type"] == "MASS_ASSIGN" and (c.get("entry") or {}).get("path") == "/members/me/profile"]
        chk(mp and not mp[0]["facts"]["flows_to"] and mp[0]["priority"] == "P3" and not cand("MASS_ASSIGN", "/members/me/profile"), "필드 추가: getter 로 필요한 값만 꺼내 쓰면 뒤로 미룸 (흐름 없음)")
        chk(bool(cand("MASS_ASSIGN", "/products/:id")), "필드 추가: Express req.body 를 그대로 update 에 전달")
        ido = cand("AUTHZ", "/members/{id}/orders")
        chk(ido and any("IDOR" in f for f in ido[0]["flags"]), "인가: /members/{id}/orders 식별자 → 조회, 사용자 비교 없음 (IDOR 후보)")
        det = [c for c in inv if (c.get("entry") or {}).get("path") == "/members/{id}/detail"]
        chk(det and det[0]["facts"]["owner_compares"] >= 1 and not cand("AUTHZ", "/members/{id}/detail"),
            "인가: /members/{id}/detail 은 소유자 비교가 있어 검토 후보가 아니라 목록에만 남음")
        adm = cand("AUTHZ", "/admin/members/{id}")
        chk(adm and any("관리 기능" in f for f in adm[0]["flags"]) and any("MemberService.remove" in f for f in adm[0]["flags"])
            and adm[0]["priority"] == "P1", "인가: 관리자 경로 역할 검사 없음 + 같은 내부 함수를 부르는 @PreAuthorize 진입점과 비교")
        chk(bool(cand("CLIENT_STATE", "/pay/complete")), "상태: 클라이언트가 보낸 verified 로 분기 후 markPaid")
        far = next((c for c in cands if c["repo"] == "grp/report-service" and c["cat"] == "CMDI"), None)
        front = ((far or {}).get("entry") or {}).get("from") or {}
        hit = next((t for t in json.loads((out / "dast_targets.json").read_text(encoding="utf-8"))["targets"] if far and t["id"] == far["key"]), {})
        chk(far and far["entry"]["path"] == "/internal/report" and front.get("first") and front.get("path") == "/users/report" and far["request_template"].startswith("POST /api/users/report ")
            and hit.get("endpoint", {}).get("path", "").endswith("/users/report") and any("/internal/report" in n for n in far["request_note"]),
            f"안쪽 서비스의 결함: 밖에서 부르는 주소(POST /api/users/report)로 요청을 만든다 ({far and far['request_template'].splitlines()[:1]}, {hit.get('endpoint')})")
        chk(any(c["facts"]["session_key"] == "PAY_VERIFIED" for c in cand("STATE_FLOW")), "상태: 세션 PAY_VERIFIED 로 이어지는 verify → confirm 단계")
        chk(bool(cand("STATE_SKIP", "/pay/refund")) and not cand("STATE_SKIP", "/pay/confirm"),
            "상태: refund 는 선행 확인 없음 / confirm 은 세션 확인이 있어 제외")
        chk(bool(cand("TEMPLATE", file="hello.jsp")) and bool(cand("TEMPLATE", file="MemberEdit.vue")),
            "템플릿: JSP request.getParameter 출력, Vue v-html")
        # 공개가 정상인 인증 흐름(login/refresh/logout …)과 모바일 진입점(INTENT/PROVIDER/DEEPLINK)은 근거가 없으면 제외
        sys.path.insert(0, str(ROOT))
        from analyzer.code.logic import AUTH_FLOW_RE
        ents = [r for r in csv.DictReader(open(out / "entries.csv", encoding="utf-8-sig"))
                if r["method"] not in ("INTENT", "PROVIDER", "DEEPLINK") and not AUTH_FLOW_RE.search(r["path"] or "")]
        have = {((c.get("entry") or {}).get("method"), (c.get("entry") or {}).get("path")) for c in cand("AUTHZ") + inv + [c for c in low if c["type"] == "AUTHZ"]}
        chk(bool(cand("AUTHZ")) and all((r["method"], r["path"]) in have for r in ents),
            "모든 HTTP 진입점이 인가 검토 후보 또는 기본 확인 목록에 있음 (공개 인증 흐름·모바일 제외)")
        chk(bool(inv) and all(c["type"] == "AUTHZ" and c["facts"]["baseline"] for c in inv) and
            not any((c.get("facts") or {}).get("baseline") for c in cand("AUTHZ")),
            "근거 없는 기본 인가 확인은 authz_inventory.json 에만 있고 검토 후보에는 없음")
        chk(all(c.get("tier") == "low" and c.get("tier_reason") for c in low) and not any(c.get("tier") == "low" for c in cands)
            and not any(c["type"] == "RACE" for c in cands) and not ({c["key"] for c in low} & {c["key"] for c in cands}),
            f"뒤로 미룬 후보는 candidates_low.json 에만 있고 사유가 붙음 ({len(low)}건)")
        dall = json.loads((out / "dast_targets_all.json").read_text(encoding="utf-8"))
        chk(len(dall.get("targets") or []) >= len(json.loads((out / "dast_targets.json").read_text(encoding="utf-8")).get("targets") or []),
            "DAST 전수 점검 목록은 기본 확인 목록을 계속 포함")
        chk((out / "ai" / "candidates.jsonl").exists() and (out / "blindspots.json").exists(), "AI 내보내기 / 사각지대 파일")
        fails += nonlocal_fails[0]
        print("\n통과" if not fails else f"\n실패 {fails}건")
        return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
