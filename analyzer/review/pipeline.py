"""멀티 에이전트 AI 분석 파이프라인.

  1) 오케스트레이터: 레포를 모듈(빌드 매니페스트 기준) 단위로 나누고, 모듈마다 정적 분석 결과
     (진입점·노출·인증·OpenAPI·후보·사각지대)를 보고 '가설'을 만들고 우선순위를 매긴다.
     코드가 뽑은 P1/P2 후보 중 가설에 안 들어간 것은 자동으로 가설에 추가한다 (커버리지 보장).
  2) 스페셜리스트: 인젝션 / 인증·인가 / 설정·암호 / 로직·동시성 전문 에이전트가 가설을 병렬로 심층 분석해
     실제 코드로 확인한 발견만 보고한다.
  3) 이중 검증: 증명 담당(A)과 반증 담당(B) 두 에이전트가 서로의 결과를 모른 채 독립 검증한다.
     둘 다 취약 → 확정/가능성 높음, 둘 다 오탐 → 오탐 제거.
     갈리면 → 서로의 근거를 보여 주고 그 줄이 정말 맞는지 확인하게 한다 → 그래도 갈리면 세 번째 에이전트가 두 주장을 코드로 확인해 정한다 (settle.py).
     끝까지 정해지지 않으면 → 동적 확인 필요 (양쪽 근거 보존). 한쪽이 기각했다는 이유만으로 버리지 않는다.
  4) 합산: 같은 지점(레포/파일/줄/유형)을 가리키는 발견을 합치고, 유형·노출·인증·합의 결과로 심각도를 정규화한다.

모든 결과는 review 저장소(판정 기록, AI 후보)에 쌓이고 대시보드 검토 대상에 실시간으로 반영된다.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import gates, plain, settle, store
from .agent import TOOLS, Workspace, _loop, ask_json, check_verdict, packet_text, review_candidate, save_proposals
from .llm import Client, LLMError
from ..common import read_source

# ----------------------------------------------------------------------------- 스페셜리스트 정의
FAMILY = {
    "injection": {"SQLI", "NOSQLI", "CMDI", "PATH", "SSRF", "XSS", "SSTI", "XXE", "DESER", "CODE", "LDAP", "XPATH", "PROTO",
                  "REDIRECT", "HEADER", "JNDI", "REFLECT", "INJECTION", "TEMPLATE"},
    "authz": {"AUTHZ", "IDOR", "MASS_ASSIGN", "AUTH", "CLIENT_STATE", "BOLA", "BFLA", "GUARD"},
    "config": {"CONFIG", "CRYPTO", "JWT", "COOKIE", "CORS", "CSRF", "SECRET", "MOBILE"},
    "logic": {"STATE", "STATE_SKIP", "STATE_FLOW", "RACE", "ABUSE", "DOS", "LOGIC", "BUSINESS", "PAY", "CONTRACT", "LLM"},
}
SPECIALIST_LABEL = {"injection": "인젝션", "authz": "인증·인가", "config": "설정·암호", "logic": "로직·동시성·DoS"}

FRAMEWORK_HINTS = """프레임워크별 확인 포인트:
- Java Spring: @RequestMapping/@GetMapping 등 매핑 + 클래스 레벨 경로, SecurityFilterChain/WebSecurityConfigurerAdapter 의 permitAll/authenticated,
  @PreAuthorize/@Secured, HandlerInterceptor, @Transactional 격리수준, JPA @Query 문자열 결합, MyBatis ${}, Jackson 다형성, RestTemplate/WebClient URL.
- Node Express: app.use 순서(인증 미들웨어가 라우터보다 먼저인지), router 마운트 경로, req.query/body/params, 객체 병합(lodash merge/Object.assign)으로
  프로토타입 오염 → 옵션 객체(ORM where/raw, 템플릿 옵션, child_process 옵션)로 이어지는 가젯, Sequelize/Knex/TypeORM raw 쿼리.
- Python Flask: @app.route/Blueprint url_prefix, before_request, login_required 계열 데코레이터, request.args/form/json, render_template_string,
  SQLAlchemy text()/문자열 filter, pickle/yaml.load, subprocess shell=True.
- PHP Laravel: routes/web.php·api.php 그룹(prefix/middleware), Route::resource, 컨트롤러 미들웨어, FormRequest 검증, $fillable/$guarded,
  DB::raw/whereRaw/selectRaw, Blade {!! !!}, Policy/Gate(authorize) 누락.
- TypeScript Next.js: app/**/route.ts·pages/api 핸들러, middleware.ts matcher 범위, server action, getServerSideProps, NextResponse.redirect,
  dangerouslySetInnerHTML, Prisma $queryRawUnsafe/$executeRawUnsafe."""

SPECIALIST_SYSTEM = {
    "injection": """너는 인젝션 전문 분석가다 (SQL/NoSQL/명령/경로/SSRF/XSS/SSTI/XXE/역직렬화/코드 실행/LDAP/XPath/프로토타입 오염/헤더/리다이렉트).
외부 입력(소스) → 전파 → 위험 함수(싱크)를 실제 코드로 따라가라. 중간 검증(화이트리스트, 바인딩, 타입 변환, 이스케이프)이 충분한지,
프로토타입 오염처럼 두 단계로 이어지는 연계(오염 → 다른 기능이 오염된 기본값을 읽음 → SQLi/RCE)도 확인해라.""",
    "authz": """너는 인증·인가 전문 분석가다. 진입점마다 실제로 인증이 강제되는지(필터/미들웨어/게이트웨이/데코레이터 범위와 순서),
역할·권한 검사가 있는지, 식별자(id 등)를 바꾸면 남의 데이터에 접근되는지(쿼리 조건에 로그인 사용자/소유자가 들어가는지),
요청 객체를 엔티티로 통째 복사해 권한 필드(role, isAdmin, ownerId, price)를 바꿀 수 있는지(mass assignment),
같은 기능의 다른 진입점(v1/v2, 모바일/관리자)과 보호 수준이 같은지 확인해라.""",
    "config": """너는 보안 설정·암호 전문 분석가다. CSRF/CORS/쿠키 플래그/TLS 검증 비활성화/약한 해시·암호·난수/하드코딩 비밀/JWT 검증 누락·alg none/
디버그 모드/에러 노출/위험한 역직렬화 설정(Jackson default typing, SnakeYAML 기본 생성자)을 확인해라. 실제로 운영 경로에서 쓰이는지,
테스트·로컬 전용 설정인지 구분해라.""",
    "logic": """너는 비즈니스 로직·동시성·서비스 거부 전문 분석가다. 잔액/재고/쿠폰/횟수 같은 한정 자원을 읽고-계산하고-저장하는 구간에
잠금(FOR UPDATE, @Version, 원자적 UPDATE, Redis 락)이 있는지, 여러 쓰기가 하나의 트랜잭션으로 묶이는지(부분 실패 시 중간 상태),
단계(결제→승인→발급)를 건너뛰거나 순서를 바꿀 수 있는지, 서버가 상태를 다시 확인하는지,
외부 값이 할당 크기/반복 횟수/정규식/페이지 크기/대기 시간을 정해 서비스 거부가 가능한지 확인해라.""",
}

COMMON_RULES = """
원칙:
- 추측하지 말고 도구로 읽은 코드만 근거로 쓴다. 근거마다 repo/file/line 을 단다.
- 목표는 '놓치지 않되 오탐은 줄이는 것'. 확인되면 report_finding 으로 보고하고, 확인해 보니 문제가 아니면 보고하지 않는다
  (기존 후보가 오탐이면 report_finding 에 verdict_hint=FALSE_POSITIVE 와 이유를 적어 보고한다).
- 기존 후보를 확인한 것이면 candidate_key 를 꼭 적는다.
- 경로 중간의 사용자 정의 검증 함수/래퍼/라이브러리(validator, filter, sanitize, escape, allowlist, 정규식 검사)는 구현을 열어 실제로 막는지 확인한다.
  막지 못하면(부분 이스케이프, 정규화 전 검사, ^$ 없는 정규식, 대소문자 우회 등) 우회 방법을 reason 과 payload_hint 에 적는다.
- 외부 노출 여부(EXTERNAL/INTERNAL)와 인증 필요 여부를 함께 판단해 적는다.
- DAST 에서 바로 재현할 수 있게 request_template(메서드, URL, 파라미터, 페이로드 예)을 적는다.
- key_conditions 에 진입점 → 위험 지점 사이 함수 경계마다 통과해야 하는 조건을 적는다
  (예: "type=admin 이어야 exportReport 분기", "파일 이름에 .csv 포함", "로그인 세션 필요"). DAST 가 이 조건을 맞춰 요청한다.
- 도구 호출 한도가 있으니 가장 의심되는 것부터 보고, 끝나면 finish 를 호출한다. 한국어로 쓴다.
""" + plain.SHORT + FRAMEWORK_HINTS

SPECIALIST_TOOLS = [t for t in TOOLS if t["name"] != "submit_verdict"] + [
    {"name": "list_files", "description": "레포의 파일 목록 (pattern 은 경로에 포함될 문자열).",
     "parameters": {"type": "object", "properties": {"repo": {"type": "string"}, "pattern": {"type": "string"}}, "required": ["repo"]}},
    {"name": "report_finding", "description": "코드로 확인한 발견 하나를 보고한다 (여러 번 가능).",
     "parameters": {"type": "object", "properties": {
         "candidate_key": {"type": "string", "description": "기존 후보를 확인한 경우 그 key"},
         "cat": {"type": "string", "description": "SQLI, CMDI, PATH, SSRF, XSS, SSTI, XXE, DESER, CODE, PROTO, AUTHZ, IDOR, MASS_ASSIGN, AUTH, CONFIG, RACE, STATE, DOS, PAY(결제·지갑), CONTRACT(스마트 컨트랙트), LLM(AI 챗봇·도구), GUARD(지나갈 수 있는 확인) ..."},
         "title": {"type": "string"}, "repo": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"},
         "fid": {"type": "string"}, "entry": {"type": "string", "description": "진입점 (메서드 경로)"},
         "exposure": {"type": "string", "enum": ["EXTERNAL", "INTERNAL", "UNKNOWN"]},
         "auth": {"type": "string", "enum": ["NONE", "REQUIRED", "UNKNOWN"]},
         "verdict_hint": {"type": "string", "enum": ["CONFIRMED", "LIKELY", "NEEDS_DYNAMIC", "FALSE_POSITIVE"]},
         **plain.PROPS, "reason": {"type": "string"},
         "evidence": {"type": "array", "items": {"type": "object", "properties": {
             "repo": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"}, "note": {"type": "string"}}}},
         "request_template": {"type": "string"},
         "key_conditions": {"type": "array", "items": {"type": "string"},
                            "description": "외부 입력이 위험 지점까지 가려면 만족해야 하는 조건 (함수 간 단계마다: 파라미터 값/헤더/상태/분기 조건)"},
         "payload_hint": {"type": "string", "description": "DAST 용 페이로드 종류와 예 (sentinel 값 포함)"}},
         "required": ["cat", "title", "summary", "repo", "file", "line", "reason"]}},
    {"name": "finish", "description": "이 가설 분석을 마친다.",
     "parameters": {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]}},
]

ORCH_SYSTEM = """너는 보안 분석 오케스트레이터다. 한 레포의 한 모듈에 대해 정적 분석 도구가 모은 사실
(진입점·노출·인증·OpenAPI 스펙·코드가 뽑은 후보·사각지대)을 받는다.
할 일: 이 모듈에서 실제 취약점이 있을 법한 '가설'을 만들고 우선순위를 매겨, 담당 스페셜리스트에게 배정한다.
- 스페셜리스트: injection / authz / config / logic
- 코드가 뽑은 후보는 candidate_keys 로 묶어서 가설에 포함시킨다 (비슷한 것끼리 묶어도 된다).
- 코드가 못 본 곳(사각지대, 스펙에만 있는 API, 인증 없는 외부 노출 API, 상태 변경 API의 동시성)도 가설로 만든다.
- priority 는 1~10 (외부 노출 + 인증 없음 + 위험한 싱크/권한 영향일수록 높게).
반드시 아래 JSON 하나만 출력한다:
{"summary": "모듈 요약 2~3줄", "hypotheses": [{"specialist": "injection|authz|config|logic", "title": "...", "priority": 1-10,
  "candidate_keys": ["..."], "targets": ["repo/file:line 또는 fid 또는 'METHOD /path'"], "rationale": "..."}]}"""

VERIFY_A = """너는 '증명 담당' 검증 에이전트다. 보고된 발견이 실제로 악용 가능하다는 것을 코드로 증명해 보라.
외부 입력이 싱크/취약 지점까지 실제로 도달하는 경로, 우회 가능한 검증, 인증 없이 닿는 진입점을 찾아라.
증명이 안 되면 솔직하게 FALSE_POSITIVE 또는 NEEDS_DYNAMIC 으로 판정한다."""
VERIFY_B = """너는 '반증 담당' 검증 에이전트다. 보고된 발견이 오탐이라는 근거를 코드에서 적극적으로 찾아라:
충분한 검증/이스케이프/파라미터 바인딩, 상수나 내부 값만 흘러듦, 인증·인가가 다른 계층(필터/게이트웨이/미들웨어)에서 강제됨,
외부에서 도달 불가(라우팅 없음, 테스트 코드, 죽은 코드), 프레임워크 기본 보호(ORM 바인딩, 템플릿 자동 이스케이프).
반증 근거를 찾지 못하면 CONFIRMED/LIKELY 로 판정한다."""
VERIFY_COMMON = """
- 경로 중간의 프로젝트 고유 검증 함수/라이브러리는 구현을 직접 읽고 판단한다. 실제로 막는다면 submit_verdict 의 custom_sanitizers 로 제안한다
  (승인되면 다음 분석부터 정적 분석이 그 함수를 검증 함수로 인식한다).
- '이 요청이 지나는 문' 이 붙어 있으면 1번 문부터 이 요청의 메서드와 경로를 그대로 대 보고, 문마다 막힘/통과와 그것을 정한 줄을 reason 에 적는다.
  '문마다 확인할 것' 은 항목마다 뚫림/막힘/해당 없음으로 답한다. 뚫림이면 실제로 보낼 요청을 test_request 에 적는다.
판정: CONFIRMED / LIKELY / NEEDS_DYNAMIC / FALSE_POSITIVE / UNSURE.
도구로 실제 코드를 확인하고 마지막에 반드시 submit_verdict 를 호출한다. 한국어로 쓴다.
[근거 규칙 — 지키지 않으면 판정은 UNSURE 로 처리된다]
- CONFIRMED/LIKELY: evidence 에 (1) 외부 입력 위치 (2) 전달 경로의 각 단계 (3) 위험 지점을 repo/file/line 과 함께 모두 적는다.
  경로가 끊긴 곳이 있으면 LIKELY 이하로 하고 어디서 끊겼는지 적는다.
- FALSE_POSITIVE: 막는 근거(검증/바인딩/인증/도달 불가/상수)가 있는 정확한 repo/file/line 을 evidence 에 적는다.
- 적은 파일과 줄은 도구가 열어 본다. 없는 줄을 적으면 근거로 치지 않는다.
- 체크리스트 항목마다 확인 결과를 reason 에 짧게 적는다."""
ALONE = "\n다른 담당의 결과는 볼 수 없다. 혼자 판단한다."

# CWE(유형)별 검증 체크리스트 — 각 항목에 대해 코드 위치로 답하게 한다
CHECKLIST = {
    "SQLI": ["값이 문자열 결합/포맷으로 SQL 에 들어가는가 (바인딩 ?, :name, #{} 이면 안전)", "ORDER BY/테이블·컬럼 이름 등 바인딩 불가 위치인가 → 허용 목록 검사 여부",
             "숫자 변환/정규식 검증이 모든 경로에 있는가", "ORM raw/whereRaw/text()/queryRawUnsafe 인가"],
    "CMDI": ["셸을 거치는가 (sh -c, shell=True, Runtime.exec(String))", "인자 배열로 넘기고 실행 파일은 고정인가 (그럼 옵션 주입만 확인)", "허용 목록/이스케이프"],
    "PATH": ["경로 결합 후 정규화(realpath/normalize) + 기준 디렉터리 시작 검사(startsWith)가 있는가", "파일 이름만 쓰는가 (basename/getName)", "../ 필터만 있으면 인코딩 우회 가능"],
    "SSRF": ["호스트가 고정이고 경로/쿼리만 바뀌는가", "허용 도메인 검사 + 리다이렉트 추적 비활성화", "내부 IP/메타데이터 차단"],
    "XSS": ["출력 문맥(HTML/속성/JS/URL)에 맞는 이스케이프", "템플릿 자동 이스케이프가 꺼져 있는가 (|safe, {!! !!}, th:utext, v-html)", "Content-Type 이 HTML 인가"],
    "DESER": ["신뢰할 수 없는 바이트가 들어가는가", "허용 클래스 제한 (ObjectInputFilter, allowed_classes, SafeLoader)", "클래스패스 가젯 존재 여부"],
    "SSTI": ["사용자 값이 '템플릿 문자열' 자체가 되는가 (데이터로 렌더링하면 안전)"],
    "XXE": ["외부 엔티티/DTD 비활성화 설정", "파서 기본값 (라이브러리 버전별)"],
    "REDIRECT": ["허용 도메인/상대 경로만 허용", "//evil.com, /\\evil.com 같은 우회"],
    "PROTO": ["키가 외부 값인 대입/병합에 __proto__/constructor 차단이 있는가", "오염된 기본값을 읽는 가젯(ORM 옵션, 템플릿 옵션, child_process 옵션)"],
    "AUTHZ": ["인증이 실제로 강제되는 계층(필터/미들웨어/게이트웨이)과 범위", "역할/권한 검사 위치", "같은 기능의 다른 진입점 보호 수준"],
    "IDOR": ["조회/수정 조건에 로그인 사용자(소유자)가 들어가는가", "식별자만으로 남의 리소스 접근 가능 여부"],
    "MASS_ASSIGN": ["요청 객체를 엔티티로 통째 복사/저장하는가", "권한/가격/상태 필드가 바인딩 가능한가 ($fillable/$guarded, DTO 필드)"],
    "ABUSE": ["수신자별·계정별·IP별 횟수 제한과 재발송 대기 시간", "실패 횟수 제한과 인증값 폐기", "참여·사용 여부 확인과 기록 사이의 잠금·유일 조건",
              "쿠폰·코드의 사용 처리(1회 제한)와 소유자·기간 확인"],
    "PAY": ["결제 결과를 결제 대행사에 다시 묻거나 서명으로 확인하는가 (요청의 status 만 믿으면 취약)", "결제 건의 주문 번호와 금액을 저장된 주문과 견주는가", "금액·수량이 0 보다 큰지, 자기 자신에게 보내는지 보는가",
            "같은 통지·결제 번호를 두 번 처리하지 않게 막는가", "비밀값이나 서명이 비었을 때 거절하는가 (건너뛰면 취약)", "지갑 로그인: 서버가 낸 일회용 값에 한 서명을 확인하고, 되찾은 주소를 요청의 주소와 견주는가"],
    "CONTRACT": ["누구나 부를 수 있는가 (external/public 에 onlyOwner 같은 제한이 없는가)", "돈을 보내기 전에 기록을 먼저 고치는가 (재진입)", "서명에 nonce·만료·chainId·컨트랙트 주소가 들어가는가", "가격을 한 순간의 잔고 비율로 셈하는가 (플래시론)",
                 "받는 최소 수량(slippage)과 기한을 호출자가 정하는가"],
    "LLM": ["도구를 부르는 쪽이 누구인가 (모델이 읽은 글이 도구의 인자가 된다)", "모델의 답을 코드·명령·SQL·HTML 로 쓰는 자리가 있는가", "도구 서버에 인증과 Host·Origin 확인이 있는가", "도구가 여는 경로·주소가 정한 범위를 벗어나지 못하게 막는가",
            "대화·문서 기록을 남의 번호로 볼 수 있는가", "열쇠(API key)가 브라우저나 로그로 나가는가"],
    "GUARD": ["확인이 보는 값을 보내는 쪽이 정하는가 (Host · X-Forwarded-For · 세션 번호)", "값을 알아내지 못하거나 설정이 비었을 때 막는가 지나가는가", "그 확인이 꺼진 채로 시작하는가 (기본값)",
              "허용 목록에 다른 명령을 돌릴 수 있는 프로그램이 있는가", "정지 · 삭제된 계정의 토큰이 계속 통하는가", "이 확인 뒤에 다른 확인이 또 있는가"],
    "MOBILE": ["그 열쇠 · 토큰 · 잠금으로 무엇을 지키는가 (로그인 정보 · 거래 서명 · 화면)", "값이 어디서 오는가 (코드 · 설정 파일 · 기기 번호면 취약, Keystore · Keychain 이면 안전)", "생체 인증이 풀어 주는 열쇠가 있는가, 성공 신호만 받는가",
               "다른 앱 · 링크 · 웹 페이지가 이 화면이나 기능을 부를 수 있는가 (exported · 딥링크 · JavascriptInterface)", "서버가 같은 확인을 다시 하는가", "배포판에서도 도는 코드인가 (디버그 전용이면 제외)"],
    "RACE": ["읽기-계산-쓰기 사이 잠금/조건부 UPDATE/원자 연산", "트랜잭션 격리 수준", "중복 요청 방지 키"],
    "DOS": ["외부 값이 크기/반복/정규식/대기에 쓰이는가", "상한 검사"],
    "CONFIG": ["운영 경로에서 쓰이는 설정인가 (테스트/로컬 전용이면 제외)", "실제 영향 (TLS 검증 끄기, 디버그, 약한 암호)"],
}

SEV_BASE = {"critical": {"SQLI", "CMDI", "CODE", "DESER", "SSTI", "JNDI", "NOSQLI"},
            "high": {"PATH", "SSRF", "XXE", "AUTHZ", "IDOR", "AUTH", "PROTO", "BOLA", "BFLA", "REFLECT", "MASS_ASSIGN", "PAY", "CONTRACT", "LLM", "GUARD"},
            "medium": {"MOBILE", "XSS", "REDIRECT", "LDAP", "XPATH", "RACE", "HEADER", "STATE", "STATE_SKIP", "STATE_FLOW", "CLIENT_STATE", "JWT"},
            "low": {"CONFIG", "DOS", "CRYPTO", "COOKIE", "CORS", "CSRF"}}
SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def family_of(cat: str, ctype: str = "") -> str:
    c = (cat or "").upper()
    for fam, cats in FAMILY.items():
        if c in cats:
            return fam
    t = (ctype or "").upper()
    for fam, cats in FAMILY.items():
        if t in cats:
            return fam
    return "injection"


def normalize_severity(cat: str, exposure: str, auth: str, verdict: str) -> tuple[str, str]:
    """유형 기본 심각도 → 노출/인증/합의 결과로 보정 → (severity, priority)"""
    c = (cat or "").upper()
    base = next((s for s, cats in SEV_BASE.items() if c in cats), "medium")
    i = SEV_ORDER.index(base)
    ex = (exposure or "").upper()
    if ex in ("INTERNAL", "INTERNAL_ENTRY", "NOT_ROUTED", "NO_CALLER"):
        i -= 1
    if (auth or "").upper() in ("REQUIRED",) and family_of(c) != "authz":
        i -= 1 if base in ("medium", "low") else 0
    if verdict == "NEEDS_DYNAMIC":
        i = min(i, SEV_ORDER.index("high"))
    if verdict == "FALSE_POSITIVE":
        i = 0
    sev = SEV_ORDER[max(0, min(i, 4))]
    prio = {"critical": "P1", "high": "P1", "medium": "P2", "low": "P3", "info": "P3"}[sev]
    if verdict in ("NEEDS_DYNAMIC", "UNSURE") and prio == "P1" and sev != "critical":
        prio = "P2"
    return sev, prio


def _ko(v: dict | None) -> str:
    return store.VERDICTS.get((v or {}).get("verdict"), "답 없음")


def consensus(a: dict | None, b: dict | None) -> dict:
    """두 판정 → 하나. 갈리면 agree=False 이고, 한쪽만 기각했으면 기각하지 않는다"""
    va = (a or {}).get("verdict", "UNSURE")
    vb = (b or {}).get("verdict", "UNSURE")
    pos = {"CONFIRMED", "LIKELY"}
    if va in pos and vb in pos:
        hi = va == vb == "CONFIRMED" or ("CONFIRMED" in (va, vb) and "high" in ((a or {}).get("confidence"), (b or {}).get("confidence")))
        v, agree = ("CONFIRMED" if hi else "LIKELY"), True
    elif va == vb == "FALSE_POSITIVE":
        v, agree = "FALSE_POSITIVE", True
    elif va == vb:
        v, agree = va, True
    elif {va, vb} == {"FALSE_POSITIVE", "UNSURE"}:
        v, agree = "UNSURE", False              # 한쪽 오탐 + 한쪽 판단 보류: 기각에 합의한 것이 아니다
    else:
        v, agree = "NEEDS_DYNAMIC", False
    return {"verdict": v, "agree": agree, "a": va, "b": vb, "how": "independent" if agree else "open"}


# ----------------------------------------------------------------------------- 모듈 패킷
def modules_for(state, repo: str) -> list[dict]:
    mods = ((state.blind or {}).get("modules") or {}).get(repo)
    if not mods:
        try:
            from ..code.modules import detect_modules
            from pathlib import Path
            mods = [{**m, "files": 0, "entries": 0, "candidates": 0} for m in detect_modules(Path(state.root) / repo)]
        except Exception:  # noqa: BLE001
            mods = [{"path": "", "name": repo, "manifests": [], "files": 0, "entries": 0, "candidates": 0}]
    # 진입점/후보가 하나도 없는 하위 모듈은 상위 모듈에 합쳐 분석 (불필요한 호출 줄이기)
    keep = [m for m in mods if m["path"] == "" or m.get("entries") or m.get("candidates")]
    return keep or mods[:1]


def _in_module(file: str, mod: str, all_mods: list[str]) -> bool:
    from ..code.modules import module_of
    return module_of([{"path": p} for p in all_mods], file) == mod


def module_packet(state, repo: str, mod: dict, mods: list[dict]) -> tuple[str, list[dict]]:
    g = state.g
    paths = [m["path"] for m in mods]
    inv = g.inventory.get(repo, {})
    ents = [(fid, e) for fid, e in g.entries.items() if e["repo"] == repo and _in_module(e["file"], mod["path"], paths)]
    cands = [c for c in state.candidates if c["repo"] == repo and _in_module(c["file"], mod["path"], paths)]
    L = [f"# 레포 {repo} / 모듈 '{mod['path'] or '(루트)'}' ({mod.get('name', '')}, 매니페스트 {', '.join(mod.get('manifests') or []) or '-'})",
         f"역할: {inv.get('role', '?')} / 언어: {inv.get('primary_language', '?')} / 프레임워크: {', '.join(inv.get('frameworks', []))}",
         f"\n## 진입점 {len(ents)}개 (fid | 메서드 경로 | 노출 | 인증)"]
    for fid, e in ents[:150]:
        L.append(f"- {fid} | {e['method']} {e['path']} | {(g.exposure.get(fid) or {}).get('status')} | {(g.auth.get(fid) or {}).get('status')}")
    sp = ((state.blind or {}).get("openapi") or {}).get(repo)
    if sp:
        L.append(f"\n## OpenAPI 스펙 ({', '.join(sp['files'][:3])}) 작업 {sp['operations']}개")
        if sp["spec_only"]:
            L.append("- 스펙에만 있고 코드에서 못 찾은 API (사각지대): " + "; ".join(f"{o['method']} {o['path']}" for o in sp["spec_only"][:40]))
        noauth = [o for o in sp["matched"] if o.get("auth") == "none"][:30]
        if noauth:
            L.append("- 스펙상 인증 없음: " + "; ".join(f"{o['method']} {o['path']}" for o in noauth))
    L.append(f"\n## 코드가 뽑은 후보 {len(cands)}개 (key | 우선순위 | 유형 | 제목 | 위치 | AI 판정)")
    vs = store.verdicts() if store.REVIEW_DIR else {}
    for c in sorted(cands, key=lambda c: (c["priority"], -c.get("score", 0)))[:200]:
        cur = ((vs.get(c["key"]) or {}).get("current") or {}).get("verdict", "")
        L.append(f"- {c['key']} | {c['priority']} | {c['type']}/{c['cat']} | {c['title'][:110]} | {c['file']}:{c['line']} | {cur}")
    b = ((state.blind or {}).get("repos") or {}).get(repo, {})
    L.append(f"\n## 사각지대: 미지원 파일 {b.get('unsupported', {})}, 건너뜀 {b.get('skipped', {})}, 연결 못 한 호출 {b.get('unresolved_calls', 0)}, "
             f"대상 모르는 HTTP {b.get('http_unlinked', 0)}")
    return "\n".join(L), cands


# ----------------------------------------------------------------------------- 파이프라인
class Pipeline:
    def __init__(self, state, log=print, stop=lambda: False, progress=None):
        self.st = state
        self.log = log
        self.stop = stop
        self.progress = progress or (lambda **k: None)
        self.s = Client().s
        self.parallel = max(1, min(8, int(self.s.get("LLM_PARALLEL") or 3)))
        self.model_b = (self.s.get("LLM_MODEL_B") or "").strip() or None
        self.lock = threading.Lock()
        self.usage = {"prompt_tokens": 0, "completion_tokens": 0}
        self.run_id = time.strftime("pl-%Y%m%d-%H%M%S")
        self.budget = int(self.s.get("LLM_BUDGET_TOKENS") or 0)
        self.over_budget = False
        self.fresh = False
        self.gates_done: set = set()
        _stop = self.stop
        self.stop = lambda: _stop() or self.over_budget

    def _add_usage(self, u):
        with self.lock:
            for k in self.usage:
                self.usage[k] += int((u or {}).get(k) or 0)
            if self.budget and sum(self.usage.values()) > self.budget and not self.over_budget:
                self.over_budget = True
                self.log(f"[예산] 토큰 {sum(self.usage.values()):,} > 한도 {self.budget:,} → 남은 작업 중지 (LLM_BUDGET_TOKENS)")

    # 1) 오케스트레이터
    def orchestrate(self, repo: str, mod: dict, mods: list[dict]) -> tuple[list[dict], str]:
        packet, cands = module_packet(self.st, repo, mod, mods)
        cl = Client()
        hyps, summary = [], ""
        try:
            d, usage = ask_json(cl, ORCH_SYSTEM, packet, "hypotheses", 2500, self.stop, self.log)
            self._add_usage(usage)
            summary = plain.text(d.get("summary"))[:2000]
            for h in d["hypotheses"] if isinstance(d.get("hypotheses"), list) else []:
                if not isinstance(h, dict) or not h.get("title"):
                    continue
                sp = h.get("specialist") if h.get("specialist") in tuple(SPECIALIST_SYSTEM) else "injection"
                ks, ts = ([v] if isinstance(v, str) else v if isinstance(v, list) else [] for v in (h.get("candidate_keys"), h.get("targets")))
                hyps.append({"specialist": sp, "title": plain.text(h["title"])[:200], "priority": plain.num(h.get("priority"), 5),
                             "candidate_keys": [k for k in ks if isinstance(k, str)][:15], "targets": [plain.text(t)[:200] for t in ts][:10],
                             "rationale": plain.text(h.get("rationale"))[:1000], "origin": "orchestrator"})
        except LLMError as e:
            self.log(f"  [오케스트레이터] 실패, 코드 후보로만 진행: {e}")
        # 커버리지 보장: 가설에 안 들어간 P1/P2 코드 후보를 스페셜리스트별로 묶어 추가
        covered = {k for h in hyps for k in h["candidate_keys"]}
        rest = [c for c in cands if c["key"] not in covered and c["priority"] in ("P1", "P2")]
        by_fam: dict[str, list] = {}
        for c in sorted(rest, key=lambda c: (c["priority"], -c.get("score", 0))):
            by_fam.setdefault(family_of(c["cat"], c["type"]), []).append(c)
        for fam, lst in by_fam.items():
            for i in range(0, min(len(lst), 40), 5):
                chunk = lst[i:i + 5]
                hyps.append({"specialist": fam, "title": f"코드 후보 확인: " + ", ".join(f"{c['cat']} {c['fn'] if c.get('fn') else c['file']}" for c in chunk)[:200],
                             "priority": 8 if chunk[0]["priority"] == "P1" else 5, "candidate_keys": [c["key"] for c in chunk],
                             "targets": [f"{c['repo']}/{c['file']}:{c['line']}" for c in chunk], "rationale": "오케스트레이터 가설에 없던 코드 후보 (커버리지 보장)",
                             "origin": "coverage"})
        hyps += self.gate_hypotheses(repo, mod, mods)
        hyps.sort(key=lambda h: -h["priority"])
        return hyps, summary

    def gate_hypotheses(self, repo: str, mod: dict, mods: list[dict]) -> list[dict]:
        """이 모듈로 오는 요청이 지나는 문(보안 설정·게이트웨이·필터)을 서비스마다 한데 모아 '이 문들이 빠뜨리는 요청' 을 묻는 가설 하나. 여러 모듈이 같이 지나는 게이트웨이는 한 번만"""
        paths, out = [m["path"] for m in mods], []
        try:
            gm = gates.for_state(self.st)
            for grp in gates.for_repo(self.st, repo):
                key = (grp["title"], grp["file"])
                if key in self.gates_done or not any(_in_module(e["file"][len(repo) + 1:], mod["path"], paths) for e in grp["entries"]):
                    continue
                self.gates_done.add(key)
                out.append({"specialist": "authz", "title": f"문 점검: {grp['title']} — 빠뜨리는 요청이 있는가", "priority": 8 if grp["custom"] else 7,
                            "candidate_keys": [], "targets": [f"{f}:{rs[0][0] + 1}" for _t, f, rs in grp["parts"][:6]], "origin": "gate", "packet": gates.group_text(gm, grp),
                            "rationale": "직접 짠 검사마다 건너뛰는 조건을 전부 적고, 그 조건을 일부러 맞추면서 '막는다고 본 것' 의 주소에 닿는 요청을 만들어 본다. 막는 줄이 로그인만 보는지 역할까지 보는지도 가른다. "
                                         "지나가는 주소는 처리 코드를 열어 스스로 막는 줄이 있는지 확인한 뒤, 없을 때만 주소마다 하나씩 보고한다 (entry 에 '메서드 주소', file·line 에 처리 코드)"})
        except Exception as e:  # noqa: BLE001
            self.log(f"  [문 점검] 건너뜀: {type(e).__name__}: {e}")
        return out[:6]

    # 2) 스페셜리스트
    def specialist(self, repo: str, mod: dict, hyp: dict) -> list[dict]:
        cl = Client()
        ws = Workspace(self.st)
        found = []
        cand_txt, doors = [], {}
        for k in hyp["candidate_keys"]:
            c = self.st.cand_by_key.get(k)
            if c:
                cand_txt.append(packet_text(c, [])[:3500] + (gates.addendum(self.st, c, doors, self.log) if hyp["specialist"] == "authz" and len(doors) < 4 else ""))
        user = (f"# 가설 (우선순위 {hyp['priority']}/10)\n{hyp['title']}\n근거: {hyp['rationale']}\n대상: {', '.join(hyp['targets'])}\n"
                f"레포 {repo} / 모듈 {mod['path'] or '(루트)'}\n\n" + (hyp["packet"] + "\n\n" if hyp.get("packet") else "") + ("## 관련 코드 후보\n" + "\n\n".join(cand_txt) if cand_txt else ""))

        def report(a):
            a = {**ws.place(plain.clean(a), repo), "specialist": hyp["specialist"], "hypothesis": hyp["title"]}
            if not a.get("title") or not a["file"] and a.get("candidate_key") not in self.st.cand_by_key:
                return {"error": "title 과 file 을 채워서 다시 보고해라"}
            found.append(a)
            self.log(f"  [{SPECIALIST_LABEL[hyp['specialist']]}] 발견: {a.get('cat')} {a.get('title', '')[:90]} @ {a.get('file')}:{a.get('line')}"
                     + (f" (후보 {a['candidate_key']})" if a.get("candidate_key") else ""))
            return {"ok": True}
        final, trace, usage = _loop(cl, SPECIALIST_SYSTEM[hyp["specialist"]] + COMMON_RULES, user, SPECIALIST_TOOLS, ws,
                                    {"report_finding": report, "finish": lambda a: {"ok": True}}, {"finish"},
                                    int(self.s.get("LLM_SPECIALIST_STEPS") or 20), self.log, self.stop,
                                    "도구 호출 한도에 도달했다. 확인한 것은 report_finding 으로 보고하고 finish 를 호출해라.")
        self._add_usage(usage)
        # 가설에 묶인 코드 후보 중 아무 보고도 없는 것 → 검증 대상으로 넘김 (놓치지 않기)
        reported = {f.get("candidate_key") for f in found}
        for k in hyp["candidate_keys"]:
            c = self.st.cand_by_key.get(k)
            if c and k not in reported:
                found.append({"candidate_key": k, "cat": c["cat"], "title": c["title"], "repo": c["repo"], "file": c["file"],
                              "line": c["line"], "fid": c.get("fid", ""), "reason": "스페셜리스트가 별도 보고하지 않음 (검증 단계에서 확인)",
                              "specialist": hyp["specialist"], "hypothesis": hyp["title"], "verdict_hint": "UNSURE"})
        return found

    # 3) 이중 검증
    def _verify_one(self, packet: str, system: str, model: str | None) -> dict | None:
        cl = Client(model=model)
        cl.fresh = self.fresh
        ws = Workspace(self.st)
        final, trace, usage = _loop(cl, system, packet, TOOLS, ws,
                                    {"submit_verdict": check_verdict}, {"submit_verdict"},
                                    int(self.s.get("LLM_MAX_STEPS") or 15), lambda m: None, self.stop,
                                    "도구 호출 한도에 도달했다. 지금까지 확인한 내용으로 submit_verdict 를 호출해라.")
        self._add_usage(usage)
        return {**plain.clean(final), "model": cl.model, "steps": len(trace)} if final else None

    def evidence_gate(self, v: dict | None, repo: str = "") -> dict | None:
        """판정 근거 게이트: 근거로 든 파일과 줄을 실제로 열어 본다. 있는 줄이 하나도 없으면 확정·오탐 판정을 UNSURE 로,
        취약 확정인데 있는 줄이 하나뿐이면(값이 들어오는 곳과 쓰이는 곳 중 하나만) '가능성 높음' 으로 낮춘다"""
        if not v:
            return v
        ws, seen = Workspace(self.st), {}

        def lines_of(at):
            if at not in seen:
                r, _, f = at.partition("\0")
                try:
                    p = ws._safe(r, f)
                    seen[at] = read_source(p).splitlines() if p.is_file() else []
                except (OSError, ValueError):
                    seen[at] = []
            return seen[at]
        ev = [e for e in ws.place({"evidence": v.get("evidence")}, repo).get("evidence") or [] if e.get("file") and e.get("line")]
        cs = settle.checked([(f"{e['repo']}\0{e['file']}", e["line"]) for e in ev], lines_of)
        v = {**v, "checked": [{**c, "file": c["file"].replace("\0", "/")} for c in cs]}
        real = len({(c["file"], c["line"]) for c in cs if c["ok"]})
        verdict = v.get("verdict") or "UNSURE"
        gone = f", 적었지만 없는 줄 {len(cs) - sum(c['ok'] for c in cs)}개" if any(not c["ok"] for c in cs) else ""
        if verdict in ("CONFIRMED", "LIKELY", "FALSE_POSITIVE") and not real:
            v = {**v, "verdict": "UNSURE", "confidence": "low", "gated": f"{verdict} 판정이었으나 코드에서 확인된 근거 줄이 없음{gone} → UNSURE"}
        elif verdict == "CONFIRMED" and real < 2:
            v = {**v, "verdict": "LIKELY", "reason": plain.text(v.get("reason")) + f"\n(코드에서 확인된 근거 줄이 하나뿐{gone} — 확정 대신 '가능성 높음' 으로 적음)"}
        return v

    def dual_verify(self, packet: str, repo: str = "", b: dict | None = None) -> dict:
        """따로 두 번 → 갈리면 서로의 근거 확인 → 그래도 갈리면 세 번째가 정한다. b: 이미 받은 기각 (있으면 증명 담당만 새로 묻는다)"""
        with ThreadPoolExecutor(max_workers=2) as ex:
            fa = ex.submit(self._verify_one, packet, VERIFY_A + VERIFY_COMMON + ALONE, self.model_b if b else None)
            fb = None if b else ex.submit(self._verify_one, packet, VERIFY_B + VERIFY_COMMON + ALONE, self.model_b)
            a, b = self.evidence_gate(fa.result(), repo), self.evidence_gate(b or fb.result(), repo)
        cs = {**consensus(a, b), "talk": [{"step": "따로 검증", "a": self._say(a), "b": self._say(b)}]}
        rounds = max(0, int(self.s.get("LLM_ROUNDS") or 0))
        # 기각이나 판단 보류가 끼어 갈렸을 때만 더 묻는다. '취약' 과 '동적 확인 필요' 는 어느 쪽이든 사람이 본다
        if cs["agree"] or not rounds or not {cs["a"], cs["b"]} & {"FALSE_POSITIVE", "UNSURE"}:
            return {**cs, "agent_a": a, "agent_b": b}
        try:
            for _ in range(rounds if a and b else 0):
                self.log(f"  - 결론이 갈림 ({_ko(a)} / {_ko(b)}) → 서로 상대의 근거를 확인합니다")
                with ThreadPoolExecutor(max_workers=2) as ex:
                    fa = ex.submit(self._verify_one, self._both(packet, a, b, "너의 의견", "상대의 의견"), VERIFY_COMMON + settle.CROSS, None)
                    fb = ex.submit(self._verify_one, self._both(packet, b, a, "너의 의견", "상대의 의견"), VERIFY_COMMON + settle.CROSS, self.model_b)
                    a, b = self._keep(a, self.evidence_gate(fa.result(), repo)), self._keep(b, self.evidence_gate(fb.result(), repo))
                cs = {**consensus(a, b), "talk": cs["talk"] + [{"step": "서로의 근거 확인", "a": self._say(a), "b": self._say(b)}]}
                if cs["agree"]:
                    return {**cs, "how": "talk", "agent_a": a, "agent_b": b}
            self.log(f"  - 아직 갈림 ({_ko(a)} / {_ko(b)}) → 세 번째 검토가 두 근거를 확인해 정합니다")
            one, two = (a, b) if len(packet) % 2 else (b, a)          # 앞에 놓인 의견을 따르는 버릇이 한쪽에 몰리지 않게
            j = self.evidence_gate(self._verify_one(self._both(packet, one, two, "의견 1", "의견 2"), settle.JUDGE + VERIFY_COMMON, None), repo)
        except LLMError as e:
            if self.stop():
                raise
            self.log(f"  - 합의 과정을 마치지 못함 ({e}) → 두 의견을 남겨 둡니다")
            return {**cs, "agent_a": a, "agent_b": b}
        cs = {**cs, "talk": cs["talk"] + [{"step": "세 번째 검토", "a": self._say(j)}], "judge": (j or {}).get("verdict", "UNSURE")}
        s, back = settle.side(cs["judge"]), [x for x in (a, b) if x and settle.side(x.get("verdict")) == settle.side(cs["judge"])]
        if s != "open" and back:                               # 셋 중 둘이 같은 쪽이고 그 근거 줄이 코드에 있다
            v = "CONFIRMED" if cs["judge"] == "CONFIRMED" and any(x["verdict"] == "CONFIRMED" for x in back) else "LIKELY" if s == "vuln" else "FALSE_POSITIVE"
            cs.update(verdict=v, agree=True, how="judge")
        elif s == "vuln":
            cs.update(verdict="NEEDS_DYNAMIC")
        return {**cs, "agent_a": a, "agent_b": b, "agent_j": j}

    @staticmethod
    def _say(v: dict | None) -> dict:
        v = v or {}
        return {"verdict": v.get("verdict") or "UNSURE", "say": plain.tidy(plain.text(v.get("summary")))[:400] or plain.text(v.get("reason"))[:400], "model": v.get("model", "")}

    @staticmethod
    def _both(packet: str, one: dict | None, two: dict | None, t1: str, t2: str) -> str:
        return packet + "\n\n## 갈린 두 의견\n" + "\n\n".join(
            settle.opinion(t, _ko(v), (v or {}).get("gated", "") + "\n" + plain.text((v or {}).get("reason")), (v or {}).get("checked") or []) for t, v in ((t1, one), (t2, two)))

    @staticmethod
    def _keep(old: dict | None, new: dict | None) -> dict | None:
        """상대의 근거를 본 뒤의 판정. 코드에 있는 줄을 대지 않고 바꿨으면 원래 판정을 지킨다. 앞서 낸 제안(검증 함수, 호출 관계 보정)은 잃지 않는다"""
        old = old or {}
        same = new and settle.side(new["verdict"]) == settle.side(old.get("verdict"))
        if not new or new.get("gated") or (old and not same and not any(c["ok"] for c in new.get("checked") or [])):
            return old or None
        return {**new, **{k: old.get(k, []) + (new.get(k) or []) for k in ("custom_sanitizers", "corrections") if old.get(k)}, **({"gated": old["gated"]} if same and old.get("gated") else {})}

    def context_addendum(self, cat: str, repo: str, sink_code: str, cand: dict | None = None) -> str:
        cat = (cat or "").upper()
        out = []
        cl = CHECKLIST.get(cat) or CHECKLIST.get({"NOSQLI": "SQLI", "LFI": "PATH", "JNDI": "DESER", "STATE_SKIP": "AUTHZ",
                                                   "CLIENT_STATE": "AUTHZ", "AUTH": "AUTHZ"}.get(cat, ""), [])
        if cand and (doors := gates.addendum(self.st, {**cand, "cat": cat}, {}, self.log)):
            out.append(doors.strip())
        if cl:
            out.append(f"## {cat} 검증 체크리스트 (항목마다 코드 위치로 답할 것)\n" + "\n".join(f"- {x}" for x in cl))
        try:
            mem = store.memories(cat, repo, sink_code) if store.REVIEW_DIR else []
        except Exception:  # noqa: BLE001
            mem = []
        if mem:
            out.append("## 과거 판정 메모리 (참고만 할 것 — 이번 코드에서 다시 확인해야 하며, 그대로 따르지 말 것)\n" +
                       "\n".join(f"- [{m['verdict']}] {m['code'][:100]} → {m['reason'][:240]}" for m in mem))
        return "\n\n".join(out)

    def _finding_packet(self, f: dict) -> tuple[str, dict | None]:
        c = self.st.cand_by_key.get(f.get("candidate_key") or "")
        head = (f"## 검증할 발견 ({SPECIALIST_LABEL.get(f.get('specialist'), '')} 스페셜리스트 보고)\n"
                f"- 유형: {f.get('cat')}\n- 제목: {f.get('title')}\n- 위치: {f.get('repo')}/{f.get('file')}:{f.get('line')}\n"
                f"- 진입점: {f.get('entry', '')} / 노출: {f.get('exposure', '')} / 인증: {f.get('auth', '')}\n"
                f"- 보고 근거: {f.get('reason', '')}\n" +
                "".join(f"  - {e.get('repo', '')}/{e.get('file', '')}:{e.get('line', '')} {e.get('note', '')}\n"
                        for e in (f.get("evidence") or [])[:12] if isinstance(e, dict)))
        if c:
            from ..code.candidates import _snippets
            from ..code.logic import SourceCache
            head += "\n" + packet_text(c, _snippets(SourceCache(self.st.root), c))
        return head, c

    # 4) 합산·중복 제거·심각도 정규화·저장
    def merge(self, results: list[dict]) -> list[dict]:
        merged: dict[tuple, dict] = {}
        for r in results:
            f = r["finding"]
            key = r.get("cand_key") or (f.get("repo"), f.get("file"), (f.get("line") or 0) // 3, family_of(f.get("cat", "")),
                                        (f.get("cat") or "").upper())
            cur = merged.get(key)
            rank = {"CONFIRMED": 5, "LIKELY": 4, "NEEDS_DYNAMIC": 3, "UNSURE": 2, "FALSE_POSITIVE": 1}
            if cur is None or rank.get(r["consensus"]["verdict"], 0) > rank.get(cur["consensus"]["verdict"], 0):
                if cur:
                    r.setdefault("merged_from", []).extend([cur["finding"].get("title", "")] + cur.get("merged_from", []))
                merged[key] = r
            else:
                cur.setdefault("merged_from", []).append(f.get("title", ""))
        return list(merged.values())

    def save(self, r: dict) -> dict:
        f, cs, c = r["finding"], r["consensus"], r.get("cand")
        g = self.st.g
        exposure = f.get("exposure") or ""
        auth = f.get("auth") or ""
        if c and c.get("fid") and g:
            ent = c.get("entry") or {}
            exposure = exposure or ent.get("exposure") or (g.exposure.get(c["fid"]) or {}).get("status", "")
            auth = auth or ent.get("auth") or (g.auth.get(c["fid"]) or {}).get("status", "")
        sev, prio = normalize_severity(f.get("cat", ""), exposure, auth, cs["verdict"])
        key = c["key"] if c else None
        if not key:
            rec = store.add_ai_candidate({"type": "INJECTION" if family_of(f.get("cat", "")) == "injection" else
                                          "AUTHZ" if family_of(f.get("cat", "")) == "authz" else "OTHER",
                                          "cat": f.get("cat"), "priority": prio, "title": f.get("title"), "repo": f.get("repo"),
                                          "file": f.get("file"), "line": f.get("line"), "fid": f.get("fid", ""),
                                          "reason": f.get("reason", ""), "summary": f.get("summary", ""), "access": f.get("access"), "evidence": f.get("evidence") or [],
                                          "request_template": f.get("request_template", "")}, by=f"ai-pipeline:{self.run_id}")
            key = rec["key"]
        a, b, j = r.get("agent_a") or {}, r.get("agent_b") or {}, r.get("agent_j") or {}
        how = cs.get("how") or ("independent" if cs["agree"] else "open")
        if how in ("independent", "talk") and cs["agree"] and cs["verdict"] in ("FALSE_POSITIVE", "CONFIRMED"):
            try:
                sink_code = next((e.get("code", "") for e in (c or {}).get("evidence", []) if e.get("code")), f.get("title", ""))
                store.add_memory(f.get("cat", ""), f.get("repo", ""), sink_code, cs["verdict"],
                                 (b if cs["verdict"] == "FALSE_POSITIVE" else a).get("reason", ""), by=f"ai-consensus:{self.run_id}",
                                 key=(c or {}).get("key", ""))
            except Exception:  # noqa: BLE001
                pass
        gated = [x.get("gated") for x in (a, b, j) if x.get("gated")]
        reason = (f"[이중 검증 {'합의' if cs['agree'] else '불일치'}] {settle.HOW[how]}. A(증명)={cs['a']} / B(반증)={cs['b']}" + (f" / 세 번째={cs['judge']}" if j else "") + f" → {cs['verdict']}\n"
                  + "".join(f"(근거 게이트) {x}\n" for x in gated) + (f"세 번째 검토: {(j.get('reason') or '-')[:1500]}\n" if j else "")
                  + f"A: {(a.get('reason') or '-')[:1500]}\nB: {(b.get('reason') or '-')[:1500]}")
        won = [x for x in (j, a, b) if x and settle.side(x.get("verdict")) == settle.side(cs["verdict"])]          # 정해진 결론과 같은 쪽의 글과 근거가 앞에 온다
        ev = [e for d in (*won, *(x for x in (a, b, j) if x not in won), f) for e in Workspace(self.st).place({"evidence": d.get("evidence")}, f.get("repo") or "").get("evidence") or []][:30]
        return store.add_verdict(key, cs["verdict"], reason, "llm-consensus", f"{a.get('model', '')}+{b.get('model', '')}",
                                 {"independent": "high", "talk": "medium", "judge": "medium"}.get(how, "low"), ev,
                                 {**{k: v for d in (*([] if cs["verdict"] == "FALSE_POSITIVE" else [b, a, f]), *reversed(won)) for k, v in plain.fields(d).items()},
                                  "mode": "pipeline", "pipeline": self.run_id, "specialist": f.get("specialist"),
                                  "hypothesis": f.get("hypothesis"), "severity": sev, "priority": prio,
                                  "consensus": {"agree": cs["agree"], "a": cs["a"], "b": cs["b"], "how": how, "how_label": settle.HOW[how], "judge": cs.get("judge", ""),
                                                "talk": cs.get("talk") or [], "a_model": a.get("model"), "b_model": b.get("model")},
                                  "test_request": (f.get("request_template") or a.get("test_request") or b.get("test_request") or "")[:4000],
                                  "key_conditions": [str(x)[:300] for x in (f.get("key_conditions") or [])][:12],
                                  "payload_hint": (f.get("payload_hint") or "")[:1000],
                                  "merged_from": r.get("merged_from", [])[:10], "type": (c or {}).get("type", "AI"),
                                  "title": f.get("title") or (c or {}).get("title", "")})

    def verify_finding(self, f: dict) -> dict:
        packet, c = self._finding_packet(f)
        packet += "\n\n" + self.context_addendum(f.get("cat", ""), f.get("repo", ""), (c or {}).get("title", "") if not c else
                                                   next((e.get("code", "") for e in c.get("evidence", []) if e.get("kind") in ("sink", "SINK")), c.get("title", "")), c or f)
        cs = self.dual_verify(packet, f.get("repo") or (c or {}).get("repo") or "")
        return {"finding": f, "cand": c, "cand_key": c["key"] if c else None, "consensus": cs, **{k: cs.get(k) for k in ("agent_a", "agent_b", "agent_j")}}

    def run_repo(self, repo: str) -> dict:
        mods = modules_for(self.st, repo)
        self.log(f"[모듈] {repo}: {len(mods)}개 — " + ", ".join((m['path'] or '(루트)') + f"(진입점 {m.get('entries', 0)}, 후보 {m.get('candidates', 0)})" for m in mods[:12]))
        coverage, saved = [], []
        for mod in mods:
            if self.stop():
                break
            hyps, summary = self.orchestrate(repo, mod, mods)
            self.log(f"[오케스트레이터] {repo}/{mod['path'] or '(루트)'}: 가설 {len(hyps)}개 "
                     f"(스페셜리스트별 " + ", ".join(f"{SPECIALIST_LABEL[k]} {sum(1 for h in hyps if h['specialist'] == k)}" for k in SPECIALIST_LABEL) + ")"
                     + (f"\n     {summary}" if summary else ""))
            for h in hyps[:12]:
                self.log(f"   · [{h['priority']}] {SPECIALIST_LABEL[h['specialist']]}: {h['title'][:110]}")
            findings = []
            with ThreadPoolExecutor(max_workers=self.parallel) as ex:
                futs = {ex.submit(self.specialist, repo, mod, h): h for h in hyps[:int(self.s.get("LLM_MAX_HYPOTHESES") or 30)]}
                for fu in as_completed(futs):
                    try:
                        findings.extend(fu.result())
                    except Exception as e:  # noqa: BLE001
                        self.log(f"  [스페셜리스트] 실패 ({futs[fu]['title'][:60]}): {e}")
            # 같은 후보/위치 발견은 검증 전에 1차로 합침 (검증 호출 줄이기)
            uniq = {}
            for f in findings:
                k = f.get("candidate_key") or (f.get("repo"), f.get("file"), (f.get("line") or 0) // 3, (f.get("cat") or "").upper())
                if k not in uniq or (uniq[k].get("verdict_hint") == "UNSURE" and f.get("verdict_hint") != "UNSURE"):
                    uniq[k] = f
            todo = list(uniq.values())
            self.log(f"[이중 검증] {repo}/{mod['path'] or '(루트)'}: {len(todo)}건 (A=증명, B=반증{', B 모델 ' + self.model_b if self.model_b else ''})")
            results = []
            with ThreadPoolExecutor(max_workers=max(1, self.parallel // 2 or 1)) as ex:
                futs = {ex.submit(self.verify_finding, f): f for f in todo}
                for fu in as_completed(futs):
                    if self.stop():
                        break
                    try:
                        r = fu.result()
                        results.append(r)
                        cs = r["consensus"]
                        self.log(f"  → {cs['verdict']} ({settle.HOW[cs['how']]}, A={cs['a']} B={cs['b']}) "
                                 f"{r['finding'].get('cat')} {r['finding'].get('title', '')[:80]}")
                    except Exception as e:  # noqa: BLE001
                        self.log(f"  → 검증 실패 ({futs[fu].get('title', '')[:60]}): {e}")
            merged = self.merge(results)
            for r in merged:
                try:
                    saved.append(self.save(r))
                except ValueError as e:
                    self.log(f"  [저장] 무시: {e}")
            self.progress(found=sum(1 for s in saved if s["verdict"] in ("CONFIRMED", "LIKELY", "NEEDS_DYNAMIC")))
            coverage.append({"module": mod["path"], "entries": mod.get("entries", 0), "candidates": mod.get("candidates", 0),
                             "hypotheses": len(hyps), "findings": len(findings), "verified": len(results), "saved": len(merged)})
        try:
            store.add_repo_note(repo, {"summary": "AI 파이프라인 모듈 커버리지: " + "; ".join(
                f"{c['module'] or '(루트)'} 가설 {c['hypotheses']} 발견 {c['findings']} 검증 {c['verified']}" for c in coverage)},
                by=f"ai-pipeline:{self.run_id}")
        except Exception:  # noqa: BLE001
            pass
        return {"repo": repo, "coverage": coverage, "saved": saved, "usage": dict(self.usage)}


def dual_verify_candidate(state, cand: dict, snippets: list[dict], log=print, stop=lambda: False, mode: str = "verify", fresh: bool = False, first: dict | None = None) -> dict:
    """검토 대상에서 체크한 후보 검증을 두 에이전트 합의로 수행 (LLM_CONSENSUS=true 일 때).
    first: 한 번 검증에서 이미 받은 기각 — 그것을 반증 담당의 답으로 두고 증명 담당만 새로 묻는다"""
    pl = Pipeline(state, log=log, stop=stop)
    pl.fresh = fresh
    packet = packet_text(cand, snippets)
    sink_code = next((e.get("code", "") for e in cand.get("evidence", []) if e.get("code")), cand.get("title", ""))
    packet += "\n\n" + pl.context_addendum(cand.get("cat", ""), cand.get("repo", ""), sink_code, cand)
    if mode == "sink":
        from .agent import SINK_ADDENDUM
        packet += "\n\n" + SINK_ADDENDUM
    cs = pl.dual_verify(packet, cand["repo"], first)
    f = {"cat": cand["cat"], "title": cand["title"], "repo": cand["repo"], "file": cand["file"], "line": cand["line"],
         "fid": cand.get("fid", ""), "specialist": family_of(cand["cat"], cand["type"]), "hypothesis": f"검토 대상 {mode}",
         "request_template": cand.get("request_template", "")}
    rec = pl.save({"finding": f, "cand": cand, "consensus": cs, **{k: cs.get(k) for k in ("agent_a", "agent_b", "agent_j")}})
    for ag in (cs.get("agent_a") or {}, cs.get("agent_b") or {}, cs.get("agent_j") or {}):
        save_proposals(ag, cand, ag.get("model", ""))
    return rec


def verify_candidate(state, cand: dict, snippets: list[dict], log=print, stop=lambda: False, mode: str = "verify", fresh: bool = False) -> dict:
    """설정대로 후보 하나를 검증한다. 이중 검증이면 둘이 따로 보고 합의한다. 아니면 한 번만 보되, 중요한 후보를 기각했으면 한 번 더 따로 보고 합의한다 (LLM_APPEAL)"""
    s = Client().s
    if str(s.get("LLM_CONSENSUS", "true")).lower() in ("true", "1", "yes", "on"):
        return dual_verify_candidate(state, cand, snippets, log, stop, mode, fresh)
    rec = review_candidate(state, cand, snippets, log=log, stop=stop, mode=mode, fresh=fresh)
    if rec["verdict"] == "FALSE_POSITIVE" and (s.get("LLM_APPEAL") == "all" or s.get("LLM_APPEAL") == "p1" and cand.get("priority") == "P1"):
        log("  - 1순위 후보를 기각함 → 다른 담당이 한 번 더 따로 확인합니다" if cand.get("priority") == "P1" else "  - 기각함 → 다른 담당이 한 번 더 따로 확인합니다")
        try:
            return dual_verify_candidate(state, cand, snippets, log, stop, mode, fresh, first={**rec, "model": rec.get("by", "")})
        except LLMError as e:
            if stop():
                raise
            log(f"  - 두 번째 확인을 마치지 못함 ({e}) → 첫 판정을 그대로 둡니다")
    return rec
