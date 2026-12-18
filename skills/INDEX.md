# 소스코드 정적 분석 스킬 모음 — 색인

자동 생성 (`python skills/build_index.py`). 직접 고치지 말 것.

유형 22개 · 섹션 109개

| 유형 | 분류 | 섹션 |
|---|---|---|
| [남용 · 횟수 제한 · 혜택 중복](types/abuse.md) | ABUSE | 4 |
| [AI 에이전트 · MCP 도구 서버](types/agent.md) | AGENT | 6 |
| [개발자 가정 (코드가 참이라고 믿고 쓰는 것)](types/assume.md) | ASSUME | 9 |
| [인증 (신원 확인 · 세션 · 토큰 · 서명)](types/authn.md) | AUTH, TRUST, CONFIG | 5 |
| [인가 (권한·소유자 확인)](types/authz.md) | AUTHZ, AUTH, IDOR, MASS_ASSIGN | 5 |
| [명령 주입](types/cmdi.md) | CMDI | 4 |
| [코드 실행 (eval · 템플릿 · 리플렉션 · JNDI)](types/code.md) | CODE, SSTI, REFLECT, JNDI | 4 |
| [보안 설정 (CSRF · CORS · TLS · 디버그 · 비밀값)](types/config.md) | CONFIG, LOG | 5 |
| [암호 사용](types/crypto.md) | CONFIG, AUTH | 5 |
| [역직렬화](types/deser.md) | DESER | 4 |
| [서비스 거부 (자원 고갈)](types/dos.md) | DOS, REDOS | 4 |
| [업무 로직 · 프로토타입 오염 · 정보 노출](types/logic.md) | LOGIC, PROTO, INFO, GRAPHQL | 5 |
| [메모리 안전 (C/C++)](types/memory.md) | MEMORY, FORMAT | 5 |
| [셸 스크립트 · 바이너리 · 빌드 산출물](types/native.md) | CMDI, CONFIG, MEMORY | 5 |
| [경로 조작 · 파일 접근](types/path.md) | PATH, LFI, UPLOAD | 5 |
| [경쟁 조건 · 동시성](types/race.md) | RACE | 3 |
| [리다이렉트 · 응답 헤더 조작](types/redirect.md) | REDIRECT, HEADER | 4 |
| [SQL · 질의 주입](types/sqli.md) | SQLI, NOSQLI, GRAPHQL, LDAP, XPATH | 5 |
| [SSRF (서버가 대신 보내는 요청)](types/ssrf.md) | SSRF, REQ_PATH | 5 |
| [검증 로직 결함 (방어가 있긴 한데 틀린 경우)](types/validation.md) | VALIDATION | 9 |
| [XSS (출력 시 스크립트 주입)](types/xss.md) | XSS, TEMPLATE | 5 |
| [XML 외부 엔티티 (XXE)](types/xxe.md) | XXE | 3 |

## 남용 · 횟수 제한 · 혜택 중복

기능은 설계대로 동작하지만 횟수·대상·1회 제한이 없어 고객이나 회사에 피해를 주는 결함. 위험한 함수 호출이 없어 주입 규칙에는 걸리지 않는다. 서비스에서는 최고 위험으로 다룬다.

- `abuse.send-flood` — 문자·메일·푸시·인증 요청을 제한 없이 반복 발송한다  (types/abuse.md:6)
- `abuse.guess-limit` — 인증번호·PIN·비밀번호 확인에 시도 횟수 제한이 없다  (types/abuse.md:15)
- `abuse.duplicate-benefit` — 쿠폰·이벤트·포인트를 동시 요청으로 여러 번 받는다  (types/abuse.md:24)
- `abuse.unlimited-use` — 쿠폰·코드를 사용 처리 없이 적용한다  (types/abuse.md:33)

## AI 에이전트 · MCP 도구 서버

도구의 인자는 모델이 채운다. 모델은 자기가 읽은 문서·웹 페이지·이슈·파일에 든 지시를 따를 수 있으므로 도구 인자는 **외부 입력**이다. 공개된 MCP 서버 취약점의 절반이 명령 주입, 그다음이 경로 조작·인증 없는 접근·DNS 리바인딩·SSRF 다(53건 집계: 27·9·6·4·3). 넷 중 셋은 도구를 부를 때, 나머지는 등록·시작할 때 터진다.

- `agent.tool-arg-sink` — 도구 인자가 명령·파일·요청·질의에 그대로 닿는다  (types/agent.md:6)
- `agent.arg-flag` — 인자가 옵션으로 읽힌다 (셸을 안 써도)  (types/agent.md:15)
- `agent.confinement` — 약속한 범위를 모든 도구가 지키지 않는다  (types/agent.md:24)
- `agent.transport` — 네트워크로 여는 도구 서버의 인증·출처 확인  (types/agent.md:33)
- `agent.generated-output` — 읽어 온 값으로 코드·설정·프롬프트를 만든다  (types/agent.md:42)
- `agent.implicit-trust` — 확인 없이 설치·실행·승인한다  (types/agent.md:51)

## 개발자 가정 (코드가 참이라고 믿고 쓰는 것)

위험한 호출이나 틀린 검사가 눈에 안 보여도, 코드가 **믿고 넘어간 것**이 깨지면 취약점이다. 규칙으로 적을 수 없는 권고(전체의 넷 중 하나 이상)가 여기에 속한다. 함수가 하는 일을 적고 → 그 일이 기대는 믿음을 적고 → 믿음마다 보장하는 줄을 찾는다.

- `assume.procedure` — 믿음을 적고 보장하는 줄을 찾는 절차  (types/assume.md:6)
- `assume.identifier-origin` — 식별자·신원 값이 서버가 정한 값이라는 믿음  (types/assume.md:15)
- `assume.scope-level` — 범위가 맞으면 대상도 허용된다는 믿음  (types/assume.md:24)
- `assume.permission-implies` — 한 권한이 다른 동작까지 덮는다는 믿음  (types/assume.md:33)
- `assume.indistinguishable` — 실패한 이유가 밖에서 구별되지 않는다는 믿음  (types/assume.md:42)
- `assume.value-meaning` — 값의 뜻·형식·단위에 대한 믿음  (types/assume.md:51)
- `assume.order-state` — 호출 순서·상태에 대한 믿음  (types/assume.md:60)
- `assume.caller-checked` — 부르는 쪽이 이미 확인했다는 믿음  (types/assume.md:69)
- `assume.uniqueness` — 이름·키가 유일하고 바뀌지 않는다는 믿음  (types/assume.md:78)

## 인증 (신원 확인 · 세션 · 토큰 · 서명)

누구인지 확인하는 과정 자체의 결함. 토큰·서명 검증 코드는 "있다" 와 "맞다" 의 차이가 크다.

- `authn.token-verify` — 토큰 검증이 빈 값·임의 값을 받아들인다  (types/authn.md:6)
- `authn.signature` — 서명·MAC 검증 범위와 비교 방식  (types/authn.md:15)
- `authn.session` — 세션 고정·만료·저장  (types/authn.md:24)
- `authn.recovery` — 비밀번호 재설정·가입·초대 흐름  (types/authn.md:33)
- `authn.identity-source` — 신원을 클라이언트가 보낸 값에서 읽는다  (types/authn.md:42)

## 인가 (권한·소유자 확인)

로그인은 했지만 그 사람이 그 대상에 그 동작을 해도 되는지 확인하지 않는다.

- `authz.missing-check` — 진입점에 권한 확인이 없다  (types/authz.md:6)
- `authz.idor` — 식별자만으로 남의 데이터에 접근한다  (types/authz.md:15)
- `authz.mass-assignment` — 요청 객체를 통째로 저장한다  (types/authz.md:24)
- `authz.scope-confusion` — 확인한 범위와 실행한 범위가 다르다  (types/authz.md:33)
- `authz.state-bypass` — 단계·상태 확인을 건너뛴다  (types/authz.md:42)

## 명령 주입

외부 값이 셸 명령이나 프로그램 인자가 된다. 셸을 거치지 않아도 인자 주입은 남는다.

- `cmdi.shell-string` — 셸 문자열에 값을 넣는다  (types/cmdi.md:6)
- `cmdi.argument` — 셸은 없지만 인자가 옵션으로 해석된다  (types/cmdi.md:15)
- `cmdi.env-and-path` — 환경변수·작업 폴더·실행 파일 경로를 외부가 정한다  (types/cmdi.md:24)
- `cmdi.template-to-shell` — 값이 두 번 해석된다  (types/cmdi.md:33)

## 코드 실행 (eval · 템플릿 · 리플렉션 · JNDI)

외부 값이 코드·식·템플릿·클래스 이름으로 해석된다.

- `code.eval` — 문자열을 코드로 실행한다  (types/code.md:6)
- `code.ssti` — 값이 템플릿 원문이 된다  (types/code.md:15)
- `code.reflection` — 클래스·메서드·모듈 이름을 외부가 정한다  (types/code.md:24)
- `code.jndi-lookup` — 조회 이름·URL 을 외부가 정한다  (types/code.md:33)

## 보안 설정 (CSRF · CORS · TLS · 디버그 · 비밀값)

코드 한 줄의 설정이 보호 전체를 끈다. 값 추적이 없어 건수가 많고, 실제 영향은 배포 맥락에 달렸다.

- `config.csrf` — 상태 변경 요청에 CSRF 방어가 없다  (types/config.md:6)
- `config.cors` — 출처 검사가 느슨하다  (types/config.md:15)
- `config.tls-verify` — 인증서·호스트 검증을 끈다  (types/config.md:24)
- `config.secrets` — 비밀값이 코드·로그·응답에 있다  (types/config.md:33)
- `config.debug-exposure` — 개발·관리 기능이 열려 있다  (types/config.md:42)

## 암호 사용

알고리즘 이름보다 "무엇을 지키려고 쓰는가" 가 중요하다. 같은 MD5 호출도 용도에 따라 취약점이기도 하고 아니기도 하다.

- `crypto.weak-random` — 보안 값에 예측 가능한 난수  (types/crypto.md:6)
- `crypto.password-storage` — 비밀번호를 빠른 해시로 저장한다  (types/crypto.md:15)
- `crypto.timing-compare` — 비밀값을 일반 비교로 대조한다  (types/crypto.md:24)
- `crypto.mode-and-key` — 모드·IV·키 관리가 틀렸다  (types/crypto.md:33)
- `crypto.weak-hash-integrity` — 무결성·식별에 충돌 가능한 해시  (types/crypto.md:42)

## 역직렬화

외부 바이트가 임의 타입의 객체로 복원된다. 최근 권고는 대부분 "허용 목록이 있지만 샌다" 유형이다.

- `deser.native` — 언어 기본 역직렬화에 외부 데이터가 들어간다  (types/deser.md:6)
- `deser.allowlist` — 허용·차단 클래스 목록이 샌다  (types/deser.md:15)
- `deser.polymorphic` — JSON·XML 에 타입 지정을 허용한다  (types/deser.md:24)
- `deser.config-objects` — 설정·모델 파일이 객체를 만든다  (types/deser.md:33)

## 서비스 거부 (자원 고갈)

작은 입력으로 큰 CPU·메모리·디스크를 쓰게 한다. 건수가 많아지기 쉬우니 인증 없이 닿는 경로와 증폭 비율이 큰 것만 본다.

- `dos.redos` — 정규식이 입력 길이에 지수·다항으로 느려진다  (types/dos.md:6)
- `dos.unbounded-size` — 크기·개수·깊이에 상한이 없다  (types/dos.md:15)
- `dos.decompression` — 압축 해제 결과가 폭증한다  (types/dos.md:24)
- `dos.algorithmic` — 최악 입력에서 느려지는 처리  (types/dos.md:33)

## 업무 로직 · 프로토타입 오염 · 정보 노출

위험한 함수 호출이 없어 규칙에 걸리지 않는 결함. 코드가 지켜야 할 불변 조건을 먼저 적고 그것이 깨지는 입력을 찾는다.

- `logic.numeric-rules` — 금액·수량·한도의 규칙이 깨진다  (types/logic.md:6)
- `logic.prototype-pollution` — 객체 병합이 `__proto__` 를 따라간다  (types/logic.md:15)
- `logic.info-exposure` — 응답이 필요 이상을 내보낸다  (types/logic.md:24)
- `logic.graphql` — GraphQL 고유의 접근 제어·비용 문제  (types/logic.md:33)
- `logic.trust-of-client` — 클라이언트가 보낸 판단 결과를 믿는다  (types/logic.md:42)

## 메모리 안전 (C/C++)

길이·인덱스·수명 관리의 실수. 규칙은 위험한 호출의 위치까지만 알려 주고, 실제 취약 여부는 길이 값의 출처와 검사를 읽어야 한다.

- `memory.bounds` — 길이·인덱스를 확인하지 않고 읽고 쓴다  (types/memory.md:6)
- `memory.integer` — 크기 계산이 넘치거나 줄어든다  (types/memory.md:15)
- `memory.lifetime` — 해제 후 사용 · 이중 해제 · 초기화 안 됨  (types/memory.md:24)
- `memory.format-string` — 형식 문자열을 외부가 정한다  (types/memory.md:33)
- `memory.unchecked-return` — 실패를 확인하지 않고 진행한다  (types/memory.md:42)

## 셸 스크립트 · 바이너리 · 빌드 산출물

소스가 없거나 스크립트뿐인 대상. 값 추적이 약하므로 "누가 이 파일·변수를 바꿀 수 있는가" 를 기준으로 본다.

- `native.shell-quoting` — 따옴표 없는 변수와 eval  (types/native.md:6)
- `native.ci-pipeline` — CI 작업 정의의 신뢰 경계  (types/native.md:15)
- `native.download-exec` — 받아서 검증 없이 실행·설치한다  (types/native.md:24)
- `native.binary-hardening` — 바이너리의 보호 설정과 위험한 가져오기  (types/native.md:33)
- `native.privileged-files` — 권한·소유자가 느슨한 파일을 높은 권한이 쓴다  (types/native.md:42)

## 경로 조작 · 파일 접근

외부 값이 파일 경로를 정한다. 읽기·쓰기·삭제·압축 해제·업로드가 모두 해당한다.

- `path.traversal` — 기준 폴더 밖으로 나간다  (types/path.md:6)
- `path.zip-slip` — 압축 해제·복사 시 항목 이름을 믿는다  (types/path.md:15)
- `path.symlink` — 검사와 사용 사이에 링크가 끼어든다  (types/path.md:24)
- `path.upload` — 업로드된 파일의 이름·종류·위치  (types/path.md:33)
- `path.include` — 포함·불러오기 경로를 외부가 정한다  (types/path.md:42)

## 경쟁 조건 · 동시성

확인과 실행 사이에 상태가 바뀐다. 정적 분석은 "잠금이 안 보인다" 까지만 말할 수 있어 건수가 많고 정확도가 낮다 — 돈·수량·1회용 자원에만 집중한다.

- `race.check-then-act` — 확인하고 나서 쓴다 (한도·잔액·재고·1회용)  (types/race.md:6)
- `race.file-toctou` — 파일 상태 확인과 사용 사이  (types/race.md:15)
- `race.async-state` — 비동기 처리 중 공유 상태가 바뀐다  (types/race.md:24)

## 리다이렉트 · 응답 헤더 조작

외부 값이 이동 대상 URL 이나 응답 헤더가 된다. 리다이렉트 권고는 거의 전부 "로컬 URL 인지 검사하는 함수의 우회" 다.

- `redirect.open` — 이동 대상을 외부가 정한다  (types/redirect.md:6)
- `redirect.local-check` — "로컬 URL 인가" 검사의 우회  (types/redirect.md:15)
- `redirect.header-injection` — 값에 줄바꿈이 들어가 헤더가 갈라진다  (types/redirect.md:24)
- `redirect.host-header` — 요청의 Host 로 URL 을 만든다  (types/redirect.md:33)

## SQL · 질의 주입

외부 값이 질의의 구조(값이 아니라 문법)에 들어간다.

- `sqli.concat` — 값을 문자열로 이어 붙인다  (types/sqli.md:6)
- `sqli.identifier` — 테이블·열 이름·정렬 방향은 바인딩이 안 된다  (types/sqli.md:15)
- `sqli.escape-insufficient` — 이스케이프는 했는데 문맥이 다르다  (types/sqli.md:24)
- `sqli.nosql-operator` — 값 자리에 연산자 객체가 들어간다  (types/sqli.md:33)
- `sqli.second-order` — 저장된 값·설정값이 나중에 질의에 들어간다  (types/sqli.md:42)

## SSRF (서버가 대신 보내는 요청)

외부 값이 요청 대상(URL·호스트·경로)을 정한다. 요즘 권고의 대부분은 "차단이 없다" 가 아니라 "차단을 우회했다" 다.

- `ssrf.no-guard` — 대상 URL 을 외부 값이 그대로 정한다  (types/ssrf.md:6)
- `ssrf.ip-encoding` — IP 표기 변형으로 차단 목록 우회  (types/ssrf.md:15)
- `ssrf.dns-rebinding` — 검사한 주소와 접속한 주소가 다르다  (types/ssrf.md:24)
- `ssrf.url-parse-diff` — URL 을 검사하는 쪽과 보내는 쪽이 다르게 읽는다  (types/ssrf.md:33)
- `ssrf.path-injection` — 호스트는 고정인데 경로·쿼리를 외부가 정한다  (types/ssrf.md:42)

## 검증 로직 결함 (방어가 있긴 한데 틀린 경우)

검사가 없어서가 아니라 검사가 틀려서 생기는 취약점. 규칙으로는 옳고 그름을 못 가린다 — 검증 함수의 위치를 찾아(`find_validators.py`) 아래 관점으로 읽는다.

- `validation.check-use-mismatch` — 검사한 값과 쓰는 값이 다르다  (types/validation.md:8)
- `validation.incomplete-denylist` — 차단 목록이 빠짐없지 않다  (types/validation.md:17)
- `validation.regex-anchor` — 정규식이 일부만 맞춰도 통과한다  (types/validation.md:26)
- `validation.prefix-suffix` — 앞부분·뒷부분만 보고 판단한다  (types/validation.md:35)
- `validation.fail-open` — 검사가 실패하면 통과시킨다  (types/validation.md:44)
- `validation.order-of-checks` — 검사 순서·위치가 틀렸다  (types/validation.md:53)
- `validation.incomplete-fix` — 이전 패치가 한 군데만 고쳤다  (types/validation.md:62)
- `validation.type-confusion` — 타입·형태를 가정한다  (types/validation.md:71)
- `validation.partial-coverage` — 일부 필드·경로·메서드만 검사한다  (types/validation.md:80)

## XSS (출력 시 스크립트 주입)

외부 값이 HTML·JS·URL 문맥에 그 문맥에 맞는 인코딩 없이 출력된다. "이스케이프했다" 와 "그 문맥에 맞게 이스케이프했다" 는 다르다.

- `xss.raw-output` — 인코딩 없이 HTML 에 넣는다  (types/xss.md:6)
- `xss.wrong-context` — 문맥에 맞지 않는 인코딩  (types/xss.md:15)
- `xss.sanitizer-bypass` — HTML 살균기가 통과시킨다  (types/xss.md:24)
- `xss.dom` — 브라우저 쪽에서 값이 실행된다  (types/xss.md:33)
- `xss.file-content` — 올린 파일·첨부가 같은 출처에서 열린다  (types/xss.md:42)

## XML 외부 엔티티 (XXE)

XML 파서가 문서 안의 외부 엔티티·DTD 를 읽는다. 파서마다 꺼야 할 옵션이 다르고, 기본값이 안전하지 않은 언어가 많다.

- `xxe.default-parser` — 기본 설정 파서로 외부 XML 을 읽는다  (types/xxe.md:6)
- `xxe.partial-hardening` — 보호 설정이 일부만 됐다  (types/xxe.md:15)
- `xxe.indirect` — XML 을 직접 파싱하지 않는 것처럼 보이는 경로  (types/xxe.md:24)
