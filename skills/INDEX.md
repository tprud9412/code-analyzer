# 소스코드 정적 분석 스킬 모음 — 색인

자동 생성 (`python skills/build_index.py`). 직접 고치지 말 것.

유형 27개 · 인증 안내 14개 스택 · 섹션 302개

| 유형 | 분류 | 섹션 |
|---|---|---|
| [남용 · 횟수 제한 · 혜택 중복](types/abuse.md) | ABUSE | 5 |
| [AI 챗봇 · 에이전트 · MCP 도구 서버](types/agent.md) | AGENT, LLM | 14 |
| [개발자 가정 (코드가 참이라고 믿고 쓰는 것)](types/assume.md) | ASSUME | 9 |
| [인증 (신원 확인 · 세션 · 토큰 · 서명)](types/authn.md) | AUTH, TRUST, CONFIG | 5 |
| [인가 (권한·소유자 확인)](types/authz.md) | AUTHZ, AUTH, IDOR, MASS_ASSIGN | 7 |
| [명령 주입](types/cmdi.md) | CMDI | 4 |
| [코드 실행 (eval · 템플릿 · 리플렉션 · JNDI)](types/code.md) | CODE, SSTI, REFLECT, JNDI | 5 |
| [보안 설정 (CSRF · CORS · TLS · 디버그 · 비밀값)](types/config.md) | CONFIG, LOG | 5 |
| [스마트 컨트랙트 (Solidity)](types/contract.md) | CONTRACT | 8 |
| [암호 사용](types/crypto.md) | CONFIG, AUTH | 5 |
| [역직렬화](types/deser.md) | DESER | 4 |
| [서비스 거부 (자원 고갈)](types/dos.md) | DOS, REDOS | 4 |
| [지나갈 수 있는 확인](types/guard.md) | GUARD | 13 |
| [업무 로직 · 프로토타입 오염 · 정보 노출](types/logic.md) | LOGIC, PROTO, INFO, GRAPHQL | 5 |
| [메모리 안전 (C/C++)](types/memory.md) | MEMORY, FORMAT | 5 |
| [모바일 앱](types/mobile.md) | MOBILE | 12 |
| [셸 스크립트 · 바이너리 · 빌드 산출물](types/native.md) | CMDI, CONFIG, MEMORY | 5 |
| [경로 조작 · 파일 접근](types/path.md) | PATH, LFI, UPLOAD | 5 |
| [결제 · 잔액 · 환불](types/pay.md) | PAY | 7 |
| [경쟁 조건 · 동시성](types/race.md) | RACE | 7 |
| [리다이렉트 · 응답 헤더 조작](types/redirect.md) | REDIRECT, HEADER | 4 |
| [SQL · 질의 주입](types/sqli.md) | SQLI, NOSQLI, GRAPHQL, LDAP, XPATH | 5 |
| [SSRF (서버가 대신 보내는 요청)](types/ssrf.md) | SSRF, REQ_PATH | 5 |
| [검증 로직 결함 (방어가 있긴 한데 틀린 경우)](types/validation.md) | VALIDATION | 9 |
| [지갑 · 서명 로그인 · 입출금](types/wallet.md) | PAY | 5 |
| [XSS (출력 시 스크립트 주입)](types/xss.md) | XSS, TEMPLATE | 5 |
| [XML 외부 엔티티 (XXE)](types/xxe.md) | XXE | 3 |

## 남용 · 횟수 제한 · 혜택 중복

기능은 설계대로 동작하지만 횟수·대상·1회 제한이 없어 고객이나 회사에 피해를 주는 결함. 위험한 함수 호출이 없어 주입 규칙에는 걸리지 않는다. 서비스에서는 최고 위험으로 다룬다.

- `abuse.send-flood` — 문자·메일·푸시·인증 요청을 제한 없이 반복 발송한다  (types/abuse.md:6)
- `abuse.guess-limit` — 인증번호·PIN·비밀번호 확인에 시도 횟수 제한이 없다  (types/abuse.md:15)
- `abuse.code-guess` — 쿠폰·상품권 번호를 제한 없이 맞혀 볼 수 있다  (types/abuse.md:24)
- `abuse.duplicate-benefit` — 쿠폰·이벤트·포인트를 동시 요청으로 여러 번 받는다  (types/abuse.md:33)
- `abuse.unlimited-use` — 쿠폰·코드를 사용 처리 없이 적용한다  (types/abuse.md:42)

## AI 챗봇 · 에이전트 · MCP 도구 서버

도구의 인자는 모델이 채운다. 모델은 자기가 읽은 문서·웹 페이지·이슈·파일에 든 지시를 따를 수 있으므로 도구 인자는 **외부 입력**이다. 공개된 MCP 서버 취약점의 절반이 명령 주입, 그다음이 경로 조작·인증 없는 접근·DNS 리바인딩·SSRF 다(53건 집계: 27·9·6·4·3). 넷 중 셋은 도구를 부를 때, 나머지는 등록·시작할 때 터진다.

- `agent.tool-arg-sink` — 도구 인자가 명령·파일·요청·질의에 그대로 닿는다  (types/agent.md:6)
- `agent.arg-flag` — 인자가 옵션으로 읽힌다 (셸을 안 써도)  (types/agent.md:15)
- `agent.confinement` — 약속한 범위를 모든 도구가 지키지 않는다  (types/agent.md:24)
- `agent.transport` — 네트워크로 여는 도구 서버의 인증·출처 확인  (types/agent.md:33)
- `agent.generated-output` — 읽어 온 값으로 코드·설정·프롬프트를 만든다  (types/agent.md:42)
- `agent.implicit-trust` — 확인 없이 설치·실행·승인한다  (types/agent.md:51)
- `agent.confirm` — 사람이 확인했다는 표시를 AI 가 스스로 채운다  (types/agent.md:60)
- `agent.answer-sink` — 모델의 답을 코드·명령·SQL·화면에 그대로 쓴다  (types/agent.md:69)
- `agent.key-exposure` — 서버가 가진 모델 열쇠가 밖으로 나간다  (types/agent.md:78)
- `agent.sandbox` — 코드를 가두는 곳에서 빠져나갈 수 있다  (types/agent.md:87)
- `agent.roles` — 대화 기록·지시문을 보내는 쪽이 정한다  (types/agent.md:96)
- `agent.data-scope` — 남의 대화·문서·기억을 읽는다  (types/agent.md:105)
- `agent.url-prompt` — 주소에 적힌 문장을 화면이 스스로 보낸다  (types/agent.md:114)
- `agent.cost` — 돈이 드는 모델 호출을 아무나 계속 부른다  (types/agent.md:123)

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
- `authz.passable-check` — 주인을 확인하는 줄이 있는데도 지나갈 수 있다  (types/authz.md:33)
- `authz.scope-confusion` — 확인한 범위와 실행한 범위가 다르다  (types/authz.md:42)
- `authz.body-ref` — 본문에 적은 다른 자료의 번호를 확인하지 않는다  (types/authz.md:51)
- `authz.state-bypass` — 단계·상태 확인을 건너뛴다  (types/authz.md:60)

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
- `code.client-method` — 결제 · 지갑 · 데이터베이스에서 부를 것을 요청이 이름으로 고른다  (types/code.md:33)
- `code.jndi-lookup` — 조회 이름·URL 을 외부가 정한다  (types/code.md:43)

## 보안 설정 (CSRF · CORS · TLS · 디버그 · 비밀값)

코드 한 줄의 설정이 보호 전체를 끈다. 값 추적이 없어 건수가 많고, 실제 영향은 배포 맥락에 달렸다.

- `config.csrf` — 상태 변경 요청에 CSRF 방어가 없다  (types/config.md:6)
- `config.cors` — 출처 검사가 느슨하다  (types/config.md:15)
- `config.tls-verify` — 인증서·호스트 검증을 끈다  (types/config.md:24)
- `config.secrets` — 비밀값이 코드·로그·응답에 있다  (types/config.md:33)
- `config.debug-exposure` — 개발·관리 기능이 열려 있다  (types/config.md:42)

## 스마트 컨트랙트 (Solidity)

배포한 계약은 누구나 어떤 순서·어떤 값으로든 부를 수 있고 고칠 수 없다. 외부에서 부를 수 있는 함수마다 누가

- `contract.access` — 아무나 주인 노릇을 한다  (types/contract.md:6)
- `contract.reenter` — 보낸 뒤에 기록을 고친다 (재진입)  (types/contract.md:15)
- `contract.signature` — 서명을 다시 쓰거나 빈 값으로 지나간다  (types/contract.md:24)
- `contract.price` — 값·난수·몫을 그 자리에서 움직일 수 있다  (types/contract.md:33)
- `contract.arith` — 셈이 넘치거나, 한 번 받은 돈을 여러 번 센다  (types/contract.md:42)
- `contract.stuck` — 누군가 거절하면 모두가 멈춘다  (types/contract.md:51)
- `contract.visible` — 체인에 올린 것은 누구나 본다  (types/contract.md:60)
- `contract.slots` — 이름이 아니라 자리에 적힌다  (types/contract.md:69)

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

## 지나갈 수 있는 확인

막는 코드는 있다. 그런데 보내는 쪽이 적는 값으로 가리거나, 모르는 경우를 통과로 치거나, 기본으로 꺼져 있어서 그냥 지나간다.

- `guard.host` — 이 컴퓨터에서 온 요청인지를 Host 로 가린다  (types/guard.md:6)
- `guard.source-ip` — 접속 주소를 보내는 쪽이 적는 머리글에서 읽는다  (types/guard.md:15)
- `guard.fail-open` — 모르거나 꺼져 있으면 지나간다  (types/guard.md:24)
- `guard.command-list` — 허용한 프로그램이 다른 명령을 돌린다  (types/guard.md:33)
- `guard.logged-in-only` — 로그인했을 때만 주인인지 본다  (types/guard.md:42)
- `guard.optional-secret` — 열쇠를 보냈을 때만 맞는지 본다  (types/guard.md:51)
- `guard.hollow-limit` — 요청 횟수 제한이 있는데 헛돈다  (types/guard.md:60)
- `guard.borrowed-token` — 다른 앱 · 다른 서비스에 준 토큰을 받아들인다  (types/guard.md:69)
- `guard.inner-gap` — 안쪽 주소를 막는 확인에 빠진 대역이 있다  (types/guard.md:79)
- `guard.redirect-hop` — 확인한 주소에서 옮겨 간 곳은 다시 확인하지 않는다  (types/guard.md:89)
- `guard.stale-access` — 한 번 내준 접근이 계속 통한다  (types/guard.md:99)
- `guard.folder-prefix` — 정한 폴더 안인지를 앞글자만으로 가린다  (types/guard.md:108)
- `guard.fetched-binary` — 받아 온 실행 파일이 바뀌었는지 보지 않는다  (types/guard.md:117)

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

## 모바일 앱

앱 파일은 누구나 풀어 볼 수 있고, 기기는 잃어버리거나 루팅될 수 있고, 다른 앱과 웹 페이지가 말을 걸어 온다. 앱 안에 숨긴 것은 숨긴 것이 아니고, 앱 혼자 내린 판단은 바꿀 수 있다.

- `mobile.fixed-key` — 암호 열쇠가 앱에 적혀 있거나 누구나 만들 수 있다  (types/mobile.md:6)
- `mobile.weak-crypto` — 암호를 쓰는 방법이 약하다  (types/mobile.md:15)
- `mobile.bio` — 생체 인증을 참 · 거짓으로만 쓴다  (types/mobile.md:24)
- `mobile.local-check` — 비밀번호 · 코드가 맞는지 앱 혼자 정한다  (types/mobile.md:33)
- `mobile.store` — 비밀값을 그대로 저장한다  (types/mobile.md:42)
- `mobile.leak` — 비밀값이 로그 · 알림 · 클립보드 · 문자 · 주소로 나간다  (types/mobile.md:51)
- `mobile.webview` — 웹뷰와 웹 페이지에 내준 기능  (types/mobile.md:60)
- `mobile.tls` — 서버의 인증서를 확인하지 않는다  (types/mobile.md:69)
- `mobile.deeplink` — 딥링크로 들어온 값을 믿는다  (types/mobile.md:78)
- `mobile.shared-file` — 다른 앱이 건네준 파일의 이름을 믿는다  (types/mobile.md:87)
- `mobile.exported` — 다른 앱이 부를 수 있는 화면 · 기능  (types/mobile.md:96)
- `mobile.dev-left` — 시험용 설정과 주소가 배포판에 남아 있다  (types/mobile.md:105)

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

## 결제 · 잔액 · 환불

돈을 받지 않았는데 받은 것으로 치거나, 적은 돈으로 큰 것을 주거나, 한 번 받은 돈을 여러 번 쳐 준다. 위험한 함수 호출이 없어 주입 규칙에는 걸리지 않는다.

- `pay.unverified` — 결제 결과를 확인하지 않고 완료로 처리한다  (types/pay.md:6)
- `pay.binding` — 다른 결제 건이나 다른 금액을 이 주문에 붙인다  (types/pay.md:15)
- `pay.replay` — 같은 결제를 여러 번 쳐 준다  (types/pay.md:24)
- `pay.amount` — 낼 돈·받을 돈을 요청이 정한다  (types/pay.md:33)
- `pay.overflow` — 수량을 아주 크게 보내면 금액이 넘쳐 음수가 된다  (types/pay.md:42)
- `pay.refund` — 낸 돈보다 많이, 남의 결제를, 또는 여러 번 환불한다  (types/pay.md:51)
- `pay.self-transfer` — 나에게 보내면 잔액이 늘어난다  (types/pay.md:60)

## 경쟁 조건 · 동시성

확인과 실행 사이에 다른 요청이 끼어든다. 같은 요청 여러 개를 한꺼번에 보내 잔액보다 많이 쓰고, 쿠폰·환불·보상을 여러 번 받는다. 돈·혜택·수량·한 번만 되어야 하는 일은 확인하는 줄과 바꾸는 줄을 짝지어 찾고, 그 밖의 값은 참고 목록에만 남긴다.

- `race.check-then-act` — 남은 값을 확인하고 나서 따로 바꾼다 (잔액·재고·한도)  (types/race.md:6)
- `race.once` — 이미 있는지 확인하고 나서 새로 적거나 준다 (한 번만 되는 일)  (types/race.md:15)
- `race.state` — 상태를 확인하고 나서 처리한다 (환불·취소·1회용 토큰)  (types/race.md:24)
- `race.lost-update` — 읽은 값에서 빼서 그대로 적는다  (types/race.md:33)
- `race.give-first` — 먼저 주고 나중에 뺀다  (types/race.md:42)
- `race.file-toctou` — 파일 상태 확인과 사용 사이  (types/race.md:51)
- `race.async-state` — 비동기 처리 중 공유 상태가 바뀐다  (types/race.md:60)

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

## 지갑 · 서명 로그인 · 입출금

체인 위의 일은 되돌릴 수 없다. 열쇠가 새거나, 서명을 잘못 확인하거나, 남의 거래를 입금으로 치면 자산이 바로 나간다. 서버가 체인·지갑과 만나는 자리를 본다.

- `wallet.sign-login` — 지갑 주소나 서명을 제대로 확인하지 않고 로그인시킨다  (types/wallet.md:6)
- `wallet.deposit` — 거래 번호만 보고 입금으로 친다  (types/wallet.md:15)
- `wallet.key` — 개인키·복구 구문을 약하게 만들거나 흘린다  (types/wallet.md:24)
- `wallet.oracle` — 요청이 정한 내용에 서버의 지갑이 서명하거나 보낸다  (types/wallet.md:33)
- `wallet.slippage` — 바꿀 때 받을 최소 수량을 정하지 않는다  (types/wallet.md:42)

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

# 요청이 지나는 문 — 스택별 인증·인가 안내

검토 팩과 대시보드 AI 가 코드에 보이는 신호로 골라 검토할 코드 옆에 붙인다. 직접 찾아 읽어도 된다.

## ASP.NET Core · ASP.NET

- `dotnet.allow-anonymous` — AllowAnonymous 가 있으면 Authorize 는 무시된다  (gates/dotnet.md:8)
- `dotnet.no-attribute` — 표시가 없는 주소의 기본값  (gates/dotnet.md:14)
- `dotnet.minimal` — 최소 API 는 하나하나 적는다  (gates/dotnet.md:20)
- `dotnet.path-compare` — 미들웨어가 주소를 글자로 비교한다  (gates/dotnet.md:26)
- `dotnet.roles` — 역할을 적는 방법  (gates/dotnet.md:32)
- `dotnet.webconfig` — web.config 의 authorization  (gates/dotnet.md:38)

## Go — gin · echo · chi · fiber · gorilla/mux · net/http

- `go.use-after` — 등록한 뒤에 붙인 미들웨어는 앞의 라우트에 걸리지 않는다  (gates/go.md:8)
- `go.abort` — 응답을 쓰는 것과 멈추는 것은 다르다  (gates/go.md:14)
- `go.wrap` — 감싸지 않은 처리기  (gates/go.md:20)
- `go.skipper` — 건너뛰는 조건  (gates/go.md:26)
- `go.verify-only` — 토큰을 읽기만 하는 미들웨어  (gates/go.md:32)
- `go.empty-user` — 사용자가 없을 때 빈 값이 온다  (gates/go.md:38)

## 신원을 넘겨받는 자리 (스택과 상관없이)

- `identity.header` — 헤더에 적힌 사용자를 믿는다  (gates/identity.md:7)
- `identity.client-ip` — 접속 주소로 내부 사람을 가린다  (gates/identity.md:13)
- `identity.internal-path` — 내부용이라 확인을 안 한 주소  (gates/identity.md:19)
- `identity.empty-secret` — 비밀값이 비어 있으면 통과한다  (gates/identity.md:25)
- `identity.body-user` — 요청이 보낸 사용자 번호를 쓴다  (gates/identity.md:31)
- `identity.both-empty` — 둘 다 비어 있으면 같다고 나온다  (gates/identity.md:37)
- `identity.settings-list` — 열어 둘 주소가 코드가 아니라 설정 파일에 있다  (gates/identity.md:43)
- `identity.only-loads` — 누구인지 읽기만 하고 거절하지 않는 검사  (gates/identity.md:49)
- `identity.method-skip` — 요청 방식에 따라 검사를 건너뛴다  (gates/identity.md:55)
- `identity.other-door` — 같은 일을 하는 다른 문  (gates/identity.md:61)

## Kubernetes Ingress · Service

- `kubernetes.ingress-annotation` — 인증 설정은 그 Ingress 하나에만 걸린다  (gates/kubernetes.md:8)
- `kubernetes.service-type` — 앞단을 거치지 않고 파드에 닿는 길  (gates/kubernetes.md:14)
- `kubernetes.rewrite` — 고친 주소가 앱에 간다  (gates/kubernetes.md:20)
- `kubernetes.snippet` — 끼워 넣은 nginx 설정  (gates/kubernetes.md:26)
- `kubernetes.inside` — 클러스터 안에서는 누구나 부를 수 있나  (gates/kubernetes.md:32)

## Istio · Envoy · Kong · Traefik · API Gateway · 서버리스 · oauth2-proxy

- `mesh-apigw.istio-no-token` — RequestAuthentication 만으로는 토큰 없는 요청을 막지 못한다  (gates/mesh-apigw.md:8)
- `mesh-apigw.istio-policy` — AuthorizationPolicy 가 이 앱과 이 주소에 걸리나  (gates/mesh-apigw.md:14)
- `mesh-apigw.envoy` — Envoy 의 확인이 실패해도 통과시키나  (gates/mesh-apigw.md:20)
- `mesh-apigw.kong` — 플러그인이 어디에 붙었나  (gates/mesh-apigw.md:26)
- `mesh-apigw.traefik` — 라우터마다 미들웨어를 따로 단다  (gates/mesh-apigw.md:32)
- `mesh-apigw.serverless-authorizer` — 함수 이벤트마다 authorizer 가 따로다  (gates/mesh-apigw.md:38)
- `mesh-apigw.function-url` — 함수에 직접 가는 주소  (gates/mesh-apigw.md:44)
- `mesh-apigw.azure-level` — Azure Functions 의 authLevel 과 적지 않았을 때의 값  (gates/mesh-apigw.md:50)
- `mesh-apigw.oauth2-proxy` — 건너뛰는 주소의 정규식  (gates/mesh-apigw.md:56)

## Express · Koa · Fastify · NestJS · Next.js

- `node.order` — 인증 미들웨어보다 먼저 붙인 라우터는 지나친다  (gates/node.md:8)
- `node.per-method` — 메서드마다 따로 단다  (gates/node.md:15)
- `node.trpc` — tRPC 는 프로시저마다 막는 정도가 다르다  (gates/node.md:22)
- `node.no-return` — 401 을 보내고도 다음으로 넘어간다  (gates/node.md:28)
- `node.path-compare` — 미들웨어가 주소를 직접 비교한다  (gates/node.md:34)
- `node.mount-path` — 앞부분을 두고 붙인 미들웨어 안에서는 req.path 가 짧다  (gates/node.md:40)
- `node.not-a-check` — 이름은 인증 같지만 아무도 막지 않는 미들웨어  (gates/node.md:46)
- `node.optional` — 토큰이 없어도 지나가는 설정  (gates/node.md:52)
- `node.trust-proxy` — 접속 주소로 허용한다  (gates/node.md:58)
- `node.nest-guard` — 이 메서드에 걸리는 가드를 모은다  (gates/node.md:64)
- `node.nest-roles` — 역할 표시가 없으면 통과시키는 가드  (gates/node.md:70)
- `node.nest-order` — 역할 가드가 로그인 가드보다 먼저 돈다  (gates/node.md:76)
- `node.next-matcher` — Next.js 미들웨어가 이 주소에서 돌기는 하나  (gates/node.md:82)
- `node.next-version` — 미들웨어를 건너뛰는 옛 버전  (gates/node.md:88)
- `node.next-action` — 화면에서 한 확인은 서버 액션과 route.ts 에 걸리지 않는다  (gates/node.md:95)
- `node.fastify-scope` — Fastify 훅은 그 플러그인 안에만 걸린다  (gates/node.md:101)

## Laravel · Symfony · CodeIgniter · 순수 PHP · WordPress

- `php.laravel-group` — 라우트가 어느 묶음 안에 있나  (gates/php.md:8)
- `php.laravel-except` — 컨트롤러 생성자의 only / except  (gates/php.md:14)
- `php.laravel-policy` — 폼 요청과 정책이 정말 확인하나  (gates/php.md:20)
- `php.laravel-nested` — 주소에 모델이 둘이면 서로의 것인지 따로 확인해야 한다  (gates/php.md:26)
- `php.livewire` — Livewire 는 버튼이 없는 메서드도 부를 수 있다  (gates/php.md:32)
- `php.symfony` — access_control 은 처음 맞는 줄 하나만 본다  (gates/php.md:38)
- `php.events` — 이벤트에 걸어 둔 공통 확인은 언제 도는가  (gates/php.md:44)
- `php.mvc-list` — Yii2 의 AccessControl, CakePHP 의 allowUnauthenticated  (gates/php.md:50)
- `php.codeigniter` — 자동 라우팅으로 필터를 비켜 간다  (gates/php.md:56)
- `php.ci-hooks` — CodeIgniter 3 의 훅은 켜야 돈다  (gates/php.md:62)
- `php.htaccess` — .htaccess 로 막은 폴더는 nginx 에서 열린다  (gates/php.md:68)
- `php.self-path` — 지금 페이지가 어디인지를 주소의 글자로 정한다  (gates/php.md:74)
- `php.no-exit` — header('Location') 뒤에도 코드는 계속 돈다  (gates/php.md:80)
- `php.include` — 확인 파일을 부르지 않은 페이지  (gates/php.md:86)
- `php.wp-hook` — WordPress 훅마다 부를 수 있는 사람이 다르다  (gates/php.md:92)
- `php.wp-rest` — REST 라우트의 permission_callback  (gates/php.md:98)

## nginx · Apache 앞단

- `proxy.location-pick` — location 은 하나만 적용된다  (gates/proxy.md:8)
- `proxy.boundary` — 앞부분 일치의 경계  (gates/proxy.md:14)
- `proxy.inherit` — 안쪽 블록이 바깥 설정을 지운다  (gates/proxy.md:20)
- `proxy.raw-uri` — 비교하는 주소와 넘기는 주소가 다르다  (gates/proxy.md:26)
- `proxy.client-ip` — X-Forwarded-For 의 맨 앞은 손님이 적은 값이다  (gates/proxy.md:32)
- `proxy.header-pass` — 앞단은 손님 헤더를 그대로 넘긴다  (gates/proxy.md:38)
- `proxy.auth-subrequest` — 확인 요청이 무엇을 보고 답하나  (gates/proxy.md:44)
- `proxy.httpd-section` — Apache 는 구역마다 보는 것이 다르다  (gates/proxy.md:50)
- `proxy.direct-port` — 앞단을 거치지 않는 길  (gates/proxy.md:56)

## Django · DRF · Flask · FastAPI

- `python.drf-default` — 권한 클래스를 안 적으면 설정의 기본값이다  (gates/python.md:8)
- `python.drf-object` — 객체 권한은 get_object() 를 불러야 돈다  (gates/python.md:14)
- `python.drf-action` — 액션마다 권한이 달라진다  (gates/python.md:20)
- `python.decorator-order` — 데코레이터는 아래에서 위로 감싼다  (gates/python.md:26)
- `python.django-class` — 클래스 뷰의 섞어 쓰기 순서  (gates/python.md:32)
- `python.flask-before` — before_request 가 걸리는 범위  (gates/python.md:38)
- `python.fastapi-scope` — 의존성이 이 라우트까지 내려오나  (gates/python.md:44)
- `python.optional-token` — 토큰이 없으면 None 을 주는 의존성  (gates/python.md:50)
- `python.token-only` — 토큰을 꺼내기만 하고 맞는지는 보지 않는다  (gates/python.md:56)
- `python.login-required-middleware` — 전체에 건 로그인 확인이 DRF 에는 걸리지 않는다  (gates/python.md:62)
- `python.middleware-list` — 직접 만든 미들웨어의 예외  (gates/python.md:68)

## Ruby on Rails

- `rails.skip` — 물려받은 확인을 이 컨트롤러가 껐나  (gates/rails.md:8)
- `rails.halt` — before_action 은 응답을 만들어야 멈춘다  (gates/rails.md:14)
- `rails.scope` — 누구의 것에서 찾나  (gates/rails.md:20)
- `rails.policy` — 정책을 부르는 줄이 있나  (gates/rails.md:26)
- `rails.mount` — 라우트에 붙인 관리 화면  (gates/rails.md:32)

## 서블릿 필터 · Spring MVC 인터셉터 · 전자정부 프레임워크 · Struts · JAX-RS

- `servlet.filter-pattern` — 필터의 주소 모양과 서블릿의 주소 모양이 다르다  (gates/servlet.md:8)
- `servlet.raw-uri` — getRequestURI 는 손질하지 않은 주소다  (gates/servlet.md:14)
- `servlet.no-return` — 로그인 화면으로 보내고도 계속 실행한다  (gates/servlet.md:20)
- `servlet.interceptor-path` — 인터셉터가 이 주소에 걸리나  (gates/servlet.md:26)
- `servlet.interceptor-annotation` — 표시가 있는 메서드만 검사한다  (gates/servlet.md:32)
- `servlet.custom-mark` — 직접 만든 표시는 읽는 코드가 있어야 일한다  (gates/servlet.md:38)
- `servlet.login-param` — 로그인 정보를 인자로 받는 것은 확인이 아니다  (gates/servlet.md:44)
- `servlet.security-constraint` — web.xml 의 메서드 목록  (gates/servlet.md:50)
- `servlet.struts` — 자기 interceptor-ref 를 적은 액션은 기본 묶음을 잃는다  (gates/servlet.md:56)
- `servlet.jsp-direct` — WEB-INF 밖의 JSP 는 바로 열린다  (gates/servlet.md:62)
- `servlet.egov` — 전자정부 프레임워크의 권한은 DB 에 있을 수 있다  (gates/servlet.md:68)
- `servlet.jaxrs` — JAX-RS 의 애너테이션과 필터  (gates/servlet.md:74)

## Shiro · Sa-Token

- `shiro.first-match` — 먼저 넣은 줄이 이긴다  (gates/shiro.md:8)
- `shiro.no-rest` — 안 적은 주소는 열려 있다  (gates/shiro.md:14)
- `shiro.version` — 옛 버전은 주소 모양으로 지나간다  (gates/shiro.md:20)
- `shiro.annotation` — 애너테이션을 켜는 설정  (gates/shiro.md:26)
- `shiro.remember` — user 는 "로그인 유지" 만으로도 통과한다  (gates/shiro.md:33)
- `shiro.sa-router` — SaRouter 의 예외  (gates/shiro.md:39)

## Spring Cloud Gateway · Zuul

- `spring-gateway.route-filter` — 인증 필터가 이 라우트에도 붙어 있나  (gates/spring-gateway.md:8)
- `spring-gateway.other-route` — 같은 서비스로 가는 다른 길  (gates/spring-gateway.md:14)
- `spring-gateway.whitelist` — 필터의 예외 목록이 넓다  (gates/spring-gateway.md:20)
- `spring-gateway.no-stop` — 401 을 정하고도 계속 보낸다  (gates/spring-gateway.md:26)
- `spring-gateway.discovery` — 등록된 서비스가 저절로 열린다  (gates/spring-gateway.md:32)
- `spring-gateway.identity-header` — 뒤의 서비스가 헤더로 사용자를 안다  (gates/spring-gateway.md:38)
- `spring-gateway.actuator` — 게이트웨이 관리 주소  (gates/spring-gateway.md:44)

## Spring Security

- `spring-security.first-match` — 경로 규칙은 위에서부터 처음 맞는 하나만 쓴다  (gates/spring-security.md:8)
- `spring-security.http-method` — 메서드를 적은 규칙은 그 메서드에만 걸린다  (gates/spring-security.md:14)
- `spring-security.pattern` — 규칙의 모양과 실제 주소가 어긋난다  (gates/spring-security.md:20)
- `spring-security.two-paths` — 주소를 여러 개 적은 메서드는 주소마다 규칙이 다르다  (gates/spring-security.md:26)
- `spring-security.no-rule` — 어느 규칙에도 안 맞는 주소의 처리가 방식마다 다르다  (gates/spring-security.md:32)
- `spring-security.ignoring` — ignoring 은 로그인 확인까지 통째로 건너뛴다  (gates/spring-security.md:38)
- `spring-security.multi-chain` — 체인이 여러 개면 하나만 고른다  (gates/spring-security.md:44)
- `spring-security.method-off` — 애너테이션을 켜지 않으면 장식일 뿐이다  (gates/spring-security.md:50)
- `spring-security.method-option` — 켜긴 했는데 그 애너테이션은 안 켰다  (gates/spring-security.md:57)
- `spring-security.method-proxy` — 같은 클래스 안에서 부르면 검사하지 않는다  (gates/spring-security.md:63)
- `spring-security.anonymous` — 로그인 안 한 사람도 인증 객체를 가진다  (gates/spring-security.md:69)
- `spring-security.filter-skip` — 토큰 필터를 건너뛴 요청은 누가 막나  (gates/spring-security.md:75)
- `spring-security.context-path` — 규칙에 적는 주소에는 앞부분(context path)이 빠진다  (gates/spring-security.md:81)
- `spring-security.regex` — 정규식 규칙은 물음표 뒤까지 본다  (gates/spring-security.md:87)
