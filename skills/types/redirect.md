# 리다이렉트 · 응답 헤더 조작
> 분류: REDIRECT, HEADER · CWE: 601, 113, 644 · 요약: 외부 값이 이동 대상 URL 이나 응답 헤더가 된다. 리다이렉트 권고는 거의 전부 "로컬 URL 인지 검사하는 함수의 우회" 다.
> 방어 아님: `/` 로 시작하는지만 확인(`//evil`, `/\evil` 통과); 호스트 문자열 포함·접미어 검사; 스킴 차단 목록; URL 디코딩 전 검사; 줄바꿈을 지우지 않은 헤더 값
> 방어: 파싱한 뒤 호스트를 허용 목록과 **전체 일치**; 경로만 받고 `//`·역슬래시·제어문자 거절; 서버가 가진 목적지 표에서 고름

## redirect.open — 이동 대상을 외부가 정한다
> 키워드: redirect, Location, next, returnUrl, return_to, 로그인 후 이동, sendRedirect, header Location, router.push · 규칙: java-redirect, py-redirect, php-header-location, go-header-location, js-res-redirect, sg-php-redirect- · 신호: safenext
- **이슈**: `next`·`returnUrl` 같은 값으로 외부 사이트로 보낸다. 피싱과, OAuth·SSO 흐름에서는 토큰 탈취로 이어진다.
- **정적 탐지**: 가능. 외부 값에서 리다이렉트 호출·`Location` 헤더까지의 흐름. 서버가 라우트 이름으로 만든 URL(`url_for`, `reverse`)은 제외.
- **볼 것**: 값 전체가 URL 이 되는지 경로만 되는지. 검사 함수 유무. 클라이언트 코드의 이동(`location.href = 값`)도 해당. 리다이렉트 체인에 인증 코드·토큰이 실리는지.
- **AI 지시**: "이동 대상 값의 출처와, 이동 전 적용되는 검사를 찾아라. 검사가 없다면 절대 URL 이 그대로 쓰이는지 확인하고, 이 리다이렉트가 인증 흐름의 일부라면 이동 시 URL 에 토큰·코드가 붙는지 답하라."
- **오탐 구분**: 대상이 서버 설정값·고정 경로거나 경로 앞에 자기 출처를 강제로 붙이면 제외.
- **사례**: Central Dogma CVE-2025-11222.

## redirect.local-check — "로컬 URL 인가" 검사의 우회
> 키워드: 로컬 URL 검사, //, /\, 백슬래시, 스킴 상대, 탭, 개행, startsWith('/'), 호스트 비교, sanitizeLocalUrl, isLocalUrl, 제어 문자 · CWE: 601, 20, 184 · 규칙: redirect-weak-prefix · 신호: sanitizelocalurl, islocalurl, issafeurl, issaferedirect, validateredirect, isrelativeurl, isinternalurl, isvalidreturnurl, checkredirect
- **이슈**: `/` 로 시작하면 로컬이라고 판단하지만 `//evil.com`, `/\evil.com`, `/%09/evil.com`, `/\t/evil.com` 은 브라우저에서 외부로 간다. 호스트를 비교하지만 `evil.com#@host`, `host.evil.com`, 사용자 정보 표기로 우회한다. 디코딩 전에 검사하고 디코딩 후에 쓴다.
- **정적 탐지**: 부분만. `startsWith("/")` 만 있는 형태는 잡는다(`redirect-weak-prefix`). 자체 검사 함수의 논리는 불가.
- **볼 것**: 두 번째 문자가 `/`·`\` 인 경우 처리, 제어 문자(탭·개행)를 브라우저가 무시한다는 점, 검사 전 디코딩 횟수, 호스트 비교가 파싱된 값 기준인지, 스킴 허용 목록(`javascript:`, `data:`).
- **AI 지시**: "이 검사 함수에 다음 값을 넣었을 때 통과 여부를 줄 단위로 따라가라: `//evil.com`, `/\\evil.com`, `/\\/evil.com`, `/%2f%2fevil.com`, `/\\t/evil.com`, `\\\\evil.com`, `https:evil.com`, `http://<허용 호스트>@evil.com`, `http://<허용 호스트>.evil.com`, `javascript:alert(1)`, 그리고 `//evil.com` 과 `https://evil.com` 앞에 공백·탭·개행·제어 문자(`\x01`~`\x1f`)를 하나 붙인 값. 검사 뒤에 값을 다듬거나(`strip`) 기준 URL 과 합치는(`urljoin`, `new URL(x, base)`) 단계가 있으면 그 단계가 앞의 문자를 지워 `//evil.com` 을 되살리는지 본다. 통과하는 값이 브라우저에서 어디로 이동하는지 답하라."
- **오탐 구분**: 검사 결과를 서버가 자기 출처에 **문자열로 이어 붙여** 절대 URL 로 만들어 보내면 대부분의 변형이 무력화된다. URL 합치기 함수(`urljoin` 류)로 합치는 것은 해당하지 않는다 — `//host` 나 스킴이 있는 값은 기준을 덮어쓴다.
- **사례**: TYPO3 CVE-2025-59013 (`sanitizeLocalUrl`).

## redirect.header-injection — 값에 줄바꿈이 들어가 헤더가 갈라진다
> 키워드: CRLF, 헤더 주입, 응답 분할, Set-Cookie, Content-Disposition, 파일 이름, 메일 헤더, \r\n · CWE: 113, 93 · 분류: HEADER · 규칙: py-header-set, php-header, java-set-header, js-set-header, php-mail-header · 신호: encodeheader, sanitizeheader
- **이슈**: 외부 값이 헤더 값에 들어가 줄바꿈으로 새 헤더·본문을 만든다. 메일 헤더(`To`, `Subject`)·`Content-Disposition` 의 파일 이름도 같다.
- **정적 탐지**: 가능. 외부 값에서 헤더 설정 호출까지의 흐름. 최신 서버·프레임워크 다수가 줄바꿈을 거부하므로 실행 환경 확인이 필요하다.
- **볼 것**: 사용하는 서버·프레임워크 버전이 줄바꿈을 막는지, 값이 따옴표 문맥(`filename="…"`)을 빠져나올 수 있는지, 메일 발송 함수의 추가 헤더 인자.
- **AI 지시**: "헤더 값에 들어가는 외부 값을 찾고, 사용 중인 프레임워크·서버가 헤더 값의 CR/LF 를 거부하는지 근거와 함께 답하라. 거부하지 않는다면 `\\r\\nSet-Cookie: …` 를 넣었을 때의 응답을, 파일 이름 문맥이라면 `\"` 로 빠져나왔을 때의 결과를 제시하라."
- **오탐 구분**: 헤더 설정 API 가 줄바꿈 시 예외를 던지는 버전이면 주입은 불가(서비스 거부 여부만 확인).
- **사례**: 다운로드 파일 이름·언어 쿠키를 통한 헤더 주입 다수.

## redirect.host-header — 요청의 Host 로 URL 을 만든다
> 키워드: Host 헤더, X-Forwarded-Host, 절대 URL 생성, 비밀번호 재설정 링크, 캐시 오염, base URL · CWE: 644, 601, 20
- **이슈**: 링크·리다이렉트·이메일 본문의 절대 URL 을 요청의 `Host`·`X-Forwarded-Host` 로 만든다. 재설정 링크가 공격자 도메인을 가리키거나 캐시에 오염된 링크가 남는다.
- **정적 탐지**: 가능한 편. Host 계열 헤더 값이 URL 조립·메일 본문으로 가는 흐름.
- **볼 것**: 기준 URL 이 설정값인지 요청 값인지, 허용 호스트 목록, 프록시 헤더 신뢰 설정, 그 URL 이 메일·캐시되는 응답에 들어가는지.
- **AI 지시**: "절대 URL 을 만드는 코드에서 호스트 부분의 출처를 추적하라. 요청 헤더에서 온다면 허용 호스트 검증이 있는지 확인하고, 그 URL 이 이메일·캐시 가능한 응답·리다이렉트에 쓰이는 곳을 나열하라."
- **오탐 구분**: 프레임워크가 허용 호스트 목록(`ALLOWED_HOSTS`, trusted hosts)을 강제하면 제외.
- **사례**: 재설정 링크 탈취 다수.
