# 보안 설정 (CSRF · CORS · TLS · 디버그 · 비밀값)
> 분류: CONFIG, LOG · CWE: 16, 295, 352, 489, 532, 798, 942 · 요약: 코드 한 줄의 설정이 보호 전체를 끈다. 값 추적이 없어 건수가 많고, 실제 영향은 배포 맥락에 달렸다.
> 방어 아님: 주석·문서로만 적은 주의; 개발 모드에서만이라는 가정(그 분기를 무엇이 정하는지 본다); 기본값이 안전하다는 가정(기본값을 실제로 확인)
> 방어: 코드에서 켠 것이 확인되는 검증(TLS·CSRF·출처 전체 일치); 비밀값을 환경·비밀 저장소에서 읽고 없으면 시작을 멈춤

## config.csrf — 상태 변경 요청에 CSRF 방어가 없다
> 키워드: CSRF, csrf_exempt, 토큰, SameSite, nonce, check_ajax_referer, GET 으로 상태 변경, CORS 와 쿠키 · CWE: 352 · 규칙: py-csrf-exempt, java-csrf-disable, sg-php-config-, js-csurf-missing · 신호: verifycsrf, checkcsrf, validatecsrftoken, verifynonce, checkreferer, checkorigin
- **이슈**: 쿠키로 인증하는 서비스에서 상태를 바꾸는 요청이 토큰·출처 확인 없이 처리된다. 방어를 일부 경로에서 껐거나, GET 으로 상태를 바꾼다.
- **정적 탐지**: 가능한 편. 방어 해제 표기, GET 진입점의 쓰기 동작. 전역 미들웨어 적용 여부는 설정을 따라가야 한다.
- **볼 것**: 인증 수단이 쿠키인가 헤더 토큰인가(헤더 토큰만 쓰면 CSRF 대상이 아니다). 해제된 경로가 하는 일. 토큰 검증이 값이 **없을 때** 통과하는지. `SameSite` 설정과 하위 도메인.
- **AI 지시**: "이 진입점의 인증이 브라우저가 자동으로 보내는 자격(쿠키, Basic 인증)에 의존하는지 판정하라. 그렇다면 요청 위조를 막는 수단(토큰, Origin/Referer 확인, SameSite)을 찾고, 토큰이 비어 있거나 헤더가 없을 때 검증이 통과하는지 확인하라."
- **오탐 구분**: `Authorization` 헤더 토큰만으로 인증하는 API, 웹훅 수신(자체 서명 검증)에는 CSRF 방어가 필요 없다.
- **사례**: WordPress 플러그인의 nonce 누락 다수.

## config.cors — 출처 검사가 느슨하다
> 키워드: CORS, Access-Control-Allow-Origin, 반사, credentials, null origin, 와일드카드, 정규식 출처, 하위 도메인 · CWE: 942, 346 · 규칙: js-cors-reflect, py-cors-wildcard, java-cors-allow-all, go-cors- · 신호: isallowedorigin, checkorigin, validateorigin, originallowed, corsorigin
- **이슈**: 요청의 `Origin` 을 그대로 되돌려 주면서 자격 증명을 허용한다. 출처 허용 검사가 접미어·부분 일치·앵커 없는 정규식이다. `null` 출처를 허용한다.
- **정적 탐지**: 가능한 편(반사, 와일드카드+자격 증명). 허용 함수의 논리는 불가.
- **볼 것**: `Allow-Credentials` 와의 조합, 허용 검사의 비교 방식, 인증이 쿠키인지. 내부망 전용 서비스의 경우 브라우저를 통한 접근 경로.
- **AI 지시**: "응답의 `Access-Control-Allow-Origin` 값이 어떻게 정해지는지 따라가라. 요청 출처를 검사한다면 `https://<허용 도메인>.evil.com`, `https://evil<허용 도메인>`, `null`, `http://` 변형이 통과하는지 확인하고, 자격 증명 허용과 함께 쓰이는지 답하라."
- **오탐 구분**: 자격 증명 없이 공개 데이터만 주는 API 의 `*` 는 정상.
- **사례**: 출처 반사 + 자격 증명 유형 다수.

## config.tls-verify — 인증서·호스트 검증을 끈다
> 키워드: verify=False, InsecureSkipVerify, rejectUnauthorized, TrustManager, HostnameVerifier, CURLOPT_SSL_VERIFYPEER, 자체 서명 · CWE: 295, 297 · 규칙: py-requests-noverify, go-tls-skip-verify, js-tls-reject-off, java-trust-all, php-curl-noverify · 신호: verifyhostname
- **이슈**: TLS 인증서나 호스트 이름 검증을 꺼 중간자 공격에 노출된다. 개발용 설정이 운영 경로에 남는다.
- **정적 탐지**: 가능. 검증 해제 옵션·모두 신뢰하는 구현.
- **볼 것**: 해제가 조건부(개발 플래그)인지 무조건인지, 그 연결로 보내는 것(자격 증명, 업데이트 파일), 플래그의 기본값.
- **AI 지시**: "검증을 끄는 설정이 어떤 조건에서 적용되는지와 그 조건의 기본값을 밝혀라. 이 연결로 전송되는 민감 정보와, 응답을 신뢰해 실행·저장하는 동작(업데이트 설치, 설정 적용)이 있는지 답하라."
- **오탐 구분**: 테스트 코드, 사용자가 명시적으로 켜야 하는 옵션(기본 꺼짐)은 등급을 낮춘다.
- **사례**: 자동 업데이트·웹훅 클라이언트의 검증 해제 다수.

## config.secrets — 비밀값이 코드·로그·응답에 있다
> 키워드: 하드코딩, API 키, 비밀번호, 기본 자격 증명, 로그에 토큰, 오류 응답, 디버그 출력, .env · CWE: 798, 532, 209, 312 · 분류: CONFIG, LOG · 규칙: java-hardcoded-compare, python-log-sensitive, js-hardcoded-secret, java-log-cred · 신호: defaultpassword
- **이슈**: 저장소에 실제 자격 증명이 있다. 기본 비밀번호·서명 키가 바뀌지 않으면 그대로 쓰인다. 로그·오류 응답·디버그 화면에 토큰·비밀번호가 찍힌다.
- **정적 탐지**: 가능한 편(리터럴 비밀값, 민감 이름 변수의 로그 출력). 자리표시자·예제 값과 실제 값의 구분은 불완전.
- **볼 것**: 값이 실제 자격 증명인지 예제인지, 미설정 시 기본값으로 동작하는지(fail-open), 로그 수준과 로그를 볼 수 있는 사람, 객체 전체를 로그로 찍는 곳(`toString`, 요청 덤프).
- **AI 지시**: "이 값이 실제 자격 증명인지 자리표시자인지 형태와 사용처로 판단하라. 서명·암호화 키라면 환경 설정이 없을 때 이 기본값으로 동작하는지 확인하라. 로그 출력이라면 그 객체에 포함되는 필드를 나열해 비밀번호·토큰·세션 값이 있는지 답하라."
- **오탐 구분**: 테스트 픽스처, 문서 예제, 공개 키·식별자(클라이언트 id)는 제외.
- **사례**: 기본 JWT 서명 키 사용 유형 다수.

## config.debug-exposure — 개발·관리 기능이 열려 있다
> 키워드: debug=True, actuator, 스택 트레이스, 관리 콘솔, 프로파일러, GraphQL introspection, 디렉터리 목록, 0.0.0.0 바인딩 · CWE: 489, 215, 749 · 규칙: py-flask-debug, java-actuator-expose, js-express-errorhandler, go-pprof-
- **이슈**: 디버그 모드·관리 엔드포인트·프로파일러가 운영에서 켜져 있거나 인증 없이 노출된다.
- **정적 탐지**: 가능(설정 값·등록 호출). 운영에서 실제로 켜지는지는 배포 설정.
- **볼 것**: 플래그의 기본값과 운영 설정 파일, 바인딩 주소, 엔드포인트 앞의 인증, 디버그 기능이 주는 능력(코드 실행 콘솔인가 정보 노출인가).
- **AI 지시**: "이 디버그·관리 기능이 켜지는 조건과 기본값을 찾고, 켜졌을 때 접근에 필요한 인증과 얻을 수 있는 능력을 답하라. 운영 설정 파일(배포 매니페스트, 컨테이너 설정)에서 이 값이 어떻게 지정되는지 확인하라."
- **오탐 구분**: 로컬 전용 바인딩 + 기본 꺼짐이면 제외.
- **사례**: 디버그 콘솔을 통한 코드 실행 다수.
