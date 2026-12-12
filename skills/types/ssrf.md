# SSRF (서버가 대신 보내는 요청)
> 분류: SSRF, REQ_PATH · CWE: 918 · 요약: 외부 값이 요청 대상(URL·호스트·경로)을 정한다. 요즘 권고의 대부분은 "차단이 없다" 가 아니라 "차단을 우회했다" 다.

## ssrf.no-guard — 대상 URL 을 외부 값이 그대로 정한다
> 키워드: fetch, http.Get, requests.get, curl, file_get_contents, webhook, 미리보기, 가져오기, import url · 규칙: go-http-get, py-requests, java-url-open, js-fetch, php-curl, php-fgc-url, go-net-dial, java-socket-addr
- **이슈**: 요청·저장된 값이 URL 전체나 호스트가 되어 서버가 내부망·메타데이터 주소로 요청한다.
- **정적 탐지**: 가능. 외부 입력에서 HTTP 클라이언트 인자까지의 흐름으로 잡는다.
- **볼 것**: URL 의 어느 부분을 외부가 정하는가(전체·호스트·경로·쿼리). 응답이 요청자에게 돌아가는가(전체 SSRF) 아닌가(블라인드). 스킴 제한(`file://`, `gopher://`).
- **AI 지시**: "외부 값이 요청 URL 의 어느 구성요소를 정하는지 밝히고, 요청 전에 호스트·스킴을 제한하는 코드가 있는지 찾아라. 없다면 `http://169.254.169.254/` 와 `http://localhost:<관리 포트>/` 가 그대로 요청되는지 경로를 따라 확인하라."
- **오탐 구분**: 호스트가 설정값·상수로 고정되고 외부 값은 경로 일부만이면 SSRF 가 아니라 `ssrf.path-injection` 을 본다. 관리자만 설정하는 URL(웹훅 주소 등)은 위협 모델에 따라 낮은 등급.
- **사례**: oras-go CVE-2026-85732 (응답의 Link 헤더 URL 을 검증 없이 따라감).

## ssrf.ip-encoding — IP 표기 변형으로 차단 목록 우회
> 키워드: IPv6, 6to4, NAT64, Teredo, IPv4-mapped, ::ffff, 10진수 IP, 8진수, 16진수, 0.0.0.0, 사설 대역, isPrivate, loopback · 신호: checkip, isprivate, isblockedip, isinternal, isloopback, islocalip, isprivateip, validateip, ipallowed, isreserved
- **이슈**: 사설·루프백 대역을 막는 함수가 같은 주소의 다른 표기를 모른다: IPv4-mapped IPv6(`::ffff:127.0.0.1`), 6to4(`2002:7f00:1::`), NAT64(`64:ff9b::7f00:1`), Teredo, 10진수(`2130706433`), 8진수(`0177.0.0.1`), 짧은 표기(`127.1`), `0.0.0.0`, `[::]`.
- **정적 탐지**: 불가. 차단 함수가 있다는 것까지만 안다. `find_validators.py` 가 이 함수들을 찾는다.
- **볼 것**: 차단 대역 목록에 IPv6 항목과 변환 대역(`::ffff:0:0/96`, `2002::/16`, `64:ff9b::/96`, `2001::/32`)이 있는지. 문자열이 아니라 **파싱된 IP** 로 비교하는지. IPv6 안에 든 IPv4 를 꺼내 다시 검사하는지. 링크 로컬(`169.254/16`, `fe80::/10`), 유니크 로컬(`fc00::/7`), CGNAT(`100.64/10`).
- **AI 지시**: "이 함수에 다음 주소를 각각 넣었을 때 차단되는지 코드로 따라가라: `127.0.0.1`, `127.1`, `0.0.0.0`, `2130706433`, `0x7f000001`, `0177.0.0.1`, `::1`, `::ffff:127.0.0.1`, `::ffff:7f00:1`, `2002:7f00:1::`, `64:ff9b::7f00:1`, `2001:0:…`(Teredo), `169.254.169.254`, `fd00::1`, `100.64.0.1`. 통과하는 것이 있으면 어느 줄에서 빠지는지 답하라."
- **오탐 구분**: 표준 라이브러리의 분류 함수(`ip.IsPrivate()`, `ipaddress.is_private`)를 쓰더라도 변환 주소를 풀어 주지 않는 언어가 많다 — 라이브러리 사용만으로 안전하다고 보지 말 것.
- **사례**: Dozzle CVE-2026-73087, Cloudreve CVE-2026-79913.

## ssrf.dns-rebinding — 검사한 주소와 접속한 주소가 다르다
> 키워드: DNS rebinding, 재해석, TOCTOU, resolve, lookup, 검사 후 접속, 리다이렉트 추적, follow redirect · CWE: 918, 367 · 신호: resolvehost, lookuphost, checkhost, validatehost, safedial, getremotecontents
- **이슈**: 호스트 이름을 한 번 풀어 검사하고, 요청할 때 다시 푼다. 그 사이 DNS 응답이 내부 주소로 바뀐다. 또는 첫 요청은 통과시키고 3xx 리다이렉트를 따라가며 검사를 다시 하지 않는다.
- **정적 탐지**: 부분만. "주소 검사 후 호스트 이름으로 요청" 과 "리다이렉트 추적 켜짐" 은 구문으로 볼 수 있다.
- **볼 것**: 검사에 쓴 IP 로 직접 접속하는지(소켓 다이얼 단계에서 검사하는지), HTTP 클라이언트의 리다이렉트 설정과 리다이렉트마다 검사가 다시 도는지, 여러 A 레코드 중 일부만 검사하는지.
- **AI 지시**: "호스트 이름이 IP 로 풀리는 횟수와 위치를 모두 찾아라. 검사에 쓰인 IP 와 실제 연결에 쓰이는 IP 가 같은 조회 결과인지 확인하라. 리다이렉트를 따라가는 설정인지, 그렇다면 리다이렉트된 URL 에 같은 검사가 다시 적용되는지 답하라."
- **오탐 구분**: 연결 직전 콜백(dial control, 커스텀 resolver)에서 IP 를 검사하면 재해석 문제가 없다.
- **사례**: elFinder CVE-2026-81889 (DNS rebinding), Smarty CVE-2026-62993 (리다이렉트로 신뢰 URI 검사 우회).

## ssrf.url-parse-diff — URL 을 검사하는 쪽과 보내는 쪽이 다르게 읽는다
> 키워드: URL 파싱, userinfo, @, 백슬래시, #, 호스트 추출, 파서 차이, 비정규 호스트, 끝의 점, 대문자 · CWE: 918, 436 · 신호: extracthost, hostmatches, domainmatches, isallowedhost, isallowedurl, istrustedurl, sanitizeurl, validateurl
- **이슈**: 검사 코드는 `http://allowed.com@evil.com/` 의 호스트를 `allowed.com` 으로 읽고 HTTP 클라이언트는 `evil.com` 으로 읽는다. `\`, `#`, 끝의 점, 대소문자, IDN, 공백·탭도 같은 차이를 만든다.
- **정적 탐지**: 불가(검사에 문자열 함수를 쓰는 것은 볼 수 있다: `indexOf`, `split('/')[2]`, 정규식으로 호스트 추출).
- **볼 것**: 호스트를 문자열 연산으로 뽑는지, 표준 URL 파서로 뽑는지. 검사와 요청이 같은 파싱 결과를 쓰는지. 호스트 비교 전 소문자화·끝의 점 제거·IDN 변환.
- **AI 지시**: "다음 URL 각각에 대해 검사 코드가 뽑는 호스트와 HTTP 클라이언트가 실제 접속하는 호스트를 비교하라: `http://a.com@b.com/`, `http://b.com#@a.com/`, `http://b.com\@a.com/`, `http://a.com.b.com/`, `http://A.COM./`, `http://a.com:80@b.com/`, `//b.com`. 두 결과가 다른 경우를 보고하라."
- **오탐 구분**: 파싱한 URL 객체를 그대로 클라이언트에 넘기고 그 객체의 host 를 검사했다면 차이가 생기지 않는다.
- **사례**: Guzzle CVE-2026-69246 (비정규 호스트로 호스트 기반 검사 우회).

## ssrf.path-injection — 호스트는 고정인데 경로·쿼리를 외부가 정한다
> 키워드: 내부 API, 경로 주입, ../, 쿼리 주입, 서비스 간 호출, 프록시 · CWE: 918, 22 · 분류: REQ_PATH
- **이슈**: 내부 서비스 URL 에 외부 값을 이어 붙여, `../admin` 이나 `?role=admin&` 으로 다른 내부 API 를 호출하게 한다.
- **정적 탐지**: 가능. 외부 값이 URL 경로·쿼리 문자열에 인코딩 없이 연결되는 흐름.
- **볼 것**: 연결 전 `encodeURIComponent`/`url.PathEscape` 여부, 경로 세그먼트에 `/`·`..`·`?`·`#` 가 들어갈 수 있는지, 내부 API 가 호출자를 신뢰하는지.
- **AI 지시**: "외부 값이 들어가는 URL 조립 지점에서 인코딩이 적용되는지 확인하고, 값에 `../`, `?`, `#`, `%2f` 를 넣었을 때 최종 요청 경로가 어떻게 되는지 적어라. 그 경로로 도달 가능한 내부 API 중 인증 없이 민감한 동작을 하는 것이 있는지 찾아라."
- **오탐 구분**: 값이 숫자·UUID 로 검증된 뒤 쓰이면 제외.
- **사례**: 서비스 간 호출에서의 경로 조작 다수.
