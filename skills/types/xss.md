# XSS (출력 시 스크립트 주입)
> 분류: XSS, TEMPLATE · CWE: 79, 80, 83, 116 · 요약: 외부 값이 HTML·JS·URL 문맥에 그 문맥에 맞는 인코딩 없이 출력된다. "이스케이프했다" 와 "그 문맥에 맞게 이스케이프했다" 는 다르다.
> 방어 아님: HTML 이스케이프를 스크립트·속성(따옴표 없는)·URL·CSS 문맥에 씀; 태그 지우기(`strip_tags`)·`<script>` 만 지우기; `javascript:` 를 한 번만·대소문자 구분해 지우기; JSON 으로 만들어 `<script>` 안에 넣기(`</script>` 통과); 정화한 뒤 다시 조립·디코딩
> 방어: 그 **문맥**에 맞는 인코딩(본문·속성·JS 문자열·URL 각각); 템플릿 자동 이스케이프가 켜져 있고 `raw`·`safe` 를 안 씀; `textContent`; 검증된 정화기(허용 태그·속성 목록)를 마지막에 적용; URL 은 스킴 허용 목록

## xss.raw-output — 인코딩 없이 HTML 에 넣는다
> 키워드: innerHTML, echo, raw, safe, v-html, dangerouslySetInnerHTML, html_safe, 자동 이스케이프 끔, document.write · 규칙: html-build-response, php-echo, js-innerhtml, jinja-safe, go-write-w, js-res-send
- **이슈**: 요청·저장된 값이 HTML 로 그대로 출력된다.
- **정적 탐지**: 가능. 외부 입력에서 출력 지점까지의 흐름, 템플릿의 이스케이프 해제 표기.
- **볼 것**: 템플릿 엔진의 자동 이스케이프 설정과 해제 지점(`|raw`, `|safe`, `{!! !!}`, `<%- %>`). 서버가 조립한 HTML 문자열 안의 값. 저장형이면 값을 쓰는 사람과 보는 사람의 권한 차이.
- **AI 지시**: "출력되는 값의 출처와, 출력 지점에서 적용되는 인코딩을 확인하라. 이스케이프가 해제된 표기라면 그 값이 만들어지는 과정에서 인코딩된 적이 있는지 거슬러 올라가라. 저장형이라면 값을 저장할 수 있는 사용자 등급과 그 화면을 보는 사용자 등급을 적어라."
- **오탐 구분**: 응답이 `application/json` 등 HTML 로 해석되지 않는 유형이면 제외. 값이 서버 상수·숫자면 제외. 관리자가 쓰고 관리자만 보는 값은 등급을 낮춘다.
- **사례**: silverstripe/versioned CVE-2026-55779 (복원 메시지에 제목이 그대로).

## xss.wrong-context — 문맥에 맞지 않는 인코딩
> 키워드: 속성 값, href, src, javascript:, 이벤트 핸들러, script 블록, JSON 삽입, style, URL 문맥, htmlspecialchars · CWE: 79, 83, 116 · 규칙: php-url-attr-escaped, js-href-user, tpl-script-var · 신호: escapehtml, escapeattr, htmlencode, encodeforhtml, sanitizeurl, safeurl
- **이슈**: HTML 본문용 이스케이프를 다른 문맥에 쓴다. `href`/`src` 에서는 `javascript:` 가 그대로 통과하고, 따옴표 없는 속성에서는 공백으로 빠져나오며, `<script>` 안에서는 HTML 이스케이프가 의미가 없다.
- **정적 탐지**: 부분만. URL 속성에 HTML 이스케이프만 적용한 형태, 스크립트 블록 안의 템플릿 변수는 잡는다. 따옴표 유무·문맥 전환은 템플릿 파싱이 필요.
- **볼 것**: 값이 놓이는 정확한 위치(본문/따옴표 있는 속성/따옴표 없는 속성/URL 속성/스크립트/스타일). URL 속성이면 스킴 허용 목록(`http`, `https`, `mailto`). 스크립트 안이면 JSON 직렬화 + `</script>` 처리.
- **AI 지시**: "값이 출력되는 문맥을 다음 중에서 판정하라: HTML 본문, 따옴표 있는 속성, 따옴표 없는 속성, URL 속성(href/src/action), 이벤트 핸들러, script 블록, style. 적용된 인코딩이 그 문맥에서 충분한지 판단하고, `javascript:alert(1)`, `\" onmouseover=…`, `</script><script>…` 중 통과하는 입력을 제시하라."
- **오탐 구분**: URL 속성 값이 서버가 만든 경로(`/path?id=` + 인코딩된 값)면 스킴을 바꿀 수 없다.
- **사례**: Mediawiki EmbedVideo CVE-2026-57440 (iframe `src`), Kestra CVE-2026-55839 (마크다운 링크 속성).

## xss.sanitizer-bypass — HTML 살균기가 통과시킨다
> 키워드: sanitizer, DOMPurify, bleach, 허용 태그, 화이트리스트, mXSS, 파서 차이, raw text 요소, SVG, MathML, 주석, 재직렬화 · CWE: 79, 184, 436 · 신호: sanitizehtml, cleanhtml, striptags, filterhtml, allowedtags, safelist, isallowedtag
- **이슈**: 살균기가 파싱한 구조와 브라우저가 파싱하는 구조가 다르다(네임스페이스 전환, `<noscript>`·`<textarea>`·`<title>` 같은 원문 요소, 주석, 살균 후 재직렬화에서의 변형). 허용 속성·스킴 목록에 위험한 것이 남아 있다. 정규식으로 태그를 지운다.
- **정적 탐지**: 불가. 살균기 호출이 있으면 분석기는 살균된 것으로 본다(미탐 지점). `find_validators.py` 로 자체 살균기를 찾는다.
- **볼 것**: 자체 구현인가 검증된 라이브러리인가(버전 포함). 허용 태그·속성·스킴 설정. 살균 **후** 문자열 조작(치환, 자르기, 다른 HTML 에 끼워 넣기)이 있는지. 사용자 정의 태그 설정이 원문 요소 취급을 바꾸는지.
- **AI 지시**: "이 살균기의 허용 태그·속성·URL 스킴 설정을 나열하고, 살균 결과가 이후 변형 없이 출력되는지 확인하라. 다음 입력 각각의 결과를 추적하라: `<svg><style><img src=x onerror=…>`, `<math><mtext><table><mglyph><style><img …>`, `<noscript><p title=\"</noscript><img …>\">`, `<a href=\"java&#x09;script:…\">`. 정규식 기반이라면 중첩·대소문자·불완전 태그로 우회되는지 답하라."
- **오탐 구분**: 유지보수되는 최신 살균 라이브러리를 기본 설정으로 쓰고 결과를 그대로 출력하면 대체로 안전.
- **사례**: jsoup CVE-2026-71497 (사용자 정의 원문 요소로 마크업 노출).

## xss.dom — 브라우저 쪽에서 값이 실행된다
> 키워드: DOM XSS, location.hash, postMessage, innerHTML, eval, URL 매개변수, 클라이언트 라우팅, jQuery html, 템플릿 리터럴 · CWE: 79 · 규칙: js-innerhtml, js-dom-, js-postmessage-origin
- **이슈**: 주소(`location`), `postMessage`, 저장소에서 읽은 값이 클라이언트 코드에서 HTML·스크립트로 들어간다. 서버 응답에는 흔적이 없다.
- **정적 탐지**: 가능한 편. 클라이언트 출처에서 DOM sink 까지의 흐름. 프레임워크 내부를 거치면 끊긴다.
- **볼 것**: `postMessage` 수신 시 출처 확인. 마크다운·리치 텍스트 렌더러의 HTML 허용 설정. `href` 에 주소에서 온 값을 넣는 클라이언트 라우팅·리다이렉트.
- **AI 지시**: "클라이언트 코드에서 주소·메시지·저장소 값을 읽는 지점과, 그 값이 닿는 DOM 조작(`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `setAttribute('href'…)`, `location =`)을 연결하라. 메시지 수신기라면 `event.origin` 확인이 있는지 답하라."
- **오탐 구분**: 프레임워크의 기본 바인딩(React 중괄호, Vue 이중 중괄호)으로 넣으면 텍스트로 처리된다.
- **사례**: Central Dogma CVE-2025-11222 (로그인 후 이동 URL), Vaadin CVE-2025-15022.

## xss.file-content — 올린 파일·첨부가 같은 출처에서 열린다
> 키워드: 첨부, SVG 업로드, Content-Type, sniffing, Content-Disposition, inline, 미리보기, blob URL · CWE: 79, 434, 430
- **이슈**: 사용자가 올린 HTML·SVG·XML 이 서비스와 같은 출처에서 그대로 열려 스크립트가 실행된다. 클라이언트가 보낸 MIME 을 그대로 응답에 쓴다.
- **정적 탐지**: 부분만. 응답 유형을 외부 값으로 정하는 것, 첨부를 `inline` 으로 내려주는 것.
- **볼 것**: 내려줄 때의 `Content-Type` 출처와 `Content-Disposition`, `X-Content-Type-Options: nosniff`, 별도 도메인·샌드박스(`CSP sandbox`) 사용. 미리보기 기능이 MIME 허용 목록을 쓰는지.
- **AI 지시**: "업로드된 파일이 응답으로 나갈 때 `Content-Type` 과 `Content-Disposition` 이 어떻게 정해지는지 따라가라. `text/html`, `image/svg+xml` 로 올린 파일이 서비스 출처에서 인라인으로 열리는지, 클라이언트 쪽 미리보기 코드가 MIME 을 제한하는지 답하라."
- **오탐 구분**: 항상 `attachment` 로 내려주거나 쿠키가 없는 별도 도메인에서 제공하면 제외.
- **사례**: PrivateBin CVE-2026-55696 (첨부 미리보기).
