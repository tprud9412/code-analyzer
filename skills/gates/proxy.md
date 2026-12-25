# nginx · Apache 앞단
> 확장자: .conf, .nginx, .tmpl, .template, .vhost, .htaccess, .yml, .yaml
> 신호: proxy_pass, auth_request, auth_basic, fastcgi_pass, ProxyPass, <Location, <Directory, RewriteRule, Require all, .htaccess
> 층: 2
> 문: proxy_pass, auth_request, auth_basic, fastcgi_pass, uwsgi_pass, ProxyPass, <Location, <Directory, Require all, RewriteRule, deny all, reverse_proxy, ports:
> 순서: server 블록 → location 하나 → 뒤의 앱

## proxy.location-pick — location 은 하나만 적용된다
> 신호: location /, location ~, location =, location ^~
- **확인**: 이 주소를 처리할 location 을 고른다: ① `=` 로 똑같은 것 ② 가장 긴 앞부분 일치. 그것이 `^~` 면 끝 ③ 아니면 정규식(`~`, `~*`)을 적힌 순서대로 보고 처음 맞는 것 ④ 정규식이 없으면 ②. 고른 블록의 줄 번호를 적는다.
- **뚫림**: 막는 설정은 `location /admin/` 에 있는데 `location ~ \.(do|json|php)$` 같은 정규식이 이 주소를 가져간다.
- **막힘**: 고른 블록(또는 물려받은 server 설정)에 `auth_request`·`auth_basic`·`deny` 가 있다.

## proxy.boundary — 앞부분 일치의 경계
> 신호: location /, location ~, location =, location ^~
- **확인**: `location /admin` 은 `/admin-old`·`/administrator` 도 포함한다. `location = /x` 는 `/x/` 를 포함하지 않는다. `location /admin/` 에 `proxy_pass` 가 있으면 `/admin` 은 `/admin/` 로 다시 보내므로 이것만으로는 우회가 아니다.
- **뚫림**: 앱은 받아 주는데 막는 블록에는 안 들어가는 모양이 있다. nginx 는 대소문자를 구분하지만 Express·ASP.NET·Windows 서버는 구분하지 않고(`/Admin/`), 톰캣은 `;` 뒤를 버린다(`/admin;x/`).
- **막힘**: 앱이 스스로 로그인을 확인한다. 나머지 주소를 받는 `location /` 도 막혀 있다.

## proxy.inherit — 안쪽 블록이 바깥 설정을 지운다
> 신호: proxy_set_header, auth_request off, auth_basic off, allow all, deny all, satisfy any
- **확인**: `auth_request`·`allow`·`deny` 는 안쪽 블록에 같은 것이 있으면 바깥 것을 대신한다. `proxy_set_header` 는 안쪽에 **하나라도** 있으면 바깥 것이 전부 빠진다.
- **뚫림**: 이 블록에 `auth_request off` 가 있다. 바깥에서 `proxy_set_header X-User ""` 로 지우던 것이 안쪽에 다른 `proxy_set_header` 가 있어 빠졌다. `satisfy any` 라 둘 중 하나만 맞아도 된다.
- **막힘**: 이 블록에 같은 지시가 없어 바깥 것을 그대로 물려받는다.

## proxy.raw-uri — 비교하는 주소와 넘기는 주소가 다르다
> 신호: $request_uri, if ($, rewrite ^, merge_slashes
- **확인**: `if ($request_uri ~ …)` 는 풀지 않은 원문을 본다. location 과 `$uri` 는 풀고 정리한 주소를 본다.
- **뚫림**: 막는 조건이 `$request_uri` 뿐이다. `//admin`, `/%61dmin`, `/./admin` 은 조건에 안 맞고 뒤의 앱에는 같은 주소로 닿는다.
- **막힘**: `$uri` 나 location 으로 막는다. 앱이 스스로 확인한다.

## proxy.client-ip — X-Forwarded-For 의 맨 앞은 손님이 적은 값이다
> 신호: X-Forwarded-For, X-Real-IP, proxy_add_x_forwarded_for, real_ip_header, set_real_ip_from
- **확인**: 앱이 접속 주소로 허용을 판단하면 어떤 값을 읽는지 본다. `$proxy_add_x_forwarded_for` 는 손님이 보낸 값 **뒤에** 진짜 주소를 붙인다.
- **뚫림**: 앱이 `X-Forwarded-For` 의 첫 번째 값을 믿는다.
- **막힘**: `X-Real-IP $remote_addr` 를 쓰거나 맨 뒤 값을 읽는다.

## proxy.header-pass — 앞단은 손님 헤더를 그대로 넘긴다
> 신호: auth_request_set, proxy_set_header X-, X-User, X-Remote-User, X-Forwarded-User, REMOTE_USER
- **확인**: 앱이 `X-User` 같은 헤더로 사용자를 정하면, 이 요청을 처리하는 **그 블록**이 그 헤더를 덮어쓰는지 본다. 적지 않으면 손님이 보낸 값이 그대로 간다.
- **뚫림**: 덮어쓰는 줄이 다른 블록에만 있다.
- **막힘**: 이 블록에서 `proxy_set_header X-User $user` 나 빈 값으로 덮어쓴다.

## proxy.auth-subrequest — 확인 요청이 무엇을 보고 답하나
> 신호: auth_request /, auth_request =
- **확인**: `auth_request /auth` 가 부르는 곳이 로그인만 보는지, 이 주소의 권한까지 보는지 본다. 원래 주소는 `X-Original-URI` 로 넘겨야 알 수 있다.
- **뚫림**: 로그인만 확인하는데 이 기능은 관리자용이고, 앱도 역할을 보지 않는다.
- **막힘**: 확인하는 쪽이 원래 주소와 역할을 보고 401·403 을 준다. 또는 앱이 역할을 본다.

## proxy.httpd-section — Apache 는 구역마다 보는 것이 다르다
> 신호: <Location, <Directory, <Files, <Limit, Require all, Require valid-user, Require user, AllowOverride, .htaccess
- **확인**: `<Directory>` 는 파일 폴더에만, `<Location>` 은 주소에 걸린다. 뒤로 넘기는(`ProxyPass`) 주소에는 `<Directory>` 가 걸리지 않는다. `<Limit GET POST>` 는 적힌 메서드만 막는다. `Require` 를 여러 줄 적으면 **하나만 맞아도** 통과한다(`<RequireAll>` 로 묶어야 모두). `AllowOverride None` 이면 `.htaccess` 는 읽지 않는다.
- **뚫림**: 막는 설정이 이 주소에 걸리지 않는 구역에 있다. 뒤에 나온 `<Location "/"> Require all granted` 가 앞의 것을 덮는다.
- **막힘**: 이 주소에 걸리는 `<Location>` 에 `Require` 가 있다.

## proxy.direct-port — 앞단을 거치지 않는 길
> 신호: ports:, EXPOSE, 0.0.0.0, expose:
- **확인**: 앱이 자기 포트를 밖에 직접 열었는지 본다(`docker-compose` 의 `ports: "8080:8080"`).
- **뚫림**: 막는 일을 앞단만 하는데 앱 포트가 밖으로 열려 있다.
- **막힘**: `127.0.0.1:8080:8080` 이거나 `expose` 만 있어 밖에서 닿지 않는다. 앱이 스스로 확인한다.
