# Spring Cloud Gateway · Zuul
> 확장자: .java, .kt, .yml, .yaml, .properties
> 신호: spring.cloud.gateway, cloud.gateway, GlobalFilter, GatewayFilter, RouteLocator, AbstractGatewayFilterFactory, ZuulFilter, zuul:, zuul., EnableZuulProxy
> 층: 3
> 문: gateway:, spring.cloud.gateway, implements GlobalFilter, implements GatewayFilter, : GlobalFilter, AbstractGatewayFilterFactory<, RouteLocator , extends ZuulFilter, : ZuulFilter, zuul:, zuul.routes, GlobalFilter , discovery.locator
> 순서: 바깥 프록시 → 게이트웨이 라우트 하나(먼저 맞는 것) → 전역 필터와 그 라우트의 필터 → 뒤의 서비스 → 서비스 자신의 검사

## spring-gateway.route-filter — 인증 필터가 이 라우트에도 붙어 있나
> 신호: filters:, .filters(, GatewayFilter, default-filters, routes:, .route(
- **확인**: 이 주소에 맞는 라우트를 위에서부터 찾아 그 라우트의 `filters` 를 읽는다. `default-filters` 와 `GlobalFilter` 는 모든 라우트에 붙고, 라우트에 적은 필터는 그 라우트에만 붙는다.
- **뚫림**: 다른 라우트에는 인증 필터가 있는데 이 라우트에는 없고, 전역 필터도 없다.
- **막힘**: 전역 필터가 이 주소를 빼지 않고 막는다. 또는 이 라우트에 인증 필터가 있다.

## spring-gateway.other-route — 같은 서비스로 가는 다른 길
> 신호: StripPrefix, RewritePath, SetPath, strip-prefix, stripPrefix, stripPrefix(, rewritePath(, uri:, .uri(
- **확인**: `uri` 가 이 서비스인 라우트를 **전부** 나열하고, 앞부분을 떼어 낸 뒤 이 주소에 닿는 것이 있는지 라우트마다 본다.
- **뚫림**: 그중 하나라도 인증 필터가 없다. 게이트웨이가 본 주소(`/public/orders/1`)와 서비스가 받는 주소(`/orders/1`)가 달라 공개로 판단된다.
- **막힘**: 이 서비스로 가는 모든 라우트에 필터가 있거나, 서비스가 스스로 다시 확인한다.

## spring-gateway.whitelist — 필터의 예외 목록이 넓다
> 신호: GlobalFilter, GatewayFilter, whitelist, whiteList, WHITE_LIST, ignoreUrls, excludePaths, skipPaths, permitUrls, openApi, shouldFilter
- **확인**: 예외를 비교하는 방법(`contains`, `startsWith`, `endsWith`, `matches`)에 이 주소를 그대로 넣어 본다.
- **뚫림**: 주소 일부만 맞아도 통과한다. `startsWith("/auth")` 는 `/authors` 도, `contains("login")` 은 `/orders/login-history` 도 통과시킨다. 경로 변수에 그 글자를 넣을 수 있는지도 본다.
- **막힘**: 정확한 주소나 `/auth/**` 처럼 끊긴 모양으로 비교하고 이 주소는 들어가지 않는다.

## spring-gateway.no-stop — 401 을 정하고도 계속 보낸다
> 신호: setStatusCode, UNAUTHORIZED, setSendZuulResponse, setResponseStatusCode, FORBIDDEN
- **확인**: 거절하는 가지가 `return exchange.getResponse().setComplete()`(또는 응답 쓰기)로 끝나는지 본다. Zuul 은 `ctx.setSendZuulResponse(false)` 가 있어야 멈춘다.
- **뚫림**: 상태만 정하고 `chain.filter(exchange)` 를 돌려준다. Zuul 에서 `setSendZuulResponse(false)` 가 없다. 뒤의 서비스는 요청을 그대로 처리한다.
- **막힘**: 거절하는 가지가 거기서 끝난다.

## spring-gateway.discovery — 등록된 서비스가 저절로 열린다
> 신호: discovery.locator, locator:, ignored-services, ignoredServices, EnableZuulProxy
- **확인**: `discovery.locator.enabled: true` 인지 본다. 켜져 있으면 `/{서비스 이름}/**` 길이 모든 서비스에 저절로 생긴다. Zuul 은 `ignored-services: '*'` 가 없으면 그렇다.
- **뚫림**: 저절로 생긴 길에는 라우트에 적은 필터가 붙지 않는다(`default-filters` 와 전역 필터는 붙는다). 내부용 서비스도 이름으로 불린다.
- **막힘**: 꺼져 있거나, 전역 필터가 모든 길을 막는다.

## spring-gateway.identity-header — 뒤의 서비스가 헤더로 사용자를 안다
> 신호: X-User, X-Auth, X-Member, X-Role, X-Account, AddRequestHeader, SetRequestHeader, RemoveRequestHeader, .mutate()
- **확인**: 서비스가 `X-User-Id` 같은 헤더로 사용자를 정하면, 게이트웨이가 손님이 보낸 같은 이름의 헤더를 **모든 가지에서** 지우거나 덮어쓰는지 본다(예외 목록으로 일찍 통과시키는 가지도).
- **뚫림**: 예외 주소에서는 덮어쓰지 않고 그대로 넘긴다. `AddRequestHeader` 는 덧붙이기만 해 손님 값이 앞에 남는다. 서비스가 밖에서 직접 불린다.
- **막힘**: `SetRequestHeader`·`mutate().header(이름, 값)` 처럼 덮어쓰거나 `RemoveRequestHeader` 로 먼저 지우고, 서비스는 게이트웨이를 거쳐야만 닿는다.

## spring-gateway.actuator — 게이트웨이 관리 주소
> 신호: management.endpoints, management:, actuator
- **확인**: `exposure.include` 에 `*` 나 `gateway`·`env`·`heapdump` 가 있는지, 그 주소를 막는 규칙이 있는지 본다.
- **뚫림**: 막는 규칙 없이 열려 있다. `gateway` 는 길을 새로 만들 수 있고 `heapdump`·`env` 는 비밀값이 나온다.
- **막힘**: `health`·`info` 만 열거나, 관리 포트가 따로 있고 밖으로 내보내지 않는다.
