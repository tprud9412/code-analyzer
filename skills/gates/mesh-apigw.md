# Istio · Envoy · Kong · Traefik · API Gateway · 서버리스 · oauth2-proxy
> 확장자: .yml, .yaml, .json, .tf, .toml, .conf, .cfg, .ts, .js, .py
> 신호: AuthorizationPolicy, RequestAuthentication, ext_authz, jwt_authn, _format_version, konghq, key-auth, traefik.http, forwardAuth, AWS::Serverless, AWS::ApiGateway, aws_api_gateway, aws_apigatewayv2, serverless.yml, functions:, httpApi, addMethod(, oauth2-proxy, oauth2_proxy, OAUTH2_PROXY
> 층: 1
> 문: kind: AuthorizationPolicy, kind: RequestAuthentication, kind: PeerAuthentication, ext_authz, jwt_authn, _format_version, kind: KongPlugin, traefik.http.routers, forwardAuth, AWS::Serverless::Function, AWS::Serverless::HttpApi, AWS::Serverless::Api, AWS::ApiGateway, aws_apigatewayv2_route, aws_api_gateway_method, aws_lambda_function_url, functions:, skip_auth_re, skip-auth-re, skip_auth_routes, skip-auth-route, SKIP_AUTH, addMethod(, addRoutes(, securityDefinitions:, x-google-, x-amazon-apigateway
> 순서: 앞단(API 게이트웨이·사이드카)의 규칙 → 함수·서비스 본문

## mesh-apigw.istio-no-token — RequestAuthentication 만으로는 토큰 없는 요청을 막지 못한다
> 신호: RequestAuthentication
- **확인**: `RequestAuthentication` 은 **틀린** 토큰만 거절한다. 토큰이 아예 없는 요청을 막는 `AuthorizationPolicy`(`requestPrincipals: ["*"]` 를 요구하거나 `notRequestPrincipals: ["*"]` 를 거절)가 이 앱에 걸려 있는지 찾는다.
- **뚫림**: 그런 정책이 없다. `Authorization` 헤더를 빼고 보내면 지나간다.
- **막힘**: 있다. 그리고 `selector` 의 라벨이 이 앱 파드의 라벨과 같다.

## mesh-apigw.istio-policy — AuthorizationPolicy 가 이 앱과 이 주소에 걸리나
> 신호: AuthorizationPolicy
- **확인**: ① `selector.matchLabels` 와 네임스페이스가 이 앱인지 ② `action` 이 ALLOW 인지 DENY 인지 ③ `paths` 가 이 주소에 맞는지 본다. `/admin` 은 딱 그 주소만, `/admin/*` 는 그 아래를 뜻한다. DENY 를 먼저 보고, ALLOW 가 하나라도 걸려 있으면 거기 안 맞는 요청은 거절된다.
- **뚫림**: 걸린 정책이 하나도 없다(기본은 모두 허용). DENY 의 `paths` 에 이 주소의 다른 모양(하위 주소, 끝 `/`)이 빠졌다.
- **막힘**: ALLOW 정책이 이 앱에 걸려 있고 이 요청은 맞지 않는다.

## mesh-apigw.envoy — Envoy 의 확인이 실패해도 통과시키나
> 신호: ext_authz, failure_mode_allow, jwt_authn, ExtAuthzPerRoute
- **확인**: `failure_mode_allow` 값, 라우트마다 적은 `disabled: true`, `jwt_authn` 의 `rules` 에서 이 주소에 처음 맞는 것에 `requires` 가 있는지 본다.
- **뚫림**: 이 라우트에서 꺼져 있다. 처음 맞는 규칙에 `requires` 가 없다. `allow_missing` 이라 토큰이 없어도 지나간다.
- **막힘**: 이 주소에 맞는 규칙이 토큰을 요구한다.

## mesh-apigw.kong — 플러그인이 어디에 붙었나
> 신호: key-auth, plugins:, konghq, _format_version, anonymous
- **확인**: 플러그인은 전체·서비스·라우트 중 붙은 곳에만 걸린다. 같은 플러그인이 여러 곳에 있으면 라우트 것이 이긴다. `config.anonymous` 가 있는지 본다.
- **뚫림**: 이 라우트에 붙은 것이 없다. `anonymous` 가 적혀 있으면 열쇠가 없어도 익명 사용자로 통과한다(뒤에서 막지 않으면 공개와 같다).
- **막힘**: 서비스나 전체에 붙어 있고 라우트가 따로 바꾸지 않는다. 역할이 필요하면 `acl` 도 있다.

## mesh-apigw.traefik — 라우터마다 미들웨어를 따로 단다
> 신호: traefik.http, forwardAuth, middlewares=, entryPoints
- **확인**: 이 주소를 처리하는 라우터(규칙이 긴 것이 먼저)에 `middlewares` 로 인증이 달려 있는지 본다.
- **뚫림**: 같은 서비스로 가는 다른 라우터에 미들웨어가 없다. `trustForwardHeader: true` 라 손님이 보낸 헤더를 믿는다.
- **막힘**: 이 서비스로 가는 모든 라우터에 달려 있다. 또는 entryPoint 에 달려 있다(그리로 오는 모든 라우터에 걸린다).

## mesh-apigw.serverless-authorizer — 함수 이벤트마다 authorizer 가 따로다
> 신호: authorizer, Authorizer, AuthorizationType, authorizationType, authorization =, events:, httpApi, DefaultAuthorizer
- **확인**: 이 주소의 이벤트(메서드와 경로)에 `authorizer` 가 있는지 본다. SAM 은 `DefaultAuthorizer` 가 있으면 전부 걸리고 `Authorizer: NONE` 만 빠진다. Serverless Framework 와 Terraform 은 하나하나 적어야 한다.
- **뚫림**: 이 이벤트에 없거나 `NONE` 이다. `private: true`·`ApiKeyRequired` 는 사용량 관리용 열쇠일 뿐 누구인지 확인하지 않는다.
- **막힘**: 이 이벤트에 걸려 있고, 함수가 `requestContext.authorizer` 의 값으로 소유자를 비교한다.

## mesh-apigw.function-url — 함수에 직접 가는 주소
> 신호: FunctionUrlConfig, AuthType, url: true, aws_lambda_function_url, --allow-unauthenticated, ingressSettings, allUsers
- **확인**: 함수 자체의 주소(`FunctionUrlConfig`, `url: true`)가 열려 있는지, `AuthType` 이 무엇인지 본다. Cloud Run 은 부를 수 있는 사람(`roles/run.invoker`)에 `allUsers` 가 있는지 본다.
- **뚫림**: `AuthType: NONE` 이거나 `url: true` 뿐이다. `allUsers` 나 `--allow-unauthenticated` 로 열었다. API 게이트웨이의 authorizer 를 거치지 않고 부를 수 있다.
- **막힘**: `AWS_IAM` 이거나 `allUsers` 가 없다. 또는 그런 주소가 없다.

## mesh-apigw.azure-level — Azure Functions 의 authLevel 과 적지 않았을 때의 값
> 신호: authLevel, AuthorizationLevel, HttpTrigger, app.http(, @azure/functions, func.AuthLevel
- **확인**: 이 함수의 `authLevel`·`AuthorizationLevel` 을 본다. 적지 않으면 JavaScript·TypeScript 의 v4 방식(`app.http(...)`)은 `anonymous`, 나머지(C#, Java, Python, PowerShell, 옛 JavaScript)는 `function` 이다.
- **뚫림**: `anonymous` 이거나 v4 방식에서 적지 않았고, 본문에도 확인이 없다. `function` 은 열쇠를 가진 누구나 부르는 것이라 **누가** 불렀는지는 알 수 없다(남의 번호를 넣는 문제는 그대로 남는다).
- **막힘**: 본문이 토큰을 확인하거나, 앱 전체에 로그인(Easy Auth)이 필수로 걸려 있다.

## mesh-apigw.oauth2-proxy — 건너뛰는 주소의 정규식
> 신호: skip_auth_regex, skip-auth-regex, skip_auth_routes, skip-auth-route, SKIP_AUTH
- **확인**: 정규식이 `^` 로 시작하는지 본다. 시작을 고정하지 않으면 주소 어디에 있어도 맞는다.
- **뚫림**: `/health` 만 적었다. `/admin/health`, `/api/orders/health` 도 로그인 없이 지나간다.
- **막힘**: `^/health$` 처럼 앞뒤가 고정돼 있다.
