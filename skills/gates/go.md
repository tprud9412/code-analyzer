# Go — gin · echo · chi · fiber · gorilla/mux · net/http
> 확장자: .go, .mod
> 신호: gin.Default(, gin.New(, echo.New(, chi.NewRouter(, fiber.New(, mux.NewRouter(, http.HandleFunc(, http.NewServeMux(, .Use(, gin.Context
> 층: 5
> 문: .Use(, .Group(, .Route(, gin.HandlerFunc {, echo.HandlerFunc {, fiber.Handler {, http.Handler {, http.HandlerFunc(func
> 순서: 묶음에 붙인 미들웨어(라우트를 등록할 때까지 붙은 것만) → 처리기

## go.use-after — 등록한 뒤에 붙인 미들웨어는 앞의 라우트에 걸리지 않는다
> 신호: .Use(, .Group(, .Route(
- **확인**: 같은 묶음에서 `Use(auth)` 줄과 이 라우트를 등록한 줄 중 어느 것이 먼저인지 줄 번호로 비교한다(gin, echo 의 묶음, fiber).
- **뚫림**: 이 라우트를 먼저 등록하고 나중에 `Use(auth)` 를 불렀다. 이 라우트가 다른 묶음이나 바깥(`r.GET`)에 있다.
- **막힘**: `Use(auth)` 가 먼저이거나 `Group("/x", auth)` 로 만들었다. 라우트에 직접 적었다. gorilla/mux 의 `Use` 는 적은 순서와 상관없이 그 라우터 전체에 걸린다.

## go.abort — 응답을 쓰는 것과 멈추는 것은 다르다
> 신호: c.JSON(, c.Abort, AbortWithStatus, .ServeHTTP(, http.Error(
- **확인**: 거절하는 가지가 gin 이면 `c.Abort…` 를 부르는지, `net/http` 이면 `http.Error` 뒤에 `return` 이 있는지 본다.
- **뚫림**: gin 에서 `c.JSON(401, …); return` 만 했다. 뒤의 처리기가 그대로 돈다. `net/http` 에서 `return` 없이 `next.ServeHTTP` 가 불린다.
- **막힘**: `c.AbortWithStatusJSON(...)`; `return` 뒤로 이어지지 않는다. echo·fiber 는 오류를 `return` 하면 멈춘다.

## go.wrap — 감싸지 않은 처리기
> 신호: http.HandleFunc(, http.Handle(, .Handle(, .HandleFunc(, PathPrefix(, Subrouter(
- **확인**: 이 주소를 등록한 줄에서 처리기가 `auth(h)` 로 감싸여 있는지, 감싼 라우터의 아래인지 본다.
- **뚫림**: 형제는 감쌌는데 이 줄은 그대로 등록했다. 바깥 라우터에 같은 앞부분으로 따로 등록했다.
- **막힘**: 전체 서버 처리기를 감쌌다(`http.ListenAndServe(addr, auth(mux))`).

## go.skipper — 건너뛰는 조건
> 신호: Skipper, ContinueOnIgnoredError, strings.HasPrefix(, strings.Contains(, Next:
- **확인**: 건너뛰는 함수(echo `Skipper`, fiber `Next`·`Filter`)가 `true` 를 돌려주는 경우에 이 주소를 넣어 본다. `c.Path()` 는 등록한 모양이고 `c.Request().URL.Path` 는 실제 주소다. `RequestURI`·`URL.String()` 에는 물음표 뒤까지 들어 있다.
- **뚫림**: `strings.Contains(path, "/public")` 처럼 일부만 맞아도 건너뛴다. `RequestURI` 를 보면 `?x=/public` 으로 지나간다. `ContinueOnIgnoredError: true` 라 토큰이 틀려도 지나간다.
- **막힘**: 정확한 목록과 비교하고 이 주소는 없다.

## go.verify-only — 토큰을 읽기만 하는 미들웨어
> 신호: jwtauth.Verifier, jwtauth.Authenticator, .Verifier(
- **확인**: chi 의 `jwtauth.Verifier` 는 토큰을 찾아 확인한 **결과를 담아 둘 뿐** 거절하지 않고 늘 다음으로 넘긴다. 같은 묶음에 `jwtauth.Authenticator` 나 거절하는 미들웨어가 붙어 있는지 본다.
- **뚫림**: `Verifier` 만 있고, 처리기도 `jwtauth.FromContext` 의 오류를 보지 않는다. 회원이 있으면 담아 주고 없으면 그대로 넘기는 미들웨어, 거래를 여는 미들웨어, 요청 번호를 꺼내는 `requestid.FromContext` 도 확인이 아니다.
- **막힘**: `Authenticator` 가 같은 묶음에 있다. 또는 처리기가 오류나 빈 토큰을 거절한다.

## go.empty-user — 사용자가 없을 때 빈 값이 온다
> 신호: c.GetString(, c.Get(, .Value(, c.Locals(
- **확인**: `c.GetString("userID")` 는 값이 없으면 빈 글자를 준다. 빈 값일 때 거절하는지 본다. 그 이름을 넣는 미들웨어가 이 라우트에 걸리는지도 본다.
- **뚫림**: 빈 값인 채로 질의하거나, 질의 조건에서 아예 쓰지 않는다.
- **막힘**: 미들웨어가 반드시 걸리고 실패하면 멈춘다.
