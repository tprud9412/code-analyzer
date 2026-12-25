# ASP.NET Core · ASP.NET
> 확장자: .cs, .cshtml, .config, .json, .csproj
> 신호: [Authorize, [AllowAnonymous, UseAuthorization, AddAuthorization, MapControllers, MapGet(, MapPost(, WebApplication.CreateBuilder, <authorization>, FallbackPolicy
> 층: 5
> 문: AddAuthorization(, AddAuthorizationBuilder(, MapControllers(, UseAuthorization(, MapGroup(, FallbackPolicy, <authorization>, AuthorizationHandler<, IAuthorizationFilter, OnActionExecuting, UseMiddleware<, InvokeAsync(
> 순서: 미들웨어 → 엔드포인트의 권한 표시(메서드·클래스·전역) → 본문

## dotnet.allow-anonymous — AllowAnonymous 가 있으면 Authorize 는 무시된다
> 신호: [AllowAnonymous, [Authorize, AllowAnonymous()
- **확인**: 메서드, 클래스, 부모 클래스, 묶음(`MapGroup`)에 붙은 표시를 모두 적는다.
- **뚫림**: 어디 한 곳이라도 `[AllowAnonymous]` 가 있다. 클래스에 있으면 메서드의 `[Authorize(Roles="Admin")]` 도 무시된다.
- **막힘**: 없고, 메서드나 클래스에 `[Authorize]` 가 있다.

## dotnet.no-attribute — 표시가 없는 주소의 기본값
> 신호: FallbackPolicy, DefaultPolicy, RequireAuthorization, AuthorizeFilter, MapControllers
- **확인**: `[Authorize]` 가 없으면 전역 설정을 본다: `FallbackPolicy`, `MapControllers().RequireAuthorization()`, `Filters.Add(new AuthorizeFilter())`.
- **뚫림**: 아무것도 없거나 `DefaultPolicy` 만 정했다. `DefaultPolicy` 는 `[Authorize]` 가 붙은 곳에서만 쓰인다.
- **막힘**: `FallbackPolicy = ...RequireAuthenticatedUser()` 가 있고 이 주소에 `[AllowAnonymous]` 가 없다.

## dotnet.minimal — 최소 API 는 하나하나 적는다
> 신호: MapGet(, MapPost(, MapPut(, MapDelete(, MapGroup(
- **확인**: 이 줄의 끝이나 묶음에 `.RequireAuthorization()` 이 있는지 본다.
- **뚫림**: 형제에는 있는데 이 줄에는 없고, 묶음과 `FallbackPolicy` 에도 없다.
- **막힘**: 이 줄이나 묶음에 있다.

## dotnet.path-compare — 미들웨어가 주소를 글자로 비교한다
> 신호: Path.Value, Request.Path, StartsWithSegments, RawUrl, GetDisplayUrl, GetEncodedPathAndQuery
- **확인**: 라우팅은 대소문자를 구분하지 않는다. `StartsWithSegments("/admin")` 도 구분하지 않지만 `Path.Value.StartsWith("/admin")`·`Path.ToString() == "/admin"` 은 구분한다.
- **뚫림**: 막을 주소만 골라 막으면 `/Admin/users` 는 검사를 지나치고 라우트에는 맞는다. `RawUrl`·`GetDisplayUrl()` 에는 물음표 뒤가 들어 있어 `?x=/login` 으로 예외가 된다.
- **막힘**: `StartsWithSegments` 나 `OrdinalIgnoreCase` 로 비교한다. 또는 열어 둘 주소만 적고 나머지는 모두 막는다.

## dotnet.roles — 역할을 적는 방법
> 신호: Roles =, Policy =, RequireRole, RequireClaim, RequireAssertion, AuthorizationHandler
- **확인**: 한 줄에 `Roles = "A,B"` 는 둘 중 하나, 두 줄로 쓰면 둘 다 필요하다. 정책 이름이면 `AddPolicy` 본문을 연다.
- **뚫림**: 관리 기능인데 `[Authorize]` 뿐이라 로그인한 누구나 쓴다. 정책이 `RequireAssertion(_ => true)` 다.
- **막힘**: 이 동작에 맞는 역할이나 정책이 걸린다.

## dotnet.webconfig — web.config 의 authorization
> 신호: <authorization>, <location path, <allow, <deny
- **확인**: 위에서부터 처음 맞는 줄이 이긴다. `<location path>` 가 이 주소를 포함하는지 본다. MVC 주소는 파일 주소가 아니어서 다른 라우트로도 닿을 수 있다.
- **뚫림**: `<allow users="*"/>` 가 `<deny users="?"/>` 위에 있다. 이 주소를 다른 라우트로 부를 수 있다.
- **막힘**: 처음 맞는 줄이 `deny` 이거나 컨트롤러에 `[Authorize]` 가 있다.
