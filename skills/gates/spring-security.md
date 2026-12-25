# Spring Security
> 확장자: .java, .kt, .xml, .yml, .yaml, .properties
> 신호: SecurityFilterChain, SecurityWebFilterChain, WebSecurityConfigurerAdapter, HttpSecurity, ServerHttpSecurity, EnableWebSecurity, intercept-url, security:http, @PreAuthorize, @Secured, @RolesAllowed
> 층: 5
> 문: SecurityFilterChain , SecurityWebFilterChain , configure(HttpSecurity, configure(WebSecurity, WebSecurityCustomizer , http: HttpSecurity, <http , security:http, doFilterInternal(, shouldNotFilter(, EnableMethodSecurity, EnableGlobalMethodSecurity, EnableReactiveMethodSecurity, @annotation(
> 순서: 서블릿 필터 → 보안 체인 하나(먼저 맞는 것) → 그 안의 필터 → 경로 규칙 하나(먼저 맞는 것) → 인터셉터 → 메서드 애너테이션 → 본문

## spring-security.first-match — 경로 규칙은 위에서부터 처음 맞는 하나만 쓴다
> 신호: requestMatchers(, antMatchers(, mvcMatchers(, pathMatchers(, anyRequest(, anyExchange(, intercept-url
- **확인**: 규칙을 위에서부터 이 요청의 메서드와 경로에 하나씩 대 보고, 처음 맞는 줄 번호와 결정을 적는다.
- **뚫림**: 처음 맞는 줄이 `permitAll` 이다. 넓은 공개 규칙(`/api/**`)이 위에 있으면 아래의 `hasRole` 은 쓰이지 않는다.
- **막힘**: 처음 맞는 줄이 `authenticated`·`hasRole`·`hasAuthority`·`denyAll` 이다.

## spring-security.http-method — 메서드를 적은 규칙은 그 메서드에만 걸린다
> 신호: HttpMethod., method="
- **확인**: 이 경로의 규칙에 `HttpMethod.GET` 같은 것이 붙어 있으면, 이 요청의 메서드와 같은지 본다. 다르면 그 줄은 건너뛰고 다음 규칙으로 간다.
- **뚫림**: 막는 규칙이 다른 메서드에만 걸려 있고, 그다음에 맞는 규칙이 공개다.
- **막힘**: 공개 규칙이 다른 메서드용이라 이 요청은 뒤의 `authenticated` 로 넘어간다.

## spring-security.pattern — 규칙의 모양과 실제 주소가 어긋난다
> 신호: antMatchers(, AntPathRequestMatcher, requestMatchers(, intercept-url
- **확인**: 규칙이 `/admin` 처럼 딱 하나인지, `/admin/*` (한 단계)인지, `/admin/**` (전부)인지 본다. 그리고 버전을 본다 — Spring Boot 2 까지는 `@GetMapping("/admin")` 이 `/admin/` 도 받는다. Boot 3 부터는 받지 않는다.
- **뚫림**: Boot 2 에서 `antMatchers("/admin")` 만 있고 뒤가 공개면 `/admin/` 으로 지나간다. `/admin/*` 는 `/admin/a/b` 를 못 막는다.
- **막힘**: `/admin/**` 이거나 `mvcMatchers` 이거나, 뒤에 `anyRequest().authenticated()` 가 있어 어긋난 주소도 로그인이 필요하다(역할이 필요한 기능이면 이것만으로는 부족하다).

## spring-security.two-paths — 주소를 여러 개 적은 메서드는 주소마다 규칙이 다르다
> 신호: Mapping({", value = {", path = {", Mapping(["
- **확인**: `@GetMapping({"/api/x", "/old/x"})` 처럼 주소가 둘 이상이면 클래스의 앞부분까지 붙여 **하나씩** 규칙에 대 본다. 클래스의 `@RequestMapping` 에 둘 이상 적힌 것도 마찬가지다.
- **뚫림**: 규칙은 `/api/**` 만 막는데 `/old/x` 로도 같은 기능이 열린다.
- **막힘**: 모든 주소가 막는 규칙에 맞거나, `anyRequest().authenticated()` 가 나머지를 막는다.

## spring-security.no-rule — 어느 규칙에도 안 맞는 주소의 처리가 방식마다 다르다
> 신호: authorizeRequests, authorizeHttpRequests, SecurityFilterChain
- **확인**: 마지막에 `anyRequest()` 가 있는지 본다. 없으면 `authorizeRequests` 인지 `authorizeHttpRequests` 인지 본다. 둘 다 아예 없는 체인인지도 본다.
- **뚫림**: `authorizeRequests` 에 `anyRequest()` 가 없으면 안 적힌 주소는 공개다. 규칙 메서드를 아예 부르지 않은 체인은 전부 공개다.
- **막힘**: `anyRequest().authenticated()` 가 있다. Spring Security 6 의 `authorizeHttpRequests` 와 WebFlux 의 `authorizeExchange` 는 안 적힌 주소를 거절한다.

## spring-security.ignoring — ignoring 은 로그인 확인까지 통째로 건너뛴다
> 신호: ignoring()
- **확인**: `web.ignoring()` 에 적힌 주소에 이 요청이 들어가는지 본다. 다른 어떤 규칙보다 먼저다.
- **뚫림**: 들어간다. 토큰 필터도 돌지 않고 로그인 정보도 없다.
- **막힘**: 정적 파일 폴더처럼 이 요청과 겹치지 않는다.

## spring-security.multi-chain — 체인이 여러 개면 하나만 고른다
> 신호: securityMatcher(, @Order(, antMatcher(, requestMatcher(
- **확인**: `@Order` 숫자가 작은 체인부터 `securityMatcher`(또는 `http.antMatcher`)가 이 주소에 맞는지 본다. 처음 맞은 체인 하나의 규칙만 읽는다.
- **뚫림**: 고른 체인이 공개이거나, 어느 체인의 `securityMatcher` 에도 안 맞는다(그러면 보안이 아예 걸리지 않는다).
- **막힘**: 고른 체인의 규칙이 막거나, 조건 없는 체인이 마지막에 있어 나머지를 막는다.

## spring-security.method-off — 애너테이션을 켜지 않으면 장식일 뿐이다
> 신호: @PreAuthorize, @PostAuthorize, @Secured, @RolesAllowed
> 없음: EnableMethodSecurity, EnableGlobalMethodSecurity, EnableReactiveMethodSecurity, global-method-security, method-security
- **확인**: `@EnableMethodSecurity`(또는 `@EnableGlobalMethodSecurity(prePostEnabled = true)`)가 설정 클래스에 있는지 찾는다. Spring Boot 가 저절로 켜 주지 않는다.
- **뚫림**: 없다. `@PreAuthorize` 는 아무 일도 하지 않으므로 경로 규칙만 남는다.
- **막힘**: 있다. 또는 경로 규칙이 같은 역할을 요구한다.

## spring-security.method-option — 켜긴 했는데 그 애너테이션은 안 켰다
> 신호: @Secured, @RolesAllowed, prePostEnabled, EnableGlobalMethodSecurity, EnableMethodSecurity
- **확인**: 쓰인 애너테이션과 켠 옵션을 맞춘다. `@PreAuthorize` 는 `prePostEnabled`(`@EnableMethodSecurity` 는 기본 켜짐, `@EnableGlobalMethodSecurity` 는 기본 꺼짐), `@Secured` 는 `securedEnabled = true`, `@RolesAllowed` 는 `jsr250Enabled = true`.
- **뚫림**: 쓰인 애너테이션의 옵션이 꺼져 있다.
- **막힘**: 옵션이 켜져 있다.

## spring-security.method-proxy — 같은 클래스 안에서 부르면 검사하지 않는다
> 신호: @PreAuthorize, @Secured, @RolesAllowed
- **확인**: 애너테이션이 컨트롤러가 아니라 서비스 메서드에 있으면, 이 요청이 그 메서드를 **다른 빈에서** 부르는지 본다. 메서드에 붙은 것은 클래스에 붙은 것을 대신한다(둘 다 검사하지 않는다).
- **뚫림**: 같은 클래스의 다른 메서드가 `this` 로 부른다. `private` 메서드에 붙어 있다. 메서드의 느슨한 애너테이션이 클래스의 엄격한 것을 덮었다.
- **막힘**: 컨트롤러 메서드나 다른 빈의 public 메서드에 붙어 있다.

## spring-security.anonymous — 로그인 안 한 사람도 인증 객체를 가진다
> 신호: getAuthentication()
- **확인**: 본문이 `getAuthentication() != null` 이나 `isAuthenticated()` 로 로그인을 판단하는지 본다. 로그인하지 않아도 이름이 `anonymousUser` 인 객체가 있고 `isAuthenticated()` 는 참이다.
- **뚫림**: 경로 규칙은 공개인데 본문 검사가 이것뿐이다.
- **막힘**: `AnonymousAuthenticationToken` 인지 따로 보거나, 경로 규칙이 `authenticated` 다. `@AuthenticationPrincipal` 이 `null` 인지 보는 것은 맞는 검사다.

## spring-security.filter-skip — 토큰 필터를 건너뛴 요청은 누가 막나
> 신호: shouldNotFilter, OncePerRequestFilter, GenericFilterBean, addFilterBefore, addFilterAt, AuthenticationFilter
- **확인**: 필터가 건너뛰는 조건(`contains`, `startsWith`, `endsWith`)에 이 주소가 들어가는지 본다. 그리고 필터가 막는지(응답을 쓰고 `return`), 로그인 정보만 채우는지 구분한다.
- **뚫림**: 막는 일을 필터만 하고 경로 규칙은 `permitAll` 인데, 이 주소가 건너뛰는 조건에 걸린다(예: 아무 데나 `/public` 이 들어간 주소, `.css` 로 끝나는 주소).
- **막힘**: 필터를 건너뛰거나 토큰이 틀려도 그 뒤의 경로 규칙이 `authenticated` 라 거절된다. Spring Security 가 켜져 있으면 `;`·`//`·`%2e` 가 든 주소는 기본으로 거절되므로 그 우회는 통하지 않는다(`/%61dmin` 처럼 보통 글자를 바꿔 적은 것은 거절하지 않는다).

## spring-security.context-path — 규칙에 적는 주소에는 앞부분(context path)이 빠진다
> 신호: context-path, servlet.path, contextPath
- **확인**: `server.servlet.context-path` 가 `/app` 이면 규칙은 `/app` 을 뺀 주소로 비교한다. 규칙에 `/app/admin/**` 처럼 앞부분까지 적었는지 본다.
- **뚫림**: 앞부분까지 적어 그 규칙이 한 번도 맞지 않고, 뒤의 규칙이 공개다.
- **막힘**: 앞부분을 뺀 주소로 적혀 있다.

## spring-security.regex — 정규식 규칙은 물음표 뒤까지 본다
> 신호: regexMatchers(, RegexRequestMatcher
- **확인**: 정규식이 `$` 로 끝나는지 본다. 이 방식은 경로에 물음표 뒤의 값까지 붙여 비교한다.
- **뚫림**: `^/admin$` 처럼 끝을 고정했다. `/admin?x=1` 은 맞지 않아 다음 규칙으로 간다.
- **막힘**: 뒤에 막는 규칙이 있거나 `.*` 로 끝난다.
