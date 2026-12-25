# 서블릿 필터 · Spring MVC 인터셉터 · 전자정부 프레임워크 · Struts · JAX-RS
> 확장자: .java, .kt, .xml, .jsp, .properties
> 신호: web.xml, <filter-mapping>, <web-app, @WebFilter, implements Filter, FilterRegistrationBean, HandlerInterceptor, addInterceptor(, mvc:interceptor, <security-constraint>, interceptor-ref, ContainerRequestFilter, EgovUserDetailsHelper
> 층: 4
> 문: <filter-mapping>, <security-constraint>, @WebFilter, void doFilter(, fun doFilter(, FilterRegistrationBean<, preHandle(, void addInterceptors(, fun addInterceptors(, mvc:interceptor, interceptor-stack, default-interceptor-ref, interceptor-ref, void filter(ContainerRequestContext, @annotation(
> 순서: 서블릿 필터(주소 모양이 맞을 때만) → 서블릿 → 인터셉터(맞는 주소만) → 컨트롤러

## servlet.filter-pattern — 필터의 주소 모양과 서블릿의 주소 모양이 다르다
> 신호: <url-pattern>, addUrlPatterns, urlPatterns, setUrlPatterns, @WebFilter
- **확인**: 인증 필터의 `url-pattern` 과 컨트롤러를 받는 서블릿(DispatcherServlet)의 것을 나란히 적는다. 서블릿에 `url-pattern` 이 둘 이상이면 둘 다 같은 기능으로 가는 길이다.
- **뚫림**: 필터는 `*.do` 만 보는데 서블릿은 `/` 를 받는다. 같은 기능을 `.do` 없이, 또는 `.json` 으로 부르면 필터를 지나지 않는다.
- **막힘**: 필터가 `/*` 이거나 서블릿과 같은 모양이다.

## servlet.raw-uri — getRequestURI 는 손질하지 않은 주소다
> 신호: getRequestURI, getRequestURL
- **확인**: 예외 판단이 `getRequestURI()` 에 `endsWith`·`contains`·`startsWith` 를 쓰는지 본다. 이 값에는 `;` 뒤, `..`, 풀지 않은 `%xx` 가 그대로 들어 있다. 톰캣은 `;` 부터 다음 `/` 앞까지를 버리고 `..` 과 `%xx` 를 풀어서 서블릿을 고른다.
- **뚫림**: ① 예외 글자를 `;` 뒤에 붙인다 — `/admin/list.do;x.css` (그 글자에 `/` 가 없을 때만 통한다. `;` 는 다음 `/` 에서 끝난다). ② 예외가 `startsWith("/login.do")` 이고 서블릿이 `*.do` 를 받으면 `/login.do/../admin/list.do`. ③ 막을 주소를 `startsWith("/admin")` 으로 고르면 `/%61dmin/list.do`. Spring Security 가 같이 켜져 있으면 `;` 와 `..` 이 든 주소는 거절되고 ③만 남는다.
- **막힘**: 풀고 정리한 값인 `getServletPath()` 로 비교한다. 또는 예외를 정확히 같은지(`equals`)로만 본다.

## servlet.no-return — 로그인 화면으로 보내고도 계속 실행한다
> 신호: sendRedirect(, sendError(, preHandle
- **확인**: `sendRedirect("/login")`·`sendError(401)` 바로 뒤에 `return` 이 있는지, `preHandle` 이 `false` 를 돌려주는지 본다.
- **뚫림**: 없다. 뒤의 `chain.doFilter` 나 컨트롤러가 그대로 돌아 처리가 끝난다.
- **막힘**: 그 가지가 거기서 끝난다.

## servlet.interceptor-path — 인터셉터가 이 주소에 걸리나
> 신호: addPathPatterns, excludePathPatterns, mvc:mapping, mvc:exclude-mapping, addInterceptor(
- **확인**: 포함 모양과 제외 모양에 이 주소를 넣어 본다. `/admin/*` 는 한 단계만, `/admin/**` 는 전부다.
- **뚫림**: `/admin/*` 라서 `/admin/member/list` 가 빠졌다. 제외 목록의 `/**/list` 같은 넓은 모양에 이 주소가 들어간다.
- **막힘**: 포함 모양에 들어가고 제외 모양에는 안 들어간다. `preHandle` 이 실제로 거절한다.

## servlet.interceptor-annotation — 표시가 있는 메서드만 검사한다
> 신호: HandlerMethod, getMethodAnnotation, hasMethodAnnotation, isAnnotationPresent
- **확인**: 인터셉터가 `@LoginRequired` 같은 표시가 있을 때만 검사하는지, 없을 때 검사하는지(`@NoAuth` 만 빼는지) 본다. 그리고 이 메서드와 클래스에 표시가 있는지 본다.
- **뚫림**: 표시가 있을 때만 검사하는데 이 메서드에는 없다. 클래스에 붙였지만 인터셉터는 메서드만 본다.
- **막힘**: 표시가 없으면 기본으로 검사한다.

## servlet.custom-mark — 직접 만든 표시는 읽는 코드가 있어야 일한다
> 신호: @annotation(, @within(, @Aspect, @interface, RetentionPolicy
- **확인**: `@RequireAdmin` 같은 표시를 읽는 코드(Aspect, 인터셉터)를 찾는다. ① 스프링에 등록돼 있는지(`@Component`, `addInterceptors`) ② 표시에 `@Retention(RetentionPolicy.RUNTIME)` 이 있는지 ③ 이 메서드에 걸리는지 본다. `@annotation(X)` 는 **메서드에 붙은 것만** 잡고, 클래스에 붙은 것은 `@within(X)` 가 잡는다.
- **뚫림**: 읽는 코드가 없다. `RUNTIME` 이 없어 실행할 때 보이지 않는다. 클래스에 붙였는데 `@annotation` 으로만 잡는다. 같은 클래스 안에서 부른다.
- **막힘**: 셋 다 맞고, 거절할 때 예외를 내거나 `proceed()` 를 부르지 않는다.

## servlet.login-param — 로그인 정보를 인자로 받는 것은 확인이 아니다
> 신호: HandlerMethodArgumentResolver, resolveArgument(, addArgumentResolvers, @LoginUser, @LoginMember, @CurrentUser, @AuthUser, @SessionAttribute
- **확인**: 로그인하지 않았을 때 그 인자에 무엇이 들어오는지 본다. 직접 만든 `HandlerMethodArgumentResolver` 는 본문을 열어 `null` 을 주는지 예외를 내는지, `addArgumentResolvers` 에 등록돼 있는지 확인한다.
- **뚫림**: `null` 이 들어오는데 본문이 그대로 진행한다. 등록하지 않아서 Spring 이 요청 값(`?id=1&role=ADMIN`)으로 그 객체를 채운다.
- **막힘**: 없으면 예외를 내거나, 본문 첫머리에서 `null` 을 거절한다.

## servlet.security-constraint — web.xml 의 메서드 목록
> 신호: <security-constraint>, <http-method>, <auth-constraint>
- **확인**: `<http-method>` 가 적혀 있는지, `<url-pattern>` 이 이 주소를 포함하는지 본다.
- **뚫림**: `GET`·`POST` 만 적었다. 적지 않은 메서드(`HEAD`, `PUT`, 지어낸 이름)는 제한이 없다.
- **막힘**: `<http-method>` 가 없어 모든 메서드에 걸린다.

## servlet.struts — 자기 interceptor-ref 를 적은 액션은 기본 묶음을 잃는다
> 신호: interceptor-ref, default-interceptor-ref, <action name, DynamicMethodInvocation
- **확인**: 이 `<action>` 안에 `<interceptor-ref>` 가 있으면 패키지의 기본 묶음은 쓰이지 않는다. 인증 인터셉터가 그 안에 다시 적혀 있는지 본다. 패키지가 어느 것을 `extends` 하는지, 인터셉터의 `excludeMethods`·`includeMethods` 에 이 메서드가 들어가는지도 본다. 같은 클래스와 메서드를 가리키는 다른 `<action>` 이 있으면 그것도 본다.
- **뚫림**: `fileUpload` 같은 것만 적고 인증 인터셉터는 빠졌다. `excludeMethods` 에 이 메서드가 있다. 다른 이름의 `<action>` 은 인증 없이 같은 메서드를 부른다.
- **막힘**: 적지 않아 기본 묶음을 그대로 쓰거나, 인증 묶음을 다시 적었다.

## servlet.jsp-direct — WEB-INF 밖의 JSP 는 바로 열린다
> 신호: .jsp, <%@ page, include file, jsp:include
- **확인**: 이 JSP 가 `WEB-INF` 안에 있는지, 스스로 세션을 확인하는지 본다. 필터가 `*.do` 만 보면 `.jsp` 는 지나간다.
- **뚫림**: 밖에 있고 확인하는 줄이 없다. 공통 머리 파일을 `include` 하지만 그 파일이 확인만 하고 멈추지 않는다.
- **막힘**: `WEB-INF` 안에 있다. 또는 필터가 `/*` 다.

## servlet.egov — 전자정부 프레임워크의 권한은 DB 에 있을 수 있다
> 신호: EgovUserDetailsHelper, AuthenticInterceptor, egovframework, COMTN, permittedURL
- **확인**: `isAuthenticated()` 결과가 거짓일 때 거절하는지, `permittedURL`(예외 주소)에 이 주소가 들어가는지 본다. 역할과 주소의 연결이 DB(`COMTN…ROLE`)에 있으면 코드만으로는 알 수 없다.
- **뚫림**: 예외 주소 모양에 이 주소가 들어간다. 로그인만 보고 역할은 어디에서도 보지 않는다.
- **막힘**: 이 주소에 걸리는 인터셉터가 역할까지 본다. 역할 연결이 DB 에 있으면 결론은 `UNSURE` 로 두고 확인할 표 이름을 적는다.

## servlet.jaxrs — JAX-RS 의 애너테이션과 필터
> 신호: ContainerRequestFilter, @RolesAllowed, @PermitAll, RolesAllowedDynamicFeature, abortWith, NameBinding
- **확인**: 필터가 `@NameBinding` 표시가 붙은 자원에만 걸리는지, `@RolesAllowed` 를 켜는 등록(`RolesAllowedDynamicFeature`)이 있는지, 거절이 `abortWith` 로 끝나는지 본다.
- **뚫림**: 표시가 이 메서드에 없다. Jersey 에서 등록이 없어 `@RolesAllowed` 가 무시된다.
- **막힘**: 표시가 있거나 전역 필터가 이 주소를 빼지 않는다.
