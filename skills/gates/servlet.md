# 서블릿 필터 · Spring MVC 인터셉터 · 전자정부 프레임워크 · Struts · JAX-RS
> 확장자: .java, .kt, .xml, .jsp, .properties
> 신호: web.xml, <filter-mapping>, <web-app, @WebFilter, implements Filter, FilterRegistrationBean, HandlerInterceptor, addInterceptor(, mvc:interceptor, <security-constraint>, interceptor-ref, ContainerRequestFilter, EgovUserDetailsHelper
> 층: 4
> 문: <filter-mapping>, <security-constraint>, @WebFilter, void doFilter(, fun doFilter(, FilterRegistrationBean<, preHandle(, void addInterceptors(, fun addInterceptors(, mvc:interceptor, interceptor-stack, default-interceptor-ref, interceptor-ref, void filter(ContainerRequestContext, @annotation(
> 순서: 서블릿 필터(주소 모양이 맞을 때만) → 서블릿 → 인터셉터(맞는 주소만) → 컨트롤러

## servlet.filter-pattern — 필터의 주소 모양과 서블릿의 주소 모양이 다르다
> 신호: <url-pattern>, addUrlPatterns, urlPatterns, setUrlPatterns, @WebFilter
- **확인**: 인증 필터의 `url-pattern` 과 컨트롤러를 받는 서블릿(DispatcherServlet)의 것을 나란히 적는다.
- **뚫림**: 필터는 `*.do` 만 보는데 서블릿은 `/` 를 받는다. 같은 기능을 `.do` 없이, 또는 `.json` 으로 부르면 필터를 지나지 않는다.
- **막힘**: 필터가 `/*` 이거나 서블릿과 같은 모양이다.

## servlet.raw-uri — getRequestURI 는 손질하지 않은 주소다
> 신호: getRequestURI, getRequestURL
- **확인**: 예외 판단이 `getRequestURI()` 에 `endsWith`·`contains`·`startsWith` 를 쓰는지 본다. 이 값에는 `;` 뒤와 풀지 않은 `%xx` 가 그대로 들어 있다. 톰캣은 `;` 뒤를 버리고 서블릿을 고른다.
- **뚫림**: `/admin/list.do;x.css`, `/admin/list.do;/login.do` 처럼 예외 글자를 뒤에 붙이면 필터는 통과시키고 관리 기능이 돈다. (Spring Security 가 같이 켜져 있으면 `;` 가 든 주소는 거절된다.)
- **막힘**: `getServletPath()` 로 비교하거나 정확히 같은지(`equals`) 본다.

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

## servlet.security-constraint — web.xml 의 메서드 목록
> 신호: <security-constraint>, <http-method>, <auth-constraint>
- **확인**: `<http-method>` 가 적혀 있는지, `<url-pattern>` 이 이 주소를 포함하는지 본다.
- **뚫림**: `GET`·`POST` 만 적었다. 적지 않은 메서드(`HEAD`, `PUT`, 지어낸 이름)는 제한이 없다.
- **막힘**: `<http-method>` 가 없어 모든 메서드에 걸린다.

## servlet.struts — 자기 interceptor-ref 를 적은 액션은 기본 묶음을 잃는다
> 신호: interceptor-ref, default-interceptor-ref, <action name, DynamicMethodInvocation
- **확인**: 이 `<action>` 안에 `<interceptor-ref>` 가 있으면 패키지의 기본 묶음은 쓰이지 않는다. 인증 인터셉터가 그 안에 다시 적혀 있는지 본다. 패키지가 어느 것을 `extends` 하는지도 본다.
- **뚫림**: `fileUpload` 같은 것만 적고 인증 인터셉터는 빠졌다.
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
