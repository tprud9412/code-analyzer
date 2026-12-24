# Shiro · Sa-Token
> 확장자: .java, .kt, .xml, .ini, .yml, .yaml, .properties
> 신호: ShiroFilterFactoryBean, filterChainDefinition, org.apache.shiro, ShiroFilterChainDefinition, SaInterceptor, SaRouter, @SaCheck, @RequiresPermissions, @RequiresRoles, cn.dev33
> 층: 5
> 문: filterChainDefinition, ShiroFilterChainDefinition , [urls], new SaInterceptor, SaRouter, AuthorizationAttributeSourceAdvisor , SaServletFilter
> 순서: Shiro 필터 줄 하나(먼저 맞는 것) → 메서드 애너테이션 → 본문

## shiro.first-match — 먼저 넣은 줄이 이긴다
> 신호: filterChainDefinition, addPathDefinition, chainDefinition, = anon, "anon"
- **확인**: 넣은 순서대로 이 주소에 처음 맞는 줄과 결정(`anon`, `authc`, `perms[...]`, `roles[...]`)을 적는다. `LinkedHashMap` 인지 본다.
- **뚫림**: `/** = anon` 이나 넓은 `anon` 이 위에 있다. `HashMap` 이면 순서가 보장되지 않는다.
- **막힘**: 처음 맞는 줄이 `authc`·`perms`·`roles` 다.

## shiro.no-rest — 안 적은 주소는 열려 있다
> 신호: filterChainDefinition, addPathDefinition, chainDefinition
- **확인**: 마지막에 `/** = authc` 가 있는지, `/admin/*`(한 단계)인지 `/admin/**` 인지 본다.
- **뚫림**: 이 주소가 어느 줄에도 맞지 않는다. Shiro 는 안 적힌 주소를 막지 않는다.
- **막힘**: 마지막 줄이 나머지를 막는다.

## shiro.version — 옛 버전은 주소 모양으로 지나간다
> 신호: shiro-spring, shiro-web, shiro-core, org.apache.shiro
- **확인**: 버전을 적는다. 1.5.3 보다 낮으면 `/admin/page/`(끝 `/`), `/x;/admin/page` 로, 1.6.0 보다 낮으면 `/admin/%3bpage` 로 지나가는 문제가 알려져 있다.
- **뚫림**: 낮은 버전이고, 막는 일을 Shiro 의 주소 규칙만 한다(메서드 애너테이션이나 본문 검사가 없다).
- **막힘**: 1.13.0 이상이거나 메서드 애너테이션이 같은 권한을 요구한다.

## shiro.annotation — 애너테이션을 켜는 설정
> 신호: @RequiresPermissions, @RequiresRoles, @RequiresAuthentication, @SaCheckLogin, @SaCheckRole, @SaCheckPermission
> 없음: AuthorizationAttributeSourceAdvisor, shiro-spring-boot, SaInterceptor, SaServletFilter
- **확인**: Shiro 는 `AuthorizationAttributeSourceAdvisor`(또는 스타터), Sa-Token 은 `new SaInterceptor()` 등록이 있어야 애너테이션이 동작한다.
- **뚫림**: 등록이 없다. 애너테이션은 장식이다.
- **막힘**: 등록이 있고 그 인터셉터가 이 주소에 걸린다.

## shiro.remember — user 는 "로그인 유지" 만으로도 통과한다
> 신호: "user", = user, rememberMe
- **확인**: 중요한 기능이 `authc` 가 아니라 `user` 로 걸려 있는지 본다.
- **뚫림**: 비밀번호 변경·결제 같은 기능이 `user` 다. 옛 버전의 기본 키(`cipherKey`)를 쓰면 남이 쿠키를 만들 수 있다.
- **막힘**: `authc` 이거나 키를 직접 정했다.

## shiro.sa-router — SaRouter 의 예외
> 신호: SaRouter, notMatch, SaInterceptor
- **확인**: `SaRouter.match("/**").notMatch(...)` 의 예외에 이 주소가 들어가는지, `check` 안에서 로그인만 보는지 역할까지 보는지 본다. 인터셉터의 `excludePathPatterns` 도 본다.
- **뚫림**: 예외에 들어간다. 관리 기능인데 `checkLogin` 뿐이다.
- **막힘**: 예외에 없고 `checkRole`·`checkPermission` 이 있다.
