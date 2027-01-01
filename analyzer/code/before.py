"""처리 함수 둘레에서 틀이 부르는 함수를 주소와 잇는다: 미들웨어 · 필터 · 가드 · before_action · 데코레이터 · Depends · 검증기 · 오류 처리기.

저장소 안에는 이 함수들을 부르는 줄이 없다. 이어 두지 않으면 그 안의 취약점이 '호출자 없음' 으로 밀린다: 로그인 토큰을 찾는 필터의 SQL 주입처럼
가장 먼저 도는 자리의 것이 맨 뒤로 간다. 걸리는 주소를 알면 그 주소에, 모든 요청에서 돌면 로그인 없이 닿는 주소 하나를 보기로 들어 잇는다."""
from __future__ import annotations

import re
from collections import defaultdict

from ..common import fault, is_test_file
from . import pathrules as PR
from . import sinks as S
from .pathrules import path_match
from .reqbuild import NOT_HTTP

FAM = {"javascript": "js", "typescript": "js", "tsx": "js", "java": "jvm", "kotlin": "jvm", "python": "py", "php": "php", "ruby": "rb", "go": "go", "csharp": "cs"}
_OUT = {"EXTERNAL": 0, "FRONTEND_CALLED": 1, "DIRECT_FILE": 1, "UNKNOWN": 2, "INTERNAL": 3, "NOT_ROUTED": 4}
_IN = {"PUBLIC": 0, "UNKNOWN": 1, "LIKELY": 2, "REQUIRED": 3}
_ASKS = frozenset(("req", "request", "ctx", "context", "c", "r", "w", "res", "environ", "env", "event", "exchange", "conn", "httpcontext", "servletrequest"))
LOGIN, ON_ERROR = "로그인할 때 부르는 함수", "오류가 났을 때 도는 함수"
_WHO = frozenset(("auth", "authentication", "authenticate", "authenticated", "authenticator", "login", "jwt", "token", "session", "signin", "bearer", "credential", "credentials", "apikey", "sso", "oauth"))
_MAY = frozenset(("permission", "permissions", "role", "roles", "authorize", "authorization", "policy", "csrf", "xsrf"))


def _t(fam: str, bases: str, names: str, why: str, takes: str = "", lead: str = "") -> tuple:
    return fam, frozenset(bases.split()), frozenset(names.split()), why, frozenset(takes.split()), lead


# 틀이 부르는 메서드: 언어 · 상위 클래스나 인터페이스 · 메서드 이름 · 언제 도는가 · (이 형의 인자를 받을 때만) · (이 글자로 시작하는 메서드도)
KINDS = [
    _t("jvm", "HandlerInterceptor HandlerInterceptorAdapter AsyncHandlerInterceptor WebRequestInterceptor", "preHandle postHandle afterCompletion", "요청마다 도는 인터셉터"),
    _t("jvm", "Interceptor AbstractInterceptor MethodFilterInterceptor", "intercept doIntercept", "요청마다 도는 인터셉터", "ActionInvocation"),
    _t("jvm", "Filter OncePerRequestFilter GenericFilterBean GenericFilter HttpFilter WebFilter GlobalFilter GatewayFilter ContainerRequestFilter ContainerResponseFilter "
              "AbstractAuthenticationProcessingFilter UsernamePasswordAuthenticationFilter BasicAuthenticationFilter AbstractPreAuthenticatedProcessingFilter AccessControlFilter "
              "AuthenticatingFilter FormAuthenticationFilter AuthorizationFilter PathMatchingFilter AdviceFilter ZuulFilter",
       "doFilter doFilterInternal filter attemptAuthentication successfulAuthentication unsuccessfulAuthentication getPreAuthenticatedPrincipal getPreAuthenticatedCredentials "
       "isAccessAllowed onAccessDenied createToken onPreHandle run", "요청마다 도는 필터"),
    _t("jvm", "HandlerMethodArgumentResolver", "resolveArgument", "처리 함수의 파라미터를 채우는 함수"),
    _t("jvm", "ConstraintValidator", "isValid", "받은 값을 확인하는 함수"),
    _t("jvm", "Validator SmartValidator", "validate", "받은 값을 확인하는 함수", "Errors BindingResult"),
    _t("jvm", "RequestBodyAdvice RequestBodyAdviceAdapter ResponseBodyAdvice", "beforeBodyRead afterBodyRead beforeBodyWrite", "본문을 읽고 쓸 때 도는 함수"),
    _t("jvm", "UserDetailsService UserDetailsManager ReactiveUserDetailsService JdbcUserDetailsManager", "loadUserByUsername findByUsername", LOGIN),
    _t("jvm", "AuthenticationProvider AbstractUserDetailsAuthenticationProvider DaoAuthenticationProvider AuthenticationManager ReactiveAuthenticationManager",
       "authenticate retrieveUser additionalAuthenticationChecks", LOGIN),
    _t("jvm", "AuthorizingRealm AuthenticatingRealm", "doGetAuthenticationInfo doGetAuthorizationInfo", LOGIN),
    _t("jvm", "AuthenticationSuccessHandler SimpleUrlAuthenticationSuccessHandler SavedRequestAwareAuthenticationSuccessHandler AuthenticationFailureHandler SimpleUrlAuthenticationFailureHandler "
              "AccessDeniedHandler AuthenticationEntryPoint LogoutHandler LogoutSuccessHandler", "onAuthenticationSuccess onAuthenticationFailure handle commence logout onLogoutSuccess",
       "로그인·로그아웃할 때 도는 함수", "HttpServletRequest ServerHttpRequest"),
    _t("jvm", "HandlerExceptionResolver ExceptionMapper ErrorWebExceptionHandler", "resolveException toResponse", "오류가 났을 때 도는 함수"),
    _t("cs", "ActionFilterAttribute IActionFilter IAsyncActionFilter IAuthorizationFilter IAsyncAuthorizationFilter AuthorizeAttribute ExceptionFilterAttribute IExceptionFilter IAsyncExceptionFilter "
             "ResultFilterAttribute IResultFilter IAsyncResultFilter IResourceFilter IAsyncResourceFilter IPageFilter IAsyncPageFilter FilterAttribute AuthorizationFilterAttribute",
       "OnActionExecuting OnActionExecuted OnActionExecutionAsync OnAuthorization OnAuthorizationAsync AuthorizeCore HandleUnauthorizedRequest IsAuthorized OnException OnExceptionAsync OnResultExecuting "
       "OnResultExecuted OnResultExecutionAsync OnResourceExecuting OnResourceExecuted OnResourceExecutionAsync OnPageHandlerExecuting OnPageHandlerExecutionAsync", "요청마다 도는 필터"),
    _t("cs", "IMiddleware", "InvokeAsync", "요청마다 도는 미들웨어"),
    _t("cs", "AuthenticationHandler AuthorizationHandler IAuthorizationHandler", "HandleAuthenticateAsync HandleChallengeAsync HandleRequirementAsync HandleAsync", "로그인·권한을 확인하는 함수"),
    _t("cs", "ValidationAttribute", "IsValid", "받은 값을 확인하는 함수"),
    _t("cs", "IModelBinder", "BindModelAsync BindModel", "처리 함수의 파라미터를 채우는 함수"),
    _t("cs", "HttpApplication", "Application_BeginRequest Application_AuthenticateRequest Application_PostAuthenticateRequest Application_AcquireRequestState Application_Error Session_Start", "요청마다 도는 함수"),
    _t("php", "FormRequest", "authorize rules prepareForValidation withValidator passedValidation messages attributes", "받은 값을 확인하는 클래스"),
    _t("php", "Rule ValidationRule ImplicitRule InvokableRule DataAwareRule", "passes validate __invoke", "받은 값을 확인하는 함수"),
    _t("php", "MiddlewareInterface", "process", "요청마다 도는 미들웨어"),
    _t("php", "AuthenticatorInterface AbstractAuthenticator AbstractLoginFormAuthenticator AbstractGuardAuthenticator AbstractFormLoginAuthenticator",
       "supports authenticate getCredentials getUser checkCredentials onAuthenticationSuccess onAuthenticationFailure start", LOGIN),
    _t("php", "UserProviderInterface UserProvider EloquentUserProvider DatabaseUserProvider", "loadUserByUsername loadUserByIdentifier retrieveByCredentials retrieveById retrieveByToken validateCredentials", LOGIN),
    _t("php", "Voter VoterInterface", "voteOnAttribute vote", "권한을 확인하는 함수"),
    _t("py", "BasePermission IsAuthenticated DjangoModelPermissions DjangoObjectPermissions", "has_permission has_object_permission", "권한을 확인하는 함수"),
    _t("py", "BaseAuthentication TokenAuthentication BasicAuthentication SessionAuthentication JWTAuthentication AuthenticationBackend ModelBackend BaseBackend RemoteUserBackend",
       "authenticate authenticate_credentials get_validated_token", LOGIN),
    _t("py", "BaseThrottle SimpleRateThrottle UserRateThrottle AnonRateThrottle", "allow_request get_cache_key", "요청마다 도는 횟수 제한"),
    _t("py", "BaseFilterBackend SearchFilter OrderingFilter", "filter_queryset", "목록을 거르는 함수"),
    _t("py", "Serializer ModelSerializer ListSerializer HyperlinkedModelSerializer", "validate create update to_internal_value run_validation", "받은 값을 확인하고 저장하는 함수", "", "validate_"),
    _t("py", "Form ModelForm FlaskForm BaseForm UserCreationForm AuthenticationForm", "clean save validate", "받은 값을 확인하는 함수", "", "clean_ validate_"),
    _t("py", "BaseHTTPMiddleware MiddlewareMixin", "dispatch process_request process_view process_response process_exception process_template_response __call__", "요청마다 도는 미들웨어"),
    _t("js", "CanActivate AuthGuard", "canActivate handleRequest getAuthenticateOptions", "요청마다 도는 가드"),
    _t("js", "NestInterceptor", "intercept", "요청마다 도는 인터셉터"),
    _t("js", "PipeTransform ValidationPipe", "transform", "받은 값을 바꾸는 함수"),
    _t("js", "ExceptionFilter BaseExceptionFilter", "catch", "오류가 났을 때 도는 함수"),
    _t("js", "NestMiddleware", "use", "요청마다 도는 미들웨어"),
    _t("js", "PassportStrategy", "validate", LOGIN),
    _t("js", "ValidatorConstraintInterface", "validate defaultMessage", "받은 값을 확인하는 함수"),
]
# 처리 함수가 든 클래스가 스스로 먼저 돌리는 것
OWN = {"php": {"__construct", "beforeFilter", "beforeAction", "before", "initialize", "_initialize", "init", "preDispatch", "beforeExecuteRoute"},
       "py": {"dispatch", "setup", "prepare", "initial", "initialize", "get_permissions", "get_authenticators", "check_permissions", "handle_exception", "on_finish", "test_func"},
       "cs": {"OnActionExecuting", "OnActionExecuted", "OnActionExecutionAsync", "OnException", "Initialize", "BeginExecute", "OnAuthorization", "OnPageHandlerExecuting"},
       "rb": {"process_action", "current_user", "current_ability", "default_url_options"}}
_PY_MARKS = {"before_request": "요청마다 먼저 도는 함수", "before_app_request": "요청마다 먼저 도는 함수", "before_first_request": "첫 요청에서 도는 함수", "on_request": "요청마다 먼저 도는 함수",
             "middleware": "요청마다 도는 미들웨어", "after_request": "요청마다 뒤에 도는 함수", "after_app_request": "요청마다 뒤에 도는 함수", "on_response": "요청마다 뒤에 도는 함수",
             "teardown_request": "요청마다 뒤에 도는 함수", "errorhandler": "오류가 났을 때 도는 함수", "app_errorhandler": "오류가 났을 때 도는 함수", "exception_handler": "오류가 났을 때 도는 함수",
             "context_processor": "화면을 만들 때마다 도는 함수", "app_context_processor": "화면을 만들 때마다 도는 함수", "url_value_preprocessor": "요청마다 먼저 도는 함수",
             "user_loader": LOGIN, "request_loader": LOGIN, "verify_password": LOGIN, "verify_token": LOGIN, "get_password": LOGIN, "user_lookup_loader": LOGIN, "token_in_blocklist_loader": LOGIN}
_PY_CALLS = {"before_request": 0, "before_app_request": 0, "after_request": 0, "teardown_request": 0, "register_error_handler": 1, "add_exception_handler": 1, "context_processor": 0, "user_loader": 0}
_JS_CALLS = {"param": "주소의 이 자리를 읽을 때마다 도는 함수", "setErrorHandler": "오류가 났을 때 도는 함수", "onError": "오류가 났을 때 도는 함수", "setNotFoundHandler": "없는 주소를 부르면 도는 함수",
             "notFound": "없는 주소를 부르면 도는 함수", "ext": "요청마다 도는 함수", "useGlobalGuards": "요청마다 도는 가드", "useGlobalInterceptors": "요청마다 도는 인터셉터",
             "useGlobalPipes": "받은 값을 바꾸는 함수", "useGlobalFilters": "오류가 났을 때 도는 함수"}
_NEST = {"UseGuards": "이 기능에 건 가드", "UseInterceptors": "이 기능에 건 인터셉터", "UsePipes": "이 기능에 건 파이프", "UseFilters": "이 기능에 건 오류 처리기"}
_ADVICE = {"ModelAttribute": "처리 함수보다 먼저 도는 함수", "InitBinder": "처리 함수보다 먼저 도는 함수", "ExceptionHandler": "오류가 났을 때 도는 함수"}
_ASPECT = {"Around", "Before", "After", "AfterReturning", "AfterThrowing"}
_BEANS = {"Component", "Service", "Provider", "ControllerAdvice", "RestControllerAdvice", "WebFilter", "Configuration", "Named", "ApplicationScoped", "Singleton", "Injectable", "Catch", "ValidatorConstraint",
          "Repository", "AutoConfiguration", "Bean"}
_GIVEN = frozenset(("next", "next_", "call_next", "callnext", "handler", "chain", "filterchain", "done", "cb", "callback", "get_response", "getresponse", "view", "res", "resp", "response", "reply", "metadata", "self", "cls"))          # 틀이 넣어 주는 것
_BORN = frozenset(("__construct", "initialize", "_initialize", "init", "Initialize", "constructor"))          # 객체를 만들 때 받는 것은 보낸 값이 아니다
_ROUTE_MARKS = {"route", "get", "post", "put", "delete", "patch", "head", "options", "api_view", "action", "websocket", "expose", "api_route"}


_PICK = frozenset(("some", "any", "or", "either", "one", "except", "unless", "optional", "maybe", "when", "skip", "if"))


def _slots(path: str) -> set:
    """/teams/:teamId/members → {teamId}"""
    out = set()
    for seg in path.split("/"):
        _, colon, name = seg.partition(":")
        n = next((i for i, ch in enumerate(name) if not (ch.isalnum() or ch == "_")), len(name))
        out |= {name[:n]} if colon and n else set()
    return out


def _picks(text: str) -> bool:
    """여럿 가운데 하나만 맞으면 되거나 건너뛰는 때가 있는 것인가: some(a, b) · lock.unless({ … }) · fastify.auth([a, b])"""
    i = text.find("(")
    while i >= 0 and not text.lstrip().startswith(("(", "async", "function")):
        j = i
        while j and (text[j - 1].isalnum() or text[j - 1] in "_$"):
            j -= 1
        if _PICK.intersection(S.words_in(text[j:i])) or text[j:i] == "auth" and text[i + 1:i + 2] == "[" and "," in text[i:] and "and" not in S.words_in(text[i:]):
            return True
        i = text.find("(", i + 1)
    return False


class Before:
    def __init__(self, det):
        self.det, self.g, self.ps, self.sv = det, det.g, det.off.passes, det.sv
        self.got, self.defd, self.deep, self.hit, self.placed = {}, {}, {}, defaultdict(set), set()
        self.each, self.wide = None, set()                   # 어느 기능 앞에서 도는지 모두 아는 함수 · 앱 전체에 건 함수
        self.alike: list | tuple = ()                        # 지금 거는 것이 함께 걸리는 다른 주소들
        self.fore, self.hung = defaultdict(set), None        # 함수 → 반드시 그 뒤에 도는 주소들 · fastify.decorate('이름', 함수) 로 틀에 달아 둔 것
        g = self.g
        # 한 함수를 여러 주소에 등록했으면 주소마다 하나: (진입점 함수, 몇 번째 다른 주소인가 — 대표 주소면 -1)
        self.http = sorted(((fid, i) for fid, e in g.entries.items() if fid in g.funcs and fid in g.auth for i in range(-1, len(e.get("alts") or ())) if self._web(self.at((fid, i)))), key=self._rank)
        self.order = {k: i for i, k in enumerate(self.http)}
        self.by_repo = defaultdict(list)
        for k in self.http:
            self.by_repo[g.funcs[k[0]]["repo"]].append(k)

    def at(self, k: tuple) -> dict:
        """그 주소의 기록"""
        e = self.g.entries[k[0]]
        return e if k[1] < 0 else e["alts"][k[1]]

    @staticmethod
    def _web(e: dict) -> bool:
        from .auth import NON_HTTP_FW
        return bool(e.get("path")) and str(e["method"]).upper() not in NOT_HTTP and (e.get("framework") or "").lower() not in NON_HTTP_FW

    def _rank(self, k: tuple) -> tuple:
        """밖에서 닿고 로그인이 없고 주소에 채울 자리가 없는 것부터"""
        g, e = self.g, self.at(k)
        au = (e.get("judged") if k[1] >= 0 else None) or g.auth[k[0]]
        return is_test_file(e["file"]), _OUT.get((g.exposure.get(k[0]) or {}).get("status"), 3), _IN.get(au["status"], 1), e["path"].count("{") + e["path"].count(":"), \
            e["method"] not in ("GET", "ANY"), e["path"].startswith("("), len(e["path"]), e["path"], k

    # ------------------------------------------------------------------ 담기
    def inside(self, fns: list) -> list:
        return [f for f in self._inner(fns) if f["id"] not in self.g.entries]

    def _inner(self, fns: list) -> list:
        """틀이 부르는 것은 돌려받은 안쪽 함수다: loadBy('name') → (req, res, next) => { … } · def deco(fn): def inner(…) · func trace(next) { return http.HandlerFunc(func(w, r) { … }) }"""
        g, out = self.g, []
        for f in fns:
            if f["id"] not in self.deep:
                a, z = f["line"], f.get("end_line") or f["line"]
                deep = [x for x in g.funcs_in_file(f["repo"], f["file"]) if x["id"] != f["id"] and x["kind"] != "file" and a <= x["line"] and (x.get("end_line") or x["line"]) <= z]
                own = not deep or self.asks(f)
                self.deep[f["id"]] = ([f] if own else []) + [x for x in deep if all(e["src"] == f["id"] and not own for e in g.rev.get(x["id"], ()))]
            out += self.deep[f["id"]]
        return out

    @staticmethod
    def asks(f: dict) -> bool:
        """요청을 받는 함수인가"""
        ps = [str(p).lstrip("$*&").split("=")[0].split(":")[0].strip().lower() for p in f.get("params") or []]
        return f["lang"] == "ruby" or any(p in _ASKS for p in ps) or any(w in str(t) for t in (f.get("param_types") or {}).values() if "=>" not in str(t) for w in ("Request", "Context", "Exchange"))          # 요청을 받는 함수를 받는 것은 공장이다: ownerBy(pick: (req: Request) => string)

    def put(self, fns: list, eid: tuple, why: str, at: tuple, code: str = "", sure: bool = True, path: str = "", itself: bool = False) -> None:
        """at: 거기 걸어 둔 자리 (repo, file, line) · path: 그 아래에 라우트가 없는 주소에 걸었으면 그 주소 · itself: 요청 객체를 받지 않아도 이 함수를 바로 부른다"""
        g = self.g
        fns = [f for f in fns if f and f["id"] in g.funcs and f.get("has_body", True) and f["kind"] != "file"]
        for f in [f for f in fns if f["id"] not in g.entries] if itself else self.inside(fns):
            k = f["id"]
            self.wide.update((k,) if self.each is not None else ())
            new = eid not in self.hit[k]
            self.hit[k].update((eid, *self.alike))
            cur = self.got.get(k)
            if cur is None or (not sure, not path, self.order[eid], at[1] != f["file"]) < (not cur["sure"], not cur["path"], self.order[(cur["eid"], cur["alt"])], cur["file"] != f["file"]):
                own = {i for i, p in enumerate(f.get("params") or []) if f["name"] in _BORN or str(p).lstrip("$*&").split("=")[0].split(":")[0].strip().lower() in _GIVEN or i > 1 and f["name"] == "handle" and f["lang"] == "php"}          # handle($request, $next, $role): 셋째부터는 라우트에 적은 글자다
                self.got[k] = {"eid": eid[0], "alt": eid[1], "why": why, "repo": at[0], "file": at[1], "line": at[2], "code": str(code or "")[:200], "sure": sure, "path": path, "own": own, "n": (cur["n"] if cur else 0) + new}
            elif new:
                cur["n"] += 1

    def best(self, repo: str, file: str, lang: str, want=None):
        """이 파일과 한 서비스에 있는 주소 가운데 가장 닿기 쉬운 것. want: 이런 것이 있으면 그것부터"""
        g, fam = self.g, FAM.get(lang)
        same = [x for x in self.by_repo.get(repo, ()) if FAM.get(g.funcs[x[0]]["lang"]) == fam]
        near = [x for x in same if self.sv.same(repo, file, g.funcs[x[0]]["file"])] or same
        return next((x for x in near if want(x)), None) or near[0] if want and near else near[0] if near else None

    def _login(self, k: tuple) -> bool:
        w = set(S.words_in(self.at(k)["path"]))
        return bool(w & {"login", "signin", "authenticate", "logon", "authentication"} or w >= {"sign", "in"} or self.at(k)["method"] == "POST" and w & {"token", "session", "sessions"}) and not w & {"logout", "refresh", "revoke"}

    def defs(self, repo: str, file: str, name: str) -> list:
        k = (repo, file, name)
        if k not in self.defd:
            self.defd[k] = self._named(repo, file, name.strip())
        return self.defd[k]

    def _named(self, repo: str, file: str, n: str) -> list:
        """미들웨어 자리에 적힌 글 → 함수들"""
        if not n:
            return []
        if n[:1] in "[{":                                    # { preHandler: check } · { preHandler: [a, b] } · [audit, lock]
            out = []
            for x in PR.split(n[1:].rstrip().removesuffix("]" if n[0] == "[" else "}")):
                key, colon, v = x.partition(":")
                if n[0] == "[":
                    out += self.defs(repo, file, x.strip())
                elif colon and key.strip().strip("'\"") in ("preHandler", "onRequest", "preValidation", "preParsing", "preSerialization", "onSend", "onError", "errorHandler", "onResponse", "pre", "method", "beforeHandle"):
                    out += self.defs(repo, file, v.strip())
                elif not colon and key.strip() in ("preHandler", "onRequest", "preValidation"):
                    out += self.defs(repo, file, key.strip())
            return out
        for w in ("Depends(", "Security("):
            if n.startswith(w):
                n = n[len(w):].split(",")[0].rstrip(") ").strip()
        root, top = n.split(".")[0].split("(")[0].removeprefix("new ").strip(), self.g.funcs.get(self.g.file_scope.get((repo, file)) or "") or {}
        if "." in n and FAM.get(top.get("lang")) == "js" and (got := self._hangs(repo, n.split("(")[0].rpartition(".")[2])):
            return got
        lone = "." in n.split("(")[0] and FAM.get(top.get("lang")) == "js" and root not in ("this", "require", "exports", "module") and \
            root not in (top.get("imports") or {}) and root not in (top.get("assigns") or {}) and not self.g.classes.get((repo, root))
        if lone and "(" not in n:
            return []                                        # 가져온 줄이 없는 조각 코드다: 같은 이름의 다른 함수에 잇지 않는다
        n = n.split(".bind(")[0]
        got = self.ps.defs(repo, file, n) if not lone else []          # fastify.auth([a, b], { relation: 'and' }): 넘긴 것만 읽는다
        if FAM.get(top.get("lang")) == "js" and "(" not in n and not any(self.asks(f) for f in got if f["id"] in self.g.funcs):
            got = got + self._made(top, n)
        if "(" in n and not n.startswith(("new ", "func@", "function", "async", "(")) and FAM.get(top.get("lang")) in ("js", "go", "py"):
            # loadBy('name'): 부른 것은 앱을 띄울 때 한 번 돌고, 돌려받은 함수가 요청마다 돈다. asyncHandler(load): 감싼 함수도 돈다
            i = n.find("(")
            got = [f for f in got if not self.asks(f) and any(x["id"] != f["id"] for x in self.inside([f]))] + \
                [f for a in PR.split(n[i + 1:PR.close(n, i)]) if a.strip().removeprefix("[").strip()[:1] not in "'\"`{[]0123456789" for f in (self.defs(repo, file, a.strip()) if a.strip() and a.strip() != n else []) if self.asks(f)]
        if not got and file.endswith(".php"):                # 'load' · 'role:admin' · Trace::class → Kernel.php 에 적은 클래스
            short = n.strip("'\"").split(":")[0] if n[:1] in "'\"" or "::class" not in n else n.split("::class")[0]
            cls = self.det.lara_names(repo).get(short, short).split("\\")[-1]
            got = [f for c in self.g.classes.get((repo, cls), []) for f in self.ps._of_class(c)]
        return got

    def _made(self, top: dict, n: str) -> list:
        """const ownsMemo = asyncHandler(async (req, res, next) => { … }): 감싸는 부르기에 넘긴 함수가 요청마다 돈다"""
        got = self.g.resolver.imported.expr(top, n.split(".")) if n.replace(".", "").replace("_", "").replace("$", "").isalnum() else None
        if not got or "(" not in got[1] or not ("=>" in got[1] or "function" in got[1]):
            return []
        at, _said, line = got
        fs = [f for f in self.g.funcs_in_file(at["repo"], at["file"]) if f["name"].startswith("<callback:") and line <= f["line"] <= line + 2 and self.asks(f)]
        return sorted(fs, key=lambda f: (f["line"], -(f.get("end_line") or 0)))[:1]

    # ------------------------------------------------------------------ 어디에 거는가를 아는 것
    def run(self) -> dict:
        if self.http:
            for step in (self._routes, self._marks, self._each, self._wide, self._js, self._regs, self._py, self._kinds):
                try:
                    step()
                except Exception as e:  # noqa: BLE001 — 여기서 못 이으면 그 함수들은 전처럼 '호출자 없음' 으로 남는다
                    fault(f"before.{step.__name__}", e)
        for k, b in self.got.items():                        # 로그인을 확인하는 함수 안의 것은 로그인하지 않은 요청에서도 돈다
            b["on"] = (self.each or {}).get(k) if k not in self.wide else None
            w = set(S.words_in(f"{self.g.funcs[k].get('cls') or ''} {self.g.funcs[k]['name']}"))
            b["pre"] = b["why"] == LOGIN or bool(w & _WHO) and not w & _MAY and "확인하는" not in b["why"]
        for f, on in self.fore.items():
            got = self.g.fore[f] = defaultdict(set)
            for fid, i in on:
                got[fid].add(i)
        return self.got

    def _every(self, on: set) -> dict:
        """주소들 → {기능: 그 기능의 모든 주소인가}"""
        n = defaultdict(int)
        for fid, _i in on:
            n[fid] += 1
        return {fid: x > len(self.g.entries[fid].get("alts") or ()) for fid, x in n.items()}

    # ------------------------------------------------------------------ 반드시 먼저 도는 것
    def _runs(self, repo: str, file: str, line: int, text: str) -> list:
        """이 글을 걸면 요청마다 반드시 도는 함수들. some(a, b) · lock.unless(…) 에 넘긴 것은 돌지 않을 수도 있다"""
        if text[:1] in ("{", "["):                           # { onRequest: [a], preHandler: b } · [a, b]
            hung = [(x.partition(":")[2] or x).strip() if text[0] == "{" else x.strip() for x in PR.split(text[1:].rstrip()[:-1])]
            return [f for x in hung if x for f in self._runs(repo, file, line, x)]
        return self._inner(self._here(repo, file, line, text if not _picks(text) else text[:text.find("(")] + "()"))

    def _hangs(self, repo: str, name: str) -> list:
        """fastify.decorate('ownsTask', async function (request, reply) { … }) 로 틀에 달아 둔 함수"""
        if self.hung is None:
            self.hung = defaultdict(list)
            for c in self.g.calls:
                if c["name"] == "decorate" and len(c["args"]) > 1 and c["args"][0]["literal"] and (at := self.g.funcs.get(c["caller"])):
                    self.hung[(at["repo"], c["args"][0]["text"].strip("'\"`"))].append((at["file"], c["line"], c["args"][1]["text"].strip()))
        return [f for file, line, t in self.hung.get((repo, name), ()) for f in self._here(repo, file, line, t)]

    def _routes(self) -> None:
        g = self.g
        for k in self.http:
            x, fn = self.at(k), g.funcs[k[0]]
            repo, at = fn["repo"], (fn["repo"], x["file"], x["line"])
            for m, f in x.get("mws") or ():
                self.put(self.defs(repo, f, m), k, "이 주소에 건 미들웨어", at, x["code"])
                for y in self._runs(repo, f, x["line"], m) if FAM.get(fn["lang"]) == "js" else ():
                    self.fore[y["id"]].update((k,) if y["id"] != k[0] else ())
            if fn["lang"] != "php":
                continue
            for c in self.det.calls_at(*at):          # Route::get(…)->middleware('load', Trace::class)
                for t in (y for a in c["args"] for y in (PR.split(a["text"].strip()[1:-1]) if a["text"].strip().startswith("[") else [a["text"]])) if c["name"] == "middleware" else ():
                    self.put(self.defs(repo, x["file"], t.strip()), k, "이 주소에 건 미들웨어", at, c["code"])
            for cc in self._chain(fn):                       # 컨트롤러의 생성자에 적은 $this->middleware('load')->only('show')
                for name, only, exc, f, line, code in self.det.actions.middlewares(cc):
                    if fn["name"] not in exc and (not only or fn["name"] in only):
                        self.put(self.defs(repo, cc["file"], name), k, "이 기능의 컨트롤러가 건 미들웨어", (repo, cc["file"], line), code)

    def _each(self) -> None:
        """여기까지는 주소나 기능에 하나씩 건 것이라 어느 기능 앞에서 도는지 모두 안다 → {기능: 그 기능의 모든 주소에 걸었는가}. 이 뒤로 앱 전체에 건 것은 보기 하나만 잇는다"""
        self.each = {}
        for k, on in self.hit.items():
            self.each[k] = self._every(on)

    def _chain(self, fn: dict) -> list:
        c = self.det.classes_by_fid.get(fn["id"]) or ((self.g.resolver.own_class(fn) or [None])[0] if fn.get("cls") else None)
        return self.g._chain_of(c) if c else []

    def _marks(self) -> None:
        """기능이나 그 클래스에 붙은 표시가 돌리는 것"""
        g = self.g
        done, all_ = set(), defaultdict(list)
        for x in self.http:
            all_[x[0]].append(x)
        for fid in self.http:
            fn = g.funcs[fid[0]]
            fam, chain, repo, at = FAM.get(fn["lang"]), self._chain(fn), fn["repo"], fn["file"]
            if fid[0] in done:
                continue                                     # 표시는 함수에 붙은 것이라 주소마다 다르지 않다
            done.add(fid[0])
            self.alike = all_[fid[0]]
            if fam in ("py", "js", "cs"):
                for a, file in [*((a, at) for a in fn.get("annotations") or []), *((a, cc["file"]) for cc in chain for a in cc.get("annotations") or [])]:
                    n, args, place = a["name"], [str(x) for x in a.get("args") or []], (repo, file, a.get("line") or fn["line"])
                    if fam == "py" and n == "method_decorator":          # @method_decorator(member_of("org"), name="post"): 그 메서드에만 걸린다
                        if (a.get("kv") or {}).get("name", "dispatch").strip("'\"") in ("dispatch", "as_view", "setup", fn["name"]):
                            for x in PR.heads(args[0]) if args else ():
                                self.put(self.defs(repo, file, x), fid, "이 기능에 붙은 데코레이터", place, f"@{n}({x})")
                    elif fam == "py" and n.split(".")[-1] not in _ROUTE_MARKS:
                        self.put(self.defs(repo, file, n), fid, "이 기능에 붙은 데코레이터", place, f"@{n}")
                    elif fam == "js" and n in _NEST:
                        for x in (y for t in args for y in PR.split(t)):
                            self.put(self.defs(repo, file, x.strip().removeprefix("new ").split("(")[0]), fid, _NEST[n], place, f"@{n}({x.strip()[:80]})")
                    elif fam == "cs" and n not in ("HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "Route", "ApiController", "Authorize", "AllowAnonymous"):
                        for x in [n] + [t.split("typeof(")[1].split(")")[0].strip() for t in args if "typeof(" in t]:
                            cs = g.classes.get((repo, x), []) or g.classes.get((repo, x + "Attribute"), [])
                            self.put([m for k in cs for m in self._methods(k)], fid, "이 기능에 붙은 필터", place, f"[{n}]")
            if fam == "rb":
                gone = set(fn.get("skipped_filters") or ())
                for a in [*(fn.get("annotations") or []), *(a for cc in chain[1:] for a in cc.get("annotations") or [])]:
                    if (a.get("kv") or {}).get("filter") and a["name"] not in gone:
                        ms = next((m for cc in chain if (m := g.methods.get((repo, cc["name"], a["name"])))), None) or [m for m in g.by_name.get((repo, a["name"]), []) if "/concerns/" in g.funcs[m]["file"]]
                        self.put([g.funcs[m] for m in ms[:2]], fid, "이 기능보다 먼저 도는 before_action", *self._filter_line(chain, a["name"]) or ((repo, at, fn["line"]), f"before_action :{a['name']}"))
            own = OWN.get(fam, ())
            for cc in chain if own else ():
                ms = [g.funcs[m] for m in cc["methods"] if m in g.funcs and g.funcs[m]["name"] in own and m != fid[0]]
                self.put(ms, fid, "이 기능보다 먼저 도는 함수", (cc["repo"], cc["file"], cc["line"]), f"class {cc['name']}")
            if fam == "py":
                self.put([g.funcs[d] for d in g.entries[fid[0]].get("deps") or () if d in g.funcs], fid, "Depends 로 먼저 도는 함수", (repo, at, fn["line"]), "Depends(…)")
        self.alike = ()

    def _filter_line(self, chain: list, name: str) -> tuple | None:
        """before_action :name 을 적은 줄"""
        for cc in chain:
            ls = self.g._file_lines(cc["repo"], cc["file"]) or []
            for i in range(cc["line"], min(cc.get("end_line") or len(ls), len(ls))):
                t = ls[i].strip()
                if t.split(" ")[0].split("(")[0].endswith(("_action", "_filter")) and not t.startswith("skip_") and ":" + name in t:
                    return (cc["repo"], cc["file"], i + 1), t
        return None

    def _wide(self) -> None:
        """앱 전체에 건 것 (everywhere.py 가 읽어 둔 자리)"""
        g, on = self.g, self.det.all.on
        for repo, ws in self.det.all.any.items():
            for w in ws:
                if w.get("late"):
                    continue
                maybe = None
                for fid in self.by_repo.get(repo, ()):
                    e = self.at(fid)
                    self.det._cur_method = (e.get("method") or "").upper()
                    got = on(w, g.funcs[fid[0]], e, e["path"])
                    if got:
                        break
                    maybe = maybe or (fid if got is None else None)
                else:
                    fid = maybe
                if fid:
                    ev = w["ev"]
                    self.put(w["fns"], fid, "요청마다 먼저 도는 함수", (ev["repo"], ev["file"], ev["line"]), ev["code"], maybe is not fid)

    def _looks(self, f: dict) -> bool:
        """요청이 보낸 번호나 로그인한 사람을 보는 함수인가. cors() 처럼 상관없는 것까지 모든 주소와 견주지 않는다"""
        t = "\n".join((self.g._file_lines(f["repo"], f["file"]) or [])[f["line"] - 1:f.get("end_line") or f["line"]])
        return any(w in t for w in (".param", ".query", ".body", ".user", ".auth", ".session", "locals", ".state", ".get(", ".var."))

    def _blind(self, x: str, repo: str, mws: list, there: dict, seat: str, k: tuple) -> bool:
        """router.use(check) 에 건 함수는 그 뒤에 적은 주소의 번호를 보지 못한다: check 안의 req.params.teamId 가 비어 있다. use('/:teamId', check) 이거나 mergeParams 를 켠 라우터면 본다"""
        if not there.get("use") or ":" not in self.at(k)["path"]:
            return False
        near = any(w in ln for ln in self.g._file_lines(repo, there["file"]) or () for w in ("mergeParams", "hono", "koa"))
        hid, f = _slots(self.at(k)["path"]) - _slots(seat if near else there["pfx"]), self.g.funcs[x]
        t = " ".join([*mws, *(self.g._file_lines(f["repo"], f["file"]) or [])[f["line"] - 1:f.get("end_line") or f["line"]]])
        return "aram" in t and any(ch in t for ch in hid) and bool(hid.intersection("".join(ch if ch.isalnum() or ch == "_" else " " for ch in t).split()))

    def _here(self, repo: str, file: str, line: int, text: str) -> list:
        """그 자리에 적은 함수이거나 이름이 가리키는 함수"""
        one = self.det.js._inline(repo, file, line, text)[0]
        return [one] if one else self.defs(repo, file, text)

    def _js(self) -> None:
        g, passed = self.g, self.det.js.passed
        for repo, file, c, mws, there in self.det.js.seen:
            if "interceptors" in there["recv"]:              # axios.interceptors.request.use: 보내는 쪽이다
                continue
            fns = [f for m in mws for f in self._here(repo, file, c["line"], m)]
            if not fns:
                continue
            there, maybe = {**there, "trail": g.routed.trail(repo, file, there["recv"], c["line"])}, None
            if close := [f["id"] for m in mws for f in self._runs(repo, file, c["line"], m) if self._looks(f)]:
                for k in self.by_repo.get(repo, ()):
                    if FAM.get(g.funcs[k[0]]["lang"]) == "js" and (got := passed(there, self.at(k), self.at(k)["path"]))[0] is True:
                        for x in close:
                            self.fore[x].update((k,) if x != k[0] and not self._blind(x, repo, mws, there, got[1], k) else ())
            for fid in self.by_repo.get(repo, ()):
                if FAM.get(g.funcs[fid[0]]["lang"]) != "js" or not self.sv.same(repo, file, g.funcs[fid[0]]["file"]):
                    continue
                got = passed(there, self.at(fid), self.at(fid)["path"])[0]
                if got and got != "":
                    break
                maybe = maybe or (fid if got is not None or there["app"] else None)          # 라우트보다 뒤에 건 것도 오류나 없는 주소에서 돈다
            else:
                fid = maybe
            if fid:                                          # app.use('/ftp', serveIndex): 그 아래에 라우트가 없으면 '/ftp' 가 곧 주소다
                self.put(fns, fid, "요청마다 도는 미들웨어", (repo, file, c["line"]), c["code"], maybe is not fid, there["pfx"] if maybe is fid and there["pfx"].startswith("/") and there["pfx"] != "/" else "")
        for c in g.calls:
            fn = g.funcs.get(c["caller"])
            if fn is None or FAM.get(fn["lang"]) != "js" or not c["args"]:
                continue
            repo, file = fn["repo"], fn["file"]
            if c["recv"] == "new" and c["name"].endswith("Strategy"):          # passport.use(new LocalStrategy(opts, (username, password, done) => { … }))
                if fid := self.best(repo, file, fn["lang"], self._login):
                    for a in c["args"]:
                        if not a["literal"] and not a["text"].lstrip().startswith("{"):
                            self.put(self._here(repo, file, c["line"], a["text"].strip()), fid, LOGIN, (repo, file, c["line"]), c["code"], False, itself=True)
                continue
            if c["name"] not in _JS_CALLS:
                continue
            fid = self.best(repo, file, fn["lang"], (lambda x, p=c["args"][0]["text"].strip("'\"`"): ":" + p in self.at(x)["path"] or "{" + p + "}" in self.at(x)["path"]) if c["name"] == "param" else None)
            name = c["args"][0]["text"].strip("'\"`") if c["name"] == "param" and c["args"][0]["literal"] else ""
            for f in (f for a in c["args"][1:] for f in self._runs(repo, file, c["line"], a["text"].strip())) if name else ():          # app.param('memoId', load) 은 그 파일에 적은 /memos/:memoId 앞에서만 돈다
                self.g.takes[f["id"]] = name
                self.fore[f["id"]] |= {k for k in self.by_repo.get(repo, ()) if self.at(k)["file"] == file and f":{name}" in self.at(k)["path"].replace("?", "/").split("/")}
            for a in c["args"] if fid else ():
                if not a["literal"]:
                    t = a["text"].strip()
                    self.put(self._here(repo, file, c["line"], t[4:].split("(")[0].strip() if t.startswith("new ") else t), fid, _JS_CALLS[c["name"]], (repo, file, c["line"]), c["code"], False)

    def _regs(self) -> None:
        """registry.addInterceptor(new X()).addPathPatterns("/a/**") · FilterRegistrationBean · web.xml · @WebFilter: 적어 둔 주소에만 건다"""
        g, regs = self.g, {}
        for c in g.calls:
            fn = g.funcs.get(c["caller"])
            if fn is None or FAM.get(fn["lang"]) != "jvm":
                continue
            recv, n = c["recv"] or "", c["name"]
            if n in ("addPathPatterns", "excludePathPatterns") and "addInterceptor(" in recv:
                name = recv[recv.find("addInterceptor(") + 15:]
            elif n == "addInterceptor" and c["args"]:
                name = c["args"][0]["text"]
            elif n in ("addUrlPatterns", "setUrlPatterns"):
                name = next((x["args"][0]["text"] for x in g._calls_by_caller.get(fn["id"], []) if x["args"] and (x["name"] == "setFilter" or x["recv"] == "new" and x["name"] == "FilterRegistrationBean")), "")
            else:
                continue
            name = name.strip().removeprefix("new ").split("(")[0].split(")")[0].strip()
            r = regs.setdefault((fn["id"], name), {"inc": [], "exc": [], "at": (fn["repo"], fn["file"], c["line"]), "code": c["code"], "cls": self.det._bean_kinds(fn, name)}) if name else None
            if r and n != "addInterceptor":
                ps = self.det._pattern_args(fn, [a["text"] for a in c["args"]])
                r["exc" if n == "excludePathPatterns" else "inc"] += [p[:-2] + "/**" if p.endswith("/*") and "PathPatterns" not in n else p for p in ps]          # 스프링 MVC 의 /* 는 한 칸이다
        todo = [(k, r) for r in regs.values() for x in dict.fromkeys(r["cls"]) for k in g.classes.get((r["at"][0], x.split(".")[-1].split("<")[0]), [])]
        for repo, xc in g.xconf.items():
            for f in xc.get("filters", []):
                todo += [(k, {"inc": [p[:-2] + "/**" if p.endswith("/*") else p for p in f["paths"]], "exc": [], "at": (repo, f["file"], f["line"]), "code": f["name"]}) for k in g.classes.get((repo, f["cls"].split(".")[-1]), [])]
            for it in xc.get("interceptors", []):
                cls = (xc.get("beans") or {}).get(it["cls"], it["cls"]).split(".")[-1]
                todo += [(k, {"inc": it["include"], "exc": it["exclude"], "at": (repo, it["file"], it["line"]), "code": it["cls"]}) for k in g.classes.get((repo, cls), [])]
        for (repo, _n), cs in g.classes.items():
            for k in cs:
                for a in k.get("annotations") or [] if k["file"].endswith((".java", ".kt")) else ():
                    if a["name"] == "WebFilter":
                        said = " ".join([*map(str, a.get("args") or []), *map(str, (a.get("kv") or {}).values())])
                        ps = [w.strip("\"'{}[]() ") for w in said.replace(",", " ").split() if w.strip("\"'{}[]() ").startswith("/")]
                        todo.append((k, {"inc": [p[:-2] + "/**" if p.endswith("/*") else p for p in ps], "exc": [], "at": (repo, k["file"], k["line"]), "code": f"@WebFilter {said[:80]}"}))
        for k, r in todo:
            fns, inc = self._methods(k), r["inc"] or ["/**"]
            self.placed.add(id(k))
            on = [fid for fid in self.by_repo.get(k["repo"], ()) if FAM.get(g.funcs[fid[0]]["lang"]) == "jvm" and self.sv.same(k["repo"], r["at"][1], g.funcs[fid[0]]["file"]) and any(
                path_match(x, self.at(fid)["path"]) for x in inc) and not any(path_match(x, self.at(fid)["path"]) for x in r["exc"])] if fns else []
            if on:
                self.put(fns, on[0], next(iter(self._why(k)), "요청마다 도는 함수"), r["at"], r["code"])
            for f in fns if r["inc"] else ():                # 주소를 골라 건 것은 그 주소들 앞에서 반드시 돈다
                self.fore[f["id"]].update(on)

    def _py(self) -> None:
        g = self.g
        for f in list(g.funcs.values()):
            if f["lang"] != "python" or f["kind"] == "file":
                continue
            for a in f.get("annotations") or ():
                n = a["name"].split(".")[-1]
                if n in _PY_MARKS and f["id"] not in g.entries and (fid := self.best(f["repo"], f["file"], "python", self._login if _PY_MARKS[n] == LOGIN else None)):
                    self.put([f], fid, _PY_MARKS[n], (f["repo"], f["file"], a.get("line") or f["line"]), f"@{a.get('recv') or 'app'}.{n}", False)
        for c in g.calls:
            i = _PY_CALLS.get(c["name"])
            fn = g.funcs.get(c["caller"]) if i is not None else None
            if fn is None or fn["lang"] != "python" or len(c["args"]) <= i:
                continue
            if fid := self.best(fn["repo"], fn["file"], "python"):
                self.put(self.defs(fn["repo"], fn["file"], c["args"][i]["text"]), fid, _PY_MARKS.get(c["name"], "오류가 났을 때 도는 함수"), (fn["repo"], fn["file"], c["line"]), c["code"], False)

    # ------------------------------------------------------------------ 클래스의 종류로 아는 것
    def _bases(self, c: dict) -> set:
        return {str(b).split("<")[0].split("(")[0].split("\\")[-1].split(".")[-1].strip() for cc in self.g._chain_of(c) for b in cc.get("bases") or ()}

    def _rows(self, c: dict) -> list:
        """이 클래스에서 틀이 부르는 메서드들 → [(메서드, 언제)]"""
        g, fam, out = self.g, None, []
        ms = [g.funcs[m] for m in c["methods"] if m in g.funcs]
        if not ms:
            return []
        fam, bases, annos = FAM.get(ms[0]["lang"]), None, {a["name"] for a in c.get("annotations") or ()}
        for fm, up, names, why, takes, lead in KINDS:
            if fm != fam:
                continue
            hit = [m for m in ms if m["name"] in names or lead and m["name"].startswith(tuple(lead.split()))]
            if not hit:
                continue
            bases = self._bases(c) if bases is None else bases
            if bases & up:
                out += [(m, why) for m in hit if not takes or any(str(t).split("<")[0].split(".")[-1] in takes for t in (m.get("param_types") or {}).values())]
        if fam == "jvm":
            for m in ms:
                got = {a["name"] for a in m.get("annotations") or ()}
                out += [(m, _ADVICE[x]) for x in _ADVICE if x in got and not got & {"RequestMapping", "GetMapping", "PostMapping"} and annos & {"ControllerAdvice", "RestControllerAdvice", "Controller", "RestController"}]
                out += [(m, "관심사로 끼워 넣은 함수 (@Aspect)")] if "Aspect" in annos and got & _ASPECT else []
        elif fam == "php" and "/middleware/" in "/" + c["file"].lower():
            out += [(m, "요청마다 도는 미들웨어") for m in ms if m["name"] in ("handle", "process", "__invoke") and len(m["params"]) > 1]
        elif fam == "py" and bases is None and any(a["name"].split(".")[-1] in ("validator", "field_validator", "model_validator", "root_validator") for m in ms for a in m.get("annotations") or ()):
            out += [(m, "받은 값을 확인하는 함수") for m in ms if any(a["name"].split(".")[-1] in ("validator", "field_validator", "model_validator", "root_validator") for a in m.get("annotations") or ())]
        return out

    def _methods(self, c: dict) -> list:
        return [m for m, _w in self._rows(c)] or self.ps._of_class(c)

    def _why(self, c: dict) -> list:
        return [w for _m, w in self._rows(c)]

    def _words(self, k: tuple) -> set:
        """이 기능과 그 클래스 머리에 적힌 이름들"""
        g, fn = self.g, self.g.funcs[k[0]]
        ls = g._file_lines(fn["repo"], fn["file"]) or []
        a = fn["line"] - 1
        while a > 0 and ls[a - 1:a] and ls[a - 1].strip()[:1] in ("@", "["):
            a -= 1
        said = ls[a:min(fn.get("end_line") or fn["line"], fn["line"] + 200)]
        for c in (g.resolver.own_class(fn) or [])[:1] if fn.get("cls") else ():
            top = min((g.funcs[m]["line"] for m in c["methods"] if m in g.funcs), default=c["line"] + 30)
            b = c["line"] - 1
            while b > 0 and ls[b - 1:b] and ls[b - 1].strip()[:1] in ("@", "["):
                b -= 1
            said = said + ls[b:max(top, c["line"] + 1)][:60]
        return set(re.split(r"\W+", "\n".join(said))) | {str(t).split("<")[0].split(".")[-1].lstrip("?") for t in (fn.get("param_types") or {}).values()}

    def _said(self, names: set) -> set:
        """저장소 어딘가에서 쓰는 이름들: new X() · 인자 · 어노테이션 · 설정 파일의 글"""
        g, out = self.g, set()
        for c in g.calls:
            if c["name"] in names:
                out.add(c["name"])
            for a in c["args"]:
                out |= names.intersection(a["idents"])
            if "<" in c["code"]:
                out |= {n for n in names if f"<{n}>" in c["code"]}
        for f in g.funcs.values():
            for a in f.get("annotations") or ():
                out |= {n for n in names if any(n in str(x) for x in [*(a.get("args") or ()), *(a.get("kv") or {}).values()])}
            if f["kind"] == "file":
                for xs in (f.get("assigns") or {}).values():
                    for a in xs:
                        out |= names.intersection(a.get("idents") or ())
                if f["lang"] == "python" and "settings" in f["file"] or f["file"].endswith(("Kernel.php", "bootstrap/app.php", "Provider.php")):
                    text = "\n".join(g._file_lines(f["repo"], f["file"]) or [])
                    out |= {n for n in names if n in text}
        for cs in g.classes.values():
            for c in cs:
                for a in c.get("annotations") or ():
                    out |= {n for n in names if any(n in str(x) for x in [*(a.get("args") or ()), *(a.get("kv") or {}).values()])}
        for xc in g.xconf.values():
            out |= names.intersection(str(v).split(".")[-1] for v in [*(xc.get("beans") or {}).values(), *(it.get("cls") for it in [*xc.get("filters", []), *xc.get("interceptors", [])])])
        return out

    def _kinds(self) -> None:
        g, todo = self.g, []
        for (repo, name), cs in g.classes.items():
            if repo not in self.by_repo:
                continue
            for c in cs:
                if id(c) in self.placed or is_test_file(c["file"]) or c["file"].endswith((".ts", ".js", ".tsx")) and any("@angular/" in ln for ln in (g._file_lines(repo, c["file"]) or [])[:60]):          # 화면의 가드 · 파이프다
                    continue
                rows = [(m, w) for m, w in self._rows(c) if m["id"] not in self.got and m["id"] not in g.entries]
                if rows:
                    todo.append((repo, name, c, rows))
        if not todo:
            return
        names = {n for _r, n, _c, _x in todo}
        by, short = defaultdict(list), {n.removesuffix("Attribute"): n for n in sorted(names)}
        for repo in dict.fromkeys(r for r, _n, _c, _x in todo):
            for fid in self.by_repo[repo]:
                for w in self._words(fid):
                    if w in names or w in short:
                        by[(repo, short.get(w, w) if w not in names else w)].append(fid)
        used = None
        for repo, name, c, rows in todo:
            at, lang = (repo, c["file"], c["line"]), rows[0][0]["lang"]
            for fid in by.get((repo, name), ()):
                for m, w in rows:
                    if w != LOGIN or lang == "python":       # 가입 화면이 UserService 를 쓴다고 그 주소에서 로그인하는 것은 아니다
                        self.put([m], fid, w, at, f"class {name}")
            rows = [(m, w) for m, w in rows if m["id"] not in self.got]
            if not rows:
                continue
            if not _BEANS.intersection(a["name"] for a in c.get("annotations") or ()) and "HttpApplication" not in self._bases(c):
                used = self._said(names) if used is None else used
                if name not in used and name.removesuffix("Attribute") not in used:
                    continue                                 # 만들어 두고 아무 데도 걸지 않은 것
            for m, w in rows:
                want = self._login if w == LOGIN else (lambda x: bool(self._words(x) & {"Valid", "Validated"})) if w.startswith("받은 값") and FAM.get(lang) == "jvm" else None
                if fid := self.best(repo, c["file"], lang, want):
                    self.put([m], fid, w, at, f"class {name}", False)
