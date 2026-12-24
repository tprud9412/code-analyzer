"""진입점별 인증 필요 여부 판정 (근거 포함).

판정:
  REQUIRED : 인증/권한 검사 근거가 명확함 (어노테이션, 보안 설정 경로 규칙, 인증 미들웨어/필터/인터셉터, 게이트웨이 인증)
  PUBLIC   : 명시적으로 인증 제외 (permitAll, @Public, excludePathPatterns, security="none" ...)
  LIKELY   : 추정 (상위 클래스/생성자의 세션 검사, 레거시 PHP 세션 체크 include 등)
  UNKNOWN  : 근거 없음

우선순위: 메서드 명시 > 클래스 명시 > 라우트 미들웨어 > 보안 설정 경로 규칙 > 인터셉터/필터 > 라우터 공통 미들웨어
          > 게이트웨이 인증 > 추정 규칙
"""
from __future__ import annotations

import re
from collections import defaultdict

from . import modules as M
from . import pathrules as PR
from . import sinks as S

REQ_ANNOS = {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "Authenticated", "RequiresAuthentication",
             "RequiresPermissions", "RequiresRoles", "RequiresUser", "login_required", "permission_required",
             "jwt_required", "user_passes_test", "staff_member_required", "auth_required", "token_required",
             "requires_auth", "UseGuards", "Roles", "Auth", "Authorized", "Authorize", "Security", "IsGranted",
             # Sa-Token / RuoYi / JeecgBoot / 사내 공통 프레임워크에서 흔한 이름
             "SaCheckLogin", "SaCheckRole", "SaCheckPermission", "SaCheckSafe", "SaCheckBasic", "SaCheckOr",
             "LoginRequired", "NeedLogin", "RequireLogin", "RequiresLogin", "CheckLogin", "LoginCheck", "Login",
             "UserLoginToken", "LoginUser", "AuthCheck", "CheckAuth", "Authentication", "RequireAuth", "Authenticate",
             "HasPermission", "HasRole", "HasAnyRole", "RequirePermission", "RequireRole", "PermissionCheck", "Permission",
             "AdminOnly", "AdminRequired", "Protected", "Secure", "Secured", "AuthRequired", "TokenRequired", "JwtAuth",
             "ApiAuth", "AccessControl", "PreAuth", "RequiresUser",
             # Python / Ruby / PHP 데코레이터·필터
             "admin_required", "staff_required", "superuser_required", "login_required_api", "fresh_jwt_required",
             "jwt_optional_required", "verify_jwt_in_request", "auth_token_required", "roles_required", "roles_accepted",
             "permissions_required", "http_auth_required", "requires_login", "authorized", "api_key_required",
             "require_api_key", "require_oauth", "oauth_required", "protected", "secured"}
PUB_ANNOS = {"PermitAll", "Public", "AllowAnonymous", "AnonymousAllowed", "SkipAuth", "NoAuth", "IgnoreAuth",
             "csrf_exempt_public",
             "Anonymous", "AnonymousAccess", "PassToken", "SkipLogin", "NoLogin", "NotLogin", "NoNeedLogin", "WithoutLogin",
             "AuthIgnore", "IgnoreToken", "IgnoreLogin", "LoginIgnore", "SaIgnore", "RequiresGuest", "IgnoreSecurity",
             "PublicApi", "PublicEndpoint", "Unsecured", "Unauthenticated", "NoAuthentication", "NoToken", "OpenApi",
             "NoAuthRequired", "AuthExempt", "auth_exempt", "public_route", "no_auth", "skip_auth", "allow_anonymous"}
# Laravel 미들웨어 이름: 인증 또는 인증을 전제하는 역할/권한/검증 미들웨어 (guest 는 비로그인 전용 = 공개)
_LARAVEL_AUTH_MW = re.compile(r"(?i)^(auth(\.\w+)?(:.*)?|admin\w*|role(:.*)?|roles?|permission(:.*)?|can:.+|ability:.+|abilities:.+|"
                              r"scopes?:.+|verified|twofactor|2fa|mfa|password\.confirm|staff|moderator|superadmin|"
                              r"auth\.(basic|session|jwt)|jwt(\.\w+)?|sanctum|passport|api_?key)$")
# HTTP 요청이 아닌 진입점: 로그인 인증 대상이 아님 (메시지 소비자 / 모바일 컴포넌트 / 데스크톱 IPC / 배치)
NON_HTTP_FW = {"message", "android", "ios", "electron", "cron", "scheduler", "batch", "cli", "task", "event", "ipc", "mq",
               "kafka", "rabbitmq", "sqs", "jms", "celery", "sidekiq", "quartz"}
# 라우트 단위 인증 적용 방식을 모두 모델링한 프레임워크 — 아무것도 안 걸리면 '인증 미적용(공개 추정)'
_MODELED_FW = {"express", "fastify", "koa", "hapi", "nestjs", "fastapi/flask", "flask", "fastapi", "starlette", "litestar",
               "bottle", "sanic", "aiohttp", "falcon", "tornado", "laravel", "slim", "rails", "sinatra", "grape", "gin", "echo",
               "fiber", "chi", "gorilla", "go", "net/http", "aspnet", "aspnet-minimal", "nextjs-api", "nextjs-page"}
# 테스트/예제 코드 안의 라우트 (운영 진입점 아님)
_TEST_PATH = re.compile(r"(?i)(^|/)(tests?|__tests__|spec|specs|testing|e2e|fixtures?|examples?|samples?|demo)(/|$)|"
                        r"\.(test|spec)\.[jt]sx?$|_test\.(go|py)$|(^|/)test_[^/]+\.py$|Tests?\.(java|kt|cs|php)$")
DECISIONS = {"permitAll": "PUBLIC", "anonymous": "PUBLIC", "authenticated": "REQUIRED", "fullyAuthenticated": "REQUIRED",
             "hasRole": "REQUIRED", "hasAnyRole": "REQUIRED", "hasAuthority": "REQUIRED", "hasAnyAuthority": "REQUIRED",
             "access": "REQUIRED", "denyAll": "REQUIRED", "rememberMe": "REQUIRED", "hasIpAddress": "REQUIRED"}
# 프로젝트 권한 데코레이터 이름 (role_required / permission_required / admin_only / requires_roles …)
_AUTHZ_DECO_RE = re.compile(r"(?i)^(\w*(role|perm\w*|admin|staff|superuser|owner|scope|group)s?_(required|only)|requires?_\w+|has_(role|perm\w*)|(role|perm\w*)s?_check\w*)$")
_ROUTE_DECOS = {"route", "get", "post", "put", "delete", "patch", "api_route", "websocket", "add_url_rule", "head", "options"}
GW_AUTH = {"tokenrelay", "jwt", "key-auth", "oauth2", "basic-auth", "openid-connect", "hmac-auth", "ldap-auth",
           "auth_request", "auth_basic", "auth_jwt", "jwt-auth", "acl"}


def _ant_regex(p: str) -> re.Pattern:
    p = p.strip()
    out, i = "", 0
    while i < len(p):
        if p.startswith("/**/", i):
            out += "(?:/.*)?/"             # Ant: /**/ 는 0개 이상 디렉터리 (/**/* 는 /queues 와도 맞음)
            i += 4
        elif p.startswith("**", i):
            out += ".*"
            i += 2
        elif p[i] == "*":
            out += "[^/]*"
            i += 1
        elif p[i] == "?":
            out += "."
            i += 1
        elif p[i] == "{":
            j = p.find("}", i)
            out += "[^/]+"
            i = j + 1 if j > 0 else i + 1
        else:
            out += re.escape(p[i])
            i += 1
    return re.compile("^" + out + "$")


def path_match(pattern: str, path: str) -> bool:
    if not pattern:
        return False
    norm = re.sub(r"\{[^}]*\}|:\w+|<[^>]*>", "VAR", path or "/")
    rx = _ant_regex(pattern if pattern.startswith("/") else "/" + pattern)
    return bool(rx.match(norm) or rx.match(norm.rstrip("/") + "/") or
                (pattern.endswith("/**") and norm.rstrip("/") == pattern[:-3].rstrip("/")))


def _ev(kind, detail, file="", line=0, repo="", code=""):
    return {"kind": kind, "detail": detail, "file": file, "line": line, "repo": repo, "code": code}


class AuthDetector:
    def __init__(self, g):
        self.g = g
        self.sv = M.services(g)                 # 한 저장소의 서비스들: 한 서비스의 설정은 다른 서비스에 걸리지 않는다
        self._near = {}
        self.path_rules = defaultdict(list)     # repo -> [pathrules.Rule] (적힌 순서대로)
        self.boot_apps = defaultdict(set)       # repo -> 따로 뜨는 서비스 모듈 (@SpringBootApplication 이 있는 폴더)
        self.inter_rules = defaultdict(list)    # repo -> [(include, exclude, ev)]
        self.router_mw = defaultdict(list)      # (repo, file, recv) -> [(line, ev)]
        self.app_mw = defaultdict(list)         # repo -> [ev]
        self.classes_by_fid = {}
        for lst in g.classes.values():
            for c in lst:
                for m in c["methods"]:
                    self.classes_by_fid[m] = c

    # ---------------------------------------------------------------- 수집
    def collect(self) -> None:
        g = self.g
        # 체인 호출(a.requestMatchers(..).permitAll().anyRequest().authenticated())은 모두 같은 라인에서 시작하므로
        # 수신자 텍스트가 짧은(체인 앞쪽) 호출이 먼저 오도록 정렬한다 → 선언 순서 = 평가 순서
        calls_sorted = sorted(enumerate(g.calls), key=lambda x: (g.funcs.get(x[1]["caller"], {}).get("file", ""),
                                                                 x[1]["line"], len(x[1]["recv"])))
        inter_lines, bare_inter, spring = set(), [], set()
        for _, c in calls_sorted:
            fn = g.funcs.get(c["caller"])
            if fn is None:
                continue
            repo, recv = fn["repo"], c["recv"]
            # Spring Security: 보안 체인을 만드는 함수의 본문을 순서대로 읽는다 (함수마다 한 번)
            if (c["name"] in PR.MATCHERS or c["name"] == "authorize") and fn["lang"] in ("java", "kotlin") and fn["id"] not in spring:
                spring.add(fn["id"])
                self._spring_chain(fn)
            # Spring MVC 인터셉터
            if c["name"] in ("addPathPatterns", "excludePathPatterns") and "addInterceptor" in recv:
                im = re.search(r"addInterceptor\(\s*(?:new\s+)?([\w.]+)", recv)
                iname = im.group(1) if im else recv
                if S.auth_like(iname):
                    pats = self._pattern_args(repo, fn["file"], [a["text"] for a in c["args"]])
                    inc = pats if c["name"] == "addPathPatterns" else []
                    exc = pats if c["name"] == "excludePathPatterns" else []
                    if c["name"] == "excludePathPatterns":
                        im2 = re.search(r"addPathPatterns\(([^)]*)\)", recv)
                        if im2:
                            inc = self._pattern_args(repo, fn["file"], re.split(r",(?![^(]*\))", im2.group(1)))
                    self.inter_rules[repo].append((inc, exc, _ev(
                        "interceptor", f"{iname}: 포함 {inc or '-'} / 제외 {exc or '-'}", fn["file"], c["line"], repo,
                        c["code"])))
                    inter_lines.add((repo, fn["file"], c["line"]))
            # registry.addInterceptor(new AuthInterceptor()) — 경로 지정이 없으면 모든 요청에 적용
            if c["name"] == "addInterceptor" and fn["lang"] in ("java", "kotlin") and c["args"]:
                iname = re.sub(r"^new\s+|\(.*$", "", c["args"][0]["text"].strip())
                if S.auth_like(iname.split(".")[-1]):
                    bare_inter.append((repo, fn, c, iname))
            # Apache Shiro: filterChainDefinitionMap.put("/api/**", "authc") / chainDefinition.addPathDefinition(..)
            if c["name"] in ("put", "addPathDefinition") and len(c["args"]) >= 2 and c["args"][0]["literal"] and \
                    c["args"][1]["literal"] and re.search(r"(?i)filterchain|chaindefinition|shiro|filterMap|definition", recv + " " + fn["name"]):
                from .configs import _shiro_decision
                pat, chain = _strip(c["args"][0]["text"]), _strip(c["args"][1]["text"])
                dec = _shiro_decision(chain)
                if dec and pat.startswith("/"):
                    self.path_rules[repo].append(PR.Rule([pat], dec, _ev("shiro", f"Shiro 필터 체인 {pat} = {chain}", fn["file"], c["line"], repo, c["code"])))
            # Spring Boot FilterRegistrationBean: reg.setFilter(new JwtFilter()); reg.addUrlPatterns("/api/*")
            if c["name"] in ("addUrlPatterns", "setUrlPatterns") and fn["lang"] in ("java", "kotlin"):
                body = " ".join(x["code"] for x in g._calls_by_caller.get(fn["id"], []))
                fm = re.search(r"(?:setFilter\(\s*|FilterRegistrationBean\s*(?:<[^>]*>)?\s*\(\s*)(?:new\s+)?([\w.]+)", body)
                if fm and S.auth_like(fm.group(1).split(".")[-1]):
                    pats = [x for a in c["args"] for x in (re.findall(r"[\"']([^\"']+)", a["text"]) or [])]
                    pats = [p[:-2] + "/**" if p.endswith("/*") else p for p in pats]
                    if pats:
                        self.inter_rules[repo].append((pats, [], _ev("filter-registration", f"FilterRegistrationBean {fm.group(1)} → {pats}",
                                                                     fn["file"], c["line"], repo, c["code"])))
            # Express/Koa router.use(auth)
            if c["name"] == "use" and fn["lang"] in ("javascript", "typescript", "tsx"):
                mws = [a["text"] for a in c["args"] if not a["literal"]]
                fulls = [self._inline_full(repo, fn["file"], c["line"], m) for m in mws]
                dh = self._deny_helpers(repo, fn["file"]) if fulls else set()
                inl = [x for x in fulls if self._inline_auth_mw(x, dh)]
                inline = bool(inl)
                if inline or any(S.auth_like(m.split("(")[0]) for m in mws):
                    ev = _ev("middleware", f"{recv}.use({', '.join(m[:40] for m in mws)})", fn["file"], c["line"],
                             repo, c["code"])
                    if any(re.search(r"(?i)admin\w{0,20}(?:token|key|secret|password|credential)", x) for x in inl):
                        ev["detail"] += " [관리자 자격 증명]"
                    a0 = c["args"][0]["text"].strip() if c["args"] else ""
                    path_lit = _strip(a0) if c["args"] and c["args"][0]["literal"] else ""
                    if not path_lit and a0[:1] == "`":
                        path_lit = self._js_tpl_path(repo, fn["file"], a0)
                        if path_lit is None:
                            continue      # 경로 범위를 못 풀면 전역 인증으로 넓히지 않음
                    path_lit = path_lit.rstrip("*") if path_lit else path_lit
                    self.router_mw[(repo, fn["file"], recv)].append((c["line"], ev, path_lit))
                    if recv in ("app", "server") and not path_lit:
                        self.app_mw[repo].append(ev)
        for repo, fn, c, iname in bare_inter:
            chained = any(x["name"] in ("addPathPatterns", "excludePathPatterns") and "addInterceptor(" in (x.get("recv") or "") and
                          iname.split(".")[-1] in x["recv"] for x in g._calls_by_caller.get(fn["id"], []))
            if not chained:
                self.inter_rules[repo].append((["/**"], [], _ev("interceptor", f"{iname}: 경로 지정 없음 → 모든 요청", fn["file"],
                                                               c["line"], repo, c["code"])))
        # 클래스 단위 전역 인증 필터
        #   Servlet @WebFilter("/*") / @WebFilter(urlPatterns = {"/api/*"}) 인증 필터
        #   JAX-RS @Provider ContainerRequestFilter (이름 바인딩 없으면 전역, 있으면 그 어노테이션이 붙은 리소스만)
        #   Spring @Component OncePerRequestFilter/GenericFilterBean/Filter 인증 필터 (모든 요청에 등록됨 → 거부 여부는 본문에 달림: LIKELY)
        self.name_bound = defaultdict(list)     # repo -> [(어노테이션 이름, ev)]
        self.global_filter = defaultdict(list)   # repo -> [ev] (LIKELY)
        for lst in g.classes.values():
            for c in lst:
                if not c["file"].endswith((".java", ".kt")):
                    continue
                if any(a["name"] in ("SpringBootApplication", "SpringCloudApplication", "EnableAutoConfiguration") for a in c["annotations"]):
                    self.boot_apps[c["repo"]].add(PR.module_of(c["file"]))
                anames = {a["name"] for a in c.get("annotations", [])}
                bases = " ".join(c.get("bases") or [])
                if not S.auth_like(c["name"]) and not re.search(r"(?i)auth|login|token|jwt|session|security|sso|permission", c["name"]):
                    continue
                if "WebFilter" in anames:
                    a = next(a for a in c["annotations"] if a["name"] == "WebFilter")
                    txt = " ".join(map(str, a.get("args", []))) + " " + " ".join(map(str, (a.get("kv") or {}).values()))
                    pats = [p[:-2] + "/**" if p.endswith("/*") else p for p in re.findall(r"(/[^\s\"',}\]]*)", txt)] or ["/**"]
                    self.inter_rules[c["repo"]].append((pats, [], _ev("webfilter", f"@WebFilter {c['name']} → {pats}", c["file"], c["line"], c["repo"])))
                elif re.search(r"\bContainerRequestFilter\b", bases) and ("Provider" in anames or "Component" in anames):
                    binds = sorted(anames - {"Provider", "Priority", "PreMatching", "Component", "Singleton", "ApplicationScoped",
                                             "Slf4j", "Named", "Inject", "Override", "SuppressWarnings", "Deprecated"})
                    ev = _ev("jaxrs-filter", f"JAX-RS 인증 필터 {c['name']}" + (f" (@{', @'.join(binds)} 가 붙은 리소스)" if binds else " (전역)"),
                             c["file"], c["line"], c["repo"])
                    if binds:
                        for b in binds:
                            self.name_bound[c["repo"]].append((b, ev))
                    else:
                        self.inter_rules[c["repo"]].append((["/**"], [], ev))
                elif re.search(r"\b(OncePerRequestFilter|GenericFilterBean|Filter|HandlerInterceptor\w*|AbstractAuthenticationProcessingFilter)\b", bases) and \
                        anames & {"Component", "Service", "Configuration"}:
                    self.global_filter[c["repo"]].append(_ev("global-filter", f"전역 등록 인증 필터 {c['name']} ({bases[:40]})", c["file"], c["line"], c["repo"]))
        # ASP.NET Core 전역 인증: FallbackPolicy = RequireAuthenticatedUser / Filters.Add(new AuthorizeFilter()) /
        # MapControllers().RequireAuthorization() — [AllowAnonymous] 가 없는 모든 엔드포인트에 적용
        self.cs_global = defaultdict(list)
        for repo, file in sorted({(f["repo"], f["file"]) for f in g.funcs.values() if f["file"].endswith(".cs")}):
            lines = g._file_lines(repo, file) or []
            txt = "\n".join(lines)
            m = re.search(r"FallbackPolicy\s*=\s*[^;]*RequireAuthenticatedUser|Filters\.Add\(\s*new\s+AuthorizeFilter|"
                          r"Map(Controllers|RazorPages|ControllerRoute|DefaultControllerRoute|Hub<[^>]*>)\([^;]*\)\s*\.RequireAuthorization\(", txt)
            if m:
                self.cs_global[repo].append(_ev("aspnet-global", f"전역 인증 정책: {m.group(0)[:80]}", file, txt.count("\n", 0, m.start()) + 1, repo))
        # Flask/Quart before_request (블루프린트/앱 단위 공통 검사)
        self.before_req = defaultdict(list)
        for fid, fn in g.funcs.items():
            for a in fn.get("annotations") or []:
                if a.get("name") in ("before_request", "before_app_request") and fn["lang"] == "python":
                    body = " ".join(c["code"] for c in g._calls_by_caller.get(fid, []))
                    if S.auth_like(fn["name"]) or re.search(r"(?i)abort\(\s*40[13]|login|session|token|jwt|unauthor|current_user|"
                                                            r"g\.user|Authorization", body + fn["name"]):
                        self.before_req[(fn["repo"], a.get("recv") or "app")].append(
                            _ev("before_request", f"{a.get('recv') or 'app'}.{a['name']} → {fn['name']}()", fn["file"], fn["line"], fn["repo"]))
        # NestJS 전역 가드 / APP_GUARD
        self.global_guard = defaultdict(list)
        for c in g.calls:
            fn = g.funcs.get(c["caller"])
            if not fn:
                continue
            if c["name"] == "useGlobalGuards" and any(S.auth_like(a["text"]) for a in c["args"]):
                self.global_guard[fn["repo"]].append(_ev("nest-global-guard", c["code"][:120], fn["file"], c["line"], fn["repo"], c["code"]))
            elif "APP_GUARD" in c["code"] or (c["name"] == "useClass" and "APP_GUARD" in c["code"]):
                self.global_guard[fn["repo"]].append(_ev("nest-app-guard", c["code"][:120], fn["file"], c["line"], fn["repo"], c["code"]))
        for fid, fn in g.funcs.items():
            # @Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] }) — 데코레이터 인자라 호출로 안 잡힘
            if fn["kind"] == "file" and fn["lang"] in ("typescript", "tsx", "javascript"):
                txt = "\n".join(g._file_lines(fn["repo"], fn["file"]) or [])
                gm = re.search(r"provide\s*:\s*APP_GUARD\s*,\s*use(?:Class|Existing)\s*:\s*(\w+)", txt)
                if gm and S.auth_like(gm.group(1)):
                    self.global_guard[fn["repo"]].append(_ev("nest-app-guard", f"APP_GUARD → {gm.group(1)}", fn["file"],
                                                             txt.count("\n", 0, gm.start()) + 1, fn["repo"], gm.group(0)))
        for fid, fn in g.funcs.items():
            if fn["kind"] == "file" and fn["lang"] in ("typescript", "tsx", "javascript"):
                for v, asg in (fn.get("assigns") or {}).items():
                    for a in asg:
                        if "APP_GUARD" in a.get("text", "") and S.auth_like(a.get("text", "")):
                            self.global_guard[fn["repo"]].append(_ev("nest-app-guard", a["text"][:120], fn["file"], a["line"], fn["repo"]))
        # Django REST framework 기본 권한 (settings.py REST_FRAMEWORK) / 로그인 미들웨어
        self.drf_default = defaultdict(list)     # repo -> [(걸리는 뷰의 종류: drf | django | "" 모두, ev)]
        for fid, fn in g.funcs.items():
            if fn["kind"] != "file" or fn["lang"] != "python" or "settings" not in fn["file"]:
                continue
            ftxt = "\n".join(g._file_lines(fn["repo"], fn["file"]) or [])
            for v in ("REST_FRAMEWORK", "MIDDLEWARE"):
                for a in (fn.get("assigns") or {}).get(v, []):
                    t = a.get("text", "")
                    am = re.search(rf"(?m)^{v}\s*=\s*([\[{{(].*?^[\]}})])", ftxt, re.S)     # 대입 텍스트가 잘려 있을 수 있음
                    if am:
                        t = am.group(1)
                    if v == "REST_FRAMEWORK" and re.search(r"DEFAULT_PERMISSION_CLASSES[^\]]*IsAuthenticated", t):
                        self.drf_default[fn["repo"]].append(("drf", _ev("drf-settings", "REST_FRAMEWORK.DEFAULT_PERMISSION_CLASSES = IsAuthenticated",
                                                                        fn["file"], a["line"], fn["repo"])))
                    if v == "MIDDLEWARE" and re.search(r"(?i)LoginRequired\w*Middleware", t):
                        # Django 가 주는 것은 DRF 뷰에 걸리지 않는다 (DRF 가 제 뷰를 login_required = False 로 표시한다). 직접 만든 것은 모든 뷰에 걸린다
                        self.drf_default[fn["repo"]].append(("django" if "django.contrib.auth.middleware.LoginRequiredMiddleware" in t else "",
                                                             _ev("django-middleware", "로그인 필수 미들웨어", fn["file"], a["line"], fn["repo"])))
        # Laravel 라우트 판정용 인덱스 (진입점마다 전체 호출을 훑던 것을 한 번만)
        self._calls_by_file_line = defaultdict(list)
        for c in g.calls:
            cf = g.funcs.get(c["caller"])
            if cf is not None:
                self._calls_by_file_line[(cf["repo"], cf["file"], c["line"])].append(c)
                nl = (c.get("recv") or "").count("\n")
                if nl:      # 여러 줄 체인 Route::get(...)\n->middleware('auth'): 호출 줄은 이름 줄, 라우트 줄(체인 시작)로도 색인
                    self._calls_by_file_line[(cf["repo"], cf["file"], c["line"] - nl)].append(c)
        for repo, xc in g.xconf.items():
            for s in xc.get("security", []):
                ch = PR.Chain(s["chain"], s.get("scope") or [], s.get("order", PR.LAST), PR.module_of(s["file"])) if s.get("chain") else None
                self.path_rules[repo].append(PR.Rule(s["patterns"], s["decision"], _ev(s["kind"], s["code"], s["file"], s["line"], repo, s["code"]),
                                                     frozenset(s.get("verbs") or ()), ch))
            for f in xc.get("filters", []):
                if S.auth_like(f["name"]) or S.auth_like(f["cls"].split(".")[-1]):
                    self.inter_rules[repo].append((f["paths"], [], _ev(
                        "servlet-filter", f"web.xml filter {f['name']} ({f['cls'].split('.')[-1]}) → {f['paths']}",
                        f["file"], f["line"], repo)))
            for it in xc.get("interceptors", []):
                if S.auth_like(it["cls"]):
                    self.inter_rules[repo].append((it["include"], it["exclude"], _ev(
                        "interceptor-xml", f"<mvc:interceptor> {it['cls']} 포함 {it['include']} 제외 {it['exclude']}",
                        it["file"], it["line"], repo)))

    @staticmethod
    def _inline_auth_mw(text: str, deny_helpers=()) -> bool:
        """인라인 미들웨어 함수 본문이 자격 증명(토큰·Authorization·세션)을 확인하고 401/403 으로 거부함.
        거부 응답을 같은 파일의 도우미(adminApiUnauthorized(res) → res.status(401))에 맡기는 경우도 거부로 본다"""
        s = (text or "").lstrip()
        is_fn = s.startswith(("(", "async", "function")) or s.split("=>", 1)[0].strip().isidentifier()
        if not is_fn or ("=>" not in s and not s.startswith(("function", "async function"))):
            return False
        # 문자열 리터럴 안의 단어(CORS 'Access-Control-Allow-Headers: Authorization' 등)는 근거에서 제외
        code = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "''", s)
        deny = bool(re.search(r"\b40[13]\b|[Uu]nauthori[sz]ed|[Ff]orbidden", code)) or \
            any(re.search(r"(?<![\w$.])" + re.escape(h) + r"\s*\(", code) for h in deny_helpers)
        return deny and bool(re.search(r"(?i)authori[sz]ation|bearer|token|jwt|api_?key|session|credential", code))

    def _deny_helpers(self, repo: str, file: str) -> set:
        """같은 파일에서 401/403 응답만 보내는 거부 도우미 함수 이름 (next() 로 통과시키지 않음)"""
        out = set()
        g = self.g
        ls = g._file_lines(repo, file) or []
        for f in g.funcs_in_file(repo, file):
            if f.get("kind") in ("file", "anon") or not f.get("name"):
                continue
            body = "\n".join(ls[f["line"] - 1:(f.get("end_line") or f["line"])])
            code = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "''", body)
            if re.search(r"\b40[13]\b", code) and not re.search(r"\bnext\s*\(", code):
                out.add(f["name"])
        return out

    def _inline_full(self, repo: str, file: str, line: int, text: str) -> str:
        """호출 인자 텍스트는 잘려 있으므로 인라인 함수는 소스에서 함수 범위 전체를 읽음"""
        s = (text or "").lstrip()
        if not s.startswith(("(", "async", "function")) and "=>" not in s[:60]:
            return text
        g = self.g
        for f in g.funcs_in_file(repo, file):
            if f.get("kind") == "anon" and line <= f["line"] <= line + 3:
                ls = g._file_lines(repo, file) or []
                full = "\n".join(ls[f["line"] - 1:(f.get("end_line") or f["line"])])
                i = full.find(s[:12])
                return full[i:] if i >= 0 else text
        return text

    def _js_tpl_path(self, repo: str, file: str, tpl: str):
        """`${adminApiPrefix}*` → 같은 파일 const 문자열로 풀이. 못 풀면 None"""
        val = tpl.strip().strip("`")
        lines = self.g._file_lines(repo, file) or []
        for _ in range(4):
            j = val.find("${")
            if j < 0:
                return val
            k = val.find("}", j)
            if k < 0:
                return None
            name = val[j + 2:k].strip()
            rep_v = None
            for l in lines:
                s = l.strip()
                for kw in ("const ", "let ", "var ", "export const "):
                    if s.startswith(kw + name):
                        rest = s[len(kw) + len(name):].lstrip()
                        if rest.startswith("=") and not rest.startswith("=="):
                            rest = rest[1:].strip()
                            if rest[:1] in ("'", '"', "`"):
                                e = rest.find(rest[0], 1)
                                if e > 0:
                                    rep_v = rest[1:e]
                        break
                if rep_v is not None:
                    break
            if rep_v is None:
                return None
            val = val[:j] + rep_v + val[k + 1:]
        return None if "${" in val else val

    def _pattern_args(self, repo: str, file: str, texts) -> list:
        """경로 패턴 인자들: "/api/**" 리터럴 / 상수 이름(LOGIN_PATH, Const.WHITE_LIST) / 배열·목록 식 안의 리터럴"""
        out = []
        for t in texts:
            t = (t or "").strip()
            if re.fullmatch(r"[\"'][^\"']*[\"']", t):
                out.append(_strip(t))
            elif re.fullmatch(r"[\w.]+", t) and not re.fullmatch(r"\d+", t):
                out += self._const_strings(repo, file, t.split(".")[-1])
            else:
                out += re.findall(r"[\"'](/[^\"']*|\*[^\"']*)[\"']", t)
        return out

    def _spring_chain(self, fn: dict) -> None:
        """스프링 보안 설정 함수 하나 → 경로 규칙. 체인이 맡은 주소(securityMatcher)와 @Order 도 함께 둔다"""
        repo, file = fn["repo"], fn["file"]
        ls = self.g._file_lines(repo, file)[max(0, fn["line"] - 1):fn["end_line"]]
        scope, rules, ignored = PR.spring_chain("\n".join(ls), lambda a: [p for p in self._pattern_args(repo, file, [a]) if p.startswith("/")], DECISIONS)
        c = self.classes_by_fid.get(fn["id"]) or {}
        order = next((o for annos in (fn["annotations"], c.get("annotations") or []) for a in annos if a["name"] == "Order" and
                      (o := _order(" ".join(map(str, a.get("args") or [])) + str((a.get("kv") or {}).get("value", "")))) is not None), None)
        if order is None:
            bases = " ".join(map(str, c.get("bases") or []))
            order = 3 if "ResourceServerConfigurerAdapter" in bases else 100 if "WebSecurityConfigurerAdapter" in bases else PR.LAST
        ch = PR.Chain(fn["id"], scope, order, PR.module_of(file))

        def rule(pats, dec, verbs, ln, what, chain):
            says = (",".join(sorted(verbs)) + " " if verbs else "") + ", ".join(pats)
            return PR.Rule(pats, dec, _ev("spring-security", f"web.ignoring() {says}" if chain is None else f"{says} → {what}", file, fn["line"] + ln, repo,
                                          ls[ln].strip()[:200] if ln < len(ls) else ""), verbs, chain)
        self.path_rules[repo] += [rule(*r, ch) for r in rules]
        self.path_rules[repo][:0] = [rule(*r, None) for r in ignored]

    def _const_strings(self, repo: str, file: str, name: str) -> list:
        """상수 이름의 문자열 값(들): static final String X = "/api/**"; / String[] X = {"/a", "/b"}; / List.of(...) / Arrays.asList(...)
        같은 파일 먼저, 다음은 같은 모듈, 없으면 레포의 Java/Kotlin 파일 (캐시)"""
        cache = self.__dict__.setdefault("_cs_cache", {})
        k = (repo, file, name)
        if k in cache:
            return cache[k]
        rx = re.compile(rf"\b{re.escape(name)}\s*(?::\s*[\w<>\[\]]+\s*)?=\s*(?:new\s+String\s*\[\s*\]\s*)?"
                        r"(\"[^\"]*\"|\{[^}]*\}|(?:List|Set|Arrays|Lists|ImmutableList|Sets)\.\w+\([^)]*\)|(?:listOf|arrayOf|setOf)\([^)]*\))")
        mod = PR.module_of(file)
        files = [file] + sorted({f["file"] for f in self.g.funcs_in_repo(repo) if f["file"].endswith((".java", ".kt"))
                                 and f["kind"] == "file" and f["file"] != file}, key=lambda x: (PR.module_of(x) != mod, x))
        out = []
        for fl in files:
            txt = "\n".join(self.g._file_lines(repo, fl) or [])
            if name not in txt:
                continue
            m = rx.search(txt)
            if m:
                out = [p for p in re.findall(r"\"([^\"]*)\"", m.group(1)) if p.startswith("/")]
                break
        cache[k] = out
        return out

    # ---------------------------------------------------------------- 판정
    def _anno_decision(self, annos, where, fn) -> tuple[str, dict] | None:
        for a in annos:
            nm = a["name"]
            argtxt = " ".join(map(str, a.get("args", []))) + " " + " ".join(map(str, a.get("kv", {}).values()))
            if nm in PUB_ANNOS or S.public_like(nm):
                return "PUBLIC", _ev("annotation", f"{where} @{nm}", fn["file"], a["line"], fn["repo"])
            if nm in ("PreAuthorize", "Secured", "RolesAllowed") and re.search(r"permitAll|isAnonymous|IS_AUTHENTICATED_ANONYMOUSLY|IS_ANONYMOUS", argtxt):
                return "PUBLIC", _ev("annotation", f"{where} @{nm}({argtxt.strip()[:60]})", fn["file"], a["line"], fn["repo"])
            if nm == "action" and "permission_classes" in (a.get("kv") or {}):
                # DRF @action(detail=…, permission_classes=[AllowAny]) — 클래스 permission_classes 보다 우선
                nm, argtxt = "permission_classes", str(a["kv"]["permission_classes"])
            if nm in ("permission_classes", "authentication_classes"):
                inner = argtxt.strip()
                if not re.search(r"\w", inner.replace("[", "").replace("]", "")) or "AllowAny" in inner or \
                        (re.search(r"OrReadOnly", inner) and getattr(self, "_cur_method", "") in ("GET", "HEAD", "OPTIONS")):
                    return "PUBLIC", _ev("drf", f"{where} @{nm}({inner[:60]})", fn["file"], a["line"], fn["repo"])
                return "REQUIRED", _ev("drf", f"{where} @{nm}({inner[:60]})", fn["file"], a["line"], fn["repo"])
            if nm in ("method_decorator", "decorator_from_middleware", "apply_decorators", "use") and S.auth_like(argtxt):
                return "REQUIRED", _ev("annotation", f"{where} @{nm}({argtxt.strip()[:60]})", fn["file"], a["line"], fn["repo"])
            if nm == "UseGuards" and not S.auth_like(argtxt):
                continue
            if nm == "ServletSecurity" and re.search(r"rolesAllowed|CONFIDENTIAL|DENY", argtxt):
                return "REQUIRED", _ev("annotation", f"{where} @ServletSecurity({argtxt.strip()[:60]})", fn["file"], a["line"], fn["repo"])
            if nm == "requires" and fn.get("lang") == "python" and a.get("args"):
                # Starlette @requires("authenticated") / @requires(["authenticated", "admin"])
                return "REQUIRED", _ev("annotation", f"{where} @requires({argtxt.strip()[:60]})", fn["file"], a["line"], fn["repo"])
            if nm in ("authenticated", "auth_basic") and fn.get("lang") == "python":
                # Tornado @tornado.web.authenticated / Bottle @auth_basic(check)
                return "REQUIRED", _ev("annotation", f"{where} @{nm}", fn["file"], a["line"], fn["repo"])
            if nm in REQ_ANNOS or S.auth_like(nm):
                return "REQUIRED", _ev("annotation", f"{where} @{nm}({argtxt.strip()[:60]})", fn["file"], a["line"],
                                       fn["repo"])
            if "dependencies" in a.get("kv", {}) and S.auth_like(argtxt):
                return "REQUIRED", _ev("annotation", f"{where} dependencies={a['kv']['dependencies'][:60]}",
                                       fn["file"], a["line"], fn["repo"])
        return None

    def mine(self, name: str, key, file: str, ev=lambda x: x) -> list:
        """모아 둔 장치 가운데 이 파일이 든 서비스에 걸리는 것 (적힌 순서 그대로)"""
        items = getattr(self, name).get(key)
        if not items:
            return []
        repo = key[0] if isinstance(key, tuple) else key
        k = (name, key, self.sv.near(repo, file), file.rsplit(".", 1)[-1])
        if k not in self._near:
            self._near[k] = [x for x in items if not ev(x).get("file") or self.sv.same(repo, ev(x)["file"], file)]
        return self._near[k]

    def mech_files(self) -> dict:
        """레포 → 인증 장치가 적힌 파일들"""
        out = defaultdict(set)
        evs = [r.ev for rs in self.path_rules.values() for r in rs] + [x[2] for xs in self.inter_rules.values() for x in xs] + \
              [x for d in (self.app_mw, self.global_guard, self.before_req, self.global_filter) for xs in d.values() for x in xs] + \
              [x[1] for d in (self.router_mw, self.drf_default, self.name_bound) for xs in d.values() for x in xs]
        for ev in evs:
            out[ev["repo"]].add(ev["file"])
        return out

    def _is_drf(self, fn: dict, c) -> bool:
        """Django REST framework 의 뷰인가 (장고의 로그인 미들웨어·DRF 기본 권한은 뷰의 종류에 따라 걸린다)"""
        return any(a["name"] == "api_view" for a in fn.get("annotations") or []) or \
            any(b.split(".")[-1].endswith(("APIView", "ViewSet", "ViewSetMixin")) for cc in (self.g._chain_of(c) if c else []) for b in cc.get("bases") or [])

    def decide(self, fid: str) -> dict:
        g = self.g
        fn = g.funcs[fid]
        e = g.entries[fid]
        repo, path = fn["repo"], (re.split(r"[#?]", e["path"] or "/")[0] or "/")   # /graphql#Query.x → /graphql
        evid = []
        c = self.classes_by_fid.get(fid)

        def result(status, ev, extra=()):
            return {"status": status, "decisive": ev, "evidence": [ev] + [x for x in extra if x is not ev][:5]}

        self._cur_method = (e.get("method") or "").upper()
        # 1. 메서드 어노테이션/데코레이터 (인터페이스에서 상속된 매핑이면 인터페이스 쪽도)
        annos = list(fn["annotations"])
        if e.get("anno_from") and e["anno_from"] in g.funcs:
            annos += g.funcs[e["anno_from"]]["annotations"]
        if fn["lang"] == "python":
            # 데코레이터는 아래에서 위로 적용된다: 라우트 등록(@app.route) 보다 위에 있는 인증 데코레이터는
            # 등록된 함수에 적용되지 않는다 (CVE-2026-35490 changedetection.io)
            rl = [a.get("line", 0) for a in annos if a.get("recv") and a["name"] in _ROUTE_DECOS]
            if rl:
                top = min(rl)
                bad = [a for a in annos if a.get("line", 0) < top and (a["name"] in REQ_ANNOS or S.auth_like(a["name"]) or
                                                                         _AUTHZ_DECO_RE.search(a["name"]))]
                if bad:
                    e["auth_order_issue"] = [a["name"] for a in bad]
                    annos = [a for a in annos if a not in bad]
        d = self._anno_decision(annos, "메서드", fn)
        if d:
            return result(*d)
        # 1-1. JAX-RS 이름 바인딩 인증 필터: @Secured(사용자 정의) 가 메서드/클래스에 붙음
        at = e.get("file") or fn["file"]
        nb = dict(self.mine("name_bound", repo, at, lambda x: x[1]))
        if nb:
            cann = [a["name"] for cc in (self.g._chain_of(c) if c else []) for a in cc["annotations"]]
            hit = next((x for x in [a["name"] for a in annos] + cann if x in nb), None)
            if hit:
                return result("REQUIRED", {**nb[hit], "detail": f"@{hit} → {nb[hit]['detail']}"})
        for p, dv in list((fn.get("param_defaults") or {}).items()) + list((fn.get("param_types") or {}).items()):
            dv = str(dv)
            if re.search(r"\b(Depends|Security)\(", dv) and S.auth_like(re.sub(r"^.*?(Depends|Security)\(", "", dv)):
                return result("REQUIRED", _ev("fastapi-depends", f"파라미터 {p} = {dv[:60]}", fn["file"], fn["line"], repo))
            if re.match(r"^(CurrentUser|AuthUser|LoggedInUser|User\w*Dep|TokenDep|CurrentActiveUser)$", dv):
                return result("REQUIRED", _ev("fastapi-depends", f"파라미터 {p}: {dv} (인증 의존성 별칭)", fn["file"], fn["line"], repo))
        for an in sum(fn.get("param_annos", []), []):
            if an in ("AuthenticationPrincipal", "CurrentUser", "LoginUser") or S.auth_like(an):
                evid.append(_ev("param", f"파라미터 @{an} (로그인 사용자 주입)", fn["file"], fn["line"], repo))
        # 2. 클래스
        if c:
            chain = self.g._chain_of(c)
            skipped = set(fn.get("skipped_filters") or [])     # Rails skip_before_action :authenticate_user!, only: [...]
            for cc in chain:
                d = self._anno_decision([a for a in cc["annotations"] if a["name"] not in skipped],
                                        f"클래스 {cc['name']}", {"file": cc["file"], "repo": cc["repo"]})
                if d:
                    return result(*d)
                attrs = cc.get("attrs", {})
                pc = attrs.get("permission_classes") or attrs.get("authentication_classes")
                if pc is not None and not re.search(r"[A-Za-z]", pc.replace("[", "").replace("]", "").replace("(", "").replace(")", "")):
                    return result("PUBLIC", _ev("drf", f"{cc['name']}.permission_classes = {pc} (빈 목록)", cc["file"], cc["line"], repo))
                if pc and re.search(r"OrReadOnly", pc) and self._cur_method in ("GET", "HEAD", "OPTIONS"):
                    return result("PUBLIC", _ev("drf", f"{cc['name']}.permission_classes = {pc} (읽기 허용)", cc["file"], cc["line"], repo))
                if pc:
                    if "AllowAny" in pc:
                        return result("PUBLIC", _ev("drf", f"{cc['name']}.permission_classes = {pc}", cc["file"], cc["line"], repo))
                    return result("REQUIRED", _ev("drf", f"{cc['name']}.permission_classes = {pc}", cc["file"], cc["line"], repo))
                gd = attrs.get("guards") or attrs.get("dependencies") or attrs.get("decorators") or attrs.get("method_decorators")
                if gd and any(S.auth_like(t) for t in re.findall(r"\w+", gd)):
                    # Litestar Controller.guards / Flask-RESTful method_decorators / Starlite dependencies
                    return result("REQUIRED", _ev("class-guards", f"{cc['name']} 클래스 guards/decorators = {gd[:60]}", cc["file"], cc["line"], repo))
                if any(b in ("LoginRequiredMixin", "PermissionRequiredMixin", "UserPassesTestMixin") for b in cc["bases"]):
                    return result("REQUIRED", _ev("mixin", f"{cc['name']}({', '.join(cc['bases'])})", cc["file"], cc["line"], repo))
            # Laravel 생성자 $this->middleware('auth')
            for cc in chain:
                for mid in self.g.methods.get((cc["repo"], cc["name"], "__construct"), []):
                    for call in g._calls_by_caller.get(mid, []):
                        if call["name"] == "middleware" and any(_mw_auth(a["text"]) for a in call["args"]):
                            return result("REQUIRED", _ev("laravel", f"{cc['name']} 생성자 middleware", g.funcs[mid]["file"],
                                                          call["line"], repo, call["code"]))
            # 생성자/초기화 훅에서 인증 호출 또는 로그인 확인 후 거부 (모든 액션보다 먼저 실행)
            #   CodeIgniter $this->api->auth() / if (!$this->session->userdata('logged_in')) redirect('login')
            #   Yii/Cake beforeAction·beforeFilter, Python __init__/dispatch, Java 생성자
            for cc in chain:
                for mname in ("__construct", "__init__", "initialize", "init", "beforeAction", "beforeFilter", "dispatch",
                              "_remap", "before", "setup", cc["name"]):
                    for mid in self.g.methods.get((cc["repo"], cc["name"], mname), []):
                        mf = g.funcs.get(mid)
                        if mf is None or mid == fid:
                            continue
                        for call in g._calls_by_caller.get(mid, []):
                            nm = call["name"]
                            if nm in ("__construct", "parent", "load", "library", "model", "helper", "database"):
                                continue
                            # 동사형 인증 호출만 (생성자의 DI·클라이언트 생성 new AuthClient() 같은 것은 제외)
                            if (S.auth_like(nm) and re.match(r"(?i)^(check|require|ensure|verify|validate|assert|must|auth|is_?log|"
                                                             r"login|authenticate|authorize|guard|protect)", nm)) or \
                                    re.match(r"(?i)^(auth|authenticate|authorize|check_?(auth|login|session|token|permission)\w*|"
                                                           r"require_?(login|auth|user)\w*|ensure_?(login|auth)\w*|verify_?(token|session)\w*|"
                                                           r"is_?logged_?in_?or_?\w+|login_?required)$", nm):
                                return result("REQUIRED", _ev("constructor", f"{cc['name']}.{mname}() 에서 인증 호출 {call['recv'] + '.' if call['recv'] else ''}{nm}()",
                                                              mf["file"], call["line"], repo, call["code"]))
                        bg = self._body_guard(mf, 1)
                        if bg:
                            return result("REQUIRED", {**bg, "detail": f"{cc['name']}.{mname}(): {bg['detail']}"})
        # 3. 라우트 미들웨어 (Express/Laravel)
        note = e.get("note", "")
        if note.startswith("미들웨어:"):
            mws = [m.strip() for m in note[5:].split(",")]
            pub = [m for m in mws if S.public_like(m)]
            am = [m for m in mws if not S.public_like(m) and (S.auth_like(m.split("(")[0]) or _mw_auth(m) or
                  any(S.auth_like(t) for t in re.findall(r"[A-Za-z_][\w:]*", m)))]
            # 라우트 단위 명시적 예외(AllowAnonymous / withoutMiddleware / auth:false / nopriv / unless·ignore 경로)는 그룹 인증보다 우선
            explicit = [m for m in mws if re.match(r"(?i)(AllowAnonymous|withoutMiddleware|public\(|optional_auth)", m)]
            if explicit:
                return result("PUBLIC", _ev("route-middleware", f"라우트 인증 예외 {', '.join(explicit)}", e["file"], e["line"], repo, e["code"]))
            if am:
                return result("REQUIRED", _ev("route-middleware", f"라우트 미들웨어 {', '.join(am)}", e["file"], e["line"], repo, e["code"]))
            if pub and not am:
                return result("PUBLIC", _ev("route-middleware", f"선택 인증/로그인 미들웨어 {', '.join(pub)}", e["file"], e["line"], repo, e["code"]))
        if e["framework"] in ("laravel", "php-router"):
            d = self._laravel_route(e, fn)
            if d:
                return result(*d)
        # 3-1. 프레임워크 전역 설정
        glob = self.mine("global_guard", repo, at) if e["framework"] == "nestjs" else self.mine("cs_global", repo, at) if fn["file"].endswith((".cs", ".cshtml")) else []
        if glob:
            return result("REQUIRED", glob[0])
        if e["framework"] in ("drf", "django"):
            kind = "drf" if e["framework"] == "drf" or self._is_drf(fn, c) else "django"
            dj = [x for x in self.mine("drf_default", repo, at, lambda x: x[1]) if x[0] in ("", kind)]
            if dj:
                return result("REQUIRED", dj[0][1], evid)
        if fn["lang"] == "python":
            for a in fn["annotations"]:
                recv = (a.get("recv") or "").split(".")[-1]
                br = self.mine("before_req", (repo, recv), at) or (self.mine("before_req", (repo, "app"), at) if recv else None)
                if br:
                    return result("REQUIRED", br[0], evid)
        # 4. 보안 설정 경로 규칙 (먼저 선언된 규칙 우선)
        for r in PR.pick(self.mine("path_rules", repo, at, lambda x: x.ev), lambda ps: any(path_match(p, path) for p in ps), PR.module_of(fn["file"]), self.boot_apps.get(repo, frozenset())):
            if PR.hits(r, self._cur_method) and any(path_match(p, path) for p in r.pats):
                return result(r.dec, r.ev, evid)
        # 5. 인터셉터/필터
        inter = self.mine("inter_rules", repo, at, lambda x: x[2])
        for inc, exc, ev in inter:
            if any(path_match(p, path) for p in exc):
                return result("PUBLIC", {**ev, "detail": "인증 인터셉터 제외 경로: " + ev["detail"]}, evid)
        for inc, exc, ev in inter:
            if any(path_match(p, path) for p in inc):
                return result("REQUIRED", ev, evid)
        # 6. 같은 라우터에 먼저 등록된 공통 미들웨어
        recv = re.match(r"\s*(\w+)\.", e.get("code", ""))
        for line, ev, pfx in self.router_mw.get((repo, e["file"], recv.group(1) if recv else ""), []):
            if line < e["line"] and (not pfx or path.startswith(pfx)):
                return result("REQUIRED", ev, evid)
            if line == e["line"] and self._cur_method == "USE":
                # 이 진입점이 곧 인증 미들웨어 (app.use(prefix, (req,res,next) => { 토큰 확인 … 401 })): 검사 자체
                return result("REQUIRED", {**ev, "detail": "이 미들웨어 자체가 인증 검사: " + ev["detail"]}, evid)
        amw = self.mine("app_mw", repo, at)
        if amw:
            evid.append({**amw[0], "detail": "앱 전역 미들웨어 (적용 순서 확인 필요): " + amw[0]["detail"]})
        # 7. 게이트웨이 인증
        ex = g.exposure.get(fid, {})
        for m in ex.get("matches", []):
            flt = (m["route"].get("filters") or "")
            names = [x.strip().split("=")[0] for x in re.split(r"[;,]", flt) if x.strip()]
            hit = [n for n in names if n.lower() in GW_AUTH or S.auth_like(n)]
            if hit:
                return result("REQUIRED", _ev("gateway", f"{m['route']['kind']} {m['route']['path']} 인증 필터 {hit}",
                                              m["route"]["file"], 0, m["route"]["repo"]), evid)
        # 7-1. 핸들러 본문 첫머리의 로그인 확인 (Next.js getServerSession, Sinatra halt 401, gqlgen ForContext, 레거시 PHP 세션 …)
        bg = self._body_guard(fn)
        if bg:
            return result("REQUIRED", bg, evid)
        # 8. 추정
        if evid:
            return result("LIKELY", evid[0], evid)
        gf = self.mine("global_filter", repo, at) if fn["lang"] in ("java", "kotlin") else []
        if gf:
            return result("LIKELY", gf[0])
        if c:
            for cc in self.g._chain_of(c)[1:]:
                if S.auth_like(cc["name"]):
                    return result("LIKELY", _ev("base-class", f"상위 클래스 {cc['name']} (인증 처리 추정)", cc["file"], cc["line"], repo))
            for cc in self.g._chain_of(c):
                for mid in self.g.methods.get((cc["repo"], cc["name"], "__construct"), []) + \
                        self.g.methods.get((cc["repo"], cc["name"], cc["name"]), []):
                    for call in g._calls_by_caller.get(mid, []):
                        if re.search(r"(?i)session|is_?log(ged)?_?in|check_?(auth|login)|login_?check", call["code"]):
                            return result("LIKELY", _ev("constructor", f"{cc['name']} 생성자 세션/로그인 검사",
                                                        g.funcs[mid]["file"], call["line"], repo, call["code"]))
        if e["framework"] == "php-file":
            for call in g._calls_by_caller.get(fid, []):
                if call["kind"] == "include":
                    # include 대상 파일이 실제로 세션 확인 후 종료(exit/die)하면 확정
                    bm = re.search(r"([\w.-]+\.php)", " ".join(a["text"] for a in call["args"]))
                    for f2 in ({f["file"] for f in g.funcs_in_repo(repo) if f["kind"] == "file" and
                                bm and f["file"].split("/")[-1] == bm.group(1)} if bm else set()):
                        t2 = "\n".join(g._file_lines(repo, f2) or [])
                        if re.search(r"(?is)if\s*\(\s*(!|empty\(|!isset\().{0,80}(\$_SESSION|is_?log|auth|user).{0,200}?\b(exit|die)\b", t2):
                            return result("REQUIRED", _ev("php-include", f"include {f2}: 세션 확인 후 종료", fn["file"], call["line"], repo, call["code"]))
                if call["kind"] == "include" and S.auth_like(" ".join(a["text"] for a in call["args"])):
                    return result("LIKELY", _ev("php-include", "인증/세션 체크 파일 include", fn["file"], call["line"], repo, call["code"]))
                if "$_SESSION" in call["code"] and re.search(r"(?i)header|exit|die|redirect|location", call["code"]):
                    return result("LIKELY", _ev("php-session", "세션 검사 후 리다이렉트/종료", fn["file"], call["line"], repo, call["code"]))
        # 9. 로그인 인증 대상이 아닌 진입점: HTTP 가 아님 / 테스트·예제 코드 / 직접 접근이 막힌 PHP 파일
        na = self._not_applicable(fn, e)
        if na:
            return {"status": "UNKNOWN", "sub": "N/A", "decisive": na, "evidence": [na]}
        return {"status": "UNKNOWN", "decisive": None, "evidence": []}

    # 강한 주체: 그 자체가 로그인 상태 (어떤 거부든 인증 검사)
    _BG_STRONG = re.compile(r"(?i)(\bsession\b|getServerSession|getSession|\bauth\(\)|is_?authenticated|logged_?in|isLoggedIn|"
                            r"ForContext|\$_SESSION|Auth::check|is_user_logged_in|current_?user|currentUser|"
                            r"(req|request|ctx|context|locals|ctx\.state)\.(user|session|auth|principal|identity)\b|"
                            r"context\[:current_user\]|\bprincipal\b|\bclaims\b|\bidentity\b|"
                            # Java/Spring/Servlet · Shiro · Rails/Devise · Laravel · CodeIgniter · Django · Go
                            r"getAuthentication\(|SecurityContextHolder|getUserPrincipal\(|getRemoteUser\(|isUserInRole\(|"
                            r"getSubject\(\)|isAnonymous|is_anonymous|user_signed_in\?|signed_in\?|logged_in\?|"
                            r"Auth::guest|auth\(\)->guest|auth\(\)->check|->logged_in\(|userdata\(|is_?guest|isGuest|"
                            r"request\.user\.is_authenticated|UserFromContext|FromContext\(|GetUser\(|MustGetUser)")
    # 약한 주체(user 등): 거부가 401/403/로그인 이동이어야 인증 검사 (404·일반 예외는 조회 실패일 수 있음)
    _BG_WEAK = re.compile(r"(?i)\b(user|token|jwt|auth)\b")
    _BG_EXIT_AUTH = re.compile(r"(?i)\b(401|403|unauthori[sz]ed|unauthenticated|forbidden|not_?authenticated|"
                               r"not_?logged_?in|login|signin|sign_in|AuthenticationError|AuthenticationException|"
                               r"PermissionDenied|AccessDenied\w*|Challenge|wp_die)\b|/login")
    _BG_EXIT_ANY = re.compile(r"(?i)\b(halt|raise|throw|abort|redirect|exit|die|return)\b")
    _BG_CALL = re.compile(r"(?i)^\s*(\$this->|await\s+|return\s+)?(\w+\.)?(authenticate!|authenticate_user!|require_login!?|require_user!?|"
                          r"ensure_logged_in|requireAuth\w*|ensureAuth\w*|checkLogin|check_login|requireLogin|auth_required|"
                          r"requireUser\w*|assertLoggedIn|must_login|auth_redirect|require_authentication|protected!|"
                          r"authorize!|requireSession|require_?(user_?)?session|ensure_?(user|session|signed_?in)\w*|"
                          r"verify_?(jwt|token|session)\w*|login_required!?|"
                          # Sa-Token / Shiro / 사내 공통 유틸 / Laravel / Django / Go
                          r"StpUtil\.check\w+|StpUtil\.checkLogin|SecurityUtils\.getSubject\(\)\.check\w+|checkPermission|"
                          r"checkRole|check_?permission|check_?role|requirePermission|require_?role|assertAuth\w*|"
                          r"authorize|Gate::authorize|\$this->authorize|verifyToken|validateToken|checkToken|check_?token|"
                          r"authenticateRequest|ensureAuthenticated|isAuthenticatedOrFail|mustAuth\w*|MustLogin|RequireLogin|"
                          r"LoginRequired|CheckAuth|checkAuth|check_?auth|auth_?check|loginCheck|chkLogin|chk_?login|sessionCheck|"
                          r"session_?check|is_?login_?check)(?![\w])")
    # 본문 앞에서 이미 위험한 일을 한 뒤의 검사는 보호가 아니다 (apollo resolver 가 실행 후 user 확인 등)
    _BG_DANGER = re.compile(r"\b(exec\w*|spawn\w*|system|popen|shell_exec|passthru|query|execute|eval|getoutput|check_output|"
                            r"Command|Start|run|write|send|fetch|unlink|rm|delete\w*|save|update\w*)\s*[(`]")

    _FO_COND = re.compile(r"(?i)^\s*(if|unless)\b.*(!\s*\$?[\w.>-]*(user|session|login|auth|token|account|member)\w*|"
                          r"empty\(\s*\$?[\w.>-]*(user|session|login|auth|token)|is_?null\(\s*\$?\w*(user|session)|"
                          r"\b(user|session|current_?user)\w*\s*(is\s+None|==\s*(nil|null|None)|===\s*(null|undefined)))")
    _FO_DENY = re.compile(r"(?i)\b(abort|redirect|throw|raise|exit|die|halt|deny|forbid\w*|unauthori[sz]ed|40[13]|login|"
                          r"show_error|show_404|http_response_code|header\s*\(|res\.status|HttpResponseForbidden)\b")

    # 인증 호출 결과를 변수에 받음: ok = await self.backend.authenticate(request) / user = verify_token(t)
    # 왼쪽(변수)과 오른쪽(호출 이름)을 나눠 검사 — 한 정규식으로 묶으면 공백이 긴 줄에서 역추적이 커진다
    _BG_ASSIGN_LHS = re.compile(r"^\s*(?:const\s+|let\s+|var\s+|final\s+\w+\s+|\$)?(\w+)\s*(?::[^=\n]*)?=(?!=)\s*(?:await\s+)?([\w.$>-]+)\s*\(")
    _BG_AUTH_FN = re.compile(r"(?i)(?:authenticate\w*|verify_?(?:jwt|token|session|auth)\w*|validate_?(?:token|session)\w*|"
                             r"check_?auth\w*|get_?current_?user\w*|getAuthenticatedUser\w*|authenticated_?user\w*)")

    @classmethod
    def _bg_assign(cls, st: str):
        m = cls._BG_ASSIGN_LHS.match(st)
        if m and cls._BG_AUTH_FN.fullmatch(re.split(r"[.>$-]", m.group(2))[-1]):
            return m.group(1)
        return None

    def _fail_open(self, seg: str, lines, i: int) -> bool:
        """'로그인 정보가 없으면 그냥 return' (거부 없이 빠져나감) — 생성자/헬퍼에서는 미로그인 통과를 뜻한다"""
        if not self._FO_COND.search(seg):
            return False
        win = " ".join(x.strip() for x in lines[i:i + 3])
        return bool(re.search(r"\breturn\b\s*(;|null|None|false|$|\})", win)) and not self._FO_DENY.search(win)

    def _body_guard(self, fn, depth=0):
        """본문 앞쪽(최대 13줄)에서 로그인 여부를 확인하고 거부(401/로그인 이동/예외/종료)하는 코드.
        위험 호출보다 먼저 와야 하고, 첫머리에서 부르는 프로젝트 헬퍼(protected! / requireUserId)는 한 단계 따라간다"""
        if fn.get("kind") == "file" and fn.get("lang") != "php":
            return None
        try:
            src = self.g._fn_src(fn) or ""
        except Exception:  # noqa: BLE001
            return None
        # 레거시 PHP 파일은 include/변수 준비 뒤에 세션 검사가 오는 경우가 많아 더 길게 본다
        nmax = 40 if fn.get("kind") == "file" else 13
        lines = [ln for ln in src.split("\n") if ln.strip() and not ln.strip().startswith(("//", "#", "*", "/*"))][:nmax]
        auth_vars = set()
        for i, ln in enumerate(lines):
            st = ln.strip()
            av = self._bg_assign(st)
            if av:
                auth_vars.add(av)
                continue
            seg = re.sub(r"^.*?\{\s*(?=if\b)", "", st) if i == 0 else st     # 한 줄 람다: (req,res) => { if (!req.user) …
            if i > 0 and self._BG_DANGER.search(seg) and not self._BG_CALL.match(seg):
                return None
            if depth >= 1 and self._fail_open(seg, lines, i):
                return None     # 생성자/헬퍼: 로그인 정보가 없으면 그냥 돌아감(통과) — if (!$user_id) return; → 인증 강제가 아님
            if self._BG_CALL.match(seg):
                # 생성자/헬퍼 문맥에서 이름만 인증 같은 프로젝트 함수(ensure_user_exists)는 본문을 확인한다
                hn = re.search(r"([\w!?]+)\s*\(", seg)
                hids = [h for h in self.g.by_name.get((fn["repo"], (hn.group(1) if hn else "").rstrip("!?")), [])[:3]
                        if h != fn["id"]] if depth >= 1 else []
                if hids and depth < 3 and not any(self._body_guard(self.g.funcs[h], depth + 1) for h in hids if h in self.g.funcs):
                    continue
                return _ev("body-guard", f"본문 인증 호출: {st[:80]}", fn["file"], fn["line"] + i, fn["repo"], st)
            hm = re.match(r"^\s*(?:await\s+|\$this->|self\.|this\.)?(\w+[!?]?)\s*(\(|$)", seg) if i > 0 and depth == 0 else None
            if hm and hm.group(1) not in ("if", "return", "unless", "for", "while", "try", "const", "let", "var", "end"):
                for hid in self.g.by_name.get((fn["repo"], hm.group(1)), [])[:3]:
                    hf = self.g.funcs.get(hid)
                    if hf is not None and hid != fn["id"]:
                        ev = self._body_guard(hf, depth + 1)
                        if ev:
                            return _ev("body-guard", f"본문 인증 헬퍼 {hm.group(1)}: {ev['detail']}", fn["file"],
                                       fn["line"] + i, fn["repo"], st)
            if not re.search(r"(?i)^\s*(if|unless|guard)\b|\bunless\b|\bor\s+(raise|abort|halt)\b", seg):
                continue
            if not re.search(r"(?i)!|\bnot\b|\bunless\b|==\s*(nil|null|None|false)|===\s*(null|undefined)|is\s+None|\bempty\(|"
                             r"\bcannot\(|\bdenies\(|is_?guest|isGuest|guest\(\)|isAnonymous|is_anonymous", seg):
                continue
            if re.search(r"(?i)\bcannot\(|\bdenies\(", seg) and re.search(r"(?i)\b(403|abort|redirect|forbidden|login|deny|exit|die)\b",
                                                                        " ".join(x.strip() for x in lines[i:i + 8])):
                return _ev("body-guard", f"본문 권한 확인 후 거부: {st[:80]}", fn["file"], fn["line"] + i, fn["repo"], st)
            if re.search(r"(?i)passw|passwd|\bpwd\b|password_hash|check_password|verify_password|bcrypt|compare\w*\(|credential", seg):
                continue    # 로그인 처리 자체의 자격 증명 확인 (if user is None or user.password != …) 은 '이미 로그인했는지' 검사가 아님
            win = " ".join(x.strip() for x in lines[i:i + 3])
            if auth_vars and re.search(r"\b(" + "|".join(map(re.escape, auth_vars)) + r")\b", seg) and \
                    (self._BG_EXIT_AUTH.search(win) or re.search(r"(?i)\b(raise|throw|abort|redirect\w*)\b", win)):
                return _ev("body-guard", f"본문 인증 호출 결과 확인 후 거부: {st[:80]}", fn["file"], fn["line"] + i, fn["repo"], st)
            if self._BG_STRONG.search(seg) and self._BG_EXIT_ANY.search(win) and \
                    not re.search(r"(?i)\b(404|not_?found)\b", win[:200]):
                return _ev("body-guard", f"본문 로그인 확인 후 거부: {st[:80]}", fn["file"], fn["line"] + i, fn["repo"], st)
            if self._BG_WEAK.search(seg) and self._BG_EXIT_AUTH.search(win):
                return _ev("body-guard", f"본문 로그인 확인 후 거부: {st[:80]}", fn["file"], fn["line"] + i, fn["repo"], st)
        return None

    # 예전 정규식 (?:\s*/\*.*?\*/|\s*//[^\n]*|\s*#[^\n]*|…)* 는 주석 줄이 많은 파일(MantisBT)에서 주석 한 줄을 여러 조각으로
    # 나누는 경우의 수가 지수적으로 늘어 멈췄다 → 머리말(주석·declare·namespace·use)은 선형으로 건너뛰고, 그 위치에서만 검사
    _PHP_GUARD_AT = re.compile(r"(?i)(?:defined\s*\(\s*['\"](BASEPATH|ABSPATH|_JEXEC|JPATH_BASE|SYSPATH|APPPATH|"
                               r"IN_\w+|\w+_INCLUDED|\w+_ROOT|\w+_PATH)['\"]\s*\)\s*(or|\|\|)\s*(exit|die)|"
                               r"if\s*\(\s*!\s*defined\s*\(\s*['\"]\w+['\"]\s*\)\s*\)\s*\{?\s*(exit|die|header))")
    _PHP_STMT = re.compile(r"(?i)(declare\s*\([^)]*\)\s*;|namespace\s+[^;{]+;|use\s+[^;]+;)")

    @classmethod
    def _php_direct_guard(cls, head: str) -> bool:
        """<?php 뒤 머리말(공백·주석·declare·namespace·use)을 건너뛴 첫 문장이 직접 접근 차단 검사인가 (선형 스캔)"""
        i = 0
        n = len(head)
        while i < n and head[i].isspace():
            i += 1
        if not head.startswith("<?php", i):
            return False
        i += 5
        while i < n:
            while i < n and head[i].isspace():
                i += 1
            if head.startswith("/*", i):
                j = head.find("*/", i + 2)
                if j < 0:
                    return False
                i = j + 2
            elif head.startswith("//", i) or head.startswith("#", i):
                j = head.find("\n", i)
                i = n if j < 0 else j + 1
            else:
                m = cls._PHP_STMT.match(head, i)
                if not m:
                    break
                i = m.end()
        return bool(cls._PHP_GUARD_AT.match(head, i))

    def _php_mvc_repo(self, repo: str) -> bool:
        cache = self.__dict__.setdefault("_mvc_cache", {})
        if repo not in cache:
            fws = set((self.g.inventory.get(repo) or {}).get("frameworks") or [])
            files = {f["file"] for f in self.g.funcs_in_repo(repo) if f["kind"] == "file" and f["lang"] == "php"}
            cache[repo] = bool(fws & {"laravel", "symfony", "codeigniter", "yii", "slim", "cakephp"} or
                               any(re.search(r"(?i)(^|/)(system/core/CodeIgniter\.php|application/config/routes\.php|artisan|"
                                             r"app/Config/Routes\.php|config/bundles\.php|yii)$", x) for x in files) or
                               any(x.endswith("artisan") for x in files))
        return cache[repo]

    def _not_applicable(self, fn, e):
        fw = (e.get("framework") or "").lower()
        if fw in NON_HTTP_FW:
            return _ev("non-http", f"HTTP 요청이 아닌 진입점({fw}) — 로그인 인증 대상 아님 (메시지 발행자·호출 앱의 신뢰 여부는 따로 확인)",
                       fn["file"], fn["line"], fn["repo"])
        if _TEST_PATH.search(fn["file"] or "") or _TEST_PATH.search(e.get("file") or ""):
            return _ev("test-code", "테스트/예제 코드 안의 라우트 — 운영 진입점 아님", e.get("file") or fn["file"], e.get("line") or fn["line"], fn["repo"])
        if fw == "php-file":
            head = "\n".join((self.g._file_lines(fn["repo"], fn["file"]) or [])[:120]).replace("\r", "")
            if self._php_direct_guard(head):
                return _ev("php-direct-guard", "직접 접근 차단 상수 검사(defined('BASEPATH') or exit 등) — URL 로 바로 실행되지 않는 포함 파일",
                           fn["file"], 1, fn["repo"])
            # 프론트 컨트롤러(index.php) 기반 MVC 앱의 뷰/언어/설정/라이브러리 파일은 URL 로 바로 실행되는 스크립트가 아님
            if self._php_mvc_repo(fn["repo"]) and re.search(
                    r"(?i)(^|/)(views?|templates?|layouts?|language|lang|config|system|libraries|helpers|models?|core|"
                    r"third_party|vendor|resources|storage|bootstrap|database|migrations|src|app|tests?)/", fn["file"]):
                return _ev("php-mvc-file", "프론트 컨트롤러(index.php) MVC 앱의 내부 파일(뷰·언어·설정·클래스) — URL 로 직접 실행되는 진입점 아님",
                           fn["file"], 1, fn["repo"])
        return None

    def _laravel_route(self, e, fn):
        g = self.g
        repo, file = e["repo"], e["file"]
        for c in self._calls_by_file_line.get((repo, file, e["line"]), []):
            if c["name"] in ("middleware", "withoutMiddleware"):
                if any(_mw_auth(a["text"]) for a in c["args"]):
                    return ("PUBLIC" if c["name"] == "withoutMiddleware" else "REQUIRED",
                            _ev("laravel", f"라우트 ->{c['name']}(...)", file, c["line"], repo, c["code"]))
        # 그룹: Route::middleware('auth')->group(function(){...})  /  Route::group(['middleware'=>'auth'], fn)
        # 라우트마다 전체 함수 + 전체 호출을 훑던 것을 색인으로: 같은 파일 함수 / 익명 함수를 넘긴 첫 호출의 호출자
        tgt_caller = self.__dict__.get("_tgt_caller")
        if tgt_caller is None:
            tgt_caller = self._tgt_caller = {}
            for x in g.calls:
                t = x.get("target")
                if t and t not in tgt_caller:
                    tgt_caller[t] = x["caller"]
        for f in g.funcs_in_file(repo, file):
            if f["kind"] == "anon" and f["line"] <= e["line"] <= f["end_line"]:
                for c in g._calls_by_caller.get(tgt_caller.get(f["id"], ""), []):
                    if c["name"] == "group" and f["line"] in (c["line"], c["line"] - (c.get("recv") or "").count("\n")) and (
                            S.auth_like(c["recv"]) or _mw_auth_recv(c["recv"]) or any("middleware" in a["text"] and (S.auth_like(a["text"]) or _mw_auth(a["text"])) for a in c["args"])):
                        return "REQUIRED", _ev("laravel", "auth 미들웨어 그룹 안의 라우트", file, c["line"], repo, c["code"])
        return None


def _strip(s: str) -> str:
    return (s or "").strip().strip("\"'`")


def _order(s: str):
    """@Order 값 → 숫자. 상수면 앞·뒤만 가린다"""
    s = s.strip()
    if s.lstrip("-").isdigit():
        return int(s)
    return -PR.LAST if "HIGHEST" in s else PR.LAST if "LOWEST" in s else None


def _mw_auth(text: str) -> bool:
    """미들웨어 인자 텍스트('auth' / ['auth:sanctum', 'verified'] / 'admin')에 인증·역할 미들웨어가 있는가"""
    names = re.findall(r"['\"]([^'\"]+)['\"]", text or "") or [_strip(text)]
    return any(S.auth_like(n.split(":")[0]) or _LARAVEL_AUTH_MW.match(n.strip()) for n in names if n)


def _mw_auth_recv(recv: str) -> bool:
    """체인 수신자 Route::domain(..)->middleware(['admin', 'verified'])->prefix(..) 의 middleware(...) 인자"""
    return any(_mw_auth(m) for m in re.findall(r"middleware\(\s*(\[[^\]]*\]|['\"][^'\"]+['\"])", recv or ""))


def detect_auth(g) -> None:
    det = AuthDetector(g)
    det.collect()
    g.auth = {}
    cnt = defaultdict(int)
    for fid in g.entries:
        r = det.decide(fid)
        g.auth[fid] = r
    # 레포(서비스가 여럿이면 이 서비스)에서 인증 장치(보안 설정·필터·인터셉터·미들웨어·가드·데코레이터·본문 검사)를 하나도 못 찾았으면
    # '미확인' 대신 '인증 장치 없음' — 적용 여부를 모르는 것이 아니라 코드에 인증 구현이 보이지 않는 것
    mech, seen = det.mech_files(), {}
    for fid, r in g.auth.items():
        if r["status"] in ("REQUIRED", "LIKELY", "PUBLIC"):
            mech[g.funcs[fid]["repo"]].add(g.entries[fid].get("file") or g.funcs[fid]["file"])

    def has_mech(repo: str, file: str) -> bool:
        k = (repo, det.sv.near(repo, file), file.rsplit(".", 1)[-1])
        if k not in seen:
            seen[k] = any(det.sv.same(repo, f, file) for f in mech.get(repo, ()))
        return seen[k]
    for fid, r in g.auth.items():
        repo = g.funcs[fid]["repo"]
        at = g.entries[fid].get("file") or g.funcs[fid]["file"]
        if r["status"] == "UNKNOWN" and not r.get("sub") and not has_mech(repo, at):
            fn = g.funcs[fid]
            where = f"이 서비스({det.sv.near(repo, at)})" if mech.get(repo) else "레포 전체"
            ev = _ev("no-auth-mechanism", f"{where}에서 인증 장치(보안 설정·필터·미들웨어·가드·인증 데코레이터·로그인 검사)를 찾지 못함 — "
                                          "게이트웨이/외부 프록시가 인증하는지 확인", fn["file"], fn["line"], repo)
            g.auth[fid] = {"status": "UNKNOWN", "sub": "NONE", "decisive": ev, "evidence": [ev]}
        elif r["status"] == "UNKNOWN" and not r.get("sub") and (g.entries[fid].get("framework") or "") in _MODELED_FW:
            # 인증 적용 방식을 전부 보는 프레임워크(라우트 미들웨어·데코레이터·가드·전역 설정)에서 아무것도 안 걸림 = 기본값 공개
            fn = g.funcs[fid]
            e = g.entries[fid]
            ev = _ev("unprotected", f"레포에는 인증 장치가 있지만 이 라우트에는 적용되지 않음 ({e.get('framework')}: 미들웨어·데코레이터·가드 없음)",
                     e.get("file") or fn["file"], e.get("line") or fn["line"], repo)
            g.auth[fid] = {"status": "UNKNOWN", "sub": "UNPROTECTED", "decisive": ev, "evidence": [ev]}
    for r in g.auth.values():
        cnt[r.get("sub") or r["status"]] += 1
    print(f"[graph] 인증 판정 {dict(cnt)}")
