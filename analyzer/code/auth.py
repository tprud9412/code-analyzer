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

from ..common import CHANGING, guarded, in_dirs, is_test_code, is_test_file, sample_dir, spared, unshipped
from . import modules as M
from . import pathrules as PR
from . import sinks as S
from .actions import Actions, action_id, hits
from .address import Here, route
from .abuse import words_of
from .anon import BEAN, EITHER, FULL, METHOD, Marks, echoed, of_ctx
from .callnos import CallNos
from .everywhere import Everywhere
from .gateoff import GateOff, strength
from .jsgates import JsGates
from .keys import kind
from .livewire import FRAME as LIVE, live_of
from .moreplaces import OPEN as _MORE_OPEN
from .mounts import covers
from .passes import Spared
from .pathrules import ant_regex, listed, outside, path_match
from .placed import placed
from .struts import applies
from .unwired import Unwired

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
_GATE_WORDS = {"auth", "login", "token", "jwt", "session", "security", "sso", "permission"}
_RIGHTS = frozenset(("role", "roles", "permission", "permissions", "scope", "scopes", "policy", "policies", "ability", "abilities", "privilege", "privileges", "right", "rights", "authority", "authorities", "acl", "allow"))
# HTTP 요청이 아닌 진입점: 로그인 인증 대상이 아님 (메시지 소비자 / 모바일 컴포넌트 / 데스크톱 IPC / 배치)
_VERBS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
NON_HTTP_FW = {"message", "android", "ios", "electron", "cron", "scheduler", "batch", "cli", "task", "event", "ipc", "mq", "chatbot",
               "kafka", "rabbitmq", "sqs", "jms", "celery", "sidekiq", "quartz"}
# 라우트 단위 인증 적용 방식을 모두 모델링한 프레임워크 — 아무것도 안 걸리면 '인증 미적용(공개 추정)'
_MODELED_FW = {"express", "fastify", "koa", "hapi", "nestjs", "fastapi/flask", "flask", "fastapi", "starlette", "litestar",
               "bottle", "sanic", "aiohttp", "falcon", "tornado", "laravel", "slim", "rails", "sinatra", "grape", "gin", "echo",
               "fiber", "chi", "gorilla", "go", "net/http", "aspnet", "aspnet-minimal", "nextjs", "nextjs-api", "nextjs-page",
               "serverless", "prestashop", "magento", "magento1", "opencart", "cakephp", "thinkphp", "drupal", "loopback", "adonis", "elysia", "worker", "deno", "bun", "vercel", "firebase",
               "firebase-call", "node-http", "vertx", "play", "beego", "cherrypy", "channels", "gradio", "streamlit", "chainlit", "grpc",
               "payload", "moleculer", "better-auth", "encore", "orpc", "ts-rest", "convex", "meteor", "feathers", "astro", "medusa", "sails", "n8n", "routing-controllers", *_MORE_OPEN}
DECISIONS = {"permitAll": "PUBLIC", "anonymous": "PUBLIC", "authenticated": "REQUIRED", "fullyAuthenticated": "REQUIRED",
             "hasRole": "REQUIRED", "hasAnyRole": "REQUIRED", "hasAuthority": "REQUIRED", "hasAnyAuthority": "REQUIRED",
             "access": "REQUIRED", "denyAll": "REQUIRED", "rememberMe": "REQUIRED", "hasIpAddress": "REQUIRED"}
# 프로젝트 권한 데코레이터 이름 (role_required / permission_required / admin_only / requires_roles …)
_AUTHZ_DECO_RE = re.compile(r"(?i)^(\w*(role|perm\w*|admin|staff|superuser|owner|scope|group)s?_(required|only)|requires?_\w+|has_(role|perm\w*)|(role|perm\w*)s?_check\w*)$")
_ROUTE_DECOS = {"route", "get", "post", "put", "delete", "patch", "api_route", "websocket", "add_url_rule", "head", "options"}
GW_AUTH = {"tokenrelay", "jwt", "key-auth", "oauth2", "basic-auth", "openid-connect", "hmac-auth", "ldap-auth",
           "auth_request", "auth_basic", "auth_jwt", "jwt-auth", "acl"}


def _ev(kind, detail, file="", line=0, repo="", code=""):
    return {"kind": kind, "detail": detail, "file": file, "line": line, "repo": repo, "code": code}


# 등록마다 다른 것 · 한 번의 판정에만 속하는 것
_OF_ADDRESS = ("method", "path", "framework", "file", "line", "code", "confidence", "note", "missed", "mw_at", "mws", "on", "early")
_OF_ONE = ("alts", "alt_paths", "missed", "mw_at", "mws", "on", "early", "gate_off", "auth_order_issue", "judged")


def to_front(g, e: dict, x: dict, r: dict) -> None:
    """진입점 e 의 다른 주소 x 를 대표로 올리고, 여태의 대표는 r 로 판정된 다른 주소로 내린다"""
    old = {k: e[k] for k in ("fid", "repo", *_OF_ADDRESS) if k in e} | {"judged": r}
    e["alts"] = [old if y is x else y for y in e["alts"]]
    for k in ("missed", "mw_at", "mws", "on", "early"):
        e.pop(k, None)
    e.update({k: x[k] for k in _OF_ADDRESS if k in x})
    e["alt_paths"] = [(y["method"], y["path"]) for y in e["alts"]]
    g._entries_ver = g.__dict__.get("_entries_ver", 0) + 1


_WHO_FILLS = re.compile(r"(?i)user|member|login|auth|session|account|principal")
_URL_ONLY = frozenset(("flask", "django", "drf", "bottle", "falcon", "tornado", "aiohttp", "pyramid"))          # 처리 함수에 주소의 변수만 넘겨 주는 파이썬 틀


class AuthDetector:
    GW_AUTH, path_match = GW_AUTH, staticmethod(path_match)

    def __init__(self, g):
        self.g = g
        self.sv = M.services(g)                 # 한 저장소의 서비스들: 한 서비스의 설정은 다른 서비스에 걸리지 않는다
        self._near, self._spaces = {}, {}
        self.path_rules = defaultdict(list)     # repo -> [pathrules.Rule] (적힌 순서대로)
        self.boot_apps = defaultdict(set)       # repo -> 따로 뜨는 서비스 모듈 (@SpringBootApplication 이 있는 폴더)
        self.inter_rules = defaultdict(list)    # repo -> [(include, exclude, ev)]
        self.router_mw = defaultdict(list)      # repo -> [{ev, pfx, file, recv, line, trail, app}]: router.use(auth)
        self.tricks: dict[tuple, dict] = {}     # (레포, 검사의 파일, 줄) -> 주소를 다르게 적어 그 검사를 지나가는 방법과 그렇게 닿는 기능들
        self._stood: dict[int, tuple] = {}      # 근거 -> 지금 보는 기능을 막은 검사들과 그때의 주소
        self.idle_mw = defaultdict(list)        # repo -> [(걸리는 주소, 빼는 주소, 까닭, router_mw 와 같은 자리 또는 None)]: 걸려 있지만 아무도 막지 않는 검사
        self.classes_by_fid = {}
        self.off, self._aliases, self._lara, self._off, self.actions = GateOff(self), {}, {}, [], Actions(g)
        self.unwired = Unwired(g, self.sv, self.off)
        self.js, self.all = JsGates(self), Everywhere(self)
        self._fills = None                                   # 레포 → 파라미터를 채우는 것들 (HandlerMethodArgumentResolver)
        self.hooks, self._marks, self._no_marks, self._marked_by = {}, {}, Marks((), ()), {}          # 근거 → 그 인터셉터의 검사 함수들 · 붙은 표시의 모음 · 아무 표시도 없는 기능
        for lst in g.classes.values():
            for c in lst:
                for m in c["methods"]:
                    self.classes_by_fid[m] = c
        self.classes_by_fid.update(g.heirs())

    # ---------------------------------------------------------------- 수집
    def collect(self) -> None:
        g = self.g
        # 체인 호출(a.requestMatchers(..).permitAll().anyRequest().authenticated())은 모두 같은 라인에서 시작하므로
        # 수신자 텍스트가 짧은(체인 앞쪽) 호출이 먼저 오도록 정렬한다 → 선언 순서 = 평가 순서
        calls_sorted = sorted(enumerate(g.calls), key=lambda x: (g.funcs.get(x[1]["caller"], {}).get("file", ""),
                                                                 x[1]["line"], len(x[1]["recv"])))
        bare_inter, spring, regs = [], set(), {}
        placed, unread = defaultdict(set), set()             # 레포 → 등록한 자리를 읽은 인터셉터 · 무엇을 등록하는지 읽지 못한 레포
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
                idle = self._bean_idle(fn, iname)
                if idle or self._bean_gate(fn, iname):
                    pats = self._pattern_args(fn, [a["text"] for a in c["args"]])
                    reg = regs.setdefault((fn["id"], iname, c["line"] - recv[max(0, recv.find("addInterceptor")):].count("\n")), {"inc": [], "exc": [], "at": (repo, fn["file"], c["line"], c["code"]), "idle": idle})
                    reg["inc" if c["name"] == "addPathPatterns" else "exc"] += pats
            # registry.addInterceptor(new AuthInterceptor()) — 경로 지정이 없으면 모든 요청에 적용
            if c["name"] == "addInterceptor" and fn["lang"] in ("java", "kotlin") and c["args"] and "InterceptorRegistry" in g._fn_src(fn):       # OkHttp · MyBatis 의 것은 들어오는 요청과 상관없다
                iname = re.sub(r"^new\s+|\(.*$", "", c["args"][0]["text"].strip())
                kinds = [x for x in self._bean_kinds(fn, iname) if (repo, x.split(".")[-1]) in g.classes]
                placed[repo].update(x.split(".")[-1] for x in kinds)
                if not kinds:
                    unread.add(repo)
                if self._bean_idle(fn, iname):
                    if "PathPatterns" not in "\n".join((g._file_lines(repo, fn["file"]) or [])[c["line"] - 1:c["line"] + 4]).split(";")[0]:
                        self.idle_mw[repo].append((["/**"], [], self._bean_idle(fn, iname), None))
                elif self._bean_gate(fn, iname):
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
                idle = self._bean_idle(fn, fm.group(1)) if fm else None
                if fm and (idle or self._bean_gate(fn, fm.group(1))):
                    pats = [x for a in c["args"] for x in (re.findall(r"[\"']([^\"']+)", a["text"]) or [])]
                    pats = [p[:-2] + "/**" if p.endswith("/*") else p for p in pats]
                    if pats and idle:
                        self.idle_mw[repo].append((pats, [], idle, None))
                    elif pats:
                        self.inter_rules[repo].append((pats, [], self._hooked(_ev("filter-registration", f"FilterRegistrationBean {fm.group(1)} → {pats}",
                                                                                  fn["file"], c["line"], repo, c["code"]), self._bean_kinds(fn, fm.group(1)))))
            if c["name"] in ("use", "all", "addHook") and fn["lang"] in ("javascript", "typescript", "tsx"):          # router.use(auth)
                self.js.collect(repo, fn, c)
        for (_fid, iname, _ln), x in regs.items():
            repo, file, line, code = x["at"]
            inc = x["inc"] or ["/**"]                        # 제외만 적으면 나머지 전부에 걸린다
            if x["idle"]:
                self.idle_mw[repo].append((inc, x["exc"], x["idle"], None))
                continue
            ev = _ev("interceptor", f"{iname}: 포함 {inc} / 제외 {x['exc'] or '-'}", file, line, repo, code)
            self.inter_rules[repo].append((inc, x["exc"], self._hooked(ev, self._bean_kinds(g.funcs[_fid], iname))))
        for repo, fn, c, iname in bare_inter:
            chained = any(x["name"] in ("addPathPatterns", "excludePathPatterns") and "addInterceptor(" in (x.get("recv") or "") and
                          iname.split(".")[-1] in x["recv"] for x in g._calls_by_caller.get(fn["id"], []))
            if not chained:
                ev = _ev("interceptor", f"{iname}: 경로 지정 없음 → 모든 요청", fn["file"], c["line"], repo, c["code"])
                self.inter_rules[repo].append((["/**"], [], self._hooked(ev, self._bean_kinds(fn, iname))))
        for repo in {f["repo"] for f in g.funcs.values() if f["name"] == "addInterceptors" and "::addInterceptor" in g._fn_src(f)}:
            unread.add(repo)                                 # interceptors.forEach(registry::addInterceptor)
        self.unwired.loops = unread
        for repo, xc in g.xconf.items():
            placed[repo].update((xc.get("beans") or {}).get(it["cls"], it["cls"]).split(".")[-1] for it in xc.get("interceptors", []))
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
                if (S.other_job(c["name"]) or not S.auth_like(c["name"]) and not _GATE_WORDS.intersection(S.words_in(c["name"]))) and \
                        not ("Filter" in bases + " ".join(anames) and self.off.gate(c["repo"], c["file"], c["name"])):
                    continue
                if "Filter" in bases + " ".join(anames) and self.off.harmless(c["repo"], c["file"], c["name"]):
                    continue
                if "WebFilter" in anames:
                    a = next(a for a in c["annotations"] if a["name"] == "WebFilter")
                    txt = " ".join(map(str, a.get("args", []))) + " " + " ".join(map(str, (a.get("kv") or {}).values()))
                    pats = [p[:-2] + "/**" if p.endswith("/*") else p for p in re.findall(r"(/[^\s\"',}\]]*)", txt)] or ["/**"]
                    self.inter_rules[c["repo"]].append((pats, [], self._hooked(_ev("webfilter", f"@WebFilter {c['name']} → {pats}", c["file"], c["line"], c["repo"]), [c["name"]])))
                elif re.search(r"\bContainerRequestFilter\b", bases) and ("Provider" in anames or "Component" in anames):
                    binds = sorted(anames - {"Provider", "Priority", "PreMatching", "Component", "Singleton", "ApplicationScoped",
                                             "Slf4j", "Named", "Inject", "Override", "SuppressWarnings", "Deprecated"})
                    ev = _ev("jaxrs-filter", f"JAX-RS 인증 필터 {c['name']}" + (f" (@{', @'.join(binds)} 가 붙은 리소스)" if binds else " (전역)"),
                             c["file"], c["line"], c["repo"])
                    if binds:
                        for b in binds:
                            self.name_bound[c["repo"]].append((b, ev))
                    else:
                        self.inter_rules[c["repo"]].append((["/**"], [], self._hooked(ev, [c["name"]])))
                elif re.search(r"\b(OncePerRequestFilter|GenericFilterBean|Filter|WebFilter|HandlerInterceptor\w*|AbstractAuthenticationProcessingFilter)\b", bases) and \
                        anames & {"Component", "Service", "Configuration"}:
                    if "HandlerInterceptor" in bases and (c["name"] in placed[c["repo"]] or c["repo"] not in unread):
                        continue                             # 인터셉터는 빈으로 만드는 것만으로는 돌지 않는다: 등록한 주소에만 걸린다
                    self.global_filter[c["repo"]].append(self._hooked(_ev("global-filter", f"전역 등록 인증 필터 {c['name']} ({bases[:40]})", c["file"], c["line"], c["repo"]), [c["name"]]))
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
        self.all.collect()
        self.wide = self.all.of
        # NestJS 전역 가드 / APP_GUARD
        self.global_guard = defaultdict(list)
        for c in g.calls:
            fn = g.funcs.get(c["caller"])
            if not fn:
                continue
            if c["name"] == "useGlobalGuards" and any(S.auth_like(a["text"]) and not self.off.passes.idle(fn["repo"], fn["file"], a["text"]) for a in c["args"]):
                self.global_guard[fn["repo"]].append(self._hooked(_ev("nest-global-guard", c["code"][:120], fn["file"], c["line"], fn["repo"], c["code"]), [a["text"].removeprefix("new ").split("(")[0] for a in c["args"]]))
            elif "APP_GUARD" in c["code"] and S.auth_like(c["code"]):
                self.global_guard[fn["repo"]].append(_ev("nest-app-guard", c["code"][:120], fn["file"], c["line"], fn["repo"], c["code"]))
        for fid, fn in g.funcs.items():
            # @Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] }) — 데코레이터 인자라 호출로 안 잡힘
            if fn["kind"] == "file" and fn["lang"] in ("typescript", "tsx", "javascript"):
                txt = "\n".join(g._file_lines(fn["repo"], fn["file"]) or [])
                for gm in re.finditer(r"provide\s*:\s*APP_GUARD\s*,\s*use(?:Class|Existing)\s*:\s*(\w+)", txt) if "APP_GUARD" in txt else ():
                    if (S.auth_like(gm.group(1)) or self.off.gate(fn["repo"], fn["file"], gm.group(1))) and not self.off.passes.idle(fn["repo"], fn["file"], gm.group(1)):
                        self.global_guard[fn["repo"]].append(self._hooked(_ev("nest-app-guard", f"APP_GUARD → {gm.group(1)}", fn["file"],
                                                                              txt.count("\n", 0, gm.start()) + 1, fn["repo"], gm.group(0)), [gm.group(1)]))
        for fid, fn in g.funcs.items():
            if fn["kind"] == "file" and fn["lang"] in ("typescript", "tsx", "javascript"):
                for v, asg in (fn.get("assigns") or {}).items():
                    for a in asg:
                        if "APP_GUARD" in a.get("text", "") and S.auth_like(a.get("text", "")):
                            self.global_guard[fn["repo"]].append(_ev("nest-app-guard", a["text"][:120], fn["file"], a["line"], fn["repo"]))
        for repo, xs in self.global_guard.items():           # 같은 등록을 두 길로 찾았으면 가드의 본문까지 아는 쪽만 둔다
            known = {x["file"] for x in xs if id(x) in self.hooks}
            self.global_guard[repo] = [x for x in xs if id(x) in self.hooks or x["file"] not in known]
        # Django REST framework 기본 권한 (settings.py REST_FRAMEWORK) / 로그인 미들웨어
        self.drf_default = defaultdict(list)     # repo -> [(걸리는 뷰의 종류: drf | django | "" 모두, ev)]
        for fid, fn in g.funcs.items():
            if fn["kind"] != "file" or fn["lang"] != "python" or "settings" not in fn["file"]:
                continue
            ftxt = "\n".join(g._file_lines(fn["repo"], fn["file"]) or [])
            for v in ("REST_FRAMEWORK", "MIDDLEWARE"):
                for a in (fn.get("assigns") or {}).get(v, []):
                    t = a.get("text", "")
                    am = re.search(rf"(?m)^{v}\s*=\s*([\[{{(])", ftxt)     # 대입 텍스트가 잘려 있을 수 있음
                    if am:
                        t = "\n".join(l for l in ftxt[am.start(1):PR.close(ftxt, am.start(1)) + 1].split("\n") if not l.lstrip().startswith("#"))
                    if v == "REST_FRAMEWORK" and re.search(r"DEFAULT_PERMISSION_CLASSES[^\]]*IsAuthenticated", t):
                        self.drf_default[fn["repo"]].append(("drf", _ev("drf-settings", "REST_FRAMEWORK.DEFAULT_PERMISSION_CLASSES = IsAuthenticated",
                                                                        fn["file"], a["line"], fn["repo"])))
                    if v == "MIDDLEWARE" and re.search(r"(?i)LoginRequired\w*Middleware", t):
                        # Django 가 주는 것은 DRF 뷰에 걸리지 않는다 (DRF 가 제 뷰를 login_required = False 로 표시한다). 직접 만든 것은 모든 뷰에 걸린다
                        self.drf_default[fn["repo"]].append(("django" if "django.contrib.auth.middleware.LoginRequiredMiddleware" in t else "",
                                                             _ev("django-middleware", "로그인 필수 미들웨어", fn["file"], a["line"], fn["repo"])))
        self._nos, self._line_calls = CallNos(g), {}
        for repo, xc in g.xconf.items():
            for s in xc.get("security", []):
                ch = PR.Chain(s["chain"], s.get("scope") or [], s.get("order", PR.LAST), PR.module_of(s["file"])) if s.get("chain") else None
                self.path_rules[repo].append(PR.Rule(s["patterns"], s["decision"], _ev(s["kind"], s["code"], s["file"], s["line"], repo, s["code"]),
                                                     frozenset(s.get("verbs") or ()), ch))
            for f in xc.get("filters", []):
                near = self.off.java_near(repo, f["file"])
                if self.off.is_gate(repo, near, f["cls"]) or S.auth_like(f["name"]) and not S.other_job(f["cls"].split(".")[-1]) and not self.off.harmless(repo, near, f["cls"]):
                    self.inter_rules[repo].append(([x for p in f["paths"] for x in _servlet_pats(p)], [], self._hooked(_ev(
                        "servlet-filter", f"web.xml filter {f['name']} ({f['cls'].split('.')[-1]}) → {f['paths']}",
                        f["file"], f["line"], repo), [f["cls"]], near)))
            for it in xc.get("interceptors", []):
                cls = (xc.get("beans") or {}).get(it["cls"], it["cls"])          # <ref bean="adminCheck"/> → 빈의 클래스
                near = self.off.java_near(repo, it["file"])
                if self.off.is_gate(repo, near, cls) or S.auth_like(it["cls"]) and not self.off.harmless(repo, near, cls):
                    ev = _ev("interceptor-xml", f"<mvc:interceptor> {it['cls']} 포함 {it['include']} 제외 {it['exclude']}", it["file"], it["line"], repo)
                    self.inter_rules[repo].append((it["include"], it["exclude"], self._hooked(ev, [cls], near)))

    # ---------------------------------------------------------------- 표시를 보고 고르는 인터셉터: @LoginRequired 가 붙은 기능만 · @NoLogin 이 붙지 않은 기능만
    def calls_at(self, repo: str, file: str, line: int) -> list:
        """그 줄에 적힌 호출들. 여러 줄에 걸친 체인(Route::get(...)\n->middleware('auth'))은 이름이 있는 줄로도, 라우트가 시작한 줄로도 찾는다"""
        by = self._line_calls.get((repo, file))
        if by is None:
            by = self._line_calls[(repo, file)] = defaultdict(list)
            for _i, c in self._nos.calls(repo, file):
                by[c["line"]].append(c)
                if nl := (c.get("recv") or "").count("\n"):
                    by[c["line"] - nl].append(c)
        return by.get(line, [])

    def _hooked(self, ev: dict, kinds: list, file: str = "") -> dict:
        """이 인터셉터의 검사 함수를 기억해 둔다 → ev"""
        fs = [f for x in dict.fromkeys(str(k).split(".")[-1] for k in kinds) for f in self.off.passes.defs(ev["repo"], file or ev["file"], x) if f["name"] in ("preHandle", "filter", "doFilter", "doFilterInternal", "canActivate")]
        if fs:
            self.hooks[id(ev)] = fs
        return ev

    def _marks_on(self, fn: dict, e: dict, c: dict | None) -> Marks:
        """이 기능과 그 클래스에 붙은 표시들. 표시에 붙은 표시(@StaffOnly 위의 @LoginRequired)도 함께 본다"""
        g, repo, file = self.g, fn["repo"], fn["file"]

        def names(lists):
            out, hid = set(), set()
            todo = [a["name"].split(".")[-1] for x in lists for a in x]
            while todo and len(out) < 40:
                n = todo.pop()
                if n not in out:
                    out.add(n)
                    d = self.unwired.mark(repo, file, n)
                    hid |= {n} if d and self.unwired.hidden(d) else set()
                    todo += [a["name"].split(".")[-1] for a in (d or {}).get("annotations") or []]
            return frozenset(out), hid
        own, h1 = names([fn["annotations"], (g.funcs.get(e.get("anno_from") or "") or {}).get("annotations") or []])
        own = own | self._set_on(fn) if fn["lang"] == "python" else own
        cls, h2 = names([cc["annotations"] for cc in g._chain_of(c)] if c else [])
        k = (own, cls)
        if k not in self._marks:
            self._marks[k] = Marks(own, cls, h1 | h2)
        return self._marks[k]

    @staticmethod
    def _cond_text(a: dict) -> str:
        return " · ".join(f"{k}: {' '.join(str(a['kv'][k]).split())[:80]}" for k in ("if", "unless") if k in a["kv"])

    def _when(self, at: dict, a: dict) -> bool | None:
        """Rails before_action 의 if: · unless: 조건을 따졌을 때 이 요청에도 도는가. 모르면 None"""
        got = True
        for k in ("if", "unless"):
            t = str(a["kv"].get(k) or "").strip()
            if not t:
                continue
            said = False if "devise_controller" in t else self.off.passes.says(at["repo"], at["file"], t.lstrip(":")) if t.startswith(":") else None
            if said is not None and said != (k == "if"):
                return False
            got = None if said is None else got
        return got

    def _set_on(self, fn: dict) -> set:
        """데코레이터가 처리 함수에 붙여 두는 이름: def login_exempt(view): view.login_exempt = True → login_exempt"""
        g, out = self.g, set()
        for a in fn["annotations"]:
            for d in self.off.passes.defs(fn["repo"], fn["file"], f"{a['recv']}.{a['name']}" if a.get("recv") else a["name"]):
                for f in [x for x in g.funcs_in_file(d["repo"], d["file"]) if x["kind"] != "file" and d["line"] <= x["line"] and x["end_line"] <= d["end_line"]]:
                    out |= {k.rpartition(".")[2] for k, lst in (f.get("assigns") or {}).items() if "." in k and lst[-1]["text"].strip() == "True"}
                    out |= {_strip(c["args"][1]["text"]) for c in g._calls_by_caller.get(f["id"], []) if c["name"] == "setattr" and len(c["args"]) == 3 and c["args"][2]["text"].strip() == "True"}
        top = g.funcs.get(g.file_scope.get((fn["repo"], fn["file"])) or "") or {}
        return out | {k.rpartition(".")[2] for k, lst in (top.get("assigns") or {}).items() if k.startswith(fn["name"] + ".") and lst[-1]["text"].strip() == "True"}

    def _lets(self, ev: dict, fn: dict, e: dict, c: dict | None) -> tuple | None:
        """이 인터셉터가 이 기능은 확인하지 않고 지나가게 하는가 → (판정, 근거)"""
        hs, skips = self.hooks.get(id(ev)), self.off.passes.skips
        if not hs:
            return None
        nest = hs[0]["name"] == "canActivate" and bool(self.off._nest_marks(fn["repo"])["decos"])
        marks = self._worn(fn, c) if nest else self._marks_on(fn, e, c) if hs[0]["name"] in ("preHandle", "filter") or hs[0]["lang"] in ("csharp", "python") else None           # 서블릿 필터는 어느 기능으로 가는지 모른다
        away = [(h, x) for h in hs if (x := self.off.passes.by_path(h, marks))]             # sequence(load, gate) 의 load 는 어느 주소에서나 지나간다
        if not all(skips(h, marks) or any(h is y for y, _ in away) for h in hs):
            self._stood[id(ev)] = hs, marks, self.off.passes.here, self.off.passes.verb
            return None
        if away:
            got = self.off.away(*next((x for x in away if x[1][0]), away[0]))
            self._off.append(got)
            return "UNKNOWN", got
        who = hs[0].get("cls") or ev["detail"].split(":")[0][:60]
        if all(self.off.passes.by_verb(h, marks) for h in hs):
            self._off.append(_ev("never-stops", f"{who} 는 {self.off.passes.of_verb()}", hs[0]["file"], hs[0]["line"], hs[0]["repo"]))
            return "UNKNOWN", ev
        if marks is None:
            return None
        if nest:
            return self._nest_lets(hs, marks, fn, who)
        if not all(skips(h, self._no_marks) for h in hs):    # 표시가 붙어 있어서 지나간다
            on = sorted(n for n, _ in marks.asked if n in marks.method | marks.cls)
            return "PUBLIC", _ev("annotation", f"@{on[0] if on else '?'} 가 붙은 기능은 {who} 가 확인하지 않는다 (로그인하지 않아도 부르게 둔 기능)", fn["file"], fn["line"], fn["repo"])
        want = sorted({n for n, _ in self._no_marks.asked if any(not skips(h, self._one_mark(n)) for h in hs)})
        onc = [n for n in want if n in marks.cls and n not in marks.method and {w for m, w in marks.asked if m == n} == {METHOD}]
        if onc:
            self._off.append(_ev("mark-on-class", f"클래스에 붙인 @{onc[0]} 는 무시된다 — {who} 는 메서드에 붙은 표시만 읽는다", hs[0]["file"], hs[0]["line"], hs[0]["repo"]))
        return ("UNKNOWN", _ev("mark-missing", f"{who} 는 {' · '.join('@' + n for n in want)} 가 붙은 기능만 확인한다 — 이 기능에는 붙어 있지 않다", hs[0]["file"], hs[0]["line"], hs[0]["repo"])) if want else None

    def _worn(self, fn: dict, c: dict | None) -> Marks:
        """NestJS: 처리 함수와 클래스에 붙은 표시의 열쇠와 값 (@Allow(Permission.ReadOrder) → PERMISSIONS_METADATA_KEY)"""
        meta = {}
        for at, lst in ((METHOD, fn["annotations"]), (BEAN, [a for cc in (self.g._chain_of(c) if c else [])[::-1] for a in cc["annotations"]])):
            for a in lst:
                if got := self.off.worn(fn["repo"], a):
                    meta.setdefault(got[0], {})[at] = got[1]
        k = tuple(sorted((key, w, str(v)) for key, d in meta.items() for w, v in d.items()))
        if k not in self._marks:
            self._marks[k] = Marks((), (), meta=meta)
        return self._marks[k]

    def _nest_lets(self, hs: list, marks: Marks, fn: dict, who: str) -> tuple | None:
        """NestJS 가드가 지나가게 하는 까닭: 붙은 표시(@Public) 때문인가, 표시(@Allow)가 붙지 않아서인가"""
        skips, bare = self.off.passes.skips, self._marks.setdefault("nest", Marks((), (), meta={}))
        decos, asked = self.off._nest_marks(fn["repo"])["decos"], {k for k, _ in marks.asked}
        if marks.meta and not all(skips(h, bare) for h in hs):
            on = next((a for a in fn["annotations"] if decos.get(a["name"]) in asked), {"name": next((n for n, k in decos.items() if k in marks.meta), "SetMetadata")})
            return "PUBLIC", _ev("annotation", f"@{on['name']}({' '.join(map(str, on.get('args') or []))[:60]}) 가 붙은 기능은 {who} 가 확인하지 않는다 (로그인하지 않아도 부르게 둔 기능)", fn["file"], fn["line"], fn["repo"])
        same = [n for n, k in decos.items() if k in marks.meta and any(key == k and (at is EITHER or at in marks.meta[k]) for key, at in marks.asked)]        # 보는 자리에 붙어 있지만 적힌 값 때문에 지나간다: @Allow(Permission.Public)
        if same:
            a = next((a for a in fn["annotations"] if a["name"] in same), {"name": same[0]})
            return "PUBLIC", _ev("annotation", f"@{a['name']}({' '.join(map(str, a.get('args') or []))[:60]}) 라고 적어서 {who} 가 지나가게 한다", fn["file"], fn["line"], fn["repo"])
        want = [n for n, k in decos.items() if k in asked and any(not skips(h, self._marks.setdefault(("nest", n), Marks((), (), meta={k: {METHOD: FULL, BEAN: FULL}}))) for h in hs)]
        return ("UNKNOWN", _ev("mark-missing", f"{who} 는 {' · '.join('@' + n for n in sorted(want)[:4])} 가 붙은 기능만 확인한다 — 이 기능에는 붙어 있지 않다", hs[0]["file"], hs[0]["line"], hs[0]["repo"])) if want else None

    def _by_mark(self, ev: dict, fn: dict, c: dict | None) -> dict:
        """이 가드가 읽는 표시가 역할·권한이면 근거에 적는다"""
        hs = self.hooks.get(id(ev)) or [{}]
        a = next((a for a in fn["annotations"] if (k := self.off._nest_marks(fn["repo"])["decos"].get(a["name"])) and words_of(k + " " + a["name"]) & _RIGHTS), None) if hs[0].get("name") == "canActivate" else None
        if a is None:
            return ev
        k = id(ev), fn["id"]
        if k not in self._marked_by:
            said = " ".join(map(str, a.get("args") or []))
            self._marked_by[k] = {**ev, "detail": f"{ev['detail']} 가 @{a['name']}({said[:80]}) 를 확인한다", "role": not any(w in said.lower() for w in ("public", "owner", "authenticated", "anonymous", "guest"))}
        if id(ev) in self._stood:
            self._stood[id(self._marked_by[k])] = self._stood[id(ev)]
        return self._marked_by[k]

    def _nest(self, e: dict, c: dict | None) -> bool:
        """NestJS 의 처리 함수인가 (@Resolver 클래스의 GraphQL 까지)"""
        return e["framework"] == "nestjs" or e["framework"] == "graphql" and any(a["name"] == "Resolver" for cc in (self.g._chain_of(c) if c else []) for a in cc["annotations"])

    def _let_by(self, ev: dict, fn: dict, e: dict, c: dict | None) -> bool:
        """이 검사가 지금 보는 요청 방식이나 주소, 붙은 표시 때문에 확인하지 않고 지나가게 하는가. 그렇다면 까닭을 남긴다"""
        got = self._lets(ev, fn, e, c)
        if got and got[1] is not ev and got[1]["kind"] != "by-address":
            self._off.append({**got[1], "kind": "by-address", "listed": got[0] == "PUBLIC"})
        return got is not None

    def _here(self, fn: dict, e: dict, path: str) -> Here:
        """지금 판정하는 기능이 있는 곳: 주소를 보고 건너뛰는 검사에 넣어 본다"""
        end = fn["name"]
        if fn["lang"] == "python":                           # @boats.route("/x", endpoint="list") → boats.list
            a = next((a for a in fn["annotations"] if a.get("recv") and a["name"] in _ROUTE_DECOS), None)
            made = self.g.resolver.imported.expr(self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"])) or "") or {}, a["recv"].split(".")) if a else None
            end = _strip(str((a.get("kv") or {}).get("endpoint") or "")) or end if a else end
            if made and "Blueprint(" in made[1]:
                end = _strip(made[1].split("(", 1)[1].split(",")[0]) + "." + end
        if e["framework"] in ("django", "drf"):              # path("login", views.sign_in, name="login")
            end = next((_strip(a["text"]) for c in self.calls_at(fn["repo"], e["file"], e["line"]) if c["name"] in ("path", "re_path", "url") for a in c["args"] if a.get("name") == "name"), "\u2205")
        if e["framework"] == "laravel":
            end = self._route_name(e, fn)
        on = e.get("on") or [[""] * 5]
        ctx = self.g.context_path(fn["repo"], fn["file"]) if fn["lang"] in ("java", "kotlin") else ""
        return Here(route(path), on[0][4], ctx or "", fn["name"], fn.get("cls") or "", end, space=self._space(fn) if fn["lang"] == "php" else "")

    def _space(self, fn: dict) -> str:
        """컨트롤러가 든 이름공간: namespace App\\Admin\\Controller; → App\\Admin\\"""
        k = (fn["repo"], fn["file"])
        if k not in self._spaces:
            self._spaces[k] = next((l.strip()[10:].split(";")[0].split("{")[0].strip().removesuffix("Controllers").removesuffix("Controller").rstrip("\\") + "\\" for l in self.g._file_lines(*k) or [] if l.strip().startswith("namespace ")), "")
        return self._spaces[k]

    def _route_name(self, e: dict, fn: dict) -> str:
        """Route::post(…)->name('rows.edit') 에 감싼 묶음의 name('open.') · 'as' => 'open.' 을 앞에 붙인 것. Route::resource('photos', …) 는 photos.index 처럼 저절로 붙는다"""
        repo, file, line = e["repo"], e["file"], e["line"]
        text = "\n".join((self.g._file_lines(repo, file) or [])[line - 1:line + 6]).split(";")[0]
        own = PR.texts_of(text, "as") or _quoted(text, "->name(") or _quoted(text, "->as(")
        i = text.find("esource(")
        if not own and i >= 0:
            own = [(_quoted(text, "esource(") or [""])[0].strip("/").replace("/", ".") + "." + fn["name"]]
        pre = ""
        for f in sorted((f for f in self.g.funcs_in_file(repo, file) if f["kind"] == "anon" and f["line"] <= line <= f["end_line"]), key=lambda f: f["line"]):
            head = "\n".join((self.g._file_lines(repo, file) or [])[max(f["line"] - 6, 0):f["line"]])
            head = head[head.rfind(";") + 1:]
            pre += (_quoted(head, "name(") or _quoted(head, "->as(") or PR.texts_of(head, "as") or [""])[-1]
        return pre + own[0] if own else "\u2205"

    def _aop_only(self, files: set, name: str) -> bool:
        """이 표시를 읽는 것이 전부 @annotation(…) 으로 메서드만 고르는 AOP 인가"""
        for r, f in files:
            t = "".join("\n".join(self.g._file_lines(r, f) or []).split())
            if "@Aspect" not in t or "@annotation(" not in t or any(w in t for w in ("@within(", "@target(", "within(@", "execution(", name + ".class", name + "::class")):
                return False
        return True

    def _resolvers(self, repo: str, file: str) -> list:
        """스프링이 파라미터를 채울 때 부르는 것들: [(클래스, 어떤 표시 · 타입을 맡는가, 값을 만드는 함수)]"""
        g = self.g
        if self._fills is None:
            self._fills = defaultdict(list)
            for c in (c for lst in g.classes.values() for c in lst if any(b.split("<")[0].split(".")[-1] == "HandlerMethodArgumentResolver" for b in c.get("bases") or [])):
                ms = {g.funcs[m]["name"]: g.funcs[m] for m in c["methods"] if m in g.funcs}
                if "supportsParameter" in ms and "resolveArgument" in ms:
                    src = "".join((g._fn_src(ms["supportsParameter"]) or "").split()).replace("::class", ".class")
                    self._fills[c["repo"]].append((c, {re.split(r"\W", x)[-1] for x in src.split(".class")[:-1]}, ms["resolveArgument"]))
        return [x for x in self._fills[repo] if self.sv.same(repo, x[0]["file"], file)]

    def _injected(self, fn: dict, file: str, evid: list) -> tuple:
        """로그인한 사람을 넣어 주는 파라미터(@LoginUser)가 문 노릇을 하는가 → (막는 근거, 채워 주는 것이 돌지 않는가)"""
        repo, annos, rs, lost = fn["repo"], fn.get("param_annos") or [], self._resolvers(fn["repo"], file) if fn["lang"] in ("java", "kotlin") else [], False
        for i, p in enumerate(fn.get("params") or []):
            an = annos[i] if i < len(annos) else []
            t = str((fn.get("param_types") or {}).get(p, "")).split("<")[0].split(".")[-1].rstrip("?")
            named = next((x for x in an if x in ("AuthenticationPrincipal", "CurrentUser", "LoginUser") or S.auth_like(x)), "")
            hit = next((r for r in rs if r[1].intersection(an) or t in r[1] and not any(self.unwired.mark(repo, file, n) for n in r[1])), None)
            if hit is None or not named and not _WHO_FILLS.search(hit[0]["name"]):
                if named:
                    evid.append(_ev("param", f"파라미터 @{named} (로그인 사용자 주입)", fn["file"], fn["line"], repo))
                continue
            c, _, f = hit
            what = "@" + (named or min(hit[1].intersection(an), default="")) if named or hit[1].intersection(an) else t
            if not self.unwired.said(c["name"]):
                lost = True
                self._off.append(_ev("not-registered", f"{what} 를 채워 주는 {c['name']} 가 등록되어 있지 않다(addArgumentResolvers 에 이 이름이 없다) — 스프링은 이런 파라미터를 요청 값으로 채우므로 "
                                     "보내는 쪽이 로그인한 사람을 지어낼 수 있다", c["file"], c["line"], c["repo"]))
            elif self.off.passes.blocks(f):
                return _ev("param", f"파라미터 {what} — {c['name']} 가 로그인하지 않은 요청을 거절한다", f["file"], f["line"], f["repo"]), False
            elif self.off.passes.passes(f) and not self._mentions(fn, p):
                self._off.append(_ev("never-stops", f"{what} 는 로그인하지 않은 요청에도 빈 값을 넣어 그대로 부른다({c['name']}) — 이 기능은 그 값을 보지도 않는다", f["file"], f["line"], f["repo"]))
            elif named:
                evid.append(_ev("param", f"파라미터 @{named} (로그인 사용자 주입)", fn["file"], fn["line"], repo))
        return None, lost

    def _flask(self, fn: dict) -> bool:
        """@app.get("/x") 는 Flask 와 FastAPI 가 똑같이 적는다: 이 파일이 (아니면 저장소가) 무엇을 가져오는가"""
        mods = lambda f: {str(i.get("mod") or "").split(".")[0] for i in ((self.g.funcs.get(self.g.file_scope.get((fn["repo"], f)) or "") or {}).get("imports") or {}).values()}
        here = mods(fn["file"])
        if "fastapi" in here or "flask" in here:
            return "fastapi" not in here
        near = [m for f in self.g.repo_files.get(fn["repo"], ()) if f.endswith(".py") and self.off.sv.same(fn["repo"], f, fn["file"]) for m in mods(f) if m in ("flask", "fastapi")]
        return "flask" in near and "fastapi" not in near

    def _wrapped(self, fn: dict, e: dict) -> list:
        """def orders(user, order_id): 주소에 user 가 없으면 데코레이터가 채워 준 것이다 → [(채워 준 함수 또는 "", 파라미터)]"""
        path, out, fw = e.get("path") or "", [], e.get("framework") or ""
        if fn["lang"] != "python" or not path.startswith("/") or fw not in _URL_ONLY and (fw != "fastapi/flask" or not self._flask(fn)):
            return []
        over = [*(fn.get("annotations") or []), *(a for c in self.g.resolver.own_class(fn) or [] for a in c.get("annotations") or [])]
        over = [a["name"] for a in over if a["name"].split(".")[-1] not in ("route", "get", "post", "put", "delete", "patch", "api_view", "action", "csrf_exempt", "require_http_methods", "require_POST", "require_GET")]
        for p in fn.get("params") or [] if over else ():
            n = p.split(":")[0].split("=")[0].strip()
            if n.isidentifier() and n not in ("self", "cls", "request", "req") and "{" + n + "}" not in path and ":" + n + ">" not in path and "<" + n + ">" not in path and kind(n) == "who":
                fs = [x for a in over for d in self.off.passes.defs(fn["repo"], fn["file"], a)[:2] for x in [d, *(f for f in self.g.funcs_in_file(d["repo"], d["file"]) if d["line"] < f["line"] <= (d.get("end_line") or 0))]]
                by = next((f["id"] for f in reversed(fs) if "**" in (self.g._fn_src(f) or "")), "")                 # 안쪽 함수가 채워 넣는다: return f(uid, *args, **kwargs)
                out.append((by, p))
        return out

    def fillers(self, fn: dict, file: str) -> tuple:
        """파라미터를 채워 주는 함수: 스프링의 resolveArgument → [(함수, 파라미터)], FastAPI 의 Depends(x) → [함수] (의존성이 기대는 의존성까지)"""
        mine, deps, todo, annos = [], [], [(fn, 0)] if fn["lang"] == "python" else [], fn.get("param_annos") or []
        for i, p in enumerate(fn.get("params") or []) if fn["lang"] in ("java", "kotlin") else ():
            an, t = annos[i] if i < len(annos) else [], str((fn.get("param_types") or {}).get(p, "")).split("<")[0].split(".")[-1].rstrip("?")
            mine += [(f["id"], p) for c, marks, f in self._resolvers(fn["repo"], file) if (marks.intersection(an) or t in marks) and _WHO_FILLS.search(c["name"])]
        while todo:
            f, d = todo.pop(0)
            for dv in [*(f.get("param_defaults") or {}).values(), *(f.get("param_types") or {}).values()]:
                dv = str(dv)
                dv = self._dep_alias(f["repo"], f["file"], dv) or dv if dv.isidentifier() else dv
                for n in re.findall(r"\b(?:Depends|Security)\(\s*([\w.]+)", dv):
                    new = [x for x in self.off.passes.defs(f["repo"], f["file"], n)[:2] if x and x["id"] not in deps and x.get("has_body", True)]
                    deps += [x["id"] for x in new]
                    todo += [(x, d + 1) for x in new if d < 2]
        return mine, deps

    def _mentions(self, fn: dict, name: str) -> bool:
        """본문에서 이 파라미터를 쓰는가"""
        src = self.g._fn_src(fn) or ""
        return name in re.split(r"\W+", src[src.find("{", src.find(fn["name"] + "(")):])

    def _one_mark(self, name: str) -> Marks:
        k = (frozenset((name,)), frozenset((name,)))
        if k not in self._marks:
            self._marks[k] = Marks(*k)
        return self._marks[k]

    def _out_of_reach(self, name: str, at: dict, fn: dict, e: dict) -> dict | None:
        """직접 만든 표시를 읽는 것이 인터셉터뿐인데, 그 인터셉터가 이 주소에는 걸려 있지 않거나 이 자리에 붙은 표시는 보지 않는가"""
        d = self.unwired.mark(at["repo"], at["file"], name)
        files = self.unwired.readers(d) if d else set()
        lone = {(x["repo"], x["file"]): x for x in self.unwired.unplaced(at["repo"], at["file"])} if files else {}
        if files and files <= set(lone):
            x = lone[min(files)]
            return {**x, "detail": f"@{name} 를 읽는 것은 {x['detail'].split(' ')[0]} 뿐인데 등록하는 자리가 없어 돌지 않는다 — 붙여도 아무 일도 일어나지 않는다"}
        if files and at is not fn and self._aop_only(files, name) and name not in {a["name"] for a in fn["annotations"]}:
            r, f = min(files)
            return _ev("mark-on-class", f"클래스에 붙인 @{name} 는 무시된다 — {f.rsplit('/', 1)[-1].split('.')[0]} 의 @annotation(…) 은 메서드에 붙은 표시만 찾는다 (클래스까지 보려면 @within 이 있어야 한다)", f, 1, r)
        rules = [(inc, exc, ev, hs) for inc, exc, ev in self.mine("inter_rules", fn["repo"], e.get("file") or fn["file"], lambda x: x[2]) if (hs := self.hooks.get(id(ev)))] if files else []
        if not rules or not files <= {(h["repo"], h["file"]) for *_x, hs in rules for h in hs}:
            return None
        rules = [r for r in rules if any((h["repo"], h["file"]) in files for h in r[3])]
        path = re.split(r"[#?]", e["path"] or "/")[0] or "/"
        near = [r for r in rules if any(path_match(p, path) for p in r[0]) and not any(path_match(p, path) for p in r[1])]
        if not near:
            _, _, ev, hs = rules[0]
            return _ev("mark-unread", f"@{name} 를 읽는 {hs[0].get('cls') or '인터셉터'} 가 이 주소({path})에는 걸려 있지 않다 — 등록한 주소: {ev['detail'].split(':', 1)[-1].strip()[:120]}", ev["file"], ev["line"], ev["repo"])
        if at is not fn and name not in {a["name"] for a in fn["annotations"]}:
            only = Marks((), (name,))
            for h in (h for r in near for h in r[3]):
                self.off.passes.skips(h, only)
            if {w for n, w in only.asked if n == name} == {METHOD}:
                h = near[0][3][0]
                return _ev("mark-on-class", f"클래스에 붙인 @{name} 는 무시된다 — {h.get('cls') or '인터셉터'} 는 메서드에 붙은 표시만 읽는다", h["file"], h["line"], h["repo"])
        return None

    def _struts(self, fid: str, fn: dict) -> tuple | None:
        """Struts 2: 이 기능을 부르는 액션마다 걸리는 인터셉터를 펼쳐 로그인 확인이 있는지 본다 → (판정, 근거)"""
        st, repo, shut, bare = self.g.struts, fn["repo"], [], []

        def gates(rows, a):
            near = self.off.java_near(repo, a["file"])
            return [(n, c, ps) for n, cls, ps, _, _ in rows if self.off.is_gate(repo, near, c := st.called(repo, cls))]
        for path, a in st.of.get(fid, []):
            rows, usual, base = st.around(repo, a)
            hit = gates(rows, a)
            on = [x for x in hit if applies(x[2], fn["name"])]
            shut += [(path, a, on[0], base)] if on else []
            bare += [] if on else [(path, a, hit, gates(usual, a), base)]
        for path, a, hit, lost, base in bare:
            if hit:
                self._off.append(_ev("own-stack", f"{hit[0][0]}({hit[0][1]}) 의 excludeMethods 에 {fn['name']} 이(가) 적혀 있어 {path} 는 로그인을 확인하지 않는다", a["file"], a["line"], repo))
            elif lost:
                self._off.append(_ev("own-stack", f"{path} 는 interceptor-ref 를 직접 적어서 패키지의 기본 묶음 {base} 이(가) 걸리지 않는다 — 거기 들어 있는 로그인 확인 {lost[0][0]}({lost[0][1]}) 도 빠졌다", a["file"], a["line"], repo))
            elif shut:
                self._off.append(_ev("own-stack", f"같은 기능을 {path} 로도 부를 수 있는데, 그 액션에는 로그인 확인 {shut[0][2][0]}({shut[0][2][1]}) 이(가) 걸려 있지 않다", a["file"], a["line"], repo))
        if not shut or bare:
            return None
        path, a, (name, cls, _), base = shut[0]
        return "REQUIRED", _ev("struts-interceptor", f"Struts 인터셉터 {name}({cls}) 이(가) {path} 에 걸린다 — " + ("액션에 적은 interceptor-ref" if a["refs"] else f"패키지의 기본 묶음 {base}"), a["file"], a["line"], repo)

    def _bean_kinds(self, fn: dict, name: str) -> list:
        """인터셉터·필터 자리에 적힌 것(클래스 · 필드 · 빈을 만드는 메서드)이 가리킬 수 있는 클래스 이름들"""
        g, repo, cls = self.g, fn["repo"], fn.get("cls") or ""
        n = (name or "").split("(")[0].strip().removeprefix("new ").removeprefix("this.").strip().split(".")[-1]
        return [str(x) for x in [n, g._field_type(repo, cls, n) if cls else "", (fn.get("local_types") or {}).get(n), (fn.get("param_types") or {}).get(n)] +
                [g.funcs[m].get("ret") for m in g.methods.get((repo, cls, n), [])] if x]

    def _bean_gate(self, fn: dict, name: str) -> bool:
        """그것이 로그인을 확인하는 것인가"""
        return any(self.off.is_gate(fn["repo"], fn["file"], x) for x in self._bean_kinds(fn, name))

    def _bean_idle(self, fn: dict, name: str) -> dict | None:
        """이름은 로그인 확인인데 아무도 막지 않는 것이면 그 까닭"""
        return next((n for x in self._bean_kinds(fn, name) if (S.auth_like(x) or self.off.passes.present(fn["repo"], fn["file"], x)) and (n := self.off.idle_note(fn["repo"], fn["file"], x))), None)

    def _pattern_args(self, fn: dict, texts) -> list:
        """경로 패턴 인자들: "/api/**" 리터럴 / 상수 이름(LOGIN_PATH, Const.WHITE_LIST) / 배열·목록 식 안의 리터럴 / 설정 파일이 채워 주는 것"""
        out, repo, file, filled = [], fn["repo"], fn["file"], self.off.passes.consts.filled
        for t in texts:
            t = (t or "").strip()
            if re.fullmatch(r"[\"'][^\"']*[\"']", t):
                out.append(_strip(t))
            elif re.fullmatch(r"[\w.]+", t) and not re.fullmatch(r"\d+", t):
                out += filled.strings(fn, t) or self._const_strings(repo, file, t.split(".")[-1])
            else:
                out += re.findall(r"[\"'](/[^\"']*|\*[^\"']*)[\"']", t) or filled.strings(fn, t) or []
        return out

    def _spring_chain(self, fn: dict) -> None:
        """스프링 보안 설정 함수 하나 → 경로 규칙. 체인이 맡은 주소(securityMatcher)와 @Order 도 함께 둔다"""
        repo, file = fn["repo"], fn["file"]
        ls = self.g._file_lines(repo, file)[max(0, fn["line"] - 1):fn["end_line"]]
        scope, rules, ignored = PR.spring_chain("\n".join(ls), lambda a: [p for p in self._pattern_args(fn, [a]) if p.startswith("/")], DECISIONS)
        c = self.classes_by_fid.get(fn["id"]) or {}
        order = next((o for annos in (fn["annotations"], c.get("annotations") or []) for a in annos if a["name"] == "Order" and
                      (o := _order(" ".join(map(str, a.get("args") or [])) + str((a.get("kv") or {}).get("value", "")))) is not None), None)
        if order is None:
            bases = " ".join(map(str, c.get("bases") or []))
            order = 3 if "ResourceServerConfigurerAdapter" in bases else 100 if "WebSecurityConfigurerAdapter" in bases else PR.LAST
        ch = PR.Chain(fn["id"], scope, order, PR.module_of(file))

        def rule(pats, dec, verbs, ln, what, by, chain):
            says = (",".join(sorted(verbs)) + " " if verbs else "") + ", ".join(pats)
            return PR.Rule(pats, dec, {**_ev("spring-security", f"web.ignoring() {says}" if chain is None else f"{says} → {what}", file, fn["line"] + ln, repo,
                                             ls[ln].strip()[:200] if ln < len(ls) else ""), "by": by}, verbs, chain)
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
            if nm == "PermitAll" and any(w in x for x in (self.g._file_lines(fn["repo"], fn["file"]) or [])[:60] for w in ("com.vaadin.", "dev.hilla.")):
                return "REQUIRED", _ev("annotation", f"{where} @PermitAll — Vaadin·Hilla 에서는 '로그인한 사람이면 누구나' 라는 뜻이다", fn["file"], a["line"], fn["repo"])
            if nm in PUB_ANNOS or S.public_like(nm):
                return "PUBLIC", _ev("annotation", f"{where} @{nm}", fn["file"], a["line"], fn["repo"])
            if nm in ("PreAuthorize", "Secured", "RolesAllowed") and re.search(r"permitAll|isAnonymous|IS_AUTHENTICATED_ANONYMOUSLY|IS_ANONYMOUS", argtxt):
                return "PUBLIC", _ev("annotation", f"{where} @{nm}({argtxt.strip()[:60]})", fn["file"], a["line"], fn["repo"])
            if nm == "action" and "permission_classes" in (a.get("kv") or {}):
                # DRF @action(detail=…, permission_classes=[AllowAny]) — 클래스 permission_classes 보다 우선
                nm, argtxt = "permission_classes", str(a["kv"]["permission_classes"])
            if nm == "authentication_classes":               # @authentication_classes([…]) 는 누구인지 알아낼 뿐이다: 막는 것은 permission_classes
                got = None if any(x["name"] == "permission_classes" for x in annos) else self._who_only(fn["repo"], fn["file"], argtxt, a["line"], where)
                if got:
                    return "REQUIRED", got
                continue
            if nm == "permission_classes" and self._open_perm(fn["repo"], fn["file"], argtxt):
                continue
            if nm == "permission_classes":
                inner = argtxt.strip()
                if not re.search(r"\w", inner.replace("[", "").replace("]", "")) or "AllowAny" in inner or \
                        (re.search(r"OrReadOnly", inner) and getattr(self, "_cur_method", "") in ("GET", "HEAD", "OPTIONS")):
                    return "PUBLIC", _ev("drf", f"{where} @{nm}({inner[:60]})", fn["file"], a["line"], fn["repo"])
                return "REQUIRED", _ev("drf", f"{where} @{nm}({inner[:60]})", fn["file"], a["line"], fn["repo"])
            if nm in ("method_decorator", "decorator_from_middleware", "apply_decorators", "use") and S.auth_like(argtxt):
                return "REQUIRED", _ev("annotation", f"{where} @{nm}({argtxt.strip()[:60]})", fn["file"], a["line"], fn["repo"])
            if nm == "UseGuards" and not S.auth_like(argtxt) or nm in ("ServiceFilter", "TypeFilter", "method_decorator"):
                # 이름으로 모르는 가드(@UseGuards(VipOnly)) · 필터([TypeFilter(typeof(LoginFilter))]) · 장고의 @method_decorator(staff_of_team(admin=True), name="post"): 본문을 본다
                names = [w for x in a.get("args") or () for w in PR.heads(str(x))] if nm == "method_decorator" else [w for w in re.findall(r"[A-Za-z_]\w+", argtxt) if w not in ("typeof", "Arguments", "new", "object")]
                got = next((x for w in names if (x := self.off.gate(fn["repo"], fn["file"], w))), None)
                if got:
                    return "REQUIRED", self._stands(dict(got), fn["repo"], fn["file"], names)
                self._weak(fn["repo"], fn["file"], names)
                continue
            if nm == "ServletSecurity" and re.search(r"rolesAllowed|CONFIDENTIAL|DENY", argtxt):
                return "REQUIRED", _ev("annotation", f"{where} @ServletSecurity({argtxt.strip()[:60]})", fn["file"], a["line"], fn["repo"])
            if nm == "requires" and fn.get("lang") == "python" and a.get("args"):
                # Starlette @requires("authenticated") / @requires(["authenticated", "admin"])
                return "REQUIRED", _ev("annotation", f"{where} @requires({argtxt.strip()[:60]})", fn["file"], a["line"], fn["repo"])
            if nm in ("authenticated", "auth_basic") and fn.get("lang") == "python":
                # Tornado @tornado.web.authenticated / Bottle @auth_basic(check)
                return "REQUIRED", _ev("annotation", f"{where} @{nm}", fn["file"], a["line"], fn["repo"])
            when = self._when(fn, a) if (a.get("kv") or {}).get("filter") else True
            if when is False and (nm in REQ_ANNOS or S.auth_like(nm)):
                self._off.append(_ev("left-out", f"before_action :{nm} 은(는) 이 요청에 돌지 않는다 — {self._cond_text(a)}", fn["file"], a["line"], fn["repo"]))
                continue
            if when is None and (nm in REQ_ANNOS or S.auth_like(nm)):
                return "LIKELY", _ev("annotation", f"{where} @{nm}(before_action) — {self._cond_text(a)} 에 따라 건너뛴다", fn["file"], a["line"], fn["repo"])
            if nm in REQ_ANNOS or S.auth_like(nm):
                if self._idle(fn["repo"], fn["file"], argtxt if nm == "UseGuards" else nm):
                    continue
                if nm in ("jwt_required", "auth_required") and "True" in str((a.get("kv") or {}).get("optional", "")):
                    self._off.append(_ev("never-stops", f"@{nm}(optional=True) 는 토큰이 없어도 그냥 지나간다 — 처리 코드가 로그인 여부를 스스로 확인해야 한다", fn["file"], a["line"], fn["repo"]))
                    continue
                return "REQUIRED", self._stands(_ev("annotation", f"{where} @{nm}({argtxt.strip()[:60]})", fn["file"], a["line"], fn["repo"]), fn["repo"], fn["file"],
                                                re.findall(r"[A-Za-z_][\w.]*", argtxt) if nm == "UseGuards" else [nm])
            if (a.get("kv") or {}).get("filter") == "before_action" or (fn.get("lang") == "python" or fn["file"].endswith(".cs")) and not (a.get("recv") and nm in _ROUTE_DECOS):           # 이름으로 모르는 before_action · 데코레이터 · 특성
                got = self.off.gate(fn["repo"], fn["file"], nm)
                if got:
                    return "REQUIRED", self._stands(dict(got), fn["repo"], fn["file"], [nm])
                self._weak(fn["repo"], fn["file"], [nm])
            if "dependencies" in a.get("kv", {}):
                if S.auth_like(argtxt) and not self._idle(fn["repo"], fn["file"], str(a["kv"]["dependencies"])):
                    return "REQUIRED", _ev("annotation", f"{where} dependencies={a['kv']['dependencies'][:60]}",
                                           fn["file"], a["line"], fn["repo"])
                need = str(a["kv"]["dependencies"])           # 이름으로 모르는 의존성: dependencies=[Depends(known)] · dependencies=GUARDS
                if got := self._dep_gate(fn["repo"], fn["file"], self._dep_alias(fn["repo"], fn["file"], need.strip()) or need):
                    return "REQUIRED", got
        return None

    def _stands(self, ev: dict, repo: str, file: str | None, names: list, of: dict | None = None) -> dict:
        """이름을 적어 건 검사(@login_required · before_action · 라우트 미들웨어)가 저장소 안 함수이면 그 본문을 기억해 둔다 → ev.
        라이브러리 것이 섞여 있으면 그것이 막는다고 보아 적지 않는다"""
        hs = [[f for f in self.off.passes.defs(repo, of[n] if of is not None else file, n) if f["kind"] != "born"] for n in names]
        if hs and all(hs):
            self._stood[id(ev)] = [h for x in hs for h in x], None, self.off.passes.here, self.off.passes.verb
        return ev

    def _harmless_call(self, fid: str, call: dict) -> bool:
        """이 호출이 부르는 저장소 안 함수에 멈추는 줄이 하나도 없는가 (설정값을 돌려주는 mustCheckSessionId() 따위)"""
        g = self.g
        fs = [g.funcs[x["dst"]] for x in g.fwd.get(fid, []) if x.get("line") == call["line"] and x["type"] == "call" and x["dst"] in g.funcs and g.funcs[x["dst"]]["name"] == call["name"]]
        return bool(fs) and not any(self.off.stops(f) for f in fs)

    def _idle(self, repo: str, file: str, text: str) -> bool:
        """문 자리에 적힌 로그인 확인들이 하나도 막지 않는 것인가. 그렇다면 까닭을 남긴다"""
        names = [w for w in dict.fromkeys(re.findall(r"[A-Za-z_][\w.]*[!?]?", text or "")) if w not in ("Depends", "Security") and S.auth_like(w)]
        notes = [({} if x is None and self.off.harmless(repo, file, n) else x) for n in names for x in [self.off.idle_note(repo, file, n)]]
        if not notes or any(x is None for x in notes):
            return False
        self._off += [x for n, x in zip(names, notes) if x and not _FREES.intersection(S.words_in(n))]          # @login_exempt 는 막으려던 것이 아니다
        return True

    def _weak(self, repo: str, file: str, names) -> None:
        """이름은 로그인 확인 같지 않지만 토큰이 있는지만 보는 검사, 라이브러리의 확인을 '없어도 된다' 로 켜 둔 검사가 있으면 적어 둔다"""
        ps = self.off.passes
        self._off += [x for n in names if (fn := ps.idle(repo, file, n)) and (fn["kind"] == "born" or ps.present(repo, file, n)) for x in [self.off.idle_note(repo, file, n)] if x]

    def _who_only(self, repo: str, file: str, text: str, line: int, where: str) -> dict | None:
        """DRF 의 authentication_classes 만 적은 뷰. 토큰을 아예 보내지 않은 요청은 '손님' 으로 그냥 지나간다. 없으면 예외를 던지는 것을 직접 만들었을 때만 막힌다"""
        names = [w for w in dict.fromkeys(re.findall(r"[A-Za-z_][\w.]*", text or ""))]
        got = next((x for w in names if (x := self.off.gate(repo, file, w))), None)
        if got is None and names:
            self._off.append(_ev("auth-not-permission", f"{'이 뷰' if where == '메서드' else where}에는 authentication_classes 만 있고 permission_classes 가 없다 — 누구인지 알아내기만 하고 막지는 않아서, "
                                 "토큰 없이 부르면 그대로 지나간다", file, line, repo))
        return got

    def _open_perm(self, repo: str, file: str, text: str) -> bool:
        """permission_classes 에 적은 것이 전부 직접 만든 '늘 허락하는' 클래스인가. 뷰에 적으면 settings 의 기본 권한도 쓰이지 않는다"""
        items = [x for x in (text or "").strip(" []()\n").split(",") if x.strip()]
        note = lambda w: self.off.idle_note(repo, file, w)
        got = []
        for x in items:
            ns = [note(w) for w in re.findall(r"[A-Za-z_][\w.]*", x)]
            hit = [n for n in ns if n is not None]
            if not hit or "|" not in x and len(hit) < len(ns):
                return False
            got += hit
        self._off += [n for n in got if n]
        self._perm_off = self._perm_off or bool(got)
        return bool(got)

    def mine(self, name: str, key, file: str, ev=lambda x: x) -> list:
        """모아 둔 장치 가운데 이 파일이 든 서비스에 걸리는 것 (적힌 순서 그대로). 시험할 때만 쓰는 설정(src/test/java/…/TestSecurityConfig)은 서비스에 걸리지 않는다"""
        items = getattr(self, name).get(key)
        if not items:
            return []
        repo = key[0] if isinstance(key, tuple) else key
        real = not is_test_code(file)
        k = (name, key, self.sv.near(repo, file), file.rsplit(".", 1)[-1], real)
        if k not in self._near:
            self._near[k] = [x for x in items if not (f := ev(x).get("file")) or self.sv.same(repo, f, file) and not (real and is_test_code(f))]
        return self._near[k]

    def mech_files(self) -> dict:
        """레포 → 인증 장치가 적힌 파일들"""
        out = defaultdict(set)
        evs = [r.ev for rs in self.path_rules.values() for r in rs] + [x[2] for xs in self.inter_rules.values() for x in xs] + \
              [x for d in (self.global_guard, self.global_filter) for xs in d.values() for x in xs] + [x["ev"] for xs in self.wide.values() for x in xs if not x["idle"]] + \
              [x["ev"] for xs in self.router_mw.values() for x in xs] + [x[1] for d in (self.drf_default, self.name_bound) for xs in d.values() for x in xs]
        for ev in evs:
            if not is_test_code(ev["file"]):
                out[ev["repo"]].add(ev["file"])
        return out

    def _is_drf(self, fn: dict, c) -> bool:
        """Django REST framework 의 뷰인가 (장고의 로그인 미들웨어·DRF 기본 권한은 뷰의 종류에 따라 걸린다)"""
        return any(a["name"] == "api_view" for a in fn.get("annotations") or []) or \
            any(b.split(".")[-1].endswith(("APIView", "ViewSet", "ViewSetMixin")) for cc in (self.g._chain_of(c) if c else []) for b in cc.get("bases") or [])

    def _undecided(self, fid: str) -> dict:
        fn = self.g.funcs[fid]
        ev = _ev("not-read", "이 진입점의 인증을 판정하다가 실패했다 — 코드에서 직접 확인", fn["file"], fn["line"], fn["repo"])
        return {"status": "UNKNOWN", "decisive": ev, "evidence": [ev]}

    @guarded(_undecided)
    def decide(self, fid: str) -> dict:
        """이 기능을 부르는 주소마다 판정한다. 적혀 있지만 이 요청에는 돌지 않는 검사는 e["gate_off"] 에 남긴다"""
        g, e = self.g, self.g.entries[fid]
        e0 = self.g.entries[fid]
        by, deps = self.fillers(self.g.funcs[fid], e0.get("file") or self.g.funcs[fid]["file"])
        for k, got in (("filled_by", by + self._wrapped(self.g.funcs[fid], e0)), ("deps", deps)):
            if got:
                e0[k] = got
        r, notes = self._judge(fid)
        sure = lambda x: x["confidence"] != "low" and x["framework"] != "codeigniter"        # 이름만 같은 함수에 이은 주소, 이름 규칙으로 짐작한 주소는 견주지 않는다
        rest = [x for x in e.get("alts") or [] if sure(x)][:12]
        if rest and sure(e) and r.get("sub") != "N/A" and fid not in g._sls_ways:
            r, notes = self._each_address(fid, e, r, notes, rest)
        if notes:
            e["gate_off"] = notes
        return r

    def _each_address(self, fid: str, e: dict, r: dict, notes: list, rest: list) -> tuple:
        """같은 함수를 여러 주소에 등록했으면 붙은 미들웨어와 주소 규칙이 저마다 다르다. 한 곳이라도 열려 있으면 그 주소가 이 기능의 문이다"""
        g, ways = self.g, self.g.ways.get(fid)
        by = g.addr_ways.get(fid) or {}
        seen = [(e, r, notes)]
        try:
            for x in rest:
                g.entries[fid] = {**{k: v for k, v in e.items() if k not in _OF_ONE}, **x}
                g.ways[fid] = by.get((x["method"], x["path"]), ways)
                seen.append((x, *self._judge(fid)))
        finally:
            g.entries[fid], g.ways[fid] = e, ways
        for x, rx, _n in seen[1:]:
            x["judged"] = rx
        if any(by.values()):                                 # 앞단 설정이 어느 주소로 보내는지 적혀 있으면 거기 없는 주소는 밖에서 부를 수 없다
            seen = [s for s in seen if by.get((s[0]["method"], s[0]["path"]))] or seen
        free = next((s for s in seen if s[1]["status"] in ("UNKNOWN", "PUBLIC") and s[1].get("sub") != "N/A"), None)
        low = free or next((s for s in seen if s[1]["status"] == "LIKELY"), seen[0])
        shut = next((s for s in seen if s[1]["status"] == "REQUIRED"), None)
        if free and shut and free[0].get("framework") != LIVE:          # 컴포넌트를 부르는 주소의 문은 화면을 보고 나중에 정한다 (livewire.settle)
            x, at = shut[0], free[0]
            low = (*low[:2], self.off.useful([_ev("other-address", f"{x['method']} {x['path']} 로 부르면 로그인을 확인하지만({shut[1]['decisive']['detail'][:80]}) 같은 기능을 여는 {at['method']} {at['path']} 에는 그 확인이 걸려 있지 않다",
                                                 at["file"], at["line"], at["repo"], at["code"]), *low[2]], low[1]))
        if low[0] is not e:                                  # 가장 열린 주소를 대표로 둔다
            to_front(g, e, low[0], r)
        return low[1], low[2]

    def _judge(self, fid: str) -> tuple:
        """대표 주소 하나의 판정 → (결과, 돌지 않는 검사들). 앱 안의 근거로 먼저 정하고, 그것으로 막혀 있지 않으면 바깥 길(프록시·게이트웨이)을 본다"""
        self._off, self.off.let, self._stood = [], [], {}
        try:
            r = self._decide(fid)
            self._trick(fid, r)
            r = self._cloaked(r)
        finally:
            self.off.passes.verb, self.off.passes.here, self.off.passes.placed = "", None, frozenset()
        self._off += self.off.let
        away = [x for x in self._off if x["kind"] == "by-address"]
        if away and r["status"] == "UNKNOWN" and r.get("sub") != "N/A":
            open_ = next((x for x in away if x["listed"]), None)
            r = {**r, "status": "PUBLIC", "decisive": open_, "evidence": [open_]} if open_ else {**r, "decisive": r["decisive"] or away[0], "evidence": r["evidence"] or away[:1]}
        self._off = [x for x in self._off if x["kind"] != "by-address"]
        self._off += self.off.self_calls(fid)
        e = self.g.entries[fid]
        if e["framework"] == "express" and not re.search(r"(?i)role|admin|permi", e.get("note") or ""):       # 라우트에 따로 붙인 역할 검사가 있으면 상관없다
            self._off += [x for x in [self.off.mount_path(e)] if x]
        for name, line in e.get("missed") or []:
            if name not in (e.get("note") or "") and self.off.is_gate(e["repo"], e["file"], name):
                self._off.append(_ev("late-use", f"묶음에 건 {name} 은 이 라우트에 걸리지 않는다 — Use 가 이 라우트를 등록한 줄보다 뒤에 적혀 있다", e["file"], line, e["repo"]))
        if r["status"] != "REQUIRED" and r.get("sub") != "N/A":
            r = self._outside(fid, r)
        if r.get("sub") != "N/A":
            self._off += self.off.header_notes(fid)
        return r, self.off.useful(self._off, r)

    def _cloaked(self, r: dict) -> dict:
        """검사가 어떤 요청을 건너뛰는데 그 조건을 읽지 못했으면 '로그인 필요' 라고 잘라 말하지 않는다"""
        hs, marks, here, verb = self._stood.get(id(r["decisive"]), (None,) * 4) if r["status"] == "REQUIRED" and r["decisive"] else (None,) * 4
        if not hs or here is None:
            return r
        self.off.passes.here, self.off.passes.verb = here, verb
        said = self.off.passes.cloak(hs, marks)
        return {**r, "status": "LIKELY", "decisive": {**r["decisive"], "detail": f"{' '.join(r['decisive']['detail'].split())[:120]} (어떤 요청을 건너뛰는지는 읽지 못했다: {said})"}} if said else r

    def _trick(self, fid: str, r: dict) -> None:
        """이 기능을 막는 검사가 주소의 글자를 보고 빼 준다면, 주소를 다르게 적어 지나갈 수 있는지 넣어 본다. 검사마다 한 번 알린다"""
        if r["status"] not in ("REQUIRED", "LIKELY") or not r["decisive"]:
            return
        fn, e, ps = self.g.funcs[fid], self.g.entries[fid], self.off.passes
        page = self._cur_method if r["decisive"]["kind"] == "body-guard" and e["framework"] == "php-file" else None              # include 한 공통 파일이 화면 이름을 보고 빼 준다
        hs, marks, here, verb = ([fn], None, ps.here, ps.verb) if page is not None else self._stood.get(id(r["decisive"]), (None,) * 4)
        if not hs or here is None:
            return
        ps.here, ps.verb = here, verb
        firm = self.off.firewalled(fn["repo"], fn["file"]) if hs[0]["lang"] in ("java", "kotlin") else e["framework"] in ("express", "koa", "nestjs") and self.off._case_strict(fn["repo"])
        got = ps.twist(hs, marks, e["framework"], firm, page)
        if got and (page is not None or ps.page(fn, self._cur_method)[0] not in ("blocks", "idle")):
            key = (r["decisive"]["file"], r["decisive"]["line"])
            self.tricks.setdefault((fn["repo"], *key), {"ev": r["decisive"], "fid": hs[0]["id"], "way": got[0], "said": got[1], "eps": []})["eps"].append((fid, self._cur_method, got[2]))

    def _outside(self, fid: str, r: dict) -> dict:
        """바깥에서 오는 길마다 인증이 있는가. 길이 여럿이면 전부 있어야 막힌 것이다"""
        fn = self.g.funcs[fid]
        ht, ev = self.off.htaccess(fid) if fn["lang"] == "php" else (None, None)
        if ht:
            return {"status": "LIKELY", "decisive": ev, "evidence": [ev] + r["evidence"][:4]}
        self._off += [ev] if ev else []
        ev = self.off.prepended(fid) if fn["lang"] == "php" and r["status"] != "PUBLIC" else None
        if ev:
            return {"status": "REQUIRED", "decisive": ev, "evidence": [ev] + r["evidence"][:4]}
        st, ev = self.off.mesh(fid, self._cur_method)
        if st == "REQUIRED":
            return {"status": "LIKELY" if r["status"] == "PUBLIC" else "REQUIRED", "decisive": ev, "evidence": [ev] + r["evidence"][:4]}
        if st:
            self._off.append({**ev, "kind": "mesh-open"})
        ways = self.off.ways(fid, self._cur_method)
        good = [w for w in ways if w[1] and not w[2]]
        self._off += self.off.detours(fid, self._cur_method)
        if not ways and self.g.ways.get(fid) and r["status"] == "UNKNOWN" and not any(x["kind"] == "way-case" for x in self._off):      # 모든 길이 정해 둔 IP 만 받는다
            m = next((m for m in self.g.ways[fid] if m["route"].get("ip")), None)
            if m:
                ev = _ev("gateway", f"{m['route']['kind']} {m['route']['path']} 는 정해 둔 IP 에서 온 요청만 받는다 (누구인지는 확인하지 않는다)", m["route"]["file"], m["route"].get("line") or 0, m["route"]["repo"])
                return {"status": "LIKELY", "decisive": ev, "evidence": [ev] + r["evidence"][:4]}
        ev = self.off.direct(fid, good) if good and len(good) == len(ways) else None
        if ev:
            self._off.append(ev)
            return r
        if good and len(good) == len(ways):                  # 앱은 열어 두었어도 바깥에서 막는다 → 안쪽에서 부르는 길만 남는다
            return {"status": "LIKELY" if r["status"] == "PUBLIC" else "REQUIRED", "decisive": good[0][3], "evidence": [good[0][3]] + r["evidence"][:4]}
        for what, names, anon, ev in ways:
            if anon:
                self._off.append({**ev, "kind": "way-anonymous"})
            elif good and not names:
                self._off.append({**ev, "kind": "way-open", "detail": f"이 기능으로 오는 길이 {len(ways)}개인데 {what} 에는 인증이 없다 (인증이 있는 길: {good[0][0]})"})
        return r

    def _filter_line(self, cc: dict, flt: dict) -> int:
        return next((n for n, l in enumerate(self.g._file_lines(cc["repo"], cc["file"]) or [], 1) if "_action" in l and flt["name"] in l and ("skip" in l) == (flt["kind"] == "skip")), cc["line"])

    def _replaced_filters(self, chain: list, fn: dict) -> set:
        """하위 컨트롤러가 같은 이름의 before_action 을 only:/except: 를 붙여 다시 적었고 이 액션은 거기 들지 않는 것 (상위 클래스 것은 대체되어 없다)"""
        out = set()
        for i, cc in enumerate(chain):
            for flt in cc.get("filters") or []:
                on = (flt["only"] is None or fn["name"] in flt["only"]) and (flt["except"] is None or fn["name"] not in flt["except"])
                if on == (flt["kind"] == "skip") and S.auth_like(flt["name"]) and flt["name"] != "verify_authenticity_token":
                    said = "skip_before_action 으로 빼 두었다" if flt["kind"] == "skip" else "except 목록에 들어 있다" if flt["except"] and fn["name"] in flt["except"] else "only 목록에 없다"
                    self._off.append(_ev("left-out", f"{cc['name']} 의 before_action :{flt['name']} 은(는) {fn['name']} 에 돌지 않는다 — {said}", cc["file"], self._filter_line(cc, flt), cc["repo"]))
                up = next((b for b in chain[i + 1:] for x in b.get("filters") or [] if x["name"] == flt["name"] and x["kind"] == "add"), None)
                if flt["kind"] == "add" and not on and up and flt["name"] not in out:
                    out.add(flt["name"])
                    if self._anno_decision([{"name": flt["name"], "kv": {"filter": "before_action"}, "line": 0}], "", {"file": up["file"], "repo": up["repo"]}):
                        ln = self._filter_line(cc, flt)
                        self._off = [x for x in self._off if x["kind"] != "left-out"]
                        self._off.append(_ev("callback-replaced", f"{up['name']} 의 before_action :{flt['name']} 은 이 액션({fn['name']})에 돌지 않는다 — {cc['name']} 가 같은 이름을 "
                                             f"{'only' if flt['only'] is not None else 'except'}: 를 붙여 다시 적어서 물려받은 것이 없어졌다", cc["file"], ln, cc["repo"]))
        return out

    def _dead(self, a: dict, at: dict, fn: dict, e: dict) -> bool:
        """붙어 있지만 아무 일도 하지 않는 표시인가 (까닭을 적어 둔다)"""
        ev = None
        if e["framework"] in ("spring", "webflux", "spring-xml"):
            ev = self.off.dead_anno(at["repo"], at["file"], a, at["line"])
        elif self._nest(e, self.classes_by_fid.get(fn["id"])):
            if self._guards is None:
                own = [x for cc in [fn] + (self.g._chain_of(self.classes_by_fid[fn["id"]]) if fn["id"] in self.classes_by_fid else []) for x in cc.get("annotations") or []]
                self._guards = " ".join([x["detail"] for x in self.mine("global_guard", fn["repo"], fn["file"])] + [" ".join(map(str, x.get("args") or [])) for x in own if x["name"] == "UseGuards"])
            ev = self.off.nest_mark(fn, a, at, self._guards)
        if a["name"] == "method_decorator" and at is not fn and (on := (a.get("kv") or {}).get("name")) and on not in ("dispatch", "as_view", "setup", fn["name"]):
            ev = _ev("left-out", f"클래스에 붙인 @method_decorator(…, name='{on}') 는 {on} 에만 걸린다 — {fn['name']} 은(는) 확인하지 않는다", at["file"], a["line"], at["repo"])
        if at["file"].endswith((".java", ".kt", ".cs")) and S.public_like(a["name"]):        # 빼 달라는 표시(@NoLogin)를 아무도 읽지 않거나, 클래스에 붙였는데 메서드만 본다 → 그대로 확인한다
            return self.unwired.unread(at["repo"], at["file"], a["name"]) is not None or \
                at is not fn and not at["file"].endswith(".cs") and (self._out_of_reach(a["name"], at, fn, e) or {}).get("kind") == "mark-on-class"
        if ev is None and at["file"].endswith((".java", ".kt", ".cs")) and S.auth_like(a["name"]):
            ev = self.unwired.unread(at["repo"], at["file"], a["name"]) or (self._out_of_reach(a["name"], at, fn, e) if not at["file"].endswith(".cs") else None)
        if ev:
            self._off.append(ev)
        return ev is not None

    def _dep_gate(self, repo: str, file: str, text: str) -> dict | None:
        """Depends(x) · Security(x) · dependencies=[Depends(x), …] 에 든 함수 가운데 로그인을 확인하는 것"""
        for m in re.finditer(r"\b(?:Depends|Security)\(\s*([\w.]+)", text):
            got = self.off.gate(repo, file, m.group(1))
            if got:
                return got
        return None

    def _dep_alias(self, repo: str, file: str, name: str) -> str:
        """StaffDep = Annotated[Staff, Depends(current_staff)] 같은 이름 → 적힌 글"""
        if repo not in self._aliases:
            self._aliases[repo] = {v: a["text"] for f in self.g.funcs_in_repo(repo) if f["kind"] == "file" and f["lang"] == "python"
                                   for v, asg in (f.get("assigns") or {}).items() for a in asg[:1] if "Depends(" in a.get("text", "") or "Security(" in a.get("text", "")}
        return self._aliases[repo].get(name, "")

    def _decide(self, fid: str) -> dict:
        g = self.g
        fn = g.funcs[fid]
        e = g.entries[fid]
        self._guards, self._perm_off = None, False
        repo, path = fn["repo"], (re.split(r"[#?]", e["path"] or "/")[0] or "/")   # /graphql#Query.x → /graphql
        evid = []
        c = self.classes_by_fid.get(fid)

        def result(status, ev, extra=()):
            return {"status": status, "decisive": ev, "evidence": [ev] + [x for x in extra if x is not ev][:5]}

        self._cur_method = (e.get("method") or "").upper()
        self.off.passes.verb = self._cur_method if self._cur_method in _VERBS else ""
        self.off.passes.here = here = self._here(fn, e, path) if e["framework"] not in NON_HTTP_FW else None
        self.off.passes.placed = placed(self.off.passes, e)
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
        if fn["lang"] == "csharp":                           # [AllowAnonymous] 는 어디에 붙었든(상위 클래스라도) [Authorize] 를 이긴다
            marks = [(a, fn) for a in annos] + [(a, cc) for cc in (g._chain_of(c) if c else []) for a in cc["annotations"]]
            free = next(((a, w) for a, w in marks if a["name"] == "AllowAnonymous"), None)
            lost = next(((a, w) for a, w in marks if a["name"] == "Authorize"), None)
            if free:
                ev = _ev("annotation", f"{'메서드' if free[1] is fn else '클래스 ' + free[1]['name']} [AllowAnonymous]", free[1]["file"], free[0]["line"], repo)
                if lost:
                    self._off.append({**ev, "kind": "allow-anonymous-wins", "detail": f"[Authorize] 가 붙어 있지만 {'이 메서드' if free[1] is fn else free[1]['name'] + ' 클래스'}의 "
                                      "[AllowAnonymous] 가 이긴다 — 로그인하지 않아도 부를 수 있다"})
                return result("PUBLIC", ev)
        annos = [a for a in annos if not self._dead(a, fn, fn, e)]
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
        later = None
        for p, dv in list((fn.get("param_defaults") or {}).items()) + list((fn.get("param_types") or {}).items()):
            dv = str(dv)
            if fn["lang"] == "python" and dv.isidentifier():
                dv = self._dep_alias(repo, fn["file"], dv) or dv
            if re.search(r"\b(Depends|Security)\(", dv):
                if self.off.passes.handed(fn, p) and self.off.passes.uses(fn, p):         # 토큰을 꺼내 본문에 넘긴다: 본문이 확인하는지에 달렸다
                    later = later or _ev("fastapi-depends", f"파라미터 {p} = {dv[:60]} — 토큰을 꺼내 본문에 넘긴다 (맞는 토큰인지 본문이 확인하는지 볼 것)", fn["file"], fn["line"], repo)
                    continue
                if S.auth_like(re.sub(r"^.*?(Depends|Security)\(", "", dv)) and not self._idle(repo, fn["file"], re.sub(r"^.*?(Depends|Security)\(", "", dv)):
                    return result("REQUIRED", _ev("fastapi-depends", f"파라미터 {p} = {dv[:60]}", fn["file"], fn["line"], repo))
                got = self._dep_gate(repo, fn["file"], dv)
                if got:
                    return result("REQUIRED", {**got, "kind": "fastapi-depends", "detail": f"파라미터 {p}: {got['detail']}"})
                self._weak(repo, fn["file"], re.findall(r"\b(?:Depends|Security)\(\s*([\w.]+)", dv))
            if re.match(r"^(CurrentUser|AuthUser|LoggedInUser|User\w*Dep|TokenDep|CurrentActiveUser)$", dv):
                return result("REQUIRED", _ev("fastapi-depends", f"파라미터 {p}: {dv} (인증 의존성 별칭)", fn["file"], fn["line"], repo))
        filled, lost_user = self._injected(fn, at, evid)
        if filled:
            return result("REQUIRED", filled)
        # 2. 클래스
        if c:
            chain = self.g._chain_of(c)
            skipped = set(fn.get("skipped_filters") or [])     # Rails skip_before_action :authenticate_user!, only: [...]
            if fn["lang"] == "ruby":
                skipped |= self._replaced_filters(chain, fn)
            dyn = self.actions.permissions(chain, fn, e) if fn["lang"] == "python" else None
            if dyn:                                          # 기능마다 다른 권한을 돌려준다
                names, f, opens = dyn
                text = f"[{', '.join(names or ())}]"
                ev = _ev("drf", f"{f['cls']}.get_permissions() → {text}" if names is not None else f"{f['cls']}.get_permissions() 가 기능마다 다른 권한을 돌려준다 — 이 기능({fn['name']})은 읽어 보아야 안다", f["file"], f["line"], repo)
                if names is not None and (all(n == "AllowAny" for n in names) or any("OrReadOnly" in n for n in names) and self._cur_method in ("GET", "HEAD", "OPTIONS")):
                    return result("PUBLIC", ev)
                if names is None and opens:
                    return result("UNKNOWN", ev)
                if names and not self._open_perm(repo, f["file"], text):
                    self._off += [x for x in [self.off.object_check(fn, chain, text)] if x]
                    return result("REQUIRED", ev)
            for cc in chain:
                d = self._anno_decision([a for a in cc["annotations"] if a["name"] not in skipped and not self._dead(a, cc, fn, e)],
                                        f"클래스 {cc['name']}", {"file": cc["file"], "repo": cc["repo"]})
                if d:
                    return result(*d)
                attrs = cc.get("attrs", {})
                pc = attrs.get("permission_classes")
                if pc is None and attrs.get("authentication_classes") is not None:
                    got = self._who_only(cc["repo"], cc["file"], attrs["authentication_classes"], cc["line"], cc["name"])
                    if got:
                        return result("REQUIRED", got)
                if pc and self._open_perm(cc["repo"], cc["file"], pc):
                    break
                if pc is not None and not re.search(r"[A-Za-z]", pc.replace("[", "").replace("]", "").replace("(", "").replace(")", "")):
                    return result("PUBLIC", _ev("drf", f"{cc['name']}.permission_classes = {pc} (빈 목록)", cc["file"], cc["line"], repo))
                if pc and re.search(r"OrReadOnly", pc) and self._cur_method in ("GET", "HEAD", "OPTIONS"):
                    return result("PUBLIC", _ev("drf", f"{cc['name']}.permission_classes = {pc} (읽기 허용)", cc["file"], cc["line"], repo))
                if pc:
                    if "AllowAny" in pc:
                        return result("PUBLIC", _ev("drf", f"{cc['name']}.permission_classes = {pc}", cc["file"], cc["line"], repo))
                    self._off += [x for x in [self.off.object_check(fn, chain, pc)] if x]
                    return result("REQUIRED", _ev("drf", f"{cc['name']}.permission_classes = {pc}", cc["file"], cc["line"], repo))
                gd = attrs.get("guards") or attrs.get("dependencies") or attrs.get("decorators") or attrs.get("method_decorators")
                on = self.actions.per_method(gd) if gd and gd.strip()[:1] == "{" else None
                if on is not None and fn["name"] not in on:
                    self._off.append(_ev("left-out", f"{cc['name']} 의 method_decorators 는 {', '.join(sorted(on))} 에만 걸린다 — {fn['name']} 은(는) 확인하지 않는다", cc["file"], cc["line"], repo))
                    gd = None
                if gd and S.auth_in(gd) and not self._idle(cc["repo"], cc["file"], gd):
                    # Litestar Controller.guards / Flask-RESTful method_decorators / Starlite dependencies
                    return result("REQUIRED", _ev("class-guards", f"{cc['name']} 클래스 guards/decorators = {gd[:60]}", cc["file"], cc["line"], repo))
                mix = next((i for i, b in enumerate(cc["bases"]) if b in ("LoginRequiredMixin", "PermissionRequiredMixin", "UserPassesTestMixin")), None)
                if mix and (view := next((b for b in cc["bases"][:mix] if b.endswith(("View", "ViewSet"))), None)):
                    self._off.append(_ev("left-out", f"{cc['name']} 의 {cc['bases'][mix]} 은 돌지 않는다 — {view} 뒤에 적어서 {view} 의 dispatch() 가 먼저 불린다(맨 앞에 적어야 한다)", cc["file"], cc["line"], repo))
                elif mix is not None:
                    return result("REQUIRED", _ev("mixin", f"{cc['name']}({', '.join(cc['bases'])})", cc["file"], cc["line"], repo))
            d = self._own_list(fn, chain, repo) if fn["lang"] == "php" else None
            if d:
                return result(*d)
            # 생성자/초기화 훅에서 인증 호출 또는 로그인 확인 후 거부 (모든 액션보다 먼저 실행)
            #   CodeIgniter $this->api->auth() / if (!$this->session->userdata('logged_in')) redirect('login')
            #   Yii/Cake beforeAction·beforeFilter, Python __init__/dispatch, Java 생성자
            for cc in chain:
                for mname in ("__construct", "__init__", "initialize", "_initialize", "init", "beforeAction", "beforeFilter", "dispatch", "Prepare",
                              "_remap", "before", "setup", cc["name"], *(("prepare",) if any("RequestHandler" in b for x in chain for b in x.get("bases") or []) else ())):             # Tornado
                    for mid in self.g.methods.get((cc["repo"], cc["name"], mname), []):
                        mf = g.funcs.get(mid)
                        if mf is None or mid == fid:
                            continue
                        for call in g._calls_by_caller.get(mid, []):
                            nm = call["name"]
                            if nm in ("__construct", "parent", "load", "library", "model", "helper", "database") or self._harmless_call(mid, call):
                                continue
                            # 동사형 인증 호출만 (생성자의 DI·클라이언트 생성 new AuthClient() 같은 것은 제외)
                            if (S.auth_like(nm) and re.match(r"(?i)^(check|require|ensure|verify|validate|assert|must|auth|is_?log|"
                                                             r"login|authenticate|authorize|guard|protect)", nm)) or \
                                    re.match(r"(?i)^(auth|authenticate|authorize|check_?(auth|login|session|token|permission)\w*|"
                                                           r"require_?(login|auth|user)\w*|ensure_?(login|auth)\w*|verify_?(token|session)\w*|"
                                                           r"is_?logged_?in_?or_?\w+|login_?required)$", nm):
                                return result("REQUIRED", _ev("constructor", f"{cc['name']}.{mname}() 에서 인증 호출 {call['recv'] + '.' if call['recv'] else ''}{nm}()",
                                                              mf["file"], call["line"], repo, call["code"]))
                        at_ = self.off.passes.hook(mf)
                        if isinstance(at_, Spared):
                            self._off.append(self.off.away(mf, at_))
                            continue
                        if at_:
                            return result("REQUIRED", _ev("constructor", f"{cc['name']}.{mname}() 이 로그인하지 않은 요청을 돌려보낸다: {at_[1][:80]}", at_[3], at_[0], repo, at_[1]))
                        bg = self._body_guard(mf, 1) if at_ is None else None          # 묻기만 하고 그대로 두는 것은 막는 것이 아니다
                        if bg:
                            return result("REQUIRED", {**bg, "detail": f"{cc['name']}.{mname}(): {bg['detail']}"})
        # 틀이 스스로 정해 둔 것 (관리자 화면 · 결제 알림 주소 · 적지 않으면 잠그는 틀): places.py
        door = e.get("door")
        if door:
            got = self._page_guard(fn) if door["status"] == "PUBLIC" else None                     # 열어 둔 주소라도 본문이 스스로 확인할 수 있다
            return result(*got, [door]) if got else result(door["status"], door)
        for f in e.get("opened") or ():                      # 웹소켓: 메시지보다 먼저, 연결을 맺을 때 확인한다
            x = g.funcs.get(f)
            if x is not None and self.off.passes.greets(x):
                return result("REQUIRED", _ev("socket-door", "연결을 맺을 때 로그인하지 않은 쪽은 받지 않는다", x["file"], x["line"], repo, (g._file_lines(x["repo"], x["file"]) or [""])[x["line"] - 1].strip()[:200]))
        # 3. 라우트 미들웨어 (Express/Laravel)
        note = e.get("note", "")
        if note.startswith("미들웨어:"):
            mws = [m.strip() for m in note[5:].split(",")]
            of = defaultdict(lambda: e["file"], e.get("mw_at") or {})        # 라우터를 단 파일에 적힌 이름은 그 파일에서 찾는다
            pub = [m for m in mws if S.public_like(m)]
            am = [m for m in mws if not S.public_like(m) and (S.auth_in(m) or _mw_auth(m) or self._dep_gate(repo, of[m], m) or self.off.gate(repo, of[m], m))]
            # 라우트 단위 명시적 예외(AllowAnonymous / withoutMiddleware / auth:false / nopriv / unless·ignore 경로)는 그룹 인증보다 우선
            explicit = [m for m in mws if re.match(r"(?i)(AllowAnonymous|withoutMiddleware|public\(|optional_auth)", m)]
            if explicit:
                return result("PUBLIC", _ev("route-middleware", f"라우트 인증 예외 {', '.join(explicit)}", e["file"], e["line"], repo, e["code"]))
            for m in mws:
                if m not in am:
                    self._weak(repo, of[m], [m])
            am = [m for m in am if not self._idle(repo, of[m], m)]
            left = {m: self.off.passes.dropped(repo, of[m], m) for m in am if of[m].endswith(".go")}
            if am and all(left.get(m) for m in am):
                return result("PUBLIC", _ev("route-middleware", f"검사에서 빼 둔 주소 ({am[0]} 의 Skipper)", e["file"], e["line"], repo, e["code"]))
            if None in left.values():
                evid.append(_ev("route-middleware", f"{am[0]} 에 건너뛰는 조건이 있다 — 이 주소가 거기 드는지 알 수 없다", e["file"], e["line"], repo, e["code"]))
                am = [m for m in am if m not in left or left[m] is False]
            if am:
                return result("REQUIRED", self._stands(_ev("route-middleware", f"라우트 미들웨어 {', '.join(f'{m[5:]}줄에 적은 함수' if m.startswith('func@') else m[:60] for m in am)}", e["file"], e["line"], repo, e["code"]), repo, None, am, of))
            if pub and not am:
                return result("PUBLIC", _ev("route-middleware", f"로그인하지 않아도 부르게 둔 라우트 {', '.join(pub)}", e["file"], e["line"], repo, e["code"]))
        if e["framework"] in ("laravel", "php-router"):
            d = self._laravel_route(e, fn)
            if d:
                return result(*d)
        # 3-1. 프레임워크 전역 설정
        nest = self._nest(e, c)
        glob = self.mine("global_guard", repo, at) if nest else self.mine("cs_global", repo, at) if fn["file"].endswith((".cs", ".cshtml")) else []
        if nest and glob:                                    # 가드가 여럿이면 모두 지나가야 한다: 반드시 막는 가드가 하나라도 있으면 열린 기능이 아니다
            lets = [(x, self._lets(x, fn, e, c)) for x in glob]
            got = next((r for _x, r in lets if r and r[0] == "PUBLIC"), None)
            if got and not any(r is None and (hs := self.hooks.get(id(x))) and all(self.off.passes.blocks(h) for h in hs) for x, r in lets):
                return result(*got)
        glob = [x for x in glob if not self._let_by(x, fn, e, c)]
        if glob:
            return result("REQUIRED", self._by_mark(glob[0], fn, c) if nest else glob[0])
        if e["framework"] in ("drf", "django") and not self._perm_off:
            kind = "drf" if e["framework"] == "drf" or self._is_drf(fn, c) else "django"
            dj = [x for x in self.mine("drf_default", repo, at, lambda x: x[1]) if x[0] in ("", kind)]
            if dj:
                return result("REQUIRED", dj[0][1], evid)
            skip = [x for x in self.mine("drf_default", repo, at, lambda x: x[1]) if x[0] == "django"]
            if skip and kind == "drf":
                self._off.append(_ev("drf-middleware", "Django 의 LoginRequiredMiddleware 는 DRF 뷰에 걸리지 않는다 (DRF 3.16 부터 스스로 빠진다) — permission_classes 나 "
                                     "DEFAULT_PERMISSION_CLASSES 가 따로 있어야 한다", skip[0][1]["file"], skip[0][1]["line"], repo))
        # 3-2. 앱 전체에 건 것 (everywhere.py)
        for w in self.mine("wide", repo, at, lambda x: x["ev"]) if e["framework"] not in NON_HTTP_FW else ():
            got = self.all.on(w, fn, e, path)
            if got is False:
                continue
            if w["idle"]:
                ps = self.off.passes
                self._off += [next((self.off.away(f, a) for f in w["fns"] if (a := ps.by_path(f))), w["idle"])] if got else []
            elif w.get("late"):
                self._off.append(_ev("late-use", f"{w['ev']['detail'].split(' — ')[0]} 은 이 기능에 걸리지 않는다 — 처리 함수를 돌리는 줄({w['late']}행)보다 뒤에 적혀 있다", w["ev"]["file"], w["ev"]["line"], repo, w["ev"]["code"]))
            elif not self._let_by(w["ev"], fn, e, c):
                if got and (w["sure"] or any(self.off.passes.shuts(f) for f in w["fns"])):
                    return result("REQUIRED", w["ev"], evid)
                evid.append(w["ev"])
        # 4. 보안 설정 경로 규칙 (먼저 선언된 규칙 우선)
        known = self.mine("path_rules", repo, at, lambda x: x.ev)
        rules = PR.pick(known, lambda ps: any(path_match(p, path) for p in ps), PR.module_of(fn["file"]), self.boot_apps.get(repo, frozenset()))
        inter = self.mine("inter_rules", repo, at, lambda x: x[2])
        if e["framework"] not in NON_HTTP_FW:
            self._off += self.off.path_notes(fn, e, path, self._cur_method, rules, inter, path_match, ant_regex, known)
        for r in rules:
            if PR.hits(r, self._cur_method) and any(path_match(p, path) for p in r.pats):
                return result(r.dec, {**r.ev, "role": True} if strength(r) == 2 else r.ev, evid)
        # 5. 인터셉터/필터
        if e["framework"] == "struts2" and (d := self._struts(fid, fn)):
            return result(*d, evid)
        hint = free = None
        for inc, exc, ev in inter:
            if any(path_match(p, path) for p in inc) and not any(path_match(p, path) for p in exc):
                got = self._lets(ev, fn, e, c)
                if got is None:
                    return result("REQUIRED", ev, evid)
                free, hint = free or (got[1] if got[0] == "PUBLIC" else None), hint or (got[1] if got[0] == "UNKNOWN" else None)
        if free:
            return result("PUBLIC", free, evid)
        for inc, exc, ev in inter:                           # 제외 주소는 그 인터셉터에만 해당하므로, 걸리는 것이 하나도 없을 때만 공개다
            if any(path_match(p, path) for p in exc):
                return result("PUBLIC", {**ev, "detail": "인증 인터셉터 제외 경로: " + ev["detail"]}, evid)
        # 6. 이 라우트가 지나는 라우터에 먼저 건 공통 미들웨어
        own = next((x["args"][-1]["text"] for x in self.calls_at(repo, e["file"], e["line"]) if x["args"] and x["name"].upper() == self._cur_method), "") if e["file"].endswith((".js", ".ts", ".mjs", ".cjs", ".mts", ".cts")) else ""
        if own and "=>" not in own and "function" not in own and (fs := self.off.passes.defs(repo, e["file"], own)) and all(map(self.off.passes.blocks, fs)) and self.off.passes.page(fn, self._cur_method)[0] != "blocks" and (got := self.off.gate(repo, e["file"], own)):            # app.get('/api/Users', isAuthorized()): 처리 함수 자리에 검사만 적었다
            return result("REQUIRED", {**got, "detail": "처리 함수 자리에 적은 함수가 스스로 로그인을 확인한다: " + got["detail"]}, evid)
        for inc, exc, note, there in self.mine("idle_mw", repo, at, lambda x: x[2]):
            if any(path_match(p, path) for p in inc) and not any(path_match(p, path) for p in exc) and \
                    (there is None or (got := self.js.passed(there, e, path)[0]) or got is None and there["app"] and covers(there["pfx"], path)):
                self._off.append(note)
        unsure = late = let = None
        for x in self.mine("router_mw", repo, at, lambda x: x["ev"]):
            ev = x["ev"]
            if x["line"] == e["line"] and x["file"] == e["file"] and self._cur_method in ("USE", "ALL", "ANY"):
                # 이 진입점이 곧 인증 미들웨어 (app.use(prefix, (req,res,next) => { 토큰 확인 … 401 })): 검사 자체
                return result("REQUIRED", {**ev, "detail": "이 미들웨어 자체가 인증 검사: " + ev["detail"]}, evid)
            got, base = self.js.passed(x, e, path)
            if got == "":
                continue
            if here is not None:
                self.off.passes.here = here._replace(base=base)
            if got is False:
                late = late or ev
            elif got and self.js.let_go(x, path, self._cur_method):
                let = let or {**ev, "detail": "검사에서 빼 둔 주소 (unless): " + ev["detail"]}
            elif (got or not unsure and x["app"] and not x["pfx"]) and not self._let_by(ev, fn, e, c):
                if got:
                    return result("REQUIRED", ev, evid)
                unsure = ev
        self.off.passes.here = here
        if let:
            return result("PUBLIC", let, evid)
        if unsure:
            evid.append({**unsure, "detail": "앱 전역 미들웨어 (적용 순서 확인 필요): " + unsure["detail"]})
        elif late and any(v in CHANGING for v in self._cur_method.split(",")):
            self._off.append(_ev("late-use", f"{late['detail']} 은 이 라우트에 걸리지 않는다 — 이 라우트를 등록한 줄보다 뒤에 적혀 있다", late["file"], late["line"], late["repo"], late["code"]))
        # 7. 핸들러 본문 첫머리의 로그인 확인 (Next.js getServerSession, Sinatra halt 401, gqlgen ForContext, 레거시 PHP 세션 …). 바깥 길의 인증은 decide() 가 본다
        got = None if lost_user or e["framework"] in NON_HTTP_FW else self._page_guard(fn)          # 요청 값으로 채워진 사용자는 비어 있는지 보아도 소용이 없다
        if got:
            return result(*got, evid)
        if later and not self.off.passes.page(fn, self._cur_method)[0]:
            evid.append(later)
        if e["framework"] == "nextjs" and e["file"].rsplit("/", 1)[-1].startswith("route.") and "/app/" in "/" + e["file"]:
            self._off += [x for x in [self.off.next_layout(fn, e)] if x]
        if e.get("mw_place"):
            at_, want = e["mw_place"]
            self._off.append(_ev("middleware-place", f"{at_} 는 실행되지 않는다 — Next.js 는 app·pages 폴더와 같은 자리({want}/)에 둔 것만 읽는다", at_, 1, repo))
        lost = g._mount_lost.get((repo, e["file"]))
        if lost:
            self._off.append(_ev("sub-app", f"바깥 앱의 dependencies=[{lost['deps'].strip('[]')}] 는 이 기능에 걸리지 않는다 — {lost['prefix']} 는 mount 로 붙인 따로 도는 앱이다", lost["file"], lost["line"], repo))
        # 8. 추정
        if evid:
            return result("LIKELY", evid[0], evid)
        gf = [x for x in self.mine("global_filter", repo, at) if self._lets(x, fn, e, c) is None] if fn["lang"] in ("java", "kotlin") and e["framework"] not in NON_HTTP_FW else []
        if gf:
            sure = next((x for x in gf if (hs := self.hooks.get(id(x))) and any(self.off.passes.blocks(h) for h in hs)), None) if self.boot_apps.get(repo) else None
            return result("REQUIRED", sure) if sure else result("LIKELY", gf[0])
        if c:
            for cc in self.g._chain_of(c)[1:]:
                if S.auth_like(cc["name"]) and not cc.get("filters"):          # 무엇을 거는지 읽은 것은 위에서 이미 가렸다: skip_before_action 으로 뺀 액션
                    return result("LIKELY", _ev("base-class", f"상위 클래스 {cc['name']} (인증 처리 추정)", cc["file"], cc["line"], repo))
            for cc in self.g._chain_of(c):
                for mid in self.g.methods.get((cc["repo"], cc["name"], "__construct"), []) + \
                        self.g.methods.get((cc["repo"], cc["name"], cc["name"]), []):
                    if self.off.passes.hook(g.funcs[mid]) is not None:          # 돌려 보아서 무엇을 하는지 안다
                        continue
                    for call in g._calls_by_caller.get(mid, []):
                        if re.search(r"(?i)session|is_?log(ged)?_?in|check_?(auth|login)|login_?check", call["code"]):
                            return result("LIKELY", _ev("constructor", f"{cc['name']} 생성자 세션/로그인 검사",
                                                        g.funcs[mid]["file"], call["line"], repo, call["code"]))
        if e["framework"] == "php-file" and not any(x["kind"] == "by-address" for x in self._off):
            for call in g._calls_by_caller.get(fid, []):
                if call["kind"] == "include":
                    # include 대상 파일이 실제로 세션 확인 후 종료(exit/die)하면 확정
                    bm = re.search(r"([\w.-]+\.php)", " ".join(a["text"] for a in call["args"]))
                    for f2 in sorted({f["file"] for f in g.funcs_in_repo(repo) if f["kind"] == "file" and
                                      f["file"].split("/")[-1] == bm.group(1)} if bm else ()):
                        t2 = "\n".join(g._file_lines(repo, f2) or [])
                        if re.search(r"(?is)if\s*\(\s*(!|empty\(|!isset\().{0,80}(\$_SESSION|is_?log|auth|user).{0,200}?\b(exit|die)\b", t2):
                            return result("REQUIRED", _ev("php-include", f"include {f2}: 세션 확인 후 종료", fn["file"], call["line"], repo, call["code"]))
                if call["kind"] == "include" and S.auth_like(" ".join(a["text"] for a in call["args"])):
                    return result("LIKELY", _ev("php-include", "인증/세션 체크 파일 include", fn["file"], call["line"], repo, call["code"]))
                if "$_SESSION" in call["code"] and re.search(r"(?i)header|exit|die|redirect|location", call["code"]):
                    return result("LIKELY", _ev("php-session", "세션 검사 후 리다이렉트/종료", fn["file"], call["line"], repo, call["code"]))
        if fn["lang"] in ("java", "kotlin") and e["framework"] not in NON_HTTP_FW:
            self._off += self.unwired.unplaced(repo, at)[:2]
        # 9. 로그인 인증 대상이 아닌 진입점: HTTP 가 아님 / 테스트·예제 코드 / 직접 접근이 막힌 PHP 파일
        na = self._not_applicable(fn, e)
        if na:
            return {"status": "UNKNOWN", "sub": "N/A", "decisive": na, "evidence": [na]}
        return {"status": "UNKNOWN", "decisive": hint, "evidence": [hint] if hint else []}

    # 강한 주체: 그 자체가 로그인 상태 (어떤 거부든 인증 검사)
    _BG_STRONG = re.compile(r"(?i)(\bsession\b|getServerSession|getSession|\bauth\(\)|is_?authenticated|logged_?in|isLoggedIn|"
                            r"ForContext|\$_SESSION|Auth::check|is_user_logged_in|current_?user|currentUser|"
                            r"(req|request|ctx|context|locals|ctx\.state)\.(user|session|auth|principal|identity)\b|"
                            r"context\[:current_user\]|\bprincipal\b|\bclaims\b|\bidentity\b|"
                            # Java/Spring/Servlet · Shiro · Rails/Devise · Laravel · CodeIgniter · Django · Go
                            r"getAuthentication\(|SecurityContextHolder|getUserPrincipal\(|getRemoteUser\(|isUserInRole\(|"
                            r"getSubject\(\)|isAnonymous|is_anonymous|user_signed_in\?|signed_in\?|logged_in\?|"
                            r"Auth::guest|auth\(\)->guest|auth\(\)->check|->logged_in\(|userdata\(|is_?guest|isGuest|"
                            r"request\.user\.is_authenticated|UserFromContext|GetUser\(|MustGetUser)")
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

    def _page_guard(self, fn: dict) -> tuple | None:
        """처리 함수가 로그인하지 않은 요청을 스스로 막는가 → (판정, 근거). 본문을 돌려 보고, 답을 모를 때만 글자로 찾는다"""
        got, r = self.off.passes.page(fn, self._cur_method)
        if got == "blocks":
            line, code, hard, file = r.where
            return ("REQUIRED", _ev("body-guard", f"본문: 로그인하지 않은 요청은 여기서 끝난다 — {code[:80]}", file, line, fn["repo"], code)) if hard else \
                ("LIKELY", _ev("body-user", f"본문이 로그인한 사용자의 값을 바로 쓴다 — 로그인하지 않았으면 오류로 멈춘다: {code[:80]}", file, line, fn["repo"], code))
        if got == "after":
            line, name, file = r.late
            self._off.append(_ev("never-stops", f"로그인하지 않으면 거절하는 응답을 보내지만 거기서 끝내지 않는다 — {line}행의 {name}() 이 그대로 실행된다", file, line, fn["repo"]))
            return None
        if got == "present":
            self._off.append(_ev("never-stops", "본문이 토큰이 있는지만 보고 맞는 것인지는 확인하지 않는다 — 아무 값이나 지어 보내면 일이 그대로 실행된다", fn["file"], fn["line"], fn["repo"]))
            return None
        if got == "idle":
            file, _, _, line, code = r.turns[0]
            return "LIKELY", _ev("body-idle", f"본문이 로그인한 요청일 때만 일을 한다 — 로그인하지 않으면 건너뛴다: {code[:80]}", file, line, fn["repo"], code)
        if got == "some":
            line, code, _, file = r.where
            return "LIKELY", _ev("body-part", f"로그인 확인이 다른 조건과 함께 걸려 있다 — 설정이나 모드에 따라 확인하지 않고 지나갈 수 있다: {code[:80]}", file, line, fn["repo"], code)
        ps = self.off.passes
        away = ps.spared(lambda: ps.page(fn, self._cur_method)[0] == "blocks", fn, r)
        if away:                                             # 공통 파일이 이 화면은 빼 두었다: in_array(basename($_SERVER['PHP_SELF']), $open)
            self._off.append(self.off.away(fn, away))
            return None
        if got == "open" or r is not None and not r.unsure and not r.asked:                       # 누구인지 묻는 데가 없다: if (!user) 는 찾는 회원이 없다는 뜻이다
            return None
        # 끝까지 돌려 보니 로그인하지 않은 요청이 거절당하지 않고 지나간다: if user.is_authenticated and order.user_id != user.id: abort(403)
        bg = self._body_guard(fn, free=r is not None and r.free and not (r.unsure or r.vague) and r.where is None)
        return ("REQUIRED", bg) if bg else None

    def _body_guard(self, fn, depth=0, free=False):
        """본문 앞쪽(최대 13줄)에서 로그인 여부를 확인하고 거부(401/로그인 이동/예외/종료)하는 코드.
        위험 호출보다 먼저 와야 하고, 첫머리에서 부르는 프로젝트 헬퍼(protected! / requireUserId)는 한 단계 따라간다.
        free: 돌려 보아서 조건문들은 이미 안다. 모르는 라이브러리를 부르는 것만 이름으로 찾는다"""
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
            st = ln.strip().split(" //")[0].split("\t//")[0]          # 줄 끝에 적힌 말은 코드가 아니다: if (!req.query.id) { // session 에서 꺼낸다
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
                if echoed(seg):
                    continue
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
            if not re.search(r"(?i)!|\bnot\b(?!\s+(?:none|null|nil)\b)|\bunless\b|==\s*(nil|null|None|false)|===\s*(null|undefined)|is\s+None|\bempty\(|"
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
            if free:
                continue
            if (self._BG_STRONG.search(seg) or any(of_ctx(x.rpartition(".")[2], x.rpartition(".")[0]) for x in re.findall(r"[\w.]+", seg[:300]))) and self._BG_EXIT_ANY.search(win) and \
                    not re.search(r"(?i)\b(404|not_?found)\b", win[:200]):
                return _ev("body-guard", f"본문 로그인 확인 후 거부: {st[:80]}", fn["file"], fn["line"] + i, fn["repo"], st)
            if self._BG_WEAK.search(seg) and self._BG_EXIT_AUTH.search(win):
                return _ev("body-guard", f"본문 로그인 확인 후 거부: {st[:80]}", fn["file"], fn["line"] + i, fn["repo"], st)
        return None

    # 예전 정규식 (?:\s*/\*.*?\*/|\s*//[^\n]*|\s*#[^\n]*|…)* 는 주석 줄이 많은 파일(MantisBT)에서 주석 한 줄을 여러 조각으로
    # 나누는 경우의 수가 지수적으로 늘어 멈췄다 → 머리말(주석·declare·namespace·use)은 선형으로 건너뛰고, 그 위치에서만 검사
    _PHP_GUARD_AT = re.compile(r"(?i)(?:defined\s*\(\s*['\"]\w+['\"]\s*\)\s*(or|\|\|)\s*(exit|die|return)|"
                               r"if\s*\(\s*!\s*defined\s*\(\s*['\"]\w+['\"]\s*\)\s*\)\s*(?:\{\s*)?(exit|die|header))")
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
        if any(unshipped(f) or is_test_file(f) or sample_dir(f) or in_dirs(f, ("examples",)) for f in (fn["file"] or "", e.get("file") or "")):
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

    def lara_names(self, repo: str) -> dict:
        """Kernel.php · bootstrap/app.php 에 적은 별칭 → 클래스 이름"""
        if repo not in self._lara:
            self._lara[repo] = {m.group(1): m.group(2).rsplit("\\", 1)[-1] for f in self.g.repo_files.get(repo, ()) if f.endswith(("Kernel.php", "bootstrap/app.php"))
                                for m in re.finditer(r"""['"]([\w.-]+)['"]\s*=>\s*([\w\\]+)::class""", "\n".join(self.g._file_lines(repo, f) or []))}
        return self._lara[repo]

    def _lara_gate(self, repo: str, file: str, text: str) -> bool:
        """middleware(…) 에 적힌 것 가운데 로그인·역할을 확인하고 막는 것이 있는가. 별칭('member')은 Kernel.php · bootstrap/app.php 에서 클래스를 찾아 본문을 본다"""
        names = [x.split(":")[0] for x in re.findall(r"['\"]([^'\"]+)['\"]", text or "")] + [re.split(r"\W", x)[-1] for x in (text or "").split("::class")[:-1]]
        for n in dict.fromkeys(names or [_strip(text)]):
            cls = self.lara_names(repo).get(n, n)
            if (S.auth_like(n) or _LARAVEL_AUTH_MW.match(n) or self.off.gate(repo, file, cls)) and not self._lara_idle(repo, file, cls):
                return True
            self._weak(repo, file, [cls])
        return False

    def _lara_idle(self, repo: str, file: str, cls: str) -> bool:
        note = self.off.idle_note(repo, file, cls)
        self._off += [note] if note else []
        return note is not None

    def _own_list(self, fn, chain, repo):
        """PHP 컨트롤러가 스스로 거는 검사. 어느 기능에 거는지 적은 목록(only · except)까지 본다"""
        for cc in chain:
            for name, only, exc, f, line, code in self.actions.middlewares(cc):
                out = fn["name"] in exc or only and fn["name"] not in only
                if not self._lara_gate(repo, cc["file"], name):
                    continue
                if out:
                    self._off.append(_ev("left-out", f"{cc['name']} 에 건 {name} 은(는) {fn['name']} 에 돌지 않는다 — {'except 목록에 들어 있다' if fn['name'] in exc else 'only 목록에 없다'}", f["file"], line, repo, code[:200]))
                    continue
                return "REQUIRED", _ev("laravel", f"{cc['name']} 생성자 middleware", f["file"], line, repo, code[:200])
        if not fn["name"].startswith("action"):
            return None
        act, lost = action_id(fn["name"]), None
        for cc in chain:                                     # Yii2: 자식의 behaviors() 가 부모 것을 부르지 않으면 부모의 검사는 돌지 않는다
            y = self.actions.yii(cc)
            own = [f for f, _s in self.actions._src(cc, "behaviors")]
            if y is None and own:
                lost = lost or next((f for f, s in self.actions._src(cc, "behaviors") if "parent::behaviors" not in s), None)
                continue
            if y is None:
                continue
            at = y["fn"]["file"], y["line"], repo
            if lost:
                self._off.append(_ev("left-out", f"{cc['name']} 의 AccessControl 은 {act} 에 돌지 않는다 — {lost['cls']} 의 behaviors() 가 parent::behaviors() 를 부르지 않는다", lost["file"], lost["line"], repo))
                return None
            if hits(y["except"], act) or y["only"] and not hits(y["only"], act):
                self._off.append(_ev("left-out", f"{cc['name']} 의 AccessControl 은 {act} 에 돌지 않는다 — {'except 목록에 들어 있다' if hits(y['except'], act) else 'only 목록에 없다'}", *at))
                return None
            maybe = False
            for allow, acts, roles, more in y["rules"]:      # 위에서부터 처음 맞는 규칙 하나. 맞는 것이 없으면 거절한다
                if acts and not hits(acts, act) or roles and "?" not in roles:
                    continue
                if more:                                     # matchCallback · ips: 돌려 봐야 안다
                    maybe = True
                    continue
                if allow:
                    return "PUBLIC", _ev("yii", f"{cc['name']} 의 AccessControl 이 {act} 을(를) 로그인하지 않은 사람에게도 허락한다", *at)
                break
            return "LIKELY" if maybe else "REQUIRED", _ev("yii", f"{cc['name']} 의 AccessControl 규칙", *at)
        return None

    def _laravel_route(self, e, fn):
        g = self.g
        repo, file = e["repo"], e["file"]
        for c in self.calls_at(repo, file, e["line"]):
            if c["name"] in ("middleware", "withoutMiddleware"):
                if any(self._lara_gate(repo, file, a["text"]) for a in c["args"]):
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
                            any(self._lara_gate(repo, file, t) for t in _mw_texts(c["recv"])) or
                            any(self._lara_gate(repo, file, x) for t in outside(c["args"]) for x in listed(t, "middleware"))):
                        return "REQUIRED", _ev("laravel", "auth 미들웨어 그룹 안의 라우트", file, c["line"], repo, c["code"])
        return None


def _servlet_pats(p: str) -> list:
    """web.xml 의 <url-pattern> → 이 분석기의 주소 모양. 서블릿의 /admin/* 는 몇 단계든 덮고, *.do 는 폴더를 가리지 않는다"""
    p = p.strip()
    return ["/**/" + p] if p.startswith("*.") else ["/**"] if p in ("/", "/*") else [p[:-2] + "/**", p[:-2]] if p.endswith("/*") else [p]


_FREES = frozenset(("exempt", "skip", "no", "not", "without", "public", "anonymous", "optional", "ignore", "bypass", "free", "unprotected"))


def _quoted(text: str, call: str) -> list:
    """->name('rows.edit') → ['rows.edit']"""
    out, i = [], text.find(call)
    while i >= 0:
        rest = text[i + len(call):].lstrip()
        if rest[:1] in ("'", '"') and rest.find(rest[0], 1) > 0:
            out.append(rest[1:rest.find(rest[0], 1)])
        i = text.find(call, i + 1)
    return out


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
    names = re.findall(r"['\"]([^'\"]+)['\"]", S.own_job(text or "")) or [_strip(text)]
    return any(S.auth_like(n.split(":")[0]) or _LARAVEL_AUTH_MW.match(n.strip()) for n in names if n)


def _mw_texts(recv: str) -> list:
    """체인 수신자 Route::domain(..)->middleware(['admin', 'verified'])->prefix(..) 의 middleware(...) 인자들"""
    out, i = [], (recv or "").find("middleware(")
    while i >= 0:
        e = PR.close(recv, i + 10)
        out.append(recv[i + 11:e])
        i = recv.find("middleware(", e)
    return out


def detect_auth(g) -> None:
    det = AuthDetector(g)
    det.collect()
    g.auth = {}
    cnt = defaultdict(int)
    for fid in g.entries:
        r = det.decide(fid)
        g.auth[fid] = r
    g.tricks = det.tricks
    # 레포(서비스가 여럿이면 이 서비스)에서 인증 장치(보안 설정·필터·인터셉터·미들웨어·가드·데코레이터·본문 검사)를 하나도 못 찾았으면
    # '미확인' 대신 '인증 장치 없음' — 적용 여부를 모르는 것이 아니라 코드에 인증 구현이 보이지 않는 것
    mech, seen = det.mech_files(), {}
    for fid, r in g.auth.items():
        for e, rx in [(g.entries[fid], r)] + [(x, x["judged"]) for x in g.entries[fid].get("alts") or () if x.get("judged")]:
            if rx["status"] in ("REQUIRED", "LIKELY", "PUBLIC"):
                mech[g.funcs[fid]["repo"]].add(e.get("file") or g.funcs[fid]["file"])

    def has_mech(repo: str, file: str) -> bool:
        k = (repo, det.sv.near(repo, file), file.rsplit(".", 1)[-1])
        if k not in seen:
            seen[k] = any(det.sv.same(repo, f, file) for f in mech.get(repo, ()))
        return seen[k]

    def explain(fid: str, e: dict, r: dict) -> dict:
        """'모름' 의 까닭까지 적은 판정"""
        fn, repo = g.funcs[fid], g.funcs[fid]["repo"]
        at = e.get("file") or fn["file"]
        if r["status"] != "UNKNOWN" or r.get("sub"):
            return r
        if not has_mech(repo, at):
            where = f"이 서비스({det.sv.near(repo, at)})" if mech.get(repo) else "레포 전체"
            ev = _ev("no-auth-mechanism", f"{where}에서 인증 장치(보안 설정·필터·미들웨어·가드·인증 데코레이터·로그인 검사)를 찾지 못함 — "
                                          "게이트웨이/외부 프록시가 인증하는지 확인", fn["file"], fn["line"], repo)
            return {"status": "UNKNOWN", "sub": "NONE", "decisive": ev, "evidence": [ev]}
        left = next((x for x in e.get("gate_off") or () if x["kind"] == "left-out"), None) if e is g.entries[fid] else None
        if left and (e.get("framework") or "") not in _MODELED_FW:         # 컨트롤러가 스스로 거는 검사가 이 기능만 빼 두었다 (Yii 의 only · except)
            return {"status": "UNKNOWN", "sub": "UNPROTECTED", "decisive": left, "evidence": [left]}
        if (e.get("framework") or "") in _MODELED_FW:
            # 인증 적용 방식을 전부 보는 프레임워크(라우트 미들웨어·데코레이터·가드·전역 설정)에서 아무것도 안 걸림 = 기본값 공개
            ev = _ev("unprotected", f"레포에는 인증 장치가 있지만 이 라우트에는 적용되지 않음 ({e.get('framework')}: 미들웨어·데코레이터·가드 없음)",
                     e.get("file") or fn["file"], e.get("line") or fn["line"], repo)
            why = [r["decisive"]] if (r.get("decisive") or {}).get("kind") == "by-address" else []             # 있는 검사가 왜 이 주소를 지나치는지 안다
            return {"status": "UNKNOWN", "sub": "UNPROTECTED", "decisive": (why or [ev])[0], "evidence": why + [ev]}
        return r
    for fid, r in g.auth.items():
        e = g.entries[fid]
        g.auth[fid] = explain(fid, e, r)
        for x in e.get("alts") or ():
            x["judged"] = explain(fid, x, x.get("judged") or r)
    with spared("Livewire 판정"):
        live_of(g).settle()                                  # Livewire: 컴포넌트를 보여 주는 화면의 판정을 따른다
    for r in g.auth.values():
        cnt[r.get("sub") or r["status"]] += 1
    print(f"[graph] 인증 판정 {dict(cnt)}")
    from .before import Before
    g.before = {}
    with spared("틀이 부르는 함수"):
        g.before = Before(det).run()
    if g.before:
        print(f"[graph] 틀이 부르는 함수 {len(g.before):,}개를 주소와 이었습니다")
