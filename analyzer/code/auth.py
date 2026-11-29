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

from . import sinks as S

REQ_ANNOS = {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "Authenticated", "RequiresAuthentication",
             "RequiresPermissions", "RequiresRoles", "RequiresUser", "login_required", "permission_required",
             "jwt_required", "user_passes_test", "staff_member_required", "auth_required", "token_required",
             "requires_auth", "UseGuards", "Roles", "Auth", "Authorized", "Authorize", "Security", "IsGranted"}
PUB_ANNOS = {"PermitAll", "Public", "AllowAnonymous", "AnonymousAllowed", "SkipAuth", "NoAuth", "IgnoreAuth",
             "csrf_exempt_public"}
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
        if p.startswith("**", i):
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
        self.path_rules = defaultdict(list)     # repo -> [(patterns, decision, ev)] (순서 유지)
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
        for _, c in calls_sorted:
            fn = g.funcs.get(c["caller"])
            if fn is None:
                continue
            repo, recv = fn["repo"], c["recv"]
            # Spring Security DSL
            if c["name"] in DECISIONS and re.search(r"(?i)(ant|request|mvc|regex|path|security)Matchers?\(|"
                                                   r"anyRequest\(\)|anyExchange\(\)", recv):
                last = max(recv.rfind("Matchers("), recv.rfind("matchers("))
                if "anyRequest()" in recv[-20:] or "anyExchange()" in recv[-20:]:
                    pats = ["/**"]
                else:
                    seg = recv[last:] if last >= 0 else recv
                    pats = [p for p in re.findall(r"[\"']([^\"']+)[\"']", seg) if p.startswith("/")]
                if pats:
                    self.path_rules[repo].append((pats, DECISIONS[c["name"]], _ev(
                        "spring-security", f"{', '.join(pats)} → {c['name']}()", fn["file"], c["line"], repo, c["code"])))
            # Kotlin Spring Security DSL: authorizeHttpRequests { authorize("/api/public/**", permitAll); authorize(anyRequest, authenticated) }
            if c["name"] == "authorize" and len(c["args"]) >= 2 and fn["file"].endswith(".kt"):
                tgt, acc = c["args"][0]["text"].strip(), c["args"][-1]["text"].strip()
                pats = ["/**"] if tgt in ("anyRequest", "anyExchange") else ([_strip(tgt)] if c["args"][0]["literal"] else [])
                dec = DECISIONS.get(re.split(r"[(\s]", acc)[0]) or ("REQUIRED" if re.match(r"has\w+\(", acc) else None)
                if pats and dec:
                    self.path_rules[repo].append((pats, dec, _ev("spring-security", f"authorize({tgt}, {acc})", fn["file"],
                                                                 c["line"], repo, c["code"])))
            if c["name"] in ("antMatchers", "requestMatchers", "mvcMatchers") and "ignoring()" in recv:
                pats = [_strip(a["text"]) for a in c["args"] if a["literal"]]
                self.path_rules[repo].insert(0, (pats, "PUBLIC", _ev(
                    "spring-security", f"web.ignoring() {', '.join(pats)}", fn["file"], c["line"], repo, c["code"])))
            # Spring MVC 인터셉터
            if c["name"] in ("addPathPatterns", "excludePathPatterns") and "addInterceptor" in recv:
                im = re.search(r"addInterceptor\(\s*(?:new\s+)?([\w.]+)", recv)
                iname = im.group(1) if im else recv
                if S.auth_like(iname):
                    pats = [_strip(a["text"]) for a in c["args"] if a["literal"]]
                    pats += [p for a in c["args"] if not a["literal"] for p in re.findall(r"[\"'](/[^\"']*)", a["text"])]
                    inc = pats if c["name"] == "addPathPatterns" else []
                    exc = pats if c["name"] == "excludePathPatterns" else []
                    if c["name"] == "excludePathPatterns":
                        im2 = re.search(r"addPathPatterns\(([^)]*)\)", recv)
                        if im2:
                            inc = re.findall(r"[\"']([^\"']+)", im2.group(1))
                    self.inter_rules[repo].append((inc, exc, _ev(
                        "interceptor", f"{iname}: 포함 {inc or '-'} / 제외 {exc or '-'}", fn["file"], c["line"], repo,
                        c["code"])))
            # Express/Koa router.use(auth)
            if c["name"] == "use" and fn["lang"] in ("javascript", "typescript", "tsx"):
                mws = [a["text"] for a in c["args"] if not a["literal"]]
                if any(S.auth_like(m.split("(")[0]) for m in mws):
                    ev = _ev("middleware", f"{recv}.use({', '.join(m[:40] for m in mws)})", fn["file"], c["line"],
                             repo, c["code"])
                    path_lit = _strip(c["args"][0]["text"]) if c["args"][0]["literal"] else ""
                    self.router_mw[(repo, fn["file"], recv)].append((c["line"], ev, path_lit))
                    if recv in ("app", "server") and not path_lit:
                        self.app_mw[repo].append(ev)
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
        self.global_guard = {}
        for c in g.calls:
            fn = g.funcs.get(c["caller"])
            if not fn:
                continue
            if c["name"] == "useGlobalGuards" and any(S.auth_like(a["text"]) for a in c["args"]):
                self.global_guard[fn["repo"]] = _ev("nest-global-guard", c["code"][:120], fn["file"], c["line"], fn["repo"], c["code"])
            elif "APP_GUARD" in c["code"] or (c["name"] == "useClass" and "APP_GUARD" in c["code"]):
                self.global_guard[fn["repo"]] = _ev("nest-app-guard", c["code"][:120], fn["file"], c["line"], fn["repo"], c["code"])
        for fid, fn in g.funcs.items():
            # @Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] }) — 데코레이터 인자라 호출로 안 잡힘
            if fn["kind"] == "file" and fn["lang"] in ("typescript", "tsx", "javascript") and fn["repo"] not in self.global_guard:
                txt = "\n".join(g._file_lines(fn["repo"], fn["file"]) or [])
                gm = re.search(r"provide\s*:\s*APP_GUARD\s*,\s*use(?:Class|Existing)\s*:\s*(\w+)", txt)
                if gm and S.auth_like(gm.group(1)):
                    self.global_guard[fn["repo"]] = _ev("nest-app-guard", f"APP_GUARD → {gm.group(1)}", fn["file"],
                                                        txt.count("\n", 0, gm.start()) + 1, fn["repo"], gm.group(0))
        for fid, fn in g.funcs.items():
            if fn["kind"] == "file" and fn["lang"] in ("typescript", "tsx", "javascript"):
                for v, asg in (fn.get("assigns") or {}).items():
                    for a in asg:
                        if "APP_GUARD" in a.get("text", "") and S.auth_like(a.get("text", "")):
                            self.global_guard.setdefault(fn["repo"], _ev("nest-app-guard", a["text"][:120], fn["file"], a["line"], fn["repo"]))
        # Django REST framework 기본 권한 (settings.py REST_FRAMEWORK) / 로그인 미들웨어
        self.drf_default = {}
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
                        self.drf_default[fn["repo"]] = _ev("drf-settings", "REST_FRAMEWORK.DEFAULT_PERMISSION_CLASSES = IsAuthenticated",
                                                           fn["file"], a["line"], fn["repo"])
                    if v == "MIDDLEWARE" and re.search(r"(?i)LoginRequired\w*Middleware", t):
                        self.drf_default[fn["repo"]] = _ev("django-middleware", "로그인 필수 미들웨어", fn["file"], a["line"], fn["repo"])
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
                self.path_rules[repo].append((s["patterns"], s["decision"], _ev(s["kind"], s["code"], s["file"],
                                                                                 s["line"], repo, s["code"])))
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
                        if call["name"] == "middleware" and any(S.auth_like(_strip(a["text"])) for a in call["args"]):
                            return result("REQUIRED", _ev("laravel", f"{cc['name']} 생성자 middleware", g.funcs[mid]["file"],
                                                          call["line"], repo, call["code"]))
        # 3. 라우트 미들웨어 (Express/Laravel)
        note = e.get("note", "")
        if note.startswith("미들웨어:"):
            mws = [m.strip() for m in note[5:].split(",")]
            pub = [m for m in mws if S.public_like(m)]
            am = [m for m in mws if not S.public_like(m) and (S.auth_like(m.split("(")[0]) or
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
        if e["framework"] == "nestjs" and repo in self.global_guard:
            return result("REQUIRED", self.global_guard[repo])
        if e["framework"] in ("drf", "django") and repo in self.drf_default:
            return result("REQUIRED", self.drf_default[repo], evid)
        if fn["lang"] == "python":
            for a in fn["annotations"]:
                recv = (a.get("recv") or "").split(".")[-1]
                br = self.before_req.get((repo, recv)) or (self.before_req.get((repo, "app")) if recv else None)
                if br:
                    return result("REQUIRED", br[0], evid)
        # 4. 보안 설정 경로 규칙 (먼저 선언된 규칙 우선)
        for pats, dec, ev in self.path_rules.get(repo, []):
            if any(path_match(p, path) for p in pats):
                return result(dec, ev, evid)
        # 5. 인터셉터/필터
        for inc, exc, ev in self.inter_rules.get(repo, []):
            if any(path_match(p, path) for p in exc):
                return result("PUBLIC", {**ev, "detail": "인증 인터셉터 제외 경로: " + ev["detail"]}, evid)
        for inc, exc, ev in self.inter_rules.get(repo, []):
            if any(path_match(p, path) for p in inc):
                return result("REQUIRED", ev, evid)
        # 6. 같은 라우터에 먼저 등록된 공통 미들웨어
        recv = re.match(r"\s*(\w+)\.", e.get("code", ""))
        for line, ev, pfx in self.router_mw.get((repo, e["file"], recv.group(1) if recv else ""), []):
            if line < e["line"] and (not pfx or path.startswith(pfx)):
                return result("REQUIRED", ev, evid)
        if self.app_mw.get(repo):
            evid.append({**self.app_mw[repo][0], "detail": "앱 전역 미들웨어 (적용 순서 확인 필요): " + self.app_mw[repo][0]["detail"]})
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
                    for f2 in ({f["file"] for f in g.funcs.values() if f["repo"] == repo and f["kind"] == "file" and
                                bm and f["file"].split("/")[-1] == bm.group(1)} if bm else set()):
                        t2 = "\n".join(g._file_lines(repo, f2) or [])
                        if re.search(r"(?is)if\s*\(\s*(!|empty\(|!isset\().{0,80}(\$_SESSION|is_?log|auth|user).{0,200}?\b(exit|die)\b", t2):
                            return result("REQUIRED", _ev("php-include", f"include {f2}: 세션 확인 후 종료", fn["file"], call["line"], repo, call["code"]))
                if call["kind"] == "include" and S.auth_like(" ".join(a["text"] for a in call["args"])):
                    return result("LIKELY", _ev("php-include", "인증/세션 체크 파일 include", fn["file"], call["line"], repo, call["code"]))
                if "$_SESSION" in call["code"] and re.search(r"(?i)header|exit|die|redirect|location", call["code"]):
                    return result("LIKELY", _ev("php-session", "세션 검사 후 리다이렉트/종료", fn["file"], call["line"], repo, call["code"]))
        return {"status": "UNKNOWN", "decisive": None, "evidence": []}

    # 강한 주체: 그 자체가 로그인 상태 (어떤 거부든 인증 검사)
    _BG_STRONG = re.compile(r"(?i)(\bsession\b|getServerSession|getSession|\bauth\(\)|is_?authenticated|logged_?in|isLoggedIn|"
                            r"ForContext|\$_SESSION|Auth::check|is_user_logged_in|current_?user|currentUser|"
                            r"(req|request|ctx|context|locals|ctx\.state)\.(user|session|auth|principal|identity)\b|"
                            r"context\[:current_user\]|\bprincipal\b|\bclaims\b|\bidentity\b)")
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
                          r"verify_?(jwt|token|session)\w*|login_required!?)(?![\w])")
    # 본문 앞에서 이미 위험한 일을 한 뒤의 검사는 보호가 아니다 (apollo resolver 가 실행 후 user 확인 등)
    _BG_DANGER = re.compile(r"\b(exec\w*|spawn\w*|system|popen|shell_exec|passthru|query|execute|eval|getoutput|check_output|"
                            r"Command|Start|run|write|send|fetch|unlink|rm|delete\w*|save|update\w*)\s*[(`]")

    def _body_guard(self, fn, depth=0):
        """본문 앞쪽(최대 13줄)에서 로그인 여부를 확인하고 거부(401/로그인 이동/예외/종료)하는 코드.
        위험 호출보다 먼저 와야 하고, 첫머리에서 부르는 프로젝트 헬퍼(protected! / requireUserId)는 한 단계 따라간다"""
        if fn.get("kind") == "file" and fn.get("lang") != "php":
            return None
        try:
            src = self.g._fn_src(fn) or ""
        except Exception:  # noqa: BLE001
            return None
        lines = [ln for ln in src.split("\n") if ln.strip() and not ln.strip().startswith(("//", "#", "*", "/*"))][:13]
        for i, ln in enumerate(lines):
            st = ln.strip()
            seg = re.sub(r"^.*?\{\s*(?=if\b)", "", st) if i == 0 else st     # 한 줄 람다: (req,res) => { if (!req.user) …
            if i > 0 and self._BG_DANGER.search(seg) and not self._BG_CALL.match(seg):
                return None
            if self._BG_CALL.match(seg):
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
            if not re.search(r"(?i)!|\bnot\b|\bunless\b|==\s*(nil|null|None|false)|===\s*(null|undefined)|is\s+None|\bempty\(", seg):
                continue
            if re.search(r"(?i)passw|passwd|\bpwd\b|password_hash|check_password|verify_password|bcrypt|compare\w*\(|credential", seg):
                continue    # 로그인 처리 자체의 자격 증명 확인 (if user is None or user.password != …) 은 '이미 로그인했는지' 검사가 아님
            win = " ".join(x.strip() for x in lines[i:i + 3])
            if self._BG_STRONG.search(seg) and self._BG_EXIT_ANY.search(win) and \
                    not re.search(r"(?i)\b(404|not_?found)\b", win[:200]):
                return _ev("body-guard", f"본문 로그인 확인 후 거부: {st[:80]}", fn["file"], fn["line"] + i, fn["repo"], st)
            if self._BG_WEAK.search(seg) and self._BG_EXIT_AUTH.search(win):
                return _ev("body-guard", f"본문 로그인 확인 후 거부: {st[:80]}", fn["file"], fn["line"] + i, fn["repo"], st)
        return None

    def _laravel_route(self, e, fn):
        g = self.g
        repo, file = e["repo"], e["file"]
        for c in self._calls_by_file_line.get((repo, file, e["line"]), []):
            if c["name"] in ("middleware", "withoutMiddleware"):
                if any(S.auth_like(_strip(a["text"])) for a in c["args"]):
                    return ("PUBLIC" if c["name"] == "withoutMiddleware" else "REQUIRED",
                            _ev("laravel", f"라우트 ->{c['name']}(...)", file, c["line"], repo, c["code"]))
        # 그룹: Route::middleware('auth')->group(function(){...})  /  Route::group(['middleware'=>'auth'], fn)
        for f in g.funcs.values():
            if f["repo"] == repo and f["file"] == file and f["kind"] == "anon" and f["line"] <= e["line"] <= f["end_line"]:
                for c in g._calls_by_caller.get(next((x["caller"] for x in g.calls if x.get("target") == f["id"]), ""), []):
                    if c["name"] == "group" and f["line"] in (c["line"], c["line"] - (c.get("recv") or "").count("\n")) and (
                            S.auth_like(c["recv"]) or any("middleware" in a["text"] and S.auth_like(a["text"]) for a in c["args"])):
                        return "REQUIRED", _ev("laravel", "auth 미들웨어 그룹 안의 라우트", file, c["line"], repo, c["code"])
        return None


def _strip(s: str) -> str:
    return (s or "").strip().strip("\"'`")


def detect_auth(g) -> None:
    det = AuthDetector(g)
    det.collect()
    g.auth = {}
    cnt = defaultdict(int)
    for fid in g.entries:
        r = det.decide(fid)
        g.auth[fid] = r
        cnt[r["status"]] += 1
    print(f"[graph] 인증 판정 {dict(cnt)}")
