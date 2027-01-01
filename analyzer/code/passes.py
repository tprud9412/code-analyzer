"""로그인 확인처럼 생긴 함수가 사실은 막지 않는가, 이름은 몰라도 정말 막는가.

이름이 requireLogin 이어도 본문이 사용자 정보만 채우고 다음으로 넘기면 문이 아니다. 개발하면서 return true 로 비워 둔 가드도 같다.
글자를 찾는 대신 함수를 돌려 본다 (anon.Run). 토큰 없이 보낸 요청과 아무 토큰이나 지어낸 요청이 다음 단계까지 가는지가 답이다.
어느 쪽인지 모르는 갈림길이 있으면 답도 '모른다' 이고, 모르면 아무 말도 하지 않는다."""
from __future__ import annotations

import re

from ..common import is_test_code, read_raw, to_utf8
from . import bangs
from . import sinks as S
from .abuse import words_of
from .address import ANY, FREE, MANY, NOWHERE, Lit, Route, Rx, next_rx
from .anon import _CALL, _DEFINE, _NAME, _DENIES, _HANDS, _LAMBDA, _SIGNED, _is_me, ASKING, BLANK, EMPTY, FAKE, FALL, FULL, GO, HAND, LOST, MADE, NO, SKIP, STOP, TASK, THROW, YES, Marks, Pair, Run, blend, builds, node, text, truth
from .consts import Consts
from .handlers import Handlers
from .imported import FOLLOW, JS, family, required

# 필터·인터셉터·가드·미들웨어 클래스에서 검사가 들어 있는 메서드
HOOKS = ("doFilter", "doFilterInternal", "preHandle", "filter", "canActivate", "InvokeAsync", "Invoke", "handle", "__invoke", "use", "process_request",
         "process_view", "__call__", "dispatch", "authenticate", "OnAuthorization", "OnAuthorizationAsync", "OnActionExecuting", "OnActionExecutionAsync", "apply", "run",
         "has_permission", "intercept", "doIntercept")
STOPS = re.compile(r"(?i)return\s+(false|!)|\bthrow\b|\braise\b|abort|\b40[13]\b|redirect|send_?error|set_?status|\bstatus\(|\bhalt\b|\bexit\b|\bdie\b|den(y|ied)|reject|forbid|unauthori[sz]|complete\(\)|\blocation:")
# 저장소에 본문이 없을 때 예외를 던져 멈출 수 있어 보이는 이름
_RISKY = re.compile(r"(?i)^_?(verify|decode|decrypt|parse|valid|check|ensure|assert|require|must|auth|login|guard|protect|introspect|enforce|handle|process|execute|run|invoke|load)|or_?(else_?)?(throw|fail|404|error)$|!$")
_CHECKS = re.compile(r"(?i)verif|validat|authenticat|introspect|ensure|require|assert|check|decode|parse(signed|unsecured)?(claims|token|jw[st])")
# 막겠다는 이름이 아니다: 로그인한 사람의 정보를 채우는 일만 한다고 스스로 말한다
_SOFT = re.compile(r"(?i)optional|maybe|attach|load|^set_?|populate|inject|fill|extract|parse|init|anonymous|guest|public|resolve|sync|refresh|remember")
_FIRM = frozenset(("require", "requires", "required", "ensure", "ensures", "must", "need", "needs", "only", "guard", "protect", "protected", "authenticate", "authorize", "authorise", "check", "checks", "verify", "verifies", "validate",
                   "enforce", "assert", "is", "has", "can", "restrict", "deny", "allow"))
_FIRM_END = frozenset(("auth", "jwt", "sso", "guard", "filter", "interceptor", "middleware", "handler", "hook", "required", "only", "check", "checker", "validator", "verifier", "verification", "validation", "authenticated", "authorized", "authentication",
                       "authorization", "authenticator", "authorizer", "login", "session", "token", "protect", "protected", "access", "permission", "permissions", "permitted", "admin", "role", "roles", "gate", "mw", "attribute", "advice", "aspect"))
_KIND = frozenset(("filter", "interceptor", "middleware", "handler", "hook", "mw", "attribute", "advice", "aspect"))
# 라이브러리의 로그인 확인을 '없어도 지나가게' 바꾸는 옵션
_LOOSE = ("credentialsRequired:false", "passthrough:true", "mode:'try'", 'mode:"try"', "optional:true", "required:false", "optional=True")
_LOADS = ("frombase64", "readvalue", "readobject", "fromjson", "deserial", "unserial", "parseobject", "unmarshal", "readtree", "tobean", "yaml", "loads", "unpickl", "json_decode")
_CODEC = ("base64", "b64", "json", "hex", "urldecod", "uricomponent", "utf", "gzip", "charset")
# 누가 보냈는지, 또는 다른 근거(주소·열쇠·설정)를 볼 때 나오는 말
_SEES = re.compile(r"(?i)sess|principal|auth|token|jwt|login|logged|user|member|cookie|sso|identity|account|header|meta|secret|key|sign|remote|addr|host|\bip\b|cert|role|perm|grant|owner|tenant|captcha|csrf|nonce|passw|cred|env|conf|setting|super|allow|staff|admin")
_YES_NO = ("canActivate", "preHandle", "has_permission", "isAccessAllowed", "has_object_permission", "shouldNotFilter")          # 참·거짓으로 답하는 것
_BY_PLACE = ("path", "uri", "url", "endpoint", "action", "controller", "segment", "php_self", "script_name", "route", "view_func", "getmethod().getname", ".method.name", "getsimplename", "->is(", "::is(", "'namespace'", '"namespace"')          # 요청 주소나 처리 함수의 이름을 보는 함수에 나오는 말
_ON_WAY = ("OnAuthorization", "OnAuthorizationAsync", "OnActionExecuting", "OnResourceExecuting", "OnPageHandlerExecuting")
_FUNCS = _LAMBDA | _DEFINE
# 찾는 조건을 적기만 하는 말: 결과가 아직 없으니 이어서 불러도 된다
_BUILDS = frozenset(("where", "query", "with", "select", "filter", "filter_by", "orderby", "order_by", "order", "join", "leftjoin", "andwhere", "createquery", "createquerybuilder", "setparameter", "setstring", "from", "table", "collection", "doc", "model",
                     "prepare", "limit", "include", "includes", "populate", "lean", "eq", "exclude", "values", "only", "wherehas", "latest", "options"))
_SCHEMES = ("OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "HTTPBearer", "HTTPBasic", "HTTPDigest", "APIKeyHeader", "APIKeyCookie", "APIKeyQuery", "OpenIdConnect")      # FastAPI: 없으면 스스로 401·403
# 처리 함수가 누구인지 묻는 말이 있을 만한가 (없으면 돌려 보지 않는다)
_WHO_AT = re.compile(r"(?i)check_?(any)?permission|has_?permission|ispermitted|checkroles?\b|session|principal|auth|token|jwt|login|logged|user|member|cookie|sso|\bsid\b|identity|account|granted")
# 서버가 '누구인지' 를 채워 두는 자리: req.user · ctx.state.user · request.getAttribute("member") · User.Identity
_SEAT = frozenset(("req", "request", "ctx", "context", "c", "r", "g", "flask", "locals", "state", "info", "exchange", "event", "httpcontext", "httprequest", "httpservletrequest", "self", "this", "current_user", "currentuser", "sess", "webauth", "securitycontext"))
_SEAT_IN = frozenset(("user", "auth", "identity", "principal", "viewer", "member", "account"))          # 앞에 무엇이 더 붙어 있을 때만: req.user.id · User.Identity.Name
_PERSON = ("Principal", "Authentication", "UserDetails", "OAuth2User", "OidcUser", "JwtAuthenticationToken", "UsernamePasswordAuthenticationToken", "ClaimsPrincipal")
# 로그인하지 않은 요청이 해도 되는 것: 응답을 만들고, 기록을 남기고, 글자를 다룬다
_LIGHT = frozenset("""redirect sendredirect senderror json send sendstatus end render jsonp html abort write writeln println print printf echo status setstatus set header setheader addheader type contenttype setcontenttype getwriter flush close
cookie setcookie clearcookie addcookie append vary format with witherrors withinput back route url url_for reverse path asset view render_template render_to_response redirecttoaction redirecttopage redirecttologin unauthorized forbid forbidden
challenge notfound badrequest ok build body entity statuscode respond respondwith json_encode jsonify stringify make_response httpresponse httpresponseredirect httpresponseforbidden httpresponsenotfound jsonresponse response next problem
log info warn warning error debug trace fatal flash message messages alert t trans translate gettext getmessage addflashattribute addattribute addobject setviewname push success captureexception
getsession getattribute removeattribute setattribute invalidate session_destroy session_unset session_start session_write_close session_commit session_regenerate_id unset ini_set error_reporting ob_start ob_end_clean ob_end_flush define
defined isset empty date time now strtotime date_default_timezone_set header_remove http_response_code exit die set_time_limit mb_internal_encoding setlocale spl_autoload_register
equals equalsignorecase tostring string trim split join concat replace replaceall substring startswith endswith contains includes indexof length size count isempty isblank isnotblank isnotempty parseint number boolean encodeuricomponent decodeuricomponent
htmlspecialchars htmlentities addslashes stripslashes strip_tags urlencode urldecode encode escape getheader getheaders getparameter getparametermap getquerystring getrequesturi getrequesturl getservletpath getcontextpath getcookies getname getvalue
getmethod getwriter setcharacterencoding getremoteaddr touppercase tolowercase strtoupper strtolower strlen substr strpos str_replace explode implode sprintf in_array array_key_exists array_merge is_array is_null is_numeric is_string intval
nonnull requirenonnull valueof of ofnullable empty_ nullable bind validate catch finally useeffect cookies headers""".split())
_LIGHT_ON = frozenset(("req", "request", "res", "response", "reply", "resp", "session", "cookies", "headers", "header", "logger", "log", "_logger", "console", "messages", "flash", "config", "env", "environ", "model", "mav", "modelandview", "redirectattributes", "attributes",
                       "params", "query", "body", "args", "form", "locale", "i18n", "toast", "sentry", "viewbag", "viewdata", "tempdata", "modelstate", "out"))
_FINDS = ("find", "get", "load", "fetch", "select", "query", "search", "lookup", "one", "first", "read")
_HASHES = frozenset(("hash", "hmac", "digest", "hexdigest", "md5", "sha1", "sha256", "sha512", "sign", "signature", "checksum", "mac"))
_CRYPTO = ("crypto", "hmac", "hashlib", "createhash", "messagedigest", "mac.getinstance", "sha256", "sha512", "bcrypt", "argon2")
_ENDS = frozenset(("all", "first", "one", "last", "get", "find", "count", "exists", "single", "scalar", "scalars", "list", "tolist", "toarray", "exec", "execute", "fetch", "fetchall", "fetchone", "paginate", "pluck", "one_or_none", "firstordefault",
                   "singleordefault", "getresultlist", "getsingleresult", "values", "iterator", "stream", "get_or_404", "first_or_404", "one_or_404", "firstorfail", "findorfail"))          # 만들던 조회를 실제로 묻는 말
_NO_SUCH = ("404", "NotFound", "not_found", "MustGet(")          # 그런 것이 없다는 답, 앞 함수가 넣어 두었어야 할 것이 없다는 오류
_WRITES = ("save", "update", "upsert", "insert", "delete", "remove", "destroy", "create", "add", "send", "write", "upload", "store", "put", "patch", "post", "pay", "transfer", "register", "approve", "cancel", "publish", "unlink", "charge", "refund")
_HEAVY = tuple("""save update upsert insert delete remove destroy create add find select query exec send fetch load read write upload download store put patch post pay order transfer register approve cancel publish move copy unlink mkdir open
import export charge refund grant revoke reset change mysql pg_ sqlite_ oci_ odbc_ file_get file_put curl_exec getall getlist getone getby get_all get_list get_one get_by list search count_by countby aggregate run call invoke process handle apply submit""".split())


# 언어(와 프레임워크)마다 '글자는 다르지만 같은 기능에 닿는' 주소를 만드는 방법. 스프링이 /login/../admin.do 를 서블릿이 정리한 주소로 찾는 것은 *.do 처럼 확장자로 건 때다
_TWISTS = {
    "java": lambda fw, firm, path: [*(() if firm else ("param", "dots") if fw in ("servlet", "jsp", "struts2") or path.endswith((".do", ".action", ".jsp")) else ("param",)), "encode"],
    "js": lambda fw, firm, path: ["query", *(("case", "slash") if fw in ("express", "koa", "nestjs") and not firm else ())],
    "python": lambda fw, firm, path: ["query"],
    "php": lambda fw, firm, path: ["query", *(("info", "dots", "encode") if fw == "php-file" else ())],
    "ruby": lambda fw, firm, path: ["query", "slash"],
    "go": lambda fw, firm, path: ["query"],
    "csharp": lambda fw, firm, path: ["query", "case", "slash"],
}


class Spared(tuple):
    """먼저 도는 함수가 이 주소는 그냥 보낸다 → (빼 두었다, 맞은 글)"""


_HUNG = frozenset(("onRequest", "preParsing", "preValidation", "preHandler", "beforeHandle"))          # Fastify 의 선택 사항에 바로 적은 함수의 이름 (extract._JS_HOOKS)
ANYWHERE = "*"                                               # 주소를 읽지 않고 나온 답이 놓이는 자리: 모든 주소가 같이 쓴다
_BUSY = (None, FALL | STOP | THROW, False, None)             # 돌려 보는 중에 다시 불렸다 (서로 부르는 함수)


class _Read:
    """요청의 주소(address.Here). 무엇이든 꺼내 보면 box.read 가 는다"""
    __slots__ = ("at", "box")

    def __init__(self, at, box):
        self.at, self.box = at, box

    def __getattr__(self, k):
        self.box.read += 1
        return getattr(self.at, k)


class Passes:
    def __init__(self, g, sv):
        self.born, self._blind = {}, {}
        self.read = 0                                        # 지금 판정하는 기능의 주소를 꺼내 본 횟수
        self.verb, self.verbs = "", {}                       # 지금 판정하는 기능의 요청 방식 · 요청 방식을 보는 함수인가
        self.here, self.places = None, {}                    # 지금 판정하는 기능의 주소(address.Here) · 주소를 보는 함수인가
        self.socks = {f for e in g.entries.values() for f in e.get("opened") or ()}             # 웹소켓 연결을 맺을 때 도는 함수들
        self._greets = {}
        self.modes = {}                                      # 함수 → 어떻게 도는가를 틀이 정해 둔 것 (everywhere.py)
        self.drops: dict[tuple, list] = {}                   # (레포, 파일, 미들웨어) → 건너뛰는 조건으로 준 함수들
        self.twists: dict[tuple, list] = {}                  # 검사들 → [넣어 본 기능 수, 통한 방법들]
        self.g, self.sv, self.names, self.runs, self.helps, self.trees, self.nodes, self.pages, self.hooks = g, sv, {}, {}, {}, {}, {}, {}, {}
        self.placed, self.plants = frozenset(), {}           # 지금 보는 주소 앞에서 로그인과 상관없이 채워 둔 사람의 자리 (placed) · 함수마다 채우는 자리
        self.consts = Consts(self)                           # 파일과 클래스에 적은 상수

    # ------------------------------------------------------------------ 이름 → 본문
    def _of_class(self, c: dict) -> list:
        ms = [self.g.funcs[m] for m in c["methods"] if m in self.g.funcs]
        user = [m for m in ms if m["name"] == "handleRequest"]
        if user and any("AuthGuard" in b for b in c.get("bases") or []):       # Nest passport: 로그인하지 않았을 때 멈추는 일은 handleRequest 가 한다
            return user + [m for m in ms if m["name"] in HOOKS and "super.canActivate(" not in (self.g._fn_src(m) or "")]
        return [m for m in ms if m["name"] in HOOKS or m["name"] == "process" and m["lang"] == "php" and len(m["params"]) == 2]          # PSR-15 process($request, $handler)

    def defs(self, repo: str, file: str, name: str) -> list:
        """이 파일에서 쓰는 이름(security.isAuthorized · LoginFilter)의 정의. 가져온 곳을 알면 그것만, 모르면 이 서비스에 있는 같은 이름 전부"""
        g, segs = self.g, self.dotted(name)
        if not segs:
            return []
        if (repo, file, name) in g.mw_refs:
            return [f for f in map(g.funcs.get, g.mw_refs[(repo, file, name)]) if f["has_body"]]
        if name.startswith("func@"):                         # ->add(function ($request, $handler) { … }) · { preHandler: async (request, reply) => { … } }
            fs = [f for f in g.funcs_in_file(repo, file) if str(f["line"]) == name[5:] and (f["kind"] == "anon" or f["name"] in _HUNG)]
            return ([f for f in fs if f["id"] not in g.entries] or fs)[:1]          # 한 줄에 처리 함수까지 적었으면 그것은 앞에 선 함수가 아니다
        n, recv = segs[-1], segs[:-1]
        top = g.funcs.get(g.file_scope.get((repo, file)) or "") or {}
        if name.startswith("$") and top.get("lang") == "php" and not recv:                    # $lock = new Lock(); … ->add($lock)
            a = next((a for f in [top, *g.funcs_in_file(repo, file)] for a in reversed(f["assigns"].get(n) or [])), None)
            said = a["text"].strip().removeprefix("static ") if a else ""
            return self.defs(repo, file, f"func@{a['line']}" if said.startswith(("function", "fn")) else said) if said.startswith(("function", "fn", "new ")) else []
        here = top.get("lang") in JS and required(name.strip() if segs[0] == "require" else next((a["text"] for a in (top.get("assigns") or {}).get(n) or [] if not recv and a["text"].startswith("require(") and a["text"].endswith(")") and ")(" in a["text"]), ""))
        if here:
            return [f for f in (g.funcs[x] for x in g.resolver.imported.func(top, here)) if f.get("has_body", True)]
        if recv and top.get("lang") in FOLLOW:               # swaggerUi.setup 은 라이브러리 것이다: 저장소에 setup 이 있어도 상관없다
            got = self._under(top, recv, n)
            if got is not None:
                return [f for f in got if f["kind"] != "file" and f.get("has_body", True)] or self._born(top, segs)
            if (born := self._born(top, segs)):
                return born
        got = [g.funcs[f] for f in g.file_funcs.get((repo, file, n), [])]
        imp = (top.get("imports") or {}).get(n)
        if not got and imp and imp.get("mod") and top.get("lang") in FOLLOW:
            follow = g.resolver.imported
            got = [g.funcs[f] for f in follow.func(top, imp)] or [m for t in follow.imported(top, imp) if t[0] == "cls" for m in self._of_class(t[1])]
            if not got:
                return self._born(top, segs)                 # 라이브러리에서 가져온 것이거나, 라이브러리가 만들어 준 것에 붙인 이름이다
        if not got and not recv and top.get("lang") in FOLLOW and n in (top.get("assigns") or {}):
            return self._born(top, segs)
        if not got:
            cs = [c for x in ((n, n + "Attribute") if file.endswith(".cs") else (n,)) for c in g.classes.get((repo, x), []) if self.sv.same(repo, c["file"], file)]
            if len(cs) > 1 and top.get("lang") == "php":     # use App\Staff\Lock; 이면 그것이다
                cs = [c for c in Handlers(g)._php({"repo": repo}, top, name.strip().removesuffix("::class")) if c in cs] or cs
            got = [m for c in cs for m in self._of_class(c)] if cs else \
                [f for f in (g.funcs[x] for x in g.by_name.get((repo, n), [])) if self.sv.same(repo, f["file"], file)]
            if not is_test_code(file):                       # 시험에서만 쓰는 가짜(FakeClient.post)는 서비스가 부르는 것이 아니다
                got = [f for f in got if not is_test_code(f["file"])]
        return [f for f in got if f["kind"] != "file" and f.get("has_body", True)]

    def _born(self, top: dict, segs: list) -> list:
        """함수가 아니라 부른 결과에 붙인 이름: const checkMember = expressjwt({ … }) · need_token = HTTPBearer(). 저장소 안 함수로 만든 것이면 그 함수들이다"""
        k = (top["id"], *segs)
        if k in self.born:
            return self.born[k]
        self.born[k] = []                                    # a = b() · b = a()
        got = self.g.resolver.imported.expr(top, segs)
        maker = got[1].removeprefix("new ").split("(")[0].strip() if got and "(" in got[1] else ""
        if maker and maker.replace(".", "").replace("_", "").replace("$", "").isalnum():
            at, said, line = got
            imp = (at.get("imports") or {}).get(maker.split(".")[0])
            hung = self._hung(at, said, line) if maker.endswith(".use") else []
            if hung:
                base = maker[:-4]
                self.born[k] = hung + (self.defs(at["repo"], at["file"], base) if "." not in base else [])
            elif imp and imp.get("mod") and self.g.resolver._foreign(imp["mod"]):
                self.born[k] = [{"id": f"{at['id']}={segs[-1]}", "name": segs[-1], "kind": "born", "repo": at["repo"], "file": at["file"], "line": line, "end_line": line, "lang": at["lang"],
                                 "params": [], "annotations": [], "has_body": True, "said": said, "maker": maker, "mod": "" if "." in maker or S.other_job(maker) else imp["mod"]}]
            elif not S.other_job(maker):
                self.born[k] = self.defs(at["repo"], at["file"], maker)
        return self.born[k]

    def _hung(self, at: dict, said: str, line: int) -> list:
        """const adminProcedure = t.procedure.use(({ ctx, next }) => { … }): 그 자리에 적은 확인 함수들"""
        end = line + said.count("\n")                        # 긴 식은 앞부분만 적혀 있다: 시작한 줄만 본다
        return [f for f in self.g.funcs_in_file(at["repo"], at["file"]) if f["kind"] == "anon" and f["name"].endswith(".use>") and line <= f["line"] <= end]

    def _under(self, top: dict, recv: list, n: str) -> list | None:
        """가져온 것에 딸린 이름(recv.n)의 정의. 라이브러리면 빈 목록, 가져온 것이 아니거나 어디 것인지 모르면 None"""
        follow, imp = self.g.resolver.imported, (top.get("imports") or {}).get(recv[0])
        if not imp or not imp.get("mod"):
            return None
        things = follow.named(top, recv[0])
        for s in recv[1:]:
            things = follow.step(things, s)
        got = [self.g.funcs[f] for f in follow.member(things, n)]
        if not got and len(recv) == 1:
            got = [self.g.funcs[f] for f in follow.func(top, {"mod": imp["mod"], "name": n})]
        got = got or [m for t in follow.step(things, n) if t[0] == "cls" for m in self._of_class(t[1])]
        return got or ([] if self.g.resolver._foreign(imp["mod"]) else None)

    @staticmethod
    def dotted(name: str) -> list:
        """new kr.shop.LoginFilter(x) → [kr, shop, LoginFilter]"""
        head = re.split(r"[()\s,\[\]]", (name or "").strip().removeprefix("new ").lstrip(":("))[0].replace("::", ".").replace("->", ".").replace("\\", ".")
        segs = [x for x in head.lstrip("$").split(".") if x]
        while segs and segs[0] in ("this", "self"):          # guards.self 의 self 는 이름이다
            segs = segs[1:]
        return segs

    def bare(self, name: str) -> str:
        """new kr.shop.LoginFilter(x) → LoginFilter"""
        return (self.dotted(name) or [""])[-1]

    def made(self, run: Run, n) -> int:
        """라이브러리가 만들어 준 미들웨어를 돌려주는 것(() => expressJwt({ … }))"""
        return self._maker(run.t(n), run.world)

    @staticmethod
    def _maker(said: str, world: str, mod: str = "") -> int:
        """라이브러리가 만들어 준 미들웨어: 로그인 확인이면 로그인해야만 지나간다. 무엇인지 모르면 어느 쪽인지도 모른다"""
        s = "".join(said.split())
        if s.removeprefix("security.").removeprefix("fastapi.").startswith(_SCHEMES):       # 토큰을 꺼내 주기만 한다
            return GO if world != "none" or "auto_error=False" in s else THROW
        if not (S.auth_in(s) or S.auth_in(mod)):             # expressjwt({ … }) 는 이름보다 꺼내 온 곳(express-jwt)이 분명하다
            return GO | STOP
        return GO if world == "member" or world == "none" and any(w in s for w in _LOOSE) else STOP

    def idle(self, repo: str, file: str, name: str) -> dict | None:
        """name 이 가리키는 검사가 아무도 막지 않는 것이면 그 함수"""
        n = ".".join(self.dotted(name))
        k = (repo, file, n)
        if len(self.bare(name)) < 3:
            return None
        if k not in self.names:
            self.names[k] = self.defs(repo, file, n)
        fs = self.names[k]
        return fs[0] if fs and all(self.passes(f) or self.blind(f) for f in fs) else None

    def present(self, repo: str, file: str, name: str) -> bool:
        """이름과 상관없이, 토큰이 있는지만 보는 검사인가 — 없으면 막고 아무 값이나 있으면 지나간다"""
        fn = self.idle(repo, file, name)
        return fn is not None and not self.run(fn).out & GO

    @staticmethod
    def claims(name: str, everywhere: bool = False) -> bool:
        """막겠다고 말하는 이름인가 (optionalAuth · loadUser 는 아니다). 앱 전체에 건 것이면 더 분명해야 한다: requireLogin · LoginFilter 는 그렇고 jwtChallenges · updateAuthenticatedUsers 는 아니다"""
        n = name.rsplit(".", 1)[-1]
        ws = S.words_in(n) or [""]
        while len(ws) > 1 and ws[-1] in _KIND:               # ImpersonateMiddleware · LocaleFilter: 어디에 거는지를 말할 뿐이다
            ws = ws[:-1]
        return not _SOFT.search(n) and (not everywhere or ws[0] in _FIRM or ws[-1] in _FIRM_END or ws[-1] in ("security", "secure", "key", "keys") or S.auth_like(n))

    # ------------------------------------------------------------------ 답
    def passes(self, fn: dict) -> bool:
        """로그인하지 않은 요청이 다음 단계까지 가는 것이 확실한가"""
        return self.run(fn).out == GO or self.run(fn, "fake").out == GO

    def blocks(self, fn: dict) -> bool:
        """로그인한 요청만 지나가는 것이 확실한가"""
        return all(r and not r & GO for r in (self.run(fn, "none", True).out, self.run(fn, "fake", True).out)) and bool(self.run(fn, "member").out & GO)

    def blind(self, fn: dict) -> bool:
        """누가 보냈는지를 전혀 보지 않으면서 지나가게도 하는가 (요청 방식만 보고 답하는 권한 클래스). 다른 것에 맡기거나, 주소·열쇠·설정처럼 다른 근거를 보는 것은 아니다"""
        if fn["id"] not in self._blind:
            self._blind[fn["id"]] = False
            fnode, src = self._node(fn)
            r = self.run(fn)
            if fnode is not None and fn["kind"] != "born" and r.out & GO and not r.asked and not r.unsure and not self._calls(fn):
                said, given, stack = [], {str(p).lstrip("$*&") for p in fn.get("params") or []}, [fnode.child_by_field_name("body") or fnode]
                while stack and len(said) < 400:
                    n = stack.pop()
                    if n.type in _CALL and any(a.type in _NAME and text(a, src).lstrip("$@") in given for a in r._parts(n)[2]):
                        said.append("auth")                  # check(request): 무엇을 보는지 모른다
                    if not n.named_children and "comment" not in n.type:
                        said.append(text(n, src))
                    stack.extend(n.named_children)
                self._blind[fn["id"]] = bool(said) and len(said) < 400 and not _SEES.search(" ".join(said).replace("permissions SAFE_METHODS", "").replace("SAFE_METHODS permissions", ""))
        return self._blind[fn["id"]]

    def why(self, fn: dict) -> str:
        """막지 않는 까닭 (passes 일 때)"""
        if self.blind(fn) and not self.passes(fn):
            return "누가 보냈는지를 보지 않는다 — 요청 방식 같은 다른 조건만 맞으면 로그인하지 않아도 지나간다"
        if self.by_verb(fn):
            return self.of_verb()
        got = self.by_path(fn)
        if got:
            return self.of_path(got)
        none, fake = self.run(fn), self.run(fn, "fake")
        if none.after or fake.after:
            return "거절하는 응답을 보내기는 하지만 거기서 끝내지 않는다 — 로그인하지 않은 요청도 처리 코드까지 그대로 간다"
        if none.out != GO:
            return "토큰이 있는지만 보고 맞는 것인지는 확인하지 않는다 — 아무 값이나 지어 보내면 처리 코드까지 간다"
        return "로그인하지 않은 요청도 멈추지 않는다 — 처리 코드까지 그대로 간다" if fake.out == GO else "토큰이 있을 때만 확인하고 없으면 그대로 지나간다 — 토큰을 빼고 보내면 처리 코드까지 간다"

    def of_verb(self) -> str:
        return f"{self.verb} 요청은 확인하지 않는다 — 로그인하지 않아도 처리 코드까지 그대로 간다"

    def skips(self, fn: dict, marks: Marks | None) -> bool:
        """이 표시들이 붙은 기능으로 가는 요청이면 로그인하지 않아도 지나가는 것이 확실한가 (@LoginRequired 가 붙은 기능만 확인하는 인터셉터)"""
        return any(self.run(fn, w, marks=marks).out == GO for w in ("none", "fake"))

    def by_verb(self, fn: dict, marks: Marks | None = None) -> bool:
        """지금 보는 요청 방식이라서 지나가는 것인가 (GET 은 확인하지 않는 필터)"""
        if not self.verb or not self.skips(fn, marks) or not self.verbs.get(fn["id"]):
            return False
        verb, self.verb = self.verb, ""
        try:
            return not self.skips(fn, marks)
        finally:
            self.verb = verb

    def sees(self, fn: dict, depth: int = 0) -> bool:
        """요청 주소(또는 처리 함수의 이름)를 보고 달라질 수 있는 함수인가"""
        if fn["id"] not in self.places:
            self.places[fn["id"]] = False
            low = (self.g._fn_src(fn) or "").lower()
            more = self._calls(fn) + ([x] if fn["name"] == "doFilterInternal" and (x := self._beside(fn, "shouldNotFilter")) else [])
            top = self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"])) or "") or {}
            self.places[fn["id"]] = any(w in low for w in _BY_PLACE) or depth < 4 and any(self.sees(f, depth + 1) for f in more) or \
                fn["lang"] in JS and any(n.lower() + "(" in low for n, a in (top.get("assigns") or {}).items() if a[-1]["text"].startswith("createRouteMatcher("))
        return self.places[fn["id"]]

    def shuts(self, fn: dict) -> bool:
        """주소를 보고 정하는 검사가 지금 이 주소에서는 반드시 막는가"""
        return self.here is not None and self.sees(fn) and self.blocks(fn)

    def says(self, repo: str, file: str, name: str) -> bool | None:
        """이 이름의 함수가 지금 보는 요청에 참이라고 답하는가 (def open_page?; controller_name == 'helps'; end). 모르면 None"""
        fs = self.defs(repo, file, name)
        for f in fs:
            self.modes[f["id"]] = "yesno"
        got = {self.run(f).out for f in fs}
        return True if got == {GO} else False if got == {STOP} else None

    def _beside(self, fn: dict, name: str) -> dict | None:
        """같은 클래스(또는 물려받은 클래스)의 그 메서드"""
        return next((f for x in self.g.resolver.methods_of(self.g.resolver.own_class(fn), name) if (f := self.g.funcs.get(x))), None) if fn.get("cls") else None

    def by_path(self, fn: dict, marks: Marks | None = None) -> tuple | None:
        """이 주소라서 지나가는 것인가 → (빼 두었는가, 맞은 글). 정해 둔 주소만 확인하는 검사이고 이 주소가 거기 들지 않으면 (거짓, 빈 글), 주소에 변수가 있어 거기 드는지 모르면 (모름, 빈 글)"""
        here = self.here
        if here is None or not self.sees(fn):
            return None
        runs = {w: self.run(fn, w, marks=marks) for w in ("none", "fake")}
        sure = next((w for w, r in runs.items() if r.out == GO), "")
        w = sure or next((w for w, r in runs.items() if r.out & GO and not r.hit and here is not NOWHERE), "")
        if not w:
            return None
        try:
            self.here = None
            if self.run(fn, w, marks=marks).out == GO or not sure and not self.guards(fn):          # 주소와 상관없이 지나간다
                return None
            self.here = NOWHERE
            shut = self.run(fn, w, marks=marks).out != GO    # 따로 적지 않은 주소는 막는다
        finally:
            self.here = here
        return (shut or bool(runs[w].let), runs[w].let or runs[w].hit) if sure else None if shut else (None, "")

    def cloak(self, hs: list, marks: Marks | None) -> str:
        """이 기능을 확인하는지가 읽지 못한 조건에 달린 검사들인가 → 그 조건"""
        rs = [self.run(h, "none", marks=marks) for h in hs]
        return rs[0].cloak if rs and all(r.out & GO and r.cloak for r in rs) else ""

    @staticmethod
    def of_path(got: tuple) -> str:
        listed, said = got
        return f"이 주소를 확인하지 않는다 — {said if said else '확인에서'} {'을(를) ' if said else ''}빼 두었다" if listed else "정해 둔 주소만 확인하는데 이 주소는 거기 들지 않는다" if listed is False else \
            "정해 둔 주소만 확인한다 — 이 기능은 주소에 변수가 있어서, 그 값이 거기 드는 때만 확인한다"

    # ------------------------------------------------------------------ 주소를 다르게 적어 지나가기
    def twist(self, hs: list, marks: Marks | None, fw: str, firm: bool, page: str | None = None) -> tuple | None:
        """같은 기능에 닿으면서 이 검사들은 지나가게 주소를 적을 수 있는가 → (방법, 맞은 글, 그렇게 적은 주소). firm: 스프링 시큐리티가 ; 나 .. 이 든 주소를 먼저 거절한다(또는 라우터가 대소문자와 끝의 / 를 가린다) · page: 처리 함수가 스스로 막는 화면이면 그 요청 방식"""
        here, fam = self.here, family(hs[0]["lang"])
        if here is None or not any(self.sees(h) for h in hs):
            return None
        runs = [self.run(h, "none", True, marks) for h in hs] if page is None else [r for r in [self.page(hs[0], page)[1]] if r]
        told = list(dict.fromkeys(str(s) for r in runs for s in r.told_at if "*" not in s and s.strip("/")))[:16]
        memo = self.twists.setdefault((tuple(h["id"] for h in hs), marks), [0, []])                        # 넣어 본 기능 수 · 통한 방법
        plan = [(w, s) for w in _TWISTS[fam](fw, firm, here.path) for s in (told if w in ("query", "param", "info", "dots") else [""])]
        memo[0] += 1
        try:
            for w, s in memo[1] + ([x for x in plan if x not in memo[1]] if memo[0] < 9 else []):
                seat = self._twisted(w, s, here, ";" if fam == "java" else "?")
                if seat is None:
                    continue
                self.here = seat
                if all(self.skips(h, marks) for h in hs) if page is None else self.page(hs[0], page)[0] == "open":
                    memo[1] = [(w, s)]
                    return w, s, (seat.raw or seat.path).replace(FREE, "")
        finally:
            self.here = here
        return None

    @staticmethod
    def _twisted(way: str, s: str, here, by: str):
        """그 방법으로 적은 주소"""
        one = here.path.replace(ANY, "1").replace(MANY, "1")
        if way == "query":
            return here._replace(path=one, raw=one + FREE + "?x=" + s, by="?")
        if way == "param":                                   # 톰캣은 ; 부터 다음 / 까지를 버리고 서블릿을 고른다
            return here._replace(path=one, raw=one + FREE + ";" + s, by=";") if "/" not in s else None
        if way == "info":
            return here._replace(path=one, raw=one + FREE + "/" + s, by="/") if "/" not in s and "." in s else None
        if way == "dots":
            return here._replace(path=one, raw=s.rstrip("/") + "/.." + one, by=by) if s.startswith("/") else None
        if way == "encode":
            i = next((i for i, c in enumerate(one) if c.isascii() and c.isalpha()), -1)
            return here._replace(path=one, raw=f"{one[:i]}%{ord(one[i]):02x}{one[i + 1:]}", by=by) if i >= 0 else None
        if way == "slash":
            return here._replace(path=one + "/", exact=True) if len(one) > 1 else None
        up = "/".join(x if ANY in x or MANY in x else x.upper() for x in here.path.split("/")).replace(ANY, "1").replace(MANY, "1")
        return here._replace(path=up, exact=True) if up != one else None

    def asks(self, fn: dict, call: dict, i: int) -> bool | None:
        """부를 때 넘긴 조건이 지금 보는 주소에서 참인가: UseWhen(ctx => …, …) · Skipper: func(c) bool { … }"""
        got = self._tree(fn["repo"], fn["file"], fn["lang"])
        if got is None or not call.get("cid"):
            return None
        a, z = map(int, call["cid"].split(":"))
        n = got[0].root_node.descendant_for_byte_range(a, z)
        args = n.child_by_field_name("arguments") if n is not None else None
        kids = [x for x in args.named_children if x.type != "comment"] if args is not None else []
        if i >= len(kids):
            return None
        return self._true(fn, got[1], kids[i])

    def matchers(self, fn: dict, name: str) -> dict:
        """Clerk 의 const isOpen = createRouteMatcher(['/sign-in(.*)', …]) → {정규식: 적힌 글}"""
        top = self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"])) or "") or {}
        said = ((top.get("assigns") or {}).get(name) or [{}])[-1].get("text") or ""
        return {Rx("^" + next_rx(x) + "/?$"): Lit(x) for x in said.replace('"', "'").replace("`", "'").split("'")[1::2] if x.startswith("/")} if said.startswith("createRouteMatcher(") else {}

    def _true(self, fn: dict, src: bytes, n) -> bool | None:
        """조건으로 넘긴 함수가 지금 보는 주소에서 참인가"""
        r = Run(self, fn, src, family(fn["lang"]), "help", "none", False, 1)
        r.here, r.method = self._seat(self.here), self.verb
        return truth(r._apply(n, None))

    def dropped(self, repo: str, file: str, name: str) -> bool | None:
        """라이브러리의 검사를 켜며 준 조건이 이 주소를 빼는가: echojwt.WithConfig(echojwt.Config{Skipper: func(c echo.Context) bool { … }}). 조건이 없으면 거짓"""
        k = (repo, file, name)
        if k not in self.drops:
            got, self.drops[k] = self._tree(repo, file, "go"), []
            for f in self.g.funcs_in_file(repo, file) if got else ():
                for c in self.g._calls_by_caller.get(f["id"], []):
                    if c.get("cid") and name.endswith(c["name"]) and any(w in "".join(a["text"] for a in c["args"]) for w in ("Skipper", "Next:", "Filter:")):
                        stack = [got[0].root_node.descendant_for_byte_range(*map(int, c["cid"].split(":")))]
                        while stack:
                            n = stack.pop()
                            if n.type == "keyed_element" and len(n.named_children) == 2 and got[1][n.named_children[0].start_byte:n.named_children[0].end_byte] in (b"Skipper", b"Next", b"Filter"):
                                self.drops[k].append((f, n.named_children[1].named_children[0]))
                            elif n.type != "func_literal":
                                stack.extend(n.named_children)
        said = [self._true(f, self._tree(repo, file, "go")[1], n) for f, n in self.drops[k]]
        return True if True in said else None if None in said else False

    def guards(self, fn: dict) -> bool:
        """막는 검사인가. 주소를 아직 모를 때는 따로 적지 않은 주소와, 본문에 적어 둔 주소들을 막는지 본다"""
        if self.blocks(fn):
            return True
        if self.here is not None or not self.sees(fn):
            return False
        try:
            self.here = NOWHERE
            if self.blocks(fn):
                return True
            for s in self.run(fn, "none", True).told_at[:8]:
                for p in dict.fromkeys((s, s.replace("**", "\u2205").replace("*", "\u2205").rstrip("/") + "/\u2205")):
                    self.here = NOWHERE._replace(path="/" + p.lstrip("/"), name=s, end=s)
                    if self.blocks(fn):
                        return True
            return False
        finally:
            self.here = None

    def run(self, fn: dict, world: str = "none", sure: bool = False, marks: Marks | None = None) -> Run:
        """돌려 본 것. out 이 GO·STOP·THROW 의 모음이고, 읽지 못하면 0 이다"""
        r = self._ran(fn, world, sure, marks, None)
        return r if self.here is None or r.out in (GO, STOP, THROW, STOP | THROW) or not self.sees(fn) else self._ran(fn, world, sure, marks, self.here)          # 주소를 몰라도 답이 하나면 그대로 쓴다

    def _ran(self, fn: dict, world: str, sure: bool, marks: Marks | None, here) -> Run:
        if fn["id"] not in self.verbs:
            self.verbs[fn["id"]] = "method" in (self.g._fn_src(fn) or "").lower()
        verb = self.verb if self.verbs[fn["id"]] else ""
        k = (fn["id"], world, sure, marks, verb)
        r = self.runs.get((k, ANYWHERE)) if here is not None else None
        if r is None and (r := self.runs.get((k, here))) is not None:
            self.read += here is not None and r.done
        if r is None:
            (fnode, src), n = self._node(fn), self.read
            r = self.runs[(k, here)] = Run(self, fn, src, family(fn["lang"]), "chain", world, sure)       # 서로 부르는 의존성은 out 이 0 인 채로 만난다
            r.marks, r.method, r.here, r.sock = marks, verb, self._seat(here), fn["id"] in self.socks
            if fn["kind"] == "born":
                r.out, r.asked = self._maker(fn["said"], world, fn["mod"]), 1
            elif fnode is not None:
                r.out = self._run(r, fn, fnode)
            r.done = True
            if here is not None and self.read == n:
                self.runs[(k, ANYWHERE)] = r
        return r

    def _seat(self, here):
        return None if here is None else _Read(here, self)

    def _once(self, memo: dict, k: tuple, here, make, busy=None):
        """한 번만 구한다. 주소(here)를 한 번도 꺼내 보지 않고 나온 답은 다른 주소에서도 같으므로 같이 쓴다. busy: 구하는 중에 다시 물으면 줄 답"""
        if here is not None and (k, ANYWHERE) in memo:
            return memo[(k, ANYWHERE)]
        if (k, here) in memo:
            self.read += here is not None and memo[(k, here)] is not _BUSY
            return memo[(k, here)]
        n = self.read
        if busy is not None:
            memo[(k, here)] = busy
        got = memo[(k, here)] = make()
        if here is not None and self.read == n:
            memo[(k, ANYWHERE)] = got
        return got

    def _run(self, r: Run, fn: dict, fnode) -> int:
        fam, n, world, own = r.fam, fn["name"], r.world, r.t(fnode)
        ps = [str(p).lstrip("$*&") for p in fn.get("params") or []]
        out, how = 0, self.modes.get(fn["id"])
        if how:
            r.mode, r.event, r.edge = how if how in ("resp", "fall", "yesno") else "fall" if how == "event" else "chain", how == "event", fn["file"].rsplit("/", 1)[-1].startswith(("middleware.", "proxy.", "hooks.server."))
            return r.body(fnode, [HAND if p == "resolve" else None for p in r._params(fnode)] if how == "resolve" else ())
        if n in _YES_NO:
            r.mode = "yesno"
        elif n == "handleRequest":                           # Nest: handleRequest(err, user)
            r.mode = "fall"
        elif fam == "js" and ps[1:2] in (["reply"], ["rep"]) and len(ps) == 2:                  # Fastify 훅
            r.mode, r.reply = "fall", True
        elif fam == "python":
            deeper = [f for f in self.g.funcs_in_file(fn["repo"], fn["file"]) if f["kind"] != "file" and fn["line"] <= f["line"] and f["end_line"] <= fn["end_line"] and f is not fn]
            if n in ("process_request", "process_view") or any(a.get("name") in ("before_request", "before_app_request") for a in fn.get("annotations") or []):
                r.mode = "resp"
            elif n not in ("__call__", "dispatch") and "call_next(" not in own and not (deeper and ({*ps, *(str(p).lstrip("*") for f in deeper for p in f.get("params") or ())} & _HANDS or "(*" in own)):
                r.mode, r.loose = "fall", True
                for p, a in [*(fn.get("param_types") or {}).items(), *(fn.get("param_defaults") or {}).items()]:
                    m = re.search(r"\b(?:Depends|Security)\(\s*([\w.]*)", str(a))
                    if m:                                    # FastAPI: 기대는 의존성이 먼저 돈다
                        got = self._dep(fn, m.group(1), r)
                        out |= got & ~GO
                        if not got & GO:
                            return out
                    elif re.search(r"\b(Header|Cookie|Query)\(", str(a)):
                        r.env[p] = r._mine(EMPTY, True)
        elif fam == "ruby":
            r.mode = "chain" if n == "call" else "fall"
        elif fam == "php" and n == "before":                 # CodeIgniter 필터
            r.mode = "resp"
        elif fam == "go" and "gin.Context" in own:           # Abort 하지 않으면 다음이 돈다
            r.mode, r.loose = "fall", True
        elif fam == "java" and (n == "filter" and "ContainerRequestContext" in own or n == "resolveArgument") or fam == "csharp" and n in _ON_WAY:
            r.mode = "fall"
        if n == "doFilterInternal" and (skip := self._beside(fn, "shouldNotFilter")):              # 스프링: 참이면 이 필터를 건너뛴다
            sub = self._ran(skip, world, r.sure, r.marks, r.here.at if r.here is not None else None)
            r.let, r.hit = r.let or sub.let, r.hit or sub.hit
            if sub.out == GO:
                return GO
            out |= GO if sub.out & GO or not sub.out else 0
            r.cloak = r.cloak or ("shouldNotFilter()" if sub.out != STOP else "")
        given = dict(r.env)
        if n == "handleRequest" and len(ps) > 1 and world != "member":
            given = {ps[0]: EMPTY, ps[1]: NO}
        if r.marks is not None and n == "preHandle" and len(ps) > 2:
            given = {ps[2]: TASK}
        vals = [given.get(p) for p in (ps[1:] if ps[:1] in (["self"], ["cls"]) else ps)] if given else ()
        r.building = r.mode == "chain" and builds(fnode, r.src)
        return out | r.body(fnode, vals)

    def _dep(self, fn: dict, name: str, r: Run) -> int:
        """FastAPI 의존성이 기대는 다른 의존성"""
        fs = self.defs(fn["repo"], fn["file"], name.split(".")[-1]) if name else []
        if fs:
            out = 0
            for f in fs:
                out |= self.run(f, r.world, r.sure).out or GO | STOP | THROW
            return out
        top = self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"])) or "") or {}
        made = " ".join(a.get("text", "") for a in (top.get("assigns") or {}).get(name, [])).replace(" ", "")
        if any(made.startswith((w, "security." + w)) for w in _SCHEMES):
            return GO if "auto_error=False" in made or r.world != "none" else THROW
        return GO | THROW

    # ------------------------------------------------------------------ 부르는 함수
    @staticmethod
    def risky(name: str) -> bool:
        return bool(_RISKY.search(name)) and not name.lower().startswith("loginfo") or S.auth_like(name)

    def callee(self, fn: dict, n) -> list:
        """이 호출이 부르는 저장소 안 함수들. 라이브러리거나 모르면 빈 목록"""
        g = self.g
        i = g.resolver.cid_index.get((fn["repo"], fn["file"], f"{n.start_byte}:{n.end_byte}"))
        if i is None and fn["lang"] == "ruby" and n.type == "identifier":              # 루비: 괄호 없이 부르는 같은 클래스의 메서드
            return [f for x in g.resolver.methods_of(g.resolver.own_class(fn), n.text.decode("utf-8", "replace")) if (f := g.funcs.get(x))]
        if i is None or g.calls[i].get("ext"):
            return []
        got = [g.funcs.get(e["dst"]) for e in g.fwd_by_call(g.calls[i]["caller"]).get(i, ()) if e["type"] == "call"]
        return [f for f in got if f and f.get("has_body", True) and f["kind"] not in ("file", "mybatis", "procedure") and family(f["lang"]) == family(fn["lang"])]

    def named(self, fn: dict, name: str) -> bool:
        """이 서비스에 그런 이름의 함수가 있는가"""
        return any(self.sv.same(fn["repo"], self.g.funcs[f]["file"], fn["file"]) for f in self.g.by_name.get((fn["repo"], name), []))

    def call(self, run: Run, n, name: str, vals: list, v0, seen: bool, made: bool = False) -> tuple:
        """저장소 안 함수면 들어가 보고, 아니면 이름으로 짐작한다 → (값, 끝나는 길). seen: '누구인지' 를 나타내는 빈 값을 넘겼는가 · made: 보내는 쪽이 골라 쓴 값만 넘겼는가"""
        fs = self.callee(run.fn, n)
        if fs and run.depth > 6:
            return None, FALL | STOP | THROW
        if not fs:
            if run.page:
                run._work(n, name, self.weight(run, n, name), seen and not made and run.world != "member", self.looks(run, n, name))
            code, low = run.t(n)[:160], name.lower()
            recv = run._parts(n)[1]
            null = v0 is LOST and not (run.fam == "js" and recv is not None and recv.type in _CALL)           # JS 의 findOne(…).lean(): 아직 약속일 뿐 결과가 아니다
            run.deref |= null
            risky = null or self.risky(name) or low in ("call", "perform") and run.fam == "ruby" and S.auth_like(run._path(recv).split("(")[0] if recv is not None else "") or low == "get" and ".objects." in code or low == "find" and run.fam == "ruby" and code[:1].isupper()
            asked = v0 in (LOST, ASKING) if isinstance(v0, str) else False
            if FAKE in (*vals, v0) or MADE in (*vals, v0):
                if self.hashing(run, n, name):               # 지어낸 토큰의 해시로는 아무도 찾을 수 없고, 서명은 맞출 수 없다
                    return FAKE, FALL
                if low.startswith(_LOADS) or _CHECKS.search(name) and any(w in code.lower() for w in _CODEC) or MADE in vals and name[:1].isupper() and run.fam in ("python", "java", "csharp") and "new " in code[:5] + name:
                    if run.fam == "go":                      # json.Unmarshal(raw, &me)
                        run.env.update({run.t(a).lstrip("&"): MADE for a in run._parts(n)[2] if run.t(a).startswith("&")})
                    return MADE, FALL                        # base64 · JSON · 직렬화한 객체는 누구나 맞는 모양으로 지어낼 수 있다
                if v0 is MADE and not vals:                  # said.getId()
                    return MADE, FALL
            if run.sure and seen and _CHECKS.search(name) and (not made or any(w in low for w in ("verif", "sign", "authenticat"))):          # 확인하는 함수에 없는 값이나 지어낸 값을 주었다
                run.miss = run.asked
                return EMPTY, THROW
            if made and low.startswith(_FINDS) and not any(w in " ".join(run.t(a) for a in run._parts(n)[2]).lower() for w in (*_SIGNED, "token")):
                return FULL, FALL | (THROW if risky else 0)  # 있는 회원의 번호를 적어 보낸다
            if not risky and name[:1].isupper() and run.fam in ("python", "java"):
                return FULL, FALL                            # Notes(user=request.user): 새로 만드는 것이지 찾는 것이 아니다
            return (ASKING if low in _BUILDS and (seen or asked) else run._lost() if (seen or asked) and not made else None), FALL | (THROW if risky else 0)
        got = [self._help(run, f, vals) for f in fs[:4]]
        out = 0
        for _, r, sent, sub in got:
            out |= r
            if sub is not None:
                run.asked, run.lost = run.asked + bool(sub.asked), run.lost + sub.lost
                if sub.miss:
                    run.miss = run.asked
                run.leak |= sub.leak
                if sub.shut and not r & FALL or sub.env.get("§끊음") is YES:
                    run._hang()
                run.part, run.turns = run.part or sub.part, (run.turns + sub.turns)[:40]
                run.vague |= sub.vague
                run.cloak = run.cloak or sub.cloak
                run.ats, run.hit, run.let = run.ats + sub.ats, sub.hit or run.hit, run.let or sub.let
                run.told_at += [x for x in sub.told_at if x not in run.told_at]
                if (not r & FALL or sent) and sub.where:
                    run.slack = run.slack if run.where else sub.slack or run.maybe > 0
                    run.hard, run.where = run.hard or sub.hard, run.where or sub.where
                run.did.update(sub.did)
        if any(s for _, _, s, _ in got):
            run.env["§"] = YES if all(s for _, _, s, _ in got) else None
        if run.page and all(s and sub is not None and sub.where and sub.env.get("§거절") is YES for _, _, s, sub in got):                       # requireLogin(req, res): 거절하는 응답을 보내고는 돌아온다
            run.env["§거절"] = YES
            if out & FALL:
                run.env["§지남"] = YES
        if run.world == "fake" and FAKE in vals and all(v in (NO, EMPTY, LOST) for v, _, _, _ in got if not node(v)):
            run.miss = run.asked                             # checkCreds(user, pass): 지어낸 값이라 거짓을 돌려준다
        if run.page:
            run._work(n, name, max([w for _, _, _, sub in got if sub is not None for w, _, _ in sub.did.values()] or [0]), seen and not made and run.world != "member", not any(sub is not None and sub.leak for _, _, _, sub in got))
        return _one([v for v, _, _, _ in got], run.world, any(sub is not None and sub.asked for _, _, _, sub in got)), out

    @staticmethod
    def hashing(run: Run, n, name: str) -> bool:
        """해시 · 서명을 만드는 부르기인가: createHmac(…).update(x).digest('hex') · hash('sha256', $x) · signOf(x)"""
        ws = words_of(name)
        if ws & _HASHES and not ws & {"in", "up", "out", "on", "off", "map", "table", "tag", "url"}:
            return True
        recv = run._parts(n)[1]
        return name.lower() in ("update", "final", "sum", "write") and recv is not None and any(w in run._path(recv).lower() for w in _CRYPTO)

    def _help(self, run: Run, f: dict, vals: list) -> tuple:
        here = run.here.at if run.here is not None and (self.sees(f) or any(isinstance(v, Route) for v in vals)) else None
        given = tuple(v if isinstance(v, (str, int, tuple)) else None for v in vals)

        def make():
            fnode, src = self._node(f)
            if fnode is None:
                return _BUSY
            sub = Run(self, f, src, run.fam, "help", run.world, run.sure, run.depth + 1)
            sub.marks, sub.page, sub.method, sub.here, sub.sock = run.marks, run.page, run.method, self._seat(here), run.sock
            r = sub.body(fnode, given)
            return _one([None if node(v) else v for v in sub.backs], run.world, sub.asked > 0), r, sub.env.get("§") is YES, sub
        return self._once(self.helps, (f["id"], run.world, run.sure, given, run.marks, run.page, run.method, run.sock), here, make, _BUSY)

    # ------------------------------------------------------------------ 구문 나무
    def _tree(self, repo: str, file: str, lang: str):
        k = (repo, file)
        if k not in self.trees:
            from .extract import _parser
            try:
                src = bangs.fixed(to_utf8(read_raw(self.g.root / repo / file)), lang)
                self.trees[k] = (_parser(lang).parse(src), src)
            except (OSError, KeyError, ValueError):
                self.trees[k] = None
        return self.trees[k]

    def _node(self, fn: dict) -> tuple:
        """함수의 마디와 그 파일의 글"""
        if fn["id"] not in self.nodes:
            self.nodes[fn["id"]] = self._find(fn)
        return self.nodes[fn["id"]]

    def _find(self, fn: dict) -> tuple:
        got = self._tree(fn["repo"], fn["file"], fn["lang"]) if fn["kind"] != "born" and fn["file"].rsplit(".", 1)[-1].lower() not in ("jsp", "jspx", "vue", "svelte") else None
        if got is None:
            return None, b""
        (tree, src), a, z, best = got, fn["line"] - 1, fn["end_line"] - 1, None
        if fn["kind"] == "file":
            return tree.root_node, src
        stack = [tree.root_node]
        while stack:
            n = stack.pop()
            if n.start_point[0] > z or n.end_point[0] < a:
                continue
            if n.type in _FUNCS and n.start_point[0] == a and n.end_point[0] == z:
                own = [n.child_by_field_name("name")] + [n.parent.child_by_field_name(w) for w in ("name", "key", "left") if n.parent is not None]
                if fn["name"] in [text(x, src).lstrip("$") for x in own if x is not None]:
                    return n, src
                best = best or n
            stack.extend(reversed(n.named_children))
        return best, src


    # ------------------------------------------------------------------ 일을 하는 처리 함수
    def page(self, fn: dict, method: str = "") -> tuple:
        """처리 함수 본문이 로그인하지 않은 요청을 막는가 → (판정, 돌려 본 것). 판정은 blocks 막는다 · after 거절하는 응답을 보내고도 이어서 일한다 · present 토큰이 있는지만 본다 · idle 로그인한 요청일 때만 일을 한다 · some 어떤 조건에서만 거절한다 · open 누구나 끝까지 간다 · 빈 글 모른다"""
        here = self.here if self.here is not None and self.sees(fn) else None
        return self._once(self.pages, (fn["id"], method, self.placed), here, lambda: self._page(fn, method if method in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS") else "", here))

    def greets(self, fn: dict) -> bool:
        """웹소켓: 연결을 맺을 때 도는 함수가 로그인하지 않은 쪽을 돌려보내는가. 로그인하지 않으면 끊고 로그인했으면 끊지 않는다"""
        if fn["id"] not in self._greets:
            go = self._live(fn)
            none, fake, member = [go(*x) for x in (("none", True), ("fake", True), ("member", False))] if go else (None, None, None)
            self._greets[fn["id"]] = go is not None and all((r.shut or r.out & THROW) and not r.kept and not r.unsure for r in (none, fake)) and member.kept or go is not None and self._page(fn, "", None)[0] in ("blocks", "idle")
        return self._greets[fn["id"]]

    def spared(self, f, fn: dict, got) -> tuple | None:
        """여기서는 막지 않지만 따로 적지 않은 주소라면 막는 것인가 → (빼 두었다, 맞은 글). f: 주소마다 다시 돌려 볼 것 · got: 여기서 돌려 본 것"""
        here = self.here
        if here is None or got is None or got.unsure or got.where or not self.sees(fn):
            return None
        try:
            self.here = NOWHERE
            return (True, got.let or got.hit) if f() else None
        finally:
            self.here = here

    def _live(self, fn: dict, method: str = "", here=None):
        """본문을 세상마다 돌려 볼 함수. 누구인지 묻는 말이 아예 없으면 None"""
        fnode, src = self._node(fn)
        if fnode is None or not _WHO_AT.search(src[fnode.start_byte:fnode.end_byte].decode("utf-8", "replace")) and not any(_WHO_AT.search(self.g._fn_src(f) or "") for f in self._calls(fn)):
            return None

        def go(world, sure):
            r = Run(self, fn, src, family(fn["lang"]), "page", world, sure)
            r.limit, r.method, r.here, r.sock = 12000, method, self._seat(here), fn["id"] in self.socks
            types, annos = fn.get("param_types") or {}, fn.get("param_annos") or []
            for i, p in enumerate(fn.get("params") or []):   # 스프링: 로그인하지 않았으면 null 을 넣어 준다. 토큰을 담은 쿠키 · 헤더는 보내는 쪽이 고른다
                on = str(annos[i]) if i < len(annos) else ""
                sent = ("CookieValue" in on or "RequestHeader" in on) and self.secret("header", str(p).lower()) or fn["lang"] == "python" and self.handed(fn, str(p)) != ""
                if sent or str(types.get(p, "")).split("<")[0].split(".")[-1].rstrip("?") in _PERSON or "AuthenticationPrincipal" in on or \
                        any(_is_me(w, "") or S.auth_like(w) for w in re.findall(r"[A-Z]\w+", on)):          # @LoginUser SessionUser user: 값을 넣어 주는 쪽이 로그인하지 않았으면 비워 둔다
                    r.env[str(p)], r.told = r._mine(EMPTY, sent), r.told | {str(p)}
            ps = [str(p).lstrip("$*&") for p in fn.get("params") or []]
            given = [r.env.get(p) for p in (ps[1:] if ps[:1] in (["self"], ["cls"]) else ps)] if r.env else ()
            r.env.update(dict.fromkeys(self.placed))
            r.out = r.body(fnode, given)
            return r
        return go

    def handed(self, fn: dict, p: str) -> str:
        """FastAPI: 이 인자가 토큰을 꺼내 주기만 하는 의존성(OAuth2PasswordBearer · HTTPBearer · Header(…))의 값인가 → 그 이름"""
        said = f"{(fn.get('param_defaults') or {}).get(p, '')} {(fn.get('param_types') or {}).get(p, '')}"
        if said.strip().isidentifier():                      # TokenDep = Annotated[str, Depends(oauth2_scheme)]
            got = self.g.resolver.imported.expr(self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"])) or ""), [said.strip()])
            said = got[1] if got else ""
        m = re.search(r"\b(?:Depends|Security)\(\s*([\w.]+)", said)
        if m:
            fs = self.defs(fn["repo"], fn["file"], m.group(1))
            return m.group(1) if fs and fs[0]["kind"] == "born" else ""
        return p if re.search(r"\b(?:Header|Cookie)\(", said) and self.secret("header", p.lower()) else ""

    def uses(self, fn: dict, p: str) -> bool:
        """본문이 이 인자를 쓰는가"""
        fnode, src = self._node(fn)
        body = fnode.child_by_field_name("body") if fnode is not None else None
        return body is not None and re.search(r"\b" + re.escape(p) + r"\b", text(body, src)) is not None

    def hook(self, fn: dict) -> tuple | None:
        """기능보다 먼저 도는 함수(before · 생성자 · beforeAction)가 로그인하지 않은 요청을 돌려보내는 자리 (줄, 글, 스스로인가, 파일). 묻기만 하고 그대로 두면 빈 것, 모르면 None"""
        here = self.here if self.here is not None and self.sees(fn) else None

        def make():
            go, n = self._live(fn, "", here), self.read
            none = go("none", True) if go else None
            if here not in (None, NOWHERE) and self.read != n and (away := self.spared(lambda: self.hook(fn), fn, none)):          # 주소를 보지 않았으면 다른 주소에서도 같다
                return Spared(away)
            if none is None or not none.asked or none.unsure:
                return None
            fake = go("fake", True)
            return none.where if none.where and none.where[2] and fake.where else () if none.out == GO and not none.where and not none.vague else None
        return self._once(self.hooks, (fn["id"],), here, make)

    def _page(self, fn: dict, method: str, here) -> tuple:
        go = self._live(fn, method, here)
        if go is None:
            return "", None
        none = go("none", False)
        if none.late:
            return "after", none
        sure, member = go("none", True), None
        if not sure.leak and sure.asked and (sure.where or sure.turns and not sure.unsure):
            fake, member = go("fake", True), go("member", False)
            extra = {k for k, x in member.did.items() if x[0]} - set(sure.did)
            if extra and member.out & (GO | STOP):
                heavy = {k for k in extra if member.did[k][0] == 2}
                sure.turns = [t for t in sure.turns if any(t[0] == f and t[1] <= a < t[2] for f, a, _ in heavy)]
                extra = heavy or extra                       # 오류 처리에서 부르는 자잘한 것은 빼고 본다
                if (sure.where or sure.turns) and not fake.leak and not (fake.out & GO and not fake.where and not fake.lost and extra <= set(fake.did)):
                    return "blocks" if sure.where else "idle", sure                          # 지어낸 토큰으로는 찾는 사람이 없거나 거절된다
                fake = go("fake", False)
                if (sure.where or sure.turns) and fake.out & GO and not fake.out & STOP and extra <= set(fake.did) and not (fake.unsure or fake.vague):
                    return "present", fake
            elif not extra and fn.get("kind") != "file" and sure.where and sure.where[2] and not any(w in sure.where[1] for w in _NO_SUCH) and fake.where and member.free and not (member.where or any(r.free or r.unsure or r.vague for r in (sure, fake))):
                return "blocks", sure                        # 확인한 뒤에 답만 돌려주는 기능: 로그인하지 않은 요청은 어느 길로도 끝까지 가지 못한다. 끼워 넣는 파일(확인만 하고 끝난다)은 기능이 아니다
        if sure.free and not sure.unsure:                    # 로그인하지 않아도 끝까지 가는 길이 있다
            worked = sure.leak or bool(sure.peeks)
            if (at := sure.part or worked and sure.slack and sure.where) and at[2] and (any(w in at[1].lower() for w in _DENIES) or at[1].lower().startswith(("throw", "raise", "exit", "die", "abort", "halt", "panic"))):
                sure.where = at
                return "some", sure
            if worked:                                       # 로그인한 사람이 하는 일을 그 길에서도 다 하는가
                member = member or go("member", False)
                heavy = {k for k, x in member.did.items() if x[0] == 2}
                if heavy and member.out & (GO | STOP) and heavy <= set(sure.did):
                    return "open", sure
        return "", sure

    def _calls(self, fn: dict) -> list:
        """이 함수가 바로 부르는 저장소 안 함수들"""
        g = self.g
        return [g.funcs[e["dst"]] for e in g.fwd.get(fn["id"], [])[:40] if e["type"] == "call" and e["dst"] in g.funcs]

    @staticmethod
    def secret(place: str, key: str) -> bool:
        """보내는 쪽이 짐작하거나 고를 수 없는 자리인가: 세션·로그인 사용자, 토큰이 든 헤더와 쿠키. 주소·본문의 userId 는 누구를 찾을지일 뿐 누구인지가 아니다"""
        if "session" in place or place == "bearertoken":
            return True
        if any(w in place for w in ("query", "body", "param", "args", "form", "values", "post", "input")) or place in ("get", "_get", "_request"):
            return False
        if any(w in place for w in ("header", "cookie", "meta", "_server")):
            return any(w in key for w in ("auth", "token", "jwt", "bearer", "secret", "sess", "sid", "sso", "signature", "key", "remote_user"))
        root, _, last = place.rpartition(".")
        return last in _SEAT or bool(root) and last in _SEAT_IN          # rs.getString("username") 은 조회한 줄에서, user.is_active 는 방금 찾은 회원에서 꺼낸 것이다

    def weight(self, run: Run, n, name: str) -> int:
        """저장소에 없는 함수를 부르는 것의 무게: 0 응답·기록·글자 다루기, 1 모른다, 2 일"""
        low = name.lower()
        recv = run._parts(n)[1]
        root = run._path(recv).lower() if recv is not None else ""
        last = root.split("(")[0].rsplit(".", 1)[-1].strip("_$@")
        if last == "session" and root.split(".")[0] not in ("req", "request", "ctx", "context") and low.startswith((*_HEAVY, "commit", "persist", "merge")):
            return 2                                         # DB 세션: db.session.execute(…) · session.createQuery(…)
        if low in _BUILDS and any(n.parent is not None and n.parent.child_by_field_name(w) == n for w in ("object", "receiver", "operand", "expression", "value")):
            return 0                                         # db.query(Bill).filter(…) 까지는 아직 묻지 않았다. 뒤에 붙는 all() · first() 가 묻는다
        if low in _ENDS and recv is not None and (".objects" in root or recv.type in _CALL and run._parts(recv)[0].lower() in _BUILDS):
            return 2
        if recv is not None and last == "query" and root != "query" and run._path(recv).split(".")[0][:1].isupper():                 # Flask-SQLAlchemy: User.query.get(…)
            return 2 if low in _ENDS else 0
        if any(w in root for w in _CRYPTO) or self.hashing(run, n, name):
            return 0
        if low in _LIGHT or last in _LIGHT_ON or root.split(".")[0].strip("_$@") in ("math", "json", "console", "logger", "log", "res", "response", "req", "request", "session", "util", "utils", "string", "object", "array", "date", "path", "process", "arrays", "objects", "stringutils"):
            return 0
        return 2 if low.startswith(_HEAVY) else 1

    def looks(self, run: Run, n, name: str) -> bool:
        """찾기만 하는 것인가. 바깥 서버를 부르는 것과, 무엇을 묻는지 모르는 질의는 아니다"""
        low, (_, recv, args, _) = name.lower(), run._parts(n)
        root = run._path(recv).lower() if recv is not None else ""
        if low == "fetch" and recv is None or any(w in root for w in ("http", "axios", "request", "client", "resttemplate", "curl", "urllib", "socket")) or low.startswith(("file_get", "curl", "readobject", "loads", "load_module")):
            return False
        if "query" in low or low.startswith(("exec", "raw", "run")):
            return any(run.t(a).strip().lstrip("frbu@$\"'`( \n").lower().startswith(("select ", "select\n", "match (")) for a in args[:2])
        return low.startswith(_FINDS) or low in _ENDS

    @staticmethod
    def writes(name: str) -> bool:
        """무엇을 바꾸거나 보내는 이름인가 (찾기만 하는 것이 아니다)"""
        return name == "Exec" or name.lower().startswith(_WRITES)

    def included(self, fn: dict, n) -> dict | None:
        """PHP: include 가 가리키는 저장소 안 파일. 상수나 폴더를 붙여 적었으면 끝에 적힌 글로 찾는다"""
        g = self.g
        i = g.resolver.cid_index.get((fn["repo"], fn["file"], f"{n.start_byte}:{n.end_byte}"))
        got = [g.funcs[e["dst"]] for e in g.fwd_by_call(g.calls[i]["caller"]).get(i, ()) if e["dst"] in g.funcs and g.funcs[e["dst"]]["kind"] == "file"] if i is not None else []
        if not got:
            text_ = (self._tree(fn["repo"], fn["file"], fn["lang"]) or (None, b""))[1][n.start_byte:n.end_byte].decode("utf-8", "replace")
            names = [x.strip("/. ") for x in text_.replace('"', "'").split("'")[1::2] if x.endswith((".php", ".inc"))]
            tail = "/" + names[-1] if names else ""
            hit = [f for f in g.repo_files.get(fn["repo"], ()) if tail and ("/" + f).endswith(tail)]
            got = [g.funcs[g.file_scope[(fn["repo"], hit[0])]]] if len(hit) == 1 and (fn["repo"], hit[0]) in g.file_scope else []
        return got[0] if len(got) == 1 else None


def _one(vs: list, world: str = "", asked: bool = False):
    """돌려줄 수 있는 값이 하나뿐이면 그것. 없거나(EMPTY) 없는 값으로 찾은 것(LOST)이 섞였으면 찾은 것으로 본다"""
    if vs and all(isinstance(v, Pair) for v in vs):
        return Pair((_one([v[0] for v in vs], "", asked), _one([v[1] for v in vs], "", asked)))
    if vs and all(isinstance(v, (str, int, tuple)) and v == vs[0] for v in vs):
        return vs[0]
    if world == "fake" and FAKE in vs and all(isinstance(v, str) and v in (FAKE, EMPTY, BLANK, SKIP) for v in vs):          # 모양만 맞추면 토큰을 꺼내 준다: 보내는 쪽은 모양을 맞춰 보낸다
        return FAKE
    if world == "fake" and MADE in vs and all(isinstance(v, str) and v in (FAKE, MADE, EMPTY, BLANK, SKIP) for v in vs):
        return MADE
    if vs and all(isinstance(v, str) and v in (EMPTY, LOST) for v in vs):
        return LOST
    return blend(vs, asked) if vs else None
