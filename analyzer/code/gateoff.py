"""문이 있다는 것과 이 요청이 그 문을 지난다는 것은 다르다.

  1. 적혀 있지만 이 요청에는 돌지 않는 검사 → e["gate_off"] 에 까닭을 적는다 (인가 후보의 근거가 되고, AI 에게도 그대로 보인다)
  2. 이름으로는 모르지만 본문을 보면 막고 있는 검사 (current_staff, AdminSessionFilter …)
  3. 이 기능까지 오는 바깥 길(프록시·게이트웨이·Ingress)마다 인증이 있는가

프레임워크 문서로 확인되는 규칙만 다룬다. 확실하지 않으면 아무것도 적지 않는다 — 여기 적힌 것은 AI 와 사람이 사실로 믿는다.
"""
from __future__ import annotations

import re
from collections import defaultdict

from .. import gateway as GW
from .. import mesh
from . import flows as FL
from . import pathrules as PR
from . import sinks as S
from .abuse import words_of
from .address import Lit
from .anon import FULL, GO, NO, STOP, THROW, YES, Worn
from .passes import HOOKS, STOPS, Passes

# 스프링 메서드 보안 표시 → 그것을 켜는 옵션
METHOD_SEC = {"PreAuthorize": "pre", "PostAuthorize": "pre", "PreFilter": "pre", "PostFilter": "pre", "Secured": "secured", "RolesAllowed": "jsr"}
_SWITCH = {"pre": "prePostEnabled", "secured": "securedEnabled", "jsr": "jsr250Enabled"}
# 거절하는 줄 · 자격 증명을 다루는 낱말 · 없거나 틀린 것을 가리는 조건
_DENY = re.compile(r"(?i)\b40[13]\b|unauthori[sz]ed|forbidden|access_?denied|permission_?denied|not_?authenticated|not_?logged")
_GO_LOGIN = re.compile(r"(?i)redirect\w*\s*(\(|::|=)|redirect_to\b|\blocation:")
_LOGIN = re.compile(r"(?i)login|log_in|signin|sign_in|session|sso|auth")
_CRED = re.compile(r"(?i)authori[sz]ation|authenticated|bearer|jwt|api_?key|session|principal|cookies?\b|current_?(?:login_?|auth_?)?user|logged_?in|login|token|req(uest)?\.(user|auth)\b|credential")
_LACK = re.compile(r"(?i)==\s*(null|false|none|nil|\"\"|'')|===\s*(null|undefined|false|\"\"|'')|\bis\s+none\b|\bnot\b|\bunless\b|is_?(empty|blank|null|nil)\b|\?\?|\|\||\bor\s+(raise|abort|halt|redirect)|"
                   r"(?<![=!<>])!\s*[\w($@]|!==?\s*(?!null|none|undefined|nil|false)[\"'\w$]|\berr(or)?\s*!=\s*nil")
_HAVE = re.compile(r"(?i)!=\s*null|!==?\s*(null|undefined)|\bis\s+not\s+none\b|has_?text\(|not_?(empty|blank)\(")
_PASS = re.compile(r"do_?filter\(|chain\.filter\(|\bnext\s*\(|call_next\(|get_response\(|return\s+true\b|proceed\(")
_BY_PATH = re.compile(r"(?i)uri|url|path|method|options|starts_?with|contains|match")
_CATCH = re.compile(r"\b(except|catch|rescue)\b")
_TEXTS = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'|`[^`]*`")          # 따옴표로 묶은 글
_VERIFY = re.compile(r"(?i)verify|decode|parse|validate|authenticate|introspect|ensure|require|assert")
_NOT_AUTH = ("csrf", "xsrf", "cors", "captcha", "throttl", "ratelimit", "rate_limit", "access-control-", "locale", "encoding", "logging")
_NOT_ROLE = {"HASROLE", "HASANYROLE", "HASAUTHORITY", "HASANYAUTHORITY", "ISAUTHENTICATED", "ISFULLYAUTHENTICATED", "AUTHENTICATED", "ACCESS", "PERMITALL", "AND", "OR", "NOT", "VALUE", "ROLES",
             "PERMISSIONS", "POLICY", "CLASS", "ANNOTATION", "ROLE", "ISANONYMOUS"}
_DEV_CONF = re.compile(r"(?i)(^|[/._-])(dev|develop|development|local|localhost|test|tests|qa|stg|stage|staging|sample|samples|example|examples|sandbox|vagrant)([/._-]|$)")
_LAYOUT_CHECK = re.compile(r"getServerSession|getSession|\bauth\(|currentUser|getUser|verifySession|validateRequest|requireUser|requireAuth|cookies\(\)")
# 요청 헤더 이름에 들어 있으면 '누구인가'를 뜻하는 낱말 (고객사·기기 번호처럼 부르는 쪽이 고르는 값은 뺀다)
_WHO = frozenset(("user", "userid", "uid", "username", "member", "memberid", "memberno", "account", "accountid", "admin", "role", "roles", "employee", "employeeid", "empno",
                  "remoteuser", "authuser", "webauthuser", "principal", "subject", "permission", "permissions", "loginid", "login", "authenticated", "impersonate", "staff", "operator"))
# 일부러 열어 두는 주소
_OPEN_PATH = re.compile(r"(?i)/(login|logout|signin|signup|register|join|oauth2?|sso|callback|webhooks?|health\w*|ping|status|static|assets|public|favicon|robots|docs)\b|/\.well-known")
_FOLLOWED = ("js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "py", "go", "php")         # 가져온 이름을 따라갈 수 있는 것
_NEXT_FILE = ("layout.tsx", "layout.ts", "layout.jsx", "layout.js")


def _ev(kind, text, file="", line=0, repo="", code="", **kw):
    """kw: want 이 표시가 요구하던 것(글) · dead 돌지 않는 표시가 붙은 자리 (레포, 파일, 함수·클래스의 줄)"""
    return {"kind": kind, "detail": text, "file": file, "line": line, "repo": repo, "code": code, **kw}


def _have(text: str) -> bool:
    """값이 있을 때만 들어가는 조건이 있는가: != null · is not None · if (token) · if token:"""
    if _HAVE.search(text):
        return True
    for part in re.split(r"\bif\b", text)[1:]:
        t = part.lstrip(" (").lower()
        n = next((i for i, ch in enumerate(t) if not (ch.isalnum() or ch == "_")), len(t))
        if any(w in t[:n] for w in ("token", "auth", "header", "session", "cookie", "user")) and t[n:].lstrip().startswith((")", ":", "&&", "and ")):
            return True
    return False


def _worth(said: str, args: list):
    """표시에 넣은 글 → 값: true · 'admin' · [Role.Admin]. 모르면 있다는 것만"""
    s = "".join(said.split())
    if s in ("true", "false"):
        return YES if s == "true" else NO
    if s[:1] == "[":
        return Worn(Lit(x.strip("'\"`")) for x in PR.split(s[1:-1]))
    return Lit(s.strip("'\"`")) if s[:1] in "'\"`" and s else FULL


def _args(a: dict) -> str:
    return " ".join(map(str, [*(a.get("args") or []), *(a.get("kv") or {}).values()])).strip()[:80]


def strength(r: PR.Rule) -> int:
    """이 규칙이 요구하는 것: 0 아무나 · 1 로그인 · 2 역할이나 권한"""
    if r.dec == "PUBLIC":
        return 0
    t = r.ev.get("detail", "")
    low = t.lower()
    if any(w in low for w in ("hasrole", "hasanyrole", "hasauthority", "hasanyauthority", "hasscope", "hasipaddress", "denyall", "haspermission", "roles[", "perms[")):
        return 2
    if "roles=[" in t:                                       # web.xml <auth-constraint>: * 와 ** 는 로그인한 아무나
        names = {x.strip().strip("'\"") for x in t.split("roles=[", 1)[1].split("]", 1)[0].split(",")} - {""}
        return 1 if names <= {"*", "**"} else 2
    if "role_" in low:                                       # Symfony · 옛 스프링 XML
        return 1 if low.count("role_") == low.count("role_user") else 2
    return 1


def says(r: PR.Rule) -> str:
    """규칙을 한 줄로"""
    return (r.ev.get("detail") or r.ev.get("code") or "").strip()[:110]


def _depth(p: str) -> int:
    """별표가 나오기 전까지의 단계 수 (클수록 좁은 규칙)"""
    n = 0
    for x in p.strip("/").split("/"):
        if not x or "*" in x or "{" in x:
            break
        n += 1
    return n


class GateOff:
    def __init__(self, det):
        self.det, self.g, self.sv = det, det.g, det.sv
        self._gate, self._ms, self._ctx, self._nest, self._entry_paths, self._mesh, self._who = {}, None, {}, {}, None, None, {}
        self._strict, self._mounted, self._gwh, self._where, self._fire = {}, {}, {}, {}, None
        self.passes = Passes(self.g, self.sv)
        self.let = []                                        # 이 기능 앞에 있지만 이 주소라서 확인하지 않는 검사들

    # ------------------------------------------------------------------ 본문을 보고 문인지 알기
    @staticmethod
    def denies(text: str) -> bool:
        """로그인·토큰이 없거나 틀리면 거절하는 글인가 (문 자리에 쓰인 함수의 본문에만 쓴다).
        토큰이 있을 때만 확인하고 없으면 그냥 지나가는 것(선택 인증)은 막는 것이 아니다"""
        ls = [l for l in (text or "").split("\n") if l.strip() and not l.lstrip().startswith(("//", "#", "*", "/*")) and not any(w in l.lower() for w in _NOT_AUTH)]
        for i, l in enumerate(ls):
            if _LACK.search(l) and _CRED.search(l) and not _BY_PATH.search(l):                  # 없으면 → 바로 지나가는가
                win = ls[i:i + 4]
                go = next((k for k, x in enumerate(win) if _PASS.search(x)), 9)
                if go < next((k for k, x in enumerate(win) if _DENY.search(x) or _GO_LOGIN.search(x) or "throw" in x or "raise" in x), 8):
                    return False
        for i, l in enumerate(ls):
            if _DENY.search(l) or _GO_LOGIN.search(l) and _LOGIN.search(l):
                win = "\n".join(ls[max(0, i - 9):i + 1])
                if _CRED.search(win) and (_LACK.search(win) or _CATCH.search(win) and _VERIFY.search(win) and not _have("\n".join(ls[:i]))):
                    return True
        return False

    def gate(self, repo: str, file: str, name: str) -> dict | None:
        """문 자리에 적힌 이름(필터 클래스, 의존성 함수, 미들웨어, before_action)이 실제로 막는 것인가. 저장소에 정의가 있을 때만 안다"""
        segs, there = self.passes.dotted(name), name.strip() if name.strip().startswith(("require(", "func@", "$")) else ""      # app.get('/x', require('./lock'), …)
        n = segs[-1] if segs else ""
        if not there.startswith("func@") and (len(n) < 3 or not n.replace("_", "").rstrip("!?").isalnum() or n[0].isdigit() or any(w in n.lower() for w in _NOT_AUTH)):
            return None
        ext = file.rsplit(".", 1)[-1].lower()
        k = (repo, there or ".".join(segs), file, ext) if there or ext in _FOLLOWED else (repo, n, self.sv.near(repo, file), ext)
        if k not in self._where:
            self._where[k] = [f for f in self._bodies(repo, file, n, k[1] if there or ext in _FOLLOWED else "") if f]
        k += (self.passes.verb, self.passes.here if self.passes.here is not None and any(self.passes.sees(f) for f in self._where[k]) else None)
        if k not in self._gate:
            self._gate[k] = None, []                         # 서로 부르는 의존성에서 돌지 않게
            got = self._find_gate(repo, file, n, self._where[k[:-2]])
            self._gate[k] = got, [self.away(f, a) for f in self._where[k[:-2]] if got is None and k[-1] is not None and (a := self.passes.by_path(f))]
        self.let += self._gate[k][1]
        return self._gate[k][0]

    def _bodies(self, repo: str, file: str, n: str, full: str) -> list:
        """문 자리에 적힌 이름의 정의"""
        g = self.g
        return self.passes.defs(repo, file, full) if full else \
            [g.funcs.get(f) for f in [f for x in ((n, n + "Attribute") if file.endswith(".cs") else (n,)) for h in HOOKS for f in g.methods.get((repo, x, h), [])] + g.by_name.get((repo, n), [])[:6]]

    def _find_gate(self, repo: str, file: str, n: str, fns: list):
        g = self.g
        for fn in fns[:12]:
            if not fn or fn.get("kind") == "file" or not self.sv.same(repo, fn["file"], file) or (fn.get("params") or [""])[0].lower() in ("err", "error", "e", "ex", "exc", "exception"):
                continue                                     # 첫 인자가 오류인 것은 오류 처리기다 (거기 적힌 401 은 검사가 아니다)
            if self.passes.passes(fn) or self.passes.by_path(fn):          # 본문에 401 이 적혀 있어도 토큰이 없으면 확인을 건너뛰는 것이면 문이 아니다
                continue
            if fn["kind"] == "born":
                if self.passes.blocks(fn):
                    return _ev("gate-body", f"{n} = {fn['maker']}(…) — 라이브러리가 로그인·토큰을 확인하고 거절한다", fn["file"], fn["line"], repo)
                continue
            if self.passes.guards(fn) or self.denies(g._fn_src(fn)):
                return _ev("gate-body", f"{n} — 본문에서 로그인·토큰을 확인하고 거절한다", fn["file"], fn["line"], repo)
            for dv in (fn.get("param_defaults") or {}).values() if fn["lang"] == "python" else ():       # FastAPI: 다른 의존성에 기대는 의존성
                got = self.det._dep_gate(repo, fn["file"], str(dv))
                dep = re.search(r"\b(?:Depends|Security)\((.*)", str(dv), re.S)
                if got or dep and S.auth_like(dep.group(1)) and not self.passes.idle(repo, fn["file"], dep.group(1)):
                    return got or _ev("gate-body", f"{n} — {str(dv)[:60]} 에 기댄다", fn["file"], fn["line"], repo)
        return None

    def is_gate(self, repo: str, file: str, name: str) -> bool:
        return self.gate(repo, file, name) is not None and not S.public_like(name) or S.auth_like(name) and not self.harmless(repo, file, name)

    def harmless(self, repo: str, file: str, name: str) -> bool:
        """이름은 로그인 확인 같아도 본문에 멈추는 줄이 없는 것 (로그인한 사람의 정보를 채우거나 기록만 한다). 본문이 저장소에 있고 다른 것에 맡기지도 않을 때만"""
        if self.passes.idle(repo, file, name):
            return True
        g, n = self.g, self.passes.bare(name)
        fns = [g.funcs[f] for h in HOOKS for f in g.methods.get((repo, n, h), []) if self.sv.same(repo, g.funcs[f]["file"], file)] or self.passes.defs(repo, file, name)
        if fns and fns[0]["kind"] == "born":                 # const loginGate = rateLimit({ … }): 이름과 상관없이 하는 일이 다르다. 함수를 넘겨 만든 것은 모른다
            said = _TEXTS.sub("''", fns[0]["said"])
            return "=>" not in said and "function" not in said and not S.auth_in(said) and not S.auth_in(fns[0]["mod"])
        runs = [self.passes.run(f) for f in fns]
        if not fns or any(STOPS.search(g._fn_src(f)) for f in fns) or any(r.out & STOP or r.deref or r.out & THROW and r.asked for r in runs):
            return False
        cls = next(iter(g.classes.get((repo, n), [])), None)
        if cls and any("Adapter" not in b and "Interceptor" not in b and b.split(".")[-1] not in ("Filter", "OncePerRequestFilter", "GenericFilterBean", "HttpFilter") and "Filter" in b for b in cls.get("bases") or []):
            return False                                     # 부모 클래스가 정한다 (AbstractAuthenticationProcessingFilter …)
        return not any(S.auth_like(c["name"]) or _VERIFY.search(c["name"]) or STOPS.search(self._src_of(c)) for f in fns for c in g._calls_by_caller.get(f["id"], []))

    def stops(self, fn: dict, depth: int = 0) -> bool:
        """이 함수나 그것이 부르는 저장소 안 함수에 요청을 끝내는 줄이 있는가 (예외 · 종료 · 이동)"""
        g = self.g
        return bool(STOPS.search(g._fn_src(fn) or "")) or depth < 2 and any(self.stops(g.funcs[e["dst"]], depth + 1) for e in g.fwd.get(fn["id"], [])[:20] if e["type"] == "call" and e["dst"] in g.funcs and e["dst"] != fn["id"])

    def idle_note(self, repo: str, file: str, name: str, everywhere: bool = False) -> dict | None:
        """막지 않는 검사라는 사실을 적을 말. 이름이 막겠다고 하지 않는 것(optionalAuth · loadUser)이면 빈 것"""
        fn = self.passes.idle(repo, file, name)
        return None if fn is None else self.idle_of(fn, self.passes.bare(name), everywhere)

    def idle_of(self, fn: dict, n: str, everywhere: bool = False) -> dict:
        away = self.passes.by_path(fn)
        if away:
            return self.away(fn, away)
        return _ev("never-stops", f"{n} 은(는) 로그인 확인처럼 보이지만 {self.passes.why(fn)}", fn["file"], fn["line"], fn["repo"]) if self.passes.claims(n, everywhere) or not self.passes.run(fn).out & GO or everywhere and self.denies(self.g._fn_src(fn)) else {}

    def guarding(self, fn: dict) -> bool:
        """막는 함수인가 (이름은 보지 않는다)"""
        return not self.passes.passes(fn) and (self.passes.guards(fn) or self.denies(self.g._fn_src(fn)))

    def away(self, fn: dict, got: tuple) -> dict:
        """이 주소라서 확인하지 않는 검사 → 적을 말. 빼 둔 주소면 listed"""
        who = fn.get("cls") or (fn["name"] if fn["name"].isidentifier() else "")
        return {**_ev("by-address", f"{who + ' 은(는)' if who else '이 검사는'} {self.passes.of_path(got)}", fn["file"], fn["line"], fn["repo"]), "listed": got[0]}

    def _src_of(self, call: dict) -> str:
        """이 호출이 부르는 저장소 안 함수의 본문 (한 단계)"""
        g = self.g
        return "\n".join(g._fn_src(g.funcs[e["dst"]]) for e in g.fwd.get(call["caller"], []) if e.get("line") == call["line"] and e["type"] == "call" and e["dst"] in g.funcs)[:20_000]

    # ------------------------------------------------------------------ 스프링 메서드 보안
    def _switches(self) -> dict:
        """레포 → [(파일, 줄, {pre, secured, jsr: 켜짐}, AspectJ)]"""
        if self._ms is None:
            self._ms = defaultdict(list)
            on = lambda kv, k, dflt: str(kv.get(k, dflt)).strip().lower() == "true"
            for lst in self.g.classes.values():
                for c in lst:
                    for a in c.get("annotations") or []:
                        kv = a.get("kv") or {}
                        if a["name"] in ("EnableGlobalMethodSecurity", "EnableMethodSecurity"):
                            new = a["name"] == "EnableMethodSecurity"
                            st = {k: on(kv, o, "true" if new and k == "pre" else "false") for k, o in _SWITCH.items()}
                        elif a["name"] in ("EnableReactiveMethodSecurity",):
                            st = {"pre": True, "secured": False, "jsr": False}
                        else:
                            continue
                        self._ms[c["repo"]].append((c["file"], a.get("line") or c["line"], st, "ASPECTJ" in str(kv.get("mode", "")), a["name"]))
            for repo, xc in self.g.xconf.items():
                for x in xc.get("method_sec", []):
                    self._ms[repo].append((x["file"], x["line"], x["on"], x.get("aspectj", False), "method-security (XML)"))
        return self._ms

    def switched(self, repo: str, file: str, name: str) -> tuple:
        """(켜짐 여부 True·False·None 모름, 설정의 자리, AspectJ 인가)"""
        k = METHOD_SEC.get(name)
        got = [x for x in self._switches().get(repo, []) if self.sv.same(repo, x[0], file)]
        if not k or not got:
            return None, None, False
        return any(x[2][k] for x in got), got[0], any(x[3] for x in got)

    def dead_anno(self, repo: str, file: str, a: dict, owner_line: int = 0) -> dict | None:
        """이 표시를 켜는 옵션이 꺼져 있으면 그 까닭. 켜는 설정을 못 찾은 것만으로는 말하지 않는다 (공용 라이브러리에 있을 수 있다)"""
        nm = a["name"]
        if nm not in METHOD_SEC or not file.endswith((".java", ".kt", ".groovy")):
            return None
        on, at, _aj = self.switched(repo, file, nm)
        if on is not False or not self._imports(repo, file, "annotation.security" if nm == "RolesAllowed" else "org.springframework.security"):
            return None
        return _ev("method-security-off", f"@{nm} 를 읽는 옵션이 꺼져 있어 이 표시는 아무 일도 하지 않는다 — @{at[4]} 에 {_SWITCH[METHOD_SEC[nm]]} = true 가 없다",
                   at[0], at[1], repo, f"@{nm}({_args(a)})", want=_args(a), dead=[repo, file, owner_line])

    def firewalled(self, repo: str, file: str) -> bool:
        """스프링 시큐리티가 켜져 있는가. 그러면 ; 나 .. 이 든 주소는 컨트롤러에 닿기 전에 거절된다 (StrictHttpFirewall)"""
        if self._fire is None:
            self._fire = defaultdict(set)
            for fn in self.g.funcs.values():
                if fn["lang"] in ("java", "kotlin") and str(fn.get("ret") or "").split(".")[-1] in ("SecurityFilterChain", "SecurityWebFilterChain"):
                    self._fire[fn["repo"]].add(fn["file"])
            for c in (c for cs in self.g.classes.values() for c in cs):
                if any(a["name"] in ("EnableWebSecurity", "EnableWebFluxSecurity") for a in c.get("annotations") or []) or "WebSecurityConfigurerAdapter" in " ".join(c.get("bases") or []):
                    self._fire[c["repo"]].add(c["file"])
            for repo_, files in self.g.repo_files.items():
                self._fire[repo_] |= {f for f in files if f.endswith("web.xml") and any("springSecurityFilterChain" in ln for ln in self.g._file_lines(repo_, f) or [])}
        return any(self.sv.same(repo, f, file) for f in self._fire.get(repo, ()))

    def _imports(self, repo, file, word) -> bool:
        return any(word in l for l in (self.g._file_lines(repo, file) or [])[:120] if l.lstrip().startswith("import"))

    def self_calls(self, fid: str) -> list:
        """같은 클래스 안에서 불러 프록시를 지나지 않는 메서드 보안 표시"""
        g, out = self.g, []
        fn0 = g.funcs[fid]
        if fn0["lang"] not in ("java", "kotlin") or not self._switches().get(fn0["repo"]):
            return out
        seen, todo, hit, other = {fid}, [(fid, 0)], {}, set()
        while todo and len(seen) < 200:
            cur, d = todo.pop(0)
            cf = g.funcs[cur]
            for x in g.fwd.get(cur, []):
                df = g.funcs.get(x["dst"])
                if x["type"] != "call" or x.get("confidence") == "low" or df is None or df["lang"] not in ("java", "kotlin"):
                    continue
                marks = [a for a in df.get("annotations") or [] if a["name"] in METHOD_SEC]
                if marks:
                    call = g.calls[x["call_idx"]] if x.get("call_idx") is not None and x["call_idx"] < len(g.calls) else {}
                    inside = df.get("cls") and df["cls"] == cf.get("cls") and df["file"] == cf["file"] and (call.get("recv") or "") in ("", "this")
                    if inside:
                        hit.setdefault(x["dst"], (cf, x, marks[0]))
                    else:
                        other.add(x["dst"])
                if x["dst"] not in seen and d < 5:
                    seen.add(x["dst"])
                    todo.append((x["dst"], d + 1))
        for dst, (cf, x, a) in hit.items():
            df = g.funcs[dst]
            on, _at, aspectj = self.switched(df["repo"], df["file"], a["name"])
            if dst in other or not on or aspectj or any(b["name"] in METHOD_SEC for b in cf.get("annotations") or []):
                continue
            want = _args(a)
            out.append(_ev("self-invocation", f"{df['cls']}.{df['name']}() 의 @{a['name']}({want}) 는 돌지 않는다 — 같은 클래스의 {cf['name']}() 가 직접 부르므로 "
                           "검사를 끼워 넣는 프록시를 지나지 않는다", df["file"], x.get("line") or df["line"], df["repo"], x.get("code") or "", want=want, dead=[df["repo"], df["file"], df["line"]]))
        return out[:2]

    # ------------------------------------------------------------------ 주소 규칙
    def _paths_of(self, repo: str, file: str) -> set:
        if self._entry_paths is None:
            self._entry_paths = defaultdict(set)
            for e in self.g.registrations():
                at = e.get("file") or self.g.funcs[e["fid"]]["file"]
                self._entry_paths[(e["repo"], self.sv.near(e["repo"], at))].add(e["path"])
        return self._entry_paths[(repo, self.sv.near(repo, file))]

    def path_notes(self, fn: dict, e: dict, path: str, method: str, rules: list, inter: list, match, ant, known: list = ()) -> list:
        """이 주소에 걸려던 규칙이 비켜 가는 까닭. rules: 이 요청이 보는 차례대로 놓인 규칙, inter: [(포함, 제외, 근거)], known: 이 서비스의 규칙 전부"""
        repo, at, out = fn["repo"], e.get("file") or fn["file"], []
        fits = lambda r, p=path: any(match(x, p) for x in r.pats)
        n = next((i for i, r in enumerate(rules) if PR.hits(r, method) and fits(r)), None)
        win = rules[n] if n is not None else None
        have = strength(win) if win else 0

        def note(kind, r, text):
            out.append(_ev(kind, text, r.ev.get("file", ""), r.ev.get("line", 0), repo, r.ev.get("code", "")))
        # (1) 앞의 넓은 규칙에 가려진 더 센 규칙
        if win is not None:
            wide = min((_depth(p) for p in win.pats if match(p, path)), default=0)
            for r in rules[n + 1:]:
                if PR.hits(r, method) and fits(r) and strength(r) > have and (r.chain is None) == (win.chain is None) and (r.chain is None or r.chain.id == win.chain.id) and \
                        max(_depth(p) for p in r.pats if match(p, path)) > wide:
                    note("shadowed", r, f"더 센 규칙 '{says(r)}' 이 뒤에 있어 돌지 않는다 — 먼저 맞은 '{says(win)}' 하나만 쓴다")
                    break
        # (2) 메서드를 적은 규칙은 그 메서드에만 걸린다
        loose = method in ("ANY", "", "ALL", "*")
        for r in (rules if win is None else rules[:n]) if loose or have == 0 else ():
            if r.verbs and not PR.hits(r, method) and fits(r) and strength(r) > have and "roles=[] " not in r.ev.get("detail", ""):          # 빈 <auth-constraint/> 는 그 메서드(TRACE)를 아무도 못 쓰게 막은 것이지 로그인 관문이 아니다
                vs = "·".join(sorted(r.verbs)) if len(r.verbs) < 5 else "일부 메서드"
                note("method-limited", r, f"'{says(r)}' 은 {vs} 요청에만 걸린다 — " + ("이 기능은 다른 메서드로도 부를 수 있다" if loose else f"{method} 요청은 지나간다"))
                break
        # (3) 별표 하나는 한 단계만 덮는다
        if have == 0:
            for pats, ev in [(r.pats, r.ev) for r in rules if r.dec == "REQUIRED"] + [(i, ev) for i, _x, ev in inter]:
                p = next((p for p in pats if p.endswith("/*") and "*" not in p[:-2] and path.startswith(p[:-1]) and "/" in path[len(p) - 1:].strip("/")), None)
                if p and not any(match(q, path) for q in pats):
                    out.append(_ev("one-level", f"'{p}' 의 별표 하나는 한 단계만 덮는다 — {path} 는 그보다 깊어 이 검사를 지나지 않는다 ('{p[:-1]}**' 이어야 한다)", ev.get("file", ""), ev.get("line", 0), repo, ev.get("code", "")))
                    break
        if fn["lang"] not in ("java", "kotlin") or e.get("framework") not in ("spring", "webflux", "spring-xml"):
            return out[:3]
        # (0) 보안 체인마다 맡은 주소가 정해져 있고, 이 주소를 맡는 체인이 없다
        ch = {r.chain.id: r.chain for r in known if r.chain is not None}
        if ch and all(c.scope for c in ch.values()) and not any(match(p, path) for c in ch.values() for p in c.scope):
            r = next(r for r in known if r.chain is not None)
            note("no-chain", r, f"이 주소를 맡는 보안 체인이 없어 아무 검사도 돌지 않는다 — 체인이 맡은 주소는 {', '.join(sorted({p for c in ch.values() for p in c.scope}))[:90]} 뿐이다")
        # (4) 규칙의 주소에 context path 가 들어 있다
        ctx = self.g.context_path(repo, at)
        if ctx and not any(p.startswith(ctx + "/") for p in self._paths_of(repo, at)):
            for r in rules:
                q = next((p for p in r.pats if p.startswith(ctx + "/") and match(p[len(ctx):], path)), None)
                if q and strength(r) > have and PR.hits(r, method):
                    note("context-path", r, f"'{says(r)}' 은 맞는 일이 없다 — 규칙은 context path({ctx}) 를 뺀 주소({path})로 비교하는데 규칙에 {ctx} 가 들어 있다")
                    break
        # (5) 똑같은 글자만 막는 antMatchers + 끝에 / 를 붙여도 같은 기능으로 가는 Spring MVC 5
        if win is not None and have and win.ev.get("by") == "antMatchers" and not path.endswith("/") and "{" not in path and not self._no_slash(repo, at):
            if any(p == path for p in win.pats) and not any(ant(p).match(path + "/") for p in win.pats):
                nxt = next((r for r in rules if PR.hits(r, method) and any(ant(p).match(path + "/") for p in r.pats)), None)
                if (strength(nxt) if nxt else 0) < have:
                    note("trailing-slash", win, f"'{says(win)}' 은 {path} 하나만 막는다 — 끝에 / 를 붙인 {path}/ 는 같은 기능으로 가지만 " +
                         (f"'{says(nxt)}' 규칙을 쓴다" if nxt else "걸리는 규칙이 없다"))
        return out[:3]

    def _no_slash(self, repo: str, file: str) -> bool:
        """끝의 / 를 같은 주소로 보지 않게 해 두었는가"""
        k = ("slash", repo, self.sv.near(repo, file))
        if k not in self._ctx:
            self._ctx[k] = any("TrailingSlashMatch" in c["name"] and any("false" in a["text"] for a in c["args"]) for c in self.g.calls if self.g.funcs.get(c["caller"], {}).get("repo") == repo)
        return self._ctx[k]

    # ------------------------------------------------------------------ NestJS: 표시(@Roles)는 그것을 읽는 가드가 있어야 뜻이 있다
    def _nest_marks(self, repo: str) -> dict:
        """레포 → {decos: {표시 이름: 열쇠}, made: {표시 이름: (받는 것, 넣는 값)}, readers: [(가드 이름, 파일, 줄, 글, 메서드만 읽는가)]}"""
        if repo not in self._nest:
            g, decos, readers, made = self.g, {}, [], {}
            for f in sorted({x["file"] for x in g.funcs_in_repo(repo) if x["kind"] == "file" and x["file"].endswith(".ts")}):
                ls = g._file_lines(repo, f) or []
                t = "\n".join(ls)
                if "SetMetadata(" in t or "createDecorator" in t:
                    for l in ls:
                        m = re.match(r"export const (\w+) ?=", l.strip())
                        if m and "applyDecorators" not in t and ("SetMetadata(" in l or "createDecorator" in l or "=>" in l and "SetMetadata(" in t):
                            km = re.search(r"SetMetadata\(\s*([\w.'\"-]+)", l) or re.search(r"SetMetadata\(\s*([\w.'\"-]+)", t[t.find(l):t.find(l) + 300])
                            decos[m.group(1)] = (km.group(1) if km else m.group(1)).strip("'\"")
                            at = t.find(l)
                            head, call = t[at:at + 400].partition("=>")[0], t.find("SetMetadata(", at)
                            put = PR.split(t[call + 12:PR.close(t, call + 11)])[1:] if 0 <= call < at + 400 else []
                            made[m.group(1)] = (head[head.find("(") + 1:head.rfind(")")] if put else "", put[0] if put else "")
                if "getHandler()" in t and ("eflector" in t or "getMetadata" in t):
                    cm = re.search(r"class\s+(\w+)", t)
                    readers.append((cm.group(1) if cm else "", f, t.count("\n", 0, cm.start()) + 1 if cm else 1, t, "getClass()" not in t))
            self._nest[repo] = {"decos": decos, "made": made, "readers": readers}
        return self._nest[repo]

    def worn(self, repo: str, a: dict) -> tuple | None:
        """붙은 표시 하나 → (열쇠, 값). @Public() 은 참 · @Allow(Permission.ReadOrder) 는 적힌 것들"""
        info, args = self._nest_marks(repo), [str(x) for x in a.get("args") or []]
        if a["name"] == "SetMetadata" and len(args) > 1:
            return args[0].strip("'\""), _worth(args[1], args[1:])
        key = info["decos"].get(a["name"])
        if key is None:
            return None
        got, put = info["made"].get(a["name"]) or ("", "")
        name = got.split(":")[0].split("=")[0].strip()
        if name.startswith("...") and put == name[3:]:
            return key, Worn(Lit("".join(x.split()).strip("'\"`")) for x in args)
        return key, _worth(args[0] if args else "true", args) if not put or put == name else _worth(put, args)

    def nest_mark(self, fn: dict, a: dict, at: dict, guards: str) -> dict | None:
        """이 표시가 뜻이 없으면 그 까닭. at: 표시가 붙은 것(메서드나 클래스), guards: 이 요청에 붙은 가드 이름들(전역 + @UseGuards)"""
        info = self._nest_marks(fn["repo"])
        key = info["decos"].get(a["name"])
        if key is None:
            return None
        kw = {"want": _args(a), "dead": [at["repo"], at["file"], at["line"]]}
        rd = [r for r in info["readers"] if key in r[3] and self.sv.same(fn["repo"], r[1], fn["file"])]
        arg = _args(a)[:50]
        if not rd:
            return _ev("mark-unread", f"@{a['name']}({arg}) 는 표시일 뿐이고, 이 표시를 읽는 가드가 이 서비스에 없다", at["file"], a.get("line") or at["line"], fn["repo"], **kw)
        used = [r for r in rd if re.search(rf"\b{re.escape(r[0])}\b", guards)]
        if not used:
            return _ev("mark-unread", f"@{a['name']}({arg}) 를 읽는 가드 {rd[0][0]} 가 이 요청에 걸려 있지 않다 (@UseGuards 도 전역 등록도 없다)", rd[0][1], rd[0][2], fn["repo"], **kw)
        if at is not fn and all(r[4] for r in used):
            return _ev("mark-on-class", f"클래스에 붙인 @{a['name']}({arg}) 는 무시된다 — {used[0][0]} 는 메서드(getHandler)에 붙은 표시만 읽는다", used[0][1], used[0][2], fn["repo"], **kw)
        return None

    # ------------------------------------------------------------------ Next.js: layout 의 확인은 화면을 그릴 때만 돈다
    def next_layout(self, fn: dict, e: dict) -> dict | None:
        f = e.get("file") or fn["file"]
        d = f.rsplit("/", 1)[0] if "/" in f else ""
        while d and "app" in d.split("/"):
            for b in _NEXT_FILE:
                t = "\n".join(self.g._file_lines(fn["repo"], f"{d}/{b}") or [])
                m = t and re.search(r"\b(redirect|notFound|unauthorized|forbidden)\(", t)
                if m and (_LAYOUT_CHECK.search(t) or self.denies(t)):
                    return _ev("layout-only", f"{d}/{b} 의 로그인 확인은 화면을 그릴 때만 돈다 — route.ts 로 바로 오는 요청에는 걸리지 않는다", f"{d}/{b}", t.count("\n", 0, m.start()) + 1, fn["repo"])
            d = d.rsplit("/", 1)[0] if "/" in d else ""
        return None

    # ------------------------------------------------------------------ 옆에는 있는데 이 주소는 비켜 가는 것
    def detours(self, fid: str, method: str) -> list:
        """같은 서버의 다른 주소에는 인증이 있는데 이 주소는 그것을 비켜 간다: 더 긴 주소·정규식·앞선 규칙이 맡았거나, 대소문자만 바꾸면 다른 주소가 된다"""
        g, e, out = self.g, self.g.entries[fid], []
        for m in g.ways.get(fid, []):
            r, outer = m["route"], m.get("outer") or "/"
            if not r.get("srv") or _DEV_CONF.search(r["file"]):
                continue
            group = g._rivals[tuple(map(str, r["srv"]))]
            if not self._route_auth(r, outer, method)[0] and not r.get("ip"):
                for x in group:
                    if (x["path"], x.get("line")) == (r["path"], r.get("line")) or not GW.covers(x, outer):
                        continue
                    names, anon = self._route_auth(x, outer, method)
                    # 정규식 location 은 주소에 확장자가 적혀 있을 때만 (/reports/<day>.csv). 마지막 값이 자유로워 걸릴 수도 있는 것은 길 목록에만 둔다
                    if names and not anon and not _OPEN_PATH.search(r["path"]) and (r.get("match") not in ("~", "~*") or "." in outer.rsplit("/", 1)[-1]):
                        out.append(_ev("way-sibling", f"{outer} 는 {r['kind']} {r['path']} 가 맡는데 거기에는 인증이 없다 — 같은 서버의 {x['path']} 에는 {names[0]} 가 있지만 이 주소는 그쪽으로 가지 않는다",
                                       r["file"], r.get("line") or 0, r["repo"]))
                        break
            elif r["kind"] in ("nginx", "apache") and e["framework"] in ("express", "koa", "aspnet", "aspnet-minimal") and not self._case_strict(e["repo"]):
                for t, x in GW.other_case(r, group, outer):
                    if e["repo"] in g._route_target_repos(x) and not self._route_auth(x, t, method)[0] and not x.get("ip"):
                        out.append(_ev("way-case", f"{r['kind']} 의 {r['path']} 는 대소문자를 가리지만 앱({e['framework']})의 주소는 가리지 않는다 — {t} 로 부르면 제한이 없는 {x['path']} 를 지나 같은 기능으로 온다",
                                       r["file"], r.get("line") or 0, r["repo"]))
                        break
        return out[:2]

    def _case_strict(self, repo: str) -> bool:
        """앱이 주소의 대소문자를 가리도록 바꿔 두었는가"""
        if repo not in self._strict:
            self._strict[repo] = any(w in a.get("text", "") for w in ("case sensitive routing", "caseSensitive", "strict routing", "strict: true") for f in self.g.funcs_in_repo(repo)
                                     for c in self.g._calls_by_caller.get(f["id"], []) if c["name"] in ("set", "enable", "Router") for a in c["args"])
        return self._strict[repo]

    def mount_path(self, e: dict) -> dict | None:
        """app.use('/api', f): f 안의 req.path 는 /api 를 뗀 주소다. 거기에 '/api/…' 를 견주면 맞는 일이 없다"""
        g, repo = self.g, e["repo"]
        if repo not in self._mounted:
            got = []
            for f0 in g.funcs_in_repo(repo):
                for c in g._calls_by_caller.get(f0["id"], []) if f0["lang"] in ("javascript", "typescript") else ():
                    pre = c["args"][0]["text"].strip("'\"`") if c["name"] == "use" and len(c["args"]) > 1 and c["args"][0]["literal"] else ""
                    for a in c["args"][1:] if pre.startswith("/") and len(pre) > 1 else ():
                        nm = a["text"].split("(")[0].split(".")[-1].strip()
                        for fid in g.by_name.get((repo, nm), [])[:4] if nm.isidentifier() else ():
                            f = g.funcs[fid]
                            for n, l in enumerate(g._fn_src(f).split("\n"), f["line"]):
                                if "req.path" in l or "req.url" in l or "request.path" in l:
                                    got += [(pre, q, nm, f["file"], n) for q in FL._quoted(l) if q == pre or q.startswith(pre.rstrip("/") + "/")]
            self._mounted[repo] = got
        for pre, lit, nm, file, line in self._mounted[repo]:
            if e["path"].startswith(lit.rstrip("/*")):
                return _ev("mount-path", f"{nm} 은 req.path 를 '{lit}' 와 견주는데 {pre} 아래에 붙어 있어 req.path 에는 {pre} 가 빠져 있다 — 이 검사는 맞는 일이 없다", file, line, repo)
        return None

    def _door(self, fid: str) -> str:
        """이 기능을 부를 때 웹 서버가 여는 파일: 주소가 곧 파일이면 그 파일이고, 프레임워크의 기능이면 맨 앞의 index.php 다"""
        fn = self.g.funcs[fid]
        if (self.g.entries.get(fid) or {}).get("framework") == "php-file":
            return fn["file"]
        have, segs = self.g.repo_files.get(fn["repo"], {}), fn["file"].split("/")[:-1]
        return next((p for i in range(len(segs) + 1) for w in ("", "public/", "web/", "webroot/", "www/", "html/", "htdocs/") if (p := "".join(s + "/" for s in segs[:i]) + w + "index.php") in have), "")

    def htaccess(self, fid: str) -> tuple:
        """이 기능에 걸린 .htaccess → (읽히는가, 근거). nginx 는 .htaccess 를 읽지 않는다"""
        g, fn = self.g, self.g.funcs[fid]
        hs = g.xconf.get(fn["repo"], {}).get("htaccess") or []
        at = self._door(fid) if hs else ""
        h = next((x for x in sorted(hs, key=lambda x: (-len(x["dir"]), x["only"] is None)) if x["only"] in (None, at.rpartition("/")[2]) and (not x["dir"] or at.startswith(x["dir"] + "/"))), None) if at else None
        if not h or h["open"]:
            return None, None
        group = fn["repo"].rpartition("/")[0]
        servers = {k: f"{r}/{f}" for r, xc in g.xconf.items() if r == fn["repo"] or r.rpartition("/")[0] == group for k, f in xc.get("web_server") or [] if not _DEV_CONF.search(f)}
        if "nginx" in servers and "apache" not in servers:
            return False, _ev("htaccess-ignored", f"{h['file']} 의 '{h['text']}' 는 돌지 않는다 — 이 앱은 nginx({servers['nginx']}) 뒤에서 도는데 nginx 는 .htaccess 를 읽지 않는다", h["file"], h["line"], fn["repo"])
        return True, _ev("htaccess", f"{h['file']}: {h['text']} (Apache 가 읽는다)", h["file"], h["line"], fn["repo"])

    def prepended(self, fid: str) -> dict | None:
        """php.ini 의 auto_prepend_file: 모든 PHP 파일보다 먼저 도는 공통 파일에 로그인 확인이 있는가"""
        g, fn = self.g, self.g.funcs[fid]
        for x in g.xconf.get(fn["repo"], {}).get("php_prepend") or []:
            if x["dir"] and not fn["file"].startswith(x["dir"] + "/"):
                continue
            tail = x["to"].split("/")
            same = [f for r, f in g.file_scope if r == fn["repo"] and f.rsplit("/", 1)[-1] == tail[-1] and f != fn["file"]]
            top = max(same, key=lambda f: sum(a == b for a, b in zip(reversed(f.split("/")), reversed(tail))), default=None)
            got = self.det._body_guard(g.funcs[g.file_scope[(fn["repo"], top)]]) if top else None
            if got:
                return {**got, "detail": f"모든 PHP 파일보다 먼저 도는 {top} (auto_prepend_file, {x['file']}:{x['line']}) — {got['detail']}"}
        return None

    def direct(self, fid: str, ways: list) -> dict | None:
        """프록시에서만 막는데, 배포 설정이 앱의 포트를 바깥에 바로 열어 두었는가"""
        g, repo = self.g, self.g.funcs[fid]["repo"]
        for m in g.ways.get(fid, []):
            r = m["route"]
            if r["kind"].startswith("k8s-service") and not r.get("ip") and not _DEV_CONF.search(r["file"]):
                return _ev("way-direct", f"로그인은 {ways[0][0]} 에서만 확인하는데 이 서비스는 {r['kind'][12:]} 로 포트({r.get('listen') or '-'})를 바로 열어 두었다 — 그쪽으로 부르면 확인을 거치지 않는다", r["file"], r.get("line") or 0, r["repo"])
        for d in g.deploy_env:
            if d.get("ports") and any((d["repo"], d["file"].rpartition("/")[0]) == (w[3]["repo"], w[3]["file"].rpartition("/")[0]) for w in ways) and not _DEV_CONF.search(d["file"]) and \
                    any(x == repo and (not at or self.g.entries[fid]["file"].startswith(at + "/")) for x, at in g._compose().get((d["repo"], d["workload"]), ())):
                return _ev("way-direct", f"로그인은 {ways[0][0]} 에서만 확인하는데 compose 의 {d['workload']} 가 포트({', '.join(d['ports'])})를 바로 열어 두었다 — 그 포트로 부르면 확인을 거치지 않는다", d["file"], 0, d["repo"])
        return None

    def object_check(self, fn: dict, chain: list, pc: str) -> dict | None:
        """DRF: has_object_permission 만 있는 권한 클래스는 뷰가 get_object() 나 check_object_permissions() 를 부를 때만 돈다"""
        g = self.g
        for nm in re.findall(r"[A-Za-z_]\w*", pc):
            ms = {g.funcs[m]["name"] for c in g.classes.get((fn["repo"], nm), []) for m in c["methods"] if m in g.funcs}
            own = [g._fn_src(g.funcs[m]) for c in chain for m in c["methods"] if m in g.funcs and g.funcs[m]["name"] == "get_object"]
            asks = all("check_object_permissions(" in s or "super()" in s for s in own)
            if "has_object_permission" not in ms or "has_permission" in ms or fn["name"] == "<기본 동작>" and asks:
                continue
            src = g._fn_src(fn)
            if not asks and "check_object_permissions(" not in src and "request.user" not in src and (fn["name"] == "<기본 동작>" or any(f"{w}.{n}(" in src for w in ("self", "super()") for n in ("get_object", *g._DRF_ACTS))):
                return _ev("object-check", f"{nm}.has_object_permission 은 이 요청에서 불리지 않는다 — get_object() 를 새로 적으면서 self.check_object_permissions() 를 빠뜨렸다", fn["file"], fn["line"], fn["repo"])
            if fn["name"] == "<기본 동작>":
                continue
            if "check_object_permissions(" in src or "request.user" in src or ".get_object(" in src and asks:
                return None
            if ".get_object(" in src or "get_object_or_404(" in src or ".objects." in src:
                return _ev("object-check", f"{nm}.has_object_permission 은 이 요청에서 불리지 않는다 — 뷰가 self.check_object_permissions() 를 거치지 않고 대상을 직접 찾는다", fn["file"], fn["line"], fn["repo"])
        return None

    # ------------------------------------------------------------------ 적어 둘 만한 것만
    @staticmethod
    def roles(text: str) -> set:
        """표시·규칙에 적힌 역할 이름들 (ROLE_ 앞말은 뗀다)"""
        return {w.upper().removeprefix("ROLE_") for w in re.findall(r"\w{3,}", text or "")} - _NOT_ROLE

    def useful(self, notes: list, r: dict) -> list:
        """다른 검사가 같은 일을 하고 있으면 돌지 않는 검사는 문제가 아니다"""
        out, seen, d = [], set(), r.get("decisive") or {}
        have = self.roles(d.get("detail", "")) if d.get("role") else set()
        for x in notes:
            if x["kind"] in ("never-stops", "not-registered", "auth-not-permission", "left-out") and r["status"] in ("REQUIRED", "LIKELY"):
                continue
            if x["kind"] in ("method-security-off", "self-invocation", "mark-unread", "mark-on-class"):
                want = self.roles(x.get("want"))
                if r["status"] == "REQUIRED" and (not want or want & have):
                    continue
            if x["detail"] not in seen:
                seen.add(x["detail"])
                out.append(x)
        return out[:4]

    # ------------------------------------------------------------------ 바깥 길마다 인증이 있는가
    def ways(self, fid: str, method: str) -> list:
        """이 기능까지 오는 길 [(설명, 인증, 그냥 지나가는 까닭, 근거)]. 시험·개발용 설정은 다른 설정이 있으면 보지 않는다"""
        ms = [m for m in self.g.ways.get(fid, []) if not m["route"]["kind"].startswith("k8s-service")]
        ms = [m for m in ms if not _DEV_CONF.search(m["route"]["file"])] or ms
        out = []
        for m in ms:
            w = self._way(m["route"], m.get("outer") or "/", method, 0)
            if w:
                out.append(w)
        return out

    def mesh(self, fid: str, method: str) -> tuple:
        """서비스 앞의 메시 정책(Istio)이 이 요청에 로그인을 요구하는가 → (상태, 근거). 여러 방식을 받으면 부르는 쪽이 골라 보내므로 하나라도 열려 있으면 열린 것이다"""
        got = [self._mesh_of(fid, v) for v in method.split(",")]
        return next((x for x in got if x[0] != "REQUIRED"), got[0])

    def _mesh_of(self, fid: str, method: str) -> tuple:
        g, fn, e = self.g, self.g.funcs[fid], self.g.entries[fid]
        if self._mesh is None:
            self._mesh = [{**p, "repo": r, "at": f"{r}/{p['file']}"} for r, xc in g.xconf.items() for p in xc.get("mesh") or []]
        if not self._mesh:
            return "", None
        names = {a.lower() for a in g.aliases.get(fn["repo"], ())} | {fn["repo"].rsplit("/", 1)[-1].lower()}
        here = next((f"{m['route']['repo']}/{m['route']['file']}".rpartition("/")[0] for m in g.ways.get(fid, []) if m["route"]["kind"].startswith(("istio", "k8s"))), "")
        st, p, why = mesh.judge(self._mesh, names, here, method, e["path"])
        ms = [m for m in g.ways.get(fid, []) if not m["route"]["kind"].startswith("k8s-service")]
        if st != "REQUIRED" and ms and all(m["route"]["kind"] == "istio-virtualservice" for m in ms):        # 모든 길이 지나는 메시 게이트웨이에서 막는가
            front = [mesh.judge(self._mesh, mesh.GATEWAY, None, method, m.get("outer") or "/") for m in ms]
            if all(x[0] == "REQUIRED" for x in front):
                st, p, why = front[0]
        return st, _ev("mesh", why, p["file"], p["line"], p["repo"]) if p else None

    # ------------------------------------------------------------------ 앱이 믿는 신원 헤더를 프록시가 덮어쓰는가
    def _who_headers(self, fid: str) -> list:
        """이 기능이 부르는 코드(또는 같은 서비스의 미들웨어)가 신원으로 읽는 요청 헤더 [(이름, 파일, 줄)]"""
        g, repo, at = self.g, self.g.funcs[fid]["repo"], self.g.funcs[fid]["file"]
        if repo not in self._who:
            got = defaultdict(list)
            for fn in g.funcs_in_repo(repo):
                if fn["kind"] in ("file", "mybatis", "procedure") and fn["lang"] != "php" or fn["file"].endswith((".sql", ".xml")):
                    continue
                calls = g._calls_by_caller.get(fn["id"], [])
                src = g._fn_src(fn)
                if "eader" not in src and "HTTP_" not in src and not fn.get("param_annos"):
                    continue
                for no, code, name, lit in FL._header_reads(fn, calls, list(enumerate(src.split("\n"), fn["line"]))):
                    if (code or "").startswith("@RequestHeader "):       # @RequestHeader("X-Member-Id") long memberId: 헤더 이름은 괄호 안의 것이다
                        mark = src.split(" " + name)[0].rpartition("Header(")[2].replace(" ", "")
                        if mark[:1] == '"' or "name=" in mark or "value=" in mark.lower().replace("defaultvalue=", ""):
                            continue
                    name = name[5:].replace("_", "-") if name.upper().startswith("HTTP_") else name
                    if lit and FL._header_kind(name, lit) == FL.HDR_ID and words_of(name) & _WHO:
                        got[fn["id"]].append((name, fn["file"], no or fn["line"]))
            self._who[repo] = got
        reads = self._who[repo]
        if not reads:
            return []
        seen, todo = {fid}, [(fid, 0)]
        while todo and len(seen) < 120:
            cur, d = todo.pop(0)
            for x in g.fwd.get(cur, []) if d < 4 else ():
                if x["type"] == "call" and x.get("confidence") != "low" and x["dst"] not in seen:
                    seen.add(x["dst"])
                    todo.append((x["dst"], d + 1))
        hook = [f for f in reads if g.funcs[f]["name"] in HOOKS or "<callback:use>" in g.funcs[f]["name"]]
        return list(dict.fromkeys(x for f in [*sorted(seen), *hook] if f in reads and self.sv.same(repo, g.funcs[f]["file"], at) for x in reads[f]))

    def _gw_headers(self, repo: str) -> dict:
        """게이트웨이(Spring Cloud Gateway)의 필터 코드가 다루는 요청 헤더: 소문자 이름 → (늘 지우거나 덮어쓰는가, 파일, 줄, 필터 이름)"""
        if repo not in self._gwh:
            got, g = {}, self.g
            for c in {id(c): c for (r, _n), lst in g.classes.items() if r == repo for c in lst}.values():
                if not re.search(r"\b(GlobalFilter|WebFilter|AbstractGatewayFilterFactory|GatewayFilter|GatewayFilterFactory)\b", " ".join(map(str, c.get("bases") or []))):
                    continue
                names = {m[0]: m[1] for l in g._file_lines(repo, c["file"]) or [] for m in re.findall(r"String (\w+) ?= ?\"([\w-]+)\"", l)}
                for m in c["methods"]:
                    deep = []                                # 열린 묶음마다: 조건이 붙었는가
                    for n, l in enumerate(g._fn_src(g.funcs[m]).split("\n"), g.funcs[m]["line"]):
                        w = l.strip()
                        if w.startswith("}") and deep:
                            deep.pop()
                            w = w[1:].strip()
                        for op in (".remove(", ".set(", ".header(", ".add("):
                            for part in w.split(op)[1:]:
                                a = part.split(",")[0].split(")")[0].strip()
                                h = names.get(a.split(".")[-1]) or (a.strip('"') if a[:1] == '"' else "")
                                if h:
                                    sure = not any(deep) and op != ".add("
                                    old = got.get(h.lower())
                                    got[h.lower()] = (sure or bool(old and old[0]), c["file"], old[2] if old else n, c["name"])
                        k = w.count("{") - w.count("}")
                        deep += [w.startswith(("if ", "if(", "else", "catch", "switch", "for", "while", "try"))] * k if k > 0 else []
                        del deep[len(deep) + min(k, 0):]
            self._gwh[repo] = got
        return self._gwh[repo]

    def header_notes(self, fid: str) -> list:
        """앱이 신원으로 쓰는 헤더를 이 길의 프록시가 덮어쓰지 않으면, 부르는 사람이 적어 보낸 값이 그대로 들어간다"""
        g, repo, out = self.g, self.g.funcs[fid]["repo"], []
        rs = [m["route"] for m in g.ways.get(fid, []) if m["route"].get("headers") is not None]
        rs = [r for r in rs if not _DEV_CONF.search(r["file"])] or rs
        full = [{h for h, v in r["headers"].items() if "$http_" not in str(v)} | ({h for h, x in self._gw_headers(r["repo"]).items() if x[0]} if r["kind"] == "spring-cloud-gateway" else set()) for r in rs]
        if full and (keep := set.intersection(*full)):       # 어느 길로 와도 앞단이 새로 채우거나 지우는 헤더
            g.entries[fid]["filled"] = sorted(h.lower() for h in keep)
        for name, file, line in self._who_headers(fid) if rs else ():
            keeps = lambda r: name.lower() in (r.get("headers") or {}) and "$http_" not in str(r["headers"][name.lower()])      # $http_x_user 는 받은 값을 그대로 넘기는 것
            bad = next((r for r in rs if not keeps(r)), None)
            good = next((r for r in g._routes_by_target.get(repo, []) if keeps(r)), None) or \
                bad and next((r for rs2 in g._routes_by_target.values() for r in rs2 if r["file"] == bad["file"] and r["repo"] == bad["repo"] and r.get("headers") is not None and keeps(r)), None)        # 같은 앞단의 다른 길
            code = self._gw_headers(bad["repo"]) if bad and bad["kind"] == "spring-cloud-gateway" else {}
            mine = code.get(name.lower())
            if mine and mine[0]:
                continue
            if mine or code and any(x[0] for x in code.values()) and not good:       # 필터가 신원 헤더를 다루는데 이것은 조건이 맞을 때만 채우거나 아예 다루지 않는다
                out.append(_ev("way-header", f"앱은 {name} 헤더를 신원으로 쓰는데 게이트웨이의 {next(iter(code.values()))[3]} 는 " + ("조건이 맞을 때만(토큰이 있을 때만) 이 헤더를 채우고 아닐 때 지우지 않는다" if mine else "이 헤더를 지우지 않는다")
                               + " — 부르는 사람이 적어 보낸 값이 그대로 들어간다", (mine or next(iter(code.values())))[1], (mine or next(iter(code.values())))[2], bad["repo"], f"{file}:{line}"))
            elif bad and (good or bad["kind"] == "nginx"):
                out.append(_ev("way-header", f"앱은 {name} 헤더를 신원으로 쓰는데 {bad['kind']} {bad['path']} 로 오는 요청에서는 프록시가 이 헤더를 덮어쓰지 않는다 — 부르는 사람이 적어 보낸 값이 그대로 들어간다"
                               + (f" (다른 길 {good['path']} 에서는 덮어쓴다)" if good else ""), bad["file"], bad.get("line") or 0, bad["repo"], f"{file}:{line}"))
        return out[:2]

    def _way(self, r: dict, outer: str, method: str, depth: int):
        names, anon = self._route_auth(r, outer, method)
        ev = _ev("gateway", "", r["file"], r.get("line") or 0, r["repo"], f"{r['path']} → {r['target']}")
        what = f"{r['kind']} {r['path']}" + (" (서비스 등록소의 이름으로 저절로 생긴 길: discovery locator)" if r.get("discovery") else "")
        if names and not anon:
            return what, ", ".join(names), "", {**ev, "detail": f"{what} 인증: {', '.join(names)[:120]}"}
        if not names and r.get("ip"):
            return None                                      # 정해 둔 IP 만 들어오는 길
        if depth < 2 and r["kind"] in ("spring-cloud-gateway", "zuul", "kong"):       # 게이트웨이 앞에 프록시가 한 겹 더 있으면 거기서 막을 수 있다
            front = [w for m in self.g.front_routes(r["repo"], outer, method) if (w := self._way(m[0], m[1], method, depth + 1))]
            if front and all(w[1] and not w[2] for w in front):
                return front[0]
        return what, ", ".join(names), anon or "", {**ev, "detail": f"{what} — {anon}" if anon else f"{what} 에는 인증이 없다"}

    def _route_auth(self, r: dict, outer: str, method: str) -> tuple:
        if "auth" in r:
            return r["auth"], r.get("anon") or ""
        names = [x.strip().split("=")[0] for x in re.split(r"[;,]", r.get("filters") or "") if x.strip()]
        hit = [n for n in names if n.lower() in self.det.GW_AUTH or S.auth_like(n)]
        if r["kind"] not in ("spring-cloud-gateway", "zuul"):
            return hit, ""
        repo, file = r["repo"], r["file"]
        hit += [n for n in names if n not in hit and self._factory(repo, file, n)]
        if hit:
            return hit, ""
        # 게이트웨이 자신의 보안 설정과 전역 필터
        rules = PR.pick(self.det.mine("path_rules", repo, self.java_near(repo, file), lambda x: x.ev), lambda ps: any(self.det.path_match(p, outer) for p in ps))
        for x in rules:
            if PR.hits(x, method) and any(self.det.path_match(p, outer) for p in x.pats):
                return ([says(x)], "") if x.dec == "REQUIRED" else ([], "")
        gf = self._global_filters(repo, file)
        return ([gf["detail"]], "") if gf else ([], "")

    def java_near(self, repo: str, file: str) -> str:
        """설정 파일(application.yml)과 같은 서비스의 자바 파일 이름 (언어가 달라 규칙이 걸러지지 않게)"""
        mod = self.sv.near(repo, file)
        return next((f["file"] for f in self.g.funcs_in_repo(repo) if f["file"].endswith((".java", ".kt")) and self.sv.near(repo, f["file"]) == mod), file)

    def _factory(self, repo: str, file: str, name: str) -> bool:
        at = self.java_near(repo, file)
        return any(self.gate(repo, at, name + suf) for suf in ("GatewayFilterFactory", "FilterFactory", "Filter", ""))

    def _global_filters(self, repo: str, file: str) -> dict | None:
        """모든 라우트에 걸리는 GlobalFilter(또는 Zuul 의 pre 필터) 가운데 막는 것"""
        at = self.java_near(repo, file)
        for (r, name), lst in self.g.classes.items():
            if r == repo and any(re.search(r"\b(GlobalFilter|ZuulFilter|WebFilter)\b", " ".join(map(str, c.get("bases") or []))) and self.sv.same(repo, c["file"], at) for c in lst):
                got = self.gate(repo, at, name)
                if got:
                    return {**got, "detail": f"전역 필터 {name}"}
        return None
