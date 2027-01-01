"""로직 취약 후보 추출 (인증/인가, 필드 추가 요청, 상태/단계 우회).

방침: '판정'이 아니라 **놓치지 않는 후보 수집 + 근거 정리**.
  - 모든 진입점에 대해 인가 검토 패킷(AUTHZ)을 만든다. 우선순위로 정렬할 뿐 버리지 않는다.
  - 코드가 하는 일: 인증/인가 근거, 외부 입력 지점, 로그인 사용자 사용 여부, 도달하는 데이터 접근,
    세션/상태 값, 같은 기능을 하는 다른 진입점과의 차이를 사실 그대로 모은다.
  - 최종 판단(실제로 남의 데이터에 접근되는지 등)은 AI/사람이 이 근거를 따라가며 한다.
"""
from __future__ import annotations

import hashlib
import json
import collections
import re
from collections import defaultdict, deque
from pathlib import Path

from ..common import CHANGING, FAULTS, main_verb, read_source, spared, trial
from . import anyteam, sinks as S
from .actions import Actions
from .abuse import code_only, words_of as _words_of
from .benign import not_state_change
from .bound import bound_of
from .callnos import CallNos
from .claims import Claims, told
from .conds import picks_of
from .consts import Names
from .graph import in_process
from .blanks import Blanks
from .early import early
from .oneof import oneof
from .handed import Handed
from .stash import Stash
from .fronts import Fronts, path_args
from .parcels import Parcels
from .passes import _LIGHT, _LIGHT_ON, STOPS
from .refs import Refs
from .samedata import compare
from .whose import BESIDE, NAMED, SOME, USED, Row, View
from .sqlkeys import listless
from .keys import _name as _bare, _split as _cut, _unsaved, _words as _name_words, attached, coins, Keys, keylike, kind, near
from .livewire import FRAME as LIVE, live_of
from .proofs import proofs_of
from .places import given, OWN
from .reqread import asked, boxed, chains, closing, family, fields, has, mask, named, pulled, shed, shut, uncast, wire_header
from .words import fold, may

# ----------------------------------------------------------------------------- 패턴
ROLE_RE = re.compile(
    r"(?i)(hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|hasPermission|@Secured|@RolesAllowed|@PreAuthorize|"
    r"\brequire_?(admin|staff|superuser|manager|owner|roles?|permissions?)\w*|\bensure_?(admin|staff|role)\w*|"
    r"\b(verify|check|is|only|must_?be)_?(admin|staff|superuser|manager)\w*\b|\badmin_?(only|required|guard|middleware)\b|"
    r"is_granted\(|['\"\s,](can|role|permission|ability|abilities|scope|scopes):[\w.|,-]+|"
    r"@Authorize\([^)]*\b(Roles|Policy)\s*=|\bRequireRole\(|\bIsInRole\(|\bAuthorizeAsync\(|"
    r"@PostAuthorize|\bisAdmin\b|\bis_admin\b|isGranted|checkPermission|check_permission|checkRole|check_role|"
    r"requireRole|require_role|requiresRole|requiresPermission|RequiresRoles|RequiresPermissions|Gate::|->can\(|"
    r"->authorize\(|abort_unless|abort_if|permission_required|user_passes_test|staff_member_required|IsAdminUser|"
    r"\bis_staff\b|\bis_superuser\b|ROLE_[A-Z_]+|@Roles\(|RolesGuard|PermissionsGuard|PermissionGuard|"
    r"accessControl|hasAccess|checkAccess|check_access|isOwner|is_owner|checkOwner|verifyOwner|assertOwner|"
    r"ownerCheck|authorizeRequest|\bpolicy\(|(?:check|enforce|verify|assert|require)_?policy\(|Policy::|@Permission\b|@CheckPermission|@AdminOnly|adminOnly|admin_required|"
    r"check\w*Permissions?\b|check\w*Access\b|\w+_permission\.require|\w+Permission\.require|PermissionMixin|"
    r"PermissionRequiredMixin|UserPassesTestMixin|has_\w*perm\w*\(|user_can_\w+\(|\bcan_\w+\(|isPermitted|is_permitted|"
    r"(?<!d)is_?allowed|access_ensure_\w+|access_has_\w+|denyAccessUnlessGranted|@IsGranted|@Security\(|"
    r"authorizeResource|->authorizeForUser|Gate::(allows|denies|authorize)|checkAnyPermission|checkAllPermissions|"
    r"assertCan\w*|ensureCan\w*|ensure_\w*(access|perm|owner)\w*|require_\w*(perm|role|admin|owner)\w*|"
    r"permissionService\.|PermissionUtils\.|permissionValidator|shouldHide\w*ToCurrentUser|checkUserAccess|"
    r"IsSuperUser|IsAdmin\b|IsOwner\w*|HasPermission|DjangoModelPermissions|DjangoObjectPermissions|"
    # PHP CMS 의 권한 확인: WordPress · Joomla · Moodle · Drupal 7 · phpBB (PHP 권고의 큰 비중이 플러그인의 이 확인 누락이다)
    r"current_user_can\(|\buser_can\(|is_super_admin\(|->authorise\(|require_capability\(|has_capability\(|"
    r"\buser_access\(|->acl_get\(|require_admin\(|require_login\(|permission_callback)")
_JUST_IN = ("isAuthenticated()", "isFullyAuthenticated()", "isRememberMe()", "permitAll()", "permitAll", "isAnonymous()", "IS_AUTHENTICATED_FULLY", "IS_AUTHENTICATED_REMEMBERED", "IS_AUTHENTICATED_ANONYMOUSLY",
            "IS_AUTHENTICATED", "IS_REMEMBERED", "PUBLIC_ACCESS")
_GRANTS = ("@PreAuthorize(", "@Secured(", "@IsGranted(", "denyAccessUnlessGranted(", "isGranted(")
_SMALL = ("get", "is", "has", "to", "as", "format", "parse", "sub", "char", "round", "floor", "ceil", "abs", "min", "max", "rand", "now", "today", "of", "append", "push", "add", "put", "set", "map", "filter", "reduce", "sort",
          "reverse", "key", "value", "entries", "foreach", "next", "iterator", "stream", "collect", "match", "test", "array", "count", "str", "preg", "mb_", "in_array", "implode", "explode", "sprintf", "number", "pad", "slice",
          "splice", "clone", "json", "normalize", "escape", "encode", "decode", "uc", "lc", "merge", "uniq", "zip", "range", "int", "float", "bool", "list", "dict", "tuple", "compare", "plus", "minus", "before", "after", "nameof")
_STORES = ("repo", "dao", "mapper", "service", "client", "db", "store", "manager", "template", "gateway", "conn", "sql", "entity", "api", "http", "queue", "kafka", "redis", "mongo", "session", "statement", "cursor", "orm", "pdo")
_OPEN_PAGES = frozenset(("contact", "contact-us", "contactus", "about", "faq", "home", "index", "terms", "privacy", "landing", "help", "logout"))
_ONLY_ADMIN = frozenset(("admin", "administrator", "isadmin", "superuser", "superadmin", "staff", "isstaff", "operator", "backoffice"))
_BY_PATH = frozenset(("django", "drf", "flask", "tornado"))
_ROLES = frozenset(("role", "roles", "permission", "permissions", "privilege", "privileges", "authority", "authorities"))
_MEETS = ("==", "!=", ".includes(", ".contains(", "contains(", "in_array(", ".indexof(", ".has(", ".equals(", " in ", " range ", " of ")
_ANYBODY = frozenset(("user", "member", "customer", "guest", "buyer", "subscriber", "client"))          # 보통 회원의 역할
_INNER = frozenset(("EVENT", "MQ", "GRPC", "RPC", "CRON", "CLI", "TASK", "JOB"))          # 다른 서버나 우리 쪽이 부르는 기능
_PLACES = {"path": "주소의 ", "query": "쿼리의 ", "body": "본문의 ", "form": "본문의 ", "query/form": "보낸 값의 "}
_PLACE = frozenset(("path", "route", "url", "uri", "controller", "module", "prefix", "area", "page", "segment", "segments", "namespace", "folder", "host", "domain"))          # 누구인지가 아니라 어디인지를 묻는 말
_DQ_VERBS = ("find", "get", "delete", "exists", "count", "read", "query", "remove", "stream")
_DQ_OWNER = ("Owner", "User", "CreatedBy", "Creator", "Author", "Account", "Tenant", "Member", "Customer", "Principal")


_SQL_OWNER_COLS = ("user_id", "owner_id", "author_id", "created_by", "account_id", "customer_id", "member_id", "tenant_id", "org_id",
                   "userid", "ownerid")


def _sql_owner_scope(st: str, pvars: set) -> bool:
    """문자열 안의 '소유자열 = ?' 조건 + 같은 문장에 로그인 사용자 값(또는 그 지역 변수). 정규식 없이 본다."""
    low = st.lower()
    if '"' not in st and "'" not in st and "`" not in st:
        return False
    low = listless(low)                                      # select n.*, exists (select 1 from likes where user_id = ?) as liked: 보여 줄 값이다
    low = low[low.find(" where ", low.find(" set ")) if " set " in low and " where " in low else 0:]          # update … set owner_id = ? where id = ?: 저장할 값이다
    hit = False
    for col in _SQL_OWNER_COLS:
        i = low.find(col)
        while i != -1 and not hit:
            rest = low[i + len(col):].lstrip(" `\"'")
            before = low[i - 1] if i else " "
            if rest[:1] == "=" and rest[1:2] != "=" and not (before.isalnum() or before == "_"):
                hit = True
            i = low.find(col, i + 1)
        if hit:
            break
    if not hit:
        return False
    if principal_at(st):
        return True
    if not pvars:
        return False
    word, words = "", set()
    for ch in st:
        if ch.isalnum() or ch == "_":
            word += ch
        else:
            if word:
                words.add(word)
            word = ""
    if word:
        words.add(word)
    return bool(words & pvars)


# 기록만 남기는 줄: 누구인지 적어 두는 것은 확인이 아니다
_LOGS = ("log.", "logger.", "logging.", "_logger.", "_log.", "console.", "print(", "println(", "printf(", "system.out.", "system.err.", "fmt.print", "slog.", "self.logger.", "self.log.", "this.logger.", "this.log.",
         "app.logger.", "current_app.logger.", "rails.logger.", "logger::", "log::", "\\log::", "error_log(", "debug.write", "syslog(")


def _declared(ls: list, name: str) -> tuple | None:
    """함수의 이름과 여는 괄호가 있는 자리 → (몇째 줄, 그 줄의 자리). 위에 붙은 표시(@GetMapping("/x/{id}") · [HttpGet("x")] · #[Route("/x")])는 건너뛴다"""
    k, c = 0, 0
    while k < len(ls):
        l = ls[k]
        i = c + len(l[c:]) - len(l[c:].lstrip())
        if i >= len(l) or l.startswith(("//", "/*", "*"), i):
            k, c = k + 1, 0
            continue
        if l[i] == "@":
            i += 1
            while i < len(l) and (l[i].isalnum() or l[i] in "_.:"):
                i += 1
            if l[i:i + 1] != "(":
                c = i
                continue
        elif l.startswith("#[", i):
            i += 1
        elif l[i] != "[":
            break
        end = shut(ls[k:], i)
        if end is None:
            return None
        k, c = k + end[0], end[1] + 1
    for q in range(k, min(k + 3, len(ls))):
        i = ls[q].find(name + "(", c if q == k else 0)
        if i >= 0:
            return q, i
    return None


def _dep_text(fn: dict) -> str:
    """FastAPI 가 채워 주는 인자를 적은 글: me: User = Depends(get_me) · me: Annotated[User, Depends(get_me)]"""
    return " ".join(s for v in [*(fn.get("param_defaults") or {}).values(), *(fn.get("param_types") or {}).values()] if "Depends(" in (s := str(v)) or "Security(" in s) if fn.get("lang") == "python" else ""


def _derived_owner_query(st: str) -> bool:
    """findByIdAndOwner(…) 처럼 이름의 By 뒤에 소유자 열이 있고 인자가 둘 이상인 호출 (정규식 없이 — 긴 이름에서도 선형)"""
    p = st.find("(")
    while p != -1:
        b = p
        while b > 0 and (st[b - 1].isalnum() or st[b - 1] == "_") and st[b - 1].isascii():
            b -= 1
        name = st[b:p]
        by = name.find("By")
        if by > 0 and name.startswith(_DQ_VERBS) and any(w in name[by + 2:] for w in _DQ_OWNER) and "," in st[p:]:
            return True
        p = st.find("(", p + 1)
    return False


PRINCIPAL_RE = re.compile(
    r"(?i)(@AuthenticationPrincipal|@CurrentUser|@LoginUser|@AuthUser|\bPrincipal\b|\bAuthentication\b|"
    # Go(gin/echo/net-http 컨텍스트), C#(ClaimsPrincipal), Ruby(Devise/세션)
    r"\b(c|ctx|context)\.(Get|MustGet|GetInt|GetInt64|GetUint|GetString)\(\s*\"(user\w*|uid|account\w*|claims|sub|subject|"
    r"current\w*)\"|\.Context\(\)\.Value\(|\bctx\.Value\(|\bUser\.(Identity|FindFirst\w*|Claims|IsInRole)\b|"
    r"\bGetUserId\(|\bUserManager\.GetUser\w*\(|ClaimTypes\.NameIdentifier|\bsession\[:user_id\]|\bcurrent_account\b|"
    r"SecurityContextHolder|getRemoteUser|getUserPrincipal|currentUser|current_user|loginUser|login_user|"
    r"sessionUser|getLoginUser|getCurrentUser|get_current_user|req\.user\b|request\.user\b|ctx\.state\.user|"
    r"res\.locals\.user|Auth::(id|user)|auth\(\)->(id|user)|\$request->user\(\)|\brequest\(\)->user\(\)|\b(auth\(\)->|Auth::)guard\([^()]{0,40}\)->(id|user)\b|"
    r"\bauth\(['\"]\w{1,40}['\"]\)->(id|user)\b|(?-i:\bCurrent)\.(user|account|member|person|company|organization|tenant|session)\b|"          # auth('api')->user() · 레일스의 Current.user
    r"\$_SESSION\[['\"]?(user|member|login|uid|mem|admin|account)|session\[['\"](user|uid|member|login|account)|"
    r"\bg\.user\b|getSession\(\)\.getAttribute\(\s*\"(user|login|member|uid|account)|"
    r"\$this->getUser\(\)|\$this->Auth->user|getAuthenticatedUser|get_authenticated_user|request\.auth\b|"
    r"\bpolicy_scope\b|\bcurrent_ability\b|\bauthorized_scope\(|"
    r"get_jwt_identity|\buser\.identity\b|req\.session\.(user|uid|userId)|session\(\s*['\"](user|uid|user_id)|"
    r"currentUserId|current_user_id|getUserId\(\)|\$this->session->userdata\(\s*['\"](user|uid|id)|"
    r"\$this->user\b|@CurrentUser|ctx\.user\b|context\.user\b|info\.context\.user|"
    # C# 컨트롤러 기반 클래스의 로그인 사용자 속성: CurrentEmployeeId / CurrentUserId / CurrentAccount
    r"\bCurrent(Employee|User|Member|Account|Customer|Tenant|Staff|Org\w*)\w*\b|\bcurrent_(employee|member|account|customer|tenant)\w*)")


def _written(st: str, at: int) -> bool:
    """줄의 이 자리가 따옴표 안이나 줄 끝 설명인가. 글 안에 끼운 값 ${user.id} · {user.id} 는 코드다"""
    q, i = "", 0
    while i < at:
        ch = st[i]
        if q:
            if ch == "\\":
                i += 1
            elif ch == q:
                q = ""
            elif ch == "{":
                end = st.find("}", i)
                if end < 0 or end > at:
                    return end < 0
                i = end
        elif ch in "\"'`":
            q = ch
        elif ch == "/" and st[i + 1:i + 2] == "/" or ch == "#" and st[i - 1:i] in (" ", "\t"):
            return True
        i += 1
    return bool(q)


# 이 말이 든 것에게 물은 getUserId() 는 로그인한 사람의 번호일 수 있다: sessionInfo · authService · jwtUtil
_KNOWS_ME = frozenset(("login", "logged", "current", "session", "auth", "authentication", "authenticated", "authorization", "principal", "token", "jwt", "claim", "claims", "decoded", "verified", "context", "ctx", "req", "request",
                       "security", "subject", "identity", "credential", "credentials", "me", "my", "self", "this", "super", "signed", "shiro", "oauth", "oauth2", "sso", "holder", "service", "util", "utils", "helper", "provider", "manager",
                       "facade", "resolver", "support", "component"))
_PERSONS = frozenset(("user", "member", "account", "customer", "employee", "admin", "operator"))
_PERSON_BOX = _PERSONS | {"info", "detail", "details", "data", "vo", "dto", "bean", "model", "entity"}


def _asks_me(st: str, at: int) -> bool:
    """getUserId() 를 로그인한 사람을 아는 것에게 묻는가. order.getUserId() 는 그 주문의 주인이고 dto.getUserId() 는 요청이 적은 번호다"""
    if not st.startswith("()", st.find("(", at)):            # getUserId(token): 넘긴 것에서 알아내는 도우미
        return True
    i = at - 1 if st[at - 1:at] == "." else at - 2 if at > 1 and st[at - 2:at] == "->" else 0
    i, called = len(st[:i].rstrip(" ?!")), ""
    if st[i - 1:i] == ")":                                   # 돌려받은 것: getLoginUser().getUserId() · mapper.findById(id).getUserId()
        end, deep = i, 0
        while i:
            i -= 1
            deep += (st[i] == ")") - (st[i] == "(")
            if not deep:
                break
        called = st[i:end]
    j = i
    while j and (st[j - 1].isalnum() or st[j - 1] in "_$"):
        j -= 1
    name = st[j:i].lstrip("$_")
    w = set(_name_words(name)) - ({"get"} if called == "()" else set())
    return not w or name[0].isupper() or bool(w & _KNOWS_ME) or bool(w & _PERSONS) and w <= _PERSON_BOX


def principal_at(st: str):
    """로그인한 사용자를 가리키는 자리. 'Authentication failed' 처럼 안내 글에 적힌 낱말은 아니다"""
    if "authInfo" in st and (st == "authInfo" or any(w in st for w in (".authInfo", "authInfo.", "authInfo?."))):          # MCP 도구: extra.authInfo?.clientId
        return True
    st = uncast(st) if " as " in st or "(<" in st else st
    st = shed(st) if "getRequest<" in st or "getContext<" in st else st
    for m in PRINCIPAL_RE.finditer(st):
        w = m.group(0).lower()
        if not (w in ("principal", "authentication") and _written(st, m.start()) or w.startswith("getuserid(") and not _asks_me(st, m.start()) or
                w.startswith("user.findfirst") and "User.FindFirst" not in m.group(0)):          # C# 의 User.FindFirst("sub") 이지 prisma.user.findFirst({ … }) 가 아니다
            return m
    return None


OWNER_CMP_RE = re.compile(r"(?i)(owner|user|member|account|writer|author|creator|tenant|uid|employee|customer|staff|patient|"
                          r"student|org)\w*\s*(==|!=|===|!==|"
                          r"\.equals\(|\.eq\(|\bis\b)|\.equals\([^)]*(owner|user|member|uid)|(owner|user|member)_?id\b")
DENY_RE = re.compile(
    r"(?i)(throw\s+new\s+\w*(Forbidden|AccessDenied|Unauthori[sz]ed|PermissionDenied|NotAuthori[sz]ed|NoPermission|"
    r"InsufficientPermission|AuthorizationException|NotAllowed)\w*|raise\s+\w*(PermissionDenied|Forbidden|NotAuthori[sz]ed|"
    r"AccessDenied|Unauthori[sz]ed|NotAllowed)\w*|abort\(\s*(40[13])|HTTPException\(\s*(status_code\s*=\s*)?(40[13]|"
    r"status\.HTTP_40[13])|HttpStatus\.(FORBIDDEN|UNAUTHORIZED)|Response\.Status\.FORBIDDEN|status\(\s*40[13]\s*\)|"
    r"sendStatus\(\s*40[13]|http_response_code\(\s*40[13]|access_denied\(|HttpResponseForbidden|createAccessDeniedException|"
    r"ForbiddenHttpException|AccessDeniedHttpException|abort_unless|abort_if|->deny\(|NotFoundHttpException|Http404)")
CHECK_NAME_RE = re.compile(
    r"(?i)^(check|ensure|assert|require|verify|validate|authori[sz]e|guard|protect|deny|can|may|has|is|should|"
    r"access|allow|permit|must)\w*(perm|access|owner|auth|role|admin|allow|grant|right|priv|member|visible|view|edit|"
    r"manage|own|level|scope|acl|policy|hide)\w*$|^(can|may)[A-Z_]\w+$|^access_\w+$")
ADMIN_PATH_RE = re.compile(r"(?i)(^|/)(admin|adm|manage|manager|management|mgmt|mgr|backoffice|back-office|bo|ops|"
                           r"console|sys|system|internal|staff|operator|super)(/|$|-|_)")
OBJ_PERM_RE = re.compile(
    r"""(?i)\b(is_granted|isGranted|denyAccessUnlessGranted|authorize|authorizeResource|can|cannot|allows|denies|"""
    r"""has_perm|has_object_permission|check_object_permissions|has_permission|checkPermission|hasPermission|"""
    r"""authorize!|can\?|policy)\s*\(\s*['":][\w.:-]+['"]?\s*,\s*[$@]?[a-z_]\w*(\.\w+)?\s*[,)]""")
_CMP_RX = re.compile(r"([$@\w.\[\]'\"()>-]+)\s*(===?|!==?|\bis\s+not\b|\bis\b)\s*([$@\w.\[\]'\"()>-]+)")
_LIT = {"true", "false", "null", "nil", "none", "undefined"}


# 확인-후-쓰기(check-then-act) 판정용 (_race_scan)
_CTA_SKIP = re.compile(r"\b[A-Z][A-Z0-9_]{2,}\s*\.\s*(includes|has|contains|containsKey|indexOf)\(|\)\s*(continue|next)\b\s*;?\s*$")
_CTA_RE = re.compile(r"if\s*\(?\s*(!|not\s+)?\s*[\w$.\[\]'\"]+\.(includes|has|contains|exists|containsKey|indexOf|some|find)\(|"
                             r"if\s*\(?\s*(!|not\s+)\s*(await\s+)?[\w$.]*(exists|findOne|find_one|count|isPresent|first)\w*\(|"
                             r"if\s*\(?.*\b(count|length|size)\w*\(?\)?\s*(===?|==|<)\s*0|"
                             # 개수 변수로 확인: const taken = await repo.countActiveInSlot(..); if (taken > 0) throw
                             r"if\s*\(?\s*!?\s*(taken|existing|exists|conflicts?|clash\w*|dup\w*|already\w*|overlap\w*|booked)\s*(\)|>|>=|!=|==|:|$)|"
                             # 개수 대 한도: if taken >= course.seat_limit / if Model.objects.filter(..).count() >= cap
                             r"if\s*\(?.*(\.count\(\)|\bcount\b|\btaken\b|\bused\b|\b\w*_count\b)\s*(>=|>)\s*[\w.]*(limit|cap\w*|max\w*|quota|seats?)\w*|"
                             # repo.overlapping_bookings(...) > 0 / exists_by_x(...) / conflicts(...).Any()
                             r"if\s*\(?.*\b\w*(count|overlap|exist|conflict|duplicate|taken|clash|booked|reserved)\w*\s*\([^)]*\)\s*"
                             r"(\)\s*)?(>|>=|!=|==)\s*0|"
                             # 상태 확인 후 갱신: if (expense.Status != Approved) return / if order.state == 'paid': raise
                             r"if\s*\(?.*\.\s*(status|state|Status|State|is_?paid|IsPaid|paid|used|redeemed|processed)\b\s*(!==?|==|!=|is\s+not|is)\s*")

def _prio(score: int) -> str:
    return "P1" if score >= 10 else "P2" if score >= 7 else "P3"


def _hook_root(path: str) -> str:
    """/api/v1/webhooks/{id}/edit → /api/v1/webhooks"""
    segs = path.lower().rstrip("/").split("/")
    at = next((i for i, s in enumerate(segs) if "hook" in s), len(segs))
    return "/".join(segs[:at + 1])


def same_cause(cands: list, many: int = 5) -> None:
    """검사 하나가 돌지 않거나(메서드 보안이 통째로 꺼짐 …) 로그인을 보는 장치가 아예 없어 여러 주소가 한꺼번에 열렸으면, 점수가 높은 몇 곳만 앞에 두고 나머지는 같은 까닭이라고 적어 뒤로 보낸다"""
    by, held = defaultdict(list), defaultdict(list)
    for c in cands:
        ev = (c.get("evidence") or []) if c.get("type") == "AUTHZ" else []
        if x := next((v for v in ev if v.get("kind") == "ajar"), None):
            held[(x.get("repo"), x.get("file"), x.get("line"), x.get("detail"))].append(c)
        x = next((v for v in ev if str(v.get("kind")).startswith("gate-off:")), None)
        if x:
            by[(x["kind"], x.get("repo"), x.get("file"), x.get("line"))].append(c)
        elif x := next((v for v in ev if v.get("kind") == "auth:no-auth-mechanism"), None):
            by[(x["kind"], x.get("repo"), x.get("detail"), None)].append(c)
    for cs in held.values():                                 # 확인 함수 하나에 남은 길: 주소마다 위험은 그대로라 차례는 두고, 고칠 곳이 하나라는 것만 적는다
        for c in cs if len(cs) > many else ():
            c["flags"].append(f"같은 까닭으로 열린 주소가 모두 {len(cs)}개다 — 그 확인 한 곳을 고치면 함께 닫힌다")
    for cs in by.values():
        if len(cs) > many:
            cs.sort(key=lambda c: (-c["score"], str(c["key"])))
            first = ", ".join(c["title"].split(" — ")[0] for c in cs[:many])
            for i, c in enumerate(cs):
                c["flags"].append(f"같은 까닭으로 열린 주소가 모두 {len(cs)}개다 — " + ("한 곳을 고치면 함께 닫힌다" if i < many else f"대표로 먼저 볼 곳: {first}"))
                if i >= many:
                    c["score"] -= 4
                    c["priority"] = _prio(c["score"])


class _LiteralCmp:
    """비교식이 모두 null/불리언 상수와의 비교인 줄 (로그인 여부·플래그 확인 → 소유자 비교 아님).
    다른 값과의 비교(== $id 등)가 하나라도 있으면 해당 없음."""
    @staticmethod
    def search(st: str) -> bool:
        cmps = _CMP_RX.findall(st)
        return bool(cmps) and all(a.lower().strip("()") in _LIT or b.lower().strip("()") in _LIT for a, _op, b in cmps)


_LITERAL_CMP_RE = _LiteralCmp
_ERR_HELPER_RE = re.compile(r"(?i)(error|err|fail|failure|exception|problem|fault)\w*$|^(send|handle|render|respond|reply|return|"
                            r"make|build|to)_?(http)?_?(error|err|fail|exception|problem|status|response)")
# 원래 비로그인으로 열려 있어야 하는 인증 흐름 경로 (마지막 경로 조각 기준)
AUTH_FLOW_RE = re.compile(r"(?i)(^|/)(log_?in|log_?out|sign_?in|sign_?up|sign_?out|register|registration|forgot[\w-]*|"
                          r"reset[\w-]*password|password[/_-]?(reset|forgot|recover)\w*|recover\w*|verify[\w-]*email|"
                          r"confirm[\w-]*email|activate|oauth\w*/callback|callback|sso|session/(resume|refresh|new)|"
                          r"token/refresh|(?:auth|jwt|session)/refresh|refresh[_-]?token|captcha|health\w*|ping)([_-][\w-]*)?/?$")
_STEP = frozenset(("", "auth", "proc", "process", "check", "action", "submit", "ok", "form", "do", "complete"))
_ASKS = frozenset(("check", "verify", "confirm", "validate", "send", "resend", "request", "issue"))


_LOGIN_OF = frozenset(("user", "member", "admin", "customer", "account", "staff", "seller", "partner", "app", "web", "mobile", "social", "sns", "oauth", "sso", "kakao", "naver", "google", "apple", "facebook", "github", "easy", "simple", "auto",
                       "pin", "otp", "qr", "bio", "fido", "do", "try", "process", "handle"))


# 누구나 읽으라고 두는 것: 검색 로봇 · 브라우저 · 상태 확인 도구가 로그인 없이 부른다
_ANYONE = frozenset(("robots.txt", "favicon", "favicon.ico", "sitemap.xml", "manifest.json", "security.txt", "ads.txt", "health", "healthz", "livez", "readyz", "assetlinks.json", "apple-app-site-association"))


def _error_page(path: str) -> bool:
    """오류를 보여 주는 화면인가: /error/401.php, /_internal/error/404-not-found.html"""
    name = path.split("?")[0].rstrip("/").rsplit("/", 1)[-1]
    return len(name) > 2 and name[:3].isdigit() and name[0] in "45" and not name[3:4].isalnum()


def pre_login(path: str) -> bool:
    """로그인하기 전에 쓰는 주소인가: 로그인·가입, 아이디·비밀번호 찾기, 중복 확인, 인증번호, 토큰의 공개 키"""
    for mark in ("#Query.", "#Mutation.", " (mutation ", " (query "):                 # GraphQL 은 주소가 하나라 연산 이름으로 본다
        if mark in path:
            path = "/" + path.split(mark, 1)[1].rstrip(")")
    segs = [x for x in path.split("?")[0].split("/") if x]
    if not segs or _name_words(segs[-1])[-1:] and _name_words(segs[-1])[-1] in ("history", "histories", "log", "logs", "list", "record", "records", "stat", "stats", "statistics", "count", "report", "search"):
        return False                                         # /login-history 는 로그인한 사람(관리자)이 보는 것이다
    if AUTH_FLOW_RE.search(path) or segs[-1].lower().lstrip("_") in _ANYONE:
        return True
    last, _, ext = segs[-1].rpartition(".")
    w = _name_words(last if last and ext.lower() in ("do", "action", "jsp", "php", "json", "aspx", "asp", "html") else segs[-1])
    j, prev = "".join(w), "".join(_name_words(segs[-2])).rstrip("s") if len(segs) > 1 else ""
    if j.startswith("forget") or j in ("jwks", "openidconfiguration") or len(w) == 2 and w[0] == "find" and w[1] in ("id", "pw", "pwd", "passwd", "password", "account"):
        return True
    if set(w) & {"dup", "duplicate", "duplicated", "duplication"} and set(w) & {"id", "email", "nickname", "username", "check"} or set(w) in ({"check", x} for x in ("id", "email", "nickname", "username")):
        return True                                          # 가입할 때의 중복 확인
    if len(w) > 1 and w[0] in _ASKS and (w[1] in ("otp", "captcha") or w[1] in ("auth", "cert", "certification", "verification", "sms") and w[-1] in ("no", "num", "number", "code")):
        return True
    for head in ("join", "login", "signin", "signup", "register"):
        if j.startswith(head) and j[len(head):] in _STEP and (head != "join" or j != "join" or prev in ("", "member", "user", "account", "auth", "customer")):
            return True
    if w and w[-1] in ("login", "signin", "signup") and all(x in _LOGIN_OF for x in w[:-1]):
        return True                                          # userLogin, adminLogin, kakaoLogin
    return prev == "auth" and j in ("verify", "token", "check", "validate") or prev in ("login", "signin", "signup", "register") and j in _STEP


DAO_RECV_RE = re.compile(r"(?i)(repo|repository|dao|mapper|store|model|objects|\bdb\b|database|orm|prisma|knex|"
                         # req.query / request.query / ctx.query 는 요청 객체 (String(req.query.x).replace() 를 DB 쓰기로 보던 오탐)
                         r"(?<!req\.)(?<!request\.)(?<!ctx\.)(?<!params\.)query|\bem\b|entityManager|session|jdbc|template|table|collection|sqlSession|"
                         r"mongo|redis|cache|client|\$this->db|DB::|Model|"
                         # Go(database/sql·sqlx: h.db, tx), C#(Dapper _conn / EF DbContext), Ruby(ActiveRecord connection)
                         r"\bconn\b|_conn\b|\bconnection\b|_connection\b|\bcnn\b|dbcontext|_context\b|_db\b|\bdb\w*\b|\btx\b|"
                         r"\bsqlx\b|\bpool\b|\.db\b|\bthis\.db\b)")
_LOG_CALL = re.compile(r"(?i)\blog(ger|ging)?\b|console|print|debug|warn|error|assert|expect|describe|\bit\b|raise|exception")
DATA_WRITE_RE = re.compile(r"(?i)^(save\w*|insert\w*|update\w*|delete\w*|remove\w*|persist|merge|create\w*|destroy\w*|"
                           r"upsert\w*|modify\w*|executeUpdate|bulk\w*|replace\w*|drop\w*|truncate\w*|"
                           r"findByIdAndUpdate|findOneAndUpdate|findByIdAndDelete|findOneAndDelete|forceFill|fill|"
                           # EF Core: _db.Expenses.Add / Remove / SaveChangesAsync / Entry(x).CurrentValues.SetValues
                           r"add(async|range)?|remove(range)?|save_?changes\w*|set_?values|attach|execute_?update\w*|execute_?delete\w*)$")
DATA_READ_RE = re.compile(r"(?i)^(find\w*|get\w*By\w*|getById|getOne|select\w*|load\w*|fetch\w*|query\w*|read\w*|"
                          r"exists\w*|count\w*|search\w*|list\w*|retrieve\w*|filter|all|first|where\w*|aggregate|"
                          r"executeQuery|execute|raw|get_or_404|first_or_404|one_or_404|one_or_none|get_or_none|filter_by|"
                          r"get_object_or_404|get_list_or_404|scalars?|one|"
                          # EF Core / LINQ: _db.Expenses.FirstOrDefaultAsync(e => e.Id == id)
                          r"first\w*|single\w*|last\w*|to_?list\w*|to_?array\w*|any(async)?|"
                          r"find_?async|get_?async)$")
STATE_ACT_RE = re.compile(r"(?i)^(mark\w*|approve\w*|confirm\w*|complete\w*|refund\w*|cancel\w*|pay\w*|charge\w*|"
                          r"withdraw\w*|transfer\w*|issue\w*|grant\w*|reward\w*|settle\w*|ship\w*|activate\w*|"
                          r"publish\w*|accept\w*|reject\w*|finali[sz]e\w*|redeem\w*|use(Coupon|Point)\w*|"
                          r"change(Status|State|Grade|Role|Level)\w*|set(Status|State|Paid|Approved|Verified)\w*|"
                          r"upgrade\w*|unlock\w*|verify\w*|deposit\w*|send(Money|Point)\w*)$")
_INFRA_ACT_NAMES = {"verify", "markdown", "mark_safe", "marksafe", "markdownify", "setstatuscode", "publishevent",
                    "rejectvalue", "publish_sync"}
_INFRA_VERIFY = ("session", "signature", "token", "password", "csrf", "hash", "jwt", "captcha", "cert", "checksum")
_INFRA_RECV = ("transaction", "tx", "span", "response", "resp", "res", "fut", "future", "task", "timer", "hasher",
               "digest", "websocket", "ws", "socket", "consumer", "pending", "promise", "deferred", "bus", "publisher",
               "emitter", "producer", "errors", "mu", "mutex", "lock", "timeout", "archive", "archiver", "query")


def _infra_state_action(detail: str, code: str) -> bool:
    """'라벨: 이름()' 형태의 상태 변경 근거가 업무 상태가 아니라 인프라 호출인가.

    verify_session()/verifySignature() 는 검사, markdown()/mark_safe() 는 변환, transaction.setStatus()/complete() 는
    추적 기록, mu.Unlock() 은 뮤텍스, publisher.publishEvent() 는 알림, response.setStatus() 는 HTTP 응답 코드다."""
    name = detail.rsplit(": ", 1)[-1]
    name = name[:-2] if name.endswith("()") else name
    low = name.lower()
    if low in _INFRA_ACT_NAMES or low.startswith("rejectif") or low.startswith("mark") and low.rstrip("!s").endswith(("read", "unread", "seen", "viewed", "opened")):          # markAsRead(): 알림을 읽은 표시
        return True
    if low.startswith("verify") and any(w in low for w in _INFRA_VERIFY):
        return True
    i = (code or "").find("." + name + "(")
    if i <= 0:
        return False
    j = i
    while j > 0 and (code[j - 1].isalnum() or code[j - 1] in "_$"):
        j -= 1
    recv = code[j:i].lower()
    if not recv:
        return False
    if low == "unlock":
        return "lock" in recv or recv in ("mu", "mutex", "m")
    return any(recv == w or recv.endswith(w) or recv.endswith("_" + w) for w in _INFRA_RECV)


STATE_CHECK_RE = re.compile(r"(?i)(getStatus\(\)|\.status\b|\[['\"]status['\"]\]|\bstatus\s*(==|!=|===|in\b)|"
                            r"getState\(\)|\.state\b|\bstate\s*(==|!=|===)|is(Paid|Verified|Approved|Confirmed|"
                            r"Completed|Active|Valid)\w*\(|STATUS_|Status\.\w+|State\.\w+|\bstep\b|\bphase\b|"
                            r"getAttribute\(|\$_SESSION\[|session\[|session\.get\(|req\.session\.)")
CLIENT_STATE_NAME_RE = re.compile(r"(?i)^(is_?)?(verified|authenticated|auth|authorized|authed|paid|payed|approved|"
                                  r"confirmed|admin|is_?admin|step|stage|phase|status|state|passed|checked|valid|"
                                  r"success|succeeded|otp_?ok|otp_?verified|captcha_?ok|skip\w*|bypass\w*|role|"
                                  r"level|grade|trusted|owner|self|done|completed|agree\w*)$")
_SCREEN_STATE = frozenset(("redirect", "back", "previous", "locale", "lang", "language", "theme", "sort", "filter", "filters", "page", "flash", "toast",
                           "tab", "view", "message", "messages", "errors", "timezone", "layout", "sidebar", "breadcrumb", "start", "end", "range"))
SENSITIVE_FIELD_RE = re.compile(
    r"(?i)^(is_?)?(admin|administrator|role|roles|role_?id|authorit(y|ies)|permissions?|perms?|privileges?|grade|"
    r"level|tier|rank|owner|owner_?id|user_?id|member_?id|account_?id|customer_?id|writer_?id|author_?id|"
    r"created_?by|updated_?by|tenant|tenant_?id|org|org_?id|company_?id|group_?id|status|state|approved|"
    r"approval|verified|email_?verified|phone_?verified|enabled|active|locked|blocked|deleted|del_?yn|use_?yn|"
    r"point|points|balance|credit|credits|cash|money|price|amount|total|discount|discount_?rate|fee|coupon|"
    r"coupon_?id|limit|quota|plan|plan_?id|membership|vip|premium|staff|superuser|is_?staff|is_?superuser|"
    r"password|passwd|pwd|salt|token|api_?key|secret|mfa\w*|otp\w*|expire\w*|expir\w*|paid|paid_?at|"
    r"approved_?at|verified_?at|ip|type|kind|category|parent_?id|seq|id)$")
_CS_SIMPLE = frozenset(("string", "int", "long", "short", "byte", "uint", "ulong", "ushort", "bool", "decimal", "double", "float", "char", "String", "Int32", "Int64", "Guid", "DateTime", "DateTimeOffset", "DateOnly", "TimeOnly", "TimeSpan", "Boolean",
                         "Decimal", "Double"))
ID_NAME_RE = re.compile(r"(?i)(^id$|^pk$|^idx$|^no$|^seq$|^key$|^uuid$|^guid$|^num$|id$|_id$|Id$|_no$|No$|_seq$|Seq$|"
                        r"_idx$|Idx$|_key$|Key$|uuid$|Uuid$|_num$|Num$|code$|Code$)")
# 끝이 key · code · num 이어도 누구의 자료인지를 고르는 번호가 아닌 것: openai_api_key · country_code · pageNum · otp_code
_NOT_ID = frozenset(("api", "apikey", "secret", "private", "encryption", "signing", "ssh", "zip", "postal", "country", "language", "lang", "currency", "area", "status", "error", "color", "region", "page", "row", "column", "total", "max", "min",
                     "auth", "otp", "sms", "captcha", "verification", "totp", "mfa", "pin"))


# 여기서 받는 code 는 한 번 쓰는 번호다: DELETE /api/user/mfa/totp { code } · GET /oauth/callback?code=…
_ONE_TIME = frozenset(("mfa", "totp", "otp", "2fa", "tfa", "twofactor", "oauth", "oauth2", "oidc", "sso", "callback", "sms", "captcha", "passcode", "verification"))


# 넘긴 것에 든 번호로 고칠 줄을 고르는 부르기: TypeORM · JPA 의 save(x)
_BY_KEY = frozenset(("save", "saveandflush", "merge", "upsert", "saveorupdate"))


def _spread(t: str) -> set:
    """{ ...person, ...changes, note } → {person, changes}"""
    t = t.strip()
    return {x.strip()[3:].strip() for x in _cut(t) if x.strip().startswith("...")} if t.startswith("{") and "..." in t else set()


_MINE_ONLY = "로그인 사용자 값으로 조회 범위 제한"
_LOOKS = frozenset(("filter_by", "filter", "where", "find_by", "findOne", "findFirst", "find", "get", "get_object_or_404", "first_or_404", "query"))


def _looking(lead: str) -> bool:
    """여러 줄에 걸쳐 적고 있는 부르기가 찾기인가: Project.objects.filter(⏎ title=t,⏎ owner=request.user)"""
    t, d = _STR_LIT.sub('""', lead), 0
    for j in range(len(t) - 1, -1, -1):
        d += (t[j] in ")]}") - (t[j] in "([{")
        if d < 0:
            k = j
            while k and (t[k - 1].isalnum() or t[k - 1] == "_"):
                k -= 1
            return t[j] == "(" and t[k:j] in _LOOKS
    return False


def _held_by(t: str, me) -> bool:
    """filter(**{self.owner_field: request.user}) · request.user.pk in (plan.patient_id, plan.therapist_id): 로그인한 사람의 값으로 거르거나 기록의 칸들과 견준다"""
    for w in (".filter(**{", ".get(**{", "get_object_or_404("):
        if (i := t.find(w)) >= 0 and (j := t.find("**{", i)) >= 0:
            return any(me(x.partition(":")[2]) for x in _cut(t[j + 2:closing(t, j + 2) + 1]) if ":" in x)
    for w in (" not in ", " in "):
        i = t.find(w)
        rest = t[i + len(w):].lstrip() if i > 0 else ""
        if rest[:1] in ("(", "[", "{"):
            left = t[:i].split()[-1].lstrip("(")
            return bool(left) and me(left) and any("." in x and x.strip().replace(".", "").replace("_", "").isalnum() and not me(x) for x in _cut(rest[:closing(rest, 0) + 1]))
    return False


def _no_id(name: str, path: str = "") -> bool:
    """이름의 끝만 번호 같은 것인가. 끝이 id · seq · uuid 면 앞에 무엇이 붙어도 번호다 (pageId · apiKeyId)"""
    return name.lower().endswith(("key", "code", "num", "no")) and bool(_words_of(name) & _NOT_ID or name.lower() == "code" and _words_of(path) & _ONE_TIME)


# 물건을 담고 사는 화면에서 가리키기만 하는 것. 물건에는 산 사람의 이름이 없다
_GOODS = frozenset(("product", "products", "sku", "variant", "variation", "category", "goods", "brand", "country", "currency", "plan"))
_SHOPS = frozenset(("checkout", "cart", "carts", "basket", "order", "orders", "purchase", "buy", "review", "reviews", "wishlist", "favorite", "favorites", "compare", "quote", "estimate", "subscribe", "subscription", "subscriptions"))
NOT_INPUT_TYPES = {"HttpServletRequest", "HttpServletResponse", "HttpSession", "Model", "ModelMap", "ModelAndView",
                   "Principal", "Authentication", "BindingResult", "Errors", "Locale", "RedirectAttributes",
                   "SessionStatus", "UriComponentsBuilder", "WebRequest", "ServerHttpRequest", "ServerHttpResponse",
                   "ServerWebExchange", "Response", "Request", "NextFunction", "Next", "res", "next", "self", "cls",
                   "db", "Session", "AsyncSession"}
INJECTED_ANNOS = {"AuthenticationPrincipal", "CurrentUser", "LoginUser", "AuthUser", "CurrentSecurityContext",
                  "Autowired", "Inject", "Value", "RequestAttribute", "SessionAttribute", "Context", "Suspended", "Auth"}
_OWN_BEEGO = re.compile(r"\.(?:GetString|GetStrings|GetInt|GetInt64|GetInt32|GetUint64|GetFloat|GetBool|Param|Query)\(\"(:?\w+)\"")
_WIRED = ("java", "kotlin", "typescript", "tsx", "javascript")          # 주소의 이름과 인자의 이름을 따로 적는 언어: @Param('id') noteId
INPUT_ANNOS = {"MapRequestPayload": "body", "MapQueryString": "query", "MapQueryParameter": "query", "RequestParam": "query/form", "PathVariable": "path", "RequestBody": "body", "RequestHeader": "header",
               "CookieValue": "cookie", "ModelAttribute": "form", "RequestPart": "multipart", "MatrixVariable": "path",
               "Param": "path", "Query": "query", "Body": "body", "Headers": "header", "UploadedFile": "multipart",
               "UploadedFiles": "multipart", "Req": "request",
               "BodyParams": "body", "QueryParams": "query", "PathParams": "path", "HeaderParams": "header", "BodyParam": "body",           # Ts.ED · routing-controllers
               # GraphQL 인자: Spring @Argument, DGS @InputArgument, NestJS @Args, type-graphql @Arg, MicroProfile @Name
               "Argument": "graphql", "InputArgument": "graphql", "Args": "graphql", "Arg": "graphql",
               # JAX-RS · Quarkus · Micronaut
               "QueryParam": "query", "PathParam": "path", "FormParam": "form", "HeaderParam": "header", "CookieParam": "cookie", "MatrixParam": "path", "BeanParam": "form",
               "RestQuery": "query", "RestPath": "path", "RestForm": "form", "RestHeader": "header", "RestCookie": "cookie", "QueryValue": "query", "Header": "header", "Part": "multipart",
               # ASP.NET Core 바인딩
               "FromBody": "body", "FromForm": "form", "FromQuery": "query", "FromRoute": "path", "FromHeader": "header",
               # NestJS 게이트웨이 · 마이크로서비스, Spring 메시지
               "MessageBody": "body", "Payload": "body", "DestinationVariable": "path",
               # Jenkins · Spring-WS · JAX-WS · Actuator
               "QueryParameter": "query", "RequestPayload": "body", "Selector": "path"}
# 어떤 칸이 오는지 형이 말해 주지 않는 묶음
_LOOSE_TYPES = frozenset(("", "Map", "HashMap", "LinkedHashMap", "MultiValueMap", "dict", "Dict", "Mapping", "any", "unknown", "object", "Object", "Record", "JsonNode", "ObjectNode", "JSONObject", "JsonObject", "JObject", "JsonElement", "dynamic",
                          "FormData", "WP_REST_Request"))
BIND_ANNOS = {"RequestPayload", "RequestBody", "ModelAttribute", "Body", "RequestPart", "FromBody", "FromForm", "BeanParam", "MapRequestPayload", "MapQueryString", "MessageBody", "Payload"}
DTO_IGNORE_ANNOS = {"JsonIgnore", "JsonBackReference", "Transient", "JsonIgnoreProperties"}
def _uncommented(sql: str) -> str:
    """앞에 적은 설명 줄들을 뗀 SQL"""
    while sql[:2] == "--":
        sql = sql.partition("\n")[2].lstrip()
    return sql


def _some_only(code: str, name: str, ruby: bool) -> bool:
    """고른 것만 지우는 부르기인가: permits.deleteAll(own) · Note.where(user_id: me.id).destroy_all · current_user.notes.delete_all. 요약(detail)에는 늘 () 로만 적혀 있어서 줄을 본다"""
    i = code.find(name)
    if i < 0:
        return False
    rest, who = code[i + len(name):].lstrip(), (code[:i].rstrip("&.").split() or [""])[-1].removesuffix(".all").replace("::", "")
    return rest[:1] == "(" and rest[1:].lstrip()[:1] != ")" or ruby and not (who[:1].isupper() and who.isidentifier())          # 루비는 모델에 바로 부른 것만 전부다: Note.delete_all


def path_vars(path: str) -> list:
    """주소에 든 이름들: /pay/{id} · /pay/{id:int} · /pay/:id · Flask 의 <int:id> · Sanic 의 <id:int>"""
    out, i, n = [], 0, len(path)
    while i < n:
        c = path[i]
        if c in "{<" or c == ":" and not path[i - 1:i].isalnum():
            j = i + 1
            while j < n and (path[j].isalnum() or path[j] == "_"):
                j += 1
            name = path[i + 1:j]
            if c == "<" and path[j:j + 1] == ":":            # <형:이름> 이거나 <이름:형>
                k = j + 1
                while k < n and (path[k].isalnum() or path[k] == "_"):
                    k += 1
                two = path[j + 1:k]
                name, j = name if two in _PATH_KINDS and name not in _PATH_KINDS else two, k
            end = {"{": "}", "<": ">"}.get(c, "")
            z = path.find(end, j) if end else j
            if name and (not end or z >= 0 and (c == "<" and z == j or c == "{" and path[j:j + 1] in ("}", ":"))):
                out.append(name)
            i = max(j, i + 1)
            continue
        i += 1
    return out


_PATH_KINDS = frozenset(("int", "str", "string", "float", "uuid", "path", "slug", "number", "alpha", "ymd", "ext", "strorempty", "regex", "any"))
SIMPLE_TYPES = {"String", "Integer", "int", "Long", "long", "Boolean", "boolean", "Double", "double", "Float", "float",
                "BigDecimal", "BigInteger", "Short", "short", "Byte", "byte", "Character", "char", "UUID", "Date",
                "LocalDate", "LocalDateTime", "Instant", "MultipartFile", "List", "Set", "Map", "Optional", "Object",
                "str", "int", "float", "bool", "dict", "list", "string", "number", "boolean", "any", "Pageable",
                "Sort", "array", "mixed", "JsonNode", "ObjectNode"}

# 언어별 '이름이 붙은 외부 입력' 패턴 (함수 본문 텍스트에서)
NAMED_INPUT_RES = {
    "java": [(re.compile(r"\.getParameter(?:Values)?\(\s*\"([\w\-.\[\]]+)\""), "query/form"),
             (re.compile(r"\.getHeader\(\s*\"([\w\-]+)\""), "header"),
             (re.compile(r"getCookie\w*\(\s*\"([\w\-]+)\""), "cookie")],
    "js": [(re.compile(r"\b(?:req|request|ctx\.request|ctx)\.(body|query|params|headers|cookies)\.(\w+)"), None),
           (re.compile(r"\b(?:req|request|ctx\.request|ctx)\.(body|query|params|headers|cookies)\[['\"]([\w\-]+)['\"]\]"), None),
           (re.compile(r"\bconst\s*\{([^}]+)\}\s*=\s*(?:req|request|ctx\.request)\.(body|query|params)"), "destructure"),
           # 서버리스 함수(API Gateway 이벤트)
           (re.compile(r"\bevent\.queryStringParameters(?: \|\| \{\}\))?\??\.(\w+)"), "query"),
           (re.compile(r"\bevent\.pathParameters(?: \|\| \{\}\))?\??\.(\w+)"), "path"),
           (re.compile(r"\bconst \{([^{}]{1,200})\} = JSON\.parse\(event\.(body)"), "destructure")],
    "python": [(re.compile(r"\brequest\.(args|form|values|json|data|GET|POST|query_params|headers|cookies|COOKIES|"
                           r"FILES|files)\s*(?:\.get\(\s*|\[\s*)['\"]([\w\-]+)['\"]"), None),
               (re.compile(r"\brequest\.get_json\(\)\s*(?:\.get\(\s*|\[\s*)['\"]([\w\-]+)['\"]"), "body"),
               (re.compile(r"\bevent\[['\"]queryStringParameters['\"]\](?:\.get\(|\[)['\"]([\w\-]+)['\"]"), "query"),
               (re.compile(r"\bevent\[['\"]pathParameters['\"]\](?:\.get\(|\[)['\"]([\w\-]+)['\"]"), "path")],
    "php": [(re.compile(r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\[\s*['\"]([\w\-]+)['\"]"), None),
            (re.compile(r"\$request->(input|get|query|post|file|cookie|header|json)\(\s*['\"]([\w\-.]+)['\"]"), None),
            (re.compile(r"\$this->input->(get|post|cookie|get_post)\(\s*['\"]([\w\-]+)['\"]"), None),
            (re.compile(r"\bRequest::(input|get|query)\(\s*['\"]([\w\-.]+)['\"]"), None)],
}
WHOLE_BODY_RE = re.compile(r"^\s*(?:\.\.\.)?\s*(req\.body|request\.body|ctx\.request\.body|\$request->all\(\)|"
                           r"\$request->input\(\)|\$request->post\(\)|\$_POST|\$_REQUEST|request\.json|request\.data|"
                           r"request\.POST|request\.get_json\(\)|\*\*request\.json|\*\*request\.data|"
                           r"\$request->validated\(\)|\$request->except\([^)]*\)|\$this->input->post\(\))\s*$")
# 요청 본문의 조각 가운데 객체일 만한 이름 · 받은 객체를 그대로 저장하는 부르기
_LUMP = frozenset(("user", "users", "data", "profile", "payload", "params", "input", "values", "attributes", "attrs", "updates", "update", "changes", "fields", "item", "order", "product", "settings", "account", "member", "customer",
                   "info", "details", "record", "document", "doc", "entity", "model", "object", "obj", "form", "patch", "options", "props", "properties"))
_ORM_WRITE = frozenset(("create", "update", "insert", "insertOne", "insertMany", "updateOne", "updateMany", "replaceOne", "findByIdAndUpdate", "findOneAndUpdate", "findOneAndReplace", "bulkCreate", "upsert", "build", "assign", "merge", "save", "set", "patch"))
SESSION_WRITE_RES = [re.compile(r"setAttribute\(\s*\"([\w.\-]+)\""), re.compile(r"\$_SESSION\[\s*['\"]([\w.\-]+)['\"]\s*\]\s*="),
                     re.compile(r"\bsession\.(\w+)\s*=[^=]"), re.compile(r"\bsession\[\s*['\"]([\w.\-]+)['\"]\s*\]\s*=[^=]"),
                     re.compile(r"session\(\)->put\(\s*['\"]([\w.\-]+)"), re.compile(r"Session::put\(\s*['\"]([\w.\-]+)"),
                     re.compile(r"session\(\s*\[\s*['\"]([\w.\-]+)['\"]\s*=>")]
SESSION_READ_RES = [re.compile(r"getAttribute\(\s*\"([\w.\-]+)\""), re.compile(r"\$_SESSION\[\s*['\"]([\w.\-]+)['\"]\s*\](?!\s*=[^=])"),
                    re.compile(r"\bsession\.(?!get\b|set\b|save\b|destroy\b|regenerate\b)(\w+)\b(?!\s*=[^=])"),
                    re.compile(r"\bsession\.get\(\s*['\"]([\w.\-]+)"), re.compile(r"\bsession\[\s*['\"]([\w.\-]+)['\"]\s*\](?!\s*=[^=])"),
                    re.compile(r"session\(\)->get\(\s*['\"]([\w.\-]+)"), re.compile(r"Session::get\(\s*['\"]([\w.\-]+)"),
                    re.compile(r"session\(\s*['\"]([\w.\-]+)['\"]\s*\)")]
MAX_REACH = 4
# 경쟁 조건: 한정 자원 값 (잔액/재고/포인트/쿠폰/사용 횟수 ...)
_CW = (r"(balance|stock|quantity|qty|points?|remain\w*|count|used\w*|usage|limit|coupon\w*|inventory|seats?|tickets?|"
       r"amount|credit\w*|money|cash|bonus|reward\w*|votes?|likes?|attempts?|quota|available|capacity|deposit|"
       r"withdraw\w*|wallet|mileage|issued|redeemed?|remaining)")
_COUNTER_WORDS = {"balance", "stock", "quantity", "qty", "point", "points", "remain", "remaining", "remains", "count", "used",
                  "usage", "uses", "limit", "coupon", "coupons", "inventory", "seat", "seats", "ticket", "tickets", "amount",
                  "credit", "credits", "money", "cash", "bonus", "reward", "rewards", "vote", "votes", "like", "likes",
                  "attempt", "attempts", "retry", "retries", "quota", "available", "capacity", "deposit", "withdraw",
                  "withdrawal", "wallet", "mileage", "issued", "redeemed", "redeem", "redemption", "redemptions", "max",
                  "allowance", "budget", "spots", "slots", "units", "reserved"}


def _counter_hit(line: str) -> bool:
    """한정 자원 단어가 '단어'로 들어 있는지 (camelCase·snake_case 분해: appointment 의 point 는 아님)"""
    words = {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", line.replace("rowCount", "").replace("row_count", ""))}
    return bool(words & _COUNTER_WORDS)


# 한정 자원 이름이 산술/비교의 피연산자로 쓰일 때만 (문자열 결합 "a" + b 는 제외: 문자열 리터럴을 지운 뒤 검사)
ARITH_RE = re.compile(r"(?i)\b\w*" + _CW + r"\w*\b(\(\))?\s*([-+*]=|[-+]\s*[\w(]|[<>]=?\s*[\w(])|"
                      r"[-+<>]=?\s*\b\w*" + _CW + r"\w*\b|"
                      r"\.(subtract|add|minus|plus|decrement|increment|decr|incr)\(|set\w*" + _CW + r"\w*\(.*[-+]")
_STR_LIT = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`[^`]*`")
LOCK_RE = re.compile(r"(?i)FOR\s+UPDATE|select_for_update|with_for_update|lockForUpdate|sharedLock|@Lock\b|LockModeType|PESSIMISTIC|"
                     r"@Version|\bsynchronized\b|ReentrantLock|\.lock\(|tryLock|setnx|SETNX|set\(.*\bnx\b|redlock|Redisson|getLock\(|"
                     r"advisory_lock|GET_LOCK|\bF\(\s*['\"]|\$inc\b|\.increment\(|\.decrement\(|AtomicInteger|AtomicLong|compareAndSet|"
                     r"ON\s+CONFLICT|Isolation\.SERIALIZABLE|SERIALIZABLE|OptimisticLock|@Retryable|WHERE[^\n]*(>=|>)\s*[:?@]|"
                     r"mutex|Semaphore|flock\(|fcntl\.|LOCK_EX|Mutex|async-lock|withLock")
ATOMIC_SQL = re.compile(r"(?i)SET\s+(\w+)\s*=\s*\1\s*[-+]")
TX_RE = re.compile(r"(?i)setAutoCommit\(\s*false\s*\)|@Transactional|transaction\.atomic|@atomic|\batomic\(|beginTransaction|\.transaction\(|DB::transaction|"
                   r"startTransaction|session\.begin|with\s+\w+\.begin|\$transaction|TransactionTemplate|conn\.commit|commit\(\)")
EXISTS_RE = re.compile(r"(?i)\b(exists|isFile|is_file|file_exists|existsSync|isfile|isdir|is_dir|access|stat)\s*\(")
FILE_USE_RE = re.compile(r"(?i)\b(open|fopen|readFile\w*|writeFile\w*|unlink\w*|delete|remove|rename|move|copy|createReadStream|"
                         r"createWriteStream|FileInputStream|FileOutputStream|transferTo|file_put_contents|file_get_contents)\s*\(")


def _key(*parts) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode("utf-8")).hexdigest()[:12]


def _ranked(text: str) -> str:
    """로그인했는지만 묻는 표시를 뺀 글: @PreAuthorize("isAuthenticated()") · denyAccessUnlessGranted('IS_AUTHENTICATED_FULLY') 는 역할을 보지 않는다"""
    if not any(w in text for w in _JUST_IN):
        return text
    for a in _GRANTS:
        for w in _JUST_IN:
            for q in ("", "'", '"'):
                text = text.replace(f"{a}{q}{w}{q} )", "").replace(f"{a}{q}{w}{q})", "")
    return text


def _ev(kind, detail, repo="", file="", line=0, code=""):
    return {"kind": kind, "detail": detail, "repo": repo, "file": file, "line": line, "code": (code or "")[:300]}


def _norm_field(s: str) -> str:
    return re.sub(r"[_\-]", "", s or "").lower()


def _doc_lines(ls: list) -> tuple:
    """파이썬 함수 맨 앞의 설명글이 차지하는 줄 (처음, 끝 다음). 설명글에 적힌 낱말은 코드가 하는 일이 아니다"""
    at, depth, k = None, 0, 0
    while k < len(ls) and k < 120:
        s = ls[k].strip()
        if at is None:                                       # 꾸미개 다음의 def 줄부터 이름과 인자가 끝나는 줄까지
            if s.startswith(("def ", "async def ")):
                at = k
        if at is not None:
            code = s.split(" #", 1)[0].rstrip()
            depth += sum(code.count(x) for x in "([{") - sum(code.count(x) for x in ")]}")
            if depth <= 0:
                if not code.endswith(":"):
                    return 0, 0
                break
        k += 1
    k += 1
    while k < len(ls) and (not ls[k].strip() or ls[k].lstrip().startswith("#")):
        k += 1
    if at is None or k >= len(ls):
        return 0, 0
    s = ls[k].strip().lstrip("rRuUbB")
    q = next((x for x in ('"""', "'''", '"', "'") if s.startswith(x)), "")
    if not q:
        return 0, 0
    if len(q) == 1:
        return (k, k + 1) if s.endswith(q) and len(s) > 1 else (0, 0)
    if q in s[3:]:
        return k, k + 1
    for n in range(k + 1, len(ls)):
        if q in ls[n]:
            return k, n + 1
    return 0, 0


class SourceCache:
    def __init__(self, root: Path):
        self.root, self.cache, self.docs, self.found = root, {}, {}, {}

    def lines(self, repo: str, file: str) -> list[str]:
        k = (repo, file)
        if k not in self.cache:
            try:
                self.cache[k] = read_source(self.root / repo / file).splitlines()
            except OSError:
                self.cache[k] = []
            if len(self.cache) > 4000:
                self.cache.pop(next(iter(self.cache)))
        return self.cache[k]

    def hits(self, fn: dict, rx) -> list[int]:
        """이 함수에서 rx 가 맞는 줄 번호. 파일마다 한 번만 훑는다: 안에 적은 함수의 줄은 바깥 함수의 줄이기도 해서 함수마다 훑으면 같은 줄을 여러 번 본다"""
        k = (fn["repo"], fn["file"], rx)
        if k not in self.found:
            ls = self.lines(fn["repo"], fn["file"])
            self.found[k] = [i for i, ln in enumerate(ls, 1) if may(rx, fold(ln)) and rx.search(ln)] if may(rx, fold("\n".join(ls))) else []
        return [i for i in self.found[k] if fn["line"] <= i <= (fn.get("end_line") or fn["line"])]

    def body(self, fn: dict) -> list[tuple[int, str]]:
        ls = self.lines(fn["repo"], fn["file"])
        s, e = max(1, fn["line"]), min(len(ls), fn.get("end_line") or fn["line"])
        if fn.get("kind") == "file":
            e = min(e, s + 3000)
        elif fn.get("lang") == "python":
            k = (fn["repo"], fn["file"], s, e)
            if k not in self.docs:
                self.docs[k] = _doc_lines(ls[s - 1:e])
            a, b = self.docs[k]
            return [(i, "" if a <= i - s < b else ls[i - 1]) for i in range(s, e + 1)]
        return [(i, ls[i - 1]) for i in range(s, e + 1)]

    def inside(self, fn: dict) -> list[tuple[int, str]]:
        """이름과 인자를 뺀 본문만: (req, res) => { … } 처럼 한 줄에 다 적은 함수도, 인자를 여러 줄에 걸쳐 적은 함수도 읽는다"""
        got = self.body(fn)
        if fn.get("kind") == "file" or not got:
            return got
        no, l = got[0]
        top = None if fn["name"].startswith("<") else _declared([x for _n, x in got[:60]], fn["name"])
        if top is None:                                      # 이름 없는 함수: (req, res) => {…}, function (req, res) {…}, func(c *gin.Context) {…}
            i = _own_arrow(l, fn["name"])[1]
            at = i + 2 if i >= 0 else l.find("{", max(l.find("func"), 0)) + 1
        else:
            got = got[top[0]:]
            end = shut([x for _n, x in got[:60]], top[1] + len(fn["name"])) or (0, len(got[0][1]))
            for k in range(end[0], min(end[0] + 4, len(got)) if fn["lang"] != "ruby" else end[0]):
                no, l = got[k]
                if k > end[0] and l.strip() and not l.lstrip().startswith(("{", "=", "throws", "where", ":", "->")):         # 여는 중괄호를 다음 줄에 적기도 한다
                    break
                ends = [x for w in ((":",) if fn["lang"] == "python" else ("{", "=")) if (x := l.find(w, end[1] + 1 if k == end[0] else 0)) >= 0]
                if ends:
                    return _apart([(no, l[min(ends) + 1:].removeprefix(">"))] + got[k + 1:])
            return [(got[end[0]][0], "")] + got[end[0] + 1:]
        return _apart([(no, l[at:].removeprefix(">") if at > 0 else "")] + got[1:])


def _apart(got: list) -> list:
    """본문을 한 줄에 다 적은 함수는 문장마다 나눈다: { if (!req.user) return …; await db.orders.deleteOne({ id: req.params.id }); } 은 로그인한 사람의 조건으로 지우는 것이 아니다"""
    if len(got) != 1 or ";" not in got[0][1]:
        return got
    (no, l), out, open_, a, j = got[0], [], [], 0, 0
    while j < len(l):
        ch = l[j]
        if ch in "'\"`":
            j += 1
            while j < len(l) and l[j] != ch:
                j += 2 if l[j] == "\\" else 1
        elif l.startswith("//", j):
            break
        elif ch in "([{":
            open_.append(ch)
        elif ch in ")]}":
            open_ = open_[:-1]
        elif ch == ";" and open_[-1:] in ([], ["{"]):          # for (;;) 의 것은 문장의 끝이 아니다
            out.append((no, l[a:j + 1].lstrip(" \t{}")))
            a = j + 1
        j += 1
    return out + ([(no, l[a:])] if l[a:].strip() else [])


def _own_arrow(l: str, name: str) -> tuple:
    """이름 없는 함수가 이 줄에서 시작하는 자리와 그 화살표. 한 줄에 여럿이면 바로 넘긴 것 가운데 마지막이다: app.put('/x', ownerBy((req) => req.query.id), async (req, res) => { … })"""
    i, first = l.find(name[10:-1] + "(") if name.startswith("<callback:") else -1, l.find("=>")
    if i < 0 or first < 0 or l.find("=>", first + 2) < 0:
        return 0, first
    d, got, at, comma, j = 0, -1, 0, 0, i + len(name) - 11
    while j < len(l):
        ch = l[j]
        if ch in "'\"`":
            j = l.find(ch, j + 1)
            if j < 0:
                break
        elif ch in "([{":
            d += 1
        elif ch in ")]}":
            d -= 1
            if d <= 0:
                break
        elif d == 1 and ch == ",":
            comma = j + 1
        elif d == 1 and l.startswith("=>", j):
            got, at = j, comma
        j += 1
    return (at, got) if got >= 0 else (0, first)


# 부품으로 넣어 주는 인자(보내는 값이 아니다)와, 저장소의 자료형이 아닌 흔한 값 하나짜리 형
_PY_GIVEN = frozenset(("Context", "RunContext", "RunContextWrapper", "ToolContext", "ToolRuntime", "BackgroundTasks"))
_PY_PLAIN = frozenset(("datetime", "date", "time", "timedelta", "Decimal", "EmailStr", "HttpUrl", "AnyUrl", "AnyHttpUrl", "Path", "bytes", "UploadFile", "Any", "Enum", "Literal",
                       "PositiveInt", "NonNegativeInt", "StrictStr", "StrictInt", "StrictBool", "SecretStr", "None"))
_PY_ENUM = frozenset(("Enum", "IntEnum", "StrEnum", "str", "int"))


def _py_core(t: str) -> tuple:
    """파이썬 형 표시를 벗긴다: Optional[str] · str | None · Annotated[int, Query()] · list[Item] → (속에 든 형, 여럿인가)"""
    t, many = t.strip().strip("\"'"), False
    for _ in range(6):
        head, _, rest = t.partition("[")
        name = head.rsplit(".", 1)[-1].strip()
        if rest and "|" not in head:
            if name == "Literal":
                return "str", many
            if name not in ("Optional", "Annotated", "Union", "Required", "NotRequired", "List", "list", "Set", "set", "FrozenSet", "Sequence", "Iterable", "Tuple", "tuple"):
                return t, many
            many = many or name not in ("Optional", "Annotated", "Union", "Required", "NotRequired")
            d, cut, inner = 0, [], rest[:rest.rfind("]")] if "]" in rest else rest
            for i, ch in enumerate(inner):
                d += (ch in "[(") - (ch in "])")
                if ch == "," and not d:
                    cut.append(i)
            parts = [inner[a:b].strip() for a, b in zip([0, *(i + 1 for i in cut)], [*cut, len(inner)])]
            t = next((x for x in parts if x not in ("None", "")), "") if name == "Union" else parts[0]
        elif "|" in t:
            t = next((x.strip() for x in t.split("|") if x.strip() not in ("None", "")), "")
        else:
            break
        t = t.strip("\"' ")
    return t, many


def only_role(st: str, mine: set = frozenset()) -> bool:
    """로그인한 사람의 역할만 보는 줄인가: user.role != MECH, request.user.is_staff. 누구의 것인지는 보지 않는다"""
    seen = False
    for root, mem, _i in chains(st):
        if not (_bare(root) in mine or principal_at(".".join([root, *(m for m, _v in mem)]))):
            continue
        if next((k for m, _v in reversed(mem) if (k := kind(m))), "") != "role":
            return False
        seen = True
    return seen


# ----------------------------------------------------------------------------- 본체
class LogicAnalyzer:
    def __init__(self, g, learn: bool = True):
        self.g = g
        self.src = SourceCache(g.root)
        self.nos = CallNos(g)                # 호출 기록 → g.calls 의 번호
        self.cls_by_fid = {}
        self._srv_ident_cnt: dict = {}      # repo → 서버 측 신원을 쓰는 진입점 수
        self._race_cache: dict = {}         # _race_scan: 함수별 스캔 결과 (진입점 사이 공유)
        self._version_classes = None        # repo → @Version 필드가 있는 엔티티 클래스
        for lst in g.classes.values():
            for c in lst:
                for m in c["methods"]:
                    self.cls_by_fid[m] = c
        self.cls_by_fid.update(g.heirs())
        self.req_notes: dict = {}           # (진입점, 요청 원문) → 요청에 덧붙일 설명
        self._reach_cache = {}
        self._scan_cache = {}
        self._data_cache = {}
        self._work = {}
        self.parcels = Parcels(self)
        self.names, self.keys, self.claims, self.refs, self.handed, self.blanks = Names(g), Keys(self, principal_at), Claims(self), Refs(self), Handed(self), Blanks(self)
        self.stash, self.fronts = Stash(self), Fronts(self)
        self.literal_cmp = _LiteralCmp.search
        self.learned = self._learn_checks() if learn else {}          # 저장소를 다 읽는 일이라, 진입점 몇 개만 볼 때는 건너뛴다

    def _learn_checks(self) -> dict:
        """프로젝트 고유 인가 검사 함수 학습 (MACE/FixMeUp 계열):
        (a) 본문이 거부(403/권한 예외)로 끝나는 분기를 가진, 이름이 검사 함수처럼 생긴 함수
        (b) `if (!f(..)) throw Forbidden` / `if not f(..): raise PermissionDenied` 처럼 거부 직전 조건으로 쓰인 함수"""
        g, out = self.g, {}
        # this->/self. 는 \$?\w+(->|.) 에 이미 포함 — 대안이 겹치면 this-> 마다 경우의 수가 두 배 (지수 폭발)
        cond_rx = re.compile(r"(?:\bif\b|\bunless\b|\bor\b|&&|\|\|)\s*\(?\s*(?:!|not\s+)?\s*(?:\$?\w+(?:->|\.|::))*"
                             r"(\w+)\s*\(")
        for fid, fn in g.funcs.items():
            if fn.get("kind") in ("file", "mybatis") or fn.get("lang") not in (
                    "java", "kotlin", "python", "php", "javascript", "typescript", "tsx", "ruby", "go", "csharp"):
                continue
            try:
                body = self.src.body(fn) if self.src.hits(fn, DENY_RE) else []
            except Exception:  # noqa: BLE001
                continue
            if len(body) > 400:
                body = body[:400]
            lines = [ln for _n, ln in body]
            deny_at = [i for i, ln in enumerate(lines) if DENY_RE.search(ln)]
            if not deny_at:
                continue
            if CHECK_NAME_RE.match(fn["name"]) and not g.entries.get(fid):
                out.setdefault(fn["name"], (fn["repo"], fn["file"], fn["line"], "본문에서 권한 거부"))
            # (c) 프로젝트 고유 권한 데코레이터: @wraps 로 감싼 inner 에서 역할 검사 후 403 거부 (calibre-web @edit_required)
            if fn["lang"] == "python" and not g.entries.get(fid) and re.search(r"@(?:functools\.)?wraps\b", " ".join(lines[:4])):
                txt = " ".join(lines)
                if ROLE_RE.search(txt) or any(not re.search(r"(?i)\b401\b|Unauthori|login|authenticat", lines[i]) for i in deny_at):
                    out.setdefault(fn["name"], (fn["repo"], fn["file"], fn["line"], "권한 데코레이터"))
            for i in deny_at:
                for j in range(max(0, i - 3), i + 1):
                    for m in cond_rx.finditer(lines[j]):
                        nm = m.group(1)
                        if nm in ("if", "isset", "empty", "is_null", "len", "count", "isEmpty", "equals", "get", "has",
                                  "in_array", "strlen", "trim", "Objects", "Boolean", "isinstance", "hasattr", "getattr",
                                  "exists", "isPresent", "isNull", "nonNull", "contains", "startsWith", "includes",
                                  "test", "match", "array_key_exists", "is_numeric", "is_array", "filter_var", "int",
                                  "str", "bool", "any", "all", "not", "and", "or", "String", "parseInt", "Number"):
                            continue
                        if len(nm) >= 4 and (CHECK_NAME_RE.match(nm) or re.search(r"(?i)perm|access|owner|auth|allow|grant|role|acl|polic", nm)):
                            out.setdefault(nm, (fn["repo"], fn["file"], body[j][0], "거부 직전 조건"))
        return out

    # ------------------------------------------------------------ 공통 도우미
    def label(self, fid):
        fn = self.g.funcs.get(fid) or {}
        return (fn.get("cls") + "." if fn.get("cls") else "") + fn.get("name", fid)

    def who(self, fid: str, eid: str | None = None) -> str:
        """후보 열쇠에 쓰는 이름. 이름 없는 콜백(app.post('/x', (req, res) => …))은 한 파일 안에서 이름이 모두 같다:
        주소를 붙이지 않으면 열쇠가 같아져 파일마다 하나만 남고 나머지가 버려진다. 주소도 없으면 함수를 적은 줄의 글을 붙인다"""
        lab = self.label(fid)
        if "<" not in lab or lab.endswith("<file>"):
            return lab
        if e := self.g.entries.get(fid) or self.g.entries.get(eid):
            return f"{lab} {e.get('method')} {e.get('path')}"
        fn = self.g.funcs.get(fid) or {}
        return f"{lab} {''.join(self.src.lines(fn['repo'], fn['file'])[fn['line'] - 1:fn['line']]).strip()[:120]}" if fn else lab

    def reach(self, fid: str) -> list[tuple[str, int, list]]:
        """진입점에서 호출 엣지로 도달하는 함수 (fid, 깊이, 경로 엣지). 서비스 간 HTTP/이벤트는 제외."""
        if fid in self._reach_cache:
            return self._reach_cache[fid]
        out, seen = [(fid, 0, [])], {fid}
        dq = deque([(fid, 0, [])])
        while dq and len(out) < 400:
            cur, d, path = dq.popleft()
            if d >= MAX_REACH:
                continue
            for e in self.g.fwd.get(cur, []):
                if e["type"] != "call" or e["dst"] in seen:
                    continue
                if e.get("confidence") == "low":
                    continue
                seen.add(e["dst"])
                np = path + [e]
                out.append((e["dst"], d + 1, np))
                dq.append((e["dst"], d + 1, np))
        self._reach_cache[fid] = out
        return out

    def scanned(self, fid: str, odd: frozenset) -> dict | None:
        return self._scan_cache.get((fid, odd)) or self._scan_cache.get(fid)

    def scan(self, fid: str, odd: frozenset = frozenset()) -> dict:
        """함수 하나의 본문 텍스트에서 인가/주체/상태 관련 근거를 모은다. odd: 요청에 담아 둔 것 가운데 이 주소에서는 로그인한 사람의 것이 아닌 이름 (stash.odd)"""
        at = (fid, odd) if odd else fid
        if at in self._scan_cache:
            return self._scan_cache[at]
        g, fn = self.g, self.g.funcs[fid]
        r = {"role": [], "principal": [], "owner_cmp": [], "state_check": [], "sess_w": [], "sess_r": []}
        if fn.get("kind") == "mybatis":
            self._scan_cache[at] = r
            return r
        # kv 는 키까지 남긴다: [Authorize(Roles = "Admin")] → @Authorize( Roles=Admin)
        annos = " ".join(f"@{a['name']}({' '.join(map(str, a.get('args', [])))} "
                         f"{' '.join(f'{k}={v}' for k, v in a.get('kv', {}).items())})"
                         for a in fn.get("annotations", []))
        if ROLE_RE.search(_ranked(annos)) or self._drf_role_classes(annos):
            r["role"].append(_ev("annotation", annos[:200], fn["repo"], fn["file"], fn["line"], annos[:200]))
        if OBJ_PERM_RE.search(annos):
            r["owner_cmp"].append(_ev("annotation", "객체 단위 권한 검사(voter/policy): " + annos[:150], fn["repo"], fn["file"],
                                      fn["line"], annos[:200]))
        elif any(a["name"] == "PostAuthorize" and "returnObject" in (t := " ".join(map(str, (*a.get("args", ()), *a.get("kv", {}).values())))) and ("principal" in t or "authentication" in t or "@" in t) for a in fn.get("annotations", [])):
            r["owner_cmp"].append(_ev("annotation", "돌려줄 자료가 로그인한 사람의 것인지 보는 표시: " + annos[:150], fn["repo"], fn["file"], fn["line"], annos[:200]))
        elif self.learned and any(a["name"] in self.learned for a in fn.get("annotations", [])):
            nm = next(a["name"] for a in fn.get("annotations", []) if a["name"] in self.learned)
            r["role"].append(_ev("learned", f"프로젝트 권한 데코레이터 @{nm} ({self.learned[nm][3]}에서 학습)",
                                 fn["repo"], fn["file"], fn["line"], annos[:200]))
        # FastAPI 의존성: admin: User = Depends(require_admin) / Security(get_current_user, scopes=["admin"])
        deps = _dep_text(fn)
        if deps and (ROLE_RE.search(deps) or re.search(r"(?i)(admin|staff|superuser|role|perm\w*|scope)", deps)):
            r["role"].append(_ev("dependency", "의존성 역할 검사: " + deps[:120], fn["repo"], fn["file"], fn["line"], deps[:200]))
        for c in g._calls_by_caller.get(fid, ()) if fn.get("lang") == "csharp" else ():          # _authorization.AuthorizeAsync(User, order, "OrderOwner")
            if c["name"].rpartition(".")[2] == "AuthorizeAsync" and len(c["args"]) > 2 and (t := (c["args"][1].get("text") or "").strip()) and t != "null" and t[0] not in "\"@$":
                r["owner_cmp"].append(_ev("code", "객체 단위 권한 검사(voter/policy)", fn["repo"], fn["file"], c["line"], (c.get("code") or "")[:200]))
        sock = self.keys.socket_of(fn)
        mine = self.keys.given(fn, bag=False) - odd          # 받기만 하고 본문에서 쓰지 않으면 본인 것인지 보지 않는 것이다
        pvars, prev, lead = set(), "", ""      # 로그인 사용자에서 꺼낸 지역 변수 / 직전 문장 / 아직 닫지 않은 부르기의 앞줄들
        fam, sent = family(fn.get("lang") or ""), {_bare(p) for p in fn.get("params") or [] if self.g._class(fn["repo"], str((fn.get("param_types") or {}).get(p) or "").split("<")[0].split(".")[-1])}
        theirs = {x for n in told(fn) for x in ((n,) if principal_at(n) else (f"{n}.getUserId",))}          # 이름만 loginUser 인 요청 값 · @RequestBody User user 의 user.getUserId()
        theirs |= {f"{n}.getUserId" for n in sent if n in ("req", "request")}                               # OrderRequest request 의 request.getUserId()
        theirs |= self.stash.drawn(fn, odd) | odd if odd else set()
        row = Row(self, fn, mine, principal_at)
        items = [x for p, marks in zip(fn.get("params") or (), fn.get("param_annos") or ()) if "AncestorInPath" in marks and not self._gap(fn, x := _bare(p))] if fam == "java" else ()          # Jenkins: 주소에 적힌 그 항목
        for no, line in self.src.inside(fn):
            st = line.strip()
            st = mask(took if odd and any(x in (took := self.stash.plain(fn, st)) for x in odd) else st, theirs)
            if not st or st.startswith(("//", "#", "*", "/*")):
                continue
            if "//" in st or fam != "go" and " # " in st:    # revoke(id) // 회원이 아니어도 된다
                st = code_only([st], lower=False).rstrip()
            if items and any((f"!{x}.hasPermission(" in st.replace(" ", "") or f"{x}.checkPermission(" in st) and not any(w in st for w in ("Item.READ", "Item.DISCOVER")) for x in items):
                r["owner_cmp"].append(_ev("code", "객체 단위 권한 검사 (주소에 적힌 항목의 권한)", fn["repo"], fn["file"], no, st))
            if OBJ_PERM_RE.search(st):
                # 객체를 넘기는 권한 검사 = 객체 단위(소유/접근) 검사: denyAccessUnlessGranted('access', $customer),
                # $this->authorize('update', $post), has_perm('x', obj), can?(:update, @ticket), policy.allows(user, obj)
                r["owner_cmp"].append(_ev("code", "객체 단위 권한 검사(voter/policy)", fn["repo"], fn["file"], no, st))
            elif fam == "ruby" and st.startswith(("authorize ", "authorize(", "authorize! ", "authorize!(")) and any(x.lstrip(" (@")[:1].islower() and ":" not in x.split("(")[0] for x in st[9:].lstrip("! (").split(",")):          # Pundit · CanCanCan: authorize @memo · authorize! :update, @memo
                r["owner_cmp"].append(_ev("code", "객체 단위 권한 검사(voter/policy)", fn["repo"], fn["file"], no, st))
            if (seen := ROLE_RE.search(_ranked(st))) and not (
                    # 역할 값을 '설정'하는 대입은 검사가 아니다: forceFill(['is_admin' => true]) / user.role = 'admin' / {role: 'admin'}
                    re.search(r"""(?i)['"]?\b(is_?admin|role|roles|is_?staff|is_?superuser|admin)\b['"]?\s*(=>|(?<![=!<>])=(?!=)|:)\s*""", st)
                    and not re.search(r"(?i)==|!=|\bif\b|\bunless\b|abort|deny|forbid|authorize|throw|raise|return\s+40|"
                                      r"has_?role|has_?any_?role|isGranted|can\(|cannot|Gate::|in_array|includes\(|\?\s*", st)):
                if not View(self.keys, fn, {}, set()).parade(no, seen.group(0).strip()):          # "isAdmin": user.is_superuser: 화면에 보여 주기만 한다
                    r["role"].append(_ev("code", "권한/역할 검사 코드", fn["repo"], fn["file"], no, st))
            elif self.learned and any(m in self.learned for m in re.findall(r"(\w+)\s*\(", st)):
                nm = next(m for m in re.findall(r"(\w+)\s*\(", st) if m in self.learned)
                r["role"].append(_ev("learned", f"프로젝트 권한 검사 함수 {nm}() ({self.learned[nm][3]}에서 학습)",
                                     fn["repo"], fn["file"], no, st))
            elif DENY_RE.search(st) and not re.search(r"(?i)40[1]|Unauthori|login|authenticat", st) and \
                    not _ERR_HELPER_RE.search(fn["name"]) and not self._config_deny(fn, no):
                # sendHttpError / handleError / errorResponse 같은 공통 오류 응답 함수의 403 은 권한 검사가 아님 (uptime-kuma)
                r["role"].append(_ev("deny", "권한 거부(403/권한 예외) 분기", fn["repo"], fn["file"], no, st))
            def who(s: str) -> bool:
                s = self.stash.plain(fn, s) if fam == "go" else s
                return bool(principal_at(s) or attached(s, fam, sent) or self.keys.seated(s, sock) or mine and any(x in mine for x, _m, _i in chains(s)))
            if fam == "go" and not who(st) and principal_at(st) and self.stash.vague(fn, st) and not st.lower().startswith(_LOGS):
                r["principal"].append(_ev("code", USED, fn["repo"], fn["file"], no, st))          # 누구인지 읽지 못한 것은 범위를 제한했다고까지는 보지 않는다
            lead = prev if prev.endswith("(") else f"{lead} {prev}"[-800:] if lead and prev.endswith(",") else ""
            if who(st) and not st.lower().startswith(_LOGS):
                r["principal"].append(_ev("code", USED, fn["repo"], fn["file"], no, st))
                # 로그인 사용자 값으로 조회 범위를 제한: filter_by(id=pid, clinic_id=current_user.clinic_id) / where owner_id = ?
                bare = listless(st)
                q = _unsaved(bare)                           # update(sites).set({ editedBy: req.user.id }).where(…): 저장할 값은 범위가 아니다
                stamp = q != st and not who(q) or coins(st)  # 로그인한 사람은 저장할 값에만 있다. 없으면 새로 적는 찾기도 저장이다
                if stamp:
                    pass
                elif ((seek := "(" if lead and _looking(lead) else "") or
                      re.search(r"\b(filter_by|filter|where|find_by|findOne|findFirst|find|get|objects\.get|get_object_or_404|first_or_404|query)\s*\(", q)) and \
                        re.search(r"[(,]\s*\w+\s*[=:]\s*[^,()]*\b(current_user|request\.user|req\.user|g\.user|user)\b", seek + q) or \
                        re.search(r"""\b(where|andWhere|whereIn|filter|eq)\(\s*['"][\w.]*(user|owner|tenant|account|org|team|"""
                                  r"""company|member|customer|clinic|author|creator)\w*['"]\s*,""", q):
                    # Eloquent/Knex/Doctrine: ->where('user_id', Auth::id())
                    r["owner_cmp"].append(_ev("code", "로그인 사용자 값으로 조회 범위 제한", fn["repo"], fn["file"], no, st))
                elif re.search(r"\b\w*(get|find|fetch|load|lookup|owned|for_owner|for_user|by_owner|by_user)\w*\s*\("
                               r"(?=[^()]*,)[^()]*\b(g\.user|current_user|request\.user|req\.user|self\.request\.user|"
                               r"\$this->getUser\(\)|Auth::id\(\)|auth\(\)->id\(\))(\.\w+)?\s*[,)]", q.replace("getattr(", "("), re.I):
                    # 식별자와 로그인 사용자를 함께 넘기는 조회 도우미: repository.get_owned(doc_id, g.user.id)
                    r["owner_cmp"].append(_ev("code", "로그인 사용자 값으로 조회 범위 제한 (도우미 인자)", fn["repo"], fn["file"], no, st))
                elif fam == "python" and ("(**{" in q or " in (" in q or " in [" in q or " in {" in q) and _held_by(q, who):
                    r["owner_cmp"].append(_ev("code", "로그인 사용자 값으로 조회 범위 제한" if "(**{" in q else BESIDE, fn["repo"], fn["file"], no, st))
                elif _derived_owner_query(q):
                    # Spring Data 파생 질의: repo.findByIdAndOwner(id, principal.getName()) — 소유자 열이 질의 조건에 들어 있다
                    r["owner_cmp"].append(_ev("code", "로그인 사용자 값으로 조회 범위 제한 (파생 질의)", fn["repo"], fn["file"], no, st))
                elif re.search(r"(@?current_(user|account|member|org\w*)|request\.user|req\.user|auth\(\)->user\(\)|"
                               r"\$request->user\(\)|Auth::user\(\))(\.|->)\w+(\(\))?(\.|->)(find|find_by!?|where|first|get|filter|all|"
                               r"exists\?|findOrFail|firstOrFail|find_or_create_by)\b", st.replace(".first()", "").replace("->first()", "")):          # 내 것 가운데 첫 번째는 보낸 번호와 관계가 없다
                    # 연관 범위 조회: current_user.tickets.find(id) / $request->user()->tickets()->findOrFail($id)
                    r["owner_cmp"].append(_ev("code", "로그인 사용자 값으로 조회 범위 제한", fn["repo"], fn["file"], no, st))
                # obj.user_id = current_user.id 같은 소유자 '대입'(생성 시 소유자 지정)은 비교가 아니다
                # (CVE-2021-3987 calibre-web create_shelf: 대입을 소유자 비교로 오인해 권한 검사 누락을 놓침)
                owner_assign = (re.match(r"^[\w.\[\]'\"$>-]+\s*(?<![=!<>])=(?!=)", st)
                                and not re.search(r"==|!=|\b(filter|filter_by|where|find|get|query|if)\b", st))
                # null/true/false 와의 비교(로그인 여부·플래그 확인)는 소유자 비교가 아니다
                # (kimai: if (null !== $query->getCurrentUser()) / if ($this->initializedFromUser === false))
                # 자기 자신 배제: if (expense.EmployeeId == CurrentEmployeeId) return BadRequest("cannot approve your own")
                # — 같을 때 거부하는 조건은 '남의 것'을 허용하는 검사라 소유/권한 제한이 아니다
                self_excl = bool(re.search(r"(?<![!=<>])===?(?!=)", st) and not re.search(r"!==?|!\s*[\w(]|\bnot\b|\bis\s+not\b|\|\||&&|\band\b|\bor\b", st) and
                                 re.search(r"(?i)\b(return\s+(BadRequest|Conflict|Forbid|UnprocessableEntity|Problem)\w*\(|throw\b|raise\b|"
                                           r"abort\(|return\s+res\.status\(4\d\d|return\s+response\(.*4\d\d|ValidationProblem)", st))
                # 비교/조회 문맥이 있어야 비교: 키워드 인자·사전 항목으로 넘기는 것(update_meta(..., user_id=user.id) /
                # {"user_id": user.id})은 생성·기록용 값 전달이지 대상 객체를 거르는 조건이 아니다 (CVE-2026-44504 Aegra)
                cmp_ctx = self._cmp_context(bare)
                alike = fam == "php" and ("->is($" in st or "->isNot($" in st)          # $request->user()->is($letter->author) or abort(404)
                if not stamp and not owner_assign and not self_excl and not _LITERAL_CMP_RE.search(st) and (cmp_ctx or alike) and \
                        (alike or OWNER_CMP_RE.search(bare) or re.search(r"(==|!=|equals\(|\b(?:if|unless)\b)", bare)) and not only_role(st, mine) and not row.idle(no, pvars, st):
                    r["owner_cmp"].append(_ev("code", BESIDE, fn["repo"], fn["file"], no, st))
            elif OWNER_CMP_RE.search(_STR_LIT.sub('""', st)) and re.search(r"\b(if|unless|abort|throw|raise|assert)\b", st) and \
                    not _LITERAL_CMP_RE.search(st) and not self._presence_only(st) and not row.idle(no, pvars, st):
                r["owner_cmp"].append(_ev("code", NAMED, fn["repo"], fn["file"], no, st))          # 정말 로그인한 사람을 보는지는 profile 이 whose 에 다시 묻는다
            elif pvars and self._pvar_owner_cmp(st, pvars, prev) and not _LITERAL_CMP_RE.search(st):
                # 로그인 사용자에서 꺼낸 지역 변수와 객체 소유자 필드 비교 ($profile = Auth::user()->profile; …
                # abort_if($profile->id !== $status->profile_id, 404)) — 조건이 다음 줄로 넘어간 경우 포함
                r["owner_cmp"].append(_ev("code", "로그인 사용자(지역 변수)와 소유자 비교", fn["repo"], fn["file"], no, st))
            if _sql_owner_scope(st, pvars):
                # SQL 조건 문자열에 소유자 열이 있고 값으로 로그인 사용자(또는 거기서 꺼낸 지역 변수)를 넘김:
                # db.Where("id = ? AND owner_id = ?", c.Param("id"), uid)
                r["owner_cmp"].append(_ev("code", "로그인 사용자 값으로 조회 범위 제한 (SQL 조건)", fn["repo"], fn["file"], no, st))
            am = re.match(r"^\$?(\w+)\s*:?=(?!=)", st)                    # Go 의 짧은 선언(uid := …) 포함
            if am and (principal_at(rest := st.split("=", 1)[1]) or attached(rest, fam, sent) or self.keys.seated(rest, sock) or mine and any(x in mine for x, _m, _i in chains(rest))):
                pvars.add(am.group(1))
            prev = st
            if STATE_CHECK_RE.search(st) and re.search(r"\b(if|unless|switch|case|when|assert|require|abort|throw|raise)\b|\?", st):
                r["state_check"].append(_ev("code", "상태/세션 값 확인 조건", fn["repo"], fn["file"], no, st))
            for rx in SESSION_WRITE_RES:
                for m in rx.finditer(st):
                    r["sess_w"].append(_ev("session-write", f"세션 '{m.group(1)}' 저장", fn["repo"], fn["file"], no, st) | {"key": m.group(1)})
            for rx in SESSION_READ_RES:
                for m in rx.finditer(st):
                    if m.group(1) in ("id", "user", "getAttribute"):
                        pass
                    r["sess_r"].append(_ev("session-read", f"세션 '{m.group(1)}' 읽기", fn["repo"], fn["file"], no, st) | {"key": m.group(1)})
        # 클래스 단위 어노테이션
        c = self.cls_by_fid.get(fid)
        if c:
            for cc in g._worded(g._chain_of(c), fn):
                ct = " ".join(f"@{a['name']}({' '.join(map(str, a.get('args', [])))})" for a in cc["annotations"])
                if ROLE_RE.search(_ranked(ct)):
                    r["role"].append(_ev("class-annotation", f"클래스 {cc['name']} {ct[:150]}", cc["repo"], cc["file"], cc["line"], ct[:200]))
                pc = (cc.get("attrs") or {}).get("permission_classes", "")
                if pc and (ROLE_RE.search(pc) or self._drf_role_classes(f"@permission_classes({pc})")):
                    r["role"].append(_ev("drf", f"{cc['name']}.permission_classes = {pc}", cc["repo"], cc["file"], cc["line"]))
        self._scan_cache[at] = r
        return r

    _DRF_AUTH_ONLY = {"IsAuthenticated", "AllowAny", "IsAuthenticatedOrReadOnly", "TokenHasReadWriteScope", "HasAPIKey"}

    @classmethod
    def _drf_role_classes(cls, annos: str) -> list:
        """DRF @permission_classes([...]) 중 로그인 여부만 보는 기본 클래스(IsAuthenticated/AllowAny)가 아닌 프로젝트 권한 클래스
        (IsInstructor / IsTeacherOrAdmin 등) — 역할 검사로 본다"""
        out = []
        for m in re.finditer(r"@permission_classes\(\s*\[?\s*\(?([^)\]]*)", annos):
            for nm in re.findall(r"(?:\w+\.)*(\w+)", m.group(1)):
                if re.match(r"^[A-Z]\w+$", nm) and nm not in cls._DRF_AUTH_ONLY and not nm.startswith("IsAuthenticated"):
                    out.append(nm)
        return out

    _AWS_CMD = {v + s + "Command": op for op, vs in (("read", ("Get", "Query", "Scan", "BatchGet", "TransactGet")), ("write", ("Put", "Update", "Delete", "BatchWrite", "TransactWrite")))
                for v in vs for s in ("", "Item", "Items", "Object")}
    _DJ_READ = {"values", "values_list", "annotate", "order_by", "exclude", "latest", "earliest", "only", "defer", "prefetch_related", "select_related", "iterator", "distinct", "aget", "using"}
    _DYNAMO = re.compile(r"(?i)dynamo|ddb|docclient|documentclient|(?:^|_|\.)table$")
    _SQL_BODY = {"select": " from ", "insert": " into ", "update": " set ", "delete": " from ", "merge": " into ", "replace": " into ", "with": " as ", "call": "(", "exec": " "}

    @classmethod
    def _sql_op(cls, text: str) -> str:
        """SQL 문으로 시작하는 글이면 read · write, 아니면 "" """
        t = text.lstrip().lower()
        q = next((i for i, ch in enumerate(t[:3]) if ch in "\"'`"), -1)               # f"…" · r'…' · $@"…" 의 앞 글자까지
        if q >= 0 and t[q:q + 12].lstrip("\"'` \n\t(")[:2] == "--":      # 이름표를 먼저 적은 것(sqlc): `-- name: GetPlot :one
            t = t[:q + 1] + _uncommented(t[q:].lstrip("\"'` \n\t("))
        w = t[q:].lstrip("\"'` \n\t(").split(None, 1)[:1] if q >= 0 and not t[:q].strip("frub@$") else []
        low = " " + " ".join(t.split()) + " " if w and w[0] in cls._SQL_BODY else ""
        if not low or cls._SQL_BODY[w[0]] not in low:
            return ""
        w = w[0]
        return "read" if w == "select" or w == "with" and not any(x in low for x in (" insert into ", " update ", " delete from ")) else "write"

    _JSON_WORK = frozenset(("readvalue", "readvalues", "readtree", "writevalue", "writevalueasstring", "writevalueasbytes", "convertvalue", "treetovalue", "valuetotree"))

    _FILL = frozenset(("add", "addall", "addrange", "remove", "removeall", "removeif", "removerange", "removeat"))
    _BOXES = ("{}", "[]", "()", "set(", "dict(", "list(", "defaultdict(", "ordereddict(", "counter(", "deque(", "new map", "new set", "new weakmap", "new weakset", "array(", "make(", "map[", "mutablelistof(", "mutablemapof(", "mutablesetof(")
    _STORE_TYPE = re.compile(r"(?i)repo|dao|mapper|store|session|context|\bdb|database|connection|client|template|manager|queue|service")

    def _own_box(self, fid: str, name: str, low: str) -> bool:
        """이 함수에서 새로 만든 목록 · 표에 담는 것인가: model = new ListBoxModel(); model.add(…) · cache = new Set(); cache.add(id). 저장소의 자료는 그대로다"""
        name, fn = name.lstrip("$"), self.g.funcs[fid]
        texts = [" ".join((a.get("text") or "").split()).lower() for a in (fn.get("assigns") or {}).get(name) or ()] if name.isidentifier() and name not in (fn.get("params") or ()) else ()
        return bool(texts) and all(t.startswith(self._BOXES) and low not in ("save", "insert") or low in self._FILL and t.startswith("new ") and not self._STORE_TYPE.search(t.partition("(")[0]) for t in texts)

    def _not_store(self, fid: str, c: dict, nm: str) -> bool:
        """자료 저장소가 아니라 JSON 변환기나 HTTP 를 부르는 도구인가: mapper.readValue(…), HttpClients.createDefault(), client.newCall(req).execute()"""
        if nm.lower() in self._JSON_WORK:
            return True
        recv = c["recv"] or ""
        if "newCall(" in recv or self._own_box(fid, recv, nm.lower()):
            return True
        if not nm.lower().startswith(("create", "execute")):
            return False
        root = recv.split("(")[0].removeprefix("this.").split(".")[0]
        t = (self.g.funcs[fid].get("local_types") or {}).get(root) or ((self.cls_by_fid.get(fid) or {}).get("fields") or {}).get(root) or ""
        return "http" in f"{root} {t}".lower()

    def data_calls(self, fid: str) -> list[dict]:
        if fid not in self._data_cache:
            self._data_cache[fid] = self._data_calls(fid)
        return self._data_cache[fid]

    def _data_calls(self, fid: str) -> list[dict]:
        g, out = self.g, []
        for c in g._calls_by_caller.get(fid, []):
            nm = c["name"].split(".")[-1]
            idx = self.nos.of(c)
            stmt = g.statement(fid, idx, True)
            if stmt:                                         # 이름이 무엇이든(orderMapper.cancel) XML 에 적힌 구문이 하는 일을 따른다
                out.append({"op": "read" if stmt["tag"] == "select" else "write", "call": c, "idx": idx})
                continue
            sql = "" if _LOG_CALL.search((c["recv"] or "") + "." + nm) else next((op for a in c["args"][:3] if (op := self._sql_op(a.get("text") or ""))), "")
            if not sql and c["recv"] and g.funcs[fid]["lang"] == "go" and nm.lower().startswith(("get", "select", "exec", "query", "must", "named", "prepare")):
                sql = self._sql_op(self.keys._sql(g.funcs[fid], c))          # h.db.Get(&plot, onePlot, id)
            if not sql and nm in ("select", "update", "delete", "insert", "upsert") and g.funcs[fid]["lang"] in ("javascript", "typescript", "tsx") and (c["recv"] or "").rpartition(".")[2].startswith("from("):
                sql = "read" if nm == "select" else "write"      # supabase.from("docs").update({…})
            if not sql and nm == "send" and c["args"]:           # db.send(new UpdateCommand({…}))
                sql = self._AWS_CMD.get((c["args"][0].get("text") or "").partition("(")[0].split(" ")[-1].rsplit(".", 1)[-1], "")
            if not sql and nm in ("put", "put_item", "putItem", "get_item", "getItem", "scan", "transact_write_items", "transactWrite", "batchWrite") and \
                    self._DYNAMO.search(c["recv"] or ""):
                sql = "read" if nm in ("get_item", "getItem", "scan") else "write"
            if sql:                                          # csv("SELECT …") · execute_values(cur, "INSERT …", rows): 도우미의 이름이 무엇이든 DB 를 건드린다
                out.append({"op": sql, "call": c, "idx": idx})
                continue
            tgt_kinds = {g.funcs[e["dst"]]["kind"] for e in g.fwd_by_call(fid).get(idx, ()) if e["dst"] in g.funcs}
            dao = bool(DAO_RECV_RE.search(c["recv"] or "")) or "mybatis" in tgt_kinds or "procedure" in tgt_kinds or \
                bool(re.match(r"^[A-Z]\w*$", c["recv"] or "") and g.funcs[fid]["lang"] == "php" and
                     self._is_model_class(g.funcs[fid]["repo"], c["recv"])) or \
                bool(g.funcs[fid]["lang"] in ("javascript", "typescript", "tsx") and
                     (re.match(r"^[A-Z]\w*$|^prisma\.\w+$|^(db|models?|ctx\.(db|prisma|models?))\.\w+$", c["recv"] or "") and
                      nm in ("findByPk", "findOne", "findAll", "findById", "find", "findUnique", "findUniqueOrThrow", "findFirst",
                             "findMany", "findOneAndUpdate", "findOneAndDelete", "findByIdAndUpdate", "findByIdAndDelete", "update",
                             "updateOne", "updateMany", "destroy", "delete", "deleteOne", "deleteMany", "create", "upsert",
                             "findAndCountAll", "count", "countDocuments", "exists", "aggregate"))) or \
                bool(g.funcs[fid]["lang"] == "ruby" and ((c["recv"] or "").startswith(("policy_scope(", "authorized_scope(")) or
                                                         re.match(r"^(?:[A-Z]\w*::)*[A-Z]\w*(?:\.\w+(?:\([^()]*\))?)*$|^@?current_\w+\.\w+$", c["recv"] or "") or
                                                         len(at := (c["recv"] or "").lstrip("@").split(".")) == 2 and at[1].isidentifier() and at[0] in self.handed.signed(g.funcs[fid]["repo"])) and
                     nm in ("find", "find_by", "find_by!", "where", "all", "first", "last", "destroy", "destroy_all", "delete",
                            "delete_all", "update", "update_all", "create", "create!", "find_or_create_by", "pluck", "exists?"))
            if not dao and c["recv"]:
                # 필드 선언 타입으로 판단: private final ItemRepository items; → items.findBy…()
                root = re.sub(r"^(this|self)\.", "", c["recv"].removeprefix("$this->")).split(".")[0].split("(")[0].split("->")[0]
                cl = self.cls_by_fid.get(fid)
                ftype = next((str(t) for cc in (g._chain_of(cl) if cl else ()) if (t := (cc.get("fields") or {}).get(root))), "")          # 위 클래스에 적은 것도: class NotesController extends CrudController<Note>
                if re.search(r"(?i)(repository|repo|dao|mapper|dbcontext|context|store|template|entitymanager|session|"
                             r"querier|queries|gateway)$", ftype.split("<")[0]):
                    dao = True
            # SQLAlchemy db.get(Booking, id) / session.get(Model, id) / query(Model).get(id)
            if nm == "get" and c["args"] and re.match(r"^[A-Z]\w*$", at := (c["args"][0].get("text") or "").strip()) and not at.isupper() and \
                    ((w := (c["recv"] or "").partition("(")[0].rpartition(".")[2].lower()) in ("db", "s", "sess") or w.endswith(("session", "sessionlocal"))):
                out.append({"op": "read", "call": c, "idx": idx})
                continue
            # Eloquent: Ticket::findOrFail($id) / ActiveRecord: Ticket.find(params[:id]), current_user.tickets.find(id)
            sqltxt = " ".join(a.get("text", "") for a in c["args"][:2])
            asg = g.funcs.get(fid, {}).get("assigns") or {}

            def _var(v, depth=0):
                v = (v or "").strip()
                if depth > 2 or not re.match(r"^\$?\w+$", v):
                    return ""
                xs = asg.get(v) or asg.get(v.lstrip("$")) or []
                out = []
                for x in xs[:3]:
                    t = x.get("text", "")
                    out.append(t)
                    m = re.search(r"\(\s*(\$?\w+)\s*[,)]", t)       # $conn->prepare($sql) → $sql 의 값
                    if m and not re.search(r"(?i)\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b", t):
                        out.append(_var(m.group(1), depth + 1))
                return " ".join(out)
            if c["args"] and re.match(r"^\$?\w+$", c["args"][0].get("text", "").strip()):
                sqltxt += " " + _var(c["args"][0].get("text", ""))
            if not c["args"] and c.get("recv"):
                sqltxt = _var(c["recv"])
            raw_sql = nm in ("ExecuteSqlRaw", "ExecuteSqlRawAsync", "ExecuteSqlInterpolated", "ExecuteSqlInterpolatedAsync", "ExecuteSql",
                             "ExecuteSqlAsync", "FromSqlRaw", "FromSqlInterpolated", "SqlQuery", "SqlQueryRaw", "Execute", "ExecuteAsync",
                             "QueryAsync", "QueryFirstOrDefaultAsync", "whereRaw", "selectRaw", "statement", "unprepared")
            if (nm in ("query", "execute", "exec", "raw", "executeQuery", "executeUpdate", "executeLargeUpdate", "update", "run", "all", "get",
                       "fetchone", "fetchall", "prepare", "statement", "select", "insert", "delete") or raw_sql) and \
                    re.search(r"(?i)\b(UPDATE\s+\w+\s+SET|INSERT\s+INTO|DELETE\s+FROM|MERGE\s+INTO|REPLACE\s+INTO)\b", sqltxt):
                out.append({"op": "write", "call": c, "idx": idx})
            elif (nm in ("query", "execute", "exec", "raw", "executeQuery", "all", "get", "select", "fetchone", "fetchall", "prepare") or raw_sql) and \
                    re.search(r"(?i)\bSELECT\b[\s\S]*\bFROM\b", sqltxt):
                out.append({"op": "read", "call": c, "idx": idx})
            elif nm in ("add", "add_all", "commit", "flush", "bulk_save_objects", "bulk_insert_mappings", "bulk_update_mappings") and \
                    re.search(r"(?i)(^|\.)(session|db_session|dbsession|session\(\))$", c["recv"] or ""):
                out.append({"op": "write", "call": c, "idx": idx})         # SQLAlchemy db.session.add()/commit()
            elif g.funcs[fid]["lang"] == "ruby" and c["recv"] and re.match(
                    r"^(save|update|update_attribute|update_attributes|update_column|update_columns|increment|decrement|toggle|"
                    r"destroy|delete|touch|create|create_or_update)!?$", nm) and not re.match(r"^(params|request|response|session|cookies)\b", c["recv"]):
                out.append({"op": "write", "call": c, "idx": idx})          # ActiveRecord 인스턴스: coupon.update!(count: count + 1)
            elif self._not_store(fid, c, nm):
                continue
            elif DATA_WRITE_RE.match(nm) and (dao or nm.lower().startswith(("delete", "remove", "destroy", "save", "insert", "upsert"))):
                out.append({"op": "write", "call": c, "idx": idx})
            elif DATA_READ_RE.match(nm) and dao:
                out.append({"op": "read", "call": c, "idx": idx})
            elif nm in ("get", "get_or_none") and g.funcs[fid]["lang"] == "python" and c["args"] and self._by_model(g.funcs[fid]["repo"], c["recv"] or ""):
                out.append({"op": "read", "call": c, "idx": idx})        # Order.query.get(id) · Order.get(id=id)
            elif nm in ("get", "get_or_create", "in_bulk") and re.search(r"(^|\.)objects$|\.objects\.\w+\(.*\)$", c["recv"] or "") or nm in self._DJ_READ and (c["recv"] or "").endswith("objects"):
                out.append({"op": "read", "call": c, "idx": idx})        # Django Model.objects.get(pk=x)
            elif nm in ("get_object_or_404", "get_list_or_404", "aget_object_or_404", "aget_list_or_404"):
                out.append({"op": "read", "call": c, "idx": idx})        # 장고: get_object_or_404(Order, pk=pk)
            elif (nm.startswith(("debit", "credit", "decrease", "increase", "deduct", "withdraw", "deposit", "transfer", "charge",
                                 "refund", "consume", "reserve", "redeem", "add", "subtract", "minus", "plus", "incr", "decr",
                                 "adjust", "allocate", "release", "book", "claim", "settle")) and
                  re.search(r"(?i)repo|dao|mapper|service|store|db|repository", c["recv"] or "")):
                out.append({"op": "write", "call": c, "idx": idx})
        return out

    _CALL_NAME = re.compile(r"(?<![\w$])(\w+)(?=\s*\()")
    _CHECK_KW = re.compile(r"(?i)access|can|allow|authori[sz]e|permi|grant|policy|check|ensure|has_|is_?owner")

    # 권한 확인으로 볼 이름 (존재 확인 bug_ensure_exists / check_exists 등은 제외)
    _PERM_KW = re.compile(r"(?i)access|authori[sz]|permi|grant|policy|allow|can_|is_?owner")
    _HAS_KW = re.compile(r"(?i)level|role|perm|right")

    @classmethod
    def _has_check_call(cls, s: str, perm_only: bool = False) -> bool:
        kw = cls._PERM_KW if perm_only else cls._CHECK_KW
        return any((kw.search(m.group(1)) or perm_only and "has_" in m.group(1).lower() and cls._HAS_KW.search(m.group(1)))
                   and not re.search(r"(?i)exist", m.group(1)) for m in cls._CALL_NAME.finditer(s))

    def _switch_case_missing(self, fid, p) -> str | None:
        """switch 분기 단위 객체 권한 일관성 (CWE-862/639): 요청 값으로 고르는 switch 의 case 대부분은 같은 객체 식별자
        ($bug_id / 그 값으로 불러온 $bug)에 대한 권한 확인을 하는데, 어떤 case 는 확인 없이 그 식별자로 동작
        (MantisBT bug_actiongroup COPY: 프로젝트 권한만 보고 bug_copy($bug_id))."""
        fn = self.g.funcs[fid]
        body = self.src.body(fn)
        if not any(re.search(r"\bswitch\s*\(", l) for _n, l in body):
            return None
        asg = fn.get("assigns") or {}

        def derived(v):
            out, fr = {v}, {v}
            for _ in range(2):
                nx = {k for k, lst in asg.items() for a in lst if set(a.get("idents") or []) & fr} - out
                out |= nx
                fr = nx
            return out
        for si, (_no, line) in enumerate(body):
            if not re.search(r"\bswitch\s*\(", line):
                continue
            ind = len(line) - len(line.lstrip())
            cases, cur = [], None
            for no, l in body[si + 1:]:
                s = l.strip()
                if s.startswith("}") and len(l) - len(l.lstrip()) <= ind:
                    break
                if re.match(r"(case\b.*|default\s*):", s):
                    cur = {"line": no, "label": s[:40], "lines": []}
                    cases.append(cur)
                elif cur is not None:
                    cur["lines"].append(s)
            if len(cases) < 5:
                continue
            # 객체 식별자 후보: 확인 호출 인자로 가장 많이 쓰인 변수
            cnt = defaultdict(int)
            for c in cases:
                for s in c["lines"]:
                    if self._has_check_call(s):
                        for v in dict.fromkeys(re.findall(r"\$?\b([a-z_]\w*_id|id)\b", s)):
                            cnt[v] += 1
            if not cnt:
                continue
            v = max(cnt, key=cnt.get)
            dv = derived(v) | derived("$" + v)
            names = {x.lstrip("$") for x in dv}
            vrx = re.compile(r"\$?\b(" + "|".join(map(re.escape, sorted(names))) + r")\b")
            # switch 앞에서 이미 그 식별자로 권한을 확인함 (모든 case 를 지배) → 일관성 문제 아님
            if any(self._has_check_call(l, perm_only=True) and vrx.search(l) for _n, l in body[:si]):
                continue
            using = [c for c in cases if any(vrx.search(s) for s in c["lines"])]
            checked = [c for c in using if any(self._has_check_call(s) and vrx.search(s) for s in c["lines"])]
            missing = [c for c in using if c not in checked]
            if len(checked) >= 4 and missing and len(checked) * 4 >= len(using) * 3:
                c = missing[0]
                return (f"요청 값으로 고르는 switch 의 case {len(checked)}/{len(using)}개는 {v} 에 대한 권한 확인을 하는데 "
                        f"'{c['label']}'(L{c['line']}) 는 확인 없이 {v} 로 동작")
        return None

    _DENY = re.compile(r"\b403\b|PermissionDenied|Forbidden|AccessDenied|NotAuthori[sz]ed|Unauthori[sz]ed|not authori[sz]ed")
    _AUTHISH = re.compile(r"(?i)user|role|perm|auth|admin|owner|can|allow|access|login|session|token|grant|polic|member|staff|"
                          r"super|method|post|get|request|debug|setting|config|enable|feature|flag")
    _HDR = re.compile(r"(?:\}\s*)?(if|elif|else\s+if|else)\b")
    _TERM = re.compile(r"(return|raise|abort|throw|exit|die|continue|break)\b")

    def _conditional_check(self, fid) -> str | None:
        """경로에 따라 빠지는 권한 검사 (CWE-862, 경로 민감 누락 검사): 권한 확인(→403)이 권한과 무관한 조건
        (if plugin.requires_key:) 블록 안에만 있고, 그 블록이 끝난 뒤 공통 경로에서 같은 객체로 민감 동작을 함
        → 조건이 거짓인 경로는 검사 없이 통과 (Lemur CertificateExport: requires_key=False 플러그인은 권한 확인 생략)."""
        fn = self.g.funcs[fid]
        body = self.src.body(fn)
        if len(body) < 4 or not any(self._DENY.search(l) for _n, l in body):
            return None
        # 문서 문자열·주석 제외
        rows, in_doc = [], None
        for no, l in body[1:]:
            s = l.strip()
            if in_doc:
                if in_doc in s:
                    in_doc = None
                continue
            q = s[:3]
            if q in ('"""', "'''"):
                if s.count(q) == 1:
                    in_doc = q
                continue
            if not s or s.startswith(("#", "//", "*", "/*")):
                continue
            rows.append((no, len(l) - len(l.lstrip()), s))
        if not rows:
            return None
        base = min(r[1] for r in rows)
        for di, (dno, dind, ds) in enumerate(rows):
            if not self._DENY.search(ds):
                continue
            # 거부 줄을 감싸는 블록 머리줄 (안쪽 → 바깥쪽)
            anc, cur = [], dind
            for j in range(di - 1, -1, -1):
                no, ind, s = rows[j]
                if ind < cur and self._HDR.match(s):
                    anc.append(j)
                    cur = ind
                    if ind <= base:
                        break
                elif ind < cur:
                    cur = ind
                    if ind <= base:
                        break
            if len(anc) < 2:
                continue
            top = anc[-1]
            tno, tind, ts = rows[top]
            if tind != base or not ts.startswith("if") or self._AUTHISH.search(ts):
                continue
            inner = [rows[j][2] for j in anc[:-1]]
            if not any(self._has_check_call(s) or re.search(r"!=|==", s) and re.search(r"(?i)user|owner", s) for s in inner):
                continue
            # 최상위 if 블록의 범위와 형제 분기(elif/else)
            end, sib_deny = len(rows), False
            for k in range(top + 1, len(rows)):
                if rows[k][1] <= tind:
                    if self._HDR.match(rows[k][2]) and not rows[k][2].startswith("if"):
                        # 형제 분기: 그 안에도 거부가 있으면 양쪽 모두 검사
                        for m in range(k + 1, len(rows)):
                            if rows[m][1] <= tind:
                                break
                            if self._DENY.search(rows[m][2]):
                                sib_deny = True
                        continue
                    if rows[k][2].startswith("}") and not self._HDR.match(rows[k][2]):
                        continue
                    end = k
                    break
            if sib_deny or end >= len(rows):
                continue
            last = rows[end - 1][2]
            if self._TERM.match(last):          # 블록이 항상 끝나면 뒤쪽은 다른 동작 경로
                continue
            # 같은 함수 최상위에 다른 무조건 권한 검사가 있으면 제외
            if any(rows[k][1] == base and self._DENY.search(rows[k][2]) for k in range(len(rows)) if not (top <= k < end)):
                continue
            # 검사 조건에 쓰인 객체가 블록 뒤 공통 경로에서 호출 인자/대상으로 쓰임
            objs = {v for s in inner for v in re.findall(r"\b([a-z_]\w*)\.\w+", s)} - {"self", "this", "g", "request", "req"}
            after = [rows[k] for k in range(end, len(rows))]
            use = next(((no, s) for no, _i, s in after for v in objs
                        if re.search(r"\b" + re.escape(v) + r"\b", s) and "(" in s), None)
            if not use:
                continue
            return (f"권한 확인(L{dno})이 권한과 무관한 조건 '{ts[:60]}'(L{tno}) 블록 안에만 있음 — 조건이 거짓인 경로는 "
                    f"검사 없이 L{use[0]} '{use[1][:60]}' 에 도달")
        return None

    _TPL_FN = ("render_template", "render", "TemplateResponse", "render_to_response", "render_to_string", "get_template",
               "ExecuteTemplate", "renderFile", "template")
    _AUTH_INLINE = re.compile(r"(?i)is_authenticated|login_required|require_?login|current_user|isAuthenticated|"
                              r"ensureLoggedIn|session\[|\.user\b|check_?auth|authenticate")

    def _dynamic_template(self, fid, p) -> str | None:
        """요청 경로 값으로 고른 템플릿을 인증 없이 렌더 (CWE-306): /web/<path:filename> → render_template(filename)
        은 로그인 뒤에서만 보여야 할 화면 템플릿까지 아무나 렌더하게 함 (pyLoad). 렌더 전에 인증을 확인하면 제외."""
        fn = self.g.funcs[fid]
        path = str(p["entry"].get("path") or "")
        params = [x for x in (fn.get("params") or []) if x and x in path]
        if not params:
            return None
        body = self.src.body(fn)
        for k, (no, l) in enumerate(body[1:], 1):
            for m in self._CALL_NAME.finditer(l):
                nm = m.group(1)
                if nm not in self._TPL_FN:
                    continue
                rest = l[m.end():].lstrip()[1:].lstrip()
                j = 0
                while j < len(rest) and (rest[j].isalnum() or rest[j] == "_"):
                    j += 1
                arg = rest[:j]
                if arg not in params or rest[j:].lstrip()[:1] not in (")", ","):
                    continue
                if any(self._AUTH_INLINE.search(x) for _n, x in body[1:k]):
                    return None
                return (f"요청 경로 값 {arg} 로 고른 템플릿을 인증 없이 렌더 (L{no} {nm}({arg})) — 로그인 뒤에서만 보여야 할 "
                        "화면 템플릿까지 누구나 열람 가능")
        return None

    _AUTHZ_WORD = re.compile(r"(?i)req|request|user|session|principal|ctx|role|perm|auth|token|owner|admin|access|"
                             r"allow|grant|member|account|param|body|query|claim|scope|tenant|can|policy|acl")

    def _config_deny(self, fn, no) -> bool:
        """403 거부를 지배하는 조건이 요청·사용자·권한과 무관한 설정값만 봄 (if (!envVarsPrefix) → 403): 기능 비활성화이지 권한 검사가 아님.
        조건 변수가 함수 안에서 계산되면(ok = checkPermission(...)) 권한 검사일 수 있어 그대로 둔다."""
        ls = self.src.lines(fn["repo"], fn["file"]) or []
        cond = None
        for j in range(no - 2, max(fn["line"] - 1, no - 5), -1):
            s = ls[j].strip() if 0 <= j < len(ls) else ""
            if s.startswith(("if ", "if(", "elif ", "} else if", "else if", "unless ")):
                cond = s
                break
            if s and not s.endswith(("{", "(", ",", ":")) and j < no - 2:
                break
        if cond is None:
            return False
        if self._AUTHZ_WORD.search(cond):
            return False
        names = set(re.findall(r"[A-Za-z_$][\w$]*", cond)) - {"if", "elif", "else", "unless", "not", "and", "or", "null", "None",
                                                                 "undefined", "true", "false", "True", "False", "process", "env"}
        if not names:
            return False
        asg = set((fn.get("assigns") or {}).keys())
        return not (names & asg) and not (names & set(fn.get("params") or []))

    _QUERY_PREFIX = ("filter", "where", "find", "get", "query", "select", "fetch", "load", "lookup", "exists", "first", "owned",
                     "for_user", "for_owner", "equals")

    @classmethod
    def _cmp_context(cls, st: str) -> bool:
        """비교 연산자나 조회 호출이 있는 줄 (값 전달·대입만 있는 줄과 구분)"""
        if re.search(r"==|!=|\.eq\(|\b(if|is|unless)\b", st):
            return True
        return any(m.group(1).lower().startswith(cls._QUERY_PREFIX) for m in cls._CALL_NAME.finditer(st))

    @staticmethod
    def _presence_only(st: str) -> bool:
        """값이 있는지만 보는 조건 (if not user_id: / if ($userId === null) / unless owner): 다른 값과 비교하지 않음
        (정규식 하나로 묶으면 역추적이 커져 단계별로 검사)"""
        for m in re.finditer(r"[!=]==?", st):
            nxt = re.match(r"([\w$'\"]+)", st[m.end():].lstrip())
            if nxt and nxt.group(1) not in ("null", "None", "nil", "undefined"):
                return False
        if re.search(r"[<>]|\.equals|\.eq\(|\bin\b", st):
            return False
        m = re.search(r"\b(if|elif|unless)\b", st)
        if not m:
            return False
        rest = re.sub(r"\bis\s+not\s+None\b|\bis\s+None\b|[!=]==?\s*(?:null|None|nil|undefined)\b", " ", st[m.end():])
        rest = re.sub(r"\bnot\b|!", " ", rest).strip()
        rest = rest.lstrip("( ")
        m2 = re.match(r"\$?[\w.>-]+", rest)
        if not m2:
            return False
        tail = rest[m2.end():].lstrip(") ")
        return tail == "" or tail.startswith((":", "{", "then", "raise", "throw", "abort"))

    @staticmethod
    def _pvar_owner_cmp(st: str, pvars: set, prev: str) -> bool:
        """pvar->id / pvar.id 와 다른 객체 필드의 비교가 조건(if/abort_if/throw …) 안에 있음"""
        alts = "|".join(map(re.escape, sorted(pvars)))
        side = rf"(?<![\w$])\$?(?:{alts})(?:->|\.)\w+(?:\(\))?"
        neg = re.search(rf"{side}\s*!==?|!==?\s*{side}", st)
        pos = re.search(rf"{side}\s*===?(?!=)|(?<![!=<>])===?\s*{side}", st)
        if not (neg or pos):
            return False
        cond = re.search(r"\b(if|unless|abort\w*|throw\w*|raise|assert\w*|deny\w*)\b", st) or \
            re.search(r"\b(if|unless|abort_if|abort_unless|throw_if|throw_unless|assert)\s*\(\s*$", prev)
        if not cond:
            return False
        # '같으면 거부'(자기 자신 제외)는 소유자 제한이 아님: 같음 비교 + 거부만 있는 경우 제외
        return bool(neg) or not re.search(r"\b(abort\w*|throw\w*|raise|deny\w*)\b", st + " " + prev)

    # ------------------------------------------------------------ 입력 지점
    def inputs(self, fid: str) -> list[dict]:
        g, fn = self.g, self.g.funcs[fid]
        e = g.entries.get(fid, {})
        out, seen = [], set()

        _src = []

        def _pk_use(name):
            """ORM/DAO 기본키 조회에 그대로 쓰인 값 (objects.get(pk=x), findById(x), get_object_or_404(M, id=x))"""
            if not _src:
                _src.append((g._fn_src(fn) or "").replace(fn["name"] + "(", "(", 1))             # 처리 함수 자신의 이름(find(q))은 조회가 아니다
            if name == "pk" and ("get_object(" in _src[0] or "super()." in _src[0] or fn["name"] == "<기본 동작>" or any(f"self.{n}(" in _src[0] for n in ("retrieve", "update", "partial_update", "destroy"))):
                return True                                  # 제네릭 뷰: 주소의 pk 로 대상을 찾는 일은 get_object() 가 한다
            n = re.escape(name)
            if any(name in re.findall(r"\w+", s.partition("(")[2].split(",")[0].split(")")[0]) for s in _src[0].split("findByIdAnd")[1:]):
                return True                                  # Mongoose findByIdAndUpdate(번호, { name: 바꿀 값 }): 첫 인자만 번호다
            # Laravel findOrFail/findOrNew · Sequelize findByPk · Flask-SQLAlchemy get_or_404 / query.get
            return bool(re.search(r"\b(pk|id|\w+_id)\s*=\s*" + n + r"\b|\b(findById|findOne|getById|getOne|find|find_by_id|get_object_or_404|"
                                  r"findOrFail|findOrNew|findByPk|get_or_404|query\.get)\("
                                  r"[^)]*\b" + n + r"\b", _src[0]))

        def add(name, where, detail, line=None, typ="", whole=False, under=""):
            k = (name, where)
            if k in seen or not name:
                return
            seen.add(k)
            out.append({"name": name, "where": where, "type": typ, "detail": detail, "line": line or fn["line"],
                        # 엔티티 타입에 바인딩된 경로 변수({customer} → Customer $customer)도 객체 식별자
                        "id_like": ((keylike(name) if where in ("header", "headers", "cookie", "cookies") else bool(ID_NAME_RE.search(name)) and not _no_id(name, e.get("path") or "")) or _pk_use(name) or name in alone or
                                    (where in ("path", LIVE) and bool(re.match(r"^[A-Z]\w*$", typ or "")) and typ not in SIMPLE_TYPES))
                        and not whole, "whole": whole,
                        "state_like": bool(CLIENT_STATE_NAME_RE.match(name)), **({"under": under} if under and whole else {})})
        tool = e.get("framework") in ("mcp", "llm-tool")          # 도구의 '주소' mcp:tool:get_by_id 는 이름이지 경로 변수가 아니다
        pvars = set() if tool else set(path_vars(e.get("path", "")))
        alone = {n for n in pvars if n.lower() in ("ref", "reference", "refno", "number") and "page" not in e.get("path", "")} if len(pvars) == 1 else set()          # GET /certificates/{ref}
        for nm, no, typ in self._tool_args(fn) if tool else ():
            add(nm, "tool", f"도구 인자 {nm}", no, typ=typ)
        gave = given(fn, e) if e else []                     # 틀이 요청을 담아 주는 인자: gRPC 의 request, Firebase 의 data, Gradio 처리 함수의 인자
        for i, p in enumerate(fn.get("params", [])):
            pn = p.lstrip("$*&").split("=")[0].strip()
            if fn["lang"] == "python" and any(n == pn and all_ for n, all_, _t in gave):
                continue
            annos = dict.fromkeys((fn.get("param_annos") or [[]] * 99)[i] if i < len(fn.get("param_annos") or []) else [])          # 적힌 차례대로
            ptype = (fn.get("param_types") or {}).get(p, "") or (fn.get("param_types") or {}).get(pn, "")
            dv = (fn.get("param_defaults") or {}).get(p, "")
            if annos.keys() & INJECTED_ANNOS or ptype in NOT_INPUT_TYPES:
                continue
            if fn["lang"] == "csharp" and e.get("framework") == "graphql" and ptype and not annos:                       # HotChocolate: 서비스([Service])가 아닌 인자는 모두 질의에 적어 보낸 값이다
                add(pn, "graphql", f"{ptype} {pn} (GraphQL 인자)", typ=ptype, whole=ptype not in SIMPLE_TYPES and self._cs_param(fn["repo"], ptype) == "body")
                continue
            if fn["lang"] == "csharp" and e.get("framework") in ("aspnet", "razor-pages") and ptype and not annos and pn not in pvars:
                if how := self._cs_param(fn["repo"], ptype):
                    add(pn, how, f"{ptype} {pn} (특성 없음: {'요청 본문' if how == 'body' else '쿼리'}으로 바인딩)", typ=ptype, whole=how == "body")
                continue
            if fn["lang"] not in ("java", "kotlin") and not annos.keys() & INPUT_ANNOS.keys() and (
                    pn in NOT_INPUT_TYPES or pn in ("req", "res", "resp", "request", "response", "ctx", "next", "reply")):
                continue
            if "Depends(" in dv or fn["lang"] == "python" and ("Depends(" in ptype or "Security(" in ptype):          # user: Annotated[User, Depends(get_user)]
                continue
            hit = [a for a in annos if a in INPUT_ANNOS]
            if hit:
                one = ptype in ("string", "number", "boolean")                         # NestJS 의 @Body('orderId') orderId: string 은 본문의 한 칸이다
                add(pn, INPUT_ANNOS[hit[0]], f"@{hit[0]} {ptype} {pn}", typ=ptype, whole=hit[0] in BIND_ANNOS and not one or ptype.split("<")[0] in ("Map", "MultiValueMap", "HashMap", "LinkedHashMap"))
            elif fn["lang"] in ("java", "kotlin") and e.get("framework") == "spring" and ptype:
                add(pn, "query/form" if ptype in SIMPLE_TYPES else "form(객체 바인딩)", f"{ptype} {pn} (어노테이션 없음: 요청 파라미터로 바인딩)",
                    typ=ptype, whole=ptype not in SIMPLE_TYPES)
            elif fn["lang"] in ("java", "kotlin") and e.get("framework") == "jax-rs" and ptype and not annos:
                add(pn, "body", f"{ptype} {pn} (어노테이션 없음: 요청 본문)", typ=ptype, whole=ptype not in SIMPLE_TYPES)
            elif fn["lang"] == "python" and e and e.get("framework") not in OWN and e["framework"] != "graphql":
                core, many = _py_core(ptype)
                if core.split("[")[0].rsplit(".", 1)[-1] in _PY_GIVEN:
                    continue
                if pn in ("args", "kwargs") and e["framework"] in _BY_PATH:          # def get(self, request, *args, **kwargs): 본문이 아니라 주소에서 뽑은 값이다
                    if pn == "kwargs" and any(str(p).lstrip("*").partition(":")[0].strip() in ("request", "req") for p in fn.get("params") or ()):          # get_context_data(self, **kwargs) 의 것은 화면에 넘길 값이다
                        add(pn, "path", "주소에서 뽑은 값의 묶음 **kwargs", whole=True)
                    continue
                own = ptype and core not in SIMPLE_TYPES and core.rsplit(".", 1)[-1] not in _PY_PLAIN and \
                    not ((c := g._class(fn["repo"], core)) and any(b.rsplit(".", 1)[-1] in _PY_ENUM for b in c["bases"]))
                add(pn, "path" if pn in pvars else ("body" if own or many else "query"), f"{pn}: {ptype or '?'}", typ=ptype if many else core, whole=bool(own))
            elif pn in pvars:
                add(pn, "path", f"경로 변수 {pn}", typ=ptype)
            elif fn["lang"] == "kotlin" and e.get("framework") == "spring" and not annos:                    # 숫자·문자열은 형이 비어 있다
                add(pn, "query/form", f"{pn} (어노테이션 없음: 요청 파라미터로 바인딩)")
        for n, all_, typ in gave:
            if "." in n:                                     # 봇이 받은 글: message.content · event["text"]
                a, _, b = n.partition(".")
                if not any(x in (g._fn_src(fn) or "") for x in (n, f'{a}["{b}"]', f"{a}['{b}']")):
                    continue
            add(n, "body" if all_ else "query/form", f"{e['framework']} 이(가) 요청을 담아 준다: {typ} {n}".replace("  ", " "), typ=typ, whole=all_)
        for n, typ, _model in live_of(g).args(fn) if e.get("framework") == LIVE else ():
            add(n, LIVE, f"브라우저가 넘기는 인자 ${n}", typ=typ)
        for nm, no, text in self._own_read(fn) if e.get("framework") in ("beego", "webforms") else ():
            add(nm, "query/form", text, no)
        for n, (where, typ, how, real) in (bound_of(g).used(fn) if e else {}).items():                # 인자가 아니라 클래스의 필드로 들어오는 값
            add(n, where, how, typ=typ, under=real if where == "query/form" and "ModelDriven" not in how else "", whole=where == "body" or bool(typ) and typ.split("<")[0] not in SIMPLE_TYPES and g._class(fn["repo"], typ.split("<")[0].split(".")[-1]) is not None)
        for v in sorted(pvars, key=lambda x: ((e.get('path') or '').find(x), x)):     # 경로에 나온 순서 (set 순서는 실행마다 다름)
            add(v, "path", f"경로 변수 {{{v}}} ({e.get('path', '')})")
        for nm, v in (path_args(g._fn_src(fn) or "") if pvars and fn["lang"] in _WIRED else {}).items():                      # @Param('id') noteId: 주소의 {id} 와 noteId 는 한 값이다
            one, two = (next((i for i in out if i["name"] == x and i["where"] == "path"), None) for x in (nm, v))
            if nm != v and one is not None and two is not None and v not in (_bare(p) for p in fn.get("params") or ()):
                one["id_like"], one["wire"] = one["id_like"] or two["id_like"], v
                out.remove(two)
        if e.get("framework") == "graphql" and fn["lang"] not in ("java", "kotlin", "csharp"):
            # GraphQL resolver 인자: (parent, { id, input }, ctx, info) / def resolve_x(root, info, id) / def ping(self, host)
            ps = list(fn.get("params", []))
            skip = {"_", "parent", "_parent", "root", "obj", "_obj", "self", "cls", "info", "_info", "ctx", "context", "_ctx",
                    "_context", "args", "_args", "kwargs", "source", "_source", "req", "request", "res"}
            for i, p in enumerate(ps):
                if p.strip().startswith("{"):
                    for nm in [re.split(r"[:=]", x)[0].strip() for x in p.strip().strip("{}").split("}")[0].split(",")]:
                        if not re.match(r"^\w+$", nm):
                            continue
                        if i <= 1 or len(ps) <= 2:
                            add(nm, "graphql", f"GraphQL 인자 {nm}", whole=bool(re.match(r"(?i)^(input|data|patch|attrs|values|changes)$", nm)))
                else:
                    pn = re.sub(r"[:=].*$", "", p.lstrip("*&$")).strip()
                    if pn and pn not in skip and re.match(r"^\w+$", pn) and (fn["lang"] != "javascript" and fn["lang"] not in ("typescript", "tsx") or i >= 1):
                        if fn["lang"] in ("typescript", "tsx", "javascript") and i in (0, 2, 3):
                            continue
                        add(pn, "graphql", f"GraphQL 인자 {pn}", whole=bool(re.match(r"(?i)^(input|data|patch|attrs|values|changes)$", pn)))
        fam = "js" if fn["lang"] in ("typescript", "tsx", "javascript") else fn["lang"]
        said = [(no, self.names.fill(fn, l)) for no, l in self.src.body(fn)]
        if fam == "js" and said and fn["name"].startswith("<callback:"):          # 같은 줄의 앞쪽에 적은 미들웨어가 읽는 값은 처리 함수가 받는 값이 아니다
            said[0] = (said[0][0], said[0][1][_own_arrow(said[0][1], fn["name"])[0]:])
        for no, line in said:
            for rx, where in NAMED_INPUT_RES.get(fam, []):
                for m in rx.finditer(line):
                    if where == "destructure":
                        for nm in re.split(r"\s*,\s*", m.group(1)):
                            nm = nm.split(":")[0].split("=")[0].strip()
                            if re.match(r"^\w+$", nm):
                                add(nm, m.group(2), line.strip(), no)
                    elif m.lastindex and m.lastindex >= 2:
                        add(m.group(2), where or m.group(1).lower(), line.strip(), no)
                    else:
                        add(m.group(1), where or "request", line.strip(), no)
            if WHOLE_BODY_RE.search(re.sub(r"^.*?[=(,]\s*", "", line.strip()).rstrip(");,")) or \
                    re.search(r"(req\.body|request\.body|\$request->all\(\)|\$_POST\b|request\.json\b|request\.data\b)(?![.\[\w])", line) or \
                    re.search(r"\$request->(all|except|input|post)\(\s*(\[[^\]]*\])?\s*\)", line):
                add("(요청 본문 전체)", "body", line.strip(), no, whole=True)
        if fam == "js":                                      # const { body } = req
            for lst in (fn.get("assigns") or {}).values():
                for a in lst:
                    if a.get("part") == "body" and (a.get("text") or "").split(" as ")[0].strip() in ("req", "request", "ctx.request"):
                        add("(요청 본문 전체)", "body", f"{{ body }} = {a['text']}", a["line"], whole=True)
        have, body = {o["name"] for o in out}, said
        if fam == "go" and e:                                # var req OrderReq; c.ShouldBindJSON(&req)
            for v, t, text, no in self._go_bodies(fn):
                how = "query" if "Query" in text else "path" if "Uri" in text or "Params" in text else "header" if "Header" in text else "body"
                add(v, how, f"{'struct{…}' if '@' in t else t} {v} ({text[:60]})", no, typ=t, whole=True)
        fiber = any("fiber" in str(t) for t in (fn.get("param_types") or {}).values())
        for no, line in body:
            for nm, where in named(line, fn["lang"], fiber):
                if nm not in have:
                    add(nm, where, line.strip(), no)
        boxes = self._boxes(fn, out) if e else {}
        for no, line in body if boxes else ():
            for nm, where in fields(line, boxes) if any(has(line, b) for b in boxes) else ():
                if nm not in have:
                    add(nm, where, line.strip(), no)
        if fam == "js" and body:
            text = "\n".join(l for _n, l in body)
            for nm, where, at in pulled(text, boxes):
                if nm not in have:
                    no = body[0][0] + text.count("\n", 0, at)
                    add(nm, where, self.src.lines(fn["repo"], fn["file"])[no - 1].strip(), no)
        if spare := [o for o in out if o["where"] == "path" and o["name"] in (fn.get("param_defaults") or {})] if fn["lang"] == "python" else ():
            text = "\n".join(l.partition("#")[0] for _n, l in self.src.inside(fn))          # def post(self, request, order_id=None): 한 클래스가 /orders 와 /orders/{번호} 를 함께 맡으면 쓰지 않는 기능에도 적는다
            for o in spare if not any(w in text for w in ("self.", "super(", "kwargs", "locals(")) else ():
                if o["name"] not in re.findall(r"\w+", text):
                    o["id_like"], o["unread"] = False, True
        return out

    _GO_PIPE = ("ReadAll", "NewDecoder", "LimitReader", "MaxBytesReader", "NewReader", "NewBuffer", "NewBufferString", "TeeReader", "GetRawData", "Body", "PostBody", "[]byte", "string", "BodyRaw")

    def _go_from(self, fn: dict, a: dict, deep: int = 0) -> bool:
        """채우는 데 쓴 값이 요청에서 왔는가: body, _ := io.ReadAll(r.Body); json.Unmarshal(body, &req). 다른 서버의 응답을 읽은 것은 아니다"""
        if a.get("sources"):
            return True
        for v in a.get("idents") or () if deep < 3 else ():
            for x in (fn.get("assigns") or {}).get(v) or ():
                head = (x.get("text") or "").split("(")[0].rpartition(".")[2]
                if x is not a and not x.get("fills") and head in self._GO_PIPE and self._go_from(fn, x, deep + 1):
                    return True
        return False

    def _go_bodies(self, fn: dict, deep: int = 0) -> list:
        """요청으로 채운 변수 → [(이름, 형, 채운 식, 줄)]. 채워서 돌려주는 함수를 부른 것도 본다: req, err := parseOrder(c)"""
        out, types, first = [], fn.get("local_types") or {}, {}
        for v, lst in (fn.get("assigns") or {}).items():
            for a in lst if v.isidentifier() else ():
                t = types.get(v) or ""
                if a.get("fills"):
                    if self._go_from(fn, a) and (not t or t not in SIMPLE_TYPES and t not in ("error", "Token", "Claims")):
                        out.append((v, t, a["fills"], a["line"]))
                        break
                elif a.get("from_cid") and deep < 2 and first.setdefault(a["from_cid"], v) == v:              # req, err := … 의 err 는 아니다
                    f = next((self.g.funcs[e["dst"]] for i, es in self.g.fwd_by_call(fn["id"]).items() if i is not None and self.g.calls[i].get("cid") == a["from_cid"] for e in es if e["dst"] in self.g.funcs), None)
                    b = next((b for b in self._go_bodies(f, deep + 1) if b[1] and b[1] == f.get("ret")), None) if f is not None and f["lang"] == "go" and f["id"] != fn["id"] and f.get("ret") else None
                    if b:
                        out.append((v, b[1], b[2], a["line"]))
                        break
        return out

    def _own_read(self, fn: dict) -> list:
        """요청을 자기 메서드나 화면의 칸으로 읽는 틀 → [(이름, 줄, 식)]. beego 의 c.GetString("id") · c.Ctx.Input.Param(":id"), 웹폼의 txtAmount.Text"""
        out = []
        for no, line in self.src.body(fn):
            for m in _OWN_BEEGO.finditer(line) if fn["lang"] == "go" else ():
                out.append((m.group(1).lstrip(":"), no, line.strip()))
            i = line.find(".Text") if fn["lang"] == "csharp" else -1
            i = i if i > 0 or fn["lang"] != "csharp" else line.find(".SelectedValue")
            if i > 0:
                nm = line[:i].split("(")[-1].split()[-1:] or [""]
                if nm[0].isidentifier() and not nm[0].lower().startswith(("lbl", "label", "lit", "btn", "button", "lnk", "this")) and "=" not in line[i:].split(";")[0].replace("==", "").replace("!=", "")[:9]:
                    out.append((nm[0], no, line.strip()))
        return out

    _TOOL_BOX = frozenset(("params", "arguments", "args", "input", "inputs"))

    def _tool_args(self, fn: dict) -> list:
        """AI 도구가 받은 값의 이름 → [(이름, 줄, 형)]. 파이썬의 name: str 은 함수 인자가 곧 도구 인자라 여기서 보지 않는다.
        async ({ noteId }, extra) · args.noteId · const { noteId } = args · request.GetString("note_id") · in.NoteID · arguments["note_id"]"""
        lang, ps, types = fn["lang"], fn.get("params") or [], fn.get("param_types") or {}
        if lang in ("java", "kotlin", "csharp"):
            return [(p, fn["line"], types.get(p) or "") for p in ps if (types.get(p) or "").split("<")[0].rstrip("?") in SIMPLE_TYPES | _CS_SIMPLE]
        js = lang in ("typescript", "tsx", "javascript")
        out, roots = [], set()
        for p in ps[:1] if js else ps:
            if js and p.lstrip().startswith("{"):
                out += [(nm, fn["line"], "") for x in p.strip().strip("{}").split("}")[0].split(",") if (nm := x.split(":")[0].split("=")[0].strip()).isidentifier()]
            elif js or lang == "go" and types.get(p, "").split(".")[-1] not in ("Context", "Writer", "ResponseWriter") or p in ("arguments", "args", "params", "kwargs", "**kwargs", "input"):
                roots.add(p.lstrip("*&"))

        def rest(text):
            """받은 값에서 꺼낸 자리들. 꺼내지 않고 통째로 옮기면 빈 이름"""
            for k, (root, mem, at) in enumerate(chains(text)):
                if root in roots:
                    n = next((i for i, (m, _how) in enumerate(mem) if m.lower().removeprefix("get") not in self._TOOL_BOX), len(mem))
                    if n < len(mem) and mem[n][1] != "()" and (n or mem[n][1] != "." or not types.get(root, "").endswith("Request") and root not in ("request", "req")):
                        yield mem[n][0]
                    elif n == len(mem) and not k and not at:
                        yield ""
        for _ in range(2):                                   # args := request.GetArguments() 다음에 args["id"]
            for v, lst in (fn.get("assigns") or {}).items():
                for a in lst:
                    if "" in rest((a.get("text") or "").strip()):
                        if a.get("part"):
                            out.append((a["part"], a["line"], ""))
                        elif not v.startswith("<"):
                            roots.add(v)
        for no, line in self.src.body(fn) if roots else ():
            out += [(nm, no, "") for nm in rest(line) if nm]
        return out

    def _cs_param(self, repo: str, typ: str) -> str:
        """특성을 붙이지 않은 ASP.NET 인자가 요청의 어디에서 오나. 주입받는 부품이면 "" """
        t = typ.rstrip("?").split("<")[0].split(".")[-1]
        if t in _CS_SIMPLE:
            return "query"
        c = self.g._class(repo, t)
        if c is None or c["kind"] == "interface" or c["bases"] and any(b.split("<")[0].endswith(("Context", "Service", "Client", "Base")) for b in c["bases"]) or \
                t.endswith(("Service", "Repository", "Context", "Db", "Store", "Client", "Factory", "Manager", "Handler", "Provider", "Logger", "Cache", "Validator", "Settings", "Options", "Accessor")):
            return ""
        own = [self.g.funcs[m]["name"] for m in c["methods"]]
        return "body" if (c.get("fields") or c["kind"] == "record") and sum(not n.startswith(("<", "get", "set", "To", t)) for n in own) <= 2 else ""

    # ------------------------------------------------------------ 객체 전체가 쓰기까지 가는지
    def whole_flow(self, fid: str, var: str, depth=0, seen=None) -> list[dict]:
        """var(요청 객체 전체)가 저장/복사 호출로 그대로 전달되는 경로."""
        g = self.g
        seen = seen or set()
        if (fid, var) in seen or depth > MAX_REACH:
            return []
        seen.add((fid, var))
        fn = g.funcs.get(fid)
        if not fn:
            return []
        names = {var}
        for _ in range(3):   # 대입 별칭: x = req / Member m = mapper.map(req, Member.class)
            for v, lst in fn.get("assigns", {}).items():
                if v in names:
                    continue
                for a in lst:
                    t = a.get("text", "").strip()
                    if t in names or any(re.search(rf"\b(map|convert\w*|toEntity|to_entity|from\w*|of|copy\w*|"
                                                   rf"model_validate|parse_obj|create)\s*\(\s*{re.escape(n)}\b", t) for n in names) \
                            or any(re.match(rf"^{re.escape(n)}\.(to\w*|dict|model_dump|get\w*Entity|build)\(\)$", t) for n in names):
                        names.add(v)
        out = []
        for c in g._calls_by_caller.get(fid, []):
            idx = self.nos.of(c)
            whole_args = [j for j, a in enumerate(c["args"])
                          if a.get("text", "").strip().lstrip("*.").strip() in names or
                          _spread(a.get("text") or "") & names or
                          any(re.match(rf"^\*\*{re.escape(n)}(\.dict\(\)|\.model_dump\(\))?$", a.get("text", "").strip()) for n in names) or
                          any(re.match(rf"^{re.escape(n)}\.(dict|model_dump|toEntity|to_entity|toDomain)\(\)$", a.get("text", "").strip()) for n in names)]
            if not whole_args and c["recv"].strip() in names and re.match(r"(?i)^(save|update|insert|persist|merge|create|fill|forceFill)$", c["name"]):
                whole_args = [-1]
            if not whole_args:
                continue
            nm = c["name"].split(".")[-1]
            step = _ev("flow", f"{self.label(fid)}: {c['recv'] + '.' if c['recv'] else ''}{nm}(...)", fn["repo"], fn["file"], c["line"], c["code"])
            internal = [e for e in g.fwd_by_call(fid).get(idx, ()) if e["type"] == "call"
                        and g.funcs.get(e["dst"], {}).get("has_body", True) and g.funcs.get(e["dst"], {}).get("kind") != "mybatis"]
            if internal:
                for e in internal:
                    tf = g.funcs[e["dst"]]
                    for j in whole_args:
                        if 0 <= j < len(tf["params"]):
                            for sub in self.whole_flow(e["dst"], tf["params"][j].lstrip("$*&").split("=")[0].strip(), depth + 1, seen):
                                out.append({"steps": [step] + sub["steps"], "sink": sub["sink"], "over": sub.get("over")})
                continue
            if re.match(r"(?i)^(copyProperties|copy|map|convertValue|assign|merge|update\w*|save\w*|insert\w*|persist|"
                        r"create\w*|fill|forceFill|upsert\w*|bulkCreate|insertMany|set\w*All|populate|patch\w*|"
                        r"model_validate|from_orm|setAttributes|setFromArray|bind)$", nm) or \
                    (DATA_WRITE_RE.match(nm) and DAO_RECV_RE.search(c["recv"] or "")):
                out.append({"steps": [step], "sink": f"{c['recv'] + '.' if c['recv'] else ''}{nm}", "over": nm.lower() in _BY_KEY and len(c["args"]) == 1 and fn["lang"] in ("typescript", "tsx", "javascript", "java", "kotlin")})
                continue
            for e in g.fwd_by_call(fid).get(idx, ()):
                if e["type"] != "call":
                    continue
                tf = g.funcs.get(e["dst"])
                if not tf:
                    continue
                for j in whole_args:
                    if 0 <= j < len(tf["params"]):
                        for sub in self.whole_flow(e["dst"], tf["params"][j].lstrip("$*&").split("=")[0].strip(), depth + 1, seen):
                            out.append({"steps": [step] + sub["steps"], "sink": sub["sink"], "over": sub.get("over")})
        return out[:5]

    # ------------------------------------------------------------ DTO 필드
    def dto_fields(self, repo: str, tname: str) -> tuple[dict, list, dict] | None:
        """(필드 -> 타입, 제외 필드 [(이름, 이유)], 클래스 정보)"""
        g = self.g
        t = re.sub(r"<.*", "", tname or "").split(".")[-1].strip("[]? ")
        if not t or t in SIMPLE_TYPES:
            return None
        c = g._class(repo, t)
        if c is None:
            cands = g.classes_by_name.get(t, [])
            c = cands[0] if len(cands) == 1 else None
        if c is None:
            return None
        fields, excluded = {}, []
        for cc in reversed(g._chain_of(c)):
            ign = []
            for a in cc["annotations"]:
                if a["name"] == "JsonIgnoreProperties":
                    ign += re.findall(r"\"(\w+)\"", " ".join(map(str, a.get("args", []))) + " " + " ".join(map(str, a.get("kv", {}).values())))
            for f, ft in cc["fields"].items():
                fa = cc.get("field_annos", {}).get(f, [])
                an = {a["name"] for a in fa}
                txt = " ".join(" ".join(map(str, a.get("args", []))) + " " + " ".join(map(str, a.get("kv", {}).values())) for a in fa)
                if an & DTO_IGNORE_ANNOS or "READ_ONLY" in txt or f in ign:
                    excluded.append((f, ", ".join(sorted(an & DTO_IGNORE_ANNOS)) or ("READ_ONLY" if "READ_ONLY" in txt else "JsonIgnoreProperties")))
                    continue
                if re.match(r"^(static|final)\b", ft or "") or f.isupper():
                    continue
                fields[f] = ft
            for f, ft in (cc.get("shape") or {}).items():    # class OrderIn(BaseModel): order_id: int
                if not f.startswith(("_", "model_")) and not f.isupper() and "ClassVar" not in ft:
                    fields.setdefault(f, ft)
        return fields, excluded, c

    def wire_names(self, c: dict, how: str = "json") -> dict:
        """필드 이름 → 요청에 적는 이름: @JsonProperty("order_no"), [JsonPropertyName("order_no")], `json:"order_no"`. 받지 않는 필드(`json:"-"`)는 "" """
        out = {}
        for cc in reversed(self.g._chain_of(c)):
            for f, annos in (cc.get("field_annos") or {}).items():
                for a in annos:
                    if a["name"] in ("JsonProperty", "SerializedName", "JsonPropertyName", "SerialName", "Json", "XmlElement") or a["name"] == how:
                        v = next((str(x).strip().strip('"') for x in [*(a.get("args") or []), *((a.get("kv") or {}).get(k) or "" for k in ("value", "name", "PropertyName"))] if x), "")
                        if v == "-" or v.replace("_", "a").replace("-", "a").replace(".", "a").isalnum():
                            out[f] = "" if v == "-" else v
        return out

    def frontend_fields(self, fid: str) -> list[dict]:
        """이 진입점을 부르는 프론트(또는 다른 서비스) 호출이 보내는 본문 필드."""
        g, out = self.g, []
        for e in g.rev.get(fid, []):
            if e["type"] != "http" or e.get("call_idx") is None:
                continue
            c = g.calls[e["call_idx"]]
            caller = g.funcs.get(c["caller"], {})
            keys, spread, texts = set(), False, []
            for a in c["args"][1:]:
                texts.append(a.get("text", ""))
                for ident in a.get("idents", [])[:3]:
                    for asg in caller.get("assigns", {}).get(ident, [])[:2]:
                        texts.append(asg.get("text", ""))
            for t in texts:
                k, sp = _object_keys(t)
                keys |= k
                spread = spread or sp
            out.append({"repo": caller.get("repo"), "file": caller.get("file"), "line": c["line"], "code": c["code"],
                        "fields": sorted(keys), "dynamic": spread or not keys, "frontend": bool(e.get("frontend"))})
        return out

    # ------------------------------------------------------------ 외부 경로
    def external_paths(self, fid: str) -> list[str]:
        g = self.g
        e, ex = g.entries.get(fid, {}), g.exposure.get(fid, {})
        out = []
        for m in (g.addr_ways.get(fid) or {}).get((e.get("method"), e.get("path"))) or ex.get("matches", []):      # 주소가 여럿이면 대표 주소로 들어오는 길
            out.append(m.get("outer") or "/")
        if not out and e.get("framework") in ("spring", "webflux", "spring-xml", "jaxrs", "servlet") and (e.get("path") or "").startswith("/"):
            ctx = g.context_path(e["repo"], e.get("file") or g.funcs[fid]["file"])
            out += [ctx + e["path"]] if ctx else []
        return sorted(set(out))[:5]

    # ------------------------------------------------------------ 메인
    # 테스트류 경로는 운영 공격면이 아니다 (예제·문서는 제외하지 않는다 — 정답이 예제 코드인 CVE 가 있다)
    # 경로 범위 자원에 대한 인가 의존성 (require_workspace_member 류) — 객체 수준 인가로 본다
    _DEP_AUTHZ_RE = re.compile(r"(?i)require|ensure|verify|check|assert|current|authoriz|member|access")
    _DEP_WORD_RE = re.compile(r"[a-z]{4,}")

    def run(self, ckpt_dir=None) -> list[dict]:
        """ckpt_dir 를 주면 진입점 프로파일을 500개 단위로, 최종 후보는 끝난 뒤 한 번 logic_ckpt.sqlite 에 저장 —
        다시 돌릴 때 (같은 입력이면) 이어서 하거나 통째로 건너뛴다"""
        g = self.g
        fids = [fid for fid in g.entries if fid in g.funcs]
        ck = None
        if ckpt_dir:
            from .ckpt import open_named
            ck = open_named(ckpt_dir, g, fids, "logic_ckpt.sqlite", "logic")
        profiles, failed = {}, len(FAULTS)
        reused = 0
        for i, fid in enumerate(fids):
            hit, p = ck.get(fid) if ck is not None else (False, None)
            if hit and isinstance(p, dict):
                p["entry"], p["auth"] = g.entries[fid], g.auth.get(fid) or {"status": "UNKNOWN", "evidence": []}
                reused += 1
            else:
                p = None
                with spared("주소 읽기", g.entries[fid]):
                    p = self.profile(fid)
                if p is None:                                # 이 주소만 빼고 나머지를 본다
                    continue
                if ck is not None:
                    ck.add(fid, {k: v for k, v in p.items() if k not in ("entry", "auth")})
            profiles[fid] = p
            if (i + 1) % 2000 == 0:
                print(f"[logic] 진입점 프로파일 {i + 1:,}/{len(fids):,}" + (f"  (저장분 재사용 {reused:,})" if reused else ""))
        if ck is not None:
            ck.flush()
            if reused:
                print(f"[logic] 중간 저장에서 진입점 프로파일 {reused:,}/{len(fids):,}개 재사용")
        self._profiles = profiles
        for p in profiles.values():
            p["signed"] = p["auth"].get("signed")
        for step in (self._siblings, self._same_data, self.claims.spread):
            with spared(step.__name__):
                step(profiles)
        if ck is not None:
            final = ck.get_meta("final")
            if final:
                try:
                    cands = json.loads(final)
                    self.req_notes = {(f, raw): said for f, raw, said in json.loads(ck.get_meta("notes") or "[]")}
                    g.entry_profiles = profiles
                    print(f"[logic] 저장된 최종 후보 {len(cands):,}개 재사용 (인가 분석 건너뜀)")
                    ck.con.close()
                    return cands
                except ValueError:
                    pass
        cands = []
        from . import abuse as _abuse, contracts
        from .guards import Guards
        from .llm import Llm
        from .mobile import Mobile
        from .pay import SAYS, Pay
        from .races import Races
        from .rulebase import sweep
        from .wallet import Wallet
        flows = sweep(self, profiles, [Pay, Wallet, Llm, Guards, Races, Mobile])
        for c in flows:                                      # 결제 규칙이 까닭까지 적은 주소: 같은 까닭의 일반 후보는 내지 않는다
            if c["type"] == "PAY" and c["facts"]["rule"] in SAYS and (p := profiles.get(c["facts"].get("entry_fid"))):
                p.setdefault("paid", {})[c["facts"]["rule"]] = c["facts"].get("keys") or []
        for fid in self.__dict__.pop("_proven", ()):
            if fid in profiles:
                profiles[fid].setdefault("paid", {})
                profiles[fid]["paid"].setdefault("proven", [])
        for fid, p in profiles.items():
            if self._non_http_entry(p["entry"]):
                continue          # 모바일 진입점(Android INTENT/PROVIDER, iOS DEEPLINK): HTTP 인가·DAST 후보가 아님 (주입 sink 는 그대로)
            for rule, *more in ((self._authz_candidate, fid, p), (self._mass_assign, fid, p), (self._state, fid, p, profiles), (self._race, fid, p), (_abuse.abuse_candidates, self, fid, p)):
                with spared(rule.__name__, p["entry"]):
                    got = rule(*more)
                    cands.extend(got if isinstance(got, list) else [got])
        for rule, *more in ((self._state_flows, profiles), (self._mount_mw_missing, profiles), (self._address_tricks, profiles), (self.claims.candidates, profiles, _ev, _key, _prio), (self._route_acl_gaps, profiles),
                            (self._owner_list_gaps,), (self._pair_check_gaps,), (self._secret_echo_gaps,)):
            with spared(rule.__name__):
                cands.extend(rule(*more))
        with spared("repo_candidates"):
            cands.extend(_abuse.repo_candidates(self, [c for c in cands if c]))
        with spared("races.rows"):
            cands.extend(self.races.rows(self.__dict__.pop("_dup_told", set())))
        cands.extend(flows)
        with spared("contracts.candidates"):
            cands.extend(contracts.candidates(self))
        cands = [c for c in cands if c and not trial((c.get("file") or "").replace("\\", "/"))]
        same_cause(cands)
        g.entry_profiles = profiles
        if ck is not None and len(FAULTS) > failed:          # 실패한 곳이 있으면 최종본으로 남기지 않는다: 다음에 다시 본다
            ck.con.close()
        elif ck is not None:
            try:
                ck.put_meta("notes", json.dumps([[f, raw, said] for (f, raw), said in self.req_notes.items()], ensure_ascii=False))
                ck.put_meta("final", json.dumps(cands, ensure_ascii=False))
            except (TypeError, ValueError):
                pass
            ck.con.close()
        return cands

    def profile(self, fid: str) -> dict:
        g = self.g
        e, fn = g.entries[fid], g.funcs[fid]
        agg = {"role": [], "principal": [], "owner_cmp": [], "state_check": [], "sess_w": [], "sess_r": []}
        data, acts, reached, whence = [], [], [], {}          # whence: 근거가 적힌 (파일, 줄) → 그 함수
        front = self.handed.front(fn) if fn["lang"] == "go" else None
        odd = self.stash.odd(fn, front) if front else frozenset()
        for rf, d, path in self.reach(fid):
            rfn = g.funcs[rf]
            if d <= 2:
                s = self.scan(rf, odd)
                for k in agg:
                    agg[k].extend(s[k][:6])
                whence.update({(x["file"], x["line"]): rf for x in s["owner_cmp"][:6]})
                for q in proofs_of(self).of(rf):             # 주문 열쇠 · 공유 링크의 암호: 빼도 틀려도 거절한다 → 아는 사람만 그 기록을 본다
                    if q.how == "held" and q.where == "record" and not _words_of(q.key) & {"signature", "sig", "sign", "hmac", "mac", "digest", "checksum"}:          # 서명은 내용이 맞는지 보는 것이다
                        agg["owner_cmp"].append(_ev("code", f"기록에 적힌 비밀 값과 같아야 지나간다 (`{q.key}`): 빼도 틀려도 거절한다", rfn["repo"], rfn["file"], q.line, q.text))
            reached.append(rf)
            for dc in self.data_calls(rf):
                c = dc["call"]
                data.append({"op": dc["op"], "fid": rf, "depth": d,
                             **_ev("data-" + dc["op"], f"{self.label(rf)}: {c['recv'] + '.' if c['recv'] else ''}{c['name']}()",
                                   rfn["repo"], rfn["file"], c["line"], c["code"]),
                             "args": [a.get("text", "")[:80] for a in c["args"]][:4],
                             "via": [self.label(x["dst"]) for x in path]})
            for c in g._calls_by_caller.get(rf, []):
                if STATE_ACT_RE.match(c["name"]) and not not_state_change(c, rfn.get("lang") or "") and not (c["name"] in ("reject", "resolve") and not c.get("recv")) and \
                        c["name"] not in ("transferTo", "transferFrom") and \
                        not (c["name"][:1].isupper() and (rfn.get("lang") or "") not in ("go", "csharp")):
                    # MultipartFile.transferTo = 파일 저장 · PascalCase 호출은 타입 생성(IssueService(), Issue())이지
                    # 상태 변경 동작이 아니다 (Go·C# 은 메서드도 PascalCase 라 제외하지 않는다)
                    # Promise 콜백의 reject()/resolve() 는 업무 상태 변경이 아니다
                    acts.append({**_ev("state-action", f"{self.label(rf)}: {c['name']}()", rfn["repo"], rfn["file"], c["line"], c["code"]),
                                 "depth": d})
            if rfn.get("kind") == "mybatis":
                data.append({"op": "write" if re.search(r"(?i)\b(insert|update|delete|merge)\b", rfn.get("sql", "") or rfn["name"]) else "read",
                             "fid": rf, "depth": d, **_ev("mybatis", f"MyBatis {rfn['name']}", rfn["repo"], rfn["file"], rfn["line"]),
                             "args": [], "via": [self.label(x["dst"]) for x in path]})
        # 프레임워크가 경로 값으로 엔티티를 자동 조회: Symfony ParamConverter downloadAction(Entry $entry) + /export/{id},
        # Laravel 라우트 모델 바인딩 show(Ticket $ticket) + /tickets/{ticket} → 데이터 조회로 본다
        if fn["lang"] == "php" and ("{" in (e.get("path") or "") or e.get("framework") == LIVE):
            for pn, pt in (fn.get("param_types") or {}).items():
                pt = str(pt or "").split("\\")[-1]
                if e.get("framework") == LIVE and not live_of(g).model(fn, pt):
                    continue
                if re.match(r"^[A-Z]\w*$", pt) and not re.search(r"(?i)(Request|Response|Interface|Service|Repository|Manager|"
                                                                    r"Factory|Configuration|Config|Logger|Session|Helper|"
                                                                    r"Translator|Router|Container|Kernel|Form|Encoder|Mailer|"
                                                                    r"Exporter|Client|Handler|Provider|Dispatcher|Validator)$", pt) \
                        and pt not in ("string", "int", "bool", "array", "float", "UploadedFile", "DateTime", "DateTimeInterface"):
                    data.append({"op": "read", "fid": fid, "depth": 0,
                                 **_ev("data-read", f"{self.label(fid)}: 경로 값으로 {pt} 자동 조회 (ParamConverter/모델 바인딩)",
                                       fn["repo"], fn["file"], fn["line"], f"{pt} {pn}"),
                                 "args": [pn], "via": []})
        for k in agg:   # 중복 제거
            seen, lst = set(), []
            for x in agg[k]:
                kk = (x["file"], x["line"], x.get("key"))
                if kk not in seen:
                    seen.add(kk)
                    lst.append(x)
            agg[k] = lst
        failopen = self._failopen_role_guard(fn, agg["role"])
        if failopen:
            agg["role"] = []
        note = e.get("note", "") or ""
        if note.startswith("미들웨어:") and ROLE_RE.search(note):
            agg["role"].insert(0, _ev("route-middleware", "라우트 권한 미들웨어 " + note[5:].strip()[:120], fn["repo"],
                                      e.get("file", fn["file"]), e.get("line", fn["line"]), e.get("code", "")))
        a = g.auth.get(fid) or {"status": "UNKNOWN", "evidence": []}
        off = e.get("gate_off") or []
        dead = {tuple(x["dead"]) for x in off if x.get("dead")}
        agg["role"] = [x for x in agg["role"] if (x["repo"], x["file"], x["line"]) not in dead or x["kind"] not in ("annotation", "class-annotation")]
        d = a.get("decisive") or {}
        worn = [x for x in agg["role"] if x["kind"] in ("annotation", "learned") and (x["file"], x["line"]) == (fn["file"], fn["line"])]
        if worn and (free := self.fronts.anyone(fn)) and not any(
                x["name"] in self.learned or ROLE_RE.search(f"@{x['name']}({' '.join(map(str, x.get('args') or ()))})") for x in fn.get("annotations") or () if x["name"] not in free):
            agg["role"] = [x for x in agg["role"] if x not in worn]          # 이름만 역할 확인이고 로그인만 하면 지나간다

        def ahead() -> None:
            """본문에 역할 검사가 없으면 앞에 선 것에서 찾는다"""
            if not agg["role"] and (x := self._role_gate(e, d)):
                agg["role"].append(x)
            if d.get("role") and not agg["role"]:            # 보안 설정의 주소 규칙이 역할을 요구한다: .antMatchers("/admin/**").hasRole("ADMIN")
                agg["role"].append(_ev("path-rule", "주소 규칙의 역할 요구: " + d["detail"][:120], d["repo"], d["file"], d["line"], d.get("code", "")))
        ahead()
        inputs = self.inputs(fid)
        for i in inputs:                                     # X-User-Id 는 남의 번호가 아니라 요청한 사람이다. 믿어도 되는 값인지는 claims 가 한 번만 본다
            if i["where"] in ("cookie", "cookies", "header", "headers") and not i["whole"] and "who" in (kind(i["name"]), kind(self.claims._real(fn, i["name"]))):
                i["who"], i["id_like"] = True, False
                agg["principal"].append(_ev("header-user", f"요청한 사람을 {'쿠키' if 'cookie' in i['where'] else '헤더'} '{wire_header(i['name'])}' 로 받는다", fn["repo"], fn["file"], i["line"] or fn["line"]))
        filled = e.get("filled_by") or self.handed.fills(fn)          # 그래프의 진입점에 적어 두면 이어서 돌릴 때 사라진다
        if filled:
            inputs = [i for i in inputs if i["name"] not in {p.split(":")[0].split("=")[0].strip() for _f, p in filled}]          # 서버가 채워 주는 인자는 요청 값이 아니다
        for f, asked, role, at in self.handed.gates(fn):
            who, held = f.get("cls") or f["name"], [i for i in inputs if i.get("wire", i["name"]) in asked and not i["whole"]]
            for i in held:                                   # 가드가 로그인한 사람과 함께 확인한 번호는 믿어도 된다: 그 팀의 회원만 지나왔다
                i["id_like"], i["held"] = False, who
            if held and at:
                agg["role"].append(_ev("guard", f"가드 {who} 가 요청의 {', '.join(i['name'] for i in held)} 을(를) 로그인한 사람과 함께 확인한다", f["repo"], f["file"], *at))
            elif role:
                agg["role"].append(_ev("guard", f"가드 {who} 가 역할을 확인한다", f["repo"], f["file"], *role))
        for nm, where, kept, f, no in (*self.handed.owners.stead(fn, not data), *self.fronts.stead(fn)):          # 앞에 선 미들웨어가 대신 한 일: req.memo = await Memo.findById(req.params.id)
            op, said = ("read", f"(으)로 찾아 둔 기록 {kept} 을(를) 쓴다") if kept else ("write", "이(가) 가리키는 기록을 고친다")
            data.append({"op": op, "fid": f["id"], "depth": 0, "args": [nm], "via": [],
                         **_ev("data-" + op, f"{self.label(f['id'])} 가 요청의 {nm} {said}", f["repo"], f["file"], no, (g._file_lines(f["repo"], f["file"])[no - 1:no] or [""])[0].strip())})
            if not any(i.get("wire", i["name"]) == nm for i in inputs) and ID_NAME_RE.search(nm) and not _no_id(nm):
                inputs.append({"name": nm, "where": where, "type": "", "detail": "앞에 선 미들웨어가 꺼내 쓰는 값", "line": no, "id_like": True, "whole": False, "state_like": False})
        front = self.handed.front(fn) if front is None else front
        for i in inputs if front else ():                    # 앞에 선 미들웨어가 로그인한 사람의 값으로 채우거나 확인한 번호
            if (x := front.get(i.get("wire", i["name"]))) and x[0] and not i["whole"] and near(i["where"], x[1]):
                i["id_like"], i["held"] = False, x[2]
                agg["principal"].append(_ev("front", x[2], *x[3]))
        idle = self._idle(fn) if fn["lang"] == "python" and fn.get("cls") else frozenset()
        if idle:
            for k in agg:
                agg[k] = [x for x in agg[k] if (x["file"], x["line"]) not in idle]
        picked, scoped, reads = self.keys.of(fid, inputs, front=front, rec=self.fronts.found(fn), idle=idle)
        away = {k["name"]: (x[1], k["where"]) for k in picked if (x := front.get(k["name"])) and x[0] and not near(k["where"], x[1])}          # 주소의 id 를 확인해 놓고 본문의 id 를 쓴다
        uses, covered, by_data = self.keys.uses, sorted(self.keys.covered() | {i["name"] for i in inputs if i.get("held")}), self.keys.by_data()
        late, ajar = self.keys.late(), [*self.keys.ajar.values(), *self.stash.slack.get(fid, ()), *self.fronts.slack.get(fid, ())]
        agg["owner_cmp"] = [x for x in agg["owner_cmp"] if not any(x["file"] == y["file"] and y["top"] <= x["line"] <= y["end"] for y in ajar)]             # 견주어도 지나갈 길이 남은 확인
        agg["owner_cmp"] = [x for x in agg["owner_cmp"] if not any(x["file"] == f and a <= x["line"] <= z for f, a, z in self.keys.beside)]          # 옆 자료(내 '좋아요')만 나로 거른 줄
        if not covered and any(not k.get("new") for k in picked):          # 보낸 번호만으로 고르는 것을 보았고, 나로 거른 조회는 다른 자료의 것이다
            agg["owner_cmp"] = [x for x in agg["owner_cmp"] if not ((x["detail"].startswith(_MINE_ONLY) or x["detail"] == BESIDE) and (f := whence.get((x["file"], x["line"]))) and self.keys.strange(f, x["line"], x["detail"] == BESIDE))]
            if any(x["detail"].startswith(_MINE_ONLY) and (f := whence.get((x["file"], x["line"]))) and self.keys.elsewhere(f, x["line"]) for x in agg["owner_cmp"]):          # 나로 거른 조회가 이 번호와 어떤 사이인지 모른다: 번호만 본다고 말할 수 없다
                by_data = {**by_data, "bare": ()}
        if fn["lang"] == "csharp" and agg["owner_cmp"]:
            said = [x.get("code") or "" for x in data]
            agg["owner_cmp"] = [x for x in agg["owner_cmp"] if not self.fronts.astray(fn, x, said)]
        outer = (e.get("method") or "").upper() not in _INNER and (g.exposure.get(fid) or {}).get("status") not in ("INTERNAL", "NOT_ROUTED")
        gone, feigned = self.keys.feigned() if outer else ((), ())                   # 이름은 주인 확인인데 요청이 보낸 값끼리 견준 줄. 안에서 부르는 기능이면 부른 서버가 확인해서 넘긴 번호일 수 있다
        for k, says in (("owner_cmp", (NAMED, BESIDE)), ("principal", (USED,)), ("role", ("deny",))) if gone else ():
            agg[k] = [x for x in agg[k] if (k, x["file"], x["line"]) not in gone or x["detail"] not in says and x["kind"] not in says]
        if gone:
            ahead()
        have = {i["name"] for i in inputs if i["id_like"]}
        for k in picked:                                     # 요청 객체 안에 들어 있는 번호: req.orderNo
            if k["name"] not in have:
                have.add(k["name"])
                inputs.append({"name": k["name"], "where": k["where"], "type": "", "detail": k["code"].strip(), "line": k["line"], "id_like": True, "whole": False, "state_like": False, "inside": k["path"]})
        have = {_norm_field(i["name"]) for i in inputs}
        for path, where in reads[:40] if not any(i["whole"] and i["type"] and self.dto_fields(fn["repo"], i["type"]) for i in inputs) else ():          # 필드를 모르는 본문(Map · JsonNode)에서 꺼내 쓰는 다른 값
            nm = path.rpartition(".")[2]
            if _norm_field(nm) not in have and nm.replace("_", "a").replace("-", "a").isalnum():
                have.add(_norm_field(nm))
                inputs.append({"name": nm, "where": where, "type": "", "detail": "요청 본문에서 꺼내 쓰는 값", "line": fn["line"], "id_like": False, "whole": False, "state_like": False, "inside": path})
        for s in scoped:
            if not any((x["file"], x["line"]) == (s["file"], s["line"]) for x in agg["owner_cmp"]):
                agg["owner_cmp"].append(_ev("key", s.get("said") or "로그인한 사람의 값이 같은 조건에 들어간다", s["repo"], s["file"], s["line"], s["code"]))
        ajar += early(self, fid, sorted({(x["file"], x["line"]) for x in agg["owner_cmp"]}), {i["name"] for i in inputs if i["id_like"]})
        ajar += oneof(self, picked, sorted({(x["file"], x["line"]) for x in agg["owner_cmp"]}))
        return {"fid": fid, "entry": e, "filled": filled, "inputs": inputs, "picked": picked, "covered": covered, "away": away, "by_data": by_data, "uses": uses, "scoped": bool(scoped), "claims": self.claims.of(fid, inputs), "auth": a, "exposure": (g.exposure.get(fid) or {}).get("status"),
                "ext_paths": self.external_paths(fid), "data": data[:40], "state_actions": acts[:20], "reached": reached,
                "role_failopen": failopen, "feigned": feigned, "blank": self.keys.blank, "late": late, "ajar": ajar, **agg}

    def _idle(self, fn: dict) -> frozenset:
        """장고 뷰의 get_queryset() 처럼 여러 기능이 함께 쓰는 메서드에서, 이 기능이면 지나가지 않는 줄들"""
        g, c = self.g, self.cls_by_fid.get(fn["id"])
        chain = g._chain_of(c) if c else []
        return Actions(g).idle(g._worded(chain, fn), fn, [g.funcs[m] for m in g._methods_of(chain).values() if m != fn["id"]]) if chain else frozenset()

    _ROLE_META_RE = re.compile(r"@(Roles|HasRoles?|RequireRoles?|RequiresRoles?|Permissions?|RequirePermissions?|Scopes|SetMetadata)\s*\(")
    _FAILOPEN_RE = re.compile(r"(?s)if\s*\(\s*(!\s*\w+|\w+\s*\.\s*length\s*===?\s*0|!\s*\w+\s*(\|\||\?\?)\s*\w+\s*\.\s*length\s*===?\s*0|"
                              r"!\s*\w+\s*\|\|\s*!\s*\w+\s*\.\s*length)\s*\)\s*\{?\s*return\s+true")

    def _asks_role(self, f: dict) -> tuple | None:
        """이 함수가 역할을 견주어 돌려보내는 줄: if (!allowed.includes(req.user.role)) return 403 · for _, r := range roles { if u.Role == r { next } } 403. 역할을 읽어 담기만 하거나 비었는지만 보면 아니다"""
        body = list(self.src.inside(f))
        given = [p for p in f.get("params") or () if _ROLES.intersection(_name_words(p))]
        for i, (no, l) in enumerate(body):
            low = l.lower()
            said = {(a or b).lower().removeprefix("role_") for a, b in re.findall(r"['\"](\w{3,20})['\"]|[Rr]oles?(?:\.|::)(\w{3,20})\b", l)}
            if said & _ANYBODY and not (len(said) == 1 and "==" in l and "!=" not in l and STOPS.search(" ".join(x for _n, x in body[i:i + 2]))):
                continue                                     # ['user', 'admin'].includes(role): 회원이면 누구나 지난다. if (role === 'user') return 403 은 회원을 막는다
            if any(m in low for m in _MEETS) and _ROLES.intersection(_name_words(l)) and not any(x in low for x in ("null", "undefined", "nil", "none", '""', "''")) and \
                    ({"if", "unless"}.intersection(_name_words(l)) or any(p in l for p in given)) and STOPS.search(" ".join(x for _n, x in body[i:i + 9])):
                return no, l.strip()
        return None

    def _any_team(self, e: dict, r: dict) -> bool:
        """이 역할 근거가 아무 단체에서나 그 역할이면 지나가는 것인가 (anyteam). 라우트에 적은 이름뿐이면 그 함수의 본문을 본다"""
        if anyteam.role_only(r.get("code") or ""):
            return True
        if r["kind"] != "route-middleware" or r.get("code") != e.get("code"):
            return False
        reader = picks_of(self).reader
        return any(anyteam.role_only(b.t(c.node)) for n, at in e.get("mws") or () if isinstance(n, str) for f in self.names.passes().defs(e["repo"], at, n)[:2]
                   for x in [f, *(y for y in self.g.funcs_in_file(f["repo"], f["file"]) if y["kind"] != "file" and y["id"] != f["id"] and f["line"] <= y["line"] and (y.get("end_line") or y["line"]) <= (f.get("end_line") or f["line"]))]
                   if (b := reader.of(x)) is not None for c in b.calls)

    def _gap(self, fn: dict, x: str) -> bool:
        """Jenkins 의 항목이 없을 때를 빠뜨렸는가: if (item != null && !item.hasPermission(…)) return …; 뿐이면 항목 없이 부르는 주소(/descriptorByName/…)로는 그냥 지나간다"""
        t = "".join("".join(l.split()) for _no, l in self.src.inside(fn))
        return f"{x}!=null" in t and f"{x}==null" not in t and f"null=={x}" not in t and "enkins.get().checkPermission(" not in t and "enkins.get().hasPermission(" not in t

    def _role_gate(self, e: dict, d: dict) -> dict | None:
        """라우트에 붙은 검사가 관리자인지도 보는가: 이름(validateAdminToken)이나 본문(if (!data.is_admin) 이면 돌려보낸다)"""
        if at := self.fronts.staff(self.g.funcs[e["fid"]]):
            return _ev("front", *at)
        for f in [self.g.funcs[x] for x in d.get("by") or () if x in self.g.funcs] if d.get("kind") == "app-gate" else ():          # 모든 요청 앞에서 도는 함수: if (!$auth->has_role('admin')) throw …
            body = list(self.src.inside(f))
            for i, (no, l) in enumerate(body):
                if {"if", "unless"}.intersection(_name_words(l)) and STOPS.search(" ".join(x for _n, x in body[i:i + 4])) and \
                        any(_ONLY_ADMIN.intersection(w := _name_words(x)) and not _PLACE.intersection(w) for x in l.replace("||", "&&").replace(" and ", "&&").replace(" or ", "&&").split("&&")):
                    return _ev("app-gate", f"{f['name']} 이 관리자인지 확인한다", f["repo"], f["file"], no, l.strip())
        if d.get("kind") == "constructor":                   # 모든 기능보다 먼저 도는 상위 클래스의 함수: beforeFilter() { if (!$this->checkPermission()) throw … }
            fn, hook = self.g.funcs[e["fid"]], d.get("detail", "").split("(")[0].rpartition(".")[2]
            own = next((c for c in self.g.classes.get((fn["repo"], fn["cls"]), ()) if c["file"] == fn["file"]), None)
            for c in self.g._chain_of(own) if own else ():
                for f in filter(None, map(self.g.funcs.get, self.g.methods.get((c["repo"], c["name"], hook)) or ())):
                    body = list(self.src.inside(f))
                    for i, (no, l) in enumerate(body):
                        if ROLE_RE.search(l) and {"if", "unless"}.intersection(_name_words(l)) and STOPS.search(" ".join(x for _n, x in body[i:i + 6])):
                            return _ev("constructor", f"{c['name']}.{hook}() 이 모든 기능 앞에서 권한을 확인한다", f["repo"], f["file"], no, l.strip())
        if d.get("kind") != "route-middleware" or "라우트 미들웨어 " not in d.get("detail", ""):
            return None
        for m in d["detail"].partition("라우트 미들웨어 ")[2].split(", "):
            at = f"func@{m.partition('줄에')[0]}" if m.endswith("줄에 적은 함수") else m
            if _ONLY_ADMIN.intersection(_name_words(m)):
                return _ev("route-middleware", f"라우트 권한 미들웨어 {m}", d["repo"], d["file"], d["line"], d.get("code", ""))
            for f in self.names.passes().defs(e["repo"], (e.get("mw_at") or {}).get(at) or e["file"], at)[:2]:
                if self.names.passes().sees(f) or self.handed.owners.others(f):          # 본인이거나 관리자면 지나가는 것은 관리자만 지나가는 것이 아니다
                    continue
                for no, l in self.src.inside(f):
                    w = _name_words(l)
                    if ("if" in w or "unless" in w or "?" in l) and _ONLY_ADMIN.intersection(w) and not {"user", "member", "customer"}.intersection(x.lower() for x in l.replace('"', "'").split("'")[1::2]):
                        return _ev("route-middleware", f"라우트 미들웨어 {m} 이 관리자인지 확인한다", f["repo"], f["file"], no, l.strip())
                if at := self._asks_role(f):
                    return _ev("route-middleware", f"라우트 미들웨어 {m} 이 역할을 확인한다", f["repo"], f["file"], *at)
        return None

    def _failopen_role_guard(self, fn, roles) -> str:
        """역할 근거가 클래스/라우트의 역할 가드(@UseGuards(RolesGuard)) 하나뿐인데, 이 핸들러·클래스에 역할 메타데이터(@Roles)가 없고
        가드가 메타데이터가 없으면 통과시키는(fail-open: if (!required) return true) 구현이면 실제 역할 검사가 없다 → 가드 이름 반환"""
        if not roles or fn["lang"] not in ("typescript", "tsx", "javascript"):
            return ""
        gname = None
        for r in roles:
            m = re.search(r"UseGuards\([^)]*?\b(\w*Roles?\w*Guard)\b", (r.get("detail") or "") + " " + (r.get("code") or ""))
            if not m:
                return ""
            gname = m.group(1)
        g = self.g
        lines = g._file_lines(fn["repo"], fn["file"])
        head = "\n".join(lines[max(0, fn["line"] - 8):fn["line"]])
        head = head.split("}")[-1]                      # 앞 메서드 본문은 제외: 바로 위 데코레이터만
        c = g._class(fn["repo"], fn.get("cls") or "") if fn.get("cls") else None
        chead = "\n".join(lines[max(0, c["line"] - 8):c["line"] + 1]) if c and c.get("file") == fn["file"] else ""
        if self._ROLE_META_RE.search(head) or self._ROLE_META_RE.search(chead):
            return ""
        gc = g._class(fn["repo"], gname)
        if not gc:
            return ""
        gtxt = "\n".join(g._file_lines(gc["repo"], gc["file"])[gc["line"] - 1:(gc.get("end_line") or gc["line"] + 40)])
        return gname if self._FAILOPEN_RE.search(gtxt) else ""

    # ------------------------------------------------------------ 같은 기능, 다른 보호
    _AUTH_HELPER_NAME = re.compile(r"(?i)current_?user|is_?authenticated|is_?logged_?in|check_?auth|require_?login|"
                                   r"login_required|authenticate|verify_?token|check_?login")

    def _reach_skip_auth(self, fid: str) -> set:
        """진입점에서 호출 엣지로 도달하되 로그인 확인 도우미 안으로는 들어가지 않는 함수 집합 (reach 와 같은 필터)"""
        g = self.g
        seen = {fid}
        dq = deque([(fid, 0)])
        while dq and len(seen) < 400:
            cur, d = dq.popleft()
            if d >= MAX_REACH:
                continue
            for e in g.fwd.get(cur, []):
                if e["type"] != "call" or e["dst"] in seen or e.get("confidence") == "low":
                    continue
                seen.add(e["dst"])
                dfn = g.funcs.get(e["dst"]) or {}
                if self._AUTH_HELPER_NAME.search(dfn.get("name") or ""):
                    continue      # 도우미 자체는 포함하되 그 안쪽은 펼치지 않음
                dq.append((e["dst"], d + 1))
        return seen

    def _works(self, fid: str, depth: int = 0) -> bool:
        """자료를 다루거나 무엇을 하는 함수인가. 값을 꺼내고 글자를 바꾸기만 하는 도우미(User.getId, slugify)는 아니다"""
        got = self._work.get(fid)
        if got is None:
            self._work[fid] = False                          # 서로 부르는 함수
            fn, by = self.g.funcs[fid], self.g.fwd_by_call(fid)
            got = fn.get("kind") in ("mybatis", "procedure") or not fn.get("has_body", True) or bool(self.data_calls(fid))
            for c in () if got else self.g._calls_by_caller.get(fid, ()):
                to = [e["dst"] for e in by.get(self.nos.of(c), ()) if e["type"] == "call" and e["dst"] in self.g.funcs]
                nm, on = c["name"].rpartition(".")[2].lower(), (c["recv"] or "").lower()
                if to:
                    got = depth >= 4 or any(self._works(t, depth + 1) for t in to)
                elif c.get("kind") != "new":
                    got = not (nm in _LIGHT or on.rpartition(".")[2].strip("$_@") in _LIGHT_ON or nm.startswith(_SMALL) and not any(w in on for w in _STORES))
                if got:
                    break
            self._work[fid] = got
        return got

    def _shown(self, fid: str, p: dict) -> dict:
        """다른 기능에 있는 검사 가운데 보여 줄 줄"""
        fn = self.g.funcs[fid]
        return (p["role"] or p["owner_cmp"] or [x for x in p["principal"] if x["kind"] == "front"] or [_ev("code", "로그인한 사람의 값으로 자료를 고른다", fn["repo"], fn["file"], fn["line"])])[0]

    def _runner(self, fid: str) -> bool:
        """구문을 받아 그대로 돌려 주는 도우미인가: def query(sql, args): cur.execute(sql, args)"""
        ps = {_bare(p) for p in self.g.funcs[fid].get("params") or []}
        seen = {id(d["call"]) for d in self.data_calls(fid)}
        for c in self.g._calls_by_caller.get(fid, ()):
            first = (c["args"][0].get("text") or "").strip().lstrip("$") if c["args"] else ""
            if first in ps and c["name"].rpartition(".")[2].lower() in ("execute", "query", "exec", "raw", "prepare", "run", "executequery", "executeupdate") and \
                    (id(c) in seen or first.lower().replace("_", "") in ("sql", "query", "stmt", "statement", "sqlquery", "strsql", "sqlstr", "querystring")):
                return True
        return False

    def _same_data(self, profiles):
        """파일이 달라도 같은 자료를 번호로 고르는 기능끼리 견준다"""
        compare(self, profiles)

    def _siblings(self, profiles):
        g = self.g
        by_cls = defaultdict(list)
        guard_of = {}
        for fid, p in profiles.items():
            fn = g.funcs[fid]
            guard_of[fid] = bool(p["role"]) or bool(p["owner_cmp"]) or bool(p.get("scoped")) or any(i.get("held") for i in p["inputs"])          # held: 앞에 선 것이 이미 확인한 번호
            by_cls[(fn["repo"], fn["file"], fn["cls"])].append(fid)
        by_target = defaultdict(set)
        for fid, p in profiles.items():
            for d in p["data"]:
                if d["op"] == "write":
                    by_target[d["fid"]].add(fid)
            for rf in p["reached"][1:]:
                by_target[rf].add(fid)
        for fid, p in profiles.items():
            p["siblings"] = []
            if guard_of[fid]:
                continue
            fn = g.funcs[fid]
            for o in by_cls[(fn["repo"], fn["file"], fn["cls"])] if not p.get("feigned") else ():             # 주인을 견주려 한 기능이 고른 자료를 여기서도 고른다
                if (op := profiles[o]).get("feigned") and (same := {w for w, _op, _n in op["by_data"]["bare"]} & {w for w, _op, _n in p["by_data"]["bare"]}):
                    p["tried"] = (f"{op['entry']['method']} {op['entry']['path']}", min(same))
                    break
            for o in by_cls[(fn["repo"], fn["file"], fn["cls"])]:
                if o != fid and guard_of[o]:
                    op = profiles[o]
                    ev = self._shown(o, op)
                    p["siblings"].append({"kind": "same-class", "by": "role" if any(x["kind"] != "deny" or not op["owner_cmp"] for x in op["role"]) else "owner", "other": o, "other_label": self.label(o),
                                          "other_route": f"{op['entry']['method']} {op['entry']['path']}",
                                          "evidence": ev, "detail": f"같은 클래스의 {self.label(o)} 에는 검사가 있음"})
            direct = self._reach_skip_auth(fid)
            for rf in p["reached"][1:]:
                if rf not in direct:
                    continue      # 로그인 확인 도우미(is_authenticated → user_exists) 안에서만 닿는 함수: 검사 자체의 일부
                others = sorted(o for o in by_target.get(rf, ()) if o != fid and guard_of[o])     # set 순서는 실행마다 달라 정렬
                rfn = g.funcs[rf]
                # 로그인 사용자 조회 도우미(CurrentUser.id, get_current_user, 로거 등)는 모든 진입점이 공유하는 공통 함수: 비교 근거가 아님
                if re.search(r"(?i)current_?user|principal|whoami|get_?user\b|auth_?user|session_?user|is_?authenticated|"
                             r"is_?logged_?in|check_?auth|require_?login|login_required|logger|^log$|debug|"
                             r"is_debug|render|template|jsonify|response", rfn.get("cls", "") + "." + rfn["name"]):
                    continue
                callers = by_target.get(rf, ())
                n_un = sum(1 for o in callers if not guard_of[o])
                if others and len(callers) > 4 and n_un * 4 > len(callers):
                    continue      # 여러 진입점이 검사 유무와 상관없이 함께 쓰는 공용 함수(앱 인스턴스·입력·설정 조회): 일탈 근거 아님
                if others and rfn.get("kind") != "file" and self._works(rf) and not self._runner(rf):
                    o = others[0]
                    op = profiles[o]
                    p["siblings"].append({"kind": "shared-callee", "other": o, "other_label": self.label(o),
                                          "other_route": f"{op['entry']['method']} {op['entry']['path']}",
                                          "shared": self.label(rf), "evidence": self._shown(o, op),
                                          "detail": f"{self.label(rf)} 을(를) 부르는 {self.label(o)} 에는 검사가 있음"})
            p["siblings"] = p["siblings"][:6]
        # 역할 검사만 따로 비교: 데이터를 쓰는 전용 헬퍼(진입점 ≤4개가 공유)를 함께 쓰는 형제에는 역할/권한 검사가 있는데
        # 이 진입점에는 역할 검사가 없음 — 소유자 필터 쿼리가 있어도 역할 누락은 남는다
        # (CVE-2021-3987 calibre-web: edit_shelf 는 check_shelf_edit_permissions, create_shelf 는 없음 → create_edit_shelf 공유)
        by_writer = defaultdict(set)
        for fid, p in profiles.items():
            for d in p["data"]:
                if d["op"] == "write" and d["fid"] != fid:
                    by_writer[d["fid"]].add(fid)
        for fid, p in profiles.items():
            if p["role"] or any(s["kind"] == "shared-callee" for s in p["siblings"]):
                continue
            for wf in sorted({d["fid"] for d in p["data"] if d["op"] == "write" and d["fid"] != fid}):
                ents = by_writer.get(wf, set())
                if len(ents) > 4 or g.funcs[wf].get("kind") == "file":
                    continue
                others = sorted(o for o in ents if o != fid and profiles[o]["role"])
                if others:
                    op = profiles[others[0]]
                    p["siblings"].insert(0, {"kind": "shared-callee", "other": others[0], "other_label": self.label(others[0]),
                                             "other_route": f"{op['entry']['method']} {op['entry']['path']}",
                                             "shared": self.label(wf), "evidence": op["role"][0],
                                             "detail": f"{self.label(wf)} 을(를) 부르는 {self.label(others[0])} 에는 역할/권한 검사가 있음"})
                    break
        # 객체별 권한 검사 일관성: 같은 클래스에서 같은 객체 인자(파라미터 시그니처)를 받는 형제 진입점 다수가
        # 학습된 검사 함수(check_*_permissions 등)를 부르는데 이 진입점만 부르지 않음
        # (CVE-2026-69131 django-filer: move/copy/rename 액션은 check_files_edit_permissions, delete 액션은 없음)
        if self.learned:
            called = {}
            for fid, p in profiles.items():
                names = set()
                for rf, d, _path in self.reach(fid):
                    if d > 1:          # 진입점 본문과 직속 도우미(_check_move_perms 등)까지만: 깊은 공통 함수는 섞지 않는다
                        continue
                    for c in g._calls_by_caller.get(rf, []):
                        if c["name"] in self.learned:
                            names.add(c["name"])
                called[fid] = names
            for key, fids in by_cls.items():
                if not key[2] or len(fids) < 3:
                    continue
                sig = {f: tuple(x for x in g.funcs[f]["params"] if x not in ("self", "request", "req", "cls", "*args", "**kwargs"))
                       for f in fids}
                for f in fids:
                    if not sig[f]:
                        continue
                    peers = [o for o in fids if o != f and sig[o] == sig[f]]
                    if len(peers) < 2:
                        continue
                    cnt = defaultdict(int)
                    for o in peers:
                        for nm in called[o]:
                            cnt[nm] += 1
                    common = {nm for nm, n in cnt.items() if n >= max(2, (len(peers) + 1) // 2)}
                    own = [x for x in profiles[f]["owner_cmp"] if not x["detail"].endswith("(도우미 인자)")]          # get_deleted_objects(queryset, request.user): 넘기기만 한 것은 확인인지 모른다
                    if common and not (called[f] & common) and not (own and not {k["name"] for k in profiles[f].get("picked") or ()} & set(sig[f])):     # 형제 공통 검사 함수를 하나도 부르지 않음 (다른 길로 스스로 확인하면 아니다)
                        common = sorted(common)
                        profiles[f]["objcheck_missing"] = (common[:3], [self.label(o) for o in peers[:3]])
        # 엔티티 단위 권한 관례: 같은 엔티티 타입(Customer)을 경로로 받는 다른 진입점 다수가 객체 단위 검사
        # (is_granted('view', customer) / authorize('update', $post))를 하는데 이 진입점에는 없음 (kimai CVE-2021-3992)
        by_ent = defaultdict(list)
        objchk = {}
        for fid, p in profiles.items():
            objchk[fid] = any("객체 단위" in (o.get("detail") or "") for o in p["owner_cmp"])
            ents = {i.get("type") or "" for i in p["inputs"] if i["where"] in ("path", LIVE)}
            # ParamConverter/모델 바인딩 자동 조회 기록: {id} → Customer $customer
            ents |= {(d.get("code") or "").split(" ")[0] for d in p["data"] if "자동 조회" in (d.get("detail") or "")}
            for t in sorted(ents):
                if re.match(r"^[A-Z]\w*$", t) and t not in SIMPLE_TYPES:
                    by_ent[(g.funcs[fid]["repo"], t)].append(fid)
        for (repo, t), fids in by_ent.items():
            checked = [f for f in dict.fromkeys(fids) if objchk[f]]
            if len(checked) < 2:
                continue
            for f in dict.fromkeys(fids):
                if not objchk[f] and not profiles[f]["owner_cmp"]:          # 스스로 견주는 곳은 권한 검사를 부르지 않아도 된다
                    profiles[f]["entity_check_missing"] = (t, [self.label(x) for x in checked[:3]], len(checked))
        # 같은 파일(라우터)의 라우트 미들웨어 일관성: 다수 라우트에 붙은 권한/인증 미들웨어가 이 라우트에만 없음
        by_file = defaultdict(list)
        for fid, p in profiles.items():
            e = p["entry"]
            by_file[(g.funcs[fid]["repo"], e.get("file"), e.get("framework"))].append(fid)

        def _mw(e):
            note = e.get("note", "") or ""
            if not note.startswith("미들웨어:"):
                return set()
            return {m.strip().split("(")[0].split(".")[-1] for m in note[5:].split(",") if m.strip()}
        for key, fids in by_file.items():
            if len(fids) < 3:
                continue
            sets = {f: _mw(profiles[f]["entry"]) for f in fids}
            cnt = defaultdict(int)
            for s in sets.values():
                for m in s:
                    cnt[m] += 1
            common = {m for m, n in cnt.items() if n >= max(2, (len(fids) + 1) // 2) and
                      (ROLE_RE.search(m) or S.auth_like(m) or re.search(r"(?i)perm|guard|role|auth|admin|acl|owner|access", m))}
            for f in fids:
                miss = sorted(common - sets[f])
                if miss and not profiles[f]["role"]:
                    profiles[f].setdefault("mw_missing", miss)

    # ------------------------------------------------------------ 후보: 인가
    def _incoming(self, e: dict, fn: dict) -> bool:
        """밖의 서비스가 알려 오는 주소(웹훅 · 결제 통지)인가. 웹훅을 등록·수정·삭제하는 화면, 로그인 대행사가 돌려보내는 주소(/oauth/callback)는 아니다"""
        from .abuse import words_of
        path, own = e.get("path") or "", "" if fn["name"].startswith("<") else fn["name"]
        said = f"{path} {own} {fn.get('cls') or ''}"
        if not re.search(r"(?i)webhook|callback|notify|ipn|hook|stripe|paypal|payment_(succeeded|failed)", said):
            return False
        w = words_of(said)
        if not re.search(r"(?i)webhook|callback|notify|ipn|hook|payment_(succeeded|failed)", said) and not w & {"event", "events", "return", "success", "result", "listener"}:
            return False                                     # createStripePaymentIntent: 결제 대행사의 이름만 있다
        if w & {"oauth", "oauth2", "oidc", "saml", "sso", "openid", "openidconnect", "login", "signin"} and not re.search(r"(?i)webhook|ipn", said):
            return False
        if (e.get("method") or "").upper() in ("PATCH", "DELETE"):
            return False
        desks = self.__dict__.get("_desks")
        if desks is None:                                    # /webhooks/{id} 를 지우는 주소가 있으면 웹훅을 관리하는 화면이다
            desks = self._desks = {(self.g.funcs[f]["repo"], _hook_root(x.get("path") or "")) for f, x in self.g.entries.items() if f in self.g.funcs and (x.get("method") or "").upper() == "DELETE" and "hook" in (x.get("path") or "").lower()}
        return (fn["repo"], _hook_root(path)) not in desks

    def _authz_candidate(self, fid, p) -> dict:
        g, fn, e = self.g, self.g.funcs[fid], p["entry"]
        auth = p["auth"]["status"]
        flags, score = [], 0
        ids0 = [i for i in p["inputs"] if i["id_like"]]
        if auth == "UNKNOWN" and p["principal"] and (not ids0 or p.get("scoped")):
            # 로그인 사용자 값(Principal / ctx.user.id / current_user)으로 범위를 정하는 조회는 인증을 전제로 한다
            # (비로그인이면 principal 이 null → 실패). 인증 미확인 근거로 쓰지 않는다
            auth = "LIKELY"
        # GraphQL 은 전부 POST 로 오지만 Mutation 이 아닌 것(Query · Subscription · 형의 필드)은 읽기 연산
        root, _dot, field = (e.get("path") or "").partition("#")[2].partition(".")
        meth_eff = "GET" if field and e.get("framework") == "graphql" and "mutation" not in root.lower() else main_verb(e.get("method"))
        x = p["exposure"]
        score += {"EXTERNAL": 3, "FRONTEND_CALLED": 3, "DIRECT_FILE": 3, "UNKNOWN": 2, "NOT_ROUTED": 1, "INTERNAL": 1}.get(x, 1)
        score += {"PUBLIC": 3, "UNKNOWN": 2, "LIKELY": 1}.get(auth, 0)
        writes = [d for d in p["data"] if d["op"] == "write"]
        reads = [d for d in p["data"] if d["op"] == "read"]
        ids = [i for i in p["inputs"] if i["id_like"]]
        about = _words_of((e.get("path") or "").replace("/", "_").replace("-", "_").replace(".", "_")) | _words_of(fn["name"])
        if about & _SHOPS and not about & _GOODS:            # POST /checkout {product_id}: 누구의 것인지를 고르는 번호가 아니다
            ids = [i for i in ids if not _words_of(i["name"]) & _GOODS]
        door = e.get("path", "").partition("action=")[2] if "/wp-admin/admin-" in e.get("path", "") else e.get("path", "")          # admin-ajax.php 는 이름과 달리 회원과 손님의 요청을 받는 자리다
        admin_like = bool(ADMIN_PATH_RE.search(door) or re.search(r"(?i)admin|manage|backoffice", fn.get("cls", "") + fn["file"]))
        if p["role"] and any(re.search(r"(?i)admin|superuser|staff|manager|operator", (r.get("detail") or "") + " " + (r.get("code") or ""))
                             and not self._any_team(e, r) for r in p["role"]):
            admin_like = True       # @PreAuthorize("hasRole('ADMIN')") 가 붙은 기능 = 관리자 기능
        # 로그인/가입/비밀번호 찾기/토큰 재개 같은 인증 흐름은 원래 비로그인 공개: '인증 없음'·'미들웨어 누락'·토큰 IDOR 근거를 쓰지 않는다
        public_flow = pre_login(e.get("path") or "") and not admin_like
        # CORS 사전 요청(OPTIONS)·HEAD 처리기는 인가 판단 대상이 아님 (본 요청 핸들러에서 판단)
        public_flow = public_flow or meth_eff in ("OPTIONS", "HEAD")
        if p.get("signed") or p.get("paid"):                 # 서명으로 보낸 쪽을 확인한다 · 무엇이 빠졌는지 결제 규칙이 적었다
            public_flow, auth = True, "SIGNED"
        # 관리자 전용 자격 증명(관리자 API 토큰)으로만 통과하는 경로: 인증 자체가 관리자 권한 → 역할 검사로 본다
        admin_gate = auth == "REQUIRED" and "관리자 자격 증명" in ((p["auth"].get("decisive") or {}).get("detail") or "")
        if public_flow:
            ids = []
        if auth in ("PUBLIC", "UNKNOWN") and (writes or reads) and not public_flow:
            flags.append(f"인증 {'없음' if auth == 'PUBLIC' else '미확인'} 상태로 데이터 {'변경' if writes else '조회'}까지 도달")
        if writes:
            score += 2
        elif reads:
            score += 1
        if admin_like and p["role"]:
            ids = []        # 역할 검사가 있는 관리 기능은 임의 id 대상 작업이 의도된 동작 (DELETE /admin/users/:id + requireAdmin)
        # 경로의 범위 자원과 같은 이름을 가진 인가 의존성이 있으면 객체 수준 인가로 본다
        # (멤버십을 의존성에서 확인하고 질의를 그 범위로 한정하는 멀티테넌트 방식)
        _scope_dep = False
        _deps = _dep_text(fn)
        if _deps and self._DEP_AUTHZ_RE.search(_deps):
            _words = {w.rstrip("s") for w in self._DEP_WORD_RE.findall((e.get("path") or "").lower())}
            _words -= {"api", "http", "https", "index", "list", "view", "page", "data", "item", "detail"}
            _scope_dep = any(w and w in _deps.lower() for w in _words)
        if _scope_dep and not p["owner_cmp"]:
            ids = []
        touch = writes or reads or any(i["name"] == k["name"] for k in p.get("picked") or [] for i in ids)
        covered, away = p.get("covered") or [], p.get("away") or {}
        bare = [k for k in p.get("picked") or [] if not k.get("new") and any(i["name"] == k["name"] for i in ids) and ((k.get("key") or k["name"]) not in covered or k["name"] in away)] if covered and touch else []
        ajar = next((x for x in p.get("ajar") or () if touch and (ids or x["why"].endswith(SOME)) and (bare or not p["owner_cmp"] or x.get("past"))), None)
        late = next((k for k in p.get("late") or [] if any(i["name"] == k["name"] for i in ids)), None) if touch and not bare and not ajar else None
        if ajar:                                             # 견주기는 한다
            score += 4
            flags.append(f"주인인지 확인하는 줄이 있지만 그래도 지나갈 수 있다: {ajar['why']}")
        elif ids and touch and not p["principal"] and not p["owner_cmp"]:
            score += 3
            flags.append(f"식별자 입력({', '.join(i['name'] for i in ids[:4])})이 데이터 접근까지 가는데 로그인 사용자 사용/비교가 보이지 않음 (IDOR 후보)")
            given = sorted(x for x in self.keys.given(fn, bag=False) if not x.startswith(("_", "ctx_")))          # ctx_: Go 의 요청에 담아 둔 이름. 인자로 받은 것이 아니다
            if given:
                score += 1
                flags.append(f"로그인한 사용자를 인자({', '.join(given)})로 받지만 그 값으로 확인하는 곳이 없음 — 누구의 것인지 보지 않는다")
            owned = self._owned_entity(fn["repo"], (reads + writes)[:6])
            if owned:
                score += 2
                flags.append(f"조회/변경 대상 {owned[0]} 에 소유자 필드({owned[1]})가 있는데 그 값을 로그인 사용자와 비교하지 않음")
            if p.get("tried"):
                score += 3
                flags.append(f"옆의 {p['tried'][0]} 은(는) 같은 자료({p['tried'][1]})의 주인을 비교하려 하는데 여기는 번호만 본다 (그 비교도 요청이 보낸 값과 하는 것이라 막지는 못한다)")
            scoped = [s for s in p.get("siblings", []) if s["kind"] == "same-class" and
                      re.search(r"로그인 사용자|소유|owner|principal", (s.get("evidence") or {}).get("detail", "") + s.get("detail", ""))]
            if scoped:
                score += 2
                flags.append(f"같은 클래스의 다른 진입점({scoped[0]['other_route']})은 로그인 사용자로 범위를 제한하는데 여기서는 식별자로 바로 조회")
        elif ids and touch and p["principal"] and not p["owner_cmp"]:
            score += 1
            flags.append("로그인 사용자 값은 쓰지만 식별자 입력과의 소유자 비교는 보이지 않음")
        if p.get("feigned") and touch and not public_flow and not (admin_like and p["role"]):
            score += 4
            flags.append(f"주인인지 비교는 하는데 비교하는 값({', '.join(dict.fromkeys(x['name'] for x in p['feigned']))})을 요청이 보낸다: 주인의 번호를 적어 보내면 누구나 통과한다")
        blank = next(iter(p.get("blank") or ()), None) if touch else None          # 로그인한 사람의 값과 비교하므로 로그인 전의 기능이 아니다
        if blank:
            score += 4
            flags.append(f"{blank['what']} 이(가) 같은지 비교하는데 둘 다 비어 있으면 통과한다: {blank['model']} 은(는) 비어 있을 수 있는 칸이다 ({blank['at']})")
        picked = [k for k in p.get("picked") or [] if any(i["name"] == k["name"] for i in ids)] if not p["owner_cmp"] else []
        if late:
            score += 4
            flags.append(f"요청에 무엇을 적어 보내느냐에 따라 {late['name']} 이(가) 로그인한 사람의 것인지 보지 않고 고치는 갈래로 간다" if late["way"]
                         else f"{late['name']} 이(가) 로그인한 사람의 것인지 보기 전에 먼저 고친다: 뒤에서 아니라고 답해도 이미 고친 뒤다")
        if bare and not ajar:                                # 확인한 것은 부모 폴더인데 고치는 것은 요청이 보낸 다른 폴더다
            score += 4
            picked = bare
            twice = {n.partition("@")[0] for k in bare for n in (*covered, k.get("key") or k["name"]) if "@" in n}          # 주소의 id 와 본문의 id
            a, b = ([(_PLACES.get(away[n][i], "") if n in away else _PLACES.get(n.partition("@")[2] or "path", "") if n.partition("@")[0] in twice else "") + n.partition("@")[0] for n in names]
                    for i, names in enumerate((covered[:3], dict.fromkeys(k.get("key") or k["name"] for k in bare))))
            flags.append(f"확인하는 번호와 쓰는 번호가 다르다: {', '.join(a)} 은(는) 로그인한 사람의 것인지 보는데 {', '.join(b)} 은(는) 보지 않고 그대로 쓴다")
        if re.search(r"(?i)(^|[/_.\-])(debug|dump|internal|test|dev|backdoor|_?all_?users|actuator|phpinfo)([/_.\-]|$)",
                     e.get("path", "") + " " + fn["name"]) and auth in ("PUBLIC", "UNKNOWN") and not (_error_page(e.get("path") or "") and not writes and not reads):
            score += 3
            flags.append("디버그/내부용으로 보이는 진입점이 인증 없이 노출")
        # 경로 전체에 거는 통과형 미들웨어(CORS·헤더 설정 후 next()): 관리 기능을 스스로 수행하지 않음 — 보호는 뒤 핸들러 몫
        pass_mw = (e.get("method") or "").upper() == "USE" and not writes and not reads and not p["state_actions"] and \
            any(re.search(r"\bnext\s*\(", l) for _n, l in self.src.body(fn))
        if admin_like and not p["role"] and not admin_gate and not pass_mw:
            score += 3
            flags.append("관리 기능으로 보이는 경로/클래스인데 역할(권한) 검사가 보이지 않음")
            # 같은 파일/클래스의 다른 관리 기능에는 역할 검사가 있음 (읽기 전용 GET 도 — 관리 데이터 조회/내보내기)
            rsib = [s for s in p.get("siblings", []) if s["kind"] == "same-class" and
                    (self._profiles.get(s["other"]) or {}).get("role")]
            if rsib and meth_eff not in ("POST", "PUT", "PATCH", "DELETE") and not writes:
                score += 2
                flags.append(f"같은 파일/클래스의 다른 관리 기능({rsib[0]['other_route']})에는 역할 검사가 있는데 여기는 로그인 확인만 있음")
        if p.get("role_failopen"):
            score += 2
            flags.append(f"역할 가드 {p['role_failopen']} 가 붙어 있지만 이 핸들러에 역할 메타데이터(@Roles 등)가 없음 — "
                         f"가드는 메타데이터가 없으면 통과시킴 (fail-open), 로그인한 누구나 호출 가능")
        # 외부 콜백(webhook/IPN)은 원래 비로그인 — 대신 서명/공유 비밀 검증이 있어야 한다
        # 익명 함수에 붙인 내부 이름(<callback:app.post>)은 코드의 낱말이 아니다. 화면·감시 이벤트와 MCP·IPC 는 외부 콜백 주소가 아니다
        if auth in ("PUBLIC", "UNKNOWN") and (e.get("method") or "").upper() not in ("EVENT", "MCP", "TOOL", "IPC") and self._incoming(e, fn):
            body = " ".join(l for _, l in self.src.body(fn))
            near = [f for f, d, _ in self.reach(fid)[1:40] if d < 3]                  # (req, res) => provider.handleCallback(req, res): 받아서 넘기기만 하는 함수
            more = " ".join(l for f in near for _, l in self.src.body(g.funcs[f]))
            sent = {i["name"].lower() for f in (fid, *near) for i in self.inputs(f)}
            if (writes or reads) and not sent >= {"code", "state"} and not re.search(          # code 와 state 를 함께 받는 것은 로그인 대행사가 돌려보낸 요청이다
                    r"(?i)signature|hmac|verify\w*|compare_digest|constructEvent|secure_compare|"
                    r"timingSafeEqual|x-hub-signature|stripe-signature|webhook_?secret", body) and not re.search(
                    r"(?i)signature|hmac|compare_digest|constructEvent|secure_compare|timingSafeEqual|hash_equals|webhook_?secret|verify_?(webhook|request|ipn|notif|callback|hash)", more):
                score += 5
                flags.append("외부 콜백(webhook) 진입점이 서명/공유 비밀 검증 없이 데이터를 처리 (누구나 위조 요청 가능)")
        dec = (p["auth"].get("decisive") or {}) if isinstance(p.get("auth"), dict) else {}
        if auth == "PUBLIC" and not public_flow and re.search(
                r"(?i)AllowAnonymous|PermitAll|permitAll|anonymous|@Public|withoutMiddleware|IS_ANONYMOUS|skip|exempt|nopriv",
                (dec.get("detail") or "") + " " + (dec.get("code") or "")) and (
                admin_like or re.search(r"(?i)(reset|password|passwd|role|promote|grant|export|download|report|payroll|salary|"
                                        r"api_?key|token|secret|delete|purge|impersonat|refund|withdraw|transfer|config|backup)",
                                        (e.get("path") or "") + " " + fn["name"])):
            score += 5
            flags.append(f"민감 기능에 명시적 공개 예외가 걸려 있음 ({(dec.get('detail') or '')[:70]}) — 의도된 공개인지 확인")
        # 조건 없는 전체 삭제/초기화 (DELETE FROM t / TRUNCATE / deleteAll / destroy_all) 를 역할 검사 없이 수행
        mass = next((d for d in writes if (m := re.search(
            r"""(?i)\bDELETE\s+FROM\s+["`\[]?\w+["`\]]?\s*(["'`;)]|$)|\bTRUNCATE\s+(TABLE\s+)?\w+|\bDROP\s+TABLE\b|"""
            r"""\.(deleteAll|deleteAllInBatch|delete_all|destroy_all|truncate|clear_all|purge\w*)\s*\(\s*\)""",
            (d.get("code") or "") + " " + (d.get("detail") or ""))) and not (m.group(3) and _some_only(d.get("code") or "", m.group(3), fn.get("lang") == "ruby"))), None)
        if mass and not p["role"]:
            score += 4
            flags.append(f"조건 없는 전체 삭제/초기화를 역할(권한) 검사 없이 수행: {(mass.get('code') or '')[:80]}")
        # 요청 본문의 소유자 필드(id_users_provider / owner_id / tenant_id …)를 그대로 저장 → 다른 사용자 소유로 바꾸기 (CWE-639)
        if not (admin_like and p["role"]) and (writes or meth_eff in ("POST", "PUT", "PATCH")):
            of = self._owner_field_from_body(fid)
            if of:
                score += 3
                flags.append(f"요청 본문의 소유자 필드 '{of[0]}' 를 서버 값으로 덮어쓰지 않고 그대로 저장 ({of[1][:70]}) — "
                             f"다른 사용자 소유로 지정·변경 가능 (허용 필드 목록 {of[2]})")
        loose = self.refs.of(fid, p) if not (admin_like and p["role"]) and not public_flow and (writes or meth_eff in ("POST", "PUT", "PATCH")) else None
        if loose:
            score += 3
            flags.append(loose[0])
        shared = [s for s in p.get("siblings", []) if s["kind"] == "shared-callee"]
        own_path = path_vars((e.get("path") or "").strip("/").partition("/")[2])          # 맨 앞 칸은 고르는 것이 아니라 앞머리다: /{BaseURL}/api/v1/sources
        same_cls = [s for s in p.get("siblings", []) if s["kind"] == "same-class" and (s["by"] == "role" or auth in ("PUBLIC", "UNKNOWN") or any(i["id_like"] or i["name"] in own_path and not i.get("held") and not i.get("unread") for i in p["inputs"]))]          # 로그인한 사람만 오는데 아무것도 고르지 않으면 누구의 것인지 견줄 것이 없다
        if shared and not public_flow and not admin_gate and not _scope_dep:
            score += 3
            flags.append("같은 내부 함수(" + ", ".join(sorted({s['shared'] for s in shared})[:3]) +
                         ")를 부르는 다른 진입점에는 권한 검사가 있는데 여기에는 없음")
        elif same_cls and not public_flow and not _scope_dep and (writes or meth_eff in ("POST", "PUT", "PATCH", "DELETE")):
            score += 1
            flags.append("같은 클래스의 다른 진입점(" + ", ".join(s["other_route"] for s in same_cls[:2]) + ")에는 권한 검사가 있음")
        # 같은 라우터/클래스에서 같은 식별자를 받는 형제는 소유자 조건(owner_id = 로그인 사용자)으로 조회하는데 여기는 없음
        if ids and (writes or reads) and not p["owner_cmp"] and not p["role"]:
            idn = {i["name"] for i in ids}
            osib = [s for s in same_cls if any(i["name"] in idn and (i["id_like"] and self._profiles[s["other"]]["owner_cmp"] or i.get("held")) for i in self._profiles.get(s["other"], {"inputs": ()})["inputs"])]
            if osib:
                score += 4
                flags.append(f"같은 식별자를 받는 형제 진입점({osib[0]['other_route']})은 소유자 조건으로 조회하는데 여기에는 소유자 확인이 없음")
        same = next((s for s in p.get("siblings", []) if s["kind"] == "same-data" and any(i["name"] == s["ids"] for i in ids)), None)
        if same and auth != "PUBLIC" and not public_flow and not any("형제 진입점" in f for f in flags):
            score += 4
            flags.append(f"같은 자료({same['shared']})를 고르는 다른 기능 {same['count']}곳은 로그인한 사람의 것인지 함께 보는데 여기는 요청이 보낸 {same['ids']} 만 본다 (본보기: {same['other_route']})")
        mw_loc = None   # 미들웨어 누락은 라우트 등록 줄에서 고친다 → 후보 위치를 그 줄로
        if p.get("mw_missing") and not public_flow and (writes or reads or p["state_actions"] or
                                                        meth_eff in ("POST", "PUT", "PATCH", "DELETE")):
            score += 4
            flags.append("같은 라우터의 다른 라우트에 붙은 권한/인증 미들웨어(" + ", ".join(p["mw_missing"][:3]) + ")가 이 라우트에는 없음")
            mw_loc = (e.get("file"), e.get("line")) if e.get("file") and e.get("line") else None
        sw = self._switch_case_missing(fid, p) if (writes or reads) else None
        if sw:
            score += 5
            flags.append(sw)
        dt = self._dynamic_template(fid, p) if auth in ("PUBLIC", "UNKNOWN") else None
        if dt:
            score += 5
            flags.append(dt)
        cc = self._conditional_check(fid) if not public_flow else None
        if cc:
            score += 5
            flags.append(cc)
        pc = self._parent_child_mismatch(fid, p, ids)
        if pc:
            score += 5
            flags.append(pc)
        said = [c for c in p.get("claims") or [] if not c.get("shared")]
        for c in said:                                       # 헤더는 앞단이 지울 수도 있어 조금 낮게 본다
            more = c is not said[0] or any(x["kind"] == "way-header" and wire_header(c["name"]).lower() in x["detail"].lower() for x in e.get("gate_off") or [])
            score += 1 if more else 6 if c["where"] == "cookie" else 4
            flags.append(self.claims.text(c))
        ci = self._client_identity(fid, p) if not public_flow and not p.get("claims") else None
        if ci:
            score += 5
            flags.append(ci)
        tied = [wire_header(c["name"]).lower() for c in p.get("claims") or [] if c.get("shared")]           # 묶어서 따로 적은 헤더의 길은 거기에 적는다
        offs = [x for x in e.get("gate_off") or [] if not public_flow and (x["kind"] != "object-check" or not p["owner_cmp"]) and (x["kind"] != "way-header" or not any(n in x["detail"].lower() for n in tied)) and
                (x["kind"] != "never-stops" or (x["repo"], x["file"], x["line"]) not in getattr(self.claims, "gates", ()))]
        for x in offs:
            score += 5 if x is offs[0] and (x["kind"] != "other-address" or writes or reads or ids or p["state_actions"]) else 1             # 하는 일이 없는 기능이면 다른 주소로 열려도 잃을 것이 적다
            flags.append("적혀 있지만 이 요청에는 돌지 않는 검사: " + x["detail"])
        if e.get("auth_order_issue"):
            score += 4
            flags.append("인증 데코레이터(" + ", ".join(e["auth_order_issue"]) + ")가 라우트 등록 데코레이터보다 위에 있어 적용되지 않음")
        qb = self._queryset_bypass(fid)
        if qb:
            score += 4
            flags.append(qb)
        if p.get("entity_check_missing"):
            t, peers, n = p["entity_check_missing"]
            score += 4
            flags.append(f"같은 엔티티 {t} 를 받는 다른 진입점 {n}곳({', '.join(peers)})은 객체 단위 권한 검사를 하는데 "
                         "이 진입점에는 없음")
        if p.get("objcheck_missing"):
            nms, peers = p["objcheck_missing"]
            score += 4
            flags.append(f"같은 인자를 받는 형제 진입점({', '.join(peers)})은 객체별 권한 검사({', '.join(nms)})를 하는데 "
                         "이 진입점에는 없음")
        ip = self._cbv_ignored_perm(fid)
        if ip:
            score += 5
            flags.append(ip)
        if p["state_actions"]:
            score += 1
        if any(i["state_like"] for i in p["inputs"]):
            score += 1
        if meth_eff in ("POST", "PUT", "PATCH", "DELETE", "ANY"):
            score += 1
        if e.get("framework") in ("mcp", "llm-tool") and not self._tool_users(fn, e, ids if touch else ()):
            flags = []            # 도구는 서버가 가진 권한 하나로 돈다. 부르는 쪽을 확인하는가는 서버마다 한 번 묻는다 (llm/open)
        prio = _prio(score)
        baseline = not flags
        if baseline and public_flow:
            return None           # 로그인/토큰 갱신/로그아웃/가입 등 공개가 정상인 인증 흐름: 구체적 근거가 없으면 후보로 내지 않음
        if baseline:
            # 구체적인 근거가 없는 진입점: DAST 전수 점검용으로 남기되 최하위 우선순위 (오탐성 상위 노출 방지)
            prio = "P3"
            flags.append("특이 근거 없음 — 진입점 전수 점검용 기본 인가 확인 대상")
        ev = []
        for d in (p["auth"].get("evidence") or [])[:4]:
            ev.append({**d, "kind": "auth:" + d.get("kind", "")})
        ev += [{**{k: v for k, v in x.items() if k not in ("want", "dead", "role", "by")}, "kind": "gate-off:" + x["kind"]} for x in e.get("gate_off") or []]
        for k, lab in (("role", "authz"), ("principal", "principal"), ("owner_cmp", "owner")):
            ev.extend({**x, "kind": lab} for x in p[k][:6])
        ev.extend({k: v for k, v in d.items() if k not in ("op", "fid", "depth")} for d in p["data"][:12])
        ev += [_ev("key", f"요청이 보낸 {k['path']} 만으로 자료를 고른다: {k['how']}", k["repo"], k["file"], k["line"], k["code"]) for k in picked[:3]]
        ev += [_ev("ref", f"요청이 보낸 {loose[2]} 을 그대로 묶어 저장한다", loose[1]["repo"], loose[1]["file"], loose[1]["line"], loose[1]["code"])] if loose else []
        ev += [_ev("feigned", f"기록의 주인을 요청이 보낸 {x['name']} 와 비교한다", x["repo"], x["file"], x["line"], x["code"]) for x in (p.get("feigned") or [])[:3] if touch]
        ev += [_ev("ajar", ajar["why"], ajar["repo"], ajar["file"], ajar["line"], ajar["code"])] if ajar else []
        ev += [_ev("late", f"요청이 보낸 {late['path']} 만으로 고친다: {late['how']}", late["repo"], late["file"], late["line"], late["code"])] if late else []
        ev += [_ev("late", "이 조건에 따라 확인하지 않는 갈래로 간다", late["repo"], late["file"], late["way"]["line"], late["way"]["code"])] if late and late["way"] else []
        ev += [_ev("blank", f"둘 다 비어 있으면 같다고 나온다 ({blank['model']})", blank["repo"], blank["file"], blank["line"], blank["code"])] if blank else []
        ev += [x for c in said for x in self.claims.proof(c, fn["repo"], _ev)]
        for s in p.get("siblings", []):
            if s["kind"] != "same-data" or any(f.startswith("같은 자료(") for f in flags):
                ev.append({**s["evidence"], "kind": "sibling", "detail": s["detail"] + f" ({s['other_route']})"})
        qs = ["이 진입점에 실제로 인증이 강제되는가? (게이트웨이/필터/어노테이션 근거 확인)",
              "어떤 역할/권한이 있어야 호출할 수 있어야 하는가? 코드에 그 검사가 있는가?"]
        if ids:
            qs.append(f"{', '.join(i['name'] for i in ids[:4])} 를 다른 사용자의 값으로 바꾸면 남의 데이터에 접근/변경되는가? "
                      "조회/수정 쿼리 조건에 로그인 사용자 식별자가 들어가는가?")
        if ajar or late:
            qs.append("주인이 아니라고 본 다음에 실행되는 줄은 어디인가? 그 확인을 지나지 않고 자료를 고치거나 읽는 길이 있는가?")
        if loose:
            qs.append(f"다른 묶음(회사·팀)의 {loose[2]} 를 적어 보내도 저장되는가? 저장한 뒤 그 자료의 이름이나 내용이 응답에 딸려 나오는가?")
        if p.get("siblings"):
            qs.append("검사가 있는 다른 진입점과 같은 동작을 검사 없이 할 수 있는가?")
        return {
            "key": _key("AUTHZ", fn["repo"], fn["file"], self.label(fid), e.get("method"), e.get("path")),
            "type": "AUTHZ", "cat": "AUTHZ", "priority": prio, "score": score,
            "title": f"{e.get('method')} {e.get('path')} — 인가 검토",
            "repo": fn["repo"], "file": mw_loc[0] if mw_loc else fn["file"], "line": mw_loc[1] if mw_loc else fn["line"],
            "fid": fid, "fn": self.label(fid),
            "entry": self._entry_info(fid, p), "flags": flags, "evidence": ev,
            "facts": {"baseline": baseline, **({"rule": "ref" if loose else "passable" if ajar or late else "scope"} if loose or ajar or late or bare else {}), "inputs": p["inputs"], "id_inputs": [i["name"] for i in ids],
                      "role_checks": len(p["role"]), "principal_uses": len(p["principal"]), "owner_compares": len(p["owner_cmp"]),
                      "data_writes": len(writes), "data_reads": len(reads), "state_actions": [a["detail"] for a in p["state_actions"]],
                      "session_reads": sorted({x["key"] for x in p["sess_r"]}), "session_writes": sorted({x["key"] for x in p["sess_w"]}),
                      "admin_like": admin_like, "siblings": p.get("siblings", [])},
            "questions": qs,
            "request_template": self._request(fid, p, mode="idor" if ids else "plain"),
        }

    _ASKER = ("authinfo", "access_token(", "request_context", "http_request(", "http_headers(", "requestinfo", "ctx.user", "context.user", "req.user", "request.user", "session.user", "g.user")
    _PERSON = frozenset(("user", "customer", "member", "account", "employee", "patient", "student", "owner", "client", "buyer", "tenant"))

    def _tool_users(self, fn: dict, e: dict, ids) -> bool:
        """AI 도구마다 권한을 물을 것인가: 같은 저장소의 다른 도구가 부른 사람을 가려 쓰거나, 프로그램 안의 AI 가 누구의 자료인지를 직접 정할 때"""
        if not hasattr(self, "_tool_who"):
            self._tool_who = set()
            for x, q in self._profiles.items():
                kind = q["entry"].get("framework")
                if kind == "llm-tool" and q["principal"] or kind == "mcp" and any(w in (v.get("code") or "").lower() for v in q["principal"] for w in self._ASKER):
                    self._tool_who.add((self.g.funcs[x]["repo"], kind))
        kind = e["framework"]
        return (fn["repo"], kind) in self._tool_who or kind == "llm-tool" and any(self._PERSON & set(_name_words(i["name"])) for i in ids)

    def _queryset_bypass(self, fid) -> str:
        """DRF/Django: 클래스에 사용자 범위 get_queryset() 이 있는데 이 액션은 Model.objects.get/filter 로 직접 조회
        (self.get_object()/self.get_queryset() 우회 → 범위 밖 객체 접근, CVE-2026-27839 wger)"""
        g, fn = self.g, self.g.funcs[fid]
        if fn["lang"] != "python" or not fn.get("cls"):
            return ""
        c = self.cls_by_fid.get(fid)
        if not c:
            return ""
        gq = None
        for cc in g._chain_of(c):
            for mid in g.methods.get((cc["repo"], cc["name"], "get_queryset"), []):
                gq = mid
                break
            if gq:
                break
        if not gq or fn["name"] in ("get_queryset", "get_object"):
            return ""
        gq_txt = " ".join(ln for _n, ln in self.src.body(g.funcs[gq]))
        if not re.search(r"request\.user|self\.request\.user|owner|user=|user_id|get_owner", gq_txt):
            return ""
        body = [(n, ln) for n, ln in self.src.body(fn)[1:]]
        txt = " ".join(ln for _n, ln in body)
        if re.search(r"self\.get_object\(|self\.get_queryset\(|self\.filter_queryset\(", txt):
            return ""
        m = re.search(r"\b([A-Z]\w*)\.objects\.(get|filter|in_bulk)\(|get_object_or_404\(\s*([A-Z]\w*)", txt)
        if not m or re.search(r"request\.user|user=|owner=", m.string[m.start():m.start() + 200]):
            return ""
        return (f"클래스의 get_queryset() 은 사용자 범위로 제한하는데 이 액션은 {m.group(1) or m.group(3)} 을(를) "
                "직접 조회함 (self.get_object() 우회 → 다른 사용자 객체 접근 가능)")

    _PERM_MIXIN_RE = re.compile(r"(?i)(perm\w*|login|auth\w*|access|staff|superuser|admin|owner|userpassestest|role)\w*mixin|"
                                r"mixin\w*(perm|login|auth|access)")

    def _by_model(self, repo: str, recv: str) -> bool:
        """파이썬 ORM 에서 모델에 대고 바로 찾는가: Order.query · Order.query.options(…) (Flask-SQLAlchemy), Order (peewee · Tortoise · Beanie · Pony)"""
        head, dot, rest = recv.partition(".query")
        dot = dot and (not rest or rest[0] == ".")
        name = (head if dot else recv).rpartition(".")[2]
        if not name.isidentifier() or not name[0].isupper() or name.isupper():
            return False
        c = self.g._class(repo, name) if not dot else None
        return bool(dot) or c is not None and any(b.rpartition(".")[2] in ("Model", "Document", "SQLModel", "Entity") for cc in self.g._chain_of(c) for b in cc["bases"])

    def _is_model_class(self, repo, name) -> bool:
        """ORM 모델 클래스인지 (Eloquent Model / Doctrine Entity / ActiveRecord 상속)"""
        c = self.g._class(repo, name)
        if not c:
            return False
        bases = {b.split("\\")[-1] for cc in self.g._chain_of(c) for b in cc["bases"]}
        return bool(bases & {"Model", "Authenticatable", "Pivot", "ActiveRecord", "Eloquent"}) or \
            any(a["name"] in ("Entity", "ORM\\Entity") for a in c.get("annotations", []))

    def _cbv_ignored_perm(self, fid) -> str:
        """Django CBV: permission_required 속성을 지정했지만 상속 체인에 PermissionRequiredMixin 류가 없어 무시됨
        (CVE-2026-40474 wger GymConfigUpdateView(WgerFormMixin, UpdateView) + permission_required)"""
        g, fn = self.g, self.g.funcs[fid]
        e = g.entries.get(fid) or {}
        if fn["lang"] != "python" or not fn.get("cls") or e.get("framework") != "django":
            return ""
        c = self.cls_by_fid.get(fid)
        if not c:
            return ""
        chain = g._chain_of(c) or [c]
        attrs = {}
        for cc in chain:
            for k, v in (cc.get("attrs") or {}).items():
                attrs.setdefault(k, v)
        if "permission_required" not in attrs:
            return ""
        bases = {b.split(".")[-1] for cc in chain for b in cc["bases"]}
        if any(self._PERM_MIXIN_RE.search(b) for b in bases):
            return ""
        for cc in chain:      # @method_decorator(login_required/permission_required, name='dispatch') 또는 dispatch 재정의
            if any(re.search(r"(?i)login|perm|staff|auth", a["name"] + " ".join(map(str, a.get("args", []))))
                   for a in cc.get("annotations", [])):
                return ""
            for mid in [m for m in cc["methods"] if g.funcs[m]["name"] == "dispatch"]:
                dtxt = " ".join(ln for _n, ln in self.src.body(g.funcs[mid]))
                if re.search(r"permission_required|has_perms?\(|login_required|is_authenticated|is_staff|is_superuser", dtxt) or any(re.search(r"(?i)login|perm|auth", a["name"] + " ".join(map(str, a.get("args", []))))
                                                 for a in g.funcs[mid]["annotations"]):
                    return ""
        return (f"{c['name']} 에 permission_required = {str(attrs['permission_required'])[:60]} 가 있지만 상속 체인에 "
                "PermissionRequiredMixin 류가 없어 실제로는 검사되지 않음")

    def _entry_info(self, fid, p):
        e = p["entry"]
        return {"method": e.get("method"), "path": e.get("path"), "framework": e.get("framework"),
                "file": e.get("file"), "line": e.get("line"), "exposure": p["exposure"], "auth": p["auth"]["status"],
                "auth_detail": (p["auth"].get("decisive") or {}).get("detail", ""), "external_paths": p["ext_paths"], "others": self.g.other_addresses(fid)[:8],
                "via": [{k: m["route"].get(k) or "" for k in ("kind", "repo", "file", "path", "filters")} for m in (self.g.exposure.get(fid) or {}).get("matches", [])[:3]]}

    # ------------------------------------------------------------ 후보: 필드 추가 (mass assignment)
    _OWNER_FIELD_RE = re.compile(r"(?i)^(user|owner|author|creator|account|customer|client|patient|member|tenant|organization|org|"
                                 r"company|employee|student|seller|buyer|requester|created_?by|uploaded_?by|sender|recipient)(_?id|Id|_fk)?$")

    def _owned_entity(self, repo, datas) -> tuple | None:
        """데이터 접근 코드에 나오는 엔티티 클래스 중 소유자 필드(user_id/owner/tenant_id …)가 있는 것 → (클래스, 필드)"""
        seen = set()
        for d in datas:
            txt = (d.get("code") or "") + " " + (d.get("detail") or "")
            for nm in re.findall(r"\b([A-Z][a-z]\w*)\b", txt):
                if nm in seen or nm.endswith(("Service", "Controller", "Repository", "Repo", "Dao", "Mapper", "Exception")):
                    continue
                seen.add(nm)
                for cand in (nm, nm[:-1] if nm.endswith("s") else nm):        # self.appointments → Appointment
                    c = self.g._class(repo, cand)
                    if c is None:
                        continue
                    f = next((k for k in (c.get("fields") or {}) if self._OWNER_FIELD_RE.match(k)), None)
                    if f is None:
                        txt2 = "\n".join(self.g._file_lines(c["repo"], c["file"])[c["line"] - 1:(c.get("end_line") or c["line"] + 60)])
                        m = re.search(r"(?i)\b(belongs_to|ForeignKey|ManyToOne|references)\b[^\n]*\b(user|owner|account|customer|patient|"
                                      r"tenant|organization|member|employee|student)\b", txt2)
                        f = m.group(2) if m else None
                    if f:
                        return (c["name"], f)
            for m in re.finditer(r"\.(\w+)s?\.(find\w*|get\w*|first\w*|filter|where|update\w*|delete\w*)\(", txt):
                cand = m.group(1)[:1].upper() + m.group(1)[1:].rstrip("s")
                c = self.g._class(repo, cand)
                if c is not None:
                    f = next((k for k in (c.get("fields") or {}) if self._OWNER_FIELD_RE.match(k)), None)
                    if f:
                        return (c["name"], f)
        return None

    def _explicit_safe_fields(self, repo, cname) -> bool:
        """serializer/폼 클래스가 쓰기 가능한 필드를 명시하고, 그 안에 권한/소유/금액 같은 민감 필드가 없으면 True"""
        c = self.g._class(repo, cname)
        if c is None:
            return False
        txt = "\n".join(self.g._file_lines(c["repo"], c["file"])[c["line"] - 1:(c.get("end_line") or c["line"] + 80)])
        if re.search(r"""fields\s*=\s*['"]__all__['"]|\bexclude\s*=""", txt):
            return False
        head = txt.split("\n", 1)[0]
        # 일반 Serializer / Form / Pydantic 모델: 선언한 필드만 받는다 (미선언 키는 버림) → 선언 필드에 민감 필드가 없으면 안전
        if re.search(r"\(\s*(?:serializers\.|rest_framework\.serializers\.)?Serializer\s*\)|\(\s*(?:forms\.)?Form\s*\)|"
                     r"\(\s*(?:pydantic\.)?BaseModel\s*\)", head) and not re.search(r"\bclass\s+Meta\b|extra\s*=\s*['\"]allow", txt):
            decl = [m.group(1) for m in re.finditer(r"(?m)^\s+(\w+)\s*=\s*(?:serializers|forms|fields)\.\w+\(([^\n]*)", txt)
                    if not re.search(r"read_only\s*=\s*True", m.group(2))]
            decl += re.findall(r"(?m)^\s{4}(\w+)\s*:\s*[\w\[\]|., ]+(?:=|$)", txt)
            if decl:
                # 비밀번호 류는 사용자가 정하는 값이 정상 (가입/변경 폼) — 권한·소유·금액 필드만 민감으로 본다
                return not any(SENSITIVE_FIELD_RE.match(f) and not re.match(r"(?i)^(password\d?|passwd|pwd|new_?password|"
                                                                            r"confirm_?password|password_?confirm\w*)$", f) for f in decl)
        fm =re.search(r"""\bfields\s*=\s*[\[(]([^\])]*)[\])]""", txt)
        if not fm:
            return False
        ro = re.search(r"""read_only_fields\s*=\s*[\[(]([^\])]*)[\])]""", txt)
        writable = set(re.findall(r"""['"](\w+)['"]""", fm.group(1))) - set(re.findall(r"""['"](\w+)['"]""", ro.group(1) if ro else ""))
        return not any(SENSITIVE_FIELD_RE.match(f) for f in writable)

    _OWNER_FIELD = re.compile(r"(?i)^(id_users?_\w+|\w*_users?_id|user_?id|owner(_?id)?|\w+_owner(_id)?|owner_\w+_id|author_?id|"
                              r"created_?by(_id)?|tenant_?id|org(anization)?_?id|account_?id|customer_?id|provider_?id|"
                              r"member_?id|company_?id|team_?id|seller_?id|merchant_?id|workspace_?id|id_(user|owner|tenant|"
                              r"account|customer|provider|member|company|organization)s?)$")
    _BODY_SRC = re.compile(r"(?i)json_decode\(\s*(?:request\(|input\(|\$this->input->(?:post|get|raw_input_stream)|"
                           r"\$request->(?:input|get|getContent|all)\(|file_get_contents\(\s*['\"]php://input)|"
                           r"^\s*(?:\$request->(?:all|input|post|json|validated)\(\s*\)|\$_POST|\$_REQUEST|req\.body|"
                           r"request\.(?:get_json\(\)|json|data|POST)|ctx\.request\.body)\s*;?\s*$")
    _SAVE_NAMES = re.compile(r"(?i)^(save|update\w*|insert\w*|upsert|create|store|persist|merge|fill|forceFill|"
                             r"saveOrUpdate|replace|patch|modify|edit|put|set_?attributes)$")
    _ONLY_CALL = re.compile(r"(?i)^(only|array_fields|array_intersect_key|filter_fields|pick|permit)$")

    def _owner_field_from_body(self, fid):
        """요청 본문 전체(디코딩한 JSON/폼 배열)를 저장 호출에 넘기는데, 허용 필드 목록에 소유자 필드가 있고
        저장 전에 그 필드를 서버 값으로 덮어쓰지 않으면 (필드, 저장 코드, 목록 출처). 목록을 읽을 수 없으면 판정하지 않는다"""
        g, fn = self.g, self.g.funcs[fid]
        asg = fn.get("assigns") or {}
        body_vars = {v.lstrip("$") for v, lst in asg.items() for a in lst if self._BODY_SRC.search(a.get("text") or "")}
        if not body_vars:
            return None
        calls = g._calls_by_caller.get(fid, [])
        saves = [c for c in calls if self._SAVE_NAMES.match(c["name"]) and c["args"] and
                 (c["args"][0].get("text") or "").strip().lstrip("&$") in body_vars]
        if not saves:
            return None
        fields, src = None, ""
        for c in calls:
            if not self._ONLY_CALL.match(c["name"]) or len(c["args"]) < 2:
                continue
            if (c["args"][0].get("text") or "").strip().lstrip("&$") not in body_vars:
                continue
            lst_txt = (c["args"][1].get("text") or "").strip()
            lit = re.findall(r"""['"](\w+)['"]""", lst_txt)
            if lst_txt.startswith("[") and lit:
                fields, src = lit, "호출 인자"
            else:
                pm = re.match(r"^\$?(?:this->|self\.|this\.|self::\$?|static::\$?)?(\w+)$", lst_txt)
                if pm:
                    fields, src = self._prop_list(fn, pm.group(1)), f"{pm.group(1)}"
            if fields:
                break
        if not fields:
            return None
        # 소유권 필드 = 이 레포가 실제로 로그인 사용자와 비교/조회 조건으로 쓰는 필드 (이름만으로 추측하지 않음:
        # id_users_customer 처럼 다른 사람을 가리키는 참조 필드는 정상 입력이다)
        repo_owner = self._repo_owner_fields(fn["repo"])
        owners = [f for f in fields if f.lower() != "id" and f.lower() in repo_owner]
        if not owners:
            return None
        text = "\n".join(l for _, l in self.src.body(fn))
        for of in owners:
            # 저장 전에 그 키를 서버 값으로 덮어쓰면 안전: $x['owner_id'] = ... / x.owner_id = ... / x["owner_id"] = ...
            if any(re.search(rf"""\$?{re.escape(v)}\s*(\[\s*['"]{re.escape(of)}['"]\s*\]|(->|\.){re.escape(of)}\b)\s*=(?!=)""", text)
                   for v in body_vars):
                continue
            return of, saves[0]["code"], src
        return None

    _PRINC = (r"(?:\(\s*int\s*\)\s*|int\(\s*|Number\(\s*|String\(\s*)?\$?(?:this->)?(?:user_?id|userId|uid|"
              r"current_?user(?:_id|\.id|->id|\(\)->id)?|currentUser(?:Id|\.id|\.getId\(\))?|auth\(\)->id\(\)|Auth::id\(\)|"
              r"auth\(\)->user\(\)->id|Auth::user\(\)->id|session\(\s*['\"]user_id['\"]\s*\)|\$_SESSION\[['\"]\w*user\w*['\"]\]|"
              r"req\.user\.(?:id|_id|sub)|request\.user(?:\.id|\.pk)?|g\.user\.id|principal\.\w+|me\.id|getUserId\(\)|"
              r"getCurrentUserId\(\)|getLoginUser\(\)\.getId\(\)|SecurityUtils\.get\w*Id\(\)|StpUtil\.getLoginId\w*\(\))")
    _OWN_CMP = None

    def _repo_owner_fields(self, repo: str) -> set:
        """레포 코드에서 로그인 사용자와 비교·조회 조건으로 묶이는 필드 이름 (소유권 필드)"""
        cache = self.__dict__.setdefault("_own_cache", {})
        if repo in cache:
            return cache[repo]
        if LogicAnalyzer._OWN_CMP is None:
            P = self._PRINC
            LogicAnalyzer._OWN_CMP = [
                re.compile(rf"""['"](\w+)['"]\s*\]?\s*(?:===?|!==?|=>|:|,)\s*{P}"""),                 # $x['f'] !== $user_id / ['f' => $user_id] / where('f', $uid)
                re.compile(rf"""{P}\s*(?:===?|!==?)\s*(?:\(\s*int\s*\)\s*)?\$?[\w.>$-]*\[\s*['"](\w+)['"]\s*\]"""),
                re.compile(rf"""[\w$]+(?:->|\.)(\w+)(?:\(\))?\s*(?:===?|!==?|\.equals\(|\s+is\s+)\s*{P}"""),  # obj.owner_id == current_user.id
                re.compile(rf"""{P}\s*(?:===?|!==?|\.equals\()\s*[\w$]+(?:->|\.)(\w+)\b"""),
                re.compile(rf"""\b(\w+)\s*=\s*{P}\s*[,)]"""),                                         # filter(owner=request.user) / where(user_id=uid)
            ]
        files = {f["file"] for f in self.g.funcs_in_repo(repo)}
        out = set()
        for fl in files:
            txt = "\n".join(self.g._file_lines(repo, fl) or [])
            if not re.search(r"(?i)user|owner|session|auth|principal|login|me\.id", txt):
                continue
            for line in txt.split("\n"):
                if len(line) > 4000 or not re.search(r"(?i)user|uid|session|auth|principal|login|me\.id", line):
                    continue
                for rx in LogicAnalyzer._OWN_CMP:
                    for m in rx.finditer(line):
                        f = m.group(1)
                        if f and f.lower() not in ("id", "user", "auth", "session"):
                            out.add(f.lower())
        cache[repo] = out
        return out

    def _prop_list(self, fn, prop: str):
        """클래스 속성 배열 리터럴: public array $allowed_fields = ['a', 'b']; / ALLOWED = ['a', 'b'] / fields = ('a', 'b')"""
        g = self.g
        lines = g._file_lines(fn["repo"], fn["file"]) or []
        txt = "\n".join(lines)
        m = re.search(rf"""(?:\$|\b){re.escape(prop)}\s*=\s*(?:array\s*\(|\[|\()([^\]\);]*)""", txt)
        if not m:
            return None
        return re.findall(r"""['"](\w+)['"]""", m.group(1)) or None

    def _nest_whitelist(self, repo):
        """NestJS ValidationPipe 설정: True = whitelist/forbidNonWhitelisted 사용, False = ValidationPipe 는 있으나 없음 / 없음,
        None = NestJS 가 아니거나 판단 불가"""
        cache = self.__dict__.setdefault("_nest_wl", {})
        if repo in cache:
            return cache[repo]
        files = {f["file"] for f in self.g.funcs_in_repo(repo) if f["lang"] in ("typescript", "tsx")}
        nest, pipes = False, []
        for fl in sorted(files):
            txt = "\n".join(self.g._file_lines(repo, fl))
            if "@nestjs/" in txt:
                nest = True
            for m in re.finditer(r"new\s+ValidationPipe\s*\(([^;]{0,400}?)\)\s*\)?", txt):
                pipes.append(m.group(1))
        if not nest:
            res = None
        elif any(re.search(r"\b(whitelist|forbidNonWhitelisted)\s*:\s*true", a) for a in pipes):
            res = True
        else:
            res = False if pipes else None      # 파이프가 아예 없으면 검증 자체가 없음 — 다른 근거로 판단
        cache[repo] = res
        return res

    def _mass_assign(self, fid, p) -> list[dict]:
        g, fn, e = self.g, self.g.funcs[fid], p["entry"]
        out = []
        fe = self.frontend_fields(fid)
        for inp in p["inputs"]:
            if not inp["whole"]:
                continue
            info = self.dto_fields(fn["repo"], inp["type"]) if inp["type"] else None
            var, loose_type = inp["name"], False
            if var == "(요청 본문 전체)":
                flows = []
                # 본문 전체를 담은 별칭: const updates = { ...req.body } / data = request.get_json() / $data = $request->all()
                # const { id, name } = req.body 의 id 는 본문의 한 조각이지 본문 전체가 아니다. const { body } = req 는 전체다
                def whole(a) -> bool:
                    t = (a.get("text") or "").split(" as ")[0].strip()
                    if "part" in a:
                        return a["part"] == "body" and t in ("req", "request", "ctx.request")
                    return bool(WHOLE_BODY_RE.search(t) or
                                re.match(r"^\{\s*\.\.\.(req|request|ctx\.request)\.body\s*\}?$|^Object\.assign\(\s*\{\}\s*,\s*(req|request)\.body|"
                                         r"^(req|request|ctx\.request|ctx)\.body\s*(\|\||\?\?)\s*\{\s*\}$|^request\.(get_json|json)\b.*(or\s*\{\})?$", t))
                aliases = {v for v, lst in (fn.get("assigns") or {}).items() for a in lst if whole(a)}
                # const { user } = req.body → User.update(user): 조각이라도 객체째 저장하면 그 안의 필드는 보내는 쪽이 정한다
                lumps = {v for v, lst in (fn.get("assigns") or {}).items() for a in lst
                         if a.get("part") and _words_of(a["part"].rsplit(".", 1)[-1]) & _LUMP and whole({"text": a.get("text")})}

                def passed(at: str, name: str) -> str:
                    """이 인자로 넘기는 것이 본문 전체이거나 객체째 받은 조각이면 그 이름"""
                    spread = at.startswith("{") and at[1:].lstrip().startswith("...")             # new User({ ...body, role })
                    v = at[1:].lstrip()[3:].split(",")[0].strip(" }") if spread else at
                    if not spread and WHOLE_BODY_RE.search(at) or v in aliases or spread and (v + ".").startswith(tuple(x + "." for x in (*aliases, "req.body", "request.body", "ctx.request.body"))):
                        return "요청 본문 전체"
                    return v if v in lumps and name in _ORM_WRITE else ""
                for c in g._calls_by_caller.get(fid, []):
                    for a in c["args"]:
                        nm = c["name"]
                        if what := passed((a.get("text") or "").split(" as ")[0].strip(), nm):
                            flows.append({"steps": [_ev("flow", f"{c['recv'] + '.' if c['recv'] else ''}{nm}({what})", fn["repo"], fn["file"], c["line"], c["code"])],
                                          "sink": nm, "write": bool(DATA_WRITE_RE.match(nm) or re.match(r"(?i)^(assign|merge|fill|forceFill|set\w*|update\w*|create\w*)$", nm))})
                # 저장/병합/복사로 가는 호출만: parseXml(req.body)/JSON 검증/로그 같은 읽기 전용 전달은 대량 할당이 아니다
                # 클래스 생성자 바인딩(OrderSerializer(data=request.data) / Model(**data) / new Dto(body))은 대량 할당 경로로 유지
                flows = [f for f in flows if f["write"] or re.match(r"(?i)^(extend|defaults|defaultsDeep|mergeWith|"
                                                                     r"assignIn|set|save|persist|insert\w*|upsert)$", f["sink"])
                         or re.match(r"^[A-Z]\w*$", f["sink"])]
                # 명시 필드 목록 serializer/폼(DRF Meta.fields = [...], Django ModelForm, Pydantic 모델)이고 민감 필드가 쓰기 가능하지 않으면 안전
                flows = [f for f in flows if not (re.match(r"^[A-Z]\w*(Serializer|Form|Schema|In|Create|Update|Input|Request)$", f["sink"])
                                                  and self._explicit_safe_fields(fn["repo"], f["sink"]))]
                if not flows:
                    continue
                fields, excluded, cls = {}, [], None
            else:
                flows = self.whole_flow(fid, var)
                for f in flows:
                    f["write"] = True
                if not flows and (info is None or fn["lang"] in ("go", "csharp")):
                    continue
                fields, excluded, cls = info if info else ({}, [], None)
                # NestJS: ValidationPipe 에 whitelist 가 없으면 DTO 에 선언되지 않은 속성도 그대로 남아 서비스로 전달된다
                nest_wl = self._nest_whitelist(fn["repo"]) if fn["lang"] in ("typescript", "tsx") and inp["type"] else None
                if nest_wl is not None and flows and (str(inp["type"]).split("<")[0].strip() in ("Partial", "Record", "Pick", "Omit", "Required", "DeepPartial", "any", "object", "unknown") or str(inp["type"])[:1] == "{"):
                    nest_wl, loose_type = None, True         # 클래스가 아닌 형에는 ValidationPipe 가 걸리지 않는다
                if nest_wl is True and flows and not any(SENSITIVE_FIELD_RE.match(f) for f in fields):
                    continue                     # whitelist: true → 미선언 필드는 제거됨, 선언 필드에 민감 필드 없음
                if nest_wl is False and flows:
                    inp = {**inp, "nest_no_whitelist": True}
            entity = bool(cls and any(a["name"] in ("Entity", "Document", "Table") for a in cls["annotations"]))
            setter = bool(cls and (any(a["name"] in ("Data", "Setter", "Value") for a in cls["annotations"]) or
                                   cls.get("kind") == "record" or
                                   any(g.funcs.get(m, {}).get("name", "").startswith("set") for m in cls["methods"]) or
                                   fn["lang"] not in ("java", "kotlin")))
            sent = set()
            fe_known = [f for f in fe if not f["dynamic"]]
            for f in fe_known:
                sent |= {_norm_field(x) for x in f["fields"]}
            unsent = [f for f in fields if fe_known and _norm_field(f) not in sent]
            sensitive = [f for f in fields if SENSITIVE_FIELD_RE.match(f)]
            hidden_sensitive = [f for f in sensitive if not fe_known or _norm_field(f) not in sent]
            score = 2 + (3 if flows else 0) + (3 if hidden_sensitive else 0) + (2 if entity else 0) + \
                (2 if p["exposure"] in ("EXTERNAL", "FRONTEND_CALLED", "UNKNOWN") else 0) + (1 if unsent else 0)
            if not fields and var == "(요청 본문 전체)":
                score += 2
            if inp.get("nest_no_whitelist") or loose_type:
                score += 2
            over = any(f.get("over") for f in flows) and any(i["where"] == "path" and (i["id_like"] or i.get("held")) for i in p["inputs"]) and (not fields or any(f.lower() in ("id", "_id") for f in fields))
            prio = "P1" if score >= 9 else "P2" if score >= 6 else "P3"
            flags = []
            if entity:
                flags.append(f"요청을 엔티티 {cls['name']} 로 직접 바인딩")
            if flows:
                flags.append("요청 객체 전체가 저장/복사 호출로 전달됨: " + ", ".join(sorted({f['sink'] for f in flows})))
            if hidden_sensitive:
                flags.append("민감해 보이는 필드를 받을 수 있음" + (" (프론트는 안 보냄)" if fe_known else "") + ": " + ", ".join(hidden_sensitive))
            if unsent:
                flags.append("DTO 에는 있지만 프론트 요청에는 없는 필드: " + ", ".join(unsent))
            if over:
                flags.append("저장은 기록에 든 id 로 고칠 줄을 고르는데 본문이 그 id 를 덮을 수 있음 — 주소의 번호를 확인했어도 본문에 적은 남의 번호가 바뀐다")
            if loose_type:
                flags.append(f"본문의 형({inp['type'][:60]})이 클래스가 아니라서 ValidationPipe 가 아무 필드도 걸러 내지 않음")
            if inp.get("nest_no_whitelist"):
                flags.append("ValidationPipe 에 whitelist/forbidNonWhitelisted 가 없음 — DTO 에 선언되지 않은 필드(상태·금액 등)도 "
                             "그대로 통과해 병합/저장됨")
            if not setter and cls:
                flags.append("setter/@Data 를 못 찾음 (실제 바인딩 여부 확인 필요)")
            ev = [_ev("binding", inp["detail"], fn["repo"], fn["file"], inp["line"], inp["detail"])]
            if cls:
                ev.append(_ev("dto", f"{cls['name']} 필드 {len(fields)}개" + (f", 제외 {', '.join(f'{a}({b})' for a, b in excluded)}" if excluded else ""),
                              cls["repo"], cls["file"], cls["line"]))
            for f in flows[:3]:
                ev.extend(f["steps"])
            for f in fe[:3]:
                ev.append(_ev("frontend-request", f"{'프론트' if f['frontend'] else '호출측'} 전송 필드: {', '.join(f['fields']) or '(동적/알 수 없음)'}",
                              f["repo"], f["file"], f["line"], f["code"]))
            extra = {f: _sample_value(f, fields.get(f, "")) for f in (hidden_sensitive or unsent or list(fields))[:8]}
            base = {f: _sample_value(f, fields.get(f, "")) for f in (sorted(sent) if fe_known else [])}
            base = {f: v for f, v in base.items() if f in {_norm_field(k): k for k in fields} or True}
            out.append({
                "key": _key("MASS_ASSIGN", fn["repo"], fn["file"], self.who(fid), var),
                "type": "MASS_ASSIGN", "cat": "MASS_ASSIGN", "priority": prio, "score": score,
                "title": f"{e.get('method')} {e.get('path')} — 요청 객체 {inp['type'] or var} 필드 추가 가능성",
                "repo": fn["repo"], "file": fn["file"], "line": inp["line"], "fid": fid, "fn": self.label(fid),
                "entry": self._entry_info(fid, p), "flags": flags, "evidence": ev,
                "facts": {"bound_var": var, "dto": cls["name"] if cls else None, "fields": fields,
                          "excluded": [{"field": a, "why": b} for a, b in excluded], "sensitive": sensitive,
                          "frontend_sends": sorted({x for f in fe_known for x in f["fields"]}), "frontend_known": bool(fe_known),
                          "not_sent_by_frontend": unsent, "flows_to": sorted({f["sink"] for f in flows}), "entity": entity},
                "questions": ["추가로 넣은 필드가 실제로 저장되는가? (복사/매핑 과정에서 걸러지는지 확인)",
                              "저장 전에 이 필드들을 서버 값으로 덮어쓰는가?",
                              "역할/소유자/금액/상태 필드를 바꾸면 권한이나 금전적 이득이 생기는가?"],
                "request_template": self._request(fid, p, mode="mass", body={**{k: "..." for k in sorted({x for f in fe_known for x in f['fields']})}, **extra}),
            })
        return out

    @staticmethod
    def _boxes(fn: dict, ins: list) -> dict:
        """요청을 묶음째 담은 변수 → 어느 묶음인가: const data = await req.json(); data.orderId"""
        fam = family(fn["lang"])
        got = {v.lstrip("$"): w for v, lst in (fn.get("assigns") or {}).items() for a in lst if not a.get("part") and (w := boxed(a.get("text") or "", fam))}
        return got | {o["name"]: o["where"] for o in ins if o["whole"] and str(o["name"]).isidentifier() and str(o["type"]).split("<")[0].split("[")[0].rsplit(".", 1)[-1] in _LOOSE_TYPES}

    @staticmethod
    def _told(fn: dict, line: str, nm: str, boxes: dict) -> bool:
        """이 줄의 이름이 보낸 값인가. 이 함수가 만들거나 찾아 온 것의 칸(user.admin)은 이름이 같아도 보낸 값이 아니다"""
        mine, seen = {v.lstrip("$") for v in fn.get("assigns") or {}} | {"this", "self", "config", "settings", "process", "env"}, False
        for root, mem, _i in chains(line):
            if root == nm:
                return True
            if any(m == nm for m, _how in mem):
                seen = True
                if root in boxes or root not in mine or asked(root, mem, family(fn["lang"]))[1]:
                    return True
        return not seen

    # ------------------------------------------------------------ 후보: 상태/단계
    def _state(self, fid, p, profiles) -> list[dict]:
        g, fn, e = self.g, self.g.funcs[fid], p["entry"]
        out, boxes = [], None
        if p.get("signed") == "ok":                          # 서명을 확인한 통지: 상태 값을 적은 것은 결제 대행사다
            return out
        body, told = self.src.body(fn), {c["name"] for c in p.get("claims") or []}
        paid = p.get("paid")
        tool = e["framework"] if e.get("framework") in ("mcp", "llm-tool") else ""
        for inp in p["inputs"]:
            if not inp["state_like"] or paid and any(inp["name"] in ks for ks in paid.values()) or inp["name"] in told and inp["where"] in ("cookie", "cookies", "header", "headers"):
                continue
            nm = re.escape(inp["name"])
            conds = [(no, l.strip()) for no, l in body if re.search(rf"\b(if|unless|elif|when|switch|case|while)\b.*\b{nm}\b|\b{nm}\b\s*\?|"
                                                                     rf"\b{nm}\b\s*(==|!=|===|&&|\|\|)", l)]
            if conds:
                boxes = self._boxes(fn, p["inputs"]) if boxes is None else boxes
                conds = [(no, l) for no, l in conds if self._told(fn, l, inp["name"], boxes)]
            if not conds:
                continue
            word = inp["name"].lower().replace("_", "").removeprefix("is")
            if inp["where"] == "path" or (tool or not p["state_actions"] and (str(e.get("method") or "").upper() == "GET" or e.get("framework") == "livewire")) and \
                    word in ("status", "state", "owner", "level", "grade", "role", "phase", "stage", "self") or \
                    tool and (word in ("success", "succeeded", "done", "completed", "valid") or word.startswith("skip") and not any(w in word for w in ("confirm", "approv", "check", "verif", "auth", "valid"))):
                continue                      # 경로의 소유자 이름(/{owner}/{repo}) · 목록을 거르는 조회 조건 (?status=active) · 도구에게 무엇을 할지 적은 말(status="PAUSED")
            score = 6 + (2 if p["state_actions"] else 0) + (2 if p["exposure"] in ("EXTERNAL", "FRONTEND_CALLED", "UNKNOWN") else 0)
            if tool == "mcp":
                score = min(score, 8)         # 도구를 부르기 전에 사람에게 묻는 것은 MCP 를 쓰는 쪽 프로그램도 한다
            out.append({
                "key": _key("CLIENT_STATE", fn["repo"], fn["file"], self.who(fid), inp["name"]),
                "type": "CLIENT_STATE", "cat": "STATE", "priority": "P1" if score >= 9 else "P2", "score": score,
                "title": f"{e.get('method')} {e.get('path')} — 클라이언트가 보낸 '{inp['name']}' 값으로 분기",
                "repo": fn["repo"], "file": fn["file"], "line": conds[0][0], "fid": fid, "fn": self.label(fid),
                "entry": self._entry_info(fid, p),
                "flags": [f"요청 값 {inp['name']}({inp['where']}) 이 조건문에 사용됨"] + ([f"도구 인자는 AI 가 채운다: 대화나 읽은 글에 숨은 지시로 {inp['name']} 가 참이 될 수 있다"] if tool else []) +
                         ([f"분기 뒤 상태 변경: {', '.join(a['detail'] for a in p['state_actions'][:3])}"] if p["state_actions"] else []),
                "evidence": [_ev("input", inp["detail"], fn["repo"], fn["file"], inp["line"], inp["detail"])] +
                            [_ev("condition", "요청 값으로 분기", fn["repo"], fn["file"], no, l) for no, l in conds[:4]] +
                            [{k: v for k, v in a.items() if k != "depth"} for a in p["state_actions"][:4]],
                "facts": {"input": inp, "conditions": len(conds), **({"rule": "confirm"} if tool else {})},
                "questions": [f"{inp['name']} 를 조작하면(true/다음 단계/관리자) 앞 단계 검증 없이 진행되는가?",
                              "서버에 저장된 상태(세션/DB)로 다시 확인하는가?"],
                "request_template": self._request(fid, p, mode="state", override={inp["name"]: _flip(inp["name"])}),
            })
        # 근거로 쓸 상태 변경만 추린다: 인프라 호출과, 8개 이상의 진입점이 함께 거치는 공용 도우미 안의 호출은 뺀다
        shared = getattr(self, "_state_shared", None)
        if shared is None or getattr(self, "_state_shared_of", None) is not profiles:
            shared = collections.Counter()
            for op in profiles.values():
                for d in {a["detail"] for a in op["state_actions"] if a.get("depth", 0) >= 1}:
                    shared[d] += 1
            self._state_shared, self._state_shared_of = shared, profiles
        biz_acts = [a for a in p["state_actions"]
                    if not _infra_state_action(a.get("detail", ""), a.get("code", ""))
                    and not (a.get("depth", 0) >= 1 and shared[a["detail"]] >= 8)]
        if biz_acts and not p["sess_r"] and not p["state_check"] and not paid:
            score = 4 + (2 if p["exposure"] in ("EXTERNAL", "FRONTEND_CALLED", "UNKNOWN") else 0) + (1 if p["auth"]["status"] in ("PUBLIC", "UNKNOWN") else 0)
            same_repo_flow = [o for o, op in profiles.items() if o != fid and op["sess_w"] and g.funcs[o]["repo"] == fn["repo"]]
            if same_repo_flow:
                score += 2
            if p["role"]:
                score = min(score, 5)       # 역할(관리자) 검사로 보호된 관리 작업: 선행 단계 우회 위험은 낮음
            out.append({
                "key": _key("STATE_SKIP", fn["repo"], fn["file"], self.who(fid)),
                "type": "STATE_SKIP", "cat": "STATE", "priority": "P1" if score >= 9 else "P2" if score >= 6 else "P3", "score": score,
                "title": f"{e.get('method')} {e.get('path')} — 상태 변경 전 선행 단계 확인이 보이지 않음",
                "repo": fn["repo"], "file": fn["file"], "line": fn["line"], "fid": fid, "fn": self.label(fid),
                "entry": self._entry_info(fid, p),
                "flags": [f"상태 변경 호출: {', '.join(a['detail'] for a in biz_acts[:3])}",
                          "세션 값 읽기/상태 조건이 이 진입점과 2단계 안쪽 함수에서 보이지 않음"] +
                         ([f"같은 레포에 세션 단계 값을 저장하는 진입점 있음: {', '.join(self.label(o) for o in same_repo_flow[:3])}"] if same_repo_flow else []),
                "evidence": [{k: v for k, v in a.items() if k != "depth"} for a in biz_acts[:6]],
                "facts": {"state_actions": [a["detail"] for a in biz_acts], "related_writers": [self.label(o) for o in same_repo_flow[:5]]},
                "questions": ["이 요청을 앞 단계(인증/결제/승인 등) 없이 바로 보내면 처리되는가?",
                              "호출되는 서비스/DB 쪽에서 상태를 확인하는가? (2단계보다 깊은 곳, 다른 레포 포함)"],
                "request_template": self._request(fid, p, mode="plain"),
            })
        return out

    # ------------------------------------------------------------ 후보: 경쟁 조건 / 트랜잭션 / TOCTOU
    def _race_scan(self, rf) -> dict:
        """_race 용 함수별 스캔 결과 (진입점과 무관 → 캐시): 트랜잭션/잠금/RMW/TOCTOU/확인-후-쓰기 줄"""
        hit = self._race_cache.get(rf)
        if hit is not None:
            return hit
        rfn = self.g.funcs[rf]
        body = self.src.body(rfn)
        sc = {"ann_tx": None, "ann_lock": None, "tx_line": None, "locks": [], "rmw": [], "toctou": [],
              "cta": [], "writer": False}
        annos = " ".join("@" + a["name"] + "(" + " ".join(map(str, a.get("args", []))) + ")" for a in rfn.get("annotations", []))
        c = self.cls_by_fid.get(rf)
        cann = " ".join("@" + a["name"] for a in (c["annotations"] if c else []))
        if TX_RE.search(annos + " " + cann):
            sc["ann_tx"] = _ev("transaction", f"{self.label(rf)}: {annos or cann}"[:160], rfn["repo"], rfn["file"], rfn["line"])
        if re.search(r"(?i)isolation\s*=\s*Isolation\.SERIALIZABLE|@Lock\b", annos):
            sc["ann_lock"] = _ev("lock", f"{self.label(rf)}: {annos[:120]}", rfn["repo"], rfn["file"], rfn["line"])
        for no, line in body:
            st = line.strip()
            if not st or st.startswith(("//", "#", "*")):
                continue
            if sc["tx_line"] is None and TX_RE.search(st):
                sc["tx_line"] = _ev("transaction", st[:120], rfn["repo"], rfn["file"], no, st)
            am = ATOMIC_SQL.search(st)
            if LOCK_RE.search(st) or (am and re.search(r"(?i)\bWHERE\b.*\b" + re.escape(am.group(1)) + r"\b\s*(>=|>|<=|<)", st)):
                sc["locks"].append(_ev("lock", "잠금/원자적 갱신", rfn["repo"], rfn["file"], no, st))
            # (SET qty = qty - ? 이지만 WHERE qty >= ? 조건이 없으면 보호로 치지 않음: 앞단 확인과 분리돼 초과 차감 가능)
            st_nostr = _STR_LIT.sub('""', st)
            # 제네릭 타입 표기(Promise<Appointment>, List<Item>)는 비교 연산자가 아니다
            st_nostr = re.sub(r"<\s*[A-Z][\w.]*(?:\s*(?:<|>|,|\[\]|\?)(?:\s*[\w.]+)?)*\s*>+", " ", st_nostr)   # 빈 단어 뒤 \s* 겹침 제거
            st_nostr = st_nostr.replace("->", ".").replace("=>", ",").replace("$", "")               # $order->amount 의 화살표는 빼기나 크기 비교가 아니다
            if _counter_hit(st_nostr) and ARITH_RE.search(st_nostr):
                sc["rmw"].append(_ev("read-modify-write", "한정 자원 값 계산/비교", rfn["repo"], rfn["file"], no, st))
            if EXISTS_RE.search(st):
                sc["toctou"].append((rf, no, st))
        for no, line in body:
            if _CTA_SKIP.search(line):
                continue
            if _CTA_RE.search(line):
                sc["cta"].append((rf, no, line.strip()))
        sc["writer"] = any(dc["op"] == "write" for dc in self.data_calls(rf))
        self._race_cache[rf] = sc
        return sc

    def _race(self, fid, p) -> list[dict]:
        g, fn, e = self.g, self.g.funcs[fid], p["entry"]
        out = []
        reach = [(rf, d) for rf, d, _ in self.reach(fid) if d <= 3]
        texts, prot, tx_ev, rmw, toctou, writers = {}, [], [], [], [], set()
        cta = []
        for rf, d in reach:
            rfn = g.funcs[rf]
            if rfn.get("kind") == "mybatis":
                continue
            sc = self._race_scan(rf)
            texts[rf] = self.src.body(rfn)        # 본문은 캐시하지 않음 (메모리)
            if sc["ann_tx"]:
                tx_ev.append(dict(sc["ann_tx"]))
            if sc["ann_lock"]:
                prot.append(dict(sc["ann_lock"]))
            if sc["tx_line"] and not tx_ev:
                tx_ev.append(dict(sc["tx_line"]))
            prot += [dict(x) for x in sc["locks"]]
            rmw += [dict(x) for x in sc["rmw"]]
            toctou += sc["toctou"]
            cta += sc["cta"]
            if sc["writer"]:
                writers.add(rf)
        # @Version 필드가 있는 엔티티를 쓰는지
        if self._version_classes is None:
            self._version_classes = {}
            for lst in g.classes.values():
                for c in lst:
                    if any(a.get("name") == "Version" for v in (c.get("field_annos") or {}).values() for a in v):
                        self._version_classes.setdefault(c["repo"], []).append(c)
        for c in self._version_classes.get(fn["repo"], ()):
            # 원문 SQL 로 갱신하면(jdbc.update("UPDATE items SET ...")) JPA @Version 이 적용되지 않는다
            if any(re.search(r"(?i)[\"']\s*UPDATE\s+\w+\s+SET\b", l) for b in texts.values() for _, l in b):
                continue
            if any(c["name"] in " ".join(l for _, l in b) for b in texts.values()):
                prot.append(_ev("lock", f"엔티티 {c['name']} @Version (낙관적 잠금)", c["repo"], c["file"], c["line"]))
        reads = [d for d in p["data"] if d["op"] == "read"]
        writes = [d for d in p["data"] if d["op"] == "write"]
        base_score = (2 if p["exposure"] in ("EXTERNAL", "FRONTEND_CALLED", "UNKNOWN") else 0) + \
            (1 if main_verb(e.get("method")) in (*CHANGING, "ANY") else 0)
        paired = any(f in self.races.pairs or f in self.races.calm for f in texts)          # 확인과 바꾸기를 짝지어 이미 판정했다 (races.py)
        if rmw and writes and reads and not prot and not paired:
            score = 6 + base_score + (1 if not tx_ev else 0)
            flags = ["한정 자원 값을 읽고 계산한 뒤 저장 (read-modify-write)",
                     "잠금/원자적 갱신(FOR UPDATE, @Version, SET x = x - ?, $inc, F(), Redis 락 등)이 보이지 않음"]
            flags.append("트랜잭션은 있음: 기본 격리 수준에서는 동시 요청 시 갱신 손실 가능" if tx_ev else "트랜잭션도 보이지 않음")
            out.append({
                "key": _key("RACE", fn["repo"], fn["file"], self.who(fid), "rmw"),
                "type": "RACE", "cat": "RACE", "priority": "P1" if score >= 9 else "P2", "score": score,
                "title": f"{e.get('method')} {e.get('path')} — 동시 요청 시 경쟁 조건 (잔액/재고/횟수 등)",
                "repo": fn["repo"], "file": rmw[0]["file"], "line": rmw[0]["line"], "fid": fid, "fn": self.label(fid),
                "entry": self._entry_info(fid, p), "flags": flags,
                "evidence": rmw[:6] + [{k: v for k, v in d.items() if k not in ("op", "fid", "depth")} for d in (reads[:3] + writes[:3])] + tx_ev[:3],
                "facts": {"reads": len(reads), "writes": len(writes), "transaction": bool(tx_ev), "locks": 0},
                "questions": ["같은 요청을 동시에 여러 개 보내면 한도/잔액/재고 검사를 모두 통과하는가? (이중 사용/초과 차감)",
                              "DB 조건부 갱신(UPDATE ... WHERE balance >= ?)이나 잠금이 다른 계층에 있는가?"],
                "request_template": self._request(fid, p, mode="plain") + "\n\n# DAST: 위 요청을 동시에 20~50개 전송 (Turbo Intruder / 병렬 클라이언트)",
            })
        write_ops = [d for d in p["data"] if d["op"] == "write" and d.get("depth", 0) <= 2]
        # 쓰기 함수(서비스 래퍼)를 부르는 호출 자체는 별도 쓰기가 아니다: router → userService.deleteUser() → DELETE 1건
        wnames = {g.funcs[w]["name"] for w in writers if w in g.funcs}
        write_ops = [d for d in write_ops if not any(d.get("detail", "").endswith(("." + nm + "()", " " + nm + "()")) for nm in wnames)]
        writers = {d["fid"] for d in write_ops} | {w for w in writers if w not in {d["fid"] for d in p["data"] if d["op"] == "write"}}
        if (len(writers) >= 2 or len({(d.get("line"), d.get("file")) for d in write_ops}) >= 2) and not tx_ev and not paired:
            score = 4 + base_score
            out.append({
                "key": _key("RACE", fn["repo"], fn["file"], self.who(fid), "tx"),
                "type": "RACE", "cat": "RACE", "priority": "P2" if score >= 6 else "P3", "score": score,
                "title": f"{e.get('method')} {e.get('path')} — 여러 쓰기가 하나의 트랜잭션으로 묶이지 않음",
                "repo": fn["repo"], "file": (write_ops[-1].get("file") if write_ops else fn["file"]) or fn["file"],
                "line": max((d.get("line") or 0) for d in write_ops) if write_ops else fn["line"], "fid": fid, "fn": self.label(fid),
                "entry": self._entry_info(fid, p),
                "flags": [f"쓰기 {max(len(writers), len(write_ops))}건: " + ", ".join(self.label(w) for w in sorted(writers)[:4]),
                          "@Transactional / transaction.atomic / DB::transaction 등이 보이지 않음 (부분 실패·중간 상태 노출·동시성 문제)"],
                "evidence": [{k: v for k, v in d.items() if k not in ("op", "fid", "depth")} for d in writes[:8]],
                "facts": {"writers": [self.label(w) for w in sorted(writers)]},
                "questions": ["중간 단계에서 실패하면 앞 단계 변경이 남는가? (예: 포인트 차감 후 주문 실패)",
                              "같은 요청을 동시에 보내면 중복 처리되는가?"],
                "request_template": self._request(fid, p, mode="plain") + "\n\n# DAST: 동시 전송 / 중간 단계 실패 유도 (잘못된 값으로 뒷 단계 실패)",
            })
        cta_prot = [x for x in prot if not re.search(r"\$inc|increment|decrement|Atomic|SET\s+\w+\s*=\s*\w+\s*[-+]",
                                                     str(x.get("code", "")) + str(x.get("detail", "")), re.I)]
        if cta and (writes or any(re.search(r"\.(update|save|insert|create|push|set)\w*\(", l) for b in texts.values() for _n, l in b)) \
                and not cta_prot and not paired:      # 트랜잭션은 확인-후-쓰기 경쟁을 막지 못한다 (기본 격리 수준)
            rf, no, line = cta[0]
            rfn = g.funcs[rf]
            out.append({
                "key": _key("RACE", rfn["repo"], rfn["file"], self.label(rf), "cta", no),
                "type": "RACE", "cat": "RACE", "priority": "P2", "score": 5 + base_score,
                "title": f"{e.get('method')} {e.get('path')} — 확인 후 쓰기 (check-then-act): 동시 요청 시 중복 처리",
                "repo": rfn["repo"], "file": rfn["file"], "line": no, "fid": fid, "fn": self.label(rf),
                "entry": self._entry_info(fid, p),
                "flags": ["중복/존재 여부를 확인한 뒤 쓰는데, 확인과 쓰기 사이에 잠금·유니크 제약·원자적 갱신이 보이지 않음"],
                "evidence": [_ev("check", "확인", rfn["repo"], rfn["file"], no, line)] +
                            [{k: v for k, v in d.items() if k not in ("op", "fid", "depth")} for d in writes[:3]],
                "facts": {}, "questions": ["같은 요청을 동시에 보내면 확인을 모두 통과해 중복 처리(중복 좋아요/쿠폰/가입)되는가?"],
                "request_template": self._request(fid, p, mode="plain") + "\n\n# DAST: 동시에 20개 이상 전송",
            })
        for rf, no, st in toctou[:3]:
            body = texts.get(rf, [])
            m = re.search(r"\(\s*([\w$.]+)", st[EXISTS_RE.search(st).start():]) if EXISTS_RE.search(st) else None
            var = m.group(1).split(".")[-1] if m else ""
            use = next(((n2, l2) for n2, l2 in body if n2 > no and FILE_USE_RE.search(l2) and (not var or var in l2)), None)
            if not use or prot:
                continue
            rfn = g.funcs[rf]
            out.append({
                "key": _key("RACE", rfn["repo"], rfn["file"], self.label(rf), "toctou", no),
                "type": "RACE", "cat": "RACE", "priority": "P3", "score": 3 + base_score,
                "title": f"{e.get('method')} {e.get('path')} — 파일 확인 후 사용 (TOCTOU)",
                "repo": rfn["repo"], "file": rfn["file"], "line": no, "fid": fid, "fn": self.label(rf),
                "entry": self._entry_info(fid, p),
                "flags": ["파일 존재/상태 확인과 실제 사용 사이에 경쟁 구간 (심볼릭 링크 교체 등)"],
                "evidence": [_ev("check", "확인", rfn["repo"], rfn["file"], no, st), _ev("use", "사용", rfn["repo"], rfn["file"], use[0], use[1].strip())],
                "facts": {}, "questions": ["확인과 사용 사이에 파일을 바꿔치기할 수 있는가?"], "request_template": "",
            })
        return out

    _PUBLIC_PREFIX = re.compile(r"(?i)(^|/)(public|ping|health\w*|status|version|login|logout|signin|signup|register|auth\w*|"
                                r"oauth\w*|sso|saml|verify|webhook\w*|callback|static|assets|docs?|swagger|openapi|metrics|"
                                r"share\w*|embed|widget|captcha|csrf|password|forgot|reset|account|me|my|self|profile|preferences)\b")

    @staticmethod
    def _entry_mw(e) -> set:
        note = e.get("note", "") or ""
        if not note.startswith("미들웨어:"):
            return set()
        return {m.strip().split("(")[0].split(".")[-1] for m in note[5:].split(",") if m.strip()}

    @staticmethod
    def _perm_mw(m: str) -> bool:
        return bool(ROLE_RE.search(m) or S.auth_like(m) or re.search(r"(?i)perm|guard|role|auth|admin|acl|owner|access", m))

    # 클라이언트가 보낸 신원 (CWE-290/639): 요청 헤더의 계정/사용자 값을 그대로 주체로 사용
    _IDENT_HDR = re.compile(r"(?i)(^|[-_])(account|user(name|[-_]?id)?|uid|issuer|owner|tenant|principal|subject|login|member|"
                            r"actor|identity|on[-_]?behalf[-_]?of|impersonat\w*|as[-_]?user)$")
    _CRED_HDR = re.compile(r"(?i)authorization|api[-_]?key|token|cookie|signature|secret|password|csrf|x-forwarded-for")
    _SRV_IDENT = re.compile(r"""request\.environ(?:\.get\(|\[)\s*['"](?:issuer|user|account|identity|REMOTE_USER|auth\w*)['"]|"""
                            r"""\bg\.(?:user|account|identity|current_user)\b|\bcurrent_user\b|\brequest\.user\b|"""
                            r"""session\[\s*['"](?:user|account|uid|user_id)['"]|\brequest\.auth\b|\breq\.user\b|"""
                            r"""SecurityContextHolder|getUserPrincipal\(|Auth::(?:user|id)\(|auth\(\)->(?:user|id)\(""")

    @staticmethod
    def _non_http_entry(e) -> bool:
        if in_process(e):
            return True
        if (e.get("framework") or "") == "cli" and str(e.get("path") or "").startswith("(main)"):
            return True           # C/C++ main(argc, argv): 명령행 프로그램에는 경로별 인가가 없다 (주입 sink 는 그대로)
        return (e.get("framework") or "") in ("android", "ios") or (e.get("method") or "") in ("INTENT", "PROVIDER", "DEEPLINK") or \
            str(e.get("path") or "").startswith(("(android)", "(ios)"))

    def _parent_child_mismatch(self, fid, p, ids) -> str | None:
        """권한 검사 대상 ≠ 변경 대상 (CWE-639, 부모-자식 관계 미확인): 경로 식별자 2개 이상(/users/{userId}/tokens/{tokenId}),
        권한 검사 인자는 한쪽(userId)에서만 나오는데 실제로 조회·변경하는 객체는 다른 쪽(tokenId)만으로 찾고,
        그 객체가 앞쪽 소유인지 비교하지 않음. (수정본은 검사 인자를 찾은 객체에서 꺼냄 → 양쪽이 이어짐)"""
        if p["entry"].get("framework") == "laravel":
            return self._unscoped_binding(fid, p["entry"])
        # 경로 변수 전체 (idOrToken 처럼 식별자 모양이 아닌 이름도 포함)
        names = list(dict.fromkeys(i["name"] for i in p["inputs"] if i.get("where") in ("path", "route", "params")))
        if len(names) < 2 or not p["role"]:
            return None
        fn = self.g.funcs[fid]
        asg = fn.get("assigns") or {}

        def derived(name):                      # 이름 + 그 값에서 (2단계까지) 만든 지역 변수
            out, frontier = {name}, {name}
            for _ in range(2):
                nxt = {v for v, lst in asg.items() for a in lst if set(a.get("idents") or []) & frontier} - out
                out |= nxt
                frontier = nxt
            return out
        dv = {n: derived(n) for n in names}
        role_code = " ".join(str(r.get("code") or "") for r in p["role"])
        checked = {n for n in names if any(re.search(rf"\b{re.escape(v)}\b", role_code) for v in dv[n])}
        if not checked or checked == set(names):
            return None
        body = [l for _n, l in self.src.body(fn)]
        cmp_re = re.compile(r"\.equals(?:IgnoreCase)?\(|[!=]==?|\.eq\(|Objects\.equals|\bcompare|\bis\b|\bwhere\b|\bfilter")

        def refs(line, vs):
            return any(re.search(rf"\b{re.escape(v)}\b", line) for v in vs)
        for n in names:
            if n in checked:
                continue
            others = set().union(*(dv[c] for c in checked))
            # 부모-자식이 이어져 있음: 한 줄에서 두 쪽 값을 비교 (rule.getStreamId().equals(streamid)) / 소유자 비교에 자식 값
            if any(refs(l, dv[n]) and refs(l, others) and cmp_re.search(l) for l in body):
                continue
            if any(refs(str(o.get("code") or ""), dv[n]) for o in p["owner_cmp"]):
                continue
            for d in p["data"]:
                if d.get("fid") != fid:
                    continue
                code = str(d.get("code") or "")
                if any(re.search(rf"\b{re.escape(v)}\b", code) for v in dv[n]) and \
                        not any(re.search(rf"\b{re.escape(v)}\b", code) for v in others):
                    c0 = sorted(checked)[0]
                    return (f"권한 검사는 {c0} 기준인데 실제 조회·변경 대상은 {n} 만으로 따로 찾음 ({code[:60]}) — "
                            f"{n} 가 {c0} 에 속하는지 확인이 없음 (부모-자식 관계 미확인: 남의 하위 객체 조작 가능)")
        return None

    def _unscoped_binding(self, fid, e) -> str | None:
        """Laravel: /stores/{store}/orders/{order} 를 모델 둘로 받을 때, 뒤의 것이 앞의 것에 속하는지는 scopeBindings()(또는 {order:slug} 처럼 열쇠를 적은 것)가 있어야 확인한다"""
        g, fn = self.g, self.g.funcs[fid]
        types = {str(k).lstrip("$&"): str(v or "").split("\\")[-1] for k, v in (fn.get("param_types") or {}).items()}
        ms = [n for n in re.findall(r"\{(\w+)\??\}", e.get("path") or "") if g.classes.get((fn["repo"], types.get(n) or "-"))]
        if len(ms) < 2:
            return None
        ls = g._file_lines(fn["repo"], e.get("file") or "") or []
        text, stmt = "\n".join(ls), "\n".join(ls[(e.get("line") or 1) - 1:(e.get("line") or 1) + 11]).split(";")[0]
        if "scopeBindings" in stmt or "->scoped(" in stmt or any(w in text.replace("\n", "").replace(" ", "") for w in ("scopeBindings()->group(", "scopeBindings()->prefix(", "scopeBindings()->middleware(", "scopeBindings()->controller(")):
            return None
        up, own, body = ms[-2], ms[-1], "\n".join(l for _n, l in self.src.body(fn))
        if f"${own}->{up}" in body or f"${up}->is(" in body or f"${own}->is(" in body or re.search(rf"\${up}->\w+\(\)\s*->", body):
            return None
        return (f"주소의 {{{own}}} 가 {{{up}}} 에 속하는지 확인하지 않는다 — Laravel 은 이 라우트에 scopeBindings() 가 없으면 두 모델을 따로따로 찾는다 "
                f"(권한은 {up} 로 확인하고 {own} 는 남의 것이어도 통과)")

    def _client_identity(self, fid, p) -> str | None:
        hdr = [i for i in p["inputs"] if i.get("where") in ("headers", "header") and self._IDENT_HDR.search(i["name"] or "")
               and not self._CRED_HDR.search(i["name"] or "")]
        if not hdr:
            return None
        if p["auth"]["status"] == "PUBLIC":
            return None
        fn = self.g.funcs[fid]
        body = "\n".join(l for _n, l in self.src.body(fn))
        if self._SRV_IDENT.search(body):
            return None                          # 서버 측 신원도 같이 확인함
        repo = fn["repo"]
        cnt = self._srv_ident_cnt.get(repo)
        if cnt is None:
            cnt = 0
            for efid in self.g.entries:
                ef = self.g.funcs.get(efid)
                if ef and ef["repo"] == repo and efid != fid and \
                        self._SRV_IDENT.search("\n".join(l for _n, l in self.src.body(ef))):
                    cnt += 1
            self._srv_ident_cnt[repo] = cnt
        if cnt < 3:
            return None
        return (f"클라이언트가 보낸 헤더 값({hdr[0]['name']})을 계정/사용자로 사용 — 같은 앱의 다른 진입점 {cnt}곳은 "
                "인증된 서버 측 신원(request.environ['issuer'], current_user, request.user 등)을 사용함 (신원 위조 가능)")

    _ACL_FAILOPEN = re.compile(r"isset\(\s*\$[\w>-]+\[\s*(?:Route::currentRouteName\(\)|\$request->route\(\)->getName\(\)|"
                               r"request\(\)->route\(\)->getName\(\))\s*\]\s*\)")
    _ACL_ROUTE = re.compile(r"""['"]route['"]\s*=>\s*['"]([\w.\-]+)['"]""")
    _ROUTE_NAME = re.compile(r"""->name\(\s*['"]([\w.\-]+)['"]\s*\)""")

    _OWL_PAIR = re.compile(r"""\(\s*([A-Z]\w*)\s*,\s*['"](\w+)['"]\s*\)""")
    _OWL_FK = re.compile(r"""^(\w+)\s*=\s*(?:models\.)?(?:ForeignKey|OneToOneField)\(\s*['"]?([\w.]+)""")

    def _py_class_body(self, c) -> list[str]:
        ls = self.src.lines(c["repo"], c["file"]) or []
        i = c["line"] - 1
        if i >= len(ls):
            return []
        ind = len(ls[i]) - len(ls[i].lstrip())
        out = []
        for l in ls[i + 1:]:
            s = l.strip()
            if s and not s.startswith("#") and len(l) - len(l.lstrip()) <= ind:
                break
            out.append(l)
        return out

    @staticmethod
    def _assign_rhs(lines, name) -> str | None:
        """클래스 본문에서 'name = 값' 줄의 값 (정규식 없이)"""
        for l in lines:
            s = l.strip()
            if s.startswith(name):
                rest = s[len(name):].lstrip()
                if rest.startswith("=") and not rest.startswith("=="):
                    return rest[1:].strip()
        return None

    @staticmethod
    def _assign_seq(lines, name) -> list[str] | None:
        """'name = (\'a\', \'b\', ...)' 여러 줄 튜플/리스트의 문자열 항목"""
        for k, l in enumerate(lines):
            s = l.strip()
            if not s.startswith(name):
                continue
            rest = s[len(name):].lstrip()
            if not rest.startswith("=") or rest.startswith("=="):
                continue
            buf = []
            for x in lines[k:k + 80]:
                buf.append(x)
                if ")" in x or "]" in x:
                    break
            return re.findall(r"""['"](\w+)['"]""", " ".join(buf).split("=", 1)[1])
        return None

    def _owl_class(self, repo, name):
        c = self.g._class(repo, name.split(".")[-1])
        return c if c and str(c.get("file", "")).endswith(".py") else None

    def _owl_owned(self, repo, name, cache) -> bool:
        """사용자 소유 모델: user 외래키가 있거나 get_owner_object() 가 실제 소유 객체를 돌려줌 (return None 이 아님)"""
        if name in cache:
            return cache[name]
        cache[name] = False
        c = self._owl_class(repo, name)
        if c is None:
            return False
        body = self._py_class_body(c)
        own = False
        for k, l in enumerate(body):
            s = l.strip()
            m = self._OWL_FK.match(s)
            if m and m.group(1) in ("user", "owner"):
                own = True
                break
            if s.startswith("def get_owner_object("):
                rets = [x.strip() for x in body[k + 1:k + 12] if x.strip().startswith("return")]
                if rets and rets[0] not in ("return None", "return", "return False"):
                    own = True
                break
        cache[name] = own
        return own

    def _owner_list_gaps(self) -> list[dict]:
        """소유권 확인 목록 불완전 (CWE-639/862): 뷰셋이 '요청 값으로 받는 외래키 중 소유권을 확인할 것' 목록
        [(Routine, 'routine'), ...] 을 두는데, 직렬화기가 쓰기 가능하게 받는 다른 사용자 소유 모델 외래키
        (slot_entry → SlotEntry) 가 목록에서 빠짐 → 남의 객체를 가리키도록 저장 가능 (wger WorkoutLog.slot_entry)."""
        g = self.g
        out, cache = [], {}
        for fid, fn in g.funcs.items():
            if fn.get("lang") != "python" or fn.get("kind") != "method" or "owner" not in fn["name"].rsplit(".", 1)[-1].lower():
                continue
            body = self.src.body(fn)
            txt = " ".join(l.strip() for _n, l in body)
            if "return" not in txt:
                continue
            listed = {f: m for m, f in self._OWL_PAIR.findall(txt)}
            if not listed:
                continue
            repo = fn["repo"]
            if not all(self._owl_owned(repo, m, cache) for m in listed.values()):
                continue                      # 목록이 소유 모델 확인용이 아님
            # 이 메서드가 속한 클래스와 그 serializer_class
            ls = self.src.lines(repo, fn["file"]) or []
            find = len(ls[fn["line"] - 1]) - len(ls[fn["line"] - 1].lstrip()) if fn["line"] <= len(ls) else 0
            cname = None
            for j in range(fn["line"] - 2, -1, -1):
                l = ls[j]
                if l.strip() and len(l) - len(l.lstrip()) < find:
                    m = re.match(r"\s*class\s+(\w+)", l)
                    cname = m.group(1) if m else None
                    break
            vc = self._owl_class(repo, cname) if cname else None
            if vc is None:
                continue
            ser = self._assign_rhs(self._py_class_body(vc), "serializer_class")
            ser = ser if ser and ser.isidentifier() else None
            sc = self._owl_class(repo, ser) if ser else None
            if sc is None:
                continue
            sbody = self._py_class_body(sc)
            model = self._assign_rhs(sbody, "model")
            fields = self._assign_seq(sbody, "fields")
            if not model or not model.isidentifier() or not fields:
                continue
            ro = set(self._assign_seq(sbody, "read_only_fields") or [])
            for l in sbody:
                s = l.strip()
                if "serializers." in s and "read_only=True" in s.replace(" ", "") and "=" in s:
                    ro.add(s.split("=", 1)[0].strip())
            mc = self._owl_class(repo, model)
            if mc is None:
                continue
            mbody = self._py_class_body(mc)
            fks = {}
            for k, l in enumerate(mbody):
                s = " ".join(x.strip() for x in mbody[k:k + 3])
                m = self._OWL_FK.match(s)
                if m:
                    fks[m.group(1)] = model if m.group(2) == "self" else m.group(2)
            missing = [f for f in fields if f in fks and f not in listed and f not in ro and f not in ("user", "owner")
                       and self._owl_owned(repo, fks[f], cache)]
            if not missing:
                continue
            out.append({
                "key": _key("AUTHZ", repo, fn["file"], fn["line"], "owner-list-gap", ",".join(missing)),
                "type": "AUTHZ", "cat": "AUTHZ", "priority": "P1", "score": 9,
                "title": f"{self.label(fid)} — 소유권 확인 목록에 외래키 {', '.join(missing)} 가 빠짐",
                "repo": repo, "file": fn["file"], "line": fn["line"], "fid": fid, "fn": self.label(fid),
                "entry": {"method": None, "path": None, "framework": "django-rest-framework", "file": fn["file"], "line": fn["line"],
                          "exposure": "", "auth": "", "auth_detail": "", "external_paths": []},
                "flags": [f"요청 값의 외래키 소유권을 확인하는 목록({', '.join(f'{m}:{f}' for f, m in listed.items())})에 "
                          f"직렬화기 {ser} 가 쓰기 가능하게 받는 사용자 소유 모델 외래키 "
                          f"{', '.join(f'{f}→{fks[f]}' for f in missing)} 가 없음 — 다른 사용자의 객체를 가리키도록 저장 가능"],
                "evidence": [_ev("owner-list", "소유권 확인 목록", repo, fn["file"], fn["line"], txt[:200]),
                             _ev("serializer", f"{ser}.Meta.fields", repo, sc["file"], sc["line"], ", ".join(fields)[:200])],
                "facts": {"baseline": False, "missing_fields": missing},
                "questions": [f"{missing[0]} 에 다른 사용자 소유 객체의 id 를 넣어 저장하면 받아들여지는가?"],
                "request_template": "",
            })
        return out

    @classmethod
    def _recv_calls(cls, l: str):
        """줄의 'recv.meth(' 호출 → (recv, meth) (정규식 하나로 묶지 않고 메서드 이름 앞에서 수신자를 거꾸로 읽음)"""
        for m in cls._CALL_NAME.finditer(l):
            s = m.start()
            if s < 2 or l[s - 1] != ".":
                continue
            j = s - 1
            while j > 0 and (l[j - 1].isalnum() or l[j - 1] == "_"):
                j -= 1
            recv = l[j:s - 1]
            if recv and not recv[0].isdigit() and (j == 0 or l[j - 1] not in ".$"):
                yield recv, m.group(1)

    @staticmethod
    def _call_has_arg(txt: str, meth: str, var: str) -> bool:
        i = txt.find(meth + "(")
        while i >= 0:
            e = txt.find(")", i)
            seg = txt[i + len(meth) + 1:e if e >= 0 else len(txt)]
            if re.search(r"\b" + re.escape(var) + r"\b", seg):
                return True
            i = txt.find(meth + "(", i + 1)
        return False
    _PAIR_PFX = (("source_", "target_"), ("src_", "dst_"), ("from_", "to_"), ("source_", "dest_"), ("src_", "dest_"),
                 ("source", "target"), ("src", "dst"), ("from", "to"))

    def _pair_check_gaps(self) -> list[dict]:
        """짝 객체 비대칭 권한 검사 (CWE-862/285): 원본·대상 두 객체(source_x / target_x)를 다루는 함수가 한쪽에만
        사용자 권한 확인 메서드(target_x.check_source(request.user))를 부르고, 다른 쪽은 같은 확인 없이 읽거나 바꿈
        → 권한 없는 객체를 원본으로 지정해 내용 복사·이동 (django CMS 클립보드 복사: 원본 placeholder 확인 누락)."""
        g = self.g
        out = []
        for fid, fn in g.funcs.items():
            if fn.get("kind") == "file":
                continue
            body = self.src.body(fn)
            if len(body) < 3:
                continue
            txt = "\n".join(l for _n, l in body[1:])
            if "user" not in txt.lower():
                continue
            calls = defaultdict(set)          # 변수 → 호출한 메서드
            checks = []
            for no, l in body[1:]:
                for v, meth in self._recv_calls(l):
                    calls[v].add(meth)
                    if self._has_check_call(meth + "(") and "exist" not in meth.lower() and re.search(r"(?i)\buser\b|\.user\b|principal|actor", l):
                        checks.append((no, v, meth, l.strip()))
            for no, v, meth, line in checks:
                partner = None
                for a, b in self._PAIR_PFX:
                    # 대상 쪽만 확인하고 원본은 확인 안 함 → 권한 없는 원본에서 복사·유출 (원본만 확인하는 송금 등은 정상)
                    for x, y in ((b, a),):
                        if v.startswith(x) and len(v) > len(x):
                            suf = v[len(x):]
                            if x.endswith("_") or suf[:1].isupper():
                                partner = y + suf
                                break
                    if partner:
                        break
                if not partner or partner not in calls:
                    continue          # 짝 객체가 이 함수에서 쓰이지 않음
                if meth in calls[partner] or self._call_has_arg(txt, meth, partner):
                    continue          # 짝 객체도 같은 확인을 받음
                cnames = {m.group(1) for m in self._CALL_NAME.finditer(txt)}
                if any(self._has_check_call(c + "(") and "exist" not in c.lower() and self._call_has_arg(txt, c, partner)
                       for c in cnames):
                    continue          # 짝 객체가 다른 권한 확인 호출의 인자로 쓰임 (has_copy_from_placeholder_permission(req, source, …))
                out.append({
                    "key": _key("AUTHZ", fn["repo"], fn["file"], fn["line"], "pair-check-gap", partner, meth),
                    "type": "AUTHZ", "cat": "AUTHZ", "priority": "P2", "score": 8,
                    "title": f"{self.label(fid)} — {v} 에만 권한 확인 {meth}() 가 있고 {partner} 에는 없음",
                    "repo": fn["repo"], "file": fn["file"], "line": fn["line"], "fid": fid, "fn": self.label(fid),
                    "entry": {"method": None, "path": None, "framework": "", "file": fn["file"], "line": fn["line"],
                              "exposure": "", "auth": "", "auth_detail": "", "external_paths": []},
                    "flags": [f"원본·대상 짝 객체 중 {v} 만 사용자 권한 확인 {meth}()(L{no})을 받고, {partner} 는 같은 확인 없이 "
                              f"사용됨 ({', '.join(sorted(calls[partner]))[:60]}) — 권한 없는 객체를 {partner} 로 지정 가능"],
                    "evidence": [_ev("check", f"{v}.{meth}()", fn["repo"], fn["file"], no, line[:200])],
                    "facts": {"baseline": False, "checked": v, "unchecked": partner, "method": meth},
                    "questions": [f"{partner} 에 권한이 없는 객체를 지정하면 동작이 실행되는가?"],
                    "request_template": "",
                })
                break
        return out

    _SECRET_FIELD = re.compile(r"(?i)(?:temp|reset|verif\w*|confirm\w*|activation|invite|magic|login|otp|one_?time)_?(?:token|code|key|link)|"
                               r"^(?:otp|totp_?code|verification_?code|reset_?code|pin_?code)$")
    @staticmethod
    def _oob_send(name: str) -> bool:
        """메일/SMS 등 다른 채널로 보내는 호출 이름 (sendPasswordResetEmail, send_mail, sms_send, notifyUser …)"""
        n = name.lower()
        if n.startswith("send"):
            return any(k in n for k in ("mail", "sms", "text", "message", "otp", "code", "link", "invite", "verification"))
        return n.startswith(("mail", "sms", "notify", "deliver"))

    @staticmethod
    def _clears_field(lines, field: str) -> bool:
        """반환 전에 비밀값 필드를 지우거나 비움 (delete data.user.tempToken / x.tempToken = '' / None)"""
        for l in lines:
            s = l.strip()
            if field not in s:
                continue
            if s.startswith(("delete ", "del ", "unset(")):
                return True
            if "=" in s:
                lhs, rhs = s.split("=", 1)
                if lhs.strip().endswith(field) and rhs.strip().rstrip(";").strip() in ("''", '""', "null", "None", "undefined", "nil"):
                    return True
        return False

    def _secret_echo_gaps(self) -> list[dict]:
        """비밀값 응답 노출 (CWE-200/640): 함수가 일회용 비밀값(재설정 토큰·인증 코드)을 만들어 객체 필드에 넣고
        메일/SMS 로 따로 보내면서, 같은 객체를 걸러내지 않고 그대로 반환 → 요청한 사람이 응답에서 토큰을 바로 받음
        (Flowise forgotPassword: data.user.tempToken 생성·메일 발송 후 return data)."""
        g = self.g
        out = []
        for fid, fn in g.funcs.items():
            if fn.get("kind") == "file":
                continue
            body = self.src.body(fn)
            if len(body) < 4:
                continue
            secret = None
            sent = None
            for no, l in body[1:]:
                s = l.strip()
                if secret is None and "=" in s and "==" not in s.split("=", 1)[0] + "=":
                    lhs, rhs = s.split("=", 1)
                    lhs = lhs.strip().rstrip(":+-*/").strip()
                    parts = lhs.split(".")
                    rhs = rhs.strip()
                    if len(parts) >= 2 and all(x.isidentifier() for x in parts) and parts[0] not in ("this", "self") and \
                            self._SECRET_FIELD.search(parts[-1]) and "(" in rhs and not rhs.startswith(("null", "None", "undefined", "''", '""')):
                        secret = (no, parts, s)
                        continue
                if secret is not None and sent is None:
                    for m in self._CALL_NAME.finditer(s):
                        if self._oob_send(m.group(1)):
                            sent = (no, m.group(1))
                            break
            if not secret or not sent:
                continue
            base = secret[1][0]
            ret = None
            for no, l in body[1:]:
                s = l.strip().rstrip(";").strip()
                if no <= sent[0] or not s.startswith("return "):
                    continue
                expr = s[len("return "):].strip()
                ps = expr.split(".")
                if ps and ps[0] == base and all(x.isidentifier() for x in ps) and len(ps) < len(secret[1]):
                    ret = (no, s)
                    break
            if not ret:
                continue
            leaf = secret[1][-1]
            if self._clears_field([l for no, l in body[1:] if sent[0] < no < ret[0]], leaf):
                continue          # 반환 전에 비밀값을 지움
            callers = [e["src"] for e in g.rev.get(fid, []) if e["src"] in g.funcs]
            if callers and all(self._clears_field([l for _n, l in self.src.body(g.funcs[c])], leaf) for c in callers[:8]):
                continue          # 부르는 쪽이 모두 응답 전에 비밀값을 지움 (내부 도우미)
            fld = ".".join(secret[1])
            out.append({
                "key": _key("AUTHZ", fn["repo"], fn["file"], fn["line"], "secret-echo", fld),
                "type": "AUTHZ", "cat": "AUTHZ", "priority": "P1", "score": 9,
                "title": f"{self.label(fid)} — 메일로 보낼 비밀값 {fld} 를 담은 객체를 그대로 반환",
                "repo": fn["repo"], "file": fn["file"], "line": fn["line"], "fid": fid, "fn": self.label(fid),
                "entry": {"method": None, "path": None, "framework": "", "file": fn["file"], "line": fn["line"],
                          "exposure": "", "auth": "", "auth_detail": "", "external_paths": []},
                "flags": [f"일회용 비밀값 {fld}(L{secret[0]})를 만들어 {sent[1]}()(L{sent[0]})로 따로 보내는데, 그 값을 담은 "
                          f"객체를 걸러내지 않고 반환(L{ret[0]} '{ret[1][:50]}') — 요청자가 응답에서 토큰을 바로 받아 계정 탈취 가능"],
                "evidence": [_ev("secret", f"비밀값 생성 {fld}", fn["repo"], fn["file"], secret[0], secret[2][:200]),
                             _ev("return", "그대로 반환", fn["repo"], fn["file"], ret[0], ret[1][:200])],
                "facts": {"baseline": False, "secret_field": fld},
                "questions": ["이 함수 결과가 HTTP 응답으로 나가는가? 응답에 토큰/코드가 들어 있는가?"],
                "request_template": "",
            })
        return out

    def _route_acl_gaps(self, profiles) -> list[dict]:
        """라우트 이름 → 권한 키 ACL 표 + fail-open 권한 미들웨어 (CWE-862): 미들웨어가 '현재 라우트 이름이 ACL 표에 있을 때만'
        권한을 확인하는데(isset($acl->roles[Route::currentRouteName()])), 상태를 바꾸는 라우트가 표에서 빠져 있음.
        같은 이름 계열(admin.catalog.products.*)의 다른 라우트는 표에 있어야 함 (Webkul UnoPim/Bagisto/Krayin 계열)."""
        g = self.g
        out = []
        by_repo = defaultdict(list)
        for fid, p in profiles.items():
            e = p["entry"]
            if main_verb(e.get("method")) in CHANGING and str(e.get("file") or "").endswith(".php"):
                by_repo[g.funcs[fid]["repo"]].append(fid)
        for repo, fids in by_repo.items():
            files = {f["file"] for f in g.funcs.values() if f["repo"] == repo and f["file"].endswith(".php")}
            failopen, acl = None, set()
            for file in sorted(files):
                ls = self.src.lines(repo, file) or []
                for i, l in enumerate(ls):
                    if failopen is None and self._ACL_FAILOPEN.search(l):
                        failopen = (file, i + 1, l.strip())
                    if "'route'" in l or '"route"' in l:
                        acl.update(self._ACL_ROUTE.findall(l))
            if failopen is None or len(acl) < 5:
                continue
            fams = {a.rsplit(".", 1)[0] for a in acl if "." in a}
            seen = set()
            for fid in fids:
                e = profiles[fid]["entry"]
                ls = self.src.lines(repo, e.get("file") or "") or []
                ln = int(e.get("line") or 0)
                txt = " ".join(ls[max(0, ln - 1):ln + 1]) if ls else ""
                m = self._ROUTE_NAME.search(txt)
                if not m:
                    continue
                name = m.group(1)
                if name in acl or "." not in name or name.rsplit(".", 1)[0] not in fams or (e.get("file"), ln) in seen:
                    continue
                fam, act = name.rsplit(".", 1)
                # 화면-동작 짝 관례: store ↔ create, update ↔ edit (화면 라우트 권한으로 같이 다루는 경우가 흔함)
                if {"store": "create", "update": "edit"}.get(act) and f"{fam}.{ {'store': 'create', 'update': 'edit'}[act]}" in acl:
                    continue
                seen.add((e.get("file"), ln))
                p0 = profiles[fid]
                if p0["role"] or p0["owner_cmp"]:
                    continue                  # 컨트롤러 안에서 따로 권한을 확인함 (bouncer()->allow(...) 등)
                peers = sorted(a for a in acl if a.rsplit(".", 1)[0] == name.rsplit(".", 1)[0])[:3]
                out.append({
                    "key": _key("AUTHZ", repo, e.get("file"), ln, "acl-gap", name),
                    "type": "AUTHZ", "cat": "AUTHZ", "priority": "P1", "score": 9,
                    "title": f"{e.get('method')} {e.get('path')} — 라우트 '{name}' 가 ACL 표에 없어 권한 검사를 건너뜀",
                    "repo": repo, "file": e.get("file"), "line": ln, "fid": fid, "fn": self.label(fid),
                    "entry": self._entry_info(fid, p0),
                    "flags": [f"권한 미들웨어가 현재 라우트 이름이 ACL 표에 있을 때만 검사함 ({failopen[0]}:{failopen[1]}) — "
                              f"상태를 바꾸는 라우트 '{name}' 는 표에 없어 누구나 통과 (같은 계열 {', '.join(peers)} 는 표에 있음)"],
                    "evidence": [_ev("acl-failopen", "ACL 표에 있을 때만 권한 확인", repo, failopen[0], failopen[1], failopen[2]),
                                 _ev("route", f"{e.get('method')} {e.get('path')} ({name})", repo, e.get("file"), ln, txt.strip()[:200])],
                    "facts": {"baseline": False, "route_name": name, "acl_peers": peers},
                    "questions": ["권한이 없는 관리자 계정으로 이 라우트를 호출하면 실행되는가?",
                                  "ACL 표(Config/acl.php 등)에 이 라우트 이름을 추가해야 하는가?"],
                    "request_template": self._request(fid, p0, mode="plain"),
                })
        return out

    def _mount_mw_missing(self, profiles) -> list[dict]:
        """서브라우터 단위 일관성 (CWE-862): 같은 부모 라우터에 마운트된 형제 서브라우터 대부분은 라우트마다 권한/인증
        미들웨어를 쓰는데, 이 서브라우터의 라우트에는 하나도 없음 → 마운트 줄(router.use('/files', filesRouter))을 후보로.
        라우트 단위 규칙(mw_missing)은 같은 파일 안 비교라서, 파일 전체가 빠진 경우를 못 본다."""
        g = self.g
        by_file = defaultdict(list)                  # (repo, 라우트 정의 파일) → 진입점
        for fid, p in profiles.items():
            e = p["entry"]
            if (e.get("framework") or "") in ("express", "fastify", "koa", "hono", "nestjs"):
                by_file[(g.funcs[fid]["repo"], e.get("file"))].append(fid)
        if not by_file:
            return []
        groups = defaultdict(list)                   # (repo, 부모 파일) → [(마운트, 자식 파일, 자식 라우터의 이름)]
        whole = defaultdict(set)                     # (repo, 파일) → {(라우터, 그 라우터에 통째로 건 미들웨어)}: router.use(requireAuth)
        for m in g.mounts:
            if m.get("kind") != "mount" or not m.get("target"):
                continue
            got = [(m, ff, v) for rr, ff, v in g._target_files(m["repo"], m["file"], m["target"]) if (rr, ff) in by_file and ff != m["file"]]
            if got:
                groups[(m["repo"], m["file"])] += got
            elif not m.get("prefix"):
                whole[(m["repo"], m["file"])].update((m.get("var"), str(x)) for x in (m["target"], *(m.get("middlewares") or ())))
        on = lambda f: next((x[1] for x in profiles[f]["entry"].get("on") or () if x[0] == profiles[f]["entry"].get("file")), None)          # 이 라우트를 적은 라우터
        out = []
        for (repo, pfile), kids in groups.items():
            done = set()
            # 비교 단위: 전체 라우트, 그리고 파괴적 메서드별(DELETE/PUT/PATCH/POST) — 공개 조회 라우터가 많은 앱에서도
            # "삭제 라우트를 가진 형제 대부분은 삭제에 권한 미들웨어를 쓰는데 여기만 없음" 을 잡는다
            for verb in (None, "DELETE", "PUT", "PATCH", "POST"):
                stat = []
                for m, ff, v in kids:
                    mine = [f for f in by_file[(repo, ff)] if on(f) == v] or by_file[(repo, ff)]          # 한 파일에 라우터가 여럿이면 여기 마운트한 것만
                    fids = [f for f in mine if verb is None or verb in (profiles[f]["entry"].get("method") or "").upper().split(",")]
                    if not fids:
                        continue
                    vs = {on(f) for f in fids}
                    mws = set(x for f in fids for x in self._entry_mw(profiles[f]["entry"]))
                    mws |= {str(x).split("(")[0].split(".")[-1] for x in (*(m.get("middlewares") or ()), *(x for r, x in whole.get((repo, ff), ()) if r in vs))}
                    has = any(self._perm_mw(x) for x in mws)
                    stat.append((m, ff, fids, has, sorted(x for x in mws if self._perm_mw(x))))
                judged = [s for s in stat if not self._PUBLIC_PREFIX.search(s[0].get("prefix") or "")]
                withmw = [s for s in judged if s[3]]
                if len(judged) < 4 or len(withmw) * 3 < len(judged) * 2:      # 형제 2/3 이상이 미들웨어를 쓸 때만
                    continue
                common = defaultdict(int)
                for s in withmw:
                    for x in s[4]:
                        common[x] += 1
                top = [x for x, _n in sorted(common.items(), key=lambda kv: -kv[1])[:3]]
                for m, ff, fids, has, _mws in judged:
                    if has or (m.get("line"), ff) in done:
                        continue
                    ps = [profiles[f] for f in fids]
                    if any(pp["role"] or pp["owner_cmp"] for pp in ps):
                        continue                          # 핸들러 안에서 권한/소유자 확인을 함
                    acting = [f for f, pp in zip(fids, ps) if (pp["data"] or pp["state_actions"]) and not pre_login(pp["entry"].get("path") or "") and
                              (pp["entry"].get("path") or "").rstrip("/").rpartition("/")[2].lower() not in _OPEN_PAGES]
                    if not acting:
                        continue
                    done.add((m.get("line"), ff))
                    writes = [f for f in acting if any(d["op"] == "write" for d in profiles[f]["data"])]
                    f0 = (writes or acting)[0]
                    p0 = profiles[f0]
                    routes = [f"{profiles[f]['entry'].get('method')} {profiles[f]['entry'].get('path')}" for f in fids][:6]
                    what = f"{verb} 라우트" if verb else "라우트"
                    out.append({
                        "key": _key("AUTHZ", repo, pfile, m.get("line"), "mount-mw"),
                        "type": "AUTHZ", "cat": "AUTHZ", "priority": "P1" if writes else "P2", "score": 7 + (1 if writes else 0),
                        "title": f"{m.get('prefix') or ff} — 서브라우터의 {what}에 권한 미들웨어가 없음 (형제 {len(withmw)}/{len(judged)}개는 있음)",
                        "repo": repo, "file": pfile, "line": m.get("line") or 0, "fid": f0, "fn": self.label(f0),
                        "entry": self._entry_info(f0, p0),
                        "flags": [f"같은 부모 라우터({pfile})에 마운트되어 {what}를 가진 서브라우터 {len(withmw)}/{len(judged)}개는 "
                                  f"권한/인증 미들웨어({', '.join(top)})를 쓰는데, 이 서브라우터({ff})의 {what}에는 없음",
                                  "핸들러 안에서도 권한/소유자 확인이 보이지 않음" + (" — 데이터 변경까지 도달" if writes else "")],
                        "evidence": [_ev("mount", f"마운트: {m.get('prefix', '')} → {m.get('target', '')}", repo, pfile, m.get("line") or 0)] +
                                    [_ev("route", r, repo, ff, profiles[f]["entry"].get("line") or 0) for r, f in zip(routes, fids)] +
                                    [_ev("sibling", f"형제 {s[0].get('prefix', '')}: {', '.join(s[4][:2])}", repo, pfile, s[0].get("line") or 0)
                                     for s in withmw[:3]],
                        "facts": {"baseline": False, "routes": routes, "siblings_with_mw": len(withmw), "siblings": len(judged),
                                  "method": verb or "ANY"},
                        "questions": ["낮은 권한의 사용자/API 키로 이 경로의 조회·삭제가 되는가?",
                                      "권한 검사가 전역 미들웨어나 서비스 계층에 따로 있는가?"],
                        "request_template": self._request(f0, p0, mode="plain"),
                    })
        return out

    _TRICKS = {
        "query": ("? 뒤에 적은 글까지 들어 있는 주소를 보고 '{said}' 이(가) 있으면 확인하지 않는다", "주소 뒤에 ?x={said} 를 붙이면 된다"),
        "param": ("getRequestURI() 에는 ; 뒤에 적은 글까지 들어 있고, 거기 '{said}' 이(가) 있으면 확인하지 않는다. 서버는 ; 뒤를 버리고 기능을 찾는다", "주소 뒤에 ;{said} 를 붙이면 된다"),
        "info": ("PHP_SELF 에는 파일 이름 뒤에 더 적은 주소까지 들어 있고, 그 끝이 '{said}' 이면 확인하지 않는다. 그래도 도는 것은 앞의 파일이다", "주소 뒤에 /{said} 를 붙이면 된다"),
        "dots": ("손질하지 않은 주소가 '{said}' (으)로 시작하면 확인하지 않는다. 서버는 .. 을 풀어서 기능을 찾는다", "주소 앞에 {said}/.. 를 붙이면 된다"),
        "encode": ("손질하지 않은 주소의 글자를 보고 확인할 주소를 가린다. 서버는 %61 같은 표기를 풀어서 기능을 찾는다", "주소의 글자 하나를 %61 처럼 바꿔 적으면 된다"),
        "case": ("대소문자까지 같은 주소만 확인한다. 라우터는 대소문자를 가리지 않는다", "주소를 대문자로 바꿔 적으면 된다"),
        "slash": ("글자가 똑같은 주소만 확인한다. 라우터는 끝의 / 를 무시한다", "주소 끝에 / 를 붙이면 된다"),
    }

    def _address_tricks(self, profiles) -> list[dict]:
        """로그인 확인을 빼 줄지 주소의 글자로 정하는데, 같은 기능에 닿는 다른 주소를 넣으면 지나가는 검사 (CWE-289 · 180). 검사 하나에 후보 하나"""
        g, out = self.g, []
        for (repo, file, line), t in getattr(g, "tricks", {}).items():
            eps = [(f, m, s, profiles[f]) for f, m, s in t["eps"] if f in profiles]
            if not eps:
                continue
            acts = lambda p: 2 * any(d["op"] == "write" for d in p["data"]) + bool(p["data"] or p["state_actions"])          # noqa: E731
            f0, _, sent, p0 = max(eps, key=lambda x: (acts(x[3]), -len(x[2])))
            gate, (why, how), said = g.funcs[t["fid"]], self._TRICKS[t["way"]], t["said"]
            own = gate["file"] == file                       # 화면이 include 한 공통 파일의 검사면 그 파일의 줄이다
            ls = self.src.body(gate) if own else list(enumerate(g._file_lines(repo, file) or [], 1))[max(0, line - 9):line + 1]
            at = next((n for n, l in ls if said and said in l), None) or next((n for n, l in ls if re.search(r"(?i)request_?uri|\burl\b|\bpath\b|php_self", l)), gate["line"] if own else line)
            who = file.rsplit("/", 1)[-1] + " 의 로그인 확인은" if not own else gate["cls"] + " 은(는)" if gate["cls"] else gate["name"] + "() 은(는)" if gate["name"].isidentifier() else "이 검사는"
            raw = self._request(f0, p0)
            head, _, rest = raw.partition("\n")
            verb = head.split(" ")[0]
            head = " ".join([verb, sent, *head.split(" ")[2:]]) if head.count(" ") >= 2 else head
            raw = "\n".join([head] + [x for x in rest.split("\n") if not x.lower().startswith(("cookie:", "authorization:"))])
            self.req_notes[(f0, raw)] = ["로그인하지 않은 요청이다 — 쿠키와 토큰을 일부러 뺐다", "주소를 고치지 말고 그대로 보낸다"]
            score = 10 if any(acts(p) for *_, p in eps) else 7
            out.append({
                "key": _key("AUTHZ", repo, file, line, "address-trick"), "type": "AUTHZ", "cat": "AUTHZ", "priority": _prio(score), "score": score,
                "title": f"{who.split(' ')[0] if ' ' in who and not who.startswith('이 ') else '공통 검사'} — 주소를 다르게 적으면 로그인 확인을 지나간다 (이 검사에 기대는 기능 {len(eps)}개)",
                "repo": repo, "file": file if not own else gate["file"], "line": at, "fid": f0, "fn": self.label(f0), "entry": self._entry_info(f0, p0),
                "flags": [f"{who} {why.format(said=said)}. {how.format(said=said)}: {verb} {sent}",
                          "이렇게 닿는 기능: " + ", ".join(f"{p['entry'].get('method')} {p['entry'].get('path')}" for *_, p in eps[:6]) + (f" 등 {len(eps)}개" if len(eps) > 6 else "")],
                "evidence": [_ev("gate-off:address-trick", "로그인 확인이 주소를 견주는 자리", repo, file if not own else gate["file"], at, next((l.strip() for n, l in ls if n == at), "")[:200])] +
                            [_ev("route", f"{p['entry'].get('method')} {p['entry'].get('path')}", repo, g.funcs[f]["file"], g.funcs[f]["line"]) for f, _m, _s, p in eps[:5]],
                "facts": {"baseline": False, "trick": t["way"], "sent": sent, "routes": [f"{p['entry'].get('method')} {p['entry'].get('path')}" for *_, p in eps[:20]]},
                "questions": ["이 검사가 견주는 주소는 서버가 기능을 찾을 때 쓰는 주소와 같은 값인가?", "앞단(프록시·보안 설정)이나 처리 함수에 다른 로그인 확인이 있어서 그래도 막히는가?"],
                "request_template": raw,
            })
        return out

    def _state_flows(self, profiles) -> list[dict]:
        g = self.g
        writers, readers = defaultdict(list), defaultdict(list)
        for fid, p in profiles.items():
            for x in p["sess_w"]:
                writers[(g.funcs[fid]["repo"], x["key"])].append((fid, x))
            for x in p["sess_r"]:
                readers[(g.funcs[fid]["repo"], x["key"])].append((fid, x))
        out = []
        for (repo, key), ws in writers.items():
            rs = [r for r in readers.get((repo, key), []) if r[0] not in {w[0] for w in ws}]
            if not rs or _words_of(key) & _SCREEN_STATE:
                continue                      # 돌아갈 화면·언어·정렬 같은 화면 상태는 건너뛰어도 우회할 것이 없다
            steps = [f"{profiles[w]['entry']['method']} {profiles[w]['entry']['path']}" for w, _ in ws[:4]]
            nexts = [f"{profiles[r]['entry']['method']} {profiles[r]['entry']['path']}" for r, _ in rs[:6]]
            fid = rs[0][0]
            fn = g.funcs[fid]
            out.append({
                "key": _key("STATE_FLOW", repo, key, ",".join(sorted(steps)), ",".join(sorted(nexts))),
                "type": "STATE_FLOW", "cat": "STATE", "priority": "P2", "score": 6,
                "title": f"세션 '{key}' 로 이어지는 단계: {' / '.join(steps)} → {' / '.join(nexts)}",
                "repo": repo, "file": fn["file"], "line": rs[0][1]["line"], "fid": fid, "fn": self.label(fid),
                "entry": self._entry_info(fid, profiles[fid]),
                "flags": [f"앞 단계 {', '.join(steps)} 에서 세션 '{key}' 저장", f"뒷 단계 {', '.join(nexts)} 에서 읽음"],
                "evidence": [{**x, "kind": "session-write"} for _, x in ws[:4]] + [{**x, "kind": "session-read"} for _, x in rs[:6]],
                "facts": {"session_key": key, "writers": steps, "readers": nexts},
                "questions": [f"뒷 단계가 '{key}' 가 없을 때 모든 분기에서 거부하는가?",
                              f"'{key}' 를 쓰고 나서 지우는가? (한 번 통과하면 계속 재사용 가능한지)",
                              "뒷 단계와 같은 동작을 하는 다른 진입점이 이 검사 없이 존재하는가?"],
                "request_template": "",
            })
        return out

    # ------------------------------------------------------------ 요청 템플릿 (Burp 붙여넣기용)
    def _request(self, fid, p, mode="plain", body=None, override=None) -> str:
        """그대로 붙여 넣어 보낼 수 있는 요청 원문. 설명은 req_notes 에 따로 둔다 (reqbuild.py)"""
        from .reqbuild import build
        raw, notes = build(self, fid, p, mode, body, override)
        self.req_notes[(fid, raw)] = notes
        return raw


def _object_keys(text: str) -> tuple[set[str], bool]:
    """객체 리터럴 텍스트의 최상위 키. ({a, b: 1, ...x} → {a, b}, spread=True)"""
    t = text or ""
    m = re.search(r"JSON\.stringify\(\s*(\{)", t)
    i = m.start(1) if m else t.find("{")
    if i < 0:
        return set(), False
    m2 = re.search(r"\b(data|body|json)\s*:\s*(\{)", t)
    if m2 and not m:
        i = m2.start(2)
    depth, cur, parts, q = 0, "", [], ""
    for ch in t[i:]:
        if q:
            cur += ch
            if ch == q:
                q = ""
            continue
        if ch in "\"'`":
            q = ch
            cur += ch
            continue
        if ch in "{[(":
            depth += 1
            if depth == 1:
                continue
        elif ch in "}])":
            depth -= 1
            if depth == 0:
                parts.append(cur)
                break
        if ch == "," and depth == 1:
            parts.append(cur)
            cur = ""
            continue
        if depth >= 1:
            cur += ch
    keys, spread = set(), False
    for p in parts:
        p = p.strip()
        if not p:
            continue
        if p.startswith("..."):
            spread = True
            continue
        km = re.match(r"^[\"']?([\w\-$]+)[\"']?\s*:", p) or re.match(r"^([\w$]+)\s*$", p) or re.match(r"^([\w$]+)\s*\(", p)
        if km:
            keys.add(km.group(1))
    return keys, spread


def _sample_value(name: str, typ: str = ""):
    n = (name or "").lower()
    t = (typ or "").lower()
    if re.search(r"role|authorit|grade|level|tier", n):
        return "ADMIN"
    if re.search(r"^(is_?)?(admin|staff|superuser|verified|approved|enabled|active|paid|vip|premium)", n) or t in ("boolean", "bool"):
        return True
    if re.search(r"point|balance|credit|cash|money|amount|quota|limit", n):
        return 99999999
    if re.search(r"price|fee|total", n):
        return 0
    if re.search(r"discount", n):
        return 100
    if re.search(r"status|state", n):
        return "APPROVED"
    if ID_NAME_RE.search(name or "") or t in ("long", "integer", "int", "number"):
        return 1
    return "test"


def _flip(name: str):
    n = name.lower()
    if re.search(r"step|stage|phase", n):
        return "3"
    if re.search(r"status|state", n):
        return "COMPLETED"
    if re.search(r"role|level|grade", n):
        return "ADMIN"
    return "true"


def analyze_logic(g, ckpt_dir=None) -> list[dict]:
    la = LogicAnalyzer(g)
    g._logic = la
    cands = la.run(ckpt_dir)
    cands.sort(key=lambda c: (-c["score"], c["repo"], c["file"], c["line"]))
    cnt = defaultdict(int)
    for c in cands:
        cnt[c["type"]] += 1
    print(f"[logic] 로직 검토 후보 {len(cands)}개 {dict(cnt)}")
    return cands
