"""받은 토큰이 우리 앱에 준 것인지 보지 않는 자리 (guards 의 aud).

  swap    앱이 보낸 소셜 로그인 토큰으로 그 회사에 '누구인가' 를 물어 그 사람으로 로그인시킨다. 어느 앱에 준 토큰인지는 묻지 않는다
            const { data } = await axios.get('https://kapi.kakao.com/v2/user/me', { headers: { Authorization: `Bearer ${body.accessToken}` } })
            Socialite::driver('kakao')->userFromToken($request->token)
          누구나 카카오에 앱을 등록할 수 있다. 그 앱에 로그인한 사람의 토큰을 여기에 보내면 그 사람으로 들어온다
  free    남의 열쇠(애플 · 구글 · 회사의 로그인 서버)로 서명만 확인하고 받는 쪽(aud)을 보지 않는다
            verify_aud: False · SkipClientIDCheck: true · ValidateAudience = false · verifyIdToken({ idToken }) · jwt.verify(token, 애플의 공개키)
  field   토큰의 기록에 어느 서비스용인지 적는 칸(resource · aud)이 있는데 만료만 보고 그 칸은 보지 않는다

나오지 않는 것: 서버가 인가 코드로 직접 받아 온 토큰(그 회사가 우리 앱에 준 것이다) · 저장소 안에 앱 번호를 견주는 자리(access_token_info · debug_token · aud)가 있는 것 · 우리가 만든 열쇠로 서명한 토큰.
guards.py 가 함수마다 불러 쓰고, 저장소를 다 본 뒤에 적는다. 정규식을 쓰지 않는다."""
from __future__ import annotations

from .abuse import words_of
from .anon import _BINARY, _CALL, _INDEX, _MEMBER, _NAME, _STRING
from .conds import _in, Body, literal
from .rulebase import _short

# (회사, '누구인가' 를 묻는 주소, 우리 앱에 준 토큰인지 물었다는 글)
_ASKS = (
    ("카카오", ("kapi.kakao.com/v2/user/me", "kapi.kakao.com/v1/user/me"), ("access_token_info", "app_id", "appid")),
    ("네이버", ("openapi.naver.com/v1/nid/me",), ()),
    ("구글", ("googleapis.com/oauth2/v1/userinfo", "googleapis.com/oauth2/v2/userinfo", "googleapis.com/oauth2/v3/userinfo", "openidconnect.googleapis.com/v1/userinfo", "googleapis.com/plus/v1/people/me"), ("tokeninfo", "issued_to")),
    ("페이스북", ("graph.facebook.com/me", "graph.facebook.com/v"), ("debug_token", "appsecret_proof", "appsecretproof")),
    ("라인", ("api.line.me/v2/profile", "api.line.me/oauth2/v2.1/userinfo"), ("oauth2/v2.1/verify",)),
    ("디스코드", ("discord.com/api/users/@me", "discordapp.com/api/users/@me", "discord.com/api/v10/users/@me", "discord.com/api/v9/users/@me"), ("oauth2/@me",)),
)
_INFO = ("googleapis.com/tokeninfo", "googleapis.com/oauth2/v1/tokeninfo", "googleapis.com/oauth2/v3/tokeninfo")          # 답에 aud 가 들어 있다
_ME = ("req.user", "request.user", "currentuser", "current_user", "authenticationprincipal", "principal", "auth()->", "auth::user", "auth::id", "g.user", "getloginuser", "loginuser", "session.user", "securitycontext", "user.identity")
_WORD = {"kakao": "카카오", "naver": "네이버", "google": "구글", "facebook": "페이스북", "fb": "페이스북", "line": "라인", "discord": "디스코드"}
_PATHS = {"카카오": ("/v2/user/me",), "네이버": ("/v1/nid/me", "/nid/me"), "구글": ("/oauth2/v3/userinfo", "/oauth2/v2/userinfo", "/tokeninfo"), "라인": ("/v2/profile",), "페이스북": ()}          # 앞쪽 주소를 따로 적어 두었을 때
_PROFILE = frozenset(("userinfo", "profile", "userprofile", "getme", "memberinfo", "myinfo"))
_LOGIN = frozenset(("login", "signin", "logon", "signup", "auth", "oauth", "oauth2", "social", "sso", "register", "join", "sns", "authenticate", "authentication", "token", "session", "enroll", "signon"))
_CARRY = frozenset(("setbearerauth", "bearerauth", "withtoken", "bearertoken", "setaccesstoken", "setauthtoken", "accesstoken", "userfromtoken", "setbearertoken", "authscheme", "bearer"))
_HEADS = frozenset(("authorization", "access_token", "accesstoken", "id_token", "idtoken", "bearer", "httpheaders.authorization"))
_TOKEN = frozenset(("token", "tokens", "credential", "credentials", "bearer", "authorization", "jwt", "accesstoken", "idtoken", "identity"))
_AUD = ("audience", "azp", "client_id", "clientid", "app_id", "appid", "getaud", "issued_to")
_KEYS = ("jwks", "getsigningkey", "get_signing_key", "pyjwkclient", "createremotejwkset", "appleid.apple.com/auth/keys", "/oauth2/v3/certs", "/oauth2/v1/certs", ".well-known/openid-configuration", "keyset", "publickey", "public_key", "get_public_key")
_BIG = (("애플", ("appleid.apple.com", "applekey", "apple_key", "applepublic", "apple_public", "applejwk", "apple_jwk")), ("구글", ("googleapis.com/oauth2/v3/certs", "googleapis.com/oauth2/v1/certs", "googlekey", "google_key")),
        ("카카오", ("kauth.kakao.com",)))
_READ = frozenset(("verify", "decode", "jwtverify", "parse", "parsewithclaims", "parseclaimsjws", "parsesignedclaims", "validatetoken", "verifyandclaims"))
_ENDS = frozenset(("expires_at", "expiresat", "exp", "expiry", "expires", "expires_on", "expireson", "expiration", "expiration_time", "expirationtime", "expiretime", "expire_at", "expireat", "valid_until", "validuntil"))
_FOR = frozenset(("resource", "aud", "audience", "resource_indicator", "resourceserver"))
_RECORDS = ("accesstoken", "tokeninfo", "authinfo", "info", "introspection", "tokendata", "claims", "payload", "decoded", "token", "jwt")          # 토큰의 기록을 담는 이름
_KEPT = frozenset(("href", "tostring", "origin", "includes", "contains", "some", "equals", "startswith", "has", "indexof", "every", "any", "filter", "trim", "tolowercase", "lower", "stream", "get", "split", "replace", "rstrip", "first", "value", "text", "as_str"))
_TESTS = ("check", "verif", "valid", "match", "assert", "ensure", "allow", "equal", "contain", "includ", "compare", "in_array", "require", "isinstance", "list", "set", "str", "any", "some", "len", "array", "normaliz", "same", "expect")
_OURS = ("hs256", "hs384", "hs512", "symmetricsecuritykey", "hmacshakeyfor")


def _last(s: str) -> str:
    return s.replace("->", ".").replace("::", ".").rpartition(".")[2].lower()


def _word_in(low: str, w: str) -> bool:
    """낱말로 들어 있는가: payload.aud 는 맞고 fraud 는 아니다"""
    i = low.find(w)
    while i >= 0:
        a, z = low[i - 1:i], low[i + len(w):i + len(w) + 1]
        if not (a.isalnum() or a == "_") and not (z.isalnum() or z == "_"):
            return True
        i = low.find(w, i + 1)
    return False


class Issued:
    def __init__(self, guards):
        self.G, self.g = guards, guards.g
        self.asked, self.fields, self.rows, self.kinds = {}, set(), [], {}

    # ------------------------------------------------------------------ 저장소를 훑으며 모으는 것
    def about(self, fn: dict, low: str) -> bool:
        """이 함수를 읽어 볼까. 함께, 앱 번호를 견주는 자리가 저장소에 있는지를 모은다"""
        for who, _u, told in _ASKS:
            if told and any(t in low for t in told if len(t) > 6):
                self.asked.setdefault((fn["repo"], who), set()).add(fn["id"])
        for head, key in self._reads_for(low):
            self.fields.add((fn["repo"], key, head))
        if any(u in low for _w, us, _t in _ASKS for u in us) or any(u in low for u in _INFO) or "userfromtoken(" in low:
            return True
        if any(w in low for w in _WORD) and ("bearer" in low or "access_token" in low or "accesstoken" in low):
            return True
        if "verify_aud" in low or "skipclientidcheck" in low or "validateaudience" in low or "verifyidtoken" in low and "idtoken" in low or "googleidtokenverifier" in low:
            return True
        if any(x in low for _w, xs in _BIG for x in xs) and any(x in low for x in ("verify", "decode", "parse", "validate")):
            return True
        return any(x in low for x in ("expires", "expiry", ".exp", "expiration")) and any(x in low for x in ("token", "bearer")) and any(x in low for x in ("verify", "introspect", "load", "validate", "lookup", "get_"))

    @staticmethod
    def _reads_for(low: str) -> list:
        """'어느 서비스용' 칸을 읽는 자리의 [(기록의 이름, 칸)]: info.resource · claims["aud"] · payload.get("audience")"""
        out = []
        for w in (".resource", ".aud", ".audience", "['aud']", '["aud"]', "get('aud')", 'get("aud")', "['audience']", '["audience"]', "getaudience("):
            i = low.find(w)
            while i >= 0:
                z = low[i + len(w):i + len(w) + 1]
                j = i - (w[0] in ".g")
                while j >= 0 and low[j] in "?!.)":
                    j -= 1
                k = j
                while k >= 0 and (low[k].isalnum() or low[k] == "_"):
                    k -= 1
                if not (z.isalnum() or z == "_") and Issued._judged(low, k + 1, i + len(w)):
                    out.append((low[k + 1:j + 1].replace("_", ""), "resource" if "resource" in w else "aud"))
                i = low.find(w, i + 1)
        return out

    @staticmethod
    def _judged(low: str, a: int, z: int) -> bool:
        """그 칸을 무엇과 견주거나 어디에 담는가. 있는지만 보거나 주소를 만드는 데 쓰는 것(info.resource.protocol · metadataUrl(info.resource))은 확인이 아니다"""
        rest = low[z:z + 60].lstrip(")?!")
        if rest.startswith("."):
            i = 1
            while i < len(rest) and (rest[i].isalnum() or rest[i] == "_"):
                i += 1
            return rest[1:i] in _KEPT
        if rest.lstrip().startswith(("==", "!=", "in ", "not in ", "is ", "<>")):
            return True
        while a > 0 and (low[a - 1].isalnum() or low[a - 1] in "_.?!$"):
            a -= 1
        s = low[max(0, a - 400):a].rstrip()
        if s.endswith(("(", ",")):
            d, i = 0, len(s) - 1
            while i >= 0 and (s[i] != "(" or d):
                d += (s[i] == ")") - (s[i] == "(")
                i -= 1
            j = i
            while j > 0 and (s[j - 1].isalnum() or s[j - 1] == "_"):
                j -= 1
            return any(w in s[j:i] for w in _TESTS)
        return s.endswith(("=", " in", " return", ":"))

    def look(self, fid: str, fn: dict, b: Body, low: str) -> None:
        if not (self.swap(fid, fn, b, low) or self.free(fid, fn, b, low)):
            self.field(fid, fn, b, low)

    def last(self) -> None:
        for kind, who, fid, line, key, eid, more in self.rows:
            fn = self.g.funcs[fid]
            if kind == "field":
                heads = {key.lower().replace("_", ""), more[0].lower(), *_RECORDS}
                if any((fn["repo"], "resource" if "resource" in more[1].lower() else "aud", h) in self.fields for h in heads):
                    continue
                self._field_row(fid, line, key, more)
                continue
            if kind == "swap" and any(self._near(fid, x) for x in self.asked.get((fn["repo"], who), ())):
                continue
            self._swap_row(fid, fn, who, line, key, eid)

    def _near(self, fid: str, other: str) -> bool:
        """앱 번호를 견주는 자리가 같은 저장소에 있으면 그 회사의 토큰은 확인하고 있다고 본다"""
        return self.g.funcs[fid]["repo"] == self.g.funcs[other]["repo"]

    # ------------------------------------------------------------------ 앱이 보낸 소셜 토큰
    def swap(self, fid: str, fn: dict, b: Body, low: str) -> bool:
        who, line = self._asks(fn, b, low)
        if not who:
            return False
        for n in self._carried(b):
            key, eid = self._sent(fid, b, n, 0)
            if key and words_of(key) & _TOKEN:
                self.rows.append(("swap", who, fid, line or b.line(n), key, eid, None))
                return True
        return False

    def _asks(self, fn: dict, b: Body, low: str) -> tuple:
        """누구인지를 묻는 회사와 그 줄"""
        if hit := next((u for u in _INFO if u in low), ""):
            return ("", 0) if any(_word_in(low, t) for t in ("aud", "azp", "audience", "issued_to", "getaud", "getaudience")) else ("구글 ", self._line(b, hit))
        for who, urls, told in _ASKS:
            hit = next((u for u in urls if u in low), "")
            if hit and not (who == "페이스북" and "/me" not in low[low.find(hit):][:60]) and not any(_word_in(low, t) for t in told):
                return who, self._line(b, hit)
        for c in b.calls:                                    # Socialite::driver('kakao')->userFromToken($token)
            if _last(c.name) == "userfromtoken":
                who = next((_WORD[w] for w in _WORD if f"'{w}'" in low or f'"{w}"' in low), "소셜 로그인")
                return ("", 0) if who == "페이스북" else (who, c.line)          # 페이스북은 우리 앱의 비밀로 만든 표를 함께 보내 다른 앱의 토큰을 거절한다
        for e in self.g.fwd.get(fn["id"], []):               # 인터페이스에 주소만 적어 둔 것: @FeignClient(url = "https://kapi.kakao.com") @GetMapping("/v2/user/me")
            at = self._stub(e["dst"]) if e["type"] == "call" else ""
            for who, urls, _t in _ASKS if at else ():
                if any(u in at for u in urls) or any(p in at for p in _PATHS.get(who, ())) and any(w in at for w, n in _WORD.items() if n == who):
                    c = next((c for c in b.calls if _last(c.name) == self.g.funcs[e["dst"]]["name"].lower()), None)
                    if c is not None:
                        return who, c.line
        names = words_of(fn["name"]) | words_of(fn.get("cls") or "") | words_of(fn["file"].replace("\\", "/").rpartition("/")[2].rpartition(".")[0])
        for c in b.calls:
            for a, node in list(zip(c.args, c.nodes))[:2]:
                a = str(a)
                if len(a) > 200 or literal(a) and "/" not in a:
                    continue
                said = a.lower() if literal(a) else self._value(fn, a).lower()
                for who, urls, _t in _ASKS:
                    if any(u in said for u in urls):
                        return who, b.line(node)
                w = words_of(a)
                near = next((_WORD[x] for x in _WORD if x in w or x in names), "")
                if near and (any(p in said for p in _PATHS.get(near, ())) or not said and (w & _PROFILE or w & {"user", "member"} and w & {"info", "me"}) and w & {"url", "uri", "endpoint", "api"}):
                    return near, b.line(node)
        return "", 0

    def _stub(self, fid: str) -> str:
        """본문이 없는 부르기(Feign · Retrofit · HttpExchange)가 가리키는 주소와 그 이름"""
        f = self.g.funcs.get(fid)
        if f is None or f.get("has_body", True) and fid not in self.g.http_stubs:
            return ""
        st = self.g.http_stubs.get(fid) or {}
        notes = " ".join(str(x) for a in f.get("annotations") or () for x in [*(a.get("args") or ()), *(a.get("kv") or {}).values()])
        return self.g._resolve_placeholders(f["repo"], f"{st.get('url', '')}{st.get('path', '')} {notes} {st.get('service', '')} {f.get('cls') or ''}", f).lower()

    @staticmethod
    def _line(b: Body, hit: str) -> int:
        a = b.line(b.node)
        for i, l in enumerate(b.t(b.node).lower().split("\n")):
            if hit in l:
                return a + i
        return a

    def _value(self, fn: dict, text: str) -> str:
        """상수나 설정에 적어 둔 주소"""
        nm = text.strip().lstrip("$&").removeprefix("this.").removeprefix("self.")
        if not nm.replace(".", "_").replace("::", "_").isidentifier():
            return ""
        got = self.G.L.names.text(fn, nm)
        if not got and hasattr(self.g, "configs"):
            t = self.g._resolve_placeholders(fn["repo"], nm, fn)
            got = t if t != nm else ""
        return got

    def _carried(self, b: Body) -> list:
        """토큰을 싣는 자리의 식들: Authorization 머리글 · access_token= · setBearerAuth(…) · userFromToken(…)"""
        out = []
        for c in b.calls:
            last = _last(c.name)
            if last in _CARRY and c.nodes:
                out.append(c.nodes[0])
            elif len(c.nodes) > 1 and str(c.args[0]).strip("\"'`").lower() in _HEADS:
                out.append(c.nodes[1])
        for p in b.puts:
            if p.val is not None and p.to.strip("\"'`[] ").lower().rpartition(".")[2].strip("\"'`[]") in _HEADS:
                out.append(p.val)
        st = [b.node]
        while st:
            n = st.pop()
            if n.type in _STRING or "string" in n.type:
                s = b.t(n)[:400].lower()
                if "bearer " in s or "access_token=" in s or "id_token=" in s:
                    while n.parent is not None and n.parent.type in _BINARY and n.parent.id != b.node.id:
                        n = n.parent
                    out.append(n)
                    continue
            st.extend(n.named_children)
        return out

    def _sent(self, fid: str, b: Body, node, depth: int) -> tuple:
        """이 식에 앱이 보낸 값이 들어 있는가 → (요청에서의 이름, 그것을 받은 주소). 부르는 쪽으로 세 번까지 올라간다"""
        got = self.G.proofs.sent(fid, b)
        st, names = [node], []
        while st:
            n = st.pop()
            if n is None:
                continue
            if n.is_named and (n.type in _NAME or n.type in _MEMBER or n.type in _INDEX or n.type in _CALL or n.type == "simple_identifier"):
                if (k := self.G.picks.picks(b, n, got)) or (k := self.G.proofs._read_as(b, b.t(n))):
                    return k, fid if fid in self.g.entries else ""
                if n.type in _NAME or n.type == "simple_identifier":
                    names.append(b.t(n).lstrip("$"))
            st.extend(n.named_children)
        if depth > 2 or fid in self.g.entries:
            return "", ""
        ps = [str(p).split(":")[0].split("=")[0].strip().lstrip("$*&").split(" ")[-1] for p in b.fn.get("params") or []]
        for nm in names:
            nm = self._first(b, nm)
            if nm not in ps:
                continue
            i = ps.index(nm)
            for c, _x in self.G.picks._callers(fid):
                up = self.G.reader.of(self.g.funcs[c["caller"]])
                at = next((x for x in up.calls if x.line == c["line"] and x.name.split(".")[-1] == c["name"].split(".")[-1]), None) if up is not None else None
                if at is None:
                    continue
                j = i - (1 if ps[:1] in (["self"], ["cls"]) else 0)
                if 0 <= j < len(at.nodes):
                    k, eid = self._sent(c["caller"], up, at.nodes[j], depth + 1)
                    if k:
                        return k, eid
        return "", ""

    @staticmethod
    def _first(b: Body, nm: str) -> str:
        """token = accessToken.replace("Bearer ", "") → accessToken"""
        for _ in range(3):
            p = next((p for p in b.puts if not p.pair and p.to.strip().lstrip("$").split(" ")[-1] == nm and p.val is not None), None)
            if p is None:
                return nm
            head = p.value.strip().lstrip("$").split(".")[0].split("[")[0].split("->")[0].strip()
            if not head.isidentifier() or head == nm:
                return nm
            nm = head
        return nm

    def _swap_row(self, fid: str, fn: dict, who: str, line: int, key: str, eid: str) -> None:
        G, who = self.G, who.strip()
        eid = eid or G.entry(fid)
        p = G.profiles.get(eid)
        if p is None:
            return
        way = {fid, eid, *G.way.get(fid, ())}
        said = words_of(str(p["entry"].get("path") or "").replace("/", "_").replace("-", "_").replace(":", "_"))
        for x in way:
            f = self.g.funcs.get(x)
            if f:
                said |= words_of(f["name"]) | words_of(f.get("cls") or "")
        if not said & _LOGIN:
            return                                           # 받은 토큰으로 그 회사의 자료를 가져오기만 한다
        shut = p["auth"]["status"] in ("REQUIRED", "LIKELY") and (not str((p["auth"].get("decisive") or {}).get("detail") or "").startswith("본문") or any(m in t for x in way if x in self.g.funcs for t in [G.text(x)] for m in _ME))          # 보낸 토큰을 쓰는 것 자체는 문이 아니다
        ef = self.g.funcs[eid]
        guess = p["entry"].get("framework") == "php-mvc" and any(str(x).lstrip("&$") == key for x in ef.get("params") or ())          # 주소의 조각을 인자로 넘기는 틀인지 알 수 없다
        ask = {"카카오": "`/v1/user/access_token_info` 의 `app_id`", "페이스북": "`debug_token` 의 `app_id`", "구글": "`aud`(ID 토큰) · `tokeninfo` 의 `aud`", "라인": "`/oauth2/v2.1/verify` 의 `client_id`"}.get(who, "")
        G.add("aud", fid, line, "P2" if shut or guess else "P1", 8 if shut or guess else 11, f"앱이 보낸 {who} 토큰이 우리 앱에 준 것인지 보지 않고 " + ("계정을 연결한다" if shut else "로그인시킨다"),
              [f"`{key}` 은(는) 요청에 적어 보내는 값이다. 그 토큰으로 {who}에 누구인지만 묻고, 어느 앱에 준 토큰인지는 확인하지 않는다",
               f"누구나 {who}에 자기 앱을 등록할 수 있다: 그 앱에 로그인한 사람의 토큰을 이 주소에 보내면 " + ("그 사람의 소셜 계정이 공격자의 계정에 연결된다" if shut else "그 사람의 계정으로 들어온다")]
              + ([f"`{key}` 이(가) 요청에서 온다는 것은 짐작이다: 이 틀이 주소의 조각을 처리 함수의 인자로 넘기는지 확인해야 한다"] if guess else [])
              + ([f"확인하는 방법: {ask} 를 우리 앱의 번호와 견준다. 또는 앱이 인가 코드를 보내고 서버가 직접 토큰을 받는다"] if ask else ["확인하는 방법: 앱이 토큰이 아니라 인가 코드를 보내고, 서버가 우리 앱의 비밀로 직접 토큰을 받는다"]),
              [("sink", f"{who}에 누구인지를 묻는 자리", "", line, _short(self._code(fn, line), 160))],
              [f"`{key}` 을(를) 서버가 직접 받아 온 것인가, 앱이 보낸 것인가?", "돌려받은 사용자 번호로 바로 로그인 토큰을 만드는가?", "다른 앱에 준 토큰을 거절하는 줄이 앞단이나 라이브러리에 있는가?"],
              f"다른 앱(시험용으로 등록한 것)에서 받은 {who} 토큰을 `{key}` 에 넣어 보낸다")

    def _code(self, fn: dict, line: int) -> str:
        ls = self.G.L.src.lines(fn["repo"], fn["file"]) or []
        return ls[line - 1].strip() if 0 < line <= len(ls) else ""

    # ------------------------------------------------------------------ 받는 쪽을 보지 않는 서명 확인
    def free(self, fid: str, fn: dict, b: Body, low: str) -> bool:
        if any(x in low for x in _OURS):
            return False                                     # 우리가 만든 토큰이다
        hit = self._switch(b, low)
        if hit is None:
            hit = self._bare(fn, b, low)
        if hit is None or self._looks(fid, b, hit[2]):
            return False
        line, how, _cut, who = hit
        eid = self.G.entry(fid)
        p = self.G.profiles.get(eid)
        prio, score = ("P1", 10) if who and p else ("P2", 8) if p else ("P3", 5)
        self.G.add("aud", fid, line, prio, score, f"{who + '이 준 ' if who else ''}토큰을 받는 쪽(aud)을 보지 않고 받아들인다",
                   [how, (f"{who}은(는) 등록한 앱마다 같은 열쇠로 서명한다: 다른 앱에 준 토큰도 서명은 맞으므로 그대로 지나간다" if who else "같은 로그인 서버를 쓰는 다른 서비스에 준 토큰도 서명은 맞으므로 여기서도 지나간다"),
                    "토큰의 `aud`(또는 `azp`)가 우리 앱의 번호인지 견줘야 한다"],
                   [("condition", "받는 쪽을 보지 않는 확인", "", line, _short(self._code(fn, line), 160))],
                   ["이 열쇠로 다른 앱 · 다른 서비스의 토큰도 서명하는가?", "`aud` · `azp` · 앱 번호를 견주는 줄이 뒤에 있는가?"], "같은 로그인 서버에서 다른 앱용으로 받은 토큰을 보낸다")
        return True

    def _switch(self, b: Body, low: str):
        """확인을 끄는 스위치: (줄, 까닭, 스위치의 이름, 회사)"""
        for name, off, say in (("verify_aud", ("false",), "`verify_aud` 를 꺼 두었다"), ("skipclientidcheck", ("true",), "`SkipClientIDCheck` 를 켜 두었다"), ("validateaudience", ("false",), "`ValidateAudience` 를 꺼 두었다")):
            if name not in low:
                continue
            for p in b.puts:
                key = p.to.strip().rpartition(".")[2].strip("\"'`[] ").lower()
                if key == name and p.value.strip().lower() in off:
                    if name == "verify_aud" and ("verify_signature\": false" in low or "verify_signature': false" in low):
                        return None                          # 서명도 보지 않는다: 들여다보기만 하는 자리다 (다른 규칙이 본다)
                    if name == "validateaudience" and not any(x in low for x in ("authority", "metadataaddress", "openid", "jwks", "configurationmanager", "issuersigningkeyresolver", "signingkeys")):
                        return None
                    return p.line, say, name, self._big(low)
        return None

    def _bare(self, fn: dict, b: Body, low: str):
        """받는 쪽을 적지 않고 확인하는 자리"""
        for c in b.calls:
            last = _last(c.name)
            a0 = "".join(str(c.args[0]).split()).lower() if c.args else ""
            if last == "verifyidtoken" and a0.startswith("{") and "idtoken" in a0:          # google-auth-library: audience 를 적지 않으면 보지 않는다
                return c.line, "`verifyIdToken` 에 `audience` 를 적지 않았다", "", "구글"
            if last == "verify_oauth2_token" and len(c.args) < 3:
                return c.line, "`verify_oauth2_token` 에 앱 번호를 넘기지 않았다", "", "구글"
            if last == "build" and "googleidtokenverifier" in low and "setaudience" not in low:
                return c.line, "`GoogleIdTokenVerifier` 에 `setAudience` 를 하지 않았다", "", "구글"
        who = self._big(low)
        if not who or fn["lang"] == "python":                # PyJWT 는 aud 가 있는데 넘겨주지 않으면 거절한다
            return None
        for c in b.calls:
            if _last(c.name) in _READ and any(x in (c.name + " " + str(c.recv or "")).lower() for x in ("jwt", "jws", "jose", "token")) and _last(c.name) != "decode":
                return c.line, f"{who}의 공개 열쇠로 서명만 확인한다", "", who
        return None

    @staticmethod
    def _big(low: str) -> str:
        return next((who for who, xs in _BIG if any(x in low for x in xs)), "")

    def _looks(self, fid: str, b: Body, cut: str) -> bool:
        """이 함수나 가까운 함수에 받는 쪽을 견주는 글이 있는가"""
        own = self.G.text(fid).replace(cut, " ") if cut else self.G.text(fid)
        near = [own, *(self.G.text(x) for x in self.G.near(fid, 1)), *(self.G.text(e["src"]) for e in self.g.rev.get(fid, [])[:6] if e["type"] == "call" and (self.g.funcs.get(e["src"]) or {"kind": "file"})["kind"] != "file")]
        return any(_word_in(t, "aud") or any(a in t for a in _AUD) for t in near)

    # ------------------------------------------------------------------ 어느 서비스용인지 적는 칸
    def field(self, fid: str, fn: dict, b: Body, low: str) -> None:
        """만료만 보고 받아들이는 토큰 기록: if info.expires_at < now: return None"""
        if not (words_of(fn["name"]) | words_of(fn.get("cls") or "")) & {"auth", "authenticate", "authentication", "bearer", "token", "verify", "authorize", "guard", "middleware"}:
            return
        for c in b.cmps:
            for s in (c.left, c.right):
                s = s.strip().removeprefix("typeof ").replace("?.", ".").replace("->", ".").lstrip("$")
                nm, _, end = s.partition(".")
                if end.lower() not in _ENDS or not nm.isidentifier():
                    continue
                put = next((p for p in b.puts if not p.pair and p.to.strip().lstrip("$").split(" ")[-1].split(",")[0] == nm and p.val is not None), None)
                if put is None:
                    continue
                call = next((x for x in b.calls if _in(x.node, put.val) or x.node.id == put.val.id), None)
                if call is not None and any(x in (call.name + nm).lower() for x in ("refresh", "code", "session", "csrf", "reset", "invite")):
                    continue                                 # 접근 토큰이 아니다
                w = words_of(call.name.replace("->", ".").replace("::", ".").rpartition(".")[2]) if call is not None else set()
                if not (w & {"verify", "validate", "introspect", "load", "lookup", "get", "find", "check", "resolve"} and w & {"token", "accesstoken", "bearer", "introspect"}):
                    continue
                kind = self._kind(fn, end.lower())
                if kind:
                    self.rows.append(("field", "", fid, c.line, nm, "", kind))
                return

    def _kind(self, fn: dict, end: str) -> tuple | None:
        """토큰의 기록 가운데 만료와 '어느 서비스용' 칸을 함께 가진 것 → (이름, 칸)"""
        k = (fn["repo"], fn["lang"] in ("javascript", "typescript", "tsx"))
        if k in self.kinds:
            return self.kinds[k]
        got = None
        for (r, name), cs in self.g.classes.items():
            if r != fn["repo"] or not words_of(name) & {"token", "auth", "accesstoken", "introspection", "claims", "credentials"}:
                continue
            for c in cs:
                fs = {f.lower(): f for f in self._names(r, c)}
                if set(fs) & _ENDS and (at := next((fs[f] for f in fs if f in _FOR), None)) and not self.G.skip({"repo": r, "file": c["file"], "kind": "class", "has_body": True}):
                    got = got or (name, at)
        if got is None and k[1]:
            got = self._declared(fn["repo"])
        self.kinds[k] = got
        return got

    def _names(self, repo: str, c: dict) -> list:
        """클래스에 적은 칸들. 파이썬은 몸통의 `이름: 타입` 줄을 읽는다"""
        got = [str(f) for f in c.get("fields") or {}]
        if not got and c["file"].endswith(".py"):
            ls = (self.G.L.src.lines(repo, c["file"]) or [])[c["line"]:c["line"] + 80]
            for x in ls:
                if x.strip() and not x[:1].isspace():
                    break
                key = x.strip().partition(":")[0]
                if key.isidentifier() and ":" in x:
                    got.append(key)
        return got

    def _declared(self, repo: str) -> tuple | None:
        """타입으로만 적어 둔 기록: export interface AuthInfo { token: string; expiresAt?: number; resource?: URL }"""
        for f in sorted(self.g.repo_files.get(repo, ())):
            if not f.endswith((".ts", ".mts", ".tsx")) or any(x in f.lower() for x in (".test.", ".spec.", "/test/", "/tests/", "/dist/", "node_modules")):
                continue
            ls = self.G.L.src.lines(repo, f) or []
            for i, l in enumerate(ls):
                s = l.strip()
                if not s.startswith(("export interface ", "interface ", "export type ", "type ")) or not words_of(name := s.partition("interface ")[2].split(" ")[0].split("<")[0] or s.partition("type ")[2].split(" ")[0]) & {"token", "auth", "accesstoken", "introspection", "claims"}:
                    continue
                keys = {}
                for x in ls[i + 1:i + 90]:
                    if x.startswith("}"):
                        break
                    key = x.strip().partition(":")[0].rstrip("?").strip()
                    if key.isidentifier():
                        keys[key.lower()] = key
                if set(keys) & _ENDS and (at := next((keys[x] for x in keys if x in _FOR), None)):
                    return name, at
        return None

    def _field_row(self, fid: str, line: int, nm: str, kind: tuple) -> None:
        name, at = kind
        self.G.add("aud", fid, line, "P2", 8, "토큰이 어느 서비스용인지 보지 않고 받아들인다",
                   [f"`{name}` 에는 이 토큰이 어느 서비스용인지 적는 칸(`{at}`)이 있는데, `{nm}` 의 만료만 보고 그 칸은 어디에서도 견주지 않는다",
                    "같은 로그인 서버를 쓰는 다른 서비스에 준 토큰을 그대로 보내면 여기서도 받아들인다: 권한이 낮은 서비스의 토큰으로 이 서비스를 부른다"],
                   [("condition", "만료만 보는 자리", "", line, _short(self._code(self.g.funcs[fid], line), 160))],
                   [f"`{at}` 를 이 서비스의 주소와 견주는 줄이 있는가?", "토큰을 확인하는 쪽(로그인 서버 · 부르는 쪽이 만든 확인 함수)이 대신 거절하는가?"], "같은 로그인 서버에서 다른 서비스용으로 받은 토큰을 보낸다")
