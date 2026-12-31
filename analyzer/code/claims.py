"""누구인지, 무슨 권한인지를 손님이 고칠 수 있는 쿠키·헤더로 정하는 자리

  String role = cookieRole != null ? cookieRole : token.getRole();  if (ROLE_ADMIN.equals(role)) …
  uid = request.cookies.get("user_id");  user = find_user(uid)
  if ($_COOKIE['level'] == 'admin') …

쿠키는 브라우저가 보내는 글자일 뿐이라 누구나 admin 으로 고쳐 보낼 수 있다. 이름이 권한이나 사람을 뜻하고, 그 값이 조건·조회·로그인 세션으로 이어지는 것만 본다.
화면에 이름을 보여 주거나 로그인 칸을 채우는 데만 쓰는 값, 서명을 확인한 값, 틀이 암호화해 주는 쿠키는 아니다.
"""
from __future__ import annotations

from collections import defaultdict

from ..common import trial
from .keys import _SECRET, _words, kind
from .reqread import at as _at, chains, family, has, named, pulled, wire_header

_ADMIN = {"admin", "isadmin", "superuser", "superadmin", "staff", "issuperuser", "isstaff", "administrator", "manager", "ismanager"}
_VERIFY = ("verify", "decrypt", "unsign", "hmac", "signature", "checksum", "hash_equals", "fernet", "cipher", "aesutil", "seed.", "ariautil", "jwt.", "jws", "itsdangerous", "serializer.loads", "cryptojs", "decipher", "validatetoken", "parseclaims",
           "protector.unprotect", "openssl_decrypt")
_FROM = ("RequestParam", "QueryParam", "PathVariable", "PathParam", "FormParam", "FromQuery", "FromRoute", "FromForm", "RestQuery", "RestPath")
_CARRY = ("req", "request", "ctx", "context", "c", "g", "self", "res", "HttpContext", "current")
_NEXT = ("next", "chain", "filterchain", "call_next", "get_response")
_CMP = ("==", "!=", "equals(", "equalsIgnoreCase(", ".eq?(", " in ", "in_array(", "includes(", "contains(", "strcmp(", "startsWith(", " is ", "switch", "case ", "match ", "when ")


class Claims:
    def __init__(self, la):
        self.la, self.g = la, la.g

    # ------------------------------------------------------------------ 읽는 자리
    def reads(self, fn: dict, inputs: list) -> list:
        """→ [(요청에 적힌 이름, 뜻, 담은 변수 또는 "", 어디에서, 줄, 코드)]"""
        fill, fam = self.la.names.fill, family(fn.get("lang") or "")
        out, body = [], [(n, fill(fn, l)) for n, l in self.la.src.body(fn)]                          # 이름을 상수로 적은 것도 값으로 읽는다
        lines = self.la.src.lines(fn["repo"], fn["file"])
        named_in = {i["name"]: i["where"] for i in inputs if i["where"] in ("cookie", "header")}
        for i, p in enumerate(fn.get("params") or []):       # @CookieValue("LOGIN_USER") String user, x_user_id: str = Header(None)
            pn = p.lstrip("$*&. ")
            said = " ".join([*((fn.get("param_annos") or [])[i:i + 1] or [[]])[0], str((fn.get("param_defaults") or {}).get(p) or ""), str((fn.get("param_types") or {}).get(p) or "") if fam == "python" else ""])
            where = named_in.get(pn) or ("cookie" if "Cookie" in said else "header" if "Header" in said and "HeaderFor" not in said else "")
            if where:
                i = {"name": pn, "where": where}
                real = self._real(fn, pn) or (pn.replace("_", "-") if fam == "python" and where == "header" else "")
                k = kind(i["name"]) or kind(real)
                if k and not (real and not kind(real)) and not any(x in _SECRET for x in _words(i["name"])):
                    no = next((n for n, l in body if i["name"] in l), fn["line"])
                    out.append((real or i["name"], k, i["name"], i["where"], no, lines[no - 1].strip() if no <= len(lines) else ""))
        text = "\n".join(l for _n, l in body)
        low = text.lower()
        if not any(w in low for w in ("cookie", "header", "http_", "\"x-", "'x-", "remote")):               # req.get('X-Role')
            return out
        if fam == "js":
            for nm, where, at in pulled(text):
                if where in ("cookie", "header") and (k := kind(nm)):
                    no = body[0][0] + text.count("\n", 0, at)
                    out.append((nm, k, nm, where, no, lines[no - 1].strip()))
        laravel = fam == "php" and "Illuminate\\" in "\n".join(lines[:60])
        for no, l in body:
            for nm, where in named(l, fn["lang"]) + (self._java(l, text) if fam in ("java", "kotlin") else []):
                k = kind(nm) if where in ("cookie", "header") else ""
                if not k or laravel and where == "cookie" and "$_COOKIE" not in l or l.lstrip().startswith(("//", "#", "*", "/*")):
                    continue
                out.append((nm, k, self._var(fn, no, nm), where, no, lines[no - 1].strip() if no <= len(lines) else l.strip()))
        return out

    def _real(self, fn: dict, var: str) -> str:
        """@CookieValue(value = COOKIE_ROLE, …) String r → role_level3 (상수면 그 값이나 상수의 이름)"""
        src = self.g._fn_src(fn) or ""
        i = src.find(" " + var)
        while i >= 0 and (src[i + 1 + len(var):i + 2 + len(var)].isalnum() or src[i + 1 + len(var):i + 2 + len(var)] == "_"):
            i = src.find(" " + var, i + 1)
        j = max((src.rfind(a, 0, max(i, 0)) for a in ("@CookieValue", "@RequestHeader", "@CookieParam", "@HeaderParam", "[FromHeader", "@Header", "@RestCookie", "@RestHeader")), default=-1)
        seg = self.la.names.fill(fn, src[j:i]) if 0 <= j < i else ""
        if '"' in seg:
            return seg.split('"')[1]
        for w in seg.replace("(", " ").replace(",", " ").replace(")", " ").split():
            if w.isupper() or "_" in w and w.upper() == w:
                v = next((str(c["consts"][w]) for c in self.g.resolver.own_class(fn) if w in (c.get("consts") or {})), "")
                return v.strip("\"'") or w
        return ""

    @staticmethod
    def _java(l: str, text: str) -> list:
        """쿠키를 하나씩 보며 이름을 견주거나(c.getName().equals("userId")) 도우미로 꺼내는 자리"""
        out = []
        if "getCookies()" in text and "getName()" in l and "equals" in l or ".cookies" in text and ".name" in l and ("equals" in l or "==" in l):                 # 코틀린은 c.name == "userId"
            out += [(p, "cookie") for p in l.split('"')[1::2]][:2]
        i = l.find("ookie")
        while i >= 0:
            j = i
            while j and (l[j - 1].isalnum() or l[j - 1] in "._"):
                j -= 1
            e = i
            while e < len(l) and (l[e].isalnum() or l[e] in "._"):
                e += 1
            call = l[j:e].rpartition(".")[2].lower()
            if l[e:e + 1] == "(" and call.startswith(("get", "read", "find", "cookie")) and "new " not in l[max(0, j - 5):j] and '"' in l[e:]:
                out.append((l[e:].split('"')[1], "cookie"))
            i = l.find("ookie", e + 1)
        return out

    def _var(self, fn: dict, no: int, name: str) -> str:
        """그 줄에서(고리로 훑는 자바는 바로 뒤에서) 값을 담은 변수"""
        near = [(a["line"], v) for v, lst in (fn.get("assigns") or {}).items() if v not in ("<return>", "_", "err", "ok") and "ession" not in v for a in lst
                if a.get("line") == no and (name in self.la.names.fill(fn, a.get("text") or "") or _value(a)) or no < (a.get("line") or 0) <= no + 3 and _value(a)]
        return min(near)[1].removeprefix("this.") if near else ""

    # ------------------------------------------------------------------ 쓰는 자리
    def of(self, fid: str, inputs: list) -> list:
        """→ [{name, kind, where, line, code, uses: [(무엇에, 줄, 코드)]}]"""
        fn = self.g.funcs[fid]
        if fn.get("kind") in ("file", "mybatis") and fn.get("lang") != "php":
            return []
        out, body = [], [(n, s) for n, l in self.la.src.inside(fn) for s in _steps(self.la.names.fill(fn, l))]
        self.at = fn
        for nm, k, var, where, no, code in self.reads(fn, inputs):
            vs, at = {var} if var else set(), no
            for _ in range(2):                               # role = cookieRole != null ? cookieRole : token.getRole()
                for v, lst in (fn.get("assigns") or {}).items():
                    for a in lst:
                        if v not in ("<return>", *vs) and any(r in vs for r, _m, _i in chains(a.get("text") or "")) and len(a.get("text") or "") < 300 and self._keeps(a.get("text") or "", vs):
                            vs.add(v)
            if self._verified(body, vs, nm):
                out.append({"name": nm, "kind": k, "where": where, "file": fn["file"], "line": at, "code": code[:200], "uses": [], "safe": True})
                continue
            uses = []
            for n, l in body:
                s = l.strip()
                if n < no or not s or s.startswith(("//", "#", "*", "/*")):
                    continue
                bare = _bare(s) if any(v in s for v in vs) else ""
                hit = [v for v in sorted(vs) if has(bare, v)] or ([nm] if not var and has(s, nm) and not _picks(s) else [])
                if hit and (how := self._cond(s, hit, k, nm)):
                    uses.append((how, n, s[:200]))
            uses += self._stores(fn, vs, nm, var, no)
            if k == "who":
                uses += self._finds(fn, vs, nm, var, where, no)
            back = self._returned(fn, vs, nm, var)
            if back and (fn["name"] == "resolveArgument" or kind(fn["name"].removeprefix("get")) or any(w in _words(fn["name"]) for w in ("login", "current", "user", "role", "auth", "principal")) or k == "who" and self.la.handed.gives(fn) is True):
                uses.append(("이 함수가 돌려주는 값", back["line"], (back.get("text") or "")[:200]))
            if uses:
                out.append({"name": nm, "kind": k, "where": where, "file": fn["file"], "line": at, "code": code[:200], "uses": uses[:5]})
        return out

    # ------------------------------------------------------------------ 후보로
    @staticmethod
    def text(c: dict) -> str:
        how, _n, code = c["uses"][0]
        what = "권한을" if c["kind"] == "role" else "누구인지"
        if c["where"] == "cookie":
            return f"브라우저에서 고쳐 보낼 수 있는 쿠키 '{c['name']}' 값으로 {what} 정한다 — {how}: {code[:80]}"
        return f"요청 헤더 '{wire_header(c['name'])}' 값으로 {what} 정한다 — {how}: {code[:80]}. 앞단(게이트웨이)이 손님이 보낸 같은 이름의 헤더를 지우지 않으면 누구나 고쳐 보낼 수 있다"

    @staticmethod
    def proof(c: dict, repo: str, ev, most: int = 3) -> list:
        """근거 줄: 값을 읽는 자리와 쓰는 자리"""
        return [ev("claim", f"{how} (요청의 '{wire_header(c['name'])}')", repo, c["file"], n, code) for how, n, code in [("값을 읽는 자리", c["line"], c["code"]), *c["uses"][:most - 1]]]

    def spread(self, profiles: dict) -> None:
        """값 하나를 여러 기능이 믿으면 기능마다 적지 않고 묶어 둔다. 도우미 하나가 기능 하나에서만 불리면 그 기능의 것으로 옮긴다"""
        la, g = self.la, self.g
        live = {f: p for f, p in profiles.items() if not la._non_http_entry(p["entry"])}
        users, hot, self.groups = defaultdict(list), {}, {}
        for fid, p in live.items():
            for rf in p["reached"]:
                if rf != fid:
                    users[rf].append(fid)
            for rf in [f for f, _p in p.get("filled") or [] if f] + (p["entry"].get("deps") or []):               # @LoginUser 를 채워 주는 resolveArgument, Depends(current_user)
                users[rf].append(fid)
        g.claim_lines = {(g.funcs[f]["repo"], c["file"], c["line"]) for f, p in live.items() for c in p.get("claims") or []}         # 글을 보는 규칙이 같은 줄을 또 적지 않게
        spots = defaultdict(list)                            # (저장소, 어디에서, 이름) → [(함수, 근거, 기대는 기능들, 곧바로 읽는 기능인가)]
        for fid, p in live.items():
            p["claims"] = [c for c in p.get("claims") or [] if not c.get("safe") and not self._filled(p["entry"], c)]
            for c in p["claims"]:
                spots[(g.funcs[fid]["repo"], c["where"], wire_header(c["name"]).lower())].append((fid, c, [fid], True))
        repos = {g.funcs[f]["repo"] for f in live}
        for fid, fn in g.funcs.items():
            if fid in profiles or fn["repo"] not in repos or fn.get("kind") in ("mybatis", "procedure") or trial(fn["file"]) or not (users.get(fid) or _hook(fn, g._calls_by_caller.get(fid, []))):
                continue
            k = (fn["repo"], fn["file"])
            if k not in hot:
                hot[k] = any("ookie" in l or "eader" in l or "COOKIE" in l or "HTTP_" in l for l in la.src.lines(*k))
            if not hot[k]:
                continue
            eps = users.get(fid) or [f for f in live if g.funcs[f]["repo"] == fn["repo"]]
            for c in self.of(fid, []):
                g.claim_lines.add((fn["repo"], c["file"], c["line"]))
                if c.get("safe"):
                    continue
                left = [f for f in eps if not self._filled(live[f]["entry"], c)]
                if len(left) == 1 and users.get(fid):
                    live[left[0]]["claims"].append(c)
                if left:
                    spots[(fn["repo"], c["where"], wire_header(c["name"]).lower())].append((fid, c, left, len(left) == 1 and bool(users.get(fid))))
        around = defaultdict(list)
        for fn in g.funcs.values():
            around[(fn["repo"], fn["file"])].append((fn["line"], fn.get("end_line") or fn["line"]))
        by_fn = {}                                           # 한 검사가 헤더 여럿(X-Auth-User, X-Auth-Roles)을 읽으면 한 일이다
        for k in list(spots):
            for f in dict.fromkeys(f for f, _c, _e, own in spots[k] if not own):
                if (to := by_fn.setdefault((k[0], k[1], f), k)) != k:
                    spots[to] += [x for x in spots.pop(k, [])]
                    break
        self.gates = set()                                   # 묶어 둔 값을 읽는 검사들: 여기 걸린 다른 지적(지어낸 값도 받는다)은 같은 말이다
        for k, lst in spots.items():
            if len(lst) > 2 or any(not own for *_x, own in lst):
                self.groups[k] = lst
                self.gates |= {(k[0], c["file"], a) for _f, c, _e, _o in lst for a, b in around[(k[0], c["file"])] if a <= c["line"] <= b and b - a < 80}
                for _fid, c, eps, own in lst:
                    c["shared"] = True

    @staticmethod
    def _filled(e: dict, c: dict) -> bool:
        """앞단의 모든 길이 이 헤더를 덮어쓰거나 지운다"""
        return c["where"] == "header" and wire_header(c["name"]).lower() in (e.get("filled") or ())

    def candidates(self, profiles: dict, ev, key, prio) -> list:
        """묶어 둔 값 하나에 후보 하나"""
        la, g, out = self.la, self.g, []
        for (repo, where, _name), lst in sorted(self.groups.items()):
            eps = list(dict.fromkeys(f for _fid, _c, es, _own in lst for f in es))
            lst = sorted(lst, key=lambda x: (x[3], -len(x[2]), x[1]["file"], x[1]["line"]))
            fid, c = lst[0][:2]
            fn, role = g.funcs[fid], any(x[1]["kind"] == "role" for x in lst)
            f0 = max(eps, key=lambda f: (any(d["op"] == "write" for d in profiles[f]["data"]), bool(profiles[f]["data"]), f))
            p0, wire = profiles[f0], wire_header(c["name"])
            names = list(dict.fromkeys(wire_header(x[1]["name"]) for x in lst))
            strong = role or any(h != "누구인지 견주는 조건" for x in lst for h, _n, _c in x[1]["uses"])
            leaks = any(x["kind"] == "way-header" and wire.lower() in x["detail"].lower() for f in eps for x in profiles[f]["entry"].get("gate_off") or [])
            score = 10 if where == "cookie" and strong or leaks else 7
            said = "쿠키" if where == "cookie" else "헤더"
            out.append({
                "key": key("AUTHZ", repo, "claim", where, wire.lower()), "type": "AUTHZ", "cat": "AUTHZ", "priority": prio(score), "score": score,
                "title": f"손님이 보낸 {said} {', '.join(repr(n) for n in names[:3])} 값으로 {'권한을' if role else '누구인지'} 정한다 (기대는 기능 {len(eps)}개)",
                "repo": repo, "file": fn["file"], "line": c["uses"][0][1], "fid": f0, "fn": la.label(fid), "entry": la._entry_info(f0, p0),
                "flags": [self.text(c), "이 값에 기대는 기능: " + ", ".join(f"{profiles[f]['entry'].get('method')} {profiles[f]['entry'].get('path')}" for f in eps[:5]) + (f" 등 {len(eps)}개" if len(eps) > 5 else "")],
                "evidence": [e for i, x in enumerate(lst[:5]) for e in self.proof(x[1], repo, ev, 3 if i == 0 else 2)],
                "facts": {"baseline": False, "claims": [{"name": n, "kind": "role" if role else "who", "where": where} for n in names[:5]], "claim_lines": [[x[1]["file"], x[1]["line"]] for x in lst],
                          "routes": [f"{profiles[f]['entry'].get('method')} {profiles[f]['entry'].get('path')}" for f in eps[:20]]},
                "questions": ["이 값이 서명되었거나 서버의 세션·DB 와 다시 견주어지는가?", "앞단(게이트웨이·프록시)이 손님이 보낸 같은 이름의 값을 지우거나 덮어쓰는가?"],
                "request_template": _with(la._request(f0, p0), where, {wire_header(x[1]["name"]): "admin" if x[1]["kind"] == "role" else "2" for x in lst}),
            })
        return out

    @staticmethod
    def _keeps(t: str, vs: set) -> bool:
        """그 값이 그대로(또는 풀거나 다듬어) 담기는가. 그 값으로 찾은 다른 것은 아니다"""
        head = t.strip().split("(")[0]
        return "?" in t or "(" not in t or any(w in head.lower() for w in ("decode", "parse", "valueof", "tolower", "toupper", "trim", "int", "str", "unescape", "optional", "atoi", "stringutils", "coalesce", "nvl")) or \
            any(t.strip().startswith(v + ".") for v in vs)

    @staticmethod
    def _verified(body: list, vs: set, nm: str) -> bool:
        """서명을 확인하거나 풀어 본 값인가"""
        return any(any(w in l.lower() for w in _VERIFY) and (any(has(l, v) for v in vs) or has(l, nm)) for _n, l in body)

    @staticmethod
    def _cond(s: str, hit: list, k: str, nm: str) -> str:
        """조건에 쓰였는가. 값이 있는지만 보는 것은 아니다 (관리자 표시는 있는지만 봐도 권한이 된다)"""
        low = s.lower()
        cond = low.startswith(("if", "else if", "elif", "unless", "switch", "when", "while", "} else if", "return", "case", "match", "abort_")) or "?" in s or " if " in s or "&&" in s or "||" in s
        if not cond:
            return ""
        for v in hit:
            i = _at(s, v)
            while i >= 0:
                a, b = s[max(0, i - 40):i].rstrip("$@"), s[i + len(v):i + len(v) + 60]             # $id == $cookie_id
                near = b.lstrip(")]}\"' ;")
                if a[-1:] in ("'", '"'):                     # "ADMIN".equals(request.getHeader("X-Role")): 읽는 식의 앞을 본다
                    a = a.rstrip("'\"").rstrip("([")
                    a = a[:max((n for n, ch in enumerate(a) if not (ch.isalnum() or ch in "._$>-?")), default=-1) + 1]
                null = near.startswith(("!= null", "!== null", "== null", "=== null", "!= None", "is None", "is not None", "!= undefined", "!== undefined", "=== undefined", "== undefined", "== nil", "!= nil", ".isEmpty()", ".isBlank()", '== ""', "== ''", '!= ""', "!= ''",
                                         "=== ''", "!== ''", ".Length", ".length")) or a.rstrip().endswith(("isset(", "empty(", "isEmpty(", "isBlank(", "isNotBlank(", "isNotEmpty(", "IsNullOrEmpty(", "null !=", "null ==", "hasText("))
                if not null:
                    if any(near.startswith(w.strip()) for w in _CMP if w not in ("switch", "case ", "when ", "match ")) or near.startswith((".equals", ".includes", ".eq?", ".contains", ".toString().equals", ".toLowerCase() =", ".startsWith", "in ")) or \
                            a.rstrip().endswith(("==", "!=", "===", "!==", "equals(", "equalsIgnoreCase(", "includes(", "contains(", "in_array(", "switch(", "switch (", "when(", "when (", "strcmp(", "match(", "match (")):
                        return "권한을 가르는 조건" if k == "role" else "누구인지 견주는 조건"
                    if k == "role" and any(w in _ADMIN for w in _words(nm)) and near[:1] in ("", ")", "&", "|", "?", "{", ":"):
                        return "권한을 가르는 조건"
                i = _at(s, v, i + 1)
        return ""

    def _stores(self, fn: dict, vs: set, nm: str, var: str, no: int) -> list:
        """로그인 세션이나 사람 객체에 그대로 넣는 자리"""
        out = []
        for v, lst in (fn.get("assigns") or {}).items():
            if "ession" in v and ("[" in v or "." in v):
                out += [("로그인 세션에 넣는 값", a["line"], f"{v} = {(a.get('text') or '')[:120]}") for a in lst if self._is(a.get("text") or "", vs, nm, var)]
            elif ("." in v and v.split(".")[0] in _CARRY or v.startswith("kwargs[")) and kind(v.replace('"]', "").replace("']", "").replace('["', ".").replace("['", ".").rpartition(".")[2]):      # req.userId = uid, context.Items["UserId"] = uid
                out += [("뒤의 코드가 쓰도록 실어 두는 사람 정보", a["line"], f"{v} = {(a.get('text') or '')[:120]}") for a in lst if self._is(a.get("text") or "", vs, nm, var)]
        for c in self.g._calls_by_caller.get(fn["id"], []):
            ts = [a.get("text") or "" for a in c["args"]]
            if fn["lang"] == "python" and any(t.startswith("**") for t in ts) and any(self._is(t.partition("=")[2] or t, vs, nm, var) for t in ts if not t.startswith("*")):                  # return f(uid, *args, **kwargs)
                out.append(("처리 함수에 넘겨 주는 사람 정보", c["line"], (c.get("code") or "")[:200]))
                continue
            low, name = (c["recv"] + "." + c["name"]).lower(), c["name"].split(".")[-1]
            if any(w in name for w in ("AuthenticationToken", "ClaimsIdentity", "GenericIdentity", "GenericPrincipal")) and any(self._is(t, vs, nm, var) or any(has(t, v) for v in vs) and "uthorit" in t for t in ts) or \
                    name[:3] == "set" and name[3:4].isupper() and kind(name[3:]) and any(w in c["recv"] for w in ("Context", "Holder", "Session", "Current")) and ts and self._is(ts[-1], vs, nm, var):
                out.append(("로그인한 사람으로 세우는 값", c["line"], (c.get("code") or "")[:200]))
                continue
            if ts and self._is(ts[-1], vs, nm, var) and ("ession" in low and c["name"] in ("setAttribute", "put", "set", "=[]") or c["name"] in ("setRole", "setRoles", "setAuthorities", "setAdmin", "setIsAdmin", "loginUsingId", "login_user", "wp_set_current_user")):
                out.append(("로그인 세션에 넣는 값" if "ession" in low else "사람의 권한으로 넣는 값", c["line"], (c.get("code") or "")[:200]))
            elif len(ts) > 1 and c["name"] in ("Set", "set", "setAttribute", "WithValue", "put") and self._is(ts[-1], vs, nm, var) and (kind(ts[-2].strip("\"'")) or "ser" in ts[-2]) and not any(w in low for w in ("mdc", "log", "header", "cache", "redis")):
                out.append(("뒤의 코드가 쓰도록 실어 두는 사람 정보", c["line"], (c.get("code") or "")[:200]))
        return out

    def _finds(self, fn: dict, vs: set, nm: str, var: str, where: str, no: int) -> list:
        """그 값으로 사람이나 자료를 찾는 자리"""
        inputs = [{"name": v, "where": where, "whole": False, "id_like": True} for v in vs]
        found, _scoped, _reads = self.la.keys.of(fn["id"], inputs, also=frozenset(vs | {nm}))
        return [("자료를 고르는 값", k["line"], k["code"].strip()[:200]) for k in found if k["name"] in vs or k["name"] == nm and k["where"].rstrip("s") == where][:2]

    def _returned(self, fn: dict, vs: set, nm: str, var: str) -> dict | None:
        return next((a for a in (fn.get("assigns") or {}).get("<return>") or [] if self._is(a.get("text") or "", vs, nm, var)), None)

    def _is(self, t: str, vs: set, nm: str, var: str) -> bool:
        """식이 그 값 자체인가"""
        s = self.la.names.fill(self.at, t).strip().rstrip(";").strip("() ")
        return s in vs or nm in s and s.count("(") <= 1 and ("ookie" in s or "eader" in s or "COOKIE" in s or "HTTP_" in s) and not s.startswith(("find", "get_user", "load")) or any(s.startswith(v + ".") for v in vs) or any(s.endswith("(" + v) or f"({v})" in t for v in vs) and s.count("(") <= 1


def _value(a: dict) -> bool:
    t = (a.get("text") or "").rstrip("; ")
    return "etValue()" in t or t.endswith((".value", "?.value"))


def _picks(s: str) -> bool:
    """쿠키를 이름으로 고르기만 하는 줄: if (c.getName().equals("username")). 값까지 함께 보면(&& c.getValue().equals("1")) 고르는 일이 아니다"""
    return any(w in s for w in ("getName()", ".name ", ".Name ", ".name=", ".Name=")) and not any(w in s for w in ("getValue()", ".value", ".Value"))


def _bare(s: str) -> str:
    """따옴표 안의 글을 뺀 코드. 글 속에 끼워 넣은 값("… = '$uid'", `… ${uid}`)이 있으면 그대로 둔다"""
    out, i, n = [], 0, len(s)
    while i < n:
        if s[i] in "\"'`":
            j = i + 1
            while j < n and s[j] != s[i]:
                j += 2 if s[j] == "\\" else 1
            inner = s[i:j + 1]
            out.append(inner if "$" in inner or "{" in inner else s[i] * 2)
            i = j + 1
            continue
        out.append(s[i])
        i += 1
    return "".join(out)


def _steps(l: str) -> list:
    """한 줄에 이어 적은 문장을 나눈다: { if (a) { b(); } c(); } → if (a), b(), c()"""
    out, at, q, d = [], 0, "", 0
    for i, ch in enumerate(l):
        if q:
            q = "" if ch == q and l[i - 1:i] != "\\" else q
        elif ch in "\"'`":
            q = ch
        elif ch in "([":
            d += 1
        elif ch in ")]":
            d -= 1
        elif ch in ";{}" and d <= 0:
            out.append(l[at:i])
            at = i + 1
    return [s for s in out + [l[at:]] if s.strip()]


def told(fn: dict) -> set:
    """이름은 로그인한 사람 같지만 요청이 보낸 값인 인자: @RequestParam Long loginUser"""
    out = set()
    for i, p in enumerate(fn.get("params") or []):
        if any(str(a).lstrip("@").startswith(_FROM) for a in ((fn.get("param_annos") or [])[i:i + 1] or [[]])[0]):
            out.add(p.split(":")[0].split("=")[0].strip().lstrip("$*&. ").split(" ")[-1])
    return out


def _hook(fn: dict, calls: list) -> bool:
    """부르는 코드가 없어도 요청마다 도는 함수인가: 필터·미들웨어·인터셉터"""
    return any(n.lstrip("$*& ").lower() in _NEXT for n in fn.get("params") or []) or any(c["name"].lower() in _NEXT for c in calls) or \
        fn["name"] in ("preHandle", "doFilterInternal", "before_request", "OnActionExecuting", "InvokeAsync", "Invoke")


def _with(raw: str, where: str, more: dict) -> str:
    """요청 원문에 쿠키나 헤더를 더한다"""
    head, sep, rest = raw.partition("\n\n")
    ls = head.split("\n") if head else []
    for name, value in list(more.items())[:4] if ls else ():
        if where == "cookie":
            i = next((i for i, l in enumerate(ls) if l.lower().startswith("cookie:")), None)
            if i is None:
                ls.append(f"Cookie: {name}={value}")
            elif not has(ls[i], name):
                ls[i] += f"; {name}={value}"
        elif not any(l.lower().startswith(name.lower() + ":") for l in ls):
            ls.append(f"{name}: {value}")
    return "\n".join(ls) + sep + rest


_LOG = {"console", "log", "logger", "logging", "print", "println", "printf", "debug", "warn"}


def logged(code: str) -> bool:
    """기록만 남기는 자리인가: console.log("visit", req.headers["x-user-id"])"""
    i = max(code.find("eader"), code.find("ookie"), code.find("HTTP_"))
    d, j = 0, i
    while j > 0:                                             # 그 값을 인자로 받는 부르기를 바깥으로 찾아간다
        j -= 1
        d += (code[j] in ")]}") - (code[j] in "([{")
        if d < 0:
            d, k = 0, j
            while k and (code[k - 1].isalnum() or code[k - 1] in "._$"):
                k -= 1
            if _LOG.intersection(w for part in code[k:j].split(".") for w in _words(part)):
                return True
    return False
