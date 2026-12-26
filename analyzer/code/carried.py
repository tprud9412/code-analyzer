"""서버가 요청에 실어 둔 칸: 로그인한 사람 · 세션 · 앱 설정. 요청 물건을 따라오지만 보낸 값이 아니다

req.user · res.locals · request.session · c.MustGet("user") · Principal p · HttpSession s · me = Depends(get_current_user)

모르는 이름은 보낸 값으로 본다. 저장소의 다른 곳이 그 칸에 보낸 값을 그대로 담으면(req.session.dir = req.query.dir) 그것도 보낸 값이다.
"""
from __future__ import annotations

import re
from collections import defaultdict

from .keys import Keys, _depends, _held, kind, who_dep
from .reqread import family

# 틀이나 앞의 확인이 채우는 칸
_CELLS = {
    "js": frozenset("user session app server locals state auth account currentuser principal passport i18n log logger route socket connection db prisma platform env var admin member tenant services container".split()),
    "python": frozenset("user session state app auth site resolvermatch tenant ctx context registry db dbsession identity currentuser".split()),
    "java": frozenset("session userprincipal remoteuser principal servletcontext authtype".split()),
    "csharp": frozenset("user items session requestservices connection traceidentifier".split()),
    "php": frozenset(("user!", "session!")),
}
_CELLS["kotlin"] = _CELLS["java"]
_ASKING = frozenset("req request _req _request rq ctx context c httpcontext exchange httpservletrequest serverrequest".split())
_ANSWER = frozenset(("res", "response", "reply"))
# 요청 물건의 형. 이름은 request 지만 보낸 값을 담는 객체(CreateRequest request)를 가르려고 본다
_KINDS = frozenset(("", "any", "Request", "Req", "Ctx", "Context", "HttpContext", "HttpRequest", "HttpServletRequest", "ServerHttpRequest", "ServerWebExchange", "ServerRequest", "WebRequest", "NativeWebRequest",
                    "NextRequest", "NextApiRequest", "FastifyRequest", "IRequest", "ParameterizedContext", "WSGIRequest", "WebSocket", "HTTPConnection", "HttpServletResponse", "Response", "FastifyReply"))
_MORE = frozenset(("auth", "authed", "authenticated", "user", "session", "custom", "express", "extended", "app", "with", "typed", "koa", "hono"))
# 통째로 서버가 넣어 주는 인자의 형과 표시
_WHOLE = frozenset(("HttpSession", "WebSession", "Principal", "Authentication", "OAuth2User", "OidcUser", "Jwt", "JwtAuthenticationToken", "SecurityContext", "ClaimsPrincipal", "ServletContext", "PageContext", "ServletConfig"))
_MARKED = frozenset(("RequestAttribute", "SessionAttribute", "Session", "FromServices", "Inject", "Autowired", "SessionAttributes"))
_SENT = frozenset(("Body", "Query", "Param", "Headers", "UploadedFile", "UploadedFiles", "RequestBody", "RequestParam", "PathVariable", "RequestHeader", "CookieValue", "ModelAttribute", "FromBody", "FromQuery", "FromRoute",
                   "FromForm", "FromHeader"))
_ASKED_IN = frozenset(("req", "request", "headers", "body", "query", "params", "cookies", "ip"))                  # GraphQL 의 ctx 가 들고 다니는 요청
# 내용을 그대로 두고 읽거나 다듬는 호출. 앞의 것은 부르는 물건 자신이 내용이고(part.getInputStream().readAllBytes() · name.slice(1)), 뒤의 것은 넘긴 인자가 내용이다(decodeURIComponent(x) · new String(x))
_OF_ITSELF = frozenset("""trim strip lstrip rstrip trimStart trimEnd stripLeading stripTrailing toString toLowerCase toUpperCase lower upper title capitalize casefold normalize slice substring substr split rsplit splitlines
    concat padStart padEnd replace replaceAll replaceFirst removeprefix removesuffix charAt at first pop get getlist getFirst getOrDefault getOne json text form arrayBuffer buffer blob read readline readlines readLine readAllBytes
    readNBytes readObject readUTF getvalue getInputStream getReader getBytes getString getDecoder getUrlDecoder getMimeDecoder lines collect join encode decode append build finish end toByteArray getSubmittedFileName
    ToString Trim TrimStart TrimEnd ToLower ToUpper ToLowerInvariant ToUpperInvariant Substring Split Replace ReadToEnd ReadToEndAsync ReadLine ReadLineAsync OpenReadStream ToArray FirstOrDefault First
    next nextLine useDelimiter orElse unwrap String Bytes""".split())
_OF_ARG = frozenset("""String str valueOf ToString toString trim strip lower upper decodeURIComponent decodeURI unquote unquote_plus url2pathname b64decode urlsafe_b64decode standard_b64decode a2b_base64 decodebytes decodeBase64 atob from
    parse loads load safe_load fromJson readValue readTree deserialize Deserialize DeserializeObject json copyToString readAll ReadAll decode UrlDecode HtmlDecode UrlDecodeToBytes FromBase64String FromHexString GetString GetBytes format Format
    sprintf Sprintf vsprintf join concat append TrimSpace ToLower ToUpper TrimPrefix TrimSuffix DecodeString QueryUnescape PathUnescape toLowerCase toUpperCase unescape unescapeHtml4 smart_str force_str to_unicode StringBuilder StringBuffer
    StringReader StringBufferInputStream ByteArrayInputStream ObjectInputStream BufferedReader InputStreamReader BufferedInputStream DataInputStream StreamReader MemoryStream BytesIO StringIO TextIOWrapper Scanner Buffer Path resolve""".split())
# 이름은 같지만 글이 아니라 날짜 · 수 · 번호가 나오는 것
_TYPED = frozenset("date localdate localdatetime offsetdatetime zoneddatetime instant duration number int long guid uuid timespan datetime datetimeoffset moment dayjs decimal bigdecimal biginteger objectid".split())
_TOKENS = frozenset(("jwt", "jws", "jose", "jsonwebtoken"))
_COMPARED = re.compile(r"\s(==|!=|===|!==|<|>|<=|>=|is|is not|in|not in|instanceof)\s")
_PUTS = frozenset(("setAttribute", "putValue", "put", "push", "flash", "Set", "SetString", "set", "Locals"))
_WORD = re.compile(r"\w+")
# 가입하거나 고칠 때 사람이 적는 글. 번호 · 권한 · 표식은 서버가 만들고, title · message 는 화면 제목이나 알림이다
_WRITTEN = frozenset("name username loginname nick nickname displayname firstname lastname fullname realname email mail bio about aboutme intro introduction address company signature".split())
_KEYED = re.compile(r"""(?:getAttribute|getValue|GetString|get)\(\s*["'](\w{1,60})["']\s*[,)]|\[\s*["'](\w{1,60})["']\s*\]""")
_FIELD = re.compile(r"\.(?:get([A-Z]\w{0,60})\(\)|(\w{1,60}))")
# 이름을 대고 꺼내는 호출
_READS = frozenset(("getAttribute", "getValue", "GetString", "GetInt32", "MustGet"))


def only_ours(flow: str) -> str:
    """흐름 글이 서버가 가진 값만 가리키는가: 출처 미확인 session, current_user (루비는 이런 값이 인자로 오지 않는다)"""
    said = [p for p in flow.split(" / ") if p.startswith(("외부입력 ", "파라미터 ", "필드 ", "출처 미확인 "))]
    names = said[0][7:].split(", ") if len(said) == 1 and said[0].startswith("출처 미확인 ") else []
    return ", ".join(names) if names and all(n == "session" or n.startswith("current_") for n in names) else ""


def _quoteless(text: str) -> str:
    """따옴표 안의 글을 뺀 식"""
    out, q = [], ""
    for i, ch in enumerate(text):
        if q:
            if ch == q and text[i - 1] != "\\":
                q = ""
        elif ch in "\"'`":
            q = ch
        else:
            out.append(ch)
    return "".join(out)


def _flat(name: str) -> str:
    return name.rstrip("?").replace("_", "").lower()


class Carried:
    def __init__(self, g):
        self.g, self._kept, self._named, self._back = g, {}, {}, {}

    def told(self, fid: str, idx, pins, path: list, eid: str = "") -> str:
        """여기까지 온 값이 모두 서버가 채운 칸이면 그 이름 (req.user, session). 하나라도 보낸 값일 수 있으면 빈 글"""
        fn, e, at, out = self.g.funcs[fid], self.g.entries.get(eid or fid) or {}, dict(pins), []
        for i in sorted(idx):
            if not isinstance(i, int) or i >= len(fn.get("params") or ()):
                return ""
            slots = [s for s in (at.get(i) or "").split("|") if s]
            if self._whole(fn, i, e):
                cells = [(self._box(fn, i), s.rstrip("?!")) for s in slots or [""]]
                said = fn["params"][i].lstrip("$&*").split(":")[0].split("=")[0].strip()
            elif slots and all(self._cell(fn, i, s, e) for s in slots):
                cells = [("ctx", s.rstrip("!").replace("ctx", "")) if fn["lang"] == "go" else (_flat(s).rstrip("!"), "") for s in slots]
                p = fn["params"][i].lstrip("$&*")
                said = ", ".join(("" if p[:1] == "{" else p + ".") + s.rstrip("?!") for s in slots)
            else:
                return ""
            if any(self._is_sent(fn, c, sub, path) for c, sub in cells):
                return ""
            out.append(said)
        return ", ".join(out)

    # ------------------------------------------------------------------ 누가 채우는가
    def _whole(self, fn: dict, i: int, e: dict) -> bool:
        """이 인자를 통째로 서버가 넣어 주는가"""
        p, annos = fn["params"][i], [a.split(".")[-1] for a in ((fn.get("param_annos") or [])[i:i + 1] or [[]])[0]]
        t = str((fn.get("param_types") or {}).get(p) or "").strip()
        last = t.split("<")[0].split(".")[-1].strip("*&? ")
        fam = family(fn.get("lang") or "")
        if any(a in _SENT for a in annos):
            return False
        if fam == "python":
            deps = _depends(str((fn.get("param_defaults") or {}).get(p) or "")) + _depends(self._alias(fn, t) if t.isidentifier() else t)
            return bool(deps) and all(self._person(fn, d) for d in deps)
        if fam in ("java", "kotlin", "csharp") or annos:
            return last in _WHOLE or any(a in _MARKED for a in annos) or Keys._login_type(t if fam != "js" else "", " ".join(annos)) or any(
                kind(a.removeprefix("Get").removeprefix("Req").removeprefix("Current")) == "who" for a in annos)
        return e.get("framework") == "graphql" and fam == "js" and i == 0 and len(fn["params"]) > 1

    def _cell(self, fn: dict, i: int, slot: str, e: dict) -> bool:
        """요청 물건에서 꺼낸 이 칸을 서버가 채우는가"""
        p, fam, fw = fn["params"][i].lstrip("$&*"), family(fn.get("lang") or ""), e.get("framework") or ""
        if fam == "go":
            return slot[-1:] == "!"
        if fam == "js" and fw == "graphql":
            return i == 2 and _flat(slot) not in _ASKED_IN
        if fam == "js" and fw == "trpc" and slot == "ctx" or fw == "sveltekit" and slot == "locals":
            return True
        if e.get("method") in ("MCP", "TOOL", "EVENT", "BOT", "GRPC", "CLI", "MQ", "WS") or slot not in _CELLS.get(fam, ()) and _flat(slot) not in _CELLS.get(fam, ()) and not (fam in ("js", "python") and (
                _held(slot) or kind(slot) == "who")):
            return False
        annos = [a.split(".")[-1] for a in ((fn.get("param_annos") or [])[i:i + 1] or [[]])[0]]
        if annos:
            return any(a in ("Req", "Request", "Context", "Ctx", "Res", "Response") for a in annos)
        if p[:1] == "{":                                     # ({ user, query }, res) => … · 서버 액션의 ({ userId, dir }) 는 보낸 값이다
            return fam == "js" and i == 0 and (len(fn["params"]) > 1 and fw not in ("serverless", "firebase", "firebase-call", "message") or fw in ("koa", "elysia", "adonis"))
        name = p.split(":")[0].split("=")[0].strip()
        t = str((fn.get("param_types") or {}).get(fn["params"][i]) or "").split("<")[0].split(".")[-1].strip("*&? ")
        known = t in _KINDS or t.endswith(("Request", "Context", "Req", "Ctx")) and bool(_MORE & {w.lower() for w in re.findall(r"[A-Z]?[a-z]+", t)[:-1]})
        return known and (name.lower() in _ASKING or name.lower() in _ANSWER and fam == "js" and _flat(slot) in ("locals", "app", "req") or t not in ("", "any"))

    def _alias(self, fn: dict, name: str) -> str:
        """CurrentUser = Annotated[User, Depends(get_current_user)]"""
        if (repo := fn["repo"]) not in self._named:
            self._named[repo] = {v: a["text"] for f in self.g.funcs_in_repo(repo) if f["kind"] == "file" and f["lang"] == "python" for v, lst in (f.get("assigns") or {}).items() for a in lst[:1]
                                 if "Depends(" in a.get("text", "") or "Security(" in a.get("text", "")}
        return self._named[repo].get(name, name)

    def _person(self, fn: dict, dep: str) -> bool:
        """의존성이 돌려주는 것이 확인을 거친 사람인가. 보낸 값을 그대로 돌려주면(def get_user(x_user: str = Header()): return x_user) 아니다"""
        if not who_dep(dep):
            return False
        for f in (self.g.funcs[x] for x in self.g.by_name.get((fn["repo"], dep.split(".")[-1]), [])[:3]):
            for a in (f.get("assigns") or {}).get("<return>") or ():
                if (a.get("text") or "").strip() in (f.get("params") or ()) and not _depends(str((f.get("param_defaults") or {}).get((a.get("text") or "").strip()) or "")) or self._plain(f, a):
                    return False
        return True

    # ------------------------------------------------------------------ 그 칸에 보낸 값을 그대로 담아 두는가
    def _box(self, fn: dict, i: int) -> str:
        t = str((fn.get("param_types") or {}).get(fn["params"][i]) or "").split("<")[0].split(".")[-1]
        annos = ((fn.get("param_annos") or [])[i:i + 1] or [[]])[0]
        return "session" if t in ("HttpSession", "WebSession") or "Session" in annos or "SessionAttribute" in annos else "application" if t == "ServletContext" else "who"

    def _is_sent(self, fn: dict, cell: str, sub: str, path: list) -> bool:
        kept = self._keeps(fn["repo"]).get(cell)
        if not kept:
            return False
        if "" in kept or sub and sub in kept:
            return True
        if sub:
            return False
        seen: set = set()
        near = self._near(path)
        if kept & near:
            return True
        if near & _READS or _flat(cell) in {_flat(w) for w in near}:      # 무엇을 꺼내는지 그 줄에서 보인다
            return False
        for x in dict.fromkeys([fn["id"], *(st.get("fid") for st in path)]):
            if x in self.g.funcs:
                seen.update(_WORD.findall(self.g._fn_src(self.g.funcs[x]) or ""))
        return bool(kept & seen)

    def written(self, path: list) -> str:
        """서버가 채운 것 가운데 사람이 적은 글을 그대로 내보내는가: "Hello " + session.getAttribute("user") · user.bio. 그 이름"""
        for st in path:
            fn, todo, seen = self.g.funcs.get(st.get("fid")) or {}, [st.get("code") or ""], set()
            while todo and len(seen) < 60:
                text = todo.pop()
                keys = [a or b for a, b in _KEYED.findall(text)]
                bare = _quoteless(text.replace("${", "`${").replace("}", "}`") if "${" in text else text)
                for w in (*keys, *(a or b for a, b in _FIELD.findall(bare))):
                    if _flat(w) in _WRITTEN or w in keys and _flat(w) in ("user", "loginuser", "currentuser"):
                        return w
                for w in _WORD.findall(bare):
                    if w not in seen:
                        seen.add(w)
                        todo += [a.get("text") or "" for a in (fn.get("assigns") or {}).get(w) or () if not a.get("acc")]          # response["X-User"] = … 는 내보내는 글이 아니다
        return ""

    def _near(self, path: list) -> set:
        """지나온 줄들과, 그 줄에 나온 변수에 담긴 식의 낱말들. 한 함수가 세션에서 여러 값을 꺼낼 때 이 길의 것만 고른다"""
        out: set = set()
        for st in path:
            fn = self.g.funcs.get(st.get("fid"))
            todo = set(_WORD.findall(st.get("code") or ""))
            seen, puts = set(), (fn or {}).get("assigns") or {}
            while todo:
                w = todo.pop()
                seen.add(w)
                for a in puts.get(w) or puts.get("$" + w) or ():
                    todo.update(x for x in (*_WORD.findall(a.get("text") or ""), *([str(a["key"])] if a.get("key") else ())) if x not in seen)
            out |= seen
        return out

    def _keeps(self, repo: str) -> dict:
        """보낸 값을 그대로 담아 둔 칸 {칸: {이름, …}}. 통째로 담았으면 이름은 빈 글"""
        if repo in self._kept:
            return self._kept[repo]
        out: dict = defaultdict(set)
        for fn in self.g.funcs_in_repo(repo):
            fam = family(fn.get("lang") or "")
            if fam not in ("js", "python", "csharp"):
                continue
            for name, lst in (fn.get("assigns") or {}).items():
                root, _dot, rest = name.partition(".")
                if not rest or root.lower() not in _ASKING and root not in _ANSWER:
                    continue
                cell, _dot, sub = rest.partition(".")
                if _flat(cell) in _CELLS[fam] or _held(cell) or kind(cell) == "who":
                    for a in lst:
                        if self._plain(fn, a):
                            out[_flat(cell)].add(sub.split(".")[0] or a.get("key") or "")
        for c in self.g.calls_in_repo(repo):
            if c["name"] in _PUTS and len(c.get("args") or ()) == 2 and (c["args"][0].get("literal") or c["name"] in ("Set", "set")):
                recv, fn = (c.get("recv") or "").lower(), self.g.funcs.get(c["caller"])
                if fn is None:
                    continue
                who = (c.get("recv") or "").lstrip("$")
                kinds = str((fn.get("param_types") or {}).get(who) or (fn.get("local_types") or {}).get(who) or "").split("<")[0].split(".")[-1].strip("*&? ")
                cell = "session" if "session" in recv or kinds in ("HttpSession", "WebSession") else "application" if kinds == "ServletContext" else "ctx" if fn["lang"] == "go" and kinds in ("Context", "Ctx") else ""
                if not cell and family(fn["lang"]) == "js" and c["name"] == "set" and recv in ("c", "ctx"):          # Hono 의 c.set("user", x)
                    cell = c["args"][0].get("text", "").strip("\"'`").lower()
                    if cell and self._plain(fn, c["args"][1], line=c["line"]):
                        out[cell].add("")
                elif cell and self._plain(fn, c["args"][1], line=c["line"]):
                    out[cell].add(c["args"][0].get("text", "").strip("\"'`"))
        self._kept[repo] = out
        return out

    def _plain(self, fn: dict, a: dict | None, deep: int = 0, line=None, given: frozenset = frozenset(), seen: frozenset = frozenset()) -> bool:
        """이 식의 값이 보낸 값 그대로인가: req.query.dir · request.getParameter("dir"). 검사하거나 찾아 온 것(jwt.verify(…), users.find(req.body.id))은 아니다. given: 보낸 값으로 치는 인자들"""
        if a is None or id(a) in seen:                       # &User{Name: q}: 타입이 있는 묶음이라는 표시("")에는 식이 없다
            return False
        seen |= {id(a)}
        srcs, text, line = [str(s) for s in a.get("sources") or ()], a.get("text") or "", a.get("line") or line
        if not a.get("fields") and "?" not in text and "=>" not in text and "||" not in text and " or " not in text and " if " not in text and _COMPARED.search(_quoteless(text)):          # req.getParameter("d") != null
            return False
        if a.get("ok"):                                      # 정해 둔 글자나 목록 안에 드는지 확인한 값이다 (checks.py)
            return False
        for c in a.get("calls") or ():
            if not self._keeps_text(fn, c, a, srcs, line):
                return any(self._plain(fn, x, deep, line, given, seen) for x in (a.get("fields") or {}).values()) if a.get("fields") else False
        if srcs:
            return True
        for i in a.get("idents") or () if deep < 6 else ():
            root = i.split(".")[0]
            if root in given and "." not in i:
                return True
            if lst := (fn.get("assigns") or {}).get(i) or (fn.get("assigns") or {}).get(root):
                if any(self._plain(fn, x, deep + 1, line, given, seen) for x in lst if x is not a):
                    return True
            elif fn["id"] in self.g.entries and (pi := next((k for k, p in enumerate(fn.get("params") or ()) if p.lstrip("$&*") == root), None)) is not None and "." not in i:
                slot = ((a.get("at") or {}).get(i) or "").split("|")
                if not self._whole(fn, pi, self.g.entries[fn["id"]]) and not (slot != [""] and all(self._cell(fn, pi, s, self.g.entries[fn["id"]]) for s in slot)):
                    return root.lower() not in _ASKING
        return False

    def _keeps_text(self, fn: dict, c: dict, a: dict, srcs: list, line) -> bool:
        """이 호출을 지나도 내용이 그대로인가: 읽기 · 풀기 · 자르기 · 이어 붙이기. 찾아 오기(users.find(x)) · 수로 바꾸기 · 해시는 아니다"""
        name, recv, text = c["name"].split(".")[-1], c.get("recv") or "", c.get("text") or ""
        if any(name in s for s in srcs):                     # getParameter: 보낸 값을 꺼내는 호출 그 자체
            return True
        if dst := next((e["dst"] for e in self.g.fwd.get(fn["id"], ()) if e["type"] == "call" and e.get("line") == line and e["dst"] in self.g.funcs and self.g.funcs[e["dst"]]["name"].split(".")[-1] == name), None):
            return self._hands_back(dst)
        root = _WORD.findall(recv)[:1]
        if root and root[0].lower() in _TOKENS:              # 서명을 확인하지 않고 풀기만 하는 것
            return name == "decode" and ("verify" in text and "alse" in text or "," not in text or fn["lang"] != "python" and "{" in text)
        inside = recv and any(s.strip(".(") in recv for s in srcs)
        if name.startswith(("replace", "Replace")) and "[^" in text or root and root[0].lower() in _TYPED:
            return False
        if name in _OF_ARG or inside and name in _OF_ITSELF:
            return True
        given = text[text.rfind(name) + len(name):] if not recv else text[len(recv):]
        if name in _OF_ITSELF or name[:3] in ("get", "Get") and not c.get("idents"):          # r.readLine() · name.slice(1). 인자로 값을 넘기면(cache.get(name)) 그것으로 찾아 온 것이다
            return not any(s.strip(".(") in given for s in srcs) and not any(w in _WORD.findall(_quoteless(given)) for i in a.get("idents") or () if (w := i.split(".")[0]) and not w.startswith("()") and w != (root or [""])[0])
        return False

    def _hands_back(self, fid: str) -> bool:
        """받은 값을 읽거나 다듬기만 해서 돌려주는 저장소 함수인가"""
        if fid not in self._back:
            self._back[fid], f = False, self.g.funcs[fid]    # 자기를 다시 부르는 함수
            given = frozenset(str(p).lstrip("$&*").split(":")[0].split("=")[0].strip() for p in f.get("params") or ())
            self._back[fid] = any(self._plain(f, a, 0, None, given) for a in (f.get("assigns") or {}).get("<return>") or ())
        return self._back[fid]
