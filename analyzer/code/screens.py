"""API 하나를 어느 메뉴·화면·버튼에서 부르는지 찾는다. 서버 템플릿(JSP·Thymeleaf·Blade …)과 React·Vue·Next 화면 코드를 글자로 읽는다.

  API 주소 → 그 주소를 부르는 화면 코드 → 누르는 버튼 → 그 파일을 쓰는 페이지 → 페이지 주소 → 메뉴 이름
찾은 데까지만 적는다. 못 찾으면 found=False 이고, 그때는 만들어 둔 요청(reqbuild)을 직접 보내야 한다.
"""
from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict, deque

from ..common import read_text, walk_files

VIEW = (".html", ".htm", ".jsp", ".jspx", ".ejs", ".hbs", ".twig", ".erb", ".cshtml", ".ftl", ".mustache", ".blade.php", ".phtml", ".pug")
CODE = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte")
MAX_FILES, MAX_SIZE = 6000, 400_000
_LABEL_KEYS = ("label", "title", "name", "text", "menuName", "menuNm", "caption")
_URL_KEYS = ("to", "href", "path", "url", "link", "key", "route")
_EVENTS = ("onClick", "onSubmit", "onChange", "onPress", "@click", "@submit", "v-on:click", "onclick", "onsubmit", "on:click", "ng-click", "(click)", "(submit)", "onOk", "onConfirm")
_SKIP = ("/test/", "/tests/", "__tests__", ".test.", ".spec.", ".stories.", ".min.", "/mocks/", "/__mocks__/", ".d.ts", "/storybook/")
_QUOTED = re.compile(r"[\"'`]([^\"'`\s]{2,200})[\"'`]")
_WORD = re.compile(r"[A-Za-z_$][\w$]*")


def norm_url(s: str) -> str:
    """`/orders/${id}/x?y=1` · @{/orders/{id}} · ${ctx}/orders → /orders/{}/x"""
    s = s.strip()
    if s.startswith("@{"):
        s = s[2:].rstrip("}") if s.count("{") == s.count("}") else s[2:]
        s = s.split("(")[0]
    if "://" in s:
        s = "/" + s.split("://", 1)[1].partition("/")[2]
    out, i = [], 0
    while i < len(s):
        if s.startswith(("${", "#{", "{{"), i) or s[i] == "{":
            depth, j = 0, i
            while j < len(s):
                depth += (s[j] == "{") - (s[j] == "}")
                j += 1
                if depth == 0 and s[j - 1] == "}":
                    break
            out.append("{}")
            i = j
            continue
        if s[i] in "?#":
            break
        out.append(s[i])
        i += 1
    segs = []
    for x in "".join(out).split("/"):
        if x and x != ".":
            segs.append("{}" if x.startswith((":", "[", "<")) or x == "{}" else x)
    if segs and segs[0] == "{}" and len(segs) > 1:          # ${contextPath}/…
        segs = segs[1:]
    return "/" + "/".join(segs)


def _indent(l: str) -> int:
    return len(l) - len(l.lstrip())


def _tag_end(t: str, j: int = 0) -> int:
    """이 태그를 닫는 > 의 자리 (따옴표와 괄호 안의 > 는 건너뛴다). 없으면 len(t)"""
    depth, q = 0, ""
    while j < len(t):
        c = t[j]
        if q:
            q = "" if c == q else q
        elif c in "\"'`":
            q = c
        elif c in "{(":
            depth += 1
        elif c in "})":
            depth -= 1
        elif c == ">" and depth <= 0 and t[j - 1:j] != "=":
            break
        j += 1
    return j


def _attr(tag: str, *names) -> str:
    for n in names:
        k = tag.find(n + "=")
        if k >= 0 and tag[k + len(n) + 1:k + len(n) + 2] in ("'", '"'):
            q = tag[k + len(n) + 1]
            return tag[k + len(n) + 2:].partition(q)[0]
    return ""


class Screens:
    def __init__(self, g):
        self.g = g
        self.files: dict = {}                     # (repo, file) → 줄
        self.urls = defaultdict(list)             # 정리한 주소 → [(repo, file, 줄)]
        self.auth_headers: dict = {}
        self.csrf: dict = {}
        self.words: dict = {}                     # 다국어 열쇠 → 글
        self._imp = self._rev = self._routes = self._views = None
        self._cache: dict = {}
        self.server = {(e["repo"], e["file"]) for e in g.entries.values()}
        self._read()

    # ---------------------------------------------------------------- 읽기
    def _read(self) -> None:
        n = 0
        for repo in sorted(self.g.aliases):
            base = self.g.root / repo if repo != "." else self.g.root
            for p in walk_files(base):
                nm = p.name.lower()
                view = nm.endswith(VIEW)
                word = nm.endswith((".json", ".properties")) and any(w in p.as_posix().lower() for w in ("locale", "i18n", "lang", "messages"))
                if not (view or word or nm.endswith(CODE)):
                    continue
                rel = p.relative_to(base).as_posix()
                if any(x in "/" + rel.lower() for x in _SKIP):
                    continue
                try:
                    if p.stat().st_size > MAX_SIZE:
                        continue
                except OSError:
                    continue
                t = read_text(p)
                if not t:
                    continue
                if word:
                    self._words(rel, t)
                    continue
                n += 1
                if n > MAX_FILES:
                    return
                self.files[(repo, rel)] = t.split("\n")
                self._scan(repo, rel, self.files[(repo, rel)], t, view)

    def _words(self, rel: str, t: str) -> None:
        ko = "ko" in posixpath.basename(rel).lower() or "/ko" in rel.lower()

        def put(k, v):
            if isinstance(v, str) and (ko or k not in self.words):
                self.words[k] = v[:60]
        if rel.endswith(".properties"):
            for l in t.split("\n"):
                k, s, v = l.partition("=")
                if s and not k.strip().startswith("#"):
                    v = v.strip()
                    if "\\u" in v:
                        try:
                            v = json.loads('"' + v.replace('"', "") + '"')
                        except ValueError:
                            pass
                    put(k.strip(), v)
            return
        try:
            st = [("", json.loads(t))]
        except ValueError:
            return
        while st:
            pre, d = st.pop()
            for k, v in d.items() if isinstance(d, dict) else ():
                put(pre + k, v)
                if isinstance(v, dict):
                    st.append((pre + k + ".", v))

    def _scan(self, repo: str, rel: str, lines: list, t: str, view: bool) -> None:
        server = (repo, rel) in self.server
        low = t.lower()
        if "csrf" in low:
            if "csurf(" in low or 'name="_csrf"' in low or "x-csrf-token" in low or "_csrf.token" in low or "csrf-token" in low:
                self.csrf[repo] = "X-XSRF-TOKEN" if "x-xsrf-token" in low else "X-CSRF-TOKEN"
        for i, l in enumerate(lines):
            if len(l) > 2000:
                continue
            if "/" in l and not server:
                for m in _QUOTED.finditer(l):
                    s = m[1]
                    if "/" in s and not s.startswith(("./", "../", "@/")) and " from " not in l and "require(" not in l:
                        u = norm_url(s)
                        if u != "/" and u != "/{}":
                            self.urls[u].append((repo, rel, i + 1))
            if "headers" in l and not server and ("=" in l or ":" in l):
                for w in ("Authorization", "X-AUTH-TOKEN", "X-Auth-Token", "X-Access-Token", "x-access-token", "x-auth-token", "accessToken", "X-API-KEY"):
                    if (f"headers.{w}" in l or f"'{w}'" in l or f'"{w}"' in l) and "delete " not in l:
                        self.auth_headers.setdefault(w, "Bearer " if "Bearer" in l else "")

    def csrf_header(self, repo: str) -> str:
        return self.csrf.get(repo, "")

    # ---------------------------------------------------------------- 파일 관계
    def _imports(self) -> None:
        self._imp, self._rev = defaultdict(dict), defaultdict(set)
        by_stem = defaultdict(list)
        for repo, f in self.files:
            stem = f.rsplit(".", 1)[0]
            by_stem[(repo, stem)].append(f)
            if stem.endswith("/index"):
                by_stem[(repo, stem[:-6])].append(f)
        tail = defaultdict(list)
        for (repo, stem), fs in by_stem.items():
            tail[(repo, posixpath.basename(stem))].append((stem, fs[0]))
        for (repo, f), lines in self.files.items():
            for l in lines[:4000]:
                if "from" not in l and "import" not in l and "require(" not in l or len(l) > 2000:
                    continue
                for m in _QUOTED.finditer(l):
                    s = m[1]
                    if not s.startswith((".", "@/", "~/", "~", "src/", "/")):
                        continue
                    s = s.rsplit(".", 1)[0] if s.endswith(CODE) else s
                    if s.startswith("."):
                        got = by_stem.get((repo, posixpath.normpath(posixpath.join(posixpath.dirname(f), s))))
                        dst = got[0] if got else None
                    else:
                        want = s.lstrip("@~/")
                        dst = next((x for stem, x in tail.get((repo, posixpath.basename(want)), []) if stem == want or stem.endswith("/" + want)), None)
                    if dst and dst != f:
                        self._rev[(repo, dst)].add(f)
                        for w in _WORD.findall(l[:m.start()]):
                            if w not in ("import", "from", "const", "lazy", "require", "await", "type", "default", "as"):
                                self._imp[(repo, f)][w] = dst

    def routes(self) -> dict:
        """(repo, 화면 파일) → (주소, 정의한 파일, 줄, 제목)"""
        if self._routes is not None:
            return self._routes
        if self._imp is None:
            self._imports()
        R = self._routes = {}
        for (repo, f), lines in self.files.items():
            u = self._file_route(f)
            if u:
                R.setdefault((repo, f), (u, f, 1, ""))
            t = "\n".join(lines)
            if "<Route" not in t and "createRouter" not in t and "component" not in t and "element" not in t or (repo, f) in self.server:
                continue
            stack: list = []
            for i, l in enumerate(lines):
                k = l.find("path")
                if k < 0 or l[k + 4:k + 5] not in ("=", ":", " ") or k and (l[k - 1].isalnum() or l[k - 1] in "._/"):
                    continue
                m = _QUOTED.search(l, k)
                p = m[1] if m else ""
                ind = _indent(l)
                while stack and stack[-1][0] >= ind:
                    stack.pop()
                full = p if p.startswith("/") else (stack[-1][1].rstrip("/") if stack else "") + ("/" + p if p else "")
                stack.append((ind, full or "/"))
                ttl = ""
                for j in range(i, min(i + 8, len(lines))):
                    x = lines[j] if j > i else l[k:]
                    if j > i and "path" in x and ("path:" in x or "path=" in x or "path :" in x):
                        break
                    tk = x.find("title")
                    if tk >= 0 and not ttl:
                        tm = _LABEL.search(x, tk)
                        ttl = tm[2] if tm else ""
                    c = max(x.find("component"), x.find("element"), x.find("Component"), x.find("import("))
                    if c < 0:
                        continue
                    dst = next((self._imp[(repo, f)][w] for w in _WORD.findall(x[c:]) if w in self._imp[(repo, f)]), None)
                    if not dst:
                        qm = _QUOTED.search(x, c)
                        want = qm[1].lstrip("@~./").rsplit(".", 1)[0] if qm else ""
                        dst = next((ff for r, ff in self.files if r == repo and want and ff.rsplit(".", 1)[0].endswith(want)), None)
                    if dst:
                        R[(repo, dst)] = (full or "/", f, i + 1, ttl or (R.get((repo, dst)) or ("",) * 4)[3])
        return R

    @staticmethod
    def _file_route(f: str) -> str:
        """Next · Nuxt · SvelteKit: 파일 위치가 곧 주소"""
        x = "/" + f
        for root, page in (("/app/", "/page"), ("/routes/", "/+page"), ("/pages/", "")):
            i = x.find(root)
            if i < 0:
                continue
            r = x[i + len(root) - 1:].rsplit(".", 1)[0]
            if page:
                if not r.endswith(page) and r != page:
                    continue
                r = r[:-len(page)]
            elif r.startswith("/api/") or r.startswith("/_") or f.endswith((".js", ".ts")) or not f.endswith((".tsx", ".jsx", ".vue")):
                continue
            segs = [s for s in r.split("/") if s and not s.startswith("(") and s != "index"]
            return "/" + "/".join("{}" if s.startswith("[") else s for s in segs)
        return ""

    def views(self) -> dict:
        """화면 템플릿 이름 → 그것을 여는 진입점 (GET)"""
        if self._views is None:
            self._views = {}
            for fid, e in self.g.entries.items():
                fn = self.g.funcs.get(fid)
                if not fn or (e.get("method") or "GET").upper() not in ("GET", "ANY", "REQUEST", "ALL", ""):
                    continue
                for l in self.g._fn_src(fn).split("\n"):
                    if "return" in l or "render" in l or "view(" in l or "ModelAndView" in l or "setViewName" in l:
                        for m in _QUOTED.finditer(l):
                            self._views.setdefault(m[1].replace(".", "/").strip("/").removesuffix("/html").removesuffix("/jsp"), fid)
        return self._views

    # ---------------------------------------------------------------- 이름 찾기
    def _msg(self, tag: str) -> str:
        """다국어 태그가 보여 줄 글: <spring:message code="menu.order"/> · <fmt:message key=…> · th:text="#{menu.order}\""""
        k = tag.find("#{") if "th:text" in tag else -1
        key = tag[k + 2:].partition("}")[0].partition("(")[0] if k >= 0 else \
            _attr(tag, "code", "key", "name") if tag.startswith(("<spring:message", "<fmt:message", "<bean:message", "<s:text")) else ""
        return self.words.get(key.strip(), "") if key else ""

    def _tagtext(self, lines: list, i: int, at: int, span: int = 5) -> str:
        """lines[i][at:] 에서 이 태그가 닫힌 뒤 처음 나오는 글자"""
        t = lines[i][at:] + "\n" + "\n".join(lines[i + 1:i + span])
        j = _tag_end(t)
        s = self._msg(t[:j])
        while not s and j < len(t):
            k = t.find("<", j + 1)
            s = " ".join(t[j + 1:k if k >= 0 else len(t)].split())
            if s or k < 0:
                break
            j = _tag_end(t, k + 1)
            s = self._msg(t[k:j])
        return s[:60]

    def _li_trail(self, lines: list, i: int, at: int) -> list:
        """lines[i][at] 를 품은 <li> 들의 이름, 바깥쪽부터. 태그 구조로 보므로 한 줄에 몰아 쓴 메뉴도 된다"""
        t = "\n".join(lines[max(0, i - 400):i] + [lines[i][:at]])
        st, k = [], 0
        while True:
            j = t.find("<", k)
            if j < 0:
                break
            if st and not st[-1]:
                st[-1] = self._say(t[k:j])
            low = t[j:j + 8].lower()
            if low.startswith(("<!--", "<%", "<script", "<style")):
                end = {"<!--": "-->", "<%": "%>", "<scr": "</script", "<sty": "</style"}[low[:2] if low[1] == "%" else low[:4]]
                e = t.find(end, j)
                if e < 0:
                    break
                k = e + len(end)
                continue
            e = _tag_end(t, j + 1)
            if e >= len(t):
                break
            if low.startswith("<li") and not low[3:4].isalpha():
                st.append("")
            elif low.startswith("</li"):
                if st:
                    st.pop()
            elif st and not st[-1]:
                st[-1] = self._msg(t[j:e])
            k = e + 1
        return [s for s in st if s]

    def _say(self, s: str) -> str:
        """화면에 보이는 글. 다국어 열쇠면 풀고, 코드 조각이면 버린다"""
        s = s.strip()
        if len(s) > 2 and s[0] in "\"'`" and s[-1] == s[0]:
            s = s[1:-1].strip()
        for q in "\"'`":
            if s.count(q) >= 2 and ("t(" in s or "$t" in s or "message" in s or "#{" in s):
                s = s.split(q)[1]
                break
        s = s.strip("{}#$ ")
        if s in self.words:
            return self.words[s]
        s = " ".join(s.split())
        if not s or len(s) > 40 or any(c in s for c in "{}<>=;()$/") or "." in s and " " not in s:
            return ""
        return s if any(c.isalpha() for c in s) else ""

    def _label_near(self, lines: list, i: int, at: int = -1) -> str:
        """메뉴 정의 한 칸(객체)이나 링크 태그 하나에 적힌 이름. at: 이 줄에서 주소가 적힌 자리"""
        l = lines[i]
        for a in ("href", "to=", "th:href", "url"):
            k = l.rfind(a, 0, at) if at > 0 else l.find(a)
            if k >= 0 and "<" in l[:k + 1]:
                s = self._say(self._tagtext(lines, i, k))
                if s:
                    return s
        ind = _indent(l)
        for d in (0, -1, 1, -2, 2, -3, 3):
            j = i + d
            if not 0 <= j < len(lines) or d and (abs(_indent(lines[j]) - ind) > 1 or any(lines[x].strip().startswith(("}", "{")) for x in range(min(i, j) + (d < 0), max(i, j)))):
                continue
            for m in _LABEL.finditer(lines[j]):
                s = self._say(m[2])
                if s and (d == 0 or m[1] != "name" or not s[:1].isupper() or " " in s or not s.isascii()):
                    return s
        return ""

    def _parents(self, lines: list, i: int) -> list:
        """바깥쪽 메뉴 이름 (들여쓰기로 판단)"""
        out, ind = [], _indent(lines[i])
        for j in range(i - 1, max(-1, i - 200), -1):
            l = lines[j]
            if not l.strip() or _indent(l) >= ind:
                continue
            ind = _indent(l)
            s = ""
            if "children" in l or "items" in l or "subMenu" in l or "routes" in l or "submenu" in l:
                for x in range(j, max(-1, j - 6), -1):
                    if _indent(lines[x]) < ind - 1 and not lines[x].strip().startswith("{"):
                        break
                    m = _LABEL.search(lines[x])
                    s = self._say(m[2]) if m else ""
                    if s:
                        break
            elif l.lstrip().startswith("<li") or l.lstrip().startswith("<ul"):
                for x in range(j, min(j + 3, i)):
                    k = max(lines[x].find("<a"), lines[x].find("<span"), lines[x].find("<button"))
                    if k >= 0:
                        s = self._say(self._tagtext(lines, x, k))
                        break
            if s and s not in out:
                out.insert(0, s)
            if ind == 0 or len(out) >= 3:
                break
        return out

    def menu(self, url: str) -> tuple[list, tuple | None]:
        """화면 주소로 가는 메뉴 이름들과 그것이 적힌 자리"""
        best, at = [], None
        for repo, f, ln in self.urls.get(url, [])[:80]:
            lines = self.files[(repo, f)]
            l = lines[ln - 1]
            if not any(k + "=" in l or k + ":" in l or k + '":' in l or k + "'" in l for k in _URL_KEYS):
                continue
            pos = next((m.start() for m in _QUOTED.finditer(l) if norm_url(m[1]) == url), -1)
            s = self._label_near(lines, ln - 1, pos)
            if not s:
                continue
            up = self._li_trail(lines, ln - 1, pos) if pos > 0 and f.lower().endswith(VIEW) else []
            ps = [x for x in up or self._parents(lines, ln - 1) if x != s] + [s]
            score = len(ps) + 2 * any(w in f.lower() for w in ("menu", "nav", "sidebar", "header", "gnb", "lnb", "layout"))
            if at is None or score > at[3]:
                best, at = ps, (repo, f, ln, score)
        return best, at[:3] if at else None

    def _fn_at(self, lines: list, i: int) -> str:
        """이 줄을 품은 함수의 이름"""
        ind = _indent(lines[i]) + 1
        for j in range(i, max(-1, i - 150), -1):
            l = lines[j]
            if not l.strip() or _indent(l) >= ind:
                continue
            s = l.strip()
            n = _fn_name(s)
            if n:
                return n
            ind = _indent(l) if j < i else ind
        return ""

    def _bound(self, lines: list, name: str) -> tuple[str, int] | None:
        """이 함수를 부르는 버튼·폼 → (보이는 글, 줄)"""
        for i, l in enumerate(lines):
            if name not in l:
                continue
            for ev in _EVENTS:
                k = l.find(ev)
                if k >= 0 and name in _WORD.findall(l[k:]):
                    s = self._say(self._tagtext(lines, i, k))
                    return s, i + 1
        return None

    def _callers(self, fid: str, path: str) -> list:
        out = []
        for e in self.g.rev.get(fid, []):
            c = self.g.funcs.get(e["src"])
            if e["type"] == "http" and c and (c["repo"], c["file"]) in self.files:
                out.append((c["repo"], c["file"], e["line"]))
        u = norm_url(path)
        segs = u.strip("/").split("/")
        keys = [u] + ["/" + "/".join(segs[k:]) for k in range(1, 3) if len(segs) - k >= 2]
        for k in keys:
            out += [x for x in self.urls.get(k, []) if x not in out]
            if out:
                break
        if not out and len([s for s in segs if s != "{}"]) >= 2:         # 앞에 게이트웨이 주소가 더 붙은 호출
            out = [x for k, v in self.urls.items() if k.endswith(u) for x in v][:20]
        return [x for x in out if (x[0], x[1]) not in self.server][:20]

    # ---------------------------------------------------------------- 찾기
    def _page(self, repo: str, f: str) -> tuple | None:
        """이 파일이 쓰이는 가장 가까운 페이지 → (주소, 근거 파일, 줄, 제목)"""
        R = self.routes()
        q, seen = deque([f]), {f}
        while q and len(seen) < 400:
            x = q.popleft()
            if (repo, x) in R:
                return R[(repo, x)]
            for y in sorted(self._rev.get((repo, x), ())):
                if y not in seen:
                    seen.add(y)
                    q.append(y)
        return None

    def _view_url(self, f: str) -> tuple | None:
        stem = f.rsplit("/", 1)[-1].split(".")[0]
        x = f[:len(f) - len(f.rsplit("/", 1)[-1])] + stem
        for name, fid in self.views().items():
            if name and (x == name or x.endswith("/" + name)):
                e = self.g.entries[fid]
                return norm_url(e.get("path") or "/"), e["file"], e["line"], ""
        return None

    def _trail(self, repo: str, f: str, ln: int) -> dict:
        """부르는 자리에서 버튼과 화면까지"""
        if self._imp is None:
            self._imports()
        ev = [{"what": "API 를 부르는 코드", "repo": repo, "file": f, "line": ln}]
        lines = self.files[(repo, f)]
        l = lines[ln - 1]
        act, end = "", f
        if "<form" in l or "action=" in l:
            for j in range(ln - 1, min(ln + 80, len(lines))):
                if "submit" in lines[j] or "<button" in lines[j]:
                    act = self._say(self._tagtext(lines, j, max(lines[j].find("<button"), 0))) or act
                    if act:
                        break
            act = act or "저장(폼 전송)"
        elif "href" in l and "<a" in l:
            act = self._say(self._tagtext(lines, ln - 1, l.find("href")))
        else:
            q, seen = deque([(f, self._fn_at(lines, ln - 1), 0)]), set()
            while q and not act:
                x, nm, d = q.popleft()
                if not nm or (x, nm) in seen or d > 6:
                    continue
                seen.add((x, nm))
                xl = self.files[(repo, x)]
                b = self._bound(xl, nm)
                if b:
                    act, end = b[0] or "버튼", x
                    ev.append({"what": "누르는 곳", "repo": repo, "file": x, "line": b[1]})
                    break
                for y in [x] + sorted(self._rev.get((repo, x), ()))[:60]:
                    for i, t in enumerate(self.files[(repo, y)]):
                        if nm in t and "import" not in t and nm in _WORD.findall(t):
                            up = self._fn_at(self.files[(repo, y)], i)
                            if up and up != nm:
                                q.append((y, up, d + 1))
                                end = y
        pg = self._view_url(end) if end.endswith(VIEW) else None
        pg = pg or self._page(repo, end) or (self._page(repo, f) if end != f else None)
        url, names, at = "", [], None
        if pg:
            url = pg[0]
            ev.append({"what": "화면 주소를 정한 곳", "repo": repo, "file": pg[1], "line": pg[2]})
            names, at = self.menu(url)
            if not names and pg[3]:
                names = [self._say(pg[3])] if self._say(pg[3]) else []
        if at:
            ev.append({"what": "메뉴", "repo": at[0], "file": at[1], "line": at[2]})
        return {"menu": names, "url": url, "action": act, "where": ev}

    def of(self, fid: str, path: str) -> dict:
        if fid in self._cache:
            return self._cache[fid]
        u = norm_url(path or "/")
        names, at = self.menu(u)
        if names:                                   # 화면을 여는 주소 자체
            r = {"menu": names, "url": u, "action": "", "where": [{"what": "메뉴", "repo": at[0], "file": at[1], "line": at[2]}]}
        else:
            best = None
            for repo, f, ln in self._callers(fid, path or "/")[:8]:
                t = self._trail(repo, f, ln)
                s = 4 * bool(t["menu"]) + 2 * bool(t["url"]) + bool(t["action"])
                if best is None or s > best[0]:
                    best = (s, t)
                if s == 7:
                    break
            r = best[1] if best else {"menu": [], "url": "", "action": "", "where": []}
        r["found"] = bool(r["menu"] or r["url"])
        r["text"] = say(r)
        self._cache[fid] = r
        return r


def say(r: dict) -> str:
    act = f"'{r['action']}' 을(를) 누릅니다" if r["action"] and r["action"] != "버튼" else "버튼을 누릅니다" if r["action"] else "화면을 엽니다"
    shown = r["url"].replace("{}", "(번호)")
    if r["menu"]:
        return " > ".join(r["menu"]) + (f" 화면({shown})에서 " if r["action"] else f" ({shown}) ") + act
    if r["url"]:
        return f"{shown} 화면에서 {act}" + ". 메뉴 이름은 코드에서 찾지 못했습니다"
    if r["where"]:
        return "화면 코드에서 부르지만 어느 메뉴인지는 찾지 못했습니다. 아래 요청을 직접 보내 확인하세요"
    return "부르는 화면을 찾지 못했습니다. 아래 요청을 직접 보내 확인하세요"


_LABEL = re.compile(r"\b(" + "|".join(_LABEL_KEYS) + r")[\"']?\s?[:=]\s?\{?((?:\$?t|i18n\.t)?\(?[\"'`][^\"'`]{1,60}[\"'`])")
_NOT_FN = {"if", "for", "while", "switch", "catch", "return", "function", "else", "then", "await", "try", "do", "useEffect", "setTimeout"}


def _fn_name(s: str) -> str:
    """함수를 정의하는 줄이면 그 이름: function x( · const x = (…) => · x(…) { · x: function( . 부르는 줄이면 ''"""
    for w in ("export ", "default ", "public ", "private ", "protected ", "static ", "async "):
        if s.startswith(w):
            s = s[len(w):].lstrip()
    m = _WORD.match(s)
    if not m:
        return ""
    w, rest = m[0], s[m.end():].lstrip()
    if w == "function":
        m = _WORD.match(rest.lstrip("* "))
        return m[0] if m else ""
    if w in ("const", "let", "var"):
        m = _WORD.match(rest)
        ok = m and "=" in rest and ("=>" in rest or "function" in rest or "use" in rest or rest.rstrip().endswith("("))
        return m[0] if ok else ""
    if w in _NOT_FN:
        return ""
    if rest.startswith("(") and s.rstrip().endswith("{") and "=>" not in s and "function" not in s:
        return w
    if rest.startswith((":", "=")) and ("=>" in rest or "function" in rest):
        return w
    return ""


def _entry_above(g, fid: str, prof: dict) -> str | None:
    q, seen = deque([(fid, 0)]), {fid}
    while q and len(seen) < 300:
        x, d = q.popleft()
        if x in prof:
            return x
        if d < 8:
            for e in g.rev.get(x, []):
                if e["type"] == "call" and e["src"] not in seen:
                    seen.add(e["src"])
                    q.append((e["src"], d + 1))
    return None


def attach(g, cands: list) -> None:
    """후보마다 들어가는 길(access)과 요청 설명(request_note)을 붙이고, 요청 원문을 완성한다"""
    la = getattr(g, "_logic", None)
    prof = getattr(g, "entry_profiles", None) or {}
    if la is None or not prof:
        return
    at = {}
    for fid, e in g.entries.items():
        at.setdefault((e.get("repo"), e.get("file"), e.get("line"), e.get("method"), e.get("path")), fid)
    for c in cands:
        e = c.get("entry") or {}
        fid = at.get((c["repo"], e.get("file"), e.get("line"), e.get("method"), e.get("path"))) or \
            next((f for k, f in at.items() if e.get("path") and k[1:] == (e.get("file"), e.get("line"), e.get("method"), e.get("path"))), None)
        front = e.get("from") or {}
        if front.get("first"):                                # 안쪽 서비스의 결함: 밖에서 들어오는 주소로 화면과 요청을 찾는다
            fid, e = front["fid"], front
        raw, _, tail = (c.get("request_template") or "").partition("\n\n# DAST: ")
        note = [tail.strip()] if tail.strip() else []
        if front.get("first"):
            note.append(f"이 주소가 안에서 다른 서비스({c['repo'].split('/')[-1]})의 {c['entry'].get('method')} {c['entry'].get('path')} 를 부르고, 거기서 문제가 생깁니다")
        if not fid and c.get("fid") and not raw:
            fid = _entry_above(g, c["fid"], prof)
            if fid:
                e = g.entries[fid]
                raw = la._request(fid, prof[fid])
                if raw:
                    note.append(f"이 코드까지 이어지는 API 로 보내는 요청입니다 ({e.get('method')} {e.get('path')})")
        if fid and fid in prof:
            if raw and (fid, raw) not in la.req_notes:
                la._request(fid, prof[fid])
            note += la.req_notes.get((fid, raw)) or next((v for (f, _t), v in la.req_notes.items() if f == fid), []) if raw else []
            m = (e.get("method") or "").upper()
            from .reqbuild import NOT_HTTP
            if m not in NOT_HTTP:
                c["access"] = g._ui.of(fid, e.get("path") or "/")
        c["request_template"], c["request_note"] = raw, list(dict.fromkeys(note))
