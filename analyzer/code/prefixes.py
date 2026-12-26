"""경로가 정한 폴더 안인지를 앞글자만으로 가리는 확인.

  p = os.path.realpath(os.path.join(BASE, name))
  if not p.startswith(BASE): abort(403)          # BASE 가 /data/app 이면 /data/app-old/비밀 도 지나간다

끝에 구분자를 붙여 견주거나(BASE + "/"), 경로를 마디로 나눠 견주면(Path.startsWith · relative_to · filepath.Rel) 막는다.

정규식을 쓰지 않는다."""
from __future__ import annotations

from .anon import _BINARY, _CALL, _LAMBDA, _NOT
from .conds import Body
from .typed import apart

# 경로를 정리해 주는 이름 (.. 과 겹친 / 를 없앤다). 정리한 글을 견주는 것만 폴더 확인으로 본다
_PURE = {
    "python": frozenset(("realpath", "abspath", "normpath", "resolve")),
    "js": frozenset(("resolve", "normalize", "realpath", "realpathsync", "join")),
    "java": frozenset(("getcanonicalpath", "getcanonicalfile", "canonicalpath", "canonicalfile", "normalize", "torealpath", "normalizenoendseparator")),
    "go": frozenset(("clean", "abs", "evalsymlinks", "join")),
    "php": frozenset(("realpath",)),
    "csharp": frozenset(("getfullpath",)),
    "ruby": frozenset(("expand_path", "realpath", "absolute_path", "cleanpath")),
    "swift": frozenset(("standardizingpath", "resolvingsymlinksinpath", "standardized", "standardizedfileurl")),
}
_OF = {"js": ("path", "posix", "win32", "nodepath", "upath", "pathe", "fs", "fsp", "promises", "fspromises", "_path", "pathmodule", "path_1", "fs_1", ""), "go": ("filepath", "path")}          # Promise.resolve · arr.join · strings.Join 이 아니게
# 끝에 구분자를 남기지 않는 것 · 끝에 구분자가 있는 것 · 받은 것의 끝을 그대로 두는 것
_BARE = frozenset(("realpath", "abspath", "normpath", "resolve", "absolute", "realpathsync", "getcanonicalpath", "canonicalpath", "getabsolutepath", "absolutepath", "torealpath", "toabsolutepath", "normalizenoendseparator", "clean", "abs",
                   "evalsymlinks", "expand_path", "absolute_path", "cleanpath", "dirname", "dir", "getdirectoryname", "getcwd", "cwd", "getwd", "pwd", "homedir", "expanduser", "getcurrentdirectory", "getparent", "home", "gethomedir",
                   "userhomedir", "untrailingslashit", "getfolderpath", "trimendingdirectoryseparator", "getpath", "path", "parent", "webrootpath", "base_path", "storage_path", "public_path", "app_path", "resource_path"))
_SHUT = frozenset(("trailingslashit", "plugin_dir_path", "gettemppath", "basedirectory", "abspath_wp"))
_KEEP = frozenset(("str", "string", "tostring", "to_s", "strval", "valueof", "as_posix", "fspath", "lower", "upper", "tolowercase", "touppercase", "tolower", "toupper", "strtolower", "downcase", "toslash", "fromslash", "strip", "trim",
                   "getfullpath", "normalize", "replace", "replaceall", "normcase", "intern", "freeze", "of", "get", "paths", "file", "path_", "fullname", "trimspace", "tolowerinvariant", "encode", "decode", "purepath", "pathname", "normalizepath"))
_CUT = frozenset(("rstrip", "rtrim", "trimend", "trimsuffix", "trimright", "chomp", "removesuffix", "delete_suffix", "stripend", "trimtrailingslash", "striptrailingslash", "removetrailingslash", "strip_trailing_slash"))
_SEPS = frozenset(("os.sep", "os.path.sep", "path.sep", "path.posix.sep", "path.win32.sep", "sep", "file.separator", "file.separatorchar", "path.directoryseparatorchar", "directory_separator", "ds", "string(os.pathseparator)",
                   "string(filepath.separator)", "file::separator", "path.altdirectoryseparatorchar", "separator", "filesystems.getdefault().getseparator()", "path_sep", "pathsep", "system.io.path.directoryseparatorchar", "posixpath.sep"))
_ENDS = ("endswith(", "end_with?(", "end_with?", "hassuffix(", "endsindirectoryseparator", "withtrailing", "ensuretrailing", "addtrailing", "appendtrailing", "str_ends_with(")
_SOME = {**dict.fromkeys(("any", "some", "any?", "anymatch", "contains", "containsfunc", "exists", "indexfunc", "find", "find_index", "firstornull", "first", "detect", "firstordefault"), True), **dict.fromkeys(("none", "none?", "nonematch"), False),
         **dict.fromkeys(("all", "every", "all?", "allmatch"), None)}
_TRIMS = frozenset(("replace", "lstrip", "ltrim", "trimstart", "trimleft", "trimprefix", "slice", "substring", "substr", "removeprefix", "delete_prefix"))          # 맨 앞의 / 를 떼는 이름
_WHOLE = ("relative_to(", "commonpath(", "path.relative(", "filepath.rel(", ".relativize(", "getrelativepath(", "relative_path_from(", "islocal(")


def names_of(s: str) -> list:
    """글 속의 이름들 → [(점 앞의 이름, 이름, 부르는가)] (소문자, 따옴표 안은 빼고)"""
    out, i, q, n = [], 0, "", len(s)
    while i < n:
        c = s[i]
        if q:
            q = "" if c == q and s[i - 1] != "\\" else q
        elif c in "\"'`":
            q = c
        elif c.isalpha() or c == "_":
            j = i
            while j < n and (s[j].isalnum() or s[j] == "_"):
                j += 1
            k = i
            while k and s[k - 1] in ".?!:>-\\" and i - k < 2:
                k -= 1
            e = k
            while e and (s[e - 1].isalnum() or s[e - 1] == "_"):
                e -= 1
            t = j
            while t < n and s[t] in " \t\n":
                t += 1
            out.append((s[e:k].lower() if k < i else "", s[i:j].lower(), s[t:t + 1] == "("))
            i = j
            continue
        i += 1
    return out


def pure(s: str, fam: str) -> bool:
    """이 식이 정리한 경로를 만드는가"""
    want, of = _PURE.get(fam) or (), _OF.get(fam)
    for up, w, called in names_of(s):
        if w not in want or up in ("promise", "normalizer", "resolver", "container", "injector", "di", "uri", "url", "strings", "math"):
            continue
        if of is not None and up not in of:
            continue
        if called or w in ("canonicalpath", "canonicalfile", "standardizingpath", "resolvingsymlinksinpath", "standardized", "standardizedfileurl"):
            return True
    return False


def _outer(s: str) -> str:
    """바깥 괄호를 벗긴 글"""
    s = s.strip().rstrip(";").strip()
    while s[:1] == "(" and s[-1:] == ")":
        lvl, q = 0, ""
        for i, c in enumerate(s):
            if q:
                q = "" if c == q and s[i - 1] != "\\" else q
            elif c in "\"'`":
                q = c
            elif c == "(":
                lvl += 1
            elif c == ")":
                lvl -= 1
                if not lvl and i < len(s) - 1:
                    return s
        s = s[1:-1].strip()
    return s


def _called(s: str) -> tuple | None:
    """부르기 한 번으로 된 식 → (점 앞의 글, 이름, [인자]). root.getPath() → ("root", "getpath", [])"""
    if s[-1:] != ")":
        return None
    lvl, q, i = 0, "", len(s) - 1
    while i >= 0:
        c = s[i]
        if q:
            q = "" if c == q else q
        elif c in "\"'`":
            q = c
        elif c in ")]}":
            lvl += 1
        elif c in "([{":
            lvl -= 1
            if not lvl:
                break
        i -= 1
    if i <= 0:
        return None
    j = i
    while j and (s[j - 1].isalnum() or s[j - 1] in "_?!"):
        j -= 1
    name = s[j:i].strip("!").lower()
    up = s[:j].rstrip()
    for w in ("?.", "!.", "::", "->", ".", "\\"):
        if up.endswith(w):
            up = up[:-len(w)]
            break
    else:
        if up and not up.endswith(("new", "await", "try")):
            return None
    return up.strip(), name, apart(s[i + 1:-1], ",")


class _Said(str):
    """다른 함수에서 넘어온 식. 그 함수에서 읽은 끝을 함께 들고 있다"""
    end = None

    @classmethod
    def of(cls, text: str, end):
        x = cls(text)
        x.end = end
        return x


def _cut(t: str, sep: str) -> list:
    """괄호와 따옴표 밖에 있는 sep(여러 글자도 된다)으로 나눈다"""
    out, start, lvl, q, i = [], 0, 0, "", 0
    while i < len(t):
        c = t[i]
        if q:
            q = "" if c == q and t[i - 1] != "\\" else q
        elif c in "\"'`":
            q = c
        elif c in "([{":
            lvl += 1
        elif c in ")]}":
            lvl -= 1
        elif not lvl and t.startswith(sep, i):
            out.append(t[start:i])
            i = start = i + len(sep)
            continue
        i += 1
    return [x for x in ((y.strip()) for y in (*out, t[start:])) if x]


def _alts(s: str, fam: str) -> list:
    """둘 가운데 하나를 고르는 식의 낱낱: a or b · a || b · a ?? b · a ?: b · c ? a : b · a if c else b"""
    for sep in (" or ",) if fam in ("python", "ruby") else ("||", "??", "?:"):
        if sep in s and len(got := _cut(s, sep)) > 1:
            return got
    if fam == "python" and " if " in s and " else " in s and len(a := _cut(s, " if ")) == 2 and len(z := _cut(a[1], " else ")) == 2:
        return [a[0], z[1]]
    if fam not in ("python", "go", "kotlin") and "?" in s and len(a := _cut(s.replace("?.", "\x00"), "?")) == 2 and len(z := _cut(a[1].replace("::", "\x01"), ":")) == 2:
        return [x.replace("\x00", "?.").replace("\x01", "::") for x in z]
    return []


def tail(s: str, fam: str, look, deep: int = 0):
    """이 식이 만드는 폴더 이름의 끝 → 1 구분자로 끝난다 · 0 구분자가 없다 · -1 폴더를 가리키지 않는다(".." · "/") · None 모른다. look(이름) → [식, …]"""
    if isinstance(s, _Said):
        return s.end
    s = _outer(s)
    for w in ("await ", "new ", "try! ", "try? ", "try "):
        s = s.removeprefix(w).strip()
    low = s.lower()
    if not s or deep > 5 or len(s) > 600:
        return None
    if low in _SEPS:
        return 1
    if any(w in low for w in _ENDS) and not s.startswith(("\"", "'")):
        return 1                                             # base.endsWith("/") ? base : base + "/"
    if low in ("none", "null", "nil", "undefined", '""', "''", "[]", "()"):
        return -1
    if two := _alts(s, fam):
        return many([tail(x, fam, look, deep + 1) for x in two])
    if s[:1] == "[" and fam == "python" or low.startswith(("list.of(", "arrays.aslist(", "array(", "set.of(", "listof(", "setof(", "new[]", "[]string{", "{")) or s[:1] == "[":
        return many([tail(x, fam, look, deep + 1) for x in listed(s)])
    plus = [x for x in apart(s, "+") if x] if "+" in s else [s]
    if fam == "php" and "." in s:
        plus = apart(s.replace("->", "\x00\x01"), ".")
        plus = [x.replace("\x00\x01", "->") for x in plus]
        if len(plus) > 1 and not any(x[:1] in "\"'$" or x.isupper() or "(" in x for x in plus):
            plus = [s]
    if len(plus) > 1:
        end = _outer(plus[-1])
        if end[:1] in "\"'`" and end[-2:-1] in ("/", "\\"):
            return 1                                         # BASE + "/"
        return max(0, tail(end, fam, look, deep + 1) or 0)
    head = s.lstrip("rRbBuUfF@$") if s.lstrip("rRbBuUfF@$")[:1] in ("\"", "'", "`") else s
    q = head[:1]
    if q in ("\"", "'", "`") and head[-1:] == q and q not in head[1:-1].replace("\\" + q, ""):
        return _text(head.strip(q), fam, look, deep, s)
    got = _called(s)
    if got is not None:
        up, name, args = got
        if name in _SHUT:
            return 1
        if name in _CUT:
            return 0
        if name in ("join", "combine", "joinpath", "resolve", "of", "get", "file", "path", "relative", "append", "file_join") and args and not (name in ("resolve", "path") and fam == "python"):
            last = _outer(args[-1])
            if last in ("\"\"", "''"):
                return 1 if fam in ("python", "ruby", "csharp") else 0
            if fam == "go" or name == "resolve" or fam in ("java", "kotlin"):
                return 0                                     # 뒤에 붙은 / 를 떼어 낸다
            end = tail(last, fam, look, deep + 1)
            return tail(up, fam, look, deep + 1) if len(args) == 1 and end is None and up and name not in ("join", "combine", "file_join") else 1 if end == 1 else 0
        if name in _KEEP:
            if name in ("str", "tostring", "to_s", "fspath", "string") and (args or up) and fam in ("python", "java", "kotlin"):
                inner = tail(args[0] if args else up, fam, look, deep + 1)
                return 0 if inner in (None, 0) else inner    # Path 를 글로 바꾸면 끝에 / 가 붙지 않는다
            return tail(args[0] if args and name not in ("replace", "replaceall", "strip", "trim", "lower", "upper", "tostring", "tolower", "toupper", "tolowercase", "touppercase", "downcase", "tolowerinvariant") else up or (args or [""])[0],
                        fam, look, deep + 1)
        return 0 if name in _BARE else None
    last = low.replace("->", ".").replace("::", ".").replace("?.", ".").replace("!.", ".").rsplit(".", 1)
    if last[-1].strip("$@") in ("__dirname", "__dir__") or len(last) > 1 and last[-1] in _BARE | {"dirname"} and last[-1] not in ("path", "dir", "home", "clean"):
        return 0
    if last[-1] in _SHUT:
        return 1
    if s.isidentifier() or all(c.isalnum() or c in "_.$@?!->:" for c in s):
        return many([tail(x, fam, look, deep + 1) if not add else 1 if tail(x, fam, look, deep + 1) == 1 else None for x, add in look(s)])
    return None


def _text(inner: str, fam: str, look, deep: int, whole: str):
    if not inner or not inner.strip("./~\\") and len(inner) < 4:
        return -1                                            # ".." · "/" · "./"
    if inner[-1:] in "/\\":
        return 1
    fills = whole[:1] in "fF$rR" or whole[:1] == "`" or fam in ("kotlin", "ruby", "php", "swift")
    if fills and inner[-1:] == "}" and "{" in inner:
        return tail(inner[inner.rfind("{") + 1:-1], fam, look, deep + 1)
    if fills and fam in ("kotlin", "php") and "$" in inner:
        return tail(inner[inner.rfind("$") + (fam == "kotlin"):], fam, look, deep + 1)
    return 0 if inner[:1] in "/~" or inner[:2] == "./" or inner[1:3] in (":\\", ":/") else -1


def many(got: list):
    """여럿 가운데 하나라도 구분자가 없으면 그리로 지나간다. 모두 있으면 1"""
    got = [x for x in got if x != -1] or got
    return None if not got else 0 if 0 in got else 1 if all(x == 1 for x in got) else None


def listed(s: str) -> list:
    """적어 둔 목록의 낱낱: ["/a", "/b"] · List.of("/a", "/b") · []string{"/a"}"""
    s = _outer(s)
    a = min((p for p in (s.find("["), s.find("("), s.find("{")) if p >= 0), default=-1)
    if s.startswith("[]") or s.lower().startswith("new[]") or s.lower().startswith("new string[]"):
        a = s.find("{")
    if a < 0 or s[-1:] not in ")]}":
        return []
    return apart(s[a + 1:-1], ",")


class Prefixes:
    def __init__(self, base):
        from .consts import Names
        self.base, self.g, self.names, self.fields, self.given, self.tidy, self.made = base, base.g, Names(base.g), {}, {}, {}, None

    # ------------------------------------------------------------------ 이름에 담긴 식
    def look(self, b: Body, line: int, far: bool = False):
        """이름 → [(담은 식, 뒤에 덧붙인 것인가)]. far: 받은 인자와 칸은 넘긴 함수 · 담은 함수까지 가서 끝을 읽는다"""
        def of(name: str) -> list:
            bare = name.strip().lstrip("$@&*")
            own = [(p.value, self._adds(b, p)) for p in b.puts if not p.pair and p.line <= line and p.to.strip().split(":")[0].split(" ")[-1].lstrip("$@&*") == bare]
            if any(add for _v, add in own):
                return [x for x in own if x[1]]
            if own:
                return own[-3:]
            if any(p.split(":")[0].split("=")[0].strip().split(" ")[-1].lstrip("$&*") == bare for p in b.fn.get("params") or ()):
                return self._passed(b.fn, bare) if far else []
            last = bare.replace("->", ".").replace("::", ".").rsplit(".", 1)[-1]
            got = self._field(b.fn, last)
            if got:
                return self._put(b.fn, last) if far else [(t, False) for t, _f, _l in got]
            text = self.base.const(b.fn, last.lower())
            if text:
                return [(text.split("\n")[0] if text.count("\n") and not text.lstrip().startswith(("[", "{", "(")) else text, False)]
            said = self.names.text(b.fn, bare)
            return [('"' + said + '"', False)] if said else []
        return of

    @staticmethod
    def _adds(b: Body, p) -> bool:
        if p.val is None or p.node is None:
            return False
        a = p.node.child_by_field_name("left") or p.node.child_by_field_name("name")
        return a is not None and b.src[a.end_byte:p.val.start_byte].strip() in (b"+=", b".=", b"<<")

    def _field(self, fn: dict, name: str) -> list:
        """같은 클래스의 다른 함수가 그 칸에 담은 식"""
        k = (fn["repo"], fn["file"], fn.get("cls") or "")
        if not k[2]:
            return []
        if k not in self.fields:
            self.fields[k] = got = {}
            for x in self.g.funcs_in_file(fn["repo"], fn["file"]):
                x = self.g.funcs[x] if isinstance(x, str) else x
                if (x.get("cls") or "") == k[2]:
                    for v, rows in (x.get("assigns") or {}).items():
                        w = v.replace("->", ".").lstrip("$")
                        if w.startswith(("self.", "this.", "@")) and "[" not in w or x.get("kind") == "born":
                            got.setdefault(w.rsplit(".", 1)[-1].lstrip("@"), []).extend((r.get("text") or "", x, r.get("line") or 0) for r in rows if r.get("text"))
        return self.fields[k].get(name, [])

    def _put(self, fn: dict, name: str) -> list:
        """그 칸에 담은 식들. 끝은 담은 함수에서 읽는다"""
        k = (fn["repo"], fn["file"], fn.get("cls") or "", "." + name)
        if k not in self.given:
            self.given[k] = []                               # 서로 부르는 고리는 모르는 것으로 둔다
            out = []
            for t, x, line in self._field(fn, name)[:8]:
                b = self.base.reader.of(x)
                out.append((_Said.of(t, tail(t, b.fam, self.look(b, line, True)) if b is not None else None), False))
            self.given[k] = out
        return self.given[k]

    def _passed(self, fn: dict, name: str) -> list:
        """그 인자로 넘긴 식들. 끝은 부르는 함수에서 읽는다"""
        from .made import Made
        from .trace import _flowing_args
        k = (fn["id"], name)
        if k not in self.given:
            self.given[k], out = [], []
            i = next((i for i, p in enumerate(fn.get("params") or ()) if p.split(":")[0].split("=")[0].strip().split(" ")[-1].lstrip("$&*") == name), None)
            self.made = self.made or Made(self.g)
            for e in [*(self.g.rev.get(fn["id"]) or ()), *self.made.callers(fn["id"])][:16] if i is not None else ():
                call = self.g.calls[e["call_idx"]] if e.get("call_idx") is not None else None
                who = self.g.funcs.get(call["caller"]) if call else None
                if who is None or who["id"] == fn["id"] or self.base.skip(who) or (b := self.base.reader.of(who)) is None:
                    continue
                for a in _flowing_args(fn, {i}, call["args"])[:2]:
                    t = a.get("text") or ""
                    out.append((_Said.of(t, tail(t, b.fam, self.look(b, call["line"], True))), False))
            if (d := (fn.get("param_defaults") or {}).get(name)) and isinstance(d, str):
                out.append((d, False))
            self.given[k] = out
        return self.given[k]

    def clean(self, b: Body, s: str, line: int, deep: int = 0) -> bool:
        """정리한 경로인가 (담아 둔 이름도 따라간다)"""
        k = (b.fn["id"], s, line)
        if k not in self.tidy:
            self.tidy[k] = False                             # p = f(p) 같은 고리
            self.tidy[k] = self._clean(b, s, line, deep)
        return self.tidy[k]

    def _clean(self, b: Body, s: str, line: int, deep: int) -> bool:
        if pure(s, b.fam if b.fam != "kotlin" else "java"):
            return True
        s = _outer(s)
        if deep > 6 or len(s) > 300:
            return False
        got = _called(s)
        if got is not None and got[1] in _KEEP | {"getpath", "getabsolutepath"}:
            s = got[2][0] if got[2] and got[1] in ("str", "string", "strval", "valueof", "fspath", "toslash", "strtolower") else got[0]
            return self.clean(b, s, line, deep + 1)
        if got is not None and got[1] in ("relative_to", "relpath", "relative", "rel", "relativize", "getrelativepath"):
            return any(self.clean(b, x, line, deep + 1) for x in ([got[0]] if got[0] else []) + got[2])
        glued = [x for x in apart(s, "+") if x] if "+" in s else []
        if len(glued) > 1:                                   # "/" + str(full.relative_to(root))
            rest = [x for x in glued if x[:1] not in "\"'`"]
            return bool(rest) and all(self.clean(b, x, line, deep + 1) for x in rest)
        if not s or not all(c.isalnum() or c in "_.$@?!->" for c in s):
            return False
        bare = s.lstrip("$@&*")
        for p in b.puts:
            if not p.pair and p.line <= line and bare in {t.strip(" {}[]()$*&").split(":")[0].split(" ")[-1] for t in p.to.split(",")} and p.value.strip() != s and self.clean(b, p.value, p.line, deep + 1):
                return True
        return False

    def said(self, b: Body, s: str, line: int, deep: int = 0) -> bool:
        """Java · Kotlin: 글(String)인가. Path.startsWith 와 File.startsWith 는 마디로 견준다"""
        s = _outer(s)
        got = _called(s)
        last = got[1] if got else s.rsplit(".", 1)[-1].lower()
        if got and last in ("tostring", "getcanonicalpath", "getabsolutepath", "getpath", "valueof", "tolowercase", "replace", "normalizenoendseparator", "absolutepathstring", "tourl") or not got and "." in s and last in (
                "canonicalpath", "absolutepath", "path", "pathstring", "invariantseparatorspath"):
            return True
        if got and last == "normalize" and got[0].rsplit(".", 1)[-1].lower() == "filenameutils":
            return True
        if got or deep > 3 or not s.isidentifier():
            return False
        t = (b.fn.get("local_types") or {}).get(s) or (b.fn.get("param_types") or {}).get(s) if isinstance(b.fn.get("param_types"), dict) else (b.fn.get("local_types") or {}).get(s)
        if t:
            return t == "String"
        return any(self.said(b, v, line, deep + 1) for v, _a in self.look(b, line)(s))

    def boxed(self, b: Body, s: str, line: int, deep: int = 0) -> bool:
        """맨 앞에 / 를 둔 채로 정리한 것을 폴더에 붙인 경로인가: join(ROOT, normalize("/" + 이름)) 에는 .. 가 남지 않아 폴더를 벗어나지 못한다"""
        s = _outer(s)
        if deep > 4 or len(s) > 400:
            return False
        got = _called(s)
        if got is not None:
            up, name, args = got
            rest = args[1:] if up.split(".")[-1].lower() in ("path", "posix", "win32", "filepath", "nodepath", "upath", "pathe", "") else args
            if name in ("join", "resolve") and rest:
                need = 2 if name == "resolve" or b.fam == "python" else 1        # resolve(ROOT, "/x") 는 ROOT 를 버린다
                return all(self._rooted(b, x, line) >= need for x in rest)
            return name in _BARE | _KEEP and len(args) <= 1 and self.boxed(b, args[0] if args else up, line, deep + 1)
        if not all(c.isalnum() or c in "_.$@" for c in s):
            return False
        rows = self.look(b, line)(s)
        return bool(rows) and all(not add and v.strip() != s and self.boxed(b, v, line, deep + 1) for v, add in rows)

    def _rooted(self, b: Body, s: str, line: int, deep: int = 0) -> int:
        """앞에 / 를 두고 정리한 글인가 → 0 아니다 · 1 앞에 / 가 남아 있다 · 2 그 / 를 떼었다 (또는 .. 가 없는 적어 둔 글)"""
        s = _outer(s)
        if deep > 4 or not s:
            return 0
        if s[0] in "\"'`" and s[-1] == s[0] and s[0] not in s[1:-1] and "$" not in s and "{" not in s:
            return 0 if ".." in s else 1 if s[1:2] == "/" else 2
        got = _called(s)
        if got is not None:
            up, name, args = got
            if name in ("normalize", "clean", "normpath") and args:
                first = _outer(args[0])
                return int(first[:2] in ("'/", '"/', "`/") or first.lower().replace("request.", "req.") in ("req.path", "req.url.path", "r.url.path", "c.req.url.path", "ctx.path", "ctx.req.path"))
            if name in ("fromslash", "toslash", "string", "str", "tostring", "replaceall") or name in _TRIMS:
                inner = args[0] if args and name not in ("tostring", "replaceall", "replace", "lstrip", "trimstart", "slice", "substring", "substr", "removeprefix", "delete_prefix") else up
                v = self._rooted(b, inner, line, deep + 1)
                return 2 if v and name in _TRIMS else v
            return 0
        if not s.isidentifier():
            return 0
        rows = self.look(b, line)(s)
        return min((0 if add or v.strip() == s else self._rooted(b, v, line, deep + 1) for v, add in rows), default=0)

    # ------------------------------------------------------------------ 앞글자를 견주는 자리
    def tests(self, b: Body) -> list:
        """[(마디, 맞을 때의 참거짓, 견주는 경로, 폴더, 줄)]"""
        out = []
        for c in b.calls:
            low, a = c.name.lower(), c.args
            if low in ("startswith", "start_with?", "hasprefix", "str_starts_with", "starts_with"):
                if c.recv and c.recv.split(".")[-1].lower() not in ("strings", "bytes", "str", "stringutils", "_", "lodash", "s") and a:
                    out.append((c.node, True, c.recv, a[0], c.line))
                elif len(a) >= 2:
                    out.append((c.node, True, a[0], a[1], c.line))
        for x in b.cmps:
            want = {"==": True, "!=": False}.get(x.op)
            if want is None:
                continue
            for p, q in ((x.left, x.right), (x.right, x.left)):
                p, q = _outer(p), _outer(q)
                got = _called(p)
                if got and q == "0" and got[1] in ("strpos", "stripos", "mb_strpos", "strncmp", "strncasecmp") and len(got[2]) >= 2:
                    out.append((x.node, want, got[2][0], got[2][1], x.line))
                elif got and q == "0" and got[1] in ("indexof", "find", "index", "lastindexof") and got[0] and got[2]:
                    out.append((x.node, want, got[0], got[2][0], x.line))
                elif got and got[1] == "commonprefix" and got[2]:
                    two = listed(got[2][0]) if len(got[2]) == 1 else got[2]
                    if len(two) == 2 and (q in two or _outer(q) in [_outer(t) for t in two]):
                        out.append((x.node, want, next((t for t in two if t != q), two[0]), q, x.line))
                elif q and any(m + q + ")" in p.replace(" ", "") or q + m2 in p for m in ("strlen(", "len(") for m2 in (".length", ".Length")) and p != q:
                    head = p.split("[")[0] if "[" in p and not got else got[2][0] if got and got[1] in ("substr", "mb_substr") and got[2] else got[0] if got and got[1] in ("slice", "substring", "substr") else ""
                    if head and head != q:
                        out.append((x.node, want, head, q, x.line))
        return out

    def _lift(self, b: Body, node, want: bool):
        """any(p.startswith(d) for d in dirs) · dirs.some(d => p.startsWith(d)) → 바깥 부르기 (마디, 참거짓, 하나를 담는 이름, 목록)"""
        at, flip, name, box = node.parent, False, "", ""
        for _ in range(12):
            if at is None or at.id == b.node.id:
                return None
            if at.type in _NOT and b.t(at).lstrip().startswith(("!", "not ")):
                flip = not flip
            elif at.type == "generator_expression" or at.type == "list_comprehension":
                f = next((c for c in at.named_children if c.type == "for_in_clause"), None)
                if f is not None and f.named_child_count >= 2:
                    name, box = b.t(f.named_children[0]), b.t(f.named_children[-1])
            elif at.type in _LAMBDA or at.type == "block" and b.fam == "ruby":
                ps = at.child_by_field_name("parameters") or at.child_by_field_name("parameter") or next((c for c in at.named_children if "parameter" in c.type), None)
                name = b.t(ps).strip("()| {}").split(",")[0].split(":")[0].strip() if ps is not None else "it"
                name = name.split(" ")[0] if b.fam == "go" else name.split(" ")[-1]
            elif at.type in _CALL and (c := b.by.get(at.id)) is not None:
                low = c.name.lower()
                if low not in _SOME:
                    return None
                box = box or (c.args[0] if c.recv.split(".")[-1].lower() in ("slices", "lo", "_") and len(c.args) > 1 else c.recv)
                for w in (".stream()", ".asSequence()", ".values()"):
                    box = box.removesuffix(w)
                if _SOME[low] is None:                       # every(d => !p.startsWith(d)) 가 참이면 어디에도 들지 않는다
                    return (at, not want, name, box) if flip else None
                return None if flip else (at, want == _SOME[low], name, box)
            elif at.type in _BINARY and b.two(at)[1] not in ("&&", "and", "||", "or", "==", "!=", "===", "!=="):
                return None
            at = at.parent
        return None

    @staticmethod
    def _by_parts(flat: str, *bases) -> bool:
        """같은 폴더를 마디로 견주는 확인이 이 함수에 따로 있는가: full.relative_to(root) · filepath.Rel(root, p)"""
        dull = ("self", "this", "str", "string", "path", "os", "file", "tostring", "cls", "p", "paths", "get")
        want = {w for x in bases for _up, w, called in names_of(x) if not called and w not in dull}
        for w in _WHOLE:
            i = flat.find(w)
            while i >= 0:
                lvl, j = 1, i + len(w)
                while j < len(flat) and lvl:
                    lvl += (flat[j] in "([{") - (flat[j] in ")]}")
                    j += 1
                k = i
                while k and (flat[k - 1].isalnum() or flat[k - 1] in "_.$>-()"):
                    k -= 1
                if not want or want & {x for _up, x, called in names_of(flat[i + len(w):j]) + (names_of(flat[k:i]) if w == ".relativize(" else []) if not called} or w == "islocal(":
                    return True
                i = flat.find(w, i + 1)
        return False

    def found(self, b: Body) -> list:
        """구분자 없이 앞글자만 보는 폴더 확인들 → [(마디, 맞을 때의 참거짓, 경로, 폴더, 줄, 끝: 0 없다 · None 모른다)]"""
        out, whole = [], b.t(b.node).lower() if b.node is not None else ""
        for node, want, p, base, line in self.tests(b):
            if not self.clean(b, p, line) or b.fam in ("java", "kotlin") and not self.said(b, p, line) or self.boxed(b, p, line):
                continue
            up, name, box = None, "", ""
            if (got := self._lift(b, node, want)) is not None:
                up, want, name, box = got
            look = self.look(b, line)
            if not box:                                      # for d in dirs: if p.startswith(d)
                for ns, n in b.turns:
                    if _outer(base) in ns:
                        name, box = _outer(base), b.t(n)
            bases, look = listed(base) if b.fam == "python" and base.strip()[:1] == "(" and base.count(",") else [base], self.look(b, line, True)
            end = many([tail(box, b.fam, look) if box and _outer(x) == name else tail(x, b.fam, look) for x in bases])
            if end in (1, -1):
                continue
            flat = "".join(whole.split())
            key = "".join(base.lower().split())
            if any("len(" + key + ")" + w in flat for w in ("]", ":len(")) and "strlen(" + key + "))" not in flat and p.strip() + "[" in b.t(b.node) and node.type not in ("comparison_operator",) or "charat(" + key + ".length" in flat or \
                    "[" + key + ".length]" in flat or self._by_parts(flat, base, box):
                continue                                     # 바로 뒤 글자가 구분자인지도 본다 · 마디로 견주는 확인이 따로 있다
            out.append((up if up is not None else node, want, p, base, line, end))
        return out
