"""둘 다 비어 있으면 통과하는 비교

  gym = models.ForeignKey(Gym, null=True)                                소속이 없는 사람도 있다
  if request.user.userprofile.gym != member.userprofile.gym: return 403

소속이 같은지 비교하는 줄인데, 두 사람 모두 소속이 없으면 None != None 은 거짓이라 그냥 지나간다. null · undefined · nil 도 같다.
셋이 다 맞을 때만 말한다: 양쪽이 같은 이름의 칸이다 · 그 칸은 비어 있을 수 있다고 모델에 적혀 있다 · 비어 있는지 보는 줄이 이 함수에 없다.
"""
from __future__ import annotations

from ..common import read_text, walk_files
from .keys import _words
from .stores import _header, low_of

_PLACES = ("model", "schema", "entit", "migrat", "domain", "table", "/db/", "database")          # 모델을 두는 폴더와 파일의 이름
_EXTS = (".py", ".ts", ".js", ".mjs", ".php", ".rb", ".java", ".kt", ".cs")
_MOST = 3000                                                 # 읽는 파일의 상한: 앱을 푼 폴더에는 이런 이름의 파일이 수만 개일 수 있다
_PEOPLE = ("user", "users", "member", "members", "account", "accounts", "customer", "customers", "employee", "employees")
# 비어 있을 수 있다고 적는 말 (작은 글자로, 빈칸 없이)
_SOFT = ("null=true", "nullable=true", "nullable:true", "allownull:true", "null:true", ".nullable()", "->nullable()", "|null", "|none", "|undefined", "optional[")
_HARD = (".notnull(", ".primarykey(")                        # drizzle 은 이 말이 없으면 비어 있을 수 있다
_MODS = frozenset(("public", "private", "protected", "internal", "readonly", "static", "declare", "val", "var", "let", "const", "final", "override", "lateinit", "virtual", "abstract", "required", "open"))
_IFS = (" if ", "if(", " unless ", " and ", " or ", " not ", " is ", "&&", "||", "!", "?", "==", "assert", "require", "abort", "throw")


def _plain(name: str) -> str:
    """gym_id · gymId · gym 은 같은 칸이다"""
    return low_of(next((name[:-len(x)] for x in ("_id", "Id", "ID") if name.endswith(x)), name))


def _dots(t: str) -> str:
    for a in ("?.", "!.", "->", "&."):
        t = t.replace(a, ".")
    return t


def _spot(t: str) -> tuple | None:
    """user.userprofile.gym → ("userprofile", "gym"). 무엇의 칸인지 적혀 있지 않으면 None"""
    t = t.strip()
    for w in ("String(", "str("):
        t = t[len(w):-1] if t.startswith(w) and t.endswith(")") else t
    own, _dot, name = _dots(t).removesuffix("()").rpartition(".")
    own, name = (x[3:] if x[:3] == "get" and x[3:4].isupper() else x for x in (own.removesuffix("()").rpartition(".")[2].lstrip("$@"), name))
    return (own, name) if own.replace("_", "").isalnum() and name.replace("_", "").isalnum() else None


def twins(a: str, b: str) -> tuple | None:
    """양쪽이 같은 이름의 칸인가 → 두 자리. 제 번호(id)는 비어 있지 않다"""
    x, y = _spot(" ".join(a.split()[-1:])), _spot(" ".join(b.split()[:1]).rstrip(":"))          # "… and user.gym" · "member.gym:"
    return (x, y) if x and y and a.strip() != b.strip() and _plain(x[1]) == _plain(y[1]) and _plain(x[1]) not in ("", "id", "pk", "uuid", "uid", "username", "email") else None


class Blanks:
    def __init__(self, la):
        self.la, self.repos = la, {}

    def open(self, fn: dict, ends: tuple, me: int, no: int) -> dict | None:
        """둘 다 비어 있을 수 있고 아무도 보지 않는가 → {칸, 어디에 적혀 있나}. me: 어느 쪽이 로그인한 사람인가"""
        names, soft = self._of(fn["repo"])
        got = [next((x for m in self._models(names, own, j == me) if (x := soft.get((m, _plain(name))))), None) for j, (own, name) in enumerate(ends)]
        return {"what": ends[0][1], "model": got[0][0], "at": got[0][1]} if all(got) and not self._asked(fn, ends, no) else None

    @staticmethod
    def _models(names: set, own: str, me: bool) -> list:
        """이 이름이 가리키는 모델과 표: Loom · looms. member · target 처럼 모델의 이름이 아닌 사람은 회원 모델로 본다"""
        low = low_of(own)
        got = [n for n in (low, low + "s", low.removesuffix("s")) if n in names]
        return got or ([n for n in _PEOPLE if n in names][:2] if me or {w.removesuffix("s") for w in _words(own)} & {*_PEOPLE, "target", "owner", "author", "creator"} else [])

    def _asked(self, fn: dict, ends: tuple, no: int) -> bool:
        """비어 있는지 보는 줄이 있는가: if not me.gym: … · me.gym is not None and …"""
        spots = [f"{low_of(own)}.{_plain(name)}" for own, name in ends]
        for n, l in self.la.src.inside(fn):
            s = low_of(_dots(_unsaid(l))).replace("()", "").replace(".get", ".")
            has = sum(s.count(x) for x in dict.fromkeys(spots))
            if has > (2 if n == no else 0) and any(w in f" {s} " for w in _IFS):
                return True
        return False

    # ------------------------------------------------------------------ 모델에 적힌 것
    def _of(self, repo: str) -> tuple:
        """→ ({모델 이름}, {(모델, 칸): (적힌 이름, 파일:줄)})"""
        if repo not in self.repos:
            names, soft = set(), {}
            for rel, text in _files(self.la.g.root / repo):
                for model, name, at, blank in _columns(rel, text):
                    names.add(low_of(model))
                    if blank:
                        soft.setdefault((low_of(model), _plain(name)), (f"{model}.{name}", f"{rel}:{at}"))
            self.repos[repo] = names, soft
        return self.repos[repo]


def _files(root):
    left = _MOST
    for p in walk_files(root):
        low = p.name.lower()
        if low.endswith(".prisma") or low.endswith(_EXTS) and any(w in "/" + p.relative_to(root).as_posix().lower() for w in _PLACES) and p.stat().st_size < 400_000:
            left -= 1
            if left < 0:
                return
            yield p.relative_to(root).as_posix(), read_text(p) or ""


def _unsaid(l: str) -> str:
    """따옴표 안의 글을 지운다"""
    out, q = [], ""
    for i, ch in enumerate(l):
        if q:
            q = "" if ch == q and l[i - 1] != "\\" else q
        elif ch in "\"'`":
            q = ch
        else:
            out.append(ch)
    return "".join(out)


def _columns(rel: str, text: str):
    """모델 파일 하나 → (모델, 칸, 줄, 비어 있을 수 있나)"""
    ext, ls, model, loose, held, i = rel.rpartition(".")[2], text.split("\n"), "", False, False, 0
    while i < len(ls):
        at, l = i, ls[i]
        s, i = l.strip(), i + 1
        if not s or s.startswith(("//", "*", "/*", '"""', "'''")) or s[0] == "#" and s[:2] != "#[":
            continue
        if h := _header(s):
            model, loose, held = h, "Table(" in s, False
            yield model, "", at + 1, False
            continue
        if not l[:1].isspace() and s[0] not in "{})]@[#":    # 모델 밖의 줄
            model = ""
        if not model:
            continue
        while i < len(ls) and i - at < 14 and (_more(s) or ls[i].lstrip()[:1] == "."):          # 여러 줄에 걸친 선언
            s, i = f"{s} {ls[i].strip()}", i + 1
        while s[:1] == "@" or s[:2] == "#[":                 # @Column({ nullable: true }) 은 바로 뒤의 칸에 붙는다
            j = _shut(s)
            held, s = held or _soft(s[:j]) or s[1:j].lower() == "nullable", s[j:].strip()
        if not s:
            continue
        name, blank = _declared(s, ext)
        if name:
            low = "".join(s.lower().split())
            yield model, name, at + 1, blank or held or loose and "(" in s and not any(w in low for w in _HARD)
        held = False


def _more(s: str) -> bool:
    """아직 닫히지 않은 선언인가. 함수의 본문을 여는 { 는 선언이 아니다"""
    return any(s.count(a) > s.count(z) for a, z in ("()", "[]")) or s.count("{") > s.count("}") and s[:s.find("{")].rstrip()[-1:] == ":"


def _soft(s: str) -> bool:
    low = "".join(s.lower().split())
    return any(w in low for w in _SOFT)


def _shut(s: str) -> int:
    """@이름(…) 이 끝나는 자리"""
    i = 2 if s[:2] == "#[" else 1
    while i < len(s) and (s[i].isalnum() or s[i] in "_."):
        i += 1
    if s[:2] != "#[" and s[i:i + 1] != "(":
        return i
    deep, i = (1, 2) if s[:2] == "#[" else (0, i)
    while i < len(s):
        deep += (s[i] in "([{") - (s[i] in ")]}")
        i += 1
        if deep <= 0:
            break
    return i


def _declared(s: str, ext: str) -> tuple:
    """칸 하나를 적은 줄 → (이름, 비어 있을 수 있다고 적었나). 칸이 아니면 ("", False)"""
    soft = _soft(s)
    if s.startswith(("$table->", "t.", "table.")):           # $table->foreignId('team_id')->nullable() · t.references :team, null: true
        q = next((c for c in s if c in "\"':"), "")
        said = s.partition(q)[2] if q else ""
        return _name(said), soft
    if ext == "prisma":                                      # organizationId String? @db.Uuid
        w = s.split()
        return (w[0], w[1].endswith("?")) if len(w) > 1 and w[0].isidentifier() else ("", False)
    w = s.split()
    while w and w[0] in _MODS:
        w = w[1:]
    s = " ".join(w)
    if ext == "php":                                         # private ?Team $team = null;
        return (_name(s.partition("$")[2]), s[:1] == "?" or soft) if "$" in s[:80] and "(" not in s.partition("$")[0] else ("", False)
    if ext in ("cs", "java"):                                # public Guid? OrgId { get; set; } · private Long companyId;
        head = s.replace("{", ";").replace("=", ";").partition(";")[0].split()
        return (head[-1], soft or head[-2].endswith("?")) if len(head) > 1 and head[-1].isidentifier() and "(" not in "".join(head) else ("", False)
    name = _name(s)
    rest = s[len(name):].lstrip()
    if not name or rest[:1] not in (":", "=", "?", "!") or rest[:2] == "==":
        return "", False
    kind = rest.lstrip(":?! ").partition("=")[0].rstrip(", ")
    return name, soft or rest[:2] == "?:" or ext == "kt" and kind.endswith("?")


def _name(s: str) -> str:
    i = 0
    while i < len(s) and (s[i].isalnum() or s[i] == "_"):
        i += 1
    return s[:i]
