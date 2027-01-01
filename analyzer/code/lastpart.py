"""경로에서 마지막 조각이나 확장자만 꺼냈는가. 꺼낸 글에는 폴더를 나누는 글자가 없어 다른 폴더로 갈 수 없다

Path(n).suffix · os.path.splitext(n)[1] · root, ext = splitext(n) · path.parse(n).ext · const { ext } = path.parse(n) · pathinfo($n)['extension'] · File(n).extension ·
n.split('/').pop() · n.rsplit("/", 1)[-1] · n.substring(n.lastIndexOf("/") + 1).
마지막 점 뒤를 꺼낸 것(n.rsplit(".", 1)[1])에는 폴더를 나누는 글자가 남는다: 부르는 쪽이 확장자를 확인했을 때만 DOTS 로 묻는다.
함수 하나로 끝나는 것(basename · extname · filepath.Ext)은 sinks.py 의 표에 있다. 꺼낸 것이 앞쪽(폴더 · 확장자를 뺀 나머지)이면 치지 않는다.
"""
from __future__ import annotations

_PATHS = ("Path", "PurePath", "PosixPath", "PurePosixPath", "WindowsPath", "PureWindowsPath")
_NAMES = (".suffixes", ".suffix", ".name", ".stem")
_FILES = (".nameWithoutExtension", ".extension", ".name", ".getName()")
_KEYS = tuple(f"[{q}{w}{q}]" for w in ("extension", "basename", "filename") for q in "'\"")
# 말 → 만드는 이름 → (만드는 쪽에 적혀야 할 이름들, 꺼내는 꼴)
_MADE = {
    "python": {**dict.fromkeys(_PATHS, (None, _NAMES)), "splitext": (None, ("[1]", "[-1]")), "split": (("os.path", "path", "ntpath", "posixpath"), ("[1]", "[-1]"))},
    "js": {"parse": (("path", "path.posix", "path.win32", "nodePath", "Path", "pathModule"), (".ext", ".base", ".name"))},
    "php": {"pathinfo": (("",), _KEYS)},
    "java": {"File": (None, _FILES)},
}
_TYPES = {"python": (_PATHS, _NAMES), "java": (("File",), _FILES)}
_SPOTS = {"splitext": (1,), "split": (1,)}
_PARTS = {"ext", "base", "name"}
_LAST = {"js": (".pop()", ".at(-1)", ".slice(-1)[0]"), "python": ("[-1]", ".pop()"), "kotlin": (".last()",), "java": (".last()",), "ruby": (".last", "[-1]"), "csharp": (".Last()", "[^1]")}
_SEPS = ("'/'", '"/"', "/[\\\\/]/", "/[\\/\\\\]/", "/\\//", "File.separator", "os.sep", "path.sep", "'[/\\\\]'")
DOTS = ("'.'", '"."')
_CUTS = frozenset(("substring", "slice", "substr", "Substring", "substringAfterLast"))


def _after(text: str, what: str, marks: tuple) -> bool:
    """text 에 적힌 what 마다 바로 뒤에 마지막 조각을 꺼내는 표시가 붙는가"""
    i, seen = text.find(what), False
    while i >= 0:
        a, end = text[i - 1:i], i + len(what)
        b = text[end:end + 1]
        if not (a and (a.isalnum() or a in "_$.") and what[:1] not in "$([" or (b.isalnum() or b == "_") and not what.endswith(")")):
            rest = text[end:]
            hit = next((m for m in marks if rest.startswith(m)), None)
            if hit is None or hit[-1] not in ")]" and (rest[len(hit):len(hit) + 1].isalnum() or rest[len(hit):len(hit) + 1] in ("_", "(")):
                return False                                 # p.name_of · p.name() 은 그 조각이 아니다
            seen = True
        i = text.find(what, i + 1)
    return seen


def _split(call: dict, fam: str, seps: tuple) -> tuple:
    """n.split('/') · n.rsplit("/", 1): 뒤에 마지막 것을 꺼내는 표시가 붙어야 한다"""
    got = (call.get("text") or "").rpartition("split(")[2].rpartition(")")[0].strip()
    return (*_LAST.get(fam, ()), *(("[1]",) if seps is DOTS and call.get("name") == "rsplit" else ())) if any(got == s or fam == "python" and got.replace(" ", "") == s + ",1" for s in seps) and (call.get("recv") or "") not in ("os.path", "path") else ()


def _after_slash(call: dict, seps: tuple) -> bool:
    """n.substring(n.lastIndexOf("/") + 1) · n.substringAfterLast("/")"""
    t, own = "".join((call.get("text") or "").split()), "".join((call.get("recv") or "").split())
    name, said = call.get("name") or "", t.rpartition(own + "." + (call.get("name") or "") + "(")[2]
    if not own or name not in _CUTS or t == said:
        return False
    if name == "substringAfterLast":
        return said.startswith(tuple(s + x for s in seps[:2] for x in ",)"))
    return any(said == f"{own}.{w}({s}){x})" for w in ("lastIndexOf", "LastIndexOf") for s in seps for x in (("+1", "") if seps is DOTS else ("+1",)))


def _of(call: dict, fam: str, seps: tuple = _SEPS) -> tuple:
    if call.get("name") in ("split", "rsplit", "Split") and (marks := _split(call, fam, seps)):
        return marks
    who, marks = _MADE.get(fam, {}).get((call.get("name") or "").split(".")[-1]) or (None, ())
    return () if who is not None and (call.get("recv") or "").removeprefix("new").strip() not in who else marks


def taken(a: dict, call: dict, fam: str, seps: tuple = _SEPS) -> bool:
    """이 식에서 이 부르기가 돌려준 경로를 마지막 조각만 쓰는가"""
    if _after_slash(call, seps):
        return True
    marks, text, own = _of(call, fam, seps), a.get("text") or "", call.get("text") or ""
    if not marks or not own or len(text) in (150, 300) or len(own) in (150, 300):
        return False
    name = (call.get("name") or "").split(".")[-1]
    if text.strip() == own:                                  # root, ext = splitext(n) · const { ext } = path.parse(n)
        return a.get("nth") in _SPOTS.get(name, ()) or fam == "js" and a.get("part") in _PARTS
    return _after(text, own, marks)


def name_of(fn: dict, a: dict, who: str, fam: str, line) -> bool:
    """who 가 경로를 담은 이름이고, 이 식은 그 마지막 조각만 쓰는가: p = Path(n); … p.suffix"""
    text = a.get("text") or ""
    if len(text) in (150, 300) or who not in text:
        return False
    said = "$" + who if fam == "php" else who
    kinds, marks = _TYPES.get(fam) or ((), ())
    kind = str((fn.get("param_types") or {}).get(who) or (fn.get("local_types") or {}).get(who) or "").split(".")[-1].rstrip("?")
    if kind in kinds:
        return _after(text, said, marks)
    put = [x for x in (fn.get("assigns") or {}).get(who, ()) if line is None or x.get("line", 0) <= line]
    got = [_of(c, fam) for x in put for c in x.get("calls") or () if (x.get("text") or "").strip() == c.get("text") and "nth" not in x and not x.get("part")]
    return bool(put) and len(got) == len(put) and all(got) and _after(text, said, tuple(m for m in got[0] if all(m in g for g in got)))
