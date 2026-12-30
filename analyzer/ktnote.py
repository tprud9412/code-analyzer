"""풀어 놓은 자바 소스에 남은 코틀린 기록을 읽을 수 있는 글로 바꾼다.

코틀린 컴파일러는 클래스마다 원래 이름들을 압축해 붙여 둔다. 푼 소스에서는 아무도 읽지 못하는 긴 줄로 나온다.
  @kotlin.Metadata(d1 = {"\\u00002\\n\\u0002\\u0018…"}, d2 = {"Lcom/x/Wallet;", …}, k = 1, …)
    → /* 코틀린 기록: data class · 받는 값 coin, amount · 속성 isLoading, licenseKey · 함수 load(id, page) */

암호가 아니라 정해진 꼴(ktmeta.py)이라 앱 밖의 것은 필요 없다. 줄 수는 바뀌지 않는다. 읽지 못한 것은 그대로 둔다.

  readable(글) → (바꾼 글, 바꾼 수)
  sweep(소스 폴더) → 바꾼 수"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import ktmeta

# 이름표가 주석의 칸 이름까지 원래 속성 이름(data1 …)으로 되돌려 놓은 것도 읽는다
_KEYS = {"getData1": "d1", "data1": "d1", "getData2": "d2", "data2": "d2", "getKind": "k", "kind": "k"}


def _text(s: str) -> str:
    """자바에 적힌 글 → 실제 글자"""
    return s.encode("ascii", "backslashreplace").decode("unicode_escape") if "\\" in s else s


def _value(line: str, i: int) -> tuple:
    """i 에서 시작하는 글이나 수 → (값, 그다음 자리). 다른 꼴이면 ValueError"""
    e = i + 1
    if line[i] == '"':
        while True:
            e = n = line.index('"', e)
            while line[n - 1] == "\\":
                n -= 1
            if not (e - n) % 2:                                # 앞의 역슬래시가 짝수면 닫는 따옴표다
                return _text(line[i + 1:e]), e + 1
            e += 1
    while line[e].isdigit():
        e += 1
    return int(line[i:e]), e


def _args(line: str, i: int) -> tuple[dict, int]:
    """여는 괄호 다음부터 읽어 ({칸: 값}, 닫는 괄호 다음). 다른 꼴이면 ValueError 나 IndexError"""
    out = {}
    while line[i] != ")":
        e = line.index(" = ", i)
        key = line[i:e].lstrip(", ")
        i = e + 3
        if line[i] == "{":
            v, i = [], i + 1
            while line[i] != "}":
                one, i = _value(line, i + 2 if v else i)       # 둘째부터는 앞에 ", "
                v.append(one)
        else:
            v, i = _value(line, i)
        out[_KEYS.get(key, key)] = v
        i += line[i] == "}"
    return out, i + 1


def _plain(s: str) -> str:
    """주석에 적어도 되는 글: 주석을 닫거나 화면을 어지럽히는 글자는 풀어 적는다"""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in s).replace("*/", "* /")


def note(got: dict) -> str:
    """기록 하나 → 한 줄 설명. 이름이 들어 있지 않은 것(람다)은 ''"""
    k, d1, d2 = got.get("k", 1), got.get("d1") or [], got.get("d2") or []
    d1, d2 = [d1] if isinstance(d1, str) else d1, [d2] if isinstance(d2, str) else d2
    if k == 4:                                                 # 여러 파일로 나눠 적은 것의 이름표
        said = ["나눠 적은 파일 " + ", ".join(x.replace("/", ".") for x in d1)] if d1 else []
    elif k not in (1, 2, 5) or not d1:
        return ""
    else:
        m = ktmeta.read(d1, d2, k)
        said = ["data class"] if m.data else []
        ctor = max((names for _desc, names in m.ctors), key=len, default=())
        for what, names in (("받는 값", ctor), ("값", m.enums), ("속성", [p.name for p in m.props]), ("함수", [f"{f.name}({', '.join(f.params)})" for f in m.funs if not f.made])):
            if names := [x for x in names if x]:
                said.append(what + " " + ", ".join(names))
    return "/* 코틀린 기록: " + _plain(" · ".join(said)) + " */" if said else ""


def readable(text: str) -> tuple[str, int]:
    if "Metadata(" not in text:
        return text, 0
    out, done, at = [], 0, 0
    while (i := text.find("Metadata(", at)) >= 0:
        s = text.rfind("\n", 0, i) + 1
        head = text[s:i].strip()
        e = text.find("\n", i)
        e = len(text) if e < 0 else e
        new = None
        if head[:1] == "@" and head.endswith("kotlin."):       # @kotlin.Metadata · @p536kotlin.Metadata. 코루틴의 DebugMetadata 는 이미 글이다
            try:
                got, end = _args(text[s:e], i - s + 9)
                new = None if text[s + end:e].strip() else note(got)
            except (ValueError, IndexError):
                new = None
        if new is None:
            out.append(text[at:e])
        else:
            pad = text[s:i][:len(text[s:i]) - len(text[s:i].lstrip())]
            out += [text[at:s], pad + new if new else "", "\r" if text[e - 1:e] == "\r" else ""]
            done += 1
        at = e
    out.append(text[at:])
    return "".join(out) if done else text, done


def _one(p: Path) -> int:
    try:
        raw = p.read_bytes()
        if b"kotlin.Metadata(" not in raw:
            return 0
        new, n = readable(raw.decode("utf-8", "surrogateescape"))
        if n:
            p.write_bytes(new.encode("utf-8", "surrogateescape"))
            p.read_bytes()                                     # 고친 파일의 검사도 여기서 함께 받는다: 뒤의 단계는 하나씩 읽는다
        return n
    except OSError:
        return 0


def sweep(src: Path) -> int:
    """폴더의 자바 소스를 모두 고친다 → 바꾼 기록의 수. 갓 만든 파일은 열 때마다 백신이 검사하므로(하나에 10ms) 여럿을 함께 연다"""
    with ThreadPoolExecutor(8) as ex:
        return sum(ex.map(_one, list(src.rglob("*.java")) if src.is_dir() else ()))
