"""이름이 지워진 앱에서, 앱 안에 적힌 채 남은 것을 읽어 원래 이름을 찾는다. 대응표(mapping.txt)가 없을 때 쓴다.

R8 은 클래스 · 메서드 · 필드의 이름을 a, b, c 로 바꾸지만 다음은 그대로 두는 일이 많다. 모두 앱에 글자로 적혀 있는 것이라 풀거나 뚫는 일이 아니다.
  소스 파일 이름        LoginViewModel.kt — 파일에 클래스가 하나면 그 이름이다
  코루틴 표식           @DebugMetadata(c = "com.x.LoginViewModel$doLogin$1") — 클래스와, 그것을 만든 메서드(doLogin)의 이름
  Kotlin 줄 번호 표      SMAP 의 첫 줄에 적힌 클래스 경로
  Kotlin 메타데이터      속성의 이름과 그 필드 · 꺼내는 메서드, data class 의 componentN · copy
  다리 메서드           invoke(Object) 가 부르는 invoke(User) 처럼 컴파일러가 이름을 그대로 물려준 짝
  틀에 박힌 코드         enum 의 getEntries, 화면 묶음(XxxBinding)의 inflate · bind, Dagger 가 만든 create · newInstance · injectXxx
  이름을 매긴 차례       R8 은 원래 이름의 글자 차례대로 새 이름을 매긴다 → 이름이 남지 않은 꾸러미도 앞뒤 꾸러미를 보면 어디에 들어 있었는지 안다
함께 묶인 공개 라이브러리(AndroidX · Kotlin · OkHttp …)의 이름은 사전과 견줘 찾는다 (libnames).
같은 메서드를 물려받아 고쳐 쓴 것들은 이름도 같다: 구현에서 찾은 이름을 인터페이스와 다른 구현에도 붙인다.

보호 솔루션이 암호로 바꿔 둔 글자는 단서로 쓰지 못한다 (dxshield.py 가 먼저 풀어 준 것은 쓴다).

  solve(앱 파일) → Names          classes · methods · fields: 지금 이름 → (원래 이름, 근거)
  Names.write(쓸 곳)              jadx 가 읽는 Tiny v2 이름표

한 원래 이름을 두 클래스가 주장하면 둘 다 믿지 않는다. 근거가 서로 다르면 쓰지 않는다: 틀린 이름은 없는 이름보다 나쁘다."""
from __future__ import annotations

import sys
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path

from . import dexread, ktmeta, libnames
from .dexread import STATIC, SYNTHETIC

PRIVATE, BRIDGE, ENUM = 0x2, 0x40, 0x4000
SYN = "R8$$SyntheticClass"                                     # R8 이 스스로 만든 클래스: 원래 이름이 없다
HILT = "hilt_aggregated_deps"                                  # Hilt 가 앱 전체에서 모은 것의 목록을 만들어 두는 꾸러미
_HILT = ("_GeneratedInjector.java", "_HiltModules_BindsModule.java", "_HiltModules_KeyModule.java")
_ENCL, _ENCM, _INNER = "Ldalvik/annotation/EnclosingClass;", "Ldalvik/annotation/EnclosingMethod;", "Ldalvik/annotation/InnerClass;"


def gone(name: str) -> bool:
    """이름이 지워졌는가 (메서드 · 필드)"""
    return len(name) <= 2 or len(name) == 3 and any(c.isdigit() for c in name[1:]) and name[0].isalpha()


def gone_class(simple: str) -> bool:
    """이름이 지워졌는가 (클래스). R8 은 클래스 이름을 소문자로만 짓는다. 숫자뿐인 것은 이름 없는 클래스의 본디 이름이다"""
    return not simple.isdigit() and (len(simple) <= 2 or len(simple) <= 4 and simple[0].islower() and simple.isalnum())


def word(s: str) -> bool:
    return bool(s) and s.isidentifier() and s.isascii()


class K:
    """클래스 하나에서 읽은 것"""
    __slots__ = ("name", "flags", "src", "ups", "kind", "meta", "dbg", "smap", "maker", "home", "called", "meths", "fields", "plain", "toks", "own", "bridge", "puts")

    def __init__(self, k):
        self.name, self.flags, self.src = k.name, k.flags, k.source
        self.ups = ((k.parent,) if k.parent and k.parent != "java.lang.Object" else ()) + k.ifaces
        self.kind = 0                                          # 메타데이터의 갈래 (1 클래스 · 2 파일 · 3 람다 · 4, 5 나눠 적은 파일)
        self.meta = self.dbg = self.maker = None
        self.smap = self.home = ""
        self.own = False                                       # smap 이 자기 이름인가
        self.called = None                                     # InnerClass 에 적힌 이름. 이름 없는 클래스는 "", 적힌 것이 없으면 None
        self.meths, self.fields, self.plain, self.toks = [], [], {}, {}
        self.bridge, self.puts = {}, {}                        # 다리 메서드 → 그것이 부르는 메서드 · 필드 하나를 채우는 정적 메서드 → 그 필드


def _smap(v) -> tuple[str, bool]:
    """줄 번호 표의 첫 파일 → (클래스 경로, 자기 이름인가)
    inline 함수가 다른 함수 안에 펼쳐지며 복사된 클래스에는 자기가 아니라 본디 클래스의 이름이 적혀 있다.
    그런 표는 파일이 여럿인데도 부른 자리를 적는 구역(KotlinDebug)이 없다"""
    t = v if isinstance(v, str) else "".join(x for x in v if isinstance(x, str)) if isinstance(v, list) else ""
    if not t.startswith("SMAP"):
        return "", False
    head = t.split("*L", 1)[0].split("\n")
    for i, r in enumerate(head[:-1]):
        if r.startswith("+ 1 "):
            return head[i + 1].strip().replace("/", "."), "*S KotlinDebug" in t or not any(x.startswith("+ 2 ") for x in head)
    return "", False


def _simple_get(d, code: int, static: bool):
    """필드 하나를 그대로 돌려주는 메서드인가 → 필드 번호"""
    _, _, ins = d.code(code)
    if 3 <= len(ins) <= 4 and not static and 0x52 <= ins[0] & 0xFF <= 0x58 and ins[2] & 0xFF in (0x0F, 0x10, 0x11) and ins[0] >> 8 & 0xF == ins[2] >> 8:
        return ins[1]
    return None


def _bridged(d, k, m, n: str, desc: str, mine: set):
    """다리 메서드가 부르는 자기 클래스의 메서드 (이름, 꼴). 꼴이 같으면(size → getSize) · 값을 풀어 돌려주면(next → nextInt) 이름이 다를 수 있다"""
    ins = d.code(m.code)[2]
    to = [x for at, op in d.walk(ins) if (0x6E <= op <= 0x72 or 0x74 <= op <= 0x78) and (x := ins[at + 1]) in mine and x != m.idx]
    if len(to) != 1:
        return None
    _, tn, tp = d.method(to[0])
    td = d.desc(tp)
    if td == desc or len(d.proto(tp)[1]) != len(d.proto(d.method(m.idx)[2])[1]) or desc.rpartition(")")[2][:1] in "L[" and td.rpartition(")")[2][:1] not in "L[":
        return None
    return tn, td


def _filled(d, m):
    """받은 객체의 필드 하나만 채우는 정적 메서드인가 → (클래스, 필드 이름, 종류)"""
    ins = d.code(m.code)[2]
    got = [ins[at + 1] for at, op in d.walk(ins) if 0x59 <= op <= 0x5F]
    return d.field(got[0]) if len(got) == 1 else None


def gather(app: Path) -> dict:
    """앱의 모든 클래스 → {이름: K}"""
    out: dict = {}
    for _, d in dexread.open_all(app):
        desc: dict = {}
        for k in d.classes():
            if k.name in out:
                continue
            c = out[k.name] = K(k)
            for a in d.notes(k)["class"]:
                t, v = a[""], a.get("value")
                if t == "Lkotlin/Metadata;":
                    c.kind = a.get("k") if isinstance(a.get("k"), int) else 0
                    try:
                        c.meta = ktmeta.read(a.get("d1"), a.get("d2"), c.kind)
                    except (ValueError, IndexError, TypeError):
                        pass
                elif t == _ENCM and isinstance(v, int):
                    o, n, p = d.method(v)
                    c.maker, c.home = (dexread.dotted(o), n, d.desc(p)), dexread.dotted(o)
                elif t == _ENCL and isinstance(v, str):
                    c.home = dexread.dotted(v)
                elif t == _INNER:
                    c.called = a.get("name") if isinstance(a.get("name"), str) else ""
                elif isinstance(a.get("c"), str) and isinstance(a.get("f"), str) and isinstance(a.get("m"), str) and "." in a["c"]:
                    c.dbg = (a["c"], a["m"])
                elif not c.smap and isinstance(v, (str, list)) and v:
                    c.smap, c.own = _smap(v)
            fs, ms = d.members(k)
            for f in fs:
                _, n, t = d.field(f.idx)
                c.fields.append((n, sys.intern(t), f.flags))
            mine, injects = {m.idx for m in ms}, c.src.endswith("_MembersInjector.java")
            for m in ms:
                _, n, p = d.method(m.idx)
                if p not in desc:
                    desc[p] = sys.intern(d.desc(p))
                c.meths.append((n, desc[p], m.flags))
                if m.code and c.meta is not None and c.meta.data and desc[p].startswith("()"):
                    got = _simple_get(d, m.code, bool(m.flags & STATIC))
                    if got is not None:
                        _, fn, ft = d.field(got)
                        c.plain[(n, desc[p])] = (fn, ft)
                if m.code and m.flags & BRIDGE and not m.flags & STATIC and (to := _bridged(d, k, m, n, desc[p], mine)):
                    c.bridge[(n, desc[p])] = to
                elif injects and m.code and m.flags & STATIC and desc[p].endswith(")V") and (to := _filled(d, m)):
                    c.puts[(n, desc[p])] = to
    return out


class Names:
    def __init__(self):
        self.classes: dict = {}                                # 지금 이름 → (원래 이름, 근거)
        self.methods: dict = {}                                # (클래스, 이름, 꼴) → (원래 이름, 근거)
        self.fields: dict = {}
        self.clash = 0                                         # 근거가 서로 달라 쓰지 않은 것
        self.packs: dict = {}                                  # 이름이 바뀐 꾸러미 → 원래 꾸러미
        self.placed: dict = {}                                 # 이름을 모르는 꾸러미 → 원래 들어 있던 곳 아래의 지금 이름
        self.short: set = set()                                # 짧지만 본디 그 이름인 꾸러미
        self.unnamed: list = []                                # 끝내 이름을 모르는 꾸러미의 맨 바깥 (옮겼으면 옮긴 이름으로)

    def write(self, out: Path) -> dict:
        """Tiny v2. 안쪽 클래스는 바깥 클래스의 새 이름을 따른다"""
        byc = defaultdict(list)
        for (c, n, d), (new, _) in self.methods.items():
            byc[c].append(f"\tm\t{d}\t{n}\t{new}\n")
        for (c, n, t), (new, _) in self.fields.items():
            byc[c].append(f"\tf\t{t}\t{n}\t{new}\n")
        with open(out, "w", encoding="utf-8", newline="\n") as w:
            w.write("tiny\t2\t0\tofficial\tnamed\n")
            for c in sorted(set(byc) | set(self.classes)):
                w.write(f"c\t{c.replace('.', '/')}\t{self.now(c).replace('.', '/')}\n")
                w.writelines(sorted(byc.get(c, ())))
        return self.count()

    def now(self, c: str) -> str:
        """클래스의 새 이름"""
        if c in self.classes:
            return self.classes[c][0]
        head, sep, last = c.rpartition("$")
        return self.now(head) + "$" + last if sep and head else c

    def count(self) -> dict:
        got = {}
        for key, d in (("classes", self.classes), ("methods", self.methods), ("fields", self.fields)):
            got[key] = dict(sorted(Counter(how for _, how in d.values()).items()))
        return got


def split_count(got: dict) -> tuple[dict, int]:
    """Names.count() → ({classes, methods, fields: 원래 이름을 되찾은 수}, 파일 이름만 아는 클래스 수)"""
    sure = {k: sum(n for how, n in v.items() if how not in ("near", "package")) for k, v in got.items()}
    return sure, got["classes"].get("near", 0)


# ---------------------------------------------------------------------------- 클래스
def _chain(name: str, ks: dict) -> list:
    """바깥 클래스부터 자기까지"""
    parts, out = name.split("$"), []
    for i in range(1, len(parts) + 1):
        if (c := "$".join(parts[:i])) in ks:
            out.append(c)
    return out


def _split(orig: str, chain: list, ks: dict) -> tuple[list, str]:
    """안쪽 클래스의 원래 이름(com.x.Outer$doLogin$1$2)을 바깥부터의 단계로 나눈다 → (단계마다의 원래 이름, 마지막 단계를 만든 메서드 이름)
    이름 있는 안쪽 클래스는 한 마디, 이름 없는 것은 숫자 마디까지가 한 단계다. 단계 수가 맞지 않으면 ([], "")"""
    segs = orig.split("$")
    out, at, fn = [segs[0]], 1, ""
    for c in chain[1:]:
        start = at
        if at >= len(segs):
            return [], ""
        if ks[c].called:                                       # 이름 있는 클래스
            at += 1
        else:
            while at < len(segs) and not segs[at].isdigit():
                at += 1
            at += 1
        if at > len(segs):
            return [], ""
        out.append("$".join(segs[:at]))
        fn = segs[start] if at - start > 1 else ""
    return (out, fn) if at == len(segs) else ([], "")


def _written(ks: dict, clash: list) -> tuple[dict, dict]:
    """앱에 통째로 적혀 있는 이름 → (클래스 → 원래 이름, 메서드 → 이름들)"""
    say: dict = defaultdict(Counter)
    fns: dict = defaultdict(Counter)
    for c in ks.values():
        chain = _chain(c.name, ks)
        own = ""
        if c.dbg:
            cls, m = c.dbg
            if m == "invokeSuspend":
                own = cls                                      # 람다: 자기 이름이 적혀 있다
            elif c.maker:                                      # 이름 있는 suspend 메서드: 그 메서드가 든 클래스와 메서드 이름이 적혀 있다
                if word(m):
                    fns[c.maker][m] += 1
                own = f"{cls}${m}$1"
                if c.maker[0] in ks:
                    say[c.maker[0]][cls] += 1
        elif c.smap and (len(chain) == 1 or c.src == ks[chain[0]].src):
            own = c.smap                                       # 다른 파일의 inline 에서 온 람다는 그쪽 이름이 적혀 있다 → 파일이 같을 때만
            if not c.own and (len(chain) > 1 or "$" in own):
                if len(chain) > 1:
                    say[chain[0]][own.split("$")[0]] += 1      # 바깥 클래스까지는 맞다
                continue
        if not own:
            continue
        if len(chain) == 1:
            say[c.name][own if "$" not in own or not gone_class(c.name.rpartition(".")[2]) else own] += 1
            continue
        steps, fn = _split(own, chain, ks)
        if not steps:
            say[chain[0]][own.split("$")[0]] += 1
            continue
        for x, o in zip(chain, steps):
            say[x][o] += 1
        if fn and word(fn) and c.maker and not c.maker[1].startswith("<") and c.maker[0] == chain[-2]:
            fns[c.maker][fn] += 1
    got = {}
    for x, votes in say.items():
        (best, n), *rest = votes.most_common(2)
        if rest and n < 4 * rest[0][1]:                        # 근거가 서로 다르다
            clash.append(x)
            continue
        got[x] = best
    used = Counter(got.values())
    return {x: o for x, o in got.items() if used[o] == 1}, fns


_HELPER = "kotlin.jvm.internal.Intrinsics"
_HELPS = frozenset(("(Ljava/lang/Object;Ljava/lang/Object;)Z", "(Ljava/lang/Object;Ljava/lang/String;)V", "(Ljava/lang/Throwable;Ljava/lang/String;)Ljava/lang/Throwable;"))


def _kotlin(ks: dict, have: dict) -> dict:
    """Kotlin 컴파일러가 어디에나 끼워 넣는 도구(두 값이 같은가 · null 이 아닌가). 쓰지 않는 메서드가 잘려 나가 사전과 어긋나도 메서드의 꼴은 남는다"""
    if _HELPER in ks or _HELPER in have.values():
        return {}
    got = [n for n, c in ks.items() if n not in have and len(c.meths) < 60 and gone_class(n.rpartition(".")[2]) and _HELPS <= {d for _n, d, fl in c.meths if fl & STATIC}]
    return {got[0]: _HELPER} if len(got) == 1 else {}


def _file_base(src: str) -> str:
    base = src.rsplit(".", 1)[0] if src.endswith((".kt", ".java")) else ""
    return base if base and " " not in base and "/" not in base and "@" not in base else ""


def _kt_file(base: str) -> str:
    """login-utils.kt → Login_utilsKt"""
    s = "".join(c if c.isalnum() or c == "_" else "_" for c in base)
    return s[:1].upper() + s[1:] + "Kt"


def _by_file(ks: dict, have: dict) -> dict:
    """소스 파일 이름으로 아는 바깥 클래스의 이름 → {클래스: (이름, 근거)}
    파일에 클래스가 하나뿐이면 그 이름이다. 여럿이면 어느 것인지 모른다 → 파일 이름에 지금 이름을 붙여 두기만 한다("near": 원래 이름이 아니다)"""
    groups = defaultdict(list)
    for c in ks.values():
        if "$" not in c.name and c.src and c.src != SYN and _file_base(c.src):
            groups[(c.name.rpartition(".")[0], c.src)].append(c)
    out = {}
    for (_, src), cs in groups.items():
        base = _file_base(src)
        bare = lambda c: gone_class(s := c.name.rpartition(".")[2]) and s != base      # dc.java 의 dc 는 본디 그 이름이다
        taken = {(have[c.name] if c.name in have else c.name).rpartition(".")[2] for c in cs if c.name in have or not bare(c)}
        left = [c for c in cs if c.name not in have and bare(c)]
        for c in [c for c in left if c.kind == 2]:
            if _kt_file(base) not in taken:
                out[c.name] = (_kt_file(base), "file")
                taken.add(_kt_file(base))
        left = [c for c in left if c.kind not in (2, 3, 4, 5) and c.name not in out]
        mixed = any(c.kind in (2, 4, 5) for c in cs) or any(not bare(c) or c.name in have for c in cs if c.kind not in (2, 3))
        # 함수 묶음이나 다른 클래스가 같이 든 파일은 이름이 그쪽의 것일 수 있다. 이름 없는 클래스 · 소문자로 시작하는 파일도 그 이름이 아니다
        # _com_x_LoginViewModel_HiltModules_BindsModule.java: Hilt 가 만드는 자바 파일에는 그 이름의 클래스 하나뿐이다
        if len(left) == 1 and word(base) and base not in taken and (base[0].isupper() or base[0] == "_" and src.endswith(".java")) and left[0].called != "":
            out[left[0].name] = (base, "mixed" if mixed else "file")
        elif word(base):
            for c in left:
                out[c.name] = (f"{base}_{c.name.rpartition('.')[2]}", "near")
        for c in cs:                                           # 나눠 적은 파일의 한 조각: StringsKt__AppendableKt 의 앞부분은 알 수 없다
            if c.kind in (4, 5) and c.name not in have and gone_class(s := c.name.rpartition(".")[2]):
                out[c.name] = (f"{_kt_file(base)}_{s}", "near")
    return _in_order(ks, have, out)


def _place(simple: str) -> tuple | None:
    """R8 이 이름을 매긴 차례: a … z, a0 … z0, a1 … (첫 글자가 가장 자주 바뀐다)"""
    if not simple[:1].isalpha() or not simple.isalnum() or not simple.islower():
        return None
    return len(simple), simple[:0:-1], simple[0]


def _in_order(ks: dict, have: dict, guess: dict) -> dict:
    """R8 은 꾸러미 안에서 원래 이름의 글자 차례대로 새 이름을 매긴다. 차례를 어기는 짐작은 틀린 것이다 → 단정하지 않는다("near")
    꾸러미마다 차례가 지켜지는 가장 긴 줄기를 찾고, 거기서 벗어난 짐작을 내린다. 차례가 없는 앱(줄기가 짧은 꾸러미)은 건드리지 않는다.
    다른 클래스와 섞인 파일의 짐작("mixed")은 앞뒤 이름 사이에 들어맞을 때만 받아들인다"""
    rows, maybe = defaultdict(list), defaultdict(list)
    for c in ks:
        p, _, s = c.rpartition(".")
        if "$" in c or (at := _place(s)) is None or not gone_class(s):
            continue
        if c in have:
            rows[p].append((at, have[c].rpartition(".")[2], c))
        elif c in guess and guess[c][1] == "file":
            rows[p].append((at, guess[c][0], c))
        elif c in guess and guess[c][1] == "mixed":
            maybe[p].append((at, guess[c][0], c))
    stem = {p: _stem(sorted(rs), have, guess) for p, rs in rows.items()}
    for p, ms in maybe.items():
        line = stem.get(p, ())
        for at, name, c in ms:
            i = bisect_right(line, (at,)) if line else 0
            fits = 0 < i < len(line) and line[i - 1][1] < name < line[i][1]
            guess[c] = (name, "file") if fits else (f"{name}_{c.rpartition('.')[2]}", "near")
    return guess


def _stem(rs: list, have: dict, guess: dict) -> list:
    """차례를 지키는 줄기 [(차례, 이름, 클래스)]. 벗어난 짐작은 guess 에서 내린다"""
    if len(rs) >= 4:
        tails, link, idx = [], [-1] * len(rs), []              # 줄어들지 않는 가장 긴 줄기
        for i, (_, name, _c) in enumerate(rs):
            at = bisect_right(tails, name)
            if at == len(tails):
                tails.append(name)
                idx.append(i)
            else:
                tails[at], idx[at] = name, i
            link[i] = idx[at - 1] if at else -1
        good, i = set(), idx[-1]
        while i >= 0:
            good.add(i)
            i = link[i]
        if len(good) >= 0.8 * len(rs):
            for i, (_, name, c) in enumerate(rs):
                if i not in good and c not in have:
                    guess[c] = (f"{name}_{c.rpartition('.')[2]}", "near")
            return [r for i, r in enumerate(rs) if i in good]
    return []


def _packages(ks: dict, have: dict) -> dict:
    """이름이 바뀐 꾸러미 → 원래 꾸러미. 그 안의 적힌 이름이 모두 한 꾸러미를 가리킬 때만
    지워진 마디가 없는 꾸러미는 그대로 둔다: 다른 라이브러리에 담기며 옮겨진 것이다 (kotlin.reflect.jvm.internal.impl ← org.jetbrains.kotlin)"""
    votes = defaultdict(Counter)
    for c, o in have.items():
        if "$" not in c:
            votes[c.rpartition(".")[0]][o.rpartition(".")[0]] += 1
    packs = {p: o for p, v in votes.items() if len(v) == 1 and (o := next(iter(v))) and o != p and libnames.gone_package(p)}
    made = defaultdict(set)
    for c in ks.values():
        if "$" not in c.name and c.src != SYN and (p := c.name.rpartition(".")[0]) not in votes and libnames.gone_package(p):
            made[p].add(c.src or "")
    return packs | {p: HILT for p, s in made.items() if all(x[:1] == "_" and x.endswith(".java") for x in s) and any(x.endswith(_HILT) for x in s)}


def _turn(s: str, r8: bool) -> int:
    """이름을 짓는 도구가 이 짧은 이름을 몇 번째로 짓는가: R8 은 a … z, a0 … z0, a1 …, ProGuard 는 a … z, aa, ab …. R8 인지 모르면 빠른 쪽"""
    order = "0123456789abcdefghijklmnopqrstuvwxyz"
    if len(s) < 2 or not s.isascii() or not s.isalnum() or not s.islower() or not s[0].isalpha():
        return 0
    if len(s) > 2:
        return 26 + 26 * 26                                    # 두 글자를 다 쓴 뒤
    at = 26 + order.index(s[1]) * 26 + ord(s[0]) - 97
    return at if r8 or s[1].isdigit() else min(at, 26 + (ord(s[0]) - 97) * 26 + ord(s[1]) - 97)


def true_short(classes) -> set:
    """짧지만 본디 그 이름인 꾸러미 (com.x.ui · com.x.di · android.support.v4). 짧은 이름은 차례대로 지으므로, 곁에 그만큼 많은 짧은 이름이 없으면 지은 것이 아니다
    맨 위의 것(kr · io)은 제 클래스가 없고 그 안에 이름이 남은 꾸러미가 있을 때만"""
    kids, home = defaultdict(set), {c.partition("$")[0].rpartition(".")[0] for c in classes}
    for p in home:
        while p and p.rpartition(".")[2] not in kids[up := p.rpartition(".")[0]]:
            kids[up].add(p.rpartition(".")[2])
            p = up
    out = set()
    for up, ns in kids.items():
        short = [n for n in ns if libnames.gone_package(n)]
        r8 = any(n[1:2].isdigit() for n in short)               # ProGuard 는 숫자를 쓰지 않는다
        out |= {f"{up}.{n}" for n in short if up and _turn(n, r8) > 2 * len(short) + 26}
    return out | {t for t in kids.get("", ()) if libnames.gone_package(t) and t not in home and any(not libnames.gone_package(n) or f"{t}.{n}" in out for n in kids[t])}


def _erased(p: str, short: set) -> str:
    """이름이 지워진 꾸러미면 지워지기 시작한 마디까지 (a.b.c → a, com.x.b.c → com.x.b), 아니면 ''
    본디 짧은 마디(short)와, 뒤에 이름이 남은 마디가 있는 것(me.zhanghai)은 지워진 것이 아니다"""
    at = ""
    while p and libnames.gone_package(p.rpartition(".")[2]) and p not in short:
        at, p = p, p.rpartition(".")[0]
    return at


def _between(ks: dict, packs: dict) -> dict:
    """이름을 모르는 꾸러미 → 원래 들어 있던 곳 아래의 지금 이름 (ca → com.x.ui.ca)
    R8 은 꾸러미의 새 이름도 원래 이름의 글자 차례대로 매긴다. 앞뒤의 두 꾸러미가 모두 com.x.ui 아래의 것이면 그 사이의 것도 그 아래에 있었다.
    마지막 마디는 알 수 없어 지금 이름을 그대로 둔다. 앞뒤가 두 마디(com.x)도 같지 않으면 모르는 것이다"""
    there = {c.rpartition(".")[0] for c in ks if "$" not in c}
    known, left, out = defaultdict(list), defaultdict(list), {}
    for p in sorted(there):
        up, _, s = p.rpartition(".")
        if libnames.gone_package(s) and (at := _place(s)):
            (known if p in packs else left)[up].append((at, packs.get(p, ""), p))
    for up, rows in left.items():
        line = _stem(sorted(known.get(up, ())), packs, {})
        for at, _o, p in rows if line else ():
            i = bisect_right(line, (at,))
            if not 0 < i < len(line):
                continue
            same = []
            for a, b in zip(line[i - 1][1].split("."), line[i][1].split(".")):
                if a != b:
                    break
                same.append(a)
            if len(same) >= 2 and (o := ".".join([*same, p.rpartition(".")[2]])) not in there and o != p:
                out[p] = o
    return out


def _nested(ks: dict, have: dict, how: dict) -> dict:
    """안쪽 클래스의 짧은 이름: 적힌 이름에서 바깥 클래스를 뺀 나머지. doLogin$1 → doLogin_1"""
    out = {}
    for c, o in have.items():
        up = c.rpartition("$")[0]
        if not up or not gone_class(c.rpartition("$")[2]):
            continue
        # 바깥 클래스의 이름을 다른 데서 알았으면(소스 파일 이름) 첫 마디가 그 클래스다
        rest = o[len(have[up]) + 1:] if up in have and o.startswith(have[up] + "$") else "" if up in have else o.partition("$")[2] if "$" not in up else o.rpartition("$")[2]
        s = "_".join(x for x in rest.split("$") if x and x not in ("inlined", "default"))
        s = "_" + s if s[:1].isdigit() else s
        if word(s):
            out[c] = (s, how.get(c, "written"))
    for c in ks.values():                                      # 동반 객체: 이름을 따로 지은 드문 경우(Key · Default)와 가릴 수 없다
        if c.meta is not None and c.meta.companion:
            kid = f"{c.name}${c.meta.companion}"
            if kid in ks and kid not in out and gone_class(c.meta.companion):
                out[kid] = ("Companion", "near")
    return out


def _clean(orig: str) -> str:
    """com.x.TextViewKt$addListener$2 → com.x.TextViewKt_addListener_2: 바깥 클래스가 없어진 안쪽 클래스"""
    p, _, s = orig.rpartition(".")
    return (p + "." if p else "") + "_".join(x for x in s.split("$") if x and x not in ("inlined", "default"))


def _classes(ks: dict, names: Names, have: dict, how: dict, packs: dict) -> None:
    """have: 원래 이름을 아는 클래스 · how: 그 근거 (적지 않은 것은 "written") · packs: 이름이 바뀐 꾸러미 → 원래 꾸러미"""
    byfile, nested = _by_file(ks, have), _nested(ks, have, how)
    used = {c for c in ks if "$" not in c}
    for c in sorted(ks):
        if "$" in c:
            if c in nested:
                names.classes[c] = nested[c]
            continue
        p, _, s = c.rpartition(".")
        home = packs.get(p, p)
        if c in have and gone_class(s):
            new, why = _clean(have[c]).rpartition(".")[2], how.get(c, "written")
            home = have[c].rpartition(".")[0] or home if libnames.gone_package(p) or not p else p
        elif c in byfile:
            new, why = byfile[c]
        elif home != p:                                        # R8 이 스스로 만든 클래스(람다)도 그것을 쓰는 클래스와 같은 꾸러미에 둔 것이다
            new, why = s, "package"
        else:
            continue
        full = f"{home}.{new}" if home else new
        if not word(new) or full == c:
            continue
        if full in used:                                       # 이미 있는 이름과 겹치면 지금 이름을 덧붙인다
            full, why = f"{full}_{s}", "near"
            if full in used:
                continue
        used.add(full)
        names.classes[c] = (full, why)
    # 안쪽 클래스는 바깥 클래스의 새 이름 아래에 놓는다
    seen: set = set()
    for c in sorted((c for c in names.classes if "$" in c), key=lambda x: x.count("$")):
        head, _, last = c.rpartition("$")
        full = names.now(head) + "$" + names.classes[c][0]
        if full in seen or full in ks:
            full += "_" + last
        seen.add(full)
        names.classes[c] = (full, names.classes[c][1])


# ---------------------------------------------------------------------------- 메서드 · 필드
def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def _accessors(p) -> tuple[str, str]:
    """속성의 꺼내는 · 넣는 메서드 이름"""
    if p.startswith("is") and len(p) > 2 and not p[2].islower():
        return p, "set" + p[2:]
    return "get" + _cap(p), "set" + _cap(p)


def _from_meta(c: K, ks: dict, names: Names, say: dict, plain: bool) -> None:
    m = c.meta
    have, static = {(n, t) for n, t, _ in c.fields}, {(n, d, True) for n, d, fl in c.meths if fl & STATIC}
    for p in m.props:
        if not word(p.name) or not plain and gone(p.name):
            continue
        if p.field and p.field[0] != p.name and "$" not in p.field[0]:
            home = c
            if p.field[1] is None or p.field not in have:      # 동반 객체의 속성은 필드가 바깥 클래스에 있다
                up = ks.get(c.name.rpartition("$")[0])
                home = up if up is not None and p.field in {(n, t) for n, t, _ in up.fields} else None
            if home is not None:
                names.fields[(home.name, *p.field)] = (p.name, "meta")
        for sig, want in zip((p.get, p.set), _accessors(p.name)):
            if sig and sig[0] and sig[1] and gone(sig[0]) and sig[0] != want:
                # 값 클래스(value class)의 메서드는 값을 첫 인자로 받는 정적 메서드가 된다: getSeconds-impl(J)
                tail = "_impl" if c.kind == 1 and (*sig, True) in static and not sig[1].startswith("()") else ""
                say[(c.name, *sig)][(want + tail, "meta")] += 1
    if m.data and m.ctors:
        order = list(m.ctors[0][1]) if len(m.ctors) == 1 else list(max((x[1] for x in m.ctors), key=len))
        where = {p.field: p.name for p in m.props if p.field}
        made = [f for f in m.funs if f.made and f.desc and gone(f.name)]
        flat = [f for f in made if not f.params]
        for i, f in enumerate(flat):
            name = where.get(c.plain.get((f.name, f.desc)))
            at = order.index(name) if name in order else i if len(flat) == len(order) else -1
            if at >= 0:
                say[(c.name, f.name, f.desc)][(f"component{at + 1}", "meta")] += 1
        for f in made:
            if f.params and list(f.params) == order:
                say[(c.name, f.name, f.desc)][("copy", "meta")] += 1


def _families(ks: dict, say: dict, want: set | None = None) -> None:
    """물려받아 고쳐 쓴 메서드들은 원래 이름도 같다 → 한쪽에서 찾은 이름을 모두에게. want: 볼 (이름, 꼴)들. 없으면 모두"""
    want = {(n, d) for _, n, d in say} if want is None else want
    decl = defaultdict(set)                                    # 꼴이 같은 메서드를 적은 클래스들
    for c in ks.values():
        for n, d, fl in c.meths:
            if (n, d) in want and not fl & (STATIC | PRIVATE) and n[:1] != "<":
                decl[(n, d)].add(c.name)
    ups: dict = {}

    def above(name: str) -> frozenset:
        if name in ups:
            return ups[name]
        ups[name] = frozenset()                                # 돌고 도는 상속(어긋난 dex)에서 멈춘다
        c = ks.get(name)
        got = set()
        for u in c.ups if c is not None else ():
            got.add(u)
            got |= above(u)
        ups[name] = frozenset(got)
        return ups[name]

    for (n, d), cs in decl.items():
        if len(cs) < 2:
            continue
        root = {c: c for c in cs}

        def find(x):
            while root[x] != x:
                root[x] = root[root[x]]
                x = root[x]
            return x

        tops: dict = {}
        for c in cs:
            for u in above(c):
                if u in root:
                    root[find(c)] = find(u)
                elif u in ks and n[:1] != "<":
                    # 중간 클래스를 거쳐 만나는 경우: 같은 조상 아래의 두 클래스가 그 조상에는 없는 메서드를 가질 때는 남이다
                    tops.setdefault(u, c)
        fams = defaultdict(list)
        for c in cs:
            fams[find(c)].append(c)
        for f in fams.values():
            votes = Counter()
            for c in f:
                votes.update(say.get((c, n, d), ()))
            if votes:
                for c in f:
                    if (c, n, d) not in say or not say[(c, n, d)]:
                        for (name, how), k in votes.items():
                            say[(c, n, d)][(name, "kin")] += k
                    else:
                        for (name, how), k in votes.items():
                            if (name, how) not in say[(c, n, d)]:
                                say[(c, n, d)][(name, "kin")] += k


def _best(votes) -> str:
    """표가 가장 많은 이름"""
    return max(votes, key=votes.get)[0] if votes else ""


def _bridges(ks: dict, say: dict) -> set:
    """다리 메서드와 그것이 부르는 메서드는 이름이 같다 → 한쪽만 알면 다른 쪽에. 새로 이름이 붙은 (이름, 꼴)들"""
    new = set()
    for c in ks.values():
        for a, b in c.bridge.items():
            va, vb = say.get((c.name, *a)), say.get((c.name, *b))
            na = a[0] if not gone(a[0]) else _best(va)
            nb = b[0] if not gone(b[0]) else _best(vb)
            if na and not nb:
                say[(c.name, *b)][(na, "kin")] += 1
                new.add(b)
            elif nb and not na:
                say[(c.name, *a)][(nb.partition("-")[0], "kin")] += 1
                new.add(a)
    return new


_BIND = {"(Landroid/view/LayoutInflater;)": "inflate", "(Landroid/view/LayoutInflater;Ljava/lang/Object;)": "inflate", "(Landroid/view/LayoutInflater;Landroid/view/ViewGroup;Z)": "inflate",
         "(Landroid/view/LayoutInflater;Landroid/view/ViewGroup;ZLjava/lang/Object;)": "inflate", "(Landroid/view/View;)": "bind", "(Landroid/view/View;Ljava/lang/Object;)": "bind"}


def _templates(ks: dict, names: Names, say: dict) -> None:
    """도구가 틀대로 찍어 내는 코드: 메서드의 이름이 정해져 있다"""
    for c in ks.values():
        me, now = "L" + c.name.replace(".", "/") + ";", names.now(c.name).rpartition(".")[2]
        made: dict = {}
        if c.flags & ENUM:
            for n, d, fl in c.meths:
                if d == f"()[{me}" and fl & SYNTHETIC and fl & PRIVATE:
                    made[(n, d)] = "$values"
                elif fl & STATIC and not fl & SYNTHETIC and d.startswith("()Lkotlin/enums/"):
                    made[(n, d)] = "getEntries"
        elif c.src == now + ".java" and now.endswith("Binding") and now != "ViewDataBinding":
            for n, d, fl in c.meths:
                if fl & STATIC and d.endswith(")" + me) and (w := _BIND.get(d[:-len(me)])):
                    made[(n, d)] = w
        elif c.src == now + ".java" and now.endswith("Factory") and "_" in now:
            of, _, what = now[:-7].rpartition("_")             # LoginViewModel_ → 생성자 · NetModule_ProvideApi → 모듈의 provideApi
            for n, d, fl in c.meths:
                if fl & STATIC and not fl & SYNTHETIC:
                    ret = names.now(d.rpartition(")")[2][1:-1].replace("/", ".")).rpartition(".")[2]
                    if d.endswith(")" + me):
                        made[(n, d)] = "create"
                    elif not what and ret == of.replace("_", "$") or not what and ret == of:
                        made[(n, d)] = "newInstance"
                    elif what and word(what):
                        made[(n, d)] = what[:1].lower() + what[1:]
        elif c.src == now + ".java" and now.endswith("_MembersInjector"):
            for key, (_, f, t) in c.puts.items():
                host = key[1][2:].split(";")[0].replace("/", ".")
                f = names.fields.get((host, f, t), (f if not gone(f) else "",))[0]
                if f:
                    made[key] = "inject" + _cap(f)
        for (n, d), w in made.items():
            if gone(n) and not say.get((c.name, n, d)):
                say[(c.name, n, d)][(w, "made")] += 1


def _defaults(ks: dict, say: dict) -> None:
    """f$default(…, 비트, 표식) 은 f(…) 의 짝이다: 받는 것이 같은 메서드가 하나뿐이면 그 이름을 따른다"""
    tail = "Ljava/lang/Object;)"
    for c in ks.values():
        todo = [(n, d) for n, d, fl in c.meths if fl & STATIC and fl & SYNTHETIC and gone(n) and tail in d and not say.get((c.name, n, d))]
        if not todo:
            continue
        me = "L" + c.name.replace(".", "/") + ";"
        bydesc = defaultdict(list)
        for n, d, fl in c.meths:
            if not fl & SYNTHETIC and n[:1] != "<":
                bydesc[d if fl & STATIC else f"({me}{d[1:]}"].append((n, d))
        for n, d in todo:
            head, _, ret = d.partition(tail)
            while head.endswith("I") and not (got := bydesc.get(f"{head[:-1]}){ret}")) and head[:-1].endswith("I"):
                head = head[:-1]                               # 인자가 32개를 넘으면 비트가 둘이다
            if not head.endswith("I") or not got or len(got) != 1:
                continue
            (m, md), = got
            name = m if not gone(m) else _best(say.get((c.name, m, md)))
            if name:
                say[(c.name, n, d)][(f"{name}$default", "kin")] += 1


def _library(app: Path | None, ks: dict, names: Names, have: dict, how: dict, packs: dict):
    """공개 라이브러리 사전과 견준다. 찾은 것을 have · how · packs 에 더하고, 메서드를 맞출 Match 를 돌려준다"""
    m = libnames.Match(ks, names, ("written", "file", "lib"), gone, gone_class, SYN)
    if not m.lib:
        return None
    if more := m.packages(packs):
        packs.update(more)
        names.classes.clear()
        _classes(ks, names, have, how, packs)
    for c, o in have.items():                                  # 안쪽 클래스의 이름을 사전에 적힌 꼴로
        if o in m.lib and c in names.classes:
            names.classes[c] = (o, "written")
    need = m.libraries()
    for _, d in dexread.open_all(app) if app is not None and need else ():
        for k in d.classes():
            if k.name in need and not (t := ks[k.name].toks):
                for x in d.members(k)[1]:
                    if x.code:
                        _, n, p = d.method(x.idx)
                        t[(n, d.desc(p))] = libnames.tokens(d, x.code)
    m.classes()
    for c, (o, why) in names.classes.items():
        if why == "lib":
            have[c], how[c] = o, "lib"
    return m


def _methods(ks: dict, names: Names, fns: dict, lib) -> None:
    say: dict = defaultdict(Counter)
    for (c, n, d), votes in fns.items():
        if c in ks and gone(n):
            for fn, k in votes.items():
                say[(c, n, d)][(fn, "written")] += k
    # 속성 이름은 지워지지 않고 남는다: id · x 처럼 본디 짧은 이름도 그대로 믿는다. 속성 이름까지 바꾸는 도구로 만든 앱이면 짧은 이름이 대부분이다
    props = [gone(p.name) for c in ks.values() if c.meta is not None for p in c.meta.props]
    plain = sum(props) < 0.3 * len(props)
    for c in ks.values():
        if c.meta is not None:
            _from_meta(c, ks, names, say, plain)
    if lib is not None:
        sure = {k: _best(v) for k, v in say.items() if v}
        first = set(sure)
        ms, fs = lib.members(sure)
        for k in first - set(sure):                            # 사전이 맞는 것
            del say[k]
        for k, w in ms.items():
            if k not in say:
                say[k][(w, "lib")] += 1
        for k, w in fs.items():
            names.fields.setdefault(k, (w, "lib"))
    _templates(ks, names, say)
    _families(ks, say)
    for _ in range(3):
        new = _bridges(ks, say)
        if not new:
            break
        _families(ks, say, new)
    _defaults(ks, say)
    rank = {"written": 0, "meta": 1, "lib": 2, "made": 3, "kin": 4}
    for (c, n, d), votes in say.items():
        by = Counter()
        for (fn, _), k in votes.items():
            by[fn] += k
        (best, k), *rest = by.most_common(2)
        if rest and k < 4 * rest[0][1]:
            names.clash += 1
            continue
        names.methods[(c, n, d)] = (best, min((how for fn, how in votes if fn == best), key=rank.get))
    # 한 클래스에 이름 · 꼴이 같은 메서드가 둘일 수 없다
    for c in ks.values():
        used = {(n, d) for n, d, _ in c.meths if (c.name, n, d) not in names.methods}
        for n, d, _ in c.meths:
            got = names.methods.get((c.name, n, d))
            if got is None:
                continue
            if (got[0], d) in used:
                del names.methods[(c.name, n, d)]
                names.clash += 1
            else:
                used.add((got[0], d))
        seen = {n for n, t, _ in c.fields if (c.name, n, t) not in names.fields}
        for n, t, _ in c.fields:
            got = names.fields.get((c.name, n, t))
            if got is not None:
                if got[0] in seen:
                    del names.fields[(c.name, n, t)]
                else:
                    seen.add(got[0])


def solve(app: Path | None, ks: dict | None = None) -> Names:
    ks = gather(app) if ks is None else ks
    first, names, clash, how = Names(), Names(), [], {}
    have, fns = _written(ks, clash)
    have.update(_kotlin(ks, have))
    names.clash = len(clash)
    packs = _packages(ks, have)
    _classes(ks, first, have, how, packs)
    lib = _library(app, ks, first, have, how, packs)
    names.packs, names.placed = packs, _between(ks, packs)
    _classes(ks, names, have, how, packs | names.placed)
    names.short = true_short([*ks, *(o + "." for o in packs.values())])
    there = {c.rpartition(".")[0] for c in ks if "$" not in c} - set(packs)
    names.unnamed = sorted({names.placed.get(p) or _erased(p, names.short) for p in there} - {""})
    _methods(ks, names, fns, lib)
    return names
