"""공개 라이브러리의 이름 사전으로, 앱에 함께 묶여 이름이 지워진 라이브러리의 메서드 이름을 되찾는다.

AndroidX · Kotlin · OkHttp 같은 라이브러리는 누구나 원본을 볼 수 있다. 이름이 남은 앱에서 "클래스마다 어떤 메서드가 어떤 꼴로 있고
그 안에서 어떤 글자 · 어떤 안드로이드 함수를 쓰는지"를 뽑아 사전(data/libnames.xz)으로 만들어 두고, 지워진 앱의 같은 클래스와 견준다.

같은 클래스인지: 이름을 이미 안다 (nameclues 가 소스 파일 이름 등으로 찾았거나 지워지지 않았다). 모르면 같은 파일의 후보 가운데 짜임새가 맞는 하나.
같은 메서드인지:  꼴(받는 것 · 돌려주는 것)이 같은 것끼리만 견준다.
                  여럿이면 R8 의 버릇을 쓴다: 한 클래스 안에서는 원래 이름의 글자 차례대로 a, b, c 를 붙인다.
                  수가 다르면(쓰지 않는 것은 지워진다) 안에서 쓰는 글자 · 안드로이드 함수가 닮은 것만 받아들인다.
틀린 이름은 없는 이름보다 나쁘다: 둘 이상이 비슷하게 맞으면 붙이지 않는다.

  load() → {클래스: Lib}
  Match(앱의 클래스들, 이름표, 믿는 근거, 이름이 지워졌는지 보는 함수들)
    .packages()  이름이 지워진 꾸러미 → 원래 꾸러미 (retrofit2.http 처럼 소스 파일 이름의 묶음으로 안다)
    .classes()   이름표에 "lib" 근거로 적는다
    .members()   메서드와 필드의 원래 이름"""
from __future__ import annotations

import lzma
import zlib
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

from .dexread import ENUM, INTERFACE, NATIVE, STATIC, SYNTHETIC

ANNOTATION = 0x2000
DATA = Path(__file__).with_name("data") / "libnames.xz"
PLATFORM = ("Ljava/", "Ljavax/", "Landroid/", "Lorg/json/", "Lorg/xml", "Lorg/w3c/", "Ldalvik/")
NOT_PLATFORM = ("Landroid/support/", "Landroid/databinding/", "Landroid/arch/")
_A = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_B = {c: i for i, c in enumerate("0123456789" + _A)}


def order(name: str) -> tuple:
    """R8 이 이름을 매긴 차례: a … z, A … Z, a0, b0 … (첫 글자가 가장 자주 바뀐다)"""
    return len(name), [_B.get(c, 99) for c in name[:0:-1]], _B.get(name[:1], 99)


def token(s: str) -> int:
    """글자 · 함수 이름 하나 → 2바이트 수"""
    return zlib.crc32(s.encode("utf-8", "replace")) & 0xFFFF


def tokens(d, code: int, limit: int = 12) -> tuple:
    """메서드가 쓰는 글자와 자바 · 안드로이드 함수. 이름을 지워도 그대로 남는 것들이다"""
    out = []
    for at, op in d.walk(ins := d.code(code)[2]):
        if op == 0x1A or op == 0x1B:
            s = d.text(ins[at + 1] | (ins[at + 2] << 16 if op == 0x1B else 0))
            if len(s) > 2 and s != "<this>" and not s.startswith("$this$"):      # 코틀린 판마다 다르게 적는 것
                out.append(token(s))
        elif 0x6E <= op <= 0x72 or 0x74 <= op <= 0x78:
            c, n, _ = d.method(ins[at + 1])
            if c.startswith(PLATFORM) and not c.startswith(NOT_PLATFORM) and n != "<init>":
                out.append(token(c + n))
    got = Counter(out)
    return tuple(t for t, _ in sorted(got.items(), key=lambda x: (x[1], x[0]))[:limit])


class Lib:
    """사전의 클래스 하나"""
    __slots__ = ("name", "src", "flags", "ups", "meths", "fields")

    def __init__(self, name, src, flags, ups):
        self.name, self.src, self.flags, self.ups = name, src, flags, ups
        self.meths, self.fields = [], []                       # (이름, 꼴, 정적인가, 판들, 토큰들, 적힌 그대로의 이름) · (이름, 종류, 정적인가)


@lru_cache(maxsize=1)
def load(path: Path = DATA) -> dict:
    """글로 된 사전: T 종류표 · C 클래스 · m/s 메서드 · f/g 필드"""
    try:
        text = lzma.decompress(path.read_bytes()).decode("utf-8")
    except (OSError, lzma.LZMAError):
        return {}
    types, out, cur = [], {}, None
    for l in text.split("\n"):
        k, _, v = l.partition(" ")
        if k == "T":
            types.append(v)
        elif k == "C":
            n, src, fl, *ups = v.split(" ")
            cur = out[types[int(n)]] = Lib(types[int(n)], src if src != "-" else "", int(fl), tuple(types[int(u)] for u in ups))
        elif k in ("m", "s") and cur is not None:
            n, d, vs, *tk = v.split(" ")
            cur.meths.append((n.replace("-", "_"), types[int(d)], k == "s", int(vs), tuple(int(tk[0][i:i + 4], 16) for i in range(0, len(tk[0]), 4)) if tk else (), n))
        elif k in ("f", "g") and cur is not None:
            n, t = v.split(" ")
            cur.fields.append((n, types[int(t)], k == "g"))
    return out


def dump(libs: dict, path: Path) -> int:
    types: dict = {}

    def ty(t):
        return types.setdefault(t, len(types))
    body = []
    for n in sorted(libs):
        c = libs[n]
        body.append(f"C {ty(n)} {c.src or '-'} {c.flags}" + "".join(f" {ty(u)}" for u in c.ups))
        for _, d, st, vs, tk, m in sorted(c.meths):
            body.append(f"{'s' if st else 'm'} {m} {ty(d)} {vs}" + (" " + "".join(f"{t:04x}" for t in tk) if tk else ""))
        for f, t, st in sorted(c.fields):
            body.append(f"{'g' if st else 'f'} {f} {ty(t)}")
    data = lzma.compress("\n".join([f"T {t}" for t in types] + body).encode("utf-8"), preset=9 | lzma.PRESET_EXTREME)
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(data)
    return len(data)


def plain(name: str) -> str:
    """사전에 적는 이름: 컴파일러가 덧붙인 꼬리를 뗀다
    flatten$lambda$3$SequencesKt → flatten$lambda (번호는 판마다 다르다) · setCode$okhttp → setCode (모듈 이름)"""
    at = name.find("$lambda")
    if at > 0:
        return name[:at + 7]
    head, _, tail = name.partition("$")
    return head if head and tail and tail not in ("default", "annotations", "delegate") and "$" not in tail else name


# ---------------------------------------------------------------------------- 견주기
class Reader:
    """앱의 꼴을 원래 클래스 이름으로 고쳐 읽는다. 이름을 모르는 클래스는 "?" 로 둔다"""

    def __init__(self, now, sure):
        self.now, self.sure, self.memo = now, sure, {}         # now(클래스) → 새 이름 · sure(클래스) → 믿어도 되는가

    def type(self, t: str) -> str:
        n = len(t) - len(t.lstrip("["))
        if t[n:n + 1] != "L":
            return t
        c = t[n + 1:-1].replace("/", ".")
        return t[:n] + ("L" + self.now(c).replace(".", "/") + ";" if self.sure(c) else "?")

    def desc(self, d: str) -> str:
        if d in self.memo:
            return self.memo[d]
        out, i = ["("], 1
        while i < len(d):
            if d[i] == ")":
                out.append(")")
                i += 1
                continue
            j = _end(d, i)
            out.append(self.type(d[i:j]))
            i = j
        self.memo[d] = r = "".join(out)
        return r


def _end(d: str, i: int) -> int:
    """i 에서 시작하는 종류 하나가 끝나는 자리. 어긋난 dex 의 꼴에서는 끝까지"""
    j = i
    while d[j:j + 1] == "[":
        j += 1
    if d[j:j + 1] == "L":
        return d.find(";", j) + 1 or len(d)
    return min(j + 1, len(d))


@lru_cache(maxsize=200_000)
def _parts(d: str) -> tuple:
    out, i = [], 1
    while i < len(d):
        if d[i] == ")":
            i += 1
            out.append(")")
            continue
        j = _end(d, i)
        out.append(d[i:j])
        i = j
    return tuple(out)


def same_desc(a: str, b: str) -> bool:
    """a: 앱 쪽(모르는 클래스는 ?), b: 사전 쪽"""
    if "?" not in a:
        return a == b
    x, y = _parts(a), _parts(b)
    return len(x) == len(y) and all(p == q or p.endswith("?") and q.startswith(p[:-1]) and q[len(p) - 1:len(p)] == "L" and not q[len(p) - 1:].startswith(("Ljava/", "Landroid/")) for p, q in zip(x, y))


def like(a, b) -> float:
    """토큰이 닮은 정도 0~1. 한쪽이라도 비었으면 -1 (알 수 없다)"""
    if not a or not b:
        return -1.0
    a, b = set(a), set(b)
    return len(a & b) / min(len(a), len(b))


def chain(pairs: list, m: int, need: float) -> dict:
    """차례를 지키는 짝짓기 가운데 점수의 합이 가장 큰 것: pairs[i] = {사전의 자리: 점수} · m = 사전의 크기
    그 짝을 쓰지 않는 어떤 짝짓기보다 need 넘게 나은 짝만 → {i: 사전의 자리}. 꼴이 맞는 짝만 들고 있어 큰 클래스도 빠르다"""
    n = len(pairs)
    sf, undo, back = [0.0] * (m + 1), [()] * n, [{}] * n       # sf[x]: 뒤쪽 줄에서 x 번째부터의 것으로 얻는 점수
    for i in range(n - 1, -1, -1):
        new = {j: c + sf[j + 1] for j, c in pairs[i].items()}
        back[i], saved = new, []
        for j, v in new.items():
            x = j
            while x >= 0 and sf[x] < v:
                saved.append((x, sf[x]))
                sf[x] = v
                x -= 1
        undo[i] = saved
    pf, out = [0.0] * (m + 1), {}                              # pf[x]: 앞쪽 줄에서 x 번째 앞의 것으로 얻는 점수
    for i in range(n):
        for x, v in reversed(undo[i]):
            sf[x] = v
        if not pairs[i]:
            continue
        with_j = sorted(((pf[j] + v, j) for j, v in back[i].items()), reverse=True)
        rest = max(max(map(float.__add__, pf, sf)), with_j[1][0] if len(with_j) > 1 else 0.0)
        if with_j[0][0] - rest >= need:
            out[i] = with_j[0][1]
        for j, v in [(j, pf[j] + c) for j, c in pairs[i].items()]:
            x = j + 1
            while x <= m and pf[x] < v:
                pf[x] = v
                x += 1
    return out


def fits(a, b) -> float:
    """꼴이 같은 두 메서드의 점수. 쓰는 글자가 뚜렷이 다르면 0 (다른 메서드다)"""
    s = like(a, b)
    if s < 0:
        return 0.21 if a or b else 0.25
    w = min(3, len(a), len(b))
    return max((2 * s - 0.6) * w, 0.21 if w < 3 or s >= 0.2 else 0.0)


def made(name: str) -> bool:
    """컴파일러가 만든 것(SYNTHETIC)이지만 앱이 많이 불러 사전에 두는 것"""
    return name.endswith("$default") or name in ("box-impl", "unbox-impl")


def _place(m: tuple) -> tuple:
    """R8 이 차례를 매기는 기준: 이름, 이름이 같으면 돌려주는 것, 그다음 받는 것"""
    head, _, ret = m[1].rpartition(")")
    return m[5], ret, head


def alike(toks: list, pairs: list, theirs: list) -> dict:
    """차례를 믿을 수 없을 때: 꼴이 서로에게 하나뿐이거나, 쓰는 글자가 가장 닮은 짝이 뚜렷할 때만"""
    cols = Counter(j for p in pairs for j in p)
    out, best = {}, {}
    for i, p in enumerate(pairs):
        if len(p) == 1 and cols[j := next(iter(p))] == 1:
            out[i] = j
            continue
        s = sorted(((like(toks[i], theirs[j]), j) for j in p), reverse=True)
        if s and s[0][0] >= 0.5 and (len(s) < 2 or s[0][0] - s[1][0] >= 0.34):
            best.setdefault(s[0][1], []).append((s[0][0], i))
    for j, xs in best.items():
        xs.sort(reverse=True)
        if len(xs) < 2 or xs[0][0] - xs[1][0] >= 0.34:
            out[xs[0][1]] = j
    return out


def _variant(rows: list, descs: Counter) -> int:
    """사전에는 여러 판이 겹쳐 있다: 앱의 메서드 꼴을 가장 많이 담은 판 (비트). 같으면 작은 판"""
    seen = Counter()
    size = Counter()
    for _, d, _, vs, *_ in rows:
        bit = 1
        while bit <= vs:
            if vs & bit:
                seen[bit] += d in descs
                size[bit] += 1
            bit <<= 1
    return max(seen, key=lambda b: (seen[b], -size[b])) if seen else 0


OBJECT = {("equals", "(Ljava/lang/Object;)Z"), ("hashCode", "()I"), ("toString", "()Ljava/lang/String;"), ("clone", "()Ljava/lang/Object;"), ("finalize", "()V")}


def members(k, lib: Lib, rd: Reader, gone, known: dict, origin=lambda n, d: "", over=frozenset(), stay=OBJECT, ordered=True) -> dict:
    """클래스 하나 → {(이름, 꼴): 원래 이름}
    known: 이미 확실한 메서드 {(이름, 꼴): 원래 이름} — 차례의 기준점이 된다
    origin(이름, 꼴): 그 메서드를 처음 선언한 위쪽 클래스. 자기가 처음이면 "", 인터페이스면 None
      R8 은 위쪽 클래스부터 이름을 매기므로 차례는 처음 선언한 곳이 같은 것끼리만 지켜진다. 인터페이스의 것은 여러 구현을 묶어 따로 매긴다
    over: 사전에서 위쪽 클래스의 것을 고쳐 쓴 메서드 {(이름, 꼴)} · stay: 자바 · 안드로이드의 것을 고쳐 써서 이름이 지워질 수 없는 메서드
    ordered: 이 앱이 이름을 차례대로 매겼는가"""
    taken = {(n, rd.desc(d)) for n, d, _ in k.meths if not gone(n)} | {(w, rd.desc(d)) for (_, d), w in known.items()}
    groups = defaultdict(list)
    for n, d, fl in k.meths:
        if n[:1] != "<" and gone(n) and not fl & NATIVE:
            groups[origin(n, d) if ordered else None].append((n, d, bool(fl & STATIC), bool(fl & SYNTHETIC)))
    if all((n, d) in known for rows in groups.values() for n, d, _, _ in rows):
        return {}
    seen = Counter((rd.desc(d)) for rows in groups.values() for _, d, _, _ in rows)
    bit = _variant(lib.meths, seen)
    theirs = sorted((m for m in lib.meths if (m[0], m[1]) not in stay), key=_place)
    bykind = defaultdict(list)
    for j, m in enumerate(theirs):
        bykind[(m[2], made(m[5]))].append((j, m))
    out: dict = {}
    for first, rows in groups.items():
        rows.sort(key=lambda x: order(x[0]))
        pairs = []
        for n, d, st, syn in rows:
            dd, sure = rd.desc(d), known.get((n, d))
            got = {}
            for j, m in bykind.get((st, syn), ()):
                if not same_desc(dd, m[1]):
                    continue
                if sure is not None:
                    if m[0] == sure:
                        got[j] = 3.0
                elif (m[0], dd) not in taken and (first != "" or (m[0], m[1]) not in over):
                    c = fits(k.toks.get((n, d), ()), m[4])
                    if c:
                        got[j] = c + (0.25 if m[3] & bit else 0.0)
            pairs.append(got)
        if first is None:
            found = alike([k.toks.get((n, d), ()) for n, d, _, _ in rows], pairs, [m[4] for m in theirs])
        else:
            found = chain(pairs, len(theirs), 0.2)
        for i, j in found.items():
            n, d, _, _ = rows[i]
            if (n, d) not in known:
                out[(n, d)] = theirs[j][0]
    return out


_DULL = {"()V", "()I", "()Z", "()Ljava/lang/String;", "()Ljava/lang/Object;", "()J", "()F", "(I)V", "(Z)V", "(Ljava/lang/Object;)V", "(Ljava/lang/Object;)Ljava/lang/Object;"}


def gone_package(p: str) -> bool:
    """이름이 지워진 마디가 있는 꾸러미인가"""
    return any(len(x) <= 2 or len(x) == 3 and any(c.isdigit() for c in x) for x in p.split(".")) if p else False


def class_like(k, lib: Lib, rd: Reader, gone) -> tuple[float, float]:
    """앱의 클래스 하나와 사전의 클래스 하나가 닮은 정도 → (점수, 얻을 수 있던 가장 큰 점수). 다른 갈래(인터페이스 · enum · 주석)면 (-1, 0)"""
    if (k.flags ^ lib.flags) & (INTERFACE | ENUM | ANNOTATION):
        return -1.0, 0.0
    got = top = 0.0
    ups = {u for u in k.ups if rd.sure(u)}
    for u in ups:
        top += 1.5
        got += 1.5 if rd.now(u) in lib.ups else -1.5
    if len(k.ups) != len(lib.ups):
        got -= 0.5 * abs(len(k.ups) - len(lib.ups))
    names, left = {(m[0], m[2]) for m in lib.meths}, Counter((m[1], m[2]) for m in lib.meths)
    for n, d, fl in k.meths:
        if n[:1] == "<":
            continue
        st, dd = bool(fl & STATIC), rd.desc(d)
        if fl & SYNTHETIC:                                     # access$… 는 사전에 없다: 맞을 때만 더한다
            if left.get((dd, st)) and dd not in _DULL:
                left[(dd, st)] -= 1
                got, top = got + 1.0, top + 1.0
            continue
        if not gone(n):
            hit = (n, st) in names
            top += 2
            got += 2 if hit else -1
            continue
        w = 0.3 if dd in _DULL else 1.0
        if "?" in dd:
            hit = next((x for x, c in left.items() if c and x[1] == st and same_desc(dd, x[0])), None)
            w = 0.6
        else:
            hit = (dd, st) if left.get((dd, st)) else None
        top += w
        if hit:
            left[hit] -= 1
            got += w
        else:
            got -= w
    mine, theirs = Counter(rd.type(t) for _, t, fl in k.fields), Counter(t for _, t, _ in lib.fields)
    for t, c in mine.items():
        if "?" not in t:
            top += 0.4 * c
            got += 0.4 * (min(c, theirs[t]) - max(0, c - theirs[t]))
    tk = {t for v in k.toks.values() for t in v}
    if tk:
        both = len(tk & {t for m in lib.meths for t in m[4]})
        top += min(6, len(tk))
        got += min(6, both) - 0.4 * min(6, len(tk) - both)
    return got, top


class Match:
    def __init__(self, ks: dict, names, trust: tuple, gone, gone_class, syn: str):
        self.ks, self.names, self.trust, self.gone, self.gone_class, self.syn = ks, names, trust, gone, gone_class, syn
        self.lib = load()
        self.byup: dict = defaultdict(list)                    # 꾸러미 · 바깥 클래스 → 그 안의 사전 클래스들
        self.deep: dict = defaultdict(list)                    # 꾸러미 → 그 안의 안쪽 클래스들
        for n in self.lib:
            self.byup[self.up(n)].append(n)
            if "$" in n:
                self.deep[n.split("$")[0].rpartition(".")[0] + "."].append(n)

    @staticmethod
    def up(name: str) -> str:
        """담고 있는 것: 안쪽 클래스는 바깥 클래스, 바깥 클래스는 꾸러미. 이름 없는 안쪽 클래스(A$b$1)는 이름 전체의 차례로 놓이므로 맨 바깥 클래스 아래에 둔다"""
        head = name.split("$")[0]
        return head + "$" if "$" in name else name.rpartition(".")[0] + "."

    def sure(self, c: str) -> bool:
        if c in self.names.classes:
            return self.names.classes[c][1] in self.trust
        head, sep, last = c.rpartition("$")
        if sep and head and head in self.ks:
            return self.sure(head) and not self.gone_class(last)
        return c not in self.ks or not self.gone_class(c.rpartition(".")[2])

    def packages(self, known) -> dict:
        """이름이 지워진 꾸러미 → 원래 꾸러미. 그 안의 소스 파일 이름이 모두 한 꾸러미의 것이고, 짜임새가 같은 클래스가 있을 때만. known: 이미 이름을 아는 꾸러미들"""
        packs, where, bysrc = defaultdict(list), defaultdict(set), defaultdict(list)
        for c, k in self.ks.items():
            if "$" not in c:
                packs[c.rpartition(".")[0]].append(k)
        for n, t in self.lib.items():
            if t.src and "$" not in n:
                q = n.rpartition(".")[0]
                where[t.src].add(q)
                bysrc[(q, t.src)].append(t)
        rd, votes = Reader(self.names.now, self.sure), {}
        for p, cs in packs.items():
            if p in known or not gone_package(p):
                continue
            files = {k.src for k in cs if k.src and k.src != self.syn and k.src != "SourceFile"}
            got = Counter(q for s in files for q in where.get(s, ()) if q not in packs)
            (q, n), *rest = got.most_common(2) or [("", 0)]
            if not n or n < 0.8 * len(files) or rest and rest[0][1] == n:
                continue
            like_it = [x for k in cs for t in bysrc.get((q, k.src), ()) for x in [class_like(k, t, rd, self.gone)] if x[0] >= 0.6 * x[1]]
            if len(files) >= 3 or any(got > 0 for got, _ in like_it):
                votes.setdefault(q, []).append(p)
        return {ps[0]: q for q, ps in votes.items() if len(ps) == 1}

    def libraries(self) -> set:
        """사전에 있는 꾸러미의 클래스들 (토큰을 읽어 둘 것)"""
        packs = {p for p in self.byup if p.endswith(".")}
        return {c for c, k in self.ks.items() if self.names.now(c.split("$")[0]).rpartition(".")[0] + "." in packs and k.src != self.syn}

    def classes(self) -> int:
        """이름을 모르는 라이브러리 클래스를 사전의 클래스와 짝짓는다. 하나를 알면 그것이 나오는 꼴도 읽히므로 새로 찾는 것이 없을 때까지 되풀이한다"""
        total = 0
        for _ in range(4):
            got = self._round(False) + self._round(True)
            total += got
            if not got:
                break
        return total

    def _round(self, inner: bool) -> int:
        rd, found = Reader(self.names.now, self.sure), 0
        groups = defaultdict(list)
        for c, k in self.ks.items():
            if ("$" in c) != inner or k.src == self.syn:
                continue
            if inner:
                head = c.split("$")[0]
                if self.sure(head):
                    groups[self.names.now(head) + "$"].append(c)
            else:
                groups[self.names.now(c).rpartition(".")[0] + "."].append(c)
        for up, cs in groups.items():
            theirs = self.byup.get(up)
            if not theirs:
                continue
            taken = {self.names.now(c) for c in cs if self.sure(c) and self.names.now(c) in self.lib}
            todo = [c for c in cs if self.gone_class(c.replace("$", ".").rpartition(".")[2]) and not (self.sure(c) and self.names.now(c) in self.lib)]
            files = {self.ks[c].src for c in todo}
            free = [t for t in theirs if t not in taken and (inner or not self.lib[t].src or self.lib[t].src in files or "" in files)]
            if not inner:                                      # 바깥 클래스와 떨어져 홀로 이름이 매겨진 안쪽 클래스 (Job$DefaultImpls)
                free += [t for t in self.deep[up] if self.lib[t].src in files and t not in taken]
            if not todo or not free:
                continue
            if inner:                                          # 안쪽 클래스의 이름은 바깥 클래스마다 따로 매긴다
                todo.sort(key=lambda c: [order(x) for x in c.split("$")[1:]])
            else:
                todo.sort(key=lambda c: order(c.rpartition(".")[2]))
            found += self._pair(todo, sorted(free), rd, up)
        return found

    def _pair(self, todo: list, free: list, rd: Reader, up: str) -> int:
        bysrc = defaultdict(list)
        for j, t in enumerate(free):
            bysrc[self.lib[t].src].append(j)
        pairs: list = [{} for _ in todo]
        for i, c in enumerate(todo):
            k = self.ks[c]
            cand = bysrc.get(k.src, []) if k.src else range(len(free))
            for j in cand:
                t = free[j]
                if up.endswith("$"):                           # 안쪽 클래스: 이름이 있는지 없는지가 같아야 한다
                    if k.called is not None and (k.called == "") != t.rpartition("$")[2].isdigit():
                        continue
                    if t.count("$") < c.count("$"):
                        continue
                    least = 0.0
                elif "$" in t:                                 # 홀로 떨어진 안쪽 클래스: 드문 일이라 뚜렷할 때만
                    if k.called is not None or t.rpartition("$")[2].isdigit():
                        continue
                    least = 2.5
                else:
                    least = 0.0
                got, top = class_like(k, self.lib[t], rd, self.gone)
                if got > least and got >= 0.5 * top:
                    pairs[i][j] = got
        out = chain(pairs, len(free), 1.0)
        done = 0
        used = set(out.values())
        for i, c in enumerate(todo):                           # 차례를 어기지만 짜임새로는 하나뿐인 것
            if i in out:
                continue
            rows = sorted(((s, j) for j, s in pairs[i].items() if j not in used), reverse=True)
            if rows and rows[0][0] >= 4 and rows[0][0] - (rows[1][0] if len(rows) > 1 else 0) >= 3:
                out[i] = rows[0][1]
                used.add(rows[0][1])
        for i, j in out.items():
            self.names.classes[todo[i]] = (free[j], "lib")
            done += 1
        return done

    def _tops(self, c: str) -> tuple[dict, set]:
        """위쪽 클래스들이 선언한 메서드 → ({(이름, 꼴): 가장 위의 클래스}, 인터페이스에 선언된 {(이름, 꼴)})"""
        if c in self.tops:
            return self.tops[c]
        self.tops[c] = {}, set()                               # 돌고 도는 상속에서 멈춘다
        k = self.ks.get(c)
        cls, itf = {}, set()
        if k is not None and k.flags & INTERFACE:
            itf = {(n, d) for n, d, fl in k.meths if not fl & STATIC}
        for u in k.ups if k is not None else ():
            up = self.ks.get(u)
            if up is None:
                continue
            a, b = self._tops(u)
            itf |= b
            mine = {(n, d) for n, d, fl in up.meths if not fl & (STATIC | 0x2) and n[:1] != "<"}
            if up.flags & INTERFACE:
                itf |= mine
            else:
                cls.update({x: u for x in mine})
                cls.update(a)
        self.tops[c] = cls, itf
        return cls, itf

    def _over(self, t: Lib) -> frozenset:
        """사전의 클래스가 위쪽에서 물려받아 고쳐 쓴 메서드들"""
        out, todo, seen = set(), list(t.ups), set()
        while todo:
            u = todo.pop()
            if u in seen or u not in self.lib:
                continue
            seen.add(u)
            todo += self.lib[u].ups
            out |= {(m[0], m[1]) for m in self.lib[u].meths if not m[2]}
        return frozenset(out)

    def _stay(self) -> set:
        """이 앱에서 이름이 남은 메서드들 가운데 여러 클래스에 똑같이 있는 것: 자바 · 안드로이드의 것을 고쳐 쓴 것이다"""
        n = Counter((n, d) for k in self.ks.values() for n, d, fl in k.meths if not fl & STATIC and n[:1] != "<" and not self.gone(n))
        return {x for x, c in n.items() if c >= 3} | OBJECT

    def _platform(self, c: str) -> bool:
        """위쪽에 자바 · 안드로이드의 클래스나 인터페이스가 있는가"""
        todo, seen = [c], set()
        while todo:
            x = todo.pop()
            k = self.ks.get(x)
            if k is None:
                return True
            if x not in seen:
                seen.add(x)
                todo += k.ups
        return False

    def _ordered(self, rd: Reader, known: list) -> bool:
        """이 앱은 한 클래스 안의 이름을 글자 차례대로 매겼는가 (R8). 꼴이 서로에게 하나뿐인 메서드들로 잰다"""
        good = bad = 0
        for c, k, t in known:
            mine, theirs = Counter(), Counter((m[1], m[2]) for m in t.meths)
            cls, itf = self._tops(c)
            rows = [(n, d, (rd.desc(d), bool(fl & STATIC))) for n, d, fl in k.meths if n[:1] != "<" and self.gone(n) and not fl & SYNTHETIC and (n, d) not in cls and (n, d) not in itf]
            mine.update(x[2] for x in rows)
            where = {(m[1], m[2]): _place(m) for m in t.meths}
            line = [where[key] for _, _, key in sorted(rows, key=lambda x: order(x[0])) if mine[key] == 1 and theirs[key] == 1]
            for a, b in zip(line, line[1:]):
                good, bad = good + (a <= b), bad + (a > b)
        return bad * 5 <= good or good + bad < 20

    def members(self, known: dict) -> tuple[dict, dict]:
        """({(클래스, 이름, 꼴): 원래 이름}, 필드). known: 앱에서 찾은 이름 {(클래스, 이름, 꼴): 이름}. 사전과 부딪히는 것은 known 에서 뺀다"""
        rd, ms, fs = Reader(self.names.now, self.sure), {}, {}
        self.tops: dict = {}
        mine = defaultdict(dict)
        for (c, n, d), w in known.items():
            mine[c][(n, d)] = w
        todo = [(c, k, self.lib[now]) for c, k in self.ks.items() if (now := self.names.now(c)) in self.lib and k.src != self.syn and self.sure(c)]
        ordered, stay = self._ordered(rd, todo), self._stay()
        depth: dict = {}

        def deep(c, seen=()):
            if c not in depth:
                k = self.ks.get(c)
                depth[c] = 1 + max((deep(u, (*seen, c)) for u in k.ups if u not in seen), default=0) if k is not None else 0
            return depth[c]
        for c, k, t in sorted(todo, key=lambda x: (deep(x[0]), x[0])):      # 위쪽 클래스부터
            keep, names = {}, {m[0] for m in t.meths}
            for (n, d), w in mine.get(c, {}).items():
                if any(m[0] == w and same_desc(rd.desc(d), m[1]) for m in t.meths):
                    keep[(n, d)] = w                           # 사전에도 그대로 있다
            cls, itf = self._tops(c)
            for n, d, fl in k.meths:                           # 고쳐 쓴 것은 위에서 찾은 이름 그대로다
                if (n, d) not in keep and not fl & STATIC and (n, d) in cls and (w := ms.get((cls[(n, d)], n, d))) is not None:
                    keep[(n, d)] = w
            m = members(k, t, rd, self.gone, keep, lambda n, d: None if (n, d) in itf else cls.get((n, d), ""), self._over(t), stay if self._platform(c) else OBJECT, ordered)
            for key, w in mine.get(c, {}).items():
                if key in keep or key not in m:
                    continue
                # 이름은 있는데 꼴이 다르다: 안에 펼쳐진 다른 함수의 이름이 적혀 있던 것이다
                # 속성 이름 그대로인 꺼내는 메서드(okhttp 의 socketFactory) · 값 클래스의 표시가 붙은 것(getSeconds-UwyO8pc)
                if w in names or w[:3] in ("get", "set") and m[key] == w[3:4].lower() + w[4:] or m[key].startswith(w + "_"):
                    del known[(c, *key)]
                else:
                    del m[key]
            ms.update({(c, *key): w for key, w in m.items()})
            fs.update({(c, *key): w for key, w in _fields(k, t, rd, self.gone).items()})
        return ms, fs


def _fields(k, lib: Lib, rd: Reader, gone) -> dict:
    """필드: 종류가 하나뿐일 때만 (필드의 차례는 소스에 적힌 차례라 사전에서 알 수 없다)"""
    mine, theirs = defaultdict(list), defaultdict(list)
    for n, t, fl in k.fields:
        mine[(rd.type(t), bool(fl & STATIC))].append((n, t))
    for n, t, st in lib.fields:
        theirs[(t, st)].append(n)
    return {rows[0]: theirs[key][0] for key, rows in mine.items() if len(rows) == 1 and len(theirs.get(key, ())) == 1 and gone(rows[0][0]) and "?" not in key[0]}
