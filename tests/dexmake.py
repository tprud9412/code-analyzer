"""시험용: 글로 적은 클래스들로 작은 dex 를 만든다. 코틀린 메타데이터(d1 · d2)도 만든다. (이름이 _test 로 끝나지 않으므로 시험으로 돌지 않는다)

  build([cls("com.x.a", src="Wallet.kt", fields=[("b", "I")], meths=[("c", "()I", 1, getter("com.x.a", "b", "I"))], notes=[("Lkotlin/Metadata;", {...})])]) → bytes
  apk(쓸 곳, dex, …)
  Body(명령들, 칸 수, 받는 칸 수, [(첫 자리, 길이, 받는 자리)])   칸 수나 try 를 정해야 하는 메서드

주석의 값: 글 · 수 · None · [여럿] · ("type", "Lx;") · ("method", 클래스, 이름, 꼴)
명령: 수(한 칸) 또는 ("f", 클래스, 이름, 종류) · ("m", 클래스, 이름, 꼴) · ("s", 글) · ("t", 종류): 번호 한 칸으로 바뀐다"""
import hashlib, struct, zipfile, zlib


class Body(list):
    def __init__(self, code, regs, ins, tries=()):
        super().__init__(code)
        self.regs, self.ins, self.tries = regs, ins, tries


def cls(name, src="", up="java.lang.Object", ifaces=(), fields=(), meths=(), notes=(), flags=0x11, mnotes=(), fnotes=()):
    return dict(name=name, src=src, up=up, ifaces=tuple(ifaces), fields=[(*f, 0x2)[:3] for f in fields], meths=[(*m, *(0x11, None)[len(m) - 2:]) for m in meths],
                notes=list(notes), flags=flags, mnotes=dict(mnotes), fnotes=dict(fnotes))


def slash(c):
    return "L" + c.replace(".", "/") + ";"


def getter(owner, field, typ):
    """return this.field"""
    wide, obj = typ in "JD", typ[0] in "L["
    op = 0x53 if wide else 0x54 if obj else 0x55 if typ == "Z" else 0x52
    return [op | 2 << 12, ("f", owner, field, typ), 0x10 if wide else 0x11 if obj else 0x0F]


def parts(desc):
    """(ILjava/lang/String;)V → (["I", "Ljava/lang/String;"], "V")"""
    out, i = [], 1
    while desc[i] != ")":
        j = i
        while desc[j] == "[":
            j += 1
        j = desc.index(";", j) + 1 if desc[j] == "L" else j + 1
        out.append(desc[i:j])
        i = j
    return out, desc[i + 1:]


def leb(n):
    out = bytearray()
    while True:
        out.append(n & 0x7F | (0x80 if n > 0x7F else 0))
        n >>= 7
        if not n:
            return bytes(out)


def mutf8(s):
    out = bytearray()
    for c in s:
        o = ord(c)
        out += bytes([o]) if 0 < o < 0x80 else bytes([0xC0 | o >> 6, 0x80 | o & 0x3F]) if o < 0x800 else bytes([0xE0 | o >> 12, 0x80 | o >> 6 & 0x3F, 0x80 | o & 0x3F])
    return bytes(out)


def build(classes):
    strs, types, protos, fields, meths = set(), set(), set(), set(), set()

    def ty(t):
        types.add(t); strs.add(t)

    def meth(c, n, d):
        ps, r = parts(d)
        [ty(x) for x in ps]; ty(r); ty(slash(c)); strs.add(n); protos.add(d); meths.add((slash(c), n, d))
        strs.add("".join("L" if x[0] in "L[" else x for x in [r, *ps]))

    def fld(c, n, t):
        ty(slash(c)); ty(t); strs.add(n); fields.add((slash(c), n, t))

    def val(v):
        if isinstance(v, str): strs.add(v)
        elif isinstance(v, list): [val(x) for x in v]
        elif isinstance(v, tuple) and v[0] == "type": ty(v[1])
        elif isinstance(v, tuple): meth(*v[1:])

    def note(a):
        ty(a[0]); [(strs.add(k), val(v)) for k, v in a[1].items()]

    for c in classes:
        ty(slash(c["name"])); [ty(slash(x)) for x in (c["up"], *c["ifaces"]) if x]
        if c["src"]: strs.add(c["src"])
        [fld(c["name"], n, t) for n, t, _ in c["fields"]]
        for n, d, _, code in c["meths"]:
            meth(c["name"], n, d)
            for x in code or ():
                if isinstance(x, tuple): {"f": fld, "m": meth, "s": strs.add, "t": ty}[x[0]](*x[1:])
        for a in [*c["notes"], *(a for v in (*c["mnotes"].values(), *c["fnotes"].values()) for a in v)]: note(a)
    S = sorted(strs, key=lambda s: [ord(x) for x in s]); si = {s: i for i, s in enumerate(S)}
    T = sorted(types, key=si.get); ti = {t: i for i, t in enumerate(T)}
    P = sorted(protos, key=lambda d: (ti[parts(d)[1]], [ti[x] for x in parts(d)[0]])); pi = {d: i for i, d in enumerate(P)}
    F = sorted(fields, key=lambda f: (ti[f[0]], si[f[1]], ti[f[2]])); fi = {f: i for i, f in enumerate(F)}
    M = sorted(meths, key=lambda m: (ti[m[0]], si[m[1]], pi[m[2]])); mi = {m: i for i, m in enumerate(M)}
    # 자리: 머리 0x70 · 표들 · 나머지
    at = 0x70; off = {}
    for k, n, size in (("s", len(S), 4), ("t", len(T), 4), ("p", len(P), 12), ("f", len(F), 8), ("m", len(M), 8), ("c", len(classes), 32)):
        off[k] = at if n else 0; at += n * size
    base, data = at, bytearray()

    def put(b, align=1):
        while (base + len(data)) % align: data.append(0)
        p = base + len(data); data.extend(b); return p

    def enc(v):
        def num(k, n): b = n.to_bytes(4, "little").rstrip(b"\0") or b"\0"; return bytes([(len(b) - 1) << 5 | k]) + b
        if v is None: return b"\x1e"
        if isinstance(v, bool): return bytes([0x1F | v << 5])
        if isinstance(v, int): return b"\x64" + struct.pack("<i", v)
        if isinstance(v, str): return num(0x17, si[v])
        if isinstance(v, list): return b"\x1c" + leb(len(v)) + b"".join(map(enc, v))
        return num(0x18, ti[v[1]]) if v[0] == "type" else num(0x1A, mi[(slash(v[1]), v[2], v[3])])

    def notes(a):
        if not a: return 0
        offs = [put(b"\1" + leb(ti[t]) + leb(len(vs)) + b"".join(leb(si[k]) + enc(v) for k, v in sorted(vs.items(), key=lambda x: si[x[0]]))) for t, vs in a]
        return put(struct.pack(f"<I{len(offs)}I", len(offs), *offs), 4)

    sat = [put(leb(len(s)) + mutf8(s) + b"\0") for s in S]
    lists = lambda xs: put(struct.pack(f"<I{len(xs)}H", len(xs), *(ti[x] for x in xs)), 4) if xs else 0
    pat = [(si["".join("L" if x[0] in "L[" else x for x in [parts(d)[1], *parts(d)[0]])], ti[parts(d)[1]], lists(parts(d)[0])) for d in P]
    defs = []
    for c in classes:
        own = slash(c["name"]); codes = {}
        for n, d, _, code in c["meths"]:
            if code:
                ins = [x if isinstance(x, int) else {"f": lambda: fi[(slash(x[1]), x[2], x[3])], "m": lambda: mi[(slash(x[1]), x[2], x[3])], "s": lambda: si[x[1]], "t": lambda: ti[x[1]]}[x[0]]() for x in code]
                n_in = 1 + len(parts(d)[0])
                body = Body(code, n_in + 2, n_in) if not isinstance(code, Body) else code
                raw = struct.pack("<4H2I", body.regs, body.ins, 4, len(body.tries), 0, len(ins)) + struct.pack(f"<{len(ins)}H", *ins)
                if body.tries:                                # try 표와 받는 자리들 (모두 받는 것 하나씩)
                    raw += b"\0" * (-len(raw) % 4) + b"".join(struct.pack("<I2H", a, k, 1 + 2 * i) for i, (a, k, _) in enumerate(body.tries))
                    raw += leb(len(body.tries)) + b"".join(b"\0" + leb(to) for *_, to in body.tries)
                codes[(n, d)] = put(raw, 4)
        fs = sorted((fi[(own, n, t)], fl) for n, t, fl in c["fields"]); ms = sorted((mi[(own, n, d)], fl, codes.get((n, d), 0)) for n, d, fl, _ in c["meths"])
        st, ins_ = [f for f in fs if f[1] & 8], [f for f in fs if not f[1] & 8]
        direct, virt = [m for m in ms if m[1] & 0x1000A], [m for m in ms if not m[1] & 0x1000A]
        body = b"".join(leb(len(x)) for x in (st, ins_, direct, virt))
        for rows in (st, ins_, direct, virt):
            last = 0
            for r in rows: body += leb(r[0] - last) + b"".join(leb(x) for x in r[1:]); last = r[0]
        cn = notes(c["notes"]); fn = sorted((fi[(own, *k)], notes(v)) for k, v in c["fnotes"].items()); mn = sorted((mi[(own, *k)], notes(v)) for k, v in c["mnotes"].items())
        ad = put(struct.pack("<4I", cn, len(fn), len(mn), 0) + b"".join(struct.pack("<2I", *x) for x in fn + mn), 4) if cn or fn or mn else 0
        defs.append(struct.pack("<8I", ti[own], c["flags"], ti[slash(c["up"])] if c["up"] else 0xFFFFFFFF, lists([slash(x) for x in c["ifaces"]]),
                                si[c["src"]] if c["src"] else 0xFFFFFFFF, ad, put(body), 0))
    tables = struct.pack(f"<{len(S)}I", *sat) + struct.pack(f"<{len(T)}I", *(si[t] for t in T)) + b"".join(struct.pack("<3I", *p) for p in pat) \
        + b"".join(struct.pack("<2HI", ti[a], ti[t], si[n]) for a, n, t in F) + b"".join(struct.pack("<2HI", ti[a], pi[d], si[n]) for a, n, d in M) + b"".join(defs)
    size = base + len(data)
    head = struct.pack("<20I", size, 0x70, 0x12345678, 0, 0, 0, len(S), off["s"], len(T), off["t"], len(P), off["p"], len(F), off["f"], len(M), off["m"], len(classes), off["c"], len(data), base)
    rest = head + tables + bytes(data)
    sig = hashlib.sha1(rest).digest()
    return b"dex\n035\0" + struct.pack("<I", zlib.adler32(sig + rest)) + sig + rest


def apk(path, *dexes, **more):
    """dex 들을 classes.dex · classes2.dex … 로 넣은 앱 파일"""
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", more.get("manifest", "x"))
        for i, d in enumerate(dexes, 1): z.writestr(f"classes{i if i > 1 else ''}.dex", d)
    return path


# ---------------------------------------------------------------- 코틀린 메타데이터
def _num(no, v): return leb(no << 3) + leb(v)
def _msg(no, b): return leb(no << 3 | 2) + leb(len(b)) + b


def meta(name, props=(), ctors=(), funs=(), companion="", data=False, k=1, old=False):
    """@kotlin.Metadata. props: (이름, (필드, 종류), (꺼내는 메서드, 꼴), (넣는 메서드, 꼴)) · ctors: (꼴, [받는 값 이름]) · funs: (이름, 꼴, [받는 값 이름], 컴파일러가 만든 것인가)"""
    d2 = []

    def s(x):
        if x not in d2: d2.append(x)
        return d2.index(x)

    def sig(no, x): return _msg(no, _num(1, s(x[0])) + _num(2, s(x[1]))) if x else b""
    out = b""
    if k == 1:
        out = _num(1, 6 | data << 10) + _num(3, s(name.replace(".", "/"))) + (_num(4, s(companion)) if companion else b"")
        for d, ps in ctors: out += _msg(8, b"".join(_msg(2, _num(2, s(p))) for p in ps) + _msg(100, _num(2, s(d))))
    for n, d, ps, made in funs: out += _msg(9 if k == 1 else 3, _num(9, 6 | (3 << 6 if made else 0)) + _num(2, s(n)) + b"".join(_msg(6, _num(2, s(p))) for p in ps) + sig(100, (n, d)))
    for n, f, g, w in ((*p, None, None)[:4] for p in props): out += _msg(10 if k == 1 else 4, _num(2, s(n)) + _msg(100, sig(1, f) + sig(3, g) + sig(4, w)))
    names = _msg(1, _num(1, len(d2)))
    raw = leb(len(names)) + names + out
    if old:
        bits = have = 0; t = "\uffff"
        for b in raw:
            bits |= b << have; have += 8
            while have >= 7: t += chr((bits & 0x7F) + 1 & 0x7F); bits >>= 7; have -= 7
        if have: t += chr((bits & 0x7F) + 1 & 0x7F)
    else: t = "\0" + "".join(map(chr, raw))
    return ("Lkotlin/Metadata;", {"k": k, "mv": [1, 9, 0], "d1": [t], "d2": list(d2)})


def debug(c, m, f="X.kt"):
    """suspend 함수에 붙는 표식. 앱에서는 주석의 이름도 지워져 있다"""
    return ("Lkotlin/coroutines/jvm/internal/f;", {"c": c, "f": f, "l": [1], "m": m})
