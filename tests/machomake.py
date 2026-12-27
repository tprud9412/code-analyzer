"""시험용: 작은 iOS 실행 파일(arm64 Mach-O)을 만든다. (이름이 _test 로 끝나지 않으므로 시험으로 돌지 않는다)

  build(classes, funcs, binds="old" | 2 | 6, symbols=True, locked=False, uuid=b"…") → bytes

  classes  [dict(name, sup, meths=[(셀렉터, 꼴, 함수 이름)], ivars=[(이름, 꼴)], props=[(이름, 꼴)])]
  funcs    {함수 이름: [명령]}   명령: 수(그대로) 또는 (갈래, …). 가리키는 것은 자리의 이름으로 적는다
             ("page", 칸, 자리) adrp · ("add", 칸, 자리) · ("ldr", 칸, 칸, 자리) · ("bl", 함수) · ("mov", 칸, 칸)
           자리의 이름: "s:글" C 글 · "@글" NSString · "sel:셀렉터" · "cls:클래스" · "ivar:클래스.변수"
  binds    밖의 이름을 채우는 방법. old: 예전의 작은 명령들 · 2, 6: iOS 14 부터의 사슬 (가리키는 곳을 주소로 · 거리로)"""
import struct

BASE, PAGE = 0x100000000, 0x4000
IN, OUT, RET = [0xA9BF7BFD, 0x910003FD, 0xA9BF4FF4], [0xA8C14FF4, 0xA8C17BFD, 0xD65F03C0], 0xD65F03C0          # 들어올 때 · 나갈 때 적는 명령


def leb(n):
    out = bytearray()
    while True:
        out.append(n & 0x7F | (0x80 if n > 0x7F else 0))
        n >>= 7
        if not n:
            return bytes(out)


def at(kind, reg, to):
    """자리의 주소(add)나 그 자리에 든 것(ldr)을 칸에 싣는 두 명령"""
    return [("page", reg, to), ("add", reg, to) if kind == "add" else ("ldr", reg, reg, to)]


def send(sel, *args):
    """[x0 sel args …]"""
    return [*args, *at("ldr", 1, "sel:" + sel), ("bl", "_objc_msgSend")]


def build(classes, funcs, binds="old", symbols=True, locked=False, uuid=b"0123456789abcdef", names=None):
    text, data, where = {}, {}, {}                             # 구역: 이름 → [조각]. 조각: ("at", 이름) · bytes · ("ptr", 자리) · ("bind", 밖의 이름) · ("rel", 자리)
    asked, outs = [], []

    def put(sec, to, *what):
        (text if sec in ("__cstring", "__objc_methname", "__objc_classname", "__objc_methtype", "__ustring") else data).setdefault(sec, []).extend([("at", to), *what])

    def ask(x):
        """자리의 이름 → 처음 보는 것이면 만들어 둔다"""
        if x in asked:
            return x
        asked.append(x)
        if x[:2] == "s:":
            put("__cstring", x, x[2:].encode() + b"\0")
        elif x[:2] in ("m:", "n:", "t:"):
            put({"m:": "__objc_methname", "n:": "__objc_classname", "t:": "__objc_methtype"}[x[:2]], x, x[2:].encode() + b"\0")
        elif x[:1] == "@":
            wide = not x.isascii()
            if wide:
                put("__ustring", "u:" + x, x[1:].encode("utf-16-le") + b"\0\0")
            put("__cfstring", x, ("bind", "___CFConstantStringClassReference"), struct.pack("<Q", 0x7D0 if wide else 0x7C8), ("ptr", "u:" + x if wide else ask("s:" + x[1:])), struct.pack("<Q", len(x) - 1))
        elif x[:4] == "sel:":
            put("__objc_selrefs", x, ("ptr", ask("m:" + x[4:])))
        elif x[:4] == "cls:":
            put("__objc_classrefs", x, ("ptr", x[4:]) if any(c["name"] == x[4:] for c in classes) else ("bind", "_OBJC_CLASS_$_" + x[4:]))
        return x
    code = {}
    for name, ins in funcs.items():
        for i in ins:
            if isinstance(i, tuple) and i[0] in ("page", "add", "ldr"):
                ask(i[-1])
            elif isinstance(i, tuple) and i[0] == "bl" and i[1] not in funcs and i[1] not in outs:
                outs.append(i[1])
    small = binds != "old"                                     # 새 방식의 파일은 메서드 목록도 거리로 적는다
    for c in classes:
        n, ro = c["name"], f"ro:{c['name']}"
        put("__objc_classlist", "list:" + n, ("ptr", n))
        up = c.get("sup", "NSObject")
        put("__objc_data", n, ("ptr", "meta:" + n), ("ptr", up) if any(x["name"] == up for x in classes) else ("bind", "_OBJC_CLASS_$_" + up), ("bind", "__objc_empty_cache"), bytes(8), ("ptr", ro))
        put("__objc_data", "meta:" + n, ("bind", "_OBJC_METACLASS_$_NSObject"), ("bind", "_OBJC_METACLASS_$_NSObject"), ("bind", "__objc_empty_cache"), bytes(8), ("ptr", "mro:" + n))
        lists = {k: f"{k}:{n}" if c.get(k) else "" for k in ("meths", "ivars", "props")}
        point = lambda k: ("ptr", lists[k]) if lists[k] else bytes(8)
        put("__objc_const", ro, struct.pack("<4I", 0, 8, 8 + 8 * len(c.get("ivars", ())), 0), bytes(8), ("ptr", ask("n:" + n)), point("meths"), bytes(8), point("ivars"), bytes(8), point("props"))
        put("__objc_const", "mro:" + n, struct.pack("<4I", 1, 40, 40, 0), bytes(8), ("ptr", ask("n:" + n)), bytes(40))
        if c.get("meths"):
            rows = [x for sel, t, fn in c["meths"] for x in ((("rel", ask("sel:" + sel)), ("rel", ask("t:" + t)), ("rel", fn)) if small else (("ptr", ask("m:" + sel)), ("ptr", ask("t:" + t)), ("ptr", fn)))]
            put("__objc_const", lists["meths"], struct.pack("<2I", 0x80000000 | 12 if small else 24, len(c["meths"])), *rows, bytes(4 if small and len(c["meths"]) % 2 else 0))
        if c.get("ivars"):
            for k, (v, t) in enumerate(c["ivars"]):
                put("__objc_ivar", f"ivar:{n}.{v}", struct.pack("<I", 8 + 8 * k), bytes(4))
            put("__objc_const", lists["ivars"], struct.pack("<2I", 32, len(c["ivars"])), *(x for v, t in c["ivars"] for x in (("ptr", f"ivar:{n}.{v}"), ("ptr", ask("m:" + v)), ("ptr", ask("t:" + t)), struct.pack("<2I", 3, 8))))
        if c.get("props"):
            put("__objc_const", lists["props"], struct.pack("<2I", 16, len(c["props"])), *(x for p in c["props"] for x in (("ptr", ask("s:" + p[0])), ("ptr", ask("s:" + p[1])))))
    for x in outs:
        put("__got", "got:" + x, ("bind", x))
    size = lambda p: len(p) if isinstance(p, bytes) else {"at": 0, "rel": 4}.get(p[0], 8)

    # 자리 잡기
    sects, pos = [], BASE + 0x1000

    def lay(seg, group):
        nonlocal pos
        for sec, parts in group.items():
            pos = pos + 15 & ~15
            start = pos
            for p in parts:
                if not isinstance(p, bytes) and p[0] == "at":
                    where[p[1]] = pos
                pos += size(p)
            sects.append((seg, sec, start, pos - start, parts))
    start = pos
    for name, ins in funcs.items():
        where[name] = pos
        pos += 4 * len(ins)
    code_size, stubs = pos - start, pos
    for x in outs:
        where[x] = pos
        pos += 12
    lay("__TEXT", text)
    tsize = (pos - BASE + PAGE - 1) // PAGE * PAGE
    pos = dstart = BASE + tsize
    lay("__DATA", data)
    dsize = (pos - dstart + PAGE - 1) // PAGE * PAGE
    raw = bytearray(tsize + dsize)

    # 명령
    def word(i, pc):
        if isinstance(i, int):
            return i
        k, to = i[0], where.get(i[-1])
        if k == "mov":
            return 0xAA0003E0 | i[2] << 16 | i[1]
        if k == "bl":
            return 0x94000000 | (to - pc) // 4 & 0x3FFFFFF
        if k == "page":
            d = (to >> 12) - (pc >> 12)
            return 0x90000000 | (d & 3) << 29 | (d >> 2 & 0x7FFFF) << 5 | i[1]
        return 0x91000000 | (to & 0xFFF) << 10 | i[1] << 5 | i[1] if k == "add" else 0xF9400000 | (to & 0xFFF) // 8 << 10 | i[2] << 5 | i[1]
    for name, ins in funcs.items():
        for k, i in enumerate(ins):
            pc = where[name] + 4 * k
            struct.pack_into("<I", raw, pc - BASE, word(i, pc))
    for x in outs:
        for k, i in enumerate((("page", 16, "got:" + x), ("ldr", 16, 16, "got:" + x), 0xD61F0200)):
            struct.pack_into("<I", raw, where[x] - BASE + 4 * k, word(i, where[x] + 4 * k))

    # 포인터
    slots, imports = [], []                                    # (주소, 가리키는 곳) 또는 (주소, 밖의 이름)
    for _, _, p0, _, parts in sects:
        for p in parts:
            if isinstance(p, bytes):
                raw[p0 - BASE:p0 - BASE + len(p)] = p
                p0 += len(p)
            elif p[0] == "rel":
                struct.pack_into("<i", raw, p0 - BASE, where[p[1]] - p0)
                p0 += 4
            elif p[0] != "at":
                slots.append((p0, where[p[1]] if p[0] == "ptr" else p[1]))
                p0 += 8
    link = bytearray()

    def tail(b):
        o = len(raw) + len(link)
        link.extend(b + bytes(-len(b) % 8))
        return o, len(b)
    cmds = []
    if small:
        first = {}
        for i, (a, to) in enumerate(slots):
            pg = (a - dstart) // PAGE
            first.setdefault(pg, a - dstart - pg * PAGE)
            nxt = slots[i + 1][0] - a if i + 1 < len(slots) and (slots[i + 1][0] - dstart) // PAGE == pg else 0
            if isinstance(to, str):
                if to not in imports:
                    imports.append(to)
                v = imports.index(to) | 1 << 63
            else:
                v = to - (BASE if binds == 6 else 0)
            struct.pack_into("<Q", raw, a - BASE, v | nxt // 4 << 51)
        pages = dsize // PAGE
        seg = struct.pack("<IHHQIH", 22 + 2 * pages, PAGE, binds, tsize, 0, pages) + b"".join(struct.pack("<H", first.get(k, 0xFFFF)) for k in range(pages))
        starts = struct.pack("<4I", 3, 0, 16, 0) + seg         # 구역 묶음 셋 가운데 __DATA 만 고칠 것이 있다
        starts += bytes(-len(starts) % 4)
        strs, offs = b"\0", []
        for x in imports:
            offs.append(len(strs))
            strs += x.encode() + b"\0"
        table = b"".join(struct.pack("<I", 1 | o << 9) for o in offs)
        blob = struct.pack("<7I", 0, 28, 28 + len(starts), 28 + len(starts) + len(table), len(imports), 1, 0) + starts + table + strs
        cmds.append(struct.pack("<4I", 0x80000034, 16, *tail(blob)))
    else:
        ops = bytearray()
        for a, to in slots:
            if isinstance(to, str):
                ops += b"\x11\x40" + to.encode() + b"\0\x51\x71" + leb(a - dstart) + b"\x90"
            else:
                struct.pack_into("<Q", raw, a - BASE, to)
        cmds.append(struct.pack("<12I", 0x80000022, 48, 0, 0, *tail(bytes(ops) + b"\0"), 0, 0, 0, 0, 0, 0))
    prev, seq = BASE, b""
    for name in funcs:
        seq += leb(where[name] - prev)
        prev = where[name]
    cmds.append(struct.pack("<4I", 0x26, 16, *tail(seq + b"\0")))
    if symbols:
        strs, rows = b"\0", b""
        for name in funcs:
            rows += struct.pack("<IBBHQ", len(strs), 0x0F, 1, 0, where[name])
            strs += (names or {}).get(name, name).encode() + b"\0"
        cmds.append(struct.pack("<6I", 2, 24, tail(rows)[0], len(funcs), *tail(strs)))
    cmds.append(struct.pack("<2I", 0x1B, 24) + uuid)
    if locked:
        cmds.append(struct.pack("<6I", 0x2C, 24, 0x1000, code_size, 1, 0))

    # 차림표
    def segment(name, a, o, n, rows):
        out = struct.pack("<2I16s4Q4I", 0x19, 72 + 80 * len(rows), name.encode(), a, n, o, n, 7, 5, len(rows), 0)
        for sec, p, sz, kind, more in rows:
            out += struct.pack("<16s16s2Q8I", sec.encode(), name.encode(), p, sz, p - BASE, 4, 0, 0, kind, 0, more, 0)
        return out
    plain = {"__cstring": 2, "__objc_methname": 2, "__objc_classname": 2, "__objc_methtype": 2}
    head = [segment("__TEXT", BASE, 0, tsize, [("__text", start, code_size, 0x80000400, 0), ("__stubs", stubs, 12 * len(outs), 0x80000408, 12), *((s, a, n, plain.get(s, 0), 0) for g, s, a, n, _ in sects if g == "__TEXT")]),
            segment("__DATA", dstart, tsize, dsize, [(s, a, n, 0, 0) for g, s, a, n, _ in sects if g == "__DATA"]),
            segment("__LINKEDIT", dstart + dsize, tsize + dsize, len(link), []), *cmds]
    body = b"".join(head)
    top = b"\xcf\xfa\xed\xfe" + struct.pack("<7I", 0x0100000C, 0, 2, len(head), len(body), 0x200085, 0) + body
    assert len(top) <= 0x1000
    raw[:len(top)] = top
    return bytes(raw + link)
