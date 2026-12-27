"""lifter 가 되짚은 문장들을 Swift 꼴의 글로 적는다.

  Body(앱, 함수).lines()     본문의 줄들
  naming(셀렉터, 나누는가)     removeItemAtPath:error: → ("removeItem", ["atPath", "error"])

갈림길은 if · while · switch 로 되돌린다. 그렇게 되돌릴 수 없는 모양은 이름 붙인 do 와 break 로 적는다.
한 번만 쓰는 값은 쓰는 자리에 바로 적고, 그 밖의 값에는 부른 메서드에서 딴 이름을 붙인다. 원본의 변수 이름이 아니다."""
from __future__ import annotations

import re

from . import objcmeta
from .lifter import NONE, Call, Let, Lift, Load, Phi, Q, Store, Val, floats, negate, real

WORDS = set("""as associatedtype break case catch class continue default defer deinit do else enum extension fallthrough false fileprivate for func guard if import in init inout internal is let nil open operator private
 protocol public repeat rethrows return self static struct subscript super switch throw throws true try typealias var where while Any Self Type some await async actor""".split())
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+|[0-9]+")
_PREP = re.compile(r"(?<=[a-z0-9])(With|At|For|From|To|In|By|Of|Using|On|Into|As)(?=[A-Z]|$)")
_OWN_VERB = re.compile(r"^(is|are|has|can|should|will|did|responds|conforms|perform|add|insert|application|say|open|show|log)(?=[A-Z]|$)")
_BY = re.compile(r"^(?:string|URL|data|date|array|set|dictionary|attributedString|predicate)By(?=[A-Z])")
_YES = re.compile(r"(?i)(animated|atomically|enabled|hidden|selected|done|repeats|opaque|editing|highlighted|intermediates|directories|bounces|secure\w*|encoding\w*allowed|coding|active|editable|loop|lossy\w*|checked|visible)$|^(allows?|uses?|should|is|has|can|shows?|needs?|clips?|hides?|requires?|wants?|ignores?|enables?|auto\w*|user\w*enabled)(?=[A-Z]|$)")
_NUM = re.compile(r"(?i)(options?|style|state|count|index|length|tag|mode|type|flags|encoding|capacity|section|row|lines|alignment|priority|policy|level|status|code|size|position|location|limit|offset|events?|qos|port|mask|numberof\w*)$")
_ACT = {"copy", "mutableCopy", "resume", "suspend", "cancel", "start", "stop", "close", "open", "save", "invalidate", "synchronize", "removeFromSuperview", "reloadData", "retain", "init", "alloc", "nextObject", "commit",
        "beginTransaction", "commitEditing", "invoke", "run", "lock", "unlock", "becomeFirstResponder", "resignFirstResponder"}
_NAMES = {"standardUserDefaults": "defaults", "defaultManager": "fileManager", "sharedApplication": "application", "mainBundle": "bundle", "sharedSession": "session", "generalPasteboard": "pasteboard",
          "defaultCenter": "center", "currentDevice": "device", "mainScreen": "screen", "mainQueue": "queue", "keyWindow": "window", "sharedManager": "manager", "sharedInstance": "shared"}
SHAPES = {"CGRect": ("x", "y", "width", "height"), "CGPoint": ("x", "y"), "CGSize": ("width", "height"), "UIEdgeInsets": ("top", "left", "bottom", "right"), "NSRange": ("location", "length"),
          "_NSRange": ("location", "length"), "CLLocationCoordinate2D": ("latitude", "longitude")}
# 수로 된 값에 본디 이름을 붙인다: {함수: {몇째 값: {수: 이름}}}
_ALG = {0: "kCCAlgorithmAES", 1: "kCCAlgorithmDES", 2: "kCCAlgorithm3DES", 3: "kCCAlgorithmCAST", 4: "kCCAlgorithmRC4", 5: "kCCAlgorithmRC2", 6: "kCCAlgorithmBlowfish"}
_OPT = {0: "0", 1: "kCCOptionPKCS7Padding", 2: "kCCOptionECBMode", 3: "kCCOptionPKCS7Padding | kCCOptionECBMode"}
_HMAC = {0: "kCCHmacAlgSHA1", 1: "kCCHmacAlgMD5", 2: "kCCHmacAlgSHA256", 3: "kCCHmacAlgSHA384", 4: "kCCHmacAlgSHA512", 5: "kCCHmacAlgSHA224"}
_PAD = {0: "kSecPaddingNone", 1: "kSecPaddingPKCS1", 2: "kSecPaddingOAEP"}
CONSTS = {"_CCCrypt": {0: {0: "kCCEncrypt", 1: "kCCDecrypt"}, 1: _ALG, 2: _OPT}, "_CCCryptorCreate": {0: {0: "kCCEncrypt", 1: "kCCDecrypt"}, 1: _ALG, 2: _OPT},
          "_CCCryptorCreateWithMode": {0: {0: "kCCEncrypt", 1: "kCCDecrypt"}, 1: {1: "kCCModeECB", 2: "kCCModeCBC", 3: "kCCModeCFB", 4: "kCCModeCTR", 7: "kCCModeOFB"}, 2: _ALG}, "_CCHmac": {0: _HMAC}, "_CCHmacInit": {1: _HMAC},
          "_SecKeyEncrypt": {1: _PAD}, "_SecKeyDecrypt": {1: _PAD}, "_ptrace": {0: {31: "PT_DENY_ATTACH"}}}
ENCODINGS = {1: "NSASCIIStringEncoding", 4: "NSUTF8StringEncoding", 5: "NSISOLatin1StringEncoding", 10: "NSUTF16StringEncoding", 0x80000940: "0x80000940", 0x80000422: "0x80000422"}
STATUS = {-25300: "errSecItemNotFound", -25299: "errSecDuplicateItem", -25293: "errSecAuthFailed", -34018: "errSecMissingEntitlement"}
SLOTS = {"_SecItemCopyMatching": "result", "_sqlite3_open": "db", "_sqlite3_open_v2": "db", "_sqlite3_prepare_v2": "statement", "_sqlite3_prepare": "statement", "_sqlite3_exec": "message", "_SecTrustEvaluate": "trustResult"}
TRAP = "trap"


def low(s: str) -> str:
    """앞 낱말을 소문자로: URLRequest → urlRequest · HTTPMethod → httpMethod"""
    m = _WORD.match(s)
    if not m:
        return s
    w = m.group()
    if len(w) > 1 and w.isupper() and s[len(w):len(w) + 1].isalpha():       # HTTPMethod 는 HTTPM + ethod 로 갈라지지 않는다
        w = w[:-1] if s[len(w)].islower() else w
    return w.lower() + s[len(w):]


def ident(s: str) -> str:
    s = "".join(c if c.isalnum() or c == "_" else "_" for c in s)
    return s if s and not s[0].isdigit() else "_" + s


def quote(s: str) -> str:
    out = []
    for c in s:
        o = ord(c)
        out.append({"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t", "\0": "\\0"}.get(c) or (c if o >= 32 and o != 127 else f"\\u{{{o:x}}}"))
    return '"' + "".join(out) + '"'


def bare(c: str) -> str:
    """NSMutableURLRequest → URLRequest"""
    c = c.split(".")[-1]
    for p in ("NS", "UI", "WK", "CF", "SK", "CL", "LA", "AV", "CN", "MF", "CA", "CG", "SF"):
        if c.startswith(p) and c[len(p):len(p) + 1].isupper():
            c = c[len(p):]
            break
    return c[7:] if c.startswith("Mutable") and len(c) > 7 else c


def naming(sel: str, split: bool = True) -> tuple:
    """셀렉터 → (이름, 받는 이름들). 밖의 메서드는 앞치사에서 나눈다: dataTaskWithRequest:completionHandler: → dataTask(withRequest:completionHandler:)"""
    parts = sel.split(":")
    if len(parts) == 1:
        return ident(sel), []
    parts = parts[:-1]
    base, lab = parts[0], ""
    if split:
        base = _BY.sub("", base)
        base = low(base) if base != parts[0] else base
        m = None if _OWN_VERB.match(base) else next(iter([*_PREP.finditer(base)][::-1]), None)
        if m and m.end() < len(base) and m.start() > 1:
            base, lab = base[:m.start()], low(base[m.start():])
    return ident(base) if base else "_", [lab, *(ident(p) if p else "" for p in parts[1:])]


def argname(piece: str) -> str:
    """받는 값의 이름: didFinishLaunchingWithOptions → options · setUserName → userName"""
    m = next(iter([*_PREP.finditer(piece)][::-1]), None)
    if m and m.end() < len(piece):
        piece = piece[m.end():]
    else:
        ws = _WORD.findall(piece)
        while len(ws) > 1 and ws[0].lower() in ("set", "did", "will", "should", "show", "load", "add", "remove", "update", "get", "save", "send", "init", "on", "handle", "open", "perform", "present", "log", "is", "with", "for", "at", "from", "to"):
            piece, ws = piece[len(ws[0]):], ws[1:]
    s = low(ident(piece)) or "a"
    return s + "_" if s in WORDS else s


def argnames(sel: str) -> list:
    out = []
    for p in sel.split(":")[:-1]:
        n = argname(p) if p else "a"
        k, base = 2, n
        while n in out:
            n, k = f"{base}{k}", k + 1
        out.append(n)
    return out


def swift_type(t: str) -> str:
    """ObjC 의 꼴 → 종류 이름"""
    b = t.lstrip("rnNoORV^Aj")
    if t.startswith("^"):
        return "UnsafeMutableRawPointer?"
    if b.startswith("@?"):
        return "Any?"
    if b.startswith('@"'):
        n = objcmeta.held(b)
        return (ident(n.split(".")[-1]) if n else "Any") + "?"
    if b.startswith("{"):
        n = b[1:].split("=")[0]
        return ident(n.lstrip("_")) if n and n != "?" else "Any"
    return {"@": "Any?", "B": "Bool", "c": "Bool", "C": "UInt8", "s": "Int16", "S": "UInt16", "i": "Int32", "I": "UInt32", "l": "Int", "L": "UInt", "q": "Int", "Q": "UInt", "f": "Float", "d": "Double",
            "#": "AnyClass?", ":": "Selector", "*": "UnsafePointer<CChar>?", "v": ""}.get(b[:1], "Any")


def number(n: int) -> str:
    if n >> 63:
        n -= 1 << 64
    elif 0xFFFF0000 <= n <= 0xFFFFFFFF:
        n -= 1 << 32
    if n in STATUS:
        return STATUS[n]
    return str(n) if -65536 < n < 100_000 or not n % 1000 else hex(n)


def cxx(s: str) -> str:
    """__ZN3Foo3barEv → Foo_bar"""
    t, out = s.lstrip("_"), []
    t = t[1:] if t[:1] == "Z" else ""
    if t[:1] == "N":
        t = t[1:].lstrip("KVO")
    while m := re.match(r"[0-9]{1,5}", t):
        n = m.end() + int(m.group())
        out.append(t[m.end():n])
        t = t[n:]
    return ident("_".join(out)) if out else ident(s.lstrip("_"))


class Body:
    """함수 하나의 본문"""

    def __init__(self, app, fn, lift, outer=None):
        self.app, self.fn, self.lift, self.outer = app, fn, lift, outer
        self.taken = outer.taken if outer else set(WORDS)
        self.deep = outer.deep + 1 if outer else 0
        self.slots, self.info, self.tags, self.marks = {}, {}, {}, {}
        self.taken.update(fn.names)

    # ------------------------------------------------------------------ 쓰임새 세기
    def _uses(self) -> None:
        todo = []

        def see(v, where):
            stack = [(v, where)]
            while stack:
                v, w = stack.pop()
                v = real(v)
                if isinstance(v, tuple):
                    if v and v[0] == "block":
                        w = None                               # 나중에 쓰이므로 이름이 있어야 한다
                    stack += [(x, w) for x in v if isinstance(x, (tuple, Val))]
                elif isinstance(v, Val):
                    v.uses += 1
                    v.user = w if v.uses == 1 else None
                    if v.uses == 1 and not (isinstance(v, Call) and v.kind not in ("box", "list")):
                        todo.append(v)
        for b in self.lift.seq:
            for s in b.stm:
                if isinstance(s, Call) and s.kind not in ("box", "list"):
                    see(s.recv, b)
                    for a in s.args:
                        see(a, b)
                    if isinstance(s.to, tuple):
                        see(s.to[0] if s.kind == "new" else s.to[1] if s.kind == "ptr" else None, b)
                elif isinstance(s, Store):
                    see(s.what, b)
                    see(s.to, b)
            t = b.term
            if t[0] == "if":
                see(t[1], b)
            elif t[0] == "switch":
                see(t[1], b)
            elif t[0] == "each":
                see(t[2], b)
            elif t[0] == "ret" and (v := self._result(b)) is not None:
                see(v, b)
        while todo:
            v = todo.pop()
            if isinstance(v, Phi):
                for p, o in zip(v.block.preds, v.ops):
                    see(o, p if len(p.succs) == 1 else None)
            elif isinstance(v, Call):
                see(tuple(v.args), v.block)
            else:
                see(v.of, v.block)

    def _result(self, b):
        """돌려주는 값. 없으면 None"""
        fn, (_, x, y, d) = self.fn, b.term
        if fn.void:
            return None
        if fn.ret and fn.kind in ("meth", "block"):
            t = fn.ret.lstrip("rnNoORV")
            if t[:1] in "df" or t[:1] == "{" and floats(t):
                return d
            return x
        if fn.swift is not None:
            r = fn.swift
            if not r.ret or r.size < 0:
                return None
            if r.size == 0:
                return d
        x = real(x)
        if x in (NONE, Q, ("cls", "_")) or isinstance(x, tuple) and x[0] in ("a", "old", "hi", "me", "self") and fn.swift is None:
            d = real(d)
            return d if fn.kind == "fn" and not (d in (NONE, Q) or isinstance(d, tuple) and d[0] in ("fa", "old", "part")) and not isinstance(d, Call) else None
        s = self.lift._pair(x, real(y))
        return s if s is not None else x

    # ------------------------------------------------------------------ 이름
    def _name(self, base: str) -> str:
        base = ident(base) or "v"
        base = base if base not in WORDS else base + "_"
        n, k = base, 2
        while n in self.taken:
            n, k = f"{base}{k}", k + 1
        self.taken.add(n)
        return n

    def _natural(self, v, depth=0) -> str:
        """값에 어울리는 이름"""
        v = real(v)
        if isinstance(v, Phi):
            return v.name
        if isinstance(v, (Load, Let)):
            v = v.of
            if v[0] == "item":
                n = self._natural(v[1])
                m = _PREP.search(n)
                n = n[:m.start()] if m and m.start() > 1 else n
                return n[:-3] + "y" if n.endswith("ies") else n[:-1] if n.endswith("s") and not n.endswith("ss") and len(n) > 3 else "item"
            if v[0] == "same":
                return self._natural(v[1])
            if v[0] == "fld":
                return v[2].lstrip("_")
            if v[0] == "g":
                return low(self.app.global_name(v[1]))
            return "v"
        if isinstance(v, tuple):
            return {"arg": v[1] if len(v) > 1 else "", "cls": "type", "str": "text", "ns": "text", "list": "list", "dict": "dict", "block": "block", "c": "ok", "not": "ok", "and": "ok", "or": "ok"}.get(v[0], "") if isinstance(v[0], str) else ""
        if not isinstance(v, Call):
            return "v"
        if v.kind == "new":
            return low(bare(v.to[0])) if isinstance(v.to[0], str) else "object"
        if v.kind in ("msg", "sup"):
            s = v.to
            if s in _NAMES:
                return _NAMES[s]
            for a in v.args[:2]:                               # objectForKey:@"token" → token
                if isinstance(a, tuple) and a[0] in ("ns", "str") and ("Key" in s or "forHTTPHeaderField" in s) and re.fullmatch(r"[A-Za-z_][\w.\-]{1,40}", a[1]):
                    return low(ident(a[1].split(".")[-1]))
            p = s.split(":")[0]
            p = _BY.sub("", p)
            p = low(p) if p != s.split(":")[0] else p
            m = _PREP.search(p)
            p = p[:m.start()] if m and m.start() > 1 else p
            ws = _WORD.findall(p)
            if len(ws) > 1 and ws[0] in ("get", "copy", "create", "make", "current", "shared", "load", "fetch", "find", "read"):
                p = p[len(ws[0]):]
            return low(p)
        if v.kind == "swift":
            s = v.to[0]
            return low(bare(s.ctx[-1])) if s.kind == "init" else low(s.base) if s.base.isidentifier() else "v"
        if v.kind == "fn":
            n = v.to.lstrip("_")
            if n.startswith("$s"):
                return "v"
            if n.startswith(("SecItem", "SecTrustEvaluate", "SecKeyG", "SecKeyE", "SecKeyD", "CCCrypt")):
                return "status"
            if n.startswith("sqlite3_"):
                return "rc"
            at = min((i + len(w) for w in ("Copy", "Create", "Get") if (i := n.find(w)) >= 0), default=0)
            if at and n[at:at + 1].isupper() and n[at:].isalpha() and len(n) > at + 1:                 # SecTrustGetCertificateAtIndex → certificate
                k = _PREP.search(n[at:])
                return low(n[at:][:k.start()] if k and k.start() > 1 else n[at:])
            return low(bare(n)) if n[:1].isupper() else n
        if v.kind == "app":
            n = self.app.fn(v.to).name
            return low(n.split(":")[0]) if n and not n.startswith("sub_") else "v"
        return "v"

    def name(self, v: Val) -> str:
        if not v.name:
            if isinstance(v, Phi):
                if (o := self.same.get(v)) is not None:
                    v.name = self.name(o)
                    return v.name
                v.name = "…"                                   # 서로 물린 변수
                got = [n for o in v.ops if (n := self._natural(o)) not in ("", "…", "v")]
                v.name = self._name(got[0] if got else "v")
            else:
                v.name = self._name(self._natural(v))
        return v.name

    def slot(self, off: int) -> str:
        if off not in self.slots:
            self.slots[off] = self._name(self.tags.get(off, "v"))
        return self.slots[off]

    # ------------------------------------------------------------------ 값 → 글
    def x(self, v, p: int = 0) -> str:
        """p: 둘러싼 셈의 세기. 약한 식이면 괄호로 묶는다"""
        v = real(v)
        if isinstance(v, Val):
            if v.inline:
                text, q = v.name
                return f"({text})" if q < p else text
            return self.name(v)
        k = v[0]
        if k == "n":
            return number(v[1])
        if k == "else":
            t = f"{self.x(v[1], 4)} ?? {self.arg(v[2], 'B') if real(v[1]).opt == 2 else self.x(v[2], 4)}"
            return f"({t})" if p > 4 else t
        if k in ("str", "ns"):
            return quote(v[1])
        if k == "me":
            return "self"
        if k in ("arg", "a", "fa", "sa"):
            return v[1] if k == "arg" else f"a{v[1] + 1}" if k == "a" else f"f{v[1] + 1}" if k == "fa" else f"s{v[1]}"
        if k == "op":
            return self._op(v, p)
        if k == "c":
            return self._cmp(v, p)
        if k == "not":
            t = self.x(v[1], 8)
            return f"!{t}"
        if k in ("and", "or"):
            q, w = (2, "&&") if k == "and" else (1, "||")
            a, b = self.test(v[1], q), self.test(v[2], q)
            t = f"{a} {w} {b}" if len(a) + len(b) < 110 else f"{a}\n    {w} {b}"
            return f"({t})" if q < p else t
        if k == "pick":
            t = f"{self.test(v[1], 1)} ? {self.x(v[2], 1)} : {self.x(v[3], 1)}"
            return f"({t})" if p else t
        if k == "f":
            return repr(v[1])
        if k == "cls":
            return v[1] if p == 9 else f"{v[1]}.self"
        if k in ("ext", "xv"):
            return self.app.plain(v[1])
        if k in ("ref", "sp"):
            return "&" + self.slot(v[1])
        if k == "slot":
            return self.slot(v[1])
        if k in ("pslot", "byref"):
            return self.outer.slot(v[1]) if self.outer else f"v{v[1]}"
        if k == "cap":
            c = (self.lift.caps or {}).get(v[1])
            return self.outer.x(c, p) if self.outer and c is not None else f"cap{v[1]}"
        if k == "block":
            return self._block(v)
        if k == "un":
            return v[1] + self.x(v[2], 8)
        if k in ("hi", "ptr", "two", "var"):
            return self.x(v[1], p)
        if k == "sel":
            return f"Selector({quote(v[1])})"
        if k == "fn":
            return self.app.fn_name(v[1])
        if k == "list":
            return "[" + ", ".join(self.x(a) for a in self._flat(v[1:])) + "]"
        if k == "made":
            vs = self._flat(real(v[1]).of[1:])
            return "[" + (", ".join(f"{self.x(a)}: {self.x(b)}" for a, b in zip(vs[::2], vs[1::2])) or ":") + "]"
        if k == "text":
            return '"' + "".join(quote(a[1])[1:-1] if isinstance(a, tuple) and a[0] in ("str", "ns") else f"\\({self.x(a)})" for a in map(real, v[1:])) + '"'
        if k == "dict":
            return "[" + (", ".join(f"{self.x(a)}: {self.x(b)}" for a, b in v[1:]) or ":") + "]"
        if k == "grp":
            return self._grp(v)
        if k == "part":
            r = real(v[1])
            t = self.app.gives(r.to) if isinstance(r, Call) and r.kind == "msg" else self.fn.types[r[2]] if isinstance(r, tuple) and r[0] == "arg" and r[2] < len(self.fn.types) else ""
            return f"{self.x(r, 9)}.{(SHAPES.get(t.lstrip('{').split('=')[0]) or ('x', 'y', 'width', 'height'))[v[2] % 4 if '_NSRange' not in t else v[2] % 2]}"
        if k == "fld":
            return self._place(v)
        if k == "g":
            return self.app.global_name(v[1])
        if k == "mem":
            return self._place(v)
        if k == "at":
            m = self.app.mean(v[1])
            return self.x(m, p) if m[0] != "at" else self.app.global_name(v[1]).replace("g_", "data_")
        if k == "new":
            return f"{self._cls(v[1])}.alloc()"
        if k == "err":
            return "error"
        if k == "case":
            c = real(v[1])
            n = self.app.plain(c[1]).split(".")[-1] if isinstance(c, tuple) and c[0] in ("xv", "ext") else self.x(c, 9)
            return f".{n}" + (f"({self.x(v[2])})" if len(v) > 2 else "")
        if k == "dflt":
            return "default"
        if k == "tag":
            return f"{self.x(v[1], 9)}.tag"
        if k in ("vwt", "size", "vw"):
            return f"MemoryLayout<{v[1]}>.size"
        if k == "self":
            return "context"
        if k == "proto":
            return f"{v[1]}.self"
        if k == "ivar":
            return f"offset_{ident(v[1])}"
        return "_"

    def _flat(self, vs) -> list:
        """두 칸짜리 값의 둘째 칸은 뺀다"""
        out = []
        for a in self.lift._pairs([real(a) for a in vs]):
            if not (isinstance(a, tuple) and a[0] == "hi"):
                out.append(a)
        return out

    def _to(self, c) -> str:
        """부르는 것 앞에 적는 값. 없으면 부르지 않는 것은 ? 를 붙인다"""
        r = real(c.recv if isinstance(c, Call) else c.of[1])
        return self.x(r, 9) + ("?" if c.opt and not (isinstance(r, Val) and r.inline and r.opt) else "")

    def _cls(self, c) -> str:
        return c if isinstance(c, str) else f"type(of: {self.x(c)})"

    def _grp(self, v) -> str:
        first = real(v[2]) if len(v) > 2 else None
        rest = [real(a) for a in v[3:]]
        if first is not None and all(isinstance(r, tuple) and r[0] in ("part", "hi") and (r[1] is first or r[1] == first or isinstance(first, tuple) and first[:2] == ("part", r[1])) for r in rest) and rest:
            return self.x(first[1] if isinstance(first, tuple) and first[0] == "part" else first)
        names = SHAPES.get(v[1], ())
        return f"{ident(v[1].lstrip('_'))}(" + ", ".join((f"{n}: " if n else "") + self.x(a) for n, a in zip((*names, *[""] * 9), v[2:])) + ")"

    def _op(self, v, p: int) -> str:
        s, a, b = v[1], real(v[2]), real(v[3])
        if s == "+" and isinstance(a, tuple) and a[0] == "byref" and isinstance(b, tuple) and b[0] == "n":
            return "&" + self.x(a)
        if s == "&" and b == ("n", 1) and (self.kind(a) == "bool" or isinstance(a, tuple) and a[:2] == ("op", "&") and real(a[3]) == b):
            return self.x(a, p)
        if s == "^" and b == ("n", 1) and self.kind(a) == "bool":
            return "!" + self.x(a, 8)
        q = {"+": 5, "-": 5, "|": 5, "^": 5, "&": 6, "*": 6, "/": 6, "<<": 7, ">>": 7}.get(s, 6)
        if s == "+" and isinstance(b, tuple) and b[0] == "n" and b[1] >> 63:
            s, b = "-", ("n", (1 << 64) - b[1])
        t = f"{self.x(a, q)} & ~{self.x(b, 8)}" if s == "&~" else f"{self.x(a, q)} {s} {self.x(b, q + 1)}"
        return f"({t})" if q < p else t

    def kind(self, v) -> str:
        """값의 갈래: obj bool num · 모르면 "" """
        v = real(v)
        if isinstance(v, Let):
            return self.kind(v.of)
        if isinstance(v, Phi):
            got, todo, seen = set(), [v], {v}
            while todo:
                for o in todo.pop().ops:
                    o = real(o)
                    if isinstance(o, Phi):
                        if o not in seen:
                            seen.add(o)
                            todo.append(o)
                    elif o not in (Q, NONE):
                        got.add("01" if o in (("n", 0), ("n", 1)) else self.kind(o))
            return "obj" if "obj" in got else "bool" if got <= {"01", "bool"} and got else "num" if "num" in got else ""
        t = ""
        if isinstance(v, Call):
            if v.kind == "new" or v.kind == "box":
                return "obj"
            if v.kind in ("msg", "sup"):
                t = self.app.gives(v.to)
                if not t:
                    return "bool" if self.app.truth(v.to) else "num" if self.app.number(v.to) else "obj"
            elif v.kind == "swift":
                r = v.to[0].ret
                return "bool" if r == "Bool" else "num" if r in ("Int", "UInt", "Int32", "UInt32", "Double") else "obj"
            elif v.kind == "app":
                f = self.app.fn(v.to)
                t = f.ret
            elif v.kind == "fn":
                n = v.to
                return "num" if re.match(r"_(str|mem|sqlite3|CC|SecItem|SecTrustE|SecKey[EDRG]|access|open|stat|sys|ptrace|get|fork|is|dl[ac])", n) and n != "_getenv" else "obj" if re.match(r"_(NS|CF|Sec|UI|objc_get|dlopen|dlsym|fopen|getenv|malloc)", n) else ""
        elif isinstance(v, Load):
            o = v.of
            if o[0] == "fld":
                t = self.app.field_type(self.app.kind_of(o[1], self.lift), o[2])
        elif isinstance(v, tuple):
            if v[0] == "arg":
                t = self.fn.types[v[2]] if v[2] < len(self.fn.types) else ""
            elif v[0] in ("c", "not", "and", "or"):
                return "bool"
            elif v[0] == "else":
                return self.kind(v[1])
            elif v[0] in ("n", "f", "part"):
                return "num"
            elif v[0] in ("ns", "str", "cls", "new", "me", "list", "dict", "block", "err", "hi", "cap"):
                return "obj"
            elif v[0] == "slot":
                return "obj" if self.tags.get(v[1], "") in ("error", "result", "db", "statement", "message") else ""
            elif v[0] == "op":
                return "bool" if v[1] in "&^" and v[3] == ("n", 1) and self.kind(v[2]) == "bool" else "num"
        if not t:
            return ""
        c = code(t)
        return "" if not c else "bool" if c in "Bc" else "obj" if c in "@#^*" else "num" if c in "sSiIlLqQCdf" else ""

    def _cmp(self, v, p: int) -> str:
        s, a, b = v[1], real(v[2]), real(v[3])
        if s in ("==", "!=") and isinstance(a, tuple) and a[0] == "op" and isinstance(h := real(a[2]), tuple) and h[0] == "hi" and \
                (a[1:], b) in (((">>", a[2], ("n", 60)), ("n", 15)), (("&", a[2], ("n", 0xF << 60)), ("n", 0xF << 60))):       # 둘째 칸의 표시로 비었는지 본다 (Data?)
            a, b = h, ("n", 0)
        if b == ("n", 2) and s in ("==", "!=") and isinstance(a, Call) and a.opt == 2 or b == ("n", 0) and s in ("==", "!=") and isinstance(a, Call) and a.opt == 1:
            t = f"{self.x(a, 4)} {s} nil"
            return f"({t})" if 3 < p else t
        if b == ("n", 0) and s in ("==", "!="):
            if isinstance(a, tuple) and a[0] in ("c", "not", "and", "or"):
                return self.x(negate(a) if s == "==" else a, p)
            k = self.kind(a)
            if k == "bool":
                return self.x(a, p) if s == "!=" else "!" + self.x(a, 8)
            t = f"{self.x(a, 4)} {s} {'0' if k == 'num' else 'nil' if k == 'obj' else '0'}"
        elif b == ("n", 1) and s in ("==", "!=") and self.kind(a) == "bool":
            return self.x(a, p) if s == "==" else "!" + self.x(a, 8)
        else:
            t = f"{self.x(a, 4)} {s} {self.x(b, 4)}"
        return f"({t})" if 3 < p else t

    def test(self, v, p: int = 0) -> str:
        """조건으로 쓰는 값"""
        v = real(v)
        if isinstance(v, tuple) and v[0] in ("c", "not", "and", "or"):
            return self.x(v, p)
        k = self.kind(v)
        if k in ("", "bool"):
            return self.x(v, p)
        t = f"{self.x(v, 4)} != {'0' if k == 'num' else 'nil'}"
        return f"({t})" if 3 < p else t

    def _place(self, v, by=None) -> str:
        """값이 놓이는 곳. by: 그것을 읽는 문장"""
        k = v[0]
        if k == "fld":
            b = real(v[1])
            return f"{self.x(b, 9) if by is None else self._to(by)}.{ident(self.app.field_name(self.app.kind_of(b, self.lift), v[2]))}"
        if k == "out":
            return "result"
        if k == "g":
            return self.app.global_name(v[1])
        if k in ("slot", "pslot", "var"):
            return self.x(v, 9)
        n, b = v[2], real(v[1])
        if not n and isinstance(b, tuple) and b[0] in ("ref", "sp"):
            return self.slot(b[1])
        t = self.x(b, 9)
        return f"{t}.at{'_' if n < 0 else ''}{abs(n)}" if n else t[1:] if t[:1] == "&" else f"{t}.pointee"

    # ------------------------------------------------------------------ 부르기 → 글
    def arg(self, v, t: str = "", piece: str = "", sure: bool = True) -> str:
        """넘기는 값. 0 과 1 은 받는 종류를 보고 nil · false · true 로"""
        v = real(v)
        if isinstance(v, tuple) and v[0] == "n" and v[1] < 2:
            c = code(t)
            if c in ("B", "c") or not sure and _YES.search(piece):
                return "true" if v[1] else "false"
            if not v[1] and (c in "@#:^*" and c and sure or not sure and not _NUM.search(piece)):
                return "nil"
        if isinstance(v, tuple) and v[0] in ("ref", "sp") and v[1] not in self.slots:
            self.tags.setdefault(v[1], argname(piece) if piece else "v")
        return self.x(v)

    def call(self, c: Call) -> str:
        k = c.kind
        if k in ("msg", "sup"):
            return self._msg(c)
        if k == "new":
            return self._new(c)
        if k == "swift":
            return self._swift(c)
        if k == "app":
            return self._app(c)
        if k == "fn":
            return self._fn(c)
        args = ", ".join(self.arg(a) for a in self._flat(c.args))
        if k == "blk":
            return f"{self._to(c)}({args})"
        if k == "vt":
            return f"{self._to(c)}.method_{c.to:x}({args})"
        if k == "box":
            return "Box(" + ", ".join(self.x(v) for _, v in c.args) + ")"
        if c.to[0] == "sel?":
            return f"{self._to(c)}.perform({', '.join(x for x in (self.x(c.to[1]), args) if x)})"
        return f"{self.x(c.to[1], 9)}({args})"

    def _args(self, names, args, sel: str, pieces) -> str:
        kinds, sure, out = self.app.takes(sel), sel in self.app.meta.types, []
        known = CONSTS.get(sel, {})
        for i, a in enumerate(args):
            n = names[i] if i < len(names) else ""
            v = real(a)
            t = (known.get(i, {}).get(v[1]) or i < len(pieces) and pieces[i].endswith("ncoding") and ENCODINGS.get(v[1])) if isinstance(v, tuple) and v[0] == "n" else None
            out.append((f"{n}: " if n else "") + (t or self.arg(a, kinds[i] if i < len(kinds) else "", pieces[i] if i < len(pieces) else "", sure)))
        return ", ".join(out)

    def _msg(self, c: Call) -> str:
        sel, args, pieces = c.to, c.args, c.to.split(":")[:-1]
        r = real(c.recv)
        cls = r[1] if isinstance(r, tuple) and r[0] == "cls" else ""
        to = "super" if c.kind == "sup" else cls or self._to(c)
        own = sel in self.app.mine
        if not pieces:
            if sel == "class":
                return f"type(of: {to})"
            if cls or c.kind == "sup" or not c.uses or sel in _ACT or own and sel not in self.app.props:
                return f"{to}.{ident(sel)}()"
            return f"{to}.{self.app.prop_name(sel)}"
        if sel in ("objectForKeyedSubscript:", "objectAtIndexedSubscript:"):
            return f"{to}[{self.x(args[0])}]"
        if sel in ("setObject:forKeyedSubscript:", "setObject:atIndexedSubscript:") and not c.uses:
            return f"{to}[{self.x(args[1])}] = {self.x(args[0])}"
        if len(pieces) == 1 and not c.uses and len(sel) > 5 and sel.startswith("set") and sel[3].isupper() and c.kind == "msg" and (not own or low(sel[3:-1]) in self.app.props or sel[3:-1] in self.app.props):
            return f"{to}.{self.app.prop_name(sel[3:-1])} = {self._args([''], args, sel, [sel[3:-1]])}"
        if cls and c.uses:                                     # [NSURL URLWithString:x] → NSURL(string: x)
            k = pieces[0].find("With")
            if k > 0 and pieces[0][k + 4:k + 5].isupper() and bare(cls).lower().endswith(pieces[0][:k].lower()):
                return f"{cls}({self._args([low(pieces[0][k + 4:]), *pieces[1:]], args, sel, pieces)})"
        if to in ("self", "super") and re.match(r"init(?![a-z])", sel):                    # self.init(frame: …)
            return f"{to}.init({self._args([low(re.sub(r'^init(With|By|For|From|In)?', '', pieces[0])), *pieces[1:]], args, sel, pieces)})"
        base, names = naming(sel, not own)
        return f"{to}.{base}({self._args(names, args, sel, pieces)})"

    def _new(self, c: Call) -> str:
        cls, sel = self._cls(c.to[0]), c.to[1]
        pieces = sel.split(":")[:-1]
        if not pieces:
            return f"{cls}()"
        first = re.sub(r"^init(With|By|For|From|In)?", "", pieces[0])
        return f"{cls}({self._args([low(first), *pieces[1:]], c.args, sel, pieces)})"

    def _fn(self, c: Call) -> str:
        n, known, out = c.to, CONSTS.get(c.to, {}), []
        if n == "_objc_exception_throw":
            return f"throw {self.x(c.args[0]) if c.args else 'error'}"
        for i, a in enumerate(c.args):
            v = real(a)
            if isinstance(v, tuple) and v[0] in ("ref", "sp") and v[1] not in self.slots:
                self.tags.setdefault(v[1], SLOTS.get(n, "v"))
            t = known.get(i, {}).get(v[1]) if isinstance(v, tuple) and v[0] == "n" else None
            out.append(t or self.x(a))
        return f"{self.app.plain(n)}({', '.join(out)})"

    def _app(self, c: Call) -> str:
        f = self.app.fn(c.to)
        if f.kind == "meth" and len(c.args) >= 2:              # 메서드를 곧바로 부른 것
            m = Call(c.block, c.at, "msg", f.name, c.args[0], c.args[2:], c.addr)
            m.uses = c.uses
            return self._msg(m)
        args = ", ".join(self.arg(a) for a in self._flat(c.args))
        if c.recv is None or isinstance(c.recv, tuple) and c.recv[0] in ("old", "?", "none"):
            return f"{f.name}({args})"
        sel = self.app.cores[c.to][1].sel if c.to in self.app.cores else ""
        if sel in self.app.props:
            return f"{self._to(c)}.{ident(sel)}"
        return f"{self._to(c)}.{low(sel[3:-1])} = {args}" if sel[:3] == "set" and low(sel[3:-1]) in self.app.props else f"{self._to(c)}.{f.name}({args})"

    def _swift(self, c: Call) -> str:
        s = c.to[0]
        def given(a) -> bool:                                  # 적지 않은 값(기본값)은 컴파일러가 넣은 것
            return real(a) != ("dflt",)
        out = []
        for n, a, t in zip((*s.labels, *[""] * 40), c.args, (*(s.params or ()), *[""] * 40)):
            if given(a):
                w = self.arg(a, t)
                out.append((f"{n}: " if n else "") + (w[1:-1] if t.endswith("...") and w[:1] == "[" and w[-1:] == "]" else w))
        args = ", ".join(out)
        owner = s.ctx[-1] if len(s.ctx) > 1 else ""
        to = self._to(c) if c.recv is not None else owner
        base = ident(s.base) if s.base[:1].isalpha() or s.base[:1] == "_" else s.base
        if s.kind == "init":
            return f"{owner}({args})"
        if s.kind in ("get", "modify", "read", "addr", "let"):
            return f"{to}[{args}]" if base == "subscript" else f"{to}.{base}" if to else base
        if s.kind == "set":
            v = self.arg(c.args[-1], s.params[-1] if s.params else "")
            return f"{to}.{base} = {v}" if to else f"{base} = {v}"
        if not base[:1].isalpha() and base[:1] != "_" and len(c.args) == 2:
            return f"({self.x(c.args[0], 8)} {base} {self.x(c.args[1], 8)})"
        return f"{to}.{base}({args})" if to else f"{base}({args})"

    def _enter(self, fn):
        """안쪽 클로저가 받는 값의 이름이 바깥의 이름과 겹치지 않게"""
        fn.names = [self._name(n) for n in fn.names]

        def new(v):
            return v if not isinstance(v, tuple) else ("arg", fn.names[v[2]], v[2]) if v[:1] == ("arg",) else tuple(new(x) for x in v) if v[:1] in (("hi",), ("ptr",), ("part",)) else v
        fn.entry.update({k: new(v) for k, v in fn.entry.items() if k != "caps"})
        return fn

    def _block(self, v) -> str:
        """블록 · 클로저: 그 자리에 본문을 적는다"""
        _, addr, form, caps = v
        app, b = self.app, self
        while b is not None and b.fn.addr != addr:
            b = b.outer
        if not addr or b is not None or self.deep > 6 or addr not in app.known_starts:
            return app.fn_name(addr) if addr else "{ }"
        fn = self._enter(app.closure(addr, form, caps, self.fn))
        lift = Lift(app, fn.addr, fn.end, fn.cls, fn.entry).run()
        app.used[addr] = self.fn.addr
        while (got := self._through(fn, lift)) is not None:
            fn, lift = got
            app.used[fn.addr] = self.fn.addr
        lines = Body(app, fn, lift, self).lines()
        head = f" ({', '.join(fn.names)}) in" if fn.names else ""
        if not lines:
            return "{" + head + " }"
        if len(lines) == 1 and len(lines[0]) < 90 and "\n" not in lines[0]:
            return "{" + head + " " + lines[0] + " }"
        return "{" + head + "\n" + "\n".join("    " + x.replace("\n", "\n    ") for x in lines) + "\n}"

    def _through(self, fn, lift):
        """붙잡아 둔 값을 풀어 다른 함수에 넘기기만 하는 함수면, 그 함수를 제자리에 놓는다 → (함수, 흐름) 또는 None"""
        app, stm = self.app, [s for b in lift.seq for s in b.stm if isinstance(s, (Call, Store))]
        if len(stm) != 1 or not isinstance(stm[0], Call) or lift.last is None or stm[0].kind != "app" or stm[0].to != lift.last[0]:
            return None
        to, regs = lift.last
        f = app.fn(to)
        if to not in app.known_starts or f.kind in ("meth", "c") or f.swift is not None and f.swift.kind != "closure" or f.swift is None and not f.name.startswith("sub_"):
            return None
        new = app.closure(to, "", (), self.fn)
        k = len(new.names)
        if f.swift is None:                                    # 이름이 없으면 받는 값은 바깥 함수의 것 그대로다
            new.names, new.types, new.ret, new.void, new.entry = list(fn.names), list(fn.types), fn.ret, fn.void, {}
        else:
            self.taken.difference_update(fn.names)
            self._enter(new)
        for r, v in regs.items():
            if f.swift is not None and new.entry.get(r) is not None and r < 8 and r < k:
                continue
            if isinstance(v, Val):
                if r < app.count(to)[0]:
                    return None
                continue
            if isinstance(v, tuple) and v[0] not in ("old", "a", "?", "none"):
                new.entry[r] = v
        new.entry["caps"] = fn.entry.get("caps")
        return new, Lift(app, new.addr, new.end, new.cls, new.entry).run()

    # ------------------------------------------------------------------ 문장
    def _texts(self) -> None:
        for b in self.lift.order:
            self.info[b] = self._text(b)

    def _text(self, b) -> tuple:
        """묶음 하나 → (줄들, 조건 (참일 때 · 거짓일 때), 나가는 길마다 할 일)"""
        out, pend = [], []

        def say(v):
            """기다리던 값에 이름을 붙여 적는다"""
            text, _ = v.name
            v.inline, v.name = False, ""
            out.append(f"let {self.name(v)} = {text}")

        def settle(held, all_):
            """held: 지금 문장이 바로 쓰는 값들. 차례가 뒤바뀌지 않게, 끝에 이어진 것만 끼워 넣고 앞의 것은 적는다"""
            i = len(pend)
            while i and pend[i - 1] in held:
                i -= 1
            cut = i if all_ else max((j + 1 for j in range(i) if pend[j] in held), default=0)
            for v in pend[:cut]:
                say(v)
            keep = pend[cut:i]
            pend[:] = keep

        def held(*vs) -> set:
            got, stack = set(), list(vs)
            while stack:
                v = real(stack.pop())
                if isinstance(v, tuple):
                    if not (v and v[0] == "block"):
                        stack += [x for x in v if isinstance(x, (tuple, Val))]
                elif isinstance(v, Val) and v.inline:
                    got.add(v)
            return got

        def wait(v, text, q=9):
            v.inline, v.name = True, (text, q)
            pend.append(v)
        for s in b.stm:
            if isinstance(s, Store):
                w = real(s.what)
                if w in (NONE, Q, s.to) or isinstance(w, tuple) and w[0] in ("hi", "old", "part") or len(s.to) > 1 and isinstance(s.to[1], tuple) and s.to[1][:1] in (("old",), ("?",), ("none",)):
                    continue
                settle(held(w, s.to), True)
                t = self._place(s.to)
                out.append(f"{'var ' if s.to[0] == 'slot' and s.to[1] not in self.slots or s.to[0] == 'slot' and self._first(s.to[1]) else ''}{t} = {self._stored(s, w)}")
                continue
            if not s.uses and not (isinstance(s, Call) and s.kind not in ("box", "list")) or isinstance(s, Call) and s.kind == "list":
                continue                                       # 아무도 쓰지 않는 읽기
            if isinstance(s, Call):
                if s.kind == "swift" and s.to[0].base in ("_assertionFailure", "_fatalErrorMessage") and any(isinstance(a, tuple) and a[0] == "str" and "Unexpectedly found nil" in a[1] for a in s.args):
                    continue                                   # 느낌표(!)로 연 값이 없을 때: 컴파일러가 넣은 것
                vs = (s.recv, *s.args, *(s.to if isinstance(s.to, tuple) and s.kind in ("new", "ptr") else ()))
                once = s.uses == 1 and s.user is b
                hold = held(*[v for v in vs if isinstance(v, (tuple, Val))])
                settle(hold, not once)
                text = self.call(s)
                if not s.uses:
                    out.append(text)
                elif once and len(text) < 120 and "\n" not in text:
                    wait(s, text)
                else:
                    if once:                                   # 길어서 끼워 넣지 않는다: 앞의 것부터 적는다
                        for v in pend:
                            say(v)
                        pend.clear()
                    out.append(f"let {self.name(s)} = {text}")
                continue
            if s.of[0] == "item":
                continue
            if s.of[0] == "same":                              # 열거하는 값을 다시 읽은 것
                s.inline, s.name = True, (self.name(s.of[1]), 9)
                continue
            hold = held(s.of)
            once = s.uses == 1 and s.user is b
            settle(hold, not once)
            text = self.x(s.of) if isinstance(s, Let) else self._place(s.of, s if s.of[0] == "fld" else None)
            if once and len(text) < (100 if isinstance(s, Load) else 1500 if s.of[0] in ("and", "or") else 110 if s.of[0] == "text" else 60):
                wait(s, text, rank(s.of) if isinstance(s, Let) else 9)
            elif isinstance(s, Load) and s.of[0] in ("pslot", "var"):
                s.inline, s.name = True, (text, 9)
            else:
                if once:
                    for v in pend:
                        say(v)
                    pend.clear()
                out.append(f"let {self.name(s)} = {text}")
        cond, ways, t = None, {}, b.term
        if t[0] == "if":
            now = held(t[1])
            settle(now, True)
            cond = self.test(t[1]), self.test(negate(t[1])), tuple(v.name[0] for v in now if isinstance(v, Call))
        elif t[0] == "switch":
            settle(held(t[1]), True)
            cond = self.x(t[1]), "", ()
        elif t[0] == "each":
            settle(held(t[2]), True)
            cond = f"for {self.name(t[1])} in {self.x(t[2])}", "", ()
        elif t[0] == "ret":
            v = self._result(b)
            settle(held(v) if v is not None else set(), True)
            ways[None] = "return" + (f" {self._gives(v)}" if v is not None else "")
        for s in b.succs:
            if (tail := self._tail(s)) is not None:
                v = tail[0]
                if isinstance(v, Phi) and v.block is s:
                    v = real(v.ops[s.preds.index(b)])
                settle(held(v) if v is not None else set(), True)
                ways[s] = [("ret", "return" + (f" {self._gives(v)}" if v is not None and v not in (NONE, Q) else ""))]
                continue
            todo = [(p, real(p.ops[s.preds.index(b)])) for p in self.live.get(s, ())]
            todo = [(p, o) for p, o in todo if o is not p and self.same.get(o) is not p and o not in (Q, NONE) and not (isinstance(o, tuple) and o[0] in ("old", "hi"))]
            ways[s] = self._copies(todo, settle, held, len(b.succs) == 1)
        settle(set(), True)
        return out, cond, ways

    def _first(self, off: int) -> bool:
        """스택 자리에 처음 적는가 (그때만 var 를 붙인다)"""
        got = self.__dict__.setdefault("_opened", set())
        if off in got:
            return False
        got.add(off)
        return True

    def _stored(self, s, w) -> str:
        t = self.app.field_type(self.app.kind_of(s.to[1], self.lift), s.to[2]) if s.to[0] == "fld" else ""
        return ("nil" if s.to[0] == "slot" and w == ("n", 0) else self.arg(w, t))

    def _gives(self, v) -> str:
        return self.arg(v, self.fn.swift.ret if self.fn.swift is not None else self.fn.ret)

    def _copies(self, todo: list, settle, held, alone: bool) -> list:
        """갈림길이 만나는 곳의 변수에 값을 넣는다. 서로 엇갈리면 잠시 둘 곳을 쓴다"""
        out = []
        while todo:
            for i, (p, o) in enumerate(todo):
                if not any(self._reads(q, p) for j, (_, q) in enumerate(todo) if j != i):
                    settle(held(o), alone)
                    out.append(("s", f"{self.name(p)} = {self._as(p, o)}"))
                    todo.pop(i)
                    break
            else:
                p, o = todo.pop(0)
                t = self._name(self.name(p))
                out.insert(0, ("s", f"let {t} = {self.x(o)}"))
                keep = Let(None, 0, Q)
                keep.name = t
                todo.append((p, keep))
        return out

    def _as(self, p, o) -> str:
        if o in (("n", 0), ("n", 1)) and (k := self.kind(p)) in ("obj", "bool"):
            return ("true" if o[1] else "false") if k == "bool" else "nil" if not o[1] else "1"
        return self.x(o)

    @staticmethod
    def _reads(v, p) -> bool:
        stack = [v]
        while stack:
            v = real(stack.pop())
            if v is p:
                return True
            if isinstance(v, tuple):
                stack += [x for x in v if isinstance(x, (tuple, Val))]
        return False

    def _tail(self, s):
        """돌려주기만 하는 묶음이면 (값,)"""
        if s in self.tails:
            return self.tails[s]
        got = None
        if s.term[0] == "ret" and len(s.preds) > 1 and not any(isinstance(x, (Call, Store)) or x.uses for x in s.stm):
            v = self._result(s)
            v = real(v) if v is not None else None
            if not any(p is not v for p in self.live.get(s, ())) and (not isinstance(v, Phi) or v.uses == 1):
                got = v,
        self.tails[s] = got
        return got

    # ------------------------------------------------------------------ 갈림길 → 구조
    def _shape(self) -> None:
        order = self.lift.order
        num = self.num = {b: i for i, b in enumerate(order)}
        n = len(order)
        idom, again = [0] + [-1] * (n - 1), True
        while again:
            again = False
            for i in range(1, n):
                new = -1
                for p in order[i].preds:
                    j = num[p]
                    if idom[j] < 0:
                        continue
                    if new < 0:
                        new = j
                        continue
                    while j != new:
                        while j > new:
                            j = idom[j]
                        while new > j:
                            new = idom[new]
                if new >= 0 and idom[i] != new:
                    idom[i], again = new, True
        self.idom, kids, size = idom, [[] for _ in range(n)], [1] * n
        for i in range(n - 1, 0, -1):
            kids[idom[i]].append(order[i])
            size[idom[i]] += size[i]
        self.kids, self.size = [k[::-1] for k in kids], size
        self.loops, forward = {}, [0] * n
        for b in order:
            for s in b.succs:
                if self._above(s, b):
                    body, todo = self.loops.setdefault(s, {s}), [b]
                    while todo:
                        x = todo.pop()
                        if x not in body:
                            body.add(x)
                            todo += x.preds
                elif num[s] > num[b]:
                    forward[num[s]] += 1
        self.merge = {b for b in order if forward[num[b]] > 1 and self._tail(b) is None}
        self.after, self.open = set(), set()

    def _above(self, a, b) -> bool:
        """a 를 거쳐야만 b 에 닿는가"""
        i, j = self.num[a], self.num[b]
        while j > i:
            j = self.idom[j]
        return i == j

    def _seq(self, b) -> list:
        out = []
        while b is not None:
            kids = [k for k in self.kids[self.num[b]] if self._tail(k) is None]
            if b in self.loops and b not in self.open:
                self.open.add(b)
                body = self.loops[b]
                away = [k for k in kids if k not in body]
                outs = [k for k in away if k in self.merge]
                rest = [k for k in away if k not in self.merge and not self._trap(k)]
                if rest:
                    outs.append(max(rest, key=lambda k: (self.size[self.num[k]], self.num[k])))
                self.after.update(outs)
                inner = [("loop", b, self._seq(b))] if b.term[0] != "each" else self._seq(b)
                if not outs:
                    return out + inner
                b = self._wrap(out, inner, sorted(outs, key=self.num.get))
                continue
            into = [k for k in kids if k in self.merge and k not in self.after]
            part, tail = self._part(b)
            if not into:
                out += part
                b = tail
                continue
            inner = part + (self._seq(tail) if tail is not None else [])
            b = self._wrap(out, inner, into)
        return out

    def _wrap(self, out: list, inner: list, marks: list):
        for y in marks[:-1]:
            inner = [("do", y, inner)] + self._seq(y)
        out.append(("do", marks[-1], inner))
        return marks[-1]

    def _trap(self, b) -> bool:
        return b.term[0] == "stop" and not self.info[b][0]

    def _edge(self, b, s) -> tuple:
        """b 에서 s 로 가는 길 → (할 일, 이어 적을 묶음 또는 None)"""
        todo = list(self.info[b][2].get(s, ()))
        if todo and todo[-1][0] == "ret":
            return todo, None
        if self._trap(s):
            return [(TRAP,)], None
        if self._above(s, b):
            return todo + [("continue", s)], None
        if s in self.merge or s in self.after:
            return todo + [("break", s)], None
        if self.num[s] <= self.num[b]:
            return todo + [("goto", s)], None
        return todo, s

    def _part(self, b) -> tuple:
        lines, cond, ways = self.info[b]
        out, t = [("s", x) for x in lines], b.term
        if t[0] == "ret":
            return out + [("ret", ways[None])], None
        if t[0] == "jump" or t[0] == "if" and len(b.succs) == 1:
            e, s = self._edge(b, b.succs[0])
            return out + e, s
        if t[0] == "if" and len(b.succs) == 2:
            (e1, s1), (e2, s2) = self._edge(b, t[2]), self._edge(b, t[3])
            if e1 == [(TRAP,)]:
                return out + e2, s2
            if e2 == [(TRAP,)]:
                return out + e1, s1
            n1, n2 = (self.size[self.num[s]] if s is not None else 0 for s in (s1, s2))
            if (n1, len(e1)) <= (n2, len(e2)):
                return out + [("if", cond, e1 + (self._seq(s1) if s1 is not None else []), None), *e2], s2
            return out + [("if", turn(cond), e2 + (self._seq(s2) if s2 is not None else []), None), *e1], s1
        if t[0] == "each":
            e, s = self._edge(b, t[4])
            return out + [("loop", b, self._seq(t[3]), cond[0]), *e], s
        if t[0] == "switch":
            by: dict = {}
            for c, s in t[2]:
                by.setdefault(s, []).append(c)
            arms = []
            for s, cs in by.items():
                e, nxt = self._edge(b, s)
                if e == [(TRAP,)]:
                    continue
                arms.append((cs, e + (self._seq(nxt) if nxt is not None else [])))
            return out + [("switch", cond[0], arms)], None
        return out + [("stop",)], None

    # ------------------------------------------------------------------ 구조 다듬기
    def _clean(self, lst: list, falls: frozenset, deep: int = 0) -> list:
        """끝에 닿으면 저절로 되는 break · continue 를 없애고 if / else 로 바꾼다. falls: 끝에 닿는 것과 같은 뜻인 것들"""
        out = []
        for i, e in enumerate(lst):
            last = i == len(lst) - 1
            if e[0] == "do":
                inner = self._clean(e[2], (falls if last else frozenset()) | {("break", e[1])}, deep)
                if has(inner, "break", e[1]):
                    out.append(("do", e[1], inner))
                else:
                    out += inner
            elif e[0] == "loop":
                outs = {y for k, y in falls if k == "break"} if last else {lst[i + 1][1]} if len(e) > 3 and lst[i + 1][0] == "break" else set()
                out.append(("loop", e[1], self._clean(swap(e[2], outs, e[1]), frozenset({("continue", e[1])}), deep + 1), *e[3:]))
            elif e[0] == "if":
                yes, no = e[2], e[3] or []
                rest = lst[i + 1:]
                if rest and not no and yes and yes[-1][0] == "break" and yes[-1] in falls and deep < 8:
                    out.append(self._fork(e[1], self._clean(yes[:-1], falls, deep + 1), self._clean(rest, falls, deep + 1)))
                    return self._shut(out, falls)
                f = falls if last else frozenset()
                out.append(self._fork(e[1], self._clean(yes, f, deep + 1), self._clean(no, f, deep + 1)))
            elif e[0] == "switch":
                f = falls if last else frozenset()
                out.append(("switch", e[1], [(c, self._clean(a, f, deep + 1)) for c, a in e[2]]))
            else:
                out.append(e)
        return self._shut(out, falls)

    @staticmethod
    def _shut(out: list, falls) -> list:
        while out and out[-1][0] in ("break", "continue", "ret") and out[-1] in falls:
            out.pop()
        return [x for e in out for x in ([e] if e[0] != "if" or e[2] or e[3] else [("s", c) for c in e[1][2]])]             # 갈림길은 없어져도 조건에서 부른 것은 남는다

    @staticmethod
    def _fork(cond, yes, no):
        if not yes and no:
            return "if", turn(cond), no, None
        return "if", cond, yes, no or None

    # ------------------------------------------------------------------ 줄로
    def lines(self) -> list:
        lift = self.lift
        if not lift.seq:
            return []
        self._uses()
        self.live, self.tails, self.same = {}, {}, {}
        if any(v == ("err",) for b in lift.seq for v in b.defs.values()):
            self.taken.add("error")                            # 던져진 오류의 이름으로 남겨 둔다
        for p in lift.phis:
            if p.uses and p.to is None:
                self.live.setdefault(p.block, []).append(p)
        for b in lift.seq:                                     # 자리를 내주는 곳의 이름표
            for s in b.stm:
                if isinstance(s, Call):
                    self._tag(s)
        for ps in self.live.values():                          # 다른 변수에 옮기려고만 쓰는 변수는 그 변수와 같은 것이다
            for p in ps:
                for o in p.ops:
                    o = real(o)
                    if isinstance(o, Phi) and o.uses == 1 and o is not p and o.block.pos < p.block.pos and not any(self._reads(q, p) for q in o.ops):
                        self.same[o] = p
        self._texts()
        self._shape()
        end = "return"
        if self.fn.swift is not None and self.fn.swift.size < 0 and any(isinstance(s, Store) and s.to == ("out",) for b in lift.seq for s in b.stm):
            end = "return result"
        tree = self._clean(self._seq(lift.order[0]), frozenset({("ret", "return")}) if end == "return" else frozenset())
        if end != "return":
            tree = answer(tree)
        out: list = []
        self._print(tree, 0, out, None, False)
        return out

    def _tag(self, c: Call) -> None:
        if c.kind in ("msg", "sup"):
            for p, a in zip(c.to.split(":"), c.args):
                if isinstance(a, tuple) and a[0] == "ref":
                    self.tags.setdefault(a[1], argname(p))
        elif c.kind == "fn":
            for a in c.args:
                if isinstance(a, tuple) and a[0] == "ref" and c.to in SLOTS:
                    self.tags.setdefault(a[1], SLOTS[c.to])

    def _mark(self, b) -> str:
        if b not in self.marks:
            self.marks[b] = f"L{len(self.marks) + 1}"
        return self.marks[b]

    def _print(self, tree: list, ind: int, out: list, loop, inner: bool) -> None:
        """loop: 가장 가까운 반복 · inner: 그 안의 switch 속인가"""
        pad = "    " * ind
        for e in tree:
            k = e[0]
            if k == "s":
                out.append(pad + e[1].replace("\n", "\n" + pad))
            elif k == "ret":
                out.append(pad + e[1].replace("\n", "\n" + pad))
            elif k == "if":
                self._if(e, ind, out, loop, inner)
            elif k == "do":
                i = len(out)
                out.append("")
                self._print(e[2], ind + 1, out, loop, inner)
                out[i] = f"{pad}{self._mark(e[1])}: do {{"
                out.append(pad + "}")
            elif k == "loop":
                self._loop(e, ind, out)
            elif k == "switch":
                out.append(f"{pad}switch {e[1]} {{")
                for cs, arm in e[2]:
                    cs = [c for c in cs if c is not None]
                    out.append(f"{pad}case {', '.join(map(str, cs[:40]))}:" if cs else f"{pad}default:")
                    n = len(out)
                    self._print(arm, ind + 1, out, loop, True)
                    if len(out) == n:
                        out.append(pad + "    break")
                out.append(pad + "}")
            elif k == "leave":
                out.append(pad + ("break" if e[1] is loop and not inner else f"break {self._mark(e[1])}"))
            elif k == "break":
                out.append(f"{pad}break {self._mark(e[1])}")
            elif k == "continue":
                out.append(pad + ("continue" if e[1] is loop else f"continue {self._mark(e[1])}"))
            elif k == "goto":
                out.append(f"{pad}// goto {self._mark(e[1])}")

    def _if(self, e, ind, out, loop, inner, lead: str = "") -> None:
        pad = "    " * ind
        out.append(f"{pad}{lead}if {e[1][0]} {{".replace("\n", "\n" + pad))
        self._print(e[2], ind + 1, out, loop, inner)
        if e[3]:
            if len(e[3]) == 1 and e[3][0][0] == "if":
                self._if(e[3][0], ind, out, loop, inner, "} else ")
                return
            out.append(pad + "} else {")
            self._print(e[3], ind + 1, out, loop, inner)
        out.append(pad + "}")

    def _loop(self, e, ind, out) -> None:
        pad, b, body = "    " * ind, e[1], e[2]
        head, foot = "while true {" if len(e) < 4 else e[3] + " {", "}"
        if len(e) > 3:
            pass
        elif body and body[0][0] == "if" and body[0][2] == [("leave", b)] and not body[0][3]:
            head, body = f"while {body[0][1][1]} {{", body[1:]
        elif len(body) > 1 and body[-1] == ("leave", b) and body[-2][0] == "if" and body[-2][2] == [("continue", b)] and not has(body[:-2], "continue", b):
            head, foot, body = "repeat {", f"}} while {body[-2][1][0]}", body[:-2]
        elif body and body[-1][0] == "if" and body[-1][2] == [("leave", b)] and not body[-1][3] and not has(body[:-1], "continue", b):
            head, foot, body = "repeat {", f"}} while {body[-1][1][1]}", body[:-1]
        i = len(out)
        out.append("")
        self._print(body, ind + 1, out, b, False)
        out[i] = f"{pad}{self.marks[b] + ': ' if b in self.marks else ''}{head}".replace("\n", "\n" + pad)
        out.append((pad + foot).replace("\n", "\n" + pad))


def rank(v) -> int:
    """식을 묶는 세기: 약한 것이 안에 들면 괄호가 있어야 한다"""
    return {"pick": 0, "or": 1, "and": 2, "c": 3, "else": 4, "op": 5, "un": 8, "not": 8}.get(v[0], 9)


def code(t: str) -> str:
    """ObjC 의 꼴이나 Swift 의 종류 이름 → 갈래 한 글자: @ 객체 · B 참거짓 · q 수"""
    if t == "Bool" or t == "ObjCBool":
        return "B"
    if t.endswith("?") and len(t) > 2:
        return "@"
    if len(t) > 2 and t[0].isupper() and t[1].isalpha():
        return "q" if t in ("Int", "UInt", "Int32", "UInt32", "Int64", "UInt64", "UInt8", "Int8") else "d" if t in ("Double", "Float", "CGFloat") else "@" if t not in ("Any",) else ""
    return t.lstrip("rnNoORV")[:1]


def turn(cond: tuple) -> tuple:
    return cond[1], cond[0], cond[2]


def answer(lst: list) -> list:
    """돌려줄 값을 부른 쪽이 준 자리에 두고 끝나는 함수: result = x · return → return x"""
    out: list = []
    for e in lst:
        if e[0] == "if":
            e = "if", e[1], answer(e[2]), answer(e[3]) if e[3] else None
        elif e[0] in ("do", "loop"):
            e = e[0], e[1], answer(e[2]), *e[3:]
        elif e[0] == "switch":
            e = "switch", e[1], [(c, answer(a)) for c, a in e[2]]
        if e == ("ret", "return"):
            if out and out[-1][0] == "s" and out[-1][1].startswith("result = "):
                e = "ret", "return " + out.pop()[1][9:]
            else:
                e = "ret", "return result"
        out.append(e)
    return out


def has(lst: list, kind: str, label) -> bool:
    todo = [lst]
    while todo:
        for e in todo.pop():
            if e[0] == kind and e[1] is label:
                return True
            if e[0] == "if":
                todo += [e[2], e[3] or []]
            elif e[0] in ("do", "loop"):
                todo.append(e[2])
            elif e[0] == "switch":
                todo += [a for _, a in e[2]]
    return False


def swap(lst: list, outs: set, loop) -> list:
    """반복 안에서 바로 바깥으로 나가는 것은 그 반복을 끝내는 것과 같다"""
    if not outs:
        return lst
    out = []
    for e in lst:
        if e[0] == "break" and e[1] in outs:
            e = "leave", loop
        elif e[0] == "if":
            e = "if", e[1], swap(e[2], outs, loop), swap(e[3], outs, loop) if e[3] else None
        elif e[0] in ("do", "loop"):
            e = e[0], e[1], swap(e[2], outs, loop), *e[3:]
        elif e[0] == "switch":
            e = "switch", e[1], [(c, swap(a, outs, loop)) for c, a in e[2]]
        out.append(e)
    return out
