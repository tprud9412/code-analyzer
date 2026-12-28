"""값이 어디서 왔는가를 거슬러 올라간다 (자바 · 코틀린 · 스위프트). 모바일 규칙(mobile.py)이 열쇠 · IV · 비밀번호의 출처를 묻는다.

  lit      코드에 적어 둔 값 (글자 · 상수 · 바이트 목록)          zero   아무것도 채우지 않은 배열
  res      앱에 함께 넣은 값 (strings.xml · BuildConfig · assets)   prefs  설정 파일(SharedPreferences · UserDefaults)에서 꺼낸 값
  device   기기 번호 · 패키지 이름처럼 다른 앱도 아는 값            user   사용자가 입력한 값
  outer    다른 앱 · 링크가 보낸 값 (인텐트 · 딥링크)
  safe     열쇠 보관소 · 암호용 난수에서 온 값                      ?      모른다

변수 · 필드 · 상수 · 다른 함수의 돌려주는 값 · 부르는 쪽이 넘긴 값까지 따라간다. 하나라도 모르면 모른다고 적는다: 고정이라고 잘못 말하지 않기 위해서다.
값이 들어오는 길이 여럿이고 그 가운데 한 길로 앱에 적힌 값이 그대로 들어가면 some 에 따로 적는다 (안에서는 "!" 로 나른다)."""
from __future__ import annotations

from .anon import _BINARY, _CALL, _CLASS, _DEFINE, _LAMBDA, _MEMBER, _NAME, _NEW
from .conds import Body

# 값은 그대로 두고 모양만 바꾸는 부르기
_PASS = frozenset(("getbytes", "tobytearray", "encodetobytearray", "tochararray", "trim", "strip", "substring", "tostring", "copyof", "copyofrange", "copyofrangecompat", "decode", "decodebase64", "decodehex",
                   "encode", "encodetostring", "encodebase64", "encodehex", "encodehexstring", "tolowercase", "touppercase", "lowercase", "uppercase", "replace", "concat", "plus", "data", "bytes", "utf8", "arrayobject",
                   "getencoded", "valueof", "string", "stringbuilder", "append", "reverse", "reversed", "hextobytes", "hexstringtobytearray", "tobyte", "base64decode", "fromhex", "parsehexbinary", "string8", "wrap",
                   "array", "clone", "take", "drop", "padend", "padstart", "repeat", "nsdata", "nsstring", "nsmutabledata", "using", "usingencoding", "datausingencoding", "bytearray", "checknotnull", "requirenonnull",
                   "checknotnullexpressionvalue", "format", "join", "utf8string", "cstring", "baseaddress", "generatesecret", "of", "listof", "arrayof", "bytearrayof", "ubytearrayof", "intarrayof", "chararrayof",
                   "uint32", "int32", "uint", "int", "uint8", "int64", "numericcast", "ccalgorithm", "toint", "parseint", "stringplus", "aslist", "tolist", "map", "encodeutf8", "decodeutf8", "bytestring", "tochars", "tobytes", "init", "orempty", "digest", "sha256", "sha1", "md5", "sha512", "hash", "sha256hex", "md5hex", "hmac"))
_PREFS_GET = frozenset(("getstring", "getstringset", "getint", "getlong", "string", "object", "data", "value", "stringforkey", "objectforkey", "dataforkey", "decodestring", "decodebytes", "getbytes"))
_PREFS = ("sharedpreferences", "userdefaults", "preferencemanager", "mmkv", "prefs", "preference", "spref", "sharedpref")
_DEVICE = frozenset(("getdeviceid", "getimei", "getmeid", "getserial", "getmacaddress", "getpackagename", "getsimserialnumber", "getline1number", "getsubscriberid", "identifierforvendor", "getadvertisingidinfo"))
_DEVICE_AT = ("android_id", "build.serial", "build.model", "build.id", "build.fingerprint", "build.device", "build.board", "build.brand", "build.manufacturer", "identifierforvendor", "bundleidentifier", ".packagename")
_USER = frozenset(("gettext", "readline", "readpassword", "getpassword"))
_OUTER = frozenset(("getstringextra", "getqueryparameter", "getdatastring", "getextras", "getserializableextra", "getparcelableextra", "getbundleextra", "getlastpathsegment", "getintextra", "getlongextra", "getbooleanextra", "getbytearrayextra",
                    "getcharsequenceextra", "getpathsegments", "geturidata", "queryitems"))
_SAFE = frozenset(("getkey", "getentry", "getsecretkey", "getprivatekey", "getpublickey", "generatekey", "generatekeypair", "nextbytes", "generateseed", "randomuuid", "randombytes", "securerandom", "secrandomcopybytes",
                   "getsecurerandom", "getiv", "getparameters", "keyagreement", "hkdf", "secitemcopymatching", "dofinal", "decrypt", "encrypt", "unwrap", "wrapkey", "getorcreate", "seckeycopykeyexchangeresult",
                   "sharedsecretfromkeyagreement", "generatedatakey"))
_RES = frozenset(("openrawresource", "getassets", "readassets", "getresources", "stringresource", "getidentifier"))
_FILLS = frozenset(("nextbytes", "secrandomcopybytes", "arc4random_buf"))
_COPIES = frozenset(("arraycopy", "memcpy", "copyinto", "getbytes", "get", "read", "readfully", "copybytes", "getchars"))
_LITS = frozenset(("string_literal", "character_literal", "decimal_integer_literal", "hex_integer_literal", "octal_integer_literal", "binary_integer_literal", "decimal_floating_point_literal", "text_block", "multiline_string_literal",
                   "number_literal", "line_string_literal", "multi_line_string_literal", "raw_string_literal", "integer_literal", "hex_literal", "real_literal", "bin_literal", "oct_literal", "long_literal", "float_literal"))
_NONE = frozenset(("null_literal", "null", "nil", "true", "false", "boolean_literal", "this", "self", "super", "this_expression", "self_expression", "super_expression", "class_literal"))
_HOLE = frozenset(("interpolation", "interpolated_expression", "interpolated_identifier"))
_KEY_OF = {"secretkeyspec": 0, "pbekeyspec": 0, "deskeyspec": 0, "desedekeyspec": 0, "x509encodedkeyspec": 0, "pkcs8encodedkeyspec": 0, "ivparameterspec": 0, "gcmparameterspec": 1, "symmetrickey": 0, "bytebuffer": 0}
_ADDS = frozenset(("append", "insert", "put", "write", "add"))          # 담는 그릇에 이어 붙이는 부르기
_BOX = frozenset(("hashmap", "linkedhashmap", "treemap", "concurrenthashmap", "arraylist", "hashset", "linkedlist", "bytearrayoutputstream", "stringbuffer", "mutablemapof", "mutablelistof", "hashmapof", "emptymap", "nsmutablestring"))
MAX = 240


def merge(a: dict, b: dict) -> dict:
    for k, v in b.items():
        a.setdefault(k, []).extend(x for x in v if x not in a.get(k, ()))
    return a


def dollars(s: str) -> list:
    """코틀린 글자 안의 $이름 (${…} 는 마디로 나뉘어 있다)"""
    out, i = [], s.find("$")
    while i >= 0:
        j = i + 1
        while j < len(s) and (s[j].isalnum() or s[j] == "_"):
            j += 1
        if j > i + 1 and not s[i + 1].isdigit() and s[i - 1:i] != "\\":
            out.append(s[i + 1:j])
        i = s.find("$", j)
    return out


def calls_of(b: Body) -> list:
    """이 함수의 부르기 [(이름, 받는 쪽 마디, [(이름표, 인자 마디)], 마디, 줄)]. 스위프트는 이름표가 있다"""
    if getattr(b, "_uses", None) is None:
        b._uses, b._use = [], {}
        for c in b.calls:
            u = _swift(b, c.node) if b.fn["lang"] == "swift" else None
            if u is None:
                r = None if c.recv == "new" else b.run._parts(c.node)[1]
                u = (c.name.lstrip("."), r, [(None, x) for x in c.nodes], c.node, c.line)
            b._uses.append(u)
            b._use[c.node.id] = u
    return b._uses


def _swift(b: Body, n):
    from .extract_mobile import IDENT
    kids = n.named_children
    if not kids:
        return None
    head, args = kids[0], []
    for part in kids[1:]:
        for box in ([part] if part.type != "call_suffix" else part.named_children):
            if box.type == "value_arguments":
                for a in box.named_children:
                    if a.type != "value_argument":
                        continue
                    lab = next((c for c in a.named_children if c.type == "value_argument_label"), None)
                    vals = [c for c in a.named_children if c.type != "value_argument_label"]
                    if vals:
                        args.append((b.t(lab).strip() if lab is not None else None, vals[-1]))
            elif box.type == "lambda_literal":
                args.append((None, box))
    recv, name = None, b.t(head)
    if head.type == "navigation_expression":
        recv, last = head.named_children[0], head.named_children[-1]
        name = b.t(next((c for c in last.named_children if c.type in IDENT), last)).lstrip(".")
    elif head.type == "call_expression":
        recv, name = head, ""
    return name.split("<")[0].rstrip("?!"), recv, args, n, b.line(n)


def inside(b: Body):
    """이 함수의 마디들. 안에 따로 선언한 함수와 클래스는 그쪽의 것이고, 이름 없는 자바 클래스의 메서드는 이 함수의 것이다"""
    stack = [b.node]
    while stack:
        n = stack.pop()
        if n is not b.node and (n.type in _CLASS or n.type in _DEFINE and not (n.parent is not None and n.parent.type == "class_body" and n.parent.parent is not None and n.parent.parent.type == "object_creation_expression")):
            continue
        yield n
        stack.extend(n.named_children)


def pairs_of(b: Body) -> list:
    """이 함수가 두 값을 견주는 자리: [([왼쪽, 오른쪽], 마디, 줄)]. a == b · a.equals(b) · Intrinsics.areEqual(a, b)"""
    out = []
    if b.fn["lang"] == "swift":                              # 스위프트의 비교는 conds 가 읽지 않는다
        return [(list(n.named_children), n, b.line(n)) for n in inside(b) if n.type == "equality_expression" and n.named_child_count == 2]
    calls_of(b)
    for c in b.cmps:
        u = b._use.get(c.node.id)
        if u is not None:                                    # a.equals(b) · areEqual(a, b) · StringsKt.equals(a, b, true) · equals$default(a, b, false, 2, null)
            args = [a for _k, a in u[2]][:-2 if u[0].endswith("$default") else None]
            kids = args[:2] if len(args) in (2, 3) else [u[1], *args] if u[1] is not None and len(args) == 1 else []
        else:
            kids = [x for x in c.node.named_children if "comment" not in x.type][:2]
        if len(kids) == 2 and c.op in ("==", "!=", ""):
            out.append((kids, c.node, c.line))
    return out


class Origins:
    def __init__(self, m):
        self.m, self.g, self.reader = m, m.g, m.reader
        self.held, self.busy, self.left, self.some = {}, set(), 0, []

    # ------------------------------------------------------------------ 묻는 곳
    def of(self, b: Body, n, env: dict | None = None) -> dict:
        """마디 n 의 값이 온 곳: 종류 → [(글, 파일, 줄)]"""
        self.left = MAX
        self.busy.clear()
        got = self._ev(b, n, env or {}, 0)
        self.some = got.pop("!", [])
        return got

    @staticmethod
    def fixed(got: dict) -> bool:
        """앱을 가진 사람이면 누구나 아는 값뿐인가"""
        return bool(got) and set(got) <= {"lit", "zero", "res"}

    # ------------------------------------------------------------------ 따라가기
    def _at(self, b: Body, n, said: str = "") -> tuple:
        s = " ".join((said or b.t(n)).split())
        return s if len(s) < 120 else s[:120] + "…", b.fn["file"], b.line(n)

    def _ev(self, b: Body, n, env: dict, deep: int) -> dict:
        self.left -= 1
        k = (b.fn["id"], n.id, n.start_byte)
        if deep > 14 or self.left < 0 or k in self.busy:
            return {"?": [self._at(b, n)]} if self.left < 0 or deep > 14 else {}
        self.busy.add(k)
        try:
            return self._one(b, n, env, deep)
        finally:
            self.busy.discard(k)

    def _all(self, b: Body, ns, env: dict, deep: int) -> dict:
        """값 여럿을 합쳐 하나를 만드는 식: 하나라도 모르면 앱에 적힌 값이 아니다"""
        ns = list(ns)
        if len(ns) == 1:
            return self._ev(b, ns[0], env, deep + 1)
        out = {}
        for x in ns:
            merge(out, self._ev(b, x, env, deep + 1))
        out.pop("!", None)
        return out

    @classmethod
    def _way(cls, out: dict, part: dict) -> None:
        """값이 들어오는 길 하나. 그 길로는 앱에 적힌 값이 그대로 들어가면 "!" 에 적어 둔다"""
        own = {k: v for k, v in part.items() if k != "!"}
        if cls.fixed(own):
            said = [x for k in ("lit", "res") for x in own.get(k, ())]
            if sum(len(s.strip("\"'")) for s, _f, _l in said) >= 8:
                merge(out, {"!": said})
        merge(out, part)

    def _row(self, b: Body, n, ns, env: dict, deep: int) -> dict:
        """적어 둔 목록 { 1, 2, 3 }: 모두 적힌 값이면 목록 전체가 값 하나다"""
        got = self._all(b, ns, env, deep)
        return {"lit": [self._at(b, n)]} if self.fixed(got) and "lit" in got else got

    def _one(self, b: Body, n, env: dict, deep: int) -> dict:
        t = n.type
        if t in _NONE:
            return {}
        if t in _LITS:
            holes, names = self._holes(n), dollars(b.t(n)) if b.fam == "kotlin" else []
            if holes or names:                               # "${key}!!" · "$key" · "\\(key)!!": 넣은 값이 정한다
                out = self._all(b, holes, env, deep)
                for nm in names:
                    merge(out, self._name(b, n, nm, env, deep))
                return out
            return {"lit": [self._at(b, n)]} if len(b.t(n).strip("\"'")) else {}
        calls_of(b)
        u = b._use.get(n.id)
        if u is not None:
            return self._call(b, u, env, deep)
        if t in _LAMBDA:
            return {"?": [self._at(b, n)]}
        if t in _MEMBER:
            return self._member(b, n, env, deep)
        if t in _NAME:
            return self._name(b, n, b.t(n), env, deep)
        if t == "array_creation_expression":
            v = n.child_by_field_name("value")
            return self._row(b, v, v.named_children, env, deep) if v is not None and v.named_child_count else {"zero": [self._at(b, n)]}
        if t in ("array_initializer", "array_literal", "collection_literal"):
            return self._row(b, n, n.named_children[:4], env, deep) if n.named_child_count else {"zero": [self._at(b, n)]}
        if t == "cast_expression":
            return self._ev(b, n.child_by_field_name("value") or n.named_children[-1], env, deep + 1)
        if t in ("as_expression", "type_cast_expression", "postfix_expression", "postfix_unary_expression", "force_unwrap_expression"):
            return self._ev(b, n.named_children[0], env, deep + 1) if n.named_children else {}
        if t == "ternary_expression" and n.named_child_count == 3 or t in ("elvis_expression", "nil_coalescing_expression") and n.named_child_count == 2:
            out = {}
            for x in n.named_children[-2:]:
                self._way(out, self._ev(b, x, env, deep + 1))
            return out
        if t in ("if_expression", "when_expression", "switch_expression", "try_expression") and b.fam == "kotlin":
            return {"?": [self._at(b, n)]}
        if t in ("array_access", "indexing_expression", "subscript_expression"):
            return self._ev(b, n.named_children[0], env, deep + 1)
        if t in _BINARY or n.named_children:
            return self._all(b, [c for c in n.named_children if "comment" not in c.type and not c.type.endswith(("operator", "_type", "type_identifier"))], env, deep)
        return {"?": [self._at(b, n)]}

    @staticmethod
    def _holes(n) -> list:
        out, st = [], list(n.named_children)
        while st:
            c = st.pop(0)
            if c.type in _HOLE:
                out += c.named_children or [c]
            elif "string" not in c.type and "content" not in c.type and "text" not in c.type and "escape" not in c.type:
                out.append(c)
        return out

    # ------------------------------------------------------------------ 이름
    def _name(self, b: Body, n, nm: str, env: dict, deep: int) -> dict:
        nm = nm.strip("`$")
        if nm in env:
            at = env[nm]
            return self._ev(at[0], at[1], at[2], deep + 1) if at is not None else {"?": [self._at(b, n)]}
        out, seen, more = {}, False, False
        for p in b.puts:
            if p.to.split(":")[0].strip() == nm and p.val is not None and not p.pair and p.val.type != "type_annotation" and not (p.node.start_byte <= n.start_byte < p.node.end_byte):
                seen, more = True, more or b.t(p.node)[:len(p.to) + 8].split("=", 1)[0].rstrip().endswith("+")          # key += x
                self._way(out, self._ev(b, p.val, env, deep + 1))
        got = self._filled(b, nm, env, deep)
        if got is not None:
            seen, more = True, True
            out.pop("zero", None)
            out.pop("lit", None)
            merge(out, got)
        if more:
            out.pop("!", None)
        if seen:
            return out
        if b.fn["lang"] == "swift" and (src := self._lent(b, nm)) is not None:          # key.withUnsafeBytes { p in … }
            return self._ev(b, src, env, deep + 1)
        if nm in (b.fn.get("params") or ()):
            return self._param(b, n, nm, deep)
        got = self._field(b, b.fn.get("cls") or "", nm, deep)
        return got if got is not None else {"?": [self._at(b, n)]}

    def _filled(self, b: Body, nm: str, env: dict, deep: int) -> dict | None:
        """배열을 채우는 부르기: random.nextBytes(iv) · System.arraycopy(src, 0, iv, 0, 16) · iv[i] = x"""
        out = None
        for name, recv, args, node, _l in calls_of(b):
            low = name.lower()
            if low in _ADDS and recv is not None and args and recv.type not in _MEMBER and b.t(recv).split(".")[0].split("(")[0].strip() == nm:          # sb.append(a).append(b)
                out = merge(out or {}, self._ev(b, args[-1][1] if low in ("insert", "put") else args[0][1], env, deep + 1))
                continue
            said = [b.t(a).strip().lstrip("&") for _k, a in args]
            if nm not in [s.split(".")[0] if low in _FILLS else s for s in said]:
                continue
            if low in _FILLS:
                out = merge(out or {}, {"safe": [self._at(b, node)]})
            elif low in _COPIES and len(args) > 1 or low in ("read", "readfully"):
                src = args[0][1] if said[0] != nm else recv
                out = merge(out or {}, self._ev(b, src, env, deep + 1) if src is not None else {"?": [self._at(b, node)]})
        for p in b.puts:
            if p.to.startswith(nm + "[") and p.val is not None:
                out = merge(out or {}, self._ev(b, p.val, env, deep + 1))
        return out

    @staticmethod
    def _lent(b: Body, nm: str):
        for name, recv, args, _n, _l in calls_of(b):
            if name in ("withUnsafeBytes", "withUnsafeMutableBytes", "withUnsafeBufferPointer", "let", "map", "flatMap") and recv is not None and args:
                head = b.t(args[-1][1])[:80].lstrip("{ (")
                if head.startswith(nm) and not head[len(nm):len(nm) + 1].isalnum():
                    return recv
        return None

    def _param(self, b: Body, n, nm: str, deep: int) -> dict:
        g, fid = self.g, b.fn["id"]
        i = b.fn["params"].index(nm)
        out, seen = {}, 0
        for e in g.rev.get(fid, [])[:12]:
            f = g.funcs.get(e["src"])
            if e["type"] != "call" or f is None or e.get("confidence") == "low" or f["id"] == fid or self.m.skip(f):
                continue
            up = self.reader.of(f)
            if up is None:
                continue
            for name, _r, args, _n, line in calls_of(up):
                if line == e["line"] and name == b.fn["name"] or line == e["line"] and b.fn.get("cls") == name:
                    vals = [a for k, a in args if k == nm] or ([args[i][1]] if i < len(args) else [])
                    if vals:
                        seen += 1
                        self._way(out, self._ev(up, vals[0], {}, deep + 1))
                    break
        return out if seen else {"?": [self._at(b, n, nm + " (부르는 쪽을 알 수 없는 인자)")]}

    def _member(self, b: Body, n, env: dict, deep: int) -> dict:
        s = b.t(n)
        low = s.lower().replace("?", "").replace("!", "")
        if any(low.endswith(d) or d + "." in low or low.endswith(d.lstrip(".")) for d in _DEVICE_AT):
            return {"device": [self._at(b, n)]}
        if ".r.string." in "." + low or low.startswith("r.") and low.count(".") == 2 or "buildconfig." in low:
            return {"res": [self._at(b, n)]}
        kids = n.named_children
        obj, last = kids[0], s.rsplit(".", 1)[-1].strip("?!() ")
        if last.lower() in _PASS or last in ("encoded", "utf8", "bytes", "rawRepresentation", "count"):
            return self._ev(b, obj, env, deep + 1)
        if last == "text" and ("field" in low or "edit" in low or "input" in low or "txt" in low or b.fn["lang"] in ("swift", "kotlin")):
            return {"user": [self._at(b, n)]}
        o = b.t(obj).split("<")[0].strip("?!")
        if o in ("this", "self", b.fn.get("cls") or "\0") or o.endswith((".this", "Companion")):
            got = self._field(b, b.fn.get("cls") or "", last, deep)
            if got is None and "." in o:                     # Outer.this.key · Outer.Companion.key
                got = self._field(b, o.split(".")[-2], last, deep)
            return got if got is not None else {"?": [self._at(b, n)]}
        for cls in (o.rsplit(".", 1)[-1], self.type(b, obj).split("<")[0].rsplit(".", 1)[-1].strip("?!") if obj.type in _NAME else ""):          # Keys.AES · 변수의 형으로 찾은 클래스
            if cls[:1].isupper() and (got := self._field(b, cls, last, deep)) is not None:
                return got
        return {"?": [self._at(b, n)]}

    # ------------------------------------------------------------------ 필드 · 상수
    def fields(self, repo: str, file: str, lang: str) -> dict:
        """이 파일의 클래스가 적어 둔 필드: (클래스, 이름) → 처음 값의 마디"""
        k = (repo, file)
        if k not in self.held:
            out = self.held[k] = {}
            got = self.reader._tree({"repo": repo, "file": file, "lang": lang})
            stack = [(got[0].root_node, "")] if got else []
            while stack:
                n, cls = stack.pop()
                t = n.type
                if t in _CLASS and t != "companion_object":
                    nm = n.child_by_field_name("name") or next((c for c in n.named_children if c.type in ("identifier", "type_identifier", "simple_identifier")), None)
                    cls = got[1][nm.start_byte:nm.end_byte].decode("utf-8", "replace") if nm is not None else cls
                elif t in _DEFINE or t in _LAMBDA:
                    continue
                if t in ("variable_declarator", "property_declaration", "field_declaration") and (t != "field_declaration"):
                    left = n.child_by_field_name("name") or n.child_by_field_name("pattern") or next((c for c in n.named_children if c.type in ("variable_declaration", "pattern", "identifier", "simple_identifier")), None)
                    right = n.child_by_field_name("value") or (n.named_children[-1] if n.named_child_count > 1 else None)
                    if left is not None and right is not None and right.id != left.id and not right.type.endswith(("type", "annotation", "accessors", "getter", "setter", "delegate", "modifiers")):
                        name = got[1][left.start_byte:left.end_byte].decode("utf-8", "replace").split(":")[0].strip()
                        out[(cls, name)] = (right, got[1])
                stack.extend((c, cls) for c in n.named_children)
        return self.held[k]

    def _field(self, b: Body, cls: str, nm: str, deep: int) -> dict | None:
        g, fn = self.g, b.fn
        places = [c for c in g.classes.get((fn["repo"], cls), []) if c["file"] == fn["file"]] or g.classes.get((fn["repo"], cls), [])[:2]
        out, seen, idle = {}, False, None
        for c in places or [{"file": fn["file"], "name": cls, "methods": []}]:
            held = self.fields(fn["repo"], c["file"], fn["lang"])
            at = held.get((c["name"], nm)) or next((v for (x, y), v in held.items() if y == nm and (not cls or c["file"] == fn["file"])), None)
            if at is not None:
                seen = True
                top = {**fn, "id": f"{c['file']}:{nm}", "file": c["file"], "cls": c["name"], "name": "<field>", "params": [], "kind": "field"}
                self._way(out, self._ev(Body(top, at[0], at[1]), at[0], {}, deep + 1))
            for m in c.get("methods", [])[:80]:              # 필드에 나중에 넣는 값
                f = g.funcs.get(m)
                ways = (f or {}).get("assigns") or {}
                if f is None or not any(w in ways for w in (nm, "this." + nm, "self." + nm)) or nm in (f.get("params") or ()) and "this." + nm not in ways and "self." + nm not in ways:
                    continue
                x = self.reader.of(f)
                for p in x.puts if x is not None else ():
                    if p.to.strip() in (nm, "this." + nm, "self." + nm) and p.val is not None:
                        if p.to.strip() == nm and nm in (f.get("local_types") or {}):
                            continue
                        if f["name"].startswith("set") and x.t(p.val).strip() in (f.get("params") or ()) and not any(e["type"] == "call" for e in g.rev.get(m, ())):
                            idle = {"?": [self._at(x, p.val)]}          # 아무도 부르지 않는 setter
                            continue
                        seen = True
                        self._way(out, self._ev(x, p.val, {}, deep + 1))
        return out if seen else idle

    # ------------------------------------------------------------------ 부르기
    def _call(self, b: Body, u: tuple, env: dict, deep: int) -> dict:
        name, recv, args, node, line = u
        low = name.lower().removesuffix("$default")
        said = b.t(node)
        flat = said.lower()
        rtxt = b.t(recv).lower() if recv is not None else ""
        vals = [a for _k, a in args]
        if "android_id" in flat and low == "getstring" or low in _DEVICE:
            return {"device": [self._at(b, node)]}
        if low in _PREFS_GET and args and (any(p in rtxt for p in _PREFS) or self._typed(b, recv)):
            return {"prefs": [self._at(b, node)]}
        if low in _USER:
            return {"user": [self._at(b, node)]}
        if low in _OUTER or low == "getdata" and ("intent" in rtxt or self._is(b, recv, "Intent")) or low in ("getstring", "get") and (".getextras()" in rtxt or self._is(b, recv, "Bundle")):
            return {"outer": [self._at(b, node)]}
        if low == "digest" or low == "finalize":             # md.update(x); md.digest()
            out = self._all(b, vals, env, deep)
            for nm2, r2, a2, _n, _l in calls_of(b):
                if nm2.lower() == "update" and recv is not None and r2 is not None and b.t(r2) == b.t(recv):
                    merge(out, self._all(b, [a for _k, a in a2[:1]], env, deep))
            return out or {"?": [self._at(b, node)]}
        if low in _KEY_OF:
            i = _KEY_OF[low]
            return self._ev(b, vals[i], env, deep + 1) if i < len(vals) else {"?": [self._at(b, node)]}
        if low in _RES or low == "getstring" and ("r.string." in flat or "resources" in rtxt):
            return {"res": [self._at(b, node)]}
        if low in ("bytearray", "data", "[uint8]", "nsmutabledata") and (any(k in ("count", "repeating", "length") for k, _a in args) or low == "bytearray" and len(vals) == 1 and b.t(vals[0]).isdigit()):
            return {"zero": [self._at(b, node)]}
        got = self._own(b, u, env, deep)
        if got is not None:
            return got
        if low.endswith(("constructorimpl", "constructor_impl")) and vals:          # 코틀린의 runCatching { … }: 담는 그릇일 뿐이다
            return self._ev(b, vals[0], env, deep + 1)
        if low in _BOX and not vals:
            return {"zero": [self._at(b, node)]}
        if low in ("get", "getordefault", "getvalue") and recv is not None and vals:          # 적어 둔 목록에서 꺼낸 값
            got = self._ev(b, recv, env, deep + 1)
            got.pop("!", None)
            return got if self.fixed(got) and "zero" not in got else {"?": [self._at(b, node)]}
        if low in _SAFE:
            return {"safe": [self._at(b, node)]}
        if low in _PASS:
            alone = recv is None or recv.type in _NAME | _MEMBER and b.t(recv).rsplit(".", 1)[-1][:1].isupper() and not b.t(recv).rsplit(".", 1)[-1].isupper() or b.t(recv).endswith((".INSTANCE", "getDecoder()", "getEncoder()", "getUrlDecoder()"))
            if low in ("append", "plus", "concat", "stringplus"):
                return self._all(b, ([recv] if recv is not None else []) + vals, env, deep)
            if low in ("format", "join", "map"):
                return self._all(b, vals, env, deep)
            if alone or low == "generatesecret":
                if low in ("listof", "arrayof", "bytearrayof", "of", "aslist", "ubytearrayof", "intarrayof", "chararrayof") and vals:
                    return self._row(b, node, vals[:4], env, deep)
                return self._all(b, vals[:1], env, deep) or ({"zero": [self._at(b, node)]} if not vals else {})
            return self._ev(b, recv, env, deep + 1)
        return {"?": [self._at(b, node)]}

    def type(self, b: Body, recv) -> str:
        """받는 쪽 변수의 형 (지역 변수 · 인자 · 필드)"""
        nm = b.t(recv).replace("this.", "").replace("self.", "").strip("?!") if recv is not None else ""
        ty = str((b.fn.get("local_types") or {}).get(nm) or (b.fn.get("param_types") or {}).get(nm) or "")
        if not ty and nm:
            c = next(iter(self.g.classes.get((b.fn["repo"], b.fn.get("cls") or ""), [])), None)
            ty = str(((c or {}).get("fields") or {}).get(nm) or "")
        return ty

    def _is(self, b: Body, recv, kind: str) -> bool:
        return self.type(b, recv).rsplit(".", 1)[-1].rstrip("?") == kind

    def _typed(self, b: Body, recv) -> bool:
        """받는 쪽이 설정 파일인가: 변수의 형 · 넣은 값"""
        if recv is None:
            return False
        nm, ty = b.t(recv).replace("this.", "").replace("self.", "").strip("?!"), self.type(b, recv)
        if "SharedPreferences" in ty or "MMKV" in ty:
            return True
        return any(p.to.split(":")[0].strip() == nm and any(k in p.value.lower() for k in ("getsharedpreferences", "getdefaultsharedpreferences", "standarduserdefaults", "userdefaults", "mmkv")) for p in b.puts)

    def _own(self, b: Body, u: tuple, env: dict, deep: int) -> dict | None:
        """저장소 안의 함수를 부른 것 → 그 함수가 돌려주는 값"""
        name, recv, args, _node, line = u
        g, out, seen = self.g, {}, False
        goes = [f for e in g.fwd.get(b.fn["id"], []) if e["type"] == "call" and e["line"] == line and e.get("confidence") != "low" and (f := g.funcs.get(e["dst"])) is not None and f["name"] == name]
        if not goes and recv is not None:                    # 필드의 처음 값(Keys.get()): 부르는 관계에는 없다 → 클래스 이름으로 찾는다
            cls = b.t(recv).removesuffix(".INSTANCE").removesuffix(".Companion").rsplit(".", 1)[-1]
            for c in g.classes.get((b.fn["repo"], cls), [])[:2] if cls[:1].isupper() else ():
                goes += [f for m in c.get("methods", []) if (f := g.funcs.get(m)) is not None and f["name"] == name and len(f.get("params") or ()) == len(args)]
            if not goes and len(name) > 4 and not name.lower() in _PASS | _SAFE | _RES:          # 저장소에 하나뿐인 이름
                same = [f for x in g.by_name.get((b.fn["repo"], name), [])[:4] if (f := g.funcs.get(x)) is not None and len(f.get("params") or ()) == len(args)]
                goes = same if len(same) == 1 else []
        for f in goes[:4]:
            x = self.reader.of(f)
            if x is None:
                continue
            ps = f.get("params") or []
            has = {p: None for p in ps}
            for i, (k, a) in enumerate(args):
                p = k if k in has else ps[i] if i < len(ps) else None
                if p:
                    has[p] = (b, a, env)
            backs = [r.named_children[-1] for r in x.rets if r.named_children]
            if not backs and f["lang"] in ("kotlin", "swift"):          # fun key() = … · var key: Data { … }
                body = next((c for c in reversed(x.node.named_children) if c.type in ("function_body", "statements", "code_block")), None)
                while body is not None and body.type in ("function_body", "statements", "block", "code_block") and body.named_child_count == 1:
                    body = body.named_children[0]
                backs = [body] if body is not None and body.type not in ("function_body", "statements", "block", "code_block") else []
            for r in backs:
                seen = True
                self._way(out, self._ev(x, r, has, deep + 1))
        return out if seen else None
