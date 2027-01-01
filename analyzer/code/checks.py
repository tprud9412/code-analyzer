"""값을 확인한 뒤에 쓰는 자리: 조건이 맞을 때(또는 틀릴 때) 그 값이 무엇일 수 있는가를 구문으로 읽는다.

  if (!ALLOWED.includes(q)) return …;      그 뒤의 q 는 ALLOWED 에 적힌 것뿐이다
  if (/^[a-z]+$/.test(q)) { … }            그 안의 q 에는 영문 소문자만 있다
  switch (q) { case "ls": … }              그 갈래의 q 는 "ls" 다
  if (!fine(q)) return …; · must(q);       그 함수가 무엇을 확인하는지는 추적할 때 함수를 보고 정한다
  if (!ALLOWED.includes(q)) q = "ls";      그 뒤의 q 는 ALLOWED 에 적힌 것이거나 "ls" 다

그 조건이 맞아야만 이르는 줄에서만 확인한 값이다. 쓰고 나서 확인한 것, 틀렸을 때 들어가는 갈래, 걸려도 떠나지 않는 확인은 아무것도 막지 못한다.

기록 하나 = {var, line, scope: [첫 줄, 끝 줄], kind, text, past?}. past 는 갈래 안이 아니라 지나온 뒤라는 뜻이다. kind:
  one    적어 둔 값 가운데 하나 (우리가 가진 묶음에 있는 것도)      left      left 에 적힌 글자만 남는다
  table  table 에 있는 키다. 표가 고정됐는지는 추적할 때 본다      by        함수가 확인한다: name · at 몇 번째 인자 · want 참 · 거짓 · None 은 그냥 돌아옴
  site   어느 서버로 갈지가 정해져 있다                            path      정한 폴더 안인지 본다
  mark   is 에 적은 꼴이다 (Email)                                 redirect  이 사이트 안의 주소인지 본다
  or     of 의 묶음마다 하나씩은 맞아야 한다                       any       이름으로 보아 확인하는 함수다
  text   객체가 아니라 글이나 수 하나다 (몽고 연산자를 담지 못한다)
  stay   / 가 들어도 위 폴더로 가거나 / 로 시작할 수 없는 꼴이다. bare 1 은 . 으로 시작하지도 않고 : 도 없다 (꾸러미 이름)
함수가 돌려주는 값은 fn["back"] 에 [줄, 참일 때, 거짓일 때, 몇 번째 값] 으로 남긴다. 그 값이 될 수 없으면 0, 될 수 있지만 아는 것이 없으면 1 이다.
"""
from __future__ import annotations

from . import charset, each, redos
from .anon import _BLOCKS, _CALL, _CASE, _CATCH, _DEFINE, _FINAL, _IF, _INDEX, _LAMBDA, _MEMBER, _NAME, _NEW, _NOT, _RETURN, _SWITCH, _TRY
from .conds import _CMP_CALL, _ELIF, _LIFT, _PUTS, _SAY, _TOPS, _UNLESS, _WHEN, Body
from .reqread import family

_DIGIT, _HEX = "0123456789", "0123456789abcdefABCDEF"
_WORDS = "".join(sorted(charset.KINDS["alnum"]))
_NUMBER = _DIGIT + "+-.eE"
_DATE = _WORDS + "-:.+"
# 이름이 곧 무엇을 확인하는지를 말하는 함수 → 참일 때 남는 글자. None 은 확인해도 남는 글자가 줄지 않는다는 뜻이다
_IS = {
    **dict.fromkeys(("isdigit", "isdecimal", "ctypedigit", "isdigits", "isnumericstring", "allnumeric"), _DIGIT),
    **dict.fromkeys(("isnumeric", "isint", "isinteger", "issafeinteger", "isfinite", "isnumber", "isfloat", "islong", "isdouble", "isport", "iscreatable", "isparsable", "isdecimalstring",
                     "isinteger32", "isnumberstring", "tointornull", "tolongornull", "toshortornull", "todoubleornull", "tofloatornull", "tobigdecimalornull", "tobigintegerornull"), _NUMBER),
    **dict.fromkeys(("isalpha", "isalphabetic", "ctypealpha", "isletters"), "".join(sorted(charset.KINDS["alpha"]))),
    **dict.fromkeys(("isalnum", "isalphanumeric", "isasciialphanumeric", "ctypealnum", "isletterordigit"), _WORDS),
    **dict.fromkeys(("isidentifier", "isvalididentifier"), _WORDS + "_"), "isslug": _WORDS + "-_",
    **dict.fromkeys(("ishexadecimal", "ctypexdigit", "isxdigit", "ishex", "ismongoid", "isvalidobjectid", "isobjectid", "ismd5", "ishash", "isobjectidorhexstring"), _HEX),
    **dict.fromkeys(("isuuid", "isguid", "isvaliduuid", "isvalidguid", "uuidvalidate", "validateuuid", "isuuidv4"), _HEX + "-"),
    **dict.fromkeys(("isip", "isipv4", "isipv6", "isipaddress", "isvalidip", "isvalidipaddress", "isinetaddress", "isvalidinet4address"), _HEX + ".:"),
    **dict.fromkeys(("isiso8601", "isrfc3339", "isdatestring", "isisodate", "isdate"), _DATE), **dict.fromkeys(("isboolean", "isbool"), "aeflrstuAEFLRSTU01"),
    "isjwt": _WORDS + "-_.", "isbase64": _WORDS + "+/=", "isethereumaddress": _WORDS, "isaddress": _WORDS, "ishexaddress": _WORDS,
    **dict.fromkeys(("isurl", "isuri", "isascii", "isprintable", "islowercase", "isuppercase", "islower", "isupper", "islength", "isbytelength", "isempty", "isblank", "isnotempty", "isnotblank", "hastext",
                     "haslength", "isstring", "isarray", "isobject", "isfunction", "isnull", "isnil", "isundefined", "isdefined", "isset", "empty", "existssync", "exists", "isfile", "isdir", "isdirectory",
                     "isabsolute", "isabs", "isrooted", "isnullorempty", "isnullorwhitespace", "notempty", "present?", "blank?", "nil?", "empty?", "any?", "file?", "directory?", "length", "size", "count",
                     "len", "strlen"), None),
}
_NOT_NUMBER = frozenset(("isnan",))
# 참이면 객체가 아니라 글이나 수다. validator 는 글이 아닌 것을 받으면 예외를 낸다
_TEXTUAL = frozenset(k for k, v in _IS.items() if v is not None) | frozenset(("isstring", "isurl", "isuri", "isascii", "isprintable", "islowercase", "isuppercase", "islower", "isupper", "islength", "isbytelength", "isemail",
                                                                                "isscalar", "isprimitive", "isfqdn", "ismobilephone", "iscreditcard", "isstrongpassword", "ispostalcode", "isiban", "isstr"))
_OBJECTS = frozenset(("isobject", "isplainobject", "isobjectlike", "ismap", "isdict"))
_TYPES = frozenset(("string", "number", "boolean", "bigint"))
# 꼴이 맞지 않으면 예외나 오류를 내는 읽기 → 지나왔다면 남는 글자
_PARSE = {
    "python": {"int": _DIGIT + "+-_", "float": _NUMBER + "_", "Decimal": _NUMBER, "UUID": _HEX + "-{}", "ip_address": _HEX + ".:", "IPv4Address": _DIGIT + "."},
    "java": {**dict.fromkeys(("parseInt", "parseLong", "parseShort", "parseByte"), _DIGIT + "+-"), **dict.fromkeys(("parseDouble", "parseFloat"), _NUMBER + "fFdDxXpP"), "fromString": _HEX + "-"},
    "kotlin": {**dict.fromkeys(("toInt", "toLong", "toShort", "toBigInteger", "parseInt", "parseLong"), _DIGIT + "+-"), "toBigDecimal": _NUMBER, "fromString": _HEX + "-"},
    "csharp": {"Parse": _HEX + "-{}(),.+eE", **dict.fromkeys(("ToInt32", "ToInt64", "ToInt16", "ToUInt32"), _DIGIT + "+-")},
    "go": {**dict.fromkeys(("Atoi", "ParseInt", "ParseUint"), _DIGIT + "+-_xXoObBabcdefABCDEF"), "ParseFloat": _NUMBER + "_xXpPinfatyINFATY", "Parse": _HEX + "-{}", "ObjectIDFromHex": _HEX, "ParseAddr": _HEX + ".:%"},
    "ruby": {"Integer": _DIGIT + "+-_xXbo", "Float": _NUMBER + "_"},
    "js": {"BigInt": _DIGIT + "+-xXoObBabcdefABCDEF"},
    "php": {}, "swift": {},
}
_PARSERS = {"UUID": ("uuid", ""), "fromString": ("UUID", "Uuid"), "Parse": ("int", "long", "Guid", "Int32", "Int64", "uuid", "double", "decimal", "short", "uint", "ulong"), "parseInt": ("Integer",),
            "parseLong": ("Long",), "parseShort": ("Short",), "parseByte": ("Byte",), "parseDouble": ("Double",), "parseFloat": ("Float",), "ip_address": ("ipaddress", ""), "IPv4Address": ("ipaddress", "")}
# 묶음에 있는지 묻는 부르기. 받는 쪽이 묶음이다
_HAS = frozenset(("includes", "contains", "has", "include?", "member?", "containskey", "key?", "has_key?", "hasownproperty", "containsvalue", "value?", "has_value?", "containselement", "cover?", "issuperset"))
_HAS_AT = frozenset(("indexof", "lastindexof", "findindex", "index", "rindex", "binarysearch"))          # 없으면 -1
_FIND = frozenset(("strpos", "stripos", "strrpos", "mb_strpos", "strstr", "stristr", "str_contains", "containsany", "containsrune", "strchr"))          # 앞의 글에 뒤의 글이 들어 있는가
_LIBS = frozenset(("_", "lodash", "slices", "lo", "arrayutils", "strings", "stringutils", "collectionutils", "bytes", "underscore", "sets", "golang_slices", "utils", "funk", "r", "ramda"))
_ANY = frozenset(("some", "any", "any?", "anymatch", "exists", "find", "firstornull", "first", "firstordefault", "detect", "findfirst", "find_index", "findindex", "indexoffirst", "containsfunc", "indexfunc", "contains",
                  "singleornull", "singleordefault", "findlast", "lastornull", "exists?"))
_ALL = frozenset(("every", "all", "all?", "allmatch", "trueforall"))
_NONE = frozenset(("none", "none?", "nonematch"))
_STARTS = frozenset(("startswith", "starts_with", "str_starts_with", "hasprefix", "start_with?", "starts_with?", "startswithignorecase"))
_ENDS = frozenset(("endswith", "ends_with", "str_ends_with", "hassuffix", "end_with?", "ends_with?", "endswithignorecase"))
_INSIDE = frozenset(("islocal", "is_relative_to", "isrelativeto", "relative_to", "commonpath", "issubpath", "is_subpath", "issubpathof", "ispathinside", "is_within_directory", "safe_join"))
_HERE = frozenset(("islocalurl", "url_has_allowed_host_and_scheme", "is_safe_url", "url_is_local", "issameorigin", "is_local_url"))
_HOST = frozenset(("hostname", "host", "netloc", "gethost", "getauthority", "authority", "domain", "origin", "gethostname"))
_TRY_PARSE = {**dict.fromkeys(("int", "long", "short", "byte", "sbyte", "uint", "ulong", "ushort", "Int32", "Int64", "Int16", "UInt32", "UInt64", "BigInteger"), _DIGIT + "+-"), "Guid": _HEX + "-{}()x,",
              **dict.fromkeys(("double", "decimal", "float", "Double", "Decimal", "Single"), _NUMBER + ","), **dict.fromkeys(("DateTime", "DateTimeOffset", "DateOnly", "TimeOnly", "TimeSpan"), _DATE + "/, "),
              "IPAddress": _HEX + ".:%", "bool": "aeflrstuAEFLRSTU", "Enum": ""}
_READS_URL = frozenset(("urlparse", "urlsplit", "URL", "URI", "Uri", "create", "parse", "Parse", "ParseRequestURI", "parse_url", "toURI", "toURL", "toUri", "toUrl", "toHttpUrl", "url_parse", "fromUriString",
                        "fromHttpUrl", "make_url", "furl"))
_NEXT = ("next", "read", "poll", "pop", "shift", "take", "recv", "receive", "dequeue", "random")
_NOT_ENUM = frozenset(("String", "Object", "Boolean", "Character", "Integer", "Long", "Short", "Byte", "Double", "Float", "BigDecimal", "BigInteger", "Date", "Timestamp", "Time"))
# 값은 그대로 두고 모양만 다듬는 부르기
_SAME = frozenset(("trim", "strip", "tostring", "tolowercase", "touppercase", "lower", "upper", "lowercase", "uppercase", "tolower", "toupper", "strtolower", "strtoupper", "trimspace", "str", "string", "strval",
                   "downcase", "upcase", "to_s", "valueof", "casefold", "tolowerinvariant", "toupperinvariant", "orempty", "trimstart", "trimend", "mb_strtolower", "squish", "text", "to_str", "escape", "asstring"))
_RXS = frozenset(("test", "exec", "match", "search", "fullmatch", "matches", "preg_match", "matchstring", "ismatch", "match?", "containsmatchin", "matchentire", "find", "lookingat", "matchesentire", "matchat"))
# 이름으로 보아 확인하는 함수 (이 저장소에서 그 함수를 찾지 못했거나, 찾았어도 무엇을 보는지 읽지 못했을 때 그 이름을 믿는다)
_TRUST = ("valid", "isallowed", "allowed", "whitelist", "allowlist", "issafe", "istrusted", "permitted", "isinteger", "isnumeric", "ctype", "inarray", "arraykeyexists", "ismatch", "isauthorizedhost")
_DENY = ("invalid", "notallowed", "disallowed", "isprivate", "isinternal", "isloopback", "isreserved", "islocal", "blocked", "blacklist", "denied", "denylist", "forbidden", "unsafe", "malicious", "illegal", "banned", "dangerous")
_INNER = frozenset(("isprivate", "isloopback", "isloopbackaddress", "issitelocaladdress", "islinklocal", "islinklocaladdress", "isanylocaladdress", "isreserved", "isunspecified", "isinternal", "islinklocalunicast", "ismulticast",
                    "ismulticastaddress"))
# 부르기만 해 두면 알아서 막는 함수의 이름에 드는 말
_CHECKS = ("check", "valid", "verif", "assert", "ensure", "require", "must", "guard", "allow", "restrict", "forbid", "reject", "enforce", "safe", "permit", "refuse", "deny", "block", "prevent", "protect", "secur",
           "abort", "throw", "raise", "fail", "confirm", "inspect", "screen", "stop", "bail", "except")
# 글로 적은 IP 주소를 읽는 부르기. 읽은 것을 확인했으면 그 글을 확인한 것이다
_IPS = frozenset(("ip_address", "ipv4address", "ipv6address", "parseip", "parseaddr", "mustparseaddr", "getbyname", "inetaddress", "ipaddress", "ip_interface"))
# 이름 하나에 걸린 주소들을 찾는 부르기
_WRAPS = frozenset(("stream", "of", "aslist", "list", "set", "tuple", "sorted", "from", "tolist", "toarray", "values", "asiterable", "aslazy", "assequence", "asenumerable"))
_LOOKUPS = frozenset(("getaddrinfo", "gethostbyname_ex", "gethostbynamel", "dns_get_record", "getallbyname", "lookupip", "lookuphost", "lookupipaddr", "lookupnetip", "lookup", "resolve", "resolve4", "resolve6",
                      "gethostaddresses", "gethostaddressesasync", "gethostentry", "getaddresses", "getresources", "each_address"))
_IP_PARTS = frozenset(("address", "ip", "addr", "ipaddress", "ip_address"))          # 찾은 것 하나가 객체일 때 주소가 든 칸
_PATTERNS = frozenset(("pattern", "case_pattern", "constant_pattern", "parenthesized_pattern", "switch_pattern", "expression_list", "match_condition_list", "when_subject", "switch_label", "case_switch_label"))
_BOXES = _BLOCKS | _TOPS | {"statement_list", "then", "colon_block", "compilation_unit", "control_structure_body", "begin_block", "else"}
_THROUGH = frozenset(("with_statement", "synchronized_statement", "using_statement", "lock_statement", "checked_statement", "begin", "do_statement", "fixed_statement"))
_PASSES = frozenset(("expression_statement", "parenthesized_statements", "global_statement", "labeled_statement", "declaration_statement"))
_CHOICES = frozenset(("ternary_expression", "conditional_expression", "conditional"))
_ORS, _ANDS = frozenset(("||", "or")), frozenset(("&&", "and"))
_LOGIC = frozenset(("binary_expression", "boolean_operator", "binary", "conjunction_expression", "disjunction_expression"))
_TWO = _LOGIC | {"comparison_operator", "equality_expression", "comparison_expression", "in_expression", "infix_expression", "check_expression", "is_expression"}
_CALLS = _CALL | _NEW
_SKIP = frozenset(("comment", "line_comment", "block_comment"))
_FELL = frozenset((_CATCH - {"rescue_modifier"}) | _FINAL)
_KINDS = {**dict.fromkeys(_IF - _ELIF | {"guard_statement"}, "_if"), **dict.fromkeys(_SWITCH, "_switch"), **dict.fromkeys(_RETURN | {"control_transfer_statement"}, "_return"),
          **dict.fromkeys(_LOGIC, "_joined"), **dict.fromkeys(("expression_statement", "assert_statement"), "_said"),
          **dict.fromkeys(("lexical_declaration", "variable_declaration", "local_variable_declaration", "local_declaration_statement"), "_declared")}          # Kotlin 과 Swift 의 선언은 _said 가 본다
_BARE = frozenset(("kotlin", "ruby", "swift"))               # 문장을 감싸는 마디가 없는 언어
_MAX = 600
_ADDS = "+-.*/%|&^?"                                         # 대입 기호 앞에 붙어 앞의 값을 이어 쓰게 하는 것: += .= ??= ||=


def _join(ends) -> dict:
    """[(아는 것, 비어 있는 이름들)] 가운데 어느 쪽으로 왔는지 모를 때 아는 것"""
    if not ends:
        return {}
    out, none = ends[0]
    for facts, void in ends[1:]:
        both = _meet(out, facts)
        for have, other in ((out, void), (facts, none)):
            for k, v in have.items():
                if any(w and (k == w or k.startswith(w + ".")) for w in other):
                    both[k] = v
        out, none = both, none & void
    return out


def _of_host(r: dict) -> bool:
    """어느 서버로 갈지를 보는 확인인가: ip.is_private · isInternalIp(ip)"""
    return r["kind"] == "site" or r["kind"] == "by" and any(w in r["name"].lower().replace("_", "") for w in ("private", "internal", "loopback", "reserved", "local", "public", "global", "blocked"))


class _Shape(Body):
    """마디를 나누는 것만 쓴다 (함수를 통째로 읽지 않는다)"""

    def __init__(self, src: bytes, lang: str):
        from .anon import Run
        self.fn, self.node, self.src, self.fam, self.by, self._left = {"lang": lang, "kind": "method"}, None, src, family(lang), {}, {}
        self.run = Run(None, self.fn, src, self.fam, "help")

    def leaves(self, n) -> str:
        """Swift 의 return · throw, 'render(…) and return', Kotlin 의 continue(이름으로 읽힌다)도 읽는다"""
        if n is not None and n.type == "identifier" and self.fam == "kotlin" and self.t(n) in ("continue", "break"):
            return "skip"
        if n is not None and n.type == "control_transfer_statement":
            w = self.t(n).split()[:1]
            return "return" if w == ["return"] else "throw" if w == ["throw"] else "skip"
        if n is not None and n.type == "binary" and self.fam == "ruby":
            _a, op, b = self.two(n)
            return super().leaves(b) if op == "and" else ""
        return super().leaves(n)


def plain(text: str) -> str:
    """같은 것을 가리키는 글을 같은 모양으로: req.query['q'] · req.query?.q → req.query.q · $_GET['q'] → _GET.q · $o->a → o.a"""
    s = "".join(text.split()).replace("?->", ".").replace("->", ".").replace("?.", ".").replace("!.", ".").replace("$", "").replace('"', "'").replace("`", "'")
    out, i = [], 0
    while i < len(s):
        if s[i] == "[" and s[i + 1:i + 2] in ("'", ":"):
            j = s.find("]", i)
            key = s[i + 1:j].strip("':") if j > 0 else ""
            if key and key.replace("_", "a").replace("-", "a").isalnum():
                out.append("." + key)
                i = j + 1
                continue
        out.append(s[i])
        i += 1
    s = "".join(out)
    return "this." + s[5:] if s.startswith("self.") else s


def says(text: str, word: str) -> bool:
    """이 글에 그 이름이 나오는가 (다른 이름의 일부가 아니라)"""
    i = text.find(word)
    while i >= 0:
        a, b = text[i - 1:i], text[i + len(word):i + len(word) + 1]
        if not (a.isalnum() or a == "_" or b.isalnum() or b == "_"):
            return True
        i = text.find(word, i + 1)
    return False


def used(text: str, word: str) -> bool:
    """그 이름의 값을 쓰는가: a.q · "q" 는 q 를 쓰는 것이 아니다"""
    i = text.find(word)
    while i >= 0:
        a, b = text[i - 1:i], text[i + len(word):i + len(word) + 1]
        if not (a.isalnum() or a in ("_", ".") and a or text[i - 2:i] == "->" or a in ("'", '"') and a == b or b.isalnum() or b == "_"):
            return True
        i = text.find(word, i + 1)
    return False


def without(text: str, word: str) -> str:
    """그 이름이 나온 자리를 모두 지운 글"""
    out, last, i = [], 0, text.find(word)
    while i >= 0:
        a, b = text[i - 1:i], text[i + len(word):i + len(word) + 1]
        if not (a.isalnum() or a == "_" or b.isalnum() or b == "_"):
            out.append(text[last:i])
            last = i + len(word)
        i = text.find(word, i + 1)
    return "".join(out) + text[last:]


def _merge(a: dict, b: dict) -> dict:
    """둘 다 맞다"""
    if not a or not b:
        return a or b
    out = {k: list(v) for k, v in a.items()}
    for k, v in b.items():
        out[k] = out.get(k, []) + [x for x in v if x not in out.get(k, ())]
    return out


def _meet(a: dict, b: dict) -> dict:
    """둘 가운데 하나만 맞다: 양쪽에서 모두 확인한 것만 남는다"""
    out = {}
    for k in a:
        if k not in b:
            continue
        x, y = a[k], b[k]
        if any(r["kind"] == "one" for r in x) and any(r["kind"] == "one" for r in y):
            out[k] = [{"kind": "one"}]
        elif x == y:
            out[k] = x
        else:
            out[k] = [{"kind": "or", "of": [x, y]}]
    return out


# 비어 있는지를 묻는 부르기. 참이면 비었다 / 거짓이면 비었다
_BLANK = frozenset(("isempty", "isblank", "isnullorempty", "isnullorblank", "isnullorwhitespace", "empty", "empty?", "blank?", "nil?", "isnull", "isnil", "isundefined"))
_FILLED = frozenset(("isnotempty", "isnotblank", "hastext", "haslength", "notempty", "present?", "isset", "nonnull", "isnotnull", "isdefined"))
_SIZES = frozenset(("len", "length", "strlen", "mb_strlen", "count", "size", "sizeof"))
_RESOLVES = frozenset(("getcanonicalpath", "getcanonicalfile", "torealpath", "normalize", "realpath", "realpathsync", "resolve", "abspath", "normpath", "getfullpath", "clean", "abs", "evalsymlinks", "expandpath", "canonicalpath"))
_VIEWS = frozenset(("toabsolutepath", "tostring", "topath", "tofile", "getpath", "getabsolutepath", "getabsolutefile", "touri", "aspx", "str"))
_SOLVED_AS = frozenset(("canonicalpath", "canonicalfile", "fullname", "standardizedfileurl", "standardized", "standardizingpath", "resolvingsymlinksinpath"))
_SEEN_AS = frozenset(("path", "absolutepath", "absolutefile", "absolutestring"))
_INSIDE_WORDS = frozenset(("private", "local", "localhost", "internal", "inner", "loopback", "intranet", "lan"))


def _split(name: str) -> set:
    """이름을 이룬 낱말들: allowPrivateIps → allow · private · ips"""
    out, last = [""], ""
    for c in name:
        if not c.isalnum():
            out.append("")
        elif c.isupper() and not last.isupper():
            out.append(c.lower())
        else:
            out[-1] += c.lower()
        last = c
    return set(out) - {""}


class Checks:
    """파일 하나. ex 는 이 파일을 읽는 FileExtractor 다"""

    def __init__(self, ex):
        self.ex, self.src = ex, ex.src
        self.s = _Shape(ex.src, ex.lang)
        self.fam, self.run, self.t = self.s.fam, self.s.run, self.s.t
        self.bodies: dict = {}                               # 함수 마디 → 거기서 이름에 넣은 것들
        self.homes: dict = {}                                # 마디 → 그 마디가 든 함수
        self.told: dict = {}                                 # (조건 마디, 맞는가, 깊이) → 알게 된 것
        self.rows = 0

    # ------------------------------------------------------------------ 추출기가 부르는 곳
    def visit(self, n) -> None:
        t = n.type
        go = _KINDS.get(t)
        if go is None and self.fam in _BARE and (t in _CALL or t in _PUTS) and n.parent is not None and (n.parent.type in _BOXES or n.parent.type == "begin" or self.fam == "kotlin" and n.parent.type == "lambda_literal"):          # post("/x") { require(q in A); … }
            go = "_said"
        if go is None or not n.is_named or not self.ex._fn_stack:            # if · return 같은 낱말 자체는 문장이 아니다
            return
        try:
            getattr(self, go)(n)
        except (AttributeError, IndexError, RecursionError, TypeError, ValueError) as e:          # 읽지 못한 모양은 확인하지 않은 것으로 둔다
            self.ex.__dict__.setdefault("_check_faults", []).append(f"{t}: {type(e).__name__}")

    def _elsewhere(self, n, root: str, a: int, z: int, cond: str) -> bool:
        """이 식이 든 문장에서 이 식 밖에 그 이름의 값을 또 쓰는가: (x if x in A else "c") + x"""
        while (up := n.parent) is not None and up.type not in _BOXES and up.type not in _DEFINE and up.type not in _LAMBDA and up.type not in _CASE:
            left = up.child_by_field_name("left") or up.child_by_field_name("name") if up.type in _PUTS else None
            if any(c.id != n.id and (left is None or c.id != left.id) and c.start_point[0] + 1 <= z and c.end_point[0] + 1 >= a and self._reads(c, root, cond) for c in up.named_children):
                return True
            n = up
        return False

    def _put(self, facts: dict, a: int, z: int, line: int, text: str, others=(), past: int = 0, at=None, one=None, out=()) -> None:
        """알게 된 것을 그 줄들에 적어 둔다. past: 지나온 뒤 (1: a 가 그 문장의 끝 줄이다 · 2: a 는 그다음 줄이다). 다른 갈래나 앞뒤 문장이 같은 줄에서 그 이름을 쓰면 어느 쪽인지 가릴 수 없어 적지 않는다"""
        if not facts or z < a or self.rows > 20000:
            return
        rows, out = self.ex._fn_stack[-1].setdefault("guards", []), [x for x in out if x[0] <= z and x[1] >= a]
        for name, recs in facts.items():
            root = name.split(".")[0].split("(")[0]
            if len(rows) >= _MAX or any(o is not None and o.start_point[0] + 1 <= z and o.end_point[0] + 1 >= a and used(self.t(o)[:4000], root) for o in others):
                continue
            if at is not None and (self._beside(at, root, a, True, text) or self._beside(at, root, z, False, text)) or one is not None and self._elsewhere(one, root, a, z, text):
                continue
            for r in recs[:6]:
                row = {"var": name, "line": line, "text": text[:120], **r, "scope": [a, z]}
                if past:
                    row["past"] = past
                if out:                                      # 그 사이에서 빼는 줄들
                    row["out"] = out
                if row not in rows:
                    rows.append(row)
                    self.rows += 1

    def _beside(self, at, root: str, line: int, fore: bool, cond: str) -> bool:
        """at 과 같은 줄에 적은 앞 문장(fore) 또는 뒤 문장이 그 이름의 값을 쓰는가"""
        if (at.start_point if fore else at.end_point)[0] + 1 != line:
            return False
        if fore:
            more = self.src[self.src.rfind(b"\n", 0, at.start_byte) + 1:at.start_byte]
        else:
            end = self.src.find(b"\n", at.end_byte)
            more = self.src[at.end_byte:end if end >= 0 else len(self.src)]
        if not more.strip(b" \t\r;{}()"):
            return False
        while at.parent is not None and at.parent.type not in _DEFINE and at.parent.type not in _LAMBDA:
            x, left = at.prev_named_sibling if fore else at.next_named_sibling, 20
            while x is not None and left and (x.end_point if fore else x.start_point)[0] + 1 == line:
                if self._reads(x, root, cond):
                    return True
                x, left = x.prev_named_sibling if fore else x.next_named_sibling, left - 1
            at = at.parent
        return False

    def _reads(self, x, root: str, cond: str) -> bool:
        """값을 넣는 문장이면 넣는 값만 본다: const q = req.query.q 는 q 를 쓰지 않는다. 그 조건이 묻는 답을 만든 문장(const ok = …)은 세지 않는다"""
        todo = [x]
        while todo:
            c = todo.pop()
            if c.type in _SKIP:
                continue
            if c.type in _PUTS and (v := c.child_by_field_name("right") or c.child_by_field_name("value")) is not None:
                to = c.child_by_field_name("left") or c.child_by_field_name("name")
                if to is None or not used(cond, self.t(to).lstrip("$")):
                    todo.append(v)
            elif c.type in _PASSES or c.type.endswith("_declaration") and c.type not in _DEFINE:
                todo.extend(c.named_children)
            elif used(self.t(c)[:4000], root):
                return True
        return False

    # ------------------------------------------------------------------ 갈래
    def _chain(self, n) -> list:
        """이어지는 조건문 → [(조건 마디들, 맞아야 하는가, 본문)], 마지막은 (None, True, 나머지)"""
        out = []
        while n is not None:
            f, t = n.child_by_field_name, n.type
            if t == "guard_statement":                       # Swift: guard 조건 else { 떠난다 }
                conds = [c for i, c in enumerate(n.children) if n.field_name_for_child(i) == "condition" and c.is_named]
                out.append((conds, False, next((c for c in reversed(n.named_children) if c not in conds), None)))
                return out + [(None, True, None)]
            if self.fam == "swift" and t == "if_statement":
                conds = [c for i, c in enumerate(n.children) if n.field_name_for_child(i) == "condition" and c.is_named]
                rest = [c for c in n.named_children if c not in conds and c.type != "else"]
                yes, alts = rest[0] if rest else None, rest[1:]
            else:
                cond, yes, alts = self.s.split(n)
                if cond is None:
                    return []
                conds = [cond]
                if yes is None and t in ("if_modifier", "unless_modifier"):
                    yes = f("body")
            out.append((conds, "unless" not in t, yes))
            n = None
            alts = [a for a in alts if a is not None and a.type not in _SKIP]
            for i, a in enumerate(alts):
                if a.type in _ELIF and (i + 1 < len(alts) or a.child_by_field_name("alternative") is None):
                    cond, yes, _no = self.s.split(a)
                    if cond is None:
                        return []
                    out.append(([cond], True, yes))
                    continue
                inner = a
                while inner.type in ("else_clause", "else", "control_structure_body") and inner.named_child_count == 1 and inner.named_children[0].type not in _BLOCKS:
                    inner = inner.named_children[0]
                if inner.type in _IF and inner.type not in _CHOICES | {"if_modifier", "unless_modifier"} or inner.type in _ELIF:
                    n = inner
                else:
                    return out + [(None, True, a)]
        return out + [(None, True, None)]

    def _if(self, n) -> None:
        up = n.parent
        while up is not None and up.type in ("else_clause", "else", "control_structure_body") and up.named_child_count == 1:
            up = up.parent
        if up is not None and (up.type in _IF or up.type in _ELIF) and up.type not in ("if_modifier", "unless_modifier") and self._is_alt(n, up):
            return                                           # 이어지는 갈래는 맨 앞의 조건문에서 함께 읽었다
        arms = self._chain(n)
        if not arms:
            return
        line, text = n.start_point[0] + 1, " ".join(" ".join(self.t(c) for c in arms[0][0]).split())
        no: dict = {}                                        # 앞의 조건들이 틀려서 알게 된 것
        bodies = [b for _c, _w, b in arms]
        whole = self._stands(n)                              # 값을 고르는 식이면 그 식이 든 문장의 줄들
        for conds, want, body in arms:
            facts = no
            if conds is not None:
                facts = _merge(no, self._all(conds, want))
                no = _merge(no, self._all(conds, not want))
            if body is not None:
                a, z = whole or self._lines(body)
                self._put(facts, a, z, line, text, [b for b in bodies if b is not None and b.id != body.id], at=self._sentence(n) if whole else n, one=n if whole else None)
        if not whole:
            self._past(n, self._after(arms), line, text, bodies)

    def _after(self, arms, deep: int = 0) -> dict:
        """어느 갈래로 지나왔든 맞는 것. 비어 있어서 지나온 갈래에는 확인할 것이 없다: if (u) { if (!ok(u)) return; }"""
        no, none, ends = {}, set(), []
        for conds, want, body in arms:
            facts, void = no, set(none)
            if conds is not None:
                facts, no = _merge(no, self._all(conds, want)), _merge(no, self._all(conds, not want))
                void |= {self._void(c, want) for c in conds} if want or len(conds) == 1 else set()
                none |= {self._void(c, not want) for c in conds} if not want or len(conds) == 1 else set()
            if not self._gone(body):
                ends.append((self._after_body(body, facts, deep), void - self._refilled(body)))
        return _join(ends)

    def _refilled(self, body) -> set:
        """이 갈래에서 새로 담은 이름들"""
        out, stack = set(), [body] if body is not None else []
        while stack:
            x = stack.pop()
            if x.type in _PUTS and (to := x.child_by_field_name("left") or x.child_by_field_name("name")) is not None:
                out.update((self.name(to), *each.names_in(to, self.src)))
            if x.type not in _DEFINE and x.type not in _LAMBDA:
                stack.extend(x.named_children)
        return out

    def _void(self, n, want: bool, deep: int = 0) -> str:
        """조건 n 이 want 이면 비어 있다(빈 글 · null)고 알게 되는 이름: !u · u == null · StringUtils.isBlank(u) · len(u) == 0. 없으면 빈 글"""
        n = self.core(n)
        if n is None or deep > 8:
            return ""
        t = n.type
        if t in _NOT and n.named_children:
            kid = n.child_by_field_name("argument") or n.child_by_field_name("operand") or n.named_children[-1]
            return self._void(kid, not want, deep + 1) if self.t(n)[:kid.start_byte - n.start_byte].strip() in ("!", "not") else ""
        if t in _TWO:
            a, op, b = self.s.two(n)
            if a is None:
                return ""
            if op in _ANDS | _ORS:
                x, y = self._void(a, want, deep + 1), self._void(b, want, deep + 1)
                return x or y if (op in _ANDS) == want else x if x == y else ""
            x, ly, sign = a, self.lit(b), _SAY.get(op, op)
            if ly is None:
                x, ly, sign = b, self.lit(a), {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(sign, sign)
            if ly is None:
                return ""
            if ly[0] == "null" or ly == ("text", ""):
                return self.name(x) if sign in ("==", "!=") and want == (sign == "==") else ""
            if ly[0] == "num" and sign in ("==", "!=", "<", ">", "<=", ">="):        # len(u) > 0 이 거짓: 될 수 있는 길이가 0 뿐이다
                v = ly[1]
                ways = [i for i in (0, 1, 2, v + 1) if i >= 0 and {"==": i == v, "!=": i != v, "<": i < v, ">": i > v, "<=": i <= v, ">=": i >= v}[sign] == want]
                return self._sized(x) if ways and not any(ways) else ""
            return ""
        if t in _CALL:
            name, recv, args, _ = self.run._parts(n)
            flat = name.lower().replace("_", "")
            if flat in (_BLANK if want else _FILLED):
                return self.name(args[0]) if len(args) == 1 else self.name(recv) if not args and recv is not None else ""
        if t == "is_pattern_expression":                     # C#: u is null · u is not null
            p, yes = n.named_children[-1], want
            while p.type in ("parenthesized_pattern", "negated_pattern") and p.named_child_count == 1:
                yes, p = yes != (p.type == "negated_pattern"), p.named_children[0]
            return self.name(n.named_children[0]) if yes and self.t(p).strip() in ("null", '""') else ""
        if t in _MEMBER and self.run._parts_of(n)[1].lower().replace("_", "") in (_BLANK if want else _FILLED):          # Swift: u.isEmpty
            return self.name(self.run._parts_of(n)[0])
        return "" if want else self._sized(n) or self.name(n)

    def _sized(self, n) -> str:
        """길이를 재는 식이면 무엇의 길이인지: len(u) · u.length · strlen($u)"""
        n = self.core(n)
        if n is not None and n.type in _CALL:
            name, recv, args, _ = self.run._parts(n)
            return "" if name.lower() not in _SIZES else self.name(args[0]) if len(args) == 1 else self.name(recv) if not args and recv is not None else ""
        if n is not None and n.type in _MEMBER:
            obj, last, _ = self.run._parts_of(n)
            return self.name(obj) if last.lower() in _SIZES else ""
        return ""

    def _past(self, n, facts: dict, line: int, text: str, bodies) -> None:
        """이 문장을 지나온 뒤"""
        z = self._rest(n) if facts else 0
        if not z:
            return
        last, out = n.end_point[0] + 1, self._fell(n)
        for name, recs in facts.items():
            root = name.split(".")[0].split("(")[0]
            said = any(b is not None and b.end_point[0] + 1 == last and used(self.t(b)[-600:], root) for b in bodies) or self._beside(n, root, last, True, text)          # 떠나면서 그 값을 적었다: return res.send("no " + q)
            self._put({name: recs}, last + said, z, line, text, past=1 + said, out=out)
        self._every(n, facts, line, text)

    @staticmethod
    def _fell(n) -> list:
        """이 문장을 지나지 못했을 때 도는 줄들: 둘러싼 try 의 catch · except · rescue 와 finally. 한 줄에 몰아 적은 것은 가릴 수 없어 두고 본다"""
        out, at = [], n
        while (p := at.parent) is not None and at.type not in _DEFINE and at.type not in _LAMBDA:
            for c in p.named_children:
                if c.start_byte < at.end_byte or c.type not in _FELL:
                    continue
                a, z, b = c.start_point[0] + 1, c.end_point[0] + 1, c.prev_named_sibling
                while b is not None and (b.type in _BOXES or b.type in _FELL) and b.named_child_count:
                    b = b.named_children[-1]
                if b is not None and b.end_point[0] + 1 == a:          # } catch 앞에 같은 줄에 적은 것
                    a += 1
                if a <= z:
                    out.append([a, z])
            at = p
        return out

    def _every(self, n, facts: dict, line: int, text: str, deep: int = 0) -> None:
        """묶음을 도는 반복문에서 하나라도 걸리면 떠난다: 다 돌고 난 뒤에는 묶음에 든 모든 것이 확인된 것이다. for ip in ips: if ip.is_private: raise"""
        at, box = n, n.parent
        while box is not None and (box.type in _BOXES or box.type in _PASSES or box.type in _THROUGH):
            at, box = box, box.parent
        got = each.turn(box, self.fam) if box is not None and deep < 3 else None
        if got is None or got[0] is None or at.start_byte < max(x.end_byte for x in got):
            return
        ones, seq = each.names_in(got[0], self.src), self.core(got[1])
        soft, about, stack = False, set(ones), [at]          # soft: 읽지 못한 것은 건너뛴다 · about: 그 하나에서 만든 이름들
        while stack:
            x = stack.pop()
            if x.type in _DEFINE or x.type in _LAMBDA or x.type in _SKIP:
                continue
            inner = x.id != box.id and each.turn(x, self.fam) is not None or x.type.startswith(("while", "do_"))
            if not inner and x.is_named and (x.type in ("break_statement", "continue_statement", "break_expression", "continue_expression", "next", "break") or x.type == "control_transfer_statement" and self.s.leaves(x) == "skip"):
                up = x.parent
                while up is not None and up.id != box.id and up.type not in _CATCH:
                    up = up.parent
                if up is None or up.id == box.id or "continue" not in self.t(x) and "next" not in self.t(x):
                    return                                   # 확인하지 않고 지나간 것이 있을 수 있다
                soft = True
            if x.type in _PUTS and (to := x.child_by_field_name("left") or x.child_by_field_name("name")) is not None and any(used(self.t(x)[:400], w) for w in about):
                about.update(w for w in (self.name(to), *each.names_in(to, self.src)) if w)
            if not inner or x.id == at.id:
                stack.extend(reversed(x.named_children))
        z, a, out = self._rest(box), box.end_point[0] + 2, self._fell(box)
        for name, recs in facts.items():
            root = name.split(".")[0].split("(")[0].split("[")[0]
            if root not in about or not (recs := [r for r in recs if not soft or _of_host(r)]):
                continue
            self._put({name: recs}, a, z, line, text, past=2, out=out)
            for whole, rs in self._of_all(seq, ones, {name: recs}).items():
                self._put({whole: rs}, a, z, line, text, past=2, out=out)
            self._every(box, {name: recs}, line, text, deep + 1)

    def _of_all(self, box, ones, facts: dict, fields: bool = False) -> dict:
        """묶음에 든 것마다 알게 된 것으로 묶음에 대해 아는 것. 주소를 찾아 준 부르기면 찾은 이름에 대해 아는 것이다: lookup(host). fields: ones 가 그 하나에서 꺼낸 칸들이다"""
        out, box = {}, self.core(box)
        while box is not None and box.type in _CALLS:        # Arrays.stream(xs) · list(xs) · xs.stream()
            name, recv, args, _ = self.run._parts(box)
            if name.lower() not in _WRAPS or len(args) > 1:
                break
            box = self.core(args[0] if args else recv)
        for name, recs in facts.items():
            root, _, part = name.rpartition(".")
            if (name not in ones or fields) and not (part.lower() in _IP_PARTS and (root in ones or fields and name in ones)):
                continue                                     # 그 하나의 다른 칸을 본 것이다: rows.every((r) => OK.has(r.kind))
            if who := self.name(box):
                out[who] = recs
            elif box is not None and box.type in _CALLS:
                name, _recv, args, _ = self.run._parts(box)
                if name.lower() in _LOOKUPS and args and (who := self.name(args[0]) or self._root(args[0])):
                    out[who] = recs
        return out

    @staticmethod
    def _but(facts: dict, ones) -> dict:
        """하나는 그렇다는 것만 안다: 묶음에 든 것을 두고 한 말은 어느 것인지 몰라 버린다. ALLOWED.some((a) => a === q) 의 q 는 남는다"""
        return {k: v for k, v in facts.items() if k.split(".")[0].split("(")[0].split("[")[0] not in ones}

    def _is_alt(self, n, up) -> bool:
        _c, yes, alts = self.s.split(up)
        return any(a is not None and a.start_byte <= n.start_byte and n.end_byte <= a.end_byte for a in alts) and not (yes is not None and yes.start_byte <= n.start_byte and n.end_byte <= yes.end_byte)

    def _all(self, conds, want: bool) -> dict:
        got = [self.tells(c, want) for c in conds]
        out = got[0] if got else {}
        for g in got[1:]:
            out = _merge(out, g) if want else _meet(out, g)
        return out

    def _lines(self, body) -> tuple:
        first = body
        while first.type in _BOXES and (kids := [c for c in first.named_children if c.type not in _SKIP]):
            first = kids[0]
        return first.start_point[0] + 1, body.end_point[0] + 1

    def _stands(self, n) -> tuple | None:
        """값을 고르는 식(삼항 · Kotlin 의 val c = if …)이면 그 식이 든 문장의 (첫 줄, 끝 줄)"""
        up = n.parent
        if n.type not in _CHOICES and (up is None or up.type in _BOXES or up.type in _PASSES or up.type in _CASE or up.type in _LAMBDA or n.type not in ("if_expression", "if", "unless") or up.type == "function_body"):
            return None
        at = self._sentence(n)
        return at.start_point[0] + 1, at.end_point[0] + 1

    @staticmethod
    def _sentence(n):
        """이 식이 든 문장"""
        while n.parent is not None and n.parent.type not in _BOXES and n.parent.type not in _DEFINE and n.parent.type not in _LAMBDA and n.parent.type not in _CASE:
            n = n.parent
        return n

    def _gone(self, body) -> bool:
        """이 갈래로 들어가면 뒤로 이어지지 않는가"""
        return body is not None and bool(self.s.leaves(body))

    def _after_body(self, body, facts: dict, deep: int = 0) -> dict:
        """갈래를 끝까지 지난 뒤에 아는 것: if (!ALLOWED.includes(q)) { q = "ls"; } · { if (!ok(q)) return; … }"""
        if body is None:
            return facts
        out = dict(facts)
        top = [body]
        while len(top) == 1 and (top[0].type in _BOXES or top[0].type in _PASSES or top[0].type in ("else_clause", "else")):
            top = [c for c in top[0].named_children if c.type not in _SKIP]
        flat = [c.named_children[0] if c.type in _PASSES and c.named_child_count else c for c in top]
        stack = [body]
        while stack:
            x = stack.pop()
            if x.type in _DEFINE or x.type in _LAMBDA:
                continue
            if x.type in _IF and x.type not in _CHOICES and deep < 6 and any(c.id == x.id for c in flat):          # 갈래 안에서 확인하고 떠나지 않았다
                for w in self._refilled(x):
                    out.pop(w, None)
                out = _merge(out, self._after(self._chain(x), deep + 1))
                continue
            if x.type in _PUTS:
                a, b = x.child_by_field_name("left") or x.child_by_field_name("name"), x.child_by_field_name("right") or x.child_by_field_name("value")
                if a is not None and b is not None:
                    how = "".join(self.src[a.end_byte:b.start_byte].decode("utf-8", "replace").split())
                    while b.type == "expression_list" and b.named_child_count == 1:
                        b = b.named_children[0]
                    for to in ([a] if a.type != "expression_list" else a.named_children):
                        name = self.name(to)
                        if name and self.lit(b) is not None and how[-1:] == "=" and how[-2:-1] in _ADDS and how[-2:-1]:          # s .= "…" 는 앞의 것에 덧붙인다: 앞의 것이 정해진 글이었을 때만 정해진 글이다
                            if how[-3:] not in ("||=", "??=") and any(r["kind"] != "one" for r in out.get(name) or ()):
                                out.pop(name)
                        elif name:
                            out.pop(name, None)
                            if self.lit(b) is not None and any(c.id == x.id for c in flat):
                                out[name] = [{"kind": "one"}]
            stack.extend(reversed(x.named_children))         # 적힌 차례대로: data = ""; if (c) { data = req.q; }
        return out

    def _rest(self, n) -> int:
        """이 문장 뒤로 이어지는 줄의 끝. 이어지는 것이 없으면 0"""
        at = n
        while (p := at.parent) is not None:
            t = p.type
            if t in _PASSES:
                at = p
                continue
            if t in _BOXES:
                up = p.parent
                if up is None or t in _TOPS or t == "compilation_unit":
                    return p.end_point[0] + 1
                if up.type in _DEFINE:                       # def … end 의 끝 줄까지. 파이썬은 닫는 줄이 없어 다 지나온 자리를 끝 줄의 다음으로 적는다 (끝 줄은 갈래 안일 수 있다)
                    return up.end_point[0] + 1 + (self.fam == "python")
                if t == "else" and up.type in _IF or t == "then" and up.type not in _BOXES:
                    return p.end_point[0] + 1
                if up.type in _BOXES or up.type in _THROUGH:
                    at = p if up.type in _BOXES else up
                    continue
                if up.type in _TRY:
                    kids = [c for c in up.named_children if c.type in _CATCH]
                    if p.start_byte < min((c.start_byte for c in kids), default=1 << 60) and kids and all(self._gone(self._handler(c)) for c in kids):
                        at = up
                        continue
                return p.end_point[0] + 1
            if t == "begin":                                 # 루비: begin … rescue … end. rescue 가 모두 떠나면 그 뒤까지
                kids = [c for c in p.named_children if c.type == "rescue"]
                if at.type != "rescue" and all(self._gone(self._handler(c)) for c in kids):
                    at = p
                    continue
                return p.end_point[0] + 1
            if t in _CASE or t in _DEFINE or t in _LAMBDA:
                return p.end_point[0] + 1
            return 0
        return 0

    @staticmethod
    def _handler(c):
        return c.child_by_field_name("body") or next((x for x in reversed(c.named_children) if x.type not in _SKIP), None)

    # ------------------------------------------------------------------ switch · match · when · case
    def _arms(self, sw) -> list:
        out, todo = [], list(sw.named_children)
        while todo:
            c = todo.pop(0)
            if c.type in _CASE or c.type == "switch_entry":
                out.append(c)
            elif c.type in ("switch_body", "switch_block", "match_block", "block", "case_block", "statement_list"):
                todo[:0] = c.named_children
        return out

    def _labels(self, arm) -> tuple:
        """갈래 하나 → (적어 둔 값들. 나머지 갈래면 None, 본문 마디들)"""
        t, kids = arm.type, [c for c in arm.named_children if c.type not in _SKIP]
        if t in ("else", "switch_default", "default_statement", "default_case", "match_default_expression") or any(c.type == "default_keyword" for c in kids):
            return None, [c for c in kids if c.type != "default_keyword"]
        if t in ("switch_block_statement_group", "switch_rule"):
            tags = [c for c in kids if c.type == "switch_label"]
            if any(self.t(c).strip().startswith("default") for c in tags):
                return None, [c for c in kids if c.type != "switch_label"]
            return [x for c in tags for x in c.named_children], [c for c in kids if c.type != "switch_label"]
        if t == "when_entry":                                # Kotlin
            tags = [c for i, c in enumerate(arm.children) if arm.field_name_for_child(i) == "condition" and c.is_named]
            return tags or None, [c for c in kids if c not in tags]
        if t == "when":                                      # Ruby
            tags = [c for i, c in enumerate(arm.children) if arm.field_name_for_child(i) == "pattern"]
            return tags, [c for c in kids if c not in tags]
        if t == "switch_entry":                              # Swift
            tags = [c for c in kids if c.type == "switch_pattern"]
            return tags, [c for c in kids if c.type != "switch_pattern"]
        if t == "case_clause":                               # 파이썬
            tags = [c for c in kids if c.type == "case_pattern"]
            return (None if any(self.t(c).strip() == "_" for c in tags) else tags), [c for c in kids if c.type != "case_pattern"]
        if t in ("switch_section", "switch_expression_arm"):                     # C#
            if arm.children and arm.children[0].type == "default" or kids and kids[0].type == "discard":
                return None, [c for c in kids if c.type != "discard"]
            tags = [c for c in kids if c.type.endswith("pattern") or c.type == "case_switch_label"] or kids[:1]
            return tags, [c for c in kids if c not in tags]
        by = arm.child_by_field_name("value") or arm.child_by_field_name("conditional_expressions") or (kids[0] if kids else None)
        return ([by] if by is not None else None), [c for c in kids if by is None or c.id != by.id]

    def _tags(self, on, x, want: bool = True) -> dict:
        """갈래에 적은 것 하나와 맞을 때: "a", "b" · in ALLOWED · *ALLOWED · /^[a-z]+$/ · "a" or "b" """
        while x.type in _PATTERNS and x.named_child_count == 1:
            x = x.named_children[0]
        t, name = x.type, self.name(on)
        if t in ("expression_list", "match_condition_list", "union_pattern", "or_pattern", "switch_label") and x.named_child_count:
            got = [self._tags(on, c) for c in x.named_children]
            out = got[0]
            for g in got[1:]:
                out = _meet(out, g)
            return out
        if not name:
            return {}
        if t in ("range_test", "splat_argument") and x.named_children:
            return {} if self.t(x).lstrip().startswith("!") else self._in(x.named_children[-1], on, True)
        if t == "regex":
            return self._match(x, on, want, False)
        return {name: [{"kind": "one"}]} if self.lit(x) is not None else {}

    def _switch(self, n) -> None:
        f = n.child_by_field_name
        arms = self._arms(n)
        if not arms:
            return
        on = f("value") or f("condition") or f("subject") or f("expr") or next((c for c in n.named_children if c.type == "when_subject"), None)
        if on is None and n.type == "switch_expression" and self.fam == "csharp" and n.named_children:
            on = n.named_children[0]
        if on is not None and self.lit(on) not in (None, ("bool", True)) or n.type in ("type_switch_statement", "select_statement"):
            return
        ask = on is None or self.lit(on) == ("bool", True)                       # when { … } · switch { … } · switch (true) { … }
        line, text = n.start_point[0] + 1, f"{self.t(on)} 의 갈래" if on is not None else "조건 갈래"
        ends, before, whole, rest = [], None, self._stands(n) if n.type not in ("switch_statement", "expression_switch_statement") else None, False
        for arm in arms:
            tags, body = self._labels(arm)
            if tags is None:
                facts, rest = {}, True
            else:
                got = [self.tells(self._open(x), True) if ask else self._tags(on, x) for x in tags]
                facts = got[0] if got else {}
                for g in got[1:]:
                    facts = _meet(facts, g)
            if before is not None:                           # 앞 갈래가 멈추지 않고 이어 내려온다
                facts = _meet(facts, before)
            before = None
            if not body and arm.type in ("switch_case", "switch_default", "case_statement", "default_statement", "switch_section", "switch_block_statement_group"):
                before = facts
                continue
            if body:
                a, z = whole if whole and body[0].start_point[0] == n.start_point[0] else (self._lines(body[0])[0], body[-1].end_point[0] + 1)
                self._put(facts, a, z, line, text, [x for x in arms if x.id != arm.id], at=self._sentence(n) if whole else n, one=n if whole else None)
            way = next((w for c in body if (w := self._way(c))), "")
            if not way and arm.type in ("switch_case", "switch_default", "case_statement", "default_statement", "switch_block_statement_group"):
                before = facts
            if way != "gone":
                ends.append(facts)
        if not rest:
            ends.append({})
        if ends and not whole:
            left = ends[0]
            for e in ends[1:]:
                left = _meet(left, e)
            self._past(n, left, line, text, ())

    def _open(self, x):
        while x.type in ("expression_list", "case_pattern", "constant_pattern", "switch_label", "pattern") and x.named_child_count == 1:
            x = x.named_children[0]
        return x

    def _way(self, c) -> str:
        """갈래의 문장 하나: gone 함수를 떠난다 · out 갈래만 끝난다 · 빈 글"""
        if c.type in ("break_statement", "break_expression") or c.type == "control_transfer_statement" and self.t(c).strip() == "break":
            return "out"
        got = self.s.leaves(c)
        if got == "skip":
            return "gone" if "continue" in self.t(c)[-200:] and "break" not in self.t(c)[-200:] else "out"
        return "gone" if got else ""

    # ------------------------------------------------------------------ 문장 하나로 막는 것
    def _joined(self, n) -> None:
        """ALLOWED.includes(q) && run(q) · in_array($q, A) or die()"""
        a, op, b = self.s.two(n)
        if a is None or op not in _ORS | _ANDS:
            return
        facts = self.tells(a, op in _ANDS)
        if not facts:
            return
        said = self.t(b)
        near = {k: v for k, v in facts.items() if used(said, k.split(".")[0].split("(")[0])}
        self._put(near, b.start_point[0] + 1, b.end_point[0] + 1, n.start_point[0] + 1, " ".join(self.t(a).split()), at=n, one=n)

    def _said(self, n) -> None:
        """require(조건) · 조건 or die() · must(q) · id = int(q)"""
        s, line = n, n.start_point[0] + 1
        text = " ".join(self.t(n).split())
        if s.type == "assert_statement":
            return self._past(n, self.tells(s.named_children[0], True), line, text, ()) if s.named_children else None
        while s.type in _PASSES | _LIFT and s.named_child_count == 1:
            s = s.named_children[0]
        if s.type in _LOGIC:
            a, op, b = self.s.two(s)
            if a is not None and op in _ORS | _ANDS and self._gone(b):
                self._past(n, self.tells(a, op in _ORS), line, text, (b,))
            return
        facts: dict = {}
        if s.type in _PUTS:
            v = s.child_by_field_name("right") or s.child_by_field_name("value") or (s.named_children[-1] if s.named_children else None)
            while v is not None and v.type in _LIFT | {"equals_value_clause", "variable_declarator"} and v.named_child_count:
                v = v.named_children[-1]
            facts = self._picked(v, self.name(s.child_by_field_name("left") or s.child_by_field_name("name") or s.named_children[0])) if v is not None else {}
            if not facts and v is not None and (v := self.core(v)) is not None and v.type in _CALLS and self.fam != "go":            # Go 는 오류를 돌려줄 뿐 멈추지 않는다
                facts = self._parsed(v) or v.type in _CALL and self._must(v, *self.run._parts(v)[:3]) or {}          # const addresses = await checkUrl(url)
        elif s.type in _CALL:
            name, recv, args, _ = self.run._parts(s)
            low = name.lower()
            if not name and recv is not None and recv.type in _CALL:             # Kotlin: require(x in A) { "…" }
                s = recv
                name, recv, args, _ = self.run._parts(s)
                low = name.lower()
            if low in _UNLESS and args and not self._module(recv, name):
                facts = self.tells(args[0], True)
            elif low in _WHEN and args:
                facts = self.tells(args[0], False)
            if not facts and low == "relative_to" and self.fam == "python" and recv is not None and len(args) == 1:          # target.relative_to(BASE): 밖이면 ValueError
                facts = {k: [{"kind": "path"}] for k in self._paths_in(recv)}
            if not facts and self.fam != "go":
                facts = self._parsed(s) or self._must(s, name, recv, args)
        self._past(n, facts, line, text, ())

    def _declared(self, n) -> None:
        """const addresses = await checkUrl(url): 답을 받아 두었지만, 어긋나면 예외를 내는 함수를 지나온 것은 같다"""
        ones = [d for c in n.named_children for d in (c, *(c.named_children if c.type == "variable_declaration" else ())) if d.type in ("variable_declarator", "init_declarator")] or [n]
        for d in ones[:4]:
            kids = [c for c in d.named_children if c.type not in _SKIP]
            v = d.child_by_field_name("value") or (kids[-1] if len(kids) > 1 else None)
            while v is not None and v.type == "equals_value_clause" and v.named_child_count:
                v = v.named_children[-1]
            v = self.core(v)
            if v is None or v.type not in _CALLS:
                continue
            name, recv, args, _ = self.run._parts(v)
            if facts := self._parsed(v) or v.type in _CALL and not self._module(recv, name) and self._must(v, name, recv, args):
                self._past(n, facts, n.start_point[0] + 1, " ".join(self.t(n).split()), ())

    def _module(self, recv, name: str) -> bool:
        return name == "require" and recv is None and self.fam in ("js", "ruby", "php")

    def _must(self, s, name: str, recv, args) -> dict:
        """알아서 막는 함수: 무엇을 막는지는 그 함수를 보고 정한다"""
        low = name.lower()
        if not any(w in low for w in _CHECKS):
            return {}
        return {k: [self._by(s, name, i, None)] for i, a in enumerate(args) if (k := self.name(a))} | {k: [{**self._by(s, name, i, None), "solved": 1}] for i, a in enumerate(args) if not self.name(a) and (k := self._solved(a))}

    def _by(self, s, name: str, i: int, want, nth: int = 0) -> dict:
        return {"kind": "by", "name": name, "at": i, "want": want, "cid": f"{s.start_byte}:{s.end_byte}", **({"nth": nth} if nth else {})}

    def _picked(self, v, to: str) -> dict:
        """val q = x.takeIf { it in ALLOWED } ?: return · d = params[:d].presence_in(%w[asc desc]) || "asc": 담긴 것은 물음에 맞는 값이다"""
        v = self.core(v)
        if v is not None and v.type in ("binary_expression", "binary", "elvis_expression") and to:
            a, op, b = self.s.two(v)
            if op in ("?:", "||", "??", "or") and b is not None and (self.lit(b) is not None or self._gone(b)):
                v = self.core(a)
        if v is None or v.type not in _CALL or not to:
            return {}
        name, recv, args, _ = self.run._parts(v)
        if name == "presence_in" and args and not self._asked(args[0]):
            return {to: [{"kind": "one"}]}
        cb = self._lambda(args[0]) if name in ("takeIf", "takeUnless") and args else None
        if cb is None:
            return {}
        ps = cb.child_by_field_name("parameters") or next((c for c in cb.named_children if "parameter" in c.type), None)
        one = each.names_in(ps, self.src)[:1] if ps is not None else ["it"]
        got = self.tells(cb.named_children[-1], name == "takeIf") if cb.named_children and one else {}
        return {to: got[one[0]]} if one and one[0] in got else {}

    def _parsed(self, v) -> dict:
        """꼴이 맞지 않으면 예외를 내는 읽기를 지나왔다"""
        name, recv, args, _ = self.run._parts(v) if v.type in _CALL else ("", None, [], False)
        have = _PARSE.get(self.fam, {}).get(name)
        on = self.t(recv) if recv is not None else ""
        if name == "valueOf" and self.fam in ("java", "kotlin") and len(args) == 1 and (who := self.name(args[0])):
            last = on.rpartition(".")[2]
            return {who: [{"kind": "left", "left": _NUMBER + "fFdD"}]} if last in ("Integer", "Long", "Short", "Byte", "Double", "Float") else {who: [{"kind": "table", "table": on}]} if last[:1].isupper() and last not in _NOT_ENUM else {}
        if have is None:
            return {}
        if name in _PARSERS and on.rpartition(".")[2] not in (_PARSERS[name] if self.fam != "go" else ("uuid",)) and name not in ("ParseFloat",):
            return {}
        who = self.name(args[0]) if args else self.name(recv) if self.fam == "kotlin" and recv is not None else ""
        return {who: [{"kind": "left", "left": have}]} if who else {}

    # ------------------------------------------------------------------ 돌려주는 값
    def _return(self, n) -> None:
        if n.type == "control_transfer_statement" and not self.t(n).startswith("return"):
            return
        kids = [c for c in n.named_children if c.type not in _SKIP]
        v = kids[0] if kids else None
        if v is None and (outs := self.ex._fn_stack[-1].get("outs")):            # Go: 이름 붙인 결과를 그대로 돌려준다
            self.ex._fn_stack[-1].setdefault("back", []).extend([n.start_point[0] + 1, 1, 1, i] for i in range(len(outs)))
            return
        while v is not None and v.type in ("argument_list", "expression_list") and v.named_child_count == 1:
            v = v.named_children[0]
        self.back(v, n.start_point[0] + 1)

    def back(self, v, line: int, bare: bool = False) -> None:
        """v 를 돌려준다. bare: return 없이 돌려준다 (화살표 함수 · Kotlin 의 = 식 · 루비의 마지막 줄)"""
        fn = self.ex._fn_stack[-1] if self.ex._fn_stack else None
        if fn is None or fn.get("kind") == "file" or not fn.get("params") or bare and v is None:
            return
        if bare:
            up, hops = v.parent, 0
            while up is not None and hops < 4:
                if up.type in _RETURN:
                    return
                up, hops = up.parent, hops + 1
        rows = fn.setdefault("back", [])
        if len(rows) > 60:
            return
        if v is not None and v.type == "expression_list" and v.named_child_count > 1:                    # Go: return "", errors.New("no")
            for i, x in enumerate(v.named_children):
                rows.append([line, *self._both(x), i])
            return
        rows.append([line, *self._both(v), 0])

    def _some(self, v) -> bool:
        """비어 있지 않다는 조건을 지나와야 이르는 이름인가: if err != nil { return err }"""
        said, at = self.t(v).lstrip("$"), v
        while (up := at.parent) is not None and up.type not in _DEFINE and up.type not in _LAMBDA:
            if up.type in _IF and up.type not in _CHOICES:
                cond, yes, _alts = self.s.split(up)
                todo = [cond] if cond is not None and yes is not None and yes.start_byte <= v.start_byte and v.end_byte <= yes.end_byte else []
                while todo:
                    c = self.core(todo.pop())
                    a, op, b = self.s.two(c) if c is not None and c.type in _TWO else (None, "", None)
                    if op in _ANDS:
                        todo += [a, b]
                    elif c is not None and (self.t(c).lstrip("$") == said or _SAY.get(op, op) in ("!=", "is not") and any(self.t(x).lstrip("$") == said and (self.lit(y) or ("",))[0] == "null" for x, y in ((a, b), (b, a)))):
                        return True
            elif up.type in _PUTS and any(self.t(x).lstrip("$") == said for x in (up.child_by_field_name("left"), up.child_by_field_name("name")) if x is not None):
                return False
            at = up
        return False

    def _both(self, v) -> tuple:
        if v is None:
            return 0, 1
        if v.type in _NAME and self._some(v):
            return 1, 0
        got = self.lit(v) or v.type in _NAME and (x := self._last(v)) is not None and self.lit(x) or None       # boolean ok = false; … return ok;
        if got is not None:
            yes = got[0] == "bool" and got[1] or got[0] in ("text", "num") and got[1] not in ("", 0) or got[0] == "const"
            return (1, 0) if yes else (0, 1)
        if v.type in _NEW or v.type in _CALL and self.run._parts(v)[0] in ("New", "Errorf", "Wrap", "Wrapf", "Error", "NewError"):
            return 1, 0
        out = []
        for want in (True, False):
            try:
                out.append(self.tells(v, want) or 1)
            except (AttributeError, IndexError, RecursionError, TypeError, ValueError):
                out.append(1)
        return tuple(out)

    # ------------------------------------------------------------------ 조건 하나
    def core(self, n):
        while n is not None and n.type in _LIFT | {"condition_clause", "when_subject", "expression_statement", "case_pattern", "pattern"} and (kids := [c for c in n.named_children if c.type not in _SKIP]):
            if n.type in ("cast_expression", "as_expression", "satisfies_expression") and n.child_by_field_name("value") is not None:
                n = n.child_by_field_name("value")
            elif len(kids) == 1 or n.type in ("as_expression", "satisfies_expression"):
                n = kids[0]
            elif n.type in ("value_argument", "argument", "cast_expression"):
                n = kids[-1]
            else:
                break
        return n

    def lit(self, n) -> tuple | None:
        """글자로 적은 값 → (종류, 값). 이름 붙인 상수는 ("const", 이름)"""
        n = self.core(n)
        if n is None:
            return None
        s = self.t(n).strip()
        low = s.lower()
        if low in ("true", "false"):
            return "bool", low == "true"
        if low in ("null", "none", "nil", "undefined"):
            return "null", None
        if (w := self.ex._cut(n).word(n)) is not None:
            return "text", w
        if n.type == "simple_symbol":
            return "text", s[1:]
        d = s.lstrip("+-").replace("_", "").rstrip("LlfFdDuU")
        if len(s) < 40 and d.replace(".", "", 1).isdigit():
            return "num", float(s.replace("_", "").rstrip("LlfFdDuU")) if "." in d else int(s.replace("_", "").rstrip("LlfFdDuU"))
        if n.type in _NAME or n.type in _MEMBER or n.type in ("scope_resolution", "class_constant_access_expression", "scoped_identifier", "qualified_name"):
            last = s.replace("::", ".").replace("->", ".").rpartition(".")[2]
            if len(last) > 1 and last.isupper() and last[:1].isalpha():
                return "const", s
            if self.fam == "go" and n.type in _NAME and last.isidentifier() and (v := self.ex._cut(n).look(last)) is not None and self.ex._cut(n).word(v) is not None and self._is_const(v):
                return "const", s
        return None

    @staticmethod
    def _is_const(v) -> bool:
        up, hops = v.parent, 0
        while up is not None and hops < 4:
            if up.type in ("const_spec", "const_declaration"):
                return True
            up, hops = up.parent, hops + 1
        return False

    def name(self, n, deep: int = 0) -> str:
        """값을 가리키는 식이면 그 이름 (q · this.q · req.query.q · u.hostname), 아니면 빈 글"""
        n = self.core(n)
        if n is None or deep > 8:
            return ""
        t = n.type
        if t == "variable_declaration" and n.named_children: # Kotlin: val q: String
            return self.name(n.named_children[0], deep + 1)
        if t in ("this", "self", "this_expression", "self_expression"):
            return "this"
        if t in _NAME:
            s = self.t(n).lstrip("$&")
            return "this" if s in ("self", "this") else "" if s in ("true", "false", "null", "None", "nil", "undefined") else "this." + s.lstrip("@") if s[:1] == "@" else s if s.replace("_", "a").replace("$", "a").isalnum() else ""
        if t in ("unary_expression", "pointer_expression", "unary_op_expression") and n.named_child_count == 1 and self.t(n)[:1] in "*&":
            return self.name(n.named_children[0], deep + 1)
        if t == "binary_expression":                         # q ?? "" · q || ""
            a, op, b = self.s.two(n)
            return self.name(a, deep + 1) if op in ("??", "||", "?:") and self.lit(b) is not None else ""
        if t in _PUTS:                                       # (q := request.args.get("q")) not in ALLOWED
            return self.name(n.child_by_field_name("left") or n.child_by_field_name("name"), deep + 1)
        if t in _MEMBER:
            obj, last, _ = self.run._parts_of(n)
            base = self.name(obj, deep + 1) or last.lower() in _HOST and self._address(obj, deep)
            return f"{base}.{last}" if base and last.replace("_", "a").replace("$", "a").isalnum() else ""
        if t in _INDEX:
            s = plain(self.t(n))
            return s if "[" not in s and "(" not in s and len(s) < 120 else s if len(s) < 120 and s.endswith("']") else ""
        if t in _CALL:
            name, recv, args, _ = self.run._parts(n)
            low = name.lower()
            if low in _SAME:
                return self.name(recv if recv is not None and not args else args[0] if args else None, deep + 1)
            if low == "parse_url" and len(args) == 2:
                base = "HOST" in self.t(args[1]) and self.name(args[0], deep + 1)
                return base and base + ".hostname" or ""
            if not args and recv is not None:
                if low in _HOST:
                    base = self.name(recv, deep + 1) or self._address(recv, deep)
                    return base and base + ".hostname"
                if any(low.startswith(w) for w in _NEXT):    # 부를 때마다 다른 값이다
                    return ""
                base = self.name(recv, deep + 1)             # o.getCmd() · o.cmd() 는 o.cmd 다
                return base and f"{base}.{name[3:4].lower() + name[4:] if name[:3] == 'get' and name[3:4].isupper() else name.rstrip('?!')}"
            s = plain(self.t(n))                             # 요청을 읽는 부르기: request.getParameter("q")
            return s if len(s) < 120 and args and all((g := self.lit(a)) is not None and g[0] == "text" for a in args) else ""
        return ""

    def _address(self, n, deep: int) -> str:
        """주소를 읽는 부르기면 그 주소의 이름: urlparse(u) · new URL(u) · URI.create(u)"""
        n = self.core(n)
        if n is None or n.type not in _CALLS:
            return ""
        name, _recv, args, _ = self.run._parts(n)
        if n.type in _NEW:
            name = self.t(n.child_by_field_name("constructor") or n.child_by_field_name("type") or n.named_children[0]) if n.named_children else ""
        return self.name(args[0], deep + 1) if args and name.rpartition(".")[2].rpartition("\\")[2] in _READS_URL else ""

    def tells(self, n, want: bool, deep: int = 0) -> dict:
        """조건 n 이 want 일 때 {이름: [무엇으로 묶였나 …]}. 받은 쪽은 고치지 않는다: 같은 조건을 다시 물으면 같은 것을 준다"""
        n = self.core(n)
        if n is None or deep > 14:
            return {}
        k = (n.id, want, deep)
        if k not in self.told:
            self.told[k] = self._tells(n, want, deep)
        return self.told[k]

    def _tells(self, n, want: bool, deep: int) -> dict:
        t = n.type
        if t in _NOT and (kid := n.child_by_field_name("argument") or n.child_by_field_name("operand") or (n.named_children[-1] if n.named_children else None)) is not None:
            return self.tells(kid, not want, deep + 1) if self.t(n)[:kid.start_byte - n.start_byte].strip() in ("!", "not") else {}
        if t in _TWO:
            a, op, b = self.s.two(n)
            if t == "infix_expression" and n.named_child_count == 3:             # Kotlin: q matches WORD
                a, op, b = n.named_children[0], self.t(n.named_children[1]), n.named_children[2]
            if a is None:
                return {}
            if op in _ANDS | _ORS:
                x, y = self.tells(a, want, deep + 1), self.tells(b, want, deep + 1)
                if (op in _ANDS) == want:
                    return _merge(x, y)
                for got, other in ((x, b), (y, a)):          # if (kind === "private" && !allowPrivate) throw: 운영자가 일부러 열어 두지 않았으면 막는다
                    if got and self._lets_in(other, want):
                        return {k: rs for k, v in got.items() if (rs := [r for r in v if r["kind"] in ("site", "by")])}
                return _join([(x, {self._void(a, want)}), (y, {self._void(b, want)})]) if x or y else {}          # if (u && !ok(u)) return: 비어 있으면 확인할 것도 없다
            return self._cmp(n, a, op, b, want, deep)
        if t == "is_pattern_expression":                     # C#: q is "ls" or "pwd"
            on, p, yes = n.named_children[0], n.named_children[-1], want
            while p.type in ("parenthesized_pattern", "negated_pattern") and p.named_child_count == 1:
                yes, p = yes != (p.type == "negated_pattern"), p.named_children[0]
            if self.t(p).strip() == "null":
                return self._null(on, yes, deep)
            return self._tags(on, p) if yes else {}
        if t in _CALL:
            return self._call(n, want, deep)
        if t in _INDEX:                                      # COLS[q]
            return self._table(n, want)
        if t in _PUTS:                                       # if (m = RX.exec(q)) · if m := RX.match(q):
            v = n.child_by_field_name("right") or n.child_by_field_name("value")
            return self.tells(v, want, deep + 1) if v is not None else {}
        if t in _MEMBER:                                     # Regex.Match(q, RX).Success
            obj, last, _ = self.run._parts_of(n)
            flat = last.lower().replace("_", "")
            if flat in _INNER or flat == "isglobal":         # ip.is_private
                who = self._ip(obj) if want == (flat == "isglobal") else ""
                return {who: [{"kind": "site", "open": 1}]} if who else {}
            on = self.core(obj)
            if last == "Success" and on is not None and on.type in _NAME:        # var m = RX.Match(q); if (!m.Success)
                on = self._last(on)
            return self.tells(on, want, deep + 1) if last in ("Success", "success", "isPresent") and on is not None and on.type in _CALL else {}
        if t in _NAME:
            return self._flag(n, want, deep)
        return {}

    def _ip(self, n) -> str:
        """IP 주소를 가리키는 이름: ip · ip_address(host) 의 host"""
        n = self.core(n)
        if n is None or n.type not in _CALLS:
            return self.name(n)
        name, _recv, args, _ = self.run._parts(n)
        if n.type in _NEW and n.named_children:
            name = self.t(n.child_by_field_name("constructor") or n.child_by_field_name("type") or n.named_children[0])
        return self.name(args[0]) or self._root(args[0]) if args and name.rpartition(".")[2].lower() in _IPS else self.name(n)

    def _root(self, n) -> str:
        """info[4][0] → info: 그 안의 한 칸을 확인했다"""
        n = self.core(n)
        while n is not None and n.type in _INDEX and n.named_children:
            n = self.core(n.child_by_field_name("object") or n.child_by_field_name("value") or n.named_children[0])
        return self.t(n).lstrip("$") if n is not None and n.type in _NAME else ""

    def _table(self, n, want: bool) -> dict:
        f = n.child_by_field_name
        kids = [c for c in n.named_children if c.type not in _SKIP]
        box, key = f("object") or f("value") or f("operand") or f("expression") or (kids[0] if kids else None), f("index") or f("subscript") or (kids[-1] if len(kids) > 1 else None)
        if not want or box is None or key is None or self.lit(key) is not None:
            return {}
        who, said = self.name(key), self.t(box).strip()
        if not who or len(said) > 200:
            return {}
        low = said.lower()
        kind = {"kind": "one"} if any(w in low for w in ("allow", "white", "host", "domain", "safe", "permitted")) else {"kind": "table", "table": said}
        return {who: [kind]}

    def _null(self, x, isnull: bool, deep: int) -> dict:
        """x 가 null 인가를 물었다: COLS[q] === undefined · RX.exec(q) !== null · err != nil"""
        x = self.core(x)
        if x is None or x.type not in _CALL | _INDEX | _NAME | _PUTS:
            return {}
        return self._flag(x, not isnull, deep, True) if x.type in _NAME else self.tells(x, not isnull, deep + 1)

    def _cmp(self, n, a, op: str, b, want: bool, deep: int) -> dict:
        sign = _SAY.get(op, op)
        if sign in ("in", "not in", "!in"):
            return self._in(b, a, want == (sign == "in"))
        if op in ("=~", "!~"):
            on, rx = (b, a) if self.core(a).type == "regex" else (a, b)
            return self._match(rx, on, want == (op == "=~"), False)
        if op == "matches":                                  # Kotlin: q matches RX
            return self._match(b, a, want, True)
        if op == "contains":
            return self._in(a, b, want)
        if self.fam == "python" and sign in ("<=", ">=") and (got := self._letter_set(*((a, b) if sign == "<=" else (b, a)))):
            return got if want else {}
        x, y, lx, ly = a, b, self.lit(a), self.lit(b)
        if lx is not None and ly is None:
            x, y, lx, ly = b, a, ly, lx
            sign = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(sign, sign)
        if ly is not None and lx is None:
            kind, val = ly
            c = self.core(x)
            if self.fam == "js" and c is not None and c.type == "unary_expression" and self.t(c).startswith("typeof") and c.named_children and sign in ("==", "!="):          # typeof q === 'string'
                who = self.name(c.named_children[-1]) if val in _TYPES and want == (sign == "==") or val == "object" and want == (sign == "!=") else ""
                return {who: [{"kind": "text"}]} if who else {}
            fname = self.run._parts(c)[0].lower() if c is not None and c.type in _CALL else ""
            if kind == "num" and fname in _HAS_AT | _FIND and sign in ("==", "!=", "<", ">", "<=", ">="):
                ways = [i for i in (-1, 0, 1) if {"==": i == val, "!=": i != val, "<": i < val, ">": i > val, "<=": i <= val, ">=": i >= val}[sign] == want]
                if ways == [0]:                              # strpos($f, BASE . "/") === 0 · f.indexOf(BASE) === 0
                    _n, recv, args, _ = self.run._parts(c)
                    return self._edge("startswith", self.core(recv), args, True, False)
                return self.tells(c, True, deep + 1) if ways and -1 not in ways else self.tells(c, False, deep + 1) if ways == [-1] else {}
            if sign not in ("==", "!="):
                return {}
            same = want == (sign == "==")
            if kind == "null":
                return self._null(x, same, deep)
            if kind == "bool" or kind == "num" and val in (0, 1) and fname in ("preg_match", "strcmp", "strcasecmp", "strncmp", "match", "count"):
                if fname in ("strcmp", "strcasecmp"):
                    two = self.run._parts(c)[2][:2]
                    return self._same(*two, want == (sign == "=="), n) if val == 0 and len(two) == 2 else {}
                return self.tells(x, bool(val) == same, deep + 1)
            if same and val == "unicast" and fname == "range" and (recv := self.core(self.run._parts(c)[1])) is not None and recv.type in _CALLS:          # ipaddr.parse(ip).range() === "unicast"
                name, _r, args, _ = self.run._parts(recv)
                who = self.name(args[0]) if name in ("parse", "process") and args else ""
                return {who: [{"kind": "site", "open": 1}]} if who else {}
            if not same and val in ("private", "internal"):  # kind !== "private"
                return self._sorted(x)
            if same and (up := self._parent(x)):             # os.path.dirname(target) == "/srv/data"
                return {up: [{"kind": "under", "of": self.t(y)[:160]}]}
            if same and (got := self._shared(x, y)):
                return got
            who = self.name(x) if same else ""
            return {who: [{"kind": "one"}]} if who else {}
        return self._same(a, b, want == (sign == "=="), n) if sign in ("==", "!=") and ly is None else {}

    def _sorted(self, x) -> dict:
        """어떤 주소인지 말로 돌려받은 것: const kind = classify(address) → 안쪽 주소는 아니라고 했다"""
        c = self.core(x)
        c = self._last(c) if c is not None and c.type in _NAME else c
        if c is None or c.type not in _CALLS:
            return {}
        name, _recv, args, _ = self.run._parts(c)
        who = self.name(args[0]) or self._root(args[0]) if len(args) == 1 and name != "range" else ""
        return {who: [{"kind": "site", "open": 1}]} if who else {}

    def _lets_in(self, n, want: bool) -> bool:
        """안쪽 주소를 열어 두는 설정이 켜져 있다는 말인가: allowPrivate · settings.ALLOW_INTERNAL_IPS · privateNetworkAllowed() · env.ALLOW_PRIVATE === "1" """
        n = self.core(n)
        while n is not None and n.type in _NOT and n.named_children:
            n, want = self.core(n.named_children[-1]), not want
        if n is not None and n.type in _TWO:
            a, op, b = self.s.two(n)
            if a is None or self.lit(b) is None or op not in ("==", "===", "!=", "!=="):
                return False
            n, want = self.core(a), want == (op[0] == "=")
        if n is None or not want or n.type not in _NAME | _CALL and n.type not in _MEMBER or self._asked(n):
            return False
        said = _split(self.t(n).split("(")[0].rpartition(".")[2])
        return bool(said & {"allow", "allows", "allowed", "permit", "permitted"} and said & _INSIDE_WORDS) and ((v := self._last(n) if n.type in _NAME else None) is None or not self._asked(v))

    def _letter_set(self, a, b) -> dict:
        """set(q) <= set("abc")"""
        a = self.core(a)
        name, recv, args, _ = self.run._parts(a) if a is not None and a.type in _CALL else ("", None, [], False)
        who = self.name(args[0]) if name in ("set", "frozenset") and recv is None and len(args) == 1 else ""
        have = self.ex._cut(b).chars(self.core(b)) if who else None
        return {who: [{"kind": "left", "left": "".join(sorted(have))}]} if have is not None else {}

    def _same(self, a, b, same: bool, at) -> dict:
        """a 와 b 가 같다. 하나가 적어 둔 값이거나 묶음에서 꺼낸 하나면 다른 하나도 그렇다"""
        if not same:
            return {}
        for x, y in ((a, b), (b, a)):
            if up := self._parent(y):                        # path.dirname(file) === DIR: 그 폴더 바로 아래의 것이다
                return {up: [{"kind": "under", "of": self.t(x)[:160]}]}
            if got := self._shared(y, x):                    # os.path.commonpath([os.path.realpath(p), BASE]) == BASE
                return got
            who = self.name(y)
            if not who:
                continue
            if self.lit(x) is not None:
                return {who: [{"kind": "one"}]}
            if self.core(x).type in _NAME and (box := self._box(self.t(self.core(x)).lstrip("$"), at)) is not None and not self._asked(box):
                return {who: [{"kind": "one"}]}
        x, y = self.name(a), self.name(b)
        return {x: [{"kind": "same", "of": y}], y: [{"kind": "same", "of": x}]} if x and y and x != y else {}

    def _shared(self, n, top) -> dict:
        """commonpath([realpath(p), BASE]) == BASE: 함께 있는 가장 긴 폴더가 우리 것이다"""
        n = self.core(n)
        name, _recv, args, _ = self.run._parts(n) if n is not None and n.type in _CALL else ("", None, [], False)
        if name not in ("commonpath", "commonprefix") or len(args) != 1:
            return {}
        box = [self.core(x) for x in self.core(args[0]).named_children if x.type != "comment"]
        said = self.t(self.core(top)).strip()
        rest = [x for x in box if self.t(x).strip() != said]
        return {k: [{"kind": "path"}] for k in self._paths_in(rest[0])} if len(box) == 2 and len(rest) == 1 else {}

    def _parent(self, n) -> str:
        """path.dirname(file) · file.getParentFile() · target.parent 의 file"""
        n = self.core(n)
        if n is None:
            return ""
        if n.type in _MEMBER and self.fam == "python":
            obj, last, _ = self.run._parts_of(n)
            return self.name(obj) if last == "parent" else ""
        if n.type not in _CALLS:
            return ""
        name, recv, args, _ = self.run._parts(n)
        low = name.lower().replace("_", "")
        if low in ("getparent", "getparentfile") and not args and recv is not None:
            return self.name(recv)
        return self.name(args[0]) if len(args) == 1 and (low in ("dirname", "getdirectoryname") or low == "dir" and self.fam == "go") else ""

    def _asked(self, box) -> bool:
        """보낸 쪽이 채운 묶음인가"""
        return bool(self.ex._source_re.search(self.t(box)[:300]))

    def _box(self, who: str, n):
        """이름 who 가 묶음을 도는 반복문이나 콜백이 받는 하나라면 그 묶음의 마디"""
        at, hops = n, 0
        while at is not None and at.type not in _DEFINE and hops < 40:
            t, up = at.type, at.parent
            if t in _LAMBDA or t == "block" and self.fam == "ruby":
                ps = at.child_by_field_name("parameters") or at.child_by_field_name("parameter") or next((c for c in at.named_children if "parameter" in c.type), None)
                names = each.names_in(ps, self.src) if ps is not None else ["it"]
                if who in names:
                    c = up
                    while c is not None and c.type not in _CALL and c.type in _LIFT | {"arguments", "argument_list", "value_arguments", "annotated_lambda", "call_suffix"}:
                        c = c.parent
                    if c is None or c.type not in _CALL:
                        return None
                    _n, recv, args, _ = self.run._parts(c)
                    return args[0] if recv is None or self.t(recv).lower() in _LIBS and args and len(args) > 1 else recv
                if who in ("it",) and ps is None:
                    return None
            elif t.startswith("for") or t == "enhanced_for_statement":
                if (got := each.turn(at, self.fam)) is not None and got[0] is not None and who in each.names_in(got[0], self.src):
                    return got[1]
            elif t == "generator_expression" or t.endswith("_comprehension"):
                for c in at.named_children:
                    if c.type == "for_in_clause" and (one := c.child_by_field_name("left")) is not None and who in each.names_in(one, self.src):
                        return c.child_by_field_name("right")
            at, hops = up, hops + 1
        return None

    def _in(self, box, v, yes: bool) -> dict:
        """v 가 box 에 있는가: 묶음에 있는 값인지, 글에 들어 있는 글자인지"""
        got, box = self.lit(v), self.core(box)
        if yes and box is not None and box.type in _MEMBER and self.fam == "python" and self.t(box).endswith(".parents"):          # BASE in target.parents
            return {k: [{"kind": "path"}] for k in self._paths_in(self.run._parts_of(box)[0])}
        if got is not None:                                  # ".." in q · q.includes(";")
            who = self.name(box)
            return self._lacks(who, got[1], yes) if who and got[0] == "text" else {}
        who = self.name(v)
        if not yes and box is not None and (x := self.core(v)) is not None and (x := self._last(x) if x.type in _NAME else x) is not None and x.type in _CALLS and "private" in (said := self.t(self._near(box)).lower()) and "loopback" in said:
            name, recv, args, _ = self.run._parts(x)         # ["private", "loopback"].includes(ipaddr.parse(ip).range())
            if name == "range" and recv is not None and self.core(recv).type in _CALLS:
                name, _r, args, _ = self.run._parts(self.core(recv))
            who = self.name(args[0]) or self._root(args[0]) if len(args) == 1 else ""
            return {who: [{"kind": "site", "open": 1}]} if who else {}
        if not yes or not who or box is None or self._asked(box):
            return {}
        return {who: [{"kind": "one"}]}

    @staticmethod
    def _lacks(who: str, s: str, has: bool) -> dict:
        """who 에 s 라는 글자가 들어 있는가"""
        if has or not s:
            return {}
        s = s.replace("\\\\", "\\")
        if s in ("\\'", '\\"'):
            s = s[1]
        out = [{"kind": "left", "left": "".join(sorted(charset.ALL - {s}))}] if len(s) == 1 else []
        if s in ("'", '"'):                                  # 따옴표 안에 적었을 때만 막힌다: '… id = ' + q 는 따옴표 없이도 벗어난다
            out.append({"kind": "quote", "s": s})
        elif s in ("..", "../", "..\\", "/.."):
            out.append({"kind": "lacks", "s": s})
        return {who: out} if out else {}

    # ------------------------------------------------------------------ 정규식
    def _match(self, rx, on, want: bool, full: bool, start: bool = False) -> dict:
        who = self.name(on)
        if not who:
            return {}
        rx = self._near(rx)
        cut = self.ex._cut(rx)
        got = cut.rule(rx)
        if got is None:
            return {who: [{"kind": "any"}]} if want else {}                      # 다른 파일에 둔 정규식: 이름을 믿는다
        p, lines = got[0], self._by_line(rx, cut)
        if not want:
            left = charset.kept(p)
            if len(left) < 128:
                return {who: [{"kind": "left", "left": "".join(sorted(left))}]}
            p = p.replace("\\/", "/")
            dots = ".." if p in ("\\.\\.", "\\.{2}", "\\.\\.[/\\\\]", "\\.\\.[\\/]", "\\.\\.[\\\\/]") else "../" if p in ("\\.\\./", "(\\.\\./)") else ""
            return {who: [{"kind": "lacks", "s": dots}]} if dots else {}
        ways = charset._ways(p) or [p]
        if start:
            ways = ["^" + w for w in ways]
        have = None if lines and not full else charset.whole("|".join(ways), full)
        out = [] if have is None else [{"kind": "left", "left": "".join(sorted(have | {c.swapcase() for c in have if c.isalpha()}))}]
        if not (lines and not full) and (full or all(w.startswith(("^", "\\A")) and w.endswith(("$", "\\z", "\\Z")) for w in ways)):
            got = [redos.wander(w) for w in ways]            # / 와 . 을 허락해도 .. 는 만들지 못하는 꼴이 있다
            if None not in got and not (went := set().union(*got)) & {"UP", "ROOT"} and (not went or have is None or have & set("/\\")):
                out.append({"kind": "stay", "bare": 0 if went else 1})
        pins = [_pinned(w) for w in ways]
        if not (lines and not full) and pins and all(pins):
            out.append({"kind": pins[0] if len(set(pins)) == 1 else "site"})
        return {who: out} if out else {}

    def _by_line(self, rx, cut) -> bool:
        """^ 와 $ 가 글의 처음과 끝이 아니라 줄의 처음과 끝에 맞는가"""
        n = self.core(rx)
        for _ in range(3):
            if n.type in charset._NAMES and (v := cut.look(self.t(n))) is not None:
                n = v
        s = self.t(n)
        if self.fam == "ruby":
            return "\\A" not in s
        if n.type == "regex":
            return "m" in s[s.rfind("/") + 1:]
        if self.fam == "php":
            got = charset._slashed(cut.word(n) or "")
            return got is not None and "m" in got[1]
        up = n.parent
        around = self.t(up.parent if up is not None and up.parent is not None else n)[:400]
        return "(?m" in s or any(w in around for w in ("MULTILINE", "Multiline", "re.M,", "re.M)", "re.M|", "re.M "))

    # ------------------------------------------------------------------ 부르기
    def _call(self, n, want: bool, deep: int) -> dict:
        name, recv, args, _ = self.run._parts(n)
        if (gen := n.child_by_field_name("arguments")) is not None and gen.type == "generator_expression":
            args = [gen]
        low, on = name.lower(), self.core(recv)
        flat = low.replace("_", "").rstrip("?")
        if not name:
            return {}
        if low in ("boolean", "bool", "!!") and len(args) == 1:
            return self.tells(args[0], want, deep + 1)
        if low in _CMP_CALL and _CMP_CALL[low] == "==":
            pair = (recv, args[0]) if recv is not None and len(args) == 1 else args[:2] if len(args) >= 2 else ()
            return self._same(*pair, want, n) if len(pair) == 2 else {}
        if (low in _RXS or self.fam == "go" and low.startswith("find") and "string" in low) and (got := self._regex(name, low, on, args, n, want)) is not None:
            return got
        lib = on is not None and self.t(on).rpartition(".")[2].lower() in _LIBS
        cb = next((a for a in args if self._lambda(a) is not None), None)
        if low in _ANY | _ALL | _NONE and (got := self._each(low, on, args, cb, want, deep, lib)) is not None:
            return got
        if low in ("in_array", "array_key_exists", "array_search", "key_exists") and len(args) >= 2:
            return self._in(args[1], args[0], want)
        if low == "isset" and len(args) == 1:
            return self._table(self.core(args[0]), want) if self.core(args[0]).type in _INDEX else {}
        if low == "empty" and len(args) == 1 and self.core(args[0]).type in _INDEX:
            return self._table(self.core(args[0]), not want)
        if low == "call" and on is not None and self.t(on).endswith("hasOwnProperty") and len(args) == 2 or low in ("hasown", "has") and on is not None and self.t(on) in ("Object", "Reflect") and len(args) == 2:
            return self._in(args[0], args[1], want)
        if low in _FIND and len(args) >= 2 or low in _HAS and lib and len(args) >= 2:
            return self._in(args[0], args[1], want)
        if low in _HAS | _HAS_AT and on is not None and args:
            return self._in(on, args[0], want)
        if low in ("get", "getordefault", "dig", "fetch", "trygetvalue") and on is not None and args and on.type in _NAME | _MEMBER and (who := self.name(args[0])):          # COLS.get(q) 가 비어 있지 않다
            return {who: [{"kind": "table", "table": self.t(on).strip()}]} if want else {}
        if low == "issubset" and on is not None and args and (got := self._letter_set(on, args[0])):
            return got if want else {}
        if low in _STARTS | _ENDS:
            return self._edge(low, on, args, want, lib)
        if low in _INSIDE | _HERE:
            kind = {"kind": "path" if low in _INSIDE else "redirect"}            # 이 저장소에 같은 이름의 함수가 있으면 그 본문을 먼저 본다
            return {k: [{**self._by(n, name, i, True), "else": [kind]} if i >= 0 else kind] for i, x in [(-1, on)] * (on is not None) + list(enumerate(args))
                    for k in self._paths_in(x)} if want else {}
        if flat in _NOT_NUMBER and args:
            who = self.name(args[0])
            return {who: [{"kind": "left", "left": _NUMBER + _HEX + "xXoOInfity"}]} if who and not want else {}
        return self._asks(n, name, flat, on, args, want)

    def _asks(self, n, name: str, flat: str, on, args, want: bool) -> dict:
        """그 밖의 물음: isUUID(q) · q.isdigit() · fine(q) · int.TryParse(q, out _)"""
        own = on is not None and not args and (self._ip(on) if flat in _INNER else self.name(on))
        if own:
            if flat in _INNER:                               # addr.isLoopbackAddress() · ip.IsPrivate()
                return {} if want else {own: [{"kind": "site", "open": 1}]}
            if flat in _IS:
                return {own: [{"kind": "left", "left": _IS[flat]}]} if want and _IS[flat] else {}
            return {}                                        # form.is_valid(): 객체의 꼴이 맞다는 것이지 담긴 글을 묶은 것은 아니다
        if name == "TryParse" and args and (who := self.name(args[0])):          # C#
            have = _TRY_PARSE.get(self.t(on).rpartition(".")[2] if on is not None else "")
            return {who: [{"kind": "left", "left": have} if have else {"kind": "one"}]} if want and have is not None else {}
        if flat in ("filtervar",) and len(args) > 1 and (who := self.name(args[0])):
            how = self.t(args[1])
            have = _NUMBER if "INT" in how or "FLOAT" in how else _HEX + ".:" if "_IP" in how else ""
            return {who: [{"kind": "left", "left": have} if have else {"kind": "mark", "is": "Email"}]} if want and (have or "EMAIL" in how) else {}
        if flat in ("isinstance", "issubclass") and len(args) == 2 and (who := self.name(args[0])):
            return {who: [{"kind": "left", "left": _NUMBER}]} if want and self.t(args[1]) in ("int", "float", "bool", "(int, float)", "Number") else {who: [{"kind": "text"}]} if want and self.t(args[1]) in ("str", "bytes", "(str, int)") or not want and self.t(args[1]) in ("dict", "Mapping") else {}
        if on is not None and flat in ("isin", "matches") and self.t(on).rpartition(".")[2].lower() == "validator" and len(args) >= 2:
            return self._in(args[1], args[0], want) if flat == "isin" else self._match(args[1], args[0], want, False)
        out = {}
        for i, a in enumerate(args[:6]):
            who = self.name(a)
            if not who and (who := self._solved(a)):         # isInside(BASE, path.resolve(p))
                out[who] = [{**self._by(n, name, i, want), "solved": 1}]
                continue
            if not who:
                if want and any(w in flat for w in _TRUST):                      # isSafePath(path.join(BASE, q))
                    for k in self._parts_in(a):
                        out.setdefault(k, [{"kind": "any"}])
                continue
            rec = self._by(n, name, i, want)
            if want and flat in _IS:
                rec["else"] = [{"kind": "left", "left": _IS[flat]}] if _IS[flat] else []
            elif want and flat == "isemail":
                rec["else"] = [{"kind": "mark", "is": "Email"}]
            if i == 0 and (flat in _TEXTUAL if want else flat in _OBJECTS):
                rec["else"] = [*(rec.get("else") or ()), {"kind": "text"}]
            elif "else" in rec:
                pass
            elif want and any(w in flat for w in _TRUST) and "invalid" not in flat and "notallowed" not in flat or not want and any(w in flat for w in _DENY):
                rec["else"] = [{"kind": "any"}]
            out[who] = [rec]
        return out

    def _parts_in(self, n) -> list:
        """식에 나오는 이름들 (부르는 함수의 이름은 뺀다)"""
        if who := self.name(n):
            return [who]
        out, stack = [], [n]
        while stack:
            x = stack.pop()
            if x.type in _NAME and (up := x.parent) is not None:
                at = up.child_by_field_name("function") or up.child_by_field_name("name") if up.type in _CALLS else None
                s = self.name(x)
                if s and not s[:1].isupper() and not (at is not None and at.id == x.id) and s not in out:
                    out.append(s)
                continue
            if x.type in _MEMBER:
                obj = self.run._parts_of(x)[0]
                stack.extend([obj] if obj is not None else [])
                continue
            stack.extend(reversed(x.named_children))
        return out[:6]

    def _edge(self, low: str, on, args, want: bool, lib: bool) -> dict:
        """앞글자나 끝글자를 본다"""
        v, by = (args[0], args[1]) if len(args) == 2 and (on is None or lib or on.type in _NAME and self.fam == "go") else (on, args[0]) if on is not None and args else (None, None)
        if v is None or not want:                            # rel = path.relative(BASE, file); if (rel.startsWith("..")) return
            return {k: [{"kind": "path"}] for k in self._relative(v)} if v is not None and low in _STARTS and self.t(by).strip()[1:3] == ".." and self.t(by).strip()[:1] in ("'", '"', "`") else {}
        got, who = self.lit(by), self.name(v)
        said = got[1] if got is not None and got[0] == "text" else None
        if low in _ENDS:
            host = who.rpartition(".")[2].lower() in _HOST or "host" in who.lower() or "domain" in who.lower()
            return {who: [{"kind": "site"}]} if who and host and said and said[0] == "." and "." in said[1:] else {}
        if said is not None and who and "://" in said:
            return {who: [{"kind": "site"}]} if "/" in said.partition("://")[2] else {}
        return {k: [{"kind": "path"}] for k in self._paths_in(v)} if said is None or said not in ("/", "//", "http", "https") else {}

    def _paths_in(self, n) -> list:
        """경로를 본 확인이 말해 주는 이름들: f.getCanonicalPath().startsWith(BASE) 는 f 가 가리키는 바로 그 파일에 대한 말이기도 하다"""
        return list(dict.fromkeys((*self._parts_in(n), *filter(None, (self._solved(n),)))))

    def _solved(self, n) -> str:
        """.. 을 풀어 본 것이면 무엇을 풀었는지: f.getCanonicalPath() · p.toAbsolutePath().normalize() · realpath($f) · path.resolve(file) → f"""
        n, hit = self.core(n), False
        for _ in range(6):
            if n is not None and n.type in _MEMBER:          # Kotlin: f.canonicalPath · C#: new FileInfo(p).FullName · Swift: url.standardizedFileURL.path
                obj, last, _ = self.run._parts_of(n)
                if last.lower() not in _SOLVED_AS | _SEEN_AS:
                    break
                n, hit = self.core(obj), hit or last.lower() in _SOLVED_AS
                continue
            if n is None or n.type not in _CALLS:
                break
            name, recv, args, _ = self.run._parts(n)
            low, on = name.lower().replace("_", ""), self.core(recv)
            if not args and on is not None and low in _RESOLVES | _VIEWS:
                n = on
            elif len(args) == 1 and low in _RESOLVES and (on is None or self.t(on).lower() in ("path", "os.path", "fs", "fspromises", "filepath", "pathlib", "file")):
                n = self.core(args[0])
            elif len(args) == 1 and low in ("path", "purepath", "file", "fileinfo", "directoryinfo") and (on is None or n.type in _NEW):          # Path(target).resolve()
                n = self.core(args[0])
                continue
            else:
                return ""
            hit = hit or low in _RESOLVES
        return self.name(n) if hit and n is not None and n.type in _NAME else ""

    def _relative(self, n) -> list:
        """기준 폴더에서 본 길이면 그 이름과 본래의 이름: rel = path.relative(BASE, file) → [rel, file]"""
        n = self.core(n)
        puts = self._puts(n) if n is not None and n.type in _NAME else []
        c = self.core(puts[0][0].val) if len(puts) == 1 and not puts[0][1] else None if puts or n is not None and n.type in _NAME else n
        while c is not None and c.type == "expression_list" and c.named_child_count == 1:
            c = self.core(c.named_children[0])
        if c is None or c.type not in _CALLS:
            return []
        name, _recv, args, _ = self.run._parts(c)
        low = name.lower().replace("_", "")
        at = {"relative": 1, "rel": 1, "relpath": 0, "relativize": 0, "relativeto": 0, "getrelativepath": 1}.get(low, 9)
        return [k for k in (self.name(n), self.name(args[at]) or self._solved(args[at])) if k] if at < len(args) else []

    def _lambda(self, a):
        """콜백으로 적은 것이면 그 마디"""
        a = self.core(a)
        while a is not None and a.type in ("annotated_lambda",) and a.named_children:
            a = a.named_children[-1]
        return a if a is not None and (a.type in _LAMBDA or a.type == "block" and self.fam == "ruby" or a.type == "method_reference" or a.type == "generator_expression") else None

    def _each(self, low: str, on, args, cb, want: bool, deep: int, lib: bool) -> dict | None:
        """ALLOWED.some((a) => a === q) · any(a == q for a in ALLOWED) · q.all { it.isDigit() }"""
        fnode = self._lambda(cb) if cb is not None else None
        if fnode is None:
            if low in ("all", "every", "all?") and on is not None and len(args) == 1 and (who := self.name(on)):          # q.All(char.IsDigit)
                got = charset._ASKS.get(self.t(args[0]).replace("::", ".").rpartition(".")[2].lower().replace("_", ""))
                return {who: [{"kind": "left", "left": "".join(sorted(got))}]} if got and want else {}
            return None
        if fnode.type == "method_reference":                 # anyMatch(q::equals)
            who, how = self.name(fnode.named_children[0]) if fnode.named_children else "", self.t(fnode).rpartition("::")[2].strip()
            if low in _ALL and on is not None and (got := charset._ASKS.get(how.lower())) and want:
                who = self._letters(on)
                return {who: [{"kind": "left", "left": "".join(sorted(got))}]} if who else {}
            return {who: [{"kind": "one"}]} if who and want and low in _ANY and how in ("equals", "equalsIgnoreCase") else {}
        if fnode.type == "generator_expression":             # 파이썬: any(식 for a in 묶음)
            body = fnode.child_by_field_name("body")
            loop = next((c for c in fnode.named_children if c.type == "for_in_clause"), None)
            if body is None or loop is None:
                return {}
            one, box = loop.child_by_field_name("left"), loop.child_by_field_name("right")
            if low in ("all",) and want and (who := self._letters(box)) and (got := self.ex._cut(fnode)._pred(body, {self.t(one)}, True)) is not None:
                return {who: [{"kind": "left", "left": "".join(sorted(got[0]))}]}
            if low in ("any", "all") and want == (low == "all"):          # if any(ip.is_private for ip in ips): raise
                return self._of_all(box, each.names_in(one, self.src), self.tells(body, want, deep + 1)) if sum(c.type in ("for_in_clause", "if_clause") for c in fnode.named_children) == 1 else {}
            return self._but(self.tells(body, True, deep + 1), each.names_in(one, self.src)) if low == "any" and want else {}
        ps = fnode.child_by_field_name("parameters") or fnode.child_by_field_name("parameter") or next((c for c in fnode.named_children if "parameter" in c.type), None)
        body = fnode.child_by_field_name("body") or next((c for c in reversed(fnode.named_children) if ps is None or c.id != ps.id), None)
        while body is not None and body.type in _BOXES | _PASSES | _RETURN and body.named_child_count == 1:
            body = body.named_children[0]
        if body is None:
            return {}
        if low in _ALL and want and on is not None and (who := self._letters(on)):
            one = set(each.names_in(ps, self.src)) if ps is not None else {"it"}
            got = self.ex._cut(fnode)._pred(body, one, True)
            if got is not None:
                return {who: [{"kind": "left", "left": "".join(sorted(got[0]))}]} if len(got[0]) < 128 else {}
        ones = each.names_in(ps, self.src) if ps is not None else ["it"]
        if self.fam == "go" and ps is not None:              # func(ip net.IP) bool
            ones = [self.t(x) for c in ps.named_children for x in c.named_children[:1]]
        if want == (low not in _ANY):                        # if (addrs.some((a) => isPrivate(a.address))) throw
            many = args[0] if lib and args else on
            fields = ps is not None and any(c.type in ("object_pattern", "destructured_parameter") for c in (ps, *ps.named_children, *(x for c in ps.named_children for x in c.named_children)))
            return self._of_all(many, ones, self.tells(body, low in _ALL, deep + 1), fields) if many is not None and ones else {}
        if low in _ANY and want or low in _NONE and not want:
            return self._but(self.tells(body, True, deep + 1), ones)
        return self._but(self.tells(body, False, deep + 1), ones) if low in _ALL and not want else {}

    def _letters(self, n) -> str:
        """글자를 하나씩 도는 것이면 그 글의 이름: q · q.chars() · [...q] · q.split("")"""
        n = self.core(n)
        if n is not None and n.type in _CALL:
            name, recv, args, _ = self.run._parts(n)
            if name in ("chars", "toCharArray", "each_char", "codePoints", "split", "chars?", "ToCharArray", "toList") and recv is not None:
                return self.name(recv)
        s = self.t(n)
        if s.startswith("[...") and s.endswith("]"):
            return s[4:-1].strip() if s[4:-1].strip().isidentifier() else ""
        return self.name(n) if self.fam in ("python", "kotlin", "csharp", "swift") else ""

    def _regex(self, name: str, low: str, on, args, n, want: bool) -> dict | None:
        """정규식에 맞는지 묻는 부르기. 정규식이 아니면 None"""
        cut, fam = self.ex._cut(n), self.fam

        def rx(x) -> bool:
            return x is not None and ((x := self._near(self.core(x))).type == "regex" or cut.rule(x) is not None)
        if low == "preg_match" and len(args) >= 2:
            return self._match(args[0], args[1], want, False)
        if fam == "js":
            if low in ("test", "exec") and on is not None and len(args) == 1:
                return self._match(on, args[0], want, False) if rx(on) or self._sounds(on) else None
            return self._match(args[0], on, want, False) if low in ("match", "search") and on is not None and len(args) == 1 and rx(args[0]) else None
        if fam == "python" and low in ("match", "fullmatch", "search"):
            full, start = low == "fullmatch", low == "match"
            if on is not None and self.t(on) in ("re", "regex") and len(args) >= 2:
                return self._match(args[0], args[1], want, full, start)
            return self._match(on, args[0], want, full, start) if on is not None and len(args) == 1 else None
        if fam in ("java", "kotlin"):
            if low in ("matches", "find", "lookingat") and not args and on is not None and on.type in _NAME and (v := self._last(on)) is not None and v.type in _CALL:
                on = v                                       # Matcher m = RX.matcher(q); if (m.find())
            if low == "matches" and on is not None and self.t(on).rpartition(".")[2] == "Pattern" and len(args) == 2:
                return self._match(args[0], args[1], want, True)
            if low in ("matches", "find", "lookingat") and not args and on is not None and on.type in _CALL:                 # RX.matcher(q).matches()
                m, p, got, _ = self.run._parts(on)
                return self._match(p, got[0], want, low == "matches", low == "lookingat") if m == "matcher" and p is not None and got else None
            if fam == "kotlin" and low in ("matches", "matchentire", "containsmatchin", "find") and on is not None and len(args) == 1:
                full = low in ("matches", "matchentire")
                if low == "matches" and not rx(on) and (rx(args[0]) or not self._sounds(on)):
                    return self._match(args[0], on, want, True)
                return self._match(on, args[0], want, full) if rx(on) or self._sounds(on) else None
            return self._match(args[0], on, want, True) if low == "matches" and on is not None and len(args) == 1 and rx(args[0]) else None
        if fam == "go" and low == "matchstring" and args:
            return self._match(args[0], args[1], want, False) if len(args) == 2 else self._match(on, args[0], want, False) if on is not None else None
        if fam == "go" and low.startswith("find") and "string" in low and args and rx(on):
            return self._match(on, args[0], want, False)     # RX.FindStringIndex(q) != nil
        if fam == "csharp" and low in ("ismatch", "match") and args:
            if on is not None and self.t(on).rpartition(".")[2] == "Regex" and len(args) >= 2:
                return self._match(args[1], args[0], want, False)
            return self._match(on, args[0], want, False) if on is not None and len(args) == 1 else None
        if fam == "ruby" and low in ("match?", "match") and on is not None and args:
            return self._match(on, args[0], want, False) if self.core(on).type == "regex" or cut.rule(on) is not None else self._match(args[0], on, want, False)
        return None

    def _sounds(self, n) -> bool:
        """이름이 정규식 같은가 (다른 파일에 둔 것)"""
        s = self.t(n).rpartition(".")[2].lower()
        return any(w in s for w in ("regex", "pattern", "_re", "rx", "regexp")) or s.endswith("re")

    # ------------------------------------------------------------------ 이름에 담아 둔 답
    def _function(self, n):
        at, path = n, []
        while at.id not in self.homes and at.type not in _DEFINE and at.type not in _LAMBDA and (up := at.parent) is not None:
            path.append(at.id)
            at = up
        at = self.homes.get(at.id, at)
        self.homes.update(dict.fromkeys(path, at))
        return at

    def _near(self, n):
        """이 함수 안에서 이 이름에 담은 것. 없으면 그대로: 같은 이름의 정규식이 파일에 여럿이면 가까운 것이 맞다"""
        return (self._last(n) if n.type in _NAME else None) or n

    def _last(self, n):
        """이 이름에 바로 앞에서 담은 값의 마디. 한 번만 담았을 때"""
        puts = self._puts(n)
        return self.core(puts[0][0].val) if len(puts) == 1 and not puts[0][2] and puts[0][0].val is not None else None

    def _puts(self, n) -> list:
        """이 자리보다 앞에서 이 이름에 담은 것들 [(담는 문장, 몇째, 함께 받는 이름의 수)]"""
        who, home = self.t(n).lstrip("$"), self._function(n)
        k = (home.start_byte, home.end_byte)
        if k not in self.bodies:
            if len(self.bodies) > 60:
                self.bodies.clear()
            self.bodies[k] = b = Body({"lang": self.ex.lang, "kind": "file" if home.parent is None else "method"}, home, self.src)
            b.named = {}
            for p in b.puts:
                for i, x in enumerate(p.to.split(",")):
                    if not p.pair and (x := x.strip().lstrip("$").split(":")[0].split()[-1:]):
                        b.named.setdefault(x[0], []).append((p, i, p.to.count(",")))
        return [x for x in self.bodies[k].named.get(who, ()) if x[0].node.start_byte < n.start_byte]

    def _flag(self, n, want: bool, deep: int, null: bool = False) -> dict:
        """ok = ALLOWED.includes(q) 를 해 두고 나중에 if (!ok) 로 묻는다. null: 비었는지를 물었다 (err != nil)"""
        puts = self._puts(n)
        if not puts or deep > 10:
            return {}
        b, (p, i, many) = self.bodies[(h := self._function(n)).start_byte, h.end_byte], puts[-1]
        val = p.val
        while val is not None and val.type == "expression_list" and val.named_child_count == 1:
            val = val.named_children[0]
        got = self.lit(val)
        if len(puts) > 1 and any(self.lit(x[0].val) is not None for x in puts):  # let ok = false; if (ALLOWED.includes(q)) ok = true;
            ways = [x[0] for x in puts if (g := self.lit(x[0].val)) is None or bool(g[1]) == want]
            out = None
            for w in ways[:6]:
                facts = {} if self.lit(w.val) is not None else self.tells(w.val, want, deep + 1)
                for need in b.needs(w.node):
                    if not need.arm:
                        facts = _merge(facts, self.tells(need.node, need.want, deep + 1))
                out = facts if out is None else _meet(out, facts)
            return out or {}
        if got is not None or val is None:
            return {}
        c = self.core(val)
        if many and self.fam == "go":
            if c.type in _INDEX:                             # _, ok := names[q]
                return self._table(c, want) if i == many else {}
            if c.type in _CALL:
                name, _r, args, _ = self.run._parts(c)
                if i == many and (have := self._parsed(c)):
                    return have if not want else {}          # _, err := strconv.Atoi(q): err 가 비었다
                if name.lower() in _RXS and i == 0:
                    return self.tells(c, want, deep + 1)
                return {k2: [self._by(c, name, j, want, i)] for j, a in enumerate(args[:6]) if (k2 := self.name(a))}
            return {}
        if null and c.type in _CALL and self.fam == "go":
            name, _r, args, _ = self.run._parts(c)
            return {k2: [self._by(c, name, j, want)] for j, a in enumerate(args[:6]) if (k2 := self.name(a))}
        return self.tells(c, want, deep + 1) if c.type in _CALL | _TWO | _NOT | _INDEX | {"is_pattern_expression"} or c.type in _MEMBER else {}


def _pinned(p: str) -> str:
    """정규식에 맞으면 어느 서버로 갈지가 정해지는가 → site · redirect(이 사이트 안) · 빈 글"""
    if not p.startswith(("^", "\\A")):
        return ""
    s = p[1:] if p[0] == "^" else p[2:]
    s = s.replace("\\/", "/")
    if s.startswith("/"):                                    # ^/(?![/\\]) · ^/[^/\\] · ^/\w
        nxt = s[1:]
        return "redirect" if nxt[:2] in ("\\w", "\\d", "$") or nxt[:1].isalnum() or nxt[:2] == "[^" and "/" in nxt[2:nxt.find("]", 3)] and "\\\\" in nxt[2:nxt.find("]", 3)] or nxt.startswith("(?!") and "/" in nxt[:12] \
            or nxt[:1] == "[" and nxt[1:2].isalnum() and "/" not in nxt[1:nxt.find("]", 1)] else ""
    for w in ("https?://", "https://", "http://", "(https?://)?", "(?:https?://)?", "(http|https)://", "(?:http|https)://", "wss?://", "wss://"):
        if s.startswith(w):
            s = s[len(w):]
            break
    host, i = [], 0                                          # 서버 이름이 끝날 때까지 읽는다
    loose = False                                            # 지금까지 읽은 것이 서버 이름을 먼저 끝낼 수 있는가
    word = ""                                                # 끝에 적힌 글자 그대로의 이름
    while i < len(s):
        c = s[i]
        if c == "\\" and s[i + 1:i + 2] in (".", "-"):
            word += s[i + 1]
            i += 2
        elif c == "\\":
            loose, word, i = loose or s[i + 1:i + 2] in ("S", "W", "D"), "", i + 2
        elif c in "[(":
            end = charset.end_of(s, i)
            if end < 0:
                return ""
            part = s[i + 1:end]
            if c == "(" and part.lstrip("?:").startswith(("/", "$", "|/", ":", "\\?", "#")) and word:                       # (/|$) 로 서버 이름이 끝난다
                break
            if c == "(" and all(x.replace("\\.", "").replace("-", "").isalnum() for x in part.removeprefix("?:").split("|")):
                word = "" if s[end + 1:end + 2] in ("?", "*") else word + part.removeprefix("?:").split("|")[0].replace("\\.", ".")
            else:
                got = charset._uses(s[i:end + 1])
                loose, word = loose or got is None or bool(got & set("/\\?#@:")), ""
            i = end + 1
        elif c in "+*?":
            word, i = "", i + 1
        elif c == "{":
            i = s.find("}", i) + 1 or len(s)
            word = ""
        elif c in "/$:":
            break
        elif c == ".":
            loose, word, i = True, "", i + 1
        else:
            word += c
            i += 1
        host.append(c)
    else:
        return ""                                            # 뒤를 묶지 않았다: ^https://a.com 은 a.com.evil.com 에도 맞는다
    return "site" if not loose and "." in word.strip(".") and s[i:i + 1] in ("/", "$", "(", ":") else ""


def trim(fn: dict) -> None:
    """쓸 데 없는 기록을 지운다: 돌려주는 값에서 알 수 있는 것도, 받은 것을 확인한 곳도 없는 함수"""
    rows = fn.get("back")
    if rows is None:
        return
    ps = {str(p).lstrip("$&*.").split("=")[0].split(":")[0].strip() for p in fn.get("params") or ()} | set(fn.get("assigns") or ())
    some = False
    for r in rows:
        for i in (1, 2):
            if isinstance(r[i], dict):
                r[i] = {k: v for k, v in r[i].items() if k.split(".")[0] in ps} or 1
                some |= r[i] != 1
    if not some and not any(g["var"].split(".")[0] in ps for g in fn.get("guards") or ()):
        del fn["back"]
