"""값이 아니라 개수 · 자리 · 참거짓만 내놓는 식: items.length · count($x) · name == "k" · strings.Contains(s, "k") · ids.map(() => "?")

받은 값이 이런 식에 들어가면 나오는 것은 수나 참거짓이나 코드에 적힌 글자의 되풀이뿐이다. 보낸 글자는 명령문이나 SQL 에 실리지 않는다.
무엇을 내놓는지는 언어의 표준 라이브러리가 정해 둔 것만 본다. 같은 이름의 칸(req.query.length)일 수 있으면 넣지 않는다.
"""
from __future__ import annotations

from . import each


def _w(text: str) -> frozenset:
    return frozenset(text.split())


# 받는 쪽이 있는 부르기: x.name(…)
_JAVA = _w("length size isEmpty isBlank isPresent contains containsKey containsValue containsAll startsWith endsWith equals equalsIgnoreCase matches indexOf lastIndexOf compareTo compareToIgnoreCase "
           "contentEquals regionMatches anyMatch allMatch noneMatch hashCode count exists")
OF = {
    "js": _w("includes indexOf lastIndexOf startsWith endsWith every some findIndex findLastIndex hasOwnProperty localeCompare charCodeAt codePointAt isPrototypeOf propertyIsEnumerable byteLength"),
    "python": _w("startswith endswith count rfind rindex isdigit isalnum isalpha isnumeric isdecimal islower isupper isspace isidentifier isascii istitle exists issubset issuperset isdisjoint"),
    "java": _JAVA,
    "kotlin": _JAVA | _w("any all none indexOfFirst indexOfLast"),
    "csharp": _w("Contains StartsWith EndsWith Equals IndexOf LastIndexOf Any All Count LongCount ContainsKey ContainsValue CompareTo SequenceEqual Exists"),
    "php": _w("count rowCount exists doesntExist"),
    "ruby": _w("length count"),
}
# 받는 쪽이 없는 부르기: name(x)
ON = {
    "python": _w("len isinstance issubclass callable hasattr bool any all ord hash id"),
    "go": _w("len cap"),
    "php": _w("count sizeof strlen mb_strlen iconv_strlen in_array isset empty array_key_exists key_exists strpos stripos strrpos strripos mb_strpos mb_stripos str_contains str_starts_with str_ends_with preg_match "
              "preg_match_all strcmp strcasecmp strncmp strncasecmp strnatcmp strnatcasecmp substr_count method_exists function_exists property_exists class_exists file_exists ctype_digit ctype_alnum ctype_alpha "
              "ctype_xdigit ctype_lower ctype_upper ctype_space ctype_punct checkdate password_verify hash_equals mysqli_num_rows mysqli_affected_rows mysqli_insert_id mysqli_stmt_bind_param mysqli_stmt_execute "
              "mysql_num_rows mysql_affected_rows mysql_insert_id pg_num_rows pg_affected_rows sqlsrv_num_rows similar_text levenshtein filesize filemtime ord"),
}
# 모음에 든 것: strings.Contains(s, "k") · Array.isArray(x)
_GO = _w("Contains ContainsAny ContainsRune ContainsFunc HasPrefix HasSuffix Index IndexAny IndexByte IndexFunc IndexRune LastIndex LastIndexByte Count EqualFold Compare Equal EqualFunc")
IN = {
    "go": {"strings": _GO, "bytes": _GO, "slices": _GO, "utf8": _w("RuneCountInString RuneCount ValidString Valid"), "regexp": _w("MatchString Match"), "errors": _w("Is As"),
           "os": _w("IsNotExist IsExist IsPermission"), "reflect": _w("DeepEqual"), "subtle": _w("ConstantTimeCompare ConstantTimeEq"), "hmac": _w("Equal")},
    "js": {"Buffer": _w("byteLength isBuffer"), "Object": _w("is hasOwn"), "Array": _w("isArray"), "Number": _w("isInteger isSafeInteger isNaN isFinite")},
    "csharp": {"string": _w("Compare Equals CompareOrdinal"), "String": _w("Compare Equals CompareOrdinal"), "Regex": _w("IsMatch")},
}
# 괄호 없이 적는 것: items.length
MEMBERS = {"js": _w("length byteLength"), "java": _w("length"), "csharp": _w("Length Count LongLength HasValue"), "kotlin": _w("size length lastIndex indices"), "php": _w("num_rows affected_rows insert_id")}
# 요청의 칸들을 담은 묶음. 여기 달린 length · size 는 개수가 아니라 보낸 칸이다: req.query.length (DataTables)
_ASKED = _w("query body params param cookies headers form payload input args arguments data qs queryparams querystring querystringparameters pathparameters searchparams request req dto command cmd "
            "filter filters options opts model vm viewmodel search pagination paging pageable page parsedbody event")
_MEMBER = frozenset(("member_expression", "field_access", "member_access_expression", "navigation_expression", "nullsafe_member_access_expression"))
_TWO = frozenset(("binary_expression", "binary", "comparison_operator", "equality_expression", "comparison_expression"))
_YES = frozenset(("==", "!=", "===", "!==", "<", ">", "<=", ">=", "<=>", "<>", "in", "!in", "instanceof", "=~", "!~"))
_BOTH = frozenset(("&&", "||", "and", "or", "xor"))          # 두 쪽을 참거짓으로 바꾸는 언어. JS · 파이썬 · 루비는 두 쪽 가운데 하나를 그대로 돌려준다
_FIRM = frozenset(("java", "go", "csharp", "php", "kotlin"))
_NOT = frozenset(("not_operator", "instanceof_expression", "in_expression", "is_expression", "check_expression"))
_ONE = frozenset(("unary_expression", "unary", "prefix_unary_expression", "unary_op_expression", "prefix_expression"))
_CALLS = frozenset(("call", "call_expression", "method_invocation", "function_call_expression", "member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression", "invocation_expression"))
KINDS = _MEMBER | _TWO | _NOT | _ONE | _CALLS
_MANY = frozenset(("hasMany", "hasOne", "hasManyThrough", "hasOneThrough"))                  # 라라벨의 관계: 이름은 has 로 시작하지만 조회문을 돌려준다


def _text(n, src: bytes) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", errors="replace")


def _sign(n, src: bytes) -> str:
    """두 쪽 사이(또는 앞)에 적은 기호"""
    op = n.child_by_field_name("operator") or next((c for c in n.children if not c.is_named), None)
    return _text(op, src) if op is not None else ""


def _asks(name: str, fam: str) -> bool:
    """이름이 곧 물음인 것: isAdmin · has_role · HasPrefix · empty?"""
    if fam == "ruby":
        return name.endswith("?")
    low = name[:3].lower()
    if name in _MANY or low[:2] != "is" and low != "has":
        return False
    rest = name[2 if low[:2] == "is" else 3:]
    return rest[:1].isupper() or rest[:1] == "_" and len(rest) > 1


def _boxed(obj, src: bytes, words) -> bool:
    """요청의 칸들을 담은 묶음인가: req.query · $dto · const q = req.query 의 q"""
    said = "".join(_text(obj, src).split()).lstrip("$").removesuffix("()")
    last = said.replace("?.", ".").replace("->", ".").rpartition(".")[2].replace("_", "").lower()
    return last in _ASKED or said.isidentifier() and any(("".join(x.split()).replace("?.", ".").rstrip(";").rpartition(".")[2]).replace("_", "").lower() in _ASKED for x in words(said))


def dull(n, src: bytes, fam: str, call, words) -> bool:
    """이 식의 값이 개수 · 자리 · 참거짓뿐인가. call(마디) = 부르기의 (이름, 조각들), words(이름) = 그 이름에 넣은 식들의 글"""
    t = n.type
    if t in _NOT:
        return True
    if t in _TWO:
        if t == "comparison_operator":                       # 파이썬: a == b · a in b
            return True
        op = _sign(n, src)
        if op == ">" and n.named_child_count == 2 and n.named_children[1].type == "parenthesized_expression" and n.named_children[0].type == t and _sign(n.named_children[0], src) == "<":
            return False                                     # 비교로 잘못 읽은 형 지정 부르기 (bangs.py 가 고치지 못한 것): Json.decodeFromString<Order>(text)
        return op in _YES or op in _BOTH and fam in _FIRM
    if t in _ONE:
        return _sign(n, src) in ("!", "typeof", "not")
    if t in _MEMBER:
        kids = [c for c in n.named_children if c.type not in ("comment", "line_comment", "block_comment")]
        if fam == "js" and n.parent is not None and n.parent.type == "assignment_expression" and n.parent.child_by_field_name("left") == n:
            return False
        return len(kids) == 2 and _text(kids[1], src) in MEMBERS.get(fam, ()) and not _boxed(kids[0], src, words)
    if t not in _CALLS:
        return False
    name, parts = call(n)
    if not name or name[:5] == "cast:":
        return False
    recv = next((c for c, k in parts if k in ("recv", "pkg") and c is not None), None)
    if recv is None:
        return name in ON.get(fam, ()) or fam != "csharp" and _asks(name, fam)
    if name in (box := IN.get(fam, {})).get(_text(recv, src), ()):
        return True
    if fam == "go":
        return name == "MatchString"
    if name in OF.get(fam, ()):
        return name not in ("length", "size", "count") or not _boxed(recv, src, words)
    if name == "has" and fam in ("js", "php") or name == "test" and fam == "js" and (recv.type == "regex" or _text(recv, src).lower().endswith(("re", "rx", "regex", "regexp", "pattern"))):
        return True
    if fam == "ruby" and name == "size":                     # 고친 물건의 크기(product.size)일 수도 있다
        said = _text(recv, src)
        return recv.type in ("element_reference", "call") and "(" not in said or said.isidentifier() and said.endswith("s")
    return _asks(name, fam)


# 콜백이 돌려준 것을 모아 내놓는 부르기: 값은 콜백이 돌려준 것이다. ids.map(Number) 는 숫자들이고 ids.map(() => "?") 는 물음표들이다
_GIVES = {"js": _w("map flatMap from mapSeries reduce reduceRight"), "java": _w("map mapToObj flatMap"), "kotlin": _w("map mapIndexed mapNotNull flatMap joinToString fold reduce"),
          "csharp": _w("Select SelectMany Aggregate"), "php": _w("map array_map flatMap reduce array_reduce"), "ruby": _w("map collect flat_map filter_map inject reduce with_index"), "python": _w("map starmap reduce")}
# 콜백으로 묻기만 하고 묶음의 것을 그대로 내놓는 부르기: names.filter((n) => ids.includes(n)) 에서 나오는 것은 names 의 것이다
_PICKS = {"js": _w("filter find findLast"), "java": _w("filter takeWhile dropWhile"), "kotlin": _w("filter filterNot find first last firstOrNull lastOrNull sortedBy partition takeIf takeUnless single"),
          "csharp": _w("Where First FirstOrDefault Single SingleOrDefault Last LastOrDefault OrderBy OrderByDescending ThenBy TakeWhile SkipWhile Find FindAll"), "php": _w("filter reject first last sortBy sortByDesc partition array_filter array_find"),
          "ruby": _w("select filter reject find detect find_all sort_by min_by max_by partition take_while drop_while"), "python": _w("filter sorted min max takewhile dropwhile")}
LOOPED = frozenset(("list_comprehension", "generator_expression", "set_comprehension", "dictionary_comprehension"))
OUTER = frozenset(("java", "kotlin", "python"))              # 콜백의 이름에 담은 것을 바깥 함수의 기록에 적어 두는 언어 (extract._hand)


def gives(n, src: bytes, fam: str, name: str, parts: list) -> tuple | None:
    """묶음을 콜백에 하나씩 넘기고 결과를 내놓는 부르기 → (묶음, 콜백, 콜백이 받는 이름들 (그 묶음의 것, 번호 · 모아 온 것), 이름으로 넘긴 함수, 콜백의 결과가 나오는가)"""
    out = name in _GIVES.get(fam, ())
    if not out and name not in _PICKS.get(fam, ()):
        return None
    recv = next((c for c, k in parts if k == "recv" and c is not None), None)
    args = [x for c, k in parts if k == "args" and c is not None for x in (c.named_children if c.type in ("arguments", "argument_list", "value_arguments") else (c,)) if x.type != "comment"]
    args = [c.named_children[0] if c.type in ("argument", "value_argument") and c.named_child_count == 1 else c for c in args]
    if fam == "ruby":
        block = n.child_by_field_name("block")
        args = [block] if block is not None else args[-1:] if args and args[-1].type == "block_argument" else []
    elif fam == "kotlin":
        args = args[-1:]
    at = each.handed(fam, name, _text(recv, src) if recv is not None else "", len(args))
    if at is None or at[1] >= len(args):
        return None
    seq, cb = recv if at[0] == "recv" else args[at[0]], args[at[1]]
    if cb.type not in each.CALLBACK:
        said = _text(cb, src)
        who = (said[2:], "") if fam == "ruby" and said[:2] == "&:" and said[2:].rstrip("?!").isidentifier() else each.pointed(cb, src, fam)              # ids.map(&:to_i)
        return (seq, cb, None, who, out) if who is not None else None
    names = each.taken(cb, src, fam)
    if fam == "ruby" and not names:
        names = [["it", "_1"]]
    return seq, cb, ([x for i, xs in enumerate(names) if i in at[2] for x in xs], [x for i, xs in enumerate(names) if i not in at[2] for x in xs]), None, out


def inside(cb) -> tuple[list, list]:
    """콜백의 (받는 자리 마디들, 본문 마디들)"""
    if cb.type == "annotated_lambda":
        cb = next((c for c in cb.named_children if c.type == "lambda_literal"), cb)
    got = [c for c in cb.named_children if c.type not in ("comment", "line_comment", "block_comment")]
    first = cb.child_by_field_name("parameters") or cb.child_by_field_name("parameter")
    ps = [c for c in got if c == first or "parameter" in c.type]
    return ps, [c for c in got if c not in ps]


_SUMS = _w("- * / % ** & | ^ << >> >>>")


def sums(n, src: bytes, fam: str) -> bool:
    """숫자로 셈하는 식. JS 와 PHP 는 글자를 숫자로 바꿔 셈하므로 보낸 글자가 남지 않는다: (page - 1) * 10 · +id. 더하기는 이어 붙이기일 수 있다"""
    op = _sign(n, src)
    if n.type in _ONE:
        return op in ("+", "-", "~")
    if op == "+" and fam == "php":                           # 배열 둘을 더하는 것($a + $defaults)이 아닐 때
        return any(c.type in ("integer", "float") for c in n.named_children)
    return op in _SUMS
