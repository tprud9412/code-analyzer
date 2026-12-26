"""묶음에서 하나씩 꺼내 콜백에 넘기는 부르기: items.forEach((x) => …) · collect($items)->each(fn($x) => …) · items.each { |x| … } · map(lambda x: …, items)

콜백이 받는 이름의 값은 그 묶음에서 왔다. 어느 부르기가 몇째 인자에 하나를 넘기는지는 언어의 표준 라이브러리마다 정해져 있다.
서버가 찾아온 목록(orders.findAll().forEach((o) => …))이면 받는 것도 서버의 값이다. 그 판단은 이어 붙인 뒤의 추적이 한다.
"""
from __future__ import annotations

_ALL = (0, 1, 2)                                             # 받는 이름 모두가 묶음에서 온 것 (Map.forEach((k, v) -> …))
_FIRST, _SECOND = (0,), (1,)


def _t(words: str, at: tuple) -> dict:
    return dict.fromkeys(words.split(), at)


# 받는 쪽(recv)이 묶음인 것
ON_RECV = {
    "js": {**_t("forEach map filter find findIndex findLast findLastIndex some every flatMap", _FIRST), **_t("reduce reduceRight", _SECOND)},
    "java": _t("forEach map flatMap filter peek anyMatch allMatch noneMatch mapToInt mapToLong mapToDouble mapToObj ifPresent ifPresentOrElse removeIf takeWhile dropWhile mapMulti "
               "thenApply thenAccept thenCompose doOnNext doOnSuccess subscribe flatMapMany concatMap switchMap flatMapIterable handle delayUntil", _ALL),
    "kotlin": {**_t("forEach map mapNotNull filter filterNot let also onEach flatMap any all none first last find firstOrNull lastOrNull associate associateBy associateWith groupBy takeIf takeUnless "
                    "use sumOf joinToString sortedBy partition mapValues mapKeys count single flatMapMerge collect doOnNext subscribe", _ALL),
               **_t("forEachIndexed mapIndexed filterIndexed fold reduce", _SECOND)},
    "csharp": {**_t("ForEach Select SelectMany Where First FirstOrDefault Single SingleOrDefault Last LastOrDefault Any All Count Sum ToDictionary ToLookup OrderBy OrderByDescending ThenBy GroupBy "
                    "TakeWhile SkipWhile Find FindAll Exists ConvertAll RemoveAll Max Min Average", _FIRST), **_t("Aggregate", _SECOND)},
    "php": {**_t("each map filter reject flatMap mapWithKeys transform every contains some first last tap sortBy sortByDesc groupBy keyBy partition sum unique eachSpread", (0, 1)), **_t("reduce", _SECOND)},
    "ruby": {**_t("each map collect select filter reject flat_map collect_concat find detect find_all any? all? none? filter_map sum sort_by group_by partition min_by max_by tap then yield_self "
                  "each_entry map! collect! select! reject! index_by index_with to_h each_key each_value each_slice each_cons each_pair transform_values transform_keys take_while drop_while reverse_each "
                  "each_char each_line find_each uniq count", _ALL),
             **_t("each_with_index each_with_object with_index with_object", _FIRST), **_t("inject reduce", _SECOND)},
}
# 묶음을 인자로 받는 것: 이름 → (묶음이 놓인 자리, 콜백이 놓인 자리, 받는 이름의 자리). 자리 -1 은 마지막
ON_ARG = {
    "js": {k: (0, -1, _FIRST) for k in ("each", "forEach", "map", "filter", "find", "some", "every", "flatMap", "eachSeries", "eachLimit", "mapSeries", "mapLimit", "eachOf", "from")},
    "csharp": {k: (0, -1, _FIRST) for k in ("ForEach", "ForEachAsync", "Invoke")},
    "php": {"array_map": (1, 0, _FIRST), "array_walk": (0, 1, (0, 1)), "array_filter": (0, 1, (0, 1)), "array_reduce": (0, 1, _SECOND), "array_walk_recursive": (0, 1, (0, 1)),
            "array_find": (0, 1, _FIRST), "array_any": (0, 1, _FIRST), "array_all": (0, 1, _FIRST), "each": (0, 1, (0, 1)), "tap": (0, 1, _FIRST), "with": (0, 1, _FIRST)},
    "python": {"map": (1, 0, _FIRST), "filter": (1, 0, _FIRST), "starmap": (1, 0, _ALL), "reduce": (1, 0, _SECOND), "sorted": (0, -1, _FIRST), "min": (0, -1, _FIRST), "max": (0, -1, _FIRST),
               "takewhile": (1, 0, _FIRST), "dropwhile": (1, 0, _FIRST), "imap": (1, 0, _FIRST), "imap_unordered": (1, 0, _FIRST)},
}
_BOXES = {"js": ("_", "lodash", "async", "$", "jQuery", "R", "Array", "Bluebird", "Promise"), "csharp": ("Parallel",)}          # 묶음을 인자로 받는 모음


def handed(fam: str, name: str, recv: str, argc: int) -> tuple | None:
    """→ (묶음: "recv" 또는 인자 자리, 콜백의 인자 자리, 받는 이름의 자리들). 하나씩 넘기는 부르기가 아니면 None"""
    boxes = _BOXES.get(fam)
    if boxes and recv.split(".")[-1] in boxes or fam in ("php", "python") and (not recv or fam == "python"):
        got = ON_ARG[fam].get(name)
        if got is None or argc < 2:
            return None
        seq, cb, at = got
        cb = argc - 1 if cb < 0 else cb
        return (seq, cb, _SECOND if recv in ("$", "jQuery") else at) if seq < argc and cb < argc and seq != cb else None
    at = ON_RECV.get(fam, {}).get(name)
    if fam == "ruby" and recv.endswith("with_index"):        # ids.each_with_index.map { |x, i| … }: i 는 번호다
        at = at and _FIRST
    return ("recv", 0, at) if at and recv and recv != "new" else None


# 넘긴 함수를 나중에(또는 다른 스레드에서) 부르는 것: 이름 → (함수가 놓인 자리, 그 함수에 줄 첫 값의 자리). 값이 묶음 하나로 놓이면 자리 뒤에 True
LATER = {
    "python": {"submit": (0, 1), "apply_async": (0, 1, True), "to_thread": (0, 1), "run_in_executor": (1, 2), "run_in_threadpool": (0, 1), "add_task": (0, 1), "start_new_thread": (0, 1, True), "partial": (0, 1),
               "call_soon": (0, 1), "call_soon_threadsafe": (0, 1), "call_later": (1, 2), "spawn": (0, 1), "run_sync": (0, 1), "sync_to_async": (0, 1), "Thread": ("target", "args", True), "Process": ("target", "args", True),
               "Timer": (1, 2, True)},
    "js": {"setTimeout": (0, 2), "setInterval": (0, 2), "setImmediate": (0, 1), "nextTick": (0, 1)},
    "php": {"call_user_func": (0, 1), "call_user_func_array": (0, 1, True), "dispatch_sync": (0, 1)},
    "ruby": {"send": (0, 1), "public_send": (0, 1), "__send__": (0, 1)},
    "csharp": {"QueueUserWorkItem": (0, 1), "StartNew": (0, 1)},
}
# 함수를 이름으로 가리킨 마디
NAMED = frozenset(("method_reference", "identifier", "simple_identifier", "member_expression", "attribute", "member_access_expression", "callable_reference", "navigation_expression", "string", "encapsed_string", "array_creation_expression",
                   "block_argument", "simple_symbol", "member_call_expression", "scoped_call_expression"))


def pointed(n, src: bytes, fam: str) -> tuple | None:
    """이름으로 넘긴 함수 → (이름, 받는 쪽): run · this.run · utils.run · 'run' · [$this, 'run'] · &method(:run) · :run · ::run · this::run"""
    def t(x) -> str:
        return src[x.start_byte:x.end_byte].decode("utf-8", errors="replace").strip()
    s = t(n)
    if n.type not in NAMED or len(s) > 120:
        return None
    if n.type == "block_argument":
        s = s.replace(" ", "")
        return (s[9:-1], "") if s.startswith("&method(:") and s.endswith(")") and s[9:-1].isidentifier() else None
    if n.type == "simple_symbol":
        return (s.lstrip(":"), "") if s.lstrip(":").isidentifier() else None
    if n.type in ("string", "encapsed_string"):              # PHP 의 'run' · 'Job::run'
        cls, _, name = s.strip("'\"").rpartition("::")
        return (name, cls.rsplit("\\", 1)[-1]) if fam == "php" and name.isidentifier() else None
    if n.type == "array_creation_expression":
        two = [t(c) for c in n.named_children]
        name = two[1].strip("'\"") if len(two) == 2 else ""
        return (name, two[0].removesuffix("::class").rsplit("\\", 1)[-1]) if fam == "php" and name.isidentifier() else None
    if n.type in ("member_call_expression", "scoped_call_expression"):                          # PHP 8.1: $this->run(...)
        if not s.replace(" ", "").endswith("(...)"):
            return None
        s = s[:s.rfind("(")]
    if fam == "kotlin":
        if "::" not in s and n.type != "navigation_expression":
            return None
        s = s.replace("::", ".").lstrip(".")
    recv, _, name = s.replace("->", ".").replace("::", ".").replace("?.", ".").rpartition(".")
    return (name, recv) if name.isidentifier() else None


CALLBACK = frozenset(("arrow_function", "function_expression", "function", "generator_function", "lambda_expression", "anonymous_function", "anonymous_function_creation_expression", "anonymous_method_expression",
                      "lambda_literal", "annotated_lambda", "lambda", "block", "do_block"))
_WORD = frozenset(("identifier", "simple_identifier", "variable_name", "shorthand_property_identifier_pattern", "implicit_parameter"))
_QUIET = frozenset(("comment", "line_comment", "block_comment"))


def names_in(n, src: bytes) -> list:
    """받는 자리에 적힌 이름들: { id, qty: n = 1 } → id, n · [k, v] → k, v · String x → x"""
    out, stack = [], [n]
    while stack:
        n = stack.pop()
        if n is None or n.type in _QUIET or n.type in ("string", "string_literal"):
            continue
        if n.type in _WORD:
            out.append(src[n.start_byte:n.end_byte].decode("utf-8", errors="replace").lstrip("$&*"))
            continue
        f = n.child_by_field_name
        if (own := f("name") or f("pattern") or (f("left") if n.type in ("assignment_pattern", "object_assignment_pattern") else None)) is not None and n.type != "tuple_pattern":
            stack.append(own)
            continue
        if n.type == "pair_pattern":
            stack.append(f("value"))
            continue
        stack.extend(c for c in reversed(n.named_children) if "type" not in c.type)
    return [x for x in out if x != "_"]


def taken(cb, src: bytes, fam: str) -> list:
    """콜백이 받는 이름들, 자리마다: ({ id, qty }, i) => … → [[id, qty], [i]]"""
    if cb.type == "annotated_lambda":
        cb = next((c for c in cb.named_children if c.type == "lambda_literal"), cb)
    ps = cb.child_by_field_name("parameters") or cb.child_by_field_name("parameter") or next((c for c in cb.named_children if c.type in ("lambda_parameters", "implicit_parameter")), None)
    if ps is None:
        return [["it"]] if fam == "kotlin" else []
    if "parameter" not in ps.type or ps.type == "implicit_parameter":
        return [names_in(ps, src)]
    return [names_in(p, src) for p in ps.named_children if p.type not in _QUIET]


_ROWS = frozenset(("array", "list", "tuple", "expression_list", "right_assignment_list", "array_creation_expression", "tuple_expression"))


def seats(left, right, src: bytes) -> list | None:
    """자리마다 나눠 담기 [(이름들, 그 자리의 값 마디)]: const [a, b] = [x, y] · a, b = x, y · [$a, $b] = [$x, 'ls'] · await Promise.all([x, y]). 수가 다르거나 펼친 것이 있으면 None"""
    while right is not None and right.type in ("await_expression", "await", "parenthesized_expression") and right.named_child_count == 1:
        right = right.named_children[0]
    if right is not None and right.type == "call_expression" and src[right.start_byte:right.start_byte + 12] == b"Promise.all(":
        right = next((c for c in right.child_by_field_name("arguments").named_children if c.type == "array"), None)
    if right is None or right.type not in _ROWS or "object" in left.type:
        return None
    ls, rs = ([c for c in n.named_children if c.type not in _QUIET] for n in (left, right))
    if len(ls) != len(rs) or any(c.type in ("rest_pattern", "spread_element", "list_splat", "list_splat_pattern", "splat_argument", "variadic_unpacking") for c in ls + rs):
        return None
    rs = [c.named_children[-1] if c.type in ("argument", "array_element_initializer") and c.named_child_count == 1 else c for c in rs]
    return None if any(c.type == "array_element_initializer" for c in ls + rs) else [(names_in(a, src), b) for a, b in zip(ls, rs)]


# 묶음에서 값이 아니라 이름표만 꺼낸다: array_keys($a) · d.keys() · m.keySet(). 이름표를 코드가 적어 두었으면 보낸 값은 따라 나오지 않는다
KEYS = "#keys"
KEY_LISTERS = frozenset(("array_keys", "array_key_first", "array_key_last", "Object.keys", "Object.getOwnPropertyNames", "Reflect.ownKeys", "_.keys", "maps.Keys"))
KEY_LISTS = {"python": ("keys",), "js": ("keys",), "java": ("keySet", "navigableKeySet", "stringPropertyNames"), "kotlin": ("keys", "keySet"), "csharp": ("Keys", "AllKeys"), "ruby": ("keys",)}


def keyed(n, one, seq, fam: str, src: bytes) -> list:
    """반복문에서 이름표만 받는 이름들: foreach ($a as $k => $v) 의 $k · for (const k in o) · for k, v in d.items() 의 k · for ((k, v) in m) 의 k.
    파이썬의 for k in d 는 목록일 수도 있다. 목록이면 이름표가 없으므로 값이 그대로 따라 나온다"""
    kids = [c for c in one.named_children if c.type not in _QUIET]
    said = "".join(src[seq.start_byte:seq.end_byte].decode("utf-8", errors="replace").split())
    if fam == "js" and any(c.type == "in" for c in n.children) or fam == "python" and one.type == "identifier" and said.isidentifier():
        return names_in(one, src)
    pair = {"php": one.type == "pair" and len(kids) == 2, "js": one.type == "array_pattern" and said.startswith("Object.entries("), "python": len(kids) == 2 and said.endswith(".items()"),
            "kotlin": one.type == "multi_variable_declaration" and len(kids) > 1}.get(fam)
    return names_in(kids[0], src) if pair and kids and b"," not in src[one.start_byte:kids[0].start_byte] else []


def numbered(one, seq, fam: str, src: bytes) -> list:
    """반복문에서 번호만 받는 이름들: for i, x in enumerate(xs) 의 i · for ((i, x) in xs.withIndex()) 의 i"""
    said = "".join(src[seq.start_byte:seq.end_byte].decode("utf-8", errors="replace").split())
    kids = [c for c in one.named_children if c.type not in _QUIET]
    ok = len(kids) > 1 and (fam == "python" and said.startswith("enumerate(") or fam == "kotlin" and said.endswith(".withIndex()"))
    return names_in(kids[0], src) if ok and b"," not in src[one.start_byte:kids[0].start_byte] else []


def slot(name: str, fam: str) -> str:
    """점 뒤에 적은 이름 → 칸. 묶음의 이름표들(m.Keys)은 KEYS, 묶음 전체나 감싼 값일 수도 있는 이름(m.Values)은 뒤에 ? 를 붙인다"""
    return KEYS if name in KEY_LISTS.get(fam, ()) and fam in ("kotlin", "csharp") else name + "?" * (name in WIDE)


def bare(key: str) -> str:
    """칸 이름에서 꼬리표를 뗀 것: cmd? · user! (user!: 요청의 메서드로 꺼낸, 서버가 채운 칸. carried.py)"""
    return key.rstrip("?!")


WIDE = frozenset(("Values", "values", "entries", "Entries", "Value", "value", "Result", "First", "Last", "Current", "Count", "Length", "length", "size", "indices", "Items", "items"))


def keys_taken(cb, src: bytes, fam: str, name: str, seq: str) -> list:
    """콜백이 받는 이름 가운데 이름표만 담는 것: m.forEach((k, v) -> …) 의 k · Object.entries(o).forEach(([k, v]) => …) 의 k · $c->each(fn ($v, $k) => …) 의 $k"""
    names = taken(cb, src, fam)
    if len(names) == 2 and (fam == "java" and name == "forEach" or fam == "ruby" and "_with_" not in name or fam == "kotlin"):
        return names[0]
    if fam == "php":
        return names[1] if len(names) == 2 else []
    if fam == "js" and not seq.startswith("Object.entries(") or fam not in ("js", "kotlin"):
        return []
    stack, left = [cb], 12
    while stack and left:
        n, left = stack.pop(), left - 1
        if n.type in ("array_pattern", "multi_variable_declaration"):
            kids = [c for c in n.named_children if c.type not in _QUIET]
            return names_in(kids[0], src) if kids and b"," not in src[n.start_byte:kids[0].start_byte] else []
        stack.extend(c for c in reversed(n.named_children) if "param" in c.type or c.type in ("array_pattern", "multi_variable_declaration", "lambda_literal"))
    return []


def turn(n, fam: str) -> tuple | None:
    """반복문 → (하나를 담는 마디, 묶음 마디)"""
    f, t = n.child_by_field_name, n.type
    if t == "for_statement" and fam == "go":
        n = next((c for c in n.named_children if c.type == "range_clause"), None)
        return (n.child_by_field_name("left"), n.child_by_field_name("right")) if n is not None and n.child_by_field_name("left") is not None else None
    if t in ("for_in_statement", "for_in_clause") or t == "foreach_statement" and fam == "csharp" or t == "for_statement" and fam == "python":
        return (f("left"), f("right")) if f("left") is not None and f("right") is not None else None
    if t == "enhanced_for_statement":
        return (f("name"), f("value")) if f("name") is not None and f("value") is not None else None
    if t == "foreach_statement":
        kids = [c for c in n.named_children if c.type not in _QUIET]
        return (kids[1], kids[0]) if len(kids) > 1 else None
    if t == "for" and fam == "ruby":
        return (f("pattern"), f("value")) if f("pattern") is not None and f("value") is not None else None
    if t == "for_statement" and fam in ("kotlin", "swift"):
        kids = [c for c in n.named_children if c.type not in _QUIET]
        one = next((c for c in kids if c.type in ("variable_declaration", "multi_variable_declaration", "pattern")), None)
        seq = next((c for c in kids if c is not one and c.type not in ("control_structure_body", "statements", "type_annotation", "where_clause", "block", "annotation")), None)
        return (one, seq) if one is not None and seq is not None else None
    return None
