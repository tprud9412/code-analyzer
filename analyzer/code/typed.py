"""받는 자리에 적은 형 · 꼴이 값을 정해 주는 것: limit: int | None · Guid id · List<Long> ids · Color color · Query(pattern="^[a-z]+$") · binding:"alphanum"

틀은 그 형으로 바꾸지 못하는 요청을 돌려보낸다. 숫자 · 날짜 · UUID · 열거형으로 받으면 보낸 글자가 남지 않는다. 돌려주는 형이 숫자인 함수의 결과도 같다.
적힌 것을 그대로 지키지 않는 언어(TypeScript)는 형을 믿지 않고 붙인 꼴(@Matches)만 본다.
"""
from __future__ import annotations

from . import charset

PLAIN = frozenset((
    "int long short byte double float boolean char Integer Long Short Byte Double Float Boolean Character Char BigDecimal BigInteger Number Int UInt ULong UShort UByte AtomicInteger AtomicLong "
    "bool decimal uint ulong ushort sbyte nint nuint Int16 Int32 Int64 UInt16 UInt32 UInt64 SByte Single Decimal Guid DateTime DateTimeOffset DateOnly TimeOnly TimeSpan "
    "int8 int16 int32 int64 uint8 uint16 uint32 uint64 float32 float64 rune uintptr complex "
    "UUID UUID1 UUID3 UUID4 UUID5 LocalDate LocalDateTime LocalTime Instant ZonedDateTime OffsetDateTime OffsetTime Date Timestamp Duration Period Year YearMonth MonthDay date datetime time timedelta "
    "PositiveInt NonNegativeInt NegativeInt NonPositiveInt PositiveFloat NonNegativeFloat NegativeFloat NonPositiveFloat StrictInt StrictFloat StrictBool AwareDatetime NaiveDatetime PastDate FutureDate "
    "PastDatetime FutureDatetime conint confloat condecimal condate DateTimeInterface DateTimeImmutable Carbon CarbonImmutable ObjectID ObjectId").split())
_RAW = frozenset(("byte", "char", "Byte", "Character", "sbyte", "rune", "uint8"))            # 여럿이면(byte[] · char[]) 아무 글이나 담는다
_MANY = frozenset(("Optional Union List Set Collection Iterable Sequence ArrayList LinkedList HashSet LinkedHashSet TreeSet SortedSet Queue Deque IEnumerable IList ICollection ISet IReadOnlyList IReadOnlyCollection "
                   "Nullable Flux Mono Array MutableList MutableSet MutableCollection list set tuple Tuple frozenset FrozenSet conlist conset Map HashMap LinkedHashMap TreeMap MutableMap Dictionary IDictionary "
                   "dict Dict Mapping Task ValueTask Future CompletableFuture").split())
_ENUM_BASES = frozenset(("Enum", "StrEnum", "IntEnum", "TextChoices", "IntegerChoices", "Choices"))
_LIB_ENUMS = frozenset(("Direction", "TimeUnit", "ChronoUnit", "DayOfWeek", "RoundingMode"))
_NONE = frozenset(("none", "null", "nonetype", "false", "error"))


def apart(t: str, sep: str) -> list[str]:
    """괄호와 따옴표 밖에 있는 sep 으로 나눈다"""
    out, start, lvl, q = [], 0, 0, ""
    for i, c in enumerate(t):
        if q:
            q = "" if c == q and t[i - 1] != "\\" else q
        elif c in "\"'":
            q = c
        elif c in "<[({":
            lvl += 1
        elif c in ">])}":
            lvl -= 1
        elif c == sep and not lvl:
            out.append(t[start:i])
            start = i + 1
    return [x.strip() for x in (*out, t[start:]) if x.strip()]


def core(text: str, fam: str) -> int | str | None:
    """1 값이 정해지는 형 · 0 아무 글이나 담는 바이트열 · "이름" 그 이름이 열거형이면 정해진다 · None 모른다"""
    t = " ".join(text.split()).lstrip(":").strip().rstrip("?!").strip()
    for w in ("final ", "in ", "out ", "ref ", "vararg ", "params ", "const ", "suspend "):
        t = t.removeprefix(w)
    t = t.lstrip("?")
    if len(some := apart(t, "|")) > 1:
        return _all([core(x, fam) for x in some if x.lower() not in _NONE])
    if fam == "go":
        t = t.lstrip("*").removeprefix("...")
        if t[:1] == "(" and t[-1:] == ")":                   # (int, error)
            return _all([core(x.split(" ")[-1], fam) for x in apart(t[1:-1], ",") if x.split(" ")[-1] not in _NONE])
        while t[:1] == "[" and "]" in t:
            t = t[t.index("]") + 1:].lstrip("*")
            if t in _RAW:
                return 0
        if t in ("time.Time", "time.Duration", "uuid.UUID", "big.Int", "decimal.Decimal", "primitive.ObjectID", "bson.ObjectID"):
            return 1
        return 1 if t in PLAIN and t[:1].islower() else None
    if t.endswith("[]") or t.endswith("..."):
        t = t.removesuffix("...").removesuffix("[]").strip()
        return 0 if t in _RAW else core(t, fam)
    at = min((i for i in map(t.find, "<[(") if i > 0), default=-1)
    name = (t if at < 0 else t[:at]).strip().replace("\\", ".").rpartition(".")[2]
    if at < 0:
        return 1 if name in PLAIN else name if name.isidentifier() and name[:1].isupper() else None
    if t[at] == "(":                                         # conint(ge=1)
        return 1 if name in PLAIN else None
    if name == "Literal":
        return 1
    args = apart(t[at + 1:-1], ",")
    if name == "Annotated":
        return core(args[0], fam) if args else None
    return _all([core(x, fam) for x in args if x != "..."]) if name in _MANY else None


def _all(got: list) -> int | str | None:
    names = {x for x in got if x != 1}
    return None if not got or None in names or 0 in names or len(names) > 1 else names.pop() if names else 1


# ------------------------------------------------------------------ 붙인 꼴
_TAGS = {"alphanum": "alnum", "alphanumunicode": "alnum", "alpha": "alpha", "alphaunicode": "alpha", "hexadecimal": "xdigit", "number": "digit", "ulid": "alnum", "boolean": "alnum"}
_MORE = {"numeric": "0123456789+-.", "e164": "0123456789+", **dict.fromkeys(("uuid", "uuid3", "uuid4", "uuid5", "uuid_rfc4122"), "0123456789abcdefABCDEF-"), "eth_addr": "0123456789abcdefABCDEFx",
         "ipv4": "0123456789.", "ip": "0123456789abcdefABCDEF.:"}


def tagged(tag: str) -> int | list | None:
    """Go 의 `binding:"required,alphanum"` · `validate:"oneof=a b"` → 1 적어 둔 값 가운데 하나 · [들어올 수 있는 글자들]"""
    for w in ("binding:\"", "validate:\""):
        i = tag.find(w)
        for r in tag[i + len(w):].split('"')[0].split(",") if i >= 0 else ():
            name, _, arg = r.partition("=")
            if name == "oneof" and arg:
                return 1
            if name in _TAGS or name in _MORE:
                return [_MORE.get(name) or "".join(sorted(charset.KINDS[_TAGS[name]]))]
    return None


_MARKS = frozenset(("Pattern", "RegularExpression", "Matches", "pattern", "regex"))


def shaped(n, src: bytes, fam: str, cut) -> str | None:
    """이 자리에 붙인 정규식에 맞는 글자들: @Pattern(regexp = "[a-z]+") · @Matches(/^[a-z]+$/) · Query(pattern="^[a-z]+$") · [RegularExpression("[a-z]+")]"""
    if not any(w in src[n.start_byte:n.end_byte] for w in (b"attern", b"regex", b"Matches", b"RegularExpression")):
        return None
    stack = [n]
    while stack:
        x = stack.pop()
        if x.type in ("annotation", "attribute", "decorator", "keyword_argument"):
            head = cut.t(x).lstrip("@").replace("=", "(").split("(")[0].strip().replace(":", ".").rpartition(".")[2]
            if head in _MARKS:
                todo = list(x.named_children)
                while todo:
                    y = todo.pop(0)
                    if cut.t(y).startswith(("message", "flags", "groups", "ErrorMessage", "MatchTimeout", "options")):
                        continue
                    if y.type == "regex" or cut.word(y) is not None:
                        got = cut.rule(y)
                        have = charset.whole(got[0], fam in ("java", "kotlin", "csharp")) if got else None
                        return None if have is None else "".join(sorted(have))
                    todo[:0] = y.named_children
                return None
        stack.extend(x.named_children)
    return None


class Enums:
    """저장소들이 정한 열거형"""

    def __init__(self, g):
        self.g, self.own = g, {}
        for (repo, name), cs in g.classes.items():
            if any(c.get("kind") == "enum" or c["name"] == name and _ENUM_BASES & set(c.get("bases") or ()) for c in cs):
                self.own.setdefault(name, set()).add(repo)
        for fid in g.file_scope.values():
            f = g.funcs.get(fid) or {}
            for name in f.get("enums") or ():
                self.own.setdefault(name, set()).add(f["repo"])

    def has(self, repo: str, name: str) -> bool:
        mine = [c for c in self.g.classes.get((repo, name)) or () if c.get("kind") != "enum" and not _ENUM_BASES & set(c.get("bases") or ())]
        at = self.own.get(name) or ()
        return not mine and (repo in at or bool(at) and not self.g.classes.get((repo, name)) or name in _LIB_ENUMS)

    def sure(self, repo: str, held, cat: str) -> bool:
        """이렇게 적힌 자리의 값으로는 그 유형이 되지 않는가. held 는 core 나 [들어올 수 있는 글자들]"""
        if isinstance(held, list):
            return charset.safe(held[0], cat)
        return held == 1 or isinstance(held, str) and self.has(repo, held)
