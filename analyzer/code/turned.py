"""바꾼 결과에 보낸 글이 남지 않는 부르기: 숫자 · 날짜 · 고유번호로 바꾸기, 해시, 16진수 · base64 로 적기, 형식 글의 %d 자리

언어의 표준 라이브러리와 널리 쓰는 라이브러리의 이름만 적는다. 16진수 · base64 · 주소용으로 적은 것은 남는 글자로 가리고(charset.py), 같은 함수가 도로 풀면 치지 않는다.
"""
from __future__ import annotations

from . import charset

_WORD = charset.KINDS["alnum"]
_HEX = frozenset("0123456789abcdefABCDEF")
_B64 = _WORD | frozenset("+/=-_")
_URL = _WORD | frozenset("-_.~%+")
# 갈래  받는 쪽(- 없음 · * 아무나 · ~글 그 글이 들어 있음)  이름들
_ROWS = {
    "js": """
num - BigInt Boolean Date BigNumber BN Big Decimal toBN parseISO moment dayjs parseUnits parseEther formatUnits formatEther toChecksumAddress getAddress toNumber toInteger toSafeInteger toFinite
num Math min max abs sign pow sqrt cbrt hypot log log2 log10 floor ceil round trunc
num Date parse UTC
num moment,dayjs utc unix parseZone
num DateTime fromISO fromFormat fromMillis fromSeconds fromSQL fromRFC2822 fromHTTP
num BigNumber,BN,ethers,utils,web3,Web3,viem from toWei toBN hexToNumber parseUnits parseEther formatUnits formatEther toChecksumAddress getAddress isAddress
num _,lodash toNumber toInteger toSafeInteger toFinite
num * ObjectId ObjectID createFromHexString toFixed toPrecision toExponential getTime getFullYear getMonth getDate getDay getHours getMinutes getSeconds toISOString toDateString toUTCString toLocaleDateString toLocaleTimeString
hash * digest md5 MD5 sha1 SHA1 sha224 sha256 SHA256 sha384 SHA384 sha512 SHA512 sha3 SHA3 keccak256 keccak_256 solidityKeccak256 soliditySha3 ripemd160 RIPEMD160 HmacMD5 HmacSHA1 HmacSHA256 HmacSHA384 HmacSHA512 PBKDF2 uuidv5 uuidv3 hashSync pbkdf2Sync scryptSync
hash bcrypt,bcryptjs,argon2 hash
b64 *  btoa fromByteArray encodeBase64 base64encode bytesToBase64 toBase64
b64 Base64,base64,base64url,base64js,Base64url encode encodeURI
hex * bytesToHex bufferToHex toHex
code * toString
""",
    "python": """
num - round abs pow complex Fraction ObjectId parse_date parse_datetime parse_time isoparse to_checksum_address
num * strptime fromisoformat fromtimestamp utcfromtimestamp fromordinal isoparse to_checksum_address toChecksumAddress to_wei toWei total_seconds toordinal isoformat
num parser,dateparser,dateutil,pendulum,arrow parse get
num pd,pandas to_datetime to_numeric Timestamp
num np,numpy int32 int64 float32 float64
num objectid,bson ObjectId
num * get getlist get_argument
hash * hexdigest hashpw generate_password_hash make_password pbkdf2_hex crc32 adler32 uuid5 uuid3
b64 * b64encode urlsafe_b64encode standard_b64encode b32encode b16encode urlsafe_base64_encode
b64n * encodebytes
hex * hexlify hex
""",
    "php": """
num - round floor ceil number_format strtotime hexdec octdec bindec mktime gmmktime doubleval date_create date_create_immutable intdiv fmod sqrt array_sum array_product ip2long long2ip base_convert dechex decbin decoct date gmdate
num - DateTime DateTimeImmutable Carbon CarbonImmutable DateTimeZone
num Carbon,CarbonImmutable,Date,DateTime,DateTimeImmutable parse createFromFormat createFromTimestamp make createFromDate createFromInterface createFromDateString
num * getInt getBoolean getDigits integer boolean float getTimestamp toDateString toDateTimeString toIso8601String
num ~request date enum
alnum * getAlnum
alpha * getAlpha
hash - md5 sha1 hash hash_hmac crc32 md5_file sha1_file hash_file hash_pbkdf2 password_hash bcrypt
hash Hash make
b64 - base64_encode base64url_encode
hex - bin2hex
url - rawurlencode urlencode
""",
    "java": """
num - BigDecimal BigInteger Integer Long Double Short Float Byte Boolean AtomicInteger AtomicLong Date Timestamp DateTime LocalDate ObjectId enumValueOf
num Integer,Long,Short,Byte,Double,Float,Boolean,BigDecimal,BigInteger,UUID,NumberUtils,NumberUtil,Ints,Longs,Doubles,Convert,Conv,Timestamp,Date,Time,DateUtils,DateUtil,EnumUtils,Enum decode tryParse parse parseByte parseInt parseLong parseUnsignedInt parseUnsignedLong parseDouble parseFloat parseShort parseBoolean valueOf fromString toString toHexString toBinaryString toOctalString toInt toLong toDouble toFloat toShort toBigDecimal toDate createNumber createInteger createLong createDouble createBigDecimal getEnum getEnumIgnoreCase toUnsignedString toBool toBoolean
num LocalDate,LocalDateTime,LocalTime,Instant,OffsetDateTime,ZonedDateTime,OffsetTime,Duration,Period,YearMonth,Year,MonthDay,DateTime parse of ofEpochMilli ofEpochSecond ofEpochDay from
num ~date,~sdf,~numberformat,df,dtf,fmt,format,formatter parse
num * parseDate parseDateTime parseLocalDate parseLocalDateTime intValue longValue doubleValue floatValue shortValue byteValue intValueExact longValueExact toEpochMilli getEpochSecond toEpochSecond toEpochDay ordinal
num * toInt toLong toShort toByte toDouble toFloat toBoolean toBigDecimal toBigInteger toUInt toULong toIntOrNull toLongOrNull toShortOrNull toByteOrNull toDoubleOrNull toFloatOrNull toBigDecimalOrNull toBigIntegerOrNull toUIntOrNull toULongOrNull toBooleanStrict toBooleanStrictOrNull
num * getInt getLong getDouble getFloat getShort getBoolean getIntValue getLongValue getDoubleValue getBooleanValue getFloatValue getInteger getBigDecimal getBigInteger getDate getTimestamp optInt optLong optDouble optBoolean getIntExtra getLongExtra getBooleanExtra getDoubleExtra getFloatExtra
num * asInt asLong asDouble asBoolean getAsInt getAsLong getAsDouble getAsBoolean getAsBigDecimal getAsNumber getAsFloat getAsShort getAsBigInteger getIntParameter getLongParameter getBooleanParameter getDoubleParameter getFloatParameter getRequiredIntParameter getRequiredLongParameter getIntHeader getDateHeader nextInt nextLong nextDouble nextBoolean
hash * md5Hex md5Hex16 md5DigestAsHex sha1Hex sha256Hex sha384Hex sha512Hex hashString hashBytes hashUnencodedChars nameUUIDFromBytes hashpw md5 sha1 sha256 sha512 hmacSha256Hex hmacSha1Hex digest digestHex
hash ~passwordencoder,~bcrypt,~argon encode
b64 ~base64,~encoder encodeToString
b64 ~base64,~getencoder(,~geturlencoder( encode
b64 * encodeBase64String encodeBase64URLSafeString printBase64Binary encodeBase64
hex * encodeHexString printHexBinary formatHex bytesToHex encodeHexStr
hex Hex encode toHexString
url URLEncoder encode
""",
    "csharp": """
num int,long,short,byte,sbyte,uint,ulong,ushort,float,double,decimal,bool,Int16,Int32,Int64,UInt16,UInt32,UInt64,Byte,SByte,Single,Double,Decimal,Boolean,Guid,DateTime,DateTimeOffset,DateOnly,TimeOnly,TimeSpan,BigInteger,Enum,Half Parse TryParse ParseExact TryParseExact
num Convert ToInt16 ToInt32 ToInt64 ToUInt16 ToUInt32 ToUInt64 ToByte ToSByte ToSingle ToDouble ToDecimal ToBoolean ToDateTime
num - Guid DateTime DateTimeOffset DateOnly TimeOnly TimeSpan BigInteger
num * GetInt16 GetInt32 GetInt64 GetUInt16 GetUInt32 GetUInt64 GetDecimal GetDouble GetSingle GetBoolean GetGuid GetDateTime GetDateTimeOffset GetByte ToUnixTimeSeconds ToUnixTimeMilliseconds ToOADate ToString
hash * HashData ComputeHash HashPassword EnhancedHashPassword GetHashCode
hex Convert ToHexString ToHexStringLower
hexdash BitConverter ToString
b64 Convert ToBase64String
b64 * Base64UrlEncode
b64 Base64UrlEncoder,Base64Url Encode EncodeToString
url Uri EscapeDataString
file * Split Where Aggregate
""",
    "go": """
num strconv Atoi Itoa ParseInt ParseUint ParseFloat ParseBool FormatInt FormatUint FormatFloat FormatBool
num cast ToInt ToInt8 ToInt16 ToInt32 ToInt64 ToUint ToUint8 ToUint16 ToUint32 ToUint64 ToFloat32 ToFloat64 ToBool ToTime ToDuration
num time Parse ParseInLocation ParseDuration Unix UnixMilli
num uuid Parse MustParse FromString FromStringOrNil ParseBytes FromBytes
num decimal NewFromString RequireFromString NewFromFloat NewFromInt
num primitive,bson,objectid ObjectIDFromHex ObjectIdHex FromHex
num common HexToAddress HexToHash BytesToAddress BytesToHash
num big NewInt NewFloat NewRat
num ~big.int,~big.float,~big.rat SetString
num * QueryInt QueryBool QueryFloat ParamsInt URLParamInt URLParamIntDefault URLParamInt64 URLParamInt64Default URLParamBool URLParamFloat64 PostValueInt PostValueIntDefault PostValueInt64 PostValueBool GetInt GetInt8 GetInt16 GetInt32 GetInt64 GetUint GetUint8 GetUint16 GetUint32 GetUint64 GetFloat GetFloat64 GetBool GetDuration GetTime MustInt MustInt64 GetIntDefault GetInt64Default
num ~gjson,~get( Int Uint Float Bool
hash * Sum Sum224 Sum256 Sum384 Sum512 Sum512_256 Sum32 Sum64 Sum64String ChecksumIEEE Checksum Keccak256 Keccak256Hash GenerateFromPassword
hash uuid NewSHA1 NewMD5 NewV5 NewV3
hex hex,hexutil EncodeToString Encode
b64 ~base64,~base32 EncodeToString
url url QueryEscape
""",
    "ruby": """
num - Integer Float BigDecimal Rational Complex
num * to_i to_f to_r to_c hex oct ord to_date to_time to_datetime iso8601
num Date,Time,DateTime,zone,Chronic parse strptime iso8601 rfc3339 rfc2822 httpdate at
hash * hexdigest base64digest
hash Password create
b64 Base64 strict_encode64 urlsafe_encode64
b64n Base64 encode64
hex * unpack unpack1
url CGI,URI,ERB::Util,Rack::Utils escape encode_www_form_component url_encode
""",
}
_CASTS = frozenset("int integer long short byte double float decimal bool boolean guid".split())
_LEFT = {"hex": _HEX, "hexdash": _HEX | {"-"}, "b64": _B64, "b64n": _B64 | {"\n"}, "url": _URL | {"*"}, "alnum": _WORD, "alpha": charset.KINDS["alpha"], "code": _B64, "file": charset.ALL - frozenset("/\\:*?\"<>|\0")}
_SAYS = {"num": "수 · 날짜로 바뀌어 보낸 글이 남지 않음", "hash": "해시라 보낸 글이 남지 않음"}
_CODED = "글자를 다른 꼴로 적어 그 자리를 벗어날 글자가 남지 않음"


def _index() -> dict:
    out: dict = {}
    for fam, text in _ROWS.items():
        for ln in text.strip().split("\n"):
            kind, recv, *names = ln.split()
            for name in names:
                out.setdefault((fam, name), []).append((kind, tuple(recv.split(","))))
    return out


_AT = _index()


# ------------------------------------------------------------------ 이름만으로는 모자란 것: 인자까지 본다
def _lit(said: str) -> bool:
    return said[:1] in ("'", '"', "`") and "$" not in said and "#{" not in said


def _buffered(recv: str) -> bool:
    """버퍼인가: Buffer.from(q) · hash.digest() · buf. 글의 toString('hex') 는 인자를 보지 않고 글을 그대로 내놓는다"""
    low = recv.lower()
    last = low.rpartition(".")[2]
    return any(w in low for w in ("buffer", "digest(", "randombytes(", "sign(", "final(", "scrypt", "pbkdf2")) or any(w in last for w in ("buf", "hash", "digest", "hmac", "bytes", "cipher", "sig"))


def _typed_get(said: str) -> bool:
    """request.args.get("page", 1, type=int)"""
    rest = said.replace(" ", "")
    ty = rest.partition("type=")[2] or (rest.rpartition(",")[2] if rest.count(",") >= 2 else "")
    return ty.rstrip(",)").rpartition(".")[2] in ("int", "float", "bool", "UUID", "Decimal")


_ONLY = {
    ("js", "digest"): lambda said, recv: _lit(said) or "subtle" in recv,
    ("js", "toString"): lambda said, recv: said.strip("'\"`") in ("hex", "base64", "base64url") and _buffered(recv),
    ("php", "date"): lambda said, recv: bool(recv) or _lit(said),
    ("php", "gmdate"): lambda said, recv: _lit(said),
    ("java", "getDate"): lambda said, recv: bool(said),
    ("java", "getTimestamp"): lambda said, recv: bool(said),
    ("csharp", "ToString"): lambda said, recv: recv.endswith("BitConverter") or _lit(said),              # 글(string)에는 형식을 받는 ToString 이 없다
    **{("python", w): lambda said, recv: _typed_get(said) or recv.rpartition(".")[2] == "arrow" for w in ("get", "getlist", "get_argument")},
    **{("php", w): lambda said, recv: said.replace(" ", "").lower().rpartition(",")[2] not in ("true", "1") for w in ("md5", "sha1", "hash", "hash_hmac")},              # md5($x, true) 는 날 바이트
    **{("csharp", w): lambda said, recv: "GetInvalidFileNameChars" in said for w in ("Split", "Where", "Aggregate")},
    **{("ruby", w): lambda said, recv: said.strip("'\"") in ("H*", "h*", "m0") for w in ("unpack", "unpack1")},
}
SAID = frozenset(_ONLY)                                      # 인자를 적어 둘 부르기
MADE = frozenset(("DateTime", "DateTimeImmutable", "Carbon", "CarbonImmutable", "DateTimeZone"))                             # new DateTime($q)


def said(args: list, src: bytes) -> str:
    t = ", ".join(_text(c, src) for c in args).strip().removeprefix("(").removesuffix(")").strip()
    return t if len(t) <= 200 else t[:100] + t[-100:]


def _fits(recv: str, want: tuple) -> bool:
    if want == ("*",):
        return True
    if not recv:
        return "-" in want
    tail = recv.replace("->", ".").replace("::", ".").replace("\\", ".").rstrip("?!").rpartition(".")[2]
    low = recv.lower()
    return any(w[1:] in low if w[0] == "~" else w == tail or "::" in w and recv.endswith(w) for w in want)


def turned(call: dict, fam: str, cat: str, wide) -> dict | None:
    """이 부르기의 결과로는 그 유형이 되지 않는가. wide: 수로 바꾸면 안전해지는 유형들"""
    name = call["name"]
    if name[:5] == "cast:":
        ok = name[5:] in _CASTS and cat in wide
        return {"id": "to-num", "fam": fam, "names": {name}, "cats": {cat}} if ok else None
    recv = call.get("recv") or ""
    for kind, want in _AT.get((fam, name), ()):
        if not _fits(recv, want) or (only := _ONLY.get((fam, name))) and not only(call.get("said") or "", recv):
            continue
        if kind in _SAYS:
            if cat in wide:
                return {"id": "to-" + kind, "fam": fam, "names": {name}, "cats": {cat}, "why": _SAYS[kind]}
        elif cat in ("PATH", "LFI") and kind in ("hex", "hexdash", "b64", "b64n", "code") or charset.safe(_LEFT[kind], cat) or cat == "CODE" and kind != "file":        # base64 의 / 만으로는 위로 올라가지 못한다
            return {"id": "coded", "fam": fam, "names": {name}, "cats": {cat}, "why": _CODED, "of": kind}
    return None


_BACK = ("base64 -d", "--decode", "-enc", "b64decode", "base64_decode", "atob(", "xxd -r", "hex2bin", "unhexlify", "fromhex", "frombase64string", "decode64", "getdecoder", ", 'base64')", ', "base64")', "decodestring",
         "urldecode", "unquote", "decodeuri", "hex.decode", "decodebase64", "decodehex")


def undone(text: str) -> bool:
    """이 함수 안에서 도로 푸는가: echo <base64> | base64 -d | sh"""
    low = text.lower()
    return any(w.lower() in low for w in _BACK)


_HTML = ("html_entity_decode", "htmlspecialchars_decode", "unescapehtml", "htmldecode", "html.unescape", "unescape_html", "html.unescapestring")


def opens(call: dict) -> str:
    """적어 둔 것을 푸는 부르기인가 → "%" 주소 · "*" 64진법, 16진수 · "&" HTML · "" 아니다"""
    name = ((call.get("recv") or "").rpartition(".")[2] + "." + (call.get("name") or "")).lower()
    return "&" if any(w in name for w in _HTML) else "*" if undoes(call, "b64") or undoes(call, "hex") else "%" if undoes(call, "url") else ""


_BACKS = {"b": ("b64decode", "base64_decode", "atob", "decode64", "decodebase64", "getdecoder", "geturldecoder", "getmimedecoder", "frombase64", "base64decode", "frombase64url", "b64dec"),
          "h": ("unhexlify", "fromhex", "hex2bin", "decodehex", "parsehexbinary", "hexdecode"),
          "u": ("urldecode", "unquote", "decodeuri", "queryunescape", "pathunescape", "unescapedatastring", "unescape", "urldecoder", "decode_www_form")}
_BACK_BY = {"b": ("base64", "b64", "encoding"), "h": ("hex",), "u": ("url",)}


def undoes(call: dict, kind: str) -> bool:
    """이 부르기가 그 꼴(kind)로 적은 것을 도로 푸는가: Base64.decode(x) · Buffer.from(x, 'base64') · [x].pack('H*')"""
    k = "b" if kind in ("b64", "b64n", "code") else "h" if kind[:3] == "hex" else "u" if kind == "url" else ""
    name, recv = (call.get("name") or "").lower(), (call.get("recv") or "")[-80:].lower()
    if not k or not name:
        return False
    if any(w in recv.rpartition(".")[2] + "." + name for w in _BACKS[k]):
        return True
    if name.startswith("decode") and (recv[-1:] != ")" or "decoder" in recv) and any(w in recv for w in _BACK_BY[k]):          # b64encode(x).decode() 는 바이트를 글로 바꾸는 것이다
        return True
    said = (" ".join(a.get("text") or "" for a in (call.get("args") or ())[-2:]) or call.get("text") or "").lower() if name in ("from", "buffer", "pack", "unhex") else ""
    return bool(said) and ("base64" in said if k == "b" else "hex" in said or "h*" in said if k == "h" else False)


# ------------------------------------------------------------------ 형식 글: "… id = %d"
_PRINTS = {
    "php": {"sprintf": 0, "printf": 0, "vsprintf": 0, "vprintf": 0, "fprintf": 1}, "go": {"Sprintf": 0, "Printf": 0, "Errorf": 0, "Fprintf": 1, "Appendf": 1}, "ruby": {"format": 0, "sprintf": 0, "printf": 0},
    "java": {"format": 0, "formatted": -1, "printf": 0}, "kotlin": {"format": -1}, "js": {"format": 0, "sprintf": 0, "vsprintf": 0}, "python": {"format": -1},
}
PRINTS = {fam: frozenset(x) for fam, x in _PRINTS.items()}
_NUMS = {"php": "bdeEfFgGhHoux" + "X", "go": "dbOoxXUeEfFgGtp", "ruby": "dibBoxXeEfgGaAu", "java": "doxXeEfgGaAbBhHtT", "kotlin": "doxXeEfgGaAbBhHtT", "js": "dif", "python": "dioxXeEfFgGu"}
_LITS = frozenset(("string", "string_literal", "interpreted_string_literal", "raw_string_literal", "encapsed_string", "heredoc", "nowdoc", "template_string", "line_string_literal", "multi_line_string_literal", "text_block"))
_BODY = frozenset(("string_content", "string_fragment", "interpreted_string_literal_content", "raw_string_literal_content", "escape_sequence", "string_value", "heredoc_body", "multiline_string_fragment", "nowdoc_body"))


def _text(n, src: bytes) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", errors="replace")


def _said(n, src: bytes, words, deep: int = 0) -> str:
    """형식 글에 적힌 글자. 변수가 끼면 그 자리는 비운다 (자리 수가 인자 수와 맞을 때만 쓴다)"""
    if n.type in _BODY:
        return _text(n, src)
    if n.type in ("identifier", "variable_name", "simple_identifier") and not deep:
        got = [x.strip().rstrip(";") for x in words(_text(n, src).lstrip("$"))]
        return got[0].strip("'\"`") if len(got) == 1 and got[0][:1] in ("'", '"', "`") and got[0][-1:] == got[0][:1] else ""
    if n.type in _LITS or "concat" in n.type or n.type in ("binary_expression", "binary_operator", "binary", "parenthesized_expression", "additive_expression", "argument", "value_argument"):
        return "".join(_said(c, src, words, deep + 1) for c in n.named_children)
    return ""


def _verbs(fmt: str, fam: str) -> list | None:
    """%5d %2$s %[1]d %(id)s → [(몇 번째 또는 이름 또는 None, 글자)]. 셀 수 없으면 None"""
    out, i = [], fmt.find("%")
    while 0 <= i < len(fmt):
        j, at = i + 1, None
        if fmt[j:j + 1] == "%":
            i = fmt.find("%", j + 1)
            continue
        if fmt[j:j + 1] in ("(", "<", "[") and (end := fmt.find({"(": ")", "<": ">", "[": "]"}[fmt[j]], j)) > 0:
            at = fmt[j + 1:end]
            at = int(at) - 1 if at.isdigit() else at
            j = end + 1
        while j < len(fmt) and (fmt[j] in "-+ #0,.(" or fmt[j].isdigit() or fmt[j] == "'"):
            if fmt[j] == "'":                                # PHP 의 채울 글자: %'*10d
                j += 1
            j += 1
        if fmt[j:j + 1] == "$":
            k = fmt[i + 1:j]
            if not k.isdigit():
                return None
            at, j = int(k) - 1, j + 1
            while j < len(fmt) and (fmt[j] in "-+ #0,.'" or fmt[j].isdigit()):
                j += 1
        if fmt[j:j + 1] in ("*", "", "{"):
            return None
        if fam == "java" and fmt[j] == "n":
            i = fmt.find("%", j)
            continue
        while fam == "python" and fmt[j] in "hlL" and j + 1 < len(fmt):
            j += 1
        out.append((at, fmt[j]))
        i = fmt.find("%", j + 1 + (fam in ("java", "kotlin") and fmt[j] in "tT"))
    return out


def _braces(fmt: str) -> list | None:
    """{} {0} {name:d} {:>10} → [(몇 번째 또는 이름 또는 None, 적는 꼴의 끝 글자)]"""
    out, i = [], 0
    while (i := fmt.find("{", i)) >= 0:
        if fmt[i:i + 2] == "{{":
            i += 2
            continue
        end = fmt.find("}", i)
        if end < 0 or "{" in fmt[i + 1:end]:
            return None
        name, _, spec = fmt[i + 1:end].partition(":")
        at = int(name) if name.isdigit() else name if name.isidentifier() else None
        out.append((at if name else None, "s" if "!" in name or name and at is None or not numeral(spec) else "d"))
        i = end + 1
    return out


def numeral(spec: str) -> bool:
    """파이썬의 적는 꼴에서 수 · 날짜에만 쓸 수 있는 것인가: 글에 쓰면 오류가 난다"""
    s = spec.strip()
    return bool(s) and "{" not in s and (s[-1] in "bcdeEfFgGnoxX%,_" or "%" in s)


def _args(nodes: list) -> list:
    out = []
    for c in nodes:
        if c.type in ("arguments", "argument_list", "value_arguments", "expression_list"):
            out += _args(c.named_children)
        elif c.type in ("argument", "value_argument") and c.named_child_count == 1:
            out.append(c.named_children[0])
        elif c.type != "comment":
            out.append(c)
    return out


def printed(name: str, parts: list, src: bytes, fam: str, words) -> list:
    """형식 글을 받는 부르기에서 수로 적히는 인자들"""
    at = _PRINTS[fam][name]
    recv = next((c for c, k in parts if k == "recv" and c is not None), None)
    args = _args([c for c, k in parts if k == "args" and c is not None])
    if any(a.type in ("spread_element", "variadic_argument", "list_splat", "dictionary_splat", "splat_argument", "variadic_unpacking", "spread_expression") for a in args):
        return []
    if fam in ("java", "kotlin") and name == "format" and recv is not None and _text(recv, src) == "String":
        at = 0
        args = args[1:] if args and "Locale" in _text(args[0], src) else args
    elif fam == "java" and name == "format" or fam == "js" and name == "format" and (recv is None or not _text(recv, src).endswith("util")):
        return []
    if at >= len(args) or at < 0 and recv is None:
        return []
    fmt, rest = (recv, args) if at < 0 else (args[at], args[at + 1:])
    if name in ("vsprintf", "vprintf"):
        if len(rest) != 1 or "array" not in rest[0].type:
            return []
        rest = [c.named_children[-1] if c.type == "array_element_initializer" and c.named_children else c for c in rest[0].named_children]
    said = _said(fmt, src, words)
    return _match(_braces(said), rest, src, "d") if fam == "python" else _match(_verbs(said, fam), rest, src, _NUMS[fam])


def folded(n, src: bytes, fam: str, words) -> list:
    """"… %d" % x · "… %d %s" % (a, b) 에서 수로 적히는 것들"""
    left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
    op = n.child_by_field_name("operator") or next((c for c in n.children if not c.is_named), None)
    if left is None or right is None or op is None or _text(op, src) != "%" or left.type not in _LITS | {"identifier", "concatenated_string", "parenthesized_expression", "binary_operator"}:
        return []
    verbs = _verbs(_said(left, src, words), fam)
    if right.type == "dictionary":
        by = {_text(p.child_by_field_name("key"), src).strip("'\""): p.child_by_field_name("value") for p in right.named_children if p.type == "pair"}
        return [by[k] for k in dict.fromkeys(a for a, _v in verbs or ()) if k in by and all(v in _NUMS[fam] for a, v in verbs if a == k)]
    return _match(verbs, right.named_children if right.type in ("tuple", "array") else [right], src, _NUMS[fam])


def _match(verbs: list | None, args: list, src: bytes, nums: str) -> list:
    """인자마다 그것을 적는 자리가 모두 수인 것"""
    if not verbs:
        return []
    named = {_text(a.child_by_field_name("name"), src): a.child_by_field_name("value") for a in args if a.type == "keyword_argument"}
    args = [a for a in args if a.type != "keyword_argument"]
    auto = sum(at is None for at, _v in verbs)
    if auto and (auto != len(args) or any(isinstance(at, int) for at, _v in verbs)):
        return []                                            # 자리 수와 인자 수가 다르면 어느 것이 어느 자리인지 모른다
    ways, i = {}, -1
    for at, v in verbs:
        i += at is None
        ways.setdefault(i if at is None else at, []).append(v in nums)
    return [x for k, ok in ways.items() if all(ok) and (x := named.get(k) if isinstance(k, str) else args[k] if k < len(args) else None) is not None]
