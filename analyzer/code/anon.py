"""로그인하지 않은 요청이 이 함수를 지나가는가 — 구문 나무를 따라가며 계산한다.

세상을 하나 정해 두고 함수를 돌린다.
  none    토큰·세션·쿠키처럼 '누구인지' 알려 주는 값이 모두 비어 있다
  fake    보내는 쪽이 고르는 값(헤더·쿠키·파라미터)은 아무렇게나 지어냈고, 서버가 간직한 값(세션·로그인 사용자)은 비어 있다
  member  로그인했다 (무엇이 들었는지는 모른다)

끝나는 길은 넷뿐이다.
  GO    다음 단계로 넘긴다 (next() · chain.doFilter() · return true · 의존성이 값을 돌려준다)
  STOP  넘기지 않고 끝난다
  THROW 예외로 멈춘다
  FALL  다음 문장으로 간다

조건을 정할 수 있으면 그쪽만 가고, 모르면 양쪽을 다 본다. 그래서 답이 GO 하나뿐이면 '누구나 지나간다' 가 확실하고,
STOP·THROW 뿐이면 '못 지나간다' 가 확실하다. 섞여 있으면 모르는 것이다.

문이 아니라 일을 하는 처리 함수(page)는 무엇을 돌려주든 끝이므로 거절인지 아닌지가 겉으로 드러나지 않는다. 그래서 무슨 일을 했는지를 적어 두고 견준다:
로그인해야만 하는 일이 있고, 로그인하지 않은 요청은 '누구인지' 를 물은 뒤로 아무 일도 하지 못하면 막는 것이다."""
from __future__ import annotations

from ..common import guarded
from . import address as A
from . import sinks as S
from .abuse import words_of
from .address import ENV, Lit, Route, Rx
from .pathrules import split as A_split

GO, STOP, FALL, THROW, BACK = 1, 2, 4, 8, 16                  # BACK: 도우미가 부른 곳으로 돌아간다
LEAVE, AGAIN = 32, 64                                        # 정해진 목록을 도는 동안의 break · continue
_ON = FALL | LEAVE | AGAIN
_ERR_OF = ("auth", "token", "jwt", "session", "verif", "introspect", "claim")          # 이런 이름의 것이 돌려준 오류는 로그인하지 않았다는 말이다
# 값: 없다(null) · 빈 글자 · ?. 에서 멈췄다 · 없는 값으로 찾은 것 · 찾는 조건을 적는 중 · 빈 글자를 쪼갠 조각 · 지어낸 값 · 보내는 쪽이 고르는 참거짓. 나머지는 None(모른다), 정수, 함수 마디
EMPTY, BLANK, SKIP, LOST, ASKING, PIECES, FAKE, PICK, YES, NO, FULL, ANON, HAND = "§없다", "§빈 글자", "§멈췄다", "§찾은 것", "§찾는 중", "§조각", "§지어낸 값", "§고른다", "§참", "§거짓", "§있다", "§익명", "§다음 단계"
TASK, METHOD, BEAN = "§처리 함수", "§그 메서드", "§그 클래스"          # 스프링 인터셉터가 받는 handler 와 거기서 꺼낸 것
EITHER = "§둘 가운데"                                        # ASP.NET 의 GetMetadata<X>(): 메서드에 붙였든 클래스에 붙였든 읽힌다
MADE = "§골라 쓴 값"                                          # 서명을 확인하지 않고 풀어낸 내용(base64 · JSON · 직렬화한 객체): 보내는 쪽이 원하는 값을 써 넣는다
BOX = "§세션 묶음"                                           # $_SESSION['app'] 처럼 이름만으로는 누구인지 모르는 묶음. 그 안의 username 은 누구인지다
SOME = "§어떤 때만"                                          # 누구인지는 가려졌는데 함께 걸린 다른 조건을 몰라 참인지 거짓인지 모른다: 설정 꺼짐 || 로그인함
HALF = "§없을 수도"                                          # 어떤 길에서는 없고 어떤 길에서는 모른다: null 이 아니라고 보면 안 된다
REPLY = "§돌려보냄"                                          # 돌려보내는 응답: NextResponse.redirect(…)
_FALSE, _TRUE = (EMPTY, BLANK, SKIP, NO), (YES, FULL, ANON, FAKE, MADE, PIECES, HAND, ASKING, TASK, METHOD, BEAN, REPLY)
_MISSING = (EMPTY, BLANK, SKIP, LOST, ANON, NO, SOME)
_FLIP = {YES: NO, NO: YES, PICK: PICK, SOME: SOME}

# '누구인지' 를 뜻하는 이름: 이름 안 어디에 있어도 되는 것 · 낱말로 있어야 하는 것 · 있으면 아닌 것(글자 · 낱말)
_WHO = ("auth", "token", "jwt", "bearer", "user", "member", "account", "login", "logged", "principal", "session", "admin", "passport", "apikey", "api_key", "api-key", "identity", "credential", "customer", "employee")
_WHO_WORD = frozenset(("usr", "mbr", "acct", "lgn", "sso", "sess", "sid", "uid", "emp", "cust", "profile", "role", "roles", "access", "ident", "staff", "operator", "seller"))
_NOT_WHO = ("csrf", "xsrf", "captcha", "agent", "lang", "locale", "theme", "cart", "flash", "nonce")
_NOT_WORD = frozenset(("count", "cnt", "state", "return", "redirect", "next", "url", "uri", "time", "limit", "attempt", "attempts", "timeout", "step", "error", "err", "message", "msg", "content", "store"))
_NOT_KEY = frozenset(("idempotency", "idempotent", "websocket", "cache", "object", "partition", "routing", "sort", "trace", "dedup", "public", "site", "encryption", "host", "shard", "message", "event"))      # …-Key 여도 누구인지와 상관없는 헤더
_CLIENT = frozenset(("headers", "header", "cookies", "query", "body", "params", "args", "form", "values", "meta", "get", "post", "_server", "_cookie", "_get", "_post", "_request", "querystring"))       # 보내는 쪽이 고르는 값
_BOX = _CLIENT | {"session", "sessions", "signedcookies", "signed", "encrypted", "_session"}
_ROOTS = frozenset(("req", "request", "ctx", "context", "session", "cookies", "headers", "params", "c", "r", "this", "self", "exchange", "httpcontext", "event", "info", "sess", "flask", "_request"))
# 넘긴 함수를 지금 부르지 않고 다른 요청이나 사건이 올 때 부르는 것: server.setRequestHandler(CallTool, f) · mcp.registerTool("x", {…}, f)
_LATER = frozenset(("setrequesthandler", "setnotificationhandler", "registertool", "registerresource", "registerprompt", "registercommand", "addtool", "tool", "subscribe", "addeventlistener",
                    "setinterval", "schedule", "addjob", "onshutdown", "onclose"))
_HANDS = frozenset(("next", "done", "cb", "callback", "chain", "filterchain", "handler", "f", "fn", "func", "function", "view", "view_func", "viewfunc", "wrapped", "call_next", "endpoint", "h", "hf", "handler_func", "handlerfunc", "resolver",
                    "controller", "wrapped_function", "original", "target", "inner", "get_response"))
_SURE = frozenset(("next", "done", "cb", "callback", "chain", "filterchain", "call_next", "get_response"))          # 보낸 값의 이름일 수 없는 것
_VALUES = frozenset(("string", "str", "int", "integer", "long", "short", "byte", "double", "float", "float64", "float32", "int64", "int32", "uint", "uint64", "decimal", "bigdecimal", "number", "bigint", "boolean", "bool",
                     "char", "charsequence", "uuid", "guid", "date", "datetime", "localdate", "localdatetime", "instant", "bytes", "multipartfile"))
_HANGS = frozenset(("close", "disconnect", "terminate", "destroy", "end", "abort"))          # 웹소켓 연결을 끊는 부르기 · 연결을 가리키는 이름
_SOCKETS = frozenset(("ws", "socket", "client", "conn", "connection", "websocket", "session", "sock"))
_IF = {"if_statement", "if_expression", "if", "unless", "elif_clause", "elsif", "else_if_clause", "if_modifier", "unless_modifier", "conditional_expression", "ternary_expression", "conditional"}
_LOOP = {"for_statement", "while_statement", "for_in_statement", "enhanced_for_statement", "foreach_statement", "for_each_statement", "do_statement", "while", "until", "for", "for_range_loop", "while_modifier", "until_modifier", "do_while_statement"}
_SWITCH = {"switch_statement", "switch_expression", "match_statement", "match_expression", "when_expression", "case", "case_match", "expression_switch_statement", "type_switch_statement", "select_statement"}
_CASE = {"switch_case", "switch_default", "case_statement", "default_statement", "switch_block_statement_group", "switch_rule", "switch_section", "switch_expression_arm", "when_entry", "when", "in_clause", "expression_case", "default_case", "type_case",
         "case_clause", "match_conditional_expression", "match_default_expression", "communication_case", "else"}
_TRY = {"try_statement", "try_with_resources_statement", "try_expression", "begin"}
_CATCH = {"catch_clause", "except_clause", "rescue", "catch_block", "except_group_clause", "rescue_modifier"}
_FINAL = {"finally_clause", "finally_block", "ensure"}
_THROWS = {"throw_statement", "raise_statement", "throw_expression"}
_RETURN = {"return_statement", "return", "return_expression"}
_LAMBDA = {"arrow_function", "function_expression", "function", "generator_function", "lambda", "lambda_expression", "lambda_literal", "func_literal", "anonymous_function", "anonymous_function_creation_expression", "anonymous_method_expression", "do_block"}
_DEFINE = {"function_definition", "function_declaration", "generator_function_declaration", "local_function_statement", "method", "method_declaration", "singleton_method", "method_definition", "constructor_declaration"}
_CALL = {"call_expression", "call", "method_invocation", "function_call_expression", "member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression", "invocation_expression"}
_MEMBER = {"member_expression", "attribute", "field_access", "member_access_expression", "nullsafe_member_access_expression", "selector_expression", "navigation_expression", "conditional_access_expression", "scoped_property_access_expression"}
_INDEX = {"subscript_expression", "subscript", "element_reference", "element_access_expression", "index_expression", "array_access", "indexing_expression"}
_ASSIGN = {"assignment_expression", "assignment", "short_var_declaration", "assignment_statement", "variable_declarator", "property_declaration", "augmented_assignment_expression", "operator_assignment", "var_spec", "named_expression",
           "reference_assignment_expression"}                # PHP: $s =& grab()
_NEW = {"new_expression", "object_creation_expression", "implicit_object_creation_expression"}
_CLASS = {"class_declaration", "class_definition", "class", "abstract_class_declaration", "object_declaration", "companion_object", "interface_declaration", "trait_declaration", "enum_declaration", "module", "record_declaration", "struct_declaration"}
_ROWS = {"array_initializer", "initializer_expression", "set", "collection_expression", "string_array", "symbol_array", "literal_value", "implicit_array_creation_expression"}
_BINARY = {"binary_expression", "boolean_operator", "comparison_operator", "binary", "is_pattern_expression", "instanceof_expression", "is_expression", "in_expression"}
_NOT = {"unary_expression", "not_operator", "unary_op_expression", "unary", "prefix_unary_expression", "prefix_expression"}
_THIN = {"parenthesized_expression", "await_expression", "await", "as_expression", "satisfies_expression", "cast_expression", "expression_list", "expression_statement", "parenthesized_statements", "argument", "value_argument", "non_null_expression",
         "then", "else_clause", "else", "equals_value_clause", "error_suppression_expression", "pair", "keyword_argument"}
_NAME = {"identifier", "variable_name", "simple_identifier", "name", "instance_variable", "constant", "shorthand_property_identifier"}
_STRING = {"string", "string_literal", "interpreted_string_literal", "raw_string_literal", "encapsed_string", "template_string", "interpolated_string_expression", "verbatim_string_literal"}
_NIL = {"null", "null_literal", "none", "nil", "undefined"}
_NUMBER = {"integer", "number", "decimal_integer_literal", "integer_literal", "int_literal", "number_literal"}
_BLOCKS = {"block", "statement_block", "compound_statement", "function_body", "body_statement", "block_body", "statements"}
_QUIET = {"comment", "line_comment", "block_comment", "decorator", "pass_statement", "simple_symbol", "break_statement", "continue_statement", "type_identifier", "import_statement", "predefined_type", "user_type", "type"}

_IS_NULL = frozenset(("isnull", "is_null", "isnil", "nil?", "isnone"))
_IS_EMPTY = frozenset(("isempty", "isblank", "isnullorempty", "isnullorblank", "isnullorwhitespace", "empty", "blank?", "empty?", "is_empty"))
_IS_FULL = frozenset(("hastext", "haslength", "isnotempty", "isnotblank", "nonnull", "isset", "present?", "any?", "boolean", "bool", "filled", "isnotnullorempty"))
_ON_NIL = frozenset(("nil?", "blank?", "present?", "isnullorempty", "isnullorblank", "isnullorwhitespace", "to_s", "to_i", "try", "presence", "inspect", "let", "also"))          # 없는 값에 대고 불러도 되는 것
_FORMAT = frozenset(("startswith", "starts_with", "start_with?", "endswith", "ends_with", "end_with?", "hasprefix", "hassuffix", "str_starts_with", "str_contains", "contains", "includes", "include?", "match", "matches", "match?", "test", "preg_match", "ismatch", "matchstring"))
_EQUAL_SAFE = frozenset(("isequal", "hash_equals", "compare_digest", "secure_compare", "timingsafeequal", "constanttimecompare", "fixed_length_secure_compare", "fixedtimeequals"))          # 서명 · 비밀값을 견주는 함수
_EQUAL = _EQUAL_SAFE | {"equals", "equalsignorecase", "eql?", "strcmp", "strcasecmp", "equal"}
_SAME_KIND = frozenset(("trim", "strip", "strval", "trimspace", "trimprefix", "trimsuffix", "trimleft", "trimright", "trimstart", "trimend", "lower", "tolowercase", "tolower", "touppercase", "toupper", "upcase", "downcase", "upper", "replace", "replaceall", "substring",
                        "substr", "slice", "removeprefix", "delete_prefix", "sub", "gsub", "str_replace", "tostring", "to_s", "string", "str", "firstordefault", "decodeuricomponent", "urldecode", "unquote", "atob", "b64decode", "base64_decode", "decode64", "decodestring",
                        "from", "json_decode", "concat", "ltrim", "rtrim", "valueof", "first", "presence", "value", "getvalue", "loads", "bearertoken"))
_UNPACK = frozenset(("atob", "b64decode", "urlsafe_b64decode", "base64_decode", "decode64", "urlsafe_decode64", "decodestring", "json_decode", "loads", "unserialize"))
_PLAIN_LOADS = frozenset(("json", "simplejson", "ujson", "orjson", "rapidjson", "pickle", "dill", "loudpickle", "yaml", "marshal", "jsonpickle", "msgpack", "bor2", "bor", "toml", "tomllib", "plistlib", "shelve"))          # 앞의 _ 와 c 는 떼고 견준다 (cPickle · _pickle)
_SIGNED = ("sig", "hmac", "digest", "hash", "secret", "password", "passwd")          # 이런 이름과 견주는 것은 보내는 쪽이 맞출 수 없다
_READ = frozenset(("get", "getheader", "getattribute", "getfirst", "header", "cookie", "getstring", "getcookie", "getparameter", "input", "query", "bearertoken", "get_signed_cookie", "gethttpheader", "session", "getcookievalue", "userdata", "getint32", "getint", "getint64", "getuint", "getuint64", "getbool",
                   "get_secure_cookie", "getheaderstring", "headervalue", "pull", "getheaders", "defaultquery", "formvalue", "postform", "getheaderline", "locals", "param",
                   "attribute", "sessionattribute", "headers", "headerparameter"))
_HAS = frozenset(("containskey", "trygetvalue", "has", "hasheader", "hascookie", "contains", "exists", "has_key", "key?", "has_key?", "include?", "has_userdata", "hassession", "filled"))
_NOBODY = frozenset(("getuserprincipal", "getremoteuser", "getserversession", "get_current_user", "get_jwt_identity", "authuser"))          # 로그인하지 않았으면 비어 있는 것을 돌려주는 호출
_NOBODY_OF = {"csharp": ("findfirst", "findfirstvalue", "getuserid"), "js": ("gettoken",)}                                    # 다른 언어에서는 흔한 이름이다 (자바의 stream().findFirst())
# 권한이 없으면 스스로 예외를 내는 라이브러리 함수: Jenkins.get().checkPermission(Jenkins.ADMINISTER) · Shiro 의 subject.checkRole("x") · MediaWiki 의 $this->checkUserRightsAny('x')
_REFUSES = {"java": ("checkpermission", "checkpermissions", "checkanypermission", "checkrole", "checkroles"), "php": ("checkuserrightsany", "requirelogin", "requirenameduser")}
_MAY = frozenset(("haspermission", "ispermitted", "isuserinrole"))          # 자바: 로그인하지 않았으면 거짓
_FLAG_NO = frozenset(("is_authenticated", "isauthenticated", "is_staff", "is_superuser", "is_admin", "isadmin", "is_active", "isloggedin", "is_logged_in", "logged_in", "loggedin"))
_ASK_NO = frozenset(("isauthenticated", "user_signed_in?", "logged_in?", "signed_in?", "member_signed_in?", "admin_signed_in?", "is_user_logged_in"))
_ANON_SAYS = {"is_authenticated": NO, "is_anonymous": YES, "has_perm": NO, "has_perms": NO, "has_module_perms": NO, "get_username": BLANK, "get_id": EMPTY}
_GONE = frozenset(("redirect_to", "render", "head", "halt", "request_http_basic_authentication", "request_http_token_authentication", "redirect_back", "redirect_back_or_to", "not_found", "send_data"))
_ANSWER = frozenset(("redirect", "sendredirect", "senderror", "json", "send", "sendstatus", "end", "render", "jsonp", "string", "html", "writeasync", "indentedjson", "abort", "writeheader", "nocontent"))
# 찾은 것을 요청한 쪽에 보여 주는 말
_SHOWS = frozenset(("json", "send", "jsonp", "end", "render", "write", "writeln", "println", "print", "printf", "echo", "html", "string", "indentedjson", "xml", "jsonify", "make_response", "response", "httpresponse", "jsonresponse", "render_template",
                    "render_template_string", "render_to_response", "templateresponse", "ok", "body", "view", "with", "respond", "respondwith", "respond_with", "json_encode", "addattribute", "addobject", "setattribute", "addflashattribute", "setdata", "success",
                    "print_r", "var_dump", "assign", "compact", "sendfile", "download", "content", "created", "accepted", "data", "set"))
_CARRY = frozenset(("req", "request", "res", "response", "ctx", "context", "c", "w", "r", "rw", "reply"))         # 요청과 응답을 받는 이름
_PLUMB = _CARRY - {"context"} | {"next", "err", "error", "e", "ex", "this", "self"}
_ANSWERS = frozenset(("res", "response", "reply", "resp", "w", "rw", "c", "ctx", "httpservletresponse"))
# 처리 함수에 붙은 표시를 묻는 말 (자바 리플렉션 · 스프링 · 코틀린)
_GET_MARK = frozenset(("getmetadata", "getorderedmetadata", "getmethodannotation", "getannotation", "getdeclaredannotation", "findannotation", "findmergedannotation", "getmergedannotation", "synthesizeannotation"))
_HAS_MARK = frozenset(("hasmethodannotation", "isannotationpresent", "hasannotation", "isannotated"))
# 정해진 목록에 대고 묻는 말: 하나라도 · 모두 · 하나도 · 맞는 것만 · 맞는 첫 것. 목록을 그대로 돌려주는 말
_SOME_OF = frozenset(("some", "any", "anymatch", "any?", "exists", "containsfunc", "indexfunc", "findindex", "some?", "array_any"))
_ALL_OF = frozenset(("every", "all", "allmatch", "all?", "array_all"))
_NONE_OF = frozenset(("nonematch", "none", "none?"))
_THOSE = frozenset(("filter", "where", "select", "array_filter", "findall"))
_FIRST_OF = frozenset(("find", "detect", "firstornull", "firstordefault", "first", "singleordefault"))
_SAME_ROW = frozenset(("stream", "parallelstream", "aslist", "of", "listof", "setof", "arrayof", "freeze", "frozenset", "set", "list", "tuple", "copyof", "unmodifiablelist", "unmodifiableset", "unmodifiablecollection", "immutablelistof", "asenumerable", "tohashset", "tolist", "toset", "toarray",
                       "to_set", "to_a", "asiterable", "assequence", "iterator", "collect", "compact", "distinct", "values", "from", "asarray", "newarraylist", "newhashset", "mutablelistof", "hashsetof", "sorted", "array_values", "array_merge", "aslistofstrings", "concat"))
# 보내는 쪽이 짐작할 수 있는 낱말 (역할 · 켜고 끄는 값)
_PLAIN = frozenset(("admin", "administrator", "root", "true", "y", "yes", "1", "internal", "system", "manager", "staff", "superuser", "user", "member", "gateway"))


_SPREAD = frozenset(("variadic_unpacking", "spread_element", "list_splat", "splat_argument"))
_KEPT = frozenset(("getstring", "getint", "getint64", "getuint", "getuint64", "getbool"))
# 주소를 보고 고르는 조건에 나오는 말
_SEATS = ("path", "uri", "url", "route", "controller", "action", "namespace", "module", "endpoint", "segment", "skip", "exclu", "ignore", "white", "permit", "public", "open", "allow", "static", "free", "->is(", "::is(")


def root_of(s: str) -> str:
    return "".join(s.split())


def text(n, src: bytes) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", errors="replace") if n is not None else ""


def who(key: str, head: bool = False) -> bool:
    """이 이름의 값이 '누구인지' 를 알려 주는가. head: 요청 헤더의 이름인가 (X-Key 는 열쇠지만 ?key= 는 무엇의 열쇠인지 모른다)"""
    low, ws = key.lower(), words_of(key)
    return not any(w in low for w in _NOT_WHO) and _NOT_WORD.isdisjoint(ws) and (any(w in low for w in _WHO) or not _WHO_WORD.isdisjoint(ws) or
                                                                                 head and (low == "key" or low.endswith(("-key", "_key")) or key.endswith("Key")) and _NOT_KEY.isdisjoint(ws))


def echoed(seg: str) -> bool:
    """요청에 실려 온 토큰을 세션에 둔 토큰과 견주는 것: CSRF 확인이지 로그인 확인이 아니다. checkToken($_REQUEST['user_token'], $_SESSION['session_token'])"""
    s = seg.lower()
    return "session" in s and "token" in s and any(w in s for w in ("$_request[", "$_post[", "$_get[", "request.form", "request.post", "req.body", "req.query", "getparameter(", "params[", "->input(", "->post("))


def outside(s: str) -> str:
    """괄호 안을 뺀 글: sessions.Default(c).Get("uid") → sessions.Default.Get"""
    out, d = [], 0
    for ch in s:
        d += ch == "("
        if d == 0:
            out.append(ch)
        d -= ch == ")" and d > 0
    return "".join(out)


def truth(v):
    """참 · 거짓 · 모름(None)"""
    return bool(v) if isinstance(v, (int, tuple, Lit, Route, Rx)) else False if v in _FALSE else True if v in _TRUE else None


def node(v) -> bool:
    return hasattr(v, "child_by_field_name")


class Pair(tuple):
    """Go 함수가 돌려준 여러 값의 (처음, 마지막): return user, nil"""


class Worn(tuple):
    """처리 함수에 붙은 표시에 적힌 것들: @Allow(Permission.ReadOrder, Permission.Owner) → (Lit, Lit)"""


class Shape(tuple):
    """열쇠를 적어 만든 묶음 {"error": "…"} · { ok: false } · ['ok' => false] 의 (열쇠, 값, 반드시 있는가) 들. 차례로만 적은 (None, "…") 은 열쇠가 0, 1 이다. 열쇠를 다 알지 못하면 "…" 이 들어 있다"""

    def has(self, key: str):
        got = [there for k, _, there in self if k == key]
        return (got[-1] or None) if got else None if self.loose() else False

    def at(self, key: str):
        got = [v for k, v, _ in self if k == key]
        return got[-1] if got else None if self.loose() else EMPTY

    def loose(self) -> bool:
        return any(k == "…" for k, _, _ in self)

    def put(self, key: str, v):
        return Shape((*(x for x in self if x[0] != key), (key, v if isinstance(v, (str, int, tuple)) else None, key != "…")))


def blend(vs: list, asked: bool = False):
    """여러 길에서 온 값을 하나로. 참과 거짓으로 갈렸고 그 사이에 누구인지를 물었으면 SOME, 모르면 None"""
    if all(v is vs[0] or isinstance(v, (str, int, tuple)) and v == vs[0] for v in vs):
        return vs[0]
    if all(isinstance(v, Shape) for v in vs):
        return Shape((k, None if k == "…" else blend([v.at(k) for v in vs], asked), k != "…" and all(v.has(k) for v in vs)) for k in dict.fromkeys(k for v in vs for k, _, _ in v))
    if all(solid(v) for v in vs):
        return FULL
    ks = {truth(v) for v in vs if v is not SOME}
    return SOME if asked and None not in ks and (SOME in vs or len(ks) == 2) else HALF if any(v in (EMPTY, SKIP, HALF) for v in vs if isinstance(v, str)) else None


_DENIES = ("401", "403", "unauth", "forbid", "denied", "deny", "login", "log_in", "signin", "sign_in", "redirect", "location", "error", "fail", "invalid")         # 거절하는 응답에 적히는 말


_TURNS = ("redirect", "abort", "denied", "deny", "forbid", "unauthor", "notlogged", "tologin", "showlogin", "loginform", "halt")         # 돌려보내는 일을 하는 이름


def _easy(s: str, y) -> bool:
    """보내는 쪽이 짐작할 수 있는 낱말인가: 'admin' · Role.ADMIN · ROLE_ADMIN"""
    last = s.strip("\"'` ").replace("::", ".").rsplit(".", 1)[-1]
    return (solid(y) or y is None and last.isupper()) and last.lower().removeprefix("role_") in _PLAIN


def of_ctx(name: str, root: str) -> bool:
    """문맥에 넣어 둔 '누구인지' 를 꺼내는 것인가: MemberFromContext · auth.FromContext · claimsFromCtx. 요청 번호나 거래(requestid.FromContext · txFromContext)는 아니다"""
    tail = next((t for t in ("fromcontext", "fromctx") if name.lower().endswith(t)), "")
    of = name[:len(name) - len(tail)] or root.rsplit(".", 1)[-1]
    return bool(tail) and (who(of) or "claim" in of.lower())


def _is_me(name: str, root: str) -> bool:
    """요청한 사람을 찾아 주는 부르기인가: authenticatedUsers.from(req) · getCurrentUser(req) · sessionUser.get(req). UserLoginForm(…) · updateCurrentUser(…) 는 아니다"""
    done = words_of(name)                                    # authenticatedUsers.put(token, user) 는 적어 두는 것이다
    for s in (name, root.split("(")[0].replace("->", ".").rsplit(".", 1)[-1]):
        ws, low = words_of(s) | done, s.lower().rstrip("s!?")
        for w in ("id", "name", "info", "_"):
            low = low.removesuffix(w)
        if low.endswith(("user", "member", "account", "principal", "customer")) and ws & {"authenticated", "current", "logged", "login", "session", "signed"} and not ws & {"set", "save", "add", "put", "create", "delete", "remove", "update", "clear", "count", "new", "register"}:
            return True
    return False


def solid(v) -> bool:
    """비어 있지 않은 것이 확실한가"""
    return isinstance(v, (Lit, Route, Rx)) or v in _TRUE


class Marks:
    """처리 함수(method)와 그 클래스(cls)에 붙은 표시. hidden 은 실행할 때 보이지 않는 것(@Retention(RUNTIME) 이 없다), asked 는 돌리는 동안 물어본 것"""

    def __init__(self, method, cls, hidden=(), meta=None):
        self.method, self.cls, self.hidden, self.asked = frozenset(method), frozenset(cls), frozenset(hidden), set()
        self.meta = meta                                     # NestJS: {SetMetadata 의 열쇠: {METHOD: 값, BEAN: 값}}

    def worn(self, key: str, rest: str):
        """this.reflector.getAllAndOverride(ROLES, [context.getHandler(), context.getClass()]) 이 돌려주는 값"""
        self.asked.add((key, EITHER if "getHandler" in rest and "getClass" in rest else BEAN if "getClass" in rest else METHOD))
        got = self.meta.get(key) or {}
        return next((got[w] for w, say in ((METHOD, "getHandler"), (BEAN, "getClass")) if say in rest and w in got), EMPTY)

    def on(self, name: str, at):
        """이 표시가 붙어 있는가. 메서드와 클래스 가운데 어디를 보는지 모르고 답이 갈리면 None"""
        self.asked.add((name, at))
        m, c = name in self.method and name not in self.hidden, name in self.cls and name not in self.hidden
        return m if at is METHOD else c if at is BEAN else m or c if at is EITHER else m if m == c else None


def builds(fnode, src: bytes) -> bool:
    """검사 함수를 만들어 돌려주는 함수인가: def role(*names): … def wrapper(…): … return wrapper · (opts) => { … return (req, res, next) => … }"""
    b = fnode.child_by_field_name("body")
    if b is None or b.type not in _BLOCKS:
        return False
    own = {text(x.child_by_field_name("name"), src) for c in b.named_children if (x := c.child_by_field_name("definition") or c).type in _DEFINE and x.child_by_field_name("name") is not None}
    last = next((c for c in reversed(b.named_children) if c.type in _RETURN), None)
    v = last.named_children[0] if last is not None and last.named_children else None
    return v is not None and (v.type in _LAMBDA or v.type in _DEFINE or v.type in _NAME and text(v, src) in own)


class Run:
    """함수 하나를 돌린다. mode 는 무엇을 하면 넘어가는가: chain 다음을 부른다 · yesno 참을 돌려준다 · fall 멈추지 않는다 · resp 아무것도 돌려주지 않는다 · help(도우미) 부른 곳으로 돌아간다.
    sure 는 '없는 값으로 찾으면 아무것도 나오지 않는다' 고 보는가 (막는다고 말할 때만 쓴다)"""

    def __init__(self, box, fn: dict, src: bytes, fam: str, mode: str, world: str = "none", sure: bool = False, depth: int = 0):
        self.box, self.fn, self.src, self.fam, self.mode, self.world, self.sure, self.depth = box, fn, src, fam, mode, world, sure, depth
        self.env, self.given, self.alias, self.backs = {}, set(), {}, []          # 이름 → 값 · 받은 것 · 같은 것을 가리키는 이름 → 본래 자리 · 돌려준 값들
        self.steps, self.seen, self.out, self.wrote = 0, 0, 0, set()         # seen: '누구인지' 를 나타내는 값을 읽은 횟수 · wrote: 값을 적은 이름들
        self.after = self.deref = False                      # 거절하는 응답을 보내 놓고도 넘긴 적이 있다 · 찾지 못했으면 예외가 나는 자리(찾은 것.id)가 있다
        self.marks = None                                    # 어느 처리 함수로 가는 요청인지 알 때 거기 붙은 표시 (Marks)
        self.loose = self.reply = False                      # 돌려준 함수도 멈추지 않으면 넘어간다(gin) · 응답을 보내면 거기서 끝난다(fastify)
        self.method, self.limit, self.asked, self.lost = "", 6000, 0, 0          # 요청 방식(GET·POST)을 알 때 · 걸음 수의 끝 · '누구인지' 를 물은 횟수 · 그 값으로 찾은 횟수
        self.free = False                                    # 거절당하지 않고 끝까지 간 길이 있다
        self.fine = 0                                        # '누구인지' 를 물어 얻은 이름을 읽었는데 있는 것이 확실했던 횟수
        self.sown = 0                                        # 보내는 쪽이 골라 쓴 값(MADE)을 읽은 횟수
        self.miss = 0                                        # '누구인지' 를 물어 '없다 · 틀렸다' 는 답을 마지막으로 받은 때 (asked 로 센다)
        # 일을 하는 처리 함수(page)를 돌릴 때만: 한 일들 {(파일, 자리): (무게, 줄, 이름)} · 일을 했다 · 스스로 거절했다(없는 값을 써서 난 오류가 아니다)
        self.page, self.did, self.leak, self.hard, self.event = mode == "page", {}, False, False, False
        self.unsure = self.vague = False                     # 끝까지 돌리지 못했다 · '누구인지' 로 갈렸는데 어느 쪽인지 모르는 곳이 있다
        self.peeks, self.rows = set(), set()                 # 찾기만 한 자리들 (처음, 끝) · 거기서 찾은 것을 담은 이름들. 보여 주기 전까지는 내준 것이 없다
        self.where = self.late = None                        # 거절한 자리 (줄, 글, 스스로인가, 파일) · 거절하는 응답을 보내고도 이어서 한 일 (줄, 이름, 파일)
        self.was = 0                                         # 지금 부르기를 읽기 전까지 '누구인지' 를 물은 횟수
        self.maybe, self.slack = 0, False                    # 누구인지와 상관없는 조건을 몰라 한쪽만 도는 중인 겹 · 거절한 자리가 그 안에 있었다
        self.cloak, self.veils, self.veil = "", [], ""       # 어떤 요청만 확인하는데 무엇을 보고 고르는지 읽지 못했다 → 그 조건 · 그런 조건 아래를 도는 중인 겹 · 방금 만난 그런 조건
        self.turns = []                                      # '누구인지' 로 갈린 자리들 (파일, 처음, 끝, 줄, 글)
        self.part = self.last = None                         # 다른 조건과 함께여서 어떤 때만 거절하는 자리 · 마지막으로 끝난 자리
        self.files, self.told = set(), set()                 # 읽어 들인 파일 (PHP include) · '누구인지' 를 물어 얻은 값을 담은 이름
        self.django, self.laravel = b"django" in src or b"rest_framework" in src, b"Illuminate" in src or b"namespace App" in src
        self.ci = fam == "php" and any(w in src for w in (b"get_instance(", b"extends CI_Controller", b"extends MY_Controller", b"'BASEPATH'"))          # CodeIgniter 3 의 redirect() 는 exit 까지 한다
        # 지금 보는 기능의 주소 (address.Here) · 주소를 견준 횟수 · 마지막으로 맞은 글 · 그 글이 맞아서 들어온 가지 · 그 가지에서 넘겼다 · 정해진 목록을 도는 중인 겹
        self.here, self.ats, self.hit, self.inside, self.let, self.turning = None, 0, "", "", "", 0
        self.told_at = []                                    # 주소와 견준 글들
        self.done = False                                    # 끝까지 돌려 보았다 (passes._ran)
        self.building = False                                # 검사 함수를 만들어 돌려주는 바깥 함수를 도는 중: 여기서 내는 예외는 설정이 틀렸다는 것이지 요청을 막는 것이 아니다
        self.edge = False                                    # Next.js 의 middleware.ts · SvelteKit 의 handle: 무엇을 돌려주는지 보아야 막는지 안다
        self.sock = self.shut = self.kept = False            # 웹소켓 연결을 맺는 함수 · 연결을 끊거나 받지 않는 길이 있다 · 연결을 그대로 두고 끝나는 길이 있다

    def t(self, n) -> str:
        return text(n, self.src)

    # ------------------------------------------------------------------ 함수 하나
    def _broken(self, *_) -> int:
        """이 함수는 읽지 못했다: 어떻게 되는지 모른다"""
        self.leak = self.unsure = True
        return GO | STOP | THROW | (FALL if self.mode == "help" else 0)

    @guarded(_broken)
    def body(self, fnode, vals=()) -> int:
        """함수 마디의 본문을 끝까지. GO·STOP·THROW 의 모음 (도우미면 FALL 도)"""
        turning, self.turning = self.turning, 0
        r = self._body(fnode, vals)
        self.turning = turning
        return r & ~BACK | FALL if r & BACK else r

    def _body(self, fnode, vals) -> int:
        ps = self._params(fnode)
        if vals and ps and ps[0] in ("self", "cls"):
            ps = ps[1:]
        for i, p in enumerate(ps):
            self.given.add(p)
            self.env.pop(p, None)
            self.alias.pop(p, None)
            if i < len(vals) and isinstance(vals[i], (str, int, tuple)):
                self.env[p] = vals[i]
        if fnode.type in ("program", "module", "source_file"):          # 파일을 바로 부르는 PHP: 맨 바깥의 문장들
            v, r = self.seq(fnode.named_children)
            return r & ~FALL | (self._end() if r & FALL else 0)
        b = fnode.child_by_field_name("body") or next((c for c in reversed(fnode.named_children) if c.type in _BLOCKS), None)
        if b is None:                                        # Kotlin 의 { … } 는 문장이 바로 적힌다
            v, r = self.seq([c for c in fnode.named_children if "parameter" not in c.type] if fnode.type in _LAMBDA else [])
            return r & ~FALL | (self._ret(v) if r & FALL else 0)
        if b.type == "arrow_expression_clause" or b.type not in _BLOCKS or b.type == "function_body" and b.children and b.children[0].type == "=":        # (req, res, next) => next()
            v, r = self.ev(b)
            return r & ~FALL | (self._ret(v, b) if r & FALL else 0)
        v, r = self.ev(b)
        return r & ~FALL | ((self._ret(v) if self.fam == "ruby" and self.mode in ("help", "yesno") else self._end()) if r & FALL else 0)

    def _params(self, fnode) -> list:
        ps = fnode.child_by_field_name("parameters") or fnode.child_by_field_name("parameter") or next((c for c in fnode.named_children if "parameter" in c.type), None)
        if ps is None:
            return []
        out = []

        def walk(n):
            if n.type in _NAME or n.type in ("shorthand_property_identifier_pattern", "implicit_parameter"):
                out.append(self.t(n).lstrip("$@"))
                return
            for i, c in enumerate(n.children):
                if c.is_named and n.field_name_for_child(i) not in ("type", "value", "default", "default_value", "attributes", "right", "key") and not c.type.endswith(("_type", "modifiers", "annotation")):
                    walk(c)
        walk(ps)
        return out

    def _go(self) -> int:
        self.after |= self.env.get("§") is YES
        self.let = self.let or self.inside
        return GO

    def _end(self) -> int:
        """본문 끝까지 왔다"""
        if self.mode == "help":
            self.backs.append(EMPTY)
            return BACK
        if self.mode == "page":
            self._stay()
            self.free |= self.env.get("§거절") is not YES or self.env.get("§") is not YES
            return GO
        return self._go() if self.mode in ("fall", "resp") else STOP

    def _hang(self) -> None:
        self.shut, self.env["§끊음"] = True, YES

    def _stay(self) -> None:
        self.kept |= self.sock and self.env.get("§끊음") is not YES

    def _quit(self, n, r: int, hard: bool = True, at: int | None = None) -> int:
        """이 자리에서 끝난다. at 은 이 식을 돌리기 전까지 '누구인지' 를 물은 횟수"""
        if self.page and not r & FALL and n is not None:
            s = " ".join(self.t(n).split())[:100]
            if not (s.strip("; ") == "return" and self.last and self.env.get("§") is YES):          # http.Error(…); return — 거절한 자리는 응답을 보낸 줄이다
                self.last = (n.start_point[0] + 1, s, hard, self.fn["file"])
        if self.page and not r & FALL and (self.env.get("§물음") is YES or at is not None and self._refused(at)):
            self._mark(n, hard)
        elif self.page and not r & FALL and (r & STOP or r & GO and self.mode == "page"):              # 일을 마치고 exit 하는 PHP 도 끝까지 간 것이다
            self.free = True
        return r

    def _refused(self, at: int) -> bool:
        """그 뒤로 '누구인지' 를 물어 갈렸는가. 지어낸 토큰을 보낸 요청은 '없다 · 틀렸다' 는 답을 받았을 때만 거절하는 쪽이다"""
        return self.asked > at and (self.world != "fake" or self.miss > at)

    def _is(self, known: bool, v):
        """누구인지 담은 이름을 읽었다"""
        self.asked += known
        if known and isinstance(v, str):
            self.fine += v is FULL
            if v in _MISSING:
                self.miss = self.asked
        return v

    def _written(self, n) -> set:
        """이 덩어리 안에서 값을 담는 이름들"""
        out, stack, left = set(), [n], 600
        while stack and left:
            c, left = stack.pop(), left - 1
            if c.type in _ASSIGN and (to := c.child_by_field_name("left") or c.child_by_field_name("name")) is not None and to.type in (*_NAME, *_MEMBER):
                out.add(self._path(to))
            elif c.type not in _DEFINE:
                stack.extend(c.named_children)
        return out

    def _ends(self, n) -> bool:
        """이 덩어리가 어느 길로 가도 함수를 끝내는가 (돌려 보지 않고 맨 끝 줄만 본다)"""
        if n is None:
            return False
        if n.type in _THROWS or n.type in _RETURN or n.type == "jump_expression" and self.t(n).startswith(("return", "throw")):
            return True
        if n.type in _IF:
            alts = [c for i, c in enumerate(n.children) if n.field_name_for_child(i) == "alternative"]
            return bool(alts) and alts[-1].type not in ("elif_clause", "elsif") and all(self._ends(c) for c in (n.child_by_field_name("consequence") or n.child_by_field_name("body"), *alts))
        if n.type == "elif_clause":
            return self._ends(n.child_by_field_name("consequence"))
        kids = [c for c in n.named_children if c.type not in _QUIET]
        return n.type.endswith(("block", "else_clause", "compound_statement", "body_statement", "structure_body", "statements", "then")) and bool(kids) and self._ends(kids[-1])

    def _judged(self, v, at: int, yes, no, flip: bool = False, bodies: tuple = (None, None)):
        """갈림길. '누구인지' 로 갈렸으면 그 안에 있는 동안만 표시해 둔다 — 다시 만난 뒤는 누구나 가는 길이다. 가지 않은 쪽이 거기서 끝나 버리면 뒤에 남은 것도 이 요청만 가는 길이다"""
        if self.asked <= at or not self.page:
            return self._fork(v, yes, no, flip)
        if truth(v) is None:
            self.vague |= v is not PICK

            def side(way):                                   # 일하지 않고 끝나는 쪽이 거절하는 쪽이다
                n = sum(w == 2 for w, _, _ in self.did.values())
                w, r = way()
                if not r & FALL and self.last and n == sum(w == 2 for w, _, _ in self.did.values()):
                    self.part = self.part or self.last
                return w, r
            return self._fork(v, lambda: side(yes), lambda: side(no), flip, False) if v is SOME and self._refused(at) else self._fork(v, yes, no, flip, False)
        was, sent, other = self.env.get("§물음", NO), self.env.get("§"), bodies[bool(truth(v)) != flip]
        if self._refused(at):
            self.env["§물음"] = YES
            if other is not None:                            # if (session.uid) { ok = true; } — 건너뛴 쪽에서 담았을 이름도 누구인지를 알려 준다
                self.told = self.told | self._written(other)
        w, r = self._fork(v, yes, no, flip)
        if r & FALL and not self._ends(other):
            self.env["§물음"] = was
            if sent is not YES and self.env.get("§") is YES and self.env.get("§거절") is YES:         # 거절하는 응답을 보내 놓고 끝내지 않은 채 갈림길을 벗어났다
                self.env["§지남"] = YES
        return w, r

    def _names(self, n) -> set:
        """이 안에 적힌 이름들 (따옴표 안의 글은 빼고, 글에 끼워 넣은 것은 넣는다)"""
        out, stack, left = set(), [n], 400
        while stack and left:
            c, left = stack.pop(), left - 1
            if c.type in _NAME or c.type == "shorthand_property_identifier_pattern":
                out.add(self.t(c).lstrip("$@"))
            else:
                stack.extend(c.named_children)
        return out - _PLUMB

    def _has(self, n) -> bool:
        """앞에서 찾은 것이 이 안에 적혀 있는가"""
        return bool(self.peeks) and (any(n.start_byte <= a and b <= n.end_byte for a, b in self.peeks) or not self.rows.isdisjoint(self._names(n)))

    def _keep(self, n) -> None:
        """찾은 것을 담는 이름을 적어 둔다: const { rows } = await db.query(…)"""
        self.peeks.add((n.start_byte, n.end_byte))
        p = n.parent
        while p is not None and p.type not in _ASSIGN and "statement" not in p.type and p.type not in _LAMBDA and p.type not in _DEFINE:
            p = p.parent
        if p is not None and p.type in _ASSIGN and (to := p.child_by_field_name("left") or p.child_by_field_name("name")) is not None:
            self.rows |= self._names(to)

    def _carry(self, n) -> None:
        """찾은 것을 다른 이름에 옮겨 담았는가. 응답의 본문에 담으면 보여 준 것이다"""
        to, val = n.child_by_field_name("left") or n.child_by_field_name("name"), n.child_by_field_name("right") or n.child_by_field_name("value")
        if to is not None and val is not None and self._has(val):
            at = self._path(to).lower()
            self.rows |= {self.t(to).lstrip("$@").replace("->", ".").replace("[", ".").replace("?", ".").split(".")[0]} - _PLUMB if to.type in _MEMBER or to.type in _INDEX else self._names(to)
            if at.rsplit(".", 1)[-1] == "body" and at.split(".")[0] in _CARRY | {"this", "resp"}:
                self._work(n, "body", 0)

    def _work(self, n, name: str, w: int, fed: bool = False, looks: bool = False) -> None:
        """부른 것을 적어 둔다. w: 0 응답·기록·글자 다루기, 1 모른다, 2 일. fed: '누구인지' 를 넘겼다 (그 사람을 찾는 일이다) · looks: 찾기만 한다"""
        if not self.page:
            return
        if fed and not self.box.writes(name):
            w = 0
        shows = w == 0 and name.lower() in _SHOWS and self._has(n)
        if shows:
            w = 2
        self.did[(self.fn["file"], n.start_byte, n.end_byte)] = (w, n.start_point[0] + 1, name)
        if w == 2 and looks:
            self._keep(n)
        elif w == 2:
            self.leak = True
            if self.late is None and self.env.get("§지남") is YES and (not shows or self.fam == "php"):          # 이미 거절하는 응답을 보냈다: 찾은 것은 나가지 않지만, PHP 는 이어서 적은 것도 함께 나간다
                self.late = (n.start_point[0] + 1, name, self.fn["file"])

    def _ret(self, v, n=None) -> int:
        if self.mode == "help":
            self.backs.append(self._still(v))
            return BACK
        if self.sock and v is NO:                            # 연결을 받지 않겠다고 답한다: Flask-SocketIO 의 connect · 스프링의 beforeHandshake · verifyClient
            self._hang()
        if v is HAND:
            return self._go()
        if node(v):                                          # return wrapper · return (req, res, next) => …
            return self._closure(v)
        if self.mode == "page":
            self._stay()
            if n is not None and self._has(n):               # return order
                self.did[(self.fn["file"], n.start_byte, n.end_byte)] = (2, n.start_point[0] + 1, "return")
                self.leak = True
            return self._quit(n, GO)
        if self.mode == "yesno":
            k = truth(v)
            return self._go() if k or v is PICK else GO | STOP if k is None and not (self.sure and v is LOST) else STOP
        if self.edge and self.mode == "resp":
            return self._go() if v in (EMPTY, SKIP) else STOP if v is REPLY else GO | STOP
        if self.mode == "resp":                              # 응답을 돌려주면 거기서 끝난다
            return self._go() if v in (EMPTY, SKIP) else GO | STOP if v is None and n is not None and n.type in _CALL and self.box.callee(self.fn, n) else STOP
        if self.mode == "chain" and v is None and n is not None and not any(p.lower() in _HANDS or p.lower() in _CARRY for p in self.given):       # 미들웨어를 만들어 주는 함수: () => expressJwt({ … })
            while n.type in ("parenthesized_expression", "as_expression", "await_expression") and n.named_children:
                n = n.named_children[0]
            if n.type in _CALL and not self.box.callee(self.fn, n):
                return self.box.made(self, n)
        if self.event and self.mode == "fall" and n is not None and (v is NO or any(w in self.t(n).lower() for w in ("response", "redirect"))):
            return STOP                                      # Phalcon 의 return false · Laminas 의 return $response
        return self._go() if self.mode == "fall" else STOP

    def _mark(self, n, hard: bool) -> None:
        """거절한 자리"""
        self.hard |= hard
        self.cloak = self.cloak or (self.veils[-1] if self.veils else "")
        if n is not None and (self.where is None or hard and not self.where[2]):
            self.slack = self.maybe > 0
            self.where = (n.start_point[0] + 1, " ".join(self.t(n).split())[:100], hard, self.fn["file"])

    def _closure(self, fnode) -> int:
        keep, building, self.building = self.mode, self.building, False
        if self.mode in ("fall", "resp") and not self.loose:
            self.mode = "chain"
        r = self.body(fnode)
        self.mode, self.building = keep, building
        return r

    # ------------------------------------------------------------------ 문장과 식 → (값, 끝나는 길)
    def ev(self, n):
        self.steps += 1
        if n is None or self.steps > self.limit:
            self.leak = self.unsure = self.leak or n is not None
            return None, FALL if n is None else FALL | STOP | THROW
        t = n.type
        if t in _NAME or t in _CALL or t in _MEMBER or t in _INDEX:
            v, r = self._name(n) if t in _NAME else self._call(n) if t in _CALL else self._member(n) if t in _MEMBER else self._index(n)
            self.seen += v in (EMPTY, BLANK, SKIP, LOST, FAKE, PIECES, ANON) if isinstance(v, str) else 0
            self.sown += v is MADE
            return v, r
        if t in _NIL:
            return EMPTY, FALL
        if t in ("true", "false", "boolean", "boolean_literal"):
            return (YES if self.t(n).lower() == "true" else NO), FALL
        if t in _NUMBER:
            s = self.t(n)
            return (int(s) if s.isdigit() else None), FALL
        if t in _STRING:
            return self._text(n)
        if self.turning and t in ("break_statement", "continue_statement", "break", "next"):
            return None, LEAVE if t[0] == "b" else AGAIN
        if t in _QUIET:
            return None, FALL
        if t == "regex":                                     # /^\/login/i
            flags = n.child_by_field_name("flags")
            return Rx(("(?i)" if "i" in self.t(flags) else "") + self.t(n).strip()[1:].rpartition("/")[0]), FALL
        if t in _THROWS and self.building:
            return None, 0
        if t in _THROWS:
            _, r = self.seq(n.named_children)
            return None, self._quit(n, r & ~FALL | THROW)
        if t == "exit_statement":
            return None, self._quit(n, STOP)
        if t.startswith(("include_", "require_")) and self.fam == "php":
            return None, self._include(n)
        if t in _RETURN:
            return self._return(n)
        if t in ("yield", "yield_expression"):               # around_action · 의존성의 yield · Rack
            return None, self._go() if self.mode != "help" else FALL
        if t in _IF:
            return self._if(n)
        if t in _TRY or t == "body_statement" and any(c.type in _CATCH for c in n.named_children):
            return self._try(n)
        if t in _LOOP and self.here is not None and (got := self._turns(n)) is not None:
            return got
        if t in _LOOP:
            src = n.child_by_field_name("right") or n.child_by_field_name("value") if t in ("for_statement", "for_in_statement", "enhanced_for_statement", "foreach_statement", "for_each_statement", "for") else None
            if src is not None and src.type in _CALL | _NAME:                                 # for f in find(token): 찾은 것이 없으면 돌지 않는다
                v, r = self.ev(src)
                if not r & FALL or v in (EMPTY, BLANK, SKIP, ()):
                    return None, r
            v, r = self._split(lambda: self.seq(n.named_children), lambda: (None, FALL))
            return None, r
        if t in _SWITCH:
            return self._switch(n)
        if t in _DEFINE:
            nm = n.child_by_field_name("name")
            if nm is not None:
                self.env[self.t(nm).lstrip("$")] = n
            return None, FALL
        if t in _LAMBDA or t == "block" and self.fam == "ruby":
            return n, FALL
        if t in _NEW:
            sown = self.sown
            v, r = self.seq([c for c in n.named_children if c.type not in _NAME])
            if isinstance(v, Route) or isinstance(v, tuple) and not isinstance(v, (Shape, Pair)):                      # new URL(req.url) · new Set(['/login'])
                return v, r
            if isinstance(v, Lit) and self.fam == "csharp" and "Regex" in self.t(n)[:20]:
                return Rx(v), r
            if self.edge and "Response(" in self.t(n)[:24]:  # new NextResponse(null, { status: 401 })
                return REPLY, r
            return MADE if self.sown > sown else FULL, r     # new ObjectInputStream(new ByteArrayInputStream(풀어낸 것))
        if t in ("string_array", "symbol_array"):            # 루비 %w[/login /docs] · %i[show index]
            return tuple(Lit(self.t(c)) if "#{" not in self.t(c) else None for c in n.named_children), FALL
        if t in _ROWS or t == "array_creation_expression" and self.fam in ("java", "csharp"):              # { "/login", "/docs" }
            vs, out = [], 0
            for c in n.named_children if t in _ROWS else [c for c in n.named_children if c.type in _ROWS]:
                v, r = self.ev(c)
                out |= r & ~FALL
                vs += v if isinstance(v, tuple) and c.type in _ROWS else [v]
                if not r & FALL:
                    return FULL, out
            return (tuple(vs) if vs and all(isinstance(v, (Lit, Rx)) for v in vs) else FULL), out | FALL
        if t in _ASSIGN:
            got = self._assign(n)
            if self.peeks:
                self._carry(n)
            return got
        if t in ("echo_statement", "print_intrinsic_expression") and self.peeks:
            self._work(n, "echo", 0)
        if t in _BINARY:
            return self._binary(n)
        if t in _NOT:
            return self._not(n)
        if t == "type_assertion_expression":                 # Go: x.(string) — 비어 있으면 panic
            v, r = self.ev(n.child_by_field_name("operand"))
            return (None, r & ~FALL | THROW) if v in (EMPTY, SKIP) else (v, r | (THROW if v in (None, LOST, HALF) else 0))
        if t in ("array", "list", "dictionary", "object", "hash", "tuple", "array_creation_expression", "composite_literal", "anonymous_object_creation_expression"):
            if (got := self._shape(n)) is not None:
                return got
            if t == "composite_literal":                     # Go: []string{"/login", "/docs"}
                v, r = self.seq([c for c in n.named_children if c.type == "literal_value"])
                return v if isinstance(v, tuple) else FULL, r
            out, vs = 0, []
            for c in n.named_children:
                v, r = self.ev(c)
                out |= r & ~FALL
                vs.append(v)
                if not r & FALL:
                    return FULL, out
            if all(isinstance(v, (Lit, Rx)) for v in vs) and (vs or self.fam == "php") or len(vs) not in range(2, 6) and vs and all(isinstance(v, (Lit, Rx, Shape)) for v in vs):            # array('admin', 'staff') · [{ path: '/login' }]
                return tuple(vs), out | FALL
            return self._row(vs) if t in ("array", "tuple", "array_creation_expression") and 1 < len(vs) < 6 else FULL, out | FALL
        if t == "assert_statement":                          # assert session.get("uid")
            v, r = self.ev(n.named_children[0] if n.named_children else None)
            k = truth(v)
            return None, r & ~FALL | (0 if not r & FALL else THROW if k is False else FALL if k or v is PICK else FALL | THROW)
        kids = [c for c in n.named_children if c.type not in _QUIET]
        if t in _THIN and kids:
            return self.ev(kids[0]) if t in ("as_expression", "satisfies_expression") else self.ev(kids[-1]) if len(kids) == 1 or t == "cast_expression" else self.seq(kids)
        return self.seq(kids)

    def _shape(self, n):
        """열쇠와 값을 적은 묶음 → (Shape, 끝나는 길). 아니면 None"""
        body = next((c for c in n.named_children if c.type == "literal_value"), n) if n.type == "composite_literal" else n
        items, got, out = [c for c in body.named_children if c.type not in _QUIET], [], 0
        if not any(c.type in ("pair", "shorthand_property_identifier") or c.type in ("array_element_initializer", "keyed_element") and c.named_child_count == 2 for c in items):
            return None
        for c in items:
            key, val = "…", c                                # 펼쳐 넣은 것 · 메서드 · 열쇠를 적지 않은 것
            if c.type == "shorthand_property_identifier":
                key = self.t(c)
            elif c.type in ("pair", "array_element_initializer", "keyed_element") and c.named_child_count == 2:
                k, val = c.named_children
                key = self.t(k).strip("\"'`: ") if k.type in _STRING or k.type in ("property_identifier", "hash_key_symbol", "simple_symbol", "literal_element", "integer", "number") else "…"
            v, r = self.ev(val)
            out |= r & ~FALL
            if not r & FALL:
                return FULL, out
            v = self._still(v)
            got.append((key, v if key != "…" and isinstance(v, (str, int, tuple)) else None, key != "…"))
        return Shape(got), out | FALL

    def _row(self, vs: list):
        """차례로 적은 여러 값: return None, "로그인이 필요합니다" · return [null, error]"""
        return Shape((str(i), v if isinstance(v, (str, int, tuple)) else None, True) for i, v in enumerate(map(self._still, vs)))

    def _pick(self, v, key: str, at: int):
        """묶음에서 꺼낸 것. 누구인지를 물어 얻은 묶음이면 꺼낸 것도 그 답이다"""
        return self._is(self.asked > at, v.at(key))

    def seq(self, nodes):
        out, v = 0, None
        for n in nodes:
            v, r = self.ev(n)
            out |= r & ~FALL
            if not r & FALL:
                return None, out
        return v, out | FALL

    def _return(self, n):
        kids = [c for c in n.named_children if c.type not in _QUIET and c.type not in ("return", "label")]
        if not kids:
            return None, self._ret(EMPTY, n) if self.mode in ("help", "yesno", "page") else self._end()
        if self.fam == "go" and kids[0].type == "expression_list" and kids[0].named_child_count > 1:
            got = [self.ev(c) for c in kids[0].named_children]
            r = got[0][1]
            for _, x in got[1:]:
                r = r & ~FALL | x if r & FALL else r
            v = Pair((self._still(got[0][0]), self._still(got[-1][0]))) if self.mode == "help" else got[-1][0]
        elif self.fam == "python" and self.mode == "help" and kids[0].type == "expression_list" and 1 < kids[0].named_child_count < 6:       # return False, "로그인이 필요합니다"
            r, vs = FALL, []
            for c in kids[0].named_children:
                v, x = self.ev(c) if r & FALL else (None, 0)
                r = r & ~FALL | x if r & FALL else r
                vs.append(v)
            v = self._row(vs)
        else:
            v, r = self.ev(kids[-1])
        return None, r & ~FALL | (self._ret(v, kids[-1]) if r & FALL else 0)

    # ------------------------------------------------------------------ 갈림길
    def _split(self, *ways, pick: bool = False):
        """어느 쪽으로 갈지 모른다: 양쪽을 다 돌리고, 달라진 값은 모르는 것으로 둔다. pick 이면 보내는 쪽이 고르므로 막히는 쪽은 버린다"""
        base, got, at = (dict(self.env), dict(self.alias)), [], self.asked
        for w in ways:
            self.env, self.alias = dict(base[0]), dict(base[1])
            v, r = w()
            got.append((v, r, self.env, self.alias))
        if pick and any(r & (GO | _ON) for _, r, _, _ in got):
            got = [x for x in got if x[1] & (GO | _ON)]
        out = 0
        for _, r, _, _ in got:
            out |= r
        live = [x for x in got if x[1] & _ON] or got[:1]
        self._meet(live, at)
        return blend([x[0] for x in live], self.asked > at), out

    def _meet(self, live: list, at: int) -> None:
        """갈라졌던 길들이 다시 만난다: 길마다 다른 값은 모르는 것이다"""
        env = dict(live[0][2])
        for _, _, e, _ in live[1:]:
            for k in {**env, **e}:
                a, b = env.get(k), e.get(k)
                if k.startswith("_SESSION.") and BOX in (a, b) and (a or b) is BOX and (k not in env or k not in e):
                    env[k] = BOX
                elif not (a is b or isinstance(a, (str, int, tuple)) and a == b):
                    env[k] = blend([a, b], self.asked > at) if k[:1] != "§" and k in env and k in e else None
        self.env, self.alias = env, {k: v for k, v in live[0][3].items() if all(x[3].get(k) == v for x in live)}

    def _bind(self, name, x) -> None:
        """되풀이하는 이름에 이번 것을 담는다: for (const { path } of OPEN) · as $key => $value"""
        if name.type in ("object_pattern", "tuple_pattern", "pattern_list", "array_pattern") or name.named_child_count and name.type not in (*_NAME, "variable_declaration"):
            for c in name.named_children:
                nm = c.child_by_field_name("value") or c
                self.env[self.t(nm).lstrip("$")] = x.at(self.t(c.child_by_field_name("key") or c)) if isinstance(x, Shape) else None
        else:
            self.env[self.t(name).split(":")[0].strip().lstrip("$")] = x

    def _items(self, v) -> list | None:
        """목록에 든 것들. 목록이 아니면 None"""
        if isinstance(v, Shape):                             # 열쇠로 된 것을 돌면 열쇠가 나온다
            return [x for _, x, _ in v] if all(k.isdigit() for k, _, _ in v) else [Lit(k) if k != "…" else None for k, _, _ in v] if self.fam in ("python", "go") else None
        return list(v) if isinstance(v, tuple) and not isinstance(v, (Pair, A.Found)) and len(v) <= 80 else None

    def _over(self, n) -> tuple:
        """되풀이 → (담는 이름, 도는 목록, 본문, 차례를 세는 이름인가)"""
        f = n.child_by_field_name
        if n.type == "for_statement" and self.fam == "go":
            c = next((c for c in n.named_children if c.type == "range_clause"), None)
            left = c.child_by_field_name("left") if c is not None else None
            if left is None or left.named_child_count > 2:
                return None, None, None, False
            row = left.named_children
            return (row[1], c.child_by_field_name("right"), f("body"), False) if len(row) == 2 and self.t(row[1]) != "_" else (row[0], c.child_by_field_name("right"), f("body"), True)
        if n.type == "foreach_statement" and self.fam == "php":
            kids = [c for c in n.named_children if c.type not in _QUIET]
            return (kids[1].named_children[-1] if kids[1].type == "pair" else kids[1], kids[0], kids[-1], False) if len(kids) == 3 and kids[1].type in ("pair", "variable_name") else (None, None, None, False)
        if n.type == "for_statement" and self.fam == "java" and f("name") is None and f("condition") is None:                   # Kotlin
            kids = [c for c in n.named_children if c.type not in _QUIET]
            return (kids[0], kids[1], kids[2], False) if len(kids) == 3 and kids[0].type == "variable_declaration" else (None, None, None, False)
        if n.type in ("enhanced_for_statement", "for_in_statement", "foreach_statement", "for_statement", "for") and (f("right") or f("value")) is not None and f("body") is not None:
            return f("left") or f("name") or f("pattern"), f("right") or f("value"), f("body"), self.fam == "js" and any(self.t(c) == "in" for c in n.children if not c.is_named)
        cond = f("condition")
        said = "".join(self.t(cond).split()).strip("()") if cond is not None and self.fam == "java" else ""
        if said.endswith(".hasNext") and f("body") is not None:                               # for (Iterator<String> it = open.iterator(); it.hasNext();) { … it.next() … }
            it, head = said[:-8], f("init")
            row = next((c.child_by_field_name("value") for c in (head.named_children if head is not None else ()) if c.type == "variable_declarator"), None)
            over = row.child_by_field_name("object") if row is not None and self.t(row.child_by_field_name("name")) == "iterator" else it
            return it + ".next()", over, f("body"), False
        if n.type == "for_statement" and cond is not None and f("body") is not None:                  # for (int i = 0; i < OPEN.length; i++)
            s = "".join(self.t(cond).split()).replace("$", "").replace("->", ".")
            i, _, size = s.partition("<")
            for w in (".length()", ".length", ".size()", ".count()", ".count"):
                if i.isidentifier() and size.lower().endswith(w):
                    return i, size[:-len(w)], f("body"), True
            if i.isidentifier() and size.startswith(("count(", "sizeof(")) and size.endswith(")"):
                return i, size.partition("(")[2][:-1], f("body"), True
        return None, None, None, False

    def _turns(self, n):
        """정해진 목록을 도는 되풀이: 든 것을 하나씩 넣어 가며 돈다. 무엇을 도는지 모르면 None"""
        name, over, body, count = self._over(n)
        if name is None:
            return None
        if isinstance(over, str):
            v = self.env[over] if over in self.env else self.box.consts.value(self, over.split("."))
        elif over.type in (*_NAME, *_MEMBER, *_ROWS, "array", "list", "tuple", "array_creation_expression", "class_constant_access_expression", "call_expression", "method_invocation", "composite_literal"):
            v = self._quiet(over)
        else:
            return None
        items = self._items(v)
        if items is None or not items and not isinstance(v, tuple):
            return None
        at, out, left, alive, keep = self.asked, 0, [], True, self.turning
        self.turning = 1

        def one(x):
            if isinstance(name, str):
                self.env[name] = x
            else:
                self._bind(name, x)
            return self.ev(body)
        for i, x in enumerate(items):
            _, r = one(i if count else x) if x is not None else self._split(lambda x=x: one(x), lambda: (None, FALL))
            out |= r & ~_ON
            if r & LEAVE:
                left.append((None, FALL, dict(self.env), dict(self.alias)))
            if not r & (FALL | AGAIN):
                alive = False
                break
        self.turning = keep
        left += [(None, FALL, self.env, self.alias)] if alive else []
        if left:
            self._meet(left, at)
        return None, out | (FALL if left else 0)

    def _quiet(self, n):
        """물어본 흔적을 남기지 않고 값만 본다"""
        keep = self.asked, self.miss, self.seen, self.sown, self.fine, self.lost, dict(self.did), self.leak, self.unsure, self.vague, dict(self.env)
        v, r = self.ev(n)
        self.asked, self.miss, self.seen, self.sown, self.fine, self.lost, self.did, self.leak, self.unsure, self.vague, self.env = keep
        return v if r == FALL else None

    def _apply(self, f, x):
        """목록에 든 것 하나를 넣어 부른 함수의 값: OPEN.some((p) => req.path.startsWith(p))"""
        if f.type == "method_reference":                     # uri::startsWith
            kids = f.named_children
            v = self._quiet(kids[0]) if len(kids) == 2 else None
            got = A.call(self.t(kids[1]).lower(), self.t(kids[0]), v, [x], self.fam) if v is not None else None
            return self._at(*got) if got else None
        keep = self.mode, self.backs, dict(self.env), dict(self.alias), set(self.given), self.wrote
        self.mode, self.backs = "help", []
        while f.type not in _LAMBDA and f.type != "block" and f.named_child_count == 1:
            f = f.named_children[0]
        if self.fam == "java" and not self._params(f):       # Kotlin 의 it
            self.env["it"] = x
        r = self.body(f, (x,))
        v = blend(self.backs) if self.backs and r == FALL else None
        self.mode, self.backs, self.env, self.alias, self.given, self.wrote = keep
        return v

    def _which(self, low: str, items: list, got: list):
        """목록에 든 것마다 물은 답 → 하나라도 맞는가 · 모두 맞는가 · 맞는 것들. 묻는 말이 아니면 빈 튜플"""
        ks = [truth(v) for v in got]
        some = True if True in ks else None if None in ks else False
        if low in _SOME_OF:
            return (next(i for i, k in enumerate(ks) if k) if some else -1 if some is False else None) if low in ("findindex", "indexfunc") else YES if some else NO if some is False else None
        if low in _NONE_OF:
            return NO if some else YES if some is False else None
        if low in _ALL_OF:
            return NO if False in ks else None if None in ks else YES
        if low in _THOSE:
            return None if None in ks else tuple(x for x, k in zip(items, ks) if k)
        if low in _FIRST_OF:
            return FULL if some else EMPTY if some is False else None
        return ()

    def _at(self, got, said: str = "", told=()):
        """주소를 견준 답을 값으로 바꾸고, 맞았으면 무엇과 맞았는지 적어 둔다. told: 견준 글들"""
        self.ats += 1
        self.told_at += [y for x in A.flat([*told, said]) if (y := A.lead(x) if isinstance(x, Rx) else x) and y not in self.told_at]
        if got is True or isinstance(got, int) and not isinstance(got, bool) and got >= 0 and said:
            self.hit = str(said)
        return YES if got is True else NO if got is False else got

    def _fork(self, v, yes, no, flip: bool = False, other: bool = True):
        """other: 누구인지와 상관없는 조건이다"""
        k = truth(v)
        if k is None:
            self.maybe += other
            got = self._split(yes, no, pick=v is PICK)
            self.maybe -= other
            return got
        return yes() if k != flip else no()

    def _if(self, n):
        t, f = n.type, n.child_by_field_name
        cond, then, alts = f("condition"), f("consequence") or f("body"), [c for i, c in enumerate(n.children) if n.field_name_for_child(i) == "alternative"]
        if t == "conditional_expression" and self.fam == "python" and len(n.named_children) == 3:
            then, cond, alts = n.named_children[0], n.named_children[1], [n.named_children[2]]
        elif then is None and self.fam == "java":            # Kotlin: 필드 이름 없이 차례로 적힌다
            rest = [c for c in n.named_children if c != cond and c.type not in _QUIET]
            then, alts = rest[0] if rest else None, rest[1:]
        out = 0
        if f("initializer") is not None:                     # if v, err := f(); err != nil
            _, out = self.ev(f("initializer"))
            if not out & FALL:
                return None, out
        at, ats, self.veil = self.asked, self.ats, ""
        v, r = self.ev(cond)
        veil = self.veil or self._veiled(cond, v, at)
        out |= r & ~FALL
        if not r & FALL:
            return None, out & ~FALL
        if self.page and truth(v) is not None and self._refused(at) and len(self.turns) < 20:
            self.turns.append((self.fn["file"], n.start_byte, n.end_byte, n.start_point[0] + 1, " ".join(self.t(cond).split())[:100].removeprefix("(").removesuffix(")")))
        same = lambda: (v, FALL)                             # noqa: E731 — PHP 의 a ?: b
        yes = same if then is None and t == "conditional_expression" else lambda: self.ev(then)
        if self.ats > ats and self.hit and truth(v) is not None and truth(v) != ("unless" in t):                     # if (OPEN.includes(req.path)) return next()
            yes = lambda go=yes: self._within(go)            # noqa: E731
        no = lambda: self._else(alts)                        # noqa: E731
        if veil and truth(v) is None:
            yes, no = (lambda go=yes: self._under(go, veil)), (lambda go=no: self._under(go, veil))
        w, r = self._judged(v, at, yes, no, "unless" in t, (then, alts[0] if len(alts) == 1 else None))
        return w, out & ~FALL | r

    def _veiled(self, n, v, at: int) -> str:
        """주소를 보고 고르는 것 같은데 값을 모르는 조건이면 그 글: isAdminPath() · openPaths.contains(uri)"""
        if v is PICK or truth(v) is not None or self.asked != at or self.here is None:
            return ""
        said = " ".join(self.t(n).split())
        return said[:80] if any(w in said.lower() for w in _SEATS) else ""

    def _under(self, go, veil: str):
        """그런 조건 아래를 돈다: 거기서 넘기거나 거절하면 확인하는지는 그 조건에 달렸다"""
        self.veils.append(veil)
        got = go()
        self.veils.pop()
        if got[1] & GO and not got[1] & (FALL | STOP | THROW):
            self.cloak = self.cloak or veil
        return got

    def _within(self, go):
        """주소가 맞아서 들어온 가지를 돈다"""
        keep, self.inside = self.inside, self.hit
        got = go()
        self.inside = keep
        return got

    def _else(self, alts):
        if not alts:
            return None, FALL
        a = alts[0]
        if a.type in ("elif_clause", "elsif", "else_if_clause") and a.child_by_field_name("alternative") is None:         # 파이썬·PHP: 이어지는 가지가 옆에 나란히 적힌다
            at = self.asked
            v, r = self.ev(a.child_by_field_name("condition"))
            if not r & FALL:
                return None, r
            w, r2 = self._judged(v, at, lambda: self.ev(a.child_by_field_name("consequence") or a.child_by_field_name("body")), lambda: self._else(alts[1:]))
            return w, r & ~FALL | r2
        return self.seq([c for c in a.named_children if c.type not in _QUIET]) if a.type in ("else_clause", "else") else self.ev(a)

    def _switch(self, n):
        cases, head, stack = [], [], list(n.named_children)
        while stack:
            c = stack.pop(0)
            if c.type in _CASE:
                cases.append(c)
            elif c.type.endswith(("_body", "_block", "block")) or c.type == "match_block":
                stack = list(c.named_children) + stack
            else:
                head.append(c)
        on, r = self.seq(head)
        if not r & FALL:
            return None, r
        if isinstance(on, Route) and (got := self._chosen(on, cases)) is not None:
            return None, r & ~FALL | got
        full = any(c.type in ("switch_default", "default_statement", "default_case", "match_default_expression", "else") or self.t(c).lstrip().startswith(("default", "else", "_ =>", "case _")) for c in cases)
        ways = [(lambda c=c: self.seq([x for x in c.named_children if x.type not in ("switch_label", "pattern", "case_pattern", "constant_pattern", "discard")])) for c in cases]
        _, r2 = self._split(*ways, *([] if full and ways else [lambda: (None, FALL)]))
        return None, r & ~FALL | r2

    def _chosen(self, on, cases: list) -> int | None:
        """switch (req.path): 어느 가지로 가는지 안다 → 끝나는 길. 모르면 None"""
        plan, rest = [], None
        for c in cases:
            labels = [x for x in c.named_children if x.type in ("switch_label", "case_switch_label", "expression_list", "pattern", "case_pattern", "constant_pattern", "string_pattern")] or [c.child_by_field_name("value")]
            texts = [y for x in labels if x is not None for y in ([x] if x.type in _STRING else [z for z in x.named_children if z.type in _STRING] or [None])]
            body = [x for x in c.named_children if x not in labels and x.type not in _QUIET]
            if c.type in ("switch_default", "default_statement", "default_case", "match_default_expression", "else") or self.t(c).lstrip().startswith(("default", "else")):
                rest = len(plan)
                plan.append((None, body))
                continue
            vs = [self._quiet(x) if x is not None else None for x in texts]
            got, said = A.among(on, vs) if vs else (None, "")
            if got is None:
                return None
            plan.append((self._at(got, said, vs), body))
        i = next((i for i, (k, _) in enumerate(plan) if k is YES), rest)
        if i is None:
            return FALL
        keep, self.turning, out = self.turning, 1, 0
        listed = plan[i][0] is YES
        while i < len(plan):                                 # break 로 끝나지 않으면 다음 가지로 이어진다
            _, r = self._within(lambda i=i: self.seq(plan[i][1])) if listed else self.seq(plan[i][1])
            out |= r & ~_ON
            if r & LEAVE or not r & FALL or self.fam in ("go", "python", "ruby"):
                out |= FALL if r & _ON else 0
                break
            i += 1
        else:
            out |= FALL
        self.turning = keep
        return out

    def _try(self, n):
        hands = [c for c in n.named_children if c.type in _CATCH]
        last = [c for c in n.named_children if c.type in _FINAL]
        main = [c for c in n.named_children if c not in hands and c not in last and c.type not in _QUIET]
        before, at, was = dict(self.env), self.asked, self.env.get("§물음", NO)
        v, r = self.seq(main)
        if hands and r & THROW:
            after = self.env
            start = {k: before.get(k) if before.get(k) is x or x is EMPTY and k not in before else None for k, x in {**before, **after}.items()}         # 어디까지 돌다가 멈췄는지 모른다
            if self.page and not r & (FALL | GO) and self._refused(at):         # 없는 토큰을 확인하다가 멈춘 것이다
                start["§물음"] = YES

            def catch(c):
                self.env = dict(start)
                for p in c.named_children:                   # 잡은 예외는 값이 있다: catch (e) { next(e) }
                    if p.type in _NAME | {"catch_formal_parameter", "catch_declaration", "exception_variable"}:
                        self.env[self.t(p.child_by_field_name("name") or p).split()[-1].lstrip("$")] = FULL
                return self.seq([x for x in c.named_children if x.type in _BLOCKS or x.type == "then"])
            _, h = self._split(*[(lambda c=c: catch(c)) for c in hands])
            if r & FALL:                                     # 예외가 나지 않은 길도 있다: 양쪽에서 같은 값만 남긴다
                self.env = {k: x if self.env.get(k) is x else None for k, x in after.items()}
            if self.page and self.env.get("§물음", NO) is not was:
                self.env["§물음"] = was
            v, r = None, r & ~THROW | h
        if last:
            _, z = self.seq([x for c in last for x in c.named_children])
            r = r if z & FALL else z
        return v, r

    # ------------------------------------------------------------------ 값
    def _mine(self, v, client: bool = False):
        """누구인지 알려 주는 값. 로그인했으면 무엇인지 모르고, 지어낸 요청이면 보내는 쪽이 고르는 값만 있다"""
        self.asked += 1
        if self.world == "member" or client and self.world == "fake":
            return None if self.world == "member" else FAKE
        self.miss = self.asked
        return v

    def _name(self, n):
        s = self.t(n)
        nm = s.lstrip("$@")
        self._is(nm in self.told, self.env.get(nm))
        if nm in self.env:
            return self.env[nm], FALL
        if s.lower() in ("true", "false") and n.type != "variable_name":
            return (YES if s.lower() == "true" else NO), FALL
        if s in ("null", "nil", "None", "undefined", "NULL"):
            return EMPTY, FALL
        if nm in self.given:
            return (HAND if self._steps(nm) else None), FALL
        if self.fam == "ruby" and n.type == "identifier":    # 괄호 없이 부르는 메서드
            return self._word(n, nm)
        if self.fam == "python" and nm == "current_user":
            return self._mine(ANON), FALL
        if self.fam == "go" and nm[:3] == "Err" and nm[3:4].isupper():                       # return nil, ErrNoToken
            return FULL, FALL
        if self.turning and s in ("break", "continue") and self.fam == "java":               # Kotlin
            return None, LEAVE if s == "break" else AGAIN
        return self.box.consts.value(self, [nm]), FALL

    def _steps(self, nm: str) -> bool:
        """이 인자가 다음 단계인가. endpoint · target · view 는 보낸 값의 이름이기도 하다: 글이나 수로 적어 두었거나, 처리 함수가 주소 · 본문에서 받은 것이면 부를 함수가 아니다"""
        low, kind = nm.lower(), str((self.fn.get("param_types") or {}).get(nm, ""))
        return low in _HANDS and kind.split("<")[0].split(".")[-1].strip("?*[] ").lower() not in _VALUES and (low in _SURE or not self.page or self.depth > 0)

    def _text(self, n):
        s = self.t(n)
        kids = [c for c in n.named_children if "content" not in c.type and "fragment" not in c.type and c.type not in ("string_start", "string_end", "escape_sequence")]
        if not kids:
            q = min((i for i in map(s.find, "\"'`") if i >= 0), default=0)
            raw, s = s[:1] == "`" or any(c in s[:q].lower() for c in "r@"), s[q:].strip("\"'`") if q < 4 else s
            s = s if raw or "\\" not in s else s.replace("\\\\", "\\")
            return BLANK if not s else Lit(s) if len(s) < 200 and not any(c.isspace() for c in s) else FULL, FALL
        out, r = [], FALL                                    # `${API}/login`
        for c in n.children:
            if "content" in c.type or "fragment" in c.type:
                out.append(self.t(c))
            elif c in kids:
                v, x = self.ev(c)
                r = r & ~FALL | x if r & FALL else r
                out.append(str(v) if isinstance(v, (Lit, Route)) or isinstance(v, int) and not isinstance(v, bool) else None)
        return self._join(out) if None not in out else FULL, r

    @staticmethod
    def _join(parts: list):
        """이어 붙인 글. 주소가 들어 있으면 주소다"""
        s = "".join(parts)
        return (Route if any("\x00" in p or "\x01" in p for p in parts) else Lit)(s) if s and not any(c.isspace() for c in s) and len(s) < 200 else FULL if s else BLANK

    def _path(self, n) -> str:
        """req.headers['x-token'] → req.headers.x-token (글로 견주기 좋게). 다른 이름으로 받아 둔 것은 본래 자리로 바꾼다"""
        s = "".join(self.t(n).split())
        while ">(" in s and (i := s.rfind("<", 0, s.index(">("))) > 0:                 # getRequest<Request>()
            s = s[:i] + s[s.index(">(") + 1:]
        for a, b in (("?->", "."), ("->", "."), ("?.", "."), (".[", "["), ("&.", "."), ("::", "."), ("!!", ""), ("!.", "."), ("['", "."), ('["', "."), ("[:", "."), ("']", ""), ('"]', ""), ("]", ""), ("()", "")):
            s = s.replace(a, b)
        s = s.lstrip("$@")
        for w in ("await", "(await"):
            s = s.removeprefix(w) if s.startswith(w) and s[len(w):len(w) + 1].isalpha() else s
        head, dot, rest = s.partition(".")
        if head in self.alias:
            s = self.alias[head] + dot + rest
        i = s.rfind(".getRequest")
        return "req" + s[i + 11:] if i >= 0 and s[i + 11:i + 12] in ("", ".") else s

    def _source(self, path: str, n=None):
        """이 자리가 '누구인지' 알려 주는 값인가 → 그 값 (모르면 None)"""
        if self.here is not None and (at := A.read(self.here, path, self.fam, self.reply)) is not None:
            return at
        if self.here is not None and self.fam == "java" and path.rpartition(".")[2] == "name" and self.env.get(path.split(".")[0]) is TASK and path.count(".") == 2 and ".method." in path:       # 코틀린 handler.method.name
            return Route(self.here.name)
        if self.fam == "python" and path.endswith("resolver_match.func"):
            return TASK
        segs = path.lower().split(".")
        last, up, raw = segs[-1], segs[-2] if len(segs) > 1 else "", path.rsplit(".", 1)[-1]
        if self.page and n is not None and "token" in last and "session" in path.lower():
            at = n.parent
            while at is not None and at.type not in _CALL and at.type not in _BINARY and "statement" not in at.type:
                at = at.parent
            if at is not None and echoed(self.t(at)[:300]):
                return None
        if self.method and last in ("method", "getmethod", "request_method", "httpmethod") and (up in _ROOTS or up == "_server"):
            return Lit(self.method)
        if last == "safe_methods":                           # rest_framework.permissions
            return tuple(map(Lit, ("GET", "HEAD", "OPTIONS")))
        if raw.isupper() and up in ("httpmethod", "requestmethod") or last.startswith("method") and up == "http":              # HttpMethod.GET · http.MethodGet
            return Lit(raw.upper().removeprefix("METHOD"))
        if self.page and (last in _FLAG_NO or last in ("is_anonymous", "isanonymous")) and not (path.rsplit(".", 1)[0] in self.told or self.box.secret(".".join(segs[:-1]), last)):
            return None                                      # 방금 찾은 회원의 is_active 는 요청한 사람이 누구인지가 아니다
        if last in _FLAG_NO:
            return self._mine(NO)
        if last in ("is_anonymous", "isanonymous"):
            return self._mine(YES)
        if self.page and not self.box.secret("session" if "session" in segs[:-1] else ".".join(segs[:-1]), last):
            return None
        if not up or last in _BOX or not who(raw, up in ("headers", "header", "meta") or last.startswith("http_")):
            return BOX if self.page and segs[0] == "_session" and up and self.world != "member" and not any(w in last for w in _NOT_WHO) else None
        if len(segs) > 2 and (segs[0] == "_session" or "session" in segs[:-2]):
            return self._mine(EMPTY)                         # $_SESSION['app']['uid'] · req.session.passport.user
        root = ".".join(segs[:-1])
        if self.fam == "python":
            if last == "user" and root in ("request", "self.request", "info.context"):
                return self._mine(ANON) if self.django else None
            if root in ("g", "flask.g") or root == "request" and last == "authorization" or root == "self" and last == "current_user":             # Tornado 의 self.current_user
                return self._mine(EMPTY, root == "request")
        if up == "_server" and not last.startswith(("http_", "php_auth", "redirect_http")):
            return None
        if up == "env" and last.startswith("http_") and self.fam == "ruby":      # Rack
            return self._mine(EMPTY, True)
        if up in ("_session", "_cookie", "_server", "_get", "_post", "_request") or up in _BOX and segs[0] in _ROOTS:
            none = BLANK if self.fam == "csharp" and up in ("headers", "query", "form") else EMPTY
            return self._mine(none, up in _CLIENT)
        if self.fam == "js" and root == "this" and last == "userid" and (b"meteor/" in self.src or b"Meteor." in self.src):               # Meteor.methods 안의 this.userId
            return self._mine(EMPTY)
        if self.fam == "js" and root in ("req", "request", "ctx.state", "ctx", "ctx.request", "ctx.req", "context", "res.locals", "c", "event.locals", "locals", "event.context"):
            return self._mine(EMPTY)
        return None

    def _parts_of(self, n):
        """a.b → (a 의 마디, "b", ?. 로 이었는가)"""
        f = n.child_by_field_name
        if n.type == "conditional_access_expression":        # C#: a?.b
            b = n.named_children[-1]
            return f("condition") or n.named_children[0], self.t(b.child_by_field_name("name") or b).lstrip("."), True
        obj = f("object") or f("operand") or f("expression") or f("scope") or (n.named_children[0] if n.named_children else None)
        last = f("property") or f("attribute") or f("field") or f("name") or (n.named_children[-1] if n.named_children else None)
        return obj, self.t(last).lstrip("$"), n.type.startswith("nullsafe") or any(c.type in ("optional_chain", "?.", "?->", "&.") for c in n.children)

    def _member(self, n):
        path, at = self._path(n), self.asked
        was = at
        self._is(path in self.told, self.env.get(path))
        if path in self.env:
            return self.env[path], FALL
        v = self._source(path, n)
        if v is not None:
            return v, FALL | (THROW if self.fam == "python" and path.startswith("g.") and self.world != "member" else 0)         # 채워져 있지 않으면 AttributeError
        obj, last, soft = self._parts_of(n)
        if obj is not None and path.count(".") < 4 and (v := self._kept(path, obj)) is not None:                # this.open · SecurityConst.OPEN
            return v, FALL
        if obj is not None and (v := self.box.consts.asked.path(self, path)) is not None:                       # process.env.OPEN · cfg.Auth.Open
            return v, FALL
        v, r = self.ev(obj)
        if not r & FALL:
            return None, r
        if self.marks is not None and (at := self._piece(last.lower(), v)):
            return at, r
        if isinstance(v, Route):                             # new URL(req.url).pathname · path.Value
            return (A.bare(v) if last.lower() in ("pathname", "path") else v if last.lower() in ("value", "href") else None), r
        if isinstance(v, tuple) and not isinstance(v, (Shape, Pair)) and last.lower() in ("length", "count", "size"):
            return (None if None in v else len(v)), r
        if isinstance(v, (Lit, tuple)) and last == "Value":  # config.GetSection("Auth:Open").Value
            return v, r
        size = last.lower() in ("length", "count", "size")
        if v is SKIP or v is EMPTY and soft:
            return (EMPTY if self.fam == "ruby" else SKIP), r
        if v is EMPTY:                                       # 없는 값의 속성: 순수 PHP 는 경고만 내고 지나간다
            return (EMPTY, r) if self.fam == "php" and not self.laravel else (None, self._quit(n, r & ~FALL | THROW, False, at))
        if v in (BLANK, PIECES):
            return (int(v is PIECES) if size else None), r
        if v is BOX:
            return (self._mine(EMPTY) if who(last) else BOX), r
        if isinstance(v, Shape):
            return None if size else self._pick(v, last, was), r
        if v is NO and self.fam == "js":                     # false.role 은 undefined 다
            return EMPTY, r
        if v in (FAKE, MADE):
            return PICK if size else v, r
        if v is LOST:
            self.deref = True
            return LOST, r | THROW
        if v is ANON:
            return ({"username": BLANK, "groups": (), "user_permissions": (), "is_staff": NO, "is_superuser": NO} if self.django else {}).get(last, {"id": EMPTY, "pk": EMPTY, "is_active": NO}.get(last)), r
        return None, r | (THROW if self.fam == "python" and ".state." in "." + path and who(last) else 0)

    def _kept(self, path: str, obj):
        """클래스나 설정 파일에 적어 둔 상수: this.open · self::OPEN · SecurityConst.OPEN · settings.OPEN"""
        segs = [s.lstrip("$@") for s in path.split(".")]
        root = segs[0]
        if not all(s.isidentifier() for s in segs) or root in self.env or root in self.given and root not in ("self", "cls") or path in self.told:
            return None
        return self.box.consts.value(self, segs)

    def _index(self, n):
        path, at = self._path(n), self.asked
        self._is(path in self.told, self.env.get(path))
        if path in self.env:
            return self.env[path], FALL
        f = n.child_by_field_name
        obj = f("object") or f("value") or f("operand") or f("expression") or (n.named_children[0] if n.named_children else None)
        key = f("subscript") or f("index") or (n.named_children[-1] if n.named_child_count > 1 else None)
        v = self._source(path, n)
        if v is not None:                                    # 파이썬 session["uid"]: 없으면 KeyError
            return (None, self._quit(n, THROW, False, at)) if self.fam == "python" and v is not FAKE and self.world != "member" else (v, FALL)
        if (v := self.box.consts.asked.path(self, path)) is not None:                  # app.config['OPEN'] · config["Auth:Open"]
            return v, FALL
        v, r = self.ev(obj)
        if not r & FALL:
            return None, r
        if v is SKIP:
            return SKIP, r
        if v is BOX:
            return (self._mine(EMPTY) if who(self.t(key).strip("\"'`:")) else BOX), r
        if key is not None and isinstance(v, tuple) and not isinstance(v, Pair) and key.type not in _STRING and (w := self._quiet(key)) is not None:
            if isinstance(v, Shape) and isinstance(w, (Route, Lit)):                          # OPEN[req.path]
                got = self._lookup(v, w)
                return got[1] if got[0] is YES else EMPTY if got[0] is NO else None, r
            if isinstance(w, int) and not isinstance(v, Shape):
                return (v[w] if -len(v) <= w < len(v) and None not in v else None), r
        if isinstance(v, Shape):                             # 파이썬 resp["error"]: 없으면 KeyError
            if key is None or not (key.type in _STRING or key.type in _NUMBER or key.type in ("simple_symbol", "string_literal")):
                return None, r
            got = v.at(k := self.t(key).strip("\"'`:"))
            return (None, r & ~FALL | THROW) if self.fam == "python" and v.has(k) is False else (self._is(self.asked > at, got), r)
        if v == ():                                          # 빈 배열에서 꺼낸 것
            return EMPTY, r
        if v is EMPTY:
            return (EMPTY, r) if self.fam in ("php", "go") else (None, r & ~FALL | THROW)
        if v is PIECES:                                      # "".split(" ")[1]
            return (BLANK, r) if self.t(key) == "0" else (EMPTY, r) if self.fam in ("js", "php", "ruby") else (None, r & ~FALL | THROW)
        if v in (FAKE, MADE, LOST):
            return v, r | (THROW if v is LOST else 0)
        w, r2 = self.ev(key)
        miss = self.fam == "python" and key is not None and key.type not in ("integer", "slice", "unary_operator")
        return (self._lost() if w in (EMPTY, BLANK, SKIP, FAKE, LOST) and isinstance(w, str) else None), (r & ~FALL) | r2 | (THROW if miss else 0)           # KeyError

    def _lookup(self, box: Shape, key) -> tuple:
        """열쇠로 찾은 것 → (있는가, 값)"""
        ks = [k for k, _, _ in box]
        got, said = A.among(key, [Lit(k) for k in ks if k != "…"]) if isinstance(key, Route) else (key in ks, key)
        v = box.at(said) if got else None
        return self._at(None if got is False and "…" in ks else got, said, [Lit(k) for k in ks if k != "…"] if isinstance(key, Route) else ()), v

    def _not(self, n):
        op = next((self.t(c) for c in n.children if not c.is_named), "") or self.t(n.child_by_field_name("operator"))
        v, r = self.ev(n.child_by_field_name("argument") or n.child_by_field_name("operand") or (n.named_children[-1] if n.named_children else None))
        if op == "!!":                                       # Kotlin x!!
            return (None, r & ~FALL | THROW) if v in (EMPTY, SKIP) else (v, r | (THROW if v is LOST else 0))
        if op == "-" and isinstance(v, int) and not isinstance(v, bool):
            return -v, r
        if op not in ("!", "not"):
            return (v if op in ("await", "&", "*", "@") else None), r
        k = truth(self._there(n.child_by_field_name("argument") or n.child_by_field_name("operand") or (n.named_children[-1] if n.named_children else None), v))
        return (v if v in (PICK, SOME) else None if k is None else NO if k else YES), r

    def _there(self, n, v):
        """요청 객체는 늘 있다: if (!$request || …)"""
        return FULL if v is None and n is not None and n.type in _NAME and self._path(n) == "req" else v

    def _binary(self, n):
        f = n.child_by_field_name
        kids = [c for c in n.named_children if c.type not in _QUIET]
        left = f("left") or f("expression") or (kids[0] if kids else None)
        right = f("right") or f("pattern") or (kids[-1] if len(kids) > 1 else None)
        op = " ".join((self.t(f("operator")) or self.t(f("operators")) or next((self.t(c) for c in n.children if not c.is_named), "")).split())
        if op in ("==", "===", "!=", "!==") and self.t(left).startswith("typeof") and self.t(right).strip("\"'") == "undefined" and left.type == "unary_expression":
            v, r = self.ev(left.child_by_field_name("argument"))
            got = YES if v in (EMPTY, SKIP) else NO if truth(v) else None
            return (_FLIP.get(got) if op[0] == "!" else got), r
        at = self.asked
        v, r = self.ev(left)
        if not r & FALL:
            return None, r
        if v is None and op in ("||", "??", "or") and self._path(left).lower().rpartition(".")[0] in ENV:                  # process.env.OPEN || '/login,/docs'
            w, r2 = self.ev(right)
            if isinstance(w, (Lit, tuple)) and r2 == FALL:
                return w, r
        v = self._there(left, v) if op in ("&&", "and", "||", "or") else v
        out, k = r & ~FALL, truth(v)
        self.veil = self.veil or (self._veiled(left, v, at) if op in ("&&", "and", "||", "or") else "")
        if op in ("&&", "and", "||", "or", "??", "?:"):
            was, known = self.env.get("§물음", NO), self.page and self.asked > at
            if op in ("??", "?:"):
                k = False if v in (EMPTY, SKIP) else True if v in (YES, NO, FULL, ANON, BLANK, FAKE, MADE, PIECES) or isinstance(v, (int, Lit, tuple)) else None
            both = op in ("&&", "and")
            if k is not None:                                # 왼쪽에서 정해지면 오른쪽은 돌지 않는다
                if k != both:
                    return v, r
                if known:                                    # isset($_SESSION['uid']) or die()
                    self.env["§물음"] = YES
                w, r2 = self.ev(right)
                if known and r2 & FALL:
                    self.env["§물음"] = was
                return (SOME if known and w is None else w), out | r2          # 로그인하지 않았고 && 공개 글이 아니면
            got, mid = [], self.asked

            def go():
                got.append(self.ev(right))
                return got[0]
            _, r2 = self._split(go, lambda: (None, FALL), pick=v is PICK)
            w = got[0][0]
            k = truth(w)
            if v is PICK:                                    # 왼쪽은 보내는 쪽이 고른다
                return (NO if both and k is False else PICK if not both or k or w is PICK else None), out | r2
            some = self.page and (v is SOME or w is SOME or k is not None and self.asked > mid)                  # 설정이 켜져 있고 && 로그인하지 않았으면
            return (NO if both and k is False else YES if not both and k else SOME if some else None), out | r2
        if v is TASK and op in ("instanceof", "is", "!is"):  # handler instanceof HandlerMethod
            if (nm := f("name")) is not None:
                self.env[self.t(nm)] = TASK
            kind = self.t(right)
            got = YES if kind.endswith("HandlerMethod") else NO if kind.endswith(("RequestHandler", "Controller", "ServletHandler")) or kind == "None" else None
            return (_FLIP.get(got) if op[0] == "!" else got), r
        if op in ("instanceof", "is", "is not") and right is not None and (n.type == "instanceof_expression" or right.type.endswith("_pattern")):        # x instanceof Y · x is not string s
            t = right.type
            if t == "constant_pattern":
                w, _ = self.ev(right.named_children[0] if right.named_children else None)
                return self._same(v, w, "==", self.t(left), self.t(right)), out | FALL
            flip = t == "negated_pattern"
            null = flip and "null" in self.t(right)
            got = (NO if null else YES if flip else NO) if v in (EMPTY, SKIP) else (YES if null else None) if solid(v) else None
            return got, out | FALL
        w, r2 = self.ev(right)
        out |= r2 & ~FALL
        if not r2 & FALL:
            return None, out
        if op in ("+", ".") and all(isinstance(x, (Lit, Route)) or x is BLANK for x in (v, w)):           # API + "/login"
            return self._join(["" if x is BLANK else str(x) for x in (v, w)]), out | FALL
        return self._same(v, w, op, self.t(left), self.t(right)), out | FALL

    def _same(self, v, w, op: str, a: str, b: str):
        if op in ("!=", "!==", "is not", "ne", "<>"):
            return _FLIP.get(self._same(v, w, "===" if op == "!==" else "==", a, b))
        if op in ("in", "not in", "!in") and isinstance(v, Route):                         # request.path in OPEN
            hit = self._lookup(w, v)[0] if isinstance(w, Shape) and w and not w[0][0].isdigit() else self._at(*A.among(v, self._items(w) or ()), self._items(w) or ()) if isinstance(w, tuple) else None
            return hit if op == "in" else _FLIP.get(hit)
        if op in ("in", "not in", "!in") and isinstance(v, Lit) and isinstance(w, Route):                     # "/login" in request.path
            hit = self._at(A.holds(w, v), v, (v,))
            return hit if op == "in" else _FLIP.get(hit)
        if op == "=~" and isinstance(v, Route) and isinstance(w, Rx):
            return self._at(A.fits(v, w), w)
        if isinstance(v, Route) or isinstance(w, Route):
            x, y = (v, w) if isinstance(v, Route) else (w, v)
            if op in ("==", "===", "is", "eq"):
                return self._at(A.equal(x, y), y, (y,)) if isinstance(y, Lit) else NO if isinstance(y, str) and y in (EMPTY, SKIP, BLANK) else None
            return None
        if isinstance(v, int) != isinstance(w, int) and (v in (YES, NO) or w in (YES, NO)) and op in ("==", "===") and self.fam == "php":          # strpos($uri, '/login') === false
            return NO if op == "===" else YES if truth(v) == truth(w) else NO
        op = "not in" if op == "!in" else op
        if op in ("in", "not in"):
            key, box = a.strip("\"'"), "".join(b.split()).lower()
            place = box.rsplit(".", 1)[-1]
            hit = NO if v in (EMPTY, SKIP) else None
            if isinstance(w, Shape):                         # "error" in resp
                hit = {True: YES, False: NO}.get(w.has(key)) if a[:1] in "\"'" and w[0][0] != "0" else None
            elif isinstance(w, tuple) and isinstance(v, Lit):
                hit = YES if v in w else NO
            if isinstance(v, Lit) and place == "safe_methods":
                hit = YES if v in ("GET", "HEAD", "OPTIONS") else NO
            if a[:1] in "\"'" and who(key, place in ("headers", "meta")) and place in ("session", "headers", "cookies", "meta") and self.world != "member":
                hit = self._mine(NO, place != "session")
                hit = YES if hit is FAKE else hit
            elif v is MADE:                                  # 있는 이름을 골라 적는다
                hit = PICK
            elif self.sure and v in (FAKE, LOST):
                hit = NO
                self.miss = self.asked
            return hit if op == "in" else _FLIP.get(hit)
        if HALF in (v, w):
            return None
        if (v is TASK or w is TASK) and EMPTY in (v, w):     # view is None: 처리 함수는 있다
            return NO
        if v is SOME and w in (YES, NO, EMPTY) or w is SOME and v in (YES, NO, EMPTY):                # if err != nil
            return SOME
        if PICK in (v, w):
            return PICK if op in ("==", "===", "is", "eq", "<", ">", "<=", ">=") else None
        if isinstance(v, int) and isinstance(w, int):
            got = {"==": v == w, "===": v == w, "is": v == w, "<": v < w, ">": v > w, "<=": v <= w, ">=": v >= w}.get(op)
            return None if got is None else YES if got else NO
        if isinstance(v, Lit) and isinstance(w, Lit) and op in ("==", "===", "is", "eq"):
            return YES if v == w or self.method and v.upper() == w.upper() == self.method else NO
        if op not in ("==", "===", "is", "eq"):
            return PICK if (FAKE in (v, w) or MADE in (v, w)) and op in ("<", ">", "<=", ">=") else None
        for x, y, ys in ((v, w, b), (w, v, a)):
            x, y = EMPTY if x is SKIP else x, EMPTY if y is SKIP else y
            if x is MADE and y not in (EMPTY, BLANK, FAKE):
                if any(s in t.lower() for s in _SIGNED for t in (a, b)):
                    self.miss = self.asked
                    return NO
                return PICK if isinstance(y, Lit) or _easy(ys, y) else None
            if x is EMPTY:
                if y is EMPTY:                               # undefined === null 은 거짓이다: 어느 쪽인지 모른다
                    return None if op == "===" and self.fam == "js" and "null" in (a.strip(), b.strip()) else YES
                if solid(y) or isinstance(y, (int, tuple)):
                    return NO
                return (YES if self.fam == "php" and op == "==" else NO) if y in (BLANK, NO) else NO if self.sure and y is not PICK and not (self.fam == "go" and ys.strip().lower().startswith("err")) else None
            if x in (FAKE, MADE):                            # 보내는 쪽은 언제든 틀린 값을 고를 수 있다. 짐작할 수 있는 낱말이면 맞출 수도 있다
                if _easy(ys, y):
                    return PICK
                self.miss = self.miss if y in (EMPTY, BLANK) and isinstance(y, str) else self.asked
                return NO
            if x is BLANK and (y in (BLANK, FULL) or isinstance(y, Lit)):
                return YES if y is BLANK else NO
            if x is BLANK and y is None and self.sure:       # c.GetHeader("X-API-Key") != cfg.Key: Go 는 없는 헤더를 "" 로 돌려준다. 열쇠는 정해 두었다고 본다
                return NO
        return (YES if v == w else NO) if v in (YES, NO) and w in (YES, NO) else None

    def _include(self, n) -> int:
        """PHP: include 'auth.php' — 그 파일의 문장들이 이 자리에서 돈다"""
        f = self.box.included(self.fn, n)
        if f is None or f["id"] in self.files or self.depth > 3:
            return FALL
        self.files.add(f["id"])
        root, src = self.box._node(f)
        if root is None:
            return FALL
        keep = self.fn, self.src, self.mode, self.backs
        self.fn, self.src, self.mode, self.backs, self.depth = f, src, "help", [], self.depth + 1
        _, r = self.seq(root.named_children)
        self.fn, self.src, self.mode, self.backs = keep
        self.depth -= 1
        return r & ~BACK | FALL if r & BACK else r

    # ------------------------------------------------------------------ 대입
    def _assign(self, n):
        """대입. '누구인지' 를 물어 얻은 값이면 그 이름을 적어 둔다"""
        at, had = self.asked, set(self.env)
        got = self._put(n)
        if self.page:
            left = n.child_by_field_name("left") or n.child_by_field_name("name") or next((c for c in n.named_children if c.type in ("variable_declaration", *_NAME)), None)
            names = {self._path(left).split(":")[0]} | {self._path(c).split(":")[-1].split("=")[0] for c in left.named_children} | (set(self.env) - had) if left is not None else set()
            self.told = self.told | names if self.asked > at else self.told - names if left is not None and left.type in _NAME else self.told
        return got

    def _put(self, n):
        f = n.child_by_field_name
        left = f("left") or f("name") or next((c for c in n.named_children if c.type in ("variable_declaration", *_NAME)), None)
        right = f("right") or f("value") or (n.named_children[-1] if n.named_child_count > 1 else None)
        if n.type == "var_spec" and f("value") is None and f("type") is not None:              # Go: var crew *Crew — 적기만 한 이름은 빈 값에서 시작한다
            for c in n.children_by_field_name("name"):
                self.env[self.t(c)] = self._zero(f("type"))
            return None, FALL
        if left is None or right is None or right == left or right.type.endswith("_type") and self.fam in ("go", "java"):
            return None, FALL
        if right.type == "expression_list" and right.named_child_count == 1:
            right = right.named_children[0]
        op = self.t(f("operator"))
        if op in ("||=", "??="):
            v, r = self.ev(left)
            if truth(v):
                return v, r
        both = right.type == "type_assertion_expression" and left.type == "expression_list" and left.named_child_count == 2          # Go: m, ok := x.(*Member) — 비어 있어도 멈추지 않고 ok 가 거짓이다
        v, r = self.ev(right.child_by_field_name("operand") if both else right)
        v = self._still(v)
        names = [c for c in left.named_children if c.type not in _QUIET] if left.type in ("expression_list", "pattern_list", "tuple_pattern", "left_assignment_list", "variable_list", "array_pattern", "list_literal") else [left]
        if left.type == "array_pattern":                     # const [, token] = (h || "").split(" ")
            commas = self.t(left).split(",")
            for i, c in enumerate(commas):
                if nm := c.strip(" []"):
                    self.env[nm] = v if v in (FAKE, MADE, LOST) else v.at(str(i)) if isinstance(v, Shape) else (BLANK if i == 0 else EMPTY) if v is PIECES else None
            return None, r | (THROW if v in (EMPTY, SKIP) else 0)
        if len(names) > 1:
            return None, r & ~FALL | self._many(names, right, v) if r & FALL else r
        if left.type in ("object_pattern", "tuple_deconstruction_pattern"):
            root = self._path(right)
            for c in left.named_children:
                key = c.child_by_field_name("key") or c.child_by_field_name("left") or c
                nm = c.child_by_field_name("value") or c.child_by_field_name("left") or c
                self.env[self.t(nm.child_by_field_name("left") or nm)] = v if v in (FAKE, MADE, LOST) else A.bare(v) if isinstance(v, Route) and self.t(key) in ("pathname", "path") else v.at(self.t(key)) if isinstance(v, Shape) else self._source(f"{root}.{self.t(key)}")
            return None, r & ~FALL | THROW if v is EMPTY else r | (THROW if v is LOST else 0)
        key = self._path(left)
        if self.fam == "go" and key.startswith("err") and v in (EMPTY, LOST) and isinstance(v, str) and right.type in _CALL and not self.box.callee(self.fn, right):          # err := row.Scan(&u): 찾지 못하면 err 가 있다
            v = FULL if self.sure else None
        elif self.fam == "go" and key.startswith("err") and v is None and self._denied(right):
            v = FULL
        elif self.fam == "go" and key.startswith("err") and v in (FAKE, MADE) and isinstance(v, str):         # err := json.Unmarshal(raw, &me): 모양은 맞춰 보낸다
            v = EMPTY
        if left.type == "variable_declaration":              # Kotlin: val t: String? = …
            key = key.split(":")[0]
        self.alias.pop(key, None)
        self.wrote.add(key)
        root, _, last = key.rpartition(".") if left.type in _MEMBER or left.type in _INDEX else ("", "", "")
        box = self.env.get(root or key.split("[")[0])
        if isinstance(box, Shape) and left.type in (*_MEMBER, *_INDEX):                       # data["user"] = u · data[name] = u
            self.env[root or key.split("[")[0]] = box.put(last if root else "…", v)
        elif not root:                                       # 새 값을 담았다: 전에 그 안에 적어 둔 것은 잊는다
            for k in [k for k in self.env if k.startswith(key + ".")]:
                del self.env[k]
        if self.page and v == () and key.startswith("_SESSION.") and key.count(".") == 1:         # if (!isset($_SESSION['app'])) $_SESSION['app'] = array();
            v = BOX
        self.env[key] = None if n.type in ("augmented_assignment_expression", "operator_assignment") and op not in ("||=", "??=") else v
        if v is None and "." not in key:                     # const s = req.session  →  s.member 는 req.session.member 다
            at = self._path(right)
            if self.fam == "go" and at.startswith("sessions.Default"):          # s := sessions.Default(c)
                at = "session"
            if at.split(".")[0].lower() in _ROOTS and "(" not in at and at != key:
                self.alias[key] = at
                del self.env[key]
        if key.endswith(".Result") and self.fam == "csharp":  # 필터가 응답을 정했다: 처리 코드로 가지 않는다
            return None, r & ~FALL | STOP
        return v, r

    def _still(self, v):
        """a?.b 는 거기서 멈추지만 변수에 담으면 그냥 없는 값이다 (자바의 SKIP 은 빈 Optional 이라 그대로 둔다)"""
        return EMPTY if v is SKIP and self.fn["lang"] != "java" else v

    def _lost(self):
        """없는 값으로 찾은 것"""
        self.lost += 1
        self.miss = self.asked
        return EMPTY if self.sure else LOST

    def _many(self, names: list, right, v) -> int:
        """Go: t, err := c.Cookie("sid") — 없으면 err 가 있다. u, ok := c.Get("user") — 없으면 ok 가 거짓이다. 파이썬: scheme, token = header.split(" ")"""
        if isinstance(v, Shape):                             # ok, user = check(request)
            for i, c in enumerate(names):
                self.env[self._path(c)] = v.at(str(i))
            return FALL
        if self.fam == "php":                                # list($body, $mac) = explode('.', $token): 없으면 빈 값이고 그대로 이어진다
            for i, c in enumerate(names):
                self.env[self._path(c)] = v if v in (EMPTY, FAKE, MADE, LOST) else (BLANK if i == 0 else EMPTY) if v is PIECES else None
            return FALL
        if self.fam != "go":
            for c in names:
                self.env[self._path(c)] = v if v in (FAKE, MADE, LOST) else None
            return FALL | (THROW if v in (LOST, None, HALF) else 0) if v is not PIECES else THROW
        there = None                                         # _, ok := open[r.URL.Path]
        if right.type == "index_expression" and len(names) == 2:
            box, by = self._quiet(right.child_by_field_name("operand")), self._quiet(right.child_by_field_name("index"))
            there = self._lookup(box, by)[0] if isinstance(box, Shape) and isinstance(by, (Route, Lit)) else None
        for i, c in enumerate(names):
            key = self._path(c)
            if there is not None and i == 1:
                self.env[key] = there
            elif isinstance(v, Pair):                        # 저장소 안 함수가 무엇을 돌려주는지 안다
                self.env[key] = v[0] if i == 0 else v[1] if c is names[-1] else None
            elif i == 0:
                self.env[key] = self._zero(right.child_by_field_name("type")) if v is EMPTY and right.type == "type_assertion_expression" else v if v in (EMPTY, BLANK, SKIP, FAKE, MADE, LOST) else None
            elif v in (EMPTY, BLANK) and right.type in _CALL | {"type_assertion_expression", "index_expression"}:
                self.env[key] = FULL if key.startswith("err") else NO
            elif v in (FAKE, MADE):
                self.env[key] = EMPTY if key.startswith("err") else YES if c is names[-1] else v
            else:
                self.env[key] = FULL if key.startswith("err") and self._denied(right) else None
        return FALL

    def _zero(self, t):
        """Go 에서 담지 않은 이름의 값: 포인터는 nil, 글자는 "", 수는 0. 묶음(struct)은 모른다"""
        s = self.t(t)
        return EMPTY if t.type == "pointer_type" or s in ("error", "any") else {"string": BLANK, "bool": NO}.get(s, 0 if s.rstrip("0123456789") in ("int", "uint") else None)

    def _in_ctx(self, n, args: list) -> bool:
        """Go: ctx.Value(…) 로 꺼내는 것이 누구인지인가. 열쇠 이름 · 꺼낸 것의 형 · 꺼내 주는 함수의 이름이 말해 준다"""
        up, name = n.parent, self.fn["name"]
        said = [self.t(args[0]), self.t(up.child_by_field_name("type")) if up is not None and up.type == "type_assertion_expression" else ""]
        return any(who(s) or "claim" in s.lower() for s in said) or of_ctx(name, "/".join(self.fn["file"].split("/")[:-1]).replace("/", "."))

    def _denied(self, right) -> bool:
        """Go: 이 부르기가 돌려준 오류를 '로그인하지 않았다' 로 보아도 되는가. 거래를 열거나 설정을 읽다 난 오류는 누구인지와 상관없다"""
        if not self.sure or self.world == "member" or right.type not in _CALL:
            return False
        at = self._path(right.child_by_field_name("function")).lower()
        return any(w in at for w in _ERR_OF) or any(w in at.rsplit(".", 1)[-1] for w in _WHO)

    # ------------------------------------------------------------------ 부르기
    def _parts(self, n):
        """(이름, 수신자 마디, 인자 마디들, ?. 로 이었는가)"""
        f = n.child_by_field_name
        fnode = f("function") or f("name") or f("method") or (n.named_children[0] if n.named_children else None)
        args = f("arguments") or next((c for c in n.named_children if c.type in ("value_arguments", "argument_list", "arguments")), None)
        recv, soft = f("object") or f("receiver") or f("scope"), n.type.startswith("nullsafe") or any(c.type in ("&.", "optional_chain", "?.") for c in n.children)
        name = self.t(fnode)
        if recv is None and fnode is not None:
            if fnode.type in _MEMBER:
                recv, name, s = self._parts_of(fnode)
                soft = soft or s
            elif fnode.type in _CALL | _LAMBDA | {"parenthesized_expression"}:
                name, recv = "", fnode                       # passport.authenticate('jwt')(req, res, next)
        items = [c for c in args.named_children if c.type not in _QUIET] if args is not None else []
        return name.lstrip("$").split("<")[0], recv, items + [c for c in n.named_children if c.type in ("lambda_literal", "annotated_lambda", "block", "do_block") and c not in items], soft

    def _call(self, n):
        at = self.asked
        name, recv, args, soft = self._parts(n)
        low, path = name.lower(), self._path(n)
        if low == "next" and not args and root_of(self.t(recv)) + ".next()" in self.env:           # it.next(): 지금 도는 것
            return self.env[root_of(self.t(recv)) + ".next()"], FALL
        if self.fam == "ruby" and not args and path[:1].isupper() and "." in path and (v := self.box.consts.asked.path(self, path)) is not None:            # Rails.configuration.x.open_paths
            return v, FALL
        key = self.t(args[0]).strip("\"'`:") if args else ""
        if recv is None and name and (self.env.get(name) is HAND or name in self.given and name not in self.env):       # 받은 함수를 부른다 = 다음 단계로 넘긴다
            if low in _HANDS or self.env.get(name) is HAND or any(a.type in ("list_splat", "dictionary_splat", "spread_element") for a in args):
                v, r = self._hand(low, args)
                return v, self._quit(n, r)
            _, r = self.seq(args)
            return None, r | THROW                           # 무엇을 받았는지 모른다
        root = self.t(recv).removeprefix("await ") if recv is not None else ""
        tail = root.replace("->", ".").split(".")[-1].lstrip("$@_").lower()
        if self.fam == "js" and low in ("getuseridentity", "getauthuserid") and not self.box.callee(self.fn, n):           # Convex: ctx.auth 는 늘 있고, 로그인하지 않았으면 null 을 돌려준다
            return self._mine(EMPTY), FALL
        if recv is None and low == "_next" or name in ("doFilter", "ProcessFilter", "filter", "proceed", "ServeHTTP", "Invoke", "InvokeAsync", "handle", "call", "Next", "next") and recv is not None and \
                (tail in ("next", "chain", "filterchain", "app", "handler", "h", "delegate", "get_response") or root in self.given and name in ("doFilter", "ServeHTTP", "Next")) or \
                root == "self" and name in ("get_response", "app", "call_next", "f", "fn", "func", "view_func") or name == self.fn["name"] and root.startswith("super(") and self.mode == "chain" or \
                name == "invoke" and str((self.fn.get("param_types") or {}).get(root, "")).endswith("ActionInvocation"):          # Struts 인터셉터
            _, r = self.seq(args)
            return None, r & ~FALL | (self._go() if r & FALL else 0)
        seen, sown, fine, out, v0 = self.seen, self.sown, self.fine, 0, None
        if recv is not None:
            v0, r = self.ev(recv)
            if name == "catch" and self.fam == "js" and r & THROW:                  # f().catch(next) · await f().catch(() => null)
                v, h = self.ev(args[0]) if args else (None, FALL)
                return None, r & ~(THROW | FALL) | (STOP if v is HAND else self._inline(v, (FULL,)) if node(v) else h) | (r & FALL)
            out = r & ~FALL
            if not r & FALL:
                return None, out
            if v0 is HAND and not name:                      # ensure_sync(f)(*a, **k)
                return self._hand(low, args)
            if v0 is SKIP and self.fn["lang"] == "java":     # 빈 Optional
                if low in ("orelsethrow", "get", "getorthrow"):
                    return None, out | THROW
                if low == "orelse" and args:
                    v, r = self.ev(args[0])
                    return v, out | r
                return {"ispresent": NO, "isempty": YES}.get(low, None if low == "orelseget" else SKIP), out | FALL
            if v0 is SKIP or v0 is EMPTY and soft:
                return (EMPTY if self.fam == "ruby" else SKIP), out | FALL
            if v0 is EMPTY and low not in _ON_NIL and self.fam != "go" and not (self.fam == "js" and low in ("then", "finally") and recv.type in _CALL):          # find(…).then(f): 약속은 값이 없어도 이어진다
                return None, out | self._quit(n, THROW, False, at)
        vals = []
        for a in args:
            b = a.named_children[0] if a.type == "argument" and a.named_child_count == 1 else a
            wide = b.type in _SPREAD and b.named_child_count == 1
            v, r = self.ev(b.named_children[0] if wide else a)
            out |= r & ~FALL
            if not r & FALL:
                return None, out
            if wide and isinstance(v, tuple) and not isinstance(v, (Shape, Pair)):         # $request->is(...config('gate.open'))
                vals += v
                continue
            vals.append(None if wide else self._still(v))
        into = {k: self.env[k] for a in args if self.fam == "go" and a.type == "unary_expression" and (k := self.t(a)[1:]) in self.env and self.t(a)[0] == "&"}
        self.env.update(dict.fromkeys(into))                 # row.Scan(&id) · db.First(&crew): 부른 쪽이 채워 준다
        self.was = at
        got = self._known(n, name, low, outside(path), root, key, vals, v0)
        if got is not None:
            self._work(n, name, 0)
            return got[0], out | self._quit(n, got[1], True, at)
        if self.page and self.fam == "ruby" and low in _GONE and low != "halt" and root in ("", "self") or low in _ANSWER and (tail in _ANSWERS or outside(path).split(".")[0].lower() in _ANSWERS) or low == "error" and root == "http" or low == "header" and self.fam == "php" and key.lower().startswith("location"):
            if self.reply and self.mode != "help":
                return None, out | STOP
            if self.page:
                self._quit(n, GO)
                self.env["§거절"] = YES if any(w in self.t(n).lower() for w in _DENIES) else NO
            self.env["§"] = YES                              # 응답을 보냈다. 함수는 그대로 이어진다
            self._work(n, name, 0)
            return FULL if self.fam == "ruby" else None, out | FALL                     # redirect_to(…) and return
        risky = self.box.risky(name)
        if node(v0) and not name:                            # (async () => { … })()
            return None, out | self._inline(v0, vals)
        for c in [v for v in vals if node(v)] if low not in _LATER else ():               # 넘긴 함수: 부른다고 보고 안을 본다. 없는 토큰을 확인했으면 첫 인자가 오류다
            bad = risky and any(v in (EMPTY, BLANK, FAKE) for v in vals if isinstance(v, str)) and self._params(c)[:1] in (["err"], ["error"], ["e"])
            if self.page and self.asked > at:                # find(session.uid).then((user) => …): 받는 것도 '누구인지' 를 물어 얻은 값이다
                self.told = self.told | set(self._params(c))
            elif self.page and (self.peeks or self.box.weight(self, n, name) == 2):                  # db.query(sql, (err, rows) => …)
                self.peeks.add((n.start_byte, n.start_byte))
                self.rows |= set(self._params(c)) - _PLUMB - {"context"}
            r = self._inline(c, (FULL,) if bad else (v0,) if name == "then" else ())
            out |= r & ~FALL
            if self.fam == "js" and (r & GO or risky and not r & FALL):
                return None, out | (r & FALL)
        if HAND in vals and not self.box.callee(self.fn, n):
            if self.fam == "python":                         # ensure_sync(f): 감싼 함수를 돌려준다
                return HAND, out | FALL
            return None, out | GO | STOP                     # passport.authenticate('jwt')(req, res, next): 넘길지 말지 저쪽이 정한다
        made = self.sown > sown and not any(v in (EMPTY, BLANK, SKIP, LOST, FAKE) for v in vals if isinstance(v, str))          # 풀어낸 내용은 보내는 쪽이 고른다: 있는 회원의 번호를 적으면 그 회원을 찾는다
        big = sum(w == 2 for w, _, _ in self.did.values()) if self.page else 0
        v, r = self.box.call(self, n, name, vals, v0, self.seen > seen or self.sown > sown, made)
        if into and v in (EMPTY, LOST) and isinstance(v, str) and not self.box.callee(self.fn, n):          # 없는 값으로 찾았으면 채우지 못한다
            self.env.update({k: x if v is EMPTY else LOST for k, x in into.items() if self.env.get(k) is None})
        if self.page and v in (None, HALF) and self.asked == at and _is_me(name, "") and big == sum(w == 2 for w, _, _ in self.did.values()):      # CurrentUser() 가 돌려주는 $this->UserID: 어디서 왔는지는 몰라도 누구인지다
            v = self._mine(EMPTY)
        if self.asked - at > self.fine - fine and not made and r & (THROW | STOP) and (r & FALL or v is LOST):          # 토큰을 넘겼는데 거기서 멈출지 모른다
            self.vague = True
        if self.page and r & FALL and self.env.get("§물음") is YES and any(w in low for w in _TURNS):                     # $this->redirect('/user/login'): 틀이 알아서 끝낸다
            self._mark(n, True)
        return v, out | self._quit(n, r, True, at)

    def _word(self, n, nm: str):
        """루비: 괄호 없이 적은 이름"""
        if nm in ("session", "request", "params", "cookies", "logger", "flash", "headers", "response", "controller_name", "action_name"):
            return (A.read(self.here, nm, "ruby") if nm.endswith("_name") and self.here is not None else None), FALL
        got = self._known(n, nm, nm.lower(), nm, "", "", [], None)
        return got if got is not None else self.box.call(self, n, nm, [], None, False)

    def _inline(self, fnode, vals=()) -> int:
        """그 자리에 적힌 함수: 안에서 돌려주는 것은 부른 곳과 상관없다"""
        keep, given, env, alias, backs, wrote = self.mode, set(self.given), dict(self.env), dict(self.alias), self.backs, self.wrote
        self.mode, self.backs, self.wrote = "help", [], set()
        r = self.body(fnode, vals)
        ps = set(self._params(fnode))
        sent = self.env.get("§")
        self.mode, self.given, self.alias, self.backs = keep, given, alias, backs
        self.env = {**env, **{k: None for k in self.wrote if k not in ps and k in env}, "§": sent if sent is env.get("§") else None}               # 안에서 적은 값은 언제 적히는지 모른다
        self.wrote |= wrote
        return r

    def _hand(self, low: str, args: list):
        """next() · next(err) · f(*a, **k)"""
        if self.fam == "js" and low in ("next", "done", "cb", "callback") and args:
            v, r = self.ev(args[0])
            ok = v in (EMPTY, SKIP, HAND) or args[0].type == "object"             # tRPC 의 next({ ctx })
            if self.sock and (not ok if low == "next" else v is NO):                     # io.use() 의 next(new Error()) · verifyClient 의 done(false, 401)
                self._hang()
            self._stay()
            return None, r & ~FALL | (0 if not r & FALL else self._go() if ok else STOP if solid(v) else GO | STOP)
        _, r = self.seq(args)
        self._stay()
        return None, r & ~FALL | (self._go() if r & FALL else 0)

    def _ask(self, low: str, v):
        """비었는지 묻는 것 → 참·거짓. 묻는 말이 아니거나 모르면 None"""
        if low in _IS_NULL:
            return YES if v in (EMPTY, SKIP) else None if truth(v) is None else NO
        k = truth(v) if low != "isset" or v is not BLANK else True
        return None if k is None else (YES if k else NO) if low in _IS_FULL else NO if k else YES

    def _known(self, n, name: str, low: str, head: str, root: str, key: str, vals: list, v0):
        """결과를 아는 호출 → (값, 끝나는 길). 모르면 None"""
        fam, one, hl, rl = self.fam, vals[0] if vals else None, head.lower(), "".join(root.split()).lower()
        recv_name = root.removeprefix("this.") if root.removeprefix("this.").isidentifier() else ""
        got = self._listed(n, low, vals, v0) if v0 is not None or vals else None
        if got is not None:
            return got[0], FALL
        if self.here is None and self.fam == "php" and low in ("param", "getparam") and key in ("controller", "action", "namespace", "module", "directory"):         # 주소에서 온 값: 주소를 모르면 이 값도 모른다
            return None, FALL
        if self.here is not None and (got := self._addressed(n, low, head, rl, key, vals, v0)) is not None:
            return got[0], FALL
        if self.marks is not None:
            if low.startswith("get") and not vals and (at := self._piece(low[3:], v0)):
                return at, FALL
            if low in _GET_MARK or low in _HAS_MARK:
                got = self._marked(n, low, one if v0 not in (METHOD, BEAN) else v0)
                return (None if got is None else (FULL if got else EMPTY) if low in _GET_MARK else YES if got else NO), FALL
        if fam == "js" and self.marks is not None and self.marks.meta is not None and low in ("get", "getall", "getallandoverride", "getallandmerge") and rl.split(".")[-1].endswith("reflector"):
            s = "".join(self.t(n).split())
            args = A_split(s[s.find("(", len("".join(root.split())) + len(low)) + 1:-1])
            return self.marks.worn(args[0].strip("'\""), "".join(args[1:])) if len(args) > 1 else None, FALL
        if isinstance(v0, Worn) and low == "includes" and len(vals) == 1:                         # permissions.includes(Permission.Public)
            s = "".join(self.t(self._parts(n)[2][0]).split()).strip("'\"`")
            return YES if s in v0 else NO if s.replace(".", "").replace("_", "").isalnum() and (s[:1].isupper() or s in str(one)) else None, FALL
        if isinstance(v0, Shape) and not v0.has(name):       # resp.get("error") · result.key?(:error) · data.update(…)
            if low in ("get", "fetch", "dig") and vals:
                got = v0.at(key.lstrip(":"))
                return (self._is(self.asked > self.was, vals[1] if got is EMPTY and len(vals) > 1 else got) if len(vals) < 3 else None), FALL
            if low in ("has", "has_key", "key?", "has_key?", "include?", "hasownproperty") and vals:
                return {True: YES, False: NO}.get(v0.has(key.lstrip(":"))), FALL
            if root in self.env and low not in ("keys", "values", "items", "to_json", "tostring", "map", "filter", "find", "includes", "join", "foreach", "some", "every", "each", "copy", "slice"):
                self.env[root] = v0.put("…", None)
        if low in ("array_key_exists", "key_exists") and len(vals) > 1 and isinstance(vals[1], Shape):
            return {True: YES, False: NO}.get(vals[1].has(key)), FALL
        if self.edge and rl in ("nextresponse", "response"):
            return (HAND if low == "next" or low == "rewrite" and not any(w in self.t(n).lower() for w in ("login", "signin", "sign-in", "auth", "40")) else REPLY), FALL
        if self.edge and not root and low in ("redirect", "error", "permanentredirect", "redirecttosignin"):                    # SvelteKit 의 redirect(303, '/login') 은 예외를 던진다
            return None, STOP
        if fam == "go" and (rl in ("errors", "fmt", "status", "xerrors") and low in ("new", "errorf", "error", "wrap", "wrapf") or name[:3] == "New" and low.endswith(("error", "err")) or name[:3] == "Err" and name[3:4].isupper()):
            return FULL, FALL
        # 멈추는 것
        if low in ("raise", "abort", "panic", "throw") and not root or low in ("abort", "throw") and fam in ("php", "js"):
            return None, THROW
        if low in ("abort_if", "abort_unless", "throw_if", "throw_unless") and vals:
            k = truth(one)
            stop = None if k is None else k == low.endswith("_if")
            return None, FALL if one is PICK else FALL | THROW if stop is None else THROW if stop else FALL
        if low == "in_array" and len(vals) > 1 and isinstance(vals[1], tuple) and isinstance(one, Lit):
            return YES if one in vals[1] else NO, FALL
        if low in ("includes", "contains", "include?") and isinstance(v0, tuple) and isinstance(one, Lit) and all(isinstance(x, Lit) for x in v0):
            return YES if one in v0 else NO, FALL            # ['GET', 'HEAD'].includes(req.method)
        if self.method and low in ("getmethod", "method") and not vals and rl.split(".")[-1].lstrip("$") in ("request", "req", "servletrequest", "httpservletrequest", "getrequest()"):
            return Lit(self.method), FALL                    # request.getMethod()
        if self.method and isinstance(v0, Lit) and isinstance(one, Lit) and low in ("matches", "equals", "equalsignorecase"):
            return YES if v0.upper() == one.upper() else NO, FALL
        if self.method and low in ("ismethod", "is_method", "isget", "ispost") and len(vals) < 2:                  # Laravel $request->isMethod('get') · HttpMethods.IsGet(…)
            return YES if (low[2:] if low in ("isget", "ispost") else str(one or "").lower()) == self.method.lower() else NO, FALL
        if low in ("exit", "die", "wp_die", "auth_redirect") and not root or self.ci and not root and low in ("redirect", "show_error", "show_404") or hl in ("os.exit", "log.fatal", "log.fatalf", "sys.exit", "process.exit") or low == "abortwith":
            return None, STOP
        if low in _REFUSES.get(fam, ()) and not self.box.callee(self.fn, n):
            return self._mine(None), THROW if self.world != "member" else FALL
        if fam == "java" and low in _MAY and root and not self.box.callee(self.fn, n) or \
                fam == "php" and low in ("isregistered", "isnamed", "isanon", "isallowed", "isallowedany") and rl.endswith(("getuser()", "getauthority()", "$user", "->user", "$wguser")):
            return self._mine(YES if low == "isanon" else NO), FALL
        if fam == "php" and len(vals) < 2 and not self.box.callee(self.fn, n) and (low in ("isgranted", "denyaccessunlessgranted") and key.startswith(("ROLE_", "IS_AUTHENTICATED")) and "ANONYMOUS" not in key or
                                                                               low in ("has_role", "hasrole") and any(w in rl for w in ("auth", "security", "user"))):          # Symfony · PHPixie: 로그인하지 않은 사람에게는 어떤 역할도 없다
            return self._mine(NO), THROW if low[0] == "d" and self.world != "member" else FALL
        if fam == "js" and low in ("userid", "user") and rl == "meteor" and not vals:
            return self._mine(EMPTY), FALL
        if fam == "ruby" and low in _GONE and root in ("", "self") and (not self.page or low == "halt"):
            return None, STOP
        if self.event and low in ("setresponse", "setcontroller"):                                # Symfony: 응답을 넣어 주면 처리 함수는 돌지 않는다
            return None, STOP
        if fam == "java" and low == "halt" and root in ("", "spark.spark"):                       # Spark 의 halt(401)
            return None, STOP
        if fam == "ruby" and low.startswith("authenticate_or_request_with"):
            return None, FALL | STOP if self.world == "member" else STOP
        if fam == "go" and name.startswith("Abort"):
            return None, STOP
        if fam == "go" and (low == "value" and len(vals) == 1 and self._in_ctx(n, self._parts(n)[2]) or vals and of_ctx(name, root) and not self.box.callee(self.fn, n)):
            return self._mine(EMPTY), FALL                   # r.Context().Value(userKey) · jwtauth.FromContext(ctx)
        if fam == "go" and vals and "§담은." + key.strip("\"'`").rpartition(".")[2] in self.env and low in ("get", "mustget", "locals", "getstring", "getint", "getint64", "getuint"):          # 앞 함수가 주소의 번호로 찾아 담았다 (placed)
            return None, FALL
        if fam == "go" and name == "MustGet":                # gin: 앞에서 넣어 두지 않았으면 panic. db 처럼 늘 넣어 두는 것은 있다고 본다
            return None, THROW if who(key) and self._mine(EMPTY) is EMPTY else FALL
        if fam in ("java", "python") and root.startswith("super") and low == self.fn["name"].lower():
            return (YES, FALL) if low == "prehandle" else (None, FALL | GO | STOP | THROW)
        if v0 is ANON and low in _ANON_SAYS:                 # 로그인하지 않은 사용자를 나타내는 객체 (Django · Flask-Login)
            return self._mine(_ANON_SAYS[low]), FALL
        if v0 == () and fam == "python" and low in ("filter", "all", "exclude", "order_by", "values_list", "only", "exists", "first", "last", "count"):
            return {"exists": NO, "first": EMPTY, "last": EMPTY, "count": 0}.get(low, ()), FALL
        if fam == "python" and low in ("getattr", "hasattr") and not root and one in (HAND, TASK) and len(vals) > 1 and isinstance(vals[1], Lit) and vals[1][:1] != "_" and vals[1] not in ("view_class", "cls", "actions", "initkwargs"):
            return (None if self.marks is None else YES if self.marks.on(str(vals[1]), METHOD) else NO), FALL                 # getattr(view_func, 'login_exempt', False)
        if fam == "python" and low == "getattr" and not root and len(vals) > 1 and isinstance(vals[1], Lit) and key.rpartition(".")[2] == "settings":             # getattr(settings, 'OPEN_PATHS', [])
            consts, segs = self.box.consts, ["settings", str(vals[1])]
            v = consts.value(self, segs) if consts.find(self.fn, segs) else vals[2] if len(vals) > 2 and isinstance(vals[2], (Lit, tuple)) else None
            if v is not None:
                return v, FALL
        if fam == "python" and low == "get" and rl.endswith("view_functions"):                     # app.view_functions.get(request.endpoint)
            return TASK, FALL
        # 참·거짓을 묻는 것
        subj = one if vals else v0
        if low in _IS_NULL or low in _IS_EMPTY or low in _IS_FULL:
            got = self._ask(low, subj)
            if got is not None:
                return got, FALL
        if low in ("check", "guest") and (rl.lstrip("\\") in ("auth", "auth()") or rl.startswith("auth(")):
            return self._mine(NO if low == "check" else YES), FALL
        if low in _ASK_NO and (fam == "ruby" and not root or rl in ("req", "request", "this.req") or low == "is_user_logged_in") and not (self.box.callee(self.fn, n) if root else self.box.named(self.fn, name)):
            return self._mine(NO), FALL
        if low in _HAS and not A.is_address(head.rpartition(".")[0]) and who(key, "header" in hl) and (not self.page or self.box.secret(hl, key.lower())) and any(w in hl for w in ("session", "header", "cookie", "request")):
            there = self.world == "fake" and "session" not in hl
            if low == "trygetvalue" and (m := next((c for a in n.children if a.type == "argument_list" for c in a.named_children[1:]), None)) is not None:
                self.env[self.t(m).split()[-1]] = self._mine(EMPTY, there)
            return self._mine(YES if there else NO), FALL
        if low in _FORMAT and (subj in (BLANK, FAKE, MADE) or one in (EMPTY, BLANK, FAKE, MADE) and isinstance(one, str) or v0 in (BLANK, FAKE, MADE)):
            return (PICK if FAKE in (subj, one, v0) or MADE in (subj, one, v0) else NO), FALL
        if low in _EQUAL and (vals and (v0 is not None or len(vals) > 1 or root)):
            pair = (v0, one, root, key) if len(vals) == 1 else (one, vals[1], key, "")
            if any(isinstance(x, str) and x in (EMPTY, BLANK, FAKE) for x in pair[:2]):
                got = self._same(pair[0], pair[1], "==", pair[2], pair[3])
                return (got or NO), FALL
            if MADE in pair[:2]:
                if low in _EQUAL_SAFE:
                    self.miss = self.asked
                    return NO, FALL
                return self._same(pair[0], pair[1], "==", pair[2], pair[3]), FALL
        if low in ("len", "strlen", "count", "sizeof", "size", "length") and subj in (BLANK, PIECES, FAKE, MADE):
            return {BLANK: 0, PIECES: 1}.get(subj, PICK), FALL
        if isinstance(one, Lit) and (got := self.box.consts.asked.call(self, low, head, one))[0]:                  # config('gate.open') · viper.GetStringSlice("auth.open") · os.getenv('OPEN')
            v = vals[1] if got[1] is None and len(vals) > 1 and isinstance(vals[1], (Lit, tuple)) and not node(vals[1]) else got[1]
            return v, FALL
        # 누구인지 알려 주는 값을 읽는 것
        if low == "getsession":
            return (self._mine(EMPTY), FALL) if key == "false" else (self._mine(EMPTY), FALL) if fam == "js" and not self.box.named(self.fn, name) else None
        if low == "basicauth" and fam == "go" and not vals:  # user, pass, ok := r.BasicAuth()
            return self._mine(EMPTY, True), FALL
        if self.page and vals and (root or name[:1].islower()) and _is_me(name, root) and not self.box.callee(self.fn, n):          # security.authenticatedUsers.from(req) · getAuthenticatedUser(req)
            return self._mine(EMPTY), FALL
        if (low in _NOBODY or low in _NOBODY_OF.get(fam, ())) and not self.box.named(self.fn, name):
            return self._mine(EMPTY), FALL
        if low in _READ and (got := self._read(low, hl, rl, key, vals)) is not None:
            return got, FALL
        if low in ("user", "id") and fam == "php" and not vals and (rl.lstrip("\\") in ("auth", "auth()", "$request", "request()", "$this") or rl.startswith("auth(") or rl.endswith("->auth")):
            return self._mine(EMPTY), FALL
        if fam == "ruby" and low.startswith("current_") and not root and not self.box.named(self.fn, name):
            return self._mine(EMPTY), FALL
        if fam == "java" and isinstance(one, Lit) and low in ("getinitparameter", "getproperty", "getrequiredproperty"):                    # config.getInitParameter("excludes") · env.getProperty("auth.open")
            filled = self.box.consts.filled
            v = filled.param(self.fn, one) if low == "getinitparameter" else filled.cast(filled.setting(self.fn["repo"], self.fn["file"], one), False)
            if v is not None or len(vals) > 1 and isinstance(vals[1], Lit):
                return (vals[1] if v is None else v), FALL
        if fam == "java" and recv_name and not vals and low.startswith("get") and not self.box.callee(self.fn, n):         # props.getPermitAll(): Lombok 이 만드는 것
            v = self.box.consts.filled.named(self.fn, [recv_name, name + "()"])
            if v is not None:
                return v, FALL
        # 값의 성질이 그대로인 것
        if low == "split" or low == "explode":
            s = vals[1] if low == "explode" and len(vals) > 1 else v0 if v0 is not None else one
            if s in (BLANK, FAKE, MADE, PIECES):
                return {BLANK: PIECES, MADE: MADE}.get(s, FAKE), FALL
        if low == "ofnullable":
            return (SKIP if one is EMPTY else one), FALL
        if low in ("orelsethrow", "orelse", "orelseget") and v0 in (FAKE, MADE, FULL):
            return v0, FALL
        if self.sock and recv_name and low in _HANGS and (recv_name in self.given or recv_name.lower() in _SOCKETS):
            self._hang()
            return None, FALL
        if self.sock and (not vals and low in ("getprincipal", "getuserprincipal") or vals and not self.box.callee(self.fn, n) and (_is_me(name, root) or S.auth_like(name)) and not low.startswith(("on", "set", "is", "has"))):
            return self._mine(EMPTY), FALL                   # const user = await authenticate(req)
        if self.sock and vals and (low in ("verify", "verifyasync", "verifyidtoken", "verifysessioncookie") and not self.box.callee(self.fn, n) or fam == "python" and low == "decode" and rl == "jwt" and len(vals) > 1 and not self._unsigned(n)):
            f, member = next((v for v in reversed(vals) if node(v)), None), self.world == "member"           # 토큰을 어디서 꺼냈든 로그인하지 않은 쪽에게는 맞는 것이 없다
            self._mine(None)
            self.miss = self.miss if member else self.asked
            if f is not None:                                # jwt.verify(token, KEY, (err, user) => …): 나머지 일은 그 안에서 한다
                return None, self.body(f, [EMPTY, FULL] if member else [FULL, EMPTY])
            return (FULL, FALL) if member else (None, THROW)
        if low == "jwtverify" and self.world != "member" or low == "protect" and self.edge and rl.split("(")[0] == "auth":    # @fastify/jwt: 없거나 틀리면 예외 · Clerk 의 auth.protect()
            return self._mine(None), THROW if self.world != "member" else FALL
        if low in _SAME_KIND or low == "parse" and root == "JSON":
            s = v0 if v0 in (EMPTY, BLANK, FAKE, MADE) else one
            if low == "loads" and fam == "python" and isinstance(s, str) and s in (EMPTY, BLANK, FAKE):
                if s is not FAKE or not rl.rsplit(".", 1)[-1].lstrip("_c") in _PLAIN_LOADS:              # URLSafeSerializer(KEY).loads(token) · signing.loads(token): 서명이 틀리면 예외
                    self.miss = self.asked
                    return None, THROW
            if s is FAKE and (low in _UNPACK or low == "parse" or low == "from" and any(w in self.t(n) for w in ("base64", "hex"))):
                s = MADE
            if isinstance(s, str) and s in (EMPTY, BLANK, FAKE, MADE):
                if s is EMPTY:                               # str(None) 은 "None" 이다
                    s = FULL if low in ("str", "string", "valueof") and fam in ("python", "js", "java") else BLANK if fam in ("php", "ruby") else EMPTY
                elif s is BLANK and low == "firstordefault":
                    s = EMPTY
                return s, FALL
        if low in ("decode", "jwtdecode", "jwt_decode") and vals and (fam == "js" and rl in ("", "jwt", "jsonwebtoken") or fam == "java" and root == "JWT" or fam == "python" and self._unsigned(n)):
            if one in (FAKE, MADE) and isinstance(one, str):                       # 서명을 확인하지 않고 풀기만 한다
                return MADE, FALL
            if one in (EMPTY, BLANK) and isinstance(one, str):
                return EMPTY, FALL if fam == "js" and low == "decode" else THROW
        if fam == "python" and low in ("update_wrapper", "wraps", "csrf_exempt") and node(one) or fam == "go" and low == "handlerfunc" and node(one):
            return one, FALL
        return None

    def _listed(self, n, low: str, vals: list, v0) -> tuple | None:
        """정해진 목록과 글을 다루는 부르기 → (값,). 아니면 None"""
        args = n.child_by_field_name("arguments")
        if args is not None and args.type == "generator_expression" and low in ("any", "all"):              # any(request.path.startswith(p) for p in OPEN)
            loop, body = next((c for c in args.named_children if c.type == "for_in_clause"), None), args.child_by_field_name("body")
            tests = [c for c in args.named_children if c.type == "if_clause"]
            items = self._items(self._quiet(loop.child_by_field_name("right"))) if loop is not None and body is not None and not tests else None
            if items is None or sum(c.type == "for_in_clause" for c in args.named_children) > 1:
                return None
            got, keep = [], (dict(self.env), dict(self.alias))
            for x in items:
                self._bind(loop.child_by_field_name("left"), x)
                got.append(self._quiet(body) if x is not None else None)
            self.env, self.alias = keep
            return (self._which(low, items, got),)
        row = v0 if isinstance(v0, tuple) else vals[0] if vals and isinstance(vals[0], tuple) and not node(v0) else None
        if isinstance(row, (Pair, A.Found)) or row is None and low not in _SAME_ROW and low not in ("split", "explode", "compile", "mustcompile", "regexp", "toregex"):
            return None
        if row is not None and low in _SOME_OF | _ALL_OF | _NONE_OF | _THOSE | _FIRST_OF | {"contains"}:
            f = next((a for a, v in zip(self._parts(n)[2], [*vals, None, None]) if a.type == "method_reference" or node(v)), None)
            items = self._items(row)
            if f is not None and items is not None:
                f = next((v for v in vals if node(v)), f)
                got = [None if x is None else self._apply(f, x) for x in items]
                w = self._which("any" if low == "contains" else low, items, got)
                return (w,) if w != () or low in _THOSE else None
        if isinstance(v0, tuple) and not isinstance(v0, Shape) and not vals:
            if low == "get" and self.fam == "csharp":        # config.GetSection("Auth:Open").Get<string[]>()
                return (v0,)
            if low in ("findany", "findfirst"):
                return (SKIP if not v0 else FULL if None not in v0 else None),
            if low in ("count", "size", "length", "isempty", "empty?", "any?", "any"):
                k = None if None in v0 else len(v0)
                return (k if low in ("count", "size", "length") else None if k is None else YES if (k == 0) == (low in ("isempty", "empty?")) else NO),
        texts = [v for v in vals if isinstance(v, (Lit, Rx))]
        if low in _SAME_ROW:
            if isinstance(v0, tuple) and not vals:
                return (v0,)
            if vals and len(texts) == len(vals) and (low not in ("from", "collect", "sorted", "values", "tuple", "list", "set") or len(vals) > 1):
                return (tuple(texts),)                       # List.of("/login", "/docs")
            if len(vals) == 1 and isinstance(vals[0], tuple) and not isinstance(vals[0], (Pair, Shape)):
                return (vals[0],)                            # Arrays.asList(OPEN) · new HashSet<>(…)
            if vals and all(isinstance(v, tuple) and not isinstance(v, (Pair, Shape)) for v in [*vals, *([v0] if isinstance(v0, tuple) else [])]) and low in ("concat", "array_merge"):
                return (tuple(x for v in [*([v0] if isinstance(v0, tuple) else []), *vals] for x in v),)
        if low in ("split", "explode"):                      # "/login,/docs".split(",") · explode(',', $open) · strings.Split(open, ",")
            two = texts if len(texts) == 2 and len(vals) == 2 and not isinstance(v0, Lit) else ()
            whole = v0 if isinstance(v0, Lit) else two[low == "explode"] if two else None
            by = str(two[low != "explode"]) if two else str(texts[0]) if texts else next((self.t(c).strip("'/") for c in (args.named_children if args is not None else ())), "") if len(vals) == 1 else ""
            by = by.replace("\\\\s", "").replace("\\s", "").strip("*+? /")               # split(/\s*,\s*/)
            if whole is not None and by in (",", ";", "|", ":"):
                return (tuple(Lit(x.strip()) for x in whole.split(by) if x.strip()),)
        if low in ("compile", "mustcompile", "regexp", "toregex") and (texts[:1] or isinstance(v0, Lit)):
            return (Rx(texts[0] if texts else v0),)
        return None

    def _addressed(self, n, low: str, head: str, rl: str, key: str, vals: list, v0) -> tuple | None:
        """요청 주소를 읽거나 견주는 부르기 → (값,). 아니면 None"""
        if v0 in (METHOD, BEAN) and not vals and low in ("getname", "getsimplename"):          # hm.getMethod().getName() · hm.getBeanType().getSimpleName()
            return (Route(self.here.name) if v0 is METHOD else Route(self.here.cls) if low == "getsimplename" else None),
        if self.fam == "java" and low == "getcontextpath" and not vals:
            return (Lit(self.here.ctx) if self.here.ctx else BLANK),
        if self.fam == "php" and low in ("param", "getparam") and key in ("controller", "action", "namespace") and "header" not in rl:              # $request->param('namespace') == 'App\\Admin\\'
            return (Route(self.here.space) if key == "namespace" and self.here.space else None if key == "namespace" else A.named(self.here, key, "param", ["request", "param", key], "php")),
        if self.fam == "php" and vals and (low in ("routeis", "currentroutenamed") or low == "named" and "route" in rl or low == "is" and rl.lstrip("\\") == "route") and self.here.end:          # $request->routeIs('open.*')
            return (self._at(*A.call("is", "request", Route(self.here.end), vals, "php"), vals),)
        if not vals and (at := A.read(self.here, head, self.fam, self.reply)) is not None:
            return (at,)
        if self.edge and "." not in head and (pats := self.box.matchers(self.fn, head)):
            got, said = A.among(Route(self.here.path), pats)
            return self._at(got, pats.get(said, ""), pats.values()),
        if self.fam == "php" and low in ("is", "fullurlis") and vals and rl.lstrip("\\$").rstrip("()") in ("request", "this.request", "req"):               # Laravel $request->is('login', 'api/*')
            return (self._at(*A.call("is", "request", Route(self.here.path), vals, "php"), vals),)
        if low == "segment" and key.isdigit() and vals:      # $request->segment(1)
            segs = [s for s in self.here.path.split("/") if s]
            i = int(key) - 1
            return ((EMPTY if i >= len(segs) else None if "\x00" in segs[i] or "\x01" in segs[i] else Lit(segs[i])) if "\x01" not in "".join(segs[:i + 1]) else None),
        if not (isinstance(v0, (Route, A.Found)) or any(isinstance(v, Route) for v in vals)):
            return None
        got = A.call(low, self.t(self._parts(n)[1]).strip() if self._parts(n)[1] is not None else "", v0, vals, self.fam, "".join(self.t(n).split()))
        if got is None:
            return None
        v, said = got if not isinstance(got, A.Found) else (got, "")
        if isinstance(v, tuple) and not isinstance(v, A.Found):                               # uri.split("?")[0]
            return (Shape((str(i), x, True) for i, x in enumerate(v)),)
        return (self._at(v, said, [*vals, v0]) if low not in A.PLAIN else v),

    @staticmethod
    def _piece(name: str, v):
        """handler 에서 꺼낸 것: getMethod() · getBeanType() · method.declaringClass"""
        if name in ("resourcemethod", "resourceclass"):      # JAX-RS 의 ResourceInfo
            return METHOD if name == "resourcemethod" else BEAN
        if v is TASK and name in ("method", "beantype", "bean") or v is METHOD and name in ("declaringclass", "kotlinfunction", "method") or v is BEAN and name in ("class", "javaclass"):
            return BEAN if name not in ("method", "kotlinfunction") else METHOD
        return None

    def _marked(self, n, low: str, at):
        """이 표시가 붙어 있는가: getMethodAnnotation(LoginRequired.class) · isAnnotationPresent(X::class.java) · findAnnotation<X>()"""
        s = "".join(self.t(n).split())
        s = s[s.lower().rfind(low):]
        for end in (".class", "::class", ">("):
            i = s.find(end)
            if i > 0:
                j = i
                while j and (s[j - 1].isalnum() or s[j - 1] in "_."):
                    j -= 1
                if "metadata" in low:
                    return self.marks.on(s[j:i].split(".")[-1].removesuffix("Attribute"), EITHER)
                return self.marks.on(s[j:i].split(".")[-1], METHOD if "methodannotation" in low else at if at in (METHOD, BEAN) else None)
        return None

    def _unsigned(self, n) -> bool:
        """PyJWT: jwt.decode(t, options={"verify_signature": False})"""
        s = "".join(self.t(n).split()).replace("'", '"')
        return '"verify_signature":False' in s or "verify=False" in s

    def _read(self, low: str, hl: str, rl: str, key: str, vals: list):
        """session.get('uid') · request.getHeader("Authorization") 처럼 이름을 주고 꺼내는 것"""
        fam, place = self.fam, hl.rsplit(".", 1)[0] if "." in hl else ""
        if self.page and not self.box.secret(low if low in _READ - {"get", "pull", "input"} and low.startswith(("header", "cookie", "getheader", "getcookie", "getparam", "param", "query", "form", "postform")) else place or low, key.lower()):
            return None
        if low in ("attribute", "headers") and (fam != "java" or low == "attribute" and "session" not in place or not vals):           # Spark: request.session().attribute("uid") · request.headers("X-Token")
            return None
        if fam == "go" and low in _KEPT and place in ("c", "ctx", "gc", "context", "ginctx") and len(vals) == 1:                         # gin 의 c.GetString("uid"): 앞에서 넣어 두지 않았으면 빈 값
            return self._mine({"getstring": BLANK, "getbool": NO}.get(low, 0)) if who(key) else None
        if low == "session" and not place:                   # Laravel session('uid')
            return self._mine(EMPTY) if who(key) and len(vals) == 1 else None
        if low == "get" and not (any(w in place for w in ("session", "header", "cookie", "meta", "args", "param", "query", "locals")) or place in ("c", "ctx") or place.endswith((".get", ".post", ".form")) or fam == "js" and place in ("req", "request")):
            return None
        if low == "param" and fam != "go" or low != "bearertoken" and not who(key, "header" in low or "header" in place or place.endswith("meta")) or low in ("query", "header", "cookie") and not place and fam != "php":
            return None
        if len(vals) > (2 if low in ("getcookie", "get_signed_cookie") else 1) and not (len(vals) == 2 and vals[1] in (EMPTY, BLANK)):          # 기본값이 있다
            return None
        client = fam == "go" and low == "get" and (key.lower() == "authorization" or "-" in key)             # Fiber 의 c.Get 은 헤더, gin 의 c.Get 은 앞에서 넣어 둔 값이다
        kept = not client and ("session" in place or low in ("getattribute", "sessionattribute", "userdata", "locals", "getint32", "getint", "get_secure_cookie", "get_signed_cookie") or low == "getstring" and "session" in hl or low == "get" and place in ("c", "ctx") and fam == "go")
        blank = fam == "go" and not kept and low != "cookie" or len(vals) == 2 and vals[1] is BLANK
        return self._mine(BLANK if blank else EMPTY, not kept)
