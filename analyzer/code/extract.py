"""tree-sitter 기반 언어별 사실(fact) 추출기.

파일 하나에서 다음을 뽑는다.
  functions : 함수/메서드 (파라미터, 어노테이션/데코레이터, 지역 대입 정보 포함)
  calls     : 호출 지점 (호출 대상 이름, 수신자, 인자 분석, 라인)
  classes   : 클래스 (상속/구현, 필드 타입, 어노테이션)
  routes    : 프레임워크 라우트 등록 (Express, Laravel, Django urls 등 '호출'로 등록되는 것)

어노테이션/데코레이터 기반 라우트(Spring, NestJS, FastAPI 등)는 functions 의
annotations 를 보고 graph 단계에서 판단한다.
"""
from __future__ import annotations

import itertools
import re
import traceback
from pathlib import Path

import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_php
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from ..common import TooLong, to_utf8, within
from . import bangs, charset, checks, counts, each, fnvars, reach, turned, typed, unroll
from .made import BORN
from .pathrules import listed, outside, texts_of

_LANGS = {
    "java": Language(tree_sitter_java.language()),
    "python": Language(tree_sitter_python.language()),
    "php": Language(tree_sitter_php.language_php()),
    "typescript": Language(tree_sitter_typescript.language_typescript()),
    "tsx": Language(tree_sitter_typescript.language_tsx()),
    "javascript": Language(tree_sitter_javascript.language()),
}
try:                                    # 모바일: Kotlin(Android/Spring Kotlin), Swift(iOS/Vapor)
    import tree_sitter_kotlin
    _LANGS["kotlin"] = Language(tree_sitter_kotlin.language())
except Exception:  # noqa: BLE001
    pass
try:
    import tree_sitter_swift
    _LANGS["swift"] = Language(tree_sitter_swift.language())
except Exception:  # noqa: BLE001
    pass
EXT_TO_LANG = {
    ".java": "java", ".py": "python", ".php": "php", ".phtml": "php", ".inc": "php",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
}
if "kotlin" in _LANGS:
    EXT_TO_LANG.update({".kt": "kotlin", ".kts": "kotlin"})

if "swift" in _LANGS:
    EXT_TO_LANG[".swift"] = "swift"
_PARSERS: dict[str, Parser] = {}

# 외부 입력(source) 패턴: 표현식 텍스트에 대해 검사
_SWIFT_SRC = (r"\.queryItems\b|\bqueryItems\b|\burl\.(query|path|fragment|absoluteString|host)\b|\.webpageURL\b|"
              r"UIPasteboard\.general\.(string|url|items)|\bmessage\.body\b|\.text\b(?=\s*(\?\?|!|$|[,)]))|"
              r"\boptions\[\.(sourceApplication|annotation)\]|\bopenURLContexts\b|\buserInfo\[|"
              r"\breq\.(query|parameters|content|body|headers|cookies)\b|\brequest\.(query|parameters|content|body)\b|"
              r"URLComponents\(|\bdeepLink\w*|\blaunchOptions\[")
SOURCE_PATTERNS = {
    "java": re.compile(r"\.(getParameter|getParameterValues|getParameterMap|getHeader|getHeaders|getQueryString|"
                       r"getInputStream|getReader|getCookies|getRequestURI|getPathInfo|getPart|getParts|"
                       r"getOriginalFilename|getStringExtra|getIntExtra|getBooleanExtra|getBundleExtra|getParcelableExtra|"
                       r"getSerializableExtra|getStringArrayExtra|getQueryParameter|getQueryParameters|getDataString|getText|"
                       r"getPrimaryClip)\s*\(|\b(intent|getIntent\(\))\.(extras|data|dataString)\b|"
                       r"\b(request|req|serverRequest|sr)\.(queryParam|queryParams|pathVariable|pathVariables|bodyToMono|"
                       r"bodyToFlux|formData|multipartData|headers)\s*\(|"
                       r"\bcall\.(request\.(queryParameters|headers|cookies|uri|path\(\))|parameters|receive\w*)\b|"
                       r"\bcall\.receive\w*\s*[<(]|"
                       r"\b(ctx|context)\.(queryParam|queryParams|formParam|formParams|pathParam|body|bodyAsClass|header|cookie|"
                       r"uploadedFile|queryParamMap|formParamMap|bodyAsBytes)\s*[(<]|"
                       r"\b(ctx|rc|routingContext)\.(request\(\)\.(getParam|getHeader|params|formAttributes|getFormAttribute)|"
                       r"pathParam|queryParam|body\(\)\.(asString|asJsonObject|asPojo)|getBodyAsJson|getBodyAsString|getBodyAsJsonArray)\s*\(|"
                       r"\.(bindFromRequest|asFormUrlEncoded)\s*\(|\brequest(\(\))?\.body\(\)\.as\w+\s*\(|"
                       r"\breq\.(queryParams|params|body|headers|cookie|splat|queryMap)\s*\("),
    "swift": re.compile(_SWIFT_SRC),
    "php": re.compile(r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|\$request->(input|get|query|post|all|"
                      r"file|cookie|header|json|getContent|getPayload|toArray|string|integer|boolean|validated|safe)\s*\(|"
                      r"\bfilter_input(_array)?\s*\(\s*INPUT_(GET|POST|COOKIE|REQUEST|SERVER)\b|"
                      r"\$this->input->(get|post|cookie|get_post|post_get|server)\s*\(|"
                      r"\bRequest::(input|get|query|all)\s*\(|\binput\s*\(|\brequest\(\s*['\"]|\brequest\(\)->|"
                      r"->request->(getGet|getPost|getVar|getJSON|getRawInput|getPostGet|getGetPost|getFile|getCookie)\s*\(|"
                      r"->(query|request|files|cookies|headers|attributes)->(get|all)\s*\(|\$request->getContent\(|"
                      r"->request->(get|post|param|params|query|getWrap|getParam|getParams|getQuery|getPost|cookie|header|data|input|file|files)\s*\(|"
                      r"\$(req|request)->(param|params|getParam|getParams|getQuery|getPost|getParsedBody|getQueryParams|getUploadedFiles|getBodyParam|getBodyParams|getQueryParam|getRequiredParam|getRequiredBodyParam|getRequiredQueryParam)\s*\(|"
                      r"\bTools::(getValue|getAllValues)\s*\(|\$request->get_(param|params|json_params|body_params|query_params|url_params|file_params|body|header|headers)\s*\(|"
                      r"->(getRequest\(\)|_request|request)->(getParam|getParams|getPost|getPostValue|getQuery|getQueryValue|getContent|getRawBody|getCookie|getHeader|getHeaderLine|getParsedBody|getQueryParams|"
                      r"getBodyParam|getBodyParams|getQueryParam|getRequiredParam|getRequiredBodyParam|getRequiredQueryParam|getUploadedFile|getUploadedFiles|getFiles|getData)\s*\(|"
                      r"\bDrupal::request\(\)->(request|query|cookies|headers|files|getContent)\b|"
                      r"->(_getParam|_getAllParams|getRequestParameter)\s*\(|->params\(\)->from(Post|Query|Route|Files|Header)\s*\(|"
                      r"->request->(post|get|request|cookie|files|data|query|bodyParams|queryParams)\b(?!\s*\()|(?<![\w>$:])I\(\s*['\"]|"
                      r"->input->(getString|getInt|getUint|getFloat|getCmd|getWord|getRaw|getHtml|getArray|getVar|post|get|json)\b|"
                      r"\b(JRequest|Input|Request)::(getVar|getString|getCmd|getWord|getInt|input|get|post|all|only|query|json)\s*\("),
    "python": re.compile(r"\brequest\.(args|form|values|json|data|files|cookies|headers|GET|POST|body|"
                         r"query_params|path_params|get_json|COOKIES|META|FILES|view_args|full_path|path|url|referrer|"
                         r"environ|get_data|stream|query_string|match_info|rel_url|query|forms|params|"
                         r"post|multipart|media|get_media|get_param\w*|bounded_stream|content|raw_args|"
                         r"query_arguments|body_arguments|arguments)\b|\binput\s*\(|"
                         r"\bself\.(get_argument|get_arguments|get_body_argument|get_query_argument|get_cookie|"
                         r"get_secure_cookie|get_json_body|path_kwargs|path_args)\s*\(|\bself\.request\.(body|arguments|"
                         r"query_arguments|body_arguments|files|headers|uri|query|path)\b|"
                         r"\b(req|request)\.(get_param\w*|get_header|media|get_media|bounded_stream|params|cookies)\b|"
                         r"\bself\.(kwargs|request\.(GET|POST|data|query_params|FILES))\b|"
                         r"\bself\.path\.(split|partition|find|startswith|replace)\b|\b(urlparse|urlsplit)\(\s*self\.path\b|"
                         r"\bself\.rfile\.read|\bself\.headers(\[|\.get\()|"
                         r"\benviron(\[\s*|\.get\(\s*)[\"'](QUERY_STRING|PATH_INFO|REQUEST_URI|HTTP_(?!PROXY)\w+|wsgi\.input|CONTENT_\w+)[\"']|"
                         r"\bcurrent_request\.(json_body|raw_body|query_params|uri_params|headers|to_dict)\b|[fF]orm\.\w+\.data\b"),
    "js": re.compile(r"\b(req|request|ctx\.request|ctx)\.(query|body|params|headers|cookies|files|file|url|"
                     r"originalUrl|path|get|param|hostname|ip)\b|location\.(search|hash|href|pathname)|"
                     r"document\.(URL|cookie|referrer|documentURI)|window\.location|URLSearchParams|process\.argv|"
                     r"\bevent\.(body|queryStringParameters|pathParameters|headers|multiValueQueryStringParameters)\b|"
                     r"\brequest\.(json|formData|text)\(\)|searchParams\.get\(|nextUrl\.searchParams|"
                     r"\$route\.(query|params)|useSearchParams\(|useParams\(|route\.snapshot|queryParamMap|"
                     r"\brequest\.payload\b|\bmatchedData\s*\(|\b(readBody|readValidatedBody|readRawBody|readFormData|readMultipartFormData|getQuery|getValidatedQuery|getRouterParams?)\(\s*event\b|"
                     r"window\.name|\bmsg\.payload\b|\b(req|request)\.(file|files)\b|\bfile\.(buffer|originalname|path)\b|"
                     r"\bformData\.(get|getAll)\s*\(|\brequest\.(qs|validateUsing|only|except)\s*\(|\brequest\.input\(\s*['\"][^'\"()]*['\"]\s*\)|"
                     r"(Body|Json|JSON|Payload)(Data|Text|String|Raw|Json|JSON|Sync|Async)?\(\s*(req|request|ctx\.req)\b"),
}
# 파일에 그 틀이 보일 때만 입력원으로 보는 것: 같은 이름이 다른 틀에서는 입력이 아니다 (gin 의 c.GetString 은 미들웨어가 넣어 둔 값이고 argparse 의 parse_args 는 명령줄이다)
ONLY_IF = {
    # 라이믹스/XE 의 Context::get('x') 는 요청 값이다. 서버가 채우는 이름(logged_info …)은 뺀다. 그 클래스는 이름공간이 없다: 라라벨 · Hyperf 의 Context 는 서버가 담아 둔 값이다
    "php": [((b"Context::",), (b"\\Context;", b"\\Context as ", b"\\Context\\{", b"Illuminate\\", b"Hyperf\\"), r"\bContext::getRequestVars\(|\bContext::get\(\s*['\"](?!logged_info|is_logged|module_info|grant|site_module_info|lang_type|layout_info|current_mid_url|current_url|request_uri|oDocument|member_info)"),
            ((b"MediaWiki", b"wgRequest", b"SpecialPage", b"ApiBase"), r"(\$wgRequest|\$request|\$req|\$r|getRequest\(\))->(getVal|getText|getRawVal|getArray|getValues|getQueryValues|getPostValues)\(|->extractRequestParams\("),
            ((b"Flight",), r"\bFlight::request\(\)->(data|query|cookies|files|body|getBody|url)\b"),
            ((b"October\\", b"Cms\\Classes", b"Winter\\", b"Backend\\Classes", b"System\\Classes"), r"(?<![\w>:$])(post|get)\(\s*['\"]"),
            ((b"TYPO3\\",), r"\bGeneralUtility::_(GP|GET|POST|GPmerged)\(|->request->(getArgument|getArguments)\("),
            ((b"Nette\\",), r"->getHttpRequest\(\)->(getPost|getQuery|getFile|getCookie|getHeader|getRawBody)\("),
            ((b"Base::instance", b"$f3"), r"->get\(\s*['\"](GET|POST|REQUEST|COOKIE|PARAMS|BODY|FILES)\b"),
            ((b"MOODLE_INTERNAL", b"moodle", b"config.php"), r"\b(required_param|optional_param|required_param_array|optional_param_array)\((?![^()]*\bPARAM_(INT|BOOL|FLOAT|ALPHA|ALPHANUM|ALPHAEXT|ALPHANUMEXT|SAFEDIR|SAFEPATH|COMPONENT|PLUGIN|AREA|SEQUENCE|USERNAME|LANG|STRINGID|PERMISSION|CAPABILITY)\b)")],
    "python": [((b"reqparse",), r"\bparse_args\(\s*\)"),
               ((b"import web",), r"\bweb\.(input|data)\("),
               ((b"flask_restx", b"flask_restplus"), r"(?<=ns)\.payload\b|(?<=api)\.payload\b"),
               ((b"request.vars", b"request.post_vars", b"request.get_vars"), r"\brequest\.(vars|post_vars|get_vars)\b"),
               ((b"import streamlit", b"from streamlit"), r"\bst\.(sidebar\.)?(text_input|text_area|chat_input|file_uploader|query_params|experimental_get_query_params)\b")],
    "js": [((b"grpc",), r"\bcall\.request\b"), ((b"firebase-functions",), r"\brequest\.data\b")],
    "go": [((b"beego",), r"(?<!viper)(?<!config)(?<!conf)(?<!cfg)\.(GetString|GetStrings|GetFile|GetFiles|ParseForm|BindJSON|BindForm)\(|"
                         r"\.Ctx\.Input\.(RequestBody|Query|Param|Params|Header|Cookie|URI|URL|CopyBody|Data)\b"),
           ((b"websocket",), r"\.(ReadMessage|ReadJSON)\(")],
    "ruby": [((b"WEBrick",), r"\breq(uest)?\.(query|query_string|body|header|cookies|unparsed_uri)\b")],
    "csharp": [((b"System.Web.UI",), r"(?<=\w)\.(Text|SelectedValue)\b"),          # 글자만 보여 주는 칸(lblTotal.Text)은 _shown_only 가 뺀다
               ((b"FastEndpoints",), r"\b(Route|Query|Form)<[^<>()]*>\s*\(")],
}
_MERGED: dict = {}


def _typed_in(src: bytes) -> tuple:
    """코틀린 앱에서 화면의 입력 칸을 담은 이름들: val user = findViewById<EditText>(R.id.user) · lateinit var user: TextInputEditText → user.text 는 화면에 적은 글이다"""
    names = {}
    for ln in src.split(b"\n"):
        if b"EditText" not in ln or len(ln) > 400 or ln.lstrip().startswith((b"import", b"//", b"*", b"/*")):
            continue
        s = ln.decode("utf-8", errors="replace")
        for at in s.split("EditText")[:-1]:
            head = at.rstrip("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ").rstrip()
            if head[-1:] == ":":                             # user: EditText
                names["".join(head[:-1].replace("(", " ").replace(",", " ").split()[-1:])] = 1
        if m := re.search(r"\b(?:val|var) +(\w+)", s):
            names[m.group(1)] = 1
    names = [x for x in names if x.isidentifier()]
    return (r"\b(" + "|".join(sorted(names)) + r")(\?|!!)?\.text\b",) if 0 < len(names) < 60 else ()


def source_re(family: str, src: bytes):
    """이 파일에서 바깥 입력으로 볼 표현"""
    base = SOURCE_PATTERNS.get(family) or SOURCE_PATTERNS["java"]
    more = tuple(row[-1] for row in ONLY_IF.get(family, ()) if any(m in src for m in row[0]) and not (len(row) > 2 and any(m in src for m in row[1])))
    if family == "kotlin" and b"EditText" in src:
        more += _typed_in(src)
    if not more:
        return base
    if (family, more) not in _MERGED:
        _MERGED[(family, more)] = re.compile("|".join([base.pattern, *more]))
    return _MERGED[(family, more)]


# AI 모델의 답변: 대화 상대나 모델이 읽은 글(웹 쪽 · 메일 · 문서)이 답변을 조종할 수 있으므로 바깥에서 온 값이다 (프롬프트 인젝션 → 안전하지 않은 출력 처리)
LLM_ANSWER = (r"\.choices\[\s*0\s*\]!?\??\.(message|delta|text)\b|\.function!?\??\.arguments\b|\.output_text\b|\.tool_calls\b|"
              r"\b(llm|ai|assistant|gpt|claude|gemini)(_output|_response|_answer|_reply|_completion|Output|Response|Answer|Reply|Completion)\b")
LLM_ASK = {"python": r"(llm|LLM|[cC]hain|agent_executor|chat_model|language_model|query_engine|chat_engine)\.(invoke|ainvoke|predict|apredict|run|arun|complete|acomplete|call|acall|"
                     r"generate|agenerate|chat|achat|query)\s*\(|\bmodel_(output|response|completion)\b",
           "js": r"(llm|LLM|[cC]hain|[cC]hatModel|languageModel|[aA]gentExecutor)\.(invoke|call|predict|run|generate)\s*\(|\b(generateText|generateObject)\s*\(|\bmodel\.generateContent\s*\(",
           "java": r"\b(chatClient|chatModel|chatLanguageModel|languageModel|openAiService|openAiClient)\.(prompt|call|generate|chat)\s*\(|\baiMessage\(\)|\bAiMessage\b",
           "go": r"\.Choices\[\s*0\s*\]\.(Message|Delta|Text)\b|\.Function\.Arguments\b|([lL]lm|LLM)\.(Call|GenerateContent|GenerateFromSinglePrompt)\s*\(",
           "csharp": r"\.(InvokePromptAsync|GetChatMessageContentAsync|GetChatMessageContentsAsync|CompleteChatAsync)\s*\(",
           "php": r"->choices\[0\]->"}
_ANSWER = re.compile("|".join([LLM_ANSWER, *LLM_ASK.values()]))


def is_answer(src: str) -> bool:
    """이 입력원이 AI 모델의 답변인가"""
    return "choices" in src or _ANSWER.search(src) is not None


for _l in ("python", "js", "java", "php"):
    SOURCE_PATTERNS[_l] = re.compile(SOURCE_PATTERNS[_l].pattern + "|" + LLM_ANSWER + "|" + LLM_ASK[_l])
SOURCE_PATTERNS["kotlin"] = re.compile(SOURCE_PATTERNS["java"].pattern +      # 같은 JVM API + Kotlin 속성 접근
                                       r"|\b\w*(EditText|Edit|Input|Field)\.text\b|\b(et|edt|input)[A-Z]\w*\.text\b")
# 수신자 자체가 위험한 값인 호출 (Path(x).read_text(), zipfile.ZipFile(upload).extractall())
_RECV_SINK_NAMES = {"exists", "is_file", "is_dir", "stat", "glob", "rglob", "mkdir", "resolve", "lstat", "samefile", "chmod",
                    "symlink_to", "format", "format_map", "read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink", "rmdir", "touch",
                    "iterdir", "rename", "replace", "extractall", "extract",
                    "html_safe", "constantize", "safe_constantize"}          # Ruby: params[:x].html_safe / .constantize

TEXT_LIMIT = 300
SLOW = 120                                               # 파일 하나를 읽는 데 이만큼(초) 걸리면 그만두고 사각지대에 적는다. 보통 0.01초, 1MB 짜리도 몇 초다
# 인자가 없어도 상수(또는 외부 입력과 무관)를 돌려주는 흔한 호출
_CONST_CALLS = {"currentTimeMillis", "nanoTime", "now", "randomUUID", "uuid4", "uuid1", "time", "today", "Date", "getTime",
                "toString", "length", "size", "count", "len", "str", "int", "dict", "list", "set", "tuple", "object",
                "emptyList", "emptyMap", "newArrayList", "newHashMap", "ArrayList", "HashMap", "StringBuilder",
                "getClass", "getSimpleName", "hashCode", "trim", "toLowerCase", "toUpperCase", "lower", "upper",
                "strip", "isEmpty", "build", "builder", "create", "getInstance", "getLogger", "Logger", "logger",
                "random", "Math", "Object", "Array", "Map", "Set", "Promise", "Symbol", "require", "getcwd", "cwd",
                "datetime", "date", "uuid", "UUID", "gettempdir", "mkdtemp", "tempfile", "getpid"}
# 값을 '쌓는' 호출: 수신자 변수에 인자가 더해지는 것으로 본다 (sb.append(x), list.add(x), m.put(k, v), arr.push(x))
from .consteval import UNKNOWN as _CE_UNKNOWN, decide as _ce_decide, evaluate as _ce_eval, literal_value as _ce_lit

# 컬렉션 순서 연산 (list 인덱스 / map 키 정밀 추적용)
_COLL_OPS = {"add", "addLast", "addFirst", "push", "put", "remove", "clear", "set", "append", "insert", "pop", "offer",
             "poll", "unshift", "shift", "addAll", "putAll", "extend", "putIfAbsent", "removeFirst", "removeLast"}
# 제어 영역: 이 노드의 자식들은 서로 다른 실행 영역 (if 의 then/else, switch case, try/catch, 반복 본문 ...)
_CONTROL = {"if_statement", "else_clause", "elif_clause", "switch_expression", "switch_statement", "switch_block",
            "switch_block_statement_group", "switch_rule", "switch_case", "switch_default", "switch_body", "case_clause",
            "for_statement", "enhanced_for_statement", "for_in_statement", "for_of_statement", "foreach_statement",
            "while_statement", "do_statement", "try_statement", "catch_clause", "except_clause", "finally_clause",
            "lambda_expression", "arrow_function", "function_expression", "lambda", "conditional_expression",
            "ternary_expression", "if_expression", "when_expression", "when_entry", "guard_statement", "match_statement",
            "case_block", "try_expression", "catch_block", "with_statement", "colon_block", "else_if_clause",
            "expression_switch_statement", "type_switch_statement", "select_statement", "try_with_resources_statement",          # Go · 자바
            "if", "unless", "elsif", "case", "when", "while", "until", "for", "conditional", "case_match", "in_clause",            # 루비
            "if_modifier", "unless_modifier", "while_modifier", "until_modifier", "rescue_modifier"}
# 문장들과 갈래가 한 마디 안에 나란히 있는 것: 문장끼리는 한 영역이다
_MIXED = {"begin", "body_statement", "do_block", "block_body"}
_RESCUES = {"rescue", "ensure", "else"}
_MUTATORS = {"set", "setAttribute", "append", "add", "addAll", "push", "unshift", "put", "putAll", "extend", "insert", "update", "setdefault",
             "appendLine", "concat_", "addElement", "offer", "addLast", "addFirst", "push_back", "write", "writelines"}


_MORE_MUT = {"csharp": frozenset(("Add", "AddRange", "Append", "AppendLine", "AppendFormat", "AppendJoin", "Insert", "InsertRange", "Push", "Enqueue", "TryAdd", "AddOrUpdate", "Write", "WriteLine", "UnionWith")),
             "go": frozenset(("WriteString", "WriteRune", "WriteByte", "Write", "PushBack", "PushFront", "Store")),
             "ruby": frozenset(("store", "merge!", "concat", "prepend", "replace", "insert", "<<")),
             "kotlin": frozenset(("appendLine", "plusAssign")), "php": frozenset(("prepend", "merge", "offsetSet"))}


def _walk_type(n, ty: str):
    st = list(n.children)
    while st:
        x = st.pop(0)
        if x.type == ty:
            yield x
            continue
        if x.type in ("match_statement",):
            continue
        st.extend(x.children)


JSP_EXT = {".jsp", ".jspx", ".jspf", ".tag"}
_JSP_TAG = re.compile(r"<%(--.*?--|@.*?|!.*?|=.*?|.*?)%>", re.S)
_JSP_HEADER = ("public class _jsp { public void _jspService(HttpServletRequest request, HttpServletResponse response, "
               "JspWriter out, HttpSession session, ServletContext application, PageContext pageContext, Object page) "
               "throws Exception {")


def jsp_to_java(src: bytes) -> bytes:
    """JSP 를 Java 로 변환 (HTML 은 공백으로 바꿔 줄 번호 유지). <%= e %> → out.print(e); <% code %> → code"""
    t = src.decode("utf-8", errors="replace")
    out, imports, pos = [], [], 0

    def blank(x):
        return re.sub(r"[^\n]", " ", x)
    for m in _JSP_TAG.finditer(t):
        out.append(blank(t[pos:m.start()]))
        body = m.group(1)
        if body.startswith("--"):
            out.append(blank(m.group(0)))
        elif body.startswith("@"):
            for imp in re.findall(r"import\s*=\s*[\"']([^\"']+)[\"']", body):
                imports += [x.strip() for x in imp.split(",") if x.strip()]
            out.append(blank(m.group(0)))
        elif body.startswith("!"):
            out.append("  " + body[1:] + "  ")
        elif body.startswith("="):
            out.append("  out.print(" + body[1:] + ");")
        else:
            out.append("  " + body + "  ")
        pos = m.end()
    out.append(blank(t[pos:]))
    lines = "".join(out).split("\n")
    lines[0] = "".join(f"import {x};" for x in imports) + _JSP_HEADER + lines[0]
    return ("\n".join(lines) + "\n}}\n").encode("utf-8")


def lang_of(path: Path) -> str | None:
    if path.suffix.lower() in JSP_EXT:
        return "java"
    lang = EXT_TO_LANG.get(path.suffix.lower())
    if lang == "javascript" and _vendor_js("/" + path.as_posix().lower()):
        return None
    return lang


# 함께 배포되는 외부 라이브러리/번들 JS (분석 시간 폭증 + 라이브러리 내부 오탐): 압축본, GWT 캐시, 워커/번들,
# 정적 자원 폴더 아래 libs/vendor/compress (calibre-web cps/static/js/libs 에서 40분+ 걸림)
_VENDOR_END = (".min.js", "-min.js", ".cache.js", ".bundle.js", ".worker.js", "-worker.js", ".nocache.js", "-all.js")
_SERVED = frozenset(("static", "public", "assets", "resources", "webapp", "wwwroot", "web"))
_VENDORED = frozenset(("lib", "libs", "vendor", "vendors", "thirdparty", "third_party", "third-party", "bower_components", "plugins", "compress", "external", "dist"))


def _vendor_js(path: str) -> bool:
    if path.endswith(_VENDOR_END) or "/src-min-noconflict/" in path or "/src-noconflict/" in path:          # Ace 편집기의 배포본
        return True
    dirs = path.split("/")[1:-1]
    at = next((i for i, d in enumerate(dirs) if d in _SERVED), None)
    return at is not None and any(d in _VENDORED for d in dirs[at + 1:])


_OPEN = ("mit license", "mit licence", "under the mit", "under mit", "license: mit", "licensed mit", "mit licensed", "license mit", "(mit)", "dual licensed", "jquery.org/license", "bsd license", "bsd-3-clause",
         "bsd-2-clause", "opensource.org/licenses", "@license", "gpl license", "under the gpl", "lgpl")


def copied_js(rel: str, src: bytes) -> bool:
    """화면과 함께 내려주는 폴더에 넣어 둔 라이브러리 사본인가: 앞머리 주석에 파일 이름과 같은 이름 · 버전 · 오픈소스 사용 조건이 모두 적혀 있다"""
    dirs = rel.lower().split("/")
    if not any(d in _SERVED or d in ("www", "htdocs") for d in dirs[:-1]):
        return False
    t = src[:3000].decode("utf-8", "replace").lstrip("\ufeff \t\r\n;").lower()
    if t.startswith("/*"):
        t = t.split("*/")[0]
    else:
        t = "\n".join(itertools.takewhile(lambda x: x.strip().startswith("//"), t.split("\n")))
    if not any(w in t for w in _OPEN) or not re.search(r"\d\.\d", t):
        return False
    name = dirs[-1].rsplit(".", 1)[0]
    said = "".join(ch for ch in t if ch.isalpha())
    core = max(re.findall(r"[a-z]+", name) or [""], key=len)
    return len(core) > 3 and core in said or len(name) > 1 and "".join(ch for ch in name if ch.isalpha()) in said


def minified_js(src: bytes) -> bool:
    """줄이 매우 길고 평균 줄 길이가 큰 JS = 압축/번들 산출물"""
    head = src[:400_000]
    lines = head.split(b"\n")
    if not lines:
        return False
    longest = max(len(x) for x in lines)
    if longest > 5000 and len(head) / len(lines) > 300:
        return True
    # 스타일 글이 여러 줄로 섞인 번들: 평균은 짧아도 글의 절반이 넘는 긴 줄에 함수가 빼곡하다 (긴 자료 한 줄이 든 보통 소스와 다르다)
    long = [x for x in lines if len(x) > 5000]
    return sum(map(len, long)) > len(head) / 2 and sum(x.count(b"function") + x.count(b"=>") for x in long) >= 50


def _parser(lang: str) -> Parser:
    p = _PARSERS.get(lang)
    if p is None:
        p = _PARSERS[lang] = Parser(_LANGS[lang])
    return p


def _t(node: Node | None, src: bytes) -> str:
    if node is None:
        return ""
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def flat(s: str) -> str:
    """여러 줄에 걸친 체인을 한 줄로: ESAPI ↵ .encoder() ↵ .x → ESAPI.encoder().x"""
    return "".join(x.strip() for x in s.split("\n")) if "\n" in s else s


def _strip_quotes(s: str) -> str:
    s = s.strip()
    m = re.match(r"^[rRbBuU]{1,2}(?=[\"'])", s)      # 파이썬 r"..." / b'...'
    if m:
        s = s[m.end():]
    if len(s) >= 2 and s[0] in "\"'`" and s[-1] == s[0]:
        return s[1:-1]
    return s


_CONST_NAME = re.compile(r"^[A-Z][A-Z0-9_]+$")


def _unquoted(text: str) -> str:
    """따옴표로 묶은 글을 뺀 나머지"""
    out, q = [], ""
    for ch in text:
        if q:
            q = "" if ch == q else q
        elif ch in "\"'`":
            q = ch
        else:
            out.append(ch)
    return "".join(out)


def _starts_twice(ct: str) -> bool:
    """'/' 로 시작하는지와 '//' 로 시작하는지를 함께 묻는가"""
    return ("starts" in ct.lower() or "hasprefix" in ct.lower()) and any(w in ct for w in ("'//", '"//', "'\\\\", '"\\\\'))


_JS_FN = frozenset(("arrow_function", "function_expression", "function", "generator_function"))


class FileExtractor:
    def __init__(self, repo: str, rel: str, lang: str, src: bytes):
        self.repo, self.rel, self.lang, self.src = repo, rel, lang, bangs.fixed(src, lang)
        self._cuts: charset.Cut | None = None                # 글자를 거르는 식을 읽는 것 (처음 쓸 때 만든다)
        self.family = "js" if lang in ("typescript", "tsx", "javascript") else "c" if lang == "cpp" else lang
        self.lines = src.decode("utf-8", errors="replace").splitlines()
        self.functions: list[dict] = []
        self.calls: list[dict] = []
        self.classes: list[dict] = []
        self.routes: list[dict] = []
        self.mounts: list[dict] = []     # 라우터 prefix 선언 / 마운트 / 그룹 (graph 에서 전체 경로 계산)
        self._router_vars: set[str] = set()
        self._ids: dict = {}                                 # 함수 번호 → 이 파일에서 몇 번 나왔나
        self._js_tables: dict = {}       # 맨 위에 적은 배열 (라우트 표)
        self._source_re, self._kept_at = source_re(self.family, src), set()
        self._fn_stack: list[dict] = []
        self._checks = checks.Checks(self) if self.family != "c" else None          # 값을 확인한 뒤에 쓰는 자리
        self._vars = fnvars.FnVars(self) if self.family != "c" else None          # 변수에 담아 두거나 인자로 넘긴 함수
        self._cls_stack: list[dict] = []
        self._cs_own: list[set] = []                         # C#: 지금 읽는 클래스들의 속성 이름
        self._pending_decorators: list[dict] = []
        self._ctl: list[int] = []
        self._begun = 0                                      # 지금 읽는 문장이 시작하는 곳
        self._state_setters: dict[str, str] = {}
        self.plain = False                                   # 라우터를 따라가는 일은 빼고 읽는다 (그 일이 실패한 파일)

    # ------------------------------------------------------------------ util
    def code_line(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].strip()[:TEXT_LIMIT]
        return ""

    def new_function(self, name: str, node: Node, params: list[str], kind: str = "function",
                     annotations: list[dict] | None = None, param_types: dict | None = None,
                     param_annos: list[list[str]] | None = None) -> dict:
        cls = self._cls_stack[-1]["name"] if self._cls_stack else ""
        line = node.start_point[0] + 1
        fid = f"{self.repo}::{self.rel}::{(cls + '.') if cls else ''}{name}@{line}"
        nth = self._ids[fid] = self._ids.get(fid, 0) + 1
        if nth > 1:                                          # 한 줄에 같은 이름의 콜백이 둘: xs.Where(x => …).Select(y => …)
            fid += f"~{nth}"
        fn = {
            "id": fid, "repo": self.repo, "file": self.rel, "lang": self.lang, "name": name, "cls": cls,
            "line": line, "end_line": node.end_point[0] + 1, "params": params, "kind": kind,
            "annotations": annotations or [], "param_types": param_types or {},
            "param_annos": param_annos or [[] for _ in params],
            "assigns": {}, "local_types": {}, "has_body": True, "_ctl0": len(self._ctl), "_node": node,
        }
        ret = self._ret_type(node)
        if ret:
            fn["ret"] = ret
        if self.family not in ("js", "c", "swift") and (held := self._holds(node, fn)):
            fn["holds"] = held
        self.functions.append(fn)
        if kind == "anon" and self._vars is not None:
            self._vars.made[self.cid(node)] = fid
        if self._cls_stack:
            self._cls_stack[-1]["methods"].append(fid)
        return fn

    def _keep(self, fn: dict, held: list) -> None:
        """생성자가 받은 것을 같은 이름의 필드에 담는다. held = [(이름, 그 이름이 적힌 마디)]"""
        self._fn_stack.append(fn)
        for name, n in held:
            self.add_assign("this." + name, n, n.start_point[0] + 1)
        self._fn_stack.pop()

    def _born(self, node: Node, held: list, types: dict, end: Node | None = None) -> dict:
        """받는 자리를 클래스 이름 옆에 적은 생성자: class Job(val cmd: String) · record Job(String cmd) · @dataclass. held = [(이름, 마디, 필드가 되는가)]"""
        fn = self.new_function(BORN.get(self.lang, "<init>"), node, [h[0] for h in held], kind="method", param_types=types)
        fn["end_line"] = (end or node).end_point[0] + 1 if end is not None or len(held) == 0 else held[-1][1].end_point[0] + 1
        self._keep(fn, [h[:2] for h in held if h[2]])
        return fn

    _FOLDS = frozenset(("binary_operator", "binary", "interpolation"))
    _GENERICS = frozenset(("Value", "GetValue", "Get", "Field", "GetFieldValue", "ToObject", "Deserialize", "DeserializeObject", "ReadFromJsonAsync", "Parse"))

    def _generic(self, n: Node):
        """q.Value<int>("x"): 꺾쇠에 적은 형이 곧 돌려주는 형인 부르기"""
        fnode = n.child_by_field_name("function")
        nm = (fnode.child_by_field_name("name") or fnode) if fnode is not None else None
        if nm is None or nm.type != "generic_name" or nm.named_child_count != 2 or _t(nm.named_children[0], self.src) not in self._GENERICS or nm.named_children[1].named_child_count != 1:
            return None
        return typed.core(_t(nm.named_children[1].named_children[0], self.src), "csharp")

    _TYPES = frozenset(("user_type", "nullable_type", "function_type"))
    _PARAMS = frozenset(("function_value_parameters", "formal_parameters", "parameter_list", "parameters", "class_parameters"))

    def _holds(self, node: Node, fn: dict) -> dict:
        """받는 자리마다 값이 정해지는 형 · 꼴 (typed.py). 돌려주는 형은 "()". param_types · ret 에 적힌 이름과 같으면 적지 않는다"""
        out = {}
        box = node.child_by_field_name("parameters") or next((c for c in node.named_children if c.type in self._PARAMS), None)
        for p in box.named_children if box is not None else ():
            ty = p.child_by_field_name("type") or next((c for c in p.named_children if c.type in self._TYPES), None)
            got = typed.core(_t(ty, self.src), self.family) if ty is not None else None
            if got == 1 and p.type in ("spread_parameter", "variadic_parameter_declaration") and _t(ty, self.src) in ("byte", "char"):
                got = 0
            if got != 1 and (left := typed.shaped(p, self.src, self.family, self._cut(p))) is not None:
                got = [left]
            if got is None:
                continue
            for nm in p.children_by_field_name("name") or [c for c in p.named_children if c.type in ("identifier", "variable_declarator")][:1]:
                name = _t(nm.child_by_field_name("name") or nm, self.src).lstrip("$*")
                if got != fn["param_types"].get(name):
                    out[name] = got
        rt = next((x for w in ("return_type", "returns", "result", *(("type",) if self.family == "java" else ())) if (x := node.child_by_field_name(w)) is not None), None)
        if rt is None and self.family == "kotlin":
            rt = next((c for c in node.named_children if c.type in self._TYPES), None)
        if rt is not None and (got := typed.core(_t(rt, self.src), self.family)) and got != fn.get("ret"):
            out["()"] = got
        return out

    def _enum(self, node: Node) -> None:
        """이 파일이 정한 열거형의 이름. 클래스로는 적지 않는다"""
        if self._fn_stack and (nm := node.child_by_field_name("name")) is not None:
            self._fn_stack[0].setdefault("enums", []).append(_t(nm, self.src))

    def _field_holds(self, cls: dict, name: str, ty: Node | None, around: Node | None) -> None:
        """클래스의 칸에 적은 형 · 꼴"""
        got = typed.core(_t(ty, self.src), self.family) if ty is not None and self.family != "js" else None
        if got != 1 and around is not None and (left := typed.shaped(around, self.src, self.family, self._cut(around))) is not None:
            got = [left]
        if got is not None and got != cls["fields"].get(name):
            cls.setdefault("holds", {})[name] = got

    _WRAPPERS = re.compile(r"^(Promise|Observable|Optional|Mono|Flux|Future|CompletableFuture|Awaitable|"
                           r"Coroutine|Maybe|Single|Callable)\s*[<\[](.*)[>\]]$")
    _NO_TYPE = {"void", "any", "unknown", "none", "never", "object", "mixed", "self", "static", "string", "number",
                "boolean", "int", "long", "float", "double", "str", "bool", "dict", "list", "array", "iterable",
                "string[]", "char", "byte", "short", "null", "undefined", "integer"}

    @classmethod
    def clean_type(cls, t: str) -> str:
        t = (t or "").strip().lstrip(":").replace("->", "").strip().lstrip("?").strip("'\" ")
        for _ in range(3):
            m = cls._WRAPPERS.match(t)
            if not m:
                break
            t = m.group(2).split(",")[-1].strip() if m.group(1) == "Coroutine" else m.group(2).strip()
        t = t.split("|")[0].strip()
        t = re.sub(r"<.*>|\[.*\]", "", t).strip()
        t = t.split(".")[-1].split("\\")[-1].strip()
        return "" if t.lower() in cls._NO_TYPE or not re.match(r"^[A-Za-z_]\w*$", t) else t

    def _ret_type(self, node: Node) -> str:
        if node.type == "method_declaration" and self.family == "java":
            t = node.child_by_field_name("type")
        else:
            t = node.child_by_field_name("return_type")
        return self.clean_type(_t(t, self.src)) if t is not None else ""

    _CALL_TYPES = {"method_invocation", "call", "call_expression", "function_call_expression", "member_call_expression",
                   "scoped_call_expression", "nullsafe_member_call_expression", "object_creation_expression",
                   "new_expression"}

    def _unwrap(self, n: Node | None) -> Node | None:
        while n is not None:
            if n.type in ("await_expression", "await"):
                kids = n.named_children
                n = kids[0] if kids else None
            elif n.type in self._HULLS and (inner := self._peel(n)) is not None:
                n = inner
            else:
                break
        return n

    # 형만 달리 읽는 껍데기. 벗겨도 값과 이름이 그대로다
    _HULLS = frozenset(("parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "type_assertion", "type_assertion_expression", "cast_expression",
                        "unary_expression", "postfix_unary_expression"))

    def _peel(self, n: Node) -> Node | None:
        """껍데기를 한 겹 벗긴 마디: (o) · o as T · o satisfies T · <T>o · o! · o!! · (T) o · o.(T). 껍데기가 아니면 None"""
        ty, kids = n.type, [c for c in n.named_children if c.type != "comment"]
        if ty in ("as_expression", "satisfies_expression", "non_null_expression"):
            return kids[0] if kids else None
        if ty == "parenthesized_expression":
            return kids[0] if len(kids) == 1 else None
        if ty == "type_assertion":
            return kids[-1] if kids else None
        if ty == "type_assertion_expression":
            return n.child_by_field_name("operand")
        if ty == "cast_expression":                          # (int) x 는 값이 바뀐다
            return n.child_by_field_name("value") if self.family in ("java", "csharp") and not self._call_name(n)[0] else None
        return kids[0] if self.family in ("kotlin", "csharp") and kids and n.child_count == 2 and n.children[1].type in ("!!", "!") else None

    def _core(self, n: Node | None) -> Node | None:
        """껍데기를 모두 벗긴 마디"""
        while n is not None and n.type in self._HULLS and (inner := self._peel(n)) is not None:
            n = inner
        return n

    def _bare(self, n: Node | None) -> str:
        """이름을 적은 글에서 형 단언을 벗긴다: (o as Opts).cmd · ((Opts) o).cmd · o.(*Opts).cmd · o!.cmd → o.cmd"""
        text = _t(n, self.src)
        if n is None or "(" not in text and "!" not in text:
            return text
        rest = []
        while True:
            n = self._core(n)
            kids = n.named_children
            if n.type not in self._MEMBERS and n.type not in self._PICK or len(kids) < 2:
                break
            rest.append(self.src[kids[0].end_byte:n.end_byte].decode("utf-8", "replace"))
            n = kids[0]
        return _t(n, self.src) + "".join(reversed(rest))

    def _cast_to(self, n: Node | None) -> list[str]:
        """이 식을 무슨 클래스로 보고 쓰는가: ((Calm) o) · (o as Calm) · o.(*store.Calm) → ["store", "Calm"]. (o as Calm).inner → ["", "Calm", "inner"]. 적지 않았으면 []"""
        rest: list[str] = []
        while n is not None:
            ty = n.type
            if ty in self._HULLS:
                inner = self._peel(n)
                if inner is None:
                    return []
                kind = n.named_children[-1] if ty in ("as_expression", "satisfies_expression") else n.named_children[0] if ty == "type_assertion" else n.child_by_field_name("type")
                pkg, _, name = ("" if kind is None or kind == inner else _t(kind, self.src).strip("<>*?& ").split("<")[0]).rpartition(".")
                if name.isidentifier() and (name[:1].isupper() or self.family == "go" and name not in ("string", "bool", "int", "int64", "float64", "any", "error")):
                    return [pkg, name, *reversed(rest)]
                n = inner
            elif ty in self._MEMBERS and len(n.named_children) >= 2 and len(rest) < 4:
                rest.append(_t(n.named_children[-1], self.src).lstrip("?."))
                n = n.named_children[0]
            else:
                break
        return []

    @staticmethod
    def cid(n: Node) -> str:
        return f"{n.start_byte}:{n.end_byte}"

    _NUM_CAST = {"int", "long", "short", "byte", "double", "float", "integer", "bool", "boolean"}

    def _call_name(self, n: Node) -> tuple[str, list[tuple[Node, str]]]:
        """호출 노드면 (이름, [(자식노드, 'recv'|'args')]) 반환, 아니면 ("", [])."""
        ty = n.type
        f = n.child_by_field_name
        if self.family in ("kotlin", "swift"):
            r = self._call_name_mobile(n)
            return r if r is not None else ("", [])
        if self.family in ("go", "csharp", "ruby", "c"):
            return self._call_name_more(n)
        if ty == "method_invocation":
            return _t(f("name"), self.src), [(f("object"), "recv"), (f("arguments"), "args")]
        if ty == "object_creation_expression" and self.family == "java":
            return _t(f("type"), self.src).split("<")[0].split(".")[-1], [(f("arguments"), "args")]
        if ty in ("call", "call_expression", "new_expression"):
            fnode = f("function") or f("constructor")
            args = f("arguments")
            if fnode is not None and fnode.type in ("attribute", "member_expression"):
                nm = fnode.child_by_field_name("attribute") or fnode.child_by_field_name("property")
                return _t(nm, self.src), [(fnode.child_by_field_name("object"), "recv"), (args, "args")]
            if fnode is not None and fnode.type in ("call", "call_expression"):
                return "(…)", [(fnode, "recv"), (args, "args")]      # make(q)() — 돌려받은 함수를 바로 부른다
            return _t(fnode, self.src).split(".")[-1], [(args, "args")]
        if ty == "function_call_expression":
            if f("function") is not None and f("function").type.endswith("call_expression"):
                return "(…)", [(f("function"), "recv"), (f("arguments"), "args")]
            return _t(f("function"), self.src).split("\\")[-1], [(f("arguments"), "args")]
        if ty in ("member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression"):
            return _t(f("name"), self.src), [(f("object") or f("scope"), "recv"), (f("arguments"), "args")]
        if ty == "object_creation_expression" and self.family == "php":
            nm = next((c for c in n.named_children if c.type in ("name", "qualified_name")), None)
            name = _t(nm, self.src).split("\\")[-1] if nm is not None else ""
            return (name, [(next((c for c in n.named_children if c.type == "arguments"), None), "args")]) if name in turned.MADE else ("", [])
        if ty == "cast_expression":
            t = _t(f("type"), self.src).strip("() ").lower()
            if t in self._NUM_CAST:
                return "cast:" + t, [(f("value"), "args")]
        return "", []

    # 여럿 가운데 하나를 고르는 식. 고르는 데 쓴 조건은 값으로 나오지 않는다: n ? "yes" : "no"
    _CHOOSE = {"ternary_expression": "condition", "conditional_expression": "condition", "conditional": "condition", "if_expression": "condition", "when_expression": "",
               "when_entry": "condition", "switch_expression": "condition", "match_expression": "condition", "match_conditional_expression": "conditional_expressions"}
    _BINDS = ("named_expression", "assignment_expression", "assignment", "variable_declaration", "declaration_pattern", "type_pattern", "record_pattern", "recursive_pattern",
              "var_pattern", "let_condition", "is_pattern_expression")

    def _asked(self, n: Node) -> list[Node]:
        """고르는 식에서 묻기만 하는 부분. 조건에서 이름을 붙여 갈래에서 쓰면(when (val r = f(q)) · (m := match(q))) 값이 이어지므로 남긴다"""
        if n.type == "conditional_expression" and self.family == "python":
            out = n.named_children[1:2] if len(n.named_children) == 3 else []
        elif n.type == "when_expression":
            out = [c for c in n.children if c.type == "when_subject"]
        elif n.type == "switch_expression" and self.family == "csharp":
            out = n.named_children[:1]
        elif n.type == "conditional_expression" and self.family == "php" and n.child_by_field_name("body") is None:
            out = []                                         # $a ?: "x" 는 $a 가 그대로 값이 된다
        else:
            out = n.children_by_field_name(self._CHOOSE[n.type])
        todo, left = ([n] if n.type == "switch_expression" else list(out)), 400
        while todo and left:
            x, left = todo.pop(), left - 1
            if x.type in self._BINDS:
                return []
            todo.extend(x.named_children)
        return out

    # 표에서 하나를 고르는 식: COLS[k] · COLS.get(k, "name")
    _PICK = frozenset(("subscript_expression", "subscript", "index_expression", "array_access", "element_access_expression", "element_reference"))
    _PICK_CALL = frozenset(("get", "getOrDefault", "fetch", "GetValueOrDefault", "getOrElse"))

    # 고른 것에서 정해진 메서드를 부르는 모양까지 보는 묶음: 어느 표 · 어느 자원을 다룰지를 이름으로 고른다
    _SHELVES = frozenset(("prisma", "db", "models", "orm", "database", "mongoose", "sequelize", "stripe", "tx", "trx", "repositories", "collections", "sdk"))

    def _named_by(self, node: Node) -> dict | None:
        """부를 것을 이름으로 고르는 자리 → {"of": 묶음의 글, "keys": [고르는 식], "then": 고른 것에서 부르는 정해진 이름}. 글자로 적은 이름만 있으면 None.
        stripe[a][b](…) · (api as any)[m]?.(…) · api[m].call(api, …) · prisma[t].findMany(…)"""
        f, then = self._unwrap(node.child_by_field_name("function")), ""
        if f is not None and f.type in ("member_expression", "attribute"):
            then = _t(f.child_by_field_name("property") or f.child_by_field_name("attribute"), self.src)
            f = self._unwrap(f.child_by_field_name("object"))
        keys = []
        while f is not None and f.type in ("subscript_expression", "subscript"):
            k = f.child_by_field_name("index") or f.child_by_field_name("subscript")
            if k is not None and k.type not in self._LIT_TYPES and k.type != "slice":
                keys.append(k)
            f = self._unwrap(f.child_by_field_name("object") or f.child_by_field_name("value"))
        base = flat(_t(f, self.src)) if keys else ""
        then = "" if then in ("call", "apply", "bind") else then
        if not base or len(base) > 200 or then and base.rpartition(".")[2].lower() not in self._SHELVES:
            return None
        got = [x for x in (self.analyze_expr(k) for k in keys) if x["idents"] or x["sources"]]
        return {"of": base, "keys": got, "then": then} if got else None

    # 글자로 적힌 칸 이름
    _KEY_LIT = frozenset(("string", "string_literal", "interpreted_string_literal", "raw_string_literal", "verbatim_string_literal", "encapsed_string", "simple_symbol", "hash_key_symbol", "line_string_literal"))
    _MEMBERS = frozenset(("member_expression", "attribute", "selector_expression", "member_access_expression", "navigation_expression", "field_access", "nullsafe_member_access_expression"))
    _METHODS = frozenset(("method_invocation", "member_call_expression", "nullsafe_member_call_expression", "call"))
    _KEYED_GET = frozenset(("get", "getordefault", "fetch", "getstring", "getproperty", "getattribute", "optstring", "getvalue", "getint", "getlong", "getasstring"))

    def _key(self, n: Node | None) -> str:
        """["cmd"] · [:cmd] 의 cmd. 글자로 적지 않았으면 빈 글"""
        while n is not None and n.type in ("bracketed_argument_list", "element_binding_expression", "argument", "argument_list", "arguments", "literal_element") and n.named_child_count == 1:
            n = n.named_children[0]
        if n is None or n.type not in self._KEY_LIT:
            return ""
        s = _t(n, self.src).strip("\"'`: ")
        return s if s.replace("_", "a").replace("-", "a").isalnum() else ""

    def _class_slot(self, n: Node | None) -> str:
        """PHP 의 정적 속성: Box::$req · self::$req · \\App\\Box::$req → Box::req. 클래스 이름이 적혀 있지 않으면 빈 글"""
        scope, prop = n.child_by_field_name("scope"), n.child_by_field_name("name")
        if scope is None or prop is None or prop.type != "variable_name" or not (name := _t(prop, self.src)[1:]).isidentifier():
            return ""
        if scope.type == "relative_scope":
            own = self._cls_stack[-1] if self._cls_stack else None
            cls = "" if own is None else own["name"] if _t(scope, self.src).lower() != "parent" else (own["bases"] or [""])[0]
        else:
            cls = _t(scope, self.src).split("\\")[-1] if scope.type in ("name", "qualified_name") else ""
        return f"{cls}::{name}" if cls else ""

    def _spot(self, n: Node) -> str:
        """이 이름에서 꺼내는 칸: o["cmd"] · $o->cmd · o.getCmd() · o.get("cmd") → cmd. 부르기일 수도 있는 것(루비의 o.cmd)은 뒤에 ? 를 붙인다. 칸을 고르지 않으면 빈 글"""
        p = n.parent
        while p is not None and p.type in self._HULLS and self._peel(p) == n:          # ((Opts) o).cmd · (o as Opts).cmd · o!.cmd
            n, p = p, p.parent
        if p is not None and p.type in ("argument", "arguments", "argument_list"):
            call = p.parent.parent if p.type == "argument" and p.parent is not None else p.parent
            f = call.child_by_field_name("function") if call is not None else None
            return each.KEYS if f is not None and _t(f, self.src).lstrip("\\") in each.KEY_LISTERS else ""
        if p is None or p.type not in self._PICK and p.type not in self._MEMBERS and p.type not in self._METHODS:
            return ""
        lists = each.KEY_LISTS.get(self.family, ())
        kids = [c for c in p.named_children if c.type != "comment"]
        if len(kids) < 2 or kids[0] != n:
            return ""
        if p.type in self._PICK:
            return self._key(kids[1])
        if p.type in self._METHODS:
            call, name = p, _t(p.child_by_field_name("name") or p.child_by_field_name("method"), self.src)
        else:
            name = _t(p.child_by_field_name("property") or p.child_by_field_name("attribute") or p.child_by_field_name("field") or p.child_by_field_name("name") or kids[-1], self.src).lstrip("?.")
            call = p.parent
            if call is None or call.type not in self._CALL_TYPES or not call.named_children or call.named_children[0] != p:
                return each.slot(name, self.family) if name.isidentifier() else ""
        args = call.child_by_field_name("arguments") or next((c for c in call.named_children if c.type in ("value_arguments", "arguments", "argument_list")), None)
        args = [c for c in args.named_children if c.type != "comment"] if args is not None else []
        if not args and name in lists:
            return each.KEYS
        if self.family == "php" and not args and name in ("user", "session", "getSession"):          # $request->user() · $request->session(): 보낸 칸($request->user)이 아니다
            return ("user" if name == "user" else "session") + "!"
        if self.family == "go" and (kept := self._go_kept(n, name, args, call)):
            return kept
        if not args and name[:3] in ("get", "Get") and name[3:4].isupper():
            return name[3].lower() + name[4:]
        if args and len(args) < 3 and name.lower() in self._KEYED_GET:
            return self._key(args[0].named_children[0] if args[0].type == "value_argument" and args[0].named_child_count == 1 else args[0])
        return name + "?" if self.family == "ruby" and not args and call.child_by_field_name("block") is None and name.isidentifier() else ""

    _GO_KEPT = frozenset(("Get", "MustGet", "GetString", "GetBool", "GetInt", "GetInt64", "GetUint", "GetUint64", "GetFloat64", "GetTime", "GetStringSlice", "GetStringMap", "GetStringMapString", "Locals", "Value"))

    def _go_kept(self, n: Node, name: str, args: list, call: Node) -> str:
        """앞의 미들웨어가 문맥에 담아 둔 칸: c.Get("user") · c.MustGet(userKey) · c.Locals("user") · r.Context().Value(key) → user!"""
        at, up = _t(n, self.src), call.parent
        fn = next((f for f in reversed(self._fn_stack) if at in (f.get("params") or ())), None)
        what, pkg = ((fn.get(k) or {}).get(at) or "" for k in ("param_types", "quals")) if fn is not None else ("", "")
        if name == "Context" and not args and up is not None and up.type == "selector_expression" and _t(up.child_by_field_name("field"), self.src) == "Value":
            return "ctx!" * (what in ("Request", "Context", "Ctx"))
        if name not in self._GO_KEPT or what not in ("Context", "Ctx", "RequestContext") or len(args) != 1 or (name == "Value") != (pkg == "context") or name == "Get" and pkg == "fiber":
            return ""
        self._kept_at.add(n.start_byte)                      # 머리글을 읽는 fiber 의 c.Get 과 달리 입력원이 아니다
        return (self._key(args[0]) or "ctx") + "!"

    _BOXED = frozenset(("object", "dictionary", "hash", "array_creation_expression", "object_creation_expression", "implicit_object_creation_expression", "anonymous_object_creation_expression", "composite_literal", "unary_expression", "call", "call_expression", "method_invocation"))

    def _pairs(self, n: Node) -> tuple | None:
        """부르기로 만드는 묶음 → (적히지 않은 칸도 값을 가질 수 있는가, [(칸 마디나 이름, 값 마디)]): Opts(cmd = q) · mapOf("cmd" to q) · Map.of("cmd", q) · dict(cmd=q)"""
        args = [c for c in (n.child_by_field_name("arguments") or n.named_children[-1]).named_children if c.type != "comment"]
        if self.family == "java":
            return (False, list(zip(args[::2], args[1::2]))) if _t(n, self.src).startswith("Map.of(") and args and len(args) % 2 == 0 else None
        who = _t(n.child_by_field_name("function") or n.named_children[0], self.src).rpartition(".")[2]
        if self.family == "python":
            ok = (who == "dict" or who[:1].isupper()) and all(c.type == "keyword_argument" for c in args)
            return (who != "dict", [(_t(c.child_by_field_name("name"), self.src), c.child_by_field_name("value")) for c in args]) if ok else None
        if self.family != "kotlin" or n.named_children[-1].type != "value_arguments":
            return None
        kids = [c.named_children for c in args]
        if who in ("mapOf", "mutableMapOf", "hashMapOf", "linkedMapOf"):
            ok = all(len(k) == 1 and k[0].type == "infix_expression" and k[0].named_child_count == 3 and _t(k[0].named_children[1], self.src) == "to" for k in kids)
            return (False, [(k[0].named_children[0], k[0].named_children[2]) for k in kids]) if ok else None
        return (True, [(_t(k[0], self.src), k[1]) for k in kids]) if who[:1].isupper() and all(len(k) == 2 for k in kids) else None

    def _fields(self, n: Node) -> dict | None:
        """묶음을 칸마다 나눠 읽는다 {칸: 그 칸에 넣은 식}. 펼친 것(...rest)이나 이름을 모르는 칸이 섞이면 None. "" 이 들어 있으면 적히지 않은 칸도 값을 가질 수 있다 (클래스의 객체)"""
        fam, typed, pairs = self.family, False, []
        if n.type in ("call", "call_expression", "method_invocation"):
            if fam not in ("python", "kotlin", "java") or not n.named_children or (got := self._pairs(n)) is None:
                return None
            typed, pairs, n = got[0], got[1], None
        elif fam == "go":
            n = n.named_children[0] if n.type == "unary_expression" and n.named_child_count == 1 else n
            if n.type != "composite_literal":
                return None
            typed, n = not _t(n.child_by_field_name("type"), self.src).startswith("map["), n.child_by_field_name("body")
        elif fam == "csharp":
            if (al := n.child_by_field_name("arguments")) is not None and al.named_child_count:
                return None
            typed, n = "Dictionary" not in _t(n.child_by_field_name("type"), self.src), n.child_by_field_name("initializer") or next((c for c in n.named_children if c.type == "initializer_expression"), None)
        elif n.type in ("unary_expression", "object_creation_expression"):
            return None
        for c in n.named_children if n is not None else ():
            if c.type == "comment":
                continue
            f = c.child_by_field_name
            if c.type == "shorthand_property_identifier":
                k, v = c, c
            elif c.type == "initializer_expression" and c.named_child_count == 2:              # C# 의 { "cmd", q }
                k, v = c.named_children
            elif c.type in ("pair", "keyed_element", "array_element_initializer", "assignment_expression", "keyword_argument"):
                k, v = f("key") or f("name") or f("left"), f("value") or f("right")
                if k is None and c.named_child_count == 2:
                    k, v = c.named_children
            else:
                return None
            pairs.append((k, v))
        out = {"": None} if typed else {}
        for k, v in pairs:
            while k is not None and not isinstance(k, str) and k.type == "literal_element" and k.named_child_count == 1:
                k = k.named_children[0]
            name = k if isinstance(k, str) else _t(k, self.src) if k is not None and k.type in ("identifier", "property_identifier", "shorthand_property_identifier", "field_identifier") else self._key(k)
            if not name or v is None or len(out) > 40:
                return None
            x = self.analyze_expr(v)
            out[name] = {**{k2: x[k2] for k2 in ("idents", "sources", "calls", "free")}, **{k2: x[k2] for k2 in ("free_src", "picks", "at", "dull") if x.get(k2)}, "text": x["text"][:150]}
        return out if len(out) > typed else None

    def _cut(self, n: Node) -> charset.Cut:
        if self._cuts is None:
            root = n
            while root.parent is not None:
                root = root.parent
            self._cuts = charset.Cut(self.src, self.family, self._call_name, root)
        return self._cuts

    def _texts_of(self, name: str) -> list:
        """이 함수에서 그 이름에 넣은 식들의 글"""
        return [a.get("text") or "" for a in self._fn_stack[-1].get("assigns", {}).get(name, ())] if self._fn_stack else []

    def _boxed(self, n: Node, info: dict) -> dict:
        """run({ cmd: 'ls', note: q }): 넘기는 묶음을 칸마다 나눠 적어 둔다"""
        vn = self._unwrap(n)
        if vn is not None and vn.type in self._BOXED and (info["idents"] or info["sources"]) and (own := self._fields(vn)):
            info["fields"] = own
        return info

    def _picked(self, n: Node) -> tuple | None:
        """(표, 키, 표와 키를 뺐을 때 숨길 마디들). 키에 이름이 없으면 고르는 것이 정해져 있다"""
        if n.type in self._PICK:
            kids = [c for c in n.named_children if c.type != "comment"]
            key = n.child_by_field_name("index") or n.child_by_field_name("subscript") or (kids[1] if len(kids) > 1 else None)
            return (kids[0], key, [n]) if key is not None and key.type not in self._LIT_TYPES and key.type != "slice" else None
        name, parts = self._call_name(n)
        if name not in self._PICK_CALL:
            return None
        base, args = next((c for c, k in parts if k == "recv"), None), [c for c, k in parts if k == "args" and c is not None]
        if args and args[0].type in ("arguments", "argument_list"):
            args = [c for c in args[0].named_children if c.type != "comment"]
        return (base, args[0], [base, args[0]] if len(args) > 1 else [n]) if base is not None and args and args[0].type not in self._LIT_TYPES else None

    _SAID = {"php": ("php://input",), "python": ("QUERY_STRING", "PATH_INFO", "REQUEST_URI", "HTTP_", "wsgi.input", "CONTENT_")}

    def analyze_expr(self, node: Node | None, hide=None) -> dict:
        """표현식에서 참조 식별자, 외부입력 여부, 리터럴 여부를 계산. hide: 없는 것으로 칠 마디들 (주면 표에서 고른 자리는 따로 적지 않는다)

        calls: 표현식 안의 호출마다 그 호출이 '직접' 감싸는 식별자 (sanitizer 판정용). up = 이 호출을 감싼 호출의 번호, src = 직접 감싸는 외부입력, cid = 소스 안 위치
        free : 어떤 호출에도 감싸이지 않은 식별자
        """
        if node is None:
            return {"text": "", "idents": [], "literal": True, "sources": [], "calls": [], "free": []}
        text = _t(node, self.src)
        idents: list[str] = []
        free: list[str] = []
        calls: list[dict] = []
        stack: list[tuple[Node, int | None]] = [(node, None)]
        asked: list[Node] = list(hide or ())
        picks: list[tuple] = []
        at: dict = {}                                        # 이름 → 그 이름에서 꺼내는 칸 (칸을 고르지 않고도 쓰면 "")
        mute: list[Node] = []                                # 개수 · 참거짓만 내놓는 부분 (counts.py). 이름은 적되(소유자 -1) 값이 실려 나온다고 보지 않는다
        held: list[Node] = []                                # 콜백에 하나씩 넘긴 묶음. 콜백이 그 하나를 쓰는 자리마다 옮겨 읽는다
        moved: list[tuple] = []                              # (묶음, 옮겨 읽은 자리의 소유자)
        bound: list[tuple] = []                              # (콜백이 받는 이름들, 번호 · 모아 온 것의 이름들, 콜백, 묶음)
        nums: list[Node] = []                                # 형식 글의 %d 자리에 들어가 수로 적히는 인자들
        fam = "java" if self.family == "kotlin" else self.family

        def add(name: str, owner):
            idents.append(name)
            if owner == -1:
                return
            for own, rest, cb, seq in reversed(bound):
                if cb.start_byte <= n.start_byte and n.end_byte <= cb.end_byte and (root := name.split(".")[0]) in (*own, *rest):
                    if root in own and len(moved) < 200:
                        moved.append((seq, owner))
                        stack.append((seq, owner))
                    return
            (free if owner is None else calls[owner]["idents"]).append(name)

        while stack:
            n, owner = stack.pop()
            if n is None or hide and n in hide:
                continue
            ty = n.type
            if nums and owner != -1 and n in nums:
                nums.remove(n)
                calls.append({"name": "cast:int", "recv": "", "idents": [], "text": _t(n, self.src)[:200], "up": owner, "cid": self.cid(n) + "'"})
                owner = len(calls) - 1
            if ty in self._CHOOSE and (only := self._asked(n)):
                asked += only
                stack.extend((c, owner) for c in n.children if c not in only)
                continue
            if owner != -1 and self.family != "c":
                if ty in counts.KINDS and counts.dull(n, self.src, self.family, self._call_name, self._texts_of):
                    mute.append(n)
                    owner = -1
                elif ty in counts.LOOPED:                        # [식 for 이름 in 묶음 if 조건]: 이름에 묶음을 담은 것은 따로 적힌다 (_turn)
                    mute += (off := [c for c in n.named_children if c.type in ("for_in_clause", "if_clause")])
                    stack.extend((c, -1 if c in off else owner) for c in n.named_children)
                    continue
            if hide is None and owner != -1 and len(picks) < 8 and (ty in self._PICK or ty in self._CALL_TYPES) and (one := self._picked(n)):
                picks.append(one)
            if ty in self._HULLS and (inner := self._peel(n)) is not None:                  # 적힌 형의 이름은 값이 아니다
                stack.append((inner, owner))
                continue
            if self.family in ("go", "csharp", "ruby", "c") and self._expr_more(n, add, owner, stack):
                continue
            if ty in ("navigation_suffix", "value_argument_label", "user_type", "type_arguments", "type_annotation",
                      "nullable_type", "optional_type") and self.family in ("kotlin", "swift"):
                continue                       # obj.prop 의 prop, 인자 이름표, 타입 이름은 데이터가 아님
            if ty == "navigation_expression" and self.family in ("kotlin", "swift") and n.children:
                idn = self._nav_member(n)
                if n.children[0].type in ("this_expression", "self_expression"):
                    if idn is not None:
                        add("this." + _t(idn, self.src), owner)
                    continue
                # obj.prop: 대상만 데이터로 본다 (prop 이름은 식별자가 아님)
                stack.extend((c, owner) for c in n.children if c is not idn)
                continue
            if ty == "string_content" and self.family == "kotlin":
                # "$name" 단순 템플릿은 string_content 로만 파싱됨 → 직접 식별자 추출
                prev = n.prev_sibling
                if prev is not None and prev.type == "string_content" and _t(prev, self.src).endswith("$"):
                    m = re.match(r"[A-Za-z_]\w*", _t(n, self.src))
                    if m:
                        add(m.group(0), owner)
                for m in re.finditer(r"(?<!\\)\$([A-Za-z_]\w*)", _t(n, self.src)):
                    add(m.group(1), owner)
                continue
            if ty == "member_expression" and self.family == "js":
                _o = self._core(n.child_by_field_name("object"))
                _p = n.child_by_field_name("property")
                if _o is not None and _p is not None and _o.type in ("identifier", "this") and _p.type == "property_identifier":
                    add(_t(_o, self.src) + "." + _t(_p, self.src), owner)
                    continue
            if ty in ("identifier", "variable_name", "property_identifier", "shorthand_property_identifier", "simple_identifier"):
                name = _t(n, self.src).lstrip("$")
                if ty == "property_identifier" and n.parent is not None and n.parent.type == "member_expression"                         and n.parent.child_by_field_name("property") == n:
                    obj = n.parent.child_by_field_name("object")
                    if obj is not None and obj.type == "this":
                        add("this." + name, owner)
                    continue
                if ty == "property_identifier" and n.parent is not None and n.parent.type == "pair" and n.parent.child_by_field_name("key") == n:
                    continue                       # { name: x } 의 name 은 이름표다
                if ty == "variable_name" and n.parent is not None and n.parent.type == "variable_name":
                    continue
                add(name, owner)
                if owner == -1:
                    continue
                k, old = self._spot(n), at.get(name)         # o.a + o.b → "a|b", 통째로 쓰는 곳이 섞이면 ""
                at[name] = k if old in (None, k) else "|".join(dict.fromkeys([*old.split("|"), k])) if old and k and old.count("|") < 7 else ""
                if ty == "variable_name":
                    continue
            if ty == "scoped_property_access_expression" and self.family == "php":
                if name := self._class_slot(n):              # Box::$req
                    add(name, owner)
                    if owner != -1:
                        k, old = self._spot(n), at.get(name)
                        at[name] = k if old in (None, k) else ""
                else:
                    stack.append((n.child_by_field_name("scope"), owner))
                continue
            if ty == "member_access_expression" and self.family == "php":
                obj = n.child_by_field_name("object")
                nm = n.child_by_field_name("name")
                if obj is not None and _t(obj, self.src) == "$this" and nm is not None:
                    add("this." + _t(nm, self.src), owner)
                    continue
            if ty == "field_access" and self.family == "java":
                obj = n.child_by_field_name("object")
                fld = n.child_by_field_name("field")
                if obj is not None and fld is not None and (obj.type == "this" or obj.type == "field_access" and _t(obj.child_by_field_name("field"), self.src) == "this"):          # Runner.this.cmd
                    add("this." + _t(fld, self.src), owner)
                    continue
                # obj.field: 필드 이름은 변수가 아니다 (File.separatorChar, Utils.TESTFILES_DIR) → 대상만 본다
                if obj is not None:
                    stack.append((obj, owner))
                    continue
            if ty == "attribute" and self.family == "python":
                obj = n.child_by_field_name("object")
                attr = n.child_by_field_name("attribute")
                if obj is not None and _t(obj, self.src) == "self" and attr is not None:
                    add("this." + _t(attr, self.src), owner)
                    continue
                if obj is not None and obj.type == "identifier" and attr is not None:
                    add(_t(obj, self.src) + "." + _t(attr, self.src), owner)   # dto.age (필드 검증 판단), 모듈이면 추적에서 제외
                    continue
                if obj is not None:                 # a.b.c → 대상만
                    stack.append((obj, owner))
                    continue
            if ty in self._FOLDS and owner != -1:
                if ty != "interpolation":
                    nums += turned.folded(n, self.src, self.family, self._texts_of)
                elif self.family == "python" and (spec := n.child_by_field_name("format_specifier")) is not None and n.child_by_field_name("type_conversion") is None and turned.numeral(_t(spec, self.src)[1:]):
                    nums.append(n.child_by_field_name("expression"))
            cname, parts = self._call_name(n)
            if not cname and owner != -1 and self.family in ("js", "php") and ty in ("binary_expression", "unary_expression", "unary_op_expression") and counts.sums(n, self.src, self.family):
                cname, parts = "cast:int", [(c, "args") for c in n.named_children]
            if cname and owner == -1:
                stack.extend((c, -1) for c, k in parts if c is not None and k != "pkg")
                continue
            if cname:
                idx = len(calls)
                recv_node = next((c for c, k in parts if k in ("recv", "pkg") and c is not None), None)
                recv = flat(_t(recv_node, self.src))[:80] if recv_node is not None else ""
                calls.append({"name": cname, "recv": recv, "idents": [], "text": _t(n, self.src)[:200], "up": owner, "cid": self.cid(n)})
                if cname in turned.PRINTS.get(self.family, ()):
                    nums += turned.printed(cname, parts, self.src, self.family, self._texts_of)
                if (fam, cname) in turned.SAID:
                    calls[-1]["said"] = turned.said([c for c, k in parts if k == "args" and c is not None], self.src)
                if self.family == "csharp" and (kind := self._generic(n)):
                    calls[-1]["holds"] = kind
                if cname in charset.NAMES.get(self.family, ()) and len(left := self._cut(n).left(n)) < 128:
                    calls[-1]["left"] = "".join(sorted(left))                    # 걸러 낸 뒤에 남을 수 있는 글자 (ASCII)
                if cname in charset.NAMES.get(self.family, ()) and (esc := {q: how for q, how in self._cut(n).esc(n).items() if q != "\\"}):
                    calls[-1]["esc"] = "".join(q + how for q, how in sorted(esc.items()))                      # 안에 든 따옴표를 바꿔 적었다 (quoting.py)
                if not recv and self.family == "python" and (imp := (self._fn_stack[0].get("imports") or {}).get(cname) if self._fn_stack else None):
                    calls[-1]["mod"] = imp.get("mod") or ""  # from shlex import quote → quote(x) 는 shlex.quote(x)
                if cname == "compact" and self.family == "php":
                    for x in re.findall(r"['\"](\w+)['\"]", _t(n, self.src)):          # compact('name') = ['name' => $name]
                        add(x, idx)
                # 호출 대상 이름 자체는 데이터가 아니므로 제외 (수신자와 인자는 이 호출 소유, 패키지 수신자는 제외)
                todo = [c for c, _k in parts if c is not None and _k != "pkg"]
                way = counts.gives(n, self.src, self.family, cname, parts) if self.family != "c" else None
                if way is None:
                    stack.extend((c, idx) for c in todo)
                    continue
                seq, cb, names, who, out = way
                while todo:                                  # 묶음과 콜백이 아닌 조각들
                    c = todo.pop()
                    if any(c.start_byte <= x.start_byte and x.end_byte <= c.end_byte for x in (seq, cb)):
                        todo.extend(c.named_children if c != seq and c != cb else ())
                    else:
                        stack.append((c, idx))
                if not out:                                  # ids.filter((x) => …): 묻기만 하고 묶음의 것을 그대로 내놓는다
                    mute.append(cb)
                    stack.extend(((cb, -1), (seq, idx)))
                    continue
                held.append(seq)
                if who is not None:                          # ids.map(Number): 하나씩 받는 함수를 부른 것과 같다
                    calls.append({"name": who[0], "recv": who[1], "idents": [], "text": _t(n, self.src)[:200], "up": idx, "cid": self.cid(cb) + "'"})
                    moved.append((seq, idx := len(calls) - 1))
                    stack.extend(((cb, -1), (seq, idx)))
                    continue
                if self.family not in counts.OUTER:
                    bound.append((*names, cb, seq))
                ps, body = counts.inside(cb)
                stack.extend(((seq, -1), *((c, -1) for c in ps), *((c, idx) for c in body)))
                continue
            if ty in ("type_identifier", "scoped_type_identifier", "generic_type", "integral_type", "cast_type"):
                continue
            stack.extend((c, owner) for c in n.children)

        quiet = ("this",) if self.family == "php" else ("this", "self", "true", "false", "null", "None", "True", "False", "undefined")          # $self 는 변수다

        def clean(lst):
            return [i for i in dict.fromkeys(lst)
                    if i not in quiet
                    and not (_CONST_NAME.match(i) and i not in self._local_upper())]
        idents, free = clean(idents), clean(free)
        for c in calls:
            c["idents"] = clean(c["idents"])
        # 식별자 없는 호출 결과(get_name(), this.helper(), request('x'))는 상수가 아니다.
        # '()이름' 가상 식별자로 남겨서 추적기가 그 함수의 반환값을 따라가게 한다.
        for c in calls:
            if not c["idents"] and c["name"] and not c["name"].startswith("cast:") and \
                    c["name"] not in _CONST_CALLS and not re.match(r"^[A-Z][A-Za-z0-9]*$", c["recv"] or "x"):
                pseudo = "()" + c["name"]
                idents.append(pseudo)
                c["idents"] = [pseudo]
        # 외부 입력 패턴은 문자열 '내용' 을 뺀 코드에서만 찾는다 ("request.args 가 없습니다" 같은 메시지 오탐 방지)
        code_txt = text
        if asked or "\"" in text or "'" in text or "`" in text:
            spans = [(x.start_byte - node.start_byte, x.end_byte - node.start_byte) for x in asked]
            st2 = [node]
            while st2:
                x = st2.pop()
                if x.type in ("string_content", "string_fragment", "escape_sequence", "string_value", "character_literal"):
                    if self.family in self._SAID and _t(x, self.src).startswith(self._SAID[self.family]):
                        continue                             # 글자가 곧 입력원의 이름인 것
                    spans.append((x.start_byte - node.start_byte, x.end_byte - node.start_byte))
                    continue
                st2.extend(x.children)
            if spans:
                b = bytearray(self.src[node.start_byte:node.end_byte])
                for a0, a1 in spans:
                    b[a0:a1] = b" " * (a1 - a0)
                code_txt = b.decode("utf-8", errors="replace")
        found, loose = list(self._source_re.finditer(code_txt)), set()
        if found and self._kept_at:
            found = [m for m in found if node.start_byte + len(code_txt[:m.start()].encode("utf-8", errors="replace")) not in self._kept_at or m.group(0).split(".")[-1] != "Get"]
        if found and self.family == "csharp":
            found = [m for m in found if m.group(0) not in (".Text", ".SelectedValue") or not self._shown_only(code_txt, m.start())]
        spans = [tuple(map(int, c["cid"].rstrip("'").split(":"))) for c in calls] if found else []
        for m in found if calls or mute else ():
            a = node.start_byte + len(code_txt[:m.start()].encode("utf-8", errors="replace"))
            if any(x.start_byte <= a < x.end_byte for x in mute):
                continue
            if at_seq := [x for x in held if x.start_byte <= a < x.end_byte]:
                seq = min(at_seq, key=lambda x: x.end_byte - x.start_byte)
                own = [i for i, (x, y) in enumerate(spans) if seq.start_byte <= x <= a < y <= seq.end_byte and calls[i]["cid"][-1:] != "'"]
                size = min((spans[i][1] - spans[i][0] for i in own), default=0)
                for i in [i for i in own if spans[i][1] - spans[i][0] == size] or [o for x, o in moved if x == seq]:
                    if i is None:
                        loose.add(m.group(0))
                    elif i != -1:
                        calls[i].setdefault("src", []).append(m.group(0))
                continue
            own = [i for i, (x, y) in enumerate(spans) if x <= a < y]
            if own:                                          # 가장 안쪽 호출의 것이다
                calls[min(own, key=lambda i: spans[i][1] - spans[i][0])].setdefault("src", []).append(m.group(0))
            else:
                loose.add(m.group(0))
        if "choices" in text and any(t in text for t in ('["choices"][0]', "['choices'][0]", 'dig("choices", 0', "dig('choices', 0")):       # 받은 답변을 사전으로 읽는 꼴 (문자열 '내용' 은 위에서 지웠다)
            loose.add('["choices"][0]')
        out = {"text": text[:TEXT_LIMIT], "idents": idents, "literal": not idents and not found,
               "sources": sorted({m.group(0) for m in found} | loose), "calls": self._nested(calls), "free": free}
        if at := {i: k for i, k in at.items() if k and i in idents}:
            out["at"] = at
        if loose:
            out["free_src"] = sorted(loose)                  # 호출 밖에 그대로 적힌 외부입력 (호출이 섞인 식에서만)
        if (mute or held) and not out["literal"]:
            out["dull"] = 1                                  # idents · sources 에는 값이 실려 나오지 않는 것도 있다 → free · free_src · calls 로 본다
        if picks and not out["literal"]:
            of, away = [], []
            for b, k, hid in picks:
                x, y = self.analyze_expr(k, ()), self.analyze_expr(b, ())
                if not x["literal"]:
                    of.append([flat(_t(b, self.src))[:400], x["idents"], x["sources"], y["idents"], y["sources"]])
                    away += hid
            if of:
                rest = self.analyze_expr(node, away)         # 표와 키를 뺀 나머지
                out["picks"] = {"rest": [[i for i in rest["idents"] if i[:2] != "()" or i[2:] not in self._PICK_CALL], rest["sources"]], "of": of}
        return out

    @staticmethod
    def _shown_only(text: str, end: int) -> bool:
        """ASP.NET 웹폼에서 사용자가 적는 칸이 아니라 보여 주기만 하는 것: lblTotal.Text · litName.Text · btnPay.Text"""
        i = end
        while i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_"):
            i -= 1
        return text[i:end].lower().startswith(("lbl", "label", "lit", "btn", "button", "lnk", "link", "this", "command", "cmd"))

    @staticmethod
    def _nested(calls: list) -> list:
        """식별자나 외부입력이 있는 호출과 그것을 감싼 호출만 남기고 번호를 다시 매긴다 (감싼 호출은 늘 앞에 있다)"""
        keep = [bool(c["idents"] or c.get("src")) for c in calls]
        for i in range(len(calls) - 1, -1, -1):
            if keep[i] and calls[i]["up"] is not None:
                keep[calls[i]["up"]] = True
        no, out = {}, []
        for i, c in enumerate(calls):
            if keep[i] and len(out) < 24:
                no[i], up = len(out), c.pop("up")
                if up is not None:
                    c["up"] = no[up]
                out.append(c)
        return out

    def _local_upper(self) -> set:
        """현재 함수에서 대입된 대문자 이름 (RESPONSE = "" 같은 지역 변수)"""
        if not self._fn_stack:
            return set()
        return {k for k in self._fn_stack[-1].get("assigns", {}) if _CONST_NAME.match(k)} | ({"GLOBALS"} if self.family == "php" else set())

    _LIT_TYPES = ("string", "string_literal", "interpreted_string_literal", "raw_string_literal", "number", "integer",
                  "integer_literal", "decimal_integer_literal", "true", "false", "null", "none", "None", "nil",
                  "line_string_literal")

    def _allowlist_ternary(self, a: Node) -> Node:
        """인자 자리의 허용목록 삼항: ALLOWED.includes(x) ? x : 'name' / x if x in ALLOWED else 'name'
        → 결과는 허용목록 값 아니면 리터럴이므로 리터럴 쪽으로 본다 (아니면 원래 노드)"""
        vn = self._unwrap(a)
        if vn is None or vn.type not in ("ternary_expression", "conditional_expression"):
            return a
        cn, tn, an = vn.child_by_field_name("condition"), vn.child_by_field_name("consequence"), vn.child_by_field_name("alternative")
        if vn.type == "conditional_expression" and self.family == "python" and len(vn.named_children) == 3:
            tn, cn, an = vn.named_children
        if cn is None or tn is None or an is None:
            return a
        ct, tt = _t(cn, self.src), _t(tn, self.src).strip()
        if an.type in self._LIT_TYPES and re.fullmatch(r"[\w.$]+", tt) and re.search(rf"(?<![\w.]){re.escape(tt)}(?![\w])", ct) \
                and self._GUARD_FN.search(ct) and not re.search(r"!\s*\w[\w.]*\.(includes|has|contains)|\bnot\s+in\b", ct):
            return an
        return a

    def _js_promisified(self) -> dict:
        """파일 안의 promisify 별칭: 변수 → (원래 함수 이름, 수신자)"""
        m = getattr(self, "_promis", None)
        if m is None:
            m = self._promis = {}
            txt = self.src.decode("utf-8", "replace") if isinstance(self.src, bytes) else str(self.src)
            if "promisify" in txt:
                for v, mod, obj, fname in re.findall(
                        r"(?:const|let|var)\s+(\w+)\s*=\s*(?:util\.|\w+\.)?promisify\(\s*(?:require\(\s*['\"]([\w:/.-]+)['\"]\s*\)\.|(\w+)\.)?(\w+)\s*\)",
                        txt):
                    m[v] = (fname, "" if mod or not obj or obj in ("cp", "child_process", "childProcess") else obj)
        return m

    def add_call(self, node: Node, name: str, recv: str, arg_nodes: list[Node], kind: str = "call",
                 arg_names: list[str | None] | None = None) -> dict | None:
        fn = self._fn_stack[-1] if self._fn_stack else None
        if fn is None:
            return None
        line = node.start_point[0] + 1
        if node.end_point[0] > node.start_point[0]:
            # 여러 줄 메서드 체인: Post::query()\n->join(..)\n->whereRaw(..) 의 whereRaw 는 체인 시작 줄이 아니라 이름이 있는 줄
            nm_node = node.child_by_field_name("name")
            if nm_node is None:
                fnode = node.child_by_field_name("function")
                if fnode is not None and fnode.type in ("member_expression", "attribute", "selector_expression",
                                                        "field_expression", "navigation_expression"):
                    nm_node = fnode.child_by_field_name("property") or fnode.child_by_field_name("attribute") or \
                        fnode.child_by_field_name("field")
            if nm_node is not None and nm_node.start_point[0] > node.start_point[0]:
                line = nm_node.start_point[0] + 1
        if not recv and self.family == "js":
            pm = self._js_promisified().get(name)
            if pm:                                  # const execAsync = util.promisify(require('child_process').exec)
                name, recv = pm
        arg_nodes = [self._allowlist_ternary(a) for a in arg_nodes]
        if self.family == "c" and name in ("require", "check", "invariant", "precondition", "ensure", "guard") and arg_nodes and not recv:
            ct = _t(arg_nodes[0], self.src)
            if self._GUARD_FN.search(ct):
                for nm in dict.fromkeys(re.findall(r"\$?\b([a-z_]\w*)\b", re.sub(r"""(['"]).*?\1""", "", ct))):
                    if nm in ("not", "in", "and", "or", "is", "true", "false", "null", "this", "self", "it"):
                        continue
                    fn.setdefault("guards", []).append({"var": nm, "line": line, "kind": "any", "text": ct[:120]})
        args = [self._boxed(a, self.analyze_expr(a)) for a in arg_nodes]
        if arg_names:
            for a, n in zip(args, arg_names):
                if n:
                    a["name"] = n
        call = {"caller": fn["id"], "name": name, "recv": recv[:2000], "args": args, "line": line,
                "code": self.code_line(line), "kind": kind, "cid": self.cid(node)}
        _cc = self._ctl[fn.get("_ctl0", 0):]
        if _cc:
            call["ctl"] = _cc[-12:]
        if self.family in ("js", "python") and (by := self._named_by(node)):
            call["by"] = by
        # 체인 호출: 수신자가 다른 호출의 결과인 경우 그 호출을 가리킨다 (a.getB().doC())
        _, parts = self._call_name(node)
        on = next((c for c, k in parts if k == "recv" and c is not None), None)
        rn = self._unwrap(on)
        if on is not None and ("(" in recv or "!" in recv):          # ((Calm) o).work(x) · o!.work(x)
            if said := self._cast_to(on):
                call["as"] = said
            if (bare := self._bare(on)) != _t(on, self.src) and all(c.isalnum() or c in "_$.@?[]'\"" for c in bare):
                call["on"], recv = bare[:200], bare
        if (name in _RECV_SINK_NAMES or self.family == "csharp" and len(recv) < 200) and rn is not None and recv:
            call["recv_arg"] = self.analyze_expr(rn)
        if rn is not None and rn.type in self._CALL_TYPES:
            call["recv_cid"] = self.cid(rn)
        self.calls.append(call)
        if self._vars is not None:
            self._vars.args(args, arg_nodes)
            self._vars.called(call, name, recv, arg_nodes)
        if not recv and name in self._state_setters and arg_nodes:
            _sv, _sf = self._state_setters[name]          # React state setter: 컴포넌트 함수의 state 변수에 대입
            if _sf is not None:
                self._fn_stack.append(_sf)
                self._acc_assign = True
                try:
                    self.add_assign(_sv, arg_nodes[0], line)
                    _sf["assigns"][_sv][-1]["late"] = 1      # 다음에 그릴 때의 값이다: 적힌 차례와 상관없다
                finally:
                    self._acc_assign = False
                    self._fn_stack.pop()
        if name in _COLL_OPS and recv and recv != "new" and re.match(r"^[A-Za-z_$][\w$]*$", recv) and not recv[:1].isupper():
            if not self._in_dead(node):
                fn.setdefault("coll_ops", {}).setdefault(recv, []).append(
                    {"op": name, "line": line, "args": [{k: a.get(k) for k in ("text", "idents", "sources", "literal", "calls")}
                                                        for a in args][:3]})
        if name in _MORE_MUT.get(self.family, ()) and arg_nodes and recv.isidentifier() and recv in fn["assigns"] or \
                len(arg_nodes) == 1 and name[:3] in ("set", "Set") and name[3:4].isupper() and self.family in ("java", "kotlin", "php", "go", "csharp") and recv.lstrip("$").isidentifier() and recv.lstrip("$") in fn["assigns"]:
            self._acc_assign = True                          # 이 함수에서 만든 것에만: var sb strings.Builder; sb.WriteString(x) · Job job = new Job(); job.setCmd(x)
            try:
                for a in arg_nodes:
                    self.add_assign(recv.lstrip("$"), a, line, key=name[3].lower() + name[4:] if name[:3] in ("set", "Set") and name[3:4].isupper() else "")
            finally:
                self._acc_assign = False
        if self.family == "js" and name in ("assign", "extend", "merge", "defaults", "defaultsDeep") and recv in ("Object", "_", "$", "jQuery", "lodash", "angular") and len(arg_nodes) > 1 and \
                (to := _t(arg_nodes[0], self.src)).isidentifier() and to in fn["assigns"]:                                     # Object.assign(o, req.body)
            self._acc_assign = True
            try:
                for a in arg_nodes[1:]:
                    self.add_assign(to, a, line)
            finally:
                self._acc_assign = False
        # 값 누적: sb.append(x) / list.add(x) / m.put("k", v) / parts.push(x) → 수신자 변수에 인자가 대입된 것으로 기록
        if recv and arg_nodes and recv != "new" and (name in _MUTATORS or self.family == "php" and name in ("load", "setAttributes") and        # $model->load(Yii::$app->request->post())
                                                     any(w in _t(arg_nodes[0], self.src) for w in ("request->", "$_POST", "$_GET", "$_REQUEST"))):
            m = re.match(r"^\$?((?:this|self)\.[A-Za-z_]\w*|[A-Za-z_$][\w$]*)", recv)
            if m:
                root = m.group(1)
                if root.startswith("self."):
                    root = "this." + root[5:]
                if not root[:1].isupper() and root not in ("os", "sys", "console", "document", "window", "logger", "log"):
                    self._acc_assign = True
                    try:
                        if len(arg_nodes) == 2 and name in ("set", "put", "setAttribute", "putIfAbsent", "setdefault") and (key := self._key(arg_nodes[0])):          # m.set("cmd", x)
                            self.add_assign(root, arg_nodes[1], line, key=key)
                            if name in ("putIfAbsent", "setdefault"):
                                fn["assigns"][root][-1]["soft"] = 1            # 이미 있으면 그대로 둔다
                            arg_nodes = []
                        for a in arg_nodes:
                            self.add_assign(root, a, line)
                    finally:
                        self._acc_assign = False
        return call

    def add_assign(self, var: str, value: Node | None, line: int, vtype: str = "", part: str | None = None, key: str = "", named: dict | None = None,
                   nth: int | None = None) -> None:
        """part: { name } = value 처럼 값의 한 조각만 받을 때 그 조각의 이름 (나머지를 모두 받는 ...rest 는 None). key: 묶음의 어느 칸에 담는가 (칸 이름이 글자로 적혀 있을 때)"""
        if not self._fn_stack or not var:
            return
        kept, whole = False, var
        if var.endswith("]") and "[" in var and self.family in ("go", "csharp", "ruby", "kotlin", "java", "js", "php"):                  # d["cmd"] = v: 묶음에 하나를 더 담는다
            at = var[var.index("[") + 1:-1].strip()
            if at[:1] in ("'", '"', "`", ":") and at.strip("\"'`:").replace("_", "a").replace("-", "a").isalnum():
                key = at.strip("\"'`:")
            var, kept = var[:var.index("[")].rstrip("?!. "), True
            if not var.replace("::", "").replace(".", "").replace("_", "a").replace("$", "a").isalnum():
                return
            if not key:                                      # d[k] = v: 이름표도 값이다
                said = _unquoted(at[:200])
                named = {"idents": [x for x in dict.fromkeys(re.findall(r"[A-Za-z_][\w.]*", said)) if x not in ("this", "self")], "sources": [m.group(0) for m in itertools.islice(self._source_re.finditer(said), 4)], "text": at[:150]}
        fn = self._fn_stack[-1]
        if var == "<return>" and self._checks is not None:
            self._checks.back(value, line, bare=True)
        vn0 = self._unwrap(value)
        if not vtype and value is not None and value.type in self._HULLS and self.family != "go" and var not in fn["local_types"] and len(kind := self._cast_to(value)) == 2:
            vtype = kind[1]                                  # const c = box.x as Calm · var c = (Calm) x
        # 상수 조건 삼항: (7*18) + num > 200 ? "safe" : param → 살아 있는 쪽만
        if vn0 is not None and vn0.type in ("ternary_expression", "conditional_expression"):
            cn = vn0.child_by_field_name("condition")
            tn = vn0.child_by_field_name("consequence")
            an = vn0.child_by_field_name("alternative")
            if vn0.type == "conditional_expression" and self.family == "python" and len(vn0.named_children) == 3:
                tn, cn, an = vn0.named_children     # a if cond else b
            if cn is not None and tn is not None and an is not None:
                d = _ce_decide(_t(cn, self.src), fn.get("lconst") or {})
                if d is not None:
                    value = tn if d else an
        info = self.analyze_expr(value) if value is not None else {"idents": [], "sources": [], "text": "", "calls": [], "free": []}
        entry = {"idents": info["idents"], "sources": info["sources"], "line": line, "text": info["text"][:150],
                 "calls": info["calls"], "free": info["free"], **{k: info[k] for k in ("free_src", "picks", "at", "dull") if info.get(k)},
                 "_n": value, "_b": value.start_byte if value is not None else self._begun}
        if part is not None:
            entry["part"] = part
        if nth is not None:
            entry["nth"] = nth                               # a, b = f(): 몇째 것을 받았나
        if key:
            entry["key"] = key
        elif named and (named["idents"] or named["sources"]):
            entry["named"] = {k: named[k] for k in ("idents", "sources", "text")}
        if vn0 is not None and vn0.type in self._BOXED and (info["idents"] or info["sources"]) and (own := self._fields(vn0)):
            entry["fields"] = own
        vn = self._unwrap(value)
        if vn is not None and vn.type in self._CALL_TYPES:
            entry["from_cid"] = self.cid(vn)   # x = repo.find(id) → x 의 타입은 find 의 반환 타입
        if vn is not None and vn.type in ("ternary_expression", "conditional_expression"):
            cond = vn.child_by_field_name("condition") or (vn.named_children[1] if vn.type == "conditional_expression"
                                                             and len(vn.named_children) > 1 else None)
            if cond is not None and self._GUARD_FN.search(_t(cond, self.src)):
                entry["guarded"] = True     # allowlist 삼항: 허용 목록에 있을 때만 그 값
            if vn.type == "conditional_expression" and self.family == "python" and len(vn.named_children) == 3:
                br = [vn.named_children[0], vn.named_children[2]]
            else:
                br = [vn.child_by_field_name("consequence"), vn.child_by_field_name("alternative")]
            # 양쪽 분기가 모두 리터럴: dir === 'asc' ? 'ASC' : 'DESC' → 값은 두 상수 중 하나 (조건의 입력은 값으로 흐르지 않음)
            if all(b is not None and self._unwrap(b) is not None and self._unwrap(b).type in self._LIT_TYPES and
                   not any(c.type in ("interpolation", "template_substitution") for c in self._unwrap(b).children) for b in br):
                entry["idents"], entry["free"], entry["sources"], entry["calls"] = [], [], [], []
                for k in ("free_src", "picks", "dull"):
                    entry.pop(k, None)
        if vn is not None and vn.type == "subscript" and self.family == "python":
            obj = vn.child_by_field_name("value")
            if obj is not None and re.match(r"^[A-Z_]{2,}$", _t(obj, self.src)):
                entry["guarded"] = True     # COLUMNS[user_key] → 매핑 테이블 값
        # 상수 매핑 테이블 조회 (언어 공통): SORT_FIELDS[field] || SORT_FIELDS.created / COLUMNS.get(k, 'name') /
        # self::SORT_MAP[$k] ?? 'id' / SORT_MAP.fetch(k, 'id') — 결과는 항상 테이블에 있는 값
        vt = _t(vn, self.src).strip() if vn is not None else ""
        cm = re.match(r"^(?:self::|static::|this\.|self\.)?\$?([A-Z][A-Z0-9_]{2,})(?:\[[^\]]+\]|\.(?:get|fetch)\([^,()]+(?:,\s*(?:'[^']*'|\"[^\"]*\"|[A-Z][A-Z0-9_.]*|\d+|None|nil|null)\s*)?\))"
                      r"\s*(?:(\|\||\?\?|\bor\b)(.+))?$", vt)
        if cm and (cm.group(2) is None or re.match(rf"^(?:self::|static::|this\.|self\.)?\$?{cm.group(1)}(\.\w+|\[[^\]]+\])$|^['\"`][\w .,-]*['\"`]$",
                                                     (cm.group(3) or "").strip())):
            entry["guarded"] = True
        node_for_pos = value if value is not None else None
        if node_for_pos is not None and self._in_dead(node_for_pos):
            entry["dead"] = True
        ctl = self._ctl[fn.get("_ctl0", 0):]
        if ctl:
            entry["ctl"] = ctl[-12:]
        # 복합 대입(+=, .=, ||= ...) 은 이전 값을 유지하는 누적
        if value is not None and value.prev_sibling is not None and value.prev_sibling.type not in ("=", ":=") and \
                _t(value.prev_sibling, self.src).strip() not in ("=", ":=", "") and \
                re.fullmatch(r"[-+*/%.|&^?<>]+=|\?\?=", _t(value.prev_sibling, self.src).strip() or "x"):
            entry["acc"] = True
        if kept or getattr(self, "_acc_assign", False):
            entry["acc"] = entry["into"] = True              # 새 값이 아니라, 있던 묶음에 하나를 더 담은 것
        # 지역 상수: 리터럴로 한 번만 대입된 변수 (두 번째 대입부터는 상수 아님)
        lc = fn.setdefault("lconst", {})
        if not entry.get("dead") and var != "<return>":
            v = _CE_UNKNOWN
            vv = self._unwrap(value)
            if vv is not None:
                v = _ce_lit(vv.type, _t(vv, self.src))
                if v is _CE_UNKNOWN:
                    v = _ce_eval(_t(vv, self.src), lc)
            if not isinstance(v, (str, int, float, bool)) or isinstance(v, str) and len(v) > 500:
                v = _CE_UNKNOWN                  # 기본 타입만 상수로 (캐시 JSON 저장 가능해야 함)
            if var in fn["assigns"] or v is _CE_UNKNOWN:
                lc.pop(var, None)
                lc[var + "#x"] = True
            elif var + "#x" not in lc:
                lc[var] = v
        fn["assigns"].setdefault(var, []).append(entry)
        if self._vars is not None and vn0 is not None:
            self._vars.put(fn["id"], var, vn0)
        if kept and self.family != "php":                    # 적힌 그대로의 이름으로도 둔다: context.Items["UserId"] 처럼 칸 이름을 보는 규칙들이 읽는다
            fn["assigns"].setdefault(whole, []).append({k: v for k, v in entry.items() if k not in ("acc", "key")})
        if vtype:
            fn["local_types"][var] = vtype

    # ------------------------------------------------------------------ run
    def run(self) -> dict:
        tree = _parser(self.lang).parse(self.src)
        root = tree.root_node
        # 파일 최상위 코드도 하나의 실행 단위로 본다 (PHP 직접 접근, 스크립트, JS 모듈 최상위)
        top = self.new_function("<file>", root, [], kind="file")
        top["end_line"] = root.end_point[0] + 1
        top.update(scan_imports(self.family, self.src.decode("utf-8", errors="replace")))
        self._fn_stack.append(top)
        getattr(self, f"visit_{self.family}")(root)
        self._fn_stack.pop()
        reach.read(self)
        if self._vars is not None:
            self._vars.settle()
        for f in self.functions:
            checks.trim(f)
        for c in self.classes:
            c["package"] = top.get("package", "")
        return {"functions": self.functions, "calls": self.calls, "classes": self.classes, "routes": self.routes,
                "mounts": self.mounts}

    def _mount(self, **kw):
        self.mounts.append({"repo": self.repo, "file": self.rel, **kw})

    _GUARD_FN = re.compile(r"(?i)\b(contains|containsKey|includes|has|matches|test|fullmatch|match|startsWith|startswith|"
                           r"in_array|array_key_exists|preg_match|isValid\w*|isInteger|isNumeric|is_numeric|ctype_\w+|"
                           r"isdigit|isalnum|isalpha|isnumeric|isUUID|isNaN|isFinite|isSafeInteger|validate\w*|"
                           r"is_valid\w*|allowed\w*|whitelist\w*|allowlist\w*|Pattern\.matches|isMatch|HasPrefix|HasSuffix|"
                           r"isSafe\w*|is_safe\w*|isAllowed\w*|is_allowed\w*|isTrusted\w*|is_trusted\w*|"
                           r"is_relative_to|isRelativeTo|relative_to|commonpath|isSubPath|is_subpath|"
                           r"MatchString|IsLocalUrl)\b|!\s*[\w.]*(allow|white|hosts?|domains?|safe|permitted)\w*\[|\bnot\s+in\b|"
                           r"\bin\s+\(|\bin\s+(?-i:[A-Z_][A-Z0-9_]+)\b(?!\.)|\bin\s+\{|\bin\s+\[")
    _GUARD_EXIT = re.compile(r"\b(throw|return|raise|abort|exit|die|continue|break|reject)\b|res\.status\(|response\.status|"
                             r"next\(\s*\w|sendError|BadRequest|Forbidden|HttpException|ResponseStatusException|"
                             r"IllegalArgument|ValidationError|Http404|PermissionDenied")

    def _record_guard(self, node: Node) -> None:
        """글로 알아보는 확인. 구문으로 읽는 것(checks.py)이 맡지 않는 모양만 본다: 걸리면 고정값으로 덮어쓰기 · 따옴표로 둘러싸인 글인지 · 이 사이트 안의 주소인지.
        C 는 구문으로 읽지 않아 모두 여기서 본다"""
        if not self._fn_stack:
            return
        past = {} if self._checks is None else {"scope": [node.end_point[0] + 1, self._checks._rest(node)], "past": 1}
        if past and past["scope"][1] < past["scope"][0]:
            past = {"scope": [node.start_point[0] + 1, node.end_point[0] + 1]}
        cond = node.child_by_field_name("condition")
        body = node.child_by_field_name("consequence") or node.child_by_field_name("body")
        if cond is None or body is None:
            return
        ct, bt = _t(cond, self.src), _t(body, self.src)[:400]
        ct_names = re.sub(r"""(['"])(?:\\.|(?!\1).)*\1""", '""', ct)      # 문자열 안의 단어는 변수 아님 ('file' not in request.files)
        # 검사에 걸리면 고정값으로 덮어쓰는 검증: if parts.netloc or parts.scheme: back = "/"  → 이후 back 은 같은 출처 경로
        ma = re.match(r"""^[{:\s]*([A-Za-z_$][\w$]*)\s*=\s*(['"][^'"]*['"]|url_for\([^)]*\)|reverse\([^)]*\))\s*;?\s*}?\s*$""", bt.strip())
        tgt = ma.group(1).lstrip("$") if ma else ""          # PHP $next → next (다른 guard 와 같은 변수 이름 규칙)
        cond_vars = {v.lstrip("$") for v in re.findall(r"[A-Za-z_$][\w$]*", ct_names)}
        # 조건이 덮어쓰는 변수 자신 또는 그 변수에서 파생된 값(parts = urlparse(back))을 검사해야 검증이다
        derived = tgt in cond_vars or any(
            tgt in (a.get("idents") or []) for v in cond_vars for a in (self._fn_stack[-1].get("assigns") or {}).get(v, [])
        ) if ma else False
        if ma and derived and len(ct) <= 300 and re.search(r"(?i)netloc|scheme|hostname|starts_?with|hasprefix|is_safe_url|"
                                                           r"url_has_allowed_host|islocalurl|allowed|whitelist|allowlist", ct):
            kind = "redirect" if re.search(r"(?i)netloc|scheme|starts_?with|hasprefix|is_safe_url|url_has_allowed_host|islocalurl",
                                           ct) else "any"
            self._fn_stack[-1].setdefault("guards", []).append({"var": tgt, "line": node.start_point[0] + 1, "kind": kind,
                                                                 "text": ct[:120] + f" → {ma.group(1)} = {ma.group(2)[:30]}", **past})
            return
        # 고정 토큰 비교: if ($token == md5(str_rot13("success"))) / token === sha256('x') → 클라이언트에서 계산 가능
        mt = re.search(r"""(\$?[A-Za-z_][\w.\[\]'"]*)\s*(?:===?|!==?|\.equals\()\s*((?:md5|sha1|sha256|hash|hash_hmac|crypt|base64_encode|"""
                       r"""str_rot13|strrev|btoa|hashlib\.\w+|DigestUtils\.\w+)\s*\((?:[^$()]|\((?:[^$()]|\([^$()]*\))*\))*\))""", ct)
        if mt and re.search(r"""['"]""", mt.group(2)) and not re.search(r"\$\w|\b(req|request|params)\b", mt.group(2)):
            self._fn_stack[-1].setdefault("const_token_checks", []).append(
                {"var": mt.group(1).lstrip("$").split("[")[0].split(".")[0], "line": node.start_point[0] + 1, "text": ct[:200]})
        # 검증을 통과해야 들어가는 분기: if (is_numeric($o[0]) && ...) { 여기서만 사용 } → 분기 안에서 검증된 값
        if not past and not re.search(r"^\s*\(?\s*!|\bnot\b", ct) and re.search(r"(?i)\b(is_numeric|ctype_digit|ctype_alnum|ctype_alpha|filter_var|preg_match|in_array|isdigit|isnumeric|"
                     r"isalnum|fullmatch|matches|isValid\w*|validate\w*|Number\.isInteger|isInteger|is_int|isUUID|isEmail)\s*\(", ct) \
                and not re.search(r"\|\|", ct) and body is not None:
            fn = self._fn_stack[-1]
            for m in re.finditer(r"\$?\b([a-z_][\w]*)\b", ct_names):
                nm = m.group(1)
                if nm in ("is_numeric", "ctype_digit", "ctype_alnum", "ctype_alpha", "filter_var", "preg_match", "in_array",
                          "isdigit", "isnumeric", "isalnum", "fullmatch", "matches", "and", "or", "not", "true", "false",
                          "null", "sizeof", "count", "len", "strlen", "is_int", "this", "self"):
                    continue
                fn.setdefault("guards", []).append({"var": nm, "line": node.start_point[0] + 1, "kind": "any",
                                                    "text": ct[:120], "scope": [body.start_point[0] + 1, body.end_point[0] + 1]})
        if not past and len(ct) <= 300 and self._GUARD_EXIT.search(bt):
            mq = re.search(r"""^\(?\s*(['"])(\\'|'|\\"|"|<|>|;|&|\|)\1\s+in\s+([A-Za-z_]\w*)\s*\)?$""", ct.strip())
            if mq:                              # if "'" in x: return (따옴표/메타문자 차단) → 문자열 문맥 주입 검증
                self._fn_stack[-1].setdefault("guards", []).append({"var": mq.group(3), "line": node.start_point[0] + 1,
                                                                     "kind": "any", "text": ct[:120]})
                return
            m = re.search(r"""^\(?\s*['"](\.\./|\.\.\\\\|\.\.|/|\\\\)['"]\s+in\s+([A-Za-z_]\w*)\s*\)?$|"""
                          r"""^\(?\s*([A-Za-z_$][\w$]*)\.(contains|includes|indexOf|find|startsWith)\(\s*['"](\.\.|\.\./|/)['"]\s*\)""", ct.strip())
            if m:
                var = m.group(2) or m.group(3)
                self._fn_stack[-1].setdefault("guards", []).append({"var": var, "line": node.start_point[0] + 1, "kind": "path",
                                                                     "text": ct[:120]})
                return
        if len(ct) > 300 or not self._GUARD_FN.search(ct) or not self._GUARD_EXIT.search(bt):
            return
        negative = bool(re.search(r"^\s*\(?\s*!|\bnot\b|===?\s*(false|-1)|<\s*0|!==?\s*true|==\s*0\b", ct)) or \
            bool(re.search(r"(\|\||\bor\b)\s*\(?\s*!\s*[\w$.\[\]]+\.(includes|has|contains|containsKey|test|matches|startsWith|"
                           r"some|indexOf|Contains|ContainsKey|HasPrefix|HasSuffix|MatchString)\(|"
                           r"(\|\||\bor\b)\s*!\s*[\w.]*(?i:allow|white|hosts?|domains?|safe|permitted)\w*\[", ct))
            # a !== 'https:' || !ALLOWED.includes(host) / err != nil || !webhookHosts[u.Hostname()] → 거부 분기
        if not negative:
            return
        # 따옴표로 시작·끝나는지 확인하는 '문자열 리터럴만 허용' 검사는 모든 유형에 대한 검증 (eval/exec 등)
        quote_literal = bool(re.search(r"""(starts?[Ww]ith|endswith|endsWith)\(\s*(['"])(\\?['"])\2\s*\)""", ct)) or \
            bool(re.search(r"""(starts?[Ww]ith|ends?[Ww]ith)\(\s*(\"'\"|'\\''|'"'|"\\"")\s*\)""", ct))
        if past and not quote_literal and not _starts_twice(ct):
            return
        same_origin = bool(re.search(r"""starts?[Ww]ith\(\s*['"]/['"]\s*\)|HasPrefix\(\s*\w+\s*,\s*"/"\s*\)""", ct)) and \
            bool(re.search(r"""starts?[Ww]ith\(\s*['"](//|\\\\)['"]|\.indexOf\(\s*['"]//['"]|includes\(\s*['"]//['"]|['"]//['"]\s+in\b|"""
                           r"""HasPrefix\(\s*\w+\s*,\s*"(//|\\\\)"\s*\)""", ct))
        kind = "any" if quote_literal else "redirect" if same_origin else \
            "path" if re.search(r"(?i)startsWith|startswith|realpath|normalize|commonpath|is_relative_to", ct) else "any"
        names = set()
        for m in re.finditer(r"\$?\b([a-z_][\w]*)\b", ct_names):
            nm = m.group(1)
            if nm in ("not", "in", "and", "or", "is", "true", "false", "null", "none", "undefined", "typeof", "new", "this",
                      "self", "return", "instanceof", "isset", "empty"):
                continue
            names.add(nm)
        fn = self._fn_stack[-1]
        if past and kind == "path":
            return
        for nm in sorted(names):
            fn.setdefault("guards", []).append({"var": nm, "line": node.start_point[0] + 1, "kind": kind, "text": ct[:120], **past})

    def _in_dead(self, node) -> bool:
        if not self._fn_stack or node is None:
            return False
        dr = self._fn_stack[-1].get("_dead")
        if not dr:
            return False
        b = node.start_byte
        return any(s0 <= b < e0 for s0, e0 in dr)

    def _mark_dead_branches(self, c) -> None:
        """if / switch 조건이 상수로 정해지면 실행되지 않는 분기의 바이트 범위를 기록"""
        if not self._fn_stack or self._in_dead(c):
            return
        fn = self._fn_stack[-1]
        consts = {k: v for k, v in (fn.get("lconst") or {}).items() if not k.endswith("#x")}
        if not consts:
            return
        dead = fn.setdefault("_dead", [])
        if c.type == "if_statement":
            cond = c.child_by_field_name("condition")
            cons = c.child_by_field_name("consequence") or c.child_by_field_name("body")
            alt = c.child_by_field_name("alternative")
            if cond is None or cons is None:
                return
            d = _ce_decide(_t(cond, self.src), consts)
            if d is True and alt is not None:
                dead.append((alt.start_byte, alt.end_byte))
            elif d is False:
                dead.append((cons.start_byte, cons.end_byte))
        elif c.type == "match_statement":
            subj = c.child_by_field_name("subject")
            if subj is None:
                return
            v = _ce_eval(_t(subj, self.src), consts)
            if v is _CE_UNKNOWN:
                return
            clauses = [x for x in _walk_type(c, "case_clause")]
            live = None
            for i, cl in enumerate(clauses):
                pats = [x for x in cl.named_children if x.type != "block"]
                ptxt = " ".join(_t(x, self.src) for x in pats).strip()
                if ptxt in ("_", ""):
                    live = i if live is None else live
                    break
                if " if " in ptxt:
                    return                     # 가드가 있는 case 는 판단하지 않음
                vals = [_ce_lit("", x.strip()) for x in ptxt.split("|")]
                if any(x is _CE_UNKNOWN for x in vals):
                    return
                if v in vals:
                    live = i
                    break
            for i, cl in enumerate(clauses):
                if i != live:
                    dead.append((cl.start_byte, cl.end_byte))
        elif c.type in ("switch_expression", "switch_statement"):
            cond = c.child_by_field_name("condition") or c.child_by_field_name("value")
            body = c.child_by_field_name("body")
            if cond is None or body is None:
                return
            v = _ce_eval(_t(cond, self.src), consts)
            if v is _CE_UNKNOWN:
                return
            groups = [g for g in body.named_children if g.type in ("switch_block_statement_group", "switch_rule", "switch_case",
                                                                   "switch_default")]
            if not groups:
                return

            def labels(g):
                out, is_def = [], False
                for ch in g.children:
                    if ch.type in ("switch_label",):
                        tx = _t(ch, self.src).strip()
                        if tx.startswith("default"):
                            is_def = True
                        else:
                            for part in re.split(r"\s*,\s*", re.sub(r"^case\s+", "", tx)):
                                lv = _ce_lit("", part.strip())
                                if lv is _CE_UNKNOWN and len(part.strip()) >= 3 and part.strip()[0] == "'":
                                    lv = part.strip()[1:-1]
                                out.append(lv)
                    elif ch.type == "default":
                        is_def = True
                if g.type == "switch_default":
                    is_def = True
                if g.type == "switch_case":
                    vn = g.child_by_field_name("value")
                    if vn is not None:
                        out.append(_ce_lit(vn.type, _t(vn, self.src)))
                return out, is_def
            info = [labels(g) for g in groups]
            if any(_CE_UNKNOWN in lv for lv, _ in info):
                return
            start = next((i for i, (lv, _) in enumerate(info) if v in lv), None)
            if start is None:
                start = next((i for i, (_, d) in enumerate(info) if d), None)
            live = set()
            if start is not None:
                for i in range(start, len(groups)):
                    live.add(i)
                    if groups[i].type == "switch_rule" or re.search(r"\b(break|return|throw|continue)\b", _t(groups[i], self.src)):
                        break
            for i, g in enumerate(groups):
                if i not in live:
                    dead.append((g.start_byte, g.end_byte))

    def visit_children(self, node: Node, visitor):
        is_ctl, mixed = node.type in _CONTROL, node.type in _MIXED
        for c in node.children:
            if is_ctl or mixed and c.type in _RESCUES:
                self._ctl.append(c.start_byte)
                try:
                    self._visit_child(c, visitor)
                finally:
                    self._ctl.pop()
            else:
                self._visit_child(c, visitor)

    def _visit_child(self, c: Node, visitor):
        self._begun = c.start_byte
        if True:
            if c.type in ("if_statement", "switch_expression", "switch_statement", "match_statement"):
                self._mark_dead_branches(c)
            if c.type == "return_statement" and c.named_children and self._fn_stack and \
                    self._fn_stack[-1].get("kind") != "file":
                self.add_assign("<return>", c.named_children[0], c.start_point[0] + 1)
            elif c.type == "return_statement" and self._fn_stack and (outs := self._fn_stack[-1].get("outs")):
                for x in outs:
                    self.add_assign("<return>", x, c.start_point[0] + 1)
            if self._checks is not None:
                self._checks.visit(c)
            if c.type == "if_statement":
                self._record_guard(c)
            visitor(c)

    # ================================================================== JAVA
    _JL_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH", "head": "HEAD",
                 "options": "OPTIONS", "ws": "WS", "sse": "GET"}

    def _java_lambda_route(self, node: Node) -> bool:
        """람다 핸들러 라우트 (Javalin app.get("/x", ctx -> …) / Spark get("/x", (req,res) -> …) /
        Vert.x router.get("/x").handler(ctx -> …)) → 람다를 별도 진입점 함수로. 처리했으면 True"""
        name = _t(node.child_by_field_name("name"), self.src)
        obj = node.child_by_field_name("object")
        recv = _t(obj, self.src) if obj is not None else ""
        args = node.child_by_field_name("arguments")
        argv = list(args.named_children) if args is not None else []
        lam = next((a for a in argv if a.type == "lambda_expression"), None)
        if lam is None and name == "handler" and obj is not None and obj.type == "method_invocation" and argv and \
                _t(obj.child_by_field_name("name"), self.src) == "route":
            oa = obj.child_by_field_name("arguments")
            oargs = list(oa.named_children) if oa is not None else []
            h = _t(argv[0], self.src)
            if oargs and oargs[0].type == "string_literal" and re.search(r"(?i)auth|jwt|login|session|basic|oauth|token", h):
                self._mount(kind="prefix_mw", prefix=_strip_quotes(_t(oargs[0], self.src)), middlewares=[h[:60]],
                            line=node.start_point[0] + 1)      # Vert.x router.route("/priv/*").handler(authHandler)
            return False
        if lam is None or not self._fn_stack:
            return False
        path, meth, fw = None, None, ""
        if name in self._JL_VERBS and argv and argv[0].type == "string_literal" and \
                re.match(r"^(app|javalin|server|router|routes|api|r|)$|^Spark$|^spark\.Spark$", recv):
            path, meth, fw = _strip_quotes(_t(argv[0], self.src)), self._JL_VERBS[name], "javalin" if recv or b"io.javalin" in self.src else "sparkjava"
        elif name in self._JL_VERBS and argv[0] is lam and recv in ("", "ApiBuilder") and b"io.javalin" in self.src:            # path("{id}", () -> { get(ctx -> …) })
            path, meth, fw = "/", self._JL_VERBS[name], "javalin"
        elif name in ("handler", "blockingHandler", "respond") and obj is not None and obj.type == "method_invocation":
            on = _t(obj.child_by_field_name("name"), self.src)
            oa = obj.child_by_field_name("arguments")
            oargs = list(oa.named_children) if oa is not None else []
            if on in self._JL_VERBS or on == "route":
                path = _strip_quotes(_t(oargs[0], self.src)) if oargs and oargs[0].type == "string_literal" else "/"
                meth, fw = self._JL_VERBS.get(on, "ANY"), "vertx"
        elif name == "createContext" and argv[0].type == "string_literal" and b"sun.net.httpserver" in self.src:            # server.createContext("/a", exchange -> { … })
            path, meth, fw = _strip_quotes(_t(argv[0], self.src)), "ANY", "httpserver"
        gate = name in ("before", "beforeMatched") and (b"javalin" in self.src or b"import spark." in self.src or b"import static spark." in self.src)       # before("/priv/*", ctx -> { 세션 검사 }): everywhere.py 가 돌려 본다
        if path is None and not gate:
            return False
        params = []
        pnode = lam.child_by_field_name("parameters")
        if pnode is not None:
            params = [x for x in re.findall(r"[A-Za-z_]\w*", _t(pnode, self.src)) if x not in ("final",)]
        fn = self.new_function("<before>" if gate else f"route_{meth}_{path}", lam, params, kind="anon")
        self._fn_stack.append(fn)
        if (body := lam.child_by_field_name("body")) is not None and body.type != "block":           # get("/a", (req, res) -> "<h1>" + req.queryParams("q"))
            self.add_assign("<return>", body, body.start_point[0] + 1)
        self.visit_children(lam, self.visit_java)
        self._fn_stack.pop()
        if gate:
            for a in argv:
                if a.start_byte != lam.start_byte:
                    self.visit_java(a)
            return True
        line = node.start_point[0] + 1
        # Javalin app.get("/x", ctx -> …, Role.USER) — 라우트 역할 (accessManager/beforeMatched 가 검사)
        roles = [_t(a, self.src) for a in argv[argv.index(lam) + 1:]] if lam in argv else []
        mws = []
        if roles:
            mws = ["public(role " + ",".join(roles) + ")" if all(re.search(r"(?i)anyone|public|anonymous|everyone|guest", r) for r in roles)
                   else "roles(" + ",".join(roles)[:50] + ")"]
        self.routes.append({"framework": fw, "method": meth, "path": re.sub(r"[:<](\w+)>?", r"{\1}", path) or "/",
                            "handler_id": fn["id"], "file": self.rel, "line": line, "code": self.code_line(line),
                            "repo": self.repo, "middlewares": mws})
        for a in argv:
            if a is not lam and a.start_byte != lam.start_byte:
                self.visit_java(a)
        if obj is not None:
            self.visit_java(obj)
        return True

    def _java_field_fn(self, name: str, lam: Node) -> None:
        """필드에 담은 람다: static Route fetchAll = (req, res) -> { … }"""
        ps = lam.child_by_field_name("parameters")
        params, types = [], {}
        for p in [ps] if ps is not None and ps.type == "identifier" else ps.named_children if ps is not None else ():
            nm = p if p.type == "identifier" else p.child_by_field_name("name")
            if nm is not None:
                params.append(_t(nm, self.src))
                if p.type == "formal_parameter":
                    types[params[-1]] = self._java_type(p.child_by_field_name("type"))
        fn, body = self.new_function(name, lam, params, kind="method", param_types=types), lam.child_by_field_name("body")
        self._fn_stack.append(fn)
        if body is not None and body.type != "block":
            self.add_assign("<return>", body, body.start_point[0] + 1)
            self.visit_java(body)
        elif body is not None:
            self.visit_children(body, self.visit_java)
        self._fn_stack.pop()

    def _java_annotations(self, modifiers: Node | None) -> list[dict]:
        annos = []
        if modifiers is None:
            return annos
        for c in modifiers.children:
            if c.type in ("annotation", "marker_annotation"):
                name = _t(c.child_by_field_name("name"), self.src).split(".")[-1]
                args, kv = [], {}
                al = c.child_by_field_name("arguments")
                if al is not None:
                    for a in al.named_children:
                        if a.type == "element_value_pair":
                            k = _t(a.child_by_field_name("key"), self.src)
                            kv[k] = self._java_anno_value(a.child_by_field_name("value"))
                        else:
                            args.append(self._java_anno_value(a))
                annos.append({"name": name, "args": args, "kv": kv, "line": c.start_point[0] + 1})
        return annos

    def _java_anno_value(self, v: Node | None):
        if v is None:
            return ""
        if v.type == "element_value_array_initializer" or v.type == "array_initializer":
            return [self._java_anno_value(x) for x in v.named_children]
        return _strip_quotes(_t(v, self.src))

    @staticmethod
    def _simple_type(t: str) -> str:
        t = re.sub(r"<.*>", "", t).replace("[]", "").strip()
        return t.split(".")[-1]

    def _java_type(self, node: Node | None) -> str:
        """적힌 타입의 짧은 이름. java.io.InputStream s 처럼 전체 경로로 적었으면 그 경로를 파일 정보에 남긴다"""
        t = _t(node, self.src)
        full = t.split("<", 1)[0].replace("[]", "").strip()
        if "." in full and full[:1].islower():
            top, name = self._fn_stack[0], full.rsplit(".", 1)[-1]
            old = top.setdefault("full_types", {}).get(name)
            if old and old != full:                          # 한 파일이 이름만 같은 두 타입을 쓴다
                more = top.setdefault("full_more", {}).setdefault(name, [])
                more += [old] if old not in more and len(more) < 6 else []
            top["full_types"][name] = full
        return self._simple_type(t)

    def visit_java(self, node: Node):
        ty = node.type
        tp = node.child_by_field_name("type_parameters")
        for c in tp.named_children if tp is not None else ():
            names = self._fn_stack[0].setdefault("tvars", [])
            nm = _t(next((x for x in c.named_children if x.type in ("type_identifier", "identifier")), None), self.src)
            if len(nm) > 1 and nm not in names:
                names.append(nm)
        if ty in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration",
                  "annotation_type_declaration"):
            name = _t(node.child_by_field_name("name"), self.src)
            mods = next((c for c in node.children if c.type == "modifiers"), None)
            sup = node.child_by_field_name("superclass")
            ifs = node.child_by_field_name("interfaces")
            ext = next((c for c in node.children if c.type == "extends_interfaces"), None)
            bases = []
            if sup is not None:
                bases.append(self._java_type(next((c for c in reversed(sup.named_children) if "comment" not in c.type), None)))
            for part in (ifs, ext):
                if part is not None:
                    for tnode in part.named_children:
                        for tt in (tnode.named_children if tnode.type == "type_list" else [tnode]):
                            bases.append(self._java_type(tt))
            cls = {"name": name, "repo": self.repo, "file": self.rel, "line": node.start_point[0] + 1,
                   "kind": "annotation" if ty == "annotation_type_declaration" else ty.split("_")[0], "bases": bases,
                   "fields": {}, "field_annos": {}, "annotations": self._java_annotations(mods), "methods": [], "end_line": node.end_point[0] + 1}
            for p in node.child_by_field_name("parameters").named_children if ty == "record_declaration" and node.child_by_field_name("parameters") is not None else ():
                if p.type == "formal_parameter" and p.child_by_field_name("name") is not None:                    # record PostEdit(Long id, String title)
                    f = _t(p.child_by_field_name("name"), self.src)
                    cls["fields"][f] = self._java_type(p.child_by_field_name("type"))
                    self._field_holds(cls, f, p.child_by_field_name("type"), p)
                    if annos := self._java_annotations(next((c for c in p.children if c.type == "modifiers"), None)):
                        cls["field_annos"][f] = annos
            self.classes.append(cls)
            self._cls_stack.append(cls)
            body = node.child_by_field_name("body")
            kids = body.named_children if body is not None else ()
            held = [(p.child_by_field_name("name"), p.child_by_field_name("type")) for p in node.child_by_field_name("parameters").named_children if p.type == "formal_parameter"] if ty == "record_declaration" and node.child_by_field_name("parameters") is not None else []
            if not held and ty == "class_declaration" and not any(c.type == "constructor_declaration" for c in kids) and (lombok := {a["name"] for a in cls["annotations"]} & _LOMBOK):
                for c in kids:                               # @AllArgsConstructor · @RequiredArgsConstructor: 필드를 적은 차례대로 받는다
                    said = {x.type for m in c.children if m.type == "modifiers" for x in m.children} if c.type == "field_declaration" else {"static"}
                    held += [(d.child_by_field_name("name"), c.child_by_field_name("type")) for d in c.named_children if d.type == "variable_declarator" and "static" not in said
                             and ("final" in said and d.child_by_field_name("value") is None or lombok & {"AllArgsConstructor", "Value"} and not ("final" in said and d.child_by_field_name("value") is not None))]
            if held:
                self._born(node, [(_t(n, self.src), n, True) for n, _ in held], {_t(n, self.src): self._java_type(t) for n, t in held})
            if body is not None:
                self.visit_children(body, self.visit_java)
            self._cls_stack.pop()
            return
        if ty == "explicit_constructor_invocation":          # super(q) · this(q, 1)
            al = node.child_by_field_name("arguments")
            self.add_call(node, _t(node.child_by_field_name("constructor"), self.src), "", al.named_children if al is not None else [], kind="new")
            self.visit_children(node, self.visit_java)
            return
        if ty in ("field_declaration", "constant_declaration") and self._cls_stack:
            ftype = self._java_type(node.child_by_field_name("type"))
            mods = next((c for c in node.children if c.type == "modifiers"), None)
            annos = self._java_annotations(mods)
            for d in node.children:
                if d.type == "variable_declarator":
                    fname = _t(d.child_by_field_name("name"), self.src)
                    self._cls_stack[-1]["fields"][fname] = ftype
                    self._field_holds(self._cls_stack[-1], fname, node.child_by_field_name("type"), mods)
                    if annos:
                        self._cls_stack[-1]["field_annos"][fname] = annos
                    val = d.child_by_field_name("value")
                    if val is not None and val.type in ("string_literal", "binary_expression", "identifier",
                                                        "field_access") and ftype in ("String", ""):
                        # 경로 상수 등 (static final String BASE = "/api"; PATH = BASE + "/x")
                        self._cls_stack[-1].setdefault("consts", {})[fname] = _t(val, self.src)[:300]
                    if val is not None and val.type == "lambda_expression":
                        self._java_field_fn(fname, val)
                    elif val is not None and val.type == "object_creation_expression" and any(c.type == "class_body" for c in val.children):
                        self.visit_java(val)
            return
        if ty in ("method_declaration", "constructor_declaration"):
            name = _t(node.child_by_field_name("name"), self.src)
            mods = next((c for c in node.children if c.type == "modifiers"), None)
            params, ptypes, pannos, call_as = [], {}, [], {}
            plist = node.child_by_field_name("parameters")
            if plist is not None:
                for p in plist.named_children:
                    if p.type in ("formal_parameter", "spread_parameter"):
                        pn = p.child_by_field_name("name")
                        if pn is None:
                            pn = next((c for c in p.named_children if c.type == "variable_declarator"), None)
                            pn = pn.child_by_field_name("name") if pn is not None else None
                        pname = _t(pn, self.src)
                        params.append(pname)
                        _pt = _t(p.child_by_field_name("type"), self.src)
                        ptypes[pname] = self._java_type(p.child_by_field_name("type")) + ("[]" if "[]" in _pt or p.type == "spread_parameter" else "")
                        pm = next((c for c in p.children if c.type == "modifiers"), None)
                        said = self._java_annotations(pm)
                        pannos.append([a["name"] for a in said])
                        call_as |= {str(a["args"][0]): pname for a in said if a["name"] in ("Param", "Bind") and a["args"] and a["args"][0] != pname}          # @Param("id") Long noteId
            fn = self.new_function(name, node, params, kind="method", annotations=self._java_annotations(mods),
                                   param_types=ptypes, param_annos=pannos)
            if call_as:
                fn["call_as"] = call_as
            body = node.child_by_field_name("body")
            fn["has_body"] = body is not None
            if body is not None:
                self._fn_stack.append(fn)
                self.visit_children(body, self.visit_java)
                self._fn_stack.pop()
            return
        if ty == "lambda_expression":
            # 람다 본문은 바깥 함수 소속으로 처리
            self.visit_children(node, self.visit_java)
            return
        if ty == "array_creation_expression":
            dims = [d.named_children[0] for d in node.children if d.type == "dimensions_expr" and d.named_children]
            if dims:
                self.add_call(node, "new[]", "new", dims, kind="new")
        if ty == "method_reference":
            # this::deleteOne / svc::run / Cls::m → 호출로 기록 (모든 파라미터로 값이 흐른다고 본다)
            kids = [c for c in node.children if c.type not in ("::",)]
            if len(kids) >= 2 and self._fn_stack and self.cid(node) not in getattr(self, "_told", ()):            # cmds.forEach(this::run) 은 무엇을 넘기는지 적어 두었다
                call = self.add_call(node, _t(kids[-1], self.src), _t(kids[0], self.src), [])
                if call is not None:
                    call["mref"] = True
            return
        if ty == "local_variable_declaration":
            vtype = self._java_type(node.child_by_field_name("type"))
            for d in node.children:
                if d.type == "variable_declarator":
                    self.add_assign(_t(d.child_by_field_name("name"), self.src), d.child_by_field_name("value"),
                                    d.start_point[0] + 1, vtype)
            self.visit_children(node, self.visit_java)
            return
        if ty == "assignment_expression":
            self.add_assign(self._bare(node.child_by_field_name("left")), node.child_by_field_name("right"), node.start_point[0] + 1)
            # 누적(+=) 은 기존 값도 유지
            self.visit_children(node, self.visit_java)
            return
        if ty == "enhanced_for_statement":
            self._turn(_t(node.child_by_field_name("name"), self.src), node.child_by_field_name("value"), node.start_point[0] + 1)
        if ty == "method_invocation":
            obj = node.child_by_field_name("object")
            args = node.child_by_field_name("arguments")
            if args is not None and obj is not None:
                self._hand(_t(node.child_by_field_name("name"), self.src), obj, list(args.named_children))
            self.add_call(node, _t(node.child_by_field_name("name"), self.src), _t(obj, self.src),
                          list(args.named_children) if args is not None else [])
            if self._java_lambda_route(node):
                return
        elif ty == "object_creation_expression":
            tname = self._java_type(node.child_by_field_name("type"))
            args = node.child_by_field_name("arguments")
            self.add_call(node, tname, "new", list(args.named_children) if args is not None else [], kind="new")
            body = next((c for c in node.children if c.type == "class_body"), None)
            if body is not None:
                # 익명 클래스(new Runnable(){ run(){...} }) 본문은 감싸는 함수 소속으로 본다
                kind = _t(node.child_by_field_name("type"), self.src)
                remote = kind.endswith(".Stub") or kind.rsplit(".", 1)[-1].startswith("AbstractBinder")          # 앱끼리 부르는 메서드(AIDL): 밖에서 바로 불리므로 따로 둔다
                for c in node.children:
                    if c is body:
                        for m in body.named_children:
                            if m.type == "method_declaration" and remote:
                                at = len(self.functions)
                                self.visit_java(m)
                                self.functions[at]["via"] = "binder"
                            elif m.type == "method_declaration":
                                b = m.child_by_field_name("body")
                                if b is not None:
                                    self.visit_children(b, self.visit_java)
                            else:
                                self.visit_java(m)
                    else:
                        self.visit_java(c)
                return
        self.visit_children(node, self.visit_java)

    # ================================================================ PYTHON
    def _py_params(self, plist: Node | None) -> tuple[list[str], dict]:
        params, ptypes = [], {}
        if plist is None:
            return params, ptypes
        for p in plist.named_children:
            if p.type == "identifier":
                params.append(_t(p, self.src))
            elif p.type in ("typed_parameter", "default_parameter", "typed_default_parameter"):
                n = p.child_by_field_name("name") or next((c for c in p.named_children if c.type == "identifier"), None)
                nm = _t(n, self.src)
                params.append(nm)
                tnode = p.child_by_field_name("type")
                if tnode is not None:
                    ptypes[nm] = _t(tnode, self.src).split(".")[-1]
            elif p.type in ("list_splat_pattern", "dictionary_splat_pattern"):
                params.append(_t(p, self.src).lstrip("*"))
                if p.type == "dictionary_splat_pattern":
                    ptypes[params[-1]] = "**"                # def run(**opts): 이름을 붙여 넘긴 나머지가 모두 여기 담긴다
        return params, ptypes

    def _py_decorators(self, node: Node) -> list[dict]:
        out = []
        for d in node.children:
            if d.type != "decorator":
                continue
            expr = next((c for c in d.named_children), None)
            info = {"name": "", "recv": "", "args": [], "kv": {}, "line": d.start_point[0] + 1}
            target = expr
            if expr is not None and expr.type == "call":
                target = expr.child_by_field_name("function")
                al = expr.child_by_field_name("arguments")
                if al is not None:
                    for a in al.named_children:
                        if a.type == "keyword_argument":
                            info["kv"][_t(a.child_by_field_name("name"), self.src)] = \
                                _strip_quotes(_t(a.child_by_field_name("value"), self.src))
                        else:
                            info["args"].append(_strip_quotes(_t(a, self.src)))
            tt = _t(target, self.src)
            info["name"] = tt.split(".")[-1]
            info["recv"] = ".".join(tt.split(".")[:-1])
            out.append(info)
        return out

    def visit_python(self, node: Node):
        ty = node.type
        if ty == "decorated_definition":
            self._pending_decorators = self._py_decorators(node)
            d = node.child_by_field_name("definition")
            if d is not None:
                self.visit_python(d)
            return
        if ty == "class_definition":
            decos, self._pending_decorators = self._pending_decorators, []
            name = _t(node.child_by_field_name("name"), self.src)
            sup = node.child_by_field_name("superclasses")
            bases = [_t(b, self.src).split(".")[-1] for b in sup.named_children] if sup is not None else []
            cls = {"name": name, "repo": self.repo, "file": self.rel, "line": node.start_point[0] + 1,
                   "kind": "class", "bases": bases, "fields": {}, "field_annos": {}, "annotations": decos,
                   "methods": [], "end_line": node.end_point[0] + 1}
            self.classes.append(cls)
            for a in decos if any(d["name"] == "route" and d["recv"] for d in decos) else ():                 # Flask-RESTX · flask-smorest: @ns.route('/<int:id>') class Pay(Resource)
                for p in a["args"] if a["name"] == "route" and a["recv"] else ():
                    if p.startswith("/") or not p:
                        self.routes.append({"framework": "fastapi/flask", "method": "ANY", "path": p, "handler_ref": "", "handler_cls": name, "as_view": True, "handler": name, "recv": a["recv"],
                                            "file": self.rel, "line": a["line"], "code": f"@{a['recv']}.route('{p}')", "repo": self.repo, "middlewares": []})
            self._cls_stack.append(cls)
            fn_stack_backup = self._fn_stack
            self._fn_stack = self._fn_stack[:1]  # 클래스 본문 코드는 파일 단위 소속
            body = node.child_by_field_name("body")
            if body is not None:
                self.visit_children(body, self.visit_python)
            if ({a["name"].split(".")[-1] for a in decos} & {"dataclass", "define", "frozen", "mutable", "attrs", "s"} or "NamedTuple" in bases) and not any("." + "__init__@" in m for m in cls["methods"]):
                held = [(x.child_by_field_name("left"), _t(x.child_by_field_name("type"), self.src)) for c in body.named_children for x in (c.named_children[0] if c.type == "expression_statement" and c.named_children else c,)
                        if x.type == "assignment" and x.child_by_field_name("type") is not None and x.child_by_field_name("left").type == "identifier"
                        and "ClassVar" not in _t(x.child_by_field_name("type"), self.src) and "init=False" not in _t(x.child_by_field_name("right"), self.src).replace(" ", "")]
                if held:
                    self._born(node, [(_t(n, self.src), n, True) for n, _ in held], {_t(n, self.src): t.split(".")[-1] for n, t in held})
            self._fn_stack = fn_stack_backup
            self._cls_stack.pop()
            return
        if ty == "function_definition":
            decos, self._pending_decorators = self._pending_decorators, []
            name = _t(node.child_by_field_name("name"), self.src)
            params, ptypes = self._py_params(node.child_by_field_name("parameters"))
            in_class = bool(self._cls_stack) and (len(self._fn_stack) <= 1)
            if in_class and params and params[0] in ("self", "cls"):
                params = params[1:]
            if not in_class:
                saved = self._cls_stack
                self._cls_stack = []
            fn = self.new_function(name, node, params, kind="method" if in_class else "function",
                                   annotations=decos, param_types=ptypes)
            plist = node.child_by_field_name("parameters")
            if plist is not None:
                defaults = {}
                for p in plist.named_children:
                    if p.type in ("default_parameter", "typed_default_parameter"):
                        defaults[_t(p.child_by_field_name("name"), self.src)] =                             _t(p.child_by_field_name("value"), self.src)[:160]
                if defaults:
                    fn["param_defaults"] = defaults
            if not in_class:
                self._cls_stack = saved
            self._fn_stack.append(fn)
            body = node.child_by_field_name("body")
            if body is not None:
                self.visit_children(body, self.visit_python)
            self._fn_stack.pop()
            return
        if ty == "assignment" and node.child_by_field_name("type") is not None and self._cls_stack and len(self._fn_stack) == 1:
            f = _t(node.child_by_field_name("left"), self.src)
            if f.isidentifier():                             # class OrderIn(BaseModel): order_id: int
                self._cls_stack[-1].setdefault("shape", {})[f] = _t(node.child_by_field_name("type"), self.src)[:80]
                self._field_holds(self._cls_stack[-1], f, node.child_by_field_name("type"), node)
        if ty == "assignment":
            _lft = node.child_by_field_name("left")
            _rgt = node.child_by_field_name("right")
            if _lft is not None and _lft.type == "subscript" and _rgt is not None:
                _obj = _lft.child_by_field_name("value")
                _key = _lft.child_by_field_name("subscript")
                if _obj is not None:
                    self.add_call(node, "=[]", _t(_obj, self.src)[:80], [x for x in (_key, _rgt) if x is not None], kind="assign")
                    _on = _t(_obj, self.src)
                    if re.match(r"^(self\.)?[A-Za-z_]\w*$", _on) and self._fn_stack:
                        # d['k'] = v → d 에 v 가 담김 (컨테이너 누적)
                        self._acc_assign = True
                        try:
                            self.add_assign(_on.replace("self.", "this.", 1), _rgt, node.start_point[0] + 1, key=self._key(_key), named=self.analyze_expr(_key))
                        finally:
                            self._acc_assign = False
                    if _key is not None and re.match(r"^[A-Za-z_]\w*$", _on) and self._fn_stack and not self._in_dead(node):
                        _ki, _vi = self.analyze_expr(_key), self.analyze_expr(_rgt)
                        self._fn_stack[-1].setdefault("coll_ops", {}).setdefault(_on, []).append(
                            {"op": "put", "line": node.start_point[0] + 1,
                             "args": [{k: x.get(k) for k in ("text", "idents", "sources", "literal", "calls")} for x in (_ki, _vi)]})

        if ty == "assignment" or ty == "augmented_assignment":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            lt = _t(left, self.src)
            if lt.startswith("self."):
                lt = "this." + lt[5:]
            vtype = ""
            if right is not None and right.type == "call":
                fnode = right.child_by_field_name("function")
                cand = _t(fnode, self.src).split(".")[-1]
                if cand[:1].isupper():
                    vtype = cand
            if right is not None and right.type == "call" and left is not None and left.type == "identifier":
                fname = _t(right.child_by_field_name("function"), self.src).split(".")[-1]
                if fname in ("Blueprint", "APIRouter", "Flask", "FastAPI", "Quart", "Sanic", "Router", "APIBlueprint",
                             "Namespace", "DefaultRouter", "SimpleRouter"):
                    rt = _t(right, self.src)
                    m = re.search(r"(?:url_prefix|prefix|path)\s*=\s*['\"]([^'\"]*)['\"]", rt)
                    deps = re.search(r"dependencies\s*=\s*\[([^\]]*)\]", rt)
                    own = next((_strip_quotes(_t(a, self.src)) for a in right.child_by_field_name("arguments").named_children[:1] if a.type == "string"), "") if fname == "Namespace" and not m else ""          # Flask-RESTX: 주소를 적지 않은 Namespace('pay') 는 /pay 다
                    self._mount(kind="decl", var=lt, prefix=m.group(1) if m else own and "/" + own, line=node.start_point[0] + 1,
                                deps=deps.group(1)[:200] if deps else "", ctor=fname)
            if left is not None and left.type in ("pattern_list", "tuple_pattern", "list_pattern") and (rows := each.seats(left, right, self.src)):
                for nm, v in ((nm, v) for ns, v in rows for nm in ns):
                    self.add_assign(nm, v, node.start_point[0] + 1)
            elif left is not None and left.type in ("pattern_list", "tuple_pattern"):
                flat = not any(c.type == "list_splat_pattern" for c in left.named_children)
                for i, c in enumerate(left.named_children):
                    self.add_assign(_t(c, self.src).lstrip("*"), right, node.start_point[0] + 1, nth=i if flat else None)
            else:
                self.add_assign(lt, right, node.start_point[0] + 1, vtype)
                if lt.startswith("this.") and vtype and self._cls_stack:
                    self._cls_stack[-1]["fields"][lt[5:]] = vtype
                if self._cls_stack and len(self._fn_stack) == 1 and right is not None:
                    # 클래스 본문 속성 (DRF permission_classes 등)
                    self._cls_stack[-1].setdefault("attrs", {})[lt] = _t(right, self.src)[:200]
        if ty == "named_expression":                         # if (cmd := request.args.get("cmd")):
            self._turn(_t(node.child_by_field_name("name"), self.src), node.child_by_field_name("value"), node.start_point[0] + 1)
        if ty == "match_statement" and node.child_by_field_name("subject") is not None:                 # match request.json: case {"cmd": cmd}:
            stack = [c.named_children[0] for c in (node.child_by_field_name("body") or node).named_children if c.type == "case_clause" and c.named_children]
            while stack:
                x = stack.pop()
                if x.type == "dotted_name" and x.parent.type != "class_pattern" and _t(x, self.src).isidentifier() or x.type == "identifier" and x.parent.type == "splat_pattern":
                    self._turn(_t(x, self.src), node.child_by_field_name("subject"), x.start_point[0] + 1)
                else:
                    stack.extend(x.named_children)
        if ty in ("for_statement", "for_in_clause"):
            # for_in_clause: 컴프리헨션/생성식의 루프 변수 ([f":id{i}" for i in range(len(xs))] 의 i ← range(len(xs)))
            if (got := each.turn(node, "python")) is not None:
                own, nums = each.keyed(node, *got, "python", self.src), each.numbered(*got, "python", self.src)
                for nm in each.names_in(got[0], self.src) or [_t(got[0], self.src)]:
                    self._turn(nm, got[1], node.start_point[0] + 1, keys=nm in own, num=nm in nums)
        if ty == "as_pattern" and node.parent is not None and node.parent.type == "with_item":
            alias = node.child_by_field_name("alias")
            val = node.named_children[0] if node.named_children else None
            if alias is not None and val is not None:
                vtype = ""
                if val.type == "call":
                    cand = _t(val.child_by_field_name("function"), self.src).split(".")[-1]
                    vtype = cand if cand[:1].isupper() else ""
                self.add_assign(_t(alias, self.src).strip(), val, node.start_point[0] + 1, vtype)
        if ty == "call":
            fnode = node.child_by_field_name("function")
            al = node.child_by_field_name("arguments")
            arg_nodes, arg_names = [], []
            if al is not None:
                for a in al.named_children:
                    if a.type == "keyword_argument":
                        arg_nodes.append(a.child_by_field_name("value"))
                        arg_names.append(_t(a.child_by_field_name("name"), self.src))
                    elif a.type != "comment":
                        arg_nodes.append(a)
                        arg_names.append(None)
            if fnode is not None and fnode.type == "attribute":
                name = _t(fnode.child_by_field_name("attribute"), self.src)
                recv = _t(fnode.child_by_field_name("object"), self.src)
            else:
                name, recv = _t(fnode, self.src), ""
            call = self.add_call(node, name, recv, [a for a in arg_nodes if a is not None], arg_names=arg_names)
            if arg_nodes and None not in arg_nodes:
                self._hand(name, None, arg_nodes)
                self._later(name, recv, arg_nodes, arg_names)
            self._py_route_call(node, call)
            self._py_mount_call(call)
        self.visit_children(node, self.visit_python)

    _PY_WRAP = re.compile(r"^\s*([\w.]+)\((.*)\)\s*$", re.S)

    def _unwrap_handler(self, h: str) -> tuple[str, list[str]]:
        """login_required(views.export) / csrf_exempt(View.as_view()) → (views.export, [login_required])"""
        wrappers = []
        h = h.strip()
        for _ in range(4):
            if h.endswith(".as_view()") or re.search(r"\.as_view\(.*\)$", h):
                break
            m = self._PY_WRAP.match(h)
            if not m or m.group(1).endswith("as_view"):
                break
            wrappers.append(m.group(1).split(".")[-1])
            h = m.group(2).split(",")[0].strip()
        return h, wrappers

    def _py_route_call(self, node: Node, call: dict | None):
        """Django urls.py: path('x/', views.fn) / re_path / url() / include(), Flask add_url_rule, FastAPI add_api_route,
        DRF router.register"""
        if call is None:
            return
        args = call["args"]
        if call["name"] in ("path", "re_path", "url") and ("urls" in self.rel or "router" in self.rel) and \
                len(args) >= 2 and args[0]["literal"]:
            handler = args[1]["text"]
            prefix = _strip_quotes(args[0]["text"])
            if prefix.startswith("^"):
                prefix = re.sub(r"[\^$]", "", prefix)
            mi = re.search(r"include\(\s*['\"]([\w.]+)['\"]", handler)
            if mi or "include(" in handler:
                tgt = re.search(r"include\(\s*([\w.]+)", handler)
                self._mount(kind="include", prefix=prefix, module=mi.group(1) if mi else "",
                            target=tgt.group(1) if tgt and not mi else "", line=call["line"])
                return
            h, wrappers = self._unwrap_handler(handler)
            self.routes.append({"framework": "django", "method": "ANY", "path": prefix,
                                "handler_ref": h.split(".")[-1].replace(".as_view()", "").replace("()", ""),
                                "handler_cls": h.split(".")[-2] if h.count(".") >= 1 else "", "handler": h.split(".as_view(")[0].split("(")[0],
                                "middlewares": wrappers, "as_view": ".as_view(" in h or "View" in h,
                                "file": self.rel, "line": call["line"], "code": call["code"], "repo": self.repo})
            return
        if call["name"] in ("add_url_rule", "add_api_route", "add_route", "api_route") and args and args[0]["literal"] and _strip_quotes(args[0]["text"]) not in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "*"):
            view = next((a for a in args if a.get("name") in ("view_func", "endpoint", "handler")), None)
            if view is None and len(args) >= 2:
                view = args[2] if call["name"] == "add_url_rule" and len(args) >= 3 else args[1]
            if view is None:
                return
            h = view["text"]
            if re.fullmatch(r"[A-Za-z_]\w*", h):
                # signurl_view = SignURL.as_view('signurl'); bp.add_url_rule('/x', view_func=signurl_view)
                mv = re.search(rb"(?m)^[ \t]*" + re.escape(h.encode()) + rb"[ \t]*=[ \t]*([\w.]+\.as_view\()", self.src)
                if mv:
                    h = mv.group(1).decode("utf-8", "replace")
            meth = next((a["text"] for a in args if a.get("name") == "methods"), "")
            cls = re.match(r"^([\w.]+)\.as_view\(", h)
            self.routes.append({"framework": "fastapi/flask", "method": re.sub(r"[\[\]'\" ]", "", meth).upper() or "ANY",
                                "path": _strip_quotes(args[0]["text"]),
                                "handler_ref": "" if cls else h.split(".")[-1], "handler_cls": cls.group(1).split(".")[-1] if cls else "",
                                "handler": cls.group(1) if cls else h, "as_view": bool(cls), "recv": call["recv"], "file": self.rel, "line": call["line"],
                                "code": call["code"], "repo": self.repo})
            return
        if self._py_each(node, call):
            return
        if call["name"] == "add_resource" and len(args) >= 2 and not args[0]["literal"] and \
                re.fullmatch(r"[\w.]+", args[0]["text"]) and any(a["literal"] and not a.get("name") for a in args[1:]):
            # Flask-RESTful / Flask-RESTX: api.add_resource(Resource 클래스, '/path', '/path2', endpoint=...)
            #   → 클래스의 get/post/put/patch/delete 메서드가 진입점
            for a in args[1:]:
                if a["literal"] and not a.get("name") and _strip_quotes(a["text"]).startswith("/"):
                    self.routes.append({"framework": "flask", "method": "ANY", "path": _strip_quotes(a["text"]),
                                        "handler_ref": "", "handler_cls": args[0]["text"].split(".")[-1], "as_view": True, "handler": args[0]["text"],
                                        "recv": call["recv"], "file": self.rel, "line": call["line"], "code": call["code"],
                                        "repo": self.repo})
            return
        if call["name"] in ("Route", "WebSocketRoute") and call["recv"] in ("", "routing", "starlette.routing") and \
                args and args[0]["literal"] and _strip_quotes(args[0]["text"]).startswith("/"):
            # Starlette: Route("/path", endpoint=self.handler | func | HTTPEndpoint 클래스, methods=[...])
            view = next((a for a in args if a.get("name") == "endpoint"), None) or (args[1] if len(args) >= 2 and not args[1].get("name") else None)
            if view is None:
                return
            h = view["text"].strip()
            meth = next((a["text"] for a in args if a.get("name") == "methods"), "")
            last = h.split(".")[-1]
            is_cls = bool(re.fullmatch(r"[A-Z]\w*", last)) and not h.startswith("self.")
            self.routes.append({"framework": "starlette", "method": re.sub(r"[\[\]'\" ]", "", meth).upper() or ("WS" if call["name"] == "WebSocketRoute" else "GET"),
                                "path": _strip_quotes(args[0]["text"]), "handler_ref": "" if is_cls else last,
                                "handler_cls": last if is_cls else "", "as_view": is_cls, "recv": call["recv"], "handler": h,
                                "file": self.rel, "line": call["line"], "code": call["code"], "repo": self.repo})
            return
        if call["name"] == "register" and len(args) >= 2 and args[0]["literal"] and re.search(r"(?i)router", call["recv"]):
            self.routes.append({"framework": "drf", "method": "VIEWSET", "path": "/" + _strip_quotes(args[0]["text"]).strip("^/"),
                                "handler_ref": "", "handler_cls": args[1]["text"].split(".")[-1], "viewset": True, "handler": args[1]["text"],
                                "recv": call["recv"], "file": self.rel, "line": call["line"], "code": call["code"],
                                "repo": self.repo})

    _PY_ADDS = {"add_url_rule": ("view_func", 2), "add_api_route": ("endpoint", 1), "add_route": ("route", 1), "add_websocket_route": ("route", 1), "add_api_websocket_route": ("endpoint", 1)}

    def _py_each(self, node: Node, call: dict) -> bool:
        """주소가 글자가 아닌 등록 app.add_url_rule(path, view_func=fn) 과, 꾸미개를 바로 부른 등록 mcp.custom_route("/x", methods=["GET"])(handler)"""
        def split(n):
            al = n.child_by_field_name("arguments")
            kids = [a for a in al.named_children if a.type != "comment"] if al is not None else []
            return [a for a in kids if a.type != "keyword_argument"], {_t(a.child_by_field_name("name"), self.src): a.child_by_field_name("value") for a in kids if a.type == "keyword_argument"}
        pos, named = split(node)
        f = node.child_by_field_name("function")
        made = f is not None and f.type == "call" and len(pos) == 1 and not named and (g := f.child_by_field_name("function")) is not None and g.type == "attribute"
        if made:
            name, recv = _t(g.child_by_field_name("attribute"), self.src), _t(g.child_by_field_name("object"), self.src)
            handler, (pos, named) = pos[0], split(f)
            if name not in ("route", "custom_route", "api_route", "websocket", "websocket_route", "get", "post", "put", "delete", "patch") or not pos:
                return False
            if name in ("get", "post", "put", "delete", "patch") and not (recv in self._router_vars or recv.split(".")[-1].lower().endswith(("app", "router", "api", "bp", "blueprint"))):
                return False
            how = ["s", name.upper()] if name in ("get", "post", "put", "delete", "patch") else ["s", "WEBSOCKET"] if name.startswith("websocket") else named.get("methods") or (pos[1] if len(pos) > 1 else ["s", "GET"])
        elif call["name"] in self._PY_ADDS and pos and not call["args"][0]["literal"]:
            key, at = self._PY_ADDS[call["name"]]
            name, recv = call["name"], call["recv"]
            handler = next((named[k] for k in (key, "endpoint", "view_func", "handler", "route") if k in named and not (k == "endpoint" and call["name"] == "add_url_rule")), None) or (pos[at] if len(pos) > at else pos[-1] if len(pos) > 1 else None)
            if handler is None:
                return False
            how = named.get("methods") or ["s", "WEBSOCKET" if "websocket" in name else "GET" if name == "add_url_rule" else "ANY"]
        else:
            return False
        x = unroll.each(self, node, pos[0], how, handler, forced=made)
        if x is None:
            return False
        self.routes.append({"framework": "starlette" if name in ("custom_route", "add_route", "add_websocket_route", "websocket_route") else "fastapi/flask", "method": "ANY", "path": "", "each": x, "only": 1,
                            "sure": 1, "recv": recv, "file": self.rel, "line": call["line"], "code": call["code"], "repo": self.repo, "middlewares": []})
        return True

    def _py_mount_call(self, call: dict | None):
        if call is None:
            return
        args = call["args"]
        if call["name"] in ("register_blueprint", "include_router", "mount", "register_api", "add_namespace") and args:
            pfx = next((a["text"] for a in args if a.get("name") in ("url_prefix", "prefix", "path")), "")
            target = next((a["text"] for a in args if not a.get("name")), "")
            if call["name"] == "mount" and len(args) >= 2 and args[0]["literal"]:
                pfx, target = args[0]["text"], args[1]["text"]
            deps = next((a["text"] for a in args if a.get("name") == "dependencies"), "")
            self._mount(kind="mount", var=call["recv"], target=target, prefix=_strip_quotes(pfx), line=call["line"],
                        deps=deps[:200], sub=call["name"] == "mount")

    # ==================================================================== JS
    def _js_params(self, plist: Node | None) -> tuple[list[str], dict, list[list[str]]]:
        params, ptypes, pannos = [], {}, []
        if plist is None:
            return params, ptypes, pannos
        nodes = plist.named_children if plist.type == "formal_parameters" else [plist]
        for p in nodes:
            if p.type in ("comment",):
                continue
            pat = p.child_by_field_name("pattern") if p.type in ("required_parameter", "optional_parameter") else p
            if pat is not None and pat.type == "assignment_pattern":
                pat = pat.child_by_field_name("left")
            name = _t(pat, self.src) if pat is not None else _t(p, self.src)
            if pat is not None and pat.type in ("object_pattern", "array_pattern"):
                name = _t(pat, self.src)
            params.append(name.lstrip("."))
            tnode = p.child_by_field_name("type")
            if tnode is not None:
                ptypes[name] = _t(tnode, self.src).lstrip(":").strip().split("<")[0].split(".")[-1]
            annos = []
            for c in p.children:
                if c.type == "decorator":
                    dt = _t(c, self.src)
                    annos.append(dt.lstrip("@").split("(")[0])
                    annos.extend(re.findall(r"\b(Parse(?:Int|Float|Bool|UUID|Enum|Array)Pipe)\b", dt))
            pannos.append(annos)
        return params, ptypes, pannos

    def _js_decorator(self, d: Node) -> dict:
        expr = next((c for c in d.named_children), None)
        info = {"name": "", "args": [], "kv": {}, "line": d.start_point[0] + 1}
        target = expr
        if expr is not None and expr.type == "call_expression":
            target = expr.child_by_field_name("function")
            al = expr.child_by_field_name("arguments")
            if al is not None:
                for a in al.named_children:
                    if a.type == "object":
                        for pr in a.named_children:
                            if pr.type == "pair":
                                info["kv"][_strip_quotes(_t(pr.child_by_field_name("key"), self.src))] = \
                                    _strip_quotes(_t(pr.child_by_field_name("value"), self.src))
                    else:
                        info["args"].append(_strip_quotes(_t(a, self.src)))
        info["name"] = _t(target, self.src).split(".")[-1]
        return info

    def _js_lent_this(self, node: Node) -> bool:
        """function () { … } 의 this 는 바깥의 this 가 아니다. 넘겨 준 것만 같다: function () { … }.bind(this) · xs.forEach(function () { … }, this)"""
        up = node.parent
        while up is not None and up.type == "parenthesized_expression":
            up = up.parent
        if up is not None and up.type == "member_expression":
            call = up.parent
            return _t(up.child_by_field_name("property"), self.src) == "bind" and call is not None and _t(call.child_by_field_name("arguments"), self.src).strip("() ").split(",")[0] == "this"
        return up is not None and up.type == "arguments" and _t(up.named_children[-1], self.src) == "this"

    def _js_function(self, node: Node, name: str, kind: str, decorators: list[dict] | None = None):
        params, ptypes, pannos = self._js_params(node.child_by_field_name("parameters")
                                                 or node.child_by_field_name("parameter"))
        fn = self.new_function(name, node, params, kind=kind, annotations=decorators or [],
                               param_types=ptypes, param_annos=pannos)
        if kind == "method" and name == "constructor" and self._cls_stack:
            # TS 생성자 파라미터 프로퍼티 (private readonly svc: UserService)
            for p, t in ptypes.items():
                self._cls_stack[-1]["fields"][p] = t
            self._js_router_typed({"this." + p: t for p, t in ptypes.items()})
            plist = node.child_by_field_name("parameters")
            self._keep(fn, [(_t(n, self.src), n) for p in (plist.named_children if plist is not None else ()) if any(c.type in ("accessibility_modifier", "readonly", "override_modifier") for c in p.children)
                            and (n := p.child_by_field_name("pattern")) is not None and n.type == "identifier"])
        self._js_router_typed(ptypes)
        if kind == "anon" and node.type != "arrow_function" and not self._js_lent_this(node):
            fn["own_this"] = True
        self._fn_stack.append(fn)
        body = node.child_by_field_name("body")
        if body is not None:
            if body.type in ("statement_block",):
                self.visit_children(body, self.visit_js)
            else:
                self.add_assign("<return>", body, body.start_point[0] + 1)      # (n) => n + 1
                self.visit_js(body)
        self._fn_stack.pop()
        return fn

    def _js_object(self, name: str, obj: Node | None) -> None:
        """맨 위의 객체가 담은 것: { user: require('./user'), order: new Order(), mail } → 가져다 쓰는 파일에서 따라갈 수 있게"""
        if obj is None or obj.type != "object" or len(self._fn_stack) != 1:
            return
        out = {}
        for c in obj.named_children[:200]:
            if c.type == "shorthand_property_identifier":
                out[_t(c, self.src)] = _t(c, self.src)
            elif c.type == "pair":
                v = c.child_by_field_name("value")
                if v is not None and v.type in ("identifier", "new_expression", "call_expression"):
                    out[_strip_quotes(_t(c.child_by_field_name("key"), self.src))] = _t(v, self.src)[:120]
        if out:
            self._fn_stack[0].setdefault("objs", {})[name] = out

    def _js_export(self, node: Node) -> None:
        """이 파일이 무엇을 내보내는가: export default X · export { a as b } · export { a } from './c' · export * from './d'"""
        top = self._fn_stack[0]
        val, src = node.child_by_field_name("value"), node.child_by_field_name("source")
        if val is not None:
            top["default"] = {"text": _t(val, self.src)[:150], "line": node.start_point[0] + 1}
            self._js_object("default", val)
        elif any(c.type == "default" for c in node.children):          # export default class X {} · export default function f() {}
            made = node.child_by_field_name("declaration") or node
            top["default"] = {"text": _t(made.child_by_field_name("name"), self.src) or _t(made, self.src)[:150], "line": node.start_point[0] + 1}
        mod = _strip_quotes(_t(src, self.src)) if src is not None else ""
        clause = next((c for c in node.children if c.type in ("export_clause", "namespace_export")), None)
        if clause is None:
            if mod:
                top.setdefault("export_all", []).append(mod)
        elif clause.type == "namespace_export":
            top.setdefault("reexports", {})[_t(clause.named_children[-1], self.src)] = {"mod": mod, "name": "*"}
        else:
            for s in clause.named_children:
                if s.type == "export_specifier":
                    nm = _t(s.child_by_field_name("name"), self.src)
                    al = _t(s.child_by_field_name("alias"), self.src) or nm
                    if mod:
                        top.setdefault("reexports", {})[al] = {"mod": mod, "name": nm}
                    elif al == "default":
                        top["default"] = {"text": nm, "line": node.start_point[0] + 1}
                    elif al != nm:
                        top.setdefault("exports", {})[al] = nm

    def visit_js(self, node: Node):
        ty = node.type
        if ty in ("export_statement",):
            decos = [self._js_decorator(c) for c in node.children if c.type == "decorator"]
            if decos:
                self._pending_decorators = decos
            self._js_export(node)
            self.visit_children(node, self.visit_js)
            return
        if ty in ("class_declaration", "class", "abstract_class_declaration"):
            decos = self._pending_decorators + [self._js_decorator(c) for c in node.children if c.type == "decorator"]
            self._pending_decorators = []
            name = _t(node.child_by_field_name("name"), self.src) or "<anon_class>"
            bases = []
            for c in node.children:
                if c.type == "class_heritage":
                    for h in c.named_children:
                        for v in (h.named_children if h.type in ("extends_clause", "implements_clause") else [h]):
                            bases.append(_t(v, self.src).split("<")[0].split(".")[-1])
            cls = {"name": name, "repo": self.repo, "file": self.rel, "line": node.start_point[0] + 1,
                   "kind": "class", "bases": bases, "fields": {}, "field_annos": {}, "annotations": decos,
                   "methods": [], "end_line": node.end_point[0] + 1}
            self.classes.append(cls)
            self._cls_stack.append(cls)
            body = node.child_by_field_name("body")
            pending: list[dict] = []
            if body is not None:
                for c in body.children:
                    if c.type == "decorator":
                        pending.append(self._js_decorator(c))
                    elif c.type == "method_definition":
                        mname = _t(c.child_by_field_name("name"), self.src)
                        self._js_function(c, mname, "method", pending)
                        pending = []
                    elif c.type in ("public_field_definition", "field_definition"):
                        fname = _t(c.child_by_field_name("name") or c.child_by_field_name("property"), self.src)
                        tnode = c.child_by_field_name("type")
                        val = c.child_by_field_name("value")
                        if val is not None and val.type in _JS_FN:
                            self._js_function(val, fname, "method", pending)
                        else:
                            self._js_router_decl("this." + fname, val, c)
                            if tnode is not None:
                                cls["fields"][fname] = _t(tnode, self.src).lstrip(":").strip().split("<")[0]
                                self._js_router_typed({"this." + fname: cls["fields"][fname]})
                            elif self._js_new_type(val):     # private ctl = new DockController()
                                cls["fields"][fname] = self._js_new_type(val)
                            fd = pending + [self._js_decorator(x) for x in c.children if x.type == "decorator"]
                            if fd:
                                cls["field_annos"][fname] = fd
                                self._field_holds(cls, fname, None, c)
                            if val is not None:
                                self.visit_js(val)
                        pending = []
                    else:
                        self.visit_js(c)
            self._cls_stack.pop()
            return
        if ty in ("function_declaration", "generator_function_declaration"):
            name = _t(node.child_by_field_name("name"), self.src)
            saved, self._cls_stack = self._cls_stack, []
            self._js_function(node, name, "function")
            self._cls_stack = saved
            return
        if ty == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val = node.child_by_field_name("value")
            if self._fn_stack and self._fn_stack[-1].get("kind") == "anon" and name_node is not None:                 # 콜백이 스스로 만든 이름. 나머지는 바깥 함수의 변수다
                self._fn_stack[-1].setdefault("own", []).extend(self._js_pattern_names(name_node) if name_node.type != "identifier" else [_t(name_node, self.src)])
            if val is not None and val.type in _JS_FN:
                saved, self._cls_stack = self._cls_stack, []
                self._js_function(val, _t(name_node, self.src), "function")
                self._cls_stack = saved
                return
            if val is not None and name_node is not None and name_node.type == "identifier":
                self._js_object(_t(name_node, self.src), val)
                self._js_router_decl(_t(name_node, self.src), val, node)
                if val.type == "array" and len(self._fn_stack) == 1:
                    self._js_tables[_t(name_node, self.src)] = val
            if name_node is not None and name_node.type == "array_pattern" and val is not None and \
                    re.match(r"^(React\.)?(useState|useReducer|useRecoilState|useAtom|signal|ref|reactive)\b", _t(val, self.src)):
                nms = [_t(x, self.src) for x in name_node.named_children if x.type in ("identifier", "shorthand_property_identifier_pattern")]
                if len(nms) >= 2:                 # const [user, setUser] = useState(x) → setUser(v) 는 user = v
                    self._state_setters[nms[1]] = (nms[0], self._fn_stack[-1] if self._fn_stack else None)
            if name_node is not None and name_node.type == "array_pattern" and (rows := each.seats(name_node, val, self.src)):
                for nm, v in ((nm, v) for ns, v in rows for nm in ns):
                    self.add_assign(nm, v, node.start_point[0] + 1)
            elif name_node is not None and name_node.type in ("object_pattern", "array_pattern"):
                parts = self._js_pattern_parts(name_node)
                for nm in self._js_pattern_names(name_node):
                    self.add_assign(nm, val, node.start_point[0] + 1, part=parts.get(nm))
            else:
                self.add_assign(_t(name_node, self.src), val, node.start_point[0] + 1, self._js_new_type(val))
            self.visit_children(node, self.visit_js)
            return
        if ty == "augmented_assignment_expression":
            self.add_assign(self._bare(node.child_by_field_name("left")), node.child_by_field_name("right"), node.start_point[0] + 1)
        if ty == "for_in_statement":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and right is not None:
                names = self._js_pattern_names(left) if left.type in ("object_pattern", "array_pattern") else \
                    [_t(left, self.src).replace("const ", "").replace("let ", "").replace("var ", "").strip()]
                own = each.keyed(node, left, right, "js", self.src)
                for nm in names:
                    self._turn(nm, right, node.start_point[0] + 1, keys=nm in own)
                    if self._fn_stack and _t(right, self.src) in self._JS_ASKED and any(c.type == "await" for c in node.children):          # for await (const chunk of req)
                        self._fn_stack[-1]["assigns"][nm][-1]["sources"] = [f"for await (… of {_t(right, self.src)})"]
        if ty == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            lt = self._bare(left)
            if right is not None and right.type in _JS_FN:
                saved, self._cls_stack = self._cls_stack, []
                self._js_function(right, lt.split(".")[-1], "function")
                self._cls_stack = saved
                return
            self._js_object(lt, right)
            self._js_router_decl(lt, right, node)
            if left is not None and left.type in ("object_pattern", "array_pattern"):
                parts = self._js_pattern_parts(left)
                for nm in self._js_pattern_names(left):
                    self.add_assign(nm, right, node.start_point[0] + 1, part=parts.get(nm))
            else:
                self.add_assign(lt, right, node.start_point[0] + 1, self._js_new_type(right))
            if left is not None and right is not None:
                prop, obj = "", ""
                if left.type == "member_expression":
                    prop = _t(left.child_by_field_name("property"), self.src)
                    obj = self._bare(left.child_by_field_name("object"))
                elif left.type == "identifier" and lt == "location":
                    prop = "location"
                if prop in ("innerHTML", "outerHTML", "srcdoc", "body", "href", "location"):
                    self.add_call(node, "=" + prop, obj, [right], kind="assign")
                if left.type == "subscript_expression":
                    # obj[key] = v / obj[a][b] = v : 키가 외부 값이면 __proto__ 오염 가능
                    keys, cur = [], left
                    while cur is not None and cur.type == "subscript_expression":
                        idx = cur.child_by_field_name("index")
                        if idx is not None and idx.type not in ("string", "number"):
                            keys.append(idx)
                        cur = cur.child_by_field_name("object")
                    if keys:
                        self.add_call(node, "=[]", self._bare(cur)[:80] if cur is not None else "", keys + [right], kind="assign")
            if lt.startswith("this.") and self._cls_stack:
                t = self._js_new_type(right)
                if t:
                    self._cls_stack[-1]["fields"][lt[5:]] = t
        if ty == "pair":
            # 객체 리터럴의 함수 값: module.exports = { getUser: async (req, res) => {...} }
            key = node.child_by_field_name("key")
            val = node.child_by_field_name("value")
            if key is not None and val is not None and val.type in _JS_FN:
                saved, self._cls_stack = self._cls_stack, []
                fn = self._js_function(val, _strip_quotes(_t(key, self.src)), "function")
                self._cls_stack = saved
                if self._fn_stack:
                    self.calls.append({"caller": self._fn_stack[-1]["id"], "name": fn["name"], "recv": "<inline>", "args": [],
                                       "line": fn["line"], "code": self.code_line(fn["line"]), "kind": "inline",
                                       "target": fn["id"]})
                return
        if ty == "method_definition" and not self._cls_stack:
            # 객체 리터럴 메서드: { search(req, res) { ... } }
            saved, self._cls_stack = self._cls_stack, []
            self._js_function(node, _t(node.child_by_field_name("name"), self.src), "function")
            self._cls_stack = saved
            return
        if ty == "jsx_attribute":
            kids = node.named_children
            if kids and _t(kids[0], self.src) in ("dangerouslySetInnerHTML", "srcDoc") and len(kids) > 1:
                self.add_call(node, "=dangerouslySetInnerHTML", "", [kids[1]], kind="assign")
            elif kids and _t(kids[0], self.src) in ("href", "src", "action", "formAction") and len(kids) > 1 and \
                    kids[1].type == "jsx_expression":
                self.add_call(node, "=" + _t(kids[0], self.src), "jsx", [kids[1]], kind="assign")
        if ty in _JS_FN:
            # 콜백 등 이름 없는 함수: 별도 함수 노드로 만들어 호출 관계 근거를 남긴다
            parent_call = node.parent.parent if node.parent is not None and node.parent.type == "arguments" else None
            label = "<anon>"
            if parent_call is not None and parent_call.type == "call_expression":
                to = parent_call.child_by_field_name("function")
                said = _t(to, self.src)
                if to is not None and to.type == "member_expression" and (len(said) > 40 or "\n" in said):             # router.get('/', f).post('/', g) 의 g → router.post
                    said = f"{self._js_chain_top(to).split(chr(10))[0].strip()[:24]}.{_t(to.child_by_field_name('property'), self.src)}"
                label = f"<callback:{said[:40]}>"
            saved, self._cls_stack = self._cls_stack, []
            fn = self._js_function(node, label, "anon")
            self._cls_stack = saved
            # 부모 함수가 익명 함수를 '정의-호출'한다고 간주 (콜백 연결)
            if len(self._fn_stack) >= 1:
                self.calls.append({"caller": self._fn_stack[-1]["id"], "name": fn["name"], "recv": "<inline>",
                                   "args": [], "line": fn["line"], "code": self.code_line(fn["line"]),
                                   "kind": "inline", "target": fn["id"]})
            node_fn_id = fn["id"]
            self._last_anon = node_fn_id
            return
        if ty in ("call_expression", "new_expression"):
            fnode = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            al = node.child_by_field_name("arguments")
            arg_nodes = [a for a in al.named_children if a.type != "comment"] if al is not None else []
            if fnode is not None and fnode.type == "member_expression":
                name = _t(fnode.child_by_field_name("property"), self.src)
                recv = _t(fnode.child_by_field_name("object"), self.src)
            else:
                name, recv = _t(fnode, self.src), ""
            if ty == "new_expression":
                recv = "new"
            call = self.add_call(node, name, recv, arg_nodes, kind="new" if ty == "new_expression" else "call")
            # 자식 방문 (콜백 익명함수 생성) 후 라우트 판단
            self._last_anon = None
            made = {}
            for a in arg_nodes:
                self._last_anon = None
                self.visit_js(a)
                if self._last_anon:
                    made[a.id] = self._last_anon
            if fnode is not None:
                self.visit_js(fnode)
            if arg_nodes and fnode is not None and fnode.type == "member_expression":
                self._hand(name, fnode.child_by_field_name("object"), arg_nodes, made)
            if arg_nodes and ty == "call_expression":
                self._later(name, recv, arg_nodes)
                cb = self._unwrap(fnode)
                if cb is not None and cb.type in each.CALLBACK and self._last_anon:
                    self._called_here(next(f for f in reversed(self.functions) if f["id"] == self._last_anon), cb, arg_nodes)
            if name in ("on", "once", "addListener") and recv in self._JS_ASKED and len(arg_nodes) > 1 and _strip_quotes(_t(arg_nodes[0], self.src)) == "data":
                self._js_stream(node, arg_nodes[1], recv)
            if call is None or not arg_nodes or ty == "new_expression" or not self._js_each(node, fnode, call, arg_nodes):
                self._js_route_call(call, arg_nodes, made.get(arg_nodes[-1].id, "") if arg_nodes else "", self._js_chain_top(fnode), self._js_route_of(fnode))
            return
        self.visit_children(node, self.visit_js)

    def _hand(self, name: str, recv: Node | None, args: list, made: dict | None = None, block: Node | None = None) -> None:
        """묶음에서 꺼낸 하나를 받는 콜백의 이름에 그 묶음을 대입한 것으로 적는다. made: 콜백 마디의 번호 → 따로 만든 함수의 번호 (자바·코틀린·파이썬의 람다 본문은 바깥 함수의 것이다)"""
        got = each.handed(self.family, name, _t(recv, self.src) if recv is not None else "", len(args)) if self._fn_stack else None
        if got is None:
            return
        seq, at, places = got
        cb = block if block is not None else args[at] if at < len(args) else None
        seq = recv if seq == "recv" else args[seq]
        if cb is None or seq is None:
            return
        if cb.type not in each.CALLBACK:                     # items.forEach(run): run 의 첫 인자가 items 의 하나다
            if 0 in places:
                self._calls_named(cb, [seq])
            return
        fn = None
        if made is not None:
            fn = next((f for f in reversed(self.functions) if f["id"] == made.get(cb.id)), None)
            if fn is None:
                return
            self._fn_stack.append(fn)
        names, own = each.taken(cb, self.src, self.family), each.keys_taken(cb, self.src, self.family, name, _t(seq, self.src)[:20])
        for i in places:
            for nm in names[i] if i < len(names) else ():
                self._turn(nm, seq, cb.start_point[0] + 1, fn is not None, nm in own)
        if fn is not None:
            self._fn_stack.pop()

    def _calls_named(self, cb: Node, values: list, spread: bool = False) -> None:
        """이름으로 넘긴 함수를 그 값으로 부른 것으로 적는다"""
        got = each.pointed(cb, self.src, self.family)
        if got is None or got[0] in ("Boolean", "Number", "String", "parseInt", "parseFloat", "str", "int", "float", "None", "undefined", "null"):
            return
        if spread:                                           # args=(x, y) · [$x, $y]
            values = [c.named_children[-1] if c.type == "array_element_initializer" and c.named_children else c for v in values for c in (v.named_children if v.type in ("tuple", "list", "array", "array_creation_expression") else [v])]
        call = self.add_call(cb, got[0], got[1], values)
        if call is not None:
            self._told = {*getattr(self, "_told", ()), self.cid(cb)}
            call["cid"] = self.cid(cb) + "'"                 # 이 마디 자체는 부르기가 아니다

    def _later(self, name: str, recv: str, args: list, names: list | None = None) -> None:
        """나중에 부르라고 넘긴 함수: pool.submit(run, x) · Thread(target=run, args=(x,)) · setTimeout(run, 10, x) · call_user_func([$this, 'run'], $x) · run.call(this, x)"""
        if self.family == "js" and name in ("call", "apply", "bind") and recv and args and not recv.endswith(")") and recv.replace(".", "").replace("_", "a").replace("$", "a").isalnum():
            to, _, own = recv.rpartition(".")
            values = args[1:]
            if name == "apply":
                values = [c for v in values for c in (v.named_children if v.type == "array" else [v])]
            call = self.add_call(args[0].parent, own, to, values)
            if call is not None:
                call["cid"] += "'"
            return
        got = each.LATER.get(self.family, {}).get(name)
        if got is None:
            return
        at, first, *spread = got
        if isinstance(at, str):
            kw = dict(zip(names or (), args))
            cb, values = kw.get(at), [kw[first]] if kw.get(first) is not None else []
        else:
            cb, values = args[at] if at < len(args) else None, args[first:]
        if cb is None or cb.type in each.CALLBACK or not values and self.family != "python":
            return
        self._calls_named(cb, values, bool(spread))

    def _called_here(self, fn: dict, cb: Node, args: list) -> None:
        """그 자리에서 부른 익명 함수: go func(x string) { … }(cmd) · ((x) => …)(q)"""
        names = each.taken(cb, self.src, self.family)
        if self.family == "go":
            names = [[p] for p in fn["params"]]
        self._fn_stack.append(fn)
        for nm, a in ((nm, a) for ns, a in zip(names, args) for nm in ns):
            self._turn(nm, a, cb.start_point[0] + 1, True)
        self._fn_stack.pop()

    def _turn(self, name: str, seq: Node, line: int, handed: bool = False, keys: bool = False, num: bool = False) -> None:
        """묶음에서 하나씩 꺼내 담는 이름. 같은 줄에서 바로 쓴다: for (const x of xs) run(x). keys: 값이 아니라 이름표만 받는다. num: 몇 번째인지만 받는다"""
        self.add_assign(name, seq, line)
        if self._fn_stack and (got := self._fn_stack[-1]["assigns"].get(name)):
            got[-1]["here"] = True
            if keys:
                got[-1]["at"] = dict.fromkeys(got[-1]["idents"], each.KEYS)
                num |= bool(got[-1].get("fields")) and "" not in got[-1]["fields"]
            if num:
                got[-1].update(idents=[], free=[], sources=[], calls=[])
            if handed:
                got[-1]["handed"] = True

    _JS_ASKED = frozenset(("req", "request", "ctx.req", "context.req", "this.req"))

    def _js_stream(self, node: Node, fn: Node, recv: str) -> None:
        """req.on("data", (chunk) => { body += chunk; }): 바깥 함수의 body 에 요청 본문이 쌓인다"""
        if fn.type not in _JS_FN or not self._fn_stack:
            return
        own = self._js_params(fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter"))[0]
        stack = [fn.child_by_field_name("body")]
        while stack:
            n = stack.pop()
            if n is None:
                continue
            to = n.child_by_field_name("left") if n.type in ("augmented_assignment_expression", "assignment_expression") else None
            if n.type == "call_expression" and (f := n.child_by_field_name("function")) is not None and f.type == "member_expression" and _t(f.child_by_field_name("property"), self.src) in ("push", "append", "write"):
                to = f.child_by_field_name("object")
            if to is not None and to.type == "identifier" and _t(to, self.src) not in own:
                self._fn_stack[-1]["assigns"].setdefault(_t(to, self.src), []).append(
                    {"idents": [], "sources": [f"{recv}.on(data)"], "line": node.start_point[0] + 1, "text": f'{recv}.on("data", …)', "calls": [], "free": [], "acc": True, "late": 1})
            stack.extend(n.named_children)

    # ------------------------------------------------------------ 라우터를 만들고 다는 곳
    _ROUTER_LIBS = {"express", "fastify", "koa", "koa-router", "@koa/router", "hono", "@hono/zod-openapi", "polka", "restify", "elysia", "router",
                    "express-promise-router", "@tinyhttp/app", "hyper-express", "ultimate-express", "restana"}
    _ROUTER_MADE = {"Router", "express", "express.Router", "fastify", "Fastify", "Koa", "KoaRouter", "Hono", "OpenAPIHono", "polka", "restify.createServer", "Elysia"}
    _ROUTER_TYPES = {"Router", "IRouter", "Express", "Application", "FastifyInstance", "Koa", "Hono", "Elysia"}

    def _js_router_made(self, val: Node | None) -> str:
        """라우터를 만드는 식이면 만든 것의 이름: express() · express.Router() · new Router({ prefix: '/x' }) · require('express').Router()"""
        val = self._js_chain_root(self._unwrap(val))
        if val is None or val.type not in ("call_expression", "new_expression"):
            return ""
        made = _t(val.child_by_field_name("function") or val.child_by_field_name("constructor"), self.src).split("<")[0].strip()
        if made in self._ROUTER_MADE:
            return made
        head, _dot, rest = made.partition(".")
        if made.startswith("require("):
            lib, rest = made[8:].partition(")")[0].strip().strip("'\"`"), made.partition(")")[2]
            return "Router" if lib in self._ROUTER_LIBS and rest in ("", ".Router", ".default") else ""
        lib = ((self._fn_stack[0].get("imports") or {}).get(head) or {}) if self._fn_stack else {}
        return "Router" if lib.get("mod") in self._ROUTER_LIBS and (rest == "Router" or not rest and lib.get("name") in ("*", "default")) else ""

    def _js_router_decl(self, name: str, val: Node | None, node: Node) -> None:
        """const router = express.Router() · this.app = express() · public router = Router()"""
        made = self._js_router_made(val)
        if not made or not re.fullmatch(r"[\w$.]+", name):
            return
        self._router_vars.add(name)
        var = f"{self._cls_stack[-1]['name']}.{name[5:]}" if name.startswith("this.") and self._cls_stack else name
        m = re.search(r"prefix\s*:\s*['\"`]([^'\"`]*)['\"`]", _t(val, self.src))
        self._mount(kind="decl", var=var, prefix=m.group(1) if m else "", line=node.start_point[0] + 1, ctor=made)

    def _js_router_typed(self, types: dict) -> None:
        """타입으로 라우터라고 적은 이름: (boats: Router) => … · private readonly app: Application"""
        self._router_vars |= {n for n, t in types.items() if t.split(".")[-1] in self._ROUTER_TYPES}

    def _js_chain_root(self, n: Node | None) -> Node | None:
        """app.use(a).use(b) · new Hono().get('/', f).post('/', g) 에서 맨 앞의 식"""
        while n is not None and n.type == "call_expression":
            f, name = n.child_by_field_name("function"), ""
            if f is not None and f.type == "member_expression":
                name = _t(f.child_by_field_name("property"), self.src)
            if name not in self._CHAINED or name == "route" and n.child_by_field_name("arguments").named_child_count < 2:          # router.route('/x').get(f) 의 앞부분은 주소다
                break
            n = f.child_by_field_name("object")
        return n

    def _js_chain_top(self, fnode: Node | None) -> str:
        """라우트를 이어 적은 라우터의 이름. 만들면서 바로 이어 적었으면(const docks = new Hono().get(…)) 그것을 담은 이름"""
        n = self._js_chain_root(fnode.child_by_field_name("object")) if fnode is not None and fnode.type == "member_expression" else None
        if n is not None and n.type in ("new_expression", "call_expression") and self._js_router_made(n):
            up = fnode
            while up is not None and up.type in ("member_expression", "call_expression", "await_expression", "parenthesized_expression", "as_expression"):
                up = up.parent
            if up is not None and up.type == "variable_declarator":
                return _t(up.child_by_field_name("name"), self.src)
            if up is not None and up.type == "export_statement":
                return "default"
        return _t(n, self.src) if n is not None else ""

    @staticmethod
    def _js_flat(nodes: list) -> list:
        """app.use('/x', [audit, lock], boats) 의 배열을 푼다"""
        return [x for n in nodes for x in ([c for c in n.named_children if c.type != "comment"] if n is not None and n.type == "array" else [n])]

    def _js_is_router(self, recv: str) -> bool:
        return recv in self._router_vars or bool(self._ROUTER_RECV.match(recv)) or recv.startswith(self._MADE_NOW) and recv.endswith(")")

    def _js_mount(self, recv: str, call: dict, args: list) -> None:
        """app.use('/api', lock, boats) · app.use(boats) · app.use(mount('/api', api)) · fastify.register(plugin, { prefix: '/api' })"""
        first, prefix, bare = args[0], "", False
        if call["name"] == "register":
            m = re.search(r"prefix\s*:\s*['\"`]([^'\"`]*)['\"`]", _t(args[1], self.src)) if len(args) > 1 else None
            args, prefix, bare = args[:1], m.group(1) if m else "", not m
        elif first.type in ("string", "template_string"):
            args, prefix = args[1:], self._js_path_text(first) or _strip_quotes(_t(first, self.src))
        elif first.type == "member_expression" and len(args) > 1 and (got := self._js_table_mounts(args)):
            for p, target in got:                            # routes.forEach((r) => app.use(r.path, r.router))
                self._mount(kind="mount", var=recv, target=target, prefix=p, middlewares=self._js_mws(args[1:-1]), line=call["line"])
            return
        else:
            bare = True
        args = self._js_flat(args)
        if not args:
            return
        if bare and len(args) == 1 and args[0].type == "call_expression" and _t(args[0].child_by_field_name("function"), self.src) == "mount":
            inner = args[0].child_by_field_name("arguments").named_children                 # koa-mount
            if len(inner) == 2 and inner[0].type in ("string", "template_string"):
                args, prefix, bare = inner[1:], _strip_quotes(_t(inner[0], self.src)), False
        while len(args) > 1 and _t(args[-1], self.src).endswith(".allowedMethods()"):
            args = args[:-1]
        more = {"bare": True} if bare else {}
        if args and call["name"] == "register":              # fastify.register(async (app) => { … }) · register(fp(async (app) => { … }))
            inner = args[-1].child_by_field_name("arguments").named_children[:1] if args[-1].type == "call_expression" else args[-1:]
            if inner and inner[0].type in _JS_FN:
                more["at"] = inner[0].start_point[0] + 1
        if not args or args[-1].type not in ("identifier", "member_expression", "call_expression") and "at" not in more or bare and not self._js_is_router(recv):
            return
        self._mount(kind="mount", var=recv, target=_t(args[-1], self.src)[:120], prefix=prefix, middlewares=self._js_mws(args[:-1]), line=call["line"], **more)

    def _js_table_mounts(self, args: list) -> list:
        """const routes = [{ path: '/boats', route: boats }, …]; routes.forEach((r) => router.use(r.path, r.route)) → [(앞 주소, 라우터)]"""
        one, last = _t(args[0], self.src).split("."), _t(args[-1], self.src).split(".")
        if len(one) != 2 or len(last) != 2 or one[0] != last[0]:
            return []
        n = args[0]
        while n is not None:                                 # 이 줄을 감싼 되풀이: 무엇을 도는가
            over = None
            if n.type == "for_in_statement" and _t(n.child_by_field_name("left"), self.src).split()[-1] == one[0]:
                over = n.child_by_field_name("right")
            elif n.type in _JS_FN and n.parent is not None and n.parent.type == "arguments":
                ps = self._js_params(n.child_by_field_name("parameters") or n.child_by_field_name("parameter"))[0]
                f = n.parent.parent.child_by_field_name("function")
                if ps[:1] == one[:1] and f is not None and f.type == "member_expression" and _t(f.child_by_field_name("property"), self.src) in ("forEach", "map"):
                    over = f.child_by_field_name("object")
            if over is not None:
                rows = over if over.type == "array" else self._js_tables.get(_t(over, self.src))
                out = []
                for row in rows.named_children if rows is not None else ():
                    kv = {_strip_quotes(_t(p.child_by_field_name("key"), self.src)): p.child_by_field_name("value") for p in row.named_children if p.type == "pair"} if row.type == "object" else {}
                    p, r = self._js_path_text(kv.get(one[1])), kv.get(last[1])
                    if p is not None and r is not None:
                        out.append((p, _t(r, self.src)[:120]))
                return out
            n = n.parent
        return []

    def _js_pattern_names(self, pat: Node) -> list[str]:
        """{ a, b: c, ...rest } / [x, y] 패턴이 묶는 변수 이름들"""
        out, stack = [], [pat]
        while stack:
            n = stack.pop()
            if n.type in ("shorthand_property_identifier_pattern", "identifier"):
                out.append(_t(n, self.src))
            elif n.type == "pair_pattern":
                v = n.child_by_field_name("value")
                if v is not None:
                    stack.append(v)
            elif n.type == "assignment_pattern":
                v = n.child_by_field_name("left")
                if v is not None:
                    stack.append(v)
            elif n.type in ("object_pattern", "array_pattern", "rest_pattern", "object_assignment_pattern"):
                stack.extend(n.named_children)
        return out

    def _js_pattern_parts(self, pat: Node) -> dict:
        """{ a, b: c = 1, d: { e }, ...rest } → {a: "a", c: "b", e: "d.e"}. 나머지를 모두 받는 rest 는 넣지 않는다. 배열의 자리는 "?" """
        out, stack = {}, [(pat, "")]
        while stack:
            n, at = stack.pop()
            if n.type in ("shorthand_property_identifier_pattern", "identifier"):
                out[_t(n, self.src)] = at + _t(n, self.src) if n.type != "identifier" else at.rstrip(".") or "?"
            elif n.type == "pair_pattern":
                k, v = n.child_by_field_name("key"), n.child_by_field_name("value")
                if v is not None:
                    stack.append((v, f"{at}{_t(k, self.src)}."))
            elif n.type in ("assignment_pattern", "object_assignment_pattern"):
                v = n.child_by_field_name("left")
                if v is not None:
                    stack.append((v, at))
            elif n.type == "object_pattern":
                stack.extend((x, at) for x in n.named_children if x.type != "rest_pattern" or at)
            elif n.type == "array_pattern":
                stack.extend((x, at + "?.") for x in n.named_children)
        return out

    def _js_new_type(self, val: Node | None) -> str:
        if val is not None and val.type == "new_expression":
            c = val.child_by_field_name("constructor")
            return _t(c, self.src).split(".")[-1]
        return ""

    _HTTP_VERBS = {"get", "post", "put", "delete", "patch", "all", "options", "head", "use"}
    _MADE_NOW = ("polka(", "express(", "restana(", "zero(")          # polka().use(a).post('/x', h): 변수에 담지 않고 바로 이어 부른다
    _CHAINED = _HTTP_VERBS | {"route", "basePath", "param", "addHook", "register", "on", "onError", "notFound"}
    _ROUTER_RECV = re.compile(r"^(app|router|api|server|route|routes|r|\w*[Rr]outer|\w*[Aa]pp|fastify|koa\w*)$")

    _JS_CONST_DECL = re.compile(r"^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*")

    def _js_consts(self) -> dict:
        """같은 파일의 단순 문자열 상수 (const adminApiPrefix = '/mockoon-admin') — 라우트 경로 템플릿 풀이용"""
        cache = getattr(self, "_js_const_cache", None)
        if cache is not None and cache[0] == self.rel:
            return cache[1]
        src = self.src.decode("utf-8", "replace") if isinstance(self.src, (bytes, bytearray)) else str(self.src)
        out = {}
        for line in src.splitlines():
            s = line.strip()
            m = self._JS_CONST_DECL.match(s)
            if not m:
                continue
            rest = s[m.end():]
            if not rest or rest[0] not in "'\"`":
                continue
            q = rest[0]
            e = rest.find(q, 1)
            if e > 0 and rest[e + 1:].strip().rstrip(";").strip() == "":
                out.setdefault(m.group(1), rest[1:e])
        self._js_const_cache = (self.rel, out)
        return out

    def _js_path_text(self, node) -> str | None:
        """라우트 경로 인자 → 문자열 (문자열/템플릿 문자열/같은 파일 상수 식별자, ${상수} 치환). 못 풀면 None"""
        if node is None:
            return None
        consts = None
        if node.type == "identifier":
            consts = self._js_consts()
            val = consts.get(_t(node, self.src))
            if val is None:
                return None
        elif node.type in ("string", "template_string"):
            val = _strip_quotes(_t(node, self.src))
        else:
            return None
        for _ in range(4):
            if "${" not in val:
                break
            consts = consts if consts is not None else self._js_consts()
            out, i = [], 0
            while True:
                j = val.find("${", i)
                if j < 0:
                    out.append(val[i:])
                    break
                k = val.find("}", j)
                if k < 0:
                    out.append(val[i:])
                    break
                name = val[j + 2:k].strip()
                out.append(val[i:j])
                out.append(consts.get(name, val[j:k + 1]))
                i = k + 1
            val = "".join(out)
        return val

    def _js_each(self, node: Node, fnode: Node | None, call: dict, args: list) -> bool:
        """주소가 글자가 아닌 등록: router[r.method](r.path, r.handler) · router.get(PATHS.items, list) · server.route(routes)"""
        if fnode is None or fnode.type not in ("member_expression", "subscript_expression"):
            return False
        on, given = fnode.child_by_field_name("object"), {}
        name = _t(fnode.child_by_field_name("property"), self.src) if fnode.type == "member_expression" else ""
        chained = on is not None and on.type == "call_expression" and (f := on.child_by_field_name("function")) is not None and f.type == "member_expression" and _t(f.child_by_field_name("property"), self.src) == "route"
        if name == "route" and len(args) == 1:
            t, recv = _t(args[0], self.src), _t(on, self.src)
            inline = args[0].type == "object" and any(c.type == "method_definition" and _t(c.child_by_field_name("name"), self.src) == "handler" or c.type == "pair" and _t(c.child_by_field_name("key"), self.src) == "handler" and
                                                      c.child_by_field_name("value").type in _JS_FN for c in args[0].named_children)
            if args[0].type not in ("identifier", "member_expression", "object", "array", "call_expression") or args[0].type == "object" and (inline and "url" not in t or "handler" not in t) or \
                    not (self._js_is_router(recv) or recv.split(".")[-1].lower().endswith(("server", "fastify", "app", "instance"))):
                return False
            given = {"cfg": args[0]}
        elif name == "openapi" and len(args) > 1:            # Hono: app.openapi(createRoute({ method, path, middleware }), (c) => …)
            recv, of = self._js_chain_top(fnode) or _t(on, self.src), unroll.Spots(self.src).of(args[0])
            if not self._js_is_router(recv):
                return False
            given = {"path": ["g", of, "path"], "method": ["g", of, "method"], "handler": args[1], "mws": [["g", of, "middleware"]]}
        elif not name or name in self._HTTP_VERBS and name != "use":
            how = ["s", name] if name else fnode.child_by_field_name("index")
            if chained:                                      # router.route(path)[method](h)
                first, rest = on.child_by_field_name("arguments").named_children[:1], args
                recv = _t(on.child_by_field_name("function").child_by_field_name("object"), self.src)
            else:
                first, rest, recv = args[:1], args[1:], self._js_chain_top(fnode) or _t(on, self.src)
            if not first or not rest or not self._js_is_router(recv):
                return False
            said = self._js_path_text(first[0])
            if name and said is not None and ("${" not in said or said.startswith("/")):
                return False
            given = {"path": first[0], "method": how, "handler": rest[-1], "mws": self._js_flat(rest[:-1])}
        else:
            return False
        x = unroll.each(self, node, forced=not name, **given)
        if x is None:
            return False
        self.routes.append({"framework": "fastify" if "fastify" in recv.lower() else "express", "method": "ANY", "path": "", "each": x, "only": 1, "sure": recv in self._router_vars, "recv": recv, "file": self.rel, "line": call["line"],
                            "code": call["code"], "repo": self.repo, "middlewares": []})
        return True

    def _js_route_of(self, fnode: Node | None) -> tuple | None:
        """router.route('/x').all(lock).get(a).put(b) 의 put 이면 (router, '/x' 를 적은 마디, [lock]). all 에 적은 것도 put 보다 먼저 돈다. 점 앞에서 줄을 바꾸어도 같다"""
        first, n = [], fnode.child_by_field_name("object") if fnode is not None and fnode.type == "member_expression" else None
        while n is not None and n.type == "call_expression":
            f, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
            if f is None or f.type != "member_expression" or args is None or args.type != "arguments":
                return None
            name, given = _t(f.child_by_field_name("property"), self.src), [c for c in args.named_children if c.type != "comment"]
            n = f.child_by_field_name("object")
            if name == "route":
                on = "".join(_t(n, self.src).split())
                return (on, given[0], first) if len(given) == 1 and on.replace(".", "").replace("_", "").replace("$", "").isalnum() else None
            first = given + first if name == "all" else first
        return None

    def _js_route_call(self, call: dict | None, arg_nodes: list[Node], handler_id: str, top: str = "", of: tuple | None = None):
        """handler_id: 마지막 인자에 바로 적은 함수. 앞에 적은 함수들은 처리하는 함수가 아니라 미들웨어다"""
        if call is None:
            return
        recv = top or call["recv"]
        if recv != call["recv"]:
            call["top"] = recv                               # app.use(a).use(b) 의 app
        if call["name"] in ("use", "register") and arg_nodes or call["name"] == "route" and len(arg_nodes) == 2 and arg_nodes[1].type != "arrow_function" and self._js_is_router(recv):          # Hono: app.route('/x', x)
            self._js_mount(recv, call, arg_nodes)
        if call["name"] == "setGlobalPrefix" and arg_nodes and arg_nodes[0].type == "string":
            self._mount(kind="global", prefix=_strip_quotes(_t(arg_nodes[0], self.src)), line=call["line"])
        if of and call["name"] in self._HTTP_VERBS and (path := self._js_path_text(of[1])) is not None:
            recv, arg_nodes = of[0], [None, *of[2], *arg_nodes]
        else:
            if call["name"] not in self._HTTP_VERBS or not self._js_is_router(recv):
                return
            if not arg_nodes:
                return
            if arg_nodes[0].type == "array":
                # router.put(['/', '/:id'], h) : 경로 배열 → 경로마다 같은 라우트
                els = arg_nodes[0].named_children
                if not els or any(e.type not in ("string", "template_string") for e in els):
                    return
                path = [self._js_path_text(e) or "" for e in els]
            elif arg_nodes[0].type in ("string", "template_string", "identifier"):
                path = self._js_path_text(arg_nodes[0])
                if path is None:
                    return
            else:
                return
        paths = [x for x in (path if isinstance(path, list) else [path]) if x.startswith("/") or x == "*"]
        if not paths:
            return
        handler_ref, handler_qual, handler = "", "", ""
        last = arg_nodes[-1]
        if not handler_id and last is not None and last.type in ("identifier", "member_expression"):
            handler = _t(last, self.src)
            parts = handler.split(".")
            handler_ref = parts[-1]
            handler_qual = parts[-2] if len(parts) >= 2 else ""
        factory = False
        if last is not None and last.type == "call_expression":
            # wrap(ctrl.m) / ctrl.m.bind(ctrl) / asyncHandler(ctrl.m) / login() / asyncHandler(searchProducts()) / search.query(x)
            lt = _t(last, self.src)
            m = re.match(r"^([\w$.]+)\.bind\(", lt) or re.search(r"\(\s*([\w$]+(?:\.[\w$]+)+)\s*\)\s*$", lt)
            mf = re.search(r"(?:^|\()\s*([\w$]+(?:\.[\w$]+)*)\s*\([^()]*\)\s*\)*\s*$", lt)
            if m and not lt.rstrip(")").rstrip().endswith("("):
                handler, parts = m.group(1), m.group(1).split(".")
                handler_ref, handler_qual = parts[-1], (parts[-2] if len(parts) >= 2 else "")
            elif mf:
                # 핸들러 팩토리: 호출 결과(반환된 함수)가 실제 핸들러
                parts = mf.group(1).split(".")
                if parts[-1] not in ("asyncHandler", "wrap", "catchAsync", "use", "Router", "json", "urlencoded", "static",
                                     "require", "bind", "next"):
                    handler_ref, handler_qual = parts[-1], (parts[-2] if len(parts) >= 2 else "")
                    handler, factory = mf.group(1), True
        middlewares = self._js_mws(arg_nodes[1:-1])
        for path in paths:
            self.routes.append({"framework": "fastify" if "fastify" in recv.lower() else "express", "method": call["name"].upper(),
                            "path": path, "handler_ref": handler_ref, "handler_id": handler_id, "handler_cls": "",
                            "handler_qual": handler_qual, "handler": handler, "middlewares": middlewares, "recv": recv, "factory": factory,
                            "file": self.rel, "line": call["line"], "code": call["code"], "repo": self.repo})

    _JS_HOOKS = ("onRequest", "preParsing", "preValidation", "preHandler", "beforeHandle")
    _JS_WRAPS = ("async", "wrap", "catch", "try", "safe", "handler", "middleware")

    def _js_mws(self, nodes: list) -> list:
        """미들웨어 자리에 적은 것들. 배열과 Fastify 의 { onRequest: [a, b], preHandler: c } 는 하나씩 풀고, 그 자리에 적은 함수는 줄로 적는다: func@12"""
        out = []
        for n in self._js_flat([x for x in nodes if x is not None]):
            hung = [(c, c.child_by_field_name("value") or c) for c in n.named_children if _t(c.child_by_field_name("key") or c, self.src).strip("'\"") in self._JS_HOOKS] if n.type == "object" else []
            if hung:
                out += self._js_mws([v for _c, v in hung])
                continue
            fn = n if n.type in _JS_FN else None
            if n.type == "call_expression" and any(w in _t(n.child_by_field_name("function"), self.src).lower() for w in self._JS_WRAPS):          # asyncHandler(async (req, res, next) => { … })
                fn = next((x for x in n.child_by_field_name("arguments").named_children if x.type in _JS_FN), None)
            if fn is not n:                                  # 감싼 이름만: 안에 적은 함수의 글은 이름이 아니다
                out.append((_t(n, self.src) if fn is None else _t(n.child_by_field_name("function"), self.src) + "()")[:240])          # 끝까지: fastify.auth([a, b], { relation: 'and' })
            if fn is not None:
                out.append(f"func@{fn.start_point[0] + 1}" if (same := self._js_same(fn)) is None else _t(same, self.src)[:240])
        return out

    def _js_same(self, fn: Node) -> Node | None:
        """(req, res, next) => lock('a')(req, res, next) 는 lock('a') 를 그대로 건 것이다: 받은 것을 그대로 넘기기만 하는 함수면 그 함수"""
        body, ps = fn.child_by_field_name("body"), self._js_params(fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter"))[0]
        if body is not None and body.type == "statement_block":
            said = [c for c in body.named_children if c.type != "comment"]
            body = said[0] if len(said) == 1 and said[0].type in ("expression_statement", "return_statement") else None
        while body is not None and body.type in ("expression_statement", "return_statement", "await_expression", "parenthesized_expression"):
            body = body.named_children[0] if body.named_child_count == 1 else None
        args = body.child_by_field_name("arguments") if body is not None and body.type == "call_expression" else None
        if args is None or args.type != "arguments" or not ps or [_t(c, self.src) for c in args.named_children if c.type != "comment"] != ps:
            return None
        to = body.child_by_field_name("function")
        return to if _t(to, self.src).split(".")[0].split("(")[0] not in ps else None

    # =================================================================== PHP
    def _php_params(self, plist: Node | None) -> tuple[list[str], dict]:
        params, ptypes = [], {}
        if plist is None:
            return params, ptypes
        for p in plist.named_children:
            if p.type in ("simple_parameter", "variadic_parameter", "property_promotion_parameter"):
                nm = _t(p.child_by_field_name("name"), self.src).lstrip("$")
                params.append(nm)
                tnode = p.child_by_field_name("type")
                if tnode is not None:
                    ptypes[nm] = _t(tnode, self.src).lstrip("?").split("\\")[-1]
                    if p.type == "property_promotion_parameter" and self._cls_stack:
                        self._cls_stack[-1]["fields"][nm] = ptypes[nm]
        return params, ptypes

    def _php_attrs(self, node: Node) -> list[dict]:
        out = []
        for c in node.children:
            if c.type == "attribute_list":
                for g in c.named_children:
                    for a in g.named_children:
                        if a.type == "attribute":
                            nm = _t(a.named_children[0], self.src).split("\\")[-1] if a.named_children else ""
                            args = []
                            al = a.child_by_field_name("parameters")
                            if al is not None:
                                args = [_strip_quotes(_t(x, self.src)) for x in al.named_children]
                            out.append({"name": nm, "args": args, "kv": {}, "line": a.start_point[0] + 1})
        out += self._php_docblock(node)
        return out

    _DOC_ANNOS = {"Route", "Security", "IsGranted", "ParamConverter", "Entity", "Method", "Get", "Post", "Put", "Delete",
                  "Patch", "Rest\\Get", "Rest\\Post", "Rest\\Put", "Rest\\Delete", "Template", "Cache"}

    def _php_docblock(self, node: Node) -> list[dict]:
        """Symfony/Doctrine docblock 어노테이션: /** @Route("/x/{id}", methods={"GET"}) @Security("is_granted('ROLE_A')") */"""
        prev = node.prev_named_sibling
        if prev is None or prev.type != "comment":
            return []
        txt = _t(prev, self.src)
        if not txt.startswith("/**"):
            return []
        out = []
        base_line = prev.start_point[0] + 1
        for m in re.finditer(r"@([A-Z][\w\\]*)\s*\(", txt):
            name = m.group(1).split("\\")[-1]
            if name not in self._DOC_ANNOS and m.group(1) not in self._DOC_ANNOS:
                continue
            i, depth, j = m.end(), 1, m.end()
            while j < len(txt) and depth:
                if txt[j] in "({[":
                    depth += 1
                elif txt[j] in ")}]":
                    depth -= 1
                elif txt[j] in "\"'":
                    q = txt[j]
                    j += 1
                    while j < len(txt) and txt[j] != q:
                        j += 1
                j += 1
            body = re.sub(r"\n\s*\*\s?", " ", txt[i:j - 1])
            args, kv = [], {}
            for part in re.split(r",(?![^{}\[\]()]*[}\])])(?=(?:[^\"']*[\"'][^\"']*[\"'])*[^\"']*$)", body):
                part = part.strip()
                if not part:
                    continue
                km = re.match(r"^(\w+)\s*[=:]\s*(.+)$", part, re.S)
                if km:
                    v = km.group(2).strip()
                    vm = re.match(r"^[{\[](.*)[}\]]$", v, re.S)
                    kv[km.group(1)] = [_strip_quotes(x.strip()) for x in vm.group(1).split(",") if x.strip()] if vm else _strip_quotes(v)
                else:
                    args.append(_strip_quotes(part))
            if "path" in kv and not args:
                args.append(kv["path"] if isinstance(kv["path"], str) else "")
            if "methods" in kv:
                args.append("methods=" + ",".join(kv["methods"] if isinstance(kv["methods"], list) else [kv["methods"]]))
            out.append({"name": name, "args": args, "kv": kv, "line": base_line + txt[:m.start()].count("\n"), "doc": True})
        return out

    def visit_php(self, node: Node):
        ty = node.type
        if ty == "enum_declaration":
            self._enum(node)
        if ty in ("class_declaration", "interface_declaration", "trait_declaration"):
            name = _t(node.child_by_field_name("name"), self.src)
            bases = []
            for c in node.children:
                if c.type in ("base_clause", "class_interface_clause"):
                    bases += [_t(x, self.src).split("\\")[-1] for x in c.named_children]
            cls = {"name": name, "repo": self.repo, "file": self.rel, "line": node.start_point[0] + 1,
                   "kind": ty.split("_")[0], "bases": bases, "fields": {}, "field_annos": {},
                   "annotations": self._php_attrs(node), "methods": [], "end_line": node.end_point[0] + 1}
            whole = [_t(x, self.src) for c in node.children if c.type == "base_clause" for x in c.named_children]
            if whole:                                        # 적은 그대로의 부모 이름: \\Livewire\\Component
                cls["up"] = whole
            if any(c.type == "abstract_modifier" for c in node.children):
                cls["abstract"] = True
            self.classes.append(cls)
            self._cls_stack.append(cls)
            body = node.child_by_field_name("body")
            if body is not None:
                mixed = [_t(x, self.src) for c in body.named_children if c.type == "use_declaration" for x in c.named_children if x.type in ("name", "qualified_name")]
                if mixed:
                    cls["uses"] = mixed                      # use HasNotes, WithSorting; (trait)
                self.visit_children(body, self.visit_php)
            self._cls_stack.pop()
            return
        if ty == "array_creation_expression":
            self._php_route_tuple(node)
        if ty == "property_declaration" and self._cls_stack:
            tnode, kinds = node.child_by_field_name("type"), {c.type: _t(c, self.src) for c in node.children}
            marks = [a["name"].split("\\")[-1] for a in self._php_attrs(node)]
            for el in node.named_children:
                if el.type == "property_element":
                    nm = _t(el.named_children[0] if el.named_children else el, self.src).lstrip("$")
                    if "static_modifier" in kinds:
                        self._cls_stack[-1].setdefault("statics", []).append(nm)
                    elif kinds.get("visibility_modifier", "public") == "public":
                        self._cls_stack[-1].setdefault("open", {})[nm] = [marks, el.start_point[0] + 1]
                    if tnode is not None:
                        self._cls_stack[-1]["fields"][nm] = _t(tnode, self.src).lstrip("?").split("\\")[-1]
                        self._field_holds(self._cls_stack[-1], nm, tnode, None)
            return
        if ty in ("method_declaration", "function_definition"):
            name = _t(node.child_by_field_name("name"), self.src)
            params, ptypes = self._php_params(node.child_by_field_name("parameters"))
            in_class = ty == "method_declaration"
            vis = next((_t(c, self.src) for c in node.children if c.type == "visibility_modifier"), "public")
            if not in_class:
                saved, self._cls_stack = self._cls_stack, []
            marks = [[a["name"] for a in self._php_attrs(p) if a["line"] > p.start_point[0]] if p.child_count and p.children[0].type == "attribute_list" else []
                     for p in (node.child_by_field_name("parameters").named_children if node.child_by_field_name("parameters") is not None else ()) if p.type in ("simple_parameter", "variadic_parameter", "property_promotion_parameter")]
            fn = self.new_function(name, node, params, kind="method" if in_class else "function",
                                   annotations=self._php_attrs(node), param_types=ptypes, param_annos=marks if any(marks) else None)
            fn["visibility"] = vis
            if any(c.type == "static_modifier" for c in node.children):
                fn["static"] = True
            if name == "__construct" and in_class:           # function __construct(private string $cmd) {}
                self._keep(fn, [(_t(n, self.src).lstrip("$"), n) for p in node.child_by_field_name("parameters").named_children if p.type == "property_promotion_parameter" and (n := p.child_by_field_name("name")) is not None])
            if not in_class:
                self._cls_stack = saved
            body = node.child_by_field_name("body")
            fn["has_body"] = body is not None
            if body is not None:
                self._fn_stack.append(fn)
                self.visit_children(body, self.visit_php)
                self._fn_stack.pop()
            return
        if ty in ("anonymous_function", "arrow_function", "anonymous_function_creation_expression"):
            params, ptypes = self._php_params(node.child_by_field_name("parameters"))
            saved, self._cls_stack = self._cls_stack, []
            fn = self.new_function("<closure>", node, params, kind="anon", param_types=ptypes)
            self._cls_stack = saved
            self.calls.append({"caller": self._fn_stack[-1]["id"], "name": "<closure>", "recv": "<inline>",
                               "args": [], "line": fn["line"], "code": self.code_line(fn["line"]),
                               "kind": "inline", "target": fn["id"]})
            self._last_anon = fn["id"]
            self._fn_stack.append(fn)
            body = node.child_by_field_name("body")
            if body is not None:
                self.visit_children(body, self.visit_php) if body.type == "compound_statement" else self.visit_php(body)
            self._fn_stack.pop()
            self._last_anon = fn["id"]    # 본문 안의 호출이 지운 값을 되돌림 (클로저 라우트 연결)
            return
        if ty in ("assignment_expression", "augmented_assignment_expression"):
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            lt = _t(left, self.src)
            lt = lt.replace("$this->", "this.").lstrip("$")
            if "::$" in lt:                                  # self::$opts["cmd"] = … → Box::opts["cmd"]
                at = left
                while at is not None and at.type != "scoped_property_access_expression":
                    at = at.named_children[0] if at.named_children else None
                if at is not None and at.start_byte == left.start_byte and (own := self._class_slot(at)):
                    lt = own + self.src[at.end_byte:left.end_byte].decode("utf-8", "replace")
            if left is not None and left.type in ("list_literal", "array_creation_expression"):               # [$a, $b] = … · list('cmd' => $cmd) = …
                rows = each.seats(left, right, self.src) or [(each.names_in(left, self.src), right)]
                for nm, v in ((nm, v) for ns, v in rows for nm in ns):
                    self._turn(nm, v, node.start_point[0] + 1)
            vtype = ""
            if right is not None and right.type == "object_creation_expression":
                vtype = _t(right.named_children[0], self.src).split("\\")[-1] if right.named_children else ""
            if left is None or left.type not in ("list_literal", "array_creation_expression"):
                self.add_assign(lt, right, node.start_point[0] + 1, vtype)
            lt = re.sub(r"\[.*\]$", "", lt)
            if lt.startswith("this.") and vtype and self._cls_stack:
                self._cls_stack[-1]["fields"][lt[5:]] = vtype
        if ty == "global_declaration" and self._fn_stack:
            self._fn_stack[-1].setdefault("globals", []).extend(_t(c, self.src).lstrip("$") for c in node.named_children if c.type == "variable_name")
        if ty == "foreach_statement":
            one, seq = each.turn(node, "php") or (None, None)
            own = each.keyed(node, one, seq, "php", self.src) if one is not None else ()
            for nm in each.names_in(one, self.src):          # $k => $v 의 이름($k)도 보낸 쪽이 정한다: "$k = '$v'" 로 이어 붙인 SQL
                self._turn(nm, seq, node.start_point[0] + 1, keys=nm in own)
        if ty in ("function_call_expression", "member_call_expression", "nullsafe_member_call_expression",
                  "scoped_call_expression"):
            al = node.child_by_field_name("arguments")
            arg_nodes = []
            if al is not None:
                for a in al.named_children:
                    if a.type == "argument":
                        arg_nodes.append(a.named_children[-1] if a.named_children else a)
                    elif a.type != "comment":
                        arg_nodes.append(a)
            if ty == "function_call_expression":
                name = _t(node.child_by_field_name("function"), self.src).split("\\")[-1]
                recv = ""
            elif ty == "scoped_call_expression":
                name = _t(node.child_by_field_name("name"), self.src)
                recv = _t(node.child_by_field_name("scope"), self.src).split("\\")[-1]
            else:
                name = _t(node.child_by_field_name("name"), self.src)
                recv = _t(node.child_by_field_name("object"), self.src)
            call = self.add_call(node, name, recv, arg_nodes)
            self._last_anon = None
            anon, made = [], {}
            for a in arg_nodes:
                self._last_anon = None
                self.visit_php(a)
                if self._last_anon:
                    anon.append(self._last_anon)
                    made[a.id] = self._last_anon
            if arg_nodes:
                self._hand(name, node.child_by_field_name("object"), arg_nodes, made)
                self._later(name, recv, arg_nodes)
            for fld in ("object", "function", "scope"):
                c = node.child_by_field_name(fld)
                if c is not None:
                    self.visit_php(c)
            self._php_route_call(call, anon, node)
            return
        if ty == "object_creation_expression":
            kids = node.named_children
            tname = _t(kids[0], self.src).split("\\")[-1] if kids else ""
            al = next((c for c in kids if c.type == "arguments"), None)
            arg_nodes = [a.named_children[-1] if a.named_children else a for a in al.named_children
                         if a.type == "argument"] if al is not None else []
            self.add_call(node, tname, "new", arg_nodes, kind="new")
        if ty in ("include_expression", "include_once_expression", "require_expression", "require_once_expression"):
            kid = node.named_children[0] if node.named_children else None
            self.add_call(node, ty.split("_")[0], "", [kid] if kid is not None else [], kind="include")
        if ty == "shell_command_expression":
            self.add_call(node, "`backtick`", "", [node], kind="shell")
        if ty == "expression_statement" and node.prev_sibling is not None and node.prev_sibling.type == "php_tag" \
                and _t(node.prev_sibling, self.src).strip() == "<?=":
            self.add_call(node, "echo", "", list(node.named_children), kind="output")
        if ty in ("echo_statement", "print_intrinsic"):
            self.add_call(node, "echo", "", list(node.named_children), kind="output")
        if ty == "exit_statement" and (said := [c for c in node.named_children if c.type != "comment"]):           # exit("<h1>" . $x): die(…) 처럼 글을 내보내고 끝낸다
            self.add_call(node, "exit", "", said)
        self.visit_children(node, self.visit_php)

    _PHP_VERBS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"}

    def _php_route_tuple(self, node: Node) -> None:
        """라우트 표 배열: ['GET', '/path', 'Ns\\Controller@method'] (FastRoute 계열 설정 배열 — return [[ 'route' => [...] ], ...])"""
        els = [c for c in node.named_children if c.type == "array_element_initializer"]
        if len(els) != 3:
            return
        vals = []
        for e in els:
            if len(e.named_children) != 1 or e.named_children[0].type not in ("string", "encapsed_string"):
                return
            vals.append(_strip_quotes(_t(e.named_children[0], self.src)).strip())
        verb, path, handler = vals
        m = re.fullmatch(r"\\?([\w\\]+)(?:@|::)(\w+)", handler)
        if verb.upper() not in self._PHP_VERBS or not path.startswith("/") or not m:
            return
        self.routes.append({"framework": "php-router", "method": verb.upper(), "path": path, "handler_ref": m.group(2),
                            "handler_cls": m.group(1).split("\\")[-1], "handler_id": "", "handler": m.group(1), "quoted": True, "middlewares": [],
                            "file": self.rel, "line": node.start_point[0] + 1, "code": _t(node, self.src)[:200],
                            "repo": self.repo})

    def _php_picked(self, node: Node, args: list) -> tuple[list, list]:
        """Route::resource(…)->only(['index'])->except('destroy') · ['only' => ['index']] → (고른 것, 뺀 것)"""
        got = {"only": [], "except": []}
        n = node.parent
        while n is not None and n.type == "member_call_expression":
            name = _t(n.child_by_field_name("name"), self.src)
            if name in got:
                got[name] += re.findall(r"\w+", _t(n.child_by_field_name("arguments"), self.src))
            n = n.parent
        for a in args[2:3]:
            for name in got:
                got[name] += re.findall(r"\w+", next(iter(re.findall(name + r"['\"]\s*=>\s*(\[[^\]]*\]|['\"]\w+['\"])", a["text"])), ""))
        return got["only"], got["except"]

    def _php_in_group(self, node: Node, recv: str) -> bool:
        """$app->group('/x', function (RouteCollectorProxy $group) { $group->get(…); }) 안의 $group 은 라우터다"""
        n = node.parent
        while n is not None:
            if n.type in ("anonymous_function", "arrow_function"):
                ps = n.child_by_field_name("parameters")
                if ps is not None and any(_t(p.child_by_field_name("name"), self.src) == recv for p in ps.named_children if p.type == "simple_parameter"):
                    up = n.parent.parent.parent if n.parent is not None and n.parent.type == "argument" else None
                    return up is not None and _t(up.child_by_field_name("name"), self.src) == "group"
            n = n.parent
        return False

    def _php_after(self, node: Node, line: int) -> list:
        """$app->get(…)->setName('x')->add(Lock::class): 라우트나 묶음의 뒤에 이어 건 미들웨어 이름"""
        out, n = [], node.parent
        while n is not None and n.type == "member_call_expression":
            if _t(n.child_by_field_name("name"), self.src) in ("add", "addMiddleware", "addMiddlewares"):
                for a in n.child_by_field_name("arguments").named_children:
                    x = a.named_children[-1] if a.type == "argument" and a.named_children else None
                    if x is None:
                        continue
                    out.append(f"func@{x.start_point[0] + 1}" if x.type in ("anonymous_function", "arrow_function") else
                               _strip_quotes(_t(x, self.src).removeprefix("new ").split("(")[0].removesuffix("::class").strip()))
            n = n.parent
        return [x for x in out if x and "," not in x]

    def _php_route_call(self, call: dict | None, anon: list[str], node: Node):
        """Laravel: Route::get('/x', [Ctrl::class, 'm']) / 'Ctrl@m' / 클로저, Slim/Lumen: $app->get(...)"""
        if call is None:
            return
        verbs = {"get", "post", "put", "patch", "delete", "options", "any", "match", "map"}
        recv = call["recv"]
        is_route = recv == "Route" or recv.startswith("Route::") or re.match(r"^\$(app|router|route|r)$", recv) or \
            recv.startswith("$router->") or recv.startswith("$app->") or call["name"] in ("get", "post", "put", "patch", "delete", "options", "any", "map", "group") and self._php_in_group(node, recv)
        args = call["args"]
        name = call["name"].lower()
        if not is_route:
            return
        chain_mw = re.findall(r"middleware\(\s*\[?([^)\]]*)", recv)
        if name == "group":
            # Route::prefix('admin')->middleware('auth')->group(function(){...}) / Route::group(['prefix'=>...], fn)
            opts = outside(args[:1])
            text = " ".join([recv, *opts])
            pm = re.search(r"prefix\(\s*['\"]([^'\"]*)['\"]|['\"]prefix['\"]\s*=>\s*['\"]([^'\"]*)['\"]", text)
            mw = [x for x in chain_mw if x] + [x for t in opts for x in listed(t, "middleware")]
            ctl = re.search(r"controller\(\s*([\w\\]+)::class", text)
            space = next((x for t in re.findall(r"namespace\(\s*['\"]([\w\\]+)|['\"]namespace['\"]\s*=>\s*['\"]([\w\\]+)", text) for x in t if x), "")
            after = self._php_after(node, call["line"])
            if not anon and args and ".php" in args[-1]["text"]:              # ->group(base_path('routes/admin.php'))
                self._mount(kind="group_file", target=args[-1]["text"], prefix=(pm.group(1) or pm.group(2)) if pm else "",
                            middlewares=mw, space=space, line=call["line"])
            if anon:
                fn = next((f for f in self.functions if f["id"] == anon[-1]), None)
                if fn:
                    self._mount(kind="group", prefix=(pm.group(1) or pm.group(2)) if pm else _strip_quotes(args[0]["text"]) if args[0]["text"].strip()[:1] in ("'", '"') and not recv.startswith("Route") else "",
                                middlewares=mw + after, controller=ctl.group(1) if ctl else "",
                                space=space,
                                start=fn["line"], end=fn["end_line"], line=call["line"])
            return
        if name in ("resource", "apiresource") and len(args) >= 2 and args[0]["literal"]:
            res = _strip_quotes(args[0]["text"]).strip("/")
            cm = re.search(r"([\w\\]+)::class", args[1]["text"]) or re.search(r"['\"]([\w\\]+)['\"]", args[1]["text"])
            if not cm:
                return
            ctl, quoted = cm.group(1).split("\\")[-1], "::class" not in args[1]["text"]
            param = "{" + re.sub(r"s$", "", res.split(".")[-1].split("/")[-1]) + "}"
            acts = [("GET", "", "index"), ("POST", "", "store"), ("GET", "/" + param, "show"), ("PUT", "/" + param, "update"),
                    ("DELETE", "/" + param, "destroy")]
            if name == "resource":
                acts += [("GET", "/create", "create"), ("GET", "/" + param + "/edit", "edit")]
            only, but = self._php_picked(node, args)
            for meth, suf, act in acts:
                if only and act not in only or act in but:
                    continue
                self.routes.append({"framework": "laravel", "method": meth, "path": "/" + res + suf, "handler_ref": act,
                                    "handler_cls": ctl, "handler_id": "", "handler": cm.group(1), "quoted": quoted, "middlewares": [x.strip() for x in chain_mw],
                                    "file": self.rel, "line": call["line"], "code": call["code"], "repo": self.repo})
            return
        if name not in verbs and not (name in ("view", "livewire") and recv.startswith("Route")) or not args:
            return
        if name == "match" and len(args) >= 2:
            args = args[1:]
        if not args[0]["literal"]:
            return
        path = _strip_quotes(args[0]["text"])
        if name in ("view", "livewire") and len(args) >= 2 and args[1]["literal"]:                    # Route::view('/home', 'home') · Route::livewire('/cart', 'cart')
            self.routes.append({"framework": "laravel", "method": "GET", "path": path if path.startswith("/") else "/" + path, "handler_ref": "", "handler_cls": "", "handler_id": "", "handler": "",
                                "quoted": True, name: _strip_quotes(args[1]["text"]), "middlewares": [x.strip() for x in chain_mw] + self._php_after(node, call["line"]),
                                "file": self.rel, "line": call["line"], "code": call["code"], "repo": self.repo})
            return
        handler_ref, handler_cls, handler_id, handler, quoted = "", "", anon[-1] if anon else "", "", False
        if len(args) >= 2 and not handler_id:
            handler, handler_ref, quoted = _php_target(args[1]["text"])
            handler_cls = handler.split("\\")[-1]
        if not handler_ref and not handler_id and len(args) >= 2 and re.match(r"^['\"]\w+['\"]$", args[1]["text"].strip()):
            handler_ref = _strip_quotes(args[1]["text"])     # Route::controller(X::class)->group(...) 안의 'method' 문자열
        self.routes.append({"framework": "laravel" if recv.startswith("Route") else "php-router",
                            "method": "GET" if name == "livewire" else call["name"].upper(), "path": path if path.startswith("/") else "/" + path,
                            "handler_ref": handler_ref, "handler_cls": handler_cls, "handler_id": handler_id, "handler": handler, "quoted": quoted,
                            "middlewares": [x.strip() for x in chain_mw] + self._php_after(node, call["line"]) + (texts_of(args[1]["text"], "middleware") if len(args) >= 2 else []),       # Lumen: ['middleware' => 'auth', 'uses' => 'X@y']
                            "file": self.rel, "line": call["line"], "code": call["code"], "repo": self.repo})


def _php_target(text: str) -> tuple[str, str, bool]:
    """라우트에 적은 처리 함수 → (클래스, 메서드, 글자로 적었는가): [X::class, 'm'] · X::class . ':m' · X::class · 'X@m' · 'X:m' · ['uses' => 'X@m', …]"""
    h = text.strip()
    if "=>" in h:
        i = max(h.find("'uses'"), h.find('"uses"'))
        h = h[i:].partition("=>")[2].strip() if i >= 0 else ""
    head, cls, rest = h.partition("::class")
    if cls:
        name, rest = head[max((i for i, c in enumerate(head) if not (c.isalnum() or c in "_\\")), default=-1) + 1:], rest.strip()
        if rest in ("", "]"):
            return name, "__invoke", False
        said = rest[1:].strip()
        said = said[1:].partition(said[0])[0].lstrip(":") if rest[0] in ",." and said[:1] in ("'", '"') else ""
        return (name, said, False) if said.isidentifier() else ("", "", False)
    said = h[1:].partition(h[0])[0] if h[:1] in ("'", '"') else ""
    name, at, act = said.partition("@" if "@" in said else ":")
    return (name, act, True) if at and act.isidentifier() and name.replace("\\", "_").isidentifier() else ("", "", False)


_JAVA_PKG = re.compile(r"^\s*package\s+([\w.]+)\s*;?\s*$", re.M)
_JAVA_IMP = re.compile(r"^\s*import\s+(static\s+)?([\w.]+?)(\.\*)?\s*(?:as\s+\w+\s*)?;?\s*$", re.M)
_JS_IMP = re.compile(r"^\s*import\s+(?:type\s+)?([^'\";]+?)\s+from\s+['\"]([^'\"]+)['\"]", re.M | re.S)
_LOMBOK = frozenset(("AllArgsConstructor", "RequiredArgsConstructor", "Data", "Value"))
_JS_REQ = re.compile(r"(?:const|let|var)\s+(\w+|\{[^}]*\})\s*=\s*(?:await\s+)?require\(\s*['\"]([^'\"]+)['\"]\s*\)")
_PY_FROM = re.compile(r"^[ \t]*from\s+([.\w]+)\s+import\s+(\([^)]*\)|[^\n]+)", re.M)
_PY_IMP = re.compile(r"^[ \t]*import\s+([\w.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.]+(?:\s+as\s+\w+)?)*)", re.M)
_PHP_NS = re.compile(r"^\s*(?:<\?php\s+)?namespace\s+([\w\\]+)\s*[;{]", re.M)
_PHP_USE = re.compile(r"^\s*use\s+(?!function\b|const\b)([\w\\]+)(?:\s+as\s+(\w+))?\s*;", re.M)
_PHP_GROUP = re.compile(r"^\s*use\s+([\w\\]+)\\\{([^}]*)\}\s*;", re.M)


def _js_clause(clause: str, mod: str, out: dict) -> None:
    clause = clause.strip()
    m = re.search(r"\{([^}]*)\}", clause, re.S)
    if m:
        for part in m.group(1).split(","):
            part = part.strip().replace("type ", "")
            if not part:
                continue
            name, _, alias = part.partition(" as " if " as " in part else ":")               # const { find: findUser } = require(…)
            out[(alias or name).split("=")[0].strip()] = {"mod": mod, "name": name.split("=")[0].strip()}
        clause = clause.replace(m.group(0), "")
    m = re.search(r"\*\s+as\s+(\w+)", clause)
    if m:
        out[m.group(1)] = {"mod": mod, "name": "*"}
        clause = clause.replace(m.group(0), "")
    d = clause.strip(" ,")
    if re.match(r"^\w+$", d):
        out[d] = {"mod": mod, "name": "default"}


def scan_imports(family: str, text: str) -> dict:
    """파일의 import 정보: imports{로컬이름: 대상}, package, wildcards, static_imports"""
    imports, wild, static, stars = {}, [], {}, []
    pkg = ""
    if family in ("java", "kotlin"):
        m = _JAVA_PKG.search(text)
        pkg = m.group(1) if m else ""
        for m in _JAVA_IMP.finditer(text):
            name = m.group(2)
            if m.group(3):
                (wild if not m.group(1) else wild).append(name)
            elif m.group(1):
                cls, _, meth = name.rpartition(".")
                static[meth] = cls
            else:
                imports[name.split(".")[-1]] = {"fqcn": name}
    elif family == "js":
        for m in _JS_IMP.finditer(text):
            _js_clause(m.group(1), m.group(2), imports)
        for m in _JS_REQ.finditer(text):
            lhs, mod = m.group(1), m.group(2)
            if lhs.startswith("{"):
                _js_clause(lhs, mod, imports)
            else:
                imports[lhs] = {"mod": mod, "name": "*"}
    elif family == "python":
        for m in _PY_FROM.finditer(text):
            mod = m.group(1)
            names = " ".join(x.split("#", 1)[0] for x in m.group(2).split("\n"))          # from x import a  # noqa
            for part in names.strip("() ").split(","):
                part = part.strip()
                if part == "*":
                    stars.append(mod)
                if not part or part == "*":
                    continue
                name, _, alias = part.partition(" as ")
                imports[(alias or name).strip()] = {"mod": mod, "name": name.strip()}
        for m in _PY_IMP.finditer(text):
            for part in m.group(1).split(","):
                name, _, alias = part.strip().partition(" as ")
                name = name.strip()
                imports[(alias or name).strip()] = {"mod": name, "name": "*"}
                if not alias and "." in name:
                    imports.setdefault(name.split(".")[0], {"mod": name.split(".")[0], "name": "*"})
    elif family == "php":
        m = _PHP_NS.search(text)
        pkg = m.group(1) if m else ""
        for m in _PHP_USE.finditer(text):
            fq = m.group(1).lstrip("\\")
            imports[m.group(2) or fq.split("\\")[-1]] = {"fqcn": fq}
        for m in _PHP_GROUP.finditer(text):
            for part in m.group(2).split(","):
                name, _, alias = part.strip().partition(" as ")
                if name.strip():
                    fq = m.group(1).lstrip("\\") + "\\" + name.strip()
                    imports[(alias or name.split("\\")[-1]).strip()] = {"fqcn": fq}
    out = {"imports": imports, "package": pkg}
    if wild:
        out["wildcards"] = wild
    if static:
        out["static_imports"] = static
    if stars:
        out["export_all"] = stars
    return out


def extract_file(repo: str, root: Path, path: Path, skipped: dict | None = None) -> dict | None:
    """skipped 가 주어지면 건너뛴 이유를 기록한다 (사각지대 리포트용)."""
    from .templates import SFC_EXT, sfc_script
    rel = path.relative_to(root).as_posix()

    def skip(reason):
        if skipped is not None:
            skipped.setdefault(reason, []).append(rel)
        return None
    sfc = path.suffix.lower() in SFC_EXT
    lang = lang_of(path)
    if lang is None and not sfc:
        return None
    try:
        src = to_utf8(path.read_bytes())
    except OSError:
        return skip("읽기 실패")
    if len(src) > 1_500_000:
        return skip("1.5MB 초과")
    if b"\x00" in src[:2000]:
        return skip("바이너리")
    if lang == "javascript" and len(src) > 50_000 and minified_js(src):
        return skip("압축/번들 JS")
    if lang == "javascript" and copied_js(rel, src):
        return skip("함께 배포하는 라이브러리 사본 (앞머리에 이름 · 버전 · 오픈소스 사용 조건)")
    if sfc:
        r = sfc_script(src)
        if r is None:
            return None
        src, lang = r
    if path.suffix.lower() in JSP_EXT:
        if b"<%" not in src:
            return None                    # 스크립틀릿 없는 JSP 는 템플릿 규칙만
        src = jsp_to_java(src)
    if lang == "c" and path.suffix.lower() == ".h":
        from .extract_native import header_lang
        lang = header_lang(src)            # C++ 헤더(.h)는 C++ 문법으로
    why = ""
    for plain in (False, True):                              # 라우터를 따라가다 실패한 파일은 그 일만 빼고 다시 읽는다: 파일 전체를 잃지 않게
        ex = FileExtractor(repo, rel, lang, src)
        ex.plain = plain
        try:
            with within(SLOW):
                got = ex.run()
            if plain or (why := next(iter(ex.__dict__.get("_check_faults") or ()), "")):
                skip(f"일부만 읽음({why})")
            return got
        except RecursionError:
            return skip("파싱 실패(중첩 과다)")
        except TooLong as e:
            why = why or str(e)
        except Exception as e:  # noqa: BLE001 - 파일 하나 실패가 레포 전체를 막지 않게
            at = traceback.extract_tb(e.__traceback__)[-1]
            why = why or f"{type(e).__name__} {Path(at.filename).name}:{at.lineno}"
    return skip(f"파싱 실패({why})")


from . import extract_mobile  # noqa: E402,F401  (visit_kotlin / visit_swift 등록)
try:                                    # Go / C# / Ruby (문법 휠이 없으면 건너뜀)
    from .extract_more import register as _register_more  # noqa: E402
    _register_more()
except ImportError:  # pragma: no cover
    pass
try:                                    # C / C++ (문법 휠이 없으면 건너뜀)
    from .extract_native import register as _register_native  # noqa: E402
    _register_native()
except ImportError:  # pragma: no cover
    pass
