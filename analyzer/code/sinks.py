"""위험 함수(sink), sanitizer, 인증 키워드 룰.

sink 룰 키:
  id, cat(카테고리), sev(critical/high/medium/low), fam(언어군 java/php/python/js)
  names   : 호출 이름 집합        name_re : 이름 정규식 (names 대신)
  recv    : 수신자 정규식 (None 이면 무관, "" 이면 수신자 없어야 함, "new" 이면 생성자)
  kind    : call / new / include / shell / output
  args    : 검사할 인자 인덱스 리스트, "all" 이면 전체
  code    : (선택) 호출 라인에 이 정규식이 있어야 함
  nocode  : (선택) 호출 라인에 이 정규식이 있으면 제외
  concat  : (선택) True 면 인자가 문자열 조립(+, ., ${}, f-string, format, %)일 때만
  direct_source_only: 같은 표현식에 외부입력이 직접 있을 때만 (노이즈 많은 룰)

사용자 룰은 rules/*.yml 로 추가 (type: sink / sanitizer / auth / public).
"""
from __future__ import annotations

import functools
import re
import warnings
from pathlib import Path

import yaml

from . import charset, turned
from .benign import fixed_include
from .pathrules import close

CATEGORIES = {
    "SQLI": "SQL Injection",
    "NOSQLI": "NoSQL Injection",
    "GRAPHQL": "GraphQL Injection (쿼리 문자열에 사용자 값 조립 → 다운스트림 GraphQL)",
    "CMDI": "Command Injection",
    "CODE": "Code Injection / Eval",
    "REFLECT": "안전하지 않은 리플렉션/동적 로딩",
    "SSRF": "SSRF / 임의 URL 요청",
    "PATH": "Path Traversal / 파일 접근",
    "LFI": "파일 포함 (LFI/RFI)",
    "DESER": "안전하지 않은 역직렬화",
    "REDIRECT": "Open Redirect",
    "XSS": "XSS (직접 출력)",
    "SSTI": "템플릿 인젝션",
    "XXE": "XML 외부 엔티티 (XXE)",
    "XPATH": "XPath Injection",
    "LDAP": "LDAP Injection",
    "JNDI": "JNDI Injection",
    "PROTO": "Prototype Pollution",
    "HEADER": "응답 헤더 인젝션",
    "AUTH": "인증 우회 위험 (JWT/세션/쿠키)",
    "TRUST": "신뢰 경계 위반 (외부 값을 세션 등 신뢰 영역에 저장)",
    "REQ_PATH": "서버측 요청 경로 조작 (호스트 고정, 내부 API 경로/쿼리 조작)",
    "UPLOAD": "무제한 파일 업로드 (사용자가 정한 파일 이름/확장자로 저장)",
    "DOS": "서비스 거부 (ReDoS / 무제한 할당·반복·대기)",
    "CONFIG": "보안 설정 점검 (CSRF/CORS/TLS/암호화/디버그)",
    "MEMORY": "메모리 안전성 (버퍼 오버플로 / 해제 후 사용 / 이중 해제 / 할당 크기)",
    "FORMAT": "형식 문자열 (외부 값이 printf 계열의 형식 인자로)",
    "BINARY": "바이너리 점검 (보호 기법 누락 / 위험 함수 import / 내장 비밀값)",
    "CUSTOM": "수동 지정 위치",
}

_R: list[dict] = []
SANITIZERS: list[dict] = []
AUTH_WORDS: list[str] = []
PUBLIC_WORDS: list[str] = []


def rule(id, cat, sev, fam, names=(), recv=None, kind="call", args=(0,), **kw):
    _R.append({"id": id, "cat": cat, "sev": sev, "fam": fam, "names": set(names), "recv": recv, "kind": kind,
               "args": list(args) if args != "all" else "all", **kw})


# ======================================================================== Java
rule("java-jdbc", "SQLI", "critical", "java",
     ["executeQuery", "execute", "executeUpdate", "executeLargeUpdate", "addBatch", "prepareStatement", "prepareCall"],
     recv=r"(?i)^(this\.)?(\w*stmt|\w*statement|conn|connection|ps|pst|st|con|db|\w*Conn|s|stm|\w*Connection)$|"
          r"getConnection\(\)|createStatement\(\)|^(Statement|PreparedStatement|CallableStatement|Connection)$")
rule("java-jdbc-any", "SQLI", "critical", "java", ["executeQuery", "executeUpdate", "executeLargeUpdate", "prepareStatement",
                                                   "prepareCall", "addBatch"])
rule("java-jdbctemplate", "SQLI", "critical", "java",
     ["query", "queryForList", "queryForObject", "queryForMap", "queryForRowSet", "queryForStream", "update",
      "batchUpdate", "execute"], recv=r"(?i)jdbc|template|^jt$|^(JdbcTemplate|NamedParameterJdbcTemplate|JdbcOperations)$")
rule("java-jdbcclient", "SQLI", "critical", "java", ["sql"], recv=r"(?i)jdbcclient|client")
rule("java-jpa", "SQLI", "critical", "java", ["createQuery", "createNativeQuery", "createSQLQuery",
                                              "createNamedQuery_dynamic"],
     skip_types={"CriteriaQuery", "CriteriaUpdate", "CriteriaDelete", "TypedQuery"})
rule("java-mybatis-plus", "SQLI", "high", "java", ["apply", "last", "inSql", "notInSql", "having", "exists", "notExists",
                                                   "orderBySql"],
     recv=r"(?i)wrapper|^(qw|uw|w|lqw|query|queryWrapper)$|Wrappers\.|\)$", concat=True, args="all")
rule("java-hibernate", "SQLI", "critical", "java", ["sqlRestriction", "sqlGroupProjection", "sqlProjection"])
rule("java-jooq", "SQLI", "critical", "java", ["field", "condition", "table", "fetch", "execute", "resultQuery",
                                               "query", "sql", "fetchOne", "fetchMany"],
     recv=r"(?i)^(DSL|dsl|ctx|create|jooq|context|dslContext)$", concat=True)
rule("java-querydsl", "SQLI", "high", "java", ["stringTemplate", "booleanTemplate", "numberTemplate", "template",
                                               "dateTemplate"], recv=r"^Expressions$", concat=True)
rule("java-runtime-exec", "CMDI", "critical", "java", ["exec"], recv=r"(?i)runtime|getRuntime\(\)|^rt$|^Runtime$", args="all")
rule("java-commons-exec", "CMDI", "critical", "java", ["parse"], recv=r"^CommandLine$", args="all")
rule("java-commons-exec-new", "CMDI", "critical", "java", ["CommandLine"], recv="new", kind="new", args="all")
rule("java-processbuilder", "CMDI", "critical", "java", ["ProcessBuilder"], recv="new", kind="new", args="all")
rule("java-pb-command", "CMDI", "critical", "java", ["command"], recv=r"(?i)(pb|builder|process)", args="all")
rule("java-url", "SSRF", "high", "java", ["URL"], recv="new", kind="new")
rule("java-resttemplate", "SSRF", "high", "java",
     ["getForObject", "getForEntity", "postForObject", "postForEntity", "exchange", "put", "delete",
      "patchForObject", "headForHeaders", "postForLocation"], recv=r"(?i)rest|template")
rule("java-webclient", "SSRF", "high", "java", ["uri"], recv=r"(?i)webclient|client|\.(get|post|put|delete|patch)\(\)")
rule("java-httpclient", "SSRF", "high", "java", ["HttpGet", "HttpPost", "HttpPut", "HttpDelete"], recv="new", kind="new")
# 주소를 받아 직접 소켓 연결 (HTTP 클라이언트 규칙이 못 보는 SSRF) / Batik 변환 입력(외부 엔티티·원격 참조) — Team Atlanta sink 목록 대조에서 빠져 있던 것
rule("java-socket-addr", "SSRF", "high", "java", ["InetSocketAddress", "Socket"], recv="new", kind="new", args=[0], require_source=True)
rule("java-batik-input", "XXE", "medium", "java", ["TranscoderInput"], recv="new", kind="new", args=[0], require_source=True)
rule("java-uri-create", "SSRF", "medium", "java", ["create"], recv=r"^URI$", nocode=r"\.location\(|Location")
rule("java-okhttp", "SSRF", "high", "java", ["url"], recv=r"(?i)builder|Request\.Builder|new Request")
rule("java-jsoup", "SSRF", "high", "java", ["connect"], recv=r"^Jsoup$")
rule("java-webclient-create", "SSRF", "high", "java", ["create"], recv=r"^WebClient$")
rule("java-resource", "PATH", "high", "java", ["FileSystemResource", "UrlResource", "PathResource", "FileUrlResource"],
     recv="new", kind="new", args="all")
rule("java-resourceloader", "PATH", "high", "java", ["getResource", "getResourceAsStream", "getRealPath", "getResourcePaths"],
     recv=r"(?i)resourceloader|loader|context|^ctx$|getServletContext\(\)|servletContext|application", require_source=True)
rule("java-dispatcher", "REDIRECT", "medium", "java", ["getRequestDispatcher"])
rule("java-jndi", "JNDI", "critical", "java", ["lookup"], recv=r"(?i)context|ctx|jndi|InitialContext|initial")
rule("java-xpath", "XPATH", "high", "java", ["evaluate", "compile", "selectNodes", "selectSingleNode"],
     recv=r"(?i)xpath|xp$|document|doc$", concat=True)
rule("java-groovy", "CODE", "critical", "java", ["evaluate", "parse", "run"], recv=r"(?i)groovyshell|shell|^Eval$|groovy")
rule("java-groovy-eval", "CODE", "critical", "java", ["me", "x", "xy", "xyz"], recv=r"^Eval$")
rule("java-mvel", "CODE", "critical", "java", ["eval", "compileExpression", "executeExpression"], recv=r"^MVEL$")
rule("java-el", "CODE", "critical", "java", ["createValueExpression", "createMethodExpression", "createExpression",
                                             "createScript"], recv=r"(?i)factory|jexl|engine|expression")
rule("java-ser-utils", "DESER", "critical", "java", ["deserialize"], recv=r"(?i)SerializationUtils|(?<![dD][eE])serializer|SerialUtil")
rule("java-kryo", "DESER", "high", "java", ["readObject", "readClassAndObject"], recv=r"(?i)kryo|hessian|input|^in$")
rule("java-jackson-typing", "DESER", "high", "java", ["enableDefaultTyping", "activateDefaultTyping",
                                                      "enableDefaultTypingAsProperty"], always=True)
rule("java-xxe-dom", "XXE", "high", "java", ["parse"], recv=r"(?i)documentbuilder|builder|^db$|docbuilder|saxparser|parser|"
                                                          r"^sp$|xmlreader|reader",
     unless_file=r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_DTD|external-general-entities|"
                 r"setExpandEntityReferences\(false\)|SUPPORT_DTD|XMLConstants|"
                 # 프로젝트가 만든 강화 팩토리: SecureXML.newSafeDocumentBuilder(), createSecureSaxParser()
                 r"(?:new|create|get)(?:Safe|Secure|Hardened)(?:Document|Sax|SAX|Xml|XML|Dom|DOM)")
rule("java-xxe-stax", "XXE", "high", "java", ["createXMLStreamReader", "createXMLEventReader"],
     unless_file=r"SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES|ACCESS_EXTERNAL")
rule("java-xxe-jaxb", "XXE", "medium", "java", ["unmarshal"], recv=r"(?i)unmarshaller|^u$|um$",
     unless_file=r"SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES|disallow-doctype-decl")
rule("java-xxe-dom4j", "XXE", "high", "java", ["read"], recv=r"(?i)saxreader|^reader$",
     unless_file=r"disallow-doctype-decl|external-general-entities")
rule("java-xxe-transform", "XXE", "medium", "java", ["newTransformer", "transform"], recv=r"(?i)transformer|factory|^tf$",
     unless_file=r"ACCESS_EXTERNAL|FEATURE_SECURE_PROCESSING")
rule("java-file", "PATH", "high", "java",
     ["File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile", "PrintWriter"],
     recv="new", kind="new", args="all", require_source=True)
rule("java-paths", "PATH", "high", "java", ["get", "of"], recv=r"^(Paths|Path)$", args="all")
rule("java-files", "PATH", "high", "java",
     ["readAllBytes", "readAllLines", "readString", "lines", "newInputStream", "newOutputStream", "newBufferedReader",
      "write", "writeString", "copy", "move", "delete", "deleteIfExists"], recv=r"^Files$", args="all")
rule("java-ois-external", "DESER", "high", "java", ["ObjectInputStream"], recv="new", kind="new", always=True,
     if_file=r"getExternal(FilesDir|StorageDirectory|CacheDir|StoragePublicDirectory)|/sdcard|Environment\.getExternalStorage")
rule("java-ois", "DESER", "critical", "java", ["ObjectInputStream", "XMLDecoder"], recv="new", kind="new")
rule("java-xstream", "DESER", "critical", "java", ["fromXML"], recv=r"(?i)xstream")
rule("java-snakeyaml", "DESER", "high", "java", ["load", "loadAll"], recv=r"(?i)yaml")
rule("java-scriptengine", "CODE", "critical", "java", ["eval"], recv=r"(?i)engine|script|nashorn")
rule("java-spel", "CODE", "critical", "java", ["parseExpression"], recv=r"(?i)parser")
rule("java-ognl", "CODE", "critical", "java", ["getValue", "parseExpression"], recv=r"^Ognl$")
rule("java-reflect", "REFLECT", "medium", "java", ["forName", "loadClass"], recv=r"(?i)^Class$|loader")
rule("java-reflect-method", "REFLECT", "medium", "java", ["getMethod", "getDeclaredMethod", "getField",
                                                           "getDeclaredField"])
rule("java-redirect", "REDIRECT", "medium", "java", ["sendRedirect"])
rule("java-redirect-mav", "REDIRECT", "medium", "java", ["ModelAndView", "RedirectView"], recv="new", kind="new",
     code=r"(?i)redirect|RedirectView")
rule("java-location", "REDIRECT", "medium", "java", ["setHeader", "addHeader"], args=[1], code=r"(?i)[\"']Location[\"']")
rule("java-location-map", "REDIRECT", "medium", "java", ["add", "put", "set", "setLocation"], recv=r"(?i)location",
     args="all", require_source=True)
rule("java-location-hdr", "REDIRECT", "medium", "java", ["add", "set", "header"], args=[1], code=r"HttpHeaders\.LOCATION",
     require_source=True)
rule("java-entity-body-xss", "XSS", "medium", "java", ["ResponseEntity"], recv="new", kind="new", args=[0], require_source=True,
     noctx=r"(?i)GenericVulnerabilityResponseBean|Bean\(|Dto\(|DTO\(|Map\.of|List\.of|toJson|writeValueAsString")
rule("java-entity-ok-xss", "XSS", "medium", "java", ["ok", "body"], recv=r"^ResponseEntity$|^ResponseEntity\s*\.(ok|status|badRequest|accepted|created|unprocessableEntity|internalServerError)\([\s\S]*\)$",
     # 파일 바이트(Files.readAllBytes)/Resource 응답은 요청 값이 아니라 파일 내용 (byte[] 는 octet-stream)
     args=[0], require_source=True, noctx=r"(?i)Bean\(|Dto\(|DTO\(|Map\.of|List\.of|toJson|writeValueAsString|readAllBytes|"
                                          r"readString|Files\.read|\w+Resource\(|readBytes\(|readText\(")
rule("java-weak-host-check", "REDIRECT", "medium", "java", ["endsWith", "contains", "indexOf"],
     code=r"(?i)(host|domain|url|uri|origin|referer)\w*(\(\))?\s*\.\s*(endsWith|contains|indexOf)\(\s*\"[a-z0-9-]+\.[a-z]{2,}\"",
     always=True)
rule("java-jaxb-xxe", "XXE", "high", "java", ["unmarshal"], recv=r"(?i)unmarshaller", args=[0], require_source=True)
rule("java-cookie-flags", "CONFIG", "low", "java", ["build"], code=r"^(?!.*httpOnly\(\s*true)(?!.*secure\(\s*true)ResponseCookie\.from",
     always=True)
rule("java-jwt-none-branch", "AUTH", "high", "java", ["equals", "equalsIgnoreCase", "contentEquals"],
     ctx=r"(?i)NONE_ALGORITHM|[\"']none[\"']", code=r"(?i)alg|none", always=True)
rule("java-encoding-as-crypto", "CONFIG", "medium", "java", ["encodeBase64", "encodeBase64String", "encodeToString", "encode",
                                                             "caesarCipher", "caesar", "rot13", "xorEncrypt", "xor"],
     recv=r"(?i)base64|encoder|EncodingUtils|EncryptionUtils|CryptoUtils|^$", code=r"(?i)password|passwd|pwd|secret|caesar|rot13|xor",
     always=True)
rule("java-fastjson", "DESER", "critical", "java", ["parseObject", "parse", "parseArray"],
     recv=r"^(JSON|JSONObject|JSONArray|com\.alibaba\.fastjson\.JSON)$", require_source=True,
     if_file=r"com\.alibaba\.fastjson", unless_file=r"setSafeMode\(\s*true|safeMode")
rule("java-qlexpress", "CODE", "critical", "java", ["execute"], ctx=r"ExpressRunner", require_source=True,
     unless_file=r"setForbiddenInvokeSecurityRiskMethods\(\s*true|QLExpressRunStrategy\.setSandBoxMode")
rule("java-log4j-jndi", "JNDI", "high", "java", ["error", "warn", "info", "debug", "fatal", "trace", "log"],
     recv=r"(?i)log", args="all", require_source=True, if_file=r"org\.apache\.logging\.log4j",
     if_repo=r"log4j-core[\s\S]{0,200}?2\.(?:[0-9]|1[0-4])(?:\.\d+)*\b|log4j-core:2\.(?:[0-9]|1[0-4])\b")
rule("java-defineclass", "CODE", "critical", "java", ["defineClass"], args="all", require_source=True)
rule("java-defineclass-reflect", "CODE", "critical", "java", ["invoke"], ctx=r"[\"']defineClass[\"']", args="all",
     require_source=True)
rule("java-cors-reflect", "CONFIG", "medium", "java", ["setHeader", "addHeader", "header", "add", "set"], args=[1],
     code=r"(?i)Access-Control-Allow-Origin|ACCESS_CONTROL_ALLOW_ORIGIN", require_source=True)
rule("java-xxe-jdom", "XXE", "high", "java", ["build"], ctx=r"SAXBuilder", require_source=True,
     unless_file=r"disallow-doctype-decl|external-general-entities|setExpandEntities\(\s*false")
rule("java-xxe-poi", "XXE", "medium", "java", ["XSSFWorkbook", "OPCPackage"], recv="new", kind="new", require_source=True)
rule("java-xxe-poi-open", "XXE", "medium", "java", ["open", "create"], recv=r"StreamingReader|WorkbookFactory|OPCPackage",
     require_source=True)
rule("java-log-secret", "CONFIG", "low", "java", ["info", "debug", "warn", "error", "trace", "fine", "log"], recv=r"(?i)log",
     code=r"(?i)\"[^\"]*(password|passwd|secret|token|card)[^\"]*\"\s*\+\s*\w", always=True)
rule("java-weak-hash-util", "CONFIG", "low", "java", ["md5DigestAsHex", "md5Digest", "md5Hex", "md5", "sha1Hex", "sha1", "shaHex",
                                                     "md5Crypt"], recv=r"(?i)DigestUtils|Hashing|Md5Crypt", always=True)
rule("java-location-entity", "REDIRECT", "medium", "java", ["location"], recv=r"(?i)found|status|ResponseEntity|header|^r$|\)$")
rule("java-httpheaders-set", "HEADER", "low", "java", ["set", "add", "setAll"], recv=r"(?i)headers$|^HttpHeaders$",
     args="all", require_source=True, nocode=r"(?i)HttpHeaders\.(LOCATION|CONTENT_TYPE)|Location")
rule("java-header", "HEADER", "low", "java", ["setHeader", "addHeader"], args=[1],
     nocode=r"(?i)Access-Control-Allow-Origin")
rule("java-cookie-value", "HEADER", "low", "java", ["Cookie"], recv="new", kind="new", args=[0, 1], require_source=True)
rule("java-senderror-xss", "XSS", "medium", "java", ["sendError"], recv=r"(?i)resp|response|res$", args=[1], require_source=True)
rule("java-writer-xss", "XSS", "medium", "java", ["write", "print", "println", "append", "format", "printf"],
     recv=r"getWriter\(\)|^(out|writer|pw|printWriter|resWriter)$", args="all", require_source=True)
rule("java-stream-page", "XSS", "medium", "java", ["write", "print", "println"], recv=r"getOutputStream\(\)$|getResponseBody\(\)$", ctx=r"""["'][^"'<]*<[a-zA-Z/!]|text/html""", require_source=True)
rule("java-javalin-html", "XSS", "medium", "java", ["html"], recv=r"^(ctx|context|it|Context)$", require_source=True, if_file=r"io\.javalin")
rule("java-vertx-end", "XSS", "medium", "java", ["end", "write"], recv=r"response\(\)|^(res|resp|response|HttpServerResponse)$", require_source=True, if_file=r"io\.vertx",
     ctx=r"""["'][^"'<]*<[a-zA-Z/!]|text/html""")
rule("kt-respond-html", "XSS", "medium", "java", ["respondText", "respondBytes"], args="all", code=r"Text\.Html|text/html", require_source=True)                # Ktor
rule("java-ldap-unboundid", "LDAP", "high", "java", ["search", "searchForEntry", "searchForObject", "asyncSearch"],
     recv=r"(?i)conn$|connection$|pool$|^LDAP(Connection|Interface|ConnectionPool)$", args="all", require_source=True)
rule("java-ldap", "LDAP", "high", "java", ["search"], recv=r"(?i)(ctx|ldap|dircontext|template)", args=[0, 1])
rule("java-ldap-filter", "LDAP", "high", "java", ["create", "createEqualityFilter", "createSubstringFilter"], recv=r"^Filter$",
     args=[0], concat=True, require_source=True)

# ========================================================================= PHP
rule("php-mysqli", "SQLI", "critical", "php", ["mysqli_query", "mysqli_multi_query", "mysqli_real_query",
                                                "sqlsrv_query", "oci_parse", "odbc_exec", "mssql_query"], recv="",
     args=[1])
rule("php-mysql", "SQLI", "critical", "php", ["mysql_query", "mysql_db_query", "pg_query", "pg_send_query",
                                               "sqlite_query", "mssql_query"], recv="", args="all")
rule("php-exec", "CMDI", "critical", "php", ["exec", "system", "shell_exec", "passthru", "popen", "proc_open",
                                              "pcntl_exec"], recv="")
rule("php-db-method", "SQLI", "critical", "php", ["query", "exec", "prepare", "multi_query", "real_query",
                                                   "simple_query", "rawQuery", "unprepared", "statement",
                                                   "executeQuery", "executeStatement", "executeUpdate",
                                                   "fetchAll", "fetchAssociative", "fetchAllAssociative",
                                                   "fetchOne", "fetchColumn", "createCommand", "findBySql",
                                                   "createNativeQuery", "createQuery"],
     recv=r"(?i)^(?!.*(xpath|dom|xml))\S")
rule("php-wpdb", "SQLI", "critical", "php", ["get_results", "get_row", "get_var", "get_col"], recv=r"(?i)wpdb")
# PrestaShop 의 Db::getInstance()->executeS($sql) · ThinkPHP 의 Db::execute($sql). PDO 의 $stmt->execute([$x]) 는 값을 따로 넘기는 것이다
rule("php-shop-db", "SQLI", "critical", "php", ["executeS", "getRow", "getValue", "execute"], recv=r"^\\?Db($|::getInstance\()")
# Zend_Db · Magento 의 $connection->fetchRow("select … $x"). 옛 앱의 $db->fetchRow($result) 는 질의가 아니라 결과를 받는다 → 이어 붙인 글만 본다
rule("php-db-fetch", "SQLI", "critical", "php", ["fetchRow", "fetchCol", "fetchPairs", "fetchAssoc"], args=[0], concat=True)
rule("php-laravel-raw", "SQLI", "critical", "php", ["raw", "whereRaw", "orWhereRaw", "selectRaw", "orderByRaw",
                                                     "havingRaw", "groupByRaw", "fromRaw"])
rule("php-laravel-db", "SQLI", "critical", "php", ["select", "insert", "update", "delete", "statement", "unprepared"],
     recv=r"^DB$")
rule("php-qb-concat", "SQLI", "high", "php", ["where", "andWhere", "orWhere", "having", "andHaving", "orHaving",
                                               "orderBy", "addOrderBy", "groupBy", "or_where", "order_by", "like",
                                               "where_in", "join"], concat=True, unless_recv=r"(?i)(^|\\)path$")
rule("php-orderby-input", "SQLI", "medium", "php", ["orderBy", "order_by", "orderByDesc", "sortBy"],
     args="all", direct_source_only=True)
rule("php-backtick", "CMDI", "critical", "php", ["`backtick`"], kind="shell", args="all")
rule("php-eval", "CODE", "critical", "php", ["eval", "assert"], recv="")
rule("php-create-function", "CODE", "critical", "php", ["create_function"], recv="", args="all")
# $f($x): 위험한 것은 넘기는 값이 아니라 부를 함수의 이름을 바깥에서 고르는 것이다. $next($request) 나 변수에 담은 클로저는 아니다
rule("php-var-func", "CODE", "high", "php", name_re=r"^\$\w+$|^\$_(GET|POST|REQUEST|COOKIE)\[", recv="", args="all", always=True, require_source=True)
rule("php-callback", "CODE", "high", "php", ["call_user_func", "call_user_func_array"], recv="", require_source=True)
# 문자열을 템플릿 소스로 렌더링 (SilverStripe SSViewer / TemplateEngine): 편집 가능한 메일 제목·본문 같은 저장값이 들어가면
# 템플릿 문법이 실행된다 (CWE-1336). 저장값을 거치는 2차 유형이라 외부 입력 확인을 요구하지 않는다.
rule("ssti-php-silverstripe-source", "SSTI", "high", "php", ["fromString", "execute_string"], recv=r"^SSViewer$")
rule("ssti-php-renderstring", "SSTI", "high", "php", ["renderString"], recv=r"(?i)engine|viewer|template|twig|renderer|blade")
# Symfony Filesystem::copy() 는 원격 URL 도 받는다: 요청에서 온 URL 을 그대로 넘기면 서버가 그 주소로 요청한다 (CWE-918)
rule("php-symfony-fs-copy-url", "SSRF", "high", "php", ["copy"], recv=r"(?i)filesystem|^fs$", args=[0], require_source=True)
# 템플릿 엔진에 위험한 PHP 함수를 필터/함수로 그대로 노출: new TwigFilter('unserialize', 'unserialize')
# 템플릿에 들어가는 값은 요청 데이터인 경우가 많아, 필터가 곧 역직렬화·명령 실행 통로가 된다 (CWE-502/94).
rule("php-twig-dangerous-callable", "DESER", "high", "php", ["TwigFilter", "TwigFunction", "Twig_SimpleFilter", "Twig_SimpleFunction",
                                                          "Twig_Filter", "Twig_Function"],
     recv="new", kind="new", always=True, code=r"""['"](unserialize|system|exec|shell_exec|passthru|popen|proc_open|eval|assert|call_user_func|call_user_func_array|create_function|file_get_contents|file_put_contents|unlink|include|require)['"]\s*[,)]""")
rule("php-preg-e", "CODE", "high", "php", ["preg_replace"], recv="", args=[1, 2], code=r"/[a-z]*e[a-z]*['\"]\s*,")
rule("php-xxe", "XXE", "high", "php", ["simplexml_load_string", "loadXML", "load", "simplexml_load_file"],
     args=[0], code=r"LIBXML_NOENT|LIBXML_DTDLOAD")
rule("php-ldap", "LDAP", "high", "php", ["ldap_search", "ldap_list", "ldap_read"], recv="", args=[2])
# 수신자가 임의의 호출 결과(`getDb()->query($sql)`)이면 XPath 가 아니라 DB 질의다 — 이름에 xpath/dom/xml 이 있을 때만 본다
rule("php-xpath", "XPATH", "high", "php", ["query", "evaluate", "xpath"], recv=r"(?i)xpath|dom|xml", concat=True)
# streamDownload(함수, 이름) 의 첫 인자는 내용을 내보내는 함수다: 여는 파일이 없다
rule("php-laravel-download", "PATH", "high", "php", ["download", "file"], recv=r"response\(\)|Response")
rule("php-storage", "PATH", "medium", "php", ["get", "download", "delete", "put", "readStream", "path"],
     recv=r"^Storage$|Storage::disk")
rule("php-symfony-file", "PATH", "high", "php", ["BinaryFileResponse"], recv="new", kind="new")
rule("php-symfony-process", "CMDI", "critical", "php", ["fromShellCommandline"], recv=r"Process")
rule("php-symfony-process-new", "CMDI", "high", "php", ["Process"], recv="new", kind="new", args="all")
rule("php-dyn-new", "REFLECT", "medium", "php", name_re=r"^\$", recv="new", kind="new", args="all",
     always=True)
rule("php-include", "LFI", "critical", "php", ["include", "require"], kind="include")
rule("php-file", "PATH", "high", "php", ["file_get_contents", "fopen", "readfile", "file", "unlink",
                                          "file_put_contents", "opendir", "scandir",
                                          "highlight_file", "show_source", "parse_ini_file", "fpassthru", "rmdir",
                                          "mkdir", "simplexml_load_file"], recv="", nocode=r"php://input", require_source=True)
rule("php-file-move", "PATH", "high", "php", ["copy", "rename", "symlink", "link"], recv="", args=[0, 1], require_source=True)
rule("php-glob", "PATH", "medium", "php", ["glob"], recv="", args=[0], require_source=True)
rule("php-upload", "PATH", "high", "php", ["move_uploaded_file"], recv="", args=[1])
rule("py-send-header-location", "REDIRECT", "medium", "python", ["send_header"], args=[1], code=r"(?i)[\"']Location[\"']")
rule("py-send-header", "HEADER", "low", "python", ["send_header"], args=[1], require_source=True)
rule("php-static-sql", "SQLI", "critical", "php", ["SQL", "sql", "rawQuery", "raw", "query", "select", "exec"],
     recv=r"(?i)^\\?(jf|db|DB|Db|database|sql)$", concat=True)
rule("php-write-code-file", "CODE", "critical", "php", ["file_put_contents"], recv="", args=[1],
     code=r"(?i)\.(php\d?|phtml|inc)[\"']|config|settings", require_source=True)
rule("php-fwrite-code-file", "CODE", "critical", "php", ["fwrite", "fputs"], recv="", args=[1],
     if_file=r"(?i)fopen\([^)]*\.(php\d?|phtml|inc)[\"']", require_source=True)
rule("php-shell-file-read", "PATH", "high", "php", ["exec", "system", "shell_exec", "passthru", "popen", "proc_open"], recv="",
     code=r"""['"`]\s*(cat|type|more|less|head|tail|nl|strings|xxd|od)\s""", require_source=True)
rule("php-curl", "SSRF", "high", "php", ["curl_init"], recv="")
rule("php-fgc-url", "SSRF", "high", "php", ["file_get_contents", "fopen", "readfile", "get_headers", "getimagesize"], recv="",
     code=r"(?i)\$\w*(url|uri|link|host|remote|src|endpoint)\w*|\[\s*['\"]\w*(url|uri|link|host|src|endpoint)\w*['\"]\s*\]",
     require_source=True)
rule("php-mcrypt", "CONFIG", "low", "php", ["mcrypt_encrypt", "mcrypt_decrypt", "mcrypt_create_iv", "mcrypt_module_open"],
     recv="", always=True)
rule("php-curlopt", "SSRF", "high", "php", ["curl_setopt"], recv="", args=[2], code=r"CURLOPT_URL")
rule("php-fsock", "SSRF", "high", "php", ["fsockopen", "pfsockopen", "get_headers"], recv="")
for _id, _names, _at in (("php-guzzle", ["get", "post", "put", "delete", "patch", "getAsync", "postAsync"], 0), ("php-guzzle-request", ["request", "requestAsync"], 1)):
    rule(_id, "SSRF", "high", "php", _names,
     # 마지막 이름이 HTTP 클라이언트여야 한다: $this->client_repo · Client::where('client_id', …) · $client->invoices() 는 자료 조회다
     recv=r"(?i)guzzle|(?:^|\\)Http(?:Client)?(?:::|$)|(?:client|http)(?:\([^()]*\))?\)?$|new\s+[\w\\]*(?:client|http)\b",
     unless_recv=r"(?i)(?:es|elastic|elasticsearch|opensearch|redis|predis|s3|mongo|soap|ftp|sftp|ssh|cache|memcached|pusher|sql)_?client(?:\(\))?$",
     args=[_at])                                             # 다른 인자는 보낼 내용이다: Http::post($url, ['token' => $token])
rule("php-unserialize", "DESER", "critical", "php", ["unserialize"], recv="", nocode=r"allowed_classes['\"]?\s*=>\s*(?:false|\[|array\()")
# yaml 확장은 !php/object 태그로 객체를 되살린다 (yaml.decode_php=0 이 아니면)
rule("php-yaml-parse", "DESER", "high", "php", ["yaml_parse", "yaml_parse_file", "yaml_parse_url"], recv="")
rule("php-header-location", "REDIRECT", "medium", "php", ["header"], recv="", code=r"(?i)location")
rule("php-redirect", "REDIRECT", "medium", "php", ["redirect", "away"], args="all")
# Laravel redirect()->to($url) / Redirect::to($url) / redirect()->intended($url)
rule("php-laravel-redirect-to", "REDIRECT", "medium", "php", ["to", "intended", "guest"], recv=r"(?i)^redirect\(\)$|^Redirect$|redirector",
     args=[0], require_source=True)
# Laravel/Symfony 업로드: 클라이언트가 보낸 파일 이름/확장자 그대로 저장 (->move(dir, getClientOriginalName()) / storeAs(dir, 원본 이름))
rule("php-upload-client-name", "UPLOAD", "high", "php", ["move", "storeAs", "storePubliclyAs", "putFileAs"],
     args="all",
     ctx=r"getClientOriginalName\(\)|getClientOriginalExtension\(\)|\$_FILES\[", always=True)
rule("php-echo", "XSS", "medium", "php", ["echo", "print"], kind="output", args="all", require_source=True)
rule("php-printf", "XSS", "medium", "php", ["printf", "vprintf", "print_r"], recv="", args="all", require_source=True)
rule("php-symfony-response", "XSS", "medium", "php", ["Response"], recv="new", kind="new", require_source=True)
rule("php-exit", "XSS", "medium", "php", ["exit", "die", "wp_die"], recv="", require_source=True)                            # 글을 내보내고 끝낸다
rule("php-response-helper", "XSS", "medium", "php", ["response"], recv="", concat=True, require_source=True)                 # Laravel: response("<h1>" . $q)
rule("php-response-body", "XSS", "medium", "php", ["setBody", "withStringBody", "set_output", "append_output", "setOutput"], recv=r"(?i)response|output", concat=True, require_source=True)

# ====================================================================== Python
rule("py-execute", "SQLI", "critical", "python", ["execute", "executemany", "executescript", "exec_driver_sql",
                                                  "mogrify"],
     recv=r"(?i)(cur|curs|crsr|cursor|conn|connection|db|session|engine|con|c|database|cr)$|cursor\(\)|connection|"
          r"get_connection\(|^(Session|Connection|Cursor|Engine|AsyncSession)$")
rule("py-asyncpg", "SQLI", "critical", "python", ["fetch", "fetchrow", "fetchval", "fetch_all", "fetch_one",
                                                  "fetch_val", "execute_query", "execute_sql", "execute_many"],
     recv=r"(?i)(conn|connection|pool|db|database|client|session)$|get_connection\(.*\)$|connections\.get\(.*\)$")
rule("py-django-raw", "SQLI", "critical", "python", ["raw"], recv=r"(?i)objects|manager|queryset|\)$", args=[0])
rule("py-django-extra", "SQLI", "critical", "python", ["extra"], recv=r"(?i)objects|manager|queryset|\)$|^\w*(qs|queryset|query|results)$", args=[],
     kw=["where", "select", "tables", "order_by"])
rule("py-django-rawsql", "SQLI", "critical", "python", ["RawSQL"], args=[0])
# SQL 문자열을 API 인자로 받는 관리형 DB (Databricks SQL · RDS/Redshift Data API · Athena)
rule("py-cloud-sql-api", "SQLI", "high", "python", ["execute_statement", "batch_execute_statement", "start_query_execution"], args=[],
     kw=["statement", "sql", "Sql", "QueryString"], concat=True)
rule("py-sqlalchemy-text", "SQLI", "high", "python", ["text", "literal_column", "TextClause"],
     recv=r"^(sqlalchemy|sa|sql|)$")
rule("py-peewee", "SQLI", "critical", "python", ["raw", "execute_sql", "SQL"], recv=r"(?i)^(\w+|db|database|)$",
     code=r"(?i)\.raw\(|execute_sql|SQL\(")
rule("py-pony", "SQLI", "critical", "python", ["select", "execute", "get", "exists"], recv=r"(?i)^db$", concat=True)
rule("py-sqla-string", "SQLI", "high", "python", ["filter", "order_by", "group_by", "having", "where", "from_statement"],
     recv=r"(?i)query|\)$|select|stmt|q$", concat=True)
rule("py-pandas", "SQLI", "high", "python", ["read_sql", "read_sql_query"], recv=r"^(pd|pandas)$")
rule("py-psycopg-sql", "SQLI", "high", "python", ["SQL"], recv=r"^sql$")
rule("py-mongo-where", "NOSQLI", "high", "python", ["find", "find_one", "aggregate", "count_documents",
                                                    "update_one", "update_many", "delete_one", "delete_many"],
     code=r"\$where")
rule("py-mongo-input", "NOSQLI", "medium", "python", ["find", "find_one", "find_one_and_update", "aggregate",
                                                      "update_one", "update_many", "delete_one", "delete_many",
                                                      "count_documents"], args="all", direct_source_only=True)
# 요청 본문을 JSON 으로 파싱한 객체를 그대로 질의 문서로: 클라이언트가 구조($ne/$gt/$where/$lookup)를 정한다
rule("py-mongo-json-doc", "NOSQLI", "high", "python", ["find", "find_one", "find_one_and_update", "find_one_and_delete", "aggregate",
                                                       "update_one", "update_many", "delete_one", "delete_many", "count_documents"],
     args=[0], require_source=True, ctx=r"json\.loads\(|\bloads\(|json_util\.loads|\.get_json\(|\brequest\.json\b|\bjson\.load\(")
# Elasticsearch/OpenSearch Painless script 에 사용자 값 (script.source)
rule("py-es-script", "CODE", "high", "python", ["search", "update_by_query", "update", "search_template", "msearch"],
     recv=r"(?i)^(es|elastic\w*|opensearch\w*|os_?client|search_?client)$|\.es$", args="all", require_source=True,
     ctx=r"['\"]script['\"]\s*:")
rule("py-redis-eval", "CODE", "high", "python", ["eval", "evalsha", "register_script"], recv=r"(?i)redis|^r$|cache|client",
     args=[0], require_source=True)
rule("py-os-system", "CMDI", "critical", "python", ["system", "popen", "popen2", "popen3", "spawnl", "execl",
                                                     "execv", "execvp"], recv=r"^os$")
rule("py-subprocess", "CMDI", "critical", "python", ["call", "run", "Popen", "check_output", "check_call",
                                                      "getoutput", "getstatusoutput"], recv=r"^(subprocess|sp)$", py_shell=True)
rule("py-asyncio-shell", "CMDI", "critical", "python", ["create_subprocess_shell"], recv=r"^(asyncio|)$")
rule("py-asyncio-exec", "CMDI", "high", "python", ["create_subprocess_exec"], recv=r"^(asyncio|)$", args="all",
     py_shell=True)
rule("py-eval", "CODE", "critical", "python", ["eval", "exec", "compile"], recv="")
# getattr/setattr 은 속성 이름(둘째 인자)이, import 류는 모듈 이름(첫 인자)이 외부 값일 때만. getattr(obj, "name", 기본값) 은 반사가 아니다.
rule("py-reflect", "REFLECT", "medium", "python", ["__import__", "import_module"],
     recv=r"^(|importlib)$", args=[0], require_source=True)
rule("py-reflect", "REFLECT", "medium", "python", ["getattr", "setattr"], recv="", args=[1], require_source=True)
rule("py-pickle", "DESER", "critical", "python", ["loads", "load", "Unpickler"],
     recv=r"^(pickle|cPickle|_pickle|pickle5|dill|cloudpickle|marshal|shelve|jsonpickle)$")
# pyzmq: recv_pyobj() 는 받은 바이트를 pickle.loads 한다 — 소켓에 닿을 수 있는 누구나 코드 실행 (send_json/recv_json 으로 바꾸는 것이 수정)
rule("py-zmq-recv-pyobj", "DESER", "critical", "python", ["recv_pyobj"], always=True)
rule("py-jsonpickle", "DESER", "critical", "python", ["decode"], recv=r"^jsonpickle$")
rule("py-yaml", "DESER", "high", "python", ["load", "load_all", "unsafe_load"], recv=r"^yaml$",
     nocode=r"SafeLoader|safe_load|CSafeLoader")
rule("py-torch", "DESER", "high", "python", ["load"], recv=r"^(torch|joblib)$", nocode=r"weights_only\s*=\s*True")
rule("py-pandas-pickle", "DESER", "high", "python", ["read_pickle"], recv=r"^(pd|pandas)$")
rule("py-np-load", "DESER", "high", "python", ["load"], recv=r"^(np|numpy)$", code=r"allow_pickle\s*=\s*True")
rule("py-lxml", "XXE", "high", "python", ["fromstring", "parse", "XML"], recv=r"(?i)^lxml", nocode=r"resolve_entities\s*=\s*False",
     noctx=r"resolve_entities\s*=\s*False")   # 파서 변수에 resolve_entities=False 로 만든 XMLParser
rule("py-xml-entities", "XXE", "high", "python", ["fromstring", "parse", "XML", "XMLParser"], code=r"resolve_entities\s*=\s*True|load_dtd\s*=\s*True")
rule("py-imagemath", "CODE", "critical", "python", ["eval", "unsafe_eval", "lambda_eval"], recv=r"^ImageMath$")
# 보안 값(토큰·비밀번호·솔트·인증 코드 …)을 만드는 맥락에서만: 표본 추출·셔플·시뮬레이션의 random 은 약점이 아니다.
# 실수 분포 함수(uniform/gauss/…)는 지터·시뮬레이션용이라 뺀다. 지터/백오프/지연 계산과 확률 비교(random() < 0.1)도 보안 난수가 아니다
rule("py-weak-random", "CONFIG", "low", "python", ["random", "randint", "randrange", "choice", "choices", "shuffle", "sample",
                                                     "getrandbits", "randbytes", "uniform", "normalvariate", "gauss", "triangular",
                                                     "betavariate", "expovariate", "gammavariate", "lognormvariate", "vonmisesvariate",
                                                     "paretovariate", "weibullvariate"],
     recv=r"^(random|rnd|np\.random|numpy\.random)$",
     nocode=r"SystemRandom|secrets\.|[Jj]itter|[Bb]ackoff|[Dd]elay|sleep\(|random\(\) *[<>]=? *[01]?\.[0-9]", fnctx=r"(?i)token|secret|passw|pwd|nonce|salt|otp|session|csrf|api_?key|auth|verif|reset|invite|captcha|cookie|signature|_key|key_|uuid|credential|activation|_code|_pin|keygen|hexdigest|b64encode",
     always=True)
# GDAL/OGR: 속성 필터·SQL 을 문자열로 조립 (OGR SQL 방언 인젝션, CWE-89/943)
rule("py-ogr-sql", "SQLI", "high", "python", ["SetAttributeFilter", "ExecuteSQL"], concat=True)
rule("py-cookie-insecure", "CONFIG", "low", "python", ["set_cookie"], ctx=r"secure\s*=\s*False", always=True)
rule("py-cookie-nosecure", "CONFIG", "low", "python", ["set_cookie"], noctx=r"secure\s*=", always=True)
rule("py-trust-session", "TRUST", "medium", "python", ["=[]", "setdefault", "update"], recv=r"(?i)(^|\.)session$", kind=None, args="all",
     require_source=True)
rule("py-ldap3", "LDAP", "high", "python", ["search", "search_s", "search_st", "search_ext", "search_ext_s"],
     recv=r"(?i)conn|ldap|^l$|^c$|connection", args=[1], concat=True)
rule("py-xxe-sax", "XXE", "high", "python", ["parseString", "parse", "make_parser"], recv=r"(?i)minidom|pulldom|sax|xml\.dom|parser",
     if_file=r"feature_external_ges\s*,\s*True|feature_external_pes\s*,\s*True")
rule("py-xpath-expr", "XPATH", "high", "python", ["xpath", "findall", "findtext", "iterfind", "find", "XPath"],
     recv=r"(?i)tree|root|node|doc|etree|xml|\)$", code=r"\(\s*(user_?input|\w*(query|expr|xpath|search|filter|param|input)\w*)\s*[,)]")
rule("py-xpath", "XPATH", "high", "python", ["xpath", "find", "findall", "iterfind"], recv=r"(?i)tree|doc|root|etree|\)$",
     concat=True)
rule("py-xpath-compile", "XPATH", "high", "python", ["XPath", "ETXPath", "XPathEvaluator", "XPathDocumentEvaluator"],
     recv=r"(?i)etree|lxml|^$", concat=True)
rule("py-elementpath", "XPATH", "high", "python", ["select", "iter_select", "Selector"], recv=r"(?i)^elementpath$", args=[1], concat=True)
rule("py-et-find", "XPATH", "medium", "python", ["find", "findall", "findtext", "iterfind"], recv=r"(?i)root|tree|doc|et$|etree|element|\)$",
     concat=True, code=r"\[|@|/")
rule("py-archive", "PATH", "high", "python", ["extractall", "extract"], recv=r"(?i)zip|tar|^z$|^t$|archive|^zf$|^tf$|\)$",
     args=[], recv_arg=True)
rule("py-pathlib", "PATH", "high", "python", ["read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink",
                                              "rmdir", "touch", "iterdir"],
     recv=r"(?i)Path\(|path|/|^(p|fp|f|target|dest|file)\w*$", args=[], recv_arg=True, require_source=True)
rule("py-pathlib-move", "PATH", "high", "python", ["rename", "replace"], recv=r"(?i)Path\(|path|/|^(p|fp|f|target|dest|file)\w*$", args=[0], recv_arg=True, require_source=True,
     nocode=r"\.replace\([^()]{0,80},")          # Path(a).rename(갈 곳). 글자를 바꾸는 replace(a, b) 는 파일을 옮기지 않는다
# pathlib 에만 있는 메서드는 받는 변수 이름과 상관없이 경로 접근이다 (out = ROOT / name; out.write_text(..))
rule("py-pathlib-any", "PATH", "high", "python", ["read_text", "read_bytes", "write_text", "write_bytes", "iterdir"],
     recv=r"^[A-Za-z_]\w*$", args=[], recv_arg=True, require_source=True)
rule("py-aiofiles", "PATH", "high", "python", ["open"], recv=r"^(aiofiles|io|codecs)$")
rule("py-filestorage", "PATH", "high", "python", ["save"], recv=r"(?i)(file|upload|^f$|storage|attachment|image|img)\w*$")
rule("py-markup", "XSS", "medium", "python", ["Markup", "mark_safe", "SafeString"], recv=r"^(|markupsafe|flask|django\.utils\.safestring|jinja2)$")
rule("py-html-response", "XSS", "medium", "python", ["HttpResponse", "HTMLResponse", "make_response", "Response"],
     args=[0], require_source=True, concat=True)
rule("py-stream-page", "XSS", "medium", "python", ["StreamingResponse", "StreamingHttpResponse", "FileResponse"], recv=r"^(|responses|fastapi\.responses|starlette\.responses|http)$", code=r"text/html", require_source=True)
rule("py-wfile-write", "XSS", "medium", "python", ["write", "writelines"], recv=r"(^|\.)wfile$", require_source=True)          # http.server 가 그대로 내보낸다
rule("py-tornado-write", "XSS", "medium", "python", ["write", "finish"], recv=r"^self$", require_source=True, if_file=r"\btornado\b")
rule("py-requests", "SSRF", "high", "python", ["get", "post", "put", "delete", "patch", "head", "options"],
     # SQLAlchemy db.session.get(Model, id) / db.session.delete(obj) 는 HTTP 가 아니다
     unless_recv=r"(?i)(^|\.)(db|database|orm|sa)\.session$|^db_?session$",
     recv=r"(?i)(^|\.)_?(requests|httpx|sess|session|s|client|http|aiohttp|ac|aclient|async_client|http_client|"
          r"urllib3|pool|pool_manager)$|^(Session|Client|AsyncClient|PoolManager|ClientSession)$|"
          r"(ClientSession|AsyncClient|Client|Session)\([^()]*\)$", require_source=True)     # aiohttp.ClientSession().get(url)
rule("py-requests-req", "SSRF", "high", "python", ["request"], recv=r"(?i)(requests|httpx|session|client|http)",
     args=[1])
rule("py-httpx-stream", "SSRF", "high", "python", ["stream"], recv=r"(?i)(httpx|session|client|http)$", args=[1], require_source=True,          # client.stream("GET", url)
     code=r"""stream\(\s*(?:method\s?=\s?)?(?:["'][A-Za-z]{3,6}["']|[\w.]{0,30}method)""")
rule("py-urlopen", "SSRF", "high", "python", ["urlopen", "urlretrieve", "Request"], recv=r"(?i)^(urllib.*|request|)$", require_source=True,
     nocode=r"Request\(\s*(?:self\.)?_?scope\b")          # Request(scope, receive): 받은 요청을 감싼 Starlette 의 객체다
rule("py-open", "PATH", "high", "python", ["open"], recv="", require_source=True)
rule("py-file-ops", "PATH", "high", "python", ["remove", "unlink", "rmtree", "listdir"], recv=r"^(os|shutil)$", require_source=True)
# 존재/속성 확인 (파일 존재 여부 노출 · 경로 탐색) — 낮은 심각도
rule("py-path-probe", "PATH", "low", "python", ["exists", "isfile", "isdir", "getsize", "getmtime", "stat", "access", "lstat",
                                                "scandir", "walk", "mkdir", "makedirs"],
     recv=r"^(os|os\.path|path|shutil)$", args=[0], require_source=True)
# 찾을 이름의 꼴을 보낸 쪽이 고른다: base.glob("../../etc/*") 는 정한 폴더 밖의 이름까지 내준다
rule("py-glob", "PATH", "medium", "python", ["glob", "rglob", "iglob"], args=[0], require_source=True)
rule("py-pathlib-probe", "PATH", "low", "python", ["exists", "is_file", "is_dir", "stat", "glob", "rglob", "mkdir",
                                                   "lstat", "samefile", "chmod", "symlink_to"],
     recv=r"(?i)Path\(|path|/|^(p|fp|f|target|dest|file)\w*$", args=[], recv_arg=True, require_source=True)
rule("py-send-file", "PATH", "high", "python", ["send_file", "FileResponse"], args=[0])
rule("py-send-from-dir", "PATH", "medium", "python", ["send_from_directory"], args=[0])
rule("py-redirect", "REDIRECT", "medium", "python", ["redirect", "HttpResponseRedirect", "RedirectResponse"])

# ===================================================================== JS / TS
_JS_DB = (r"(?i)(db|pool|conn|connection|client|knex|sequelize|mysql|pg|repo|repository|manager|queryRunner|"
          r"prisma|dataSource|entityManager|trx|tx|database|em|orm|sql|request)")
rule("js-sql", "SQLI", "critical", "js", ["query", "execute", "sequelizeQuery", "sendNativeQuery", "unsafe"],
     recv=_JS_DB)
rule("js-raw", "SQLI", "critical", "js", ["raw", "whereRaw", "orWhereRaw", "joinRaw", "orderByRaw", "havingRaw",
                                          "groupByRaw", "fromRaw", "selectRaw", "$queryRawUnsafe", "$executeRawUnsafe",
                                          "literal"], recv=r"(?i)(knex|db|sequelize|Sequelize|prisma|this|trx|qb|"
                                                           r"query|builder|\))|^$")
rule("js-sqlite", "SQLI", "critical", "js", ["all", "get", "run", "exec", "each", "prepare"],
     recv=r"(?i)^(this\.)?(db|sqlite|database)$", concat=True)
rule("js-qb-concat", "SQLI", "high", "js", ["where", "andWhere", "orWhere", "having", "andHaving", "orHaving",
                                            "orderBy", "addOrderBy", "groupBy", "select", "addSelect", "innerJoin",
                                            "leftJoin", "from"], concat=True,
     recv=r"(?i)createQueryBuilder|qb|query|builder|knex|db\(|\)$")
rule("js-orderby-param", "SQLI", "medium", "js", ["orderBy", "addOrderBy", "groupBy", "addGroupBy"],
     recv=r"(?i)createQueryBuilder|qb|query|builder|knex|db\(|\)$")
# 사용자 aggregate 파이프라인 ($lookup 으로 다른 컬렉션 읽기, $out/$merge 로 쓰기, $function 으로 JS 실행)
rule("js-mongo-pipeline", "NOSQLI", "high", "js", ["aggregate", "mapReduce"], recv=r"(?i)^(?!_$|lodash|array|arr|list|items|rows|data$)\w[\w.]*$",
     args=[0], direct_source_only=True)
rule("js-redis-eval", "CODE", "high", "js", ["eval", "evalsha", "EVAL", "EVALSHA", "defineCommand"], recv=r"(?i)redis|client|cache|^r$|cluster",
     args=[0], require_source=True)
rule("js-es-script", "CODE", "high", "js", ["search", "updateByQuery", "update", "searchTemplate"],
     recv=r"(?i)^(es|elastic\w*|opensearch\w*|client|esClient|searchClient)$", args="all", require_source=True, ctx=r"\bscript\s*:")
rule("js-mongo-where", "NOSQLI", "high", "js", ["find", "findOne", "aggregate", "countDocuments", "updateOne",
                                                "updateMany", "deleteOne", "deleteMany", "$where", "where"],
     code=r"\$where")
rule("js-mongo-input", "NOSQLI", "medium", "js", ["find", "findOne", "findOneAndUpdate", "findOneAndDelete",
                                                  "aggregate", "updateOne", "updateMany", "deleteOne", "deleteMany",
                                                  "countDocuments", "findById", "where"],
     # (?i) 안에서 [A-Z] 는 소문자도 맞으므로 대문자 시작(모델 클래스)은 (?-i:) 로 고정 (userService.findById 오탐)
     recv=r"(?i)^(?-i:[A-Z])\w*$|model|collection|coll$|(?-i:Col)$|_col$|^col$|cols$|(?-i:Coll|Docs?|Dao|DAO|Store)$|"
          r"db\.|repo|dao$|^this\.\w*(model|repo|col|coll|dao)|^this\.(db|collection)$", args=[0],
     # SQL 쿼리 빌더(TypeORM createQueryBuilder().where / knex / Sequelize)의 where 는 SQL (js-qb-concat 이 담당)
     # jQuery·화면 객체의 find 는 DOM 검색이다 ($tbody.find("tr"), Livewire.find(id))
     unless_recv=r"(?i)createQueryBuilder|QueryBuilder|\bqb\b|knex|sequelize|\.query\(|\$|^(?:livewire|jquery|alpine)$",
     # 모든 필드 값을 String()/Number() 등으로 변환한 조건 객체는 연산자 객체를 넣을 수 없다
     # 모든 필드 값을 String()/Number() 로 변환한 조건 객체, 그리고 SQL ORM(TypeORM/Sequelize/Prisma)의 옵션 객체
     # find({ where: …, relations: … }) 는 몽고 연산자 인젝션이 아니다 (몽고의 $where 는 '$' 가 붙어 여기 안 걸림)
     # \s*,?\s* → \s*(?:,\s*)? (공백 분배 지수 폭발 방지, 같은 매칭)
     nocode=r"\(\s*\{\s*(?:[\w$]+\s*:\s*(?:String|Number|parseInt|parseFloat|Boolean)\((?:[^()]|\([^()]*\))*\)\s*(?:,\s*)?)+\}|"
            r"\(\s*\{\s*(?:where|select|relations|order|include|attributes|take|skip|cache|lock)\s*:")
rule("js-spawn-shell", "CMDI", "critical", "js", ["spawn", "spawnSync", "execFile", "execFileSync"],
     recv=r"(?i)^(|child_?process|cp|childProcess|child|proc)$",
     code=r"shell\s*:\s*true|['\"](sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh|/bin/sh|/bin/bash)['\"]", args="all")
# 셸로 부르면 배열로 따로 넘긴 인자도 한 줄로 이어져 셸이 읽는다: spawn('npx', ['tool', name], { shell: true })
rule("js-spawn-shell-opt", "CMDI", "critical", "js", ["spawn", "spawnSync", "execFile", "execFileSync", "execa", "execaSync"],
     recv=r"(?i)^(|child_?process|cp|childProcess|child|proc|require\(['\"]child_process['\"]\))$",
     ctx=r"\bshell\s*:\s*(?:true\b|process\.|[A-Za-z_]\w*\s*[=!]==|['\"])", args="all")
rule("js-child-process", "CMDI", "critical", "js", ["exec", "execSync", "spawn", "spawnSync", "execFile",
                                                     "execFileSync", "fork"],
     recv=r"(?i)^(|child_?process|cp|childProcess|shell|child|proc|require\(['\"]child_process['\"]\))$")
rule("js-eval", "CODE", "critical", "js", ["eval"], recv="")
rule("js-timer-string", "CODE", "high", "js", ["setTimeout", "setInterval", "setImmediate"], recv=r"^(|window|global)$",
     require_source=True)
rule("js-vm-script", "CODE", "critical", "js", ["Script"], recv="new", kind="new")
rule("js-proto", "PROTO", "medium", "js", ["merge", "mergeWith", "defaultsDeep", "set", "setWith", "zipObjectDeep",
                                           "extend", "deepmerge", "deepMerge"],
     recv=r"^(_|lodash|\$|jQuery|hoek|Hoek|deepmerge|merge|)$", args="all", require_source=True)
rule("js-regexp", "DOS", "medium", "js", ["RegExp"], recv="new", kind="new",
     nocode=r"(?i)escape\w*Reg|escapeRegExp|_\.escapeRegExp|lodash|\.replace\(\s*/\[\.\*\+")
rule("js-weak-hash", "CONFIG", "low", "js", ["createHash", "createHmac"], recv=r"(?i)crypto|^$",
     code=r"""(?i)\(\s*['"`](md5|md4|sha1|sha-1|ripemd\w*)['"`]""", always=True)
rule("js-weak-cipher", "CONFIG", "medium", "js", ["createCipheriv", "createDecipheriv", "createCipher", "createDecipher"],
     recv=r"(?i)crypto|^$", code=r"""(?i)createCipher\(|createDecipher\(|['"`](des|des-\w+|des3|3des|rc2|rc4|bf|blowfish|\w+-ecb|aes-\d+-ecb)['"`]""",
     always=True)
rule("js-res-send", "XSS", "medium", "js", ["send", "write", "end"], args=[0],
     recv=r"(?i)^(res|response|reply|resp)$|^(res|response|reply|resp)\.(status|code|set|header|type|contentType|append|vary|cookie|clearCookie|writeHead)\([\s\S]*\)$",
     require_source=True)
rule("js-assign-html", "XSS", "medium", "js", ["=innerHTML", "=outerHTML", "=dangerouslySetInnerHTML", "=srcdoc"],
     kind="assign")
rule("js-insert-html", "XSS", "medium", "js", ["insertAdjacentHTML"], args=[1])
rule("js-ctx-body", "XSS", "medium", "js", ["=body"], recv=r"^(ctx|this|context)(\.response)?$", kind="assign", concat=True)
rule("js-location-assign", "REDIRECT", "medium", "js", ["=href", "=location"], recv=r"(?i)location|window|document|^$",
     kind="assign", require_source=True)
rule("js-location-call", "REDIRECT", "medium", "js", ["assign", "replace"], recv=r"(?i)^(window\.)?location$")
rule("js-window-open", "REDIRECT", "low", "js", ["open"], recv=r"^window$", require_source=True)
rule("js-next-redirect", "REDIRECT", "medium", "js", ["redirect", "permanentRedirect"], recv=r"^(NextResponse|)$")
rule("js-function", "CODE", "critical", "js", ["Function"], recv="new", kind="new", args="all")
rule("js-vm", "CODE", "critical", "js", ["runInNewContext", "runInThisContext", "runInContext", "compileFunction"],
     recv=r"^vm$")
rule("js-require", "REFLECT", "medium", "js", ["require", "import"], recv="")
rule("js-axios", "SSRF", "high", "js", ["get", "post", "put", "delete", "patch", "head", "request", "options"],
     recv=r"(?i)(axios|http|https|httpService|client|api|request|got|superagent|needle|instance|undici|fetch)\w*$|"
          r"^(api|http|svc|client)[A-Z0-9_]\w*$", require_source=True,
     # requestContextCache.get(ctx) · clientsById.get(id) · apiUrlsByHost.get(h): 묶음에서 꺼내는 것이다
     unless_recv=r"(?i)(?:clients|requests|apis|(?:map|header|param|id|url|host|key|token|route|session|schema|response|set|list|by_?name|by_?type|by_?user|by_?path)s?|mapping|cache|context|ctx|"
                 r"registry|store|config|options|pool|state|table|repo|repository|dao|model|collection|router|server|queue|promises|(?:redis|es|s3)_?client)$|(?-i:[a-z]To[A-Z])")
rule("js-jwt-jku-fetch", "SSRF", "high", "js", ["fetch", "get", "request", "axios", "got"], kind=None,
     ctx=r"(?i)\.(jku|x5u)\b", always=True)
rule("js-jwt-literal-secret", "CONFIG", "medium", "js", ["sign", "verify"], recv=r"(?i)^jwt$|jsonwebtoken|^jws$", nocode=r",\s*['\"][^'\"]{3,}['\"]",
     ctx=r"(?m)^\s*[\"'`][^\"'`\s]{1,}[\"'`]\s*$", always=True)
rule("js-ssh-exec", "CMDI", "critical", "js", ["exec", "execCommand", "shell", "spawn"],
     recv=r"(?i)ssh|conn|client|session|remote", args=[0], require_source=True)
rule("js-weak-hash-fn", "CONFIG", "low", "js", ["md5", "sha1", "MD5", "SHA1"], recv="", code=r"(?i)pass|pwd|secret", always=True)
rule("js-shell-file-read", "PATH", "high", "js", ["exec", "execSync", "spawn", "execFile"], code=r"""['"`]\s*(cat|type|more|head|tail)\s""",
     require_source=True)
rule("js-shell-wrapper", "CMDI", "critical", "js", ["sh", "shell", "shellExec", "execSh", "execa", "execaSync", "execaCommand",
                                                   "execaCommandSync", "exec_sh", "runCommand", "cmd", "spawnSync"], args=[0], concat=True)
rule("js-shelljs", "CMDI", "critical", "js", ["exec"], recv=r"(?i)^(shell|shelljs|sh|\$)$", args=[0], concat=True)
rule("js-fetch", "SSRF", "high", "js", ["fetch", "axios", "got", "request", "needle"], recv="", require_source=True)
rule("js-fs2", "PATH", "high", "js", ["copyFile", "copyFileSync", "rename", "renameSync", "link", "symlink", "cp", "cpSync"],
     recv=r"(?i)^(fs|fsp|fse|fsExtra|promises|fs\.promises|)$", args=[0, 1], require_source=True)
rule("js-fs", "PATH", "high", "js", ["readFile", "readFileSync", "createReadStream", "writeFile", "writeFileSync",
                                      "createWriteStream", "appendFile", "appendFileSync", "unlink", "unlinkSync",
                                      "readdir", "readdirSync", "rm", "rmSync", "access", "stat", "open", "openSync",
                                      "readJson", "readJSON", "outputFile", "remove", "rmdir", "rmdirSync", "existsSync"],
     recv=r"(?i)^(fs|fsp|fse|fsExtra|promises|fs\.promises|file_?system|fsModule|nodeFs|)$", args=[0], require_source=True)
rule("js-glob", "PATH", "medium", "js", ["glob", "globSync", "globby", "globbySync", "globStream", "globStreamSync", "fg", "fastGlob"],
     recv=r"(?i)^(|fs|fsp|fse|promises|fs\.promises|glob\w*|fg|fast_?glob)$", args=[0], require_source=True)
rule("js-glob-sync", "PATH", "medium", "js", ["sync", "stream", "async"], recv=r"(?i)^(glob|globby|fg|fast_?glob|tinyglobby)$", args=[0], require_source=True)
rule("js-sendfile", "PATH", "high", "js", ["sendFile", "download", "attachment"], recv=r"(?i)^(res|response|reply|ctx)$",
     args=[0], nocode=r"root\s*:")
rule("js-unserialize", "DESER", "critical", "js", ["unserialize", "deserialize"], recv=r"(?i)serial|^$")
rule("js-redirect", "REDIRECT", "medium", "js", ["redirect"], recv=r"(?i)^(res|response|reply|ctx|router)$",
     args="all")
rule("js-docwrite", "XSS", "medium", "js", ["write", "writeln"], recv=r"^document$")

# ============================================================ Android (Java/Kotlin 공통)
rule("android-sql", "SQLI", "critical", "java", ["rawQuery", "execSQL", "compileStatement"], recv=r"(?i)db|database|sqlite|writable|readable|\)$",
     concat=True)
rule("android-provider-sql", "SQLI", "high", "java", ["query", "update", "delete"], recv=r"(?i)contentResolver|resolver|qb|builder|db$",
     args=[2])
rule("android-webview-url", "REDIRECT", "medium", "java", ["loadUrl", "postUrl"], recv=r"(?i)web|view|wv", require_source=True)
rule("android-webview-html", "XSS", "high", "java", ["loadData", "loadDataWithBaseURL", "evaluateJavascript"], recv=r"(?i)web|view|wv",
     args="all")
rule("android-js-iface", "CONFIG", "medium", "java", ["addJavascriptInterface"], always=True)
rule("android-webview-file", "CONFIG", "medium", "java", ["setAllowFileAccess", "setAllowUniversalAccessFromFileURLs",
                                                        "setAllowFileAccessFromFileURLs", "setAllowContentAccess"],
     code=r"\(\s*true\s*\)", always=True)
rule("android-js-enabled", "CONFIG", "low", "java", ["setJavaScriptEnabled"], code=r"\(\s*true\s*\)", always=True)
rule("android-world-mode", "CONFIG", "medium", "java", ["openFileOutput", "getSharedPreferences", "openOrCreateDatabase"],
     code=r"MODE_WORLD_(READ|WRIT)ABLE", always=True)
rule("android-intent-redirect", "REDIRECT", "medium", "java", ["startActivity", "startService", "sendBroadcast", "startActivityForResult"],
     require_source=True)
rule("android-log-secret", "CONFIG", "low", "java", ["d", "i", "v", "w", "e"], recv=r"^Log$", code=r"(?i)pass(word|wd)?|token|secret|card|ssn|decrypt|plain",
     always=True)
rule("android-trust-all", "CONFIG", "high", "java", ["onReceivedSslError"], code=r"proceed\(", always=True)
rule("android-handler-proceed", "CONFIG", "high", "java", ["proceed"], recv=r"(?i)handler", always=True)

rule("android-prefs-secret", "CONFIG", "medium", "java", ["putString", "putStringSet"], recv=r"(?i)edit|pref|shared|spedit",
     code=r"(?i)pass|pwd|pin|token|secret|card|cred|user|account", always=True)
rule("android-webview-dom-xss", "XSS", "medium", "java", ["loadData", "loadDataWithBaseURL"],
     ctx=r"document\.write\s*\(|\.innerHTML\s*=|\beval\s*\(|location\.(hash|search)", always=True)
rule("android-dynamic-code", "CODE", "high", "java", ["DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader", "createPackageContext"],
     kind=None, ctx=r"(?i)sdcard|getExternal|Environment\.|CONTEXT_IGNORE_SECURITY|\.apk|\.dex|\.jar", always=True, local_proof=True)
rule("android-client-compare", "CONFIG", "low", "java", ["equals", "equalsIgnoreCase", "contentEquals"],
     code=r"(\.text|getText\(\))\.toString\(\)(\.trim\(\))?\.equals", always=True)
rule("android-temp-external", "CONFIG", "low", "java", ["createTempFile", "getExternalStorageDirectory", "getExternalStoragePublicDirectory",
                                                        "getExternalFilesDir", "getExternalCacheDir"], always=True)
rule("android-sql-secret", "CONFIG", "low", "java", ["execSQL", "insert", "rawQuery"], code=r"(?i)password|passwd|pwd|credit_?card|pin\b",
     always=True)
rule("java-hardcoded-compare", "CONFIG", "medium", "java", ["equals", "equalsIgnoreCase", "contentEquals"],
     code=r"(?i)\(\s*\"[^\"]{4,}\"\s*\)", ctx=r"(?i)getText|key|secret|pass|pwd|pin|token|admin|user|usr|cred|code", always=True)
rule("java-hardcoded-cred", "CONFIG", "medium", "java", ["setText", "append", "println", "print", "put", "setProperty", "addHeader",
                                                         "setRequestProperty", "header"],
     ctx=r"(?i)(api[ _-]?key|password|passwd|secret|token|client[ _-]?secret)\s*[:=]\s*\S{4,}", always=True)
rule("java-cleartext-http", "CONFIG", "medium", "java", kind=None, names=["HttpPost", "HttpGet", "HttpPut", "HttpDelete", "URL", "HttpRequest", "url",
                                                         "loadUrl", "openConnection", "get", "post"],
     ctx=r"[\"']http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|0\.0\.0\.0)", always=True)

# ============================================================ Swift (iOS / Vapor)
rule("swift-sqlite", "SQLI", "critical", "swift", ["sqlite3_exec", "sqlite3_prepare_v2", "sqlite3_prepare", "sqlite3_prepare_v3"], recv="",
     args=[1], concat=True)
rule("swift-fmdb", "SQLI", "critical", "swift", ["executeQuery", "executeUpdate", "executeStatements", "execute", "run", "prepare", "scalar",
                                                 "raw"], recv=r"(?i)db|database|conn|connection|queue|sql|\)$", concat=True)
rule("swift-webview-html", "XSS", "high", "swift", ["loadHTMLString", "evaluateJavaScript", "callAsyncJavaScript"], args=[0])
rule("swift-webview-load", "REDIRECT", "medium", "swift", ["load", "loadFileURL"], recv=r"(?i)web|view|wk", require_source=True)
rule("swift-open-url", "REDIRECT", "medium", "swift", ["open", "openURL"], recv=r"(?i)UIApplication|shared|NSWorkspace|openURL|environment",
     require_source=True)
rule("swift-process", "CMDI", "critical", "swift", ["Process", "NSTask"], recv="new", kind="new", require_source=True, args="all")
rule("swift-process-args", "CMDI", "critical", "swift", ["=arguments", "=launchPath", "=executableURL"], kind="assign", require_source=True)
rule("swift-file", "PATH", "high", "swift", ["contents", "createFile", "removeItem", "moveItem", "copyItem", "fileExists", "contentsOfDirectory",
                                             "write"], recv=r"(?i)FileManager|default|fm|manager|data|\)$", require_source=True, args="all")
rule("swift-file-init", "PATH", "high", "swift", ["Data", "String", "FileHandle", "NSData", "NSString"], recv="new", kind="new",
     code=r"contentsOf(File)?:|forReadingAtPath|forWritingAtPath|contentsOf:", require_source=True, args="all")
rule("swift-url", "SSRF", "medium", "swift", ["URL", "NSURL"], recv="new", kind="new", require_source=True, args="all")
rule("swift-urlsession", "SSRF", "high", "swift", ["dataTask", "data", "downloadTask", "uploadTask", "download"], recv=r"(?i)session|shared|urlsession",
     require_source=True, args="all")
rule("swift-unarchive", "DESER", "high", "swift", ["unarchiveObject", "unarchiveTopLevelObjectWithData", "unarchivedObject"],
     recv=r"NSKeyedUnarchiver", always=True, nocode=r"requiringSecureCoding:\s*true|ofClass:")
rule("swift-jscontext", "CODE", "critical", "swift", ["evaluateScript"], args=[0])
rule("swift-nspredicate", "SQLI", "high", "swift", ["NSPredicate"], recv="new", kind="new", code=r"format:\s*\"[^\"]*\\\(|format:\s*\w",
     require_source=True, args="all")
rule("swift-defaults-secret", "CONFIG", "low", "swift", ["set", "setValue"], recv=r"UserDefaults|standard|defaults",
     ctx=r"(?i)token|password|secret|session|jwt|pin|\.text\b", always=True)
rule("swift-plaintext-store", "CONFIG", "low", "swift", ["write", "setValue", "add", "save"],
     ctx=r"(?i)password|passwd|\bpin|pin(no|code)|token|secret|card_?(no|num)|cardnumber|cvv|ssn", recv=r"(?i)realm|context|data|dict|plist|managedContext|db|\)$", always=True)
rule("swift-cleartext-http", "CONFIG", "medium", "swift", ["URL", "NSURL", "URLRequest"], kind=None,
     ctx=r"[\"']http://(?!localhost|127\.0\.0\.1)", always=True)
rule("swift-keychain-always", "CONFIG", "medium", "swift", ["SecItemAdd", "SecItemUpdate"], recv="", code=r"kSecAttrAccessibleAlways", always=True)
rule("swift-weak-hash", "CONFIG", "low", "swift", ["CC_MD5", "CC_SHA1", "md5", "sha1"], recv="", always=True)
rule("swift-weak-cipher", "CONFIG", "medium", "swift", ["CCCrypt", "CCCryptorCreate"], recv="", code=r"kCCAlgorithmDES|kCCAlgorithm3DES|kCCOptionECBMode|kCCAlgorithmRC4",
     always=True)
rule("swift-trust-all", "CONFIG", "high", "swift", ["completionHandler"], recv="",
     code=r"\.useCredential\s*,\s*URLCredential\(\s*trust:", always=True)
rule("swift-log-secret", "CONFIG", "low", "swift", ["print", "NSLog", "debugPrint", "os_log"], recv=None, kind=None,
     ctx=r"(?i)password|passwd|token|secret|\bpin|pin(no|code)|cred|cvv|\bcc_?no|card_?(no|num)|cardnumber",
     always=True)
rule("swift-redirect", "REDIRECT", "medium", "swift", ["redirect"], recv=r"(?i)req|request|response|Response", require_source=True)

# ============================================================ SSTI: 언어 · 템플릿 엔진별 (ssti_rules.py)
from .ssti_rules import register as _register_ssti  # noqa: E402
_register_ssti(rule)
# 템플릿 자동 이스케이프 끄기 / 안전 표시 (XSS)
rule("py-jinja-autoescape-off", "CONFIG", "medium", "python", ["Environment", "setup", "Jinja2Templates", "create_jinja_environment"],
     ctx=r"autoescape\s*=\s*False", always=True)
rule("py-cookie-httponly-off", "CONFIG", "low", "python", ["RedisStorage", "EncryptedCookieStorage", "SimpleCookieStorage",
                                                          "MemcachedStorage", "SessionMiddleware", "set_cookie", "Session"],
     ctx=r"(?i)httponly\s*=\s*False|secure\s*=\s*False|samesite\s*=\s*None\b", always=True)
rule("py-mark-safe", "XSS", "medium", "python", ["mark_safe", "Markup", "SafeString"], require_source=True)
rule("java-th-utext-ctx", "XSS", "low", "java", ["setVariable"], recv=r"(?i)context|ctx", code=r"(?i)html|raw", require_source=True)
rule("php-twig-autoescape-off", "CONFIG", "medium", "php", ["Environment", "Twig_Environment"], recv="new", kind="new",
     ctx=r"['\"]autoescape['\"]\s*=>\s*false", always=True)

# ============================================================ 파일 업로드 (사용자가 보낸 파일 이름/확장자 그대로 저장)
rule("php-upload", "UPLOAD", "high", "php", ["move_uploaded_file", "copy", "rename"], recv="", args=[1],
     ctx=r"\[\s*['\"]name['\"]\s*\]|getClientOriginalName|getClientOriginalExtension")
# Laravel/Symfony UploadedFile: $file->move(public_path(..), $file->getClientOriginalName()) / storeAs(.., 원본 이름)
rule("php-uploadedfile-move", "UPLOAD", "high", "php", ["move", "storeAs", "storePubliclyAs", "putFileAs"], args="all",
     code=r"getClientOriginalName\(\)|getClientOriginalExtension\(\)|\[\s*['\"]name['\"]\s*\]", always=True)
rule("java-upload", "UPLOAD", "high", "java", ["transferTo", "copy", "write", "save", "store"], args="all",
     ctx=r"getOriginalFilename|getSubmittedFileName|getName\(\)", require_source=True)
rule("js-upload", "UPLOAD", "high", "js", ["mv", "rename", "renameSync", "writeFile", "writeFileSync", "createWriteStream", "copyFile"],
     args="all", ctx=r"originalname|originalFilename|\.name\b|filename", require_source=True)
rule("py-upload", "UPLOAD", "high", "python", ["save"], recv=r"(?i)file|upload|^f$|attachment|image|img", args="all",
     ctx=r"\.filename|secure_filename\s*\(\s*\w+\.filename", require_source=True)
# ============================================================ 약한 세션 ID / 토큰 (예측 가능한 값)
rule("php-weak-session-id", "CONFIG", "medium", "php", ["setcookie", "setrawcookie"], recv="",
     ctx=r"(?m)^\s*time\(\)\s*;?$|\+\+|^\s*\$_SESSION\[[^\]]*\]\s*;?$|^\s*(rand|mt_rand|uniqid)\(\)\s*;?$|md5\(\s*\$_SESSION\[|md5\(\s*\$\w*(id|count|last)",
     always=True)
rule("php-weak-crypto", "CONFIG", "medium", "php", ["openssl_encrypt", "openssl_decrypt", "mcrypt_encrypt", "mcrypt_decrypt"], recv="",
     ctx=r"(?i)ecb|\bdes\b|des-|rc4|bf-|blowfish|-cbc\b", nocode=r"(?i)hash_hmac", always=True)
rule("php-xor-crypto", "CONFIG", "low", "php", ["base64_encode", "base64_decode"], recv="", ctx=r"\^|xor", always=True)
# ============================================================ NoSQL 연산자 주입: 쿼리 객체에 요청 값이 그대로 (타입 변환 없음)
rule("js-nosql-operator", "NOSQLI", "high", "js", ["find", "findOne", "update", "updateOne", "updateMany", "deleteOne", "deleteMany",
                                                    "remove", "count", "countDocuments", "findOneAndUpdate", "findOneAndDelete", "replaceOne"],
     args=[0], ctx=r"\{\s*[\w$'\"]+\s*:\s*(req|request|ctx\.request)\.(body|query|params)\.[\w$]+\s*[,}]", require_source=True)
# Prisma: 연산자가 기호 없는 보통 낱말이다 { token: { not: "" } }. where 칸에 그대로 놓인 값만 남기는 일은 graph 가 한다 (libs.direct)
rule("js-prisma-operator", "NOSQLI", "high", "js", ["findFirst", "findFirstOrThrow", "findMany", "updateMany", "deleteMany"], args=[0], ctx=r"\bwhere\b", require_source=True)
# ============================================================ vm 샌드박스: 상수 코드가 컨텍스트의 외부 데이터를 eval
rule("js-template-autoescape-off", "CONFIG", "medium", "js", ["setDefaults", "configure", "compile", "Environment", "renderFile",
                                                                "compileFile", "registerHelper"],
     ctx=r"autoescape\s*:\s*false|noEscape\s*:\s*true", always=True)
rule("js-marked-unsanitized", "CONFIG", "low", "js", ["setOptions", "use"], recv=r"^marked$", ctx=r"sanitize\s*:\s*false", always=True)
rule("js-mathjs", "CODE", "critical", "js", ["eval", "evaluate", "compile", "parse"], recv=r"(?i)^math(js)?$|^m$")
rule("js-vm-yaml", "DESER", "high", "js", ["runInContext", "runInNewContext", "runInThisContext"], args="all",
     code=r"(?i)yaml\.load|unserialize|deserialize|JSON\.parse\(\s*\w+\s*\)")
rule("js-vm-context", "CODE", "critical", "js", ["runInContext", "runInNewContext", "runInThisContext", "compileFunction"], args="all",
     code=r"(?i)eval|Function|safeEval|notevil|static-eval")
# ============================================================ XXE: libxmljs noent / 외부 엔티티
rule("js-xml-wasm", "XXE", "high", "js", ["fromString", "parseXml", "parse"], recv=r"(?i)XmlDocument|libxml",
     if_file=r"XML_PARSE_NOENT|XML_PARSE_DTDLOAD|noent\s*:\s*true")
rule("js-vm-xml", "XXE", "high", "js", ["runInContext", "runInNewContext"], args="all",
     code=r"(?i)XmlDocument\.fromString|parseXml|DOMParser", if_file=r"XML_PARSE_NOENT|XML_PARSE_DTDLOAD|noent\s*:\s*true")
rule("js-libxml-noent", "XXE", "high", "js", ["parseXml", "parseXmlString", "parseXmlAsync", "parseHtml"], recv=r"(?i)libxml",
     ctx=r"noent\s*:\s*true|replaceEntities\s*:\s*true")
# ============================================================ 서비스 거부 (외부 값이 크기/반복/대기/정규식을 정함)
rule("java-dos-array", "DOS", "medium", "java", ["new[]"], recv="new", kind="new", args="all", require_source=True)
rule("java-dos-sleep", "DOS", "low", "java", ["sleep"], recv=r"^(Thread|TimeUnit\.\w+)$", require_source=True)
rule("java-redos", "DOS", "medium", "java", ["compile", "matches"], recv=r"^Pattern$", args=[0], require_source=True)
rule("java-redos-str", "DOS", "medium", "java", ["matches", "replaceAll", "replaceFirst", "split"], args=[0], unless_recv=r"(?i)matcher$", require_source=True, nocode=r"getContextPath\(\)")
rule("java-dos-repeat", "DOS", "low", "java", ["repeat", "nCopies", "range", "rangeClosed", "limit"], args="all",
     require_source=True)
rule("java-dos-page", "DOS", "low", "java", ["of", "setMaxResults", "setFetchSize", "limit"], recv=r"(?i)PageRequest|query|^q$|\)$",
     args="all", require_source=True)
rule("py-dos-range", "DOS", "low", "python", ["range", "bytearray", "bytes", "repeat", "zeros", "ones", "empty"], args="all",
     require_source=True)
rule("py-dos-sleep", "DOS", "low", "python", ["sleep"], recv=r"^(time|asyncio)$", require_source=True)
rule("py-redos", "DOS", "medium", "python", ["compile", "match", "search", "fullmatch", "findall", "finditer", "sub", "split"],
     recv=r"^(re|regex)$", args=[0], require_source=True)
rule("py-dos-page", "DOS", "low", "python", ["limit", "paginate"], args="all", require_source=True)
rule("js-dos-alloc", "DOS", "medium", "js", ["Array"], recv="new", kind="new", args="all", require_source=True)
rule("js-dos-buffer", "DOS", "medium", "js", ["alloc", "allocUnsafe", "allocUnsafeSlow"], recv=r"^Buffer$", require_source=True)
rule("js-dos-repeat", "DOS", "low", "js", ["repeat", "padStart", "padEnd", "limit", "take"], args="all", require_source=True)
rule("php-dos", "DOS", "low", "php", ["str_repeat", "range", "array_fill", "sleep", "usleep", "str_pad"], recv="", args="all",
     require_source=True)
rule("php-redos", "DOS", "medium", "php", ["preg_match", "preg_match_all", "preg_replace", "preg_split"], recv="", args=[0],
     require_source=True)

# ============================================================ 프로토타입 오염 (키가 외부 값인 대입)
rule("js-proto-assign", "PROTO", "medium", "js", ["=[]"], kind="assign", args=[0], require_source=True)   # 키가 외부 값일 때만 (값만 외부면 오염 아님)

# ============================================================ 역직렬화 보강
rule("java-hessian", "DESER", "high", "java", ["HessianInput", "Hessian2Input", "BurlapInput"], recv="new", kind="new")
rule("java-yaml-new", "DESER", "medium", "java", ["Yaml"], recv="new", kind="new", always=True, nocode=r"SafeConstructor",
     unless_file=r"SafeConstructor|LoaderOptions\(\)\s*;[^;]*setAllowGlobalTag|TagInspector")
rule("java-rmi-invoker", "DESER", "medium", "java", ["HttpInvokerServiceExporter", "RmiServiceExporter", "SimpleHttpInvokerServiceExporter"],
     recv="new", kind="new", always=True)
rule("js-yaml-load", "DESER", "medium", "js", ["load"], recv=r"(?i)^(yaml|jsyaml|js_?yaml)$", nocode=r"JSON_SCHEMA|FAILSAFE_SCHEMA|safeLoad")
rule("js-funcster", "DESER", "critical", "js", ["deepDeserialize", "decode"], recv=r"(?i)funcster|cryo")
rule("py-shelve", "DESER", "medium", "python", ["open"], recv=r"^shelve$")
rule("php-phar", "DESER", "high", "php", ["file_exists", "is_file", "is_dir", "filesize", "file_get_contents", "fopen", "md5_file",
                                          "getimagesize", "exif_read_data", "filemtime"], recv="", require_source=True,
     code=r"phar://|\$_(GET|POST|REQUEST|COOKIE)")

# ============================================================ 보안 설정 점검 (CONFIG / AUTH, 값 추적 없이 위치 보고)
rule("java-csrf-disable", "CONFIG", "medium", "java", ["disable"], recv=r"(?i)csrf", always=True)
rule("java-cors-any", "CONFIG", "medium", "java", ["allowedOrigins", "allowedOriginPatterns", "addAllowedOrigin",
                                                   "setAllowedOrigins"], code=r"\"\*\"", always=True)
rule("java-cors-anno", "CONFIG", "low", "java", ["CrossOrigin"], kind="new", recv="new", always=True, code=r"@CrossOrigin(?!\s*\(\s*origins)")
rule("java-trust-all", "CONFIG", "high", "java", ["setHostnameVerifier", "setDefaultHostnameVerifier", "hostnameVerifier"],
     code=r"(?i)NoopHostnameVerifier|ALLOW_ALL|->\s*true|return\s+true", always=True)
rule("java-trust-mgr", "CONFIG", "high", "java", ["init"], recv=r"(?i)sslcontext|ctx|sc$", code=r"(?i)trustall|TrustAll|X509TrustManager",
     always=True)
# 값 문맥(ctx): 호출 줄 + 인자 변수에 대입된 값 (algorithm = props.getProperty("hashAlg1", "MD5"))
rule("java-weak-hash", "CONFIG", "low", "java", ["getInstance"], recv=r"(^|\.)MessageDigest$",
     ctx=r"(?i)[\"'](MD5|MD2|MD4|SHA-?1|SHA)[\"']|hashAlg1",
     noctx=r"hashAlg2|^(?![\s\S]*hashAlg1)[\s\S]*(SHA-?(224|256|384|512)|SHA3)", always=True)
rule("java-weak-cipher", "CONFIG", "medium", "java", ["getInstance"], recv=r"(^|\.)Cipher$",
     ctx=r"(?i)[\"'](DES|DESede|TripleDES|RC2|RC4|ARCFOUR|Blowfish)\b|/ECB/|[\"']AES[\"']|CBC/PKCS5Padding|cryptoAlg1",
     noctx=r"(?i)cryptoAlg2|^(?![\s\S]*cryptoAlg1)[\s\S]*(GCM|CCM)", always=True)
rule("java-weak-cipher-keygen", "CONFIG", "medium", "java", ["getInstance"], recv=r"(^|\.)(KeyGenerator|SecretKeyFactory)$",
     ctx=r"(?i)[\"'](DES|DESede|TripleDES|RC2|RC4|ARCFOUR|Blowfish)[\"'/]", always=True)
rule("java-weak-random", "CONFIG", "low", "java", ["Random", "random", "nextInt", "nextLong", "nextDouble", "nextFloat", "nextBoolean",
                                                   "nextBytes", "nextGaussian"],
     recv=r"^(new|Math|java\.lang\.Math|ThreadLocalRandom\.current\(\)|.*\.Random\(\)|new java\.util\.Random\(\)|"
          r"(java\.util\.)?Random\(\w*\)|kotlin\.random\.Random)$",     # Kotlin Random()
     nocode=r"SecureRandom", always=True)
# Kotlin 전역 객체 Random.nextInt() — 수신자 텍스트가 실제로 'Random' 일 때만 (Java 의 java.util.Random 타입 파라미터 해석값과 구분)
rule("kt-weak-random-obj", "CONFIG", "low", "java", ["nextInt", "nextLong", "nextDouble", "nextFloat", "nextBoolean", "nextBytes"],
     recv=r"^Random$", code=r"(?<![\w.])Random\s*\.\s*next", nocode=r"SecureRandom", always=True)
rule("java-weak-random-var", "CONFIG", "low", "java", ["nextInt", "nextLong", "nextDouble", "nextFloat", "nextBoolean", "nextBytes",
                                                       "nextGaussian"], ctx=r"new\s+(java\.util\.)?Random\(", noctx=r"SecureRandom", always=True)
rule("java-cookie-insecure", "CONFIG", "low", "java", ["setSecure"], code=r"\(\s*false\s*\)", always=True)
rule("java-cookie-nosecure", "CONFIG", "low", "java", ["addCookie"], always=True, unless_file=r"setSecure\(\s*true\s*\)")
rule("java-trust-boundary", "TRUST", "medium", "java", ["setAttribute", "putValue"], recv=r"(?i)session|getSession\(\)", args="all",
     require_source=True)
rule("java-hardcoded-secret", "CONFIG", "medium", "java", ["setPassword", "setSecret", "signWith", "hmacSha256", "HMAC256",
                                                           "setSigningKey"], code=r"\(\s*\"[^\"]{4,}\"", always=True)
rule("py-debug", "CONFIG", "medium", "python", ["run"], recv=r"(?i)^(app|application|flask_app)$", code=r"debug\s*=\s*True", always=True)
rule("py-verify-false", "CONFIG", "high", "python", ["get", "post", "put", "delete", "patch", "request", "Session", "Client",
                                                       "AsyncClient", "urlopen"], code=r"verify\s*=\s*False", always=True)
rule("py-weak-hash", "CONFIG", "low", "python", ["md5", "sha1"], recv=r"^hashlib$", always=True,
     nocode=r"usedforsecurity\s*=\s*False")
rule("py-weak-hash-new", "CONFIG", "low", "python", ["new"], recv=r"^hashlib$", always=True,
     ctx=r"(?i)['\"](md5|md4|md2|sha1?|ripemd160|md5-sha1|sha-1)['\"]", nocode=r"usedforsecurity\s*=\s*False")
rule("py-weak-hash-crypto", "CONFIG", "low", "python", ["new"], recv=r"(?i)^(MD5|MD4|MD2|SHA1|SHA)$|Crypto\.Hash\.(MD5|SHA1?)$", always=True)
rule("py-csrf-exempt", "CONFIG", "low", "python", ["csrf_exempt"], always=True)
rule("py-mktemp", "CONFIG", "low", "python", ["mktemp"], recv=r"^(tempfile|os\.path)$", always=True)
rule("py-chmod", "CONFIG", "low", "python", ["chmod"], recv=r"^os$", code=r"0o?7[0-7]7", always=True)
rule("py-jwt-noverify", "AUTH", "high", "python", ["decode"], recv=r"^jwt$", code=r"verify_signature['\"]?\s*:\s*False|verify\s*=\s*False|algorithms\s*=\s*\[[^\]]*none",
     always=True)
rule("js-jwt-decode", "AUTH", "medium", "js", ["decode"], recv=r"^(jwt|jsonwebtoken|jwtDecode)$", always=True)
rule("js-jwt-none", "AUTH", "high", "js", ["verify", "sign"], recv=r"^(jwt|jsonwebtoken)$", code=r"(?i)algorithms\s*:\s*\[[^\]]*['\"]none",
     always=True)
rule("js-jwt-secret", "AUTH", "medium", "js", ["verify", "sign"], recv=r"(?i)^jwt$|jsonwebtoken|^jws$", code=r",\s*['\"][^'\"]{3,}['\"]",
     always=True)
rule("js-cookie-flags", "CONFIG", "low", "js", ["cookie"], recv=r"(?i)^(res|response|reply|ctx\.cookies?)$",
     nocode=r"httpOnly\s*:\s*true", always=True)
rule("js-xpath", "XPATH", "high", "js", ["evaluate", "select", "select1", "selectNodes", "find"],
     recv=r"(?i)^xpath$|xpath$", concat=True)
rule("js-cors-reflect", "CONFIG", "medium", "js", ["header", "setHeader", "set", "append"], args=[1],
     code=r"(?i)Access-Control-Allow-Origin", require_source=True)
rule("js-cors-any", "CONFIG", "medium", "js", ["cors"], recv="", code=r"origin\s*:\s*(['\"]\*['\"]|true)", always=True)
rule("js-postmessage-star", "CONFIG", "low", "js", ["postMessage"], code=r",\s*['\"]\*['\"]\s*\)", always=True)
rule("js-storage-token", "CONFIG", "low", "js", ["setItem"], recv=r"(?i)localStorage|sessionStorage", code=r"(?i)token|jwt|auth|session",
     always=True)
rule("js-bypass-trust", "XSS", "medium", "js", ["bypassSecurityTrustHtml", "bypassSecurityTrustUrl", "bypassSecurityTrustResourceUrl",
                                                 "bypassSecurityTrustScript", "bypassSecurityTrustStyle"])
rule("js-jsx-href-url", "XSS", "low", "js", ["=href", "=formAction"], recv=r"^jsx$", kind="assign",
     code=r"(?i)\b(website|homepage|home_?page|url|link|profile_?url|redirect\w*|return_?url|next|callback\w*|external\w*)\b")
rule("js-jsx-href", "XSS", "low", "js", ["=href", "=src", "=action", "=formAction"], recv=r"^jsx$", kind="assign", require_source=True)
rule("php-phpinfo", "CONFIG", "low", "php", ["phpinfo"], recv="", always=True)
rule("php-display-errors", "CONFIG", "low", "php", ["ini_set"], recv="", code=r"display_errors['\"]\s*,\s*['\"]?(1|on|true)", always=True)
rule("php-weak-hash", "CONFIG", "low", "php", ["md5", "sha1"], recv="", code=r"(?i)pass|pwd|token|secret", always=True)

# 서비스 간 HTTP 호출로 연결할 때 사용할 룰 id (SSRF sink 와 공유)
HTTP_CLIENT_RULES = {"java-resttemplate", "java-webclient", "java-httpclient", "java-url", "php-curl", "php-curlopt",
                     "php-guzzle", "php-guzzle-request", "py-requests", "py-requests-req", "py-urlopen", "js-axios", "js-fetch", "java-okhttp"}
# 모듈 이름 정규화 (import 별칭 → 규칙의 수신자 이름)
MODULE_CANON = {"fs/promises": "fs", "node:fs": "fs", "node:fs/promises": "fs", "fs-extra": "fse", "graceful-fs": "fs",
                "node:child_process": "child_process", "child_process": "child_process", "node:vm": "vm",
                "node-serialize": "serialize", "serialize-javascript": "serialize", "node-fetch": "fetch",
                "undici": "undici", "axios": "axios", "got": "got", "lodash": "_", "lodash.merge": "_", "node:http": "http",
                "node:https": "https", "xml.etree.ElementTree": "ElementTree", "xml.etree.cElementTree": "ElementTree",
                "lxml.etree": "lxml.etree", "lxml": "lxml"}
# 프론트엔드 레포에서는 서버측 위험이 아닌 카테고리 제외
CLIENT_SIDE_IGNORE = {"SSRF", "SQLI", "NOSQLI", "CMDI", "PATH", "DESER", "LFI", "REFLECT", "XXE", "JNDI", "LDAP", "XPATH"}
SEV_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}

class _PhpJoin:
    """PHP 에서 글을 잇는가: "… $x" · 'a' . $x · sprintf(…) · implode(…). ['id' => $x] 나 f($x, 'a') 처럼 나란히 놓인 것은 잇는 것이 아니다"""

    @staticmethod
    def search(text: str) -> bool:
        if text.lstrip().startswith("<<<"):
            return "$" in text and not text.lstrip().startswith("<<<'")
        if "->expr()->" in text:                             # $qb->expr()->in('a.id', $ids): 식 빌더는 받은 글을 식에 그대로 끼운다
            return True
        i, n, q = 0, len(text), ""
        while i < n:
            ch, nxt = text[i], text[i + 1:i + 2]
            if q:
                if ch == "\\":
                    i += 1
                elif ch == q:
                    q = ""
                elif q == '"' and ch == "$" and (nxt.isalpha() or nxt in ("_", "{")):
                    return True
            elif ch in "\"'":
                q = ch
            elif ch == "." and nxt != "." and text[max(i - 1, 0):i] != "." and not nxt.isdigit():
                if "$" in text or "(" in text:
                    return True
            elif ch in "svij" and any(text.startswith(w, i) for w in ("sprintf(", "vsprintf(", "implode(", "join(")) and not (i and (text[i - 1].isalnum() or text[i - 1] in "_>$:")):
                return True
            i += 1
        return False


_CONCAT = {
    # Kotlin 문자열 템플릿("$x", "${x}")도 결합으로 본다 (Kotlin 은 Java 규칙 공유)
    "java": re.compile(r"\+|String\.format|\.append\(|\.formatted\(|\"[^\"]*\$\{?[A-Za-z_]"),
    "swift": re.compile(r"\+|\\\(|String\(format:|\.appending\("),
    "js": re.compile(r"\+|\$\{|\.concat\(|util\.format"),
    "python": re.compile(r"\+|%|\.format\(|^[fF][\"']|^[rR]?[fF][\"']|\.join\("),
    "php": _PhpJoin,
}

# ==================================================================== sanitizer
NUMERIC = {"SQLI", "NOSQLI", "CMDI", "PATH", "LFI", "SSRF", "XSS", "CODE", "REDIRECT", "SSTI", "REFLECT", "HEADER", "LDAP", "XPATH", "REQ_PATH", "JNDI", "PROTO", "LOG", "FORMAT"}


# ======================================================================== JS 추가 (공개 룰셋 대조: CodeQL / Semgrep / eslint-plugin-security / njsscan)
# 출처: research_rules.md §1.2 — 이름 목록은 CodeQL qll·MaD 모델과 Semgrep 규칙에서 확인. 모두 출처 확인(require_source) 또는 설정 규칙(always)
rule("js-jquery-html", "XSS", "medium", "js", ["html", "append", "prepend", "after", "before", "wrap", "wrapAll", "wrapInner", "appendTo",
                                              "insertAfter", "insertBefore", "prependTo", "replaceWith"],
     recv=r"^(\$|jQuery)\(.*\)$|^\$\w*$|^\$el$|^jq\w*$", args="all", require_source=True, nocode=r"\.(html|append)\(\s*\)")
# DOM 요소·이벤트 대상을 감싸는 $(el) / $(e.currentTarget) / $(this) 는 HTML 문자열 해석이 아니다
rule("js-jquery-ctor", "XSS", "medium", "js", ["$", "jQuery", "parseHTML", "globalEval"], recv=r"^(|\$|jQuery)$", args=[0], require_source=True,
     nocode=r"(?:[$]|jQuery)[(] *(?:this|(?:e|ev|evt|event)[.](?:currentTarget|relatedTarget|target|delegateTarget)|button|btn|el|elem|element|node|base|wrapper|container|form|item|row|modal|dialog|input|link|self|that|[$][A-Za-z0-9_]+) *[)]")
rule("js-contextual-fragment", "XSS", "medium", "js", ["createContextualFragment"], args=[0], require_source=True)
rule("js-sethtml-unsafe", "XSS", "medium", "js", ["setHTMLUnsafe", "parseHTMLUnsafe", "setInnerHTMLUnsafe", "setOuterHTMLUnsafe"],
     args="all", require_source=True)
rule("js-setattribute-url", "XSS", "medium", "js", ["setAttribute"], args=[1],
     code=r"""setAttribute\(\s*['"](href|src|action|formaction|srcdoc|data|xlink:href|on\w+)['"]""", require_source=True)
rule("js-angularjs-sce", "XSS", "medium", "js", ["trustAsHtml", "trustAs", "trustAsJs", "trustAsUrl", "trustAsResourceUrl", "trustAsCss",
                                                "getTrustedHtml"], recv=r"\$sce|sce$", args="all", require_source=True)
rule("js-angularjs-sce-off", "CONFIG", "medium", "js", ["enabled"], recv=r"\$sceProvider", code=r"enabled\(\s*false", always=True)
rule("js-angular-element", "XSS", "medium", "js", ["element"], recv=r"^angular$", args=[0], require_source=True)
rule("js-hbs-safestring", "XSS", "medium", "js", ["SafeString"], recv="new", kind="new", args=[0], require_source=True)
rule("js-serialize-unsafe", "XSS", "medium", "js", ["serialize"], code=r"unsafe\s*:\s*true", args=[0], require_source=True)
rule("js-electron-exec-js", "CODE", "critical", "js", ["executeJavaScript"], recv=r"(?i)webContents|contents|win|window", args=[0],
     require_source=True)
rule("js-electron-open-external", "CMDI", "high", "js", ["openExternal", "openPath"], recv=r"^shell$", args=[0], require_source=True)
rule("js-electron-loadurl", "REDIRECT", "medium", "js", ["loadURL"], recv=r"(?i)win|window|view|contents", args=[0], require_source=True)
rule("js-electron-insecure-prefs", "CONFIG", "medium", "js", ["BrowserWindow", "BrowserView"], recv="new", kind="new",
     ctx=r"nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false|allowRunningInsecureContent\s*:\s*true", always=True)
rule("js-headless-goto", "SSRF", "high", "js", ["goto"], recv=r"(?i)page|tab", args=[0], require_source=True)
rule("js-headless-setcontent", "SSRF", "high", "js", ["setContent"], recv=r"(?i)page|tab", args=[0], require_source=True)
rule("js-headless-eval", "CODE", "high", "js", ["evaluate", "evaluateHandle", "evaluateOnNewDocument", "addInitScript", "addScriptTag"],
     recv=r"(?i)page|frame|tab|context", args="all", require_source=True, nocode=r"\.(evaluate|evaluateHandle)\(\s*(async\s*)?(\(|function)")
rule("js-wkhtml", "SSRF", "high", "js", ["wkhtmltopdf", "wkhtmltoimage"], recv=r"^$", args=[0], require_source=True)
rule("js-vm2-run", "CODE", "critical", "js", ["run", "runFile"], recv=r"(?i)\bvm\b|nodevm|sandbox|new (VM|NodeVM)\(", args=[0],
     require_source=True)
rule("js-vm2-script", "CODE", "critical", "js", ["VMScript", "SourceTextModule"], recv="new", kind="new", args=[0], require_source=True)
rule("js-safe-eval", "CODE", "critical", "js", ["safeEval", "staticEval", "notevil"], recv=r"^(|safeEval|staticEval|notevil)$", args=[0],
     require_source=True)
rule("js-worker-url", "CODE", "high", "js", ["Worker", "SharedWorker"], recv="new", kind="new", args=[0], require_source=True)
rule("js-importscripts", "CODE", "high", "js", ["importScripts", "_compile"], args="all", require_source=True)
rule("js-spawn-libs", "CMDI", "critical", "js", ["spawn", "sync", "exec", "execAsync", "foregroundChild", "remoteExec", "opener"],
     recv=r"(?i)^(crossSpawn|cross_?spawn|spawn|pty|nodePty|execAsync|asyncExecute|foreground|remoteExec|opener)$", args=[0],
     require_source=True)
rule("js-deno-bun-spawn", "CMDI", "critical", "js", ["run", "Command", "spawn", "spawnSync"], recv=r"^(Deno|Bun)$", args="all",
     require_source=True)
rule("js-git-arg-injection", "CMDI", "high", "js", ["spawn", "spawnSync", "execFile", "execFileSync", "execa"],
     code=r"""['"]git['"]\s*,\s*\[\s*['"](clone|fetch|pull|ls-remote|submodule)['"]""", args=[1], require_source=True)
rule("js-fs3", "PATH", "medium", "js", ["chmod", "chmodSync", "chown", "chownSync", "lchmod", "lchown", "lstat", "lstatSync", "statSync",
                                       "mkdir", "mkdirSync", "mkdtemp", "mkdtempSync", "readlink", "readlinkSync", "truncate",
                                       "truncateSync", "utimes", "utimesSync", "watch", "watchFile", "accessSync", "opendir", "opendirSync",
                                       "linkSync", "symlinkSync"],
     recv=r"(?i)^(fs|fsp|fse|fsExtra|promises|fs\.promises)$", args=[0], require_source=True)
rule("js-fs-extra", "PATH", "high", "js", ["copy", "copySync", "move", "moveSync", "outputJson", "outputJsonSync", "writeJson",
                                          "writeJsonSync", "readJsonSync", "ensureFile", "ensureFileSync", "ensureDir", "ensureDirSync",
                                          "emptyDir", "emptyDirSync", "removeSync", "outputFileSync"],
     recv=r"(?i)^(fse|fsExtra|fs)$", args=[0, 1], require_source=True)
rule("js-fs-libs", "PATH", "high", "js", ["rimraf", "mkdirp", "makeDir", "del", "deleteSync"], recv=r"(?i)^(|rimraf|mkdirp|makeDir|del)$",
     args=[0], require_source=True)
rule("js-send-module", "PATH", "high", "js", ["send"], recv=r"^(|send|koaSend)$", args=[1], require_source=True)
rule("js-zip-extract", "PATH", "medium", "js", ["extractAllTo", "extractEntryTo", "extractAllToAsync"], args=[0, 1], require_source=True)
rule("js-location-header", "REDIRECT", "medium", "js", ["location"], recv=r"(?i)^(res|response|reply|ctx)$", args=[0], require_source=True)
rule("js-location-sethdr", "REDIRECT", "medium", "js", ["setHeader", "set", "header", "append", "writeHead"],
     recv=r"(?i)^(res|response|reply|ctx)$", args="all", code=r"(?i)['\"]location['\"]|\blocation:", require_source=True)
rule("js-net-connect", "SSRF", "high", "js", ["connect", "createConnection"], recv=r"^(net|tls)$", args=[0, 1], require_source=True)
rule("js-ws-client", "SSRF", "high", "js", ["WebSocket", "HttpLink", "WebSocketLink"], recv="new", kind="new", args=[0], require_source=True)
rule("js-jsdom-fromurl", "SSRF", "high", "js", ["fromURL"], recv=r"JSDOM", args=[0], require_source=True)
rule("js-axios-create", "SSRF", "high", "js", ["create"], recv=r"(?i)^axios$", args=[0], code=r"baseURL", require_source=True)
rule("js-sql-lit", "SQLI", "high", "js", ["raw", "lit", "unsafe"], recv=r"^sql$", args=[0], require_source=True)
rule("js-mongo-js-op", "NOSQLI", "high", "js", ["aggregate", "mapReduce", "find", "findOne"], code=r"\$function|\$accumulator|\$where",
     args="all", require_source=True)
rule("js-v8-deser", "DESER", "high", "js", ["deserialize"], recv=r"^(v8|BSON|bson)$", args=[0], require_source=True)
rule("js-xml2json", "XXE", "medium", "js", ["toJson"], recv=r"(?i)xml2json", args=[0], require_source=True)
rule("js-fxp-entities", "XXE", "medium", "js", ["XMLParser"], recv="new", kind="new", ctx=r"processEntities\s*:\s*true", always=True)
rule("js-xml-bomb", "DOS", "low", "js", ["parseXml", "parseXmlString"], recv=r"(?i)libxml", ctx=r"huge\s*:\s*true", args=[0],
     require_source=True)
rule("js-str-match-regex", "DOS", "medium", "js", ["match", "search", "matchAll"], args=[0], require_source=True,
     nocode=r"\(\s*/|escape\w*Reg")
rule("js-dos-timer", "DOS", "low", "js", ["setTimeout", "setInterval"], recv=r"^(|window|global)$", args=[1], require_source=True)
rule("js-pseudo-random", "CONFIG", "low", "js", ["pseudoRandomBytes"], recv=r"(?i)crypto|^$", always=True)
rule("js-grpc-insecure", "CONFIG", "medium", "js", ["createInsecure"], recv=r"(?i)credentials", always=True)
rule("js-weak-rsa", "CONFIG", "medium", "js", ["generateKeyPair", "generateKeyPairSync"], ctx=r"modulusLength\s*:\s*(512|768|1024)\b",
     always=True)
rule("js-weak-tls", "CONFIG", "medium", "js", ["createServer", "connect", "Agent", "createSecureContext"],
     ctx=r"(secureProtocol|minVersion)\s*:\s*['\"](SSLv\d|TLSv1(_1)?(_method)?|TLSv1\.1?)['\"]", always=True)
rule("js-jwt-simple-noverify", "AUTH", "high", "js", ["decode"], recv=r"(?i)jwt|jwtSimple", code=r",\s*(true|['\"]true['\"])\s*\)", always=True)



# ======================================================================== 공개 룰셋 대조 추가 (Python / Java) — research_rules.md §2.2 §3.2
rule("py-os-exec2", "CMDI", "critical", "python", ["execle","execlp","execlpe","execve","execvpe","spawnle","spawnlp","spawnlpe","spawnv","spawnve","spawnvp","spawnvpe","posix_spawn","posix_spawnp","startfile","popen4"], recv=r"^os$", args="all")
rule("py-legacy-shell", "CMDI", "critical", "python", ["getoutput", "getstatusoutput", "spawn", "popen"], recv=r"^(commands|pty|platform|popen2)$")
rule("py-paramiko-exec", "CMDI", "critical", "python", ["exec_command"], recv=r"(?i)ssh|client|conn|paramiko", args=[0])
rule("py-fabric-invoke", "CMDI", "critical", "python", ["run", "sudo", "local"], recv=r"(?i)^(c|ctx|conn|connection|context|fabric\.api|invoke|fab|api)$", args=[0])
rule("py-pexpect", "CMDI", "critical", "python", ["spawn", "run", "spawnu", "Command"], recv=r"^(pexpect|sh)$", args=[0])
rule("py-asyncssh", "CMDI", "critical", "python", ["run", "create_process"], recv=r"(?i)conn|ssh", args=[0], require_source=True)
rule("py-airflow-bash", "CMDI", "high", "python", ["BashOperator"], args=[], kw=["bash_command"], concat=True)
rule("py-subinterp", "CODE", "critical", "python", ["run_string", "run_in_subinterp", "runsource", "runcode", "run_path", "run_module"], recv=r"^(_xxsubinterpreters|_testcapi|interpreters|code|interp|console|runpy)$|Interpreter", args=[0, 1])
rule("py-pandas-eval", "CODE", "high", "python", ["query", "eval"], recv=r"(?i)^(df|pd|pandas|\w*_?df|frame|data)$", args=[0])
rule("py-numexpr", "CODE", "high", "python", ["evaluate"], recv=r"^(numexpr|ne)$", args=[0])
# 수식을 읽는 기능이지만 안에서 eval 을 쓴다: sympify("__import__('os').system('id')")
rule("py-sympy-eval", "CODE", "high", "python", ["parse_expr"], recv=r"^(sympy|sp|sym|sympy_parser|parser|)$", if_file=r"\bsympy\b", args=[0])
rule("py-sympify", "CODE", "high", "python", ["sympify"], recv=r"^(sympy|sp|sym|)$", if_file=r"\bsympy\b", args=[0], require_source=True)          # 계산 라이브러리 안에서 늘 쓰는 것이라 밖에서 온 값일 때만
# SQL 이 아닌 조회 언어에 값을 끼워 넣는다: executeDql(`fetch logs | filter id == "${id}"`)
for _fam in ("js", "python", "java", "go", "csharp", "php", "ruby"):
    rule(f"{_fam}-querylang", "NOSQLI", "high", _fam, name_re=r"(Dql|DQL|Kql|KQL|Cypher|Sparql|SPARQL|Gremlin|Promql|PromQL|Logql|LogQL|Soql|SOQL|Aql|AQL|N1ql|N1QL|Jql|JQL)([A-Z]|$)|(^|_)(dql|kql|cypher|sparql|gremlin|promql|logql|soql|aql|n1ql|jql)(_|$)",
         concat=True, args="all", require_source=True)
rule("py-ruamel-unsafe", "DESER", "high", "python", ["load", "load_all"], recv=r"(?i)yaml|ruamel", ctx=r"typ\s*=\s*['\"]unsafe['\"]|UnsafeLoader|Loader\s*=\s*(yaml\.)?(Loader|UnsafeLoader)\b", always=True)
rule("py-keras-unsafe", "DESER", "high", "python", ["load_model"], ctx=r"safe_mode\s*=\s*False", always=True)
rule("py-xmltodict", "XXE", "high", "python", ["parse"], recv=r"^xmltodict$", code=r"disable_entities\s*=\s*False")
rule("py-lxml-xslt", "CODE", "high", "python", ["XSLT"], recv=r"(?i)etree|lxml", args=[0], require_source=True)
rule("py-libxml2", "XXE", "high", "python", ["parseFile", "parseDoc", "readMemory", "readFile"], recv=r"^libxml2$", code=r"XML_PARSE_NOENT|XML_PARSE_DTDLOAD")
rule("py-xml-nodefused", "DOS", "low", "python", ["parse", "parseString", "fromstring", "iterparse", "XMLParser", "make_parser"], recv=r"(?i)^(ElementTree|ET|etree|minidom|pulldom|sax|expatbuilder|cElementTree)$", unless_file=r"defusedxml", require_source=True)
rule("py-urllib3", "SSRF", "high", "python", ["request", "urlopen", "request_encode_url"], recv=r"(?i)pool|manager|^http$|urllib3", args=[1])
rule("py-httpclient", "SSRF", "high", "python", ["HTTPConnection", "HTTPSConnection", "Http", "ServerProxy", "FTP", "FTP_TLS", "SMTP", "SMTP_SSL", "Telnet", "create_connection"], recv=r"^(http\.client|httplib|httplib2|xmlrpc\.client|xmlrpclib|ftplib|smtplib|telnetlib|socket|)$", args=[0], require_source=True)
rule("py-pycurl", "SSRF", "high", "python", ["setopt"], recv=r"(?i)curl|^c$", code=r"\bURL\b", args=[1])
rule("py-aiohttp-request", "SSRF", "high", "python", ["request"], recv=r"^aiohttp$", args=[1])
rule("py-sqla-ddl", "SQLI", "high", "python", ["DDL"], recv=r"^(sa|sqlalchemy|schema|)$", args=[0], concat=True)
rule("py-django-template-expr", "SQLI", "medium", "python", ["Func", "Expression"], ctx=r"template\s*=", concat=True, require_source=True)
rule("py-python-ldap", "LDAP", "high", "python", ["search", "search_s", "search_st", "search_ext", "search_ext_s"], recv=r"(?i)ldap|^l$|^con$|conn", args=[0, 2], concat=True)
rule("py-os-path2", "PATH", "high", "python", ["open", "chmod", "chown", "lchown", "link", "symlink", "truncate", "utime", "mkfifo", "replace", "rename", "renames"], recv=r"^os$", args=[0, 1], require_source=True)
rule("py-shutil2", "PATH", "high", "python", ["copy", "copyfile", "move", "copytree", "copy2", "make_archive", "unpack_archive", "chown"], recv=r"^shutil$", args=[0, 1], require_source=True)          # 옮겨 적을 자리(둘째)가 더 위험하다
rule("py-fileio", "PATH", "high", "python", ["FileIO"], recv=r"^(io|)$", args=[0])
rule("py-django-static-serve", "PATH", "high", "python", ["serve"], recv=r"(?i)static|views", args=[1])
rule("py-django-resp-family", "XSS", "medium", "python", ["HttpResponseBadRequest", "HttpResponseNotFound", "HttpResponseForbidden", "HttpResponseServerError", "HttpResponseNotAllowed", "HttpResponseGone"], args=[0], require_source=True)
rule("py-django-resp-write", "XSS", "medium", "python", ["write"], recv=r"(?i)^(resp|response|r)$", args=[0], require_source=True)
rule("py-format-html-fstr", "XSS", "medium", "python", ["format_html"], args=[0], concat=True)
rule("py-send-mail-html", "XSS", "low", "python", ["send_mail", "send_mass_mail", "EmailMultiAlternatives"], args=[], kw=["html_message"])
rule("py-location-header", "REDIRECT", "medium", "python", ["=[]"], recv=r"(?i)headers$", kind="assign", code=r"(?i)\[\s*['\"]location['\"]\s*\]", args="all", require_source=True)
rule("py-tornado-redirect", "REDIRECT", "medium", "python", ["redirect"], recv=r"^self$", args=[0])
rule("py-set-header", "HEADER", "low", "python", ["set_header", "add_header"], recv=r"^(self|response|resp)$", args=[1], require_source=True)
rule("py-unverified-ssl", "CONFIG", "high", "python", ["_create_unverified_context", "_create_stdlib_context"], recv=r"^ssl$", always=True)
rule("py-weak-ssl-version", "CONFIG", "medium", "python", ["wrap_socket", "SSLContext"], ctx=r"PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)\b", always=True)
rule("py-paramiko-autoadd", "CONFIG", "medium", "python", ["set_missing_host_key_policy"], ctx=r"AutoAddPolicy|WarningPolicy", always=True)
rule("py-weak-cipher", "CONFIG", "medium", "python", ["new", "ARC4", "Blowfish", "CAST5", "IDEA", "SEED", "TripleDES", "ECB"], recv=r"(?i)^(DES|DES3|ARC2|ARC4|Blowfish|XOR|CAST|algorithms|modes|Crypto\.Cipher\.\w+|Cryptodome\.Cipher\.\w+)$", always=True)
rule("py-weak-key-size", "CONFIG", "medium", "python", ["generate_private_key", "generate", "generate_parameters"], ctx=r"key_size\s*=\s*(512|768|1024)\b|\bgenerate\(\s*(512|768|1024)\b|SECP192R1|SECT163", always=True)
# Jupyter 서버를 빈 토큰/비밀번호 또는 XSRF 검사 끔으로 띄움 — 커널 API(/api/kernels)가 무인증 원격 코드 실행 통로가 된다
rule("py-jupyter-auth-disabled", "AUTH", "high", "python",
     ["append", "extend", "insert", "Popen", "run", "call", "check_call", "check_output", "system", "launch_instance",
      "launch_new_instance", "main", "initialize"],
     code=r"(ServerApp|NotebookApp|IdentityProvider)\.(token|password)=(''|\"\")|disable_check_xsrf=True", always=True)
rule("py-cors-wildcard", "CONFIG", "medium", "python", ["add_middleware", "CORS", "CORSMiddleware"], ctx=r"allow_origins\s*=\s*\[\s*['\"]\*['\"]|origins\s*=\s*['\"]\*['\"]|allow_origin_regex\s*=\s*[rf]?['\"]\^?\.[*+]", always=True)
rule("java-mongo-parse", "NOSQLI", "high", "java", ["parse"], recv=r"^(BasicDBObject|Document|BsonDocument|JSON|BasicDBObjectBuilder)$", args=[0], require_source=True)
rule("java-mongo-where", "NOSQLI", "high", "java", ["where"], recv=r"^Filters$", args=[0])
rule("java-mongo-where-obj", "NOSQLI", "high", "java", ["BasicDBObject", "Document", "BsonString"], recv="new", kind="new", code=r"\$where", args=[1])
rule("java-spring-basicquery", "NOSQLI", "high", "java", ["BasicQuery", "BasicUpdate", "TextQuery"], recv="new", kind="new", args=[0], concat=True)
# 사용자 JSON 전체를 쿼리 문서로 (new BasicQuery(filterJson)) — 연산자($ne/$where/$regex) 주입
rule("java-spring-basicquery-src", "NOSQLI", "high", "java", ["BasicQuery", "BasicUpdate"], recv="new", kind="new", args=[0],
     require_source=True)
rule("java-spring-sqlobj", "SQLI", "critical", "java", ["SqlQuery","SqlUpdate","MappingSqlQuery","MappingSqlQueryWithParameters","BatchSqlUpdate","UpdatableSqlQuery","SqlFunction","SqlCall","PreparedStatementCreatorFactory"], recv="new", kind="new", args=[0, 1], concat=True)
rule("java-spring-setsql", "SQLI", "critical", "java", ["setSql"], args=[0], concat=True)
rule("java-vertx-sql", "SQLI", "critical", "java", ["query", "preparedQuery", "prepare"], recv=r"(?i)client|pool|conn|connection|sql", args=[0], concat=True)
rule("java-jdo", "SQLI", "critical", "java", ["newQuery", "setFilter", "setGrouping", "setOrdering"], recv=r"(?i)pm|persistenceManager|query|^q$", args="all", concat=True)
rule("java-mybatis-sqlrunner", "SQLI", "critical", "java", ["selectOne", "selectAll", "insert", "update", "delete", "run"], recv=r"(?i)sqlRunner|runner", args=[0], concat=True)
rule("java-turbine", "SQLI", "critical", "java", ["executeQuery"], recv=r"Peer$", args=[0])
rule("android-sql2", "SQLI", "critical", "java", ["queryWithFactory","rawQueryWithFactory","execPerConnectionSQL","updateWithOnConflict","longForQuery","stringForQuery","queryNumEntries","blobFileDescriptorForQuery","createDbFromSqlStatements","appendWhere","appendWhereEscapeString"], args="all", concat=True)
rule("java-aws-sdb", "SQLI", "high", "java", ["SelectRequest", "withSelectExpression"], args=[0], concat=True)
rule("java-cypher", "NOSQLI", "high", "java", ["run", "query", "execute", "writeTransaction"], recv=r"(?i)session|tx|transaction|neo4j|driver", if_file=r"org\.neo4j", args=[0], concat=True)
rule("java-n1ql", "NOSQLI", "high", "java", ["simple", "query"], recv=r"(?i)N1qlQuery|cluster|bucket", args=[0], concat=True)
rule("java-commons-exec-args", "CMDI", "critical", "java", ["addArguments", "addArgument"], recv=r"(?i)cmd|commandLine|cl", args=[0])
rule("java-ant-exec", "CMDI", "critical", "java", ["runCommand"], recv=r"^Execute$", args="all")
rule("java-env-injection", "CMDI", "high", "java", ["exec"], recv=r"(?i)runtime|getRuntime\(\)", args=[1], require_source=True)
rule("java-pb-env", "CMDI", "high", "java", ["put", "putAll"], recv=r"environment\(\)$", args=[0, 1], require_source=True)
rule("java-load-library", "CODE", "critical", "java", ["load", "loadLibrary"], recv=r"(?i)^(System|Runtime|runtime|getRuntime\(\))$", args=[0])
rule("java-ssh-exec", "CMDI", "critical", "java", ["setCommand", "executeRemoteCommand", "exec"], recv=r"(?i)channel|session|ssh|exec", args=[0], require_source=True)
rule("java-groovy-parse-class", "CODE", "critical", "java", ["parseClass"], recv=r"(?i)loader|groovy", args=[0])
rule("java-rhino", "CODE", "critical", "java", ["evaluateString", "compileString", "compileFunction", "evaluateReader"], recv=r"(?i)^(cx|ctx|context|rhino|Context)$", args=[1])
rule("java-janino", "CODE", "critical", "java", ["cook", "createFastEvaluator", "createFastClassBodyEvaluator"], recv=r"(?i)evaluator|compiler|ee$|se$", args=[0])
rule("java-bsh-jython", "CODE", "critical", "java", ["eval", "exec", "execfile", "source", "runsource"], recv=r"(?i)interp|interpreter|bsh|python|jshell|shell", args=[0])
rule("java-lookup-defineclass", "CODE", "critical", "java", ["defineClass", "defineHiddenClass"], recv=r"(?i)lookup", args=[0], require_source=True)
rule("java-jexl2", "CODE", "critical", "java", ["getProperty", "setProperty", "createTemplate", "prepare"], recv=r"(?i)jexl|jxlt|engine", args=[1, 0])
rule("java-mvel-runtime", "CODE", "critical", "java", ["execute", "eval"], recv=r"^(MVELRuntime|TemplateRuntime)$", args=[0, 1])
rule("java-struts-ognl", "CODE", "critical", "java", ["findValue","findString","tryFindValue","setParameter","getValueUsingOgnl","translateVariables","translateVariablesCollection","callMethod","setProperties","getText","findText","isTrue"], recv=r"(?i)ognl|valueStack|stack|TextParseUtil|StrutsUtil|LocalizedTextUtil|textProvider", args=[0])
rule("java-deser-libs", "DESER", "critical", "java", ["jsonToJava","readObject","deserialize","toJava","fromJSON","loadType","loadStream","loadStreamOfType","read","readObjectOrNull"], recv=r"(?i)JsonReader|JSONDeserializer|JSONSerializer|YamlReader|YamlConfig|^Yaml$|kryo|(?<![dD][eE])serializer", args=[0], require_source=True)
rule("java-castor", "DESER", "high", "java", ["unmarshal"], recv=r"(?i)castor|Unmarshaller", if_file=r"org\.exolab\.castor", args=[0])
rule("java-xxe-dom4j-text", "XXE", "high", "java", ["parseText"], recv=r"^DocumentHelper$", args=[0], require_source=True)
rule("java-xxe-schema", "XXE", "medium", "java", ["newSchema", "validate"], recv=r"(?i)schemaFactory|factory|sf$|validator", unless_file=r"ACCESS_EXTERNAL_DTD|ACCESS_EXTERNAL_SCHEMA|FEATURE_SECURE_PROCESSING")
rule("java-xxe-digester", "XXE", "high", "java", ["parse"], recv=r"(?i)digester", unless_file=r"disallow-doctype-decl|external-general-entities")
rule("java-xxe-xmlbeans", "XXE", "medium", "java", ["parse"], recv=r"XmlObject\.Factory|Factory$", require_source=True)
rule("java-xxe-enabled", "XXE", "high", "java", ["setProperty", "setFeature", "setExpandEntityReferences"], code=r"(?i)(isSupportingExternalEntities|IS_SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD|external-general-entities|external-parameter-entities|load-external-dtd)[^,]*,\s*(true|Boolean\.TRUE)|setExpandEntityReferences\(\s*true", always=True)
rule("java-xslt", "CODE", "high", "java", ["newTransformer", "newTemplates", "compile"], recv=r"(?i)transformerFactory|factory|tf$|xsltCompiler|compiler", args=[0], require_source=True)
rule("java-saxon-xslt", "CODE", "high", "java", ["applyTemplates", "callTemplate", "callFunction", "transform"], recv=r"(?i)xslt|transformer", args=[0], require_source=True)
rule("java-xpath2", "XPATH", "high", "java", ["createXPath","selectObject","valueOf","numberValueOf","createPattern","createXPathFilter","eval","selectNodeList","selectNodeIterator","evaluateExpression"], recv=r"(?i)xpath|document|doc$|node|element|XPathAPI|DocumentHelper|\)$", args=[0], concat=True)
rule("java-spring-ldap", "LDAP", "high", "java", ["authenticate", "find", "findOne", "searchForContext", "searchForObject", "filter"], recv=r"(?i)ldap|template|query\(\)|builder", args=[0, 1], require_source=True,
     unless_recv=r"(?i)mongo|jdbc|rest|redis|kafka|elastic|jms|rabbit|transaction|r2dbc|cassandra|couchbase|neo4j")   # MongoTemplate.find 는 NoSQL
rule("java-unboundid-searchreq", "LDAP", "high", "java", ["SearchRequest"], recv="new", kind="new", args=[2], concat=True)
rule("java-jndi2", "JNDI", "critical", "java", ["doLookup", "lookupLink", "list", "listBindings", "rename", "lookupContext", "findByDn"], recv=r"(?i)context|ctx|jndi|InitialContext|initial|ldap", args=[0], require_source=True)
rule("java-rmi-naming", "JNDI", "critical", "java", ["lookup"], recv=r"^(Naming|java\.rmi\.Naming|registry|Registry)$", args=[0])
rule("java-rowset-jndi", "JNDI", "critical", "java", ["setDataSourceName"], args=[0])
rule("java-httpclient2", "SSRF", "high", "java", ["HttpHead","HttpOptions","HttpPatch","HttpTrace","HttpUriRequestBase","BasicHttpRequest","BasicClassicHttpRequest","SimpleHttpRequest","BasicHttpEntityEnclosingRequest","RequestEntity","Socket"], recv="new", kind="new", args=[0, 1], require_source=True)
rule("java-hc-fluent", "SSRF", "high", "java", ["Get","Post","Put","Delete","Head","Options","Patch","Trace","get","post","put","delete","head","options","patch"], recv=r"^(Request|SimpleRequestBuilder|ClassicRequestBuilder|BasicRequestBuilder|AsyncRequestBuilder|BasicHttpRequests)$", args=[0])
rule("java-baseurl", "SSRF", "high", "java", ["baseUrl", "target", "setURI", "setUri", "setHttpHost", "newWebSocket"], recv=r"(?i)builder|retrofit|webclient|client|request", args=[0], require_source=True)
rule("java-jdbc-url", "SSRF", "high", "java", ["getConnection", "setJdbcUrl", "setUrl", "DriverManagerDataSource"], recv=r"(?i)DriverManager|config|dataSource|ds$|^new$", args=[0], require_source=True)
rule("java-imageio-url", "SSRF", "medium", "java", ["read"], recv=r"^ImageIO$", args=[0], require_source=True)
rule("java-commons-io", "PATH", "high", "java", ["readFileToString","readFileToByteArray","readLines","lineIterator","writeStringToFile","write","writeLines","writeByteArrayToFile","copyFile","copyDirectory","copyFileToDirectory","moveFile","moveDirectory","moveToDirectory","delete","deleteDirectory","forceDelete","forceMkdir","openInputStream","openOutputStream","copyInputStreamToFile","copyToFile","touch","cleanDirectory","listFiles","iterateFiles","deleteQuietly"], recv=r"^(FileUtils|org\.apache\.commons\.io\.FileUtils)$", args=[0, 1])
rule("java-copy-url-to-file", "SSRF", "high", "java", ["copyURLToFile", "toString", "toByteArray"], recv=r"^(FileUtils|IOUtils)$", args=[0], code=r"URL|url|uri", require_source=True)
rule("java-guava-files", "PATH", "high", "java", ["toString","asCharSource","asByteSource","asByteSink","asCharSink","newWriter","newReader","readLines","toByteArray","write","copy","move","touch"], recv=r"^(com\.google\.common\.io\.)?Files$", args="all", if_file=r"com\.google\.common\.io")
rule("java-file-ctors2", "PATH", "high", "java", ["ClassPathResource","StreamSource","StreamResult","ZipFile","JarFile","FileDataSource","FileHandler","FileImageOutputStream","FileImageInputStream","ANTLRFileStream"], recv="new", kind="new", args=[0], require_source=True)
rule("java-zip4j-extract", "PATH", "medium", "java", ["extractAll", "extractFile"], recv=r"(?i)zip", args="all", require_source=True)
rule("java-redirect2", "REDIRECT", "medium", "java", ["redirect", "seeOther", "permanentRedirect", "temporaryRedirect", "redirectTo", "sendRedirect2"], recv=r"^(HttpResponse|Response|HttpResponses|rsp|response)$", args=[0])
rule("java-jaxrs-ok-html", "XSS", "medium", "java", ["ok", "entity"], recv=r"^Response$|Response\.(ok|status)\(.*\)$", ctx=r"TEXT_HTML|text/html", args=[0], require_source=True)
rule("java-stapler-html", "XSS", "medium", "java", ["html", "literalHtml"], recv=r"^HttpResponses$", args=[0])
rule("java-smtp-header", "HEADER", "low", "java", ["setSubject", "addHeader", "setHeader", "setDescription", "setDisposition", "setFrom", "addRecipients"], recv=r"(?i)message|msg|mime", args="all", require_source=True)
rule("java-format-string", "CONFIG", "low", "java", ["format", "printf", "formatted"], recv=r"^(String|Formatter|formatter|out|System\.out|ps|printStream)$", args=[0], require_source=True)
rule("java-hpp", "REQ_PATH", "low", "java", ["GetMethod", "setQueryString"], kind=None, args=[0], concat=True, require_source=True)
rule("java-bean-populate", "MASS_ASSIGN", "medium", "java", ["populate", "copyProperties"], recv=r"(?i)BeanUtils|BeanUtilsBean|PropertyUtils", args=[1], require_source=True)
rule("java-seam-log-el", "CODE", "high", "java", ["debug","error","fatal","info","trace","warn"], recv=r"^log$", if_file=r"org\.jboss\.seam\.log", args=[0], concat=True)
rule("java-log-injection", "LOG", "low", "java", ["info","debug","warn","error","trace","fatal","log","warning","severe","fine","finer","finest","infof","debugf","warnf","errorf"], recv=r"(?i)log", args="all", require_source=True)
rule("java-guava-onpattern", "DOS", "medium", "java", ["onPattern"], recv=r"^Splitter$", args=[0], require_source=True)
rule("android-parse-uri", "REDIRECT", "medium", "java", ["parseUri", "getIntent", "getIntentOld"], recv=r"^Intent$", args=[0], require_source=True)
rule("android-fragment-injection", "REFLECT", "medium", "java", ["instantiate", "add", "replace", "attach"], recv=r"(?i)Fragment|transaction|ft$|beginTransaction\(\)", args="all", require_source=True)
rule("android-webview-debug", "CONFIG", "medium", "java", ["setWebContentsDebuggingEnabled"], code=r"\(\s*true\s*\)", always=True)
rule("android-mixed-content", "CONFIG", "medium", "java", ["setMixedContentMode"], code=r"MIXED_CONTENT_ALWAYS_ALLOW", always=True)
rule("android-pendingintent-mutable", "CONFIG", "medium", "java", ["getActivity", "getActivities", "getBroadcast", "getService", "getForegroundService"], recv=r"(^|\.)PendingIntent$", nocode=r"FLAG_IMMUTABLE|\b(67108864|201326592|335544320|1140850688|603979776)\b", always=True)
# ---- 디컴파일된 앱(apk → jadx): 플랫폼 상수가 숫자로 나온다 (MODE_WORLD_READABLE=1, WRITEABLE=2, MIXED_CONTENT_ALWAYS_ALLOW=0,
#      CONTEXT_INCLUDE_CODE|CONTEXT_IGNORE_SECURITY=3). 이름으로 쓴 소스에는 위의 규칙이, 숫자에는 아래 규칙이 맞는다.
rule("android-world-mode-num", "CONFIG", "medium", "java", ["openFileOutput", "getSharedPreferences", "openOrCreateDatabase"],
     code=r"(getSharedPreferences|openFileOutput|openOrCreateDatabase)\([^,()]{1,60}(\([^,()]{0,60}\))?, ?[123] ?[,)]", always=True)
rule("android-mixed-content-num", "CONFIG", "medium", "java", ["setMixedContentMode"], code=r"\(\s*0\s*\)", always=True)
rule("android-pkg-context-code", "CODE", "high", "java", ["createPackageContext"], code=r",\s*[13]\s*\)|CONTEXT_INCLUDE_CODE", always=True, local_proof=True,
     detail="다른 앱 패키지의 코드를 불러와 실행 (createPackageContext + INCLUDE_CODE) — 패키지 이름·서명 확인이 없으면 같은 이름 규칙을 만족하는 아무 앱의 코드가 이 앱 권한으로 돈다")
rule("android-dex-load", "CODE", "medium", "java", ["DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader", "DexFile", "loadDex"],
     kind=None, always=True, local_proof=True,
     detail="실행 중에 dex/apk 를 불러와 실행 — 불러오는 경로가 다른 앱이 쓸 수 있는 곳(외부 저장소·공개 프로바이더가 쓰는 폴더)인지 확인")
# ---- 다른 앱이 준 URI·Intent 를 그대로 쓰는 곳 (값이 외부에서 온 것이 확인될 때만)
rule("android-open-uri", "PATH", "high", "java", ["openInputStream", "openOutputStream", "openFileDescriptor", "openAssetFileDescriptor",
                                                  "openTypedAssetFileDescriptor"],
     recv=r"(?i)resolver", args=[0], require_source=True)
rule("android-setresult-intent", "REDIRECT", "medium", "java", ["setResult"], args=[1], require_source=True)
rule("android-prefs-tainted", "CONFIG", "medium", "java", ["putString"], recv=r"(?i)edit|pref|shared", args=[1], require_source=True)
rule("android-log-secret2", "CONFIG", "low", "java", ["d", "i", "v", "w", "e"], recv=r"(^|\.)Log$",
     code=r"(?i)credential|creds|logindata|userdata|session|cookie|jwt|api_?key|\botp\b", always=True)
rule("java-rsa-nopadding", "CONFIG", "medium", "java", ["getInstance"], recv=r"(^|\.)Cipher$", ctx=r"(?i)rsa/[^\"']{1,23}/nopadding|[\"']RSA[\"']", always=True)
rule("java-static-iv", "CONFIG", "medium", "java", ["IvParameterSpec", "GCMParameterSpec"], recv="new", kind="new", ctx=r"new\s+byte\[\]\s*\{|\"[^\"]*\"\.getBytes\(", always=True)
rule("java-weak-tls", "CONFIG", "medium", "java", ["getInstance"], recv=r"(^|\.)SSLContext$", code=r"[\"'](SSL|SSLv2|SSLv3|TLS|TLSv1|TLSv1\.1)[\"']", always=True)
rule("java-default-httpclient", "CONFIG", "low", "java", ["DefaultHttpClient"], recv="new", kind="new", always=True)
rule("java-weak-keysize", "CONFIG", "medium", "java", ["initialize"], recv=r"(?i)keyPairGen|kpg|generator|keyGen", code=r"\(\s*(512|768|1024)\s*[,)]|secp112r1|secp128r1|secp160r1|secp224r1|prime192v1", always=True)
rule("java-hardcoded-key", "CONFIG", "medium", "java", ["SecretKeySpec", "PBEKeySpec", "DESKeySpec", "DESedeKeySpec"], recv="new", kind="new", ctx=r"\(\s*\"[^\"]+\"\.getBytes|\(\s*new\s+byte\[\]\s*\{|\"[^\"]+\"\.toCharArray\(\)", always=True)

def sanitizer(id, fam, names, cats, recv=None, text=None):
    more = ["GOTO"] * ("REDIRECT" in cats) + ["NOQL"] * ({"SQLI", "NOSQLI"} <= set(cats))          # GOTO: 이동할 주소의 앞부분만 보는 REDIRECT · NOQL: 조건을 객체가 아니라 글로 적는 NOSQLI (trace._READ_AS)
    SANITIZERS.append({"id": id, "fam": fam, "names": set(names), "cats": {*cats, *more}, "recv": recv, "text": text})


# JS sanitizer 추가 (CodeQL UriEncodingSanitizer / JsonStringifySanitizer / SerializeJavascriptSanitizer / RegExpSanitizationCall / mongo-sanitize)
sanitizer("js-uri-encode", "js", ["encodeURIComponent"], {"SSRF", "REQ_PATH", "XSS", "HEADER", "REDIRECT"}, recv=r"^(|window|querystring|qs)$")
sanitizer("js-json-stringify-code", "js", ["stringify"], {"CODE"}, recv=r"^JSON$")
sanitizer("js-serialize-js", "js", ["serializeJavascript"], {"XSS", "CODE"}, recv=r"^(|serialize)$")
sanitizer("js-regex-escape", "js", ["escapeRegExp", "escapeStringRegexp", "escapeRegex", "quotemeta"], {"DOS"},
          recv=r"(?i)^(|_|lodash|escapeStringRegexp|RegExp)$")
# 서버가 경로 이름으로 만든 같은 사이트 URL: redirect(url_for("home")) · redirect(reverse("detail", args=[pk]))
sanitizer("py-url-for", "python", ["url_for", "reverse", "reverse_lazy", "resolve_url"], {"REDIRECT"}, recv=r"^(|flask|urls|shortcuts)$")
sanitizer("js-regex-escape-named", "js", ["regExpQuote", "escapeRegExp", "escapeRegex", "escapeStringRegexp", "quoteRegExp", "regexEscape",
                                           "escapeForRegex", "escapeRegExpString"], {"DOS"})
sanitizer("js-mongo-sanitize", "js", ["mongoSanitize"], {"NOSQLI"}, recv=r"(?i)^(|mongoSanitize|sanitize)$")
sanitizer("js-xss-filters", "js", ["inHTMLData", "inHTMLComment", "inSingleQuotedAttr", "inDoubleQuotedAttr", "htmlEncode", "escapeHTML"],
          {"XSS"})
# 공개 룰셋 대조 sanitizer (Python / Java)
sanitizer("android-explicit-intent", "java", ["Intent"], {"REDIRECT"}, text=r"new\s+Intent\(\s*\w+\s*,\s*\w+\.class")
sanitizer("java-html-libs", "java", ["sanitize", "scan", "clean", "forJavaScript", "forJavaScriptBlock", "forJavaScriptAttribute", "forXml", "forXmlContent", "forXmlAttribute", "forCssString", "escapeEcmaScript", "escapeJavaScript"], {"XSS"}, recv=r"(?i)policy|antisamy|^Jsoup$|^Encode$|StringEscapeUtils|^as$")
sanitizer("java-jooq-bind", "java", ["val", "inline", "param", "name", "quotedName"], {"SQLI"}, recv=r"^DSL$")
sanitizer("java-ldap-encode", "java", ["filterEncode", "nameEncode", "encodeValue", "encodeForLDAP", "encodeForDN", "escapeLDAPSearchFilter", "escapeDN"], {"LDAP"})
sanitizer("swift-num", "swift", ["Int", "Int64", "Int32", "Double", "Float", "Bool", "UUID", "UInt"], NUMERIC)
sanitizer("swift-bind", "swift", ["sqlite3_bind_text", "sqlite3_bind_int"], {"SQLI"})
sanitizer("swift-path", "swift", ["lastPathComponent", "pathExtension", "standardizedFileURL"], {"PATH"})
sanitizer("swift-html", "swift", ["addingPercentEncoding", "htmlEscaped", "escapingHTML"], {"XSS", "REDIRECT"})
sanitizer("java-num", "java", ["parseInt", "parseLong", "parseShort", "parseDouble", "parseFloat", "parseBoolean",
                               "valueOf", "fromString", "toInt", "toLong", "createInteger", "createLong"],
          NUMERIC, recv=r"^(Integer|Long|Short|Double|Float|Boolean|UUID|NumberUtils|Math|BigDecimal|BigInteger)$")
sanitizer("java-cast", "java", ["cast:int", "cast:long", "cast:short", "cast:byte", "cast:double", "cast:float",
                                "cast:boolean"], NUMERIC)
sanitizer("java-esapi-sql", "java", ["encodeForSQL"], {"SQLI"})
sanitizer("java-xml-escape-xpath", "java", ["escapeXml", "escapeXml10", "escapeXml11", "encodeForXPath", "encodeForXML"], {"XPATH", "XSS"})
sanitizer("java-esapi-os", "java", ["encodeForOS"], {"CMDI"})
sanitizer("java-html", "java", ["encodeForHTML", "encodeForHTMLAttribute", "escapeHtml4", "escapeHtml", "htmlEscape",
                                "forHtml", "forHtmlContent", "forHtmlAttribute", "escapeXml"], {"XSS"})
sanitizer("java-filename", "java", ["getName", "getBaseName", "getExtension"], {"PATH", "LFI"}, recv=r"^FilenameUtils$")
sanitizer("java-fileext", "java", ["getFilename", "getFilenameExtension", "getFileExtension", "getNameWithoutExtension", "extName"], {"PATH", "LFI"}, recv=r"^(StringUtils|Files|FileUtil|FileNameUtil)$")
sanitizer("java-urlencode-header", "java", ["encode"], {"HEADER"}, recv=r"^(java\.net\.)?URLEncoder$")
sanitizer("java-path-filename", "java", ["getFileName"], {"PATH", "LFI"}, recv=r"(?i)Paths\.get\(|Path\.of\(|path$")
sanitizer("php-num", "php", ["intval", "floatval", "boolval", "abs", "cast:int", "cast:integer", "cast:float",
                             "cast:double", "cast:bool", "cast:boolean", "settype"], NUMERIC)
sanitizer("php-filter-int", "php", ["filter_var", "filter_input"], NUMERIC,
          text=r"FILTER_VALIDATE_INT|FILTER_SANITIZE_NUMBER_INT|FILTER_VALIDATE_FLOAT")
sanitizer("php-sql-escape", "php", ["mysqli_real_escape_string", "mysql_real_escape_string", "pg_escape_string",
                                    "pg_escape_literal", "sqlite_escape_string", "quote", "escape", "escape_str",
                                    "real_escape_string", "esc_sql", "pSQL", "bqSQL"], {"SQLI"})
sanitizer("php-shell", "php", ["escapeshellarg", "escapeshellcmd"], {"CMDI"})
sanitizer("php-wpdb-prepare", "php", ["prepare"], {"SQLI"}, recv=r"(?i)wpdb")
sanitizer("php-html", "php", ["htmlspecialchars", "htmlentities", "strip_tags", "esc_html", "esc_attr", "e",
                              "xss_clean", "html_escape"], {"XSS"})
sanitizer("php-basename", "php", ["basename"], {"PATH", "LFI"})
sanitizer("php-pathinfo", "php", ["pathinfo"], {"PATH", "LFI"}, text=r"PATHINFO_(EXTENSION|BASENAME|FILENAME)")
sanitizer("py-num", "python", ["int", "float", "bool", "UUID", "Decimal"], NUMERIC, recv=r"^(|uuid|decimal)$")
# len(x): 결과는 정수 — 주입 값이 될 수 없고, 요청 크기에 비례할 뿐이라 반복 횟수 증폭(DoS)도 아님
sanitizer("py-len", "python", ["len"], NUMERIC | {"DOS"}, recv=r"^$")
# PHP 전역 함수 가운데 본문이 인자를 드라이버의 quote() 로 감싸 돌려주기만 하는 것 (function prepare($p) { return database()->prepare($p); }
# → Database::prepare 는 $pdo->quote($p)). 이름이 아니라 본문으로 확인하며 역추적 시작 때 채운다.
QUOTE_FNS: set = set()
sanitizer("py-shell", "python", ["quote"], {"CMDI"}, recv=r"^(shlex|pipes)$")
sanitizer("py-nosql-str", "python", ["str"], {"NOSQLI"}, recv=r"^$")       # str() 이면 연산자 객체가 될 수 없음
sanitizer("py-sqla-builder", "python", ["select", "insert", "update", "delete", "where", "filter", "filter_by", "values",
                                        "order_by", "group_by", "join", "outerjoin", "having", "limit", "offset", "returning",
                                        "bindparams"], {"SQLI"}, recv=r"^(|sa|sqlalchemy|.*\)|stmt|query|q)$")
sanitizer("py-psycopg-ident", "python", ["Identifier", "Literal", "Placeholder"], {"SQLI"}, recv=r"^(sql|psycopg2\.sql)$")
sanitizer("py-html", "python", ["escape", "clean", "conditional_escape", "strip_tags"], {"XSS"},
          recv=r"^(html|markupsafe|bleach|django\.utils\.html|cgi|)$")
sanitizer("py-format-html", "python", ["format_html", "format_html_join", "xhtml_escape", "linkify"], {"XSS"})          # 끼우는 값을 거른다. format_html("<b>" + x) 는 py-format-html-fstr 이 본다
sanitizer("py-xpath-quote", "python", ["replace"], {"XPATH"}, text=r"replace\([^,]{1,8},\s*['\"](&apos;|&quot;|''|\\\\')")
sanitizer("py-basename", "python", ["basename", "secure_filename"], {"PATH", "LFI"}, recv=r"(?i)^(os\.path|path|werkzeug.*|)$")
sanitizer("js-num", "js", ["parseInt", "parseFloat", "Number", "floor", "ceil", "round", "trunc", "toInt", "isUUID", "cast:int"],
          NUMERIC, recv=r"^(|Number|Math|validator|_)$")
sanitizer("js-html", "js", ["escape", "escapeHtml", "encode", "sanitize", "sanitizeHtml", "xss", "filterXSS"],
          {"XSS"}, recv=r"(?i)^(|he|validator|DOMPurify|_|lodash|entities|xss|sanitizeHtml)$")
sanitizer("js-sql-escape", "js", ["escape", "escapeId", "format"], {"SQLI"},
          recv=r"(?i)^(mysql|connection|conn|pool|db|SqlString|sqlstring|pgFormat)$")
sanitizer("js-shell", "js", ["quote"], {"CMDI"}, recv=r"(?i)shell|shellQuote|^$")
sanitizer("js-basename", "js", ["basename", "extname"], {"PATH", "LFI"}, recv=r"^(path|)$")
sanitizer("js-dotdot-strip", "js", ["replace", "replaceAll"], {"PATH", "LFI"},
          text=r"normalize\([^)]*\)\s*\.\s*replace(All)?\(\s*/[^/]*\\.\\.")
sanitizer("js-nosql-string", "js", ["toString", "String", "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase", "normalize", "replace", "replaceAll", "substring", "substr",
                                    "padStart", "padEnd", "charAt", "toFixed", "digest", "encodeURIComponent", "decodeURIComponent", "ObjectId", "ObjectID", "createFromHexString", "toISOString", "getTime"], {"NOSQLI"})          # 글이 아닌 것에 부르면 예외가 난다
sanitizer("js-nest-pipe", "js", ["ParseIntPipe", "ParseFloatPipe", "ParseBoolPipe", "ParseUUIDPipe", "ParseEnumPipe"],
          NUMERIC)

# ================================================================== 인증 키워드
AUTH_WORDS += [r"admin_view$", r"staff_member_required", r"staff_required"]
_LOGIN = r"login(?!fo(?!r))"                                    # LogInfo · bloginfo 는 login 이 아니다 (loginForm 은 맞다)
AUTH_WORDS += [r"(?<!un)auth(?!or(?!i[sz]))", _LOGIN, r"logon", r"signin", r"sso", r"jwt", r"oauth", r"token(check|valid|filter|"
               r"interceptor|guard|auth|verif|middleware)", r"verifytoken", r"session(check|valid|required|auth|guard|"
               r"interceptor|filter)", r"permission", r"privilege", r"^roles?$", r"roles?(guard|check|required)",
               r"(?<!in)(?<!un)secured?$", r"security(filter|interceptor)", r"guard", r"(?<!un)protect", r"ensure(auth|login|logged)",
               r"islogged", r"verify(user|session)", r"credential", r"^acl", r"acl(check|filter|interceptor)",
               r"member(check|only)", r"admin(check|only|required)", r"passport", r"current_?user",
               r"get_?(current_?)?user\b", r"require_?(user|login|admin)", r"logged_?in", r"current_\w*user",
               r"verify_?(jwt|token|api_?key|signature)", r"get_token_header", r"api_?key_?(auth|check|header|required)",
               r"require_\w*(auth|login|user|token|role|admin)", r"bearer",
               r"^requireauthorization", r"^authorize[ds]?$", r"requires?_?(user|login|admin|auth|session|token)",
               r"check_?(api_?key|token|auth|session|login|user)", r"(superuser|staff|admin|user|member|role|perm\w*|scope)s?_required",
               r"basic_?auth", r"http_?(basic|digest)", r"^protected!?$",
               # 토큰/세션/역할 검사 미들웨어·필터의 흔한 이름 (언어 공통)
               r"validate_?(token|jwt|session|user|api_?key|access)", r"token_?(required|validator|verifier|check)",
               r"(check|validate|verify|require|ensure|assert)_?(admin|role|perm\w*|scope|owner|access|authority|privilege)",
               r"has_?(role|any_?role|permission|perm|scope|authority|access)", r"^is_?(admin|staff|superuser|manager|member|owner)$",
               r"chk_?(session|login|auth|token|user|admin)", r"(session|login|token|jwt)_?(validator|verifier|check(er)?)",
               r"must_?(login|auth|be_?logged)", r"(require|need|needs)_?login", r"(keycloak|okta|cognito|clerk|supabase)\w*(protect|guard|middleware|verify)",
               r"firebase_?auth", r"access_?(check|control|guard|filter|interceptor)", r"rbac", r"abac", r"casbin",
               r"(api|access)_?token_?(check|guard|filter|interceptor|middleware)"]
PUBLIC_WORDS += [r"^public$", r"^public\(", r"permitall", r"allow_?unauth", r"allowanonymous", r"anonymous", r"skipauth", r"noauth", r"noLogin",
                 r"withoutauth", r"ignoreauth", r"allowany", r"optional_?auth", r"auth_?optional", r"maybe_?auth",
                 r"try_?auth", r"soft_?auth", r"authenticate\(\s*['\"](local|google|github|facebook|saml|kakao|naver)"]

_COMPILED: dict = {}
warnings.filterwarnings("ignore", "invalid escape sequence")                          # 분석하는 코드의 글을 상수로 읽어 볼 때
warnings.filterwarnings("ignore", "Possible nested set", FutureWarning)              # 가져온 규칙의 [['"] 꼴: 뜻은 그대로인데 분석할 때마다 화면에 찍힌다


def _rx(p):
    if p not in _COMPILED:
        _COMPILED[p] = re.compile(p)
    return _COMPILED[p]


# 이름에 auth·login·guard 가 들어 있어도 하는 일이 로그인 확인이 아닌 것: 요청 수 제한, CSRF·XSS 막기, 보안 헤더, 기록 남기기, 로그인하지 않은 손님만 받기
_OTHER_JOB = ("throttl", "ratelimit", "limiter", "slowdown", "csrf", "xsrf", "csurf", "xss", "clickjack", "captcha", "headersecurity", "securityheader", "redirectifauth", "appguard", "guardduty",
              "helmet", "frameguard", "permissionspolicy", "permissionpolicy", "accesscontrolallow", "authenticitytoken", "protectfromforgery", "requirenoauth", "redirectiflog", "redirectifsign",
              "passport.initialize", "passport.session", "serializeuser", "authenticatesession", "auth.session")
_OTHER_WORD = frozenset(("log", "logs", "logging", "logger", "history", "count", "counter", "attempt", "attempts", "limit", "limits", "cors", "encoding", "locale", "not"))
# 이것은 guard·protect 말고 다른 인증 낱말이 없을 때만 (FeatureGuard 는 아니고 FeatureRoleGuard 는 맞다)
_OTHER_WEAK = frozenset(("feature", "features", "flag", "flags", "null", "input", "injection", "memory", "maintenance", "timeout", "cache", "size", "schema", "audit", "metrics", "duplicate", "overflow",
                         "validate", "validator", "validation", "celebrate", "sanitize", "upload", "multer", "static", "render", "proxy", "redirect", "track", "tracking", "notify", "swagger"))
_MOUNTS = frozenset(("router", "routers", "routes"))         # 끝이 이것이면 주소를 모아 둔 것이다: mcpAuthRouter(…), authRoutes. authRoutes.requireLogin 은 아니다
# 마지막 낱말이 이것이면 확인하는 함수가 아니라 확인할 모양을 적은 것이다: validate(loginSchema), authValidation.register
_SHAPES = frozenset(("schema", "schemas", "validation", "validations", "validators", "rules", "dto", "dtos", "form", "forms", "input", "inputs", "payload"))
_STRONG = ("auth", "login", "logon", "signin", "jwt", "token", "apikey", "role", "admin", "permission", "privilege", "member", "user", "session", "sso", "acl", "credential", "passport")
_SPLIT = (_LOGIN, r"logon", r"signin", r"sso", r"rbac", r"abac")        # 다른 낱말 둘에 걸쳐 우연히 생기기 쉬운 것: blogIndex · catalogOnly · signInfo · processOrder · tabActive


def _starts(name: str) -> set:
    """낱말이 시작되는 자리들 (LoginLogFilter → 0, 5, 8)"""
    out = set()
    for i, ch in enumerate(name):
        if ch.isalnum() and (not i or not name[i - 1].isalnum() or ch.isupper() and (not name[i - 1].isupper() or name[i + 1:i + 2].islower())):
            out.add(i)
    return out


def words_in(name: str) -> list:
    """이름을 낱말로 (LoginLogFilter → login, log, filter). log in 은 login 으로 붙인다"""
    at = _starts(name)
    out, cur = [], ""
    for i, ch in enumerate(name):
        if cur and (i in at or not ch.isalnum()):
            out.append(cur.lower())
            cur = ""
        if ch.isalnum():
            cur += ch
    out += [cur.lower()] if cur else []
    return ["login" if w == "log" and out[i + 1:i + 2] == ["in"] else w for i, w in enumerate(out)]


def _whole(at: set, name: str, a: int, z: int, word: str) -> bool:
    """name[a:z] 가 낱말로 읽히는가. 낱말 한가운데서 시작해 다음 낱말로 넘어가면 우연히 이어진 글자다 (cro-ssO-rigin)"""
    over = any(a < i < z for i in at)
    end = z >= len(name) or z in at or not name[z].isalnum()
    if over:
        return (a in at or not name[a].isalnum()) and (end or word not in _SPLIT)
    return a in at or end or z - a > 3


def _hits(text: str) -> bool:
    low = text.lower()
    at = _starts(text) if len(low) == len(text) else _starts(low)
    return any(_whole(at, text if len(low) == len(text) else low, m.start(), m.end(), w) for w in AUTH_WORDS for m in _rx("(?i)" + w).finditer(low) if m.end() > m.start())


def other_job(ident: str) -> bool:
    flat = ident.lower().replace("_", "")
    if any(w in flat for w in _OTHER_JOB):
        return True
    ws, strong = words_in(ident), any(w in flat for w in _STRONG)
    if "." in ident or "::" in ident:                         # limiters.login, authValidation.register: 앞에 붙은 것이 하는 일을 정한다
        if any(w[-1] in _OTHER_WORD or w[-1] in _SHAPES or w[-1] == "limiters" or w[-1] in _OTHER_WEAK and not strong for w in map(words_in, re.split(r"\W+", ident)[:-1]) if w):
            return True
        ws = words_in(re.split(r"\W+", ident)[-1])
    return any(w in _OTHER_WORD for w in ws) or bool(ws) and (ws[-1] in _SHAPES or ws[-1] in _MOUNTS) or any(w in _OTHER_WEAK for w in ws) and not strong


def own_job(text: str) -> str:
    """하는 일이 다른 이름과 그 괄호 안을 지운 글: cors({credentials: true}), validate(loginSchema), upload.single('passport')"""
    out, i, n = list(text), 0, len(text)
    while i < n:
        if not (text[i].isalnum() or text[i] in "_$"):
            i += 1
            continue
        j = i
        while j < n and (text[j].isalnum() or text[j] in "_$-" or text[j] in ".:" and text[j + 1:j + 2] and (text[j + 1].isalnum() or text[j + 1] in "_$:")):
            j += 1
        if other_job(text[i:j]):
            k = j
            while k < n and text[k] == "(":                   # createProxy(a)(b)
                k = min(n, close(text, k) + 1)
            out[i:k] = " " * (k - i)
            j = k
        i = max(j, i + 1)
    return "".join(out)


@functools.lru_cache(maxsize=200_000)
def auth_like(name: str) -> bool:
    """이름(또는 이름이 든 글)이 로그인·권한을 확인하는 것으로 보이는가"""
    n = name or ""
    if "-" in n and n.replace("-", "a").isalnum() and not _hits(n):          # is-logged-in · check-session
        n = n.replace("-", "_")
    if not n or n.lower() == "authorization" or public_like(n) or not _hits(n):
        return False
    return _hits(own_job(n))


def auth_in(text: str) -> bool:
    """문 자리에 적힌 글에 로그인·권한을 확인하는 이름이 있는가: [validateToken, upload.single('passport')]"""
    return any(auth_like(w) for w in re.findall(r"[A-Za-z_][\w:.]*", own_job(text or "")))


def public_like(name: str) -> bool:
    n = (name or "").lower()
    return any(_rx("(?i)" + w).search(n) for w in PUBLIC_WORDS)


def load_custom_rules(rules_dir: Path) -> None:
    if not rules_dir.exists():
        return
    auth_like.cache_clear()
    for f in sorted(rules_dir.glob("*.y*ml")):
        for r in yaml.safe_load(f.read_text(encoding="utf-8")) or []:
            t = r.get("type", "sink")
            if t == "sanitizer":
                sanitizer(r["id"], r["fam"], r["names"], r.get("cats", sorted(NUMERIC)), recv=r.get("recv"),
                          text=r.get("text"))
            elif t == "auth":
                AUTH_WORDS.extend(re.escape(n) for n in r["names"])
            elif t == "public":
                PUBLIC_WORDS.extend(re.escape(n) for n in r["names"])
            else:
                rule(r["id"], r.get("cat", "CUSTOM"), r.get("sev", "high"), r["fam"], r.get("names", []),
                     recv=r.get("recv"), kind=r.get("kind", "call"), args=r.get("args", [0]),
                     **{k: r[k] for k in ("code", "nocode", "direct_source_only", "concat", "name_re") if k in r})


def family(lang: str) -> str:
    if lang == "kotlin":
        return "java"      # Kotlin 은 같은 JVM API → Java 규칙/sanitizer 공유
    if lang == "cpp":
        return "c"         # C++ 는 C 규칙 공유
    return "js" if lang in ("typescript", "tsx", "javascript") else lang


IMPORTED_PREFIXES = ("cq-", "sg-")


_IDX: dict = {"n": -1}


def _rule_index() -> dict:
    """규칙 색인: 언어 계열 → (호출 이름 → 규칙 번호들, 이름 정규식 규칙 번호들) + 규칙 순서.
    규칙은 append 로만 늘어나므로(사용자 규칙 포함) 개수가 바뀌면 다시 만든다. 결과 순서는 _R 순서 그대로."""
    if _IDX["n"] != len(_R):
        by: dict = {}
        for i, r in enumerate(_R):
            names, rx = by.setdefault(r["fam"], ({}, []))
            if r.get("name_re"):
                rx.append(i)
            else:
                for nm in r["names"]:
                    names.setdefault(nm, []).append(i)
        _IDX.update(n=len(_R), by=by, order={r["id"]: i for i, r in enumerate(_R)})
    return _IDX


_HTTP_LIBS = {"axios", "got", "undici", "fetch", "http", "https", "needle", "superagent", "request", "request-promise", "requestretry", "ky", "bent", "phin", "wretch"}


def _one_line(call: dict) -> str:
    """여러 줄에 걸쳐 적은 호출을 한 줄로 이은 글. 첫 줄에는 뒤쪽 인자({ shell: true } · verify=False)가 없다. 한 줄에 다 적은 호출이면 빈 글"""
    args = [(a.get("name") or "", " ".join((a.get("text") or "").split())) for a in (call.get("args") or [])[:10]]
    if all(t[:80] in call["code"] for _, t in args):
        return ""
    return f"{call['recv'] + '.' if call.get('recv') else ''}{call['name']}(" + ", ".join(n + "=" + t if n else t for n, t in args) + ")"


def match_rules(call: dict, lang: str, recv_alts: list[str] | None = None) -> list[dict]:
    """recv_alts: 수신자의 다른 이름들 (변수 타입, import 된 모듈, FQN 축약). 하나라도 맞으면 매칭."""
    if recv_alts:
        seen, out = set(), []
        for rv in [call["recv"]] + [x for x in recv_alts if x and x != call["recv"]]:
            chained = rv != call["recv"] and not re.match(r"^[\w$.]+$", call["recv"] or "")
            for r in match_rules({**call, "recv": rv}, lang):
                if rv != call["recv"] and rv not in _HTTP_LIBS and r.get("unless_recv") and _rx(r["unless_recv"]).search(call["recv"] or ""):
                    continue          # 적힌 이름이 이미 아니라고 말한다: this.requestCache (타입 RequestContextCacheService). requests = require("axios") 는 불러온 것이 이긴다
                if chained and r["id"].startswith(IMPORTED_PREFIXES):
                    continue          # x.compile(e).evaluate(d): 루트 변수 타입은 체인 결과 타입이 아님 (가져온 규칙만)
                if r["id"] not in seen:
                    seen.add(r["id"])
                    out.append(r)
        if any(r["id"] == "java-redos-str" for r in out):
            kinds = [x for x in recv_alts if x[:1].isupper() and x.isidentifier()]
            if kinds and not any(x in ("String", "CharSequence", "StringUtils", "Pattern") for x in kinds):
                out = [r for r in out if r["id"] != "java-redos-str"]              # 글이 아닌 것의 matches · split: validator.matches(tag)
        order = _rule_index()["order"]
        return sorted(out, key=lambda r: order.get(r["id"], 0))
    fam = family(lang)
    out = []
    names, rx = _rule_index()["by"].get(fam, ({}, []))
    whole = None
    cand = names.get(call["name"])
    idxs = sorted(cand + rx) if cand else rx          # 이름이 맞는 규칙 + 이름 정규식 규칙만 (전체 규칙을 훑지 않음)
    for i in idxs:
        r = _R[i]
        if r["fam"] != fam or (r["kind"] is not None and call["kind"] != r["kind"]):
            continue
        if r.get("name_re"):
            if not _rx(r["name_re"]).search(call["name"]):
                continue
        elif call["name"] not in r["names"]:
            continue
        recv = call["recv"]
        if r["recv"] is not None:
            if r["recv"] == "":
                if recv:
                    continue
            elif r["recv"] == "new":
                if recv != "new":
                    continue
            elif not _rx(r["recv"]).search(recv):
                continue
        if r.get("unless_recv") and _rx(r["unless_recv"]).search(recv or ""):
            continue
        if r.get("code") and not _rx(r["code"]).search(call["code"]):
            whole = _one_line(call) if whole is None else whole
            if not whole or not _rx(r["code"]).search(whole):
                continue
        if r.get("nocode") and (_rx(r["nocode"]).search(call["code"]) or any(     # 여러 줄에 걸친 호출: 인자 텍스트도 본다
                _rx(r["nocode"]).search((x.get("text") or "")[:600]) for x in (call.get("args") or [])[:6])):
            continue
        ctx = call["code"] + " " + (call.get("_ctx") or "")
        if r["id"] == "java-redos-str" and call["name"] == "matches" and recv != "Pattern" and (len(call.get("args") or ()) != 1 or "." in recv and recv.rpartition(".")[2].isupper()):
            continue                          # encoder.matches(보낸 암호, 저장한 해시) · HttpMethod.POST.matches(m) 는 정규식이 아니다
        if r["id"] == "php-include" and any(fixed_include(x.get("text") or "") for x in (call.get("args") or [])[:1]):
            continue                          # 기준 폴더 + 고정 파일 이름 — 고를 수 있는 것이 없다
        if r.get("ctx") and not _rx(r["ctx"]).search(ctx):
            continue
        if r.get("noctx") and _rx(r["noctx"]).search(ctx):
            continue
        out.append(r)
    return out


_FN_LITERAL = re.compile(r"^\s*(async\s+)?(function\b|\([^()]*\)\s*(:\s*[\w<>\[\]]+\s*)?=>|[\w$]+\s*=>)")
_PY_SQLA = re.compile(r"^(select|insert|update|delete|union_all|union|sa\.\w+|sql\.SQL|sql\.Composed|session\.query|"
                      r"\w+\.query)\(")


def _asked_whole(a: dict) -> bool:
    """요청에서 받은 글을 그대로 쓰는가: ->having($_GET['cond']). 조건 묶음(['id' => $_GET['id']])의 값은 따로 넘어간다"""
    return bool(a.get("sources")) and not (a.get("text") or "").lstrip().lower().startswith(("[", "array("))


def _concat_via_assign(fn: dict | None, a: dict, cre) -> bool:
    """인자가 변수 하나이고, 그 변수에 대입된 값이 문자열 조립이면 True (cond = "a='" + x + "'"; where(cond))"""
    if not fn or not cre:
        return False
    t = a.get("text", "").strip()
    if t.startswith("{") and fn.get("lang") in ("javascript", "typescript", "tsx") and len(a.get("idents") or ()) < 12:          # execute({ query: sql })
        return any(_concat_via_assign(fn, {"text": x}, cre) for x in a.get("idents") or () if x != t and x.replace("$", "_").isidentifier())
    if not re.match(r"^[\w$.]+$", t):
        return False
    for asg in (fn.get("assigns", {}).get(t) or fn.get("assigns", {}).get(t.lstrip("$")) or [])[:6]:
        if cre.search(asg.get("text", "")) and asg.get("idents") or cre is _PhpJoin and _asked_whole(asg):
            return True
        # 빌더로 조립: q = sb.toString() / strIO.getvalue() / "".join(parts) ← sb.append(x) / strIO.write(x)
        m = re.match(r"^\s*([\w$]+)\.(toString|getvalue|getValue|build|str|join|toStr|value)\(\s*\)\s*$", asg.get("text", "")) or \
            re.match(r"^\s*['\"][^'\"]*['\"]\.join\(\s*([\w$]+)\s*\)\s*$", asg.get("text", ""))
        if m:
            b = m.group(1)
            if any(x.get("acc") and x.get("idents") for x in (fn.get("assigns", {}).get(b) or [])):
                return True
    return False


_SHELL_WORDS = tuple(q + w + q for q in (chr(34), chr(39)) for w in ("sh", "bash", "cmd", "powershell", "-c", "/c"))


def _php_expr_literal_only(text: str) -> bool:
    """`$qb->expr()->fn('리터럴', ':자리표시자')` 꼴인가. 인자에 변수·호출이 하나라도 있으면 아니다 (expr()->in('a.id', $ids) 는 값이 그대로 끼워진다)."""
    t = " ".join((text or "").split())
    k = t.find("->expr()->")
    if not t.startswith("$") or k < 0 or not t.endswith(")"):
        return False
    if not t[1:k].replace("->", "").replace("_", "").isalnum():
        return False
    rest = t[k + len("->expr()->"):]
    o = rest.find("(")
    if o <= 0 or not rest[:o].isidentifier():
        return False
    inner = rest[o + 1:-1].strip()
    if not inner or "$" in inner or "(" in inner or ")" in inner:
        return False
    for part in inner.split(","):
        q = part.strip()
        if len(q) < 2 or q[0] not in (chr(39), chr(34)) or q[-1] != q[0] or q[0] in q[1:-1]:
            return False
    return True


_SQL_PARTNER = {"select": ("from", "%s"), "insert": ("into", "values", "%s"), "delete": ("from",), "update": ("set",),
                "create": ("table", "index", "view", "database", "schema", "sequence", "trigger", "function", "user", "role"),
                "alter": ("table", "index", "database", "schema", "user", "role", "column", "sequence"),
                "drop": ("table", "index", "view", "database", "schema", "column", "constraint", "sequence", "trigger", "user", "role")}


def _sql_like_format(text: str) -> bool:
    """sprintf 형식 문자열이 SQL 문 모양인가. 안내 문구('Unable to delete file at "%s"')·주소('%s/create/%s')를 가른다.
    대문자로 쓴 동사가 있거나, 동사로 시작하고 짝이 되는 낱말(select…from, update…set, drop…table)이 뒤에 있으면 SQL 로 본다."""
    body = text.strip()
    if body[:1] not in ("'", '"', "<"):
        return True                                  # 형식이 리터럴이 아니면 판단하지 않는다
    raw = "".join(ch if ch.isalnum() or ch in "_%" else " " for ch in body.replace("\\n", " ").replace("\\t", " ")).split()
    if any(w.isupper() and w.lower() in _SQL_PARTNER for w in raw):
        return True
    low = [w.lower() for w in raw]
    for i, w in enumerate(low[:2]):                  # 여는 괄호·heredoc 표시 뒤까지
        if w in _SQL_PARTNER:
            return any(p in low[i + 1:] for p in _SQL_PARTNER[w])
    return False


def _php_qb_bound(text: str) -> bool:
    """쿼리 빌더 조건 인자가 문자열 조립이 아니라 값 묶음인가.
    - 클로저: where(function ($q) { … }) / fn ($q) => … — 안쪽 호출은 따로 본다
    - 문자열 조립이 없는 배열: where(['id' => $id]) / where(['>=', 'date', $from]) — 값은 바인딩된다
    - 식 빌더에 변수가 모두 createNamedParameter 로 들어감: $qb->expr()->eq('uid', $qb->createNamedParameter($id))"""
    t = " ".join((text or "").split())
    if t.startswith(("function (", "function(", "static function", "fn (", "fn(", "static fn")):
        return True
    if t.startswith(("[", "array(")):
        # 큰따옴표 문자열 안의 변수, 점 연결, sprintf 가 있으면 조립이다. 변수가 열 이름(키) 자리에 오는 것도 남긴다
        if "sprintf" in t or "$" in "".join(t.split('"')[1::2]):
            return False
        bare = "".join(t.split("'")[0::2])
        if "." in bare.replace("...", "~") or "~" in bare.replace("...", "~"):
            return False
        for part in bare.split("=>")[:-1]:
            if part.rstrip().endswith(("]", ")")) or part.replace("[", ",").rsplit(",", 1)[-1].strip().startswith("$"):
                return False
        return "=>" in bare or t.startswith(("['>", "['<", "['=", "['between'", "['BETWEEN'", "['in'", "['IN'", "['not in'", "['NOT IN'"))
    k = t.find("->expr()->")
    if t.startswith("$") and 0 < k and t[1:k].replace("->", "").replace("_", "").isalnum() and t.endswith(")"):
        rest, out, name = t[k + len("->expr()->"):], [], "createNamedParameter("
        while True:
            i = rest.find(name)
            if i < 0:
                out.append(rest)
                break
            head = rest[:i]
            r = head.rfind("$")                      # 앞의 수신자($queryBuilder->)까지 함께 지운다
            if r < 0 or not head[r + 1:].replace("->", "").replace("_", "").isalnum():
                return False
            out.append(head[:r])
            depth, j = 1, i + len(name)
            while j < len(rest) and depth:
                depth += (rest[j] == "(") - (rest[j] == ")")
                j += 1
            if depth:
                return False
            rest = rest[j:]
        return len(out) > 1 and "$" not in "".join(out)
    return False


_LOG_CRED_RULES = frozenset(("sg-py-config-4",))
_CRED_WORDS = ("token", "secret", "passw", "credential", "api_key", "apikey", "private_key", "authorization", "cookie", "session_id")


def fixed_method(call: dict, fn: dict) -> bool:
    """call_user_func_array([$stmt, 'bind_param'], $args): 메서드 이름은 적어 둔 글자이고 대상은 만들어 둔 객체다. 밖에서 고르는 것은 넘기는 값뿐이다"""
    t = (call["args"][0].get("text") or "").strip() if call.get("args") else ""
    t = t[5:].strip() if t.startswith("array") else t
    who, comma, name = t[1:-1].rpartition(",") if t[:1] in ("[", "(") else ("", "", "")
    who, name = who.strip(), name.strip()
    if not comma or len(name) < 3 or name[0] not in "'\"" or name[-1] != name[0] or not name[1:-1].replace("_", "").isalnum():
        return False
    if who.startswith(("$this", "new ", "self::", "static::", "parent::")):
        return True
    asg = [(a.get("text") or "").strip() for a in (fn.get("assigns") or {}).get(who.lstrip("$"), []) if not a.get("dead") and not a.get("into")]
    return who[:1] == "$" and bool(asg) and all(s.startswith("new ") or "->" in s and s[-1:] == ")" and not _asks(s) for s in asg)


def _asks(text: str) -> bool:
    """요청에서 바로 꺼낸 값인가: $request->input('cls'). 다른 함수에 넘긴 것($this->prep($request->input('q')))은 아니다"""
    from .extract import SOURCE_PATTERNS
    depth, out = 0, []
    for ch in text:
        depth -= ch in ")]"
        if depth <= 0:
            out.append(ch)
        depth += ch in "(["
    return SOURCE_PATTERNS["php"].search("".join(out)) is not None


_ASKS_BY_TEXT = ("Statement", "Query", "Scan", "Sql", "Select", "Transact")          # ExecuteStatementCommand · StartQueryExecutionCommand · SelectObjectContentCommand


def _plain_command(call: dict, fn: dict | None) -> bool:
    """AWS SDK 에 보내는 명령이 글로 묻는 것이 아닌가: s3.send(new PutObjectCommand({ … })). 무슨 명령인지 모르면 False"""
    said = (call["args"][0].get("text") or "").partition(" as ")[0].strip() if call["args"] else ""
    made = [(x.get("text") or "").strip() for x in ((fn or {}).get("assigns") or {}).get(said) or ()] or [said]
    names = [t[4:].partition("(")[0].rpartition(".")[2].strip() for t in made if t.startswith("new ")]
    return len(names) == len(made) and all(n.endswith("Command") and not any(w in n for w in _ASKS_BY_TEXT) for n in names)


def sink_args(call: dict, r: dict, lang: str = "", fn: dict | None = None) -> list[int]:
    """룰이 검사하는 인자 중 외부 값이 들어갈 수 있는 인자의 인덱스. -2 = 수신자 자체 (Path(x).read_text())"""
    if r["id"] in ("cq-js-sql-injection-2", "sg-js-nosqli-1") and call["name"] == "send" and _plain_command(call, fn):
        return []
    if r["id"] in _LOG_CRED_RULES:
        # logger.info("Token refresh failed: %s", status) — 문구에 token 이 있을 뿐 찍히는 값은 자격증명이 아니다.
        # %s 에 묶이는 인자 중 자격증명 이름(token/secret/password…)이 있을 때만 본다. 묶이는 인자가 없으면(f-string 등) 그대로 둔다.
        bound = [a.get("text", "").lower() for a in call["args"][1:] if not a.get("literal")]
        if bound and not any(w in b for b in bound for w in _CRED_WORDS):
            return []
    if r["id"] == "sg-php-sqli-1" and call["args"] and call["args"][0].get("literal") and \
            not _sql_like_format(call["args"][0].get("text", "")):
        return []
    if r.get("always"):
        return [0] if call["args"] else [-1]
    fam = family(lang)
    args = call["args"]
    if r.get("py_shell"):
        shell = any(a.get("name") == "shell" and a.get("text", "").strip() == "True" for a in args)
        first = args[0]["text"].lstrip() if args else ""
        if not shell and first.startswith(("[", "(")) and not re.search(r"['\"](sh|bash|cmd|powershell|-c)['\"]", first):
            return []      # 리스트 인자 + shell=False: 셸 해석 없음
        if not shell and fn is not None and first.strip().isidentifier():
            asg = (fn.get("assigns") or {}).get(first.strip()) or []
            texts = [(x.get("text") or "").lstrip() for x in asg]
            if texts and all(t.startswith("[") for t in texts) and \
                    not any(w in t for t in texts for w in _SHELL_WORDS):
                return []      # 리스트로만 대입된 변수 + shell=False
    idxs = range(len(args)) if r["args"] == "all" else [i for i in r["args"] if i < len(args)]
    hits = []
    cre = _CONCAT.get(fam)
    for i in idxs:
        a = args[i]
        if a.get("name") and r.get("kw") is not None:
            continue
        if fam == "js" and _FN_LITERAL.match(a.get("text", "")):
            continue       # 콜백 함수 인자
        if r["cat"] == "SQLI" and fam == "js" and re.match(r"^\s*\{[^}]*\b(values|replacements|bind|params)\s*:", a.get("text", "")):
            continue       # pg {text, values} / sequelize replacements
        if r["cat"] == "SQLI" and fam == "php" and _php_expr_literal_only(a.get("text", "")):
            continue       # Doctrine 식 빌더에 리터럴(열 이름·자리표시자)만: $qb->expr()->eq('t.project', ':project')
        if r["id"] == "php-qb-concat" and _php_qb_bound(a.get("text", "")):
            continue
        if r["cat"] == "SQLI" and fam == "python" and _PY_SQLA.match(a.get("text", "").strip()):
            continue       # SQLAlchemy Core 표현식 / psycopg sql 조합
        if r.get("skip_types") and fn is not None:
            t = a.get("text", "").strip()
            if (fn.get("local_types") or {}).get(t) in r["skip_types"] or (fn.get("param_types") or {}).get(t) in r["skip_types"]:
                continue
        if r.get("direct_source_only"):
            if a["sources"]:
                hits.append(i)
        elif not a["literal"]:
            if r.get("concat") and cre is not None and not cre.search(a["text"]) and not _concat_via_assign(fn, a, cre) and not (fam == "php" and _asked_whole(a)):
                continue
            hits.append(i)
    for i, a in enumerate(args):
        if r.get("kw") and a.get("name") in r["kw"] and not a["literal"]:
            hits.append(i)
    if r.get("recv_arg") and call.get("recv_arg") and not call["recv_arg"].get("literal", True):
        hits.append(-2)
    return hits


# 사용자 정의 검증 함수 (이름 기반 추정): 프로젝트가 직접 만든 escape/encode/sanitize 함수
# 확정이 아니라 '추정' 으로 근거에 남기고, AI 검증 단계에서 실제 구현을 확인하게 한다
CUSTOM_SANITIZER_NAMES = [
    # escape/encode 단독(str.encode, base64 encode 등)은 제외: 대상(html/xml/js/attr/...)이 이름에 붙은 것만
    (re.compile(r"^(escape|encode|sanitiz\w*|clean|purify)_?(for_?)?_?(html|xml|xss|js|javascript|attr\w*|output|markup|entities)$|"
                r"^(sanitiz\w*|purify|strip_?tags|htmlspecialchars|htmlentities|xss_?clean|clean_?xss|html_?purify\w*)$|"
                r"^(html|xml|xss)_?(escape|encode|sanitiz\w*|clean)$|^(escape|encode)(For)?(Html|Xml|JavaScript|Js|HtmlAttribute)\w*$", re.I),
     {"XSS", "HEADER"}),
    (re.compile(r"(escape|quote)_?sql|sql_?(escape|quote)|real_escape|escapeSql|quoteIdentifier|sanitiz\w*sql", re.I), {"SQLI"}),
    # 식별자 인용 함수: quoteName(table) · quote_ident(col) · quoteQualified(schema.table) · escape_identifier(x)
    (re.compile(r"quote_?(name|ident|qualified)|escape_?ident", re.I), {"SQLI"}),
    (re.compile(r"secure_?filename|safe_?(path|join|filename|file_?name)|sanitiz\w*(path|file)|normaliz\w*_?path|validate_?path|"
                r"is_?safe_?path|clean_?(path|filename)", re.I), {"PATH", "LFI"}),
    (re.compile(r"(escape|quote)_?(shell|cmd|command|arg)\w*|sanitiz\w*(cmd|command|shell)", re.I), {"CMDI"}),
    (re.compile(r"escape_?(ldap|filter|dn)\w*|ldap_?escape\w*|escapeLDAP\w*", re.I), {"LDAP"}),
    (re.compile(r"escape_?xpath|xpath_?escape|sanitiz\w*xpath", re.I), {"XPATH"}),
    (re.compile(r"(safe|validate|whitelist|allowlist|sanitiz)\w*_?(url|redirect|host)", re.I), {"REDIRECT", "GOTO", "SSRF"}),
]


def custom_sanitizer(call: dict, cat: str) -> dict | None:
    nm = call.get("name") or ""
    if not nm or nm.startswith(("=", "cast:")):
        return None
    if re.match(r"(?i)^(base64|codecs|binascii|urllib|json|pickle|zlib|hashlib|str|bytes)\b", call.get("recv") or ""):
        return None                       # 인코딩/직렬화 라이브러리는 검증 함수가 아님
    for rx, cats in CUSTOM_SANITIZER_NAMES:
        if cat in cats and rx.search(nm):
            return {"id": "custom-name:" + nm, "fam": "*", "names": {nm}, "cats": cats, "custom": True}
    low = nm.lower().lstrip("_")
    if cat in ("PATH", "LFI") and len(low) <= 60 and low.startswith(("safe_", "secure_")) and             low.endswith(("_path", "_filename", "_file_name", "_dir")):
        # safe_<무엇>_path: 사이에 낱말이 낀 이름 (_safe_variant_export_path). 정규식으로 쓰면 다항 시간이라 문자열로 본다.
        return {"id": "custom-name:" + nm, "fam": "*", "names": {nm}, "cats": {"PATH", "LFI"}, "custom": True}
    return None


DISABLED_SANITIZERS: set = set()      # 추적기가 문맥상 무효라고 판단한 sanitizer (임시)
ESCAPE_ONLY = {"mysqli_real_escape_string", "real_escape_string", "mysql_real_escape_string", "mysql_escape_string", "addslashes",
               "escape_string", "escapeString", "pg_escape_string", "sqlite_escape_string", "escape", "escapeSql", "esc_sql", "pSQL", "bqSQL"}


_SAN_IDX: dict = {"n": -1, "by": {}}


def _sanitizers_named(name: str) -> list:
    """이름으로 찾는 색인 (목록 순서 유지). 목록에 항목이 더해지면(사용자 규칙) 다시 만든다."""
    if _SAN_IDX["n"] != len(SANITIZERS):
        by: dict = {}
        for s in SANITIZERS:
            for nm in s["names"]:
                by.setdefault(nm, []).append(s)
        _SAN_IDX.update(n=len(SANITIZERS), by=by)
    return _SAN_IDX["by"].get(name, ())


def _mod_names(mod: str | None) -> tuple:
    """from django.urls import reverse → reverse(x) 는 django.urls.reverse(x) 이자 urls.reverse(x)"""
    return (mod, mod.rsplit(".", 1)[-1]) if mod else ()


_WIDE = NUMERIC | {"GOTO", "NOQL"}


def is_sanitizer(call: dict, lang: str, cat: str) -> dict | None:
    if call.get("name") in DISABLED_SANITIZERS:
        return None
    fam = family(lang)
    for s in _sanitizers_named(call["name"]):
        if s["fam"] not in (fam, "*") or cat not in s["cats"]:
            continue
        if s["recv"] is not None and not any(_rx(s["recv"]).search(x) for x in (call.get("recv") or "", *_mod_names(call.get("mod")))):
            continue
        if s["text"] and not _rx(s["text"]).search(call.get("text", "")):
            continue
        return s
    if s := turned.turned(call, fam, cat, _WIDE):
        return s
    if call.get("left") is not None and charset.safe(call["left"], cat):
        return {"id": "charset", "fam": fam, "names": {call["name"]}, "cats": {cat}, "why": "남는 글자로는 그 자리를 벗어날 수 없음"}
    if cat == "SQLI" and call.get("name") in QUOTE_FNS and not call.get("recv") and family(lang) == "php":
        return {"id": "repo-quote-fn", "fam": "php", "names": {call["name"]}, "cats": {"SQLI"}}
    return custom_sanitizer(call, cat)


def effective(expr: dict, lang: str, cat: str, fake=None, more=None) -> tuple[list[str], list[str], list[dict]]:
    """sanitizer 를 거친 식별자를 제외한 (식별자, 외부입력, 거친 sanitizer 목록). fake(호출, 거른다고 본 까닭) = 이름만 같고 거르지 않는 것인가. more(호출) = 표에는 없지만 거르는 것.
    안쪽·바깥쪽은 글자가 아니라 구조(up)로 가린다: escape(q.trim()) + q.trim() 의 뒤쪽은 살균되지 않았다"""
    calls, dull = expr.get("calls") or [], expr.get("dull")
    if not calls and not dull or cat in ("CUSTOM",):
        return list(expr.get("idents", [])), list(expr.get("sources", [])), []
    keep, hit, san, prov = list(expr.get("free", [])), [], set(), set()
    for i, c in enumerate(calls):
        s = is_sanitizer(c, lang, cat)
        if s and fake and fake(c, s):
            s = None
        if s := s or (more(c) if more else None):
            san.add(i)
            hit.append({"name": c["name"] + (" (사용자 정의 검증 · 이름 기반 추정)" if s.get("custom") else f" ({s['why']})" if s.get("why") else ""), "rule": s["id"],
                        "text": c["text"], "idents": c["idents"]})
            rv = (c.get("recv") or "").lstrip("$").split("->")[-1].split(".")[-1]
            if rv and rv.isidentifier() and rv not in ("this", "self"):
                prov.add(rv)                           # $dbService->escape(..) 의 dbService = 살균 제공자
    wraps = {u for i in san for u in outer_calls(calls, i)}
    raw = set(expr.get("free_src") or ()) if san or dull else set(expr.get("sources", []))
    for i, c in enumerate(calls):
        if i in san or san.intersection(outer_calls(calls, i)):
            continue                                   # 살균 호출 자신과 그 안쪽 (parseInt(req.getParameter("id")) 의 getParameter)
        keep.extend(x for x in c["idents"] if i not in wraps or not x.startswith("()"))
        raw.update(c.get("src") or ())
    keep = [i for i in dict.fromkeys(keep) if i not in prov]
    return keep, [s for s in expr.get("sources", []) if s in raw], hit


def outer_calls(calls: list, i: int) -> list:
    """이 호출을 감싼 호출들의 번호"""
    out, up = [], calls[i].get("up")
    while up is not None:
        out.append(up)
        up = calls[up].get("up")
    return out


# ======================================================================== Go / C# / Ruby (extract_more.py)
_CONCAT["go"] = re.compile(r"\+|Sprintf|Sprint\(|\.WriteString\(|strings\.Join|fmt\.Sprint")
_CONCAT["csharp"] = re.compile(r"\+|^\$@?\"|^@\$\"|String\.Format|string\.Format|\.Append\(|string\.Concat|String\.Concat")
_CONCAT["ruby"] = re.compile(r"#\{|\+|%\s*\[|\bformat\(|\bsprintf\(|<<")

# --- Go
rule("go-sql", "SQLI", "critical", "go", ["Query", "QueryRow", "Exec", "Prepare", "Queryx", "QueryRowx", "MustExec", "Select", "Get",
                                          "NamedExec", "NamedQuery", "Raw"],
     recv=r"(?i)(^|\.)(db|tx|conn|con|stmt|sqlx|pool|database|dbx|sqldb|repo\.db|store\.db|\w*db)$|\.DB$", args=[0], concat=True)
rule("go-sql-ctx", "SQLI", "critical", "go", ["QueryContext", "QueryRowContext", "ExecContext", "PrepareContext", "SelectContext",
                                              "GetContext", "QueryxContext"],
     recv=r"(?i)(^|\.)(db|tx|conn|con|stmt|sqlx|pool|database|\w*db)$|\.DB$", args=[1], concat=True)
# 인자 배열 방식(exec.Command("git", "-C", dir, "checkout", ref))은 셸을 거치지 않는다: 실행 파일이 셸이 아닌 리터럴이면 제외
# (sh -c / bash / cmd / powershell 이거나 실행 파일이 변수면 모든 인자를 명령문으로 본다)
rule("go-exec", "CMDI", "critical", "go", ["Command", "CommandContext"], recv=r"^exec$", args="all",
     nocode=r"""Command(Context)?\(\s*(\w+\s*,\s*)?["'`](?!(/bin/|/usr/bin/)?(ba|z|da|k)?sh["'`]|cmd(\.exe)?["'`]|powershell|pwsh)[^"'`]+["'`]""")
rule("go-syscall-exec", "CMDI", "critical", "go", ["Exec", "StartProcess", "ForkExec"], recv=r"^(syscall|os)$", args=[0, 1])
rule("go-file-move", "PATH", "high", "go", ["Rename", "Link", "Symlink"], recv=r"^os$", args=[0, 1], require_source=True)
rule("go-file", "PATH", "high", "go", ["Open", "OpenFile", "ReadFile", "Create", "WriteFile", "Remove", "RemoveAll",
                                       "Mkdir", "MkdirAll", "Chmod", "ReadDir", "Truncate"],
     recv=r"^(os|ioutil)$", args=[0], require_source=True)
rule("go-file-probe", "PATH", "low", "go", ["Lstat", "Stat"], recv=r"^os$", args=[0], require_source=True)          # 있는지만 알 수 있다
rule("go-reflect-method", "REFLECT", "medium", "go", ["MethodByName"], args=[0], require_source=True)
rule("go-plugin-open", "REFLECT", "high", "go", ["Open"], recv=r"^plugin$", args=[0], require_source=True)
rule("go-glob", "PATH", "medium", "go", ["Glob", "FilepathGlob"], recv=r"^(filepath|zglob|doublestar)$", args=[0], require_source=True)
rule("go-servefile", "PATH", "high", "go", ["ServeFile"], recv=r"^http$", args=[2])
rule("go-gin-file", "PATH", "high", "go", ["File", "FileAttachment", "Attachment", "Inline", "SendFile", "Download"],
     recv=r"^(c|ctx|context)$", args=[0])
# 쿼리 빌더(squirrel/goqu/gorm)의 원문 조각: ORDER BY · GROUP BY · HAVING · JOIN 절은 바인딩되지 않는다 (CWE-89)
rule("go-qb-raw-fragment", "SQLI", "high", "go", ["OrderBy", "GroupBy", "Having", "Joins"], args=[0], require_source=True)
rule("go-goqu-literal", "SQLI", "high", "go", ["L", "Lit"], recv=r"^goqu$", args=[0], require_source=True)
# GORM/xorm/bun 조건 조각: 첫 인자가 이어 붙였거나 Sprintf 로 만든 문자열일 때만 (Where("a = ?", x) 는 바인딩, Where(&User{}) 는 구조체 조건)
rule("go-orm-fragment", "SQLI", "high", "go", ["Where", "Or", "Not", "Having", "Order", "Group", "Select", "Joins", "Pluck"],
     args=[0], concat=True, require_source=True)
rule("go-http-get", "SSRF", "high", "go", ["Get", "Post", "Head", "PostForm"], recv=r"^http$|(?i:client)$", args=[0], require_source=True)
rule("go-http-newreq", "SSRF", "high", "go", ["NewRequest"], recv=r"^http$", args=[1])
rule("go-http-newreq-ctx", "SSRF", "high", "go", ["NewRequestWithContext"], recv=r"^http$", args=[2])
rule("go-redirect", "REDIRECT", "medium", "go", ["Redirect"], recv=r"^http$", args=[2])
rule("go-ctx-redirect", "REDIRECT", "medium", "go", ["Redirect"], recv=r"^(c|ctx|context)$", args=[1])
# Location 헤더를 직접 쓰는 리다이렉트 / LDAP 필터 이어 붙이기 / 주소를 받아 직접 연결 (GitHub 권고에 자주 나오는 Go 변형)
rule("go-header-location", "REDIRECT", "medium", "go", ["Set", "Add"], recv=r"Header\(\)$", args=[1],
     code=r"""(?i)\(\s*["`]location["`]\s*,""")
rule("go-ldap-filter", "LDAP", "high", "go", ["NewSearchRequest"], recv=r"^ldap$", args=[6], concat=True)
rule("go-net-dial", "SSRF", "high", "go", ["Dial", "DialTimeout", "DialContext"], recv=r"^net$", args=[1, 2], require_source=True)
# 0번 인자는 출력 대상(w)이다 — 내보내는 값은 1번부터
rule("go-fprintf-w", "XSS", "high", "go", ["Fprintf", "Fprint", "Fprintln"], recv=r"^fmt$", args=list(range(1, 12)),
     code=r"Fprint\w*\(\s*(w|rw|writer|resp|res|response)\s*,")
rule("go-write-w", "XSS", "high", "go", ["Write", "WriteString"], recv=r"^(w|rw|writer|resp|res|response|c\.Writer)$", args=[0])
rule("go-io-writestring", "XSS", "high", "go", ["WriteString"], recv=r"^io$", args=[1])
rule("go-template-html", "XSS", "high", "go", ["HTML", "JS", "HTMLAttr", "URL", "CSS"], recv=r"^template$", args=[0])
rule("go-ctx-html", "XSS", "high", "go", ["Data", "String"], recv=r"^(c|ctx)$", args="all", code=r"(?i)text/html|\"<")
rule("go-template-parse", "SSTI", "high", "go", ["Parse"], recv=r"(?i)template|tmpl|\.New\(", args=[0])
rule("go-weak-hash", "CONFIG", "low", "go", ["New", "Sum"], recv=r"^(md5|sha1)$", args=[], always=True)
rule("go-weak-rand", "CONFIG", "low", "go", ["Intn", "Int", "Int63", "Int31", "Int31n", "Int63n", "Uint32", "Uint64", "Read",
                                          "Seed", "NewSource"],
     # 같은 파일에서 토큰/비밀값을 다룰 때만 (시뮬레이션·셔플 용도의 math/rand 는 제외)
     # rand 는 math/rand 를 별칭 없이 가져왔을 때만 (crypto/rand 를 rand 로, math/rand 를 mrand 로 쓰는 파일 오탐 방지)
     recv=r"^rand$", args=[], always=True,
     if_file=r"(?s)(?:^|\n)[ \t]*(?:import[ \t]+)?\"math/rand(/v2)?\".*(?i:token|otp|secret|passw|nonce|salt|session_?id|reset|invite|coupon|apikey|api_key)")
# math/rand 를 별칭(mrand)으로 쓰거나 rand.New(rand.NewSource(..)) 로 만든 생성기 변수(shareRand.Intn)
rule("go-weak-rand-alias", "CONFIG", "low", "go", ["Intn", "Int", "Int63", "Int31", "Int31n", "Int63n", "Uint32", "Uint64", "Read",
                                                "Seed", "NewSource", "Perm", "Shuffle"],
     recv=r"(?i)^(?!rand$)\w*(rand|rng|rnd)\w*$", args=[], always=True,
     if_file=r"(?s)(?:^|\n)[ \t]*(?:import[ \t]+)?\w+[ \t]+\"math/rand(/v2)?\".*(?i:token|otp|secret|passw|nonce|salt|session_?id|reset|invite|coupon|apikey|api_key|share)")
rule("go-unmarshal-yaml", "DESER", "medium", "go", ["Unmarshal"], recv=r"^yaml$", args=[0], require_source=True,
     if_file=r"gopkg\.in/yaml\.v2")
# --- C#
rule("cs-sqlcommand", "SQLI", "critical", "csharp", ["SqlCommand", "NpgsqlCommand", "MySqlCommand", "SqliteCommand", "OracleCommand",
                                                     "OleDbCommand", "OdbcCommand", "SQLiteCommand"], recv="new", kind="new", args=[0], concat=True)
rule("cs-commandtext", "SQLI", "critical", "csharp", ["=CommandText"], kind="assign", args=[0], concat=True)
rule("cs-ef-raw", "SQLI", "critical", "csharp", ["FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync", "SqlQueryRaw", "FromSql",
                                                 "ExecuteSqlCommand", "ExecuteSqlCommandAsync", "SqlQuery"], args=[0], concat=True)
rule("cs-dapper", "SQLI", "critical", "csharp", ["Query", "QueryAsync", "QueryFirst", "QueryFirstOrDefault", "QuerySingle",
                                                 "QueryFirstOrDefaultAsync", "Execute", "ExecuteAsync", "ExecuteScalar", "QueryMultiple"],
     recv=r"(?i)conn|connection|db|cnn|sql", args=[0], concat=True)
rule("cs-process", "CMDI", "critical", "csharp", ["Start"], recv=r"^(System\.Diagnostics\.)?Process$", args="all")
rule("cs-psi", "CMDI", "critical", "csharp", ["ProcessStartInfo"], recv="new", kind="new", args="all")
rule("cs-psi-assign", "CMDI", "critical", "csharp", ["=FileName", "=Arguments"], kind="assign", args=[0], require_source=True)
rule("cs-file", "PATH", "high", "csharp", ["ReadAllText", "ReadAllBytes", "ReadAllLines", "OpenRead", "Open", "OpenText", "WriteAllText",
                                           "WriteAllBytes", "AppendAllText", "Delete", "Create", "ReadLines",
                                           "ReadAllTextAsync", "ReadAllBytesAsync", "WriteAllTextAsync", "WriteAllBytesAsync"],
     recv=r"^(System\.IO\.)?(File|Directory)$", args=[0])
rule("cs-file-move", "PATH", "high", "csharp", ["Copy", "Move", "Replace"], recv=r"^(System\.IO\.)?(File|Directory)$", args=[0, 1])
rule("cs-filestream", "PATH", "high", "csharp", ["FileStream", "StreamReader", "StreamWriter", "FileInfo"], recv="new", kind="new",
     args=[0], require_source=True)
rule("cs-physicalfile", "PATH", "high", "csharp", ["PhysicalFile"], recv="", args=[0])
rule("cs-httpclient", "SSRF", "high", "csharp", ["GetAsync", "GetStringAsync", "GetByteArrayAsync", "GetStreamAsync", "PostAsync",
                                                 "PutAsync", "DeleteAsync", "GetFromJsonAsync", "PostAsJsonAsync", "DownloadString",
                                                 "DownloadData", "DownloadFile", "OpenRead"],
     recv=r"(?i)client|http|web", args=[0])
rule("cs-webrequest", "SSRF", "high", "csharp", ["Create", "CreateHttp"], recv=r"^(Http)?WebRequest$", args=[0])
rule("cs-reflect-type", "REFLECT", "high", "csharp", ["GetType"], recv=r"(?i)^(system\.)?type$|assembly$", args=[0], require_source=True)          # 받은 이름의 타입을 찾아 만든다. obj.GetType() 은 인자가 없다
rule("cs-assembly-load", "REFLECT", "high", "csharp", ["Load", "LoadFrom", "LoadFile", "UnsafeLoadFrom", "LoadFromAssemblyPath", "LoadFromAssemblyName"], recv=r"(?i)^(system\.reflection\.)?assembly$|loadcontext", args=[0], require_source=True)
rule("cs-reflect-method", "REFLECT", "medium", "csharp", ["GetMethod", "GetRuntimeMethod", "InvokeMember"], args=[0], require_source=True)
rule("cs-redirect", "REDIRECT", "medium", "csharp", ["Redirect", "RedirectPermanent", "RedirectPreserveMethod"], recv=r"^(|Response)$",
     args=[0])
rule("cs-html-raw", "XSS", "high", "csharp", ["Raw"], recv=r"^(Html|@Html|IHtmlHelper)$", args=[0])
rule("cs-htmlstring", "XSS", "high", "csharp", ["HtmlString", "MarkupString"], recv="new", kind="new", args=[0])
rule("cs-content-html", "XSS", "high", "csharp", ["Content"], recv="", args=[0], code=r"text/html")
rule("cs-response-write", "XSS", "high", "csharp", ["WriteAsync", "Write"], recv=r"^(Response|HttpContext\.Response|context\.Response)$",
     args=[0])
rule("cs-binaryformatter", "DESER", "critical", "csharp", ["Deserialize", "UnsafeDeserialize"],
     recv=r"(?i)BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|formatter|bf$", args=[0])
rule("cs-json-typename", "DESER", "high", "csharp", ["DeserializeObject"], recv=r"^JsonConvert$", args=[0],
     if_file=r"TypeNameHandling\.(All|Auto|Objects|Arrays)")
rule("cs-xml-load", "XXE", "high", "csharp", ["Load", "LoadXml"], recv=r"(?i)doc|xml", args=[0],
     if_file=r"XmlResolver\s*=\s*new\s+XmlUrlResolver|DtdProcessing\s*=\s*DtdProcessing\.Parse|ProhibitDtd\s*=\s*false")
rule("cs-script", "CODE", "critical", "csharp", ["EvaluateAsync", "RunAsync", "Create"], recv=r"^CSharpScript$", args=[0])
rule("cs-weak-hash", "CONFIG", "low", "csharp", ["Create"], recv=r"^(MD5|SHA1|DES|RC2|TripleDES)$", args=[], always=True)
rule("cs-md5-new", "CONFIG", "low", "csharp", ["MD5CryptoServiceProvider", "SHA1CryptoServiceProvider", "DESCryptoServiceProvider",
                                               "SHA1Managed"], recv="new", kind="new", args=[], always=True)
rule("cs-weak-random", "CONFIG", "low", "csharp", ["Next", "NextBytes", "NextDouble"], recv=r"(?i)rand|rng|random|new Random\(",
     args=[], always=True, ctx=r"(?i)token|otp|secret|passw|nonce|salt|session|reset|verif|code|key|invite|coupon")
# --- Ruby
rule("rb-ar-sql", "SQLI", "critical", "ruby", ["where", "find_by_sql", "execute", "exec_query", "select_all", "select_one",
                                               "select_value", "select_values", "order", "reorder", "group", "having", "joins",
                                               "from", "pluck", "update_all", "delete_all", "count_by_sql", "find_by", "exists?",
                                               "select", "lock", "calculate", "not", "rewhere"],
     args=[0], concat=True)
rule("rb-ar-order", "SQLI", "high", "ruby", ["order", "reorder", "group", "pluck", "select", "from", "joins"], args=[0],
     require_source=True, direct_source_only=True)
rule("rb-system", "CMDI", "critical", "ruby", ["system", "exec", "spawn", "`", "popen", "capture2", "capture2e", "capture3",
                                               "popen2", "popen3", "pipeline"],
     recv=r"^(|Kernel|IO|Open3|Process)$", args="all")
rule("rb-file", "PATH", "high", "ruby", ["read", "open", "write", "readlines", "binread", "binwrite", "delete", "unlink",
                                         "foreach", "new", "rm", "rm_rf", "readlink"],
     recv=r"^(File|IO|FileUtils|Pathname|Dir)$", args=[0])
rule("rb-file-move", "PATH", "high", "ruby", ["rename", "copy", "cp", "cp_r", "mv", "ln", "ln_s", "copy_stream", "symlink", "link"], recv=r"^(File|IO|FileUtils)$", args=[0, 1])
rule("rb-glob", "PATH", "medium", "ruby", ["glob", "entries", "children", "each_child", "[]"], recv=r"^Dir$", args=[0], require_source=True)
rule("rb-send-file", "PATH", "high", "ruby", ["send_file", "send_data_file"], recv="", args=[0])
rule("rb-kernel-open", "CMDI", "high", "ruby", ["open"], recv="", args=[0], require_source=True)
rule("rb-ssrf", "SSRF", "high", "ruby", ["get", "post", "put", "delete", "get_response", "post_form", "open", "head", "patch",
                                         "request", "start"],
     recv=r"(?i)^(Net::HTTP|URI|HTTParty|Faraday|RestClient|Excon|HTTP|Typhoeus|open-uri|OpenURI)$", args=[0])
rule("rb-redirect", "REDIRECT", "medium", "ruby", ["redirect_to"], recv="", args=[0])
rule("rb-raw", "XSS", "high", "ruby", ["raw"], recv="", args=[0])
rule("rb-html-safe", "XSS", "high", "ruby", ["html_safe"], recv=r".", args=[], recv_arg=True)
rule("rb-render-inline", "SSTI", "critical", "ruby", ["render"], recv="", args="all", code=r"\binline\s*:")
rule("rb-erb", "SSTI", "critical", "ruby", ["ERB"], recv="new", kind="new", args=[0])
rule("rb-marshal", "DESER", "critical", "ruby", ["load", "restore"], recv=r"^Marshal$", args=[0])
rule("rb-yaml", "DESER", "high", "ruby", ["load", "unsafe_load", "load_documents"], recv=r"^(YAML|Psych)$", args=[0],
     nocode=r"permitted_classes|safe_load")
rule("rb-eval", "CODE", "critical", "ruby", ["eval", "instance_eval", "class_eval", "module_eval", "instance_exec"], args=[0])
rule("rb-send", "REFLECT", "high", "ruby", ["send", "public_send", "__send__", "try"], args=[0], require_source=True)
rule("rb-constantize", "REFLECT", "high", "ruby", ["constantize", "safe_constantize"], recv=r".", args=[], recv_arg=True)
rule("rb-weak-hash", "CONFIG", "low", "ruby", ["hexdigest", "digest", "new", "base64digest"], recv=r"(Digest::)?(MD5|SHA1)$", args=[],
     always=True)
sanitizer("rb-sanitize", "ruby", ["sanitize", "strip_tags", "h", "html_escape", "escape_html", "ERB::Util.html_escape"], {"XSS"})
sanitizer("rb-quote", "ruby", ["quote", "sanitize_sql", "sanitize_sql_array", "sanitize_sql_like", "connection.quote"], {"SQLI"})
sanitizer("rb-shellescape", "ruby", ["shellescape", "escape", "shelljoin"], {"CMDI"}, recv=r"(?i)^(Shellwords|)$|shell")
sanitizer("rb-basename", "ruby", ["basename", "extname"], {"PATH", "LFI"}, recv=r"^File$")
sanitizer("cs-htmlencode", "csharp", ["HtmlEncode", "Encode", "JavaScriptStringEncode", "UrlEncode"], {"XSS"},
          recv=r"(?i)HttpUtility|WebUtility|HtmlEncoder|Encoder|AntiXss")
sanitizer("cs-getfilename", "csharp", ["GetFileName", "GetFileNameWithoutExtension", "GetExtension"], {"PATH", "LFI"}, recv=r"^(System\.IO\.)?Path$")
sanitizer("cs-islocalurl", "csharp", ["IsLocalUrl"], {"REDIRECT"})
sanitizer("go-base", "go", ["Base", "Ext"], {"PATH", "LFI"}, recv=r"^(filepath|path)$")
# filepath.Clean(x) 는 앞쪽 ../ 를 그대로 둔다 (Clean("../../etc") == "../../etc") — 검증이 아니다. 루트를 붙여 정리하는 관용구만 안전:
# Clean("/" + x) · Clean(filepath.Join("/", x)). 그 밖에는 securejoin.SecureJoin.
sanitizer("go-clean-rooted", "go", ["Clean"], {"PATH", "LFI"}, recv=r"^(filepath|path)$",
          text=r"""Clean\(\s*(?:["`]/["`]\s*\+|(?:filepath|path)\.Join\(\s*["`]/["`]\s*,)""")
sanitizer("go-securejoin", "go", ["SecureJoin"], {"PATH", "LFI"})
sanitizer("go-html-escape", "go", ["EscapeString", "HTMLEscapeString", "HTMLEscaper", "QueryEscape", "PathEscape"], {"XSS"},
          recv=r"^(html|template|url)$")
sanitizer("go-atoi", "go", ["Atoi", "ParseInt", "ParseUint", "ParseFloat", "ParseBool"], NUMERIC, recv=r"^strconv$")
sanitizer("cs-parse", "csharp", ["Parse", "TryParse"], NUMERIC, recv=r"^(int|long|Int32|Int64|Guid|decimal|double)$")

# ======================================================================== C / C++ (extract_native.py)
# 정밀도 우선: 명령 실행·형식 문자열·경로는 값이 파라미터/외부 입력에서 올 때만 남는다 (전역·출처 모를 값은 역추적에서 버린다).
# '!이름' 은 추출기가 구문 문맥(고정 크기 지역 배열, sizeof, 앞선 길이 검사)을 확인한 뒤 남긴 가상 호출이다.
rule("c-system", "CMDI", "critical", "c", ["system", "popen", "_popen", "_wsystem", "_wpopen", "wordexp"], recv="", args=[0])
rule("c-exec-path", "CMDI", "critical", "c", ["execl", "execlp", "execle", "execv", "execvp", "execve", "execvpe", "_execl",
                                              "_execlp", "_execv", "_execvp", "_spawnl", "_spawnlp", "_spawnv", "_spawnvp"],
     recv="", args=[0])
# 셸을 거치는 exec: execl("/bin/sh", "sh", "-c", cmd, NULL) → 모든 인자가 명령문
rule("c-exec-shell", "CMDI", "critical", "c", ["execl", "execlp", "execle", "execv", "execvp", "execve", "execvpe"], recv="",
     args="all", code=r"exec[a-z]{1,3}\(\s*\"(?:/bin/|/usr/bin/)?(?:ba|da|z|k)?sh\"")
rule("c-posix-spawn", "CMDI", "critical", "c", ["posix_spawn", "posix_spawnp"], recv="", args=[1])
rule("c-win-exec", "CMDI", "critical", "c", ["WinExec"], recv="", args=[0])
rule("c-win-createprocess", "CMDI", "critical", "c", ["CreateProcess", "CreateProcessA", "CreateProcessW", "CreateProcessAsUser",
                                                      "CreateProcessAsUserA", "CreateProcessAsUserW"], recv="", args=[0, 1])
rule("c-win-shellexecute", "CMDI", "critical", "c", ["ShellExecute", "ShellExecuteA", "ShellExecuteW"], recv="", args=[2, 3])
rule("c-format", "FORMAT", "high", "c", ["!format"], recv="", args=[0],
     detail="printf 계열의 형식 인자가 리터럴이 아님 (%n/%s 로 메모리 읽기·쓰기)")
rule("c-gets", "MEMORY", "critical", "c", ["!gets"], recv="", args=[0], detail="gets(): 길이 제한 없는 입력 (항상 오버플로 가능)")
rule("c-scanf-unbounded", "MEMORY", "high", "c", ["!scanf-unbounded"], recv="", args=[0],
     detail="scanf 계열 %s / %[ 에 폭 지정 없음 (길이 제한 없는 입력)")
rule("c-strcpy-fixed", "MEMORY", "high", "c", ["!strcpy-fixed"], recv="", args=[0],
     detail="길이 검사 없이 고정 크기 지역 배열로 strcpy/strcat")
rule("c-sprintf-fixed", "MEMORY", "high", "c", ["!sprintf-fixed"], recv="", args="all",
     detail="고정 크기 지역 배열로 sprintf: 길이 제한 없는 %s")
rule("c-memcpy-size", "MEMORY", "high", "c", ["!memcpy-fixed"], recv="", args="all",
     detail="고정 크기 지역 배열에 쓰는 크기가 sizeof/상수가 아니고 상한 검사가 없음")
rule("c-alloca", "MEMORY", "medium", "c", ["alloca", "_alloca", "__builtin_alloca"], recv="", args=[0], require_source=True)
rule("c-vla", "MEMORY", "medium", "c", ["!vla"], recv="", args=[0], require_source=True,
     detail="가변 길이 배열(VLA)의 크기가 외부 입력에서 옴 (스택 소진/오버플로)")
rule("c-alloc-mul", "MEMORY", "medium", "c", ["!alloc-mul"], recv="", args=[0], require_source=True,
     detail="할당 크기 곱셈(a*b)에 넘침 검사가 없음 (정수 오버플로 → 작은 버퍼)")
rule("c-alloc-len-mul", "MEMORY", "medium", "c", ["!alloc-len-mul"], recv="", args=[], always=True, local_proof=True,
     detail="문자열 길이 × sizeof 를 넘침 검사 없이 할당 크기로 — 곱이 넘치면 작은 버퍼에 원래 길이만큼 쓴다 (CWE-190)")
rule("c-priv-drop-unchecked", "AUTH", "high", "c", ["!priv-unchecked"], recv="", args=[], always=True, local_proof=True,
     detail="권한을 내리는 호출(setuid/setgid/chroot 등)의 반환값을 확인하지 않음 — 실패해도 높은 권한으로 계속 실행 (CWE-273)")
rule("c-loop-le-sizeof", "MEMORY", "high", "c", ["!loop-le-sizeof"], recv="", args=[], always=True, local_proof=True,
     detail="for 반복 조건이 i <= sizeof(지역 배열) — 마지막 반복에서 배열 끝을 한 칸 넘어 읽거나 씀 (off-by-one)")
rule("c-use-after-free", "MEMORY", "high", "c", ["!use-after-free"], recv="", args=[], always=True, local_proof=True,
     detail="해제한 포인터를 재대입 없이 역참조 (use-after-free)")
rule("c-double-free", "MEMORY", "high", "c", ["!double-free"], recv="", args=[], always=True, local_proof=True,
     detail="같은 포인터를 재대입 없이 두 번 해제 (double free)")
rule("c-file", "PATH", "high", "c", ["fopen", "fopen64", "freopen", "open", "open64", "creat", "unlink", "remove", "opendir",
                                     "mkdir", "rmdir", "chmod", "chown", "truncate", "_wfopen", "_open", "_unlink",
                                     "CreateFile", "CreateFileA", "CreateFileW", "DeleteFile", "DeleteFileA", "DeleteFileW"],
     recv="", args=[0], require_source=True)
rule("c-file2", "PATH", "high", "c", ["rename", "symlink", "link", "MoveFile", "MoveFileA", "MoveFileW", "CopyFile", "CopyFileA",
                                      "CopyFileW"], recv="", args=[0, 1], require_source=True)
rule("c-file-at", "PATH", "high", "c", ["openat", "unlinkat", "mkdirat", "fopen_s", "_wfopen_s"], recv="", args=[1],
     require_source=True)
rule("c-fstream", "PATH", "high", "c", ["ifstream", "ofstream", "fstream"], recv="new", kind="new", args=[0], require_source=True)
sanitizer("c-basename", "c", ["basename"], {"PATH", "LFI"})
sanitizer("c-num", "c", ["atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtoull", "strtod", "strtof", "atof", "stoi",
                         "stol", "stoul", "stoll", "stoull", "stod", "stof", "cast:int"], NUMERIC | {"FORMAT"})

# ======================================================================== 공개 룰셋 일괄 변환 규칙 (생성 파일)
# CodeQL models-as-data / .qll sink 모델 → sinks_codeql.py, Semgrep security 규칙 → sinks_semgrep.py (기존 규칙 뒤에 등록: 같은 줄은 기존 규칙 우선)
from .sinks_codeql import register as _register_codeql  # noqa: E402
from .sinks_semgrep import register as _register_semgrep  # noqa: E402

_register_codeql(rule, sanitizer)
_register_semgrep(rule, sanitizer)

# 흔한 메서드 이름(generate/writerow/recv/scan/flush/hash/Run/Where …)만 보는 가져온 규칙은 원래 특정 라이브러리 전용이다
# → 그 라이브러리를 실제로 쓰는 파일에서만 적용 (자작 벤치: bcrypt.hash 를 argon2 규칙이 P1 로 보고)
_LIB_GATES = {
    "sg-go-code-1": r"github\.com/robertkrimen/otto",
    "sg-go-sqli-11": r"github\.com/go-pg/pg", "sg-go-sqli-12": r"github\.com/go-pg/pg",
    "sg-go-sqli-13": r"gorm\.io/gorm|github\.com/jinzhu/gorm",
    "sg-go-ssrf-1": r"\"net/http\"",
    "sg-java-cmdi-4": r"new\s+Socket\s*\(",
    "sg-java-deser-3": r"enableDefaultTyping|activateDefaultTyping|JsonTypeInfo\.Id\.(CLASS|MINIMAL_CLASS)",
    "sg-js-ssrf-4": r"""(require\(\s*|from\s+)['"]wkhtmlto(image|pdf)['"]""",
    "sg-py-code-5": r"(?m)^\s*(import\s+csv|from\s+csv\s+import)",
    "sg-py-deser-5": r"multiprocessing",
    "sg-py-nosqli-1": r"boto3|dynamodb",
    "sg-py-sqli-6": r"asyncpg", "sg-py-sqli-7": r"asyncpg", "sg-py-sqli-8": r"asyncpg",
    "sg-py-sqli-9": r"sqlalchemy",
    "sg-py-xss-6": r"markupsafe|\bMarkup\b",
    "sg-cs-xpath-1": r"System\.Xml",
}
_SQL_TEXT = (r"(?i)\b(select\s|insert\s+into\b|update\s+\w+\s+set\b|delete\s+from\b|create\s+table\b|alter\s+table\b|"
             r"drop\s+table\b|where\s|order\s+by\b|values\s*\()")
for _r in list(_R):
    if _r["id"] in _LIB_GATES and not _r.get("if_file"):
        _r["if_file"] = _LIB_GATES[_r["id"]]
    if _r["id"] == "sg-go-sqli-14":
        _r["args"], _r["concat"] = [0], True         # 바인딩 인자($1, ?)까지 보던 변환 결과 → 쿼리 문자열 조립만
        if "WriteString" in _r["names"]:             # 원본은 'SQL 문이 든 문자열' 조건이 있다 (변환 때 누락) — 없으면 모든 버퍼 쓰기가 걸린다
            _r["names"] = set(_r["names"]) - {"WriteString"}
            _R.append({**_r, "id": "sg-go-sqli-14-ws", "names": {"WriteString"}, "ctx": _SQL_TEXT})
    if _r["id"] == "sg-go-sqli-16" and not _r.get("ctx"):
        _r["ctx"] = _SQL_TEXT                        # 원본(string-formatted-query)의 SQL 문 조건. 없으면 fmt.Fprintf 가 전부 SQL 자리가 된다
    if _r["id"].startswith("sg-go-sqli") and not _r["id"].endswith("-ctx") and list(_r.get("args") or []) in ([0], [0, 1]):
        # database/sql 의 ...Context(ctx, query, args...) 는 쿼리가 1번 인자 (0번 ctx 를 쿼리로 보던 오탐)
        _ctxn = {n for n in _r["names"] if n.endswith("Context")}
        if _ctxn:
            _R.append({**_r, "id": _r["id"] + "-ctx", "names": _ctxn, "args": [1], "concat": True})
            _r["names"] = set(_r["names"]) - _ctxn
    if _r["id"] == "sg-go-code-3":
        _r["names"] = set()                          # exec.Command("sh","-c",x) 는 go-exec(CMDI) 와 중복
    if _r["id"] == "sg-ts-config-3":
        _r["ctx"] = r"""cors\s*:\s*true|origin\s*:\s*(true|['"`]\*['"`])"""   # 원본 규칙의 cors:true 조건 (변환 때 누락)
    if _r["id"] == "sg-py-code-5":
        _r["sev"] = "low"            # CSV 수식 인젝션: 실행 영향이 클라이언트(스프레드시트)에 한정
