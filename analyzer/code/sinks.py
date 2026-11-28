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

import re
from pathlib import Path

import yaml

CATEGORIES = {
    "SQLI": "SQL Injection",
    "NOSQLI": "NoSQL Injection",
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
rule("java-ser-utils", "DESER", "critical", "java", ["deserialize"], recv=r"(?i)SerializationUtils|serializer|SerialUtil")
rule("java-kryo", "DESER", "high", "java", ["readObject", "readClassAndObject"], recv=r"(?i)kryo|hessian|input|^in$")
rule("java-jackson-typing", "DESER", "high", "java", ["enableDefaultTyping", "activateDefaultTyping",
                                                      "enableDefaultTypingAsProperty"], always=True)
rule("java-xxe-dom", "XXE", "high", "java", ["parse"], recv=r"(?i)documentbuilder|builder|^db$|docbuilder|saxparser|parser|"
                                                          r"^sp$|xmlreader|reader",
     unless_file=r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_DTD|external-general-entities|"
                 r"setExpandEntityReferences\(false\)|SUPPORT_DTD|XMLConstants")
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
     recv="new", kind="new", args="all")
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
rule("java-entity-ok-xss", "XSS", "medium", "java", ["ok", "body"], recv=r"^ResponseEntity$|^ResponseEntity\.(ok|status)\(.*\)$",
     args=[0], require_source=True, noctx=r"(?i)Bean\(|Dto\(|DTO\(|Map\.of|List\.of|toJson|writeValueAsString")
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
rule("php-laravel-raw", "SQLI", "critical", "php", ["raw", "whereRaw", "orWhereRaw", "selectRaw", "orderByRaw",
                                                     "havingRaw", "groupByRaw", "fromRaw"])
rule("php-laravel-db", "SQLI", "critical", "php", ["select", "insert", "update", "delete", "statement", "unprepared"],
     recv=r"^DB$")
rule("php-qb-concat", "SQLI", "high", "php", ["where", "andWhere", "orWhere", "having", "andHaving", "orHaving",
                                               "orderBy", "addOrderBy", "groupBy", "or_where", "order_by", "like",
                                               "where_in", "join"], concat=True)
rule("php-orderby-input", "SQLI", "medium", "php", ["orderBy", "order_by", "orderByDesc", "sortBy"],
     args="all", direct_source_only=True)
rule("php-backtick", "CMDI", "critical", "php", ["`backtick`"], kind="shell", args="all")
rule("php-eval", "CODE", "critical", "php", ["eval", "assert"], recv="")
rule("php-create-function", "CODE", "critical", "php", ["create_function"], recv="", args="all")
rule("php-var-func", "CODE", "high", "php", name_re=r"^\$\w+$", recv="", args="all")
rule("php-callback", "CODE", "high", "php", ["call_user_func", "call_user_func_array"], recv="")
rule("php-preg-e", "CODE", "high", "php", ["preg_replace"], recv="", args=[1, 2], code=r"/[a-z]*e[a-z]*['\"]\s*,")
rule("php-xxe", "XXE", "high", "php", ["simplexml_load_string", "loadXML", "load", "simplexml_load_file"],
     args=[0], code=r"LIBXML_NOENT|LIBXML_DTDLOAD")
rule("php-ldap", "LDAP", "high", "php", ["ldap_search", "ldap_list", "ldap_read"], recv="", args=[2])
rule("php-xpath", "XPATH", "high", "php", ["query", "evaluate", "xpath"], recv=r"(?i)xpath|dom|xml|\)$", concat=True)
rule("php-laravel-download", "PATH", "high", "php", ["download", "file", "streamDownload"], recv=r"response\(\)|Response")
rule("php-storage", "PATH", "medium", "php", ["get", "download", "delete", "put", "readStream", "path"],
     recv=r"^Storage$|Storage::disk")
rule("php-symfony-file", "PATH", "high", "php", ["BinaryFileResponse"], recv="new", kind="new")
rule("php-symfony-process", "CMDI", "critical", "php", ["fromShellCommandline"], recv=r"Process")
rule("php-symfony-process-new", "CMDI", "high", "php", ["Process"], recv="new", kind="new", args="all")
rule("php-dyn-new", "REFLECT", "medium", "php", name_re=r"^\$", recv="new", kind="new", args="all",
     always=True)
rule("php-include", "LFI", "critical", "php", ["include", "require"], kind="include")
rule("php-file", "PATH", "high", "php", ["file_get_contents", "fopen", "readfile", "file", "unlink",
                                          "file_put_contents", "copy", "rename", "opendir", "scandir",
                                          "highlight_file", "show_source", "parse_ini_file", "fpassthru", "rmdir",
                                          "mkdir", "simplexml_load_file"], recv="", nocode=r"php://input")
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
rule("php-guzzle", "SSRF", "high", "php", ["get", "post", "put", "delete", "patch", "request", "getAsync",
                                            "postAsync", "requestAsync"], recv=r"(?i)(client|guzzle|http)",
     args=[0, 1])
rule("php-unserialize", "DESER", "critical", "php", ["unserialize"], recv="", nocode=r"allowed_classes['\"]?\s*=>\s*false")
rule("php-header-location", "REDIRECT", "medium", "php", ["header"], recv="", code=r"(?i)location")
rule("php-redirect", "REDIRECT", "medium", "php", ["redirect", "away"], args="all")
rule("php-echo", "XSS", "medium", "php", ["echo", "print"], kind="output", args="all", require_source=True)
rule("php-printf", "XSS", "medium", "php", ["printf", "vprintf", "print_r"], recv="", args="all", require_source=True)
rule("php-symfony-response", "XSS", "medium", "php", ["Response"], recv="new", kind="new", require_source=True)

# ====================================================================== Python
rule("py-execute", "SQLI", "critical", "python", ["execute", "executemany", "executescript", "exec_driver_sql",
                                                  "mogrify"],
     recv=r"(?i)(cur|curs|crsr|cursor|conn|connection|db|session|engine|con|c|database|cr)$|cursor\(\)|connection|"
          r"get_connection\(|^(Session|Connection|Cursor|Engine|AsyncSession)$")
rule("py-asyncpg", "SQLI", "critical", "python", ["fetch", "fetchrow", "fetchval", "fetch_all", "fetch_one",
                                                  "fetch_val", "execute_query", "execute_sql", "execute_many"],
     recv=r"(?i)(conn|connection|pool|db|database|client|session)$|get_connection\(.*\)$|connections\.get\(.*\)$")
rule("py-django-raw", "SQLI", "critical", "python", ["raw"], recv=r"(?i)objects|manager|queryset|\)$", args=[0])
rule("py-django-extra", "SQLI", "critical", "python", ["extra"], recv=r"(?i)objects|manager|queryset|\)$", args=[],
     kw=["where", "select", "tables", "order_by"])
rule("py-django-rawsql", "SQLI", "critical", "python", ["RawSQL"], args=[0])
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
rule("py-os-system", "CMDI", "critical", "python", ["system", "popen", "popen2", "popen3", "spawnl", "execl",
                                                     "execv", "execvp"], recv=r"^os$")
rule("py-subprocess", "CMDI", "critical", "python", ["call", "run", "Popen", "check_output", "check_call",
                                                      "getoutput", "getstatusoutput"], recv=r"^(subprocess|sp)$", py_shell=True)
rule("py-asyncio-shell", "CMDI", "critical", "python", ["create_subprocess_shell"], recv=r"^(asyncio|)$")
rule("py-asyncio-exec", "CMDI", "high", "python", ["create_subprocess_exec"], recv=r"^(asyncio|)$", args="all",
     py_shell=True)
rule("py-eval", "CODE", "critical", "python", ["eval", "exec", "compile"], recv="")
rule("py-reflect", "REFLECT", "medium", "python", ["getattr", "__import__", "import_module"],
     recv=r"^(|importlib)$", args="all")
rule("py-pickle", "DESER", "critical", "python", ["loads", "load", "Unpickler"],
     recv=r"^(pickle|cPickle|_pickle|dill|marshal|shelve|jsonpickle)$")
rule("py-jsonpickle", "DESER", "critical", "python", ["decode"], recv=r"^jsonpickle$")
rule("py-yaml", "DESER", "high", "python", ["load", "load_all", "unsafe_load"], recv=r"^yaml$",
     nocode=r"SafeLoader|safe_load|CSafeLoader")
rule("py-torch", "DESER", "high", "python", ["load"], recv=r"^(torch|joblib)$", nocode=r"weights_only\s*=\s*True")
rule("py-pandas-pickle", "DESER", "high", "python", ["read_pickle"], recv=r"^(pd|pandas)$")
rule("py-np-load", "DESER", "high", "python", ["load"], recv=r"^(np|numpy)$", code=r"allow_pickle\s*=\s*True")
rule("py-lxml", "XXE", "high", "python", ["fromstring", "parse", "XML"], recv=r"(?i)^lxml", nocode=r"resolve_entities\s*=\s*False")
rule("py-xml-entities", "XXE", "high", "python", ["fromstring", "parse", "XML", "XMLParser"], code=r"resolve_entities\s*=\s*True|load_dtd\s*=\s*True")
rule("py-imagemath", "CODE", "critical", "python", ["eval", "unsafe_eval", "lambda_eval"], recv=r"^ImageMath$")
rule("py-weak-random", "CONFIG", "low", "python", ["random", "randint", "randrange", "choice", "choices", "shuffle", "sample",
                                                     "uniform", "getrandbits", "normalvariate", "gauss", "triangular", "betavariate",
                                                     "expovariate", "gammavariate", "lognormvariate", "vonmisesvariate", "paretovariate",
                                                     "weibullvariate", "randbytes"],
     recv=r"^(random|rnd|np\.random|numpy\.random)$", nocode=r"SystemRandom|secrets\.", always=True)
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
                                              "rmdir", "touch", "iterdir", "rename", "replace"],
     recv=r"(?i)Path\(|path|/|^(p|fp|f|target|dest|file)\w*$", args=[], recv_arg=True)
rule("py-aiofiles", "PATH", "high", "python", ["open"], recv=r"^(aiofiles|io|codecs)$")
rule("py-filestorage", "PATH", "high", "python", ["save"], recv=r"(?i)(file|upload|^f$|storage|attachment|image|img)\w*$")
rule("py-markup", "XSS", "medium", "python", ["Markup", "mark_safe", "SafeString"], recv=r"^(|markupsafe|flask|django\.utils\.safestring|jinja2)$")
rule("py-html-response", "XSS", "medium", "python", ["HttpResponse", "HTMLResponse", "make_response", "Response"],
     args=[0], require_source=True, concat=True)
rule("py-requests", "SSRF", "high", "python", ["get", "post", "put", "delete", "patch", "head", "options"],
     recv=r"(?i)(^|\.)_?(requests|httpx|sess|session|s|client|http|aiohttp|ac|aclient|async_client|http_client|"
          r"urllib3|pool|pool_manager)$|^(Session|Client|AsyncClient|PoolManager|ClientSession)$")
rule("py-requests-req", "SSRF", "high", "python", ["request"], recv=r"(?i)(requests|httpx|session|client|http)",
     args=[1])
rule("py-urlopen", "SSRF", "high", "python", ["urlopen", "urlretrieve", "Request"], recv=r"(?i)^(urllib.*|request|)$")
rule("py-open", "PATH", "high", "python", ["open"], recv="")
rule("py-file-ops", "PATH", "high", "python", ["remove", "unlink", "rmtree", "copy", "copyfile", "move", "listdir",
                                                "rename"], recv=r"^(os|shutil)$")
# 존재/속성 확인 (파일 존재 여부 노출 · 경로 탐색) — 낮은 심각도
rule("py-path-probe", "PATH", "low", "python", ["exists", "isfile", "isdir", "getsize", "getmtime", "stat", "access", "lstat",
                                                "scandir", "walk", "glob", "mkdir", "makedirs"],
     recv=r"^(os|os\.path|path|glob|shutil)$", args=[0])
rule("py-pathlib-probe", "PATH", "low", "python", ["exists", "is_file", "is_dir", "stat", "glob", "rglob", "mkdir",
                                                   "lstat", "samefile", "chmod", "symlink_to"],
     recv=r"(?i)Path\(|path|/|^(p|fp|f|target|dest|file)\w*$", args=[], recv_arg=True)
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
rule("js-mongo-where", "NOSQLI", "high", "js", ["find", "findOne", "aggregate", "countDocuments", "updateOne",
                                                "updateMany", "deleteOne", "deleteMany", "$where", "where"],
     code=r"\$where")
rule("js-mongo-input", "NOSQLI", "medium", "js", ["find", "findOne", "findOneAndUpdate", "findOneAndDelete",
                                                  "aggregate", "updateOne", "updateMany", "deleteOne", "deleteMany",
                                                  "countDocuments", "findById", "where"],
     recv=r"(?i)^[A-Z]\w*$|model|collection|coll$|db\.|repo|^this\.\w*(model|repo)", args=[0])
rule("js-spawn-shell", "CMDI", "critical", "js", ["spawn", "spawnSync", "execFile", "execFileSync"],
     recv=r"(?i)^(|child_?process|cp|childProcess|child|proc)$",
     code=r"shell\s*:\s*true|['\"](sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh|/bin/sh|/bin/bash)['\"]", args="all")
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
rule("js-res-send", "XSS", "medium", "js", ["send", "write", "end"], recv=r"(?i)^(res|response|reply|resp)$", args=[0],
     require_source=True)
rule("js-assign-html", "XSS", "medium", "js", ["=innerHTML", "=outerHTML", "=dangerouslySetInnerHTML", "=srcdoc"],
     kind="assign")
rule("js-insert-html", "XSS", "medium", "js", ["insertAdjacentHTML"], args=[1])
rule("js-ctx-body", "XSS", "medium", "js", ["=body"], recv=r"^(ctx|this|context)$", kind="assign", concat=True)
rule("js-location-assign", "REDIRECT", "medium", "js", ["=href", "=location"], recv=r"(?i)location|window|document|^$",
     kind="assign")
rule("js-location-call", "REDIRECT", "medium", "js", ["assign", "replace"], recv=r"(?i)^(window\.)?location$")
rule("js-window-open", "REDIRECT", "low", "js", ["open"], recv=r"^window$", require_source=True)
rule("js-next-redirect", "REDIRECT", "medium", "js", ["redirect", "permanentRedirect"], recv=r"^(NextResponse|)$")
rule("js-function", "CODE", "critical", "js", ["Function"], recv="new", kind="new", args="all")
rule("js-vm", "CODE", "critical", "js", ["runInNewContext", "runInThisContext", "runInContext", "compileFunction"],
     recv=r"^vm$")
rule("js-require", "REFLECT", "medium", "js", ["require", "import"], recv="")
rule("js-axios", "SSRF", "high", "js", ["get", "post", "put", "delete", "patch", "head", "request", "options"],
     recv=r"(?i)(axios|http|https|httpService|client|api|request|got|superagent|needle|instance|undici|fetch)\w*$|"
          r"^(api|http|svc|client)[A-Z0-9_]\w*$")
rule("js-jwt-jku-fetch", "SSRF", "high", "js", ["fetch", "get", "request", "axios", "got"], kind=None,
     ctx=r"(?i)\.(jku|x5u)\b", always=True)
rule("js-jwt-literal-secret", "CONFIG", "medium", "js", ["sign", "verify"], recv=r"(?i)^jwt$|jsonwebtoken|^jws$",
     ctx=r"(?m)^\s*[\"'`][^\"'`\s]{1,}[\"'`]\s*$", always=True)
rule("js-ssh-exec", "CMDI", "critical", "js", ["exec", "execCommand", "shell", "spawn"],
     recv=r"(?i)ssh|conn|client|session|remote", args=[0], require_source=True)
rule("js-weak-hash-fn", "CONFIG", "low", "js", ["md5", "sha1", "MD5", "SHA1"], recv="", code=r"(?i)pass|pwd|secret", always=True)
rule("js-shell-file-read", "PATH", "high", "js", ["exec", "execSync", "spawn", "execFile"], code=r"""['"`]\s*(cat|type|more|head|tail)\s""",
     require_source=True)
rule("js-shell-wrapper", "CMDI", "critical", "js", ["sh", "shell", "shellExec", "execSh", "execa", "execaSync", "execaCommand",
                                                   "execaCommandSync", "exec_sh", "runCommand", "cmd", "spawnSync"], args=[0], concat=True)
rule("js-shelljs", "CMDI", "critical", "js", ["exec"], recv=r"(?i)^(shell|shelljs|sh|\$)$", args=[0], concat=True)
rule("js-fetch", "SSRF", "high", "js", ["fetch", "axios", "got", "request", "needle"], recv="")
rule("js-fs2", "PATH", "high", "js", ["copyFile", "copyFileSync", "rename", "renameSync", "link", "symlink", "cp", "cpSync"],
     recv=r"(?i)^(fs|fsp|fse|fsExtra|promises|fs\.promises|)$", args=[0, 1])
rule("js-fs", "PATH", "high", "js", ["readFile", "readFileSync", "createReadStream", "writeFile", "writeFileSync",
                                      "createWriteStream", "appendFile", "appendFileSync", "unlink", "unlinkSync",
                                      "readdir", "readdirSync", "rm", "rmSync", "access", "stat", "open", "openSync",
                                      "readJson", "readJSON", "outputFile", "remove", "rmdir", "rmdirSync", "existsSync"],
     recv=r"(?i)^(fs|fsp|fse|fsExtra|promises|fs\.promises|file_?system|fsModule|nodeFs|)$", args=[0])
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
     kind=None, ctx=r"(?i)sdcard|getExternal|Environment\.|CONTEXT_IGNORE_SECURITY|\.apk|\.dex|\.jar", always=True)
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
rule("java-redos-str", "DOS", "medium", "java", ["matches", "replaceAll", "replaceFirst", "split"], args=[0], require_source=True)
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
rule("js-proto-assign", "PROTO", "medium", "js", ["=[]"], kind="assign", args="all", require_source=True)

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
     recv=r"^(new|Math|java\.lang\.Math|ThreadLocalRandom\.current\(\)|.*\.Random\(\)|new java\.util\.Random\(\))$",
     nocode=r"SecureRandom", always=True)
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
rule("js-jwt-secret", "AUTH", "medium", "js", ["verify", "sign"], recv=r"^(jwt|jsonwebtoken)$", code=r",\s*['\"][^'\"]{3,}['\"]",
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
                     "php-guzzle", "py-requests", "py-requests-req", "py-urlopen", "js-axios", "js-fetch", "java-okhttp"}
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

_CONCAT = {
    # Kotlin 문자열 템플릿("$x", "${x}")도 결합으로 본다 (Kotlin 은 Java 규칙 공유)
    "java": re.compile(r"\+|String\.format|\.append\(|\.formatted\(|\"[^\"]*\$\{?[A-Za-z_]"),
    "swift": re.compile(r"\+|\\\(|String\(format:|\.appending\("),
    "js": re.compile(r"\+|\$\{|\.concat\(|util\.format"),
    "python": re.compile(r"\+|%|\.format\(|^[fF][\"']|^[rR]?[fF][\"']|\.join\("),
    "php": re.compile(r"\.\s*\$|\$\w+.*[\"']|[\"'][^\"']*\$\w+|sprintf|\{\$|\.\s*\w+\("),
}

# ==================================================================== sanitizer
NUMERIC = {"SQLI", "NOSQLI", "CMDI", "PATH", "LFI", "SSRF", "XSS", "CODE", "REDIRECT", "SSTI", "REFLECT"}


def sanitizer(id, fam, names, cats, recv=None, text=None):
    SANITIZERS.append({"id": id, "fam": fam, "names": set(names), "cats": set(cats), "recv": recv, "text": text})


sanitizer("swift-num", "swift", ["Int", "Int64", "Int32", "Double", "Float", "Bool", "UUID", "UInt"], NUMERIC)
sanitizer("swift-bind", "swift", ["sqlite3_bind_text", "sqlite3_bind_int"], {"SQLI"})
sanitizer("swift-path", "swift", ["lastPathComponent", "standardizedFileURL"], {"PATH"})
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
sanitizer("java-filename", "java", ["getName", "getBaseName"], {"PATH", "LFI"}, recv=r"^FilenameUtils$")
sanitizer("java-urlencode-header", "java", ["encode"], {"HEADER"}, recv=r"^(java\.net\.)?URLEncoder$")
sanitizer("java-path-filename", "java", ["getFileName"], {"PATH", "LFI"}, recv=r"(?i)Paths\.get\(|Path\.of\(|path$")
sanitizer("php-num", "php", ["intval", "floatval", "boolval", "abs", "cast:int", "cast:integer", "cast:float",
                             "cast:double", "cast:bool", "cast:boolean", "settype"], NUMERIC)
sanitizer("php-filter-int", "php", ["filter_var", "filter_input"], NUMERIC,
          text=r"FILTER_VALIDATE_INT|FILTER_SANITIZE_NUMBER_INT|FILTER_VALIDATE_FLOAT")
sanitizer("php-sql-escape", "php", ["mysqli_real_escape_string", "mysql_real_escape_string", "pg_escape_string",
                                    "pg_escape_literal", "sqlite_escape_string", "quote", "escape", "escape_str",
                                    "real_escape_string", "esc_sql"], {"SQLI"})
sanitizer("php-shell", "php", ["escapeshellarg", "escapeshellcmd"], {"CMDI"})
sanitizer("php-wpdb-prepare", "php", ["prepare"], {"SQLI"}, recv=r"(?i)wpdb")
sanitizer("php-html", "php", ["htmlspecialchars", "htmlentities", "strip_tags", "esc_html", "esc_attr", "e",
                              "xss_clean", "html_escape"], {"XSS"})
sanitizer("php-basename", "php", ["basename"], {"PATH", "LFI"})
sanitizer("py-num", "python", ["int", "float", "bool", "UUID", "Decimal"], NUMERIC, recv=r"^(|uuid|decimal)$")
sanitizer("py-shell", "python", ["quote"], {"CMDI"}, recv=r"^(shlex|pipes)$")
sanitizer("py-sqla-builder", "python", ["select", "insert", "update", "delete", "where", "filter", "filter_by", "values",
                                        "order_by", "group_by", "join", "outerjoin", "having", "limit", "offset", "returning",
                                        "bindparams"], {"SQLI"}, recv=r"^(|sa|sqlalchemy|.*\)|stmt|query|q)$")
sanitizer("py-psycopg-ident", "python", ["Identifier", "Literal", "Placeholder"], {"SQLI"}, recv=r"^(sql|psycopg2\.sql)$")
sanitizer("py-html", "python", ["escape", "clean", "conditional_escape", "strip_tags"], {"XSS"},
          recv=r"^(html|markupsafe|bleach|django\.utils\.html|cgi|)$")
sanitizer("py-xpath-quote", "python", ["replace"], {"XPATH"}, text=r"replace\([^,]{1,8},\s*['\"](&apos;|&quot;|''|\\\\')")
sanitizer("py-basename", "python", ["basename", "secure_filename"], {"PATH", "LFI"}, recv=r"(?i)^(os\.path|path|werkzeug.*|)$")
sanitizer("js-num", "js", ["parseInt", "parseFloat", "Number", "floor", "ceil", "round", "trunc", "toInt", "isUUID"],
          NUMERIC, recv=r"^(|Number|Math|validator|_)$")
sanitizer("js-html", "js", ["escape", "escapeHtml", "encode", "sanitize", "sanitizeHtml", "xss", "filterXSS"],
          {"XSS"}, recv=r"(?i)^(|he|validator|DOMPurify|_|lodash|entities|xss|sanitizeHtml)$")
sanitizer("js-sql-escape", "js", ["escape", "escapeId", "format"], {"SQLI"},
          recv=r"(?i)^(mysql|connection|conn|pool|db|SqlString|sqlstring|pgFormat)$")
sanitizer("js-shell", "js", ["quote"], {"CMDI"}, recv=r"(?i)shell|shellQuote|^$")
sanitizer("js-basename", "js", ["basename"], {"PATH", "LFI"}, recv=r"^(path|)$")
sanitizer("js-dotdot-strip", "js", ["replace", "replaceAll"], {"PATH", "LFI"},
          text=r"normalize\([^)]*\)\s*\.\s*replace(All)?\(\s*/[^/]*\\.\\.")
sanitizer("js-nosql-string", "js", ["toString", "String"], {"NOSQLI"})
sanitizer("js-nest-pipe", "js", ["ParseIntPipe", "ParseFloatPipe", "ParseBoolPipe", "ParseUUIDPipe", "ParseEnumPipe"],
          NUMERIC)

# ================================================================== 인증 키워드
AUTH_WORDS += [r"auth(?!or)", r"login", r"logon", r"signin", r"sso", r"jwt", r"oauth", r"token(check|valid|filter|"
               r"interceptor|guard|auth|verif|middleware)", r"verifytoken", r"session(check|valid|required|auth|guard|"
               r"interceptor|filter)", r"permission", r"privilege", r"^roles?$", r"roles?(guard|check|required)",
               r"secured?$", r"security(filter|interceptor)", r"guard", r"protect", r"ensure(auth|login|logged)",
               r"islogged", r"verify(user|session)", r"credential", r"^acl", r"acl(check|filter|interceptor)",
               r"member(check|only)", r"admin(check|only|required)", r"passport", r"current_?user",
               r"get_?(current_?)?user\b", r"require_?(user|login|admin)", r"logged_?in", r"current_\w*user",
               r"verify_?(jwt|token|api_?key|signature)", r"get_token_header", r"api_?key_?(auth|check|header|required)",
               r"require_\w*(auth|login|user|token|role|admin)", r"is_?authenticated", r"bearer", r"authenticate"]
PUBLIC_WORDS += [r"^public$", r"permitall", r"allowanonymous", r"anonymous", r"skipauth", r"noauth", r"noLogin",
                 r"withoutauth", r"ignoreauth", r"allowany", r"optional_?auth", r"auth_?optional", r"maybe_?auth",
                 r"try_?auth", r"soft_?auth", r"authenticate\(\s*['\"](local|google|github|facebook|saml|kakao|naver)"]

_COMPILED: dict = {}


def _rx(p):
    if p not in _COMPILED:
        _COMPILED[p] = re.compile(p)
    return _COMPILED[p]


def auth_like(name: str) -> bool:
    n = (name or "").lower()
    if not n or n in ("authorization",):
        return False
    return any(_rx("(?i)" + w).search(n) for w in AUTH_WORDS) and not public_like(n)


def public_like(name: str) -> bool:
    n = (name or "").lower()
    return any(_rx("(?i)" + w).search(n) for w in PUBLIC_WORDS)


def load_custom_rules(rules_dir: Path) -> None:
    if not rules_dir.exists():
        return
    for f in sorted(rules_dir.glob("*.y*ml")):
        for r in yaml.safe_load(f.read_text(encoding="utf-8")) or []:
            t = r.get("type", "sink")
            if t == "sanitizer":
                sanitizer(r["id"], r["fam"], r["names"], r.get("cats", list(NUMERIC)), recv=r.get("recv"),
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
    return "js" if lang in ("typescript", "tsx", "javascript") else lang


def match_rules(call: dict, lang: str, recv_alts: list[str] | None = None) -> list[dict]:
    """recv_alts: 수신자의 다른 이름들 (변수 타입, import 된 모듈, FQN 축약). 하나라도 맞으면 매칭."""
    if recv_alts:
        seen, out = set(), []
        for rv in [call["recv"]] + [x for x in recv_alts if x and x != call["recv"]]:
            for r in match_rules({**call, "recv": rv}, lang):
                if r["id"] not in seen:
                    seen.add(r["id"])
                    out.append(r)
        order = {r["id"]: i for i, r in enumerate(_R)}
        return sorted(out, key=lambda r: order.get(r["id"], 0))
    fam = family(lang)
    out = []
    for r in _R:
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
        if r.get("code") and not _rx(r["code"]).search(call["code"]):
            continue
        if r.get("nocode") and _rx(r["nocode"]).search(call["code"]):
            continue
        ctx = call["code"] + " " + (call.get("_ctx") or "")
        if r.get("ctx") and not _rx(r["ctx"]).search(ctx):
            continue
        if r.get("noctx") and _rx(r["noctx"]).search(ctx):
            continue
        out.append(r)
    return out


_FN_LITERAL = re.compile(r"^\s*(async\s+)?(function\b|\([^()]*\)\s*(:\s*[\w<>\[\]]+\s*)?=>|[\w$]+\s*=>)")
_PY_SQLA = re.compile(r"^(select|insert|update|delete|union_all|union|sa\.\w+|sql\.SQL|sql\.Composed|session\.query|"
                      r"\w+\.query)\(")


def _concat_via_assign(fn: dict | None, a: dict, cre) -> bool:
    """인자가 변수 하나이고, 그 변수에 대입된 값이 문자열 조립이면 True (cond = "a='" + x + "'"; where(cond))"""
    if not fn or not cre:
        return False
    t = a.get("text", "").strip()
    if not re.match(r"^[\w$.]+$", t):
        return False
    for asg in (fn.get("assigns", {}).get(t) or fn.get("assigns", {}).get(t.lstrip("$")) or [])[:6]:
        if cre.search(asg.get("text", "")) and asg.get("idents"):
            return True
        # 빌더로 조립: q = sb.toString() / strIO.getvalue() / "".join(parts) ← sb.append(x) / strIO.write(x)
        m = re.match(r"^\s*([\w$]+)\.(toString|getvalue|getValue|build|str|join|toStr|value)\(\s*\)\s*$", asg.get("text", "")) or \
            re.match(r"^\s*['\"][^'\"]*['\"]\.join\(\s*([\w$]+)\s*\)\s*$", asg.get("text", ""))
        if m:
            b = m.group(1)
            if any(x.get("acc") and x.get("idents") for x in (fn.get("assigns", {}).get(b) or [])):
                return True
    return False


def sink_args(call: dict, r: dict, lang: str = "", fn: dict | None = None) -> list[int]:
    """룰이 검사하는 인자 중 외부 값이 들어갈 수 있는 인자의 인덱스. -2 = 수신자 자체 (Path(x).read_text())"""
    if r.get("always"):
        return [0] if call["args"] else [-1]
    fam = family(lang)
    args = call["args"]
    if r.get("py_shell"):
        shell = any(a.get("name") == "shell" and a.get("text", "").strip() == "True" for a in args)
        first = args[0]["text"].lstrip() if args else ""
        if not shell and first.startswith(("[", "(")) and not re.search(r"['\"](sh|bash|cmd|powershell|-c)['\"]", first):
            return []      # 리스트 인자 + shell=False: 셸 해석 없음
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
            if r.get("concat") and cre is not None and not cre.search(a["text"]) and not _concat_via_assign(fn, a, cre):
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
    (re.compile(r"secure_?filename|safe_?(path|join|filename|file_?name)|sanitiz\w*(path|file)|normaliz\w*_?path|validate_?path|"
                r"is_?safe_?path|clean_?(path|filename)", re.I), {"PATH", "LFI"}),
    (re.compile(r"(escape|quote)_?(shell|cmd|command|arg)\w*|sanitiz\w*(cmd|command|shell)", re.I), {"CMDI"}),
    (re.compile(r"escape_?(ldap|filter|dn)\w*|ldap_?escape\w*|escapeLDAP\w*", re.I), {"LDAP"}),
    (re.compile(r"escape_?xpath|xpath_?escape|sanitiz\w*xpath", re.I), {"XPATH"}),
    (re.compile(r"(safe|validate|whitelist|allowlist|sanitiz)\w*_?(url|redirect|host)", re.I), {"REDIRECT", "SSRF"}),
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
    return None


DISABLED_SANITIZERS: set = set()      # 추적기가 문맥상 무효라고 판단한 sanitizer (임시)
ESCAPE_ONLY = {"mysqli_real_escape_string", "real_escape_string", "mysql_real_escape_string", "mysql_escape_string", "addslashes",
               "escape_string", "escapeString", "pg_escape_string", "sqlite_escape_string", "escape", "escapeSql", "esc_sql"}


def is_sanitizer(call: dict, lang: str, cat: str) -> dict | None:
    if call.get("name") in DISABLED_SANITIZERS:
        return None
    fam = family(lang)
    for s in SANITIZERS:
        if s["fam"] not in (fam, "*") or call["name"] not in s["names"] or cat not in s["cats"]:
            continue
        if s["recv"] is not None and not _rx(s["recv"]).search(call.get("recv", "")):
            continue
        if s["text"] and not _rx(s["text"]).search(call.get("text", "")):
            continue
        return s
    return custom_sanitizer(call, cat)


def effective(expr: dict, lang: str, cat: str) -> tuple[list[str], list[str], list[dict]]:
    """sanitizer 를 거친 식별자를 제외한 (식별자, 외부입력, 거친 sanitizer 목록)."""
    calls = expr.get("calls")
    if not calls or cat in ("CUSTOM",):
        return list(expr.get("idents", [])), list(expr.get("sources", [])), []
    keep = list(expr.get("free", []))
    hit = []
    text = expr.get("text", "")
    san_texts = []
    for c in calls:
        s = is_sanitizer(c, lang, cat)
        if s:
            hit.append({"name": c["name"] + (" (사용자 정의 검증 · 이름 기반 추정)" if s.get("custom") else ""), "rule": s["id"],
                        "text": c["text"], "idents": c["idents"]})
            san_texts.append(c["text"])
            text = text.replace(c["text"], "")
    for c in calls:
        if any(c["text"] == st for st in san_texts):
            continue
        if any(c["text"] in st and len(c["text"]) < len(st) for st in san_texts):
            continue   # sanitizer 안쪽 호출 (parseInt(req.getParameter("id")) 의 getParameter)
        keep.extend(c["idents"])
    keep = [i for i in dict.fromkeys(keep)]
    sources = [s for s in expr.get("sources", []) if s in text] if hit else list(expr.get("sources", []))
    return keep, sources, hit
