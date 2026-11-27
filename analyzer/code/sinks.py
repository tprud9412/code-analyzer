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
     recv=r"(?i)^(this\.)?(\w*stmt|\w*statement|conn|connection|ps|pst|st|con|db|\w*Conn)$|"
          r"getConnection\(\)|createStatement\(\)")
rule("java-jdbctemplate", "SQLI", "critical", "java",
     ["query", "queryForList", "queryForObject", "queryForMap", "queryForRowSet", "queryForStream", "update",
      "batchUpdate", "execute"], recv=r"(?i)jdbc|template")
rule("java-jdbcclient", "SQLI", "critical", "java", ["sql"], recv=r"(?i)jdbcclient|client")
rule("java-jpa", "SQLI", "critical", "java", ["createQuery", "createNativeQuery", "createSQLQuery",
                                              "createNamedQuery_dynamic"])
rule("java-hibernate", "SQLI", "critical", "java", ["sqlRestriction", "sqlGroupProjection", "sqlProjection"])
rule("java-jooq", "SQLI", "critical", "java", ["field", "condition", "table", "fetch", "execute", "resultQuery",
                                               "query", "sql", "fetchOne", "fetchMany"],
     recv=r"(?i)^(DSL|dsl|ctx|create|jooq|context|dslContext)$", concat=True)
rule("java-querydsl", "SQLI", "high", "java", ["stringTemplate", "booleanTemplate", "numberTemplate", "template",
                                               "dateTemplate"], recv=r"^Expressions$", concat=True)
rule("java-runtime-exec", "CMDI", "critical", "java", ["exec"], recv=r"(?i)runtime|getRuntime\(\)", args="all")
rule("java-processbuilder", "CMDI", "critical", "java", ["ProcessBuilder"], recv="new", kind="new", args="all")
rule("java-pb-command", "CMDI", "critical", "java", ["command"], recv=r"(?i)(pb|builder|process)", args="all")
rule("java-url", "SSRF", "high", "java", ["URL"], recv="new", kind="new")
rule("java-resttemplate", "SSRF", "high", "java",
     ["getForObject", "getForEntity", "postForObject", "postForEntity", "exchange", "put", "delete",
      "patchForObject", "headForHeaders", "postForLocation"], recv=r"(?i)rest|template")
rule("java-webclient", "SSRF", "high", "java", ["uri"], recv=r"(?i)webclient|client|\.(get|post|put|delete|patch)\(\)")
rule("java-httpclient", "SSRF", "high", "java", ["HttpGet", "HttpPost", "HttpPut", "HttpDelete"], recv="new", kind="new")
rule("java-uri-create", "SSRF", "medium", "java", ["create"], recv=r"^URI$")
rule("java-file", "PATH", "high", "java",
     ["File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile", "PrintWriter"],
     recv="new", kind="new", args="all")
rule("java-paths", "PATH", "high", "java", ["get", "of"], recv=r"^(Paths|Path)$", args="all")
rule("java-files", "PATH", "high", "java",
     ["readAllBytes", "readAllLines", "readString", "lines", "newInputStream", "newOutputStream", "newBufferedReader",
      "write", "writeString", "copy", "move", "delete", "deleteIfExists"], recv=r"^Files$", args="all")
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
rule("java-ldap", "SQLI", "high", "java", ["search"], recv=r"(?i)(ctx|ldap|dircontext|template)", args=[0, 1])

# ========================================================================= PHP
rule("php-mysqli", "SQLI", "critical", "php", ["mysqli_query", "mysqli_multi_query", "mysqli_real_query",
                                                "sqlsrv_query", "oci_parse", "odbc_exec", "mssql_query"], recv="",
     args=[1])
rule("php-mysql", "SQLI", "critical", "php", ["mysql_query", "mysql_db_query", "pg_query", "pg_send_query",
                                               "sqlite_query", "mssql_query"], recv="", args="all")
rule("php-db-method", "SQLI", "critical", "php", ["query", "exec", "prepare", "multi_query", "real_query",
                                                   "simple_query", "rawQuery", "unprepared", "statement",
                                                   "executeQuery", "executeStatement", "executeUpdate",
                                                   "fetchAll", "fetchAssociative", "fetchAllAssociative",
                                                   "fetchOne", "fetchColumn", "createCommand", "findBySql",
                                                   "createNativeQuery", "createQuery"])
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
rule("php-exec", "CMDI", "critical", "php", ["exec", "system", "shell_exec", "passthru", "popen", "proc_open",
                                              "pcntl_exec"], recv="")
rule("php-backtick", "CMDI", "critical", "php", ["`backtick`"], kind="shell", args="all")
rule("php-eval", "CODE", "critical", "php", ["eval", "assert", "create_function"], recv="")
rule("php-callback", "CODE", "high", "php", ["call_user_func", "call_user_func_array"], recv="")
rule("php-preg-e", "CODE", "high", "php", ["preg_replace"], recv="", code=r"/[a-z]*e[a-z]*['\"]\s*,")
rule("php-dyn-new", "REFLECT", "medium", "php", name_re=r"^\$", recv="new", kind="new", args="all",
     always=True)
rule("php-include", "LFI", "critical", "php", ["include", "require"], kind="include")
rule("php-file", "PATH", "high", "php", ["file_get_contents", "fopen", "readfile", "file", "unlink",
                                          "file_put_contents", "copy", "rename", "opendir", "scandir",
                                          "highlight_file", "show_source", "parse_ini_file", "fpassthru", "rmdir",
                                          "mkdir", "simplexml_load_file"], recv="")
rule("php-upload", "PATH", "high", "php", ["move_uploaded_file"], recv="", args=[1])
rule("php-curl", "SSRF", "high", "php", ["curl_init"], recv="")
rule("php-curlopt", "SSRF", "high", "php", ["curl_setopt"], recv="", args=[2], code=r"CURLOPT_URL")
rule("php-fsock", "SSRF", "high", "php", ["fsockopen", "pfsockopen", "get_headers"], recv="")
rule("php-guzzle", "SSRF", "high", "php", ["get", "post", "put", "delete", "patch", "request", "getAsync",
                                            "postAsync", "requestAsync"], recv=r"(?i)(client|guzzle|http)",
     args=[0, 1])
rule("php-unserialize", "DESER", "critical", "php", ["unserialize"], recv="")
rule("php-header-location", "REDIRECT", "medium", "php", ["header"], recv="", code=r"(?i)location")
rule("php-redirect", "REDIRECT", "medium", "php", ["redirect", "away"], args="all")
rule("php-echo", "XSS", "medium", "php", ["echo"], kind="output", args="all", direct_source_only=True)

# ====================================================================== Python
rule("py-execute", "SQLI", "critical", "python", ["execute", "executemany", "executescript", "exec_driver_sql",
                                                  "mogrify"],
     recv=r"(?i)(cur|cursor|conn|connection|db|session|engine|con|c|database)$|cursor\(\)|connection")
rule("py-asyncpg", "SQLI", "critical", "python", ["fetch", "fetchrow", "fetchval", "fetch_all", "fetch_one",
                                                  "fetch_val", "execute_query", "execute_sql", "execute_many"],
     recv=r"(?i)(conn|connection|pool|db|database|client|session)$")
rule("py-django-raw", "SQLI", "critical", "python", ["raw", "extra"], recv=r"(?i)objects|manager|queryset|\)$",
     args="all")
rule("py-django-rawsql", "SQLI", "critical", "python", ["RawSQL"], args=[0])
rule("py-sqlalchemy-text", "SQLI", "high", "python", ["text", "literal_column", "TextClause"],
     recv=r"^(sqlalchemy|sa|sql|)$")
rule("py-peewee", "SQLI", "critical", "python", ["raw", "execute_sql", "SQL"], recv=r"(?i)^(\w+|db|database|)$",
     code=r"(?i)\.raw\(|execute_sql|SQL\(")
rule("py-pony", "SQLI", "critical", "python", ["select", "execute", "get", "exists"], recv=r"(?i)^db$", concat=True)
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
                                                      "getoutput", "getstatusoutput"], recv=r"^(subprocess|sp)$")
rule("py-eval", "CODE", "critical", "python", ["eval", "exec", "compile"], recv="")
rule("py-reflect", "REFLECT", "medium", "python", ["getattr", "__import__", "import_module"],
     recv=r"^(|importlib)$", args="all")
rule("py-pickle", "DESER", "critical", "python", ["loads", "load", "Unpickler"],
     recv=r"^(pickle|cPickle|_pickle|dill|marshal|shelve|jsonpickle)$")
rule("py-jsonpickle", "DESER", "critical", "python", ["decode"], recv=r"^jsonpickle$")
rule("py-yaml", "DESER", "high", "python", ["load", "load_all", "unsafe_load"], recv=r"^yaml$",
     nocode=r"SafeLoader|safe_load|CSafeLoader")
rule("py-requests", "SSRF", "high", "python", ["get", "post", "put", "delete", "patch", "head", "options"],
     recv=r"(?i)^(requests|httpx|session|s|client|http|aiohttp|self\.session|self\.client)$")
rule("py-requests-req", "SSRF", "high", "python", ["request"], recv=r"(?i)(requests|httpx|session|client|http)",
     args=[1])
rule("py-urlopen", "SSRF", "high", "python", ["urlopen", "urlretrieve", "Request"], recv=r"(?i)^(urllib.*|request|)$")
rule("py-open", "PATH", "high", "python", ["open"], recv="")
rule("py-file-ops", "PATH", "high", "python", ["remove", "unlink", "rmtree", "copy", "copyfile", "move", "listdir",
                                                "rename"], recv=r"^(os|shutil)$")
rule("py-send-file", "PATH", "high", "python", ["send_file", "send_from_directory", "FileResponse"], args="all")
rule("py-redirect", "REDIRECT", "medium", "python", ["redirect", "HttpResponseRedirect", "RedirectResponse"])
rule("py-ssti", "SSTI", "critical", "python", ["render_template_string", "Template", "from_string"])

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
rule("js-mongo-where", "NOSQLI", "high", "js", ["find", "findOne", "aggregate", "countDocuments", "updateOne",
                                                "updateMany", "deleteOne", "deleteMany", "$where", "where"],
     code=r"\$where")
rule("js-mongo-input", "NOSQLI", "medium", "js", ["find", "findOne", "findOneAndUpdate", "findOneAndDelete",
                                                  "aggregate", "updateOne", "updateMany", "deleteOne", "deleteMany",
                                                  "countDocuments", "findById"], args="all", direct_source_only=True)
rule("js-child-process", "CMDI", "critical", "js", ["exec", "execSync", "spawn", "spawnSync", "execFile",
                                                     "execFileSync", "fork"],
     recv=r"(?i)^(|child_?process|cp|childProcess|shell|require\(['\"]child_process['\"]\))$")
rule("js-eval", "CODE", "critical", "js", ["eval"], recv="")
rule("js-function", "CODE", "critical", "js", ["Function"], recv="new", kind="new", args="all")
rule("js-vm", "CODE", "critical", "js", ["runInNewContext", "runInThisContext", "runInContext", "compileFunction"],
     recv=r"^vm$")
rule("js-require", "REFLECT", "medium", "js", ["require", "import"], recv="")
rule("js-axios", "SSRF", "high", "js", ["get", "post", "put", "delete", "patch", "head", "request", "options"],
     recv=r"(?i)(axios|http|https|httpService|client|api|request|got|superagent|needle|instance)$")
rule("js-fetch", "SSRF", "high", "js", ["fetch", "axios", "got", "request", "needle"], recv="")
rule("js-fs", "PATH", "high", "js", ["readFile", "readFileSync", "createReadStream", "writeFile", "writeFileSync",
                                      "createWriteStream", "appendFile", "appendFileSync", "unlink", "unlinkSync",
                                      "readdir", "readdirSync", "rm", "rmSync", "copyFile", "rename", "access",
                                      "stat", "open"],
     recv=r"(?i)^(fs|fsp|fse|fsExtra|promises|fs\.promises)$", args=[0, 1])
rule("js-sendfile", "PATH", "high", "js", ["sendFile", "download", "attachment"], recv=r"(?i)^(res|response|reply|ctx)$",
     args="all")
rule("js-unserialize", "DESER", "critical", "js", ["unserialize", "deserialize"], recv=r"(?i)serial")
rule("js-redirect", "REDIRECT", "medium", "js", ["redirect"], recv=r"(?i)^(res|response|reply|ctx|router)$",
     args="all")
rule("js-docwrite", "XSS", "medium", "js", ["write", "writeln"], recv=r"^document$")

# 서비스 간 HTTP 호출로 연결할 때 사용할 룰 id (SSRF sink 와 공유)
HTTP_CLIENT_RULES = {"java-resttemplate", "java-webclient", "java-httpclient", "java-url", "php-curl", "php-curlopt",
                     "php-guzzle", "py-requests", "py-requests-req", "py-urlopen", "js-axios", "js-fetch"}
# 프론트엔드 레포에서는 서버측 위험이 아닌 카테고리 제외
CLIENT_SIDE_IGNORE = {"SSRF", "SQLI", "NOSQLI", "CMDI", "PATH", "DESER", "LFI", "REFLECT"}
SEV_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}

_CONCAT = {
    "java": re.compile(r"\+|String\.format|\.append\(|\.formatted\("),
    "js": re.compile(r"\+|\$\{|\.concat\(|util\.format"),
    "python": re.compile(r"\+|%|\.format\(|^[fF][\"']|^[rR]?[fF][\"']|\.join\("),
    "php": re.compile(r"\.\s*\$|\$\w+.*[\"']|[\"'][^\"']*\$\w+|sprintf|\{\$|\.\s*\w+\("),
}

# ==================================================================== sanitizer
NUMERIC = {"SQLI", "NOSQLI", "CMDI", "PATH", "LFI", "SSRF", "XSS", "CODE", "REDIRECT", "SSTI", "REFLECT"}


def sanitizer(id, fam, names, cats, recv=None, text=None):
    SANITIZERS.append({"id": id, "fam": fam, "names": set(names), "cats": set(cats), "recv": recv, "text": text})


sanitizer("java-num", "java", ["parseInt", "parseLong", "parseShort", "parseDouble", "parseFloat", "parseBoolean",
                               "valueOf", "fromString", "toInt", "toLong", "createInteger", "createLong"],
          NUMERIC, recv=r"^(Integer|Long|Short|Double|Float|Boolean|UUID|NumberUtils|Math|BigDecimal|BigInteger)$")
sanitizer("java-cast", "java", ["cast:int", "cast:long", "cast:short", "cast:byte", "cast:double", "cast:float",
                                "cast:boolean"], NUMERIC)
sanitizer("java-esapi-sql", "java", ["encodeForSQL"], {"SQLI"})
sanitizer("java-esapi-os", "java", ["encodeForOS"], {"CMDI"})
sanitizer("java-html", "java", ["encodeForHTML", "encodeForHTMLAttribute", "escapeHtml4", "escapeHtml", "htmlEscape",
                                "forHtml", "forHtmlContent", "forHtmlAttribute", "escapeXml"], {"XSS"})
sanitizer("java-filename", "java", ["getName", "getFileName", "getBaseName"], {"PATH", "LFI"},
          recv=r"(?i)filenameutils|file|path|\)$")
sanitizer("php-num", "php", ["intval", "floatval", "boolval", "abs", "cast:int", "cast:integer", "cast:float",
                             "cast:double", "cast:bool", "cast:boolean", "settype"], NUMERIC)
sanitizer("php-filter-int", "php", ["filter_var", "filter_input"], NUMERIC,
          text=r"FILTER_VALIDATE_INT|FILTER_SANITIZE_NUMBER_INT|FILTER_VALIDATE_FLOAT")
sanitizer("php-sql-escape", "php", ["mysqli_real_escape_string", "mysql_real_escape_string", "pg_escape_string",
                                    "pg_escape_literal", "sqlite_escape_string", "quote", "escape", "escape_str",
                                    "real_escape_string", "esc_sql"], {"SQLI"})
sanitizer("php-shell", "php", ["escapeshellarg", "escapeshellcmd"], {"CMDI"})
sanitizer("php-html", "php", ["htmlspecialchars", "htmlentities", "strip_tags", "esc_html", "esc_attr", "e",
                              "xss_clean", "html_escape"], {"XSS"})
sanitizer("php-basename", "php", ["basename"], {"PATH", "LFI"})
sanitizer("py-num", "python", ["int", "float", "bool", "UUID", "Decimal"], NUMERIC, recv=r"^(|uuid|decimal)$")
sanitizer("py-shell", "python", ["quote"], {"CMDI"}, recv=r"^(shlex|pipes)$")
sanitizer("py-html", "python", ["escape", "clean", "conditional_escape", "strip_tags"], {"XSS"},
          recv=r"^(html|markupsafe|bleach|django\.utils\.html|cgi|)$")
sanitizer("py-basename", "python", ["basename", "secure_filename"], {"PATH", "LFI"}, recv=r"(?i)^(os\.path|path|werkzeug.*|)$")
sanitizer("js-num", "js", ["parseInt", "parseFloat", "Number", "floor", "ceil", "round", "trunc", "toInt", "isUUID"],
          NUMERIC, recv=r"^(|Number|Math|validator|_)$")
sanitizer("js-html", "js", ["escape", "escapeHtml", "encode", "sanitize", "sanitizeHtml", "xss", "filterXSS"],
          {"XSS"}, recv=r"(?i)^(|he|validator|DOMPurify|_|lodash|entities|xss|sanitizeHtml)$")
sanitizer("js-sql-escape", "js", ["escape", "escapeId", "format"], {"SQLI"},
          recv=r"(?i)^(mysql|connection|conn|pool|db|SqlString|sqlstring|pgFormat)$")
sanitizer("js-shell", "js", ["quote"], {"CMDI"}, recv=r"(?i)shell|shellQuote|^$")
sanitizer("js-basename", "js", ["basename"], {"PATH", "LFI"}, recv=r"^(path|)$")

# ================================================================== 인증 키워드
AUTH_WORDS += [r"auth(?!or)", r"login", r"logon", r"signin", r"sso", r"jwt", r"oauth", r"token(check|valid|filter|"
               r"interceptor|guard|auth|verif|middleware)", r"verifytoken", r"session(check|valid|required|auth|guard|"
               r"interceptor|filter)", r"permission", r"privilege", r"^roles?$", r"roles?(guard|check|required)",
               r"secured?$", r"security(filter|interceptor)", r"guard", r"protect", r"ensure(auth|login|logged)",
               r"islogged", r"verify(user|session)", r"credential", r"^acl", r"acl(check|filter|interceptor)",
               r"member(check|only)", r"admin(check|only|required)", r"passport", r"current_?user",
               r"get_?(current_?)?user\b", r"require_?(user|login|admin)", r"logged_?in"]
PUBLIC_WORDS += [r"^public$", r"permitall", r"allowanonymous", r"anonymous", r"skipauth", r"noauth", r"noLogin",
                 r"withoutauth", r"ignoreauth", r"allowany"]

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
    return "js" if lang in ("typescript", "tsx", "javascript") else lang


def match_rules(call: dict, lang: str) -> list[dict]:
    fam = family(lang)
    out = []
    for r in _R:
        if r["fam"] != fam or call["kind"] != r["kind"]:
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
        out.append(r)
    return out


def sink_args(call: dict, r: dict, lang: str = "") -> list[int]:
    """룰이 검사하는 인자 중 외부 값이 들어갈 수 있는 인자의 인덱스."""
    if r.get("always"):
        return [0] if call["args"] else [-1]
    idxs = range(len(call["args"])) if r["args"] == "all" else [i for i in r["args"] if i < len(call["args"])]
    hits = []
    cre = _CONCAT.get(family(lang))
    for i in idxs:
        a = call["args"][i]
        if r.get("direct_source_only"):
            if a["sources"]:
                hits.append(i)
        elif not a["literal"]:
            if r.get("concat") and cre is not None and not cre.search(a["text"]):
                continue
            hits.append(i)
    return hits


def is_sanitizer(call: dict, lang: str, cat: str) -> dict | None:
    fam = family(lang)
    for s in SANITIZERS:
        if s["fam"] != fam or call["name"] not in s["names"] or cat not in s["cats"]:
            continue
        if s["recv"] is not None and not _rx(s["recv"]).search(call.get("recv", "")):
            continue
        if s["text"] and not _rx(s["text"]).search(call.get("text", "")):
            continue
        return s
    return None


def effective(expr: dict, lang: str, cat: str) -> tuple[list[str], list[str], list[dict]]:
    """sanitizer 를 거친 식별자를 제외한 (식별자, 외부입력, 거친 sanitizer 목록)."""
    calls = expr.get("calls")
    if not calls or cat in ("CUSTOM",):
        return list(expr.get("idents", [])), list(expr.get("sources", [])), []
    keep = list(expr.get("free", []))
    hit = []
    text = expr.get("text", "")
    for c in calls:
        s = is_sanitizer(c, lang, cat)
        if s:
            hit.append({"name": c["name"], "rule": s["id"], "text": c["text"], "idents": c["idents"]})
            text = text.replace(c["text"], "")
        else:
            keep.extend(c["idents"])
    keep = [i for i in dict.fromkeys(keep)]
    sources = [s for s in expr.get("sources", []) if s in text] if hit else list(expr.get("sources", []))
    return keep, sources, hit
