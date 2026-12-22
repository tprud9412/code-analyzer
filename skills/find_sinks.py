"""위험 동작 자리 목록 뽑기 — 값을 문자열에 끼워 넣어 만든 SQL·명령·코드·이동 대상·내려주는 파일 경로.

  python skills/find_sinks.py <소스 폴더> [--candidates <분석기 candidates.json> ...] [--cat SQLI,CMDI,CODE,REDIRECT,PATH,PROTO] [--json] [--out 파일]

왜: 분석기는 "외부 입력에서 위험 동작까지" 흐름이 이어질 때만 후보로 올린다. 값이 설정·DB·캐시에 저장됐다가 다시 읽히거나
(관리자가 바꾸는 정렬 방향이 `ORDER BY` 에 붙는 경우), 감싼 질의 객체를 거치면 흐름이 끊겨 후보에 없다.
AI 에게 "위험 동작에서 거꾸로 훑어라" 고만 시키면 큰 저장소에서는 그 줄까지 가지 못한다 (MantisBT 로 확인).
그래서 **자리만** 결정적으로 뽑는다. 취약점이라고 말하지 않는다 — 각 자리에서 끼워 넣는 값이 어디서 오는지는 읽는 쪽이 따라간다.

찾는 것 (전부 문자열 로직, 정규식 없음):
  SQLI      SQL 조각이 든 문자열 리터럴에 변수를 잇거나(`.`, `+`) 끼워 넣음(`$x`, `${x}`, f-string, `%s` + 형식 함수).
            바인딩 자리표시자·인용 함수·정수 변환·상수는 뺀다. `자리` 칸은 값이 들어가는 절(ORDER BY, FROM …)이다 —
            ORDER BY·LIMIT·FROM·JOIN·테이블 이름 자리는 바인딩이 안 되므로 먼저 본다.
  CMDI      명령 실행 호출의 인자가 리터럴 하나가 아님.
  CODE      eval·동적 import·이름으로 클래스 만들기의 인자가 리터럴이 아님.
  REDIRECT  이동 대상·Location 헤더가 리터럴이 아님.
  PATH      파일을 내려주거나(스트림·sendFile·ServeFile) 포함하는(include) 호출의 경로가 리터럴이 아님. 일반 파일 열기는 넣지 않는다.
`--candidates` 를 주면 분석기가 이미 올린 자리(같은 파일, ±3줄)는 뺀다. 테스트·예제·벤더 경로도 뺀다.
"""
from __future__ import annotations

import io
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import find_validators as FV  # noqa: E402

EXT = {".go": "go", ".php": "php", ".java": "java", ".kt": "java", ".js": "js", ".ts": "js", ".jsx": "js", ".tsx": "js", ".mjs": "js",
       ".cjs": "js", ".py": "py", ".rb": "rb", ".cs": "java"}
import find_checks as FC  # noqa: E402

SKILLS = {"HTML": ["xss.wrong-context", "xss.raw-output"], "SQLI": ["sqli.identifier", "sqli.second-order", "sqli.concat"], "CMDI": ["cmdi.shell-string", "cmdi.argument"],
          "CODE": ["code.reflection", "code.eval"], "REDIRECT": ["redirect.open", "redirect.local-check"],
          "PATH": ["path.traversal", "path.include"], "PROTO": ["logic.prototype-pollution"]}
# 두 낱말 이상이거나 SQL 에서만 쓰는 낱말은 대소문자 무시, 영어 문장에도 나오는 한 낱말은 대문자일 때만
SQL_ANY = ("order by", "group by", "insert into", "delete from", "select * from", "select count(", "inner join", "left join",
           "create table", "alter table", "drop table", "attach database", "union select", " where 1", "values (", "values(")
SQL_UP = ("SELECT ", " FROM ", "WHERE ", " SET ", "LIMIT ", " JOIN ", " IN (", " AND ", " OR ", "DESCRIBE ", "PRAGMA ", "UPDATE ",
          " LIKE ", "OFFSET ", " ASC", " DESC", "HAVING ", "TRUNCATE ")
CLAUSE = ("ORDER BY", "GROUP BY", "LIMIT", "OFFSET", "JOIN", "FROM", "INTO", "UPDATE", "TABLE", "DESCRIBE", "SET", "WHERE", "HAVING",
          "VALUES", "LIKE", "IN", "AND", "OR", "SELECT")
IDENT_CLAUSE = ("ORDER BY", "GROUP BY", "LIMIT", "OFFSET", "JOIN", "FROM", "INTO", "UPDATE", "TABLE", "DESCRIBE", "SELECT")
SAFE_PIECE = ("param(", "quote", "escap", "placeholder", "bind", "intval(", "(int)", "int(", "itoa(", "prefix", "parseint(",
              "number(", "implode(',', array_fill", "count(", "len(", "::class", "strconv.", "tostring(10)")
CALLS = {
    "CMDI": {"php": ("shell_exec(", "passthru(", "proc_open(", "popen(", "system(", "exec("),
             "py": ("os.system(", "os.popen(", "subprocess.run(", "subprocess.Popen(", "subprocess.call(", "subprocess.check_output(",
                    "subprocess.check_call("),
             "js": ("execSync(", "exec(", "spawnSync(", "spawn(", "execFileSync(", "execFile("),
             "go": ("exec.Command(", "exec.CommandContext("),
             "java": ("getRuntime().exec(", "new ProcessBuilder("), "rb": ("system(", "exec(", "IO.popen(", "Open3.")},
    "CODE": {"php": ("eval(", "call_user_func(", "call_user_func_array(", "create_function(", "ReflectionClass("),
             "py": ("import_module(", "__import__(", "eval(", "exec("),
             "js": ("eval(", "new Function(", "require(", "import("),
             "go": (), "java": ("Class.forName(", ".loadClass("), "rb": ("eval(", "constantize", "const_get(", "send(")},
    "REDIRECT": {"php": ("header(", "->redirect(", "redirect("), "py": ("redirect(", "HttpResponseRedirect("),
                 "js": (".redirect(", "location.href =", "location.assign(", "location.replace("),
                 "go": ("http.Redirect(",), "java": ("sendRedirect(", "\"redirect:\" +"), "rb": ("redirect_to ", "redirect_to(")},
    # 파일을 내려주거나 포함하는 자리만 (모든 파일 열기를 넣으면 목록이 쓸 수 없게 길어진다)
    "PATH": {"php": ("readfile(", "fpassthru(", "include(", "include_once(", "require(", "require_once(", "include $", "require $"),
             "py": ("send_file(", "send_from_directory(", "FileResponse("),
             "js": ("createReadStream(", ".sendFile(", ".download("),
             "go": ("http.ServeFile(", "http.ServeContent("), "java": ("new FileInputStream(", "Files.newInputStream("),
             "rb": ("send_file(", "send_file ")},
}
HTML_SAFE = ("escape", "encode", "sanitiz", "htmlspecialchars", "esc_", "esc(", "attr(", "purify", "safe", "e(", "quote", "json", "stringify",
             "classname", "class", "nonce")
PATHFMT_SKIP = ("url", "uri", "http", "href", "route", "endpoint", "log", "print(", "println", "printf(\"", "console.", "error", "throw", "raise", "msg", "message",
                "label", "title", "name:", "key", "id:", "describe(", "it(", "test(", "expect", "date", "ratio", "version")
RAWQ = {"go": (".Query(", ".QueryContext(", ".QueryRow(", ".Exec(", ".ExecContext(", ".Raw("),
        "js": (".query(", ".execute(", ".raw(", ".unsafe("), "py": (".execute(", ".raw(", ".executescript("),
        "php": ("->query(", "->exec(", "->statement(", "::raw(", "->whereRaw(", "->selectRaw(", "->orderByRaw("),
        "java": (".createQuery(", ".createNativeQuery(", ".executeQuery(", ".execute(", ".prepareStatement("), "rb": (".execute(", ".find_by_sql(")}
RAWQ_FIELD = ("rawquery", "rawsql", "sql", "query", "statement", "rawwhere", "where", "filter", "orderby", "sort", "order")
RAWQ_OWN = ("this", "self", "db", "conn", "tx", "c", "ctx", "r", "s", "h", "client", "pool", "knex", "session", "cursor", "stmt", "builder", "qb")
BARE = {"exec(", "system(", "eval(", "require(", "import(", "popen(", "send(", "redirect(", "include(", "passthru("}
KW_ARG = {"true", "false", "none", "null", "nil", "shell", "check", "capture_output", "text", "encoding", "stdio", "timeout",
          "universal_newlines", "stdout", "stderr", "subprocess.pipe", "pipe", "inherit", "utf8", "utf"}
OPEN_Q = {"php": "'\"", "py": "'\"", "js": "'\"`", "go": "\"`", "java": "\"", "rb": "'\"", "c": "'\""}
MAX_BYTES = 1_500_000


# 다음에 볼 글자까지 한 번에 건너뛰는 데만 쓴다 (글자 묶음 하나짜리라 역추적이 없다)
_STOP = {k: re.compile("[" + ("" if k in ("py", "rb") else "/") + ("#" if k in ("py", "rb", "php") else "") + v + "]") for k, v in OPEN_Q.items()}
_IN_LIT = {q: re.compile("[" + chr(92) * 2 + chr(10) + q + "]") for q in "'" + '"`'}


def _blank(seg: str, fill: str) -> str:
    return fill * len(seg) if "\n" not in seg else "\n".join(fill * len(x) for x in seg.split("\n"))


def literals(text: str, lang: str) -> tuple:
    """(리터럴 목록, 리터럴·주석을 공백으로 지운 코드). 리터럴 = (시작, 끝(닫는 따옴표 다음), 따옴표, 앞 글자)."""
    stop = _STOP[lang]
    out, code = [], []
    i, n, done = 0, len(text), 0                             # done: code 에 옮겨 적은 곳
    while i < n:
        m = stop.search(text, i)
        if not m:
            break
        i = m.start()
        c = text[i]
        if c == "/":
            nx = text[i + 1:i + 2]
            if nx == "/":
                if i > 0 and text[i - 1] == ":":              # http://
                    i += 2
                    continue
                j = text.find("\n", i)
                j = n if j == -1 else j
            elif nx == "*":
                j = text.find("*/", i + 2)
                j = n if j == -1 else j + 2
            else:
                i += 1
                continue
            code += (text[done:i], _blank(text[i:j], " "))
            i = done = j
            continue
        if c == "#":
            if lang == "php" and i > 0 and text[i - 1] not in " \t\n;{}":
                i += 1
                continue
            j = text.find("\n", i)
            j = n if j == -1 else j
            code += (text[done:i], " " * (j - i))
            i = done = j
            continue
        q = c * 3 if lang == "py" and text.startswith(c * 3, i) else c
        j = i + len(q)
        multi = len(q) == 3 or q == "`" or lang == "php"
        esc = not (lang == "go" and q == "`")                 # Go 의 ` 문자열만 역슬래시가 글자 그대로다
        inside, closed = _IN_LIT[c], False
        while j < n:
            m = inside.search(text, j)
            if not m:
                j = n
                break
            j = m.start()
            ch = text[j]
            if ch == chr(92):
                j += 2 if esc else 1
            elif ch == "\n":
                if not multi:
                    break
                j += 1
            elif text.startswith(q, j):
                closed = True
                break
            else:
                j += 1
        end = min(n, j + len(q)) if closed else min(n, j)
        b = i
        while b > 0 and text[b - 1].isalpha() and i - b < 3:
            b -= 1
        out.append((i, end, q, text[b:i].lower()))
        code += (text[done:i], _blank(text[i:end], "\x01"))
        i = done = end
    code.append(text[done:])
    return out, "".join(code)


def sql_like(body: str) -> bool:
    low = body.lower()
    if any(k in low for k in SQL_ANY):
        return True
    hits = sum(1 for k in SQL_UP if k in body or body.startswith(k.strip() + " ") or body.endswith(k.rstrip()))
    return hits >= 2 or (hits == 1 and any(body.strip().startswith(k.strip()) for k in ("SELECT ", "UPDATE ", "WHERE ", "DESCRIBE ")))


def clause_before(body: str) -> str:
    up = " " + body.upper().replace("\n", " ").replace("\t", " ")
    best, pos = "", -1
    for k in CLAUSE:
        p = up.rfind(" " + k + " ")
        if p == -1 and up.rstrip().endswith(" " + k):
            p = len(up)
        if p == -1:
            p = up.rfind(" " + k + "(")
        if p > pos:
            best, pos = k, p
    return best


def _piece_after(code: str, text: str, p: int) -> str:
    depth, j = 0, p
    while j < len(code) and j - p < 160:
        c = code[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (c in ";,\n" or c == "+" or (c == "." and j + 1 < len(code) and code[j + 1] in " \t\n\x01'\"")):
            break
        j += 1
    return text[p:j].strip()


def _piece_before(code: str, text: str, p: int) -> str:
    depth, j = 0, p
    while j > 0 and p - j < 160:
        c = code[j - 1]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (c in ";,=\n" or c == "+" or (c == "." and j >= 2 and code[j - 2] in " \t\n\x01")):
            break
        j -= 1
    return text[j:p].strip()


EXTRA_SAFE: set = set()          # 이 저장소가 직접 정의한 이스케이프·인용 함수 이름 (scan 이 채운다)
ESC_BODY = ("->quote(", ".quote(", "real_escape_string", "addslashes(", "escape_string(", "pg_escape", "quoteidentifier(", "escapeliteral(",
            "escapeidentifier(", "sqlstring.escape(", "pdo::quote", "connection->quote(", "pq.quoteliteral(", "pq.quoteidentifier(")
CONST_WORD = ("__DIR__", "__FILE__", "__dirname", "__filename", "dirname", "DIRECTORY_SEPARATOR", "PHP_EOL")


def learn_escapers(text: str, lang: str) -> set:
    """본문이 짧고 DB 인용 함수를 불러 그 결과를 돌려주는 함수 이름. 이런 함수로 감싼 값은 끼워 넣어도 값 자리에서 벗어나지 못한다."""
    out = set()
    flang = {"java": "java", "js": "js", "py": "py", "go": "go", "php": "php", "rb": "rb"}.get(lang, lang)
    ls = text.split(chr(10))
    for i, line in enumerate(ls):
        if len(line) > 300 or "(" not in line:
            continue
        nm = FV.def_name(line, flang)
        if not nm or len(nm) < 3:
            continue
        body = " ".join(ls[i + 1:i + 14]).lower()
        if "return" in body and any(k in body for k in ESC_BODY):
            out.add(nm)
    return out


def _single_call(p: str) -> str:
    """식 전체가 호출 하나이면 그 함수 이름 (수신자 `$this->`, `self::`, `db.` 는 뗀다)."""
    o = p.find("(")
    if o <= 0 or not p.endswith(")"):
        return ""
    depth = 0
    for i in range(o, len(p)):
        if p[i] == "(":
            depth += 1
        elif p[i] == ")":
            depth -= 1
            if depth == 0 and i != len(p) - 1:
                return ""
    head = p[:o]
    for sep in ("->", "::", "."):
        head = head.split(sep)[-1]
    return head.strip() if head.strip().replace("_", "").isalnum() else ""


def safe_piece(piece: str) -> bool:
    p = piece.strip()
    if not p:
        return True
    if EXTRA_SAFE and _single_call(p) in EXTRA_SAFE:
        return True
    low = p.lower()
    if any(k in low for k in SAFE_PIECE):
        return True
    core = p.lstrip("$").replace("self::", "").replace("static::", "").replace("_", "")
    if core.isalnum() and core.upper() == core and not core.isdigit() and "$" not in p:   # 상수 ($_GET 같은 변수는 상수가 아니다)
        return True
    o = p.find("(")
    if o > 0 and p.endswith(")") and p[:o].replace("_", "").replace("->", "").replace("::", "").replace(".", "").replace("$", "").isalnum():
        inner = p[o + 1:-1].strip()                       # 인자가 리터럴뿐인 호출: db_get_table( 'config' )
        if not inner or (inner[0] in "'\"" and inner[-1] == inner[0] and inner.count(inner[0]) == 2):
            return True
    return p[0].isdigit() or p[0] == "\x01"


def interp_vars(body: str, q: str, prefix: str, lang: str) -> list:
    """리터럴 안에 끼워 넣은 변수 이름들."""
    out = []
    if lang == "php" and q == '"':
        i = body.find("$")
        while i != -1:
            j = i + 1
            while j < len(body) and (body[j].isalnum() or body[j] in "_>-[]'") and body[j] != " ":
                j += 1
            if j > i + 1 and (i == 0 or body[i - 1] != "\\"):
                out.append(body[i:j])
            i = body.find("$", j)
    elif (lang == "js" and q == "`") or lang == "rb" or lang == "java":
        mark = "#{" if lang == "rb" else "${"
        i = body.find(mark)
        while i != -1:
            j = body.find("}", i)
            if j == -1:
                break
            out.append(body[i + 2:j])
            i = body.find(mark, j)
    elif lang == "py" and "f" in prefix:
        i = body.find("{")
        while i != -1:
            if body.startswith("{{", i):
                i = body.find("{", i + 2)
                continue
            j = body.find("}", i)
            if j == -1:
                break
            out.append(body[i + 1:j])
            i = body.find("{", j)
    return [v for v in out if v.strip()]


FMT_FN = ("sprintf(", "Sprintf(", ".format(", "String.format(", "Errorf(", "printf(")


def fmt_is_fixed(body: str, code: str, e: int) -> bool:
    """형식 문자열에 들어가는 값이 전부 고정인가.
    - 문자열 자리표시자(%s %v %q {} {0})가 하나도 없고 숫자 자리표시자만 있다
    - %s 가 전부 식별자에 바로 붙어 있다 (`%sfaqconfig` — 테이블 접두어를 붙이는 꼴)
    - 같은 호출의 인자가 전부 리터럴·상수·인자 없는 호출이다"""
    n_str = sum(body.count(k) for k in ("%s", "%v", "%q", "{}", "{0}"))
    if n_str == 0:
        return True
    if "{}" not in body and "{0}" not in body and "%v" not in body and "%q" not in body:
        glued, p = True, body.find("%s")
        while p != -1:
            nxt = body[p + 2:p + 3]
            if not (nxt.isalpha() or nxt == "_"):
                glued = False
                break
            p = body.find("%s", p + 2)
        if glued:
            return True
    j = e
    while j < len(code) and code[j] in " \t\n":
        j += 1
    if j >= len(code) or code[j] != ",":
        return False
    depth, cur, args = 0, "", []
    for ch in code[j + 1:j + 600]:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        if ch == "," and depth == 0:
            args.append(cur)
            cur = ""
        else:
            cur += ch
    else:
        return False
    args.append(cur)
    return all(safe_piece(a.strip()) for a in args if a.strip())


ROUTE_CALL = ("generate(", "url(", "route(", "url_for(", "reverse(", "urlfor(", "path(", "to_route(", "geturl(", "buildurl(", "router::url(",
              "admin_url(", "site_url(", "home_url(", "base_url(", "createurl(", "linkto(")


PROTO_GUARD = ("__proto__", "object.create(null)", "new map(", "issafekey", "isprototypepolluted", "unsafekeys",
               "forbidden", "dangerouskeys", "blocklist", "denylist")
INDEX_NAME = {"i", "j", "k", "n", "x", "y", "idx", "index", "len", "length", "pos", "offset", "start", "end", "count", "row", "col", "id",
              "ii", "jj", "ix", "iy", "ptr", "cursor", "depth", "level", "slot", "size", "num", "step", "lo", "hi", "mid", "left", "right"}


def proto_key(key: str) -> bool:
    """대괄호 안의 식이 '외부가 정할 수 있는 이름' 일 수 있는가. 숫자·리터럴·흔한 인덱스 변수·산술식은 아니다."""
    if "\x01" in key or not key or key[0].isdigit() or len(key) > 60:
        return False
    if any(op in key for op in ("+", "-", "*", "/", "%", "<", ">", "|", "&", "?", "++")):
        return False
    words = "".join(ch if (ch.isalnum() or ch in "_$") else " " for ch in key).split()
    if not words:
        return False
    last = words[-1]
    if all(w.lower() in INDEX_NAME for w in words) or last.lower() in INDEX_NAME or last.lower().endswith(("index", "idx", "id", "count", "length", "offset", "pos")):
        return False
    if last.upper() == last and last.replace("_", "").isalpha():       # 상수 키
        return False
    if key.startswith("Symbol.") or "symbol" in key.lower():
        return False
    return True


# 콘솔 출력용 태그(<info> <comment> <error> …)와 XML 을 HTML 로 보지 않도록 이름을 정해 둔다
HTML_TAGS = {"a", "abbr", "article", "audio", "b", "button", "caption", "code", "dd", "div", "dl", "dt", "em", "embed", "fieldset", "figcaption",
             "figure", "font", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "i", "iframe", "img", "input", "label", "legend", "li",
             "link", "meta", "nav", "object", "ol", "option", "p", "param", "pre", "script", "section", "select", "small", "source", "span", "strong",
             "style", "sub", "sup", "svg", "table", "tbody", "td", "textarea", "tfoot", "th", "thead", "title", "tr", "u", "ul", "video"}
FMT_CALL = {"php": ("sprintf(", "printf("), "java": ("String.format(",), "go": ("fmt.Sprintf(", "fmt.Fprintf(w,")}


def call_args(code: str, at: int) -> list:
    """at(여는 괄호 다음)부터 짝이 맞는 닫는 괄호까지의 인자들. code 는 리터럴을 지운 글."""
    depth, cur, out = 0, at, []
    for i in range(at, min(len(code), at + 1500)):
        ch = code[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return out + [code[cur:i]]
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(code[cur:i])
            cur = i + 1
    return []


def html_format_arg(text: str, code: str, s: int, e: int, body: str, lang: str) -> str:
    """태그가 든 형식 문자열의 %s 자리에 이스케이프 없이 들어가는 첫 인자 (없으면 빈 문자열).
    인자가 변수 하나면 같은 파일에서 바로 앞 대입까지 보고, 거기서 이스케이프했으면 뺀다."""
    if "<" not in body or ">" not in body:
        return ""
    tags = {"".join(c if c.isalnum() else " " for c in x[:12]).split(" ")[0].lower() for x in body.split("<")[1:]}
    if not tags & HTML_TAGS:
        return ""
    after = code[e:e + 40].lstrip()
    if lang == "py" and after.startswith(".format(") and "{" in body:
        args, marks = call_args(code, code.find("(", e) + 1), []
    elif lang in FMT_CALL and code[max(0, s - 40):s].rstrip().endswith(FMT_CALL[lang]) and after.startswith(","):
        args = call_args(code, code.find(",", e) + 1)
        marks = [body[i + 1:i + 2] for i in range(len(body)) if body[i] == "%" and body[i + 1:i + 2].isalpha()] if "$s" not in body else []
    else:
        return ""
    for k, a in enumerate(args):
        if k < len(marks) and marks[k] not in "sv":           # %d 같은 숫자 자리
            continue
        a = a.strip()
        names = [w for w in "".join(c if c.isalnum() or c in "_$" else " " for c in a).split() if not w[0].isdigit()]
        if not names or any(h in a.lower() for h in HTML_SAFE) or safe_piece(a):
            continue
        if len(names) == 1 and names[0].upper() == names[0]:   # 상수
            continue
        if a.replace("_", "a").replace("$", "a").isalnum():
            p = max(code.rfind(a + " =", max(0, s - 4000), s), code.rfind(a + "=", max(0, s - 4000), s))
            if p != -1:
                rhs = code[p + len(a):code.find("\n", p) if code.find("\n", p) != -1 else len(code)].lower()
                if any(h in rhs for h in HTML_SAFE) or not any(c.isalpha() for c in rhs):
                    continue
        return " ".join(a.split())
    return ""


def scan_text(text: str, lang: str) -> list:
    lits, code = literals(text, lang)
    rows, seen = [], set()

    def line_of(p):
        return text.count("\n", 0, p) + 1

    def add(cat, pos, where, piece):
        ln = line_of(pos)
        if (cat, ln) in seen:
            return
        seen.add((cat, ln))
        a = text.rfind("\n", 0, pos) + 1
        b = text.find("\n", pos)
        rows.append({"line": ln, "cat": cat, "where": where, "piece": " ".join(piece.split())[:80],
                     "code": " ".join(text[a:b if b != -1 else len(text)].split())[:200], "skills": SKILLS[cat]})

    cat_op = "." if lang == "php" else "+"
    for (s, e, q, pre) in lits:
        body = text[s + len(q):max(s + len(q), e - len(q))]
        if 2 < len(body) <= 4000:
            ivs = interp_vars(body, q, pre, lang)
            mark = "#{" if lang == "rb" else "${" if lang in ("js", "java") else "$" if lang == "php" else "{"
            # (가) HTML 속성값 자리에 끼워 넣기: <span style="${css}"> — 본문 이스케이프로는 따옴표를 못 막는 자리
            for v in ivs:
                at = body.find(mark + v) if mark != "$" else body.find(v)
                if at <= 0:
                    continue
                head = body[:at]
                lt, gt = head.rfind("<"), head.rfind(">")
                if lt > gt and head[lt + 1:lt + 2].isalpha() and head.rstrip()[-2:] in ('="', "='") and \
                        not any(k in v.lower() for k in HTML_SAFE):
                    add("HTML", s + len(q) + at, "속성값에 끼워 넣기", v)
            v = html_format_arg(text, code, s, e, body, lang)
            if v:
                add("HTML", s, "태그가 든 형식 문자열에 이스케이프 없이 넣기", v)
            # (나) 값만으로 경로를 짜는 형식 문자열: '%s/%s' · `${dir}/${name}` · f"{a}/{b}"
            bare = body
            for v in ivs:
                bare = bare.replace((mark + v + "}") if mark != "$" else v, "\x02", 1)
            for ph in ("%s", "%v", "{}", "{0}", "{1}"):
                bare = bare.replace(ph, "\x02")
            tail = bare.rsplit("\x02", 1)[-1]
            ext_ok = tail == "" or (tail[:1] == "." and tail[1:].isalnum() and len(tail) <= 6)
            mid = bare[:len(bare) - len(tail)]
            eol = code.find("\n", e)
            ctx = code[max(0, code.rfind("\n", 0, s)):s].lower() + code[e:min(e + 60, eol if eol != -1 else len(code))].lower()
            if bare.count("\x02") >= 2 and ext_ok and mid.replace("\x02", "").replace("/", "") == "" and "/" in mid and \
                    "\x02\x02" not in mid and "//" not in mid and not mid.startswith("/") and not any(k in ctx for k in PATHFMT_SKIP) and \
                    any(k in (ctx + " " + " ".join(ivs).lower()) for k in ("dir", "path", "file", "folder", "root")):
                add("PATH", s, "값만으로 짠 경로", " ".join(body.split())[:60])
            elif bare.count("\x02") == 1 and bare.startswith("/\x02") and ext_ok and ivs and \
                    any(k in ctx for k in ("dir", "path", "file", "folder", "root")) and not any(k in ctx for k in PATHFMT_SKIP) and \
                    not safe_piece(ivs[0]):
                add("PATH", s, "폴더에 이름을 붙여 경로 만들기", ivs[0])
        if len(body) < 6 or len(body) > 4000 or not sql_like(body):
            continue
        for v in interp_vars(body, q, pre, lang):
            if not safe_piece(v):
                cut = body.find(v)
                add("SQLI", s + len(q) + max(cut, 0), clause_before(body[:max(cut, 0)]), v)
        has_fmt = any(k in body for k in ("%s", "%d", "%v", "%q")) or ("{}" in body or "{0}" in body)
        if has_fmt:
            a = code.rfind("\n", 0, s) + 1
            around = code[max(0, s - 60):min(len(code), e + 200)]
            tail = code[e:e + 40].lstrip()
            if any(k in around for k in FMT_FN) or (lang == "py" and tail.startswith("%")) or (lang == "rb" and tail.startswith("%")):
                if not ("{}" in body and ".format(" not in around and "%" not in body):
                    cut = min([p for p in (body.find(k) for k in ("%s", "%d", "%v", "%q", "{}", "{0}")) if p != -1] or [0])
                    if not fmt_is_fixed(body, code, e):
                        add("SQLI", s, clause_before(body[:cut]), "형식 문자열")
            del a
        j = e
        while j < len(code) and code[j] in " \t\n":
            j += 1
        if j < len(code) and code[j] == cat_op and not code.startswith("++", j) and not code.startswith("+=", j):
            k = j + 1
            while k < len(code) and code[k] in " \t\n":
                k += 1
            if k < len(code) and code[k] != "\x01":
                piece = _piece_after(code, text, k)
                if not safe_piece(piece):
                    add("SQLI", k, clause_before(body), piece)
        j = s
        while j > 0 and code[j - 1] in " \t\n":
            j -= 1
        if j > 0 and code[j - 1] == cat_op and (j < 2 or code[j - 2] != cat_op):
            k = j - 1
            while k > 0 and code[k - 1] in " \t\n":
                k -= 1
            if k > 0 and code[k - 1] != "\x01":
                piece = _piece_before(code, text, k)
                if not safe_piece(piece) and len(piece) < 120:
                    add("SQLI", s, "(앞에서 이어 붙임)", piece)

    if lang == "js":                                          # 계산된 키에 값을 쓰는 자리: obj[key] = v, obj[a][b] = v
        tl, cl = text.split(chr(10)), code.split(chr(10))
        cl_ns = [x.replace(" ", "") for x in cl]
        off = 0
        for n, c in enumerate(cl):
            q = c.find("] =")
            while q != -1:
                nxt = c[q + 3:q + 4]
                if nxt not in ("=", ">"):
                    depth, o = 0, q
                    while o >= 0:
                        if c[o] == "]":
                            depth += 1
                        elif c[o] == "[":
                            depth -= 1
                            if depth == 0:
                                break
                        o -= 1
                    key = c[o + 1:q].strip() if o > 0 else ""
                    base_ok = o > 0 and (c[o - 1].isalnum() or c[o - 1] in "_$])")
                    lhs = c[:o].rstrip()
                    decl = lhs.split()[-2:] if lhs.split() else []
                    if key and base_ok and proto_key(key) and not any(d in ("const", "let", "var") for d in decl[:1])                             and not lhs.rstrip().endswith(("const", "let", "var", ",", "{", "(")):
                        lo, hi = max(0, n - 40), min(len(tl), n + 12)
                        near = " ".join(tl[lo:hi]).lower()
                        base = lhs
                        two = base.endswith("]")                         # obj[a][b] = v
                        while base.endswith("]") and "[" in base:
                            base = base[:base.rfind("[")].rstrip()
                        bname = "".join(ch if (ch.isalnum() or ch in "_$.") else " " for ch in base).split()
                        bname = bname[-1] if bname else ""
                        back = [x.replace(" ", "") for x in cl[lo:n + 1]]
                        walk = bool(bname) and "." not in bname and any((bname + "=" + bname + "[") in x for x in cl_ns[max(0, n - 15):n + 15])
                        fresh = bool(bname) and "." not in bname and any(x.find(bname + "={}") != -1 or x.find(bname + ":Record<") != -1 or
                                                                           x.find(bname + "=Object.create(") != -1 for x in back)
                        kw = "".join(ch if (ch.isalnum() or ch in "_$") else " " for ch in key).split()
                        k0 = kw[0] if kw else ""
                        loop = bool(k0) and any(("for(const" + k0 + "in") in x or ("for(let" + k0 + "in") in x or ("for(var" + k0 + "in") in x or
                                                ("for(" + k0 + "in") in x or
                                                ((("const" + k0 + "of") in x or ("let" + k0 + "of") in x or ("[" + k0 + ",") in x) and
                                                 ("Object.keys(" in x or "Object.entries(" in x or "getOwnPropertyNames(" in x))
                                                for x in cl_ns[max(0, n - 20):n + 1])
                        kind = "객체를 따라 내려가며 쓰기" if walk else "두 단계 키에 쓰기" if two else                             "반복문 키로 다른 객체에 복사" if loop and not fresh else "새 객체에 계산된 키로 쓰기" if fresh else ""
                        if kind and not any(g in near for g in PROTO_GUARD):
                            add("PROTO", off + o, kind, key)
                q = c.find("] =", q + 3)
            off += len(c) + 1

    for ln, cat, where, piece in FC.scan_lines(text, lang):  # 줄 모양으로 잡는 판단·설정 자리
        if (cat, ln) not in seen:
            seen.add((cat, ln))
            rows.append({"line": ln, "cat": cat, "where": where, "piece": piece, "code": " ".join(text.split(chr(10))[ln - 1].split())[:200],
                         "skills": FC.SKILLS[cat]})

    for name in RAWQ.get(lang, ()):                          # 질의 전체가 요청 객체의 필드: db.Query(ctx, req.RawQuery)
        p = code.find(name)
        while p != -1:
            a = p + len(name)
            depth, z = 0, a
            while z < len(code) and z - a < 200:
                if code[z] == "(":
                    depth += 1
                elif code[z] == ")":
                    if depth == 0:
                        break
                    depth -= 1
                z += 1
            raw = code[a:z]
            if 0 < len(raw) < 160 and "\x01" not in raw:
                ws = "".join(ch if (ch.isalnum() or ch in "_$.") else " " for ch in raw.replace("->", ".")).split()
                for w in ws:
                    seg = w.strip(".").split(".")
                    if len(seg) >= 2 and seg[0].lstrip("$").lower() not in RAWQ_OWN and seg[-1].lower() in RAWQ_FIELD and                             (seg[-1].lower().startswith("raw") or any(k in seg[0].lower() for k in ("req", "param", "input", "body", "query", "args", "opts", "option", "payload", "dto", "form"))):
                        add("SQLI", p, "질의 전체가 요청 필드", w)
                        break
            p = code.find(name, p + len(name))

    for cat, per in CALLS.items():
        for name in per.get(lang, ()):
            p = code.find(name)
            while p != -1:
                ok = p == 0 or not (code[p - 1].isalnum() or code[p - 1] in "_$") or name[0] in ".-\" "
                if ok and name in BARE and p > 0 and code[p - 1] in ".>:":      # re.exec(str) · $pdo->exec($sql) · obj.eval(x)
                    recv = code[max(0, p - 24):p].lower()
                    ok = name in ("exec(", "execSync(") and any(k in recv for k in ("child", "cp.", "process.", "shell"))
                if ok and not code[max(0, p - 9):p].strip().endswith(("function", "def", "func")):
                    a = p + len(name)
                    if name.endswith("("):
                        depth, z = 0, a
                        while z < len(code) and z - a < 400:
                            if code[z] in "([{":
                                depth += 1
                            elif code[z] in ")]}":
                                if depth == 0:
                                    break
                                depth -= 1
                            z += 1
                    else:
                        z = code.find("\n", a)
                        z = len(code) if z == -1 else z
                    raw = code[a:z]
                    words = "".join(ch if (ch.isalnum() or ch in "_$.") else " " for ch in raw.replace("\x01", " ")).split()
                    words = [w.strip(".") for w in words if w.strip(".") and w.lower() not in KW_ARG and not w.replace(".", "").isdigit()]
                    interp = any(interp_vars(text[x[0] + len(x[2]):x[1] - len(x[2])], x[2], x[3], lang)
                                 for x in lits if a <= x[0] < z)
                    piece = " ".join(text[a:z].split())[:80]
                    dyn = bool(words) or interp
                    if cat == "REDIRECT" and name == "header(":
                        dyn = dyn and "location" in text[a:a + 40].lower()
                    if dyn and not interp and words and all(w in CONST_WORD or (w.replace("_", "").isalnum() and w.upper() == w) or
                                                            w.split(".")[0] in ("path", "os") for w in words):
                        dyn = False                          # 상수·__DIR__ 만으로 만든 경로·명령
                    if dyn and cat == "REDIRECT":
                        arg0 = text[a:z].lstrip()
                        low0 = arg0.lower().replace(" ", "")
                        first = next((x for x in lits if x[0] >= a and x[0] < z and not text[a:x[0]].strip()), None)
                        if arg0[:1] == "[" or low0.startswith("array("):
                            dyn = False                      # 라우트 배열 — 프레임워크가 자기 주소를 만든다
                        elif any(low0.startswith(k) or ("->" + k) in low0[:60] or ("." + k) in low0[:60] or ("::" + k) in low0[:60] for k in ROUTE_CALL) \
                                and not any(k in low0 for k in ("request", "$_", "referer", "req.", "input(", "query")):
                            dyn = False                      # 주소 생성 함수의 결과
                        elif first is not None and not interp:
                            fb = text[first[0] + len(first[2]):first[1] - len(first[2])]
                            if fb[:1] == "/" and fb[:2] not in ("//", "/" + chr(92)) and len(fb) > 1:
                                dyn = False                  # 자기 사이트 경로로 시작하는 문자열에 값을 덧붙임
                    if dyn and (interp or not words or not all(safe_piece(w) for w in words)) and "=>" not in piece[:3]:
                        add(cat, p, name.strip("(. \"+="), piece)
                p = code.find(name, p + len(name))
    return rows


def load_candidates(paths: list) -> dict:
    have: dict = {}
    for p in paths:
        try:
            d = json.loads(io.open(p, encoding="utf-8").read())
        except (OSError, ValueError):
            continue
        for c in (d if isinstance(d, list) else d.get("candidates", [])):
            if isinstance(c, dict) and c.get("file"):
                have.setdefault(str(c["file"]).replace("\\", "/"), []).append(int(c.get("line") or 0))
    return have


def scan(root: Path, cands: dict | None = None, cats: set | None = None) -> list:
    out = []
    cands = cands or {}
    EXTRA_SAFE.clear()
    todo, learned = [], set()
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x.lower() not in FV.SKIP_DIR and not x.startswith(".")]
        for f in files:
            lang = EXT.get(os.path.splitext(f)[1].lower())
            low = f.lower()
            if not lang or low.endswith((".min.js", ".d.ts", "_test.go", ".test.js", ".test.ts", ".spec.ts", ".spec.js", ".bundle.js")) or \
                    low.startswith("test_") or low.endswith(("test.java", "tests.java", "test.php", "test.kt", "_test.py", "_test.rb")):
                continue
            p = os.path.join(d, f)
            try:
                if os.path.getsize(p) > MAX_BYTES:
                    continue
                text = io.open(p, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            if any(k in text.lower() for k in ESC_BODY):
                learned.update(learn_escapers(text, lang))
            todo.append((rel, lang, text))
    EXTRA_SAFE.update(learned)                             # 1차: 이 저장소의 이스케이프 함수를 먼저 모은 뒤 2차에서 자리를 찾는다
    for rel, lang, text in todo:
        have = cands.get(rel, [])
        for r in scan_text(text, lang):
            if cats and r["cat"] not in cats:
                continue
            if any(abs(r["line"] - h) <= 3 for h in have):
                continue
            out.append(dict(r, file=rel, lang=lang))
    first = ("ORDER BY", "GROUP BY", "LIMIT", "OFFSET")
    out.sort(key=lambda r: ((0 if r["where"] in first else 1 if r["where"] in IDENT_CLAUSE else 2) if r["cat"] == "SQLI" else 3,
                            r["cat"], r["file"], r["line"]))
    return out


def main() -> int:
    a = sys.argv[1:]
    if not a or a[0].startswith("-"):
        print(__doc__)
        return 0
    cands, cats, i = [], None, 1
    while i < len(a):
        if a[i] == "--candidates":
            i += 1
            while i < len(a) and not a[i].startswith("--"):
                cands.append(a[i])
                i += 1
            continue
        if a[i] == "--cat" and i + 1 < len(a):
            cats = {x.strip().upper() for x in a[i + 1].split(",")}
            i += 1
        i += 1
    rows = scan(Path(a[0]), load_candidates(cands), cats)
    if "--out" in a:
        io.open(a[a.index("--out") + 1], "w", encoding="utf-8", newline="\n").write(json.dumps(rows, ensure_ascii=False, indent=1))
    if "--json" in a:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
    else:
        for r in rows:
            print(f"{r['file']}:{r['line']}  {r['cat']}  자리={r['where']}  값={r['piece']}\n    {r['code']}")
        n = {}
        for r in rows:
            n[r["cat"]] = n.get(r["cat"], 0) + 1
        print(f"\n위험 동작 자리 {len(rows)}개 {n} (취약점이 아니라 '볼 곳' 목록 — 끼워 넣는 값의 출처를 따라갈 것)")
    return 0


if __name__ == "__main__":
    for _st in (sys.stdout, sys.stderr):                   # 콘솔이 cp949 여도 깨지지 않게
        if hasattr(_st, "reconfigure"):
            _st.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
