"""문(필터·미들웨어·보안 설정)의 코드가 이름으로 묻는 설정이 어느 파일 몇째 줄에 적혀 있는지 찾는다.

로그인 없이 열어 둘 주소를 코드가 아니라 설정 파일에 적는 곳이 많다. 그 줄을 같이 싣지 않으면 검토하는 쪽은 무엇이 열려 있는지 알 수 없다.
  @Value("${auth.open-paths}")             application.yml 의 auth: open-paths:
  config('gate.open')                      config/gate.php 의 'open' =>
  Configuration.GetSection("Auth:Open")    appsettings.json
  process.env.OPEN_PATHS                   .env
주소를 적은 것만 돌려준다. 같은 자리에서 묻는 비밀 열쇠(jwt.secret)를 검토 글에 싣지 않기 위해서다."""
from __future__ import annotations

ASKS = ("config(", "conf.get(", "config.get(", "config::get(", "service.get<", "service.get(", "getproperty(", "getrequiredproperty(", "getinitparameter(", "getsection(", "getstringslice(", "getstring(", "getvalue<", "getenv(", "env(",
        "environ[", "environ.get(", "env.fetch(", "env[", "config[", "configuration[", "process.env.", "import.meta.env.", "prefix = ", "prefix=", "configurationproperties(", "getattr(settings,")
OBJECTS = ("cfg.", "conf.", "config.", "configuration.x.", "settings.", "options.", "options.value.", "props.", "properties.")               # 설정을 담은 것: config.auth.open
FILES = ("application", "bootstrap", "appsettings", "config", "settings", "setting", ".env", "gate", "security", "auth")
CODE = (".php", ".py", ".rb", ".js", ".ts", ".cjs", ".mjs")
EXTS = (".yml", ".yaml", ".properties", ".json", ".toml", ".env", ".ini", ".cfg")
LISTS = ("open", "path", "url", "uri", "exclu", "permit", "white", "skip", "ignor", "allow", "public", "anonym", "bypass", "route")         # 주소를 적는 설정의 이름에 나오는 말
# 그 가운데 확인하지 않을 주소를 적는 이름의 낱말: openPaths · permit-all · IGNORE_URLS (openid · baseUrl · publicKey 는 아니다)
FREE = ("open", "opens", "opened", "exclude", "excludes", "excluded", "exclusion", "exclusions", "permit", "permits", "permitted", "white", "whites", "whitelist", "whitelists", "whitelisted", "skip", "skips",
        "skipped", "ignore", "ignores", "ignored", "anonymous", "anon", "bypass", "allowlist", "unauthenticated", "unprotected", "noauth", "nologin")
SECRET = ("secret", "password", "passwd", "pwd", "privatekey", "apikey", "accesskey", "credential", "token", "salt")
LONG = 14                                                     # 한 설정에서 보여 줄 줄 수


def canon(s: str) -> str:
    """open-paths · openPaths · OPEN_PATHS 는 같은 이름이다"""
    return "".join(c for c in s if c not in "-_").lower()


def asked(line: str, ext: str) -> list:
    """이 줄이 이름으로 묻는 설정들"""
    low, out = line.lower(), []
    for w in ("${", *ASKS) if ext in (".java", ".kt", ".xml", ".yml", ".yaml", ".properties") else ASKS:
        i = low.find(w)
        while i >= 0:
            rest = line[i + len(w):]
            if w == "${":
                name = rest.split("}")[0].split(":")[0]
            elif w.endswith("env."):
                name = "".join(c if c.isalnum() or c == "_" else " " for c in rest[:60]).split(" ")[0]
            else:
                rest = rest.split("(", 1)[1] if w.endswith("<") and "(" in rest else rest
                rest = rest.lstrip().removeprefix("name").removeprefix("value").lstrip(" =")
                name = rest[1:].split(rest[0])[0] if rest[:1] in ("'", '"') else ""
            if 2 < len(name) < 80 and all(c.isalnum() or c in "._-:" for c in name) and name not in out and not (ext == ".xml" and "." not in name):       # struts.xml 의 ${url} 은 설정이 아니다
                out.append(name)
            i = low.find(w, i + len(w))
    for w in OBJECTS:
        i = low.find(w)
        while i >= 0:
            z = i + len(w)
            while z < len(line) and (line[z].isalnum() or line[z] in "_."):
                z += 1
            name = line[i + len(w):z]
            if line[z:z + 1] in ("(", "?") or line[z:z + 2] in (" {", " ("):          # config.auth.open.some( · open_paths.any? { · props.getPermitAll()
                up, dot, last = name.rpartition(".")
                name = up + dot + last[3].lower() + last[4:] if last.startswith("get") and last[3:4].isupper() else up
            name = name.removeprefix("Value.")                 # IOptions<T>: options.Value.OpenPaths
            if (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_" and i > 1 and line[i - 2].isalnum())) and len(name) > 3 and name[-1] != "." and any(x in name.lower() for x in LISTS) and name not in out:
                out.append(name)
            i = low.find(w, i + len(w))
    return out


def frees(key: str) -> bool:
    """이름이 '확인하지 않을 주소' 를 뜻하는가"""
    out, was = "", ""
    for c in key:                                             # openPaths → open Paths
        out += (" " if c.isupper() and was.islower() else "") + (c if c.isalnum() else " ")
        was = c
    words = out.lower().split()
    return any(w in FREE for w in words) or "public" in words and any(w in words for w in ("path", "paths", "url", "urls", "uri", "uris", "route", "routes", "endpoints", "pages"))


def _key(line: str) -> tuple:
    """(들여쓴 칸, 그 줄이 이름을 적는 설정). 이름을 적는 줄이 아니면 이름이 빈 글이다"""
    t = line.strip().removeprefix("- ").removeprefix("export ").removeprefix("const ").removeprefix("config.")
    cut = min((i for i in (t.find(":", 1), t.find("=", 1)) if i > 0), default=-1)
    name = t[:cut].strip().strip("'\"`").split("['")[-1].split('["')[-1].strip("'\"] ") if cut > 0 else ""
    return len(line) - len(line.lstrip()), name if name and all(c.isalnum() or c in "._-$" for c in name) else ""


def _end(ls: list, i: int) -> int:
    """i 줄에서 시작하는 값이 끝나는 줄"""
    line, j = ls[i], i
    depth = sum(line.count(c) for c in "([{") - sum(line.count(c) for c in ")]}")
    if depth > 0:
        while j + 1 < len(ls) and depth > 0:
            j += 1
            depth += sum(ls[j].count(c) for c in "([{") - sum(ls[j].count(c) for c in ")]}")
        return j
    while j < len(ls) and ls[j].rstrip().endswith("\\"):      # .properties 의 이어지는 줄
        j += 1
    ind = len(line) - len(line.lstrip())
    while line.rstrip().endswith(":") and j + 1 < len(ls) and ls[j + 1].strip() and (len(ls[j + 1]) - len(ls[j + 1].lstrip()) > ind or ls[j + 1].lstrip().startswith("- ")):
        j += 1
    return min(j, len(ls) - 1)


def _path(ls: list, i: int, ind: int, name: str) -> str:
    """위로 올라가며 이름을 이은 것: auth.open-paths"""
    out = name
    for j in range(i - 1, -1, -1):
        if not ls[j].strip() or ind == 0:
            if ind == 0:
                break
            continue
        k, up = _key(ls[j])
        if k < ind and ls[j].rstrip().endswith((":", "{", "[", "(")):
            out, ind = (up + "." + out if up else out), k
    return out


def _addresses(rows: list) -> int:
    """이 줄들에 적은 주소의 수 (http://… 는 다른 서버의 주소라 세지 않는다). open/* 처럼 여러 주소를 가리키는 모양은 둘로 친다"""
    n = 0
    for x in rows:
        for w in "".join(" " if c in "\"'`,;[](){}<>|=" else c for c in x).split():
            n += ("/" in w.replace("//", "") and "://" not in w) * (1 + ("*" in w))
    return n


def is_settings(rel: str) -> bool:
    low = rel.lower()
    base, folder = low.rsplit("/", 1)[-1], low.rsplit("/", 1)[0].rsplit("/", 1)[-1] if "/" in low else ""
    inside = folder in ("config", "conf", "configs", "settings", "initializers")
    if base.endswith(CODE):
        return inside or base.startswith(("config", "settings"))
    return base == "web.xml" or (base.endswith(EXTS) or base.startswith(".env")) and (inside or base.startswith(FILES)) and "lock" not in base


def _inline(ls: list, i: int, need: list) -> bool:
    """한 줄에 몰아 적은 것: "auth": {"open": ["/login"]}. 윗 이름은 이 줄이나 그 위에 나오면 된다"""
    t = canon(ls[i])
    for q in ('"', "'", " ", "{", ","):
        for z in ('":', "':", ":", '"=>', "'=>", "' =>", '" =>'):
            if q + need[-1] + z in t:
                above = canon("\n".join(ls[max(0, i - 60):i + 1]))
                return all(s in above for s in need[:-1])
    return False


def where(files: list, lines, key: str) -> list:
    """그 이름의 설정이 적힌 곳들 → [(파일, 시작, 끝)] (0부터, 많아야 둘). lines(파일) → 줄들"""
    segs, out = [canon(s) for s in key.replace("::", ".").replace(":", ".").replace("__", ".").split(".") if s], []
    if not segs or any(w in "".join(segs) for w in SECRET):
        return []
    for f in sorted(files, key=lambda f: (len(f.rsplit("/", 1)[-1]), f)):
        ls = lines(f)
        stem = canon(f.rsplit("/", 1)[-1].split(".")[0])
        need = segs[1:] if f.endswith(".php") and len(segs) > 1 and segs[0] == stem else segs
        if f.endswith(".php") and segs == [stem] and _addresses(ls[1:]):              # config('gate')['open']
            return [(f, 0, min(len(ls) - 1, LONG))]
        for i, line in enumerate(ls if len(ls) < 5000 else ()):
            if need[-1] not in canon(line):
                continue
            ind, name = _key(line)
            if f.endswith(".xml"):                           # web.xml 의 <param-name>excludes</param-name>
                hit, z = f"<param-name>{key}</param-name>" in "".join(line.split()), min(i + 2, len(ls) - 1)
            else:
                hit = name and canon(name).split(".")[-1] == need[-1] and ("." + canon(_path(ls, i, ind, name))).endswith("." + ".".join(need)) or _inline(ls, i, need)
                z = _end(ls, i) if hit else i
            if hit and _addresses(ls[i:z + 1] if not f.endswith(".xml") else [x.replace("</", "<") for x in ls[i:z + 1]]) > (not frees(key)):         # 이름이 '열어 둘 주소' 가 아니면(loginUrl) 여럿일 때만
                out.append((f, i, min(z, i + LONG)))
                if len(out) == 2:
                    return out
        if out:                                              # 파일 이름이 짧은 것, 곧 모든 환경에 걸리는 것만 본다
            return out
    return out


def _names(text: str) -> set:
    return set("".join(c if c.isalnum() or c == "_" else " " for c in text).split()) - {"public", "private", "protected"}


def _holders(files: list, lines, rel: str, text: str) -> list:
    """이 문이 쓰는 설정 클래스(@ConfigurationProperties(prefix = "security.ignore") class IgnoreWhites) → [(앞 이름, 그 클래스의 글)]"""
    if not rel.endswith((".java", ".kt")):
        return []
    said, out = _names(text), []
    for f in files:
        stem = f.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        if f != rel and f.endswith((".java", ".kt")) and stem in said and stem[:1].isupper():
            at = next((l for l in lines(f) if "ConfigurationProperties(" in l and '"' in l), "")
            if at:
                out.append((at.split('"')[1], "\n".join(lines(f))))
    return out[:4]


def _under(files: list, lines, prefix: str, used: set) -> tuple | None:
    """그 앞 이름 아래에서 이 문이 쓰는 값의 줄: security.ignore 아래의 whites"""
    top = "." + ".".join(canon(s) for s in prefix.split("."))
    for f in sorted((f for f in files if f.endswith((".yml", ".yaml", ".properties"))), key=lambda f: (len(f.rsplit("/", 1)[-1]), f)):
        ls = lines(f)
        for i, line in enumerate(ls if len(ls) < 5000 else ()):
            ind, name = _key(line)
            if name and canon(name).split(".")[-1] in used and (top + "." in "." + canon(_path(ls, i, ind, name))):
                z = _end(ls, i)
                if _addresses(ls[i:z + 1]):
                    return f, i, min(z, i + LONG)
    return None


def _hidden(line: str) -> bool:
    """비밀값을 적은 줄인가 (검토 글에 싣지 않는다)"""
    t, cut = canon(line), max(line.find(":"), line.find("="))
    return cut > 0 and any(w in t for w in SECRET)


def beans(files: list, lines) -> dict:
    """XML 에 적은 빈 가운데 값을 받는 것: 클래스 이름 → [(파일, 시작, 끝)]. 전자정부 프레임워크의 인터셉터·필터는 열어 둘 주소를 여기서 받는다"""
    out: dict = {}
    for f in files:
        low = f.lower()
        if not low.endswith(".xml") or any(w in low for w in ("pom.xml", "sql", "mapper", "/test/", "build.xml", "log4j", "logback")):
            continue
        ls = lines(f)
        for i, line in enumerate(ls if len(ls) < 4000 else ()):
            p = line.find("<bean ")
            if p < 0:
                continue
            z, head = i, line[p:]
            while ">" not in head and z + 1 < len(ls) and z - i < 8:
                z += 1
                head += " " + ls[z]
            if 'class="' not in head or head.split(">")[0].endswith("/") and " p:" not in head and " c:" not in head:
                continue
            nm = head.split('class="')[1].split('"')[0].rsplit(".", 1)[-1]
            while "</bean>" not in ls[z] and z + 1 < len(ls) and z - i < 60 and not head.split(">")[0].endswith("/"):
                z += 1
            if _addresses([x.replace("</", "<").replace("/>", ">").replace('class="', "") for x in ls[i:z + 1]]):
                out.setdefault(nm, []).append((f, i, z))
    return out


def _bare(lines, at: list) -> list:
    """묶음째 고른 설정에서 비밀값을 적은 줄은 빼고 나눈다"""
    out = []
    for f, a, b in at:
        start = None
        for n in range(a, b + 2):
            if n <= b and not _hidden(lines(f)[n]):
                start = n if start is None else start
            elif start is not None:
                out += [(f, start, n - 1)] if any(c.isalnum() for x in lines(f)[start:n] for c in x) else []           # 닫는 괄호만 남은 조각은 뺀다
                start = None
    return out


def told(files: list, lines, rel: str, rs: list, limit: int = 3) -> tuple:
    """문이 묻는 설정이 적힌 자리들 → ([(파일, 시작, 끝)], 주소 목록 같은데 적힌 곳을 못 찾은 이름들).
    보여 주는 줄 rs 밖의 필드(@Value("${auth.open}") private String[] open;)에서 물으면 그 줄도 함께 돌려준다"""
    ls, ext, keys, out, lost = lines(rel), "." + rel.rsplit(".", 1)[-1].lower(), {}, [], []
    seen = {n for a, b in rs for n in range(a, min(b, len(ls) - 1) + 1)}
    for n in [*sorted(seen), *(n for n in range(len(ls) if len(ls) < 600 else 0) if n not in seen)]:
        if not ls[n].lstrip().startswith(("import ", "package ", "using ", "//", "*", "#")) or ls[n].lstrip().startswith("#{"):
            for k in asked(ls[n], ext):
                keys.setdefault(k, n)
    text = "\n".join(ls)
    held = _holders(files, lines, rel, text)
    files = [f for f in files if is_settings(f) and f != rel] if keys or held else []
    for prefix, body in held:
        used = {canon(w[3:] if w.startswith("get") and w[3:4].isupper() else w) for w in _names(text)} & {canon(w) for w in _names(body)}
        at = _under(files, lines, prefix, used)
        if at:
            out.append(at)
        else:
            lost += [f"{prefix}.{w}" for w in sorted(_names(body)) if canon(w) in used and frees(w) and not w[0].isupper() and not any(x in canon(w) for x in SECRET)]
    for k, n in list(keys.items())[:16]:
        at = [x for x in where(files, lines, k) or where([rel], lines, k) if x not in out and not (x[0] == rel and x[1] in seen)]           # app.config['OPEN'] = [...] 처럼 같은 파일에서 넣어 둔 것
        gone = not at and not where([rel], lines, k) and frees(k.rsplit(".", 1)[-1].rsplit(":", 1)[-1]) and not any(w in canon(k) for w in SECRET) and \
            f'getInitParameter("{k}")' not in text and not where(files, lines, k)
        if n not in seen and (at or gone):
            z = n + 1 if ls[n].strip().startswith("@") and ls[n].strip().endswith(")") and n + 1 < len(ls) else n
            at = [(rel, n, z), *at]
        out += at
        lost += [k] if gone else []
        if sum(x[0] != rel for x in out) >= limit:
            break
    return _bare(lines, out), lost[:3]
