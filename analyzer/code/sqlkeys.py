"""SQL 글에서 '어떤 값으로 줄을 고르는가' 를 읽는다: WHERE order_no = #{orderNo} → (order_no, orderNo).

MyBatis · iBatis 의 매퍼 XML, 어노테이션(@Select, @Query), 코드에 적힌 SQL 에 같이 쓴다. 정규식 대신 글자를 앞에서부터 읽는다.
"""
from __future__ import annotations

import re

_TAGS = ("select", "insert", "update", "delete", "statement", "procedure")
_NAME = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.")


def _strip_comments(s: str) -> str:
    """주석을 지운다 (줄 번호가 밀리지 않게 줄바꿈은 남긴다)"""
    for a, b in (("<!--", "-->"), ("/*", "*/")):
        out, at = [], 0
        while (i := s.find(a, at)) >= 0:
            j = s.find(b, i)
            end = j + len(b) if j >= 0 else len(s)
            out += [s[at:i], "\n" * s.count("\n", i, end)]
            at = end
        s = "".join(out) + s[at:]
    return s


def _at_word(low: str, w: str) -> int:
    i = low.find(w)
    while i >= 0:
        if (i == 0 or not (low[i - 1].isalnum() or low[i - 1] == "_")) and not (low[i + len(w):i + len(w) + 1].isalnum() or low[i + len(w):i + len(w) + 1] == "_"):
            return i
        i = low.find(w, i + 1)
    return -1


_TOKENS = re.compile(r"[()]|\b(?:select|set|from|where|union)\b")


def listless(sql: str) -> str:
    """SELECT 목록과 SET 에 든 묶음을 빈칸으로 (자리는 그대로): select b.*, (select 'Y' from fav where user_id = :me) as fav_yn from board b where b.id = :id. 보여 주거나 저장할 값을 만드는 것이지 줄을 거르는 것이 아니다.
    그 SELECT 에 따로 WHERE 가 없으면 그대로 둔다: select exists (select 1 from members where team_id = :id and user_id = :me)"""
    low = sql.lower()
    if "select" not in low or "where" not in low or len(low) != len(sql):
        return sql
    drop, here, up = [], None, []                            # here: 지금 묶음의 SELECT · SET → [거기 든 묶음들, FROM 을 지났는가, SET 인가]
    for m in _TOKENS.finditer(low):
        w, i = m.group(), m.start()
        if w == "(":
            up.append((here, i + 1))
            here = None
        elif w == ")":
            here, a = up.pop() if up else (None, i)
            if here is not None and not here[1] and i - a > 1:
                here[0].append((a, i))
        elif low[i - 1:i] in (".", "/"):                     # knex.select("id").from("notes").where(…) · </set>
            continue
        elif w == "from" and here is not None:
            here[1] = True
        elif w == "where" and here is not None and (here[1] or here[2]):
            drop += here[0]
            here = None
        elif w != "where":
            here = [[], False, w == "set"] if w != "union" and w != "from" else None
    for a, z in drop:
        sql = sql[:a] + " " * (z - a) + sql[z:]
    return sql


def _plain(sql: str) -> str:
    """자리를 지킨 채 줄을 고르는 것과 상관없는 글을 지운 것: 따옴표 안의 글 · SELECT 목록에 든 묶음"""
    low = sql.lower()
    i = low.find("'") + 1                                    # 'update … where id = ?': 구문을 감싼 따옴표는 글을 여는 것이 아니다
    i = 0 if any(w in low[:i] for w in ("select", "update", "delete", "insert", "merge", "where")) else i
    while (i := low.find("'", i)) >= 0 and (j := low.find("'", i + 1)) >= 0:                 # select 'where' as w …
        low = low[:i + 1] + " " * (j - i - 1) + low[j:]
        i = j + 1
    return listless(low)


def where_at(sql: str) -> int:
    """줄을 고르는 조건이 시작하는 자리 (없으면 -1). MERGE 는 ON 부터"""
    low = _plain(sql)
    return _at_word(low, "on" if low.lstrip().startswith("merge") else "where")


def _column(before: str) -> tuple:
    """값 앞의 글 → (열, 견주는 방법). "o.order_no = " → ("order_no", "=")"""
    t = before.rstrip()
    while t.endswith(">") and (i := t.rfind("<")) >= 0 and (t[i + 1:i + 2].isalpha() or t[i + 1:i + 2] == "/"):          # AND no IN <foreach …>#{no}
        t = t[:i].rstrip()
    op, j = "", len(t)
    if t.endswith(","):                                      # id in (#{a}, #{b}): 묶음을 연 자리까지 간다
        d = 0
        while j and d >= 0:
            j -= 1
            d += (t[j] == ")") - (t[j] == "(")
        t = t[:j + 1] if d < 0 else t
    while t and t[-1] in "(<>=!%'\"|,":
        op = t[-1] + op if t[-1] in "<>=!" else op
        t = t[:-1].rstrip()
    low = t.lower()
    for w in ("not in", "in", "like", "between", "and"):
        if low.endswith(" " + w):
            op, t = w, t[:-len(w)].rstrip()
            break
    j = len(t)
    while j and t[j - 1] in _NAME:
        j -= 1
    return t[j:].rpartition(".")[2], op


def _loops(sql: str) -> dict:
    """<foreach collection="orderNos" item="no"> → {no: orderNos}"""
    out, i = {}, sql.find("<foreach")
    while i >= 0:
        e = sql.find(">", i)
        at = {}
        for w in ("collection", "item"):
            j = sql.find(w, i, e if e > 0 else None)
            q = min((x for x in (sql.find('"', j), sql.find("'", j)) if x >= 0), default=-1) if j >= 0 else -1
            if q >= 0:
                at[w] = sql[q + 1:sql.find(sql[q], q + 1)]
        if len(at) == 2:
            out[at["item"]] = at["collection"]
        i = sql.find("<foreach", i + 1)
    return out


def names(sql: str, start: int = 0) -> list:
    """이름을 적어 넣은 값 → [(열, 견주는 방법, 이름)]: #{a.b}, #name#, ${x}, :name, @Name"""
    out, i, n, loops = [], start, len(sql), _loops(sql)
    while i < n:
        ch, nm, e = sql[i], "", i + 1
        if ch in "#$" and sql[i + 1:i + 2] == "{":
            e = sql.find("}", i)
            if e < 0:
                break
            nm = sql[i + 2:e].split(",")[0].strip()
            e += 1
        elif ch in "#:@" and sql[i + 1:i + 2].isalpha() and sql[i - 1:i] not in (":", "@", "#") and not sql[i - 1:i].isalnum():
            e = i + 1
            while e < n and sql[e] in _NAME:
                e += 1
            nm = sql[i + 1:e].rstrip(".")
            if ch == "#":                                    # iBatis 의 #name# (#name:VARCHAR#)
                z = sql.find("#", e)
                nm, e = (nm, z + 1) if 0 <= z - e < 30 else ("", e)
        if nm:
            col, op = _column(sql[max(0, i - 200):i])
            root = nm.split(".")[0].split("[")[0]
            out.append((col, op, loops.get(root, nm) if root in loops else nm))
        i = max(e, i + 1)
    return out


def _tables(low: str) -> dict:
    """FROM · JOIN · UPDATE 뒤에 적은 표와 그 별명 → {부르는 이름: 표}: from studio_members s → {studio_members: studio_members, s: studio_members}"""
    ws, out, i = low.replace(",", " , ").replace("(", " ( ").replace(")", " ) ").split(), {}, 0
    while i < len(ws):
        if ws[i] in ("from", "join", "update", "into", "using", ",") and i + 1 < len(ws) and ws[i + 1][:1].isalpha():
            t = ws[i + 1].strip('"`[]').rpartition(".")[2].strip('"`[]')
            as_ = ws[i + 3:i + 4] if ws[i + 2:i + 3] == ["as"] else ws[i + 2:i + 3]
            out[t] = t
            if as_ and as_[0].isidentifier() and as_[0] not in _AFTER:
                out[as_[0]] = t
        i += 1
    return out


_AFTER = frozenset(("where", "on", "join", "inner", "left", "right", "full", "cross", "natural", "using", "as", "lateral", "set", "order", "group", "limit", "union", "for", "values", "returning", "having", "fetch"))
_WHOLE = frozenset(("role", "roles", "authority", "authorities", "permission", "permissions", "privilege", "privileges", "grant", "grants", "admin", "admins", "administrator", "administrators", "staff", "superuser", "superusers", "operator", "operators",
                    "employee", "employees"))                # 서비스 전체에서 맡은 일을 적어 두는 표
_PEOPLE = ("user", "account", "person", "people", "profile", "customer", "principal")
_OPS = ("<>", "!=", "<=", ">=", "=", "<", ">", " in ", " in(", " is ", " like ")


def _split_op(c: str) -> tuple | None:
    """m.role = 'admin' → (m.role, =, 'admin'). 왼쪽이 열 하나가 아니면 None"""
    at = min(((i, -len(op), op) for op in _OPS if (i := c.find(op)) > 0), default=None)
    left = c[:at[0]].strip().replace('"', "").replace("`", "").strip("[]") if at else ""
    return (left, at[2].strip(" ("), c[at[0] + len(at[2].rstrip("(")):].strip()) if left and left.replace(".", "").replace("_", "").isalnum() else None


def _ands(t: str) -> list:
    """괄호 밖의 and 에서 나눈다"""
    out, d, last, i = [], 0, 0, 0
    while i < len(t):
        d += (t[i] == "(") - (t[i] == ")")
        if not d and t.startswith(" and ", i):
            out.append(t[last:i])
            last = i = i + 5
            continue
        i += 1
    return [x.strip() for x in (*out, t[last:])]


def _loose(body: str, outer) -> bool:
    """EXISTS 의 괄호 안이 바깥 줄과 이어지지 않았는가: 조건을 하나도 빠짐없이 읽었고, 번호를 견주는 것이 하나뿐이다(로그인한 사람). 모르는 조건이 있으면 이어진 것으로 본다"""
    from .keys import keylike, _words                        # keys → sqlkeys
    low = " ".join(_plain(body).split())
    at = _at_word(low, "where")
    own = _tables(low[:at]) if at > 0 else {}
    if not own or low.count("select") != 1 or any(set(_words(t)) & _WHOLE for t in own.values()):
        return False
    conds, ids = _ands(low[at + 5:].rstrip(") ").strip() if low[-1:] != ")" or low[:1] != "(" else low[at + 5:-1].strip()), []
    for on in low[:at].split(" on ")[1:]:                    # join teams t on t.id = m.team_id
        conds += _ands(on.partition(" join ")[0].removesuffix(" inner").removesuffix(" left").strip())
    for c in conds:
        c = c[1:-1].strip() if c[:1] == "(" and c[-1:] == ")" and c.count("(") == 1 else c
        bare = c.removeprefix("not ").replace(".", "_").replace('"', "").replace("`", "")
        if bare.isidentifier() and c.split(".")[0] in own or bare.isidentifier() and "." not in c:          # m.active · active
            continue
        if (two := _split_op(c)) is None or not two[2]:
            return False
        col, op, val = two
        root, dot, last = col.partition(".")
        if dot and root not in own or col[0].isdigit():
            return False
        last = last.rpartition(".")[2] or root
        head = val.strip("\"`[]").partition(".")
        if op == "is" or val[:1] in "'0123456789-" or val in ("true", "false", "null") or val.startswith(("now()", "current_", "sysdate", "getdate(")) or op == "in" and val[:2] == "('":
            continue                                         # role = 'manager' · deleted_at is null
        if op in ("<", ">", "<=", ">=", "<>", "!=", "like"):
            return False
        if val[:1].isalpha() and "(" not in val:             # t.id = m.team_id: 안쪽 표끼리 잇는 것이면 괜찮다. m.team_id = f.team_id 는 바깥 줄과 잇는다
            if head[1] and head[0] in own and dot and head[0] not in outer:
                continue
            return False
        path = col.split(".")[1:] if dot else [col]          # JPQL 의 m.member.id 는 member_id 다
        if keylike(last) or keylike("_".join(path)):
            t = own.get(root) or next(iter(own.values()))
            if (last in ("id", "uuid") or last.rpartition("_")[0] and t.startswith(last.rpartition("_")[0])) and len(path) == 1 and (any(w in t for w in _PEOPLE) or last in ("id", "uuid") and "member" in t):
                return False                                 # select 1 from users where id = :me and is_admin: 그 사람 자체를 본다
            ids.append(last)
    return len(ids) == 1


def strays(sql: str, at: int) -> list:
    """WHERE 의 EXISTS 가운데 고르려는 줄과 이어지지 않은 것들의 자리 [(시작, 끝)]: delete from firings where id = $1 and exists (select 1 from studio_members where member_id = $2 and role = 'manager').
    어느 공방에서든 관리자이면 참이라서, 이 줄이 누구의 것인지는 말해 주지 않는다"""
    from .reqread import closing
    low, out, i = _plain(sql), [], max(at, 0)
    outer = _tables(low[:at]) if at > 0 and "exists" in low[at:] else {}
    while at >= 0 and (j := _at_word(low[i:], "exists")) >= 0:
        a = i + j + 6 + len(low[i + j + 6:]) - len(low[i + j + 6:].lstrip())
        i += j + 6
        if low[a:a + 1] == "(":
            z = closing(low, a)
            if _loose(sql[a:z + 1], outer):
                out.append((i - 6, z + 1))
            i = z + 1
    return out


def severed(sql: str, at: int | None = None) -> str:
    """이 줄과 이어지지 않은 EXISTS 를 빈칸으로 (자리는 그대로)"""
    low = sql.lower()
    for a, z in strays(sql, where_at(sql) if at is None else at) if "exists" in low and "select" in low else ():
        sql = sql[:a] + " " * (z - a) + sql[z:]
    return sql


def keys(sql: str) -> list:
    """줄을 고르는 데 쓰인 이름 → [(열, 이름)]. 같은지(=, IN) 보는 것만 센다 — 부등호는 페이지 넘기기, LIKE 는 검색이다"""
    at = where_at(sql)
    sql = severed(sql, at)
    if at >= 0 and sql.lstrip()[:5].lower() == "merge":      # MERGE … ON (…) WHEN MATCHED THEN UPDATE SET …
        z = _at_word(sql.lower(), "when")
        sql = sql[:z] if z > at else sql
    return [(c, nm) for c, op, nm in names(sql, at) if op in ("=", "in")] if at >= 0 else []


_APART = frozenset(("<>", "!=", "<", ">", "<=", ">=", "like", "not in", "between"))


def joins(sql: str, at: int) -> list:
    """줄을 걸러 내는 JOIN 이 적힌 자리들 [(시작, 끝)]: JOIN members m ON m.user_id = :me. LEFT JOIN 은 짝이 없어도 줄이 남아서 거르는 것이 아니다"""
    low, ends, i = _plain(sql)[:max(at, 0)], [], 0
    while (j := _at_word(low[i:], "join")) >= 0:
        ends.append(i + j)
        i += j + 4
    heads = [low[:j].rstrip().removesuffix("outer").rstrip() for j in ends]
    return [(a, b) for h, a, b in zip(heads, ends, [*ends[1:], len(low)]) if not h.endswith(("left", "right", "full", "cross", "natural"))]


def binds(sql: str) -> list:
    """줄을 거르는 데 쓰인 이름을 견주는 방법과 상관없이 모두 → [(열, 이름)]: :me = ANY(viewers) · can_read(#{me}, b.id) = 1 · JOIN members m ON m.user_id = :me. 다른 사람의 것을 고르는 <> 와 크기 비교는 아니다"""
    at = where_at(sql)
    sql = severed(sql, at)
    return [(c, nm) for a, b in [*joins(sql, at), (at, len(sql))] for c, op, nm in names(sql[a:b]) if op not in _APART] if at >= 0 else []


def spots(sql: str) -> list:
    """차례로 채우는 자리 → [(자리, 몇 번째 값)]: ? · %s · $2"""
    out, i = [], 0
    while (i := sql.find("$", i) + 1) > 0:
        e = i
        while sql[e:e + 1].isdigit():
            e += 1
        if 0 < e - i < 4:
            out.append((i - 1, int(sql[i:e]) - 1))
    if not out:
        out = [(i, n) for n, i in enumerate(i for i in range(len(sql)) if sql[i] == "?" or sql.startswith("%s", i))]
    return out


_SAID = frozenset(("Select", "Update", "Delete", "Insert", "Query", "NativeQuery", "SqlQuery", "SqlUpdate"))


def upsert(sql: str) -> tuple | None:
    """INSERT INTO t (id, owner) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET … WHERE t.owner = EXCLUDED.owner → ([부딪치는 칸], [같아야 고치는 칸], {칸: (값의 글, 몇 번째 자리)})"""
    from .reqread import closing                             # reqread → sqlkeys
    low = _plain(sql)
    a, v, k, d = _at_word(low, "into"), _at_word(low, "values"), low.find("on conflict"), low.find("do update")
    if not 0 < a < v < k < d or (i := low.find("(", a)) < 0 or i > v or (j := low.find("(", v)) < 0 or j > k or (m := low.find("(", k)) < 0 or m > d:
        return None
    cols = [x.strip().strip('"`').lower() for x in sql[i + 1:closing(sql, i)].split(",")]
    vals, at = [], j + 1
    for x in _commas(sql[j + 1:closing(sql, j)]):
        vals.append((x.strip(), next((n for s, n in spots(sql) if at <= s < at + len(x)), -1)))
        at += len(x) + 1
    if len(cols) != len(vals):
        return None
    w = _at_word(low[d:], "where")
    same = []
    for x in _ands(low[d + w + 5:]) if w > 0 else ():
        a_, op, b_ = x.partition("=")
        one, two = a_.strip().strip('"`'), b_.strip().strip('"`;')
        if op and "excluded." in one + two and " or " not in x:
            col = one.rpartition(".")[2]
            same += [col] if col == two.rpartition(".")[2] and not a_.rstrip().endswith(("<", ">", "!")) else []
    return [x.strip().strip('"`').lower() for x in sql[m + 1:closing(sql, m)].split(",")], same, dict(zip(cols, vals))


def _commas(t: str) -> list:
    out, d, last = [], 0, 0
    for i, ch in enumerate(t):
        d += (ch in "([") - (ch in ")]")
        if ch == "," and not d:
            out.append(t[last:i])
            last = i + 1
    return [*out, t[last:]]


def _glued(t: str) -> str:
    """여러 줄에 이어 적은 글의 이음매를 뗀다: "select … " + "where …\""""
    out, i = "", 0
    while (j := t.find('"', i)) >= 0:
        rest = t[j + 1:].lstrip()
        more = rest[1:].lstrip() if rest[:1] == "+" else ""
        out, i = (out + t[i:j], len(t) - len(more) + 1) if more[:1] == '"' else (out + t[i:j + 1], j + 1)
    return out + t[i:]


def _numbered(sql: str, params: list) -> str:
    """차례로 채우는 자리를 그 매개변수의 이름으로: where n.id = ?1 → where n.id = :id"""
    out, n, i = "", 0, 0
    while (j := sql.find("?", i)) >= 0:
        e = j + 1
        while sql[e:e + 1].isdigit():
            e += 1
        no = int(sql[j + 1:e]) - 1 if e > j + 1 else n
        out, i, n = out + sql[i:j] + ("" if sql[e:e + 1] == "#" else ":" + params[no] if 0 <= no < len(params) else "?"), e, n + (sql[e:e + 1] != "#")          # ?#{principal.username} 은 차례로 세지 않는다
    return out + sql[i:]


def annotated(fn: dict) -> dict | None:
    """인터페이스의 메서드에 적은 SQL → statements() 와 같은 모양: @Query("update Note n set … where n.id = :id") · @Select({"<script>", …})"""
    for a in fn.get("annotations") or () if not fn.get("has_body") else ():
        t = ((a.get("args") or [None])[0] or (a.get("kv") or {}).get("value")) if a["name"] in _SAID else None
        sql = "\n".join(str(x) for x in t) if isinstance(t, list) else _glued(str(t or ""))
        op = next((w for w in sql.lower().replace("<script>", " ").replace("(", " ").strip(" \r\n\t\"").split()[:1] if w in ("select", "insert", "update", "delete", "merge", "with")), "")
        if op:
            sql = _numbered(sql, [p.lstrip("*").split(":")[0].strip() for p in fn.get("params") or ()])
            said = lambda got: [[c, nm.lstrip("#")] for c, nm in got][:12]
            who = binds(sql)
            return {"file": fn["file"], "ns": fn.get("cls") or "", "id": fn["name"], "tag": "select" if op == "with" else op, "line": a.get("line") or fn.get("line") or 0, "keys": said(keys(sql)), "also": said(who),
                    "me": any(nm.split(".")[0].split("(")[0].strip() in ("principal", "authentication") for _c, nm in who)}
    return None


def statements(text: str, rel: str) -> list:
    """매퍼 XML → [{"file", "ns", "id", "tag", "line", "keys": [[열, 이름], …]}]"""
    if "<mapper" not in text and "<sqlMap" not in text:
        return []
    text = _strip_comments(text)
    ns, frag, out = _attr(text[text.find("<mapper" if "<mapper" in text else "<sqlMap"):][:600], "namespace"), {}, []
    for tag, head, a, b in _blocks(text, ("sql",)):
        frag[_attr(head, "id")] = text[a:b]
    for tag, head, a, b in _blocks(text, _TAGS):
        body = text[a:b]
        for _ in range(3):                                   # <include refid="cond"/> 자리에 조각을 넣는다
            i = body.find("<include")
            if i < 0:
                break
            e = body.find(">", i)
            body = body[:i] + frag.get(_attr(body[i:e], "refid").rpartition(".")[2], "") + body[e + 1:]
        op = tag if tag in ("select", "insert", "update", "delete") else next((w for w in ("insert", "update", "delete", "merge", "select") if w in body.lower()[:200]), "select")
        out.append({"file": rel, "ns": ns, "id": _attr(head, "id"), "tag": op, "line": text.count("\n", 0, a) + 1, "keys": [list(k) for k in keys(body)][:12],
                    "also": [list(k) for k in binds(body)][:12]})
    return [x for x in out if x["id"]]


def _attr(head: str, name: str) -> str:
    i = head.find(name)
    while i > 0 and head[i - 1] not in " \t\r\n":
        i = head.find(name, i + 1)
    v = head[i + len(name):].lstrip(" \t\r\n=") if i >= 0 else ""
    return v[1:v.find(v[0], 1)] if v[:1] in ("\"", "'") and v.find(v[0], 1) > 0 else ""


def _blocks(text: str, tags: tuple):
    """<tag …>…</tag> → (tag, 여는 줄, 본문 시작, 본문 끝)"""
    for tag in tags:
        i = text.find("<" + tag)
        while i >= 0:
            if text[i + len(tag) + 1:i + len(tag) + 2] in " \t\r\n>":
                e = text.find(">", i)
                z = text.find(f"</{tag}>", e)
                if e > 0 and z > 0 and text[e - 1] != "/":
                    yield tag, text[i:e], e + 1, z
                    i = z
            i = text.find("<" + tag, i + 1)
