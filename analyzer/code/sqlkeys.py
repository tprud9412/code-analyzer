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


def keys(sql: str) -> list:
    """줄을 고르는 데 쓰인 이름 → [(열, 이름)]. 같은지(=, IN) 보는 것만 센다 — 부등호는 페이지 넘기기, LIKE 는 검색이다"""
    at = where_at(sql)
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
