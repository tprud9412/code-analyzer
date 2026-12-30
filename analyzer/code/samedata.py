"""같은 자료를 다루는 기능끼리 견준다. 파일이나 클래스가 달라도 같은 표를 번호로 고르는 기능은 서로의 본보기다

  PUT /posts/:id           where: { id, organizationId: org.id }     로그인한 사람의 것만 고른다
  GET /reports/posts/:id   where: { id }                             누구의 것이든 고른다  ← 여기만 다르다

새 후보를 만들지 않는다. 번호만으로 고르는 것이 이미 보인 자리에 본보기를 붙이고 순서를 앞당긴다.
읽는 기능은 읽는 기능과만 견준다. 글은 누구나 읽고 쓴 사람만 고치는 것이 보통이라, 고치는 쪽의 검사는 읽는 쪽의 본보기가 아니다.
"""
from __future__ import annotations

from collections import defaultdict

from .reqread import closing

_BOX = frozenset(("repository", "repo", "repositories", "model", "models", "dao", "mapper", "service", "entity", "entities", "collection", "table", "store", "objects", "query", "schema", "client", "db", "database", "prisma", "orm", "em", "manager", "session", "conn",
                  "connection", "knex", "tx", "trx", "transaction", "this", "self", "ctx", "context", "app", "api", "data", "source", "read", "write", "impl", "jpa", "async", "sync", "base", "where", "builder", "supabase", "mongo", "drizzle", "kysely", "pool", "sql", "s"))
_NAMES = ("from", "update", "delete", "deleteFrom", "selectFrom", "updateTable", "query", "table", "model", "getRepository", "collection", "select_from", "into", "Model", "Table", "knex", "db", "session")
_PICKS = ("get", "find", "find_one", "findOne", "findOneBy", "get_or_404", "get_object_or_404", "query", "delete", "update", "exists", "count", "findUnique", "merge", "remove", "findOneOrFail", "first_or_404")
_WRITES = ("delete", "remove", "destroy", "update", "modify", "patch", "cancel", "approve", "replace", "save", "upsert", "set", "exec", "execute")


def _words(name: str) -> list:
    from .keys import _words as words
    return words(name)


def _one(name: str) -> str:
    """orderRepository → order, OrderItems → orderitem, 담는 그릇의 이름뿐이면 "" """
    w = [x for x in _words(name) if x not in _BOX]
    s = "".join(w)
    return (s[:-3] + "y" if s.endswith("ies") else s[:-1] if s.endswith("s") and not s.endswith(("ss", "us")) else s) if len(s) > 1 else ""


def thing(recv: str, name: str, args: list) -> str:
    """어떤 자료인가: prisma.post → post, this.orderRepository → order, db.update(orders).set(…) → order, session.get(Order, id) → order"""
    for w in _NAMES:                                         # db.select().from(orders).where(…) · db.collection("orders").findOne(…)
        i = recv.rfind(w + "(")
        if i >= 0 and (not i or not (recv[i - 1].isalnum() or recv[i - 1] == "_")):
            t = recv[i + len(w) + 1:closing(recv, i + len(w))].split(",")[0].strip().strip("'\"`&*:")
            t = t.removeprefix("schema.").removesuffix(".class").removesuffix("{}")
            if t.replace("_", "").replace(".", "").isalnum() and (got := _one(t.rsplit(".", 1)[-1])):
                return got
    segs = [s.split("(")[0].strip("!?&*@$") for s in recv.replace("?.", ".").replace("->", ".").replace("::", ".").split(".") if s]
    for s in reversed(segs[-3:]):
        if s.replace("_", "").isalnum() and (got := _one(s)):
            return got
    t = (args[0].get("text") or "").strip().removesuffix(".class") if args else ""
    return _one(t.rsplit(".", 1)[-1]) if name in _PICKS and t.replace(".", "").replace("_", "").isalnum() and t.rsplit(".", 1)[-1][:1].isupper() else ""


def table(sql: str) -> str:
    """SELECT … FROM shop.orders o WHERE … → order"""
    w = sql.replace("(", " ").replace(")", " ").split()
    for i, x in enumerate(w[:-1]):
        if x.lower().strip("\"'`") in ("from", "update", "into"):
            return _one(w[i + 1].strip("\"'`[];,").rsplit(".", 1)[-1].strip("\"'`[]"))
    return ""


def does(name: str) -> str:
    n = name.rpartition(".")[2].lower()
    return "write" if n.startswith(_WRITES) else "read"


def compare(la, profiles: dict) -> None:
    """번호만으로 고르는 기능에 같은 자료의 본보기를 붙인다 → p["siblings"] 에 kind = same-data"""
    safe, bare = defaultdict(dict), defaultdict(dict)
    for fid, p in profiles.items():
        repo, by = la.g.funcs[fid]["repo"], p.get("by_data") or {}
        for what, op in by.get("safe") or ():
            safe[(repo, what)].setdefault(op, set()).add(fid)
        if not p["role"]:
            for what, op, name in by.get("bare") or ():
                bare[(repo, what)].setdefault(fid, []).append((op, name))
    for k, rows in bare.items():
        good = safe.get(k) or {}
        both = good.get("read", set()) | good.get("write", set())
        if len(both) * 2 < len(rows):                        # 다들 번호만 보는 저장소라면 여기만 다른 것이 아니다
            continue
        for fid, hits in rows.items():
            for op, name in hits:
                like = (both if op == "write" else good.get("read", set())) - {fid}
                if not like or any(s["kind"] == "same-data" for s in profiles[fid]["siblings"]):
                    continue
                o = min(like, key=lambda f: (la.g.funcs[f]["file"] == la.g.funcs[fid]["file"], la.g.funcs[f]["file"], la.g.funcs[f]["line"], f))
                op_ = profiles[o]
                profiles[fid]["siblings"].append({"kind": "same-data", "other": o, "other_label": la.label(o), "other_route": f"{op_['entry']['method']} {op_['entry']['path']}", "shared": k[1], "ids": name, "count": len(like),
                                                  "evidence": la._shown(o, op_), "detail": f"같은 자료({k[1]})를 고르는 {la.label(o)} 은(는) 로그인한 사람의 것인지 함께 본다"})
