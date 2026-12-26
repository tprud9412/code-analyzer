"""본문에 적어 보낸 다른 것의 번호를 누구 것인지 보지 않고 묶어 저장하는가

  POST /workspaces/{workspace_id}/issues  { "title": "…", "project_id": "남의 프로젝트" }
  → svc.create(workspace_id=workspace_id, project_id=body.project_id)

주소의 workspace 는 확인했지만 본문의 project_id 는 확인하지 않아, 다른 회사의 프로젝트에 묶이거나 그 내용이 딸려 나온다.
다음이 모두 맞을 때만 적는다.
  · 본문(또는 질의)으로 받은 번호가 새로 만들거나 고치는 자료에 들어간다
  · 그 번호가 가리키는 자료(Project)도 주소의 묶음(workspace)으로 나뉘어 있다
  · 그 번호로 찾아보거나, 견주거나, 검사하는 함수에 넘기는 곳이 없다
"""
from __future__ import annotations

from .keys import _words, kind

_TAIL = frozenset(("id", "ids", "no", "seq", "idx", "uuid", "guid", "key", "slug", "code", "pk", "ref", "num", "name"))
_CHECK = frozenset(("validate", "validates", "valid", "verify", "ensure", "check", "checks", "require", "required", "requires", "assert", "belongs", "belong", "exists", "exist", "authorize", "authorized", "authorise", "allow",
                    "allowed", "can", "is", "has", "guard", "permit", "permitted", "access", "accessible", "owns", "same", "match", "matches", "contains", "includes", "member", "scope", "scoped"))
_LOOK = ("get", "find", "load", "fetch", "lookup", "exists", "select", "resolve", "retrieve", "query", "filter", "where", "count", "first", "one", "scalar", "execute", "read", "by")
_KEEP = ("save", "insert", "add", "create", "persist", "merge", "push", "put", "set", "update", "patch", "modify", "store", "register", "upsert", "bulk", "assign", "attach", "link", "move", "edit", "append")
_GENERIC = frozenset(("api", "v1", "v2", "v3", "app", "admin", "user", "me", "page", "data", "item", "type", "version", "lang", "language", "locale", "file", "path", "name"))


def base(name: str) -> tuple:
    """project_id · projectId · projectSlug → ("project",)"""
    w = _words(name)
    while len(w) > 1 and w[-1] in _TAIL:
        w = w[:-1]
    return tuple(w) if w and w[-1] not in _TAIL else ()


def _one(w: str) -> str:
    return w[:-3] + "y" if w.endswith("ies") else w[:-1] if w.endswith("s") and not w.endswith("ss") else w


class Refs:
    def __init__(self, la):
        self.la, self.g = la, la.g

    def scopes(self, p: dict) -> dict:
        """주소가 정하는 묶음: /workspaces/{workspace_id}/issues, /orgs/:id/teams → {("workspace",): "workspace_id"}"""
        out, before = {}, ""
        for part in (p["entry"].get("path") or "").split("/"):
            if part[:1] in ("{", ":", "<", "["):
                nm = part.strip("{}:<>[]?*.").rpartition(":")[2] if part[:1] == "<" else part.strip("{}:<>[]?*.").partition(":")[0].partition("(")[0]
                b = base(nm) or tuple(_one(x) for x in _words(before)[-1:])
                if b and not (len(b) == 1 and b[0] in _GENERIC):
                    out.setdefault(b, nm)
            else:
                before = part
        return out

    def parent(self, repo: str, words: tuple, scopes: dict) -> tuple | None:
        """그 번호가 가리키는 자료와, 그 자료를 나누는 칸: ("parent", "issue") → (Issue, "workspace_id", ("workspace",))"""
        for k in range(len(words)):
            name = "".join(w[:1].upper() + w[1:] for w in words[k:])
            for c in self.g.classes.get((repo, name)) or []:
                cols = {**(c.get("fields") or {}), **(c.get("shape") or {}), **(c.get("attrs") or {})}
                got = next(((col, s) for col in cols for s in scopes if base(col.lstrip("$_")) == s or tuple(_words(col)) == s), None)
                if got:
                    return c["name"], got[0], got[1]
        return None

    def of(self, fid: str, p: dict) -> tuple | None:
        """→ (까닭, 근거 줄) 또는 None"""
        scopes, uses = self.scopes(p), p.get("uses") or {}
        if not scopes or not uses:
            return None
        repo, seen = self.g.funcs[fid]["repo"], {k["path"] for k in p.get("picked") or []}
        for path, us in uses.items():
            words = base(path.rpartition(".")[2])
            if not words or words in scopes or path in seen or kind(path.rpartition(".")[2]) == "who" or us[0]["where"] not in ("body", "query/form", "form", "query"):
                continue
            if any(u["op"] in ("read", "compare") or set(_words(u["call"])) & _CHECK or u["call"].lower().startswith(_LOOK) for u in us):
                continue
            kept = next((u for u in us if u["op"] == "write" or u["call"][:1].isupper() or u["call"].lower().startswith(_KEEP)), None)
            to = self.parent(repo, words, scopes) if kept else None
            if to:
                nm = path.rpartition(".")[2]
                return (f"본문으로 받은 번호(`{nm}`)가 주소의 `{scopes[to[2]]}` 에 속한 것인지 확인하지 않고 저장 — {to[0]} 도 `{to[1]}` 로 나뉘는 자료라, 남의 {to[0]} 번호를 적어 보내면 거기에 묶인다", kept, nm)
        return None
