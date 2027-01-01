"""회원 표에서 그 사람의 역할만 묻고 어느 단체의 회원인지는 묻지 않는가

  Membership.exists?(user_id: current_user.id, role: %w[admin editor])
  prisma.member.findFirst({ where: { userId: req.user.id, role: { in: roles } } })
  Member::where('user_id', $me)->whereIn('role', ['admin'])->exists()

아무 단체에서나 그 역할이면 지나간다. 내 단체를 하나 만들면 누구나 그 단체의 관리자이므로, 서비스 전체의 관리자인지 보는 것과 다르다.
단체를 고르는 칸(org_id · team · project …)이 하나라도 적혀 있으면 이 얘기가 아니다.
"""
from __future__ import annotations

_FOLK = ("member", "collaborat", "participa")
_ASKS = ("exists", "find", "filter", "where", "first", "count", "select", "get(")
_MINE = ("user", "member", "account", "person", "owner", "email", "principal", "login", "uid", "role")
_PLAIN = frozenset(("me", "id", "where", "in", "and", "or", "not", "eq", "data", "select", "include", "status", "state", "active", "is_active", "isactive", "enabled", "deleted", "deleted_at", "deletedat",
                    "archived", "accepted", "accepted_at", "acceptedat", "confirmed", "pending", "type", "kind", "take", "limit", "true", "false"))
_COLUMN = ("where(", "wherein(", "orwhere(", "wherenot(", "wherehas(", "eq(", "equalto(", "[", ",", "{")          # 글자로 적은 칸 이름 앞에 오는 것


def _keys(text: str) -> list:
    """물음에 적힌 칸 이름: user_id: … · user=… · 'role' => … · where('org_id', …) · { userId, role: … }"""
    out, i, open_ = [], 0, []
    while i < len(text):
        c = text[i]
        if c in "([{":
            open_.append(c)
        elif c in ")]}" and open_:
            open_.pop()
        if not (c.isalpha() or c == "_"):
            i += 1
            continue
        j = i
        while j < len(text) and (text[j].isalnum() or text[j] == "_"):
            j += 1
        word, before, after = text[i:j], text[:i], text[j:]
        if before[-1:] in ("'", '"') and after[:1] == before[-1:]:          # 글자로 적은 칸
            rest, head = after[1:].lstrip(), "".join(before[:-1].split()).lower()
            if rest.startswith(("=>", ":")) or rest.startswith(",") and head.endswith(_COLUMN[:-3]):
                out.append(word)
        elif before[-1:] not in (".", "$", ":", "@", ">"):
            rest = after.lstrip()
            if rest.startswith(":") and not rest.startswith("::") or rest.startswith("=") and rest[1:2] not in ("=", ">", "~") or \
                    open_[-1:] == ["{"] and rest[:1] in (",", "}") and before.rstrip()[-1:] in ("{", ","):
                out.append(word)
        i = j
    return out


def role_only(text: str) -> bool:
    low = " ".join(text.split()).lower().replace("staff_member", "").replace("staffmember", "")
    if len(low) > 1200 or "role" not in low or not any(w in low for w in _FOLK) or not any(w in low for w in _ASKS):
        return False
    keys = [k.split("__")[0].lower() for k in _keys(" ".join(text.split()))]
    return any("role" in k for k in keys) and any(k != "role" and any(w in k for w in _MINE[:-1]) for k in keys) and all(k in _PLAIN or any(w in k for w in _MINE) for k in keys)
