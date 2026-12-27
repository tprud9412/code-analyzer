"""보낸 이름으로 부를 함수를 고르는 자리 → REFLECT 후보.

  stripe[req.body.resource][req.body.action](…)     결제사에 우리 열쇠로 아무 기능이나 부른다 (환불 · 고객 목록)
  _.get(stripe, method).apply(stripe, args)         점으로 이은 이름으로 고르는 것도 같다
  const fn = contract[name]; fn(…)                  서버 지갑으로 계약의 아무 함수나 서명해 보낸다
  prisma[req.params.table].findMany(…)              어느 표든 읽고 쓴다
  this[req.query.action]() · service[name](…)       밖에 내놓지 않은 메서드까지 부른다
  getattr(client, name)(…) · globals()[name]() · $stripe->{$name}(…)
  provider.send(req.body.method, params)            체인 노드에 관리 명령까지 보낸다

무엇에서 고르는지에 따라 위험이 다르다. of() 가 그 묶음을 만든 자리를 찾아 가린다.
  처리할 것을 적어 둔 표 { list: fn } · new Map() · 함수만 모은 우리 파일 · 계산만 하는 라이브러리는 보지 않는다
값이 요청에서 왔는지, 허용한 이름인지를 본 자리가 있는지는 trace 가 따라간다. 정규식을 쓰지 않는다."""
from __future__ import annotations

from .abuse import words_of
from .imported import JS
from .pathrules import split

SYSTEM, CLIENT, STORE, OWN = "system", "client", "store", "own"
SEV = {SYSTEM: "critical", CLIENT: "high", STORE: "high", OWN: "medium"}
_MODS = {**dict.fromkeys(("fs", "fs/promises", "fs-extra", "graceful-fs"), "서버의 파일을 다루는 모듈"), **dict.fromkeys(("child_process", "execa", "shelljs", "zx"), "명령을 돌리는 모듈"), "vm": "코드를 돌리는 모듈", "module": "모듈을 불러오는 모듈",
         "process": "지금 도는 프로세스", "os": "운영체제 모듈", "subprocess": "명령을 돌리는 모듈", "shutil": "서버의 파일을 다루는 모듈", "builtins": "파이썬의 기본 함수 전부", "importlib": "모듈을 불러오는 모듈"}
_WORLDS = {"global": "서버의 전역 이름 전부", "globalThis": "서버의 전역 이름 전부", "process": "지금 도는 프로세스", "globals()": "이 파일의 이름 전부", "locals()": "이 함수의 이름 전부", "__builtins__": "파이썬의 기본 함수 전부",
           "sys.modules": "불러온 모듈 전부", "vars()": "이 함수의 이름 전부"}
# 우리 열쇠 · 서명으로 일하는 라이브러리
_KNOWN = {**dict.fromkeys(("stripe", "braintree", "square", "plaid", "paypal", "@paypal", "@adyen", "adyen", "razorpay", "mollie", "@mollie", "iamport", "portone", "@portone", "tosspayments", "coinbase", "@coinbase", "ccxt", "binance", "shopify",
                          "@shopify", "@woocommerce", "paddle", "@paddle", "@lemonsqueezy", "paystack", "checkout-sdk-node", "authorizenet", "coinpayments", "bitpay"), "결제사 · 거래소"),
          **dict.fromkeys(("ethers", "web3", "viem", "@solana", "@ethersproject", "bitcoinjs-lib", "tronweb", "@mysten", "near-api-js", "@polkadot", "@cosmjs", "xrpl", "@ton", "eth_account", "brownie", "solana", "solders", "@truffle", "hardhat",
                          "@safe-global", "@thirdweb-dev", "alchemy-sdk", "wagmi", "@aptos-labs", "stellar-sdk", "@stellar"), "지갑 · 체인"),
          **dict.fromkeys(("aws-sdk", "@aws-sdk", "boto3", "googleapis", "google-auth-library", "@google-cloud", "firebase-admin", "firebase_admin", "@azure", "azure", "dockerode", "docker", "@kubernetes", "kubernetes", "@octokit", "octokit", "github",
                          "gitlab", "@gitbeaker", "twilio", "@sendgrid", "sendgrid", "mailgun", "mailgun.js", "nodemailer", "ssh2", "paramiko", "openai", "@anthropic-ai", "anthropic", "slack_sdk", "@slack", "telegraf", "discord.js", "@supabase",
                          "@okta", "auth0", "keycloak-admin", "@keycloak", "ldapjs", "vault", "node-vault", "hvac"), "바깥 서비스")}
_STORES = {"@prisma": "Prisma", "prisma": "Prisma", "mongoose": "Mongoose", "mongodb": "MongoDB", "pymongo": "MongoDB", "motor": "MongoDB", "sequelize": "Sequelize", "typeorm": "TypeORM", "knex": "Knex", "redis": "Redis", "ioredis": "Redis", "pg": "PostgreSQL",
           "mysql2": "MySQL", "mysql": "MySQL", "objection": "Objection", "bookshelf": "Bookshelf", "drizzle-orm": "Drizzle", "@mikro-orm": "MikroORM", "kysely": "Kysely", "firebase": "Firebase", "sqlalchemy": "SQLAlchemy", "elasticsearch": "Elasticsearch",
           "@elastic": "Elasticsearch"}
_AUTHORITY = frozenset(("key", "keys", "apikey", "secret", "token", "password", "credential", "credentials", "signer", "wallet", "private", "privatekey", "mnemonic", "auth", "accesskey", "account"))
_CLIENTY = frozenset(("stripe", "paypal", "braintree", "twilio", "contract", "wallet", "signer", "web3", "ethers", "s3", "firebase", "sdk", "gateway", "prisma", "docker", "k8s", "octokit"))
_STOREY = frozenset(("prisma", "models", "mongoose", "sequelize", "orm", "repositories", "collections", "db", "database"))
_MONEY = frozenset(("결제사 · 거래소", "지갑 · 체인"))
_GETS = frozenset(("get", "lodashget", "objectget", "dlv", "getvalue", "getproperty", "getbypath", "getin", "path"))          # _.get(o, "a.b")
_BOXES = frozenset(("_", "lodash", "R", "ramda", "dot", "objectPath", "dotProp", "Reflect", "jp", ""))
_TIES = frozenset(("call", "apply", "bind"))
_NODES = frozenset(("provider", "web3", "ethereum", "rpc", "jsonrpc", "rpcclient", "eth", "currentprovider", "rpcprovider", "ethclient", "ethrpc", "bitcoind", "bitcoinrpc", "geth"))
_SAYS = {"send": 0, "sendasync": 0, "request": 0, "call": 0, "make_request": 0, "perform": 0, "sendrequest": 0, "request_blocking": 0}
_GO_SAYS = {"CallContext": 2, "Call": 1}


def _bare(s: str) -> str:
    """식의 겉에 두른 것을 벗긴 글: await (x as any)! → x"""
    s = " ".join(s.split())
    while True:
        t = s.removeprefix("await ").strip().rstrip("!;? ")
        if t.startswith("(") and _closes(t, 0) == len(t) - 1:
            t = t[1:-1]
        for w in (" as ", " satisfies "):
            i = t.rfind(w)
            if i > 0 and _level(t, i):
                t = t[:i]
        if t == s:
            return s
        s = t


def _closes(s: str, i: int) -> int:
    d = 0
    for j in range(i, len(s)):
        d += (s[j] in "([{") - (s[j] in ")]}")
        if not d:
            return j
    return -1


def _level(s: str, i: int) -> bool:
    """이 자리가 괄호 밖인가"""
    return not sum((c in "([{") - (c in ")]}") for c in s[:i])


def _segs(s: str) -> list:
    """stripe.customers["list"] → [stripe, customers]. 부르기 · 고른 칸에서 끊는다"""
    out, cur = [], ""
    for c in s.replace("?.", ".").replace("->", ".").replace("::", ".").lstrip("$@&*(\\"):
        if c.isalnum() or c in "_$":
            cur += c
        elif c == ".":
            out.append(cur)
            cur = ""
        else:
            break
    return [x for x in (*out, cur) if x]


class DynCalls:
    def __init__(self, g):
        self.g, self.res = g, g.resolver
        self.imp = self.res.imported

    # ------------------------------------------------------------ 고르는 자리
    def spots(self, fn: dict):
        """(부르는 자리, 묶음의 글, [고르는 식], 고른 것에서 부르는 정해진 이름)"""
        calls, lang = self.g._calls_by_caller.get(fn["id"], ()), fn["lang"]
        for c in calls:
            if by := c.get("by"):
                yield c, by["of"], by["keys"], by["then"]
            elif lang == "php" and c["name"][:1] in "${" and c["recv"] not in ("", "new"):
                nm = c["name"].strip("{}")
                yield c, c["recv"], [self._php_key(nm)], ""
            elif len(c["args"]) >= 2 and (lang in JS and c["name"].lower().replace("_", "") in _GETS and c["recv"] in _BOXES or c["name"] == "getattr" and not c["recv"]) and not c["args"][1].get("literal"):
                if (at := self._used(fn, calls, c)) is not None:
                    yield at, _bare(c["args"][0].get("text") or ""), [c["args"][1]], ""
        if lang not in JS and lang != "python":
            return
        named = {}
        for c in calls:                                      # const fn = api[name]; fn(…) · fn.apply(api, …)
            v = c["name"] if not c["recv"] else c["recv"] if c["name"] in _TIES else ""
            if v and v in fn["assigns"]:
                named.setdefault(v, c)
        for v, c in named.items():
            for a in fn["assigns"][v]:
                p, said = a.get("picks"), _untied(_bare(a.get("text") or ""))
                if not p or a.get("acc") or a.get("dead") or not said.endswith("]") or a["line"] > c["line"]:
                    continue
                keys, base = [], said
                while base.endswith("]") and (i := _opens(base)) > 0:
                    base, key = _bare(base[:i]), base[i + 1:-1]
                    got = next((x for x in p["of"] if x[1] or x[2] if all(i in key for i in x[1]) and all(s in key for s in x[2])), None)
                    if got:
                        keys.append({"text": key[:200], "idents": list(got[1]), "sources": list(got[2]), "literal": False, "calls": [], "free": list(got[1])})
                if keys:
                    yield c, base, keys, ""
                    break

    @staticmethod
    def _php_key(nm: str) -> dict:
        sent = nm.startswith(("$_GET", "$_POST", "$_REQUEST", "$_COOKIE"))
        ids = [] if sent else [_segs(nm)[0]] if _segs(nm) else []
        return {"text": nm, "idents": ids, "sources": [nm] if sent else [], "literal": False, "calls": [], "free": ids}

    def _used(self, fn: dict, calls, c: dict) -> dict | None:
        """꺼낸 것을 함수로 부르는 자리: _.get(o, k)(…) · _.get(o, k).apply(…) · const f = _.get(o, k).bind(o); f(…)"""
        cids = {c["cid"]}
        for x in calls:
            if x.get("recv_cid") in cids and (x["name"] == "(…)" or x["name"] in _TIES):
                if x["name"] != "bind":
                    return x
                cids.add(x["cid"])
            elif c["name"] == "getattr" and x["name"].startswith("getattr(") and x["line"] == c["line"] and not x["recv"]:
                return x
        for v, lst in fn["assigns"].items():
            for a in lst:
                if a["line"] <= c["line"] <= a["line"] + 6 and any(k.get("cid") in cids for k in a.get("calls") or ()) and _untied(_bare(a.get("text") or "")).startswith((c["name"] + "(", (c["recv"] or "?") + "." + c["name"] + "(")):
                    if (x := next((x for x in calls if (x["name"] == v and not x["recv"] or x["recv"] == v and x["name"] in _TIES) and x["line"] >= a["line"]), None)) is not None:
                        return x
        return None

    # ------------------------------------------------------------ 무엇에서 고르는가
    def of(self, fn: dict, said: str, deep: int = 0) -> tuple | None:
        """(갈래, 설명). 보지 않을 것이면 None, 알 수 없으면 ("", 까닭)"""
        said = _bare(said)
        if said in _WORLDS and fn["lang"] != "php":
            return SYSTEM, _WORLDS[said]
        if said.startswith(("{", "[", "'", '"', "`")):
            return None
        segs = _segs(said)
        if not segs:
            return "", "무엇에서 고르는지 읽지 못했다"
        if segs[0] in ("this", "self", "static", "cls") and len(segs) == 1:
            return OWN, "이 클래스의 메서드 전부"
        got = self._field(fn, segs[1]) if segs[0] in ("this", "self") else self._root(fn, segs[0], deep)
        if got is None or got[0]:
            return got
        if words_of(segs[-1]) & _STOREY:
            return STORE, "데이터베이스의 표 전부"
        return (CLIENT, "우리 열쇠로 연결한 바깥 서비스") if set().union(*map(words_of, segs)) & _CLIENTY else got

    def _field(self, fn: dict, name: str) -> tuple | None:
        """this.stripe: 생성자에서 넣은 것이나 적어 둔 타입"""
        own = self.res.own_class(fn)
        for c in own:
            for mf in filter(None, map(self.g.funcs.get, c.get("methods") or ())):
                for k in (f"this.{name}", f"self.{name}"):
                    if a := next((a for a in (mf.get("assigns") or {}).get(k) or () if a.get("text")), None):
                        t = _bare(a["text"])
                        return self._root(mf, t) if t.isidentifier() else self._made(mf, t)
            if t := str((c.get("fields") or {}).get(name) or ""):
                return self._typed(fn, t)
        return "", "어디서 만든 것인지 찾지 못했다"

    def _typed(self, fn: dict, t: str) -> tuple | None:
        t = t.split("<")[0].split("|")[0].strip().lstrip("?\\").rpartition(".")[2]
        if t in ("Record", "Map", "Object", "any", "object", "dict", "Dict", "Array", "string", "number"):
            return ("", "타입만으로는 알 수 없다") if t in ("any", "object", "Object") else None
        if cls := self.res.resolve_type(t, fn):
            return self._heir(cls[0]) or (OWN, f"`{t}` 의 메서드 전부")
        return self._module(self.imp.top(fn["repo"], fn["file"]) or fn, t, "")

    def _heir(self, c: dict, deep: int = 0) -> tuple | None:
        """우리 클래스가 물려받은 라이브러리 클래스: class PrismaService extends PrismaClient"""
        top = self.imp.top(c["repo"], c["file"])
        for b in c.get("bases") or () if top is not None and deep < 4 else ():
            b = str(b).split("<")[0].strip().rpartition(".")[2]
            up = [x for x in self.res.resolve_type(b, top) if x is not c]
            got = self._heir(up[0], deep + 1) if up else self._module(top, b, "")
            if got and got[0]:
                return got
        return None

    def _root(self, fn: dict, name: str, deep: int = 0) -> tuple | None:
        a, top = self.imp.hidden(fn, name) if fn["lang"] != "php" else self.imp._last(fn, name), self.imp.top(fn["repo"], fn["file"])
        if a:
            t = _bare(a["text"])
            if _segs(t) and "(" not in t and "[" not in t and not t.startswith("{") and _segs(t)[0] not in (name, "this", "self") and deep < 4:          # const target = stripe.customers
                return self._root(fn, _segs(t)[0], deep + 1)
            return self._made(fn, t, deep)
        if a is not None:                                    # 인자로 받았다
            t = str((fn.get("param_types") or {}).get(name) or "")
            return self._typed(fn, t) if t else ("", "인자로 받은 것이다")
        if top is None:
            return "", "어디서 만든 것인지 찾지 못했다"
        if fn["lang"] == "php":
            return OWN, f"`{name}` 의 메서드 전부"
        got = self.imp.expr(top, [name])
        if got and got[1].strip():
            return self._made(got[0], _bare(got[1]), deep)
        return self._module(top, name, "")

    def _made(self, fn: dict, t: str, deep: int = 0) -> tuple | None:
        """만든 식: new Stripe(key) · require('stripe')(key) · { list: fn } · new Map() · getattr(stripe, name)"""
        top = self.imp.top(fn["repo"], fn["file"]) or fn
        i = t.find("(")
        if i > 0 and deep < 3 and (t[:i] == "getattr" or t[:i].rpartition(".")[2].lower().replace("_", "") in _GETS and (t[:i].rpartition(".")[0] in _BOXES)) and len(some := split(t[i + 1:_closes(t, i)])) > 1:
            return self.of(fn, some[0], deep + 1)            # 이름으로 꺼낸 것에서 다시 고른다
        if t.startswith(("{", "[", "'", '"', "`", "Object.freeze(", "Object.create(", "Object.fromEntries(", "new Map", "new WeakMap", "dict(", "function", "async ", "(")) or "=>" in t.partition("(")[0] or not t:
            return None
        new = t.startswith("new ")
        t = t.removeprefix("new ").strip()
        if t.startswith("require("):
            i = _closes(t, 7)
            return self._lib(top, t[8:i].strip().strip("'\"`"), t[i + 1:])
        segs, args = _segs(t), t[t.find("("):] if "(" in t else ""
        if fn["lang"] == "php" and "\\" in (who := t.partition("(")[0].lstrip("\\")):          # new \Stripe\StripeClient(…)
            if not self.res.resolve_type(who.rpartition("\\")[2], fn):
                return self._lib(top, who.partition("\\")[0].lower(), args)
        if not segs:
            return "", "만든 식을 읽지 못했다"
        if cls := self.res.resolve_type(segs[-1] if new or segs[0][:1].isupper() else segs[0], fn):
            return self._heir(cls[0]) or (OWN, f"`{segs[-1]}` 의 메서드 전부")
        got = self._module(top, segs[0], args)
        if got and not got[0] and len(segs) > 1 and deep < 3 and segs[0] not in (top.get("imports") or {}):          # new web3.eth.Contract(abi, addr): web3 를 만든 자리
            return self._root(fn, segs[0], deep + 1) or got
        return got

    def _module(self, top: dict, name: str, args: str) -> tuple | None:
        """파일 맨 위에서 가져온 이름이 어느 꾸러미의 것인가"""
        imp = (top.get("imports") or {}).get(name)
        if not imp:
            if top["lang"] == "php" or name in ("this", "self"):
                return "", "어디서 만든 것인지 찾지 못했다"
            return self._lib(top, name, args) if name in _MODS and top["lang"] == "python" else ("", "어디서 만든 것인지 찾지 못했다")
        mod = imp.get("mod") or ""
        if not mod:
            return "", "어디서 만든 것인지 찾지 못했다"
        if mod.startswith((".", "/", "@/", "~/", "#")) or not self.res._foreign(mod) and mod.removeprefix("node:") not in _MODS and self.res.resolve_module(top, mod):
            return ("", "우리 파일에서 가져온 것이다") if imp.get("name") not in ("*", None) else None          # 함수를 모아 둔 우리 파일
        return self._lib(top, mod, args)

    def _lib(self, top: dict, mod: str, args: str) -> tuple | None:
        mod = mod.removeprefix("node:")
        if mod in _MODS:
            return SYSTEM, _MODS[mod]
        first = mod.split("/")[0]
        first = first if first in _KNOWN or first in _STORES else first.split(".")[0]
        if first in _STORES:
            return STORE, f"{_STORES[first]} 로 다루는 표 전부"
        if first in _KNOWN:
            return CLIENT, f"{_KNOWN[first]}({mod})에 우리 열쇠로 연결한 것"
        if words_of("".join(c if c.isalnum() else " " for c in args)) & _AUTHORITY or any(x in args for x in ("process.env", "os.environ", "getenv")) and args:
            return CLIENT, f"바깥 서비스({mod})에 우리 열쇠로 연결한 것"
        return None                                          # 계산만 하는 라이브러리

    # ------------------------------------------------------------ 후보
    def sinks(self, seen: set) -> tuple:
        """([후보], [뺀 것의 기록])"""
        g, out, cut = self.g, [], []
        for fn in list(g.funcs.values()):
            if fn["lang"] not in (*JS, "python", "php", "go"):
                continue
            if fn["lang"] in JS and g.role(fn["repo"], fn["file"]) == "frontend" and not g._SERVER_FILE.search(fn["file"]):
                continue
            for c, said, keys, then in self.spots(fn) if fn["lang"] != "go" else ():
                had = next((s for s in g.sinks if s["fid"] == fn["id"] and s["rule"] == "py-reflect" and s["line"] == c["line"]), None) if fn["lang"] == "python" and (fn["id"], c["line"], "REFLECT") in seen else None
                if (fn["id"], c["line"], "REFLECT") in seen and had is None or not any(k.get("idents") or k.get("sources") for k in keys):
                    continue
                got = self.of(fn, said)
                if had is not None:                          # getattr(o, name): 이미 적은 줄이 있다. 무엇에서 고르는지를 알면 그것으로 고쳐 적는다
                    if got and got[0]:
                        g.sinks[g.sinks.index(had)] = self._sink(fn, c, "py-dyn-call", SEV[got[0]], had["args"], f"`getattr({said[:60]}, …)(…)` 부를 함수를 이름으로 고른다 · 고를 수 있는 것: {got[1]}")
                    continue
                rec = {"repo": fn["repo"], "file": fn["file"], "line": c["line"], "rule": "dyn-call", "cat": "REFLECT", "sev": "medium", "code": c["code"]}
                if got is None or not got[0]:
                    cut.append((rec, "정해 둔 표에서 고르거나 계산만 하는 라이브러리다" if got is None else f"무엇에서 고르는지 알 수 없다: {got[1]}"))
                    continue
                kind, why = got
                seen.add((fn["id"], c["line"], "REFLECT"))
                what = f"`{said[:60]}[…]" + (f".{then}(…)`" if then else "(…)`") if fn["lang"] != "php" else f"`{said[:60]}->{keys[0]['text'][:40]}(…)`"
                out.append(self._sink(fn, c, f"{'php' if fn['lang'] == 'php' else 'py' if fn['lang'] == 'python' else 'js'}-dyn-{'store' if kind == STORE else 'call'}", SEV[kind] if not then or kind == STORE else "medium", keys,
                                      f"{what} {'다룰 표를' if kind == STORE else '부를 자원을' if then else '부를 함수를'} 이름으로 고른다 · 고를 수 있는 것: {why}"))
            for c, arg, whole in self._nodes(fn):
                if (fn["id"], c["line"], "REFLECT") not in seen:
                    seen.add((fn["id"], c["line"], "REFLECT"))
                    out.append(self._sink(fn, c, f"{'go' if fn['lang'] == 'go' else 'py' if fn['lang'] == 'python' else 'js'}-node-method", "high", [arg],
                                          "체인 노드에 보낼 명령의 이름을 고른다" + (" (받은 묶음을 통째로 넘긴다)" if whole else "") + ": 조회만 하게 할 것이면 허용할 이름을 적어야 한다"))
        return out, cut

    def _nodes(self, fn: dict):
        """provider.send(method, params) · provider.request({ method, params }) · w3.provider.make_request(m, p) · rpcClient.CallContext(ctx, &out, m, p…)"""
        for c in self.g._calls_by_caller.get(fn["id"], ()):
            go = fn["lang"] == "go"
            i = _GO_SAYS.get(c["name"]) if go else _SAYS.get(c["name"].lower()) if fn["lang"] != "php" else None
            if i is None or len(c["args"]) <= i or not c["recv"] or c["recv"] == "new" or "(" in c["recv"]:
                continue
            last = "".join(_segs(c["recv"])[-1:]).lower().replace("_", "")
            if last not in _NODES and not (go and "/rpc" in str((self.imp.top(fn["repo"], fn["file"]) or {}).get("imports") or "") and last.endswith(("rpc", "client", "node"))):
                continue
            a = c["args"][i]
            t = (a.get("text") or "").strip()
            if t.startswith("{"):
                cell = next((x for x in split(t[1:-1]) if x.partition(":")[0].strip().strip("'\"") == "method"), None)
                if cell is None:
                    continue
                name, colon, v = cell.partition(":")
                v = v.strip() if colon else name.strip()
                if v[:1] in "'\"`" and "${" not in v:
                    continue
                f = (a.get("fields") or {}).get("method") or {k: [x for x in a.get(k) or () if x.lstrip("$") in v] for k in ("idents", "sources")}
                a = {"calls": [], "free": list(f.get("idents") or ()), **f, "text": v, "literal": False}
            if a.get("literal") or not (a.get("idents") or a.get("sources")):
                continue
            yield c, a, len(c["args"]) == 1 and not t.startswith("{")

    @staticmethod
    def _sink(fn: dict, c: dict, rule: str, sev: str, keys: list, detail: str) -> dict:
        return {"fid": fn["id"], "rule": rule, "cat": "REFLECT", "sev": sev, "file": fn["file"], "line": c["line"], "code": c["code"], "repo": fn["repo"], "args": keys, "require_source": True, "detail": detail, "ctl": c.get("ctl")}


def _untied(s: str) -> str:
    """fn.bind(o) 에서 묶는 것을 뗀 글"""
    i = s.rfind(".bind(")
    return _bare(s[:i]) if i > 0 and _closes(s, i + 5) == len(s) - 1 else s


def _opens(s: str) -> int:
    """맨 끝의 ] 를 연 자리"""
    d = 0
    for j in range(len(s) - 1, -1, -1):
        d += (s[j] in ")]}") - (s[j] in "([{")
        if not d:
            return j
    return -1
