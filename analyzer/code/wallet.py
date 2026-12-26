"""지갑 · 온체인 입금 · 서명에서 신원이나 돈이 틀어지는 자리 (서버 · 화면 · 앱 코드. 컨트랙트 안쪽은 solidity.py).

  로그인
    noproof   지갑 주소만 보내면 그 주인으로 로그인된다 (서명을 확인하지 않는다)
    signer    서명에서 되찾은 주소를 아무것과도 견주지 않는다: 누구의 서명이든 통과한다
    replay    서명한 글을 요청이 통째로 정한다: 한 번 얻은 서명을 계속 다시 쓸 수 있다
  입금
    deposit   거래 번호만 보고 입금으로 친다 (받는 주소 · 성공 여부 · 두 번 쓰기 가운데 빠진 것)
  열쇠
    weakkey   개인키 · 복구 구문을 맞힐 수 있는 난수로 만든다
    leakkey   개인키 · 복구 구문을 로그 · 응답 · 브라우저 저장소로 내보낸다
    hardkey   개인키 · 복구 구문이 코드에 적혀 있다
  보내기
    oracle    요청이 준 글 · 거래를 서버의 열쇠로 서명해 준다
    slip      바꿀 때 받을 최소 수량을 0 으로 둔다 (끼어들기 거래에 당한다)

모르는 것: 외부 지갑 서비스(서명 대행)의 확인, 다른 저장소의 확인 → '코드에서 보이지 않음' 으로 적는다.
"""
from __future__ import annotations

from .abuse import _screen_file, words_of
from .conds import Body, literal, terms
from .pay import AMOUNT, BALANCE
from .rulebase import Base, _short, _ws, sweep

CHAIN = ("ethers", "web3", "viem", "wagmi", "siwe", "solana", "metamask", "ethereum", "eth_account", "eth-account", "go-ethereum", "secp256k1", "walletconnect", "tronweb", "polkadot", "starknet", "aptos", "@mysten", "near-api", "bitcoinjs", "bitcoin", "chainid", "chain_id", "onchain", "on-chain",
         "erc20", "erc-20", "erc721", "web3j", "nethereum", "keccak", "privy", "wallet_address", "walletaddress", "signer", "tronlink", "phantom", "blockchain", "txhash", "tx_hash", "mnemonic", "bip39", "hdwallet", "hdnode")
ADDR = frozenset(("address", "addr", "wallet", "walletaddress", "publickey", "pubkey", "accountaddress", "ethaddress", "evmaddress", "useraddress", "publicaddress", "signer"))
_NOTADDR = frozenset(("email", "mail", "ip", "shipping", "billing", "street", "city", "home", "postal", "zip", "delivery", "contract", "token", "mac", "url", "host", "site", "name", "label"))
_ISSUE = frozenset(("createaccesstoken", "create_access_token", "generatetoken", "generateaccesstoken", "issuetoken", "createtoken", "createsession", "signin", "login_user", "loginuser", "authlogin", "setauthcookie", "signtoken", "generatejwt", "signjwt", "newwithclaims", "maketoken",
                    "createcustomtoken", "create_token", "generate_token", "create_jwt", "createjwt", "signasync", "issuejwt", "encodejwt", "encode_jwt", "generatetokens", "createtokens", "startsession", "loginas", "createauthtoken", "signaccesstoken", "generateauthtoken"))
_JWT = frozenset(("jwt", "jwtservice", "jsonwebtoken", "jose", "token", "tokens", "jwtutil", "jwtprovider", "tokenprovider", "tokenservice", "auth", "session", "sessions", "authservice"))
_PROVE = frozenset(("verifymessage", "recoveraddress", "recovermessageaddress", "ecrecover", "recover", "recover_message", "recovermessage", "recoverpersonalsignature", "recovertypedsignature", "recovertypeddataaddress", "recoverpublickey", "verifytypeddata", "verifytypedsignature", "siwemessage",
                    "verifysiwemessage", "sigtopub", "ecrecovertopublic", "signedmessagetokey", "signedprefixedmessagetokey", "encodeubrecover", "verifypersonalmessage", "verifypersonalmessagesignature", "checksignature", "isvalidsignature", "validatesignature", "verifysignedmessage",
                    "verifyadr36amino", "verifyarbitrary", "verifyidtoken", "verifyauthtoken", "verify_signature", "verifysignature", "verify_message", "recover_signer", "recoversigner", "signature_verify", "verifyproof", "checkproof", "verifytonproof", "verifysignmessage", "recoverhash", "_recover_hash",
                    "ecrecoverhash", "signverify", "ed25519verify", "crypto_sign_verify_detached", "sodium_crypto_sign_verify_detached"))
_RECOVER = frozenset(("recoveraddress", "recovermessageaddress", "ecrecover", "recover_message", "recovermessage", "recoverpersonalsignature", "recovertypedsignature", "recovertypeddataaddress", "recover_signer", "recoversigner", "recoverhash", "_recover_hash", "sigtopub"))          # 답이 주소인 것
TXID = frozenset(("txhash", "txid", "transactionhash", "tx", "hash", "txn", "txnhash", "transactionid", "signature", "txsignature", "transaction", "deposithash"))
_TXGET = frozenset(("gettransaction", "gettransactionreceipt", "waitfortransaction", "waitfortransactionreceipt", "eth_gettransactionreceipt", "eth_gettransactionbyhash", "get_transaction", "get_transaction_receipt", "getparsedtransaction", "gettransactionbyhash", "transactionreceipt", "transactionbyhash",
                    "wait_for_transaction_receipt", "gettransactioninfo", "gettxout", "getrawtransaction", "gettransactiondetails", "gettx", "confirmtransaction", "getsignaturestatus", "ethgettransactionreceipt", "ethgettransactionbyhash", "getconfirmedtransaction", "gettxinfo", "gettransactionresponse"))
KEYNAME = frozenset(("privatekey", "privkey", "mnemonic", "seedphrase", "secretkey", "recoveryphrase", "seedwords", "walletkey", "walletseed", "walletsecret", "signerkey", "ownerkey", "deployerkey", "keystore", "secretphrase", "passphrasewords", "wif"))
_WEAK = ("math.random(", "random.random(", "random.randint(", "random.choice(", "random.choices(", "random.getrandbits(", "random.randbytes(", "random.sample(", "random.randrange(", "mt_rand(", "uniqid(", "new random(", "random.nextbytes(", "math/rand", "system.currenttimemillis(", "rand.intn(", "rand.int63(",
         "threadlocalrandom", "kotlin.random", "random.nextint(", "arc4random_stir")
_STRONG = ("securerandom", "crypto.random", "randombytes", "getrandomvalues", "secrets.", "os.urandom", "crypto/rand", "random_bytes", "securecookie", "createrandom", "generatekey", "generatemnemonic", "systemrandom", "randomnumbergenerator")
_LOGCALL = frozenset(("log", "info", "debug", "warn", "warning", "error", "trace", "print", "println", "printf", "print_r", "var_dump", "dump", "logf", "infof", "debugf", "errorf", "echo", "puts", "nslog", "fmtprintln", "write_line", "writeline", "timber", "captureexception", "capturemessage"))
_STORE = frozenset(("setitem", "putstring", "set", "setstring", "setvalue", "setobject", "putextra", "setcookie", "cookie"))
_STORES = frozenset(("localstorage", "sessionstorage", "asyncstorage", "sharedpreferences", "userdefaults", "preferences", "prefs", "editor", "cookies", "cookie", "document", "chrome", "storage"))
_SEND = frozenset(("json", "send", "jsonify", "status", "ok", "render", "write", "end", "jsonresponse", "response", "respond", "body", "success", "string", "indentedjson"))
_SIGNING = frozenset(("signmessage", "signtransaction", "sendtransaction", "signtypeddata", "_signtypeddata", "sign_transaction", "sign_message", "send_transaction", "signandsendtransaction", "sendrawtransaction", "send_raw_transaction", "signhash", "unsafe_sign_hash", "signalltransactions", "personalsign", "eth_sign",
                      "sendandconfirmtransaction", "signtx", "sendtx", "broadcasttransaction", "sendcoins", "sendtoaddress", "transferfunds", "sendether", "sendeth", "sendtoken", "sendtokens"))
_SWAP = frozenset(("swapexacttokensfortokens", "swapexactethfortokens", "swapexacttokensforeth", "swapexacttokensfortokenssupportingfeeontransfertokens", "swapexacttokensforethsupportingfeeontransfertokens", "swapexactethfortokenssupportingfeeontransfertokens", "exactinputsingle", "exactinput", "addliquidity",
                   "addliquidityeth", "removeliquidity", "removeliquidityeth"))
_MINOUT = frozenset(("amountoutmin", "amountoutminimum", "minamountout", "amount_out_min", "minout", "minamount", "minreturn", "minreturnamount", "amountamin", "amountbmin", "amounttokenmin", "amountethmin", "amount0min", "amount1min", "minimumamountout", "min_amount_out", "minreceived", "minoutput"))
# 개발 도구가 누구에게나 똑같이 주는 열쇠: 운영 코드에 쓰면 문제지만 그 자체가 새는 비밀은 아니다
_PUBLIC_KEYS = ("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80", "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d", "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", "7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
                "47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a", "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d", "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
_PUBLIC_WORDS = ("test test test", "myth like bonus scare", "candy maple cake sugar", "abandon abandon abandon", "legal winner thank year", "zoo zoo zoo", "letter advice cage")


def _flat(s: str) -> str:
    return s.lower().replace("_", "").replace("-", "")


_F_RECOVER, _F_TXGET, _F_MINOUT, _F_SIGNING = ({_flat(x) for x in s} for s in (_RECOVER, _TXGET, _MINOUT, _SIGNING))          # 본문을 먼저 거르는 데 쓴다


class Wallet(Base):
    CWE = {"noproof": 287, "signer": 347, "replay": 294, "deposit": 345, "weakkey": 338, "leakkey": 532, "hardkey": 798, "oracle": 862, "slip": 682}

    def __init__(self, L, profiles: dict):
        super().__init__(L, profiles)
        self.files = {}

    def chain(self, fn: dict) -> bool:
        """이 파일이 지갑 · 체인을 다루는가"""
        k = (fn["repo"], fn["file"])
        if k not in self.files:
            low = "\n".join(self.L.src.lines(*k)[:3000]).lower()
            self.files[k] = any(w in low for w in CHAIN)
        return self.files[k]

    @staticmethod
    def addr(key: str) -> bool:
        w = words_of(key)
        return bool(w & ADDR) and not w & _NOTADDR

    def proves(self, bodies: list) -> str:
        """서명을 확인하는 자리"""
        for b in bodies:
            for c in b.calls:
                low, w = c.name.lower(), words_of(c.name)
                if low in _PROVE or low == "verify" and terms(c.recv[-80:] + " " + " ".join(c.args)[:300]) & {"signature", "sig", "message", "nacl", "detached", "ed25519", "secp256k1", "siwe", "siwemessage", "publickey", "signed", "sign", "proof"} or \
                        w & {"verify", "validate", "check", "recover"} and w & {"signature", "sign", "sig", "siwe", "signed", "proof", "message"}:
                    return _short(b.t(c.node))
        return ""

    def issues(self, b: Body):
        """로그인한 것으로 만드는 자리: 토큰 발급 · 세션에 넣기 → (마디, 줄, 글)"""
        for c in b.calls:
            low, r = c.name.lower(), terms(c.recv[-60:])
            if low in _ISSUE or low in ("sign", "encode", "generate", "create", "issue") and r & _JWT and not r & {"wallet", "account", "signer"} or low in ("login", "authenticate") and r & {"auth", "guard", "req", "request", "session"}:
                return c.node, c.line, _short(b.t(c.node))
        for p in b.puts:
            t = p.to.replace("->", ".").lstrip("$").lower()
            if not p.pair and (t.startswith(("req.session.", "request.session.", "ctx.session.", "session.", "session[", "request.session[", "_session[", "c.session.")) and terms(p.to) & (ADDR | {"user", "userid", "account", "id", "uid"})):
                return p.node, p.line, _short(b.t(p.node))
        return None

    # ------------------------------------------------------------------ 로그인
    def login(self, fid: str, fn: dict, b: Body, inside: set) -> None:
        got = self.picks.of(fid)
        ks = [k for k in dict.fromkeys(got.vals.values()) if self.addr(k)] or [k for c in b.calls for a in c.nodes[:3] if (k := self.picks.picks(b, a, got)) and self.addr(k)]
        if not ks or any(words_of(v) & {"password", "passwd", "pwd", "otp", "code"} for v in got.vals.values()):
            return
        bodies = self.around(fid, 2)
        at = next((x for bb in bodies if (x := self.issues(bb))), None)
        if at is None:
            return
        bodies = self.around(fid, 3)
        where = next(bb for bb in bodies if self.issues(bb))
        said = self.proves(bodies)
        if not said:
            if not (inside | terms(" ".join(w for bb in bodies for w in (bb.fn["name"],)))) & {"login", "signin", "auth", "authenticate", "session", "connect", "wallet", "verify", "token", "siwe", "register", "signup"}:
                return
            self.add("noproof", where.fn["id"], at[1], "P1", 12, "지갑 주소만 보내면 그 주인으로 로그인된다",
                     [f"요청이 보낸 `{ks[0]}` 로 로그인 처리를 하는데, 그 지갑의 주인이 한 서명을 확인하는 곳이 보이지 않는다", "지갑 주소는 누구나 볼 수 있는 값이다"], [("write", "로그인한 것으로 만드는 자리", "", at[1], at[2])],
                     ["남의 지갑 주소를 보내면 그 사람의 토큰을 받는가?", "앞단이나 외부 지갑 서비스가 서명을 확인하는가?"], f"남의 `{ks[0]}` 를 넣어 전송하고 받은 토큰으로 내 정보 조회")
            return
        self.L.__dict__.setdefault("_proven", set()).add(self.entry(fid))              # 지갑 서명으로 본인을 확인하는 로그인: 로그인 전에 부르는 것이 맞다
        self.replay(fid, fn, b, got, bodies, inside)

    def replay(self, fid, fn, b: Body, got, bodies: list, inside: set) -> None:
        """서명한 글(message)을 요청이 통째로 정하고, 서버가 낸 일회용 값과 견주지 않는다"""
        words = set()
        for bb in bodies:
            words |= terms(bb.t(bb.node)[:20000])
        if words & {"nonce", "nonces", "challenge", "expirationtime", "issuedat", "issued", "expires", "expiresat", "ttl", "jti", "timestamp", "expiry", "requestid"}:
            return
        for bb in bodies:
            g2 = self.picks.of(bb.fn["id"])
            for c in bb.calls:
                if c.name.lower() not in _PROVE and c.name.lower() != "verify" or len(c.nodes) < 2:
                    continue
                ks = [self.picks.picks(bb, a, g2) or next(iter(self._any(bb, a, g2)), "") for a in c.nodes[:4]]
                if any(words_of(k) & {"message", "msg", "data", "payload", "text", "signedmessage"} for k in ks if k):
                    self.add("replay", bb.fn["id"], c.line, "P2", 8, "한 번 얻은 지갑 서명을 계속 다시 쓸 수 있다", ["서명한 글을 요청이 통째로 정하고, 서버가 낸 일회용 값(nonce)이나 만료 시각이 보이지 않는다", "다른 서비스에서 받은 서명이나 예전 서명으로도 로그인된다"],
                             [("check", "서명을 확인하는 자리", "", c.line, _short(bb.t(c.node), 140))], ["예전에 보낸 서명을 그대로 다시 보내면 로그인되는가?", "글 안에 서비스 이름과 일회용 값이 들어가고 그것을 확인하는가?"], "로그인에 한 번 쓴 서명과 글을 그대로 다시 전송")
                    return

    def _any(self, b: Body, n, got):
        stack = [n]
        while stack:
            x = stack.pop()
            if x.is_named and (k := self.picks.picks(b, x, got)):
                yield k
            else:
                stack.extend(x.named_children)

    def signer(self, fid: str, fn: dict, b: Body) -> None:
        """되찾은 주소를 담아 놓고 견주지도, 그 주소로 찾지도 않는다"""
        for p in b.puts:
            if p.pair or not p.to.strip().lstrip("$").replace("_", "a").replace(", ", "").isalnum():
                continue
            c = next((c for c in b.calls if c.name.lower() in _RECOVER | {"verifymessage"} and p.val.start_byte <= c.node.start_byte and c.node.end_byte <= p.val.end_byte), None)
            if c is None or c.name.lower() == "verifymessage" and not terms(c.recv) & {"ethers", "utils", "wallet"}:
                continue
            nm = p.to.strip().lstrip("$").split(",")[0].strip()
            low = nm.lower().replace("_", "")                # terms() 는 밑줄을 뺀 이름을 준다
            if low in ("", "err", "error", "ok", "valid", "isvalid", "verified", "result"):
                continue
            used = [x for x in b.cmps if low in terms(x.left) or low in terms(x.right)]
            if any(not literal(x.right) and not literal(x.left) for x in used):
                continue
            others = [c2 for c2 in b.calls if c2.node.id != c.node.id and c2.name.lower() not in _LOGCALL and any(low in terms(a) for a in c2.args) and not (c2.name.lower() in ("isaddress", "boolean", "bool"))]
            if others or any(low in terms(r) for r in (b.t(x).replace("return", "", 1) for x in b.rets)) or any(q.node.id != p.node.id and low in terms(q.value) for q in b.puts):
                continue
            self.add("signer", fid, p.line, "P1", 12, "서명에서 되찾은 주소를 아무것과도 견주지 않는다", [f"`{nm}` 에 서명한 사람의 주소를 담지만 요청의 주소나 저장된 주소와 견주지 않는다", "형식만 맞으면 누구의 서명이든 통과한다"],
                     [("check", "주소를 되찾는 자리", "", p.line, _short(b.t(p.node), 140))], ["내 지갑으로 서명하고 주소만 남의 것으로 보내면 통과하는가?"], "내 지갑으로 서명한 값에 남의 지갑 주소를 넣어 전송")

    # ------------------------------------------------------------------ 입금
    def deposit(self, fid: str, fn: dict, b: Body, inside: set) -> None:
        """거래 번호를 요청에서 받아 체인에서 찾아보고 잔액 · 주문에 반영한다"""
        got = self.picks.of(fid)
        ask = None
        for c in b.calls:
            if c.name.lower() in _TXGET:
                k = next((k for a in c.nodes[:2] for k in self._any(b, a, got)), "")
                if k and words_of(k) & TXID:
                    ask = c, k
                    break
        if ask is None:
            return
        bodies = self.around(fid, 2)
        eid = self.entry(fid)
        if eid and eid != fid:
            bodies += self.around(eid, 2)
        from .pay import Pay
        pay = self.L.__dict__.setdefault("_pay", None) or Pay(self.L, self.profiles)
        self.L._pay = pay
        write = next((x for bb in bodies for x in [*pay.credits(bb), *pay.marks(bb, inside | {"payment", "order"})]), None)
        if write is None:
            return
        cmps = [terms(x.left) | terms(x.right) for bb in bodies for x in bb.cmps]
        calls = [words_of(c.name) | set().union(set(), *(terms(a) for a in c.args[:4])) for bb in bodies for c in bb.calls]
        text = " ".join(bb.t(bb.node).lower() for bb in bodies)
        lacks = []
        if not any(w & {"to", "recipient", "receiver", "destination", "treasury", "receiveraddress", "platformwallet", "merchant", "vault", "tokenaddress", "toaddress"} for w in cmps):
            lacks.append("받는 주소가 우리 지갑인지")
        if not any(w & {"used", "processed", "exists", "duplicate", "already", "existing", "unique"} for w in calls + cmps) and not any(words_of(c.name) & {"findone", "find", "exists", "first", "findunique", "get", "where", "filter", "select", "query", "count"} and any(terms(a) & TXID for a in c.args)
                                                                                                                                      for bb in bodies for c in bb.calls if c.name.lower() not in _TXGET):
            lacks.append("이미 쓴 거래 번호인지")
        if not any(w & {"status", "err", "success", "reverted", "confirmed"} for w in cmps) and "status" not in text:
            lacks.append("거래가 성공했는지")
        if not any(w & (AMOUNT | {"lamports", "wei", "ether"}) for w in cmps) and any(words_of(v) & AMOUNT for v in got.vals.values()):
            lacks.append("보낸 금액이 맞는지")
        if not lacks or lacks == ["거래가 성공했는지"]:
            return
        c, k = ask
        self.add("deposit", fid, c.line, "P1", 12 if len(lacks) > 1 else 10, "거래 번호만 보고 입금으로 친다", [f"요청이 준 `{k}` 로 체인의 거래를 찾아 잔액이나 주문에 반영하는데, " + ", ".join(lacks) + " 보지 않는다", "남이 보낸 거래나 이미 쓴 거래의 번호를 넣어 돈을 받을 수 있다"],
                 [("lookup", "거래를 찾는 자리", "", c.line, _short(b.t(c.node), 140)), ("write", "반영하는 자리", "", write[1], write[2])], ["아무 상관 없는 거래 번호를 보내면 잔액이 늘어나는가?", "같은 거래 번호를 두 번 보내면 두 번 반영되는가?"],
                 f"블록 탐색기에서 고른 남의 거래 번호를 `{k}` 에 넣어 전송하고, 정상 입금도 한 번 더 그대로 전송")

    # ------------------------------------------------------------------ 열쇠
    @staticmethod
    def _is_key(name: str) -> bool:
        f = _flat(name.strip().strip("\"'`$[]").rsplit(".", 1)[-1])
        return any(k in f for k in KEYNAME) and not any(x in f for x in ("path", "file", "name", "id", "url", "type", "length", "error", "label", "hash", "env", "placeholder", "encrypted", "count", "size", "format", "regex", "schema", "header", "prefix", "validat", "public"))

    def keys(self, fid: str, fn: dict, b: Body) -> None:
        text = b.t(b.node).lower() if fn["kind"] != "file" else ""
        for p in b.puts:
            v = p.value.lower()
            if self._is_key(p.to) or p.to.strip().lstrip("$").lower() in ("seed", "entropy") and self.chain(fn):
                hit = next((w for w in _WEAK if w in v), "")
                if hit and not any(s in v for s in _STRONG):
                    self._weak(fid, p.line, b.t(p.node), hit)
        for c in b.calls:
            low, whole = c.name.lower(), " ".join(c.args)[:600].lower()
            made = c.recv == "new" and low == "wallet" or low in ("fromseed", "fromsecretkey", "entropytomnemonic", "frommnemonic", "fromentropy", "privatekeytoaccount", "from_key", "hextoecdsa", "keypairfromseed")
            if made and (hit := next((w for w in _WEAK if w in whole), "")) and not any(s in whole for s in _STRONG):
                self._weak(fid, c.line, b.t(c.node), hit)
            self._leaks(fid, fn, b, c)
        if text and any(w in words_of(fn["name"]) for w in ("mnemonic", "privatekey", "seed", "keypair")) and words_of(fn["name"]) & {"generate", "create", "make", "new", "gen", "random"} and (hit := next((w for w in _WEAK if w in text), "")) and not any(s in text for s in _STRONG) and self.chain(fn):
            no = next((c.line for c in b.calls if hit.rstrip("(").rsplit(".", 1)[-1] in c.name.lower()), fn["line"])
            self._weak(fid, no, next((b.t(c.node) for c in b.calls if c.line == no), fn["name"]), hit)

    def _weak(self, fid: str, line: int, code: str, hit: str) -> None:
        self.add("weakkey", fid, line, "P1", 12, "지갑의 열쇠를 맞힐 수 있는 난수로 만든다", [f"`{hit.rstrip('(')}` 는 보안용 난수가 아니다: 만들어진 시각이나 앞의 값으로 다시 계산할 수 있다", "열쇠를 맞히면 그 지갑의 자산을 모두 옮길 수 있다"], [("sink", "열쇠를 만드는 자리", "", line, _short(code, 160))],
                 ["이 값이 실제로 지갑을 만드는 데 쓰이는가?"], "정적 확인으로 충분")

    def _leaks(self, fid: str, fn: dict, b: Body, c) -> None:
        low, r = c.name.lower(), terms(c.recv[-60:])
        said = [a for a in c.args if a.strip()]
        f = "/" + fn["file"].replace("\\", "/")
        if low in _LOGCALL and any(d in f for d in ("/cmd/", "/cli/", "/bin/", "/scripts/", "/tools/", "/examples/")):
            return                                           # 열쇠를 보여 주려고 만든 명령행 도구
        if c.recv == "cmd" and low.startswith("print"):      # cobra: 명령을 친 사람의 화면
            return
        if low in _LOGCALL or r & {"console", "logger", "log", "timber"}:
            hit = next((x for a in c.nodes[:6] for x in self._names_in(b, a)), "")
            how, prio, score = "로그로", "P2", 9
        elif low in _STORE and r & _STORES and len(said) >= 2 and not self._sealed(fn):
            hit = said[0].strip().strip("\"'`") if self._is_key(said[0]) else next((x for x in self._names_in(b, c.nodes[1])), "")
            how, prio, score = "브라우저·앱 저장소에 그대로", "P2", 9
        elif low in _SEND and (r & {"res", "response", "ctx", "context", "c", "reply", "json", "jsonify", "responseentity"} or not c.recv) and fid in self.g.entries:
            hit = next((x for a in c.nodes[:3] for x in self._names_in(b, a, True)), "")
            how, prio, score = "응답으로", "P2", 9
        else:
            return
        if not hit or not self.chain(fn) or any(w in b.t(c.node).lower() for w in ("encrypt", "redact", "mask", "***", "publickey", "missing", "not set", "required", "file", "path", "load", "tls", "certificate")):          # 열쇠가 든 파일의 자리를 적는 줄
            return
        self.add("leakkey", fid, c.line, prio, score, f"개인키·복구 구문이 {how} 나간다", [f"`{_short(hit, 40)}` 가 {how} 나간다: 이 값을 보는 사람은 지갑의 자산을 모두 옮길 수 있다"], [("sink", "내보내는 자리", "", c.line, _short(b.t(c.node), 160))],
                 ["이 값이 실제 개인키·복구 구문인가, 암호로 감싼 값인가?", "운영 중에 이 줄이 실행되는가?"], "해당 기능을 실행하고 로그·응답·저장소에서 값을 확인")

    def _sealed(self, fn: dict) -> bool:
        """암호로 감싸는 보관소(EncryptedSharedPreferences)인가. 보관소를 밖에서 받아 쓰는 클래스면 같은 꾸러미에서 만드는 쪽을 본다"""
        text = "\n".join(self.L.src.lines(fn["repo"], fn["file"]) or [])
        if "EncryptedSharedPreferences" in text:
            return True
        if "SharedPreferences" not in text or "getSharedPreferences(" in text or "PreferenceManager" in text:
            return False
        top = fn["file"].replace("\\", "/").rpartition("/")[0]
        return any(f.replace("\\", "/").rpartition("/")[0] == top and "EncryptedSharedPreferences" in "\n".join(self.L.src.lines(fn["repo"], f) or []) for f in self.g.repo_files.get(fn["repo"]) or ())

    def _names_in(self, b: Body, n, pairs: bool = False):
        """식 안에서 값으로 나오는 열쇠 이름 (글자 안의 낱말은 세지 않는다)"""
        stack = [n]
        while stack:
            x = stack.pop()
            t = x.type
            if t in ("identifier", "variable_name", "simple_identifier", "shorthand_property_identifier") and self._is_key(b.t(x)):
                yield b.t(x)
            elif t in ("member_expression", "attribute", "member_access_expression", "field_access", "selector_expression", "navigation_expression", "call", "method_invocation"):
                s = b.t(x)
                last = s.rstrip("()").replace("->", ".").rsplit(".", 1)[-1]
                if len(s) < 120 and self._is_key(last) and "(" not in last:
                    yield s
                    continue
            elif t in ("string_fragment", "string_content", "string_literal", "string", "encapsed_string_content"):
                if t != "string" or not x.named_children:
                    continue
            stack.extend(reversed(x.named_children))

    def hard(self, fid: str, fn: dict, b: Body) -> None:
        """코드에 적힌 개인키(16진수 64자리) · 복구 구문(12 · 24 낱말)"""
        spots = [(p.to, p.value, p.line, b.t(p.node)) for p in b.puts] + [("", a, c.line, b.t(c.node)) for c in b.calls for a in c.args[:2] if c.recv == "new" and c.name.lower() in ("wallet", "hdwalletprovider", "signingkey") or c.name.lower() in ("privatekeytoaccount", "from_key", "hextoecdsa", "frommnemonic", "fromphrase", "privatekeytoaccount", "fromsecretkey",
                                                                                                                                                                                                                                                                 "mnemonictoseedsync", "mnemonictoaccount", "credentials.create")]
        for to, v, line, code in spots:
            s = v.strip().strip(";").strip()
            if len(s) > 400 or s[:1] not in "\"'`":
                continue
            s = s.strip("\"'`").strip()
            hexed = s.lower().removeprefix("0x")
            if len(hexed) == 64 and all(ch in "0123456789abcdef" for ch in hexed) and len(set(hexed)) > 6:
                if to and not (self._is_key(to) or words_of(to) & {"privatekey", "pk", "sk"} and self.chain(fn)):
                    continue
                known, what = hexed in _PUBLIC_KEYS, "개인키"
            elif len(ws := s.split()) in (12, 15, 18, 21, 24) and all(w.isalpha() and w.islower() and 3 <= len(w) <= 8 for w in ws) and (not to or words_of(to) & {"mnemonic", "seed", "phrase", "words"} or self._is_key(to)):
                known, what = any(s.startswith(k) for k in _PUBLIC_WORDS), "복구 구문"
            else:
                continue
            if known:
                continue                                     # 개발 도구가 모두에게 똑같이 주는 열쇠
            self.add("hardkey", fid, line, "P1", 11, f"지갑의 {what}{'가' if what == '개인키' else '이'} 코드에 적혀 있다", ["저장소를 볼 수 있는 사람은 누구나 이 지갑의 자산을 옮길 수 있다", "지운 뒤에도 커밋 기록에 남는다"], [("sink", f"{what}{'가' if what == '개인키' else '이'} 적힌 자리", "", line, _short(code[:code.find(s[:8]) + 6] + "…" if s[:8] in code else code, 100))],
                     ["실제 자산이 든 지갑인가, 시험용인가?"], "정적 확인으로 충분")

    # ------------------------------------------------------------------ 보내기
    def oracle(self, fid: str, fn: dict, b: Body, inside: set) -> None:
        """요청이 준 글 · 거래 · 받을 주소를 서버의 열쇠로 서명해 보낸다"""
        if fn["file"].endswith((".tsx", ".jsx", ".vue", ".svelte")) or not self.chain(fn):
            return
        eid = self.entry(fid)
        if not eid:
            return
        got = self.picks.of(fid)
        for c in b.calls:
            low, w = c.name.lower(), words_of(c.name)
            if low not in _SIGNING and not (low in ("transfer", "send", "withdraw") and terms(c.recv[-80:]) & {"contract", "token", "wallet", "signer", "usdt", "usdc", "erc20", "methods", "hotwallet"}):
                continue
            ks = [k for a in c.nodes[:4] for k in self._any(b, a, got)]
            if not ks:
                continue
            bodies = self.around(eid, 3)
            if fid != eid:
                bodies += self.around(fid, 1)
            raw = low in ("signmessage", "signhash", "sign_message", "eth_sign", "personalsign", "unsafe_sign_hash", "signtypeddata", "_signtypeddata", "signtransaction", "sign_transaction", "signtx") and any(words_of(k) & {"message", "msg", "data", "hash", "payload", "tx", "transaction", "typeddata", "digest"} for k in ks)
            pays = any(words_of(k) & (AMOUNT | {"to", "recipient", "address", "destination", "wallet", "toaddress"}) for k in ks)
            if not raw and not pays or "privatekey" in " ".join(_flat(v) for v in got.vals.values()):          # 열쇠를 요청이 함께 준다: 남의 열쇠가 아니다
                continue
            limited = any(terms(x.left) & (BALANCE | {"available", "limit", "daily", "withdrawable"}) or terms(x.right) & (BALANCE | {"available", "limit", "daily", "withdrawable"}) for bb in bodies for x in bb.cmps)
            if limited or w & {"get"}:
                continue
            auth = ((self.profiles.get(eid) or {}).get("auth") or {}).get("status")
            opened = auth in ("PUBLIC", "UNKNOWN", None)
            self.add("oracle", fid, c.line, "P1" if opened else "P2", 12 if opened else 9, "요청이 준 내용을 서버의 지갑으로 서명해 준다" if raw else "요청이 정한 주소·금액으로 서버의 지갑이 보낸다",
                     [f"요청이 보낸 `{ks[0]}` 을 확인 없이 서버의 열쇠로 " + ("서명한다: 출금 거래나 권한 위임에도 서명을 받아 낼 수 있다" if raw else "보낸다: 그 사람의 잔액이나 한도와 견주는 곳이 보이지 않는다")] + (["로그인 확인이 보이지 않는다"] if opened else []),
                     [("sink", "서명·전송하는 자리", "", c.line, _short(b.t(c.node), 160))], ["임의의 글이나 거래를 보내면 서명을 돌려주는가?", "보낼 수 있는 금액과 주소를 서버가 정하는가?"], f"`{ks[0]}` 를 바꿔 전송하고 서명·거래 번호가 돌아오는지 확인")
            return

    def slip(self, fid: str, fn: dict, b: Body) -> None:
        """바꿀 때 받을 최소 수량이 0"""
        for p in b.puts:
            if _flat(p.to.strip().strip("\"'`")) in _F_MINOUT and p.value.strip().strip("\"'`n") in ("0", "0n", "ethers.constants.Zero", "BigInt(0)", "ZERO", "Zero", "constants.Zero", "0x0", "0.0") and self.chain(fn):
                self._slip(fid, p.line, b.t(p.node))
                return
        for c in b.calls:
            if c.name.lower() in _SWAP and len(c.args) >= 3 and any(a.strip().strip("n") in ("0", "ethers.constants.Zero", "BigInt(0)", "ZERO") for a in c.args[:2 if "eth" in c.name.lower()[:14] else 3]):
                self._slip(fid, c.line, b.t(c.node))
                return

    def _slip(self, fid, line, code) -> None:
        self.add("slip", fid, line, "P2", 8, "바꿀 때 받을 최소 수량을 0 으로 둔다", ["아주 나쁜 값에 바뀌어도 거래가 성립한다: 대기 중인 거래를 본 사람이 앞뒤로 끼어들어 차액을 가져간다"], [("sink", "최소 수량을 정하는 자리", "", line, _short(code, 160))], ["운영에서 쓰는 거래인가?", "보내기 전에 값을 미리 셈해 허용 폭을 정하는가?"], "포크한 체인에서 앞뒤 거래를 넣어 받는 수량을 확인")

    # ------------------------------------------------------------------
    def look(self, fid: str, fn: dict, low: str) -> None:
        L, g = self.L, self.g
        flat = low.replace("_", "")
        http, screen = fid in g.entries and not L._non_http_entry(g.entries[fid]), _screen_file(fn["file"])
        key = any(k in flat for k in KEYNAME) or "seed" in low and "wallet" in low
        sign = not screen and ("verifymessage" in flat or any(w in flat for w in _F_RECOVER))
        login = not screen and http and any(w in flat for w in ("address", "wallet", "publickey", "pubkey"))
        deposit = not screen and any(w in flat for w in _F_TXGET)
        slip = any(w in flat for w in _F_MINOUT) or any(w in flat for w in _SWAP)
        oracle = not screen and (any(w in flat for w in _F_SIGNING) or ("transfer" in low or "withdraw" in low or ".send(" in low) and any(w in low for w in ("contract", "wallet", "signer", "erc20", "usdt", "usdc")))
        if not (key or sign or login or deposit or slip or oracle) or not self.chain(fn):
            return
        b = self.reader.of(fn)
        if b is None:
            return
        inside = _ws(fn) | (words_of(g.entries[fid].get("path") or "") if fid in g.entries else set())
        if key:
            self.keys(fid, fn, b)
            self.hard(fid, fn, b)
        if sign:
            self.signer(fid, fn, b)
        if login:
            self.login(fid, fn, b, inside)
        if slip:
            self.slip(fid, fn, b)
        if deposit:
            self.deposit(fid, fn, b, inside)
        if oracle:
            self.oracle(fid, fn, b, inside)


def candidates(L, profiles: dict) -> list:
    return sweep(L, profiles, [Wallet])
