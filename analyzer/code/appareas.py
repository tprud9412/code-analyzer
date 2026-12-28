"""앱에서 볼 자리 목록 — 후보(취약점 의심)가 아니라 **AI 나 사람이 코드를 읽고 정할 자리**다 (skills/feature_pack.py 가 묶는다).

mobile.py 는 코드만으로 정할 수 있는 것만 후보로 낸다. 여기는 그 나머지를 코드와 함께 넘긴다: 들어온 주소를 제대로 견주는가, 로그아웃이 다 지우는가,
인증이 끝난 뒤 무엇이 열리는가, 송금 앞에서 다시 묻는가.

  link   밖에서 열리는 화면 (딥링크 · 공개된 화면 · 프로바이더)
  web    웹뷰가 여는 주소와 웹 페이지에 내준 기능
  key    암호와 열쇠
  bio    생체 인증과 앱 잠금
  store  비밀로 보이는 값을 저장하는 곳 · 로그아웃
  net    인증서 확인 · 요청에 토큰을 붙이는 곳 · 요청 서명
  act    출금 · 송금 · 비밀번호 변경처럼 중요한 기능을 부르는 곳
  guard  루팅 · 디버거 · 변조를 알아내는 곳

줄의 꼴은 features.py 와 같고, 앱 갈래만 with(함께 볼 함수)와 names(이름 목록)가 더 있다. 파일마다 갈래별로 한 줄. 정규식을 쓰지 않는다."""
from __future__ import annotations

from pathlib import Path

from .. import appsurface
from ..common import is_test_file as _is_test
from .abuse import code_only, words_of
from .mobile import AppCode, _flat, asks_page, secret_of

KINDS = ("link", "web", "key", "bio", "store", "net", "act", "guard")
CAP = 60                                                  # 갈래마다 남기는 줄 수
_OUTER = ("getintent()", "getdata()", "getstringextra(", "getbooleanextra(", "getintextra(", "getparcelableextra(", "getserializableextra(", "getextras()", "getqueryparameter(", "getpathsegments(", "intent.data", "intent?.data", "intent.extras",
          "intent?.extras", "queryitems", "urlcomponents(", "webpageurl", "selectionargs", "openfile(")
_SEEN = {
    "web": ("loadurl(", "loaddatawithbaseurl(", "addjavascriptinterface(", "shouldoverrideurlloading(", "setjavascriptenabled(", "evaluatejavascript(", "usercontentcontroller", "decidepolicyfor", "wkwebview("),
    "key": ("secretkeyspec(", "ivparameterspec(", "gcmparameterspec(", "pbekeyspec(", "keygenparameterspec", "cipher.getinstance(", "mac.getinstance(", "signature.getinstance(", "androidkeystore", "cccrypt(", "cchmac(", "symmetrickey(",
            "aes.gcm", "seckeycreaterandomkey(", "secitemadd("),
    "bio": ("biometricprompt", "fingerprintmanager", "onauthenticationsucceeded", "evaluatepolicy(", "evaluateaccesscontrol(", "createconfirmdevicecredentialintent("),
    "net": ("certificatepinner", "sslsocketfactory(", "x509trustmanager", "hostnameverifier", "onreceivedsslerror", "urlauthenticationchallenge", "servertrust", "okhttpclient.builder", "header(\"authorization", "headerfield:\"authorization",
            "refreshtoken("),
    "guard": ("rootbeer", "isdevicerooted", "isrooted", "/system/xbin/su", "magisk", "isdebuggerconnected", "tracerpid", "frida", "xposed", "isemulator", "goldfish", "getinstallerpackagename", "integritymanager", "safetynet", "cydia:", "cydia.app",
              "isjailbroken", "ptrace(", "p_traced", "isdebugged", "dcappattestservice"),
}
_GLUE = ("/databinding/", "/generated/callback/")          # 화면 배치 파일에서 저절로 만들어진 이음 코드: 볼 것은 그 코드가 부르는 함수다
_HOLDS = {
    "link": ("islogin", "isloggedin", "haslogin", "logincheck", "checklogin", "allowedhost", "whitelist", "allowlist", "gethost()", ".host=="),
    "key": ("androidkeystore", "kseccattrtokenidsecureenclave", "secureenclave"),
    "bio": ("cryptoobject(", "setuserauthenticationrequired(true", "evaluatedpolicydomainstate", "biometrycurrentset", "setinvalidatedbybiometricenrollment(true"),
    "store": ("encryptedsharedpreferences", "androidkeystore", "encrypt("),
    "net": ("certificatepinner", "sha256/", "pinnedcertificates", "sectrustevaluate"),
    "act": ("biometricprompt", "authenticate(", "otp", "securitypassword", "verifypassword", "pinnumber", "passcode"),
}
_SAVES = ("putstring(", "putstringset(", ".encode(", "forkey:", "ksecattraccount", ".put(")
_LOCKWORD = frozenset(("applock", "passcode", "pincode", "lockscreen", "screenlock", "applockpassword", "applockpin"))
_LOCKDO = frozenset(("check", "verify", "confirm", "compare", "match", "matches", "validate", "unlock", "complete", "completed", "input", "authenticate"))
_WIPES = (".clear()", ".remove(", "removeallcookies", "deletedatabase(", "deletefile(", "deleterecursively(", "clearalltables(", "removeobject(", "removepersistentdomain(", "secitemdelete(", "deletetoken", "clearapplicationuserdata(")
# 중요한 기능의 이름 → 무게
_ACT = {"withdraw": 9, "withdrawal": 9, "transfer": 9, "remit": 9, "remittance": 9, "payout": 9, "payment": 8, "pay": 7, "purchase": 7, "refund": 7, "password": 8, "passwd": 8, "pin": 8, "otp": 8, "passcode": 8, "limit": 6, "whitelist": 8,
        "device": 6, "bank": 7, "account": 5, "address": 6, "phone": 6, "biometric": 7, "fido": 8, "sign": 6, "mnemonic": 9, "leave": 5, "unregister": 5, "order": 5, "trade": 6}
_WRITE = frozenset(("post", "put", "delete", "patch"))


def _ids(t: str) -> set:
    return set("".join(ch if ch.isalnum() or ch == "_" else " " for ch in t).split())


def _quoted(l: str) -> list:
    """줄에 적힌 글자들"""
    out, i = [], 0
    while (i := l.find('"', i)) >= 0:
        j = l.find('"', i + 1)
        while j > 0 and l[j - 1] == "\\":
            j = l.find('"', j + 1)
        if j < 0:
            break
        out.append(l[i + 1:j])
        i = j + 1
    return out


class Areas:
    def __init__(self, L, app: AppCode):
        self.L, self.g, self.app = L, L.g, app
        self.spots: dict = {}                             # (갈래, 레포, 파일) → [(걸린 말의 수, 함수, 줄)]
        self.saved: dict = {}                             # (레포, 파일) → [(이름, 비밀인가, 줄, 함수)]
        self.outs: dict = {}                              # 레포 → 로그아웃하는 함수
        self.apis: list = []                              # [(무게, 부르기 함수, 메서드와 주소)]
        self.home = {r: "/".join(str(man.get("package") or "").split(".")[:2]) for r in self.g.app_surface for man in [appsurface.load(Path(self.g.root) / r) or {}]}      # 앱이 직접 쓴 코드의 폴더

    # ------------------------------------------------------------------ 훑기
    def _put(self, kind: str, fid: str, n: int, at: int) -> None:
        fn = self.g.funcs[fid]
        self.spots.setdefault((kind, fn["repo"], fn["file"]), []).append((n, fid, at))

    def _lines(self, fid: str) -> list:
        return self.L.src.body(self.g.funcs[fid])

    def _at(self, lines: list, toks: tuple) -> int:
        return next((no for no, l in lines if any(t in _flat(l) for t in toks)), lines[0][0] if lines else 0)

    def scan(self) -> None:
        for fid, fn in self.g.funcs.items():
            if fn["name"] == "<file>" or not self.app.has(fn) or _is_test(fn["file"]):
                continue
            if not fn.get("has_body", True):
                self._api(fid, fn)
                continue
            lines = self._lines(fid)
            if not lines or len(lines) > 3000:
                continue
            flat = _flat(code_only([l for _n, l in lines]))
            for kind, toks in _SEEN.items():
                n = sum(t in flat for t in toks)
                if n:
                    self._put(kind, fid, n, self._at(lines, toks))
            ws = words_of(fn["name"])
            if ws & _LOCKDO and (ws | words_of(str(fn.get("cls") or "").rsplit(".", 1)[-1])) & _LOCKWORD:
                self._put("bio", fid, 1, lines[0][0])
            if any(t in flat for t in _SAVES):
                self._saves(fid, fn, lines, flat)
            if ws & {"logout", "signout"} and len(lines) > 2:
                self.outs.setdefault(fn["repo"], []).append((sum(t in flat for t in _WIPES), fid))
            if '"/' in flat or '"http' in flat or fn["lang"] == "swift" and "post" in flat:
                self._paths(fid, lines)

    def _api(self, fid: str, fn: dict) -> None:
        """본문이 없는 부르기(Retrofit): @POST("v1/withdraw")"""
        for a in fn.get("annotations") or ():
            name = str(a.get("name") if isinstance(a, dict) else a).rsplit(".", 1)[-1].lower()
            if name in _WRITE:
                path = " ".join(str(x) for x in (*(a.get("args") or ()), *(a.get("kv") or {}).values())).strip("\"' ")
                self._weigh(fid, f"{name.upper()} {path}", words_of(path) | words_of(fn["name"]), fn["line"])

    def _paths(self, fid: str, lines: list) -> None:
        """주소를 글자로 적어 부르는 앱: base + "/api/balance/transfer" """
        for no, l in lines:
            for s in _quoted(l) if "/" in l and '"' in l else ():
                low = s.lower()
                if "/" in s and " " not in s and "\\" not in s and 4 < len(s) < 160 and not low.startswith(("content:", "file:", "res/", "/res", "/system", "/data", "/proc", "/sbin", "/sdcard")) and not low.endswith((".png", ".jpg", ".html", ".json", ".so", ".xml")):
                    path = low.split("://", 1)[-1].split("/", 1)[-1]
                    self._weigh(fid, "주소 " + s, words_of(path) | {w for w in _ACT if len(w) > 7 and w in path}, no)

    def _weigh(self, fid: str, said: str, ws: set, line: int) -> None:
        w = max((_ACT[x] for x in ws if x in _ACT), default=0)
        if w:
            self.apis.append((w, fid, said[:120], line))

    def _saves(self, fid: str, fn: dict, lines: list, flat: str) -> None:
        toks = [t for t in _SAVES if (t != ".put(" or "contentvalues" in flat) and (t != ".encode(" or "mmkv" in flat)]      # 서버로 보낼 JSON 을 채우는 put 은 저장이 아니다
        for no, l in lines:
            f = _flat(l)
            if not any(t in f for t in toks):
                continue
            names = _quoted(l) or [w for w in _ids(l) if w.isupper() and "_" in w]
            for s in names[:3]:
                if 2 < len(s) < 60 and " " not in s and "/" not in s and "%" not in s:
                    self.saved.setdefault((fn["repo"], fn["file"]), []).append((s, bool(secret_of(s)), no, fid))

    # ------------------------------------------------------------------ 이어진 것
    def _callers(self, fid: str, n: int = 3) -> list:
        g = self.g
        return [s for s in dict.fromkeys(e["src"] for e in g.rev.get(fid, ()) if e["type"] == "call" and e.get("confidence") != "low") if s in g.funcs and g.funcs[s]["name"] != "<file>" and self.app.has(g.funcs[s]) and not any(k in g.funcs[s]["file"] for k in _GLUE)][:n]

    def _next(self, fid: str, toks: tuple, n: int = 2) -> list:
        """부르는 함수 중 볼 만한 것 (걸린 말이 많은 순)"""
        g, out = self.g, []
        for d in dict.fromkeys(e["dst"] for e in g.fwd.get(fid, ()) if e["type"] == "call" and e.get("confidence") != "low"):
            fn = g.funcs.get(d)
            if fn is None or d == fid or not fn.get("has_body", True) or fn["name"] == "<file>" or not self.app.has(fn):
                continue
            t = _flat("".join(l for _n, l in self._lines(d)[:200]))
            hit = sum(k in t for k in toks)
            if hit:
                out.append((-hit, d))
        return [d for _h, d in sorted(out)[:n]]

    def _entries(self, fid: str) -> list:
        g, seen, cur, out = self.g, {fid}, [fid], []
        for _ in range(4):
            out += [f for f in cur if f in g.entries]
            cur = [s for f in cur for s in dict.fromkeys(e["src"] for e in g.rev.get(f, ()) if e["type"] == "call" and e.get("confidence") != "low") if s not in seen][:40]
            seen.update(cur)
        return [f"{g.entries[e].get('method') or ''} {g.entries[e].get('path') or ''}".strip() for e in out[:3]]

    def _also(self, by: str, fid: str, at: int = 0) -> dict:
        fn = self.g.funcs[fid]
        return {"by": by, "fn": self.L.label(fid), "file": fn["file"], "line": fn["line"], "end_line": fn.get("end_line") or fn["line"], "at": at or fn["line"]}

    def row(self, kind: str, fid: str, at: int, what: str, score: float, also: list = (), names: list = (), limit: str = "") -> dict:
        g, fn = self.g, self.g.funcs[fid]
        ls = self.L.src.lines(fn["repo"], fn["file"]) or []
        entries, also = self._entries(fid), list({(x["file"], x["line"]): x for x in reversed(list(also))}.values())[::-1]
        return {"kind": kind, "repo": fn["repo"], "file": fn["file"], "line": fn["line"], "end_line": fn.get("end_line") or fn["line"], "fn": self.L.label(fid), "at": at or fn["line"],
                "code": ls[at - 1].strip()[:200] if 0 < at <= len(ls) else "", "what": what, "limit": limit, "entries": entries,
                "callers": [f"{self.L.label(s)} ({g.funcs[s]['file']}:{g.funcs[s]['line']})" for s in self._callers(fid)],
                "score": score + (1 if entries else 0) - (2 if limit else 0) - (2 if len(self.home.get(fn["repo"], "")) > 3 and self.home[fn["repo"]] not in fn["file"] else 0), "with": [x for x in also if (x["file"], x["line"]) != (fn["file"], fn["line"])][:3], "names": list(names)[:60]}

    def mine(self, r: dict) -> bool:
        """앱이 직접 쓴 코드인가: 앱의 꾸러미 폴더에 있거나 거기서 부른다. 함께 든 외부 도구의 코드는 앱 쪽 자리가 하나라도 있으면 뺀다"""
        home = self.home.get(r["repo"], "")
        return len(home) < 4 or home in r["file"] or any(home in c for c in r["callers"])

    def _held(self, kind: str, fids: list) -> str:
        """막는 것으로 보이는 말"""
        text = "\n".join(l for f in fids[:12] for _n, l in self._lines(f)[:400])
        if kind == "web":
            return "페이지 주소를 견준다" if asks_page(text.lower()) else ""
        flat = _flat(text)
        return next((t.strip("(") for t in _HOLDS.get(kind, ()) if t in flat), "")

    # ------------------------------------------------------------------ 갈래마다
    def link(self) -> list:
        g, by, out = self.g, {}, []
        for fid, e in g.entries.items():
            fn = g.funcs.get(fid)
            if fn is not None and (e.get("method") or "") in ("DEEPLINK", "INTENT", "PROVIDER") and fid not in g.app_internal and self.app.has(fn) and "usercontentcontroller" not in fn["name"].lower():
                by.setdefault((fn["repo"], fn["file"]), []).append(fid)
        for (repo, file), fids in by.items():
            comp = (g.app_surface.get(repo) or {}).get(file) or {}
            if comp and comp.get("strength") == "strong" and not comp.get("uris"):
                continue
            reads = []
            for f in g.funcs_in_file(repo, file):
                ls = self._lines(f["id"]) if f["name"] != "<file>" and f.get("has_body", True) else []
                t = _flat("".join(l for _n, l in ls))
                n = sum(k in t for k in _OUTER)
                if n:
                    reads.append((-n, len(ls), f["id"], self._at(ls, _OUTER)))
            if comp.get("type") == "provider":            # 부르는 쪽에 돌려주는 함수를 앞에, 그중 본문이 긴 것을
                reads.sort(key=lambda x: (g.funcs[x[2]]["name"] not in ("query", "openFile", "call"), -x[1]))
            else:
                reads.sort()
            if not reads and not comp.get("uris"):
                continue                                  # 밖에서 온 값을 읽지 않는다
            main, at = (reads[0][2], reads[0][3]) if reads else (fids[0], 0)
            sinks = ("loadurl(", "startactivity(", "parseuri(", "navigate(", "settoken", "putstring(", "rawquery(", "setresult(", "openfile(")
            also = [self._also("밖에서 온 값을 읽는 다른 함수", x[2], x[3]) for x in reads[1:2]] + [self._also("이어서 부르는 함수", d) for d in self._next(main, sinks)]
            uris, kind = list(comp.get("uris") or ()), {"provider": "프로바이더", "receiver": "리시버", "service": "서비스"}.get(str(comp.get("type")), "화면")
            what = f"딥링크로 열린다: {', '.join(uris[:4])}" if uris else "링크 · 푸시로 열린다" if g.funcs[main]["lang"] == "swift" else f"다른 앱이 부를 수 있는 {kind}"
            out.append(self.row("link", main, at, what, (10 if uris else 8 if kind == "프로바이더" else 6) + min(2, len(reads) / 4), also, limit=self._held("link", [x[2] for x in reads])))
        return out

    def _files(self, kind: str):
        for (k, repo, file), hits in self.spots.items():
            if k == kind:
                yield repo, file, sorted(hits, key=lambda h: (-h[0], h[2]))

    def web(self) -> list:
        g, out = self.g, []
        for repo, file, hits in self._files("web"):
            here = {f["id"]: f for f in g.funcs_in_file(repo, file) if f["name"] != "<file>"}
            js = [f for f in here.values() if any("JavascriptInterface" in str((a or {}).get("name") if isinstance(a, dict) else a) for a in f.get("annotations") or ()) or f["name"] == "userContentController"]
            flats = {fid: _flat("".join(l for _n, l in self._lines(fid)[:400])) for _w, fid, _a in hits[:20]}
            nav = next((h for h in hits if "shouldoverrideurlloading(" in flats.get(h[1], "")[:200] or "decidepolicyfor" in flats.get(h[1], "")[:300]), None)
            main = nav or hits[0]
            rest = [h for h in hits if h[1] != main[1]]
            also = [self._also("같은 파일의 웹뷰 코드", h[1], h[2]) for h in rest[:2]] + [self._also("웹 페이지에 내준 기능", f["id"]) for f in js[:1]]
            outer = any(k in t for t in flats.values() for k in ("getintent()", "getstringextra(", "getarguments()", "getstring(\"url", "intent?."))
            what = "웹뷰가 여는 주소와 이동" + (f" · 웹 페이지에 내준 기능 {len(js)}개" if js else "")
            out.append(self.row("web", main[1], main[2], what, 4 + min(3, len(js) / 4) + 2 * outer + bool(nav), also, [f"{f['name']} `{file}:{f['line']}`" for f in js], self._held("web", list(here))))
        used = {(r["repo"], r["file"]) for r in out}
        for repo, cs in self._bridges().items():          # 내준 기능만 모아 둔 파일 (웹뷰를 직접 다루지 않는다)
            for file, js in cs.items():
                if (repo, file) not in used:
                    main = max(js, key=lambda f: (bool(secret_of(f["name"])) or "token" in f["name"].lower(), (f.get("end_line") or f["line"]) - f["line"]))
                    out.append(self.row("web", main["id"], main["line"], f"웹 페이지에 내준 기능 {len(js)}개", 5 + min(3, len(js) / 4), [self._also("웹 페이지에 내준 다른 기능", f["id"]) for f in js if f is not main][:2],
                                        [f"{f['name']} `{file}:{f['line']}`" for f in js], self._held("web", [f["id"] for f in js])))
        return out

    def _bridges(self) -> dict:
        out: dict = {}
        for fid, e in self.g.entries.items():
            fn = self.g.funcs.get(fid)
            if fn is not None and e.get("method") == "JSBRIDGE" and self.app.has(fn):
                out.setdefault(fn["repo"], {}).setdefault(fn["file"], []).append(fn)
        return out

    def plain(self, kind: str) -> list:
        """key · bio · net · guard: 파일마다 가장 많이 걸린 함수 하나와 함께 볼 것"""
        out = []
        for _repo, _file, hits in self._files(kind):
            n, fid, at = hits[0]
            text = _flat("".join(l for h in hits[:8] for _n, l in self._lines(h[1])[:300]))
            words = [t.strip("(.").split("(")[0] for t in _SEEN[kind] if t in text][:4]
            what = {"key": "암호 · 열쇠를 다룬다", "bio": "생체 인증 · 앱 잠금", "net": "연결 설정 · 인증서 · 토큰", "guard": "기기나 앱의 변조를 살핀다"}[kind] + (f": {', '.join(words)}" if words else "") + (f" (같은 파일에 {len(hits) - 1}곳 더)" if len(hits) > 1 else "")
            also = [self._also("같은 파일의 이어지는 코드", h[1], h[2]) for h in hits[1:2 if kind in ("key", "guard") else 3]] + [self._also("부르는 곳", s) for s in self._callers(fid, 2)]
            base = {"key": 5, "bio": 6, "net": 4, "guard": 4}[kind] + min(2, n / 2)
            if kind == "net" and any(k in text for k in ("x509trustmanager", "hostnameverifier", "onreceivedsslerror", "urlauthenticationchallenge")):
                base += 2
            if kind == "bio" and "onauthenticationsucceeded" not in text and "evaluatepolicy(" not in text:
                base -= 1
            out.append(self.row(kind, fid, at, what, base, also, limit=self._held(kind, [h[1] for h in hits])))
        return out

    def store(self) -> list:
        out = []
        for (repo, file), rows in self.saved.items():
            secret = [r for r in rows if r[1]]
            if not secret:
                continue
            first = secret[0]
            names = list(dict.fromkeys(f"{s} `{file}:{no}`" for s, _x, no, _f in secret + [r for r in rows if not r[1]]))
            also = [self._also("저장하는 다른 함수", f, no) for _s, _x, no, f in secret[1:] if f != first[3]][:1] + [self._also("부르는 곳", s) for s in self._callers(first[3], 1)]
            out.append(self.row("store", first[3], first[2], f"비밀로 보이는 값을 저장한다: {', '.join(dict.fromkeys(r[0] for r in secret[:6]))}", 6 + min(3, len(secret) / 2), also, names, self._held("store", list(dict.fromkeys(r[3] for r in secret)))))
        for repo, outs in self.outs.items():
            outs.sort(reverse=True)
            for i, (n, fid) in enumerate(outs[:3]):
                also = [self._also("이어서 부르는 함수", d) for d in self._next(fid, _WIPES, 3)]
                kept = [f"{s} `{file}:{no}`" for (r, file), rows in self.saved.items() if r == repo for s, x, no, _f in rows if x]
                out.append(self.row("store", fid, 0, "로그아웃한다 — 아래 저장한 값을 모두 지우는가", 9 - i, also, dict.fromkeys(kept)))
        return out

    def act(self) -> list:
        g, out, seen = self.g, [], set()
        for w, fid, said, line in sorted(self.apis, key=lambda a: (-a[0], a[2])):
            if len(out) >= CAP:
                break
            best, cur, was = fid, [fid], {fid}
            for _ in range(3):                            # 화면 쪽으로 올라가며 본문이 가장 긴 함수를 고른다
                cur = [s for f in cur for s in self._callers(f, 6) if s not in was][:12]
                was.update(cur)
                best = max([best, *cur], key=lambda f: (g.funcs[f].get("has_body", True), min(120, (g.funcs[f].get("end_line") or 0) - g.funcs[f]["line"])))
            if (best, said) in seen:
                continue
            seen.add((best, said))
            also = ([self._also("서버에 보내는 부르기", fid, line)] if best != fid else []) + [self._also("부르는 곳", s) for s in self._callers(best, 2)]
            out.append(self.row("act", best, line if best == fid else 0, f"중요한 기능을 부른다: {said}", w - (2 if best == fid else 0), also, limit=self._held("act", [best, *self._callers(best, 2)])))
        return out


def areas(L, app: AppCode) -> list[dict]:
    a = Areas(L, app)
    a.scan()
    out = []
    for kind in KINDS:
        rows = a.link() if kind == "link" else a.web() if kind == "web" else a.store() if kind == "store" else a.act() if kind == "act" else a.plain(kind)
        rows.sort(key=lambda r: (-r["score"], r["file"], r["line"]))
        own = [r for r in rows if a.mine(r)]
        out += (own or rows)[:CAP]
    return out
