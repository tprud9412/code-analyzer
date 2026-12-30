"""모바일 앱(Android · iOS)에서 생기는 결함. 푼 앱(jadx 자바 · 되돌린 스위프트)과 소스 저장소(자바 · 코틀린 · 스위프트)를 같은 규칙으로 본다.

  crypt    암호 열쇠 · IV · 솔트가 앱에 적혀 있거나 남도 아는 값이다 / 열쇠를 보관소 밖에 둔다 / 열쇠 유도 반복이 적다 / 열쇠가 짧다
  bio      생체 인증 결과를 참·거짓으로만 쓴다 / 열쇠와 묶지 않았다 / 비밀번호로 대신 통과된다 / 새로 등록한 지문도 통과된다
  pin      앱 잠금 비밀번호를 앱 안에 저장해 두고 앱이 비교한다 / 넣은 값을 앱에 적힌 비밀값과 비교한다
  store    비밀값을 암호화하지 않고 설정 파일 · 외부 저장소에 둔다 / 키체인 항목이 잠긴 동안에도 읽힌다
  bridge   웹 페이지에 내준 기능이 화면 이동 · 토큰 · 파일을 다루는데 어느 페이지가 불렀는지 확인하지 않는다
  web      페이지가 달라는 권한을 모두 내준다 / 안전 탐색을 끈다 / 로컬 파일이 다른 파일을 읽게 한다
  tls      서버 인증서나 이름을 확인하지 않는다
  leak     로그 · 알림 · 클립보드 · 주소에 비밀값을 싣는다 / 다른 앱이 정한 번호로 문자를 보낸다 / 개발용 주소가 남아 있다
  share    다른 앱이 건네준 파일의 이름을 그대로 써서 파일을 만든다

값의 출처는 origins.py 가 거슬러 올라간다. 정규식을 쓰지 않는다. 화면 · 딥링크와의 연결은 매니페스트에서 읽은 진입점을 쓴다."""
from __future__ import annotations

from .abuse import words_of
from .conds import Body
from .origins import _LITS, _NONE, Origins, calls_of, dollars, inside, pairs_of
from .rulebase import Base, _short

_PARTS = frozenset(("Activity", "AppCompatActivity", "FragmentActivity", "ComponentActivity", "Fragment", "DialogFragment", "BottomSheetDialogFragment", "Application", "MultiDexApplication", "BroadcastReceiver", "Service",
                    "IntentService", "ContentProvider", "WebViewClient", "WebChromeClient", "ListActivity", "PreferenceFragmentCompat", "AppWidgetProvider"))
_PODS = ("/pods/", "/carthage/", "/.build/", "/sourcepackages/")          # iOS 의 node_modules: 내려받은 외부 라이브러리
_DROID = ("android.app.", "android.content.", "android.database.", "android.webkit.", "android.security.", "android.hardware.", "android.os.", "androidx.core.", "androidx.room.", "androidx.security.", "androidx.biometric.", "androidx.datastore.")
_SECRET = frozenset(("password", "passwd", "pwd", "passwords", "pin", "pincode", "passcode", "token", "accesstoken", "refreshtoken", "authtoken", "idtoken", "sessiontoken", "secret", "secretkey", "privatekey", "encryptionkey", "aeskey",
                     "apisecret", "clientsecret", "mnemonic", "seedphrase", "cardnumber", "cardno", "creditcard", "cvc", "cvv", "ssn", "jumin", "rrn", "otp", "jwt", "sessionid", "jsessionid", "credential", "credentials", "biotoken", "authkey"))
_TOP = frozenset(("password", "passwd", "pwd", "passcode", "pin", "pincode", "secretkey", "privatekey", "encryptionkey", "aeskey", "mnemonic", "seedphrase", "cardnumber", "cardno", "creditcard", "cvc", "cvv", "ssn", "jumin", "rrn", "refreshtoken", "accesstoken",
                  "authtoken", "sessiontoken", "sessionid", "jsessionid", "jwt", "token"))
# 이름에 이런 말이 섞이면 비밀값 자체가 아니다: pushToken · tokenExpiry · passwordErrorCount · hasPin
_ABOUT = frozenset(("push", "fcm", "gcm", "apns", "device", "firebase", "type", "count", "cnt", "length", "len", "expire", "expires", "expiry", "expired", "time", "date", "at", "hint", "error", "err", "fail", "flag", "yn", "is", "has", "use", "used",
                    "enable", "enabled", "enrolled", "visible", "changed", "change", "reset", "guide", "popup", "notice", "url", "label", "title", "message", "msg", "layout", "view", "button", "btn", "show", "need", "needed", "status", "state", "tab",
                    "agree", "skip", "setting", "registered", "regist", "mode", "retry", "try", "limit", "index", "pinned", "instance", "adjust", "appsflyer", "braze", "analytics", "tag", "remember", "save", "saved", "valid"))
_UNTOLD = ("mask", "length", "isempty", "isblank", "size()", ".count", "hashcode", "==null", "!=null", "==nil", "!=nil", "encrypt", "hash(")          # 값 자체를 보여 주지 않는 식
_PUSHES = ("fcm", "gcm", "firebase", "messaging", "push", "onnewtoken", "registration")
_HIDES = ("encrypt", "cipher", "dofinal", "seal(", "hash", "digest", "bcrypt", "argon", "keystore", "masterkey", "wrapkey", "securepref", "encryptedsharedpreferences", "tink", "aead", "sha256", "enc(")
_WRAPPED = frozenset(("hash", "hashed", "enc", "encrypted", "cipher", "salt", "digest", "sealed", "masked"))          # 이렇게 이름 지은 칸은 이미 감춘 값이다
# 데이터베이스에 넣는 말들. 안드로이드의 ContentValues, iOS 의 CoreData · Couchbase Lite · YapDatabase · Realm
_ROWS = {False: ("contentvalues", "createtable", "execsql("),
         True: ("createtable", "sqlite3_exec(", "executeupdate(", "executestatements(", "incollection:", "putproperties(", "mutabledocument", "insertnewobject", "nsentitydescription", "nsmanagedobject", "(context:", "realm")}
_SQLS = frozenset(("execSQL", "sqlite3_exec", "sqlite3_prepare_v2", "executeUpdate", "executeStatements", "execute", "compileStatement"))
_INSERTS = frozenset(("insert", "insertOrThrow", "insertWithOnConflict", "replace", "replaceOrThrow", "update", "updateWithOnConflict", "bulkInsert"))
_LOCKED_DB = ("sqlcipher", "net.zetetic", "sqlite3_key")
_DB_LIBS = ("sqlcipher", "zetetic", "yapdatabase", "fmdatabase", "grdb", "/realm/")                  # 데이터베이스 도구 자신의 코드
_MODELS = frozenset(("RealmObject", "RealmModel", "EmbeddedObject"))
_PUTS = frozenset(("putString", "putStringSet", "encode", "setObject", "set", "setValue", "putEncrypted", "save", "put", "store", "write"))
_CHECKS_PAGE = ("frameinfo", "securityorigin", "ismainframe", "alloworigin", "allowedorigin", "alloweddomain", "allowedhost", "whitelist", "allowlist", "istrusted",
                "trustedhost", "trusteddomain", "isallowed", "checkorigin", "checkdomain", "isvaliddomain", "isvalidhost", "originallowed")
_PAGE = ("geturl()", "getoriginalurl()", ".gethost()", "webview.url", "it.url", "view.url", "url?.host", "url!.host", "url.host")      # 읽기만 해서는 확인이 아니다: 견주는 줄이 있어야 한다
_ASKS = ("equals(", "equals$default(", "areequal(", "startswith(", "endswith(", "contains(", "hasprefix(", "hassuffix(", "matches(", "indexof(", "==", "!=", "when(")
_POWERS = (
    (("getaccesstoken", "getrefreshtoken", "gettoken(", "getauthtoken", "getsessionid", "accesstoken", "refreshtoken", "getcookie(", "getjwt", "getsessionkey", "getpassword"), "로그인 토큰 · 쿠키를 다룬다"),
    (("parseuri(", "startactivity(", "startactivityforresult(", "openurl(", ".open(url", "launchapp", "navigate("), "다른 화면이나 앱을 연다"),
    (("fileoutputstream(", "openfileoutput(", "writetext(", "writebytes(", "downloadmanager", "writetofile", ".write(to", "createfile("), "파일을 쓴다"),
    (("fileinputstream(", "openfileinput(", "readtext(", "readbytes(", "contentsoffile", "contents(atpath"), "파일을 읽는다"),
    (("getruntime().exec", "processbuilder(", "dexclassloader(", "class.forname(", "nsclassfromstring("), "이름으로 코드를 불러 실행한다"),
    (("smsmanager", "contactscontract", "telephonymanager", "getlastknownlocation", "requestlocationupdates", "cncontactstore", "cllocationmanager", "getdeviceid", "advertisingid"), "연락처 · 위치 · 기기 번호를 다룬다"),
    (("biometricprompt", "evaluatepolicy", "privatekey", "getkey(", "sign("), "인증 · 서명을 실행한다"),
)
_DEVWORD = frozenset(("dev", "develop", "development", "stg", "stage", "staging", "test", "tst", "qa", "uat", "alpha", "sandbox", "internal", "intra", "local", "preprod", "beta"))
_PUBLICDEV = ("example.", "googleapis.com", "google.com", "gstatic.com", "android.com", "apple.com", "facebook.com", "github.", "w3.org", "schemas.", "adjust.com", "appsflyer", "braze", "kakao.com", "naver.com", "paypal.com", "stripe.com", "readthedocs",
              "developers.", "developer.", "docs.")


_CRASH = ("crashlytics", "sentry", "bugsnag", "instabug")      # 오류를 모으는 도구: 앱을 만든 쪽 밖으로도 나간다


def _flat(s: str) -> str:
    return "".join(s.lower().split())


def secret_of(*names) -> str:
    """이름에 든 비밀값의 종류 (없으면 빈 글). refresh_token → refreshtoken, pushToken · tokenExpiry → 빈 글"""
    for s in names:
        s = s.strip().strip("\"'`()?!&").rsplit(".", 1)[-1]
        ws = words_of(s)
        if not ws or len(s) > 60 or ws & _ABOUT:
            continue
        hit = ws & _SECRET
        if hit:
            return max(sorted(hit), key=len)
    return ""


def _name(s: str) -> str:
    return s.strip().strip("()?!&").replace("this.", "").replace("self.", "")


def columns(sql: str) -> list:
    """CREATE TABLE 의 칸 가운데 비밀값의 이름: password · access_token (password_hash 처럼 감춘 값의 칸은 뺀다)"""
    out, low = [], sql.lower()
    at = low.find("create table")
    while at >= 0:
        a = low.find("(", at)
        nxt = low.find("create table", at + 12)
        for part in sql[a + 1:nxt if nxt > 0 else len(sql)].split(",") if a > 0 else ():
            word = part.strip(" \"'`[](\\n\t").split(" ")[0].strip("\"'`[]()")
            if word and secret_of(word) and not words_of(word) & _WRAPPED and word not in out:
                out.append(word)
        at = nxt
    return out


def asks_page(text: str) -> bool:
    """지금 열린 페이지가 어디 것인지 견주는가 (소문자로 바꾼 글). 주소를 읽어 다른 데 쓰기만 하는 줄은 확인이 아니다"""
    names = set()
    for l in text.split("\n"):
        t = _flat(l).replace("!=null", "").replace("==null", "").replace("!=nil", "").replace('equals("")', "")
        if any(k in t for k in _CHECKS_PAGE):
            return True
        asks = any(k in t for k in _ASKS)
        if any(k in t for k in _PAGE):
            if asks:
                return True
            names.update(_words(l.split("=")[0].split(":")[0])[-1:] if "=" in t else ())
        elif asks and names & set(_words(l)):
            return True
    return False


def _words(l: str) -> list:
    return "".join(ch if ch.isalnum() or ch == "_" else " " for ch in l).split()


class AppCode:
    """앱 코드인가: 푼 앱의 Java · Kotlin, 안드로이드 모듈의 소스, 서버가 아닌 Swift"""

    def __init__(self, g):
        self.droid, self.mods = set(g.app_surface), {}
        for (repo, _n), cs in g.classes.items():
            for c in cs:
                if repo not in self.droid and c["file"].endswith((".java", ".kt")) and any((b or "").rsplit(".", 1)[-1] in _PARTS for b in c.get("bases") or ()):
                    self.mods.setdefault(repo, set()).add(self._mod(c["file"]))
        for f in g.funcs.values():                          # 화면이 없는 모듈(:core:data)도 안드로이드의 것을 가져다 쓰면 앱의 코드다
            if f["kind"] == "file" and f["lang"] in ("java", "kotlin") and f["repo"] not in self.droid and self._mod(f["file"]) not in self.mods.get(f["repo"], ()) and \
                    any(str(v.get("fqcn") if isinstance(v, dict) else v).startswith(_DROID) for v in (f.get("imports") or {}).values()):
                self.mods.setdefault(f["repo"], set()).add(self._mod(f["file"]))
        self.server = {f["repo"] for f in g.funcs.values() if f["kind"] == "file" and f["lang"] == "swift" and any(k in (f.get("imports") or {}) for k in ("Vapor", "Hummingbird", "Kitura"))}

    @staticmethod
    def _mod(file: str) -> str:
        return file.split("/src/")[0] if "/src/" in file else file.split("/")[0] if file.startswith("src/") is False and "/" in file else ""

    def has(self, fn: dict) -> bool:
        if fn["lang"] == "swift":
            return fn["repo"] not in self.server and not any(k in "/" + fn["file"].lower() for k in _PODS)
        return fn["lang"] in ("java", "kotlin") and (fn["repo"] in self.droid or self._mod(fn["file"]) in self.mods.get(fn["repo"], ()))


class Mobile(Base):
    CAT = "MOBILE"
    CWE = {"key-fixed": 321, "key-device": 330, "key-plain": 522, "iv-fixed": 329, "kdf-weak": 916, "key-short": 326, "seed-fixed": 335, "bio-bool": 287, "bio-key-free": 287, "bio-weak": 287, "pin-local": 603, "secret-local": 798, "leak-log": 532, "sms-out": 940, "store-plain": 312,
           "store-shared": 276, "keychain-open": 522, "file-open": 311, "bridge-power": 749, "web-grant": 940, "web-safe-off": 693, "web-file": 200, "tls-any": 295, "tls-host": 297, "leak-notify": 200, "leak-clip": 200, "leak-url": 598, "share-name": 22, "dev-left": 489}

    def first(self) -> None:
        self.origins, self.app = Origins(self), AppCode(self.g)
        self.bio, self.specs, self.kept, self.bridges, self.dev, self.told, self.sealed = {}, {}, {}, {}, {}, {}, set()
        self.writes, self.timbers, self.trees = {}, [], set()          # 앱의 로그 함수 → 정말 남기는가 · Timber 에 적는 자리 · 배포판에서도 나무를 심는 레포
        self.locked = set()                                  # 암호화한 데이터베이스를 만드는 레포
        self.named = []                                      # 다른 앱이 건네준 파일의 이름을 읽는 함수
        self.locks, self.guarded = {}, {}                    # 암호화하는 함수 → 그 함수에 대한 후보 · 그 함수로 암호화해 저장하는 값들

    # ------------------------------------------------------------------ 함수마다
    def look(self, fid: str, fn: dict, low: str) -> None:
        if not self.app.has(fn):
            return
        flat = _flat(low)
        if "http" in flat:
            self.devs(fid, fn)
        if any(k in flat for k in ("keyspec(", "parameterspec(", "symmetrickey(", "cccrypt", "cchmac", "cckeyderivation", "aes(key", "hmacshakeyfor(", "encryptionkey(", "supportfactory(", "openhelperfactory(", "getwritabledatabase(", "getreadabledatabase(",
                                   "openorcreatedatabase(", "mmkvwithid(", ".nonce(", "password:", "passphrase:", "keysize", "initialize(", "secureran", "setseed(", ".load(")):
            self.crypt(fid, fn, flat)
        if "keygenparameterspec" in flat or "keyprotection.builder" in flat or "secaccesscontrolcreatewithflags" in flat:
            self.spec(fid, fn, flat)
        if "authenticate(" in flat or "evaluatepolicy(" in flat or "setallowedauthenticators(" in flat or "setdevicecredentialallowed(" in flat or "createconfirmdevicecredentialintent(" in flat or "setconfirmationrequired(" in flat:
            self.biometric(fid, fn, flat)
        if "gettext()" in flat or ".text" in flat or ("getstring(" in flat or "userdefaults" in flat or "prefs" in flat) and any(k in flat for k in ("pin", "pass", "pattern", "pwd", "lock")):
            self.local(fid, fn)
        if "encryptedsharedpreferences" in flat:
            self.sealed.add(fn["repo"])
        if ".plant(" in flat and "buildconfig.debug" not in flat:
            self.trees.add(fn["repo"])
        if "log" in flat or "print" in flat or "timber" in flat or any(k in flat for k in _CRASH):
            self.logs(fid, fn)
        if "display_name" in flat and "getstring(" in flat:
            self.named.append(fid)
        if "queryparameter(" in flat or "urlqueryitem(" in flat or "=\"+" in flat or "=\").append(" in flat or "=$" in flat or "=\\(" in flat:
            self.links(fid, fn)
        if "sendtextmessage(" in flat or "sendmultiparttextmessage(" in flat:
            self.sms(fid, fn)
        if any(k in flat for k in ("putstring", "userdefaults", "mmkv", "edit()", "edit{", "write(tofile")) and any(k in flat for k in ("token", "pass", "pwd", "pin", "secret", "key", "card", "cvc", "cvv", "session", "jwt", "otp", "ssn", "jumin", "mnemonic", "seed", "cred")):
            self.keep(fid, fn, flat)
        if (any(k in flat for k in _LOCKED_DB) or "encryptionkey" in flat and "realm" in flat) and not any(k in fn["file"].lower() for k in _DB_LIBS):
            self.locked.add(fn["repo"])
        if any(k in flat for k in _ROWS[fn["lang"] == "swift"]):
            self.rows(fid, fn, flat)
        if ("getexternal" in flat or "environment.directory" in flat or "mediastore" in flat) and any(k in flat for k in ("write", "outputstream", "save")):
            self.shared(fid, fn)
        if "ksecattraccessible" in flat or ".accessibility(" in flat or "nofileprotection" in flat or "fileprotectionnone" in flat:
            self.keychain(fid, fn)
        annos = " ".join(str((a or {}).get("name") if isinstance(a, dict) else a) for a in fn.get("annotations") or ())
        if "JavascriptInterface" in annos or fn["name"] == "userContentController" and fn["lang"] == "swift":
            self.bridge(fid, fn)
        if fn["name"] in ("onPermissionRequest", "onGeolocationPermissionsShowPrompt") or "setsafebrowsingenabled(" in flat or "accessfromfileurls" in flat:
            self.web(fid, fn, flat)
        if fn["name"] in ("checkServerTrusted", "verify", "onReceivedSslError") or any(k in flat for k in ("challenge", "allowinvalidcertificates", "validatesdomainname", "disabledtrustevaluator", "disableevaluation", "hostnameverifier", "createsocket(")):
            self.tls(fid, fn, flat)
        if "setcontenttext(" in flat or "bigtext(" in flat or "unmutablenotificationcontent" in flat or "uipasteboard" in flat:
            self.leak(fid, fn, flat)

    def last(self) -> list:
        self.close_bio()
        self.close_logs()
        self.close_keep()
        self.close_lock()
        self.close_share()
        self.close_bridge()
        self.close_dev()
        return self.out

    # ------------------------------------------------------------------ 후보 하나: 밖에서 들어오는 길을 붙인다
    def tell(self, sub: str, fid: str, line: int, prio: str, score: int, title: str, flags: list, evidence: list, questions: list, how: str) -> dict | None:
        row = self.add(sub, fid, line, prio, score, title, flags, evidence, questions, how)
        if row is None:
            return None
        row["cwe"] = self.CWE.get(sub)
        eid = self.up.get(fid)
        p = self.profiles.get(eid) if eid else None
        row["flags"] = [f for f in row["flags"] if "정적으로 이어지지 않았다" not in f]
        if p is not None and self.L._non_http_entry(p["entry"]):
            row["entry"] = self.L._entry_info(eid, p)
            row["flags"].append("들어가는 길: " + str(p["entry"].get("path") or ""))
        row["request_template"] = "# 확인하는 법: " + how
        return row

    # ------------------------------------------------------------------ 열쇠 · IV · 솔트
    def _roles(self, b: Body) -> list:
        """이 함수가 암호에 넘기는 것: [(구실, 마디, 줄, 부르기의 글, 알고리즘)]"""
        out = []
        for name, recv, args, node, line in calls_of(b):
            low, vals, tags = name.lower(), [a for _k, a in args], {k: a for k, a in args if k}
            said = _short(b.t(node), 160)
            alg = " ".join(b.t(v) for v in vals if b.t(v)[:1] in "\"'") if vals else ""
            if low in ("secretkeyspec", "deskeyspec", "desedekeyspec", "hmacshakeyfor") and vals:
                out.append(("key", vals[0], line, said, alg or name))
            elif low == "pbekeyspec" and vals:
                out.append(("pass", vals[0], line, said, "PBKDF2"))
                if len(vals) > 2:
                    out += [("salt", vals[1], line, said, ""), ("rounds", vals[2], line, said, "")]
            elif low == "ivparameterspec" and vals:
                out.append(("iv", vals[0], line, said, ""))
            elif low == "gcmparameterspec" and len(vals) > 1:
                out.append(("nonce", vals[1], line, said, ""))
            elif low == "symmetrickey" and "data" in tags:
                out.append(("key", tags["data"], line, said, "CryptoKit"))
            elif low == "nonce" and "data" in tags:
                out.append(("nonce", tags["data"], line, said, ""))
            elif low in ("cccrypt", "cccryptorcreate", "cccryptorcreatewithmode") and len(vals) > 5:
                k = 4 if low.endswith("mode") else 3
                out += [("key", vals[-2 if low == "cccryptorcreate" and len(vals) == 6 else k] if low != "cccryptorcreate" else vals[3], line, said, "CommonCrypto"), ("iv", vals[5], line, said, "")]
            elif low == "cchmac" and len(vals) > 4:
                out.append(("key", vals[1], line, said, "HMAC"))
            elif low == "cckeyderivationpbkdf" and len(vals) > 6:
                out += [("salt", vals[3], line, said, ""), ("rounds", vals[6], line, said, "")]
            elif name in ("AES", "Blowfish", "ChaCha20", "HMAC", "DES") and "key" in tags:
                out.append(("key", tags["key"], line, said, name))
                if "iv" in tags:
                    out.append(("iv", tags["iv"], line, said, ""))
            elif "crypt" in low and (own := tags.get("password") or tags.get("passphrase") or tags.get("withPassword") or tags.get("withKey")) is not None:
                out.append(("pass", own, line, said, name))
            elif name in ("CBC", "CTR", "GCM", "CFB") and "iv" in tags:
                out.append(("iv", tags["iv"], line, said, ""))
            elif low in ("getwritabledatabase", "getreadabledatabase", "supportfactory", "supportopenhelperfactory", "encryptionkey") and len(vals) == 1:
                out.append(("dbkey", vals[0], line, said, "데이터베이스"))
            elif low == "openorcreatedatabase" and len(vals) > 2 and "cipher" in b.t(b.node).lower():
                out.append(("dbkey", vals[1], line, said, "데이터베이스"))
            elif low == "mmkvwithid" and len(vals) > 2:
                out.append(("dbkey", vals[2], line, said, "설정 파일"))
            elif low == "load" and len(vals) == 2 and recv is not None and "keystore" in (self._type(b, recv) + b.t(recv)).lower() and b.t(vals[0]) not in ("null", "nil"):
                out.append(("storepw", vals[1], line, said, "열쇠 파일"))
            elif low == "securerandom" and len(vals) == 1 or low == "setseed" and vals:
                out.append(("seed", vals[0], line, said, ""))
            elif low in ("initialize", "setkeysize") and vals and b.t(vals[0]).isdigit():
                out.append(("size", vals[0], line, said, ""))
        return out

    def _type(self, b: Body, recv) -> str:
        nm = _name(b.t(recv))
        return self.origins.type(b, recv) or " ".join(p.value for p in b.puts if p.to.split(":")[0].strip() == nm)[:200]

    def crypt(self, fid: str, fn: dict, flat: str) -> None:
        b = self.reader.of(fn)
        if b is None:
            return
        bad, whole = [], b.t(b.node)
        for role, node, line, said, alg in self._roles(b):
            if role in ("rounds", "size"):
                n = self._number(b, node)
                if role == "rounds" and n is not None and n < 10_000:
                    bad.append(("kdf-weak", line, said, [], f"비밀번호에서 열쇠를 만들 때 {n:,}번만 돌린다 — 값이 새면 짧은 비밀번호를 빠르게 대입할 수 있다"))
                elif role == "size" and n is not None and 256 < n < 2048 and ("RSA" in whole or "DSA" in whole):
                    bad.append(("key-short", line, said, [], f"공개키 암호의 열쇠가 {n}비트다 — 2048비트 이상이어야 한다"))
                continue
            got, some = self.origins.of(b, node), self.origins.some
            fixed, src = Origins.fixed(got), [(f"{k}", *v) for k, vs in got.items() for v in vs[:3]]
            if role in ("key", "pass", "dbkey", "storepw"):
                what = {"key": "암호 열쇠", "pass": "열쇠를 만드는 비밀번호", "dbkey": f"{alg} 비밀번호", "storepw": "열쇠 파일의 비밀번호"}[role]
                if fixed and set(got) != {"zero"} or some:
                    bad.append(("key-fixed", line, said, src if fixed else [("lit", *v) for v in some[:3]], f"{what}가 앱에 적혀 있다 — 앱을 풀어 본 사람은 누구나 안다"))
                elif got and set(got) <= {"lit", "device", "zero", "res"} and "device" in got:
                    bad.append(("key-device", line, said, src, f"{what}를 기기 번호 · 패키지 이름처럼 다른 앱도 읽을 수 있는 값으로 만든다"))
                elif "prefs" in got and set(got) <= {"prefs", "lit", "device", "zero", "res"} and role != "storepw":
                    bad.append(("key-plain", line, said, src, f"{what}를 열쇠 보관소(Keystore · Keychain)가 아니라 설정 파일에서 꺼낸다 — 파일을 복사하면 열쇠도 함께 나간다"))
            elif role in ("iv", "nonce") and (fixed or not got and b.t(node).strip() in ("nil", "null") and role == "iv" and "ecb" not in flat):
                if "decrypt" in fn["name"].lower() and "encrypt" not in flat.replace(_flat(fn["name"]), "").replace("decrypt", ""):
                    continue                                 # 푸는 쪽은 받은 값을 쓸 뿐이다. 거는 쪽에서 적는다
                bad.append(("iv-fixed", line, said, src, "초기화 값(IV)이 늘 같다 — 같은 글을 암호화하면 늘 같은 결과가 나와 내용을 견줄 수 있다" if role == "iv" else
                            "GCM · ChaCha20 의 nonce 가 늘 같다 — 두 번만 써도 내용과 인증값이 함께 깨진다"))
            elif role == "salt" and fixed:
                bad.append(("kdf-weak", line, said, src, "솔트가 늘 같다 — 모든 사용자의 비밀번호를 한꺼번에 대입할 수 있다"))
            elif role == "seed" and fixed:
                bad.append(("seed-fixed", line, said, src, "암호용 난수에 늘 같은 씨앗을 넣는다 — 다음에 나올 값을 미리 알 수 있다"))
        if not bad:
            return
        rank = ["key-fixed", "key-device", "key-plain", "iv-fixed", "seed-fixed", "kdf-weak", "key-short"]
        bad.sort(key=lambda x: rank.index(x[0]))
        sub, line = bad[0][0], bad[0][1]
        once = (fn["repo"], sub, *sorted({(f, ln) for x in bad if x[0] == sub for _k, _t, f, ln in x[3]})[:3])
        if len(once) > 2 and once in self.told:              # 같은 열쇠를 암호화 · 복호화에서 함께 쓴다: 고칠 곳은 하나다
            self.locks[fid] = self.told[once]
            return
        prio, score = {"key-fixed": ("P2", 9), "key-device": ("P2", 8), "key-plain": ("P2", 8), "iv-fixed": ("P2", 6), "seed-fixed": ("P3", 5), "kdf-weak": ("P3", 5), "key-short": ("P2", 6)}[sub]
        near = words_of(fn["name"]) | words_of(fn.get("cls") or "") | {w for p in fn.get("params") or () for w in words_of(p)}
        if sub == "key-fixed" and near & (_TOP | {"login", "account", "user", "card", "auth"}):
            prio, score = "P1", 11
        title = {"key-fixed": "암호 열쇠가 앱 안에 적혀 있다", "key-device": "다른 앱도 아는 값으로 암호 열쇠를 만든다", "key-plain": "암호 열쇠를 열쇠 보관소 밖에 둔다", "iv-fixed": "암호화할 때 늘 같은 IV(nonce)를 쓴다",
                 "seed-fixed": "난수의 씨앗이 정해져 있다", "kdf-weak": "비밀번호로 열쇠를 만드는 방법이 약하다", "key-short": "암호 열쇠가 짧다"}[sub]
        said_of = {"lit": "코드에 적은 값", "zero": "0 으로 채워진 배열", "res": "리소스 · BuildConfig 의 값", "prefs": "설정 파일에서 꺼낸 값", "device": "기기 · 앱 정보", "user": "사용자가 입력한 값"}
        ev = [("sink", "암호에 넘기는 자리", None, bad[0][1], bad[0][2])]
        for x in bad:
            for kind, txt, f, ln in x[3]:
                if len(ev) < 7 and kind in said_of:
                    ev.append(("source", said_of[kind], f, ln, txt))
            if x[1] != line and len(ev) < 8:
                ev.append(("also", x[4].split(" — ")[0], None, x[1], x[2]))
        self.told[once] = self.locks[fid] = self.tell(sub, fid, line, prio, score, title, list(dict.fromkeys(x[4] for x in bad))[:5], ev,
                  ["이 열쇠로 무엇을 지키는가(로그인 정보 · 거래 요청의 서명 · 저장 파일)?", "Android Keystore · iOS Keychain 에서 만든 열쇠로 바꿀 수 있는가?", "서버가 같은 열쇠를 쓴다면 열쇠를 아는 사람이 요청을 꾸밀 수 있지 않은가?"],
                  "앱을 풀어 얻은 값으로 저장 파일이나 통신 내용을 실제로 풀 수 있는지, 같은 글을 두 번 암호화해 결과가 같은지 본다.")

    def _number(self, b: Body, n) -> int | None:
        got = self.origins.of(b, n)
        said = [s.replace("_", "").strip() for s, _f, _l in got.get("lit", [])] if set(got) == {"lit"} else []
        ns = [int(s) for s in said if s.isdigit()]
        return min(ns) if ns else None

    # ------------------------------------------------------------------ 열쇠 보관소에 만드는 열쇠
    def spec(self, fid: str, fn: dict, flat: str) -> None:
        b = self.reader.of(fn)
        if b is None:
            return
        flag = {}
        for name, _r, args, _n, line in calls_of(b):
            if args:
                flag.setdefault(name, (b.t(args[0][1]).strip(), line))
        at = next((line for name, _r, _a, node, line in calls_of(b) if name == "Builder" and "KeyGenParameterSpec" in b.t(node) or name == "SecAccessControlCreateWithFlags"), fn["line"])
        if fn["lang"] == "swift":
            flags = next(((" ".join(b.t(a) for _k, a in args[2:3])) for name, _r, args, _n, _l in calls_of(b) if name == "SecAccessControlCreateWithFlags"), "")
            low, num = flags.lower(), int(flags) if flags.strip().isdigit() else None
            self.specs.setdefault(fn["repo"], []).append({
                "fid": fid, "line": at, "ios": True, "auth": bool(num) if num is not None else any(k in low for k in ("bio", "touchid", "presence", "passcode", "faceid")),
                "any": num is not None and bool(num & 2) or "biometryany" in low or "touchidany" in low, "loose": num is not None and bool(num & 1) or "userpresence" in low, "flags": flags})
            return
        auth = flag.get("setUserAuthenticationRequired")
        secs = flag.get("setUserAuthenticationValidityDurationSeconds") or flag.get("setUserAuthenticationParameters")
        self.specs.setdefault(fn["repo"], []).append({
            "fid": fid, "line": at, "ios": False, "auth": auth is not None and auth[0] not in ("false",), "any": flag.get("setInvalidatedByBiometricEnrollment", ("",))[0] == "false",
            "any_line": flag.get("setInvalidatedByBiometricEnrollment", ("", at))[1], "secs": int(secs[0]) if secs and secs[0].isdigit() else 0, "own_iv": flag.get("setRandomizedEncryptionRequired", ("",))[0] == "false",
            "name": words_of(fn["name"]) | words_of(fn.get("cls") or "") | words_of(fn["file"].rsplit("/", 1)[-1].rsplit(".", 1)[0])})

    # ------------------------------------------------------------------ 생체 인증
    def biometric(self, fid: str, fn: dict, flat: str) -> None:
        file = "".join(self.L.src.lines(fn["repo"], fn["file"]) or ()).lower()
        ios = fn["lang"] == "swift"
        if not ios and not any(k in file for k in ("biometricprompt", "fingerprintmanager", "createconfirmdevicecredentialintent", "biometricmanager")):
            return
        b = self.reader.of(fn)
        if b is None:
            return
        rec = self.bio.setdefault((fn["repo"], fn["file"]), {"ask": [], "loose": [], "ios": ios, "used": any(k in file for k in ("getcryptoobject", ".cryptoobject", "result.crypto")), "file": file})
        for name, recv, args, node, line in calls_of(b):
            vals = [b.t(a).strip() for _k, a in args]
            code = _short(b.t(node).split("{")[0], 160)
            if ios and name == "evaluatePolicy" and vals:
                rec["ask"].append((fid, line, code, False))
                if vals[0] in ("2", ".deviceOwnerAuthentication", "LAPolicy.deviceOwnerAuthentication"):
                    rec["loose"].append((fid, line, code, "지문 · 얼굴 대신 기기 비밀번호로도 통과된다"))
            elif not ios and name == "authenticate" and recv is not None and args:
                ty = (self._type(b, recv) + b.t(recv)).lower()
                if not any(k in ty for k in ("biometric", "fingerprint", "prompt")) and not any(k in file for k in ("biometricprompt", "fingerprintmanager")):
                    continue
                bound = any("cryptoobject" in (_flat(v) + self._type(b, a).lower()) for v, (_k, a) in zip(vals, args) if v not in ("null", "this")) or any(v not in ("null",) and "crypto" in v.lower() for v in vals)
                rec["ask"].append((fid, line, code, bound))
            elif name == "setAllowedAuthenticators" and vals:
                n = int(vals[0]) if vals[0].isdigit() else None
                if n is not None and n & 32768 or "DEVICE_CREDENTIAL" in vals[0]:
                    rec["loose"].append((fid, line, code, "지문 · 얼굴 대신 기기 비밀번호 · 패턴으로도 통과된다"))
                if n is not None and n & 255 == 255 or "BIOMETRIC_WEAK" in vals[0]:
                    rec["loose"].append((fid, line, code, "정확도가 낮은 생체 인증(WEAK)도 받는다 — 열쇠 보관소의 열쇠와 묶을 수 없다"))
            elif name == "setDeviceCredentialAllowed" and vals[:1] == ["true"]:
                rec["loose"].append((fid, line, code, "지문 · 얼굴 대신 기기 비밀번호 · 패턴으로도 통과된다"))
            elif name == "createConfirmDeviceCredentialIntent":
                rec["ask"].append((fid, line, code, False))
                rec["loose"].append((fid, line, code, "기기 비밀번호 확인 화면의 결과(RESULT_OK)만 본다"))
            elif name == "setConfirmationRequired" and vals[:1] == ["false"]:
                rec["loose"].append((fid, line, code, "얼굴이 보이기만 하면 사용자가 누르지 않아도 통과된다"))

    def close_bio(self) -> None:
        g = self.g
        for (repo, file), rec in self.bio.items():
            if not rec["ask"]:
                continue
            specs = [s for s in self.specs.get(repo, []) if s["ios"] == rec["ios"]]
            locked = [s for s in specs if s["auth"]]
            free = [a for a in rec["ask"] if not a[3]]
            if free and len(free) < len(rec["ask"]) and not rec["ios"]:          # 열쇠를 받으면 묶고 없으면 그냥 묻는 도구: 쓰는 쪽이 정한다
                continue
            flags, ev = [], []
            if free and not (rec["ios"] and locked):
                sub, title = "bio-bool", "생체 인증 결과를 참·거짓으로만 쓴다 (열쇠와 묶이지 않음)"
                fid, line, code, _b = free[0]
                flags.append("인증이 끝나면 앱이 성공 신호만 받는다 — 그 신호를 바꿔치기하면 지문 없이 통과된다")
                if not locked:
                    flags.append("인증해야만 쓸 수 있는 열쇠(" + ("키체인의 SecAccessControl" if rec["ios"] else "Keystore 의 setUserAuthenticationRequired(true)") + ")가 앱 코드에 없다")
            elif not rec["ios"] and not locked and specs:
                sub, title = "bio-key-free", "생체 인증에 묶은 열쇠를 인증 없이도 쓸 수 있다"
                fid, line, code, _b = rec["ask"][0]
                flags.append("열쇠를 만들 때 setUserAuthenticationRequired(true) 를 켜지 않았다 — 앱 안에서 열쇠를 바로 부르면 인증을 건너뛴다")
                ev += [("key", "인증 조건 없이 만든 열쇠", g.funcs[s["fid"]]["file"], s["line"], self._line(s["fid"], s["line"])) for s in specs[:2]]
            elif not rec["ios"] and not rec["used"] and not free:
                sub, title = "bio-bool", "생체 인증에 열쇠를 묶어 놓고 그 열쇠를 쓰지 않는다"
                fid, line, code, _b = rec["ask"][0]
                flags.append("성공 콜백에서 getCryptoObject() 를 읽는 곳이 없다 — 성공 신호만 바꿔치기해도 통과된다")
            elif rec["loose"] or any(s["any"] for s in locked):
                sub, title = "bio-weak", "생체 인증을 다른 방법으로 대신할 수 있다"
                fid, line, code, _w = rec["loose"][0] if rec["loose"] else (locked[0]["fid"], locked[0]["line"], self._line(locked[0]["fid"], locked[0]["line"]), "")
            else:
                continue
            flags += list(dict.fromkeys(w for _f, _l, _c, w in rec["loose"]))
            for s in locked:
                if s["any"]:
                    flags.append("새로 등록한 지문 · 얼굴로도 예전 열쇠가 열린다 (" + ("biometryAny" if s["ios"] else "setInvalidatedByBiometricEnrollment(false)") + ")")
                    ev.append(("key", "등록이 바뀌어도 살아 있는 열쇠", g.funcs[s["fid"]]["file"], s.get("any_line", s["line"]), self._line(s["fid"], s.get("any_line", s["line"]))))
                    break
            long = next((s for s in locked if s.get("secs", 0) >= 60), None)
            if long:
                flags.append(f"한 번 잠금을 풀면 {long['secs']:,}초 동안 다시 묻지 않고 열쇠를 쓸 수 있다")
            ev = [("sink", "인증을 묻는 자리", None, line, code)] + [("loose", w, None, ln, c) for _f, ln, c, w in rec["loose"][:2]] + ev
            money = any(w in rec["file"] for w in ("transfer", "withdraw", "payment", "출금", "송금", "결제", "sign"))
            prio, score = ("P3", 5) if sub == "bio-weak" else ("P2", 9 if money else 8)
            self.tell(sub, fid, line, prio, score, title, list(dict.fromkeys(flags))[:6], ev,
                      ["인증이 끝난 뒤 무엇이 열리는가(화면만 넘어가는가, 저장해 둔 토큰을 푸는가)?", "서버가 인증 결과를 따로 확인하는가(열쇠로 서명한 값 · FIDO)?", "지문이 새로 등록되면 다시 등록하게 하는가?"],
                      "성공 콜백을 바로 부르게 했을 때 잠금이 풀리는지, 기기에 새 지문을 등록한 뒤에도 그대로 통과되는지 본다.")
        # 열쇠 보관소를 쓰면서 인증 화면은 다른 파일에 있는 앱: 등록이 바뀌어도 살아 있는 열쇠만 따로 적는다
        for repo, specs in self.specs.items():
            if any(k[0] == repo and v["ask"] for k, v in self.bio.items()):
                continue
            for s in specs:
                if s["any"] and s["auth"]:
                    self.tell("bio-weak", s["fid"], s.get("any_line", s["line"]), "P3", 5, "새로 등록한 지문 · 얼굴로도 예전 열쇠가 열린다", ["등록된 생체 정보가 바뀌어도 열쇠를 버리지 않는다"],
                              [("sink", "열쇠를 만드는 자리", None, s.get("any_line", s["line"]), self._line(s["fid"], s.get("any_line", s["line"])))], ["지문이 새로 등록되면 다시 등록하게 하는가?"], "기기에 새 지문을 등록한 뒤 그대로 통과되는지 본다.")
                    break

    def _line(self, fid: str, no: int) -> str:
        fn = self.g.funcs[fid]
        ls = self.L.src.lines(fn["repo"], fn["file"]) or []
        return ls[no - 1].strip()[:200] if 0 < no <= len(ls) else ""

    # ------------------------------------------------------------------ 앱이 혼자 확인하는 비밀값
    def local(self, fid: str, fn: dict) -> None:
        b = self.reader.of(fn)
        if b is None:
            return
        for kids, _node, line in pairs_of(b):
            if any(self._idle(b, k) for k in kids):
                continue
            a, z = self.origins.of(b, kids[0]), self.origins.of(b, kids[1])
            for x, y in ((a, z), (z, a)):
                if Origins.fixed(x) and set(y) == {"user"} and self._secretlike(x, [b.t(k) for k in kids] + [y["user"][0][0]]):
                    said = next(iter(x.values()))[0]
                    self.tell("secret-local", fid, line, "P2", 7, "사용자가 넣은 값을 앱에 적힌 비밀값과 비교한다", ["앱을 풀어 보면 맞는 값이 그대로 보이고, 비교 결과를 바꾸면 값을 몰라도 지나간다"],
                              [("sink", "비교하는 자리", None, line, self._line(fid, line)), ("source", "앱에 적힌 값", said[1], said[2], said[0])],
                              ["이 확인을 지나면 무엇이 열리는가?", "서버가 같은 확인을 다시 하는가?"], "앱에서 얻은 값을 넣어 통과되는지, 서버가 그 뒤의 요청을 따로 확인하는지 본다.")
                    return
                if set(x) != {"prefs"} or "prefs" in y or not y or Origins.fixed(y):
                    continue
                said, names = x["prefs"][0], [b.t(k) for k in kids]
                if not (self._lockname(said[0]) or all(map(self._lockname, names)) or "user" in y and any(map(self._lockname, names))):
                    continue
                self.tell("pin-local", fid, line, "P2", 8, "앱 잠금 비밀번호를 앱이 저장해 두고 스스로 비교한다",
                          ["저장해 둔 비밀번호와 넣은 값을 앱 안에서 견준다 — 파일을 읽으면 비밀번호가 나오고, 비교 결과를 바꾸면 그냥 열린다", "틀린 횟수를 세어도 앱 안에 두면 파일을 되돌려 다시 시도할 수 있다"],
                          [("sink", "비교하는 자리", None, line, self._line(fid, line)), ("source", "저장해 둔 비밀번호를 꺼내는 자리", said[1], said[2], said[0])],
                          ["잠금이 풀린 뒤 열리는 것이 서버 확인을 다시 거치는가?", "저장할 때 해시나 열쇠 보관소의 열쇠로 바꿔 두는가?"], "저장 파일에서 비밀번호를 읽을 수 있는지, 비교 함수의 결과를 바꿨을 때 잠금이 풀리는지 본다.")
                return

    @staticmethod
    def _idle(b: Body, k) -> bool:
        """null · true · 0 · "Y" 와 견주는 자리: 맞혀야 하는 값일 수 없으니 반대쪽이 어디서 왔는지 따라가지 않는다"""
        return k.type in _NONE or k.type in _LITS and len(s := b.t(k).strip().strip("\"'")) < 4 and "$" not in s and "\\(" not in s

    @staticmethod
    def _secretlike(x: dict, names: list) -> bool:
        """화면 상태를 견주는 것(.equals("0") · .equals("직접입력"))이 아니라 맞혀야 하는 값인가"""
        said = [t[0].strip().strip("\"'") for v in x.values() for t in v]
        said = [s for s in said if s]
        if not said or any(" " in s.strip() or not s.isascii() or s.startswith(("http", "content:", "file:")) for s in said if "(" not in s):
            return False
        ws = set().union(*(words_of(n.replace("(", " ").replace(")", " ").replace(".", " ")) for n in names))
        v = max(said, key=len)
        mixed = len(v) >= 6 and any(ch.isdigit() for ch in v) and any(ch.isalpha() for ch in v) and "(" not in v
        says = (v + " " + " ".join(names)).lower()
        return len(v) >= 4 and (bool(ws & (_SECRET | {"key", "code", "promo", "coupon", "license", "serial", "flag"})) or any(k in says for k in ("secret", "passw", "coupon", "promo", "pincode", "license"))) or mixed

    # ------------------------------------------------------------------ 로그 · 문자
    def logs(self, fid: str, fn: dict) -> None:
        b = self.reader.of(fn)
        if b is None:
            return
        for name, recv, args, node, line in calls_of(b):
            r = _name(b.t(recv)).rsplit(".", 1)[-1].lower() if recv is not None else ""
            own = self._callee(fid, name, line)
            if not args or not self._logger(b, name, recv, r) and not self._loggish(own) or own and not self.prints(own) or self._debug_only(b, node):          # 앱이 만든 로그 함수는 이 배포판에서 정말 남기는 것만
                continue
            hit = next((h for _k, a in args if (h := self._shown(b, a))), "") or self._labeled(b, fn, args)
            if hit and r == "timber":
                self.timbers.append((fid, line, hit, own))
            elif hit:
                return self._logged(fid, line, hit, own)

    def _logged(self, fid: str, line: int, hit: tuple, own: str | None) -> None:
        top = hit[1] in _TOP
        self.tell("leak-log", fid, line, "P2" if top else "P3", 6 if top else 4, "비밀값을 로그에 남긴다", [f"로그에 넣는 값: {hit[0]}", *([f"앱이 만든 로그 함수 {self.L.label(own)} 을(를) 거친다"] if own else []), "기기 로그를 읽는 프로그램, 개발자 도구, 오류 보고에 그대로 남는다"],
                  [("sink", "로그에 쓰는 자리", None, line, self._line(fid, line))], ["배포판에서도 이 줄이 도는가(로그를 끄는 설정 · R8 의 로그 제거)?"], "기기를 연결해 로그를 보면서 이 기능을 쓴다.")

    def close_logs(self) -> None:
        for fid, line, hit, own in self.timbers:                 # Timber 는 심어 둔 나무(Timber.plant)가 있어야 남긴다
            if self.g.funcs[fid]["repo"] in self.trees:
                self._logged(fid, line, hit, own)

    @staticmethod
    def _logger(b: Body, name: str, recv, r: str) -> bool:
        """로그나 오류 수집 도구에 적는 부르기의 꼴: Log.d · logger.info · println · NSLog · Crashlytics.setCustomKey"""
        return (name in ("log", "setCustomKey", "setCustomValue", "setUserId", "captureMessage", "leaveBreadcrumb", "addBreadcrumb") and recv is not None and any(k in b.t(recv).lower() for k in _CRASH) or name in ("d", "i", "v", "w", "e", "wtf", "debug", "info", "log", "warning", "error", "println", "print") and (r.startswith("log") and not r.startswith("login") or r.endswith(("log", "logger", "logutil", "logutils")) and not r.endswith(("dialog", "catalog", "blog"))
                                                                                                                                 or r in ("timber", "out", "err", "napier")) or recv is None and name in ("NSLog", "print", "debugPrint", "os_log", "dump", "println"))

    def _callee(self, fid: str, name: str, line: int) -> str | None:
        """이 줄에서 부르는 앱의 함수 (밖의 것이면 None)"""
        return next((e["dst"] for e in self.g.fwd.get(fid, ()) if e["type"] == "call" and e["line"] == line and e.get("confidence") != "low" and (f := self.g.funcs.get(e["dst"])) is not None and f["name"] == name and f.get("has_body", True)), None)

    def _loggish(self, fid: str | None) -> bool:
        """이름으로 보아 로그를 맡은 앱의 클래스인가: LogUtil · MLog · DebugLogger"""
        t = str((self.g.funcs.get(fid or "") or {}).get("cls") or "").rsplit(".", 1)[-1].lower()
        return "log" in t and not any(k in t for k in ("login", "logout", "dialog", "catalog", "blog", "logic", "logo", "analog", "changelog"))

    def prints(self, fid: str, deep: int = 0) -> bool:
        """앱이 만든 로그 함수가 이 배포판에서 정말 남기는가. 몸이 비었거나(R8 이 지움) 켜는 함수가 늘 거짓이면 아니다"""
        if fid not in self.writes:
            self.writes[fid] = True                              # 서로 부르는 것 · 읽지 못한 것은 남긴다고 본다
            b = self.reader.of(self.g.funcs[fid])
            if b is not None:
                uses = calls_of(b)
                off = "buildconfig.debug" in _flat(b.t(b.node)) or any(not a and self._never(self._callee(fid, nm, ln)) for nm, _r, a, _n, ln in uses)
                down = [c for nm, _r, a, _n, ln in uses if a and (c := self._callee(fid, nm, ln))]
                straight = any(self._logger(b, nm, rc, _name(b.t(rc)).rsplit(".", 1)[-1].lower() if rc is not None else "") and self._callee(fid, nm, ln) is None for nm, rc, _a, _n, ln in uses)
                self.writes[fid] = not off and (straight or any(self.prints(c, deep + 1) for c in down[:6]) if deep < 4 and uses else bool(uses))
        return self.writes[fid]

    def _never(self, fid: str | None) -> bool:
        """늘 거짓을 돌려주는 함수인가"""
        b = self.reader.of(self.g.funcs[fid]) if fid else None
        return b is not None and not calls_of(b) and _flat(b.t(b.node)).endswith(("{returnfalse;}", "{returnfalse}", "()=false", ":boolean=false"))

    @staticmethod
    def _debug_only(b: Body, node) -> bool:
        """개발 빌드에서만 도는 줄인가: if (BuildConfig.DEBUG) { … } · #if DEBUG … #endif"""
        n = node
        while n is not None and n.id != b.node.id:
            up = n.parent
            if up is not None and up.type in ("if_statement", "if_expression") and up.named_children and n.id != up.named_children[0].id and "buildconfig.debug" in (c := _flat(b.t(up.named_children[0])).replace("(", "")) and "!buildconfig" not in c:
                return True
            n = up
        if b.fn["lang"] == "swift":
            before = b.src[b.node.start_byte:node.start_byte].decode("utf-8", "replace")
            at = before.rfind("#if DEBUG")
            return at >= 0 and "#endif" not in before[at:] and "#else" not in before[at:]
        return False

    def _labeled(self, b: Body, fn: dict, args: list) -> tuple:
        """변수 이름이 지워진 앱은 글에 적힌 이름표로 본다: Log.d("accesstoken", str) · "password=" + str2 · "pw: \\(text2)" · NSLog("pin %@", v)"""
        text = lambda x: "string" in x.type and "expression" not in x.type
        value = lambda x: not text(x) and not x.type.endswith("literal") and not any(k in _flat(b.t(x)) for k in _UNTOLD) and self.origins.type(b, x).lower() not in ("boolean", "bool", "int", "long", "float", "double")

        def flat(n) -> list:
            return [y for c in n.named_children for y in flat(c)] if n.type in ("binary_expression", "additive_expression", "parenthesized_expression") else [n]

        def label(s: str) -> str:
            ws = "".join(c if c.isalnum() or c == "_" else " " for c in s.rstrip(" \"':=>([{-")).split()
            return next((h for w in ("".join(ws[-2:]), *ws[-1:]) if (h := secret_of(w))), "")

        def said(h: str) -> tuple:
            return (h, h if h != "token" else "") if h and not (h == "token" and any(k in _flat(str(fn.get("cls") or "") + fn["name"] + b.t(b.node)) for k in _PUSHES)) else ()

        tag = b.t(args[0][1]).strip()
        if len(args) == 2 and text(args[0][1]) and " " not in tag and "%" not in tag and value(args[1][1]) and args[1][1].type not in ("binary_expression", "additive_expression") and (got := said(secret_of(tag))):
            return got
        for i, (_k, a) in enumerate(args):
            u = b._use.get(a.id)
            if u is not None and u[0] == "format" and len(u[2]) > 1 and (got := self._labeled(b, fn, u[2])):
                return got
            row = flat(a)
            for x, y in zip(row, row[1:]):                      # "password=" + str2
                if text(x) and value(y) and (got := said(label(b.t(x)))):
                    return got
            t = b.t(a)
            if text(a) and "\\(" in t and fn["lang"] == "swift":                                 # "password: \\(text2)"
                for seg, rest in zip(t.split("\\("), t.split("\\(")[1:]):
                    if not any(k in _flat(rest.split(")")[0] + ")") for k in _UNTOLD) and "?" not in rest.split(")")[0] and (got := said(label(seg))):
                        return got
            if text(a) and "%" in t:                                                          # NSLog("pin %@", v) · String.format("pw=%s", str)
                segs = t.replace("%s", "%@").split("%@")
                for seg, (_l, v) in zip(segs[:-1], args[i + 1:]):
                    if value(v) and (got := said(label(seg))):
                        return got
        return ()

    def links(self, fid: str, fn: dict) -> None:
        """주소의 매개변수로 나가는 비밀값: "…?token=" + t · appendQueryParameter("token", t). 물음표가 없는 글(POST 본문)은 주소가 아니다"""
        b = self.reader.of(fn)
        if b is None:
            return
        for name, _r, args, node, line in calls_of(b):
            if name in ("appendQueryParameter", "addQueryParameter", "addEncodedQueryParameter", "setQueryParameter", "URLQueryItem") and len(args) == 2:
                key, val = b.t(args[0][1]).strip(), b.t(args[1][1]).strip()
                if key[:1] == '"' and val[:1] != '"' and val not in ("null", "nil") and (h := self._query(key)):
                    return self._linked(fid, line, key.strip('"'), h, node, b)
        for n in inside(b):
            if n.type in ("string_literal", "line_string_literal", "string") and (t := b.t(n)).count("=") and (up := self._joined(b, n)) and "?" in up and not self._for_log(fid, b, n):
                for part in t.replace("?", "&").split("&")[1 if "?" in t or "&" in t else 0:]:
                    key, _, rest = part.partition("=")
                    if (rest in ('"', '"""') and up != t or rest[:1] == "$" or rest[:2] == "\\(") and (h := self._query(key)):
                        return self._linked(fid, b.line(n), key, h, n, b)

    def _for_log(self, fid: str, b: Body, n) -> bool:
        """로그에 적으려고 만든 글인가 (주소로 요청하지 않는다)"""
        return any(x.start_byte <= n.start_byte and n.end_byte <= x.end_byte and (self._logger(b, nm, rc, _name(b.t(rc)).rsplit(".", 1)[-1].lower() if rc is not None else "") or self._loggish(self._callee(fid, nm, ln))) for nm, rc, a, x, ln in calls_of(b) if a)

    def _linked(self, fid: str, line: int, key: str, kind: str, node, b: Body) -> None:
        self.tell("leak-url", fid, line, "P3", 4, f"비밀값을 주소에 싣는다 ({key})", ["주소는 서버와 중계 장비의 기록, 웹뷰의 방문 기록, 다음 페이지로 넘어갈 때의 Referer 에 남는다"], [("sink", "주소를 만드는 자리", None, line, _short(b.t(node), 160))],
                  ["이 주소가 실제로 요청되는가, 웹뷰로 여는가?", "값이 한 번만 쓰이거나 금방 끝나는가?"], "이 기능을 쓰면서 나가는 요청의 주소를 본다.")

    @staticmethod
    def _query(key: str) -> str:
        """주소의 매개변수 이름이 가리키는 비밀값. 쪽 번호표(page_token) · 푸시 번호 · 위조 방지 값은 아니다"""
        return "" if words_of(key) & {"page", "next", "prev", "cursor", "csrf", "xsrf", "captcha", "invite", "share", "sdk", "app", "map", "continuation"} else secret_of(key)

    @staticmethod
    def _joined(b: Body, n) -> str:
        """이 글을 이어 붙이는 식 전체: HOME + "/a?id=" + id + "&token=" + t"""
        top = n
        while top.parent is not None and top.parent.type in ("binary_expression", "additive_expression", "parenthesized_expression", "call_expression", "method_invocation", "navigation_expression", "argument_list", "value_arguments", "value_argument", "call_suffix") and (
                "append" in b.t(top.parent)[-400:] or top.parent.type in ("binary_expression", "additive_expression", "parenthesized_expression")):
            top = top.parent
        return b.t(top)

    # ------------------------------------------------------------------ 건네받은 파일의 이름
    def close_share(self) -> None:
        """다른 앱의 파일을 받을 때 그 앱이 알려 준 이름(_display_name)을 그대로 붙여 파일을 만든다. 이름에 ../ 를 넣으면 앱의 설정 · 라이브러리를 덮어쓴다"""
        for src in self.named:
            who = self.g.funcs[src]
            for at in dict.fromkeys([src, *(e["src"] for e in self.g.rev.get(src, ()) if e["type"] == "call" and e.get("confidence") != "low")]):
                fn = self.g.funcs.get(at)
                b = self.reader.of(fn) if fn and self.app.has(fn) else None
                hit = self._made_of(b, "" if at == src else who["name"]) if b is not None else None
                if hit:
                    self.tell("share-name", at, hit[0], "P2", 7, "다른 앱이 정한 파일 이름을 그대로 써서 파일을 만든다", ["이름에 ../ 를 넣으면 정해 둔 폴더를 벗어나 앱의 설정 파일이나 라이브러리를 덮어쓴다", "파일을 고르거나 공유받을 때 상대 앱이 이름을 정한다"],
                              [("sink", "파일을 만드는 자리", None, hit[0], hit[1]), ("source", "이름을 읽는 자리", who["file"], n := self._find(src, "display_name"), self._line(src, n))],
                              ["만든 파일을 나중에 읽거나 실행하는가(설정 · 라이브러리 · 캐시)?", "다른 앱이 이 화면에 파일을 건넬 수 있는가(공유 받기 · 파일 고르기)?"], "이름을 ../ 로 시작하게 알려 주는 프로바이더로 파일을 공유해 앱 폴더의 파일이 바뀌는지 본다.")

    def _made_of(self, b: Body, call: str) -> tuple | None:
        """받은 이름을 그대로 쓴 new File(…) 의 (줄, 글). 폴더를 떼어 내거나 경로를 확인하면 없다"""
        flat = _flat(b.t(b.node))
        if any(k in flat for k in ("getcanonicalpath", "getcanonicalfile", 'contains("..', "normalize()", ".canonicalpath")) or not any(k in flat for k in ("outputstream", "copy", "write", "transferto(", "sink(")):
            return None
        cols, names = set(), set()
        for _ in range(3):                                   # 이름을 담은 변수 → 그것으로 만든 글
            for p in b.puts:
                v, ws = _flat(p.value), set(_words(p.value))
                to = _name(p.to.split(":")[0]).split(" ")[-1]
                if "getcolumnindex" in v and "getstring(" not in v:
                    cols |= {to} if "display_name" in v else set()
                elif call and call + "(" in p.value or not call and "getstring(" in v and ("display_name" in v or ws & cols or v.rsplit("getstring(", 1)[1][:1].isdigit()) or ws & names:
                    if not self._cleaned(v):
                        names.add(to)
        for name, _r, args, node, line in calls_of(b):
            if name == "File" and args and any((set(_words(t := b.t(a))) & names or call and call + "(" in t) and not self._cleaned(_flat(t)) for _k, a in args[-1:]) and not _flat(b.t(node.parent))[len(_flat(b.t(node))):].startswith((".getname()", ".name")):
                return line, _short(b.t(node), 160)
        return None

    @staticmethod
    def _cleaned(v: str) -> bool:
        return any(k in v for k in (".getname()", "lastindexof(", "substringafterlast(", "replace(", "replaceall(", "sanitiz", "uuid", "hash", "digest", "createtempfile(", "filenameutils", "validfilename", ".length()", "isempty("))

    def _shown(self, b: Body, n) -> tuple:
        """글로 나가는 식에 든 비밀값의 이름: "id=" + user.getPassword() → (getPassword, password). 길이 · 있는지만 적는 것은 아니다"""
        stack = [n]
        while stack:
            x = stack.pop()
            t = b.t(x)
            if "string" in x.type or '"' in t:               # 글과 이어 붙인 식: 넣은 값만 본다
                if b.fam == "kotlin" and "string" in x.type and (h := next((d for d in dollars(t) if secret_of(d)), "")):
                    return h, secret_of(h)
                stack += [c for c in x.named_children if c.type not in ("string_fragment", "line_str_text", "string_content", "escape_sequence")]
                continue
            low = _flat(t)
            if x.type.endswith("literal") or any(k in low for k in _UNTOLD):
                continue
            tail = t.rsplit(".", 1)[-1]
            if len(tail) < 60 and (h := secret_of(tail.split("(")[0].removeprefix("get").removesuffix("Str"))) and h != "pin":
                return tail, h
            stack += x.named_children
        return ()

    def sms(self, fid: str, fn: dict) -> None:
        b = self.reader.of(fn)
        if b is None:
            return
        for name, _r, args, node, line in calls_of(b):
            if name in ("sendTextMessage", "sendMultipartTextMessage") and args:
                to = self.origins.of(b, args[0][1])
                body = self.origins.of(b, args[2][1]) if len(args) > 2 else {}
                if "outer" in to or "outer" in body:
                    self.tell("sms-out", fid, line, "P1", 10, "다른 앱이 정한 번호나 내용으로 문자를 보낸다", ["받은 인텐트의 값을 그대로 써서 사용자 요금으로 문자가 나간다" + ("" if "outer" in to else " (내용만 정할 수 있다)")],
                              [("sink", "문자를 보내는 자리", None, line, self._line(fid, line))] + [("source", "받은 값", f, ln, s) for s, f, ln in (to.get("outer") or body.get("outer"))[:2]],
                              ["이 컴포넌트를 다른 앱이 부를 수 있는가(exported · 권한)?", "문자에 비밀번호 같은 값이 들어가는가?"], "다른 앱에서 인텐트를 보내 문자가 나가는지 본다.")
                    return

    @staticmethod
    def _lockname(s: str) -> bool:
        ws = words_of(s.replace("\"", " ").replace("(", " ").replace(".", " ").replace(",", " "))
        return bool(ws & {"pin", "pincode", "passcode", "password", "passwd", "pwd", "pattern", "lockpw", "applock", "lockpassword"}) and not ws & {"count", "cnt", "length", "error", "retry", "url"}

    # ------------------------------------------------------------------ 저장
    def keep(self, fid: str, fn: dict, flat: str) -> None:
        b = self.reader.of(fn)
        if b is None:
            return
        for name, recv, args, node, line in calls_of(b):
            if name not in _PUTS or len(args) < 2 or recv is None and (recv := self._lent(b, node)) is None:
                continue
            r = (b.t(recv) + " " + self._type(b, recv) + " " + self._born(fn, b.t(recv))).lower()
            if not (name in ("putString", "putStringSet") and not any(k in r for k in ("bundle", "intent", "arguments", "parcel", "json", "contentvalues")) or any(k in r for k in ("userdefaults", "mmkv", "sharedpreferences")) or "nsmutabledictionary" in r and "write(tofile" in flat):
                continue
            tags = {k: a for k, a in args if k}
            if fn["lang"] == "swift":
                key, val = tags.get("forKey") or args[-1][1], args[0][1]
            else:
                key, val = args[0][1], args[1][1]
            ks = self.origins.of(b, key).get("lit") or []
            ktext = b.t(key)
            self._keep(b, fn, ks[0][0].strip("\"'") if len(ks) == 1 else ktext if "(" not in ktext else b.t(val), val, node, line, r, "SharedPreferences 에" if fn["lang"] != "swift" else "UserDefaults 에" if "nsmutabledictionary" not in r else "plist 파일에")

    @staticmethod
    def _lent(b: Body, node):
        """prefs.edit { putString(…) } · ContentValues().apply { put(…) }: 받는 쪽을 적지 않은 부르기가 쓰는 것"""
        at = [(n.start_byte, r if r is not None else a[0][1]) for name, r, a, n, _l in calls_of(b) if name in ("edit", "apply", "run", "with", "also") and (r is not None or a) and n.start_byte <= node.start_byte and node.end_byte < n.end_byte] if b.fam == "kotlin" else []
        return max(at, key=lambda x: x[0])[1] if at else None

    def _keep(self, b: Body, fn: dict, kname: str, val, node, line: int, r: str, where: str) -> None:
        """이름이 kname 인 값을 저장하는 자리 하나: 비밀값이고 감추지 않았으면 적어 둔다"""
        vtext = b.t(val)
        if vtext.strip() in ("null", "nil", '""', "true", "false") or vtext.strip().isdigit():
            return
        hit = secret_of(kname) or (secret_of(vtext) if not words_of(kname) & _ABOUT and vtext.isidentifier() else "")
        if not hit or any(k in _flat(vtext + " " + " ".join(p.value for p in b.puts if p.to.strip() == _name(vtext)) + " " + fn["name"] + " " + r) for k in _HIDES):
            return
        by = self._locker(b, fn, val)
        if by:
            self.guarded.setdefault(by, []).append((kname[:40], hit, fn["file"], line, _short(b.t(node), 160)))
        else:
            self.kept.setdefault((fn["repo"], fn["file"]), []).append((fn["id"], line, kname[:40], hit, _short(b.t(node), 160), where))

    # ------------------------------------------------------------------ 데이터베이스
    def rows(self, fid: str, fn: dict, flat: str) -> None:
        """데이터베이스에 넣는 비밀값. 값이 보이지 않으면(표를 만드는 글뿐이면) 칸 이름만 적어 둔다"""
        b = self.reader.of(fn)
        if b is None:
            return
        where, uses = "데이터베이스에", calls_of(b)
        for name, recv, args, node, line in uses:
            tags = {k: a for k, a in args if k}
            if name in _SQLS and args:
                got = self.origins.of(b, args[0][1] if recv is not None or len(args) == 1 else args[1][1]).get("lit", ())
                self.kept.setdefault((fn["repo"], fn["file"]), []).extend((fid, line, c, secret_of(c), _short(b.t(node), 160), "") for c in columns(self._whole(b, args) or " ".join(s for s, _f, _l in got)))
            elif name == "putProperties" and args:                                            # document.putProperties(["password": text])
                for d in [x for _k, x in args[:1] if x.type == "dictionary_literal"]:
                    for k, v in zip(d.named_children[::2], d.named_children[1::2]):
                        self._keep(b, fn, b.t(k).strip("\"' "), v, node, line, "", where)
            elif len(args) >= 2 and name in ("put", "setObject", "setValue", "setString"):
                to = recv if recv is not None else self._lent(b, node)
                nm, r = (_name(b.t(to)), _flat(b.t(to) + " " + self._type(b, to))) if to is not None else ("", "")
                if recv is None:                                                              # val v = ContentValues().apply { put("password", pw) }
                    nm = next((_name(p.to.split(":")[0]) for p in b.puts if p.val is not None and p.val.start_byte < node.start_byte < p.val.end_byte), nm)
                if fn["lang"] == "swift":
                    ok = "inCollection" in tags or any(k in r for k in ("mutabledocument", "insertnewobject", "nsentitydescription", "nsmanagedobject"))
                    key, val = tags.get("forKey") or args[-1][1], args[0][1]
                else:
                    ok = "contentvalues" in r and ("return " + nm in b.t(b.node) or any(n in _INSERTS and any(_name(b.t(a)) == nm for _k, a in xs) and "resolver" not in _flat(b.t(to)) for n, to, xs, _n, _l in uses))
                    key, val = args[0][1], args[1][1]
                if ok:
                    ks = self.origins.of(b, key).get("lit") or []
                    self._keep(b, fn, ks[0][0].strip("\"'") if len(ks) == 1 else b.t(key), val, node, line, r, where)
        if fn["lang"] == "swift":
            for _nm, _r, args, node, line in (u for u in uses if u[0] == "add" and u[2]) if "realm" in flat else ():          # realm.add(user): User 의 칸
                born = next((q.value for q in b.puts if q.to.split(":")[0].strip() == b.t(args[0][1])), "").split("(")[0].strip()
                cols = [f for c in self.g.classes.get((fn["repo"], born), ()) for f in c.get("fields") or () if secret_of(f) and not words_of(f) & _WRAPPED]
                self.kept.setdefault((fn["repo"], fn["file"]), []).extend((fid, line, f, secret_of(f), _short(b.t(node), 160), where) for f in cols)
            for p in b.puts:                                                                  # let user = User(context: ctx); user.password = pw · realm.add(user)
                obj, _, prop = p.to.replace("?", "").replace("!", "").strip().rpartition(".")
                if obj and "." not in obj and obj != "self" and p.val is not None and secret_of(prop):
                    born = _flat(" ".join(q.value for q in b.puts if q.to.split(":")[0].strip() == obj))
                    if any(k in born for k in ("insertnewobject", "nsentitydescription", "nsmanagedobject")) or "(context:" in born and "save(" in flat or born and f".add({obj.lower()}" in flat and "realm" in flat:
                        self._keep(b, fn, prop, p.val, p.node, p.line, born, where)

    @staticmethod
    def _whole(b: Body, args: list) -> str:
        """줄여 적지 않은 글 그대로 (표를 만드는 글은 길다)"""
        return next((t for _k, a in args[:2] if "create table" in (t := b.t(a)).lower()), "")

    def models(self) -> None:
        """표가 되는 클래스의 칸: Room 의 @Entity, Realm 의 RealmObject · Object"""
        for (repo, name), cs in self.g.classes.items():
            for c in cs:
                annos = {str(a.get("name")).rsplit(".", 1)[-1] for a in c.get("annotations") or ()}
                kept = {str(a.get("name")).rsplit(".", 1)[-1] for v in (c.get("field_annos") or {}).values() for a in v}
                if not ("Entity" in annos and kept & {"PrimaryKey", "ColumnInfo", "Embedded"} or _MODELS & set(c.get("bases") or ()) or "Object" in (c.get("bases") or ()) and "Persisted" in kept):
                    continue
                fn = self.g.funcs.get(self.g.file_scope.get((repo, c["file"])) or "")
                cols = [f for f in c.get("fields") or () if secret_of(f) and not words_of(f) & _WRAPPED]
                if fn is not None and self.app.has(fn) and cols:
                    self.kept.setdefault((repo, c["file"]), []).extend((fn["id"], c["line"], f, secret_of(f), f"class {name} {{ … {f} … }}", "") for f in cols)

    def _locker(self, b: Body, fn: dict, n) -> str:
        """저장하는 값을 암호화하는 앱 함수: putString("token", Box.a(token, key)) 의 Box.a (없으면 빈 글)"""
        spans = [(n.start_byte, n.end_byte)] + [(p.val.start_byte, p.val.end_byte) for p in b.puts if p.val is not None and p.to.split(":")[0].strip() == b.t(n).strip()]
        for name, _r, _a, node, line in calls_of(b):
            if any(x <= node.start_byte and node.end_byte <= y for x, y in spans):
                for e in self.g.fwd.get(fn["id"], []):
                    f = self.g.funcs.get(e["dst"])
                    if e["type"] == "call" and e["line"] == line and f is not None and f["name"] == name and any(k in _flat(self.text(x)) for x in [f["id"], *self.near(f["id"], 1)] for k in ("dofinal(", ".seal(", "cccrypt(", "secretbox")):
                        return f["id"]
        return ""

    def close_lock(self) -> None:
        """암호화해 저장하는 값과 그 암호화의 결함을 잇는다: 약한 열쇠로 무엇을 지키는가"""
        from .logic import _ev
        for by, kept in self.guarded.items():
            f = self.g.funcs[by]
            same = [x["id"] for x in self.g.funcs_in_file(f["repo"], f["file"]) if x.get("cls") == f.get("cls")]
            row = next((r for x in [by, *self.near(by, 1), *same] if (r := self.locks.get(x)) is not None), None)
            if row is None:
                continue
            names = list(dict.fromkeys(k for k, *_ in kept))
            row["flags"].append("이 방법으로 지켜 저장하는 값: " + ", ".join(names[:8]))
            row["evidence"] = row["evidence"][:5] + [_ev("kept", f"{k} 을(를) 저장하는 자리", f["repo"], file, line, code) for k, _h, file, line, code in kept[:3]]
            if row["facts"]["rule"].startswith("key-") and any(h in _TOP for _k, h, *_ in kept):
                row["priority"], row["score"] = "P1", max(row["score"], 11)

    def _born(self, fn: dict, recv: str) -> str:
        """필드의 처음 값: prefs = EncryptedSharedPreferences.create(…)"""
        nm = _name(recv.split(".edit")[0].split(".")[0] if not recv.startswith(("this.", "self.")) else recv[5:].split(".")[0])
        cls, said = fn.get("cls") or "", ""
        if (at := self.origins.fields(fn["repo"], fn["file"], fn["lang"]).get((cls, nm))) is not None:
            said = at[1][at[0].start_byte:at[0].end_byte].decode("utf-8", "replace")
        for c in self.g.classes.get((fn["repo"], cls), []):
            for m in c.get("methods", [])[:80] if c["file"] == fn["file"] else ():
                ways = (self.g.funcs.get(m) or {}).get("assigns") or {}
                puts = ways.get("this." + nm) or ways.get(nm) or []
                said += " " + " ".join(str(x.get("text") or "") for x in (puts if isinstance(puts, list) else [puts])[:4])
        return said[:400]

    def close_keep(self) -> None:
        self.models()
        seen = {(k[0], r[3]) for k, every in self.kept.items() for r in every if r[5].startswith("데이터")}          # 넣는 자리를 본 값은 표에서 또 말하지 않는다
        for repo, rows in [(k[0], part) for k, every in self.kept.items() for part in ([r for r in every if r[5] and not r[5].startswith("데이터")], [r for r in every if not r[5] or r[5].startswith("데이터")]) if part]:
            rows.sort(key=lambda r: (not r[5], r[3] not in _TOP, r[1]))
            fid, line, _k, hit, code, where = rows[0]
            names = list(dict.fromkeys(r[2] for r in rows))
            top = any(r[3] in _TOP for r in rows)
            ios = self.g.funcs[fid]["lang"] == "swift"
            if not where or where.startswith("데이터"):
                if repo not in self.locked and (where or any((repo, r[3]) not in seen for r in rows)):
                    self.tell("store-plain", fid, line, "P2" if top and where else "P3", 7 if top and where else 5, "비밀값을 암호화하지 않고 데이터베이스에 저장한다" if where else "데이터베이스에 비밀값을 넣는 칸이 있다",
                              ["저장하는 값: " + ", ".join(names[:8]), "데이터베이스를 암호화하는 코드(SQLCipher · encryptionKey)가 앱에 없다", *([] if where else ["넣기 전에 값을 암호화하는지는 이 줄로 알 수 없다 — 넣는 쪽을 확인"]), "루팅 · 탈옥 기기, 백업으로 데이터베이스 파일을 얻으면 그대로 읽힌다"],
                              [("sink", f"{n} 을(를) 저장" if w else f"{n} 칸", None, ln, c) for _f, ln, n, _h, c, w in rows[:6]],
                              ["서버에 다시 로그인할 수 있는 값인가(토큰 · 비밀번호)? 꼭 저장해야 하는가?", "데이터베이스를 암호화하거나(SQLCipher · Realm 의 encryptionKey) " + ("Keychain" if ios else "Keystore") + " 로 감싼 값만 넣을 수 있는가?", "로그아웃할 때 지우는가?"],
                              "앱 데이터 폴더의 데이터베이스 파일을 SQLite 도구로 열어 값이 그대로 보이는지 본다.")
                continue
            maybe = repo in self.sealed and not any(k in " ".join(r[4] for r in rows).lower() for k in ("getsharedpreferences(", "getdefaultsharedpreferences("))
            self.tell("store-plain", fid, line, "P2" if top and not maybe else "P3", 7 if top and not maybe else 5, f"비밀값을 암호화하지 않고 {where} 저장한다",
                      ["저장하는 값: " + ", ".join(names[:8]), *(["이 앱에는 암호화된 설정 파일(EncryptedSharedPreferences)을 만드는 곳도 있다 — 여기에 넘어온 것이 그것인지 먼저 확인"] if maybe else []), "루팅 · 탈옥 기기, 백업, 앱 데이터를 복사하는 악성 코드가 그대로 읽는다" + ("" if ios else " (allowBackup 이 켜져 있으면 백업에도 들어간다)")],
                      [("sink", f"{n} 을(를) 저장" if w else f"{n} 칸", None, ln, c) for _f, ln, n, _h, c, w in rows[:6]],
                      ["서버에 다시 로그인할 수 있는 값인가(토큰 · 비밀번호)? 유효 시간은?", "Keystore 로 감싼 값이나 " + ("Keychain" if ios else "EncryptedSharedPreferences") + " 으로 옮길 수 있는가?", "로그아웃할 때 지우는가?"],
                      "앱 데이터 폴더의 설정 파일을 열어 값이 그대로 보이는지 본다.")

    def shared(self, fid: str, fn: dict) -> None:
        b = self.reader.of(fn)
        if b is None:
            return
        for name, recv, args, node, line in calls_of(b):
            if not name.lower().startswith(("write", "append", "print", "save", "copyto")) or not args:
                continue
            hit = next((s for _k, a in args if (s := next((h for i in b.t(a).replace("(", " ").replace(")", " ").replace("+", " ").split() if (h := secret_of(i))), ""))), "")
            if not hit or any(k in _flat(b.t(node)) for k in _HIDES):
                continue
            at = next((ln for nm, _r, _a, _n, ln in calls_of(b) if nm.lower().startswith("getexternal")), line)
            self.tell("store-shared", fid, line, "P2", 8, "비밀값을 외부 저장소에 쓴다", ["외부 저장소의 파일은 다른 앱이 읽고 바꿀 수 있다", f"쓰는 값: {hit}"],
                      [("sink", "파일에 쓰는 자리", None, line, self._line(fid, line)), ("place", "저장하는 곳", None, at, self._line(fid, at))], ["앱 전용 저장소로 옮길 수 있는가?"], "파일 관리자나 다른 앱으로 그 파일을 열어 본다.")
            return

    def keychain(self, fid: str, fn: dict) -> None:
        for no, l in self.L.src.body(fn):
            low = l.lower()
            if "ksecattraccessiblealways" in low or ".accessibility(.always" in low or "accessiblealways" in low:
                self.tell("keychain-open", fid, no, "P2", 7, "키체인에 넣은 값을 잠긴 기기에서도 읽을 수 있다", ["kSecAttrAccessibleAlways — 화면이 잠겨 있어도 꺼낼 수 있고, 지금은 쓰지 말라고 되어 있는 값이다"],
                          [("sink", "키체인 항목의 보호 수준", None, no, l.strip()[:200])], ["kSecAttrAccessibleWhenUnlockedThisDeviceOnly 로 바꿀 수 있는가?"], "기기를 잠근 채 키체인 항목이 읽히는지 본다.")
                return
            if "afterfirstunlock" in low and "thisdeviceonly" not in low:
                self.tell("keychain-open", fid, no, "P3", 4, "키체인에 넣은 값을 잠긴 동안에도 읽을 수 있고 백업으로 옮겨진다", ["AfterFirstUnlock — 켠 뒤 한 번만 풀면 그다음부터 잠겨 있어도 꺼낼 수 있고, ThisDeviceOnly 가 아니라 백업에도 들어간다"],
                          [("sink", "키체인 항목의 보호 수준", None, no, l.strip()[:200])], ["백그라운드에서 꼭 읽어야 하는 값인가?"], "암호화된 백업을 다른 기기에 복원했을 때 로그인이 이어지는지 본다.")
                return
            if "nofileprotection" in low or "fileprotectionnone" in low:
                self.tell("file-open", fid, no, "P3", 5, "파일을 기기 암호로 보호하지 않고 저장한다", ["보호 수준이 '없음'이라 기기가 잠겨 있어도 파일을 읽을 수 있다"], [("sink", "파일의 보호 수준", None, no, l.strip()[:200])],
                          ["파일에 개인정보 · 토큰이 들어가는가?"], "잠긴 상태에서 파일이 읽히는지 본다.")
                return

    # ------------------------------------------------------------------ 웹 페이지에 내준 기능
    def bridge(self, fid: str, fn: dict) -> None:
        self.bridges.setdefault((fn["repo"], fn["file"], fn.get("cls") or ""), []).append(fid)

    def close_bridge(self) -> None:
        for (repo, file, cls), fids in self.bridges.items():
            powers, checked = {}, any(asks_page(self.text(f["id"])) for f in self.g.funcs_in_file(repo, file) if (f.get("cls") or "") == cls)
            for fid in fids:
                texts = [(fid, self.text(fid))] + [(x, self.text(x)) for x in self.near(fid, 2)]
                for x, t in texts:
                    checked = checked or asks_page(t)
                    t = _flat(t)
                    for keys, said in _POWERS:
                        k = next((k for k in keys if k in t), None)
                        if k and said not in powers:
                            powers[said] = (fid, x, self._find(x, k))
            if not powers or checked:
                continue
            fid = next(iter(powers.values()))[0]
            g, ios = self.g, self.g.funcs[fid]["lang"] == "swift"
            strong = any(s.startswith(("로그인", "이름으로", "인증", "파일을")) for s in powers)
            names = [g.funcs[f]["name"] for f in fids]
            ev = [("bridge", "웹 페이지가 부르는 " + ("메시지 처리" if ios else "메서드"), None, g.funcs[fid]["line"], self._line(fid, g.funcs[fid]["line"]))]
            ev += [("does", said, g.funcs[x]["file"], ln, self._line(x, ln)) for said, (_f, x, ln) in list(powers.items())[:6]]
            self.tell("bridge-power", fid, g.funcs[fid]["line"], "P2" if strong or len(powers) > 1 else "P3", 8 if strong else 6 if len(powers) > 1 else 5, "웹 페이지에 내준 앱 기능이 어느 페이지에서 불렀는지 확인하지 않는다",
                      ["내준 기능: " + ", ".join(names[:12]) + (f" 외 {len(names) - 12}개" if len(names) > 12 else ""), *(f"{s}" for s in list(powers)[:5]), "웹뷰에 다른 사이트의 페이지가 한 번이라도 열리면 그 페이지의 스크립트가 이 기능을 그대로 부른다"], ev,
                      ["이 웹뷰가 여는 주소를 밖(딥링크 · 광고 · 이벤트 링크)에서 정할 수 있는가?", "기능을 실행하기 전에 지금 열린 페이지의 주소를 정해 둔 도메인과 견주는가?", "평문(HTTP) 페이지나 리다이렉트로 다른 사이트가 열릴 수 있는가?"],
                      "웹뷰에 내가 만든 페이지를 띄우고 스크립트로 이 기능을 불러 본다.")

    def _find(self, fid: str, key: str) -> int:
        fn = self.g.funcs[fid]
        return next((no for no, l in self.L.src.body(fn) if key in _flat(l)), fn["line"])

    def web(self, fid: str, fn: dict, flat: str) -> None:
        b = self.reader.of(fn)
        if b is None:
            return
        looks = any(k in flat for k in ("getorigin", ".origin", "gethost", ".host", "allowed", "whitelist", "trusted", "equals(", "startswith("))
        for name, recv, args, node, line in calls_of(b):
            vals = [b.t(a).strip() for _k, a in args]
            if fn["name"] == "onPermissionRequest" and name == "grant" and vals and not looks:
                self.tell("web-grant", fid, line, "P2", 7, "웹 페이지가 달라는 권한(카메라 · 마이크)을 모두 내준다", ["어느 페이지가 요청했는지(getOrigin) 보지 않고 요청한 것을 그대로 허락한다"], [("sink", "권한을 내주는 자리", None, line, self._line(fid, line))],
                          ["이 웹뷰에 다른 사이트가 열릴 수 있는가?", "앱이 이미 카메라 권한을 가지고 있어 사용자에게 묻지 않고 켜지지 않는가?"], "웹뷰에 카메라를 켜는 페이지를 띄워 묻지 않고 켜지는지 본다.")
            elif fn["name"] == "onGeolocationPermissionsShowPrompt" and name == "invoke" and len(vals) == 3 and vals[1] == "true" and not looks:
                self.tell("web-grant", fid, line, "P3", 5, "웹 페이지가 달라는 위치를 묻지 않고 내준다", ["어느 페이지가 요청했는지 보지 않고 허락한다" + (" — 한 번 허락한 것을 계속 기억한다" if vals[2] == "true" else "")], [("sink", "위치를 허락하는 자리", None, line, self._line(fid, line))],
                          ["이 웹뷰에 다른 사이트가 열릴 수 있는가?"], "웹뷰에 위치를 묻는 페이지를 띄워 묻지 않고 나가는지 본다.")
            elif name == "setSafeBrowsingEnabled" and vals[:1] == ["false"]:
                self.tell("web-safe-off", fid, line, "P3", 4, "웹뷰의 안전 탐색(위험 사이트 차단)을 끈다", ["알려진 피싱 · 악성 사이트를 열어도 막지 않는다"], [("sink", "끄는 자리", None, line, self._line(fid, line))], ["이 웹뷰가 앱 회사의 페이지만 여는가?"], "알려진 시험용 위험 주소를 열어 경고가 나오는지 본다.")
            elif fn["lang"] == "swift" and name in ("setValue", "setObject") and "FileURLs" in " ".join(vals) and vals[0] in ("true", "1", "kCFBooleanTrue", "YES"):
                self.tell("web-file", fid, line, "P2", 6, "웹뷰에 연 로컬 파일이 다른 파일과 사이트를 읽을 수 있다", ["allowFileAccessFromFileURLs · allowUniversalAccessFromFileURLs 를 켰다 — 앱 폴더의 파일을 밖으로 보낼 수 있다"], [("sink", "켜는 자리", None, line, self._line(fid, line))],
                          ["웹뷰에 여는 파일의 내용을 밖에서 정할 수 있는가(내려받은 파일 · 메일)?"], "로컬 파일로 연 페이지에서 앱 폴더의 다른 파일이 읽히는지 본다.")

    # ------------------------------------------------------------------ 인증서
    def tls(self, fid: str, fn: dict, flat: str) -> None:
        b = self.reader.of(fn)
        if b is None:
            return
        us, body = calls_of(b), _flat("".join(l for _n, l in self.L.src.inside(fn)))
        if fn["name"] == "checkServerTrusted" and fn["lang"] in ("java", "kotlin"):
            real = [u for u in us if u[0].lower() not in ("d", "i", "v", "w", "e", "println", "print", "log", "checknotnullparameter", "checkparameterisnotnull", "debug", "info")]
            if not real and "throw" not in body:
                self._open_tls(fid, fn["line"], "서버 인증서를 확인하는 함수가 비어 있다 — 아무 인증서나 받는다", "비어 있는 확인 함수")
        elif fn["name"] == "verify" and len(fn.get("params") or ()) == 2 and fn["lang"] in ("java", "kotlin") and any("SSLSession" in str(t) for t in (fn.get("param_types") or {}).values()):
            if not us and "returntrue" in body.replace(";", "") and "returnfalse" not in body and "if(" not in body:
                self._open_tls(fid, fn["line"], "서버 이름을 확인하는 함수가 늘 참이다 — 다른 사이트의 인증서로도 연결된다", "늘 참인 확인 함수")
        elif fn["name"] == "onReceivedSslError":
            at = next((u for u in us if u[0] == "proceed"), None)
            if at is not None:
                asks = any(k in flat for k in ("alertdialog", "setpositivebutton", "dialog", "getprimaryerror", "getcertificate"))
                self._open_tls(fid, at[4], "웹뷰가 인증서 오류를 무시하고 페이지를 연다" + (" (사용자에게 묻고 계속한다)" if asks else ""), "오류를 무시하는 자리", ("P2", 7) if asks else ("P1", 11))
        elif fn["lang"] in ("java", "kotlin"):
            for name, _r, args, node, line in us:
                if name in ("hostnameVerifier", "setHostnameVerifier", "setDefaultHostnameVerifier") and args:
                    t = _flat(b.t(args[0][1]))
                    if t.endswith(("->true", "->true}", "->true)", "returntrue;}}")) or "allowall" in t or "noophostname" in t or "allow_all" in t:
                        self._open_tls(fid, line, "서버 이름을 확인하지 않게 했다 — 다른 사이트의 인증서로도 연결된다", "확인을 없애는 자리")
                        return
                elif name == "createSocket" and len(args) in (2, 4) and "sslsocketfactory" in (_flat(b.t(_r)) + _flat(self._type(b, _r)) if _r is not None else "") and not any(k in flat for k in ("hostnameverifier", "setendpointidentificationalgorithm", "getdefaulthostnameverifier")):
                    self.tell("tls-host", fid, line, "P3", 5, "직접 연 보안 소켓이 서버 이름을 확인하지 않는다", ["SSLSocket 은 인증서의 이름이 맞는지 스스로 보지 않는다 — HostnameVerifier 로 따로 확인해야 한다"], [("sink", "소켓을 여는 자리", None, line, self._line(fid, line))],
                              ["연 뒤에 getSession() 으로 이름을 확인하는 곳이 있는가?"], "다른 도메인의 올바른 인증서로 중간에서 받아 연결되는지 본다.")
                    return
        else:
            trust = next((u for u in us if u[0] in ("URLCredential", "NSURLCredential") and any(k == "trust" for k, _a in u[2])), None)
            use = "usecredential" in flat
            if trust is not None and use and not any(k in flat for k in ("sectrustevaluate", "evaluatewitherror", ".evaluate(", "sectrustgetcertificate", "sectrustcopycertificate", "pinned", "publickey", "policy")) and not self._judged(fid):
                self._open_tls(fid, trust[4], "서버 인증서를 확인하지 않고 그대로 믿는다", "그대로 믿는 자리")
                return
            for no, l in self.L.src.body(fn):
                t = _flat(l).rstrip(";")
                if "allowinvalidcertificates=true" in t or "allowinvalidcertificates=1" in t or "setallowinvalidcertificates(true" in t or "setallowinvalidcertificates(1" in t or "disabledtrustevaluator(" in t or ".disableevaluation" in t:
                    self._open_tls(fid, no, "잘못된 서버 인증서도 받게 했다", "확인을 끄는 자리")
                    return
                if "validatesdomainname=false" in t or "validatesdomainname=0" in t or "setvalidatesdomainname(0" in t or "setvalidatesdomainname(false" in t:
                    self._open_tls(fid, no, "서버 이름을 확인하지 않게 했다 — 다른 사이트의 인증서로도 연결된다", "확인을 끄는 자리")
                    return

    def _judged(self, fid: str) -> bool:
        return any(k in _flat(self.text(x)) for x in self.near(fid, 2) for k in ("sectrustevaluate", "evaluatewitherror", "sectrustgetcertificate", "sectrustcopycertificate"))

    def _open_tls(self, fid: str, line: int, why: str, what: str, rank: tuple = ("P1", 11)) -> None:
        low = (self.g.funcs[fid]["file"] + " " + (self.g.funcs[fid].get("cls") or "")).lower()
        if any(k in low for k in ("debug", "mock", "unsafeokhttp", "fortest")) and rank[0] == "P1":
            rank = ("P2", 8)
        self.tell("tls-any", fid, line, *rank, "통신할 때 서버를 확인하지 않는다", [why, "같은 와이파이에 있는 사람이 통신을 가로채 읽고 바꿀 수 있다"], [("sink", what, None, line, self._line(fid, line))],
                  ["이 코드가 배포판에서도 도는가(개발용 빌드에서만 켜는가)?", "이 연결로 로그인 · 거래 정보가 오가는가?"], "직접 만든 인증서로 중간에서 받아 통신 내용이 보이는지 본다.")

    # ------------------------------------------------------------------ 새는 곳
    def leak(self, fid: str, fn: dict, flat: str) -> None:
        b = self.reader.of(fn)
        if b is None:
            return
        for name, recv, args, node, line in calls_of(b):
            if name in ("setContentText", "bigText", "setTicker", "setContentTitle") and args:
                hit = secret_of(*[i for i in b.t(args[0][1]).replace("+", " ").replace("(", " ").replace(")", " ").split()])
                if hit:
                    self.tell("leak-notify", fid, line, "P3", 5, "알림에 비밀값을 싣는다", [f"잠금 화면과 알림을 읽는 앱에 그대로 보인다 ({hit})"], [("sink", "알림에 넣는 자리", None, line, self._line(fid, line))], ["잠금 화면에서 내용을 숨기는가(VISIBILITY_PRIVATE)?"], "잠금 화면 알림에 값이 보이는지 본다.")
                    return
            if fn["lang"] == "swift" and "pasteboard" in (b.t(recv).lower() if recv is not None else "") and name in ("setString", "setValue", "setItems", "setObjects") and args and (hit := secret_of(b.t(args[0][1]))):
                self._clip(fid, line, hit)
                return
        for p in b.puts:
            if fn["lang"] == "swift" and p.to.lower().replace(" ", "").endswith(("pasteboard.general.string", "generalpasteboard().string", "pasteboard.string")) and (hit := secret_of(p.value) or next((h for i in p.value.replace("(", " ").replace(")", " ").split() if (h := secret_of(i))), "")):
                self._clip(fid, p.line, hit)
                return

    def _clip(self, fid: str, line: int, hit: str) -> None:
        self.tell("leak-clip", fid, line, "P3", 5, "비밀값을 클립보드에 복사한다", [f"클립보드는 다른 앱이 읽을 수 있고 다른 기기로도 옮겨진다 ({hit})"], [("sink", "복사하는 자리", None, line, self._line(fid, line))],
                  ["만료 시간(expirationDate)이나 이 기기 전용(localOnly)을 정하는가?"], "복사한 뒤 다른 앱에서 붙여 넣어 본다.")

    # ------------------------------------------------------------------ 개발용 주소
    def devs(self, fid: str, fn: dict) -> None:
        for no, l in self.L.src.body(fn):
            i = l.find("http")
            while i >= 0:
                j = i
                while j < len(l) and l[j] not in "\"'`<> \\)":
                    j += 1
                host = l[i:j].split("://", 1)[-1].split("/")[0].split("@")[-1].split(":")[0].lower() if "://" in l[i:j] else ""
                if self._devhost(host):
                    self.dev.setdefault(fn["repo"], {}).setdefault(host, (fid, no, l.strip()[:200]))
                i = l.find("http", j)

    @staticmethod
    def _devhost(host: str) -> bool:
        if not host or "." not in host or any(k in host for k in _PUBLICDEV) or host in ("127.0.0.1", "10.0.2.2", "0.0.0.0"):
            return False
        ps = host.split(".")
        if all(p.isdigit() for p in ps) and len(ps) == 4:
            a, z = int(ps[0]), int(ps[1])
            return a == 10 or a == 192 and z == 168 or a == 172 and 16 <= z < 32
        return len(ps) > 2 and any(w.rstrip("0123456789") in _DEVWORD for p in ps[:-2] for w in p.split("-"))

    def close_dev(self) -> None:
        for repo, hosts in self.dev.items():
            fid, line, code = next(iter(hosts.values()))
            self.tell("dev-left", fid, line, "P3", 4, "개발 · 시험용 서버 주소가 앱에 남아 있다", ["남은 주소: " + ", ".join(list(hosts)[:12]) + (f" 외 {len(hosts) - 12}개" if len(hosts) > 12 else ""), "보호가 약한 시험 서버의 위치를 알려 준다"],
                      [("sink", h, self.g.funcs[f]["file"], ln, c) for h, (f, ln, c) in list(hosts.items())[:6]], ["밖에서 닿는 주소인가?", "앱에서 서버를 바꾸는 숨은 메뉴가 배포판에 남아 있지 않은가?"], "각 주소가 밖에서 열리는지 본다.")
