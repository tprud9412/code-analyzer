"""앱 정적 점검 (Android): 디컴파일한 소스와 리소스만 읽어 기존 호출 규칙이 못 보는 것을 찾고, 보안성 검토 점검표를 만든다.

  찾는 것   클립보드에 비밀값 / 변수를 거쳐 로그에 남는 입력값 / 앱 안에서 상수와 비교하는 코드·쿠폰 / 직접 만든 XOR 암호 /
           열쇠와 묶이지 않은 생체 인증 / 무조건 참인 호스트 이름 확인 / 키보드가 기억하는 비밀 입력칸 / 화면 캡처 방지 없음 / 서명 방식
  점검표   루팅·에뮬레이터·디버거 탐지, 위변조 확인, 난독화, 인증서 고정, 화면 보호 등이 '코드에 보이는가'. 앱을 실행하지 않으므로 실제로 막는지는 말하지 않는다.
정규식을 쓰지 않는다 (글자 단위 처리).
"""
from __future__ import annotations

import os
from pathlib import Path
from xml.etree import ElementTree as ET

IDCH = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
SECRET = frozenset(("password", "passwd", "pwd", "passcode", "otp", "pin", "cvv", "cvc", "token", "secret", "card", "ssn", "jumin", "rrn", "credential",
                    "credentials", "privatekey", "mnemonic", "seed", "accountnumber", "cardnumber", "authcode"))
INPUT_SECRET = frozenset(("password", "passwd", "pwd", "passcode", "otp", "pin", "cvv", "cvc", "card", "ssn", "jumin", "cardnumber", "cc"))
NOT_VALUE = frozenset(("view", "layout", "button", "btn", "label", "title", "error", "hint", "visible", "enabled", "length", "count", "size", "type", "icon", "image"))
META = (".getFormat(", ".getAlgorithm(", ".length", ".size(", ".isEmpty(", ".getClass(", " == null", " != null")      # 값이 아니라 값에 대한 정보
A = "{http://schemas.android.com/apk/res/android}"


def words(name: str) -> list[str]:
    out, cur = [], ""
    for ch in name:
        if not ch.isalnum():
            if cur:
                out.append(cur)
            cur = ""
        elif ch.isupper() and cur and not cur[-1].isupper():
            out.append(cur)
            cur = ch
        else:
            cur += ch
    if cur:
        out.append(cur)
    return [w.lower() for w in out]


def secret_name(name: str, vocab=SECRET) -> bool:
    ws = words(name)
    if set(ws) & NOT_VALUE:
        return False
    return bool(set(ws) & vocab) or any(a + b in vocab for a, b in zip(ws, ws[1:]))


def idents(expr: str) -> list[str]:
    """문자열 밖의 이름들"""
    out, cur, i, q = [], "", 0, ""
    while i < len(expr):
        ch = expr[i]
        if q:
            if ch == "\\":
                i += 1
            elif ch == q:
                q = ""
        elif ch in "\"'":
            q = ch
        elif ch in IDCH:
            cur += ch
            i += 1
            continue
        if cur:
            out.append(cur)
            cur = ""
        i += 1
    if cur:
        out.append(cur)
    return out


def args_of(text: str, open_paren: int, limit: int = 2000) -> str:
    """'(' 부터 짝이 맞는 ')' 까지의 안쪽"""
    depth, i, q = 0, open_paren, ""
    end = min(len(text), open_paren + limit)
    while i < end:
        ch = text[i]
        if q:
            if ch == "\\":
                i += 1
            elif ch == q or ch == "\n":
                q = ""
        elif ch in "\"'":
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1:i]
        i += 1
    return text[open_paren + 1:end]


def _find_all(text: str, token: str):
    i = text.find(token)
    while i != -1:
        yield i
        i = text.find(token, i + len(token))


def assigned(body: str, var: str) -> str:
    """메서드 안에서 var 에 대입한 식들 (한 줄 단위)"""
    out = []
    for ln in body.splitlines():
        left, eq, right = ln.partition(" = ")
        if eq and left.split(" ")[-1].strip() == var:
            out.append(right.strip())
    return " ".join(out)


def _expand(body: str, arg: str) -> tuple[str, bool]:
    """인자가 변수 하나면 그 변수에 대입한 식까지 붙여서 → (식, 변수를 거쳤는가)"""
    v = arg.strip()
    if v and all(ch in IDCH for ch in v):
        rhs = assigned(body, v)
        if rhs:
            return rhs, True
    return arg, False


def _last_arg(args: str) -> str:
    depth, cut, q = 0, 0, ""
    for i, ch in enumerate(args):
        if q:
            q = "" if ch == q and args[i - 1] != "\\" else q
        elif ch in "\"'":
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            cut = i + 1
    return args[cut:]


def scan_java(rel: str, text: str) -> list[dict]:
    from .appsurface import _method_bounds, line_of
    out = []

    def add(pos, rule, desc, prio="P2", cat="CONFIG"):
        ln = line_of(text, pos)
        a = text.rfind("\n", 0, pos) + 1
        out.append({"file": rel, "line": ln, "cat": cat, "rule": rule, "desc": desc, "code": text[a:text.find("\n", pos)].strip()[:300], "prio": prio})

    def body_at(pos):
        lo, hi = _method_bounds(text, pos)
        return text[lo:hi]

    # 클립보드
    for i in _find_all(text, "newPlainText("):
        body = body_at(i)
        val = _last_arg(args_of(text, i + 12))
        rhs, _ = _expand(body, val)
        hit = [x for x in idents(val + " " + rhs) if secret_name(x)]
        label = args_of(text, i + 12)[:60]
        if hit or any(w in SECRET for w in words(label.split(",")[0])):
            add(i, "android-clipboard-secret", "비밀값을 클립보드에 복사 — 다른 앱(옛 Android)과 키보드·클립보드 동기화가 읽을 수 있음" + (f" ({hit[0]})" if hit else ""))
    # 로그: 바로 넣은 것은 기존 규칙이 본다 → 변수를 거친 것과 표준 출력만
    for tok, lead in (("Log.d(", 0), ("Log.i(", 0), ("Log.v(", 0), ("Log.w(", 0), ("Log.e(", 0), ("System.out.println(", 1)):
        for i in _find_all(text, tok):
            if i and text[i - 1] in IDCH:
                continue
            args = args_of(text, i + len(tok) - 1)
            rhs, via = _expand(body_at(i), _last_arg(args))
            if not via and not lead:
                continue
            hit = [x for x in idents(rhs) if secret_name(x) and not any(x + m in rhs for m in META)]
            if hit:
                add(i, "android-log-secret-var", f"비밀값이 로그로 나감 ({hit[0]}" + (", 변수를 거침" if via else "") + ") — 기기 로그를 읽는 프로그램·지원용 덤프에 남는다")
    # 앱 안에서 상수와 비교하는 코드
    consts = {}
    for ln in text.splitlines():
        s = ln.strip()
        if "String " in s and ' = "' in s and s.endswith('";') and "(" not in s.split(' = "')[0]:
            nm, v = s.split(' = "')[0].split(" ")[-1], s.split(' = "', 1)[1][:-2]
            if nm and v and " " not in v and len(v) >= 4 and "/" not in v and not v.startswith("android."):
                consts[nm] = v
    if consts:
        for tok in ("equals(", "equalsIgnoreCase(", "areEqual("):
            for i in _find_all(text, tok):
                a = text.rfind("\n", 0, i) + 1
                stmt = text[a:i] + args_of(text, i + len(tok) - 1)
                names = [x for x in idents(stmt) if x in consts]
                if not names:
                    continue
                body = body_at(i)
                src = stmt + " " + " ".join(assigned(body, x) for x in dict.fromkeys(idents(stmt)) if x not in consts)
                if ".getText()" in src or "EditText" in src:
                    add(i, "android-client-const-compare", f"사용자가 넣은 값을 앱에 박아 둔 상수({names[0]})와 비교 — 디컴파일하면 값이 보이고 검사를 건너뛸 수 있다. 서버에서 확인해야 함")
    # 직접 만든 XOR 암호
    for i in _find_all(text, " ^ "):
        lo, hi = _method_bounds(text, i)
        head = text[lo:text.find("\n", lo)]
        name = head.split("(")[0].split(" ")[-1]
        body = text[lo:hi]
        if any(w in ("encrypt", "decrypt", "encode", "decode", "enc", "dec", "cipher", "crypt") for w in words(name)) and ("charAt(" in body or "getBytes(" in body):
            add(i, "android-custom-xor", f"직접 만든 XOR 암호({name}) — 키가 앱 안에 있으면 누구나 풀 수 있다")
            break
    # 생체 인증이 열쇠와 묶이지 않음
    if "BiometricPrompt" in text and "CryptoObject" not in text:
        i = text.find(".authenticate(")
        if i != -1:
            add(i, "android-biometric-no-crypto", "생체 인증 결과를 참·거짓으로만 씀 (CryptoObject 없음) — 콜백을 바꿔치기하면 인증을 건너뛸 수 있음")
    # 호스트 이름 확인이 무조건 참
    for i in _find_all(text, "boolean verify("):
        if "SSLSession" not in args_of(text, i + 14):
            continue
        j = text.find("{", i)
        k = text.find("}", j)
        if j != -1 and text[j + 1:k].strip() == "return true;":
            add(i, "android-hostname-verify-true", "서버 이름을 확인하지 않음 (HostnameVerifier 가 무조건 참) — 통신을 가로챌 수 있음", prio="P1")
    return out


# ----------------------------------------------------------------------------- 리소스
def secret_inputs(dest: Path, strings: dict) -> list[dict]:
    """비밀값을 받는 입력칸 → [{file, line, id, masked, nosuggest}]"""
    out = []
    root = dest / "resources" / "res"
    for p in sorted(root.glob("layout*/*.xml")) if root.is_dir() else []:
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
            tree = ET.fromstring(txt)
        except (ET.ParseError, OSError, ValueError):
            continue
        for el in tree.iter():
            if "EditText" not in str(el.tag) and "TextInput" not in str(el.tag) or "Layout" in str(el.tag).rsplit(".", 1)[-1]:
                continue
            ident = (el.get(A + "id") or "").split("/")[-1]
            hint = el.get(A + "hint") or ""
            hint = strings.get(hint[8:], hint) if hint.startswith("@string/") else hint
            kor = any(w in hint for w in ("비밀번호", "인증번호", "카드번호", "주민등록", "주민번호", "보안카드"))
            if not (secret_name(ident, INPUT_SECRET) or secret_name(hint, INPUT_SECRET) or kor):
                continue
            typ = (el.get(A + "inputType") or "").lower()
            at = txt.find("/" + ident + '"') if ident else -1
            out.append({"file": p.relative_to(dest).as_posix(), "line": txt.count("\n", 0, at) + 1 if at != -1 else 1, "id": ident or hint[:30],
                        "masked": "password" in typ or typ.startswith("0x") and typ.endswith(("81", "12", "e1")),
                        "nosuggest": "password" in typ or "nosuggestions" in typ or typ.startswith(("number", "phone"))})
    return out


# ----------------------------------------------------------------------------- 자바 · 스위프트가 아닌 것으로 만든 앱
UNREAD = ("읽을 수 없음)", "디컴파일하지 않음)")            # 이렇게 끝나면 로직이 이 도구가 읽지 못하는 파일에 있다


def frameworks(dest: Path) -> list[str]:
    """푼 앱이 쓰는 틀. 로직이 든 파일을 읽지 못하는 것이면 그렇게 적는다"""
    out = []
    apks, ipas = [d for d in (dest, *sorted(p for p in dest.iterdir() if p.is_dir())) if (d / "resources").is_dir()], sorted((dest / "Payload").glob("*.app"))
    for home, bundle, webs, said in [(d / "resources" / "assets", "index.android.bundle", ("www",), "assets/www") for d in apks] + [(a, "main.jsbundle", ("www", "public"), "www") for a in ipas]:
        if (home / bundle).is_file():
            with open(home / bundle, "rb") as f:
                out.append("React Native" + (" (Hermes 바이트코드 — JS 로 읽을 수 없음)" if f.read(4) == b"\xc6\x1f\xbc\x03" else ""))
        if any((home / w).exists() for w in webs):
            out.append(f"Cordova/Capacitor ({said})")
        if (home / "flutter_assets").exists():
            out.append("Flutter (Dart 코드는 libapp.so 안 — 디컴파일하지 않음)")
        if (home / "Frameworks" / "Flutter.framework").exists():
            out.append("Flutter (Dart 코드는 App.framework 안 — 디컴파일하지 않음)")
    if any(next((d / "resources").rglob("libmonodroid.so"), None) for d in apks):
        out.append("Xamarin/.NET (assemblies 는 디컴파일하지 않음)")
    return list(dict.fromkeys(out))


# ----------------------------------------------------------------------------- 앱에 넣어 둔 개인 열쇠
_KEY_FILES = (".p12", ".pfx", ".jks", ".bks", ".keystore", ".ks", ".pem", ".key", ".der", ".p8", ".pk8")
_KEY_BAGS = (b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x01", b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x02")      # PKCS#12 안의 개인 열쇠
_KEY_OIDS = (b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", b"\x2a\x86\x48\xce\x3d\x02\x01")                              # RSA · 타원곡선


def private_key(data: bytes) -> str:
    """개인 열쇠가 든 파일이면 그 꼴의 이름. 서버를 확인하려고 넣은 인증서만 있으면 빈 글"""
    if b"-----BEGIN " in data and b"PRIVATE KEY-----" in data:
        return "PEM"
    if data[:1] == b"\x30" and any(x in data for x in _KEY_BAGS):
        return "PKCS#12"
    if data[:1] == b"\x30" and b"\x02\x01\x00\x30" in data[:12] and any(x in data[:40] for x in _KEY_OIDS):
        return "PKCS#8"
    java = data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce")
    i = 12

    def num(size: int = 4) -> int:
        nonlocal i
        i += size
        if i > len(data):
            raise ValueError
        return int.from_bytes(data[i - size:i], "big")

    def skip(size: int) -> None:                             # 길이가 앞에 적힌 토막
        nonlocal i
        n = num(size)
        i += n
    try:
        if java:                                             # 1 개인 열쇠 · 2 인증서 · 3 비밀 열쇠
            for _ in range(int.from_bytes(data[8:12], "big")):
                if num() != 2:
                    return "JKS"
                skip(2), num(8), skip(2), skip(4)
        elif data[:4] in (b"\0\0\0\1", b"\0\0\0\2") and int.from_bytes(data[4:8], "big") == 20:
            i = 32                                           # BKS: 1 인증서 · 2 개인 열쇠 · 3 비밀 열쇠 · 4 잠근 열쇠
            while (kind := num(1)):
                if kind != 1:
                    return "BKS"
                skip(2), num(8)
                for _ in range(num() + 1):
                    skip(2), skip(4)
    except ValueError:
        pass
    return ""


def key_files(dest: Path) -> list[dict]:
    """앱에 함께 넣은 파일 가운데 개인 열쇠가 든 것 → [{file, kind}]"""
    out = []
    for at, dirs, files in os.walk(dest):
        here = Path(at)
        res = here.name == "res" and here.parent.name == "resources"      # 화면 · 그림은 보지 않는다
        dirs[:] = sorted(d for d in dirs if not ("resources" in dirs and d in ("sources", "vendor")) and (not res or d.startswith("raw")))
        for n in sorted(files):
            if n.lower().endswith(_KEY_FILES):
                p = here / n
                try:
                    kind = private_key(p.read_bytes()) if p.stat().st_size < 2_000_000 else ""
                except OSError:
                    continue
                if kind:
                    out.append({"file": p.relative_to(dest).as_posix(), "kind": kind})
    return out[:50]


# ----------------------------------------------------------------------------- 서명
def signing(apk: Path) -> dict:
    """apk 의 서명 방식 (v1 = META-INF, v2/v3 = 서명 블록). 읽지 못하면 {}"""
    import zipfile
    try:
        with zipfile.ZipFile(apk) as z:
            blocks = [n for n in z.namelist() if n.upper().startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))]
            v1 = z.read(blocks[0]) if blocks else b""
            cd = z.start_dir
        with open(apk, "rb") as fh:
            fh.seek(max(0, cd - 24))
            foot = fh.read(24)
            blk = b""
            if foot[8:] == b"APK Sig Block 42":
                size = int.from_bytes(foot[:8], "little")
                if 32 <= size < 64 * 1024 * 1024 and size <= cd:
                    fh.seek(cd - size)
                    blk = fh.read(size - 24)
    except (OSError, zipfile.BadZipFile, KeyError, AttributeError):
        return {}
    ids, i = set(), 0
    while i + 12 <= len(blk):
        n = int.from_bytes(blk[i:i + 8], "little")
        if n < 4 or i + 8 + n > len(blk):
            break
        ids.add(int.from_bytes(blk[i + 8:i + 12], "little"))
        i += 8 + n
    return {"v1": bool(v1), "v2": 0x7109871A in ids, "v3": bool(ids & {0xF05368C0, 0x1B93AD61}), "debug_cert": b"Android Debug" in v1 + blk}


# ----------------------------------------------------------------------------- 점검표
PROTECTIONS = (
    ("root", "루팅 탐지", ("/system/xbin/su", "/sbin/su", "Superuser", "RootBeer", "magisk", "isDeviceRooted", "isRooted")),
    ("emulator", "에뮬레이터 탐지", ("goldfish", "ranchu", "generic_x86", "genymotion", "Genymotion", "isEmulator", "google_sdk")),
    ("debugger", "디버거·후킹 탐지", ("isDebuggerConnected", "TracerPid", "waitingForDebugger", "frida", "XposedBridge", "de.robv.android.xposed")),
    ("integrity", "위변조(서명) 확인", ("GET_SIGNING_CERTIFICATES", "GET_SIGNATURES", "getApkContentsSigners", "IntegrityManager", "SafetyNet", "getInstallerPackageName",
                                  "getInstallSourceInfo", ".signatures")),
    ("pinning", "인증서 고정", ("CertificatePinner", "sha256/", "TrustKit", "X509TrustManagerExtensions")),
    ("secure_flag", "화면 캡처 방지 (FLAG_SECURE)", ("FLAG_SECURE", "setFlags(8192", "addFlags(8192")),
    ("overlay", "화면 덮어쓰기 방지", ("setFilterTouchesWhenObscured", "FLAG_WINDOW_IS_OBSCURED", "setHideOverlayWindows")),
    ("keystore", "안전한 키 보관 (AndroidKeyStore)", ("AndroidKeyStore", "EncryptedSharedPreferences")),
)

# 점검표(appreview.py)가 더 보는 것. 여기에는 제목이 없다
MORE = (
    ("lock", "", ("isDeviceSecure", "isKeyguardSecure", "setUnlockedDeviceRequired")),
    ("a11y", "", ("getEnabledAccessibilityServiceList", "enabled_accessibility_services", "isAccessibilityDataSensitive")),
    ("update", "", ("AppUpdateManager", "forceUpdate", "ForceUpdate", "FORCE_UPDATE", "강제 업데이트", "업데이트가 필요", "필수 업데이트")),
    ("attest", "", ("setAttestationChallenge", "IntegrityManager", "requestIntegrityToken", "SafetyNet")),
    ("antidebug", "", ("isDebuggerConnected", "TracerPid", "waitingForDebugger")),
    ("hook", "", ("frida", "XposedBridge", "de.robv.android.xposed", "com.saurik.substrate")),
    ("ids", "", ("getDeviceId(", "getImei(", "getSubscriberId(", "AdvertisingIdClient", "\"android_id\"", "getMacAddress(")),
)


def note_protections(rel: str, text: str, seen: dict) -> None:
    for key, _t, toks in (*PROTECTIONS, *MORE):
        if key == "integrity" and rel.startswith("vendor/") and ("getPackageName(" not in text or "com.google.android.gms" in text):
            continue                    # 글꼴 · 구글 서비스 라이브러리가 상대 앱의 서명을 보는 코드다. 자기 앱의 서명을 보는 것이 아니다
        if key not in seen:
            t = next((t for t in toks if t in text), None)
            if t:
                seen[key] = {"file": rel, "line": text.count("\n", 0, text.find(t)) + 1, "token": t}


def finish(man: dict, dest: Path, found: list[dict], seen: dict, strings: dict) -> None:
    """파일별 결과 + 앱 단위 점검을 표면 목록(man)에 넣는다"""
    fields = secret_inputs(dest, strings)
    if "overlay" not in seen:
        for p in sorted((dest / "resources" / "res").glob("layout*/*.xml")) if (dest / "resources" / "res").is_dir() else []:
            if "filterTouchesWhenObscured=\"true\"" in p.read_text(encoding="utf-8", errors="replace"):
                seen["overlay"] = {"file": p.relative_to(dest).as_posix(), "line": 1, "token": "filterTouchesWhenObscured"}
                break
    hidden = bool(man.get("string_encryption"))
    # 이름이 바뀌어 라이브러리로 갈라 둔 코드에도 탐지 코드가 들어갈 수 있다
    obf = dest / "vendor" / "java" / "_obf"
    if any(k not in seen for k, *_ in PROTECTIONS) and obf.is_dir():
        for p in sorted(obf.rglob("*.java")):
            note_protections(p.relative_to(dest).as_posix(), p.read_text(encoding="utf-8", errors="replace"), seen)
    cached = [f for f in fields if not f["nosuggest"]]
    if cached:
        found.append({"file": cached[0]["file"], "line": cached[0]["line"], "cat": "CONFIG", "rule": "android-keyboard-cache", "prio": "P3",
                      "desc": f"비밀값 입력칸 {len(cached)}개가 일반 글자 입력으로 돼 있어 키보드가 내용을 기억·추천할 수 있음 (inputType 에 비밀번호·추천 끄기 없음)",
                      "code": " | ".join(f"{f['id']} ({f['file'].rsplit('/', 1)[-1]})" for f in cached[:10])})
    if fields and "secure_flag" not in seen and not hidden:
        found.append({"file": fields[0]["file"], "line": fields[0]["line"], "cat": "CONFIG", "rule": "android-no-flag-secure", "prio": "P3",
                      "desc": f"비밀값을 받는 화면이 있는데 앱 코드 어디에도 화면 캡처 방지(FLAG_SECURE)가 없음 — 캡처·최근 앱 화면·화면 녹화에 보인다",
                      "code": " | ".join(f["id"] for f in fields[:10])})
    sg = man.get("signing") or {}
    minsdk = int(man["min_sdk"]) if str(man.get("min_sdk") or "").isdigit() else 0
    if sg.get("debug_cert"):
        found.append({"file": man["manifest"], "line": 1, "cat": "CONFIG", "rule": "android-debug-cert", "prio": "P2",
                      "desc": "개발용(Android Debug) 인증서로 서명됨 — 누구나 가진 키라 같은 서명의 위조 앱을 만들 수 있음", "code": "CN=Android Debug"})
    if sg and sg.get("v1") and not sg.get("v2") and not sg.get("v3"):
        found.append({"file": man["manifest"], "line": 1, "cat": "CONFIG", "rule": "android-v1-signature-only", "prio": "P2" if minsdk < 24 else "P3",
                      "desc": "옛 서명 방식(v1)만 사용 — Android 5.0~8.0 에서 서명을 유지한 채 코드를 덧붙일 수 있음 (Janus, CVE-2017-13156)", "code": f"v1 only, minSdk {minsdk}"})
    man["static_checks"] = found
    man["secret_inputs"] = fields
    man["protections"], man["guards_read"] = seen, len(MORE)          # 목록이 늘면 예전에 푼 앱은 점검표를 만들 때 다시 읽는다
    man["protections_hidden"] = hidden


def checklist(s: dict, unpack: dict | None = None) -> list[tuple[str, str, str]]:
    """보안성 검토 점검표 → (항목, 상태, 근거). '보임'은 코드가 있다는 뜻이지 제대로 막는다는 뜻이 아니다."""
    u, seen, app, net = unpack or {}, s.get("protections") or {}, s.get("application") or {}, s.get("network") or {}
    blind = s.get("protections_hidden") or bool((u.get("scrambled") or {}).get("methods"))
    rows = []
    for key, title, _t in PROTECTIONS:
        h = seen.get(key)
        if key == "pinning" and not h and net.get("pins"):
            h = {"file": net["file"], "line": 1, "token": "pin-set"}
        if h:
            rows.append((title, "보임", f"{h['file']}:{h['line']} ({h['token']})"))
        elif u.get("packers") and key in ("root", "emulator", "debugger", "integrity"):
            rows.append((title, "판단 불가", "보호 솔루션이 들어 있음: " + ", ".join(map(str, u["packers"][:3])) + " — 솔루션 설정을 확인"))
        else:
            rows.append((title, "판단 불가" if blind else "없음", "문자열·코드가 암호화돼 보이지 않음" if blind else "앱 코드에서 찾지 못함"))
    r = u.get("obfuscated_ratio")
    if r is not None:
        rows.append(("이름 난독화", "보임" if r >= 0.25 else "없음", f"짧은 이름 비율 {r:.0%}"))
    yes = lambda v: "문제" if v else "양호"
    rows.append(("디버그 가능 빌드", yes(app.get("debuggable")), f"debuggable={bool(app.get('debuggable'))}"))
    rows.append(("백업 허용", yes(app.get("allow_backup") is not False), f"allowBackup={app.get('allow_backup')} (적지 않으면 허용)"))
    tgt = int(s["target_sdk"]) if str(s.get("target_sdk") or "").isdigit() else 0
    clear = net["cleartext_base"] if net.get("cleartext_base") is not None else app.get("cleartext") if app.get("cleartext") is not None else 0 < tgt < 28
    rows.append(("평문 통신 허용", yes(clear or net.get("cleartext_domains")), f"기본 {bool(clear)}, 허용 도메인 {', '.join(net.get('cleartext_domains') or []) or '없음'}"))
    rows.append(("사용자 인증서 신뢰", yes(net.get("user_ca") or 0 < tgt < 24), f"targetSdk {tgt}"))
    sg = s.get("signing") or {}
    if sg:
        ways = [k for k in ("v1", "v2", "v3") if sg.get(k)]
        rows.append(("서명 방식", yes(sg.get("debug_cert") or ways in ([], ["v1"])), (", ".join(ways) or "서명을 찾지 못함") + (", 개발용 인증서" if sg.get("debug_cert") else "")))
    n = sum(1 for c in s.get("components", []) if c.get("exported") and c.get("enabled") and c.get("perm_strength") in ("none", "weak") and c["type"] != "activity")
    rows.append(("권한 없이 공개된 서비스·리시버·프로바이더", yes(n), f"{n}개"))
    return rows
