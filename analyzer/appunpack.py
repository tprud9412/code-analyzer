"""모바일 앱 파일(.apk .xapk .apks .aab .ipa)을 분석할 수 있는 소스 폴더로 푼다.

  Android  jadx 로 dex → Java, 리소스(AndroidManifest.xml 포함)를 글로 복원한다. 네이티브 라이브러리(lib/*.so)와
           assets(웹뷰 페이지, React Native·Cordova 번들)는 그대로 둔다 → 기존 Java/JS 규칙·매니페스트 규칙·바이너리 점검이 본다.
  iOS      압축을 풀고, 바이너리 plist 를 XML 로 바꾸고, 실행 파일의 코드 서명에서 entitlements 를 꺼낸다.
           실행 파일 자체는 디컴파일하지 않는다(기계어). App Store 에서 받은 그대로면 암호화돼 있어 문자열도 읽을 수 없다 → 그 사실을 알린다.

앱 안의 것은 아무것도 실행하지 않는다. 압축 안의 경로는 대상 폴더 밖으로 나가지 못하게 확인한다.
jadx 는 외부 도구다: 환경변수 JADX, PATH, ~/.code-analyzer/tools/jadx 순서로 찾고, 없으면 `fetch_jadx()` 로 받는다(요청했을 때만).
"""
from __future__ import annotations

import json
import os
import plistlib
import shutil
import struct
import subprocess
import urllib.request
import zipfile
from pathlib import Path

TOOLS = Path.home() / ".code-analyzer" / "tools"
JADX_RELEASE_API = "https://api.github.com/repos/skylot/jadx/releases/latest"
MAX_MEMBER = 600 * 1024 * 1024          # 압축 안 파일 하나의 상한
MAX_TOTAL = 6 * 1024 * 1024 * 1024      # 풀린 크기 합의 상한 (압축 폭탄 방지)
APP_EXT = (".apk", ".xapk", ".apks", ".apkm", ".aab", ".ipa")
ENT_MAGIC = b"\xfa\xde\x71\x71"         # 코드 서명 안의 entitlements 블롭 (XML plist)
MH_MAGIC = {b"\xcf\xfa\xed\xfe": "<", b"\xce\xfa\xed\xfe": "<", b"\xfe\xed\xfa\xcf": ">", b"\xfe\xed\xfa\xce": ">"}
FAT_MAGIC = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
LC_ENCRYPTION_INFO = (0x21, 0x2C)


# 앱에 함께 묶여 들어온 널리 쓰는 라이브러리의 패키지 (복원된 Java 의 대부분이 이것) — 분석기가 건너뛰는 vendor/ 로 옮긴다.
# 앱 자신의 패키지가 그 아래에 있으면 옮기지 않는다 (예: 앱 패키지가 com.android.x 일 때 com/android).
LIB_PACKAGES = (
    "android", "androidx", "kotlin", "kotlinx", "java", "javax", "dalvik", "dagger", "okhttp3", "okio", "retrofit2", "bolts", "butterknife",
    "com/google", "com/android", "com/squareup", "com/facebook", "com/fasterxml", "com/bumptech", "com/airbnb", "com/amazonaws",
    "com/microsoft", "com/crashlytics", "com/appsflyer", "com/adjust", "com/onesignal", "com/nimbusds", "com/jakewharton", "com/tencent",
    "com/unity3d", "com/segment", "com/mixpanel", "com/braze", "com/appboy", "com/kakao", "com/navercorp", "com/nhn", "com/zaxxer",
    "io/reactivex", "io/flutter", "io/grpc", "io/netty", "io/realm", "io/sentry", "io/jsonwebtoken", "io/branch", "io/ktor",
    "org/apache", "org/json", "org/intellij", "org/jetbrains", "org/slf4j", "org/bouncycastle", "org/spongycastle", "org/xmlpull",
    "org/joda", "org/greenrobot", "org/chromium", "org/conscrypt", "org/checkerframework", "org/koin", "org/kxml2", "org/w3c", "org/xml",
    "org/reactivestreams", "org/webrtc", "org/threeten", "org/objectweb", "org/codehaus", "org/yaml", "net/sqlcipher", "net/jcip",
    "timber", "rx", "junit", "org/junit", "org/hamcrest", "org/mockito", "defpackage/android",
)


def split_libraries(dest: Path, package: str) -> int:
    """sources/ 아래의 라이브러리 패키지를 vendor/java/ 로 옮긴다 → 옮긴 Java 파일 수."""
    src = dest / "sources"
    if not src.exists():
        return 0
    own = package.replace(".", "/")
    moved = 0
    for lib in LIB_PACKAGES:
        d = src.joinpath(*lib.split("/"))
        if not d.is_dir():
            continue
        if own and (own == lib or own.startswith(lib + "/")):
            continue                                    # 앱 패키지가 이 아래에 있다 — 통째로 옮기면 앱 코드까지 빠진다
        n = sum(1 for _ in d.rglob("*.java"))
        to = dest / "vendor" / "java" / lib
        to.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.move(str(d), str(to))
            moved += n
        except OSError:
            pass
    return moved


def split_locale_resources(dest: Path) -> int:
    """res/values-<언어·화면 한정자>/ 를 vendor/res/ 로 옮긴다 — 번역·화면별 값이라 같은 문자열이 수십 벌 반복된다. res/values/ 는 남긴다."""
    res = dest / "resources" / "res"
    if not res.is_dir():
        return 0
    n = 0
    for d in sorted(res.iterdir()):
        if d.is_dir() and d.name.startswith("values-"):
            to = dest / "vendor" / "res" / d.name
            to.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.move(str(d), str(to))
                n += 1
            except OSError:
                pass
    return n


class UnpackError(Exception):
    pass


def kind_of(path: Path) -> str:
    """파일 내용으로 종류를 정한다 → "apk" | "bundle"(apk 여러 개가 든 묶음) | "aab" | "ipa" | ""."""
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
    except (zipfile.BadZipFile, OSError):
        return ""
    low = [n.lower() for n in names]
    if any(n.startswith("payload/") and ".app/" in n for n in low):
        return "ipa"
    if "androidmanifest.xml" in low and any(n.startswith("classes") and n.endswith(".dex") for n in low):
        return "apk"
    if "base/manifest/androidmanifest.xml" in low:
        return "aab"
    if any(n.endswith(".apk") and "/" not in n for n in low):
        return "bundle"
    if "androidmanifest.xml" in low:
        return "apk"
    return ""


def safe_extract(z: zipfile.ZipFile, dest: Path, members=None) -> int:
    """압축을 dest 아래에만 푼다 (`..`·절대 경로·드라이브 문자는 건너뜀, 크기 상한). → 푼 파일 수"""
    base = dest.resolve()
    total = n = 0
    for info in (members if members is not None else z.infolist()):
        name = info.filename.replace("\\", "/")
        if info.is_dir() or not name or name.startswith("/") or ":" in name.split("/")[0]:
            continue
        parts = [p for p in name.split("/") if p not in ("", ".")]
        if ".." in parts:
            continue
        if info.file_size > MAX_MEMBER:
            continue
        total += info.file_size
        if total > MAX_TOTAL:
            raise UnpackError("풀린 크기가 상한을 넘습니다 (압축 폭탄일 수 있음)")
        out = base.joinpath(*parts)
        try:
            out.resolve().relative_to(base)
        except ValueError:
            continue
        out.parent.mkdir(parents=True, exist_ok=True)
        with z.open(info) as src, open(out, "wb") as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)
        n += 1
    return n


# ----------------------------------------------------------------------------- jadx
def find_jadx() -> str:
    """jadx 실행 파일 경로 (없으면 "")."""
    names = ("jadx.bat", "jadx") if os.name == "nt" else ("jadx",)
    env = os.environ.get("JADX")
    if env and Path(env).exists():
        return env
    for n in names:
        w = shutil.which(n)
        if w:
            return w
    for n in names:
        for p in sorted(TOOLS.glob(f"jadx*/bin/{n}"), reverse=True):
            return str(p)
    return ""


def fetch_jadx(log=print) -> str:
    """jadx 공식 배포본을 ~/.code-analyzer/tools/jadx 에 받는다 (GitHub 릴리스). → 실행 파일 경로"""
    req = urllib.request.Request(JADX_RELEASE_API, headers={"User-Agent": "code-analyzer", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        rel = json.load(r)
    asset = next((a for a in rel.get("assets") or [] if a["name"].startswith("jadx-") and a["name"].endswith(".zip")
                  and "gui" not in a["name"]), None)
    if not asset:
        raise UnpackError("jadx 배포 파일을 찾지 못했습니다")
    url = asset["browser_download_url"]
    if not url.startswith("https://github.com/skylot/jadx/releases/download/"):
        raise UnpackError("예상하지 못한 내려받기 주소입니다: " + url)
    TOOLS.mkdir(parents=True, exist_ok=True)
    zp = TOOLS / asset["name"]
    log(f"[app] jadx {rel.get('tag_name')} 내려받는 중 ({asset.get('size', 0) // 1_000_000}MB) …")
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "code-analyzer"}), timeout=600) as r, open(zp, "wb") as fh:
        shutil.copyfileobj(r, fh, 1024 * 1024)
    dest = TOOLS / "jadx"
    if dest.exists():
        shutil.rmtree(dest)
    with zipfile.ZipFile(zp) as z:
        safe_extract(z, dest)
    zp.unlink()
    for p in (dest / "bin").glob("jadx*"):
        try:
            p.chmod(0o755)
        except OSError:
            pass
    got = find_jadx()
    if not got:
        raise UnpackError("jadx 를 받았지만 실행 파일을 찾지 못했습니다")
    return got


def run_jadx(apk: Path, dest: Path, jadx: str, workers: int = 4, timeout: int = 3600, log=print) -> None:
    """apk → dest/sources(Java), dest/resources(AndroidManifest.xml·res·assets·lib). 일부 메서드 복원 실패는 정상이다(종료 코드 무시)."""
    cmd = [jadx, "-d", str(dest), "-j", str(max(1, workers)), "--show-bad-code", "--no-imports", "--log-level", "ERROR", str(apk)]
    if os.name == "nt" and jadx.lower().endswith(".bat"):
        cmd = ["cmd", "/c"] + cmd
    env = dict(os.environ)
    env.setdefault("JAVA_OPTS", "-Xmx4g")
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
    except FileNotFoundError as e:
        raise UnpackError(f"jadx 를 실행하지 못했습니다: {e}")
    except subprocess.TimeoutExpired:
        log(f"[app] jadx 가 {timeout}초 안에 끝나지 않아 멈췄습니다 — 그때까지 복원된 소스로 진행합니다")
        return
    if not (dest / "sources").exists() and not (dest / "resources").exists():
        tail = (p.stderr or p.stdout or b"").decode("utf-8", "replace")[-600:]
        raise UnpackError("jadx 가 아무것도 내놓지 않았습니다 (Java 11 이상이 필요합니다): " + tail)


# ----------------------------------------------------------------------------- Android
def unpack_apk(apk: Path, dest: Path, jadx: str, workers: int, log=print) -> dict:
    dest.mkdir(parents=True, exist_ok=True)
    run_jadx(apk, dest, jadx, workers, log=log)
    info = {"kind": "apk", "java_files": sum(1 for _ in (dest / "sources").rglob("*.java")) if (dest / "sources").exists() else 0}
    man = dest / "resources" / "AndroidManifest.xml"
    if man.exists():
        txt = man.read_text(encoding="utf-8", errors="replace")
        i = txt.find('package="')
        info["package"] = txt[i + 9:txt.find('"', i + 9)] if i != -1 else ""
    info["library_files"] = split_libraries(dest, info.get("package", ""))
    info["java_files"] -= info["library_files"]
    split_locale_resources(dest)
    hybrid = []
    assets = dest / "resources" / "assets"
    if (assets / "index.android.bundle").exists():
        head = (assets / "index.android.bundle").read_bytes()[:8]
        hybrid.append("React Native" + (" (Hermes 바이트코드 — JS 로 읽을 수 없음)" if head[:4] == b"\xc6\x1f\xbc\x03" else ""))
    if (assets / "www").exists():
        hybrid.append("Cordova/Capacitor (assets/www)")
    if (assets / "flutter_assets").exists():
        hybrid.append("Flutter (Dart 코드는 libapp.so 안 — 디컴파일하지 않음)")
    if any((dest / "resources").rglob("libmonodroid.so")) if (dest / "resources").exists() else False:
        hybrid.append("Xamarin/.NET (assemblies 는 디컴파일하지 않음)")
    info["frameworks"] = hybrid
    return info


def unpack_bundle(path: Path, dest: Path, jadx: str, workers: int, log=print) -> dict:
    """xapk/apks: 안의 apk 를 하나씩 푼다 (base 와 config 분할). aab 는 dex 와 리소스가 protobuf 라 jadx 에 그대로 넘긴다."""
    tmp = dest / "_apks"
    with zipfile.ZipFile(path) as z:
        safe_extract(z, tmp, [i for i in z.infolist() if i.filename.lower().endswith(".apk") and "/" not in i.filename])
    infos = []
    for apk in sorted(tmp.glob("*.apk"), key=lambda p: (-p.stat().st_size, p.name)):
        if kind_of(apk) != "apk":
            continue
        sub = dest / apk.stem
        try:
            infos.append({"apk": apk.name, **unpack_apk(apk, sub, jadx, workers, log)})
        except UnpackError as e:
            log(f"[app]   {apk.name}: {e}")
    shutil.rmtree(tmp, ignore_errors=True)
    if not infos:
        raise UnpackError("묶음 안에서 풀 수 있는 apk 를 찾지 못했습니다")
    return {"kind": "bundle", "parts": infos, "package": next((i.get("package") for i in infos if i.get("package")), ""),
            "java_files": sum(i.get("java_files", 0) for i in infos),
            "library_files": sum(i.get("library_files", 0) for i in infos), "frameworks": sorted({f for i in infos for f in i.get("frameworks", [])})}


# ----------------------------------------------------------------------------- iOS
def macho_slices(data: bytes) -> list[tuple[int, int]]:
    """Mach-O 조각의 (시작, 길이) 목록. fat 이면 아키텍처마다 하나."""
    if data[:4] in FAT_MAGIC:
        wide = data[:4] == FAT_MAGIC[1]
        n = struct.unpack(">I", data[4:8])[0]
        out = []
        for i in range(min(n, 16)):
            at = 8 + i * (32 if wide else 20)
            if at + (32 if wide else 20) > len(data):
                break
            off, size = (struct.unpack(">QQ", data[at + 8:at + 24]) if wide else struct.unpack(">II", data[at + 8:at + 16]))
            if 0 < off < len(data):
                out.append((off, min(size, len(data) - off)))
        return out
    return [(0, len(data))] if data[:4] in MH_MAGIC else []


def macho_encrypted(data: bytes) -> bool | None:
    """실행 파일이 FairPlay 로 암호화돼 있는가 (LC_ENCRYPTION_INFO 의 cryptid). Mach-O 가 아니면 None."""
    slices = macho_slices(data)
    if not slices:
        return None
    for off, size in slices:
        end_ = off + size
        en = MH_MAGIC.get(data[off:off + 4])
        if not en:
            continue
        is64 = data[off:off + 4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
        ncmds = struct.unpack(en + "I", data[off + 16:off + 20])[0]
        at = off + (32 if is64 else 28)
        for _ in range(min(ncmds, 4096)):
            if at + 8 > end_:
                break
            cmd, sz = struct.unpack(en + "II", data[at:at + 8])
            if sz < 8:
                break
            if cmd in LC_ENCRYPTION_INFO and at + 20 <= end_:
                if struct.unpack(en + "I", data[at + 16:at + 20])[0] != 0:
                    return True
            at += sz
    return False


def entitlements_of(data: bytes) -> bytes:
    """코드 서명에 들어 있는 entitlements(XML plist). 없으면 b""."""
    i = data.find(ENT_MAGIC)
    while i != -1:
        if i + 8 <= len(data):
            n = struct.unpack(">I", data[i + 4:i + 8])[0]
            body = data[i + 8:i + n] if 8 < n <= 1024 * 1024 else b""
            if body.lstrip().startswith(b"<?xml") or b"<plist" in body[:200]:
                return body
        i = data.find(ENT_MAGIC, i + 4)
    return b""


def plist_to_xml(p: Path) -> bool:
    """바이너리 plist 를 같은 자리의 XML plist 로 바꾼다 (글 규칙이 읽을 수 있게). 바꿨으면 True."""
    try:
        if p.stat().st_size > 8 * 1024 * 1024:
            return False
        raw = p.read_bytes()
        if not raw.startswith(b"bplist"):
            return False
        obj = plistlib.loads(raw)
        p.write_bytes(plistlib.dumps(obj, fmt=plistlib.FMT_XML, sort_keys=False))
        return True
    except Exception:
        return False


def unpack_ipa(ipa: Path, dest: Path, log=print) -> dict:
    with zipfile.ZipFile(ipa) as z:
        safe_extract(z, dest)
    apps = sorted((dest / "Payload").glob("*.app")) if (dest / "Payload").exists() else []
    if not apps:
        raise UnpackError("Payload/*.app 폴더가 없습니다")
    app = apps[0]
    info = {"kind": "ipa", "app": app.name, "frameworks": []}
    converted = sum(plist_to_xml(p) for p in dest.rglob("*.plist"))
    info["plists_converted"] = converted
    exe_name = ""
    ip = app / "Info.plist"
    if ip.exists():
        try:
            pl = plistlib.loads(ip.read_bytes())
            exe_name = str(pl.get("CFBundleExecutable") or "")
            info["package"] = str(pl.get("CFBundleIdentifier") or "")
            info["version"] = str(pl.get("CFBundleShortVersionString") or "")
            info["min_os"] = str(pl.get("MinimumOSVersion") or "")
        except Exception:
            pass
    exe = app / exe_name if exe_name else None
    if exe is not None and exe.is_file() and exe.stat().st_size <= 512 * 1024 * 1024:
        data = exe.read_bytes()
        info["encrypted"] = macho_encrypted(data)
        ent = entitlements_of(data)
        if ent:
            (app / "entitlements.plist").write_bytes(ent)       # 이름이 .plist 라 기존 plist 규칙이 본다
            info["entitlements"] = True
    if (app / "main.jsbundle").exists():
        head = (app / "main.jsbundle").read_bytes()[:4]
        info["frameworks"].append("React Native" + (" (Hermes 바이트코드 — JS 로 읽을 수 없음)" if head == b"\xc6\x1f\xbc\x03" else ""))
    if (app / "www").exists() or (app / "public").exists():
        info["frameworks"].append("Cordova/Capacitor (www)")
    if (app / "Frameworks" / "Flutter.framework").exists():
        info["frameworks"].append("Flutter (Dart 코드는 App.framework 안 — 디컴파일하지 않음)")
    return info


# ----------------------------------------------------------------------------- 공통
def safe_name(path: Path) -> str:
    stem = path.name
    for e in APP_EXT:
        if stem.lower().endswith(e):
            stem = stem[:-len(e)]
            break
    out = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in stem).strip("._")
    return out or "app"


def unpack(path: Path, root: Path, workers: int = 4, get_tools: bool = False, log=print) -> tuple[Path, dict]:
    """앱 파일 하나를 root/<이름>/ 아래에 푼다 → (푼 폴더, 요약). 이미 있으면 지우고 다시 푼다."""
    path = Path(path)
    if not path.is_file():
        raise UnpackError(f"파일이 없습니다: {path}")
    kind = kind_of(path)
    if not kind:
        raise UnpackError(f"apk·xapk·apks·aab·ipa 가 아닙니다: {path.name}")
    dest = Path(root) / safe_name(path)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    if kind == "ipa":
        info = unpack_ipa(path, dest, log)
    else:
        jadx = find_jadx()
        if not jadx and get_tools:
            jadx = fetch_jadx(log)
        if not jadx:
            raise UnpackError("jadx 가 없습니다. `--get-tools` 를 붙이면 받아 옵니다 (또는 PATH 에 jadx 를 두거나 환경변수 JADX 로 지정).")
        if not shutil.which("java") and not os.environ.get("JAVA_HOME"):
            raise UnpackError("Java(11 이상)가 없습니다 — jadx 실행에 필요합니다.")
        info = unpack_bundle(path, dest, jadx, workers, log) if kind == "bundle" else unpack_apk(path, dest, jadx, workers, log)
        if kind == "aab":
            info["kind"] = "aab"
    info["source"] = path.name
    (dest / "APP_UNPACK.json").write_text(json.dumps(info, ensure_ascii=False, indent=1), encoding="utf-8")
    return dest, info


def describe(info: dict) -> list[str]:
    """요약을 사람이 읽는 줄로. 분석이 닿지 못하는 부분을 숨기지 않는다."""
    out = []
    k = info.get("kind")
    if k in ("apk", "aab", "bundle"):
        out.append(f"Android {info.get('package') or ''} — 복원된 앱 Java 파일 {info.get('java_files', 0):,}개 "
                   f"(라이브러리 {info.get('library_files', 0):,}개는 vendor/ 로 옮겨 분석에서 뺌)")
        if not info.get("java_files"):
            out.append("  Java 코드가 복원되지 않았습니다 (난독화·패커로 dex 가 숨겨져 있을 수 있음) — 매니페스트·리소스·네이티브 점검만 됩니다")
    elif k == "ipa":
        out.append(f"iOS {info.get('package') or info.get('app') or ''} {info.get('version') or ''} — plist {info.get('plists_converted', 0)}개 변환")
        enc = info.get("encrypted")
        if enc:
            out.append("  실행 파일이 암호화돼 있습니다(App Store 원본) — 바이너리 문자열·심볼은 읽을 수 없습니다. 복호화된 ipa 가 필요합니다")
        out.append("  iOS 실행 파일(기계어)은 디컴파일하지 않습니다 — Info.plist·entitlements·내장 파일·웹 번들·바이너리 보호 기법만 봅니다")
    for f in info.get("frameworks") or []:
        out.append(f"  프레임워크: {f}")
    return out
