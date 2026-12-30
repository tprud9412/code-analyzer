"""모바일 앱 파일(.apk .xapk .apks .aab .ipa)을 분석할 수 있는 소스 폴더로 푼다.

  Android  jadx 로 dex → Java, 리소스(AndroidManifest.xml 포함)를 글로 복원한다. 네이티브 라이브러리(lib/*.so)와
           assets(웹뷰 페이지, React Native·Cordova 번들)는 그대로 둔다 → 기존 Java/JS 규칙·매니페스트 규칙·바이너리 점검이 본다.
  iOS      압축을 풀고, 바이너리 plist 를 XML 로 바꾸고, 실행 파일의 코드 서명에서 entitlements 를 꺼내고, 기계어를 Swift 꼴의 코드로 되짚는다(iosapp).
           App Store 에서 받은 그대로면 암호화돼 있어 읽을 수 없다 → 그 사실을 알린다.

앱 안의 것은 아무것도 실행하지 않는다. 압축 안의 경로는 대상 폴더 밖으로 나가지 못하게 확인한다.
jadx 는 외부 도구다: 환경변수 JADX, PATH, ~/.code-analyzer/tools, 이 도구의 vendor 순서로 찾는다. 없으면 vendor 에 넣어 둔 배포 파일(jadx-….zip)을 풀고, 그것도 없으면 github.com 에서 받는다(요청했을 때만).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import plistlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from xml.etree import ElementTree as ET

from . import appchecks, appnames, dexcalc, dxshield, iosapp, ktnote

TOOLS = Path.home() / ".code-analyzer" / "tools"
VENDOR = Path(__file__).resolve().parent.parent / "vendor"
LEAN = Path(__file__).resolve().parent / "jadxlean"
# jadx: 써 보고 확인한 판을 배포 주소에서 바로 받는다. 최신 판을 묻던 api.github.com 은 사내망에서 막힌 곳이 있고(403), 판이 바뀌면 옵션과 결과도 달라진다.
# 판을 올릴 때는 두 줄을 함께 바꾼다. 해시는 배포 페이지의 파일 이름 옆에 적혀 있다
JADX_URL = "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip"
JADX_SHA256 = "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3"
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
    "timber", "rx", "junit", "org/junit", "org/hamcrest", "org/mockito", "defpackage/android", "j$", "dagger", "javax", "coil", "coil3",
    "com/braze", "com/appsflyer", "com/journeyapps", "com/afollestad", "com/mikepenz", "org/jsoup", "com/auth0", "me/zhanghai",
    "hilt_aggregated_deps",                             # Hilt 가 빌드할 때 만드는 목록 (앱의 클래스마다 빈 클래스 하나)
    "_COROUTINE",                                       # 코틀린 코루틴이 오류 자취에 끼워 넣는 표식
)
GENERIC_SEG = {"com", "co", "kr", "net", "org", "io", "app", "apps", "android", "mobile", "www", "me", "dev", "jp", "cn", "us", "uk", "de"}


def strip_jadx(seg: str) -> str:
    """jadx 가 이름 충돌을 피하려고 앞에 붙인 pNNN 을 뗀다 (p536kotlin → kotlin, p198j$ → j$)."""
    return seg[4:] if len(seg) > 4 and seg[0] == "p" and seg[1:4].isdigit() else seg


def split_libraries(dest: Path, package: str) -> int:
    """sources/ 아래의 라이브러리 패키지를 vendor/java/ 로 옮긴다 → 옮긴 Java 파일 수."""
    src = dest / "sources"
    if not src.exists():
        return 0
    own = package.replace(".", "/")
    moved = 0
    tops: dict[str, list] = {}                          # 원래 이름 → 지금 폴더 이름들 (jadx 가 pNNN 을 붙였을 수 있다)
    for d in sorted(src.iterdir()):
        if d.is_dir():
            tops.setdefault(strip_jadx(d.name), []).append(d.name)
    todo = []
    for lib in LIB_PACKAGES:
        parts = lib.split("/")
        for top in tops.get(parts[0], []):
            todo.append((lib if top == parts[0] else "/".join([top] + parts[1:]), src.joinpath(top, *parts[1:])))
    for lib, d in todo:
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


def _jadx_pkg(seg: str) -> bool:
    """jadx 가 이름을 풀며 붙인 패키지 이름 모양인가 (p000a, p012bc)."""
    return len(seg) >= 5 and seg[0] == "p" and seg[1:4].isdigit() and seg[4:].isalpha()


def obf_placed(rel_parts: tuple) -> bool:
    """난독화로 이름이 짧아진 패키지 아래의 파일인가 (맨 위 패키지가 두 글자 이하이거나 jadx 가 풀어 준 이름)."""
    if len(rel_parts) < 2:
        return True                                     # 패키지 없는 클래스 (defpackage)
    top = rel_parts[0]
    return len(top) <= 2 or _jadx_pkg(top) or top == "defpackage"


def _refs(text: str, known: set) -> set:
    """소스 글에서 알려진 클래스 전체 이름을 찾는다 (--no-imports 라 참조가 전부 전체 이름으로 적혀 있다)."""
    out = set()
    i, n = 0, len(text)
    ok = _IDCH
    while i < n:
        if text[i] not in ok:
            i += 1
            continue
        j = i
        while j < n and (text[j] in ok or text[j] == "."):
            j += 1
        tok = text[i:j]
        i = j
        if "." not in tok:
            continue
        tok = tok.strip(".")
        while tok:
            if tok in known:
                out.add(tok)
                break
            k = tok.rfind(".")
            if k == -1:
                break
            tok = tok[:k]
    return out


_IDCH = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")


def split_obfuscated_libraries(dest: Path, anchors: set) -> tuple[int, int]:
    """이름이 난독화된 패키지(a/, b/, p000a/ …)에는 라이브러리와 앱 코드가 섞여 있다. 클래스 이름으로는 못 가르므로 패키지 단위로 가른다.
    난독화는 원래 패키지 나무를 그대로 본뜬다 (com.회사.앱 → c.b.a, com.google → c.c, androidx → b). 그래서:
      - 이름이 남은 앱 클래스(매니페스트의 컴포넌트 등)를 직접 참조하는 클래스가 있는 패키지는 앱 패키지다 (화면에 딸린 람다·어댑터가 여기 있다).
      - 그 패키지와 부모(깊이 2 이상)를 같이 쓰는 패키지도 앱 쪽이다 (com.회사.* 의 다른 모듈).
      - 나머지 난독화 패키지는 라이브러리로 보고 vendor/java/_obf/ 로 옮긴다.
    모두 한 패키지로 뭉개 놓은 앱(-repackageclasses)은 근거가 그 패키지에 생기므로 옮기지 않는다 — 모르면 남긴다.
    anchors: 매니페스트에 적힌 클래스(어디에 있든 앱 코드). → (남긴 수, 옮긴 수)"""
    src = dest / "sources"
    if not src.is_dir():
        return 0, 0
    files = {}
    for p in sorted(src.rglob("*.java")):
        rel = p.relative_to(src)
        files[".".join(rel.with_suffix("").parts)] = (p, rel)
    alias = {}                                          # jadx 가 바꾸기 전 이름 → 지금 이름 (매니페스트는 옛 이름을 쓴다)
    texts = {}
    for c, (p, rel) in files.items():
        try:
            txt = p.read_text(encoding="utf-8", errors="replace") if p.stat().st_size < 3_000_000 else ""
        except OSError:
            txt = ""
        texts[c] = txt
        i = txt.find("renamed from: ", 0, 4000)
        if i != -1:
            old = txt[i + 14:txt.find(" */", i)].strip()
            if "." in old:
                alias[old] = c
    anchors = set(anchors) | {alias[a] for a in anchors if a in alias}
    cand = {c for c, (p, rel) in files.items() if obf_placed(rel.parts) and c not in anchors}
    if len(cand) < 20:
        return 0, 0
    named = set(files) - cand
    # 리소스 번호 클래스(R)는 빌드가 하나로 합쳐 라이브러리도 앱의 R 을 참조한다 → 앱 코드를 안다는 근거가 못 된다
    targets = {c for c in named if c.rsplit(".", 1)[-1].split("$")[0] not in ("R", "BuildConfig")}
    pkg = lambda c: c.rsplit(".", 1)[0] if "." in c else ""
    app_pkgs = {pkg(c) for c in anchors if c in files and obf_placed(files[c][1].parts)}
    for c in cand:
        if pkg(c) not in app_pkgs and _refs(texts[c], targets):
            app_pkgs.add(pkg(c))
    parents = {p.rsplit(".", 1)[0] for p in app_pkgs if p.count(".") >= 2}

    def is_app(c: str) -> bool:
        p = pkg(c)
        if p in app_pkgs:
            return True
        return any(p == par or p.startswith(par + ".") for par in parents)

    kept = moved = 0
    for c in cand:
        if is_app(c):
            kept += 1
            continue
        p, rel = files[c]
        to = dest / "vendor" / "java" / "_obf" / rel
        to.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.move(str(p), str(to))
            moved += 1
        except OSError:
            pass
    return kept, moved


def drop_empty(top: Path) -> None:
    """라이브러리를 vendor/ 로 옮기고 남은 빈 폴더를 지운다"""
    for d, _dirs, files in os.walk(top, topdown=False):
        if not files and Path(d) != top:
            with contextlib.suppress(OSError):                  # 아래에 남은 것이 있으면 지워지지 않는다
                os.rmdir(d)


# 패커·보호 솔루션: dex 를 암호화해 두고 실행 때 푼다 → 정적으로는 껍데기만 보인다 (네이티브 라이브러리 이름으로 알아본다)
PACKERS = (
    ("libjiagu", "360 Jiagu"), ("libshella", "Tencent Legu"), ("libshell-super", "Tencent Legu"), ("libtup.so", "Tencent Legu"),
    ("libsecexe", "Bangcle/SecNeo"), ("libsecmain", "Bangcle/SecNeo"), ("libdexhelper", "SecNeo"), ("libexec.so", "Ijiami"), ("libexecmain", "Ijiami"),
    ("libbaiduprotect", "Baidu"), ("libnqshield", "NQ Shield"), ("libmobisec", "Alibaba"), ("libsgmain", "Alibaba"), ("libprotectclass", "Qihoo"),
    ("libdexprotector", "DexProtector"), ("libdpboot", "DexProtector"), ("libcovault", "AppSealing"), ("libappsealing", "AppSealing"),
    ("libappsuit", "AppSuit (Stealien)"), ("libliapp", "LIAPP (Lockin)"), ("liblockincomp", "LIAPP (Lockin)"), ("libnsaferonly", "NSHC"),
    ("libdroidx", "Droid-X (NSHC)"), ("libdxbase", dxshield.FAMILY + " (NSHC)"), ("libdxshield", "DxShield (NSHC)"), ("libixshield", "IxShield (NSHC)"), ("libarxan", "Arxan"), ("libshield.so", "Promon Shield"),
    ("libpromon", "Promon Shield"), ("libmfsec", "Fasoo/mVaccine"), ("libexsecure", "Everspin"), ("libeversafe", "Everspin Eversafe"),
    ("libapkprotect", "APKProtect"), ("libkonyjsvm", "Kony"), ("libtosprotection", "Tencent"), ("libnesec", "NetEase"), ("libkwscmm", "Kiwi"),
    ("libcodeguard", "CodeGuard"), ("libvguard", "V-Guard"), ("libaegis", "Aegis"), ("libnprotect", "nProtect"),
)


def hidden_dex(apk: Path, tmp: Path) -> tuple[list[Path], list[str], list[str]]:
    """classes*.dex 가 아닌 곳(assets 등)에 넣어 둔 dex — 실행 중에 따로 불러오는 코드다. jadx 는 이것을 스스로 풀지 않으므로 꺼내서 함께 넘긴다.
    → (jadx 에 따로 넘길 dex 파일들, 이름이 .dex 인데 dex 가 아닌 것 = 암호화됐을 가능성, 숨겨 둔 dex 의 apk 안 경로)"""
    out, odd, names = [], [], []
    try:
        with zipfile.ZipFile(apk) as z:
            for i in z.infolist():
                n = i.filename
                low = n.lower()
                if i.is_dir() or i.file_size < 112 or i.file_size > MAX_MEMBER or ("/" not in n and low.startswith("classes")) or appnames.is_dex(n):
                    continue
                if not low.endswith((".dex", ".jar", ".dat", ".bin", ".odex")) and not n.rsplit("/", 1)[-1].startswith("."):
                    continue
                with z.open(i) as fh:
                    head = fh.read(8)
                if head[:4] == b"dex" + bytes([10]) and low.endswith(".dex"):
                    names.append(n)                     # 이름이 .dex 면 jadx 가 apk 안에서 스스로 찾는다 (체크섬 검사만 꺼 주면 됨)
                elif head[:4] == b"dex" + bytes([10]):
                    tmp.mkdir(parents=True, exist_ok=True)
                    to = tmp / ("hidden%d_%s.dex" % (len(out), "".join(ch if ch.isalnum() else "_" for ch in n.rsplit("/", 1)[-1])[:40]))
                    with z.open(i) as src, open(to, "wb") as dst:
                        shutil.copyfileobj(src, dst, 1024 * 1024)
                    out.append(to)
                    names.append(n)
                elif low.endswith(".dex"):
                    odd.append(n)
    except (zipfile.BadZipFile, OSError):
        pass
    return out, odd, names


def detect_packer(apk: Path) -> list[str]:
    try:
        with zipfile.ZipFile(apk) as z:
            names = [n.lower() for n in z.namelist()]
    except (zipfile.BadZipFile, OSError):
        return []
    found = []
    for n in names:
        base = n.rsplit("/", 1)[-1]
        for key, label in PACKERS:
            if base.startswith(key.replace(".so", "")) and base.endswith(".so") and label not in found:
                found.append(label)
    return found


def split_third_party(dest: Path, package: str) -> dict[str, int]:
    """이름이 그대로 남은 패키지 중 앱의 것이 아닌 것(목록에 없는 SDK·보안 모듈·차트 라이브러리 …)을 vendor/java/ 로 옮긴다. → {패키지 뿌리: 파일 수}
    패키지 뿌리(앞 두 마디, 예: com.scichart)마다:
      - 앱 패키지와 이름 마디를 같이 쓰면 앱의 것 (com.corp.shop ↔ com.shop.chart)
      - 앱의 것을 참조하는 파일이 하나라도 있으면 앱의 것 (라이브러리는 앱을 모른다. 합쳐진 R 은 근거에서 뺀다)
      - 둘 다 아니면 제3자 코드
    옮긴 것은 결과 요약에 이름과 수를 적는다 — 잘못 옮겨졌으면 거기서 보인다."""
    src = dest / "sources"
    if not src.is_dir() or not package:
        return {}
    own_tokens = {t for t in package.lower().split(".") if t not in GENERIC_SEG and len(t) > 2}
    roots: dict[str, list] = {}
    for p in sorted(src.rglob("*.java")):
        rel = p.relative_to(src)
        if obf_placed(rel.parts) or len(rel.parts) < 3:
            continue
        roots.setdefault("/".join(rel.parts[:2]), []).append(p)

    def mine(root: str) -> bool:
        segs = {strip_jadx(x).lower() for x in root.split("/")}
        return bool(segs & own_tokens) or any(t in s for s in segs for t in own_tokens if len(t) >= 5)

    app_roots = [r for r in roots if mine(r)]
    if not app_roots:
        return {}
    marks = tuple(r.replace("/", ".") + "." for r in app_roots)
    moved: dict[str, int] = {}
    for root, files in roots.items():
        if root in app_roots:
            continue
        knowing = 0
        need = max(2, len(files) // 50)                 # 파일의 2% 이상(최소 2개)이 앱을 참조해야 앱의 것으로 본다 —
        for p in files:                                 # 빌드 최적화가 앱의 상수 클래스 참조를 라이브러리 안에 한두 군데 심어 놓는다
            try:
                txt = p.read_text(encoding="utf-8", errors="replace") if p.stat().st_size < 3_000_000 else ""
            except OSError:
                continue
            hit = False
            for m in marks:
                i = txt.find(m)
                while i != -1 and not hit:
                    tail = txt[i + len(m):i + len(m) + 80]
                    cls = tail.split("(")[0].split(" ")[0].split(";")[0]
                    if not (cls.startswith(("R.", "R$", "BuildConfig")) or ".R." in cls or cls.endswith(".R")
                            or "$$ExternalSynthetic" in cls or ".apk:" in cls or cls.endswith(".apk")
                            or (i > 0 and txt[i - 1] in "/" + chr(92))):
                        hit = True                      # (x.apk:assets/y.jar:… 는 jadx 의 출처 주석, $$ExternalSynthetic… 은 빌드가 묶어 둔 합성 클래스)
                    i = txt.find(m, i + 1)
                if hit:
                    break
            knowing += hit
            if knowing >= need:
                break
        if knowing >= need:
            continue
        to = dest / "vendor" / "java" / root
        to.parent.mkdir(parents=True, exist_ok=True)
        try:
            if to.exists():
                continue
            shutil.move(str(src / root), str(to))
            moved[root.replace("/", ".")] = len(files)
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


class NoMemory(UnpackError):
    """앱을 읽어 들일 메모리조차 모자라다"""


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
    for d in (TOOLS, VENDOR):
        for n in names:
            for p in sorted(d.glob(f"jadx*/bin/{n}"), reverse=True):
                return str(p)
    return ""


def _official(p: Path) -> bool:
    """정해 둔 그 배포 파일인가. 받다 만 것 · 다른 판 · 보안 장비가 대신 보낸 안내 페이지가 아닌가"""
    h = hashlib.sha256()
    try:
        with open(p, "rb") as fh:
            while b := fh.read(1024 * 1024):
                h.update(b)
    except OSError:
        return False
    return h.hexdigest() == JADX_SHA256


def jadx_zip() -> Path | None:
    """넣어 둔 jadx 배포 파일 (없으면 None). 내려받기 폴더는 뒤지지 않는다: 맥은 그때마다 접근을 허용할지 묻는 창을 띄운다"""
    return next((p for d in (VENDOR, TOOLS) for p in sorted(d.glob("jadx*.zip")) if _official(p)), None)


def _by_hand() -> str:
    """인터넷이 막힌 곳에서 하는 법"""
    odd = next((p for d in (VENDOR, TOOLS) for p in sorted(d.glob("jadx*.zip"))), None)
    return f"브라우저로 {JADX_URL} 을 받아 {VENDOR} 폴더에 두면 인터넷 없이 씁니다" + (f". 지금 있는 {odd} 는 이 파일이 아니거나 깨져서 쓰지 않았습니다" if odd else "")


def _download_jadx(to: Path, log=print) -> None:
    """github.com → 파일 서버(githubusercontent.com). 막히면 어디서 막혔는지와 손으로 받아 두는 법을 알린다"""
    import requests
    from . import net
    log(f"[app] jadx 를 내려받는 중 (71MB): {JADX_URL}")
    try:
        with net.session().get(JADX_URL, stream=True, timeout=(20, 120)) as r, open(to, "wb") as fh:
            for b in r.iter_content(1024 * 1024):
                fh.write(b)
            why = "" if r.ok else f"{net.host_of(r.url)} 가 파일을 주지 않습니다({r.status_code})"
    except requests.RequestException as e:
        why = net.why(e, getattr(e.request, "url", "") or JADX_URL, "회사 PC 라면 보안 장비가 끼어든 것일 수 있습니다", inside=False)
    if not why and not _official(to):
        why = "받은 파일이 공식 배포본과 다릅니다. 중간에 끊겼거나 보안 장비가 다른 내용을 보냈을 수 있습니다"
    if why:
        raise UnpackError(f"jadx 를 받지 못했습니다. {why}. {_by_hand()}")


def fetch_jadx(log=print) -> str:
    """jadx 공식 배포본을 ~/.code-analyzer/tools/jadx 에 푼다 → 실행 파일 경로. 넣어 둔 파일이 있으면 그것을 쓰고, 없으면 내려받는다"""
    dest, part = TOOLS / "jadx", TOOLS / "jadx.part"
    TOOLS.mkdir(parents=True, exist_ok=True)
    zp = jadx_zip()
    try:
        if zp:
            log(f"[app] 넣어 둔 jadx 를 씁니다: {zp}")
        else:
            _download_jadx(part, log)
        shutil.rmtree(dest, ignore_errors=True)
        with zipfile.ZipFile(zp or part) as z:                   # 실행 파일(bin)은 맨 나중에: 풀다 끊기면 다음에 "없음" 으로 보고 다시 푼다
            safe_extract(z, dest, sorted(z.infolist(), key=lambda i: i.filename.startswith("bin/")))
    finally:
        part.unlink(missing_ok=True)
    for p in (dest / "bin").glob("jadx*"):
        try:
            p.chmod(0o755)
        except OSError:
            pass
    return str(dest / "bin" / ("jadx.bat" if os.name == "nt" else "jadx"))


BREW = ("/opt/homebrew/opt", "/usr/local/opt")


def java_env() -> dict | None:
    """jadx 를 부를 때 더할 환경변수. 자바가 없으면 None.
    맥의 /usr/bin/java 는 자바가 없어도 늘 있는 껍데기이고, Homebrew 로 깐 자바는 거기에 이어지지 않는다 → 직접 찾아 JAVA_HOME 으로 넘긴다"""
    if os.environ.get("JAVA_HOME"):
        return {}
    java = shutil.which("java")
    if sys.platform != "darwin":
        return {} if java else None
    try:
        r = subprocess.run(["/usr/libexec/java_home", "-v", "11+"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
        if r.returncode == 0 and (Path(r.stdout.strip()) / "bin" / "java").is_file():
            return {"JAVA_HOME": r.stdout.strip()}
    except (OSError, subprocess.SubprocessError):
        pass
    for base in BREW:
        for d in sorted(Path(base).glob("openjdk*"), reverse=True):
            if (d / "bin" / "java").is_file():
                return {"JAVA_HOME": str(d)}
    return {} if java and java != "/usr/bin/java" else None


def lean_java(jadx: str, heap_mb: int, env: dict, keep: Path | None = None) -> list[str]:
    """jadx 를 적은 메모리로 끝까지 돌리는 JadxLean 을 부르는 명령의 앞부분. jadx 의 jar 가 있는 곳을 모르면 []. keep: 짧지만 본디 그 이름인 꾸러미를 적은 파일"""
    home = Path(shutil.which(jadx) or jadx).resolve().parent.parent
    lib = next((d for d in (home / "lib", home / "libexec" / "lib") if any(d.glob("jadx*.jar"))), None)        # 뒤의 것은 Homebrew
    if not lib:
        return []
    java = env.get("JAVA_HOME") and shutil.which("java", path=str(Path(env["JAVA_HOME"]) / "bin")) or "java"
    # 사용자가 JAVA_OPTS 를 정했으면 그것만 따른다. 새로 만든 것을 두는 자리(-Xmn)를 작게 잡아야 오래 남는 앱의 뼈대가 들어갈 자리가 넓다
    memory = shlex.split(env["JAVA_OPTS"]) if env.get("JAVA_OPTS") else ["-XX:+UseParallelGC", f"-Xmx{heap_mb}m", f"-Xmn{heap_mb // 8}m"]
    # -Xss: 식이 깊은 메서드는 스택 1MB 를 넘겨 풀리지 않는다
    return [java, "-XX:+IgnoreUnrecognizedVMOptions", "-Djdk.util.zip.disableZip64ExtraFieldValidation=true", "-Xss4m", *memory, *([f"-Djadxlean.keep={keep}"] if keep else []), "-cp", os.pathsep.join((str(lib / "*"), str(LEAN))), "JadxLean"]


@contextlib.contextmanager
def telling(at: Path, log, every: float = 30):
    """푸는 동안 어디까지 했는지 알린다 (JadxLean 이 at 에 적는다). 큰 앱은 몇 분씩 걸리는데 아무 말이 없으면 멈춘 줄 안다"""
    ended, start = threading.Event(), time.monotonic()

    def tell() -> None:
        while not ended.wait(every):
            try:
                done, total = map(int, at.read_text().split())
                log(f"[app]     {done:,}/{total:,} 클래스")
            except (OSError, ValueError):                  # 앱을 읽는 중이거나, 막 적는 참이거나, 적지 않는 jadx
                log(f"[app]     푸는 중 ({time.monotonic() - start:.0f}초)")

    t = threading.Thread(target=tell, daemon=True)
    t.start()
    try:
        yield
    finally:
        ended.set()
        t.join()
        at.unlink(missing_ok=True)


def lean_result(log_file: Path) -> tuple[int, int, dict] | None:
    """JadxLean 이 끝에 적은 것 → (푼 클래스, 전체, {못 푼 클래스: 까닭}). 끝까지 가지 못했으면 None. 메모리가 모자라 앱을 읽지도 못했으면 NoMemory"""
    with open(log_file, "rb") as fh:
        fh.seek(max(0, log_file.stat().st_size - 4_000_000))
        tail = fh.read().decode("utf-8", "replace")
    rows = [r.split(" ", 3) for r in tail.splitlines() if r.startswith("JadxLean ")]
    total = next((r for r in rows if len(r) == 3 and r[1].isdigit()), None)
    if total:
        return int(total[1]), int(total[2]), {r[2]: r[3] for r in rows if len(r) == 4 and r[1] == "left"}
    if any(x in tail for x in ("OutOfMemoryError", "Could not reserve enough space", "insufficient memory for the Java")):
        raise NoMemory("메모리가 모자라 앱을 읽지 못했습니다. 다른 프로그램을 닫고 다시 실행하세요")
    return None


def run_jadx(apk: Path, dest: Path, jadx: str, workers: int = 4, timeout: int = 7200, log=print, deobf: bool = False, extra=(),
             no_res: bool = False, heap_mb: int = 4096, no_src: bool = False, table: Path | None = None, clues: bool = False, keep: Path | None = None) -> tuple[int, int, dict]:
    """apk → dest/sources(Java), dest/resources(AndroidManifest.xml·res·assets·lib). 일부 메서드 복원 실패는 정상이다(종료 코드 무시).
    → (푼 클래스, 전체, {못 푼 클래스: 까닭}). 보조 프로그램을 쓸 수 없는 jadx 면 그 수를 알 수 없어 (0, 0, {})
    deobf: 난독화로 짧아진 이름(a, b, c …)을 앱 전체에서 겹치지 않는 이름으로 바꾼다 (C0123a, m45a, f67b — 원래 이름은 주석으로 남음).
           같은 이름이 수백 번 겹치면 호출 관계를 이름으로 이을 수 없기 때문이다. 소스 파일 이름·Kotlin 메타데이터에 남은 진짜 이름이 있으면 그것을 쓴다.
    table: 원래 이름으로 되돌릴 이름표. 앱을 만든 쪽의 대응표(appnames.tiny)나 앱에 남은 단서(nameclues)로 만든 것.
    clues: 단서로 만든 표다 → jadx 의 이름 짐작은 끈다. 소스 파일 이름으로 짓는 클래스 이름은 다섯에 하나, 꺼내는 메서드 이름은 isX 꼴이 모두 틀렸다."""
    # verify-checksum=no: 도구를 막으려고 dex 머리의 체크섬을 일부러 틀리게 해 둔 파일도 읽는다 (실행 환경은 이 값을 보지 않는다)
    cmd = ["-d", str(dest), "-j", str(max(1, workers)), "--show-bad-code", "--no-imports", "--log-level", "ERROR",
           "-Pdex-input.verify-checksum=no",
           # 숫자·문자열을 "값이 같은 아무 상수 필드"로 바꿔 적지 않게 한다: 라이브러리 코드에 앱의 상수 이름이 박혀서
           # (38 → CustomAlertDialog.TYPE_NO_DOT38) 없는 참조가 생기고, 읽는 사람도 틀린 뜻으로 읽는다
           "--no-replace-consts"]
    if deobf:
        cmd += ["--deobf", "--deobf-cfg-file-mode", "ignore", "--use-source-name-as-class-name-alias", "never" if clues else "if-better"]
        cmd.append("-Pkotlin-metadata.getters=no" if clues else "-Pkotlin-smap.class-alias-source-dbg=yes")   # smap: Kotlin 디버그 정보에 남은 원래 클래스 이름을 쓴다
    else:       # 필드를 꺼내는 메서드에 이름을 새로 짓지 않게 한다: 이름이 남은 앱에서는 맞는 이름(okio 의 timeout)이 틀린 이름(getThis$0)으로 바뀐다
        cmd.append("-Pkotlin-metadata.getters=no")
    if table:
        cmd += ["--mappings-path", str(table)]
    if no_res:
        cmd.append("--no-res")
    if no_src:
        cmd.append("--no-src")
    cmd.append(str(apk))
    cmd += [str(x) for x in extra]
    env = {**os.environ, **(java_env() or {})}
    lean = lean_java(jadx, heap_mb, env, keep)
    env.setdefault("JAVA_OPTS", f"-Xmx{max(1024, heap_mb)}m")
    dest.mkdir(parents=True, exist_ok=True)
    for start in (lean, ["cmd", "/c", jadx] if os.name == "nt" and jadx.lower().endswith(".bat") else [jadx]):
        if not start:
            continue
        try:
            with open(dest / "jadx.log", "wb") as lf, telling(dest / "jadx.at", log):       # 큰 앱은 오류 줄이 수만 개다 — 메모리에 쌓지 않고 파일로
                subprocess.run(start + cmd, stdout=lf, stderr=subprocess.STDOUT, timeout=timeout, env=env)
        except FileNotFoundError as e:
            raise UnpackError(f"jadx 를 실행하지 못했습니다: {e}")
        except subprocess.TimeoutExpired:
            log(f"[app] jadx 가 {timeout}초 안에 끝나지 않아 멈췄습니다 — 그때까지 복원된 소스로 진행합니다")
            break
        if start is lean and (got := lean_result(dest / "jadx.log")):
            return got                                      # 아니면 안쪽이 다른 판의 jadx: 명령줄 그대로 돌린다
    if not (dest / "sources").exists() and not (dest / "resources").exists():
        try:
            tail = (dest / "jadx.log").read_bytes()[-600:].decode("utf-8", "replace")
        except OSError:
            tail = ""
        raise UnpackError("jadx 가 아무것도 내놓지 않았습니다 (Java 11 이상이 필요합니다): " + tail)
    return 0, 0, {}


# ----------------------------------------------------------------------------- Android
def ram_mb(free: bool = False) -> int:
    """이 컴퓨터의 전체 메모리(MB), free=True 면 지금 비어 있는 메모리. 알 수 없으면 8192."""
    try:
        if os.name == "nt":
            import ctypes

            class MS(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            m = MS()
            m.dwLength = ctypes.sizeof(MS)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
                return int((m.ullAvailPhys if free else m.ullTotalPhys) // (1024 * 1024))
        elif free and sys.platform == "darwin":         # 맥에는 SC_AVPHYS_PAGES 가 없다
            t = subprocess.run(["/usr/bin/vm_stat"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5).stdout
            return vm_stat_free(t) // (1024 * 1024)
        elif free and os.path.exists("/proc/meminfo"):  # 빈 쪽만 세면 바로 비울 수 있는 파일 캐시가 빠진다
            return int(Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0]) // 1024
        else:
            return int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_AVPHYS_PAGES" if free else "SC_PHYS_PAGES") // (1024 * 1024))
    except (OSError, ValueError, IndexError, AttributeError, subprocess.SubprocessError):
        pass
    return 8192


def vm_stat_free(text: str) -> int:
    """vm_stat 출력 → 지금 쓸 수 있는 바이트 (빈 것 + 바로 비울 수 있는 것)"""
    head, *rows = text.strip().splitlines()
    size = int(head.split("page size of ")[1].split()[0])
    got = {k.strip(): int(v.strip().rstrip(".")) for k, _, v in (r.partition(":") for r in rows) if v.strip().rstrip(".").isdigit()}
    return size * sum(got[f"Pages {k}"] for k in ("free", "inactive", "speculative") if f"Pages {k}" in got)


def jadx_heap_mb(apk: Path) -> tuple[int, int]:
    """jadx 에 줄 힙 크기(MB)와 dex 크기 합(MB). dex 1MB 에 70MB 면 앱을 통째로 올려 두고 풀 수 있다(최소 4GB). 전체 메모리의 60% 와,
    지금 비어 있는 메모리에서 1.5GB 를 남긴 값은 넘지 않는다 (전체의 60% 를 잡았다가 다른 프로그램과 겹쳐 기기 메모리가 바닥난 적이 있다).
    모자라면 JadxLean 이 내려놓아 가며 풀지만, 앱을 읽어 들일 만큼은 있어야 한다: dex 100MB 앱은 읽는 데 1.2GB, 끝까지 2.9GB 면 막힘이 없었다."""
    total = 0
    try:
        with zipfile.ZipFile(apk) as z:
            total = sum(i.file_size for i in z.infolist() if i.filename.lower().endswith(".dex"))
    except (zipfile.BadZipFile, OSError):
        pass
    dex_mb = total // (1024 * 1024)
    most = ram_mb() * 6 // 10
    cap = max(2048, min(most, max(ram_mb(free=True) - 1536, 300 + dex_mb * 26)))
    return min(max(4096, dex_mb * 70), cap), dex_mb


def run_grouped(apk: Path, dest: Path, jadx: str, workers: int, heap: int, extra=(), log=print, table: Path | None = None) -> tuple[int, int, dict]:
    """dex 가 너무 커서 한 번에 읽어 들일 힙도 없을 때: 리소스는 한 번에 풀고, dex 는 힙에 들어가는 묶음으로 나눠 풀어 합친다. 돌려주는 것은 run_jadx 와 같다
    이름을 바꾸지 않는 복원에만 쓴다 (묶음마다 풀어 준 이름이 달라지면 같은 클래스가 두 이름으로 생긴다)."""
    def num(n: str) -> int:
        d = "".join(ch for ch in n if ch.isdigit())
        return int(d) if d else 1
    tmp = dest / "_dex"
    tmp.mkdir(parents=True, exist_ok=True)
    files = []
    with zipfile.ZipFile(apk) as z:
        for i in sorted(z.infolist(), key=lambda i: num(i.filename)):
            n = i.filename
            if not appnames.is_dex(n) or i.file_size > MAX_MEMBER:
                continue
            to = tmp / n.replace("/", "_")
            with z.open(i) as src, open(to, "wb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
            files.append((to, i.file_size))
    limit = max(1, heap // 26) * 1024 * 1024
    groups, cur, size = [], [], 0
    for f, sz in files:
        if cur and size + sz > limit:
            groups.append(cur)
            cur, size = [], 0
        cur.append(f)
        size += sz
    if cur:
        groups.append(cur)
    if extra and groups:
        groups[-1] += [Path(x) for x in extra]
    log(f"[app]   dex 가 커서({sum(sz for _, sz in files) // (1024 * 1024)}MB) 한 번에 풀 메모리가 없습니다 — {len(groups)}묶음으로 나눠 풉니다")
    done, total, left = 0, 0, {}
    try:
        run_jadx(apk, dest, jadx, workers, log=log, heap_mb=heap, no_src=True)
    except NoMemory:
        log("[app]   메모리가 모자라 리소스와 매니페스트를 풀지 못했습니다")
    (dest / "sources").mkdir(parents=True, exist_ok=True)
    for gi, g in enumerate(groups):
        work = dest / "_grp" / str(gi)
        try:
            got = run_jadx(g[0], work, jadx, workers, log=log, extra=g[1:], heap_mb=heap, no_res=True, table=table)
            done, total, left = done + got[0], total + got[1], {**left, **got[2]}
        except UnpackError as e:
            log(f"[app]   묶음 {gi + 1} 실패: {e}")
            continue
        base = work / "sources"
        if base.is_dir():
            for p in base.rglob("*.java"):
                to = dest / "sources" / p.relative_to(base)
                if not to.exists():
                    to.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(p), str(to))
        shutil.rmtree(work, ignore_errors=True)
    shutil.rmtree(dest / "_grp", ignore_errors=True)
    shutil.rmtree(tmp, ignore_errors=True)
    return done, total, left


def open_once(base: Path) -> None:
    """방금 쓴 소스를 여럿이 함께 한 번씩 연다. 백신은 새 파일을 처음 열 때 검사하는데, 뒤 단계가 하나씩 열면 그 시간이 그대로 쌓인다
    (이 검사가 있는 PC 에서 파일 3만 개를 하나씩 열면 7분, 함께 열면 1분. 두 번째부터는 바로 열린다)"""
    def look(p: Path) -> None:
        try:
            p.read_bytes()
        except OSError:
            pass
    with ThreadPoolExecutor(16) as ex:
        for _ in ex.map(look, (p for p in base.rglob("*") if p.suffix.lower() in (".java", ".xml", ".json", ".js", ".html", ".properties", ".txt"))):
            pass


def dex_classes(data: bytes, limit: int = 400_000) -> list[str]:
    """dex 에 정의된 클래스 이름들 (com.x.Y$Z). 형식이 어긋나면 읽은 데까지만."""
    out = []
    try:
        if data[:4] != b"dex" + bytes([10]) or len(data) < 0x70:
            return out
        ssz, soff = struct.unpack("<II", data[0x38:0x40])
        tsz, toff = struct.unpack("<II", data[0x40:0x48])
        csz, coff = struct.unpack("<II", data[0x60:0x68])
        n = len(data)
        for i in range(min(csz, limit)):
            ci = struct.unpack("<I", data[coff + 32 * i:coff + 32 * i + 4])[0]
            if ci >= tsz:
                continue
            si = struct.unpack("<I", data[toff + 4 * ci:toff + 4 * ci + 4])[0]
            if si >= ssz:
                continue
            o = struct.unpack("<I", data[soff + 4 * si:soff + 4 * si + 4])[0]
            while o < n and data[o] & 0x80:             # 길이(uleb128) 건너뜀
                o += 1
            o += 1
            e = data.find(b"\x00", o, o + 600)
            if e == -1:
                continue
            name = data[o:e].decode("utf-8", "replace")
            if name.startswith("L") and name.endswith(";"):
                out.append(name[1:-1].replace("/", "."))
    except (struct.error, IndexError):
        pass
    return out


def apk_dex_classes(apk: Path) -> dict[str, str]:
    """apk · aab 의 classes*.dex 에 정의된 클래스 → 그 dex 파일 이름."""
    out: dict[str, str] = {}
    try:
        with zipfile.ZipFile(apk) as z:
            for i in z.infolist():
                n = i.filename
                if not appnames.is_dex(n) or i.file_size > MAX_MEMBER:
                    continue
                for c in dex_classes(z.read(i)):
                    out.setdefault(c, n)
    except (zipfile.BadZipFile, OSError):
        pass
    return out


def dex_obfuscation(classes) -> tuple[float, int]:
    """dex 의 클래스 이름으로 난독화 정도를 잰다: 널리 쓰는 라이브러리를 뺀 최상위 클래스 중 이름을 짧게 새로 지은 것의 비율 → (비율, 클래스 수).
    두 글자 이하면 새로 지은 것이다. 한 패키지에 수천 개를 몰아넣으면 세 글자 · 네 글자까지 가므로(oer, oeu …), 거의 모두가 네 글자 이하인 큰 패키지도 그렇게 본다"""
    libs = tuple(p.replace("/", ".") + "." for p in LIB_PACKAGES)
    sizes: dict[str, list] = {}
    for c in classes:
        pkg, _, stem = c.rpartition(".")
        if "$" not in c and not c.startswith(libs) and stem not in ("R", "BuildConfig"):
            sizes.setdefault(pkg, []).append(len(stem))
    total = sum(map(len, sizes.values()))
    short = sum(len(s) if len(s) >= 700 and sum(n <= 4 for n in s) >= len(s) * .98 else sum(n <= 2 for n in s) for s in sizes.values())     # 한두 글자로 지을 수 있는 이름은 702개까지다
    return (short / total if total else 0.0), total


def dex_name(c: str) -> str:
    """매니페스트에 적힌 이름 → dex 에 적힌 이름과 견줄 이름. jadx 는 짧은 패키지 이름 앞에 pNNN 을 붙이고(ui → p054ui) 매니페스트도 그렇게 고쳐 적는다"""
    return ".".join(strip_jadx(s) for s in c.replace("$", ".").split("."))


def lost_classes(dest: Path, where: dict) -> list[str]:
    """매니페스트에 적힌 클래스 중 dex 에는 있는데 복원된 소스가 없는 것"""
    from . import appsurface
    man = dest / "resources" / "AndroidManifest.xml"
    parsed = appsurface.parse_manifest(man.read_text(encoding="utf-8", errors="replace")) if man.exists() else {}
    wanted = {c.get("target") or c["name"] for c in parsed.get("components", [])} | {parsed.get("application", {}).get("name", "")}
    idx, known = appsurface.source_index(dest), {c.replace("$", ".") for c in where}
    return sorted(c for c in wanted if c and dex_name(c) in known and c not in idx and not any(c.rsplit(".", k)[0] in idx for k in (1, 2)))      # 안에 든 클래스는 바깥 클래스의 파일에 있다


def scrambled_methods(dest: Path) -> dict:
    """메서드 본문(바이트코드)이 dex 안에서 뒤섞여 jadx 가 명령을 읽지 못한 앱 코드. → {files, of, methods}
    보호 솔루션이 메서드 본문을 깨 두고 실행 중에 되돌리는 방식 — 클래스와 메서드 이름은 보이지만 본문(로직)이 없다.
    (실제 앱에서 확인: 앱 파일 7,695개 중 6,948개, 메서드 5만 개가 이 상태였다)"""
    src = dest / "sources"
    files = total = methods = 0
    if src.is_dir():
        for p in src.rglob("*.java"):
            total += 1
            try:
                txt = p.read_text(encoding="utf-8", errors="replace") if p.stat().st_size < 8_000_000 else ""
            except OSError:
                continue
            n = txt.count("DecodeException: Load method exception")
            if n:
                files += 1
                methods += n
    return {"files": files, "of": total, "methods": methods}


def used_names(apk: Path, names: list[str], extra=()) -> list[str]:
    """그 클래스들 가운데 앱의 코드가 이름을 쓰는 것. 정의가 없는데 쓰는 코드가 있으면 본문이 다른 곳에 숨어 있는 것이고, 없으면 매니페스트에 이름만 남은 것이다"""
    want, used = {n: f"L{'/'.join(map(strip_jadx, n.split('.')))};".encode() for n in names}, set()
    if want:
        with contextlib.suppress(zipfile.BadZipFile, OSError), zipfile.ZipFile(apk) as z:
            for i in z.infolist():
                if appnames.is_dex(i.filename) and i.file_size <= MAX_MEMBER:
                    data = z.read(i)
                    used |= {n for n, w in want.items() if w in data}
    for f in extra:
        data = Path(f).read_bytes()
        used |= {n for n, w in want.items() if w in data}
    return sorted(used)


def absent_classes(dest: Path, where: dict) -> list[str]:
    """매니페스트에 적힌 앱 클래스 중 dex 에 정의 자체가 없는 것. 보호 솔루션이 클래스 본문을 빼서 암호화해 두고 실행 중에 올리는 방식(클래스 암호화)이거나,
    빌드에서 뺀 기능의 이름만 매니페스트에 남은 것이다(used_names 로 가른다)."""
    from . import appsurface
    man = dest / "resources" / "AndroidManifest.xml"
    parsed = appsurface.parse_manifest(man.read_text(encoding="utf-8", errors="replace")) if man.exists() else {}
    wanted = {c.get("target") or c["name"] for c in parsed.get("components", []) if c.get("enabled", True)} | {parsed.get("application", {}).get("name", "")}
    known = {c.replace("$", ".") for c in where}
    return sorted(c for c in wanted if c and dex_name(c) not in known) if where else []


def names_table(apk: Path, dest: Path, given: Path | None, where: dict, log=print) -> tuple[Path | None, dict, dict]:
    """앱을 만든 쪽의 이름 대응표를 jadx 가 읽는 꼴로 바꾼다 → (표, 요약, {앱 안의 클래스 이름: 원래 이름}). 준 것 · 앱 옆에 둔 것 · AAB 안에 든 것을 차례로 본다"""
    if not where:                                            # 언어 · 화면 크기별 조각에는 코드가 없다
        return None, {}, {}
    src = given or appnames.find(apk) or appnames.inside(apk, dest / "_names.txt")
    if src is None:
        return None, {}, {}
    out = dest / "_names.tiny"
    got = {"file": src.name if src.name != "_names.txt" else "앱 묶음(AAB)에 든 대응표", **appnames.tiny(src, out, where, appnames.build_ids(apk))}
    now = got.pop("now", {})
    if got.get("why"):
        log(f"[app]   이름 대응표 {got['file']} 를 쓰지 않습니다: {got['why']}")
        return None, got, {}
    log(f"[app]   이름 대응표 {got['file']} 로 클래스 {got['classes']:,}개, 메서드·필드 {got['members']:,}개를 원래 이름으로 되돌립니다"
        + ("" if got["id"] == "same" else " (같은 빌드의 것인지는 앱에 번호가 없어 확인하지 못했습니다)"))
    return out, got, now


def clue_table(apk: Path, dest: Path, log=print) -> tuple[Path | None, dict, dict]:
    """대응표가 없을 때: 앱 안에 적힌 채 남은 것(소스 파일 이름 · 코루틴 표식 · Kotlin 메타데이터)과 공개 라이브러리의 이름 사전으로 이름표를 만든다
    → (표, 요약, {지금 이름: 되찾은 이름})"""
    from . import nameclues
    out = dest / "_names.tiny"
    try:
        names = nameclues.solve(apk)
        got = names.write(out)
        (dest / "_short.txt").write_text("\n".join(["j$", *sorted(names.short)]), encoding="utf-8")          # j$: 옛 안드로이드를 위해 함께 넣는 자바 표준 라이브러리
    except Exception as e:                                    # 단서를 못 읽어도 앱은 푼다 (jadx 의 짐작으로)
        log(f"[app]   남은 단서로 이름을 찾지 못했습니다: {type(e).__name__}: {e}")
        return None, {}, {}
    if not any(got.values()):
        return None, {}, {}
    sure, near = nameclues.split_count(got)
    log(f"[app]   앱에 남은 단서로 원래 이름을 되찾았습니다: 클래스 {sure['classes']:,}개 · 메서드 {sure['methods']:,}개 · 필드 {sure['fields']:,}개")
    return out, {**sure, "near": near, "by": got, "packages": len(names.packs), "placed": len(names.placed), "unnamed": names.unnamed}, {c: names.now(c) for c in names.classes}


def unshield(apk: Path, dest: Path, log=print) -> tuple[Path, dict]:
    """보호 솔루션을 벗길 줄 아는 앱이면 벗긴 작업용 파일로 바꿔 준다 → (디컴파일할 파일, 요약)"""
    to = dest / "_plain.apk"
    try:
        got = dxshield.restore(apk, to)
    except Exception as e:                                    # 판이 다르거나 파일이 어긋나도 앱은 보이는 대로 푼다
        got = {"why": f"{type(e).__name__}: {e}"}
        to.unlink(missing_ok=True)
        log(f"[app]   보호 솔루션 {dxshield.FAMILY} 를 벗기지 못했습니다 ({got['why']})")
    if got and "why" not in got:
        log(f"[app]   보호 솔루션 {got['product']} {got['version']} 을 벗겼습니다: 글자·숫자 {got['texts']:,}곳, 숨긴 클래스 {got['classes']:,}개")
        return to, got
    return apk, got or {}


def show_texts(apk: Path, dest: Path, log=print) -> tuple[Path, dict]:
    """앱이 스스로 가려 둔 글자(쓸 때마다 작은 메서드로 푸는 것)를 되돌린다 → (디컴파일할 파일, 요약)"""
    to = dest / "_plain.apk"
    try:
        got = dexcalc.reveal(apk, to)
    except Exception as e:                                    # 어긋난 dex 라도 앱은 보이는 대로 푼다
        log(f"[app]   가려 둔 글자를 되돌리지 못했습니다 ({type(e).__name__}: {e})")
        return apk, {}
    if not got:
        return apk, {}
    log(f"[app]   앱이 가려 둔 글자 {got['texts']:,}곳을 되돌렸습니다 (푸는 메서드 {got['helpers']:,}개를 그대로 셈함)")
    return to, got


_RESNUM = re.compile(rb"\b21[34]\d{7}\b")


def name_resources(dest: Path) -> int:
    """코드에 숫자로 남은 리소스 번호를 이름으로: setContentView(2131558428) → setContentView(R.layout.activity_login). 이름은 앱의 리소스 목록(public.xml)에 적혀 있다"""
    try:
        table = ET.parse(dest / "resources" / "res" / "values" / "public.xml").getroot()
    except (OSError, ET.ParseError):
        return 0
    names = {str(int(p.get("id"), 16)).encode(): f"R.{p.get('type')}.{p.get('name').replace('.', '_')}".encode() for p in table.iter("public") if p.get("id", "").startswith("0x7f") and (p.get("name") or "").replace(".", "_").isidentifier()}

    def one(p: Path) -> int:
        raw, done = p.read_bytes(), 0

        def say(m):
            nonlocal done
            got = names.get(m.group())
            done += got is not None
            return got or m.group()

        if (b"213" in raw or b"214" in raw) and raw.count(b"static final int ") < 40:          # 번호를 적어 둔 표(R) 자체는 그대로 둔다
            new = _RESNUM.sub(say, raw)
            if done:
                p.write_bytes(new)
        return done

    with ThreadPoolExecutor(8) as ex:
        return sum(ex.map(one, list((dest / "sources").rglob("*.java")) if names else ()))


def unpack_apk(apk: Path, dest: Path, jadx: str, workers: int, log=print, given: Path | None = None) -> dict:
    dest.mkdir(parents=True, exist_ok=True)
    original, given = apk, given or appnames.find(apk)
    apk, shield = unshield(apk, dest, log)
    apk, hid = show_texts(apk, dest, log)
    extra, odd, hidden = hidden_dex(apk, dest / "_hidden")
    if hidden:
        log(f"[app]   classes*.dex 밖에 넣어 둔 dex {len(hidden)}개를 함께 풉니다 (실행 중에 따로 불러오는 코드): {', '.join(hidden[:4])}")
    where = apk_dex_classes(apk)
    table, restored, now = names_table(apk, dest, given, where, log)
    ratio, total = dex_obfuscation(now.get(c, c) for c in where)  # 대응표가 있으면 되돌린 이름으로 잰다: 짧은 이름을 새로 지을 까닭이 없다
    deobf = ratio >= 0.25 and total >= 20
    clues = {}
    heap, dex_mb = jadx_heap_mb(apk)
    if deobf:
        # 난독화된 앱: 이름을 겹치지 않게 풀어서 복원하고, 이름이 바뀐 라이브러리를 패키지 단위로 갈라낸다
        log(f"[app]   난독화됨 (라이브러리를 뺀 클래스 {total:,}개 중 {ratio:.0%} 가 새로 지은 짧은 이름) — 이름을 풀어서 복원합니다")
        if not table:
            table, clues, now = clue_table(apk, dest, log)
    # 매니페스트는 되돌린 이름으로 나온다: 두 이름 모두로 찾는다
    classes, where = len(where), {**where, **{now[c]: n for c, n in where.items() if c in now}}
    if dex_mb * 70 > heap:
        log(f"[app]   메모리에 앱이 다 올라가지 않아(dex {dex_mb}MB, 힙 {os.environ.get('JAVA_OPTS') or f'{heap:,}MB'}) 다 푼 클래스를 내려놓아 가며 풉니다 — 시간이 더 걸립니다")
    try:
        got = run_jadx(apk, dest, jadx, workers, log=log, deobf=deobf, extra=extra, heap_mb=heap, table=table, clues=bool(clues), keep=dest / "_short.txt" if clues else None)
    except NoMemory:
        if deobf:
            raise
        got = run_grouped(apk, dest, jadx, workers, heap, extra, log, table)
    done, all_, left = got or (0, 0, {})
    open_once(dest)
    if notes := ktnote.sweep(dest / "sources"):
        log(f"[app]   Kotlin 이 클래스마다 압축해 붙여 둔 기록 {notes:,}개를 읽을 수 있는 글로 바꿨습니다")
    lost = lost_classes(dest, where)

    info = {"kind": "apk", "java_files": sum(1 for _ in (dest / "sources").rglob("*.java")) if (dest / "sources").exists() else 0}
    man = dest / "resources" / "AndroidManifest.xml"
    if man.exists():
        txt = man.read_text(encoding="utf-8", errors="replace")
        i = txt.find('package="')
        info["package"] = txt[i + 9:txt.find('"', i + 9)] if i != -1 else ""
    info["library_files"] = split_libraries(dest, info.get("package", ""))
    third = split_third_party(dest, info.get("package", ""))
    info["third_party"] = dict(sorted(third.items(), key=lambda kv: -kv[1])[:40])
    info["library_files"] += sum(third.values())
    info["java_files"] -= info["library_files"]
    info["obfuscated_ratio"] = round(ratio, 2)
    info["dex_classes"] = classes
    info["decompiled"] = [done, all_]
    info["left_classes"] = dict(sorted(left.items())[:50])
    info["incomplete"] = bool(left or lost)
    info["absent_classes"] = absent_classes(dest, where)
    info["absent_used"] = used_names(apk, info["absent_classes"], extra)
    info["lost_classes"] = lost[:50]
    info["scrambled"] = scrambled_methods(dest)
    if deobf:
        info["deobfuscated"] = True
    if restored:
        info["names_map"] = restored
    if clues:
        info["names_clues"] = clues
    for p in (dest / "_names.txt", dest / "_names.tiny", dest / "_short.txt"):
        p.unlink(missing_ok=True)
    if ratio >= 0.05:
        from . import appsurface
        parsed = appsurface.parse_manifest(man.read_text(encoding="utf-8", errors="replace")) if man.exists() else {}
        anchors = {c.get("target") or c["name"] for c in parsed.get("components", [])} | {parsed.get("application", {}).get("name", "")}
        kept, moved = split_obfuscated_libraries(dest, anchors - {""})
        info["obf_app_files"] = kept
        info["obf_library_files"] = moved
        info["library_files"] += moved
        info["java_files"] -= moved
    drop_empty(dest / "sources")
    if named := name_resources(dest):
        info["named_resources"] = named
        log(f"[app]   숫자로 남은 리소스 번호 {named:,}곳을 이름으로 바꿨습니다")
    info["packers"] = detect_packer(original)
    if shield:
        info["shield"] = shield
    if hid:
        info["hidden_texts"] = hid
    (dest / "_plain.apk").unlink(missing_ok=True)
    info["signing"] = appchecks.signing(original)
    info["hidden_dex"] = len(hidden)
    info["encrypted_dex"] = odd
    shutil.rmtree(dest / "_hidden", ignore_errors=True)
    split_locale_resources(dest)
    info["frameworks"] = appchecks.frameworks(dest)
    return info


def unpack_bundle(path: Path, dest: Path, jadx: str, workers: int, log=print, given: Path | None = None) -> dict:
    """xapk/apks: 안의 apk 를 하나씩 푼다 (base 와 config 분할). aab 는 dex 와 리소스가 protobuf 라 jadx 에 그대로 넘긴다."""
    tmp, given = dest / "_apks", given or appnames.find(path)
    with zipfile.ZipFile(path) as z:
        safe_extract(z, tmp, [i for i in z.infolist() if i.filename.lower().endswith(".apk") and "/" not in i.filename])
    infos = []
    all_classes: set = set()
    for apk in sorted(tmp.glob("*.apk"), key=lambda p: (-p.stat().st_size, p.name)):
        if kind_of(apk) != "apk":
            continue
        all_classes |= set(apk_dex_classes(apk))
        sub = dest / apk.stem
        try:
            infos.append({"apk": apk.name, **unpack_apk(apk, sub, jadx, workers, log, given)})
        except UnpackError as e:
            log(f"[app]   {apk.name}: {e}")
    shutil.rmtree(tmp, ignore_errors=True)
    if not infos:
        raise UnpackError("묶음 안에서 풀 수 있는 apk 를 찾지 못했습니다")
    main = max(infos, key=lambda i: i.get("dex_classes", 0))      # 코드가 든 조각의 정보(난독화·빠진 클래스 등)를 요약에 그대로 쓴다
    if main.get("absent_classes"):                                 # 다른 조각(기능 모듈)의 dex 에 있는 것은 빠진 것이 아니다
        known = {c.replace("$", ".") for c in all_classes}
        main["absent_classes"] = [c for c in main["absent_classes"] if dex_name(c) not in known]
    out = {k: v for k, v in main.items() if k not in ("apk", "kind")}
    out.update({"kind": "bundle", "parts": infos, "package": next((i.get("package") for i in infos if i.get("package")), ""),
                "java_files": sum(i.get("java_files", 0) for i in infos),
                "library_files": sum(i.get("library_files", 0) for i in infos),
                "frameworks": sorted({f for i in infos for f in i.get("frameworks", [])}),
                # 보호 솔루션의 라이브러리는 기기별 조각(config.arm64_v8a.apk)에 들어 있다 → 모든 조각에서 모은다
                "packers": sorted({pk for i in infos for pk in i.get("packers") or []})})
    return out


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


def unpack_ipa(ipa: Path, dest: Path, workers: int = 4, log=print, names: Path | None = None) -> dict:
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
        try:
            info["code"] = iosapp.restore(app, dest, exe_name, names or ipa, workers, log)
        except Exception as e:                                  # 코드를 되짚지 못해도 나머지는 본다
            info["code"] = {"why": f"{type(e).__name__}: {e}"}
    info["frameworks"] = appchecks.frameworks(dest)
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


def unpack(path: Path, root: Path, workers: int = 4, get_tools: bool = False, log=print, names: Path | None = None) -> tuple[Path, dict]:
    """앱 파일 하나를 root/<이름>/ 아래에 푼다 → (푼 폴더, 요약). 이미 있으면 지우고 다시 푼다.
    names: 앱을 만든 쪽이 가진 이름 대응표(안드로이드는 mapping.txt, iOS 는 dSYM). 주지 않아도 앱 옆에 있거나 AAB 안에 있으면 쓴다."""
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
        info = unpack_ipa(path, dest, workers, log, names)
    else:
        if java_env() is None:                          # 71MB 를 받기 전에 본다
            raise UnpackError("Java(11 이상)가 없습니다 — jadx 실행에 필요합니다." + (" 터미널에서 brew install openjdk 로 설치할 수 있습니다." if sys.platform == "darwin" else ""))
        jadx = find_jadx()
        if not jadx and (get_tools or jadx_zip()):      # 넣어 둔 파일이 있으면 인터넷에 나가지 않으므로 묻지 않고 쓴다
            jadx = fetch_jadx(log)
        if not jadx:
            raise UnpackError(f"jadx 가 없습니다. `--get-tools` 를 붙이면 github.com 에서 받아 옵니다. 막힌 곳이면 {_by_hand()}")
        info = unpack_bundle(path, dest, jadx, workers, log, names) if kind == "bundle" else unpack_apk(path, dest, jadx, workers, log, names)
        if kind == "aab":
            info["kind"] = "aab"
    info["source"] = path.name
    from . import appsurface
    try:
        surf = appsurface.build(dest, info)
    except Exception as e:                              # 표면 목록을 못 만들어도 분석은 계속한다
        surf = {}
        log(f"[app]   표면 목록을 만들지 못했습니다: {e}")
    info["surface"] = appsurface.summary_lines(surf, told=bool(info.get("incomplete") or info.get("absent_classes"))) if surf else []
    (dest / "APP_UNPACK.json").write_text(json.dumps(info, ensure_ascii=False, indent=1), encoding="utf-8")
    return dest, info


def describe(info: dict) -> list[str]:
    """요약을 사람이 읽는 줄로. 분석이 닿지 못하는 부분을 숨기지 않는다."""
    out = []
    k = info.get("kind")
    if k in ("apk", "aab", "bundle"):
        out.append(f"Android {info.get('package') or ''} — 복원된 앱 Java 파일 {info.get('java_files', 0):,}개 "
                   f"(라이브러리 {info.get('library_files', 0):,}개는 vendor/ 로 옮겨 분석에서 뺌)")
        if info.get("deobfuscated"):
            out.append(f"  난독화된 앱입니다 — 짧은 이름을 겹치지 않는 이름으로 풀었습니다(C0123a 식, 원래 이름은 주석). 이름이 바뀐 라이브러리 "
                       f"{info.get('obf_library_files', 0):,}개를 패키지 단위로 갈라내고(vendor/java/_obf), 앱 쪽 {info.get('obf_app_files', 0):,}개는 남겼습니다")
        nm = info.get("names_map") or {}
        if nm.get("why"):
            out.append(f"  ⚠ 이름 대응표 {nm.get('file', '')} 를 쓰지 않았습니다: {nm['why']}")
        elif nm:
            out.append(f"  이름 대응표 {nm.get('file', '')} 로 클래스 {nm.get('classes', 0):,}개, 메서드·필드 {nm.get('members', 0):,}개를 원래 이름으로 되돌렸습니다"
                       + ("" if nm.get("id") == "same" else " (같은 빌드의 것인지는 확인하지 못했습니다)"))
        nc = info.get("names_clues") or {}
        if nc:
            by = nc.get("by") or {}
            libs = [sum(v for k, v in (by.get(x) or {}).items() if k == "lib") for x in ("classes", "methods", "fields")]
            out.append(f"  앱에 남은 단서(소스 파일 이름 · 코루틴 표식 · Kotlin 메타데이터)와 공개 라이브러리 이름 사전으로 원래 이름을 되찾았습니다: 클래스 {nc['classes']:,}개 · 메서드 {nc['methods']:,}개 · "
                       f"필드 {nc['fields']:,}개" + (f" (그 가운데 사전으로 찾은 것: 클래스 {libs[0]:,} · 메서드 {libs[1]:,} · 필드 {libs[2]:,})" if any(libs) else "") + (f". 한 파일에 여럿이라 어느 것인지 모르는 클래스 {nc['near']:,}개는 파일 이름에 지금 이름을 붙여 두었습니다(Wallet_r 꼴)" if nc.get("near") else ""))
            if nc.get("packages") or nc.get("placed"):
                out.append(f"  이름이 바뀐 패키지(폴더) {nc['packages']:,}개를 원래 이름으로 되돌리고, {nc['placed']:,}개는 원래 들어 있던 곳 아래로 옮겼습니다"
                           + (f". {len(nc['unnamed']):,}개는 이름이 앱에 남아 있지 않아, 소스 메뉴에서 폴더 대신 클래스만 모아 보여 줍니다" if nc.get("unnamed") else ""))
        if info.get("deobfuscated") and not (nm and not nm.get("why")):
            out.append(("  나머지 이름은" if nc else "  원래 이름은") + " 앱 안에 없습니다. 앱을 만든 쪽의 mapping.txt 를 앱 파일 옆에 두고 다시 돌리면 모두 원래 이름으로 풀립니다")
        sh = info.get("shield") or {}
        if sh.get("why"):
            out.append(f"  ⚠ 보호 솔루션 {dxshield.FAMILY} 를 벗기지 못했습니다({sh['why']}) — 풀어 본 판(6.9.10 ~ 6.11.10)과 다릅니다. 암호로 바뀐 글자는 com.xshield.dc.…(번호) 로 남습니다")
        elif sh:
            out.append(f"  보호 솔루션 {sh.get('product') or 'DxShield'} {sh['version']} 을 벗겼습니다: 암호로 바뀌어 있던 글자·숫자 {sh['texts']:,}곳을 원래 값으로 되돌리고, 숨겨 둔 클래스 {sh['classes']:,}개를 되찾았습니다"
                       + (f" (되돌리지 못한 곳 {sh['left']:,})" if sh.get("left") else ""))
            if sh.get("other"):
                out.append(f"  ⚠ 처음 보는 보호 기능({sh['other']})이 켜져 있습니다 — 그 기능이 잠근 부분은 풀리지 않았을 수 있습니다. 깨진 글자나 빈 클래스가 있는지 보세요")
        ht = info.get("hidden_texts") or {}
        if ht:
            out.append(f"  앱이 가려 둔 글자 {ht['texts']:,}곳을 원래 글자로 되돌렸습니다: 글자를 뒤섞어 두고 쓸 때마다 푸는 메서드 {ht['helpers']:,}개를 찾아 앱을 실행하지 않고 셈했습니다"
                       + (f" (넣는 값이 실행 중에 정해져 되돌리지 못한 곳 {ht['left']:,})" if ht.get("left") else ""))
        packed = [x for x in info.get("packers") or [] if not (sh.get("texts") and "DxShield" in x)]
        for pk in packed:
            out.append(f"  패커/보호 솔루션 흔적: {pk} — dex 가 암호화돼 있으면 보이는 코드는 껍데기뿐입니다(실행 중 메모리에서 꺼낸 dex 가 필요)")
        gone = info.get("absent_classes") or []
        ab = gone if packed else [c for c in gone if c in info.get("absent_used", gone)]
        if ab:
            out.append(f"  ⚠ 매니페스트의 클래스 {len(ab)}개는 dex 에 정의 자체가 없습니다 — 보호 솔루션이 코드를 빼서 암호화해 두고 실행 중에 올리는 방식입니다. "
                       f"이 코드는 분석되지 않습니다: {', '.join(x.rsplit('.', 1)[-1] for x in ab[:8])}" + (" …" if len(ab) > 8 else ""))
        if gone := [c for c in gone if c not in ab]:
            out.append(f"  매니페스트의 클래스 {len(gone)}개는 이름만 남아 있습니다 (정의도, 쓰는 코드도 앱에 없음 — 이 빌드에서 뺀 기능): {', '.join(x.rsplit('.', 1)[-1] for x in gone[:8])}" + (" …" if len(gone) > 8 else ""))
        sc = info.get("scrambled") or {}
        if sc.get("files"):
            out.append(f"  ⚠ 앱 Java 파일 {sc.get('of', 0):,}개 중 {sc['files']:,}개에서 메서드 {sc.get('methods', 0):,}개의 본문을 읽지 못했습니다 — dex 안의 "
                       "바이트코드가 뒤섞여 있습니다(보호 솔루션이 본문을 깨 두고 실행 중에 되돌리는 방식). 이름과 구조만 보이고 그 메서드의 로직은 분석되지 않습니다")
        if info.get("incomplete"):
            lc, lf, (done, all_) = info.get("lost_classes") or [], info.get("left_classes") or {}, info.get("decompiled") or (0, 0)
            out.append("  ⚠ 복원이 끝까지 되지 않았습니다: " + ", ".join(
                ([f"클래스 {all_:,}개 중 {all_ - done:,}개를 풀지 못했습니다 ({', '.join(x.rsplit('.', 1)[-1] for x in list(lf)[:4])})"] if lf else [])
                + ([f"매니페스트의 클래스 {len(lc)}개가 빠졌습니다 ({', '.join(x.rsplit('.', 1)[-1] for x in lc[:4])})"] if lc else []))
                + ". 빠진 코드는 분석되지 않습니다" + (". 메모리가 모자란 탓입니다. 다른 프로그램을 닫고 다시 실행하세요" if "memory" in lf.values() else
                                              "" if all_ else f". 지금 쓰는 jadx 는 메모리가 모자라면 클래스를 빠뜨리는 판일 수 있습니다. {JADX_URL} 로 다시 풀어 보세요"))
        if info.get("third_party"):
            tp = info["third_party"]
            out.append(f"  이름이 남은 제3자 패키지 {len(tp)}개도 분석에서 뺐습니다(앱을 참조하지 않음): " +
                       ", ".join(f"{k} {v:,}" for k, v in list(tp.items())[:8]) + (" …" if len(tp) > 8 else ""))
        if info.get("hidden_dex"):
            out.append(f"  classes*.dex 밖에 숨겨 둔 dex {info['hidden_dex']}개도 풀었습니다")
        for n in info.get("encrypted_dex") or []:
            out.append(f"  이름은 dex 인데 dex 형식이 아닌 파일: {n} — 암호화된 코드일 수 있습니다(정적으로는 읽지 못함)")
        if not info.get("java_files"):
            out.append("  Java 코드가 복원되지 않았습니다 (난독화·패커로 dex 가 숨겨져 있을 수 있음) — 매니페스트·리소스·네이티브 점검만 됩니다")
    elif k == "ipa":
        out.append(f"iOS {info.get('package') or info.get('app') or ''} {info.get('version') or ''} — plist {info.get('plists_converted', 0)}개 변환")
        enc = info.get("encrypted")
        co = info.get("code") or {}
        if enc or co.get("locked"):
            out.append("  ⚠ 실행 파일이 암호화돼 있습니다(App Store 원본). 푸는 열쇠가 기기 안에 있어 코드와 문자열을 읽을 수 없습니다 — 앱을 만든 쪽이 빌드한 ipa 를 받아 넣으세요")
        if co.get("functions"):
            out.append(f"  실행 파일의 기계어를 Swift 꼴의 코드로 되짚었습니다: 함수 {co['functions']:,}개 → 앱 코드 파일 {co['files']:,}개(sources/). 공개 라이브러리 파일 {co['library_files']:,}개는 vendor/ 로 옮겨 분석에서 뺌. "
                       "원본 소스가 아니며 지역 변수 이름은 새로 지은 것입니다" + (f". 되짚지 못한 함수 {co['failed']:,}개" if co.get("failed") else "")
                       + (f"(그 가운데 너무 오래 걸려 그만둔 것 {len(co['slow']):,}개: {', '.join(co['slow'][:4])})" if co.get("slow") else ""))
            out.append("  앱 옆에 있는 dSYM 으로 함수의 원래 이름을 되찾았습니다" if co.get("dsym") else
                       f"  이름이 남아 있는 함수는 {co['named']:,}개입니다. 나머지는 빌드할 때 이름이 지워져 sub_주소 로 적었습니다. 앱을 만든 쪽의 dSYM 을 앱 파일 옆에 두고 다시 돌리면 원래 이름이 나옵니다")
            if co.get("libraries"):
                out.append(f"  공개 라이브러리 프레임워크는 읽지 않았습니다: {', '.join(co['libraries'][:12])}" + (" …" if len(co["libraries"]) > 12 else ""))
        elif not enc and not co.get("locked"):
            out.append(f"  ⚠ 실행 파일의 기계어를 되짚지 못했습니다({co.get('why') or 'arm64 코드가 없음'}) — Info.plist · entitlements · 내장 파일 · 웹 번들 · 바이너리 보호 기법만 봅니다")
    for f in info.get("frameworks") or []:
        out.append(f"  프레임워크: {f}")
    out += info.get("surface") or []
    if info.get("surface"):
        out.append("  표면 전체 목록: APP_SURFACE.md (딥링크마다 열어 보는 명령 포함)")
    return out
