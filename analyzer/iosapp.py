"""iOS 앱 안의 실행 파일을 클래스마다 한 파일로 되짚어 적는다 (기계어 → Swift 꼴의 코드. 되짚기는 iosread).

  restore(.app 폴더, 쓸 폴더, 실행 파일 이름, 앱 파일, 동시 수) → 요약

  sources/<모듈 또는 objc>/<클래스>.swift       앱의 코드
  vendor/ios/<모듈 또는 objc>/<클래스>.swift    함께 묶여 들어온 공개 라이브러리 (분석기는 vendor/ 를 보지 않는다)

App Store 에서 받은 앱은 코드가 암호화돼 있어 읽지 않는다. 배포판은 Swift 함수의 이름이 지워져 있다(ObjC 의 이름은 남는다):
앱을 만든 쪽의 dSYM 을 앱 파일 옆에 두면 같은 빌드인지 UUID 로 확인하고 그 이름을 쓴다."""
from __future__ import annotations

import re
import sys
import zipfile
from pathlib import Path

from . import macho
from .common import TooLong, pool, within
from .iosread import App
from .lifter import Lift
from .pseudo import Body, ident, low, naming, swift_type

# 공개 라이브러리. ObjC 는 이름 앞 글자가 짧아 앱의 것과 겹칠 수 있다 → 그 라이브러리의 대표 클래스가 함께 있을 때만 믿는다 (대표 클래스:앞 글자)
OBJC = """AFURLSessionManager:AF SDWebImageManager:SD MASConstraintMaker:MAS FIRApp:FIR GULNetwork:GUL GULLogger:GUL GDTCORTransport:GDT FBLPromise:FBL FBSDKSettings:FBSDK GAI:GAI GTMSessionFetcher:GTM GIDSignIn:GID
 GADRequest:GAD GMSServices:GMS RLMRealm:RLM DDLog:DD FMDatabase:FM CBLManager:CBL CBLDatabase:CBL YapDatabase:Yap YapDatabase:YDB Flurry:Flurry PFObject:PF BFTask:BF MBProgressHUD:MB SVProgressHUD:SV IQKeyboardManager:IQ
 LOTAnimationView:LOT SSZipArchive:SSZip SRWebSocket:SR RCTBridge:RCT RCTBridge:RN ADJConfig:ADJ Appboy:ABK Braze:BRZ Mixpanel:MP Amplitude:AMP BranchUniversalObject:BNC CLSLogger:CLS Crashlytics:CLS MJRefreshComponent:MJ
 MJExtension:MJ YYCache:YY PINCache:PIN PINRemoteImageManager:PIN OneSignal:OneSignal SentryClient:Sentry AppsFlyerLib:AppsFlyer TTTAttributedLabel:TTT ASDisplayNode:AS OIDAuthState:OID GCDWebServer:GCDWebServer
 GCDAsyncSocket:GCDAsync Reachability:Reachability IGListAdapter:IGList JSONModel:JSON MTLModel:MTL RACSignal:RAC CTAssetsPickerController:CT TWTRTwitter:TWTR KIFTestCase:KIF"""
SWIFT = set("""Alamofire AlamofireImage Kingfisher SnapKit RxSwift RxCocoa RxCocoaRuntime RxRelay RxDataSources RxGesture RxKeyboard RxOptional RxSwiftExt RxBlocking ReactorKit Moya RxMoya CombineMoya SwiftyJSON ObjectMapper
 RealmSwift Realm Lottie Charts DGCharts Then SwiftyBeaver CocoaLumberjack CocoaLumberjackSwift KeychainAccess KeychainSwift SwiftKeychainWrapper CryptoSwift Starscream SocketIO PromiseKit Promises FBLPromises Swinject
 SwinjectAutoregistration Hero SkeletonView Toast Toast_Swift IQKeyboardManagerSwift IQKeyboardManager Nuke NukeUI SDWebImage SDWebImageSwiftUI Sentry Amplitude Mixpanel Adjust AppsFlyerLib Branch BranchSDK NaverThirdPartyLogin
 GoogleSignIn GoogleUtilities GoogleMaps AppAuth GTMSessionFetcher GTMAppAuth ComposableArchitecture CasePaths Dependencies SwiftProtobuf GRPC Logging Collections OrderedCollections DequeModule Atomics BigInt web3swift Web3Core
 secp256k1 Apollo ApolloAPI Zip ZIPFoundation SSZipArchive PanModal FloatingPanel Parchment Tabman Pageboy FSCalendar JTAppleCalendar MBProgressHUD NVActivityIndicatorView SVProgressHUD AsyncDisplayKit PINRemoteImage PINCache
 YogaKit FlexLayout PinLayout Differentiator DifferenceKit DeviceKit Reachability Cosmos ActiveLabel AFNetworking Masonry FMDB SQLite GRDB SwiftSoup Parse Bolts Flurry Flutter React hermes Yoga lottie_ios Intercom ZendeskSDK
 Bugsnag Datadog BrazeKit BrazeUI Airbridge AirBridge OneSignalFramework NMapsMap NMapsGeometry Swift Foundation UIKit SwiftUI Combine""".split())
SWIFT_HEAD = ("Firebase", "KakaoSDK", "FBSDK", "Facebook", "NIO", "FBAudience", "GoogleApp", "GoogleData", "OneSignal", "RIBs", "Datadog", "libswift", "nanopb", "SciChart")
# 컴파일러가 만든 함수: 읽을 것이 없다 (겉의 함수 · 종류 정보 · 기본값 · 키 경로 …)
MADE = {"To", "TO", "TW", "TA", "fi", "TK", "Tk", "Wl", "WL", "fD", "TR", "Tm"}
BAD = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
LOOSE = 60                                                     # 이보다 길게 이어지면 그 클래스에 딸린 함수로 보지 않는다
BIG = 1 << 30
SLOW = 30                                                      # 함수 하나에 이만큼(초) 걸리면 그만두고 넘어간다. 명령 3천 개짜리도 0.3초면 된다


# ----------------------------------------------------------------------------- 함수 하나
def quiet(app: App, f) -> bool:
    """컴파일러가 만든 함수인가"""
    if f.kind == "meth":
        return f.name == ".cxx_destruct" or f.addr in app.shells
    s = app.named(f.addr)
    return s is not None and (s.kind in ("type", "modify", "read", "addr") or s.extra in MADE or s.extra[:2] in ("Tg", "TG") and s.ctx[:1] == ("Swift",)) or f.addr in app.owners and app.owners[f.addr][1] in (4, 5)


def _many(names, labels, types) -> str:
    out = []
    for i, n in enumerate(names):
        lab = ident(labels[i]) if i < len(labels) and labels[i] else "_"
        out.append((n if lab == n else f"{lab} {n}") + ": " + ((types[i] if i < len(types) else "") or "Any?"))
    return ", ".join(out)


def head(app: App, f, lines: list) -> str:
    """함수의 첫 줄"""
    gives = any(x.lstrip().startswith("return ") for x in lines)
    stat = "static " if f.static else ""
    if f.kind == "meth":
        ret, types = swift_type(f.ret), [swift_type(t) for t in f.types]
        if is_init(f.name) and not f.static:
            return f"init({_many(f.names, init_labels(f.name), types)})"
        base, labels = naming(f.name, False)
        return f"{stat}func {base}({_many(f.names, labels, types)})" + (f" -> {ret}" if ret else "")
    s = f.swift
    if s is not None and s.kind != "closure":
        if s.kind == "init":
            return f"init({_many(f.names, s.labels, f.types)})"
        if s.kind == "deinit":
            return "deinit"
        if s.kind == "get" and not f.names:
            return f"{stat}var {ident(s.base)}: {s.ret or 'Any?'}"
        if s.kind == "set":
            return f"{stat}func set{s.base[:1].upper()}{ident(s.base[1:])}({_many(f.names, ('',), f.types)})"
        base = ident(s.base) if s.base[:1].isalpha() or s.base[:1] == "_" else s.base + " "
        return f"{stat}func {base}({_many(f.names, s.labels, f.types)})" + (f" -> {s.ret}" if s.ret not in ("", "()", "Void") else "")
    sel = app.cores[f.addr][1].sel if f.addr in app.cores else ""
    same = sel.count(":") == len(f.names)                      # Swift 의 글은 두 칸을 쓰므로 수가 다를 수 있다
    if is_init(sel) and not f.static:
        return f"init({_many(f.names, init_labels(sel) if same else (), f.types)})"
    ret = swift_type(f.ret) if f.ret[:1] == "B" else "Any?" if gives else ""
    return f"{stat}func {ident(f.name)}({_many(f.names, naming(sel, False)[1] if same else (), f.types)})" + (f" -> {ret}" if ret else "")


def is_init(sel: str) -> bool:
    return bool(re.match(r"init(?![a-z])", sel))


def init_labels(sel: str) -> list:
    pieces = sel.split(":")[:-1]
    return [low(re.sub(r"^init(With|By|For|From|In)?", "", pieces[0])), *pieces[1:]] if pieces else []


def plain(app: App, f, lines: list) -> bool:
    """값을 돌려주거나 넣기만 하는 속성 함수(속성의 이름을 이미 적었다)와, 자리만 마련하고 넘기는 생성자 · 정리만 하는 소멸자"""
    if not lines:
        return True
    if len(lines) != 1:
        return False
    x = lines[0].strip()
    if x.startswith(("return type(of: self)(", "return type(of: context)(")) and "\n" not in x or x in ("return super.dealloc()", "super.dealloc()", "return self"):
        return True
    m = re.fullmatch(r"return self\.(\w+)", x) or re.fullmatch(r"self\.(\w+) = (\w+)", x)
    return bool(m) and (m.lastindex == 1 or m.group(2) in f.names) and (f.kind != "meth" or f.name.count(":") == m.lastindex - 1)


def write(app: App, addrs: list) -> tuple:
    """함수들 → ([(주소, 첫 줄, 줄들)], 다른 함수 안에 이미 적은 클로저들, 읽지 못한 수, 그 가운데 너무 오래 걸린 함수들)"""
    out, bad, slow = [], 0, []
    sys.setrecursionlimit(20000)                               # 반복문이 수백 개 이어진 함수는 깊이 되짚어야 한다
    for a in addrs:
        f, had = app.fn(a), len(app.used)
        try:
            with within(SLOW):
                lines = Body(app, f, Lift(app, f.addr, f.end, f.cls, f.entry).run()).lines()
        except (Exception, TooLong) as e:                      # 한 함수가 이상해도 나머지는 적는다
            long = isinstance(e, TooLong)
            lines, bad, slow = ["// 이 함수는 되짚지 못했다" + (f" ({SLOW}초가 넘어 그만두었다)" if long else "")], bad + 1, slow + [f.name] * long
            for k in list(app.used)[had:]:                     # 이 함수 안에 적으려던 클로저는 따로 적는다
                del app.used[k]
        if not plain(app, f, lines) and (f.kind != "fn" or app.callee(a)[0] == "app"):
            out.append((a, head(app, f, lines), lines))
    used = set(app.used)
    app.used.clear()
    return out, used, bad, slow


_APP: dict = {}


def _part(path: str, extra: dict, addrs: list) -> tuple:
    if path not in _APP:
        _APP.clear()
        _APP[path] = App(Path(path).read_bytes(), extra)
    return write(_APP[path], addrs)


def spread(path: Path, extra: dict, parts: list, workers: int):
    """여러 프로세스가 나눠 적는다. 저마다 실행 파일을 읽어 들인다"""
    with pool(workers) as ex:
        yield from ex.map(_part, [str(path)] * len(parts), [extra] * len(parts), parts)


# ----------------------------------------------------------------------------- 자리
class Place:
    """함수마다 적을 파일을 정한다"""

    def __init__(self, app: App):
        self.app, m = app, app.meta
        marks = {p for x in OBJC.split() for mark, p in [x.split(":")] if any(c.name == mark for c in m.classes.values())}
        self.heads = tuple(sorted(marks))
        self.homes: dict = {}

    def home(self, cls: str) -> tuple:
        """클래스 → (라이브러리인가, 묶음, 파일 이름)"""
        got = self.homes.get(cls)
        if got is None:
            top = cls
            while top not in self.app.modules and "." in top:
                top = top.rsplit(".", 1)[0]
            mod = self.app.modules.get(top, "")
            lib = mod in SWIFT or mod.startswith(SWIFT_HEAD) if mod else any(cls.startswith(p) and (len(p) > 4 or not cls[len(p):len(p) + 1].islower()) for p in self.heads) or cls.split("+")[0] in self.heads
            got = self.homes[cls] = lib, mod if mod not in ("", "__C") else "objc", cls.split(".")[0] or "functions"
        return got

    def rows(self) -> dict:
        """{(라이브러리인가, 묶음, 파일 이름): {클래스("" 은 딸린 함수): [주소]}} — 적힌 차례대로"""
        app, out, last, loose = self.app, {}, None, []

        def flush():
            if loose:
                far = last is None or len(loose) > LOOSE and not any(app.fn(a).cls for a in loose)
                key = ((last[0] if last and far else False) and self._c(loose), "functions", f"functions_{loose[0]:x}") if far else last
                out.setdefault(key, {}).setdefault("", []).extend(loose)
                loose.clear()
        for a in app.starts:
            f = app.fn(a)
            if quiet(app, f):
                continue
            cls = f.cls
            if a in app.meta.impl and (c := app.meta.impl[a][0]).of and c.name not in app.at:             # 밖의 클래스에 덧붙인 메서드: 바로 앞 클래스와 같은 편으로 본다
                flush()
                last = bool(last and last[0]), "objc", f"{c.name}+{c.of}"
            elif cls in app.at or cls in app.meta.swift:
                flush()
                last = self.home(cls)
            else:
                loose.append(a)
                continue
            out.setdefault(last, {}).setdefault(cls, []).append(a)
        flush()
        return out

    def _c(self, addrs: list) -> bool:
        """Swift 도 ObjC 도 부르지 않는 C 함수들인가"""
        return not any(isinstance(n, str) and n.startswith(("_swift_", "_objc_", "_$s", "-")) for a in addrs[:400] for n in self.app.calls(a))


def types(app: App, places: Place, files: dict) -> None:
    """함수가 하나도 없는 종류(구조체 · 열거형)도 칸을 보이려고 자리를 만든다"""
    for n in (*app.at, *app.meta.swift):
        if app.modules.get(n) not in ("__C", "Swift", "Foundation"):
            files.setdefault(places.home(n), {}).setdefault(n, [])


# ----------------------------------------------------------------------------- 파일
def shell(app: App, cls: str) -> tuple:
    """클래스를 여는 줄들과 닫는 줄. 안에 든 클래스는 extension 으로 감싼다"""
    c, t = app.meta.classes.get(app.at.get(cls)), app.meta.swift.get(cls)
    outer, _, name = cls.rpartition(".")
    if c is None and t is None:
        return [f"extension {cls} {{"], "}"
    kind = t.kind if t and t.kind != "?" else "class"
    ups = [c.sup, *c.protos] if c else []
    line = f"{kind} {ident(name)}" + (": " + ", ".join(dict.fromkeys(ident(x.split('.')[-1]) for x in ups if x)) if any(ups) else "") + " {"
    lines, seen = [line], set()
    if kind == "enum":
        lines += [f"    case {ident(n)}" + (f"({k})" if k else "") for n, k in t.fields]
        return ([f"extension {outer} {{", *lines] if outer else lines), "}}" if outer else "}"
    for n, k in (*((app.field_name(cls, v.name), app.field_type(cls, v.name)) for v in (c.ivars if c else ())), *((app.field_name(cls, n), k) for n, k in (t.fields if t else ()))):
        if n not in seen:
            seen.add(n)
            lines.append(f"    var {ident(n)}: {k if t and k and k[:1] not in '@{^' else swift_type(k) if k else 'Any?'}")
    return ([f"extension {outer} {{", *lines] if outer else lines), "}}" if outer else "}"


def tell(app: App, a: int) -> str:
    """원래 이름과 주소: 다른 도구에서 찾아볼 때 쓴다"""
    if a in app.meta.impl:
        c, m = app.meta.impl[a]
        return f"// {a:#x} {'+' if m.static else '-'}[{c.name}{f'({c.of})' if c.of else ''} {m.sel}]"
    if a in app.cores:
        c, m = app.cores[a]
        return f"// {a:#x} {'+' if m.static else '-'}[{c.name} {m.sel}]"
    return f"// {a:#x}"


def text(app: App, name: str, parts: dict, got: dict) -> str:
    out = [f"// {name} 의 기계어를 되짚은 코드. 원본 소스가 아니며 지역 변수의 이름은 새로 지은 것이다", ""]
    for cls, addrs in sorted(parts.items(), key=lambda kv: (kv[0] == "", kv[0].count("."))):
        have = [got[a] for a in addrs if a in got]
        if cls:
            open_, close = shell(app, cls)
            out += open_
            for a, top, lines in have:
                out += ["", "    " + tell(app, a), "    " + top + " {", *("        " + x.replace("\n", "\n        ") for x in lines), "    }"]
            out += [close, ""]
        elif have:
            out.append("// 어느 클래스의 것인지 적혀 있지 않은 함수")
            for a, top, lines in have:
                out += [tell(app, a), top + " {", *("    " + x.replace("\n", "\n    ") for x in lines), "}", ""]
    return "\n".join(out)


def safe(name: str) -> str:
    s = "".join(c if c.isalnum() or c in "_+-." else "_" for c in name).strip(".")[:120] or "_"
    return s + "_" if s.lower().split(".")[0] in BAD else s


# ----------------------------------------------------------------------------- 앱
def dsyms(path: Path | None) -> dict:
    """앱 파일 옆(또는 가리킨 자리)의 dSYM → {UUID: {주소: 이름}}"""
    out: dict = {}
    if path is None:
        return out
    near = [path] if path.suffix.lower() in (".dsym", ".zip") else sorted(path.glob("*")) if path.is_dir() else sorted(path.parent.glob("*"))

    def take(data: bytes) -> None:
        img = macho.Image(data)
        if img.uuid and img.syms:
            out[img.uuid] = img.syms
    for p in near:
        if p.is_dir() and p.suffix.lower() == ".dsym":
            for f in sorted((p / "Contents" / "Resources" / "DWARF").glob("*")):
                if f.is_file() and f.stat().st_size < BIG:
                    take(f.read_bytes())
        elif p.is_file() and p.name.lower().endswith((".dsym.zip", "dsyms.zip")) or p == path and p.suffix.lower() == ".zip":
            with zipfile.ZipFile(p) as z:
                for i in z.infolist():
                    if "/Contents/Resources/DWARF/" in "/" + i.filename and not i.is_dir() and i.file_size < BIG:
                        take(z.read(i))
    return out


def binaries(app_dir: Path, exe: str) -> tuple:
    """(읽을 실행 파일들, 공개 라이브러리라 읽지 않는 것의 이름들)"""
    want, libs = [app_dir / exe] if exe and (app_dir / exe).is_file() else [], []
    for d in sorted(app_dir.rglob("*")):
        if not d.is_dir() or d.suffix not in (".framework", ".appex"):
            continue
        n = d.stem
        if n in SWIFT or n.startswith(SWIFT_HEAD):
            libs.append(n)
        elif (d / n).is_file():
            want.append(d / n)
    return want, libs


def restore(app_dir: Path, dest: Path, exe: str, names: Path | None = None, workers: int = 4, log=print) -> dict:
    info = {"binaries": [], "libraries": [], "locked": [], "functions": 0, "named": 0, "classes": 0, "files": 0, "library_files": 0, "failed": 0, "slow": [], "dsym": 0}
    want, info["libraries"] = binaries(app_dir, exe)
    known, taken = dsyms(names), set()
    for path in want:
        if not 4096 <= path.stat().st_size < BIG:
            continue
        app = App(path.read_bytes())
        if app.img.locked:
            info["locked"].append(path.name)
            continue
        extra = known.get(app.img.uuid, {})
        if extra:
            app = App(path.read_bytes(), extra)
            info["dsym"] += 1
        if not app.starts:
            continue
        log(f"[app]   {path.name}: 기계어를 되짚는 중 (함수 {len(app.starts):,}개)")
        places = Place(app)
        files = places.rows()
        types(app, places, files)
        todo = [a for ps in files.values() for v in ps.values() for a in v]
        got, used, done = {}, set(), 0
        n = len(todo)
        step = max(10_000, n // 8)
        if n < 1500 or workers < 2:
            results = iter([write(app, todo)])
        else:
            results = spread(path, extra, [todo[i:i + 200] for i in range(0, n, 200)], workers)
        for rows, u, bad, slow in results:
            got.update((r[0], r) for r in rows)
            used |= u
            info["failed"] += bad
            info["slow"] += [f"{path.name} {x}" for x in slow]
            for x in slow:
                log(f"[app]     {x}: {SLOW}초가 넘어 이 함수는 그만두고 넘어갑니다")
            done += 200
            if done < n and done // step > (done - 200) // step:
                log(f"[app]     {done:,}/{n:,} 함수")
        for a in used:                                         # 다른 함수 안에 이미 적은 클로저
            got.pop(a, None)
        for (lib, mod, name), ps in files.items():
            if not any(k for k in ps) and not any(a in got for v in ps.values() for a in v):
                continue
            folder = (dest / "vendor" / "ios" if lib else dest / "sources") / safe(mod if path == want[0] or mod not in ("objc", "functions") else f"{path.name}_{mod}")
            to, k = folder / (safe(name) + ".swift"), 2
            while str(to).lower() in taken:                    # 큰 · 작은 글자만 다른 이름
                to, k = folder / f"{safe(name)}_{k}.swift", k + 1
            taken.add(str(to).lower())
            folder.mkdir(parents=True, exist_ok=True)
            to.write_text(text(app, path.name, ps, got), encoding="utf-8")
            info["library_files" if lib else "files"] += 1
        info["binaries"].append(path.name)
        info["functions"] += len(app.starts)
        info["named"] += sum(1 for a in todo if not app.fn(a).name.startswith("sub_"))
        info["classes"] += len(app.meta.classes)
    return info
