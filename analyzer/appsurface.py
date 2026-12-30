"""모바일 앱의 외부 입력 표면을 빠짐없이 목록으로 만든다 (푼 앱 폴더 → APP_SURFACE.json / APP_SURFACE.md).

  Android  AndroidManifest.xml 을 구조로 읽는다: 컴포넌트마다 공개 여부(명시·intent-filter 에 의한 암묵 공개)·권한과 그 보호 수준·
           intent-filter(액션·카테고리·data) → 딥링크 주소 전부. 처리 클래스의 소스에서 읽는 쿼리 파라미터·extra 이름, 경로/호스트 분기 문자열,
           코드에서 등록하는 리시버(registerReceiver), 웹 페이지에 내준 JS 인터페이스, navigation 그래프의 딥링크, 네트워크 보안 설정까지 붙인다.
  iOS      Info.plist 의 URL 스킴·문서 형식·ATS 예외, entitlements 의 연결 도메인(유니버설 링크)·키체인 그룹·디버그 허용, 앱 확장,
           실행 파일에서 꺼낸 문자열(주소·스킴 경로)과 외부 입력을 받는 메서드 이름(openURL, continueUserActivity, 스크립트 메시지 …).

클래스 이름이 난독화돼 있어도 매니페스트의 컴포넌트 이름은 dex 의 클래스 이름과 같아야 하므로(시스템이 그 이름으로 띄운다) 이 목록은 난독화의 영향을 받지 않는다.
정규식은 쓰지 않는다 (글자 단위 처리).
"""
from __future__ import annotations

import copy
import functools
import json
import os
import plistlib
from pathlib import Path
from xml.etree import ElementTree as ET

from . import appchecks, repos

A = "{http://schemas.android.com/apk/res/android}"
APPNS = "{http://schemas.android.com/apk/res-auto}"
COMP_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
IDENT = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
# 시스템만 보낼 수 있는 방송 — 이 액션만 받는 리시버는 다른 앱이 부를 수 없다
SYSTEM_ACTIONS = ("android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED", "android.intent.action.MY_PACKAGE_REPLACED",
                  "android.intent.action.PACKAGE_", "android.intent.action.TIMEZONE_CHANGED", "android.intent.action.TIME_SET",
                  "android.intent.action.LOCALE_CHANGED", "android.intent.action.ACTION_POWER_", "android.intent.action.BATTERY_",
                  "android.net.conn.CONNECTIVITY_CHANGE", "android.appwidget.action.APPWIDGET_", "android.intent.action.QUICKBOOT_POWERON",
                  "android.intent.action.ACTION_SHUTDOWN", "android.intent.action.USER_PRESENT", "android.intent.action.SCREEN_")
# 값을 꺼내는 호출: 이름 → 종류
QUERY_GETTERS = ("getQueryParameter", "getQueryParameters", "getBooleanQueryParameter")
BUNDLE_GETTERS = ("getString", "getInt", "getBoolean", "getLong", "getParcelable", "getSerializable", "getBundle", "getStringArray",
                  "getStringArrayList", "getParcelableArrayList", "getCharSequence", "getDouble", "getFloat", "getByteArray", "get", "containsKey")
COMPARES = ("equals", "equalsIgnoreCase", "startsWith", "endsWith", "contains", "matches", "areEqual", "contentEquals")
LIFECYCLE = {"activity": ("onCreate", "onNewIntent", "onActivityResult", "onResume", "onStart"),
             "service": ("onStartCommand", "onBind", "onHandleIntent", "onHandleWork", "onStart"),
             "receiver": ("onReceive",),
             "provider": ("query", "insert", "update", "delete", "openFile", "openAssetFile", "call", "getType", "bulkInsert",
                          "openTypedAssetFile", "applyBatch")}
MAX_SRC = 3_000_000


# ----------------------------------------------------------------------------- 글자 단위 도구
def string_literals(text: str) -> list[tuple[int, int, str]]:
    """Java/Kotlin 소스의 큰따옴표 문자열 → (여는 따옴표 위치, 닫는 따옴표 다음 위치, 값). 주석 안의 것도 포함된다(디컴파일 결과엔 드묾)."""
    out = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "'":                                   # 문자 상수 ('"' 포함) 건너뜀
            j = i + 1
            if j < n and text[j] == "\\":
                j += 1
            k = text.find("'", j + 1)
            i = k + 1 if k != -1 and k - i <= 8 else i + 1
            continue
        if ch != '"':
            i += 1
            continue
        j = i + 1
        buf = []
        while j < n and text[j] != '"' and text[j] != "\n":
            if text[j] == "\\" and j + 1 < n:
                buf.append({"n": "\n", "t": "\t"}.get(text[j + 1], text[j + 1]))
                j += 2
            else:
                buf.append(text[j])
                j += 1
        if j < n and text[j] == '"':
            out.append((i, j + 1, "".join(buf)))
        i = j + 1
    return out


def ident_before(text: str, pos: int) -> tuple[str, int]:
    """pos 바로 앞(공백 건너뜀)의 식별자 → (이름, 시작 위치)."""
    j = pos
    while j > 0 and text[j - 1] in " \t\r\n":
        j -= 1
    k = j
    while k > 0 and text[k - 1] in IDENT:
        k -= 1
    return text[k:j], k


def call_of_literal(text: str, start: int) -> str:
    """문자열이 어떤 호출의 첫 인자인가: `name("…"` 이면 name, 아니면 ""."""
    j = start
    while j > 0 and text[j - 1] in " \t\r\n":
        j -= 1
    if j == 0 or text[j - 1] != "(":
        return ""
    return ident_before(text, j - 1)[0]


def method_after_literal(text: str, end: int) -> str:
    """`"…".name(` 의 name (상수를 앞에 둔 비교)."""
    j = end
    n = len(text)
    while j < n and text[j] in " \t":
        j += 1
    if j >= n or text[j] != ".":
        return ""
    k = j + 1
    while k < n and text[k] in IDENT:
        k += 1
    return text[j + 1:k] if k < n and text[k] == "(" else ""


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, max(0, pos)) + 1


def uniq(seq) -> list:
    seen, out = set(), []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


# ----------------------------------------------------------------------------- Android: 매니페스트
def _bool(v, default=None):
    if v is None:
        return default
    return str(v).strip().lower() == "true"


def _cls(name: str, package: str) -> str:
    name = (name or "").strip()
    if not name:
        return ""
    if name.startswith("."):
        return package + name
    return name if "." in name else (package + "." + name if package else name)


def _filter_of(f) -> dict:
    data = []
    for d in f.findall("data"):
        item = {k: d.get(A + k) for k in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "pathSuffix",
                                          "pathAdvancedPattern", "mimeType") if d.get(A + k) is not None}
        if item:
            data.append(item)
    return {"actions": [a.get(A + "name") for a in f.findall("action") if a.get(A + "name")],
            "categories": [c.get(A + "name") for c in f.findall("category") if c.get(A + "name")],
            "data": data, "autoVerify": _bool(f.get(A + "autoVerify"), False), "priority": f.get(A + "priority") or ""}


def deeplinks_of(flt: dict) -> list[dict]:
    """intent-filter 하나의 딥링크 주소들. 한 필터 안의 data 는 서로 합쳐진다(스킴 × 호스트 × 경로)."""
    schemes = uniq(d["scheme"] for d in flt["data"] if d.get("scheme"))
    if not schemes:
        return []
    hosts = uniq((d["host"] + (":" + d["port"] if d.get("port") else "")) for d in flt["data"] if d.get("host"))
    paths = []
    for d in flt["data"]:
        if d.get("path"):
            paths.append(d["path"])
        if d.get("pathPrefix"):
            paths.append(d["pathPrefix"] + "*")
        for k in ("pathPattern", "pathAdvancedPattern"):
            if d.get(k):
                paths.append(d[k])
        if d.get("pathSuffix"):
            paths.append("*" + d["pathSuffix"])
    paths = uniq(paths)
    browsable = "android.intent.category.BROWSABLE" in flt["categories"]
    out = []
    for s in schemes:
        web = s in ("http", "https")
        for h in hosts or [""]:
            for p in paths or [""]:
                uri = f"{s}://{h}{p if (not p or p.startswith('/') or p.startswith('*') or p.startswith('.')) else '/' + p}"
                out.append({"uri": uri, "scheme": s, "host": h, "path": p, "browsable": browsable,
                            "kind": ("app-link" if flt["autoVerify"] else "web-link") if web else "custom-scheme",
                            "verified": bool(web and flt["autoVerify"]), "any_host": not h, "any_path": not p})
    return out


def parse_manifest(text: str, strings: dict | None = None) -> dict:
    """AndroidManifest.xml(글) → 구조. 읽지 못하면 {}. strings: data 의 @string/이름 을 값으로 바꿀 때 쓴다."""
    if "<!ENTITY" in text or "<!DOCTYPE" in text:
        return {}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return {}
    # 속성 이름에서 android: 를 지워 둔 매니페스트 (도구를 속이는 보호 기법 — 안드로이드는 속성을 리소스 번호로 읽어서 앱은 그대로 돈다):
    # 접두어 없는 속성을 android: 속성으로도 읽히게 한다
    stripped = 0
    for el in root.iter():
        for k, v in list(el.attrib.items()):
            if not k.startswith("{") and A + k not in el.attrib:
                el.set(A + k, v)
                stripped += el.tag in ("activity", "service", "receiver", "provider", "activity-alias") and k == "name"
    package = root.get("package") or ""
    sdk = root.find("uses-sdk")
    try:
        target = int((sdk.get(A + "targetSdkVersion") if sdk is not None else "") or 0)
        min_sdk = int((sdk.get(A + "minSdkVersion") if sdk is not None else "") or 0)
    except ValueError:
        target = min_sdk = 0
    perms = {}
    for p in root.findall("permission"):
        if p.get(A + "name"):
            perms[p.get(A + "name")] = p.get(A + "protectionLevel") or "normal"
    app = root.find("application")
    out = {"package": package, "target_sdk": target, "min_sdk": min_sdk, "defined_permissions": perms,
           "uses_permissions": [u.get(A + "name") for u in root.iter() if u.tag.startswith("uses-permission") and u.get(A + "name")],
           "shared_user_id": root.get(A + "sharedUserId") or "", "components": [], "application": {},
           "stripped_attrs": stripped}
    if app is None:
        return out
    app_perm = app.get(A + "permission") or ""
    out["application"] = {"name": _cls(app.get(A + "name") or "", package), "debuggable": _bool(app.get(A + "debuggable"), False),
                          "allow_backup": _bool(app.get(A + "allowBackup"), None), "cleartext": _bool(app.get(A + "usesCleartextTraffic"), None),
                          "network_security_config": app.get(A + "networkSecurityConfig") or "", "test_only": _bool(app.get(A + "testOnly"), False),
                          "task_affinity": app.get(A + "taskAffinity"), "permission": app_perm}
    for el in app:
        if el.tag not in COMP_TAGS:
            continue
        raw = el.get(A + "name") or ""
        typ = "activity" if el.tag == "activity-alias" else el.tag
        filters = [_filter_of(f) for f in el.findall("intent-filter")]
        if strings:
            for f in filters:
                for d in f["data"]:
                    for k, v in list(d.items()):
                        if v.startswith("@string/") and strings.get(v[8:]):
                            d[k] = strings[v[8:]]
        exp_attr = el.get(A + "exported")
        if exp_attr is not None:
            exported, how = _bool(exp_attr), "명시"
        elif typ == "provider":
            exported, how = (target and target < 17) or (not target and min_sdk and min_sdk < 17) or False, "기본값"
        else:
            exported, how = bool(filters), ("intent-filter 가 있어 암묵 공개" if filters else "기본값")
        perm = el.get(A + "permission") or app_perm
        c = {"type": typ, "tag": el.tag, "name": _cls(raw, package), "raw": raw, "exported": bool(exported), "exported_how": how,
             "enabled": _bool(el.get(A + "enabled"), True), "permission": perm,
             "read_permission": el.get(A + "readPermission") or "", "write_permission": el.get(A + "writePermission") or "",
             "filters": filters, "launch_mode": el.get(A + "launchMode") or "", "task_affinity": el.get(A + "taskAffinity"),
             "process": el.get(A + "process") or "",
             "meta": {m.get(A + "name"): (m.get(A + "value") or m.get(A + "resource") or "") for m in el.findall("meta-data") if m.get(A + "name")},
             "nav_graphs": [g.get(A + "value") for g in el.findall("nav-graph") if g.get(A + "value")]}
        if el.tag == "activity-alias":
            c["target"] = _cls(el.get(A + "targetActivity") or "", package)
        if typ == "provider":
            c["authorities"] = [a for a in (el.get(A + "authorities") or "").split(";") if a]
            c["grant_uri_permissions"] = _bool(el.get(A + "grantUriPermissions"), False)
            c["path_permissions"] = [{k: pp.get(A + k) for k in ("path", "pathPrefix", "pathPattern", "permission", "readPermission",
                                                                 "writePermission") if pp.get(A + k)} for pp in el.findall("path-permission")]
        c["deeplinks"] = [d for f in filters for d in deeplinks_of(f)] if typ == "activity" else []
        out["components"].append(c)
    _aliases(out["components"])
    return out


def _aliases(comps: list[dict]) -> None:
    """별칭(activity-alias)이 가리키는 화면을 매니페스트에 적힌 지금 이름으로. jadx 는 패키지 이름을 고치면서(ui → p054ui) 화면의 이름만 고쳐 적고 별칭의 targetActivity 는 옛 이름으로 둔다"""
    from .appunpack import dex_name
    names = {c["name"] for c in comps}
    odd = [c for c in comps if c.get("target") and c["target"] not in names]
    now = {dex_name(n): n for n in sorted(names)} if odd else {}
    for c in odd:
        c["target"] = now.get(dex_name(c["target"]), c["target"])


def permission_strength(name: str, man: dict) -> str:
    """권한이 다른 앱을 실제로 막는가 → "none" | "weak"(아무 앱이나 요청 가능) | "strong"(서명·시스템) | "unknown"(이 앱이 정의하지 않음)."""
    if not name:
        return "none"
    level = man.get("defined_permissions", {}).get(name)
    if level is not None:
        base = level.split("|")[0].strip().lower()
        if base in ("signature", "signatureorsystem", "0x2", "0x3", "2", "3") or "signature" in level.lower():
            return "strong"
        return "weak"
    if name.startswith("android.permission."):
        return "strong" if name.rsplit(".", 1)[-1].startswith(("BIND_", "MANAGE_", "DUMP", "BROADCAST_")) else "weak"
    return "unknown"


def system_only(c: dict) -> bool:
    """필터의 액션이 모두 시스템만 보낼 수 있는 방송인가 (공개돼 있어도 다른 앱이 직접 띄울 수는 있다 — 리시버에만 적용)."""
    acts = [a for f in c["filters"] for a in f["actions"]]
    return bool(acts) and c["type"] == "receiver" and all(a.startswith(SYSTEM_ACTIONS) for a in acts)


def launcher_only(c: dict) -> bool:
    """시작 화면일 뿐인 액티비티 (MAIN/LAUNCHER 필터 하나, data 없음)."""
    if c["type"] != "activity" or not c["filters"]:
        return False
    for f in c["filters"]:
        if f["data"] or [a for a in f["actions"] if a != "android.intent.action.MAIN"]:
            return False
    return True


# ----------------------------------------------------------------------------- Android: 처리 코드
def source_index(dest: Path) -> dict[str, Path]:
    """클래스 전체 이름 → 소스 파일. jadx 가 이름을 바꾼 클래스는 `/* renamed from: a.b.c */` 주석의 원래 이름으로도 찾는다."""
    idx: dict[str, Path] = {}
    for base in (dest / "sources", dest / "vendor" / "java"):
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.java")):
            rel = p.relative_to(base).with_suffix("")
            idx.setdefault(".".join(rel.parts), p)
    src = dest / "sources"
    if src.is_dir():
        for p in sorted(src.rglob("*.java")):
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    head = fh.read(4000)
            except OSError:
                continue
            i = head.find("renamed from: ")
            while i != -1:
                j = head.find(" */", i)
                if j == -1:
                    break
                old = head[i + 14:j].strip()
                if "." in old:                              # 클래스 (필드·메서드의 옛 이름에는 점이 없다)
                    idx.setdefault(old, p)
                i = head.find("renamed from: ", j)
    return idx


def read_src(p: Path) -> str:
    try:
        if p.stat().st_size > MAX_SRC:
            return ""
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def code_inputs(text: str) -> dict:
    """처리 클래스가 밖에서 받은 값을 어떻게 읽는가: 쿼리 파라미터·extra 이름, 비교하는 문자열(경로·호스트·액션 분기)."""
    query, extras, routes = [], [], []
    for start, end, val in string_literals(text):
        if not val or len(val) > 200:
            continue
        call = call_of_literal(text, start)
        after = method_after_literal(text, end)
        if call in QUERY_GETTERS:
            query.append(val)
        elif call.startswith("get") and call.endswith("Extra") or call == "hasExtra":
            extras.append(val)
        elif call in BUNDLE_GETTERS:
            recv_end = ident_before(text, text.rfind("(", 0, start))[1]
            before = text[max(0, recv_end - 40):recv_end]
            if "xtras" in before or "undle" in before or "getArguments()" in before or "savedState" in before:
                extras.append(val)
        elif call in COMPARES or after in COMPARES or call == "addURI" or (call == "" and text[max(0, start - 5):start].strip() == "case"):
            routes.append(val)
    reads = [k for k in ("getIntent()", "getData()", "getDataString()", "getExtras()", "getAction()", "getClipData()", "getStringExtra(",
                         "getParcelableExtra(", "getSerializableExtra(", "getLastPathSegment()", "getPathSegments()", "getPath()",
                         "getHost()", "getQuery()", "getFragment()", "getEncodedPath()", "getCallingPackage()", "getCallingActivity()",
                         "getReferrer()") if k in text]
    # 이름이 문자열이 아닌 읽기 (상수 필드이거나, 문자열을 암호화해 둔 앱에서는 복호화 호출)
    hidden = 0
    for key in ("getQueryParameter(", "getStringExtra(", "getParcelableExtra(", "getSerializableExtra(", "getBooleanExtra(", "getIntExtra("):
        i = text.find(key)
        while i != -1:
            if text[i + len(key):i + len(key) + 1] != '"':
                hidden += 1
            i = text.find(key, i + 1)
    return {"query": uniq(query), "extras": uniq(extras), "routes": uniq(routes), "reads": reads, "unnamed_reads": hidden}


def dynamic_receivers(text: str) -> list[dict]:
    """registerReceiver(...) 호출. 인자가 둘이면(권한·공개 플래그 없음) 다른 앱이 보낸 방송도 받는다."""
    out = []
    i = text.find("registerReceiver(")
    while i != -1:
        stmt = text[max(0, text.rfind(";", 0, i), i - 200):i]
        j = i + len("registerReceiver(")
        depth, k, n, parts, cur = 1, j, len(text), [], j
        while k < n and depth:
            ch = text[k]
            if ch == '"':
                e = text.find('"', k + 1)
                while e != -1 and text[e - 1] == "\\":
                    e = text.find('"', e + 1)
                k = e if e != -1 else n - 1
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    parts.append(text[cur:k])
            elif ch == "," and depth == 1:
                parts.append(text[cur:k])
                cur = k + 1
            k += 1
        args = [p.strip() for p in parts if p.strip()]
        if len(args) >= 2 and not text[max(0, i - 6):i].endswith("void "):
            flags = args[-1] if len(args) in (3, 5) else ""
            protected = "NOT_EXPORTED" in flags or flags.strip() == "4" or (len(args) >= 4 and args[2] not in ("null", "(java.lang.String) null"))
            lo = text.rfind("\n    }", 0, i)                           # 같은 메서드 안의 액션 문자열
            hi = text.find("\n    }", i)
            body = text[max(0, lo):hi if hi != -1 else len(text)]
            own = text[j:k]                                         # 호출 인자 안에 필터를 바로 만든 경우 그 액션만
            actions = [v for s, e, v in string_literals(own) if call_of_literal(own, s) in ("IntentFilter", "addAction")] or                       [v for s, e, v in string_literals(body) if call_of_literal(body, s) in ("IntentFilter", "addAction")]
            out.append({"line": line_of(text, i), "args": len(args), "protected": bool(protected), "actions": uniq(actions),
                        "local_manager": "LocalBroadcastManager" in stmt or "localBroadcast" in stmt})
        i = text.find("registerReceiver(", i + 10)
    return [r for r in out if not r["local_manager"]]


SENDERS = ("sendBroadcast", "sendOrderedBroadcast", "sendStickyBroadcast", "startActivity", "startActivityForResult", "startService",
           "startForegroundService", "bindService")
TARGETED = (".setPackage(", ".setClass(", ".setClassName(", ".setComponent(", ".setSelector(")
NOT_METHOD = ("if ", "for ", "while ", "switch ", "try", "else", "catch", "synchronized", "do ", "} ")


def _method_bounds(text: str, pos: int) -> tuple[int, int]:
    """pos 를 감싼 메서드 몸통의 범위 (디컴파일 결과의 들여쓰기 기준: `이름(…) {` 로 끝나는 가장 가까운 윗줄 ~ 같은 들여쓰기의 `}`)."""
    lo = pos
    while True:
        lo = text.rfind("\n", 0, lo)
        if lo <= 0:
            return 0, len(text)
        prev = text.rfind("\n", 0, lo)
        line = text[prev + 1:lo]
        ind = len(line) - len(line.lstrip(" "))
        if line.rstrip().endswith("{") and "(" in line and not line.lstrip().startswith(NOT_METHOD):
            close = text.find("\n" + " " * ind + "}", pos)
            return prev + 1, close if close != -1 else len(text)


def implicit_intents(text: str) -> list[dict]:
    """받는 쪽을 정하지 않은 Intent 에 값을 실어 보내는 곳: 방송은 아무 앱이나 받고, 액티비티·서비스는 같은 액션을 선언한 다른 앱이 가로챈다.
    조건: `X = new Intent("액션")` 또는 X.setAction("액션") 이고, X 에 받는 쪽 지정(setPackage/setClass/setComponent)이 없고, X.putExtra/setData 로 값을 싣는다."""
    out = []
    for name in SENDERS:
        key = name + "("
        i = text.find(key)
        while i != -1:
            j = i + len(key)
            k = j
            while k < len(text) and text[k] in IDENT:
                k += 1
            var = text[j:k]
            if (i > 0 and text[i - 1] in IDENT) or not var or var in ("new", "this", "null") or k >= len(text) or text[k] not in ",)":
                i = text.find(key, i + 1)
                continue
            rest = text[k:k + 200]
            close = rest.find(")")
            more = rest[:close].strip() if close != -1 else ""
            lo, hi = _method_bounds(text, i)
            body = text[lo:hi]
            decl, action = -1, ""
            for marker in (var + " = new android.content.Intent(", var + " = new Intent("):
                decl = body.find(marker)
                if decl != -1:
                    arg = body[decl + len(marker):body.find(";", decl)].strip()
                    lits = string_literals(arg)
                    if arg.startswith('"') and lits:
                        action = lits[0][2]
                    elif arg not in (")", ""):
                        decl = -2                       # new Intent(context, X.class) 등: 받는 쪽이 정해져 있다
                    break
            sa = body.find(var + ".setAction(")
            if decl != -2 and not action and sa != -1:
                lits = string_literals(body[sa:body.find(";", sa)])
                action = lits[0][2] if lits else ""
            if decl >= 0 and action and not any((var + t) in body for t in TARGETED):
                keys = [v for s_, e_, v in string_literals(body) if call_of_literal(body, s_) == "putExtra"
                        and body[max(0, s_ - 10 - len(var)):s_].lstrip().startswith(var + ".")]
                carries = bool(keys) or (var + ".putExtras(") in body or (var + ".setData(") in body or (var + ".setClipData(") in body
                perm = name.startswith("send") and more.startswith(",") and more[1:].strip() not in ("null", "(java.lang.String) null")
                if carries and not perm:
                    out.append({"line": line_of(text, i), "call": name, "action": action, "extras": uniq(keys)[:10],
                                "custom": not action.startswith("android.")})
            i = text.find(key, i + 1)
    return sorted(out, key=lambda r: r["line"])


def js_interfaces(text: str) -> dict:
    """웹 페이지에 내준 객체: addJavascriptInterface(obj, "name") 의 이름, @JavascriptInterface 가 붙은 메서드."""
    names = []
    for start, end, val in string_literals(text):
        lo = text.rfind("addJavascriptInterface(", max(0, start - 300), start)
        if lo != -1 and ")" not in text[end:end + 3].replace(" ", "")[1:] and text.find(";", lo, start) == -1:
            names.append(val)
    methods = []
    i = text.find("JavascriptInterface")
    while i != -1:
        if text[max(0, i - 40):i].rstrip(". \tabcdefghijklmnopqrstuvwxyz").endswith("@"):
            j = text.find("(", i)
            nl = text.find("\n", i)
            j = text.find("(", nl) if nl != -1 else j
            if j != -1:
                nm, _ = ident_before(text, j)
                if nm:
                    methods.append({"name": nm, "line": line_of(text, j)})
        i = text.find("JavascriptInterface", i + 10)
    return {"names": uniq(names), "methods": methods}


def nav_deeplinks(dest: Path) -> list[dict]:
    """res/navigation/*.xml 의 <deepLink app:uri="…"> (빌드 때 매니페스트 필터로 펼쳐지지만 목적지 이름은 여기에만 있다)."""
    out = []
    nav = dest / "resources" / "res" / "navigation"
    if not nav.is_dir():
        return out
    for p in sorted(nav.glob("*.xml")):
        txt = read_src(p)
        if not txt or "<!ENTITY" in txt:
            continue
        try:
            root = ET.fromstring(txt)
        except ET.ParseError:
            continue
        for parent in root.iter():
            for d in parent.findall("deepLink"):
                uri = d.get(APPNS + "uri") or ""
                if uri:
                    out.append({"uri": uri, "destination": parent.get(A + "name") or parent.get(A + "id") or "", "graph": p.name,
                                "action": d.get(APPNS + "action") or "", "mime": d.get(APPNS + "mimeType") or ""})
    return out


def network_config(dest: Path, ref: str) -> dict:
    """res/xml/<network_security_config>.xml: 평문 허용 범위, 사용자 설치 인증서 신뢰, 핀 설정."""
    if not ref.startswith("@xml/"):
        return {}
    p = dest / "resources" / "res" / "xml" / (ref[5:] + ".xml")
    txt = read_src(p) if p.exists() else ""
    if not txt or "<!ENTITY" in txt:
        return {}
    try:
        root = ET.fromstring(txt)
    except ET.ParseError:
        return {}
    out = {"file": p.relative_to(dest).as_posix(), "cleartext_base": None, "cleartext_domains": [], "user_ca": False, "user_ca_debug_only": False,
           "pins": [], "line": 1}
    base = root.find("base-config")
    if base is not None:
        out["cleartext_base"] = _bool(base.get("cleartextTrafficPermitted"), None)
        out["user_ca"] = any(c.get("src") == "user" for c in base.iter("certificates"))
    for dc in root.findall("domain-config"):
        doms = [d.text.strip() for d in dc.findall("domain") if d.text]
        if _bool(dc.get("cleartextTrafficPermitted"), False):
            out["cleartext_domains"] += doms
        if any(c.get("src") == "user" for c in dc.iter("certificates")):
            out["user_ca"] = True
        if dc.find("pin-set") is not None:
            out["pins"] += doms
    dbg = root.find("debug-overrides")
    if dbg is not None and any(c.get("src") == "user" for c in dbg.iter("certificates")) and not out["user_ca"]:
        out["user_ca_debug_only"] = True
    i = txt.find('src="user"')
    out["line"] = line_of(txt, i) if i != -1 else 1
    return out


def string_resources(dest: Path) -> dict[str, str]:
    """res/values/strings.xml 의 이름 → 값."""
    p = dest / "resources" / "res" / "values" / "strings.xml"
    txt = read_src(p) if p.exists() else ""
    if not txt or "<!ENTITY" in txt:
        return {}
    try:
        root = ET.fromstring(txt)
    except ET.ParseError:
        return {}
    return {e.get("name"): (e.text or "") for e in root.findall("string") if e.get("name")}


def numeric_arg_calls(text: str, counts: dict) -> None:
    """`어떤.클래스.메서드(숫자)` 꼴 호출을 클래스별로 센다 — 문자열을 숫자 열쇠로 바꿔 놓고 실행 때 풀어 주는 보호 기법의 흔적."""
    i = text.find("(")
    n = len(text)
    while i != -1:
        j = i + 1
        if j < n and text[j] == "-":
            j += 1
        k = j
        while k < n and text[k].isdigit():
            k += 1
        if k - j >= 4 and k < n and text[k] == ")":
            name, st = ident_before(text, i)
            if name and st > 0 and text[st - 1] == ".":
                e = st - 1
                b = e
                while b > 0 and (text[b - 1] in IDENT or text[b - 1] == "."):
                    b -= 1
                cls = text[b:e]
                if "." in cls:
                    counts[cls] = counts.get(cls, 0) + 1
        i = text.find("(", i + 1)


_PRIMS = ("byte", "short", "int", "char", "long")


def class_decryptor(text: str) -> str:
    """클래스마다 넣어 둔 문자열 복호화 메서드의 이름: `private static String 이름(숫자형 2~4개)` — 없으면 ''.
    (클래스의 바이트 배열에서 숫자 인자로 글자를 꺼내 문자열을 만드는 보호 기법)"""
    for key in ("private static java.lang.String ", "private static String "):
        i = text.find(key)
        while i != -1:
            j = text.find("(", i)
            k = text.find(")", j)
            if j != -1 and k != -1 and j - i - len(key) <= 40:
                params = [x.strip().split(" ")[0] for x in text[j + 1:k].split(",")]
                if 2 <= len(params) <= 4 and all(x in _PRIMS for x in params):
                    return text[i + len(key):j].strip()
            i = text.find(key, i + 1)
    return ""


def android_surface(dest: Path, signing: dict | None = None) -> dict:
    """푼 apk 폴더 → 표면 목록. 매니페스트가 없으면 {}."""
    mp = dest / "resources" / "AndroidManifest.xml"
    if not mp.exists():
        return {}
    mtext = read_src(mp)
    strs = string_resources(dest)
    man = parse_manifest(mtext, strs)
    if not man:
        return {}
    idx = source_index(dest)
    man["platform"] = "android"
    man["manifest"] = mp.relative_to(dest).as_posix()
    for c in man["components"]:
        at = mtext.find(f'android:name="{c["raw"]}"') if c["raw"] else -1
        c["line"] = line_of(mtext, at) if at != -1 else 1
        cls = c.get("target") or c["name"]
        p = idx.get(cls)
        c["file"] = p.relative_to(dest).as_posix() if p else ""
        c["in_app_code"] = bool(p) and "vendor" not in (p.relative_to(dest).parts[:1])
        c["perm_strength"] = permission_strength(c["permission"], man)
        if c["type"] == "provider":
            c["read_strength"] = permission_strength(c["read_permission"] or c["permission"], man)
            c["write_strength"] = permission_strength(c["write_permission"] or c["permission"], man)
        txt = read_src(p) if p else ""
        c["inputs"] = code_inputs(txt) if txt else {"query": [], "extras": [], "routes": [], "reads": [], "unnamed_reads": 0}
        c["handlers"] = [m for m in LIFECYCLE[c["type"]] if (" " + m + "(") in txt] if txt else []
        for d in c["deeplinks"]:
            d["examples"] = example_uris(d, c["inputs"])
            d["example"] = d["examples"][0]
    # 코드 전체: 동적 리시버, JS 인터페이스
    dyn, jsi, imp = [], [], []
    checks, prot = [], {}
    numcalls: dict[str, int] = {}
    decs: dict[str, int] = {}
    nfiles = 0
    src = dest / "sources"
    if src.is_dir():
        for p in sorted(src.rglob("*.java")):
            txt = read_src(p)
            if not txt:
                continue
            rel = p.relative_to(dest).as_posix()
            numeric_arg_calls(txt, numcalls)
            nfiles += 1
            checks += appchecks.scan_java(rel, txt)
            appchecks.note_protections(rel, txt, prot)
            dn = class_decryptor(txt)
            if dn:
                decs[dn] = decs.get(dn, 0) + 1
            if "registerReceiver(" in txt:
                for r in dynamic_receivers(txt):
                    dyn.append({"file": rel, **r})
            if "new android.content.Intent(" in txt or ".setAction(" in txt:
                for r in implicit_intents(txt):
                    imp.append({"file": rel, **r})
            if "JavascriptInterface" in txt:
                j = js_interfaces(txt)
                if j["names"] or j["methods"]:
                    jsi.append({"file": rel, **j})
    man["dynamic_receivers"] = dyn
    # 라이브러리로 갈라낸 것(vendor/java 아래에 있는 androidx·SDK 의 컴포넌트)은 빠진 것이 아니다
    vend = dest / "vendor" / "java"

    def _in_vendor(name: str) -> bool:
        parts = name.split("$")[0].split(".")
        if (vend.joinpath(*parts[:-1]) / (parts[-1] + ".java")).exists():
            return True
        return any(vend.joinpath(*parts[:k]).is_dir() for k in (2, 3) if len(parts) > k) or             any(vend.joinpath("_obf", *parts[:k]).is_dir() for k in (1, 2) if len(parts) > k)
    man["missing_classes"] = sorted(c["name"] for c in man["components"] if not c["file"] and c["enabled"] and "." in c["name"] and not _in_vendor(c["name"]))
    man["js_interfaces"] = jsi
    man["implicit_intents"] = imp
    # 문자열 암호화: 한 클래스의 `메서드(숫자)` 호출이 앱 전체에 깔려 있으면 (파일당 평균 1회 이상, 500회 이상)
    man["string_encryption"] = {}
    if numcalls:
        cls, n = max(numcalls.items(), key=lambda kv: kv[1])
        if n >= 500 and n >= nfiles * 0.5:
            f = idx.get(cls)
            src_txt = read_src(f) if f else ""
            man["string_encryption"] = {"class": cls, "calls": n, "files": nfiles, "file": f.relative_to(dest).as_posix() if f else "",
                                        "native": " native " in src_txt or "loadLibrary" in src_txt}
    if decs and not man["string_encryption"]:
        name, n = max(decs.items(), key=lambda kv: kv[1])
        if n >= 50 and n >= nfiles * 0.01:
            man["string_encryption"] = {"class": "", "per_class": name, "calls": n, "files": nfiles, "file": "", "native": False}
    man["nav_deeplinks"] = nav_deeplinks(dest)
    man["network"] = network_config(dest, man["application"].get("network_security_config", ""))
    if signing:
        man["signing"] = signing
    appchecks.finish(man, dest, checks, prot, strs)
    return man


def example_uris(d: dict, inputs: dict) -> list[str]:
    """딥링크 하나를 실제로 열 수 있는 주소 모양으로 (와일드카드는 채우고, 코드가 읽는 쿼리 이름을 붙임).
    필터가 경로를 정하지 않았으면 처리 코드가 비교하는 경로("/…")마다 하나씩 낸다."""
    base = d["uri"].replace(".*", "x").replace("*", "x")
    if d["any_host"]:
        base += "host"
    q = "&".join(f"{k}=VALUE" for k in inputs.get("query", [])[:6])
    routes = [r for r in inputs.get("routes", []) if r.startswith("/") and " " not in r][:12] if d["any_path"] else []
    return [base + r + ("?" + q if q else "") for r in (routes or [""])]


# ----------------------------------------------------------------------------- iOS
IOS_INPUT_SELECTORS = (
    ("application:openURL:options:", "URL 스킴으로 열림"), ("application:openURL:sourceApplication:annotation:", "URL 스킴으로 열림(옛 방식)"),
    ("application:handleOpenURL:", "URL 스킴으로 열림(옛 방식)"), ("scene:openURLContexts:", "URL 스킴으로 열림(Scene)"),
    ("application:continueUserActivity:restorationHandler:", "유니버설 링크·Handoff"), ("scene:continueUserActivity:", "유니버설 링크(Scene)"),
    ("scene:willConnectToSession:options:", "앱 시작 때 URL·활동 전달(Scene)"),
    ("userContentController:didReceiveScriptMessage:", "웹 페이지 → 앱 메시지(WKScriptMessageHandler)"),
    ("webView:decidePolicyForNavigationAction:decisionHandler:", "웹뷰 주소 이동 가로채기"),
    ("webView:shouldStartLoadWithRequest:navigationType:", "UIWebView 주소 이동 가로채기(폐기된 웹뷰)"),
    ("application:didReceiveRemoteNotification:fetchCompletionHandler:", "푸시 알림 내용"),
    ("userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:", "알림을 눌러 들어옴"),
    ("application:performActionForShortcutItem:completionHandler:", "홈 화면 바로가기"),
    ("application:handleEventsForBackgroundURLSession:completionHandler:", "백그라운드 전송 완료"),
    ("pasteboard", "클립보드 읽기"), ("addScriptMessageHandler:name:", "웹 페이지에 메시지 통로 등록"),
    ("evaluateJavaScript:completionHandler:", "웹뷰에서 스크립트 실행"), ("loadHTMLString:baseURL:", "웹뷰에 HTML 직접 넣음"),
    ("loadFileURL:allowingReadAccessToURL:", "웹뷰에 로컬 파일 읽기 허용"),
)
IOS_RISKY_IMPORTS = (
    ("_CC_MD5", "MD5"), ("_CC_SHA1", "SHA-1"), ("_CCCrypt", "CommonCrypto 대칭 암호(모드·키 확인)"), ("_rand", "rand()"), ("_random", "random()"),
    ("_srand", "srand()"), ("_strcpy", "strcpy"), ("_strcat", "strcat"), ("_sprintf", "sprintf"), ("_vsprintf", "vsprintf"), ("_gets", "gets"),
    ("_system", "system()"), ("_popen", "popen()"), ("_dlopen", "dlopen()"), ("_NSLog", "NSLog (로그에 남는 값 확인)"),
    ("_ptrace", "ptrace (디버거 방지)"), ("_fork", "fork()"), ("_sqlite3_exec", "sqlite3_exec (문자열로 만든 SQL 확인)"),
    ("_SecTrustEvaluate", "인증서 검증을 직접 다룸"), ("_UIPasteboard", "클립보드"), ("_NSKeyedUnarchiver", "NSKeyedUnarchiver (역직렬화)"),
)
PRINTABLE = set(range(0x20, 0x7F))


def ascii_strings(data: bytes, min_len: int = 5, limit: int = 400_000):
    """바이너리의 ASCII 문자열 (길이 min_len 이상)."""
    out = []
    start = -1
    for i, b in enumerate(data):
        if b in PRINTABLE:
            if start == -1:
                start = i
        else:
            if start != -1 and i - start >= min_len:
                out.append(data[start:i].decode("ascii"))
                if len(out) >= limit:
                    return out
            start = -1
    if start != -1 and len(data) - start >= min_len:
        out.append(data[start:].decode("ascii"))
    return out


def classify_strings(strings: list[str], own_schemes=()) -> dict:
    """문자열에서 주소·스킴 경로·외부 입력 메서드·위험 함수 이름을 고른다."""
    urls, scheme_uris, selectors, imports, secrets, sql, classes = [], [], [], [], [], [], []
    own = tuple(s.lower() + "://" for s in own_schemes if s)
    sel_names = {s for s, _ in IOS_INPUT_SELECTORS}
    imp_names = {s for s, _ in IOS_RISKY_IMPORTS}
    for s in strings:
        t = s.strip()
        if len(t) > 600:
            continue
        low = t.lower()
        if low.startswith(("http://", "https://", "ws://", "wss://", "ftp://")) and "." in t[7:] and " " not in t:
            if not low.startswith(("http://www.w3.org", "http://www.apple.com/dtds", "https://www.apple.com/appleca", "http://ns.adobe.com",
                                   "http://schemas.", "http://crl.", "http://ocsp.", "https://developer.apple.com", "http://purl.org",
                                   "http://xml.org", "http://www.openssl.org")):
                urls.append(t)
        elif own and low.startswith(own):
            scheme_uris.append(t)
        elif "://" in t and " " not in t and len(t) < 200 and t.split("://", 1)[0].replace("-", "").replace(".", "").replace("+", "").isalnum() \
                and t[0].isalpha() and not low.startswith(("file://", "data://", "about://", "x-apple", "itms", "tel://", "mailto://", "sms://")):
            scheme_uris.append(t)
        if t in sel_names:
            selectors.append(t)
        if t in imp_names:
            imports.append(t)
        up = t[:7].upper()
        if up in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ") and ("%@" in t or "%s" in t or "%d" in t) and (" FROM " in t.upper() or " INTO " in t.upper() or " SET " in t.upper()):
            sql.append(t)
        if looks_secret(t):
            secrets.append(t)
    return {"urls": uniq(urls)[:400], "scheme_uris": uniq(scheme_uris)[:300], "selectors": uniq(selectors), "imports": uniq(imports),
            "secrets": uniq(secrets)[:100], "sql_formats": uniq(sql)[:60], "classes": classes}


def looks_secret(t: str) -> bool:
    """널리 알려진 키 모양 (접두사로 판별)."""
    if t.startswith(("AKIA", "ASIA")) and len(t) == 20 and t.isalnum() and t.isupper():
        return True
    if t.startswith("AIza") and len(t) == 39:
        return True
    if t.startswith(("sk_live_", "rk_live_", "sk-ant-", "xoxb-", "xoxp-", "ghp_", "gho_", "glpat-")) and len(t) >= 20:
        return True
    if t.startswith("-----BEGIN ") and "PRIVATE KEY" in t:
        return True
    if t.startswith("eyJ") and t.count(".") == 2 and len(t) > 60 and " " not in t:
        return True
    return False


def ios_surface(dest: Path) -> dict:
    """푼 ipa 폴더 → 표면 목록."""
    apps = sorted((dest / "Payload").glob("*.app")) if (dest / "Payload").is_dir() else []
    if not apps:
        return {}
    app = apps[0]
    out = {"platform": "ios", "app": app.name, "url_schemes": [], "query_schemes": [], "document_types": [], "associated_domains": [],
           "ats": {}, "entitlements": {}, "extensions": [], "binary": {}, "flags": {}}
    ip = app / "Info.plist"
    pl = {}
    if ip.exists():
        try:
            pl = plistlib.loads(ip.read_bytes())
        except Exception:
            pl = {}
    out["package"] = str(pl.get("CFBundleIdentifier") or "")
    out["info_plist"] = ip.relative_to(dest).as_posix()
    for t in pl.get("CFBundleURLTypes") or []:
        if isinstance(t, dict):
            for s in t.get("CFBundleURLSchemes") or []:
                out["url_schemes"].append({"scheme": str(s), "name": str(t.get("CFBundleURLName") or ""), "role": str(t.get("CFBundleTypeRole") or "")})
    out["query_schemes"] = [str(s) for s in pl.get("LSApplicationQueriesSchemes") or []]
    for t in pl.get("CFBundleDocumentTypes") or []:
        if isinstance(t, dict):
            out["document_types"].append({"name": str(t.get("CFBundleTypeName") or ""), "types": [str(x) for x in t.get("LSItemContentTypes") or []]})
    ats = pl.get("NSAppTransportSecurity") or {}
    if isinstance(ats, dict):
        out["ats"] = {"arbitrary_loads": bool(ats.get("NSAllowsArbitraryLoads")), "arbitrary_web": bool(ats.get("NSAllowsArbitraryLoadsInWebContent")),
                      "local_networking": bool(ats.get("NSAllowsLocalNetworking")),
                      "exceptions": [{"domain": str(k), "insecure_http": bool(v.get("NSExceptionAllowsInsecureHTTPLoads") or v.get("NSTemporaryExceptionAllowsInsecureHTTPLoads")),
                                      "min_tls": str(v.get("NSExceptionMinimumTLSVersion") or ""), "subdomains": bool(v.get("NSIncludesSubdomains"))}
                                     for k, v in (ats.get("NSExceptionDomains") or {}).items() if isinstance(v, dict)]}
    out["flags"] = {"file_sharing": bool(pl.get("UIFileSharingEnabled")), "open_in_place": bool(pl.get("LSSupportsOpeningDocumentsInPlace")),
                    "background_modes": [str(x) for x in pl.get("UIBackgroundModes") or []],
                    "activity_types": [str(x) for x in pl.get("NSUserActivityTypes") or []],
                    "usage_descriptions": sorted(k for k in pl if k.startswith("NS") and k.endswith("UsageDescription"))}
    ep = app / "entitlements.plist"
    if ep.exists():
        try:
            ent = plistlib.loads(ep.read_bytes())
        except Exception:
            ent = {}
        out["associated_domains"] = [str(x) for x in ent.get("com.apple.developer.associated-domains") or []]
        out["entitlements"] = {"get_task_allow": bool(ent.get("get-task-allow")), "keychain_groups": [str(x) for x in ent.get("keychain-access-groups") or []],
                               "app_groups": [str(x) for x in ent.get("com.apple.security.application-groups") or []],
                               "aps_environment": str(ent.get("aps-environment") or ""), "file": ep.relative_to(dest).as_posix(),
                               "icloud": [str(x) for x in ent.get("com.apple.developer.icloud-container-identifiers") or []]}
    plug = app / "PlugIns"
    if plug.is_dir():
        for ex in sorted(plug.glob("*.appex")):
            try:
                epl = plistlib.loads((ex / "Info.plist").read_bytes())
            except Exception:
                continue
            ne = epl.get("NSExtension") or {}
            out["extensions"].append({"name": ex.name, "point": str(ne.get("NSExtensionPointIdentifier") or ""), "id": str(epl.get("CFBundleIdentifier") or "")})
    exe = app / str(pl.get("CFBundleExecutable") or "")
    if pl.get("CFBundleExecutable") and exe.is_file() and exe.stat().st_size <= 512 * 1024 * 1024:
        data = exe.read_bytes()
        strs = ascii_strings(data)
        cl = classify_strings(strs, [s["scheme"] for s in out["url_schemes"]])
        cl["strings"] = len(strs)
        cl["file"] = exe.relative_to(dest).as_posix()
        out["binary"] = cl
    return out


# ----------------------------------------------------------------------------- 점검 항목
def _f(file, line, rule, desc, code, cat="CONFIG") -> dict:
    return {"file": file, "line": int(line or 1), "cat": cat, "rule": rule, "desc": desc, "code": code[:300]}


def android_findings(s: dict) -> list[dict]:
    """표면 목록에서 확인이 필요한 것만 (시작 화면·시스템 방송만 받는 리시버·강한 권한으로 막힌 것은 목록에만 남긴다)."""
    out = []
    mf = s.get("manifest", "resources/AndroidManifest.xml")
    app = s.get("application", {})
    if app.get("debuggable"):
        out.append(_f(mf, 1, "android-app-debuggable", "디버그 가능한 빌드 (android:debuggable=true) — 앱 데이터·메모리를 그대로 읽을 수 있음", "android:debuggable=\"true\""))
    if app.get("test_only"):
        out.append(_f(mf, 1, "android-app-testonly", "testOnly 빌드", "android:testOnly=\"true\""))
    for c in s.get("components", []):
        if not c["enabled"]:
            continue
        where = (c["file"] or "(소스 없음)") + ("" if c.get("in_app_code") or not c["file"] else " · 라이브러리가 넣은 컴포넌트")
        lib = bool(c["file"]) and not c.get("in_app_code")
        ins = c.get("inputs", {})
        reads = ", ".join((["쿼리 " + "·".join(ins.get("query", [])[:8])] if ins.get("query") else []) +
                          (["extra " + "·".join(ins.get("extras", [])[:8])] if ins.get("extras") else []) +
                          ([f"이름을 알 수 없는 읽기 {ins['unnamed_reads']}곳(상수 필드이거나 암호화된 문자열)"] if ins.get("unnamed_reads") else []))
        if c["deeplinks"]:
            uris = uniq(d["uri"] for d in c["deeplinks"])
            web = any(d["browsable"] for d in c["deeplinks"])
            unv = [d["uri"] for d in c["deeplinks"] if d["kind"] == "web-link"]
            cus = [d["uri"] for d in c["deeplinks"] if d["kind"] == "custom-scheme"]
            notes = []
            if web:
                notes.append("웹 페이지의 링크로 열림(BROWSABLE)")
            if cus:
                notes.append("커스텀 스킴은 다른 앱도 같은 스킴을 등록해 가로챌 수 있음")
            if unv:
                notes.append("http(s) 링크인데 autoVerify 없음 — 검증되지 않은 앱 링크")
            if not c["exported"]:
                notes.append("exported=false 라 실제로는 열리지 않음")
            out.append(_f(mf, c["line"], "android-deeplink",
                          f"딥링크 {len(uris)}개 → {c['name'].rsplit('.', 1)[-1]} ({where})" + (f" — 읽는 값: {reads}" if reads else "") +
                          (" — " + "; ".join(notes) if notes else ""),
                          " | ".join(uniq(x for d in c["deeplinks"] for x in (d.get("examples") or [d["uri"]])))[:300]))
        if not c["exported"]:
            if c["type"] == "provider" and c.get("grant_uri_permissions") and not c["name"].endswith(".FileProvider"):
                out.append(_f(mf, c["line"], "android-provider-grant-uri",
                              f"공개되지 않은 프로바이더지만 grantUriPermissions=true — 앱이 넘겨주는 Intent(플래그)로 다른 앱이 읽고 쓸 수 있음 "
                              f"({c['name'].rsplit('.', 1)[-1]}, {where})", "authorities=" + ";".join(c.get("authorities", []))))
            continue
        if launcher_only(c) and not (ins.get("query") or ins.get("extras")):
            continue
        if system_only(c):
            continue
        if c["type"] == "provider":
            strengths = (c.get("read_strength", "none"), c.get("write_strength", "none"))
            if "strong" == strengths[0] == strengths[1]:
                continue
            gap = "권한 없음" if strengths == ("none", "none") else f"읽기 {strengths[0]} / 쓰기 {strengths[1]}"
            out.append(_f(mf, c["line"], "android-exported-provider",
                          f"다른 앱에 공개된 콘텐츠 프로바이더 ({gap}) — {c['name'].rsplit('.', 1)[-1]} ({where}), 처리 메서드 {', '.join(c.get('handlers') or ['?'])}",
                          "content://" + (c.get("authorities") or ["?"])[0]))
            continue
        st = c["perm_strength"]
        if st == "strong" or (lib and st == "unknown"):
            continue
        if c["deeplinks"] and not [f for f in c["filters"] if not f["data"] and f["actions"] and f["actions"] != ["android.intent.action.VIEW"]]:
            continue                                    # 딥링크 항목으로 이미 냈다
        acts = uniq(a for f in c["filters"] for a in f["actions"])
        guard = {"none": "권한 없음", "weak": f"권한 {c['permission']} 은 아무 앱이나 요청 가능(보호 수준 normal/dangerous)",
                 "unknown": f"권한 {c['permission']} 의 정의가 이 앱에 없음(보호 수준 확인)"}[st]
        kind = {"activity": "액티비티", "service": "서비스", "receiver": "리시버"}[c["type"]]
        out.append(_f(mf, c["line"], "android-exported-" + c["type"],
                      f"다른 앱이 직접 띄울 수 있는 {kind} ({guard}; 공개: {c['exported_how']}) — {c['name'].rsplit('.', 1)[-1]} ({where})" +
                      (f" — 읽는 값: {reads}" if reads else "") + (f" — 액션 {', '.join(acts[:4])}" if acts else ""),
                      f"{c['tag']} {c['name']}"))
    for r in s.get("dynamic_receivers", []):
        if not r["protected"]:
            out.append(_f(r["file"], r["line"], "android-dynamic-receiver",
                          "코드에서 등록한 리시버에 권한·비공개 플래그가 없음 — 다른 앱이 보낸 방송을 그대로 받는다" +
                          (f" (액션 {', '.join(r['actions'][:4])})" if r["actions"] else ""), "registerReceiver(…)"))
    for r in s.get("implicit_intents", []):
        bc = r["call"].startswith("send")
        if not bc and not r["custom"]:
            continue                                    # 표준 액션(VIEW·SEND …)으로 다른 앱을 여는 것은 정상 동작이다 — 목록에만 남긴다
        what = ("받는 쪽을 정하지 않은 방송에 값을 실어 보냄 — 같은 액션을 등록한 아무 앱이나 받는다" if bc else
                "받는 쪽을 정하지 않은 Intent 로 화면·서비스를 띄우며 값을 실음 — 같은 액션을 선언한 다른 앱이 가로챌 수 있다")
        out.append(_f(r["file"], r["line"], "android-implicit-broadcast" if bc else "android-implicit-intent",
                      f"{what} (액션 {r['action']}" + (f"; 실은 값 {', '.join(r['extras'])}" if r["extras"] else "") + ")", f"{r['call']}(…)"))
    net = s.get("network") or {}
    if net.get("user_ca"):
        out.append(_f(net["file"], net["line"], "android-nsc-user-ca", "사용자가 설치한 인증서를 신뢰 — 기기에 인증서를 심으면 통신을 가로챌 수 있음",
                      '<certificates src="user"/>'))
    for d in s.get("nav_deeplinks", []):
        out.append(_f("resources/res/navigation/" + d["graph"], 1, "android-nav-deeplink",
                      f"navigation 그래프의 딥링크 → 목적지 {d['destination']} (인자는 주소의 {{이름}} 자리에서 들어옴)", d["uri"]))
    return out + s.get("static_checks", [])


def ios_findings(s: dict) -> list[dict]:
    out = []
    ip = s.get("info_plist", "Info.plist")
    b = s.get("binary") or {}
    bf = b.get("file", ip)
    sel = b.get("selectors", [])
    desc_of = dict(IOS_INPUT_SELECTORS)
    for u in s.get("url_schemes", []):
        handlers = [x for x in sel if "openURL" in x or "handleOpenURL" in x]
        routes = [x for x in b.get("scheme_uris", []) if x.lower().startswith(u["scheme"].lower() + "://")]
        out.append(_f(ip, 1, "ios-url-scheme-entry",
                      f"URL 스킴 {u['scheme']}:// — 다른 앱·웹 페이지가 값을 실어 앱을 연다" +
                      (f" (처리 메서드: {', '.join(handlers[:3])})" if handlers else " (바이너리에서 처리 메서드 이름을 찾지 못함)") +
                      (f" — 바이너리에 든 경로 {len(routes)}개" if routes else ""),
                      (" | ".join(routes[:6]) or u["scheme"] + "://")))
    for d in s.get("associated_domains", []):
        out.append(_f(s.get("entitlements", {}).get("file", ip), 1, "ios-universal-link",
                      "연결 도메인 — 이 도메인의 링크가 앱으로 들어온다 (처리: application:continueUserActivity:…)", d))
    ats = s.get("ats") or {}
    if ats.get("arbitrary_loads") or ats.get("arbitrary_web"):
        out.append(_f(ip, 1, "ios-ats-off", "ATS 해제 — 모든 도메인에 평문 HTTP 허용", "NSAllowsArbitraryLoads"))
    for e in ats.get("exceptions", []):
        if e["insecure_http"] or e["min_tls"] in ("TLSv1.0", "TLSv1.1"):
            out.append(_f(ip, 1, "ios-ats-exception", f"ATS 예외 — {e['domain']} 에 평문 HTTP 또는 낮은 TLS 허용", e["domain"]))
    ent = s.get("entitlements") or {}
    if ent.get("get_task_allow"):
        out.append(_f(ent.get("file", ip), 1, "ios-get-task-allow", "get-task-allow=true — 디버거를 붙일 수 있는 개발용 서명 빌드", "get-task-allow"))
    fl = s.get("flags") or {}
    if fl.get("file_sharing"):
        out.append(_f(ip, 1, "ios-file-sharing", "UIFileSharingEnabled — Documents 폴더가 파일 앱·PC 에 그대로 노출됨", "UIFileSharingEnabled"))
    for x in sel:
        if "openURL" in x or "handleOpenURL" in x:
            continue
        out.append(_f(bf, 1, "ios-input-handler", f"외부 입력을 받는 메서드: {desc_of.get(x, '')}", x))
    for x in b.get("imports", []):
        d = dict(IOS_RISKY_IMPORTS).get(x, "")
        if x in ("_NSLog", "_dlopen", "_fork", "_ptrace", "_random", "_UIPasteboard", "_SecTrustEvaluate"):
            continue                                    # 흔해서 그 자체로는 신호가 아니다 — 목록에만 남긴다
        out.append(_f(bf, 1, "ios-risky-import", f"위험하거나 약한 함수를 가져다 씀: {d}", x))
    # 같은 종류가 수십 개씩 나오는 것은 한 건으로 묶는다 (전체 목록은 APP_SURFACE.json 의 binary 항목)
    plain = [x for x in b.get("urls", []) if x.lower().startswith(("http://", "ws://", "ftp://"))
             and not x.lower().startswith(("http://localhost", "http://127.0.0.1"))]
    if plain:
        out.append(_f(bf, 1, "ios-cleartext-url", f"바이너리에 든 평문(HTTP) 주소 {len(plain)}개 — 실제로 통신에 쓰는지, ATS 예외와 맞물리는지 확인",
                      " | ".join(plain[:8])))
    if b.get("secrets"):
        out.append(_f(bf, 1, "ios-embedded-secret", f"바이너리에 든 키·토큰 모양의 문자열 {len(b['secrets'])}개",
                      " | ".join(x[:12] + "…" for x in b["secrets"][:6])))
    if b.get("sql_formats"):
        out.append(_f(bf, 1, "ios-sql-format", f"서식 문자열로 조립하는 SQL {len(b['sql_formats'])}개 (값이 그대로 들어가면 SQL 주입 — 내장 라이브러리의 것일 수 있음)",
                      " | ".join(b["sql_formats"][:4]), cat="SQLI"))
    return out


def findings(s: dict) -> list[dict]:
    keys = [_f(k["file"], 1, "app-key-file", f"앱 안에 개인 열쇠 파일이 들어 있다 ({k['kind']}) — 앱을 풀면 누구나 꺼내고, 여는 비밀번호도 앱 안에 있다", k["file"].rsplit("/", 1)[-1]) for k in s.get("key_files") or []]
    if s.get("platform") == "android":
        return android_findings(s) + keys
    if s.get("platform") == "ios":
        return ios_findings(s) + keys
    return []


# ----------------------------------------------------------------------------- 출력
def to_markdown(s: dict, unpack: dict | None = None) -> str:
    L = []
    if s.get("platform") == "android":
        L.append(f"# 외부 입력 표면 — Android {s.get('package')}")
        L.append(f"targetSdk {s.get('target_sdk')} · minSdk {s.get('min_sdk')}\n")
        comps = [c for c in s["components"] if c["enabled"]]
        dl = [(c, d) for c in comps for d in c["deeplinks"]]
        L.append(f"## 딥링크 ({len(dl)}개)")
        if dl:
            L.append("| 주소 | 종류 | 웹에서 열림 | 처리 클래스 | 읽는 값 | 열어 보는 명령 |")
            L.append("|---|---|---|---|---|---|")
            for c, d in dl:
                ins = c["inputs"]
                reads = " ".join(["?" + q for q in ins["query"][:8]] + ["extra:" + e for e in ins["extras"][:6]])
                kind = {"custom-scheme": "커스텀 스킴", "web-link": "http(s) 미검증", "app-link": "앱 링크(검증)"}[d["kind"]]
                L.append(f"| `{d['uri']}` | {kind} | {'예' if d['browsable'] else '아니오'} | {c['file'] or c['name']} | {reads} | "
                         f"`adb shell am start -a android.intent.action.VIEW -d \"{d.get('example') or d['uri']}\"` |")
                for x in (d.get("examples") or [])[1:]:
                    L.append(f"| `{x}` | 〃 | 〃 | 〃 | | `adb shell am start -a android.intent.action.VIEW -d \"{x}\"` |")
            routes = [(c, r) for c in comps if c["deeplinks"] for r in c["inputs"]["routes"]]
            if routes:
                L.append("\n처리 코드가 비교하는 문자열(경로·호스트 분기):")
                for c in comps:
                    if c["deeplinks"] and c["inputs"]["routes"]:
                        L.append(f"- {c['name'].rsplit('.', 1)[-1]}: " + ", ".join(f"`{r}`" for r in c["inputs"]["routes"][:30]))
        for d in s.get("nav_deeplinks", []):
            L.append(f"- navigation `{d['uri']}` → {d['destination']} ({d['graph']})")
        L.append(f"\n## 컴포넌트 ({len(comps)}개, 공개 {sum(1 for c in comps if c['exported'])}개)")
        L.append("| 종류 | 이름 | 공개 | 권한 | 액션 | 소스 | 읽는 extra |")
        L.append("|---|---|---|---|---|---|---|")
        for c in sorted(comps, key=lambda c: (not c["exported"], c["type"], c["name"])):
            acts = uniq(a.rsplit(".", 1)[-1] for f in c["filters"] for a in f["actions"])
            perm = c["permission"] and f"{c['permission'].rsplit('.', 1)[-1]} ({c['perm_strength']})" or "-"
            L.append(f"| {c['type']} | {c['name']} | {'예 (' + c['exported_how'] + ')' if c['exported'] else '아니오'} | {perm} | "
                     f"{', '.join(acts[:5])} | {c['file'] or '(없음)'} | {', '.join(c['inputs']['extras'][:10])} |")
        prov = [c for c in comps if c["type"] == "provider"]
        if prov:
            L.append("\n## 콘텐츠 프로바이더")
            for c in prov:
                L.append(f"- `content://{(c.get('authorities') or ['?'])[0]}` {c['name']} — 공개 {'예' if c['exported'] else '아니오'}, "
                         f"grantUriPermissions {'예' if c.get('grant_uri_permissions') else '아니오'}, 읽기 {c.get('read_strength')}, 쓰기 {c.get('write_strength')}")
        if s.get("dynamic_receivers"):
            L.append("\n## 코드에서 등록하는 리시버")
            for r in s["dynamic_receivers"]:
                L.append(f"- {r['file']}:{r['line']} — {'보호됨' if r['protected'] else '보호 없음'} {', '.join(r['actions'])}")
        if s.get("js_interfaces"):
            L.append("\n## 웹 페이지에 내준 JS 인터페이스")
            for j in s["js_interfaces"]:
                L.append(f"- {j['file']} — 이름 {', '.join(j['names']) or '?'}; 메서드 {', '.join(m['name'] for m in j['methods'])}")
        net = s.get("network") or {}
        app = s.get("application", {})
        se = s.get("string_encryption") or {}
        if se:
            L.append("\n## 분석이 닿지 못하는 부분")
            L.append((f"- 문자열 암호화: 클래스마다 복호화 메서드 `{se['per_class']}(숫자…)` 를 넣어 둔 클래스 {se['calls']:,}개 (소스 {se['files']:,}개). "
                      if se.get("per_class") else
                      f"- 문자열 암호화: `{se['class']}` 의 `메서드(숫자)` 호출 {se['calls']:,}곳 (소스 {se['files']:,}개). ") +
                     f"{'복호화가 네이티브 라이브러리 안에서 이뤄진다 — ' if se.get('native') else ''}"
                     "주소·파라미터 이름·키 같은 문자열 값이 소스에 보이지 않는다. 값이 어디서 어디로 흐르는지(호출 관계)는 그대로 분석된다.")
        if s.get("missing_classes"):
            L.append(f"- 매니페스트에 있지만 복원되지 않은 클래스 {len(s['missing_classes'])}개: " + ", ".join(s["missing_classes"][:20]))
        L.append("\n## 앱 설정")
        L.append(f"- 디버그 가능 {app.get('debuggable')} · 백업 허용 {app.get('allow_backup')} · 평문 통신 {app.get('cleartext')}")
        if net:
            L.append(f"- 네트워크 보안 설정 {net['file']}: 기본 평문 {net['cleartext_base']}, 평문 허용 도메인 {net['cleartext_domains']}, "
                     f"사용자 인증서 신뢰 {net['user_ca']}, 핀 {net['pins']}")
        L.append("\n## 보안성 검토 점검표 (디컴파일한 코드 기준)")
        L.append("`보임` 은 해당 코드가 있다는 뜻이고 실제로 막는지는 동적 점검에서 확인한다. `판단 불가` 는 보호 솔루션 때문에 코드가 보이지 않는 것.\n")
        L += ["| 항목 | 상태 | 근거 |", "|---|---|---|"]
        L += [f"| {a} | {b} | {str(c).replace('|', '/')} |" for a, b, c in appchecks.checklist(s, unpack)]
    elif s.get("platform") == "ios":
        b = s.get("binary") or {}
        L.append(f"# 외부 입력 표면 — iOS {s.get('package')}\n")
        L.append(f"## URL 스킴 ({len(s['url_schemes'])}개)")
        for u in s["url_schemes"]:
            L.append(f"- `{u['scheme']}://` {u['name']}")
        if b.get("scheme_uris"):
            L.append("\n바이너리에 든 스킴 주소:")
            L += [f"- `{x}`" for x in b["scheme_uris"][:80]]
        L.append(f"\n## 유니버설 링크 도메인 ({len(s['associated_domains'])}개)")
        L += [f"- {d}" for d in s["associated_domains"]]
        L.append("\n## 외부 입력을 받는 메서드 (바이너리의 메서드 이름)")
        d = dict(IOS_INPUT_SELECTORS)
        L += [f"- `{x}` — {d.get(x, '')}" for x in b.get("selectors", [])]
        L.append(f"\n## 앱 확장 ({len(s['extensions'])}개)")
        L += [f"- {e['name']} — {e['point']}" for e in s["extensions"]]
        L.append("\n## 설정")
        L.append(f"- ATS: {s.get('ats')}")
        L.append(f"- entitlements: {s.get('entitlements')}")
        L.append(f"- 기타: {s.get('flags')}")
        L.append(f"\n## 바이너리 문자열 ({b.get('strings', 0):,}개 중)")
        L.append(f"- 주소 {len(b.get('urls', []))}개" + (": " + ", ".join(b.get("urls", [])[:40]) if b.get("urls") else ""))
        L.append(f"- 가져다 쓰는 위험 함수: {', '.join(b.get('imports', []))}")
    return "\n".join(L) + "\n"


def make(dest: Path, unpack: dict | None = None) -> dict:
    """푼 앱 폴더에서 표면 목록을 만든다 (없으면 {})"""
    parts = []
    if (dest / "resources" / "AndroidManifest.xml").exists():
        parts.append(android_surface(dest, (unpack or {}).get("signing")))
    elif (dest / "Payload").is_dir():
        parts.append(ios_surface(dest))
    else:                                               # xapk/apks: 하위 폴더마다 apk 하나
        for sub in sorted(p for p in dest.iterdir() if p.is_dir()):
            if (sub / "resources" / "AndroidManifest.xml").exists():
                s = android_surface(sub, (unpack or {}).get("signing"))
                if s and s.get("components"):
                    pre = sub.name + "/"
                    s["manifest"] = pre + s["manifest"]
                    for c in s["components"]:
                        c["file"] = pre + c["file"] if c["file"] else ""
                    for k in ("dynamic_receivers", "js_interfaces", "implicit_intents", "static_checks", "secret_inputs"):
                        for r in s[k]:
                            r["file"] = pre + r["file"]
                    if s.get("network"):
                        s["network"]["file"] = pre + s["network"]["file"]
                    parts.append(s)
    s = next((p for p in parts if p), {})
    if s:
        s["key_files"], s["frameworks"] = appchecks.key_files(dest), appchecks.frameworks(dest)
    return s


def build(dest: Path, unpack: dict | None = None) -> dict:
    """표면 목록을 만들어 APP_SURFACE.json / .md 로 쓴다"""
    dest = Path(dest)
    s = make(dest, unpack)
    if not s:
        return {}
    (dest / "APP_SURFACE.json").write_text(json.dumps(s, ensure_ascii=False, indent=1), encoding="utf-8")
    (dest / "APP_SURFACE.md").write_text(to_markdown(s, unpack), encoding="utf-8")
    return s


@functools.lru_cache(maxsize=8)
def _made(repo_dir: str) -> dict:
    d = Path(repo_dir)
    try:
        if d.is_dir() and repos.unpacked(d, set(os.listdir(d))):
            return make(d)
    except Exception as e:                              # 처음 보는 꼴의 폴더 때문에 분석이 멈추지 않게
        print(f"[app] {d.name}: 앱 설정을 읽지 못함 ({type(e).__name__}: {str(e)[:120]})")
    return {}


def load(repo_dir: Path) -> dict:
    """푼 앱의 표면 목록. 다른 도구(jadx)로 풀어 목록 파일이 없는 폴더는 여기서 읽는다 (그 폴더에는 쓰지 않는다)"""
    p = Path(repo_dir) / "APP_SURFACE.json"
    if not p.exists():
        return copy.deepcopy(_made(str(repo_dir)))
    try:
        s = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if s and "key_files" not in s:                      # 이 점검이 생기기 전에 푼 앱
        s["key_files"], s["frameworks"] = appchecks.key_files(Path(repo_dir)), appchecks.frameworks(Path(repo_dir))
    return s


def summary_lines(s: dict, told: bool = False) -> list[str]:
    """told: 복원되지 않은 클래스를 까닭과 함께 이미 알렸다 (appunpack.describe)"""
    if s.get("platform") == "android":
        comps = [c for c in s["components"] if c["enabled"]]
        dl = uniq(d["uri"] for c in comps for d in c["deeplinks"])
        exp = [c for c in comps if c["exported"]]
        out = [f"  표면: 컴포넌트 {len(comps)}개 중 공개 {len(exp)}개 · 딥링크 {len(dl)}개 · 코드 등록 리시버 {len(s.get('dynamic_receivers', []))}개 · "
               f"JS 인터페이스 {len(s.get('js_interfaces', []))}곳"]
        out += [f"    딥링크 {u}" for u in dl[:40]]
        if s.get("stripped_attrs"):
            out.append(f"  매니페스트 속성 이름에서 android: 를 지워 둠 (도구를 속이는 보호 기법) — 컴포넌트 {s['stripped_attrs']}개, 값은 그대로 읽었습니다")
        se = s.get("string_encryption") or {}
        if se:
            out.append((f"  문자열 암호화됨: 클래스마다 넣어 둔 복호화 메서드 {se['per_class']}() — {se['calls']:,}개 클래스" if se.get("per_class") else
                        f"  문자열 암호화됨: {se['class']} 호출 {se['calls']:,}곳") + (" (복호화는 네이티브 코드)" if se.get("native") else "") +
                       " — 문자열 값(주소·파라미터 이름·키)은 보이지 않고, 호출 관계와 값의 흐름만 분석됩니다")
        if s.get("missing_classes") and not told:
            out.append(f"  매니페스트에 있지만 복원되지 않은 클래스 {len(s['missing_classes'])}개 (보호 솔루션이 숨겼거나 디컴파일 실패): "
                       + ", ".join(x.rsplit('.', 1)[-1] for x in s["missing_classes"][:6]))
        return out
    if s.get("platform") == "ios":
        b = s.get("binary") or {}
        return [f"  표면: URL 스킴 {len(s['url_schemes'])}개 ({', '.join(u['scheme'] for u in s['url_schemes'][:8])}) · 유니버설 링크 도메인 {len(s['associated_domains'])}개 · "
                f"외부 입력 메서드 {len(b.get('selectors', []))}개 · 바이너리 주소 {len(b.get('urls', []))}개 · 앱 확장 {len(s['extensions'])}개"]
    return []
