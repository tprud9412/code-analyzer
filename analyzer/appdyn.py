"""앱 동적 점검: 정적 분석이 찾은 공격 표면(APP_SURFACE.json)을 실제 기기·에뮬레이터에서 실행해 확인한다 (Android, adb).

  python cli.py appdyn <푼 앱 폴더 또는 .apk>                계획만 만든다 (기기 불필요)
  python cli.py appdyn <…> --run [--install 앱.apk]          기기에서 실행하고 증거로 판정

판정은 셋뿐이고, 기계가 읽을 수 있는 증거가 있을 때만 '확인됨' 이다.
  확인됨  심어 둔 주소로 웹뷰가 접속해 옴 / 프로바이더가 행이나 파일을 돌려줌 / 앱이 죽음 / 저장소·로그에 비밀값이 평문으로 있음 /
          검증되지 않는 인증서로 HTTPS 요청을 보냄
  막힘    권한 거부 등으로 실행되지 않음
  사람확인  화면은 떴는데 그것이 문제인지는 사람이 봐야 함 (캡처 파일을 남긴다)

지키는 것:
  - 지정한 앱 하나만 대상으로 한다. 값을 바꾸거나 보낼 수 있는 동작(방송·서비스 시작)은 --active 를 줄 때만 한다.
  - 기기 설정은 --net 일 때 프록시만 바꾸고, 끝나면(오류가 나도) 원래 값으로 되돌린다. 중간에 강제 종료되면 --restore 로 되돌린다.
  - 찾은 비밀값은 결과에 가려서 적는다.
  - 루팅·에뮬레이터·디버깅 탐지나 인증서 고정을 우회하지 않는다. 그 때문에 못 본 것은 한계로 적는다.
  - adb shell 은 일반 앱보다 권한이 많다 → 프로바이더 '확인됨' 은 매니페스트의 권한 수준과 함께 읽는다.
앱에서 온 문자열(컴포넌트 이름·주소)은 기기 쪽 셸에 들어가므로 전부 따옴표 처리한다. 정규식은 쓰지 않는다.
"""
from __future__ import annotations

import http.server
import json
import os
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote

from . import appsurface as S

OK, BLOCKED, HUMAN, SKIP = "확인됨", "막힘", "사람확인", "못함"
URL_NAMES = ("url", "uri", "link", "redirect", "web", "page", "target", "goto", "next", "return", "href", "site", "dest", "host", "domain")
SECRET_KEYS = ("password", "passwd", "pwd", "token", "secret", "session", "jwt", "apikey", "api_key", "credential", "privatekey", "private_key",
               "authorization", "refresh", "pin")
DENIED = ("permission denial", "securityexception", "requires android.permission", "not exported")
TRAVERSE = "../" * 10
TEXTY = (".xml", ".json", ".txt", ".log", ".properties", ".db", ".sqlite", ".realm", ".conf", ".yaml", ".js", ".html")


class DynError(Exception):
    pass


# ----------------------------------------------------------------------------- adb
def find_adb() -> str:
    exe = "adb.exe" if os.name == "nt" else "adb"
    cands = [os.environ.get("ADB") or "", shutil.which("adb") or ""]
    for v in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(v):
            cands.append(str(Path(os.environ[v]) / "platform-tools" / exe))
    cands.append(str(Path.home() / ".code-analyzer" / "tools" / "platform-tools" / exe))
    if os.environ.get("LOCALAPPDATA"):
        cands.append(str(Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk" / "platform-tools" / exe))
    return next((c for c in cands if c and Path(c).is_file()), "")


class Device:
    """adb 로 붙은 기기 하나. 시험에서는 shell/adb 를 바꿔 끼운다."""

    def __init__(self, adb: str, serial: str = ""):
        self.exe, self.serial = adb, serial

    def adb(self, *args, timeout: int = 60, binary: bool = False):
        cmd = [self.exe] + (["-s", self.serial] if self.serial else []) + list(args)
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return b"" if binary else "[시간 초과]"
        out = r.stdout if binary else (r.stdout + b"\n" + r.stderr)
        return out if binary else out.decode("utf-8", "replace").replace("\r\n", "\n").strip()

    def shell(self, cmd: str, timeout: int = 60, binary: bool = False):
        return self.adb("exec-out" if binary else "shell", cmd, timeout=timeout, binary=binary)

    def select(self) -> None:
        rows = [ln.split() for ln in self.adb("devices").splitlines()[1:] if ln.strip()]
        ready = [r[0] for r in rows if len(r) > 1 and r[1] == "device"]
        if self.serial:
            if self.serial not in ready:
                raise DynError(f"기기 {self.serial} 를 쓸 수 없습니다 (연결된 기기: {', '.join(ready) or '없음'})")
            return
        if not ready:
            wait = [r[0] for r in rows if len(r) > 1 and r[1] == "unauthorized"]
            raise DynError("연결된 기기가 없습니다." + (" 기기 화면에서 USB 디버깅을 허용하세요." if wait else " USB 디버깅을 켠 기기나 에뮬레이터를 연결하세요."))
        if len(ready) > 1:
            raise DynError("기기가 여러 대입니다. --serial 로 하나를 고르세요: " + ", ".join(ready))
        self.serial = ready[0]


# ----------------------------------------------------------------------------- 계획 (기기 불필요)
def _urlish(name: str) -> bool:
    low = name.lower()
    return any(w in low for w in URL_NAMES)


def _component(pkg: str, name: str) -> str:
    return f"{pkg}/{name}"


def provider_uris(c: dict, dest: Path) -> list[str]:
    """프로바이더 주소: 권한자 자체 + UriMatcher.addURI 로 등록한 경로 + 소스에 적힌 content:// 주소"""
    out = []
    auths = [a for a in c.get("authorities") or [] if a]
    text = S.read_src(dest / c["file"]) if c.get("file") else ""
    paths = []
    for start, end, lit in S.string_literals(text):
        line = text[text.rfind("\n", 0, start) + 1:start]
        if "addURI(" in line and lit and lit not in auths and " " not in lit:
            paths.append(lit.replace("#", "1").replace("*", "1").strip("/"))
        elif lit.startswith("content://") and any(lit[10:].split("/")[0] == a for a in auths):
            paths.append(lit[10:].partition("/")[2].strip("/"))
    for a in auths:
        out += [f"content://{a}/" + p for p in S.uniq([""] + [p for p in paths if p])[:12]]
    return out


def make_plan(s: dict, dest: Path) -> list[dict]:
    """표면 목록 → 점검 항목. {LISTEN} 은 실행할 때 심어 둔 주소로, {MARK} 는 고유 값으로 바뀐다."""
    if s.get("platform") != "android":
        raise DynError("동적 점검은 Android 앱만 됩니다 (APP_SURFACE.json 의 platform 이 android 가 아님)")
    pkg, plan = s.get("package") or "", []
    if not pkg:
        raise DynError("패키지 이름을 읽지 못했습니다")

    def add(kind, name, cmd, why, active=False, **kw):
        plan.append({"id": f"{kind}-{sum(1 for p in plan if p['kind'] == kind) + 1}", "kind": kind, "target": name, "cmd": cmd, "why": why,
                     "active": active, **kw})

    for c in s.get("components", []):
        if not c.get("enabled", True):
            continue
        src = {"file": c.get("file") or s.get("manifest", ""), "manifest_line": c.get("line", 1), "perm": c.get("perm_strength", "none")}
        if not c.get("exported"):
            continue
        ins, name = c.get("inputs") or {}, c["name"]
        comp = _component(pkg, name)
        short = name.rsplit(".", 1)[-1]
        if c["type"] == "provider":
            weak = (c.get("read_strength", "none"), c.get("write_strength", "none"))
            for u in provider_uris(c, dest):
                add("provider", u, "content query --uri " + shlex.quote(u), "다른 앱이 데이터를 읽을 수 있는가", perm_rw=weak, **src)
                add("provider-sql", u, "content query --uri " + shlex.quote(u) + " --projection " + shlex.quote("* FROM sqlite_master--"),
                    "열 이름 자리에 넣은 SQL 이 실행되는가", perm_rw=weak, **src)
            for a in c.get("authorities") or []:
                if "openFile" in (c.get("handlers") or []) or "openAssetFile" in (c.get("handlers") or []) or not c.get("file"):
                    for path in (quote(TRAVERSE, safe="") + "proc%2Fself%2Fcmdline", TRAVERSE + "proc/self/cmdline"):
                        u = f"content://{a}/{path}"
                        add("provider-path", u, "content read --uri " + shlex.quote(u), "상위 폴더로 벗어나 임의 파일을 읽는가", perm_rw=weak, **src)
            continue
        extras = ""
        for e in [x for x in ins.get("extras") or [] if not x.startswith("android.")][:10]:
            extras += " --es " + shlex.quote(e) + " " + ("{LISTEN}" if _urlish(e) else "{MARK}")
        acts = S.uniq(a for f in c.get("filters") or [] for a in f.get("actions") or [])
        custom = [a for a in acts if not a.startswith("android.")]
        flag = " -a " + shlex.quote(custom[0]) if custom else ""
        if c["type"] == "activity":
            if not S.launcher_only(c) or extras:
                q = [x for x in ins.get("query") or []]
                data = " -d {LISTEN}" if "getData()" in (ins.get("reads") or []) and not c.get("deeplinks") else ""
                add("activity", short, f"am start -W -n {shlex.quote(comp)}{flag}{data}{extras}",
                    "로그인 등 앞 단계를 건너뛰고 화면이 열리는가" + (", 넘긴 주소를 웹뷰가 여는가" if "{LISTEN}" in extras + data else ""), reads=q, **src)
                add("crash", short, f"am start -W -n {shlex.quote(comp)}", "아무 값 없이 띄우면 앱이 죽는가 (다른 앱이 반복해서 죽일 수 있음)", **src)
        elif c["type"] == "service":
            add("service", short, f"am start-service -n {shlex.quote(comp)}{flag}{extras}", "다른 앱이 서비스를 시작할 수 있는가", active=True, **src)
        elif c["type"] == "receiver" and not S.system_only(c):
            add("broadcast", short, f"am broadcast -n {shlex.quote(comp)}{flag}{extras}", "다른 앱이 방송으로 동작을 일으킬 수 있는가", active=True, **src)
        seen = set()
        for d in c.get("deeplinks") or []:
            for u in d.get("examples") or [d.get("example") or d["uri"]]:
                if u in seen or len(seen) >= 20:
                    continue
                seen.add(u)
                add("deeplink", u, "am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d {URI} " + shlex.quote(pkg),
                    "웹 링크 하나로 앱 안 웹뷰에 임의 주소를 열게 할 수 있는가", uri=u, browsable=bool(d.get("browsable")), **src)
    for r in s.get("dynamic_receivers") or []:
        if r.get("protected") or r.get("local_manager"):
            continue
        for a in (r.get("actions") or [])[:3]:
            if a.startswith("android."):
                continue
            add("broadcast", a, f"am broadcast -a {shlex.quote(a)} -p {shlex.quote(pkg)}", "코드에서 등록한 리시버가 다른 앱의 방송을 받는가", active=True,
                file=r["file"], manifest_line=r["line"], perm="none")
    mf = s.get("manifest", "")
    for kind, name, why in (("flags", "설치된 앱의 설정", "디버그 가능·백업 허용이 실제 설치본에도 켜져 있는가"),
                            ("secure", "화면 보호", "민감한 화면이 화면 캡처·최근 앱 목록에 보이는가 (FLAG_SECURE)"),
                            ("storage", "앱 저장소", "비밀번호·토큰이 평문으로 저장되는가"),
                            ("logcat", "로그", "비밀번호·토큰이 로그에 남는가")):
        add(kind, name, "", why, file=mf, manifest_line=1, perm="")
    add("net", "통신", "", "평문 통신이 있는가, 검증되지 않는 인증서를 받아들이는가 (--net)", file=(s.get("network") or {}).get("file") or mf, manifest_line=1, perm="")
    return plan


# ----------------------------------------------------------------------------- 심어 둔 주소 (웹뷰가 접속해 오는지 본다)
class Listener:
    """PC 의 127.0.0.1 에서만 듣는 웹 서버. adb reverse 로 기기의 127.0.0.1 과 이어진다. 응답 페이지는 앱이 내준 JS 인터페이스가 보이는지 알려 온다."""

    def __init__(self, bridges=()):
        self.hits: list[dict] = []
        names = json.dumps([b for b in bridges if b and all(ch in S.IDENT for ch in b)])
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            timeout = 10

            def do_GET(self):
                tag, _, rest = self.path.lstrip("/").partition("/")
                hd = {k.lower(): v for k, v in self.headers.items()}
                outer.hits.append({"tag": tag.split("?")[0], "bridge": rest[3:].split("?")[0] if rest.startswith("js/") else "", "ua": hd.get("user-agent", ""),
                                   "from": hd.get("x-requested-with", ""),
                                   "sent": sorted(k for k in hd if k in ("authorization", "cookie") or any(w in k for w in ("token", "session", "apikey", "api-key")))})
                page = ("<html><body>code-analyzer<script>var n=" + names + ";for(var i=0;i<n.length;i++){if(typeof window[n[i]]!=='undefined')"
                        "{new Image().src=location.pathname.split('/').slice(0,2).join('/')+'/js/'+n[i];}}</script></body></html>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
            do_POST = do_HEAD = do_GET

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def url(self, tag: str) -> str:
        return f"http://127.0.0.1:{self.port}/{tag}"

    def of(self, tag: str) -> list[dict]:
        return [h for h in self.hits if h["tag"] == tag]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


# ----------------------------------------------------------------------------- 통신 점검용 프록시
def find_openssl() -> str:
    for c in (shutil.which("openssl"), r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe"):
        if c and Path(c).is_file():
            return c
    return ""


def _host_ok(h: str) -> bool:
    return bool(h) and len(h) < 254 and not h.startswith("-") and all(ch.isalnum() and ch.isascii() or ch in ".-" for ch in h)


class ProbeProxy:
    """HTTP 프록시. HTTPS 는 믿을 수 없는(직접 만든) 인증서로 받아 본다 — 앱이 요청을 보내면 인증서를 확인하지 않는 것이다.
    어디로도 이어 주지 않으므로 앱의 실제 서버에는 아무것도 보내지 않는다. 요청 본문은 저장하지 않고 이름만 적는다."""

    def __init__(self, openssl: str = ""):
        self.openssl = openssl or find_openssl()
        self.plain: list[dict] = []
        self.tls: list[dict] = []
        self.tmp = Path(tempfile.mkdtemp(prefix="ca_dyn_"))
        self._certs: dict[str, Path | None] = {}
        self._lock = threading.Lock()
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _cert(self, host: str) -> Path | None:
        with self._lock:
            if host in self._certs:
                return self._certs[host]
            pem = None
            if self.openssl:
                k, c = self.tmp / f"{len(self._certs)}.key", self.tmp / f"{len(self._certs)}.crt"
                r = subprocess.run([self.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(k), "-out", str(c),
                                    "-subj", "/CN=" + host[:60], "-addext", "subjectAltName=DNS:" + host],
                                   capture_output=True, stdin=subprocess.DEVNULL, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
                if r.returncode == 0 and c.exists():
                    pem = self.tmp / f"{len(self._certs)}.pem"
                    pem.write_bytes(k.read_bytes() + c.read_bytes())
            self._certs[host] = pem
            return pem

    @staticmethod
    def _head(sock) -> str:
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            d = sock.recv(4096)
            if not d:
                break
            buf += d
        return buf.split(b"\r\n\r\n")[0].decode("latin-1")

    @staticmethod
    def _describe(head: str) -> dict:
        lines = head.split("\r\n")
        path = (lines[0].split(" ") + ["", ""])[1]
        path, _, q = path.partition("?")
        names = [ln.split(":", 1)[0].strip().lower() for ln in lines[1:]]
        return {"method": lines[0].split(" ")[0], "path": path[:200], "params": [p.split("=")[0] for p in q.split("&") if p][:20],
                "auth_headers": [n for n in names if n in ("authorization", "cookie") or "token" in n]}

    def _one(self, c):
        try:
            c.settimeout(15)
            head = self._head(c)
            first = head.split("\r\n")[0].split(" ")
            if len(first) < 2:
                return
            if first[0] != "CONNECT":
                d = self._describe(head)
                url = first[1]
                d["host"] = url.split("://", 1)[1].split("/")[0].split("?")[0] if "://" in url else ""
                if "://" in d["path"]:
                    d["path"] = "/" + d["path"].split("://", 1)[1].partition("/")[2]
                self.plain.append(d)
                c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            host = first[1].rsplit(":", 1)[0].strip("[]").lower()
            rec = {"host": host, "result": "확인 못함"}
            pem = self._cert(host) if _host_ok(host) else None
            self.tls.append(rec)
            if not pem:
                return
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(pem)
            try:
                t = ctx.wrap_socket(c, server_side=True)
                head = self._head(t)
            except (ssl.SSLError, OSError):
                rec["result"] = "거부"           # 앱이 인증서를 확인하고 끊었다
                return
            if head.strip():                     # TLS 1.3 은 거부해도 서버 쪽 악수가 먼저 끝난다 → 요청이 실제로 와야 받아들인 것
                rec.update(result="받아들임", **self._describe(head))
                t.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            else:
                rec["result"] = "거부"
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        self._stop = True
        self.sock.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


# ----------------------------------------------------------------------------- 비밀값 찾기
def mask(v: str) -> str:
    v = v.strip()
    return (v[:2] + "…" if len(v) > 6 else "…") + f"({len(v)}자)"


def jwt_in(text: str) -> str:
    i = text.find("eyJ")
    while i != -1:
        j = i
        while j < len(text) and (text[j] in "-_." or (text[j].isalnum() and text[j].isascii())):
            j += 1
        parts = text[i:j].split(".")
        if len(parts) >= 3 and all(len(p) >= 8 for p in parts[:2]) and parts[1].startswith("ey"):
            return text[i:j]
        i = text.find("eyJ", max(j, i + 3))
    return ""


def _key_words(key: str) -> bool:
    low = key.lower()
    if any(w in low for w in ("hint", "label", "error", "enabled", "expire", "count", "type", "policy", "length", "url")):
        return False
    return any(w == low or (len(w) > 3 and w in low.replace("-", "_")) for w in SECRET_KEYS)


def find_secrets(text: str, markers=()) -> list[tuple[str, str]]:
    """평문 비밀값 → (무엇, 가린 값). markers 는 점검자가 앱에 입력한 시험 계정 값이라 가장 확실하다."""
    out = [("시험 계정 값", mask(m)) for m in markers if len(m) >= 4 and m in text]
    j = jwt_in(text)
    if j:
        out.append(("JWT", mask(j)))
    for ln in text.splitlines():
        if len(ln) > 4000:
            continue
        i = ln.find('<string name="')
        if i != -1:                                    # SharedPreferences
            key = ln[i + 14:].split('"')[0]
            val = ln[ln.find(">", i) + 1:].split("<")[0]
            if _key_words(key) and len(val) >= 4 and " " not in val and val.lower() not in ("true", "false", "null"):
                out.append((f"저장된 값 {key}", mask(val)))
            continue
        for sep in ("=", ":"):
            k, s_, v = ln.partition(sep)
            key = k.strip().strip("\"'{,").split(" ")[-1].strip("\"'")
            val = v.strip().strip("\"',}{;").split(" ")[0].strip("\"',};")
            if s_ and key and _key_words(key) and len(val) >= 6 and val.lower() not in ("null", "false", "undefined", "required") and "*" not in val:
                out.append((f"{key} 값", mask(val)))
                break
    return S.uniq(out)[:20]


# ----------------------------------------------------------------------------- 실행
class Runner:
    def __init__(self, dev, surface: dict, plan: list[dict], out: Path, markers=(), active=False, net=False, wait: float = 3.0, log=print, proxy=None):
        self.d, self.s, self.plan, self.out, self.log = dev, surface, plan, out, log
        self.pkg, self.markers, self.active, self.net, self.wait = surface["package"], [m for m in markers if m], active, net, wait
        self.results: list[dict] = []
        self.limits: list[str] = []
        self.proxy = proxy
        self.shots = out / "screens"
        self.t0 = ""

    # -- 도우미
    def now(self) -> str:
        t = self.d.shell("date '+%m-%d %H:%M:%S.000'").strip()
        return t if len(t) == 18 and t[2] == "-" else ""

    def logs(self, since: str) -> str:
        return self.d.shell("logcat -d -b main,system,crash" + (f" -T {shlex.quote(since)}" if since else " -t 2000"))

    def crashed(self, logtext: str) -> str:
        lines = logtext.splitlines()
        for i, ln in enumerate(lines):
            if "FATAL EXCEPTION" in ln:
                near = lines[i + 1:i + 5]
                if any(f"Process: {self.pkg}," in x or f"Process: {self.pkg}:" in x for x in near):
                    return next((x.split("AndroidRuntime: ")[-1].strip() for x in near if "Exception" in x or "Error" in x), "FATAL EXCEPTION")[:200]
        return ""

    def shot(self, name: str) -> str:
        data = self.d.shell("screencap -p", binary=True)
        if not data.startswith(b"\x89PNG"):
            return ""
        self.shots.mkdir(parents=True, exist_ok=True)
        p = self.shots / (name + ".png")
        p.write_bytes(data)
        return "screens/" + p.name

    def add(self, p: dict, status: str, evidence: str, **kw):
        self.results.append({"id": p["id"], "kind": p["kind"], "target": p["target"], "status": status, "evidence": evidence[:600], "why": p["why"],
                             "file": p.get("file", ""), "line": p.get("manifest_line", 1), "perm": p.get("perm", ""), "cmd": p.get("ran") or p["cmd"], **kw})

    def stop(self):
        self.d.shell("am force-stop " + shlex.quote(self.pkg))

    # -- 전체
    def run(self) -> dict:
        q = shlex.quote(self.pkg)
        if "package:" not in self.d.shell("pm path " + q):
            raise DynError(f"기기에 {self.pkg} 가 설치돼 있지 않습니다 (--install 앱.apk)")
        info = {k: self.d.shell("getprop " + v) for k, v in (("model", "ro.product.model"), ("android", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"))}
        info["root"] = "uid=0" in self.d.shell("su -c id")
        start = self.now()
        names = S.uniq(n for j in self.s.get("js_interfaces") or [] for n in j.get("names") or [])
        self.li = Listener(names)
        self.d.adb("reverse", f"tcp:{self.li.port}", f"tcp:{self.li.port}")
        try:
            handlers = {"provider": self.do_provider, "provider-sql": self.do_provider, "provider-path": self.do_provider, "flags": self.do_flags,
                        "secure": self.do_secure, "storage": self.do_storage, "logcat": None, "net": self.do_net, "crash": self.do_crash}
            for p in self.plan:
                if p["kind"] == "logcat":
                    continue
                self.log(f"[appdyn] {p['id']:<16} {p['target'][:80]}")
                if p["active"] and not self.active:
                    self.add(p, SKIP, "앱의 상태를 바꿀 수 있는 동작이라 --active 를 줄 때만 실행합니다")
                    continue
                try:
                    (handlers.get(p["kind"]) or self.do_intent)(p)
                except (OSError, ValueError) as e:       # 한 항목이 실패해도 나머지는 계속한다
                    self.add(p, SKIP, f"점검 중 오류: {type(e).__name__}: {e}")
            for p in self.plan:
                if p["kind"] == "logcat":
                    self.do_logcat(p, start)
        finally:
            self.d.adb("reverse", "--remove", f"tcp:{self.li.port}")
            self.li.close()
            self.stop()
        return {"package": self.pkg, "device": info, "results": self.results, "limits": S.uniq(self.limits)}

    # -- 화면·딥링크·서비스·방송
    def do_intent(self, p: dict):
        tag = secrets.token_hex(6)
        url = self.li.url(tag)
        cmd = p["cmd"]
        if p.get("uri"):
            base, _, qs = p["uri"].partition("?")
            pairs = []
            for kv in qs.split("&") if qs else []:
                k = kv.split("=")[0]
                pairs.append(k + "=" + (quote(url, safe="") if _urlish(k) else "ca" + tag))
            cmd = cmd.replace("{URI}", shlex.quote(base + ("?" + "&".join(pairs) if pairs else "")))
        cmd = cmd.replace("{LISTEN}", shlex.quote(url)).replace("{MARK}", "ca" + tag)
        p = {**p, "ran": cmd}
        self.stop()
        t = self.now()
        out = self.d.shell(cmd)
        low = out.lower()
        if any(w in low for w in DENIED):
            self.add(p, BLOCKED, _line(out, DENIED))
            return
        if "unable to resolve" in low or "does not exist" in low or "no activity found" in low or "error: not found" in low or "[시간 초과]" in low:
            self.add(p, SKIP, _line(out, ("error", "unable", "시간 초과")))
            return
        end = time.time() + self.wait
        while time.time() < end and not self.li.of(tag):
            time.sleep(0.2)
        if self.li.of(tag):
            time.sleep(min(self.wait, 1.0))              # JS 인터페이스 응답을 기다린다
        logs = self.logs(t)
        crash = self.crashed(logs)
        shot = self.shot(p["id"]) if p["kind"] in ("activity", "deeplink") else ""
        hits = self.li.of(tag)
        inapp = [h for h in hits if h["from"] == self.pkg or "; wv)" in h["ua"]]
        if inapp:
            br = S.uniq(h["bridge"] for h in hits if h["bridge"])
            sent = S.uniq(x for h in inapp for x in h["sent"])
            self.add(p, OK, "앱 안 웹뷰가 넘긴 주소로 접속함" + (f"; 그 페이지에서 앱의 JS 인터페이스를 쓸 수 있음: {', '.join(br)}" if br else "") +
                     (f"; 함께 보낸 헤더: {', '.join(sent)}" if sent else ""), severity="높음" if br or sent else "중간", screen=shot)
        elif tag in logs and "ERR_CLEARTEXT_NOT_PERMITTED" in logs:
            self.add(p, OK, "앱 안 웹뷰가 넘긴 주소를 열려고 함 (평문 http 라 막힘 — https 주소면 열린다)", severity="중간", screen=shot)
        elif crash:
            self.add(p, OK, "앱이 죽음: " + crash, severity="낮음", screen=shot)
        elif hits:
            self.add(p, HUMAN, "넘긴 주소가 앱 밖의 브라우저에서 열림 (웹뷰가 아님) — 앱을 거친 외부 이동으로 쓸 수 있는지 확인", screen=shot)
        elif p["kind"] in ("service", "broadcast"):
            self.add(p, HUMAN, "거부되지 않고 전달됨 — 무슨 동작을 했는지 처리 코드와 함께 확인: " + (_line(out, ("result", "starting")) or out[:120]))
        else:
            top = next((ln.split(":", 1)[1].strip() for ln in out.splitlines() if ln.strip().startswith("Activity:")), "")
            self.add(p, HUMAN, "화면이 열림" + (f" ({top})" if top else "") + " — 로그인해야 볼 수 있는 화면인지 캡처를 확인", screen=shot)

    def do_crash(self, p: dict):
        self.stop()
        t = self.now()
        out = self.d.shell(p["cmd"])
        if any(w in out.lower() for w in DENIED):
            self.add(p, BLOCKED, _line(out, DENIED))
            return
        time.sleep(min(self.wait, 1.5))
        c = self.crashed(self.logs(t))
        if c:
            self.add(p, OK, "앱이 죽음: " + c, severity="낮음")

    # -- 콘텐츠 프로바이더
    def do_provider(self, p: dict):
        out = self.d.shell(p["cmd"])
        low = out.lower()
        weak = p.get("perm_rw") or ("none", "none")
        note = "" if weak[0] in ("none", "weak") else f" (매니페스트 읽기 권한 수준: {weak[0]} — adb 셸이라 통과했을 수 있음)"
        if any(w in low for w in DENIED):
            self.add(p, BLOCKED, _line(out, DENIED))
        elif p["kind"] == "provider-path":
            if self.pkg in out.replace("\x00", "") and "exception" not in low and "error" not in low and p["target"] not in out:
                self.add(p, HUMAN if note else OK, "상위 폴더로 벗어나 앱 권한으로 임의 파일을 읽음 (/proc/self/cmdline 이 앱 이름을 돌려줌)" + note, severity="높음")
        elif p["kind"] == "provider-sql":
            if "create table" in low and "row:" in low:
                self.add(p, HUMAN if note else OK, "넣은 SQL 이 실행돼 표 정의가 나옴 (sqlite_master)" + note, severity="높음")
        elif "row:" in low:
            rows = [ln for ln in out.splitlines() if ln.startswith("Row:")]
            cols = [c.split("=")[0].strip() for c in rows[0].split(" ", 2)[-1].split(", ") if "=" in c]
            sec = [c for c in cols if _key_words(c)]
            self.add(p, HUMAN if note else OK, f"{len(rows)}행을 읽음, 열: {', '.join(cols[:12])}" + note, severity="높음" if sec else "중간")
        elif "no result found" in low:
            self.add(p, HUMAN, "거부되지 않음, 지금은 데이터가 없음 — 앱을 쓴 뒤 다시 확인")

    # -- 설치본 설정·화면 보호·저장소·로그
    def do_flags(self, p: dict):
        out = self.d.shell("dumpsys package " + shlex.quote(self.pkg))
        fl = next((ln for ln in out.splitlines() if ln.strip().startswith(("pkgFlags=", "flags="))), "")
        on = [n for n in ("DEBUGGABLE", "ALLOW_BACKUP", "TEST_ONLY") if n in fl.split()]
        if not fl:
            self.add(p, SKIP, "dumpsys 에서 설정을 읽지 못함")
        elif "DEBUGGABLE" in on or "TEST_ONLY" in on:
            self.add(p, OK, "설치된 앱에 켜져 있음: " + ", ".join(on), severity="높음")
        elif on:
            self.add(p, OK, "설치된 앱에 켜져 있음: ALLOW_BACKUP (기기 백업으로 앱 데이터가 나갈 수 있음 — 백업 규칙 확인)", severity="낮음")
        else:
            self.add(p, BLOCKED, "디버그·백업 허용 모두 꺼져 있음")

    def do_secure(self, p: dict):
        self.stop()
        self.d.shell("monkey -p " + shlex.quote(self.pkg) + " -c android.intent.category.LAUNCHER 1")
        time.sleep(self.wait)
        wins, cur = {}, ""
        for ln in self.d.shell("dumpsys window windows").splitlines():
            t = ln.strip()
            if t.startswith("Window #"):
                cur = t.split(" ")[-1].rstrip(":}") if self.pkg + "/" in t else ""
            elif cur and ("fl=" in t):
                wins[cur] = "SECURE" in t.split("fl=", 1)[1].replace("|", " ").split() or "FLAG_SECURE" in t
        shot = self.shot("first")
        if not wins:
            self.limits.append("첫 화면의 창 정보를 읽지 못함 (앱이 시작 직후 스스로 종료했을 수 있음 — 루팅·에뮬레이터·디버깅 탐지는 우회하지 않는다)")
            self.add(p, SKIP, "앱의 창을 찾지 못함", screen=shot)
        elif all(wins.values()):
            self.add(p, BLOCKED, "첫 화면에 FLAG_SECURE 가 걸려 있음 (다른 화면은 직접 열어 확인)", screen=shot)
        else:
            self.add(p, HUMAN, "첫 화면에 FLAG_SECURE 없음 — 비밀번호·카드·거래 화면인지 확인", screen=shot)

    def do_storage(self, p: dict):
        q = shlex.quote(self.pkg)
        roots = []
        if self.d.shell(f"run-as {q} id").startswith("uid="):
            roots.append((f"run-as {q} sh -c ", ".", "앱 내부 저장소"))
        elif "uid=0" in self.d.shell("su -c id"):
            roots.append(("su -c ", f"/data/data/{self.pkg}", "앱 내부 저장소"))
        else:
            self.limits.append("앱 내부 저장소는 보지 못함 — 디버그 빌드이거나 루팅된 기기(에뮬레이터)여야 읽을 수 있다")
        roots.append(("sh -c ", f"/sdcard/Android/data/{self.pkg}", "외부 저장소"))
        found, seen, openf = [], 0, []
        for pre, root, label in roots:
            ls = self.d.shell(pre + shlex.quote(f"find {shlex.quote(root)} -type f -size -2048k 2>/dev/null"))
            files = []
            for f in ls.splitlines():
                stem, dot, ext = f.rsplit("/", 1)[-1].rpartition(".")
                if f.startswith((".", "/")) and "/cache/" not in f and "/code_cache/" not in f and (not dot or "." + ext.lower() in TEXTY):
                    files.append(f)
            if label == "앱 내부 저장소":
                pub = self.d.shell(pre + shlex.quote(f"find {shlex.quote(root)} -type f -perm -004 2>/dev/null"))
                openf += [f for f in pub.splitlines() if f.startswith((".", "/")) and "/lib/" not in f][:20]
            for f in files[:200]:
                data = self.d.shell(pre + shlex.quote("cat " + shlex.quote(f)), binary=True)
                seen += 1
                for what, val in find_secrets(data.decode("utf-8", "replace").replace("\x00", "\n"), self.markers):
                    found.append(f"{label} {f}: {what} {val}")
        if found:
            self.add(p, OK, "; ".join(found[:8]) + (f" 외 {len(found) - 8}건" if len(found) > 8 else ""), severity="높음", details=found[:100])
        elif seen:
            self.add(p, HUMAN, f"파일 {seen}개에서 평문 비밀값을 찾지 못함 — 로그인해 사용한 뒤에 다시 확인" + ("" if self.markers else " (--marker 로 시험 계정 값을 주면 더 정확)"))
        else:
            self.add(p, SKIP, "읽을 수 있는 파일이 없음")
        if openf:
            self.add({**p, "id": p["id"] + "-perm", "why": "다른 앱이 읽을 수 있는 권한으로 저장된 파일이 있는가"}, HUMAN,
                     "누구나 읽기로 저장된 파일: " + ", ".join(openf[:8]))

    def do_logcat(self, p: dict, since: str):
        text = self.logs(since)
        low = [ln for ln in text.splitlines() if self.pkg in ln or any(m in ln for m in self.markers)]
        pids = {ln.split()[2] for ln in low if len(ln.split()) > 3 and "Start proc" not in ln and ln.split()[2].isdigit() and self.pkg in ln.split("): ")[0]}
        for ln in text.splitlines():                     # 앱 프로세스 번호: "Start proc 1234:패키지/…"
            i = ln.find("Start proc ")
            if i != -1 and ":" + self.pkg + "/" in ln[i:]:
                pids.add(ln[i + 11:].split(":")[0])
        mine = "\n".join(ln.split(": ", 1)[-1] for ln in text.splitlines() if len(ln.split()) > 3 and ln.split()[2] in pids)
        found = find_secrets(mine, self.markers)
        if found:
            self.add(p, OK, "; ".join(f"{a} {b}" for a, b in found[:8]), severity="중간")
        elif pids:
            self.add(p, HUMAN, "점검하는 동안의 앱 로그에서는 비밀값을 찾지 못함 — 로그인·결제를 직접 하면서 다시 확인")
        else:
            self.add(p, SKIP, "앱 프로세스의 로그를 찾지 못함")

    # -- 통신
    def do_net(self, p: dict):
        if not self.net:
            self.add(p, SKIP, "--net 을 줄 때만 실행합니다 (점검하는 동안 기기 프록시를 바꾸고 끝나면 되돌림)")
            return
        px = self.proxy or ProbeProxy()
        if not px.openssl:
            self.limits.append("openssl 이 없어 HTTPS 인증서 검증은 확인하지 못함 (평문 통신만 봄)")
        old = self.d.shell("settings get global http_proxy").strip()
        self.d.adb("reverse", f"tcp:{px.port}", f"tcp:{px.port}")
        try:
            self.stop()
            self.d.shell(f"settings put global http_proxy 127.0.0.1:{px.port}")
            time.sleep(self.wait * 2)                     # 앱을 끈 상태에서 나오는 통신 = 다른 앱의 것
            base = {x["host"] for x in px.plain + px.tls}
            n1, n2 = len(px.plain), len(px.tls)
            self.d.shell("monkey -p " + shlex.quote(self.pkg) + " -c android.intent.category.LAUNCHER 1")
            time.sleep(self.wait * 4)
        finally:
            restore_proxy(self.d, old)
            self.d.adb("reverse", "--remove", f"tcp:{px.port}")
        plain = [x for x in px.plain[n1:] if x["host"] not in base]
        tls = [x for x in px.tls[n2:] if x["host"] not in base]
        px.close()
        src = dict(p)
        bad = S.uniq(x["host"] for x in tls if x["result"] == "받아들임")
        if bad:
            self.add({**src, "id": p["id"] + "-cert", "target": ", ".join(bad[:4])}, OK,
                     "검증되지 않는 인증서로 HTTPS 요청을 보냄 — 같은 망의 공격자가 통신을 읽고 바꿀 수 있음: " + ", ".join(bad[:8]), severity="높음")
        if plain:
            hs = S.uniq(x["host"] + x["path"] for x in plain)
            auth = S.uniq(h for x in plain for h in x["auth_headers"])
            self.add({**src, "id": p["id"] + "-plain", "target": plain[0]["host"]}, OK, "평문 HTTP 요청: " + ", ".join(hs[:8]) +
                     (f"; 인증 헤더 포함: {', '.join(auth)}" if auth else ""), severity="높음" if auth else "중간")
        rej = S.uniq(x["host"] for x in tls if x["result"] == "거부")
        if rej and not bad:
            self.add(p, BLOCKED, "믿을 수 없는 인증서를 거부함: " + ", ".join(rej[:8]))
        if not plain and not tls:
            self.limits.append("앱의 통신이 프록시로 오지 않음 (프록시를 무시하는 통신 방식이거나 시작할 때 통신이 없음)")
            self.add(p, SKIP, "프록시로 온 통신이 없음")


def _line(text: str, words) -> str:
    return next((ln.strip() for ln in text.splitlines() if any(w in ln.lower() for w in words)), text.strip()[:200])[:300]


def restore_proxy(dev, old: str = "") -> None:
    if old and old not in ("null", ":0"):
        dev.shell("settings put global http_proxy " + shlex.quote(old))
    else:                                                # :0 을 넣어야 바로 풀린다. 지우기만 하면 다시 켤 때까지 남는 기기가 있다
        dev.shell("settings put global http_proxy :0")


# ----------------------------------------------------------------------------- 결과
def plan_markdown(pkg: str, plan: list[dict]) -> str:
    L = [f"# 동적 점검 계획 — {pkg}", "", "`--run` 을 주면 기기에서 자동으로 실행한다. 손으로 할 때는 `adb shell` 뒤에 명령을 붙인다.",
         "`{LISTEN}` 은 점검자가 듣고 있는 주소, `{MARK}` 는 아무 고유 값. `상태 변경` 은 `--active` 를 줄 때만 실행된다.", ""]
    for kind, title in KINDS.items():
        rows = [p for p in plan if p["kind"] == kind]
        if not rows:
            continue
        L += [f"## {title} ({len(rows)})", "", "| 대상 | 확인할 것 | 명령 | 코드 |", "|---|---|---|---|"]
        for p in rows:
            cmd = p["cmd"].replace("{URI}", shlex.quote(p.get("uri", "")))
            L.append(f"| {_c(p['target'])} | {_c(p['why'])}{' **[상태 변경]**' if p['active'] else ''} | " + (f"`{_c(cmd)}`" if cmd else "자동") + f" | {_c(p.get('file') or '')} |")
        L.append("")
    return "\n".join(L)


KINDS = {"deeplink": "딥링크", "activity": "공개된 화면", "crash": "빈 값으로 띄우기", "provider": "콘텐츠 프로바이더 읽기", "provider-sql": "프로바이더 SQL 주입",
         "provider-path": "프로바이더 경로 조작", "service": "공개된 서비스", "broadcast": "방송 리시버", "flags": "설치본 설정", "secure": "화면 보호",
         "storage": "저장소", "logcat": "로그", "net": "통신"}


def _c(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ").replace("`", "'")


def result_markdown(r: dict) -> str:
    rs, d = r["results"], r["device"]
    n = {k: sum(1 for x in rs if x["status"] == k) for k in (OK, HUMAN, BLOCKED, SKIP)}
    L = [f"# 동적 점검 결과 — {r['package']}", "", f"기기 {d.get('model')} · Android {d.get('android')} · 루팅 {'예' if d.get('root') else '아니오'}", "",
         f"확인됨 {n[OK]} · 사람확인 {n[HUMAN]} · 막힘 {n[BLOCKED]} · 못함 {n[SKIP]}", ""]
    order = {"높음": 0, "중간": 1, "낮음": 2}
    for st in (OK, HUMAN, BLOCKED, SKIP):
        rows = sorted((x for x in rs if x["status"] == st), key=lambda x: order.get(x.get("severity"), 3))
        if not rows:
            continue
        L += [f"## {st} ({len(rows)})", ""]
        for x in rows:
            L.append(f"- **{KINDS.get(x['kind'], x['kind'])}** {_c(x['target'])}" + (f" [{x['severity']}]" if x.get("severity") else "") + f" — {_c(x['evidence'])}")
            if st in (OK, HUMAN):
                L.append(f"  - 코드 `{_c(x['file'])}`" + (f" · 캡처 `{x['screen']}`" if x.get("screen") else "") + (f" · 재현 `adb shell {_c(x['cmd'])}`" if x["cmd"] else ""))
        L.append("")
    if r["limits"]:
        L += ["## 한계", ""] + ["- " + x for x in r["limits"]] + [""]
    return "\n".join(L)


def load_surface(dest: Path) -> dict:
    p = dest / "APP_SURFACE.json"
    if not p.is_file():
        raise DynError(f"{p} 가 없습니다 — 먼저 `cli.py app` 으로 앱을 푸세요")
    return json.loads(p.read_text(encoding="utf-8"))


def write_plan(dest: Path) -> tuple[dict, list[dict]]:
    s = load_surface(dest)
    plan = make_plan(s, dest)
    (dest / "APP_DYNAMIC_PLAN.md").write_text(plan_markdown(s["package"], plan), encoding="utf-8")
    return s, plan


def execute(dest: Path, dev: Device, install: Path | None = None, log=print, **kw) -> dict:
    s, plan = write_plan(dest)
    if install:
        out = dev.adb("install", "-r", "-t", str(install), timeout=300)
        if "Success" not in out:
            raise DynError("설치하지 못했습니다: " + out[-300:])
    r = Runner(dev, s, plan, dest / "dynamic", log=log, **kw).run()
    (dest / "APP_DYNAMIC.json").write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    (dest / "APP_DYNAMIC.md").write_text(result_markdown(r), encoding="utf-8")
    return r
