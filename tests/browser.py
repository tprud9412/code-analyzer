"""화면 시험용 브라우저 조종: 설치된 Edge/Chrome 을 창 없이 띄워 사람처럼 누르고 입력한다 (표준 라이브러리만 씀).

실제 마우스·키보드 입력을 보내므로 다른 것에 가려진 버튼, 꺼진 버튼은 눌리지 않고 오류가 난다.
페이지에서 난 오류(errors), 400 이상 응답(bad), 알림창(dialogs)은 저절로 모인다. 브라우저가 없으면 find() 가 None.
"""
from __future__ import annotations

import atexit
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import tmpdir
import threading
import time
import urllib.request
from pathlib import Path

NAMES = ["Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe"]
KEYS = {"Enter": 13, "Escape": 27, "Tab": 9, "Backspace": 8, "Delete": 46, "ArrowLeft": 37, "ArrowUp": 38, "ArrowRight": 39, "ArrowDown": 40, "F12": 123}


def find() -> str | None:
    if os.environ.get("CA_BROWSER"):
        return os.environ["CA_BROWSER"]
    for d in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        for n in NAMES:
            p = Path(os.environ.get(d) or "?") / n
            if p.is_file():
                return str(p)
    for n in ("Google Chrome", "Microsoft Edge", "Chromium"):           # 맥
        for d in (Path("/Applications"), Path.home() / "Applications"):
            if (p := d / f"{n}.app/Contents/MacOS/{n}").is_file():
                return str(p)
    return next((p for p in map(shutil.which, ("microsoft-edge", "google-chrome", "chromium", "chromium-browser", "chrome")) if p), None)


class Socket:
    """최소한의 WebSocket (글자 메시지만)"""

    def __init__(self, url: str):
        host, path = url.split("://", 1)[1].split("/", 1)
        h, p = host.rsplit(":", 1)
        self.s = socket.create_connection((h, int(p)), timeout=20)
        self.buf, self.part = bytearray(), bytearray()
        self.s.sendall((f"GET /{path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        while b"\r\n\r\n" not in self.buf:
            self.buf += self.s.recv(4096) or b"\r\n\r\n"
        head, _, rest = bytes(self.buf).partition(b"\r\n\r\n")
        if b" 101 " not in head.split(b"\r\n")[0] + b" ":
            raise ConnectionError(head.decode("utf-8", "replace"))
        self.buf = bytearray(rest)

    def send(self, data: bytes, op: int = 1) -> None:
        n, m = len(data), os.urandom(4)
        size = bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n) if n < 65536 else b"\xff" + struct.pack(">Q", n)
        pad = (m * (n // 4 + 1))[:n]
        self.s.sendall(bytes([0x80 | op]) + size + m + (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(n, "big"))

    def _frame(self):
        b = self.buf
        if len(b) < 2:
            return None
        n, at = b[1] & 127, 2
        if n > 125:
            at = 4 if n == 126 else 10
            if len(b) < at:
                return None
            n = int.from_bytes(b[2:at], "big")
        if len(b) < at + n:
            return None
        out = (b[0] & 15, b[0] & 128, bytes(b[at:at + n]))
        del b[:at + n]
        return out

    def recv(self, sec: float) -> str | None:
        end = time.time() + sec
        while True:
            f = self._frame()
            if f:
                op, fin, data = f
                if op == 9:
                    self.send(data, 10)
                elif op == 8:
                    raise ConnectionError("브라우저가 연결을 닫았습니다")
                elif op < 3:
                    self.part += data
                    if fin:
                        out, self.part = self.part.decode("utf-8"), bytearray()
                        return out
                continue
            left = end - time.time()
            if left <= 0:
                return None
            self.s.settimeout(left)
            try:
                d = self.s.recv(1 << 20)
            except (TimeoutError, socket.timeout):
                return None
            if not d:
                raise ConnectionError("브라우저 연결이 끊겼습니다")
            self.buf += d


class Browser:
    def __init__(self, size=(1600, 1000)):
        self.dir = tmpdir.make("ca_browser_")
        self.down = self.dir / "downloads"
        self.down.mkdir()
        self.p = subprocess.Popen([find(), "--headless=new", "--remote-debugging-port=0", f"--user-data-dir={self.dir / 'profile'}", "--no-first-run", "--no-default-browser-check",
                                   "--disable-extensions", "--disable-sync", "--disable-background-networking", "--disable-component-update", "--disable-default-apps",
                                   "--disable-gpu", "--mute-audio", "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows",
                                   "--window-size=%d,%d" % size, "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        atexit.register(self.close)          # 시험이 도중에 죽어도 브라우저를 남기지 않는다
        self.main = None
        self.pages, self.size, f, end = [], size, self.dir / "profile" / "DevToolsActivePort", time.time() + 30
        while not (f.exists() and f.read_text().count("\n")):
            if time.time() > end or self.p.poll() is not None:
                self.close()
                raise RuntimeError("브라우저를 띄우지 못했습니다")
            time.sleep(0.05)
        self.http = f"http://127.0.0.1:{f.read_text().split()[0]}"
        self.main = Page(self._get("/json/version")["webSocketDebuggerUrl"], None)
        self.main.cmd("Browser.setDownloadBehavior", behavior="allow", downloadPath=str(self.down))

    def _get(self, path, method="GET"):
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with op.open(urllib.request.Request(self.http + path, method=method), timeout=20) as r:
            return json.loads(r.read())

    def page(self, url: str | None = None) -> "Page":
        t = self.main.cmd("Target.createTarget", url="about:blank", newWindow=True)["targetId"]          # 창을 따로: 뒤에 있는 탭은 느려진다
        p = Page(next(x for x in self._get("/json/list") if x["id"] == t)["webSocketDebuggerUrl"], self)
        p.resize(*self.size)
        self.pages.append(p)
        if url:
            p.open(url)
        return p

    def downloaded(self, name: str, sec: float = 10) -> bytes:
        end = time.time() + sec
        while time.time() < end:
            f = next((x for x in self.down.glob(name) if x.suffix not in (".crdownload", ".tmp")), None)
            if f and f.stat().st_size and not list(self.down.glob("*.crdownload")):          # 브라우저는 이름을 맡아 두려고 빈 파일부터 만든다
                data = f.read_bytes()
                f.unlink()
                return data
            time.sleep(0.05)
        raise AssertionError(f"내려받은 파일이 없습니다: {name} (있는 것: {[x.name for x in self.down.iterdir()]})")

    def close(self) -> None:
        if not self.dir.exists():
            return
        try:
            self.main.cmd("Browser.close", 5)
        except Exception:
            self.p.kill()
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()
        for _ in range(20):          # 브라우저가 파일을 놓을 때까지
            tmpdir.remove(self.dir)
            if not self.dir.exists():
                break
            time.sleep(0.2)


FIND = """(sel, text, nth) => {
  let a = [...document.querySelectorAll(sel)]; const all = a.length;
  if (text !== null) a = a.filter(e => e.textContent.includes(text));
  const seen = a.filter(e => e.getClientRects().length && e.checkVisibility({visibilityProperty: true}));
  const e = seen[nth < 0 ? seen.length + nth : nth];
  if (!e) return {err: `${a.length ? "화면에 안 보임" : "없음"} (선택자에 맞는 것 ${all}개, 글자까지 맞는 것 ${a.length}개, 보이는 것 ${seen.length}개)`};
  const s = document.documentElement.style.scrollBehavior; e.scrollIntoView({block:"center", inline:"center", behavior:"instant"});
  const r = [...e.getClientRects()].find(r => r.width && r.height); if (!r) return {err: "크기가 0"};
  const x = r.left + r.width / 2, y = r.top + r.height / 2, h = document.elementFromPoint(x, y);
  if (e.disabled) return {err: "꺼져 있는 버튼"};
  if (!h || !(e.contains(h) || e.control && e.control.contains(h) || h.contains(e) && h.closest("button,a,label") === e.closest("button,a,label") && getComputedStyle(e).pointerEvents === "none"))
    return {err: `가려져 있음 (위에 있는 것: ${h ? h.tagName + (h.id ? "#" + h.id : "") + (h.className && typeof h.className === "string" ? "." + h.className.trim().split(/\\s+/).join(".") : "") : "화면 밖"} @${Math.round(x)},${Math.round(y)})`};
  return {x, y};
}"""


class Page:
    def __init__(self, ws: str, br: Browser | None):
        self.ws, self.br, self.no = Socket(ws), br, 0
        self.errors, self.bad, self.dialogs, self.drag_data = [], [], [], None
        self.lock = threading.RLock()        # 브라우저 전체에 보내는 연결(main)은 여러 묶음이 함께 쓴다
        if br:
            for d in ("Page", "Runtime", "Network", "DOM"):
                self.cmd(d + ".enable")
            self.cmd("Emulation.setFocusEmulationEnabled", enabled=True)      # 여러 페이지를 동시에 시험해도 저마다 앞에 있는 창처럼

    # ---- 명령과 사건
    def cmd(self, method: str, _sec: float = 30, **params):
        with self.lock:
            return self._cmd(method, _sec, params)

    def _cmd(self, method: str, _sec: float, params: dict):
        self.no += 1
        me = self.no
        self.ws.send(json.dumps({"id": me, "method": method, "params": params}).encode())
        end = time.time() + _sec
        while True:
            t = self.ws.recv(max(0.0, end - time.time()))
            if t is None:
                raise TimeoutError(f"브라우저가 답하지 않습니다: {method}")
            m = json.loads(t)
            if m.get("id") == me:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error'].get('message')}")
                return m["result"]
            self._event(m)

    def _event(self, m):
        n, p = m.get("method"), m.get("params") or {}
        if n == "Runtime.exceptionThrown":
            d = p["exceptionDetails"]
            self.errors.append((d.get("exception") or {}).get("description") or d.get("text"))
        elif n == "Runtime.consoleAPICalled" and p.get("type") == "error":
            self.errors.append("console.error: " + " ".join(str(a.get("value", a.get("description"))) for a in p["args"]))
        elif n == "Network.responseReceived" and p["response"]["status"] >= 400:
            self.bad.append((p["response"]["status"], p["response"]["url"].split("/", 3)[-1]))
        elif n == "Page.javascriptDialogOpening":
            self.dialogs.append(p.get("message"))
            self.ws.send(json.dumps({"id": 0, "method": "Page.handleJavaScriptDialog", "params": {"accept": True}}).encode())
        elif n == "Input.dragIntercepted":
            self.drag_data = p["data"]

    def pump(self, sec: float) -> None:
        end = time.time() + sec
        while (left := end - time.time()) > 0:
            t = self.ws.recv(left)
            if t:
                self._event(json.loads(t))

    # ---- 보기
    def js(self, code: str, *args):
        """식 하나, 또는 (인자…) => 식 과 인자"""
        r = self.cmd("Runtime.evaluate", expression=f"({code})({','.join(json.dumps(a) for a in args)})" if args else code, awaitPromise=True, returnByValue=True, userGesture=True)
        if "exceptionDetails" in r:
            raise AssertionError("화면 스크립트 오류: " + ((r["exceptionDetails"].get("exception") or {}).get("description") or r["exceptionDetails"]["text"]) + "\n  " + code[:200])
        return r["result"].get("value")

    def wait(self, cond: str, *args, sec: float = 8, why: str = ""):
        end = time.time() + sec
        while True:
            v = self.js(cond, *args)
            if v not in (None, False, 0, "", []):          # 요소를 돌려주면 {} 로 온다: 있는 것이다
                return v
            if time.time() > end:
                raise AssertionError(f"{sec}초 안에 되지 않음: {why or cond[:300]} {json.dumps(args, ensure_ascii=False) if args else ''} (마지막 값 {v!r})")
            self.pump(0.05)

    def text(self, sel: str) -> str:
        return self.js("s => { const e = document.querySelector(s); return e ? e.innerText : null }", sel)

    def texts(self, sel: str) -> list[str]:
        return self.js("s => [...document.querySelectorAll(s)].filter(e => e.getClientRects().length && e.checkVisibility()).map(e => e.innerText)", sel)

    def count(self, sel: str) -> int:
        return self.js("s => [...document.querySelectorAll(s)].filter(e => e.getClientRects().length && e.checkVisibility()).length", sel)

    def value(self, sel: str):
        return self.js("s => { const e = document.querySelector(s); return e.type === 'checkbox' ? e.checked : e.value }", sel)

    def sees(self, sel: str, *want: str, sec: float = 8) -> str:
        """그 자리에 이 글자들이 보일 때까지"""
        self.wait("(s, w) => { const t = [...document.querySelectorAll(s)].filter(e => e.getClientRects().length).map(e => e.innerText).join('\\n'); return w.every(x => t.includes(x)) }",
                  sel, list(want), sec=sec, why=f"{sel} 에 {want} 가 보이기 (지금: {(self.text(sel) or '')[:300]!r})")
        return self.text(sel)

    def shot(self, path: str | Path) -> None:
        Path(path).write_bytes(base64.b64decode(self.cmd("Page.captureScreenshot", format="png")["data"]))

    # ---- 누르기 · 입력
    def spot(self, sel: str, text: str | None = None, nth: int = 0, sec: float = 6) -> tuple[float, float]:
        end, last = time.time() + sec, None
        while True:
            r = self.js(FIND, sel, text, nth)
            if "err" not in r and last == (r["x"], r["y"]):          # 움직이는 중이면 멈출 때까지
                return last
            last = (r.get("x"), r.get("y"))
            if time.time() > end:
                raise AssertionError(f"누를 수 없음: {sel}{f' ({text})' if text else ''} — {r.get('err') or '계속 움직임'}")
            self.pump(0.02 if "err" not in r else 0.08)

    def mouse(self, kind: str, x: float, y: float, **kw) -> None:
        self.cmd("Input.dispatchMouseEvent", type=kind, x=x, y=y, **kw)

    def click(self, sel: str, text: str | None = None, nth: int = 0, ctrl: bool = False, double: bool = False, sec: float = 6) -> None:
        self.click_at(*self.spot(sel, text, nth, sec), ctrl=ctrl, double=double)

    def click_at(self, x: float, y: float, ctrl: bool = False, double: bool = False) -> None:
        mod = 2 if ctrl else 0
        self.mouse("mouseMoved", x, y, modifiers=mod)
        for n in range(1, 3 if double else 2):
            self.mouse("mousePressed", x, y, button="left", buttons=1, clickCount=n, modifiers=mod)
            self.mouse("mouseReleased", x, y, button="left", buttons=0, clickCount=n, modifiers=mod)

    def type(self, sel: str, text: str, enter: bool = False, tab: bool = False) -> None:
        self.click(sel)
        self.js("document.activeElement.select && document.activeElement.select()")
        if text:
            self.cmd("Input.insertText", text=text)
        else:
            self.key("Delete")
        if enter:
            self.key("Enter")
        if tab:
            self.key("Tab")

    def key(self, k: str, ctrl: bool = False, shift: bool = False, alt: bool = False) -> None:
        mod = (1 if alt else 0) | (2 if ctrl else 0) | (8 if shift else 0)
        kw = {"key": k, "code": k if len(k) > 1 else "Key" + k.upper() if k.isalpha() else "", "windowsVirtualKeyCode": KEYS.get(k) or ord(k.upper()), "modifiers": mod}
        t = {"Enter": "\r"}.get(k) or (k if len(k) == 1 and not (ctrl or alt) else None)
        self.cmd("Input.dispatchKeyEvent", type="keyDown" if t else "rawKeyDown", **({"text": t} if t else {}), **kw)
        self.cmd("Input.dispatchKeyEvent", type="keyUp", **kw)

    def select(self, sel: str, value: str) -> None:
        got = self.js("(s, v) => { const e = document.querySelector(s); if (!e.getClientRects().length) return '안 보임'; e.value = v; if (e.value !== v) return '없는 항목: ' + [...e.options].map(o => o.value).slice(0, 30).join(', ');"
                      " e.dispatchEvent(new Event('input', {bubbles:true})); e.dispatchEvent(new Event('change', {bubbles:true})); return '' }", sel, value)
        assert not got, f"고를 수 없음: {sel} = {value} — {got}"

    def drag(self, sel: str, dx: float, dy: float) -> None:
        x, y = self.spot(sel)
        self.mouse("mouseMoved", x, y)
        self.mouse("mousePressed", x, y, button="left", buttons=1, clickCount=1)
        for i in range(1, 6):
            self.mouse("mouseMoved", x + dx * i / 5, y + dy * i / 5, button="left", buttons=1)
        self.mouse("mouseReleased", x + dx, y + dy, button="left", buttons=0, clickCount=1)

    def drag_to(self, src: str, dst: str) -> None:
        """목록 항목을 다른 곳에 끌어다 놓기"""
        self.cmd("Input.setInterceptDrags", enabled=True)
        (x, y), (tx, ty) = self.spot(src), self.spot(dst)
        self.drag_data = None
        self.mouse("mouseMoved", x, y)
        self.mouse("mousePressed", x, y, button="left", buttons=1, clickCount=1)
        for i in (3, 8, 15):
            self.mouse("mouseMoved", x + i, y + i, button="left", buttons=1)
        self.pump(0.2)
        assert self.drag_data, f"끌리지 않음: {src}"
        for t in ("dragEnter", "dragOver", "drop"):
            self.cmd("Input.dispatchDragEvent", type=t, x=tx, y=ty, data=self.drag_data)
        self.mouse("mouseReleased", tx, ty, button="left", buttons=0, clickCount=1)
        self.cmd("Input.setInterceptDrags", enabled=False)

    def drop_files(self, sel: str, *paths) -> None:
        x, y = self.spot(sel)
        for t in ("dragEnter", "dragOver", "drop"):
            self.cmd("Input.dispatchDragEvent", type=t, x=x, y=y, data={"items": [], "files": [str(p) for p in paths], "dragOperationsMask": 1})

    def files(self, sel: str, *paths) -> None:
        o = self.cmd("Runtime.evaluate", expression=f"document.querySelector({json.dumps(sel)})")["result"]["objectId"]
        self.cmd("DOM.setFileInputFiles", files=[str(p) for p in paths], objectId=o)

    # ---- 이동 · 크기
    def open(self, url: str) -> None:
        self.cmd("Page.navigate", url=url)
        self.wait("document.readyState === 'complete' && location.href !== 'about:blank'", sec=20, why="페이지 열기")

    def reload(self) -> None:
        self.js("window.__old = 1")
        self.cmd("Page.reload")
        self.wait("!window.__old && document.readyState === 'complete'", sec=20, why="새로 고침")

    def resize(self, w: int, h: int) -> None:
        self.cmd("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=False)
