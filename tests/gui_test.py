"""대시보드 화면 시험: 설치된 Edge/Chrome 을 창 없이 띄워 실제로 누르고 입력한다. AI·GitLab 은 이 PC 의 모의 서버만 쓴다.

  python tests/gui_test.py              모든 묶음 (묶음마다 대시보드를 따로 띄워 동시에)
  python tests/gui_test.py ai git       고른 묶음만
  CA_SHOTS=폴더                          화면을 그림으로 남긴다 (실패한 순간은 늘 남긴다)
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tmpdir
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT)]
import browser  # noqa: E402

FIXTURE = HERE / "fixture"
SHOTS = Path(os.environ["CA_SHOTS"]) if os.environ.get("CA_SHOTS") else None
TD = tmpdir.make("ca_gui_", auto=False)          # 실패하면 남겨서 들여다본다


class Dash:
    """사용자와 똑같이 cli.py serve 로 띄운 대시보드. 설정·이력은 임시 폴더만 쓴다"""

    def __init__(self, name: str, *args, **env):
        self.dir = TD / name
        self.dir.mkdir(parents=True, exist_ok=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.settings, self.hist, self.out = self.dir / "settings.env", self.dir / "hist", self.dir / "out"
        drop = ("LLM_", "GITLAB_", "CA_NO_HISTORY", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
        e = {k: v for k, v in os.environ.items() if not k.upper().startswith(drop)}
        e |= {"CPA_SETTINGS": str(self.settings), "CA_HISTORY_DIR": str(self.hist), "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1", "NO_PROXY": "127.0.0.1", **env}
        self.logf = self.dir / "serve.log"
        self.p = subprocess.Popen([sys.executable, str(ROOT / "cli.py"), "serve", *map(str, args), "--out", str(self.out), "--port", str(self.port), "--no-browser", "--workers", "2"],
                                  stdout=self.logf.open("wb"), stderr=subprocess.STDOUT, env=e, cwd=self.dir)
        self.url = self.wait_log(r"접속 URL: (\S+)", 30)
        self.base = self.url.split("?")[0].rstrip("/")

    def log(self) -> str:
        return self.logf.read_text(encoding="utf-8", errors="replace")

    def wait_log(self, pat: str, sec: float) -> str:
        end = time.time() + sec
        while time.time() < end:
            if m := re.search(pat, self.log()):
                return m.group(1) if m.groups() else m.group()
            assert self.p.poll() is None, "대시보드가 꺼졌습니다: " + self.log()[-2000:]
            time.sleep(0.05)
        raise AssertionError(f"대시보드 로그에 {pat} 가 없습니다: {self.log()[-2000:]}")

    def close(self) -> None:
        self.p.kill()
        self.p.wait(10)


class Group:
    """묶음 하나: 대시보드 하나 + 페이지 하나. step 마다 이름을 찍고, 실패하면 화면을 남긴다"""

    def __init__(self, name: str, br: browser.Browser):
        self.name, self.br, self.lines, self.fails, self.closers, self.p = name, br, [], [], [], None

    def say(self, s: str) -> None:
        self.lines.append(s)
        print(f"[{self.name}]{s[1:]}", flush=True)

    def steps(self, steps: list, must: int = 1) -> None:
        """차례로 한다. 앞의 must 개는 뒤가 모두 기대는 준비라, 실패하면 거기서 멈춘다"""
        for i, (name, f) in enumerate(steps):
            if not self.step(name, f) and i < must:
                self.say(f"  건너뜀 준비가 안 되어 뒤의 {len(steps) - i - 1}가지는 하지 못함")
                break

    def step(self, name: str, f, *a) -> bool:
        t, p = time.time(), self.p
        for x in (p.errors, p.bad, p.dialogs):
            x.clear()
        try:
            allow = f(*a) or ()
            p.pump(0.05)
            assert not p.errors, "화면 스크립트 오류: " + " / ".join(p.errors)[:1500]
            bad = [b for b in p.bad if b[0] not in allow]
            assert not bad, f"서버가 오류로 답함: {bad}"
            assert not p.dialogs, f"알림창이 떴음: {p.dialogs}"
            self.say(f"  ok   {name} ({time.time() - t:.1f}초)")
            if SHOTS:
                p.shot(SHOTS / f"{self.name}_{len(self.lines):02d}.png")
            return True
        except Exception as e:  # noqa: BLE001 — 하나가 실패해도 나머지를 본다
            f_ = SHOTS or TD
            shot = f_ / f"FAIL_{self.name}_{len(self.lines):02d}.png"
            try:
                p.shot(shot)
            except Exception:  # noqa: BLE001
                shot = "(화면 없음)"
            at = next((x for x in reversed(traceback.extract_tb(e.__traceback__)) if x.filename == __file__), None)
            self.fails.append(f"{self.name} · {name}: {str(e)[:900]}" + (f"  [{at.lineno}줄 {at.line}]" if at else "") + f"\n        화면: {shot}"
                              + (f"\n        함께 난 오류: {p.errors[:3]}" if p.errors and "화면 스크립트" not in str(e) else ""))
            self.say(f"  실패 {name} ({time.time() - t:.1f}초): {str(e)[:300]}")
            return False

    def close(self) -> None:
        for c in reversed(self.closers):
            try:
                c()
            except Exception:  # noqa: BLE001
                pass


def go(p, view: str, ready: str | None = None) -> None:
    """옆 메뉴를 눌러 화면을 연다"""
    p.click(f'.tab[data-v="{view}"]')
    p.wait("v => document.querySelector('.view.on')?.id === 'v-' + v", view)
    if ready:
        p.wait(ready)


def job_done(p, sec: float = 90) -> None:
    """아래 작업 상자가 끝났다고 할 때까지"""
    p.wait("/완료|실패|중지됨/.test(document.querySelector('#jobstate').textContent)", sec=sec, why="작업이 끝나기")


def total(p) -> int:
    return int(re.sub(r"\D", "", p.js("document.querySelector('#rcount b').textContent")))


# ================================================================ 기본 화면
def g_base(g: Group) -> None:
    src = g.name and TD / "base_src" / "서비스 묶음"
    shutil.copytree(FIXTURE, src)
    d = Dash("base")
    g.closers.append(d.close)
    p = g.p = g.br.page(d.url)
    g.br.main.cmd("Browser.grantPermissions", permissions=["clipboardReadWrite", "clipboardSanitizedWrite"], origin=d.base)
    run = {}

    def first():
        p.sees("#homebody", "무엇을 분석할까요?", "소스 폴더", "모바일 앱 파일", "GitLab 그룹")
        assert "t=" not in p.js("location.href"), "주소에 접근 토큰이 남아 있다"
        p.click(".start", "소스 폴더")
        p.wait("document.querySelector('.view.on').id === 'v-analyze'")

    def picker():
        p.click('[data-pick="#aroot"]')
        p.wait("document.querySelector('#picker').open")
        p.type("#pkP", str(src.parent), enter=True)
        p.click("#pkL [data-dir]", "서비스 묶음")
        p.wait("t => document.querySelector('#pkP').value === t", str(src))
        p.click("#pkOK")
        assert p.value("#aroot") == str(src)
        p.sees("#ascanres", "레포 19개")

    def bad_folder():
        p.type("#aroot", str(src / "없는 폴더"), tab=True)
        p.sees("#ascanres", "폴더가 아닙니다")
        p.type("#aroot", str(src), tab=True)
        p.sees("#ascanres", "레포 19개")
        return (400,)

    def analyze():
        p.type("#aname", "1차 점검")
        p.click("#astart")
        p.wait("document.querySelector('#jobbox').classList.contains('open')")
        p.sees("#homebody", "1차 점검", "먼저 볼 것", sec=60)
        r = json.loads(p.js("fetch('/api/runs').then(r => r.text())"))
        run["first"] = r[0]["id"]
        run["sum"] = r[0]["summary"]

    def home():
        k = p.texts(".kpi")
        assert f"검토 대상 {run['sum']['candidates']}건 중" in k[0], k
        n = int(k[0].split("\n")[1])
        assert p.text("#nReview") == str(run["sum"]["candidates"]) and p.text("#nFind") == str(run["sum"]["findings"])
        p.click(".kpi", "먼저 볼 것")
        p.wait("n => document.querySelectorAll('#rlist .item').length === n", n, why=f"P1 {n}건만 보이기")
        assert p.js("[...document.querySelectorAll('#rlist .item .badge.p-P1')].length") == n
        p.click('.tab[data-v="home"]')
        lab, cnt = p.js("(() => { const b = document.querySelector('.hbar[data-ht]'); return [b.dataset.ht, +b.querySelector('.vv').textContent] })()")
        p.click(".hbar[data-ht]")
        p.wait("a => document.querySelector('#rtype').value === a[0] && document.querySelector('#rcount b').textContent === a[1] + '건'", [lab, cnt])
        p.click('.tab[data-v="home"]')
        rep, cnt = p.js("(() => { const b = document.querySelector('.hbar[data-hrepo]'); return [b.dataset.hrepo, +b.querySelector('.vv').textContent] })()")
        p.click(".hbar[data-hrepo]")
        p.wait("a => document.querySelector('#rrepo').value === a[0] && document.querySelector('#rcount b').textContent === a[1] + '건'", [rep, cnt])
        p.click('.tab[data-v="home"]')
        t = p.js("document.querySelector('.tl[data-cand] .t1').textContent")
        p.click(".tl[data-cand]")
        p.wait("t => document.querySelector('#rdetail .ev-title')?.textContent === t && document.querySelector('#v-review.on')", t, why="누른 항목이 열리기")
        p.pump(0.7)
        assert p.text("#rdetail .ev-title") == t, "잠시 뒤 다른 항목으로 바뀜"

    def filters():
        p.click("#rprio button", "전체")
        p.select("#rrepo", "")          # 앞에서 고른 거르기는 그대로 남아 있다
        p.type("#rq", "없는말없는말")
        p.sees("#rlist", "조건에 맞는 후보 없음")
        p.type("#rq", "SQL")
        p.wait("n => +document.querySelector('#rcount b').textContent.replace(/\\D/g, '') < n && document.querySelector('#rlist .item')", run["sum"]["candidates"])
        p.type("#rq", "/orders/public/search")
        p.wait("[...document.querySelectorAll('#rlist .item')].some(x => x.textContent.includes('SQL'))", why="주소로 찾으면 그 주소에서 닿는 후보가 나오기")
        p.type("#rq", "")
        p.wait("n => document.querySelector('#rcount b').textContent === n + '건'", run["sum"]["candidates"])
        p.select("#rtype", "INJECTION")
        p.wait("[...document.querySelectorAll('#rlist .item')].every(x => x.textContent.includes('주입'))")

    def request_box():
        p.type("#rq", "/users/report")
        p.wait("document.querySelector('#rlist .item')?.textContent.includes('report-service')", why="바깥 주소로 찾으면 그것이 부르는 안쪽 서비스의 결함이 나오기")
        p.click("#rlist .item")
        p.sees("#rdetail .kv", "들어오는 주소", "POST /users/report", "안쪽 진입점", "GET /internal/report")
        p.wait("document.querySelector('#rdetail .reqbox pre')?.textContent.startsWith('POST ')")
        p.type("#rdetail input[data-rv='{{HOST}}']", "shop.example.com")
        p.type("#rdetail input[data-rv='{{SESSION}}']", "abc123")
        p.click("#rdetail [data-reqcopy]")
        p.sees("#toast", "복사했습니다")
        raw = p.js("navigator.clipboard.readText()")
        head, _, body = raw.partition("\r\n\r\n")
        assert "\r\nHost: shop.example.com" in head and "abc123" in head and "{{HOST}}" not in raw, raw
        m = re.search(r"Content-Length: (\d+)", head)
        assert m and body and int(m.group(1)) == len(body.encode()), raw
        assert "abc123" in p.text("#rdetail .reqbox pre")

    def verdict():
        p.type("#rq", "OrderRepository.search")
        p.wait("document.querySelectorAll('#rlist .item').length === 1 && document.querySelector('#rlist .item').textContent.includes('OrderRepository.search')")
        p.click("#rlist .item")
        p.sees("#rdetail .ev-title", "OrderRepository.search")
        t = p.text("#rdetail .ev-title")
        p.type("#mvReason", "직접 확인함")
        p.click("[data-mv=CONFIRMED]")
        p.sees("#rside", "취약 확인", "직접 확인함")
        assert "AI 가 요약을" not in p.text("#rside") and p.value("#mvReason") == ""
        p.wait("document.querySelector('#rlist .item.on .r-CONFIRMED')")
        p.type("#rq", "")
        p.select("#rtype", "")
        p.select("#rrev", "any")
        p.wait("document.querySelectorAll('#rlist .item').length === 1")
        assert t in p.text("#rlist .item")
        p.select("#rrev", "none")
        p.wait("n => document.querySelector('#rcount b').textContent === n + '건'", run["sum"]["candidates"] - 1)
        p.select("#rrev", "")
        go(p, "home")
        p.sees(".kpi:nth-child(2)", "취약 확인 1건")

    def export():
        go(p, "review")
        p.wait("n => document.querySelector('#rcount b').textContent === n + '건'", run["sum"]["candidates"])      # 앞 단계에서 푼 필터가 반영된 뒤에 센다
        n = total(p)
        p.click("#v-review .lbar summary")
        p.click("[data-export=csv][data-from=review]")
        rows = list(csv.reader(io.StringIO(g.br.downloaded("*.csv").decode("utf-8-sig"))))
        assert len(rows) == n + 1, (len(rows), n)
        for i in (0, 2):
            p.click("#rlist .rck", nth=i)
        p.sees("#rsel", "2건 선택")
        p.click("#v-review .lbar summary")
        p.click("[data-export=json][data-from=review]")
        j = json.loads(g.br.downloaded("*.json"))
        assert len(j["candidates"] if isinstance(j, dict) else j) == 2
        p.click("#v-review .lbar summary")
        p.click("[data-export=sarif][data-from=review]")
        assert json.loads(g.br.downloaded("*.sarif"))["version"] == "2.1.0"
        p.click("#rall")
        p.wait("n => document.querySelector('#rsel').textContent.startsWith(n + '건')", n)
        p.click("#rclear")
        assert not p.count("#rselbar")

    def findings():
        go(p, "findings", "document.querySelectorAll('#flist .item').length > 5")
        assert p.count("#flist .item") == run["sum"]["findings"]
        p.select("#fverdict", "EXTERNAL")
        p.wait("[...document.querySelectorAll('#flist .item')].every(x => x.querySelector('.b-EXTERNAL'))")
        p.click("#flist .item")
        p.wait("document.querySelector('#cyF')._cyreg.cy.nodes().length > 1 && document.querySelector('#chain .step, #chain [data-i], #chain > *')")
        p.sees("#evF", "")
        for i in range(p.count("#flist .item")):          # 경로가 여럿인 항목
            p.click("#flist .item", nth=i)
            p.wait("i => document.querySelectorAll('#flist .item')[i].classList.contains('on')", i)
            if p.count(".pathtab") > 1:
                break
        n = p.js("document.querySelector('#cyF')._cyreg.cy.nodes().length")
        p.click("#allPathsF")
        p.sees("#allPathsF", "선택 경로만")
        assert p.js("document.querySelector('#cyF')._cyreg.cy.nodes().length") >= n
        p.click("#flist .item", nth=0 if i else 1)
        p.wait("!document.querySelector('#allPathsF').textContent.includes('선택')", why="다른 항목을 열면 버튼 글자도 처음으로")
        p.click("#fitF")
        x, y = p.js("(() => { const cy = document.querySelector('#cyF')._cyreg.cy, n = cy.nodes(':visible').last().renderedPosition(), r = document.querySelector('#cyF').getBoundingClientRect(); return [r.left + n.x, r.top + n.y] })()")
        p.click_at(x, y)
        p.wait("document.querySelector('#evF .codebox, #evF .ev-title, #evF .loc')", why="그래프 노드를 누르면 근거가 나오기")
        p.type("#fq", "zzzz")
        p.wait("!document.querySelectorAll('#flist .item').length")
        p.type("#fq", "")
        p.select("#fverdict", "")

    def splitters():
        w = "document.querySelector('#v-findings > .col').offsetWidth"
        a = p.js(w)
        p.drag("#v-findings .vsplit.l", 140, 0)
        b = p.js(w)
        assert b > a + 100, (a, b)
        h = p.js("document.querySelector('.chainwrap').offsetHeight")
        p.drag(".hsplit", 0, 80)
        assert p.js("document.querySelector('.chainwrap').offsetHeight") > h + 50
        p.reload()
        p.wait("document.querySelector('#v-findings.on') && document.querySelector('#flist .item')")
        assert abs(p.js(w) - b) < 3, "새로 고치면 크기가 돌아감"
        p.click("#v-findings .vsplit.l", double=True)
        assert abs(p.js(w) - a) < 3, (a, p.js(w))

    def code_tree():
        go(p, "code", "document.querySelector('#ctree [data-d]')")
        p.click("#ctree [data-d]", "grp")
        p.wait("document.querySelectorAll('#ctree [data-d]').length > 5")
        p.click("#ctree [data-d]", "user-service")
        p.click("#ctree [data-f]", "pom.xml")
        p.sees("#ccrumb", "user-service › pom.xml")
        p.sees("#cinner", "project")

    def code_grep():
        p.click("#cside [data-p=grep]")
        p.type("#cgq", "getParameter", enter=True)
        p.wait("document.querySelector('#cgres [data-at]')")
        want = p.js("JSON.parse(document.querySelector('#cgres [data-at]').dataset.at)")
        p.click("#cgres [data-at]")
        p.wait("a => document.querySelector('#v-code.on') && document.querySelector('.cl.cur')?.dataset.n === String(a[1]) && document.querySelector('.ftab.on')?.dataset.t === a[0]", want,
               why="검색 결과를 누르면 그 줄이 열리기")
        p.click("#cgc")
        p.type("#cgu", ".java", enter=True)
        p.wait("[...document.querySelectorAll('#cgres .p')].every(x => x.textContent.includes('.java'))")

    def code_open():
        p.click("#cscroll")
        p.key("p", ctrl=True)
        p.wait("document.querySelector('#cquick').classList.contains('on')")
        p.type("#cqi", "UserController:12")
        p.wait("document.querySelector('#cqlist [data-at]')?.textContent.includes('UserController')")
        p.key("Enter")
        p.wait("document.querySelector('.ftab.on')?.textContent.includes('UserController') && document.querySelector('#v-code.on')")
        p.wait("document.querySelector('.cl.cur')?.dataset.n === '12'")

    def code_def():
        x, y = p.js("""(() => { const w = document.createTreeWalker(document.querySelector('#cinner'), NodeFilter.SHOW_TEXT); let n;
          while (n = w.nextNode()) { if (n.data === 'find' && n.parentElement.closest('.code').textContent.includes('.find(')) { const r = document.createRange(); r.setStart(n, 1); r.setEnd(n, 3); const b = r.getBoundingClientRect(); return [b.left + 2, b.top + b.height / 2] } }
          const all = [...document.querySelectorAll('.cl .code')].map(e => e.textContent).join('\\n'); throw new Error('호출이 없음: ' + all.slice(0, 1500)) })()""")
        was = p.js("document.querySelector('.ftab.on').dataset.t")
        p.click_at(x, y, ctrl=True)
        p.sees("#cplist", "UserService.find", "UserServiceImpl.find")          # 정의가 둘(인터페이스 · 구현)이면 고르게 한다
        p.click("#cplist [data-at]", "UserServiceImpl")
        p.wait("document.querySelector('.ftab.on').textContent.includes('UserServiceImpl') && document.querySelector('#v-code.on')", why="정의로 이동")
        p.click("#cback")
        p.wait("a => document.querySelector('.ftab.on').dataset.t === a", was)
        p.click("#cfwd")
        p.click("#cscroll")
        p.key("f", ctrl=True)
        p.type("#cfq", "return")
        p.sees("#cfn", "줄")
        p.key("Enter")
        p.key("Escape")
        assert not p.count("#cfind")
        p.click("#cside [data-p=outline]")
        p.click("#coutline [data-l]")
        p.click("#cref")

    def code_graph():
        p.click("#cside [data-p=outline]")
        p.click("#coutline [data-l]")
        p.pump(0.2)
        p.click("#cgraph")
        p.wait("document.querySelector('#v-explore.on') && document.querySelector('#cyX')._cyreg?.cy.nodes().length > 0")
        p.sees("#xdetail", "")
        p.click('.subtab[data-p="source"]')
        p.wait("document.querySelector('#xsource').textContent.length > 50")
        p.click("#xreload")
        p.click("#fitX")
        p.click("#xback")
        p.wait("document.querySelector('#v-code.on')")

    def code_trace():
        p.click("#cscroll")
        p.key("p", ctrl=True)
        p.type("#cqi", "UserMapper.xml")
        p.wait("document.querySelector('#cqlist [data-at]')?.textContent.includes('UserMapper.xml')")
        p.key("Enter")
        p.wait("document.querySelector('.ftab.on')?.textContent.includes('UserMapper.xml')")
        n = p.js("[...document.querySelectorAll('.cl')].find(x => x.textContent.includes('${')).dataset.n")
        p.click(f'.cl[data-n="{n}"] .code')
        p.click("#ctrace")
        p.wait("document.querySelector('#v-findings.on') && document.querySelector('#cyF')._cyreg?.cy.nodes().length > 1", why="이 줄 역추적 → 그래프")

    def services():
        go(p, "services", "document.querySelector('#cyS')._cyreg?.cy.nodes('[k=\"svc\"]').length > 5")
        p.sees("#evS", "시스템", "독립 레포")
        p.pump(0.3)
        x, y = p.js("(() => { const cy = document.querySelector('#cyS')._cyreg.cy, n = cy.nodes().filter(n => n.id() === 'grp/user-service')[0]; cy.center(n); const q = n.renderedPosition(), r = document.querySelector('#cyS').getBoundingClientRect(); return [r.left + q.x, r.top + q.y] })()")
        p.click_at(x, y)
        p.sees("#evS", "grp/user-service", "진입점")
        p.type("#sq", "order")
        p.wait("document.querySelector('#cyS')._cyreg.cy.nodes('[k=\"svc\"]').filter(n => n.style('display') === 'element').every(n => n.id().includes('order'))")
        p.type("#sq", "")
        p.click("#sgroup")
        p.click("#siso")
        p.click("#ssum")
        p.click("#fitS")

    def tables():
        go(p, "entries", "document.querySelectorAll('#etable tr.click').length > 10")
        n = p.count("#etable tr.click")
        assert p.text("#ecount") == f"{n}개" == f"{run['sum']['entries']}개"
        p.select("#eauth", "REQUIRED")
        p.wait("n => { const c = document.querySelectorAll('#etable tr.click').length; return c > 0 && c < n }", n)
        p.click("#etable tr.click")
        p.wait("document.querySelector('#v-explore.on') && document.querySelector('#cyX')._cyreg?.cy.nodes().length > 0")
        p.click("#xback")
        p.wait("document.querySelector('#v-entries.on')")
        p.select("#eauth", "")
        go(p, "blind", "document.querySelector('#bsum .card') && document.querySelectorAll('#brepos tr').length > 5")
        go(p, "coverage", "document.querySelectorAll('#covrepo tr').length > 5 && document.querySelector('#covlang tr:nth-child(2)')")
        go(p, "unresolved", "document.querySelector('#utable tr')")
        go(p, "wrappers", "document.querySelectorAll('#wtable tr').length > 1")
        p.click("#wtable [data-copy]")
        p.wait("navigator.clipboard.readText().then(t => t && t.replace(/\\r/g, '') === document.querySelector('#wtable [data-copy]').dataset.copy)")

    def search():
        go(p, "home")
        p.js("document.activeElement.blur()")
        p.key("/")
        p.cmd("Input.insertText", text="order")
        p.key("Enter")
        p.wait("document.querySelector('#v-review.on') && document.querySelector('#rq').value === 'order' && document.querySelector('#rlist .item')")
        p.click("#rlist .item")
        k = p.js("document.querySelector('#rlist .item.on').dataset.key")
        p.js("document.activeElement.blur()")
        p.key("j")
        p.wait("k => document.querySelector('#rlist .item.on').dataset.key !== k", k)
        p.key("k")
        p.wait("k => document.querySelector('#rlist .item.on').dataset.key === k", k)

    def theme():
        bg = p.js("getComputedStyle(document.body).backgroundColor")
        p.click("#themeBtn")
        assert p.js("getComputedStyle(document.body).backgroundColor") != bg
        for v in ("home", "review", "findings", "code", "services", "entries", "tools", "ai", "runs", "analyze"):
            go(p, v)
            p.pump(0.15)
            if SHOTS:
                p.shot(SHOTS / f"dark_{v}.png")
            low = p.js(CONTRAST)
            assert not low, f"{v} 화면에서 글자가 안 보임: {low[:4]}"
        p.click("#themeBtn")
        p.click("#sideBtn")
        assert p.js("document.body.classList.contains('side-min')")
        p.click("#sideBtn")

    def narrow():
        try:
            for w in (1100, 760, 420):
                p.resize(w, 800)
                for v in ("home", "analyze", "runs", "review", "findings", "code", "services", "aiwork", "entries", "blind", "coverage", "tools", "ai"):
                    p.js("v => { location.hash = '#/' + v }", v)
                    p.wait("v => document.querySelector('.view.on')?.id === 'v-' + v", v)
                    p.pump(0.05)
                    if SHOTS:
                        p.shot(SHOTS / f"w{w}_{v}.png")
                    over = p.js(OVERFLOW)
                    assert not over, f"폭 {w}, {v}: 화면 밖으로 나감 {over[:3]}"
        finally:
            p.resize(*g.br.size)

    def second():
        """코드를 바꿔 다시 분석 → 새로 생긴 것만 보이고, 지난 회차도 다시 열린다"""
        f = next(src.rglob("products.ts"))
        f.write_text(f.read_text(encoding="utf-8") + "\nexport const more = (req: any, db: any) => db.query(`SELECT * FROM t WHERE n = '${req.query.n}'`);\n", encoding="utf-8")
        go(p, "analyze")
        p.type("#aroot", str(src), tab=True)
        p.type("#aname", "2차 점검")          # 옵션은 펼쳐져 있다
        p.select("#abase", run["first"])
        p.click("#astart")
        p.wait("document.querySelector('#v-review.on') && document.querySelector('#rcount').textContent.includes('신규')", sec=60, why="이전 회차와 비교한 결과가 열리기")
        assert 0 < total(p) < 10, p.text("#rcount")
        go(p, "runs", "document.querySelectorAll('#runs .rrow').length === 2")
        p.sees("#runs", "1차 점검", "2차 점검", "보는 중")
        p.click("#runs .rrow:not(.cur) details.menu summary")
        links = p.js("[...document.querySelectorAll('#runs .rrow:not(.cur) .mbox a')].map(a => a.href)")
        codes = p.js("ls => Promise.all(ls.map(u => fetch(u).then(r => r.status)))", links)
        assert len(links) >= 7 and set(codes) == {200}, list(zip(links, codes))
        p.key("Escape")
        p.click("#runs [data-load]")
        p.wait("document.querySelector('#v-home.on') && document.querySelector('#runname').textContent.includes('1차 점검')", sec=30)
        go(p, "review")
        p.wait("n => document.querySelector('#rcount b')?.textContent === n + '건'", run["sum"]["candidates"], why="다른 회차를 열면 거르기가 남지 않기")
        p.wait("document.querySelectorAll('#rlist .r-CONFIRMED').length === 1", why="판정이 남아 있기")

    g.steps([("첫 화면", first), ("폴더 고르기 창", picker), ("잘못된 폴더", bad_folder), ("새 분석 → 결과가 열림", analyze), ("홈의 숫자와 바로가기", home), ("검토 대상 거르기", filters),
             ("Burp 요청 채우고 복사", request_box), ("직접 판정", verdict), ("내보내기", export), ("경로 그래프", findings), ("화면 경계 끌기", splitters), ("소스: 파일 나무", code_tree),
             ("소스: 전체 검색", code_grep), ("소스: 이름으로 열기", code_open), ("소스: 정의 · 찾기 · 이전 위치", code_def), ("소스 → 호출 그래프", code_graph), ("소스 → 이 줄 역추적", code_trace),
             ("서비스 맵", services), ("진단 표", tables), ("머리말 검색 · 단축키", search), ("어두운 화면", theme), ("좁은 창", narrow), ("두 번째 회차와 비교", second)], must=4)


# ================================================================ 멈추기 · 이어서 · 대시보드 여러 개
def g_runs(g: Group) -> None:
    d = Dash("runs")
    g.closers.append(d.close)
    p = g.p = g.br.page(d.url)
    src = FIXTURE

    big = TD / "runs_src" / "큰 묶음"

    def steady():
        """폴더를 적으면 레포 수가 조금 뒤에 나온다. 그 사이에 '분석 시작'을 누르러 가는 손 밑에서 버튼이 움직이면 엉뚱한 곳을 누르게 된다"""
        shutil.copytree(FIXTURE / "grp", big / "g00", dirs_exist_ok=True)
        one = next(x.parent for x in (big / "g00").rglob("package.json"))
        go(p, "analyze")
        top = "Math.round(document.querySelector('#astart').getBoundingClientRect().top)"
        p.js("(() => { const f = window.fetch; window.__f = f; window.fetch = async (u, o) => { if (String(u).includes('/api/scan')) await new Promise(r => setTimeout(r, 700)); return f(u, o); }; })()")
        try:
            for path, word in ((big, "찾았습니다"), (one, "레포 하나"), (TD / "없는 폴더", "")):
                p.type("#aroot", str(path), tab=True)
                p.sees("#ascanres", "찾는 중")
                y = p.js(top)
                p.wait("w => { const t = document.querySelector('#ascanres').textContent; return !t.includes('찾는 중') && t.includes(w); }", word, why="레포 찾기가 끝나기")
                assert p.js(top) == y, f"{word or '오류'}: 버튼이 {y} → {p.js(top)} 로 움직임"
        finally:
            p.js("(() => { window.fetch = window.__f; })()")
        return (400,)          # 없는 폴더를 넣은 것

    def stop_resume():
        for i in range(4):
            shutil.copytree(FIXTURE / "grp", big / f"g{i:02d}", dirs_exist_ok=True)
        go(p, "analyze")
        p.type("#aroot", str(big), tab=True)
        p.sees("#ascanres", "레포", sec=20)
        p.type("#aname", "큰 것")
        p.click("#astart")
        p.wait("document.querySelector('#jobstate').textContent.includes('진행 중')")
        p.wait("/\\[graph\\]|추출/.test(document.querySelector('#joblog').textContent)", sec=30)
        p.click("#jobstop")
        p.wait("document.querySelector('#jobstate').textContent.includes('중지됨')", sec=40)
        go(p, "runs")
        p.wait("document.querySelector('#runs [data-resume]')", sec=15, why="멈춘 분석에 '이어서 분석'이 나오기")
        p.click("#runs [data-resume]")
        p.wait("document.querySelector('#v-home.on') && document.querySelector('#runname').textContent.includes('큰 것')", sec=90)
        assert not p.js("document.querySelector('#jobstate').textContent").count("실패")

    def two_dashboards():
        """대시보드를 하나 더 띄워도 먼저 연 창이 끊기지 않고, 서버를 껐다 켜면 무엇을 할지 알려 준다"""
        d2 = Dash("base2")
        g.closers.append(d2.close)
        p2 = g.br.page(d2.url)
        p2.sees("#homebody", "무엇을 분석할까요?")
        go(p, "entries", "document.querySelector('#etable tr.click')")
        assert p.js("fetch('/api/status').then(r => r.status)") == 200, "다른 대시보드를 열었더니 먼저 연 창의 접근이 끊김"
        d2.close()
        p2.click('.tab[data-v="runs"]')
        p2.click('.tab[data-v="analyze"]')
        p2.type("#aroot", str(src), tab=True)
        p2.sees("#ascanres", "대시보드", "꺼")

    def on_mac():
        """맥에서는 Ctrl+클릭이 오른쪽 클릭이라 ⌘ 로 안내한다. 한글을 조합하는 중의 Enter(사파리는 229 로만 알 수 있다)는 보내기가 아니다"""
        m = g.br.page()
        m.cmd("Page.addScriptToEvaluateOnNewDocument", source="Object.defineProperty(navigator, 'platform', {get: () => 'MacIntel'})")
        m.open(d.url)
        left = m.js("[...document.querySelectorAll('[title]')].map(e => e.title).filter(t => /Ctrl/.test(t))")
        assert not left and "⌘클릭" in m.js("document.querySelector('#cdef').title"), left
        assert "Ctrl+클릭" in p.js("document.querySelector('#cdef').title"), "맥이 아니면 그대로"
        go(m, "analyze")
        m.click('[data-pick="#aroot"]')
        m.wait("document.querySelector('#picker').open && document.querySelector('#pkL [data-dir]')")
        enter = "k => { const e = document.querySelector('#pkP'), at = e.value; e.value = '/없는 폴더'; e.dispatchEvent(new KeyboardEvent('keydown', {key:'Enter', keyCode:k, bubbles:true, cancelable:true})); return at; }"
        m.js(enter, 229)
        time.sleep(.4)
        assert not m.js("document.querySelector('#pkS').textContent.includes('폴더가 아닙니다')"), "글자를 끝내는 Enter 를 이동으로 받았다"
        m.js(enter, 13)
        m.sees("#pkS", "폴더가 아닙니다")
        return (400,)

    def no_token():
        """주소만으로 열리는 것이 기본이고, --token 이면 토큰이 든 주소로만 열린다"""
        d3, d4 = Dash("plain"), Dash("closed", "--token")
        g.closers += [d3.close, d4.close]
        assert d3.url.endswith("/") and "t=" not in d3.url, d3.url
        assert "?t=" in d4.url, d4.url
        shut = g.br.page(d4.base + "/")
        shut.sees("body", "접근 토큰이 없습니다")
        shut.js(f"location.href = {json.dumps(d4.url)}")
        shut.sees("#homebody", "무엇을 분석할까요?")
        p3 = g.br.page(d3.url)
        p3.sees("#homebody", "무엇을 분석할까요?")
        go(p3, "analyze")
        p3.type("#aroot", str(src), tab=True)
        p3.sees("#ascanres", "레포 19개")

    g.steps([("레포를 찾는 동안 버튼이 제자리", steady), ("맥 브라우저", on_mac), ("토큰 없이 열기", no_token), ("멈추고 이어서", stop_resume), ("대시보드 두 개 · 서버가 꺼졌을 때", two_dashboards)])


# 글자색과 바탕색의 대비가 너무 낮은 것 (어두운 화면에서 안 보이는 글자)
CONTRAST = """(() => {
  const rgb = c => { const m = c.match(/[\\d.]+/g); return m ? m.map(Number) : [0, 0, 0, 0]; }, lum = c => { const f = v => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }; return .2126 * f(c[0]) + .7152 * f(c[1]) + .0722 * f(c[2]); };
  const out = [];
  for (const e of document.querySelectorAll('.view.on *, header *, nav *')) {
    if (!e.getClientRects().length || ![...e.childNodes].some(n => n.nodeType === 3 && n.data.trim()) || e.closest('svg,canvas,:disabled') || e.tagName === 'OPTION') continue;
    let b = e, bg = null; while (b) { const c = rgb(getComputedStyle(b).backgroundColor); if (c[3] === undefined || c[3] > .5) { bg = c; break; } b = b.parentElement; }
    if (!bg || +getComputedStyle(e).opacity < .5) continue;
    const a = lum(rgb(getComputedStyle(e).color)), z = lum(bg), k = (Math.max(a, z) + .05) / (Math.min(a, z) + .05);
    if (k < 2.2) out.push(`${e.tagName}${e.id ? '#' + e.id : ''}.${e.className} "${e.textContent.trim().slice(0, 30)}" ${k.toFixed(2)}`);
  }
  return out;
})()"""
# 창 밖으로 나가 누를 수 없는 버튼·입력칸 (스크롤로 닿을 수 있으면 괜찮다)
OVERFLOW = """(() => {
  const out = [], W = innerWidth, can = e => { for (let p = e.parentElement; p; p = p.parentElement) { const s = getComputedStyle(p); if (/auto|scroll/.test(s.overflowX) && p.scrollWidth > p.clientWidth + 1) return true; } return document.scrollingElement.scrollWidth > W + 1 && getComputedStyle(document.body).overflowX !== 'hidden' && getComputedStyle(document.documentElement).overflowX !== 'hidden'; };
  for (const e of document.querySelectorAll('.view.on button, .view.on input, .view.on select, .view.on a, header button, header input')) {
    const r = e.getBoundingClientRect(); if (!r.width || !r.height || !e.checkVisibility({visibilityProperty: true}) || e.closest('.cy')) continue;
    if ((r.right > W + 2 || r.left < -2) && !can(e)) out.push(`${e.tagName}${e.id ? '#' + e.id : ''}.${e.className} "${(e.textContent || e.placeholder || '').trim().slice(0, 20)}" ${Math.round(r.left)}~${Math.round(r.right)}`);
  }
  return out;
})()"""


# ================================================================ AI 연동 (모의 모델)
class Model:
    """지시문과 도구 목록을 보고 알맞은 도구를 부르는 모의 모델. gate 를 닫으면 답을 미룬다"""

    def __init__(self):
        self.gate, self.verdict, self.asked, self.split = threading.Event(), "CONFIRMED", [], False          # split: 반증 담당은 끝까지 반대한다
        self.gate.set()

    def __call__(self, b):
        from llm_test import ok
        self.gate.wait(30)
        tools = {t["function"]["name"] for t in b.get("tools") or []}
        text = "\n".join(str(m.get("content") or "") for m in b["messages"])
        used = [c["function"]["name"] for m in b["messages"] for c in m.get("tool_calls") or []]
        call = lambda n, **a: ok(calls=[(n, json.dumps(a, ensure_ascii=False))])  # noqa: E731
        if "ping" in tools:
            return call("ping")
        if not tools:
            if "오케스트레이터" in b["messages"][0]["content"]:
                return ok(json.dumps({"summary": "가설 하나", "hypotheses": [{"title": "주문 검색", "priority": 5, "specialist": "injection", "targets": ["OrderRepository.java"]}]}))
            return ok("pong")
        if "submit_verdict" in tools:
            loc = re.search(r"([\w./-]+\.\w+):(\d+)", text)
            if not used:
                return call("search_code", text="search")
            if self.split and ("'반증 담당'" in b["messages"][0]["content"] or "[서로의 근거 확인]" in b["messages"][0]["content"] and "너의 의견: 취약 아님" in text):
                return call("submit_verdict", verdict="FALSE_POSITIVE", confidence="high", summary="정해진 값만 들어가서 안전합니다.", reason="앞에서 걸러진다",
                            evidence=[{"repo": "grp/order-service", "file": "src/main/java/com/ex/order/OrderRepository.java", "line": 8, "note": "값을 받는 곳"}])
            return call("submit_verdict", verdict=self.verdict, confidence="high", summary="검색어에 특수한 글자를 넣으면 다른 사람의 주문까지 볼 수 있습니다.", reason="검색어가 그대로 질의에 붙는다. 막는 처리가 없다.",
                        access={"menu": "주문 > 주문 찾기", "url": "/orders", "action": "검색"}, priority="P1",
                        evidence=[{"repo": "grp/order-service", "file": "src/main/java/com/ex/order/OrderRepository.java", "line": 9, "note": "질의를 만드는 곳"}] if loc else [],
                        sink_check={"sink": "jdbcTemplate.query", "sanitizer": "없음"})
        if "report_finding" in tools:
            return call("finish", summary="끝") if used else call("report_finding", cat="SQLI", title="주문 검색 질의 결합", repo="grp/order-service", file="src/main/java/com/ex/order/OrderRepository.java", line=9, summary="검색어로 질의를 바꿀 수 있습니다.", reason="r")
        if "report_candidate" in tools:
            return call("finish", summary="끝") if used else call("report_candidate", type="AUTHZ", cat="IDOR", title="주문 상세에 소유자 확인 없음", repo="grp/order-service", file="src/main/java/com/ex/order/OrderController.java", line=13,
                                                                 summary="번호만 바꾸면 다른 사람의 주문이 보입니다.", reason="소유자 비교가 없다", priority="P2")
        if "propose_link" in tools:
            return call("finish", role="회원 정보", summary="회원 정보를 다루는 서비스입니다.", call_structure="컨트롤러 → 서비스 → 매퍼", relations=[]) if used else \
                call("propose_link", src_repo="grp/user-service", dst_repo="grp/legacy-batch", kind="batch", reason="밤마다 배치가 읽는다")
        # 채팅
        q = [m for m in b["messages"] if m["role"] == "user"][-1]["content"].split("## 질문")[-1]
        self.asked.append(q.strip())
        after = [c["function"]["name"] for m in b["messages"][max(i for i, m in enumerate(b["messages"]) if m["role"] == "user"):] for c in m.get("tool_calls") or []]
        said = [str(x.get("content") or "") for x in b["messages"] if x["role"] == "user"]
        key = re.search(r"\b[0-9a-f]{12}\b", said[-1]) or re.search(r"\b[0-9a-f]{12}\b", "\n".join(said))
        if "검증" in q and not after:
            return call("record_verdict", key=key.group(), verdict="FALSE_POSITIVE", summary="정해진 값만 들어가서 안전합니다.", reason="상수만 들어간다")
        if "검증" in q:
            return ok("판정을 저장했습니다. 취약하지 않습니다.")
        return ok(f"`search` 는 **주문 검색**입니다. grp/order-service/src/main/java/com/ex/order/OrderRepository.java:9 에서 질의를 만듭니다. [key:{key.group()}]" if key else "답: " + q.strip()[:80])


def g_ai(g: Group) -> None:
    from llm_test import KEY, Srv, err, ok
    d = Dash("ai", FIXTURE)
    g.closers.append(d.close)
    p = g.p = g.br.page(d.url)
    srv, m = Srv(), Model()
    srv.default = m
    sel = lambda t: f"#rlist .item[data-key='{t}']"  # noqa: E731
    k = {}

    def loaded():
        """'serve <폴더>' 로 띄우면 바로 분석하고 결과를 연다"""
        p.sees("#homebody", "먼저 볼 것", sec=60)
        go(p, "review", "document.querySelectorAll('#rlist .item').length > 20")
        k.update(p.js("Object.fromEntries([...document.querySelectorAll('#rlist .item')].map(x => [x.querySelector('.fn').textContent, x.dataset.key]))"))
        k["search"] = next(v for t, v in k.items() if "OrderRepository.search" in t)
        k["user"] = next(v for t, v in k.items() if "UserMapper.selectUser" in t)
        k["byName"] = next(v for t, v in k.items() if "OrderController.byName" in t)

    def off():
        """AI 를 켜기 전: 눌러도 이유와 갈 곳을 알려 준다"""
        p.click(sel(k["search"]))
        p.sees("#rside", "AI 꺼짐")
        p.click("#aiOne")
        p.sees("#toast", "AI")
        p.click("#chatBtn")
        p.sees("#chat .aistate", "AI 미설정")
        p.type("#chatIn", "이게 뭐야?", enter=True)
        p.wait("document.querySelector('#chatMsgs .m.error')")
        p.click("#chat [data-gotoai]")
        p.wait("document.querySelector('#v-ai.on')")
        p.click("#chatX")
        assert not srv.bodies, "AI 를 켜기 전에 코드가 나갔다"
        return (400,)

    def connect():
        p.sees("#s_state", "미설정")
        p.click("#s_test")
        p.sees("#s_result", "연결 실패", "주소")
        with socket.socket() as so:
            so.bind(("127.0.0.1", 0))
            dead = so.getsockname()[1]
        p.type("#s_url", f"http://127.0.0.1:{dead}")
        p.type("#s_key", "sk-wrong")
        p.type("#s_model", "m1")
        p.sees("#s_saved", "아직 저장되지 않았습니다")
        p.click("#s_test")
        p.sees("#s_result", "연결 실패", sec=30)
        p.wait("!document.querySelector('#s_result').textContent.includes('확인 중')", sec=30)
        assert "Errno" not in p.text("#s_result") and "Traceback" not in p.text("#s_result"), p.text("#s_result")
        p.type("#s_url", srv.url + "/v1/chat/completions")          # 전체 주소를 붙여 넣어도 된다
        p.click("#s_test")
        p.sees("#s_result", "키", sec=20)
        p.type("#s_key", KEY)
        p.click("#s_test")
        p.sees("#s_result", "연결 정상", sec=20)
        assert p.js("document.querySelector('#s_models').options.length") >= 1

    def save():
        p.click("#s_enabled")
        p.click("#v-ai summary", "고급 설정")
        p.type("#s_timeout", "abc")
        p.click("#s_save")
        p.sees("#toast", "숫자")
        p.type("#s_timeout", "30")
        if p.value("#s_cons"):
            p.click("#s_cons")
        p.click("#s_save")
        p.sees("#s_saved", "저장됨")
        p.sees("#s_state", "AI 사용 중")
        assert KEY in d.settings.read_text(encoding="utf-8") and p.value("#s_key") == ""
        p.reload()
        p.wait("document.querySelector('#v-ai.on') && document.querySelector('#s_url').value")
        assert p.value("#s_enabled") and p.value("#s_model") == "m1" and p.value("#s_timeout") == "30" and srv.url in p.value("#s_url")
        assert KEY not in p.js("document.documentElement.outerHTML") and "저장됨" in p.js("document.querySelector('#s_key').placeholder")
        p.click("#s_test")          # 키를 다시 적지 않아도 저장된 키로 확인한다
        p.sees("#s_result", "연결 정상", sec=20)
        return (400,)

    def one():
        go(p, "review", "document.querySelector('#rlist .item')")
        p.click(sel(k["search"]))
        p.sees("#rside", "AI 사용 중")
        p.click("#aiOne")
        p.wait("document.querySelector('#aijob').classList.contains('open')")
        p.sees("#aijobT", "완료", "1/1", sec=20)
        p.sees("#rside", "취약 확인", "신뢰도 높음", "다른 사람의 주문까지 볼 수 있습니다", "코드 위치", "OrderRepository.java:9")
        assert "막는 처리가 없다" not in (p.text("#rside .easy") or "") and not p.js("[...document.querySelectorAll('#rside details')].find(x => x.textContent.includes('자세한 설명')).open")
        p.wait("s => document.querySelector(s + ' .r-CONFIRMED')", sel(k["search"]))
        p.sees("#rdetail", "들어가는 길", "주문 찾기")
        p.click("#aijobX")
        p.click("#rside .locs [data-open]")
        p.wait("document.querySelector('#v-code.on') && document.querySelector('.cl.cur')?.dataset.n === '9' && document.querySelector('.ftab.on').textContent.includes('OrderRepository.java')")
        go(p, "review")

    def many():
        """여러 건을 돌리는 동안 다른 후보를 보며 쓰던 글과 커서가 남는다"""
        m.gate.clear()
        for x in ("search", "user", "byName"):
            p.click(sel(k[x]) + " .rck")
        p.sees("#rsel", "3건 선택")
        p.click("#rverify")
        p.sees("#aijobT", "실행 중")
        p.click(sel(k["user"]))
        p.sees("#rdetail .ev-title", "UserMapper")
        p.type("#mvReason", "쓰던 근거")
        w = p.js("document.querySelector('#aijob').getBoundingClientRect().toJSON()")
        p.drag("#aijob .grip", -120, -90)
        w2 = p.js("document.querySelector('#aijob').getBoundingClientRect().toJSON()")
        assert w2["width"] > w["width"] + 100 and w2["height"] > w["height"] + 70 and abs(w2["right"] - w["right"]) < 2, (w, w2)
        p.drag("#aijob .grip", 120, 90)
        p.key("Escape")
        p.click("#mvReason")
        m.gate.set()
        p.sees("#aijobT", "완료", "3/3", sec=30)
        p.sees("#rside", "취약 확인")
        assert p.value("#mvReason") == "쓰던 근거" and p.js("document.activeElement.id") == "mvReason", "AI 판정이 저장되면서 쓰던 글이 지워짐"
        p.type("#mvReason", "")
        n = len(srv.bodies)
        p.click("#aiOne")           # 이미 판정이 있는 것을 골라 다시 검증하면 저장된 답을 보여 주지 않고 새로 묻는다
        p.sees("#aijobT", "완료", "1/1", sec=20)
        assert len(srv.bodies) >= n + 2 and "전에 받은 답" not in p.text("#aijobLog"), p.text("#aijobLog")
        p.click("#rclear")

    def stop():
        m.gate.clear()
        p.click("#rall")
        p.click("#rverify")
        p.sees("#aijobT", "실행 중")
        t = time.time()
        p.click("#aijobStop")
        p.sees("#aijobT", "중지됨", sec=6)
        assert time.time() - t < 5 and not p.count("#aijobStop")
        m.gate.set()
        p.click("#rclear")
        p.click("#aijobX")

    def in_graph():
        """경로 그래프에서 AI 재검증: 판정만 바뀌고 보던 그래프(확대 · 위치)는 그대로다"""
        p.click(sel(k["byName"]))
        p.sees("#rdetail .ev-title", "byName")
        p.click("#rdetail [data-finding]")
        p.wait("document.querySelector('#v-findings.on') && document.querySelector('#cyF')._cyreg?.cy.nodes().length > 1")
        p.sees("#fai", "취약 확인")
        p.click("#v-findings .gtools .z", "+")
        z = p.js("(() => { const c = document.querySelector('#cyF')._cyreg.cy; window.__cy = c; return [c.zoom(), c.pan()] })()")
        m.verdict = "FALSE_POSITIVE"
        p.click("#fai [data-mode=sink]")
        p.sees("#aijobT", "완료", "1/1", sec=20)
        p.sees("#fai", "취약 아님", "재검증")
        assert p.js("window.__cy === document.querySelector('#cyF')._cyreg.cy") and p.js("[window.__cy.zoom(), window.__cy.pan()]") == z, "판정이 저장되면서 그래프가 처음으로 돌아감"
        m.verdict = "CONFIRMED"
        p.click("#aijobX")

    def consensus():
        """두 번 검증하고 갈리면: 서로의 근거를 보고, 그래도 갈리면 세 번째가 정한다. 그 과정이 화면에 남는다"""
        go(p, "ai")
        if not p.js("document.querySelector('#s_cons').offsetParent"):
            p.click("#v-ai summary", "고급 설정")
        assert p.value("#s_rounds") == "1" and p.value("#s_appeal") == "p1", (p.value("#s_rounds"), p.value("#s_appeal"))
        p.type("#s_rounds", "둘")
        p.click("#s_save")
        p.sees("#toast", "숫자")
        p.type("#s_rounds", "1")
        p.click("#s_cons")
        p.click("#s_save")
        p.sees("#s_saved", "저장됨")
        m.split = True
        go(p, "review", "document.querySelector('#rlist .item')")
        p.click(sel(k["search"]))
        p.click("#aiOne")
        p.sees("#aijobT", "완료", "1/1", sec=20)
        p.sees("#aijobLog", "결론이 갈림", "세 번째 검토")
        p.sees("#rside", "어떻게 결론을 냈나", "세 번째 검토가 근거를 확인해 정함", "증명 담당", "반증 담당", "서로의 근거 확인", "정해진 값만 들어가서 안전합니다")
        p.click("#aijobX")
        m.split = False
        p.js("[...document.querySelectorAll('#rside summary')].find(x => x.textContent.includes('어떻게 결론을')).scrollIntoView()")
        SHOTS and p.shot(SHOTS / "consensus.png")
        go(p, "ai")
        p.click("#s_cons")
        p.click("#s_save")
        p.sees("#s_saved", "저장됨")
        return (400,)            # 숫자가 아닌 값은 거절한다

    def discover():
        go(p, "review")
        p.click(sel(k["byName"]) + " .rck")
        p.click("#rdisc")
        p.sees("#aijobT", "추가 후보 찾기", "완료", "새 후보 1개", sec=20)
        p.click("#aijobX")
        p.wait("document.querySelector('#rcount b').textContent === document.querySelector('#nReview').textContent + '건'", why="메뉴의 개수도 늘어난다")      # 둘은 따로 갱신된다
        p.select("#rtype", "__ai")
        p.wait("document.querySelectorAll('#rlist .item').length === 1")
        p.sees("#rlist", "주문 상세에 소유자 확인 없음", "AI 발견")
        p.click("#rlist .item")
        p.sees("#rdetail", "주문 상세에 소유자 확인 없음", "OrderController.java:13")
        p.select("#rtype", "")
        p.click("#rclear")

    def pipeline():
        p.wait("document.querySelectorAll('#rlist .item').length > 20")
        n = len(srv.bodies)
        p.click("#v-review .lbar summary")
        p.click("#rpipe")          # 체크한 것이 없으면 레포 전부다: 비용이 크니 한 번 더 물어본다
        p.sees("#rpipe", "레포 19개", "한 번 더")
        assert len(srv.bodies) == n
        p.click("#v-review .lbar summary")
        p.click(sel(k["byName"]) + " .rck")
        p.sees("#rsel", "1건 선택")
        p.wait("!document.querySelector('#rpipe').textContent.includes('한 번 더')", sec=8)
        p.click("#v-review .lbar summary")
        p.click("#rpipe")
        p.sees("#aijobT", "AI 전체 분석", "완료", sec=30)
        assert "실패" not in p.text("#aijobLog"), p.text("#aijobLog")
        p.click("#aijobX")
        p.click("#rclear")

    def structure():
        go(p, "services", "document.querySelector('#cyS')._cyreg?.cy.nodes('[k=\"svc\"]').length > 5")
        p.pump(0.3)
        x, y = p.js("(() => { const cy = document.querySelector('#cyS')._cyreg.cy, n = cy.getElementById('grp/user-service'); cy.center(n); const q = n.renderedPosition(), r = document.querySelector('#cyS').getBoundingClientRect(); return [r.left + q.x, r.top + q.y] })()")
        p.click_at(x, y)
        p.sees("#evS", "이 레포 AI 구조 분석")
        p.click("#evS [data-struct]")
        p.sees("#aijobT", "구조 분석", "완료", "보정 제안 1개", sec=20)
        p.click("#aijobX")
        p.sees("#evS", "회원 정보를 다루는 서비스입니다", "grp/user-service → grp/legacy-batch")
        p.click("#evS [data-cst]", "승인")
        p.sees("#toast", "승인")
        p.wait("document.querySelector('#evS .b-high')")
        p.wait("document.querySelector('#cyS')._cyreg.cy.edges('[t=\"ai\"]').length === 1", why="승인한 연결이 지도에 나오기")
        go(p, "ai")
        p.sees("#c_table", "legacy-batch", "accepted")
        p.click("#c_reanalyze")
        p.wait("document.querySelector('#v-home.on')", sec=60, why="보정을 반영해 다시 분석")
        go(p, "services", "document.querySelector('#cyS')._cyreg?.cy.nodes('[k=\"svc\"]').length > 5")
        p.sees("#evS", "보정(승인) 1")

    def chat():
        go(p, "review", "document.querySelector('#rlist .item')")
        p.click(sel(k["search"]))
        p.sees("#rdetail .ev-title", "OrderRepository.search")
        p.click("#rside [data-ask]")
        p.sees("#chatCtx", "OrderRepository.search")
        p.type("#chatIn", "이게 뭐야?")
        p.key("Enter")
        p.key("Enter")          # 급히 두 번 눌러도 한 번만 보낸다
        p.wait("document.querySelector('#chatMsgs .m.answer')", sec=15)
        assert p.count("#chatMsgs .m.user") == 1 and p.count("#chatTabs .ctab[data-conv]:not([data-conv=''])") == 1 and m.asked.count("이게 뭐야?") == 1, m.asked
        assert p.js("document.querySelector('#chatMsgs .m.answer b').textContent") == "주문 검색"
        p.click("#chatMsgs .m.answer [data-open]")
        p.wait("document.querySelector('#v-code.on') && document.querySelector('.cl.cur')?.dataset.n === '9'")
        p.click("#chatMsgs .m.answer [data-cand]")
        p.wait("document.querySelector('#v-review.on') && document.querySelector('#rdetail .ev-title')?.textContent.includes('OrderRepository.search')")

    def chat_saves():
        p.drag_to(sel(k["user"]), "#chat .msgs")
        p.sees("#chatCtx", "UserMapper")
        p.type("#chatIn", "검증해봐", enter=True)
        p.wait("document.querySelector('#chatMsgs .m.data')", sec=15)
        p.wait("document.querySelectorAll('#chatMsgs .m.answer').length === 2", sec=15)
        p.wait("s => document.querySelector(s + ' .r-FALSE_POSITIVE')", sel(k["user"]), why="채팅으로 한 판정이 목록에 바로 나오기")

    def chat_tabs():
        p.click("#chatNew")
        assert not p.count("#chatMsgs .m")
        m.gate.clear()
        p.type("#chatIn", "두 번째 대화", enter=True)
        p.sees("#chatState", "답을 만드는 중")
        p.click("#chatStop")
        p.wait("document.querySelector('#chatMsgs .m.error')?.textContent.includes('중지')", sec=6)
        m.gate.set()
        p.type("#chatIn", "세 번째 말", enter=True)
        p.wait("document.querySelector('#chatMsgs .m.answer')?.textContent.includes('세 번째 말')", sec=15)
        assert p.count("#chatTabs .ctab[data-conv]") == 2
        p.reload()
        p.wait("document.querySelector('#rlist .item')")
        p.click("#chatBtn")
        p.wait("document.querySelectorAll('#chatTabs .ctab[data-conv]:not([data-conv=\"\"])').length === 2", why="새로 고쳐도 대화가 남기")
        p.click("#chatTabs .ctab", "이게 뭐야")
        p.wait("document.querySelectorAll('#chatMsgs .m.answer').length === 2")
        p.click("#chatTabs .ctab.on .x")
        p.wait("document.querySelectorAll('#chatTabs .ctab[data-conv]:not([data-conv=\"\"])').length === 1")
        p.click("#chatMax")
        p.click("#chatMax")
        p.key("Escape")
        assert not p.count("#chat")

    def broken():
        """모델이 죽었거나 키가 바뀌었을 때: 알아볼 수 있는 이유를 보이고, 같은 오류를 되풀이하지 않는다"""
        p.click("#rall")
        srv.key = "sk-changed"
        p.click("#rverify")
        p.sees("#aijobLog", "여기서 멈춥니다", sec=20)
        log = p.text("#aijobLog")
        srv.key = KEY
        assert log.count("키가 틀") == 1 and "Traceback" not in log, log
        p.click("#aijobX")
        p.click("#rclear")
        srv.default = lambda b: err(400, "model overloaded")
        p.click("#chatBtn")
        p.click("#chatNew")
        p.type("#chatIn", "되나?", enter=True)
        p.wait("document.querySelector('#chatMsgs .m.error')", sec=15)
        srv.default = m
        p.type("#chatIn", "다시", enter=True)
        p.wait("document.querySelector('#chatMsgs .m.answer')", sec=15)
        p.click("#chatX")

    def imports():
        go(p, "ai")
        p.type("#imp_text", json.dumps({"key": k["byName"], "verdict": "TP", "summary": "밖에서 온 판정", "reason": "r"}, ensure_ascii=False) + "\n이상한 줄")
        p.click("#imp_go")
        p.sees("#imp_state", "판정 1건", "오류 1건")
        f = d.dir / "v.jsonl"
        f.write_text(json.dumps({"key": k["user"], "verdict": "가능성 높음", "reason": "파일로 받음"}, ensure_ascii=False), encoding="utf-8")
        p.files("#imp_file", f)
        p.wait("document.querySelector('#imp_text').value.includes('파일로 받음')")
        p.click("#imp_go")
        p.sees("#imp_state", "판정 1건")
        assert int(re.sub(r"\D", "", p.js("[...document.querySelectorAll('#dbcounts .card')].find(x => x.textContent.includes('대화')).querySelector('.v').textContent"))) >= 1
        go(p, "review")
        p.wait("s => document.querySelector(s + ' .r-CONFIRMED')", sel(k["byName"]))
        p.sees(sel(k["user"]), "가능성 높음", "파일로 받음")

    def records():
        """대시보드 밖에서 스킬로 한 분석: 팩 폴더를 등록하면 기록에 나오고, 답을 더 쓰면 저절로 늘어난다"""
        out = d.dir / "pack"
        r = subprocess.run([sys.executable, str(ROOT / "skills" / "review_pack.py"), str(FIXTURE), "--analysis", str(next((d.out / "runs").iterdir())), "--out", str(out)],
                           capture_output=True, text=True, encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8", "CA_HISTORY_DIR": str(d.hist), "CA_NO_HISTORY": ""})
        assert r.returncode == 0, r.stdout[-800:] + r.stderr[-800:]
        go(p, "aiwork")
        p.wait("document.querySelector('#aiw .rrow')", sec=12, why="팩을 만들면 기록에 저절로 나오기")
        ids = [x["id"] for x in json.loads((out / "index.json").read_text(encoding="utf-8"))["packets"]]
        (out / "answers_1.json").write_text(json.dumps([{"id": ids[0], "verdict": "TP", "summary": "주문을 남의 것까지 볼 수 있습니다.", "reason": "코드 설명", "access": {"menu": "주문 > 찾기"}}], ensure_ascii=False), encoding="utf-8")
        row = "[...document.querySelectorAll('#aiw .rrow')].find(x => x.textContent.includes('검토 팩'))"
        p.wait(f"{row}?.textContent.includes('취약 확인 1')", sec=12, why="답을 쓰면 기록이 저절로 늘어나기")
        assert "import" not in p.text("#aiw") and "chat:" not in p.text("#aiw"), p.text("#aiw")
        p.click("#aiw .rrow:nth-child(%d) [data-aiw]" % (p.js(f"[...document.querySelectorAll('#aiw .rrow')].indexOf({row})") + 1))
        p.sees("#aiw", "주문을 남의 것까지 볼 수 있습니다", "들어가는 길")
        # 다시 묻기 → 합의 (skills/cross_check.py): 어디까지 했는지와 결론을 낸 과정이 보인다
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "CA_HISTORY_DIR": str(d.hist)}
        cross = lambda: subprocess.run([sys.executable, str(ROOT / "skills" / "cross_check.py"), str(out), "--skip-missing"], capture_output=True, text=True, encoding="utf-8", env=env)  # noqa: E731
        ans = lambda sub, v: (out / sub / "answers_01.json").write_text(json.dumps({"model": sub, "packets": [{"packet": ids[0], "verdict": v, "steps": {"2": "OrderRepository.java:9", "4": "여기서 정해진다"}}]}, ensure_ascii=False), encoding="utf-8")  # noqa: E731
        r = cross()
        assert r.returncode == 3 and "두 번째 검토" in r.stdout, r.stdout + r.stderr
        p.sees("#aiw", "두 번째 검토 중", sec=12)
        ans("second", "FP")
        r = cross()
        assert r.returncode == 3 and "1개가 갈렸다" in r.stdout, r.stdout + r.stderr
        p.sees("#aiw", "갈린 결론 합의 중", sec=12)
        ans("settle", "TP")
        r = cross()
        assert r.returncode == 0, r.stdout + r.stderr
        p.sees("#aiw", "합의까지 마침", "어떻게 결론을 냈나", "첫 답을 모른 채", "주문을 남의 것까지 볼 수 있습니다", "찾기", sec=12)
        assert "요약을 적지 않아" not in p.text("#aiw")
        SHOTS and p.shot(SHOTS / "aiwork.png")
        p.click("#aiw summary", "코드 위치")
        p.click("#aiw .locs [data-open]")
        p.wait("document.querySelector('#v-code.on') && document.querySelector('.cl.cur')")
        go(p, "aiwork")
        p.click("#aiwBack")
        p.click("#aiwAdd")
        p.type("#aiwPath", str(d.dir / "없는 폴더"))
        p.click("#aiwGo")
        p.wait("getComputedStyle(document.querySelector('#toast')).display === 'block'")
        return (400,)

    g.steps([("폴더를 주고 띄우기", loaded), ("AI 를 켜기 전", off), ("연결 확인: 틀린 주소 · 틀린 키 · 정상", connect), ("설정 저장", save), ("후보 하나 검증", one), ("여러 건 검증하며 글쓰기", many), ("중지", stop),
                    ("경로 그래프에서 재검증", in_graph), ("이중 검증: 갈리면 합의", consensus), ("추가 후보 찾기", discover), ("AI 전체 분석", pipeline), ("구조 분석 → 승인 → 재분석", structure), ("채팅: 묻고 링크 열기", chat), ("채팅: 끌어다 놓고 검증", chat_saves),
                    ("채팅: 여러 대화 · 중지 · 삭제", chat_tabs), ("키가 바뀜 · 모델 오류", broken), ("판정 가져오기", imports), ("AI 분석 기록", records)], must=4)



# ================================================================ GitLab · 앱
def g_git(g: Group) -> None:
    import plistlib
    import zipfile

    from mock_gitlab import GitLab
    tok = "glpat-made-up-0000"
    gl = GitLab(TD / "gl", tok)
    for r in ("order-service", "user-service", "api-gateway"):
        src = FIXTURE / "grp" / r
        gl.project("team/" + r, {f.relative_to(src).as_posix(): f.read_text(encoding="utf-8") for f in src.rglob("*") if f.is_file()})
    gl.project("team/old", {"a.txt": "x"}, archived=True)
    gl.project("team/secret", {"a.txt": "x"})
    gl.no_repo["team/secret"] = 403
    url = gl.start()
    d = Dash("git")
    g.closers.append(d.close)
    p = g.p = g.br.page(d.url)
    dest = d.dir / "받은 소스"

    def slow():
        """첫 자료가 늦게 와도, 그 사이에 누른 메뉴와 적은 값은 그대로다"""
        q = g.br.page()
        q.cmd("Page.addScriptToEvaluateOnNewDocument", source="const real = window.fetch; window.come = 0; window.fetch = async (...a) => { if (!String(a[0]).includes('/api/status')) await new Promise(r => setTimeout(r, 1200)); const x = await real(...a); window.come++; return x; };")
        q.open(d.url)
        q.wait("window.come > 0")
        go(q, "analyze")
        q.click("#akind [data-k=gitlab]")
        q.type("#gurl", "https://git.example.com")
        q.wait("window.come > 2 && document.querySelector('#awork').value", sec=20, why="늦게 오는 자료")
        q.js("new Promise(r => setTimeout(r, 300))")
        assert q.js("document.querySelector('.view.on').id") == "v-analyze" and q.value("#gurl") == "https://git.example.com", (q.js("location.href"), q.value("#gurl"))
        q.cmd("Page.close")

    def connect():
        """틀린 값마다 무엇이 틀렸는지 알려 준다"""
        go(p, "analyze")
        p.click("#akind [data-k=gitlab]")
        p.sees("#astart", "받아서 분석 시작")
        p.click("#astart")
        p.sees("#toast", "주소")
        p.type("#gurl", url)
        p.click("#gtest")
        p.sees("#gtestres", "이대로는 받을 수 없습니다", "그룹")
        p.type("#ggroup", "team")
        p.click("#gtest")
        p.sees("#gtestres", "토큰이 필요합니다")
        p.type("#gtoken", "glpat-wrong")
        p.click("#gtest")
        p.sees("#gtestres", "이대로는 받을 수 없습니다", "토큰")
        p.type("#gtoken", tok)
        p.type("#ggroup", "nope")
        p.click("#gtest")
        p.wait("document.querySelector('#gtestres').textContent.includes('nope')")
        p.sees("#gtestres", "이대로는 받을 수 없습니다")
        p.type("#ggroup", "team")
        p.click("#gtest")
        p.sees("#gtestres", "연결 정상", "프로젝트 4개", "team/order-service")
        p.type("#ggroup", "")
        p.type("#gurl", url + "/groups/team")          # 그룹 화면의 주소를 그대로 붙여 넣어도 된다
        p.click("#gtest")
        p.wait("!document.querySelector('#gtestres').textContent.includes('확인 중')")
        p.sees("#gtestres", "연결 정상")
        p.click("#garch")
        p.click("#gtest")
        p.sees("#gtestres", "프로젝트 5개")
        p.click("#garch")
        return (400,)

    def fetch_only():
        p.type("#gurl", url)
        p.type("#ggroup", "team")
        p.type("#gdest", str(dest))
        p.click("#gana")
        p.sees("#astart", "레포 받기")
        p.click("#astart")
        p.sees("#gres", "프로젝트 4개 중 3개를 받았습니다", "team/secret", sec=40)
        p.sees("#jobwarn", "받지 못했습니다")
        assert (dest / "team/order-service/src").is_dir()
        p.click("#gres a", "받은 목록")
        assert "team/secret" in g.br.downloaded("projects*.csv").decode("utf-8-sig")
        p.click("#jobx")
        p.click("#gnext")
        assert p.value("#aroot") == str(dest)
        p.sees("#ascanres", "레포 3개")

    def stop():
        gl.delay_git = 5
        p.click("#akind [data-k=gitlab]")
        p.type("#gdest", str(d.dir / "멈춤"))
        p.click("#astart")
        p.sees("#jobstate", "진행 중")
        t = time.time()
        p.click("#jobstop")
        p.sees("#jobstate", "중지됨", sec=8)
        assert time.time() - t < 7
        gl.delay_git = 0
        p.click("#astart")
        p.sees("#gres", "프로젝트 4개 중 3개를 받았습니다", sec=40)
        p.click("#jobx")

    def fetch_analyze():
        p.type("#gdest", str(dest))
        p.click("#gana")
        p.click("#astart")
        p.sees("#homebody", "먼저 볼 것", sec=90)
        p.sees("#jobwarn", "4개 중 1개를 받지 못했습니다")
        p.click("#jobx")
        go(p, "review", "document.querySelector('#rlist .item')")
        p.sees("#rlist", "OrderRepository.search")
        go(p, "runs")
        p.sees("#runs", "GitLab team", "보는 중", "레포 3")
        p.click("#runs summary", "파일")
        assert p.count("#runs a[href$='projects.csv']")
        p.reload()
        go(p, "analyze")
        p.click("#akind [data-k=gitlab]")
        assert p.value("#gtoken") == ""

    def no_token():
        """토큰은 화면 · 기록 · 파일 · 로그 어디에도 남지 않는다"""
        assert tok not in p.js("document.documentElement.outerHTML") and tok not in d.log()
        for f in d.dir.rglob("*"):
            if f.is_file():
                assert tok.encode() not in f.read_bytes(), f
        assert any(x.get("token") or x.get("auth") for x in gl.seen), "모의 서버는 토큰을 받았다"

    def app():
        ipa, bad = d.dir / "내 앱.ipa", d.dir / "메모.txt"
        with zipfile.ZipFile(ipa, "w") as z:
            z.writestr("Payload/My.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.x.my", "CFBundleExecutable": "My"}))
            z.writestr("Payload/My.app/www/main.js", "const q = new URLSearchParams(location.search).get('u');\ndocument.getElementById('a').innerHTML = q;\n")
        bad.write_text("x", encoding="utf-8")
        go(p, "analyze")
        p.click("#akind [data-k=app]")
        p.click("#astart")
        p.sees("#toast", "앱 파일을 고르세요")
        p.drop_files("#adrop", bad)
        p.sees("#toast", "메모.txt")
        p.wait("/apk|앱 파일/.test(document.querySelector('#toast').textContent)", why="앱 파일이 아니라고 알리기")
        assert not p.count("#afiles .fchip")
        p.drop_files("#adrop", ipa)
        p.sees("#afiles", "내_앱.ipa")
        p.click("#afiles [data-rm]")
        assert not p.count("#afiles .fchip")
        p.drop_files("#adrop", ipa)
        p.sees("#afiles", "내_앱.ipa")
        shown = p.js("[...document.querySelectorAll('#v-analyze [title^=\"명령줄의\"]')].filter(x => x.checkVisibility()).map(x => x.title.split(' ').pop())")
        assert set(shown) == {"--unpack-only", "--get-tools", "--name", "--workers", "--names", "--src", "--out"}, shown
        p.type("#aname", "앱 점검")
        p.type("#asrc", str(d.dir / "푼 소스"))
        p.type("#amap", str(d.dir / "없는 파일.txt"))
        p.click("#astart")
        p.sees("#toast", "이름 대응표 파일이 없습니다")
        (d.dir / "mapping.txt").write_text("com.x.Login -> a.a:\n", encoding="utf-8")
        p.click("[data-pick='#amap']")
        p.sees("#pkT", "이름 대응표 고르기")
        p.type("#pkP", str(d.dir), enter=True)
        p.click("#pkL [data-file]", "mapping.txt")
        p.wait("document.querySelector('#amap').value.endsWith('mapping.txt')")
        p.click("#astart")
        p.sees("#runname", "앱 점검", sec=60)
        base = next((d.dir / "푼 소스").iterdir())                         # 고른 폴더에 푼다
        for f in ("sources/a1/C0001a.java", "sources/com/x/Main.java", "sources/gone/in/x"):          # 이름이 지워진 안드로이드 앱의 모양: 뜻 없는 폴더와 빈 폴더
            (base / f).parent.mkdir(parents=True)
            if f.endswith(".java"):
                (base / f).write_text("class X {}\n", encoding="utf-8")
        info = base / "APP_UNPACK.json"
        info.write_text(json.dumps({**json.loads(info.read_text(encoding="utf-8")), "names_clues": {"unnamed": ["a1"]}}), encoding="utf-8")
        p.click(".tab[data-v=code]")
        p.click("#ctree [data-d]", "sources")
        p.sees("#ctree", "이름이 지워진 패키지의 클래스 1개", "com")
        assert not p.js("[...document.querySelectorAll('#ctree [data-d]')].filter(x => /gone|a1/.test(x.dataset.d)).length"), "뜻 없는 폴더와 빈 폴더는 보이지 않는다"
        p.click("#ctree [data-g]")
        p.click("#ctree [data-f]", "C0001a.java")
        p.wait("document.querySelector('.ftab.on')?.textContent.includes('C0001a') && document.querySelector('#ctree .on')?.textContent.includes('a1')", why="묶음 안의 클래스를 열면 그 줄이 표시되기")
        return (400,)

    def checklist():
        go(p, "apps", "document.querySelectorAll('#aptable tr').length > 40")
        p.sees("#apbody", "com.x.my", "iOS")
        p.click("#apst [data-s='직접 확인']")
        p.wait("(x => x.length > 3 && x.every(b => b.textContent === '직접 확인'))([...document.querySelectorAll('#aptable tr > td:first-child > .badge')])", why="고른 상태만 보이기")
        p.click("#apst [data-s='']")
        p.type("#apq", "0028")
        p.wait("document.querySelectorAll('#aptable tr > td:first-child > .badge').length === 1")
        p.sees("#aptable", "인증서를 고정한다")
        p.type("#apq", "")
        p.click("#themeBtn")
        p.pump(0.2)
        low = p.js(CONTRAST)
        assert not low, f"어두운 화면에서 읽기 어려운 글자 {low[:5]}"
        p.click("#themeBtn")
        p.resize(760, 900)
        p.pump(0.2)
        over = p.js(OVERFLOW)
        assert not over, f"화면 밖으로 넘친 것 {over[:5]}"
        p.resize(1600, 1000)
        p.click("#v-apps .btn", "AI 에게 줄 자료")
        p.wait("document.querySelector('#v-tools.on') && document.querySelector('#toollist .on')?.dataset.tid === 'app_pack'")
        p.wait("document.querySelector('#t_run').options.length > 0")
        p.click("#tform button.big", "만들기")
        p.wait("document.querySelector('#tres .res')", sec=40, why="앱 자료가 만들어지기")
        p.click("#tres .fl button", "features_check_01.md")
        p.sees("#pvb", "점검표의 남은 항목")
        rep = next((d.out / "runs").glob("*/app_checklist.json")).parent / "report.html"          # 정적 보고서에도 같은 화면이 있다
        q = g.br.page(rep.as_uri())
        go(q, "apps", "document.querySelectorAll('#aptable tr').length > 40")
        assert not q.count("#v-apps a[download]") and not q.errors, q.errors

    def unpack():
        go(p, "analyze")
        p.click("#akind [data-k=app]")
        p.drop_files("#adrop", d.dir / "내 앱.ipa")
        p.sees("#afiles", "내_앱.ipa")
        p.click("#aunpack")
        p.sees("#astart", "앱 풀기")
        p.type("#aname", "풀기만")
        p.type("#asrc", "")
        p.click("#astart")
        p.sees("#toast", "풀었습니다", sec=30)
        p.sees("#runs", "풀기만", "풀기만 함")
        p.sees("#runname", "앱 점검")          # 보던 분석은 그대로
        p.click("#runs .btn", "이 폴더 분석하기")
        p.sees("#ascanres", "레포")
        assert "app_src" in p.value("#aroot")

    g.steps([("첫 자료가 늦게 올 때", slow), ("GitLab 연결 확인", connect), ("받기만 → 이 폴더 분석하기", fetch_only), ("받는 중 멈추고 다시", stop), ("받아서 분석", fetch_analyze), ("토큰이 남지 않는다", no_token), ("앱 끌어다 놓고 분석", app), ("앱 점검표", checklist), ("앱 풀기만", unpack)], must=0)


# ================================================================ 도구
def g_tools(g: Group) -> None:
    src = TD / "tools_src" / "묶음"
    shutil.copytree(FIXTURE / "grp" / "order-service", src / "order-service")
    shutil.copytree(FIXTURE / "grp" / "api-gateway", src / "api-gateway")
    d = Dash("tools")
    g.closers.append(d.close)
    p = g.p = g.br.page(d.url)
    java = "order-service/src/main/java/com/ex/order/"

    def one_run():
        """분석이 없을 때와 하나뿐일 때"""
        go(p, "tools", "document.querySelector('#tform')")
        assert p.js("document.querySelector('#tform button.big').disabled")
        p.sees("#toolpage", "두 번 이상")
        go(p, "analyze")
        p.type("#aname", "1차")
        p.type("#aroot", str(src))
        p.click("#astart")          # 폴더를 적고 칸을 벗어나지 않은 채 바로 누른다
        p.sees("#homebody", "먼저 볼 것", sec=60)

    def two_runs():
        (src / java / "NewDao.java").write_text(
            "package com.ex.order;\n@RestController\npublic class NewDao {\n  @Autowired JdbcTemplate jdbcTemplate;\n  @GetMapping(\"/orders/new\")\n  public Object find(@RequestParam String name) {\n"
            "    return jdbcTemplate.queryForList(\"SELECT * FROM t WHERE n = '\" + name + \"'\");\n  }\n}\n", encoding="utf-8")
        go(p, "analyze")
        p.type("#aname", "2차")
        p.click("#astart")
        p.sees("#runname", "2차", sec=60)

    def run(tool, button, sec=40):
        p.click(f"#toollist [data-tid={tool}]")
        p.wait("t => document.querySelector('#toollist .on')?.dataset.tid === t", tool)
        n = p.count("#tpast .pjob")
        if p.count("#t_repo"):
            p.wait("document.querySelector('#t_repo').options.length > 1")
        p.click("#tform button.big", button)
        p.wait("n => document.querySelectorAll('#tpast .pjob').length > n && document.querySelector('#tres .res, #tres .card')", n, sec=sec, why=f"{tool} 결과가 나오기")

    def diff():
        go(p, "tools", "document.querySelector('#t_base')")
        p.click("#toollist [data-tid=diff]")
        assert "1차" in p.js("document.querySelector('#t_base').selectedOptions[0].text") and "2차" in p.js("document.querySelector('#t_current').selectedOptions[0].text")
        run("diff", "비교")
        p.sees("#pvn", "new.csv")
        p.sees("#pvb", "NewDao.java")
        assert "OrderRepository" not in p.text("#pvb")
        p.click("#pvd")
        assert "NewDao.java" in g.br.downloaded("new*.csv").decode("utf-8-sig")
        p.click("#tres a", "모두 내려받기")
        assert g.br.downloaded("*.zip")[:2] == b"PK"
        p.click("#pvb tr.click", "NewDao.java")
        p.wait("document.querySelector('#v-code.on') && document.querySelector('.ftab.on')?.textContent.includes('NewDao.java')")
        go(p, "tools")
        p.click("#tdiff")
        p.wait("document.querySelector('#v-review.on') && document.querySelectorAll('#rlist .item').length")
        p.sees("#rlist", "NewDao")
        p.wait("!document.querySelector('#rlist').innerText.includes('OrderRepository')", why="비교한 것만 남기")          # 전체 목록이 먼저 보였다가 바뀐다

    def trace():
        go(p, "tools")
        p.click("#toollist [data-tid=trace]")
        p.type("#t_loc", f"{java}OrderRepository.java:9\n없는/파일.java:3\n{java}NewDao.java:7")
        p.click("#tform button.big")
        p.sees("#tres", "위치를 찾지 못했습니다", "NewDao.java:7")
        assert p.count("#tres [data-tr]") == 2, p.text("#tres")
        p.click("#tres [data-tr]", "NewDao")
        p.wait("document.querySelector('#v-findings.on') && document.querySelector('#cyF')._cyreg?.cy.nodes().length > 1")
        go(p, "tools")          # 분석하지 않은 폴더에서: 명령줄의 trace 를 돌린다
        p.type("#t_loc", f"{java}NewDao.java:7")
        p.type("#t_root", str(src))
        p.type("#t_workers", "1")
        p.click("#tform button.big")
        p.wait("document.querySelector('#pvb')?.textContent.includes('NewDao.java:7')", sec=60, why="폴더에서 역추적")
        assert p.text("#pvb").startswith("[trace]"), p.text("#pvb")[:200]
        return (400,)

    def packs():
        go(p, "tools")
        p.click("#toollist [data-tid=review_pack]")
        p.wait("document.querySelector('#t_repo')?.options.length > 1")
        p.select("#t_repo", "order-service")
        run("review_pack", "만들기")
        p.sees("#pvn", "00_GUIDE.md")
        p.click("#tres .fl button", "batch_01.md")
        p.sees("#pvb", "OrderRepository")
        p.click("#pvc")
        p.sees("#toast", "복사")
        run("feature_pack", "만들기")
        p.wait("document.querySelector('#pvb')?.textContent.length > 20")
        go(p, "aiwork")
        p.wait("document.querySelectorAll('#aiw .rrow').length >= 1", sec=12, why="만든 팩이 AI 분석 기록에 나오기")

    def finders():
        go(p, "tools")
        run("find_sinks", "찾기")
        p.wait("document.querySelector('#pvb table')")
        p.click("#pvb tr.click")
        p.wait("document.querySelector('#v-code.on') && document.querySelector('.cl.cur')")
        go(p, "tools")
        run("find_validators", "찾기")
        run("find_memory", "찾기")
        p.sees("#pvb", "0건")          # 자바뿐이라 없다: 빈 화면이 아니라 없다고 적는다

    def folders():
        p.click("#toollist [data-tid=inventory]")
        assert p.value("#t_root") == str(src), p.value("#t_root")
        run("inventory", "조사")
        p.sees("#pvb", "order-service", "api-gateway")
        run("gateway", "뽑기")
        p.sees("#pvb", "/api/orders")
        p.type("#t_root", str(src / "없는 폴더"))
        p.click("#tform button.big")
        p.sees("#toast", "폴더")
        return (400,)

    def search():
        p.click("#toollist [data-tid=search]")
        p.type("#t_q", "IPv6", enter=True)
        p.sees("#tres", "IP 표기 변형으로")
        p.click("#tres [data-sk]", "IP 표기 변형으로")          # 누르면 본문이 열린다
        p.wait("document.querySelector('#tres pre')?.textContent.includes('::ffff')")
        p.click("#skback")
        p.wait("document.querySelectorAll('#tres [data-sk]').length > 1")
        p.select("#t_by", "cwe")
        p.type("#t_q", "601", enter=True)
        p.sees("#tres", "redirect.open")
        p.type("#t_q", "99999", enter=True)
        p.sees("#tres", "찾은 섹션 없음")
        p.type("#t_q", "", enter=True)
        p.wait("getComputedStyle(document.querySelector('#toast')).display === 'block'")
        return (400,)

    def own_folder():
        """결과를 둘 폴더를 따로 정한다 · 켜기 설정을 저장하면 다음에 켤 때 쓰인다"""
        p.click("#toollist [data-tid=inventory]")
        p.type("#t_out", str(d.dir / "내 결과"))
        n = p.count("#tpast .pjob")
        p.click("#tform button.big", "조사")
        p.wait("n => document.querySelectorAll('#tpast .pjob').length > n && document.querySelector('#pvb table')", n, sec=30, why="고른 폴더의 결과가 나오기")
        assert (d.dir / "내 결과" / "inventory.csv").exists() and "order-service" in p.text("#pvb")
        go(p, "ai")
        p.wait("document.querySelector('#b_port').value === '8800' && document.querySelector('#b_load').options.length > 2")
        p.sees("#b_state", "기본값")
        p.type("#b_port", "80")
        p.click("#b_save")
        p.sees("#toast", "포트")
        p.type("#b_port", "8911")
        p.click("#b_browser")
        p.select("#b_load", p.js("document.querySelector('#b_load').options[1].value"))
        p.click("#b_save")
        p.sees("#b_state", "저장됨")
        kept = json.loads((d.dir / "serve.json").read_text(encoding="utf-8"))
        assert kept["port"] == 8911 and kept["browser"] is False and kept["load"], kept
        p.reload()
        p.wait("document.querySelector('#b_port')?.value === '8911' && !document.querySelector('#b_browser').checked")
        go(p, "tools")
        return (400,)

    def past():
        """지난 결과는 새로 고쳐도 남고, 눌러서 다시 볼 수 있다"""
        p.reload()
        p.wait("document.querySelector('#v-tools.on') && document.querySelector('#tform')")
        p.click("#toollist [data-tid=diff]")
        p.sees("#tpast", "1차", "2차", "파일")
        p.click("#tpast .pjob")
        p.sees("#pvb", "NewDao.java")

    g.steps([("분석이 하나도 없을 때", one_run), ("다시 분석", two_runs), ("회차 비교", diff), ("위치 역추적", trace), ("AI 에게 줄 자료", packs), ("코드에서 찾기", finders), ("분석 없이 보기", folders), ("점검 지식", search), ("결과 폴더 · 켜기 설정", own_folder), ("지난 결과", past)], must=2)


# ================================================================ 서버 없이 여는 보고서 (report.html)
def g_static(g: Group) -> None:
    out = TD / "static"
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(FIXTURE), "--out", str(out), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                       env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    assert r.returncode == 0, r.stdout[-1500:] + r.stderr[-1500:]
    p = g.p = g.br.page((out / "report.html").as_uri())

    def home():
        p.sees("#runname", "정적 보고서")
        p.sees("#homebody", "먼저 볼 것")
        left = p.js("[...document.querySelectorAll('.live-only')].filter(x => x.checkVisibility()).map(x => x.id || x.textContent.trim().slice(0, 30))")
        assert not left, f"서버가 있어야 되는 것이 보임: {left}"

    def review():
        go(p, "review", "document.querySelectorAll('#rlist .item').length > 20")
        p.type("#rq", "/orders/public")
        p.wait("document.querySelectorAll('#rlist .item').length < 10 && document.querySelector('#rlist .item')")
        p.click("#rlist .item", "OrderRepository.search")
        p.sees("#rdetail", "OrderRepository.search", "Burp 요청", "들어가는 길")
        assert not p.count("#aiOne") and not p.count("[data-mv]")
        p.click("#rdetail .btn", "소스")
        p.pump(0.3)

    def findings():
        go(p, "review")
        p.click("#rdetail [data-finding]")
        p.wait("document.querySelector('#v-findings.on') && document.querySelector('#cyF')._cyreg?.cy.nodes().length > 1")
        n = p.count("#flist .item")
        p.select("#fverdict", "EXTERNAL")
        p.wait("n => document.querySelectorAll('#flist .item').length < n", n)
        p.click("#flist .item", nth=-1)
        p.wait("document.querySelectorAll('#chain > *').length > 1")
        p.wait("document.querySelector('#evF').textContent.length > 50")

    def rest():
        for v in p.js("[...document.querySelectorAll('.tab[data-v]')].filter(x => x.checkVisibility()).map(x => x.dataset.v)"):
            go(p, v)
            p.wait("v => document.querySelector('#v-' + v).textContent.trim().length > 40", v)
            p.pump(0.1)
        go(p, "services", "document.querySelector('#cyS')._cyreg?.cy.nodes().length > 5")
        go(p, "entries", "document.querySelectorAll('#etable tr').length > 20")
        p.type("#eq", "orders")
        p.wait("document.querySelectorAll('#etable tr').length < 20")

    def look():
        p.click("#themeBtn")
        for v in ("review", "findings", "services", "entries"):
            go(p, v)
            p.pump(0.2)
            low = p.js(CONTRAST)
            assert not low, f"{v}: 어두운 화면에서 읽기 어려운 글자 {low[:5]}"
        p.click("#themeBtn")
        p.resize(760, 900)
        for v in ("home", "review", "findings", "entries"):
            go(p, v)
            p.pump(0.2)
            over = p.js(OVERFLOW)
            assert not over, f"{v}: 화면 밖으로 넘친 것 {over[:5]}"

    g.steps([("홈", home), ("검토 대상", review), ("경로 그래프", findings), ("나머지 화면", rest), ("어두운 화면 · 좁은 창", look)])


GROUPS = {"ai": g_ai, "base": g_base, "tools": g_tools, "git": g_git, "runs": g_runs, "static": g_static}          # 오래 걸리는 것부터


def main() -> int:
    if not browser.find():
        print("건너뜀: Edge/Chrome 이 없어 화면 시험을 하지 못했습니다 (CA_BROWSER 로 지정할 수 있습니다)")
        return 0
    if SHOTS:
        SHOTS.mkdir(parents=True, exist_ok=True)
    want = [a for a in sys.argv[1:] if a in GROUPS] or list(GROUPS)
    t, br = time.time(), browser.Browser()
    gs = [Group(n, br) for n in want]

    def one(g):
        try:
            GROUPS[g.name](g)
        except Exception as e:  # noqa: BLE001
            g.fails.append(f"{g.name} 묶음이 도중에 멈춤: {e}\n{traceback.format_exc()[-1500:]}")
        finally:
            g.close()
    with ThreadPoolExecutor(3) as ex:           # 셋씩: 대시보드와 분석이 함께 돌아 더 늘리면 메모리가 모자랄 수 있다
        list(ex.map(one, gs))
    br.close()
    fails = [f for g in gs for f in g.fails]
    print(f"\ngui_test {'OK' if not fails else f'실패 {len(fails)}'} ({sum(len(g.lines) for g in gs)}가지, {time.time() - t:.0f}초)")
    for f in fails:
        print(" -", f)
    if not fails or SHOTS:
        tmpdir.remove(TD)
    return bool(fails)


if __name__ == "__main__":
    sys.exit(main())
