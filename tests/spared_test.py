"""예상 못 한 코드 한 곳 때문에 분석 전체가 멈추지 않는가 (analyzer/common.py 의 spared · fault).

  1) 실제 저장소에서 분석을 멈추게 했던 꼴: 그 자리에서 부르는 함수에 넘긴 라우터(Go) · 타입 있는 묶음을 요청 객체에 넣기(Go)
  2) 단계마다 한 곳을 일부러 실패시킨다: 나머지 결과는 그대로이고, 실패한 자리가 사각지대에 보인다

  python tests/spared_test.py
"""
import contextlib
import io
import json
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402

from analyzer import common  # noqa: E402
from analyzer.code import auth, candidates, graph, logic, resolve, run, trace  # noqa: E402

SRC = {
"go_app": {"go.mod": "module app\n\nrequire github.com/gin-gonic/gin v1.9.1\n", "main.go": r"""package main

import (
	"os/exec"

	"github.com/gin-gonic/gin"
)

type User struct {
	Name string
	Role string
}

func loadUser(c *gin.Context) {
	name := c.Query("name")
	c.Set("user", &User{Name: trimmed(name), Role: "member"})
	c.Next()
}

func trimmed(s string) string { return s }

func run(c *gin.Context) {
	out, _ := exec.Command("sh", "-c", c.Query("cmd")).Output()
	c.String(200, string(out))
}

func show(c *gin.Context) {
	u := c.MustGet("user").(*User)
	out, _ := exec.Command("sh", "-c", "id "+u.Name).Output()
	c.String(200, string(out))
}

func main() {
	r := gin.Default()
	func(g *gin.RouterGroup) {
		g.Use(loadUser)
		g.GET("/run", run)
		g.GET("/show", show)
	}(r.Group("/inline"))
	r.Run()
}
"""},
"js_app": {"package.json": '{"name":"js_app","dependencies":{"express":"4","pg":"8"}}\n', "app.js": r"""const express = require('express');
const { exec } = require('child_process');
const { Pool } = require('pg');
const app = express();
const pool = new Pool();
app.use(express.json());

app.get('/ping', (req, res) => {
  exec('ping ' + req.query.host, (e, out) => res.json({ out }));
});

app.get('/trace', (req, res) => {
  exec('tracert ' + req.query.host, (e, out) => res.json({ out }));
});

app.get('/orders/:id', async (req, res) => {
  const r = await pool.query('SELECT * FROM orders WHERE id = $1', [req.params.id]);
  res.json(r.rows[0]);
});

app.delete('/orders/:id', async (req, res) => {
  await pool.query('DELETE FROM orders WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
});

app.listen(3000);
"""},
}


def analyze(td: Path, name: str) -> tuple:
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / name, workers=1)
    cands = json.loads((td / name / "candidates.json").read_text(encoding="utf-8"))
    blind = json.loads((td / name / "blindspots.json").read_text(encoding="utf-8"))
    return {(c["repo"], c["file"], c["line"], c["cat"]): c for c in cands}, blind, said.getvalue()


@contextlib.contextmanager
def broken(owner, name: str, when):
    """owner.name 이 when(인자) 인 때만 실패하게 한다"""
    real = getattr(owner, name)

    def fail(*a, **k):
        if when(*a, **k):
            raise KeyError("일부러")
        return real(*a, **k)
    fail.__name__ = name
    setattr(owner, name, fail)
    try:
        yield
    finally:
        setattr(owner, name, real)


def main() -> int:
    td, bad = tmpdir.make("ca_spared_"), []
    for repo, files in SRC.items():
        for rel, text in files.items():
            p = td / "src" / repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    base, blind, said = analyze(td, "plain")
    if blind["faults"] or "실패" in said:
        bad.append(f"그냥 돌렸는데 실패한 자리가 있다: {blind['faults'][:3]}")
    paths = {c["entry"]["path"] for c in base.values() if c["repo"] == "go_app" and c.get("entry")}
    for k, path in ((("go_app", "main.go", 23, "CMDI"), "/inline/run"), (("go_app", "main.go", 29, "CMDI"), "/inline/show"), (("js_app", "app.js", 9, "CMDI"), ""), (("js_app", "app.js", 13, "CMDI"), "")):
        if k not in base:
            bad.append(f"없다: {k}")
        elif path and path not in paths:
            bad.append(f"주소를 잇지 못했다: {path} (있는 것 {sorted(paths)})")
    ping = ("js_app", "app.js", 9, "CMDI")
    # (이름, 바꿀 곳, 언제 실패하나, 사라져도 되는 후보)
    cases = [
        ("추적", trace.Tracer, "trace_sink", lambda t, s: (s["file"], s["line"]) == ("app.js", 9), set()),
        ("호출 잇기", resolve.Resolver, "resolve", lambda r, i, *a: r.g.calls[i]["line"] == 9, {ping}),
        ("위험 호출 찾기", graph.Graph, "_canon_name", lambda g, c, fn: (fn["file"], c["line"]) == ("app.js", 9), {ping}),
        ("위험 호출 규칙 하나", graph.Graph, "_stored_xss_sinks", lambda *a: True, set()),
        ("라우트", graph.Graph, "_mw_named", lambda *a: True, {k for k in base if k[0] == "go_app"}),
        ("주소 읽기", logic.LogicAnalyzer, "profile", lambda L, fid: L.g.entries[fid]["path"] == "/ping", {k for k in base if k[:2] == ("js_app", "app.js") and k[2] < 12}),
        ("업무 규칙", logic.LogicAnalyzer, "_authz_candidate", lambda L, fid, p: p["entry"]["path"] == "/ping", {k for k in base if k[:2] == ("js_app", "app.js") and k[3] == "AUTHZ"}),
        ("후보 만들기", candidates, "_low_tier", lambda c, g=None: c["line"] == 9, set()),
        ("인증", auth.AuthDetector, "_judge", lambda *a: True, {k for k in base if k[3] not in ("CMDI", "SQLI")}),
    ]
    for name, owner, func, when, may in cases:
        with broken(owner, func, when):
            got, blind, said = analyze(td, "o_" + func)
        if not blind["faults"] or not any(n["level"] == "high" and "실패해" in n["msg"] for n in blind["notes"]) or blind["summary"]["faults"] != len(blind["faults"]):
            bad.append(f"{name}: 실패한 자리가 사각지대에 없다 {blind['faults'][:2]}")
        lost = {k for k in base if k not in got} - may
        if lost:
            bad.append(f"{name}: 다른 후보까지 사라졌다 {sorted(lost)[:4]}")
        if name == "추적" and (ping not in got or "실패" not in json.dumps(got[ping], ensure_ascii=False)):
            bad.append(f"{name}: 따라가다 실패한 자리가 후보에 까닭과 함께 남지 않았다 {got.get(ping, {}).get('title')}")
    got, blind, said = analyze(td, "o_trace_sink")            # 같은 폴더로 다시: 실패한 자리를 저장해 두지 않아 제대로 따라간다
    if "실패" in json.dumps(got.get(ping, "실패"), ensure_ascii=False) or blind["faults"]:
        bad.append(f"다시 돌려도 실패한 채로 남는다: {got.get(ping, {}).get('title')} {blind['faults'][:2]}")
    try:
        with common.spared("멈추기"):
            raise KeyboardInterrupt
    except KeyboardInterrupt:
        pass
    else:
        bad.append("사용자가 멈춘 것까지 삼킨다")
    for x in bad:
        print("틀림", x)
    print(f"실패를 가두기: 실제 꼴 2가지 · 일부러 실패 {len(cases)}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
