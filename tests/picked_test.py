"""보낸 값을 담은 변수를 규칙이 알아보는가. 결제 · 지갑 · 권한 규칙은 '이 금액을 누가 골랐는가'로 판정한다.

  amount = (request.get_json() or {}).get("amount")     보낸 값이다
  amount = PRICES[request.form["plan"]]                 서버가 적어 둔 값이다. 보낸 것은 요금제 이름뿐이다
  amount = toCents(req.body.amount)                     모양만 바꾼 보낸 값이다
  amount = priceOf(req.body.id)                         서버가 찾아온 값이다

담는 변수의 이름이 요청의 이름과 같을 때와 다를 때를 따로 잰다. 언어 7개.

  python tests/picked_test.py
"""
from __future__ import annotations

import re
import subprocess
import sys

import tmpdir

ROOT = tmpdir.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer.code import gsnap  # noqa: E402
from analyzer.code.conds import Picks, Reader  # noqa: E402
from analyzer.code.logic import LogicAnalyzer  # noqa: E402
sys.stdout.reconfigure(encoding="utf-8")

# (담는 줄, 쓰는 줄의 표시) → 언어마다의 파일. RUN: 보낸 값이다 · NOT: 아니다
JS = lambda ls: "const express = require('express');\nconst { exec } = require('child_process');\nconst app = express();\n" + "".join(f"app.post('/a{i}', async (req, res) => {{\n  {l}\n  exec(amount); // {m}\n  res.end();\n}});\n" for i, (l, m) in enumerate(ls)) + "app.listen(3);\n"
PY = lambda ls: "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n" + "".join(f"@app.route('/a{i}', methods=['POST'])\ndef a{i}():\n    {l}\n    os.system(amount)  # {m}\n    return ''\n" for i, (l, m) in enumerate(ls))
PHP = lambda ls: [(f"p{i}.php", f"<?php\nrequire 'db.php';\n{l}\nsystem($amount); // {m}\n") for i, (l, m) in enumerate(ls)]
JAVA = lambda ls: "package a;\nimport org.springframework.web.bind.annotation.*;\nimport org.springframework.web.bind.ServletRequestUtils;\nimport javax.servlet.http.*;\n@RestController\npublic class A {\n  private Repo repo;\n" + "".join(f"  @PostMapping(\"/a{i}\") public String a{i}({p}) throws Exception {{\n    {l}\n    Runtime.getRuntime().exec(amount); // {m}\n    return \"\";\n  }}\n" for i, (p, l, m) in enumerate(ls)) + "}\n"
GO = lambda ls: "package main\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n\t\"github.com/go-chi/chi/v5\"\n)\n" + "".join(f"func a{i}(w http.ResponseWriter, r *http.Request) {{\n\t{l}\n\texec.Command(amount).Run() // {m}\n}}\n" for i, (l, m) in enumerate(ls)) + "func main() {\n" + "".join(f"\thttp.HandleFunc(\"/a{i}\", a{i})\n" for i in range(len(ls))) + "\thttp.ListenAndServe(\":1\", nil)\n}\n"
RB = lambda ls: "class PaysController < ApplicationController\n" + "".join(f"  def a{i}\n    {l}\n    system(amount) # {m}\n  end\n" for i, (l, m) in enumerate(ls)) + "end\n"
CS = lambda ls: "using Microsoft.AspNetCore.Mvc;\nusing System.Diagnostics;\nnamespace A;\n[ApiController]\npublic class AController : ControllerBase {\n" + "".join(f"  [HttpPost(\"/a{i}\")] public IActionResult A{i}({p}) {{\n    {l}\n    Process.Start(amount); // {m}\n    return Ok();\n  }}\n" for i, (p, l, m) in enumerate(ls)) + "}\n"
SRC = {
 "s_js": {"package.json": '{"dependencies":{"express":"4"}}', "a.js": JS([
  ("const amount = req.body.amount;", "RUN"), ("const { amount } = req.body;", "RUN"), ("const amount = Number(req.body.amount);", "RUN"), ("const amount = parse(req.body.amount);", "RUN"), ("const amount = req.body.amount ?? 0;", "RUN"),
  ("let amount = req.body.amount; amount = amount.trim();", "RUN"), ("const amount = String(req.query['amount']);", "RUN"), ("const amount = new Decimal(req.body.amount);", "RUN"), ("const amount = req.get('amount');", "RUN"), ("const amount = await price(req.body.id); log(req.body.amount);", "NOT"),
  ("const amount = PLANS.find(p => p.id === req.body.plan).amount; log(req.body.amount);", "NOT"), ("const amount = (req.body || {}).amount;", "RUN"), ("const amount = req.param('amount');", "RUN"), ("const amount = lodash.get(req.body, 'amount');", "RUN")])},
 "s_py": {"requirements.txt": "flask\n", "a.py": PY([
  ("amount = request.form['amount']", "RUN"), ("amount = request.form.get('amount', 0)", "RUN"), ("amount = int(request.form['amount'])", "RUN"), ("amount = Decimal(request.json.get('amount'))", "RUN"), ("amount = (request.get_json() or {}).get('amount')", "RUN"),
  ("amount = clean(request.form['amount'])", "RUN"), ("amount = request.values.get('amount') or '0'", "RUN"), ("amount = price_of(request.form['id']); print(request.form['amount'])", "NOT"), ("data = request.get_json(); amount = data['amount']", "RUN"), ("amount = ITEMS[request.form['id']]; print(request.form['amount'])", "NOT")])},
 "s_php": {"composer.json": "{}", "db.php": "<?php\nfunction clean($x) { return trim($x); }\n", **dict(PHP([
  ("$amount = $_POST['amount'];", "RUN"), ("$amount = filter_input(INPUT_POST, 'amount');", "RUN"), ("$amount = filter_var($_POST['amount'], FILTER_SANITIZE_STRING);", "RUN"), ("$amount = $_POST['amount'] ?? 0;", "RUN"), ("$amount = isset($_POST['amount']) ? $_POST['amount'] : 0;", "RUN"),
  ("$amount = trim($_POST['amount']);", "RUN"), ("$amount = clean($_POST['amount']);", "RUN"), ("$amount = priceOf($_POST['id']); echo $_POST['amount'];", "NOT"), ("$amount = $_REQUEST['amount'];", "RUN"), ("$amount = mysqli_real_escape_string($db, $_POST['amount']);", "RUN"), ("$amount = array_get($_POST, 'amount');", "RUN")]))},
 "s_java": {"pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>", "src/main/java/a/A.java": JAVA([
  ("@RequestParam String amount", "", "RUN"), ("HttpServletRequest request", 'String amount = request.getParameter("amount");', "RUN"), ("HttpServletRequest request", 'String amount = ServletRequestUtils.getStringParameter(request, "amount");', "RUN"),
  ("HttpServletRequest request", 'String amount = clean(request.getParameter("amount"));', "RUN"), ("HttpServletRequest request", 'String amount = repo.price(request.getParameter("id")); log(request.getParameter("amount"));', "NOT"),
  ("HttpServletRequest request", 'String amount = Optional.ofNullable(request.getParameter("amount")).orElse("0");', "RUN"), ("@RequestBody Pay pay", "String amount = pay.getAmount();", "RUN"), ("@RequestBody java.util.Map<String,String> body", 'String amount = body.get("amount");', "RUN"),
  ("HttpServletRequest request", 'String amount = WebUtils.findParameterValue(request, "amount");', "RUN"), ("HttpServletRequest request", 'String amount = ParamUtil.getString(request, "amount");', "RUN")])},
 "s_go": {"go.mod": "module a\n", "main.go": GO([
  ('amount := r.FormValue("amount")', "RUN"), ('amount := r.URL.Query().Get("amount")', "RUN"), ('amount := chi.URLParam(r, "amount")', "RUN"), ('amount := strings.TrimSpace(r.FormValue("amount"))', "RUN"), ('amount := clean(r.FormValue("amount"))', "RUN"),
  ('amount := priceOf(r.FormValue("id")); log(r.FormValue("amount"))', "NOT"), ('amount, _ := decimal.NewFromString(r.FormValue("amount"))', "RUN"), ('amount := formValue(r, "amount"); log(r.FormValue("amount"))', "RUN")])},
 "s_rb": {"Gemfile": "gem 'rails'\n", "config/routes.rb": "Rails.application.routes.draw do\n" + "".join(f"  post '/a{i}', to: 'pays#a{i}'\n" for i in range(7)) + "end\n", "app/controllers/pays_controller.rb": RB([
  ("amount = params[:amount]", "RUN"), ("amount = params[:amount].to_s", "RUN"), ("amount = params.fetch(:amount, 0)", "RUN"), ("amount = BigDecimal(params[:amount])", "RUN"), ("amount = clean(params[:amount])", "RUN"), ("amount = Price.of(params[:id]); puts params[:amount]", "NOT"), ("amount = params.require(:pay)[:amount]", "RUN")])},
 "s_cs": {"a.csproj": "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>", "A.cs": CS([
  ("string amount", "", "RUN"), ("", 'var amount = Request.Form["amount"];', "RUN"), ("", 'var amount = Request.Query["amount"].ToString();', "RUN"), ("", 'var amount = Clean(Request.Form["amount"]);', "RUN"), ("", 'var amount = PriceOf(Request.Form["id"]); Log(Request.Form["amount"]);', "NOT"), ("[FromBody] Pay pay", "var amount = pay.Amount;", "RUN")])},
}
MORE = {
 "m_js": {"package.json": '{"dependencies":{"express":"4"}}', "a.js": "const PRICES = { a: '1' };\n" + JS([
  ("const r = await axios.post('https://pg.example/pay', { plan: req.body.plan, amount: req.body.amount }); const amount = r.data.amount;", "NOT"),
  ("const { data } = await http.post('https://pg.example/quote', { amount: req.body.amount }); const amount = data.amount;", "NOT"),
  ("const amount = await lookup('fees', { amount: req.body.amount });", "NOT"), ("const amount = req.get('x-amount', 'none');", "RUN"),
  ("const amount = PRICES[req.body.plan]; log(req.body.amount);", "NOT"), ("const amount = PRICES[req.body.plan];", "NOT"), ("const amount = plans.get(req.body.plan).price;", "NOT"), ("const key = 'amount'; const amount = req.body[key];", "RUN"), ("const amount = req.body[req.body.which];", "RUN"),
  ("const amount = (req.body ?? {}).amount;", "RUN"), ("const amount = _.get(req.body, 'pay.amount', 0);", "RUN"), ("const amount = Math.abs(Number((req.query || {}).amount));", "RUN"), ("const amount = await redis.get('amount');", "NOT"), ("const amount = get(settings, 'amount');", "NOT")])},
 "m_py": {"requirements.txt": "flask\n", "a.py": "PRICES = {'a': '1'}\n" + PY([
  ("amount = PRICES[request.form['plan']]", "NOT"), ("amount = PRICES.get(request.form['plan'])", "NOT"), ("amount = (request.json or {}).get('amount')", "RUN"), ("amount = (request.json if request.is_json else request.form).get('amount')", "RUN"), ("amount = (request.get_json(silent=True) or {})['amount']", "RUN"),
  ("body = request.get_json(silent=True) or {}; amount = body.get('amount')", "RUN"), ("amount = Card.query.filter_by(code=request.form['code']).first().amount", "NOT"), ("amount = Card.objects.filter(code=request.form['code']).first().amount", "NOT"), ("amount = get_param(request, 'amount')", "RUN"), ("amount = getattr(settings, 'amount')", "NOT"), ("amount = get_setting(request, 'amount')", "NOT")])},
 "m_php": {"composer.json": "{}", "db.php": "<?php\nfunction x() {}\n", **dict(PHP([
  ("$amount = $prices[$_POST['plan']];", "NOT"), ("$amount = $config['prices'][$_POST['plan']];", "NOT"), ("$amount = ($_POST ?: [])['amount'];", "RUN"), ("$amount = Arr::get($_POST, 'amount');", "RUN"), ("$amount = filter_input(INPUT_GET, 'amount', FILTER_DEFAULT);", "RUN"),
  ("$amount = htmlspecialchars(strip_tags($_POST['amount']));", "RUN"), ("$amount = $_SESSION['amount'];", "NOT")]))},
 "m_java": {"pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>", "src/main/java/a/A.java": JAVA([
  ("HttpServletRequest request", 'String amount = Plan.valueOf(request.getParameter("plan")).getPrice();', "NOT"), ("HttpServletRequest request", 'String amount = PRICES.get(request.getParameter("plan"));', "NOT"), ("HttpServletRequest request", 'BigDecimal amount = BigDecimal.valueOf(Long.parseLong(request.getParameter("amount")));', "RUN"),
  ("HttpServletRequest request", 'String amount = (String) request.getSession().getAttribute("amount");', "NOT"), ("HttpServletRequest request", 'String amount = getStringParam(request, "amount", "0");', "RUN"), ("HttpServletRequest request", 'String amount = (String) WebUtils.getSessionAttribute(request, "amount");', "NOT")])},
 "m_go": {"go.mod": "module a\n", "main.go": GO([
  ('amount := prices[r.FormValue("plan")]', "NOT"), ('amount := prices[r.URL.Query().Get("plan")]', "NOT"), ('amount := queryParam(r, "amount")', "RUN"), ('amount := os.Getenv("amount")', "NOT")])},
 "m_rb": {"Gemfile": "gem 'rails'\n", "config/routes.rb": "Rails.application.routes.draw do\n" + "".join(f"  post '/a{i}', to: 'pays#a{i}'\n" for i in range(5)) + "end\n", "app/controllers/pays_controller.rb": RB([
  ("amount = PRICES[params[:plan]]", "NOT"), ("amount = PRICES.fetch(params[:plan])", "NOT"), ("amount = params[:pay][:amount]", "RUN"), ("amount = (params[:pay] || {})[:amount]", "RUN"), ("amount = params.dig(:pay, :amount)", "RUN")])},
 "m_cs": {"a.csproj": "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>", "A.cs": CS([
  ("", 'var amount = Prices[Request.Form["plan"]];', "NOT"), ("", 'var amount = Request.Form["amount"].FirstOrDefault();', "RUN"), ("", 'var amount = Prices.GetValueOrDefault(Request.Form["plan"].ToString());', "NOT"), ("", 'var amount = decimal.Parse(Request.Form["amount"]).ToString();', "RUN")])},
}
SRC.update(MORE)


def renamed(text: str) -> str:
    """담는 변수의 이름을 요청의 이름과 다르게 바꾼다"""
    ls = text.split("\n")
    for i, ln in enumerate(ls):
        if i and re.search(r"(?://|#) (RUN|NOT)$", ln):
            new = re.sub(r"(^\s*|; |const |let |String |BigDecimal |var )(\$?)amount(,? ?_? ?:?= ?)", r"\1\2val9\3", ls[i - 1])
            if new != ls[i - 1]:
                ls[i - 1], ls[i] = new, re.sub(r"\bamount\b", "val9", ln)
    return "\n".join(ls)


def main() -> int:
    bad, marks = [], {}
    with tmpdir.folder("ca_picked_") as td:
        td = tmpdir.Path(td)
        for repo, files in SRC.items():
            for rel, text in files.items():
                for name, body in ((repo, text), (repo + "_x", renamed(text))):
                    p = td / "src" / name / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(body, encoding="utf-8", newline="\n")
                    ls = body.split("\n")
                    for no, ln in enumerate(ls, 1):
                        if m := re.search(r"(?://|#) (RUN|NOT)$", ln):
                            marks[(name, rel, no)] = m[1], ls[no - 2].strip()
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o")], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode or any(w in r.stdout + r.stderr for w in ("Traceback", "판정을 돕는 함수가", "건너뜀", "일부만 읽은")):
            print(r.stdout[-3000:], r.stderr[-1500:])
            return 1
        g = gsnap.load(td / "o", None)
        reader = Reader(g)
        picks = Picks(LogicAnalyzer(g, learn=False), reader)
        for (repo, rel, no), (kind, said) in sorted(marks.items()):
            over = sorted((f["end_line"] - f["line"], fid) for fid, f in g.funcs.items() if f["repo"] == repo and f["file"] == rel and f["line"] <= no <= f["end_line"])
            chosen = False
            for _n, fid in over[:2]:
                body = reader.of(g.funcs[fid])
                here = [n for c in body.calls if c.line == no for n in c.nodes] if body else []
                chosen = chosen or any(picks.key(body, n, picks.of(fid)) or picks.whole(body, n, picks.of(fid)) for n in here)
                if here:
                    break
            if chosen != (kind == "RUN"):
                bad.append(f"{'놓침' if kind == 'RUN' else '서버의 값을 보낸 값으로'} {repo} {rel}:{no} {said}")
    print("\n".join(bad))
    n = sum(k == "RUN" for k, _ in marks.values())
    print(f"보낸 값을 담은 변수 {n}곳 · 서버가 정한 값을 담은 변수 {len(marks) - n}곳, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
