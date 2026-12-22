"""이름만 닮은 코드를 거르는 판정: 진짜는 남고 닮은 것만 빠지는지 짝으로 본다.

  python tests/quiet_rules_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer.code import sinks as S  # noqa: E402
from analyzer.code.templates import scan_template  # noqa: E402

bad = []


def check(name, got, want):
    if got != want:
        bad.append(f"{name}: {got!r} (기대 {want!r})")


# 1) 비밀값: JS·Python 소스
def secret(line, rel="src/app.js"):
    ext = "." + rel.rsplit(".", 1)[1]
    return bool([r for r in scan_template("r", rel, Path(rel), line, ext) if r["rule"] in ("js-secret-default", "sg-secret-60", "py-secret-literal-lower")])


for ln in ("const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';", "  password: '123456',", "const myPassword = 'sekrit'",
           "conf = { apiKey: 'k9f8s7d6a5', label: 'My service key' }", "x = { label: 'a b', password: 'hunter22' }",
           '"apikey": "5182964c3f8f9a7f0b00000a_kelmFB4n1IrnCDYuIFn2y",'):
    check("남김 " + ln, secret(ln), True)
check("남김 py", secret('refresh_token="demo_refresh_token_12345",', "src/a.py"), True)
for ln, rel in (("  'Password': 'Lozinka',", "frontend/translations/serbian.js"), ("  type={this._isPassword ? 'password' : 'text'}", "src/a.js"),
                ("console.log(`${ok} (${passed ? 'PASS' : 'FAIL'})`)", "src/a.ts"),
                ("label_key='modules.aws.s3.download.label',", "src/a.py"), ("'description_key': 'modules.auth.oauth2.output.ok.description',", "src/a.py")):
    check("뺌 " + ln, secret(ln, rel), False)

# 2) sprintf SQL
for t in ("'SELECT id FROM t WHERE a = %s'", '"\n   INSERT INTO %s VALUES (%d)"', "'alter table %s add column %s'", "'update t set a=%s'", "$fmt",
          "'DELETE %s'", "' AND id IN (SELECT x FROM %s)'"):
    check("SQL " + t, S._sql_like_format(t), True)
for t in ("'Unable to delete file at \"%s\".'", "'%s/s-create/%s/%s'", "'Update %s to %s?'", "'Create a new %s'"):
    check("문구 " + t, S._sql_like_format(t), False)

# 3) 쿼리 빌더 조건
for t in ("['id' => $id]", "[ 's.[[isSpam]]' => false, 's.[[formId]]' => $e->getForm()->getId(), ]", "['>=', 'created', $from]",
          "function ($q) use ($ids) { $q->where('a', $ids); }", "$queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($id, Connection::PARAM_INT))"):
    check("바인딩 " + t, S._php_qb_bound(t), True)
for t in ("'a = ' . $a", '"a = $a"', '["a = $a"]', "['a = ' . $a]", "[$col => 1]", "['x' => 1, $col => 1]", "$qb->expr()->in('p.id', $ids)",
          "$qb->expr()->eq($field, $qb->createNamedParameter($v))", "...$conditions", "[sprintf('a = %s', $a)]", "[$sql]"):
    check("조립 " + t, S._php_qb_bound(t), False)

# 4) 권한 필드·5) 반환 본문 — 전체 분석으로 본다
APP = '''import json
from flask import Flask, jsonify, request, make_response
from django.http import HttpResponse

app = Flask(__name__)


def _need_login():
    if not request.args.get("t"):
        return jsonify(error=request.args.get("t")), 401
    return None


def _page(x):
    return "<b>" + x + "</b>"


@app.route("/echo")
def echo():
    name = request.args.get("name")
    return name


@app.route("/helper")
def helper():
    return _page(request.args.get("name"))


@app.route("/err")
def err_view():
    err = _need_login()
    return err


@app.route("/typed")
def typed():
    q = request.args.get("q")
    return HttpResponse(json.dumps(q), content_type="application/json")
'''
MODEL = "class Doc:" + chr(10) + "    @classmethod" + chr(10) + "    def load(cls, data):" + chr(10) + "        return Doc(**data)" + chr(10)
VIEW = "from flask import request" + chr(10) + "def create():" + chr(10) + "    data = request.get_json()" + chr(10) + "    return User(**data)" + chr(10)
with tempfile.TemporaryDirectory() as td:
    for rel, txt in {"shop/requirements.txt": "flask" + chr(10), "shop/shop/app.py": APP, "shop/shop/models.py": MODEL, "shop/shop/create.py": VIEW}.items():
        p = Path(td, "src", rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(Path(td, "src")), "--out", str(Path(td, "out")), "--workers", "1"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT)
    if r.returncode:
        print((r.stdout + r.stderr)[-2000:])
        raise SystemExit(1)
    cands = []
    for f in ("candidates.json", "candidates_low.json"):
        if Path(td, "out", f).exists():
            cands += json.loads(Path(td, "out", f).read_text(encoding="utf-8"))
    lines = APP.splitlines()
    body = {lines[c["line"] - 1].strip() for c in cands if (c.get("facts") or {}).get("rule") == "py-return-body"}
    check("echo", "return name" in body, True)
    check("도우미의 HTML", any((c.get("cat") == "XSS" and c["line"] in (15, 26)) for c in cands), True)
    check("err", "return err" in body, False)
    check("json", any("json.dumps" in b for b in body), False)
    pr = {c["file"].rsplit("/", 1)[-1]: c["priority"] for c in cands if (c.get("facts") or {}).get("rule") == "request-privileged-field"}
    check("권한 필드", pr, {"models.py": "P3", "create.py": "P1"})

# 6) MyBatis Provider 위임 · 7) 저장소의 따옴표 처리 함수
FX = {
    "app/pom.xml": "<project><artifactId>a</artifactId></project>",
    "app/src/main/java/a/M.java": """package a;
import org.apache.ibatis.annotations.*;
public interface M {
  @SelectProvider(type = F.class, method = "one") String one(@Param("id") String id);
  @SelectProvider(type = F.class, method = "two") String two(@Param("name") String name);
  @SelectProvider(type = F.class, method = "own") String own(@Param("name") String name);
}""",
    "app/src/main/java/a/F.java": """package a;
public class F {
  static B getProvider() { return new B(); }
  public static String one(@Param("id") String id) { return getProvider().one(id); }
  public static String two(@Param("name") String name) { return getProvider().two(name); }
  public static String own(@Param("name") String name) { return "select * from t where n='" + name + "'"; }
}""",
    "app/src/main/java/a/B.java": """package a;
public class B {
  public String one(@Param("id") String id) { return "select * from t where id = #{id}"; }
  public String two(@Param("name") String name) { return "select * from t where n = '" + name + "'"; }
}""",
    "node/package.json": '{"name": "n", "dependencies": {"express": "4"}}',
    "node/app.js": """const express = require('express');
const app = express();
app.post('/orders', async (req, res) => { await db.collection('orders').insertOne({ a: req.body.a }); res.json({}); });
app.post('/payment/webhook', async (req, res) => { await db.collection('orders').insertOne({ a: req.body.a }); res.json({}); });
""",
    "web/composer.json": "{}",
    "web/lib/helpers.php": """<?php
function prepare($p)
{
    return database()->prepare((string) $p);
}
function plain($p)
{
    return database()->raw($p);
}
""",
    "web/src/Database.php": """<?php
class Database
{
    public function prepare($p)
    {
        return $this->getPDO()->quote((string) $p);
    }
    public function raw($p)
    {
        return $this->clean($p);
    }
}
""",
    "web/good.php": "<?php" + chr(10) + "$dbo->query('SELECT * FROM a WHERE n = '.prepare($_GET['n']));" + chr(10),
    "web/bad.php": "<?php" + chr(10) + "$dbo->query('SELECT * FROM a WHERE n = '.plain($_GET['n']));" + chr(10),
    "web/half.php": "<?php" + chr(10) + "$dbo->query('SELECT * FROM a WHERE n = '.prepare($_GET['n']).' ORDER BY '.$_GET['o']);" + chr(10),
}
with tempfile.TemporaryDirectory() as td:
    for rel, txt in FX.items():
        p = Path(td, "src", rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(Path(td, "src")), "--out", str(Path(td, "out")), "--workers", "1"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT)
    if r.returncode:
        print((r.stdout + r.stderr)[-2000:])
        raise SystemExit(1)
    hooks = set()
    for f in ("candidates.json", "candidates_low.json"):
        if Path(td, "out", f).exists():
            hooks |= {c["line"] for c in json.loads(Path(td, "out", f).read_text(encoding="utf-8"))
                      if c["file"].endswith("app.js") and any("webhook" in x for x in c["flags"])}
    check("webhook 표시", hooks, {4})
    got = set()
    for f in ("candidates.json", "candidates_low.json"):
        if Path(td, "out", f).exists():
            got |= {(c["file"].rsplit("/", 1)[-1], c["line"]) for c in json.loads(Path(td, "out", f).read_text(encoding="utf-8"))
                    if c.get("cat") == "SQLI"}
    check("provider · quote", sorted(got), [("B.java", 4), ("F.java", 6), ("bad.php", 2), ("half.php", 2), ("helpers.php", 8)])

for b in bad:
    print("  실패", b)
print("quiet_rules_test:", "실패 %d" % len(bad) if bad else "OK")
raise SystemExit(1 if bad else 0)
