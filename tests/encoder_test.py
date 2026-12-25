"""이스케이프한 값과 그 옆에 붙인 날것을 가리는가 — 한 경우에 진입점 하나씩 (Java · Python · PHP · JS)

  python tests/encoder_test.py

escape(q.trim()) 는 막힌 것이고 escape(q.trim()) + q.trim() 은 뚫린 것이다. 글자로 찾으면 둘을 가리지 못해서 호출이 감싼 모양으로 본다.
같은 코드가 주소만 달리 여러 번 적혀 있으면 주소마다 따로 나와야 한다.
"""
import json, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

OK, NG = "safe", "bad"
_LONG = '"some long label text to make the expression longer than the limit <b>"\n + org.owasp\n  .esapi\n  .ESAPI\n  .encoder()\n  .encodeForHTML(sb.toString())\n + "</b> and more words so that the end of it is cut away for sure <i>"\n + '
JAVA = [('Encode.forHtml(sb.toString())', OK), ('Encode.forHtml(sb.toString()) + sb.toString()', NG), ('Encode.forHtml(q)', OK), ('Encode.forHtml(q) + q', NG),
        ('Encode.forHtml(request.getParameter("a"))', OK), ('Encode.forHtml(request.getParameter("a")) + request.getParameter("b")', NG),
        ('trim(ESAPI.encoder().encodeForHTML(q))', OK), ('trim(q)', NG), ('Encode.forHtml(q.trim().toLowerCase())', OK),
        (_LONG + 'org.owasp\n  .esapi\n  .ESAPI\n  .encoder()\n  .encodeForHTML(request.getParameter("street"))', OK), (_LONG + 'sb.toString()', NG)]
PY = [('quote(p.pop())', OK), ('quote(p.pop()) + p.pop()', NG), ('quote(request.args.get("a"))', OK), ('quote(request.args.get("a")) + request.args.get("b")', NG),
      ('quote(q.strip())', OK), ('quote(q.strip()) + q.strip()', NG),
      ('quote(\n        request.args.get(\n            "' + "a_very_long_parameter_name_" * 5 + '",\n            "' + "another_very_long_default_" * 5 + '"))', OK)]
PHP = [('htmlspecialchars($o->name())', OK), ('htmlspecialchars($o->name()) . $o->name()', NG), ("htmlspecialchars($_GET['a'])", OK), ("htmlspecialchars($_GET['a']) . $_GET['b']", NG),
       ('trim(htmlspecialchars($q))', OK), ('htmlspecialchars(trim($q))', OK), ('trim($q)', NG)]
JS = [('_.escape(q.trim())', OK), ('_.escape(q.trim()) + q.trim()', NG), ('_.escape(req.query.a)', OK), ('_.escape(req.query.a) + req.query.b', NG),
      ('encodeURIComponent(q.trim())', OK), ('q.trim()', NG), ('q.trim()', NG)]          # 마지막 둘은 코드가 똑같고 주소만 다르다


def write(top: Path) -> dict:
    want, w = {}, lambda name, text: (top / name).write_text(text, encoding="utf-8")
    top.mkdir(parents=True)
    w("View.java", "package demo;\nimport org.springframework.web.bind.annotation.*;\nimport javax.servlet.http.*;\nimport org.owasp.encoder.Encode;\nimport org.owasp.esapi.ESAPI;\n@RestController\npublic class View {\n" + "".join(
        f'  @GetMapping("/j{i}")\n  public void j{i}(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {{\n    String q = request.getParameter("q");\n'
        f'    StringBuilder sb = new StringBuilder(q);\n    response.getWriter().println("<b>" + {x} + "</b>");\n  }}\n' for i, (x, _) in enumerate(JAVA)) +
      # 라이브러리의 encodeForHTML 을 같은 이름의 우리 함수로 잘못 이으면 앞의 putValue 를 놓친다
      '  @GetMapping("/t1")\n  public void t1(HttpServletRequest request) {\n    String q = request.getParameter("q");\n    String bar = ESAPI.encoder().encodeForHTML(q);\n'
      '    request.getSession().putValue(bar, "1");\n    System.out.println(Utils.encodeForHTML(bar));\n  }\n  static String trim(String s) { return s.trim(); }\n}\n')
    w("Utils.java", 'package demo;\nimport org.owasp.esapi.ESAPI;\npublic class Utils {\n  public static String encodeForHTML(Object param) {\n    String value = "unknown";\n'
                    '    if (param instanceof String) { value = (String) param; }\n    return ESAPI.encoder().encodeForHTML(value);\n  }\n}\n')
    w("app.py", "import os\nfrom flask import Flask, request\nfrom shlex import quote\napp = Flask(__name__)\n\n" + "".join(
        f'@app.get("/p{i}")\ndef p{i}():\n    q = request.args.get("q")\n    p = [q]\n    os.system("ls " + {x})\n    return "ok"\n\n' for i, (x, _) in enumerate(PY)))
    for i, (x, _) in enumerate(PHP):
        w(f"h{i}.php", f"<?php\n$q = $_GET['q'];\n$o = new ArrayObject([$q]);\necho \"<b>\" . {x} . \"</b>\";\n")
    w("s.js", "const express = require('express');\nconst _ = require('lodash');\nconst app = express();\n" + "".join(
        f"app.get('/s{i}', (req, res) => {{\n  const q = String(req.query.q);\n  res.send('<b>' + {x} + '</b>');\n}});\n" for i, (x, _) in enumerate(JS)))
    for name, cases in (("View.java:/j", JAVA), ("app.py:/p", PY), ("s.js:/s", JS)):
        want.update({f"{name}{i}": a for i, (_, a) in enumerate(cases)})
    want.update({f"h{i}.php:/h{i}.php": a for i, (_, a) in enumerate(PHP)})
    return {**want, "View.java:/t1": NG}


def main() -> int:
    td = tmpdir.make("ca_enc_")
    want = write(td / "src")
    r = subprocess.run([sys.executable, "-W", "ignore", str(HERE.parent / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "1"], cwd=str(HERE.parent),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    try:
        cands = json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8"))
    except OSError:
        print("분석 실패\n" + (r.stdout + r.stderr)[-2000:])
        return 1
    got = {f"{c['file'].rsplit('/', 1)[-1]}:{(c.get('entry') or {}).get('path')}": c for c in cands if c["cat"] in ("XSS", "CMDI", "TRUST")}
    bad = [f"{k}: {a} 인데 {NG if k in got else OK} 라고 했다" for k, a in want.items() if (NG if k in got else OK) != a]
    if len({c["key"] for c in cands}) != len(cands):
        bad.append("서로 다른 후보가 같은 열쇠를 쓴다 — 하나를 기각하면 다른 하나도 사라진다")
    print(f"이스케이프 안팎: {len(want)}건 가운데 틀린 것 {len(bad)}")
    for b in bad:
        print("  ✘", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
