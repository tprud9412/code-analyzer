"""도우미 함수에 넣은 값이 결과로 나오는가 — 나오면 이어 가고, 나오지 않으면 끊는다 (Java · Kotlin · Python · PHP · JS)

  python tests/return_flow_test.py

객체에 채워 넣고 돌려주는 것, this 를 돌려주며 이어 부르는 것, 콜백 안에서 바깥 목록에 담는 것은 모두 '나오는' 것이다.
값을 적기만 하거나 견주기만 하고 정해진 말을 돌려주면 '나오지 않는' 것이다.
경우마다 값을 변수로 넘길 때(v) · 요청에서 바로 꺼내 넘길 때(d) · 받은 값을 변수에 담지 않고 바로 쓸 때(s)를 모두 본다.
"""
import json, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

IN, NO, WAYS = "이어짐", "끊김", "vds"
# (도우미, 부르는 식({q} = 넣는 값), 꺼내는 식({r} = 받은 값), 답)
JAVA = [
    ("Card make{i}(String n) { Card c = new Card(); c.setName(n); return c; }", "make{i}({q})", "{r}.getName()", IN),
    ("Card make{i}(String n) { Card c = new Card(); c.setName(\"guest\"); log.info(n); return c; }", "make{i}({q})", "{r}.getName()", NO),
    ("Card make{i}(String n) { Card c = new Card(); c.name = n; return c; }", "make{i}({q})", "{r}.getName()", IN),
    ("Card make{i}(String n) { return new Card().setName(n).setNo(3); }", "make{i}({q})", "{r}.getName()", IN),
    ("", "new Maker().name({q}).no(3).done()", "{r}.getName()", IN),
    ("", "new Maker().name({q})", "{r}.text()", IN),
    ("Card make{i}(String n) { return Card.builder().name(n).build(); }", "make{i}({q})", "{r}.getName()", IN),
    ("Map<String, String> make{i}(String n) { Map<String, String> m = new HashMap<>(); m.put(\"k\", n); return m; }", "make{i}({q})", "{r}.get(\"k\")", IN),
    ("String make{i}(String n) { StringBuilder sb = new StringBuilder(); for (char c : n.toCharArray()) sb.append(c); return sb.toString(); }", "make{i}({q})", "{r}", IN),
    ("String make{i}(String n) { return String.format(\"Mr %s\", n); }", "make{i}({q})", "{r}", IN),
    ("String make{i}(String n) { String r = \"\"; if (n != null) { r = n; } return r; }", "make{i}({q})", "{r}", IN),
    ("String make{i}(String n) { return n.isEmpty() ? \"none\" : \"some\"; }", "make{i}({q})", "{r}", NO),
    ("String make{i}(String n) { if (n.startsWith(\"a\")) return \"A\"; return \"B\"; }", "make{i}({q})", "{r}", NO),
    ("String[] make{i}(String n) { String[] r = new String[2]; r[0] = n; return r; }", "make{i}({q})", "{r}[0]", IN),
    ("List<String> make{i}(String n) { List<String> out = new ArrayList<>(); Arrays.asList(n.split(\",\")).forEach(x -> out.add(\"Mr \" + x)); return out; }", "make{i}({q})", "{r}.get(0)", IN),
    ("List<String> make{i}(String n) { return Arrays.stream(n.split(\",\")).map(x -> \"Mr \" + x).collect(Collectors.toList()); }", "make{i}({q})", "{r}.get(0)", IN),
    ("Card make{i}(String n) { Form f = new Form(); f.setName(n); Card c = new Card(); BeanUtils.copyProperties(f, c); return c; }", "make{i}({q})", "{r}.getName()", IN),
    ("String make{i}(String n, String m) { log.info(n); return \"Mr \" + m; }", "make{i}({q}, \"x\")", "{r}", NO),
    ("String make{i}(String n, String m) { log.info(n); return \"Mr \" + m; }", "make{i}(\"x\", {q})", "{r}", IN),
    ("Card make{i}(String n) { Card c = new Card(); fill{i}(c, n); return c; }\n  void fill{i}(Card c, String n) { c.setName(n); }", "make{i}({q})", "{r}.getName()", IN),
    ("Supplier<String> make{i}(String n) { return () -> \"Mr \" + n; }", "make{i}({q})", "{r}.get()", IN),
    ("Supplier<String> make{i}(String n) { return new Supplier<String>() { public String get() { return n; } }; }", "make{i}({q})", "{r}.get()", IN),
    ("String make{i}(String n) { switch (n) { case \"a\": return \"A\"; default: return \"B\"; } }", "make{i}({q})", "{r}", NO),
    ("Card make{i}(String n) { Card c = new Card(); c.getTags().add(n); return c; }", "make{i}({q})", "{r}.getTags()", IN),
    ("Card make{i}(String n) { Card c = new Card(); Card d = c; d.setName(n); return c; }", "make{i}({q})", "{r}.getName()", IN),
]
KT = [
    ("fun make{i}(n: String): Card { val c = Card(); c.name = n; return c }", "make{i}({q})", "{r}.name", IN),
    ("fun make{i}(n: String): Card { val c = Card(); c.name = \"guest\"; println(n); return c }", "make{i}({q})", "{r}.name", NO),
    ("fun make{i}(n: String): Card { return Card().apply {{ name = n }} }", "make{i}({q})", "{r}.name", IN),
    ("fun make{i}(n: String): Card = Card().also {{ it.name = n }}", "make{i}({q})", "{r}.name", IN),
    ("fun make{i}(n: String): String = \"Mr $n\"", "make{i}({q})", "{r}", IN),
    ("fun make{i}(n: String): String = when (n) {{ \"a\" -> \"A\"\n    else -> \"B\" }}", "make{i}({q})", "{r}", NO),
    ("fun make{i}(n: String): List<String> { val out = mutableListOf<String>(); n.split(\",\").forEach {{ out.add(it) }}; return out }", "make{i}({q})", "{r}[0]", IN),
    ("fun make{i}(n: String): Map<String, String> { val m = HashMap<String, String>(); m[\"k\"] = n; return m }", "make{i}({q})", "{r}[\"k\"]", IN),
]
PY = [
    ("def make{i}(n):\n    c = Card()\n    c.name = n\n    return c", "make{i}({q})", "{r}.name", IN),
    ("def make{i}(n):\n    c = Card()\n    c.name = 'guest'\n    print(n)\n    return c", "make{i}({q})", "{r}.name", NO),
    ("def make{i}(n):\n    c = Card()\n    c.set_name(n)\n    return c", "make{i}({q})", "{r}.name", IN),
    ("def make{i}(n):\n    d = {}\n    d['k'] = n\n    return d", "make{i}({q})", "{r}['k']", IN),
    ("def make{i}(n):\n    d = {}\n    d.update(k=n)\n    return d", "make{i}({q})", "{r}['k']", IN),
    ("def make{i}(n):\n    return {'k': n}", "make{i}({q})", "{r}['k']", IN),
    ("def make{i}(n):\n    out = []\n    for x in n.split(','):\n        out.append('Mr ' + x)\n    return out", "make{i}({q})", "{r}[0]", IN),
    ("def make{i}(n):\n    return [x for x in n.split(',')]", "make{i}({q})", "{r}[0]", IN),
    ("def make{i}(n):\n    for x in n.split(','):\n        yield x", "make{i}({q})", "''.join({r})", IN),
    ("def make{i}(n):\n    c = Card()\n    setattr(c, 'name', n)\n    return c", "make{i}({q})", "{r}.name", IN),
    ("", "Maker().name({q}).no(3).done()", "{r}", IN),
    ("def make{i}(b, a):\n    return 'x' + a", "make{i}(a={q}, b='1')", "{r}", IN),
    ("def make{i}(b, a):\n    return 'x' + a", "make{i}(a='1', b={q})", "{r}", NO),
    ("def make{i}(**kw):\n    return 'x' + kw['v']", "make{i}(v={q})", "{r}", IN),
    ("def make{i}(*v):\n    return 'x' + v[1]", "make{i}('1', {q})", "{r}", IN),
    ("def make{i}(n):\n    if n == 'a':\n        return 'A'\n    return 'B'", "make{i}({q})", "{r}", NO),
    ("def make{i}(n):\n    def inner():\n        return 'Mr ' + n\n    return inner", "make{i}({q})", "{r}()", IN),
    ("def make{i}(n):\n    return lambda: 'Mr ' + n", "make{i}({q})", "{r}()", IN),
    ("def make{i}(n):\n    r = ''\n    try:\n        r = n.strip()\n    except Exception:\n        r = 'x'\n    return r", "make{i}({q})", "{r}", IN),
    ("def make{i}(n):\n    out = []\n    def add(x):\n        out.append(x)\n    add(n)\n    return out", "make{i}({q})", "{r}[0]", IN),
]
PHP = [
    ("function make{i}($n) { $c = new Card(); $c->name = $n; return $c; }", "make{i}({q})", "{r}->name", IN),
    ("function make{i}($n) { $c = new Card(); $c->setName($n); return $c; }", "make{i}({q})", "{r}->name", IN),
    ("function make{i}($n) { $c = new Card(); $c->setName('guest'); error_log($n); return $c; }", "make{i}({q})", "{r}->name", NO),
    ("function make{i}($n) { $d = array(); $d['k'] = $n; return $d; }", "make{i}({q})", "{r}['k']", IN),
    ("function make{i}($n) { return ['k' => $n]; }", "make{i}({q})", "{r}['k']", IN),
    ("function make{i}($n) { $out = []; foreach (explode(',', $n) as $x) { $out[] = 'Mr ' . $x; } return $out; }", "make{i}({q})", "{r}[0]", IN),
    ("function make{i}($n) { if ($n == 'a') { return 'A'; } return 'B'; }", "make{i}({q})", "{r}", NO),
    ("function make{i}($n) { return compact('n'); }", "make{i}({q})", "{r}['n']", IN),
    ("function make{i}($n) { $out = []; array_walk($n, function ($x) use (&$out) { $out[] = $x; }); return $out; }", "make{i}({q})", "{r}[0]", IN),
    ("function make{i}($n) { return function () use ($n) { return 'Mr ' . $n; }; }", "make{i}({q})", "{r}()", IN),
    ("", "(new Maker())->name({q})->no(3)->done()", "{r}", IN),
]
JS = [
    ("function make{i}(n) { const c = {}; c.name = n; return c; }", "make{i}({q})", "{r}.name", IN),
    ("function make{i}(n) { return { n, no: 1 }; }", "make{i}({q})", "{r}.n", IN),
    ("function make{i}(n) { const c = {}; c.name = 'guest'; console.log(n); return c; }", "make{i}({q})", "{r}.name", NO),
    ("function make{i}(n) { const c = {}; Object.assign(c, { n }); return c; }", "make{i}({q})", "{r}.n", IN),
    ("function make{i}(n) { const c = new Card(); c.setName(n); return c; }", "make{i}({q})", "{r}.name", IN),
    ("", "new Maker().name({q}).no(3).done()", "{r}", IN),
    ("function make{i}(n) { const out = []; n.split(',').forEach((x) => { out.push('Mr ' + x); }); return out; }", "make{i}({q})", "{r}[0]", IN),
    ("function make{i}(n) { const out = {}; ['a', 'b'].forEach((k) => { out[k] = n; }); return out; }", "make{i}({q})", "{r}.a", IN),
    ("function make{i}(n) { if (n === 'a') return 'A'; return 'B'; }", "make{i}({q})", "{r}", NO),
    ("function make{i}(n) { return new Promise((resolve) => { resolve('Mr ' + n); }); }", "await make{i}({q})", "{r}", IN),
    ("async function make{i}(n) { return 'Mr ' + n; }", "await make{i}({q})", "{r}", IN),
    ("function* make{i}(n) { yield n; }", "[...make{i}({q})]", "{r}[0]", IN),
    ("function make{i}(n) { return () => 'Mr ' + n; }", "make{i}({q})", "{r}()", IN),
    ("function make{i}(n) { function inner() { return n; } return inner; }", "make{i}({q})", "{r}()", IN),
    ("function make{i}(n) { return { get name() { return n; } }; }", "make{i}({q})", "{r}.name", IN),
    ("function make{i}(n) { return { name() { return n; } }; }", "make{i}({q})", "{r}.name()", IN),
    ("function make{i}(n) { let r = ''; for (const c of n) { r += c; } return r; }", "make{i}({q})", "{r}", IN),
    ("function make{i}(n) { const [x] = [n]; return x; }", "make{i}({q})", "{r}", IN),
    ("function make{i}({ n }) { return 'Mr ' + n; }", "make{i}({ n: {q} })", "{r}", IN),
    ("function make{i}(n) { return [n].map((x) => 'Mr ' + x); }", "make{i}({q})", "{r}[0]", IN),
    ("function make{i}(n) { return `Mr ${n}`; }", "make{i}({q})", "{r}", IN),
    ("const make{i} = (n) => 'Mr ' + n;", "make{i}({q})", "{r}", IN),
    ("const make{i} = (n) => (n ? 'yes' : 'no');", "make{i}({q})", "{r}", NO),
    ("function make{i}(n, m) { console.log(n); return 'Mr ' + m; }", "make{i}({q}, 'x')", "{r}", NO),
    ("function make{i}() { return 'Mr ' + arguments[0]; }", "make{i}({q})", "{r}", IN),
    ("function make{i}(...v) { return 'Mr ' + v[1]; }", "make{i}('x', {q})", "{r}", IN),
]


def fill(text: str, i, **kw) -> str:
    text = text.replace("{i}", str(i)).replace("{{", "{").replace("}}", "}") if "{{" in text else text.replace("{i}", str(i))
    for k, v in kw.items():
        text = text.replace("{" + k + "}", v)
    return text


def write(top: Path) -> dict:
    want, w = {}, lambda name, text: (top / name).write_text(text, encoding="utf-8")
    top.mkdir(parents=True)
    both = lambda cases, var, src, r: [(f"{i}{s}", x := fill(e, i, q=src if s == "d" else var), fill(g, i, r=x if s == "s" else r)) for i, (_h, e, g, _a) in enumerate(cases) for s in WAYS]
    w("Card.java", "package demo;\nimport java.util.*;\npublic class Card {\n  String name; int no; List<String> tags = new ArrayList<>();\n  public String getName() { return name; }\n  public List<String> getTags() { return tags; }\n"
                   "  public Card setName(String name) { this.name = name; return this; }\n  public Card setNo(int no) { this.no = no; return this; }\n  public static CardBuilder builder() { return new CardBuilder(); }\n}\n"
                   "class Form { private String name; public String getName() { return name; } public void setName(String name) { this.name = name; } }\n")
    w("Maker.java", "package demo;\npublic class Maker {\n  private String name; private int no;\n  public Maker name(String n) { this.name = n; return this; }\n  public Maker no(int n) { this.no = n; return this; }\n"
                    "  public Card done() { Card c = new Card(); c.setName(name); return c; }\n  public String text() { return \"Mr \" + name; }\n}\n")
    w("View.java", "package demo;\nimport java.util.*;\nimport java.util.function.*;\nimport java.util.stream.*;\nimport javax.servlet.http.*;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class View {\n" + "".join(
        f'  @GetMapping("/j{k}")\n  public String j{k}(HttpServletRequest request) {{\n    String q = request.getParameter("q");\n    var r = {e};\n    return "<b>" + {g} + "</b>";\n  }}\n'
        for k, e, g in both(JAVA, "q", 'request.getParameter("p")', "r")) + "".join("  " + fill(h, i) + "\n" for i, (h, *_x) in enumerate(JAVA) if h) + "}\n")
    w("Kv.kt", "package demo\nimport org.springframework.web.bind.annotation.*\nimport javax.servlet.http.*\n@RestController\nclass Kv {\n" + "".join(
        f'  @GetMapping("/k{k}")\n  fun k{k}(request: HttpServletRequest): String {{\n    val q = request.getParameter("q")\n    val r = {e}\n    return "<b>" + {g} + "</b>"\n  }}\n'
        for k, e, g in both(KT, "q", 'request.getParameter("p")', "r")) + "".join("  " + fill(h, i) + "\n" for i, (h, *_x) in enumerate(KT) if h) + "}\n")
    w("app.py", "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n\nclass Card:\n    def set_name(self, n):\n        self.name = n\n\n\nclass Maker:\n    def name(self, n):\n        self.v = n\n        return self\n\n"
                "    def no(self, k):\n        self.k = k\n        return self\n\n    def done(self):\n        return 'x ' + self.v\n\n\n" + "".join(fill(h, i) + "\n\n\n" for i, (h, *_x) in enumerate(PY) if h) + "".join(
        f'@app.get("/p{k}")\ndef p{k}():\n    q = request.args.get("q")\n    r = {e}\n    os.system("ls " + {g})\n    return "ok"\n\n\n' for k, e, g in both(PY, "q", 'request.args.get("p")', "r")))
    cls = ("class Card { public $name; function setName($n) { $this->name = $n; } }\nclass Maker { private $v; private $k; function name($n) { $this->v = $n; return $this; } function no($k) { $this->k = $k; return $this; } "
           "function done() { return 'x ' . $this->v; } }\n")
    w("lib.php", "<?php\n" + cls + "".join(fill(h, i) + "\n" for i, (h, *_x) in enumerate(PHP) if h))
    for k, e, g in both(PHP, "$q", "$_GET['p']", "$r"):
        w(f"h{k}.php", f"<?php\nrequire_once 'lib.php';\n$q = $_GET['q'];\n$r = {e};\necho \"<b>\" . {g} . \"</b>\";\n")
    w("s.js", "const express = require('express');\nconst app = express();\nclass Card { constructor() { this.name = ''; } setName(n) { this.name = n; } }\nclass Maker { constructor() { this.v = ''; } name(n) { this.v = n; return this; } "
              "no(k) { this.k = k; return this; } done() { return 'x ' + this.v; } }\n" + "".join(fill(h, i) + "\n" for i, (h, *_x) in enumerate(JS) if h) + "".join(
        f"app.get('/s{k}', async (req, res) => {{\n  const {{ q }} = req.query;\n  const r = {e};\n  res.send('<b>' + {g.replace('await', '(await').replace(')', '))', 1) if g.startswith('await') else g} + '</b>');\n}});\n" for k, e, g in both(JS, "q", "req.query.p", "r")))
    for name, pre, cases in (("View.java", "/j", JAVA), ("Kv.kt", "/k", KT), ("app.py", "/p", PY), ("s.js", "/s", JS)):
        want.update({f"{name}:{pre}{i}{s}": a for i, (*_x, a) in enumerate(cases) for s in WAYS})
    want.update({f"h{i}{s}.php:/h{i}{s}.php": a for i, (*_x, a) in enumerate(PHP) for s in WAYS})
    return want


def main() -> int:
    td = tmpdir.make("ca_ret_")
    want = write(td / "src")
    if "write" in sys.argv:
        print(td / "src")
        return 0
    r = subprocess.run([sys.executable, "-W", "ignore", str(HERE.parent / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "1"], cwd=str(HERE.parent),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    try:
        cands = json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8"))
    except OSError:
        print("분석 실패\n" + (r.stdout + r.stderr)[-2000:])
        return 1
    got = {f"{c['file'].rsplit('/', 1)[-1]}:{(c.get('entry') or {}).get('path')}" for c in cands if c["cat"] in ("XSS", "CMDI")}
    bad = [f"{k}: {a} 인데 {IN if k in got else NO} 이라고 했다" for k, a in want.items() if (IN if k in got else NO) != a]
    print(f"도우미 함수의 반환값: {len(want)}건 가운데 틀린 것 {len(bad)}")
    for b in bad:
        print("  ✘", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
