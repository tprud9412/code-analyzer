"""응답이 HTML 로 열리는 자리만 XSS 로 보는가.

줄 끝의 표시가 정답이다: XSS 는 나와야 하고, ok 는 나오면 안 된다.
실행: python tests/resp_body_test.py"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")

SPRING = '''package a;
@RestController
public class Web {
  private final Svc svc;
  private final Repo repo;
  @GetMapping("/b1")
  public ResponseEntity<?> b1(@RequestParam String q) {
    return ResponseEntity.ok(new Dto(q));                                   // ok
  }
  @GetMapping("/b3")
  public ResponseEntity<Object> b3(@RequestParam String q) {
    return ResponseEntity.ok("<b>" + q + "</b>");                           // XSS
  }
  @GetMapping("/b4")
  public ResponseEntity<Map<String, String>> b4(@RequestParam String q) {
    Map<String, String> m = new HashMap<>();
    m.put("q", q);
    return ResponseEntity.ok().body(m);                                     // ok
  }
  @GetMapping("/b5")
  public ResponseEntity<String> b5(@RequestParam String q) {
    String s = svc.html(q);
    return new ResponseEntity<>(s, HttpStatus.OK);                          // XSS
  }
  @GetMapping("/b6")
  public ResponseEntity<UserDto> b6(@RequestParam String q) {
    return ResponseEntity.ok(repo.findByName(q));                           // ok
  }
  @GetMapping("/b7")
  public ResponseEntity<?> b7(@RequestParam String q) {
    var d = svc.make(q);
    return ResponseEntity.status(HttpStatus.CREATED).body(d);               // ok
  }
  @GetMapping("/b8")
  public ResponseEntity<byte[]> b8(@RequestParam String q) {
    return ResponseEntity.ok(q.getBytes());                                 // XSS
  }
  @GetMapping("/b9")
  public ResponseEntity<?> b9(@RequestParam String q) {
    return ResponseEntity.ok().header(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE).body(q);     // XSS
  }
  @GetMapping("/b10")
  public ResponseEntity<?> b10(@RequestParam String q) {
    return ResponseEntity.ok().header(HttpHeaders.CONTENT_TYPE, "application/json").body(q);            // ok
  }
  @GetMapping(value = "/b11", produces = MediaType.TEXT_PLAIN_VALUE)
  public ResponseEntity<String> b11(@RequestParam String q) {
    return ResponseEntity.ok("hi " + q);                                    // ok
  }
  @GetMapping("/b12")
  public ResponseEntity<?> b12(@RequestParam String q) {
    return ResponseEntity.badRequest().body("no " + q);                     // XSS
  }
  @GetMapping("/b13")
  public ResponseEntity<?> b13(@RequestParam String q) {
    return ResponseEntity.status(400)
        .contentType(MediaType.IMAGE_JPEG)
        .body(q.getBytes());                                                // ok
  }
  @GetMapping("/b14")
  public void b14(@RequestParam String q, HttpServletResponse response) throws IOException {
    response.setContentType("application/json");
    response.getWriter().write("{\\"q\\":\\"" + q + "\\"}");                // ok
  }
  @GetMapping("/b15")
  public void b15(@RequestParam String q, HttpServletResponse response) throws IOException {
    response.getWriter().write("<p>" + q);                                  // XSS
  }
  @GetMapping("/b16")
  public void b16(@RequestParam String q, HttpServletResponse response) throws IOException {
    if (q.length() > 5) response.setContentType("application/json");
    response.getWriter().write("<p>" + q);                                  // XSS
  }
  @GetMapping("/b17")
  public void b17(@RequestParam String q, HttpServletResponse response) throws IOException {
    if (q.length() > 5) {
      response.setContentType("application/json");
      response.getWriter().write("<p>" + q);                                // ok
    }
  }
  @GetMapping("/b18")
  public void b18(@RequestParam String q, HttpServletResponse response) throws IOException {
    response.setContentType(MediaType.APPLICATION_XHTML_XML_VALUE);
    response.getWriter().write("<p>" + q);                                  // XSS
  }
}
'''

EXPRESS = '''const express = require('express');
const app = express();
app.get('/c1', (req, res) => {
  res.send({ q: req.query.q });                                             // ok
});
app.get('/c2', (req, res) => {
  res.send('<b>' + req.query.q);                                            // XSS
});
app.get('/c3', (req, res) => {
  const out = { q: req.query.q };
  res.send(out);                                                            // ok
});
app.get('/c5', async (req, res) => {
  const rows = await User.find({ name: req.query.q });
  res.send(rows);                                                           // ok
});
app.get('/c6', (req, res) => {
  res.write(`data: ${JSON.stringify({ q: req.query.q })}\\n\\n`);           // ok
});
app.get('/c7', (req, res) => {
  res.send(`<script>var d = ${JSON.stringify({ q: req.query.q })}</script>`);     // XSS
});
app.get('/c8', (req, res) => {
  res.end(JSON.stringify({ q: req.query.q }));                              // ok
});
app.get('/c9', (req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('hi ' + req.query.q);                                             // ok
});
app.get('/c10', (req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end('hi ' + req.query.q);                                             // XSS
});
app.get('/c11', (req, res) => {
  res.status(401).send(res.__('Wrong answer'));                             // ok
});
app.get('/c12', (req, res) => {
  res.status(401).send(res.__('Hello %s', req.query.q));                    // XSS
});
app.use('/c13', (req, res, next) => { res.locals.message = req.query.m; res.locals.title = config.title; next(); });
app.get('/c13', (req, res) => {
  res.send(res.locals.message);                                             // XSS
});
app.get('/c13t', (req, res) => {
  res.send(res.locals.title);                                               // ok
});
app.get('/c14', (req, res) => {
  let out = 'none';
  if (req.query.q) out = { q: req.query.q };
  res.send(out);                                                            // ok
});
app.get('/c15', (req, res) => {
  res.status(404).send('Not found: ' + req.path);                           // XSS
});
app.get('/c16', (req, res) => {
  res.type('json').send(req.query.q);                                       // ok
});
app.get('/c17', (req, res) => {
  res.status(200)
    .set('Content-Type', 'text/plain')
    .send(req.query.q);                                                     // ok
});
app.get('/c18', (req, res) => {
  res.type('application/javascript').send(req.query.callback + '(1)');      // XSS
});
app.get('/c19', (req, res) => {
  fetch('/x').then((res) => { document.write(res.name(req.query.q)); });
  res.send('ok');                                                           // ok
});
'''

PHP = '''<?php
function plain() {
  header('Content-Type: application/json; charset=utf-8');
  echo '{"q":"' . $_GET['q'] . '"}';                                        // ok
}
function page() {
  header('Content-Type: text/html; charset=utf-8');
  echo '<p>' . $_GET['q'];                                                  // XSS
}
function jsonp() {
  header('Content-Type: application/json');
  echo $_GET['callback'] . '({})';                                          // XSS
}
plain(); page(); jsonp();
'''

FILES = {"spring/src/main/java/a/Web.java": SPRING, "spring/src/main/java/a/Svc.java": '''package a;
@Service
public class Svc {
  public Dto make(String q) { return new Dto(q); }
  public String html(String q) { return "<i>" + q; }
}
''', "spring/src/main/java/a/Dto.java": '''package a;
public class Dto { private String q; public Dto(String q) { this.q = q; } public String getQ() { return q; } }
''', "node/app.js": EXPRESS, "node/package.json": '{"name": "n", "dependencies": {"express": "4"}}', "php/index.php": PHP}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="body_") as td:
        src, out = Path(td) / "src", Path(td) / "out"
        want = {}
        for rel, text in FILES.items():
            p = src / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            for n, line in enumerate(text.split("\n"), 1):
                for mark in ("XSS", "ok"):
                    if line.rstrip().endswith("// " + mark):
                        want[(rel, n)] = mark
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "CA_NO_HISTORY": "1"}
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(src), "--out", str(out), "--workers", "1"], capture_output=True, env=env, cwd=ROOT)
        if r.returncode:
            print(r.stderr.decode("utf-8", "replace")[-3000:])
            return 1
        got = {(s["repo"] + "/" + s["file"], s["line"]) for f in json.loads((out / "findings.json").read_text(encoding="utf-8")) if (s := f["sink"])["cat"] == "XSS" and f["verdict"] != "SANITIZED"}
    bad = [(k, v) for k, v in want.items() if (k in got) != (v == "XSS")]
    for (rel, n), v in bad:
        print(f"  ✘ {rel}:{n} 바란 것 {v} | {FILES[rel].split(chr(10))[n - 1].strip()[:110]}")
    print(f"응답 본문: {len(want)}곳 가운데 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
