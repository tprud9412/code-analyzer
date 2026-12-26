"""보낸 값이 요청의 서버 이름을 바꾸는가, 정해진 서버 안의 경로만 바꾸는가 (analyzer/code/outgoing.py · trace.py).

  서버를 바꿀 수 있어야 SSRF 다. 경로만 바꾸는 것은 참고 목록으로 간다. 표본은 이 시험을 위해 지어낸 것이다.

  python tests/outgoing_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")
from analyzer.code.outgoing import chopped, heads, shut

CASES = [
    ("javascript", "`${base}/users/${id}`", ["base"]), ("javascript", "'https://api.x.com/v1/' + id", []), ("javascript", "'https://' + host + '/v1'", ["host"]),
    ("javascript", "base + path", ["base", "path"]), ("typescript", "`https://api.x.com${path}`", ["path"]), ("typescript", "`https://${shop}.myshopify.com/admin/${id}`", ["shop"]),
    ("javascript", "'/api/users/' + id", []), ("javascript", "url", ["url"]), ("javascript", "req.body.url", ["req.body.url"]), ("javascript", "'//' + host + '/x'", ["host"]),
    ("javascript", "`${proto}://${host}/x/${id}`", ["proto", "host"]), ("javascript", "`${base}:${port}/x`", ["base", "port"]), ("javascript", "new URL('/x/' + id, base)", ["base"]),
    ("javascript", "new URL(path, base)", ["base", "path"]), ("typescript", "new URL(`/x/${id}`, this.base).toString()", ["this.base"]), ("javascript", "new URL(req.query.u)", ["req.query.u"]),
    ("javascript", "prod ? 'https://a.com/' + id : 'https://b.com/' + id", []), ("javascript", "prod ? base + '/' + id : other", ["base", "other"]), ("javascript", "opts.url || 'https://a.com/x'", ["opts.url"]),
    ("javascript", "{ url: `${base}/x/${id}`, method: 'POST', data: req.body }", ["base"]), ("javascript", "{ method: 'GET', url }", ["url"]), ("javascript", "{ ...opts, method: 'GET' }", ["opts"]),
    ("javascript", "{ host: 'api.x.com', path: '/a/' + id }", []), ("typescript", "`${this.getUrl()}/x/${id}`", ["this.getUrl()"]), ("javascript", "buildUrl(id)", ["buildUrl(id)"]),
    ("javascript", "util.format('%s/x/%s', base, id)", ["base"]), ("javascript", "base.replace(/x/, '') + '/a/' + id", ["base.replace(/x/, '')"]), ("javascript", "[base, 'x', id].join('/')", ["base"]),
    ("javascript", "base.concat('/x/', id)", ["base"]), ("javascript", "`${base}${path.startsWith('/') ? '' : '/'}${path}`", ["base"]), ("javascript", "url.startsWith('/') ? base + url : url", ["base", "url", "url"]),
    ("javascript", "new Request(url, { headers })", ["url"]), ("javascript", "webhook.create(url)", ["webhook.create(url)"]), ("javascript", "`${base}/users/${id", ["base"]), ("javascript", "'https://a.com/x", []),
    ("javascript", "TARGET_HOST + req.url", ["TARGET_HOST"]), ("javascript", "new URL(req.url, base)", ["base", "req.url"]), ("go", "base + c.Request.URL.String()", ["base"]),
    ("python", "f'{base}{request.path}'", ["base"]), ("python", "f'{base}{path}'", ["base", "path"]),
    # 길어서 뒤가 잘린 글: 서버 이름이 그 앞에서 끝났을 때만 답한다
    ("javascript", "`https://${ho", None), ("javascript", "`https://${host}", None), ("javascript", "new URL(req.query.u", None), ("javascript", "new URL(`/a/${id}`", None),
    ("javascript", "new URL(`/a/${id}`, bas", None), ("javascript", "new URL(\n `${base()}/a/${id}/b`\n  ", ["base()"]), ("javascript", "axios({ url: '/x', ", None),
    ("javascript", "ok ? `https://a/${x}` : `https://${y", None), ("java", "String.format(\"https://%s/x\"", None), ("java", "String.format(\"https://%s/x\", ho", None),
    ("java", "String.format(\"https://a.com/%s/x\"", []), ("python", "urljoin(base, ", None), ("python", "urljoin(\"https://a.com\", pa", None),
    ("python", "f\"{base}/x/{id}\"", ["base"]), ("python", "f'https://{host}:{port}/x'", ["host", "port"]), ("python", "base + '/x/' + str(id)", ["base"]), ("python", "'%s/x/%s' % (base, id)", ["base"]),
    ("python", "'{}/x/{}'.format(base, id)", ["base"]), ("python", "urljoin(base, path)", ["base", "path"]), ("python", "urljoin(BASE, f'/x/{id}')", ["BASE"]), ("python", "a if x else b + '/c' + d", ["a", "b"]),
    ("python", "'https://h/x?u=%s' % q", []), ("python", "f\"{self.base_url}/api/{name}\"", ["self.base_url"]), ("python", "'https://h/x/{id}'.replace('{id}', id)", []),
    ("python", "request.args.get('url')", ["request.args.get('url')"]), ("python", "'/'.join([base, 'x', id])", ["base"]),
    ("php", "$this->base . '/x/' . $id", ["$this->base"]), ("php", "\"{$this->base}/x/{$id}\"", ["$this->base"]), ("php", "\"$base/x/$id\"", ["$base"]), ("php", "'https://h.com/' . $q", []),
    ("php", "sprintf('%s/x/%s', $base, $id)", ["$base"]), ("php", "config('x.url') . '/a/' . $id", ["config('x.url')"]), ("php", "\"https://$host/x\"", ["$host"]), ("php", "\"$base$path\"", ["$base", "$path"]),
    ("php", "$request->input('url')", ["$request->input('url')"]), ("php", "$a ?: $b", ["$a", "$b"]),
    ("go", "fmt.Sprintf(\"%s/x/%s\", c.base, id)", ["c.base"]), ("go", "fmt.Sprintf(\"https://%s/x\", host)", ["host"]), ("go", "c.base + \"/x/\" + id", ["c.base"]), ("go", "fmt.Sprintf(\"https://h.io/x/%s\", id)", []),
    ("go", "url.JoinPath(base, id)", ["base"]), ("go", "u.JoinPath(\"x\", id)", ["u"]), ("go", "fmt.Sprintf(\"%s%s\", base, path)", ["base", "path"]),
    ("java", "baseUrl + \"/x/\" + id", ["baseUrl"]), ("java", "String.format(\"%s/x/%s\", baseUrl, id)", ["baseUrl"]), ("java", "URI.create(baseUrl + \"/x/\" + id)", ["baseUrl"]), ("java", "new URL(url)", ["url"]),
    ("java", "UriComponentsBuilder.fromHttpUrl(baseUrl).path(\"/x/\" + id).queryParam(\"q\", q).toUriString()", ["baseUrl"]), ("java", "UriComponentsBuilder.fromHttpUrl(url).toUriString()", ["url"]),
    ("java", "UriComponentsBuilder.newInstance().scheme(\"https\").host(host).path(p).build().toUri()", ["host"]), ("java", "\"%s/x\".formatted(base)", ["base"]), ("java", "new URL(ctx, spec)", ["ctx", "spec"]),
    ("java", "HttpRequest.newBuilder().uri(URI.create(url)).build()", ["url"]), ("java", "uri.toString()", ["uri"]),
    ("kotlin", "\"$base/x/$id\"", ["base"]), ("kotlin", "\"${cfg.base}/x/${id}\"", ["cfg.base"]), ("csharp", "$\"{_base}/x/{id}\"", ["_base"]), ("csharp", "string.Format(\"{0}/x/{1}\", _base, id)", ["_base"]),
    ("csharp", "new Uri(_base, rel)", ["_base", "rel"]), ("ruby", "\"#{base}/x/#{id}\"", ["base"]), ("ruby", "URI.parse(params[:url])", ["params[:url]"]), ("swift", "\"\\(base)/x/\\(id)\"", ["base"]),
]
SRC = {
    "js": {"package.json": '{"name":"js","dependencies":{"express":"4","axios":"1"}}', "app.js": """const express = require('express');
const axios = require('axios');
const { ask, askAny, build, V1, ROOT } = require('./lib');
const { Partner, Supplier, Trusted } = require('./client');
const app = express();
const BASE = 'https://api.partner.example/v1';
app.get('/bad/direct', async (req, res) => { const r = await axios.get(req.query.url); res.json(r.data.length); });
app.get('/bad/host', async (req, res) => { const r = await axios.get(`https://${req.query.shop}.shop.example/x`); res.json(r.data.length); });
app.get('/bad/tail', async (req, res) => { const r = await axios.get('https://api.partner.example' + req.query.path); res.json(r.data.length); });
app.get('/bad/variable', async (req, res) => { const target = req.query.url; const u = target + '/health'; const r = await axios.get(u); res.json(r.data.length); });
app.get('/bad/helper', async (req, res) => { res.json(await askAny(req.query.path)); });
app.get('/bad/resolve', async (req, res) => { const r = await axios.get(new URL(req.query.path, ROOT).toString()); res.json(r.data.length); });
app.get('/bad/options', async (req, res) => { const r = await axios.request({ method: 'GET', url: req.query.url }); res.json(r.data.length); });
app.get('/ok/path', async (req, res) => { const r = await axios.get(`https://api.partner.example/v1/${req.query.id}`); res.json(r.data.length); });
app.get('/ok/variable', async (req, res) => { const u = BASE + '/items/' + req.query.id; const r = await axios.get(u); res.json(r.data.length); });
app.get('/ok/closed', async (req, res) => { const r = await axios.get(BASE + req.query.id); res.json(r.data.length); });
app.get('/ok/helper', async (req, res) => { res.json(await ask('/items/' + req.query.id)); });
app.get('/ok/build', async (req, res) => { const r = await axios.get(build(req.query.id)); res.json(r.data.length); });
app.get('/ok/options', async (req, res) => { const r = await axios.request({ method: 'POST', url: `${ROOT}/x`, data: req.query.memo }); res.json(r.data.length); });
app.get('/bad/made', async (req, res) => { res.json(await new Partner(req.query.base).item(1)); });
app.get('/bad/made2', async (req, res) => { const p = new Supplier(req.query.base); res.json(await p.item(1)); });
app.get('/path/debug', async (req, res) => { const r = await axios.get(`${BASE}/debug/${req.query.path}`); res.json(r.data.length); });
app.get('/ok/relay', async (req, res) => { const r = await axios.get(BASE + req.path); res.json(r.data.length); });
app.get('/ok/made', async (req, res) => { res.json(await new Trusted(ROOT).item(req.query.id)); });
app.listen(3000);
""", "client.js": """const axios = require('axios');
class Partner { constructor(base) { this.base = base; } async item(id) { return (await axios.get(`${this.base}/items/${id}`)).data; } }
class Supplier { constructor(base) { this.base = base; } async item(id) { return (await axios.get(this.base + '/items/' + id)).data; } }
class Trusted { constructor(base) { this.base = base; } async item(id) { return (await axios.get(`${this.base}/items/${id}`)).data; } }
module.exports = { Partner, Supplier, Trusted };
""", "lib.js": """const axios = require('axios');
const ROOT = process.env.ROOT_URL;
async function ask(path) { return (await axios.get(`${ROOT}${path}`)).data; }
async function askAny(path) { return (await axios.get(`${ROOT}${path}`)).data; }
function build(id) { return `${ROOT}/items/${id}`; }
module.exports = { ask, askAny, build, ROOT };
"""},
    "py": {"requirements.txt": "flask\nrequests\n", "app.py": """import os
import httpx
import requests
from flask import Flask, request
app = Flask(__name__)
BASE = os.environ["PARTNER"]

class Client:
    def __init__(self, base):
        self.base = base
    def item(self, no):
        return requests.get(f"{self.base}/items/{no}").json()

@app.get("/bad/direct")
def bad_direct():
    return requests.get(request.args.get("url")).text[:3]

@app.get("/bad/client")
def bad_client():
    return Client(request.args.get("base")).item("1")

@app.get("/path/tool/<path:path>")
def tool(path):
    return requests.get(f"{BASE}/debug/{path}").text[:3]

@app.get("/path/early")
def early():
    with httpx.Client(base_url=BASE, verify=False) as client:
        return client.get(f"/debug/{request.args['path']}").text[:3]

@app.get("/bad/chopped")
def bad_chopped():
    u = "https://a.example/" + request.args["u"]
    rest = u[18:]
    return requests.get(rest).text[:3]

@app.get("/ok/chopped")
def ok_chopped():
    u = "https://a.example/" + request.args["u"]
    front = u[:60]
    return requests.get(front).text[:3]

@app.get("/ok/path")
def ok_path():
    return requests.get("%s/items/%s" % (BASE, request.args.get("no"))).text[:3]

@app.get("/ok/client")
def ok_client():
    return Client(BASE).item(request.args.get("no"))
"""},
    "php": {"composer.json": '{"require":{"guzzlehttp/guzzle":"7"}}', "bad.php": "<?php\n$client = new GuzzleHttp\\Client();\n$r = $client->get('https://' . $_GET['h'] . '/x');\necho strlen($r);\n",
            "ok.php": "<?php\n$client = new GuzzleHttp\\Client();\n$base = getenv('PARTNER');\n$r = $client->get($base . '/items/' . $_GET['no']);\necho strlen($r);\n"},
    "java": {"pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>", "src/main/java/a/C.java": """package a;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
@RestController
public class C {
  @org.springframework.beans.factory.annotation.Value("${partner}") private String base;
  private final RestTemplate rest = new RestTemplate();
  @GetMapping("/bad/direct") public String bad(@RequestParam String url) { return rest.getForObject(url, String.class).substring(0, 3); }
  @GetMapping("/ok/path") public String ok(@RequestParam String no) { return rest.getForObject(base + "/items/" + no, String.class).substring(0, 3); }
  @GetMapping("/ok/variable") public String ok2(@RequestParam String no) { String u = String.format("%s/items/%s", base, no); return rest.getForObject(u, String.class).substring(0, 3); }
}
"""},
    "go": {"go.mod": "module g\ngo 1.21\n", "main.go": """package main
import ("fmt"; "net/http"; "os")
var base = os.Getenv("PARTNER")
func bad(w http.ResponseWriter, r *http.Request) { resp, _ := http.Get(r.URL.Query().Get("url")); fmt.Fprint(w, resp.StatusCode) }
func ok(w http.ResponseWriter, r *http.Request) { u := fmt.Sprintf("%s/items/%s", base, r.URL.Query().Get("no")); resp, _ := http.Get(u); fmt.Fprint(w, resp.StatusCode) }
func main() {
	http.HandleFunc("/bad/direct", bad)
	http.HandleFunc("/ok/path", ok)
	http.ListenAndServe(":8080", nil)
}
"""},
}
BAD = {"js": 9, "py": 3, "php": 1, "java": 1, "go": 1}
WHOLE = {"js": 1, "py": 2}                                    # 서버는 정해져 있지만 경로를 통째로 고르는 곳 (/path/…): 한 단계 낮춰 함께 보여 준다


def main() -> int:
    bad = [f"{lang} {t}: {got} (맞는 답 {want})" for lang, t, want in CASES if (got := heads(t, lang)) != want]
    known = {"V1": "https://a.example/v1", "ROOT": "https://a.example"}.get
    bad += [f"{t}: {got} (맞는 답 {want})" for t, want in (("V1 + path", []), ("ROOT + path", ["path"])) if (got := heads(t, "javascript", known)) != want]
    bad += [f"끝났는가 {t}" for t, want in (("'https://a.example/x?'", True), ("base", False), ("`${base}/x`", True)) if shut(t, "javascript") != want]
    for name, t, want in (("v", "v[4:-17]", True), ("v", "v[:40]", False), ("v", "v[0:40]", False), ("$v", "substr($v, 4)", True), ("$v", "substr($v, 0, 9)", False), ("v", "v.substring(4)", True),
                          ("v", "v.slice(0, 9)", False), ("v", "v['a:b']", False), ("v", "v[0]", False), ("v", "rev[1:] + v", False), ("v", "v[2..]", True)):
        if chopped(name, t) != want:
            bad.append(f"앞을 잘라 냈는가 {t}: {not want} (맞는 답 {want})")
    td = tmpdir.make("ca_out_")
    for name, files in SRC.items():
        for rel, text in files.items():
            p = td / "src" / name / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    rows = {f: [c for c in json.loads((td / "o" / f).read_text(encoding="utf-8")) if c.get("cat") in ("SSRF", "REQ_PATH")] for f in ("candidates.json", "candidates_low.json")}
    at = {}
    for f, cs in rows.items():
        for c in cs:
            where = [c["repo"] + "/" + c["file"] + ":" + str(c["line"])] + [f"{e.get('repo')}/{e.get('file')}:{e.get('line')}" for e in c["evidence"]]
            at.setdefault((c["repo"], c["cat"], f), []).append((c, where))
    for repo, n in BAD.items():
        whole = [c for c, _ in at.get((repo, "SSRF", "candidates.json"), []) if "경로를 보낸 쪽이 통째로" in c["evidence"][0]["detail"]]
        if len(whole) != WHOLE.get(repo, 0) or any(c["priority"] != "P2" or "/path/" not in " ".join(e.get("code") or "" for e in c["evidence"]) for c in whole):
            bad.append(f"{repo}: 경로를 통째로 고르는 요청 {[(c['line'], c['priority']) for c in whole]} (맞는 답 {WHOLE.get(repo, 0)}건, P2)")
        n += len(whole)
        said = "\n".join(e.get("code") or "" for c, _ in at.get((repo, "SSRF", "candidates.json"), []) for e in c["evidence"])
        got = len(at.get((repo, "SSRF", "candidates.json"), []))
        if got != n:
            bad.append(f"{repo}: SSRF {got}건 (맞는 답 {n}): {[(c['file'], c['line']) for c, _ in at.get((repo, 'SSRF', 'candidates.json'), [])]}")
        if "/ok/" in said:
            bad.append(f"{repo}: 서버가 정해진 요청을 SSRF 로 봤다: {[l for l in said.splitlines() if '/ok/' in l][:3]}")
        if not at.get((repo, "REQ_PATH", "candidates_low.json")):
            bad.append(f"{repo}: 경로만 바꾸는 요청이 참고 목록에 없다")
    print("\n".join(bad))
    print(f"요청의 서버를 정하는 부분: 식 {len(CASES) + 5}개 · 표본 {sum(BAD.values())}곳, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
