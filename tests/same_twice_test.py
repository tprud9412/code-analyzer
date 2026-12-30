"""같은 소스를 두 번 분석하면 결과 파일이 글자까지 같은가.

1. 파이썬의 set 은 실행할 때마다 순서가 다르다. set 을 그대로 훑어 목록을 만들면 요청 예시의 칸 순서나 근거 줄이 실행마다 바뀌고,
   목록을 앞에서 몇 개만 남기는 곳에서는 내용까지 달라진다. 순서를 정하는 씨앗을 달리해 돌린 결과를 서로 비교한다.
   함께 일하는 일꾼의 수, 폴더를 읽는 차례(윈도우는 이름순이지만 맥과 리눅스는 아니다)도 돌릴 때마다 달리한다.
2. 같은 결과 폴더에 다시 돌리면 중간 저장을 쓴다. 메모리에만 두고 저장하지 않은 것은 이때 사라진다. 절반쯤 하다가 멈춘 것처럼 만든 뒤에도 이어서 돌려 본다.
3. 추적과 판정은 그래프를 고치지 않아야 한다. 고친 것은 저장해 둔 그래프에 없으므로 이어서 돌리면 결과가 달라진다. 끝난 뒤의 그래프를 저장해 둔 것과 칸마다 견준다.

표본은 이 시험을 위해 지어낸 것이다.

  python tests/same_twice_test.py
"""
from __future__ import annotations

import json
import os
import pickle
import re
import sqlite3
import subprocess
import sys

import tmpdir

ROOT = tmpdir.Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")

FIELDS = ("email", "phone", "timezone", "nickname", "address", "memo", "locale", "gender", "birth", "company")
SRC = {
    "py/requirements.txt": "flask\nmcp\n",
    "py/app.py": """import os, subprocess
from flask import Flask, request, session, abort, jsonify
from db import db, User
app = Flask(__name__)


@app.before_request
def gate():
    if request.path in OPEN_PATHS or request.path.startswith("/static"):
        return None
    if not session.get("uid"):
        abort(401)


@app.route("/enrol", methods=["POST"])
def enrol():
    f = request.get_json()
""" + "".join(f"    {n} = f.get('{n}')\n" for n in FIELDS) + """    db.execute("INSERT INTO people VALUES ('%s','%s')" % (email, phone))
    return jsonify(ok=True)


@app.route("/user/<int:uid>/<int:order_id>/<int:team_id>")
def show(uid, order_id, team_id):
    return jsonify(User.query.get(uid).to_dict())


@app.route("/run")
def run_it():
    subprocess.run(request.args["cmd"], shell=True)
    return open(os.path.join("/data", request.args["name"])).read()
""",
    # 근거 하나를 '처음 찾은 것' 으로 적는 곳: 모든 주소에 여는 파일이 여섯 개
    "near/requirements.txt": "flask\n",
    "near/app.py": """from flask import Flask, request, abort
app = Flask(__name__)


@app.before_request
def only_here():
    if request.headers.get("Host", "").split(":")[0] not in ("localhost", "127.0.0.1"):
        abort(403)


@app.post("/wipe")
def wipe():
    store.clear()
    return "ok"
""",
    **{f"near/{n}/run.py": 'from app import app\napp.run(host="0.0.0.0", port=8000)\n' for n in ("one", "two", "three", "four", "five", "six")},
    "js/package.json": '{"name": "shop", "dependencies": {"express": "4", "mongoose": "8", "openai": "4"}}\n',
    "js/app.js": """const express = require("express"); const cp = require("child_process");
const app = express(); app.use(express.json());
const { Order } = require("./models");
function login(req, res, next) { if (!req.session.user) return res.sendStatus(401); next(); }
app.post("/orders", login, async (req, res) => {
  const { """ + ", ".join(FIELDS) + """ } = req.body;
  const o = await Order.create({ """ + ", ".join(FIELDS) + """ });
  res.json(o);
});
app.get("/orders/:id", login, async (req, res) => res.json(await Order.findById(req.params.id)));
app.post("/pay", login, async (req, res) => {
  const user = await User.findById(req.session.user);
  if (user.balance >= req.body.amount) { user.balance -= req.body.amount; await user.save(); }
  res.redirect(req.query.next);
});
const prefs = {};
app.post("/prefs", login, (req, res) => { prefs[req.body.group][req.body.key] = req.body.value; res.json(prefs); });
app.get("/ping", (req, res) => cp.exec("ping " + req.query.host, (e, out) => res.send("<b>" + req.query.host + "</b>" + out)));
app.listen(3000);
""",
    "java/pom.xml": "<project><artifactId>shop</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>\n",
    "java/src/main/java/a/OrderController.java": """package a;
@RestController
public class OrderController {
    @Autowired JdbcTemplate jdbc;
    @Autowired RestTemplate rest;
    @PostMapping("/coupon/use")
    public String use(@RequestBody Map<String, String> body, HttpServletRequest req) {
""" + "".join(f'        String {n} = body.get("{n}");\n' for n in FIELDS) + """        jdbc.update("update coupon set used = 1 where code = '" + memo + "' and owner = '" + email + "'");
        return jdbc.queryForObject("select name from t where id = " + req.getParameter("id"), String.class);
    }
    @GetMapping("/stock")
    public String stock(@RequestParam String code) { return rest.getForObject("https://stock.example.com/items/" + code, String.class); }
    @GetMapping("/file")
    public byte[] file(@RequestParam String name) throws Exception { return Files.readAllBytes(Paths.get("/data/" + name)); }
}
""",
    "java/src/main/java/a/SheetReader.java": """package a;
public class SheetReader {
    public Document read(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        return f.newDocumentBuilder().parse(in);
    }
}
""",
    "java/src/main/java/a/Menu.java": """package a;
public class Menu {
    void load() throws Exception {
        InputStream in = Menu.class.getResourceAsStream("/menu.xml");
        new SheetReader().read(in);
    }
}
""",
    "php/composer.json": '{"name": "a/b"}\n',
    "php/view.php": """<?php
""" + "".join(f"$x_{n} = $_POST['{n}'];\n" for n in FIELDS) + """$db->query("SELECT * FROM t WHERE a = '$x_email' AND b = '$x_phone'");
echo "<p>" . $x_nickname . "</p>"; include $_GET['page'];
""",
    "go/go.mod": "module shop\n\ngo 1.22\n",
    "go/main.go": """package main

import (
	"database/sql"
	"net/http"
	"os/exec"
)

var db *sql.DB

func show(w http.ResponseWriter, r *http.Request) {
	id, kind, sort := r.FormValue("id"), r.FormValue("kind"), r.FormValue("sort")
	db.Query("SELECT * FROM t WHERE id = " + id + " AND kind = '" + kind + "' ORDER BY " + sort)
	exec.Command("sh", "-c", "convert "+r.FormValue("file")).Run()
	http.Redirect(w, r, r.FormValue("next"), 302)
}

func main() {
	http.HandleFunc("/show", show)
	http.ListenAndServe(":8080", nil)
}
""",
}
# 감싸서 내보낸 주소: 한 파일의 네 가지를 늘 같은 차례로 적어야 한다. handler 라는 함수가 많아 부르는 곳을 잇지 못하는 것도 늘 같은 수라야 한다
SRC["next/package.json"] = '{"name": "web", "dependencies": {"next": "15", "@prisma/client": "6"}}\n'
SRC["next/lib/wrap.ts"] = """import { getSession } from "./session";
export const withAuth = (params) => {
  const { handler } = params;
  return async (req, props): Promise<Response> => {
    if (!(await getSession(req))) return Response.json({ error: "login" }, { status: 401 });
    const result = await other.handler({ req, props });
    return result.response;
  };
};
"""
for _n in ("notes", "files"):
    SRC[f"next/app/api/{_n}/[id]/route.ts"] = 'import { withAuth } from "@/lib/wrap";\nimport { db } from "@/lib/db";\n' + "".join(f"""
export const {verb} = withAuth({{
  handler: async ({{ req, props }}) => {{
    const {{ id }} = await props.params;
    return {{ response: Response.json(await db.{_n}.{what}) }};
  }},
}});
""" for verb, what in (("GET", "findUnique({ where: { id } })"), ("POST", "create({ data: await req.json() })"), ("PUT", "update({ where: { id }, data: await req.json() })"),
                       ("DELETE", "delete({ where: { id } })")))
# 주소와 함수를 적은 문서가 여러 개: 폴더를 읽는 차례가 결과에 남기 쉬운 곳
SRC["spec/requirements.txt"] = "connexion\n"
SRC["spec/api.py"] = "import db\n" + "".join(f"\n\ndef get_{n}(item_id):\n    return db.one('select * from {n} where id = %s' % item_id)\n" for n in ("cats", "dogs", "birds", "fish"))
SRC.update({f"spec/{n}.yaml": f"openapi: 3.0.0\npaths:\n  /{n}/{{item_id}}:\n    get:\n      operationId: api.get_{n}\n" for n in ("cats", "dogs", "birds", "fish")})

# 서버가 채워 주는 인자: 판정하면서 알아낸 것을 그래프에 적으면 이어서 돌릴 때 사라진다
SRC["nest/package.json"] = '{"name": "memo", "dependencies": {"@nestjs/common": "11", "@nestjs/graphql": "13", "@prisma/client": "6"}}\n'
SRC["nest/src/me.decorator.ts"] = """import { createParamDecorator, ExecutionContext } from "@nestjs/common";
import { GqlExecutionContext } from "@nestjs/graphql";
export const Me = createParamDecorator((data: unknown, context: ExecutionContext) => GqlExecutionContext.create(context).getContext().req.user);
"""
SRC["nest/src/memo.resolver.ts"] = """import { Resolver, Query, Mutation, Args } from "@nestjs/graphql";
import { UseGuards } from "@nestjs/common";
import { GqlAuthGuard } from "./gql-auth.guard";
import { Me } from "./me.decorator";
@Resolver()
export class MemoResolver {
  constructor(private readonly prisma: PrismaService) {}
  @Query(() => Memo)
  @UseGuards(GqlAuthGuard)
  async memo(@Me() user: User, @Args("id") id: string) { return this.prisma.memo.findUnique({ where: { id } }); }
  @Mutation(() => Boolean)
  @UseGuards(GqlAuthGuard)
  async dropMemo(@Me() user: User, @Args("id") id: string) { await this.prisma.memo.delete({ where: { id } }); return true; }
}
"""

# 씨앗 → 일꾼 수. 마지막 것은 폴더를 읽는 차례도 흩트린다
SEEDS = {1: 1, 2: 3, 3: 1}
SHUFFLE = """import os, random
_r, _scan, _list = random.Random(5), os.scandir, os.listdir


class _Mixed:
    def __init__(self, it):
        with it:
            self.x = list(it)
        _r.shuffle(self.x)
        self.i = iter(self.x)

    def __iter__(self):
        return self

    def __next__(self):
        return next(self.i)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def close(self):
        pass


def _mixed(p="."):
    x = _list(p)
    _r.shuffle(x)
    return x


os.scandir, os.listdir = (lambda p=".": _Mixed(_scan(p))), _mixed
"""
SKIP = ("run.json", "hang_trace.txt")                        # 언제 돌렸는지를 적는 파일
STAMP = re.compile(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d")


def start(td, s: int):
    env = {**os.environ, "PYTHONHASHSEED": str(s), "PYTHONIOENCODING": "utf-8"}
    if s == 3:
        env["PYTHONPATH"] = str(td / "mix")
    return subprocess.Popen([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / f"o{s}"), "--name", "twice", "--workers", str(SEEDS[s])],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)


def shot(out) -> dict:
    """결과 폴더의 글 파일 전부. 폴더 이름과 돌린 시각만 가린다"""
    got = {}
    for p in sorted(out.rglob("*")):
        rel = p.relative_to(out).as_posix()
        if p.is_file() and p.suffix in (".json", ".jsonl", ".csv", ".md", ".sarif", ".js", ".html") and not rel.startswith("cache/") and rel not in SKIP:
            t = p.read_text(encoding="utf-8", errors="replace")
            for a in (str(out).replace("\\", "\\\\"), str(out), out.as_posix()):
                t = t.replace(a, "<out>")
            got[rel] = STAMP.sub("<시각>", t)
    return got


def done(td, s: int, run) -> tuple[dict, str]:
    text = run.communicate()[0].decode("utf-8", "replace")
    if run.returncode or "Traceback" in text or "판정을 돕는 함수가" in text:
        raise SystemExit(f"분석이 실패했다 (씨앗 {s}): {text[-1500:]}")
    return shot(td / f"o{s}"), text


def differ(what: str, a: dict, b: dict) -> list:
    out = []
    for f in sorted(a.keys() | b.keys()):
        if a.get(f) != b.get(f):
            x, y = a.get(f, "").splitlines(), b.get(f, "").splitlines()
            u, v = next(((p, q) for p, q in zip(x, y) if p != q), (f"{len(x)}줄", f"{len(y)}줄"))
            out.append(f"{what}: {f} 가 다르다\n    {u.strip()[:200]}\n    {v.strip()[:200]}")
    return out


def stop_halfway(out) -> None:
    """절반쯤 하다가 꺼진 분석처럼 만든다"""
    for f in ("trace_ckpt.sqlite", "logic_ckpt.sqlite"):
        con = sqlite3.connect(out / f)
        con.execute("DELETE FROM results WHERE rowid % 2 = 0")
        con.execute("DELETE FROM meta WHERE k <> 'sig'")
        con.commit()
        con.close()


def changed(a, b, at: str, out: set, deep: int = 0) -> None:
    """두 자료의 다른 칸 → 칸의 이름들"""
    if type(a) is not type(b):
        out.add(at)
    elif isinstance(a, dict):
        for k in a.keys() | b.keys():
            under = f"{at}.{k}" if deep and isinstance(k, str) and k.isidentifier() else at
            out.add(under) if k not in a or k not in b else changed(a[k], b[k], under, out, deep + 1)
    elif isinstance(a, (list, tuple)) and len(a) == len(b):
        for x, y in zip(a, b):
            changed(x, y, at, out, deep + 1)
    elif a != b and (isinstance(a, (list, tuple, set, frozenset, str, int, float, bool))):
        out.add(at)


def touched(src: str, out: str) -> int:
    """한 번 분석하고, 저장해 둔 그래프에 없는 고친 자리를 적는다"""
    sys.path.insert(0, str(ROOT))
    from analyzer.code import gsnap, run
    keep, got = gsnap.save_state, set()

    def look(to, g):
        with open(to / gsnap.SNAP, "rb") as fh:
            was = vars(pickle.load(fh))
        for k, v in vars(g).items():
            if k in was and k[0] != "_" and k != "dropped":   # _ 로 시작하는 것은 다시 만들 수 있는 색인, dropped 는 추적이 처음부터 다시 적는 목록
                changed(v, was[k], k, got)
        return keep(to, g)
    gsnap.save_state = look
    run.analyze(tmpdir.Path(src), tmpdir.Path(out), 1)
    print("고친 자리:", *sorted(got - {"sinks.detail", "sinks.sev", "sinks.lib_fallback"}))                # 위험한 자리의 설명은 저장분을 다시 읽을 때 잇는다 (trace_all)
    return 0


def unsorted() -> list:
    """폴더를 읽은 그대로 쓰는 자리: 윈도우에서는 늘 이름순이라 돌려 봐서는 모른다"""
    out = []
    for p in sorted((ROOT / "analyzer" / "code").glob("*.py")):
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            if any(w in code for w in (".glob(", ".rglob(", "os.listdir(", "os.scandir(")) and not any(w in code for w in ("sorted(", "any(", "sum(")) and not re.search(r"""["'][^"']*\.r?glob\(""", code):
                out.append(f"차례를 정하지 않고 폴더를 읽는다: {p.name}:{i} {line.strip()[:120]}")
    return out


def main() -> int:
    td, bad, n = tmpdir.make("ca_twice_"), unsorted(), 0
    (td / "mix").mkdir()
    (td / "mix" / "sitecustomize.py").write_text(SHUFFLE, encoding="utf-8")
    for rel, text in SRC.items():
        p = td / "src" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    runs = {s: start(td, s) for s in SEEDS}
    look = subprocess.Popen([sys.executable, __file__, "--touched", str(td / "src"), str(td / "look")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    got = {s: done(td, s, r)[0] for s, r in runs.items()}
    first = got[1]
    said = next((x for x in look.communicate()[0].decode("utf-8", "replace").splitlines()[::-1] if x.startswith("고친 자리:")), "")
    if said.strip() != "고친 자리:":
        bad.append(f"추적이나 판정이 그래프를 고친다 (이어서 돌리면 사라진다): {said.partition(':')[2] or '확인하지 못했다'}")
    bad += differ("씨앗 · 일꾼 수를 바꿔", first, got[2])
    bad += differ("씨앗 · 폴더를 읽는 차례를 바꿔", first, got[3])
    again, text = done(td, 1, start(td, 1))
    bad += differ("같은 폴더에 다시", first, again)
    if "저장된 최종 후보" not in text:
        bad.append("같은 폴더에 다시 돌렸는데 저장해 둔 것을 쓰지 않았다")
    stop_halfway(td / "o1")
    again, text = done(td, 1, start(td, 1))
    bad += differ("멈췄다가 이어서", first, again)
    if "이어서 진행" not in text:
        bad.append("멈춘 분석을 이어서 하지 않았다")
    rows = json.loads((td / "o1" / "candidates.json").read_text(encoding="utf-8"))
    n = len(rows)
    if not any("모든 네트워크 주소에 여는 줄" in f for c in rows for f in c["flags"]):
        bad.append("처음 찾은 근거를 적는 후보가 표본에서 나오지 않는다")
    for said in ("같은 레포의 오염 가젯 후보", "보호 설정 없는 파서로 파싱", "호스트 고정"):         # 추적하다가 덧붙이는 설명: 이어서 돌려도 화면의 코드 탐색에 똑같이 남아야 한다
        if said not in first["findings.json"]:
            bad.append(f"추적하며 덧붙이는 설명이 표본에서 나오지 않는다: {said}")
    if '"Me"' not in first["findings.json"] and "MemoResolver" not in first["entries.csv"] + first["candidates.json"]:
        bad.append("서버가 채워 주는 인자가 있는 주소가 표본에서 나오지 않는다")
    if n < 12 or first["entries.csv"].count(",nextjs,") != 8 or first["entries.csv"].count("/{item_id},") != 4 or "handler" not in first["unresolved_calls.csv"]:
        bad.append(f"표본이 비어 같아도 뜻이 없다: 후보 {n}개, 주소 {first['entries.csv'].count(chr(10))}개, 못 이은 부르기 {first['unresolved_calls.csv'].count(chr(10))}개")
    print("\n".join(bad))
    print(f"같은 소스를 {len(SEEDS)}번, 같은 폴더에 다시, 멈췄다가 이어서: 후보 {n}개, 파일 {len(first)}가지, 다른 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(touched(*sys.argv[2:4]) if sys.argv[1:2] == ["--touched"] else main())
