"""분석이 끝나지 않거나 갑자기 느려지는 모양의 코드도 제시간에 끝나는가.

  ring    한 줄에 겹쳐 쓴 같은 이름의 함수: 서로를 감싸는 것으로 적혀 바깥 함수를 찾는 일이 끝나지 않았다 (imported.Imported.hidden)
  chain   함수마다 다음 함수를 두 번 부르고 그 값을 돌려준다: 돌려주는 값을 따라가면 갈래가 2^n 으로 는다 (trace._return_sources)
  embed   서로를 끼워 넣은 구조체 여럿: 어떤 인터페이스를 채우는지 볼 때 갈래가 늘어난다 (golang.GoNames.fitting)
  globals 한 화면이 끼워 넣는 PHP 파일들이 같은 전역 변수들을 서로 고쳐 쓴다: 같은 자리를 거쳐 온 길마다 다시 물었다 (trace._left_there)
  query   q = q.filter(…) 를 여러 번 덧붙이는 함수: 그 이름에 담은 것을 물을 때마다 앞에 담은 것까지 다시 풀었다. 다섯 번에 1분이 넘었다 (whose.View._local)
표본은 이 시험을 위해 지어낸 것이다. 한 표본에 넉넉히 LIMIT 초를 준다 (느린 컴퓨터에서도 보통 10초 안에 끝난다).

  python tests/endless_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
LIMIT = 90
N = 40
RING = {
    "web/package.json": '{"name": "web", "dependencies": {"express": "4.19.2"}}',
    "web/svc.js": "exports.save = (v) => require('fs').writeFileSync(v, '1');\n",
    "web/app.js": """const express = require('express');
const svc = require('./svc');
const app = express();
const jobs = { run(q) { return { run: (z) => { svc.save(z); far.save(z); } }; } };
app.get('/x', (req, res) => { jobs.run(req.query.q).run(req.query.w); svc.save(req.query.n); res.send('ok'); });
app.listen(3000);
""",
    "panel/composer.json": '{"require": {"laravel/framework": "^10.0"}}',
    "panel/routes/web.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/pages', [\\App\\Pages::class, 'table']);\n",
    "panel/app/Pages.php": """<?php
namespace App;

class Pages
{
    public function table($table)
    {
        return $table->actions([
            Action::make('send')->action(function ($rows) { return collect($rows)->each(fn ($row) => $mailer->send($row->email)); }),
            Action::make('drop')->action(fn ($rows) => $rows->each(fn ($row) => $store->drop($row))),
        ]);
    }
}
""",
}
CHAIN = {
    "shop/package.json": '{"name": "shop", "dependencies": {"express": "4.19.2"}}',
    "shop/app.js": "const express = require('express');\nconst { exec } = require('child_process');\nconst app = express();\n"
    + "".join(f"function f{i}(req) {{ const a = f{i + 1}(req); const b = f{i + 1}(req); return a + b; }}\n" for i in range(N))
    + f"function f{N}(req) {{ return req.query.cmd; }}\n"
    + "app.get('/run', (req, res) => { const c = f0(req); exec(c); res.send('ok'); });\napp.listen(3000);\n",
    "py/requirements.txt": "flask\n",
    "py/app.py": "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n\n"
    + "".join(f"def g{i}():\n    a = g{i + 1}()\n    b = g{i + 1}()\n    return a + b\n\n\n" for i in range(N))
    + f"def g{N}():\n    return request.args['cmd']\n\n\n@app.route('/run')\ndef run():\n    os.system(g0())\n    os.system(g{N - 1}())\n    return 'ok'\n",
}
EMBED = {
    "gw/go.mod": "module gw\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
    "gw/main.go": """package main

import (
	"os/exec"

	"github.com/gin-gonic/gin"
)

type Runner interface {
	Run(cmd string) error
	Stop() error
	Name() string
}

"""
    + "".join(f"type T{i} struct {{\n" + "".join(f"\t*T{j}\n" for j in range(14) if j != i) + f"}}\n\nfunc (t *T{i}) Name() string {{ return \"{i}\" }}\n\n" for i in range(14))
    + """type Real struct{ *T0 }

func (r *Real) Run(cmd string) error { return exec.Command("sh", "-c", cmd).Run() }
func (r *Real) Stop() error          { return nil }

type API struct{ r Runner }

func (a *API) Do(c *gin.Context) {
	a.r.Run(c.Query("cmd"))
	c.String(200, "ok")
}

func main() {
	a := &API{r: &Real{}}
	e := gin.Default()
	e.GET("/do", a.Do)
	e.Run(":8080")
}
""",
}
_VARS = ("where", "sort", "size", "name")
GLOBALS = {
    "panel/composer.json": '{"require": {"php": ">=7.4"}}',
    "panel/index.php": "<?php\n$db = mysqli_connect('localhost', 'u', 'p', 'd');\n$where = $_GET['q'];\n" + "".join(f"include 'page{i}.php';\n" for i in range(6)),
    **{f"panel/page{i}.php": "<?php\n" + "".join(f"${v} = trim(${_VARS[(j + 1 + i) % 4]}) . ' ' . ${_VARS[(j + 2 + i) % 4]};\n" for j, v in enumerate(_VARS))
       + f"$rows = mysqli_query($db, \"SELECT * FROM t{i} WHERE \" . ${_VARS[i % 4]});\n" for i in range(6)},
}
QUERY = {
    "notes/requirements.txt": "fastapi\nsqlalchemy\n",
    "notes/app.py": "import os\nfrom fastapi import Depends, FastAPI, HTTPException\nfrom .db import Note, current_user, session\napp = FastAPI()\n\n\n"
    "@app.get('/notes/{note_id}/{tag_id}')\ndef notes(note_id: int, tag_id: int, tags: str, far: bool = False, user=Depends(current_user), db=Depends(session)):\n    q = db.query(Note)\n"
    + "".join(f"    q = q.filter(Note.a{i} == note_id, Note.b{i}.in_(tags)).order_by(Note.c{i})\n    if far:\n        q = q.join(Tag{i}, Tag{i}.id == note_id).filter(Tag{i}.x == tag_id)\n" for i in range(N))
    + "    note = q.filter(Note.id == note_id).first()\n    if note.owner_id != user.id and not q.filter(Note.shared == tag_id).count():\n        raise HTTPException(403)\n    os.system(tags)\n    return note\n",
    "sheets/package.json": '{"name": "sheets", "dependencies": {"express": "4.19.2", "knex": "3.1.0"}}',
    "sheets/app.js": "const express = require('express');\nconst { exec } = require('child_process');\nconst db = require('knex')({ client: 'pg' });\nconst app = express();\n"
    "app.get('/sheets/:id', async (req, res) => {\n  let q = db('sheets').where({ id: req.params.id });\n"
    + "".join(f"  if (req.query.f{i}) q = q.where('c{i}', req.query.f{i}).orWhere('d{i}', req.params.id);\n" for i in range(N))
    + "  const sheet = await q.first();\n  if (sheet.owner_id !== req.user.id) return res.sendStatus(403);\n  exec(req.query.cmd);\n  res.json(sheet);\n});\napp.listen(3000);\n",
}
# 표본: (파일, 그래도 나와야 할 흐름의 저장소)
CASES = {"query": (QUERY, {"notes", "sheets"}), "ring": (RING, set()), "chain": (CHAIN, {"shop", "py"}), "embed": (EMBED, {"gw"}), "globals": (GLOBALS, {"panel"})}


def main() -> int:
    bad, told = [], []
    for name, (files, want) in CASES.items():
        td = tmpdir.make(f"ca_endless_{name}_")
        for rel, text in files.items():
            p = td / "src" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        t = time.time()
        try:
            r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "1"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=LIMIT)
        except subprocess.TimeoutExpired:
            bad.append(f"{name}: {LIMIT}초 안에 끝나지 않음")
            continue
        told.append(f"{name} {time.time() - t:.0f}초")
        if r.returncode or "Traceback" in r.stdout + r.stderr:
            bad.append(f"{name}: 오류로 끝남\n{(r.stdout + r.stderr)[-1200:]}")
            continue
        rows = json.loads((td / "o" / "candidates.json").read_text(encoding="utf-8"))
        got = {c["repo"] for c in rows if c["type"] == "INJECTION" and c["cat"] in ("CMDI", "SQLI")}
        if want - got:
            bad.append(f"{name}: 끝은 났는데 흐름을 놓침 {sorted(want - got)}")
    print("\n".join(bad))
    print(f"느려지는 모양 {len(CASES)}가지 ({' · '.join(told)}), 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
