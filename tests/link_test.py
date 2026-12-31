"""호출이 맞는 함수로 이어지는가 — 가져온 서비스 객체 · 이름만 같은 다른 저장소의 클래스 · 라이브러리 객체의 메서드.

실행: python tests/link_test.py   (외부 접속 없음)"""
from __future__ import annotations

import contextlib
import io
import sys
from pathlib import Path

import tmpdir

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer.code import graph as G  # noqa: E402
from analyzer.inventory import scan_repo  # noqa: E402
from analyzer.repos import find_repos  # noqa: E402

BAD: list[str] = []


def build(files: dict[str, str]):
    root = tmpdir.make("ca_link_")
    for name, text in files.items():
        p = root / "src" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    src = (root / "src").resolve()
    repos = find_repos(src)
    with contextlib.redirect_stdout(io.StringIO()):
        facts = [Path(G.extract_repo(str(r), str(src), str(root / "cache"))) for r in repos]
        g = G.Graph(src, {r.relative_to(src).as_posix(): scan_repo(r, src) for r in repos})
        g.load(facts)
        g.build()
    return g


def links(g, caller: str) -> set[str]:
    """이름에 caller 가 든 함수에서 나가는 호출 → {'저장소/파일::함수'}"""
    out = set()
    for src, es in g.fwd.items():
        if caller in src:
            out |= {e["dst"].split("@")[0] for e in es if e["type"] == "call" and e.get("how") != "inline"}
    return out


def want(title: str, got: set[str], ends: list[str]) -> None:
    """got 이 정확히 ends 로 끝나는 것들뿐인가"""
    left = [e for e in ends if not any(x.endswith(e) for x in got)]
    more = [x for x in got if not any(x.endswith(e) for e in ends)]
    if left or more:
        BAD.append(title)
    print(("  맞음  " if not (left or more) else "  틀림  ") + title + (f"  | 빠짐 {left}" if left else "") + (f"  | 더 이음 {more}" if more else ""))


# ------------------------------------------------------------ 자바스크립트
SVC = "const db = require('../util/db');\nasync function findAll(q) { return db.query(q); }\nmodule.exports = { findAll };\n"
NODE = {
    "package.json": '{"name":"shop","dependencies":{"express":"4","axios":"1","zod":"^3.23.8"}}',
    "packages/zod/index.js": "module.exports = { version: 1 };\n",
    "src/util/plain.js": "function entries(v) { return v; }\nfunction object(v) { return v; }\nmodule.exports = { entries, object };\n",
    "src/util/alone.js": "function tidy(v) { return v; }\nfunction handy(v) { return v; }\nconst api = { handy };\nexport const go = (x) => tidy(x);\nexport default api;\n",
    "src/jobs/names.ts": "import { z } from 'zod';\nfunction viaZod(v) { return z.object(v); }\nfunction viaBuiltin(v) { return Object.entries(v); }\n"
                         "function viaAlone(job) { return job.tidy(1); }\nfunction viaHandy(job) { return job.handy(1); }\n",
    "src/util/db.js": "module.exports = { query: (s) => pool.query(s) };\n",
    **{f"src/services/{n}.service.js": SVC for n in ("user", "order", "coupon", "review", "event")},
    "src/services/point.service.js": "class PointService { async findAll(q) { return q; } }\nmodule.exports = new PointService();\n",
    "src/services/mail.service.ts": "export default {\n  async findAll(q: string) { return q; },\n};\n",
    "src/services/memo.service.ts": "export const other = { findAll: async (q: string) => 1 };\nexport const memoService = {\n  findAll: async (q: string) => q,\n};\n",
    "src/services/tag.service.ts": "export class TagService { async findAll(q: string) { return q; } }\nexport const tagService = new TagService();\nexport default tagService;\n",
    "src/services/index.ts": "export * from './tag.service';\nexport { memoService } from './memo.service';\nexport { default as mailer } from './mail.service';\nexport * as orders from './order.service';\n",
    "src/controllers/index.js": "module.exports.userController = require('./user.controller');\nmodule.exports.couponController = require('./coupon.controller');\n",
    "src/controllers/user.controller.js": "const findAll = async (req, res) => res.json(1);\nmodule.exports = { findAll };\n",
    "src/controllers/coupon.controller.js": "const findAll = async (req, res) => res.json(2);\nmodule.exports = { findAll };\n",
    "src/jobs/user.js": "const users = require('../services/user.service');\nfunction viaModule(q) { return users.findAll(q); }\n",
    "src/jobs/point.js": "const point = require('../services/point.service');\nfunction viaInstance(q) { return point.findAll(q); }\n",
    "src/jobs/mail.ts": "import mail from '../services/mail.service';\nfunction viaDefault(q) { return mail.findAll(q); }\n",
    "src/jobs/memo.ts": "import { memoService } from '../services/memo.service';\nfunction viaObject(q) { return memoService.findAll(q); }\n",
    "src/jobs/rename.js": "const { findAll: findCoupons } = require('../services/coupon.service');\nfunction viaRename(q) { return findCoupons(q); }\n",
    "src/jobs/barrel.ts": "import { tagService, memoService, mailer, orders } from '../services';\nfunction viaTag(q) { return tagService.findAll(q); }\n"
                          "function viaMemo(q) { return memoService.findAll(q); }\nfunction viaMailer(q) { return mailer.findAll(q); }\nfunction viaNs(q) { return orders.findAll(q); }\n",
    "src/jobs/cjs.js": "const { userController } = require('../controllers');\nfunction viaIndex(req, res) { return userController.findAll(req, res); }\n",
    "src/jobs/inside.js": "const TagRepo = require('../services/point.service');\nmodule.exports = (app) => { const svc = require('../services/event.service'); app.get('/e', (req, res) => { return svc.findAll(req.query.q); }); };\n",
    "src/jobs/param.js": "const users = require('../services/user.service');\nfunction viaParam(users, q) { return users.findAll(q); }\n",
    "src/jobs/http.js": "const axios = require('axios');\nfunction viaLibrary(q) { return axios.request(q); }\n",
    "src/util/request.js": "function request(q) { return q; }\nmodule.exports = { request };\n",
    "src/util/state.js": "function status(q) { return q; }\nfunction finish(q) { return q; }\nfunction reload(q) { return q; }\nmodule.exports = { status, finish, reload };\n",
    "src/util/reply.js": "const express = require('express');\nexpress.response.sendOk = function sendOk(v) { return this.json(v); };\n",
    "src/jobs/answer.js": "function viaAnswer(req, res) { return res.status(204).finish(); }\nfunction viaInner(req, res) { load().then(function innerAnswer(v) { res.status(200).finish(); }); }\n"
                          "function viaHung(req, res) { return res.sendOk(1); }\nfunction viaOwn(job) { return job.reload(1); }\nfunction viaMock(job) { return job.settle(1); }\n",
    "src/auth.ts": "import NextAuth from 'next-auth';\nexport const { handlers: authHandlers } = NextAuth({});\n",
    "src/app/api/hook/route.ts": "export const POST = async (req: Request) => Response.json(await req.json());\n",
    "src/app/api/auth/route.ts": "import { authHandlers } from '../../../auth';\nexport function viaVerb(req: Request) { return authHandlers.POST(req); }\nexport function viaClient(job) { return job.PATCH(1); }\n",
    "src/util/client.ts": "export class Client { PATCH(u: string) { return u; } }\n",
    "test/server/settle.unit.test.ts": "const job = { };\nfunction settle(v) { return v; }\nfunction inTest(job) { return job.arrange(1); }\n", "test/server/arrange.test.ts": "export function arrange(v) { return v; }\n",
}

# ------------------------------------------------------------ 파이썬
FAST = {
    "services/a/requirements.txt": "fastapi\n", "services/b/requirements.txt": "fastapi\n", "README.md": "x", ".git/HEAD": "ref: refs/heads/main\n",
    **{f"services/{s}/app/__init__.py": "" for s in "ab"},
    **{f"services/{s}/app/auth.py": "def check(t):\n    return t\n" for s in "ab"},
    "services/a/app/crud/__init__.py": "from .crud_user import user  # noqa\nfrom .crud_item import *\n",
    "services/a/app/crud/base.py": "class CRUDBase:\n    def get(self, id):\n        return id\n",
    "services/a/app/crud/crud_user.py": "from app.crud.base import CRUDBase\nclass CRUDUser(CRUDBase):\n    def find(self, n):\n        return n\nuser = CRUDUser(1)\n",
    "services/a/app/crud/crud_item.py": "class CRUDItem:\n    def find(self, n):\n        return n\nitem = CRUDItem()\n",
    "services/a/app/mail.py": "def find(q):\n    return q\n",
    "services/a/app/main.py": "from app import auth, crud, mail\nfrom app.auth import (\n    check,  # 로그인\n    other)\nimport requests\n"
                              "def via_sub(t):\n    return auth.check(t)\ndef via_name(t):\n    return check(t)\ndef via_chain(n):\n    return crud.user.find(n)\n"
                              "def via_base(n):\n    return crud.user.get(n)\ndef via_star(n):\n    return crud.item.find(n)\ndef via_library(u):\n    return requests.fetch(u)\n",
    "services/a/app/fetch.py": "def fetch(u):\n    return u\n",
    "services/b/app/main.py": "from app import auth\ndef via_other(t):\n    return auth.check(t)\n",
    "tools/libuser.py": "def login(u):\n    return u\n", "tools2/libuser.py": "def login(u):\n    return u\n",
    "tools/run.py": "import libuser\ndef via_script(u):\n    return libuser.login(u)\n",
}


# ------------------------------------------------------------ 자바: 저장소마다 같은 이름의 클래스
def _java(r: str) -> dict[str, str]:
    p = f"{r}/src/main/java/com/{r}"
    return {
        f"{r}/pom.xml": f"<project><artifactId>{r}</artifactId></project>",
        f"{p}/UserController.java": f"package com.{r};\nimport com.common.JwtUtil;\npublic class UserController {{\n  private final UserService userService;\n"
                                    f"  Object one(Long id, String t) {{ JwtUtil.check(t); return userService.find(id); }}\n}}\n",
        f"{p}/UserService.java": f"package com.{r};\npublic interface UserService {{ Object find(Long id); }}\n",
        f"{p}/UserServiceImpl.java": f"package com.{r};\npublic class UserServiceImpl implements UserService {{\n  public Object find(Long id) {{ return id; }}\n}}\n",
        f"{r}/src/main/java/com/common/JwtUtil.java": "package com.common;\npublic class JwtUtil { public static void check(String t) { } }\n",
    }


TWO = {**_java("shop"), **_java("admin")}


def _mapper(r: str) -> dict[str, str]:
    xml = f"""<?xml version="1.0"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "x">
<mapper namespace="com.{r}.UserMapper"><select id="search">select * from {r} order by ${{sort}}</select></mapper>"""
    sql = f"""<?xml version="1.0"?>
<!DOCTYPE sqlMap PUBLIC "-//ibatis.apache.org//DTD SQL Map 2.0//EN" "x">
<sqlMap namespace="common"><select id="codes">select * from {r} order by $sort$</select></sqlMap>"""
    return {
        f"{r}/pom.xml": f"<project><artifactId>{r}</artifactId></project>",
        f"{r}/src/main/java/com/{r}/UserMapper.java": f"package com.{r};\npublic interface UserMapper {{ Object search(String sort); }}\n",
        f"{r}/src/main/java/com/{r}/CodeDao.java": f"package com.{r};\npublic class CodeDao {{ Object codes(String sort) {{ return client.queryForList(\"common.codes\", sort); }} }}\n",
        f"{r}/src/main/resources/UserMapper.xml": xml, f"{r}/src/main/resources/common.xml": sql,
    }


MAPS = {**_mapper("shop"), **_mapper("admin")}
MAPS["shop/src/main/resources/common.xml"] = MAPS["shop/src/main/resources/common.xml"].replace("$sort$", "#sort#")          # 안전한 구문은 기록되지 않는다
# 두 서비스가 함께 쓰는 계약은 따로 있는 저장소의 인터페이스다: 구현한 쪽으로 이어져야 한다
SHARED = {
    "api/pom.xml": "<project><artifactId>api</artifactId></project>",
    "api/src/main/java/com/api/PayPort.java": "package com.api;\npublic interface PayPort { void refund(Long id); }\n",
    "pay/pom.xml": "<project><artifactId>pay</artifactId></project>",
    "pay/src/main/java/com/pay/PayAdapter.java": "package com.pay;\nimport com.api.PayPort;\npublic class PayAdapter implements PayPort { public void refund(Long id) { } }\n",
    "pay/src/main/java/com/pay/PayPort.java": "package com.pay.old;\npublic interface PayPort { void refund(Long id); }\n",
    "pay/src/main/java/com/pay/OldAdapter.java": "package com.pay.old;\npublic class OldAdapter implements PayPort { public void refund(Long id) { } }\n",
    "pay/src/main/java/com/pay/Refund.java": "package com.pay;\nimport com.api.PayPort;\npublic class Refund { private PayPort port; void run(Long id) { port.refund(id); } }\n",
}
# 이름이 같아도 라이브러리 객체의 메서드는 저장소 안 함수가 아니다
LIB = {
    "pom.xml": "<project><artifactId>x</artifactId></project>",
    "src/main/java/a/Db.java": "package a;\npublic class Db { public static void reset() { init(); }\n  static void init() { }\n  public String getProperty(String k) { return k; }\n"
                               "  public String encodeForHTML(String s) { return s; } }\n",
    "src/main/java/a/Use.java": "package a;\nimport java.util.*;\nimport ext.Client;\npublic class Use<Entity> {\n  private Client client;\n  Entity one;\n"
                                "  void full(Object p) throws Exception { java.io.InputStream stream = (java.io.InputStream) p; stream.reset(); }\n"
                                "  void stat() { System.getProperty(\"a\"); }\n  void chain(String v) { org.owasp.esapi.ESAPI.encoder().encodeForHTML(v); }\n"
                                "  void iface() { client.push(1); }\n  void param(Entity e) { e.encodeForHTML(\"a\"); }\n  void own(Db db) { db.getProperty(\"a\"); }\n}\n",
    "src/main/java/a/Fake.java": "package a;\nimport ext.Client;\npublic class Fake implements Client { public void push(int n) { } }\n",
    "src/main/java/a/Cart.java": "package a;\npublic class Cart { public void push(int n) { } }\n",
}

# ------------------------------------------------------------ PHP
PHP = {
    "composer.json": '{"name":"x/dock","require":{"php":">=8"}}',
    "lib/jf.php": "<?php\nclass jf {\n  static function CurrentUser() { return self::$who; }\n}\n",
    "lib/pier.php": "<?php\nclass Pier {\n  function CurrentUser() { return $this->id; }\n  function moor($x) { return $x; }\n}\nfunction settle($x) { return $x; }\n",
    "lib/tide.php": "<?php\nclass Tide {\n  function settle($x) { return $x + 1; }\n  function arrange($x) { return $x; }\n}\nfunction moor($x) { return $x + 2; }\n",
    "app/dock.php": "<?php\nclass Dock {\n  function viaStatic() { return jf::CurrentUser(); }\n  function viaBare($x) { return settle($x); }\n  function viaThing($pier, $x) { return $pier->moor($x); }\n"
                    "  function viaLost($x) { return arrange($x); }\n}\n",
    "app/berth.php": "<?php\nclass Berth {\n  public function serve() { return $this->pick(); }\n  private function pick() { return $this->rows($_GET['id']); }\n  private function rows($id) { return $id; }\n"
                     "  private function lone() { return $_POST['x']; }\n}\n",
}


def main() -> None:
    print("자바스크립트 · 타입스크립트")
    g = build(NODE)
    for fn, end in (("viaModule", "user.service.js::findAll"), ("viaInstance", "point.service.js::PointService.findAll"), ("viaDefault", "mail.service.ts::findAll"),
                    ("viaObject", "memo.service.ts::findAll"), ("viaRename", "coupon.service.js::findAll"), ("viaTag", "tag.service.ts::TagService.findAll"),
                    ("viaMemo", "memo.service.ts::findAll"), ("viaMailer", "mail.service.ts::findAll"), ("viaNs", "order.service.js::findAll"),
                    ("viaIndex", "user.controller.js::findAll"), ("inside.js::<callback:app.get>", "event.service.js::findAll")):
        want(fn, links(g, fn), [end])
    memo = next(e["dst"] for s, es in g.fwd.items() if "::viaObject" in s for e in es)
    want("한 파일에 객체가 둘이면 그 객체의 것", {str(g.funcs[memo]["line"])}, ["3"])
    want("viaParam: 인자로 받은 것은 모른다", links(g, "::viaParam"), [])
    want("viaLibrary: axios.request 는 우리 request 가 아니다", links(g, "::viaLibrary"), [])
    want("viaZod: 받아 온 꾸러미의 것은 같은 이름의 폴더가 있어도 우리 함수가 아니다", links(g, "::viaZod"), [])
    want("viaBuiltin: Object.entries 는 우리 entries 가 아니다", links(g, "::viaBuiltin"), [])
    want("viaAlone: 이름으로만 부르는 함수는 x.f() 로 부를 수 없다", links(g, "::viaAlone"), [])
    want("viaHandy: 객체에 담아 둔 함수는 이름으로", links(g, "::viaHandy"), ["src/util/alone.js::handy"])
    want("viaAnswer: res.status().finish() 는 우리 함수가 아니다", links(g, "::viaAnswer"), [])
    want("innerAnswer: 바깥 함수가 받은 res", links(g, "::innerAnswer"), [])
    want("viaHung: 응답 객체에 붙여 둔 함수", links(g, "::viaHung"), ["src/util/reply.js::sendOk"])
    want("viaOwn: 모르는 객체는 이름으로", links(g, "::viaOwn"), ["src/util/state.js::reload"])
    want("viaMock: 테스트 코드의 함수로는 잇지 않는다", links(g, "::viaMock"), [])
    want("viaVerb: 라이브러리가 준 POST 는 다른 라우트의 POST 가 아니다", links(g, "::viaVerb"), [])
    want("viaClient: 클래스의 메서드면 이름으로", links(g, "::viaClient"), ["src/util/client.ts::Client.PATCH"])
    want("inTest: 테스트 코드끼리는 잇는다", links(g, "::inTest"), ["test/server/arrange.test.ts::arrange"])

    print("파이썬")
    g = build(FAST)
    for fn, end in (("via_sub", "services/a/app/auth.py::check"), ("via_name", "services/a/app/auth.py::check"), ("via_chain", "crud_user.py::CRUDUser.find"),
                    ("via_base", "base.py::CRUDBase.get"), ("via_star", "crud_item.py::CRUDItem.find"), ("via_other", "services/b/app/auth.py::check"),
                    ("via_script", "tools/libuser.py::login")):
        want(fn, links(g, "::" + fn), [end])
    want("via_library: requests.fetch 는 우리 fetch 가 아니다", links(g, "::via_library"), [])

    print("PHP")
    g = build(PHP)
    want("viaStatic: 소문자로 시작하는 클래스의 정적 메서드", links(g, "::Dock.viaStatic"), ["lib/jf.php::jf.CurrentUser"])
    want("viaBare: 그냥 부르는 것은 함수", links(g, "::Dock.viaBare"), ["lib/pier.php::settle"])
    want("viaThing: 객체로 부르는 것은 메서드", links(g, "::Dock.viaThing"), ["lib/pier.php::Pier.moor"])
    want("viaLost: 메서드를 함수처럼 부를 수는 없다", links(g, "::Dock.viaLost"), [])
    want("비공개 메서드 대신 그것을 부르는 공개 메서드가 진입점", {f.split("@")[0] for f in g.entries}, ["::Berth.serve", "::Berth.lone"])

    print("자바: 이름이 같은 클래스가 저장소마다 있을 때")
    g = build(TWO)
    for r in ("shop", "admin"):
        want(f"{r} 는 자기 저장소로만", links(g, f"{r}::src/main/java/com/{r}/UserController.java::UserController.one"),
             [f"{r}::src/main/java/com/{r}/UserService.java::UserService.find", f"{r}::src/main/java/com/{r}/UserServiceImpl.java::UserServiceImpl.find",
              f"{r}::src/main/java/com/common/JwtUtil.java::JwtUtil.check"])
    g = build(MAPS)
    for r in ("shop", "admin"):
        want(f"{r} 의 매퍼는 자기 XML 로", links(g, f"com/{r}/UserMapper.java::UserMapper.search"), [f"{r}::src/main/resources/UserMapper.xml::UserMapper.search"])
        want(f"{r} 의 구문 id 는 자기 XML 로", links(g, f"com/{r}/CodeDao.java::CodeDao.codes"), ["admin::src/main/resources/common.xml::common.codes"] if r == "admin" else [])
    g = build(SHARED)
    want("따로 있는 계약은 구현한 쪽으로", links(g, "::Refund.run"), ["PayPort.java::PayPort.refund", "PayAdapter.java::PayAdapter.refund"])

    print("자바: 라이브러리 객체의 메서드")
    g = build(LIB)
    for fn in ("full", "stat", "chain"):
        want("Use." + fn, links(g, "::Use." + fn), [])
    want("Use.iface: 라이브러리 인터페이스를 구현한 클래스로", links(g, "::Use.iface"), ["Fake.java::Fake.push"])
    want("Use.param: 타입 매개변수는 모르므로 이름으로", links(g, "::Use.param"), ["Db.java::Db.encodeForHTML"])
    want("Use.own", links(g, "::Use.own"), ["Db.java::Db.getProperty"])

    print(f"\n{'모두 맞음' if not BAD else '틀림 ' + str(len(BAD)) + '개: ' + ', '.join(BAD)}")
    sys.exit(bool(BAD))


if __name__ == "__main__":
    main()
