"""검토 팩(skills/review_pack.py) — 볼 함수만 잘라 묶는지, 놓친 자리도 싣는지, 넣지 못한 것을 숨기지 않는지."""
import io
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skills"))
import review_pack as RP  # noqa: E402

PHP = """<?php
function list_rows( $p_opts ) {
	$t_order = config_get( 'row_order' );
	$t_sql = 'SELECT * FROM {rows} ORDER BY id ' . $t_order;
	return db_query( $t_sql );
}

function show_file( $p_name ) {
	readfile( '/data/' . $p_name );
}

function is_safe_url( $p_url ) {
	if( strpos( $p_url, '//' ) === 0 ) {
		return false;
	}
	return true;
}

function save_note( $p_id, $p_text ) {
	$t_path = note_dir() . $p_id;
	file_put_contents( $t_path, $p_text );
	return true;
}

function fixed_rows() {
	$t_dir = 'DESC';
	return db_query( 'SELECT * FROM {rows} ORDER BY id ' . $t_dir );
}

function checked_rows( $p_dir ) {
	if( !in_array( $p_dir, array( 'ASC', 'DESC' ) ) ) {
		$p_dir = 'ASC';
	}
	return db_query( 'SELECT * FROM {rows} ORDER BY id ' . $p_dir );
}

function by_column( $p_col ) {
	return db_query( 'SELECT * FROM {rows} ORDER BY ' . $p_col );
}

function caller_one() {
	return by_column( 'id' );
}

function drop_note( $p_id ) {
	$t_path = note_dir() . $p_id;
	unlink( $t_path );
	return true;
}

function make_dir( $p_name ) {
	$t_path = note_dir() . $p_name;
	mkdir( $t_path );
	return true;
}
"""

PY = """def save(root, name, data):
    target = root + "/" + name
    with open(target, "w") as f:
        f.write(data)


def stamp():
    out = BASE + "/stamp"
    with open(out, "w") as f:
        f.write("x")


def fetch(items):
    for it in items:
        dest = it.path
        os.remove(dest)
"""


def helpers() -> None:
    """탈락 자리를 좁히는 도우미와 경로 맞춤, 목록 묶음."""
    assert RP.path_write("os.remove(p)") and RP.path_write("f = open(p, 'w')") and RP.path_write("file_put_contents($a, $b)")
    assert not RP.path_write("f = open(p)") and not RP.path_write("return os.path.join(a, b)")
    assert RP.url_reader("$x = file_get_contents( $p_url );") and RP.url_reader("copy($src, $dst)")
    assert not RP.url_reader("file_get_contents('/etc/app.conf')") and not RP.url_reader("readfile(DIR . $n)")
    assert RP.names_in("$t_path = a.b(c1, 2x)") == {"t_path", "a", "b", "c1"}
    assert RP.is_test_file("pkg/api_test.go") and RP.is_test_file("src/UserTest.java") and RP.is_test_file("web/a.spec.ts")
    assert RP.is_test_file("test_x.py") and RP.is_test_file("conftest.py")
    assert not RP.is_dev_path("src/main/java/com/example/demo/Pay.java") and not RP.is_dev_path("WebContent/sample/pay.jsp")      # 패키지 이름 · 주소
    assert RP.is_dev_path("examples/shop/src/main/java/A.java") and RP.is_dev_path("pkg/demo/a.go") and RP.is_dev_path("tools/dev/x.py") and not RP.is_dev_path("app/democracy/a.py")
    assert not RP.is_test_file("htdocs/test_upload.php") and RP.is_test_file("lib/UserTest.php")
    assert not RP.is_test_file("src/latest.py") and not RP.is_test_file("src/contest.go") and not RP.is_test_file("src/Attest.java")
    assert RP.list_kind({"kind": "A", "cat": "CONFIG", "title": "하드코딩된 비밀번호"}) == "SECRET"
    assert RP.list_kind({"kind": "A", "cat": "XSS", "title": "Jinja |safe 출력"}) == "RAWOUT"
    assert RP.list_kind({"kind": "A", "cat": "XSS", "title": "XSS — 인라인 스크립트의 DOM sink / 위치 값 사용"}) == "DOMSINK"
    assert RP.list_kind({"kind": "A", "cat": "XSS", "title": "innerHTML 대입"}) == "" and RP.list_kind({"kind": "B2", "cat": "CONFIG", "title": "하드코딩"}) == ""
    with tempfile.TemporaryDirectory() as d:
        root = Path(d) / "repo"
        (root / "app" / "lib").mkdir(parents=True)
        (root / "app" / "lib" / "io.py").write_text(PY, encoding="utf-8")
        src = RP.Src(root)
        assert src.resolve("app/lib/io.py") == "app/lib/io.py"                       # 그대로
        assert src.resolve("grp/repo/app/lib/io.py") == "app/lib/io.py"              # 분석한 폴더가 더 위였다
        assert src.resolve("./app/lib/io.py") == "app/lib/io.py"
        assert src.resolve("lib/io.py", "app") == "app/lib/io.py"                    # 분석한 폴더가 더 아래였다
        assert src.resolve("x/y/none.py") == "" and src.resolve("") == ""            # 없는 파일은 빈 문자열 (호출자가 센다)
        assert RP.uses_param(src, "app/lib/io.py", 3)                                # 매개변수에서 대입으로 이어진 값
        assert not RP.uses_param(src, "app/lib/io.py", 9)                            # 매개변수가 없는 함수
        assert RP.uses_param(src, "app/lib/io.py", 16)                               # 반복문으로 이어진 값
        assert not RP.uses_param(src, "app/lib/io.py", 99)
        many = [{"key": f"s{i}", "type": "CONFIG", "cat": "CONFIG", "priority": "P2", "score": 5, "file": "app/lib/io.py", "line": 1 + i % 16,
                 "title": "하드코딩된 비밀값", "evidence": []} for i in range(30)]
        an = Path(d) / "an"
        an.mkdir()
        (an / "candidates.json").write_text(json.dumps(many), encoding="utf-8")
        (an / "candidates_low.json").write_text("[]", encoding="utf-8")
        (root / "samples").mkdir()
        (root / "samples" / "page.py").write_text(PY, encoding="utf-8")
        many += [{"key": "z1", "type": "AUTHZ", "cat": "AUTHZ", "file": "samples/page.py", "line": 1, "title": "ANY samples/page.py — 인가 검토"},
                 {"key": "z2", "type": "AUTHZ", "cat": "AUTHZ", "file": "app/lib/io.py", "line": 1, "title": "ANY app/lib/io.py — 인가 검토"},
                 {"key": "z3", "type": "INJECTION", "cat": "PATH", "file": "samples/page.py", "line": 3, "title": "PATH — save"}]
        (an / "candidates.json").write_text(json.dumps(many), encoding="utf-8")
        ix = RP.make(root, an, None)
        got = {k for p in ix["packets"] for k in p["keys"]}
        assert "z1" not in got and {"z2", "z3"} <= got, got                           # 샘플 폴더: 인가 검토만 빠지고 흐름 후보는 남는다
        assert ix["stages"]["A"]["예제·테스트 폴더의 인가 검토(흐름 없음)"] == 1
        assert "z1" in {k for p in RP.make(root, an, None, wide=True)["packets"] for k in p["keys"]}
        many = many[:30]
        lists = [p for p in ix["packets"] if p.get("list")]
        assert lists and sum(len(p["list"]) for p in lists) == len(many), ix["packets"]           # 후보 하나에 줄 하나
        assert all(len(p["list"]) <= RP.LIST_SIZE for p in lists)
        assert {k for p in lists for k in p["keys"]} == {c["key"] for c in many}      # 후보 key 는 하나도 빠지지 않는다


def passable() -> None:
    """확인하는 줄이 있는데 지나갈 수 있는 후보: 맞는 카드와 질문이 붙고, 다른 파일에 있는 그 줄의 코드가 함께 실린다"""
    with tempfile.TemporaryDirectory() as d:
        root, an, out = Path(d) / "src", Path(d) / "an", Path(d) / "pack"
        root.mkdir()
        an.mkdir()
        (root / "routes.js").write_text("const memos = require('./memos');\nmodule.exports = (app) => {\n  app.delete('/memos/:id', (req, res) => memos.remove(req, res));\n};\n", encoding="utf-8")
        (root / "memos.js").write_text("const { Memo } = require('./models');\n\nasync function remove(req, res) {\n  const memo = await Memo.findById(req.params.id);\n"
                                       "  if (memo.userId !== req.user.id) {\n    res.sendStatus(403);\n  }\n  await memo.deleteOne();\n}\nmodule.exports = { remove };\n", encoding="utf-8")
        c = {"key": "k1", "type": "AUTHZ", "cat": "AUTHZ", "priority": "P1", "score": 9, "file": "routes.js", "line": 3, "title": "DELETE /memos/:id — 인가 검토", "flags": ["그래도 지나갈 수 있다"],
             "entry": {"method": "DELETE", "path": "/memos/:id"}, "evidence": [{"kind": "ajar", "detail": "답만 보낸다", "file": "memos.js", "line": 5}]}
        for rule, card in (("passable", "authz.passable-check"), ("scope", "authz.scope-confusion"), ("", "authz.idor")):
            (an / "candidates.json").write_text(json.dumps([{**c, "facts": {"rule": rule} if rule else {}}]), encoding="utf-8")
            (an / "candidates_low.json").write_text("[]", encoding="utf-8")
            RP.make(root, an, out, only="A")
            t = io.open(out / "batch_01.md", encoding="utf-8").read()
            assert f"**{card}**" in t, (rule, card)
            assert "(라)" in t and "그다음에 실행되는 줄" in t and "(라)에 " in t.partition("결론 규칙")[2], t[-1500:]
            assert "res.sendStatus(403);" in t and "await memo.deleteOne();" in t, "근거 줄이 든 다른 파일의 코드"


def once() -> None:
    """확인 함수 하나에 길이 남아 여러 주소가 걸렸으면 한 번만 묻고, 그 답이 모두에게 붙는다. 까닭이 더 있거나 처리 함수 안에 적은 것은 따로 묻는다"""
    from analyzer.review import sessions
    with tempfile.TemporaryDirectory() as d:
        root, an, out = Path(d) / "src", Path(d) / "an", Path(d) / "pack"
        root.mkdir()
        an.mkdir()
        (root / "routes.js").write_text("const { mine } = require('./guard');\nmodule.exports = (app) => {\n" + "".join(
            f"  app.put('/{n}/:id', async (req, res) => {{\n    await mine(req.user, req.params.id);\n    await db.{n}.update(req.params.id, req.body);\n    res.sendStatus(204);\n  }});\n" for n in ("apps", "jobs", "keys", "logs", "tags")) + "};\n", encoding="utf-8")
        (root / "guard.js").write_text("async function mine(user, id) {\n  const seat = await seats.find(user.id, user.team);\n  if (seat.role !== 'owner') {\n    if (!seat.apps.includes(id)) throw new Error('no');\n  }\n}\nmodule.exports = { mine };\n", encoding="utf-8")
        why = "주인인지 확인하는 줄이 있지만 그래도 지나갈 수 있다: 맡은 역할이면 번호를 보지 않는다"

        def cand(k: int, n: str, flags: list, file: str = "guard.js", line: int = 4) -> dict:
            return {"key": f"{k:012x}", "type": "AUTHZ", "cat": "AUTHZ", "priority": "P2", "score": 8, "file": "routes.js", "line": 3 + 5 * k, "title": f"PUT /{n}/:id — 인가 검토", "flags": flags,
                    "entry": {"method": "PUT", "path": f"/{n}/:id"}, "facts": {"rule": "passable"}, "evidence": [{"kind": "ajar", "detail": why, "file": file, "line": line}]}
        cs = [cand(0, "apps", [why, "같은 까닭으로 열린 주소가 모두 4개다"]), cand(1, "jobs", [why]), cand(2, "keys", [why]), cand(3, "logs", [why, "본문의 id 를 확인하지 않는다"]), cand(4, "tags", [why], "routes.js", 24)]
        (an / "candidates.json").write_text(json.dumps(cs), encoding="utf-8")
        (an / "candidates_low.json").write_text("[]", encoding="utf-8")
        ps = RP.make(root, an, out, only="A")["packets"]
        k = [c["key"] for c in cs]
        assert len(ps) == 1 and sorted(ps[0]["keys"]) == [k[0], k[3], k[4]] and ps[0]["with"] == {k[0]: [k[1], k[2]]}, ps
        t = io.open(out / "batch_01.md", encoding="utf-8").read()
        assert t.count("이 답이 함께 적용되는 주소 2개") == 1 and "- PUT /jobs/:id · `routes.js:8`" in t and "seat.apps.includes(id)" in t, t[:3000]
        bad, ok = "CONFIRMED", "FALSE_POSITIVE"
        for word, said, stop, keys, others in (
                ("TP", {k[0]: "TP", k[3]: "TP", k[4]: "TP"}, "없음", {k[0], k[1], k[2], k[3], k[4]}, {}),
                ("TP", {k[0]: "FP", k[3]: "TP", k[4]: "TP"}, "guard.js:4", {k[3], k[4]}, {k[0]: ok, k[1]: ok, k[2]: ok}),          # 딸린 주소는 매인 후보의 결론을 따른다
                ("TP", {k[0]: "TP", k[3]: "FP", k[4]: "TP"}, "없음", {k[0], k[1], k[2], k[4]}, {k[3]: ok}),
                ("FP", None, "guard.js:4", set(k), {}), ("FP", None, "routes.js:4", {k[0], k[3], k[4]}, {})):                        # 처리 함수 안에서만 막히면 딸린 주소는 남는다
            n = sessions.norm({"packet": ps[0]["id"], "verdict": word, "stop": stop, **({"keys": said} if said else {})}, ps[0])
            assert set(n["keys"]) == keys and len(n["keys"]) == len(keys) and n["others"] == others and n["verdict"] == (bad if word == "TP" else ok), (word, said, stop, n)


def judged() -> None:
    """검증 함수: 판정을 맡은 같은 파일의 함수가 함께 실리고, 넣어 볼 대역의 끝값은 코드가 계산해 적는다 (검토자가 저마다 고르면 답이 갈린다)"""
    e = RP.ends("fc00::/7 unique, 172.16.0.0/12. fe80::/10 0.0.0.0/8 224.0.0.0/4 | a/b 1/2 http://x/y 12/31/2026 10.0.0.1/32 0.0.0.0/0 ::/0")
    assert e.startswith("`fc00::/7` 안 fc00::1 · fdff::1, 밖 fbff::1 · fe00::1 / `172.16.0.0/12` 안 172.16.0.0 · 172.31.255.255, 밖 172.15.255.255 · 172.32.0.0 / `fe80::/10` 안 fe80::1 ("), e
    assert "`0.0.0.0/8` 안 0.0.0.0 · 0.255.255.255, 밖 1.0.0.0 / `224.0.0.0/4` 안 224.0.0.0 · 239.255.255.255" in e and e.count(" 안 ") == 5 and RP.ends("a/b 1/2 http://x/y") == "", e
    with tempfile.TemporaryDirectory() as d:
        root, an, out = Path(d) / "src", Path(d) / "an", Path(d) / "pack"
        root.mkdir()
        an.mkdir()
        (root / "net.js").write_text("function isInner(ip) {\n  if (ip.startsWith('fd')) return true;   // fc00::/7\n  return ip.startsWith('10.');           // 10.0.0.0/8\n}\n\nfunction label(ip) {\n  return 'ip ' + ip;\n}\n\n"
                                     "function validateUrl(text) {\n  const u = new URL(text);\n  const host = u.hostname;\n  log(label(host));\n  if (host === 'localhost') {\n    throw new Error('no');\n  }\n  if (isInner(host)) {\n    throw new Error('no');\n  }\n  return u;\n}\n"
                                     "module.exports = { validateUrl };\n", encoding="utf-8")
        for n in ("candidates.json", "candidates_low.json"):
            (an / n).write_text("[]", encoding="utf-8")
        ix = RP.make(root, an, out)
        one = {json.loads(r)["id"]: json.loads(r)["text"] for r in io.open(out / "packets.jsonl", encoding="utf-8")}
        t = next(one[p["id"]] for p in ix["packets"] if p["name"] == "validateUrl")
        assert "## 이어지는 코드 (판정을 맡은 함수" in t and "if (ip.startsWith('fd')) return true;" in t and t.index("if (ip.startsWith('fd'))") > t.index("return u;"), t
        assert "대역의 끝값" in t and "`fc00::/7` 안 fc00::1 · fdff::1" in t and "`10.0.0.0/8` 안 10.0.0.0 · 10.255.255.255" in t, t
    idx = RP.L.load()
    assert list(RP.FV.sections_of("isBlockedIp", idx))[0] == "ssrf.ip-encoding" and not RP.FV.sections_of("loadPage", idx)           # 가장 길게 맞은 이름이 앞
    with tempfile.TemporaryDirectory() as d:                              # 후보가 든 함수를 정확히: 여러 줄로 풀어 적은 인자, 이어 적은 절차의 콜백
        (Path(d) / "a.ts").write_text("export const dropPost = memberProcedure\n  .input(z.object({ id: z.string() }))\n  .mutation(async ({ input: { id }, ctx }) => {\n    await db.post.delete({ where: { id } });\n    return true;\n  });\n\n"
                                      "export const loadPost = async ({\n  id,\n  user,\n}: Props) => {\n  return db.post.find({ id });\n};\n", encoding="utf-8")
        s = RP.Src(Path(d))
        assert s.around("a.ts", 4) == (1, 6, "dropPost") and s.around("a.ts", 12) == (8, 13, "loadPost"), (s.around("a.ts", 4), s.around("a.ts", 12))
    g = {"items": [{"kind": "B2", "cat": "VALIDATION", "skills": ["guard.fail-open"]}], "judge": [(1, 9, "isBlockedIp")]}
    assert RP.cards_of(g, idx)[0] == ["ssrf.ip-encoding", "guard.fail-open"], RP.cards_of(g, idx)


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        src, an, out = Path(d) / "src", Path(d) / "an", Path(d) / "pack"
        (src / "core").mkdir(parents=True)
        an.mkdir()
        (src / "core" / "api.php").write_text(PHP, encoding="utf-8")
        cand = [{"key": "k1", "type": "INJECTION", "cat": "PATH", "priority": "P1", "score": 9, "file": "core/api.php", "line": 9,
                 "evidence": [{"kind": "sink", "detail": "readfile"}]}]
        (an / "candidates.json").write_text(json.dumps(cand), encoding="utf-8")
        (an / "candidates_low.json").write_text("[]", encoding="utf-8")
        ix = RP.make(src, an, out)
        by = {p["name"]: p for p in ix["packets"]}
        assert by["show_file"]["kind"] == "A" and by["show_file"]["keys"] == ["k1"], by
        assert by["list_rows"]["kind"] == "B1", by["list_rows"]              # 분석기 후보에 없는 ORDER BY 조립
        assert by["is_safe_url"]["kind"] == "B2", by["is_safe_url"]          # 검증 함수
        assert "save_note" not in by, by                                    # 표시 없는 함수는 기본값에서 싣지 않는다
        assert ix["packets"][0]["kind"] == "A" and ix["batches"] == 2, ix["batches"]   # A 와 B 는 다른 batch
        assert "fixed_rows" not in by and ix["stages"]["B1"]["상수·바인딩으로만 만들어짐"] >= 1, ix["stages"]   # 상수로만 만든 값은 코드가 거른다
        assert by["checked_rows"]["kind"] == "B1"                           # 검사가 보여도 버리지 않는다 (거절로 이어지는지는 AI 가 본다)
        assert "허용 목록 검사가 보임" in io.open(out / "batch_02.md", encoding="utf-8").read()
        assert "by_column" not in by and ix["stages"]["B1"]["호출자가 전부 고정값"] == 1, ix["stages"]       # 호출자가 고정값만 넘기면 거른다
        wide = RP.make(src, an, None, wide=True)
        assert {p["name"]: p for p in wide["packets"]}["save_note"]["kind"] == "B5"
        assert set(ix["left_out"]) == {"A", "B0", "B1", "B2", "B3", "B4", "B5", "B6"} and not any(ix["left_out"].values()), ix["left_out"]
        b1 = io.open(out / "batch_01.md", encoding="utf-8").read()
        b2 = io.open(out / "batch_02.md", encoding="utf-8").read()
        assert "`k1`" in b1 and "A 후보 판정" in b1 and "readfile" in b1 and "## 할 일" in b1 and "결론 규칙" in b1
        assert "$t_order" in b2 and "    4> " in b2 and "점검 항목" in b2 and "sqli.identifier" in b2 and "바인딩·따옴표 이스케이프로는 막을 수 없다" in b2
        assert b2.count("## 절차 `검증 함수`") == 1 == b2.count("**sqli.identifier**") and b2.index("## 절차 `") < b2.index("# P0") and "## 할 일 — 절차 `SQL 에 끼워 넣기` · 4행" in b2      # 절차와 점검 항목은 앞머리에 한 번
        for row in io.open(out / "packets.jsonl", encoding="utf-8"):
            assert "\n## 할 일 — 절차 `" in json.loads(row)["text"] and "\n## 절차 `" in json.loads(row)["text"]                       # 하나씩 꺼내도 온전하다
        assert all(p["ask"] in RP.PROCS and set(p["types"]) <= {t["id"] for t in RP.L.load()["types"]} for p in ix["packets"]), ix["packets"]
        guide = io.open(out / "00_GUIDE.md", encoding="utf-8").read()
        assert all(w in guide for w in ("`attack`", "`stop`", "`need`", "`extra`", "결론은 바꾸지 않는다"))
        assert not [n for n, (todo, rule) in RP.PROCS.items() if "{" in "".join(todo).replace("`{\"__proto__\": {\"x\": 1}}`", "") or not rule]
        assert "answers_NN.json" in guide and "UNSURE" in guide and "steps" in guide
        tiny = RP.make(src, an, None, budget=1, wide=True)                             # 예산이 모자라면 넣지 못한 것을 센다
        assert sum(tiny["left_out"].values()) >= 1 and len(tiny["packets"]) < len(wide["packets"]), tiny["left_out"]
        only_a = RP.make(src, an, None, only="A")
        assert {p["kind"] for p in only_a["packets"]} == {"A"}
        print(f"OK review_pack (묶음 {len(ix['packets'])}개, batch {ix['batches']}개, 소스 대비 {ix['ratio'] * 100:.0f}%)")
    return 0


if __name__ == "__main__":
    helpers()
    passable()
    once()
    judged()
    sys.exit(main())
