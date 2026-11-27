"""sink / sanitizer 룰 단위 테스트: 코드 한 줄씩 넣어서 탐지 여부 확인.

  python tests/rules_test.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.code import sinks as S  # noqa: E402
from analyzer.code.extract import FileExtractor  # noqa: E402

WRAP = {
    "java": "class T {{ void f(String x, String y) {{ {code}; }} }}",
    "python": "def f(x, y):\n    {code}\n",
    "php": "<?php function f($x, $y) {{ {code}; }}",
    "typescript": "function f(x: string, y: string) {{ {code}; }}",
}

# (언어, 코드, 기대 카테고리 또는 None)
CASES = [
    # ---- Java
    ("java", 'jdbcTemplate.queryForList("select * from t where a=" + x)', "SQLI"),
    ("java", 'jdbcTemplate.queryForList("select * from t where a=?", x)', None),
    ("java", 'em.createNativeQuery("select * from t where a=" + x)', "SQLI"),
    ("java", 'session.createCriteria(A.class).add(Restrictions.sqlRestriction("a=" + x))', "SQLI"),
    ("java", 'dsl.fetch("select * from t where a=" + x)', "SQLI"),
    ("java", 'dsl.fetch(query)', None),
    ("java", 'Expressions.stringTemplate("function(" + x + ")")', "SQLI"),
    ("java", 'Class.forName(x)', "REFLECT"),
    ("java", 'new ProcessBuilder(x).start()', "CMDI"),
    # ---- Python
    ("python", 'cursor.execute("select * from t where a=%s" % x)', "SQLI"),
    ("python", 'cursor.execute("select * from t where a=%s", (x,))', None),
    ("python", 'User.objects.raw("select * from u where n=\'" + x + "\'")', "SQLI"),
    ("python", 'session.execute(text(f"select * from t where a={x}"))', "SQLI"),
    ("python", 'pd.read_sql("select * from t where a=" + x, conn)', "SQLI"),
    ("python", 'await conn.fetch("select * from t where a=" + x)', "SQLI"),
    ("python", 'db.users.find({"$where": "this.a == " + x})', "NOSQLI"),
    ("python", 'subprocess.run(x, shell=True)', "CMDI"),
    ("python", 'getattr(obj, x)()', "REFLECT"),
    # ---- PHP
    ("php", '$db->query("SELECT * FROM t WHERE a=" . $x)', "SQLI"),
    ("php", '$em->createQuery("SELECT u FROM User u WHERE u.n = \'" . $x . "\'")', "SQLI"),
    ("php", '$wpdb->get_results("SELECT * FROM t WHERE a=" . $x)', "SQLI"),
    ("php", '$this->db->where("a = " . $x)', "SQLI"),
    ("php", '$this->db->where("a", $x)', None),
    ("php", 'DB::select("select * from t where a = ?", [$x])', None),          # 바인딩: 안전
    ("php", '$qb->andWhere("u.id = " . $x)', "SQLI"),
    ("php", '$obj = new $x()', "REFLECT"),
    # ---- Node / TS
    ("typescript", 'await sequelize.query("SELECT * FROM t WHERE a=" + x)', "SQLI"),
    ("typescript", 'await knex.raw(`select * from t where a = ${x}`)', "SQLI"),
    ("typescript", 'await prisma.$queryRawUnsafe("SELECT * FROM t WHERE a=" + x)', "SQLI"),
    ("typescript", 'await dataSource.query("SELECT * FROM t WHERE a=$1", [x])', None),  # 바인딩: 안전
    ("typescript", 'await repo.createQueryBuilder("p").where(`p.a = ${x}`).getMany()', "SQLI"),
    ("typescript", 'await repo.createQueryBuilder("p").where("p.a = :a", { a: x }).getMany()', None),
    ("typescript", 'await db.all("SELECT * FROM t WHERE a=" + x)', "SQLI"),
    ("typescript", 'Model.find({ $where: "this.a == " + x })', "NOSQLI"),
    ("typescript", 'exec("ls " + x)', "CMDI"),
    ("typescript", 'require(x)', "REFLECT"),
]

# (언어, sink 코드, 카테고리, sanitizer 로 막혀야 하는지)
SANITIZE = [
    ("java", 'jdbcTemplate.queryForList("select * from t where a=" + Integer.parseInt(x))', "SQLI", True),
    ("java", 'jdbcTemplate.queryForList("select * from t where a=" + Integer.parseInt(x) + y)', "SQLI", False),
    ("java", 'jdbcTemplate.queryForList("select * from t where a=" + (int) x)', "SQLI", True),
    ("python", 'os.system("ping " + shlex.quote(x))', "CMDI", True),
    ("python", 'cursor.execute("select * from t where a=" + str(int(x)))', "SQLI", True),
    ("php", 'mysqli_query($c, "SELECT * FROM t WHERE a=" . intval($x))', "SQLI", True),
    ("php", 'mysqli_query($c, "SELECT * FROM t WHERE a=" . (int)$x)', "SQLI", True),
    ("php", 'system("ls " . escapeshellarg($x))', "CMDI", True),
    ("php", 'mysqli_query($c, "SELECT * FROM t WHERE a=" . htmlspecialchars($x))', "SQLI", False),
    ("typescript", 'exec("ls " + parseInt(x))', "CMDI", True),
]


def calls_of(lang: str, code: str) -> tuple[list[dict], str]:
    src = WRAP[lang].format(code=code).encode()
    ex = FileExtractor("r", "f", lang, src)
    res = ex.run()
    return res["calls"], lang


def detect(lang, code):
    calls, _ = calls_of(lang, code)
    for c in calls:
        for r in S.match_rules(c, lang):
            hits = S.sink_args(c, r, lang)
            if hits:
                return r["cat"], c, hits, r
    return None, None, None, None


def main() -> int:
    fails = 0
    for lang, code, exp in CASES:
        cat, *_ = detect(lang, code)
        ok = cat == exp
        fails += not ok
        print(f"{'OK  ' if ok else 'FAIL'} [{lang:10}] 기대={str(exp):7} 결과={str(cat):7} {code}")
    for lang, code, cat, blocked in SANITIZE:
        got, call, hits, r = detect(lang, code)
        if got != cat:
            print(f"FAIL [{lang:10}] sink 미탐지: {code}")
            fails += 1
            continue
        ids = []
        for i in hits:
            ids += S.effective(call["args"][i], lang, cat)[0]
        is_blocked = not ids
        ok = is_blocked == blocked
        fails += not ok
        print(f"{'OK  ' if ok else 'FAIL'} [{lang:10}] sanitizer {'차단' if blocked else '미차단'} 기대 → "
              f"{'차단' if is_blocked else '미차단(' + ','.join(ids) + ')'}: {code}")
    # 패치 과정의 \b → 백스페이스, \x00 → NUL 깨짐 감시
    from pathlib import Path
    for f in sorted((Path(__file__).resolve().parent.parent / "analyzer").rglob("*.py")):
        bad = [c for c in ("\x08", "\x00") if c in f.read_text(encoding="utf-8")]
        if bad:
            print(f"FAIL 제어 문자 {bad!r}: {f}")
            fails += 1
    print("\n통과" if not fails else f"\n실패 {fails}건")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
