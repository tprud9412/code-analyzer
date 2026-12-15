"""skills/find_sinks.py: 값을 끼워 넣어 만든 SQL·명령·코드·이동 대상 자리만 뽑고, 바인딩·상수·리터럴은 뽑지 않는다."""
import io
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skills"))
import find_sinks as S  # noqa: E402

SRC = {
    "core/history.php": "<?php\nfunction q($o) {\n  $order = config_get( 'history_order' );\n"
                        "  $q->append_sql( ' ORDER BY h.date_modified ' . $order . ', h.id' );\n"            # 4: 잡는다 (ORDER BY)
                        "  $w[] = 'h.bug_id IN ' . $q->param( $ids );\n"                                     # 바인딩 → 안 잡는다
                        "  $t = 'SELECT COUNT(*) FROM ' . db_get_table( 'config' );\n"                       # 리터럴 인자 호출 → 안 잡는다
                        "  $u = \"UPDATE $table SET folder='' WHERE id = \" . db_param();\n"                 # 7: 잡는다 ($table)
                        "  $n = 'SELECT * FROM t WHERE id = ' . (int)$id;\n"                                 # 정수 변환 → 안 잡는다
                        "  header('Location: ' . $next);\n"                                                 # 9: REDIRECT
                        "  header('Content-Type: text/plain');\n}\n",
    "app/db.py": "def f(cur, name, key):\n"
                 "    cur.execute(\"SELECT * FROM t WHERE id = %s\", (key,))\n"                              # 자리표시자 바인딩 → 안 잡는다
                 "    cur.execute(f\"SELECT * FROM {name} WHERE id = 1\")\n"                                 # 3: 잡는다
                 "    cur.execute(\"DESCRIBE %s\" % name)\n"                                                 # 4: 잡는다
                 "    q = \"\"\"\n        SELECT a\n        FROM t\n        WHERE b = 1\n    \"\"\"\n"
                 "    m = importlib.import_module(key)\n"                                                    # 10: CODE
                 "    n = importlib.import_module('json')\n",
    "srv/q.go": "package srv\n\nfunc g(col string, id int) string {\n"
                "\tq := fmt.Sprintf(\"SELECT * FROM t ORDER BY %s\", col)\n"                                 # 4: 잡는다
                "\tr := \"SELECT * FROM t WHERE id = ?\"\n"
                "\tc := exec.Command(\"sh\", \"-c\", \"ls \"+col)\n"                                         # 6: CMDI
                "\treturn q + r\n}\n",
    "web/a.js": "function h(db, sort, res, url) {\n"
                "  db.query(`SELECT * FROM t ORDER BY ${sort}`)\n"                                           # 2: 잡는다
                "  db.query('SELECT * FROM t WHERE a = ?', [sort])\n"
                "  const msg = 'Select a file from the list ' + sort\n"                                      # 영어 문장 → 안 잡는다
                "  res.redirect(url)\n"                                                                      # 5: REDIRECT
                "  res.redirect('/home')\n}\n",
    "tests/x.php": "<?php\n$q = 'SELECT * FROM t ORDER BY ' . $o;\n",
}
WANT = {("core/history.php", 4, "SQLI"), ("core/history.php", 7, "SQLI"), ("core/history.php", 9, "REDIRECT"),
        ("app/db.py", 3, "SQLI"), ("app/db.py", 4, "SQLI"), ("app/db.py", 10, "CODE"),
        ("srv/q.go", 4, "SQLI"), ("srv/q.go", 6, "CMDI"), ("web/a.js", 2, "SQLI"), ("web/a.js", 5, "REDIRECT")}


def main() -> int:
    bad = []
    with tempfile.TemporaryDirectory() as d:
        for rel, text in SRC.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            io.open(p, "w", encoding="utf-8", newline="\n").write(text)
        rows = S.scan(Path(d))
        got = {(r["file"], r["line"], r["cat"]) for r in rows}
        if got != WANT:
            bad.append(f"더 잡음 {sorted(got - WANT)} / 못 잡음 {sorted(WANT - got)}")
        first = rows[0] if rows else {}
        if first.get("where") != "ORDER BY":
            bad.append(f"ORDER BY 자리가 맨 앞이 아님: {first}")
        r4 = next((r for r in rows if r["file"] == "core/history.php" and r["line"] == 4), {})
        if r4.get("piece") != "$order" or "sqli.identifier" not in r4.get("skills", []):
            bad.append(f"값·섹션이 다름: {r4}")
        cj = Path(d) / "cand.json"
        cj.write_text('[{"file": "core/history.php", "line": 5}]', encoding="utf-8")
        left = {(r["file"], r["line"]) for r in S.scan(Path(d), S.load_candidates([str(cj)]))}
        if ("core/history.php", 4) in left or ("core/history.php", 9) not in left:
            bad.append("분석기 후보와 겹치는 자리(±3줄)를 빼지 못함")
        only = {r["cat"] for r in S.scan(Path(d), cats={"SQLI"})}
        if only != {"SQLI"}:
            bad.append(f"--cat 거르기 실패: {only}")
    # 세부 규칙: 잡는 단계에서 빼야 하는 꼴(오탐)과, 비슷해 보여도 남겨야 하는 꼴(정탐)
    FINE = """<?php
function prepare( $p ) {
	global $db;
	return $db->quote( $p );
}
function a( $id, $name, $col ) {
	q( 'SELECT * FROM t WHERE id = ' . prepare( $id ) );
	q( sprintf( 'SELECT * FROM %sconfig WHERE id = %d', PREFIX, $id ) );
	q( sprintf( 'SELECT * FROM t WHERE name = %s', $name ) );
	q( 'SELECT * FROM t ORDER BY ' . wrap( $col ) );
	$this->redirect( ['action' => 'edit', $id] );
	$this->redirect( '/items/' . $id );
	$this->redirect( $_GET['next'] );
	include( __DIR__ . '/tpl.php' );
	include( BASE . $name );
}
"""
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "x.php").write_text(FINE, encoding="utf-8")
        got = {(r["line"], r["cat"]) for r in S.scan(Path(d))}
        for ln, why in ((7, "프로젝트 이스케이프 함수로 감싼 값"), (8, "접두어·숫자뿐인 형식 문자열"), (11, "라우트 배열"),
                        (12, "자기 사이트 경로로 시작"), (14, "상수만으로 만든 포함")):
            if any(g[0] == ln for g in got):
                bad.append(f"세부 규칙: {ln}행({why})은 빠져야 함")
        for ln, cat, why in ((9, "SQLI", "값이 들어가는 형식 문자열"), (10, "SQLI", "이스케이프가 아닌 함수로 감싼 값"),
                             (13, "REDIRECT", "요청 값으로 이동"), (15, "PATH", "변수가 섞인 포함")):
            if (ln, cat) not in got:
                bad.append(f"세부 규칙: {ln}행({why})은 남아야 함")
    JS = """function setPath(obj, path, value) {
  const parts = path.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const key = parts[i];
    cur[key] = cur[key] || {};
    cur = cur[key];
  }
}
function tally(rows) {
  const out = {};
  for (const r of rows) {
    out[r.group][r.name] = r.value;
  }
  for (let i = 0; i < rows.length; i++) { out[i] = rows[i]; }
  return out;
}
"""
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "m.js").write_text(JS, encoding="utf-8")
        got = {(r["line"], r["where"]) for r in S.scan(Path(d), cats={"PROTO"})}
        if (6, "객체를 따라 내려가며 쓰기") not in got or (13, "두 단계 키에 쓰기") not in got:
            bad.append(f"계산된 키 쓰기 자리를 못 잡음: {sorted(got)}")
        if any(g[0] == 15 for g in got):
            bad.append("인덱스 변수로 쓰는 자리(15행)는 빠져야 함")
    NEW = {
        "r.ts": "function render(span, css, n) {\n"
                "  let h = `<span style=\"${css}\">x</span>`;\n"                       # 2: 속성값
                "  h += `<a href=\"${escapeHtml(span.href)}\">y</a>`;\n"               # 이스케이프 → 안 잡는다
                "  h += `<td colspan=\"${n}\">${span.text}</td>`;\n"                   # 4: 속성값 (n 은 이름만으로 안 뺀다)
                "  return h;\n}\n",
        "h.php": "<?php\nfunction name($dir, $id) {\n"
                 "  return \\sprintf('%s/%s', $dir, $id);\n"                           # 3: 값만으로 짠 경로
                 "  $u = sprintf('%s/%s', $owner, $repo);\n}\n",                        # 경로 낱말 없음 → 안 잡는다
        "b.mjs": "function w(backupDir, file, c) {\n  let outputFile = backupDir\n"
                 "  outputFile += `/${file}.json`\n"                                    # 3: 폴더에 이름 붙이기
                 "  const apiUrl = base + `/${file}`\n}\n",                             # url → 안 잡는다
        "s.go": "package s\n\nfunc q(h *H, c Ctx, query Q) {\n"
                "\titems, err := h.svc.Query(c.Request().Context(), query.RawQuery)\n"  # 4: 질의 전체가 요청 필드
                "\trows, _ := h.db.Query(c.Ctx(), h.sql)\n}\n",                          # 자기 필드 → 안 잡는다
    }
    with tempfile.TemporaryDirectory() as d:
        for rel, body in NEW.items():
            (Path(d) / rel).write_text(body, encoding="utf-8")
        got = {(r["file"], r["line"], r["where"]) for r in S.scan(Path(d))}
        for w in (("r.ts", 2, "속성값에 끼워 넣기"), ("h.php", 3, "값만으로 짠 경로"), ("b.mjs", 3, "폴더에 이름을 붙여 경로 만들기"),
                  ("s.go", 4, "질의 전체가 요청 필드")):
            if w not in got:
                bad.append(f"새 규칙이 못 잡음: {w} / {sorted(got)}")
        for f, ln in (("r.ts", 3), ("h.php", 4), ("b.mjs", 4), ("s.go", 5)):
            if any(g[0] == f and g[1] == ln for g in got):
                bad.append(f"빠져야 할 자리가 잡힘: {f}:{ln}")
    if bad:
        print("FAIL find_sinks")
        for b in bad:
            print("  -", b)
        return 1
    print(f"OK find_sinks (자리 {len(WANT)}개, 제외 확인 8개)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
