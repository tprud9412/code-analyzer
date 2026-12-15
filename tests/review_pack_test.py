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
        assert set(ix["left_out"]) == {"A", "B1", "B2", "B3", "B4", "B5"} and not any(ix["left_out"].values()), ix["left_out"]
        b1 = io.open(out / "batch_01.md", encoding="utf-8").read()
        b2 = io.open(out / "batch_02.md", encoding="utf-8").read()
        assert "`k1`" in b1 and "A 후보 판정" in b1 and "readfile" in b1 and "## 할 일" in b1 and "결론 규칙" in b1
        assert "$t_order" in b2 and "    4> " in b2 and "점검 항목" in b2 and "sqli.identifier" in b2 and "바인딩·따옴표 이스케이프로는 막을 수 없다" in b2
        guide = io.open(out / "00_GUIDE.md", encoding="utf-8").read()
        assert "answers_NN.json" in guide and "UNSURE" in guide and "steps" in guide
        tiny = RP.make(src, an, None, budget=1, wide=True)                             # 예산이 모자라면 넣지 못한 것을 센다
        assert sum(tiny["left_out"].values()) >= 1 and len(tiny["packets"]) < len(wide["packets"]), tiny["left_out"]
        only_a = RP.make(src, an, None, only="A")
        assert {p["kind"] for p in only_a["packets"]} == {"A"}
        print(f"OK review_pack (묶음 {len(ix['packets'])}개, batch {ix['batches']}개, 소스 대비 {ix['ratio'] * 100:.0f}%)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
