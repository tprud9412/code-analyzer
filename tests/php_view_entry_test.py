"""PHP 뷰 조각은 주소로 직접 여는 페이지가 아니다.

  python tests/php_view_entry_test.py

클래스 선언 없이 `$this->` 를 쓰는 PHP 파일은 프레임워크가 객체 메서드 안에서 include 하는 뷰·템플릿이다 (직접 열면 첫 `$this` 에서 죽는다).
이런 파일에 "이 페이지에 인가가 있는가" 후보를 붙이지 않는다. `$this` 없이 요청 값을 읽는 일반 PHP 페이지는 그대로 진입점이다.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VIEW = """<?php
$title = $this->getTitle();
$rows = $this->Rows->find($this->getRequest()->getQuery('q'));
?>
<h1><?php echo h($title) ?></h1>
<?php foreach ($rows as $r): ?><p><?php echo h($r) ?></p><?php endforeach; ?>
"""
PAGE = """<?php
include 'db.php';
$id = $_GET['id'];
$res = mysqli_query($conn, "DELETE FROM notes WHERE id = " . $id);
echo "done";
"""


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "src" / "grp" / "app"
        (src / "templates" / "Admin").mkdir(parents=True)
        (src / "templates" / "Admin" / "edit.php").write_text(VIEW, encoding="utf-8")
        (src / "delete_note.php").write_text(PAGE, encoding="utf-8")
        out = Path(td) / "out"
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                            "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not (out / "candidates.json").exists():
            print("FAIL 분석 실패:", r.stdout[-400:], r.stderr[-400:])
            return 1
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
        low = json.loads((out / "candidates_low.json").read_text(encoding="utf-8")) if (out / "candidates_low.json").exists() else []
    every = cands + (low if isinstance(low, list) else [])
    files = {str(c.get("file")).replace(chr(92), "/") for c in every if "인가 검토" in str(c.get("title"))}
    errs = []
    if any(f.endswith("templates/Admin/edit.php") for f in files):
        errs.append(f"`$this` 를 쓰는 뷰 조각에 인가 검토 후보가 붙었다 → {sorted(files)}")
    page = [c for c in every if str(c.get("file")).replace(chr(92), "/").endswith("delete_note.php")]
    if not page:
        errs.append("요청 값을 SQL 에 넣는 일반 PHP 페이지(delete_note.php)의 후보가 사라졌다")
    elif not any("직접 접근" in str(c.get("title")) for c in page):
        errs.append(f"일반 PHP 페이지가 직접 접근 진입점으로 잡히지 않았다 → {[c.get('title') for c in page]}")
    if errs:
        print("FAIL PHP 뷰 조각 진입점:", *errs, sep=chr(10) + "  ")
        return 1
    print("OK PHP 뷰 조각은 진입점이 아니다 (뷰 1 제외, 페이지 1 유지)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
