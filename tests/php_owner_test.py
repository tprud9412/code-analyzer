"""PHP 소유자 확인 누락 (IDOR): 사용자 소유 테이블을 요청의 id 만으로 읽거나 지우는 진입점.

  python tests/php_owner_test.py

소유 테이블이라는 근거(다른 곳의 user_id 조건·INSERT 열·SELECT 열)가 저장소 안에 있을 때만 잡는다.
소유자 조건이 있는 질의, 소유자를 비교하는 처리기, 공용 테이블, 관리자 경로는 잡지 않는다.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = {'admin/invoice_admin.php': '<?php\n'
                            'session_start();\n'
                            "require '../db.php';\n"
                            "if (empty($_SESSION['is_admin'])) { http_response_code(403); exit; }\n"
                            '$stmt = $pdo->prepare("SELECT * FROM invoices WHERE id = ?");\n'
                            "$stmt->execute([$_GET['id']]);\n"
                            'echo json_encode($stmt->fetch());\n',
 'db.php': '<?php $pdo = new PDO(getenv("DSN"));\n',
 'invoice.php': '<?php\n'
                'session_start();\n'
                "require 'db.php';\n"
                "if (!isset($_SESSION['uid'])) { http_response_code(401); exit; }\n"
                '$stmt = $pdo->prepare("SELECT * FROM invoices WHERE id = ?");\n'
                "$stmt->execute([$_GET['id']]);\n"
                'echo json_encode($stmt->fetch());\n',
 'invoice_new.php': '<?php\n'
                    'session_start();\n'
                    "require 'db.php';\n"
                    "if (!isset($_SESSION['uid'])) { http_response_code(401); exit; }\n"
                    '$pdo->prepare("INSERT INTO invoices (user_id, amount) VALUES (?, ?)")->execute([$_SESSION[\'uid\'], '
                    "intval($_POST['amount'])]);\n",
 'note_delete.php': '<?php\n'
                    'session_start();\n'
                    "require 'db.php';\n"
                    "if (!isset($_SESSION['uid'])) { http_response_code(401); exit; }\n"
                    "$id = intval($_POST['id']);\n"
                    '$pdo->prepare("DELETE FROM notes WHERE id = ?")->execute([$id]);\n'
                    'echo "ok";\n',
 'note_delete_owned.php': '<?php\n'
                          'session_start();\n'
                          "require 'db.php';\n"
                          "if (!isset($_SESSION['uid'])) { http_response_code(401); exit; }\n"
                          "$id = intval($_POST['id']);\n"
                          '$row = $pdo->query("SELECT owner_id FROM notes WHERE id = " . $id)->fetch();\n'
                          "if ($row['owner_id'] != $_SESSION['uid']) { http_response_code(403); exit; }\n"
                          '$pdo->prepare("DELETE FROM notes WHERE id = ?")->execute([$id]);\n'
                          'echo "ok";\n',
 'order.php': '<?php\n'
              'session_start();\n'
              "require 'db.php';\n"
              "if (!isset($_SESSION['uid'])) { http_response_code(401); exit; }\n"
              '$stmt = $pdo->prepare("SELECT * FROM orders WHERE id = ? AND user_id = ?");\n'
              "$stmt->execute([$_GET['id'], $_SESSION['uid']]);\n"
              'echo json_encode($stmt->fetch());\n',
 'product.php': '<?php\n'
                'session_start();\n'
                "require 'db.php';\n"
                "if (!isset($_SESSION['uid'])) { http_response_code(401); exit; }\n"
                '$stmt = $pdo->prepare("SELECT * FROM products WHERE id = ?");\n'
                "$stmt->execute([$_GET['id']]);\n"
                'echo json_encode($stmt->fetch());\n'}


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        for rel, text in FILES.items():
            p = Path(td) / "src" / "grp" / "app" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        out = Path(td) / "out"
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                            "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not (out / "candidates.json").exists():
            print("FAIL 분석 실패:", r.stdout[-400:], r.stderr[-400:])
            return 1
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    got = sorted(c["file"] for c in cands if (c.get("facts") or {}).get("rule") == "php-missing-owner-check")
    want = ["app/invoice.php", "app/note_delete.php"]
    if got != want:
        print(f"FAIL PHP 소유자 확인 누락: {want} 이어야 한다 → {got}")
        return 1
    print(f"OK PHP 소유자 확인 누락 (잡을 것 2, 안 잡을 것 {len(FILES) - 2})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
