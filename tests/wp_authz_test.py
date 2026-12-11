"""WordPress 플러그인의 권한 확인 누락 (admin-ajax 처리기) — Wordfence 2024 집계에서 XSS 다음으로 많은 유형.

  python tests/wp_authz_test.py

권한 확인이 없는 처리기만 잡고, current_user_can() 이 있거나 권한 헬퍼를 부르거나 상태를 바꾸지 않는 처리기는 잡지 않는다.
권한 확인을 한 올바른 코드(current_user_can 을 쓴 줄)에 점검 후보를 붙이던 규칙이 되살아나면 실패한다.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = r'''<?php
/* Plugin Name: Demo */
add_action('wp_ajax_demo_save', 'demo_save');
add_action('wp_ajax_demo_save_checked', 'demo_save_checked');
add_action('wp_ajax_nopriv_demo_reset', 'demo_reset');

function demo_save() {
    update_option('demo_setting', $_POST['value']);
    wp_send_json_success();
}

function demo_save_checked() {
    if (!current_user_can('manage_options')) { wp_die('no'); }
    check_ajax_referer('demo');
    update_option('demo_setting', sanitize_text_field($_POST['value']));
    wp_send_json_success();
}

function demo_reset() {
    global $wpdb;
    $wpdb->query("DELETE FROM {$wpdb->prefix}demo WHERE id = " . $_POST['id']);
    delete_option('demo_setting');
}

add_action('wp_ajax_demo_helper', 'demo_helper');
function demo_helper() {
    demo_check_permission();
    update_option('demo_setting', $_POST['value']);
}
add_action('wp_ajax_demo_read', 'demo_read');
function demo_read() {
    wp_send_json(get_option('demo_setting'));
}
add_action('wp_ajax_demo_nonce_only', 'demo_nonce_only');
function demo_nonce_only() {
    check_ajax_referer('demo');
    wp_delete_post(intval($_POST['id']));
}
'''


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "src" / "grp" / "plug"
        src.mkdir(parents=True)
        (src / "plugin.php").write_text(PLUGIN, encoding="utf-8")
        out = Path(td) / "out"
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                            "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not (out / "candidates.json").exists():
            print("FAIL 분석 실패:", r.stdout[-400:], r.stderr[-400:])
            return 1
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    got = sorted((c["fn"], c["facts"]["sev"]) for c in cands if (c.get("facts") or {}).get("rule") == "wp-ajax-missing-capability")
    want = [("demo_nonce_only", "medium"), ("demo_reset", "high"), ("demo_save", "high")]
    errs = []
    if got != want:
        errs.append(f"권한 확인 누락: {want} 이어야 한다 → {got}")
    first = [c["fn"] for c in cands[:3]]
    if "demo_save" not in first:
        errs.append(f"권한 확인 누락 후보가 검토 순서 맨 앞에 와야 한다 → {first}")
    noisy = [c["fn"] for c in cands if c["fn"] == "demo_save_checked" and c["type"] == "INJECTION"]
    if noisy:
        errs.append("권한 확인을 한 처리기(demo_save_checked)에 후보가 붙으면 안 된다")
    if errs:
        print("FAIL WordPress 권한 확인:", *errs, sep=chr(10) + "  ")
        return 1
    print("OK WordPress 권한 확인 누락 (잡을 것 3, 안 잡을 것 3)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
