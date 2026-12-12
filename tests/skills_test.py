"""스킬 모음집: 형식·색인 최신 여부, 검색, 검증 함수 목록."""
import io
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skills"))
import find_validators as F  # noqa: E402
import skilllib as L  # noqa: E402


def run(*a):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    r = subprocess.run([sys.executable, *a], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", env=env)
    return r.returncode, r.stdout + r.stderr


def main() -> int:
    bad = []
    rc, out = run("skills/build_index.py", "--check")
    if rc != 0:
        bad.append("색인 검사 실패: " + out[-300:])
    idx = L.load()
    if len(idx["sections"]) < 80:
        bad.append("섹션 수가 줄었다")
    for q, want in ((["IPv6", "사설"], "ssrf.ip-encoding"), (["--cat", "XXE"], "xxe.default-parser"),
                    (["--rule", "java-xxe-dom"], "xxe.default-parser"), (["--cwe", "601"], "redirect.local-check"),
                    (["--rule", "java-xxe-anything"], "xxe.default-parser")):
        rc, out = run("skills/search.py", *q)
        if want not in out:
            bad.append(f"검색 {q} 에 {want} 없음")
    rc, out = run("skills/search.py", "--id", "redirect.local-check", "--show")
    if "AI 지시" not in out:
        bad.append("--show 에 본문 없음")

    src = {
        "net/guard.go": "package net\n\nfunc isBlockedIP(ip net.IP) bool {\n\treturn ip.IsPrivate()\n}\n\nfunc Start() {}\n",
        "web/Url.php": "<?php\nclass Url {\n    public static function sanitizeLocalUrl($url) {\n        return $url;\n    }\n"
                       "    public function render() {}\n}\n",
        "io/Filter.java": "class Filter {\n    protected Class<?> resolveClass(ObjectStreamClass d) {\n        return null;\n    }\n"
                          "    void readAll() {}\n}\n",
        "net/guard_test.go": "package net\n\nfunc isBlockedIPHelper() {}\n",
        "vendor/x/y.go": "package x\n\nfunc isPrivateIP() {}\n",
    }
    with tempfile.TemporaryDirectory() as d:
        for rel, text in src.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            io.open(p, "w", encoding="utf-8", newline="\n").write(text)
        rows = F.scan(Path(d), idx)
    got = {r["name"]: r["skills"] for r in rows}
    for nm, sid in (("isBlockedIP", "ssrf.ip-encoding"), ("sanitizeLocalUrl", "redirect.local-check"),
                    ("resolveClass", "deser.allowlist")):
        if sid not in got.get(nm, []):
            bad.append(f"{nm} 에 {sid} 가 안 붙음: {got.get(nm)}")
    extra = set(got) - {"isBlockedIP", "sanitizeLocalUrl", "resolveClass"}
    if extra:
        bad.append(f"목록에 들면 안 되는 함수: {sorted(extra)}")

    if bad:
        print("FAIL")
        for b in bad:
            print("  " + b)
        return 1
    print(f"OK 스킬 모음집 (유형 {len(idx['types'])}, 섹션 {len(idx['sections'])}, 검색 6, 검증 함수 3 / 제외 4)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
