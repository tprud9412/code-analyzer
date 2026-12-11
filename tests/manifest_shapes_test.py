"""객체가 아닌 매니페스트(배열·문자열뿐인 package.json / composer.json / tsconfig.json — 테스트 픽스처에 흔하다)를 만나면
저장소 추출이 예외로 끝나 그 저장소가 통째로 0건이 되던 버그의 회귀 테스트."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer.code.run import analyze  # noqa: E402

FILES = {
    "package.json": '{"name": "app", "version": "1.0.0"}',
    "tsconfig.json": '{"compilerOptions": {"baseUrl": "."}}',
    "src/run.js": 'const { exec } = require("child_process");\nconst express = require("express");\nconst app = express();\n'
                  'app.get("/run", (req, res) => { exec("ls " + req.query.dir, (e, out) => res.send(out)); });\n',
    "fixtures/a/package.json": "[1, 2]",
    "fixtures/a/composer.json": "[]",
    "fixtures/a/tsconfig.json": '{"compilerOptions": ["paths"]}',
    "fixtures/b/package.json": '{"name": 7, "main": ["a"]}',
    "fixtures/b/tsconfig.json": '{"compilerOptions": {"paths": "x", "baseUrl": 3}}',
    "fixtures/c/package.json": '"just a string"',
    "fixtures/c/composer.json": '{"name": ["x"]}',
    "fixtures/c/tsconfig.json": '[{"compilerOptions": {}}]',
    "fixtures/d/package.json": "null",
}


def main() -> int:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        root = Path(td) / "src"
        for rel, body in FILES.items():
            p = root / "app" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body + chr(10), encoding="utf-8")
        out = Path(td) / "out"
        analyze(root, out, 1)
        hits = [f for f in json.loads((out / "findings.json").read_text(encoding="utf-8"))
                if f["sink"]["cat"] == "CMDI" and f["sink"]["file"].replace(chr(92), "/").endswith("src/run.js")]
    if not hits:
        print("FAIL 매니페스트 모양 때문에 저장소 분석이 비었다")
        return 1
    print("OK 객체가 아닌 매니페스트")
    return 0


if __name__ == "__main__":
    sys.exit(main())
