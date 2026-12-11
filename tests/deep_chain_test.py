"""메서드 체인이 수백 단 이어진 파일(PHP 설정 트리 빌더)에서 호출 대상 해석이 재귀 한도를 넘어 분석 전체가 죽던 버그의 회귀 테스트."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer.code.run import analyze  # noqa: E402

NL = chr(10)


def main() -> int:
    links = "".join(NL + "      ->node('n%d')" % i for i in range(700))
    src = NL.join([
        "<?php", "namespace App;",
        "class B { public function node(string $n): B { return $this; } public function end(): B { return $this; } }",
        "class Conf {", "  public function build(B $b) {", "    $b" + links, "      ->end();",
        "    system($_GET['c']);", "  }", "}", ""])
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        root = Path(td) / "src"
        (root / "app").mkdir(parents=True)
        (root / "app" / "Conf.php").write_text(src, encoding="utf-8")
        out = Path(td) / "out"
        analyze(root, out, 1)
        rules = {f["sink"]["rule"] for f in json.loads((out / "findings.json").read_text(encoding="utf-8"))}
    if "php-exec" not in rules:
        print("FAIL 긴 체인 뒤의 sink 를 놓침:", sorted(rules))
        return 1
    print("OK 긴 메서드 체인")
    return 0


if __name__ == "__main__":
    sys.exit(main())
