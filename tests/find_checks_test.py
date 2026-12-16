"""skills/find_checks.py: 줄 모양으로 잡는 판단·설정 자리. 잡아야 할 줄과 잡으면 안 되는 줄을 함께 확인한다."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills"))
import find_checks as C  # noqa: E402

SRC = """if !cfg.AllowLoopback && (ip.IsLoopback() || ip.IsUnspecified()) {
    return errBlocked
}
if strings.HasPrefix(path, prefix) {
    return deny(w)
}
if strings.HasPrefix(name, "tmp") {
    count++
}
const WRITE_COMMANDS = new Set(["click", "type"]);
const names = new Set(["a", "b"]);
const esc = v.replace(/a/g, "b").replace(/c/g, "d").replace(/e/g, "f");
cmd.extend(["--resume", self._options.resume])
cmd.extend(["--verbose", "--json"])
app.listen(port);
app.listen(port, "127.0.0.1");
const el = document.createElement(realElmName);
const div = document.createElement("div");
"""
WANT = {(1, "IPCHK"), (4, "PREFIX"), (10, "LIST"), (12, "ESC"), (13, "ARGV"), (15, "LISTEN"), (17, "ESCOFF")}
NOT = {7, 11, 14, 16, 18}


def main() -> int:
    got = {(r[0], r[1]) for r in C.scan_lines(SRC, "js")}
    bad = [f"못 잡음: {w}" for w in sorted(WANT - got)] + [f"잡으면 안 되는 줄: {g}" for g in sorted(got) if g[0] in NOT]
    if bad:
        print("FAIL find_checks")
        for b in bad:
            print("  -", b)
        return 1
    print(f"OK find_checks (자리 {len(WANT)}개, 제외 확인 {len(NOT)}개)")
    return 0


def _cfgfile_cases():
    import find_checks as FC2
    hit = FC2.scan_lines('    path = directory / ENV_FILENAME\n    cfg = Config(self.root / "pdm.toml")\n    p = os.path.join(base, ".npmrc")\n', "python")
    assert [c for _n, c, _w, _p in hit].count("CFGFILE") == 3, hit
    miss = FC2.scan_lines('    p = os.path.join(os.path.expanduser("~"), ".npmrc")\n    v = root / ".venv"\n    q = a / "data.bin"\n', "python")
    assert not [c for _n, c, _w, _p in miss if c == "CFGFILE"], miss


if __name__ == "__main__":
    _cfgfile_cases()
    print("OK find_checks 설정 파일 규칙 (자리 3개, 제외 확인 3개)")
    sys.exit(main())
