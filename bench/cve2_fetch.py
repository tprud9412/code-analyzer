"""cve2 수정 커밋(post)과 부모(pre)를 얕게 받는다. 프로젝트 코드는 실행하지 않음 (hooks 비활성)."""
import json, os, subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

S = Path(__file__).resolve().parent
# CVE 소스는 저장소 밖(벤치 작업 폴더)에 받는다. CVE2_DIR 또는 CA_BENCH 로 지정.
D = Path(os.environ.get("CVE2_DIR") or (Path(os.environ["CA_BENCH"]) / "cve2" if os.environ.get("CA_BENCH") else S / "cve2"))
picks = json.load(open(D / "fetch_plan.json"))


def fetch(repo, sha, dest: Path):
    if (dest / ".git").exists() and any(p.name != ".git" for p in dest.iterdir()):
        return "cached"
    dest.mkdir(parents=True, exist_ok=True)
    base = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.longpaths=true", "-c", "core.symlinks=false"]
    cmds = [["git", "init", "-q"], ["git", "remote", "add", "origin", f"https://github.com/{repo}.git"],
            base + ["fetch", "-q", "--depth", "1", "--filter=blob:limit=5m", "origin", sha],
            base + ["-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"]]
    for c in cmds:
        r = subprocess.run(c, cwd=dest, capture_output=True, text=True, timeout=1200)
        if r.returncode != 0 and c[1] != "remote":
            return "FAIL " + " ".join(c[-3:]) + " " + r.stderr.strip()[:150]
    return "ok"


def job(p):
    a = fetch(p["repo"], p["pre"], D / "pre" / "grp" / p["cve"])
    b = fetch(p["repo"], p["post"], D / "post" / "grp" / p["cve"])
    return f"{p['cve']} {p['repo']} pre={a} post={b}"


with ThreadPoolExecutor(2) as ex:
    for line in ex.map(job, picks):
        print(line, flush=True)
