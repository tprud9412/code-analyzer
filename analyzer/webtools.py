"""대시보드에서 명령줄 기능을 그대로 쓰기.

앱 분석·GitLab 받기·레포/라우트 목록·회차 비교·AI 검토 자료·점검 스크립트를 `cli.py` / `skills/*.py` 를 자식 프로세스로 돌려 실행한다.
- 같은 명령을 부르므로 결과가 명령줄과 같다. 중지하면 자식 프로세스 트리를 끝낸다.
- 명령줄의 옵션은 화면에도 모두 있다 (tests/options_test.py 가 빠진 것을 잡는다).
- 결과: 분석은 <out>/runs/<id>/ (끝나면 바로 불러온다), 나머지는 <out>/tools/<id>/ (job.json · job.log · 결과 파일). 둘 폴더를 따로 정하면 그 폴더.
- 셸을 거치지 않는다. 폴더·파일은 실제로 있는지 확인한 절대 경로만, 나머지 값은 `--옵션=값` 이나 정해진 목록·숫자로만 넘긴다.
- GitLab 토큰은 자식 프로세스의 환경변수로만 넘기고 어디에도 저장하지 않는다.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import fetch, net

HOME = Path(__file__).resolve().parent.parent
CLI, SKILLS = HOME / "cli.py", HOME / "skills"
APP_EXT = (".apk", ".xapk", ".apks", ".aab", ".ipa")
FILE_EXT = {"app": APP_EXT, "yml": (".yml", ".yaml"), "pem": (".pem", ".crt", ".cer"), "txt": (".txt", ".map", ".zip"), "json": (".json",)}
FEATURE_KINDS = ("guess", "send", "once", "step", "trust")
APP_KINDS = ("link", "web", "key", "bio", "store", "net", "act", "guard", "check")
PACK_KINDS = ("B0", "B1", "B2", "B3", "GATES")
SINK_KINDS = ("SQLI", "CMDI", "CODE", "REDIRECT", "PATH", "PROTO")
TEXT_ONLY = ("trace", "cross_check", "save_review")            # 결과를 글로만 내는 명령: 화면 출력을 result.txt 로 남긴다
LABEL = {"app": "앱 분석", "fetch": "GitLab 받기", "all": "GitLab 받아서 분석", "inventory": "레포 목록", "gateway": "라우트 목록", "diff": "회차 비교",
         "review_pack": "AI 검토 팩", "feature_pack": "남용·업무 흐름 자료", "app_pack": "모바일 앱 자료", "find_validators": "검증 함수 찾기", "find_sinks": "위험 동작 자리 찾기",
         "find_memory": "C/C++ 메모리 자리 찾기", "trace": "위치 역추적", "cross_check": "AI 답 맞춰 보기", "save_review": "AI 결과 넣기"}
PREVIEW_MAX = 2_000_000


class JobStopped(BaseException):
    """사용자가 중지함. 중간의 `except Exception` 에 잡히지 않게 BaseException"""


# ----------------------------------------------------------------------------- 입력 확인
def folder_arg(v, what: str = "폴더") -> Path:
    if not str(v or "").strip():
        raise ValueError(f"{what}를 지정하세요")
    p = Path(str(v).strip().strip('"')).expanduser().resolve()
    if not p.is_dir():
        raise ValueError(f"{what}가 없습니다: {p}")
    return p


def file_arg(v, what: str) -> str:
    """고르지 않았으면 "" """
    p = str(v or "").strip().strip('"')
    if p and not Path(p).expanduser().is_file():
        raise ValueError(f"{what}이 없습니다: {p}")
    return str(Path(p).expanduser().resolve()) if p else ""


def place(v, default: Path, what: str = "결과를 둘 폴더") -> Path:
    """결과를 쓸 폴더. 적지 않으면 default. 없는 폴더는 만들어지므로 파일이 아닌지만 본다"""
    p = str(v or "").strip().strip('"')
    if not p:
        return default
    got = Path(p).expanduser().resolve()
    if got.exists() and not got.is_dir():
        raise ValueError(f"{what}가 아니라 파일입니다: {got}")
    return got


def aliases_arg(b: dict) -> list[str]:
    """서비스 별칭 파일: 화면에서 고른 것, 없으면 대시보드를 켤 때 정한 것"""
    from .code.run import ALIAS_EXTRA
    p = file_arg(b.get("aliases"), "서비스 별칭 파일") or (str(ALIAS_EXTRA[0]) if ALIAS_EXTRA else "")
    return ["--aliases", p] if p else []


def picked(v, known: tuple) -> list[str]:
    return [k for k in known if k in (v if isinstance(v, list) else str(v or "").split(","))]


def int_arg(v, default: int, lo: int, hi: int) -> int:
    try:
        return min(hi, max(lo, int(v)))
    except (TypeError, ValueError):
        return default


def new_id(base: Path, prefix: str, name: str = "") -> str:
    stem = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + prefix + ("-" + re.sub(r"[^\w\-]", "_", name)[:40] if name else "")
    rid, n = stem, 1
    while (base / rid).exists():
        n += 1
        rid = f"{stem}-{n}"
    return rid


def run_source(st, b: dict) -> tuple[Path, Path]:
    """(소스 폴더, 분석 결과 폴더): 고른 회차와 그 안의 레포. folder 를 주면 소스만 그 폴더로"""
    rid = b.get("run") or st.run_id
    rd = st.run_path(rid) if rid and re.fullmatch(r"[\w\-]+", rid) else None
    if rd is None:
        raise ValueError("분석 회차를 고르세요 (먼저 분석을 실행하거나 불러오세요)")
    if b.get("folder"):
        return folder_arg(b["folder"]), rd
    root = Path(json.loads((rd / "run.json").read_text(encoding="utf-8"))["root"])
    repo = b.get("repo") or ""
    if repo:
        if repo not in run_repos(rd):
            raise ValueError(f"이 회차에 없는 레포입니다: {repo}")
        root = root / repo
    return folder_arg(root, "소스 폴더"), rd


def run_repos(rd: Path) -> list[str]:
    """회차의 레포: 검토 대상이 많은 것부터"""
    try:
        repos = [r["repo"] for r in json.loads((rd / "inventory.json").read_text(encoding="utf-8"))]
        n = Counter(c.get("repo") for c in json.loads((rd / "candidates.json").read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return []
    return sorted(repos, key=lambda r: (-n[r], r))


def gitlab_args(b: dict) -> tuple[str, str, str, dict]:
    """화면에서 받은 GitLab 입력 → (주소, 그룹, 토큰, {ca, verify, include_archived})"""
    url, group = fetch.target(b.get("gitlab") or os.environ.get("GITLAB_URL") or "", b.get("group") or ("" if b.get("gitlab") else os.environ.get("GITLAB_GROUP")) or "")
    token = str(b.get("token") or "").strip() or os.environ.get("GITLAB_TOKEN", "").strip()
    if not token:
        raise ValueError("GitLab 토큰이 필요합니다 (read_api, read_repository 권한)")
    if not re.fullmatch(r"[\x21-\x7e]+", token):
        raise ValueError("토큰에 쓸 수 없는 글자가 있습니다. GitLab 에서 토큰만 다시 복사해 넣으세요")
    return url, group, token, {"ca": net.ca_file(b.get("ca_file") or os.environ.get("GITLAB_CA_FILE", "")), "verify": not b.get("no_verify"),
                               "include_archived": bool(b.get("archived"))}


# ----------------------------------------------------------------------------- 명령 만들기
def build(st, kind: str, b: dict) -> dict:
    """→ {argv, env, out(결과 폴더), dir(작업 기록 폴더. 분석 회차면 None), id, load(끝나면 불러올 회차), params(기록에 남길 값)}. 잘못된 값이면 ValueError"""
    if kind not in LABEL:
        raise ValueError(f"없는 도구입니다: {kind}")
    py, cli, env = sys.executable, str(CLI), {}
    workers = "--workers=" + str(int_arg(b.get("workers"), st.workers, 1, 64))
    runs, tools = st.out / "runs", st.out / "tools"
    name = ["--name=" + str(b["name"]).strip()[:80]] if str(b.get("name") or "").strip() else []       # 지난 분석 목록에 보일 이름
    load, params, job, copy = None, {}, True, None
    if kind == "app":
        files = []
        for f in b.get("files") or []:
            p = Path(str(f).strip().strip('"')).expanduser().resolve()
            if p.is_dir():
                found = sorted(x for x in p.iterdir() if x.suffix.lower() in APP_EXT)
                if not found:
                    raise ValueError(f"폴더에 앱 파일이 없습니다: {p}")
                files += found
            elif p.is_file() and p.suffix.lower() in APP_EXT:
                files.append(p)
            else:
                raise ValueError(f"앱 파일(apk·xapk·apks·aab·ipa)이 아니거나 없습니다: {p}")
        if not files:
            raise ValueError("앱 파일을 고르세요")
        names = str(b.get("names") or "").strip().strip('"')
        if names and not Path(names).expanduser().exists():
            raise ValueError(f"이름 대응표 파일이 없습니다: {names}")
        only_unpack = bool(b.get("unpack_only"))
        rid = new_id(runs, "app", b.get("name") or files[0].stem)
        out = place(b.get("out"), runs / rid)
        argv = [py, cli, "app", *map(str, files), "--out", str(out), workers]
        argv += ["--get-tools"] * bool(b.get("get_tools")) + ["--unpack-only"] * only_unpack + (["--names", str(Path(names).expanduser().resolve())] if names else []) + name
        argv += ["--src", str(place(b["src"], out, "푼 소스를 둘 폴더"))] if str(b.get("src") or "").strip() else []
        load, job = None if only_unpack else rid, False
        params = {"files": [str(f) for f in files], "unpack_only": only_unpack}
    elif kind in ("fetch", "all"):
        url, group, token, opt = gitlab_args(b)
        if not str(b.get("dest") or "").strip():
            raise ValueError("받을 폴더를 지정하세요")
        env["GITLAB_TOKEN"] = token
        dest = Path(str(b["dest"]).strip().strip('"')).expanduser().resolve()
        base = runs if kind == "all" else tools
        rid = new_id(base, "gitlab", group)
        out = place(b.get("out"), base / rid) if kind == "all" else base / rid
        argv = [py, cli, kind, "--gitlab=" + url, "--group=" + group, "--dest", str(dest), "--report", str(out / "projects.csv"), workers]
        argv += ["--out", str(out), *name, *aliases_arg(b)] if kind == "all" else []
        argv += ["--ca-file", opt["ca"]] * bool(opt["ca"]) + ["--no-verify-tls"] * (not opt["verify"]) + ["--archived"] * opt["include_archived"]
        if str(b.get("report") or "").strip():             # 받은 결과를 적을 파일을 따로 정했다. 폴더를 골랐으면 그 안에
            to = Path(str(b["report"]).strip().strip('"')).expanduser().resolve()
            copy = out / "projects.csv", to / "projects.csv" if to.is_dir() else to
        load, job = (rid, False) if kind == "all" else (None, True)
        params = {"gitlab": url, "group": group, "dest": str(dest)}
    elif kind in ("inventory", "gateway"):
        root = folder_arg(b.get("root"))
        rid = new_id(tools, kind)
        out = place(b.get("out"), tools / rid)
        argv = [py, cli, kind, "--root", str(root), "--out", str(out), workers, *aliases_arg(b)]
        params = {"root": str(root)}
    elif kind == "trace":
        root, locs = folder_arg(b.get("root")), [x.strip() for x in str(b.get("loc") or "").splitlines() if x.strip()]
        bad = [x for x in locs if x.startswith("-") or not re.search(r":\d+$", x)]
        if bad or not locs:
            raise ValueError(f"위치는 '레포/경로/파일:줄번호' 로 적으세요: {bad[0] if bad else '(비어 있음)'}")
        rid = new_id(tools, kind)
        out = place(b.get("out"), tools / rid)
        argv = [py, cli, "trace", *locs, "--root", str(root), "--out", str(out), workers, *aliases_arg(b)]
        params = {"root": str(root)}
    elif kind == "cross_check":
        pack = folder_arg(b.get("pack"), "팩 폴더")
        rid = new_id(tools, kind)
        out = tools / rid
        argv = [py, str(SKILLS / "cross_check.py"), str(pack), "--again", b["again"] if b.get("again") in ("p1", "all", "vuln") else "p1",
                "--batch-lines", str(int_arg(b.get("batch_lines"), 700, 100, 10_000))] + ["--skip-missing"] * bool(b.get("skip_missing"))
        params = {"source": str(pack)}
    elif kind == "save_review":
        rows, src = file_arg(b.get("file"), "결과 파일"), folder_arg(b.get("folder"), "소스 폴더")
        if not rows:
            raise ValueError("결과 파일(JSON)을 고르세요")
        rid = new_id(tools, kind)
        out = tools / rid
        rd = st.run_path(b["run"]) if re.fullmatch(r"[\w\-]+", str(b.get("run") or "")) else None
        argv = [py, str(SKILLS / "save_review.py"), rows, "--src", str(src)] + (["--analysis", str(rd)] if rd else [])
        for k in ("model", "name", "summary", "session"):
            v = " ".join(str(b.get(k) or "").split())[:500]
            if v.startswith("--"):
                raise ValueError(f"'--' 로 시작하는 값은 쓸 수 없습니다: {v}")
            argv += ["--" + k, v] if v else []
        params = {"source": str(src)}
    elif kind == "diff":
        dirs = []
        for k, what in (("base", "이전 회차"), ("current", "현재 회차")):
            v = str(b.get(k) or "")
            d = st.run_path(v) if re.fullmatch(r"[\w\-]+", v) else None
            d = d or folder_arg(v, what)
            if not (d / "candidates.json").exists():
                raise ValueError(f"{what} 폴더에 candidates.json 이 없습니다: {d}")
            dirs.append(d)
        if dirs[0] == dirs[1]:
            raise ValueError("서로 다른 두 회차를 고르세요")
        mode = b.get("mode") if b.get("mode") in ("new", "new_only", "changed", "all") else "new"
        rid = new_id(tools, "diff")
        out = place(b.get("out"), tools / rid)
        argv = [py, cli, "diff", str(dirs[0]), str(dirs[1]), "--out", str(out), "--mode=" + mode]
        params = {"base": str(b["base"]), "current": str(b["current"]), "mode": mode, "run": str(b["current"])}
    else:
        src, rd = (folder_arg(b["folder"]), None) if b.get("folder") and kind.startswith("find_") else run_source(st, b)
        rid = new_id(tools, kind)
        out = place(b.get("out"), tools / rid)
        argv = [py, str(SKILLS / ("feature_pack.py" if kind == "app_pack" else f"{kind}.py")), str(src)]
        params = {"source": str(src), "run": (b.get("run") or st.run_id) if rd else None, "repo": b.get("repo") or "" if not b.get("folder") else None}
        if kind == "review_pack":
            argv += ["--analysis", str(rd), "--out", str(out), "--max-a", str(int_arg(b.get("max_a"), 300, 1, 5000)),
                     "--budget", str(int_arg(b.get("budget"), 6000, 200, 200_000)), "--model", "large" if b.get("model") == "large" else "small"]
            argv += ["--only", b["only"]] if b.get("only") in ("A", "B") else []
            argv += ["--wide"] * bool(b.get("wide")) + ["--memory"] * bool(b.get("memory")) + ["--max-lines", str(int_arg(b.get("max_lines"), 110, 20, 2000))]
            argv += ["--batch-lines", str(int_arg(b["batch_lines"], 700, 100, 10_000))] if b.get("batch_lines") else []       # 비우면 모델에 맞춘다
            argv += ["--without", ",".join(picked(b["without"], PACK_KINDS))] if picked(b.get("without"), PACK_KINDS) else []
        elif kind in ("feature_pack", "app_pack"):
            if not (rd / "ai" / "features.json").exists():
                raise ValueError("이 회차에는 기능 목록(ai/features.json)이 없습니다 — 지금 버전으로 다시 분석하세요")
            if kind == "app_pack" and not (rd / "app_checklist.json").exists():
                raise ValueError("이 회차에는 앱 점검표가 없습니다 — 앱 파일을 분석한 회차를 고르거나, 예전 분석이면 지금 버전으로 다시 분석하세요")
            every, top = (APP_KINDS, 6) if kind == "app_pack" else (FEATURE_KINDS, 15)
            kinds = [k for k in every if k in (b.get("kinds") or every)]
            argv += ["--analysis", str(rd), "--out", str(out), "--top", str(int_arg(b.get("top"), top, 1, 500)), "--kinds", ",".join(kinds or every),
                     "--batch-lines", str(int_arg(b.get("batch_lines"), 700, 100, 10_000))]
        elif kind == "find_sinks":
            argv += ["--cat", ",".join(picked(b["cats"], SINK_KINDS))] if picked(b.get("cats"), SINK_KINDS) else []
            argv += ["--candidates", str(rd / "candidates.json")] if b.get("skip_known") is not False and rd is not None and (rd / "candidates.json").exists() else []
        elif kind == "find_memory":
            argv += ["--min", str(int_arg(b.get("min"), 4, 1, 100))]
        if kind in ("find_sinks", "find_validators"):
            argv += ["--out", str(out / "result.json")]
        elif kind.startswith("find_"):
            argv += ["--json"]          # --out 이 없는 스크립트: 화면 출력을 결과 파일로 받는다
    return {"kind": kind, "argv": argv, "env": env, "out": out, "dir": tools / rid if job else None, "id": rid, "load": load, "copy": copy, "params": params}


# ----------------------------------------------------------------------------- 실행
def kill_tree(p: subprocess.Popen) -> None:
    if p.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
    else:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except OSError:
            p.terminate()


def _record(plan: dict, **kw) -> None:
    f = plan["dir"] / "job.json"
    old = json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}
    f.write_text(json.dumps({**old, **kw}, ensure_ascii=False), encoding="utf-8")


def run(st, plan: dict) -> None:
    """start_job 이 부르는 본체. 화면 출력은 print 로 흘려 대시보드 로그에 보인다"""
    kind, out, home, job = plan["kind"], plan["out"], plan["dir"], st.job
    for d in (out, home):
        if d:
            d.mkdir(parents=True, exist_ok=True)
    if home:
        _record(plan, id=plan["id"], kind=kind, label=LABEL[kind], params=plan["params"], out=str(out), created=time.time(), status="running")
    env = {**os.environ, **plan["env"], "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1", "CA_RUN_ID": plan["id"]}
    to_file = kind == "find_memory"
    print(f"[{LABEL[kind]}] 시작")
    log = open(home / "job.log", "w", encoding="utf-8") if home else None
    res = open(out / "result.json", "wb") if to_file else None
    status, error = "failed", ""
    try:
        extra = {"start_new_session": True} if os.name != "nt" else {"creationflags": subprocess.CREATE_NO_WINDOW}
        p = subprocess.Popen(plan["argv"], cwd=str(HOME), env=env, stdin=subprocess.DEVNULL, stdout=res or subprocess.PIPE,
                             stderr=subprocess.PIPE if res else subprocess.STDOUT, **extra)
        job["proc"] = p
        if job.get("stop"):             # 띄우는 사이에 중지를 눌렀다
            kill_tree(p)
        for raw in (p.stderr if res else p.stdout):
            line = raw.decode("utf-8", errors="replace")
            print(line, end="")
            if line.startswith("[주의] "):       # 끝까지 돌았지만 알아야 할 것 (일부 프로젝트를 받지 못함 등)
                job.setdefault("warn", []).append(line[5:].strip())
            if log:
                log.write(line)
        rc = p.wait()
        if job.get("stop"):
            status = "stopped"
            raise JobStopped
        if kind in TEXT_ONLY:
            said = "".join(job["log"]).replace("\r", "").split("\n", 1)[-1]
            (out / "result.txt").write_text(said[max(0, said.find("\n[trace] ")):].strip() + "\n", encoding="utf-8")        # 역추적은 앞의 진행 상황을 뺀다
        if rc == 3 and kind == "cross_check":       # 이 명령이 할 일은 끝났고, 다음은 AI 차례다
            job.setdefault("warn", []).append("AI 가 할 일이 남았습니다. 결과에 적힌 대로 답을 받은 뒤 다시 누르세요")
        elif rc:
            tail = [x.strip() for x in "".join(job["log"]).splitlines() if x.strip()]
            error = tail[-1][:500] if tail else f"종료 코드 {rc}"
            raise SystemExit(error)
        status = "done"
    finally:
        job.pop("proc", None)
        for f in (log, res):
            if f:
                f.close()
        if home:
            _record(plan, status=status, error=error, finished=time.time())
    if plan["copy"] and plan["copy"][0].exists():
        plan["copy"][1].parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(*plan["copy"])
        print(f"받은 결과: {plan['copy'][1]}")
    job["tool_id"] = plan["id"] if home else None
    job["unpacked"] = kind == "app" and not plan["load"]
    if plan["load"]:
        if not (out / "candidates.json").exists():
            raise SystemExit("분석 결과가 만들어지지 않았습니다 (로그를 확인하세요)")
        st.load(plan["load"])
    print(f"\n[완료] {LABEL[kind]}")


# ----------------------------------------------------------------------------- 결과
def _dir(st, tid: str) -> Path | None:
    d = st.out / "tools" / tid
    return d if re.fullmatch(r"[\w\-]+", tid or "") and (d / "job.json").exists() else None


def result_dir(d: Path) -> tuple[Path, float]:
    """(결과가 있는 폴더, 이때부터 쓰인 것만 이 작업의 것). 둘 폴더를 따로 정했으면 거기에는 다른 파일도 있을 수 있다"""
    try:
        j = json.loads((d / "job.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        j = {}
    at = Path(j.get("out") or d)
    return at, 0 if at == d else (j.get("created") or 0) - 2


def files_of(d: Path) -> list[dict]:
    at, since = result_dir(d)
    return [{"name": f.name, "size": f.stat().st_size} for f in sorted(at.iterdir() if at.is_dir() else ())
            if f.is_file() and f.name not in ("job.json", "job.log") and f.stat().st_mtime >= since]


def jobs(st) -> list[dict]:
    base, res = st.out / "tools", []
    for d in base.iterdir() if base.is_dir() else ():
        try:
            j = json.loads((d / "job.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        running = st.job and st.job["status"] == "running" and st.job.get("plan_id") == d.name
        if j.get("status") == "running" and not running:
            j["status"] = "stopped"         # 대시보드가 꺼져 끝맺지 못한 것
        res.append({**j, "files": len(files_of(d))})
    return sorted(res, key=lambda j: j.get("created") or 0, reverse=True)


def detail(st, tid: str) -> dict | None:
    d = _dir(st, tid)
    if d is None:
        return None
    j = next((x for x in jobs(st) if x["id"] == tid), {})
    lg = d / "job.log"
    return {**j, "path": str(result_dir(d)[0].resolve()), "files": files_of(d), "log": lg.read_text(encoding="utf-8", errors="replace")[-20_000:] if lg.exists() else ""}


def file_path(st, tid: str, name: str) -> Path | None:
    d = _dir(st, tid)
    if d is None or name not in {f["name"] for f in files_of(d)}:       # 목록에 있는 이름만: 경로가 섞인 이름은 걸러진다
        return None
    return result_dir(d)[0] / name


def preview(f: Path) -> dict:
    with open(f, "rb") as fh:
        raw = fh.read(PREVIEW_MAX + 1)
    cut = len(raw) > PREVIEW_MAX
    if f.suffix == ".json":
        try:
            v = json.loads(f.read_text(encoding="utf-8"))
        except ValueError:
            v = None
        if isinstance(v, list) and all(isinstance(x, dict) for x in v[:50]):
            return {"kind": "table", "total": len(v), "rows": v[:1000]}
    return {"kind": "csv" if f.suffix == ".csv" and not cut else "text", "text": raw[:PREVIEW_MAX].decode("utf-8-sig", errors="replace"), "truncated": cut}


def zip_all(st, tid: str) -> bytes | None:
    d = _dir(st, tid)
    if d is None:
        return None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in files_of(d):
            z.write(result_dir(d)[0] / f["name"], f["name"])
    return buf.getvalue()


# ----------------------------------------------------------------------------- 그 밖
def info(st) -> dict:
    from . import appunpack
    return {"jadx": bool(appunpack.find_jadx() or appunpack.jadx_zip()), "java": appunpack.java_env() is not None, "cpu": os.cpu_count() or 4,
            "workers": st.workers, "gitlab": os.environ.get("GITLAB_URL", ""), "group": os.environ.get("GITLAB_GROUP", ""),
            "has_token": bool(os.environ.get("GITLAB_TOKEN")), "ca_file": os.environ.get("GITLAB_CA_FILE", ""), "dest": str((HOME / "repos").resolve()), "labels": LABEL}


def search(by: str, q: str, top=20, show: bool = False) -> str:
    """점검 지식(skills/) 찾기: 단어 · 분류 · CWE · 규칙 id · 섹션 id"""
    q = (q or "").strip()
    if not q:
        raise ValueError("찾을 말을 입력하세요")
    words = [w for w in q.split() if not w.startswith("-")]
    if not words:
        raise ValueError("찾을 말을 입력하세요")
    opt = {"cat": "--cat", "cwe": "--cwe", "rule": "--rule", "id": "--id"}.get(by)
    argv = [sys.executable, str(SKILLS / "search.py")] + ([opt, words[0]] if opt else words) + ["--top", str(int_arg(top, 20, 1, 200))] + ["--show"] * bool(show)
    r = subprocess.run(argv, capture_output=True, timeout=60, cwd=str(HOME), stdin=subprocess.DEVNULL,
                       env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"})
    return r.stdout.decode("utf-8", errors="replace") or r.stderr.decode("utf-8", errors="replace")[-500:]


def save_upload(out: Path, name: str, stream, length: int) -> Path:
    """브라우저에서 끌어다 놓은 앱 파일을 <out>/uploads/ 에 저장"""
    base = re.split(r"[\\/]", name or "")[-1]
    stem, ext = os.path.splitext(base)
    if ext.lower() not in APP_EXT:
        raise ValueError("앱 파일(apk·xapk·apks·aab·ipa)만 올릴 수 있습니다")
    if not 0 < length <= 4 * 1024 ** 3:
        raise ValueError("파일 크기를 확인하세요 (최대 4GB)")
    d = out / "uploads"
    d.mkdir(parents=True, exist_ok=True)
    dst = d / ((re.sub(r"[^\w\-.]", "_", stem).strip(".") or "app")[:80] + ext.lower())
    tmp = d / f"{dst.name}.{os.getpid()}.{time.time_ns()}.part"
    left = length
    try:
        with open(tmp, "wb") as fh:
            while left > 0:
                chunk = stream.read(min(left, 1024 * 1024))
                if not chunk:
                    raise ValueError("파일 전송이 중간에 끊겼습니다")
                fh.write(chunk)
                left -= len(chunk)
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)
    return dst.resolve()
