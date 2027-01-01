"""전체 레포의 사실(fact)을 합쳐서 콜 그래프 + 서비스 그래프를 만든다.

모든 엣지에는 근거(evidence)가 붙는다:
  file, line, code   : 근거가 된 코드 위치
  confidence         : high / medium / low
  reason             : 왜 이 연결을 만들었는지 (사람이 읽는 설명)
"""
from __future__ import annotations

import gc
import json
import os
import posixpath
import re
import shutil
import sys
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

from ..common import FAULTS, expand_dotted, fault, load_yaml_docs, parse_properties, pool as common_pool, read_source, read_text, spared, trial, unshipped, walk_files, in_dirs
from ..gateway import outer_path, scan_repo_routes, served
from ..inventory import scan_repo
from . import redos as _redos
from . import sinks as S
from ..repos import find_repos, repo_fingerprint  # noqa: F401
from . import links as L
from . import azurefn, outgoing, serverless
from . import weakcheck
from .auth import detect_auth
from .pay import sign_doors
from . import protos
from .benign import html_literal
from .configs import scan_configs, scan_deploy_env
from .extract import extract_file, lang_of
from .handlers import Handlers
from .dyncalls import DynCalls
from .imported import FOLLOW
from .includes import Includes
from .livewire import live_of
from .libs import Libs
from .queries import direct, key_name
from .reqread import has
from .routers import Used, early
from .shields import Shields
from .modules import node_files, services
from .mounts import Mounts
from . import outputs
from .outputs import Outputs
from .respbody import Bodies
from . import sqlkeys
from .typed import apart
from .unroll import Unrolled

CACHE_VERSION = "312"
COMMON_NAMES = {
    "get", "set", "put", "add", "remove", "size", "length", "toString", "equals", "hashCode", "map", "filter",
    "forEach", "push", "pop", "log", "info", "debug", "warn", "error", "append", "format", "join", "split", "trim",
    "then", "catch", "close", "open", "init", "run", "start", "stop", "build", "apply", "call", "bind", "test",
    "contains", "isEmpty", "keys", "values", "items", "update", "replace", "substring", "parse", "valueOf",
    "toLowerCase", "toUpperCase", "next", "hasNext", "iterator", "stream", "collect", "of", "copy", "clear",
    "send", "emit", "on", "off", "resolve", "reject", "all", "find", "findAll", "save", "delete", "count", "startsWith", "endsWith", "stopPropagation", "preventDefault",
    "execute", "query", "list", "create", "handle", "process", "exec", "load", "write", "read", "render",
    "__construct", "__init__", "constructor", "<anon>", "<closure>", "<file>", "main",
}
JAVA_MAPPING = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT", "DeleteMapping": "DELETE",
                "PatchMapping": "PATCH", "RequestMapping": "ANY"}
JAXRS_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
NEST_METHODS = {"Get": "GET", "Post": "POST", "Put": "PUT", "Delete": "DELETE", "Patch": "PATCH", "All": "ANY",
                "Options": "OPTIONS", "Head": "HEAD"}
PY_ROUTE_DECOS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH",
                  "route": "ANY", "api_route": "ANY", "websocket": "WS", "head": "HEAD", "options": "OPTIONS"}


# ======================================================================= 추출 (레포 단위, 캐시)

def _git_head(repo_dir: Path) -> str:
    head = repo_dir / ".git" / "HEAD"
    try:
        ref = head.read_text().strip()
        if ref.startswith("ref:"):
            p = repo_dir / ".git" / ref[5:]
            if p.exists():
                return p.read_text().strip()
            packed = repo_dir / ".git" / "packed-refs"
            if packed.exists():
                for line in packed.read_text().splitlines():
                    if line.endswith(ref[5:]):
                        return line.split()[0]
        return ref
    except OSError:
        return ""


_WORDS_ONLY = ("message", "messages", "label", "validationmessages", "i18n", "error", "log4j", "logback", "logging", "gradle", "maven", "strings")


def _settings_file(f: Path) -> bool:
    """코드가 읽는 설정 파일인가: gate.properties · appsettings.json · config.yaml · config/default.json"""
    low = f.name.lower()
    if low.endswith(".properties"):
        return not low.startswith(_WORDS_ONLY)
    return low.startswith(("appsettings", "config", "settings", "conf.", "app.y", "app.toml", "application.toml")) or f.parent.name.lower() in ("config", "conf", "configs", "settings") and not low.startswith(_WORDS_ONLY)


def _any_doc(low: str, text: str) -> list:
    """json(주석을 적은 것도) · yaml · toml · properties → 묶음들"""
    if low.endswith(".properties"):
        return [parse_properties(text)]
    if low.endswith(".json"):
        from .configs import _load_jsonc
        return [d for d in [_load_jsonc(text)] if d]
    if low.endswith(".toml"):
        try:
            import tomllib
            return [tomllib.loads(text)]
        except (ImportError, ValueError, RecursionError):    # 파이썬 3.10 에는 tomllib 이 없다
            return []
    return [d for d in load_yaml_docs(text) if isinstance(d, dict)]


def load_repo_config(repo_dir: Path) -> tuple[dict, list]:
    """설정 파일을 한 줄씩 펼친 것 → (모두 합친 이름 → 값, [(파일, 이름 → 값)]). 모든 환경에 걸리는 application.yml 이 application-dev.yml 보다 먼저"""
    flat: dict[str, str] = {}
    rows: dict[str, dict] = {}

    def flatten(obj, prefix=""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                flatten(v, f"{prefix}.{k}" if prefix else str(k))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                flatten(v, f"{prefix}[{i}]")
        else:
            flat.setdefault(prefix, str(obj))

    for f in walk_files(repo_dir):
        low = f.name.lower()
        flat = {}
        if low.startswith(("application", "bootstrap")) and low.endswith((".yml", ".yaml")):
            for d in load_yaml_docs(read_text(f) or ""):
                flatten(expand_dotted(d))
        elif low.startswith(("application", "bootstrap")) and low.endswith(".properties"):
            flatten(parse_properties(read_text(f) or ""))
        elif low == ".env" or low.startswith(".env.") or low.endswith(".env"):
            for line in (read_text(f) or "").splitlines():
                m = re.match(r"\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=\s*(.*)", line)
                if m:
                    flat.setdefault(m.group(1), m.group(2).strip().strip("'\""))
        elif low.endswith((".properties", ".json", ".yml", ".yaml", ".toml")) and _settings_file(f) and f.stat().st_size < 100_000:         # 코드가 이름으로 묻는 다른 파일: 주소를 적은 줄만
            for d in _any_doc(low, read_text(f) or ""):
                flatten(d)
            keep = {k.partition("[")[0] for k, v in flat.items() if "/" in v and "://" not in v}                         # 목록은 하나라도 주소이면 통째로
            rows[f.relative_to(repo_dir).as_posix()] = {k: v for k, v in flat.items() if k.partition("[")[0] in keep}
            continue
        if flat:
            rows[f.relative_to(repo_dir).as_posix()] = flat
    files = sorted(((k, v) for k, v in rows.items() if v), key=lambda x: (len(x[0].rsplit("/", 1)[-1]), x[0]))
    known = [v for k, v in files if k.rsplit("/", 1)[-1].lower().startswith(("application", "bootstrap", ".env")) or k.lower().endswith(".env")]
    return {k: v for d in reversed(known) for k, v in d.items()}, files


def repo_aliases(repo_dir: Path, rel: str, config: dict) -> set[str]:
    names = {rel.split("/")[-1]}
    if config.get("spring.application.name"):
        names.add(config["spring.application.name"])
    for f in walk_files(repo_dir):
        low = f.name.lower()
        if low == "package.json":
            try:
                doc = json.loads(read_text(f) or "{}")      # 픽스처의 package.json 은 배열·문자열일 수 있다
                n = doc.get("name") if isinstance(doc, dict) else None
                if n and isinstance(n, str):
                    names.add(n.split("/")[-1])
            except ValueError:
                pass
        elif low == "chart.yaml":
            for d in load_yaml_docs(read_text(f) or ""):
                if isinstance(d, dict) and d.get("name"):
                    names.add(str(d["name"]))
        elif low.endswith((".yml", ".yaml")):
            text = read_text(f) or ""
            if "kind: Service" in text or "kind: Deployment" in text:
                for d in load_yaml_docs(text):
                    if isinstance(d, dict) and d.get("kind") in ("Service", "Deployment", "StatefulSet"):
                        n = (d.get("metadata") or {}).get("name")
                        if n and "HELM:" not in str(n):
                            names.add(str(n))
    return {n for n in names if n}


def find_mybatis(repo_dir: Path, rel_repo: str) -> list[dict]:
    """MyBatis/iBatis XML 에서 ${} / $var$ 사용 구문 추출."""
    out = []
    stmt_re = re.compile(r"<(select|insert|update|delete|sql|statement|procedure)\b([^>]*)>(.*?)</\1>", re.S)
    for f in walk_files(repo_dir):
        if not f.name.lower().endswith(".xml"):
            continue
        text = read_text(f)
        if not text or ("<mapper" not in text and "<sqlMap" not in text):
            continue
        ns_m = re.search(r"<(?:mapper|sqlMap)\b[^>]*namespace\s*=\s*\"([^\"]+)\"", text)
        ns = ns_m.group(1) if ns_m else ""
        lines_all = text.splitlines()
        # <sql id="x"> 조각의 ${} 위치 (include 로 끼워 넣는 쪽 구문에 합친다)
        frags, included = {}, set()
        for m in stmt_re.finditer(text):
            if m.group(1) != "sql":
                continue
            id_m = re.search(r"\bid\s*=\s*\"([^\"]+)\"", m.group(2))
            if id_m:
                frags[id_m.group(1)] = [(d, m.start(3)) for d in re.finditer(r"\$\{([^}]+)\}|\$(\w+)\$", m.group(3))]
        for m in stmt_re.finditer(text):
            id_m = re.search(r"\bid\s*=\s*\"([^\"]+)\"", m.group(2))
            if not id_m:
                continue
            body = m.group(3)
            dollars = list(re.finditer(r"\$\{([^}]+)\}|\$(\w+)\$", body))
            extra = []
            if m.group(1) != "sql":
                for ref in re.findall(r"<include\s+refid\s*=\s*\"([^\"]+)\"", body):
                    key = ref.split(".")[-1]
                    if key in frags:
                        included.add(key)
                        extra += frags[key]
            elif re.search(r"refid\s*=\s*\"(?:[\w.]+\.)?" + re.escape(id_m.group(1)) + r"\"", text):
                continue     # include 되는 조각은 포함하는 구문 쪽에서 보고
            procs = re.findall(r"(?i)\{\s*(?:\?\s*=\s*)?call\s+([\w.]+)", body)
            if not procs and re.search(r"statementType\s*=\s*\"CALLABLE\"", m.group(2)):
                procs = re.findall(r"(?i)\b(?:call|exec)\s+([\w.]+)", body)
            if not dollars and not procs and not extra:
                continue
            body_start = m.start(3)
            hits = []
            for d, st0 in [(d, body_start) for d in dollars] + extra:
                line = text.count("\n", 0, st0 + d.start()) + 1
                hits.append({"var": d.group(1) or d.group(2), "line": line,
                             "code": lines_all[line - 1].strip()[:200]})
            out.append({"repo": rel_repo, "file": f.relative_to(repo_dir).as_posix(),
                        "namespace": ns, "id": id_m.group(1), "tag": m.group(1),
                        "line": text.count("\n", 0, m.start()) + 1, "hits": hits, "procs": procs})
    return out


# 파서가 없는 소스 확장자: 사각지대 리포트에 개수로 남긴다
UNSUPPORTED_SRC = {".kt", ".kts", ".groovy", ".gradle", ".scala", ".go", ".cs", ".vb", ".rb", ".rs",
                   ".swift", ".m", ".dart", ".lua", ".pl", ".pm",
                   ".asp", ".aspx", ".cfm", ".erl", ".ex", ".exs", ".clj", ".fs", ".r"}


_FACTS = ("functions", "calls", "classes", "routes", "mounts")
_PART = 1_500_000            # 한 번에 읽을 만큼 (바이트)
_SPLIT = 300                 # 소스 파일이 이보다 많은 저장소는 여럿이 나눠 읽는다


def _read_files(rel: str, repo_dir_p: Path, files) -> dict:
    """소스와 템플릿 파일들을 차례대로 읽은 것"""
    from .shscan import is_shell_shebang
    from .templates import SFC_EXT, is_template, scan_template
    got = {k: [] for k in (*_FACTS, "templates")}
    got.update(skipped={}, unsupported={}, parsed=0)
    for f in files:
        ext = f.suffix.lower()
        if is_template(f):
            try:
                txt = read_source(f) if f.stat().st_size < 3_000_000 else ""
            except OSError:
                txt = ""
            got["templates"].extend(scan_template(rel, f.relative_to(repo_dir_p).as_posix(), f, txt))
        elif not ext:
            # 확장자 없는 #! 셸 스크립트 → 셸 규칙
            try:
                with open(f, "rb") as _fh:
                    head = _fh.read(160)
            except OSError:
                head = b""
            if head[:2] == b"#!" and is_shell_shebang(head.decode("utf-8", errors="replace")):
                try:
                    txt = read_source(f) if f.stat().st_size < 3_000_000 else ""
                except OSError:
                    txt = ""
                got["templates"].extend(scan_template(rel, f.relative_to(repo_dir_p).as_posix(), f, txt, ext=".sh"))
        if lang_of(f) is None and ext not in SFC_EXT:
            if ext in UNSUPPORTED_SRC:
                got["unsupported"][ext] = got["unsupported"].get(ext, 0) + 1
            continue
        r = extract_file(rel, repo_dir_p, f, got["skipped"])
        if r:
            got["parsed"] += 1
            for k in _FACTS:
                got[k].extend(r[k])
    return got


def _parts(repo_dir: Path, files: list) -> list:
    """나눠 읽을 묶음들 [파일 이름 …]. 순서는 그대로 두고 크기를 비슷하게 자른다. 나눌 만큼 크지 않으면 빈 목록"""
    from .templates import SFC_EXT, is_template
    if sum(lang_of(f) is not None or f.suffix.lower() in SFC_EXT for f in files) <= _SPLIT:
        return []
    out, size = [[]], 0
    for f in files:
        if size > _PART:
            out.append([])
            size = 0
        out[-1].append(f.relative_to(repo_dir).as_posix())
        size += 2000 + (f.stat().st_size if lang_of(f) is not None or is_template(f) else 0)
    return out if len(out) > 1 else []


def extract_part(repo_dir: str, root: str, files: list, to: str) -> dict:
    """큰 저장소의 파일 한 묶음을 읽어 to 에 적는다 → 그 파일에서 함수 · 부르기 …가 적힌 자리와 나머지"""
    sys.setrecursionlimit(20000)
    got = _read_files(Path(repo_dir).relative_to(Path(root)).as_posix(), Path(repo_dir), [Path(repo_dir) / f for f in files])
    at = {}
    Path(to).parent.mkdir(parents=True, exist_ok=True)
    with open(to, "wb") as fh:
        for k in _FACTS:
            a = fh.tell()
            for x in got.pop(k):
                fh.write(_dumps([k, x]) + b"\n")
            at[k] = (a, fh.tell())
    return {**got, "path": to, "at": at}


def extract_repo(repo_dir: str, root: str, cache_dir: str, split: bool = False, parts: list | None = None) -> str | list:
    """저장소 하나를 읽어 캐시에 적고 그 자리를 돌려준다. split: 파일이 많으면 읽지 않고 나눠 읽을 묶음들을 돌려준다 → extract_part 로 읽은 것을 parts 로 받아 마무리한다"""
    sys.setrecursionlimit(20000)
    repo_dir_p, root_p = Path(repo_dir), Path(root)
    rel = repo_dir_p.relative_to(root_p).as_posix()
    commit = _git_head(repo_dir_p) if (repo_dir_p / ".git").exists() else repo_fingerprint(repo_dir_p)
    cache = Path(cache_dir) / (rel.replace("/", "__") + ".jsonl")      # 줄 단위 캐시 (_write_jsonl)
    if cache.exists() and commit:
        try:
            mf = cache.with_suffix(".meta")
            meta = json.loads(mf.read_text(encoding="utf-8")) if mf.exists() and mf.stat().st_mtime >= cache.stat().st_mtime - 5 \
                else _loads(open(cache, "rb").readline())[1]       # JSONL 첫 줄 = ["=meta", {...}]
            if meta.get("commit") == commit and meta.get("v") == CACHE_VERSION:
                return str(cache)
        except (ValueError, KeyError):
            pass
    from . import binscan
    if parts is None:
        files = list(walk_files(repo_dir_p))
        if split and (todo := _parts(repo_dir_p, files)):
            return todo
        parts = [_read_files(rel, repo_dir_p, files)]
    facts = {k: parts[0].get(k, []) for k in _FACTS}         # 나눠 읽었으면 비어 있다: 적어 둔 파일에서 그대로 옮긴다
    skipped: dict[str, list[str]] = {}
    unsupported: dict[str, int] = {}
    templates: list[dict] = []
    for p in parts:
        templates += p["templates"]
        for k, v in p["skipped"].items():
            skipped.setdefault(k, []).extend(v)
        for k, n in p["unsupported"].items():
            unsupported[k] = unsupported.get(k, 0) + n
    facts["blind"] = {"skipped": {k: v[:200] for k, v in skipped.items()},
                      "skipped_count": {k: len(v) for k, v in skipped.items()},
                      "unsupported": unsupported, "parsed_files": sum(p["parsed"] for p in parts)}
    # 바이너리(ELF/PE/Mach-O): 빌드 산출물 폴더(bin/, build/ …)까지 보고, 바이너리마다 요약 한 건 (레포당 상한)
    bins, bins_over = binscan.scan_repo(rel, repo_dir_p)
    if bins:
        templates = bins + templates
    if bins_over:
        facts["blind"]["binaries_over_limit"] = bins_over
    # 푼 모바일 앱(cli app): 매니페스트·plist 를 구조로 읽은 표면 목록 → 점검 항목과 진입점 판정에 쓴다
    from .. import appsurface
    surf = appsurface.load(repo_dir_p)
    if surf:
        # 같은 것을 글 규칙이 한 번 더 내지 않게 + 서버 쪽 개념(요청 객체로 내부 필드 설정)은 클라이언트 앱에 해당 없음
        replaced = {"android-exported", "android-deeplink", "ios-url-scheme", "java-internal-field-from-request"}
        templates = [{"repo": rel, **f} for f in appsurface.findings(surf)] + [t for t in templates if t.get("rule") not in replaced]
        # 앱에 함께 실린 네이티브 라이브러리(.so)는 대부분 남이 빌드한 것 — 내장 비밀값이 없는 것은 파일마다 한 건이 아니라 한 건으로 묶는다
        plain = [t for t in templates if t.get("rule") == "binary-hardening" and str(t.get("file") or "").endswith(".so")
                 and not (t.get("binary") or {}).get("secrets")]
        if len(plain) > 1:
            ids = {id(t) for t in plain}
            lines = [f"{t['file'].rsplit('/', 1)[-1]}: {t.get('code') or ''}" for t in plain]
            fold = {"repo": rel, "file": plain[0]["file"], "line": 1, "cat": "BINARY", "rule": "binary-hardening", "prio": "P3",
                    "desc": f"앱에 실린 네이티브 라이브러리 {len(plain)}개의 보호 기법·위험 함수 요약 (내장 비밀값 없음)",
                    "code": " || ".join(lines)[:3000], "binaries": [t["file"] for t in plain]}
            templates = [t for t in templates if id(t) not in ids] + [fold]
        facts["app_surface"] = {c["file"]: {"name": c["name"], "type": c["type"], "exported": c["exported"], "strength": c.get("perm_strength", "none"),
                                            "grant": bool(c.get("grant_uri_permissions")),
                                            "uris": [d.get("example") or d["uri"] for d in c.get("deeplinks", [])][:6]}
                                for c in surf.get("components", []) if c.get("file") and c.get("enabled", True)}
    facts["templates"] = templates[:5000]
    config, values = load_repo_config(repo_dir_p)
    facts["meta"] = {"repo": rel, "commit": commit, "v": CACHE_VERSION}
    facts["config"] = config
    facts["aliases"] = sorted(repo_aliases(repo_dir_p, rel, config))
    # 곁가지(매퍼·라우트·설정·배포 변수)를 읽다 실패해도 코드 분석 결과까지 버리지 않는다 — 실패한 것은 사각지대에 적는다
    for key, fn in (("mybatis", lambda d: find_mybatis(d, rel)), ("edge_routes", lambda d: scan_repo_routes(d, root_p)),
                    ("configs", scan_configs), ("deploy_env", scan_deploy_env)):
        try:
            facts[key] = fn(repo_dir_p)
        except Exception as e:  # noqa: BLE001
            facts[key] = fn(repo_dir_p / ".없는-폴더")          # 빈 결과의 모양을 그대로 쓴다
            facts["blind"].setdefault("failed_parts", {})[key] = f"{type(e).__name__}: {e}"[:300]
            print(f"[analyze]   {rel}: {key} 읽기 실패 (코드 분석은 계속): {e}")
    facts["configs"]["values"] = values
    cache.parent.mkdir(parents=True, exist_ok=True)
    _write_jsonl(cache, facts, [p for p in parts if "path" in p])
    # 캐시 유효성 확인용 메타만 따로 (수백 MB 캐시 전체를 읽지 않고 판단)
    cache.with_suffix(".meta").write_text(json.dumps(facts.get("meta") or {}, ensure_ascii=False), encoding="utf-8")
    return str(cache)


def extract_all(root: Path, repos: list[Path], cache_dir: Path, workers: int) -> list[Path]:
    print(f"[analyze] {len(repos)}개 레포 추출 (캐시: {cache_dir})")
    out = []
    with common_pool(workers) as pool:
        futs = [pool.submit(extract_repo, str(r), str(root), str(cache_dir), workers > 1) for r in repos]
        for i, fut in enumerate(futs, 1):
            try:
                got = fut.result()
                if isinstance(got, list):
                    got = _extract_big(pool, repos[i - 1], root, cache_dir, got)
                out.append(Path(got))
            except Exception as e:  # noqa: BLE001 - 레포 하나 실패가 전체를 막지 않게
                print(f"[analyze]   실패 {repos[i - 1]}: {e}")
            if i % 10 == 0 or i == len(futs):
                print(f"[analyze]   {i}/{len(futs)}")
    return out


def _extract_big(pool, repo: Path, root: Path, cache_dir: Path, todo: list) -> str:
    """파일이 많은 저장소 하나를 여럿이 나눠 읽는다. 결과는 하나가 차례로 읽은 것과 같다"""
    n, tmp = sum(map(len, todo)), Path(cache_dir) / f"{Path(repo).name}.parts"
    print(f"[analyze]   {Path(repo).name}: 파일 {n:,}개를 나눠 읽습니다")
    try:
        futs = [pool.submit(extract_part, str(repo), str(root), files, str(tmp / str(i))) for i, files in enumerate(todo)]
        done, said, parts = 0, 0, []
        for files, fut in zip(todo, futs):
            parts.append(fut.result())
            done += len(files)
            if done * 4 // n > said:
                said = done * 4 // n
                print(f"[analyze]   {Path(repo).name}: {done:,}/{n:,}")
        return pool.submit(extract_repo, str(repo), str(root), str(cache_dir), False, parts).result()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ======================================================================= 그래프

_FRONT_KINDS = ("nginx", "apache", "traefik", "k8s-ingress", "k8s-httproute", "kong", "istio-virtualservice")
# 프록시 설정이 앱과 같은 저장소에 있을 때, 그 안에서만 통하는 이름
_LOCAL_HOST = ("localhost", "127.0.0.1", "0.0.0.0", "[::1]", "host.docker.internal", "unix")
_PLAIN_HOST = frozenset(("app", "web", "webapp", "website", "api", "backend", "server", "service", "application", "django", "flask", "fastapi", "node", "nodejs", "express", "nest", "next", "nextjs",
                         "rails", "puma", "unicorn", "gunicorn", "uvicorn", "uwsgi", "wsgi", "asgi", "php", "phpfpm", "fpm", "laravel", "symfony", "tomcat", "was", "spring", "springboot", "wordpress"))


def _said(body: str) -> set:
    """본문에서 받는 쪽 없이 바로 부르는 이름들: tokenize(path) → tokenize. a.b( 의 b 는 아니다"""
    out = set()
    for part in body.split("(")[:-1]:
        p = part.rstrip()
        i = len(p)
        while i and (p[i - 1].isalnum() or p[i - 1] == "_"):
            i -= 1
        if p[i:] and not p[i].isdigit() and p[i - 1:i] not in (".", "$"):
            out.add(p[i:])
    return out


def _worn(c: dict) -> tuple:
    """컨트롤러 앞에 세운 가드의 수로 줄 세우기: @UseGuards(AuthGuard('jwt'), OwnPetGuard) 는 둘"""
    return sum(len(a.get("args") or ()) for a in c["annotations"] if a["name"] == "UseGuards"), len(c["annotations"]), c["name"]


def _norm_alias(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _alias_variants(s: str) -> set[str]:
    n = _norm_alias(s)
    out = {n}
    for suf in ("service", "svc", "server", "api", "app", "backend", "be"):
        if n.endswith(suf) and len(n) > len(suf) + 2:
            out.add(n[: -len(suf)])
    return out


def _path_segments(p: str) -> list[str]:
    i = p.find("?")                                          # ?page=1 은 자르고, 주소의 한 조각인 /:id?/edit 과 /ftp(?!/tmp)/:file 은 남긴다
    while i >= 0 and (p[i - 1:i] == "(" or p[i + 1:i + 2] == "/" and i > 0):
        i = p.find("?", i + 1)
    p = (p if i < 0 else p[:i]).split("#")[0]
    return [s for s in p.strip("/").split("/") if s != ""]


def _is_var_seg(s: str) -> bool:
    return bool(re.match(r"^(\{.*\}|:\w+\??|<.*>|\*|\$\{.*\}|\{\}|\(.*\))$", s)) or "{}" in s


def _seg_match(a: str, b: str) -> bool:
    return a == b or _is_var_seg(a) or _is_var_seg(b)


def _symfony(a: dict) -> tuple:
    """#[Route(path: 'admin/api/stopwords', methods: [Request::METHOD_GET])] · @Route("/x", methods={"GET"}) → (경로, 메서드들). 경로 앞의 / 는 적지 않아도 된다"""
    said, path = {k: " ".join(v) if isinstance(v, list) else str(v) for k, v in (a.get("kv") or {}).items()}, None
    for x in map(str, a.get("args") or ()):
        k, colon, v = x.partition(":")
        if colon and k.strip().isidentifier() and v[:1] != ":":
            said[k.strip()] = v
        elif path is None:
            path = x
    path = (said.get("path") or path or "").strip()
    if path[:1] in "[{(" and path:                           # 말마다 다른 경로: ['en' => '/about', 'ko' => '/소개']
        path = path.partition("=>")[2].partition(",")[0].strip(" ])}")
    path = "" if "::" in path or "$" in path else re.sub(r"\{!?(\w+)(?:[<?:][^{}]*)?\}", r"{\1}", path.strip("'\""))          # {id<\d+>} · {page?1} · {slug:post}
    verbs = [w.upper() for w in re.findall(r"[A-Za-z]+", said.get("methods", ""))]
    return path and "/" + path.lstrip("/"), ",".join(dict.fromkeys(w for w in verbs if w in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")))


def join_path(*parts: str) -> str:
    segs = []
    for p in parts:
        if p:
            segs.extend(_path_segments(str(p)))
    return "/" + "/".join(segs)


try:                                   # 있으면 3~5배 빠른 파서 (vendor/wheels 에 넣으면 오프라인 설치)
    import orjson as _orjson
except Exception:  # noqa: BLE001
    _orjson = None


def _read_json(path: Path):
    if path.suffix == ".jsonl":
        return _read_jsonl(path)
    if _orjson is not None:
        return _orjson.loads(path.read_bytes())
    return json.loads(path.read_text(encoding="utf-8"))


def _loads(b):
    if _orjson is not None:
        try:
            return _orjson.loads(b)
        except ValueError:             # 짝 없는 서로게이트 등 orjson 이 거부하는 값 (_dumps 가 표준 json 으로 쓴 줄)
            pass
    return json.loads(b)


def _dumps(o) -> bytes:
    """64비트를 넘는 정수 하나 때문에 저장소 전체가 빠지지 않게, orjson 이 못 다루는 값은 표준 json 으로 쓴다"""
    if _orjson is not None:
        try:
            return _orjson.dumps(o)
        except TypeError:
            pass
    return json.dumps(o).encode("ascii")


def _write_jsonl(path: Path, facts: dict, parts: list = ()) -> None:
    """캐시를 한 줄 = 레코드 하나로 저장 (읽을 때 파일 전체를 한 번에 파싱하지 않도록 — 큰 레포의 순간 메모리 최고치 방지)
    줄 형식: ["key", 값]  — 목록 항목은 한 줄에 하나씩 ["functions", {...}], 그 밖의 값은 ["=key", 값] 한 줄. parts: 나눠 읽은 것(extract_part)이 같은 꼴로 적어 둔 파일들"""
    tmp = path.with_suffix(".tmp")
    dumps = _dumps
    with open(tmp, "wb") as fh:
        fh.write(dumps(["=meta", facts.get("meta") or {}]) + b"\n")
        for k, v in facts.items():
            if k == "meta":
                continue
            if isinstance(v, list):
                fh.write(dumps(["=" + k, []]) + b"\n")          # 빈 목록도 키가 있음을 표시
                for x in v:
                    fh.write(dumps([k, x]) + b"\n")
                for p in parts if k in _FACTS else ():
                    a, z = p["at"][k]
                    with open(p["path"], "rb") as own:
                        own.seek(a)
                        while a < z and (b := own.read(min(1 << 20, z - a))):
                            a += len(b)
                            fh.write(b)
            else:
                fh.write(dumps(["=" + k, v]) + b"\n")
    os.replace(tmp, path)


def _read_jsonl(path: Path) -> dict:
    """줄 단위로 읽으며 바로 정리(같은 값은 한 벌만) — 순간 메모리는 레코드 하나 크기"""
    facts: dict = {}
    once = _Once()
    with open(path, "rb") as fh:
        for line in fh:
            if not line.strip():
                continue
            k, v = _loads(line)
            if k[0] == "=":
                facts[k[1:]] = v
                continue
            if k == "functions":
                _slim_fn(v, once)
            elif k == "calls":
                _slim_call(v, once)
            elif k == "classes":
                _slim_cls(v, once)
            facts[k].append(v)
    facts["_slimmed"] = True
    return facts


_EMPTY_LIST: list = []      # 읽기 전용 공유 빈 리스트 (인자 정보의 빈 sources/calls/free/idents 는 수정되지 않는다)
_SLIM_KEYS = ("sources", "calls", "free", "idents")
_SAME_KEYS = frozenset(("idents", "free", "ctl", "on", "off", "at", "scope"))      # 같은 것이 되풀이되는 목록 (만든 뒤에는 읽기만 한다)


class _Once(dict):
    """같은 글자와 같은 목록은 먼저 온 것 하나만 둔다. 클래스가 6만 개인 앱은 이것만으로 메모리의 4분의 1이 준다. 읽는 동안만 들고 있고, 커지면 비운다"""

    def rec(self, d: dict) -> None:
        """대입 · 인자 · 호출 기록 하나"""
        for k, v in d.items():
            if type(v) is str:
                d[k] = self.setdefault(v, v)                     # cid 는 호출 기록의 것과 같은 글자다
            elif not v:
                if k in _SLIM_KEYS and v is not None:
                    d[k] = _EMPTY_LIST
            elif k == "calls":
                for c in v:
                    self.rec(c)
            elif k in _SAME_KEYS and type(v) is not int:             # 확인 기록의 at 은 줄 번호다
                d[k] = self.setdefault(tuple(v) if type(v) is list else tuple(v.items()), v)
        if len(self) > 500_000:
            self.clear()

    def values_of(self, d: dict | None) -> None:
        for k, v in (d or {}).items():
            if type(v) is str:
                d[k] = self.setdefault(v, v)


def _slim_fn(fn: dict, once: _Once, intern=sys.intern) -> None:
    for k in ("id", "file", "repo", "lang", "kind", "cls", "name"):
        v = fn.get(k)
        if isinstance(v, str):
            fn[k] = intern(v)
    for lst in (fn.get("assigns") or {}).values():
        for a in lst:
            once.rec(a)
    for g in fn.get("guards") or ():
        once.rec(g)
    for k in ("local_types", "param_types", "full_types", "lconst"):
        once.values_of(fn.get(k))


def _slim_call(c: dict, once: _Once, intern=sys.intern) -> None:
    once.rec(c)
    for k in ("caller", "name", "recv", "kind", "target"):
        v = c.get(k)
        if isinstance(v, str):
            c[k] = intern(v)
    args = c.get("args")
    if not args:
        return
    if got := once.get(key := _dumps(args)):
        c["args"] = got
        return
    own = False                                                  # 안에 호출이 든 인자는 자리(cid)를 담고 있어 저마다 다르다
    for i, a in enumerate(args):
        if isinstance(a, dict):
            once.rec(a)
            if a.get("calls"):
                own = True
            else:
                args[i] = once.setdefault(_dumps(a), a)
    if not own:
        once[key] = args


def _slim_cls(c: dict, once: _Once, intern=sys.intern) -> None:
    for k in ("name", "repo", "file"):
        v = c.get(k)
        if isinstance(v, str):
            c[k] = intern(v)
    once.values_of(c.get("fields"))
    if v := c.get("methods"):
        c["methods"] = [intern(x) for x in v]                            # 함수의 id 와 같은 글자다


def _slim_facts(facts: dict) -> None:
    """수백만 번 되풀이되는 값을 한 벌만 둔다 (JSONL 캐시는 읽으면서 이미 처리)"""
    if facts.pop("_slimmed", False):
        return
    once = _Once()
    for fn in facts.get("functions") or ():
        _slim_fn(fn, once)
    for c in facts.get("calls") or ():
        _slim_call(c, once)
    for c in facts.get("classes") or ():
        _slim_cls(c, once)


def room_for(size: int) -> str:
    """읽을 기록(바이트)에 견줘 남은 메모리가 적으면 할 말. 분석이 끝날 때까지 기록 크기의 네 배에서 다섯 배가 든다 (함수 16만 개쯤인 앱 셋에서 잰 값)"""
    need = 700 + 5 * (size >> 20)
    if need < 2500:
        return ""
    from ..appunpack import ram_mb
    if (have := ram_mb(free=True)) >= need:
        return ""
    return (f"[graph] 이 분석에는 메모리가 {need / 1000:.1f}GB 쯤 드는데 지금 비어 있는 것은 {have / 1000:.1f}GB 입니다. 많이 느려지거나 멈출 수 있습니다 — "
            "다른 프로그램을 닫고 같은 명령으로 다시 실행하면 읽어 둔 것부터 이어서 합니다")


def in_process(e: dict) -> bool:
    """프로그램 안에서만 오가는 이벤트(화면 클릭 · stream.on('end') …)를 받는 함수인가: 밖에서 부르는 주소가 아니다. 소켓에 건 것은 밖에서 온다"""
    return (e.get("method") or "") == "EVENT" and str(e.get("path") or "").startswith("emit:") and \
        not re.search(r"socket|\bio$|\bws$|websocket|client|conn|peer|channel", str(e.get("code") or "").split(".on", 1)[0].strip().lower())


class Graph:
    def __init__(self, root: Path, inventory: dict[str, dict] | None = None, alias_files: list[Path] | None = None):
        self.root = root
        self.inventory = inventory or {}
        self.alias_files = [p for p in (alias_files or []) if p and Path(p).exists()]
        self.manual_alias: dict[str, set[str]] = defaultdict(set)   # 원문 이름(호스트:포트 포함) -> 레포
        self.unmatched_routes: list[dict] = []
        self.systems: dict = {}
        self.deploy_env: list[dict] = []
        self.funcs: dict[str, dict] = {}
        self.calls: list[dict] = []
        self.classes: dict[tuple, list[dict]] = defaultdict(list)       # (repo, name) -> classes
        self.classes_by_name: dict[str, list[dict]] = defaultdict(list)
        self.implementers: dict[str, list[dict]] = defaultdict(list)    # base name -> classes
        self.methods: dict[tuple, list[str]] = defaultdict(list)        # (repo, cls, name)
        self.methods_any_repo: dict[tuple, list[str]] = defaultdict(list)  # (cls, name)
        self.by_name: dict[tuple, list[str]] = defaultdict(list)        # (repo, name)
        self.file_funcs: dict[tuple, list[str]] = defaultdict(list)     # (repo, file, name)
        self.file_scope: dict[tuple, str] = {}                          # (repo, file) -> <file> fid
        self.repo_files: dict[str, dict] = defaultdict(dict)     # 레포 → {파일: None}. set 으로 두면 훑는 순서가 실행마다 달라 처음 찾은 근거가 바뀐다
        self.repo_routes: list[dict] = []
        self.mounts: list[dict] = []
        self.edge_routes: list[dict] = []
        self.mybatis: list[dict] = []
        self.xconf: dict[str, dict] = {}
        self.struts = None                        # Struts 2 액션과 거기에 걸리는 인터셉터 (links.xml_entries 가 채운다)
        self.context_paths: dict[str, list] = {}  # 레포 → [(설정 파일, 서비스의 기본 주소)]
        self._inherits: set[str] = set()         # 물려받은 동작을 이어 준 메서드
        self._compose_at, self._modn, self._rmods = None, {}, {}
        self.mw_refs: dict[tuple, list] = {}      # (레포, 파일, 미들웨어 이름) → 그 함수들 (Go)
        self.before: dict[str, dict] = {}         # 틀이 부르는 함수 → 그 함수가 도는 주소 (before.py)
        self.fore: dict[str, dict] = {}           # 함수 → {반드시 그 뒤에 도는 기능: 몇 번째 주소들에서 그런가 (대표 주소는 -1)} (before.py)
        self.takes: dict[str, str] = {}           # app.param('memoId', load) 의 load → memoId
        self._mount_lost: dict[tuple, dict] = {}  # (레포, 파일) → 바깥 앱의 dependencies 가 걸리지 않는 하위 앱
        self._sls_ways: dict[str, list] = {}      # 서버리스 함수 → 배포 설정에 적힌 길들
        self._sls_fronts: dict[str, list] = {}    # 레포 → 통째로 올린 앱(serverless-http · Mangum …) 앞에 놓인 길들
        self.addr_ways: dict[str, dict] = {}      # 주소가 여럿인 진입점 → {(메서드, 주소): 그 주소로 들어오는 바깥 길}
        self.ways: dict[str, list] = {}           # 진입점 → 바깥에서 오는 길 전부 (exposure 에는 앞의 다섯 개만 남긴다)
        self.methods_by_cls: dict[tuple, list[str]] = defaultdict(list)
        self.auth: dict[str, dict] = {}
        self.proc_index: dict = {}
        self.configs: dict[str, dict] = {}
        self.aliases: dict[str, set[str]] = {}
        self.alias_to_repo: dict[str, set[str]] = defaultdict(set)
        self.edges: list[dict] = []
        self.rev: dict[str, list[dict]] = defaultdict(list)
        self.fwd: dict[str, list[dict]] = defaultdict(list)
        self.entries: dict[str, dict] = {}
        self.http_stubs: dict[str, dict] = {}
        self.sinks: list[dict] = []
        self.unresolved: list[dict] = []
        self.exposure: dict[str, dict] = {}
        self.blind: dict[str, dict] = {}          # repo -> 건너뛴/지원 안 되는 파일
        self.templates: list[dict] = []           # 템플릿 출력 sink 후보
        self.app_surface: dict[str, dict] = {}    # 푼 모바일 앱: 레포 → {소스 파일: 매니페스트 컴포넌트}
        self.app_internal: set[str] = set()       # 매니페스트상 공개되지 않은 컴포넌트의 진입점
        self.http_unlinked: list[dict] = []       # 대상 서비스를 못 찾은 HTTP 호출

    # ------------------------------------------------------------- load
    def load(self, cache_files: list[Path]) -> None:
        """레포별 캐시를 모두 읽어 하나의 그래프로 (레포 간 연결 분석을 위해 나눠 읽지 않는다).
        수천만 개 객체가 생기므로: 읽는 동안 GC 중지 → 끝나면 gc.freeze() 로 순환 참조 검사 대상에서 제외,
        반복되는 문자열(함수 ID·파일·레포·호출 이름)은 intern, 빈 리스트는 공유 객체로 바꿔 메모리를 줄인다"""
        if said := room_for(sum(Path(p).stat().st_size for p in cache_files)):
            print(said)
        gc_on = gc.isenabled()
        gc.disable()
        try:
            self._load(cache_files)
        finally:
            gc.freeze()                    # 지금까지 만든 객체는 영구 세대로 → 이후 GC 가 다시 훑지 않음
            if gc_on:
                gc.enable()
                gc.set_threshold(100_000, 50, 50)

    def _load(self, cache_files: list[Path]) -> None:
        for cf in cache_files:
            facts = _read_json(cf)
            _slim_facts(facts)
            repo = facts["meta"]["repo"]
            for fn in facts["functions"]:
                self.funcs[fn["id"]] = fn
                self.repo_files[repo][fn["file"]] = None
                if fn["kind"] == "file":
                    self.file_scope[(repo, fn["file"])] = fn["id"]
                    continue
                self.by_name[(repo, fn["name"])].append(fn["id"])
                if fn["cls"]:
                    self.methods[(repo, fn["cls"], fn["name"])].append(fn["id"])
                    self.methods_any_repo[(fn["cls"], fn["name"])].append(fn["id"])
                    self.methods_by_cls[(repo, fn["cls"])].append(fn["id"])
                else:
                    self.file_funcs[(repo, fn["file"], fn["name"])].append(fn["id"])
            for c in facts["classes"]:
                self.classes[(repo, c["name"])].append(c)
                self.classes_by_name[c["name"]].append(c)
                for b in c["bases"]:
                    self.implementers[b].append(c)
            self.calls.extend(facts["calls"])
            self.repo_routes.extend(facts["routes"])
            self.mounts.extend(facts.get("mounts", []))
            self.edge_routes.extend(facts.get("edge_routes", []))
            self.mybatis.extend(facts.get("mybatis", []))
            self.xconf[repo] = facts.get("configs", {})
            self.context_paths[repo] = self.xconf[repo].get("context_paths") or []
            self.configs[repo] = facts.get("config", {})
            self.aliases[repo] = set(facts.get("aliases", []))
            for a in self.aliases[repo]:
                for v in _alias_variants(a):
                    self.alias_to_repo[v].add(repo)
            for d in facts.get("deploy_env", []):
                self.deploy_env.append({**d, "repo": repo})
            self.blind[repo] = facts.get("blind", {})
            self.templates.extend(facts.get("templates", []))
            if facts.get("app_surface"):
                self.app_surface[repo] = facts["app_surface"]
        lost = defaultdict(int)
        for b in self.blind.values():
            for k, v in (b.get("skipped_count") or {}).items():
                if k.startswith(("파싱 실패", "일부만 읽음")) and "중첩" not in k:
                    lost[k] += v
        if lost:
            print(f"[graph] 코드를 읽다가 실패해 빠지거나 일부만 읽은 파일이 있습니다: {dict(lost)}")
        self._load_manual_aliases()
        self._merge_deploy_env()
        print(f"[graph] 함수 {len(self.funcs):,} / 호출 {len(self.calls):,} / 클래스 {sum(map(len, self.classes.values())):,}")

    def _match_repo(self, spec: str) -> list[str]:
        spec = spec.strip().strip("/")
        repos = list(self.aliases)
        exact = [r for r in repos if r == spec]
        return exact or [r for r in repos if r.endswith("/" + spec) or r.split("/")[-1] == spec]

    def _load_manual_aliases(self) -> None:
        """aliases.yml: 서비스 이름(또는 호스트:포트) → 레포. 자동 매칭이 안 되는 라우트 대상/호출 호스트용."""
        import yaml
        n = 0
        for p in self.alias_files:
            try:
                data = yaml.safe_load(Path(p).read_text(encoding="utf-8")) or {}
            except Exception as e:  # noqa: BLE001
                print(f"[graph] aliases 파일 오류 {p}: {e}")
                continue
            for name, target in (data.items() if isinstance(data, dict) else []):
                for t in (target if isinstance(target, list) else [target]):
                    for repo in self._match_repo(str(t)):
                        self.manual_alias[str(name).lower()].add(repo)
                        self.aliases.setdefault(repo, set()).add(str(name))
                        for v in _alias_variants(str(name)):
                            self.alias_to_repo[v].add(repo)
                        n += 1
        if n:
            print(f"[graph] 수동 별칭 {n}개 적용 ({', '.join(map(str, self.alias_files))})")

    def _merge_deploy_env(self) -> None:
        """배포 설정(다른 레포일 수 있음)의 워크로드 이름/이미지 → 레포 별칭, 환경변수 → 그 레포 설정값."""
        n_alias = n_env = 0
        for d in self.deploy_env:
            targets = set()
            for nm in [d["workload"]] + d.get("images", []):
                for v in _alias_variants(nm):
                    targets |= self.alias_to_repo.get(v, set())
            for repo in sorted(targets):
                if repo != d["repo"]:
                    self._deploy_links = getattr(self, "_deploy_links", []) + [(d["repo"], repo)]
                if d["workload"] not in self.aliases.get(repo, set()):
                    self.aliases[repo].add(d["workload"])
                    n_alias += 1
                cfg = self.configs.setdefault(repo, {})
                for k, v in d["env"].items():
                    if k not in cfg:
                        cfg[k] = v
                        n_env += 1
        if n_env or n_alias:
            print(f"[graph] 배포 설정 반영: 환경변수 {n_env}개, 서비스 별칭 {n_alias}개")

    def _func_index(self, kind: str) -> dict:
        """(레포, 파일) / 파일 경로 / 레포 → 함수 목록 색인 (self.funcs 순서 유지). 함수가 추가되면 다시 만든다.
        파일·대상마다 self.funcs 전체를 훑던 O(파일 수 × 함수 수) 루프를 대신한다"""
        key = "_fidx_" + kind
        cur = self.__dict__.get(key)
        if cur is not None and cur[0] == len(self.funcs):
            return cur[1]
        idx = defaultdict(list)
        for f in self.funcs.values():
            k = (f["repo"], f["file"]) if kind == "rf" else (f["file"] if kind == "file" else f["repo"])
            idx[k].append(f)
        self.__dict__[key] = (len(self.funcs), idx)
        return idx

    def _entry_index(self):
        ver = self.__dict__.get("_entries_ver", 0)
        cur = self.__dict__.get("_eidx")
        if cur is None or cur[0] != ver:
            by_file, by_label = defaultdict(list), defaultdict(list)
            for e in self.registrations():
                by_file[(e["repo"], e["file"])].append(e)
                by_label[f"{e['method']} {e['path']}"].append(e["fid"])
            cur = self._eidx = (ver, by_file, by_label)
        return cur

    def registrations(self) -> list:
        """주소마다 하나씩: 같은 함수를 여러 주소에 등록했으면 그 수만큼 (등록한 줄·미들웨어가 저마다 다르다)"""
        return [x for e in self.entries.values() for x in (e, *(e.get("alts") or ()))]

    def other_addresses(self, fid: str) -> list:
        """이 기능을 부르는 다른 주소들 [{method, path, auth, why}] (대표 주소는 뺀다)"""
        out = []
        for x in self.entries[fid].get("alts") or ():
            a = x.get("judged") or self.auth.get(fid) or {}
            out.append({"method": x["method"], "path": x["path"], "auth": a.get("sub") or a.get("status") or "UNKNOWN", "why": (a.get("decisive") or {}).get("detail", "")})
        return out

    def entries_in_file(self, repo: str, file: str) -> list:
        """같은 (레포, 파일)에 등록한 주소들 (entries 순서). 파일마다 전체 진입점을 훑던 것을 대신한다"""
        return list(self._entry_index()[1].get((repo, file), []))

    def entries_by_label(self, label: str) -> list:
        """'METHOD /path' 가 같은 진입점 fid 들 (entries 순서)"""
        return self._entry_index()[2].get(label, [])

    def _call_index(self):
        """호출 색인 (전체 호출 순서 유지): 레포 → 호출, (레포, 파일) → 호출, 첫 인자 문자열 → [(번호, 호출)].
        호출이 추가되면(개수 변화) 다시 만든다. 항목마다 self.calls 전체(수백만)를 훑던 루프를 대신한다"""
        cur = self.__dict__.get("_cidx")
        if cur is not None and cur[0] == len(self.calls):
            return cur
        by_repo, by_file, by_lit = defaultdict(list), defaultdict(list), defaultdict(list)
        for i, c in enumerate(self.calls):
            fn = self.funcs.get(c["caller"])
            if fn is not None:
                by_repo[fn["repo"]].append(c)
                by_file[(fn["repo"], fn["file"])].append(c)
            a = c["args"][0] if c.get("args") else None
            if a is not None and a.get("literal"):
                by_lit[(a.get("text") or "").strip("\"'")].append((i, c))
        cur = self._cidx = (len(self.calls), by_repo, by_file, by_lit)
        return cur

    def calls_in_repo(self, repo: str) -> list:
        return self._call_index()[1].get(repo, [])

    def calls_in_file(self, repo: str, file: str) -> list:
        return self._call_index()[2].get((repo, file), [])

    def calls_with_literal(self, lit: str) -> list:
        """첫 인자가 문자열 리터럴 lit 인 호출 [(번호, 호출)]"""
        return self._call_index()[3].get(lit, [])

    def fwd_by_call(self, fid: str) -> dict:
        """함수 fid 의 forward 엣지를 호출 번호(call_idx)별로 (원래 순서 유지). 호출마다 엣지 전체를 거르던 것을 대신한다"""
        cache = self.__dict__.setdefault("_fbc", {})
        lst = self.fwd.get(fid, [])
        hit = cache.get(fid)
        if hit is not None and hit[0] == len(lst):
            return hit[1]
        idx = defaultdict(list)
        for e in lst:
            idx[e.get("call_idx")].append(e)
        cache[fid] = (len(lst), idx)
        return idx

    def doors(self) -> dict:
        """사람에게 보여 줄 진입점 {fid: 진입점}: 값 추적에만 쓰는 화면·내부 이벤트 처리기는 뺀다"""
        return {fid: e for fid, e in self.entries.items() if not in_process(e)}

    def funcs_in_file(self, repo: str, file: str) -> list:
        return self._func_index("rf").get((repo, file), [])

    def funcs_by_path(self, file: str) -> list:
        """파일 경로가 같은 함수 (레포 무관)"""
        return self._func_index("file").get(file, [])

    def funcs_in_repo(self, repo: str) -> list:
        return self._func_index("repo").get(repo, [])

    _SERVER_EXT = (".php", ".phtml", ".inc", ".py", ".java", ".kt", ".groovy", ".scala", ".go", ".cs", ".rb", ".jsp", ".jspx", ".aspx", ".ashx", ".cshtml", ".erb", ".c", ".cc", ".cpp", ".rs")

    def role(self, repo: str, file: str = "") -> str:
        """레포의 역할. 서버와 화면이 한 저장소에 있으면 file 이 든 모듈이 화면인지 따로 본다 (브라우저에서만 도는 코드를 서버 코드로 보지 않게)"""
        r = self.inventory.get(repo, {}).get("role", "")
        if not file.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte")):
            return "service" if r == "frontend" and file.endswith(self._SERVER_EXT) else r          # 브라우저가 돌릴 수 없는 언어
        if r != "frontend":
            mod = services(self).near(repo, file)
            cache = self.__dict__.setdefault("_mod_role", {})
            if mod and (repo, mod) not in cache:
                cache[(repo, mod)] = scan_repo(self.root / repo / mod, self.root, False)["role"]
            if not mod or cache[(repo, mod)] != "frontend":
                return r
        return "service" if file in node_files(self, repo) else "frontend"

    def _add_edge(self, src: str, dst: str, etype: str, **ev) -> dict:
        e = {"src": src, "dst": dst, "type": etype, **ev}
        self.edges.append(e)
        self.rev[dst].append(e)
        self.fwd[src].append(e)
        return e

    # ------------------------------------------------------------- 타입/클래스
    def _class(self, repo: str, name: str) -> dict | None:
        lst = self.classes.get((repo, name))
        if lst:
            return lst[0]
        lst = self.classes_by_name.get(name)
        return lst[0] if lst and len(lst) == 1 else None

    def _class_chain(self, repo: str, name: str, depth: int = 0) -> list[dict]:
        c = self._class(repo, name)
        if c is None or depth > 6:
            return []
        return self._chain_of(c, depth)

    def _chain_of(self, c: dict, depth: int = 0, best: dict | None = None) -> list[dict]:
        """클래스 객체 c 에서 시작하는 상속 체인 (같은 이름 클래스가 여럿이어도 c 자신을 기준으로).
        외부 라이브러리에서 import 한 기반 클래스는 같은 이름의 프로젝트 클래스로 잇지 않는다
        (wger: django.views.generic.UpdateView 를 admin_notes.py 의 class UpdateView(..., PermissionRequiredMixin) 로 오인)
        한 클래스는 한 번만 담는다 (best: 만난 깊이). 여러 갈래로 만나거나 서로를 끼워 넣은 타입이 있으면 갈래가 곱으로 는다"""
        best = {} if best is None else best
        if best.get(id(c), 99) <= depth:
            return []
        out = [] if id(c) in best else [c]
        best[id(c)] = depth
        if depth > 5:
            return out
        for b in [*(x.rsplit("\\", 1)[-1] for x in c.get("uses") or ()), *c["bases"]]:                    # PHP: 섞어 넣은 trait 의 것이 부모의 것보다 앞선다
            if b.split(".")[-1] == c["name"] or self._base_external(c, b):
                continue
            up = self._class(c["repo"], b)
            if up is not None:
                out += self._chain_of(up, depth + 1, best)
        return out

    def _base_external(self, c: dict, b: str) -> bool:
        key = (c["repo"], c["file"], b)
        cache = self.__dict__.setdefault("_base_ext_cache", {})
        if key in cache:
            return cache[key]
        res = False
        if c.get("lang") == "python" or c["file"].endswith(".py"):
            fs = self.funcs.get(self.file_scope.get((c["repo"], c["file"]), ""), {})
            imp = (fs.get("imports") or {}).get(b.split(".")[0])
            if imp and imp.get("mod") and hasattr(self, "resolver"):
                try:
                    res = not self.resolver.resolve_module(fs, imp["mod"])
                except Exception:  # noqa: BLE001
                    res = False
        cache[key] = res
        return res

    def _field_type(self, repo: str, cls: str, field: str) -> str:
        for c in self._class_chain(repo, cls):
            if field in c["fields"]:
                return c["fields"][field]
        return ""

    # ------------------------------------------------------------- 호출 해석
    def build_call_edges(self) -> None:
        from .resolve import Resolver
        self.resolver = Resolver(self)
        self.call_how: list[str] = [""] * len(self.calls)
        self.linking = True                                  # 이을 때 못 이은 것만 적는다. 판정하면서 다시 물은 것까지 적으면 이어서 할 때와 수가 다르다
        for idx, call in enumerate(self.calls):
            try:
                targets, conf, reason, how = self.resolver.resolve(idx)
            except Exception as e:  # noqa: BLE001 — 부르기 하나를 잇지 못해도 나머지는 잇는다
                fault("호출 잇기", e, self.funcs.get(call["caller"]) or "", call["line"])
                targets, conf, reason, how = [], "low", "", "failed"
            self.call_how[idx] = how
            if how in ("typed_external", "import_external", "local_value"):
                call["ext"] = 1                              # 라이브러리의 것이다: 추적기가 이름만 같은 저장소 안 함수로 읽지 않게
            if how == "extension" and call.get("recv_arg"):  # db.Find(q) 는 DbExt.Find(db, q) 다
                call["args"] = [call["recv_arg"], *call["args"]]
            caller = self.funcs.get(call["caller"])
            for t in targets:
                if t == call["caller"]:
                    continue
                self._add_edge(call["caller"], t, "call", call_idx=idx, file=caller["file"], line=call["line"],
                               code=call["code"], confidence=conf, reason=sys.intern(reason), repo=caller["repo"], how=how,
                               **({"all_params": True} if call.get("mref") else {}))
        self.linking = False
        print(f"[graph] 호출 엣지 {len(self.edges):,} / 모호해서 연결 안 한 호출 {len(self.unresolved):,}")

    # ------------------------------------------------------------- MyBatis
    def _mapper_methods(self, repo: str, ns: str, sid: str) -> list[str]:
        """매퍼 XML 의 namespace 가 가리키는 인터페이스의 메서드. 다른 서비스에 있는, 짧은 이름만 같은 매퍼(UserMapper)는 아니다"""
        simple = ns.split(".")[-1]
        mids = self.methods_any_repo.get((simple, sid), [])
        exact = [m for m in mids if "." in ns and (self.funcs.get(self.file_scope.get((self.funcs[m]["repo"], self.funcs[m]["file"]), "")) or {}).get("package", "")
                 + "." + simple == ns]
        for some in (exact, mids):
            mine = [m for m in some if self.funcs[m]["repo"] == repo]
            if mine:
                return mine
        return exact

    def link_sql_map(self) -> None:
        """매퍼 XML 의 구문 → 그 구문을 부르는 인터페이스 메서드(stmt_of)와 이름을 문자열로 적은 호출(stmt_at). 메서드 위에 적은 구문은 said_of"""
        self.stmt_of, self.stmt_at, self.said_of = {}, {}, {}
        own = {(r, s["ns"]) for r, xc in self.xconf.items() for s in xc.get("sql_map") or []}
        for repo, xc in self.xconf.items():
            for s in xc.get("sql_map") or []:
                rec = {**s, "repo": repo}
                for mid in self._mapper_methods(repo, s["ns"], s["id"]):
                    self.stmt_of[mid] = rec
                full = f"{s['ns']}.{s['id']}" if s["ns"] else s["id"]
                for lit in dict.fromkeys((full, f"{s['ns'].rpartition('.')[2]}.{s['id']}" if s["ns"] else s["id"], s["id"])):
                    for idx, c in self.calls_with_literal(lit):
                        r = self.funcs[c["caller"]]["repo"]
                        if c["name"].lower().startswith(("select", "insert", "update", "delete", "query", "list")) and (r == repo or lit == full and (r, s["ns"]) not in own):
                            self.stmt_at.setdefault(idx, rec)
        for f in self.funcs.values():                        # @Query("update Note n set … where n.id = :id") int edit(…)
            if f.get("annotations") and f["id"] not in self.stmt_of and (said := sqlkeys.annotated(f)):
                self.said_of[f["id"]] = {**said, "repo": f["repo"]}

    def statement(self, fid: str, idx: int, said: bool = False) -> dict | None:
        """이 호출이 실행하는 매퍼 XML 구문. said: 인터페이스의 메서드 위에 적은 것(@Query · @Update)까지. 구문의 글을 파일에서 다시 읽는 쪽은 XML 만 받는다"""
        to = [e["dst"] for e in self.fwd_by_call(fid).get(idx, ())]
        return self.__dict__.get("stmt_at", {}).get(idx) or next((s for k in (("stmt_of", "said_of") if said else ("stmt_of",)) for d in to if (s := self.__dict__.get(k, {}).get(d))), None)

    def link_mybatis(self) -> None:
        n = 0
        own = {(r, ns) for r, xc in self.xconf.items() for ns in xc.get("sql_ns", [])}
        for st in self.mybatis:
            repo = st["repo"]
            ns_simple = st["namespace"].split(".")[-1]
            sid = f"{repo}::{st['file']}::{ns_simple}.{st['id']}@{st['line']}"
            st["_sid"] = sid
            self.funcs[sid] = {"id": sid, "repo": repo, "file": st["file"], "lang": "xml", "name": st["id"],
                               "cls": ns_simple, "line": st["line"], "end_line": st["line"], "params": ["*"],
                               "kind": "mybatis", "annotations": [], "param_types": {}, "param_annos": [[]],
                               "assigns": {}, "local_types": {}, "has_body": True}
            for h in st["hits"]:
                self.sinks.append({"fid": sid, "rule": "mybatis-dollar", "cat": "SQLI", "sev": "critical",
                                   "file": st["file"], "line": h["line"], "code": h["code"], "repo": repo,
                                   "args": [], "taint_params": [0], "detail": f"MyBatis/iBatis 치환 '${{{h['var']}}}' "
                                                                              f"(바인딩 아님, 문자열 그대로 삽입)"})
            # 1) Mapper 인터페이스 메서드 (namespace.id)
            for mid in self._mapper_methods(repo, st["namespace"], st["id"]):
                m = self.funcs[mid]
                self._add_edge(mid, sid, "call", file=m["file"], line=m["line"], code=f"{ns_simple}.{st['id']}(...)",
                               confidence="high", reason=f"MyBatis namespace '{st['namespace']}' + id '{st['id']}'",
                               repo=m["repo"], all_params=True)
                n += 1
            # 2) iBatis/SqlSession 문자열 호출: queryForList("ns.id", p)
            key_full, key_short = f"{st['namespace']}.{st['id']}", st["id"]
            # MyBatis 문 하나마다 전체 호출을 훑던 것을 첫 인자 리터럴 색인으로 (번호 순서 유지)
            for idx, c in sorted(self.calls_with_literal(key_full) + (self.calls_with_literal(key_short) if key_short != key_full else []),
                                 key=lambda x: x[0]):
                lit = c["args"][0]["text"].strip("\"'")
                if lit == key_full or (lit == key_short and c["name"] in (
                        "selectList", "selectOne", "selectMap", "insert", "update", "delete", "queryForList",
                        "queryForObject", "queryForMap", "select", "list", "selectByPk", "selectListWithPaging",
                        "queryForPaginatedList", "selectCursor", "queryForRowHandler")):
                    caller = self.funcs[c["caller"]]
                    if caller["repo"] != repo and (lit != key_full or (caller["repo"], st["namespace"]) in own):
                        continue                             # 그 저장소에 같은 이름의 매퍼 파일이 따로 있다 (common.selectCode 는 서비스마다 있다)
                    self._add_edge(c["caller"], sid, "call", call_idx=idx, file=caller["file"], line=c["line"],
                                   code=c["code"], confidence="high" if lit == key_full else "medium",
                                   reason=f"SQL 구문 id 문자열 '{lit}'", repo=caller["repo"], mybatis_args_from=1)
                    n += 1
        if self.mybatis:
            print(f"[graph] MyBatis/iBatis ${{}} 구문 {len(self.mybatis)}개, 연결 {n}개")

    # ------------------------------------------------------------- 진입점
    _ANDROID_BASES = re.compile(r"^(\w*Activity|\w*Fragment|BroadcastReceiver|\w*Service|ContentProvider|\w*Receiver|"
                                r"WebViewClient|WebChromeClient|FirebaseMessagingService)$")
    _ANDROID_METHODS = {"onCreate", "onNewIntent", "onReceive", "onStartCommand", "onHandleIntent", "onBind", "handleIntent",
                        "query", "insert", "update", "delete", "openFile", "call", "onMessageReceived", "shouldOverrideUrlLoading",
                        "onActivityResult", "handleDeepLink", "onJsPrompt"}
    _ANDROID_COMPONENT_METHODS = {
        "activity": {"onCreate", "onNewIntent", "onActivityResult", "onResume", "onStart", "handleIntent", "handleDeepLink"},
        "service": {"onStartCommand", "onBind", "onHandleIntent", "onHandleWork", "onStart", "handleMessage"},
        "receiver": {"onReceive"},
        "provider": {"query", "insert", "update", "delete", "openFile", "openAssetFile", "call", "bulkInsert", "openTypedAssetFile", "applyBatch"}}
    _IOS_METHODS = re.compile(r"^(application|scene|userContentController|webView|handleDeepLink\w*|handleUniversalLink\w*|"
                              r"handleURL|handleOpenURL|open|onOpenURL|didReceiveRemoteNotification|userNotificationCenter)$")
    _IOS_PARAMS = {"url", "URLContexts", "userActivity", "options", "message", "navigationAction", "userInfo", "response", "launchOptions"}

    def _mobile_entries(self) -> None:
        """모바일 앱의 외부 입력 진입점: 다른 앱/웹/푸시가 보낸 Intent·딥링크·URL·WebView 메시지를 받는 메서드"""
        cls_of = {}
        for lst in self.classes.values():
            for c in lst:
                for m in c["methods"]:
                    cls_of[m] = c
        n = 0
        # 공개 컴포넌트의 조상 클래스(BaseActivity, Hilt_MainActivity …): 그 onCreate 도 바깥 Intent 로 돈다
        open_anc: dict[str, set] = {}
        for repo, comps in self.app_surface.items():
            names = {comp["name"].rsplit(".", 1)[-1].rsplit("$", 1)[-1] for comp in comps.values()
                     if comp["exported"] and comp["strength"] != "strong" or comp["grant"]}
            seen, todo = set(), list(names)
            while todo:
                nm = todo.pop()
                for c0 in self.classes.get((repo, nm), []):
                    for b in c0.get("bases") or []:
                        b = (b or "").split("<")[0].rsplit(".", 1)[-1]
                        if b and b not in seen:
                            seen.add(b)
                            todo.append(b)
            open_anc[repo] = seen
        remote = self._remote_calls()
        for fid, fn in self.funcs.items():
            if fid in self.entries or fn["kind"] == "file":
                continue
            c = cls_of.get(fid)
            if fid in remote:
                self._add_entry(fid, "INTENT", f"(android) {c['name'] if c else ''}.{fn['name']} ← 다른 앱이 서비스에 연결", "android", fn["file"], fn["line"], f"{remote[fid]} 가 내주는 {fn['name']}()", "high",
                                note=f"AndroidManifest: exported — 다른 앱이 bindService 로 {remote[fid]} 에 연결해 직접 부르고, 인자도 그 앱이 정한다")
                n += 1
                continue
            comp = (self.app_surface.get(fn["repo"]) or {}).get(fn["file"])
            if comp and c and c["name"] in (comp["name"].rsplit(".", 1)[-1].rsplit("$", 1)[-1], fn["file"].rsplit("/", 1)[-1].rsplit(".", 1)[0]):
                # 매니페스트에 선언된 컴포넌트: 부모 클래스 이름이 난독화돼 있어도(extends b.b.k.h) 시스템이 부르는 메서드는 그대로다
                if fn["name"] in self._ANDROID_COMPONENT_METHODS[comp["type"]]:
                    kind = "PROVIDER" if comp["type"] == "provider" else ("DEEPLINK" if comp["uris"] else "INTENT")
                    open_ = comp["exported"] and comp["strength"] != "strong"
                    how = ("exported — 다른 앱이 직접 부름" if open_ else
                           "강한 권한(서명)으로 보호됨" if comp["exported"] else
                           "exported=false 지만 grantUriPermissions — 앱이 넘겨준 Intent 로 접근" if comp["grant"] else
                           "exported=false — 앱 안에서만 띄움 (Intent 를 넘겨받아 다시 띄우는 곳이 있으면 거기서 도달)")
                    self._add_entry(fid, kind, f"(android) {c['name']}.{fn['name']}" + (f" ← {comp['uris'][0]}" if comp["uris"] else ""),
                                    "android", fn["file"], fn["line"], f"{comp['type']} {comp['name']} → {fn['name']}()", "high",
                                    note=f"AndroidManifest: {how}" + (f"; 딥링크 {', '.join(comp['uris'][:3])}" if comp["uris"] else ""))
                    if not open_ and not comp["grant"]:
                        self.app_internal.add(fid)
                    n += 1
                continue
            if fn["repo"] in self.app_surface and fn["lang"] == "java":
                annos = " ".join(str(x.get("name") or "") if isinstance(x, dict) else str(x) for x in fn.get("annotations") or [])
                if "JavascriptInterface" in annos:
                    # 웹뷰에 실린 페이지의 스크립트가 부르는 메서드 — 인자는 그 페이지가 정한다
                    self._add_entry(fid, "JSBRIDGE", f"(android) JS → {(c['name'] + '.') if c else ''}{fn['name']}", "android", fn["file"], fn["line"],
                                    f"@JavascriptInterface {fn['name']}()", "high", note="웹뷰가 연 페이지의 스크립트가 부르는 메서드 (addJavascriptInterface)")
                    n += 1
                    continue
                pt = " ".join(str(v) for v in (fn.get("param_types") or {}).values())
                if fn["name"] == "readObject" and "ObjectInputStream" in pt and c:
                    # 공개 컴포넌트가 Intent extra 를 읽는 순간 앱 안의 Serializable 클래스가 역직렬화된다 → readObject 가 공격자 데이터로 돈다
                    self._add_entry(fid, "INTENT", f"(android) {c['name']}.readObject ← Intent extra 역직렬화", "android", fn["file"], fn["line"],
                                    f"{c['name']} implements Serializable → readObject()", "medium",
                                    note="다른 앱이 보낸 Intent 의 Serializable extra 로 이 클래스를 넣으면 실행된다 (공개 컴포넌트가 extra 를 읽을 때)")
                    n += 1
                    continue
            if fn["lang"] in ("java", "kotlin") and c and fn["name"] in self._ANDROID_METHODS and \
                    any(self._ANDROID_BASES.match(b or "") for b in c.get("bases", [])):
                kind = "INTENT" if fn["name"] not in ("query", "insert", "update", "delete", "openFile", "call") else "PROVIDER"
                self._add_entry(fid, kind, f"(android) {c['name']}.{fn['name']}", "android", fn["file"], fn["line"],
                                f"{c['name']} extends {', '.join(c['bases'][:2])} → {fn['name']}()", "medium",
                                note="다른 앱/딥링크/푸시가 보낸 Intent·데이터를 받는 진입점 (exported 여부는 AndroidManifest 확인)")
                # 매니페스트를 읽은 앱: 매니페스트에 없는 화면·프래그먼트·서비스는 앱이 직접 띄운다 → 내부.
                # 공개 컴포넌트의 조상 클래스와 웹뷰 콜백(페이지가 값을 정함)은 그대로 외부
                if fn["repo"] in self.app_surface and c["name"] not in open_anc.get(fn["repo"], ()) and                         not any((b or "").rsplit(".", 1)[-1] in ("WebViewClient", "WebChromeClient") for b in c.get("bases", [])) and                         fn["name"] not in ("shouldOverrideUrlLoading", "onJsPrompt"):
                    self.app_internal.add(fid)
                n += 1
            elif fn["lang"] == "swift" and self._IOS_METHODS.match(fn["name"]) and set(fn["params"]) & self._IOS_PARAMS:
                self._add_entry(fid, "DEEPLINK", f"(ios) {(c['name'] + '.') if c else ''}{fn['name']}({', '.join(fn['params'][:3])})",
                                "ios", fn["file"], fn["line"], f"func {fn['name']}(...)", "medium",
                                note="URL 스킴/유니버설 링크/WebView 메시지/푸시로 외부 값이 들어오는 진입점")
                n += 1
        if n:
            print(f"[graph] 모바일 외부 입력 진입점 {n}개")

    def _remote_calls(self) -> dict:
        """공개된 서비스가 연결한 앱에 내주는 메서드(AIDL 의 Stub, Messenger 의 handleMessage) → {함수: 서비스 이름}"""
        out = {}
        for repo, comps in self.app_surface.items():
            for file, comp in comps.items():
                if comp["type"] != "service" or not comp["exported"] or comp["strength"] == "strong":
                    continue
                name, here = comp["name"].rsplit(".", 1)[-1], self.funcs_in_file(repo, file)
                own = [c for n in sorted({f["cls"] for f in here if f["cls"]}) for c in self.classes.get((repo, n), ()) if c["file"] == file]
                made = {x["name"].rsplit(".", 1)[-1] for x in self.calls_in_file(repo, file) if x["kind"] == "new"} | {t for c in own for t in c["fields"].values()}      # 만드는 것 · 담아 두는 것
                out.update((f["id"], name) for f in here if f.get("via") == "binder")
                for c in own + [c for n in sorted(made) for c in self.classes.get((repo, n), ()) if c["file"] != file]:
                    stub, msg = self._stub(repo, c), "Messenger" in made and any((b or "").rsplit(".", 1)[-1] == "Handler" for b in c.get("bases") or ())
                    out.update((m, name) for m in c["methods"] if (f := self.funcs.get(m)) and (stub and f["params"] and f["name"] not in ("onTransact", c["name"], "<init>") or msg and f["name"] == "handleMessage"))
        return out

    def _stub(self, repo: str, c: dict, depth: int = 3) -> bool:
        """AIDL 이 만든 Stub 을 잇는 클래스인가. 난독화돼 이름이 바뀌었으면 조상에 onTransact 가 있는지로 안다 (같은 앱 안에서만 쓰는 LocalBinder 는 그것이 없다)"""
        for b in c.get("bases") or ():
            b = (b or "").split("<")[0].rsplit(".", 1)[-1]
            if b == "Stub" or depth and any(any(self.funcs[m]["name"] == "onTransact" for m in p["methods"] if m in self.funcs) or self._stub(repo, p, depth - 1) for p in self.classes.get((repo, b), ())):
                return True
        return False

    def _factory_returned(self, fid: str) -> str | None:
        """핸들러 팩토리(function login() { return (req, res) => {...} })가 반환하는 함수"""
        fn = self.funcs.get(fid)
        if not fn:
            return None
        rets = (fn.get("assigns") or {}).get("<return>", [])
        inner = [f for f in self.funcs_in_file(fn["repo"], fn["file"]) if f["id"] != fid
                 and fn["line"] <= f["line"] <= fn.get("end_line", fn["line"]) and f["kind"] != "file"]
        for a in rets:
            t = a.get("text", "").strip()
            hit = [f for f in inner if f["line"] == a["line"]] if "func(" in t and fn["lang"] == "go" or re.match(r"^(async\s+)?(\(|function\b|[\w$]+\s*=>)", t) else \
                [f for f in inner if f["name"] == t]
            if hit:
                return hit[0]["id"]
        req = [f for f in inner if any(p in ("req", "request", "ctx", "context") for p in f.get("params", [])[:2])]
        return req[0]["id"] if req else None

    def _mw_named(self, repo: str, mws: list) -> list:
        """[(미들웨어, 그것을 적은 함수)] → [(미들웨어, 그 파일)]. Go 의 이름은 적은 함수의 변수까지 보아야 풀리므로 여기서 풀어 둔다"""
        for x, fid in mws:
            fn = self.funcs[fid]
            if fn["lang"] == "go" or x.startswith("func@"):
                self.mw_refs.setdefault((repo, fn["file"], x), self.resolver.golang.ware(fn, x))
        return [(x, self.funcs[fid]["file"]) for x, fid in mws]

    def _add_entry(self, fid: str, method: str, path: str, framework: str, file: str, line: int, code: str,
                   confidence: str = "high", note: str = "", mws: list = (), on: list = ()) -> None:
        """mws: [(미들웨어, 그것을 적은 파일)] — 라우트를 적은 파일이 아니면 어느 파일의 이름인지 따로 적어 둔다. on: 이 라우트가 지나는 라우터들의 자리 (mounts.py)"""
        fn = self.funcs[fid]
        path = re.sub(r"/{2,}", "/", path or "/")
        cur = self.entries.get(fid)
        if cur is not None and cur["path"].startswith("(") and not path.startswith("("):
            cur = None      # "(web.xml 매핑 확인 필요)" 같은 임시 경로는 실제 경로로 교체
        one = {"fid": fid, "repo": fn["repo"], "method": method, "path": path, "framework": framework, "file": file, "line": line, "code": code,
               "confidence": confidence, "note": "미들웨어: " + ", ".join(x for x, _f in mws) if mws else note}
        if mws:
            one["mws"] = [(str(x), f) for x, f in mws]
            if seen := early([x for x, _f in mws]):
                one["early"] = seen
        if any(f != file for _x, f in mws):
            one["mw_at"] = {x: f for x, f in reversed(mws) if f != file}
        if on:
            one["on"] = on
        if cur is not None:
            if (method, path) == (cur["method"], cur["path"]) or (method, path) in cur.setdefault("alt_paths", []):
                return
            cur["alt_paths"].append((method, path))
            cur.setdefault("alts", []).append(one)           # 주소마다 등록한 줄과 거기 붙은 미들웨어가 다르다
        else:
            self.entries[fid] = one
        self._entries_ver = self.__dict__.get("_entries_ver", 0) + 1      # 진입점 색인 무효화

    def _code(self, fn: dict, line: int) -> str:
        return f"{fn['file']}:{line}"

    # ------------------------------------------------------------- 라우터 마운트 / prefix
    def _mount_index(self):
        if getattr(self, "_mi", None) is None:
            self._mi = {k: defaultdict(list) for k in ("decl", "mount", "include", "group", "global", "hand", "gives", "held")}
            for m in self.mounts:
                k = m.get("kind")
                if k == "decl":
                    self._mi["decl"][(m["repo"], m["file"], m["var"])].append(m)
                elif k in ("mount", "include", "global"):
                    self._mi[k][m["repo"]].append(m)
                elif k == "group":
                    self._mi["group"][(m["repo"], m["file"])].append(m)
                elif k in ("hand", "gives", "held"):         # routers.py 가 적어 둔, 함수끼리 주고받은 라우터
                    self._mi[k][(m["repo"], m["file"], m["cid"]) if "cid" in m else m["at"] if k != "held" else (m["repo"], m["cls"], m["field"])].append(m)
        return self._mi

    def _hands(self, fid: str, slot, cid: str = "") -> list:
        """이 함수를 부르며 slot(몇 번째 인자 · 받는 쪽 구조체의 필드 · 돌려받은 값)으로 라우터를 넘긴 자리들"""
        mi, out = self._mount_index()["hand"], []
        for e in self.rev.get(fid, ()):
            c = self.calls[e["call_idx"]] if e.get("call_idx") is not None else None
            if c is not None and "cid" in c and (not cid or c["cid"] == cid):
                out += [m for m in mi.get((e["repo"], e["file"], c["cid"]), ()) if m["slot"] == slot and m not in out]
        if slot == 0:                                        # 부르지 않고 이름만 넘긴 것: r.Route("/boats", h.Routes)
            if "_ref_hands" not in self.__dict__:
                self._ref_hands = defaultdict(list)
                for ms in mi.values():
                    for m in ms:
                        if "ref" in m:
                            for f in self.resolver.golang.ref(self.funcs[m["at"]], m["ref"]):
                                self._ref_hands[f].append(m)
            out += self._ref_hands.get(fid, [])
        return out

    def _held_ways(self, root: list | None, depth: int = 0) -> list:
        """맨 위 라우터를 다른 함수에서 받아 온 라우트: 넘겨준 자리마다 (앞 주소, [(미들웨어, 그것을 적은 함수)])"""
        if not root or depth > 5:
            return [("", [])]
        mi, kind, out = self._mount_index(), root[0], {}

        def add(ms, extra=()):
            for m in ms:
                for p, up in self._held_ways(m.get("root") if m.get("root") != root else None, depth + 1):
                    seen = m.get("early") or {}
                    out.setdefault(p + m["prefix"], up + [(Used(x, at=p + seen[x]) if x in seen else x, m["at"]) for x in m["middlewares"]] + list(extra))
        if kind == "param":                                  # app.MapBoats().RequireAuthorization(): 받은 것을 돌려주는 함수면 돌려받은 것에 건 규칙도 걸린다
            given = any(m["own"] == root for m in mi["gives"].get(root[1], ()))
            for m in self._hands(root[1], root[2]):
                add([m], [(x, h["at"]) for h in (self._hands(root[1], "ret", m["cid"]) if given and "cid" in m else ()) for x in h["middlewares"]])
        elif kind == "own":                                  # 여기서 만들어 돌려준 라우터를 부른 쪽이 어디에 다는가
            given = next((m for m in mi["gives"].get(root[1], ()) if m["own"] == root), None)
            if given:
                wraps = [(x, given["at"]) for x in given["outer"]]
                add(self._hands(root[1], "ret"), wraps)
                out = out or {"": wraps}
        elif kind == "field":
            add(self._hands(root[1], root[3]) or [m for m in mi["held"].get((root[1].split("::")[0], root[2], root[3]), ()) if m["at"] != root[1]])
        elif kind == "call":                                 # 다른 함수가 만들어 준 묶음에 등록한다: api := newGroup(r)
            fn = self.funcs[root[2]]
            i = self.resolver.cid_index.get((fn["repo"], fn["file"], root[1]))
            for f in (self.resolver.resolve(i)[0] if i is not None else [])[:2]:
                add(mi["gives"].get(f, ()))
        return list(out.items())[:8] or [("", [])]

    def _target_files(self, repo: str, file: str, target: str) -> list[tuple[str, str, str | None]]:
        """마운트 대상 표현식 → [(repo, file, 변수명 또는 None)]"""
        target = (target or "").strip()
        fs = self.funcs.get(self.file_scope.get((repo, file), ""), {})
        imps = fs.get("imports") or {}
        m = re.match(r"""^(?:await\s+)?(?:require|import)\(\s*['"]([^'"]+)['"]\s*\)(?:\.(\w+))?""", target)
        head, _, rest = target.partition(".")
        mod, name = None, None
        if m:
            mod, name = m.group(1), m.group(2)
        elif head in imps and imps[head].get("mod"):
            mod = imps[head]["mod"]
            nm = imps[head].get("name")
            name = rest.split(".")[0] if rest else (nm if nm not in ("*", "default", None) else None)
        else:
            return [(repo, file, target.split(".")[0])]
        if not fs or not hasattr(self, "resolver"):
            return []
        out = []
        try:
            # from app.api.v1 import users → users.router : 가져온 이름이 하위 모듈이면 그 모듈 파일을 먼저 (패키지 __init__ 이 아니라)
            if not m and head in imps and rest and imps[head].get("name") not in (None, "*", "default"):
                sub = mod + ("" if mod.endswith(".") else ".") + imps[head]["name"]
                for r, f in self.resolver.resolve_module(fs, sub):
                    if not f.endswith("__init__.py") or "/" + imps[head]["name"] + "/" in "/" + f:
                        out.append((r, f, name))
            if not out:
                for r, f in self.resolver.resolve_module(fs, mod):
                    out.append((r, f, name))
        except Exception:  # noqa: BLE001
            pass
        return out

    def _django_prefix(self, repo: str, file: str, depth: int = 0) -> list[str]:
        if depth > 6:
            return [""]
        mi = self._mount_index()
        out = []
        mod_path = re.sub(r"\.py$", "", file).replace("/", ".")
        for m in mi["include"].get(repo, []):
            mod = m.get("module") or ""
            if mod and (mod_path.endswith(mod) or mod_path.endswith(mod.replace(".", "/"))):
                for p in self._django_prefix(repo, m["file"], depth + 1):
                    out.append(join_path(p, m.get("prefix") or ""))
        return out or [""]

    def _drf_prefix(self, repo: str, file: str, router_var: str) -> list[str]:
        mi = self._mount_index()
        out = []
        for m in mi["include"].get(repo, []):
            if (m.get("target") or "").split(".")[0] == router_var.split(".")[-1]:
                for p in self._django_prefix(repo, m["file"]):
                    out.append(join_path(p, m.get("prefix") or ""))
        return out or [""]

    def _laravel_ways(self, repo: str, file: str, line: int = 0, depth: int = 0) -> list:
        """이 줄의 라우트에 이르는 길마다 (앞 주소, [(미들웨어, 적은 파일)], 컨트롤러, 네임스페이스). 줄을 감싼 묶음들에, 이 파일을 묶음으로 불러온 곳
        (RouteServiceProvider 의 ->prefix('admin')->middleware('auth')->group(base_path('routes/admin.php')) · 묶음 안의 require)을 더한다"""
        gs = [g for g in self._mount_index()["group"].get((repo, file), []) if g["start"] <= line <= g["end"]] if line else []
        gs.sort(key=lambda g: -(g["end"] - g["start"]))
        prefix, mws, ctl, space = "", [], "", ""
        for g in gs:
            prefix = join_path(prefix, g.get("prefix") or "")
            mws += [(x, file) for x in g.get("middlewares") or []]
            ctl = g.get("controller") or ctl
            space = "\\".join(filter(None, (space, (g.get("space") or "").strip("\\"))))
        outer = []
        for at, n, g in self._loads(repo).get(file, []) if depth < 4 else ():
            for p, m, c, sp in self._laravel_ways(repo, at, n, depth + 1):
                outer.append((join_path(p, g.get("prefix") or ""), m + [(x, at) for x in g.get("middlewares") or []], c, "\\".join(filter(None, (sp, (g.get("space") or "").strip("\\"))))))
        if not outer:
            outer = [("/api" if re.search(r"(^|/)routes/api\.php$", file) else "", [], "", "")]
        return [(join_path(p, prefix), m + mws, ctl or c, "\\".join(filter(None, (sp, space)))) for p, m, c, sp in outer]

    def _loads(self, repo: str) -> dict:
        """라우트 파일 → 그것을 묶음으로 불러온 곳들 [(파일, 줄, 묶음)]. 묶음 밖에서 그냥 불러온 것은 걸리는 것이 없으므로 세지 않는다"""
        cache = self.__dict__.setdefault("_lara_loads", {})
        if repo not in cache:
            out, files = defaultdict(list), [f for f in self.repo_files[repo] if f.endswith(".php")]

            def target(at, text):
                """base_path('routes/admin.php') · __DIR__ . '/admin.php' → 저장소의 파일"""
                path = next((x for x in re.split(r"['\"]", text) if x.endswith(".php")), "").lstrip("./")
                near = posixpath.join(posixpath.dirname(at), path)
                return near if "__DIR__" in text and near in self.repo_files[repo] else next((f for f in files if path and (f == path or f.endswith("/" + path))), "")
            for m in self.mounts:
                if m["repo"] == repo and m["kind"] == "group_file" and (t := target(m["file"], m["target"])):
                    out[t].append((m["file"], m["line"], m))
            for (r, at), gs in self._mount_index()["group"].items():
                for fn in self.funcs_in_file(r, at) if r == repo else ():
                    for c in self._calls_by_caller.get(fn["id"], []):
                        if c["kind"] == "include" and c["args"] and any(g["start"] <= c["line"] <= g["end"] for g in gs) and (t := target(at, c["args"][0]["text"])) and t != at:
                            out[t].append((at, c["line"], {}))
            cache[repo] = out
        return cache[repo]

    def _java_const(self, repo: str, cls: str, expr: str, depth: int = 0) -> str:
        """경로 상수 풀기: ApiPaths.FILES / BASE + "/x" / "/a" """
        expr = (expr or "").strip()
        if depth > 5 or not expr:
            return expr
        out = []
        for tok in apart(expr, "+"):                         # 따옴표 안의 + 는 주소의 꼴이다: "/a/{n:\\d+}"
            if re.match(r'^".*"$', tok):
                out.append(tok[1:-1])
                continue
            cname, _, fname = tok.rpartition(".")
            cands = self.classes_by_name.get(cname.split(".")[-1], []) if cname else self._class_chain(repo, cls)
            val = None
            for c in cands:
                if fname in (c.get("consts") or {}):
                    val = self._java_const(c["repo"], c["name"], c["consts"][fname], depth + 1)
                    break
            if val is None and not cname:
                # 상수를 못 찾을 때마다 전체 클래스를 훑지 않도록 레포별 (같은 순서의) 클래스 묶음 색인
                cbr = self.__dict__.get("_cls_by_repo")
                if cbr is None or cbr[0] != len(self.classes):
                    m = defaultdict(list)
                    for _lst in self.classes.values():
                        for _r in sorted({c["repo"] for c in _lst}):
                            m[_r].append([c for c in _lst if c["repo"] == _r])
                    cbr = self._cls_by_repo = (len(self.classes), m)
                for lst in cbr[1].get(repo, []):
                    for c in lst:
                        if fname in (c.get("consts") or {}):
                            val = self._java_const(repo, c["name"], c["consts"][fname], depth + 1)
                            break
                    if val is not None:
                        break
            out.append(val if val is not None else tok)
        return "".join(out)

    def _anno_paths(self, a: dict | None, repo: str = "", cls: str = "") -> list[str]:
        if not a:
            return [""]
        v = a["kv"].get("value") or a["kv"].get("path") or a["kv"].get("urlPatterns") or (a["args"][0] if a["args"] else "")
        vals = v if isinstance(v, list) else [v]
        out = []
        for x in vals:
            x = str(x).strip()
            if x.startswith("{") and x.endswith("}") and '"' in x:
                x = x[1:-1].strip()
            for part in re.split(r'",\s*"', x) if '","' in x.replace(" ", "") else [x]:
                part = part.strip()
                if "+" not in part:
                    part = part.strip('"')
                if part and not part.startswith("/") and re.match(r"^[A-Za-z_][\w.]*(\s*\+.*)?$", part):
                    part = self._java_const(repo, cls, part if '"' in part or "+" in part else part)
                elif "+" in part:
                    part = self._java_const(repo, cls, part)
                out.append(part)
        return out or [""]

    def detect_entries(self) -> None:
        self._detect_entries_main()
        try:
            k = self._openapi_operation_entries()
            if k:
                print(f"[graph] OpenAPI operationId 진입점 {k}개")
        except Exception as ex:
            print(f"[graph] OpenAPI 진입점 탐지 건너뜀: {ex}")
        try:
            k = self._php_action_methods() + self._php_superglobal_methods()
            if k:
                print(f"[graph] PHP 요청 처리 메서드 진입점 {k}개")
        except Exception as ex:
            print(f"[graph] PHP 메서드 진입점 탐지 건너뜀: {ex}")
        try:
            self._graphql_py_entries()
        except Exception as ex:                      # 보조 탐지: 실패해도 기본 진입점은 유지
            print(f"[graph] GraphQL 리졸버 탐지 건너뜀: {ex}")

    def _php_action_methods(self) -> int:
        """PHP MVC 프레임워크 관례: Controller 클래스의 action_xxx (PHPixie/Kohana) / actionXxx (Yii) 공개 메서드 = 요청 처리"""
        n = 0
        for lst in self.classes.values():
            for c in lst:
                if not re.search(r"(?i)controller", c["name"] + " " + " ".join(map(str, c.get("bases") or [])) + " " +
                                 ("/".join(c.get("file", "").split("/")[:-1]) if c.get("file") else "")):
                    continue
                for mid in c.get("methods") or []:
                    fn = self.funcs.get(mid)
                    if fn and fn["lang"] == "php" and mid not in self.entries and re.match(r"^action(_\w+|[A-Z]\w*)$", fn["name"]):
                        act = re.sub(r"^action_?", "", fn["name"])
                        if "yii\\" in "\n".join(self._file_lines(fn["repo"], fn["file"])[:40]):                # Yii 2: actionCreateOrder → create-order
                            act = re.sub(r"(?<=[a-z0-9])([A-Z])", r"-\1", act).lower()
                        self._add_entry(mid, "ANY", f"/{re.sub(r'(?i)controller$', '', c['name']).lower()}/{act[:1].lower() + act[1:]}",
                                        "php-mvc", fn["file"], fn["line"], f"{c['name']}::{fn['name']}", confidence="medium")
                        n += 1
        return n

    def _php_superglobal_methods(self) -> int:
        """PHP 클래스 메서드가 $_GET/$_POST/$_REQUEST/$_COOKIE 를 직접 읽으면 요청 처리 코드 (프레임워크가 호출하는 lesson/controller).
        비공개 메서드는 밖에서 바로 부를 수 없다: 같은 클래스에서 그것을 부르는 공개 메서드가 진입점이다"""
        n = 0

        def doors(fid):
            seen, out, stack = {fid}, [], [fid]
            while stack:
                for e in self.rev.get(stack.pop(), []):
                    c = self.funcs.get(e["src"])
                    if e["type"] == "call" and c and c["id"] not in seen and c.get("cls") == self.funcs[fid]["cls"] and c["repo"] == self.funcs[fid]["repo"]:
                        seen.add(c["id"])
                        (stack if c.get("visibility") in ("private", "protected") else out).append(c["id"])
            return out
        for fid, fn in self.funcs.items():
            if fn["lang"] != "php" or fn.get("kind") == "file" or fid in self.entries or not fn.get("cls"):
                continue
            if any(re.search(r"\$_(GET|POST|REQUEST|COOKIE|FILES)\b|\bTools::getValue\(", a.get("text", ""))
                   for lst in (fn.get("assigns") or {}).values() for a in lst) or \
                    any(re.search(r"\$_(GET|POST|REQUEST|COOKIE|FILES)\b|\bTools::getValue\(", c.get("code", "")) for c in (getattr(self, "_calls_by_caller", None) or {}).get(fid, [])):
                up = doors(fid) if fn.get("visibility") in ("private", "protected") else []
                for d in up or [fid]:
                    if d not in self.entries:
                        f = self.funcs[d]
                        self._add_entry(d, "ANY", f"(요청 처리 메서드 {f['cls']}.{f['name']})", "php-method", f["file"], f["line"],
                                        f"{f['cls']}::{f['name']}", confidence="medium", note="슈퍼글로벌을 읽는 비공개 메서드를 부르는 메서드" if up else "슈퍼글로벌을 직접 읽는 메서드")
                        n += 1
        return n

    def _openapi_operation_entries(self) -> int:
        """connexion / OpenAPI 스펙: paths./x.get.operationId: pkg.module.func → 그 함수가 진입점"""
        n = 0
        repos = {fn["repo"] for fn in self.funcs.values() if fn["lang"] == "python"}
        for repo in sorted(repos):
            rp = self.root / repo
            specs = [p for p in sorted(rp.glob("**/*.y*ml"))[:400] + sorted(rp.glob("**/*.json"))[:200]
                     if "node_modules" not in p.parts and p.stat().st_size < 2_000_000]
            for sp in specs:
                try:
                    txt = read_source(sp)
                except OSError:
                    continue
                if "operationId" not in txt or not re.search(r"(?m)^\s*(openapi|swagger)\s*:|\"(openapi|swagger)\"\s*:", txt):
                    continue
                cur_path, cur_m = "/", "ANY"
                for ln in txt.splitlines():
                    mp = re.match(r"^\s{0,6}[\"']?(/[^\"':]*)[\"']?\s*:\s*$", ln)
                    if mp:
                        cur_path = mp.group(1)
                        continue
                    mm = re.match(r"^\s+(get|post|put|delete|patch|head|options)\s*:\s*$", ln)
                    if mm:
                        cur_m = mm.group(1).upper()
                        continue
                    mo = re.search(r"operationId[\"']?\s*:\s*[\"']?([\w.]+)", ln)
                    if not mo or "." not in mo.group(1):
                        continue
                    mod, func = mo.group(1).rsplit(".", 1)
                    rel_end = mod.replace(".", "/")
                    for fid in self.by_name.get((repo, func), [])[:4]:
                        fn = self.funcs.get(fid)
                        if fn and fn["lang"] == "python" and re.search(r"(^|/)" + re.escape(rel_end) + r"(\.py|/__init__\.py)$", fn["file"]) \
                                and fid not in self.entries:
                            self._add_entry(fid, cur_m, cur_path, "openapi", fn["file"], fn["line"], f"operationId: {mo.group(1)}")
                            n += 1
        return n

    def _graphql_py_entries(self) -> None:
        """graphene: class X(graphene.Mutation).mutate / ObjectType.resolve_*; strawberry @strawberry.mutation/field;
        ariadne @mutation.field("x") / @query.field("x") → POST /graphql 진입점"""
        n = 0
        for lst in self.classes.values():
            for c in lst:
                bases = " ".join(map(str, c.get("bases") or []))
                is_mut = re.search(r"(^|\.|\s)(Mutation|ClientIDMutation|DjangoModelFormMutation|SerializerMutation)\b", bases)
                is_obj = re.search(r"(^|\.|\s)(ObjectType)\b", bases) and re.search(r"graphene|ObjectType", bases)
                if not (is_mut or is_obj):
                    continue
                for mid in c.get("methods") or []:
                    fn = self.funcs.get(mid)
                    if not fn or fn["lang"] != "python" or mid in self.entries:
                        continue
                    if (is_mut and fn["name"] == "mutate") or (fn["name"].startswith("resolve_") and len(fn.get("params") or []) >= 2):
                        op = c["name"] if fn["name"] == "mutate" else fn["name"][8:]
                        self._add_entry(mid, "POST", f"/graphql ({'mutation' if fn['name'] == 'mutate' else 'query'} {op})",
                                        "graphql", fn["file"], fn["line"], f"{c['name']}.{fn['name']}")
                        n += 1
        for fid, fn in self.funcs.items():
            ps = fn.get("params") or []
            if fn["lang"] == "python" and fid not in self.entries and len(ps) >= 2 and ps[-2:] == ["environ", "start_response"]:
                self._add_entry(fid, "ANY", "/*", "wsgi", fn["file"], fn["line"], f"WSGI app {fn['name']}(environ, start_response)")
                n += 1
        # http.server / socketserver 핸들러: class H(BaseHTTPRequestHandler): def do_GET(self)
        for lst in self.classes.values():
            for c in lst:
                bases = " ".join(map(str, c.get("bases") or []))
                if not re.search(r"(Base|Simple|CGI)HTTPRequestHandler|StreamRequestHandler|BaseRequestHandler", bases):
                    continue
                for mid in c.get("methods") or []:
                    fn = self.funcs.get(mid)
                    if fn and fn["lang"] == "python" and mid not in self.entries and \
                            re.match(r"^do_(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)$|^handle$", fn["name"]):
                        self._add_entry(mid, fn["name"][3:] if fn["name"].startswith("do_") else "ANY", "/*", "http.server",
                                        fn["file"], fn["line"], f"{c['name']}.{fn['name']}")
                        n += 1
        for fid, fn in self.funcs.items():
            if fn["lang"] != "python" or fid in self.entries:
                continue
            for a in fn.get("annotations") or []:
                nm = str(a.get("name", ""))
                txt = nm + " " + " ".join(map(str, a.get("args") or []))
                if re.match(r"^(strawberry\.(mutation|field)|(mutation|query|subscription)\.field)$", nm) or \
                        re.search(r"\b(strawberry\.(mutation|field)|(mutation|query)\.field)\b", txt):
                    self._add_entry(fid, "POST", f"/graphql ({fn['name']})", "graphql", fn["file"], fn["line"], nm)
                    n += 1
                    break
        if n:
            print(f"[graph] GraphQL 리졸버 진입점 {n}개")

    def _detect_entries_main(self) -> None:
        classes_by_fid = {}
        for lst in self.classes.values():
            for c in lst:
                for m in c["methods"]:
                    classes_by_fid[m] = c
        # 메타 어노테이션: @interface X 에 @RestController/@RequestMapping 등이 붙어 있으면 X 도 같은 뜻
        meta = {}
        for lst in self.classes.values():
            for c in lst:
                if c.get("kind") == "annotation":
                    base = [a["name"] for a in c["annotations"] if a["name"] in JAVA_MAPPING or
                            a["name"] in ("RestController", "Controller")]
                    if base:
                        meta[c["name"]] = base

        def _expand(annos):
            d = {a["name"]: a for a in annos}
            for nm in list(d):
                for b in meta.get(nm, []):
                    if b not in d:
                        a = d[nm]
                        kv = dict(a.get("kv") or {})
                        if "method" not in kv and kv.get("requestMethod"):
                            kv["method"] = kv["requestMethod"]
                        d[b] = {**a, "name": b, "kv": kv}
            return d
        routed = self.routed = Mounts(self)
        for fid, fn in self.funcs.items():
            with spared("진입점 찾기", fn):
                c = classes_by_fid.get(fid)
                cannos = _expand(c["annotations"] if c else [])
                mannos = _expand(fn["annotations"])
                lang = fn["lang"]
                if lang in ("java", "kotlin"):
                    if "FeignClient" in cannos:
                        self._feign_stub(fn, cannos, mannos)
                        continue
                    is_ctrl = any(n == "Controller" or n.endswith("RestController") or n.endswith("Controller") and n != "ControllerAdvice"
                                  for n in cannos) or (c is not None and c["kind"] == "interface" and "RequestMapping" in cannos)
                    for an, method in JAVA_MAPPING.items():
                        if an in mannos and (is_ctrl or "RequestMapping" in cannos):
                            a = mannos[an]
                            prefixes = self._anno_paths(cannos.get("RequestMapping"), fn["repo"], fn["cls"])
                            mpaths = self._anno_paths(a, fn["repo"], fn["cls"])
                            if an == "RequestMapping":
                                mv = str(a["kv"].get("method", ""))
                                ms = re.findall(r"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)", mv)
                                method = ",".join(dict.fromkeys(ms)) or "ANY"
                            for pf in prefixes:
                                for mp in mpaths:
                                    self._add_entry(fid, method, join_path(pf, mp), "spring", fn["file"], a["line"],
                                                    f"@{an}({mp or ''})" + (f"  [class @RequestMapping({pf})]" if pf else ""))
                            break
                    if fid not in self.entries and "Path" in cannos and (set(mannos) & JAXRS_METHODS):
                        meth = next(m for m in mannos if m in JAXRS_METHODS)
                        self._add_entry(fid, meth, join_path(self._anno_path(cannos["Path"]),
                                                             self._anno_path(mannos.get("Path"))),
                                        "jax-rs", fn["file"], fn["line"], f"@Path + @{meth}")
                    if fid not in self.entries and c and fn["name"] in ("doGet", "doPost", "doPut", "doDelete", "service"):
                        if "HttpServlet" in [b for cc in self._chain_of(c) for b in cc["bases"]] \
                                or "WebServlet" in cannos:
                            for p in self._anno_paths(cannos.get("WebServlet"), fn["repo"], fn["cls"]):
                                self._add_entry(fid, fn["name"][2:].upper() if fn["name"] != "service" else "ANY", p or "(web.xml 매핑 확인 필요)", "servlet", fn["file"], fn["line"],
                                                f"{c['name']} extends HttpServlet", "medium" if "WebServlet" not in cannos else "high")
                elif lang == "python":
                    azure = any(a["name"] == "route" for a in fn["annotations"]) and azurefn.uses(self.funcs.get(self.file_scope.get((fn["repo"], fn["file"])) or "") or {})
                    for a in fn["annotations"] if not azure else ():
                        p0 = str(a["args"][0]) if a["args"] else str(a["kv"].get("path", a["kv"].get("rule", "")))
                        if a["name"] in PY_ROUTE_DECOS and a.get("recv") and not (p0.startswith("/") or p0 == "") and \
                                re.match(r"^([A-Za-z_][\w.]*|f[\"'].*)$", p0) and \
                                re.search(r"(?i)router|app|api|bp|blueprint|route", a["recv"]):
                            p0 = "/{" + re.sub(r"^f[\"']|[\"']$", "", p0)[:40] + "}"      # 실행 시 정해지는 경로
                        if a["name"] in PY_ROUTE_DECOS and a.get("recv") and (p0.startswith("/") or p0 == ""):
                            method = PY_ROUTE_DECOS[a["name"]]
                            if a["name"] in ("route", "api_route") and a["kv"].get("methods"):
                                method = re.sub(r"[\[\]'\" ]", "", a["kv"]["methods"]).upper()
                            for pf, mws, on in routed.ways(fn["repo"], fn["file"], a["recv"].split(".")[-1], a["line"]):
                                self._add_entry(fid, method, join_path(pf, p0) if p0 else (pf or "/"), "fastapi/flask",
                                                fn["file"], a["line"], f"@{a['recv']}.{a['name']}({p0})" + (f"  [prefix {pf}]" if pf else ""), mws=mws, on=on)
                        if a["name"] == "api_view":
                            self._add_entry(fid, ",".join(a["args"]) or "ANY", "(urls.py 참조)", "drf", fn["file"],
                                            a["line"], "@api_view", "medium")
                elif lang in ("typescript", "tsx", "javascript"):
                    if "Controller" in cannos:
                        self._nest_entry(fid, cannos["Controller"])
                elif lang == "php":
                    if c and fn["kind"] == "method" and fn.get("visibility", "public") == "public" \
                            and not fn["name"].startswith("_"):
                        chain = [b for cc in self._chain_of(c) for b in cc["bases"]]
                        if ("CI_Controller" in chain or "MY_Controller" in chain) or \
                                ("/controllers/" in fn["file"].lower() and "Controller" in chain and
                                 not self._laravel_repo(fn["repo"], "php-router")):
                            self._add_entry(fid, "ANY", f"/{c['name'].lower()}/{fn['name']}", "codeigniter",
                                            fn["file"], fn["line"], f"class {c['name']} extends {chain[0] if chain else ''}",
                                            "medium", "규칙 기반 라우팅 (/컨트롤러/메서드), routes.php 재정의 확인 필요")
                    if fn["kind"] == "file" and fid not in self.entries:
                        self._php_file_entry(fid, fn)
                if lang == "java" and fn["name"] == "_jspService" and fn["file"].lower().endswith((".jsp", ".jspx")):
                    low = fn["file"].lower()
                    if "/web-inf/" not in low:
                        path = "/" + re.sub(r"^(.*?/)?(src/main/webapp|webapp|WebContent|web|public)/", "", fn["file"])
                        self._add_entry(fid, "ANY", path, "jsp-file", fn["file"], 1, "(JSP 페이지)", "medium",
                                        "웹 루트의 JSP 는 URL 로 직접 접근 가능")
        # 호출로 등록된 라우트 (Express, Laravel, Django)
        handlers = self.handlers = Handlers(self)
        with spared("표로 등록한 라우트"):
            self.repo_routes = Unrolled(self, handlers).run()
        for r in self.repo_routes:
            with spared("라우트 읽기", r):
                fids = []
                conf = "high"
                r = dict(r)
                if r["method"] == "USE" and (r["repo"], r["file"], r["line"]) in routed.hung:
                    continue                                     # app.use('/boats', makeBoats(db)): 처리 함수가 아니라 라우터를 달았다
                if r["framework"] in ("express", "fastify", "fastapi/flask"):
                    ways = routed.ways(r["repo"], r["file"], r.get("recv") or "", r["line"])
                    r["mws"] = routed.real(r["repo"], r["file"], r["line"], r.get("middlewares") or [])
                elif r["framework"] == "django":
                    ways = [(p, [], []) for p in self._django_prefix(r["repo"], r["file"])]
                    # re_path 정규식 → 경로 모양으로 (^tpl/(?P<name>\w+)$ → tpl/{name})
                    r["path"] = re.sub(r"\(\?P<(\w+)>[^)]*\)", lambda mm: "{" + mm.group(1) + "}", r["path"]).replace("^", "").replace("$", "")
                elif r["framework"] == "drf":
                    ways = [(p, [], []) for p in self._drf_prefix(r["repo"], r["file"], r.get("recv") or "")]
                elif r["framework"] in ("laravel", "php-router"):
                    got = self._laravel_ways(r["repo"], r["file"], r["line"])
                    ways, lctl, r["space"] = [(p, mws, []) for p, mws, _c, _s in got], got[0][2], got[0][3]
                    if lctl and not r.get("handler_cls") and r.get("handler_ref"):
                        r["handler_cls"], r["handler"] = lctl.split("\\")[-1], lctl
                elif r.get("root"):
                    ways = [(p, self._mw_named(r["repo"], ms), []) for p, ms in self._held_ways(r["root"])]
                else:
                    ways = [("", [], [])]
                if r.get("viewset") or r.get("as_view"):
                    self._class_routes(r, ways)
                    continue
                exact = [] if r.get("handler_id") else handlers.find(r)[0]
                if r.get("at"):
                    self._mw_named(r["repo"], [(x, r["at"]) for x in r["middlewares"]])
                if r.get("handler_id") or exact:
                    fids = [r["handler_id"]] if r.get("handler_id") else exact
                elif r.get("factory") and r.get("handler_ref"):
                    fids = []
                elif r.get("handler_cls"):
                    fids = self.methods.get((r["repo"], r["handler_cls"], r["handler_ref"]), []) or \
                           self.methods_any_repo.get((r["handler_cls"], r["handler_ref"]), [])
                    if not fids and r["framework"] == "django":
                        for m in ("get", "post", "put", "delete", "patch", "dispatch"):
                            fids += self.methods.get((r["repo"], r["handler_cls"], m), [])
                    if not fids:                                 # 물려받은 것
                        fids = self.resolver.methods_of(self.classes.get((r["repo"], r["handler_cls"].split("\\")[-1].split("::")[-1]), []), r["handler_ref"])[:1]
                if not fids and r.get("handler_ref") and r.get("handler_cls") and r["framework"] in ("rails", "laravel", "codeigniter"):
                    cls = r["handler_cls"].split("\\")[-1].split("::")[-1]           # 컨트롤러를 아는데 그 함수가 없다: 다른 컨트롤러의 같은 이름 함수에 붙이지 않는다
                    fids = [f for f in self.by_name.get((r["repo"], r["handler_ref"]), []) if (self.funcs[f].get("cls") or "").split("\\")[-1].split("::")[-1] == cls]
                elif not fids and r.get("handler_ref"):
                    same = self.file_funcs.get((r["repo"], r["file"], r["handler_ref"]), [])
                    fids = same
                    if not fids and r.get("handler_qual"):
                        # ctrl.getUser: ctrl 을 import 한 모듈의 함수/메서드를 우선
                        for rr, ff, _v in self._target_files(r["repo"], r["file"], r["handler_qual"]):
                            fids += self.file_funcs.get((rr, ff, r["handler_ref"]), [])
                            fids += [m for m in self.by_name.get((rr, r["handler_ref"]), []) if self.funcs[m]["file"] == ff]
                        fids = fids or self.methods.get((r["repo"], r["handler_qual"], r["handler_ref"]), [])
                    fids = fids or ([] if self._library_handler(r) else self.by_name.get((r["repo"], r["handler_ref"]), []))
                    conf = "high" if same else ("medium" if len(fids) == 1 else "low")
                if not fids and r["framework"] == "laravel" and (r.get("view") or r.get("livewire") or r.get("handler_ref") == "__invoke"):          # 화면 파일, 화면을 맡은 컴포넌트
                    fids = live_of(self).opened_by(r, handlers.find(r)[1])
                if r.get("factory"):
                    fids = [self._factory_returned(f) or f for f in fids]
                more = [y for x, f, at in r.get("more") or () for y in (self._mw_named(r["repo"], [(x, at)]) if at.endswith(".go") or ".go::" in at else [(x, f)])]          # 표의 줄에 적은 미들웨어
                for fid in fids[:4]:
                    if fid in self.funcs:
                        verb = self._view_verbs(self.funcs[fid]) if r["framework"] == "django" and r["method"] == "ANY" else ""
                        seen = r.get("early") or {}
                        for p, mws, on in ways:
                            self._add_entry(fid, verb or r["method"], join_path(p, r["path"]), r["framework"], r["file"], r["line"], r["code"], conf,
                                            mws=(r.get("mws") or [(Used(x, at=p + seen[x]) if x in seen else x, r["file"]) for x in r.get("middlewares") or []]) + more + mws, on=on)
                        for x in (self.entries[fid], *(self.entries[fid].get("alts") or ())) if r.get("missed") else ():
                            if (x["file"], x["line"]) == (r["file"], r["line"]):
                                x["missed"] = r["missed"]
        from . import frameworks
        for step, *args in ((self._java_inherited_entries, classes_by_fid), (self._functional_routes,), (self._django_admin_entries,), (self._convention_entries, classes_by_fid), (frameworks.apply, self)):
            with spared(step.__name__):
                step(*args)
        by_fw = defaultdict(int)
        for e in self.entries.values():
            by_fw[e["framework"]] += 1
        print(f"[graph] 진입점 {len(self.entries):,}개 {dict(by_fw)}  / Feign 클라이언트 {len(self.http_stubs)}개")

    _VIEWSET_ACTIONS = [("list", "GET", ""), ("create", "POST", ""), ("retrieve", "GET", "/{pk}"), ("update", "PUT", "/{pk}"),
                        ("partial_update", "PATCH", "/{pk}"), ("destroy", "DELETE", "/{pk}")]
    _VIEW_VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
    # 메서드를 하나도 적지 않아도 도는 제네릭 뷰의 기본 동작: 이름 → (동사, ViewSet 의 주소 꼬리, 읽기·쓰기, 직접 적었으면 대신하는 메서드들)
    _AUTO_ACTS = {"Retrieve": ("GET", "/{pk}", "read", ("retrieve", "get")), "Update": ("PUT", "/{pk}", "write", ("update", "put", "patch")),
                  "Destroy": ("DELETE", "/{pk}", "write", ("destroy", "delete")), "List": ("GET", "", "read", ("list", "get")),
                  "Create": ("POST", "", "write", ("create", "post"))}
    _AUTO_VIEWS = {"ModelViewSet": tuple(_AUTO_ACTS), "ReadOnlyModelViewSet": ("Retrieve", "List"), "ListView": ("List",), "DetailView": ("Retrieve",),
                   "CreateView": ("Create",), "UpdateView": ("Update",), "DeleteView": ("Destroy",)}
    _VIEW_OWN = frozenset(("get_queryset", "get_object", "filter_queryset", "get_permissions", "check_permissions", "check_object_permissions", "get_serializer_class"))
    _DRF_ACTS = frozenset(("list", "create", "retrieve", "update", "partial_update", "destroy"))
    _ACT_NAMES = {"Retrieve": ("retrieve",), "Update": ("update", "partial_update"), "Destroy": ("destroy",)}
    _AUTO_HOOKS = ("get_queryset", "get_object", "filter_queryset", "perform_create", "perform_update", "perform_destroy", "get_permissions", "get_serializer_class",
                   "form_valid", "get_context_data", "check_object_permissions")

    def _auto_view(self, chain: list, mnames: dict) -> tuple[str, list]:
        """제네릭 뷰(ListAPIView·ModelViewSet·장고 ListView …)가 물려받은 기본 동작을 대신하는 함수 하나.
        클래스 본문의 속성 부분(queryset · model)이 곧 코드다. (함수 id, 기본 동작 이름들). 없으면 ("", [])"""
        if not chain or not chain[0].get("end_line"):
            return "", []
        c, acts = chain[0], []
        for b in [b.split(".")[-1] for cc in chain for b in cc["bases"]]:
            acts += self._AUTO_VIEWS.get(b) or ([a for a in self._AUTO_ACTS if a in b] if b.endswith(("APIView", "ModelMixin")) else [])
        acts = [a for a in self._AUTO_ACTS if a in acts and not any(m in mnames for m in self._AUTO_ACTS[a][3])]
        src = self._view_source(chain)
        hooks = [mnames[h] for h in self._AUTO_HOOKS if h in mnames]
        ser = next((cc for cc in chain if (cc.get("attrs") or {}).get("serializer_class")), None) if {"Create", "Update"} & set(acts) else None
        if not acts or not (src or hooks or ser):
            return "", []
        if ser:                                              # 저장하기 전에 도는 것: BoatSerializer.validate_name · create
            name = ser["attrs"]["serializer_class"].split(".")[-1].strip()
            src = src or (ser, "serializer_class")
            hooks += [m for cc in self._chain_of(sc) for m in cc["methods"] if m in self.funcs and (self.funcs[m]["name"] in ("validate", "create", "update", "to_internal_value", "save") or
                      self.funcs[m]["name"].startswith("validate_"))] if (sc := self._class(c["repo"], name)) else []
        if {"Retrieve", "Update", "Destroy"} & set(acts) and "get_object" not in mnames:
            hooks += self._object_perms(chain, mnames, tuple(n for a in ([a for a in ("Update", "Destroy") if a in acts] or ["Retrieve"]) for n in self._ACT_NAMES[a]))
        hooks += self._filters(chain) if "filter_queryset" not in mnames else []
        first = min([self.funcs[m]["line"] for m in c["methods"] if m in self.funcs] + [c["end_line"] + 1])
        ls = self._file_lines(c["repo"], c["file"]) or []
        while first - 2 > c["line"] and (ls[first - 2].strip().startswith("@") or not ls[first - 2].strip()):
            first -= 1
        fid = f"{c['repo']}::{c['file']}::{c['name']}.<기본 동작>@{c['line']}"
        if fid not in self.funcs:
            self.funcs[fid] = {"id": fid, "repo": c["repo"], "file": c["file"], "lang": "python", "name": "<기본 동작>", "cls": c["name"], "line": c["line"],
                               "end_line": max(c["line"], first - 1), "params": [], "kind": "method", "annotations": [], "param_types": {}, "param_annos": [],
                               "assigns": {}, "local_types": {}, "has_body": True, "acts": [n for a in ([a for a in ("Update", "Destroy") if a in acts] or [a for a in ("Retrieve",) if a in acts]) for n in self._ACT_NAMES[a]]}
            c["methods"].append(fid)
            for h in hooks:
                hf = self.funcs[h]
                self._add_edge(fid, h, "call", call_idx=None, file=c["file"], line=c["line"], code=f"{hf['name']}(...)", confidence="high",
                               reason="프레임워크가 기본 동작에서 부르는 메서드", repo=c["repo"], how="framework")
            if src:
                cc, key = src
                text = cc["attrs"][key] if key != "serializer_class" else cc["attrs"][key].split(".")[-1].removesuffix("Serializer")
                line = next((n for n, l in enumerate((self._file_lines(cc["repo"], cc["file"]) or [])[cc["line"] - 1:cc["end_line"]], cc["line"])
                             if l.strip().startswith(key) and l.strip()[len(key):].lstrip().startswith("=")), cc["line"]) if cc is c else c["line"]
                for op in dict.fromkeys(self._AUTO_ACTS[a][2] for a in acts):
                    self._view_data(fid, op, text, line, f"{key} = {cc['attrs'][key]}")
        return fid, acts

    @staticmethod
    def _view_source(chain: list):
        """제네릭 뷰가 다루는 모델이 적힌 속성: (클래스, queryset · model)"""
        return next(((cc, k) for cc in chain for k in ("queryset", "model") if (cc.get("attrs") or {}).get(k, "None") != "None"), None)

    def _view_data(self, fid: str, op: str, text: str, line: int, code: str) -> None:
        """제네릭 뷰의 기본 동작이 하는 데이터 접근 (코드에는 부르는 글이 없다)"""
        self._calls_by_caller[fid].append({"caller": fid, "name": "get" if op == "read" else "save", "recv": text.split(".")[0].split("(")[0].strip() + ".objects", "args": [],
                                           "line": line, "code": code[:200], "kind": "call", "cid": ""})

    def _behind(self, c: dict) -> set:
        """프레임워크의 뷰보다 뒤에 선 클래스들. 같은 이름의 메서드는 뷰의 것이 먼저라 여기 적은 get_queryset 은 불리지 않는다: class DiaryView(GenericViewSet, OwnerMixin)"""
        seq = []

        def walk(x: dict, depth: int) -> None:
            seq.append(x)
            for b in x["bases"] if depth < 6 else ():
                n = b.split(".")[-1]
                up = None if n == x["name"] or self._base_external(x, b) else self._class(x["repo"], b)
                if up is not None:
                    walk(up, depth + 1)
                elif n.endswith(("ViewSet", "APIView")) and n not in ("ViewSet", "APIView") or n in self._AUTO_VIEWS:
                    seq.append(None)
        walk(c, 0)
        last = max((i for i, x in enumerate(seq) if x is None), default=len(seq))          # 여러 길로 만나면 가장 뒤의 자리에 선다
        return {id(x) for x in seq[last:] if x is not None} - {id(x) for x in seq[:1]}

    def _methods_of(self, chain: list) -> dict:
        """이 뷰가 쓰는 메서드: 이름 → 함수"""
        out, late = {}, self._behind(chain[0]) if chain and str(chain[0].get("file")).endswith(".py") else ()
        for cc in chain:
            for m in cc["methods"]:
                if m in self.funcs and not (id(cc) in late and self.funcs[m]["name"] in self._VIEW_OWN):
                    out.setdefault(self.funcs[m]["name"], m)
        return out

    def _filters(self, chain: list) -> list:
        """filter_backends = [PatientFilterBackend]: get_object() 도 목록도 이것들의 filter_queryset 을 지난다"""
        text = next((cc["attrs"]["filter_backends"] for cc in chain if (cc.get("attrs") or {}).get("filter_backends")), "")
        return [m for n in dict.fromkeys(re.findall(r"[A-Za-z_]\w*", text)) for m in self.methods.get((chain[0]["repo"], n, "filter_queryset"), [])[:1]]

    def _object_perms(self, chain: list, mnames: dict, acts: tuple = (), method: str = "") -> list:
        """get_object() 가 부르는 권한 클래스의 has_object_permission 들. acts: 어느 기능에서 부르는가"""
        text = next((cc["attrs"]["permission_classes"] for cc in chain if (cc.get("attrs") or {}).get("permission_classes")), "")
        if "get_permissions" in mnames:
            from .actions import Actions                     # actions 는 만들어진 그래프를 읽는다
            only = Actions(self).objects(chain, acts, method) if acts else None
            text = " ".join(sorted(only)) if only is not None else text + " " + (self._fn_src(self.funcs[mnames["get_permissions"]]) or "")
        return [m for n in dict.fromkeys(re.findall(r"[A-Za-z_]\w*", text)) for m in self.methods.get((chain[0]["repo"], n, "has_object_permission"), [])[:1]]

    @staticmethod
    def _worded(chain: list, fn: dict) -> list:
        """@action(detail=True, permission_classes=[IsAuthenticated]): 여기 적은 것이 클래스에 적은 것을 대신한다"""
        said = next(({k: str(v) for k, v in (a.get("kv") or {}).items() if k in ("permission_classes", "filter_backends", "queryset")} for a in fn["annotations"] if a["name"] == "action"), None)
        return [{**chain[0], "attrs": {**(chain[0].get("attrs") or {}), **said}}, *chain[1:]] if said and chain else chain

    def _inherited(self, chain: list, mnames: dict) -> None:
        """self.get_object() · super().destroy(…): 프레임워크가 물려준 동작을 부르는 곳. 그 안에서 도는 우리 메서드(get_queryset · has_object_permission …)와 데이터 접근을 이어 준다"""
        whole, ours = chain, any(b.split(".")[-1].endswith(("APIView", "ViewSet", "ModelMixin")) for cc in chain for b in cc["bases"])
        for n, cc in enumerate(whole):
            up = {self.funcs[m]["name"] for x in whole[n + 1:] for m in x["methods"] if m in self.funcs and mnames.get(self.funcs[m]["name"], m) == m}
            for m in cc["methods"]:
                if m in self._inherits or m not in self.funcs or self.funcs[m]["lang"] != "python":
                    continue
                self._inherits.add(m)
                chain = self._worded(whole, self.funcs[m])
                for c in list(self._calls_by_caller.get(m, [])):
                    sup, op, nm = (c["recv"] or "").startswith("super("), "", self.funcs[m]["name"]
                    if ours and c["recv"] == "self" and c["name"] in self._DRF_ACTS and c["name"] not in mnames:          # def delete(self, request, *args, **kwargs): return self.destroy(request, *args, **kwargs)
                        sup = True
                    acts = (nm,) if nm in self._DRF_ACTS or any(a["name"] == "action" for a in self.funcs[m]["annotations"]) else ("",) if nm in self._VIEW_VERBS else ()
                    asked = (acts, nm.upper() if nm in self._VIEW_VERBS else "")
                    if c["name"] == "get_object" and (c["recv"] == "self" and "get_object" not in mnames or sup and "get_object" not in up):
                        op, hooks = "read", [mnames[h] for h in ("get_queryset", "filter_queryset") if h in mnames] + self._object_perms(chain, mnames, *asked) + (self._filters(chain) if "filter_queryset" not in mnames else [])
                    elif c["name"] == "check_object_permissions" and c["recv"] == "self" and "check_object_permissions" not in mnames:
                        op, hooks = "check", self._object_perms(chain, mnames, *asked)
                    elif sup and c["name"] not in up:
                        op = next((a[2] for k, a in self._AUTO_ACTS.items() if c["name"] in a[3] or c["name"] in self._ACT_NAMES.get(k, ())), "")
                        hooks = [mnames[h] for h in self._AUTO_HOOKS if h in mnames] + (self._object_perms(chain, mnames, *asked) if "get_object" not in mnames else []) + \
                            (self._filters(chain) if op and "filter_queryset" not in mnames else [])
                    src = self._view_source(chain) if op and op != "check" else None
                    if not op or not (src or hooks):
                        continue
                    for h in hooks:
                        if h != m:
                            self._add_edge(m, h, "call", call_idx=None, file=cc["file"], line=c["line"], code=f"{self.funcs[h]['name']}(...)", confidence="high",
                                           reason="프레임워크가 기본 동작에서 부르는 메서드", repo=cc["repo"], how="framework")
                    if src:
                        self._view_data(m, op, src[0]["attrs"][src[1]], c["line"], c["code"])

    @staticmethod
    def _view_verbs(fn: dict) -> str:
        """장고 함수 뷰가 받는 메서드: @api_view(['GET', 'POST']) · @api_view() 는 GET · @require_POST · @require_http_methods(['PUT'])"""
        for a in fn["annotations"]:
            if a["name"] in ("require_GET", "require_POST", "require_safe"):
                return "POST" if a["name"] == "require_POST" else "GET"
            if a["name"] in ("api_view", "require_http_methods"):
                said = " ".join(map(str, [*a["args"], *a["kv"].values()]))
                return ",".join(v for v in ("GET", "POST", "PUT", "PATCH", "DELETE") if v in said) or ("GET" if a["name"] == "api_view" and not said.strip() else "")
        return ""

    def _class_routes(self, r: dict, ways: list) -> None:
        """DRF ViewSet / Django CBV / Flask MethodView → 클래스의 동작 메서드를 진입점으로"""
        cls = r.get("handler_cls")
        if not cls:
            return
        chain = self._class_chain(r["repo"], cls) or [c for c in self.classes_by_name.get(cls, [])[:1]]
        same = [c for c in self.classes_by_name.get(cls, []) if c["repo"] == r["repo"]]
        exact = self.handlers.find(r)[1]
        if exact:
            chain = [exact[0]] + [x for b in exact[0]["bases"] for x in self._class_chain(exact[0]["repo"], b)]
        elif len(same) > 1:
            # 같은 이름 클래스가 여럿: urls.py 의 모듈 한정자/임포트로 실제 클래스를 고른다
            # (wger: config/views/gym_config.GymConfigUpdateView vs gym/views/config.GymConfigUpdateView)
            pick = None
            m = re.search(r"([\w.]+)\." + re.escape(cls) + r"\.as_view", r.get("code") or "")
            files = set()
            if m:
                for _rr, ff, _v in self._target_files(r["repo"], r["file"], m.group(1)):
                    files.add(ff)
                tail = m.group(1).split(".")[-1]
                pick = next((c for c in same if c["file"] in files), None) or \
                    next((c for c in same if Path(c["file"]).stem == tail or Path(c["file"]).parent.name == tail), None)
            else:
                for _rr, ff, _v in self._target_files(r["repo"], r["file"], cls):
                    files.add(ff)
                pick = next((c for c in same if c["file"] in files), None)
            if pick:
                chain = [pick] + [x for b in pick["bases"] for x in self._class_chain(pick["repo"], b)]
        mnames = self._methods_of(chain)
        self._inherited(chain, mnames)
        for p, mws, _on in ways:
            full, mws = join_path(p, r["path"]), [(x, r["file"]) for x in r.get("middlewares") or []] + mws
            if r.get("viewset"):
                for act, meth, suf in self._VIEWSET_ACTIONS:
                    if act in mnames:
                        self._add_entry(mnames[act], meth, full + suf, "drf", r["file"], r["line"], r["code"], "high", mws=mws)
                for nm, mid in mnames.items():
                    deco = next((a for a in self.funcs[mid]["annotations"] if a["name"] == "action"), None)
                    if deco:
                        detail = str(deco["kv"].get("detail", "")).lower() == "true"
                        up = deco["kv"].get("url_path") or nm
                        meth = re.sub(r"[\[\]'\" ]", "", str(deco["kv"].get("methods", "get"))).upper() or "GET"
                        self._add_entry(mid, meth, full + ("/{pk}" if detail else "") + "/" + up, "drf", r["file"], r["line"],
                                        r["code"], "high", mws=mws)
                auto, acts = self._auto_view(chain, mnames)
                for a in acts:                               # 적지 않은 기본 동작 (주소에 번호가 있는 것부터)
                    self._add_entry(auto, self._AUTO_ACTS[a][0], full + self._AUTO_ACTS[a][1], "drf", r["file"], r["line"], r["code"], "high", mws=mws)
            else:
                added = False
                own = chain[0]["name"] if chain else cls
                verbs = [v for v in self._VIEW_VERBS + ("dispatch",) if v in mnames]
                own_verbs = [v for v in verbs if self.funcs[mnames[v]].get("cls") == own]
                # 상속받은 dispatch(여러 뷰가 공유하는 믹스인 메서드)만 있으면 클래스 고유 훅 메서드를 대표로 쓴다
                use = own_verbs or ([] if r["framework"] == "django" else verbs)
                for v in use:
                    added = True
                    self._add_entry(mnames[v], v.upper() if v != "dispatch" else "ANY", full, r["framework"], r["file"],
                                    r["line"], r["code"], "high", mws=mws)
                cls = own
                if not added and r["framework"] == "django":
                    # 제네릭 CBV(UpdateView 등)는 get/post 를 상속받는다 → 재정의된 훅 메서드를 대표 진입점으로
                    # (CVE-2026-40474 wger GymConfigUpdateView: get_object 만 재정의)
                    for v in ("form_valid", "get_object", "get_queryset", "get_context_data", "get_form", "delete", "get_success_url"):
                        if v in mnames and self.funcs[mnames[v]].get("cls") == cls:
                            self._add_entry(mnames[v], "ANY", full, r["framework"], r["file"], r["line"], r["code"], "medium", mws=mws)
                            break
                    else:
                        auto, acts = self._auto_view(chain, mnames)
                        for a in acts:       # queryset · model 만 적은 제네릭 뷰
                            self._add_entry(auto, self._AUTO_ACTS[a][0], full, r["framework"], r["file"], r["line"], r["code"], "high", mws=mws)
                        for v in verbs:      # 고유 메서드가 없으면 상속받은 동작 메서드
                            self._add_entry(mnames[v], v.upper() if v != "dispatch" else "ANY", full, r["framework"], r["file"],
                                            r["line"], r["code"], "high", mws=mws)

    def _java_inherited_entries(self, classes_by_fid: dict) -> None:
        """인터페이스에 선언된 매핑 → 구현 클래스 메서드 / 상위 클래스의 매핑 → 하위 컨트롤러 prefix 로"""
        for fid, e in list(self.entries.items()):
            fn = self.funcs[fid]
            if fn["lang"] not in ("java", "kotlin") or e["framework"] != "spring":
                continue
            c = classes_by_fid.get(fid)
            if not c or not (c["kind"] == "interface" or not fn.get("has_body", True)):
                continue
            for impl in self.resolver.impls(c):
                for mid in impl["methods"]:
                    mf = self.funcs.get(mid)
                    if mf and mf["name"] == fn["name"] and len(mf["params"]) == len(fn["params"]):
                        pfx = self._anno_paths(next((a for a in impl["annotations"] if a["name"] == "RequestMapping"), None),
                                               impl["repo"], impl["name"])[0]
                        for meth, p in [(e["method"], e["path"])] + list(e.get("alt_paths", [])):
                            self._add_entry(mid, meth, join_path(pfx, p), "spring", e["file"], e["line"],
                                            e["code"] + f"  [인터페이스 {c['name']} 매핑]", "high")
                        if mid in self.entries:
                            self.entries[mid]["anno_from"] = fid
        nest = []
        for lst in list(self.classes.values()):
            for c in lst:
                cn = {a["name"] for a in c["annotations"]}
                if not any(n.endswith("Controller") for n in cn) or c.get("kind") == "interface":
                    continue
                own = {self.funcs[m]["name"] for m in c["methods"] if m in self.funcs}
                if "Controller" in cn and c["file"].endswith((".ts", ".js", ".mts", ".tsx")):
                    nest.append((c, own))
                    continue
                pfx = self._anno_paths(next((a for a in c["annotations"] if a["name"] == "RequestMapping"), None),
                                       c["repo"], c["name"])[0]
                for cc in self._chain_of(c)[1:]:
                    for mid in cc["methods"]:
                        mf = self.funcs.get(mid)
                        if not mf or mf["name"] in own:
                            continue
                        ma = {a["name"]: a for a in mf["annotations"]}
                        for an, method in JAVA_MAPPING.items():
                            if an in ma:
                                for mp in self._anno_paths(ma[an], cc["repo"], cc["name"]):
                                    self._add_entry(mid, method, join_path(pfx, mp), "spring", mf["file"], ma[an]["line"],
                                                    f"@{an}({mp})  [상속: {c['name']} extends {cc['name']}]", "high")
                                break
        for c, own in sorted(nest, key=lambda x: _worn(x[0])):          # 가드가 가장 적은 것의 주소를 앞에 적는다 (heirs 가 고르는 것과 같다)
            self._nest_heir(c, own)

    def _nest_entry(self, fid: str, ctrl: dict, more: str = "") -> bool:
        """@Controller('stories') 의 @Get(':id') → 주소"""
        fn = self.funcs[fid]
        for a in fn["annotations"]:
            if a["name"] in NEST_METHODS:
                prefix, mp = (ctrl["args"] or [ctrl["kv"].get("path", "")])[0], (a["args"] or [""])[0]
                gp = next((m["prefix"] for m in self._mount_index()["global"].get(fn["repo"], [])), "")
                self._add_entry(fid, NEST_METHODS[a["name"]], join_path(gp, join_path(prefix, mp)), "nestjs", fn["file"],
                                a["line"], f"@Controller('{prefix}') @{a['name']}('{mp}')" + (f" [global {gp}]" if gp else "") + more)
                return True
        return False

    def _nest_heir(self, c: dict, own: set) -> None:
        """class StoriesController extends RecordsController<Story>: 위 클래스에 적은 @Get(':id') 도 이 컨트롤러의 주소로 받는다. 다시 적은 메서드는 위의 것을 덮고, 표시까지 다시 적어야 주소가 된다"""
        ctrl = next(a for a in c["annotations"] if a["name"] == "Controller")
        for cc in self._chain_of(c)[1:]:
            fs = [self.funcs[m] for m in cc["methods"] if m in self.funcs]
            for fn in fs:
                if fn["name"] not in own and self._nest_entry(fn["id"], ctrl, f"  [상속: {c['name']} extends {cc['name']}]"):
                    self.entries[fn["id"]].setdefault("heirs", []).append((c["file"], c["name"]))
            own |= {fn["name"] for fn in fs}

    def heirs(self) -> dict:
        """물려받은 처리 함수 → 그것을 주소로 내놓는 컨트롤러. 여럿이면 앞에 세운 가드가 가장 적은 것"""
        out = {}
        for fid, e in self.entries.items():
            cs = [c for file, name in e.get("heirs") or () for c in self.classes.get((e["repo"], name), ()) if c["file"] == file]
            if cs:
                out[fid] = min(cs, key=_worn)
        return out

    _NEXT_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}

    _ADMIN_BASE_RE = re.compile(r"(?:^|\.)(?:\w*ModelAdmin|\w*AdminMixin|\w*Admin|AdminSite|\w*Inline)$")
    _ADMIN_VIEWS = ("changelist_view", "change_view", "add_view", "delete_view", "changeform_view", "history_view",  # response_action 은 액션 분배기라 제외
                    "get_urls")

    def _django_admin_entries(self) -> None:
        """Django admin(ModelAdmin): get_urls() 에 admin_view(self.x) 로 등록한 커스텀 뷰, actions = [...] 일괄 액션,
        재정의한 표준 뷰(change_view 등)를 진입점으로 (스태프 로그인만 강제, 객체 권한은 각 뷰 책임)
        (CVE-2026-69131 django-filer delete_files_or_folders / CVE-2026-54624 django-cms PlaceholderAdmin)"""
        url_rx = re.compile(r"""(?:\bpath|\bre_path|\burl)\(\s*[rf]?['"]([^'"]*)['"]\s*,\s*(?:self\.admin_site\.admin_view|"""
                            r"""admin_view|wrap|self\._wrap\w*|csrf_protect_m)?\(?\s*(self\.|views\.|\w+\.)?(\w+)""")
        for (repo, cname), lst in list(self.classes.items()):
            for c in lst:
                if not c["file"].endswith(".py"):
                    continue
                chain = self._chain_of(c)
                bases = [b for cc in chain for b in cc["bases"]]
                if not any(self._ADMIN_BASE_RE.search(b) for b in bases) or not any(
                        re.search(r"admin", b, re.I) for b in bases):
                    continue
                mids = {}
                for cc in chain:
                    for m in cc["methods"]:
                        mids.setdefault(self.funcs[m]["name"], m)
                own = {self.funcs[m]["name"]: m for m in c["methods"]}
                base = f"/admin/{cname}/"
                mw = "미들웨어: admin_site.admin_view"
                # get_urls 커스텀 뷰
                if "get_urls" in own:
                    gf = self.funcs[own["get_urls"]]
                    try:
                        lines = read_source(Path(self.root) / repo / gf["file"]).split("\n")
                    except OSError:
                        lines = []
                    body = "\n".join(lines[gf["line"] - 1: gf.get("end_line") or gf["line"]])
                    found = list(url_rx.finditer(body))
                    # 지역 도우미 pat(r'regex', self.view) 형태 (django-cms PlaceholderAdmin.get_urls)
                    found += [m for m in re.finditer(r"""\b\w+\(\s*[rf]?['"]([^'"]*)['"][^,\n]*,\s*(self\.)(\w+)\s*\)""", body)
                              if not re.match(r"(?:path|re_path|url)\(", m.group(0))]
                    for m in found:
                        rel, qual, nm = m.group(1), m.group(2) or "", m.group(3)
                        if nm in ("as_view", "include", "admin_view", "wrap"):
                            continue
                        fids = [mids[nm]] if qual == "self." and nm in mids else []
                        if not fids and qual != "self.":
                            fids = self.by_name.get((repo, nm), [])[:1]
                        ln = gf["line"] + body[:m.start()].count("\n")
                        for fid in fids:
                            self._add_entry(fid, "ANY", base + re.sub(r"\(\?P<(\w+)>[^)]*\)", r"{\1}", rel).lstrip("^").rstrip("$"),
                                            "django", gf["file"], ln, m.group(0)[:160], "high", mw)
                # 일괄 액션
                acts = (c.get("attrs") or {}).get("actions") or ""
                for nm in re.findall(r"""['"](\w+)['"]""", acts):
                    if nm in mids:
                        self._add_entry(mids[nm], "POST", base + f"?action={nm}", "django", c["file"], c["line"],
                                        f"actions = {acts[:120]}", "high", mw)
                # 재정의한 표준 관리 뷰
                for nm in self._ADMIN_VIEWS[:-1]:
                    if nm in own:
                        self._add_entry(own[nm], "ANY", base + ("" if nm == "changelist_view" else "{object_id}/" + nm.replace("_view", "")),
                                        "django", c["file"], self.funcs[own[nm]]["line"], f"{cname}.{nm}", "medium", mw)

    def _convention_entries(self, classes_by_fid: dict) -> None:
        """파일 위치/이름 규칙으로 정해지는 진입점: Next.js app/route.ts, pages/api, page.tsx(searchParams),
        서버리스(Lambda) handler, Symfony #[Route], fastify.route({...}), 모바일(Android Intent/딥링크, iOS URL/WebView 메시지)"""
        self._mobile_entries()
        self._wrapped_next_handlers()
        self._serverless_entries()
        for fid, fn in self.funcs.items():
            if fid in self.entries or fn["kind"] == "file":
                continue
            f = fn["file"]
            lang = fn["lang"]
            if lang in ("typescript", "tsx", "javascript"):
                m = re.search(r"(?:^|/)app/(.*?)/?route\.(?:t|j)sx?$", f)
                if m and fn["name"] in self._NEXT_VERBS and not fn["cls"]:
                    path = "/" + re.sub(r"\(([^)]*)\)/?", "", m.group(1)).replace("[", "{").replace("]", "}")
                    self._add_entry(fid, fn["name"], path, "nextjs", f, fn["line"], f"export function {fn['name']} ({f})", "high")
                    continue
                m = re.search(r"(?:^|/)pages/api/(.*?)\.(?:t|j)sx?$", f)
                if m and fn["name"] in ("handler", "default", "<anon>") or (m and len(self.file_funcs.get((fn["repo"], f, fn["name"]), [])) == 1
                                                                          and fn["params"][:1] in (["req"], ["request"])):
                    p = "/api/" + re.sub(r"/?index$", "", m.group(1)).replace("[", "{").replace("]", "}")
                    self._add_entry(fid, "ANY", p, "nextjs", f, fn["line"], f"pages/api ({f})", "high")
                    continue
                m = re.search(r"(?:^|/)app/(.*?)/?page\.(?:t|j)sx?$", f)
                if m and not fn["cls"] and any("searchParams" in p or "params" in p for p in fn["params"]):
                    path = "/" + re.sub(r"\(([^)]*)\)/?", "", m.group(1)).replace("[", "{").replace("]", "}")
                    self._add_entry(fid, "GET", path, "nextjs-page", f, fn["line"], f"page ({f})", "medium")
                    continue
                if fn["params"][:1] == ["event"] and re.search(r"(?i)(handler|lambda|function)", f + fn["name"]) and \
                        (fn["name"] in ("handler", "main", "run", "lambdaHandler") or fn["name"].endswith("Handler")) and self._cloud_fn(fn):
                    self._add_entry(fid, "EVENT", f"(serverless) {f}#{fn['name']}", "lambda", f, fn["line"],
                                    f"{fn['name']}(event, ...)", "medium", "서버리스 함수: 트리거(API Gateway 등) 설정 확인 필요")
                    continue
            if lang == "python" and fn["params"][:2] == ["event", "context"] and fn["name"] in ("handler", "lambda_handler", "main"):
                self._add_entry(fid, "EVENT", f"(serverless) {f}#{fn['name']}", "lambda", f, fn["line"], f"{fn['name']}(event, context)",
                                "medium", "서버리스 함수")
                continue
            if lang == "php":
                ra = next((a for a in fn["annotations"] if a["name"] == "Route"), None)
                if ra:
                    c = classes_by_fid.get(fid)
                    cr = next((a for a in (c["annotations"] if c else []) if a["name"] == "Route"), None)
                    path, verbs = _symfony(ra)
                    base, over = _symfony(cr) if cr else ("", "")
                    self._add_entry(fid, verbs or over or "ANY", join_path(base, path), "symfony", f, ra["line"], "#[Route]", "high")
        # fastify.route({ method, url, handler })
        for c in self.calls:
            if c["name"] != "route" or not c["args"]:
                continue
            fn = self.funcs.get(c["caller"])
            if not fn or fn["lang"] not in ("typescript", "tsx", "javascript"):
                continue
            t = c["args"][0].get("text", "")
            mu = re.search(r"url\s*:\s*['\"`]([^'\"`]+)", t)
            if not mu:
                continue
            mm = re.search(r"method\s*:\s*\[?\s*['\"](\w+)", t)
            mh = re.search(r"handler\s*:\s*([\w$.]+)", t)
            hname = mh.group(1).split(".")[-1] if mh else "handler"
            for hid in self.file_funcs.get((fn["repo"], fn["file"], hname), [])[:2] or self.by_name.get((fn["repo"], hname), [])[:1]:
                self._add_entry(hid, (mm.group(1) if mm else "ANY").upper(), mu.group(1), "fastify", fn["file"], c["line"], c["code"])

    def _cloud_fn(self, fn: dict) -> bool:
        """클라우드가 부를 수 있는 함수인가: 무언가를 내보내는 파일의 바깥쪽 함수다. 다른 함수 안에 들었거나 화면 이벤트를 다루면(event.preventDefault()) 브라우저 코드다"""
        inner = any(f["id"] != fn["id"] and f["kind"] not in ("file", "class") and f["line"] <= fn["line"] and f["end_line"] >= fn["end_line"] and
                    f["end_line"] - f["line"] > fn["end_line"] - fn["line"] for f in self.funcs_in_file(fn["repo"], fn["file"]))
        body = self._fn_src(fn)
        return not inner and not any(w in body for w in ("preventDefault(", "stopPropagation(", "event.target", "event.currentTarget")) and \
            any(ln.lstrip().startswith(("export ", "exports.", "module.exports")) for ln in self._file_lines(fn["repo"], fn["file"]) or [])

    def _serverless_entries(self) -> None:
        """배포 설정(AWS SAM · serverless.yml · function.json)에 적힌 함수: 어떤 주소로 열려 있고 그 길마다 인증이 있는지까지 안다"""
        n = 0
        for repo, xc in self.xconf.items():
            for x in xc.get("serverless") or []:
                fid = serverless.find(self, repo, x)
                pre = f"/{azurefn.prefix(self, repo, x['file'])}/" if x.get("azure") else "/api/"          # host.json 이 정한 주소 앞부분
                routes = [{"repo": repo, "file": x["file"], "kind": w["kind"], "path": re.sub("/+", "/", pre + w["path"][5:]) if x.get("azure") else w["path"], "target": x["name"], "wildcard": "*" in w["path"], "filters": ", ".join(w["auth"]),
                           "auth": w["auth"], "anon": w["anon"], "ip": w["ip"], "line": w["line"], "methods": "" if w["method"] == "ANY" else w["method"]} for w in x["ways"]]
                if serverless.whole_app(self, repo, x, fid):         # 앱을 통째로 올렸다: 길들은 그 앱의 모든 주소 앞에 놓인다
                    self._sls_fronts.setdefault(repo, []).extend({**r, "path": "/**"} if r["kind"] == "aws-function-url" else r for r in routes)
                    continue
                if not fid or fid in self.entries and fid not in self._sls_ways:
                    continue
                fn = self.funcs[fid]
                if not x["ways"]:                            # 큐·일정·파일 이벤트로만 돈다
                    self._add_entry(fid, "EVENT", f"(serverless) {fn['file']}#{x['name']}", "message", x["file"], x["line"], f"{x['name']}: {', '.join(x['events'])[:120]}", "high",
                                    "서버리스 함수: 주소로 부르는 길이 없다")
                    continue
                for r in routes:
                    self._add_entry(fid, r["methods"] or "ANY", r["path"], "serverless", x["file"], r["line"], f"{x['name']} ← {r['kind']} {r['path']}", "high")
                    self._sls_ways.setdefault(fid, []).append(r)
                n += 1
        if n:
            print(f"[graph] 서버리스 배포 설정으로 주소를 알아낸 함수 {n}개")

    def _wrapped_next_handlers(self) -> None:
        """감싸서 내보낸 Next.js 핸들러: export const GET = withAuth(async (req) => …) · export default withAuth(handler).
        안에 든 함수가 진입점이고, 감싼 이름들은 라우트 미들웨어와 같은 일을 한다"""
        for fs in [f for f in self.funcs.values() if f["kind"] == "file" and f["lang"] in ("typescript", "tsx", "javascript")]:
            f, repo = fs["file"], fs["repo"]
            m = re.search(r"(?:^|/)app/(.*?)/?route\.(?:t|j)sx?$", f)
            old = None if m else re.search(r"(?:^|/)pages/api/(.*?)\.(?:t|j)sx?$", f)
            if not m and not old:
                continue
            if m:
                path = "/" + re.sub(r"\(([^)]*)\)/?", "", m.group(1)).replace("[", "{").replace("]", "}")
                todo = [(v, a.get("line") or 0, a.get("text") or "") for v in sorted(self._NEXT_VERBS) for a in (fs.get("assigns") or {}).get(v, [])[:1]]
            else:
                path = "/api/" + re.sub(r"/?index$", "", old.group(1)).replace("[", "{").replace("]", "}")
                todo = [("ANY", n, l.split("export default", 1)[1].strip()) for n, l in enumerate(self._file_lines(repo, f) or [], 1) if l.startswith("export default") and "(" in l and "function" not in l][:1]
            for verb, line, text in todo:
                names, rest = [], text.removeprefix("await ").strip()
                while (head := rest.partition("("))[1] and head[0].replace(".", "").replace("_", "").replace("$", "").isalnum():
                    names.append(head[0])
                    rest = head[2].strip()
                if not names:
                    continue
                word = re.split(r"[\s,()]", rest, maxsplit=1)[0]
                inner = [x["id"] for x in self.funcs_in_file(repo, f) if x["kind"] != "file" and x["name"] == word and word.isidentifier()] or \
                    sorted((x["id"] for x in self.funcs_in_file(repo, f) if x["kind"] == "anon" and line <= x["line"] <= line + 4),
                           key=lambda i: self.funcs[i]["line"] - self.funcs[i]["end_line"]) or \
                    [x["id"] for x in self.funcs_in_file(repo, f) if rest.startswith("{") and x["name"] == "handler" and line <= x["line"] <= line + text.count("\n") + 1][:1]          # withApi({ handler: async ({ req }) => … })
                if inner:
                    self._add_entry(inner[0], verb, path, "nextjs", f, line, f"export {'const ' + verb + ' =' if m else 'default'} {names[0]}(…) ({f})", "high", "미들웨어: " + ", ".join(names))

    def _functional_routes(self) -> None:
        """WebFlux RouterFunctions: route(GET("/x"), h::m) / .GET("/x", h::m)"""
        verbs = {"GET", "POST", "PUT", "DELETE", "PATCH"}
        for c in self.calls:
            fn = self.funcs.get(c["caller"])
            if not fn or fn["lang"] not in ("java", "kotlin") or len(c["args"]) < 2:
                continue
            path, meth, ref = "", "", ""
            if c["name"] in verbs and c["args"][0]["literal"]:
                path, meth, ref = c["args"][0]["text"].strip('"'), c["name"], c["args"][-1]["text"]                # .GET("/x", accept(JSON), h::m) 도 있다
            elif c["name"] in ("route", "andRoute") :
                m = re.match(r'^(GET|POST|PUT|DELETE|PATCH)\(\s*"([^"]+)"', c["args"][0]["text"].removeprefix("RequestPredicates."))
                if m:
                    meth, path, ref = m.group(1), m.group(2), c["args"][1]["text"]
            mm = re.match(r"^(\w+)::(\w+)$", ref.strip())
            if not path or not mm:
                continue
            of = (fn.get("param_types") or {}).get(mm.group(1)) or (fn.get("local_types") or {}).get(mm.group(1)) or mm.group(1)
            named = self.by_name.get((fn["repo"], mm.group(2)), [])
            takes = [i for i in named if any("ServerRequest" in str(t) for t in (self.funcs[i].get("param_types") or {}).values())]          # 같은 이름의 @Bean 메서드가 아니라 요청을 받는 함수
            for mid in (self.methods.get((fn["repo"], of, mm.group(2))) or takes or named)[:3]:
                self._add_entry(mid, meth, path, "webflux", fn["file"], c["line"], c["code"], "high")

    def _laravel_repo(self, repo: str, also: str = "") -> bool:
        if not hasattr(self, "_laravel_repos"):
            self._laravel_repos = {(r["repo"], r["framework"]) for r in self.repo_routes if r["framework"] in ("laravel", "php-router")}
        return (repo, "laravel") in self._laravel_repos or (repo, also) in self._laravel_repos

    def _php_file_entry(self, fid: str, fn: dict) -> None:
        """레거시 PHP: 파일 최상위 코드가 있으면 URL로 직접 접근 가능한 진입점으로 본다."""
        has_code = any(e for e in self.fwd.get(fid, [])) or any(
            c["name"] not in ("defined", "define", "die", "exit") or c["name"] in ("die", "exit") and any(not a.get("literal") for a in c["args"])
            for c in self._calls_by_caller.get(fid, []))     # defined('X') || die(); 뒤에 값만 적은 파일은 할 일이 없다. die("없는 화면: " . $_GET['q']) 는 받은 것을 내보낸다
        if not has_code:
            return
        low = "/" + fn["file"].lower()        # 레포 최상위의 routes/web.php 도 /routes/ 로 걸리도록
        if self._laravel_repo(fn["repo"]) and not low.startswith("/public/"):
            return                             # Laravel: 웹 루트는 public/ 뿐, 나머지 PHP 는 프레임워크가 로드
        if trial(fn["file"]) or any(s in low for s in ("/vendor/", "config", "/migrations/", "/database/",
                                  "/resources/views/", "/routes/")) or low.endswith(".blade.php"):
            return
        if self._php_needs_object(fn):
            return                             # 최상위에서 $this 를 쓰는 파일은 객체 메서드 안에서 include 되는 뷰 조각이다 — 직접 열면 첫 $this 에서 죽는다
        uses_input = any(a["sources"] for c in self._calls_by_caller.get(fid, []) for a in c["args"]) or \
            any(v["sources"] for vs in fn["assigns"].values() for v in vs)
        path = "/" + re.sub(r"^(public|www|htdocs|web|html|public_html)/", "", fn["file"])
        self._add_entry(fid, "ANY", path, "php-file", fn["file"], 1, "(파일 최상위 실행 코드)",
                        "medium" if uses_input else "low",
                        "웹 루트 안에 있으면 URL로 직접 접근 가능" + (" / 외부 입력($_GET 등) 사용" if uses_input else ""))

    def _php_needs_object(self, fn: dict) -> bool:
        """클래스 선언이 없는 PHP 파일이 `$this->` 를 쓰는가 (문자열 로직). 프레임워크의 뷰·템플릿·엘리먼트 파일이 이 꼴이다."""
        try:
            p = self.root / fn["repo"] / fn["file"]
            if p.stat().st_size > 400_000:
                return False
            txt = read_source(p)
        except OSError:
            return False
        if "$this->" not in txt:
            return False
        for line in txt.split("\n"):
            t = line.lstrip().lower()
            if t.startswith(("class ", "abstract class ", "final class ", "trait ", "interface ", "readonly class ")) or "new class" in t:
                return False
        return True

    @staticmethod
    def _anno_path(a: dict | None) -> str:
        if not a:
            return ""
        v = a["kv"].get("value") or a["kv"].get("path") or (a["args"][0] if a["args"] else "")
        if isinstance(v, list):
            v = v[0] if v else ""
        return str(v)

    def _feign_stub(self, fn: dict, cannos: dict, mannos: dict) -> None:
        fc = cannos["FeignClient"]
        name = fc["kv"].get("name") or fc["kv"].get("value") or (fc["args"][0] if fc["args"] else "")
        url = fc["kv"].get("url", "")
        base = fc["kv"].get("path", "") or self._anno_path(cannos.get("RequestMapping"))
        for an, method in JAVA_MAPPING.items():
            if an in mannos:
                self.http_stubs[fn["id"]] = {"service": str(name), "url": str(url),
                                             "path": join_path(base, self._anno_path(mannos[an])), "method": method,
                                             "line": mannos[an]["line"],
                                             "code": f"@FeignClient(name={name}{', url=' + url if url else ''}) @{an}"}
                return

    # ------------------------------------------------------------- 서비스 간 HTTP
    def _resolve_placeholders(self, repo: str, text: str, caller: dict) -> str:
        cfg = self.configs.get(repo, {})

        def sub(m):
            key = m.group(1).split(":")[0]
            return cfg.get(key, m.group(0))
        text = re.sub(r"\$\{([^}]+)\}", sub, text)
        # @Value("${x}") 필드, process.env.X, os.environ["X"], getenv('X')
        for ident in re.findall(r"(?:this\.)?(\w+)", text):
            if caller["cls"]:
                for c in self._class_chain(repo, caller["cls"]):
                    for a in c.get("field_annos", {}).get(ident, []):
                        if a["name"] == "Value" and a["args"]:
                            key = re.sub(r"^\$\{|\}$", "", str(a["args"][0])).split(":")[0]
                            if key in cfg:
                                text = text.replace(ident, f'"{cfg[key]}"', 1)
        for m in re.finditer(r"(?:process\.env\.|os\.environ\[['\"]|getenv\(['\"]|env\(['\"])(\w+)", text):
            if m.group(1) in cfg:
                text = text.replace(m.group(0), f'"{cfg[m.group(1)]}"')
        return text

    @staticmethod
    def _url_parts(text: str) -> tuple[str, str]:
        """표현식 텍스트에서 (host, path) 추정. 문자열 리터럴 조각 사이 변수는 {} 로."""
        joined, prev_end, found = "", None, False
        for m in re.finditer(r"\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'|`((?:[^`\\]|\\.)*)`", text):
            between = text[prev_end:m.start()] if prev_end is not None else ""
            if prev_end is not None and re.search(r"[\w)\]]", between):
                joined += "{}"  # 리터럴 사이에 변수/호출이 있으면 값이 바뀌는 구간
            joined += m.group(1) or m.group(2) or m.group(3) or ""
            prev_end, found = m.end(), True
        if not found:
            return "", ""
        joined = re.sub(r"\$\{[^}]*\}", "{}", joined)
        m = re.search(r"\w+://([^/:\s{}]+)(?::\d+)?(/[^\s\"'?#]*)?", joined)
        if m:
            return m.group(1), m.group(2) or "/"
        m = re.search(r"(/[\w\-./{}:]+)", joined)
        return "", (m.group(1) if m else "")

    def _match_endpoints(self, host: str, path: str, exclude_repo: str) -> tuple[list[str], str, str]:
        segs = _path_segments(path)
        if not segs or all(_is_var_seg(s) for s in segs):
            return [], "", ""
        target_repos = set()
        if host:
            for v in _alias_variants(host.split(".")[0]):
                target_repos |= self.alias_to_repo.get(v, set())
        cands = []
        for e in self.registrations():
            fid = e["fid"]
            if e["repo"] == exclude_repo or e["framework"] in ("php-file", "jsp-file", "message"):
                continue
            es = _path_segments(e["path"])
            if not es or len(es) > len(segs):
                continue
            tail = segs[len(segs) - len(es):]
            if all(_seg_match(a, b) for a, b in zip(tail, es)) and any(
                    not _is_var_seg(a) and a == b for a, b in zip(tail, es)):
                # 리터럴=리터럴 2점, 변수=변수 1.5점, 변수↔리터럴 0.5점
                score = sum(2 if a == b and not _is_var_seg(a) else
                            1.5 if _is_var_seg(a) and _is_var_seg(b) else 0.5 for a, b in zip(tail, es))
                score += 1 if len(es) == len(segs) else 0
                cands.append((fid, score))
        if not cands:
            return [], "", ""
        best = max(s for _, s in cands)
        cands = [(f, best) for f in dict.fromkeys(f for f, s in cands if s == best)]
        if target_repos:
            hc = [f for f, _ in cands if self.entries[f]["repo"] in target_repos]
            if hc:
                return hc[:4], "high", f"호스트 '{host}' → 레포 {sorted(target_repos)} + 경로 '{path}' 일치"
        pool = [f for f, _ in cands]
        if len(pool) == 1:
            return pool, "medium", f"경로 '{path}' 유일 일치" + (f" (호스트 '{host}' 미해석)" if host else "")
        if 2 <= len(pool) <= 3:
            return pool, "low", f"경로 '{path}' 일치 후보 {len(pool)}개"
        return [], "", ""

    def link_http(self) -> None:
        n = 0
        # Feign 스텁 → 대상 서비스 엔드포인트
        for fid, st in self.http_stubs.items():
            host = st["service"] or self._url_parts(f'"{st["url"]}"')[0]
            tgt, conf, reason = self._match_endpoints(host, st["path"], self.funcs[fid]["repo"])
            if not tgt:
                fn = self.funcs[fid]
                self.http_unlinked.append({"repo": fn["repo"], "file": fn["file"], "line": st["line"], "fid": fid,
                                           "code": st["code"], "url": f"{host} {st['path']}"[:200],
                                           "reason": "Feign 대상 서비스/경로를 찾지 못함"})
            for t in tgt:
                fn = self.funcs[fid]
                self._add_edge(fid, t, "http", file=fn["file"], line=st["line"], code=st["code"],
                               confidence=conf, reason="Feign: " + reason, repo=fn["repo"], all_params=True,
                               http_method=st["method"], http_path=st["path"])
                n += 1
        # HTTP 클라이언트 호출
        for idx, call in enumerate(self.calls):
            caller = self.funcs.get(call["caller"])
            if caller is None or not call["args"]:
                continue
            rules = [r for r in S.match_rules(call, caller["lang"]) if r["id"] in S.HTTP_CLIENT_RULES]
            if not rules:
                continue
            ai = 1 if rules[0]["args"] == [1] else (2 if rules[0]["args"] == [2] else 0)
            if ai >= len(call["args"]):
                continue
            text = self._resolve_placeholders(caller["repo"], call["args"][ai]["text"], caller)
            # 지역변수로 조립된 URL 이면 대입식까지 한 단계 펼친다
            for ident in call["args"][ai]["idents"][:3]:
                for asg in caller["assigns"].get(ident, [])[:2]:
                    text += " " + self._resolve_placeholders(caller["repo"], asg["text"], caller)
            host, path = self._url_parts(text)
            if not path:
                self.http_unlinked.append({"repo": caller["repo"], "file": caller["file"], "line": call["line"],
                                           "fid": call["caller"], "code": call["code"], "url": text[:200],
                                           "reason": "URL 을 정적으로 알 수 없음 (변수/설정값)"})
                continue
            tgt, conf, reason = self._match_endpoints(host, path, caller["repo"])
            if not tgt:
                self.http_unlinked.append({"repo": caller["repo"], "file": caller["file"], "line": call["line"],
                                           "fid": call["caller"], "code": call["code"], "url": f"{host}{path}"[:200],
                                           "reason": "일치하는 엔드포인트 없음 (외부 API 이거나 분석 대상 밖 레포)"})
            for t in tgt:
                self._add_edge(call["caller"], t, "http", call_idx=idx, file=caller["file"], line=call["line"],
                               code=call["code"], confidence=conf, reason=reason, repo=caller["repo"],
                               http_path=path, frontend=self.role(caller["repo"], caller["file"]) == "frontend")
                n += 1
        print(f"[graph] 서비스 간 HTTP 엣지 {n}개")

    # ------------------------------------------------------------- 외부 노출
    def _compose(self) -> dict:
        """(compose 파일이 든 저장소, 서비스 이름) → [(저장소, 폴더)]. compose 의 이름은 그 파일 안에서만 통한다"""
        if self._compose_at is None:
            self._compose_at = defaultdict(list)
            repos = sorted(self.aliases, key=len, reverse=True)
            for d in self.deploy_env:
                if d["kind"] != "compose":
                    continue
                here = d["repo"] + "/" + d["file"].rpartition("/")[0]
                b = d.get("build") or ""
                at = os.path.normpath(f"{here}/{b}").replace("\\", "/") if b and "$" not in b and "://" not in b else ""
                to = next(((x, at[len(x):].strip("/")) for x in repos if at == x or at.startswith(x + "/") or x == "."), None) if at else None
                if to is None:                               # 이미지 이름이 저장소 이름과 같은 것
                    to = next(((x, "") for i in d.get("images") or [] for v in [_norm_alias(i)] for x in sorted(self.alias_to_repo.get(v, ()))), None)
                for nm in d.get("names") or [d["workload"]] if to else ():
                    self._compose_at[(d["repo"], nm)].append(to)
        return self._compose_at

    def _mod_names(self, repo: str) -> dict:
        """저장소 하나에 서비스가 여럿일 때: 모듈 폴더 → 그 서비스를 부르는 이름들"""
        if repo not in self._modn:
            sv, got = services(self), {}
            dirs = {sv.near(repo, e.get("file") or self.funcs[fid]["file"]) for fid, e in self.entries.items() if e["repo"] == repo}
            for d in sorted(dirs) if len(dirs) > 1 else ():
                top, base = repo.rsplit("/", 1)[-1], d.rpartition("/")[2]
                names = {base, f"{top}-{base}"} if d else {top}
                try:
                    pkg = json.loads("\n".join(self._file_lines(repo, f"{d}/package.json".lstrip("/")) or ["{}"]))
                    names.add(str(pkg.get("name") or base).split("/")[-1] if isinstance(pkg, dict) else base)
                except ValueError:
                    pass
                for f in ("application.yml", "application.yaml", "bootstrap.yml"):
                    t = "\n".join(self._file_lines(repo, f"{d}/src/main/resources/{f}".lstrip("/")) or [])
                    for doc in load_yaml_docs(t) if "application" in t else ():
                        nm = ((expand_dotted(doc).get("spring") or {}).get("application") or {}).get("name") if isinstance(doc, dict) and isinstance(expand_dotted(doc).get("spring"), dict) else None
                        names |= {str(nm)} if isinstance(nm, str) else set()
                got[d] = {v for n in names for v in _alias_variants(n) if v}
            self._modn[repo] = got
        return self._modn[repo]

    def _route_mods(self, r: dict, repo: str) -> set:
        """이 라우트가 가리키는 모듈 폴더들. 모르면 빈 묶음 (저장소 전체로 본다)"""
        k = (id(r), repo)
        if k not in self._rmods:
            mods, out = self._mod_names(repo), set()
            if mods:
                hosts = self._route_hosts(r)
                out = {d for h in hosts for x, d in self._compose().get((r["repo"], h), ()) if x == repo and d in mods}
                if not out:
                    names = {h.split(".")[0] for h in hosts}
                    names |= {i for d in self.deploy_env if d["workload"] in names for i in d.get("images") or []}
                    vs = {v for n in names for v in _alias_variants(n)}
                    out = {d for d, have in mods.items() if have & vs}
            self._rmods[k] = out
        return self._rmods[k]

    @staticmethod
    def _route_hosts(r: dict) -> list:
        """이 라우트가 넘기는 서버 이름들 (포트는 뗀다)"""
        to = [h for h in (r.get("upstream") or "").split(",") if h] + [re.sub(r"^\w+://", "", r.get("target", "")).split("/")[0]]
        return [h if h.startswith("[") else h.split(":")[0] for h in to]

    def _route_near(self, r: dict) -> set:
        """그 자리에서만 통하는 이름으로 가리킨 앱: localhost · app 같은 두루 쓰는 이름 · PHP 폴더"""
        hosts, out = self._route_hosts(r), set()
        if r["repo"] in self._entry_repos and r["repo"] not in self._gateway_repos and any(h in _LOCAL_HOST or _norm_alias(h) in _PLAIN_HOST for h in hosts):
            sv = services(self)
            if len({sv.near(r["repo"], e.get("file") or self.funcs[fid]["file"]) for fid, e in self.entries.items() if e["repo"] == r["repo"]}) == 1:
                out.add(r["repo"])                           # 앱이 하나뿐인 저장소의 프록시 설정
        if not out and str(r.get("directive", "")).startswith("fastcgi"):
            for seg in reversed([x for x in (r.get("root") or "").split("/") if x]):
                got = {x for v in [_norm_alias(seg)] if len(v) > 3 for x in self.alias_to_repo.get(v, ()) if x in self._entry_repos}
                if got:
                    return got
        return out

    def _named_in(self, repo: str, file: str, name: str) -> bool:
        """이 파일의 어느 함수에서든 인자나 변수로 나오는 이름인가"""
        return any(name in (f.get("params") or ()) or name in (f.get("assigns") or ()) or name in (f.get("local_types") or ()) for f in self.funcs_in_file(repo, file))

    def _library_handler(self, r: dict) -> bool:
        """처리 함수가 저장소에 없는 패키지의 것인가: swaggerUi.setup(…) 은 저장소에 setup 이라는 함수가 있어도 상관없다"""
        top, name = self.funcs.get(self.file_scope.get((r["repo"], r["file"])) or "") or {}, r.get("handler_qual") or r["handler_ref"]
        if top.get("lang") not in FOLLOW:
            return False
        imp = (top.get("imports") or {}).get(name)
        if imp and imp.get("mod"):
            return self.resolver._foreign(imp["mod"])
        return top["lang"] != "python" and bool(r.get("handler_qual")) and name != "this" and not (      # 이 파일 어디에도 없는 이름: 문서에 실으려고 잘라 둔 조각이다
            self._named_in(r["repo"], r["file"], name) or self.classes.get((r["repo"], name)))

    def _route_target_repos(self, r: dict) -> set[str]:
        if not hasattr(self, "_entry_repos"):
            self._entry_repos = {e["repo"] for e in self.entries.values()}
            self._gateway_repos = {x for x, v in self.inventory.items() if v.get("role") in ("gateway", "proxy")} | \
                {x["repo"] for x in self.edge_routes if x["kind"] in ("spring-cloud-gateway", "zuul", "kong")}
        near = {x for h in self._route_hosts(r) for x, _d in self._compose().get((r["repo"], h), ()) if x in self._entry_repos or x in self._gateway_repos and x != r["repo"]}
        if near:
            return near
        hosts = []
        if r.get("upstream"):
            hosts += [h.split(":")[0] for h in r["upstream"].split(",")]
        t = r.get("target", "")
        t = re.sub(r"^\w+://", "", t)
        hostport = t.split("/")[0].lower()
        hosts.append(re.split(r"[:/]", t)[0])
        fixed = set(self.manual_alias.get(hostport, set())) | set(self.manual_alias.get(hosts[-1].lower(), set()))
        out = set()
        for h in hosts:
            h = h.replace(".svc.cluster.local", "").split(".")[0]
            for v in _alias_variants(h):
                out |= self.alias_to_repo.get(v, set())
        if not out:                                          # 저장소 하나에 든 여러 서비스 가운데 하나의 이름
            vs = {v for h in hosts for v in _alias_variants(h.split(".")[0]) if len(v) > 2}
            out = {x for x in self._entry_repos if any(have & vs for have in self._mod_names(x).values())}
        if not out and not fixed:
            out = self._route_near(r)
        apps = out & self._entry_repos
        if len(apps) > 1:                                    # 이름이 같은 서비스가 다른 묶음에도 있으면 이 설정과 같은 묶음(폴더)의 것이다
            here = r["repo"].split("/")[:-1]
            near = {x: len(os.path.commonprefix([x.split("/")[:-1], here])) for x in apps}
            out = (out - apps) | {x for x in apps if near[x] == max(near.values())}
        out |= fixed
        if r["kind"].startswith("k8s-") and not out:
            # 서비스 레포 안의 Ingress 가 자기 자신을 가리키는 경우만 (인프라 레포의 Ingress 는 미확인으로 남긴다)
            if r["repo"] in self._entry_repos:
                out.add(r["repo"])
        return out

    @staticmethod
    def _route_base(r: dict) -> tuple[str, bool, str]:
        """(백엔드가 받는 경로 prefix, 와일드카드 여부, 변환 설명)"""
        p = r["path"] or "/"
        if r["kind"] in ("apache", "traefik"):
            if r["match"] == "~":
                return "/", True, f"정규식 주소 {p}"
            b = r.get("base")
            return (p if b is None else b), r["match"] != "Exact", "" if b in (None, p) else f"앞부분 치환 {p} → {b}"
        cut = re.split(r"\*|\{[^}]*\*\}|\(|\.\*|\$", p, maxsplit=1)[0]
        wildcard = cut != p or r["kind"] in ("nginx", "k8s-ingress", "k8s-httproute", "kong") or r["kind"].startswith("k8s-service")
        if r["kind"] == "nginx" and r.get("match") in ("~", "~*"):
            return "/", True, f"정규식 주소 {p}"
        if r["kind"] == "nginx" and r.get("match") == "=":
            wildcard = False
        note = ""
        filters = r.get("filters", "") or ""
        m = re.search(r"StripPrefix=(\d+)", filters)
        if m:
            n = int(m.group(1))
            cut = "/" + "/".join(_path_segments(cut)[n:])
            note = f"StripPrefix={n}"
        m = re.search(r"RewritePath=([^,;]+),\s*([^;]+)", filters)
        if m:
            src_pfx = re.split(r"\(|\.\*|\$", m.group(1))[0]
            dst_pfx = re.split(r"\$", m.group(2))[0].replace("\\", "")
            if cut.startswith(src_pfx):
                cut = dst_pfx + cut[len(src_pfx):]
            note = f"RewritePath {m.group(1)} → {m.group(2)}"
        if r["kind"] == "nginx":
            t = re.sub(r"^\w+://[^/]+", "", r.get("target", ""))
            if t:
                cut = t + cut[len(p):] if cut.startswith(p) else t
                note = f"proxy_pass URI 치환 {p} → {t}"
        if r["kind"] == "kong" and r.get("strip_path", True):
            cut = re.sub(r"^\w+://[^/]+", "", r.get("target", "")) or "/"
            note = "Kong strip_path"
        if r["kind"] == "zuul" and "strip-prefix=false" not in filters.lower():
            segs = _path_segments(cut)
            cut = "/" + "/".join(segs[1:]) if segs else "/"
            note = "Zuul 기본 stripPrefix"
        return cut or "/", wildcard, note

    def context_path(self, repo: str, file: str) -> str:
        """이 파일이 든 서비스의 기본 주소 (server.servlet.context-path). 없으면 "" """
        lst = self.context_paths.get(repo)
        if not lst:
            return ""
        sv = services(self)
        return next((v for f, v in lst if sv.near(repo, f) == sv.near(repo, file)), None) or next((v for f, v in lst if sv.same(repo, f, file)), "")

    def _free_tail(self, fid: str) -> bool:
        """주소의 마지막 값이 아무 글자나 되는가 (숫자만 받으면 .csv 같은 꼬리를 붙일 수 없다)"""
        fn, seg = self.funcs[fid], (_path_segments(self.entries[fid]["path"]) or [""])[-1]
        name = "".join(ch if ch.isalnum() or ch == "_" else " " for ch in seg).split()
        types = fn.get("param_types") or {}
        t = next((str(types[n]).lower() for n in name if n in types), "")
        return bool(name) and _is_var_seg(seg) and "int" not in seg.replace(name[-1], "") and not any(w in t for w in ("int", "long", "uuid", "decimal", "float", "double", "number", "date"))

    def _route_hit(self, r: dict, meth: str, path: str, free: bool = False):
        """라우트 r 이 서비스의 이 주소로 요청을 보내는가 → (넘길 때의 앞부분, 바꾸는 방법, 바깥에서 부르는 주소) | None"""
        if id(r) not in self._bases:
            self._bases[id(r)] = self._route_base(r)
        base, wildcard, note = self._bases[id(r)]
        if r.get("match") not in ("~", "~*"):                # 정규식 location 은 주소를 그대로 넘긴다
            bs, es = _path_segments(base), _path_segments(path)
            if not (len(es) >= len(bs) if wildcard else len(es) == len(bs)) or not all(_seg_match(a, b) for a, b in zip(bs, es)):
                return None
        outer = outer_path(r, base, path)
        if r.get("srv") and not served(r, self._rivals[tuple(map(str, r["srv"]))], outer, meth, free):
            return None
        return base, note, outer

    def front_routes(self, repo: str, outer: str, method: str) -> list:
        """이 게이트웨이의 앞에 놓인 프록시가 이 주소를 넘기는 길 [(라우트, 더 바깥의 주소)]"""
        out = []
        for r in self._routes_by_target.get(repo, []):
            hit = self._route_hit(r, method, outer) if r["kind"] in _FRONT_KINDS else None
            if hit:
                out.append((r, hit[2]))
        return out

    def _sls_matches(self, e: dict, paths: list) -> list:
        """함수 하나로 통째로 올린 앱: 배포 설정의 길 가운데 이 주소를 맡는 것 (API Gateway 는 더 자세히 적은 주소가 이긴다)"""
        best = {}
        for r in self._sls_fronts.get(e["repo"], []):
            hit = next((h for m, p in paths if p.startswith("/") and (not r["methods"] or {"ANY", *r["methods"].split(",")} & set((m or "ANY").upper().split(","))) and (h := self._route_hit(r, m or "", p))), None)
            if hit and len(r["path"]) > len(best.get(r["kind"], ({"path": ""},))[0]["path"]) and services(self).same(e["repo"], r["file"], e["file"]):
                best[r["kind"]] = (r, hit)
        return [{"route": r, "backend_prefix": h[0], "transform": h[1], "via": "", "outer": h[2]} for r, h in best.values()]

    def compute_exposure(self) -> None:
        gateway_repos = {r for r, v in self.inventory.items() if v.get("role") in ("gateway", "proxy")}
        gateway_repos |= {r["repo"] for r in self.edge_routes if r["kind"] in ("spring-cloud-gateway", "zuul", "kong")}
        # 게이트웨이 자체가 외부에 노출되는 근거
        gw_exposed: dict[str, list[dict]] = defaultdict(list)
        for r in self.edge_routes:
            if r["kind"] in _FRONT_KINDS or r["kind"].startswith("k8s-service"):
                for tr in self._route_target_repos(r):
                    if tr in gateway_repos:
                        gw_exposed[tr].append(r)
        routes_by_target: dict[str, list[dict]] = defaultdict(list)
        import difflib
        all_aliases = sorted({a for s in self.aliases.values() for a in s})
        by_registry = defaultdict(set)                         # 게이트웨이 설정 파일 → 서비스 등록소의 이름(lb://)으로 부르는 레포들
        for r in self.edge_routes:
            if r["kind"] == "spring-cloud-gateway" and str(r.get("target", "")).startswith("lb:") and not r.get("discovery"):
                by_registry[r["repo"]] |= self._route_target_repos(r)
        for r in self.edge_routes:
            trs = by_registry.get(r["repo"], set()) if r.get("discovery") else self._route_target_repos(r)
            if not trs and r.get("discovery"):
                continue
            if not trs:
                host = re.split(r"[:/]", re.sub(r"^\w+://", "", r.get("target", "")))[0]
                reason = ("IP 주소라 서비스 이름으로 매칭 불가" if re.match(r"^\d+\.\d+\.\d+\.\d+$", host) else
                          "변수/템플릿 값" if "$" in host or "HELM:" in host or "{" in host else
                          f"'{host}' 이름의 레포/서비스 없음")
                self.unmatched_routes.append({
                    "repo": r["repo"], "file": r["file"], "kind": r["kind"], "path": r["path"],
                    "target": r.get("target", ""), "upstream": r.get("upstream", ""), "host": host, "reason": reason,
                    "suggest": difflib.get_close_matches(host.lower(), [a.lower() for a in all_aliases], n=3, cutoff=0.5),
                    "line": r.get("line", 0)})
            for tr in trs:
                if tr == r["repo"] and r["kind"] in ("spring-cloud-gateway", "zuul"):
                    continue
                if r.get("discovery"):                       # 저절로 생기는 길은 서비스마다 하나: /<서비스 이름>/**
                    sid = str(self.configs.get(tr, {}).get("spring.application.name") or tr.split("/")[-1])
                    r = {**r, "path": f"/{sid}/**", "target": f"lb://{sid}"}
                routes_by_target[tr].append(r)
        if self.unmatched_routes:
            print(f"[graph] 대상 레포를 못 찾은 라우트 {len(self.unmatched_routes)}개 → unmatched_routes.csv / aliases.yml 로 지정 가능")
        self._rivals: dict[tuple, list[dict]] = defaultdict(list)      # 같은 서버에서 주소를 서로 겨루는 라우트들
        for r in self.edge_routes:
            if r.get("srv"):
                self._rivals[tuple(map(str, r["srv"]))].append(r)
        self._routes_by_target, self._bases = routes_by_target, {}
        # 앞단 하나가 여러 레포를 맡는 묶음 (그 앞단에 안 적힌 레포는 내부용이다). 제 앞에 둔 프록시나 어디로 보내는지 모르는 설정은 다른 레포에 대해 말해 주는 것이 없다
        fronted = {x.split("/")[0] if "/" in x else "" for tr, rs in routes_by_target.items() for r in rs if r["repo"] != tr for x in (tr, r["repo"])}
        for fid, e in self.entries.items():
            repo = e["repo"]
            ctx = self.context_path(repo, e.get("file") or self.funcs[fid]["file"]) if e["framework"] in ("spring", "webflux", "spring-xml", "jaxrs", "servlet") else ""
            cand_paths = [(m, ctx + p if ctx and p.startswith("/") else p) for m, p in [(e["method"], e["path"])] + list(e.get("alt_paths", []))]
            free = self._free_tail(fid) if any(r["kind"] == "nginx" for r in routes_by_target.get(repo, [])) else False
            mod = services(self).near(repo, e.get("file") or self.funcs[fid]["file"]) if routes_by_target.get(repo) and self._mod_names(repo) else None

            def coming(paths):
                """이 주소들 가운데 하나로 들어오는 바깥 길"""
                got, loose = [{"route": r, "backend_prefix": "", "transform": "", "via": "", "outer": r["path"]} for r in self._sls_ways.get(fid, [])], []
                if repo in self._sls_fronts and fid not in self._sls_ways and e["framework"] not in ("message", "lambda", "android", "ios"):
                    got += self._sls_matches(e, paths)
                for r in routes_by_target.get(repo, []):
                    if mod is not None and (ms := self._route_mods(r, repo)) and mod not in ms:
                        continue                             # 같은 저장소의 다른 서비스로 가는 길
                    hit, by = next(((h, p) for m, p in paths if (h := self._route_hit(r, m or "", p, free))), (None, ""))
                    if not hit:
                        continue
                    base, note, outer = hit
                    via = ""
                    if r["repo"] in gateway_repos and r["kind"] in ("spring-cloud-gateway", "zuul", "kong"):
                        ex = gw_exposed.get(r["repo"])
                        via = (f"게이트웨이 노출 근거: {ex[0]['kind']} {ex[0]['path']} ({ex[0]['repo']}/{ex[0]['file']})"
                               if ex else "게이트웨이 자체의 외부 노출 설정은 못 찾음 (외부 노출로 가정)")
                    got.append({"route": r, "backend_prefix": base, "transform": note, "via": via, "outer": outer})
                    if any(a != b and not _is_var_seg(a) for a, b in zip(_path_segments(base), _path_segments(by))):
                        loose.append(got[-1])
                return [m for m in got if not any(m is x for x in loose)] if loose and len(loose) < len(got) else got
            matches = coming(cand_paths)
            if e.get("alts") and matches:
                self.addr_ways[fid] = {cp: coming([mp]) for cp, mp in zip([(e["method"], e["path"])] + list(e["alt_paths"]), cand_paths)}
            fe_callers = [x for x in self.rev.get(fid, []) if x["type"] == "http" and x.get("frontend")]
            if matches:
                status = "EXTERNAL"
            elif e["framework"] == "message":
                status = "INTERNAL"
            elif e["framework"] in ("php-file", "jsp-file"):
                status = "DIRECT_FILE"
            elif e["framework"] in ("android", "ios"):
                # 모바일: 다른 앱/웹 페이지/푸시가 보낸 값이 그대로 들어옴 — 매니페스트상 공개되지 않은 컴포넌트는 앱 내부
                status = "INTERNAL" if fid in self.app_internal else "EXTERNAL"
            elif fe_callers:
                status = "FRONTEND_CALLED"
            elif routes_by_target.get(repo):
                status = "NOT_ROUTED"
            elif not any(x["type"] == "http" for x in self.rev.get(fid, [])) and \
                    (self.role(repo) not in ("library", "infra", "ci", "database", "scripts", "config", "static", "docs") or
                     # 라이브러리로 분류됐어도 웹 프레임워크 라우트가 있으면 앱일 가능성이 크다 (의존성 파일 감지 누락 대비)
                     self.role(repo) == "library" and e["framework"] not in ("message", "lambda", "cli", "android", "ios")) \
                    and (repo.split("/")[0] if "/" in repo else "") not in fronted:
                status = "UNKNOWN"      # 이 묶음에는 여러 서비스를 맡는 라우팅 설정(게이트웨이/nginx/Ingress)이 없음
            else:
                status = "INTERNAL"
            self.ways[fid] = matches
            self.exposure[fid] = {"status": status, "matches": matches[:5], "frontend_callers": fe_callers[:3],
                                  "service_has_routes": bool(routes_by_target.get(repo))}
        cnt = defaultdict(int)
        for v in self.exposure.values():
            cnt[v["status"]] += 1
        print(f"[graph] 진입점 노출 판정 {dict(cnt)}")

    # ------------------------------------------------------------- sink
    # 서버측 코드로 보는 파일 (프론트 레포 안의 Next.js API, SSR 서버 등)
    _SERVER_FILE = re.compile(r"(^|/)(pages/api/|app/(.*/)?route\.(t|j)sx?$|server/|middleware\.(t|j)s$|src/server/|"
                              r"backend/|functions/|lambda/|netlify/functions/)|\.server\.(t|j)sx?$|(^|/)actions?\.(t|j)sx?$")
    def _recv_alts(self, call: dict, fn: dict) -> list[str]:
        """수신자의 다른 이름: 변수 타입, import 모듈, FQN 축약 (sink 를 이름이 아닌 실체로 판별)"""
        recv = call.get("on") or call.get("recv") or ""
        alts = [call["as"][1]] if len(call.get("as") or ()) == 2 else []                  # ((JdbcTemplate) x).query(sql)
        if "." in recv and re.match(r"^[a-z][\w]*(\.[a-z][\w]*)+\.[A-Z]\w*$", recv):
            alts.append(recv.split(".")[-1])                       # java.nio.file.Files → Files
        head = re.split(r"[.(\[]", recv, 1)[0] if recv else ""
        if head:
            if head == recv:                                           # OutputStream os = resp.getOutputStream(); os.write(x)
                alts += [t for a in (fn.get("assigns") or {}).get(head, [])[:3] if (t := (a.get("text") or "").strip()).endswith(("getWriter()", "getOutputStream()", "getResponseBody()"))]
            t = (fn.get("local_types") or {}).get(head) or (fn.get("param_types") or {}).get(head)
            if not t and recv.startswith("this."):
                t = self._field_type(fn["repo"], fn["cls"], recv[5:].split(".")[0]) if fn.get("cls") else ""
            if fn["lang"] == "python" and call["name"] == "from_string" and self.shields.env(fn, recv):
                t = "Environment"                                      # PLAIN = Environment() · self.raw.from_string(q) · Mine().from_string(q): 이름만으로는 템플릿을 그리는 것인지 알 수 없다
            if not t and fn.get("cls") and re.match(r"^\w+$", recv):
                t = self._field_type(fn["repo"], fn["cls"], recv)
            if t:
                alts.append(re.sub(r"<.*", "", str(t)).split(".")[-1])
        fscope = self.funcs.get(self.file_scope.get((fn["repo"], fn["file"]), ""), {})
        imps = fscope.get("imports") or {}
        key = head if head else call["name"]
        imp = imps.get(key)
        if imp and imp.get("mod"):
            mod = imp["mod"]
            canon = S.MODULE_CANON.get(mod, mod.split("/")[-1] if "/" in mod and not mod.startswith(".") else mod)
            if head:
                alts.append(canon + recv[len(head):])
                alts.append(canon)
            else:
                alts.append(canon)                                   # from subprocess import check_output → subprocess
        elif imp and imp.get("fqcn"):
            alts.append(imp["fqcn"].split(".")[-1].split("\\")[-1])
        return [a for a in dict.fromkeys(alts) if a]

    def _by_orm(self, fn: dict, recv: str) -> bool:
        """이름이 session 이지만 데이터베이스의 것인가: await self._session.delete(item). 파일이 SQLAlchemy 를 들여오고 요청을 보내는 라이브러리는 들여오지 않는다"""
        if recv.rpartition(".")[2].lstrip("_").lower() not in ("s", "sess", "session"):
            return False
        at = (fn["repo"], fn["file"])
        if at not in self._orm_files:
            mods = set()
            for l in self._file_lines(*at):
                w = l.split(None, 1)
                if len(w) == 2 and w[0] in ("import", "from"):
                    mods.update(x.split()[0].split(".")[0] for x in (w[1].split(",") if w[0] == "import" else [w[1]]) if x.split())
            self._orm_files[at] = bool(mods & {"sqlalchemy", "sqlmodel", "flask_sqlalchemy"}) and not mods & {"requests", "httpx", "aiohttp", "niquests", "curl_cffi", "requests_html", "cloudscraper", "authlib"}
        return self._orm_files[at]

    def _canon_name(self, call: dict, fn: dict) -> str:
        """from pickle import loads as ploads → loads"""
        if call.get("recv"):
            return call["name"]
        fscope = self.funcs.get(self.file_scope.get((fn["repo"], fn["file"]), ""), {})
        imp = (fscope.get("imports") or {}).get(call["name"])
        if imp and imp.get("name") and imp["name"] not in ("*", "default"):
            return imp["name"]
        return call["name"]

    @staticmethod
    def _one_record(fn: dict, recv: str) -> bool:
        """받는 쪽이 이 함수가 찾아 온 기록 하나인가: const user = await User.findOne(…); user.update({ … })"""
        heads = [(a.get("text") or "").strip().removeprefix("await ").split("(")[0].rpartition(".")[2] for a in (fn.get("assigns") or {}).get(recv) or () if not a.get("part") and not a.get("acc")] \
            if recv.isidentifier() else []
        return bool(heads) and all(h in ("findOne", "findByPk", "findById", "findOneOrFail", "findOneBy", "findUnique", "findFirst", "create", "build", "getOne") for h in heads)

    def _opens(self, fn: dict, call: dict) -> bool:
        """이 함수가 다듬은 경로로 파일을 여는가: name := path.Join(root, path.Clean("/" + p)) … fs.Open(name) · root.Open(path.Clean(p))"""
        at, mine = call["line"], {k for k, got in (fn.get("assigns") or {}).items() if any(x["line"] == call["line"] for x in got)}
        for _ in range(3):
            mine |= {k for k, got in (fn.get("assigns") or {}).items() if any(x["line"] > at and mine.intersection(x.get("idents") or ()) for x in got)}
        for c in self._calls_by_caller.get(fn["id"], ()):
            name = c["name"].lower()
            if c["line"] >= at and (name.startswith(("open", "read", "stat", "lstat", "create", "write", "remove", "rename", "mkdir", "serve", "send")) or "file" in name) and \
                    any(mine.intersection(a.get("idents") or ()) or c["line"] == at and "path.Clean(" in (a.get("text") or "") for a in c["args"]):
                return True
        return False

    def _washed(self, libs, fn: dict) -> str:
        """같은 꾸러미가 몽고 연산자를 지우고 요청을 받는가 → 그 자리: app.use(mongoSanitize()) · mongoose.set('sanitizeFilter', true)"""
        repo = fn["repo"]
        if repo not in self._washes:
            got = self._washes[repo] = {}
            for f in self.funcs_in_repo(repo):
                for c in self._calls_by_caller.get(f["id"], ()) if f["lang"] in ("javascript", "typescript", "tsx") else ():
                    said = [a.get("text") or "" for a in c["args"]]
                    if c["name"] == "set" and len(said) > 1 and "sanitizeFilter" in said[0] and said[1].strip() == "true" or c["name"] == "use" and any("anitize" in x and "(" in x for x in said) and any(
                            "mongo-sanitize" in l for l in self._file_lines(repo, f["file"])[:120]):
                        got.setdefault(libs.home(repo, f["file"]), f"{f['file']}:{c['line']}")
        return self._washes[repo].get(libs.home(repo, fn["file"]), "") if self._washes[repo] else ""

    @staticmethod
    def _drop_rec(s: dict, stage: str, reason: str, **extra) -> dict:
        """탈락 기록 한 건 (다시 찾아보기용): 어느 단계에서 왜 빠졌는지 + 위치"""
        return {"stage": stage, "reason": reason, "repo": s.get("repo"), "file": s.get("file"), "line": s.get("line"),
                "rule": s.get("rule"), "cat": s.get("cat"), "sev": s.get("sev"), "code": (s.get("code") or "")[:200], **extra}

    # C/C++: 저장소가 스스로 정의한 printf 식 래퍼 f(.., const char *fmt, ...) 에 리터럴이 아닌 형식을 넘김 (-Wformat-security).
    # 래퍼 이름을 적어 두지 않고 선언에서 형식 인자 위치를 얻는다. 같은 이름이 형식 위치가 다르게 여러 번 선언되면 쓰지 않는다.
    _FMT_TR = ("_(", "N_(", "gettext(", "dgettext(", "ngettext(", "tr(", "QT_TR", "NLS(", "T_(", "catgets(")
    _FMT_STD = frozenset(("printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsprintf", "vsnprintf", "syslog",
                          "dprintf", "asprintf", "wprintf", "fwprintf", "swprintf", "err", "errx", "warn", "warnx", "printk",
                          "scanf", "fscanf", "sscanf", "execl", "execlp", "execle", "open", "fcntl", "ioctl"))

    def _c_format_wrapper_calls(self) -> None:
        idx: dict = {}
        for fn in self.funcs.values():
            if fn.get("lang") in ("c", "cpp") and fn.get("fmt_idx") is not None and fn.get("name") not in self._FMT_STD:
                idx.setdefault((fn["repo"], fn["name"].split("::")[-1]), set()).add(fn["fmt_idx"])
            if fn.get("lang") in ("c", "cpp"):
                for nm, i in (fn.get("c_protos") or {}).items():
                    if nm not in self._FMT_STD:
                        idx.setdefault((fn["repo"], nm), set()).add(i)
        for fn in self.funcs.values():                 # 같은 이름의 가변 인자 아닌 함수가 저장소에 있으면 이름만으로 구분할 수 없다
            if fn.get("lang") in ("c", "cpp") and fn.get("fmt_idx") is None and fn.get("kind") != "file":
                idx.pop((fn["repo"], (fn.get("name") or "").split("::")[-1]), None)
        idx = {k: next(iter(v)) for k, v in idx.items() if len(v) == 1}
        if not idx:
            return
        new = []
        for c in self.calls:
            fn = self.funcs.get(c.get("caller"))
            if not fn or fn.get("lang") not in ("c", "cpp") or c.get("recv"):
                continue
            i = idx.get((fn["repo"], c["name"]))
            args = c.get("args") or []
            if i is None or i >= len(args) or len(args) != i + 1:
                continue                               # 뒤에 인자가 더 있으면 형식으로 쓰려는 의도 (표에서 고른 형식 등) — 제외
            a = args[i]
            tx = (a.get("text") or "").strip()
            if a.get("literal") or not tx or tx.startswith(self._FMT_TR) or tx[0] in "\"L" or tx.isupper():
                continue
            if tx.endswith("]"):
                continue                               # 형식 문자열 표에서 고른 값: msgs[code]
            if any((x.get("text") or "").lstrip()[:1] == '"' for x in args[:i]):
                continue                               # 앞 인자가 문자열 리터럴: 선언과 인자 배치가 다른 호출 (다른 판의 같은 이름)
            if "?" in tx and ":" in tx:
                br = [b.strip() for b in tx.split("?", 1)[1].split(":")]
                if all(b[:1] == '"' or b[:1].isupper() for b in br if b):
                    continue                           # 상수끼리의 삼항: ok ? "a" : "b" / COLOR_A : COLOR_B
            if fn.get("variadic") and tx in (fn.get("params") or []):
                continue                               # 래퍼가 받은 형식을 그대로 넘김: 호출부에서 본다
            new.append({**c, "name": "!format", "args": [a], "note": f"{c['name']}() 의 형식 인자"})
        self.calls.extend(new)
        if new:
            print(f"[graph] 저장소 정의 printf 식 래퍼에 리터럴 아닌 형식 {len(new)}곳")

    def _output_sinks(self, bodies, seen_line: set) -> None:
        self.sinks += Outputs(self, bodies).run(seen_line)

    def find_sinks(self) -> None:
        with spared("printf 식 래퍼"):
            self._c_format_wrapper_calls()
        self._washes = {}
        self.dropped = []      # 후보에서 빠진 sink (단계·사유와 함께 dropped.jsonl 로 보관)
        bodies, libs, self.shields, self._orm_files = Bodies(self), self.resolver.libs, Shields(self), {}
        seen_line: set = set()
        file_code: dict = {}
        # PHP define("ALGO", "aes-128-cbc") 상수 → 값 문맥에 풀어 넣기
        self._php_defines = {}
        _defs_file, _defs_vals = defaultdict(dict), defaultdict(set)
        for c in self.calls:
            if c["name"] == "define" and len(c["args"]) >= 2 and c["args"][1].get("literal"):
                df = self.funcs.get(c["caller"], {})
                k = c["args"][0].get("text", "").strip("'\" ")
                _defs_file[(df.get("repo"), df.get("file"))][k] = c["args"][1].get("text", "")
                _defs_vals[(df.get("repo"), k)].add(c["args"][1].get("text", ""))
        # (fid, line, cat) → sink 목록 위치 (같은 키의 마지막) — 교체할 때 목록 전체를 뒤에서부터 훑지 않도록.
        # 교체되는 항목은 바로 지우지 않고 None 으로 표시했다가 루프 뒤에 걸러낸다 (남는 순서는 del 과 같음)
        _sink_pos = defaultdict(list)
        for i, s in enumerate(self.sinks):
            _sink_pos[(s["fid"], s["line"], s["cat"])].append(i)
        for call in self.calls:
            fn = self.funcs.get(call["caller"])
            if fn is None:
                continue
            with spared("위험 호출 찾기", fn, call["line"]):
                role = self.role(fn["repo"], fn["file"])
                client_file = role == "frontend" and not self._SERVER_FILE.search(fn["file"])
                if fn["file"].endswith((".test.ts", ".test.js", ".spec.ts", ".spec.js")) or \
                        in_dirs(fn["file"], ("test", "tests")) and fn["lang"] != "php":
                    continue
                name = self._canon_name(call, fn)
                c2 = {**call, "name": name} if name != call["name"] else call
                # 값 문맥: 인자/수신자 변수에 대입된 식 (설정형 규칙이 algorithm 변수 등의 실제 값을 볼 수 있게)
                ctxv = [(a["name"] + "=" if a.get("name") else "") + a.get("text", "")[:300] for a in call["args"][:8]]
                if fn["lang"] == "php":
                    for x in call["args"][:6]:
                        k = x.get("text", "").strip()
                        v = _defs_file.get((fn["repo"], fn["file"]), {}).get(k)
                        if v is None and len(_defs_vals.get((fn["repo"], k), ())) == 1:
                            v = next(iter(_defs_vals[(fn["repo"], k)]))
                        if v is not None:
                            ctxv.append(v)
                cidx = fn.get("_ctxidx")
                if cidx is None:                       # 변수 이름(앞부분) → 대입 텍스트 (x, x["k"], x.f 모두 x 로)
                    cidx = defaultdict(list)
                    for k, lst in fn["assigns"].items():
                        b = re.split(r"[\[.]", k, 1)[0]
                        if len(cidx[b]) < 8:
                            cidx[b].extend(x.get("text", "") for x in lst[:3])
                    fn["_ctxidx"] = cidx
                for a in call["args"][:4]:
                    for i in (a.get("idents") or [])[:4]:
                        ctxv += cidx.get(re.split(r"[\[.]", i, 1)[0], [])[:8]
                for a in call["args"][:3] + ([{"text": call["recv"]}] if call.get("recv") else []):
                    t = (a.get("text") or "").strip()
                    if re.match(r"^[A-Za-z_$][\w$]*$", t):
                        ctxv += [x.get("text", "") for x in (fn["assigns"].get(t) or fn["assigns"].get(t.lstrip("$")) or [])[:4]]
                if ctxv:
                    c2 = {**c2, "_ctx": "\n".join(ctxv)[:900]}
                alts = self._recv_alts(call, fn)
                for r in S.match_rules(c2, fn["lang"], alts):
                    if client_file and r["cat"] in S.CLIENT_SIDE_IGNORE:
                        continue
                    if r["id"] == "java-writer-xss" and any(x.endswith(("OutputStream", "getOutputStream()")) for x in alts):
                        continue                    # 이름만 out 이고 바이트를 내보내는 통로다. 태그를 붙여 쓰는 것은 java-stream-page 가 본다
                    if r.get("unless_file"):
                        key = (fn["repo"], fn["file"])
                        if key not in file_code:
                            file_code[key] = "\n".join(c["code"] for c in self._calls_by_caller.get(fn["id"], []))
                            try:
                                file_code[key] = read_source(self.root / fn["repo"] / fn["file"])
                            except OSError:
                                pass
                        if re.search(r["unless_file"], file_code[key]) and self._guard_applies(fn, call, r["unless_file"], file_code[key]):
                            continue
                    if r.get("fnctx") and not S._rx(r["fnctx"]).search(call["code"] + " " + fn["name"] + " " + (fn.get("cls") or ""))                         and not self._ctx_later_use(fn, call, r["fnctx"]):
                        continue                    # 호출 줄·함수/클래스 이름에 해당 맥락이 있을 때만 (예: 보안 값 생성)
                    if r.get("if_repo") and not self._repo_build_match(fn["repo"], fn["file"], r["if_repo"]):
                        continue
                    if r.get("if_file"):
                        key = (fn["repo"], fn["file"])
                        if key not in file_code:
                            try:
                                file_code[key] = read_source(self.root / fn["repo"] / fn["file"])
                            except OSError:
                                file_code[key] = ""
                        if not re.search(r["if_file"], file_code[key]):
                            continue
                    hits = S.sink_args(c2, r, fn["lang"], fn)
                    if not hits:
                        continue
                    if hits == [-1] or r.get("always"):
                        nm = call["name"].lstrip("$")
                        args = [{"text": call["name"], "idents": [nm], "literal": False, "sources": [call["name"]] if call["name"].startswith(("$_GET", "$_POST", "$_REQUEST", "$_COOKIE")) else [], "calls": [],
                                 "free": [nm]}]
                    else:
                        args = [call["recv_arg"] if i == -2 else call["args"][i] for i in hits]
                    sev = r["sev"]
                    detail = f"{call['recv'] + '.' if call['recv'] and call['recv'] != 'new' else ''}{call['name']}() 인자 " \
                             f"#{','.join('수신자' if i == -2 else str(i) for i in hits)}"
                    if r.get("detail"):                 # 규칙이 정한 설명 (C/C++ 가상 호출 '!이름' 은 호출 이름이 설명이 못 된다)
                        detail = r["detail"] + (f" · {call['note']}" if call.get("note") else "")
                    if r.get("engine"):
                        detail += f" · {r['engine']} ({ {'source': '템플릿 문자열', 'name': '템플릿 이름', 'options': '렌더 옵션'}.get(r.get('pattern'), '') })" \
                                  f" · 확인: {r.get('probe', '')}"
                    cat2 = r["cat"]
                    if r["cat"] == "SSRF" and r["id"] not in outgoing.WHOLE and args and all(outgoing.heads(a.get("text") or "", fn["lang"]) == [] for a in args):
                        sev, cat2 = "low", "REQ_PATH"
                        detail += outgoing.HOST_NOTE
                    why = bodies.plain(fn, call, args) if cat2 == "XSS" else ""
                    if r["id"] == "js-prisma-operator":      # where 칸에 그대로 놓인 값만 본다
                        kept = direct(args[0].get("text") or "") if libs.prisma(fn["repo"]) else []
                        args = [{**args[0], **{k: [x for x in args[0].get(k) or () if any(has(v, x) for v in kept)] for k in ("idents", "sources", "free")}}] if kept else []
                        if not args or not (args[0]["idents"] or args[0]["sources"]):
                            continue
                    if r["id"] in ("js-mongo-input", "js-nosql-operator") and (sql := libs.only_sql(fn["repo"])):
                        why = f"이 저장소는 SQL 라이브러리({sql})만 쓰고 몽고DB 계열은 쓰지 않는다: 조건에 넣은 글자가 몽고 연산자로 읽히지 않는다"
                    elif r["id"] in ("js-mongo-input", "js-nosql-operator") and args and (sql := libs.by_where(fn["repo"], args[0].get("text") or "")):
                        why = f"조건을 where 칸에 담는 {sql} 조회다: SQL 에 값으로 묶여 들어가고 몽고 연산자로 읽히지 않는다"
                    elif r["id"] in ("js-mongo-input", "js-nosql-operator") and call["name"].rpartition(".")[2] in ("update", "set", "updateOne", "replaceOne") and self._one_record(fn, call.get("recv") or ""):
                        why = "찾아 온 기록 하나를 고치는 부르기다: 인자는 찾을 조건이 아니라 적을 값이다"
                    elif r["id"] in ("js-mongo-input", "js-nosql-operator") and (at := self._washed(libs, fn)):
                        why = f"요청에서 $ 로 시작하는 이름을 지우고 받는다 ({at})"
                    if r["id"] == "py-requests" and call["name"] in ("get", "delete") and self._by_orm(fn, call.get("recv") or ""):
                        why = "데이터베이스 세션(SQLAlchemy)의 부르기다: 서버로 보내는 요청이 아니다"
                    if cat2 == "REDIRECT" and outgoing.made(r["id"], "\n".join(self._file_lines(fn["repo"], fn["file"])[max(0, fn["line"] - 4):fn.get("end_line") or fn["line"]])):          # 데코레이터의 status_code=202 까지
                        why = "새로 만든 것의 주소를 알려 주는 응답(201 · 202)이다: 브라우저는 3xx 가 아닌 Location 을 따라가지 않는다"
                    if r["id"] == "js-sqlite" and args and key_name(args[0].get("text") or ""):
                        why = "SQL 문이 아니라 열쇠-값 저장소의 열쇠다: 글자로 적힌 부분에 빈칸도 SQL 낱말도 없다"
                    if r["id"] == "java-url" and outgoing.only_read(self._file_lines(fn["repo"], fn["file"]), fn, call):
                        why = "주소 객체를 만들어 이름 · 경로만 읽고 접속하지 않는다"
                    why = why or self.shields.why(cat2, fn, call)
                    if r["id"] == "sg-go-path-3" and not self._opens(fn, call):
                        why = "경로로 적은 글자를 다듬기만 하고 그 값으로 파일을 열지 않는다"
                    if r["id"] == "php-callback" and S.fixed_method(call, fn):
                        why = "부르는 메서드의 이름이 정해져 있고 대상은 만들어 둔 객체다. 밖에서 고르는 것은 넘기는 값뿐이다"
                    if why:
                        self.dropped.append(self._drop_rec({"repo": fn["repo"], "file": fn["file"], "line": call["line"], "rule": r["id"], "cat": cat2, "sev": sev, "code": call["code"]}, "sink", why))
                        continue
                    k = (fn["id"], call["line"], cat2)
                    if k in seen_line:
                        # 같은 줄을 가져온 규칙(cq-/sg-)이 먼저 차지했으면 내장 규칙으로 교체 (내장 규칙이 문맥 판정이 더 정확)
                        if r["id"].startswith(S.IMPORTED_PREFIXES):
                            break
                        pos = _sink_pos.get(k) or []
                        j = pos[-1] if pos else None
                        if j is None or not self.sinks[j]["rule"].startswith(S.IMPORTED_PREFIXES):
                            break
                        self.sinks[j] = None
                        pos.pop()
                    seen_line.add(k)
                    sline, scode = call["line"], call["code"]
                    if cat2 == "CONFIG" and r.get("ctx") and r.get("always"):
                        # 여러 줄 설정 호출: 문제 인자가 있는 줄(allow_origin_regex=".*")로 보고 위치를 맞춘다
                        flines = self._file_lines(fn["repo"], fn["file"])
                        ind0 = len(flines[call["line"] - 1]) - len(flines[call["line"] - 1].lstrip()) if call["line"] <= len(flines) else 0
                        for ln in range(call["line"], min(len(flines), call["line"] + 25) + 1):
                            s_ = flines[ln - 1]
                            if ln > call["line"] and s_.strip() and len(s_) - len(s_.lstrip()) <= ind0:
                                break                      # 호출이 끝남 (들여쓰기 복귀)
                            if S._rx(r["ctx"]).search(flines[ln - 1]):
                                sline, scode = ln, flines[ln - 1].strip()[:200]
                                break
                    _sink_pos[(fn["id"], sline, cat2)].append(len(self.sinks))
                    self.sinks.append({"fid": fn["id"], "rule": r["id"], "cat": cat2, "sev": sev,
                                       "file": fn["file"], "line": sline, "code": scode,
                                       "repo": fn["repo"], "args": args, "require_source": bool(r.get("require_source")),
                                       "detail": detail, "ctl": call.get("ctl"),
                                       **({"ctype": at} if cat2 == "XSS" and (at := bodies.by_param(fn)) is not None else {}),
                                       **({"local_proof": True} if r.get("local_proof") else {}),
                                       **({"probe": r["probe"], "engine": r["engine"]} if r.get("engine") else {})})
                    # 같은 호출이 다른 유형에도 해당하면 계속 (예: move_uploaded_file → PATH + UPLOAD)
        self.sinks = [s for s in self.sinks if s is not None]
        for _f in self.funcs.values():
            _f.pop("_ctxidx", None)
        for step, *args in (
                (self._dyn_call_sinks, seen_line), (self._return_sinks, seen_line), (self._output_sinks, bodies, seen_line), (self._extra_sinks, seen_line), (self._php_html_accum_sinks, seen_line), (self._html_build_sinks, seen_line),
                (self._config_decl_sinks,), (self._stored_xss_sinks,), (self._const_token_sinks,), (self._proto_key_auth_sinks,), (self._stapler_perm_sinks,), (self._jenkins_tool_perm_sinks,),
                (self._unawaited_auth_sinks,), (self._optional_sig_sinks,), (self._weak_check_sinks,), (self._optional_authz_sinks,), (self._fail_open_secret_sinks,), (self._wp_missing_capability_sinks,),
                (self._deviant_unchecked_sinks,), (self._c_archive_extract_sinks,), (self._c_shell_quote_deviation,), (self._php_owner_check_sinks,), (self._clone_known_vuln_sinks,),
                (self._redirect_weak_prefix_sinks,), (self._deviant_guard_sinks,), (self._deviant_unguarded_sinks,), (self._decl_sibling_authz_sinks,), (self._auth_cache_partial_key_sinks,),
                (self._orm_secret_column_sinks,), (self._helper_authz_sinks,), (self._path_parsed_identity_sinks,), (self._norm_mismatch_sinks,), (self._queryset_bypass_sinks,), (self._auth_provider_check_sinks,),
                (self._dup_route_authz_sinks,), (self._empty_set_authz_sinks,), (self._proto_gadget_sinks,), (self._fail_open_diff_sinks,), (self._unjoined_filter_sinks,), (self._payload_override_sinks,),
                (self._log_secret_sinks, seen_line), (self._log_view_xss_sinks, seen_line), (self._drop_neutralized_log_sinks,)):
            with spared(step.__name__):                      # 규칙 하나가 못 읽는 코드를 만나도 나머지 규칙은 돈다
                step(*args)
        before = len(self.sinks)
        self.dropped += [self._drop_rec(s, "sink", "테스트/벤치마크/예제 경로") for s in self.sinks
                         if unshipped(s.get("file") or "")]
        self.sinks = [s for s in self.sinks if not unshipped(s.get("file") or "")]
        # 이름은 같지만 그 동작이 아닌 호출 (줄의 첫 인자 모양으로 판단, 문자열 로직)
        #  - Go `x.Get(ctx, …)`: net/http 의 Get/Post/Head 는 첫 인자가 주소다. 첫 인자가 context 면 저장소·RPC 클라이언트의 조회
        #  - JS `setTimeout(fn, ms)`: 문자열을 넘길 때만 코드 실행. 첫 인자에 따옴표·백틱이 없으면 함수를 넘기는 것
        def _first_arg(code: str, at: int) -> str:
            depth, out = 0, []
            for ch in code[at:]:
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif ch == "," and depth == 0:
                    break
                out.append(ch)
            return "".join(out).strip()

        def _not_that_call(s) -> str:
            code, rid = s.get("code") or "", s.get("rule") or ""
            if rid == "go-http-get":
                for name in (".Get(", ".Post(", ".Head(", ".PostForm("):
                    i = code.find(name)
                    if i != -1:
                        fa = _first_arg(code, i + len(name))
                        if fa.startswith(("ctx", "context.")) or fa.endswith(".Context()"):
                            return "Go 조회 호출의 첫 인자가 context (HTTP 요청이 아님)"
            elif rid == "js-timer-string":
                for name in ("setTimeout(", "setInterval(", "setImmediate("):
                    i = code.find(name)
                    if i != -1:
                        fa = _first_arg(code, i + len(name))
                        if fa and not any(q in fa for q in ("'", '"', "`")):
                            return "타이머에 문자열이 아니라 함수를 넘김 (코드 실행이 아님)"
            return ""
        kept = []
        for s in self.sinks:
            why = _not_that_call(s)
            if why:
                self.dropped.append(self._drop_rec(s, "sink", why))
            else:
                kept.append(s)
        self.sinks = kept
        if self.app_surface:
            # 푼 모바일 앱(클라이언트): 서버의 권한 검사 누락 추정은 해당 없음. 내용 해시가 붙은 빌드 산출물(1277.44ac6d3b….js)의
            # 프로토타입 오염은 한 줄로 압축된 남의 묶음이라 검토할 수 없다
            def _app_noise(s) -> bool:
                if s.get("repo") not in self.app_surface:
                    return False
                if "sibling-missing-authz" in (s.get("rule") or ""):
                    return True
                if s.get("cat") == "PROTO":
                    for part in (s.get("file") or "").rsplit("/", 1)[-1].split("."):
                        if len(part) >= 16 and all(ch in "0123456789abcdef" for ch in part):
                            return True
                return False
            self.sinks = [s for s in self.sinks if not _app_noise(s)]
        if before != len(self.sinks):
            print(f"[graph] 테스트/벤치마크/예제 경로 sink {before - len(self.sinks):,}개 제외")
        print(f"[graph] 비상수 인자 sink {len(self.sinks):,}개 (호출 {len(self.calls):,}개 중 "
              f"{100 * len(self.sinks) / max(len(self.calls), 1):.1f}% — 역추적 전 1차 후보, 보통 0.5~4%)")
        if self.sinks:
            from collections import Counter as _C
            bycat = _C(s.get("cat") for s in self.sinks)
            byrule = _C(s.get("rule") for s in self.sinks)
            print("[graph]   유형별: " + ", ".join(f"{k} {v:,}" for k, v in bycat.most_common(8)))
            print("[graph]   많은 규칙: " + ", ".join(f"{k} {v:,}" for k, v in byrule.most_common(8)))

    # ---- 로그 위조(CWE-117): 로깅 설정이 메시지의 줄바꿈을 무력화하면 LOG sink 는 주입 경로가 아니다
    _LOG_CFG_NAME = re.compile(r"(?i)^(?:logback[\w.-]*\.xml|log4j2[\w.-]*\.(?:xml|ya?ml|json|properties)|"
                               r"application[\w.-]*\.(?:ya?ml|properties))$")
    _LOG_JSON = re.compile(r"LogstashEncoder|LoggingEventCompositeJsonEncoder|net\.logstash\.logback|"
                           r"classic\.encoder\.JsonEncoder|JsonTemplateLayout|\bJsonLayout\b|EcsLayout|"
                           r"co\.elastic\.logging|GelfLayout|logging\.structured\.format|"
                           r"\bstructured:[ \t]*\r?\n[ \t]+format:")
    # 메시지(%m/%msg/%message)를 줄바꿈 치환/인코딩으로 감싼 형태 (logback %replace, log4j2 %enc{CRLF}/%replace)
    # 설정 파일에는 줄바꿈이 '\n' '\r' 같은 글자(역슬래시+문자)로 적힌다
    _LOG_WRAP = re.compile(r"%replace\(\s*%(?:m|msg|message)\b[^)%]*\)\s*\{(?=[^}%]*?\\[rnR])[^}%]*\}|"
                           r"%enc(?:ode)?\{\s*%(?:m|msg|message)\b[^}%]*\}\{\s*CRLF\s*\}|"
                           r"%replace\{\s*%(?:m|msg|message)\b[^}%]*\}\{(?=[^}%]*?\\[rnR])[^}%]*\}")
    _LOG_RAW = re.compile(r"%(?:m|msg|message)\b")

    def _log_neutralized(self, repo: str):
        """레포의 운영 로깅 설정이 모두 줄바꿈을 무력화하면 근거 문자열, 아니면 None.
        평문 패턴에 감싸지 않은 %m 이 하나라도 있으면(콘솔 기본 패턴 등) 무력화 아님. 설정이 없으면(기본값=평문) 아님."""
        safe, raw = [], False
        for f in walk_files(self.root / repo):
            if not self._LOG_CFG_NAME.match(f.name):
                continue
            rel = f.relative_to(self.root / repo).as_posix()
            if unshipped(rel) or re.search(r"(?i)-test\.|/test/", "/" + rel):
                continue
            txt = read_text(f) or ""
            if f.name.lower().startswith("application") and "logging" not in txt:
                continue
            j = self._LOG_JSON.search(txt)
            w = self._LOG_WRAP.search(txt)
            if self._LOG_RAW.search(self._LOG_WRAP.sub("", txt)):
                raw = True
                break
            if j or w:
                safe.append(f"{rel}: {(j or w).group(0)[:60]}")
        return None if raw or not safe else safe[0]

    def _drop_neutralized_log_sinks(self) -> None:
        repos = sorted({s["repo"] for s in self.sinks if s.get("cat") == "LOG"})
        self.log_neutralized = {}
        for r in repos:
            ev = self._log_neutralized(r)
            if ev:
                self.log_neutralized[r] = ev
        if self.log_neutralized:
            before = len(self.sinks)
            self.dropped += [self._drop_rec(s, "sink", "로깅 설정이 메시지 줄바꿈을 무력화 (로그 위조 불가)",
                                            evidence=self.log_neutralized[s["repo"]])
                             for s in self.sinks if s.get("cat") == "LOG" and s["repo"] in self.log_neutralized]
            self.sinks = [s for s in self.sinks if not (s.get("cat") == "LOG" and s["repo"] in self.log_neutralized)]
            print(f"[graph] 로그 줄바꿈 무력화 설정이 있는 레포 {len(self.log_neutralized)}개의 로그 위조 sink "
                  f"{before - len(self.sinks):,}개 제외 (예: {next(iter(self.log_neutralized.values()))})")

    _NESTED_Q = re.compile(r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,\d*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d*,\d*\})|"
                           r"\((?:[^()]*\|[^()]*)\)[+*]\s*\$?|"
                           r"\)(?:[+*]|\{\d+,\d*\})\??(?:\\.|[^()\\]){0,3}\)(?:[+*]|\{\d*,\d*\})|"
                           r"(?:[+*]|\{\d+,\d*\})\)\)+(?:[+*]|\{\d*,\d*\})")

    _NONPROD_DIR2 = re.compile(r"(?i)(?:^|/)(?:tests?|e2e)[-_][\w.-]*/|[-_](?:tests?|e2e)/")   # test-e2e/, e2e_tests/, integration-tests/

    def _file_lines(self, repo: str, file: str) -> list:
        cache, k = self.__dict__.setdefault("_src_cache", {}), (repo, file)
        got = cache.pop(k, None)
        if got is None:
            try:
                got = read_source(self.root / repo / file).split("\n")
            except OSError:
                got = []
            self._src_lines = self.__dict__.get("_src_lines", 0) + len(got)
            while self._src_lines > 1_000_000 and cache:                 # 오래 안 본 파일부터 버린다. 파일이 수만 개인 앱은 줄로 나눈 것만 몇백 MB 다
                self._src_lines -= len(cache.pop(next(iter(cache))))
        cache[k] = got
        return got

    def __getstate__(self):
        return {k: v for k, v in self.__dict__.items() if k not in ("_src_cache", "_src_lines", "shields")}

    def _ctx_later_use(self, fn: dict, call: dict, ctx: str) -> bool:
        """호출 결과를 받은 변수가 같은 함수의 뒤 줄에서 그 맥락(세션·쿠키·토큰 등)에 쓰인다:
        value = str(random.random()) … session[cookie] = value"""
        code = call.get("code") or ""
        head = code.split("=", 1)[0].strip() if "=" in code else ""
        if not head or not head.replace("_", "a").isalnum() or head[0].isdigit():
            return False
        ls = self._file_lines(fn["repo"], fn["file"]) or []
        rx = S._rx(ctx)
        for ln in ls[call["line"]:min(fn.get("end_line") or len(ls), call["line"] + 30)]:
            i = ln.find(head)
            while i >= 0:
                before, after = ln[i - 1:i] if i else "", ln[i + len(head):i + len(head) + 1]
                if not (before.isalnum() or before == "_") and not (after.isalnum() or after == "_"):
                    if rx.search(ln):
                        return True
                    break
                i = ln.find(head, i + 1)
        return False

    def _fn_src(self, fn: dict) -> str:
        ls = self._file_lines(fn["repo"], fn["file"])
        if not ls:
            return ""
        return "\n".join(ls[fn["line"] - 1:fn.get("end_line") or len(ls)])

    # 인증/암호 API 의 비밀값 인자 위치 (이름: 인자 번호)
    _CRED_ARG = {"getConnection": 2, "PasswordAuthentication": 1, "KerberosKey": 1, "setPassword": 0,
                 "SecretKeySpec": 0, "IvParameterSpec": 0, "PBEKeySpec": 0, "DESKeySpec": 0, "DESedeKeySpec": 0}

    def _literal_value(self, fn: dict, expr: str, line: int, depth: int):
        """식/변수가 (항상) 문자열 리터럴이면 그 값. 복사 변수, 파라미터(모든 호출자 인자), 반환값, 클래스 필드까지 따라감"""
        e = re.sub(r"\.(getBytes|toCharArray|toByteArray|trim)\([^)]*\)$", "", (expr or "").strip())
        if re.match(r'^"[^"]{3,}"$', e):
            return e
        if depth > 3:
            return None
        m = re.match(r"^(\w+)\(\s*\)$|^this\.(\w+)\(\s*\)$", e)
        if m:                                                    # data = badSource() → 그 함수의 반환값
            cands = self.by_name.get((fn["repo"], m.group(1) or m.group(2)), [])
            same = [f for f in cands if self.funcs.get(f, {}).get("file") == fn["file"]]
            for fid in (same or cands)[:3]:
                rf = self.funcs.get(fid)
                rets = [(x.get("text") or "").strip() for x in (rf.get("assigns") or {}).get("<return>", [])] if rf else []
                vals = [self._literal_value(rf, r, 10 ** 9, depth + 1) for r in rets]
                if vals and all(vals):
                    return vals[-1]
            return None
        if not re.match(r"^[A-Za-z_]\w*$", e):
            return None
        asg = [x for x in (fn.get("assigns") or {}).get(e, []) if not x.get("dead") and x.get("line", 0) < line]
        vals = [(x.get("text") or "").strip() for x in asg]
        vals = [v for v in vals if v and not re.match(r'^(""|null)$', v)]       # 선언/빈 값 초기화 제외
        if vals:
            res = [self._literal_value(fn, v, line, depth + 1) for v in vals]
            hit = [r for r in res if r]
            return hit[-1] if hit else None
        if e in (fn.get("params") or []):                        # 파라미터 → 호출자들이 넘긴 값이 모두 리터럴
            i = fn["params"].index(e)
            outs = []
            eds = self.rev.get(fn["id"], []) if hasattr(self, "rev") else []
            same = [e for e in eds if self.funcs.get(e.get("src"), {}).get("file") == fn["file"]]
            for ed in (same or eds)[:8]:
                cf = self.funcs.get(ed.get("src"))
                ci = ed.get("call_idx")
                if cf is None or ci is None or ci >= len(self.calls):
                    return None
                ca = self.calls[ci]["args"]
                if len(ca) <= i:
                    return None
                outs.append(self._literal_value(cf, ca[i].get("text", ""), self.calls[ci]["line"], depth + 1))
            hit = [o for o in outs if o]
            return hit[-1] if hit else None
        if fn.get("cls"):                                       # 클래스 필드
            ws = []
            for f in self.funcs_by_path(fn["file"]):
                if f.get("cls") == fn["cls"]:
                    for k in (e, "this." + e):
                        ws += [(f, (x.get("text") or "").strip(), x.get("line", 0)) for x in (f.get("assigns") or {}).get(k, [])]
            ws = [w for w in ws if w[1] and not re.match(r'^(""|null)$', w[1])]
            if ws:
                res = [self._literal_value(f, v, ln + 1, depth + 1) for f, v, ln in ws]
                hit = [r for r in res if r]
                return hit[-1] if hit else None
        return None

    def _php_view_var_sinks(self, seen_line: set) -> None:
        """PHP MVC: 컨트롤러가 $this->view->x / $view->x / $this->data['x'] 에 넣은 값을 뷰 파일이 이스케이프 없이 echo $x
        → 컨트롤러의 그 대입이 XSS sink (외부 입력이 닿을 때만 보고)"""
        raw = defaultdict(list)                    # repo → 이스케이프 없이 출력되는 뷰 변수 이름
        for repo in dict.fromkeys(f["repo"] for f in self.funcs.values() if f["lang"] == "php"):
            rp = self.root / repo
            for vp in sorted(rp.glob("**/views/**/*.php"))[:800] + sorted(rp.glob("**/templates/**/*.php"))[:400]:
                if "vendor" in vp.parts:
                    continue
                try:
                    txt = read_source(vp)
                except OSError:
                    continue
                for m in re.finditer(r"<\?(?:php\s+echo|=)\s*\$(\w+)\s*;?\s*\?>|<\?php\s+print\s+\$(\w+)", txt):
                    raw[repo].append((m.group(1) or m.group(2), vp.relative_to(rp).as_posix(), txt.count("\n", 0, m.start()) + 1))
        if not raw:
            return
        for fid, fn in self.funcs.items():
            if fn["lang"] != "php" or not raw.get(fn["repo"]):
                continue
            ctl = re.sub(r"(?i)controller$", "", fn.get("cls") or Path(fn["file"]).stem).lower()
            names = {n: (f, ln) for n, f, ln in raw[fn["repo"]] if ctl and ("/" + ctl + "/") in ("/" + f.lower())}
            for k, lst in (fn.get("assigns") or {}).items():
                m = re.match(r"^(?:this\.view|view|this\.data|data|this\.vars)(?:->|\.|\[['\"]?)(\w+)", k)
                if not m or m.group(1) not in names:
                    continue
                for a in lst:
                    if not (a.get("idents") or a.get("sources")) or self._HTML_ESC.search(a.get("text", "")):
                        continue
                    key = (fid, a["line"], "XSS")
                    if key in seen_line:
                        continue
                    seen_line.add(key)
                    vf, vl = names[m.group(1)]
                    self.sinks.append({"fid": fid, "rule": "php-view-raw-echo", "cat": "XSS", "sev": "medium", "file": fn["file"],
                                       "line": a["line"], "code": a.get("text", "")[:200], "repo": fn["repo"],
                                       "args": [{**a, "literal": False}], "require_source": True,
                                       "detail": f"뷰 변수 {m.group(1)} 를 {vf}:{vl} 에서 이스케이프 없이 출력"})

    _MERGE_NAME = re.compile(r"(?i)merge|extend|mixin|assign|defaults|deep|clone|copy|set(?:Value|Path|In|Prop)?$|^set|put|unflatten|"
                             r"expand|parse(?:Query|Nested)|dot|path|apply|update|patch")
    _PP_NAMES = ("__proto__", "constructor", "prototype")

    _ASSIGN_RX = re.compile(r"\b(\w+)\s*=(?!=)")

    @classmethod
    def _assigned_before(cls, body: str, call_rx, window: int = 300, allow_eq: bool = False) -> set:
        """call_rx 가 나오는 곳마다, 그 앞 window 자 안(같은 문장: 마지막 ';' 뒤)에서 'x = ...' 로 시작하는 대입 변수.
        원래 정규식 \\b(\\w+)\\s*=\\s*[^;=]{0,300}?CALL 과 같은 뜻을 역추적 없이 (allow_eq: 사이에 == / != 비교 허용)"""
        out = set()
        for m in call_rx.finditer(body):
            seg = body[max(0, m.start() - window):m.start()]
            k = seg.rfind(";")
            if k >= 0:
                seg = seg[k + 1:]
            for a in cls._ASSIGN_RX.finditer(seg):
                rest = seg[a.end():]
                bad = re.sub(r"[=!]==?", "", rest) if allow_eq else rest
                if "=" not in bad:
                    out.add(a.group(1))
                    break
        return out

    _PP_TOKENIZE = re.compile(r"\btokenize\(")       # tokens = tokenize(path) — 경로 분할

    def _pp_keyvars(self, fn: dict, body: str) -> tuple[set, set]:
        """키 변수 (파라미터 / 객체 키 순회 변수 / 경로 분할 원소 / toKey 결과) 와 열거되는 소스 객체 이름"""
        params = set(fn.get("params") or [])
        kv, enum_src = self._keyvars_of(body, frozenset(p for p in params if re.search(r"(?i)path|keys|parts|segments", p)))
        return params | kv, set(enum_src)

    @classmethod
    @lru_cache(maxsize=64)          # 한 줄로 압축한 묶음에서는 그 줄에 든 함수 수백 개가 모두 같은 글을 받는다
    def _keyvars_of(cls, body: str, paths: frozenset) -> tuple[set, set]:
        kv, enum_src = set(), set()
        for m in re.finditer(r"for\s*\(\s*(?:const|let|var)?\s*(\w+)\s+in\s+([\w$.]+)", body):
            kv.add(m.group(1))
            enum_src.add(m.group(2))
        for m in re.finditer(r"(?:Object\.keys|Object\.entries|Reflect\.ownKeys|Object\.getOwnPropertyNames|\bkeys)\(\s*([\w$.]+)[^)]*\)\s*\."
                             r"(?:forEach|map|reduce|some|every|filter)\(\s*(?:function\s*\w*\s*\(\s*)?\(?\s*(?:\[\s*)?(\w+)", body):
            enum_src.add(m.group(1))
            kv.add(m.group(2))
        kv |= set(re.findall(r"\b\w*[kK]eys\w*\s*\.(?:forEach|map|some|every)\(\s*(?:function\s*\w*\s*\(\s*)?\(?\s*(\w+)", body))
        kv |= set(re.findall(r"for\s*\(\s*(?:const|let|var)\s+(?:\[\s*)?(\w+)\s+of\s+[\w$.]*(?:[kK]eys|[pP]ath|[pP]arts|[sS]eg|split|entries)", body))
        # 여러 줄 선언 (let a = x,\n parts = key\n .replace(..)\n .split('.')) 도 잡도록 ; 까지 최대 300자
        # 정규식 (?:[^;=]|[=!]==?){0,300}?\.split\( 는 압축 JS 처럼 ; 와 = 가 드문 긴 문자열에서 역추적이 폭발했다
        # → split 호출 위치에서 뒤로 300자(문장 경계 ; 까지)만 보고 대입 변수를 찾는다 (선형)
        arrs = cls._assigned_before(body, re.compile(r"\.split\("), allow_eq=True) | \
            cls._assigned_before(body, re.compile(r"\b(?:castPath|toPath|stringToPath|getPathSegments|splitPath|parsePath|split\w*)\(")) | \
            cls._assigned_before(body, cls._PP_TOKENIZE) | \
            set(re.findall(r"\b(\w+)\s*=\s*(?:Object\.keys|Object\.getOwnPropertyNames|Reflect\.ownKeys|Object\.entries)\(", body)) | \
            paths
        # 배열 변수마다 정규식 4개로 본문을 훑으면 (변수 수 × 본문) + 정규식 캐시(512개) 초과로 매번 재컴파일 →
        # 변수 이름을 한 정규식의 대안으로 묶어 본문을 4번만 훑는다 (같은 결과)
        names = sorted(a for a in arrs if a)
        for i in range(0, len(names), 200):
            alt = "|".join(re.escape(a) for a in names[i:i + 200])
            kv |= set(re.findall(rf"\b(\w+)\s*=\s*[^;\n]*?\b(?:{alt})\s*\[", body))
            kv |= set(re.findall(rf"for\s*\(\s*(?:const|let|var)\s+(\w+)\s+of\s+(?:{alt})\b", body))
            kv |= set(re.findall(rf"\b(?:{alt})\s*\.\s*(?:forEach|map|reduce)\(\s*(?:function\s*\w*\s*\(\s*)?\(?\s*(?:\w+\s*,\s*)?(\w+)", body))
            kv |= set(re.findall(rf"\b(\w+)\s*=\s*(?:{alt})\s*\.\s*(?:shift|pop)\(", body))
            kv |= cls._assigned_before(body, re.compile(rf"\b(?:{alt})\s*\.\s*(?:shift|pop)\("))
        kv |= set(re.findall(r"\b(\w+)\s*=\s*(?:toKey|String|toString|\w+\.trim)\(", body))
        return kv, enum_src

    _pp_here = ("", "", {})

    def _pp_guards(self, text: str, file_text: str, repo: str) -> set:
        """텍스트에서 위험 키 이름 차단 집합 G (CodeQL DenyListEqualityGuard/InclusionGuard/HasOwnPropertyGuard 대응, 키 변수 구분 없는 근사)"""
        if self._pp_here[0] != repo or self._pp_here[1] != file_text:          # 한 파일을 보는 동안만 기억한다: 큰 파일에서는 같은 도우미의 글을 부르는 함수마다 다시 훑게 된다
            self._pp_here = (repo, file_text, {})
        memo = self._pp_here[2]
        if text not in memo:
            memo[text] = self._pp_guards_of(text, file_text, repo, memo)
        return set(memo[text])

    def _pp_guards_of(self, text: str, file_text: str, repo: str, memo: dict) -> set:
        G = set()
        nm = r"['\"`](__proto__|constructor|prototype)['\"`]"
        for m in re.finditer(rf"[\w$.\]\)]\s*[!=]==?\s*{nm}|{nm}\s*[!=]==?\s*[\w$]", text):
            G.add(m.group(1) or m.group(2))
        for m in re.finditer(r"\[\s*((?:['\"`]\w+['\"`]\s*(?:,\s*)?)+)\]\s*\.\s*(?:includes|indexOf)\(", text):   # \s*,?\s* → 공백 분배 지수 폭발
            G |= set(re.findall(r"__proto__|constructor|prototype", m.group(1)))
        for nm_ in sorted({m.group(1) for m in re.finditer(r"\b(\w+)\s*\.\s*(?:includes|indexOf|has)\(", text)})[:200]:   # BL.includes(k) — BL 정의를 파일에서
            if ("list", nm_) in memo:
                G |= memo["list", nm_]
                continue
            had, G = G, set()
            d = re.search(rf"\b{re.escape(nm_)}\s*=\s*(?:new\s+Set\(\s*)?\[([^\]]*)\]", file_text)
            if d:
                G |= set(re.findall(r"__proto__|constructor|prototype", d.group(1)))
            elif "Set<" in file_text:                  # TS: const BL = new Set<string>([...]) — 문자열로 (선형)
                p = file_text.find(nm_)
                while p >= 0:
                    rest = file_text[p + len(nm_):p + len(nm_) + 400].lstrip()
                    if (p == 0 or not (file_text[p - 1].isalnum() or file_text[p - 1] in "_$")) and rest.startswith("=") \
                            and rest[1:].lstrip().startswith("new Set<"):
                        lst = rest[rest.find("(") + 1:].split("]", 1)[0]
                        G |= set(re.findall(r"__proto__|constructor|prototype", lst))
                        break
                    p = file_text.find(nm_, p + 1)
            memo["list", nm_] = G
            G = had | G
        for m in re.finditer(r"\b(is\w*Key\w*|isSafe\w*|isUnsafe\w*|isValid\w*|isPrototypePolluted|isPolluting\w*|safe\w*|isProto\w*|"
                             r"validKey\w*|\w*[dD]isallow\w*|\w*[bB]lack[lL]ist\w*|\w*[dD]eny\w*)\s*\(", text):
            if ("fn", m.group(1)) not in memo:
                memo["fn", m.group(1)] = set(re.findall(r"__proto__|constructor|prototype", self._pp_fn_text(repo, m.group(1), file_text)))
            got = memo["fn", m.group(1)]
            if not got and re.search(r"(?i)^(isSafe|isValid|safe)", m.group(1)):
                got = {"__proto__", "constructor", "prototype"}          # 본문을 못 찾은 이름 휴리스틱 (보조)
            G |= got
        if re.search(r"\.filter\(\s*(is\w*Key\w*|isSafe\w*|isValid\w*)", text):
            G |= set(self._PP_NAMES)
        if re.search(r"Object\.getPrototypeOf\(|Object\.freeze\(\s*Object\.prototype|Object\.prototype\.hasOwnProperty\.call\(\s*Object\.prototype", text):
            G |= set(self._PP_NAMES)
        return G

    def _pp_fn_text(self, repo: str, name: str, file_text: str) -> str:
        m = re.search(rf"function\s+{re.escape(name)}\s*\([^)]*\)\s*\{{(.{{0,600}}?)\n\}}|{re.escape(name)}\s*=\s*(?:function\s*)?\([^)]*\)\s*(?:=>)?\s*([^\n]{{0,300}})",
                      file_text, re.S)
        if m:
            return m.group(1) or m.group(2) or ""
        for fid in self.by_name.get((repo, name), [])[:2]:
            f = self.funcs.get(fid)
            if f:
                return self._fn_src(f)[:800]
        return ""

    @staticmethod
    def _one_level(looked, fn: dict, s: dict) -> bool:
        """obj[key] = v 한 겹인가. key 가 __proto__ 여도 그 객체 하나의 원형만 바뀐다. obj[a][b] = v 나 cur = cur[k] 로 내려가며 쓰는 것은 전역으로 번진다"""
        base, key, code = s["detail"].split(".=[]()")[0], *("".join(t.split()) for t in (s["args"][0]["text"], s.get("code") or ""))
        if not base.replace(".", "").replace("_", "a").replace("$", "a").replace("?", "").isalnum() or f"{base}[{key}]=" not in code:
            return False
        return not looked.write(fn, base)

    def _proto_assign_sinks(self, seen_line: set, looked) -> None:
        """프로토타입 오염 (CodeQL js/prototype-pollution-utility 축소판, research_lib §4.2):
        쓰기 B[k] = v (k = 키 변수) 가 '위험 기원' 에 닿을 때만 보고.
          A 재귀 병합: X[k] 조회 결과(또는 그 파생 변수)를 다음 병합/재귀 호출의 대상으로 넘김 → 대상이 Object.prototype 이 될 수 있음
          B 경로 걷기: cur = cur[k] 루프
        기원 함수는 쓰기 함수 자신 또는 같은 파일의 호출자(깊이 3). 차단 집합 G 는 쓰기 함수 + 기원 함수에서 계산.
        판정: __proto__ 미차단, 또는 (is*Object 류가 함수를 명시 허용하고) constructor/prototype 미차단 → 오염"""
        proto_idx = None
        ftext_cache: dict = {}
        by_file = defaultdict(list)
        for fid, fn in self.funcs.items():
            if fn["lang"] in ("javascript", "typescript", "tsx") and fn.get("kind") != "file":
                by_file[(fn["repo"], fn["file"])].append(fid)
        for (repo, file), fids in by_file.items():
            if "/node_modules/" in "/" + file or unshipped(file) or self._NONPROD_DIR2.search(file):
                continue
            cand = []
            for fid in fids:
                fn = self.funcs[fid]
                keyed = [(re.sub(r"\s+", "", self._ts_uncast(k)), a) for k, lst in (fn.get("assigns") or {}).items() for a in lst
                         if re.match(r"^[\w$.]+\[(?!['\"\d])([\w$.]+)\]$", re.sub(r"\s+", "", self._ts_uncast(k)))
                         or re.match(r"^[\w$.]+\[[\w$]+\[[\w$]+\]\]$", re.sub(r"\s+", "", k))]   # node[tokens[i]] = v (경로 원소 직접 키)
                src = self._fn_src(fn)
                if "Object.assign(" in src:
                    keyed += self._assign_spread_writes(src, fn.get("line") or 1)
                if keyed:
                    cand.append((fid, keyed))
            if not cand:
                continue
            ftext = ftext_cache.setdefault((repo, file), "\n".join(self._file_lines(repo, file)))
            names_here = {self.funcs[f]["name"] for f in fids}
            fn_allow = bool(re.search(r"(?:function\s+|\b)(is\w*Obj\w*|isExtendable|isMergeable|isCloneable)\s*(?:=\s*(?:function)?\s*)?\([^)]*\)"
                                      r"\s*(?:=>)?\s*\{?[^}]{0,300}?['\"]function['\"]", ftext))
            origin_cache: dict = {}

            def origin(ofid):
                """ofid 함수가 위험 기원이면 (종류, 본문) — A: 키 조회 결과를 재귀/병합 대상으로, B: cur = cur[k]"""
                if ofid in origin_cache:
                    return origin_cache[ofid]
                of = self.funcs[ofid]
                body = self._ts_uncast(self._fn_src(of))
                kv, enum_src = self._pp_keyvars(of, body)
                res = None
                if re.search(r"\b(\w+)\s*=\s*\1\s*\[\s*(\w+)\s*\]", body) and \
                        any(m.group(2) in kv for m in re.finditer(r"\b(\w+)\s*=\s*\1\s*\[\s*(\w+)\s*\]", body)):
                    res = "B"
                else:
                    rv = set()
                    lookups = [m for m in re.finditer(r"\b([\w$.]+)\s*\[\s*(\w+)\s*\]", body)
                               if m.group(2) in kv and m.group(1) not in enum_src and m.group(1).split(".")[-1] not in ("arguments",)]
                    lk = {f"{m.group(1)}[{m.group(2)}]" for m in lookups}
                    if lk:
                        # 대입문은 한 번만 모으고 우변 토큰을 미리 쪼갠다 — 예전에는 3회 × 대입문 × rv 변수마다 정규식을 새로 컴파일해
                        # 대형 함수(압축 JS)에서 re._compile 에 멈췄다. \b변수\b 검사 = 토큰 집합 포함 검사 (같은 결과)
                        lk_ns = [x.replace(" ", "") for x in lk]
                        asg = []
                        for m in re.finditer(r"\b(\w+)\s*=\s*([^;\n]+)", body):
                            rhs = re.sub(r"\s+", "", m.group(2))
                            if re.match(r"^(safeGet|getOwn|Object\.getOwnPropertyDescriptor)", rhs):
                                continue
                            asg.append((m.group(1), any(x in rhs for x in lk_ns), set(re.findall(r"\w+", rhs))))
                        for _ in range(3):
                            before = len(rv)
                            for lhs, hit_lk, toks in asg:
                                if lhs not in rv and (hit_lk or (rv and not rv.isdisjoint(toks))):
                                    rv.add(lhs)
                            if len(rv) == before:
                                break
                        for m in re.finditer(r"\b([\w$]+)\s*\(([^;{]*)\)", body):
                            nm = m.group(1)
                            if nm not in names_here and not self._MERGE_NAME.search(nm):
                                continue
                            args = [a.strip() for a in re.split(r",(?![^()]*\))", m.group(2))]
                            args = [a for a in args if a not in ("true", "false", "deep", "!0", "!1")]
                            if not args:
                                continue
                            tgt = re.sub(r"\s+", "", args[0])           # result[key] || base, src ? src : {} 등 파생식 포함
                            if any(x.replace(" ", "") in tgt for x in lk) or set(re.findall(r"[\w$]+", tgt)) & rv:
                                res = "A"
                                break
                origin_cache[ofid] = (res, body) if res else None
                return origin_cache[ofid]

            for fid, keyed in cand:
                fn = self.funcs[fid]
                body = self._ts_uncast(self._fn_src(fn))
                kv, _enum = self._pp_keyvars(fn, body)
                orgs = []
                seen_f, frontier = {fid}, [fid]
                for _depth in range(4):
                    nxt = []
                    for f in frontier:
                        o = origin(f)
                        if o:
                            orgs.append((f, o))
                        for ed in self.rev.get(f, []) if hasattr(self, "rev") else []:
                            s = ed.get("src")
                            if s and s not in seen_f and self.funcs.get(s, {}).get("file") == file and self.funcs[s]["repo"] == repo:
                                seen_f.add(s)
                                nxt.append(s)
                    frontier = nxt[:12]
                    if orgs or not frontier:
                        break
                if not orgs:
                    continue
                G_fn = self._pp_guards(body, ftext, repo)
                if "__proto__" not in G_fn:     # 같은 파일 도우미(경로 분할 tokenize 등)가 위험 키를 차단하면 그 결과 키도 안전
                    said = _said(body)               # 본문에서 바로 부르는 이름들
                    for f2 in fids:
                        nm2 = self.funcs[f2]["name"]
                        if f2 != fid and nm2 in said:
                            G_fn |= self._pp_guards(self._fn_src(self.funcs[f2]), ftext, repo)
                hits = []
                for ofid, (kind, obody) in orgs:
                    G = G_fn | self._pp_guards(obody, ftext, repo)
                    if "__proto__" not in G or (fn_allow and not ({"constructor", "prototype"} & G)):
                        hits.append((ofid, kind, G))
                if not hits:
                    continue
                ofid, kind, G = hits[0]
                for k, a in keyed:
                    km = re.match(r"^[\w$.]+\[([\w$.]+)\]$", k)
                    if km:
                        kvar = km.group(1)
                        if kvar not in kv:
                            continue
                    else:                                          # X[A[i]] — A 가 경로 배열 (다른 곳에서 v = A[..] 가 키 변수)
                        kvar = k[k.find("[") + 1:-1]
                        arr = kvar.split("[", 1)[0]
                        if not any(m.group(1) in kv for m in re.finditer(rf"\b(\w+)\s*=\s*{re.escape(arr)}\s*\[", body)):
                            continue
                    rhs = (a.get("text") or "").strip()
                    if re.match(r"^(\{\s*\}|\[\s*\]|['\"`\d]|true|false|null|undefined)", rhs):
                        continue                                   # 빈 객체/리터럴 초기화는 오염 값이 아님
                    line = a.get("line", 0)
                    sk = (fid, line, "PROTO")
                    how = "재귀 병합" if kind == "A" else "경로 걷기"
                    miss = [n for n in ("__proto__", "constructor") if n not in G and (n == "__proto__" or fn_allow)]
                    new = {"fid": fid, "rule": "js-proto-key-assign", "cat": "PROTO", "sev": "high", "file": fn["file"], "line": line,
                           "code": f"{k} = {rhs[:120]}", "repo": fn["repo"],
                           "args": [{"text": kvar, "idents": [kvar], "literal": False, "sources": [], "calls": [], "free": [kvar]}],
                           "require_source": False, "lib_fallback": True,
                           "detail": f"{fn['name']}() 가 키 {kvar} 로 대입 · {how} 기원 {self.funcs[ofid]['name']}() · "
                                     f"차단 없음: {', '.join(miss) or '?'} → 프로토타입 오염"}
                    if not looked.write(fn, k.split("[")[0]):
                        new["one_level"] = True
                    if sk in seen_line:
                        if proto_idx is None:
                            proto_idx = {(s["fid"], s["line"]): i for i, s in enumerate(self.sinks) if s.get("cat") == "PROTO"}
                        i = proto_idx.get((fid, line))
                        if i is not None and self.sinks[i].get("rule") == "js-proto-assign":
                            self.sinks[i] = new
                        continue
                    seen_line.add(sk)
                    self.sinks.append(new)

    _LT_FOROF = re.compile(r"for\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+of\s+([\w$.]+)")
    _LT_IDENT = re.compile(r"[\w$]+")
    _LT_DOTTED = re.compile(r"[\w$.]+")

    @classmethod
    def _ts_uncast(cls, s: str) -> str:
        """TS 형 단언 괄호 제거: '(target as any)[key]' → 'target[key]' (괄호 안에 괄호가 없는 구간만, 한 번 훑기 = 선형)"""
        return cls._uncast(s) if " as " in s else s

    @classmethod
    @lru_cache(maxsize=64)          # _keyvars_of 와 같은 까닭
    def _uncast(cls, s: str) -> str:
        out, last, opn = [], 0, -1
        for i, ch in enumerate(s):
            if ch == "(":
                opn = i
            elif ch == ")":
                if opn >= 0:
                    inner = s[opn + 1:i]
                    if " as " in inner:
                        head = inner.split(" as ", 1)[0].strip()
                        if head and cls._LT_DOTTED.fullmatch(head):
                            p = opn - 1
                            while p >= 0 and s[p] in " \t":
                                p -= 1
                            call = p >= 0 and (s[p].isalnum() or s[p] in "_$)]?.")
                            out.append(s[last:opn + 1] if call else s[last:opn])   # f(x as T) → f(x) / (x as T) → x
                            out.append(head + (")" if call else ""))
                            last = i + 1
                opn = -1
        out.append(s[last:])
        return "".join(out)

    @classmethod
    def _assign_spread_writes(cls, body: str, base_line: int) -> list:
        """Object.assign(X, { [k]: v }) = X[k] = v (계산 키 객체 리터럴 병합) → [(X[k], {text: v, line})]"""
        res = []
        for li, ln in enumerate(body.split("\n")):
            p = ln.find("Object.assign(")
            if p < 0:
                continue
            args = cls._call_args(ln, p + len("Object.assign")) or []
            if len(args) < 2 or not cls._LT_DOTTED.fullmatch(args[0]):
                continue
            for a in args[1:]:
                a = a.strip()
                if not (a.startswith("{") and a.endswith("}")):
                    continue
                inner = a[1:-1].strip()
                if not inner.startswith("["):
                    continue
                e = inner.find("]")
                k = inner[1:e].strip() if e > 0 else ""
                rest = inner[e + 1:].lstrip() if e > 0 else ""
                if cls._LT_DOTTED.fullmatch(k) and rest.startswith(":") and "," not in rest:
                    res.append((f"{args[0]}[{k}]", {"text": rest[1:].strip(), "line": base_line + li}))
        return res

    @classmethod
    def _lt_decl(cls, ln: str):
        """'const x = …' / 'x = …' 이면 (x, 우변) — 정규식 대신 문자열로 (선형)"""
        s = ln.lstrip()
        for kw in ("const ", "let ", "var "):
            if s.startswith(kw):
                s = s[len(kw):].lstrip()
                break
        m = cls._LT_IDENT.match(s)
        if not m:
            return None
        rest = s[m.end():].lstrip()
        if not rest.startswith("=") or rest.startswith("==") or rest.startswith("=>"):
            return None
        return m.group(0), rest[1:]

    @classmethod
    def _lt_lookup(cls, s: str):
        """'X[k]' (X 점 이름, k 식별자) 이면 (X, k)"""
        s = s.strip().rstrip(";").strip()
        i = s.find("[")
        if i <= 0 or not s.endswith("]"):
            return None
        x, k = s[:i].strip(), s[i + 1:-1].strip()
        if cls._LT_DOTTED.fullmatch(x) and cls._LT_IDENT.fullmatch(k):
            return x, k
        return None
    _LT_SAFE_OBJ = re.compile(r"Object\.create\(\s*null\s*\)|new\s+Map\b")

    @classmethod
    def _calls_in(cls, ln: str, nm: str) -> list:
        """이 줄에서 nm( … ) 을 부르는 곳마다 그 인자들"""
        out, k = [], ln.find(nm)
        while k >= 0:
            j = k + len(nm)
            while j < len(ln) and ln[j] == " ":
                j += 1
            if (k == 0 or not (ln[k - 1].isalnum() or ln[k - 1] in "_$")) and j < len(ln) and ln[j] == "(":
                out.append(cls._call_args(ln, j) or [])
            k = ln.find(nm, k + 1)
        return out

    @staticmethod
    def _call_args(text: str, start: int) -> list | None:
        """text[start] == '(' 인 호출의 최상위 인자 목록 (괄호 짝 맞춰 선형 스캔, 문자열 안 괄호는 무시)"""
        depth, q, cur, out = 0, "", [], []
        for ch in text[start:]:
            if q:
                cur.append(ch)
                if ch == q:
                    q = ""
                continue
            if ch in "'\"`":
                q = ch
                cur.append(ch)
            elif ch in "([{":
                depth += 1
                if depth > 1:
                    cur.append(ch)
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    out.append("".join(cur).strip())
                    return [a for a in out if a]
                cur.append(ch)
            elif ch == "," and depth == 1:
                out.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        return None

    def _proto_nested_assign_sinks(self, seen_line: set, looked) -> None:
        """프로토타입 오염 — 2단 계산 키 쓰기 A[k1][k2] = v (CodeQL js/prototype-polluting-assignment 의 기본 모델):
        k1, k2 가 모두 함수 입력(파라미터·그 속성·입력 키 순회 변수)에서 오면 k1='__proto__' 일 때 A[k1] = Object.prototype,
        k2 쓰기가 전역 프로토타입을 오염. 'k in A' 는 상속 속성도 참이라 차단이 아님 → hasOwnProperty/Object.hasOwn,
        __proto__ 차단, Object.create(null)/Map 대상이 있으면 제외."""
        ftexts: dict = {}
        for fid, fn in self.funcs.items():
            if fn["lang"] not in ("javascript", "typescript", "tsx") or fn.get("kind") == "file":
                continue
            file = fn["file"]
            if "/node_modules/" in "/" + file or unshipped(file) or self._NONPROD_DIR2.search(file):
                continue
            hits = []
            for k, lst in (fn.get("assigns") or {}).items():
                kk = re.sub(r"\s+", "", self._ts_uncast(k))
                if kk.count("[") != 2 or not kk.endswith("]"):
                    continue
                i1 = kk.find("[")
                j1 = kk.find("]", i1)
                base, k1 = kk[:i1], kk[i1 + 1:j1]
                rest = kk[j1 + 1:]
                if not (rest.startswith("[") and base and self._LT_DOTTED.fullmatch(base)):
                    continue
                k2 = rest[1:-1]
                if not (self._LT_DOTTED.fullmatch(k1) and self._LT_DOTTED.fullmatch(k2)) or k1 == k2 or \
                        k1[0].isdigit() or k2[0].isdigit():
                    continue
                for a in lst:
                    rhs = (a.get("text") or "").strip()
                    if rhs and not re.match(r"^(\{\s*\}|\[\s*\]|['\"`\d]|true|false|null|undefined)", rhs):
                        hits.append((kk, base, k1, k2, a))
                        break
            if not hits:
                continue
            body = self._ts_uncast(self._fn_src(fn))
            kv, _enum = self._pp_keyvars(fn, body)
            params = set(fn.get("params") or [])

            def from_input(k):
                return k in kv or k.split(".")[0] in params

            hits = [h for h in hits if from_input(h[2]) and from_input(h[3])]
            if not hits:
                continue
            if "hasOwnProperty" in body or "Object.hasOwn" in body or "hasOwn(" in body:
                continue
            key = (fn["repo"], file)
            if key not in ftexts:
                ftexts[key] = "\n".join(self._file_lines(*key))
            ftext = ftexts[key]
            if "__proto__" in self._pp_guards(body, ftext, fn["repo"]):
                continue
            for kk, base, k1, k2, a in hits:
                if not looked.keyed(fn, k1):
                    continue                                       # rows[index][field] = v: 몇 번째 줄인지 고를 뿐이다
                leaf = base.split(".")[-1]
                if re.search(rf"\b{re.escape(leaf)}\s*=\s*(?:Object\.create\(\s*null\s*\)|new\s+Map\b)", ftext):
                    continue
                line = a.get("line") or fn.get("line") or 1
                old = None
                if (fid, line, "PROTO") in seen_line:          # 같은 줄의 일반 js-proto-assign(소스 필요) 은 이 규칙으로 교체
                    old = next((i for i, s in enumerate(self.sinks) if s.get("fid") == fid and s.get("line") == line
                                and s.get("cat") == "PROTO"), None)
                    if old is None or self.sinks[old].get("rule") != "js-proto-assign":
                        continue
                seen_line.add((fid, line, "PROTO"))
                if old is not None:
                    self.sinks.pop(old)
                self.sinks.append({"fid": fid, "rule": "js-proto-nested-assign", "cat": "PROTO", "sev": "high", "file": file,
                                   "line": line, "code": f"{kk} = {(a.get('text') or '')[:120]}", "repo": fn["repo"],
                                   "args": [{"text": k1, "idents": [k1.split('.')[0]], "literal": False, "sources": [], "calls": [],
                                             "free": [k1.split('.')[0]]}],
                                   "require_source": False, "lib_fallback": True,
                                   "detail": f"{fn['name']}() 가 입력에서 나온 두 키로 {base}[{k1}][{k2}] 에 씀 · {k1}='__proto__' 이면 "
                                             f"{base}[{k1}] = Object.prototype → {k2} 쓰기가 전역 프로토타입 오염 "
                                             "('in' 검사는 상속 속성도 참이라 차단 아님 · hasOwnProperty/__proto__ 차단 또는 Object.create(null)/Map 필요)"})
                break

    # 'k in target' 은 프로토타입 체인까지 참이므로 존재 검사로 쓰면 상속 속성으로 내려간다
    # (CodeQL js/prototype-pollution 의 포함 검사 취급). __proto__/constructor 를 거부해도
    # toString 같은 상속된 내장 속성을 타고 들어가면 공유 내장 객체가 오염된다 → hasOwnProperty 필요.
    _PID_FORIN = re.compile(r"for\s*\(\s*(?:(?:const|let|var)\s+)?(\w+)\s+in\s+([\w$.]+)")
    _PID_OWN = re.compile(r"hasOwnProperty|Object\.hasOwn\b|Object\.keys\b|Object\.entries\b|"
                          r"Object\.getOwnPropertyNames\b|Object\.create\(\s*null\s*\)|propertyIsEnumerable")
    _PID_NAME = re.compile(r"(?i)merge|extend|assign|deep|copy|apply|populate|mixin|defaults?$")

    def _proto_inherited_descend_sinks(self, seen_line: set) -> None:
        """for-in 으로 돌면서 'k in target' 으로 존재를 확인하고 target[k] 로 내려가는 병합 함수.
        own 속성 확인(hasOwnProperty/Object.keys/Object.hasOwn)이 없으면 상속 속성까지 재귀한다."""
        n = 0
        for fid, fn in self.funcs.items():
            if fn.get("lang") not in ("javascript", "typescript", "tsx") or fn.get("kind") == "file":
                continue
            if unshipped(fn["file"]):
                continue
            src = self._fn_src(fn) or ""
            m = self._PID_FORIN.search(src)
            if not m or self._PID_OWN.search(src):
                continue
            kvar = m.group(1)
            mi = re.search(r"\b" + re.escape(kvar) + r"\s+in\s+([\w$.]+)", src[m.end():])
            if not mi or mi.group(1) == m.group(2):          # 존재 검사가 source 자신이면 병합 대상이 아니다
                continue
            tgt = mi.group(1)
            deep = re.escape(tgt) + r"\s*\[\s*" + re.escape(kvar) + r"\s*\]"
            calls = self._calls_by_caller.get(fid, [])
            recursive = any(protos.again(fn, c) for c in calls)
            descends = any(protos.again(fn, c) and re.search(deep, c.get("code") or "") for c in calls)
            if not (descends or re.search(deep + r"\s*=(?!=)", src)):
                continue                                      # target[k] 로 내려가거나 쓰지 않으면 해당 없음
            if not (recursive or self._PID_NAME.search(fn["name"] or "")):
                continue                                      # 병합/확장 성격이 아닌 for-in 은 제외
            line = fn["line"] + src[:mi.end() + m.end()].count("\n")
            if (fid, line, "PROTO") in seen_line:
                continue
            seen_line.add((fid, line, "PROTO"))
            lines = self._file_lines(fn["repo"], fn["file"]) or []
            self.sinks.append({"fid": fid, "rule": "js-proto-inherited-descend", "cat": "PROTO", "sev": "high",
                               "file": fn["file"], "line": line, "repo": fn["repo"], "args": [],
                               "code": (lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""),
                               "detail": f"{fn['name']}() 가 '{kvar} in {tgt}' 로 존재를 확인하고 {tgt}[{kvar}] 로 내려감 — "
                                         f"'in' 은 프로토타입 체인까지 참이라 상속된 내장 속성(toString 등)으로 재귀해 "
                                         f"공유 내장 객체를 오염시킨다 (__proto__/constructor 거부만으로는 막히지 않음 · "
                                         f"Object.prototype.hasOwnProperty.call({tgt}, {kvar}) 확인 필요)"})
            n += 1
        if n:
            print(f"[graph] 상속 속성으로 내려가는 병합 함수 {n}개")

    @staticmethod
    def _lens_setter(line: str):
        """'… => (X[K] = v)' / '=> { X[K] = v }' / '=> X[K] = v' 에서 (X, K). 아니면 None. (문자열 스캔)"""
        a = line.find("=>")
        while a >= 0:
            rest = line[a + 2:].lstrip()
            while rest and rest[0] in "({":            # 빈 문자열은 어떤 문자열에도 "in" 이 참이다 → 줄 끝의 "=> {" 에서 무한 루프
                rest = rest[1:].lstrip()
            i = 0
            while i < len(rest) and (rest[i].isalnum() or rest[i] in "_$."):
                i += 1
            if i and rest[i:i + 1] == "[":
                depth, j = 1, i + 1
                while j < len(rest) and depth:
                    depth += 1 if rest[j] == "[" else -1 if rest[j] == "]" else 0
                    j += 1
                tail = rest[j:].lstrip()
                if depth == 0 and tail.startswith("=") and not tail.startswith(("==", "=>")):
                    return rest[:i], rest[i + 1:j - 1].strip()
            a = line.find("=>", a + 2)
        return None

    def _proto_lens_pair_sinks(self, seen_line: set) -> None:
        n = 0
        for fid, fn in self.funcs.items():
            if fn.get("lang") not in ("javascript", "typescript", "tsx") or fn.get("kind") == "file":
                continue
            if unshipped(fn["file"]):
                continue
            src = self._fn_src(fn) or ""
            if "=>" not in src or "return" not in src or "[" not in src:
                continue
            lines = src.split("\n")
            for i, ln in enumerate(lines):
                got = self._lens_setter(ln)
                if not got:
                    continue
                obj, key = got
                if not key or key[0] in "'\"`0123456789" or not obj:
                    continue                               # 고정 키
                read = obj + "[" + key + "]"
                # 같은 반환 식(위로 4줄 이내)에 같은 키로 읽은 값이 함께 있어야 한다 (읽기 + 쓰기 쌍)
                near = lines[max(0, i - 4):i] + [ln.split("=>", 1)[0]]
                def _is_read(x: str) -> bool:
                    k = x.find(read)
                    if k < 0:
                        return False
                    t = x[k + len(read):].lstrip()
                    return not (t.startswith("=") and not t.startswith("=="))
                if not any(_is_read(x) for x in near):
                    continue
                if not any("return" in x for x in lines[max(0, i - 5):i + 1]):
                    continue
                ftext = "\n".join(self._file_lines(fn["repo"], fn["file"]) or [])
                if self._pp_guards(src, ftext, fn["repo"]) or "hasOwn" in src or "Object.create(null)" in src:
                    continue
                line = (fn.get("line") or 1) + i
                if (fid, line, "PROTO") in seen_line:
                    break
                seen_line.add((fid, line, "PROTO"))
                self.sinks.append({"fid": fid, "rule": "js-proto-lens-pair", "cat": "PROTO", "sev": "high",
                                   "file": fn["file"], "line": line, "repo": fn["repo"], "args": [],
                                   "require_source": False, "lib_fallback": True, "code": ln.strip()[:200],
                                   "detail": f"{fn['name']}() 가 {read} 로 읽은 값과 같은 키로 쓰는 설정자를 한 쌍으로 돌려준다 — "
                                             f"호출자가 읽은 값으로 내려간 뒤 설정자로 쓰므로 키가 '__proto__' 면 Object.prototype 에 "
                                             f"쓰게 된다. 위험 키(__proto__/constructor/prototype) 거부가 없다 (CWE-1321)"})
                n += 1
                break
        if n:
            print(f"[graph] 동적 키 읽기/쓰기 쌍(lens) {n}개")

    # 동적 키로 쓰는 상태 컨테이너 (CodeQL js/prototype-polluting-assignment — 키 출처만으로 보고)
    _PSK_WRITE = re.compile(r"^([\w$.]+)\[([\w$.]+)\]$")
    _PSK_PLAIN = re.compile(r"^\{\s*\}$|^new\s+[\w$.]+\s*\(")   # 객체를 담는 초기화 (배열·Map 은 _PSK_UNSAFE_OUT 에서 제외)
    _PSK_UNSAFE_OUT = re.compile(r"^\[\s*\]$|^new\s+(?:Array|Map|WeakMap|Set|WeakSet)\b|Object\.create\(\s*null\s*\)")
    _PSK_EMPTYRHS = re.compile(r"^(?:\[\s*\]|['\"`\d]|true|false|null|undefined)")

    def _psk_container_guarded(self, name: str, text: str) -> bool:
        """그 컨테이너에 걸린 own 속성 확인/널 프로토타입 생성이 있는가 (파일 전체 가드가 아니라 대상별)."""
        esc = re.escape(name)
        return bool(re.search(r"(?:hasOwnProperty\.call|Object\.hasOwn|propertyIsEnumerable\.call)\(\s*" + esc + r"\b", text)
                    or re.search(esc + r"\s*=\s*Object\.create\(\s*null\s*\)", text)
                    or re.search(r"Object\.defineProperty\(\s*" + esc + r"\b", text))

    def _proto_state_key_sinks(self, seen_line: set) -> None:
        n = 0
        # 같은 줄에 이미 있는 PROTO sink 색인 — 규칙표 sink 가 seen_line 만 올려 두고 사라진 자리도 보고한다
        pidx = {(s["fid"], s["line"]): i for i, s in enumerate(self.sinks) if s.get("cat") == "PROTO"}

        def _put(sink):
            key = (sink["fid"], sink["line"])
            i = pidx.get(key)
            if i is not None:
                if self.sinks[i].get("rule") not in ("js-proto-assign",):
                    return False                      # 이미 더 구체적인 PROTO sink 가 있다
                self.sinks[i] = sink
            else:
                pidx[key] = len(self.sinks)
                self.sinks.append(sink)
            seen_line.add((sink["fid"], sink["line"], "PROTO"))
            return True
        by_file = defaultdict(list)
        for fid, fn in self.funcs.items():
            if fn.get("lang") in ("javascript", "typescript", "tsx"):
                by_file[(fn["repo"], fn["file"])].append(fid)
        for (repo, file), fids in by_file.items():
            if "/node_modules/" in "/" + file or unshipped(file) or self._NONPROD_DIR2.search(file):
                continue
            text = "\n".join(self._file_lines(repo, file) or [])
            if not text or "[" not in text:
                continue
            # 파일 안의 모든 대입을 모은다 (클래스 필드·모듈 전역 초기화가 다른 함수에 있으므로)
            amap = defaultdict(list)
            for fid in fids:
                for k, lst in (self.funcs[fid].get("assigns") or {}).items():
                    kk = re.sub(r"\s+", "", self._ts_uncast(k))
                    for a in lst:
                        amap[kk].append((fid, (a.get("text") or "").strip(), a.get("line") or 0))
            fscope = self.file_scope.get((repo, file), "")
            for fid in fids:
                fn = self.funcs[fid]
                if fn.get("kind") == "file":
                    continue                                   # 모듈 초기화 코드의 정적 표 만들기는 제외
                body = self._ts_uncast(self._fn_src(fn) or "")
                kv, _enum = self._pp_keyvars(fn, body)
                if "__proto__" in self._pp_guards(body, text, repo):
                    continue
                for k, lst in (fn.get("assigns") or {}).items():
                    m = self._PSK_WRITE.match(re.sub(r"\s+", "", self._ts_uncast(k)))
                    if not m:
                        continue
                    cont, key = m.group(1), m.group(2)
                    if key.isdigit() or self._psk_container_guarded(cont, text):
                        continue
                    inits = [x for _f, x, _l in amap.get(cont, [])]
                    if any(self._PSK_UNSAFE_OUT.search(x) for x in inits):
                        continue                               # 배열·Map·널 프로토타입 컨테이너
                    # 키 출처: 파라미터·순회·분할 토큰이거나, 리터럴이 아닌 값이 담기는 필드
                    key_ext = key in kv or any(
                        not self._PSK_EMPTYRHS.match(x) and not self._PSK_PLAIN.match(x)
                        for _f, x, _l in amap.get(key, []))
                    if not key_ext:
                        continue
                    for wf, rhs, line in [(f, x, l) for f, x, l in amap.get(k.strip(), []) if f == fid] or \
                            [(fid, "", fn["line"])]:
                        if cont.startswith("this."):
                            if not any(self._PSK_PLAIN.match(x) for x in inits):
                                continue                       # 객체를 담는 필드라는 근거가 없음
                            if self._PSK_EMPTYRHS.match(rhs) or self._PSK_PLAIN.match(rhs):
                                continue                       # 빈 객체/리터럴 초기화는 오염 값이 아님
                            if not _put({"fid": fid, "rule": "js-proto-field-state-key", "cat": "PROTO",
                                               "sev": "high", "file": file, "line": line, "repo": repo,
                                               "args": [{"text": key, "idents": [key], "literal": False,
                                                         "sources": [], "calls": [], "free": [key]}],
                                               "require_source": False, "lib_fallback": True,
                                               "code": f"{cont}[{key}] = {rhs[:110]}",
                                               "detail": f"{fn['name']}() 가 상태 필드 {cont} 에 키 {key} 로 씀 — {key} 가 "
                                                         f"'__proto__' 이면 {cont} 의 프로토타입이 입력값으로 바뀐다 "
                                                         f"(JSON.parse 처럼 Object.defineProperty 로 자기 속성으로 쓰거나 "
                                                         f"{key} 를 차단해야 함 · CWE-1321)"}):
                                continue
                            n += 1
                        elif cont in amap and any(f == fscope for f, _x, _l in amap[cont]) and \
                                any(self._PSK_PLAIN.match(x) for f, x, _l in amap[cont] if f == fscope):
                            # 모듈 전역 평범 객체를 함수 안에서 동적 키로 씀 → 고칠 곳은 선언
                            dline = next((l for f, x, l in amap[cont] if f == fscope and self._PSK_PLAIN.match(x)), 0)
                            if not dline:
                                continue
                            lines = self._file_lines(repo, file) or []
                            if not _put({"fid": fscope or fid, "rule": "js-proto-global-state-key", "cat": "PROTO",
                                               "sev": "high", "file": file, "line": dline, "repo": repo,
                                               "args": [{"text": key, "idents": [key], "literal": False,
                                                         "sources": [], "calls": [], "free": [key]}],
                                               "require_source": False, "lib_fallback": True,
                                               "code": (lines[dline - 1].strip()[:200] if 0 < dline <= len(lines) else cont),
                                               "detail": f"모듈 전역 {cont} 가 평범한 객체인데 {fn['name']}() 가 {file}:{line} 에서 "
                                                         f"키 {key} 로 항목을 만든다 — {key} 가 '__proto__' 면 {cont} 의 "
                                                         f"프로토타입이 바뀌어 이후 모든 조회가 오염된 값을 상속한다 "
                                                         f"(선언을 Object.create(null) 로 바꾸거나 키를 차단해야 함 · CWE-1321)"}):
                                continue
                            n += 1
        if n:
            print(f"[graph] 동적 키로 쓰는 상태 컨테이너 {n}개")

    # 빌드 산출물 경로 (압축본은 common.unshipped 가 이미 제외 — 여기는 압축하지 않은 UMD/CJS 빌드)
    _BUNDLE_PATH = re.compile(r"(?i)^(?:dist|build|out|umd|esm|cjs|lib/dist)/|^[\w.-]+\.js$")
    _SRC_PATH = re.compile(r"(?i)^(?:src|lib|packages/[^/]+/(?:src|lib))/")

    def _drop_bundled_dupe_sinks(self) -> None:
        """원본(src/lib)에도 같은 규칙·같은 함수 이름으로 있는 PROTO sink 는 빌드 산출물 쪽을 버린다."""
        src_keys = set()
        for s in self.sinks:
            if s.get("cat") != "PROTO":
                continue
            if self._SRC_PATH.match(s.get("file") or ""):
                fn = self.funcs.get(s.get("fid")) or {}
                src_keys.add((s["repo"], s.get("rule"), fn.get("name") or ""))
        if not src_keys:
            return
        keep, dropped = [], 0
        for s in self.sinks:
            if s.get("cat") == "PROTO" and self._BUNDLE_PATH.match(s.get("file") or ""):
                fn = self.funcs.get(s.get("fid")) or {}
                if (s["repo"], s.get("rule"), fn.get("name") or "") in src_keys:
                    dropped += 1
                    continue
            keep.append(s)
        if dropped:
            self.sinks[:] = keep
            print(f"[graph] 빌드 산출물에 중복된 프로토타입 오염 후보 {dropped}개 제외 (원본 src/lib 쪽만 보고)")

    _PIW_OWNFN = re.compile(r"(?i)ownprop|hasown|isown|ownkey")   # own 속성 확인 도우미 이름

    def _proto_inherited_walk_sinks(self, seen_line: set) -> None:
        """분할한 경로 세그먼트로 o = o[p] 를 걸어 내려가는데 own 속성 확인이 없는 함수.
        차단 목록(__proto__ 등)은 상속 속성 통로를 막지 못한다 (CWE-1321)."""
        n = 0
        for fid, fn in self.funcs.items():
            if fn.get("lang") not in ("javascript", "typescript", "tsx") or fn.get("kind") == "file":
                continue
            if unshipped(fn["file"]) or self._NONPROD_DIR2.search(fn["file"]):
                continue
            body = self._ts_uncast(self._fn_src(fn) or "")
            if ".split(" not in body or "[" not in body:
                continue
            if self._PID_OWN.search(body):
                continue                                   # own 속성 확인이 이미 있다
            # 같은 파일 도우미가 own 속성을 확인하고 그 도우미를 부르면 안전 (apostrophe ownProperty(o, p))
            calls = self._calls_by_caller.get(fid, [])
            if any(self._PIW_OWNFN.search(c.get("name") or "") for c in calls):
                continue
            helpers = {f["name"]: f for f in self.funcs_in_file(fn["repo"], fn["file"])}
            if any(self._PID_OWN.search(self._fn_src(helpers[c["name"]]) or "")
                   for c in calls if c.get("name") in helpers):
                continue
            # 외부에서 받은 경로 문자열을 분할한 변수 (파라미터에서 온 것만)
            params = set(fn.get("params") or [])
            if not params:
                continue
            segs = {v for v in self._assigned_before(body, re.compile(r"\.split\("), allow_eq=True) if v}
            if not segs:
                continue
            # 위험 이름 차단 목록이 있는 함수만 본다 = 작성자가 경로를 신뢰하지 않는데도 상속 속성을 탄 경우.
            # 차단 목록이 아예 없는 경로 걷기는 기존 js-proto-key-assign(경로 걷기 기원)이 담당한다.
            ftext = "\n".join(self._file_lines(fn["repo"], fn["file"]) or [])
            if "__proto__" not in self._pp_guards(body, ftext, fn["repo"]):
                continue
            kv, _enum = self._pp_keyvars(fn, body)
            assigns = fn.get("assigns") or {}
            for v, lst in assigns.items():
                vv = re.sub(r"\s+", "", self._ts_uncast(v))
                if not re.match(r"^[\w$.]+$", vv):
                    continue
                for a in lst:
                    rhs = re.sub(r"\s+", "", self._ts_uncast(a.get("text") or ""))
                    if not rhs.startswith(vv + "["):        # o = o[p] 형태의 하향 이동
                        continue
                    key = rhs[len(vv) + 1:].rsplit("]", 1)[0]
                    if key not in kv and key.split("[")[0] not in segs:
                        continue
                    line = a.get("line") or fn["line"]
                    if (fid, line, "PROTO") in seen_line:
                        continue
                    seen_line.add((fid, line, "PROTO"))
                    lines = self._file_lines(fn["repo"], fn["file"]) or []
                    self.sinks.append({"fid": fid, "rule": "js-proto-inherited-walk", "cat": "PROTO", "sev": "high",
                                       "file": fn["file"], "line": line, "repo": fn["repo"],
                                       "args": [{"text": key, "idents": [key], "literal": False,
                                                 "sources": [], "calls": [], "free": [key]}],
                                       "require_source": False, "lib_fallback": True,
                                       "code": (lines[line - 1].strip()[:200] if 0 < line <= len(lines) else f"{vv} = {rhs}"),
                                       "detail": f"{fn['name']}() 가 분할한 경로 세그먼트 {key} 로 {vv} = {vv}[{key}] 를 걸어 "
                                                 f"내려가는데 own 속성 확인이 없다 — 위험 이름을 차단 목록으로 막아도 "
                                                 f"'toString.call' 처럼 상속 속성을 타면 프로세스가 공유하는 내장 객체"
                                                 f"(Object.prototype 등)에 도달해 덮어쓸 수 있다 "
                                                 f"(Object.hasOwn({vv}, {key}) 확인 필요 · CWE-1321)"})
                    n += 1
                    break
        if n:
            print(f"[graph] 상속 속성까지 걸어 내려가는 경로 탐색 {n}개")

    # 기본값이 있는 옵션 파라미터를 구조분해 → 호출자가 생략하면 프로토타입에서 상속된 값이 실행 옵션이 된다
    # (Silent Spring, USENIX Sec 2023). 기존 proto-gadget 은 '객체 리터럴로 합친 옵션'만 다룬다.
    _PDG_EXEC = ("filename", "runtime", "execArgv", "env", "shell", "execPath", "argv0", "cwd",
                 "module", "script", "command", "entry", "loader")
    _PDG_SAFE = re.compile(r"withNullPrototype|Object\.create\(\s*null\s*\)|hasOwnProperty|Object\.hasOwn\b|"
                           r"__proto__")

    def _proto_destructure_gadget_sinks(self, seen_line: set) -> None:
        n = 0
        for fid, fn in self.funcs.items():
            if fn.get("lang") not in ("javascript", "typescript", "tsx") or fn.get("kind") == "file":
                continue
            if unshipped(fn["file"]) or self._NONPROD_DIR2.search(fn["file"]):
                continue
            body = self._fn_src(fn) or ""
            if "=" not in body or "{" not in body:
                continue
            head = body.split("{", 1)[0]
            if "=" not in head:
                continue                                   # 기본값 있는 파라미터가 없다
            if self._PDG_SAFE.search(body):
                continue
            params = [x for x in (fn.get("params") or []) if x]
            blines = body.split("\n")
            for bi, ln in enumerate(blines):
                # 구조분해 한 줄 찾기: const { a, b } = options   (정규식은 전부 POLY 라 문자열로 훑는다)
                s = ln.strip()
                kw = next((k for k in ("const", "let", "var") if s.startswith(k)), None)
                if not kw:
                    continue
                s2 = s[len(kw):].lstrip()
                if not s2.startswith("{") or "}" not in s2:
                    continue
                inner = s2[1:s2.index("}")]
                rest = s2[s2.index("}") + 1:].lstrip()
                if not rest.startswith("=") or rest.startswith("=="):
                    continue
                src = rest[1:].strip().rstrip(";").strip()
                if src not in params:
                    continue                               # 파라미터를 구조분해한 경우만
                # 그 파라미터에 기본값이 있는가 (헤더에 'src ... =' 가 나오는지 — 문자열 검사)
                hpos = head.find(src)
                if hpos < 0 or "=" not in head[hpos:hpos + 80].split(",")[0]:
                    continue
                names = [x.strip().split(":")[0].strip() for x in inner.split(",")]
                keys = [k for k in names if k in self._PDG_EXEC]
                if not keys:
                    continue
                line = fn["line"] + bi
                if (fid, line, "PROTO") in seen_line:
                    continue
                seen_line.add((fid, line, "PROTO"))
                lines = self._file_lines(fn["repo"], fn["file"]) or []
                self.sinks.append({"fid": fid, "rule": "js-proto-destructure-gadget", "cat": "PROTO", "sev": "high",
                                   "file": fn["file"], "line": line, "repo": fn["repo"], "args": [],
                                   "code": (lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""),
                                   "detail": f"{fn['name']}() 가 기본값 있는 옵션 파라미터 {src} 를 구조분해해 실행 관련 키 "
                                             f"{', '.join(keys)} 를 꺼낸다 — 호출자가 그 키를 생략하면 "
                                             f"Object.prototype 에 오염된 값이 상속돼 그대로 워커·프로세스 실행 옵션이 된다 "
                                             f"(널 프로토타입 객체로 감싸거나 hasOwn 확인 필요)"})
                n += 1
        if n:
            print(f"[graph] 구조분해 프로토타입 오염 가젯 {n}개")

    # 경로 분할기에 위험 키 필터 없음 (CodeQL js/prototype-pollution-utility · 수정 지점 = 분할하는 함수)
    _PPS_WRITE = re.compile(r"^[\w$.]+\[[\w$.]+\]$")

    def _proto_path_splitter_sinks(self, seen_line: set) -> None:
        n = 0
        by_file = defaultdict(list)
        for fid, fn in self.funcs.items():
            if fn.get("lang") in ("javascript", "typescript", "tsx") and fn.get("kind") != "file":
                by_file[(fn["repo"], fn["file"])].append(fid)
        for (repo, file), fids in by_file.items():
            if "/node_modules/" in "/" + file or unshipped(file) or self._NONPROD_DIR2.search(file):
                continue
            ftext = "\n".join(self._file_lines(repo, file) or [])
            if ".split(" not in ftext:
                continue
            # 차단목록 신호는 '인용된' __proto__ 만 본다 (주석의 Array.prototype.includes 나
            # class constructor( 를 _pp_guards 가 차단으로 오인한다)
            if any(q + "__proto__" + q in ftext for q in ("'", '"', "`")):
                continue                                   # 파일 어딘가에 위험 키 차단이 있다
            # 계산된 속성 쓰기의 '키' 를 모아 둔다 (분할 결과가 여기로 흘러야 보고한다)
            wkeys = set()
            for f2 in fids:
                for k in (self.funcs[f2].get("assigns") or {}):
                    m2 = self._PPS_WRITE.match(re.sub(r"\s+", "", self._ts_uncast(k)))
                    if m2:
                        kk = re.sub(r"\s+", "", self._ts_uncast(k))
                        wkeys.add(kk[kk.find("[") + 1:-1])
            if not wkeys:
                continue
            uncast: dict = {}                              # 파일 안 함수 본문 (압축된 묶음 파일은 함수가 수천 개라 매번 만들면 끝나지 않는다)
            lasts = None                                   # 마지막 조각을 꺼내는 줄 [(왼쪽, 오른쪽)]: 같은 까닭으로 파일마다 한 번만 모은다
            def _b3(f3):
                if f3 not in uncast:
                    uncast[f3] = self._ts_uncast(self._fn_src(self.funcs[f3]) or "")
                return uncast[f3]
            for fid in fids:
                fn = self.funcs[fid]
                params = [x for x in (fn.get("params") or []) if x]
                if not params:
                    continue
                body = self._fn_src(fn) or ""
                if "return" not in body or ".split(" not in body:
                    continue
                blines = body.split("\n")
                # 파라미터를 split 해서 돌려주는 줄 (문자열 검사 — 정규식은 역추적 위험)
                for bi, ln in enumerate(blines):
                    if ".split(" not in ln:
                        continue
                    if not any(pv in body for pv in params):
                        break                              # 파라미터를 전혀 쓰지 않는 함수
                    nm = (fn.get("name") or "")
                    if not re.search(r"(?i)path|split|token|seg|key|resolve|parse", nm + " " + ln):
                        continue
                    if not nm or not nm.isidentifier():
                        continue
                    # 같은 파일에서 이 분할기의 결과를 받는 변수들
                    held = set()
                    for f3 in fids:
                        b3 = _b3(f3)
                        if nm + "(" not in b3:
                            continue
                        for k3, lst3 in (self.funcs[f3].get("assigns") or {}).items():
                            if any(nm + "(" in (a3.get("text") or "") for a3 in lst3):
                                held.add(re.sub(r"\s+", "", self._ts_uncast(k3)))
                    if not held:
                        break                              # (함수 이름에만 달린 조건이라 다른 줄을 봐도 같다) 같은 파일에서 결과를 받아 쓰는 곳이 없다
                    # 그 변수에서 꺼낸 값이 쓰기 키인가 (V[i] / V.pop() / V.shift() / for (x of V))
                    # 분할 결과에서 '마지막 세그먼트' 를 꺼낸 변수를 모은다 (중첩 설정 관용구)
                    lastvars = set()
                    if lasts is None:
                        cut = (l3.partition("=") for f3 in fids for l3 in _b3(f3).split("\n"))
                        lasts = [(lhs, rhs) for lhs, _, rhs in cut if any(w in rhs.replace(" ", "") for w in (".pop()", ".shift()", ".at(-1)", "length-1]"))]
                    for lhs, rhs in lasts:
                        if not any(v3 and v3 in rhs for v3 in held):
                            continue
                        tok = lhs.strip()
                        for kw in ("const", "let", "var"):
                            if tok.startswith(kw + " "):
                                tok = tok[len(kw):].strip()
                        tok = tok.split(":")[0].strip()
                        if tok and tok.isidentifier():
                            lastvars.add(tok)
                    if not (lastvars & wkeys):
                        break                              # 마지막 세그먼트가 쓰기 키로 쓰이지 않는다
                    line = (fn.get("line") or 1) + bi
                    if (fid, line, "PROTO") in seen_line:
                        break
                    seen_line.add((fid, line, "PROTO"))
                    lines = self._file_lines(repo, file) or []
                    self.sinks.append({"fid": fid, "rule": "js-proto-unfiltered-path-split", "cat": "PROTO",
                                       "sev": "high", "file": file, "line": line, "repo": repo, "args": [],
                                       "require_source": False, "lib_fallback": True,
                                       "code": (lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ln.strip()[:200]),
                                       "detail": f"{nm}() 가 외부에서 받은 문자열을 경로 세그먼트로 쪼개 돌려주는데 "
                                                 f"'__proto__'·'constructor'·'prototype' 세그먼트를 거부하지 않는다 — "
                                                 f"같은 파일이 그 세그먼트를 계산된 속성 쓰기의 키로 쓰므로 프로토타입에 "
                                                 f"도달한다. 분할하는 이 지점에서 거부하면 모든 사용처가 안전해진다 (CWE-1321)"})
                    n += 1
                    break
        if n:
            print(f"[graph] 위험 키를 거르지 않는 경로 분할기 {n}개")

    # PHP: implode() 로 만든 SQL IN (...) 절 — 원소가 정수 변환·인용을 거치지 않으면 SQLi (CWE-89, 2차 인젝션 포함)
    _PII_SAFE = ("intval", "is_numeric", "quote", "escape", "absint", "(int)", "ctype_digit", "floatval",
                 "array_fill", "placeholder", "'?'", '"?"')

    # 원소 모양을 외부가 정할 수 있는 배열 출처: 텍스트를 풀어서 만든 배열 · 요청 값
    _PII_ORIGIN = ("json_decode(", "unserialize(", "explode(", "$_get", "$_post", "$_request", "$_cookie",
                   "str_getcsv(", "preg_split(", "getparam(", "->input(", "->query(")

    def _php_implode_in_sinks(self, seen_line: set) -> None:
        n = 0
        for fid, fn in self.funcs.items():
            if fn.get("lang") != "php" or unshipped(fn["file"]):
                continue
            body = self._fn_src(fn) or ""
            low = body.lower()
            if "implode(" not in low or " in (" not in low:
                continue
            lines = body.split("\n")
            for i, ln in enumerate(lines):
                l2 = ln.lower()
                k = l2.find("implode(")
                if k < 0 or " in (" not in l2[:k]:
                    continue                               # IN ( 뒤에 implode 가 이어지는 형태만
                inner = ln[k + 8:]
                depth, j = 1, 0
                while j < len(inner) and depth:
                    depth += 1 if inner[j] == "(" else -1 if inner[j] == ")" else 0
                    j += 1
                call = inner[:j]
                if any(s in call.lower() for s in self._PII_SAFE):
                    continue                               # 인라인 변환: implode(',', array_map('intval', $x))
                arg = call.rsplit(",", 1)[-1].strip().rstrip(")").strip()
                origin = any(o in call.lower() for o in self._PII_ORIGIN)
                if arg.startswith("$") and arg[1:].isidentifier():
                    # 같은 함수에서 그 변수가 변환을 거쳐 대입됐는가 / 텍스트를 풀어 만든 배열인가
                    safe = False
                    for l3 in lines:
                        s3 = l3.strip()
                        if not (s3.startswith(arg) and "=" in s3):
                            continue
                        if any(s in s3.lower() for s in self._PII_SAFE):
                            safe = True
                            break
                        if any(o in s3.lower() for o in self._PII_ORIGIN):
                            origin = True
                    if safe:
                        continue
                if not origin:
                    continue                               # 코드가 직접 만든 배열 — 원소 모양을 외부가 정하지 못한다
                line = (fn.get("line") or 1) + i
                if (fid, line, "SQLI") in seen_line:
                    continue
                seen_line.add((fid, line, "SQLI"))
                self.sinks.append({"fid": fid, "rule": "php-implode-in-sqli", "cat": "SQLI", "sev": "high",
                                   "file": fn["file"], "line": line, "repo": fn["repo"], "args": [],
                                   "lib_fallback": True, "code": ln.strip()[:200],
                                   "detail": "배열을 implode() 로 SQL IN (...) 절에 그대로 이어 붙인다 — 원소가 정수 변환·인용을 "
                                             "거치지 않아 원소 하나에 SQL 을 넣을 수 있다. 배열이 저장됐다 나오는 값이면 2차 인젝션 "
                                             "(array_map('intval', …) 또는 자리표시자 바인딩 필요 · CWE-89)"})
                n += 1
        if n:
            print(f"[graph] implode 로 만든 SQL IN 절 {n}개")

    # PHP: 파라미터를 변환 없이 SQL 문자열에 직접 끼움 — 변환/검증으로 보는 표현
    _PSR_SAFE = ("intval(", "(int)", "(float)", "floatval(", "is_numeric(", "ctype_digit(", "ctype_alnum(", "escape(",
                 "quote(", "real_escape_string(", "addslashes(", "in_array(", "preg_match(", "absint(", "filter_var(",
                 "sanitize", "prepare(", "bindparam(", "bindvalue(", "(bool)", "array_key_exists(", "is_int(", "checkdate(",
                 "strtotime(", "date(", "datetime", "preg_replace(", "htmlspecialchars(", "md5(", "sha1(", "hash(")
    # ' where ' 단독은 SQL 이 아닌 영어 문장(예외 메시지)에도 나온다 → 문장 틀이 갖춰진 것만
    _PSR_SQL = (("select ", " from"), ("update ", " set "), ("insert into", ""), ("delete from", ""))
    _PSR_SAFE_TYPES = ("int", "float", "bool", "array", "datetime", "datetimeinterface", "?int", "?float", "?bool")

    def _php_sql_raw_param_sinks(self, seen_line: set) -> None:
        """function f($minDate) { $db->loadAll("… time >= '$minDate' …"); } — 파라미터가 따옴표 안에 그대로 들어간다.
        같은 함수에서 그 파라미터가 정수 변환·이스케이프·허용 목록·정규식 검사를 한 번이라도 거치면 보고하지 않는다."""
        n = 0
        for fid, fn in self.funcs.items():
            if fn.get("lang") != "php" or fn.get("kind") == "file" or unshipped(fn["file"]):
                continue
            params = [q for q in (fn.get("params") or []) if q]
            if not params:
                continue
            body = self._fn_src(fn) or ""
            low = body.lower()
            if not any(a in low and b in low for a, b in self._PSR_SQL):
                continue
            ptypes = {str(k).lstrip("$"): str(v or "").lower() for k, v in (fn.get("param_types") or {}).items()}
            lines = body.split("\n")
            for prm in params:
                name = str(prm).lstrip("$&")
                if not name.isidentifier() or ptypes.get(name, "") in self._PSR_SAFE_TYPES:
                    continue
                var = "$" + name
                forms = ("'" + var + "'", "'{" + var + "}'", "'%" + var + "%'", "'%{" + var + "}%'",
                         "'\" . " + var + " . \"'", "' . " + var + " . '", "'\"." + var + ".\"'", "'." + var + ".'")
                hit = None
                for i, ln in enumerate(lines):
                    if i == 0 or not any(f in ln for f in forms):
                        continue
                    l2 = ln.lower()
                    if not any(a in l2 and b in l2 for a, b in self._PSR_SQL):
                        continue
                    # 값 자리에 들어가야 한다: 바로 앞이 비교 연산자·LIKE·괄호·쉼표 ("Select '$x' from the list" 같은 문장 제외)
                    fm = next(f for f in forms if f in ln)
                    prev = l2[:ln.find(fm)].rstrip(" '" + chr(34) + chr(92))      # 연결형은 SQL 따옴표(')가 앞에 온다
                    if not prev.endswith(("=", ">", "<", "like", "(", ",")):
                        continue
                    hit = (i, ln)
                    break
                if not hit:
                    continue
                # 함수 어디에서든 그 변수가 변환/검증을 거쳤는가 (선언 줄 제외)
                guarded = False
                for ln in lines[1:]:
                    k = ln.find(var)
                    while k >= 0:
                        nxt = ln[k + len(var):k + len(var) + 1]
                        if not (nxt.isalnum() or nxt == "_"):
                            if any(sf in ln.lower() for sf in self._PSR_SAFE):
                                guarded = True
                                break
                        k = ln.find(var, k + 1)
                    if guarded:
                        break
                if guarded:
                    continue
                i, ln = hit
                line = (fn.get("line") or 1) + i
                if (fid, line, "SQLI") in seen_line:
                    continue
                seen_line.add((fid, line, "SQLI"))
                self.sinks.append({"fid": fid, "rule": "php-sql-raw-param", "cat": "SQLI", "sev": "high",
                                   "file": fn["file"], "line": line, "repo": fn["repo"], "lib_fallback": True,
                                   "args": [{"text": var, "idents": [name], "literal": False, "sources": [], "calls": [],
                                             "free": [name]}],
                                   "code": ln.strip()[:200],
                                   "detail": f"파라미터 {var} 가 정수 변환·이스케이프·허용 목록 검사 없이 SQL 문자열의 따옴표 안에 그대로 "
                                             "들어간다 — 호출자가 넘긴 값에 작은따옴표가 있으면 쿼리 구조가 바뀐다 "
                                             "(자리표시자 바인딩 또는 이스케이프 필요 · CWE-89)"})
                n += 1
        if n:
            print(f"[graph] 파라미터를 직접 끼운 SQL 문자열 {n}개")

    def _proto_lookup_target_sinks(self, seen_line: set, looked) -> None:
        """프로토타입 오염 — 조회 결과를 쓰기 대상으로 넘김 (ObjLupAnsys, Li et al. CCS'21 의 객체 조회 모델):
        C 안에서 X[k] (k = 함수 입력에서 나온 값 — 라이브러리에서는 호출자가 준 데이터가 곧 공격자 입력) 를 조회한 결과를
        같은 파일 함수 F 의 i 번째 인자로 넘기고, F 가 그 i 번째 파라미터에 속성을 쓴다 → k='__proto__' 면 X[k] 는 Object.prototype,
        F 의 쓰기가 전역 프로토타입을 오염. X 가 Object.create(null)/Map 이거나 __proto__ 차단이 있으면 제외."""
        by_file = defaultdict(list)
        for fid, fn in self.funcs.items():
            if fn["lang"] in ("javascript", "typescript", "tsx") and fn.get("kind") != "file":
                by_file[(fn["repo"], fn["file"])].append(fid)
        for (repo, file), fids in by_file.items():
            if "/node_modules/" in "/" + file or unshipped(file) or self._NONPROD_DIR2.search(file):
                continue
            # F 이름 → 속성을 쓰는 파라미터 위치 (같은 파일에 이름이 하나뿐인 함수만)
            names = defaultdict(list)
            for fid in fids:
                names[self.funcs[fid]["name"]].append(fid)
            writers = {}
            for nm, lst in names.items():
                if len(lst) != 1 or not nm or not re.match(r"^[\w$]+$", nm):
                    continue
                fn = self.funcs[lst[0]]
                ps = list(fn.get("params") or [])
                keys = [re.sub(r"\s+", "", k) for k in (fn.get("assigns") or {})]
                pos = {i for i, pn in enumerate(ps) if pn and any(k.startswith(pn + "[") or k.startswith(pn + ".") for k in keys)}
                if pos:
                    writers[nm] = (lst[0], pos)
            if not writers:
                continue
            ftext = None
            named, sites, shut = {}, {}, {}                  # 압축한 파일은 함수 수백 개가 같은 긴 줄에 들어 있다: 글 → 그 글에 나오는 이름들 · (줄, 이름) → 부르는 곳마다의 인자들 · 글 → 그 글이 부르는 막아 주는 도우미
            for fid in fids:
                fn = self.funcs[fid]
                body = self._fn_src(fn)
                if body not in named:
                    named[body] = [nm for nm in writers if nm in body]
                if not named[body]:
                    continue
                lines = body.split("\n")
                tainted = set(fn.get("params") or [])
                safe_obj, lk_var = set(), {}
                decls = []
                for ln in lines:
                    d = self._lt_decl(ln)
                    if d:
                        lhs0, rhs = d
                        decls.append((lhs0, rhs, set(self._LT_IDENT.findall(rhs))))
                        if self._LT_SAFE_OBJ.search(rhs):
                            safe_obj.add(lhs0)
                    for f in self._LT_FOROF.finditer(ln):
                        decls.append((f.group(1), f.group(2), {f.group(2).split(".")[0]}))
                if not tainted:
                    continue
                for _ in range(4):
                    before = len(tainted)
                    for lhs, _rhs, toks in decls:
                        if lhs not in tainted and not tainted.isdisjoint(toks):
                            tainted.add(lhs)
                    if len(tainted) == before:
                        break
                for lhs, rhs, _toks in decls:
                    lm = self._lt_lookup(rhs)
                    if lm and lm[1] in tainted and lm[0] != "arguments":
                        lk_var[lhs] = lm
                hit = None
                for li, ln in enumerate(lines):
                    for nm in named[body]:
                        wfid, pos = writers[nm]
                        if wfid == fid and li == 0:
                            continue                       # 선언 줄 (function f(...)) 은 호출이 아님
                        if (ln, nm) not in sites:
                            sites[ln, nm] = [[(i, a, self._lt_lookup(a)) for i, a in enumerate(args) if i in pos] for args in self._calls_in(ln, nm)]
                        for args in sites[ln, nm]:
                            if hit:
                                break
                            for i, a, lm in args:
                                src = lm if lm and lm[1] in tainted else lk_var.get(a)
                                if src and src[0] != "arguments" and src[0].split(".")[-1] not in safe_obj and src[0] not in safe_obj:
                                    hit = (li, nm, wfid, i, src)
                                    break
                    if hit:
                        break
                if not hit:
                    continue
                li, nm, wfid, i, (xobj, kvar) = hit
                if not looked.keyed(fn, kvar):
                    continue
                if ftext is None:
                    ftext = "\n".join(self._file_lines(repo, file))
                G = self._pp_guards(body, ftext, repo) | self._pp_guards(self._fn_src(self.funcs[wfid]), ftext, repo)
                if "__proto__" in G or re.search(r"hasOwnProperty|Object\.hasOwn\b", body):
                    continue
                # 같은 파일 도우미 함수로 감싼 차단 (assertSafeKey(k), hasOwn(obj, k)) — 도우미 본문의 차단을 호출한 쪽 것으로 본다
                if body not in shut:
                    shut[body] = []
                    for hn, hl in names.items():
                        if len(hl) != 1 or hn not in body or not re.search(r"(?<![\w$.])" + re.escape(hn) + r"\s*\(", body):
                            continue
                        hsrc = self._fn_src(self.funcs[hl[0]])
                        if "__proto__" in self._pp_guards(hsrc, ftext, repo) or re.search(r"hasOwnProperty|Object\.hasOwn\b", hsrc):
                            shut[body].append(hn)
                            if len(shut[body]) > 1:          # 둘이면 하나는 이 함수 자신이 아니다
                                break
                if any(hn != fn["name"] for hn in shut[body]):
                    continue
                line = (fn.get("line") or fn.get("start") or 1) + li
                if (fid, line, "PROTO") in seen_line:
                    continue
                seen_line.add((fid, line, "PROTO"))
                self.sinks.append({"fid": fid, "rule": "js-proto-lookup-target", "cat": "PROTO", "sev": "high", "file": fn["file"],
                                   "line": line, "code": lines[li].strip()[:200], "repo": repo,
                                   "args": [{"text": kvar, "idents": [kvar], "literal": False, "sources": [], "calls": [], "free": [kvar]}],
                                   "require_source": False, "lib_fallback": True,
                                   "detail": f"{fn['name']}() 가 입력에서 나온 키 {kvar} 로 {xobj}[{kvar}] 를 조회해 {nm}() 의 {i + 1}번째 인자로 넘김 · "
                                             f"{nm}() 는 그 인자에 속성을 씀 · {kvar}='__proto__' 이면 {xobj}[{kvar}] = Object.prototype → 프로토타입 오염 "
                                             f"(조회 대상을 Object.create(null)/Map 으로 하거나 hasOwnProperty·__proto__ 차단 필요)"})

    _RX_LIT = re.compile(r"""(?:^|[=(,:!&|?;{}\[]|return|\btest\b|\bmatch\b)\s*/((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+)/[dgimsuy]*""")
    _RX_STR = re.compile(r"""(?:new\s+RegExp|re\.(?:compile|match|search|fullmatch|findall|sub|split))\(\s*[rbu]*(['"])((?:\\.|(?!\1).)+)\1""")

    _rx_cache: dict = {}

    def _rx_kind(self, pat: str, flags: str = "") -> dict:
        k = (pat, flags)
        r = self._rx_cache.get(k)
        if r is None:
            r = self._rx_cache[k] = _redos.analyze(pat, flags)
        return r

    def _rx_text_kind(self, text: str, lang: str, full: bool = False):
        """정규식을 담은 코드 조각 (/../g, new RegExp('..'), re.compile(r'..'), '..' 문자열) → 가장 나쁜 판정 (없으면 None).
        full=True: 전체 일치 API (Python re.fullmatch, Java String.matches/Matcher.matches) — 끝 앵커가 암묵적으로 붙음"""
        text = (text or "").strip()
        if lang == "python":
            pats = _redos.extract_py(text)
            m = re.match(r"""^([rRbBuU]{0,2})(['"])(.*)\2$""", text, re.S)
            if not pats and m:
                pats = [(m.group(3) if "r" in m.group(1).lower() else _redos.js_unescape(m.group(3)), "")]
        elif lang == "php":
            pats = _redos.extract_php(text)
        else:
            pats = _redos.extract_js("=" + text)
            m = re.match(r"""^(['"`])(.*)\1$""", text, re.S)
            if not pats and m and "${" not in m.group(2):
                pats = [(_redos.js_unescape(m.group(2)), "")]
        best = None
        for p, f in pats:
            r = self._rx_kind(f"^(?:{p})$" if full else p, f)
            if r["kind"] == "EXP":
                return r
            if r["kind"] == "POLY":
                best = r
        return best

    @staticmethod
    def _rx_detail(r: dict, pat: str) -> str:
        kind = "지수 시간(EXP)" if r["kind"] == "EXP" else "다항 시간(POLY)"
        return (f"ReDoS {kind}: /{pat[:60]}/ — 공격 문자열 '{r.get('prefix', '')[:10]}' + '{r.get('pump', '')[:10]}'×N + "
                f"'{r.get('suffix', '')}' 에서 역추적 폭증 (NFA 모호성 분석)")

    def _regex_literal_sinks(self, seen_line: set) -> None:
        """정규식 리터럴 ReDoS (Glushkov NFA EDA/IDA, analyzer/code/redos.py).
        EXP(지수형): 입력 사용 여부와 무관하게 정의 줄 보고 (CodeQL js/redos 정책).
        POLY(다항형): 같은 줄에서 함수 파라미터에 적용되거나(x.split(/../), /../.test(p)), 정규식 테이블 모듈일 때만."""
        done = set()
        for fn in self.funcs.values():
            if fn["lang"] not in ("javascript", "typescript", "tsx", "python") or (fn["repo"], fn["file"]) in done:
                continue
            done.add((fn["repo"], fn["file"]))
            if "/node_modules/" in "/" + fn["file"] or unshipped(fn["file"]):
                continue
            fs = self.funcs.get(self.file_scope.get((fn["repo"], fn["file"]), ""), fn)
            lines = self._file_lines(fn["repo"], fn["file"])
            spans = sorted(((f["line"], f.get("end_line") or f["line"], f) for f in self.funcs_in_file(fn["repo"], fn["file"])
                            if f.get("kind") != "file"), key=lambda x: x[1] - x[0])
            found = []
            for i, ln in enumerate(lines, 1):
                if len(ln) > 3000:
                    continue
                pats = _redos.extract_py(ln) if fn["lang"] == "python" else _redos.extract_js(ln)
                for p, fl in pats:
                    r = self._rx_kind(p, fl)
                    if r["kind"] in ("EXP", "POLY"):
                        found.append((i, ln, p, r))
            table = len(found) >= 30 and sum(1 for ln in lines if "RegExp(" in ln or re.search(r"[=:]\s*/[^/*]", ln)) >= 0.3 * max(1, len(lines))
            for i, ln, p, r in found:
                if r["kind"] == "POLY" and not table:
                    enc = next((f for a, b, f in spans if a <= i <= b), None)
                    params = set((enc or {}).get("params") or [])
                    m = re.search(r"\.\s*(?:match|matchAll|split|replace|replaceAll|search)\(\s*/", ln)
                    used = ""
                    if m:
                        used = ln[max(0, m.start() - 80):m.start()]          # 적용 대상 식 (x.split / (req.headers[h] || '').split)
                    else:
                        m = re.search(r"/[dgimsuvy]*\s*\.\s*(?:test|exec)\(([^)]*)", ln) or re.search(r"\bre\.\w+\([^,]+,([^)]*)", ln)
                        used = m.group(1) if m else ""
                    words = set(re.findall(r"[A-Za-z_$][\w$]*", used))
                    direct = re.search(r"\b(req|request|ctx|headers|query|body|params|argv|cookies)\b", used)
                    if not (words & params or direct):
                        continue
                    if not direct and enc is not None:
                        # 파라미터에 적용된 다항형: 그 파라미터에 외부 입력이 닿을 때만 보고 (값 추적에 맡긴다)
                        k = (enc["id"], i, "DOS")
                        if k in seen_line or (fs.get("id", fn["id"]), i, "DOS") in seen_line:
                            continue
                        seen_line.add(k)
                        self.sinks.append({"fid": enc["id"], "rule": "redos-poly", "cat": "DOS", "sev": "low",
                                           "file": fn["file"], "line": i, "code": ln.strip()[:200], "repo": fn["repo"],
                                           "args": [{"text": w, "idents": [w], "literal": False, "sources": [], "calls": [],
                                                     "free": [w]} for w in sorted(words & params)[:3]],
                                           "require_source": True, "redos": "POLY", "detail": self._rx_detail(r, p)})
                        continue
                k = (fs.get("id", fn["id"]), i, "DOS")
                if k in seen_line:
                    continue
                seen_line.add(k)
                self.sinks.append({"fid": fs.get("id", fn["id"]), "rule": "redos-pattern", "cat": "DOS",
                                   "sev": "medium" if r["kind"] == "EXP" else "low", "file": fn["file"],
                                   "line": i, "code": ln.strip()[:200], "repo": fn["repo"], "args": [],
                                   "redos": r["kind"], "payload": r.get("prefix", "") + r.get("pump", "") * 20 + r.get("suffix", ""),
                                   "detail": self._rx_detail(r, p)})

    def _hardcoded_cred_args(self, seen_line: set) -> None:
        """비밀번호/키 인자가 문자열 리터럴이거나, 그 변수에 (빈 값 초기화 외에는) 리터럴만 대입됨 → 하드코딩 자격증명/암호 키"""
        for call in self.calls:
            ai = self._CRED_ARG.get(call["name"])
            fn = self.funcs.get(call["caller"])
            if ai is None or not fn or fn["lang"] not in ("java", "kotlin") or len(call["args"]) <= ai:
                continue
            t = (call["args"][ai].get("text") or "").strip()
            t0 = re.sub(r"\.(getBytes|toCharArray|toByteArray)\([^)]*\)$", "", t)
            lit = self._literal_value(fn, t0, call["line"], 0)
            if not lit:
                continue
            k = (fn["id"], call["line"], "CONFIG")
            if k in seen_line:
                continue
            seen_line.add(k)
            key = call["name"] in ("SecretKeySpec", "IvParameterSpec", "PBEKeySpec", "DESKeySpec", "DESedeKeySpec")
            self.sinks.append({"fid": fn["id"], "rule": "java-hardcoded-key" if key else "java-hardcoded-password", "cat": "CONFIG",
                               "sev": "medium", "file": fn["file"], "line": call["line"], "code": call["code"], "repo": fn["repo"],
                               "args": [{"text": call["name"], "idents": [], "literal": True, "sources": [], "calls": [], "free": []}],
                               "require_source": False,
                               "detail": f"{call['name']}() 의 {'암호 키' if key else '비밀번호'} 인자가 하드코딩된 값 {lit[:30]}"})

    def _android_res_url_sinks(self, seen_line: set) -> None:
        """Android: loadUrl(getString(R.string.x)) / URL(getString(R.string.x)) 의 리소스 값이 http:// → 평문 통신"""
        res = {}
        for call in self.calls:
            if call["name"] not in ("loadUrl", "URL", "openConnection", "HttpGet", "HttpPost", "url", "get", "newCall"):
                continue
            t = " ".join(a.get("text", "") for a in call["args"][:2])
            m = re.search(r"R\.string\.(\w+)", t)
            if not m:
                continue
            fn = self.funcs.get(call["caller"])
            if not fn:
                continue
            if fn["repo"] not in res:
                vals = {}
                for p in sorted((self.root / fn["repo"]).glob("**/res/values*/strings.xml"))[:20]:
                    try:
                        for k, v in re.findall(r"<string\s+name=\"(\w+)\"[^>]*>([^<]*)</string>", read_source(p)):
                            vals.setdefault(k, v)
                    except OSError:
                        pass
                res[fn["repo"]] = vals
            v = res[fn["repo"]].get(m.group(1), "")
            if not re.match(r"(?i)http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2)", v):
                continue
            k = (fn["id"], call["line"], "CONFIG")
            if k in seen_line:
                continue
            seen_line.add(k)
            self.sinks.append({"fid": fn["id"], "rule": "android-res-cleartext-url", "cat": "CONFIG", "sev": "medium",
                               "file": fn["file"], "line": call["line"], "code": call["code"], "repo": fn["repo"],
                               "args": [{"text": call["name"], "idents": [], "literal": True, "sources": [], "calls": [], "free": []}],
                               "require_source": False, "detail": f"R.string.{m.group(1)} = {v[:80]} (평문 HTTP)"})

    def _entity_parser_sinks(self, seen_line: set) -> None:
        """XML 외부 엔티티(<!ENTITY ... SYSTEM)를 직접 해석해 파일/URL 을 읽는 함수 → 그 함수를 부르는 곳이 XXE sink"""
        targets = {}
        for fid, fn in self.funcs.items():
            if fn.get("kind") == "file" or fn["lang"] not in ("javascript", "typescript", "tsx", "python", "php"):
                continue
            if "/node_modules/" in "/" + fn["file"] or "/vendor/" in "/" + fn["file"]:
                continue
            if not any("ENTITY" in ln for ln in self._file_lines(fn["repo"], fn["file"])):
                continue
            body = self._fn_src(fn)
            if "ENTITY" in body and re.search(r"readFileSync|readFile\(|fs\.read|open\(|fopen|file_get_contents|fetch\(|urlopen|requests\.get", body):
                targets[(fn["repo"], fn["name"])] = fn
        if not targets:
            return
        for call in self.calls:
            caller = self.funcs.get(call["caller"])
            if not caller or not call["args"]:
                continue
            t = targets.get((caller["repo"], call["name"]))
            if not t or t["id"] == caller["id"] or S.family(t["lang"]) != S.family(caller["lang"]):
                continue
            k = (caller["id"], call["line"], "XXE")
            if k in seen_line:
                continue
            seen_line.add(k)
            self.sinks.append({"fid": caller["id"], "rule": "xml-entity-resolver", "cat": "XXE", "sev": "high",
                               "file": caller["file"], "line": call["line"], "code": call["code"], "repo": caller["repo"],
                               "args": [call["args"][0]], "require_source": True,
                               "detail": f"{call['name']}() 가 외부 엔티티를 직접 해석 ({t['file']}:{t['line']})"})

    def _kt_literal_compare(self, seen_line: set) -> None:
        """Kotlin/Swift: 화면 입력값(EditText.text 등)을 문자열 리터럴과 == 비교 → 하드코딩된 비밀번호/플래그"""
        for fid, fn in self.funcs.items():
            if fn["lang"] not in ("kotlin", "swift") or fn.get("kind") == "file":
                continue
            ins = [k for k, lst in (fn.get("assigns") or {}).items()
                   if any(re.search(r"\.text\b|getText\(\)|\.text\?|textField|editText", x.get("text", "")) for x in lst)]
            if not ins:
                continue
            body = self._fn_src(fn)
            for i, ln in enumerate(body.split("\n")):
                m = re.search(r"\b(" + "|".join(re.escape(v) for v in ins) + r")\s*==\s*\"([^\"]{4,})\"", ln)
                if not m:
                    continue
                line = fn["line"] + i
                k = (fid, line, "CONFIG")
                if k in seen_line:
                    continue
                seen_line.add(k)
                self.sinks.append({"fid": fid, "rule": "mobile-hardcoded-compare", "cat": "CONFIG", "sev": "medium",
                                   "file": fn["file"], "line": line, "code": ln.strip()[:200], "repo": fn["repo"],
                                   "args": [{"text": m.group(1), "idents": [m.group(1)], "literal": False, "sources": [],
                                             "calls": [], "free": [m.group(1)]}], "require_source": False,
                                   "detail": "입력값을 하드코딩 문자열과 비교 (앱 내부에 비밀값 노출)"})

    def _extra_sinks(self, seen_line: set) -> None:
        """규칙 테이블로 표현하기 어려운 sink:
        - 직접 만든 재귀 merge/extend 함수 (for-in + target[key] = ..., __proto__ 차단 없음) 호출 → 프로토타입 오염
        - 중첩 수량자 정규식 리터럴 (catastrophic backtracking) → ReDoS
        - Jackson @JsonTypeInfo(use = Id.CLASS / MINIMAL_CLASS) → 다형 역직렬화"""
        self._entity_parser_sinks(seen_line)
        self._android_res_url_sinks(seen_line)
        self._hardcoded_cred_args(seen_line)
        looked = protos.Looked(self)
        self._proto_assign_sinks(seen_line, looked)
        self._proto_lookup_target_sinks(seen_line, looked)
        self._proto_nested_assign_sinks(seen_line, looked)
        self._proto_inherited_descend_sinks(seen_line)
        self._proto_lens_pair_sinks(seen_line)
        self._proto_inherited_walk_sinks(seen_line)
        self._proto_destructure_gadget_sinks(seen_line)
        self._proto_path_splitter_sinks(seen_line)
        self._proto_state_key_sinks(seen_line)
        self._drop_bundled_dupe_sinks()
        self._regex_literal_sinks(seen_line)
        self._php_view_var_sinks(seen_line)
        self._kt_literal_compare(seen_line)
        self._php_implode_in_sinks(seen_line)
        self._php_sql_raw_param_sinks(seen_line)
        # obj[key] = v 규칙 sink: 같은 함수가 __proto__ 와 constructor 를 모두 차단하면 (CodeQL DenyListEqualityGuard) 제외
        gcache: dict = {}
        keep = []
        for s in self.sinks:
            fn = self.funcs.get(s.get("fid")) if s.get("rule") == "js-proto-assign" else None
            if fn:
                if fn["id"] not in gcache:
                    gcache[fn["id"]] = self._pp_guards(self._fn_src(fn), "\n".join(self._file_lines(fn["repo"], fn["file"])), fn["repo"])
                if {"__proto__", "constructor"} <= gcache[fn["id"]]:
                    continue
                if looked.bare(fn, s["detail"].split(".=[]()")[0], s.get("code") or ""):
                    self.dropped.append(self._drop_rec(s, "sink", "원형이 없는 객체(Object.create(null))에 담는다"))
                    continue
                if self._one_level(looked, fn, s):
                    s["one_level"] = True
            keep.append(s)
        self.sinks[:] = keep
        merge_fns = {}
        for fid, fn in self.funcs.items():
            if fn["lang"] not in ("typescript", "tsx", "javascript") or fn["kind"] == "file":
                continue
            asg = fn.get("assigns") or {}
            keyed = [t for t in ("".join(self._ts_uncast(k).split()) for k in asg if "[" in k) if re.match(r"^[\w$.]+\[[\w$.]+\]$", t)]
            if not any(looked.write(fn, k.split("[")[0]) for k in keyed):
                continue                                           # const out = {}; out[k] = v: 새로 만든 표에 담는다
            calls = self._calls_by_caller.get(fid, [])
            recursive = any(protos.again(fn, c) for c in calls)
            guard = any(re.search(r"__proto__|constructor|prototype|hasOwnProperty|Object\.create\(null\)", a.get("text", ""))
                        for v in asg.values() for a in v) or any("__proto__" in c["code"] for c in calls) or \
                                bool(re.search(r"__proto__|['\"]constructor['\"]|['\"]prototype['\"]", self._fn_src(fn)))      # if (key !== '__proto__') 조건 검사
            if not guard:       # 모듈 상수 차단 집합: const FORBIDDEN = new Set(['__proto__', ...]); if (FORBIDDEN.has(key)) continue
                guard = "__proto__" in self._pp_guards(self._fn_src(fn), "\n".join(self._file_lines(fn["repo"], fn["file"])), fn["repo"])
            looped = any(re.search(r"(for\s*\(|forEach|Object\.(keys|entries))", c["code"]) for c in calls) or \
                any(v for v in asg if v not in keyed and not v.startswith("<"))
            # 병합 성격: 자기 자신을 다시 부르거나, 동적 키가 '원본의 키를 도는 반복 변수' 여야 한다.
            # (동적 키 대입 + 아무 지역 변수만으로 병합 함수로 보면 handler()/load()/validate() 호출까지 걸린다)
            if looped and not recursive and not guard:
                looped = self._key_is_loop_var(self._fn_src(fn) or "", keyed)
            if (recursive or looped) and not guard:
                merge_fns[(fn["repo"], fn["name"])] = fid
        resolved = defaultdict(set)              # 호출 번호 → 해석된 대상 함수
        if merge_fns:
            for e in self.edges:
                if e.get("type") == "call" and e.get("call_idx") is not None:
                    resolved[e["call_idx"]].add(e["dst"])
        for cidx, call in enumerate(self.calls):
            fn = self.funcs.get(call["caller"])
            if not fn:
                continue
            if fn["lang"] in ("typescript", "tsx", "javascript") and (fn["repo"], call["name"]) in merge_fns and \
                    merge_fns[(fn["repo"], call["name"])] != fn["id"]:
                hits = [i for i, a in enumerate(call["args"]) if not a["literal"]]
                # 이름이 같다고 그 병합 함수를 부르는 것이 아니다: JSON.stringify(x) · stmt.run(id) · asn1.create(...) 가
                # 저장소 어딘가의 stringify()/run()/create() 로 묶였다. 호출이 다른 함수로 해석됐거나,
                # 해석되지 않았는데 수신자가 있으면 (어느 객체의 메서드인지 모름) 병합 함수 호출로 보지 않는다.
                tg = resolved.get(cidx)
                if (tg and merge_fns[(fn["repo"], call["name"])] not in tg) or (not tg and call.get("recv")) or \
                        (call.get("recv") or "") in self._JS_GLOBAL_NS:
                    hits = []
                # 이름만 같은 내장 메서드 호출 (cache.set(k, v) · xs.sort() · re.exec(s)) 은 저장소의 병합 함수 set()/sort() 가 아니다
                if call.get("recv") and call["name"] in self._BUILTIN_METHOD_NAMES and \
                        not self.funcs[merge_fns[(fn["repo"], call["name"])]].get("cls"):
                    hits = []
                if hits and (fn["id"], call["line"], "PROTO") not in seen_line:
                    seen_line.add((fn["id"], call["line"], "PROTO"))
                    self.sinks.append({"fid": fn["id"], "rule": "js-proto-merge", "cat": "PROTO", "sev": "high", "file": fn["file"],
                                       "line": call["line"], "code": call["code"], "repo": fn["repo"],
                                       "args": [call["args"][i] for i in hits], "require_source": True,
                                       "detail": f"{call['name']}() = 재귀 병합 함수 (__proto__/constructor 차단 없음) "
                                                 f"[{self.funcs[merge_fns[(fn['repo'], call['name'])]]['file']}]"})
            if call["name"] in ("test", "exec", "match", "search", "fullmatch", "matches") and call.get("recv") and \
                    re.match(r"^\w+$", call["recv"]) and call["args"] and not call["args"][0]["literal"]:
                rv = [x.get("text", "") for x in (fn.get("assigns") or {}).get(call["recv"], [])[:2]]
                if not rv:                                  # 모듈 상수 정규식: const EMAIL_RE = /.../
                    fs = self.funcs.get(self.file_scope.get((fn["repo"], fn["file"]), ""), {})
                    rv = [x.get("text", "") for x in (fs.get("assigns") or {}).get(call["recv"], [])[:1]]
                rk = self._rx_text_kind(rv[0], fn["lang"], full=call["name"] in ("fullmatch", "matches")) if rv else None
                if rk and (fn["id"], call["line"], "DOS") not in seen_line:
                    seen_line.add((fn["id"], call["line"], "DOS"))
                    _poly = rk["kind"] != "EXP"         # 다항형은 매칭 대상(인자 0)에 외부 입력이 닿을 때만
                    self.sinks.append({"fid": fn["id"], "rule": "redos-poly" if _poly else "redos-pattern", "cat": "DOS",
                                       "sev": "low" if _poly else "medium",
                                       "file": fn["file"], "line": call["line"], "code": call["code"], "repo": fn["repo"],
                                       "args": [call["args"][0]] if _poly else [], "require_source": _poly,
                                       "redos": rk["kind"], "detail": self._rx_detail(rk, f"{call['recv']} = {rv[0][:50]}")})
            if call["name"] in ("compile", "RegExp", "matches", "match", "search", "test", "preg_match", "fullmatch") and call["args"]:
                a0 = call["args"][0]
                if re.match(r"^[A-Za-z_]\w*$", a0.get("text", "")):
                    fs = self.funcs.get(self.file_scope.get((fn["repo"], fn["file"]), ""), {})
                    cv = [x.get("text", "") for x in ((fn.get("assigns") or {}).get(a0["text"]) or
                                                      (fs.get("assigns") or {}).get(a0["text"]) or [])[:1]]
                    if cv and re.match(r"""^[rbuRBU]*['"/`]""", cv[0]) and len(call["args"]) > 1 and not call["args"][1]["literal"]:
                        a0 = {**a0, "literal": True, "text": cv[0]}
                rk = self._rx_text_kind(a0["text"], fn["lang"], full=call["name"] in ("fullmatch", "matches")) if a0["literal"] else None
                _poly = bool(rk) and rk["kind"] != "EXP"
                _inp = [a for a in call["args"][1:] if not a.get("literal")][:1]      # 매칭 대상 (re.search(pat, x) 의 x)
                if _poly and not _inp:
                    rk = None                            # 입력 없는 compile()/RegExp() 의 다항형 — 쓰는 지점에서 판정
                if rk and (fn["id"], call["line"], "DOS") not in seen_line:
                    seen_line.add((fn["id"], call["line"], "DOS"))
                    self.sinks.append({"fid": fn["id"], "rule": "redos-poly" if _poly else "redos-pattern", "cat": "DOS",
                                       "sev": "low" if _poly else "medium",
                                       "file": fn["file"], "line": call["line"], "code": call["code"], "repo": fn["repo"],
                                       "args": _inp if _poly else [], "require_source": _poly,
                                       "redos": rk["kind"], "detail": self._rx_detail(rk, a0["text"][:60])})
        for lst in self.classes.values():
            for c in lst:
                for where, annos in [("클래스", c["annotations"])] + [(f"필드 {k}", v) for k, v in (c.get("field_annos") or {}).items()]:
                    for a in annos:
                        txt = " ".join(map(str, a.get("args", []))) + " " + " ".join(map(str, (a.get("kv") or {}).values()))
                        if a.get("name") == "JsonTypeInfo" and re.search(r"Id\.(CLASS|MINIMAL_CLASS)", txt):
                            mid = c["methods"][0] if c["methods"] else self.file_scope.get((c["repo"], c["file"]))
                            if not mid:
                                continue
                            self.sinks.append({"fid": mid, "rule": "java-jackson-typeinfo", "cat": "DESER", "sev": "high",
                                               "file": c["file"], "line": a["line"], "code": f"@JsonTypeInfo({txt.strip()[:80]})",
                                               "repo": c["repo"], "args": [],
                                               "detail": f"{c['name']} {where}: 클래스 이름으로 역직렬화 대상 결정 (가젯 체인 위험)"})

    _REDIRECT_RET = re.compile(r"""^\s*["']redirect:[^"']*["']\s*\+|^\s*["']forward:[^"']*["']\s*\+|"""
                               r"""^\s*"(redirect|forward):[^"]*\$\{?[A-Za-z_]""")      # Kotlin "redirect:$next"
    _HTML_RET = re.compile(r"""["'`][^"'`]*<[a-zA-Z/!][^"'`]*["'`]""")

    _PY_NON_HTML_RET = re.compile(r"^\s*(?:\w+\.)*(jsonify|json\.|JSONResponse|JsonResponse|redirect|send_file|send_from_directory|render_template\(\s*['\"]|"
                                  r"Response\(.*mimetype\s*=\s*['\"](?!text/html)|abort|HttpResponseRedirect|FileResponse|\{|\[|None\b|True\b|False\b|\d)")
    _flask_cache: dict = {}

    _DB_RESULT = re.compile(r"\b(execute|executemany|query|fetch\w*|scalars?|scalar_one\w*|first|one|all|objects|select|"
                            r"find\w*|get_or_404|filter\w*|aggregate|read_sql\w*|cursor)\s*\(")

    _PY_HOOK_PREFIX = ("get_", "has_", "is_", "check_", "test_func")

    def _py_not_body(self, fn: dict, text: str, line: int, depth: int = 0) -> bool:
        """반환값이 HTML 응답 본문이 아님이 코드로 확인되는가 (문자열 로직).
        - 클래스 뷰의 보조 메서드(get_context_data / get_queryset / has_permission …)의 반환값은 응답이 아니다
        - JSON·평문으로 형식을 못 박은 응답, jsonify 로 만든 응답
        - 저장소 안 함수의 결과를 그대로 넘기는데, 그 함수의 모든 반환이 위에 해당한다 (err = _require_admin(); return err)"""
        if depth == 0 and fn.get("cls") and fn["name"].startswith(self._PY_HOOK_PREFIX):
            return True
        t = " ".join((text or "").split())
        if self._PY_NON_HTML_RET.match(t) or t.startswith(("super(", "get_object_or_404(")):
            return True
        if t.startswith("Response(") and outputs.as_json(self, fn):
            return True
        for key in ("content_type=", "mimetype=", "content_type =", "mimetype ="):
            i = t.find(key)
            if i >= 0:
                v = t[i + len(key):].lstrip(" '\"")
                if v.startswith(("application/json", "text/plain", "text/csv", "application/octet-stream")):
                    return True
        if "lambda: jsonify(" in t or "lambda: (jsonify(" in t:
            return True
        if depth >= 3:
            return False
        if t.isidentifier():
            asg = [x for x in (fn.get("assigns") or {}).get(t, []) if x.get("line", 0) <= line and (x.get("text") or "").strip() != t]
            return bool(asg) and all(self._py_not_body(fn, x.get("text") or "", x.get("line", 0), depth + 1) for x in asg)
        head = t.split("(", 1)[0]
        if "(" in t and head.isidentifier():
            ids = self.by_name.get((fn["repo"], head), [])
            same = [i for i in ids if self.funcs[i]["file"] == fn["file"]]
            ids = same or ids
            if len(ids) == 1 and ids[0] != fn["id"]:
                g = self.funcs[ids[0]]
                rets = (g.get("assigns") or {}).get("<return>", [])
                return bool(rets) and all(self._py_not_body(g, x.get("text") or "", x.get("line", 0), depth + 1) for x in rets)
        return False

    @staticmethod
    def _py_template_ret(text: str) -> bool:
        """템플릿 렌더링 결과나 부모 뷰의 응답을 그대로 반환: render(request, "t.html", ctx) / TemplateResponse(…) /
        self.render_to_response(…) / super().get(…). 템플릿은 자동 이스케이프되고 (|safe 는 템플릿 규칙이 본다),
        부모 뷰 위임은 이 함수가 본문을 만들지 않는다."""
        t = text.lstrip()
        if t.startswith("await "):
            t = t[6:].lstrip()
        if t.startswith("super()."):
            return True
        head = t.split("(", 1)[0]
        return "(" in t and head.rsplit(".", 1)[-1] in ("render", "TemplateResponse", "render_to_response", "render_to_string")

    def _from_db(self, fn: dict, text: str) -> bool:
        """반환값이 DB 조회 결과에서 온 값인지 (반사형 XSS 가 아닌 저장 데이터 출력 → 반환값 sink 에서 제외)"""
        if self._DB_RESULT.search(text):
            return True
        for v in re.findall(r"[A-Za-z_]\w*", text)[:6]:
            for a in (fn.get("assigns") or {}).get(v, [])[:4]:
                if self._DB_RESULT.search(a.get("text", "")):
                    return True
        return False

    _MAKE_RESP = re.compile(r"^\s*(?:flask\.)?(make_response|Response|HttpResponse)\(\s*\(?\s*(.*)$", re.S)

    def _py_response_body(self, fn: dict, text: str, ret_line: int):
        """return v 이고 v = make_response((본문, 헤더)) / Response(본문, headers=..) 이면 본문 식만 sink 로.
        반환: None(해당 없음) / False(본문 상수) / (arg, line, code)"""
        v = text.strip()
        if not re.match(r"^[A-Za-z_]\w*$", v):
            return None
        asg = [x for x in (fn.get("assigns") or {}).get(v, []) if x.get("line", 0) <= ret_line]
        if not asg:
            return None
        last = max(asg, key=lambda x: x.get("line", 0))
        m = self._MAKE_RESP.match(last.get("text", ""))
        if not m:
            return None
        inner = m.group(2)
        depth, body = 0, ""
        for ch in inner:                       # 첫 번째 인자(튜플이면 첫 원소)만
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif ch == "," and depth == 0:
                break
            body += ch
        body = body.strip()
        if not body or re.match(r"""^[rbuRBU]?['"].*['"]$""", body, re.S) and "{" not in body:
            return False
        ids = [i for i in last.get("idents", []) if re.search(r"(?<![\w.])" + re.escape(i) + r"\b", body)]
        if not ids:
            return False
        arg = {"text": body, "idents": ids, "sources": [x for x in last.get("sources", []) if x in body], "literal": False,
               "calls": [], "free": ids, "line": last["line"]}
        return arg, last["line"], last.get("text", "")[:200]

    def _flask_like(self, fn: dict) -> bool:
        k = (fn["repo"], fn["file"])
        if k not in self._flask_cache:
            try:
                txt = read_source(self.root / fn["repo"] / fn["file"])[:20000]
            except OSError:
                txt = ""
            self._flask_cache[k] = bool(re.search(r"(?m)^\s*(from\s+flask\b|import\s+flask\b|from\s+django\.http\s+import)", txt))
        e = self.entries.get(fn["id"]) or {}
        return self._flask_cache[k] and e.get("framework") not in ("drf", "fastapi")

    def _guard_applies(self, fn: dict, call: dict, pat: str, text: str) -> bool:
        """unless_file 가드가 이 호출을 막는가. 가드 문구가 같은 sink 를 따로 부르는 다른 함수(안전한 형제 핸들러)
        안에만 있으면 이 함수는 막지 않는다. 생성자/필드/헬퍼 등에 있으면 파일 전체 설정으로 본다."""
        if fn.get("kind") == "file" or not fn.get("end_line"):
            return True
        idx = getattr(self, "_file_fns", None)
        if idx is None:
            idx = self._file_fns = defaultdict(list)
            for f in self.funcs.values():
                if f.get("kind") != "file" and f.get("end_line"):
                    idx[(f["repo"], f["file"])].append(f)
        lines = text.split("\n")
        pos = [text.count("\n", 0, m.start()) + 1 for m in re.finditer(pat, text)]
        sib = idx.get((fn["repo"], fn["file"]), [])
        for ln in pos:
            if 0 < ln <= len(lines) and re.match(r"^\s*(import|using|from|require|use|#include|package)\b", lines[ln - 1]):
                continue                         # import javax.xml.XMLConstants; 같은 선언은 설정이 아니다
            if fn["line"] <= ln <= fn["end_line"]:
                return True
            owners = [f for f in sib if f["line"] <= ln <= f["end_line"]]
            owner = min(owners, key=lambda f: f["end_line"] - f["line"]) if owners else None
            if owner is None:
                return True                      # 필드/정적 블록 등 함수 밖 설정
            if owner["id"] in self.entries:
                continue                         # 다른 요청 핸들러 안의 설정 (안전한 버전의 형제 핸들러)
            if not any(c["name"] == call["name"] for c in self._calls_by_caller.get(owner["id"], [])):
                return True                      # 헬퍼/팩토리에서 설정 (이 호출도 그 설정을 쓸 수 있음)
        del lines
        return False

    def _repo_build_match(self, repo: str, file: str, pat: str) -> bool:
        """이 파일의 서비스가 쓰는 라이브러리·버전인가. 파일이 든 모듈부터 맨 위까지의 빌드 파일을 보고,
        맨 위에도 빌드 파일이 있으면(모듈이 여럿인 한 서비스) 바로 아래 모듈들의 것도 함께 본다"""
        cache = self.__dict__.setdefault("_build_txt", {})
        mod = services(self).near(repo, file)
        if (repo, mod) not in cache:
            rp, txt = self.root / repo, []
            names = ("pom.xml", "build.gradle", "build.gradle.kts", "gradle/libs.versions.toml")
            dirs = [rp / mod, *(rp / x for x in Path(mod).parents)] if mod else [rp]
            if not mod or any((rp / n).is_file() for n in names[:3]):
                dirs += [p.parent for n in names[:3] for p in sorted(rp.glob("*/" + n))[:20]]
            for p in dict.fromkeys(d / n for d in dirs for n in names):
                try:
                    txt.append(read_source(p)[:400000])
                except OSError:
                    pass
            cache[(repo, mod)] = "\n".join(txt)
        return bool(re.search(pat, cache[(repo, mod)]))

    def _dyn_call_sinks(self, seen_line: set) -> None:
        """부를 함수를 보낸 이름으로 고르는 자리 (dyncalls.py)"""
        got, cut = DynCalls(self).sinks(seen_line)
        self.sinks += got
        self.dropped += [self._drop_rec(s, "sink", why) for s, why in cut]

    def _return_sinks(self, seen_line: set) -> None:
        """반환값 sink: Spring "redirect:"+x / 뷰 이름 조립, HTML 문자열을 직접 반환하는 핸들러 (XSS)"""
        for fid, e in self.entries.items():
            fn = self.funcs.get(fid)
            if not fn:
                continue
            for a in fn.get("assigns", {}).get("<return>", []):
                text = a.get("text", "")
                if not a.get("idents") and not a.get("sources"):
                    continue
                cat = rule = ""
                if fn["lang"] in ("java", "kotlin") and self._REDIRECT_RET.match(text):
                    cat, rule, sev = "REDIRECT", "java-return-redirect", "medium"
                elif fn["lang"] in ("java", "kotlin") and re.match(r"""^\s*["'][\w/\-]*/?["']\s*\+\s*\w""", text) and \
                        not self._HTML_RET.search(text) and not any(x.get("name") == "ResponseBody" for x in fn["annotations"]):
                    cat, rule, sev = "SSTI", "java-view-name", "medium"
                elif self._HTML_RET.search(text) and outputs.joined(text, fn["lang"]) and fn["lang"] not in ("ruby", "php") and outputs.goes_out(self, fn, e):
                    cat, rule, sev = "XSS", f"{S.family(fn['lang'])}-return-html", "medium"
                elif fn["lang"] in ("java", "kotlin") and self._returns_string(fn) and \
                        re.match(r"^\s*[\w.$]+(?:\s*\+\s*[\w.$\"'()]+(?: +[\w.$\"'()]+)*)*\s*$", text) and a.get("idents") and \
                        not re.search(r"(javaClass|::class|getClass\(\))\.\w+(\(\))?\s*$|\.(nodeName|tagName|localName|"
                                      r"getNodeName\(\)|getTagName\(\)|getLocalName\(\))\s*$", text) and \
                        self._java_body_handler(fn):
                    cat, rule, sev = "XSS", "java-return-param", "medium"
                elif fn["lang"] == "python" and self._flask_like(fn) and not self._PY_NON_HTML_RET.match(text) and \
                        not self._py_template_ret(text) and not self._from_db(fn, text):
                    # Flask/Django: 핸들러가 돌려준 문자열은 text/html 응답 본문 → 외부 값이 이스케이프 없이 들어가면 XSS
                    cat, rule, sev = "XSS", "py-return-body", "medium"
                if not cat or (fid, a["line"], cat) in seen_line:
                    continue
                arg = {**a, "literal": False}
                sline, scode = a["line"], text[:200]
                if rule == "py-return-body":
                    if self._py_not_body(fn, text, a["line"]):
                        continue
                    pm = re.match(r"^\s*(\w+)\(\s*\)\s*$", text)
                    if pm and any(f2 in self.entries for f2 in self.by_name.get((fn["repo"], pm.group(1)), [])):
                        continue                  # 다른 핸들러 결과를 그대로 반환 (그 핸들러에서 판정)
                    body = self._py_response_body(fn, text, a["line"])
                    if body is not None:
                        if body is False:
                            continue              # 본문이 상수 (외부 값은 헤더/쿠키 등으로만 감)
                        arg, sline, scode = body
                seen_line.add((fid, a["line"], cat))
                self.sinks.append({"fid": fid, "rule": rule, "cat": cat, "sev": sev, "file": fn["file"], "line": sline,
                                   "code": scode, "repo": fn["repo"], "args": [arg], "require_source": cat == "XSS",
                                   "detail": f"반환값 {text[:80]}"})

    def _returns_string(self, fn: dict) -> bool:
        if (fn.get("ret") or "") in ("String", "String?", "CharSequence"):
            return True
        head = "\n".join(self._fn_src(fn).split("\n")[:12])
        return bool(re.search(r"\b(String|CharSequence)\s+" + re.escape(fn["name"]) + r"\s*\(", head) or
                    re.search(r"fun\s+" + re.escape(fn["name"]) + r"\s*\([^)]*\)\s*:\s*String\b", head))

    def _java_body_handler(self, fn: dict) -> bool:
        """응답 본문으로 문자열을 쓰는 Spring 핸들러 (@ResponseBody 또는 @RestController), JSON/텍스트 전용 produces 제외"""
        annos = fn.get("annotations") or []
        txt = " ".join(str(x.get("args") or "") + str(x.get("kv") or "") for x in annos)
        if re.search(r"(?i)json|text/plain|application/xml", txt):
            return False
        if any(x.get("name") == "ResponseBody" for x in annos):
            return True
        return any("@RestController" in ln for ln in self._file_lines(fn["repo"], fn["file"]))

    def _php_include_inline(self) -> None:
        """PHP: include/require 한 파일의 최상위 대입을 포함한 쪽 파일 최상위로 합친다
        (DVWA 처럼 source/low.php 에서 $file = $_GET[..] 하고 index.php 에서 include($file) 하는 구조).
        경로에 변수가 있으면({$level}.php) 같은 폴더의 해당 패턴 파일 전부를 합친다. 어느 파일인지는 includes.py 가 정한다"""
        tops = {(f["repo"], f["file"]): f for f in self.funcs.values() if f["kind"] == "file" and f["lang"] == "php"}
        files_by_repo = defaultdict(list)
        for (r, f) in tops:
            files_by_repo[r].append(f)
        found = {r: Includes(fs) for r, fs in files_by_repo.items()}
        n = 0
        for c in self.calls:
            if c["name"] not in ("include", "require", "include_once", "require_once") or not c["args"]:
                continue
            fn = self.funcs.get(c["caller"])
            if not fn or fn["lang"] != "php" or fn["kind"] != "file":
                continue
            for other in found[fn["repo"]].of(fn["file"], c["args"][0].get("text", "")):
                if other == fn["file"]:
                    continue
                src = tops[(fn["repo"], other)]
                if fn["file"] not in src.setdefault("brought_by", []):
                    src["brought_by"].append(fn["file"])
                for var, lst in (src.get("assigns") or {}).items():
                    if var.startswith("<"):
                        continue
                    for a in lst[:20]:
                        fn["assigns"].setdefault(var, []).append({**{k: v for k, v in a.items() if k not in ("off", "on", "offs")}, "line": min(a.get("line", 1), c["line"] - 1) or 1,
                                                                   "acc": True, "late": 1, "from_include": other, "orig_line": a.get("line")})
                n += 1
        if n:
            print(f"[graph] PHP include 로 이어지는 파일 {n}건의 변수를 포함한 파일에 연결")

    _SQL_WRITE = re.compile(r"(?i)\b(?:INSERT\s+(?:IGNORE\s+)?INTO|REPLACE\s+INTO|UPDATE)\s+[`\"\[]?(\w+)[`\"\]]?")
    _SQL_READ = re.compile(r"(?i)\bSELECT\b[\s\S]{0,300}?\bFROM\s+[`\"\[]?(\w+)")
    _HTML_ESC = re.compile(r"(?i)htmlspecialchars|htmlentities|escape|encodeFor|sanitiz|strip_tags|bleach|DOMPurify|\bxss\(|\bh\(|\be\(")
    _OUT_CALLS = {"echo", "print", "printf", "send", "write", "end", "render", "html", "append", "innerHTML", "=innerHTML",
                  "println", "print_r", "jsonify"}

    @staticmethod
    def _sql_norm(t: str, cls: str) -> str:
        """\"INSERT INTO \".self::TABLE_NAME.\"(...)\" → INSERT INTO Cls_TABLE_NAME (...) (클래스별로 구분)"""
        t = re.sub(r"""["']\s*\.\s*(?:self|static|[A-Z]\w*)::([A-Z_][A-Z0-9_]*)\s*(?:\.\s*["'])?""",
                   lambda m: f" {cls or 'X'}_{m.group(1)} ", t)
        return re.sub(r"""["']\s*\.\s*([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\s*\.\s*["']""", lambda m: m.group(1), t)

    # ---- 로그 파일 뷰어 2차 XSS: 외부 값을 로그에 남기는 앱이, 로그 파일을 읽어 이스케이프 없이 HTML 로 보여 줌
    _LV_READ = re.compile(r"(?i)\b(?:readFileSync|readFile|readAllLines|readAllBytes|readString|readLines|readlines|"
                          r"read_text|file_get_contents|fopen|fgets|file|open|lines|newBufferedReader|FileReader|"
                          r"FileInputStream|createReadStream|tail|IO\.readlines|File\.read|foreach)\s*\(")
    _LV_PATH = re.compile(r"(?i)\.log\b|[/\\]logs?[/\\'\"]|\blog_?(?:file|path|dir|name)\b|\blogfile\b|catalina\.out|"
                          r"\baccess_log\b|\berror_log\b|\bLOG_(?:FILE|PATH|DIR)\b|\blogs?Dir\b|\blogFile(?:Path|Name)?\b")
    _LV_PLAIN = re.compile(r"(?i)text/plain|application/json|setContentType\(\s*['\"]text/plain|mimetype\s*=\s*['\"]text/plain|"
                           r"\.type\(\s*['\"](?:text|txt|json)['\"]|content_type\s*=\s*['\"]text/plain|"
                           r"Content-Type['\"]?\s*[:,]\s*['\"]?text/plain")

    def _repo_logs_input(self) -> dict:
        """외부 값을 로그에 기록하는 위치 (레포 → 최대 3곳): Java LOG sink, 또는 로거 호출 인자에
        요청 값 / 진입점 파라미터 / 요청 값을 대입받은 지역 변수"""
        out: dict[str, list] = defaultdict(list)
        for s in self.sinks:
            if s.get("cat") == "LOG" and len(out[s["repo"]]) < 3:
                out[s["repo"]].append({"fid": s["fid"], "repo": s["repo"], "file": s["file"], "line": s["line"],
                                       "code": (s.get("code") or "")[:160]})
        for fid, fn in self.funcs.items():
            if len(out.get(fn["repo"], [])) >= 3:
                continue
            tainted = set(fn.get("params") or []) if fid in self.entries else set()
            tainted |= {v for v, lst in (fn.get("assigns") or {}).items() for a in lst if a.get("sources")}
            for c in self._calls_by_caller.get(fid, []):
                recv = c.get("recv") or ""
                if (recv and self._LS_RECV.search(recv) or (not recv and c.get("name") in ("error_log", "syslog"))) and \
                        any(a.get("sources") or set(a.get("idents") or []) & tainted for a in c.get("args") or []):
                    out[fn["repo"]].append({"fid": fid, "repo": fn["repo"], "file": fn["file"], "line": c["line"],
                                            "code": (c.get("code") or "")[:160]})
                    break
        return {r: v for r, v in out.items() if v}

    def _log_view_xss_sinks(self, seen_line: set) -> None:
        logging_repos = None
        n = 0
        for fid, fn in self.funcs.items():
            asg = fn.get("assigns") or {}
            calls = self._calls_by_caller.get(fid, [])
            # 함수 안의 '로그 경로' 변수: 경로 글자에 로그 표시가 있는 대입 (logPath = "/var/log/app.log")
            logvars = {v for v, lst in asg.items() for a in lst if self._LV_PATH.search(a.get("text", ""))} | \
                      {v for v in asg if self._LV_PATH.search(v)}
            read_vars = set()
            for v, lst in asg.items():
                for a in lst:
                    t = a.get("text", "")
                    if self._LV_READ.search(t) and (self._LV_PATH.search(t) or set(a.get("idents") or []) & logvars):
                        read_vars.add(v)
            for c in calls:                       # for line in open(log_path): / Files.lines(logPath).forEach(...)
                if self._LV_READ.search(c.get("code", "")) and (self._LV_PATH.search(c.get("code", "")) or
                                                               any(set(a.get("idents") or []) & logvars for a in c.get("args") or [])):
                    for v, lst in asg.items():
                        if any(a.get("line") == c["line"] for a in lst):
                            read_vars.add(v)
            if not read_vars:
                continue
            body = " ".join(c.get("code", "") for c in calls) + " " + " ".join(a.get("text", "") for lst in asg.values() for a in lst)
            if self._LV_PLAIN.search(body):
                continue                          # 평문/JSON 응답: 브라우저가 HTML 로 해석하지 않음
            derived, changed = set(read_vars), True
            while changed:
                changed = False
                for v, lst in asg.items():
                    if v not in derived and any(set(a.get("idents") or []) & derived and not self._HTML_ESC.search(a.get("text", ""))
                                                for a in lst):
                        derived.add(v)
                        changed = True
            outs = []
            for v, lst in asg.items():
                for a in lst:
                    if set(a.get("idents") or []) & derived and re.search(r"<\s*[a-zA-Z/]", a.get("text", "")) and \
                            not self._HTML_ESC.search(a.get("text", "")):
                        outs.append((a["line"], a.get("text", "")))
            for c in calls:
                if c["name"] in self._OUT_CALLS and any(set(x.get("idents") or []) & derived for x in c["args"]) and \
                        not self._HTML_ESC.search(c["code"]):
                    outs.append((c["line"], c["code"]))
            if not outs:
                continue
            if logging_repos is None:
                logging_repos = self._repo_logs_input()
            if fn["repo"] not in logging_repos:
                continue                          # 로그에 외부 값이 들어가지 않으면 2차 XSS 아님
            for line, code in sorted(outs)[:2]:
                # 같은 줄의 일반 XSS sink 는 '외부 입력 직접 출력' 근거라 따로 둔다 (그쪽은 출처를 못 찾으면 탈락)
                if (fid, line, "log-view-xss") in seen_line:
                    continue
                seen_line.add((fid, line, "log-view-xss"))
                self.sinks.append({"fid": fid, "rule": "log-view-xss", "cat": "XSS", "sev": "medium", "file": fn["file"],
                                   "line": line, "code": code[:200], "repo": fn["repo"], "args": [],
                                   "stored_from": logging_repos[fn["repo"]],
                                   "detail": "로그 파일 내용을 이스케이프 없이 HTML 로 출력 — 이 앱은 요청 값을 로그에 남기므로 "
                                             "공격자가 남긴 스크립트가 로그를 보는 관리자 브라우저에서 실행 (2차 XSS)"})
                n += 1
        if n:
            print(f"[graph] 로그 뷰어 2차 XSS 후보 {n}개")

    def _app_screen(self, fn: dict) -> bool:
        """안드로이드 화면의 글자 칸에 적는 것인가 (Toast · TextView · 대화 상자). HTML 이 아니다. 웹뷰에 싣는 파일은 뺀다"""
        if fn["lang"] not in ("java", "kotlin"):
            return False
        src = "\n".join(self._file_lines(fn["repo"], fn["file"]))
        return "import android" in src and not any(w in src for w in ("loadData", "loadUrl", "evaluateJavascript", "fromHtml", "postMessage"))

    def _stored_xss_sinks(self) -> None:
        """저장형 XSS: 외부 값이 INSERT/UPDATE 되는 테이블 → 다른 곳에서 SELECT 한 값을 이스케이프 없이 HTML 출력"""
        written: dict[str, list] = defaultdict(list)
        _setup_file = re.compile(r"(?i)(^|/)(setup|install|installer|migrat\w*|seed\w*|fixtures?|schema|init_?db|dbms|database/seeders|"
                                 r"db/migrate)(/|\.|_|$)")
        for fid, fn in self.funcs.items():
            if _setup_file.search(fn["file"]):
                continue                      # 설치/마이그레이션/시드 스크립트의 저장은 사용자 요청 저장이 아님
            asg = fn.get("assigns") or {}
            # 함수 안에서 외부 입력이 닿는 변수 (요청 값 / 진입점 파라미터에서 출발, 대입을 따라 전파)
            def _user_src(a):
                if not a.get("sources") or a.get("from_include"):
                    return False
                t = re.sub(r"""\$_SERVER\[\s*['"](SCRIPT_NAME|SCRIPT_FILENAME|SERVER_NAME|SERVER_ADDR|SERVER_PORT|DOCUMENT_ROOT|"""
                           r"""REQUEST_TIME\w*|SERVER_SOFTWARE|GATEWAY_INTERFACE|SERVER_PROTOCOL|HTTPS)['"]\s*\]""", "", a.get("text", ""))
                return bool(re.search(r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b", t)) or not re.search(r"\$_SERVER", a.get("text", ""))
            tainted = {v for v, lst in asg.items() for a in lst if _user_src(a)}
            if fid in self.entries:
                tainted |= set(fn.get("params") or [])
            _hashed = re.compile(r"(?i)\b(md5|sha1|sha256|sha512|hash|hash_hmac|password_hash|crypt|bcrypt|intval|floatval|"
                                 r"htmlspecialchars|htmlentities|escape|parseInt|Number|int|float)\s*\(|\(int\)")
            for _ in range(6):
                grow = {v for v, lst in asg.items() if v not in tainted for a in lst
                        if not a.get("from_include") and set(a.get("idents") or []) & tainted and not _hashed.search(a.get("text", ""))}
                if not grow:
                    break
                tainted |= grow
            for v, lst in asg.items():
                if v in tainted and lst and _hashed.search(max(lst, key=lambda a: a.get("line", 0)).get("text", "")):
                    tainted.discard(v)
            if not tainted and fn.get("params") and fn.get("kind") != "file":
                tainted = set(fn["params"])       # 저장 헬퍼: 호출하는 쪽에서 외부 값을 넘김 (바인딩 쓰기만 해당)
            if not tainted:
                continue
            texts = [(a.get("line", 0), self._sql_norm(a.get("text", ""), fn.get("cls", "")), set(a.get("idents") or []), bool(a.get("sources")))
                     for lst in asg.values() for a in lst if not a.get("from_include")]
            texts += [(c["line"], self._sql_norm(" ".join(x.get("text", "") for x in c["args"][:3]), fn.get("cls", "")),
                       {i for x in c["args"][:3] for i in (x.get("idents") or [])}, any(x.get("sources") for x in c["args"][:3]))
                      for c in self._calls_by_caller.get(fid, [])]
            for line, t, ids, has_src in texts:
                m = self._SQL_WRITE.search(t)
                if m and not (has_src or ids & tainted) and re.search(r"\?\s*[,)]|:\w+\s*[,)]|%s|\$\d", t):
                    has_src = True                  # VALUES (?, ?) / :name 바인딩: 같은 함수의 외부 값이 들어감
                if m and (has_src or ids & tainted):
                    cols = self._write_cols(t, ids & tainted)
                    if not cols and not (ids & tainted):
                        cm = re.search(r"(?is)INTO\s+[`\"\[]?\w+[`\"\]]?\s*\(([^)]*)\)", t)
                        cols = {c.strip(" `\"[]").lower() for c in cm.group(1).split(",")} if cm else None
                    written[m.group(1).lower()].append({"repo": fn["repo"], "file": fn["file"], "line": line, "code": t[:160], "fid": fid,
                                                        "cols": cols})
        if not written:
            return
        self._stored_injection_sinks(written)
        n = 0
        for fid, fn in self.funcs.items():
            asg = fn.get("assigns") or {}
            rvars, tables = set(), set()
            for v, lst in asg.items():
                for a in lst:
                    rtext = self._sql_norm(a.get("text", ""), fn.get("cls", ""))
                    hm = re.match(r"^\s*\$?(?:this|self)(?:->|\.)(\w+)\(\s*\)\s*$", a.get("text", ""))
                    if hm and fn.get("cls"):            # $rows = $this->getMessages() → 그 메서드가 반환하는 SELECT
                        for hid in self.by_name.get((fn["repo"], hm.group(1)), [])[:3]:
                            h = self.funcs.get(hid)
                            if h and h.get("cls") == fn["cls"]:
                                rtext = " ".join(self._sql_norm(x.get("text", ""), h.get("cls", "")) for x in (h.get("assigns") or {}).get("<return>", [])[:2])
                                break
                    m = self._SQL_READ.search(rtext)
                    if not m or m.group(1).lower() not in written:
                        continue
                    rc = self._read_cols(rtext)
                    # 외부 값이 저장된 컬럼을 실제로 읽는 경우만 (password 저장 ↔ first_name 출력 은 제외)
                    # 저장 컬럼을 모르면(컬럼 목록 없는 INSERT) 조회도 SELECT * 일 때만 연결 (설치 스크립트 오탐 방지)
                    if any((w["cols"] is None and rc is None) or (w["cols"] and (rc is None or w["cols"] & rc))
                           for w in written[m.group(1).lower()]):
                        rvars.add(v)
                        tables.add(m.group(1).lower())
            if not rvars:
                continue
            # 조회 결과에서 파생된 변수 (result → row → name ...), 이스케이프를 거친 대입은 제외
            derived, changed = set(rvars), True
            for c in self._calls_by_caller.get(fid, []):        # mysqli_query($c, $query) 처럼 쿼리 변수를 인자로 받는 호출 결과
                pass
            while changed:
                changed = False
                for v, lst in asg.items():
                    if v in derived:
                        continue
                    for a in lst:
                        ids = set(a.get("idents") or [])
                        if ids & derived and not self._HTML_ESC.search(a.get("text", "")):
                            derived.add(v)
                            changed = True
                            break
            # SELECT * 로 읽었으면 실제로 꺼내 쓰는 컬럼($row["avatar"], row.name)으로 판단
            wcols = {c for t in tables for w in written[t] for c in (w["cols"] or [])}
            keys = set()
            for v in derived:
                for a in asg.get(v, []):
                    for rv, k1, k2 in re.findall(r"""\$?(\w+)\s*(?:\[\s*['"](\w+)['"]\s*\]|(?:->|\.)(\w+)\b(?!\s*\())""", a.get("text", "")):
                        if rv in derived and (k1 or k2):
                            keys.add((k1 or k2).lower())
            if keys and wcols and not (keys & wcols) and not any(w["cols"] is None for t in tables for w in written[t]):
                continue
            outs = []
            for v, lst in asg.items():          # HTML 문자열 누적 / 반환
                for a in lst:
                    if (set(a.get("idents") or []) & derived) and re.search(r"<\s*[a-zA-Z/]", a.get("text", "")) and \
                            not self._HTML_ESC.search(a.get("text", "")):
                        outs.append((a["line"], a.get("text", "")))
            for c in self._calls_by_caller.get(fid, []):
                if c["name"] in self._OUT_CALLS and any(set(x.get("idents") or []) & derived for x in c["args"]) and \
                        not self._HTML_ESC.search(c["code"]):
                    outs.append((c["line"], c["code"]))
            if outs and self._app_screen(fn):
                continue
            for line, code in outs[:3]:
                # tables 는 set — 순회 순서가 실행마다 달라 저장 위치 목록이 바뀌었다 → 정렬
                src = [{**w, "cols": sorted(w["cols"]) if w.get("cols") else None} for t in sorted(tables) for w in written[t]
                       if w.get("cols")][:3] or [{**w, "cols": None} for t in sorted(tables) for w in written[t]][:3]
                self.sinks.append({"fid": fid, "rule": "stored-xss", "cat": "XSS", "sev": "high", "file": fn["file"], "line": line,
                                   "code": code[:200], "repo": fn["repo"], "args": [],
                                   "stored_from": src, "stored_tables": sorted(tables),
                                   "detail": f"저장형 XSS: 테이블 {', '.join(sorted(tables))} 에 저장된 외부 값이 이스케이프 없이 출력 "
                                             f"(저장 위치: {', '.join(w['file'] + ':' + str(w['line']) for w in src)})"})
                n += 1
        if n:
            print(f"[graph] 저장형 XSS 후보 {n}개 (저장 테이블 {len(written)}개)")

    @staticmethod
    def _write_cols(t: str, tainted: set):
        """INSERT INTO t (a, b) VALUES (...) → 외부 값이 들어간 컬럼 / UPDATE t SET a = '$x' → {a}. 모르면 None(전체)"""
        m = re.search(r"(?is)INTO\s+[`\"\[]?\w+[`\"\]]?\s*\(([^)]*)\)\s*VALUES\s*\((.*)\)", t)
        if m:
            cols = [c.strip(" `\"[]").lower() for c in m.group(1).split(",")]
            vals = [v for v in re.split(r",(?![^(]*\))", m.group(2))]
            out = {c for c, v in zip(cols, vals) if re.search(r"\$\w|\?|:\w|%s|\$\{|\+", v) and
                   (not tainted or any(x in v for x in tainted) or "?" in v or "%s" in v)}
            return out or set(cols)
        m = re.search(r"(?is)\bSET\s+(.*?)(\bWHERE\b|$)", t)
        if m:
            out = set()
            for part in re.split(r",(?![^(]*\))", m.group(1)):
                k, _, v = part.partition("=")
                if re.search(r"\$\w|\?|:\w|%s|\$\{|\+", v):
                    out.add(k.strip(" `\"[]").split(".")[-1].lower())
            return out or None
        return None

    # ---- 2차(저장형) 인젝션 (Dahse & Holz, "Static Detection of Second-Order Vulnerabilities in Web Applications", USENIX Sec 2014)
    # 외부 값이 저장된 테이블/컬럼(written)을 다시 읽은 값이, 정수 변환·이스케이프 없이 SQL 문자열 조립이나 명령 실행에 들어감
    _SQL_KW = re.compile(r"(?i)\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE)\b")
    _SQL_CLAUSE = re.compile(r"(?i)\b(?:WHERE|FROM|INTO|SET|VALUES|ORDER\s+BY|GROUP\s+BY|HAVING|LIMIT)\b|\bIN\s*\(")
    _SQL_ESC2 = re.compile(r"(?i)\bintval\b|\(int\)|\bfloatval\b|escape|\bquote|addslashes|parseInt\s*\(|Number\s*\(|\bint\s*\(|"
                           r"sanitiz|is_numeric|ctype_digit|\bprepare\s*\(")
    _CMD_CALLS = {"exec", "system", "shell_exec", "passthru", "popen", "proc_open", "execSync", "spawnSync", "execFile",
                  "execFileSync", "Popen", "call", "check_output", "check_call", "run", "getoutput", "getstatusoutput"}
    _CMD_RECV = re.compile(r"(?i)^(?:os|subprocess|child_process|cp|shell|commands|Runtime\.getRuntime\(\))$")
    _GET_COL = re.compile(r"""\(\s*['"](\w+)['"]\s*\)""")
    _REC_WORD = re.compile(r"(?i)user|account|row|record|entity|admin|customer|member|item|model")

    def _rec_gets(self, text: str) -> list:
        """저장 레코드 접근자 호출 [(메서드, 컬럼)]: $this->getUserDetail('ip') / user.get('ip') / $row->get('x').
        수신자가 this/self 또는 레코드처럼 보이는 이름일 때만 (request.get('x') 같은 요청 값 제외)"""
        out = []
        for m in self._GET_COL.finditer(text):
            i = m.start()
            k = i
            while k > 0 and (text[k - 1].isalnum() or text[k - 1] == "_"):
                k -= 1
            meth = text[k:i]
            if not meth.lower().startswith("get"):
                continue
            i = k
            if text[max(0, i - 2):i] == "->":
                i -= 2
            elif text[i - 1:i] == ".":
                i -= 1
            else:
                continue
            j = i
            while j > 0 and (text[j - 1].isalnum() or text[j - 1] in "_$"):
                j -= 1
            recv = text[j:i].lstrip("$")
            if recv in ("this", "self") or (self._REC_WORD.search(recv) and not re.search(r"(?i)req|param|query|form|body|arg", recv)):
                out.append((meth, m.group(1)))
        return out

    def _stored_injection_sinks(self, written: dict) -> None:
        wcols_all = {c for lst in written.values() for w in lst for c in (w.get("cols") or [])}
        n = 0
        for fid, fn in self.funcs.items():
            asg = fn.get("assigns") or {}
            if not asg and not self._calls_by_caller.get(fid):
                continue
            rvars, tables = set(), set()
            for v, lst in asg.items():
                for a in lst:
                    rtext = self._sql_norm(a.get("text", ""), fn.get("cls", ""))
                    m = self._SQL_READ.search(rtext)
                    if m and m.group(1).lower() in written:
                        rc = self._read_cols(rtext)
                        if any((w["cols"] is None and rc is None) or (w["cols"] and (rc is None or w["cols"] & rc))
                               for w in written[m.group(1).lower()]):
                            rvars.add(v)
                            tables.add(m.group(1).lower())
                            continue
                    # 저장 레코드 접근자: $this->getUserDetail('ip') / user.get('ip') — 외부 값이 저장된 컬럼 이름일 때만
                    for _gn, col in self._rec_gets(a.get("text", "")):
                        if col.lower() in wcols_all and not self._SQL_ESC2.search(a.get("text", "")):
                            rvars.add(v)
                            tables.add("col:" + col.lower())
            derived, changed = set(rvars), True
            while changed:
                changed = False
                for v, lst in asg.items():
                    if v in derived:
                        continue
                    for a in lst:
                        if set(a.get("idents") or []) & derived and not self._SQL_ESC2.search(a.get("text", "")):
                            derived.add(v)
                            changed = True
                            break
            hits = []
            texts = [(a.get("line", 0), v, a.get("text", ""), set(a.get("idents") or [])) for v, lst in asg.items() for a in lst]
            for line, v, tx, ids in texts:
                inline = [col.lower() for _gn, col in self._rec_gets(tx) if col.lower() in wcols_all]
                if v in rvars and not inline:
                    continue                        # 조회문 자체
                if not (ids & derived or inline):
                    continue
                if self._SQL_KW.search(tx) or self._SQL_CLAUSE.search(tx):
                    if ("." in tx or "+" in tx or "${" in tx or "{$" in tx or "%" in tx or "f\"" in tx or "format" in tx) and \
                            not self._SQL_ESC2.search(tx):
                        if inline:
                            tables.add("col:" + inline[0])
                        hits.append(("SQLI", line, tx))
            for c in self._calls_by_caller.get(fid, []):
                if c["name"] not in self._CMD_CALLS:
                    continue
                if c["name"] in ("call", "run") and not self._CMD_RECV.match(c.get("recv") or ""):
                    continue
                ids = {i for x in c["args"][:2] for i in (x.get("idents") or [])}
                inline = [col for x in c["args"][:2] for _gn, col in self._rec_gets(x.get("text", "")) if col.lower() in wcols_all]
                if (ids & derived or inline) and not self._SQL_ESC2.search(c["code"]) and \
                        not re.search(r"(?i)escapeshellarg|shlex\.quote|quote\(", c["code"]):
                    hits.append(("CMDI", c["line"], c["code"]))
            if not hits:
                continue
            src = [{**w, "cols": sorted(w["cols"]) if w.get("cols") else None}
                   for t in sorted(tables) for w in (written.get(t) or
                                                     [x for lst in written.values() for x in lst
                                                      if t.startswith("col:") and t[4:] in (x.get("cols") or ())])][:3]
            seen = set()
            for cat, line, code in hits[:3]:
                if (cat, line) in seen:
                    continue
                seen.add((cat, line))
                self.sinks.append({"fid": fid, "rule": "stored-sqli" if cat == "SQLI" else "stored-cmdi", "cat": cat, "sev": "high",
                                   "file": fn["file"], "line": line, "code": code[:200], "repo": fn["repo"], "args": [],
                                   "stored_from": src, "stored_tables": sorted(tables),
                                   "detail": f"2차 {'SQL' if cat == 'SQLI' else '명령'} 인젝션: 외부 값이 저장된 "
                                             f"{', '.join(sorted(tables))} 를 다시 읽어 그대로 {'SQL 문에 이어 붙임' if cat == 'SQLI' else '명령에 넣음'}"
                                             f" (저장 위치: {', '.join(w['file'] + ':' + str(w['line']) for w in src) or '?'})"})
                n += 1
        if n:
            print(f"[graph] 2차(저장형) 인젝션 후보 {n}개")

    @staticmethod
    def _read_cols(t: str):
        m = re.search(r"(?is)\bSELECT\s+(.*?)\s+FROM\b", t)
        if not m:
            return None
        items = [c.strip() for c in re.split(r",(?![^(]*\))", m.group(1))]
        if any(re.fullmatch(r"(\w+\.)?\*", c) for c in items):
            return None                                  # SELECT * / t.* (COUNT(*) 는 해당 안 됨)
        return {c.split(" ")[-1].split(".")[-1].strip(" `\"[]()").lower() for c in items}

    _PY_SETTINGS = [
        (re.compile(r"^DEBUG$"), re.compile(r"^True$"), "DEBUG = True (오류 페이지에 내부 정보 노출)"),
        (re.compile(r"^(SECRET_KEY|JWT_SECRET(_KEY)?|SECRET)$"), re.compile(r"^[ubrf]*['\"][^'\"]{6,}['\"]$"),
         "비밀 키 하드코딩 (세션/서명 위조 가능)"),
        (re.compile(r"^PASSWORD_HASHERS$"), re.compile(r"(?i)MD5|SHA1|UnsaltedMD5|Crypt"), "약한 비밀번호 해시 (MD5/SHA1)"),
        (re.compile(r"^(SESSION_COOKIE_HTTPONLY|SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|SECURE_SSL_REDIRECT)$"),
         re.compile(r"^False$"), "쿠키/전송 보안 설정 끔"),
        (re.compile(r"^ALLOWED_HOSTS$"), re.compile(r"['\"]\*['\"]"), "ALLOWED_HOSTS 전체 허용"),
        (re.compile(r"^SESSION_SERIALIZER$"), re.compile(r"Pickle"), "Pickle 세션 직렬화 (역직렬화 위험)"),
    ]

    def _config_decl_sinks(self) -> None:
        """설정 선언: Django/Flask settings 모듈 상수, @csrf_exempt 데코레이터"""
        for fid, fn in self.funcs.items():
            if fn["lang"] != "python":
                continue
            low = fn["file"].lower()
            if fn.get("kind") == "file" and re.search(r"(^|/)(settings|config|conf|base|production|prod)[\w]*\.py$", low) \
                    and "/tests/" not in low:
                for k, lst in (fn.get("assigns") or {}).items():
                    for kr, vr, desc in self._PY_SETTINGS:
                        if kr.match(k) and lst and vr.search(lst[0].get("text", "").strip()):
                            a = lst[0]
                            self.sinks.append({"fid": fid, "rule": "py-settings", "cat": "CONFIG", "sev": "medium", "file": fn["file"],
                                               "line": a["line"], "code": f"{k} = {a.get('text', '')[:120]}", "repo": fn["repo"],
                                               "args": [], "detail": desc})
                            break
            for d in fn.get("annotations") or []:
                if d["name"] in ("csrf_exempt", "csrf.exempt", "exempt"):
                    self.sinks.append({"fid": fid, "rule": "py-csrf-exempt", "cat": "CONFIG", "sev": "low", "file": fn["file"],
                                       "line": d.get("line", fn["line"]), "code": "@" + d["name"], "repo": fn["repo"], "args": [],
                                       "detail": f"{fn['name']}: CSRF 보호 제외"})

    # ---- 민감정보 로깅(CWE-532): 로거 호출 인자에 비밀번호·토큰·카드번호 등 '값' 자체가 들어감
    # 메시지 글자("password reset for {}")가 아니라 인자 식(변수·필드·getter·키 접근)의 이름으로 판단한다.
    _LS_NAMES = {
        "java": {"trace", "debug", "info", "warn", "warning", "error", "fatal", "severe", "fine", "finer", "finest", "log",
                 "infof", "debugf", "warnf", "errorf", "tracef"},
        "python": {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log", "print"},
        "js": {"log", "info", "warn", "error", "debug", "trace", "fatal", "verbose", "silly"},
        "php": {"error_log", "debug", "info", "notice", "warning", "error", "critical", "alert", "emergency", "log",
                "syslog"},
        "go": {"Print", "Printf", "Println", "Fatal", "Fatalf", "Fatalln", "Panicf", "Info", "Infof", "Infow", "Debug",
               "Debugf", "Debugw", "Warn", "Warnf", "Warnw", "Error", "Errorf", "Errorw", "Trace", "Tracef"},
        "cs": {"LogTrace", "LogDebug", "LogInformation", "LogWarning", "LogError", "LogCritical", "Log", "Debug",
               "Info", "Information", "Warn", "Warning", "Error", "Fatal", "Verbose", "Trace", "WriteLine"},
        "ruby": {"debug", "info", "warn", "error", "fatal", "unknown", "add", "puts"},
    }
    _LS_RECV = re.compile(r"(?i)(?:^|[.\->:])(?:_*log(?:ger)?s?\d*|_*logging|console|slog|zap|sugar\w*|klog|glog|"
                          r"logrus|Log|Logger|syslog|STDERR|\$stderr|Rails\.logger|Console|Debug|Trace|Serilog|"
                          r"\w*Log(?:ger)?)$")
    _LS_SENS = re.compile(
        r"(?i)^(?:(?:raw|plain|new|old|cur|current|user|db|admin|client|app|api|access|refresh|id|auth|bearer|session|"
        r"master|private|login|confirm|account|root|mail|smtp|ftp|ldap|jdbc|bind|keystore|truststore)_?)?"
        r"(?:password|passwd|passwort|pwd|passphrase|pass_?word|secret|secret_?key|client_?secret|api_?key|access_?key|"
        r"private_?key|token|access_?token|refresh_?token|auth_?token|id_?token|bearer_?token|jwt|credentials?|"
        r"ssn|rrn|jumin(?:_?no)?|resident_?(?:no|number)|card_?(?:no|num|number)|credit_?card(?:_?no|_?number)?|"
        r"cvv|cvc|pin_?(?:no|code|number)|otp(?:_?code)?)$")
    _LS_KEY = re.compile(r"""(?i)(?:\[\s*|\b(?:get|getHeader|getParameter|header|headers|param|fetch|getenv|env)\s*\(\s*)"""
                         r"""['"]((?:x-)?(?:api-?key|auth-?token|authorization|cookie|password|passwd|pwd|secret|"""
                         r"""client_secret|access_token|refresh_token|token|jwt|card_?(?:no|number)|cvv|ssn|otp))['"]""")
    # 값을 그대로 남기지 않는 표현 (마스킹·해시·길이·존재 여부)
    _LS_SAFE = re.compile(r"(?i)mask|redact|hash|digest|sha\d|md5|bcrypt|encrypt|\*{3}|\blen\(|\.length|\.size\(|"
                          r"isEmpty|isBlank|is_empty|blank\?|empty\?|present\?|nil\?|!=\s*null|==\s*null|\bis\s+(?:not\s+)?None|"
                          r"!==?\s*(?:undefined|null)|\bnull\s*[!=]=|substring\(\s*0|substr\(\s*0|\[\s*:\s*\d|\.Length|"
                          r"\.Count\b|\bbool\(|!!|typeof|\bisset\(|\bempty\(|\bstrlen\(|\bcount\(|instanceof|getClass|"
                          r"\bexists?\b|Valid|Expir|\.class\b")
    # 값이 아니라 설정·도구·메타정보를 가리키는 이름 (passwordEncoder, tokenExpiry, passwordPolicy ...)
    # 정규식 \w*(...)$ 은 긴 식별자에서 이차 시간 → 같은 판정을 끝말/포함 검사로 (선형)
    _LS_SKIP_END = ("encoder", "policy", "type", "length", "len", "field", "label", "name", "hint", "pattern", "regex",
                    "format", "count", "size", "changed", "required", "strength", "encoded", "encrypted", "digest",
                    "masked", "service", "manager", "provider", "repository", "helper", "store", "dao", "factory",
                    "builder", "header", "prefix", "url", "uri", "path", "file", "id")
    _LS_SKIP_IN = ("expir", "valid", "reset", "hash", "util")
    _WORD_ONLY = re.compile(r"\w+")

    @classmethod
    def _ls_skip_seg(cls, seg: str) -> bool:
        if not cls._WORD_ONLY.fullmatch(seg):
            return False
        s = seg.lower()
        return s.endswith(cls._LS_SKIP_END) or any(w in s for w in cls._LS_SKIP_IN)

    @classmethod
    def _ls_sensitive(cls, ident: str) -> str | None:
        seg = re.split(r"[.\->:]+", ident.rstrip("()").rstrip("!?"))[-1].lstrip("$@_")
        if not seg or cls._ls_skip_seg(seg) and not cls._LS_SENS.match(seg):
            return None
        if re.match(r"(?i)^get[A-Z_]", seg) and seg[3:]:
            seg = seg[3:].lstrip("_")
        return seg if cls._LS_SENS.match(seg) else None

    def _log_secret_sinks(self, seen_line: set) -> None:
        for fid, fn in self.funcs.items():
            fam = fn.get("lang")
            fam = {"kotlin": "java", "scala": "java", "groovy": "java", "ts": "js", "typescript": "js", "tsx": "js",
                   "javascript": "js", "csharp": "cs"}.get(fam, fam)
            names = self._LS_NAMES.get(fam)
            if not names:
                continue
            for c in self._calls_by_caller.get(fid, []):
                nm, recv = c.get("name") or "", c.get("recv") or ""
                if nm not in names:
                    continue
                # print / puts 는 로거가 아님: 웹 진입점이 있는 파일(서버 코드의 표준출력 = 컨테이너 로그)일 때만
                # (공격 도구·CLI 스크립트가 결과를 화면에 출력하는 것은 로그 노출이 아니다)
                bare_ok = (fam == "php" and nm in ("error_log", "syslog")) or \
                          (nm in ("print", "puts") and fam in ("python", "ruby") and
                           bool(self.entries_in_file(fn["repo"], fn["file"])))
                if recv:
                    if not self._LS_RECV.search(recv):
                        continue
                elif not bare_ok:
                    continue
                if (fid, c["line"], "CONFIG") in seen_line:
                    continue
                hit = None
                for a in c.get("args") or []:
                    txt = a.get("text") or ""
                    if self._LS_SAFE.search(txt):
                        continue
                    getters = [cc.get("name") or "" for cc in a.get("calls") or []
                               if (cc.get("name") or "").startswith("get") and not cc.get("args")]
                    for i in [*(a.get("idents") or []), *getters]:
                        s = self._ls_sensitive(i)
                        if s:
                            hit = (s, txt)
                            break
                    if not hit:
                        m = self._LS_KEY.search(txt)
                        if m:
                            hit = (m.group(1), txt)
                    if hit:
                        break
                if not hit:
                    continue
                seen_line.add((fid, c["line"], "CONFIG"))
                self.sinks.append({"fid": fid, "rule": f"{fam}-log-sensitive", "cat": "CONFIG", "sev": "low",
                                   "file": fn["file"], "line": c["line"], "code": c["code"], "repo": fn["repo"],
                                   "args": [],
                                   "detail": f"민감정보 '{hit[0]}' 를 로그에 그대로 기록 ({hit[1][:60]}) — 로그 열람자·"
                                             f"수집 시스템(ELK 등)에 노출 (CWE-532). 마스킹/제거 필요"})

    _PK_FN = re.compile(r"(?i)token|api_?key|apikey|auth|verify|credential|secret|session|bearer|passport|login")
    _PK_SAFE = re.compile(r"Object\.create\(\s*null\s*\)|new\s+Map\b|hasOwnProperty|Object\.hasOwn\b|__proto__|Object\.prototype")

    # ---- 프로토타입 오염 가젯 (Shcherbakov et al., "Silent Spring: Prototype Pollution Leads to Remote Code Execution
    # in Node.js", USENIX Sec 2023): 일반 객체 리터럴/Object.assign({}) 로 합친 옵션 객체에서 실행 관련 키(env, execArgv,
    # shell …)를 읽어 프로세스/워커 생성에 명시적으로 넘김 → Object.prototype 이 오염되면 상속된 값이 실행 옵션이 된다.
    _PPG_KEYS = ("execArgv", "env", "shell", "execPath", "argv0", "NODE_OPTIONS")
    _PPG_THIS = re.compile(r"\bthis\.(\w+)\s*=\s*(?:\{\s*\.\.\.|Object\.assign\(\s*\{\s*\}\s*,)")
    _PPG_LOCAL = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:\{\s*\.\.\.|Object\.assign\(\s*\{\s*\}\s*,)")

    def _proto_gadget_sinks(self) -> None:
        files = defaultdict(list)
        for fn in self.funcs.values():
            if fn.get("lang") in ("javascript", "typescript", "tsx") and not unshipped(fn["file"]):
                files[(fn["repo"], fn["file"])].append(fn)
        n = 0
        for (repo, file), fns in files.items():
            lines = self._file_lines(repo, file) or []
            text = "\n".join(lines)
            if not any(k in text for k in self._PPG_KEYS) or "..." not in text and "Object.assign" not in text:
                continue
            objs = []                                  # (이름, this 여부, 줄)
            for i, l in enumerate(lines, 1):
                for m in self._PPG_THIS.finditer(l):
                    objs.append((m.group(1), True, i))
                for m in self._PPG_LOCAL.finditer(l):
                    objs.append((m.group(1), False, i))
            if not objs:
                continue
            for name, is_this, dline in objs:
                # 속성 조회를 막는 처리: Object.create(null) 로 다시 만들거나 hasOwn 으로 확인
                if re.search(r"Object\.create\(\s*null\s*\)", text) and name in text.split("Object.create(", 1)[-1][:400]:
                    continue
                pref = ("this." if is_this else "") + name + "."
                dfn = min((f for f in fns if f["line"] <= dline <= (f.get("end_line") or f["line"])),
                          key=lambda f: (f.get("end_line") or f["line"]) - f["line"], default=None)
                reads = []                             # (읽은 줄, 키, 줄 텍스트)
                for i, l in enumerate(lines, 1):
                    if i == dline:
                        continue
                    hit = [k for k in self._PPG_KEYS if (pref + k) in l and not re.search(r"\b(?:hasOwn|hasOwnProperty)\b", l)]
                    if not hit:
                        continue
                    if not is_this and dfn and not (dfn["line"] <= i <= (dfn.get("end_line") or dfn["line"])):
                        continue                       # 지역 변수는 같은 함수 안에서만
                    after = l.split(pref + hit[0], 1)[1]
                    if l.strip().startswith(pref + hit[0]) and after.lstrip().startswith("=") and not after.lstrip().startswith("=="):
                        continue                       # 대입 (this.options.env = ...)
                    if not any(f["line"] <= i <= (f.get("end_line") or f["line"]) for f in fns):
                        continue                       # 함수 밖(타입 선언 등)
                    reads.append((i, hit[0], l.strip()[:120]))
                if not reads:
                    continue
                # 보고 위치는 '합치는 줄'(dline) — 고쳐야 하는 곳이 여기다. 읽는 곳은 여러 군데라 근거로 묶는다.
                keys = sorted({k for _, k, _ in reads})
                owner = dfn or min((f for f in fns if f["line"] <= reads[0][0] <= (f.get("end_line") or f["line"])),
                                   key=lambda f: (f.get("end_line") or f["line"]) - f["line"], default=None)
                if not owner:
                    continue
                self.sinks.append({"fid": owner["id"], "rule": "proto-gadget", "cat": "PROTO", "sev": "high", "file": file,
                                   "line": dline, "code": lines[dline - 1].strip()[:200] if dline <= len(lines) else "",
                                   "repo": repo, "args": [],
                                   "evidence": [{"file": file, "line": i, "code": c,
                                                 "why": f"합친 옵션의 {k} 를 읽어 그대로 넘김"} for i, k, c in reads[:6]],
                                   "detail": f"프로토타입 오염 가젯: 일반 객체로 옵션 {name} 을 합침 — 실행 관련 키 "
                                             f"{', '.join(keys)} 를 {', '.join(f'{file}:{i}' for i, _, _ in reads[:4])} 에서 "
                                             f"읽어 프로세스/워커 실행 옵션으로 넘김. Object.prototype 이 오염되면 상속된 값이 "
                                             f"그대로 쓰인다 (이 줄을 Object.create(null) 기반으로 합치거나 읽을 때 hasOwn 확인 필요)"})
                n += 1
        if n:
            print(f"[graph] 프로토타입 오염 가젯 후보 {n}개")

    # Jenkins/Stapler 웹 메서드 (public doXxx → URL .../xxx 로 노출). Jenkins 보안 지침 (jenkins.io/doc/developer/security/
    # form-validation, /security/permissions): 검증·목록 메서드가 자격 증명 조회·외부 연결·SCM/파일 접근을 하면 권한 검사 필수
    _ST_FILE = re.compile(r"\bimport\s+(?:org\.kohsuke\.stapler|hudson\.|jenkins\.)")
    _ST_NAME = re.compile(r"do[A-Z]\w*")
    _ST_SENS = ("CredentialsProvider.", "lookupCredentials", "CredentialsMatchers", "includeMatchingAs", "includeAs(",
                "StandardListBoxModel", "new URL(", "openConnection(", "HttpClient", ".connect(", "getClient(", "testConnection",
                "new Socket(", "listRemote", "lsRemote", "getHeads(", "getTags(", "getRemoteReferences", "GitClient",
                "new FilePath(", "new File(", "getAllItems(", ".getItems(", "ProcessBuilder", "Runtime.getRuntime")
    # 전역 설정에 저장된 객체(서버 프로필·엔드포인트 등) 조회 — Jenkins 권고 '설정된 X 목록 열거' 유형
    _ST_CFG = ("GlobalConfiguration", "Configuration.get()", "getDescriptorByType(", "ExtensionList.lookup", "Descriptor().get")
    _ST_GUARD = re.compile(r"\b(?:checkPermission|hasPermission|checkAnyPermission|hasAnyPermission|checkAdmin|isAdmin)\s*\(")

    def _stapler_perm_sinks(self) -> None:
        """Jenkins 플러그인의 Stapler 웹 메서드(public doFill*/doCheck*/doTest* …)가 자격 증명 목록·외부 연결·SCM/파일 접근을 하면서
        checkPermission/hasPermission 이 (메서드와 같은 클래스 도우미 어디에도) 없으면 → 권한 없는 사용자가 호출 가능 (CWE-862)"""
        n = 0
        file_ok: dict = {}
        for fid, fn in self.funcs.items():
            if fn.get("lang") != "java" or not fn.get("cls") or not self._ST_NAME.fullmatch(fn.get("name") or ""):
                continue
            key = (fn["repo"], fn["file"])
            if key not in file_ok:
                file_ok[key] = not unshipped(fn["file"]) and \
                    bool(self._ST_FILE.search("\n".join((self._file_lines(*key) or [])[:200])))
            if not file_ok[key]:
                continue
            body = self._fn_src(fn)
            head = body.split("{", 1)[0]
            if "public" not in head or "static" in head.split("(")[0] or "abstract" in head:
                continue
            texts = [body]
            same = {self.funcs[m]["name"]: m for m in self.methods_by_cls.get((fn["repo"], fn["cls"]), []) if m != fid}
            for nm, mid in same.items():
                if nm and nm in body and re.search(r"(?<![\w$])" + re.escape(nm) + r"\s*\(", body):
                    texts.append(self._fn_src(self.funcs[mid]))
            # 다른 클래스 도우미까지 2단계 (저장소에서 이름이 하나뿐인 Java 메서드만): Helper.getProfileNames() / paramDef.generateContents()
            seen_h, frontier = {fid} | set(same.values()), [body]
            for _depth in range(2):
                nxt = []
                for tx in frontier:
                    for cn, _p in self._call_names(tx):
                        if len(cn) < 4 or cn in ("this", "super"):
                            continue
                        cands = [c for c in self.by_name.get((fn["repo"], cn), []) if self.funcs[c].get("lang") == "java"]
                        if len(cands) == 1 and cands[0] not in seen_h and len(texts) < 30:
                            seen_h.add(cands[0])
                            src = self._fn_src(self.funcs[cands[0]])
                            texts.append(src)
                            nxt.append(src)
                frontier = nxt
            alltext = "\n".join(texts)
            sens = next((w for w in self._ST_SENS if w in alltext), None) or \
                next((w for w in self._ST_CFG if w in alltext), None)
            if not sens or self._ST_GUARD.search(alltext):
                continue
            lines = body.split("\n")
            li = next((i for i, l in enumerate(lines) if sens in l), 0)
            url = fn["name"][2].lower() + fn["name"][3:]
            self.sinks.append({"fid": fid, "rule": "jenkins-stapler-missing-permission", "cat": "AUTH", "sev": "high",
                               "file": fn["file"], "line": fn["line"] + li, "code": (lines[li] if li < len(lines) else "").strip()[:200],
                               "repo": fn["repo"], "args": [], "lib_fallback": True,
                               "detail": f"Stapler 웹 메서드 {fn['cls']}.{fn['name']}() (URL …/{url}) 가 {sens} 를 하지만 "
                                         "checkPermission/hasPermission 권한 검사가 없음 → 읽기 권한만 있는(또는 익명) 사용자가 호출해 "
                                         "자격 증명 ID 목록·외부 연결(SSRF/자격 증명 탈취)·SCM 정보에 접근 가능 (Jenkins 보안 지침: 권한 검사 + @POST)"})
            n += 1
        if n:
            print(f"[graph] Jenkins Stapler 웹 메서드 권한 검사 누락 후보 {n}개")

    # 작업 정의(= config.xml 과 같은 수준의 내용)를 읽는 호출: 파이프라인 원본 스크립트 · SCM 설정 · 설정 파일 · 자격 증명
    _JT_DEF = ("getOriginalScript(", "getOriginalLoadedScripts(", "getConfigFile(", ".getSCMs(", ".getScm(", "getDefinition(",
               "CredentialsProvider.", "lookupCredentials", "getPlainText(", "Items.toXml(", "writeConfigDotXml(")

    def _jenkins_tool_perm_sinks(self) -> None:
        """Jenkins 플러그인에서 @Tool 류 애노테이션으로 원격(에이전트/MCP)에 노출된 public 메서드가 작업 정의를 읽어 돌려주는데
        메서드와 같은 클래스 도우미 어디에도 checkPermission/hasPermission 이 없으면 → 읽기 권한만 있는 사용자가
        파이프라인 소스·SCM 설정을 열람 (CWE-862). Item.READ 만으로는 config.xml 을 볼 수 없다는 Jenkins 권한 모델 기준."""
        n = 0
        file_ok: dict = {}
        for fid, fn in self.funcs.items():
            if fn.get("lang") != "java" or not fn.get("cls"):
                continue
            if not any(str(a.get("name") or "").endswith("Tool") for a in (fn.get("annotations") or [])):
                continue
            key = (fn["repo"], fn["file"])
            if key not in file_ok:
                file_ok[key] = not unshipped(fn["file"]) and \
                    bool(self._ST_FILE.search("\n".join((self._file_lines(*key) or [])[:200])))
            if not file_ok[key]:
                continue
            body = self._fn_src(fn)
            texts = [body]
            for mid in self.methods_by_cls.get((fn["repo"], fn["cls"]), []):
                nm = self.funcs[mid].get("name") or ""
                if mid != fid and len(nm) >= 4 and (nm + "(") in body:
                    texts.append(self._fn_src(self.funcs[mid]))
            alltext = "\n".join(texts)
            sens = next((w for w in self._JT_DEF if w in body), None)
            if not sens or self._ST_GUARD.search(alltext):
                continue
            lines = body.split("\n")
            li = next((i for i, l in enumerate(lines) if sens in l), 0)
            self.sinks.append({"fid": fid, "rule": "jenkins-tool-missing-permission", "cat": "AUTH", "sev": "high",
                               "file": fn["file"], "line": fn["line"] + li, "code": (lines[li] if li < len(lines) else "").strip()[:200],
                               "repo": fn["repo"], "args": [], "lib_fallback": True,
                               "detail": f"원격 도구 메서드 {fn['cls']}.{fn['name']}() 가 작업 정의({sens.strip('.(')})를 읽어 돌려주지만 "
                                         "checkPermission/hasPermission 권한 검사가 없음 → Item.READ 만 있는 사용자가 파이프라인 스크립트·SCM "
                                         "설정을 열람 가능 (config.xml 과 같은 수준: Item.EXTENDED_READ 확인 필요)"})
            n += 1
        if n:
            print(f"[graph] Jenkins 도구 메서드 권한 검사 누락 후보 {n}개")

    # 비동기 권한 검사 결과를 await 없이 조건으로 씀 → 코루틴/Promise 객체는 항상 참 (typescript-eslint no-misused-promises,
    # Pyright reportUnusedCoroutine / CPython "coroutine was never awaited" 와 같은 버그 종류) → 검사가 언제나 통과 (인증 우회)
    _AW_AUTH = re.compile(r"(?i)perm|auth|allow|access|grant|^can_?[A-Za-z]|^is_?(?:admin|staff|owner|member|allowed|authori)|"
                          r"^(?:check|verify|validate)")
    _AW_COND = ("if ", "if(", "elif ", "while ", "while(", "assert ", "return not ", "not ")
    _AW_SAFE = ("isawaitable(", "iscoroutine(","asyncio.run", "run_until_complete", "async_to_sync", ".then(", "await ")

    def _unawaited_auth_sinks(self) -> None:
        """권한/인증 이름의 함수가 async 이거나 반환형이 Awaitable/Coroutine/Promise 인데, 호출 결과를 await 없이
        if/elif/while/assert/not 조건에 바로 씀 → 객체 자체가 참이라 거부 분기가 실행되지 않음 (CWE-287/863)"""
        asyncish: dict = defaultdict(set)    # repo → 이름
        syncplain: dict = defaultdict(set)
        for fid, fn in self.funcs.items():
            nm = fn.get("name") or ""
            fam = S.family(fn.get("lang") or "")
            if fam not in ("python", "js") or not nm or not self._AW_AUTH.search(nm) or unshipped(fn["file"]):
                continue
            src = self._fn_src(fn)
            head = src.split(":\n", 1)[0] if fam == "python" else src.split("{", 1)[0]
            first = head.lstrip()
            if first.startswith("async ") or "async def " + nm in head or "async function" in head or \
                    re.search(r"\b" + re.escape(nm) + r"\s*=\s*async\b", head) or \
                    any(w in head for w in ("Awaitable", "Coroutine", "Promise<")):
                asyncish[fn["repo"]].add(nm)
            else:
                syncplain[fn["repo"]].add(nm)
        if not asyncish:
            return
        n = 0
        for fid, fn in self.funcs.items():
            names = asyncish.get(fn["repo"])
            if not names or fn.get("kind") == "file" or unshipped(fn["file"]):
                continue
            if S.family(fn.get("lang") or "") not in ("python", "js"):
                continue
            body = self._fn_src(fn)
            if not any(nm + "(" in body for nm in names) or any(w in body for w in self._AW_SAFE[:5]):
                continue
            lines = body.split("\n")
            for i, ln in enumerate(lines[1:], 1):
                s = ln.strip()
                if not s.startswith(self._AW_COND) and " && " not in s and " and " not in s:
                    continue
                for nm in names:
                    if nm in syncplain[fn["repo"]] or nm == fn.get("name"):
                        continue                      # 같은 이름의 동기 정의가 있으면 어느 쪽인지 모름 → 제외
                    k = s.find(nm + "(")
                    if k < 0 or (k > 0 and (s[k - 1].isalnum() or s[k - 1] in "_$")):
                        continue
                    if "await" in s[:k] or "yield" in s[:k]:
                        continue
                    self.sinks.append({"fid": fid, "rule": "unawaited-async-auth-check", "cat": "AUTH", "sev": "high",
                                       "file": fn["file"], "line": fn["line"] + i, "code": s[:200], "repo": fn["repo"], "args": [],
                                       "lib_fallback": True,
                                       "detail": f"{nm}() 는 비동기(코루틴/Promise 반환)인데 await 없이 조건에 씀 — 반환 객체는 항상 참이라 "
                                                 "권한 거부 분기가 실행되지 않음 (인증/인가 우회). await 하거나 isawaitable 이면 거부해야 함"})
                    n += 1
                    break
        if n:
            print(f"[graph] await 없이 조건에 쓴 비동기 권한 검사 후보 {n}개")

    # 서명/MAC 검증을 '값이 있을 때만' 수행 (fail-open, CWE-347 Improper Verification of Cryptographic Signature /
    # OWASP "Fail securely"): sig = req.get('sig'); if sig: if calc != sig: raise — 서명을 빼고 보내면 검증 없이 통과
    _OS_KEY = re.compile(r"""['"]([\w-]{1,60})['"]""")
    _OS_NAME = re.compile(r"(?i)(?:^|[_-])(?:sig|signature|hmac|digest|mac|auth_?key|authkey)(?:$|[_-])")
    _OS_SRC = ("request", "req.", "self.data", "self.request", "data", "params", "args", "headers", "form", "query",
               "GET", "POST", "META", "kwargs", "payload", "body", "event")
    _OS_REJECT = ("raise ", "raise(", "throw ", "return ", "abort(", "res.status(", "reply.code(")

    def _weak_check_sinks(self) -> None:
        """있지만 뚫리는 검사 (weakcheck.py): 파일 글자만 보고 찾고, 그 줄을 품은 가장 안쪽 함수에 붙인다."""
        files = defaultdict(list)
        for fid, fn in self.funcs.items():
            files[(fn["repo"], fn["file"])].append((fid, fn))
        for (repo, file), fns in sorted(files.items()):
            if unshipped(file) or self._NONPROD_DIR2.search(file) or ".min." in file:
                continue
            fam = S.family(fns[0][1].get("lang") or "")
            if fam not in ("python", "js", "php", "go", "java", "kotlin"):
                continue
            lines = self._file_lines(repo, file)
            for ln, rule, cat, sev, why in weakcheck.scan(fam, lines):
                inside = [x for x in fns if x[1]["line"] <= ln <= (x[1].get("end_line") or x[1]["line"]) and x[1].get("kind") != "file"]
                own = min(inside, key=lambda x: (x[1].get("end_line") or 0) - x[1]["line"]) if inside else \
                    next((x for x in fns if x[1].get("kind") == "file"), fns[0])
                self.sinks.append({"fid": own[0], "rule": rule, "cat": cat, "sev": sev, "file": file, "line": ln,
                                   "code": lines[ln - 1].strip()[:200], "repo": repo, "args": [], "local_proof": True, "detail": why})

    def _optional_sig_sinks(self) -> None:
        """요청에서 꺼낸 서명/MAC 값 V 에 대해 'if V:' 블록 안에서만 비교·거부하고, V 가 없을 때 거부하는 분기
        (if not V / V is None / else) 가 없으면 → 서명 없는 요청이 검증 없이 통과 (선택적 서명 검증 = 인증 우회)"""
        n = 0
        for fid, fn in self.funcs.items():
            fam = S.family(fn.get("lang") or "")
            if fam not in ("python", "js") or fn.get("kind") == "file" or unshipped(fn["file"]) or \
                    self._NONPROD_DIR2.search(fn["file"]):
                continue
            body = self._fn_src(fn)
            if "if" not in body:
                continue
            lines = body.split("\n")
            svars = {}
            for ln in lines:
                d = self._lt_decl(ln)
                if not d:
                    continue
                v, rhs = d[0], d[1].strip()
                if not any(w in rhs for w in self._OS_SRC):
                    continue
                keys = self._OS_KEY.findall(rhs) or [rhs.rstrip(";").split(".")[-1].strip()]
                if any(self._OS_NAME.search(k) for k in keys[:2]):
                    svars[v] = keys[0]
            if not svars:
                continue
            for v, key in svars.items():
                if f"not {v}" in body or f"!{v}" in body or f"{v} is None" in body or f"{v} == null" in body or \
                        f"{v} === undefined" in body or f"{v} == None" in body or f"{v} === null" in body:
                    continue
                for i, ln in enumerate(lines):
                    s = ln.strip()
                    pos = s in (f"if {v}:", f"if {v} is not None:", f"if ({v}) {{", f"if ({v}){{") or \
                        s.startswith((f"if {v} and ", f"if ({v} && "))
                    if not pos:
                        continue
                    ind = len(ln) - len(ln.lstrip())
                    blk, j = [], i + 1
                    if fam == "python":
                        while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > ind):
                            blk.append(lines[j])
                            j += 1
                        nxt = lines[j].strip() if j < len(lines) else ""
                        has_else = nxt.startswith(("else:", "elif "))
                    else:
                        depth = s.count("{") - s.count("}")
                        while j < len(lines) and depth > 0:
                            depth += lines[j].count("{") - lines[j].count("}")
                            blk.append(lines[j])
                            j += 1
                        tail = (blk[-1] if blk else "") + (lines[j] if j < len(lines) else "")
                        has_else = "else" in tail
                    btxt = "\n".join(blk)
                    cmp_ = (f"!= {v}" in btxt or f"{v} !=" in btxt or f"!== {v}" in btxt or f"{v} !==" in btxt or
                            "compare_digest(" in btxt or "timingSafeEqual(" in btxt)
                    if has_else or not cmp_ or not any(r in btxt for r in self._OS_REJECT):
                        continue
                    self.sinks.append({"fid": fid, "rule": "optional-signature-check", "cat": "AUTH", "sev": "high",
                                       "file": fn["file"], "line": fn["line"] + i, "code": s[:200], "repo": fn["repo"], "args": [],
                                       "lib_fallback": True,
                                       "detail": f"요청 값 '{key}' (변수 {v}) 가 있을 때만 서명/MAC 을 비교하고, 없을 때 거부하는 분기가 없음 — "
                                                 "서명을 빼고 보내면 검증 없이 통과 (fail-open, CWE-347). 값이 없으면 먼저 거부해야 함"})
                    n += 1
                    break
        if n:
            print(f"[graph] 서명이 있을 때만 검증하는 (fail-open) 후보 {n}개")

    # 형제 메서드 권한 검사 일탈 (Engler et al. SOSP'01 "Bugs as Deviant Behavior" / 접근통제 일관성 검사 RoleCast·MACE 계열):
    # 같은 클래스·같은 시그니처 모양(첫 파라미터 형)의 공개 API 메서드 대부분이 권한 검사를 하는데 일부만 빠짐 → 누락 의심
    _DV_ANN = ("@PreAuthorize", "@Secured", "@RolesAllowed", "@RequiresPermissions", "@RequiresRoles", "@PermitAll")
    _DV_WORDS = ("privilege", "permission", "access", "role", "admin", "authori")

    @classmethod
    def _dv_guarded(cls, body: str) -> bool:
        """권한 검사 호출 (check/require/ensure/assert/verify…Privilege/Permission/Access/Role/Admin/Authoriz…(),
        if (!…has…Privilege/Permission/Role/Authority()) 또는 보안 애너테이션 — 호출 이름을 '(' 기준으로 선형 추출"""
        if any(a in body for a in cls._DV_ANN):
            return True
        head = body.split("{", 1)[0]
        plist = head.split("(", 1)[1] if "(" in head else ""
        first = [w for w in plist.split(",", 1)[0].replace(")", " ").split() if not w.startswith("@")]
        actx = first[-1] if len(first) >= 2 and first[-1].isidentifier() else ""
        weak = False
        pieces = body.split("(")
        off = -1
        for k, pc in enumerate(pieces[:-1]):
            off += len(pc) + 1                             # body[off] == '(' (이 호출의 여는 괄호)
            t = pc.rstrip()
            j = len(t)
            while j > 0 and (t[j - 1].isalnum() or t[j - 1] == "_"):
                j -= 1
            raw = t[j:]
            nm = raw.lower()
            if (raw.startswith("may") and raw[3:4].isupper()) or (raw.startswith("can") and raw[3:4].isupper()):
                return True                                # 권한 판정 술어 mayReadBucket(b, user) / canEdit(user)
            if actx and nm.startswith(("verify", "check", "require", "ensure", "authoriz")):
                nxt = pieces[k + 1].lstrip()
                if nxt.startswith(actx) and nxt[len(actx):].lstrip()[:1] in (",", ")"):
                    # 인증 문맥을 검증 도우미에 넘김 verifyStream(ctx, …) — 메서드 최상위 문장일 때만 (모든 경로를 지배)
                    ln = body[body.rfind("\n", 0, off) + 1:off]
                    ind = len(ln) - len(ln.lstrip())
                    inner = body.split("{", 1)[1] if "{" in body else ""
                    top = next((len(x) - len(x.lstrip()) for x in inner.split("\n") if x.strip()), ind)
                    if ind <= top:
                        return True
                    weak = True
            if not nm or not any(w in nm for w in cls._DV_WORDS):
                continue
            if nm.startswith(("check", "require", "ensure", "assert", "verify")):
                return True
            if nm.startswith("has") and "access" not in nm and "admin" not in nm:
                line = t[:j][t[:j].rfind("\n") + 1:]
                prev = pieces[k - 1].rstrip() if k else ""
                in_if = prev.endswith("if") and not (prev[-3:-2].isalnum() or prev[-3:-2] == "_") and "\n" not in t[:j]
                if "!" in line and (in_if or "if" in line or "return" in line):
                    return True
                # 항목별 권한 필터 if (user.hasObjectPrivilege(T, name)) { 응답에 넣음 } — 권한 있는 항목만 내보내는 검사
                # 술어 람다 p -> { return user.hasPrivilege(..) || … } 로 stream().filter(…) — 같은 항목별 필터
                if ("privilege" in nm or "permission" in nm or "authori" in nm) and (in_if or "return" in line):
                    return True
        return "weak" if weak else False
    _DV_OPEN = re.compile(r"(?i)own|self|current|public|anonymous|login|logout|health|ping|version|serverinfo|whoami|^me$|^getMe|status$")

    # 같은 경로를 구현하는 핸들러가 둘 이상인데 일부만 인가 검사 → 인가 누락 (Engler et al. SOSP'01 일탈 동작, CWE-863)
    _DRA_AUTHZ = re.compile(r"(?i)is_authorized|authorizer|has_perm|check_permission|require_permission|"
                            r"permission_required|has_permission|ensure_authorized|can_access|requires_permission|"
                            r"check_access|@authorized|user_passes_test")

    def _dra_class_authz(self, repo: str, cls: str, file: str, depth: int = 0) -> bool:
        """클래스(와 상위 클래스)의 메서드·데코레이터에 인가 검사 흔적이 있는가."""
        if depth > 1 or not cls:
            return False
        for cc in self.classes.get((repo, cls), []):
            if depth == 0 and file and cc.get("file") != file:
                continue
            if self._DRA_AUTHZ.search(" ".join(a["name"] for a in (cc.get("annotations") or []))):
                return True
            for mid in cc.get("methods", []):
                m = self.funcs.get(mid)
                if not m:
                    continue
                if self._DRA_AUTHZ.search(" ".join(a["name"] for a in (m.get("annotations") or []))):
                    return True
                if self._DRA_AUTHZ.search(self._fn_src(m) or ""):
                    return True
            for b in cc.get("bases") or []:
                if self._dra_class_authz(repo, b, "", depth + 1):
                    return True
        return False

    def _dup_route_authz_sinks(self) -> None:
        groups = defaultdict(list)
        for fid, e in self.entries.items():
            fn = self.funcs.get(fid)
            if not fn or not fn.get("cls") or unshipped(fn["file"]):
                continue
            path = e.get("path") or ""
            if len(path) < 2 or path.startswith("("):
                continue
            groups[(e["repo"], e["method"], path)].append((fid, fn))
        n = 0
        for (repo, meth, path), lst in groups.items():
            byc = {}
            for fid, fn in lst:
                byc.setdefault((fn["cls"], fn["file"]), []).append((fid, fn))
            if len(byc) < 2:
                continue                                   # 같은 경로를 구현하는 핸들러 클래스가 하나뿐
            authz = {k: self._dra_class_authz(repo, k[0], k[1]) for k in byc}
            ok = [k for k, v in authz.items() if v]
            bad = [k for k, v in authz.items() if not v]
            if not ok or not bad:
                continue                                   # 전부 검사하거나 전부 안 하면 일탈이 아니다
            for k in bad:
                cls, file = k
                cline = next((cc["line"] for cc in self.classes.get((repo, cls), []) if cc.get("file") == file),
                             byc[k][0][1]["line"])
                fid = byc[k][0][0]
                if any(s.get("rule") == "dup-route-missing-authz" and s.get("fid") == fid for s in self.sinks):
                    continue
                lines = self._file_lines(repo, file) or []
                self.sinks.append({"fid": fid, "rule": "dup-route-missing-authz", "cat": "AUTH", "sev": "high",
                                   "file": file, "line": cline, "repo": repo, "args": [], "lib_fallback": True,
                                   "code": (lines[cline - 1].strip()[:200] if 0 < cline <= len(lines) else cls),
                                   "detail": f"{meth} {path} 를 구현하는 핸들러가 {len(byc)}개인데 "
                                             f"{', '.join(c for c, _ in ok)} 는 인가(권한) 검사를 하고 {cls} 는 하지 않음 — "
                                             f"인증(로그인 확인)만 있으면 로그인한 누구나 이 구현을 통해 같은 자원에 접근할 수 있어 "
                                             f"다른 구현의 권한 검사가 우회된다 (형제 구현과 다른 일탈 동작, CWE-863)"})
                n += 1
        if n:
            print(f"[graph] 같은 경로 다른 핸들러의 인가 누락 후보 {n}개")

    # fail-open 권한 공급자 (CWE-636): 공급자가 null 이면 거부 분기가 실행되지 않아 무검사 통과
    _OAZ_NULLNE = re.compile(r"!= *null")
    _OAZ_PROVIDER = re.compile(r"(?i)author|permission|access|policy|guard|security|entitle|acl")
    _OAZ_CHECK = re.compile(r"(?i)check|authoriz|permit|allow|verify|ensure|^is|^has|^can")
    _OAZ_DENY = re.compile(r"(?i)throw|forbidden|unauthori|\b403\b|\b401\b|denied|deny\b|AccessDenied|sendError")

    @staticmethod
    def _oaz_ident_before(s: str, end: int) -> str:
        """s[:end] 끝에 붙어 있는 식별자(점 포함)를 역방향으로 뽑는다."""
        while end > 0 and s[end - 1] in " 	":
            end -= 1                                   # '!= null' 앞의 공백 건너뛰기
        j = end
        while j > 0 and (s[j - 1].isalnum() or s[j - 1] in "_$."):
            j -= 1
        return s[j:end].strip(".")

    def _optional_authz_sinks(self) -> None:
        n = 0
        for fid, fn in self.funcs.items():
            if fn.get("lang") != "java" or fn.get("kind") == "file" or unshipped(fn["file"]):
                continue
            body = self._fn_src(fn) or ""
            if "null" not in body or "if" not in body:
                continue
            lines = body.split("\n")
            for i, ln in enumerate(lines):
                if "if" not in ln or "null" not in ln and not (i + 1 < len(lines) and "null" in lines[i + 1]):
                    continue
                cond = " ".join(lines[i:i + 4])                # 여러 줄 조건
                for m in self._OAZ_NULLNE.finditer(cond):
                    v = self._oaz_ident_before(cond, m.start())
                    if not v or not self._OAZ_PROVIDER.search(v):
                        continue
                    # 같은 조건에서 그 공급자의 검사 결과를 부정해 거부하는가: !v.check(...)
                    neg = cond.find("!" + v + ".")
                    if neg < 0:
                        neg = cond.find("! " + v + ".")
                    if neg < 0:
                        continue
                    mname = cond[neg:].split(".", 1)[1].split("(", 1)[0].strip()
                    if not mname or not self._OAZ_CHECK.search(mname):
                        continue
                    if not self._OAZ_DENY.search(" ".join(lines[i:i + 6])):
                        continue                               # 거부하는 블록이 아니면 해당 없음
                    # 공급자가 없을 때 거부하는 분기가 따로 있으면 fail-closed
                    if re.search(re.escape(v) + r"\s*== *null", body) and \
                            self._OAZ_DENY.search(body[max(0, body.find(v + " == null")):][:240]):
                        continue
                    line = (fn.get("line") or 1) + i
                    if any(s.get("rule") == "optional-authz-provider" and s.get("fid") == fid for s in self.sinks):
                        continue
                    self.sinks.append({"fid": fid, "rule": "optional-authz-provider", "cat": "AUTH", "sev": "high",
                                       "file": fn["file"], "line": line, "repo": fn["repo"], "args": [],
                                       "lib_fallback": True, "code": ln.strip()[:200],
                                       "detail": f"{fn['name']}() 는 {v} 가 있을 때만 {mname}() 로 권한을 확인한다 — "
                                                 f"{v} 가 주입되지 않으면(null) 거부 분기가 아예 실행되지 않아 요청이 "
                                                 f"무검사로 통과한다 (fail-open · CWE-636). 공급자가 없을 때 거부하거나 "
                                                 f"'권한 검사 필요' 설정을 기본값으로 둬야 한다"})
                    n += 1
        if n:
            print(f"[graph] 공급자가 없으면 통과하는 권한 검사(fail-open) 후보 {n}개")

    _FOS_WORDS = ("token", "secret", "api_key", "apikey", "password", "passwd", "auth_key", "access_key", "credential")
    _FOS_DENY = ("raise ", "abort(", ".close(", "return ", "HTTPException", "401", "403", "Unauthorized", "Forbidden")
    _FOS_ORIGIN = ("getenv", "environ", "config", "settings", "Config", "Settings", "= None", "os.env")

    # 리다이렉트 대상 이름 (path 는 파일 경로에도 쓰여 제외)
    _RWP_NAMES = ("next", "redirect", "redir", "return", "url", "uri", "target", "dest", "goto", "continue", "back", "callback",
                  "location", "referer", "referrer", "forward")
    # 같은 함수에 이 중 하나라도 있으면 '/' 접두사 외의 검증이 있다고 본다
    _RWP_STRONG = ("QQ//", "'//", "`//", "url_has_allowed_host_and_scheme", "is_safe_url", "urlparse", "urlsplit", "netloc", "new url(", "parse_url",
                   "url.parse", "uri.create", "gethost", "hostname", ".host", "re.match", "re.search", "re.fullmatch", "regexp",
                   ".test(", "preg_match", "matchstring", ".matches(", "allowed", "whitelist", "allowlist", "[1]", "charat(1)",
                   "QQ/BSBS", "is_safe", "issafe", "safe_redirect", "saferedirect", "is_relative", "isrelative")
    _RWP_REQ = ("request.", ".get[", ".get.get", ".args", "query_params", "req.", "searchparams", "$_get", "$_request", "$request",
                "getparameter", "@requestparam", ".query(", "formvalue", "r.url", "ctx.query", "params.")

    def _redirect_weak_prefix_sinks(self) -> None:
        """리다이렉트 대상을 '/' 로 시작하는지만 확인: `//evil.example` (프로토콜 상대 URL) 과 역슬래시 변형 이 통과한다 (CWE-601).
        같은 함수에 호스트 파싱·`//` 확인·정규식·허용 목록 등 다른 검증이 하나라도 있으면 넘어간다."""
        n = 0
        strong = tuple(x.replace("QQ", chr(34)).replace("BSBS", chr(92) * 2) for x in self._RWP_STRONG)
        for fid, fn in self.funcs.items():
            lang = fn.get("lang")
            if fn.get("kind") == "file" or lang not in ("python", "javascript", "typescript", "java", "kotlin", "php", "go") or unshipped(fn["file"]):
                continue
            body = self._fn_src(fn) or ""
            low = body.lower()
            if "redirect" not in low and "location" not in low:
                continue
            if any(x in low.split(chr(10), 1)[-1] for x in strong):      # 선언 줄 제외 (함수 이름이 safe_redirect 인 경우)
                continue
            params = {str(x).lstrip("$*&").split(":")[0].split("=")[0].strip().lower() for x in fn.get("params", [])}
            for i, ln in enumerate(body.split("\n")):
                var = None
                for tok in (".startswith(", ".startsWith("):
                    k = ln.find(tok)
                    if k > 0 and ln[k + len(tok):k + len(tok) + 3] in ('"/"', "'/'"):
                        j = k
                        while j > 0 and (ln[j - 1].isalnum() or ln[j - 1] in "_$.>-"):
                            j -= 1
                        var = ln[j:k]
                for tok in ("str_starts_with(", "strings.HasPrefix("):
                    k = ln.find(tok)
                    if k >= 0:
                        inner = ln[k + len(tok):].split(")")[0]
                        parts = [x.strip() for x in inner.split(",")]
                        if len(parts) == 2 and parts[1] in ('"/"', "'/'"):
                            var = parts[0]
                if not var:
                    continue
                leaf = var.replace("->", ".").rsplit(".", 1)[-1].lstrip("$").lower()
                if not any(w in leaf for w in self._RWP_NAMES) or "path" in leaf:
                    continue
                if not (any(x in low for x in self._RWP_REQ) or leaf in params):
                    continue
                line = fn["line"] + i
                self.sinks.append({"fid": fid, "rule": "redirect-prefix-only-check", "cat": "REDIRECT", "sev": "medium",
                                   "file": fn["file"], "line": line, "repo": fn["repo"], "args": [], "lib_fallback": True,
                                   "require_source": False, "code": ln.strip()[:200],
                                   "detail": f"리다이렉트 대상 {var} 을 '/' 로 시작하는지만 확인 — '//host' (프로토콜 상대 URL) 와 "
                                             f"'/' 뒤 역슬래시 변형이 통과해 외부 사이트로 보낼 수 있다. 두 번째 문자까지 확인하거나 "
                                             f"호스트를 파싱해 허용 목록과 비교해야 한다 (CWE-601)"})
                n += 1
                break
        if n:
            print(f"[graph] '/' 접두사만 확인하는 리다이렉트 검증 {n}개")

    # 언어 내장 이름공간: JSON.stringify(x) 는 저장소의 stringify() 가 아니다
    _JS_GLOBAL_NS = frozenset((
        "JSON", "Object", "Math", "Array", "Number", "String", "Boolean", "Reflect", "Promise", "console", "Buffer", "process",
        "Date", "RegExp", "Symbol", "Intl", "BigInt", "window", "document", "globalThis", "localStorage", "sessionStorage"))
    _BUILTIN_METHOD_NAMES = frozenset((
        "set", "get", "has", "delete", "add", "clear", "sort", "exec", "test", "push", "pop", "shift", "unshift", "map", "filter",
        "forEach", "reduce", "find", "slice", "splice", "concat", "join", "keys", "values", "entries", "call", "apply", "bind",
        "then", "catch", "finally", "replace", "split", "match", "includes", "indexOf", "append", "getAll", "toString"))

    @staticmethod
    def _key_is_loop_var(src: str, keyed: list) -> bool:
        """keyed = ['target[key]', …] 의 키가 for-in/for-of/forEach/Object.keys·entries 반복 변수인가. (문자열 스캔)"""
        flat = " ".join(src.split())
        for k in keyed:
            key = k[k.find("[") + 1:-1]
            if not key.replace("_", "a").replace("$", "a").isalnum():
                continue
            for head in ("for (const ", "for (let ", "for (var ", "for(const ", "for(let ", "for(var ", "for await (const "):
                pos = flat.find(head)
                while pos >= 0:
                    seg = flat[pos + len(head):pos + len(head) + 80]
                    decl = seg.split(" in ")[0] if " in " in seg else seg.split(" of ")[0] if " of " in seg else ""
                    names = decl.replace("[", " ").replace("]", " ").replace(",", " ").split()
                    if key in names:
                        return True
                    pos = flat.find(head, pos + 1)
            for head in (".forEach(", ".map(", ".reduce("):
                pos = flat.find(head)
                while pos >= 0:
                    seg = flat[pos + len(head):pos + len(head) + 60].split("=>")[0].split("{")[0]
                    names = seg.replace("(", " ").replace(")", " ").replace("[", " ").replace("]", " ").replace(",", " ").split()
                    if key in names and "Object." in flat[max(0, pos - 60):pos] + flat[pos:pos + 10]:
                        return True
                    if key in names and head == ".forEach(":
                        return True
                    pos = flat.find(head, pos + 1)
        return False

    # PHP: 사용자 소유 테이블을 요청의 id 만으로 읽거나 고침 — 소유자 조건이 없다 (IDOR, CWE-639. BolaRay CCS'24 의 축소판).
    # '소유 테이블' 은 저장소 자신에서 배운다: 같은 테이블을 다른 곳에서 user_id = … 로 거르거나 INSERT/CREATE 에 소유자 열이 있을 때만.
    # 그런 근거가 없는 테이블(상품·공지 등 공용 데이터)은 보고하지 않는다.
    _OWN_COLS = frozenset(("user_id", "userid", "uid", "owner_id", "ownerid", "owner", "author_id", "authorid", "created_by", "creator_id",
                           "account_id", "customer_id", "member_id", "client_id", "id_user", "user_uuid"))
    _OWN_TBL = re.compile(r"(?i)\b(from|update|into|table)\s+[`\"']?([A-Za-z_][A-Za-z0-9_]*)")
    _OWN_REQ = ("$_GET", "$_POST", "$_REQUEST", "$request", "$this->request", "$_COOKIE")

    @staticmethod
    def _sql_cmp_cols(tail: str) -> list:
        """WHERE 뒤에서 '열 = 값' 의 열 이름들 (정규식 없이: '=' 왼쪽의 마지막 식별자)."""
        out = []
        parts = tail.split("=")
        for left in parts[:-1]:
            e = len(left.rstrip(" \t`\"'<>!"))
            b = e
            while b > 0 and (left[b - 1].isalnum() or left[b - 1] == "_") and left[b - 1].isascii():
                b -= 1
            if b < e:
                out.append(left[b:e].lower())
        return out

    def _sql_chunks(self, body: str):
        """(종류, 테이블, where 열들, 전체 열 단어들, 위치) — 문장(;) 단위로 본 SQL 조각"""
        pos = 0
        for chunk in body.split(";"):
            start, pos = pos, pos + len(chunk) + 1
            low = chunk.lower()
            if "where" not in low and "insert" not in low and "create table" not in low:
                continue
            m = self._OWN_TBL.search(chunk)
            if not m:
                continue
            kw, table = m.group(1).lower(), m.group(2).lower()
            if table in ("select", "set", "where", "if", "not", "exists"):
                continue
            w = low.find("where")
            if kw in ("into", "table") or w == -1:
                words = set(low.replace("`", " ").replace("(", " ").replace(")", " ").replace(",", " ").split())
                yield ("define", table, [], words, start + m.start())
                continue
            kind = "delete" if "delete" in low[:w] else "update" if kw == "update" else "select"
            head = low[:w].replace("`", " ").replace("(", " ").replace(")", " ").replace(",", " ").replace(".", " ")
            yield (kind, table, self._sql_cmp_cols(chunk[w + 5:]), set(head.split()), start + m.start())

    def _php_owner_check_sinks(self) -> None:
        owned: dict = defaultdict(set)                    # (repo, table) → 소유자 열
        per_fn = []
        for fid, fn in self.funcs.items():
            if fn.get("lang") != "php" or unshipped(fn["file"]):
                continue
            body = self._fn_src(fn) or ""
            if "where" not in body.lower() and "insert" not in body.lower() and "create table" not in body.lower():
                continue
            chunks = list(self._sql_chunks(body))
            for kind, table, cols, words, _ in chunks:
                own = (set(cols) | words) & self._OWN_COLS
                if own:
                    owned[(fn["repo"], table)] |= own
            if fid in self.entries:
                per_fn.append((fid, fn, body, chunks))
        n = 0
        for fid, fn, body, chunks in per_fn:
            low = body.lower()
            path = ((self.entries[fid].get("path") or "") + " " + fn["file"]).lower()
            if "admin" in path or not any(r in body for r in self._OWN_REQ):
                continue
            if any(col in low for col in self._OWN_COLS if col not in ("uid", "owner")):
                continue                                   # 소유자 열을 어디선가 쓴다 — 조건이나 비교가 있을 수 있어 넘어감
            from .logic import ROLE_RE
            if ROLE_RE.search(body):
                continue
            for kind, table, cols, _, pos in chunks:
                oc = owned.get((fn["repo"], table))
                if kind == "define" or not oc or set(cols) & self._OWN_COLS:
                    continue
                idc = [c for c in cols if c == "id" or c.endswith("_id") or c == table.rstrip("s") + "id"]
                if not idc:
                    continue
                line = fn["line"] + body[:pos].count("\n")
                self.sinks.append({"fid": fid, "rule": "php-missing-owner-check", "cat": "AUTH", "sev": "high",
                                   "file": fn["file"], "line": line, "repo": fn["repo"], "args": [], "lib_fallback": True,
                                   "code": (body.split("\n")[line - fn["line"]]).strip()[:200],
                                   "detail": f"{table} 은(는) 다른 곳에서 {', '.join(sorted(oc))} 로 소유자를 가리는 테이블인데, 여기서는 요청의 "
                                             f"{idc[0]} 만으로 {'지움' if kind == 'delete' else '고침' if kind == 'update' else '읽음'} — "
                                             "소유자 조건·비교가 보이지 않음 (IDOR, CWE-639)"})
                n += 1
                break
        if n:
            print(f"[graph] PHP 소유자 확인 누락 후보 {n}개")

    # WordPress: admin-ajax / admin-post 처리기가 권한 확인 없이 사이트 상태를 바꿈 (CWE-862).
    # wp_ajax_x 는 '로그인한 아무 사용자'(구독자 포함)가 부를 수 있고 wp_ajax_nopriv_x 는 비로그인도 부른다 — 설정·사용자·글·DB 를 바꾸려면
    # current_user_can() 이 있어야 한다. WordPress 플러그인 권고에서 XSS 다음으로 많은 유형 (Wordfence 2024: 13%).
    _WP_CAP = re.compile(r"current_user_can\s*\(|\buser_can\s*\(|is_super_admin\s*\(|current_user_can_for_blog\s*\(")
    _WP_NONCE = re.compile(r"check_ajax_referer\s*\(|check_admin_referer\s*\(|wp_verify_nonce\s*\(")
    _WP_WRITE_FNS = frozenset((
        "update_option", "delete_option", "add_option", "update_site_option", "delete_site_option", "wp_update_user", "wp_delete_user",
        "wp_insert_user", "wp_create_user", "wp_set_password", "update_user_meta", "delete_user_meta", "add_user_meta", "wp_delete_post",
        "wp_update_post", "wp_insert_post", "wp_trash_post", "update_post_meta", "delete_post_meta", "wp_delete_attachment",
        "activate_plugin", "deactivate_plugins", "delete_plugins", "switch_theme", "wp_delete_comment", "wp_set_comment_status",
        "set_transient", "delete_transient", "file_put_contents", "unlink", "move_uploaded_file", "wp_handle_upload"))
    _WP_WPDB_WRITE = re.compile(r"\$wpdb\s*->\s*(?:query|insert|update|delete|replace)\s*\(")
    # 권한 확인을 대신 해 주는 것으로 보이는 자체 헬퍼 호출 (이름으로만 판단 — 있으면 보고하지 않는다)
    _WP_HELPER_WORDS = ("permission", "capab", "can_", "authoriz", "authoris", "is_allowed", "verify_user", "verify_request", "verify_access",
                        "check_user", "check_access", "check_admin", "check_role", "security_check", "validate_request")

    def _wp_first_write(self, body: str):
        """(위치, 이름) — 사이트 상태를 바꾸는 첫 호출. 권한 헬퍼로 보이는 호출이 있으면 (None, None)."""
        first = None
        p = body.find("(")
        while p != -1:                                 # 정규식 없이 '이름(' 을 찾는다 (긴 식별자에서도 선형 시간)
            e = p
            while e > 0 and body[e - 1] in " \t":
                e -= 1
            b = e
            while b > 0 and (body[b - 1].isalnum() or body[b - 1] == "_") and body[b - 1].isascii():
                b -= 1
            nm = body[b:e]
            if nm and not nm[0].isdigit():
                low = nm.lower()
                if low.endswith("_can") or any(w in low for w in self._WP_HELPER_WORDS):
                    return None, None
                if first is None and nm in self._WP_WRITE_FNS and body[max(0, b - 2):b] not in ("->", "::"):
                    first = (b, nm)
            p = body.find("(", p + 1)
        m = self._WP_WPDB_WRITE.search(body)
        if m and (first is None or m.start() < first[0]):
            first = (m.start(), "$wpdb->" + m.group(0).split("->")[1].strip(" ("))
        return first if first else (None, None)

    # C/C++: 거의 모든 호출이 반환값을 쓰는 함수인데 여기서만 버림 (Engler SOSP'01 "버그는 일탈 동작", APISan · CWE-252).
    # 함수 목록을 손으로 적지 않고 저장소 자신의 다수결에서 규칙을 얻는다 — 쓰는 곳 10곳 이상, 버리는 곳 10% 이하·2곳 이하일 때만.
    _DEV_MIN_USE = 10

    def _deviant_unchecked_sinks(self) -> None:
        by: dict = {}
        for c in self.calls:
            ru = c.get("ruse")
            if not ru:
                continue
            fn = self.funcs.get(c.get("caller"))
            if not fn or fn.get("lang") not in ("c", "cpp") or unshipped(fn["file"]):
                continue
            u, d = by.setdefault((fn["repo"], c["name"]), ([], []))
            (d if ru == "drop" else u).append((c, fn))
        n = 0
        for (repo, name), (used, dropped) in by.items():
            if not dropped or len(used) < self._DEV_MIN_USE or len(dropped) > 2 or len(dropped) * 10 > len(used) + len(dropped):
                continue
            for c, fn in dropped:
                self.sinks.append({"fid": fn["id"], "rule": "c-deviant-unchecked-return", "cat": "MEMORY", "sev": "medium",
                                   "file": fn["file"], "line": c["line"], "repo": repo, "args": [], "local_proof": True,
                                   "code": (c.get("code") or "")[:200],
                                   "detail": f"{name}() 의 반환값을 이 저장소의 다른 {len(used)}곳은 모두 쓰는데 여기서만 버림 — "
                                             "실패·오류를 놓칠 수 있다 (CWE-252)"})
                n += 1
        if n:
            print(f"[graph] 반환값 확인의 다수결 일탈 후보 {n}개")

    # C/C++: 압축 파일 항목 이름을 읽는 함수가 같은 함수에서 파일을 만들면서 ".." 검사가 없다 (Zip Slip, CWE-22).
    _ARC_NAME = frozenset(("mz_zip_reader_file_stat", "mz_zip_reader_get_filename", "zip_get_name", "zip_stat_index",
                           "unzGetCurrentFileInfo", "unzGetCurrentFileInfo64", "archive_entry_pathname",
                           "archive_entry_pathname_w", "archive_entry_pathname_utf8", "th_get_pathname"))
    _ARC_WRITE = frozenset(("mz_zip_reader_extract_to_file", "mz_zip_reader_extract_file_to_file", "fopen", "fopen64", "_wfopen",
                            "open", "creat", "ofstream", "create_directories", "create_directory", "mkdir", "_mkdir",
                            "CreateFileA", "CreateFileW", "CreateFile", "CreateDirectoryA", "CreateDirectoryW"))
    _ARC_GUARD = ('".."', "'.'", "lexically_", "realpath", "canonical", "NODOTDOT", "raversal", "anitiz", "is_safe", "safe_path",
                  "basename", "PathIsRelative", "_fullpath", "GetFullPathName", "is_subpath", "is_relative", "escape")

    def _c_archive_extract_sinks(self) -> None:
        by: dict = {}
        for c in self.calls:
            if c["name"] in self._ARC_NAME or c["name"] in self._ARC_WRITE:
                by.setdefault(c.get("caller"), []).append(c)
        n = 0
        for fid, cs in by.items():
            fn = self.funcs.get(fid)
            if not fn or fn.get("lang") not in ("c", "cpp") or unshipped(fn["file"]):
                continue
            names = [c for c in cs if c["name"] in self._ARC_NAME]
            if not names:
                continue
            first = min(c["line"] for c in names)
            writes = [c for c in cs if c["name"] in self._ARC_WRITE and c["line"] > first]
            if not writes:
                continue
            body = self._fn_src(fn) or ""
            if not body or any(g in body for g in self._ARC_GUARD):
                continue
            w = min(writes, key=lambda c: c["line"])
            self.sinks.append({"fid": fid, "rule": "c-archive-entry-path", "cat": "PATH", "sev": "high", "file": fn["file"],
                               "line": w["line"], "repo": fn["repo"], "args": [], "local_proof": True,
                               "code": (w.get("code") or "")[:200],
                               "detail": f"압축 항목 이름({names[0]['name']})을 읽은 뒤 {w['name']}() 로 파일을 만드는데 "
                                         "이 함수에 '..'·절대 경로 검사가 없다 — 풀 폴더 밖에 쓸 수 있다 (Zip Slip, CWE-22)"})
            n += 1
        if n:
            print(f"[graph] 압축 항목 이름 검사 없는 풀기 {n}개")

    # C/C++: 셸 명령을 printf 식으로 조립해 popen/system (또는 그것을 감싼 저장소 함수) 에 넘기는데, 같은 저장소의 다른 곳은
    # 끼워 넣는 값을 quote/escape 함수로 감싸고 이 함수만 매개변수를 그대로 끼워 넣는다 (CWE-78).
    _SHQ_EXEC = frozenset(("popen", "system", "_popen", "_wpopen", "_wsystem"))
    _SHQ_STR = ("char*", "wchar_t*", "gchar*", "TCHAR*", "WCHAR*")

    def _c_shell_quote_deviation(self) -> None:
        by: dict = {}
        for c in self.calls:
            by.setdefault(c.get("caller"), []).append(c)
        wrap: dict = {}
        for fid, cs in by.items():
            fn = self.funcs.get(fid)
            if not fn or fn.get("lang") not in ("c", "cpp") or fn.get("kind") == "file":
                continue
            ps = fn.get("params") or []
            if any(c["name"] in self._SHQ_EXEC and c.get("args") and (c["args"][0].get("text") or "").strip() in ps for c in cs):
                wrap.setdefault(fn["repo"], set()).add(fn["name"].split("::")[-1])
        sites: dict = {}
        for fid, cs in by.items():
            fn = self.funcs.get(fid)
            if not fn or fn.get("lang") not in ("c", "cpp") or fn.get("kind") == "file":
                continue
            names = self._SHQ_EXEC | wrap.get(fn["repo"], set())
            ex = [c for c in cs if c["name"] in names and c.get("args") and not c.get("recv")]
            if not ex:
                continue
            qn = {c["name"] for c in cs if "quote" in c["name"].lower() or "escape" in c["name"].lower()}
            compact = None
            for e in ex:
                v = (e["args"][0].get("text") or "").strip()
                fm = [c for c in cs if "printf" in c["name"].lower() and c["line"] <= e["line"] and c.get("args")
                      and (c["args"][0].get("text") or "").strip() == v]
                if not v.isidentifier() or not fm:
                    continue
                pc = max(fm, key=lambda c: c["line"])
                texts = [(a.get("text") or "").strip() for a in pc["args"][1:]]
                if compact is None:
                    compact = "".join((self._fn_src(fn) or "").split())
                quoted = any(q + "(" in t for t in texts for q in qn)
                for t in texts:
                    i = compact.find(t + "=") if t.isidentifier() else -1
                    while i >= 0 and not quoted:
                        quoted = any(q + "(" in compact[i + len(t) + 1:i + len(t) + 40] for q in qn)
                        i = compact.find(t + "=", i + 1)
                pt = fn.get("param_types") or {}
                plain = [t for t in texts if t in (fn.get("params") or []) and pt.get(t) in self._SHQ_STR]
                sites.setdefault(fn["repo"], []).append((fid, fn, pc, e, quoted, plain, bool(qn)))
        n = 0
        for repo, ss in sites.items():
            if sum(1 for x in ss if x[4]) < 2:
                continue                               # 인용해서 넣는 것이 이 저장소의 관례라고 볼 만큼(2곳 이상) 있어야 한다
            for fid, fn, pc, e, quoted, plain, has_q in ss:
                if quoted or has_q or not plain or unshipped(fn["file"]):
                    continue
                self.sinks.append({"fid": fid, "rule": "c-shell-quote-deviation", "cat": "CMDI", "sev": "high", "file": fn["file"],
                                   "line": pc["line"], "repo": repo, "args": [], "local_proof": True,
                                   "code": (pc.get("code") or "")[:200],
                                   "detail": f"매개변수 {', '.join(plain[:3])} 를 인용 없이 셸 명령에 끼워 넣어 {e['name']}() 로 실행한다 — "
                                             "이 저장소의 다른 곳은 quote/escape 함수로 감싼다 (CWE-78)"})
                n += 1
        if n:
            print(f"[graph] 인용 없이 조립한 셸 명령 {n}개")

    def _wp_missing_capability_sinks(self) -> None:
        n = 0
        for fid, e in list(self.entries.items()):
            fn = self.funcs.get(fid)
            path = e.get("path") or ""
            if not fn or fn.get("lang") != "php" or "admin-ajax.php?action=" not in path or unshipped(fn["file"]):
                continue
            body = self._fn_src(fn) or ""
            if self._WP_CAP.search(body):
                continue
            pos, what = self._wp_first_write(body)
            if pos is None:
                continue
            if any(x.get("rule") == "wp-ajax-missing-capability" and x.get("fid") == fid for x in self.sinks):
                continue
            nonce = bool(self._WP_NONCE.search(body))
            line = fn["line"] + body[:pos].count("\n")
            self.sinks.append({"fid": fid, "rule": "wp-ajax-missing-capability", "cat": "AUTH", "sev": "medium" if nonce else "high",
                               "file": fn["file"], "line": line, "repo": fn["repo"], "args": [], "lib_fallback": True,
                               "code": (body.split("\n")[line - fn["line"]] if body else "").strip()[:200],
                               "detail": f"WordPress AJAX 처리기 {fn['name']}() 가 current_user_can() 없이 {what} 로 상태를 바꿈 — "
                                         + ("nonce 확인은 있으나 권한 확인이 아니다 (nonce 가 낮은 권한 사용자 화면에 노출되면 누구나 호출)"
                                            if nonce else "nonce·권한 확인이 모두 없음 (로그인한 아무 사용자 또는 CSRF 로 호출 가능)")
                                         + " (CWE-862)"})
            n += 1
        if n:
            print(f"[graph] WordPress AJAX 처리기의 권한 확인 누락 후보 {n}개")

    def _clone_known_vuln_sinks(self) -> None:
        """알려진 취약 함수(패치 전)의 복제본: 패치가 지운 줄은 다 있고, 패치가 넣은 줄은 없고, 패치 전 함수와 줄 단위로 닮은 함수.
        복사·벤더링·포크로 들어온 코드에 패치가 빠진 경우를 잡는다. 판정은 analyzer/code/clones.py, 서명은 data/clone_signatures.json."""
        from . import clones
        db = clones.load_db()
        if not db or not len(db):
            return
        by_file: dict = defaultdict(list)
        for fid, fn in self.funcs.items():
            if fn.get("kind") == "file" or not fn.get("end_line") or fn["end_line"] - fn["line"] + 1 < clones.MIN_LINES:
                continue
            if clones.family(fn.get("lang"), fn["file"]) not in db.langs or unshipped(fn["file"]):
                continue
            by_file[(fn["repo"], fn["file"])].append(fid)
        hits = []                                          # (repo, file, 시작 줄, 끝 줄, fid, 일치 결과)
        for (repo, file), fids in by_file.items():
            lines = self._file_lines(repo, file)
            fam = clones.family(self.funcs[fids[0]].get("lang"), file)
            among = db.candidates(fam, "\n".join(lines)) if lines else []
            if not among:
                continue                                   # 어떤 서명의 대표 낱말도 없는 파일 — 함수별 정규화를 하지 않는다
            for fid in fids:
                fn = self.funcs[fid]
                for m in db.match(self._fn_src(fn) or "", fam, file, among):
                    hits.append((repo, file, fn["line"], fn["end_line"], fid, m))
        n = 0
        best: dict = {}                                    # 함수 하나에 서명이 여럿 맞으면 (같은 결함의 포크별 CVE 등) 가장 닮은 것 하나만
        for h in hits:
            if h[4] not in best or h[5]["sim"] > best[h[4]][5]["sim"]:
                best[h[4]] = h
        for repo, file, a, b, fid, m in hits:
            sig = m["sig"]
            if best[fid][5] is not m:
                continue
            # 같은 서명이 안쪽 함수와 그것을 감싼 바깥 함수에 함께 맞으면 더 닮은 쪽만 남긴다
            if any(o[0] == repo and o[1] == file and o[5]["sig"] is sig and o[4] != fid and
                   (o[2] <= a and b <= o[3] or a <= o[2] and o[3] <= b) and
                   (o[5]["sim"], -(o[3] - o[2])) > (m["sim"], -(b - a)) for o in hits):
                continue
            fn = self.funcs[fid]
            also = sorted(set(str(o[5]["sig"].get("id")) for o in hits if o[4] == fid and o[5] is not m) - {str(sig.get("id"))})
            line = a + m["line_off"]
            src = self._file_lines(repo, file)
            self.sinks.append({"fid": fid, "rule": "clone-known-vuln", "cat": sig.get("cat") or "CUSTOM", "sev": "high",
                               "file": file, "line": line, "repo": repo, "args": [], "lib_fallback": True,
                               "code": (src[line - 1] if 0 < line <= len(src) else "").strip()[:200],
                               "detail": f"알려진 취약점 {sig.get('id')} 의 패치 전 함수 {sig.get('name')}() 와 같은 코드 — "
                                         f"{fn['name']}() 에 패치가 지운 줄 {m['matched']}개가 모두 있고 패치가 넣은 줄은 없다 "
                                         f"(줄 유사도 {m['sim']:.2f}). 복사·벤더링·포크한 코드에 패치가 빠졌는지 확인"
                                         + (f" ({sig['url']})" if sig.get("url") else "")
                                         + (f" — 같은 함수에 맞는 다른 서명: {', '.join(also[:5])}" if also else "")})
            n += 1
        if n:
            print(f"[graph] 알려진 취약 함수의 복제본 후보 {n}개")

    def _fail_open_secret_sinks(self) -> None:
        """if SECRET: (요청 값과 SECRET 비교 → 거부) 형태에서 SECRET 미설정 시 거부 분기가 없는 Python 함수.
        같은 함수에 `if not SECRET:` 로 거부하는 분기가 있거나 else/elif 가 붙어 있으면 fail-closed 로 보고 넘어간다."""
        n = 0
        for fid, fn in self.funcs.items():
            if fn.get("lang") != "python" or fn.get("kind") == "file" or unshipped(fn["file"]):
                continue
            body = self._fn_src(fn) or ""
            if "if " not in body or not any(w in body.lower() for w in self._FOS_WORDS):
                continue
            lines = body.split("\n")
            for i, ln in enumerate(lines):
                st = ln.strip()
                if not (st.startswith("if ") and st.endswith(":")):
                    continue
                name = st[3:-1].strip()
                if not name or not all(part.isidentifier() for part in name.split(".")) or name.count(".") > 2:
                    continue
                leaf = name.rsplit(".", 1)[-1].lower()
                if not any(w in leaf for w in self._FOS_WORDS):
                    continue
                ind = len(ln) - len(ln.lstrip())
                blk, j = [], i + 1
                while j < len(lines):
                    lj = lines[j]
                    if lj.strip() and len(lj) - len(lj.lstrip()) <= ind:
                        break
                    blk.append(lj)
                    j += 1
                nxt = lines[j].strip() if j < len(lines) else ""
                if nxt.startswith(("else:", "elif ")):
                    continue                               # 미설정 분기가 따로 있다
                btxt = "\n".join(blk)
                cmp_ = any(f in btxt for f in ("!= " + name, "== " + name, name + " !=", name + " ==")) or \
                    ("compare_digest(" in btxt and name in btxt)
                # 변형: 검증기/비밀값이 설정됐을 때만 인증 미들웨어를 단다 — if self._token_verifier: app.add_middleware(AuthenticationMiddleware, …)
                reg = "add_middleware(" in btxt and "uth" in btxt
                if not reg and (not cmp_ or not any(d in btxt for d in self._FOS_DENY)):
                    continue
                if reg:
                    # 블록 밖에서 같은 값을 받는 보안 미들웨어를 항상 다는 경우는 미설정 처리가 그 미들웨어에 있다
                    rest = chr(10).join(lines[:i] + lines[j:]).replace(chr(10), " ")
                    segs = rest.split("add_middleware(")[1:]
                    if any(name in sg[:200] or any(w in sg[:60].lower() for w in ("secur", "guard", "protect", "requireauth"))
                           for sg in segs):
                        continue
                if ("if not " + name) in body or (name + " is None") in body:
                    continue                               # 미설정이면 거부/별도 처리
                if "." not in name:
                    flines = self._file_lines(fn["repo"], fn["file"]) or []
                    org = [l for l in flines if l.startswith(name + " =") or l.startswith(name + ":")]
                    if not org or not any(o in l for l in org for o in self._FOS_ORIGIN):
                        continue                           # 설정에서 오는 모듈 상수만 (지역 변수·파라미터 제외)
                line = (fn.get("line") or 1) + i
                if any(x.get("rule") == "auth-fail-open-unset-secret" and
                       (x.get("fid") == fid or (x.get("file"), x.get("line"), x.get("repo")) == (fn["file"], line, fn["repo"]))
                       for x in self.sinks):
                    break                                  # 같은 줄을 감싸는 바깥/안쪽 함수가 둘 다 걸리는 중복 방지
                self.sinks.append({"fid": fid, "rule": "auth-fail-open-unset-secret", "cat": "AUTH", "sev": "high",
                                   "file": fn["file"], "line": line, "repo": fn["repo"], "args": [],
                                   "lib_fallback": True, "code": st[:200],
                                   "detail": (f"{fn['name']}() 는 {name} 이 설정돼 있을 때만 인증 미들웨어를 등록한다 — 설정하지 않으면 "
                                              f"앱 전체가 인증 없이 뜬다 (fail-open · CWE-306/1188). 미설정이면 기동을 거부하거나 "
                                              f"로컬 전용으로 제한해야 한다") if reg else
                                             (f"{fn['name']}() 는 {name} 이 설정돼 있을 때만 요청의 토큰을 비교한다 — 설정하지 않으면 "
                                              f"검사 블록이 통째로 건너뛰어져 누구나 통과한다 (fail-open · CWE-636/306). "
                                              f"`if not {name}: 거부` 로 바꿔 미설정을 거부로 처리해야 한다")})
                n += 1
                break
        if n:
            print(f"[graph] 비밀값 미설정 시 통과하는 인증 검사(fail-open) 후보 {n}개")

    # 같은 내부 헬퍼를 부르는 형제 메서드 중 권한 검사 누락 (Engler et al. SOSP'01 일탈 동작, CWE-862)
    _HAZ_FIELD = re.compile(r"(?i)author|permission|acl|entitle|access|policy|security")
    _HAZ_SKIPTYPE = re.compile(r"(?i)^(?:String|int|long|boolean|double|float|char|byte|short|Logger|"
                               r"List|Set|Map|Collection|Optional|Object)$")

    def _helper_authz_sinks(self) -> None:
        n = 0
        for (repo, cname), clist in list(self.classes.items()):
            for cc in clist:
                if unshipped(cc.get("file") or ""):
                    continue
                fields = cc.get("fields") or {}
                afields = [f for f, ty in fields.items()
                           if (self._HAZ_FIELD.search(f) or self._HAZ_FIELD.search(str(ty)))
                           and not self._HAZ_SKIPTYPE.match(str(ty))]
                if not afields:
                    continue
                mids = [m for m in (cc.get("methods") or []) if m in self.funcs]
                if len(mids) < 4:
                    continue
                own = {self.funcs[m]["name"] for m in mids}
                checks, calls_of = {}, {}
                for m in mids:
                    cl = self._calls_by_caller.get(m, [])
                    calls_of[m] = cl
                    checks[m] = any((c.get("recv") or "") in afields or
                                    any(f + "." + (c.get("name") or "") in (c.get("code") or "") for f in afields)
                                    for c in cl)
                # 내부 헬퍼별로 호출자를 모은다
                by_helper = defaultdict(list)
                for m in mids:
                    for c in calls_of[m]:
                        if (c.get("name") or "") in own and c["name"] != self.funcs[m]["name"]:
                            by_helper[c["name"]].append((m, c))
                for helper, lst in by_helper.items():
                    callers = {m for m, _c in lst}
                    if len(callers) < 3:
                        continue
                    guarded = {m for m in callers if checks[m]}
                    if len(guarded) < 2 or len(guarded) < 0.6 * len(callers):
                        continue
                    for m, c in lst:
                        if m in guarded:
                            continue
                        nm = self.funcs[m]["name"] or ""
                        if self._DV_OPEN.search(nm):
                            continue
                        if any(s.get("rule") == "helper-sibling-missing-authz" and s.get("fid") == m for s in self.sinks):
                            continue
                        self.sinks.append({"fid": m, "rule": "helper-sibling-missing-authz", "cat": "AUTH",
                                           "sev": "high", "file": self.funcs[m]["file"], "line": c["line"],
                                           "repo": repo, "args": [], "lib_fallback": True,
                                           "code": (c.get("code") or "")[:200],
                                           "detail": f"{cname} 에서 {helper}() 를 호출하는 메서드 {len(callers)}개 중 "
                                                     f"{len(guarded)}개는 {afields[0]} 로 권한을 확인하는데 {nm}() 에는 "
                                                     f"확인이 없음 — 같은 동작 경로를 권한 검사 없이 타므로 권한 검사 누락 의심 "
                                                     f"(형제 메서드와 다른 일탈 동작, CWE-862)"})
                        n += 1
        if n:
            print(f"[graph] 같은 헬퍼를 부르는 형제 대비 권한 검사 누락 후보 {n}개")

    # 인증용 식별자를 원시 경로에서 직접 파싱 (CWE-289 Authentication Bypass by Alternate Name)
    _PPI_RAWPATH = re.compile(r"getServletPath\(\)|getRequestURI\(\)|getPathInfo\(\)|getRequestURL\(\)")
    _PPI_CUT = re.compile(r"substringBetween|substringAfter|substringBefore|\.substring\(|\.split\(|indexOf\(|"
                          r"lastIndexOf\(|StringUtils\.|Pattern\.|\.matcher\(")
    _PPI_IDNAME = re.compile(r"(?i)appid|app_id|clientid|client_id|tenant|account|namespace|owner|subject|"
                             r"principal|user(?:name|id)?$|key$|id$")
    # 파싱한 식별자를 형식 검증에 통과시키면(통과 못하면 null/거부) 핸들러와의 불일치가 막힌다
    _PPI_VALIDATE = re.compile(r"(?i)^(?:validate|isvalid|sanitiz|canonicaliz|normaliz|assertvalid|checkvalid)")
    _PPI_SECRET = re.compile(r"(?i)secret|accesskey|access_key|credential|apikey|api_key|signkey|sign_key|token|password")

    def _path_parsed_identity_sinks(self) -> None:
        n = 0
        for (repo, cname), clist in list(self.classes.items()):
            for cc in clist:
                if unshipped(cc.get("file") or ""):
                    continue
                mids = [m for m in (cc.get("methods") or []) if m in self.funcs]
                if not mids or self.funcs[mids[0]].get("lang") != "java":
                    continue
                # 비밀키·자격증명 조회가 이 클래스 안에 있는가 (메서드 이름 또는 호출 이름)
                secret_use = False
                for m in mids:
                    if self._PPI_SECRET.search(self.funcs[m].get("name") or ""):
                        secret_use = True
                        break
                    for c in self._calls_by_caller.get(m, []):
                        if self._PPI_SECRET.search(c.get("name") or ""):
                            secret_use = True
                            break
                    if secret_use:
                        break
                if not secret_use:
                    continue
                for m in mids:
                    fn = self.funcs[m]
                    body = self._fn_src(fn) or ""
                    if not self._PPI_RAWPATH.search(body) or not self._PPI_CUT.search(body):
                        continue
                    # 잘라낸 값을 담는 변수 이름이 식별자처럼 보여야 한다
                    idv = [v for v, lst in (fn.get("assigns") or {}).items()
                           if self._PPI_IDNAME.search(v) and any(self._PPI_CUT.search(a.get("text") or "")
                                                                 for a in lst)]
                    if not idv:
                        continue
                    if any(self._PPI_VALIDATE.search(c.get("name") or "")
                           and any(v in (c.get("code") or "") for v in idv)
                           for c in self._calls_by_caller.get(m, [])):
                        continue                       # 식별자를 형식 검증에 통과시킨다 (검증 실패 시 null/거부)
                    line = next((a.get("line") for v in idv for a in (fn.get("assigns") or {}).get(v, [])
                                 if self._PPI_CUT.search(a.get("text") or "") and a.get("line")), fn["line"])
                    if any(s.get("rule") == "auth-path-parsed-identity" and s.get("fid") == m for s in self.sinks):
                        continue
                    lines = self._file_lines(repo, fn["file"]) or []
                    self.sinks.append({"fid": m, "rule": "auth-path-parsed-identity", "cat": "AUTH", "sev": "high",
                                       "file": fn["file"], "line": line, "repo": repo, "args": [],
                                       "lib_fallback": True,
                                       "code": (lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""),
                                       "detail": f"{cname}.{fn['name']}() 가 원시 요청 경로(getServletPath 등)를 직접 잘라 "
                                                 f"식별자 {idv[0]} 를 만들고, 같은 클래스가 그 식별자로 비밀키·자격증명을 찾는다 — "
                                                 f"프레임워크가 해석한 경로 변수와 값이 달라질 수 있어(인코딩·중복 슬래시·"
                                                 f"세그먼트 누락) 다른 주체의 키로 검증되거나 식별자가 null 이 되어 검증이 "
                                                 f"생략될 수 있다 (CWE-289). 핸들러와 같은 방식으로 해석한 값을 쓰거나 "
                                                 f"식별자를 못 구하면 거부해야 한다"})
                    n += 1
        if n:
            print(f"[graph] 인증용 식별자를 원시 경로에서 파싱하는 후보 {n}개")

    # 같은 인터페이스 구현 사이의 경로 정규화 불일치 (CWE-41 Path Equivalence · 일탈 동작)
    _NMM_REQPATH = re.compile(r"getPathWithinApplication|getServletPath\(\)|getRequestURI\(\)|getPathInfo\(\)|"
                              r"getRequestURL\(\)|RequestURI\b")
    _NMM_MATCH = re.compile(r"(?i)match|\.equals\(|\.startswith\(")   # pathMatches( 처럼 점 없는 호출도 포함
    _NMM_NORM = re.compile(r"(?i)normaliz|canonical|removetrailing|striptrailing|trimtrailing|cleanpath|"
                           r"tolowercase\(\)|urldecode|decodeuri|removedotsegments|\.strip\(")
    _NMM_SECIFACE = re.compile(r"(?i)filter|chain|resolver|matcher|interceptor|guard|auth|security|access")

    def _norm_mismatch_sinks(self) -> None:
        n = 0
        groups = defaultdict(list)                 # (repo, 인터페이스, 메서드이름) -> [(클래스, 메서드)]
        for base, clist in list(self.implementers.items()):
            if not self._NMM_SECIFACE.search(base or ""):
                continue
            for cc in clist:
                if unshipped(cc.get("file") or ""):
                    continue
                for mid in (cc.get("methods") or []):
                    m = self.funcs.get(mid)
                    if not m or m.get("lang") != "java":
                        continue
                    body = self._fn_src(m) or ""
                    if not self._NMM_REQPATH.search(body) or not self._NMM_MATCH.search(body):
                        continue
                    groups[(m["repo"], base, m["name"])].append((cc, mid, body))
        for (repo, base, mname), lst in groups.items():
            if len({id(cc) for cc, _m, _b in lst}) < 2:
                continue
            def normalizes(cc, mid, body):
                if self._NMM_NORM.search(body):
                    return True
                # 같은 클래스의 도우미가 정규화하고 그 도우미를 부르면 정규화한 것으로 본다
                for c in self._calls_by_caller.get(mid, []):
                    if self._NMM_NORM.search(c.get("name") or ""):
                        return True
                return False
            marks = [(cc, mid, normalizes(cc, mid, b)) for cc, mid, b in lst]
            ok = [cc["name"] for cc, _m, v in marks if v]
            bad = [(cc, mid) for cc, mid, v in marks if not v]
            if not ok or not bad:
                continue
            for cc, mid in bad:
                if any(s.get("rule") == "resolver-normalization-mismatch" and s.get("fid") == mid for s in self.sinks):
                    continue
                m = self.funcs[mid]
                self.sinks.append({"fid": mid, "rule": "resolver-normalization-mismatch", "cat": "AUTH", "sev": "high",
                                   "file": m["file"], "line": m["line"], "repo": repo, "args": [],
                                   "lib_fallback": True, "code": (self._fn_src(m) or "").split("\n")[0].strip()[:200],
                                   "detail": f"{base} 를 구현하는 {cc['name']}.{mname}() 는 요청 경로를 정규화하지 않고 매칭한다 — "
                                             f"같은 인터페이스의 {', '.join(ok[:2])} 는 정규화한다. 끝 슬래시·대소문자·"
                                             f"인코딩이 다른 변형 경로(/admin/ 등)가 설정된 체인에 매칭되지 않아 "
                                             f"필터·권한 검사를 건너뛸 수 있다 (CWE-41 경로 동등성)"})
                n += 1
        if n:
            print(f"[graph] 같은 인터페이스 구현 간 경로 정규화 불일치 후보 {n}개")

    # 클래스 기반 뷰에서 self.get_object() 를 우회한 직접 조회 (CWE-639 / queryset 범위 필터 무력화)
    _QSB_VIEWBASE = re.compile(r"(?i)apiview|viewset|generic|listcreate|retrieve|update|destroy|detailview|"
                               r"listview|modelview|admin$|modeladmin")
    _QSB_HANDLER = re.compile(r"^(?:get|post|put|patch|delete|head|retrieve|list|create|update|"
                              r"partial_update|destroy|changelist_view|changeform_view|change_view|"
                              r"add_view|delete_view|history_view|render_change_form|response_change)$")   # Django admin 뷰 메서드 포함
    _QSB_REQKEY = re.compile(r"kwargs\[|self\.kwargs|request\.(?:GET|POST|data|query_params)|"
                             r"\bpk\b|\bobject_id\b|\bid\b")
    _QSB_DIRECT = re.compile(r"get_object_or_404|\.objects\.")

    def _queryset_bypass_sinks(self) -> None:
        n = 0
        for (repo, cname), clist in list(self.classes.items()):
            for cc in clist:
                if unshipped(cc.get("file") or ""):
                    continue
                mids = [m for m in (cc.get("methods") or []) if m in self.funcs]
                if not mids or self.funcs[mids[0]].get("lang") != "python":
                    continue
                if not any(self._QSB_VIEWBASE.search(b or "") for b in (cc.get("bases") or [])):
                    continue
                ftext = "\n".join(self._file_lines(repo, cc.get("file") or "") or [])
                if "get_object" not in ftext and "get_queryset" not in ftext:
                    continue       # 이 파일이 프레임워크 조회를 쓰지 않으면 비교 대상이 없다
                for m in mids:
                    fn = self.funcs[m]
                    if not self._QSB_HANDLER.match(fn.get("name") or ""):
                        continue
                    body = self._fn_src(fn) or ""
                    if "self.get_object(" in body or "self.get_queryset(" in body:
                        continue                               # 프레임워크 조회를 쓰고 있다
                    if "request.user" in body or "self.request.user" in body:
                        continue                               # 요청자와 대조하는 객체 수준 검사가 있다
                    lines = body.split("\n")
                    for i, ln in enumerate(lines):
                        if not self._QSB_DIRECT.search(ln) or not self._QSB_REQKEY.search(ln):
                            continue
                        if ".objects." in ln and not re.search(r"\.objects\.(?:get|filter|first|last)\b", ln):
                            continue
                        line = (fn.get("line") or 1) + i
                        if any(s.get("rule") == "view-queryset-bypass" and s.get("fid") == m for s in self.sinks):
                            break
                        self.sinks.append({"fid": m, "rule": "view-queryset-bypass", "cat": "AUTH", "sev": "high",
                                           "file": fn["file"], "line": line, "repo": repo, "args": [],
                                           "lib_fallback": True, "code": ln.strip()[:200],
                                           "detail": f"{cname}.{fn['name']}() 가 self.get_object() 대신 모델을 직접 조회한다 — "
                                                     f"클래스에 걸린 조직·소유자 범위 필터(get_queryset/믹스인)가 적용되지 않아 "
                                                     f"요청자가 접근할 수 없는 객체도 식별자만 알면 읽거나 바꿀 수 있다 "
                                                     f"(CWE-639). self.get_object() 또는 범위가 걸린 queryset 으로 조회해야 함"})
                        n += 1
                        break
        if n:
            print(f"[graph] 뷰의 범위 필터 우회 직접 조회 후보 {n}개")

    # AuthenticationProvider 가 계정 상태 검사 없이 토큰 발급 (Spring Security UserDetailsChecker 계약, CWE-287)
    _APC_TOKEN = re.compile(r"new\s+\w+Token\s*\(")   # new XxxAuthenticationToken( — redos SAFE
    _APC_CHECK = re.compile(r"UserDetailsChecker|AccountStatus|preAuthenticationChecks|postAuthenticationChecks|"
                            r"isEnabled\(\)|isAccountNonLocked\(\)|isAccountNonExpired\(\)|"
                            r"isCredentialsNonExpired\(\)|DisabledException|LockedException|AccountExpiredException|"
                            r"CredentialsExpiredException|\.check\(")

    def _auth_provider_check_sinks(self) -> None:
        n = 0
        for (repo, cname), clist in list(self.classes.items()):
            for cc in clist:
                if unshipped(cc.get("file") or ""):
                    continue
                bases = cc.get("bases") or []
                if not any("AuthenticationProvider" in (b or "") for b in bases):
                    continue
                ftext = "\n".join(self._file_lines(repo, cc.get("file") or "") or [])
                if self._APC_CHECK.search(ftext):
                    continue                               # 이 파일에서 이미 계정 상태를 확인한다
                for mid in (cc.get("methods") or []):
                    fn = self.funcs.get(mid)
                    if not fn or fn.get("lang") != "java" or (fn.get("name") or "") != "authenticate":
                        continue
                    body = self._fn_src(fn) or ""
                    if "UserDetails" not in body or not self._APC_TOKEN.search(body):
                        continue                           # UserDetails 로 토큰을 만드는 형태만
                    # 같은 클래스 도우미가 확인하면 제외
                    if any(self._APC_CHECK.search(self._fn_src(self.funcs[m2]) or "")
                           for m2 in (cc.get("methods") or []) if m2 in self.funcs and m2 != mid):
                        continue
                    lines = body.split("\n")
                    off = next((i for i, l in enumerate(lines) if self._APC_TOKEN.search(l)), 0)
                    line = (fn.get("line") or 1) + off
                    if any(s.get("rule") == "auth-provider-no-account-check" and s.get("fid") == mid
                           for s in self.sinks):
                        continue
                    self.sinks.append({"fid": mid, "rule": "auth-provider-no-account-check", "cat": "AUTH",
                                       "sev": "high", "file": fn["file"], "line": line, "repo": repo, "args": [],
                                       "lib_fallback": True, "code": lines[off].strip()[:200] if lines else "",
                                       "detail": f"{cname}.authenticate() 가 UserDetails 로 인증 토큰을 만들면서 계정 상태를 "
                                                 f"확인하지 않는다 — AuthenticationProvider 는 UserDetailsChecker 로 "
                                                 f"비활성·잠김·만료 계정을 거부해야 한다 (Spring Security 의 "
                                                 f"pre/postAuthenticationChecks 계약). 정지된 계정이 인증을 통과할 수 있다 "
                                                 f"(CWE-287)"})
                    n += 1
        if n:
            print(f"[graph] 계정 상태 검사 없는 AuthenticationProvider {n}개")

    # ORM 자격증명 컬럼의 비밀 표시 누락 (같은 저장소가 secret=True 를 쓰는데 하나만 빠짐 — 일탈 동작)
    _OSC_NAMES = ("token", "password", "passwd", "secret", "api_key", "apikey", "session_key", "refresh_token",
                  "access_token", "private_key", "otp_secret", "totp_secret", "password_hash")
    _OSC_BASE = ("table", "model", "document", "base")

    def _orm_secret_column_sinks(self) -> None:
        n = 0
        files = defaultdict(set)
        for fn in self.funcs.values():
            if fn.get("lang") == "python" and not unshipped(fn["file"]):
                files[fn["repo"]].add(fn["file"])
        for repo, flist in files.items():
            texts = {f: self._file_lines(repo, f) or [] for f in flist}
            if not any("secret=True" in "\n".join(ls) for ls in texts.values()):
                continue                                   # 이 저장소는 비밀 표시를 쓰지 않는다
            for file, ls in texts.items():
                cls, cls_ind = None, -1
                for i, line in enumerate(ls):
                    s = line.strip()
                    ind = len(line) - len(line.lstrip())
                    if s.startswith("class ") and "(" in s:
                        bases = s.split("(", 1)[1].split(")", 1)[0].lower()
                        cls = s[6:].split("(", 1)[0].strip() if any(b in bases for b in self._OSC_BASE) else None
                        cls_ind = ind
                        continue
                    if cls is None or not s or ind <= cls_ind:
                        if s and ind <= cls_ind:
                            cls = None
                        continue
                    if s.startswith(("#", "def ", "@", "async ")) or "=" not in s:
                        continue
                    lhs, rhs = s.split("=", 1)
                    if rhs.startswith("="):
                        continue
                    name = lhs.split(":", 1)[0].strip()
                    if name.lower() not in self._OSC_NAMES:
                        continue
                    rhs = rhs.strip()
                    ctor = rhs.split("(", 1)[0].strip()
                    if "(" not in rhs or not ctor[:1].isupper():
                        continue                           # 컬럼 생성자 호출이 아니다
                    if ctor in ("Secret", "SecretStr", "Password", "PasswordField"):
                        continue
                    span = " ".join(x.strip() for x in ls[i:i + 5])
                    if "secret=True" in span or "exclude=True" in span or "write_only=True" in span:
                        continue
                    fid = self.file_scope.get((repo, file)) or next(
                        (f["id"] for f in self.funcs.values() if f["repo"] == repo and f["file"] == file), None)
                    if not fid:
                        continue
                    if any(sk.get("rule") == "orm-secret-column-unmarked" and sk.get("file") == file
                           and sk.get("line") == i + 1 for sk in self.sinks):
                        continue
                    self.sinks.append({"fid": fid, "rule": "orm-secret-column-unmarked", "cat": "AUTH", "sev": "high",
                                       "file": file, "line": i + 1, "repo": repo, "args": [], "lib_fallback": True,
                                       "code": s[:200],
                                       "detail": f"{cls}.{name} 는 자격증명 컬럼인데 secret=True 표시가 없다 — 같은 저장소의 다른 "
                                                 f"민감 컬럼은 표시해서 자동 CRUD API·직렬화에서 빠지는데, 이 컬럼은 그대로 응답에 "
                                                 f"나가 세션·계정 탈취로 이어질 수 있다 (CWE-200/522)"})
                    n += 1
        if n:
            print(f"[graph] 비밀 표시가 빠진 ORM 자격증명 컬럼 {n}개")

    # 자격증명 검증 캐시를 식별자 부분만으로 색인 (CWE-305) — 비밀이 틀려도 캐시 적중으로 통과
    _ACK_VERIFY = ("check", "verify", "validate", "auth", "authenticate", "lookup_key", "find_key")

    def _auth_cache_partial_key_sinks(self) -> None:
        n = 0
        for fid, fn in self.funcs.items():
            if fn.get("lang") != "python" or fn.get("kind") == "file" or unshipped(fn["file"]):
                continue
            nm = (fn.get("name") or "").lower()
            if not any(w in nm for w in ("key", "token", "auth", "credential", "session", "login", "verify", "check")):
                continue
            body = self._fn_src(fn) or ""
            if "cache" not in body.lower():
                continue
            lines = body.split("\n")
            # 캐시 조회 키 찾기
            ck = None
            for i, ln in enumerate(lines):
                s = ln.strip()
                low = s.lower()
                if "cache" not in low:
                    continue
                key = None
                if " in self." in s and "cache" in s.split(" in self.", 1)[1].lower():
                    key = s.split(" in self.", 1)[0].replace("if ", "").replace("elif ", "").strip()
                elif "cache[" in low:
                    seg = s[low.index("cache[") + 6:]
                    key = seg.split("]", 1)[0].strip()
                elif "cache.get(" in low:
                    seg = s[low.index("cache.get(") + 10:]
                    key = seg.split(")", 1)[0].split(",", 1)[0].strip()
                if key and key.isidentifier():
                    ck = (key, i)
                    break
            if not ck:
                continue
            key, cline = ck
            # 같은 함수에서 그 키와 다른 값을 함께 넘기는 검증 호출이 있는가
            other = None
            for c in self._calls_by_caller.get(fid, []):
                cn = (c.get("name") or "").lower()
                if not any(v in cn for v in self._ACK_VERIFY):
                    continue
                args = [(a.get("text") or "").strip() for a in (c.get("args") or [])]
                if len(args) < 2 or key not in args:
                    continue
                rest = [a for a in args if a and a != key and not a[:1].isdigit() and a not in ("True", "False", "None")]
                if rest:
                    other = (rest[0], c)
                    break
            if not other:
                continue
            secret, vcall = other
            # 비밀 부분이 캐시 키에 들어가는지 (key 자체가 secret 을 포함하면 안전)
            if secret.split("[", 1)[0] in key:
                continue
            line = (fn.get("line") or 1) + cline
            if any(s.get("rule") == "auth-cache-partial-key" and s.get("fid") == fid for s in self.sinks):
                continue
            self.sinks.append({"fid": fid, "rule": "auth-cache-partial-key", "cat": "AUTH", "sev": "high",
                               "file": fn["file"], "line": line, "repo": fn["repo"], "args": [], "lib_fallback": True,
                               "code": lines[cline].strip()[:200],
                               "detail": f"{fn['name']}() 가 검증 결과를 '{key}' 로만 캐시하는데 실제 검증 "
                                         f"{vcall.get('name')}() 는 '{secret[:40]}' 까지 확인한다 — 한 번 인증된 뒤에는 "
                                         f"식별자만 맞고 비밀이 틀린 요청도 캐시 적중으로 통과한다 (CWE-305). "
                                         f"캐시 키에 자격증명 전체(또는 그 해시)를 써야 함"})
            n += 1
        if n:
            print(f"[graph] 식별자만으로 색인한 인증 캐시 {n}개")

    # 선언형 조건 목록의 형제 편차 (권한 술어가 빠진 목록) — Engler et al. SOSP'01, CWE-862
    _DSA_PRED = ("user_can", "has_perm", "has_permission", "permission", "authoriz", "is_owner", "can_change",
                 "can_edit", "can_delete", "can_publish", "require_role", "is_admin", "is_staff", "is_superuser")

    def _decl_sibling_authz_sinks(self) -> None:
        n = 0
        files = defaultdict(set)
        for fn in self.funcs.values():
            if fn.get("lang") == "python" and not unshipped(fn["file"]):
                files[fn["repo"]].add(fn["file"])
        for repo, flist in files.items():
            for file in flist:
                ls = self._file_lines(repo, file) or []
                blocks = defaultdict(list)                  # 생성자 이름 -> [(대입 이름, 줄, 블록 텍스트)]
                i = 0
                while i < len(ls):
                    line = ls[i]
                    s = line.strip()
                    ind = len(line) - len(line.lstrip())
                    if ind == 0 or "=" not in s or s.startswith(("#", "def ", "@", "return", "if ", "for ", "self.")):
                        i += 1
                        continue
                    lhs, rhs = s.split("=", 1)
                    name, rhs = lhs.strip(), rhs.strip()
                    ctor = rhs.split("(", 1)[0].strip()
                    if not name.isidentifier() or "(" not in rhs or not ctor.isidentifier() or not ctor[:1].isupper():
                        i += 1
                        continue
                    depth, j, buf = 0, i, []
                    while j < len(ls) and j < i + 40:
                        seg = ls[j] if j > i else rhs
                        depth += seg.count("(") + seg.count("[") - seg.count(")") - seg.count("]")
                        buf.append(seg)
                        if depth <= 0:
                            break
                        j += 1
                    blocks[ctor].append((name, i + 1, " ".join(buf)))
                    i = j + 1
                for ctor, lst in blocks.items():
                    if len(lst) < 4:
                        continue
                    guarded = [b for b in lst if any(pd in b[2] for pd in self._DSA_PRED)]
                    if len(guarded) < 3 or len(guarded) * 2 < len(lst):       # 절반 이상 + 3개 이상이 권한 술어를 가질 때
                        continue
                    fid = self.file_scope.get((repo, file)) or next(
                        (f["id"] for f in self.funcs.values() if f["repo"] == repo and f["file"] == file), None)
                    if not fid:
                        continue
                    for name, lineno, txt in lst:
                        if any(pd in txt for pd in self._DSA_PRED):
                            continue
                        self.sinks.append({"fid": fid, "rule": "decl-sibling-missing-authz", "cat": "AUTH", "sev": "high",
                                           "file": file, "line": lineno, "repo": repo, "args": [], "lib_fallback": True,
                                           "code": (ls[lineno - 1].strip()[:200] if lineno <= len(ls) else name),
                                           "detail": f"{ctor}(...) 로 선언한 조건 목록 {len(lst)}개 중 {len(guarded)}개에는 권한 술어"
                                                     f"(user_can_*/has_perm 등)가 있는데 {name} 에는 없다 — 이 목록으로 "
                                                     f"허용 여부를 정하는 동작은 권한 확인 없이 실행될 수 있다 "
                                                     f"(형제 선언과 다른 일탈, CWE-862)"})
                        n += 1
        if n:
            print(f"[graph] 권한 술어가 빠진 선언형 조건 목록 {n}개")

    # 같은 파일에서 같은 유형의 위험 호출 대부분이 저장소가 스스로 정의한 같은 함수(검사·정규화)를 거치는데 혼자 거치지 않는 곳
    # (Engler et al. SOSP'01 "Bugs as Deviant Behavior"). 검사 함수 이름을 적어 두지 않고 저장소 자신의 다수결에서 얻는다.
    # 외부 입력 경로가 없어도 성립한다 — 호출자가 저장소 밖에 있는 라이브러리 코드에서 수정이 '빠진 검사 호출을 더하는 것'인 경우를 본다.
    _DGS_SKIP_CAT = frozenset(("AUTH", "CONFIG", "MEMORY", "DOS", "TRUST", "STATE", "FORMAT", "SECRET", "CRYPTO", "LOG"))
    _DGS_STOP = ("raise ", "throw ", "panic(", "abort(", "die(", "exit(", "return err", "return fmt.Errorf", "return errors.")

    def _dgs_guards(self, s: dict, fn: dict, own: dict) -> set:
        """위험 호출 s 의 인자에 닿는 저장소 정의 '검사' 함수 이름. 검사 = 그 값을 인자로 받고(값을 만들어 주기만 하는 함수가 아님)
        본문에서 실행을 멈출 수 있는(예외·오류 반환·종료) 함수. 값을 감싸든, 변수를 만들든, 앞에서 따로 불리든 같다.
        경로를 돌려주는 조회 함수 · 인코딩 함수 · 로그 호출은 여기서 빠진다."""
        ids, names = set(), set()

        def take(calls):
            names.update(c.get("name") or "" for c in calls or [] if c.get("idents") or c.get("args"))

        for a in s.get("args") or []:
            ids.update(i for i in (a.get("idents") or []) if not i.startswith("()"))
            take(a.get("calls"))
        line = s.get("line") or 0
        for v in list(ids):
            for e in (fn.get("assigns") or {}).get(v, []):
                if (e.get("line") or 0) <= line:
                    take(e.get("calls"))
                    ids.update(i for i in (e.get("idents") or []) if not i.startswith("()"))
        for c in self._calls_by_caller.get(fn["id"], []):
            nm = c.get("name") or ""
            if nm in own and (c.get("line") or 0) < line and any(ids.intersection(a.get("idents") or []) for a in c.get("args") or []):
                names.add(nm)
        me = (fn.get("name") or "").split(".")[-1]
        out = set()
        for nm in names & self._dgs_resolved(fn["id"]):     # 이름만 같은 다른 것(img.save, os.Remove)이 아니라 저장소 함수로 해석된 호출만
            if nm not in own or nm == me:
                continue
            if own[nm] is None:
                own[nm] = any(k in self._fn_src(t) for t in self._dgs_defs.get((fn["repo"], nm), []) for k in self._DGS_STOP)
            if own[nm]:
                out.add(nm)
        return out

    def _dgs_resolved(self, fid: str) -> set:
        """이 함수가 부르는 것 중 저장소 함수로 해석된 호출의 이름"""
        out = set()
        for e in self.fwd.get(fid, []):
            if e.get("type") == "call" and e["dst"] in self.funcs:
                out.add((self.funcs[e["dst"]].get("name") or "").split(".")[-1].split("::")[-1])
        return out

    def _deviant_unguarded_sinks(self) -> None:
        by: dict = defaultdict(list)
        for s in self.sinks:
            if s.get("cat") in self._DGS_SKIP_CAT or not s.get("args") or s.get("local_proof") or unshipped(s.get("file") or ""):
                continue
            f = s.get("file") or ""
            if "_test." in f or ".test." in f or self._NONPROD_DIR2.search(f):
                continue
            if s.get("fid") in self.funcs and not (self.funcs[s["fid"]].get("name") or "<").split(".")[-1].startswith("<"):
                by[(s["repo"], s["file"], s["cat"])].append(s)
        if not by:
            return
        self._dgs_defs = defs = defaultdict(list)
        for fn in self.funcs.values():
            nm = (fn.get("name") or "").split(".")[-1].split("::")[-1]
            if len(nm) > 3 and not nm.startswith("<"):
                defs[(fn["repo"], nm)].append(fn)
        owns: dict = {}
        new = []
        for (repo, file, cat), lst in by.items():
            fids = {s["fid"] for s in lst}
            if len(fids) < 3:
                continue
            own = owns.get(repo)
            if own is None:
                own = owns[repo] = {nm: None for (r, nm) in defs if r == repo}
            gof: dict = {}
            for s in lst:                                       # 함수 단위로 센다 (한 함수 안의 여러 호출은 한 표)
                gof.setdefault(s["fid"], set()).update(self._dgs_guards(s, self.funcs[s["fid"]], own))
            cnt = Counter(g for gs in gof.values() for g in gs)
            for g, k in cnt.items():
                gdef = {t["id"] for t in defs.get((repo, g), [])}                 # 검사 함수 자신의 구현은 모집단에서 뺀다
                rest = [f for f in sorted(fids) if g not in gof[f] and f not in gdef]
                if k < 2 or len(rest) > 2 or k < 2 * len(rest) or not rest:
                    continue
                for f in rest:
                    fn = self.funcs[f]
                    if any(c.get("name") == g for c in self._calls_by_caller.get(f, [])):
                        continue                                # 이 함수도 그 검사를 부른다 (다른 값에) — 모르는 것은 아니다
                    if any(e.get("type") == "call" and g in self._dgs_resolved(e["src"]) for e in self.rev.get(f, [])):
                        continue                                # 검사를 거친 함수가 부르는 내부 도우미 — 값은 이미 검사됨
                    mine = [x for x in lst if x["fid"] == f and not (cat == "SSRF" and x["args"] and all(outgoing.heads(a.get("text") or "", fn["lang"]) == [] for a in x["args"][:1]))]
                    if not mine or any(d["fid"] == f and d["cat"] == cat for d in new):          # 어느 서버로 보낼지 이미 적어 둔 요청은 그 검사를 거칠 일이 없다
                        continue
                    s = min(mine, key=lambda x: x.get("line") or 0)
                    new.append({"fid": f, "rule": "deviant-missing-guard", "cat": cat, "sev": s.get("sev") or "medium", "file": file,
                                "line": s["line"], "repo": repo, "args": [], "local_proof": True, "code": (s.get("code") or "")[:200],
                                "detail": f"이 파일에서 같은 유형({cat})의 위험 호출을 하는 함수 {len(fids)}개 중 {k}개는 값을 {g}() 에 거치는데 "
                                          f"{(fn.get('name') or '')}() 는 거치지 않는다 — 빠진 검사 의심 (다수와 다른 일탈 동작)"})
        self.__dict__.pop("_dgs_defs", None)
        self.sinks.extend(new)
        if new:
            print(f"[graph] 같은 파일의 다수가 거치는 검사를 거치지 않는 위험 호출 {len(new)}개")

    def _deviant_guard_sinks(self) -> None:
        n = 0
        groups: dict = defaultdict(list)
        for fid, fn in self.funcs.items():
            if fn.get("lang") != "java" or not fn.get("cls") or unshipped(fn["file"]):
                continue
            body = self._fn_src(fn)
            head = body.split("{", 1)[0]
            if "public" not in head or " static " in head or "abstract" in head or "(" not in head:
                continue
            plist = head.split("(", 1)[1].rsplit(")", 1)[0]
            if plist.count(",") < 1:
                continue
            first = [w for w in plist.split(",", 1)[0].split() if not w.startswith("@")]
            if len(first) < 2:
                continue
            groups[(fn["repo"], fn["cls"], first[-2])].append((fid, fn, body, head))
        for (repo, cls, _t), lst in groups.items():
            if len(lst) < 5:
                continue
            status = {fid: self._dv_guarded(body) for fid, fn, body, head in lst}
            guarded = {fid for fid, s in status.items() if s}
            if len(guarded) < 4 or len(guarded) < 0.7 * len(lst):
                continue
            gnames = {self.funcs[g]["name"] for g in guarded if status[g] is True}
            for fid, fn, body, head in lst:
                nm = fn.get("name") or ""
                # 'weak' = 검사 도우미가 한 분기 안에만 있음 → 다른 분기는 검사 없이 진행 (검사가 실행 경로를 지배하지 않음)
                if status[fid] is True or self._DV_OPEN.search(nm) or body.count("\n") < 2:
                    continue
                inner = body.split("{", 1)[1] if "{" in body else ""
                if any(re.search(rf"(?<![\w$.]){re.escape(g)}\s*\(", inner) for g in gnames):
                    continue                                   # 권한 검사하는 형제 메서드에 위임
                self.sinks.append({"fid": fid, "rule": "sibling-missing-authz", "cat": "AUTH", "sev": "high",
                                   "file": fn["file"], "line": fn["line"], "code": head.strip()[:200], "repo": repo, "args": [],
                                   "lib_fallback": True,
                                   "detail": f"{cls} 의 같은 모양 API 메서드 {len(lst)}개 중 {len(guarded)}개는 권한 검사를 하는데 "
                                             f"{nm}() 에는 {'일부 분기에만 있음' if status[fid] else '없음'} → 권한 검사 누락 의심 (형제 메서드와 다른 일탈 동작, CWE-862)"})
                n += 1
        if n:
            print(f"[graph] 형제 메서드 대비 권한 검사 누락 후보 {n}개")

    @staticmethod
    def _call_names(body: str):
        """'(' 앞 식별자를 선형 추출 → (이름, '(' 위치)"""
        pos = 0
        for pc in body.split("(")[:-1]:
            pos += len(pc)
            t = pc.rstrip()
            j = len(t)
            while j > 0 and (t[j - 1].isalnum() or t[j - 1] == "_"):
                j -= 1
            yield t[j:], pos
            pos += 1

    def _empty_set_authz_sinks(self) -> None:
        """빈 목록의 공허한 권한 통과 (CWE-863): checkXxxPrivileges(T, names) 는 names 의 각 항목만 검사하므로 빈 목록이면
        아무것도 검사하지 않고 통과. 그런데 조회 조건은 if (getNameCount() > 0 / !names.isEmpty()) 일 때만 걸려 빈 목록 = 전체 조회
        → 권한 없는 사용자가 이름을 비워 보내 모든 항목을 받음. 빈 목록 거부나 항목별 has…Privilege 필터가 있으면 제외."""
        n = 0
        for fid, fn in self.funcs.items():
            if fn.get("lang") not in ("java", "kotlin") or unshipped(fn["file"]):
                continue
            body = self._fn_src(fn)
            if "rivilege" not in body and "ermission" not in body:
                continue
            calls = list(self._call_names(body))
            if any(nm.startswith("has") and ("rivilege" in nm or "ermission" in nm) for nm, _p in calls):
                continue                                       # 항목별 필터 있음
            for nm, p in calls:
                low = nm.lower()
                if not (low.startswith(("check", "verify", "require", "ensure", "assert"))
                        and (low.endswith("privileges") or low.endswith("permissions"))):
                    continue
                args = self._call_args(body, p) or []
                if len(args) < 2:
                    continue
                a = args[-1].strip()
                expr, names = a, {a}
                if a.isidentifier():
                    for ln in body.split("\n"):
                        s = ln.strip()
                        k = s.find(a + " =")
                        if k >= 0 and (k == 0 or s[k - 1] == " "):
                            expr = s[k + len(a) + 2:]
                            break
                bases = set()
                for part in expr.split(".get")[1:]:
                    w = part.split("(", 1)[0]
                    if w.endswith("List") and len(w) > 4 and w[:-4].isidentifier():
                        bases.add(w[:-4])
                if not bases and expr == a:
                    continue
                gates = [f"{v}.isEmpty()" for v in names if v.isidentifier()]
                for b in bases:
                    gates += [f"get{b}Count() > 0", f"get{b}Count() != 0", f"get{b}Count() >= 1", f"get{b}List().isEmpty()"]
                lines = body.split("\n")
                gate_li = rej = None
                for i, ln in enumerate(lines):
                    s = ln.replace(" ", "")
                    for g in gates:
                        gs = g.replace(" ", "")
                        if gs not in s or "if(" not in s:
                            continue
                        neg = ("!" + gs.split(".isEmpty")[0]) in s if gs.endswith("isEmpty()") else True
                        if neg:
                            gate_li = i if gate_li is None else gate_li
                        nxt = s + (lines[i + 1].replace(" ", "") if i + 1 < len(lines) else "")
                        if not neg and "throw" in nxt:
                            rej = i
                    for b in bases:
                        if f"get{b}Count()==0" in s and "throw" in s + (lines[i + 1] if i + 1 < len(lines) else ""):
                            rej = i
                if gate_li is None or rej is not None:
                    continue
                pre = body[:p].rstrip()[:-len(nm)].rstrip()
                recv = ""
                if pre.endswith("."):
                    r = pre[:-1].rstrip()
                    j = len(r)
                    while j > 0 and (r[j - 1].isalnum() or r[j - 1] == "_"):
                        j -= 1
                    recv = r[j:]
                if recv and any(q != p and any(x == recv or x.startswith(recv + ".") for x in (self._call_args(body, q) or []))
                                for _n2, q in calls):
                    continue                                   # 권한 문맥(ctx/user)을 넘겨 다른 곳에서 항목별 필터
                ci = body[:p].count("\n")
                self.sinks.append({"fid": fid, "rule": "empty-list-authz-bypass", "cat": "AUTH", "sev": "high",
                                   "file": fn["file"], "line": fn["line"] + ci, "code": lines[ci].strip()[:200],
                                   "repo": fn["repo"], "args": [], "lib_fallback": True,
                                   "detail": f"{fn.get('name')}() 가 {nm}(…, {a}) 로 목록의 각 항목 권한만 검사 — 목록이 비면 검사 없이 통과하는데 "
                                             f"조회 조건은 '{lines[gate_li].strip()[:80]}' 일 때만 걸려 빈 목록 = 전체 조회 → "
                                             "권한 없는 사용자가 모든 항목을 받음 (CWE-863, 빈 목록 거부 또는 항목별 권한 필터 필요)"})
                n += 1
                break
        if n:
            print(f"[graph] 빈 목록 권한 검사 우회 후보 {n}개")

    def _proto_key_auth_sinks(self) -> None:
        """자격 증명 조회를 일반 객체 맵으로 함 (JS): tokens = list.reduce((m, c) => { m[c.token] = c.uid }, {}); uid = tokens[token]
        → 'constructor'/'__proto__'/'toString' 같은 키는 프로토타입에서 값이 나와 '있는 토큰'으로 통과 (CWE-1321 계열 인증 우회).
        Map / Object.create(null) / hasOwnProperty 로 조회하면 안전."""
        n = 0
        for fid, fn in self.funcs.items():
            if S.family(fn.get("lang") or "") != "js":
                continue
            params = [x for x in (fn.get("params") or []) if re.fullmatch(r"[A-Za-z_$][\w$]*", x or "")]
            if not params or not self._PK_FN.search(fn.get("name") or ""):
                continue
            asg = fn.get("assigns") or {}
            maps = set()
            for v, lst in asg.items():
                for a in lst:
                    tx = a.get("text", "")
                    if re.search(r"=\s*\{\s*\}\s*;?\s*$", tx) or re.search(r"\.reduce\(", tx) and re.search(r",\s*\{\s*\}\s*\)", tx):
                        maps.add(v.split(".")[-1])
            if not maps:
                continue
            ls = self._file_lines(fn["repo"], fn["file"]) or []
            body = ls[max(0, fn["line"] - 1):(fn.get("end_line") or fn["line"])]
            text = "\n".join(body)
            if self._PK_SAFE.search(text):
                continue
            for i, line in enumerate(body):
                m = re.search(r"\b(" + "|".join(map(re.escape, sorted(maps))) + r")\s*\[\s*(" +
                              "|".join(map(re.escape, params)) + r")\s*\]", line)
                if not m or re.search(r"\[\s*" + re.escape(m.group(2)) + r"\s*\]\s*=(?!=)", line):
                    continue                     # 대입(m[k] = v)은 조회가 아님
                ln = fn["line"] + i
                self.sinks.append({"fid": fid, "rule": "js-proto-key-credential-lookup", "cat": "AUTH", "sev": "high",
                                   "file": fn["file"], "line": ln, "code": line.strip()[:200], "repo": fn["repo"], "args": [],
                                   "lib_fallback": True,
                                   "detail": f"자격 증명({m.group(2)})을 일반 객체 맵 {m.group(1)}[...] 로 조회 — 'constructor'·"
                                             "'__proto__' 같은 키는 프로토타입에서 값이 나와 유효한 토큰처럼 통과 (인증 우회). "
                                             "Map·Object.create(null)·hasOwnProperty 로 조회해야 함"})
                n += 1
                break
        if n:
            print(f"[graph] 객체 맵 자격 증명 조회(프로토타입 키 우회) 후보 {n}개")

    _FO_NAME = re.compile(r"(?i)missing|difference|subtract|minus|except|lacking|not_?in|absent|without")
    _FO_SEC = re.compile(r"(?i)scope|perm|role|auth|grant|privileg|acl|access|entitle|claim|right")
    _FO_EMPTY = r"(?:Collections\.empty(?:List|Set)\(\)|(?:List|Set)\.of\(\)|new\s+(?:ArrayList|HashSet|LinkedList)\s*<[^<>]*>\s*\(\)|" \
                r"emptyList\(\)|emptySet\(\)|\[\s*\]|set\(\)|frozenset\(\)|array\(\))"

    def _fail_open_diff_sinks(self) -> None:
        """권한 차집합의 fail-open (CWE-636): missing = 필요 목록 - 보유 목록 계산 함수가 '보유 목록이 비면' 빈 결과를
        돌려줌 → 권한(스코프)이 하나도 없는 주체가 '부족한 것 없음'으로 통과. 보유 목록이 비면 필요 목록을 그대로 돌려줘야 함."""
        n = 0
        for fid, fn in self.funcs.items():
            params = [x for x in (fn.get("params") or []) if re.fullmatch(r"[A-Za-z_$][\w$]*", x or "")]
            if len(params) < 2 or not self._FO_NAME.search(fn.get("name") or ""):
                continue
            ls = self._file_lines(fn["repo"], fn["file"]) or []
            body = ls[max(0, fn["line"] - 1):(fn.get("end_line") or fn["line"])]
            text = "\n".join(body)
            # 빼는 쪽(보유 목록) = 원소 포함 검사를 당하는 파라미터: !held.contains(e) / not in held / held.includes(e)
            subs = [x for x in params if re.search(rf"\b{re.escape(x)}\s*\.\s*(?:contains|includes|has|indexOf)\s*\(|"
                                                   rf"\bnot\s+in\s+{re.escape(x)}\b", text)]
            if not subs:
                continue
            hit = None
            for i, line in enumerate(body):
                for s in subs:
                    cond = re.search(rf"\bif\b[^\n]*\b{re.escape(s)}\b\s*(?:==\s*null|is\s+None|\.\s*isEmpty\s*\(\s*\)|\.\s*length\s*===?\s*0|"
                                     rf"\.\s*size\s*\(\s*\)\s*==\s*0)|\bif\b[^\n]*\bnot\s+{re.escape(s)}\b|\bif\b[^\n]*!\s*{re.escape(s)}\b", line)
                    if not cond:
                        continue
                    nxt = "\n".join(body[i:i + 3])
                    if re.search(r"\breturn\s+" + self._FO_EMPTY, nxt):
                        hit = (i, s)
                        break
                if hit:
                    break
            if not hit:
                continue
            # 보안 맥락: 이 함수나 호출자(2단계까지) 이름/클래스에 스코프·권한·역할 등
            ctx = {fid}
            frontier = [fid]
            for _ in range(2):
                frontier = [e["src"] for f in frontier for e in self.rev.get(f, [])[:30]]
                ctx |= set(frontier)
            if not any(self._FO_SEC.search((self.funcs[f].get("name") or "") + " " + (self.funcs[f].get("cls") or "") + " " +
                                           (self.funcs[f].get("file") or "")) for f in ctx if f in self.funcs):
                continue
            i, s = hit
            self.sinks.append({"fid": fid, "rule": "fail-open-set-difference", "cat": "AUTH", "sev": "high",
                               "file": fn["file"], "line": fn["line"] + i, "code": body[i].strip()[:200], "repo": fn["repo"],
                               "args": [], "lib_fallback": True,
                               "detail": f"부족한 권한(스코프) 계산 {fn['name']}() 이 보유 목록({s})이 비면 빈 결과를 돌려줌 — "
                                         "권한이 하나도 없는 주체가 '부족한 권한 없음'으로 검사를 통과 (fail-open, CWE-636). "
                                         "보유 목록이 비면 필요 목록 전체를 부족분으로 돌려줘야 함"})
            n += 1
        if n:
            print(f"[graph] 권한 차집합 fail-open 후보 {n}개")

    _UJ_START = re.compile(r"(?<![\w.])([A-Z]\w*)(?=\.query\b)|\bquery\(\s*([A-Z]\w*)\s*[,)]|\bselect\(\s*([A-Z]\w*)\s*[,)]")
    _UJ_FILTER = re.compile(r"\.\s*(?:filter|where)\s*\(\s*([A-Z]\w*)\.(\w+)\s*==")

    def _unjoined_filter_sinks(self) -> None:
        """ORM 범위 조건이 조인하지 않은 다른 모델의 컬럼 (CWE-863/566): Person.query.filter(Project.id == project.id)
        → FROM person, project 교차 조인이 되어 조건이 Person 행을 전혀 좁히지 못함 (다른 프로젝트의 Person 조회).
        같은 체인에 .join(Project)/select_from(Project) 이 있으면 정상."""
        models = defaultdict(set)                 # repo → ORM 모델 클래스 이름
        for lst in self.classes.values():
            for c in lst:
                if c.get("repo") and any(re.search(r"(?i)(^|\.)(Model|Base|DeclarativeBase|SQLModel)$|db\.Model", b or "")
                                         for b in c.get("bases") or []):
                    models[c["repo"]].add(c["name"])
        if not models:
            return
        n, seen = 0, set()
        for fid, fn in self.funcs.items():
            if S.family(fn.get("lang") or "") != "python" or fn["repo"] not in models:
                continue
            ls = self._file_lines(fn["repo"], fn["file"]) or []
            lo, hi = max(0, fn["line"] - 1), (fn.get("end_line") or fn["line"])
            body = ls[lo:hi]
            text = "\n".join(body)
            if ".query" not in text and "query(" not in text and "select(" not in text:
                continue
            # 문장 단위(괄호 균형)로 나눔: 여러 줄에 걸친 체인을 한 덩어리로
            stmts, buf, depth, start = [], [], 0, 0
            for i, line in enumerate(body):
                if not buf:
                    start = i
                buf.append(line)
                depth += line.count("(") - line.count(")")
                if depth <= 0:
                    stmts.append((start, " ".join(x.strip() for x in buf)))
                    buf, depth = [], 0
            for si, st in stmts:
                m = self._UJ_START.search(st)
                if not m:
                    continue
                base = m.group(1) or m.group(2) or m.group(3)
                if base not in models[fn["repo"]]:
                    continue
                for fm in self._UJ_FILTER.finditer(st, m.end()):
                    other = fm.group(1)
                    if other == base or other not in models[fn["repo"]]:
                        continue
                    # .join(Person, Project) 처럼 인자가 여럿이어도 그 안에 있으면 조인됨
                    if re.search(r"\.\s*(?:join|outerjoin|select_from)\s*\([^()]*(?<![\w.])(?:\w+\.)*" + re.escape(other) + r"\b", st) or \
                            re.search(r"\bquery\(\s*[^)]*\b" + re.escape(other) + r"\b", st):
                        continue
                    off = next((k for k in range(si, len(body)) if other + "." + fm.group(2) in body[k]), si)
                    if (fn["repo"], fn["file"], fn["line"] + off) in seen:
                        break
                    seen.add((fn["repo"], fn["file"], fn["line"] + off))
                    self.sinks.append({"fid": fid, "rule": "orm-unjoined-filter", "cat": "AUTH", "sev": "high",
                                       "file": fn["file"], "line": fn["line"] + off, "code": body[off].strip()[:200],
                                       "repo": fn["repo"], "args": [], "lib_fallback": True,
                                       "detail": f"{base} 조회의 범위 조건이 조인하지 않은 다른 모델 {other}.{fm.group(2)} 를 비교 — "
                                                 f"교차 조인이 되어 {base} 행을 좁히지 못함 (다른 범위의 데이터 조회·변경 가능). "
                                                 f"{base} 쪽 외래키 컬럼({base}.{other.lower()}_id 등)으로 비교해야 함"})
                    n += 1
                    break
        if n:
            print(f"[graph] 조인 없는 다른 모델 범위 조건 후보 {n}개")

    _PL_OPS = {"find", "findByID", "create", "update", "delete", "count", "findGlobal", "updateGlobal", "findVersions",
               "findVersionByID", "restoreVersion", "duplicate"}

    _PL_AUTH = re.compile(r"\b(?:req|request)\.user\b|\.allowed\b|\bisAuthorized\b")
    _PL_CALL = re.compile(r"(?<![\w$])([A-Za-z_]\w*)(?=\s*\()")
    _PL_AUTH_FN = ("authenticat", "authoriz", "authoris", "checkAccess", "checkPermission", "checkAuth", "getCurrentUser")

    @classmethod
    def _pl_has_auth(cls, text: str) -> bool:
        """사용자 인증·인가 확인 흔적 (req.user 확인, authenticate()/canList()/checkAccess() 호출 …)"""
        if cls._PL_AUTH.search(text):
            return True
        for m in cls._PL_CALL.finditer(text):
            nm = m.group(1)
            if nm.startswith(cls._PL_AUTH_FN) or (nm.startswith("can") and nm[3:4].isupper()):
                return True
        return False

    def _payload_override_sinks(self) -> None:
        """Payload CMS 로컬 API 는 기본값이 overrideAccess: true (컬렉션 access 규칙을 건너뜀).
        요청 핸들러(req/request 파라미터) 안에서 overrideAccess 를 지정하지 않고 req.payload.find/update/... 를 부르면
        접근 규칙 없이 조회·변경 (CWE-862/285). 공식 문서: 사용자 요청 처리 시 overrideAccess: false + req/user 전달."""
        n = 0
        for fid, fn in self.funcs.items():
            if S.family(fn.get("lang") or "") != "js":
                continue
            if not set(fn.get("params") or []) & {"req", "request"}:
                continue
            for c in self._calls_by_caller.get(fid, []):
                if c.get("name") not in self._PL_OPS or not re.search(r"(^|\.)payload$", c.get("recv") or ""):
                    continue
                txt = " ".join(a.get("text") or "" for a in c.get("args") or [])
                if "overrideAccess" in txt or not txt.lstrip().startswith("{"):
                    continue
                # 호출 전에 직접 인증·인가를 함 (if (!req.user) 401 / auth.canList(user) 후 거부) → 의도된 우회
                ls = self._file_lines(fn["repo"], fn["file"]) or []
                before = "\n".join(ls[max(0, fn["line"] - 1):max(0, c["line"] - 1)])
                if self._pl_has_auth(before):
                    continue
                # 도우미 함수: 부르는 쪽이 모두 인증을 확인한 뒤 호출 → 의도된 내부 조회
                callers = [e["src"] for e in self.rev.get(fid, []) if e["src"] in self.funcs]
                if callers and all(self._pl_has_auth("\n".join((self._file_lines(self.funcs[s]["repo"], self.funcs[s]["file"]) or [])
                                                               [max(0, self.funcs[s]["line"] - 1):(self.funcs[s].get("end_line") or self.funcs[s]["line"])]))
                                   for s in callers[:8]):
                    continue
                self.sinks.append({"fid": fid, "rule": "payload-local-api-override-access", "cat": "AUTH", "sev": "high",
                                   "file": fn["file"], "line": c["line"], "code": c["code"][:200], "repo": fn["repo"],
                                   "args": [], "lib_fallback": True,
                                   "detail": f"요청 핸들러에서 Payload 로컬 API {c['name']}() 를 overrideAccess 지정 없이 호출 — 기본값 true 라 "
                                             "컬렉션 접근 규칙이 적용되지 않음 (미인증/권한 없는 사용자도 조회·변경). "
                                             "overrideAccess: false 와 req(또는 user)를 넘겨야 함"})
                n += 1
        if n:
            print(f"[graph] Payload 로컬 API 접근 규칙 우회 후보 {n}개")

    def _const_token_sinks(self) -> None:
        """서버가 요청 값을 클라이언트에서도 계산 가능한 고정 토큰(md5('x') 등)과 비교 → 브라우저 로직만으로 우회"""
        for fid, fn in self.funcs.items():
            for ck in fn.get("const_token_checks") or []:
                v = ck["var"]
                tainted = any(a.get("sources") for a in (fn.get("assigns") or {}).get(v, [])) or v in (fn.get("params") or [])
                if not tainted:
                    continue
                self.sinks.append({"fid": fid, "rule": "client-token-check", "cat": "AUTH", "sev": "medium", "file": fn["file"],
                                   "line": ck["line"], "code": ck["text"], "repo": fn["repo"], "args": [],
                                   "detail": "요청 값을 고정 토큰(상수의 해시/인코딩)과 비교: 브라우저 스크립트로 같은 값을 계산해 우회 가능"})

    _HTML_ACC_VAR = re.compile(r"^\$?(html|out|output|body|content|page|markup|result|response|str|text|msg|message)$|"
                               r"^(this|self)\.\w*(html|content|output|body|markup|page)\w*$", re.I)

    _HTML_OUT_CALL = {"output", "body", "write", "print", "println", "send", "render", "ok", "entity", "setContent", "html", "feedback",
                      "end", "respond", "response", "setBody", "status", "make_response", "Response", "HttpResponse", "jsonify"}

    def _html_build_sinks(self, seen_line: set) -> None:
        """Java/JS/Python/Kotlin: StringBuilder/문자열에 '<tag' + 외부 값을 쌓아 응답으로 내보냄 → XSS"""
        for fid, fn in self.funcs.items():
            if fn["lang"] in ("php", "c", "cpp"):       # C++ 의 템플릿 인자 <T> 는 HTML 태그가 아니다
                continue
            asg = fn.get("assigns") or {}
            built = {v: got for v, lst in asg.items() if (got := outputs.pages(lst))}
            calls_here = self._calls_by_caller.get(fid, [])
            if not built and not any(c["name"] in ("append", "write", "extend", "push") for c in calls_here):
                continue
            outv = set()
            for c in self._calls_by_caller.get(fid, []):
                if c["name"] in self._HTML_OUT_CALL:
                    for x in c["args"]:
                        outv |= {re.split(r"[\[.(]", i, 1)[0] for i in (x.get("idents") or [])}
            for a in asg.get("<return>", []) if outputs.goes_out(self, fn, self.entries.get(fid)) else ():
                outv |= {re.split(r"[\[.(]", i, 1)[0] for i in (a.get("idents") or [])}
            for c in self._calls_by_caller.get(fid, []):
                if c["name"] in ("append", "write", "extend", "push") and re.match(r"^\w+$", c.get("recv") or "") and \
                        c["recv"] in outv and c["args"] and html_literal(c["args"][0].get("text", "")) and \
                        c["args"][0].get("idents") and not re.search(r"(?i)escape|encode|sanitiz|textContent", c["code"]) and \
                        (fid, c["line"], "XSS") not in seen_line:
                    seen_line.add((fid, c["line"], "XSS"))
                    self.sinks.append({"fid": fid, "rule": "html-build-response", "cat": "XSS", "sev": "medium", "file": fn["file"],
                                       "line": c["line"], "code": c["code"][:200], "repo": fn["repo"],
                                       "args": [{**c["args"][0], "literal": False}], "require_source": True,
                                       "detail": f"HTML 조각을 {c['recv']} 에 쌓아 응답으로 반환"})
            for v, a in ((v, a) for v, lst in built.items() if v in outv for a in lst):          # 여러 번 나누어 이어 붙인다: 값이 든 것은 뒤쪽일 수 있다
                if (fid, a["line"], "XSS") in seen_line:
                    continue
                seen_line.add((fid, a["line"], "XSS"))
                self.sinks.append({"fid": fid, "rule": "html-build-response", "cat": "XSS", "sev": "medium", "file": fn["file"],
                                   "line": a["line"], "code": a.get("text", "")[:200], "repo": fn["repo"],
                                   "args": [{**a, "literal": False}], "require_source": True,
                                   "detail": f"HTML 문자열 {v} 에 값을 이어 붙여 응답으로 출력"})

    def _php_html_accum_sinks(self, seen_line: set) -> None:
        """PHP: $html .= '<pre>' . $_GET['x'] 처럼 HTML 문자열을 모아 프레임워크가 출력하는 구조 → XSS"""
        for fid, fn in self.funcs.items():
            if fn["lang"] != "php":
                continue
            for var, lst in (fn.get("assigns") or {}).items():
                if not self._HTML_ACC_VAR.match(var):
                    continue
                for a in lst:
                    t = a.get("text", "")
                    html_prop = bool(re.match(r"^(this|self)\.\w*(html|output|markup)\w*$", var, re.I))
                    if a.get("from_include") or not (html_prop or re.search(r"<\s*[a-zA-Z/]", t)) or not (a.get("idents") or a.get("sources")):
                        continue
                    if html_prop and re.search(r"(?i)htmlspecialchars|htmlentities|escape|strip_tags|encode", t):
                        continue
                    if (fid, a["line"], "XSS") in seen_line:
                        continue
                    seen_line.add((fid, a["line"], "XSS"))
                    self.sinks.append({"fid": fid, "rule": "php-html-accum", "cat": "XSS", "sev": "medium", "file": fn["file"],
                                       "line": a["line"], "code": t[:200], "repo": fn["repo"], "args": [{**a, "literal": False}],
                                       "require_source": True, "detail": f"HTML 문자열 {var} 에 값을 이어 붙임 (나중에 그대로 출력)"})

    _COPY_FNS = {"exec", "copy", "copyLarge", "transferTo", "transfer", "pipe", "copyStream", "copyInputStreamToFile", "copyToFile",
                 "write", "writeTo", "readFully", "read", "readAll", "readLine", "load", "loadFromStream", "putAll", "addAll", "update"}

    def _outparam_assigns(self) -> None:
        """출력 파라미터로 값을 옮기는 호출: IOUtils.copy(in, writer) / in.read(buf) / src.transferTo(out) / props.load(in)
        → 받는 쪽 변수에 보내는 쪽 값이 들어간 것으로 대입을 추가 (오염 전파가 끊기지 않게)"""
        n = 0
        for c in self.calls:
            if c["name"] not in self._COPY_FNS:
                continue
            fn = self.funcs.get(c["caller"])
            if not fn:
                continue
            args = c["args"]
            pairs = []
            if fn["lang"] == "php" and c["name"] == "exec" and len(args) >= 2:
                pairs.append((args[0], args[1]))                 # exec($cmd, $output): 명령 출력은 명령 문자열에 좌우됨
            elif len(args) >= 2 and c["name"] in ("copy", "copyLarge", "copyStream", "copyInputStreamToFile", "copyToFile", "pipe", "transfer"):
                pairs.append((args[0], args[1]))                 # copy(src, dst)
            elif c.get("recv") and re.match(r"^\w+$", c["recv"]) and args and \
                    c["name"] in ("read", "readFully", "readAll", "transferTo", "writeTo", "pipe"):
                pairs.append(({"text": c["recv"], "idents": [c["recv"]], "sources": [], "calls": [], "free": [c["recv"]]}, args[0]))
            elif c.get("recv") and re.match(r"^\w+$", c["recv"]) and args and c["name"] in ("load", "loadFromStream", "putAll", "addAll", "update", "write"):
                pairs.append((args[0], {"text": c["recv"]}))       # props.load(in) / sb.write(x) → recv 가 x 를 담음
            for src, dst in pairs:
                d = (dst.get("text") or "").strip()
                if fn["lang"] == "php":
                    d = d.lstrip("&$")                              # exec($cmd, $out) / exec($cmd, &$out) → 키는 $ 없이
                if not re.match(r"^[A-Za-z_$][\w$]*$", d) or not (src.get("idents") or src.get("sources")):
                    continue
                fn["assigns"].setdefault(d, []).append({"text": f"{src.get('text', '')[:80]} (→ {c['name']})", "line": c["line"],
                                                       "idents": list(src.get("idents") or [])[:6], "sources": list(src.get("sources") or []),
                                                       "calls": [], "free": [], "acc": True, "late": 1})
                n += 1
        if n:
            print(f"[graph] 출력 파라미터 복사로 이어지는 값 {n}건 연결")

    def _named_types(self) -> None:
        """파이썬에서 인자의 형을 이름으로 빼 둔 것을 적힌 글로: CurrentUser = Annotated[User, Depends(get_me)] … def show(me: CurrentUser). 이름만 보면 요청 본문이 채우는 인자 같다"""
        said = defaultdict(set)
        for f in self.funcs.values():
            for v, lst in (f.get("assigns") or {}).items() if f["kind"] == "file" and f["lang"] == "python" else ():
                said[(f["repo"], v)] |= {t for a in lst if (t := (a.get("text") or "").strip()).startswith("Annotated[")}
        for fn in self.funcs.values():
            if fn["lang"] != "python" or not fn.get("param_types") or fn["kind"] == "file":
                continue
            at, new = self.funcs.get(self.file_scope.get((fn["repo"], fn["file"])) or ""), {}
            for p, t in fn["param_types"].items():
                nm = str(t or "").split("|")[0].strip().removeprefix("Optional[").rstrip("]")
                if at and (all_ := said.get((fn["repo"], nm.rpartition(".")[2]))):
                    got = self.resolver.imported.expr(at, nm.split("."))
                    if (one := got[1].strip() if got else next(iter(all_)) if len(all_) == 1 else "").startswith("Annotated["):
                        new[p] = one
            if new:
                fn["param_types"] = {**fn["param_types"], **new}

    def build(self) -> "Graph":
        failed = len(FAULTS)
        self._calls_by_caller = defaultdict(list)
        for c in self.calls:
            self._calls_by_caller[c["caller"]].append(c)
        from ..review import store as RV

        def also(step, *args) -> None:
            """이 단계가 실패해도 나머지는 돌 수 있다"""
            with spared(step.__name__):
                step(*args)
        also(self._outparam_assigns)
        also(self._php_include_inline)
        self.build_call_edges()
        also(self._named_types)
        also(RV.apply_corrections, self)
        also(L.add_procedures, self)
        also(self.link_sql_map)
        also(self.link_mybatis)
        also(L.link_procedures, self)
        also(L.mybatis_annotations, self)
        self.detect_entries()
        also(L.xml_entries, self)
        also(RV.apply_pending_entries, self)
        also(L.link_events, self)
        also(L.link_commands, self)
        also(self.link_http)
        also(L.java_gateway_routes, self)
        self.compute_exposure()
        detect_auth(self)
        gc.collect()                       # 판정이 쓰던 것들은 서로 물려 있어 저절로 지워지지 않는다 (함수 16만 개인 앱에서 450MB 가 끝까지 남았다)
        also(sign_doors, self)
        self.find_sinks()
        also(L.compute_systems, self)
        self.faults = FAULTS[failed:]
        if self.faults:
            print(f"[graph] 코드를 읽다가 {len(self.faults)}번 실패해 그 자리는 '모름' 으로 두었습니다: {self.faults[0][:300]}")
        return self


