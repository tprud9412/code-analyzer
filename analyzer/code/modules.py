"""모노레포 모듈 감지 + OpenAPI/Swagger 스펙 수집.

- 모듈: 빌드 매니페스트(pom.xml, build.gradle, package.json, composer.json, pyproject.toml, setup.py, go.mod ...)가
  있는 폴더를 모듈로 본다. 레포 하나가 여러 서비스/패키지를 담는 모노레포를 모듈 단위로 나눠
  AI 분석 범위를 정하고 모듈별 커버리지(진입점/후보/검증 수)를 계산하는 데 쓴다.
- OpenAPI: openapi/swagger 문서(yaml/json)의 경로·메서드를 모아 코드에서 찾은 진입점과 비교한다.
  스펙에만 있는 API = 코드 분석이 못 찾은 진입점(사각지대), 코드에만 있는 API = 문서에 없는 API.
"""
from __future__ import annotations

import json
import os
import re
from collections import defaultdict
from pathlib import Path

import yaml

from ..common import _yaml_safe_shape, is_test_code, read_text, walk_files

MANIFESTS = {
    "pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle", "package.json": "npm",
    "composer.json": "composer", "pyproject.toml": "python", "setup.py": "python", "setup.cfg": "python",
    "requirements.txt": "python", "Pipfile": "python", "go.mod": "go", "Cargo.toml": "cargo", "pubspec.yaml": "dart",
}
# 스스로 뜨는 서비스의 표시: 모듈 폴더 바로 아래에 이 파일이 있다 (코드에서 서버를 시작하는 것은 Services.boot 로 따로 알려 준다)
_BOOT_FILES = ("manage.py", "wsgi.py", "asgi.py", "artisan", "index.php", "public/index.php", "config.ru", "config/application.rb", "next.config.js", "next.config.mjs",
               "next.config.ts", "nuxt.config.js", "nuxt.config.ts", "Global.asax", "src/main/webapp/WEB-INF/web.xml", "WebContent/WEB-INF/web.xml")
_FAMILY = {"java": "jvm", "kt": "jvm", "kts": "jvm", "groovy": "jvm", "scala": "jvm", "jsp": "jvm", "jspx": "jvm", "js": "js", "mjs": "js", "cjs": "js", "jsx": "js", "ts": "js",
           "mts": "js", "cts": "js", "tsx": "js", "vue": "js", "svelte": "js", "py": "python", "go": "go", "php": "php", "phtml": "php", "rb": "ruby", "erb": "ruby", "cs": "net",
           "vb": "net", "cshtml": "net", "aspx": "net", "ashx": "net", "asmx": "net"}


class Services:
    """저장소 하나에 서비스가 여럿일 때, 어느 파일이 어느 서비스의 것인가.

    모듈 = 빌드 파일이 있는 가장 가까운 폴더. 서비스 = 그중 스스로 뜨는 것.
    한 서비스의 설정(보안 설정, 전역 가드)은 다른 서비스에 걸리지 않는다. 스스로 뜨지 않는 모듈(공용 라이브러리)은 어느 서비스가 쓰는지 모르므로 양쪽에 걸리는 것으로 본다."""

    def __init__(self, root: Path):
        self.root, self._has, self._near, self.services = Path(root), {}, {}, set()

    def _module(self, repo: str, d: str) -> bool:
        k = (repo, d)
        if k not in self._has:
            p = self.root / repo / d
            try:
                names = sorted(os.listdir(p))
            except OSError:
                names = []
            self._has[k] = any(n in MANIFESTS or n in ("Gemfile", "project.json", "tsconfig.app.json", "tsconfig.lib.json", "build.xml") or n.endswith((".csproj", ".vbproj")) for n in names)
            if self._has[k] and any((p / f).is_file() for f in _BOOT_FILES):
                self.services.add(k)
        return self._has[k]

    def near(self, repo: str, file: str) -> str:
        """파일이 든 모듈 폴더. 맨 위까지 빌드 파일이 없으면 "" """
        k = (repo, file.rpartition("/")[0])
        if k not in self._near:
            d = k[1]
            while d and not self._module(repo, d):
                d = d.rpartition("/")[0]
            if not d:
                self._module(repo, "")
            self._near[k] = d
        return self._near[k]

    def boot(self, repo: str, file: str) -> None:
        self.services.add((repo, self.near(repo, file)))

    def same(self, repo: str, a: str, b: str) -> bool:
        """a 에 적힌 설정이 b 의 요청에 걸릴 수 있는가"""
        fa, fb = (_FAMILY.get(f.rsplit(".", 1)[-1].lower()) for f in (a, b))
        if fa and fb and fa != fb:
            return False
        ma, mb = self.near(repo, a), self.near(repo, b)
        return ma == mb or not {(repo, ma), (repo, mb)} <= self.services


_JS_FILES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")
# 노드에서만 되는 모듈. path · url · crypto · events 는 브라우저용 대용품이 흔해 표시가 되지 않는다
_NODE_ONLY = frozenset(("fs", "fs/promises", "child_process", "net", "tls", "dgram", "http", "https", "http2", "cluster", "worker_threads", "os", "readline", "vm", "dns", "repl", "express", "koa",
                        "fastify", "hono", "restify", "pg", "mysql", "mysql2", "mysql2/promise", "mssql", "mongodb", "mongoose", "redis", "ioredis", "better-sqlite3", "sqlite3", "fs-extra", "execa",
                        "shelljs", "cross-spawn", "nodemailer", "ws"))
_BUILD_DIRS = frozenset(("scripts", "script", "build", "tools", "config", "e2e", "cypress", "playwright", ".storybook", "benchmarks"))


def _only_builds(file: str) -> bool:
    """빌드하거나 시험할 때만 도는 파일인가: vite.config.ts · scripts/release.mjs. 바깥에서 부를 수 없다"""
    *dirs, name = file.lower().split("/")
    return ".config." in name or ".setup." in name or ".stories." in name or name.startswith(("gulpfile.", "gruntfile.", "webpack.")) or any(d in _BUILD_DIRS for d in dirs) or is_test_code(file)


def node_files(g, repo: str) -> set:
    """화면 저장소에 함께 든 자바스크립트 가운데 서버에서 도는 파일: 주소나 AI 도구를 여는 것 · 노드에서만 되는 모듈을 쓰는 것, 그리고 그 파일들이 불러 쓰는 것"""
    memo = g.__dict__.setdefault("_node_files", {})
    if repo in memo:
        return memo[repo]
    tops = {f: top for (r, f), fid in g.file_scope.items() if r == repo and f.endswith(_JS_FILES) and (top := g.funcs.get(fid))}
    served = {e["file"] for e in g.entries.values() if e["repo"] == repo and e["framework"] not in ("message", "android", "ios")}

    def mods(top: dict) -> list:
        return list(dict.fromkeys([str(i.get("mod") or "") for k in ("imports", "reexports") for i in (top.get(k) or {}).values()] + list(top.get("export_all") or [])))

    def in_browser(f: str) -> bool:
        return any(ln.strip()[1:].startswith("use client") for ln in g._file_lines(repo, f)[:5])

    todo = [f for f, top in tops.items() if (f in served or any(m in _NODE_ONLY or m.startswith("node:") for m in mods(top))) and not _only_builds(f) and not in_browser(f)]
    seen = memo[repo] = set()
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        todo += [x for m in mods(tops[f]) for r, x in g.resolver.resolve_module(tops[f], m) if r == repo and x in tops and x not in seen and not x.endswith((".tsx", ".jsx")) and not in_browser(x)]
    return seen


_BOOT_CALLS = {"FastAPI", "Flask", "Quart", "Sanic", "Starlette", "Litestar", "Bottle", "express", "fastify", "Fastify", "Koa", "createServer", "ListenAndServe", "ListenAndServeTLS",
               "CreateBuilder", "CreateDefaultBuilder", "UseStartup"}


def services(g) -> Services:
    """그래프에서 서버를 시작하는 코드를 찾아 서비스 표시까지 마친 것 (한 번만 만든다)"""
    sv = getattr(g, "_services", None)
    if sv is None:
        sv = g._services = Services(g.root)
        for lst in g.classes.values():
            for c in lst:
                if any(a["name"] in ("SpringBootApplication", "SpringCloudApplication", "EnableAutoConfiguration", "ApplicationPath", "QuarkusMain") for a in c.get("annotations") or []):
                    sv.boot(c["repo"], c["file"])
        for c in g.calls:
            if c["name"] in _BOOT_CALLS or c["name"] == "create" and "NestFactory" in (c.get("recv") or "") or c["name"] == "run" and "Micronaut" in (c.get("recv") or ""):
                fn = g.funcs.get(c["caller"])
                if fn:
                    sv.boot(fn["repo"], fn["file"])
        for fn in g.funcs.values():
            if fn["name"] == "main" and fn["lang"] == "go":
                sv.boot(fn["repo"], fn["file"])
    return sv


_SPEC_NAME = re.compile(r"(?i)(openapi|swagger|api[-_.]?(spec|docs?|definition)?)[^/]*\.(ya?ml|json)$")
_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}


def _norm_path(p: str) -> str:
    p = "/" + (p or "").strip().strip("/")
    p = re.sub(r"\{[^}]*\}|:[A-Za-z_]\w*|<[^>]*>|\[[^\]]+\]", "{}", p)
    return re.sub(r"/+", "/", p).rstrip("/") or "/"


def detect_modules(repo_dir: Path) -> list[dict]:
    mods: dict[str, dict] = {}
    for f in walk_files(repo_dir):
        kind = MANIFESTS.get(f.name)
        if not kind:
            continue
        rel = f.parent.relative_to(repo_dir).as_posix()
        rel = "" if rel == "." else rel
        m = mods.setdefault(rel, {"path": rel, "manifests": [], "kind": kind, "name": rel.split("/")[-1] if rel else ""})
        m["manifests"].append(f.name)
        if not m["name"] or m["name"] == rel.split("/")[-1]:
            txt = read_text(f) or ""
            nm = None
            if f.name == "package.json":
                try:
                    doc = json.loads(txt)
                    nm = doc.get("name") if isinstance(doc, dict) and isinstance(doc.get("name"), str) else None
                except ValueError:
                    pass
            elif f.name == "pom.xml":
                mm = re.search(r"</parent>.*?<artifactId>([^<]+)</artifactId>", txt, re.S) or re.search(r"<artifactId>([^<]+)</artifactId>", txt)
                nm = mm.group(1) if mm else None
            elif f.name == "composer.json":
                try:
                    doc = json.loads(txt)
                    nm = doc.get("name") if isinstance(doc, dict) and isinstance(doc.get("name"), str) else None
                except ValueError:
                    pass
            elif f.name in ("pyproject.toml", "setup.py"):
                mm = re.search(r"""name\s*=\s*['"]([^'"]+)""", txt)
                nm = mm.group(1) if mm else None
            if nm:
                m["name"] = str(nm)[:80]
    if "" not in mods:
        mods[""] = {"path": "", "manifests": [], "kind": "", "name": ""}
    out = sorted(mods.values(), key=lambda m: m["path"])
    for m in out:
        m["name"] = m["name"] or repo_dir.name
    return out


def module_of(mods: list[dict], file: str) -> str:
    best = ""
    for m in mods:
        p = m["path"]
        if p and (file == p or file.startswith(p + "/")) and len(p) > len(best):
            best = p
    return best


def _load_spec(path: Path):
    txt = read_text(path)
    if not txt or not re.search(r"(?m)^\s*[\"']?(openapi|swagger)[\"']?\s*:", txt):
        return None
    try:
        d = json.loads(txt) if path.suffix == ".json" else yaml.safe_load(txt)
    except Exception:  # noqa: BLE001
        return None
    if isinstance(d, dict) and not _yaml_safe_shape(d):
        return None                 # 자기 참조·별칭 폭탄 명세는 무시
    return d if isinstance(d, dict) and isinstance(d.get("paths"), dict) else None


def collect_openapi(repo_dir: Path) -> list[dict]:
    ops = []
    for f in walk_files(repo_dir):
        if f.suffix.lower() not in (".yaml", ".yml", ".json") or f.stat().st_size > 3_000_000:
            continue
        if not _SPEC_NAME.search(f.name) and "openapi" not in f.as_posix().lower() and "swagger" not in f.as_posix().lower():
            continue
        d = _load_spec(f)
        if not d:
            continue
        base = ""
        if d.get("basePath"):
            base = str(d["basePath"])
        elif isinstance(d.get("servers"), list) and d["servers"]:
            u = str((d["servers"][0] or {}).get("url", ""))
            base = re.sub(r"^[a-z]+://[^/]+", "", u) if u else ""
        gsec = bool(d.get("security"))
        rel = f.relative_to(repo_dir).as_posix()
        for p, item in d["paths"].items():
            if not isinstance(item, dict):
                continue
            for meth, op in item.items():
                if meth.lower() not in _METHODS or not isinstance(op, dict):
                    continue
                params = [x.get("name") for x in (op.get("parameters") or []) + (item.get("parameters") or [])
                          if isinstance(x, dict) and x.get("name")]
                body = bool(op.get("requestBody")) or any(isinstance(x, dict) and x.get("in") in ("body", "formData")
                                                          for x in op.get("parameters") or [])
                sec = op.get("security")
                ops.append({"file": rel, "method": meth.upper(), "path": (base.rstrip("/") + "/" + str(p).lstrip("/")),
                            "op_id": op.get("operationId", ""), "params": params[:30], "body": body,
                            "auth": ("none" if sec == [] else "required" if (sec or gsec) else "unspecified"),
                            "tags": op.get("tags") or []})
    return ops


def analyze_modules_and_specs(g, root: Path) -> dict:
    """레포별 모듈 + OpenAPI 비교. 결과는 blind spots 에 들어가 대시보드/AI 가 함께 본다."""
    root = Path(root)
    by_repo_entries = defaultdict(list)
    for fid, e in g.entries.items():
        by_repo_entries[e["repo"]].append((fid, e))
    cands_by_file = defaultdict(int)
    for c in getattr(g, "candidates", None) or []:
        cands_by_file[(c["repo"], c["file"])] += 1
    modules, specs = {}, {}
    all_entries = [(fid, e) for lst in by_repo_entries.values() for fid, e in lst]
    files = {(fn["repo"], fn["file"]) for fn in g.funcs.values()}
    for repo in sorted(g.aliases):
        rd = root / repo
        if not rd.is_dir():
            continue
        mods = detect_modules(rd)
        stat = {m["path"]: {**m, "files": 0, "entries": 0, "candidates": 0} for m in mods}
        for (r, f) in files:
            if r == repo:
                stat[module_of(mods, f)]["files"] += 1
        for fid, e in by_repo_entries.get(repo, []):
            stat[module_of(mods, e["file"])]["entries"] += 1
        for (r, f), n in cands_by_file.items():
            if r == repo:
                stat[module_of(mods, f)]["candidates"] += n
        modules[repo] = list(stat.values())
        ops = collect_openapi(rd)
        if not ops:
            continue
        # 코드 진입점과 비교: 같은 레포 우선, 없으면 전체 (게이트웨이 레포에 스펙을 모아두는 경우)
        idx = defaultdict(list)
        for fid, e in all_entries:
            for p in [e["path"]] + [x[1] if isinstance(x, (list, tuple)) else x for x in (e.get("alt_paths") or [])]:
                idx[_norm_path(p)].append((fid, e))
        matched, spec_only = [], []
        seen_fids = set()
        for op in ops:
            np = _norm_path(op["path"])
            hits = [x for x in idx.get(np, []) if x[1]["method"] in (op["method"], "ANY", "*") or op["method"] in x[1]["method"]]
            if not hits:   # 접두어가 다른 경우: 뒤쪽이 일치하는 진입점
                hits = [x for k, v in idx.items() if k.endswith(np) or np.endswith(k) and k.count("/") >= 2 for x in v
                        if x[1]["method"] in (op["method"], "ANY", "*") or op["method"] in x[1]["method"]][:3]
            if hits:
                h = sorted(hits, key=lambda x: x[1]["repo"] != repo)[0]
                seen_fids.add(h[0])
                matched.append({**op, "fid": h[0], "code_repo": h[1]["repo"], "code_path": h[1]["path"]})
            else:
                spec_only.append(op)
        code_only = [{"fid": fid, "method": e["method"], "path": e["path"], "file": e["file"]}
                     for fid, e in by_repo_entries.get(repo, []) if fid not in seen_fids]
        specs[repo] = {"files": sorted({o["file"] for o in ops}), "operations": len(ops), "matched": matched[:3000],
                       "spec_only": spec_only[:2000], "code_only": code_only[:2000]}
    return {"modules": modules, "openapi": specs}
