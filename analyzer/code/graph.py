"""전체 레포의 사실(fact)을 합쳐서 콜 그래프 + 서비스 그래프를 만든다.

모든 엣지에는 근거(evidence)가 붙는다:
  file, line, code   : 근거가 된 코드 위치
  confidence         : high / medium / low
  reason             : 왜 이 연결을 만들었는지 (사람이 읽는 설명)
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from ..common import expand_dotted, load_yaml_docs, parse_properties, read_text, walk_files
from ..gateway import scan_repo_routes
from . import sinks as S
from ..repos import find_repos, repo_fingerprint  # noqa: F401
from . import links as L
from .auth import detect_auth
from .configs import scan_configs, scan_deploy_env
from .extract import extract_file, lang_of

CACHE_VERSION = "9"
COMMON_NAMES = {
    "get", "set", "put", "add", "remove", "size", "length", "toString", "equals", "hashCode", "map", "filter",
    "forEach", "push", "pop", "log", "info", "debug", "warn", "error", "append", "format", "join", "split", "trim",
    "then", "catch", "close", "open", "init", "run", "start", "stop", "build", "apply", "call", "bind", "test",
    "contains", "isEmpty", "keys", "values", "items", "update", "replace", "substring", "parse", "valueOf",
    "toLowerCase", "toUpperCase", "next", "hasNext", "iterator", "stream", "collect", "of", "copy", "clear",
    "send", "emit", "on", "off", "resolve", "reject", "all", "find", "findAll", "save", "delete", "count",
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


def load_repo_config(repo_dir: Path) -> dict:
    """application*.yml/properties, .env 를 평탄화한 key->value."""
    flat: dict[str, str] = {}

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
    return flat


def repo_aliases(repo_dir: Path, rel: str, config: dict) -> set[str]:
    names = {rel.split("/")[-1]}
    if config.get("spring.application.name"):
        names.add(config["spring.application.name"])
    for f in walk_files(repo_dir):
        low = f.name.lower()
        if low == "package.json":
            try:
                n = json.loads(read_text(f) or "{}").get("name")
                if n:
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
        for m in stmt_re.finditer(text):
            id_m = re.search(r"\bid\s*=\s*\"([^\"]+)\"", m.group(2))
            if not id_m:
                continue
            body = m.group(3)
            dollars = list(re.finditer(r"\$\{([^}]+)\}|\$(\w+)\$", body))
            procs = re.findall(r"(?i)\{\s*(?:\?\s*=\s*)?call\s+([\w.]+)", body)
            if not procs and re.search(r"statementType\s*=\s*\"CALLABLE\"", m.group(2)):
                procs = re.findall(r"(?i)\b(?:call|exec)\s+([\w.]+)", body)
            if not dollars and not procs:
                continue
            body_start = m.start(3)
            hits = []
            for d in dollars:
                line = text.count("\n", 0, body_start + d.start()) + 1
                hits.append({"var": d.group(1) or d.group(2), "line": line,
                             "code": text.splitlines()[line - 1].strip()[:200]})
            out.append({"repo": rel_repo, "file": f.relative_to(repo_dir).as_posix(),
                        "namespace": ns, "id": id_m.group(1), "tag": m.group(1),
                        "line": text.count("\n", 0, m.start()) + 1, "hits": hits, "procs": procs})
    return out


# 파서가 없는 소스 확장자: 사각지대 리포트에 개수로 남긴다
UNSUPPORTED_SRC = {".kt", ".kts", ".groovy", ".gradle", ".scala", ".go", ".cs", ".vb", ".rb", ".rs", ".c", ".cc",
                   ".cpp", ".h", ".hpp", ".swift", ".m", ".dart", ".lua", ".pl", ".pm", ".sh", ".bash", ".ps1",
                   ".jsp", ".jspx", ".jspf", ".asp", ".aspx", ".cfm", ".erl", ".ex", ".exs", ".clj", ".fs", ".r"}


def extract_repo(repo_dir: str, root: str, cache_dir: str) -> str:
    sys.setrecursionlimit(20000)
    repo_dir_p, root_p = Path(repo_dir), Path(root)
    rel = repo_dir_p.relative_to(root_p).as_posix()
    commit = _git_head(repo_dir_p) if (repo_dir_p / ".git").exists() else repo_fingerprint(repo_dir_p)
    cache = Path(cache_dir) / (rel.replace("/", "__") + ".json")
    if cache.exists() and commit:
        try:
            meta = json.loads(cache.read_text(encoding="utf-8"))["meta"]
            if meta.get("commit") == commit and meta.get("v") == CACHE_VERSION:
                return str(cache)
        except (ValueError, KeyError):
            pass
    from .templates import SFC_EXT, is_template, scan_template
    facts = {"functions": [], "calls": [], "classes": [], "routes": []}
    skipped: dict[str, list[str]] = {}
    unsupported: dict[str, int] = {}
    templates: list[dict] = []
    parsed = 0
    for f in walk_files(repo_dir_p):
        ext = f.suffix.lower()
        if is_template(f):
            try:
                txt = f.read_text(encoding="utf-8", errors="replace") if f.stat().st_size < 3_000_000 else ""
            except OSError:
                txt = ""
            templates.extend(scan_template(rel, f.relative_to(repo_dir_p).as_posix(), f, txt))
        if lang_of(f) is None and ext not in SFC_EXT:
            if ext in UNSUPPORTED_SRC:
                unsupported[ext] = unsupported.get(ext, 0) + 1
            continue
        r = extract_file(rel, repo_dir_p, f, skipped)
        if r:
            parsed += 1
            for k in facts:
                facts[k].extend(r[k])
    facts["blind"] = {"skipped": {k: v[:200] for k, v in skipped.items()},
                      "skipped_count": {k: len(v) for k, v in skipped.items()},
                      "unsupported": unsupported, "parsed_files": parsed}
    facts["templates"] = templates[:5000]
    config = load_repo_config(repo_dir_p)
    facts["meta"] = {"repo": rel, "commit": commit, "v": CACHE_VERSION}
    facts["config"] = config
    facts["aliases"] = sorted(repo_aliases(repo_dir_p, rel, config))
    facts["mybatis"] = find_mybatis(repo_dir_p, rel)
    facts["edge_routes"] = scan_repo_routes(repo_dir_p, root_p)
    facts["configs"] = scan_configs(repo_dir_p)
    facts["deploy_env"] = scan_deploy_env(repo_dir_p)
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(facts, ensure_ascii=False), encoding="utf-8")
    return str(cache)


def extract_all(root: Path, repos: list[Path], cache_dir: Path, workers: int) -> list[Path]:
    print(f"[analyze] {len(repos)}개 레포 추출 (캐시: {cache_dir})")
    out = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(extract_repo, str(r), str(root), str(cache_dir)) for r in repos]
        for i, fut in enumerate(futs, 1):
            try:
                out.append(Path(fut.result()))
            except Exception as e:  # noqa: BLE001 - 레포 하나 실패가 전체를 막지 않게
                print(f"[analyze]   실패 {repos[i - 1]}: {e}")
            if i % 10 == 0 or i == len(futs):
                print(f"[analyze]   {i}/{len(futs)}")
    return out


# ======================================================================= 그래프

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
    p = p.split("?")[0].split("#")[0]
    return [s for s in p.strip("/").split("/") if s != ""]


def _is_var_seg(s: str) -> bool:
    return bool(re.match(r"^(\{.*\}|:\w+\??|<.*>|\*|\$\{.*\}|\{\}|\(.*\))$", s)) or "{}" in s


def _seg_match(a: str, b: str) -> bool:
    return a == b or _is_var_seg(a) or _is_var_seg(b)


def join_path(*parts: str) -> str:
    segs = []
    for p in parts:
        if p:
            segs.extend(_path_segments(str(p)))
    return "/" + "/".join(segs)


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
        self.repo_files: dict[str, set[str]] = defaultdict(set)
        self.repo_routes: list[dict] = []
        self.edge_routes: list[dict] = []
        self.mybatis: list[dict] = []
        self.xconf: dict[str, dict] = {}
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
        self.http_unlinked: list[dict] = []       # 대상 서비스를 못 찾은 HTTP 호출

    # ------------------------------------------------------------- load
    def load(self, cache_files: list[Path]) -> None:
        for cf in cache_files:
            facts = json.loads(cf.read_text(encoding="utf-8"))
            repo = facts["meta"]["repo"]
            for fn in facts["functions"]:
                self.funcs[fn["id"]] = fn
                self.repo_files[repo].add(fn["file"])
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
            self.edge_routes.extend(facts.get("edge_routes", []))
            self.mybatis.extend(facts.get("mybatis", []))
            self.xconf[repo] = facts.get("configs", {})
            self.configs[repo] = facts.get("config", {})
            self.aliases[repo] = set(facts.get("aliases", []))
            for a in self.aliases[repo]:
                for v in _alias_variants(a):
                    self.alias_to_repo[v].add(repo)
            for d in facts.get("deploy_env", []):
                self.deploy_env.append({**d, "repo": repo})
            self.blind[repo] = facts.get("blind", {})
            self.templates.extend(facts.get("templates", []))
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
            for repo in targets:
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

    def role(self, repo: str) -> str:
        return self.inventory.get(repo, {}).get("role", "")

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
        out = [c]
        for b in c["bases"]:
            out += self._class_chain(c["repo"], b, depth + 1)
        return out

    def _field_type(self, repo: str, cls: str, field: str) -> str:
        for c in self._class_chain(repo, cls):
            if field in c["fields"]:
                return c["fields"][field]
        return ""

    def _methods_of_type(self, repo: str, tname: str, mname: str) -> list[str]:
        """타입 T의 메서드 + T를 구현/상속한 클래스들의 같은 이름 메서드."""
        out = list(self.methods.get((repo, tname, mname), []))
        if not out:
            out = list(self.methods_any_repo.get((tname, mname), []))
        # 상위 클래스에 정의된 메서드
        if not out:
            for c in self._class_chain(repo, tname)[1:]:
                out += self.methods.get((c["repo"], c["name"], mname), [])
        seen, stack = set(), [tname]
        while stack:
            t = stack.pop()
            for impl in self.implementers.get(t, []):
                key = (impl["repo"], impl["name"])
                if key in seen:
                    continue
                seen.add(key)
                out += self.methods.get((impl["repo"], impl["name"], mname), [])
                stack.append(impl["name"])
        return list(dict.fromkeys(out))

    # ------------------------------------------------------------- 호출 해석
    def build_call_edges(self) -> None:
        from .resolve import Resolver
        self.resolver = Resolver(self)
        self.call_how: dict[int, str] = {}
        for idx, call in enumerate(self.calls):
            targets, conf, reason, how = self.resolver.resolve(idx)
            self.call_how[idx] = how
            caller = self.funcs.get(call["caller"])
            for t in targets:
                if t == call["caller"]:
                    continue
                self._add_edge(call["caller"], t, "call", call_idx=idx, file=caller["file"], line=call["line"],
                               code=call["code"], confidence=conf, reason=reason, repo=caller["repo"], how=how,
                               **({"all_params": True} if call.get("mref") else {}))
        print(f"[graph] 호출 엣지 {len(self.edges):,} / 모호해서 연결 안 한 호출 {len(self.unresolved):,}")

    # ------------------------------------------------------------- MyBatis
    def link_mybatis(self) -> None:
        n = 0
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
            for mid in self.methods_any_repo.get((ns_simple, st["id"]), []):
                m = self.funcs[mid]
                self._add_edge(mid, sid, "call", file=m["file"], line=m["line"], code=f"{ns_simple}.{st['id']}(...)",
                               confidence="high", reason=f"MyBatis namespace '{st['namespace']}' + id '{st['id']}'",
                               repo=m["repo"], all_params=True)
                n += 1
            # 2) iBatis/SqlSession 문자열 호출: queryForList("ns.id", p)
            key_full, key_short = f"{st['namespace']}.{st['id']}", st["id"]
            for idx, c in enumerate(self.calls):
                if not c["args"] or not c["args"][0]["literal"]:
                    continue
                lit = c["args"][0]["text"].strip("\"'")
                if lit == key_full or (lit == key_short and c["name"] in (
                        "selectList", "selectOne", "selectMap", "insert", "update", "delete", "queryForList",
                        "queryForObject", "queryForMap", "select", "list", "selectByPk", "selectListWithPaging",
                        "queryForPaginatedList", "selectCursor", "queryForRowHandler")):
                    caller = self.funcs[c["caller"]]
                    self._add_edge(c["caller"], sid, "call", call_idx=idx, file=caller["file"], line=c["line"],
                                   code=c["code"], confidence="high" if lit == key_full else "medium",
                                   reason=f"SQL 구문 id 문자열 '{lit}'", repo=caller["repo"], mybatis_args_from=1)
                    n += 1
        if self.mybatis:
            print(f"[graph] MyBatis/iBatis ${{}} 구문 {len(self.mybatis)}개, 연결 {n}개")

    # ------------------------------------------------------------- 진입점
    def _add_entry(self, fid: str, method: str, path: str, framework: str, file: str, line: int, code: str,
                   confidence: str = "high", note: str = "") -> None:
        fn = self.funcs[fid]
        self.entries[fid] = {"fid": fid, "repo": fn["repo"], "method": method, "path": path or "/",
                             "framework": framework, "file": file, "line": line, "code": code,
                             "confidence": confidence, "note": note}

    def _code(self, fn: dict, line: int) -> str:
        return f"{fn['file']}:{line}"

    def detect_entries(self) -> None:
        classes_by_fid = {}
        for lst in self.classes.values():
            for c in lst:
                for m in c["methods"]:
                    classes_by_fid[m] = c
        for fid, fn in self.funcs.items():
            c = classes_by_fid.get(fid)
            cannos = {a["name"]: a for a in (c["annotations"] if c else [])}
            mannos = {a["name"]: a for a in fn["annotations"]}
            lang = fn["lang"]
            if lang == "java":
                if "FeignClient" in cannos:
                    self._feign_stub(fn, cannos, mannos)
                    continue
                is_ctrl = "RestController" in cannos or "Controller" in cannos
                for an, method in JAVA_MAPPING.items():
                    if an in mannos and (is_ctrl or "RequestMapping" in cannos):
                        a = mannos[an]
                        prefix = self._anno_path(cannos.get("RequestMapping"))
                        mpath = self._anno_path(a)
                        if an == "RequestMapping":
                            mv = str(a["kv"].get("method", ""))
                            method = re.sub(r".*RequestMethod\.", "", mv) or "ANY"
                        self._add_entry(fid, method, join_path(prefix, mpath), "spring", fn["file"], a["line"],
                                        f"@{an}({mpath or ''})" + (f"  [class @RequestMapping({prefix})]" if prefix else ""))
                        break
                if fid not in self.entries and "Path" in cannos and (set(mannos) & JAXRS_METHODS):
                    meth = next(iter(set(mannos) & JAXRS_METHODS))
                    self._add_entry(fid, meth, join_path(self._anno_path(cannos["Path"]),
                                                         self._anno_path(mannos.get("Path"))),
                                    "jax-rs", fn["file"], fn["line"], f"@Path + @{meth}")
                if fid not in self.entries and c and fn["name"] in ("doGet", "doPost", "doPut", "doDelete", "service"):
                    if "HttpServlet" in [b for cc in self._class_chain(c["repo"], c["name"]) for b in cc["bases"]] \
                            or "WebServlet" in cannos:
                        p = self._anno_path(cannos.get("WebServlet")) or "(web.xml 매핑 확인 필요)"
                        self._add_entry(fid, fn["name"][2:].upper() or "ANY", p, "servlet", fn["file"], fn["line"],
                                        f"{c['name']} extends HttpServlet", "medium" if "WebServlet" not in cannos else "high")
            elif lang == "python":
                for a in fn["annotations"]:
                    if a["name"] in PY_ROUTE_DECOS and a["args"] and str(a["args"][0]).startswith("/"):
                        method = PY_ROUTE_DECOS[a["name"]]
                        if a["name"] == "route" and a["kv"].get("methods"):
                            method = re.sub(r"[\[\]'\" ]", "", a["kv"]["methods"])
                        self._add_entry(fid, method, a["args"][0], "fastapi/flask", fn["file"], a["line"],
                                        f"@{a['recv']}.{a['name']}({a['args'][0]})")
                        break
                    if a["name"] == "api_view":
                        self._add_entry(fid, ",".join(a["args"]) or "ANY", "(urls.py 참조)", "drf", fn["file"],
                                        a["line"], "@api_view", "medium")
            elif lang in ("typescript", "tsx", "javascript"):
                if "Controller" in cannos:
                    for dn, method in NEST_METHODS.items():
                        if dn in mannos:
                            prefix = (cannos["Controller"]["args"] or [cannos["Controller"]["kv"].get("path", "")])[0]
                            mp = (mannos[dn]["args"] or [""])[0]
                            self._add_entry(fid, method, join_path(prefix, mp), "nestjs", fn["file"],
                                            mannos[dn]["line"], f"@Controller('{prefix}') @{dn}('{mp}')")
                            break
            elif lang == "php":
                if c and fn["kind"] == "method" and fn.get("visibility", "public") == "public" \
                        and not fn["name"].startswith("_"):
                    chain = [b for cc in self._class_chain(c["repo"], c["name"]) for b in cc["bases"]]
                    if ("CI_Controller" in chain or "MY_Controller" in chain) or \
                            ("/controllers/" in fn["file"].lower() and "Controller" in chain and
                             not self._laravel_repo(fn["repo"])):
                        self._add_entry(fid, "ANY", f"/{c['name'].lower()}/{fn['name']}", "codeigniter",
                                        fn["file"], fn["line"], f"class {c['name']} extends {chain[0] if chain else ''}",
                                        "medium", "규칙 기반 라우팅 (/컨트롤러/메서드), routes.php 재정의 확인 필요")
                if fn["kind"] == "file" and fid not in self.entries:
                    self._php_file_entry(fid, fn)
        # 호출로 등록된 라우트 (Express, Laravel, Django)
        for r in self.repo_routes:
            fids = []
            conf = "high"
            if r.get("handler_id"):
                fids = [r["handler_id"]]
            elif r.get("handler_cls"):
                fids = self.methods.get((r["repo"], r["handler_cls"], r["handler_ref"]), []) or \
                       self.methods_any_repo.get((r["handler_cls"], r["handler_ref"]), [])
                if not fids and r["framework"] == "django":
                    for m in ("get", "post", "put", "delete", "patch", "dispatch"):
                        fids += self.methods.get((r["repo"], r["handler_cls"], m), [])
            if not fids and r.get("handler_ref"):
                same = self.file_funcs.get((r["repo"], r["file"], r["handler_ref"]), [])
                fids = same or self.by_name.get((r["repo"], r["handler_ref"]), [])
                conf = "high" if same else ("medium" if len(fids) == 1 else "low")
            for fid in fids[:4]:
                if fid in self.funcs:
                    mw = r.get("middlewares") or []
                    self._add_entry(fid, r["method"], r["path"], r["framework"], r["file"], r["line"], r["code"],
                                    conf, ("미들웨어: " + ", ".join(mw)) if mw else
                                    ("마운트 prefix 는 app.use()에 따라 달라질 수 있음" if r["framework"] == "express" else ""))
        by_fw = defaultdict(int)
        for e in self.entries.values():
            by_fw[e["framework"]] += 1
        print(f"[graph] 진입점 {len(self.entries):,}개 {dict(by_fw)}  / Feign 클라이언트 {len(self.http_stubs)}개")

    def _laravel_repo(self, repo: str) -> bool:
        if not hasattr(self, "_laravel_repos"):
            self._laravel_repos = {r["repo"] for r in self.repo_routes if r["framework"] == "laravel"}
        return repo in self._laravel_repos

    def _php_file_entry(self, fid: str, fn: dict) -> None:
        """레거시 PHP: 파일 최상위 코드가 있으면 URL로 직접 접근 가능한 진입점으로 본다."""
        has_code = any(e for e in self.fwd.get(fid, [])) or any(
            c["caller"] == fid for c in self._calls_by_caller.get(fid, []))
        if not has_code:
            return
        low = fn["file"].lower()
        if any(s in low for s in ("/vendor/", "/tests/", "/test/", "config", "/migrations/", "/database/",
                                  "/resources/views/", "/routes/")) or low.endswith(".blade.php"):
            return
        uses_input = any(a["sources"] for c in self._calls_by_caller.get(fid, []) for a in c["args"]) or \
            any(v["sources"] for vs in fn["assigns"].values() for v in vs)
        path = "/" + re.sub(r"^(public|www|htdocs|web|html|public_html)/", "", fn["file"])
        self._add_entry(fid, "ANY", path, "php-file", fn["file"], 1, "(파일 최상위 실행 코드)",
                        "medium" if uses_input else "low",
                        "웹 루트 안에 있으면 URL로 직접 접근 가능" + (" / 외부 입력($_GET 등) 사용" if uses_input else ""))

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
        for fid, e in self.entries.items():
            if e["repo"] == exclude_repo or e["framework"] in ("php-file", "message"):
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
        cands = [(f, s) for f, s in cands if s == best]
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
                               http_path=path, frontend=self.role(caller["repo"]) == "frontend")
                n += 1
        print(f"[graph] 서비스 간 HTTP 엣지 {n}개")

    # ------------------------------------------------------------- 외부 노출
    def _route_target_repos(self, r: dict) -> set[str]:
        hosts = []
        if r.get("upstream"):
            hosts += [h.split(":")[0] for h in r["upstream"].split(",")]
        t = r.get("target", "")
        t = re.sub(r"^\w+://", "", t)
        hostport = t.split("/")[0].lower()
        hosts.append(re.split(r"[:/]", t)[0])
        out = set(self.manual_alias.get(hostport, set())) | set(self.manual_alias.get(hosts[-1].lower(), set()))
        for h in hosts:
            h = h.replace(".svc.cluster.local", "").split(".")[0]
            for v in _alias_variants(h):
                out |= self.alias_to_repo.get(v, set())
        if r["kind"].startswith("k8s-") and not out:
            # 서비스 레포 안의 Ingress 가 자기 자신을 가리키는 경우만 (인프라 레포의 Ingress 는 미확인으로 남긴다)
            if not hasattr(self, "_entry_repos"):
                self._entry_repos = {e["repo"] for e in self.entries.values()}
            if r["repo"] in self._entry_repos:
                out.add(r["repo"])
        return out

    @staticmethod
    def _route_base(r: dict) -> tuple[str, bool, str]:
        """(백엔드가 받는 경로 prefix, 와일드카드 여부, 변환 설명)"""
        p = r["path"] or "/"
        cut = re.split(r"\*|\{[^}]*\*\}|\(|\.\*|\$", p, maxsplit=1)[0]
        wildcard = cut != p or r["kind"] in ("nginx", "k8s-ingress", "kong") or r["kind"].startswith("k8s-service")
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

    def compute_exposure(self) -> None:
        gateway_repos = {r for r, v in self.inventory.items() if v.get("role") in ("gateway", "proxy")}
        gateway_repos |= {r["repo"] for r in self.edge_routes if r["kind"] in ("spring-cloud-gateway", "zuul", "kong")}
        # 게이트웨이 자체가 외부에 노출되는 근거
        gw_exposed: dict[str, list[dict]] = defaultdict(list)
        for r in self.edge_routes:
            if r["kind"] in ("nginx", "k8s-ingress", "kong") or r["kind"].startswith("k8s-service"):
                for tr in self._route_target_repos(r):
                    if tr in gateway_repos:
                        gw_exposed[tr].append(r)
        routes_by_target: dict[str, list[dict]] = defaultdict(list)
        import difflib
        all_aliases = sorted({a for s in self.aliases.values() for a in s})
        for r in self.edge_routes:
            trs = self._route_target_repos(r)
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
                routes_by_target[tr].append(r)
        if self.unmatched_routes:
            print(f"[graph] 대상 레포를 못 찾은 라우트 {len(self.unmatched_routes)}개 → unmatched_routes.csv / aliases.yml 로 지정 가능")
        for fid, e in self.entries.items():
            repo = e["repo"]
            matches = []
            for r in routes_by_target.get(repo, []):
                base, wildcard, note = self._route_base(r)
                es = _path_segments(e["path"])
                bs = _path_segments(base)
                if wildcard:
                    ok = len(es) >= len(bs) and all(_seg_match(a, b) for a, b in zip(bs, es))
                else:
                    ok = len(es) == len(bs) and all(_seg_match(a, b) for a, b in zip(bs, es))
                if not ok:
                    continue
                via = ""
                if r["repo"] in gateway_repos and r["kind"] in ("spring-cloud-gateway", "zuul", "kong"):
                    ex = gw_exposed.get(r["repo"])
                    via = (f"게이트웨이 노출 근거: {ex[0]['kind']} {ex[0]['path']} ({ex[0]['repo']}/{ex[0]['file']})"
                           if ex else "게이트웨이 자체의 외부 노출 설정은 못 찾음 (외부 노출로 가정)")
                matches.append({"route": r, "backend_prefix": base, "transform": note, "via": via})
            fe_callers = [x for x in self.rev.get(fid, []) if x["type"] == "http" and x.get("frontend")]
            if matches:
                status = "EXTERNAL"
            elif e["framework"] == "message":
                status = "INTERNAL"
            elif e["framework"] == "php-file":
                status = "DIRECT_FILE"
            elif fe_callers:
                status = "FRONTEND_CALLED"
            elif routes_by_target.get(repo):
                status = "NOT_ROUTED"
            else:
                status = "INTERNAL"
            self.exposure[fid] = {"status": status, "matches": matches[:5], "frontend_callers": fe_callers[:3],
                                  "service_has_routes": bool(routes_by_target.get(repo))}
        cnt = defaultdict(int)
        for v in self.exposure.values():
            cnt[v["status"]] += 1
        print(f"[graph] 진입점 노출 판정 {dict(cnt)}")

    # ------------------------------------------------------------- sink
    # 서버측 코드로 보는 파일 (프론트 레포 안의 Next.js API, SSR 서버 등)
    _SERVER_FILE = re.compile(r"(^|/)(pages/api/|app/.*route\.(t|j)sx?$|server/|api/|middleware\.(t|j)s$|"
                              r"src/server|backend/|functions/|lambda)")
    _FIXED_HOST = re.compile(r"""^\s*[`'"fF]*\s*(https?://)[^/'"`$+{}\s]+/""")

    def _recv_alts(self, call: dict, fn: dict) -> list[str]:
        """수신자의 다른 이름: 변수 타입, import 모듈, FQN 축약 (sink 를 이름이 아닌 실체로 판별)"""
        recv = call.get("recv") or ""
        alts = []
        if "." in recv and re.match(r"^[a-z][\w]*(\.[a-z][\w]*)+\.[A-Z]\w*$", recv):
            alts.append(recv.split(".")[-1])                       # java.nio.file.Files → Files
        head = re.split(r"[.(\[]", recv, 1)[0] if recv else ""
        if head:
            t = (fn.get("local_types") or {}).get(head) or (fn.get("param_types") or {}).get(head)
            if not t and recv.startswith("this."):
                t = self._field_type(fn["repo"], fn["cls"], recv[5:].split(".")[0]) if fn.get("cls") else ""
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

    def _canon_name(self, call: dict, fn: dict) -> str:
        """from pickle import loads as ploads → loads"""
        if call.get("recv"):
            return call["name"]
        fscope = self.funcs.get(self.file_scope.get((fn["repo"], fn["file"]), ""), {})
        imp = (fscope.get("imports") or {}).get(call["name"])
        if imp and imp.get("name") and imp["name"] not in ("*", "default"):
            return imp["name"]
        return call["name"]

    def find_sinks(self) -> None:
        seen_line: set = set()
        file_code: dict = {}
        for call in self.calls:
            fn = self.funcs.get(call["caller"])
            if fn is None:
                continue
            role = self.role(fn["repo"])
            client_file = role == "frontend" and not self._SERVER_FILE.search(fn["file"])
            if fn["file"].endswith((".test.ts", ".test.js", ".spec.ts", ".spec.js")) or "/src/test/" in "/" + fn["file"] \
                    or re.search(r"(^|/)tests?/", fn["file"]) and fn["lang"] != "php":
                continue
            name = self._canon_name(call, fn)
            c2 = {**call, "name": name} if name != call["name"] else call
            for r in S.match_rules(c2, fn["lang"], self._recv_alts(call, fn)):
                if client_file and r["cat"] in S.CLIENT_SIDE_IGNORE:
                    continue
                if r.get("unless_file"):
                    key = (fn["repo"], fn["file"])
                    if key not in file_code:
                        file_code[key] = "\n".join(c["code"] for c in self._calls_by_caller.get(fn["id"], []))
                        try:
                            file_code[key] = (self.root / fn["repo"] / fn["file"]).read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            pass
                    if re.search(r["unless_file"], file_code[key]):
                        continue
                hits = S.sink_args(c2, r, fn["lang"], fn)
                if not hits:
                    continue
                if hits == [-1] or r.get("always"):
                    nm = call["name"].lstrip("$")
                    args = [{"text": call["name"], "idents": [nm], "literal": False, "sources": [], "calls": [],
                             "free": [nm]}]
                else:
                    args = [call["recv_arg"] if i == -2 else call["args"][i] for i in hits]
                sev = r["sev"]
                detail = f"{call['recv'] + '.' if call['recv'] and call['recv'] != 'new' else ''}{call['name']}() 인자 " \
                         f"#{','.join('수신자' if i == -2 else str(i) for i in hits)}"
                if r["cat"] == "SSRF" and args and all(self._FIXED_HOST.match(a.get("text", "")) for a in args):
                    sev = "low"
                    detail += " · 호스트 고정 (경로만 조작 가능)"
                k = (fn["id"], call["line"], r["cat"])
                if k in seen_line:
                    break
                seen_line.add(k)
                self.sinks.append({"fid": fn["id"], "rule": r["id"], "cat": r["cat"], "sev": sev,
                                   "file": fn["file"], "line": call["line"], "code": call["code"],
                                   "repo": fn["repo"], "args": args, "require_source": bool(r.get("require_source")),
                                   "detail": detail})
                break
        self._return_sinks(seen_line)
        print(f"[graph] 비상수 인자 sink {len(self.sinks):,}개")

    _REDIRECT_RET = re.compile(r"""^\s*["']redirect:[^"']*["']\s*\+|^\s*["']forward:[^"']*["']\s*\+""")
    _HTML_RET = re.compile(r"""["'`][^"'`]*<[a-zA-Z/!][^"'`]*["'`]""")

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
                if fn["lang"] == "java" and self._REDIRECT_RET.match(text):
                    cat, rule, sev = "REDIRECT", "java-return-redirect", "medium"
                elif fn["lang"] == "java" and re.match(r"""^\s*["'][\w/\-]*/?["']\s*\+\s*\w""", text) and \
                        not self._HTML_RET.search(text) and not any(x.get("name") == "ResponseBody" for x in fn["annotations"]):
                    cat, rule, sev = "SSTI", "java-view-name", "medium"
                elif self._HTML_RET.search(text) and re.search(r"\+|%|\.format\(|\$\{|^[fF][\"']|\{\w+\}", text):
                    cat, rule, sev = "XSS", f"{S.family(fn['lang'])}-return-html", "medium"
                if not cat or (fid, a["line"], cat) in seen_line:
                    continue
                seen_line.add((fid, a["line"], cat))
                arg = {**a, "literal": False}
                self.sinks.append({"fid": fid, "rule": rule, "cat": cat, "sev": sev, "file": fn["file"], "line": a["line"],
                                   "code": text[:200], "repo": fn["repo"], "args": [arg], "require_source": cat == "XSS",
                                   "detail": f"반환값 {text[:80]}"})

    def build(self) -> "Graph":
        self._calls_by_caller = defaultdict(list)
        for c in self.calls:
            self._calls_by_caller[c["caller"]].append(c)
        self.build_call_edges()
        from ..review import store as RV
        RV.apply_corrections(self)
        L.add_procedures(self)
        self.link_mybatis()
        L.link_procedures(self)
        L.mybatis_annotations(self)
        self.detect_entries()
        L.xml_entries(self)
        RV.apply_pending_entries(self)
        L.link_events(self)
        self.link_http()
        L.java_gateway_routes(self)
        self.compute_exposure()
        detect_auth(self)
        self.find_sinks()
        L.compute_systems(self)
        return self


