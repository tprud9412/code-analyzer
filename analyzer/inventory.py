"""레포별 언어/프레임워크/배포설정/역할을 자동 탐지한다."""
from __future__ import annotations

import csv
import re
import json
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .common import load_yaml_docs, pool, read_text, walk_files

EXT_LANG = {
    ".java": "Java", ".kt": "Kotlin", ".groovy": "Groovy", ".scala": "Scala",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript",
    ".vue": "Vue", ".py": "Python", ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".cs": "C#",
    ".rs": "Rust", ".c": "C", ".cpp": "C++", ".swift": "Swift", ".dart": "Dart", ".sol": "Solidity",
}

# 프로그래밍 언어가 아닌 내용 유형 (인프라/설정/문서/정적 리소스/SQL/스크립트만 있는 레포도 무엇인지 보이게)
CONTENT_EXT = {
    ".tf": "Terraform", ".tfvars": "Terraform", ".hcl": "Terraform",
    ".sql": "SQL", ".ddl": "SQL", ".pls": "SQL", ".pck": "SQL", ".prc": "SQL",
    ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".ksh": "Shell",
    ".ps1": "PowerShell", ".psm1": "PowerShell", ".bat": "Batch", ".cmd": "Batch",
    ".md": "문서", ".markdown": "문서", ".rst": "문서", ".adoc": "문서", ".asciidoc": "문서",
    ".html": "정적 리소스", ".htm": "정적 리소스", ".css": "정적 리소스", ".scss": "정적 리소스", ".sass": "정적 리소스",
    ".less": "정적 리소스", ".png": "정적 리소스", ".jpg": "정적 리소스", ".jpeg": "정적 리소스", ".gif": "정적 리소스",
    ".svg": "정적 리소스", ".ico": "정적 리소스", ".webp": "정적 리소스", ".woff": "정적 리소스", ".woff2": "정적 리소스",
    ".ttf": "정적 리소스", ".eot": "정적 리소스",
    ".json": "설정", ".toml": "설정", ".ini": "설정", ".conf": "설정", ".cfg": "설정", ".properties": "설정",
    ".env": "설정", ".xml": "설정",
}
# 같은 레포에 여러 유형이 섞이면 이 순서로 대표 유형을 고른다 (개수보다 의미가 큰 쪽: 문서 몇 장 + Terraform 이면 Terraform)
CONTENT_PRIORITY = ["Helm", "Kubernetes YAML", "Terraform", "Kong 설정", "Jenkinsfile", "CI 설정", "Ansible", "Docker", "SQL", "Shell",
                    "PowerShell", "Batch", "YAML", "정적 리소스", "설정", "문서"]
# 내용 유형 → 역할 (프로그래밍 언어 코드가 없을 때)
CONTENT_ROLE = {"Helm": "infra", "Kubernetes YAML": "infra", "Terraform": "infra", "Ansible": "infra", "Docker": "infra",
                "Jenkinsfile": "ci", "CI 설정": "ci", "Kong 설정": "gateway", "SQL": "database", "Shell": "scripts", "PowerShell": "scripts",
                "Batch": "scripts", "YAML": "config", "설정": "config", "정적 리소스": "static", "문서": "docs"}

BUILD_FILES = {
    "pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
    "package.json": "npm", "go.mod": "go", "requirements.txt": "pip", "pyproject.toml": "python",
    "setup.py": "python", "composer.json": "composer", "Gemfile": "bundler", "Cargo.toml": "cargo",
}

# (프레임워크 이름, 빌드파일에서 찾을 문자열들)
FRAMEWORK_SIGNS = [
    ("spring-cloud-gateway", ["spring-cloud-starter-gateway"]),
    ("zuul", ["spring-cloud-starter-netflix-zuul", "zuul-core"]),
    ("spring-boot", ["spring-boot-starter", "org.springframework.boot"]),
    ("spring-webflux", ["spring-boot-starter-webflux"]),
    ("openfeign", ["spring-cloud-starter-openfeign", "feign-core"]),
    ("grpc", ["grpc-", "\"@grpc/", "google.golang.org/grpc", "grpcio"]),
    ("kafka", ["spring-kafka", "kafka-clients", "\"kafkajs\"", "confluent-kafka", "segmentio/kafka-go"]),
    ("rabbitmq", ["spring-boot-starter-amqp", "\"amqplib\"", "pika"]),
    ("express", ["\"express\""]),
    ("nestjs", ["\"@nestjs/core\""]),
    ("koa", ["\"koa\""]),
    ("fastify", ["\"fastify\""]),
    ("next", ["\"next\""]),
    ("nuxt", ["\"nuxt\""]),
    ("remix", ["\"@remix-run/node\"", "\"@remix-run/server-runtime\"", "\"@remix-run/cloudflare\"", "\"@react-router/node\""]),
    ("sveltekit", ["\"@sveltejs/kit\""]),
    ("astro", ["\"astro\""]),
    ("solid-start", ["\"@solidjs/start\""]),
    ("react", ["\"react\""]),
    ("vue", ["\"vue\""]),
    ("angular", ["\"@angular/core\""]),
    ("fastapi", ["fastapi"]),
    ("flask", ["flask"]),
    ("django", ["django"]),
    ("gin", ["gin-gonic/gin"]),
    ("echo", ["labstack/echo"]),
    ("fiber", ["gofiber/fiber"]),
    ("laravel", ["laravel/framework"]),
    ("symfony", ["symfony/framework-bundle", "symfony/http-kernel"]),
    ("codeigniter", ["codeigniter4/framework", "codeigniter/framework"]),
    ("slim", ["slim/slim"]),
    ("yii", ["yiisoft/yii2"]),
    ("servlet", ["javax.servlet", "jakarta.servlet", "<packaging>war</packaging>"]),
    ("struts", ["struts2-core", "struts-core"]),
    ("tornado", ["tornado"]),
    ("aiohttp", ["aiohttp"]),
    ("sanic", ["sanic"]),
    ("hapi", ["\"@hapi/hapi\"", "\"hapi\""]),
    ("chi", ["go-chi/chi"]),
    ("gorilla", ["gorilla/mux"]),
    ("aspnet", ["Microsoft.NET.Sdk.Web", "Microsoft.AspNetCore"]),
    ("rails", ["'rails'", '"rails"', "railties"]),
    ("sinatra", ["sinatra"]),
]
FRONTEND_FW = {"react", "vue", "angular", "next", "nuxt", "svelte"}
SERVER_LANG = ("Java", "Kotlin", "Groovy", "Scala", "Python", "Go", "Ruby", "PHP", "C#", "Rust")
WEB_LANG = ("JavaScript", "TypeScript", "Vue")
SERVER_FW = {"spring-boot", "express", "nestjs", "koa", "fastify", "fastapi", "flask", "django",
             "gin", "echo", "fiber", "laravel", "symfony", "codeigniter", "slim", "yii", "servlet", "struts",
             "tornado", "aiohttp", "sanic", "hapi", "chi", "gorilla", "aspnet", "rails", "sinatra",
             "remix", "sveltekit", "solid-start"}     # 풀스택(loader/action/+server) 프레임워크는 서버 코드가 있다
_KIT_SERVER = ("+server.", "+page.server.", "+layout.server.", "hooks.server.")          # SvelteKit 에서 서버에서만 도는 파일. 하나도 없으면 화면뿐이다
# 서버 렌더링 프론트(Next/Nuxt)는 API 라우트/SSR 이 있어 서버 역할도 한다
SSR_FW = {"next", "nuxt"}
GATEWAY_FW = {"spring-cloud-gateway", "zuul"}


def _git_commit(repo: Path) -> str:
    r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else ""


def _is_jenkinsfile(low: str) -> bool:
    return low == "jenkinsfile" or low.startswith("jenkinsfile.") or low.endswith((".jenkinsfile", ".jenkins"))


_K8S_HEAD = re.compile(r"(?m)^apiVersion:\s*\S+[\s\S]{0,400}?^kind:\s*\w+|^kind:\s*\w+[\s\S]{0,400}?^apiVersion:")


def _content_type(f: Path, low: str, rel: str) -> str:
    """파일 하나의 비(非)코드 내용 유형: Kubernetes YAML / Helm / Kong 설정 / Ansible / YAML / Terraform / Jenkinsfile / Docker /
    SQL / Shell / 문서 / 정적 리소스 / 설정. 해당 없으면 ''"""
    if _is_jenkinsfile(low):
        return "Jenkinsfile"
    if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile") or \
            low in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        return "Docker"
    if low in ("kustomization.yaml", "kustomization.yml"):
        return "Kubernetes YAML"
    if low.endswith((".yml", ".yaml")):
        if low in ("kong.yml", "kong.yaml") or "kong" in rel.lower():
            return "Kong 설정"
        if low == "chart.yaml" or "/templates/" in "/" + rel and "{{" in (read_text(f) or "")[:4000]:
            return "Helm"
        head = (read_text(f) or "")[:8000]
        if _K8S_HEAD.search(head):
            return "Kubernetes YAML"
        if re.search(r"(?m)^-?\s*hosts:\s*\S+", head) and re.search(r"(?m)^\s*(tasks|roles|become):", head) or \
                re.search(r"(?:^|/)(roles/[^/]+/tasks|playbooks?)/", rel):
            return "Ansible"
        if rel.startswith(".github/workflows/") or low in (".gitlab-ci.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml"):
            return "CI 설정"
        return "YAML"
    if low.startswith(".env"):
        return "설정"
    if low in ("makefile",):
        return "Shell"
    return CONTENT_EXT.get(f.suffix.lower(), "")


def _starts(f: Path) -> bool:
    """서버를 여는 자바 · 코틀린 파일인가"""
    text = read_text(f) or ""
    return "@SpringBootApplication" in text or "@WebServlet" in text or "extends HttpServlet" in text


def scan_repo(repo: Path, root: Path, commit: bool = True) -> dict:
    langs: Counter = Counter()
    build_tools: set[str] = set()
    frameworks: set[str] = set()
    deploy: set[str] = set()
    k8s_kinds: Counter = Counter()
    config_files: list[str] = []
    contents: Counter = Counter()
    has_main = kit = False
    srcs: list[Path] = []
    sol: list[list] = []                 # 스마트 컨트랙트 [경로, 크기, 고친 시각]: 구문 분석기가 읽지 않는 파일이라 바뀌었는지를 여기 적어 둔다
    helm_chart = (repo / "Chart.yaml").exists() or any(repo.glob("*/Chart.yaml")) or any(repo.glob("charts/*/Chart.yaml"))

    for f in walk_files(repo):
        name = f.name
        low = name.lower()
        kit = kit or low.startswith(_KIT_SERVER)
        rel = f.relative_to(repo).as_posix()
        lang = EXT_LANG.get(f.suffix.lower())
        if lang:
            langs[lang] += 1
            if lang == "Solidity":
                st = f.stat()
                sol.append([rel, st.st_size, st.st_mtime_ns])
        ct = _content_type(f, low, rel)
        if ct:
            contents[ct] += 1
        if name in BUILD_FILES or low.endswith((".csproj", ".fsproj")):
            build_tools.add(BUILD_FILES.get(name, "dotnet"))
            text = read_text(f) or ""
            # 파이썬 패키지 이름은 대소문자 무관 (requirements.txt 의 Flask==3.0.2 / Django>=4 를 못 봐서 웹 앱을 library 로 분류)
            ltext = text.lower() if name in ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg") else text
            for fw, signs in FRAMEWORK_SIGNS:
                if any(s in ltext for s in signs):
                    frameworks.add(fw)
        if low == "dockerfile" or low.startswith("dockerfile."):
            deploy.add("docker")
        elif low in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            deploy.add("docker-compose")
        elif low == "chart.yaml":
            deploy.add("helm")
        elif low.endswith(".conf") and "nginx" in rel.lower():
            deploy.add("nginx")
        elif low in ("kong.yml", "kong.yaml") or "kong" in rel.lower() and low.endswith((".yml", ".yaml")):
            deploy.add("kong")
        elif _is_jenkinsfile(low) or low in (".gitlab-ci.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml") or \
                rel.startswith(".github/workflows/"):
            deploy.add("ci")
        if low.endswith(".tf") or low.endswith(".tfvars"):
            deploy.add("terraform")
        if low.endswith((".yml", ".yaml")):
            if low.startswith(("application", "bootstrap")):
                config_files.append(rel)
            else:
                text = read_text(f) or ""
                if "apiVersion:" in text and "kind:" in text:
                    for doc in load_yaml_docs(text):
                        if isinstance(doc, dict) and doc.get("kind"):
                            k8s_kinds[str(doc["kind"])] += 1
        elif low.startswith("application") and low.endswith(".properties"):
            config_files.append(rel)
        elif low in (".env", ".env.production", ".env.prod") or low.startswith(".env."):
            config_files.append(rel)
        if low == "web.xml" or low == "routes.php" or rel in ("public/index.php", "index.php", "web/index.php", "artisan",
                                                              "manage.py", "wsgi.py", "asgi.py", "run.py", "application.py"):
            has_main = True
        if f.suffix in (".java", ".kt"):
            srcs.append(f)
        elif name in ("main.go", "main.py", "app.py", "server.js", "server.ts", "main.ts", "index.js", "app.ts", "server.mjs") and                 "frontend" not in rel and "client" not in rel.split("/")[0:1]:
            has_main = True

    with ThreadPoolExecutor(16) as ex:       # 앱은 이런 파일이 없어 수만 개를 다 연다: 하나씩 열면 백신 검사를 기다리느라 1분이 넘게 걸린다
        for i in range(0, len(srcs), 256):
            if has_main:
                break
            has_main = any(ex.map(_starts, srcs[i:i + 256]))

    if k8s_kinds:
        deploy.add("k8s")
    if helm_chart:
        # Helm 차트의 templates/*.yaml 은 Kubernetes YAML 이 아니라 Helm 으로 센다
        n = contents.pop("Kubernetes YAML", 0) + contents.pop("YAML", 0)
        if n:
            contents["Helm"] += n
    role = guess_role(frameworks if kit or "sveltekit" not in frameworks else frameworks - {"sveltekit"} | {"svelte"}, deploy, k8s_kinds, has_main, repo, sum(langs[x] for x in SERVER_LANG) > sum(langs[x] for x in WEB_LANG))
    code_n = sum(langs.values())
    top_content = next((c for c in CONTENT_PRIORITY if contents.get(c)), "")
    # 코드가 없거나(또는 보조 스크립트 몇 개뿐이고) 인프라/설정/문서/SQL 위주면 그 내용 유형으로 표시
    noncode = bool(top_content) and not frameworks and not has_main and (
        code_n == 0 or (code_n <= 3 and contents[top_content] >= 3 * code_n and CONTENT_ROLE.get(top_content) in ("infra", "ci", "database", "gateway")))
    if noncode:
        if role not in ("gateway", "proxy", "infra"):
            role = CONTENT_ROLE.get(top_content, "config")
        primary = top_content
    else:
        primary = langs.most_common(1)[0][0] if langs else (top_content or "")
    return {
        "repo": repo.relative_to(root).as_posix(),
        "commit": _git_commit(repo) if commit else "",
        "role": role,
        "primary_language": primary,
        "code_language": langs.most_common(1)[0][0] if langs else "",
        "content_types": dict(contents.most_common()),
        "languages": dict(langs.most_common()),
        "build_tools": sorted(build_tools),
        "frameworks": sorted(frameworks),
        "deploy": sorted(deploy),
        "k8s_kinds": dict(k8s_kinds),
        "exposed_by_k8s": bool(k8s_kinds.get("Ingress") or k8s_kinds.get("IngressRoute")
                               or k8s_kinds.get("HTTPRoute") or k8s_kinds.get("Gateway")),
        "config_files": config_files[:50],
        "has_app_entry": has_main,
        **({"solidity": sol} if sol else {}),
    }


def guess_role(frameworks: set, deploy: set, k8s_kinds: Counter, has_main: bool, repo: Path, mostly_server: bool = False) -> str:
    """mostly_server: 서버 언어로 적은 파일이 더 많다. 이름을 모르는 프레임워크로 만든 서버에 React 화면이 딸려 있어도 화면 저장소가 아니다"""
    name = repo.name.lower()
    if frameworks & GATEWAY_FW or "kong" in deploy or "gateway" in name:
        return "gateway"
    if "nginx" in deploy and not frameworks & SERVER_FW:
        return "proxy"
    if frameworks & FRONTEND_FW and not mostly_server and not frameworks & (SERVER_FW - {"express"}) and             not ("express" in frameworks and (has_main or any((repo / d).exists() for d in ("server.ts", "server.js", "app.js",
                                                                                           "routes", "src/routes", "api", "src/server")))):
        # Next/Nuxt 에 API 라우트(pages/api, app/**/route.ts, server/api)가 있으면 서버 역할
        if frameworks & SSR_FW and any((repo / d).exists() for d in ("pages/api", "src/pages/api", "server/api", "app/api", "src/app/api")):
            return "service"
        return "frontend"
    if k8s_kinds and not frameworks and not has_main:
        return "infra"
    if frameworks & SERVER_FW or has_main or "docker" in deploy:
        return "service"
    if frameworks or deploy == set():
        return "library"
    return "unknown"


from .repos import find_repos  # noqa: E402,F401  (공통 레포 탐지)


def run_inventory(root: Path, out_dir: Path, workers: int = 4, repos: list[Path] | None = None) -> list[dict]:
    """repos: 이미 고른 레포만 훑는다 (analyze --only). 없으면 root 아래 전부."""
    if repos is None:
        repos = find_repos(root)
    print(f"[inventory] {len(repos)}개 레포 스캔")
    if len(repos) == 1:                      # 하나뿐이면 프로세스를 새로 띄우지 않는다
        results = [scan_repo(repos[0], root)]
    else:
        with pool(workers) as px:
            results = list(px.map(scan_repo, repos, [root] * len(repos)))
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "inventory.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    with open(out_dir / "inventory.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["repo", "role", "primary_language", "content_types", "frameworks", "deploy", "k8s_kinds", "exposed_by_k8s", "commit"])
        for r in results:
            w.writerow([r["repo"], r["role"], r["primary_language"], ";".join(f"{k}:{v}" for k, v in r.get("content_types", {}).items()), ";".join(r["frameworks"]),
                        ";".join(r["deploy"]), ";".join(f"{k}:{v}" for k, v in r["k8s_kinds"].items()),
                        r["exposed_by_k8s"], r["commit"][:10]])
    print_summary(results)
    return results


def print_summary(results: list[dict]) -> None:
    def show(title, counter):
        print(f"\n== {title} ==")
        for k, v in counter.most_common():
            print(f"  {k:28} {v}")
    show("역할", Counter(r["role"] for r in results))
    show("주 언어 / 내용", Counter(r["primary_language"] or "(분류 안 됨: 파일 없음)" for r in results))
    show("프레임워크", Counter(fw for r in results for fw in r["frameworks"]))
    show("배포 설정", Counter(d for r in results for d in r["deploy"]))
