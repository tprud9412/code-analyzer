"""레포별 언어/프레임워크/배포설정/역할을 자동 탐지한다."""
from __future__ import annotations

import csv
import json
import subprocess
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .common import load_yaml_docs, read_text, walk_files

EXT_LANG = {
    ".java": "Java", ".kt": "Kotlin", ".groovy": "Groovy", ".scala": "Scala",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript",
    ".vue": "Vue", ".py": "Python", ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".cs": "C#",
    ".rs": "Rust", ".c": "C", ".cpp": "C++", ".swift": "Swift", ".dart": "Dart",
}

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
FRONTEND_FW = {"react", "vue", "angular", "next", "nuxt"}
SERVER_FW = {"spring-boot", "express", "nestjs", "koa", "fastify", "fastapi", "flask", "django",
             "gin", "echo", "fiber", "laravel", "symfony", "codeigniter", "slim", "yii", "servlet", "struts",
             "tornado", "aiohttp", "sanic", "hapi", "chi", "gorilla", "aspnet", "rails", "sinatra",
             "remix", "sveltekit", "solid-start"}     # 풀스택(loader/action/+server) 프레임워크는 서버 코드가 있다
# 서버 렌더링 프론트(Next/Nuxt)는 API 라우트/SSR 이 있어 서버 역할도 한다
SSR_FW = {"next", "nuxt"}
GATEWAY_FW = {"spring-cloud-gateway", "zuul"}


def _git_commit(repo: Path) -> str:
    r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else ""


def scan_repo(repo: Path, root: Path) -> dict:
    langs: Counter = Counter()
    build_tools: set[str] = set()
    frameworks: set[str] = set()
    deploy: set[str] = set()
    k8s_kinds: Counter = Counter()
    config_files: list[str] = []
    has_main = False

    for f in walk_files(repo):
        name = f.name
        low = name.lower()
        rel = f.relative_to(repo).as_posix()
        lang = EXT_LANG.get(f.suffix.lower())
        if lang:
            langs[lang] += 1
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
        elif low == "jenkinsfile" or low == ".gitlab-ci.yml":
            deploy.add("ci")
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
        if f.suffix in (".java", ".kt") and not has_main:
            text = read_text(f) or ""
            if "@SpringBootApplication" in text or "@WebServlet" in text or "extends HttpServlet" in text:
                has_main = True
        elif name in ("main.go", "main.py", "app.py", "server.js", "server.ts", "main.ts", "index.js", "app.ts", "server.mjs") and                 "frontend" not in rel and "client" not in rel.split("/")[0:1]:
            has_main = True

    if k8s_kinds:
        deploy.add("k8s")
    role = guess_role(frameworks, deploy, k8s_kinds, has_main, repo)
    return {
        "repo": repo.relative_to(root).as_posix(),
        "commit": _git_commit(repo),
        "role": role,
        "primary_language": langs.most_common(1)[0][0] if langs else "",
        "languages": dict(langs.most_common()),
        "build_tools": sorted(build_tools),
        "frameworks": sorted(frameworks),
        "deploy": sorted(deploy),
        "k8s_kinds": dict(k8s_kinds),
        "exposed_by_k8s": bool(k8s_kinds.get("Ingress") or k8s_kinds.get("IngressRoute")
                               or k8s_kinds.get("HTTPRoute") or k8s_kinds.get("Gateway")),
        "config_files": config_files[:50],
        "has_app_entry": has_main,
    }


def guess_role(frameworks: set, deploy: set, k8s_kinds: Counter, has_main: bool, repo: Path) -> str:
    name = repo.name.lower()
    if frameworks & GATEWAY_FW or "kong" in deploy or "gateway" in name:
        return "gateway"
    if "nginx" in deploy and not frameworks & SERVER_FW:
        return "proxy"
    if frameworks & FRONTEND_FW and not frameworks & (SERVER_FW - {"express"}) and             not ("express" in frameworks and (has_main or any((repo / d).exists() for d in ("server.ts", "server.js", "app.js",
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


def run_inventory(root: Path, out_dir: Path, workers: int = 4) -> list[dict]:
    repos = find_repos(root)
    print(f"[inventory] {len(repos)}개 레포 스캔")
    with ProcessPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(scan_repo, repos, [root] * len(repos)))
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "inventory.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    with open(out_dir / "inventory.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["repo", "role", "primary_language", "frameworks", "deploy", "k8s_kinds", "exposed_by_k8s", "commit"])
        for r in results:
            w.writerow([r["repo"], r["role"], r["primary_language"], ";".join(r["frameworks"]),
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
    show("주 언어", Counter(r["primary_language"] or "(없음)" for r in results))
    show("프레임워크", Counter(fw for r in results for fw in r["frameworks"]))
    show("배포 설정", Counter(d for r in results for d in r["deploy"]))
