"""한 저장소에 서비스가 여럿일 때: 한 서비스의 인증·의존성·화면 코드를 다른 서비스의 것으로 보지 않는다

  python tests/monorepo_test.py
"""
import json, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

SRC = {
    # ------------------------------------------------ 서비스가 여섯인 저장소 (맨 위에는 빌드 파일이 없다)
    "mall/.git/HEAD": "ref: refs/heads/main\n",
    "mall/docker-compose.yml": "services:\n  member:\n    build: services/member\n    ports: ['8080:8080']\n",
    "mall/services/member/build.gradle": "dependencies {\n  implementation 'org.springframework.boot:spring-boot-starter-security:2.5.0'\n  implementation 'org.apache.logging.log4j:log4j-core:2.14.0'\n}\n",
    "mall/services/member/src/main/java/kr/mall/member/MemberApp.java":
        "package kr.mall.member;\n@SpringBootApplication\npublic class MemberApp { public static void main(String[] a) { SpringApplication.run(MemberApp.class, a); } }\n",
    "mall/services/member/src/main/java/kr/mall/member/SecurityConfig.java":
        "package kr.mall.member;\n@Configuration\npublic class SecurityConfig {\n  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {\n"
        "    http.authorizeHttpRequests(a -> a.requestMatchers(\"/login\").permitAll().anyRequest().authenticated());\n    return http.build();\n  }\n}\n",
    "mall/services/member/src/main/java/kr/mall/member/MemberController.java":
        "package kr.mall.member;\nimport org.apache.logging.log4j.LogManager;\nimport org.apache.logging.log4j.Logger;\n@RestController\npublic class MemberController {\n"
        "  private static final Logger log = LogManager.getLogger(MemberController.class);\n  private final VehicleService vehicleService;\n"
        "  @PostMapping(\"/login\")\n  public String login(@RequestParam String email) {\n    log.info(\"login {}\", email);\n    return \"ok\";\n  }\n"
        "  @PostMapping(\"/vehicles\")\n  public String add(@RequestBody VehicleForm form) {\n    return vehicleService.registerVehicle(form);\n  }\n}\n",
    "mall/services/chat/requirements.txt": "flask==3.0.2\npymongo==4.6\n",
    "mall/services/chat/chat/api.py":
        "from flask import Flask, request, jsonify\nfrom .store import db\n\napp = Flask(__name__)\n\n\n@app.route('/chat/history', methods=['GET'])\ndef history():\n"
        "    return jsonify(list(db.chats.find({'room': request.args['room']})))\n\n\n@app.route('/chat/rooms/<room_id>', methods=['DELETE'])\ndef remove(room_id):\n"
        "    db.chats.delete_one({'room': room_id})\n    return '', 204\n",
    "mall/services/chat/chat/store.py": "from pymongo import MongoClient\n\ndb = MongoClient('mongodb://mongo').chat\n",
    "mall/services/admin-api/package.json": '{"name": "admin-api", "dependencies": {"@nestjs/core": "10.3.0"}}',
    "mall/services/admin-api/src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\nasync function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n  await app.listen(3000);\n}\nbootstrap();\n",
    "mall/services/admin-api/src/app.module.ts": "import { Module } from '@nestjs/common';\nimport { APP_GUARD } from '@nestjs/core';\nimport { JwtAuthGuard } from './jwt.guard';\nimport { NoticeController } from './notice.controller';\n"
        "@Module({ controllers: [NoticeController], providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] })\nexport class AppModule {}\n",
    "mall/services/admin-api/src/jwt.guard.ts": "import { CanActivate, Injectable, UnauthorizedException } from '@nestjs/common';\n@Injectable()\nexport class JwtAuthGuard implements CanActivate {\n  canActivate(ctx) {\n    if (!ctx.switchToHttp().getRequest().headers.authorization) throw new UnauthorizedException();\n    return true;\n  }\n}\n",
    "mall/services/admin-api/src/notice.controller.ts": "import { Controller, Delete, Param } from '@nestjs/common';\n@Controller('admin/notices')\nexport class NoticeController {\n  constructor(private readonly repo: NoticeRepository) {}\n  @Delete(':id')\n  remove(@Param('id') id: string) {\n    return this.repo.delete(id);\n  }\n}\n",
    "mall/services/partner-api/package.json": '{"name": "partner-api", "dependencies": {"@nestjs/core": "10.3.0"}}',
    "mall/services/partner-api/src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\nasync function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n  await app.listen(3001);\n}\nbootstrap();\n",
    "mall/services/partner-api/src/app.module.ts": "import { Module } from '@nestjs/common';\nimport { StockController } from './stock.controller';\n@Module({ controllers: [StockController] })\nexport class AppModule {}\n",
    "mall/services/partner-api/src/stock.controller.ts": "import { Controller, Delete, Param } from '@nestjs/common';\n@Controller('partner/stocks')\nexport class StockController {\n  constructor(private readonly repo: StockRepository) {}\n  @Delete(':id')\n  remove(@Param('id') id: string) {\n    return this.repo.delete(id);\n  }\n}\n",
    "mall/services/web/package.json": '{"name": "web", "dependencies": {"react": "18.2.0", "react-dom": "18.2.0"}}',
    # 이름이 자바 메서드와 같은 화면 함수. ENTITY 는 이 화면의 상수 이름일 뿐이다
    "mall/services/web/src/vehicle.ts": "const ENTITY = 'vehicle';\nexport async function registerVehicle(form) {\n  const url = '/api/' + ENTITY + '/' + form.id;\n  const res = await fetch(url, { method: 'POST' });\n  return res.json();\n}\n"
        "export async function getPost(getUrl, postId) {\n  const res = await fetch(getUrl.replace('<postId>', postId), { method: 'GET' });\n  return res.json();\n}\n",
    # ------------------------------------------------ 모듈이 여럿인 한 서비스 (맨 위에 빌드 파일): 공용 모듈의 인증이 걸린다
    "erp/pom.xml": "<project><artifactId>erp</artifactId><modules><module>erp-common</module><module>erp-api</module></modules></project>\n",
    "erp/erp-common/pom.xml": "<project><artifactId>erp-common</artifactId></project>\n",
    "erp/erp-common/src/main/java/kr/erp/common/WebSecurity.java":
        "package kr.erp.common;\n@Configuration\npublic class WebSecurity {\n  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {\n    http.authorizeHttpRequests(a -> a.anyRequest().authenticated());\n    return http.build();\n  }\n}\n",
    "erp/erp-api/pom.xml": "<project><artifactId>erp-api</artifactId></project>\n",
    "erp/erp-api/src/main/java/kr/erp/api/ErpApi.java": "package kr.erp.api;\n@SpringBootApplication(scanBasePackages = \"kr.erp\")\npublic class ErpApi { public static void main(String[] a) { SpringApplication.run(ErpApi.class, a); } }\n",
    "erp/erp-api/src/main/java/kr/erp/api/PayController.java":
        "package kr.erp.api;\n@RestController\npublic class PayController {\n  private final PayRepository repo;\n  @DeleteMapping(\"/pays/{id}\")\n  public void remove(@PathVariable Long id) {\n    repo.deleteById(id);\n  }\n}\n",
    # ------------------------------------------------ npm 작업 공간: 앱 둘과 공용 라이브러리 하나
    "crm/package.json": '{"name": "crm", "private": true, "workspaces": ["apps/*", "libs/*"]}',
    "crm/apps/office/package.json": '{"name": "office", "dependencies": {"@nestjs/core": "10.3.0"}}',
    "crm/apps/office/src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { OfficeModule } from './office.module';\nasync function bootstrap() {\n  const app = await NestFactory.create(OfficeModule);\n  app.useGlobalGuards(new SessionAuthGuard());\n  await app.listen(3000);\n}\nbootstrap();\n",
    "crm/apps/office/src/office.module.ts": "import { Module } from '@nestjs/common';\nimport { LeadController } from '@crm/leads';\n@Module({ controllers: [LeadController] })\nexport class OfficeModule {}\n",
    "crm/apps/hook/package.json": '{"name": "hook", "dependencies": {"@nestjs/core": "10.3.0"}}',
    "crm/apps/hook/src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { HookModule } from './hook.module';\nasync function bootstrap() {\n  const app = await NestFactory.create(HookModule);\n  await app.listen(3001);\n}\nbootstrap();\n",
    "crm/apps/hook/src/hook.controller.ts": "import { Controller, Post, Body } from '@nestjs/common';\n@Controller('hook/orders')\nexport class HookController {\n  constructor(private readonly repo: OrderRepository) {}\n  @Post()\n  save(@Body() dto: any) {\n    return this.repo.save(dto);\n  }\n}\n",
    # Next.js 앱 둘: middleware.ts 는 app 폴더와 같은 높이에 있어야 실행된다
    "crm/apps/shop/package.json": '{"name": "shop", "dependencies": {"next": "15.1.0"}}',
    "crm/apps/shop/middleware.ts": "import { NextResponse } from 'next/server';\nimport { getToken } from 'next-auth/jwt';\nexport async function middleware(req) {\n  if (!(await getToken({ req }))) return NextResponse.redirect(new URL('/login', req.url));\n  return NextResponse.next();\n}\nexport const config = { matcher: ['/api/:path*'] };\n",
    "crm/apps/shop/app/api/orders/route.ts": "import { db } from '../../../lib/db';\nexport async function POST(req) {\n  const body = await req.json();\n  await db.order.create({ data: body });\n  return Response.json({ ok: true });\n}\n",
    "crm/apps/desk/package.json": '{"name": "desk", "dependencies": {"next": "15.1.0"}}',
    "crm/apps/desk/middleware.ts": "import { NextResponse } from 'next/server';\nexport function middleware(req) {\n  if (!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url));\n  return NextResponse.next();\n}\nexport const config = { matcher: ['/api/:path*'] };\n",
    "crm/apps/desk/src/app/api/notes/route.ts": "import { db } from '../../../lib/db';\nexport async function POST(req) {\n  const body = await req.json();\n  await db.note.create({ data: body });\n  return Response.json({ ok: true });\n}\n",
    "crm/libs/leads/package.json": '{"name": "@crm/leads"}',
    "crm/libs/leads/src/lead.controller.ts": "import { Controller, Delete, Param } from '@nestjs/common';\n@Controller('leads')\nexport class LeadController {\n  constructor(private readonly repo: LeadRepository) {}\n  @Delete(':id')\n  remove(@Param('id') id: string) {\n    return this.repo.delete(id);\n  }\n}\n",
}


def main() -> int:
    td = tmpdir.make("ca_mono_")
    for f, t in SRC.items():
        p = td / "src" / f
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(t, encoding="utf-8")
    out = td / "out"
    r = subprocess.run([sys.executable, str(HERE.parent / "cli.py"), "analyze", str(td / "src"), "--out", str(out), "--workers", "1"],
                       env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"}, capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    import csv, io
    auth = {(x["method"], x["path"]): (x["auth"], x["auth_evidence"]) for x in csv.DictReader(io.open(out / "entries.csv", encoding="utf-8-sig"))}
    cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    cands = cands if isinstance(cands, list) else cands["candidates"]
    have = {(c["cat"], c["file"].rsplit("/", 1)[-1], c["line"]) for c in cands}
    bad = []

    def ck(name, ok, got):
        if not ok:
            bad.append(f"{name} — {got}")
    A = lambda m, p: auth.get((m, p), ("없음", ""))
    ck("chat 에는 인증이 없다 (member 의 Spring Security 는 다른 서비스)", A("GET", "/chat/history")[0] == "NONE" and A("DELETE", "/chat/rooms/<room_id>")[0] == "NONE", [A("GET", "/chat/history"), A("DELETE", "/chat/rooms/<room_id>")])
    ck("그 까닭에 서비스 이름이 적힌다", "services/chat" in A("GET", "/chat/history")[1], A("GET", "/chat/history"))
    ck("member 는 제 보안 설정을 따른다", A("POST", "/vehicles")[0] == "REQUIRED" and A("POST", "/login")[0] == "PUBLIC", [A("POST", "/vehicles"), A("POST", "/login")])
    ck("admin-api 는 전역 가드가 막는다", A("DELETE", "/admin/notices/:id")[0] == "REQUIRED", A("DELETE", "/admin/notices/:id"))
    ck("partner-api 는 admin-api 의 가드로 막히지 않는다", A("DELETE", "/partner/stocks/:id")[0] != "REQUIRED", A("DELETE", "/partner/stocks/:id"))
    ck("partner-api 의 인가 검토가 후보로 나온다", ("AUTHZ", "stock.controller.ts", 6) in have, sorted(h for h in have if h[0] == "AUTHZ"))
    ck("아래 폴더 빌드 파일의 log4j 2.14 를 본다", ("JNDI", "MemberController.java", 10) in have, sorted(h for h in have if h[0] == "JNDI"))
    ck("자바 호출을 이름이 같은 화면 함수로 잇지 않는다", not any(h[0] == "XXE" for h in have), sorted(h for h in have if h[0] == "XXE"))
    ck("서버와 같은 저장소에 있어도 화면 코드는 화면 코드다", not any(h[0] == "SSRF" and h[1] == "vehicle.ts" for h in have), sorted(h for h in have if h[0] == "SSRF"))
    ck("공용 모듈의 보안 설정은 앱 모듈에 걸린다", A("DELETE", "/pays/{id}")[0] == "REQUIRED", A("DELETE", "/pays/{id}"))
    ck("공용 라이브러리의 컨트롤러는 그것을 쓰는 앱의 가드로 본다", A("DELETE", "/leads/:id")[0] == "REQUIRED", A("DELETE", "/leads/:id"))
    ck("작업 공간의 다른 앱에는 그 가드가 걸리지 않는다", A("POST", "/hook/orders")[0] != "REQUIRED", A("POST", "/hook/orders"))
    ck("app 과 같은 높이의 middleware.ts 는 걸린다", A("POST", "/api/orders")[0] == "REQUIRED", A("POST", "/api/orders"))
    ck("src/app 을 쓰면서 맨 위에 둔 middleware.ts 는 걸리지 않는다", A("POST", "/api/notes")[0] in ("UNKNOWN", "NONE", "UNPROTECTED"), A("POST", "/api/notes"))
    print("monorepo_test " + ("OK (14가지)" if not bad else "실패\n  " + "\n  ".join(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
