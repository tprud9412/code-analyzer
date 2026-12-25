"""로그인한 사용자를 넘겨받기만 하고 확인에 쓰지 않는 기능 (analyzer/code/logic.py scan · keys.py given). 표본은 이 시험을 위해 지어낸 것이다.

  잡을 것  : 인자로 받은 로그인 사용자를 본문에서 쓰지 않거나 기록만 남기면서, 요청이 준 번호로 자료를 바로 꺼낸다 (인자를 한 줄에 적든 여러 줄에 적든 같아야 한다)
  안 잡을 것: 그 값을 조회 조건이나 비교에 쓴다

  python tests/given_user_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")

SAID = "그 값으로 확인하는 곳이 없음"
SRC = {
    "fa": {"requirements.txt": "fastapi\n", "app.py": """from typing import Annotated
from fastapi import FastAPI, Depends
from sqlalchemy.orm import Session
from auth import get_current_user, get_db, User
from models import Report

app = FastAPI()


@app.get("/bad/lines/{report_id}")
async def bad_lines(
    report_id: int,  # the user's report
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(Report).filter(Report.id == report_id).first()


@app.get("/bad/one/{report_id}")
def bad_one(report_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(Report).filter(Report.id == report_id).first()


@app.get("/bad/log/{report_id}")
async def bad_log(
    report_id: int,
    me: Annotated[User, Depends(get_current_user)],
    db: Session = Depends(get_db),
):
    logger.info("read %s by %s", report_id, me.id)
    return db.query(Report).filter(Report.id == report_id).first()


@app.get("/ok/lines/{report_id}")
async def ok_lines(
    report_id: int,
    me: Annotated[User, Depends(get_current_user)],
    db: Session = Depends(get_db),
):
    return db.query(Report).filter(Report.id == report_id, Report.user_id == me.id).first()
"""},
    "sp": {"pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
           "src/main/java/com/x/App.java": """package com.x;

import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class App { }
""",
           "src/main/java/com/x/OrderRepository.java": """package com.x;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface OrderRepository extends JpaRepository<Order, Long> {
    Optional<Order> findByIdAndOwnerId(Long id, Long ownerId);
}
""",
           "src/main/java/com/x/OrderController.java": """package com.x;

import java.security.Principal;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
    private final OrderRepository orders;

    public OrderController(OrderRepository orders) { this.orders = orders; }

    @GetMapping("/bad/mark/{id}")
    public Order badMark(
            @AuthenticationPrincipal LoginUser user, // it's me
            @PathVariable Long id) {
        return orders.findById(id).orElseThrow();
    }

    @GetMapping("/bad/type/{id}")
    public Order badType(Principal principal, @PathVariable Long id) {
        return orders.findById(id).orElseThrow();
    }

    @GetMapping("/ok/query/{id}")
    public Order okQuery(
            @AuthenticationPrincipal LoginUser user,
            @PathVariable Long id) {
        return orders.findByIdAndOwnerId(id, user.getId()).orElseThrow();
    }

    @GetMapping("/ok/compare/{id}")
    public Order okCompare(@AuthenticationPrincipal LoginUser user, @PathVariable Long id) {
        Order order = orders.findById(id).orElseThrow();
        if (!order.getOwnerId().equals(user.getId())) {
            throw new AccessDeniedException("not yours");
        }
        return order;
    }
}
"""},
    "dj": {"requirements.txt": "django\ndjangorestframework\n", "app/__init__.py": "",
           "app/urls.py": """from django.urls import path
from . import views

urlpatterns = [
    path("bad/report/<int:report_id>", views.BadReport.as_view()),
    path("ok/report/<int:report_id>", views.OkReport.as_view()),
]
""",
           "app/views.py": """from functools import wraps
from rest_framework.views import APIView
from rest_framework.response import Response
from .models import Report, User
from .tokens import read_token


def login_needed(func):
    @wraps(func)
    def inner(self, request, *args, **kwargs):
        name = read_token(request.headers.get("Authorization"))
        if name is None:
            return Response({"message": "no token"}, status=401)
        kwargs["user"] = User.objects.get(email=name)
        return func(self, request, *args, **kwargs)
    return inner


class BadReport(APIView):
    @login_needed
    def get(self, request, user=None, report_id=None):
        return Response(Report.objects.filter(id=report_id).first().text)


class OkReport(APIView):
    @login_needed
    def get(self, request, user=None, report_id=None):
        return Response(Report.objects.filter(id=report_id, owner=user).first().text)
"""},
    "nj": {"package.json": '{"name":"nj","dependencies":{"@nestjs/common":"10","@nestjs/passport":"10"}}', "orders.controller.ts": """import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { CurrentUser } from './user.decorator';
import { OrdersRepo } from './orders.repo';

@Controller('orders')
@UseGuards(AuthGuard('jwt'))
export class OrdersController {
  constructor(private readonly repo: OrdersRepo) {}

  @Get('bad/:id')
  async bad(
    @CurrentUser() user: any,
    @Param('id') id: string,
  ): Promise<{ id: string }> {
    return this.repo.findOne({ where: { id } });
  }

  @Get('ok/:id')
  async ok(
    @CurrentUser() user: any,
    @Param('id') id: string,
  ) {
    return this.repo.findOne({ where: { id, userId: user.id } });
  }
}
"""},
    "kt": {"build.gradle.kts": 'plugins { id("org.springframework.boot") version "3.2.0" }\n',
           "src/main/kotlin/com/x/App.kt": "package com.x\n\nimport org.springframework.boot.autoconfigure.SpringBootApplication\n\n@SpringBootApplication\nclass App\n",
           "src/main/kotlin/com/x/BillController.kt": """package com.x

import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.*

@RestController
class BillController(private val bills: BillRepository) {
    @GetMapping("/bad/bills/{id}")
    fun bad(
        @AuthenticationPrincipal user: LoginUser,
        @PathVariable id: Long
    ): Bill =
        bills.findById(id).orElseThrow()

    @GetMapping("/ok/bills/{id}")
    fun ok(
        @AuthenticationPrincipal user: LoginUser,
        @PathVariable id: Long
    ): Bill =
        bills.findByIdAndOwnerId(id, user.id).orElseThrow()
}
""",
           "src/main/kotlin/com/x/BillRepository.kt": """package com.x

import java.util.Optional
import org.springframework.data.jpa.repository.JpaRepository

interface BillRepository : JpaRepository<Bill, Long> {
    fun findByIdAndOwnerId(id: Long, ownerId: Long): Optional<Bill>
}
"""},
    "cs": {"cs.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>', "Program.cs": """using System.Security.Claims;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/bad/bills/{id}", (int id, ClaimsPrincipal user, ShopDb db) => db.Bills.Find(id)).RequireAuthorization();
app.MapGet("/ok/bills/{id}", (int id, ClaimsPrincipal user, ShopDb db) => db.Bills.FirstOrDefault(b => b.Id == id && b.OwnerId == user.FindFirstValue("sub"))).RequireAuthorization();
app.Run();
"""},
}


def main() -> int:
    bad = []
    with tempfile.TemporaryDirectory(prefix="ca_given_") as td:
        for name, files in SRC.items():
            for rel, text in files.items():
                p = Path(td) / "src" / name / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8")
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(Path(td) / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode or "Traceback" in r.stdout + r.stderr:
            print(r.stdout[-1500:], r.stderr[-1500:])
            return 1
        rows = [c for f in ("candidates.json", "authz_inventory.json") for c in json.loads((Path(td) / "o" / f).read_text(encoding="utf-8")) if c.get("type") == "AUTHZ"]
    n = 0
    for c in rows:
        path, said = c["entry"]["path"], " ".join(c.get("flags") or [])
        n += 1
        if ("/bad/" in path or path.startswith(("bad/", "/orders/bad"))) != (SAID in said):
            bad.append(f"{c['repo']} {path} {c['priority']} {c['score']}: {said[:160]}")
    want = sum(t.count("/bad/") + t.count("\"bad/") + t.count("'bad/") + t.count("/ok/") + t.count("\"ok/") + t.count("'ok/") for files in SRC.values() for t in files.values())
    if n != want:
        bad.append(f"주소 {want}개를 기대했는데 {n}개: {sorted(c['entry']['path'] for c in rows)}")
    print("\n".join(bad))
    print(f"받기만 하고 쓰지 않는 로그인 사용자: 주소 {n}개 가운데 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
