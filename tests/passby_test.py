"""주인을 견주는 줄이 있는데도 남의 기록에 닿는가 (analyzer/code/whose.py · keys.py). 표본은 이 시험을 위해 지어낸 것이다.

처리 함수마다 위에 답을 적어 두었고, 분석기에 넘길 때는 그 줄을 비운다:

  열림 DELETE /a/memos/:id [답만] …   남의 기록을 읽거나 고칠 수 있다. 후보에 올라야 하고, [ ] 가 있으면 그 까닭이어야 한다
  막힘 GET /b/memos/:id …            주인만 지나간다. 아무 말도 하지 않아야 한다

  답만 · 아니라고 답만 보내고 멈추지 않는다        건너뜀 · 요청에 값 하나를 더 보내면 견주지 않는다
  또는 · 번호만 맞아도 되는 조건이다               늦음 · 고치고 나서 본다
  갈래 · 요청이 고르는 다른 갈래에서만 본다         다른 번호 · 확인한 번호와 쓰는 번호가 다르다

  python tests/passby_test.py
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(Path(__file__).resolve().parent), str(ROOT)]
sys.stdout.reconfigure(encoding="utf-8")
import tmpdir
from analyzer.code import run
from analyzer.code.candidates import _WEAK_AUTHZ_FLAGS
from analyzer.code.handed import _equals, _spel
from analyzer.code.keys import Keys, _split_or
from analyzer.code.reqread import chains
from analyzer.code.samedata import thing
from letby_samples import LOGIN, SRC as MORE, WHY as MORE_WHY
from stash_samples import LOGIN as GO_LOGIN, SRC as GO
from front_samples import SRC as FRONT
from aside_samples import SRC as ASIDE
from stamp_samples import SRC as STAMPED
from detail_samples import SRC as DETAIL
from parcel_samples import PARCELS
from heed_samples import SRC as HEED

WHY = MORE_WHY | {"로그인을 보지": "인증 미확인 상태", "형제는 확인": "같은 인자를 받는 형제 진입점(", "하나라도": "가운데 하나라도 자기 것이면", "담아 둔 답": "저장해 둔 것(", "답을 보지": "그 답을 보지 않", "답만": "아니라고 답만 보내고", "건너뜀": "이 확인을 건너뛸 수 있다", "또는": "'또는' 으로 이어져", "늦음": "먼저 고친다", "갈래": "고치는 갈래로 간다", "다른 번호": "번호가 다르다"}

SRC = {
    "spring": {
        "pom.xml": "<project><artifactId>memos</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>\n",
        "src/main/java/a/MemoController.java": '''package a;

@RestController
@RequestMapping("/memos")
public class MemoController {
    @Autowired MemoRepository memos;
    @Autowired JdbcTemplate jdbc;

    // 막힘 GET /memos/a/{id} 표현식으로 묻는다
    @PreAuthorize("@guard.canRead(#id, principal)")
    @GetMapping("/a/{id}")
    public Memo a(@PathVariable Long id) { return memos.findById(id).orElseThrow(); }

    // 열림 GET /memos/b/{id} 로그인한 사람을 꺼내기만 한다
    @GetMapping("/b/{id}")
    public Memo b(@PathVariable Long id, @AuthenticationPrincipal LoginUser user) {
        Long userId = user.getId();
        log.info("read by {}", userId);
        return memos.findById(id).orElseThrow();
    }

    // 막힘 DELETE /memos/c/{id}
    @DeleteMapping("/c/{id}")
    public void c(@PathVariable Long id, @AuthenticationPrincipal LoginUser user) {
        Memo memo = memos.findById(id).orElseThrow();
        if (!memo.getOwnerId().equals(user.getId())) throw new AccessDeniedException("no");
        memos.delete(memo);
    }

    // 열림 DELETE /memos/d/{id} [답만] 답만 적고 이어진다
    @DeleteMapping("/d/{id}")
    public void d(@PathVariable Long id, @AuthenticationPrincipal LoginUser user, HttpServletResponse response) throws IOException {
        Memo memo = memos.findById(id).orElseThrow();
        if (!memo.getOwnerId().equals(user.getId())) {
            response.sendError(403, "no");
        }
        memos.delete(memo);
    }

    // 열림 DELETE /memos/e/{id} [늦음] 먼저 지운다
    @DeleteMapping("/e/{id}")
    public void e(@PathVariable Long id, @AuthenticationPrincipal LoginUser user) {
        Memo memo = memos.findById(id).orElseThrow();
        memos.deleteById(id);
        if (!memo.getOwnerId().equals(user.getId())) throw new AccessDeniedException("no");
    }

    // 막힘 DELETE /memos/f/{id} 되돌린다
    @Transactional
    @DeleteMapping("/f/{id}")
    public void f(@PathVariable Long id, @AuthenticationPrincipal LoginUser user) {
        Memo memo = memos.findById(id).orElseThrow();
        memos.deleteById(id);
        if (!memo.getOwnerId().equals(user.getId())) throw new AccessDeniedException("no");
    }
}
''',
    },
    "express": {
        "package.json": '{"name": "memos", "dependencies": {"express": "4", "mongoose": "8", "@prisma/client": "6", "pg": "8"}}\n',
        "src/app.js": '''const express = require("express");
const { auth } = require("./auth");
const { Memo, Folder } = require("./models");
const { prisma } = require("./prisma");
const pool = require("./pool");
const app = express();
app.use(express.json());
app.use(auth);

// 열림 DELETE /a/memos/:id [답만] 답만 보내고 멈추지 않는다
app.delete("/a/memos/:id", async (req, res) => {
  const memo = await Memo.findById(req.params.id);
  if (memo.ownerId !== req.user.id) {
    res.status(403).json({ error: "not yours" });
  }
  await memo.deleteOne();
  res.end();
});

// 막힘 DELETE /b/memos/:id 멈춘다
app.delete("/b/memos/:id", async (req, res) => {
  const memo = await Memo.findById(req.params.id);
  if (memo.ownerId !== req.user.id) {
    return res.status(403).json({ error: "not yours" });
  }
  await memo.deleteOne();
  res.end();
});

// 열림 PUT /c/memos/:id [건너뜀] 요청이 strict 를 보내야만 견준다
app.put("/c/memos/:id", async (req, res) => {
  const memo = await Memo.findById(req.params.id);
  if (req.body.strict && memo.ownerId !== req.user.id) return res.sendStatus(403);
  memo.text = req.body.text;
  await memo.save();
  res.json(memo);
});

// 막힘 PUT /d/memos/:id 관리자이거나 주인
app.put("/d/memos/:id", async (req, res) => {
  const memo = await Memo.findById(req.params.id);
  if (memo.ownerId !== req.user.id && req.user.role !== "admin") return res.sendStatus(403);
  memo.text = req.body.text;
  await memo.save();
  res.json(memo);
});

// 열림 GET /e/memos/:id [또는] 번호만 맞아도 되는 갈래
app.get("/e/memos/:id", async (req, res) => {
  const memo = await prisma.memo.findFirst({ where: { OR: [{ id: req.params.id }, { ownerId: req.user.id }] } });
  res.json(memo);
});

// 막힘 GET /f/memos/:id 번호도 맞고, 주인이거나 함께 쓰는 사람
app.get("/f/memos/:id", async (req, res) => {
  const memo = await prisma.memo.findFirst({ where: { id: req.params.id, OR: [{ ownerId: req.user.id }, { sharedWith: { some: { id: req.user.id } } }] } });
  res.json(memo);
});

// 열림 GET /g/memos/:id [또는] SQL 의 또는
app.get("/g/memos/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM memos WHERE id = $1 OR owner_id = $2", [req.params.id, req.user.id]);
  res.json(rows[0]);
});

// 막힘 GET /h/memos/:id 괄호 안의 또는
app.get("/h/memos/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM memos WHERE id = $1 AND (owner_id = $2 OR editor_id = $2)", [req.params.id, req.user.id]);
  res.json(rows[0]);
});

// 열림 DELETE /i/memos/:id [늦음] 지우고 나서 본다
app.delete("/i/memos/:id", async (req, res) => {
  const { rows } = await pool.query("DELETE FROM memos WHERE id = $1 RETURNING *", [req.params.id]);
  const memo = rows[0];
  if (memo.owner_id !== req.user.id) return res.sendStatus(403);
  res.end();
});

// 열림 DELETE /j/folders/:id [다른 번호] 본문의 id 를 확인하고 주소의 id 를 지운다
app.delete("/j/folders/:id", async (req, res) => {
  const { id: folderId } = req.params;
  const { id } = req.body;
  const memo = await prisma.memo.findUnique({ where: { id } });
  if (memo.ownerId !== req.user.id) return res.sendStatus(403);
  await prisma.folder.delete({ where: { id: folderId } });
  res.end();
});

// 막힘 DELETE /k/folders/:id 둘 다 본다
app.delete("/k/folders/:id", async (req, res) => {
  const { id: folderId } = req.params;
  const { id } = req.body;
  const memo = await prisma.memo.findUnique({ where: { id } });
  if (memo.ownerId !== req.user.id) return res.sendStatus(403);
  const folder = await prisma.folder.findUnique({ where: { id: folderId } });
  if (folder.ownerId !== req.user.id) return res.sendStatus(403);
  await prisma.folder.delete({ where: { id: folderId } });
  res.end();
});

// 열림 GET /l/memos/:id 로그인했는지만 본다
app.get("/l/memos/:id", async (req, res) => {
  const userId = req.user.id;
  if (!userId) return res.sendStatus(401);
  const memo = await Memo.findById(req.params.id);
  res.json(memo);
});

// 막힘 DELETE /m/memos/:id 트랜잭션 안에서 지우고, 남의 것이면 되돌린다
app.delete("/m/memos/:id", async (req, res) => {
  await prisma.$transaction(async (tx) => {
    const memo = await tx.memo.delete({ where: { id: req.params.id } });
    if (memo.ownerId !== req.user.id) throw new Error("not yours");
  });
  res.end();
});

// 막힘 DELETE /n/memos/:id 답을 보내고 return 은 다음 줄
app.delete("/n/memos/:id", async (req, res) => {
  const memo = await Memo.findById(req.params.id);
  if (memo.ownerId !== req.user.id) {
    res.status(403).json({ error: "not yours" });
    return;
  }
  await memo.deleteOne();
  res.end();
});

// 막힘 DELETE /o/memos/:id else 로 나눈다
app.delete("/o/memos/:id", async (req, res) => {
  const memo = await Memo.findById(req.params.id);
  if (memo.ownerId !== req.user.id) {
    res.status(403).json({ error: "not yours" });
  } else {
    await memo.deleteOne();
    res.end();
  }
});
app.listen(3000);
''',
        "src/auth.js": '''const jwt = require("jsonwebtoken");
exports.auth = (req, res, next) => {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  if (!token) return res.sendStatus(401);
  try { req.user = jwt.verify(token, process.env.JWT_SECRET); } catch (e) { return res.sendStatus(401); }
  next();
};
''',
    },
    "laravel": {
        "app/Http/Controllers/MemoController.php": r'''<?php
namespace App\Http\Controllers;
use App\Models\Memo;
use Illuminate\Http\Request;
class MemoController extends Controller
{
    // 열림 GET /api/a/memos/{id} [또는] orWhere
    public function a(Request $request, $id)
    {
        return Memo::where('id', $id)->orWhere('user_id', $request->user()->id)->first();
    }

    // 막힘 GET /api/b/memos/{id}
    public function b(Request $request, $id)
    {
        return Memo::where('id', $id)->where('user_id', $request->user()->id)->first();
    }

    // 열림 DELETE /api/c/memos/{id} [답만] 답을 만들고 돌려주지 않는다
    public function c(Request $request, $id)
    {
        $memo = Memo::find($id);
        if ($memo->user_id !== $request->user()->id) {
            response()->json(['error' => 'no'], 403);
        }
        $memo->delete();
        return response()->noContent();
    }

    // 막힘 DELETE /api/d/memos/{id}
    public function d(Request $request, $id)
    {
        $memo = Memo::find($id);
        if ($memo->user_id !== $request->user()->id) {
            abort(403);
        }
        $memo->delete();
        return response()->noContent();
    }
}
''',
        "composer.json": '{"name": "a/b", "require": {"laravel/framework": "11"}}\n',
        "routes/api.php": r'''<?php
use App\Http\Controllers\MemoController;
Route::middleware('auth:sanctum')->group(function () {
    Route::get('/a/memos/{id}', [MemoController::class, 'a']);
    Route::get('/b/memos/{id}', [MemoController::class, 'b']);
    Route::delete('/c/memos/{id}', [MemoController::class, 'c']);
    Route::delete('/d/memos/{id}', [MemoController::class, 'd']);
});
''',
    },
    "flask": {
        "app.py": '''from flask import Flask, request, jsonify, abort
from flask_login import login_required, current_user
from models import db, Memo
app = Flask(__name__)


# 열림 GET /a/memos/<int:memo_id> [또는] 또는
@app.get("/a/memos/<int:memo_id>")
@login_required
def a(memo_id):
    memo = Memo.query.filter((Memo.id == memo_id) | (Memo.owner_id == current_user.id)).first()
    return jsonify(memo.to_dict())


# 막힘 GET /b/memos/<int:memo_id>
@app.get("/b/memos/<int:memo_id>")
@login_required
def b(memo_id):
    memo = Memo.query.filter(Memo.id == memo_id, Memo.owner_id == current_user.id).first()
    return jsonify(memo.to_dict())


# 열림 DELETE /c/memos/<int:memo_id> [답만] 답을 만들기만 하고 돌려주지 않는다 (return 이 없다)
@app.delete("/c/memos/<int:memo_id>")
@login_required
def c(memo_id):
    memo = Memo.query.get(memo_id)
    if memo.owner_id != current_user.id:
        jsonify(error="not yours"), 403
    db.session.delete(memo)
    db.session.commit()
    return "", 204


# 열림 DELETE /d/memos/<int:memo_id> [건너뜀] 요청이 끄는 확인
@app.delete("/d/memos/<int:memo_id>")
@login_required
def d(memo_id):
    memo = Memo.query.get(memo_id)
    if not request.args.get("force") and memo.owner_id != current_user.id:
        abort(403)
    db.session.delete(memo)
    db.session.commit()
    return "", 204


# 막힘 DELETE /e/memos/<int:memo_id>
@app.delete("/e/memos/<int:memo_id>")
@login_required
def e(memo_id):
    memo = Memo.query.get(memo_id)
    if memo.owner_id != current_user.id:
        abort(403)
    db.session.delete(memo)
    db.session.commit()
    return "", 204


# 열림 GET /f/memos/<int:memo_id> [또는] SQL 의 또는
@app.get("/f/memos/<int:memo_id>")
@login_required
def f(memo_id):
    row = db.session.execute("SELECT * FROM memos WHERE id = :id OR owner_id = :me", {"id": memo_id, "me": current_user.id}).first()
    return jsonify(dict(row))
''',
        "requirements.txt": '''flask
flask-login
flask-sqlalchemy
''',
    },
    "aspnet": {
        "Controllers/MemosController.cs": '''using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
namespace Memos.Controllers;

[ApiController]
[Authorize]
[Route("memos")]
public class MemosController : ControllerBase
{
    private readonly AppDb _db;
    public MemosController(AppDb db) { _db = db; }

    // 열림 GET /memos/a/{id} [또는] 람다 안의 또는
    [HttpGet("a/{id}")]
    public async Task<IActionResult> A(int id)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        var memo = await _db.Memos.FirstOrDefaultAsync(m => m.Id == id || m.OwnerId == userId);
        return Ok(memo);
    }

    // 막힘 GET /memos/b/{id}
    [HttpGet("b/{id}")]
    public async Task<IActionResult> B(int id)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        var memo = await _db.Memos.FirstOrDefaultAsync(m => m.Id == id && m.OwnerId == userId);
        return Ok(memo);
    }

    // 막힘 DELETE /memos/c/{id}
    [HttpDelete("c/{id}")]
    public async Task<IActionResult> C(int id)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        var memo = await _db.Memos.FindAsync(id);
        if (memo.OwnerId != userId) return Forbid();
        _db.Memos.Remove(memo);
        await _db.SaveChangesAsync();
        return NoContent();
    }

    // 열림 DELETE /memos/d/{id} 로그인했는지만 본다
    [HttpDelete("d/{id}")]
    public async Task<IActionResult> D(int id)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (string.IsNullOrEmpty(userId)) return Unauthorized();
        var memo = await _db.Memos.FindAsync(id);
        _db.Memos.Remove(memo);
        await _db.SaveChangesAsync();
        return NoContent();
    }

    // 막힘 DELETE /memos/e/{id} 물음표로 나눈다
    [HttpDelete("e/{id}")]
    public async Task<IActionResult> E(int id)
    {
        var memo = await _db.Memos.FindAsync(id);
        if (!string.Equals(memo.OwnerId, User.FindFirstValue(ClaimTypes.NameIdentifier))) return Forbid();
        _db.Memos.Remove(memo);
        await _db.SaveChangesAsync();
        return NoContent();
    }
}
''',
        "Memos.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n',
    },
    "nest": {
        "package.json": '{"name": "nest", "dependencies": {"@nestjs/common": "10", "@nestjs/typeorm": "10", "typeorm": "0.3"}}\n',
        "src/memos.controller.ts": '''import { Body, Controller, Delete, ForbiddenException, Get, Param, Patch, Query, Req, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { MemosService } from './memos.service';

@Controller('memos')
@UseGuards(AuthGuard('jwt'))
export class MemosController {
  constructor(private readonly memos: MemosService) {}

  // 열림 GET /memos/a/:id [또는] 서비스에서 또는으로 찾는다
  @Get('a/:id')
  a(@Param('id') id: string, @Req() req) {
    return this.memos.either(id, req.user.id);
  }

  // 막힘 GET /memos/b/:id
  @Get('b/:id')
  b(@Param('id') id: string, @Req() req) {
    return this.memos.both(id, req.user.id);
  }

  // 열림 DELETE /memos/c/:id [건너뜀] 요청의 force 로 건너뛴다
  @Delete('c/:id')
  c(@Param('id') id: string, @Query('force') force: string, @Req() req) {
    return this.memos.forced(id, req.user.id, force === 'true');
  }

  // 막힘 PATCH /memos/d/:id 앞에서 고치지만 남의 것은 고치지 않는다
  @Patch('d/:id')
  d(@Param('id') id: string, @Body() body: { text: string }, @Req() req) {
    return this.memos.rename(id, req.user.id, body.text);
  }

  // 열림 PATCH /memos/e/:id [늦음] 고친 다음에 본다
  @Patch('e/:id')
  e(@Param('id') id: string, @Body() body: { text: string }, @Req() req) {
    return this.memos.late(id, req.user.id, body.text);
  }
}
''',
        "src/memos.service.ts": '''import { ForbiddenException, Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Memo } from './memo.entity';

@Injectable()
export class MemosService {
  constructor(@InjectRepository(Memo) private readonly memos: Repository<Memo>) {}

  either(id: string, userId: string) {
    return this.memos.createQueryBuilder('m').where('m.id = :id', { id }).orWhere('m.ownerId = :userId', { userId }).getOne();
  }

  both(id: string, userId: string) {
    return this.memos.createQueryBuilder('m').where('m.id = :id', { id }).andWhere('m.ownerId = :userId', { userId }).getOne();
  }

  async forced(id: string, userId: string, force: boolean) {
    const memo = await this.memos.findOneBy({ id });
    if (!force && memo.ownerId !== userId) {
      throw new ForbiddenException();
    }
    await this.memos.delete(id);
  }

  async rename(id: string, userId: string, text: string) {
    await this.memos.update({ id, ownerId: userId }, { text });
    return this.memos.findOneBy({ id, ownerId: userId });
  }

  async late(id: string, userId: string, text: string) {
    await this.memos.update(id, { text });
    const memo = await this.memos.findOneBy({ id });
    if (memo.ownerId !== userId) {
      throw new ForbiddenException();
    }
    return memo;
  }
}
''',
    },
    "rails": {
        "app/controllers/memos_controller.rb": '''class MemosController < ApplicationController
  before_action :authenticate_user!

  # 열림 GET /a/memos/{id} [또는] or
  def a
    @memo = Memo.where(id: params[:id]).or(Memo.where(user_id: current_user.id)).first
    render json: @memo
  end

  # 막힘 GET /b/memos/{id}
  def b
    @memo = current_user.memos.find(params[:id])
    render json: @memo
  end

  # 열림 DELETE /c/memos/{id} [답만] 답만 하고 이어진다
  def c
    memo = Memo.find(params[:id])
    if memo.user_id != current_user.id
      head :forbidden
    end
    memo.destroy
  end

  # 막힘 DELETE /d/memos/{id}
  def d
    memo = Memo.find(params[:id])
    return head(:forbidden) if memo.user_id != current_user.id
    memo.destroy
    head :no_content
  end
end
''',
        "app/models/memo.rb": '''class Memo < ApplicationRecord
  belongs_to :user
end
''',
        "config/routes.rb": '''Rails.application.routes.draw do
  get "/a/memos/:id", to: "memos#a"
  get "/b/memos/:id", to: "memos#b"
  delete "/c/memos/:id", to: "memos#c"
  delete "/d/memos/:id", to: "memos#d"
end
''',
        "Gemfile": '''gem "rails"
gem "devise"
''',
    },
    "said": {
        "app.js": '''const express = require('express');
const jwt = require('jsonwebtoken');
const { Memo } = require('./models');
const logger = require('./logger');
const app = express();
app.use(express.json());
app.use((req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.KEY); next(); } catch (e) { res.sendStatus(401); }
});

// 열림 DELETE /a/memos/:id 확인이 주석으로만 남았다
app.delete('/a/memos/:id', async (req, res) => {
  const memo = await Memo.findById(req.params.id);
  // if (memo.userId !== req.user.id) return res.sendStatus(403);
  await Memo.deleteOne({ _id: req.params.id });
  res.json(memo);
});

// 열림 DELETE /b/memos/:id 누가 했는지 기록만 남긴다
app.delete('/b/memos/:id', async (req, res) => {
  const memo = await Memo.findById(req.params.id);
  if (!memo) return res.sendStatus(404);
  logger.info('memo deleted', { memo: memo.id, by: req.user.id });
  await Memo.deleteOne({ _id: req.params.id });
  res.sendStatus(204);
});

// 열림 PUT /c/memos/:id 주인이 적혀 있는지만 본다
app.put('/c/memos/:id', async (req, res) => {
  const memo = await Memo.findById(req.params.id);
  if (!memo.userId || !req.user.id) return res.sendStatus(400);
  await Memo.updateOne({ _id: req.params.id }, { $set: { text: req.body.text } });
  res.sendStatus(204);
});

// 열림 DELETE /d/memos/:id [갈래] 요청이 고르는 갈래 하나는 확인하지 않는다
app.delete('/d/memos/:id', async (req, res) => {
  const { id } = req.params;
  if (req.body.mode === 'archive') {
    await Memo.updateOne({ _id: id }, { $set: { archived: true } });
    return res.sendStatus(204);
  }
  const memo = await Memo.findById(id);
  if (memo.userId !== req.user.id) return res.sendStatus(403);
  await Memo.deleteOne({ _id: id });
  res.sendStatus(204);
});

// 막힘 DELETE /e/memos/:id 갈래마다 확인한다
app.delete('/e/memos/:id', async (req, res) => {
  const { id } = req.params;
  if (req.body.mode === 'archive') {
    await Memo.updateOne({ _id: id, userId: req.user.id }, { $set: { archived: true } });
    return res.sendStatus(204);
  }
  const memo = await Memo.findById(id);
  if (memo.userId !== req.user.id) return res.sendStatus(403);
  await Memo.deleteOne({ _id: id });
  res.sendStatus(204);
});

// 막힘 PUT /f/memos/:id 찾은 뒤에 견주고, 같으면 고친다
app.put('/f/memos/:id', async (req, res) => {
  const memo = await Memo.findById(req.params.id);
  if (memo && String(memo.userId) === String(req.user.id)) {
    await Memo.updateOne({ _id: req.params.id }, { $set: { text: req.body.text } });
    return res.sendStatus(204);
  }
  res.sendStatus(404);
});

app.listen(3000);
''',
        "logger.js": "module.exports = { info: (...a) => console.log(...a) };\n",
        "models.js": '''const mongoose = require('mongoose');
const Memo = mongoose.model('Memo', new mongoose.Schema({ userId: String, text: String, archived: Boolean }));
module.exports = { Memo };
''',
        "package.json": '{"name": "say", "dependencies": {"express": "4", "mongoose": "8", "jsonwebtoken": "9"}}\n',
    },
    "spel": {
        "pom.xml": "<project><artifactId>spel</artifactId><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>\n",
        "src/main/java/app/Memo.java": '''package app;
import jakarta.persistence.*;
@Entity
public class Memo {
    @Id private Long id;
    private Long ownerId;
    private String text;
    public Long getId() { return id; }
    public Long getOwnerId() { return ownerId; }
    public void setText(String t) { this.text = t; }
}
''',
        "src/main/java/app/MemoController.java": '''package app;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/memos")
public class MemoController {
    private final MemoRepository memos;
    private final Session session;
    public MemoController(MemoRepository memos, Session session) { this.memos = memos; this.session = session; }

    // 막힘 DELETE /memos/a/{id} 이름 붙여 적은 표현식
    @PreAuthorize(value = "@guard.canModify(#id, #lang)")
    @DeleteMapping("/a/{id}")
    public void a(@PathVariable Long id, @RequestParam String lang) {
        memos.deleteById(id);
    }

    // 열림 DELETE /memos/b/{id} 역할만 본다
    @PreAuthorize("hasRole('USER')")
    @DeleteMapping("/b/{id}")
    public void b(@PathVariable Long id) {
        memos.deleteById(id);
    }

    // 막힘 DELETE /memos/c/{id} 팀이 만든 표시
    @CheckOwner(id = "#id")
    @DeleteMapping("/c/{id}")
    public void c(@PathVariable Long id) {
        memos.deleteById(id);
    }

    // 열림 GET /memos/d/{id} 저장해 두는 열쇠일 뿐이다
    @Cacheable(value = "memo", key = "#id")
    @GetMapping("/d/{id}")
    public Memo d(@PathVariable Long id) {
        return memos.findById(id).orElseThrow();
    }

    // 막힘 PUT /memos/e/{id} 로그인한 사람을 앞에 두고 견준다
    @PutMapping("/e/{id}")
    public void e(@PathVariable Long id, @RequestBody String text) {
        Memo memo = memos.findById(id).orElseThrow();
        Long me = session.getLoginUserId();
        if (!me.equals(memo.getOwnerId())) {
            throw new AccessDeniedException("not yours");
        }
        memo.setText(text);
        memos.save(memo);
    }
}
''',
        "src/main/java/app/MemoRepository.java": '''package app;
import org.springframework.data.jpa.repository.JpaRepository;
public interface MemoRepository extends JpaRepository<Memo, Long> {}
''',
        "src/main/java/app/SecurityConfig.java": '''package app;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
@EnableMethodSecurity
public class SecurityConfig {
    @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();
    }
}
''',
    },
}

# 조건을 '또는' 에서 나눈 갈래의 수. .or('…') 와 .or([…]) 는 앞의 조건에 더하는 묶음이라 나누지 않는다
ARMS = [("id = ? OR owner_id = ?", {}, 2), ("(id = ? OR owner_id = ?)", {}, 1), ("m.Id == id || m.OwnerId == me", {"by": "||"}, 2), ("Q(id=pk) | Q(owner=me)", {"by": "|"}, 2), ("a || b", {"by": "|"}, 1),
        ("where(a).orWhere(b)", {"chain": True}, 2), ("Memo.where(id: 1).or(Memo.where(user_id: me))", {"chain": True}, 2), ("memo.id.eq(id).or(memo.owner.eq(me))", {"chain": True}, 2),
        ("from('memos').eq('id', id).or('owner.eq.1,shared.eq.true')", {"chain": True}, 1), ("Memo.find({ _id: id }).or([{ owner: me }, { shared: true }])", {"chain": True}, 1)]
SAME = [("if (!string.Equals(memo.OwnerId, me)) return Forbid();", ("memo.OwnerId", "!=", "me")), ("if (memo.OwnerId.Equals(me, StringComparison.Ordinal))", ("memo.OwnerId", "==", "me")),
        ("if (!Objects.equals(memo.getOwnerId(), me)) {", ("memo.getOwnerId()", "!=", "me")), ("if (!memo.getOwnerId().equals(me)) {", ("memo.getOwnerId()", "!=", "me"))]
SPEL = [("@guard.canModify(#appId, #env)", {"appId", "env"}), ("#req.memberId == principal.id", {"memberId"}), ("#id.equals(principal.id)", {"id"}), ("hasRole('USER')", set())]


# 부른 것 → 어떤 자료를 다루는가
THINGS = [("this.docs.createQueryBuilder('doc').where('doc.id = :id', { id })", "getOne", "doc"), ("Letter::where('user_id', $me)", "first", "letter"), ("$user->letters()", "findOrFail", "letter"),
          ("Card.order(created_at: :desc)", "first", "card"), ("db.select().from(orders).where(eq(orders.id, id))", "limit", "order"), ("_context.Set<Order>()", "FindAsync", "order"), ("this.orderRepository", "findById", "order")]
# 요청과 이름을 주면 값을 꺼내 주는 도우미인가 → 꺼내는 이름. 이름의 낱말로 알 수 없으면 아니다
HELPERS = [('intParam(req, "id")', "id"), ('ServletRequestUtils.getLongParameter(request, "id", 0)', "id"), ('query_int(request, "page")', "page"), ('parseId(req.params, "noteId")', "noteId"), ('required(req.body, "orderId")', "orderId"),
           ('getUser(req, "id")', ""), ('log(req, "id")', ""), ('canRead(req, "doc")', ""), ('send(req, "id")', ""), ('getQuery(db, "id")', "")]
# 보낸 번호 그 자체인 글과, 그 번호로 찾아 온 기록인 글
PLAIN = ["intval($id)", "(int) $id", "$request->input('id')", "Str::of($id)->trim()", "UUID(memo_id)", "Number(req.params.id)", "Guid.Parse(id)", "Long.parseLong(id)", 'c.Param("id")', "ids.get(i)", "request.args.get(key)", "session.get(key)",
         'body.get("orderId")', "request.form.get('memo_id', type=int)", "params.require(:order_id)"]
FETCHED = ["Letter::where('status', 'sent')->findOrFail($id)", "Memo::find($id)", "Memo::find($request->input('id'))", "tap(Memo::find($id))", "db.get(Visit, visit_id)", "Visit.query.get(visit_id)", "session.get(Order, order_id)",
           "orders.get(orderId)", "memos.findById(id).orElseThrow()"]


def main() -> int:
    td, want, bad = tmpdir.make("ca_passby_"), {}, []
    only = sys.argv[1:]
    for repo, files in (SRC | MORE | GO | FRONT | STAMPED | ASIDE | HEED | DETAIL | PARCELS).items():
        for name, text in files.items() if not only or repo in only else ():
            out = []
            for l in text.splitlines():
                m = re.match(r"\s*(?://|#) (열림|막힘) ([A-Z]+ \S+)(?: \[(.+?)\])?", l)
                if m:
                    want[(repo, m[2])] = (m[1], m[3])
                out.append("" if m else l)
            p = td / "src" / repo / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
    bad += [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만", "[blind]"))]
    got = {}
    for f in ("candidates", "candidates_low", "authz_inventory"):
        for c in json.loads((td / "out" / f"{f}.json").read_text(encoding="utf-8")):
            if c.get("type") == "AUTHZ":
                got[(c["repo"], f"{c['entry']['method']} {c['entry']['path']}")] = c
    for at, (say, why) in want.items():
        c = got.get(at)
        flags = [x for x in c["flags"] if not x.startswith((*_WEAK_AUTHZ_FLAGS, "특이 근거 없음"))] if c else []
        if c is None:
            bad.append(f"{at}: 진입점이 없다. 같은 저장소의 것: {[k[1] for k in got if k[0] == at[0]]}")
        elif bool(flags) != (say == "열림") or why and not any(WHY[why] in x for x in flags):
            bad.append(f"{at}: {say} {why or ''} 이어야 하는데 {flags}\n      " + "\n      ".join(f"{e['kind']} {e['detail'][:60]} {e['line']} {e['code'][:80]}" for e in c["evidence"][:8]))
    bad += [f"{at}: 분석기 안에서만 쓰는 이름이 까닭에 나온다: {x}" for at, c in got.items() for x in c["flags"] if "ctx_" in x]
    bad += [f"{at}: 로그인이 {say} 이어야 하는데 {got[at]['entry']['auth'] if at in got else '진입점이 없다'}" for at, say in (LOGIN | GO_LOGIN).items() if (not only or at[0] in only) and (at not in got or got[at]["entry"]["auth"] != say)]
    bad += [f"{r}.{n}() 의 자료 {x!r} 가 {one!r} 이어야 한다" for r, n, one in THINGS if (x := thing(r, n, [])) != one]
    bad += [f"{t} 에서 꺼내는 이름은 {nm!r} 이어야 한다: {chains(t)}" for t, nm in HELPERS if ([m[-1][0] for r, m, _i in chains(t) if r == "request" and m] or [""])[0] != nm]
    bad += [f"보낸 번호 그 자체다: {t}" for t in PLAIN if not Keys._plain(t)] + [f"번호로 찾아 온 기록이다: {t}" for t in FETCHED if Keys._plain(t)]
    bad += [f"갈래가 {n} 이어야 한다: {t} → {x}" for t, kw, n in ARMS if len(x := _split_or(t, **kw)) != n]
    bad += [f"{t} → {x}" for t, one in SAME if (x := _equals(t)) != [one]] + [f"{t} → {x}" for t, names in SPEL if (x := set(_spel(t))) != names]
    print("\n".join(["실패:", *bad]) if bad else f"통과: 주인을 견주는 줄이 있어도 지나갈 수 있는 주소 {sum(s == '열림' for s, _w in want.values())}곳, 막히는 주소 {sum(s == '막힘' for s, _w in want.values())}곳")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
