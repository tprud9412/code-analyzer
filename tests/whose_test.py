"""주인 확인처럼 적힌 줄이 정말 로그인한 사람을 보는가 (analyzer/code/whose.py). 표본은 이 시험을 위해 지어낸 것이다.

  보낸값  기록의 주인을 요청이 보낸 번호와 견준다. 주인의 번호를 적어 보내면 지나가므로 확인으로 세지 않고, 그 이유를 적는다. 밑의 403 도 권한 확인이 아니다
  번호만  보낸 사용자 번호로 거르기만 한다. 확인으로 세지 않는다
  확인    로그인한 사람의 값이거나, 그럴 수 있는 값과 견준다. 확인으로 세고 아무 말도 하지 않는다

보낸 값처럼 보여도 서버가 채우거나 확인한 것이 있다: 미들웨어가 req.body.userId 를 채운다 · 앞에서 req.params.userId 를 로그인한 사람과 견준다 · 컨트롤러가 req.setMemberId(user.getId()) 로 덮어쓴다 (FILLED)

  python tests/whose_test.py
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(Path(__file__).resolve().parent), str(ROOT)]
sys.stdout.reconfigure(encoding="utf-8")
import tmpdir
from analyzer.code import run
from analyzer.code.logic import principal_at

NEST = {"package.json": '{"name":"nest","dependencies":{"@nestjs/common":"10","@nestjs/core":"10","@prisma/client":"6"}}\n', "src/main.ts": """import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
async function bootstrap() { const app = await NestFactory.create(AppModule); await app.listen(3000); }
bootstrap();
""", "src/app.module.ts": """import { Module } from '@nestjs/common';
import { MemosController } from './memos.controller';
import { MemosService } from './memos.service';
@Module({ controllers: [MemosController], providers: [MemosService] })
export class AppModule {}
""", "src/memos.controller.ts": """import { Body, Controller, Delete, Get, Param, ParseUUIDPipe, Patch, Post, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from './jwt-auth.guard';
import { CurrentUser } from './current-user.decorator';
import { MemosService } from './memos.service';

@Controller('memos')
@UseGuards(JwtAuthGuard)
export class MemosController {
  constructor(private readonly memosService: MemosService) {}

  @Patch(':id/sent')
  editSent(@Param('id', ParseUUIDPipe) id: string, @Body() dto: any, @Query('requestUserId') requestUserId: string) {
    return this.memosService.edit(id, dto, requestUserId);
  }

  @Patch(':id/mine')
  editMine(@Param('id', ParseUUIDPipe) id: string, @Body() dto: any, @CurrentUser() user: any) {
    return this.memosService.edit(id, dto, user.id);
  }

  @Post(':id/close')
  close(@Param('id') id: string, @Body() dto: any) {
    return this.memosService.close({ id, currentUserId: dto.actorUserId });
  }

  @Post(':id/reopen')
  reopen(@Param('id') id: string, @CurrentUser() user: any) {
    return this.memosService.close({ id, currentUserId: user.id });
  }

  @Get('list')
  list(@Query('userId') userId: string) {
    return this.memosService.list(userId);
  }

  @Get('list-mine')
  listMine(@CurrentUser() user: any) {
    return this.memosService.list(user.id);
  }

  @Delete(':id/forced')
  forced(@Param('id') id: string, @Query('ownerId') ownerId: string, @CurrentUser() user: any) {
    if (user.role !== 'ADMIN') ownerId = user.id;
    return this.memosService.edit(id, {}, ownerId);
  }

  @Delete('users/:userId/:id')
  parent(@Param('userId') userId: string, @Param('id') id: string, @CurrentUser() user: any) {
    if (userId !== user.id) throw new Error('not yours');
    return this.memosService.edit(id, {}, userId);
  }

  @Post(':id/by-token')
  byToken(@Param('id') id: string, @Body() dto: any) {
    return this.memosService.byToken(id, dto.token);
  }

  @Post(':id/scoped')
  scoped(@Param('id') id: string) {
    return this.memosService.scoped(id);
  }

  @Post(':id/share')
  share(@Param('id') id: string, @Body() dto: any, @CurrentUser() user: any) {
    return this.memosService.share(id, dto, user);
  }
}
""", "src/memos.service.ts": """import { ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from './prisma.service';
import { RequestStore } from './request-store';
import { MembersService } from './members.service';

@Injectable()
export class MemosService {
  constructor(private readonly prisma: PrismaService, private readonly store: RequestStore, private readonly members: MembersService) {}

  // TODO: 세션에서 읽어 오도록 바꿀 것
  async edit(id: string, dto: any, requestUserId: string) {
    const memo = await this.prisma.memo.findUnique({
      where: { id },
      select: { id: true, userId: true, title: true, body: true, folder: { select: { id: true, members: { where: { role: { in: [Role.OWNER] } } } } } },
    });
    if (!memo) {
      throw new NotFoundException('memo not found');
    }
    if (memo.userId !== requestUserId) {
      throw new ForbiddenException('you can only edit your own memos');
    }
    return this.prisma.memo.update({ where: { id }, data: dto });
  }

  async close({ id, currentUserId }: { id: string; currentUserId: string }) {
    const memo = await this.prisma.memo.findUnique({ where: { id } });
    if (memo.userId !== currentUserId) throw new ForbiddenException();
    return this.prisma.memo.update({ where: { id }, data: { closed: true } });
  }

  async list(userId?: string) {
    const where: any = {};
    if (userId) where.userId = userId;
    return this.prisma.memo.findMany({ where });
  }

  async byToken(id: string, token: string) {
    const who = await this.prisma.member.findFirst({ where: { token } });
    const memo = await this.prisma.memo.findUnique({ where: { id } });
    if (memo.userId !== who.id) throw new ForbiddenException();
    return this.prisma.memo.delete({ where: { id } });
  }

  async scoped(id: string) {
    const memo = await this.prisma.memo.findUnique({ where: { id } });
    if (memo.userId !== this.store.get('userId')) throw new ForbiddenException();
    return this.prisma.memo.delete({ where: { id } });
  }

  async share(id: string, dto: any, user: any) {
    const memo = await this.prisma.memo.findUnique({ where: { id } });
    if (memo.userId === dto.toUserId && (await this.members.isIn(memo.folderId, user.id))) {
      return this.prisma.memo.update({ where: { id }, data: { sharedTo: dto.toUserId } });
    }
    throw new ForbiddenException();
  }
}
"""}

EXPRESS = {"package.json": '{"name":"exp","dependencies":{"express":"4","mongoose":"8"}}\n', "app.js": """const express = require('express');
const Card = require('./card');
const { requireLogin } = require('./auth');
const app = express();
app.use(express.json());
app.use(requireLogin);

app.put('/cards/:id/sent', async (req, res) => {
  const card = await Card.findById(req.params.id);
  if (card.ownerId !== req.body.ownerId) return res.status(403).end();
  card.title = req.body.title;
  await card.save();
  res.json(card);
});

app.put('/cards/:id/mine', async (req, res) => {
  const card = await Card.findById(req.params.id);
  if (card.ownerId !== req.user.id) return res.status(403).end();
  card.title = req.body.title;
  await card.save();
  res.json(card);
});

app.delete('/cards/:id', async (req, res) => {
  const { memberId } = req.query;
  const card = await Card.findById(req.params.id);
  if (String(card.memberId) !== String(memberId)) {
    return res.status(403).json({ error: 'not your card' });
  }
  await Card.deleteOne({ _id: req.params.id });
  res.end();
});
app.listen(3000);
""", "auth.js": """const jwt = require('jsonwebtoken');
exports.requireLogin = (req, res, next) => {
  const token = req.headers.authorization;
  if (!token) return res.status(401).end();
  req.user = jwt.verify(token, process.env.JWT_SECRET);
  next();
};
""", "card.js": "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('Card', new mongoose.Schema({ ownerId: String, memberId: String, title: String }));\n"}

SPRING = {"pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId><version>3.2.0</version></dependency><dependency><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>\n",
          "src/main/java/s/SecurityConfig.java": """package s;
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    public SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).oauth2ResourceServer(o -> o.jwt());
        return http.build();
    }
}
""", "src/main/java/s/ParcelReq.java": """package s;
@Getter @Setter
public class ParcelReq {
    private Long parcelNo;
    private Long memberId;
    private String memo;
}
""", "src/main/java/s/Parcel.java": """package s;
@Entity
@Getter @Setter
public class Parcel {
    @Id private Long parcelNo;
    private Long memberId;
    private String memo;
}
""", "src/main/java/s/ParcelRepository.java": "package s;\npublic interface ParcelRepository extends JpaRepository<Parcel, Long> {}\n",
          "src/main/java/s/ParcelController.java": """package s;
@RestController
@RequestMapping("/parcels")
@RequiredArgsConstructor
public class ParcelController {
    private final ParcelService parcelService;

    @PostMapping("/sent")
    public void sent(@RequestBody ParcelReq req) { parcelService.memo(req); }

    @PostMapping("/mine")
    public void mine(@RequestBody ParcelReq req, @AuthenticationPrincipal LoginUser user) { parcelService.memoOf(req.getParcelNo(), user.getId(), req.getMemo()); }

    @PostMapping("/filled")
    public void filled(@RequestBody ParcelReq req, @UserIdx Long memberId) { parcelService.memoOf(req.getParcelNo(), memberId, req.getMemo()); }

    @DeleteMapping("/{parcelNo}")
    public void remove(@PathVariable Long parcelNo, @RequestParam Long memberId) { parcelService.memoOf(parcelNo, memberId, ""); }
}
""", "src/main/java/s/ParcelService.java": """package s;
@Service
@RequiredArgsConstructor
public class ParcelService {
    private final ParcelRepository parcelRepository;

    public void memo(ParcelReq req) {
        Parcel parcel = parcelRepository.findById(req.getParcelNo()).orElseThrow(() -> new NoSuchElementException("없는 번호"));
        if (!parcel.getMemberId().equals(req.getMemberId())) {
            throw new AccessDeniedException("본인의 것이 아니다");
        }
        parcel.setMemo(req.getMemo());
        parcelRepository.save(parcel);
    }

    public void memoOf(Long parcelNo, Long memberId, String memo) {
        Parcel parcel = parcelRepository.findById(parcelNo).orElseThrow();
        if (!Objects.equals(parcel.getMemberId(), memberId)) throw new AccessDeniedException("본인의 것이 아니다");
        parcel.setMemo(memo);
        parcelRepository.save(parcel);
    }
}
"""}

FASTAPI = {"requirements.txt": "fastapi==0.110\nsqlalchemy==2.0\n", "main.py": """from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session
from deps import get_db, get_current_user
from models import Ticket, User

app = FastAPI(dependencies=[Depends(get_current_user)])


@app.delete("/tickets/{ticket_id}/sent")
def remove_sent(ticket_id: int, user_id: int, db: Session = Depends(get_db)):
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if ticket.user_id != user_id:
        raise HTTPException(status_code=403, detail="not yours")
    db.delete(ticket)
    db.commit()


@app.delete("/tickets/{ticket_id}/mine")
def remove_mine(ticket_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if ticket.user_id != user.id:
        raise HTTPException(status_code=403, detail="not yours")
    db.delete(ticket)
    db.commit()
""", "models.py": "class Ticket(Base):\n    __tablename__ = 'tickets'\n    id = Column(Integer, primary_key=True)\n    user_id = Column(Integer)\n\n\nclass User(Base):\n    __tablename__ = 'users'\n    id = Column(Integer, primary_key=True)\n",
           "deps.py": """from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
import jwt
oauth2 = OAuth2PasswordBearer(tokenUrl="token")


def get_db():
    yield SessionLocal()


def get_current_user(token: str = Depends(oauth2)):
    try:
        return jwt.decode(token, SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)
"""}

LARAVEL = {"composer.json": '{"require":{"laravel/framework":"^11.0"}}\n', "routes/api.php": """<?php
use App\\Http\\Controllers\\VisitController;
use Illuminate\\Support\\Facades\\Route;
Route::middleware('auth:sanctum')->group(function () {
    Route::put('/visits/{id}/sent', [VisitController::class, 'sent']);
    Route::put('/visits/{id}/mine', [VisitController::class, 'mine']);
});
""", "app/Http/Controllers/VisitController.php": """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Visit;
use Illuminate\\Http\\Request;
class VisitController extends Controller
{
    public function sent(Request $request, $id)
    {
        $visit = Visit::findOrFail($id);
        if ($visit->member_id !== $request->input('member_id')) {
            abort(403);
        }
        $visit->update(['note' => $request->input('note')]);
        return $visit;
    }

    public function mine(Request $request, $id)
    {
        $visit = Visit::findOrFail($id);
        if ($visit->member_id !== $request->user()->id) {
            abort(403);
        }
        $visit->update(['note' => $request->input('note')]);
        return $visit;
    }
}
""", "app/Models/Visit.php": "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\nclass Visit extends Model { protected $fillable = ['note']; }\n"}

GIN = {"go.mod": "module shop\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgorm.io/gorm v1.25.0\n)\n", "main.go": """package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Locker struct {
	ID     int64
	UserID int64
	Memo   string
}

type LockerReq struct {
	ID     int64  `json:"id"`
	UserID int64  `json:"user_id"`
	Memo   string `json:"memo"`
}

var db *gorm.DB

func main() {
	r := gin.Default()
	g := r.Group("/lockers", AuthRequired())
	g.POST("/sent", editSent)
	g.POST("/mine", editMine)
	r.Run()
}

func AuthRequired() gin.HandlerFunc {
	return func(c *gin.Context) {
		uid, err := parseToken(c.GetHeader("Authorization"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("user_id", uid)
		c.Next()
	}
}

func editSent(c *gin.Context) {
	var req LockerReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.AbortWithStatus(400)
		return
	}
	var locker Locker
	db.First(&locker, req.ID)
	if locker.UserID != req.UserID {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	db.Model(&locker).Update("memo", req.Memo)
	c.JSON(200, locker)
}

func editMine(c *gin.Context) {
	var req LockerReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.AbortWithStatus(400)
		return
	}
	uid := c.GetInt64("user_id")
	var locker Locker
	db.First(&locker, req.ID)
	if locker.UserID != uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	db.Model(&locker).Update("memo", req.Memo)
	c.JSON(200, locker)
}
"""}

ASPNET = {"Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n', "Controllers/NotesController.cs": """using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
namespace Shop.Controllers;

public class NoteReq { public int UserId { get; set; } public string Text { get; set; } }

[ApiController]
[Authorize]
[Route("notes")]
public class NotesController : ControllerBase
{
    private readonly ShopDb _db;
    public NotesController(ShopDb db) { _db = db; }

    [HttpPut("{id}/sent")]
    public async Task<IActionResult> Sent(int id, [FromBody] NoteReq dto)
    {
        var note = await _db.Notes.FindAsync(id);
        if (note.UserId != dto.UserId) return Forbid();
        note.Text = dto.Text;
        await _db.SaveChangesAsync();
        return Ok(note);
    }

    [HttpPut("{id}/mine")]
    public async Task<IActionResult> Mine(int id, [FromBody] NoteReq dto)
    {
        var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier));
        var note = await _db.Notes.FindAsync(id);
        if (note.UserId != userId) return Forbid();
        note.Text = dto.Text;
        await _db.SaveChangesAsync();
        return Ok(note);
    }
}
"""}

# ---------------------------------------------------------------- 서버가 채우거나 확인한 값
MIDDLE = {"package.json": '{"name":"mid","dependencies":{"express":"4","mongoose":"8","jsonwebtoken":"9"}}\n', "visit.js": "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('Visit', new mongoose.Schema({ userId: String, memo: String }));\n",
          "auth.js": """const jwt = require('jsonwebtoken');
exports.fillBody = async (req, res, next) => {
  const { token } = req.headers;
  if (!token) return res.json({ success: false, message: 'login again' });
  const got = jwt.verify(token, process.env.JWT_SECRET);
  req.body.userId = got.id;
  next();
};
exports.fillReq = (req, res, next) => {
  const token = req.headers.authorization;
  if (!token) return res.status(401).end();
  const decoded = jwt.verify(token, process.env.JWT_SECRET);
  req.userId = decoded.id;
  next();
};
const fillUser = (req, res, next) => {
  const token = req.headers.authorization;
  if (!token) return res.status(401).end();
  req.user = jwt.verify(token, process.env.JWT_SECRET);
  next();
};
exports.fillUser = fillUser;
exports.sameUser = (req, res, next) => {
  fillUser(req, res, () => {
    if (req.user.id === req.params.userId) {
      next();
    } else {
      res.status(403).end();
    }
  });
};
exports.wearPlot = (req, res, next) => {
  jwt.verify(req.headers.authorization, KEY, (err, data) => {
    if (err) return res.status(401).end();
    req.plotNo = data.plotNo;
    req.pageNo = req.query.pageNo;
    next();
  });
};
exports.trimBody = (req, res, next) => {
  req.body.userId = String(req.body.userId).trim();
  next();
};
""", "app.js": """const express = require('express');
const Visit = require('./visit');
const { fillBody, fillReq, sameUser, fillUser, trimBody, wearPlot } = require('./auth');
const policy = require('@acme/policy');
const { resolveOwner } = require('@acme/owners');
const app = express();
app.use(express.json());

async function close(cmd) {
  const visit = await Visit.findById(cmd.id);
  if (visit.userId !== cmd.userId) throw new Error('forbidden');
  return Visit.findByIdAndUpdate(cmd.id, { cancelled: true });
}

app.post('/body-filled', fillBody, async (req, res) => {
  const { userId, visitId } = req.body;
  const visit = await Visit.findById(visitId);
  if (visit.userId !== userId) {
    return res.json({ success: false, message: 'Unauthorized action' });
  }
  await Visit.findByIdAndUpdate(visitId, { cancelled: true });
  res.json({ success: true });
});

app.post('/body-sent', fillUser, async (req, res) => {
  const { userId, visitId } = req.body;
  const visit = await Visit.findById(visitId);
  if (visit.userId !== userId) {
    return res.json({ success: false, message: 'Unauthorized action' });
  }
  await Visit.findByIdAndUpdate(visitId, { cancelled: true });
  res.json({ success: true });
});

app.post('/req-filled/:id', fillReq, async (req, res) => {
  const visit = await Visit.findById(req.params.id);
  if (visit.userId !== req.userId) return res.status(403).json({ message: 'no' });
  await Visit.findByIdAndUpdate(req.params.id, { cancelled: true });
  res.end();
});

app.post('/users/:userId/checked/:id', sameUser, async (req, res) => {
  const { userId, id } = req.params;
  const visit = await Visit.findById(id);
  if (visit.userId !== userId) return res.status(403).json({ message: 'no' });
  await Visit.findByIdAndUpdate(id, { cancelled: true });
  res.end();
});

app.post('/users/:userId/unchecked/:id', fillUser, async (req, res) => {
  const { userId, id } = req.params;
  const visit = await Visit.findById(id);
  if (visit.userId !== userId) return res.status(403).json({ message: 'no' });
  await Visit.findByIdAndUpdate(id, { cancelled: true });
  res.end();
});

app.post('/users/:userId/other-place/:id', sameUser, async (req, res) => {
  const visit = await Visit.findById(req.params.id);
  if (visit.userId !== req.body.userId) return res.status(403).json({ message: 'no' });
  await Visit.findByIdAndUpdate(req.params.id, { cancelled: true });
  res.end();
});

app.post('/overwritten/:id', fillUser, async (req, res) => {
  req.body.userId = req.user.id;
  const { userId } = req.body;
  const visit = await Visit.findById(req.params.id);
  if (visit.userId !== userId) return res.status(403).json({ message: 'no' });
  await Visit.findByIdAndUpdate(req.params.id, { cancelled: true });
  res.end();
});

app.post('/spread-mine/:id', fillUser, async (req, res) => {
  await close({ ...req.body, id: req.params.id, userId: req.user.id });
  res.end();
});

app.post('/spread-sent/:id', fillUser, async (req, res) => {
  await close({ ...req.body, id: req.params.id });
  res.end();
});

app.get('/list-filled', fillBody, async (req, res) => {
  const { userId } = req.body;
  res.json(await Visit.find({ userId }));
});

app.post('/asked/:id', fillUser, async (req, res) => {
  await policy.authorize(req.user, 'visit', req.body.userId);
  const visit = await Visit.findById(req.params.id);
  if (visit.userId !== req.body.userId) return res.status(403).json({ message: 'no' });
  await Visit.findByIdAndUpdate(req.params.id, { cancelled: true });
  res.end();
});

app.post('/resolved/:id', fillUser, async (req, res) => {
  req.body.userId = await resolveOwner(req);
  const visit = await Visit.findById(req.params.id);
  if (visit.userId !== req.body.userId) return res.status(403).json({ message: 'no' });
  await Visit.findByIdAndUpdate(req.params.id, { cancelled: true });
  res.end();
});

app.delete('/worn/:cropNo', wearPlot, async (req, res) => {
  const { plotNo } = req;
  const cropNo = req.params.cropNo;
  if (cropNo == '') return res.status(400).end();
  await Visit.destroy({ where: { plotNo: plotNo, cropNo: cropNo } });
  res.end();
});

app.delete('/unworn/:cropNo', wearPlot, async (req, res) => {
  const { pageNo } = req;
  const cropNo = req.params.cropNo;
  await Visit.destroy({ where: { pageNo: pageNo, cropNo: cropNo } });
  res.end();
});

app.post('/trimmed/:id', fillUser, trimBody, async (req, res) => {
  const visit = await Visit.findById(req.params.id);
  if (visit.userId !== req.body.userId) return res.status(403).json({ message: 'no' });
  await Visit.findByIdAndUpdate(req.params.id, { cancelled: true });
  res.end();
});
app.listen(3000);
"""}

NOTES = {"pom.xml": SPRING["pom.xml"], "src/main/java/s/SecurityConfig.java": SPRING["src/main/java/s/SecurityConfig.java"].replace("@EnableWebSecurity", "@EnableWebSecurity\n@EnableMethodSecurity"), "src/main/java/s/NoteReq.java": """package s;
@Getter @Setter
public class NoteReq {
    private Long noteNo;
    private Long memberId;
    private String memo;
}
""", "src/main/java/s/Note.java": """package s;
@Entity
@Getter @Setter
public class Note {
    @Id private Long noteNo;
    private Long memberId;
    private String memo;
}
""", "src/main/java/s/NoteCmd.java": "package s;\npublic record NoteCmd(Long noteNo, Long memberId, String memo) {}\n", "src/main/java/s/NoteRepository.java": "package s;\npublic interface NoteRepository extends JpaRepository<Note, Long> {}\n",
         "src/main/java/s/NoteController.java": """package s;
@RestController
@RequestMapping("/notes")
@RequiredArgsConstructor
public class NoteController {
    private final NoteService noteService;

    @PostMapping("/set")
    public void set(@RequestBody NoteReq req, @AuthenticationPrincipal LoginUser user) {
        req.setMemberId(user.getId());
        noteService.memo(req);
    }

    @PostMapping("/unset")
    public void unset(@RequestBody NoteReq req, @AuthenticationPrincipal LoginUser user) {
        req.setMemo(req.getMemo().trim());
        noteService.memo(req);
    }

    @PostMapping("/cmd")
    public void cmd(@RequestBody NoteReq req, @AuthenticationPrincipal LoginUser user) { noteService.run(new NoteCmd(req.getNoteNo(), user.getId(), req.getMemo())); }

    @PostMapping("/map-mine")
    public void mapMine(@RequestParam Map<String, Object> params, HttpSession session) {
        MemberVO login = (MemberVO) session.getAttribute("loginMember");
        params.put("memberId", login.getMemberId());
        noteService.byMap(params);
    }

    @PostMapping("/map-sent")
    public void mapSent(@RequestParam Map<String, Object> params) { noteService.byMap(params); }

    @PreAuthorize("#memberId == authentication.principal.id")
    @DeleteMapping("/members/{memberId}/{noteNo}")
    public void pre(@PathVariable Long memberId, @PathVariable Long noteNo) { noteService.remove(noteNo, memberId); }

    @PreAuthorize("@noteGuard.check(#memberId)")
    @DeleteMapping("/guarded/{memberId}/{noteNo}")
    public void guarded(@PathVariable Long memberId, @PathVariable Long noteNo) { noteService.remove(noteNo, memberId); }

    @DeleteMapping("/people/{memberId}/{noteNo}")
    public void open(@PathVariable Long memberId, @PathVariable Long noteNo) { noteService.remove(noteNo, memberId); }

    @DeleteMapping("/util/{noteNo}")
    public void util(@PathVariable Long noteNo) { noteService.remove(noteNo, SecurityUtil.getCurrentMemberId()); }
}
""", "src/main/java/s/NoteListener.java": """package s;
@Component
@RequiredArgsConstructor
public class NoteListener {
    private final NoteService noteService;

    @KafkaListener(topics = "note-memo")
    public void onMemo(NoteReq req) { noteService.memo(req); }
}
""", "src/main/java/s/NoteService.java": """package s;
@Service
@RequiredArgsConstructor
public class NoteService {
    private final NoteRepository noteRepository;

    public void memo(NoteReq req) {
        Note note = noteRepository.findById(req.getNoteNo()).orElseThrow();
        if (!note.getMemberId().equals(req.getMemberId())) {
            throw new AccessDeniedException("본인의 것이 아니다");
        }
        note.setMemo(req.getMemo());
        noteRepository.save(note);
    }

    public void run(NoteCmd cmd) {
        Note note = noteRepository.findById(cmd.noteNo()).orElseThrow();
        if (!note.getMemberId().equals(cmd.memberId())) {
            throw new AccessDeniedException("본인의 것이 아니다");
        }
        note.setMemo(cmd.memo());
        noteRepository.save(note);
    }

    public void byMap(Map<String, Object> params) {
        Note note = noteRepository.findById(Long.valueOf((String) params.get("noteNo"))).orElseThrow();
        if (!note.getMemberId().equals(params.get("memberId"))) {
            throw new AccessDeniedException("본인의 것이 아니다");
        }
        noteRepository.delete(note);
    }

    public void remove(Long noteNo, Long memberId) {
        Note note = noteRepository.findById(noteNo).orElseThrow();
        if (!note.getMemberId().equals(memberId)) throw new AccessDeniedException("본인의 것이 아니다");
        noteRepository.delete(note);
    }
}
"""}

FLASK = {"requirements.txt": "flask==3.0\nflask-sqlalchemy==3.1\n", "app.py": """from functools import wraps
import jwt
from flask import Flask, request, jsonify, g, abort
from models import db, Ticket, User

app = Flask(__name__)


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('x-access-token')
        if not token:
            return jsonify({'message': 'missing'}), 401
        data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        current_user = User.query.filter_by(public_id=data['public_id']).first()
        return f(current_user, *args, **kwargs)
    return decorated


def login_g(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        data = jwt.decode(request.headers['Authorization'], app.config['SECRET_KEY'], algorithms=['HS256'])
        g.user_id = data['sub']
        return f(*args, **kwargs)
    return decorated


def drop(ticket_id, user_id):
    ticket = Ticket.query.get(ticket_id)
    if ticket.user_id != user_id:
        abort(403)
    db.session.delete(ticket)
    db.session.commit()


@app.route('/t/<int:ticket_id>/param', methods=['DELETE'])
@token_required
def by_param(current_user, ticket_id):
    drop(ticket_id, current_user.id)
    return '', 204


@app.route('/t/<int:ticket_id>/g', methods=['DELETE'])
@login_g
def by_g(ticket_id):
    drop(ticket_id, g.user_id)
    return '', 204


@app.route('/t/<int:ticket_id>/form', methods=['DELETE'])
@login_g
def by_form(ticket_id):
    drop(ticket_id, request.form['user_id'])
    return '', 204


@app.route('/t/<int:ticket_id>/data', methods=['DELETE'])
@login_g
def by_data(ticket_id):
    data = request.get_json()
    data['user_id'] = g.user_id
    drop(ticket_id, data['user_id'])
    return '', 204


@app.route('/t/<int:ticket_id>/json', methods=['DELETE'])
@login_g
def by_json(ticket_id):
    data = request.get_json()
    drop(ticket_id, data['user_id'])
    return '', 204
""", "models.py": "from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\n\n\nclass Ticket(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n    user_id = db.Column(db.Integer)\n\n\nclass User(db.Model):\n"
              "    id = db.Column(db.Integer, primary_key=True)\n    public_id = db.Column(db.String(50))\n"}

DEPENDS = {"requirements.txt": FASTAPI["requirements.txt"], "models.py": FASTAPI["models.py"], "deps.py": FASTAPI["deps.py"] + """

def same_user(user_id: int, me=Depends(get_current_user)):
    if user_id != me.id:
        raise HTTPException(status_code=403)
""", "main.py": """from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session
from deps import get_db, get_current_user, same_user
from models import Ticket

app = FastAPI()


@app.delete("/users/{user_id}/checked/{ticket_id}", dependencies=[Depends(same_user)])
def remove_checked(user_id: int, ticket_id: int, db: Session = Depends(get_db)):
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if ticket.user_id != user_id:
        raise HTTPException(status_code=403, detail="not yours")
    db.delete(ticket)
    db.commit()


@app.delete("/users/{user_id}/unchecked/{ticket_id}", dependencies=[Depends(get_current_user)])
def remove_unchecked(user_id: int, ticket_id: int, db: Session = Depends(get_db)):
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id).first()
    if ticket.user_id != user_id:
        raise HTTPException(status_code=403, detail="not yours")
    db.delete(ticket)
    db.commit()
"""}

MERGED = {"composer.json": LARAVEL["composer.json"], "app/Models/Visit.php": LARAVEL["app/Models/Visit.php"], "routes/api.php": """<?php
use App\\Http\\Controllers\\VisitController;
use App\\Http\\Middleware\\PutMember;
use Illuminate\\Support\\Facades\\Route;
Route::middleware(['auth:sanctum', PutMember::class])->put('/filled/{id}', [VisitController::class, 'filled']);
Route::middleware('auth:sanctum')->put('/merged/{id}', [VisitController::class, 'merged']);
""", "app/Http/Middleware/PutMember.php": """<?php
namespace App\\Http\\Middleware;
use Closure;
use Illuminate\\Http\\Request;
class PutMember
{
    public function handle(Request $request, Closure $next)
    {
        $request->merge(['member_id' => $request->user()->id]);
        return $next($request);
    }
}
""", "app/Http/Controllers/VisitController.php": """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Visit;
use Illuminate\\Http\\Request;
class VisitController extends Controller
{
    public function filled(Request $request, $id)
    {
        $visit = Visit::findOrFail($id);
        if ($visit->member_id !== $request->input('member_id')) {
            abort(403);
        }
        $visit->update(['note' => $request->input('note')]);
        return $visit;
    }

    public function merged(Request $request, $id)
    {
        $request->merge(['member_id' => auth()->id()]);
        $visit = Visit::findOrFail($id);
        if ($visit->member_id !== $request->member_id) {
            abort(403);
        }
        $visit->update(['note' => $request->input('note')]);
        return $visit;
    }
}
"""}

SERVED = {"Shop.csproj": ASPNET["Shop.csproj"], "Controllers/NotesController.cs": """using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
namespace Shop.Controllers;

public class NoteReq { public int UserId { get; set; } public string Text { get; set; } }

[ApiController]
[Authorize]
[Route("notes")]
public class NotesController : ControllerBase
{
    private readonly NoteService _notes;
    public NotesController(NoteService notes) { _notes = notes; }

    [HttpPut("{id}/set")]
    public async Task<IActionResult> SetIt(int id, [FromBody] NoteReq dto)
    {
        dto.UserId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier));
        return await _notes.Edit(id, dto) ? Ok() : Forbid();
    }

    [HttpPut("{id}/unset")]
    public async Task<IActionResult> Unset(int id, [FromBody] NoteReq dto)
    {
        return await _notes.Edit(id, dto) ? Ok() : Forbid();
    }
}

public class NoteService
{
    private readonly ShopDb _db;
    public NoteService(ShopDb db) { _db = db; }

    public async Task<bool> Edit(int id, NoteReq dto)
    {
        var note = await _db.Notes.FindAsync(id);
        if (note.UserId != dto.UserId) return false;
        note.Text = dto.Text;
        await _db.SaveChangesAsync();
        return true;
    }
}
"""}

RAILS = {"Gemfile": "source 'https://rubygems.org'\ngem 'rails', '~> 7.1'\ngem 'devise'\n", "config/routes.rb": """Rails.application.routes.draw do
  put '/orders/:id/sent', to: 'orders#sent'
  put '/orders/:id/mine', to: 'orders#mine'
  put '/users/:user_id/orders/:id', to: 'orders#checked'
end
""", "app/models/order.rb": "class Order < ApplicationRecord\n  belongs_to :user\nend\n", "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n",
         "app/controllers/orders_controller.rb": """class OrdersController < ApplicationController
  before_action :only_me, only: [:checked]

  def sent
    @order = Order.find(params[:id])
    if @order.user_id != params[:user_id].to_i
      return head :forbidden
    end
    @order.update(memo: params[:memo])
    render json: @order
  end

  def mine
    @order = Order.find(params[:id])
    if @order.user_id != current_user.id
      return head :forbidden
    end
    @order.update(memo: params[:memo])
    render json: @order
  end

  def checked
    @order = Order.find(params[:id])
    if @order.user_id != params[:user_id].to_i
      return head :forbidden
    end
    @order.update(memo: params[:memo])
    render json: @order
  end

  private

  def only_me
    head :forbidden if current_user.id != params[:user_id].to_i
  end
end
"""}

BOXED = {"pom.xml": "<project><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-webmvc</artifactId></dependency></dependencies></project>",
"src/main/java/app/WebConfig.java": """package app;

import java.util.List;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Override
    public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
        resolvers.add(new CommandMapResolver());
    }
}
""",
"src/main/java/app/CommandMapResolver.java": """package app;

import java.util.Enumeration;
import javax.servlet.http.HttpServletRequest;
import org.springframework.core.MethodParameter;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;

public class CommandMapResolver implements HandlerMethodArgumentResolver {
    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        return CommandMap.class.isAssignableFrom(parameter.getParameterType());
    }

    @Override
    public Object resolveArgument(MethodParameter parameter, ModelAndViewContainer mav, NativeWebRequest web, WebDataBinderFactory binder) {
        CommandMap map = new CommandMap();
        HttpServletRequest request = (HttpServletRequest) web.getNativeRequest();
        Enumeration<String> names = request.getParameterNames();
        while (names.hasMoreElements()) {
            String key = names.nextElement();
            map.put(key, request.getParameter(key));
        }
        map.put("memberId", request.getSession().getAttribute("memberId"));
        return map;
    }
}
""",
"src/main/java/app/CommandMap.java": """package app;

import java.util.HashMap;

public class CommandMap extends HashMap<String, Object> {
}
""",
"src/main/java/app/BoardController.java": """package app;

import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import javax.servlet.http.HttpSession;

@RestController
public class BoardController {
    @Autowired
    private BoardMapper boardMapper;
    @Autowired
    private BoardService boardService;

    @PostMapping("/boards/typed")
    public String typed(@RequestBody Member user) {
        Board board = boardMapper.selectBoard(user.getBoardNo());
        if (!board.getUserId().equals(user.getUserId())) {
            throw new IllegalStateException("not yours");
        }
        boardMapper.deleteBoard(user.getBoardNo());
        return "ok";
    }

    @PostMapping("/boards/session")
    public String session(@RequestBody Member form, HttpSession session) {
        Member logged = (Member) session.getAttribute("logged");
        Board board = boardMapper.selectBoard(form.getBoardNo());
        if (!board.getUserId().equals(logged.getUserId())) {
            throw new IllegalStateException("not yours");
        }
        boardMapper.deleteBoard(form.getBoardNo());
        return "ok";
    }

    @PostMapping("/boards/handed")
    public String handed(@RequestBody Member form, HttpSession session) {
        Member logged = (Member) session.getAttribute("logged");
        form.setUserId(logged.getUserId());
        boardService.remove(form);
        return "ok";
    }

    @PostMapping("/boards/given")
    public String given(@RequestBody Member form) {
        boardService.remove(form);
        return "ok";
    }

    @PostMapping("/boards/list")
    public Object list(@RequestBody Member form) {
        return boardService.list(form);
    }

    @PostMapping("/boards/mine")
    public Object mine(@RequestBody Member form) {
        return boardMapper.selectMine(form.getUserId());
    }

    @PostMapping("/boards/boxed")
    public String boxed(CommandMap map) {
        Board board = boardMapper.selectBoard(map.get("boardNo"));
        if (!board.getMemberId().equals(map.get("memberId"))) {
            throw new IllegalStateException("not yours");
        }
        boardMapper.deleteBoard(map.get("boardNo"));
        return "ok";
    }

    @PostMapping("/boards/plain")
    public String plain(@RequestBody Map<String, Object> map) {
        Board board = boardMapper.selectBoard(map.get("boardNo"));
        if (!board.getUserId().equals(map.get("userId"))) {
            throw new IllegalStateException("not yours");
        }
        boardMapper.deleteBoard(map.get("boardNo"));
        return "ok";
    }
}
""",
"src/main/java/app/BoardMapper.java": """package app;

import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Select;

@Mapper
public interface BoardMapper {
    @Select("SELECT * FROM board WHERE board_no = #{boardNo}")
    Board selectBoard(Object boardNo);

    @Delete("DELETE FROM board WHERE board_no = #{boardNo}")
    int deleteBoard(Object boardNo);

    @Select("SELECT * FROM board WHERE user_id = #{userId}")
    java.util.List<Board> selectMine(String userId);
}
""",
"src/main/java/app/BoardService.java": """package app;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class BoardService {
    @Autowired
    private BoardMapper boardMapper;

    public Object list(Member request) {
        return boardMapper.selectMine(request.getUserId());
    }

    public void remove(Member form) {
        Board board = boardMapper.selectBoard(form.getBoardNo());
        if (!board.getUserId().equals(form.getUserId())) {
            throw new IllegalStateException("not yours");
        }
        boardMapper.deleteBoard(form.getBoardNo());
    }
}
""",
"src/main/java/app/Member.java": """package app;

public class Member {
    private Long boardNo;
    private String userId;

    public Long getBoardNo() { return boardNo; }
    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }
}
""",
"src/main/java/app/Board.java": """package app;

public class Board {
    private Long boardNo;
    private Long memberId;
    private Long userId;

    public Long getBoardNo() { return boardNo; }
    public Long getMemberId() { return memberId; }
    public Long getUserId() { return userId; }
}
"""}

SRC = {"boxed": BOXED, "nest": NEST, "exp": EXPRESS, "spring": SPRING, "fast": FASTAPI, "laravel": LARAVEL, "gin": GIN, "aspnet": ASPNET, "rails": RAILS, "mid": MIDDLE, "notes": NOTES, "flask": FLASK, "depends": DEPENDS, "merged": MERGED, "served": SERVED}
FILLED = {
    ("mid", "POST", "/body-filled"): "확인", ("mid", "POST", "/body-sent"): "보낸값", ("mid", "POST", "/req-filled/:id"): "확인", ("mid", "POST", "/users/:userId/checked/:id"): "확인", ("mid", "POST", "/users/:userId/unchecked/:id"): "보낸값",
    ("mid", "POST", "/users/:userId/other-place/:id"): "보낸값", ("mid", "POST", "/overwritten/:id"): "확인", ("mid", "POST", "/spread-mine/:id"): "확인", ("mid", "POST", "/spread-sent/:id"): "보낸값", ("mid", "GET", "/list-filled"): "확인",
    ("mid", "POST", "/trimmed/:id"): "보낸값", ("mid", "POST", "/asked/:id"): "확인", ("mid", "POST", "/resolved/:id"): "확인", ("mid", "DELETE", "/worn/:cropNo"): "확인", ("mid", "DELETE", "/unworn/:cropNo"): "번호만",
    ("notes", "POST", "/notes/set"): "확인", ("notes", "POST", "/notes/unset"): "보낸값", ("notes", "POST", "/notes/cmd"): "확인", ("notes", "POST", "/notes/map-mine"): "확인", ("notes", "POST", "/notes/map-sent"): "보낸값",
    ("notes", "DELETE", "/notes/members/{memberId}/{noteNo}"): "확인", ("notes", "DELETE", "/notes/guarded/{memberId}/{noteNo}"): "확인", ("notes", "DELETE", "/notes/people/{memberId}/{noteNo}"): "보낸값", ("notes", "DELETE", "/notes/util/{noteNo}"): "확인",
    ("notes", "MQ", "topic:note-memo"): "확인",
    ("flask", "DELETE", "/t/<int:ticket_id>/param"): "확인", ("flask", "DELETE", "/t/<int:ticket_id>/g"): "확인", ("flask", "DELETE", "/t/<int:ticket_id>/form"): "보낸값", ("flask", "DELETE", "/t/<int:ticket_id>/data"): "확인",
    ("flask", "DELETE", "/t/<int:ticket_id>/json"): "보낸값", ("depends", "DELETE", "/users/{user_id}/checked/{ticket_id}"): "확인", ("depends", "DELETE", "/users/{user_id}/unchecked/{ticket_id}"): "보낸값",
    ("merged", "PUT", "/api/filled/{id}"): "확인", ("merged", "PUT", "/api/merged/{id}"): "확인", ("served", "PUT", "/notes/{id}/set"): "확인", ("served", "PUT", "/notes/{id}/unset"): "보낸값",
    ("boxed", "POST", "/boards/boxed"): "확인", ("boxed", "POST", "/boards/plain"): "보낸값",
    ("boxed", "POST", "/boards/typed"): "보낸값", ("boxed", "POST", "/boards/session"): "확인", ("boxed", "POST", "/boards/handed"): "확인", ("boxed", "POST", "/boards/given"): "보낸값", ("boxed", "POST", "/boards/mine"): "번호만", ("boxed", "POST", "/boards/list"): "번호만",
    ("rails", "PUT", "/orders/{id}/sent"): "보낸값", ("rails", "PUT", "/orders/{id}/mine"): "확인", ("rails", "PUT", "/users/{user_id}/orders/{id}"): "확인",
}
WANT = {
    ("nest", "PATCH", "/memos/:id/sent"): "보낸값", ("nest", "PATCH", "/memos/:id/mine"): "확인", ("nest", "POST", "/memos/:id/close"): "보낸값", ("nest", "POST", "/memos/:id/reopen"): "확인",
    ("nest", "GET", "/memos/list"): "번호만", ("nest", "GET", "/memos/list-mine"): "확인", ("nest", "DELETE", "/memos/:id/forced"): "확인", ("nest", "DELETE", "/memos/users/:userId/:id"): "확인",
    ("nest", "POST", "/memos/:id/by-token"): "확인", ("nest", "POST", "/memos/:id/scoped"): "확인", ("nest", "POST", "/memos/:id/share"): "확인",
    ("exp", "PUT", "/cards/:id/sent"): "보낸값", ("exp", "PUT", "/cards/:id/mine"): "확인", ("exp", "DELETE", "/cards/:id"): "보낸값",
    ("spring", "POST", "/parcels/sent"): "보낸값", ("spring", "POST", "/parcels/mine"): "확인", ("spring", "POST", "/parcels/filled"): "확인", ("spring", "DELETE", "/parcels/{parcelNo}"): "보낸값",
    ("fast", "DELETE", "/tickets/{ticket_id}/sent"): "보낸값", ("fast", "DELETE", "/tickets/{ticket_id}/mine"): "확인",
    ("laravel", "PUT", "/api/visits/{id}/sent"): "보낸값", ("laravel", "PUT", "/api/visits/{id}/mine"): "확인",
    ("gin", "POST", "/lockers/sent"): "보낸값", ("gin", "POST", "/lockers/mine"): "확인",
    ("aspnet", "PUT", "/notes/{id}/sent"): "보낸값", ("aspnet", "PUT", "/notes/{id}/mine"): "확인",
    **FILLED,
}


# getUserId() 를 누구에게 묻는가: 로그인한 사람을 아는 것 · 기록이나 요청
MINE = ("return getUserId();", "this.getUserId()", "SecurityUtils.getUserId()", "user.getUserId()", "loginUser.getUserId()", "getLoginUser().getUserId()", "((LoginUser) auth.getPrincipal()).getUserId()", "jwtUtil.getUserId(token)", "chat.getUserId(req)",
        "$this->getUserId()", "$session->getUserId()", "Auth::getUserId()", "User.GetUserId()", "_userContext.GetUserId()", "userInfo.getUserId()", "getUser().getUserId()", "if (!getUserId().equals(x))", "ctx.getUserId()", "decodedUser.getUserId()")
THEIRS = ("order.getUserId()", "dto.getUserId()", 'board.getUserId().equals(map.get("userId"))', "$order->getUserId()", "$post?->getUserId()", "order?.getUserId()", "mapper.selectById(id).getUserId()", "service.getUser(id).getUserId()", "in.GetUserId()",
          "orders.get(0).getUserId()", "userProfile.getUserId()", "store.getUserId()", "comments.stream().map(c -> c.getUserId())")


def main() -> int:
    td = tmpdir.make("ca_whose_")
    for repo, files in SRC.items():
        for name, text in files.items():
            p = td / "src" / repo / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
    bad = [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만"))]
    got = {}
    for f in ("candidates", "candidates_low", "authz_inventory"):
        for c in json.loads((td / "out" / f"{f}.json").read_text(encoding="utf-8")):
            if c.get("type") == "AUTHZ":
                got[(c["repo"], c["entry"]["method"], c["entry"]["path"])] = c
    bad += [f"로그인한 사람의 값인데 놓쳤다: {t}" for t in MINE if not principal_at(t)] + [f"로그인한 사람의 값이 아니다: {t}" for t in THEIRS if principal_at(t)]
    ok = 0
    for at, want in WANT.items():
        c = got.get(at)
        if c is None:
            bad.append(f"{at}: 진입점이 없다. 같은 저장소의 것: {[k[1:] for k in got if k[0] == at[0]]}")
            continue
        n, sent, bare = c["facts"], [f for f in c["flags"] if "요청이 보낸다" in f], any("(IDOR 후보)" in f for f in c["flags"])
        have = "보낸값" if sent and not n["owner_compares"] and not n["role_checks"] else "번호만" if bare and not sent and not n["owner_compares"] else "확인" if not sent and not bare and (n["owner_compares"] or n["principal_uses"]) else "?"
        if have != want:
            bad.append(f"{at}: {want} 이어야 하는데 {have} (주인 {n['owner_compares']} 역할 {n['role_checks']}) {c['flags']}\n      " + "\n      ".join(f"{e['kind']} {e['detail'][:60]} {e['line']} {e['code'][:90]}" for e in c["evidence"] if e["kind"] in ("owner", "authz", "feigned", "principal")))
        else:
            ok += 1
    print("\n".join(["실패:", *bad]) if bad else f"통과: 이름만 주인 확인인 것과 정말 확인인 것 {ok}가지")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
