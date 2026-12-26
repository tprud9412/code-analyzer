"""확인과 변경 사이에 다른 요청이 끼어들 수 있는 자리(RACE)와 막아 둔 자리(CALM). 표시는 함수의 줄에 있다"""
SRC = {
    # 쿠폰 · 지갑 · 환불의 기본 꼴
    "rc_js": {
        "package.json": '{"dependencies": {"express": "4", "sequelize": "6"}}\n',
        "app.js": r"""const express = require("express");
const { Coupon, Wallet, Entry, User, Stock, Reward, sequelize } = require("./models");
const redis = require("./redis");
const app = express();
app.use(require("./auth").requireLogin);

app.post("/coupon/use", async (req, res) => { // RACE js_coupon_increment
  const c = await Coupon.findOne({ where: { code: req.body.code } });
  if (!c || c.used >= c.maxUses) return res.status(400).end();
  await User.increment({ points: c.points }, { where: { id: req.user.id } });
  await c.increment("used");
  res.end();
});

app.post("/coupon/flag", async (req, res) => { // RACE js_coupon_flag
  const c = await Coupon.findOne({ where: { code: req.body.code, userId: req.user.id } });
  if (c.usedAt) return res.status(400).end();
  c.usedAt = new Date();
  await c.save();
  await Reward.create({ userId: req.user.id, amount: c.amount });
  res.end();
});

app.post("/event/join", async (req, res) => { // RACE js_event_once
  const had = await Entry.findOne({ where: { userId: req.user.id, eventId: req.body.eventId } });
  if (had) return res.status(409).end();
  await Entry.create({ userId: req.user.id, eventId: req.body.eventId });
  await User.increment({ points: 100 }, { where: { id: req.user.id } });
  res.end();
});

app.post("/withdraw", async (req, res) => { // RACE js_withdraw
  const w = await Wallet.findOne({ where: { userId: req.user.id } });
  const amount = Number(req.body.amount);
  if (!(amount > 0) || w.balance < amount) return res.status(400).end();
  w.balance -= amount;
  await w.save();
  res.end();
});

app.post("/withdraw/tx", async (req, res) => { // RACE js_withdraw_plain_tx
  await sequelize.transaction(async (t) => {
    const w = await Wallet.findOne({ where: { userId: req.user.id }, transaction: t });
    const amount = Number(req.body.amount);
    if (!(amount > 0) || w.balance < amount) throw new Error("no");
    await w.update({ balance: w.balance - amount }, { transaction: t });
  });
  res.end();
});

app.post("/withdraw/lock", async (req, res) => { // CALM js_withdraw_lock
  await sequelize.transaction(async (t) => {
    const w = await Wallet.findOne({ where: { userId: req.user.id }, transaction: t, lock: t.LOCK.UPDATE });
    const amount = Number(req.body.amount);
    if (!(amount > 0) || w.balance < amount) throw new Error("no");
    await w.update({ balance: w.balance - amount }, { transaction: t });
  });
  res.end();
});

app.post("/withdraw/cond", async (req, res) => { // CALM js_withdraw_conditional
  const amount = Number(req.body.amount);
  if (!(amount > 0)) return res.status(400).end();
  const [n] = await sequelize.query("UPDATE wallets SET balance = balance - ? WHERE user_id = ? AND balance >= ?", { replacements: [amount, req.user.id, amount] });
  if (n === 0) return res.status(400).end();
  await Reward.create({ userId: req.user.id, amount });
  res.end();
});

app.post("/coupon/claim", async (req, res) => { // CALM js_coupon_claim_first
  const [n] = await Coupon.update({ usedAt: new Date() }, { where: { code: req.body.code, userId: req.user.id, usedAt: null } });
  if (!n) return res.status(400).end();
  await User.increment({ points: 100 }, { where: { id: req.user.id } });
  res.end();
});

app.post("/coupon/redis", async (req, res) => { // CALM js_redis_lock
  const got = await redis.set("coupon:" + req.user.id, "1", "NX", "EX", 10);
  if (!got) return res.status(429).end();
  const c = await Coupon.findOne({ where: { code: req.body.code, userId: req.user.id } });
  if (c.usedAt) return res.status(400).end();
  c.usedAt = new Date();
  await c.save();
  await Reward.create({ userId: req.user.id, amount: c.amount });
  res.end();
});

app.post("/profile", async (req, res) => { // CALM js_plain_update
  const u = await User.findOne({ where: { id: req.user.id } });
  if (!u) return res.status(404).end();
  u.nick = String(req.body.nick);
  await u.save();
  res.end();
});

app.get("/list", async (req, res) => { // CALM js_read_only
  const rows = await Coupon.findAll({ where: { userId: req.user.id } });
  if (rows.length > 100) return res.status(400).end();
  res.json(rows);
});
app.listen(3000);
""",
        "models.js": r"""const { Sequelize, DataTypes } = require("sequelize");
const sequelize = new Sequelize(process.env.DB);
const Coupon = sequelize.define("Coupon", { code: DataTypes.STRING, used: DataTypes.INTEGER, maxUses: DataTypes.INTEGER, points: DataTypes.INTEGER, usedAt: DataTypes.DATE });
const Wallet = sequelize.define("Wallet", { userId: DataTypes.INTEGER, balance: DataTypes.INTEGER });
const Entry = sequelize.define("Entry", { userId: DataTypes.INTEGER, eventId: DataTypes.INTEGER });
const User = sequelize.define("User", { nick: DataTypes.STRING, points: DataTypes.INTEGER });
const Reward = sequelize.define("Reward", { userId: DataTypes.INTEGER, amount: DataTypes.INTEGER });
module.exports = { sequelize, Coupon, Wallet, Entry, User, Reward };
""",
    },
    "rc_uniq": {
        "package.json": '{"dependencies": {"express": "4", "@prisma/client": "5"}}\n',
        "prisma/schema.prisma": r"""model Entry {
  id      Int @id
  userId  Int
  eventId Int
  @@unique([userId, eventId])
}
model Vote {
  id     Int @id
  userId Int
  postId Int
}
""",
        "app.ts": r"""import express from "express";
import { PrismaClient } from "@prisma/client";
import { requireLogin } from "./auth";
const prisma = new PrismaClient();
const app = express();
app.use(requireLogin);

app.post("/event/join", async (req: any, res) => { // CALM ts_unique_index
  const had = await prisma.entry.findFirst({ where: { userId: req.user.id, eventId: Number(req.body.eventId) } });
  if (had) return res.status(409).end();
  await prisma.entry.create({ data: { userId: req.user.id, eventId: Number(req.body.eventId) } });
  await prisma.user.update({ where: { id: req.user.id }, data: { points: { increment: 100 } } });
  res.end();
});

app.post("/vote", async (req: any, res) => { // RACE ts_vote_no_index
  const had = await prisma.vote.findFirst({ where: { userId: req.user.id, postId: Number(req.body.postId) } });
  if (had) return res.status(409).end();
  await prisma.vote.create({ data: { userId: req.user.id, postId: Number(req.body.postId) } });
  await prisma.post.update({ where: { id: Number(req.body.postId) }, data: { votes: { increment: 1 } } });
  res.end();
});

app.post("/buy", async (req: any, res) => { // RACE ts_stock
  const item = await prisma.item.findUnique({ where: { id: Number(req.body.id) } });
  if (!item || item.stock < 1) return res.status(400).end();
  await prisma.item.update({ where: { id: item.id }, data: { stock: item.stock - 1 } });
  await prisma.order.create({ data: { userId: req.user.id, itemId: item.id } });
  res.end();
});

app.post("/buy/safe", async (req: any, res) => { // CALM ts_stock_conditional
  const got = await prisma.item.updateMany({ where: { id: Number(req.body.id), stock: { gte: 1 } }, data: { stock: { decrement: 1 } } });
  if (got.count === 0) return res.status(400).end();
  await prisma.order.create({ data: { userId: req.user.id, itemId: Number(req.body.id) } });
  res.end();
});
app.listen(3000);
""",
    },
    "rc_py": {
        "requirements.txt": 'django\n',
        "manage.py": '',
        "shop/models.py": r"""from django.db import models


class Coupon(models.Model):
    code = models.CharField(max_length=20)
    used = models.IntegerField(default=0)
    max_uses = models.IntegerField(default=1)
    points = models.IntegerField()


class Wallet(models.Model):
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    balance = models.IntegerField()


class Entry(models.Model):
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    event = models.IntegerField()


class Seat(models.Model):
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    event = models.IntegerField()

    class Meta:
        unique_together = [("user", "event")]
""",
        "shop/views.py": r"""from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import F
from django.http import HttpResponse

from .models import Coupon, Entry, Seat, Wallet


@login_required
def coupon(request):  # RACE py_coupon
    c = Coupon.objects.get(code=request.POST["code"])
    if c.used >= c.max_uses:
        return HttpResponse(status=400)
    c.used += 1
    c.save()
    Wallet.objects.filter(user=request.user).update(balance=F("balance") + c.points)
    return HttpResponse("ok")


@login_required
def join(request):  # RACE py_event_once
    if Entry.objects.filter(user=request.user, event=request.POST["event"]).exists():
        return HttpResponse(status=409)
    Entry.objects.create(user=request.user, event=request.POST["event"])
    Wallet.objects.filter(user=request.user).update(balance=F("balance") + 100)
    return HttpResponse("ok")


@login_required
def seat(request):  # CALM py_unique_together
    if Seat.objects.filter(user=request.user, event=request.POST["event"]).exists():
        return HttpResponse(status=409)
    Seat.objects.create(user=request.user, event=request.POST["event"])
    return HttpResponse("ok")


@login_required
@transaction.atomic
def withdraw(request):  # RACE py_withdraw_atomic_only
    w = Wallet.objects.get(user=request.user)
    amount = int(request.POST["amount"])
    if amount <= 0 or w.balance < amount:
        return HttpResponse(status=400)
    w.balance -= amount
    w.save()
    return HttpResponse("ok")


@login_required
@transaction.atomic
def withdraw_locked(request):  # CALM py_select_for_update
    w = Wallet.objects.select_for_update().get(user=request.user)
    amount = int(request.POST["amount"])
    if amount <= 0 or w.balance < amount:
        return HttpResponse(status=400)
    w.balance -= amount
    w.save()
    return HttpResponse("ok")


@login_required
def withdraw_if(request):  # CALM py_conditional_update
    amount = int(request.POST["amount"])
    if amount <= 0:
        return HttpResponse(status=400)
    n = Wallet.objects.filter(user=request.user, balance__gte=amount).update(balance=F("balance") - amount)
    if not n:
        return HttpResponse(status=400)
    return HttpResponse("ok")


@login_required
def withdraw_f(request):  # RACE py_check_then_f
    amount = int(request.POST["amount"])
    w = Wallet.objects.get(user=request.user)
    if amount <= 0 or w.balance < amount:
        return HttpResponse(status=400)
    Wallet.objects.filter(user=request.user).update(balance=F("balance") - amount)
    return HttpResponse("ok")
""",
        "shop/urls.py": r"""from django.urls import path

from . import views

urlpatterns = [path("coupon", views.coupon), path("join", views.join), path("seat", views.seat), path("withdraw", views.withdraw), path("withdraw_locked", views.withdraw_locked),
               path("withdraw_if", views.withdraw_if), path("withdraw_f", views.withdraw_f)]
""",
    },
    "rc_java": {
        "pom.xml": '<project><artifactId>rc</artifactId></project>\n',
        "src/main/java/a/CouponController.java": r"""package a;

import java.security.Principal;
import org.springframework.web.bind.annotation.*;

@RestController
public class CouponController {
    private final CouponService service;

    public CouponController(CouponService service) { this.service = service; }

    @PostMapping("/coupon")
    public String use(@RequestParam String code, Principal me) { service.use(code, me.getName()); return "ok"; }

    @PostMapping("/coupon/lock")
    public String useLocked(@RequestParam String code, Principal me) { service.useLocked(code, me.getName()); return "ok"; }

    @PostMapping("/event")
    public String join(@RequestParam Long eventId, Principal me) { service.join(eventId, me.getName()); return "ok"; }

    @PostMapping("/withdraw")
    public String withdraw(@RequestParam long amount, Principal me) { service.withdraw(amount, me.getName()); return "ok"; }

    @PostMapping("/withdraw/cond")
    public String withdrawIf(@RequestParam long amount, Principal me) { service.withdrawIf(amount, me.getName()); return "ok"; }
}
""",
        "src/main/java/a/CouponService.java": r"""package a;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CouponService {
    private final CouponRepository coupons;
    private final EntryRepository entries;
    private final WalletRepository wallets;

    public CouponService(CouponRepository coupons, EntryRepository entries, WalletRepository wallets) {
        this.coupons = coupons;
        this.entries = entries;
        this.wallets = wallets;
    }

    @Transactional
    public void use(String code, String user) { // RACE java_coupon_tx
        Coupon c = coupons.findByCode(code).orElseThrow();
        if (c.getUsed() >= c.getMaxUses()) {
            throw new IllegalStateException("used up");
        }
        c.setUsed(c.getUsed() + 1);
        coupons.save(c);
        wallets.addPoints(user, c.getPoints());
    }

    @Transactional
    public void useLocked(String code, String user) { // CALM java_coupon_locked
        Coupon c = coupons.findByCodeForUpdate(code).orElseThrow();
        if (c.getUsed() >= c.getMaxUses()) {
            throw new IllegalStateException("used up");
        }
        c.setUsed(c.getUsed() + 1);
        coupons.save(c);
        wallets.addPoints(user, c.getPoints());
    }

    @Transactional
    public void join(Long eventId, String user) { // RACE java_event_once
        if (entries.existsByEventIdAndUserName(eventId, user)) {
            throw new IllegalStateException("already");
        }
        entries.save(new Entry(eventId, user));
        wallets.addPoints(user, 100);
    }

    @Transactional
    public void withdraw(long amount, String user) { // RACE java_withdraw
        Wallet w = wallets.findByUserName(user);
        if (amount <= 0 || w.getBalance() < amount) {
            throw new IllegalArgumentException("no");
        }
        w.setBalance(w.getBalance() - amount);
    }

    @Transactional
    public void withdrawIf(long amount, String user) { // CALM java_conditional_query
        if (amount <= 0) {
            throw new IllegalArgumentException("no");
        }
        int n = wallets.take(user, amount);
        if (n == 0) {
            throw new IllegalArgumentException("no");
        }
    }
}
""",
        "src/main/java/a/CouponRepository.java": r"""package a;

import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.*;

public interface CouponRepository extends JpaRepository<Coupon, Long> {
    Optional<Coupon> findByCode(String code);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from Coupon c where c.code = :code")
    Optional<Coupon> findByCodeForUpdate(String code);
}
""",
        "src/main/java/a/WalletRepository.java": r"""package a;

import org.springframework.data.jpa.repository.*;

public interface WalletRepository extends JpaRepository<Wallet, Long> {
    Wallet findByUserName(String userName);

    @Modifying
    @Query("update Wallet w set w.balance = w.balance - :amount where w.userName = :user and w.balance >= :amount")
    int take(String user, long amount);

    @Modifying
    @Query("update Wallet w set w.points = w.points + :points where w.userName = :user")
    void addPoints(String user, int points);
}
""",
        "src/main/java/a/EntryRepository.java": r"""package a;

import org.springframework.data.jpa.repository.JpaRepository;

public interface EntryRepository extends JpaRepository<Entry, Long> {
    boolean existsByEventIdAndUserName(Long eventId, String userName);
}
""",
        "src/main/java/a/Entry.java": r"""package a;

import jakarta.persistence.*;

@Entity
public class Entry {
    @Id @GeneratedValue private Long id;
    private Long eventId;
    private String userName;

    public Entry(Long eventId, String userName) { this.eventId = eventId; this.userName = userName; }
}
""",
        "src/main/java/a/Coupon.java": r"""package a;

import jakarta.persistence.*;

@Entity
public class Coupon {
    @Id @GeneratedValue private Long id;
    private String code;
    private int used;
    private int maxUses;
    private int points;
    public int getUsed() { return used; }
    public void setUsed(int used) { this.used = used; }
    public int getMaxUses() { return maxUses; }
    public int getPoints() { return points; }
}
""",
        "src/main/java/a/Wallet.java": r"""package a;

import jakarta.persistence.*;

@Entity
public class Wallet {
    @Id @GeneratedValue private Long id;
    private String userName;
    private long balance;
    private long points;
    public long getBalance() { return balance; }
    public void setBalance(long balance) { this.balance = balance; }
}
""",
    },
    "rc_php": {
        "composer.json": '{"require": {"laravel/framework": "^11.0"}}\n',
        "routes/web.php": r"""<?php
use App\Http\Controllers\CouponController;
use Illuminate\Support\Facades\Route;

Route::middleware('auth')->group(function () {
    Route::post('/coupon', [CouponController::class, 'use']);
    Route::post('/refund/{service}', [CouponController::class, 'refund']);
    Route::post('/join', [CouponController::class, 'join']);
    Route::post('/withdraw', [CouponController::class, 'withdraw']);
    Route::post('/withdraw_lock', [CouponController::class, 'withdrawLock']);
    Route::post('/take', [CouponController::class, 'take']);
    Route::post('/cache', [CouponController::class, 'cached']);
});
""",
        "app/Models/Service.php": r"""<?php
namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Service extends Model
{
    protected $fillable = ['status'];
}
""",
        "app/Models/Wallet.php": r"""<?php
namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Wallet extends Model
{
}
""",
        "app/Http/Controllers/CouponController.php": r"""<?php

namespace App\Http\Controllers;

use App\Models\Coupon;
use App\Models\Entry;
use App\Models\Service;
use App\Models\ServiceUpgrade;
use App\Models\Wallet;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

class CouponController extends Controller
{
    public function use(Request $request) // RACE php_coupon_increment
    {
        $coupon = Coupon::where('code', $request->code)->first();
        if (!$coupon || $coupon->used >= $coupon->max_uses) {
            abort(400);
        }
        Auth::user()->increment('points', $coupon->points);
        $coupon->increment('used');
        return 'ok';
    }

    public function refund(Service $service) // RACE php_refund
    {
        $this->authorize('update', $service);
        if (!$service->upgradable) {
            abort(400);
        }
        $upgrade = new ServiceUpgrade(['service_id' => $service->id]);
        $upgrade->save();
        $price = $upgrade->calculatePrice();
        if ($price->price < 0) {
            $credit = Auth::user()->credits()->first();
            $credit->increment('amount', abs($price->price));
        }
        return 'ok';
    }

    public function join(Request $request) // RACE php_event_once
    {
        if (Entry::where('user_id', Auth::id())->where('event_id', $request->event)->exists()) {
            abort(409);
        }
        Entry::create(['user_id' => Auth::id(), 'event_id' => $request->event]);
        Auth::user()->increment('points', 100);
        return 'ok';
    }

    public function withdraw(Request $request) // RACE php_withdraw
    {
        $request->validate(['amount' => 'required|integer|min:1']);
        $wallet = Wallet::where('user_id', Auth::id())->first();
        if ($wallet->balance < $request->amount) {
            abort(400);
        }
        $wallet->balance -= $request->amount;
        $wallet->save();
        return 'ok';
    }

    public function withdrawLock(Request $request) // CALM php_lock_for_update
    {
        $request->validate(['amount' => 'required|integer|min:1']);
        DB::transaction(function () use ($request) {
            $wallet = Wallet::where('user_id', Auth::id())->lockForUpdate()->first();
            if ($wallet->balance < $request->amount) {
                abort(400);
            }
            $wallet->balance -= $request->amount;
            $wallet->save();
        });
        return 'ok';
    }

    public function take(Request $request) // CALM php_conditional_update
    {
        $request->validate(['amount' => 'required|integer|min:1']);
        $n = Wallet::where('user_id', Auth::id())->where('balance', '>=', $request->amount)->decrement('balance', $request->amount);
        if (!$n) {
            abort(400);
        }
        return 'ok';
    }

    public function cached(Request $request) // RACE php_cache_lock_per_user
    {
        return Cache::lock('coupon:' . Auth::id(), 10)->block(5, function () use ($request) {
            $coupon = Coupon::where('code', $request->code)->first();
            if ($coupon->used >= $coupon->max_uses) {
                abort(400);
            }
            $coupon->increment('used');
            Auth::user()->increment('points', $coupon->points);
            return 'ok';
        });
    }
}
""",
    },
    "rc_go": {
        "go.mod": r"""module rc

go 1.22

require gorm.io/gorm v1.25.0
""",
        "main.go": r"""package main

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Wallet struct {
	ID      uint
	UserID  uint
	Balance int64
}

type Coupon struct {
	ID   uint
	Code string
	Used int
	Max  int
}

var db *gorm.DB

func withdraw(c *gin.Context) { // RACE go_withdraw
	amount, err := strconv.ParseInt(c.PostForm("amount"), 10, 64)
	if err != nil || amount <= 0 {
		c.Status(http.StatusBadRequest)
		return
	}
	var w Wallet
	db.Where("user_id = ?", c.GetUint("uid")).First(&w)
	if w.Balance < amount {
		c.Status(http.StatusBadRequest)
		return
	}
	w.Balance -= amount
	db.Save(&w)
	c.Status(200)
}

func withdrawLock(c *gin.Context) { // CALM go_withdraw_lock
	amount, err := strconv.ParseInt(c.PostForm("amount"), 10, 64)
	if err != nil || amount <= 0 {
		c.Status(http.StatusBadRequest)
		return
	}
	db.Transaction(func(tx *gorm.DB) error {
		var w Wallet
		tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_id = ?", c.GetUint("uid")).First(&w)
		if w.Balance < amount {
			return http.ErrAbortHandler
		}
		w.Balance -= amount
		return tx.Save(&w).Error
	})
	c.Status(200)
}

func coupon(c *gin.Context) { // RACE go_coupon
	var k Coupon
	db.Where("code = ?", c.PostForm("code")).First(&k)
	if k.Used >= k.Max {
		c.Status(http.StatusBadRequest)
		return
	}
	db.Model(&k).Update("used", k.Used+1)
	db.Model(&Wallet{}).Where("user_id = ?", c.GetUint("uid")).Update("balance", gorm.Expr("balance + ?", 100))
	c.Status(200)
}

func take(c *gin.Context) { // CALM go_conditional
	amount, err := strconv.ParseInt(c.PostForm("amount"), 10, 64)
	if err != nil || amount <= 0 {
		c.Status(http.StatusBadRequest)
		return
	}
	res := db.Model(&Wallet{}).Where("user_id = ? AND balance >= ?", c.GetUint("uid"), amount).Update("balance", gorm.Expr("balance - ?", amount))
	if res.RowsAffected == 0 {
		c.Status(http.StatusBadRequest)
		return
	}
	c.Status(200)
}

func main() {
	r := gin.Default()
	r.Use(needLogin)
	r.POST("/withdraw", withdraw)
	r.POST("/withdraw/lock", withdrawLock)
	r.POST("/coupon", coupon)
	r.POST("/take", take)
	r.Run()
}

func needLogin(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
	c.Set("uid", uint(1))
	c.Next()
}
""",
    },
    "rc_cs": {
        "rc.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
        "Controllers/CouponController.cs": r"""using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Authorize]
[Route("coupon")]
public class CouponController : ControllerBase
{
    private readonly AppDb _db;
    public CouponController(AppDb db) { _db = db; }

    [HttpPost("use")]
    public async Task<IActionResult> Use(string code) // RACE cs_coupon
    {
        var c = await _db.Coupons.FirstOrDefaultAsync(x => x.Code == code);
        if (c == null || c.Used >= c.MaxUses) return BadRequest();
        c.Used += 1;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("join")]
    public async Task<IActionResult> Join(int eventId) // RACE cs_event_once
    {
        var name = User.Identity.Name;
        if (await _db.Entries.AnyAsync(x => x.EventId == eventId && x.UserName == name)) return Conflict();
        _db.Entries.Add(new Entry { EventId = eventId, UserName = name });
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("take")]
    public async Task<IActionResult> Take(long amount) // CALM cs_execute_update
    {
        if (amount <= 0) return BadRequest();
        var name = User.Identity.Name;
        var n = await _db.Wallets.Where(w => w.UserName == name && w.Balance >= amount).ExecuteUpdateAsync(s => s.SetProperty(w => w.Balance, w => w.Balance - amount));
        if (n == 0) return BadRequest();
        return Ok();
    }
}
""",
    },
    "rc_rb": {
        "Gemfile": "gem 'rails'\n",
        "config/routes.rb": r"""Rails.application.routes.draw do
  post '/coupon', to: 'coupons#use'
  post '/coupon/lock', to: 'coupons#use_locked'
  post '/join', to: 'coupons#join'
end
""",
        "app/controllers/coupons_controller.rb": r"""class CouponsController < ApplicationController
  before_action :authenticate_user!

  def use # RACE rb_coupon
    coupon = Coupon.find_by!(code: params[:code])
    return head(:bad_request) if coupon.used >= coupon.max_uses
    coupon.update!(used: coupon.used + 1)
    current_user.increment!(:points, coupon.points)
    head :ok
  end

  def use_locked # CALM rb_with_lock
    coupon = Coupon.find_by!(code: params[:code])
    coupon.with_lock do
      return head(:bad_request) if coupon.used >= coupon.max_uses
      coupon.update!(used: coupon.used + 1)
      current_user.increment!(:points, coupon.points)
    end
    head :ok
  end

  def join # RACE rb_event_once
    return head(:conflict) if Entry.exists?(user_id: current_user.id, event_id: params[:event_id])
    Entry.create!(user_id: current_user.id, event_id: params[:event_id])
    current_user.increment!(:points, 100)
    head :ok
  end
end
""",
    },
    # 언어와 ORM 마다의 잠금 · 상대 갱신 · 유일 조건
    "rd_js": {
        "package.json": '{"dependencies": {"express": "4", "mongoose": "8", "mysql2": "3"}}\n',
        "models.js": r"""const mongoose = require("mongoose");
const couponSchema = new mongoose.Schema({ code: { type: String, unique: true }, usedCount: Number, maxUses: Number, amount: Number });
const walletSchema = new mongoose.Schema({ user: String, balance: Number });
const reviewSchema = new mongoose.Schema({ text: String, likedBy: [String], likesCount: Number });
const stampSchema = new mongoose.Schema({ user: String, event: String });
stampSchema.index({ user: 1, event: 1 }, { unique: true });
const checkinSchema = new mongoose.Schema({ user: String, day: String });
const userSchema = new mongoose.Schema({ email: String, password: String, nickname: String, status: String, point: Number });
module.exports = {
  Coupon: mongoose.model("Coupon", couponSchema), Wallet: mongoose.model("Wallet", walletSchema), Review: mongoose.model("Review", reviewSchema),
  Stamp: mongoose.model("Stamp", stampSchema), Checkin: mongoose.model("Checkin", checkinSchema), User: mongoose.model("User", userSchema),
};
""",
        "app.js": r"""const express = require("express");
const mysql = require("mysql2/promise");
const mongoose = require("mongoose");
const { requireLogin, adminOnly } = require("./auth");
const { Coupon, Wallet, Review, Stamp, Checkin, User } = require("./models");
const pool = mysql.createPool({});
const app = express();
app.use(express.json());
app.use(requireLogin);
const coupons = new Map();

app.post("/coupon/apply", async (req, res) => { // RACE m_inc
  const coupon = await Coupon.findOne({ code: req.body.code });
  if (!coupon || coupon.usedCount >= coupon.maxUses) return res.status(400).end();
  await Coupon.updateOne({ _id: coupon._id }, { $inc: { usedCount: 1 } });
  await Wallet.updateOne({ user: req.user.id }, { $inc: { balance: coupon.amount } });
  res.end();
});

app.post("/coupon/apply2", async (req, res) => { // CALM m_inc_cond
  const r = await Coupon.updateOne({ code: req.body.code, usedCount: { $lt: 100 } }, { $inc: { usedCount: 1 } });
  if (r.modifiedCount === 0) return res.status(400).end();
  await Wallet.updateOne({ user: req.user.id }, { $inc: { balance: 1000 } });
  res.end();
});

app.post("/coupon/apply3", async (req, res) => { // CALM m_find_and_update
  const coupon = await Coupon.findOneAndUpdate({ code: req.body.code, usedCount: { $lt: 100 } }, { $inc: { usedCount: 1 } });
  if (!coupon) return res.status(400).end();
  await Wallet.updateOne({ user: req.user.id }, { $inc: { balance: coupon.amount } });
  res.end();
});

app.post("/review/like", async (req, res) => { // RACE m_like
  const review = await Review.findById(req.body.id);
  if (review.likedBy.includes(req.user.email)) return res.status(403).end();
  await Review.updateOne({ _id: req.body.id }, { $inc: { likesCount: 1 } });
  review.likedBy.push(req.user.email);
  await review.save();
  res.end();
});

app.post("/review/like2", async (req, res) => { // CALM m_like_cond
  const r = await Review.updateOne({ _id: req.body.id, likedBy: { $ne: req.user.email } }, { $inc: { likesCount: 1 }, $push: { likedBy: req.user.email } });
  res.json(r);
});

app.post("/withdraw", async (req, res) => { // RACE sql_withdraw
  const conn = await pool.getConnection();
  const [rows] = await conn.query("SELECT balance FROM wallets WHERE user_id = ?", [req.user.id]);
  if (rows[0].balance < req.body.amount) return res.status(400).end();
  await conn.query("UPDATE wallets SET balance = balance - ? WHERE user_id = ?", [req.body.amount, req.user.id]);
  await conn.query("INSERT INTO withdrawals (user_id, amount) VALUES (?, ?)", [req.user.id, req.body.amount]);
  res.end();
});

app.post("/withdraw2", async (req, res) => { // CALM sql_withdraw_lock
  const conn = await pool.getConnection();
  await conn.beginTransaction();
  const [rows] = await conn.query("SELECT balance FROM wallets WHERE user_id = ? FOR UPDATE", [req.user.id]);
  if (rows[0].balance < req.body.amount) { await conn.rollback(); return res.status(400).end(); }
  await conn.query("UPDATE wallets SET balance = balance - ? WHERE user_id = ?", [req.body.amount, req.user.id]);
  await conn.commit();
  res.end();
});

app.post("/withdraw3", async (req, res) => { // CALM sql_withdraw_cond
  const [r] = await pool.query("UPDATE wallets SET balance = balance - ? WHERE user_id = ? AND balance >= ?", [req.body.amount, req.user.id, req.body.amount]);
  if (r.affectedRows === 0) return res.status(400).end();
  await pool.query("INSERT INTO withdrawals (user_id, amount) VALUES (?, ?)", [req.user.id, req.body.amount]);
  res.end();
});

app.post("/attendance", async (req, res) => { // RACE sql_attendance
  const [rows] = await pool.query("SELECT id FROM attendance WHERE user_id = ? AND day = CURDATE()", [req.user.id]);
  if (rows.length > 0) return res.status(409).end();
  await pool.query("INSERT INTO attendance (user_id, day) VALUES (?, CURDATE())", [req.user.id]);
  await pool.query("UPDATE users SET point = point + 100 WHERE id = ?", [req.user.id]);
  res.end();
});

app.post("/stamp", async (req, res) => { // CALM m_unique_index
  const had = await Stamp.findOne({ user: req.user.id, event: req.body.event });
  if (had) return res.status(409).end();
  await Stamp.create({ user: req.user.id, event: req.body.event });
  await User.updateOne({ _id: req.user.id }, { $inc: { point: 100 } });
  res.end();
});

app.post("/checkin", async (req, res) => { // RACE m_checkin
  const today = new Date().toISOString().slice(0, 10);
  const had = await Checkin.exists({ user: req.user.id, day: today });
  if (had) return res.status(409).end();
  const row = new Checkin({ user: req.user.id, day: today });
  await row.save();
  await User.updateOne({ _id: req.user.id }, { $inc: { point: 10 } });
  res.end();
});

app.post("/register", async (req, res) => { // CALM m_register
  const had = await User.findOne({ email: req.body.email });
  if (had) return res.status(409).end();
  await User.create({ email: req.body.email, password: hash(req.body.password), point: 0 });
  res.end();
});

app.post("/profile", async (req, res) => { // CALM m_profile
  const user = await User.findById(req.user.id);
  if (!user || user.status === "blocked") return res.status(404).end();
  user.nickname = req.body.nickname;
  user.status = "active";
  await user.save();
  res.end();
});

app.post("/admin/coupon", adminOnly, async (req, res) => { // CALM m_admin_coupon
  const had = await Coupon.findOne({ code: req.body.code });
  if (had) return res.status(409).end();
  await Coupon.create({ code: req.body.code, maxUses: 10 });
  res.end();
});

app.post("/memory", (req, res) => { // CALM m_memory
  const c = coupons.get(req.body.code);
  if (c.used >= c.max) return res.status(400).end();
  c.used += 1;
  req.user.balance += c.amount;
  res.end();
});

app.post("/coupon/session", async (req, res) => { // CALM m_transaction
  const session = await mongoose.startSession();
  await session.withTransaction(async () => {
    const coupon = await Coupon.findOne({ code: req.body.code }).session(session);
    if (coupon.usedCount >= coupon.maxUses) throw new Error("sold out");
    coupon.usedCount += 1;
    await coupon.save({ session });
  });
  res.end();
});
""",
    },
    "rd_nest": {
        "package.json": '{"dependencies": {"@nestjs/core": "10", "@nestjs/common": "10", "typeorm": "0.3", "@nestjs/typeorm": "10"}}\n',
        "src/entities.ts": r"""import { Entity, PrimaryGeneratedColumn, Column, Unique } from "typeorm";

@Entity()
export class Coupon {
  @PrimaryGeneratedColumn() id: number;
  @Column() issuedCount: number;
  @Column() totalCount: number;
}

@Entity()
export class UserCoupon {
  @PrimaryGeneratedColumn() id: number;
  @Column() userId: number;
  @Column() couponId: number;
}

@Entity()
export class EventEntry {
  @PrimaryGeneratedColumn() id: number;
  @Column() userId: number;
  @Column() eventId: number;
}

@Entity()
@Unique(["userId", "eventId"])
export class Stamp {
  @PrimaryGeneratedColumn() id: number;
  @Column() userId: number;
  @Column() eventId: number;
}
""",
        "src/coupon.service.ts": r"""import { Injectable, BadRequestException, ConflictException } from "@nestjs/common";
import { InjectRepository } from "@nestjs/typeorm";
import { Repository, DataSource } from "typeorm";
import { Coupon, UserCoupon, EventEntry, Stamp } from "./entities";
import { User } from "./user.entity";

@Injectable()
export class CouponService {
  constructor(
    @InjectRepository(Coupon) private readonly coupons: Repository<Coupon>,
    @InjectRepository(UserCoupon) private readonly issued: Repository<UserCoupon>,
    @InjectRepository(EventEntry) private readonly entries: Repository<EventEntry>,
    @InjectRepository(Stamp) private readonly stamps: Repository<Stamp>,
    @InjectRepository(User) private readonly users: Repository<User>,
    private readonly dataSource: DataSource,
  ) {}

  async issue(userId: number, couponId: number) { // RACE ty_issue
    const coupon = await this.coupons.findOneBy({ id: couponId });
    if (coupon.issuedCount >= coupon.totalCount) throw new BadRequestException("sold out");
    coupon.issuedCount += 1;
    await this.coupons.save(coupon);
    await this.issued.save(this.issued.create({ userId, couponId }));
  }

  async issueLocked(userId: number, couponId: number) { // CALM ty_issue_locked
    await this.dataSource.transaction(async (em) => {
      const coupon = await em.findOne(Coupon, { where: { id: couponId }, lock: { mode: "pessimistic_write" } });
      if (coupon.issuedCount >= coupon.totalCount) throw new BadRequestException("sold out");
      coupon.issuedCount += 1;
      await em.save(coupon);
    });
  }

  async issueTx(userId: number, couponId: number) { // RACE ty_issue_tx
    await this.dataSource.transaction(async (em) => {
      const coupon = await em.findOne(Coupon, { where: { id: couponId } });
      if (coupon.issuedCount >= coupon.totalCount) throw new BadRequestException("sold out");
      await em.increment(Coupon, { id: couponId }, "issuedCount", 1);
    });
  }

  async issueQb(userId: number, couponId: number) { // CALM ty_issue_qb
    const r = await this.coupons.createQueryBuilder().update(Coupon).set({ issuedCount: () => "issuedCount + 1" }).where("id = :id AND issuedCount < totalCount", { id: couponId }).execute();
    if (!r.affected) throw new BadRequestException("sold out");
    await this.issued.insert({ userId, couponId });
  }

  async join(userId: number, eventId: number) { // RACE ty_join
    const exists = await this.entries.exist({ where: { userId, eventId } });
    if (exists) throw new ConflictException();
    await this.entries.save({ userId, eventId });
    await this.users.increment({ id: userId }, "point", 100);
  }

  async stamp(userId: number, eventId: number) { // CALM ty_stamp_unique
    const exists = await this.stamps.findOne({ where: { userId, eventId } });
    if (exists) throw new ConflictException();
    await this.stamps.save({ userId, eventId });
    await this.users.increment({ id: userId }, "point", 100);
  }

  async stampEarly(userId: number, eventId: number) { // RACE ty_stamp_early
    const exists = await this.stamps.findOne({ where: { userId, eventId } });
    if (exists) throw new ConflictException();
    await this.users.increment({ id: userId }, "point", 100);
    await this.stamps.save({ userId, eventId });
  }
}
""",
        "src/user.entity.ts": r"""import { Entity, PrimaryGeneratedColumn, Column } from "typeorm";

@Entity()
export class User {
  @PrimaryGeneratedColumn() id: number;
  @Column() point: number;
}
""",
        "src/coupon.controller.ts": r"""import { Controller, Post, Body, Req, UseGuards } from "@nestjs/common";
import { AuthGuard } from "@nestjs/passport";
import { CouponService } from "./coupon.service";

@Controller("coupons")
@UseGuards(AuthGuard("jwt"))
export class CouponController {
  constructor(private readonly service: CouponService) {}

  @Post("issue") issue(@Req() req, @Body("couponId") id: number) { return this.service.issue(req.user.id, id); }
  @Post("issue-locked") issueLocked(@Req() req, @Body("couponId") id: number) { return this.service.issueLocked(req.user.id, id); }
  @Post("issue-tx") issueTx(@Req() req, @Body("couponId") id: number) { return this.service.issueTx(req.user.id, id); }
  @Post("issue-qb") issueQb(@Req() req, @Body("couponId") id: number) { return this.service.issueQb(req.user.id, id); }
  @Post("join") join(@Req() req, @Body("eventId") id: number) { return this.service.join(req.user.id, id); }
  @Post("stamp") stamp(@Req() req, @Body("eventId") id: number) { return this.service.stamp(req.user.id, id); }
  @Post("stamp-early") stampEarly(@Req() req, @Body("eventId") id: number) { return this.service.stampEarly(req.user.id, id); }
}
""",
    },
    "rd_next": {
        "package.json": '{"dependencies": {"next": "15", "drizzle-orm": "0.30", "@supabase/supabase-js": "2", "@prisma/client": "5"}}\n',
        "db/schema.ts": r"""import { pgTable, serial, integer, text } from "drizzle-orm/pg-core";

export const coupons = pgTable("coupons", {
  id: serial("id").primaryKey(),
  code: text("code").unique(),
  usedCount: integer("used_count"),
  maxUses: integer("max_uses"),
});
""",
        "app/api/redeem/route.ts": r"""import { eq } from "drizzle-orm";
import { db } from "@/db";
import { coupons, users } from "@/db/schema";
import { auth } from "@/auth";

export async function POST(req: Request) { // RACE dz_coupon
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const { code } = await req.json();
  const [coupon] = await db.select().from(coupons).where(eq(coupons.code, code)).limit(1);
  if (!coupon || coupon.usedCount >= coupon.maxUses) return new Response(null, { status: 400 });
  await db.update(coupons).set({ usedCount: coupon.usedCount + 1 }).where(eq(coupons.id, coupon.id));
  return Response.json({ ok: true });
}
""",
        "app/api/redeem-safe/route.ts": r"""import { and, eq, lt, sql } from "drizzle-orm";
import { db } from "@/db";
import { coupons, users } from "@/db/schema";
import { auth } from "@/auth";

export async function POST(req: Request) { // CALM dz_coupon_cond
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const { code } = await req.json();
  const rows = await db.update(coupons).set({ usedCount: sql`${coupons.usedCount} + 1` }).where(and(eq(coupons.code, code), lt(coupons.usedCount, coupons.maxUses))).returning();
  if (rows.length === 0) return new Response(null, { status: 400 });
  await db.update(users).set({ point: sql`${users.point} + 100` }).where(eq(users.id, session.user.id));
  return Response.json({ ok: true });
}
""",
        "app/api/gift/route.ts": r"""import { createClient } from "@/utils/supabase/server";

export async function POST(req: Request) { // RACE sb_gift
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response(null, { status: 401 });
  const { code } = await req.json();
  const { data: gift } = await supabase.from("gift_cards").select("*").eq("code", code).single();
  if (!gift || gift.redeemed) return new Response(null, { status: 400 });
  await supabase.from("gift_cards").update({ redeemed: true }).eq("id", gift.id);
  await supabase.from("wallets").update({ balance: gift.amount }).eq("user_id", user.id);
  return Response.json({ ok: true });
}
""",
        "app/api/gift-safe/route.ts": r"""import { createClient } from "@/utils/supabase/server";

export async function POST(req: Request) { // CALM sb_gift_cond
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response(null, { status: 401 });
  const { code } = await req.json();
  const { data: gift } = await supabase.from("gift_cards").update({ redeemed: true }).eq("code", code).eq("redeemed", false).select().single();
  if (!gift) return new Response(null, { status: 400 });
  await supabase.rpc("add_balance", { uid: user.id, amount: gift.amount });
  return Response.json({ ok: true });
}
""",
        "app/api/pay/route.ts": r"""import { prisma } from "@/lib/prisma";
import { auth } from "@/auth";

export async function POST(req: Request) { // RACE pr_tx
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const { amount } = await req.json();
  await prisma.$transaction(async (tx) => {
    const wallet = await tx.wallet.findUnique({ where: { userId: session.user.id } });
    if (wallet.balance < amount) throw new Error("insufficient");
    await tx.wallet.update({ where: { userId: session.user.id }, data: { balance: wallet.balance - amount } });
    await tx.payment.create({ data: { userId: session.user.id, amount } });
  });
  return Response.json({ ok: true });
}
""",
        "app/api/pay-after/route.ts": r"""import { prisma } from "@/lib/prisma";
import { auth } from "@/auth";

export async function POST(req: Request) { // CALM pr_after
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const { amount } = await req.json();
  await prisma.$transaction(async (tx) => {
    const wallet = await tx.wallet.update({ where: { userId: session.user.id }, data: { balance: { decrement: amount } } });
    if (wallet.balance < 0) throw new Error("insufficient");
    await tx.payment.create({ data: { userId: session.user.id, amount } });
  });
  return Response.json({ ok: true });
}
""",
        "app/api/pay-lock/route.ts": r"""import { prisma } from "@/lib/prisma";
import { auth } from "@/auth";

export async function POST(req: Request) { // CALM pr_raw_lock
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const { amount } = await req.json();
  await prisma.$transaction(async (tx) => {
    const [w] = await tx.$queryRaw`SELECT balance FROM wallet WHERE user_id = ${session.user.id} FOR UPDATE`;
    if (w.balance < amount) throw new Error("insufficient");
    await tx.wallet.update({ where: { userId: session.user.id }, data: { balance: { decrement: amount } } });
  });
  return Response.json({ ok: true });
}
""",
        "app/api/pay-serial/route.ts": r"""import { prisma } from "@/lib/prisma";
import { Prisma } from "@prisma/client";
import { auth } from "@/auth";

export async function POST(req: Request) { // CALM pr_serializable
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const { amount } = await req.json();
  await prisma.$transaction(async (tx) => {
    const wallet = await tx.wallet.findUnique({ where: { userId: session.user.id } });
    if (wallet.balance < amount) throw new Error("insufficient");
    await tx.wallet.update({ where: { userId: session.user.id }, data: { balance: wallet.balance - amount } });
  }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
  return Response.json({ ok: true });
}
""",
    },
    "rd_flask": {
        "requirements.txt": r"""flask
flask-sqlalchemy
flask-login
psycopg2
redis
""",
        "models.py": r"""from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()


class Coupon(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String, unique=True)
    used_at = db.Column(db.DateTime)
    amount = db.Column(db.Integer)


class Wallet(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    balance = db.Column(db.Integer)


class Entry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer)
    event_id = db.Column(db.Integer)


class Stamp(db.Model):
    __table_args__ = (db.UniqueConstraint("user_id", "event_id"),)
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer)
    event_id = db.Column(db.Integer)
""",
        "app.py": r"""from datetime import datetime
import psycopg2
import redis
from flask import Flask, abort, request
from flask_login import current_user, login_required
from sqlalchemy import func, update
from models import db, Coupon, Wallet, Entry, Stamp

app = Flask(__name__)
r = redis.Redis()


@app.post("/coupon")
@login_required
def use_coupon():  # RACE sa_coupon
    coupon = Coupon.query.filter_by(code=request.json["code"]).first()
    if coupon is None or coupon.used_at is not None:
        abort(400)
    coupon.used_at = datetime.utcnow()
    current_user.point += coupon.amount
    db.session.commit()
    return "ok"


@app.post("/coupon/locked")
@login_required
def use_coupon_locked():  # CALM sa_coupon_locked
    coupon = Coupon.query.filter_by(code=request.json["code"]).with_for_update().first()
    if coupon is None or coupon.used_at is not None:
        abort(400)
    coupon.used_at = datetime.utcnow()
    current_user.point += coupon.amount
    db.session.commit()
    return "ok"


@app.post("/coupon/where")
@login_required
def use_coupon_where():  # CALM sa_update_where
    got = db.session.execute(update(Coupon).where(Coupon.code == request.json["code"], Coupon.used_at.is_(None)).values(used_at=func.now()))
    if got.rowcount == 0:
        abort(400)
    current_user.point += 100
    db.session.commit()
    return "ok"


@app.post("/withdraw")
@login_required
def withdraw():  # RACE sa_withdraw
    amount = int(request.json["amount"])
    wallet = db.session.get(Wallet, current_user.id)
    if amount <= 0 or wallet.balance < amount:
        abort(400)
    wallet.balance = wallet.balance - amount
    db.session.commit()
    return "ok"


@app.post("/join/<int:event_id>")
@login_required
def join(event_id):  # RACE sa_join
    if Entry.query.filter_by(user_id=current_user.id, event_id=event_id).first():
        return "dup", 409
    db.session.add(Entry(user_id=current_user.id, event_id=event_id))
    db.session.commit()
    return "ok"


@app.post("/stamp/<int:event_id>")
@login_required
def stamp(event_id):  # CALM sa_stamp_unique
    if Stamp.query.filter_by(user_id=current_user.id, event_id=event_id).first():
        return "dup", 409
    db.session.add(Stamp(user_id=current_user.id, event_id=event_id))
    db.session.commit()
    return "ok"


@app.post("/gift")
@login_required
def gift():  # RACE pg_gift
    conn = psycopg2.connect("")
    cur = conn.cursor()
    cur.execute("SELECT used FROM gift_cards WHERE code = %s", (request.json["code"],))
    row = cur.fetchone()
    if row is None or row[0]:
        abort(400)
    cur.execute("UPDATE gift_cards SET used = TRUE WHERE code = %s", (request.json["code"],))
    cur.execute("UPDATE wallets SET balance = balance + %s WHERE user_id = %s", (1000, current_user.id))
    conn.commit()
    return "ok"


@app.post("/gift/cond")
@login_required
def gift_cond():  # CALM pg_gift_cond
    conn = psycopg2.connect("")
    cur = conn.cursor()
    cur.execute("UPDATE gift_cards SET used = TRUE WHERE code = %s AND used = FALSE RETURNING amount", (request.json["code"],))
    row = cur.fetchone()
    if row is None:
        abort(400)
    cur.execute("UPDATE wallets SET balance = balance + %s WHERE user_id = %s", (row[0], current_user.id))
    conn.commit()
    return "ok"


@app.post("/gift/redis")
@login_required
def gift_redis():  # CALM redis_nx
    code = request.json["code"]
    if not r.set("gift:" + code, 1, nx=True, ex=10):
        abort(409)
    conn = psycopg2.connect("")
    cur = conn.cursor()
    cur.execute("SELECT used FROM gift_cards WHERE code = %s", (code,))
    row = cur.fetchone()
    if row is None or row[0]:
        abort(400)
    cur.execute("UPDATE gift_cards SET used = TRUE WHERE code = %s", (code,))
    conn.commit()
    return "ok"


@app.post("/gift/on-conflict")
@login_required
def gift_conflict():  # CALM pg_on_conflict
    conn = psycopg2.connect("")
    cur = conn.cursor()
    cur.execute("SELECT 1 FROM claims WHERE user_id = %s", (current_user.id,))
    if cur.fetchone():
        abort(409)
    cur.execute("INSERT INTO claims (user_id) VALUES (%s) ON CONFLICT DO NOTHING RETURNING id", (current_user.id,))
    if cur.fetchone() is None:
        abort(409)
    cur.execute("UPDATE wallets SET balance = balance + 100 WHERE user_id = %s", (current_user.id,))
    conn.commit()
    return "ok"
""",
    },
    "rd_dj": {
        "manage.py": 'import django\n',
        "requirements.txt": 'django\n',
        "shop/models.py": r"""from django.contrib.auth.models import User
from django.db import models


class Course(models.Model):
    capacity = models.IntegerField()


class Enrollment(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    course = models.ForeignKey(Course, on_delete=models.CASCADE, related_name="enrollments")


class Order(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    status = models.CharField(max_length=10)
    total = models.IntegerField()


class Wallet(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    balance = models.IntegerField()


class Attendance(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    day = models.DateField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "day"], name="one_a_day")]


class Vote(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    post_id = models.IntegerField()
""",
        "shop/views.py": r"""from datetime import date
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, transaction
from django.db.models import F
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from .models import Attendance, Course, Enrollment, Order, Vote, Wallet


@login_required
def attend(request):  # CALM dj_get_or_create
    obj, made = Attendance.objects.get_or_create(user=request.user, day=date.today())
    if not made:
        return HttpResponse(status=409)
    Wallet.objects.filter(user=request.user).update(balance=F("balance") + 10)
    return HttpResponse("ok")


@login_required
def enroll(request, pk):  # RACE dj_capacity
    course = get_object_or_404(Course, pk=pk)
    if course.enrollments.count() >= course.capacity:
        return HttpResponse(status=400)
    Enrollment.objects.create(user=request.user, course=course)
    return HttpResponse("ok")


@login_required
@transaction.atomic
def refund(request, pk):  # RACE dj_refund
    order = get_object_or_404(Order, pk=pk, user=request.user)
    if order.status != "paid":
        return HttpResponse(status=400)
    order.status = "refunded"
    order.save()
    wallet = Wallet.objects.get(user=request.user)
    wallet.balance += order.total
    wallet.save()
    return HttpResponse("ok")


@login_required
def refund_cond(request, pk):  # CALM dj_refund_cond
    n = Order.objects.filter(pk=pk, user=request.user, status="paid").update(status="refunded")
    if not n:
        return HttpResponse(status=400)
    Wallet.objects.filter(user=request.user).update(balance=F("balance") + 100)
    return HttpResponse("ok")


@login_required
@transaction.atomic
def refund_lock(request, pk):  # CALM dj_refund_lock
    order = Order.objects.select_for_update().get(pk=pk, user=request.user)
    if order.status != "paid":
        return HttpResponse(status=400)
    order.status = "refunded"
    order.save()
    Wallet.objects.filter(user=request.user).update(balance=F("balance") + order.total)
    return HttpResponse("ok")


@login_required
def vote(request, pk):  # CALM dj_integrity
    if Vote.objects.filter(user=request.user, post_id=pk).exists():
        return HttpResponse(status=409)
    try:
        Vote.objects.create(user=request.user, post_id=pk)
    except IntegrityError:
        return HttpResponse(status=409)
    return HttpResponse("ok")


@login_required
def ship(request, pk):  # CALM dj_ship
    order = get_object_or_404(Order, pk=pk, user=request.user)
    if order.status != "paid":
        return HttpResponse(status=400)
    order.status = "address_changed"
    order.save()
    return HttpResponse("ok")
""",
        "shop/urls.py": r"""from django.urls import path
from . import views

urlpatterns = [
    path("attend", views.attend), path("enroll/<int:pk>", views.enroll), path("refund/<int:pk>", views.refund), path("refund2/<int:pk>", views.refund_cond),
    path("refund3/<int:pk>", views.refund_lock), path("vote/<int:pk>", views.vote), path("ship/<int:pk>", views.ship),
]
""",
    },
    "rd_java": {
        "pom.xml": '<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><artifactId>mybatis-spring</artifactId></dependency></dependencies></project>\n',
        "src/main/java/a/PointMapper.java": r"""package a;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface PointMapper {
    int selectBalance(long userId);
    int selectBalanceForUpdate(long userId);
    int selectBalanceHold(long userId);
    int minusBalance(long userId, int amount);
    int minusBalanceIfEnough(long userId, int amount);
    int insertHistory(long userId, int amount);
    int selectApplyCnt(EventVO vo);
    int insertApply(EventVO vo);
    int updatePoint(EventVO vo);
}
""",
        "src/main/resources/mapper/PointMapper.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="a.PointMapper">
  <select id="selectBalance" resultType="int">SELECT balance FROM point_wallet WHERE user_id = #{userId}</select>
  <select id="selectBalanceForUpdate" resultType="int">SELECT balance FROM point_wallet WHERE user_id = #{userId} FOR UPDATE</select>
  <select id="selectBalanceHold" resultType="int">
    SELECT balance FROM point_wallet
    WHERE user_id = #{userId}
    FOR UPDATE
  </select>
  <update id="minusBalance">UPDATE point_wallet SET balance = balance - #{amount} WHERE user_id = #{userId}</update>
  <update id="minusBalanceIfEnough">UPDATE point_wallet SET balance = balance - #{amount} WHERE user_id = #{userId} AND balance &gt;= #{amount}</update>
  <insert id="insertHistory">INSERT INTO point_history (user_id, amount) VALUES (#{userId}, #{amount})</insert>
  <select id="selectApplyCnt" resultType="int">SELECT COUNT(*) FROM event_apply WHERE event_id = #{eventId} AND user_id = #{userId}</select>
  <insert id="insertApply">INSERT INTO event_apply (event_id, user_id) VALUES (#{eventId}, #{userId})</insert>
  <update id="updatePoint">UPDATE member SET point = point + 100 WHERE user_id = #{userId}</update>
</mapper>
""",
        "src/main/java/a/EventVO.java": r"""package a;

public class EventVO {
    private long eventId;
    private long userId;
    public long getEventId() { return eventId; }
    public long getUserId() { return userId; }
    public void setEventId(long v) { eventId = v; }
    public void setUserId(long v) { userId = v; }
}
""",
        "src/main/java/a/Stock.java": r"""package a;
import jakarta.persistence.*;

@Entity
public class Stock {
    @Id private Long id;
    @Version private Long version;
    private int quantity;
    public int getQuantity() { return quantity; }
    public void setQuantity(int q) { quantity = q; }
}
""",
        "src/main/java/a/Wallet.java": r"""package a;
import jakarta.persistence.*;

@Entity
public class Wallet {
    @Id private Long id;
    private long userId;
    private int balance;
    public int getBalance() { return balance; }

    public void withdraw(int amount) {
        if (balance < amount) {
            throw new IllegalStateException("insufficient");
        }
        this.balance -= amount;
    }

    public void charge(int amount) {
        this.balance += amount;
    }
}
""",
        "src/main/java/a/Coupon.java": r"""package a;
import jakarta.persistence.*;

@Entity
public class Coupon {
    @Id private Long id;
    private String code;
    private boolean used;
    private int amount;
    public Long getId() { return id; }
    public boolean isUsed() { return used; }
    public void setUsed(boolean u) { used = u; }
    public int getAmount() { return amount; }
    public void use() { this.used = true; }
}
""",
        "src/main/java/a/StockRepository.java": r"""package a;
import org.springframework.data.jpa.repository.JpaRepository;

public interface StockRepository extends JpaRepository<Stock, Long> { }
""",
        "src/main/java/a/WalletRepository.java": r"""package a;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface WalletRepository extends JpaRepository<Wallet, Long> {
    Optional<Wallet> findByUserId(long userId);
}
""",
        "src/main/java/a/CouponRepository.java": r"""package a;
import java.util.Optional;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.*;

public interface CouponRepository extends JpaRepository<Coupon, Long> {
    Optional<Coupon> findByCode(String code);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from Coupon c where c.id = :id")
    Optional<Coupon> findHeld(Long id);
}
""",
        "src/main/java/a/PointService.java": r"""package a;
import org.redisson.api.RLock;
import org.redisson.api.RedissonClient;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class PointService {
    private final PointMapper mapper;
    private final JdbcTemplate jdbc;
    private final StockRepository stocks;
    private final WalletRepository wallets;
    private final CouponRepository coupons;
    private final RedissonClient redisson;

    public PointService(PointMapper mapper, JdbcTemplate jdbc, StockRepository stocks, WalletRepository wallets, CouponRepository coupons, RedissonClient redisson) {
        this.mapper = mapper; this.jdbc = jdbc; this.stocks = stocks; this.wallets = wallets; this.coupons = coupons; this.redisson = redisson;
    }

    @Transactional
    public void exchange(long userId, int amount) { // RACE mb_exchange
        int balance = mapper.selectBalance(userId);
        if (balance < amount) {
            throw new IllegalStateException("insufficient");
        }
        mapper.minusBalance(userId, amount);
        mapper.insertHistory(userId, amount);
    }

    @Transactional
    public void exchangeLocked(long userId, int amount) { // CALM mb_exchange_locked
        int balance = mapper.selectBalanceForUpdate(userId);
        if (balance < amount) {
            throw new IllegalStateException("insufficient");
        }
        mapper.minusBalance(userId, amount);
    }

    @Transactional
    public void exchangeHold(long userId, int amount) { // CALM mb_exchange_hold
        int balance = mapper.selectBalanceHold(userId);
        if (balance < amount) {
            throw new IllegalStateException("insufficient");
        }
        mapper.minusBalance(userId, amount);
    }

    @Transactional
    public void exchangeCond(long userId, int amount) { // CALM mb_exchange_cond
        int balance = mapper.selectBalance(userId);
        if (balance < amount) {
            throw new IllegalStateException("insufficient");
        }
        int n = mapper.minusBalanceIfEnough(userId, amount);
        if (n == 0) {
            throw new IllegalStateException("insufficient");
        }
        mapper.insertHistory(userId, amount);
    }

    public int applyEvent(EventVO vo) { // RACE egov_event
        int cnt = mapper.selectApplyCnt(vo);
        if (cnt > 0) {
            return -1;
        }
        mapper.insertApply(vo);
        mapper.updatePoint(vo);
        return 1;
    }

    public void jdbcWithdraw(long userId, int amount) { // RACE jdbc_withdraw
        Integer balance = jdbc.queryForObject("SELECT balance FROM wallet WHERE user_id = ?", Integer.class, userId);
        if (balance < amount) {
            throw new IllegalStateException("insufficient");
        }
        jdbc.update("UPDATE wallet SET balance = balance - ? WHERE user_id = ?", amount, userId);
    }

    @Transactional
    public void buy(long id) { // CALM jpa_version
        Stock s = stocks.findById(id).orElseThrow();
        if (s.getQuantity() < 1) {
            throw new IllegalStateException("sold out");
        }
        s.setQuantity(s.getQuantity() - 1);
    }

    @Transactional
    public void spend(long userId, int amount) { // RACE entity_method
        Wallet w = wallets.findByUserId(userId).orElseThrow();
        w.withdraw(amount);
    }

    @Transactional
    public void useCoupon(long userId, String code) { // RACE entity_use
        Coupon c = coupons.findByCode(code).orElseThrow();
        if (c.isUsed()) {
            throw new IllegalStateException("used");
        }
        c.use();
        wallets.findByUserId(userId).orElseThrow().charge(c.getAmount());
    }

    @Transactional
    public void useCouponLate(long userId, String code) { // RACE java_late_lock
        Coupon c = coupons.findByCode(code).orElseThrow();
        if (c.isUsed()) {
            throw new IllegalStateException("used");
        }
        Coupon held = coupons.findHeld(c.getId()).orElseThrow();
        held.setUsed(true);
        wallets.findByUserId(userId).orElseThrow().charge(held.getAmount());
    }

    @Transactional
    public void useCouponHeld(long userId, long id) { // CALM java_held_annotation
        Coupon c = coupons.findHeld(id).orElseThrow();
        if (c.isUsed()) {
            throw new IllegalStateException("used");
        }
        c.setUsed(true);
        wallets.findByUserId(userId).orElseThrow().charge(c.getAmount());
    }

    public synchronized void spendSync(long userId, int amount) { // CALM java_synchronized
        Integer balance = jdbc.queryForObject("SELECT balance FROM wallet WHERE user_id = ?", Integer.class, userId);
        if (balance < amount) {
            throw new IllegalStateException("insufficient");
        }
        jdbc.update("UPDATE wallet SET balance = balance - ? WHERE user_id = ?", amount, userId);
    }

    public void spendRedisson(long userId, int amount) { // CALM java_redisson
        RLock lock = redisson.getLock("wallet:" + userId);
        lock.lock();
        try {
            Integer balance = jdbc.queryForObject("SELECT balance FROM wallet WHERE user_id = ?", Integer.class, userId);
            if (balance < amount) {
                throw new IllegalStateException("insufficient");
            }
            jdbc.update("UPDATE wallet SET balance = balance - ? WHERE user_id = ?", amount, userId);
        } finally {
            lock.unlock();
        }
    }
}
""",
        "src/main/java/a/PointController.java": r"""package a;
import java.security.Principal;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@PreAuthorize("isAuthenticated()")
@RequestMapping("/point")
public class PointController {
    private final PointService service;
    public PointController(PointService service) { this.service = service; }

    private long me(Principal p) { return Long.parseLong(p.getName()); }

    @PostMapping("/exchange") public void a(Principal p, @RequestParam int amount) { service.exchange(me(p), amount); }
    @PostMapping("/exchange2") public void b(Principal p, @RequestParam int amount) { service.exchangeLocked(me(p), amount); }
    @PostMapping("/exchange3") public void c(Principal p, @RequestParam int amount) { service.exchangeHold(me(p), amount); }
    @PostMapping("/exchange4") public void d(Principal p, @RequestParam int amount) { service.exchangeCond(me(p), amount); }
    @PostMapping("/event") public int e(@RequestBody EventVO vo) { return service.applyEvent(vo); }
    @PostMapping("/jdbc") public void f(Principal p, @RequestParam int amount) { service.jdbcWithdraw(me(p), amount); }
    @PostMapping("/buy") public void g(@RequestParam long id) { service.buy(id); }
    @PostMapping("/spend") public void h(Principal p, @RequestParam int amount) { service.spend(me(p), amount); }
    @PostMapping("/use") public void i(Principal p, @RequestParam String code) { service.useCoupon(me(p), code); }
    @PostMapping("/use2") public void j(Principal p, @RequestParam String code) { service.useCouponLate(me(p), code); }
    @PostMapping("/use3") public void k(Principal p, @RequestParam long id) { service.useCouponHeld(me(p), id); }
    @PostMapping("/spend2") public void l(Principal p, @RequestParam int amount) { service.spendSync(me(p), amount); }
    @PostMapping("/spend3") public void m(Principal p, @RequestParam int amount) { service.spendRedisson(me(p), amount); }
}
""",
    },
    "rd_kt": {
        "build.gradle.kts": r"""plugins { kotlin("jvm") }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }
""",
        "src/main/kotlin/a/Repos.kt": r"""package a
import org.springframework.data.jpa.repository.JpaRepository

interface CouponRepository : JpaRepository<Coupon, Long> {
    fun findByCode(code: String): Coupon?
    fun findByCodeForUpdate(code: String): Coupon?
}
interface ItemRepository : JpaRepository<Item, Long>
interface UserRepository : JpaRepository<User, Long>
""",
        "src/main/kotlin/a/CouponService.kt": r"""package a
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional

@Service
class CouponService(private val coupons: CouponRepository, private val items: ItemRepository, private val users: UserRepository) {
    private val mutex = Mutex()

    @Transactional
    fun use(userId: Long, code: String) { // RACE kt_coupon
        val coupon = coupons.findByCode(code) ?: throw IllegalArgumentException()
        if (coupon.used) throw IllegalStateException("used")
        coupon.used = true
        val user = users.findById(userId).get()
        user.point += coupon.amount
    }

    @Transactional
    fun useLocked(userId: Long, code: String) { // CALM kt_coupon_locked
        val coupon = coupons.findByCodeForUpdate(code) ?: throw IllegalArgumentException()
        if (coupon.used) throw IllegalStateException("used")
        coupon.used = true
        val user = users.findById(userId).get()
        user.point += coupon.amount
    }

    fun buy(id: Long) { // RACE kt_stock
        val item = items.findById(id).orElseThrow()
        check(item.stock > 0) { "sold out" }
        item.stock -= 1
        items.save(item)
    }

    suspend fun buyMutex(id: Long) { // CALM kt_mutex
        mutex.withLock {
            val item = items.findById(id).orElseThrow()
            check(item.stock > 0) { "sold out" }
            item.stock -= 1
            items.save(item)
        }
    }
}
""",
        "src/main/kotlin/a/CouponController.kt": r"""package a
import java.security.Principal
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*

@RestController
@PreAuthorize("isAuthenticated()")
@RequestMapping("/coupon")
class CouponController(private val service: CouponService) {
    @PostMapping("/use")
    fun a(p: Principal, @RequestParam code: String) { service.use(p.name.toLong(), code) }

    @PostMapping("/use2")
    fun b(p: Principal, @RequestParam code: String) { service.useLocked(p.name.toLong(), code) }

    @PostMapping("/buy")
    fun c(@RequestParam id: Long) { service.buy(id) }

    @PostMapping("/buy2")
    suspend fun d(@RequestParam id: Long) { service.buyMutex(id) }
}
""",
    },
    "rd_php": {
        "index.php": r"""<?php
require 'db.php';
""",
        "db.php": r"""<?php
$pdo = new PDO('mysql:host=localhost;dbname=x', 'u', 'p');
$conn = mysqli_connect('localhost', 'u', 'p', 'x');
""",
        "use_coupon.php": r"""<?php // RACE pdo_coupon
session_start();
require 'db.php';
if (!isset($_SESSION['uid'])) { exit; }
$stmt = $pdo->prepare("SELECT * FROM coupons WHERE code = ?");
$stmt->execute([$_POST['code']]);
$coupon = $stmt->fetch();
if (!$coupon || $coupon['used'] == 1) { die('used'); }
$pdo->prepare("UPDATE coupons SET used = 1 WHERE id = ?")->execute([$coupon['id']]);
$pdo->prepare("UPDATE users SET point = point + ? WHERE id = ?")->execute([$coupon['amount'], $_SESSION['uid']]);
echo 'ok';
""",
        "use_coupon2.php": r"""<?php // CALM pdo_coupon_cond
session_start();
require 'db.php';
if (!isset($_SESSION['uid'])) { exit; }
$stmt = $pdo->prepare("UPDATE coupons SET used = 1 WHERE code = ? AND used = 0");
$stmt->execute([$_POST['code']]);
if ($stmt->rowCount() === 0) { die('used'); }
$pdo->prepare("UPDATE users SET point = point + 100 WHERE id = ?")->execute([$_SESSION['uid']]);
echo 'ok';
""",
        "vote.php": r"""<?php // RACE mysqli_vote
session_start();
require 'db.php';
if (!isset($_SESSION['uid'])) { exit; }
$uid = (int)$_SESSION['uid'];
$pid = (int)$_POST['pid'];
$r = mysqli_query($conn, "SELECT * FROM votes WHERE user_id = $uid AND post_id = $pid");
if (mysqli_num_rows($r) > 0) { die('already'); }
mysqli_query($conn, "INSERT INTO votes (user_id, post_id) VALUES ($uid, $pid)");
mysqli_query($conn, "UPDATE posts SET votes = votes + 1 WHERE id = $pid");
echo 'ok';
""",
        "transfer.php": r"""<?php // RACE mysqli_transfer
session_start();
require 'db.php';
if (!isset($_SESSION['uid'])) { exit; }
$uid = (int)$_SESSION['uid'];
$amount = abs((int)$_POST['amount']);
$sql = "SELECT balance FROM accounts WHERE user_id = $uid";
$row = mysqli_fetch_assoc(mysqli_query($conn, $sql));
if ($row['balance'] < $amount) {
    echo 'insufficient';
} else {
    $new = $row['balance'] - $amount;
    mysqli_query($conn, "UPDATE accounts SET balance = $new WHERE user_id = $uid");
    echo 'ok';
}
""",
    },
    "rd_lara": {
        "composer.json": '{"require": {"laravel/framework": "^11", "livewire/livewire": "^3"}}\n',
        "artisan": '<?php\n',
        "app/Models/User.php": r"""<?php
namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    public function coupons() { return $this->hasMany(Coupon::class); }
}
""",
        "app/Models/Coupon.php": r"""<?php
namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Coupon extends Model
{
    protected $guarded = [];

    public function isExhausted(): bool
    {
        return $this->used >= $this->max_uses;
    }
}
""",
        "app/Models/Entry.php": r"""<?php
namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Entry extends Model
{
    protected $guarded = [];
}
""",
        "app/Models/Stamp.php": r"""<?php
namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Stamp extends Model
{
    protected $guarded = [];
}
""",
        "database/migrations/2024_01_01_000000_create_stamps_table.php": r"""<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::create('stamps', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id');
            $table->foreignId('event_id');
            $table->unique(['user_id', 'event_id']);
        });
        Schema::create('entries', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id');
            $table->foreignId('event_id');
        });
    }
};
""",
        "app/Services/PointService.php": r"""<?php
namespace App\Services;

use App\Models\Coupon;
use App\Models\Entry;
use App\Models\Stamp;
use App\Models\User;
use Illuminate\Support\Facades\DB;

class PointService
{
    public function exchange(User $user, int $amount) // RACE lv_exchange
    {
        if ($user->points < $amount) {
            throw new \RuntimeException('insufficient');
        }
        $user->decrement('points', $amount);
        $user->coupons()->create(['amount' => $amount]);
    }

    public function exchangeLocked(User $user, int $amount) // CALM lv_exchange_locked
    {
        DB::transaction(function () use ($user, $amount) {
            $u = User::lockForUpdate()->find($user->id);
            if ($u->points < $amount) {
                throw new \RuntimeException('insufficient');
            }
            $u->decrement('points', $amount);
        });
    }

    public function exchangeLate(User $user, int $amount) // RACE lv_late_lock
    {
        if ($user->points < $amount) {
            throw new \RuntimeException('insufficient');
        }
        DB::transaction(function () use ($user, $amount) {
            $u = User::where('id', $user->id)->lockForUpdate()->first();
            $u->decrement('points', $amount);
        });
    }

    public function redeem(User $user, string $code) // RACE lv_helper_check
    {
        $coupon = Coupon::where('code', $code)->firstOrFail();
        if ($coupon->isExhausted()) {
            throw new \RuntimeException('exhausted');
        }
        $coupon->increment('used');
        $user->increment('points', 100);
    }

    public function redeemAssert(User $user, string $code) // RACE lv_assert
    {
        $coupon = Coupon::where('code', $code)->firstOrFail();
        $this->assertUsable($coupon);
        $coupon->increment('used');
        $user->increment('points', 100);
    }

    private function assertUsable(Coupon $coupon): void
    {
        if ($coupon->used >= $coupon->max_uses) {
            throw new \RuntimeException('exhausted');
        }
    }

    public function join(User $user, int $event) // RACE lv_join
    {
        if (Entry::where('user_id', $user->id)->where('event_id', $event)->exists()) {
            return false;
        }
        Entry::create(['user_id' => $user->id, 'event_id' => $event]);
        $user->increment('points', 100);
        return true;
    }

    public function stamp(User $user, int $event) // CALM lv_stamp_unique
    {
        if (Stamp::where('user_id', $user->id)->where('event_id', $event)->exists()) {
            return false;
        }
        Stamp::create(['user_id' => $user->id, 'event_id' => $event]);
        $user->increment('points', 100);
        return true;
    }

    public function once(User $user, int $event) // RACE lv_first_no_unique
    {
        $entry = Entry::firstOrCreate(['user_id' => $user->id, 'event_id' => $event]);
        if (!$entry->wasRecentlyCreated) {
            return false;
        }
        $user->increment('points', 100);
        return true;
    }

    public function stampOnce(User $user, int $event) // CALM lv_first_or_create
    {
        $entry = Stamp::firstOrCreate(['user_id' => $user->id, 'event_id' => $event]);
        if (!$entry->wasRecentlyCreated) {
            return false;
        }
        $user->increment('points', 100);
        return true;
    }
}
""",
        "app/Http/Controllers/PointController.php": r"""<?php
namespace App\Http\Controllers;

use App\Services\PointService;
use Illuminate\Http\Request;

class PointController extends Controller
{
    public function __construct(private PointService $service) {}

    public function a(Request $r) { $this->service->exchange($r->user(), (int) $r->amount); }
    public function b(Request $r) { $this->service->exchangeLocked($r->user(), (int) $r->amount); }
    public function c(Request $r) { $this->service->exchangeLate($r->user(), (int) $r->amount); }
    public function d(Request $r) { $this->service->redeem($r->user(), $r->code); }
    public function e(Request $r) { $this->service->redeemAssert($r->user(), $r->code); }
    public function f(Request $r) { $this->service->join($r->user(), (int) $r->event); }
    public function g(Request $r) { $this->service->stamp($r->user(), (int) $r->event); }
    public function h(Request $r) { $this->service->once($r->user(), (int) $r->event); }
    public function i(Request $r) { $this->service->stampOnce($r->user(), (int) $r->event); }
}
""",
        "app/Livewire/CouponBox.php": r"""<?php
namespace App\Livewire;

use App\Models\Coupon;
use Livewire\Component;

class CouponBox extends Component
{
    public Coupon $coupon;

    public function apply() // RACE lw_apply
    {
        if ($this->coupon->used >= $this->coupon->max_uses) {
            return;
        }
        $this->coupon->increment('used');
        auth()->user()->increment('points', 100);
    }

    public function render() { return view('livewire.coupon-box'); }
}
""",
        "routes/web.php": r"""<?php
use App\Http\Controllers\PointController;
use App\Livewire\CouponBox;
use Illuminate\Support\Facades\Route;

Route::middleware('auth')->group(function () {
    Route::post('/point/exchange', [PointController::class, 'a']);
    Route::post('/point/exchange2', [PointController::class, 'b']);
    Route::post('/point/exchange3', [PointController::class, 'c']);
    Route::post('/coupon/redeem', [PointController::class, 'd']);
    Route::post('/coupon/redeem2', [PointController::class, 'e']);
    Route::post('/event/join', [PointController::class, 'f']);
    Route::post('/event/stamp', [PointController::class, 'g']);
    Route::post('/event/once', [PointController::class, 'h']);
    Route::post('/event/stamp2', [PointController::class, 'i']);
    Route::get('/coupon/{coupon}', CouponBox::class);
});
""",
    },
    "rd_go": {
        "go.mod": r"""module example.com/pay

go 1.22

require github.com/go-chi/chi/v5 v5.0.0
""",
        "main.go": r"""package main

import (
	"database/sql"
	"net/http"
	"strconv"
	"sync"

	"github.com/go-chi/chi/v5"
)

type Server struct {
	db *sql.DB
	mu sync.Mutex
}

func main() {
	s := &Server{}
	r := chi.NewRouter()
	r.Use(requireLogin)
	r.Post("/withdraw", s.withdraw)
	r.Post("/withdraw-cond", s.withdrawCond)
	r.Post("/withdraw-lock", s.withdrawLock)
	r.Post("/withdraw-mutex", s.withdrawMutex)
	r.Post("/redeem", s.redeem)
	r.Post("/spend", s.spend)
	r.Post("/spend-tx", s.spendTx)
	http.ListenAndServe(":8080", r)
}

func (s *Server) withdraw(w http.ResponseWriter, r *http.Request) { // RACE gosql_withdraw
	amount, _ := strconv.Atoi(r.FormValue("amount"))
	uid := userID(r)
	var balance int
	err := s.db.QueryRow("SELECT balance FROM wallets WHERE user_id = $1", uid).Scan(&balance)
	if err != nil {
		http.Error(w, "x", 500)
		return
	}
	if amount <= 0 || balance < amount {
		http.Error(w, "insufficient", 400)
		return
	}
	_, err = s.db.Exec("UPDATE wallets SET balance = balance - $1 WHERE user_id = $2", amount, uid)
	if err != nil {
		http.Error(w, "x", 500)
		return
	}
	w.WriteHeader(200)
}

func (s *Server) withdrawCond(w http.ResponseWriter, r *http.Request) { // CALM gosql_cond
	amount, _ := strconv.Atoi(r.FormValue("amount"))
	uid := userID(r)
	res, err := s.db.Exec("UPDATE wallets SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1", amount, uid)
	if err != nil {
		http.Error(w, "x", 500)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		http.Error(w, "insufficient", 400)
		return
	}
	w.WriteHeader(200)
}

func (s *Server) withdrawLock(w http.ResponseWriter, r *http.Request) { // CALM gosql_lock
	amount, _ := strconv.Atoi(r.FormValue("amount"))
	uid := userID(r)
	tx, _ := s.db.Begin()
	defer tx.Rollback()
	var balance int
	tx.QueryRow("SELECT balance FROM wallets WHERE user_id = $1 FOR UPDATE", uid).Scan(&balance)
	if balance < amount {
		http.Error(w, "insufficient", 400)
		return
	}
	tx.Exec("UPDATE wallets SET balance = balance - $1 WHERE user_id = $2", amount, uid)
	tx.Commit()
}

func (s *Server) withdrawMutex(w http.ResponseWriter, r *http.Request) { // CALM gosql_mutex
	amount, _ := strconv.Atoi(r.FormValue("amount"))
	uid := userID(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	var balance int
	s.db.QueryRow("SELECT balance FROM wallets WHERE user_id = $1", uid).Scan(&balance)
	if balance < amount {
		http.Error(w, "insufficient", 400)
		return
	}
	s.db.Exec("UPDATE wallets SET balance = balance - $1 WHERE user_id = $2", amount, uid)
}

func (s *Server) redeem(w http.ResponseWriter, r *http.Request) { // RACE gosql_redeem
	code := r.FormValue("code")
	uid := userID(r)
	var used bool
	if err := s.db.QueryRow("SELECT used FROM gift_codes WHERE code = $1", code).Scan(&used); err != nil {
		http.Error(w, "x", 404)
		return
	}
	if used {
		http.Error(w, "used", 409)
		return
	}
	s.db.Exec("UPDATE gift_codes SET used = true WHERE code = $1", code)
	s.db.Exec("UPDATE wallets SET balance = balance + 100 WHERE user_id = $1", uid)
}

func (s *Server) spend(w http.ResponseWriter, r *http.Request) {
	amount, _ := strconv.Atoi(r.FormValue("amount"))
	if err := s.spendPoints(userID(r), amount); err != nil {
		http.Error(w, "x", 400)
	}
}

func (s *Server) spendPoints(uid, amount int) error { // RACE gosql_helper
	points, err := s.pointsOf(uid)
	if err != nil {
		return err
	}
	if points < amount {
		return errNotEnough
	}
	_, err = s.db.Exec("UPDATE users SET points = points - $1 WHERE id = $2", amount, uid)
	return err
}

func (s *Server) pointsOf(uid int) (int, error) {
	var points int
	err := s.db.QueryRow("SELECT points FROM users WHERE id = $1", uid).Scan(&points)
	return points, err
}

func (s *Server) spendTx(w http.ResponseWriter, r *http.Request) { // CALM gosql_serializable
	amount, _ := strconv.Atoi(r.FormValue("amount"))
	uid := userID(r)
	tx, _ := s.db.BeginTx(r.Context(), &sql.TxOptions{Isolation: sql.LevelSerializable})
	var balance int
	tx.QueryRow("SELECT balance FROM wallets WHERE user_id = $1", uid).Scan(&balance)
	if balance < amount {
		tx.Rollback()
		http.Error(w, "insufficient", 400)
		return
	}
	tx.Exec("UPDATE wallets SET balance = balance - $1 WHERE user_id = $2", amount, uid)
	tx.Commit()
}
""",
    },
    "rd_cs": {
        "App.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Dapper" /></ItemGroup></Project>\n',
        "Models.cs": r"""using System.ComponentModel.DataAnnotations;
namespace App;
public class GiftCard { public int Id { get; set; } public string Code { get; set; } public DateTime? RedeemedAt { get; set; } public decimal Amount { get; set; } }
public class User { public int Id { get; set; } public decimal Balance { get; set; } }
public class Show
{
    public int Id { get; set; }
    public int Remaining { get; set; }
    [Timestamp] public byte[] RowVersion { get; set; }
}
public class RedeemDto { public string Code { get; set; } public decimal Amount { get; set; } }
""",
        "Controllers/WalletController.cs": r"""using System.Data;
using Dapper;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
namespace App.Controllers;

[Authorize]
[ApiController]
[Route("wallet")]
public class WalletController : ControllerBase
{
    private static readonly SemaphoreSlim _gate = new(1, 1);
    private readonly AppDbContext _db;
    private readonly IDbConnection _conn;
    public WalletController(AppDbContext db, IDbConnection conn) { _db = db; _conn = conn; }
    private int UserId => int.Parse(User.FindFirst("sub")!.Value);

    [HttpPost("redeem")]
    public async Task<IActionResult> Redeem(RedeemDto dto) // RACE ef_redeem
    {
        var card = await _db.GiftCards.FirstOrDefaultAsync(x => x.Code == dto.Code);
        if (card == null || card.RedeemedAt != null) return BadRequest();
        card.RedeemedAt = DateTime.UtcNow;
        var me = await _db.Users.FindAsync(UserId);
        me.Balance += card.Amount;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("redeem-serial")]
    public async Task<IActionResult> RedeemSerial(RedeemDto dto) // CALM ef_serializable
    {
        using var tx = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var card = await _db.GiftCards.FirstOrDefaultAsync(x => x.Code == dto.Code);
        if (card == null || card.RedeemedAt != null) return BadRequest();
        card.RedeemedAt = DateTime.UtcNow;
        var me = await _db.Users.FindAsync(UserId);
        me.Balance += card.Amount;
        await _db.SaveChangesAsync();
        await tx.CommitAsync();
        return Ok();
    }

    [HttpPost("withdraw")]
    public async Task<IActionResult> Withdraw(RedeemDto dto) // RACE dapper_withdraw
    {
        var uid = UserId;
        var balance = await _conn.QuerySingleAsync<decimal>("SELECT Balance FROM Wallets WHERE UserId = @uid", new { uid });
        if (balance < dto.Amount) return BadRequest();
        await _conn.ExecuteAsync("UPDATE Wallets SET Balance = Balance - @amount WHERE UserId = @uid", new { uid, amount = dto.Amount });
        return Ok();
    }

    [HttpPost("book")]
    public async Task<IActionResult> Book(int id) // CALM ef_timestamp
    {
        var show = await _db.Shows.FindAsync(id);
        if (show.Remaining < 1) return BadRequest();
        show.Remaining -= 1;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("redeem-gate")]
    public async Task<IActionResult> RedeemGate(RedeemDto dto) // CALM cs_semaphore
    {
        await _gate.WaitAsync();
        try
        {
            var card = await _db.GiftCards.FirstOrDefaultAsync(x => x.Code == dto.Code);
            if (card == null || card.RedeemedAt != null) return BadRequest();
            card.RedeemedAt = DateTime.UtcNow;
            await _db.SaveChangesAsync();
            return Ok();
        }
        finally { _gate.Release(); }
    }
}
""",
    },
    "rd_rb": {
        "Gemfile": 'gem "rails"\n',
        "config/routes.rb": r"""Rails.application.routes.draw do
  post "/entries", to: "entries#create"
  post "/stamps", to: "entries#stamp"
  post "/withdraw", to: "entries#withdraw"
  post "/spend", to: "entries#spend"
  post "/spend_locked", to: "entries#spend_locked"
end
""",
        "app/models/wallet.rb": r"""class Wallet < ApplicationRecord
  belongs_to :user

  def withdraw!(amount) # RACE rb_model_method
    raise ArgumentError if balance < amount
    update!(balance: balance - amount)
  end
end
""",
        "app/models/entry.rb": r"""class Entry < ApplicationRecord
  belongs_to :user
  validates :user_id, uniqueness: { scope: :event_id }
end
""",
        "db/schema.rb": r"""ActiveRecord::Schema.define(version: 2024_01_01) do
  create_table "entries", force: :cascade do |t|
    t.integer "user_id"
    t.integer "event_id"
  end
  create_table "stamps", force: :cascade do |t|
    t.integer "user_id"
    t.integer "event_id"
    t.index ["user_id", "event_id"], name: "index_stamps", unique: true
  end
  create_table "wallets", force: :cascade do |t|
    t.integer "balance"
  end
end
""",
        "app/controllers/entries_controller.rb": r"""class EntriesController < ApplicationController
  before_action :authenticate_user!

  def create # RACE rb_entry_validates
    return head :conflict if Entry.exists?(user: current_user, event_id: params[:event_id])
    Entry.create!(user: current_user, event_id: params[:event_id])
    current_user.increment!(:points, 100)
    head :ok
  end

  def stamp # CALM rb_stamp_index
    return head :conflict if Stamp.exists?(user: current_user, event_id: params[:event_id])
    Stamp.create!(user: current_user, event_id: params[:event_id])
    current_user.increment!(:points, 100)
    head :ok
  end

  def withdraw
    current_user.wallet.withdraw!(params[:amount].to_i)
    head :ok
  end

  def spend # RACE rb_spend
    wallet = Wallet.find_by(user: current_user)
    amount = params[:amount].to_i
    return head :bad_request if wallet.balance < amount
    wallet.balance -= amount
    wallet.save!
    head :ok
  end

  def spend_locked # CALM rb_spend_locked
    Wallet.transaction do
      wallet = Wallet.lock.find_by(user: current_user)
      amount = params[:amount].to_i
      raise ActiveRecord::Rollback if wallet.balance < amount
      wallet.balance -= amount
      wallet.save!
    end
    head :ok
  end
end
""",
    },
    "rd_fire": {
        "package.json": '{"dependencies": {"firebase-functions": "5", "firebase-admin": "12"}}\n',
        "index.js": r"""const functions = require("firebase-functions");
const admin = require("firebase-admin");
const { HttpsError } = require("firebase-functions/v2/https");
admin.initializeApp();
const db = admin.firestore();

exports.redeem = functions.https.onCall(async (data, context) => { // RACE fs_redeem
  if (!context.auth) throw new HttpsError("unauthenticated", "x");
  const ref = db.collection("coupons").doc(data.code);
  const snap = await ref.get();
  if (!snap.exists || snap.data().used) throw new HttpsError("failed-precondition", "used");
  await ref.update({ used: true });
  await db.collection("users").doc(context.auth.uid).update({ points: admin.firestore.FieldValue.increment(100) });
  return { ok: true };
});

exports.redeemTx = functions.https.onCall(async (data, context) => { // CALM fs_transaction
  if (!context.auth) throw new HttpsError("unauthenticated", "x");
  const ref = db.collection("coupons").doc(data.code);
  await db.runTransaction(async (t) => {
    const snap = await t.get(ref);
    if (!snap.exists || snap.data().used) throw new HttpsError("failed-precondition", "used");
    t.update(ref, { used: true });
    t.update(db.collection("users").doc(context.auth.uid), { points: admin.firestore.FieldValue.increment(100) });
  });
  return { ok: true };
});
""",
    },
    # 다른 파일의 함수 · 저장소 클래스 · 큐 작업
    "re_prisma": {
        "package.json": '{"name": "re_prisma", "dependencies": {"express": "4", "@prisma/client": "5"}}\n',
        "prisma/schema.prisma": r"""
model Coupon {
  id       Int    @id @default(autoincrement())
  code     String @unique
  used     Int    @default(0)
  maxUses  Int
  amount   Int
}
model User {
  id      Int @id
  points  Int
}
model Claim {
  id      Int @id @default(autoincrement())
  userId  Int
  eventId Int
}
model DailyBonus {
  id      Int @id @default(autoincrement())
  userId  Int
  day     String
  @@unique([userId, day])
}
model Like {
  id     Int @id @default(autoincrement())
  userId Int
  postId Int
}
""",
        "src/app.ts": r"""import express from "express";
import { PrismaClient, Prisma } from "@prisma/client";
import { requireLogin } from "./auth";

const prisma = new PrismaClient();
const app = express();
app.use(express.json());
app.use(requireLogin);

app.post("/coupon/redeem", async (req, res) => { // RACE p_tx_default
  await prisma.$transaction(async (tx) => {
    const c = await tx.coupon.findUnique({ where: { code: req.body.code } });
    if (!c || c.used >= c.maxUses) throw new Error("exhausted");
    await tx.coupon.update({ where: { id: c.id }, data: { used: { increment: 1 } } });
    await tx.user.update({ where: { id: req.user.id }, data: { points: { increment: c.amount } } });
  });
  res.json({ ok: true });
});

app.post("/coupon/redeem2", async (req, res) => { // CALM p_serializable
  await prisma.$transaction(async (tx) => {
    const c = await tx.coupon.findUnique({ where: { code: req.body.code } });
    if (!c || c.used >= c.maxUses) throw new Error("exhausted");
    await tx.coupon.update({ where: { id: c.id }, data: { used: { increment: 1 } } });
    await tx.user.update({ where: { id: req.user.id }, data: { points: { increment: c.amount } } });
  }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
  res.json({ ok: true });
});

app.post("/coupon/redeem3", async (req, res) => { // CALM p_raw_lock
  await prisma.$transaction(async (tx) => {
    const [c] = await tx.$queryRaw<any[]>`SELECT * FROM "Coupon" WHERE code = ${req.body.code} FOR UPDATE`;
    if (!c || c.used >= c.maxUses) throw new Error("exhausted");
    await tx.coupon.update({ where: { id: c.id }, data: { used: { increment: 1 } } });
    await tx.user.update({ where: { id: req.user.id }, data: { points: { increment: c.amount } } });
  });
  res.json({ ok: true });
});

app.post("/coupon/redeem4", async (req, res) => { // CALM p_update_many
  const c = await prisma.coupon.findUnique({ where: { code: req.body.code } });
  if (!c) return res.status(404).end();
  const { count } = await prisma.coupon.updateMany({ where: { id: c.id, used: { lt: c.maxUses } }, data: { used: { increment: 1 } } });
  if (!count) return res.status(409).end();
  await prisma.user.update({ where: { id: req.user.id }, data: { points: { increment: c.amount } } });
  res.json({ ok: true });
});

app.post("/points/spend", async (req, res) => { // RACE p_set_value
  const me = await prisma.user.findUniqueOrThrow({ where: { id: req.user.id } });
  if (me.points < req.body.cost) return res.status(400).end();
  await prisma.user.update({ where: { id: me.id }, data: { points: me.points - req.body.cost } });
  res.json({ ok: true });
});

app.post("/event/claim", async (req, res) => { // RACE p_claim
  const already = await prisma.claim.findFirst({ where: { userId: req.user.id, eventId: req.body.eventId } });
  if (already) return res.status(409).end();
  await prisma.claim.create({ data: { userId: req.user.id, eventId: req.body.eventId } });
  await prisma.user.update({ where: { id: req.user.id }, data: { points: { increment: 500 } } });
  res.json({ ok: true });
});

app.post("/bonus/daily", async (req, res) => { // CALM p_unique_catch
  try {
    await prisma.dailyBonus.create({ data: { userId: req.user.id, day: new Date().toISOString().slice(0, 10) } });
  } catch (e) {
    return res.status(409).end();
  }
  await prisma.user.update({ where: { id: req.user.id }, data: { points: { increment: 10 } } });
  res.json({ ok: true });
});

app.post("/post/:id/like", async (req, res) => { // RACE p_like
  const found = await prisma.like.findFirst({ where: { userId: req.user.id, postId: Number(req.params.id) } });
  if (found) return res.status(409).end();
  await prisma.like.create({ data: { userId: req.user.id, postId: Number(req.params.id) } });
  res.json({ ok: true });
});

app.post("/cart/items", async (req, res) => { // CALM p_cart
  const item = await prisma.cartItem.findFirst({ where: { userId: req.user.id, productId: req.body.productId } });
  if (item) {
    await prisma.cartItem.update({ where: { id: item.id }, data: { quantity: item.quantity + 1 } });
  } else {
    await prisma.cartItem.create({ data: { userId: req.user.id, productId: req.body.productId, quantity: 1 } });
  }
  res.json({ ok: true });
});

app.get("/coupon/:code", async (req, res) => { // CALM p_read_only
  const c = await prisma.coupon.findUnique({ where: { code: req.params.code } });
  if (!c || c.used >= c.maxUses) return res.status(404).end();
  res.json({ amount: c.amount });
});

app.post("/profile", async (req, res) => { // CALM p_profile
  const me = await prisma.user.findUnique({ where: { id: req.user.id } });
  if (!me) return res.status(404).end();
  await prisma.user.update({ where: { id: me.id }, data: { nickname: req.body.nickname } });
  res.json({ ok: true });
});
""",
        "src/auth.ts": r"""export function requireLogin(req, res, next) {
  if (!req.session || !req.session.user) return res.status(401).end();
  req.user = req.session.user;
  next();
}
""",
    },
    "re_node": {
        "package.json": '{"name": "re_node", "dependencies": {"express": "4", "knex": "3", "sequelize": "6", "ioredis": "5"}}\n',
        "app.js": r"""const express = require("express");
const knex = require("knex")({ client: "pg" });
const Redis = require("ioredis");
const { sequelize, Wallet, Ticket, Voucher } = require("./models");
const redis = new Redis();
const app = express();
app.use(express.json());
app.use((req, res, next) => { if (!req.session.uid) return res.sendStatus(401); req.uid = req.session.uid; next(); });

app.post("/wallet/withdraw", async (req, res) => { // RACE k_withdraw
  const w = await knex("wallets").where({ user_id: req.uid }).first();
  if (w.balance < req.body.amount) return res.sendStatus(400);
  await knex("wallets").where({ user_id: req.uid }).decrement("balance", req.body.amount);
  await knex("payouts").insert({ user_id: req.uid, amount: req.body.amount });
  res.sendStatus(200);
});

app.post("/wallet/withdraw2", async (req, res) => { // CALM k_forupdate
  await knex.transaction(async (trx) => {
    const w = await trx("wallets").where({ user_id: req.uid }).forUpdate().first();
    if (w.balance < req.body.amount) throw new Error("insufficient");
    await trx("wallets").where({ user_id: req.uid }).decrement("balance", req.body.amount);
    await trx("payouts").insert({ user_id: req.uid, amount: req.body.amount });
  });
  res.sendStatus(200);
});

app.post("/wallet/withdraw3", async (req, res) => { // CALM k_cond
  const n = await knex("wallets").where({ user_id: req.uid }).andWhere("balance", ">=", req.body.amount).decrement("balance", req.body.amount);
  if (n === 0) return res.sendStatus(400);
  await knex("payouts").insert({ user_id: req.uid, amount: req.body.amount });
  res.sendStatus(200);
});

app.post("/wallet/transfer", async (req, res) => { // RACE s_transfer
  const t = await sequelize.transaction();
  const from = await Wallet.findOne({ where: { userId: req.uid }, transaction: t });
  if (from.balance < req.body.amount) { await t.rollback(); return res.sendStatus(400); }
  from.balance -= req.body.amount;
  await from.save({ transaction: t });
  await Wallet.increment({ balance: req.body.amount }, { where: { userId: req.body.to }, transaction: t });
  await t.commit();
  res.sendStatus(200);
});

app.post("/wallet/transfer2", async (req, res) => { // CALM s_lock
  const t = await sequelize.transaction();
  const from = await Wallet.findOne({ where: { userId: req.uid }, lock: t.LOCK.UPDATE, transaction: t });
  if (from.balance < req.body.amount) { await t.rollback(); return res.sendStatus(400); }
  from.balance -= req.body.amount;
  await from.save({ transaction: t });
  await Wallet.increment({ balance: req.body.amount }, { where: { userId: req.body.to }, transaction: t });
  await t.commit();
  res.sendStatus(200);
});

app.post("/event/attend", async (req, res) => { // RACE r_get_set
  const key = `attend:${req.body.event}:${req.uid}`;
  if (await redis.get(key)) return res.sendStatus(409);
  await redis.set(key, "1");
  await Wallet.increment({ points: 100 }, { where: { userId: req.uid } });
  res.sendStatus(200);
});

app.post("/event/attend2", async (req, res) => { // CALM r_setnx
  const ok = await redis.set(`attend:${req.body.event}:${req.uid}`, "1", "NX");
  if (!ok) return res.sendStatus(409);
  await Wallet.increment({ points: 100 }, { where: { userId: req.uid } });
  res.sendStatus(200);
});

app.post("/voucher/use", async (req, res) => { // RACE s_voucher
  const v = await Voucher.findOne({ where: { code: req.body.code } });
  if (!v || v.redeemedAt) return res.sendStatus(404);
  v.redeemedAt = new Date();
  await v.save();
  await Wallet.increment("balance", { by: v.amount, where: { userId: req.uid } });
  res.sendStatus(200);
});

app.post("/voucher/use2", async (req, res) => { // CALM s_voucher_cond
  const [n] = await Voucher.update({ redeemedAt: new Date() }, { where: { code: req.body.code, redeemedAt: null } });
  if (n !== 1) return res.sendStatus(404);
  await Wallet.increment("balance", { by: 1000, where: { userId: req.uid } });
  res.sendStatus(200);
});

app.post("/ticket/read", async (req, res) => { // CALM s_ticket_read
  const t = await Ticket.findByPk(req.body.id);
  if (!t || t.userId !== req.uid) return res.sendStatus(404);
  t.lastReadAt = new Date();
  await t.save();
  res.sendStatus(200);
});

app.post("/ticket/view", async (req, res) => { // CALM s_views
  const t = await Ticket.findByPk(req.body.id);
  if (!t) return res.sendStatus(404);
  await t.increment("views");
  res.json(t);
});

module.exports = app;
""",
        "models.js": r"""const { Sequelize, DataTypes } = require("sequelize");
const sequelize = new Sequelize("x");
const Wallet = sequelize.define("Wallet", { userId: DataTypes.INTEGER, balance: DataTypes.INTEGER, points: DataTypes.INTEGER });
const Ticket = sequelize.define("Ticket", { userId: DataTypes.INTEGER, views: DataTypes.INTEGER, lastReadAt: DataTypes.DATE });
const Voucher = sequelize.define("Voucher", { code: DataTypes.STRING, amount: DataTypes.INTEGER, redeemedAt: DataTypes.DATE });
module.exports = { sequelize, Wallet, Ticket, Voucher };
""",
    },
    "re_fast": {
        "requirements.txt": r"""fastapi
sqlalchemy
redis
""",
        "models.py": r"""from sqlalchemy import Column, Integer, String, Boolean, UniqueConstraint
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    points = Column(Integer, default=0)


class GiftCard(Base):
    __tablename__ = "gift_cards"
    id = Column(Integer, primary_key=True)
    code = Column(String, unique=True)
    amount = Column(Integer)
    is_used = Column(Boolean, default=False)


class RaffleEntry(Base):
    __tablename__ = "raffle_entries"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer)
    raffle_id = Column(Integer)


class CheckIn(Base):
    __tablename__ = "check_ins"
    __table_args__ = (UniqueConstraint("user_id", "day"),)
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer)
    day = Column(String)
""",
        "main.py": r"""import threading
from datetime import date

import redis
from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from deps import get_db, get_current_user
from models import CheckIn, GiftCard, RaffleEntry, User

app = FastAPI()
r = redis.Redis()
guard = threading.Lock()


@app.post("/gift/redeem")
def redeem(code: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):  # RACE f_gift
    card = db.query(GiftCard).filter(GiftCard.code == code).first()
    if card is None or card.is_used:
        raise HTTPException(400)
    card.is_used = True
    user.points += card.amount
    db.commit()
    return {"ok": True}


@app.post("/gift/redeem2")
def redeem_locked(code: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):  # CALM f_gift_lock
    card = db.query(GiftCard).filter(GiftCard.code == code).with_for_update().first()
    if card is None or card.is_used:
        raise HTTPException(400)
    card.is_used = True
    user.points += card.amount
    db.commit()
    return {"ok": True}


@app.post("/gift/redeem3")
def redeem_cond(code: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):  # CALM f_gift_cond
    done = db.execute(update(GiftCard).where(GiftCard.code == code, GiftCard.is_used.is_(False)).values(is_used=True))
    if done.rowcount != 1:
        raise HTTPException(400)
    user.points += 100
    db.commit()
    return {"ok": True}


@app.post("/raffle/{raffle_id}/enter")
def enter(raffle_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):  # RACE f_raffle
    q = select(RaffleEntry).where(RaffleEntry.user_id == user.id, RaffleEntry.raffle_id == raffle_id)
    if db.scalars(q).first():
        raise HTTPException(409)
    db.add(RaffleEntry(user_id=user.id, raffle_id=raffle_id))
    db.commit()
    return {"ok": True}


@app.post("/checkin")
def checkin(user: User = Depends(get_current_user), db: Session = Depends(get_db)):  # CALM f_checkin
    db.add(CheckIn(user_id=user.id, day=str(date.today())))
    try:
        db.flush()
    except IntegrityError:
        raise HTTPException(409)
    user.points += 10
    db.commit()
    return {"ok": True}


@app.post("/points/exchange")
def exchange(amount: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):  # RACE f_exchange
    if amount <= 0 or user.points < amount:
        raise HTTPException(400)
    user.points -= amount
    db.commit()
    return {"left": user.points}


@app.post("/points/exchange2")
def exchange_mutex(amount: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):  # CALM f_exchange_lock
    with r.lock(f"points:{user.id}", timeout=5):
        db.refresh(user)
        if amount <= 0 or user.points < amount:
            raise HTTPException(400)
        user.points -= amount
        db.commit()
    return {"left": user.points}


@app.get("/points")
def points(user: User = Depends(get_current_user)):  # CALM f_points
    if user.points <= 0:
        return {"points": 0}
    return {"points": user.points}
""",
        "deps.py": r"""from fastapi import Header, HTTPException


def get_db():
    yield None


def get_current_user(authorization: str = Header(...)):
    if not authorization:
        raise HTTPException(401)
    return None
""",
    },
    "re_django": {
        "manage.py": 'import django\n',
        "requirements.txt": 'django\n',
        "pay/models.py": r"""from django.contrib.auth.models import User
from django.db import models


class Account(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    balance = models.DecimalField(max_digits=10, decimal_places=2)


class PromoCode(models.Model):
    code = models.CharField(max_length=20, unique=True)
    uses_left = models.IntegerField()
    bonus = models.IntegerField()


class PromoUse(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    promo = models.ForeignKey(PromoCode, on_delete=models.CASCADE)

    class Meta:
        unique_together = ("user", "promo")


class Follow(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    target = models.IntegerField()
""",
        "pay/views.py": r"""from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.db.models import F
from django.http import JsonResponse

from .models import Account, Follow, PromoCode, PromoUse


@login_required
def withdraw(request):  # RACE d_atomic_only
    amount = int(request.POST["amount"])
    with transaction.atomic():
        acc = Account.objects.get(user=request.user)
        if acc.balance < amount:
            return JsonResponse({}, status=400)
        acc.balance -= amount
        acc.save()
    return JsonResponse({"ok": True})


@login_required
def withdraw_locked(request):  # CALM d_select_for_update
    amount = int(request.POST["amount"])
    with transaction.atomic():
        acc = Account.objects.select_for_update().get(user=request.user)
        if acc.balance < amount:
            return JsonResponse({}, status=400)
        acc.balance -= amount
        acc.save()
    return JsonResponse({"ok": True})


@login_required
def withdraw_cond(request):  # CALM d_cond
    amount = int(request.POST["amount"])
    n = Account.objects.filter(user=request.user, balance__gte=amount).update(balance=F("balance") - amount)
    if n == 0:
        return JsonResponse({}, status=400)
    return JsonResponse({"ok": True})


@login_required
def promo(request):  # RACE d_promo_left
    p = PromoCode.objects.get(code=request.POST["code"])
    if p.uses_left <= 0:
        return JsonResponse({}, status=400)
    PromoCode.objects.filter(pk=p.pk).update(uses_left=F("uses_left") - 1)
    Account.objects.filter(user=request.user).update(balance=F("balance") + p.bonus)
    return JsonResponse({"ok": True})


@login_required
def promo_once(request):  # CALM d_promo_unique
    p = PromoCode.objects.get(code=request.POST["code"])
    try:
        with transaction.atomic():
            PromoUse.objects.create(user=request.user, promo=p)
    except IntegrityError:
        return JsonResponse({}, status=409)
    Account.objects.filter(user=request.user).update(balance=F("balance") + p.bonus)
    return JsonResponse({"ok": True})


@login_required
def promo_cache(request):  # CALM d_cache_add
    if not cache.add(f"promo:{request.user.id}", 1, 30):
        return JsonResponse({}, status=429)
    try:
        acc = Account.objects.get(user=request.user)
        if acc.balance < 100:
            return JsonResponse({}, status=400)
        acc.balance -= 100
        acc.save()
    finally:
        cache.delete(f"promo:{request.user.id}")
    return JsonResponse({"ok": True})


@login_required
def rename(request):  # CALM d_rename
    acc = Account.objects.get(user=request.user)
    if acc.balance < 0:
        return JsonResponse({}, status=400)
    acc.nickname = request.POST["nickname"]
    acc.save()
    return JsonResponse({"ok": True})
""",
        "pay/urls.py": r"""from django.urls import path
from . import views

urlpatterns = [
    path("wallet/withdraw", views.withdraw),
    path("wallet/withdraw2", views.withdraw_locked),
    path("wallet/withdraw3", views.withdraw_cond),
    path("promo", views.promo),
    path("promo2", views.promo_once),
    path("promo3", views.promo_cache),
    path("rename", views.rename),
]
""",
    },
    "re_spring": {
        "pom.xml": '<project><artifactId>re_spring</artifactId></project>\n',
        "src/main/java/a/Point.java": r"""package a;

import jakarta.persistence.*;

@Entity
public class Point {
    @Id private Long id;
    private Long userId;
    private int balance;

    public int getBalance() { return balance; }
    public void setBalance(int balance) { this.balance = balance; }

    public void use(int amount) {
        if (this.balance < amount) {
            throw new IllegalStateException("부족");
        }
        this.balance -= amount;
    }
}
""",
        "src/main/java/a/Voucher.java": r"""package a;

import jakarta.persistence.*;

@Entity
public class Voucher {
    @Id private Long id;
    private String code;
    private int remaining;
    @Version private Long version;

    public int getRemaining() { return remaining; }
    public void setRemaining(int remaining) { this.remaining = remaining; }
}
""",
        "src/main/java/a/PointRepository.java": r"""package a;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface PointRepository extends JpaRepository<Point, Long> {
    Point findByUserId(Long userId);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select p from Point p where p.userId = :userId")
    Point findForUse(@Param("userId") Long userId);

    @Modifying
    @Query("update Point p set p.balance = p.balance - :amount where p.userId = :userId and p.balance >= :amount")
    int spend(@Param("userId") Long userId, @Param("amount") int amount);

    @Modifying
    @Query("update Point p set p.balance = p.balance - :amount where p.userId = :userId")
    int minus(@Param("userId") Long userId, @Param("amount") int amount);
}
""",
        "src/main/java/a/VoucherRepository.java": r"""package a;

import org.springframework.data.jpa.repository.JpaRepository;

public interface VoucherRepository extends JpaRepository<Voucher, Long> {
    Voucher findByCode(String code);
}
""",
        "src/main/java/a/PointService.java": r"""package a;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class PointService {
    private final PointRepository points;
    private final VoucherRepository vouchers;

    public PointService(PointRepository points, VoucherRepository vouchers) {
        this.points = points;
        this.vouchers = vouchers;
    }

    @Transactional
    public void usePlain(Long userId, int amount) { // RACE j_use
        Point p = points.findByUserId(userId);
        p.use(amount);
    }

    @Transactional
    public void useLocked(Long userId, int amount) { // CALM j_use_lock
        Point p = points.findForUse(userId);
        p.use(amount);
    }

    @Transactional
    public void useQuery(Long userId, int amount) { // CALM j_query_cond
        if (points.spend(userId, amount) == 0) {
            throw new IllegalStateException("부족");
        }
    }

    @Transactional
    public void useMinus(Long userId, int amount) { // RACE j_query_plain
        if (points.findByUserId(userId).getBalance() < amount) {
            throw new IllegalStateException("부족");
        }
        points.minus(userId, amount);
    }

    @Transactional
    public void takeVoucher(String code, Long userId) { // CALM j_version
        Voucher v = vouchers.findByCode(code);
        if (v.getRemaining() <= 0) {
            throw new IllegalStateException("소진");
        }
        v.setRemaining(v.getRemaining() - 1);
    }

    public int left(Long userId, int amount) { // CALM j_left
        Point p = points.findByUserId(userId);
        if (p.getBalance() < amount) {
            return 0;
        }
        return p.getBalance() - amount;
    }
}
""",
        "src/main/java/a/PointController.java": r"""package a;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/point")
public class PointController {
    private final PointService service;

    public PointController(PointService service) { this.service = service; }

    @PostMapping("/a") public void a(@AuthenticationPrincipal Member m, @RequestParam int amount) { service.usePlain(m.getId(), amount); }
    @PostMapping("/b") public void b(@AuthenticationPrincipal Member m, @RequestParam int amount) { service.useLocked(m.getId(), amount); }
    @PostMapping("/c") public void c(@AuthenticationPrincipal Member m, @RequestParam int amount) { service.useQuery(m.getId(), amount); }
    @PostMapping("/d") public void d(@AuthenticationPrincipal Member m, @RequestParam int amount) { service.useMinus(m.getId(), amount); }
    @PostMapping("/e") public void e(@AuthenticationPrincipal Member m, @RequestParam String code) { service.takeVoucher(code, m.getId()); }
    @GetMapping("/f") public int f(@AuthenticationPrincipal Member m, @RequestParam int amount) { return service.left(m.getId(), amount); }
}
""",
        "src/main/java/a/Member.java": r"""package a;

public class Member {
    private Long id;
    public Long getId() { return id; }
}
""",
    },
    "re_kt": {
        "build.gradle.kts": 'plugins { kotlin("jvm") }\n',
        "src/main/kotlin/a/Event.kt": r"""package a

import jakarta.persistence.*
import org.springframework.data.jpa.repository.JpaRepository
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.bind.annotation.*

@Entity
class Mileage(@Id val id: Long, val userId: Long, var balance: Int)

@Entity
@Table(uniqueConstraints = [UniqueConstraint(columnNames = ["userId", "eventId"])])
class Winner(@Id val id: Long? = null, val userId: Long, val eventId: Long)

@Entity
class Participation(@Id val id: Long? = null, val userId: Long, val eventId: Long)

interface MileageRepository : JpaRepository<Mileage, Long> { fun findByUserId(userId: Long): Mileage }
interface WinnerRepository : JpaRepository<Winner, Long> { fun existsByUserIdAndEventId(userId: Long, eventId: Long): Boolean }
interface ParticipationRepository : JpaRepository<Participation, Long> { fun existsByUserIdAndEventId(userId: Long, eventId: Long): Boolean }

@Service
class EventService(private val mileages: MileageRepository, private val winners: WinnerRepository, private val participations: ParticipationRepository) {
    @Transactional
    fun spend(userId: Long, cost: Int) { // RACE t_spend
        val m = mileages.findByUserId(userId)
        require(m.balance >= cost) { "부족" }
        m.balance -= cost
    }

    @Transactional
    fun participate(userId: Long, eventId: Long) { // RACE t_participate
        if (participations.existsByUserIdAndEventId(userId, eventId)) throw IllegalStateException("이미 참여")
        participations.save(Participation(userId = userId, eventId = eventId))
        mileages.findByUserId(userId).balance += 100
    }

    @Transactional
    fun win(userId: Long, eventId: Long) { // CALM t_win_unique
        if (winners.existsByUserIdAndEventId(userId, eventId)) throw IllegalStateException("이미 당첨")
        winners.save(Winner(userId = userId, eventId = eventId))
        mileages.findByUserId(userId).balance += 100
    }

    @Synchronized
    fun spendSync(userId: Long, cost: Int) { // CALM t_sync
        val m = mileages.findByUserId(userId)
        check(m.balance >= cost) { "부족" }
        m.balance -= cost
        mileages.save(m)
    }
}

@RestController
@RequestMapping("/event")
class EventController(private val service: EventService) {
    @PostMapping("/spend") fun spend(@RequestAttribute userId: Long, @RequestParam cost: Int) = service.spend(userId, cost)
    @PostMapping("/participate") fun participate(@RequestAttribute userId: Long, @RequestParam eventId: Long) = service.participate(userId, eventId)
    @PostMapping("/win") fun win(@RequestAttribute userId: Long, @RequestParam eventId: Long) = service.win(userId, eventId)
    @PostMapping("/spend2") fun spend2(@RequestAttribute userId: Long, @RequestParam cost: Int) = service.spendSync(userId, cost)
}
""",
    },
    "re_go": {
        "go.mod": r"""module re

go 1.21

require gorm.io/gorm v1.25.0
""",
        "main.go": r"""package main

import (
	"errors"
	"net/http"
	"sync"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Wallet struct {
	ID      uint
	UserID  uint `gorm:"uniqueIndex"`
	Balance int64
}

type Redemption struct {
	ID       uint
	UserID   uint
	CouponID uint
}

type Reward struct {
	ID     uint
	UserID uint   `gorm:"uniqueIndex:idx_user_day"`
	Day    string `gorm:"uniqueIndex:idx_user_day"`
}

var DB *gorm.DB
var mu sync.Mutex

func Withdraw(c *gin.Context) { // RACE g_withdraw
	uid := c.GetUint("uid")
	var in struct{ Amount int64 }
	if err := c.ShouldBindJSON(&in); err != nil || in.Amount <= 0 {
		c.Status(http.StatusBadRequest)
		return
	}
	var w Wallet
	if err := DB.Where("user_id = ?", uid).First(&w).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if w.Balance < in.Amount {
		c.Status(http.StatusBadRequest)
		return
	}
	DB.Model(&w).Update("balance", w.Balance-in.Amount)
	c.Status(http.StatusOK)
}

func WithdrawLocked(c *gin.Context) { // CALM g_locking
	uid := c.GetUint("uid")
	var in struct{ Amount int64 }
	if err := c.ShouldBindJSON(&in); err != nil || in.Amount <= 0 {
		c.Status(http.StatusBadRequest)
		return
	}
	err := DB.Transaction(func(tx *gorm.DB) error {
		var w Wallet
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_id = ?", uid).First(&w).Error; err != nil {
			return err
		}
		if w.Balance < in.Amount {
			return errors.New("insufficient")
		}
		return tx.Model(&w).Update("balance", w.Balance-in.Amount).Error
	})
	if err != nil {
		c.Status(http.StatusBadRequest)
	}
}

func WithdrawCond(c *gin.Context) { // CALM g_cond
	uid := c.GetUint("uid")
	var in struct{ Amount int64 }
	if err := c.ShouldBindJSON(&in); err != nil || in.Amount <= 0 {
		c.Status(http.StatusBadRequest)
		return
	}
	res := DB.Model(&Wallet{}).Where("user_id = ? AND balance >= ?", uid, in.Amount).Update("balance", gorm.Expr("balance - ?", in.Amount))
	if res.RowsAffected == 0 {
		c.Status(http.StatusBadRequest)
		return
	}
	c.Status(http.StatusOK)
}

func WithdrawMutex(c *gin.Context) { // CALM g_mutex
	uid := c.GetUint("uid")
	mu.Lock()
	defer mu.Unlock()
	var w Wallet
	DB.Where("user_id = ?", uid).First(&w)
	if w.Balance < 100 {
		c.Status(http.StatusBadRequest)
		return
	}
	DB.Model(&w).Update("balance", w.Balance-100)
	c.Status(http.StatusOK)
}

func RedeemCoupon(c *gin.Context) { // RACE g_redeem
	uid := c.GetUint("uid")
	var in struct{ CouponID uint }
	if err := c.ShouldBindJSON(&in); err != nil {
		c.Status(http.StatusBadRequest)
		return
	}
	var n int64
	DB.Model(&Redemption{}).Where("user_id = ? AND coupon_id = ?", uid, in.CouponID).Count(&n)
	if n > 0 {
		c.Status(http.StatusConflict)
		return
	}
	DB.Create(&Redemption{UserID: uid, CouponID: in.CouponID})
	DB.Model(&Wallet{}).Where("user_id = ?", uid).Update("balance", gorm.Expr("balance + ?", 1000))
	c.Status(http.StatusOK)
}

func DailyReward(c *gin.Context) { // CALM g_unique
	uid := c.GetUint("uid")
	if err := DB.Create(&Reward{UserID: uid, Day: today()}).Error; err != nil {
		c.Status(http.StatusConflict)
		return
	}
	DB.Model(&Wallet{}).Where("user_id = ?", uid).Update("balance", gorm.Expr("balance + ?", 10))
	c.Status(http.StatusOK)
}

func ShowWallet(c *gin.Context) { // CALM g_show
	var w Wallet
	if err := DB.Where("user_id = ?", c.GetUint("uid")).First(&w).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if w.Balance < 0 {
		w.Balance = 0
	}
	c.JSON(http.StatusOK, w)
}

func today() string { return "" }

func needLogin(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	c.Next()
}

func main() {
	r := gin.Default()
	a := r.Group("/", needLogin)
	a.POST("/wallet/withdraw", Withdraw)
	a.POST("/wallet/withdraw2", WithdrawLocked)
	a.POST("/wallet/withdraw3", WithdrawCond)
	a.POST("/wallet/withdraw4", WithdrawMutex)
	a.POST("/coupon/redeem", RedeemCoupon)
	a.POST("/reward/daily", DailyReward)
	a.GET("/wallet", ShowWallet)
	r.Run()
}
""",
    },
    "re_cs": {
        "App.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
        "Data.cs": r"""using Microsoft.EntityFrameworkCore;

public class Wallet { public int Id { get; set; } public string UserId { get; set; } public decimal Balance { get; set; } }
public class Voucher { public int Id { get; set; } public string Code { get; set; } public bool Redeemed { get; set; } public decimal Amount { get; set; } }

public class AppDb : DbContext
{
    public DbSet<Wallet> Wallets { get; set; }
    public DbSet<Voucher> Vouchers { get; set; }
}
""",
        "WalletController.cs": r"""using System.Data;
using System.Security.Claims;
using System.Threading;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[Authorize]
[ApiController]
[Route("wallet")]
public class WalletController : ControllerBase
{
    private static readonly SemaphoreSlim _one = new(1, 1);
    private readonly AppDb _db;
    public WalletController(AppDb db) { _db = db; }
    private string Me => User.FindFirstValue(ClaimTypes.NameIdentifier);

    [HttpPost("withdraw")]
    public async Task<IActionResult> Withdraw(decimal amount) // RACE c_withdraw
    {
        var w = await _db.Wallets.SingleAsync(x => x.UserId == Me);
        if (amount <= 0 || w.Balance < amount) return BadRequest();
        w.Balance -= amount;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("withdraw2")]
    public async Task<IActionResult> WithdrawCond(decimal amount) // CALM c_execute_update
    {
        if (amount <= 0) return BadRequest();
        var n = await _db.Wallets.Where(x => x.UserId == Me && x.Balance >= amount).ExecuteUpdateAsync(s => s.SetProperty(x => x.Balance, x => x.Balance - amount));
        return n == 1 ? Ok() : BadRequest();
    }

    [HttpPost("withdraw3")]
    public async Task<IActionResult> WithdrawSem(decimal amount) // CALM c_semaphore
    {
        await _one.WaitAsync();
        try
        {
            var w = await _db.Wallets.SingleAsync(x => x.UserId == Me);
            if (amount <= 0 || w.Balance < amount) return BadRequest();
            w.Balance -= amount;
            await _db.SaveChangesAsync();
            return Ok();
        }
        finally { _one.Release(); }
    }

    [HttpPost("withdraw4")]
    public async Task<IActionResult> WithdrawSerializable(decimal amount) // CALM c_serializable
    {
        using var tx = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var w = await _db.Wallets.SingleAsync(x => x.UserId == Me);
        if (amount <= 0 || w.Balance < amount) return BadRequest();
        w.Balance -= amount;
        await _db.SaveChangesAsync();
        await tx.CommitAsync();
        return Ok();
    }

    [HttpPost("voucher")]
    public async Task<IActionResult> Voucher(string code) // RACE c_voucher
    {
        var v = await _db.Vouchers.FirstOrDefaultAsync(x => x.Code == code);
        if (v == null || v.Redeemed) return NotFound();
        v.Redeemed = true;
        var w = await _db.Wallets.SingleAsync(x => x.UserId == Me);
        w.Balance += v.Amount;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpGet]
    public async Task<IActionResult> Get() // CALM c_get
    {
        var w = await _db.Wallets.SingleOrDefaultAsync(x => x.UserId == Me);
        if (w == null) return NotFound();
        return Ok(new { w.Balance });
    }
}
""",
    },
    "re_php": {
        "composer.json": '{"require": {"laravel/framework": "^10"}}\n',
        "app/Models/Coupon.php": r"""<?php
namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Coupon extends Model
{
    protected $guarded = [];
}
""",
        "app/Models/User.php": r"""<?php
namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    protected $guarded = [];
}
""",
        "app/Models/Subscriber.php": r"""<?php
namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Subscriber extends Model
{
}
""",
        "app/Http/Controllers/RewardController.php": r"""<?php
namespace App\Http\Controllers;

use App\Models\Coupon;
use App\Models\Subscriber;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

class RewardController extends Controller
{
    public function buy(Request $request) // RACE l_save
    {
        $user = Auth::user();
        if ($user->points < $request->integer('cost')) {
            return response()->json([], 422);
        }
        $user->points = $user->points - $request->integer('cost');
        $user->save();
        return response()->json(['ok' => true]);
    }

    public function buyLocked(Request $request) // CALM l_cache_lock
    {
        return Cache::lock('buy:' . Auth::id(), 10)->block(5, function () use ($request) {
            $user = Auth::user()->fresh();
            if ($user->points < $request->integer('cost')) {
                return response()->json([], 422);
            }
            $user->points = $user->points - $request->integer('cost');
            $user->save();
            return response()->json(['ok' => true]);
        });
    }

    public function claim(Request $request) // CALM l_update_where
    {
        $n = DB::table('coupons')->where('code', $request->input('code'))->where('used', 0)->update(['used' => 1, 'user_id' => Auth::id()]);
        if (!$n) {
            abort(409);
        }
        Auth::user()->increment('points', 100);
        return response()->json(['ok' => true]);
    }

    public function claimPlain(Request $request) // RACE l_where_first
    {
        $coupon = DB::table('coupons')->where('code', $request->input('code'))->where('used', 0)->first();
        if (!$coupon) {
            abort(409);
        }
        DB::table('coupons')->where('id', $coupon->id)->update(['used' => 1]);
        Auth::user()->increment('points', 100);
        return response()->json(['ok' => true]);
    }

    public function subscribe(Request $request) // CALM l_subscriber
    {
        if (Subscriber::where('email', $request->input('email'))->exists()) {
            return back();
        }
        $s = new Subscriber();
        $s->email = $request->input('email');
        $s->save();
        return back();
    }

    public function topup(Request $request) // CALM l_upsert_wallet
    {
        $wallet = DB::table('wallets')->where('user_id', Auth::id())->first();
        if ($wallet) {
            DB::table('wallets')->where('id', $wallet->id)->update(['balance' => $wallet->balance + 10]);
        } else {
            DB::table('wallets')->insert(['user_id' => Auth::id(), 'balance' => 10]);
        }
        return back();
    }
}
""",
        "routes/web.php": r"""<?php
use App\Http\Controllers\RewardController;
use Illuminate\Support\Facades\Route;

Route::middleware('auth')->group(function () {
    Route::post('/points/buy', [RewardController::class, 'buy']);
    Route::post('/points/buy2', [RewardController::class, 'buyLocked']);
    Route::post('/coupon/claim', [RewardController::class, 'claim']);
    Route::post('/coupon/claim2', [RewardController::class, 'claimPlain']);
    Route::post('/newsletter', [RewardController::class, 'subscribe']);
    Route::post('/wallet/topup', [RewardController::class, 'topup']);
});
""",
    },
    "re_wp": {
        "points-plugin.php": r"""<?php
/* Plugin Name: Points */
add_action('wp_ajax_spend_points', 'pp_spend_points');
add_action('wp_ajax_use_gift', 'pp_use_gift');
add_action('wp_ajax_use_gift2', 'pp_use_gift_once');

function pp_spend_points() { // RACE w_meta
    check_ajax_referer('pp');
    $uid = get_current_user_id();
    $cost = absint($_POST['cost']);
    $points = (int) get_user_meta($uid, 'points', true);
    if ($points < $cost) {
        wp_send_json_error('insufficient');
    }
    update_user_meta($uid, 'points', $points - $cost);
    wp_send_json_success();
}

function pp_use_gift() { // RACE w_gift
    global $wpdb;
    check_ajax_referer('pp');
    $card = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->prefix}gift_cards WHERE code = %s", $_POST['code']));
    if (!$card || $card->used) {
        wp_send_json_error('used');
    }
    $wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}gift_cards SET used = 1 WHERE id = %d", $card->id));
    pp_add_credit(get_current_user_id(), $card->amount);
    wp_send_json_success();
}

function pp_use_gift_once() { // CALM w_gift_cond
    global $wpdb;
    check_ajax_referer('pp');
    $n = $wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}gift_cards SET used = 1 WHERE code = %s AND used = 0", $_POST['code']));
    if ($n !== 1) {
        wp_send_json_error('used');
    }
    pp_add_credit(get_current_user_id(), 1000);
    wp_send_json_success();
}

function pp_add_credit($uid, $amount) {
    global $wpdb;
    $wpdb->query($wpdb->prepare("UPDATE {$wpdb->prefix}credits SET balance = balance + %d WHERE user_id = %d", $amount, $uid));
}
""",
    },
    "re_rails": {
        "Gemfile": r"""source 'https://rubygems.org'
gem 'rails'
""",
        "config/routes.rb": r"""Rails.application.routes.draw do
  post '/points/spend', to: 'points#spend'
  post '/points/spend2', to: 'points#spend_locked'
  post '/coupons/redeem', to: 'points#redeem'
  post '/coupons/redeem2', to: 'points#redeem_once'
  post '/events/:id/join', to: 'points#join'
  post '/events/:id/register', to: 'points#register'
  get '/points', to: 'points#show'
end
""",
        "app/controllers/application_controller.rb": r"""class ApplicationController < ActionController::Base
  before_action :authenticate_user!
end
""",
        "app/controllers/points_controller.rb": r"""class PointsController < ApplicationController
  def spend # RACE b_spend
    cost = params[:cost].to_i
    return head(:unprocessable_entity) if current_user.points < cost
    current_user.update!(points: current_user.points - cost)
    head :ok
  end

  def spend_locked # CALM b_with_lock
    cost = params[:cost].to_i
    current_user.with_lock do
      return head(:unprocessable_entity) if current_user.points < cost
      current_user.update!(points: current_user.points - cost)
    end
    head :ok
  end

  def redeem # RACE b_redeem
    coupon = Coupon.find_by!(code: params[:code])
    raise ActiveRecord::RecordNotFound if coupon.used?
    coupon.update!(used: true)
    current_user.increment!(:points, coupon.amount)
    head :ok
  end

  def redeem_once # CALM b_update_all
    n = Coupon.where(code: params[:code], used: false).update_all(used: true)
    return head(:conflict) if n.zero?
    current_user.increment!(:points, 100)
    head :ok
  end

  def join # RACE b_join
    if Participation.exists?(user_id: current_user.id, event_id: params[:id])
      return head :conflict
    end
    Participation.create!(user_id: current_user.id, event_id: params[:id])
    current_user.increment!(:points, 100)
    head :ok
  end

  def register # CALM b_unique
    Registration.create!(user_id: current_user.id, event_id: params[:id])
    current_user.increment!(:points, 100)
    head :ok
  rescue ActiveRecord::RecordNotUnique
    head :conflict
  end

  def show # CALM b_show
    return render(json: { points: 0 }) if current_user.points < 0
    render json: { points: current_user.points }
  end
end
""",
        "db/schema.rb": r"""ActiveRecord::Schema[7.0].define(version: 1) do
  create_table "users" do |t|
    t.integer "points", default: 0
  end
  create_table "coupons" do |t|
    t.string "code"
    t.boolean "used", default: false
    t.integer "amount"
  end
  create_table "participations" do |t|
    t.integer "user_id"
    t.integer "event_id"
  end
  create_table "registrations" do |t|
    t.integer "user_id"
    t.integer "event_id"
    t.index ["user_id", "event_id"], name: "one_each", unique: true
  end
end
""",
        "app/models/user.rb": r"""class User < ApplicationRecord
end
""",
        "app/models/coupon.rb": r"""class Coupon < ApplicationRecord
end
""",
        "app/models/participation.rb": r"""class Participation < ApplicationRecord
  validates :user_id, uniqueness: { scope: :event_id }
end
""",
        "app/models/registration.rb": r"""class Registration < ApplicationRecord
end
""",
    },
    # 실제 저장소에서 헛후보였던 꼴
    "rf_go": {
        "go.mod": r"""module rf

go 1.22

require (
	github.com/gin-gonic/gin v1.9.0
	gorm.io/gorm v1.25.0
)
""",
        "model/user.go": r"""package model

import (
	"errors"

	"gorm.io/gorm"
)

var DB *gorm.DB

type User struct {
	Id        int `gorm:"primaryKey"`
	Quota     int
	UsedQuota int
	Group     string
}

type Token struct {
	Id          int `gorm:"primaryKey"`
	Key         string
	RemainQuota int
	UsedQuota   int
}

type Channel struct {
	Id        int `gorm:"primaryKey"`
	UsedQuota int64
}

type TopUp struct {
	Id      int `gorm:"primaryKey"`
	TradeNo string
	Status  string
	UserId  int
	Amount  int
}

type Task struct {
	Id     int `gorm:"primaryKey"`
	UserId int
	Quota  int
	Status string
}

func GetUserQuota(id int) (quota int, err error) {
	err = DB.Model(&User{}).Where("id = ?", id).Select("quota").Find(&quota).Error
	return quota, err
}

func GetTokenByKey(key string) (*Token, error) {
	var token Token
	err := DB.Where("key = ?", key).First(&token).Error
	return &token, err
}

func GetTopUpByTradeNo(no string) *TopUp {
	var topUp TopUp
	if err := DB.Where("trade_no = ?", no).First(&topUp).Error; err != nil {
		return nil
	}
	return &topUp
}

func (t *TopUp) Update() error {
	return DB.Save(t).Error
}

func (t *Task) Update() error {
	return DB.Save(t).Error
}

func IncreaseUserQuota(id int, quota int) error {
	if quota < 0 {
		return errors.New("quota is negative")
	}
	return increaseUserQuota(id, quota)
}

func increaseUserQuota(id int, quota int) error {
	return DB.Model(&User{}).Where("id = ?", id).Update("quota", gorm.Expr("quota + ?", quota)).Error
}

func DecreaseUserQuota(id int, quota int) error {
	if quota < 0 {
		return errors.New("quota is negative")
	}
	return decreaseUserQuota(id, quota)
}

func decreaseUserQuota(id int, quota int) error {
	return DB.Model(&User{}).Where("id = ?", id).Update("quota", gorm.Expr("quota - ?", quota)).Error
}

func DecreaseTokenQuota(id int, quota int) error {
	return DB.Model(&Token{}).Where("id = ?", id).Updates(
		map[string]interface{}{
			"remain_quota": gorm.Expr("remain_quota - ?", quota),
			"used_quota":   gorm.Expr("used_quota + ?", quota),
		},
	).Error
}

func UpdateChannelUsedQuota(id int, quota int) {
	DB.Model(&Channel{}).Where("id = ?", id).Update("used_quota", gorm.Expr("used_quota + ?", quota))
}

func UpdateUserUsedQuota(id int, quota int) {
	DB.Model(&User{}).Where("id = ?", id).Update("used_quota", gorm.Expr("used_quota + ?", quota))
}

func BuyPlan(userId int, need int) error { // CALM g_for_update_option
	return DB.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := tx.Set("gorm:query_option", "FOR UPDATE").Where("id = ?", userId).First(&user).Error; err != nil {
			return err
		}
		if need > 0 && user.Quota < need {
			return errors.New("not enough")
		}
		if need > 0 {
			if err := tx.Model(&User{}).Where("id = ?", userId).Update("quota", gorm.Expr("quota - ?", need)).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func BuyPlanPlain(userId int, need int) error { // RACE g_plain_buy
	return DB.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := tx.Where("id = ?", userId).First(&user).Error; err != nil {
			return err
		}
		if need > 0 && user.Quota < need {
			return errors.New("not enough")
		}
		if need > 0 {
			if err := tx.Model(&User{}).Where("id = ?", userId).Update("quota", gorm.Expr("quota - ?", need)).Error; err != nil {
				return err
			}
		}
		return nil
	})
}
""",
        "service/quota.go": r"""package service

import (
	"errors"

	"rf/model"
)

type RelayInfo struct {
	UserId         int
	TokenId        int
	TokenKey       string
	TokenUnlimited bool
	ChannelId      int
}

func PostConsumeQuota(info *RelayInfo, quota int) error {
	var err error
	if quota > 0 {
		err = model.DecreaseUserQuota(info.UserId, quota)
	} else {
		err = model.IncreaseUserQuota(info.UserId, -quota)
	}
	return err
}

func PreConsumeToken(info *RelayInfo, quota int) error { // RACE g_token_quota
	if quota < 0 {
		return errors.New("negative")
	}
	token, err := model.GetTokenByKey(info.TokenKey)
	if err != nil {
		return err
	}
	if !info.TokenUnlimited && token.RemainQuota < quota {
		return errors.New("token quota is not enough")
	}
	return model.DecreaseTokenQuota(info.TokenId, quota)
}

func ChargeFee(info *RelayInfo, amount float64, ratio float64) bool { // CALM g_fee_amount
	fee := calcFee(amount, ratio)
	if fee <= 0 {
		return false
	}
	if err := PostConsumeQuota(info, fee); err != nil {
		return false
	}
	model.UpdateUserUsedQuota(info.UserId, fee)
	model.UpdateChannelUsedQuota(info.ChannelId, fee)
	return true
}

func calcFee(amount float64, ratio float64) int {
	quota := amount * ratio * 500000
	return int(quota)
}

func SettleTask(task *model.Task, actual int) { // CALM g_settle_delta
	pre := task.Quota
	delta := actual - pre
	if delta == 0 {
		return
	}
	if delta > 0 {
		model.DecreaseUserQuota(task.UserId, delta)
		model.UpdateUserUsedQuota(task.UserId, delta)
	} else {
		model.IncreaseUserQuota(task.UserId, -delta)
	}
	task.Quota = actual
	task.Update()
}
""",
        "service/poll.go": r"""package service

import (
	"time"

	"rf/model"
)

func fetchState(id int) string { return "" }

func PollTasks() {
	for {
		time.Sleep(15 * time.Second)
		var tasks []*model.Task
		model.DB.Where("status = ?", "RUNNING").Find(&tasks)
		for _, t := range tasks {
			finishTask(t)
		}
	}
}

func finishTask(task *model.Task) { // CALM g_poll_loop
	state := fetchState(task.Id)
	if task.Status == state {
		return
	}
	task.Status = state
	if state == "FAILURE" {
		RefundTask(task)
	}
	task.Update()
}

func RefundTask(task *model.Task) {
	model.IncreaseUserQuota(task.UserId, task.Quota)
}
""",
        "controller/relay.go": r"""package controller

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"rf/model"
	"rf/service"
)

func callUpstream(c *gin.Context) (int, error) { return 200, nil }

func SubmitImage(c *gin.Context) { // RACE g_check_then_charge
	info := &service.RelayInfo{UserId: c.GetInt("id"), ChannelId: c.GetInt("channel_id")}
	price := 100
	userQuota, err := model.GetUserQuota(info.UserId)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"message": err.Error()})
		return
	}
	if userQuota-price < 0 {
		c.JSON(http.StatusOK, gin.H{"message": "quota_not_enough"})
		return
	}
	code, err := callUpstream(c)
	if err != nil || code != 200 {
		return
	}
	defer func() {
		if code == 200 {
			service.PostConsumeQuota(info, price)
			model.UpdateUserUsedQuota(info.UserId, price)
			model.UpdateChannelUsedQuota(info.ChannelId, price)
		}
	}()
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func CountOnly(c *gin.Context) { // CALM g_statistics_only
	info := &service.RelayInfo{UserId: c.GetInt("id"), ChannelId: c.GetInt("channel_id")}
	userQuota, err := model.GetUserQuota(info.UserId)
	if err != nil || userQuota <= 0 {
		c.JSON(http.StatusOK, gin.H{"message": "quota_not_enough"})
		return
	}
	model.UpdateChannelUsedQuota(info.ChannelId, 1)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func BuyPlan(c *gin.Context) {
	if err := model.BuyPlan(c.GetInt("id"), 500); err != nil {
		c.JSON(http.StatusOK, gin.H{"message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func BuyPlanPlain(c *gin.Context) {
	if err := model.BuyPlanPlain(c.GetInt("id"), 500); err != nil {
		c.JSON(http.StatusOK, gin.H{"message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
""",
        "controller/topup.go": r"""package controller

import (
	"sync"

	"github.com/gin-gonic/gin"

	"rf/model"
)

var orderLocks sync.Map

func LockOrder(no string) {
	v, _ := orderLocks.LoadOrStore(no, &sync.Mutex{})
	v.(*sync.Mutex).Lock()
}

func UnlockOrder(no string) {
	if v, ok := orderLocks.Load(no); ok {
		v.(*sync.Mutex).Unlock()
	}
}

func verify(c *gin.Context) (string, bool) { return c.Query("trade_no"), c.Query("sign") != "" }

func PayNotify(c *gin.Context) { // CALM g_named_lock
	no, ok := verify(c)
	if !ok {
		return
	}
	LockOrder(no)
	defer UnlockOrder(no)
	topUp := model.GetTopUpByTradeNo(no)
	if topUp == nil {
		return
	}
	if topUp.Status == "pending" {
		topUp.Status = "success"
		if err := topUp.Update(); err != nil {
			return
		}
		model.IncreaseUserQuota(topUp.UserId, topUp.Amount)
	}
	c.String(200, "success")
}

func PayNotifyPlain(c *gin.Context) { // RACE g_no_lock_notify
	no, ok := verify(c)
	if !ok {
		return
	}
	topUp := model.GetTopUpByTradeNo(no)
	if topUp == nil {
		return
	}
	if topUp.Status == "pending" {
		topUp.Status = "success"
		if err := topUp.Update(); err != nil {
			return
		}
		model.IncreaseUserQuota(topUp.UserId, topUp.Amount)
	}
	c.String(200, "success")
}

func PayNotifyLateLock(c *gin.Context) { // RACE g_lock_too_late
	no, ok := verify(c)
	if !ok {
		return
	}
	topUp := model.GetTopUpByTradeNo(no)
	if topUp == nil {
		return
	}
	if topUp.Status == "pending" {
		LockOrder(no)
		defer UnlockOrder(no)
		topUp.Status = "success"
		topUp.Update()
		model.IncreaseUserQuota(topUp.UserId, topUp.Amount)
	}
	c.String(200, "success")
}
""",
        "main.go": r"""package main

import (
	"github.com/gin-gonic/gin"

	"rf/controller"
	"rf/service"
)

func auth(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
	c.Set("id", 1)
	c.Next()
}

func main() {
	go service.PollTasks()
	r := gin.Default()
	r.GET("/pay/notify", controller.PayNotify)
	r.GET("/pay/notify2", controller.PayNotifyPlain)
	r.GET("/pay/notify3", controller.PayNotifyLateLock)
	api := r.Group("/api", auth)
	api.POST("/image", controller.SubmitImage)
	api.POST("/count", controller.CountOnly)
	api.POST("/plan", controller.BuyPlan)
	api.POST("/plan2", controller.BuyPlanPlain)
	r.Run()
}
""",
    },
    "rf_shop": {
        "package.json": '{"name": "rf_shop", "dependencies": {"@nestjs/common": "10", "@nestjs/graphql": "12", "typeorm": "0.3"}}\n',
        "src/entity.ts": r"""import { Column, Entity, ManyToOne, OneToMany, PrimaryGeneratedColumn } from "typeorm";

@Entity()
export class Order {
  @PrimaryGeneratedColumn() id: number;
  @Column() state: string;
  @Column() total: number;
  @Column("simple-array") couponCodes: string[];
}

@Entity()
export class HistoryEntry {
  @PrimaryGeneratedColumn() id: number;
  @Column() type: string;
  @Column() orderId: number;
  @Column("simple-json") data: any;
}

@Entity()
export class Payment {
  @PrimaryGeneratedColumn() id: number;
  @Column() orderId: number;
  @Column() amount: number;
  @Column() refunded: number;
}

@Entity()
export class StoreCredit {
  @PrimaryGeneratedColumn() id: number;
  @Column() customerId: number;
  @Column() balance: number;
}
""",
        "src/result.ts": r"""export class ErrorResult {
  constructor(public readonly message: string) {}
}

export function isErrorResult(input: any): input is ErrorResult {
  return !!(input && input.message && ["ORDER_LIMIT_ERROR", "COUPON_CODE_INVALID", "REFUND_AMOUNT_ERROR", "INSUFFICIENT_STOCK"].includes(input.message));
}
""",
        "src/history.service.ts": r"""import { Injectable } from "@nestjs/common";
import { DataSource } from "typeorm";
import { HistoryEntry } from "./entity";

@Injectable()
export class HistoryService {
  constructor(private connection: DataSource) {}

  async createHistoryEntryForOrder(args: { orderId: number; type: string; data: any }) {
    const entry = new HistoryEntry();
    entry.orderId = args.orderId;
    entry.type = args.type;
    entry.data = args.data;
    return this.connection.getRepository(HistoryEntry).save(entry);
  }
}
""",
        "src/order.service.ts": r"""import { Injectable } from "@nestjs/common";
import { DataSource } from "typeorm";
import { Order, Payment, StoreCredit } from "./entity";
import { HistoryService } from "./history.service";
import { ErrorResult, isErrorResult } from "./result";

@Injectable()
export class OrderService {
  constructor(private connection: DataSource, private historyService: HistoryService) {}

  async applyCouponCode(orderId: number, couponCode: string) { // CALM n_history_only
    const order = await this.connection.getRepository(Order).findOne({ where: { id: orderId } });
    if (order.couponCodes.includes(couponCode)) {
      return order;
    }
    order.couponCodes.push(couponCode);
    await this.historyService.createHistoryEntryForOrder({ orderId: order.id, type: "ORDER_COUPON_APPLIED", data: { couponCode } });
    return this.connection.getRepository(Order).save(order);
  }

  async addFulfillment(orderId: number, lines: number[]) { // CALM n_error_result
    const result = await this.createFulfillment(orderId, lines);
    if (isErrorResult(result)) {
      return result;
    }
    await this.historyService.createHistoryEntryForOrder({ orderId, type: "ORDER_FULFILLMENT", data: { lines } });
    return result;
  }

  private async createFulfillment(orderId: number, lines: number[]) {
    return lines.length ? { orderId, lines } : new ErrorResult("ORDER_LIMIT_ERROR");
  }

  async cancelMany(ids: number[]) { // CALM n_more_than_one
    const orders = await this.connection.getRepository(Order).findByIds(ids);
    if (1 < orders.length) {
      return new ErrorResult("MULTIPLE_ORDERS");
    }
    await this.historyService.createHistoryEntryForOrder({ orderId: orders[0].id, type: "ORDER_CANCELLATION", data: {} });
    return orders[0];
  }

  async refundOrder(paymentId: number, amount: number) { // CALM n_admin_refund
    const payment = await this.connection.getRepository(Payment).findOne({ where: { id: paymentId } });
    if (payment.amount - payment.refunded < amount) {
      return new ErrorResult("REFUND_AMOUNT_ERROR");
    }
    payment.refunded += amount;
    return this.connection.getRepository(Payment).save(payment);
  }

  async payWithCredit(customerId: number, orderId: number) { // RACE n_store_credit
    const order = await this.connection.getRepository(Order).findOne({ where: { id: orderId } });
    const credit = await this.connection.getRepository(StoreCredit).findOne({ where: { customerId } });
    if (credit.balance < order.total) {
      return new ErrorResult("INSUFFICIENT_CREDIT");
    }
    credit.balance -= order.total;
    await this.connection.getRepository(StoreCredit).save(credit);
    order.state = "Paid";
    return this.connection.getRepository(Order).save(order);
  }
}
""",
        "src/api/resolvers/admin/order.resolver.ts": r"""import { Args, Mutation, Resolver } from "@nestjs/graphql";
import { UseGuards } from "@nestjs/common";
import { AuthGuard } from "../../auth.guard";
import { OrderService } from "../../../order.service";

@Resolver()
@UseGuards(AuthGuard)
export class OrderResolver {
  constructor(private orderService: OrderService) {}

  @Mutation()
  async refundOrder(@Args("paymentId") paymentId: number, @Args("amount") amount: number) {
    return this.orderService.refundOrder(paymentId, amount);
  }

  @Mutation()
  async cancelOrder(@Args("ids") ids: number[]) {
    return this.orderService.cancelMany(ids);
  }

  @Mutation()
  async addFulfillmentToOrder(@Args("orderId") orderId: number, @Args("lines") lines: number[]) {
    return this.orderService.addFulfillment(orderId, lines);
  }
}
""",
        "src/api/resolvers/shop/shop-order.resolver.ts": r"""import { Args, Context, Mutation, Resolver } from "@nestjs/graphql";
import { UseGuards } from "@nestjs/common";
import { AuthGuard } from "../../auth.guard";
import { OrderService } from "../../../order.service";

@Resolver()
@UseGuards(AuthGuard)
export class ShopOrderResolver {
  constructor(private orderService: OrderService) {}

  @Mutation()
  async applyCouponCode(@Args("orderId") orderId: number, @Args("couponCode") couponCode: string) {
    return this.orderService.applyCouponCode(orderId, couponCode);
  }

  @Mutation()
  async payWithCredit(@Context() ctx: any, @Args("orderId") orderId: number) {
    return this.orderService.payWithCredit(ctx.req.user.id, orderId);
  }
}
""",
        "src/api/auth.guard.ts": r"""import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from "@nestjs/common";

@Injectable()
export class AuthGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest();
    if (!req?.user) throw new UnauthorizedException();
    return true;
  }
}
""",
    },
    "rf_php": {
        "composer.json": '{"name": "rf/php", "require": {"laravel/framework": "^10.0"}}\n',
        "artisan": '<?php\n',
        "routes/api.php": r"""<?php
use App\Http\Controllers\SmsController;
use Illuminate\Support\Facades\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::post('/sms/send', [SmsController::class, 'send']);
    Route::post('/sms/queue', [SmsController::class, 'queue']);
    Route::post('/sms/quiet', [SmsController::class, 'quiet']);
    Route::post('/points/buy', [SmsController::class, 'buy']);
    Route::post('/points/buy2', [SmsController::class, 'buyRelative']);
});
""",
        "app/Models/Account.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Account extends Model { protected $fillable = ['sms_quota', 'points']; }
""",
        "app/Models/Payment.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Payment extends Model { protected $fillable = ['applied', 'amount', 'status_id']; }
""",
        "app/Models/Credit.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Credit extends Model { public function client() { return $this->belongsTo(Client::class); } }
""",
        "app/Models/Client.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Client extends Model { protected $fillable = ['balance']; public function contacts() { return $this->hasMany(ClientContact::class); } }
""",
        "app/Models/ClientContact.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class ClientContact extends Model { protected $fillable = ['email']; }
""",
        "app/Http/Controllers/SmsController.php": r"""<?php
namespace App\Http\Controllers;
use App\Jobs\SendSms;
use App\Models\Account;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;

class SmsController extends Controller
{
    public function send(Request $request) // RACE l_quota_controller
    {
        $account = Account::where('user_id', $request->user()->id)->first();
        if ($account->sms_quota <= 0) {
            abort(402);
        }
        $r = Http::post('https://sms.example.com/send', ['to' => $request->input('to')]);
        if ($r->successful()) {
            $account->decrement('sms_quota', 1);
        }
        return response()->noContent();
    }

    public function queue(Request $request)
    {
        SendSms::dispatch($request->user()->id, $request->input('to'));
        return response()->noContent();
    }

    public function quiet(Request $request) // CALM l_no_check_at_all
    {
        $account = Account::where('user_id', $request->user()->id)->first();
        $r = Http::post('https://sms.example.com/send', ['to' => $request->input('to')]);
        if (is_string($r->body())) {
            $account->decrement('sms_quota', 1);
        }
        return response()->noContent();
    }

    public function buy(Request $request) // RACE l_lost_update
    {
        $account = Account::where('user_id', $request->user()->id)->first();
        $account->points = $account->points - 100;
        $account->save();
        return response()->json(['left' => $account->points]);
    }

    public function buyRelative(Request $request) // CALM l_relative_no_check
    {
        Account::where('user_id', $request->user()->id)->decrement('points', 100);
        return response()->noContent();
    }
}
""",
        "app/Jobs/SendSms.php": r"""<?php
namespace App\Jobs;
use App\Models\Account;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Queue\Middleware\WithoutOverlapping;
use Illuminate\Support\Facades\Http;

class SendSms implements ShouldQueue
{
    public function __construct(public int $userId, public string $to) {}

    public function handle() // CALM l_job_without_overlapping
    {
        $account = Account::where('user_id', $this->userId)->first();
        if ($account->sms_quota == 0) {
            return;
        }
        $r = Http::post('https://sms.example.com/send', ['to' => $this->to]);
        if ($r->successful()) {
            $account->decrement('sms_quota', 1);
        }
    }

    public function middleware()
    {
        return [(new WithoutOverlapping($this->userId))->releaseAfter(60)];
    }
}
""",
        "app/Jobs/Util/Import.php": r"""<?php
namespace App\Jobs\Util;
use App\Models\Client;
use App\Models\Credit;
use Illuminate\Contracts\Queue\ShouldQueue;

class Import implements ShouldQueue
{
    public function __construct(public array $rows) {}

    public function handle() // CALM l_import_job
    {
        foreach ($this->rows as $row) {
            $credit = Credit::find($row['id']);
            $client = $credit->client;
            if ($credit->status_id == 4 && $credit->balance > 0) {
                $client->balance -= $credit->balance;
                $client->save();
            }
        }
    }
}
""",
        "app/Services/Books/PaymentTransformer.php": r"""<?php
namespace App\Services\Books;
use App\Models\Payment;

class PaymentTransformer
{
    public function build(array $data) // CALM l_copied_field
    {
        if (! $data['client_id']) {
            return null;
        }
        $payment = Payment::where('number', $data['number'])->first();
        if (! $payment) {
            $payment = new Payment();
        }
        $payment->amount = $data['amount'];
        $payment->applied = $data['applied'];
        $payment->save();
        return $payment;
    }
}
""",
        "app/Services/Credit/CreateInvitations.php": r"""<?php
namespace App\Services\Credit;
use App\Models\ClientContact;
use App\Models\Credit;

class CreateInvitations
{
    public function __construct(private Credit $credit) {}

    public function run() // CALM l_default_contact
    {
        $contacts = $this->credit->client->contacts;
        if ($contacts->count() == 0) {
            $this->createBlankContact();
        }
        return $this->credit;
    }

    private function createBlankContact()
    {
        $contact = new ClientContact();
        $contact->client_id = $this->credit->client_id;
        $contact->save();
    }
}
""",
    },
    "rf_java": {
        "pom.xml": '<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>rf_java</artifactId><version>1</version><packaging>war</packaging><dependencies><dependency><groupId>javax.servlet</groupId><artifactId>javax.servlet-api</artifactId><version>4.0.1</version></dependency></dependencies></project>\n',
        "src/main/java/a/TransferServlet.java": r"""package a;

import java.io.IOException;
import java.sql.*;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;

@WebServlet("/transfer")
public class TransferServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException { // RACE j_give_before_take
        String from = (String) req.getSession().getAttribute("user");
        String to = req.getParameter("to");
        int amount = Integer.parseInt(req.getParameter("amount"));
        // There is NO transaction around the two steps
        try (Connection con = Db.open()) {
            PreparedStatement credit = con.prepareStatement("UPDATE users SET balance = balance + ? WHERE name = ?");
            credit.setInt(1, amount);
            credit.setString(2, to);
            credit.executeUpdate();
            PreparedStatement debit = con.prepareStatement("UPDATE users SET balance = balance - ? WHERE name = ? AND balance >= ?");
            debit.setInt(1, amount);
            debit.setString(2, from);
            debit.setInt(3, amount);
            if (debit.executeUpdate() != 1) {
                throw new IllegalStateException("insufficient funds");
            }
        } catch (SQLException e) {
            res.sendError(500);
        }
    }
}
""",
        "src/main/java/a/SafeTransferServlet.java": r"""package a;

import java.io.IOException;
import java.sql.*;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;

@WebServlet("/transfer2")
public class SafeTransferServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException { // CALM j_give_first_in_tx
        String from = (String) req.getSession().getAttribute("user");
        String to = req.getParameter("to");
        int amount = Integer.parseInt(req.getParameter("amount"));
        Connection con = Db.open();
        try {
            con.setAutoCommit(false);
            PreparedStatement credit = con.prepareStatement("UPDATE users SET balance = balance + ? WHERE name = ?");
            credit.setInt(1, amount);
            credit.setString(2, to);
            credit.executeUpdate();
            PreparedStatement debit = con.prepareStatement("UPDATE users SET balance = balance - ? WHERE name = ? AND balance >= ?");
            debit.setInt(1, amount);
            debit.setString(2, from);
            debit.setInt(3, amount);
            if (debit.executeUpdate() != 1) {
                throw new IllegalStateException("insufficient funds");
            }
            con.commit();
        } catch (Exception e) {
            Db.rollback(con);
            res.sendError(500);
        }
    }

    @Override
    protected void doPut(HttpServletRequest req, HttpServletResponse res) throws IOException { // CALM j_take_first
        String from = (String) req.getSession().getAttribute("user");
        String to = req.getParameter("to");
        int amount = Integer.parseInt(req.getParameter("amount"));
        try (Connection con = Db.open()) {
            PreparedStatement debit = con.prepareStatement("UPDATE users SET balance = balance - ? WHERE name = ? AND balance >= ?");
            debit.setInt(1, amount);
            debit.setString(2, from);
            debit.setInt(3, amount);
            if (debit.executeUpdate() != 1) {
                throw new IllegalStateException("insufficient funds");
            }
            PreparedStatement credit = con.prepareStatement("UPDATE users SET balance = balance + ? WHERE name = ?");
            credit.setInt(1, amount);
            credit.setString(2, to);
            credit.executeUpdate();
        } catch (SQLException e) {
            res.sendError(500);
        }
    }
}
""",
        "src/main/java/a/Db.java": r"""package a;

import java.sql.*;

class Db {
    static Connection open() {
        try { return DriverManager.getConnection("jdbc:h2:mem:a"); } catch (SQLException e) { throw new RuntimeException(e); }
    }
    static void rollback(Connection c) {
        try { c.rollback(); } catch (SQLException e) { throw new RuntimeException(e); }
    }
}
""",
    },
    "rf_js": {
        "package.json": '{"name": "rf_js", "dependencies": {"express": "4", "sequelize": "6"}}\n',
        "app.js": r"""const express = require("express");
const { Op } = require("sequelize");
const { User, GiftCard, PointLedger, sequelize } = require("./models");
const { requireLogin } = require("./auth");

const app = express();
app.use(express.json());
app.use(requireLogin);

app.post("/send", async (req, res) => { // RACE s_give_before_take
  const amount = Number(req.body.amount);
  await User.increment({ balance: amount }, { where: { id: req.body.to } });
  const [n] = await User.decrement({ balance: amount }, { where: { id: req.user.id, balance: { [Op.gte]: amount } } });
  if (!n) return res.status(400).json({ error: "insufficient" });
  res.json({ ok: true });
});

app.post("/send2", async (req, res) => { // CALM s_take_before_give
  const amount = Number(req.body.amount);
  const [n] = await User.decrement({ balance: amount }, { where: { id: req.user.id, balance: { [Op.gte]: amount } } });
  if (!n) return res.status(400).json({ error: "insufficient" });
  await User.increment({ balance: amount }, { where: { id: req.body.to } });
  res.json({ ok: true });
});

app.post("/send3", async (req, res) => { // RACE s_give_before_check
  const amount = Number(req.body.amount);
  await User.increment({ balance: amount }, { where: { id: req.body.to } });
  const me = await User.findByPk(req.user.id);
  if (me.balance < amount) return res.status(400).json({ error: "insufficient" });
  me.balance -= amount;
  await me.save();
  res.json({ ok: true });
});

app.post("/spend", async (req, res) => { // RACE s_lost_update
  const me = await User.findByPk(req.user.id);
  await me.update({ points: me.points - 100 });
  res.json({ left: me.points });
});

app.post("/profile", async (req, res) => { // CALM s_level_up
  const me = await User.findByPk(req.user.id);
  me.nickname = req.body.nickname;
  me.credit_limit_note = "note";
  await me.save();
  res.json({ ok: true });
});

app.post("/ledger", async (req, res) => { // RACE s_ledger_history
  const had = await PointLedger.findOne({ where: { userId: req.user.id, reason: "signup" } });
  if (had) return res.status(409).end();
  await PointLedger.create({ userId: req.user.id, reason: "signup", amount: 1000 });
  res.json({ ok: true });
});

app.listen(3000);
""",
        "auth.js": r"""exports.requireLogin = (req, res, next) => {
  if (!req.user) return res.status(401).end();
  next();
};
""",
        "models.js": r"""const { Sequelize, DataTypes } = require("sequelize");
const sequelize = new Sequelize("sqlite::memory:");
const User = sequelize.define("User", { balance: DataTypes.INTEGER, points: DataTypes.INTEGER, nickname: DataTypes.STRING });
const GiftCard = sequelize.define("GiftCard", { code: DataTypes.STRING, used: DataTypes.BOOLEAN });
const PointLedger = sequelize.define("PointLedger", { userId: DataTypes.INTEGER, reason: DataTypes.STRING, amount: DataTypes.INTEGER });
module.exports = { sequelize, User, GiftCard, PointLedger };
""",
    },
    "rf_dj": {
        "manage.py": 'import django\n',
        "requirements.txt": 'django\n',
        "shop/__init__.py": '',
        "shop/models.py": r"""from django.contrib.auth.models import User
from django.db import models


class Wallet(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    balance = models.IntegerField(default=0)


class PointLog(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    amount = models.IntegerField()
    reason = models.CharField(max_length=30)
""",
        "shop/management/__init__.py": '',
        "shop/management/commands/__init__.py": '',
        "shop/management/commands/expire.py": r"""from django.core.management.base import BaseCommand

from shop.models import Wallet


class Command(BaseCommand):
    def handle(self, *args, **options):  # CALM d_command
        for w in Wallet.objects.all():
            if w.balance > 1000:
                w.balance -= 10
                w.save()
""",
        "shop/tasks.py": r"""from celery import shared_task

from .models import Wallet


@shared_task
def monthly_fee():  # CALM d_beat_task
    for w in Wallet.objects.filter(balance__gt=0):
        if w.balance >= 10:
            w.balance -= 10
            w.save()
""",
        "shop/views.py": r"""from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import JsonResponse

from .models import PointLog, Wallet


@login_required
def spend(request):  # RACE d_wallet
    w = Wallet.objects.get(user=request.user)
    if w.balance < 100:
        return JsonResponse({"error": 1}, status=400)
    w.balance -= 100
    w.save()
    return JsonResponse({"ok": 1})


@login_required
def spend_note(request):  # RACE d_comment_says_transaction
    # TODO: wrap in a transaction and use select_for_update
    w = Wallet.objects.get(user=request.user)
    if w.balance < 100:
        return JsonResponse({"error": 1}, status=400)
    w.balance -= 100
    w.save()
    return JsonResponse({"ok": 1})


@login_required
def give_first(request):  # RACE d_give_before_check
    other = Wallet.objects.get(user_id=request.POST["to"])
    amount = int(request.POST["amount"])
    other.balance += amount
    other.save()
    mine = Wallet.objects.get(user=request.user)
    if mine.balance < amount:
        return JsonResponse({"error": 1}, status=400)
    mine.balance -= amount
    mine.save()
    return JsonResponse({"ok": 1})


@login_required
@transaction.atomic
def locked(request):  # CALM d_locked_transfer
    mine = Wallet.objects.select_for_update().get(user=request.user)
    other = Wallet.objects.select_for_update().get(user_id=request.POST["to"])
    amount = int(request.POST["amount"])
    if mine.balance < amount:
        return JsonResponse({"error": 1}, status=400)
    mine.balance -= amount
    mine.save()
    other.balance += amount
    other.save()
    return JsonResponse({"ok": 1})
""",
        "shop/urls.py": r"""from django.urls import path

from . import views

urlpatterns = [
    path("spend", views.spend),
    path("spend_note", views.spend_note),
    path("give", views.give_first),
    path("locked", views.locked),
]
""",
    },
    # 버전 칸 · 음수로 바꾼 금액 · 준비한 쿼리문
    "rg_mysql": {
        "package.json": '{"name":"rg-mysql","dependencies":{"express":"4","mysql2":"3"}}\n',
        "src/server.js": r"""const express = require("express");
const mysql = require("mysql2/promise");
const app = express();
app.use(express.json());
const pool = mysql.createPool({ uri: process.env.DB_URL });

async function changePoints(userId, diff) {
  await pool.query("UPDATE users SET points = points + ? WHERE id = ?", [diff, userId]);
}

async function changePointsIfEnough(userId, diff) {
  const [r] = await pool.query("UPDATE users SET points = points + ? WHERE id = ? AND points + ? >= 0", [diff, userId, diff]);
  return r.affectedRows === 1;
}

app.post("/shop/buy", async (req, res) => {  // RACE m_negative_change
  const [rows] = await pool.query("SELECT points FROM users WHERE id = ?", [req.user.id]);
  const [items] = await pool.query("SELECT price FROM items WHERE id = ?", [req.body.itemId]);
  if (rows[0].points < items[0].price) return res.status(400).json({ error: "not enough points" });
  await changePoints(req.user.id, -items[0].price);
  await pool.query("INSERT INTO purchases (user_id, item_id) VALUES (?, ?)", [req.user.id, req.body.itemId]);
  res.json({ ok: true });
});

app.post("/shop/buy-safe", async (req, res) => {  // CALM m_negative_change_tied
  const [items] = await pool.query("SELECT price FROM items WHERE id = ?", [req.body.itemId]);
  const ok = await changePointsIfEnough(req.user.id, -items[0].price);
  if (!ok) return res.status(400).json({ error: "not enough points" });
  await pool.query("INSERT INTO purchases (user_id, item_id) VALUES (?, ?)", [req.user.id, req.body.itemId]);
  res.json({ ok: true });
});

app.post("/codes/use", async (req, res) => {  // RACE m_code_select_then_update
  const conn = await pool.getConnection();
  await conn.beginTransaction();
  const [[code]] = await conn.query("SELECT id, amount, used_at FROM promo_codes WHERE code = ?", [req.body.code]);
  if (!code || code.used_at) { await conn.rollback(); return res.sendStatus(409); }
  await conn.query("UPDATE promo_codes SET used_at = NOW(), user_id = ? WHERE id = ?", [req.user.id, code.id]);
  await conn.query("UPDATE users SET credit = credit + ? WHERE id = ?", [code.amount, req.user.id]);
  await conn.commit();
  res.json({ added: code.amount });
});

app.post("/codes/use-locked", async (req, res) => {  // CALM m_code_for_update
  const conn = await pool.getConnection();
  await conn.beginTransaction();
  const [[code]] = await conn.query("SELECT id, amount, used_at FROM promo_codes WHERE code = ? FOR UPDATE", [req.body.code]);
  if (!code || code.used_at) { await conn.rollback(); return res.sendStatus(409); }
  await conn.query("UPDATE promo_codes SET used_at = NOW(), user_id = ? WHERE id = ?", [req.user.id, code.id]);
  await conn.query("UPDATE users SET credit = credit + ? WHERE id = ?", [code.amount, req.user.id]);
  await conn.commit();
  res.json({ added: code.amount });
});

app.post("/codes/use-tied", async (req, res) => {  // CALM m_code_where_unused
  const [r] = await pool.query("UPDATE promo_codes SET used_at = NOW(), user_id = ? WHERE code = ? AND used_at IS NULL", [req.user.id, req.body.code]);
  if (r.affectedRows !== 1) return res.sendStatus(409);
  const [[code]] = await pool.query("SELECT amount FROM promo_codes WHERE code = ?", [req.body.code]);
  await pool.query("UPDATE users SET credit = credit + ? WHERE id = ?", [code.amount, req.user.id]);
  res.json({ added: code.amount });
});

app.get("/me/level", async (req, res) => {  // CALM m_only_reads
  const [rows] = await pool.query("SELECT points FROM users WHERE id = ?", [req.user.id]);
  if (rows[0].points > 1000) return res.json({ level: "gold" });
  res.json({ level: "silver" });
});

app.listen(3000);
""",
    },
    "rg_trade": {
        "package.json": '{"name":"rg-trade","dependencies":{"@nestjs/common":"10","@nestjs/core":"10","typeorm":"0.3"}}\n',
        "src/entities.ts": r"""import { Column, Entity, PrimaryGeneratedColumn, VersionColumn } from "typeorm";

@Entity()
export class Wallet {
  @PrimaryGeneratedColumn() id: number;
  @Column() userId: number;
  @Column() asset: string;
  @Column("decimal") available: string;
}

@Entity()
export class SellOrder {
  @PrimaryGeneratedColumn() id: number;
  @Column() sellerId: number;
  @Column("decimal") remaining: number;
  @Column() status: string;
}

@Entity()
export class Vault {
  @PrimaryGeneratedColumn() id: number;
  @Column() userId: number;
  @Column() balance: number;
  @VersionColumn() version: number;
}
""",
        "src/trade.controller.ts": r"""import { BadRequestException, Body, Controller, Param, Post, Req } from "@nestjs/common";
import { DataSource } from "typeorm";
import { SellOrder, Vault, Wallet } from "./entities";
import { ChainService } from "./chain.service";

@Controller("trade")
export class TradeController {
  constructor(private readonly ds: DataSource, private readonly chain: ChainService) {}

  @Post("fill/:id")
  async fill(@Param("id") id: number, @Body() body: { qty: number }, @Req() req) {  // RACE t_fill_remaining
    const repo = this.ds.getRepository(SellOrder);
    const ask = await repo.findOneByOrFail({ id });
    if (ask.remaining < body.qty) throw new BadRequestException("not enough left");
    ask.remaining = ask.remaining - body.qty;
    await repo.save(ask);
    await this.ds.getRepository(Wallet).increment({ userId: req.user.id }, "available", body.qty);
    return ask;
  }

  @Post("withdraw")
  async withdraw(@Body() body: { amount: number; to: string }, @Req() req) {  // RACE t_withdraw_in_transaction
    return this.ds.transaction(async (m) => {
      const w = await m.findOne(Wallet, { where: { userId: req.user.id, asset: "USDT" } });
      if (Number(w.available) < body.amount) throw new BadRequestException("insufficient");
      const hash = await this.chain.send(body.to, body.amount);
      await m.decrement(Wallet, { id: w.id }, "available", body.amount);
      return { hash };
    });
  }

  @Post("withdraw-locked")
  async withdrawLocked(@Body() body: { amount: number; to: string }, @Req() req) {  // CALM t_withdraw_row_lock
    return this.ds.transaction(async (m) => {
      const w = await m.findOne(Wallet, { where: { userId: req.user.id, asset: "USDT" }, lock: { mode: "pessimistic_write" } });
      if (Number(w.available) < body.amount) throw new BadRequestException("insufficient");
      await m.decrement(Wallet, { id: w.id }, "available", body.amount);
      return this.chain.send(body.to, body.amount);
    });
  }

  @Post("fill-safe/:id")
  async fillSafe(@Param("id") id: number, @Body() body: { qty: number }, @Req() req) {  // CALM t_fill_conditional
    const r = await this.ds.createQueryBuilder().update(SellOrder).set({ remaining: () => `remaining - ${Number(body.qty)}` })
      .where("id = :id AND remaining >= :qty", { id, qty: body.qty }).execute();
    if (r.affected !== 1) throw new BadRequestException("not enough left");
    await this.ds.getRepository(Wallet).increment({ userId: req.user.id }, "available", body.qty);
    return { ok: true };
  }

  @Post("vault/take")
  async vaultTake(@Body() body: { amount: number }, @Req() req) {  // RACE t_version_not_compared
    const repo = this.ds.getRepository(Vault);
    const v = await repo.findOneByOrFail({ userId: req.user.id });
    if (v.balance < body.amount) throw new BadRequestException("insufficient");
    v.balance -= body.amount;
    await repo.save(v);
    return v;
  }

  @Post("cancel/:id")
  async cancel(@Param("id") id: number, @Req() req) {  // RACE t_cancel_returns_funds
    const repo = this.ds.getRepository(SellOrder);
    const o = await repo.findOneByOrFail({ id, sellerId: req.user.id });
    if (o.status !== "OPEN") throw new BadRequestException("closed");
    o.status = "CANCELLED";
    await repo.save(o);
    await this.ds.getRepository(Wallet).increment({ userId: req.user.id }, "available", o.remaining);
    return o;
  }
}
""",
        "src/chain.service.ts": r"""import { Injectable } from "@nestjs/common";

@Injectable()
export class ChainService {
  async send(to: string, amount: number): Promise<string> {
    const r = await fetch(process.env.SIGNER_URL, { method: "POST", body: JSON.stringify({ to, amount }) });
    return (await r.json()).hash;
  }
}
""",
    },
    "rg_prisma": {
        "package.json": '{"name":"rg-prisma","dependencies":{"express":"4","@prisma/client":"5"}}\n',
        "prisma/schema.prisma": r"""model Order {
  id     Int    @id @default(autoincrement())
  userId Int
  status String
  total  Int
}

model Wallet {
  id      Int @id @default(autoincrement())
  userId  Int @unique
  balance Int
}

model AirdropClaim {
  id      Int    @id @default(autoincrement())
  userId  Int
  dropId  Int
  @@unique([userId, dropId])
}

model SpinLog {
  id     Int      @id @default(autoincrement())
  userId Int
  day    String
}
""",
        "src/app.ts": r"""import express from "express";
import { PrismaClient, Prisma } from "@prisma/client";
const prisma = new PrismaClient();
const app = express();
app.use(express.json());

app.post("/orders/:id/refund", async (req, res) => {  // RACE p_refund_batch
  const order = await prisma.order.findFirst({ where: { id: Number(req.params.id), userId: req.user.id } });
  if (!order || order.status !== "PAID") return res.status(400).end();
  await prisma.$transaction([
    prisma.order.update({ where: { id: order.id }, data: { status: "REFUNDED" } }),
    prisma.wallet.update({ where: { userId: req.user.id }, data: { balance: { increment: order.total } } }),
  ]);
  res.json({ ok: true });
});

app.post("/orders/:id/refund-safe", async (req, res) => {  // CALM p_refund_update_many
  const order = await prisma.order.findFirst({ where: { id: Number(req.params.id), userId: req.user.id } });
  if (!order) return res.status(404).end();
  await prisma.$transaction(async (tx) => {
    const done = await tx.order.updateMany({ where: { id: order.id, status: "PAID" }, data: { status: "REFUNDED" } });
    if (done.count !== 1) throw new Error("already refunded");
    await tx.wallet.update({ where: { userId: req.user.id }, data: { balance: { increment: order.total } } });
  });
  res.json({ ok: true });
});

app.post("/airdrop/:id/claim", async (req, res) => {  // CALM p_unique_claim
  const dropId = Number(req.params.id);
  const had = await prisma.airdropClaim.findFirst({ where: { userId: req.user.id, dropId } });
  if (had) return res.status(409).end();
  try {
    await prisma.$transaction([
      prisma.airdropClaim.create({ data: { userId: req.user.id, dropId } }),
      prisma.wallet.update({ where: { userId: req.user.id }, data: { balance: { increment: 100 } } }),
    ]);
  } catch (e) {
    if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === "P2002") return res.status(409).end();
    throw e;
  }
  res.json({ ok: true });
});

app.post("/spin", async (req, res) => {  // RACE p_daily_spin
  const day = new Date().toISOString().slice(0, 10);
  const spins = await prisma.spinLog.count({ where: { userId: req.user.id, day } });
  if (spins >= 1) return res.status(429).json({ error: "come back tomorrow" });
  const prize = Math.floor(Math.random() * 100);
  await prisma.spinLog.create({ data: { userId: req.user.id, day } });
  await prisma.wallet.update({ where: { userId: req.user.id }, data: { balance: { increment: prize } } });
  res.json({ prize });
});

app.post("/me/email/verify", async (req, res) => {  // CALM p_no_benefit
  const u = await prisma.user.findUnique({ where: { id: req.user.id } });
  if (u.verified) return res.json({ ok: true });
  await prisma.user.update({ where: { id: u.id }, data: { verified: true } });
  res.json({ ok: true });
});
""",
    },
    "rg_spring": {
        "pom.xml": '<project><artifactId>rg</artifactId><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.mybatis.spring.boot</groupId><artifactId>mybatis-spring-boot-starter</artifactId></dependency></dependencies></project>\n',
        "src/main/java/com/rg/Account.java": r"""package com.rg;

import java.math.BigDecimal;
import javax.persistence.*;

@Entity
public class Account {
    @Id @GeneratedValue private Long id;
    private Long userId;
    private BigDecimal balance;

    public Long getId() { return id; }
    public BigDecimal getBalance() { return balance; }
    public void setBalance(BigDecimal balance) { this.balance = balance; }

    public void deposit(BigDecimal amount) {
        this.balance = this.balance.add(amount);
    }
}
""",
        "src/main/java/com/rg/AccountRepository.java": r"""package com.rg;

import java.math.BigDecimal;
import java.util.Optional;
import javax.persistence.LockModeType;
import org.springframework.data.jpa.repository.*;

public interface AccountRepository extends JpaRepository<Account, Long> {
    Optional<Account> findByUserId(Long userId);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select a from Account a where a.userId = :userId")
    Optional<Account> findForUpdate(Long userId);

    @Modifying
    @Query("update Account a set a.balance = a.balance - :amount where a.userId = :userId and a.balance >= :amount")
    int withdraw(Long userId, BigDecimal amount);
}
""",
        "src/main/java/com/rg/PaymentController.java": r"""package com.rg;

import java.math.BigDecimal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/pay")
public class PaymentController {
    private final AccountRepository accounts;
    private final StakeMapper stakes;

    public PaymentController(AccountRepository accounts, StakeMapper stakes) {
        this.accounts = accounts;
        this.stakes = stakes;
    }

    @Transactional
    @PostMapping("/spend")
    public String spend(@RequestAttribute Long userId, @RequestParam BigDecimal amount) {  // RACE s_negate_deposit
        Account acc = accounts.findByUserId(userId).orElseThrow();
        if (acc.getBalance().compareTo(amount) < 0) {
            throw new IllegalStateException("insufficient");
        }
        acc.deposit(amount.negate());
        accounts.save(acc);
        return "ok";
    }

    @Transactional
    @PostMapping("/spend-locked")
    public String spendLocked(@RequestAttribute Long userId, @RequestParam BigDecimal amount) {  // CALM s_find_for_update
        Account acc = accounts.findForUpdate(userId).orElseThrow();
        if (acc.getBalance().compareTo(amount) < 0) {
            throw new IllegalStateException("insufficient");
        }
        acc.setBalance(acc.getBalance().subtract(amount));
        accounts.save(acc);
        return "ok";
    }

    @Transactional
    @PostMapping("/spend-tied")
    public String spendTied(@RequestAttribute Long userId, @RequestParam BigDecimal amount) {  // CALM s_conditional_query
        if (accounts.withdraw(userId, amount) == 0) {
            throw new IllegalStateException("insufficient");
        }
        return "ok";
    }

    @Transactional
    @PostMapping("/unstake/{id}")
    public String unstake(@RequestAttribute Long userId, @PathVariable Long id) {  // RACE s_unstake_status
        Stake stake = stakes.selectById(id);
        if (stake == null || !stake.getUserId().equals(userId) || !"ACTIVE".equals(stake.getStatus())) {
            throw new IllegalStateException("not active");
        }
        stakes.updateStatus(id, "CLOSED");
        stakes.addBalance(userId, stake.getAmount());
        return "ok";
    }

    @Transactional
    @PostMapping("/unstake-safe/{id}")
    public String unstakeSafe(@RequestAttribute Long userId, @PathVariable Long id) {  // CALM s_unstake_close_active
        Stake stake = stakes.selectById(id);
        if (stake == null || !stake.getUserId().equals(userId)) {
            throw new IllegalStateException("not active");
        }
        int n = stakes.closeActive(id);
        if (n != 1) {
            throw new IllegalStateException("already closed");
        }
        stakes.addBalance(userId, stake.getAmount());
        return "ok";
    }
}
""",
        "src/main/java/com/rg/Stake.java": r"""package com.rg;

import java.math.BigDecimal;

public class Stake {
    private Long id;
    private Long userId;
    private BigDecimal amount;
    private String status;

    public Long getId() { return id; }
    public Long getUserId() { return userId; }
    public BigDecimal getAmount() { return amount; }
    public String getStatus() { return status; }
}
""",
        "src/main/java/com/rg/StakeMapper.java": r"""package com.rg;

import java.math.BigDecimal;
import org.apache.ibatis.annotations.*;

@Mapper
public interface StakeMapper {
    @Select("SELECT * FROM stake WHERE id = #{id}")
    Stake selectById(Long id);

    @Update("UPDATE stake SET status = #{status} WHERE id = #{id}")
    int updateStatus(@Param("id") Long id, @Param("status") String status);

    @Update("UPDATE stake SET status = 'CLOSED' WHERE id = #{id} AND status = 'ACTIVE'")
    int closeActive(Long id);

    @Update("UPDATE wallet SET balance = balance + #{amount} WHERE user_id = #{userId}")
    int addBalance(@Param("userId") Long userId, @Param("amount") BigDecimal amount);
}
""",
    },
    "rg_django": {
        "manage.py": 'import django\n',
        "requirements.txt": 'django\n',
        "shop/models.py": r"""from django.db import models


class Purse(models.Model):
    user = models.OneToOneField("auth.User", on_delete=models.CASCADE)
    coins = models.IntegerField(default=0)

    def add(self, n):
        self.coins += n
        self.save()

    def add_atomic(self, n):
        Purse.objects.filter(pk=self.pk).update(coins=models.F("coins") + n)


class LootBox(models.Model):
    price = models.IntegerField()
    left = models.IntegerField()


class QuestDone(models.Model):
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    quest = models.IntegerField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "quest"], name="one_per_quest")]
""",
        "shop/views.py": r"""from django.db import IntegrityError, transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404

from .models import LootBox, Purse, QuestDone


def open_box(request, box_id):  # RACE d_add_negative
    box = get_object_or_404(LootBox, pk=box_id)
    purse = Purse.objects.get(user=request.user)
    if purse.coins < box.price:
        return JsonResponse({"error": "coins"}, status=400)
    purse.add(-box.price)
    return JsonResponse({"left": purse.coins})


def open_box_atomic_update(request, box_id):  # RACE d_atomic_after_check
    box = get_object_or_404(LootBox, pk=box_id)
    purse = Purse.objects.get(user=request.user)
    if purse.coins < box.price:
        return JsonResponse({"error": "coins"}, status=400)
    purse.add_atomic(-box.price)
    return JsonResponse({"ok": True})


@transaction.atomic
def open_box_locked(request, box_id):  # CALM d_select_for_update
    box = get_object_or_404(LootBox, pk=box_id)
    purse = Purse.objects.select_for_update().get(user=request.user)
    if purse.coins < box.price:
        return JsonResponse({"error": "coins"}, status=400)
    purse.add(-box.price)
    return JsonResponse({"left": purse.coins})


def finish_quest(request, quest):  # CALM d_unique_quest
    try:
        with transaction.atomic():
            QuestDone.objects.create(user=request.user, quest=quest)
            Purse.objects.get(user=request.user).add_atomic(50)
    except IntegrityError:
        return JsonResponse({"error": "done"}, status=409)
    return JsonResponse({"ok": True})


def rename_box(request, box_id):  # CALM d_not_money
    box = get_object_or_404(LootBox, pk=box_id)
    if box.name == request.POST["name"]:
        return JsonResponse({"ok": True})
    box.name = request.POST["name"]
    box.save()
    return JsonResponse({"ok": True})
""",
        "shop/urls.py": r"""from django.urls import path

from . import views

urlpatterns = [
    path("box/<int:box_id>/open", views.open_box),
    path("box/<int:box_id>/open2", views.open_box_atomic_update),
    path("box/<int:box_id>/open3", views.open_box_locked),
    path("quest/<int:quest>/finish", views.finish_quest),
    path("box/<int:box_id>/name", views.rename_box),
]
""",
    },
    "rg_go": {
        "go.mod": r"""module rg

go 1.22

require (
	github.com/gin-gonic/gin v1.9.0
	gorm.io/gorm v1.25.0
)
""",
        "main.go": r"""package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var db *gorm.DB

type Wallet struct {
	ID      uint
	UserID  uint
	Balance int64
}

type CheckIn struct {
	ID     uint
	UserID uint
	Day    string
}

type DailyBonus struct {
	ID     uint
	UserID uint   `gorm:"uniqueIndex:idx_user_day"`
	Day    string `gorm:"uniqueIndex:idx_user_day"`
}

func pay(c *gin.Context) { // RACE g_switch_guard
	var req struct{ Amount int64 }
	if c.ShouldBindJSON(&req) != nil {
		return
	}
	var w Wallet
	db.First(&w, "user_id = ?", c.GetUint("uid"))
	switch {
	case req.Amount <= 0:
		c.Status(http.StatusBadRequest)
		return
	case w.Balance < req.Amount:
		c.Status(http.StatusPaymentRequired)
		return
	}
	db.Model(&w).Update("balance", w.Balance-req.Amount)
	c.Status(http.StatusOK)
}

func payLocked(c *gin.Context) { // CALM g_clause_locking
	var req struct{ Amount int64 }
	if c.ShouldBindJSON(&req) != nil {
		return
	}
	err := db.Transaction(func(tx *gorm.DB) error {
		var w Wallet
		tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&w, "user_id = ?", c.GetUint("uid"))
		if w.Balance < req.Amount {
			return gorm.ErrInvalidData
		}
		return tx.Model(&w).Update("balance", w.Balance-req.Amount).Error
	})
	if err != nil {
		c.Status(http.StatusPaymentRequired)
		return
	}
	c.Status(http.StatusOK)
}

func checkIn(c *gin.Context) { // RACE g_checkin_count
	uid, day := c.GetUint("uid"), c.Query("day")
	var n int64
	db.Model(&CheckIn{}).Where("user_id = ? AND day = ?", uid, day).Count(&n)
	if n > 0 {
		c.Status(http.StatusConflict)
		return
	}
	db.Create(&CheckIn{UserID: uid, Day: day})
	db.Model(&Wallet{}).Where("user_id = ?", uid).Update("balance", gorm.Expr("balance + ?", 10))
	c.Status(http.StatusOK)
}

func dailyBonus(c *gin.Context) { // CALM g_unique_index
	uid, day := c.GetUint("uid"), c.Query("day")
	var n int64
	db.Model(&DailyBonus{}).Where("user_id = ? AND day = ?", uid, day).Count(&n)
	if n > 0 {
		c.Status(http.StatusConflict)
		return
	}
	if err := db.Create(&DailyBonus{UserID: uid, Day: day}).Error; err != nil {
		c.Status(http.StatusConflict)
		return
	}
	db.Model(&Wallet{}).Where("user_id = ?", uid).Update("balance", gorm.Expr("balance + ?", 10))
	c.Status(http.StatusOK)
}

func payTied(c *gin.Context) { // CALM g_rows_affected
	var req struct{ Amount int64 }
	if c.ShouldBindJSON(&req) != nil {
		return
	}
	r := db.Model(&Wallet{}).Where("user_id = ? AND balance >= ?", c.GetUint("uid"), req.Amount).
		Update("balance", gorm.Expr("balance - ?", req.Amount))
	if r.RowsAffected == 0 {
		c.Status(http.StatusPaymentRequired)
		return
	}
	c.Status(http.StatusOK)
}

func main() {
	r := gin.Default()
	r.POST("/pay", pay)
	r.POST("/pay2", payLocked)
	r.POST("/pay3", payTied)
	r.POST("/checkin", checkIn)
	r.POST("/bonus", dailyBonus)
	r.Run()
}
""",
    },
    "rg_php": {
        "composer.json": '{"require":{"laravel/framework":"^10"}}\n',
        "routes/web.php": r"""<?php
use App\Http\Controllers\InviteController;
Route::middleware('auth')->group(function () {
    Route::post('/invite/{code}', [InviteController::class, 'accept']);
    Route::post('/invite2/{code}', [InviteController::class, 'acceptLocked']);
    Route::post('/invite3/{code}', [InviteController::class, 'acceptTied']);
    Route::post('/gift/{gift}/open', [InviteController::class, 'openGift']);
});
""",
        "app/Models/Invite.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Invite extends Model { protected $guarded = []; }
""",
        "app/Models/Gift.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Gift extends Model {
    protected $guarded = [];
    public function isOpened(): bool { return $this->opened_at !== null; }
}
""",
        "app/Http/Controllers/InviteController.php": r"""<?php
namespace App\Http\Controllers;

use App\Models\Gift;
use App\Models\Invite;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;

class InviteController extends Controller
{
    public function accept(Request $request, string $code)
    {  // RACE l_invite_first_or_fail
        $invite = Invite::where('code', $code)->whereNull('used_at')->firstOrFail();
        $invite->update(['used_at' => now(), 'user_id' => $request->user()->id]);
        $request->user()->increment('credits', 50);
        return back();
    }

    public function acceptLocked(Request $request, string $code)
    {  // CALM l_cache_lock_block
        return Cache::lock('invite:' . $code, 10)->block(3, function () use ($request, $code) {
            $invite = Invite::where('code', $code)->whereNull('used_at')->firstOrFail();
            $invite->update(['used_at' => now(), 'user_id' => $request->user()->id]);
            $request->user()->increment('credits', 50);
            return back();
        });
    }

    public function acceptTied(Request $request, string $code)
    {  // CALM l_update_count
        $n = Invite::where('code', $code)->whereNull('used_at')->update(['used_at' => now()]);
        if ($n === 0) {
            abort(409);
        }
        $request->user()->increment('credits', 50);
        return back();
    }

    public function openGift(Request $request, Gift $gift)
    {  // RACE l_model_question
        abort_if($gift->isOpened(), 409);
        $gift->opened_at = now();
        $gift->save();
        $request->user()->wallet->increment('balance', $gift->amount);
        return back();
    }
}
""",
        "public/redeem.php": r"""<?php
session_start();
$db = new mysqli('localhost', 'app', getenv('DB_PASS'), 'shop');

function redeem($db, $uid, $code)
{  // RACE y_select_unused_then_mark
    $st = $db->prepare('SELECT id, amount FROM vouchers WHERE code = ? AND used = 0');
    $st->bind_param('s', $code);
    $st->execute();
    $row = $st->get_result()->fetch_assoc();
    if (!$row) {
        return 'invalid';
    }
    $up = $db->prepare('UPDATE vouchers SET used = 1 WHERE id = ?');
    $up->bind_param('i', $row['id']);
    $up->execute();
    $add = $db->prepare('UPDATE users SET credit = credit + ? WHERE id = ?');
    $add->bind_param('ii', $row['amount'], $uid);
    $add->execute();
    return 'ok';
}

function redeemOnce($db, $uid, $code)
{  // CALM y_affected_rows
    $up = $db->prepare('UPDATE vouchers SET used = 1 WHERE code = ? AND used = 0');
    $up->bind_param('s', $code);
    $up->execute();
    if ($up->affected_rows !== 1) {
        return 'invalid';
    }
    $add = $db->prepare('UPDATE users SET credit = credit + 10 WHERE id = ?');
    $add->bind_param('i', $uid);
    $add->execute();
    return 'ok';
}

echo $_POST['mode'] === 'b' ? redeemOnce($db, $_SESSION['uid'], $_POST['code']) : redeem($db, $_SESSION['uid'], $_POST['code']);
""",
    },
    "rg_rails": {
        "Gemfile": "gem 'rails'\n",
        "config/routes.rb": r"""Rails.application.routes.draw do
  post '/orders/:id/refund', to: 'orders#refund'
  post '/orders/:id/refund2', to: 'orders#refund_locked'
  post '/coupons/:id/redeem', to: 'coupons#redeem'
  post '/bids/:id/accept', to: 'bids#accept'
end
""",
        "db/schema.rb": r"""ActiveRecord::Schema.define(version: 2024_01_01) do
  create_table "orders" do |t|
    t.integer "user_id"
    t.datetime "refunded_at"
    t.integer "total"
  end
  create_table "redemptions" do |t|
    t.integer "coupon_id"
    t.integer "user_id"
  end
  create_table "coupons" do |t|
    t.integer "limit"
  end
end
""",
        "app/models/order.rb": r"""class Order < ApplicationRecord
  belongs_to :user
end
""",
        "app/models/coupon.rb": r"""class Coupon < ApplicationRecord
  has_many :redemptions
end
""",
        "app/models/redemption.rb": r"""class Redemption < ApplicationRecord
  belongs_to :coupon
end
""",
        "app/controllers/orders_controller.rb": r"""class OrdersController < ApplicationController
  before_action :authenticate_user!

  def refund  # RACE r_refund_guard_line
    order = current_user.orders.find(params[:id])
    return head :conflict if order.refunded_at
    order.update!(refunded_at: Time.current)
    current_user.wallet.increment!(:balance, order.total)
    head :ok
  end

  def refund_locked  # CALM r_refund_with_lock
    order = current_user.orders.find(params[:id])
    order.with_lock do
      return head :conflict if order.refunded_at
      order.update!(refunded_at: Time.current)
      current_user.wallet.increment!(:balance, order.total)
    end
    head :ok
  end
end
""",
        "app/controllers/coupons_controller.rb": r"""class CouponsController < ApplicationController
  before_action :authenticate_user!

  def redeem  # RACE r_limit_by_count
    coupon = Coupon.find(params[:id])
    if coupon.redemptions.count >= coupon.limit
      return head :gone
    end
    coupon.redemptions.create!(user_id: current_user.id)
    head :ok
  end
end
""",
    },
    "rg_fast": {
        "requirements.txt": r"""fastapi
sqlalchemy
redis
""",
        "app/main.py": r"""from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel
from redis.asyncio import Redis
from sqlalchemy import select, update

from .db import get_session, current_user
from .models import Asset, DepositAddress
from .chain import broadcast

app = FastAPI()
redis = Redis()


class Out(BaseModel):
    to: str
    amount: int


@app.post("/assets/{asset_id}/withdraw")
async def withdraw(asset_id: int, body: Out, session=Depends(get_session), user=Depends(current_user)):  # RACE f_commit_after_send
    asset = (await session.execute(select(Asset).where(Asset.id == asset_id, Asset.user_id == user.id))).scalar_one()
    if asset.balance < body.amount:
        raise HTTPException(400, "insufficient")
    tx = await broadcast(body.to, body.amount)
    asset.balance -= body.amount
    await session.commit()
    return {"tx": tx}


@app.post("/assets/{asset_id}/withdraw2")
async def withdraw_locked(asset_id: int, body: Out, session=Depends(get_session), user=Depends(current_user)):  # CALM f_with_for_update
    asset = (await session.execute(select(Asset).where(Asset.id == asset_id, Asset.user_id == user.id).with_for_update())).scalar_one()
    if asset.balance < body.amount:
        raise HTTPException(400, "insufficient")
    asset.balance -= body.amount
    await session.commit()
    return {"tx": await broadcast(body.to, body.amount)}


@app.post("/assets/{asset_id}/withdraw3")
async def withdraw_tied(asset_id: int, body: Out, session=Depends(get_session), user=Depends(current_user)):  # CALM f_update_returning
    q = update(Asset).where(Asset.id == asset_id, Asset.user_id == user.id, Asset.balance >= body.amount).values(balance=Asset.balance - body.amount).returning(Asset.id)
    row = (await session.execute(q)).first()
    if row is None:
        raise HTTPException(400, "insufficient")
    await session.commit()
    return {"tx": await broadcast(body.to, body.amount)}


@app.post("/assets/{asset_id}/withdraw4")
async def withdraw_redis_lock(asset_id: int, body: Out, session=Depends(get_session), user=Depends(current_user)):  # CALM f_redis_lock
    async with redis.lock(f"asset:{asset_id}", timeout=10):
        asset = (await session.execute(select(Asset).where(Asset.id == asset_id, Asset.user_id == user.id))).scalar_one()
        if asset.balance < body.amount:
            raise HTTPException(400, "insufficient")
        asset.balance -= body.amount
        await session.commit()
    return {"tx": await broadcast(body.to, body.amount)}


@app.get("/assets/{asset_id}/address")
async def address(asset_id: int, session=Depends(get_session), user=Depends(current_user)):  # CALM f_make_address
    got = (await session.execute(select(DepositAddress).where(DepositAddress.asset_id == asset_id, DepositAddress.user_id == user.id))).scalar_one_or_none()
    if got is None:
        got = DepositAddress(asset_id=asset_id, user_id=user.id, value="new")
        session.add(got)
        await session.commit()
    return {"address": got.value}
""",
        "app/models.py": r"""from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class Asset(Base):
    __tablename__ = "assets"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer)
    balance = Column(Integer)


class DepositAddress(Base):
    __tablename__ = "deposit_addresses"
    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer)
    user_id = Column(Integer)
    value = Column(String)
""",
        "app/db.py": r"""async def get_session():
    yield None


async def current_user():
    return None
""",
        "app/chain.py": r"""import httpx


async def broadcast(to, amount):
    async with httpx.AsyncClient() as c:
        r = await c.post("http://signer/send", json={"to": to, "amount": amount})
    return r.json()["hash"]
""",
    },
    "rg_kt": {
        "build.gradle.kts": r"""plugins { kotlin("jvm") }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }
""",
        "src/main/kotlin/rg/Pass.kt": r"""package rg

import jakarta.persistence.*

@Entity
class Pass(@Id val id: Long, var usedCount: Int, val maxCount: Int, val ownerId: Long)

interface PassRepository : org.springframework.data.jpa.repository.JpaRepository<Pass, Long>
""",
        "src/main/kotlin/rg/PassController.kt": r"""package rg

import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import org.springframework.web.bind.annotation.*

@RestController
class PassController(private val passes: PassRepository) {
    private val lock = ReentrantLock()

    @PostMapping("/pass/{id}/use")
    fun use(@PathVariable id: Long): String {  // RACE k_require_then_plus
        val pass = passes.findById(id).orElseThrow()
        require(pass.usedCount < pass.maxCount) { "no uses left" }
        pass.usedCount += 1
        passes.save(pass)
        return "ok"
    }

    @PostMapping("/pass/{id}/use2")
    fun useLocked(@PathVariable id: Long): String = lock.withLock {  // CALM k_expression_with_lock
        val pass = passes.findById(id).orElseThrow()
        require(pass.usedCount < pass.maxCount) { "no uses left" }
        pass.usedCount += 1
        passes.save(pass)
        "ok"
    }

    @PostMapping("/pass/{id}/when")
    fun useWhen(@PathVariable id: Long): String {  // RACE k_when_guard
        val pass = passes.findById(id).orElseThrow()
        return when {
            pass.usedCount >= pass.maxCount -> "none"
            else -> {
                pass.usedCount++
                passes.save(pass)
                "ok"
            }
        }
    }
}
""",
    },
    "rg_cs": {
        "Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" /></ItemGroup></Project>\n',
        "Models.cs": r"""using System.ComponentModel.DataAnnotations;

namespace Shop;

public class Purse { public int Id { get; set; } public int UserId { get; set; } public decimal Balance { get; set; } }

public class SafePurse
{
    public int Id { get; set; }
    public int UserId { get; set; }
    public decimal Balance { get; set; }
    [Timestamp] public byte[] RowVersion { get; set; }
}

public class Bid { public int Id { get; set; } public int UserId { get; set; } public decimal Price { get; set; } public string Status { get; set; } }
""",
        "BidController.cs": r"""using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Shop;

[ApiController]
[Route("bids")]
public class BidController : ControllerBase
{
    private readonly AppDb _db;
    public BidController(AppDb db) => _db = db;

    [HttpPost]
    public async Task<IActionResult> Place(decimal price)
    {  // RACE c_not_enough_negated
        var purse = await _db.Purses.SingleAsync(p => p.UserId == Me());
        if (!(purse.Balance >= price)) return BadRequest();
        purse.Balance -= price;
        _db.Bids.Add(new Bid { UserId = Me(), Price = price, Status = "OPEN" });
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("safe")]
    public async Task<IActionResult> PlaceSafe(decimal price)
    {  // CALM c_row_version
        var purse = await _db.SafePurses.SingleAsync(p => p.UserId == Me());
        if (purse.Balance < price) return BadRequest();
        purse.Balance -= price;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("{id}/withdraw")]
    public async Task<IActionResult> Withdraw(int id)
    {  // RACE c_bid_withdraw_returns
        var bid = await _db.Bids.FirstOrDefaultAsync(b => b.Id == id && b.UserId == Me());
        if (bid == null || bid.Status != "OPEN") return NotFound();
        bid.Status = "WITHDRAWN";
        var purse = await _db.Purses.SingleAsync(p => p.UserId == Me());
        purse.Balance += bid.Price;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("{id}/withdraw2")]
    public async Task<IActionResult> WithdrawTied(int id)
    {  // CALM c_execute_update
        var n = await _db.Bids.Where(b => b.Id == id && b.UserId == Me() && b.Status == "OPEN")
            .ExecuteUpdateAsync(s => s.SetProperty(b => b.Status, "WITHDRAWN"));
        if (n == 0) return NotFound();
        var bid = await _db.Bids.AsNoTracking().FirstAsync(b => b.Id == id);
        await _db.Purses.Where(p => p.UserId == Me()).ExecuteUpdateAsync(s => s.SetProperty(p => p.Balance, p => p.Balance + bid.Price));
        return Ok();
    }

    private int Me() => int.Parse(User.FindFirst("sub")!.Value);
}
""",
        "AppDb.cs": r"""using Microsoft.EntityFrameworkCore;

namespace Shop;

public class AppDb : DbContext
{
    public DbSet<Purse> Purses => Set<Purse>();
    public DbSet<SafePurse> SafePurses => Set<SafePurse>();
    public DbSet<Bid> Bids => Set<Bid>();
}
""",
    },
    # Prisma · NestJS · Django · JPA · MyBatis · Go · C# · Ruby · Kotlin
    "rh_prisma": {
        "package.json": '{"name":"rh-prisma","dependencies":{"express":"4","@prisma/client":"5","stripe":"14"}}\n',
        "prisma/schema.prisma": r"""datasource db { provider = "postgresql" url = env("DATABASE_URL") }
model Wallet { id Int @id  userId Int  balance Int }
model Order { id Int @id  userId Int  status String  paymentId String  amount Int }
model Coupon { id Int @id  code String @unique  used Int  max Int  points Int }
model Claim { id Int @id @default(autoincrement())  address String }
model Drop { id Int @id @default(autoincrement())  address String @unique }
model User { id Int @id  points Int }
""",
        "src/app.js": r"""const express = require("express");
const { PrismaClient } = require("@prisma/client");
const stripe = require("stripe")(process.env.STRIPE_KEY);
const payout = require("./payout");
const prisma = new PrismaClient();
const app = express();
app.use(express.json());
app.use(require("./auth"));

app.post("/wallet/empty", async (req, res) => {  // RACE p_withdraw_all
  const w = await prisma.wallet.findFirst({ where: { userId: req.user.id } });
  if (!w || w.balance <= 0) return res.sendStatus(400);
  await payout.send(req.user.id, w.balance);
  await prisma.wallet.update({ where: { id: w.id }, data: { balance: { decrement: w.balance } } });
  res.json({ sent: w.balance });
});

app.post("/wallet/empty-tied", async (req, res) => {  // CALM p_withdraw_all_tied
  const w = await prisma.wallet.findFirst({ where: { userId: req.user.id } });
  if (!w || w.balance <= 0) return res.sendStatus(400);
  const done = await prisma.wallet.updateMany({ where: { id: w.id, balance: { gte: w.balance } }, data: { balance: { decrement: w.balance } } });
  if (done.count !== 1) return res.sendStatus(409);
  await payout.send(req.user.id, w.balance);
  res.json({ sent: w.balance });
});

async function checkCoupon(code) {
  const coupon = await prisma.coupon.findUnique({ where: { code } });
  if (!coupon) return { ok: false, why: "none" };
  if (coupon.used >= coupon.max) return { ok: false, why: "spent" };
  return { ok: true, coupon };
}

app.post("/coupon/answer", async (req, res) => {  // RACE p_check_answer
  const r = await checkCoupon(req.body.code);
  if (!r.ok) return res.status(400).json({ why: r.why });
  await prisma.user.update({ where: { id: req.user.id }, data: { points: { increment: r.coupon.points } } });
  await prisma.coupon.update({ where: { id: r.coupon.id }, data: { used: { increment: 1 } } });
  res.sendStatus(200);
});

app.post("/coupon/switch", async (req, res) => {  // RACE p_switch_true
  const coupon = await prisma.coupon.findUnique({ where: { code: req.body.code } });
  switch (true) {
    case !coupon:
      return res.sendStatus(404);
    case coupon.used >= coupon.max:
      return res.sendStatus(409);
  }
  await prisma.user.update({ where: { id: req.user.id }, data: { points: { increment: coupon.points } } });
  await prisma.coupon.update({ where: { id: coupon.id }, data: { used: { increment: 1 } } });
  res.sendStatus(200);
});

app.post("/orders/:id/refund", async (req, res) => {  // RACE p_refund_status
  const order = await prisma.order.findUnique({ where: { id: Number(req.params.id) } });
  if (order.userId !== req.user.id) return res.sendStatus(403);
  if (order.status !== "PAID") return res.sendStatus(409);
  await prisma.user.update({ where: { id: req.user.id }, data: { points: { increment: order.amount } } });
  await prisma.order.update({ where: { id: order.id }, data: { status: "REFUNDED" } });
  res.sendStatus(200);
});

app.post("/orders/:id/refund-key", async (req, res) => {  // CALM p_refund_idempotency_key
  const order = await prisma.order.findUnique({ where: { id: Number(req.params.id) } });
  if (order.userId !== req.user.id) return res.sendStatus(403);
  if (order.status !== "PAID") return res.sendStatus(409);
  await stripe.refunds.create({ payment_intent: order.paymentId }, { idempotencyKey: `refund-${order.id}` });
  await prisma.order.update({ where: { id: order.id }, data: { status: "REFUNDED" } });
  res.sendStatus(200);
});

app.post("/airdrop", async (req, res) => {  // RACE p_airdrop_then_note
  const { address } = req.body;
  if (await prisma.claim.findFirst({ where: { address } })) return res.sendStatus(409);
  await payout.sendTokens(address, 100);
  await prisma.claim.create({ data: { address } });
  res.sendStatus(200);
});

app.post("/airdrop/first", async (req, res) => {  // CALM p_airdrop_note_first
  const { address } = req.body;
  try {
    await prisma.drop.create({ data: { address } });
  } catch (e) {
    return res.sendStatus(409);
  }
  await payout.sendTokens(address, 100);
  res.sendStatus(200);
});

app.listen(3000);
""",
        "src/payout.js": r"""const { ethers } = require("ethers");
const wallet = new ethers.Wallet(process.env.HOT_KEY, new ethers.JsonRpcProvider(process.env.RPC));
exports.send = async (userId, amount) => wallet.sendTransaction({ to: await addressOf(userId), value: BigInt(amount) });
exports.sendTokens = async (to, amount) => token.connect(wallet).transfer(to, amount);
""",
        "src/auth.js": 'module.exports = (req, res, next) => { if (!req.session || !req.session.user) return res.sendStatus(401); req.user = req.session.user; next(); };\n',
    },
    "rh_nest": {
        "package.json": '{"name":"rh-nest","dependencies":{"@nestjs/common":"10","typeorm":"0.3","redlock":"5"}}\n',
        "src/wallet.entity.ts": r"""import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm';
@Entity()
export class Wallet {
  @PrimaryGeneratedColumn() id: number;
  @Column() userId: number;
  @Column() balance: number;
}
""",
        "src/wallet.controller.ts": r"""import { Body, Controller, Post, Req, UseGuards } from '@nestjs/common';
import { AuthGuard } from './auth.guard';
import { WalletService } from './wallet.service';

@Controller('wallet')
@UseGuards(AuthGuard)
export class WalletController {
  constructor(private readonly wallets: WalletService) {}
  @Post('plain') plain(@Req() req, @Body('amount') amount: number) { return this.wallets.plain(req.user.id, amount); }
  @Post('locked') locked(@Req() req, @Body('amount') amount: number) { return this.wallets.locked(req.user.id, amount); }
  @Post('builder') builder(@Req() req, @Body('amount') amount: number) { return this.wallets.builder(req.user.id, amount); }
  @Post('serial') serial(@Req() req, @Body('amount') amount: number) { return this.wallets.serial(req.user.id, amount); }
  @Post('red') red(@Req() req, @Body('amount') amount: number) { return this.wallets.red(req.user.id, amount); }
}
""",
        "src/auth.guard.ts": r"""import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
@Injectable()
export class AuthGuard implements CanActivate {
  canActivate(ctx: ExecutionContext) { if (!ctx.switchToHttp().getRequest().user) throw new UnauthorizedException(); return true; }
}
""",
        "src/wallet.service.ts": r"""import { BadRequestException, Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';
import Redlock from 'redlock';
import { Wallet } from './wallet.entity';

@Injectable()
export class WalletService {
  constructor(private readonly ds: DataSource, private readonly redlock: Redlock) {}

  async plain(userId: number, amount: number) {  // RACE n_tx_no_lock
    const qr = this.ds.createQueryRunner();
    await qr.startTransaction();
    const w = await qr.manager.findOne(Wallet, { where: { userId } });
    if (w.balance < amount) throw new BadRequestException();
    w.balance -= amount;
    await qr.manager.save(w);
    await qr.commitTransaction();
  }

  async locked(userId: number, amount: number) {  // CALM n_pessimistic
    const qr = this.ds.createQueryRunner();
    await qr.startTransaction();
    const w = await qr.manager.findOne(Wallet, { where: { userId }, lock: { mode: 'pessimistic_write' } });
    if (w.balance < amount) throw new BadRequestException();
    w.balance -= amount;
    await qr.manager.save(w);
    await qr.commitTransaction();
  }

  async builder(userId: number, amount: number) {  // CALM n_builder_lock
    await this.ds.transaction(async (m) => {
      const w = await m.createQueryBuilder(Wallet, 'w').setLock('pessimistic_write').where('w.userId = :userId', { userId }).getOne();
      if (w.balance < amount) throw new BadRequestException();
      w.balance -= amount;
      await m.save(w);
    });
  }

  async serial(userId: number, amount: number) {  // CALM n_serializable
    await this.ds.transaction('SERIALIZABLE', async (m) => {
      const w = await m.findOneBy(Wallet, { userId });
      if (w.balance < amount) throw new BadRequestException();
      w.balance -= amount;
      await m.save(w);
    });
  }

  async red(userId: number, amount: number) {  // CALM n_redlock
    await this.redlock.using([`wallet:${userId}`], 5000, async () => {
      const w = await this.ds.manager.findOneBy(Wallet, { userId });
      if (w.balance < amount) throw new BadRequestException();
      w.balance -= amount;
      await this.ds.manager.save(w);
    });
  }
}
""",
    },
    "rh_seq": {
        "package.json": '{"name":"rh-seq","dependencies":{"express":"4","sequelize":"6"}}\n',
        "models.js": r"""const { Sequelize, DataTypes } = require("sequelize");
const sequelize = new Sequelize(process.env.DB);
const Wallet = sequelize.define("Wallet", { userId: DataTypes.INTEGER, balance: DataTypes.INTEGER });
const Deposit = sequelize.define("Deposit", { txHash: { type: DataTypes.STRING, unique: true }, amount: DataTypes.INTEGER });
module.exports = { sequelize, Wallet, Deposit };
""",
        "app.js": r"""const express = require("express");
const { Op } = require("sequelize");
const { sequelize, Wallet, Deposit } = require("./models");
const app = express();
app.use(express.json());
app.use((req, res, next) => (req.session.user ? next() : res.sendStatus(401)));

app.post("/pay", async (req, res) => {  // RACE s_decrement_after_check
  const w = await Wallet.findOne({ where: { userId: req.session.user.id } });
  if (w.balance < req.body.amount) return res.sendStatus(402);
  await w.decrement("balance", { by: req.body.amount });
  res.sendStatus(200);
});

app.post("/pay-lock", async (req, res) => {  // CALM s_lock_update
  await sequelize.transaction(async (t) => {
    const w = await Wallet.findOne({ where: { userId: req.session.user.id }, lock: t.LOCK.UPDATE, transaction: t });
    if (w.balance < req.body.amount) throw new Error("poor");
    await w.decrement("balance", { by: req.body.amount, transaction: t });
  });
  res.sendStatus(200);
});

app.post("/pay-lock-true", async (req, res) => {  // CALM s_lock_true
  await sequelize.transaction(async (t) => {
    const w = await Wallet.findOne({ where: { userId: req.session.user.id }, lock: true, transaction: t });
    if (w.balance < req.body.amount) throw new Error("poor");
    await w.decrement("balance", { by: req.body.amount, transaction: t });
  });
  res.sendStatus(200);
});

app.post("/pay-tied", async (req, res) => {  // CALM s_where_gte
  const [n] = await Wallet.update({ balance: sequelize.literal(`balance - ${Number(req.body.amount)}`) }, { where: { userId: req.session.user.id, balance: { [Op.gte]: req.body.amount } } });
  if (!n) return res.sendStatus(402);
  res.sendStatus(200);
});

app.post("/deposit", async (req, res) => {  // RACE s_credit_then_note
  const { txHash, amount } = req.body;
  if (await Deposit.findOne({ where: { txHash } })) return res.sendStatus(409);
  await Wallet.increment({ balance: amount }, { where: { userId: req.session.user.id } });
  await Deposit.create({ txHash, amount });
  res.sendStatus(200);
});

app.post("/deposit/first", async (req, res) => {  // CALM s_note_then_credit
  const { txHash, amount } = req.body;
  await Deposit.create({ txHash, amount });
  await Wallet.increment({ balance: amount }, { where: { userId: req.session.user.id } });
  res.sendStatus(200);
});
app.listen(80);
""",
    },
    "rh_mem": {
        "package.json": '{"name":"rh-mem","dependencies":{"express":"4","ethers":"6"}}\n',
        "app.js": r"""const express = require("express");
const { ethers } = require("ethers");
const app = express();
app.use(express.json());
const used = new Set();
const signer = new ethers.Wallet(process.env.KEY);
const ledger = require("./ledger");

app.post("/voucher", async (req, res) => {  // CALM w_nonce_sync
  const { nonce, to, amount, sig } = req.body;
  if (ethers.verifyMessage(`${nonce}:${to}:${amount}`, sig) !== process.env.ISSUER) return res.sendStatus(401);
  if (used.has(nonce)) return res.sendStatus(409);
  used.add(nonce);
  await signer.sendTransaction({ to, value: amount });
  res.sendStatus(200);
});

app.post("/voucher/late", async (req, res) => {  // RACE w_nonce_after_send
  const { nonce, to, amount, sig } = req.body;
  if (ethers.verifyMessage(`${nonce}:${to}:${amount}`, sig) !== process.env.ISSUER) return res.sendStatus(401);
  if (used.has(nonce)) return res.sendStatus(409);
  await signer.sendTransaction({ to, value: amount });
  used.add(nonce);
  res.sendStatus(200);
});

app.post("/withdraw", async (req, res) => {  // RACE w_chain_then_debit
  const have = await ledger.balanceOf(req.session.userId);
  if (have < req.body.amount) return res.sendStatus(402);
  const tx = await signer.sendTransaction({ to: req.body.to, value: req.body.amount });
  await ledger.debit(req.session.userId, req.body.amount);
  res.json({ hash: tx.hash });
});

app.post("/withdraw/tied", async (req, res) => {  // CALM w_debit_tied_then_chain
  const ok = await ledger.debitIfEnough(req.session.userId, req.body.amount);
  if (!ok) return res.sendStatus(402);
  const tx = await signer.sendTransaction({ to: req.body.to, value: req.body.amount });
  res.json({ hash: tx.hash });
});
app.listen(80);
""",
        "ledger.js": r"""const { Pool } = require("pg");
const pool = new Pool();
exports.balanceOf = async (uid) => (await pool.query("SELECT balance FROM ledger WHERE user_id = $1", [uid])).rows[0].balance;
exports.debit = async (uid, amount) => pool.query("UPDATE ledger SET balance = balance - $2 WHERE user_id = $1", [uid, amount]);
exports.debitIfEnough = async (uid, amount) => (await pool.query("UPDATE ledger SET balance = balance - $2 WHERE user_id = $1 AND balance >= $2", [uid, amount])).rowCount === 1;
""",
    },
    "rh_dj": {
        "manage.py": '',
        "requirements.txt": r"""django
redis
""",
        "shop/models.py": r"""from django.db import models


class Wallet(models.Model):
    user = models.OneToOneField("auth.User", on_delete=models.CASCADE)
    balance = models.IntegerField(default=0)


class Order(models.Model):
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    amount = models.IntegerField()
    status = models.CharField(max_length=10)
""",
        "shop/urls.py": r"""from django.urls import path
from . import views

urlpatterns = [
    path("a", views.cache_lock), path("b", views.redis_lock), path("c", views.lock_other_row), path("d", views.nowait),
    path("e", views.match_status), path("f", views.f_expression_guard), path("g", views.unlocked_match),
]
""",
        "shop/views.py": r"""import redis
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.db import transaction
from django.db.models import F
from django.http import HttpResponse, JsonResponse

from .models import Order, Wallet

r = redis.Redis()


@login_required
def cache_lock(request):  # CALM d_cache_add
    if not cache.add(f"pay:{request.user.id}", 1, 10):
        return HttpResponse(status=429)
    try:
        w = Wallet.objects.get(user=request.user)
        amount = int(request.POST["amount"])
        if w.balance < amount:
            return HttpResponse(status=402)
        w.balance -= amount
        w.save()
    finally:
        cache.delete(f"pay:{request.user.id}")
    return HttpResponse("")


@login_required
def redis_lock(request):  # CALM d_redis_lock
    amount = int(request.POST["amount"])
    with r.lock(f"wallet:{request.user.id}", timeout=5):
        w = Wallet.objects.get(user=request.user)
        if w.balance < amount:
            return HttpResponse(status=402)
        w.balance -= amount
        w.save()
    return HttpResponse("")


@login_required
@transaction.atomic
def lock_other_row(request):  # RACE d_lock_other_row
    order = Order.objects.select_for_update().get(id=request.POST["order"], user=request.user)
    w = Wallet.objects.get(user=request.user)
    if w.balance < order.amount:
        return HttpResponse(status=402)
    w.balance -= order.amount
    w.save()
    order.status = "paid"
    order.save()
    return HttpResponse("")


@login_required
@transaction.atomic
def nowait(request):  # CALM d_nowait
    amount = int(request.POST["amount"])
    w = Wallet.objects.select_for_update(nowait=True).get(user=request.user)
    if w.balance < amount:
        return HttpResponse(status=402)
    w.balance = F("balance") - amount
    w.save()
    return HttpResponse("")


@login_required
@transaction.atomic
def match_status(request):  # CALM d_match_status_locked
    order = Order.objects.select_for_update().get(id=request.POST["order"], user=request.user)
    match order.status:
        case "paid":
            Wallet.objects.filter(user=request.user).update(balance=F("balance") + order.amount)
            order.status = "refunded"
            order.save()
        case _:
            return HttpResponse(status=409)
    return HttpResponse("")


@login_required
def f_expression_guard(request):  # CALM d_filter_gte
    amount = int(request.POST["amount"])
    n = Wallet.objects.filter(user=request.user, balance__gte=amount).update(balance=F("balance") - amount)
    if n == 0:
        return HttpResponse(status=402)
    return JsonResponse({"ok": True})


@login_required
def unlocked_match(request):  # RACE d_match_status
    order = Order.objects.get(id=request.POST["order"], user=request.user)
    match order.status:
        case "paid":
            Wallet.objects.filter(user=request.user).update(balance=F("balance") + order.amount)
            order.status = "refunded"
            order.save()
        case _:
            return HttpResponse(status=409)
    return HttpResponse("")
""",
    },
    "rh_jpa": {
        "pom.xml": '<project><artifactId>rhjpa</artifactId></project>\n',
        "src/main/java/p/Wallet.java": r"""package p;
import jakarta.persistence.*;
@Entity
public class Wallet {
    @Id Long id;
    Long userId;
    long balance;
    public long getBalance() { return balance; }
    public void setBalance(long b) { this.balance = b; }
}
""",
        "src/main/java/p/Order.java": r"""package p;
import jakarta.persistence.*;
@Entity
public class Order {
    @Id Long id;
    Long userId;
    long amount;
    String status;
    public Long getUserId() { return userId; }
    public long getAmount() { return amount; }
    public String getStatus() { return status; }
    public void setStatus(String s) { this.status = s; }
}
""",
        "src/main/java/p/WalletRepository.java": r"""package p;

import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface WalletRepository extends JpaRepository<Wallet, Long> {
    Wallet findByUserId(Long userId);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select w from Wallet w where w.userId = :userId")
    Wallet findLocked(@Param("userId") Long userId);

    @Modifying
    @Query("update Wallet w set w.balance = w.balance - :amount where w.userId = :userId and w.balance >= :amount")
    int withdraw(@Param("userId") Long userId, @Param("amount") long amount);

    @Modifying
    @Query("update Wallet w set w.balance = w.balance + :amount where w.userId = :userId")
    int deposit(@Param("userId") Long userId, @Param("amount") long amount);
}
""",
        "src/main/java/p/OrderRepository.java": r"""package p;
import org.springframework.data.jpa.repository.JpaRepository;
public interface OrderRepository extends JpaRepository<Order, Long> {}
""",
        "src/main/java/p/PayController.java": r"""package p;

import java.security.Principal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/pay")
public class PayController {
    private final PayService pay;
    private final RefundService refunds;

    public PayController(PayService pay, RefundService refunds) { this.pay = pay; this.refunds = refunds; }

    @PostMapping("/a") public void a(@AuthenticationPrincipal Me me, @RequestParam long amount) { pay.plain(me.getId(), amount); }
    @PostMapping("/b") public void b(@AuthenticationPrincipal Me me, @RequestParam long amount) { pay.locked(me.getId(), amount); }
    @PostMapping("/c") public void c(@AuthenticationPrincipal Me me, @RequestParam long amount) { pay.serial(me.getId(), amount); }
    @PostMapping("/d") public void d(@AuthenticationPrincipal Me me, @RequestParam long amount) { pay.redisson(me.getId(), amount); }
    @PostMapping("/e") public void e(@AuthenticationPrincipal Me me, @RequestParam long amount) { pay.tied(me.getId(), amount); }
    @PostMapping("/refund/{id}") public void refund(@AuthenticationPrincipal Me me, @PathVariable Long id) { refunds.refund(id); }
}
""",
        "src/main/java/p/AdminController.java": r"""package p;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {
    private final RefundService refunds;

    public AdminController(RefundService refunds) { this.refunds = refunds; }

    @PostMapping("/refund/{id}") public void refund(@PathVariable Long id) { refunds.refund(id); }
    @PostMapping("/force/{id}") public void force(@PathVariable Long id) { refunds.force(id); }
}
""",
        "src/main/java/p/PayService.java": r"""package p;

import org.redisson.api.RLock;
import org.redisson.api.RedissonClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;

@Service
public class PayService {
    private final WalletRepository wallets;
    private final RedissonClient redisson;

    public PayService(WalletRepository wallets, RedissonClient redisson) { this.wallets = wallets; this.redisson = redisson; }

    @Transactional
    public void plain(Long userId, long amount) {  // RACE j_plain
        Wallet w = wallets.findByUserId(userId);
        if (w.getBalance() < amount) throw new IllegalStateException("poor");
        w.setBalance(w.getBalance() - amount);
    }

    @Transactional
    public void locked(Long userId, long amount) {  // CALM j_locked
        Wallet w = wallets.findLocked(userId);
        if (w.getBalance() < amount) throw new IllegalStateException("poor");
        w.setBalance(w.getBalance() - amount);
    }

    @Transactional(isolation = Isolation.SERIALIZABLE)
    public void serial(Long userId, long amount) {  // CALM j_serializable
        Wallet w = wallets.findByUserId(userId);
        if (w.getBalance() < amount) throw new IllegalStateException("poor");
        w.setBalance(w.getBalance() - amount);
    }

    public void redisson(Long userId, long amount) {  // CALM j_redisson
        RLock lock = redisson.getLock("wallet:" + userId);
        lock.lock();
        try {
            Wallet w = wallets.findByUserId(userId);
            if (w.getBalance() < amount) throw new IllegalStateException("poor");
            w.setBalance(w.getBalance() - amount);
            wallets.save(w);
        } finally {
            lock.unlock();
        }
    }

    @Transactional
    public void tied(Long userId, long amount) {  // CALM j_tied
        if (wallets.withdraw(userId, amount) == 0) throw new IllegalStateException("poor");
    }
}
""",
        "src/main/java/p/RefundService.java": r"""package p;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RefundService {
    private final OrderRepository orders;
    private final WalletRepository wallets;

    public RefundService(OrderRepository orders, WalletRepository wallets) { this.orders = orders; this.wallets = wallets; }

    @Transactional
    public void refund(Long id) {  // RACE j_refund_shared
        Order o = orders.findById(id).orElseThrow();
        if (!"PAID".equals(o.getStatus())) throw new IllegalStateException("state");
        wallets.deposit(o.getUserId(), o.getAmount());
        o.setStatus("REFUNDED");
    }

    @Transactional
    public void force(Long id) {  // CALM j_refund_admin_only
        Order o = orders.findById(id).orElseThrow();
        if (!"PAID".equals(o.getStatus())) throw new IllegalStateException("state");
        wallets.deposit(o.getUserId(), o.getAmount());
        o.setStatus("REFUNDED");
    }
}
""",
    },
    "rh_mb": {
        "pom.xml": '<project><artifactId>rhmb</artifactId></project>\n',
        "src/main/java/p/EventController.java": r"""package p;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/event")
public class EventController {
    private final EventService event;

    public EventController(EventService event) { this.event = event; }

    @PostMapping("/join.do") public void join(@LoginUser Member me, @RequestParam String eventNo) { event.join(me.getMemberNo(), eventNo); }
    @PostMapping("/join2.do") public void join2(@LoginUser Member me, @RequestParam String eventNo) { event.joinLocked(me.getMemberNo(), eventNo); }
    @PostMapping("/point.do") public void point(@LoginUser Member me, @RequestParam long amt) { event.usePoint(me.getMemberNo(), amt); }
    @PostMapping("/point2.do") public void point2(@LoginUser Member me, @RequestParam long amt) { event.usePointTied(me.getMemberNo(), amt); }
}
""",
        "src/main/java/p/EventService.java": r"""package p;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class EventService {
    private final EventMapper eventMapper;
    private final PointMapper pointMapper;

    public EventService(EventMapper eventMapper, PointMapper pointMapper) { this.eventMapper = eventMapper; this.pointMapper = pointMapper; }

    @Transactional
    public void join(String memberNo, String eventNo) {  // RACE mb_count_then_insert
        int cnt = eventMapper.selectJoinCount(memberNo, eventNo);
        if (cnt > 0) {
            throw new BizException("이미 참여했습니다.");
        }
        eventMapper.insertJoin(memberNo, eventNo);
        pointMapper.addPoint(memberNo, 1000);
    }

    @Transactional
    public void joinLocked(String memberNo, String eventNo) {  // CALM mb_member_row_locked
        pointMapper.selectPointForUpdate(memberNo);
        int cnt = eventMapper.selectJoinCount(memberNo, eventNo);
        if (cnt > 0) {
            throw new BizException("이미 참여했습니다.");
        }
        eventMapper.insertJoin(memberNo, eventNo);
        pointMapper.addPoint(memberNo, 1000);
    }

    @Transactional
    public void usePoint(String memberNo, long amt) {  // RACE mb_point_check
        long point = pointMapper.selectPoint(memberNo);
        if (point < amt) {
            throw new BizException("포인트가 부족합니다.");
        }
        pointMapper.subtractPoint(memberNo, amt);
    }

    @Transactional
    public void usePointTied(String memberNo, long amt) {  // CALM mb_point_tied
        if (pointMapper.subtractIfEnough(memberNo, amt) != 1) {
            throw new BizException("포인트가 부족합니다.");
        }
    }
}
""",
        "src/main/java/p/EventMapper.java": r"""package p;
import org.apache.ibatis.annotations.*;
@Mapper
public interface EventMapper {
    int selectJoinCount(@Param("memberNo") String memberNo, @Param("eventNo") String eventNo);
    int insertJoin(@Param("memberNo") String memberNo, @Param("eventNo") String eventNo);
}
""",
        "src/main/java/p/PointMapper.java": r"""package p;
import org.apache.ibatis.annotations.*;
@Mapper
public interface PointMapper {
    long selectPoint(@Param("memberNo") String memberNo);
    long selectPointForUpdate(@Param("memberNo") String memberNo);
    int addPoint(@Param("memberNo") String memberNo, @Param("amt") long amt);
    int subtractPoint(@Param("memberNo") String memberNo, @Param("amt") long amt);
    int subtractIfEnough(@Param("memberNo") String memberNo, @Param("amt") long amt);
}
""",
        "src/main/resources/mapper/event.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="p.EventMapper">
  <select id="selectJoinCount" resultType="int">
    SELECT COUNT(*) FROM TB_EVENT_JOIN WHERE MEMBER_NO = #{memberNo} AND EVENT_NO = #{eventNo}
  </select>
  <insert id="insertJoin">
    INSERT INTO TB_EVENT_JOIN (MEMBER_NO, EVENT_NO, REG_DT) VALUES (#{memberNo}, #{eventNo}, SYSDATE)
  </insert>
</mapper>
""",
        "src/main/resources/mapper/point.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="p.PointMapper">
  <select id="selectPoint" resultType="long">SELECT POINT FROM TB_MEMBER WHERE MEMBER_NO = #{memberNo}</select>
  <select id="selectPointForUpdate" resultType="long">SELECT POINT FROM TB_MEMBER WHERE MEMBER_NO = #{memberNo} FOR UPDATE</select>
  <update id="addPoint">UPDATE TB_MEMBER SET POINT = POINT + #{amt} WHERE MEMBER_NO = #{memberNo}</update>
  <update id="subtractPoint">UPDATE TB_MEMBER SET POINT = POINT - #{amt} WHERE MEMBER_NO = #{memberNo}</update>
  <update id="subtractIfEnough">UPDATE TB_MEMBER SET POINT = POINT - #{amt} WHERE MEMBER_NO = #{memberNo} AND POINT &gt;= #{amt}</update>
</mapper>
""",
    },
    "rh_lara": {
        "composer.json": '{"require":{"laravel/framework":"^11"}}\n',
        "routes/web.php": r"""<?php
use App\Http\Controllers\WalletController;
Route::middleware('auth')->group(function () {
    Route::post('/w/a', [WalletController::class, 'plain']);
    Route::post('/w/b', [WalletController::class, 'cacheLock']);
    Route::post('/w/c', [WalletController::class, 'rowLock']);
    Route::post('/w/d', [WalletController::class, 'tied']);
    Route::post('/w/e', [WalletController::class, 'manualLock']);
});
""",
        "app/Models/Wallet.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Wallet extends Model { protected $guarded = []; }
""",
        "app/Models/Withdrawal.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Withdrawal extends Model { protected $guarded = []; }
""",
        "app/Http/Controllers/WalletController.php": r"""<?php
namespace App\Http\Controllers;

use App\Models\Wallet;
use App\Models\Withdrawal;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

class WalletController extends Controller
{
    public function plain(Request $request)  // RACE l_plain
    {
        $wallet = Wallet::where('user_id', $request->user()->id)->firstOrFail();
        if ($wallet->balance < $request->amount) {
            abort(402);
        }
        $wallet->decrement('balance', $request->amount);
        Withdrawal::create(['user_id' => $request->user()->id, 'amount' => $request->amount]);
    }

    public function cacheLock(Request $request)  // CALM l_cache_lock
    {
        return Cache::lock('withdraw:' . $request->user()->id, 10)->block(5, function () use ($request) {
            $wallet = Wallet::where('user_id', $request->user()->id)->firstOrFail();
            if ($wallet->balance < $request->amount) {
                abort(402);
            }
            $wallet->decrement('balance', $request->amount);
        });
    }

    public function rowLock(Request $request)  // CALM l_row_lock
    {
        DB::transaction(function () use ($request) {
            $wallet = Wallet::where('user_id', $request->user()->id)->lockForUpdate()->firstOrFail();
            if ($wallet->balance < $request->amount) {
                abort(402);
            }
            $wallet->decrement('balance', $request->amount);
        });
    }

    public function tied(Request $request)  // CALM l_where_balance
    {
        $ok = DB::table('wallets')->where('user_id', $request->user()->id)->where('balance', '>=', $request->amount)->decrement('balance', $request->amount);
        if (!$ok) {
            abort(402);
        }
        Withdrawal::create(['user_id' => $request->user()->id, 'amount' => $request->amount]);
    }

    public function manualLock(Request $request)  // CALM l_manual_lock
    {
        $lock = Cache::lock('withdraw:' . $request->user()->id, 10);
        if (!$lock->get()) {
            abort(429);
        }
        try {
            $wallet = Wallet::where('user_id', $request->user()->id)->firstOrFail();
            if ($wallet->balance < $request->amount) {
                abort(402);
            }
            $wallet->decrement('balance', $request->amount);
        } finally {
            $lock->release();
        }
    }
}
""",
    },
    "rh_go": {
        "go.mod": r"""module rh

go 1.22

require (
	github.com/gin-gonic/gin v1.9.0
	github.com/jmoiron/sqlx v1.3.5
	gorm.io/gorm v1.25.0
)
""",
        "main.go": r"""package main

import (
	"net/http"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Wallet struct {
	ID      int64
	UserID  int64
	Balance int64
}

type Pay struct {
	Amount int64 `json:"amount"`
}

type Shop struct {
	db   *sqlx.DB
	orm  *gorm.DB
	mu   sync.Mutex
}

func (s *Shop) SqlPlain(c *gin.Context) { // RACE g_sqlx_plain
	var p Pay
	if err := c.ShouldBindJSON(&p); err != nil {
		return
	}
	tx := s.db.MustBegin()
	var w Wallet
	tx.Get(&w, "SELECT * FROM wallets WHERE user_id = $1", c.GetInt64("uid"))
	if w.Balance < p.Amount {
		c.Status(http.StatusPaymentRequired)
		return
	}
	tx.MustExec("UPDATE wallets SET balance = balance - $1 WHERE id = $2", p.Amount, w.ID)
	tx.Commit()
}

func (s *Shop) SqlLocked(c *gin.Context) { // CALM g_sqlx_for_update
	var p Pay
	if err := c.ShouldBindJSON(&p); err != nil {
		return
	}
	tx := s.db.MustBegin()
	var w Wallet
	tx.Get(&w, "SELECT * FROM wallets WHERE user_id = $1 FOR UPDATE", c.GetInt64("uid"))
	if w.Balance < p.Amount {
		c.Status(http.StatusPaymentRequired)
		return
	}
	tx.MustExec("UPDATE wallets SET balance = balance - $1 WHERE id = $2", p.Amount, w.ID)
	tx.Commit()
}

func (s *Shop) Mutex(c *gin.Context) { // CALM g_mutex
	var p Pay
	if err := c.ShouldBindJSON(&p); err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var w Wallet
	s.orm.First(&w, "user_id = ?", c.GetInt64("uid"))
	if w.Balance < p.Amount {
		c.Status(http.StatusPaymentRequired)
		return
	}
	s.orm.Model(&w).Update("balance", w.Balance-p.Amount)
}

func (s *Shop) Clause(c *gin.Context) { // CALM g_clause_locking
	var p Pay
	if err := c.ShouldBindJSON(&p); err != nil {
		return
	}
	s.orm.Transaction(func(tx *gorm.DB) error {
		var w Wallet
		tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&w, "user_id = ?", c.GetInt64("uid"))
		if w.Balance < p.Amount {
			return ErrPoor
		}
		return tx.Model(&w).Update("balance", w.Balance-p.Amount).Error
	})
}

func (s *Shop) Switch(c *gin.Context) { // RACE g_switch_no_subject
	var p Pay
	if err := c.ShouldBindJSON(&p); err != nil {
		return
	}
	var w Wallet
	err := s.orm.First(&w, "user_id = ?", c.GetInt64("uid")).Error
	switch {
	case err != nil:
		c.Status(http.StatusNotFound)
		return
	case w.Balance < p.Amount:
		c.Status(http.StatusPaymentRequired)
		return
	}
	s.orm.Model(&w).Update("balance", gorm.Expr("balance - ?", p.Amount))
}

func main() {
	s := &Shop{}
	r := gin.Default()
	r.Use(Login())
	r.POST("/a", s.SqlPlain)
	r.POST("/b", s.SqlLocked)
	r.POST("/c", s.Mutex)
	r.POST("/d", s.Clause)
	r.POST("/e", s.Switch)
	r.Run()
}
""",
    },
    "rh_cs": {
        "Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" /></ItemGroup></Project>\n',
        "WalletController.cs": r"""using System.Data;
using System.Threading;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Shop;

public class Wallet { public int Id { get; set; } public int UserId { get; set; } public long Balance { get; set; } }

public class ShopDb : DbContext { public DbSet<Wallet> Wallets { get; set; } }

[ApiController]
[Authorize]
[Route("wallet")]
public class WalletController : ControllerBase
{
    private static readonly SemaphoreSlim Gate = new SemaphoreSlim(1, 1);
    private readonly ShopDb _db;

    public WalletController(ShopDb db) { _db = db; }

    private int Me => int.Parse(User.FindFirst("id").Value);

    [HttpPost("a")]
    public async Task<IActionResult> Plain(long amount) // RACE c_plain
    {
        var w = await _db.Wallets.FirstAsync(x => x.UserId == Me);
        if (w.Balance < amount) return StatusCode(402);
        w.Balance -= amount;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("b")]
    public async Task<IActionResult> Serial(long amount) // CALM c_serializable
    {
        await using var tx = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var w = await _db.Wallets.FirstAsync(x => x.UserId == Me);
        if (w.Balance < amount) return StatusCode(402);
        w.Balance -= amount;
        await _db.SaveChangesAsync();
        await tx.CommitAsync();
        return Ok();
    }

    [HttpPost("c")]
    public async Task<IActionResult> Semaphore(long amount) // CALM c_semaphore
    {
        await Gate.WaitAsync();
        try
        {
            var w = await _db.Wallets.FirstAsync(x => x.UserId == Me);
            if (w.Balance < amount) return StatusCode(402);
            w.Balance -= amount;
            await _db.SaveChangesAsync();
        }
        finally { Gate.Release(); }
        return Ok();
    }

    [HttpPost("d")]
    public async Task<IActionResult> Tied(long amount) // CALM c_execute_update_tied
    {
        var n = await _db.Wallets.Where(x => x.UserId == Me && x.Balance >= amount).ExecuteUpdateAsync(s => s.SetProperty(x => x.Balance, x => x.Balance - amount));
        if (n == 0) return StatusCode(402);
        return Ok();
    }
}
""",
    },
    "rh_rb": {
        "Gemfile": "gem 'rails'\n",
        "config/routes.rb": r"""Rails.application.routes.draw do
  post '/a', to: 'wallets#plain'
  post '/b', to: 'wallets#locked'
  post '/c', to: 'wallets#row'
  post '/d', to: 'wallets#tied'
  post '/e', to: 'claims#create'
  post '/f', to: 'drops#create'
end
""",
        "db/schema.rb": r"""ActiveRecord::Schema.define(version: 1) do
  create_table "wallets" do |t|
    t.integer "user_id"
    t.integer "balance"
  end
  create_table "claims" do |t|
    t.string "address"
  end
  create_table "drops" do |t|
    t.string "address"
    t.index ["address"], name: "index_drops_on_address", unique: true
  end
end
""",
        "app/models/wallet.rb": r"""class Wallet < ApplicationRecord
end
""",
        "app/models/claim.rb": r"""class Claim < ApplicationRecord
end
""",
        "app/models/drop.rb": r"""class Drop < ApplicationRecord
end
""",
        "app/controllers/wallets_controller.rb": r"""class WalletsController < ApplicationController
  before_action :authenticate_user!

  def plain # RACE r_plain
    w = Wallet.find_by!(user_id: current_user.id)
    return head :payment_required if w.balance < params[:amount].to_i
    w.decrement!(:balance, params[:amount].to_i)
    head :ok
  end

  def locked # CALM r_with_lock
    w = Wallet.find_by!(user_id: current_user.id)
    w.with_lock do
      return head :payment_required if w.balance < params[:amount].to_i
      w.decrement!(:balance, params[:amount].to_i)
    end
    head :ok
  end

  def row # CALM r_lock_find
    Wallet.transaction do
      w = Wallet.lock.find_by!(user_id: current_user.id)
      raise ActiveRecord::Rollback if w.balance < params[:amount].to_i
      w.update!(balance: w.balance - params[:amount].to_i)
    end
    head :ok
  end

  def tied # CALM r_update_all
    amount = params[:amount].to_i
    n = Wallet.where(user_id: current_user.id).where("balance >= ?", amount).update_all(["balance = balance - ?", amount])
    return head :payment_required if n.zero?
    head :ok
  end
end
""",
        "app/controllers/claims_controller.rb": r"""class ClaimsController < ApplicationController
  before_action :authenticate_user!

  def create # RACE r_exists_then_pay
    return head :conflict if Claim.exists?(address: params[:address])
    TokenSender.new.transfer(params[:address], 100)
    Claim.create!(address: params[:address])
    head :ok
  end
end
""",
        "app/controllers/drops_controller.rb": r"""class DropsController < ApplicationController
  before_action :authenticate_user!

  def create # CALM r_unique_first
    Drop.create!(address: params[:address])
    TokenSender.new.transfer(params[:address], 100)
    head :ok
  rescue ActiveRecord::RecordNotUnique
    head :conflict
  end
end
""",
    },
    "rh_kt": {
        "build.gradle.kts": 'plugins { kotlin("jvm") }\n',
        "src/main/kotlin/p/Wallet.kt": r"""package p

import jakarta.persistence.*

@Entity
class Wallet(@Id val id: Long, val userId: Long, var balance: Long)
""",
        "src/main/kotlin/p/WalletRepository.kt": r"""package p

import jakarta.persistence.LockModeType
import org.springframework.data.jpa.repository.JpaRepository
import org.springframework.data.jpa.repository.Lock

interface WalletRepository : JpaRepository<Wallet, Long> {
    fun findByUserId(userId: Long): Wallet

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    fun getByUserId(userId: Long): Wallet
}
""",
        "src/main/kotlin/p/WalletController.kt": r"""package p

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.bind.annotation.*

@RestController
@RequestMapping("/wallet")
class WalletController(private val wallets: WalletRepository) {
    private val gate = Mutex()

    @PostMapping("/a")
    @Transactional
    fun plain(@AuthenticationPrincipal me: Me, @RequestParam amount: Long) { // RACE k_plain
        val w = wallets.findByUserId(me.id)
        require(w.balance >= amount) { "poor" }
        w.balance -= amount
    }

    @PostMapping("/b")
    @Transactional
    fun locked(@AuthenticationPrincipal me: Me, @RequestParam amount: Long) { // CALM k_locked
        val w = wallets.getByUserId(me.id)
        require(w.balance >= amount) { "poor" }
        w.balance -= amount
    }

    @PostMapping("/c")
    suspend fun mutex(@AuthenticationPrincipal me: Me, @RequestParam amount: Long) { // CALM k_mutex
        gate.withLock {
            val w = wallets.findByUserId(me.id)
            require(w.balance >= amount) { "poor" }
            w.balance -= amount
            wallets.save(w)
        }
    }

    @PostMapping("/d")
    @Transactional
    fun whenArm(@AuthenticationPrincipal me: Me, @RequestParam amount: Long): String { // RACE k_when
        val w = wallets.findByUserId(me.id)
        return when {
            w.balance < amount -> "poor"
            else -> {
                w.balance -= amount
                "ok"
            }
        }
    }
}
""",
    },
    # 먼저 주고 나중에 적기 · 메모리에 둔 표시 · 체인 송금 · 다른 줄에 건 잠금 · 멱등 키
    "ri_orm": {
        "package.json": '{"name":"ri-orm","dependencies":{"@nestjs/common":"10","typeorm":"0.3"}}\n',
        "src/entities.ts": r"""import { Column, Entity, PrimaryGeneratedColumn, Unique } from "typeorm";
@Entity() export class Wallet { @PrimaryGeneratedColumn() id: number; @Column() userId: number; @Column() balance: number; }
@Entity() export class Order { @PrimaryGeneratedColumn() id: number; @Column() userId: number; @Column() amount: number; @Column() status: string; }
@Entity() @Unique(["eventId", "userId"]) export class Entry { @PrimaryGeneratedColumn() id: number; @Column() eventId: number; @Column() userId: number; }
@Entity() export class Stamp { @PrimaryGeneratedColumn() id: number; @Column() eventId: number; @Column() userId: number; }
""",
        "src/pay.controller.ts": r"""import { Body, ConflictException, Controller, HttpException, Param, Post, Req } from "@nestjs/common";
import { DataSource } from "typeorm";
import { Order, Stamp, Wallet } from "./entities";

@Controller("pay")
export class PayController {
  private done = new Set<string>();
  constructor(private readonly ds: DataSource, private readonly toss: TossClient) {}

  @Post(":id")
  async payOrder(@Req() req, @Param("id") id: string) {  // RACE o_lock_order_only
    return this.ds.transaction(async (m) => {
      const order = await m.findOne(Order, { where: { id: Number(id), userId: req.user.id }, lock: { mode: "pessimistic_write" } });
      const wallet = await m.findOne(Wallet, { where: { userId: req.user.id } });
      if (wallet.balance < order.amount) throw new HttpException("poor", 402);
      wallet.balance -= order.amount;
      await m.save(wallet);
      order.status = "PAID";
      await m.save(order);
    });
  }

  @Post("both/:id")
  async payBoth(@Req() req, @Param("id") id: string) {  // CALM o_lock_both
    return this.ds.transaction(async (m) => {
      const order = await m.findOne(Order, { where: { id: Number(id), userId: req.user.id }, lock: { mode: "pessimistic_write" } });
      const wallet = await m.findOne(Wallet, { where: { userId: req.user.id }, lock: { mode: "pessimistic_write" } });
      if (wallet.balance < order.amount) throw new HttpException("poor", 402);
      wallet.balance -= order.amount;
      await m.save(wallet);
      order.status = "PAID";
      await m.save(order);
    });
  }

  @Post("stamp/:event")
  async stamp(@Req() req, @Param("event") event: string) {  // CALM o_lock_event_then_stamp
    return this.ds.transaction(async (m) => {
      const eventId = Number(event);
      await m.findOne(Event, { where: { id: eventId }, lock: { mode: "pessimistic_write" } });
      if (await m.findOne(Stamp, { where: { eventId, userId: req.user.id } })) throw new ConflictException();
      await m.save(Stamp, { eventId, userId: req.user.id });
    });
  }

  @Post("refund/:id")
  async refund(@Param("id") id: string) {  // RACE o_memory_mark_after_refund
    if (this.done.has(id)) throw new ConflictException();
    await this.toss.refundPayment(id);
    this.done.add(id);
  }

  @Post("refund-first/:id")
  async refundFirst(@Param("id") id: string) {  // CALM o_memory_mark_before_refund
    if (this.done.has(id)) throw new ConflictException();
    this.done.add(id);
    await this.toss.refundPayment(id);
  }
}
""",
    },
    "ri_jpa": {
        "pom.xml": '<project><artifactId>ri-jpa</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>\n',
        "src/main/java/shop/Point.java": r"""package shop;
import jakarta.persistence.*;
@Entity
public class Point {
    @Id @GeneratedValue private Long id;
    private Long memberId;
    private int balance;
    public int getBalance() { return balance; }
    public void setBalance(int balance) { this.balance = balance; }
}
""",
        "src/main/java/shop/Payment.java": r"""package shop;
import jakarta.persistence.*;
@Entity
@Table(name = "payment", uniqueConstraints = @UniqueConstraint(columnNames = {"payment_key"}))
public class Payment {
    @Id @GeneratedValue private Long id;
    private String paymentKey;
    private Long memberId;
    public Payment(String paymentKey, Long memberId) { this.paymentKey = paymentKey; this.memberId = memberId; }
}
""",
        "src/main/java/shop/Topup.java": r"""package shop;
import jakarta.persistence.*;
@Entity
@Table(name = "topup")
public class Topup {
    @Id @GeneratedValue private Long id;
    private String receiptNo;
    private Long memberId;
    public Topup(String receiptNo, Long memberId) { this.receiptNo = receiptNo; this.memberId = memberId; }
}
""",
        "src/main/java/shop/Repos.java": r"""package shop;
import java.util.Optional;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.*;
interface OrderRepository extends JpaRepository<Order, Long> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select o from Order o where o.id = :id")
    Optional<Order> findByIdForUpdate(Long id);
}
interface MemberRepository extends JpaRepository<Member, Long> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select m from Member m where m.id = :id")
    Optional<Member> findByIdForUpdate(Long id);
}
interface PointRepository extends JpaRepository<Point, Long> { Point findByMemberId(Long memberId); }
interface PaymentRepository extends JpaRepository<Payment, Long> { boolean existsByPaymentKey(String paymentKey); }
interface TopupRepository extends JpaRepository<Topup, Long> { boolean existsByReceiptNo(String receiptNo); }
""",
        "src/main/java/shop/PointController.java": r"""package shop;
import java.security.Principal;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/points")
public class PointController {
    private final Set<String> used = ConcurrentHashMap.newKeySet();
    private OrderRepository orders;
    private MemberRepository members;
    private PointRepository points;
    private PaymentRepository payments;
    private TopupRepository topups;
    private PgClient pg;

    @Transactional
    @PostMapping("/pay/{orderId}")
    public void payOrder(@PathVariable Long orderId, Principal me) {  // RACE j_lock_order_only
        Order order = orders.findByIdForUpdate(orderId).orElseThrow();
        Point p = points.findByMemberId(Long.valueOf(me.getName()));
        if (p.getBalance() < order.getAmount()) throw new IllegalStateException("poor");
        p.setBalance(p.getBalance() - order.getAmount());
        points.save(p);
    }

    @Transactional
    @PostMapping("/spend")
    public void spend(@RequestParam int amount, Principal me) {  // CALM j_lock_member
        Long memberId = Long.valueOf(me.getName());
        members.findByIdForUpdate(memberId).orElseThrow();
        Point p = points.findByMemberId(memberId);
        if (p.getBalance() < amount) throw new IllegalStateException("poor");
        p.setBalance(p.getBalance() - amount);
        points.save(p);
    }

    @Transactional
    @PostMapping("/charge")
    public void charge(@RequestParam String paymentKey, @RequestParam int amount, Principal me) {  // CALM j_unique_in_tx
        Long memberId = Long.valueOf(me.getName());
        if (payments.existsByPaymentKey(paymentKey)) throw new IllegalStateException("dup");
        Point p = points.findByMemberId(memberId);
        p.setBalance(p.getBalance() + amount);
        points.save(p);
        payments.save(new Payment(paymentKey, memberId));
    }

    @Transactional
    @PostMapping("/topup")
    public void topup(@RequestParam String receiptNo, @RequestParam int amount, Principal me) {  // RACE j_no_unique_in_tx
        Long memberId = Long.valueOf(me.getName());
        if (topups.existsByReceiptNo(receiptNo)) throw new IllegalStateException("dup");
        Point p = points.findByMemberId(memberId);
        p.setBalance(p.getBalance() + amount);
        points.save(p);
        topups.save(new Topup(receiptNo, memberId));
    }

    @PostMapping("/refund/{paymentKey}")
    public void refund(@PathVariable String paymentKey) {  // RACE j_memory_contains_then_add
        if (used.contains(paymentKey)) throw new IllegalStateException("dup");
        pg.refund(paymentKey);
        used.add(paymentKey);
    }

    @PostMapping("/refund-once/{paymentKey}")
    public void refundOnce(@PathVariable String paymentKey) {  // CALM j_memory_add_decides
        if (!used.add(paymentKey)) throw new IllegalStateException("dup");
        pg.refund(paymentKey);
    }
}
""",
    },
    "ri_lara": {
        "composer.json": '{"require":{"laravel/framework":"11"}}\n',
        "artisan": '',
        "database/migrations/2024_01_01_000000_t.php": r"""<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\Schema;
return new class extends Migration {
    public function up(): void {
        Schema::create('payments', function ($t) { $t->id(); $t->string('payment_id')->unique(); $t->foreignId('user_id'); });
        Schema::create('wallets', function ($t) { $t->id(); $t->foreignId('user_id'); $t->integer('balance'); });
    }
};
""",
        "routes/web.php": r"""<?php
use App\Http\Controllers\TopupController;
use Illuminate\Support\Facades\Route;
Route::middleware('auth')->group(function () {
    Route::post('/topup', [TopupController::class, 'topup']);
    Route::post('/topup/tx', [TopupController::class, 'topupTx']);
    Route::post('/orders/{id}/pay', [TopupController::class, 'pay']);
    Route::post('/orders/{id}/pay-user', [TopupController::class, 'payUser']);
});
""",
        "app/Http/Controllers/TopupController.php": r"""<?php
namespace App\Http\Controllers;

use App\Models\Order;
use App\Models\Payment;
use App\Models\User;
use App\Models\Wallet;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class TopupController extends Controller
{
    public function topup(Request $request)  // RACE l_credit_then_unique_note
    {
        $id = $request->input('payment_id');
        if (Payment::where('payment_id', $id)->exists()) abort(409);
        $request->user()->increment('credits', $this->paid($id));
        Payment::create(['payment_id' => $id, 'user_id' => $request->user()->id]);
        return back();
    }

    public function topupTx(Request $request)  // CALM l_credit_and_note_in_tx
    {
        $id = $request->input('payment_id');
        if (Payment::where('payment_id', $id)->exists()) abort(409);
        DB::transaction(function () use ($request, $id) {
            $request->user()->increment('credits', $this->paid($id));
            Payment::create(['payment_id' => $id, 'user_id' => $request->user()->id]);
        });
        return back();
    }

    public function pay(Request $request, $id)  // RACE l_lock_order_only
    {
        DB::transaction(function () use ($request, $id) {
            $order = Order::where('id', $id)->lockForUpdate()->firstOrFail();
            $wallet = Wallet::where('user_id', $request->user()->id)->first();
            if ($wallet->balance < $order->amount) abort(402);
            $wallet->balance -= $order->amount;
            $wallet->save();
        });
        return back();
    }

    public function payUser(Request $request, $id)  // CALM l_lock_user_row
    {
        DB::transaction(function () use ($request, $id) {
            User::where('id', $request->user()->id)->lockForUpdate()->first();
            $order = Order::findOrFail($id);
            $wallet = Wallet::where('user_id', $request->user()->id)->first();
            if ($wallet->balance < $order->amount) abort(402);
            $wallet->balance -= $order->amount;
            $wallet->save();
        });
        return back();
    }

    private function paid($id) { return 10; }
}
""",
    },
    "ri_go": {
        "go.mod": r"""module ri/go

go 1.22

require (
	github.com/gin-gonic/gin v1.9.0
	gorm.io/gorm v1.25.0
)
""",
        "main.go": r"""package main

import (
	"net/http"
	"sync"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Wallet struct {
	ID      uint
	UserID  uint
	Balance int64
}

type Order struct {
	ID     uint
	UserID uint
	Amount int64
	Status string
}

type Faucet struct {
	mu   sync.Mutex
	seen map[string]bool
	db   *gorm.DB
	eth  EthClient
}

func main() {
	f := &Faucet{seen: map[string]bool{}}
	r := gin.Default()
	r.POST("/drip", f.Drip)
	r.POST("/drip/locked", f.DripLocked)
	r.POST("/orders/:id/pay", f.Pay)
	r.POST("/orders/:id/pay-both", f.PayBoth)
	r.Run()
}

func (f *Faucet) Drip(c *gin.Context) { // RACE g_map_mark_after_send
	to := c.PostForm("address")
	if f.seen[to] {
		c.Status(http.StatusConflict)
		return
	}
	if err := f.eth.SendTransaction(c, buildTx(to)); err != nil {
		c.Status(http.StatusBadGateway)
		return
	}
	f.seen[to] = true
	c.Status(http.StatusOK)
}

func (f *Faucet) DripLocked(c *gin.Context) { // CALM g_map_mark_locked
	to := c.PostForm("address")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen[to] {
		c.Status(http.StatusConflict)
		return
	}
	if err := f.eth.SendTransaction(c, buildTx(to)); err != nil {
		c.Status(http.StatusBadGateway)
		return
	}
	f.seen[to] = true
	c.Status(http.StatusOK)
}

func (f *Faucet) Pay(c *gin.Context) { // RACE g_lock_order_only
	uid := c.GetUint("user_id")
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var order Order
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&order, "id = ?", c.Param("id")).Error; err != nil {
			return err
		}
		var wallet Wallet
		if err := tx.First(&wallet, "user_id = ?", uid).Error; err != nil {
			return err
		}
		if wallet.Balance < order.Amount {
			return errPoor
		}
		wallet.Balance -= order.Amount
		return tx.Save(&wallet).Error
	})
	if err != nil {
		c.Status(http.StatusPaymentRequired)
	}
}

func (f *Faucet) PayBoth(c *gin.Context) { // CALM g_lock_wallet
	uid := c.GetUint("user_id")
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var order Order
		if err := tx.First(&order, "id = ?", c.Param("id")).Error; err != nil {
			return err
		}
		var wallet Wallet
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&wallet, "user_id = ?", uid).Error; err != nil {
			return err
		}
		if wallet.Balance < order.Amount {
			return errPoor
		}
		wallet.Balance -= order.Amount
		return tx.Save(&wallet).Error
	})
	if err != nil {
		c.Status(http.StatusPaymentRequired)
	}
}
""",
    },
    "ri_py": {
        "requirements.txt": r"""fastapi
web3
stripe
sqlalchemy
psycopg2
""",
        "main.py": r"""import uuid

import psycopg2
import stripe
from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session
from web3 import AsyncWeb3

from .deps import current_user, get_db
from .models import Order, Payment, Receipt, User

app = FastAPI()
w3 = AsyncWeb3()
used_nonces = set()
conn = psycopg2.connect("")


@app.post("/claim")
async def claim(nonce: str, to: str, sig: str):  # RACE y_nonce_after_send
    if nonce in used_nonces:
        raise HTTPException(409)
    check_sig(nonce, to, sig)
    await w3.eth.send_raw_transaction(build(to))
    used_nonces.add(nonce)
    return {}


@app.post("/claim/first")
async def claim_first(nonce: str, to: str, sig: str):  # CALM y_nonce_before_send
    if nonce in used_nonces:
        raise HTTPException(409)
    check_sig(nonce, to, sig)
    used_nonces.add(nonce)
    await w3.eth.send_raw_transaction(build(to))
    return {}


@app.post("/orders/{order_id}/refund")
def refund(order_id: int, db: Session = Depends(get_db), user=Depends(current_user)):  # CALM y_refund_same_key
    order = db.query(Order).filter(Order.id == order_id, Order.user_id == user.id).one()
    if order.status != "paid":
        raise HTTPException(409)
    stripe.Refund.create(payment_intent=order.payment_intent, idempotency_key=f"refund-{order.id}")
    order.status = "refunded"
    db.commit()
    return {}


@app.post("/orders/{order_id}/refund-random")
def refund_random(order_id: int, db: Session = Depends(get_db), user=Depends(current_user)):  # RACE y_refund_random_key
    order = db.query(Order).filter(Order.id == order_id, Order.user_id == user.id).one()
    if order.status != "paid":
        raise HTTPException(409)
    stripe.Refund.create(payment_intent=order.payment_intent, idempotency_key=str(uuid.uuid4()))
    order.status = "refunded"
    db.commit()
    return {}


@app.post("/credits/confirm")
def confirm(payment_id: str, db: Session = Depends(get_db), user=Depends(current_user)):  # CALM y_unique_one_commit
    if db.query(Payment).filter(Payment.payment_id == payment_id).first():
        raise HTTPException(409)
    me = db.query(User).filter(User.id == user.id).one()
    me.credits = User.credits + paid(payment_id)
    db.add(Payment(payment_id=payment_id, user_id=user.id))
    db.commit()
    return {}


@app.post("/credits/receipt")
def by_receipt(receipt_no: str, db: Session = Depends(get_db), user=Depends(current_user)):  # RACE y_no_unique_one_commit
    if db.query(Receipt).filter(Receipt.receipt_no == receipt_no).first():
        raise HTTPException(409)
    me = db.query(User).filter(User.id == user.id).one()
    me.credits = User.credits + paid(receipt_no)
    db.add(Receipt(receipt_no=receipt_no, user_id=user.id))
    db.commit()
    return {}


@app.post("/orders/{order_id}/pay")
def pay(order_id: int, user=Depends(current_user)):  # RACE y_sql_lock_order_only
    cur = conn.cursor()
    cur.execute("SELECT amount FROM orders WHERE id = %s FOR UPDATE", (order_id,))
    amount = cur.fetchone()[0]
    cur.execute("SELECT balance FROM wallets WHERE user_id = %s", (user.id,))
    balance = cur.fetchone()[0]
    if balance < amount:
        raise HTTPException(402)
    cur.execute("UPDATE wallets SET balance = balance - %s WHERE user_id = %s", (amount, user.id))
    conn.commit()
    return {}


@app.post("/orders/{order_id}/pay-wallet")
def pay_wallet(order_id: int, user=Depends(current_user)):  # CALM y_sql_lock_wallet
    cur = conn.cursor()
    cur.execute("SELECT amount FROM orders WHERE id = %s", (order_id,))
    amount = cur.fetchone()[0]
    cur.execute("SELECT balance FROM wallets WHERE user_id = %s FOR UPDATE", (user.id,))
    balance = cur.fetchone()[0]
    if balance < amount:
        raise HTTPException(402)
    cur.execute("UPDATE wallets SET balance = balance - %s WHERE user_id = %s", (amount, user.id))
    conn.commit()
    return {}
""",
        "models.py": r"""from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    credits = Column(Integer)


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer)
    status = Column(String)
    payment_intent = Column(String)


class Payment(Base):
    __tablename__ = "payments"
    id = Column(Integer, primary_key=True)
    payment_id = Column(String, unique=True)
    user_id = Column(Integer)


class Receipt(Base):
    __tablename__ = "receipts"
    id = Column(Integer, primary_key=True)
    receipt_no = Column(String)
    user_id = Column(Integer)
""",
    },
    "ri_chain": {
        "package.json": '{"name":"ri-chain","dependencies":{"express":"4","@prisma/client":"5","ethers":"6","@solana/web3.js":"1"}}\n',
        "prisma/schema.prisma": r"""model Transaction {
  id     Int    @id @default(autoincrement())
  txHash String @unique
  userId Int
}

model Account {
  id      Int @id
  balance Int
}

model Withdrawal {
  id     Int    @id
  userId Int
  status String
  amount Int
}
""",
        "app.js": r"""const express = require("express");
const { PrismaClient } = require("@prisma/client");
const { Connection, sendAndConfirmTransaction } = require("@solana/web3.js");
const { token, relayer } = require("./chain");
const prisma = new PrismaClient();
const connection = new Connection(process.env.RPC);
const app = express();
const claimed = {};
const lastDrip = new Map();
app.use(express.json());
app.use(login);

app.post("/deposits", async (req, res) => {  // RACE c_credit_then_transaction_row
  const { txHash } = req.body;
  if (await prisma.transaction.findUnique({ where: { txHash } })) return res.sendStatus(409);
  const amount = await amountOf(txHash);
  await prisma.account.update({ where: { id: req.user.id }, data: { balance: { increment: amount } } });
  await prisma.transaction.create({ data: { txHash, userId: req.user.id } });
  res.sendStatus(200);
});

app.post("/deposits/tx", async (req, res) => {  // CALM c_credit_and_row_in_tx
  const { txHash } = req.body;
  if (await prisma.transaction.findUnique({ where: { txHash } })) return res.sendStatus(409);
  const amount = await amountOf(txHash);
  await prisma.$transaction([
    prisma.account.update({ where: { id: req.user.id }, data: { balance: { increment: amount } } }),
    prisma.transaction.create({ data: { txHash, userId: req.user.id } }),
  ]);
  res.sendStatus(200);
});

app.post("/withdrawals/:id/send", async (req, res) => {  // RACE c_send_then_mark
  const w = await prisma.withdrawal.findUnique({ where: { id: Number(req.params.id) } });
  if (w.userId !== req.user.id) return res.sendStatus(403);
  if (w.status !== "PENDING") return res.sendStatus(409);
  await sendAndConfirmTransaction(connection, build(w.amount), [relayer]);
  await prisma.withdrawal.update({ where: { id: w.id }, data: { status: "SENT" } });
  res.sendStatus(200);
});

app.post("/withdrawals/:id/send-tied", async (req, res) => {  // CALM c_mark_tied_then_send
  const id = Number(req.params.id);
  const { count } = await prisma.withdrawal.updateMany({ where: { id, userId: req.user.id, status: "PENDING" }, data: { status: "SENT" } });
  if (count === 0) return res.sendStatus(409);
  const w = await prisma.withdrawal.findUnique({ where: { id } });
  await sendAndConfirmTransaction(connection, build(w.amount), [relayer]);
  res.sendStatus(200);
});

app.post("/airdrop", async (req, res) => {  // RACE c_object_mark_after_transfer
  const { address } = req.body;
  if (claimed[address]) return res.sendStatus(409);
  await token.transfer(address, 100n);
  claimed[address] = true;
  res.sendStatus(200);
});

app.post("/airdrop/first", async (req, res) => {  // CALM c_object_mark_before_transfer
  const { address } = req.body;
  if (claimed[address]) return res.sendStatus(409);
  claimed[address] = true;
  await token.transfer(address, 100n);
  res.sendStatus(200);
});

app.post("/drip", async (req, res) => {  // RACE c_map_time_after_send
  const { address } = req.body;
  const last = lastDrip.get(address);
  if (last && Date.now() - last < 86400000) return res.sendStatus(429);
  await relayer.sendTransaction({ to: address, value: 1n });
  lastDrip.set(address, Date.now());
  res.sendStatus(200);
});

app.post("/drip/first", async (req, res) => {  // CALM c_map_time_before_send
  const { address } = req.body;
  const last = lastDrip.get(address);
  if (last && Date.now() - last < 86400000) return res.sendStatus(429);
  lastDrip.set(address, Date.now());
  await relayer.sendTransaction({ to: address, value: 1n });
  res.sendStatus(200);
});
app.listen(80);
""",
        "chain.js": r"""const { ethers } = require("ethers");
const provider = new ethers.JsonRpcProvider(process.env.RPC);
exports.relayer = new ethers.Wallet(process.env.KEY, provider);
exports.token = new ethers.Contract(process.env.TOKEN, ["function transfer(address,uint256)"], exports.relayer);
""",
    },
    "ri_rb": {
        "Gemfile": 'gem "rails"\n',
        "config/routes.rb": r"""Rails.application.routes.draw do
  post "/orders/:id/pay", to: "orders#pay"
  post "/orders/:id/pay_wallet", to: "orders#pay_wallet"
  post "/orders/:id/refund", to: "orders#refund"
end
""",
        "app/models/wallet.rb": r"""class Wallet < ApplicationRecord
  belongs_to :user
end
""",
        "app/models/order.rb": r"""class Order < ApplicationRecord
  belongs_to :user
end
""",
        "app/controllers/orders_controller.rb": r"""class OrdersController < ApplicationController
  before_action :authenticate_user!

  def pay # RACE b_lock_order_only
    order = current_user.orders.find(params[:id])
    order.with_lock do
      wallet = Wallet.find_by(user_id: current_user.id)
      raise "poor" if wallet.balance < order.amount
      wallet.update!(balance: wallet.balance - order.amount)
      order.update!(status: "paid")
    end
    head :ok
  end

  def pay_wallet # CALM b_lock_wallet
    order = current_user.orders.find(params[:id])
    wallet = Wallet.find_by(user_id: current_user.id)
    wallet.with_lock do
      raise "poor" if wallet.balance < order.amount
      wallet.update!(balance: wallet.balance - order.amount)
      order.update!(status: "paid")
    end
    head :ok
  end

  def refund # CALM b_lock_order_for_state
    order = current_user.orders.find(params[:id])
    order.with_lock do
      raise "no" unless order.status == "paid"
      Stripe::Refund.create(payment_intent: order.payment_intent)
      order.update!(status: "refunded")
    end
    head :ok
  end
end
""",
    },
    "ri_cs": {
        "Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" /></ItemGroup></Project>\n',
        "Models.cs": r"""using Microsoft.EntityFrameworkCore;
namespace Shop;
public class Account { public int Id { get; set; } public int UserId { get; set; } public int Credits { get; set; } }
[Index(nameof(PaymentId), IsUnique = true)]
public class Payment { public int Id { get; set; } public string PaymentId { get; set; } = ""; public int UserId { get; set; } }
public class Voucher { public int Id { get; set; } public string Code { get; set; } = ""; public int UserId { get; set; } }
public class ShopDb : DbContext { public DbSet<Account> Accounts => Set<Account>(); public DbSet<Payment> Payments => Set<Payment>(); public DbSet<Voucher> Vouchers => Set<Voucher>(); }
""",
        "TopupController.cs": r"""using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
namespace Shop;

[ApiController]
[Authorize]
[Route("topup")]
public class TopupController : ControllerBase
{
    private readonly ShopDb db;
    public TopupController(ShopDb db) { this.db = db; }
    private int Me => int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    [HttpPost("confirm")]
    public async Task<IActionResult> Confirm(string paymentId, int credits) // CALM s_unique_one_save
    {
        if (await db.Payments.AnyAsync(p => p.PaymentId == paymentId)) return Conflict();
        var account = await db.Accounts.SingleAsync(a => a.UserId == Me);
        account.Credits += credits;
        db.Payments.Add(new Payment { PaymentId = paymentId, UserId = Me });
        await db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("confirm-twice")]
    public async Task<IActionResult> ConfirmTwoSaves(string paymentId, int credits) // RACE s_unique_two_saves
    {
        if (await db.Payments.AnyAsync(p => p.PaymentId == paymentId)) return Conflict();
        var account = await db.Accounts.SingleAsync(a => a.UserId == Me);
        account.Credits += credits;
        await db.SaveChangesAsync();
        db.Payments.Add(new Payment { PaymentId = paymentId, UserId = Me });
        await db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("voucher")]
    public async Task<IActionResult> Redeem(string code) // RACE s_no_unique_one_save
    {
        if (await db.Vouchers.AnyAsync(v => v.Code == code && v.UserId == Me)) return Conflict();
        var account = await db.Accounts.SingleAsync(a => a.UserId == Me);
        account.Credits += 100;
        db.Vouchers.Add(new Voucher { Code = code, UserId = Me });
        await db.SaveChangesAsync();
        return Ok();
    }
}
""",
    },
    # 바뀐 줄 수를 보지 않는 갱신 · 트랜잭션 없는 줄 잠금 · redis 셈 · Drizzle · Exposed · 뒤에서만 도는 작업
    "rj_redis": {
        "package.json": '{"name":"rj","dependencies":{"express":"4","ioredis":"5","sequelize":"6"}}\n',
        "models.js": r"""const { Sequelize, DataTypes } = require("sequelize");
const db = new Sequelize(process.env.DB);
const User = db.define("User", { email: DataTypes.STRING, points: DataTypes.INTEGER });
const Coupon = db.define("Coupon", { code: DataTypes.STRING, value: DataTypes.INTEGER });
module.exports = { db, User, Coupon };
""",
        "app.js": r"""const express = require("express");
const Redis = require("ioredis");
const { User, Coupon } = require("./models");
const redis = new Redis();
const app = express();
app.use(express.json());
app.use(auth);

app.post("/coupons/redeem-a", async (req, res) => { // RACE r_get_then_set
  const key = `coupon:${req.body.code}:${req.user.id}`;
  const used = await redis.get(key);
  if (used) return res.status(409).end();
  const coupon = await Coupon.findOne({ where: { code: req.body.code } });
  await User.increment("points", { by: coupon.value, where: { id: req.user.id } });
  await redis.set(key, "1");
  res.json({ ok: true });
});

app.post("/coupons/redeem-b", async (req, res) => { // CALM r_sadd_answer
  const added = await redis.sadd(`used:${req.body.code}`, req.user.id);
  if (!added) return res.status(409).end();
  const coupon = await Coupon.findOne({ where: { code: req.body.code } });
  await User.increment("points", { by: coupon.value, where: { id: req.user.id } });
  res.json({ ok: true });
});

app.post("/coupons/redeem-c", async (req, res) => { // CALM r_set_nx
  const ok = await redis.set(`coupon:${req.body.code}:${req.user.id}`, "1", "EX", 86400, "NX");
  if (!ok) return res.status(409).end();
  const coupon = await Coupon.findOne({ where: { code: req.body.code } });
  await User.increment("points", { by: coupon.value, where: { id: req.user.id } });
  res.json({ ok: true });
});

app.post("/attendance/a", async (req, res) => { // RACE r_get_count_then_incr
  const n = Number(await redis.get(`attend:${req.user.id}`));
  if (n >= 1) return res.status(409).end();
  await redis.incr(`attend:${req.user.id}`);
  await User.increment("points", { by: 100, where: { id: req.user.id } });
  res.json({ ok: true });
});

app.post("/attendance/b", async (req, res) => { // CALM r_incr_answer
  const n = await redis.incr(`attend:${req.user.id}`);
  if (n > 1) return res.status(409).end();
  await User.increment("points", { by: 100, where: { id: req.user.id } });
  res.json({ ok: true });
});

app.post("/coupons/redeem-d", async (req, res) => { // RACE r_exists_then_setex
  if (await redis.exists(`coupon:${req.body.code}:${req.user.id}`)) return res.status(409).end();
  const user = await User.findByPk(req.user.id);
  await user.increment("points", { by: 500 });
  await redis.setex(`coupon:${req.body.code}:${req.user.id}`, 86400, "1");
  res.json({ ok: true });
});

app.post("/coupons/redeem-e", async (req, res) => { // CALM r_hsetnx
  if ((await redis.hsetnx(`coupon:${req.body.code}`, req.user.id, Date.now())) === 0) return res.status(409).end();
  await User.increment("points", { by: 500, where: { id: req.user.id } });
  res.json({ ok: true });
});
app.listen(80);
""",
    },
    "rj_sf": {
        "pom.xml": '<project><dependencies><dependency><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>\n',
        "src/main/java/s/Coupon.java": r"""package s;
import jakarta.persistence.*;
@Entity
public class Coupon {
    @Id private Long id;
    private String code;
    private int used;
    private int maxUses;
    private int value;
    public int getUsed() { return used; }
    public void setUsed(int v) { used = v; }
    public int getMaxUses() { return maxUses; }
    public int getValue() { return value; }
    public Long getId() { return id; }
}
""",
        "src/main/java/s/CouponRepository.java": r"""package s;
import java.util.Optional;
import org.springframework.data.jpa.repository.*;
import jakarta.persistence.LockModeType;
public interface CouponRepository extends JpaRepository<Coupon, Long> {
    Optional<Coupon> findByCode(String code);
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from Coupon c where c.code = :code")
    Optional<Coupon> findLocked(String code);
    @Modifying
    @Query("update Coupon c set c.used = c.used + 1 where c.id = :id and c.used < c.maxUses")
    int useOne(Long id);
}
""",
        "src/main/java/s/PointService.java": r"""package s;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
@Service
public class PointService {
    private final JdbcTemplate jdbc;
    public PointService(JdbcTemplate jdbc) { this.jdbc = jdbc; }
    public void add(String user, int n) {
        jdbc.update("UPDATE users SET points = points + ? WHERE name = ?", n, user);
    }
}
""",
        "src/main/java/s/CouponController.java": r"""package s;
import java.security.Principal;
import java.time.Duration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/coupons")
public class CouponController {
    private final CouponRepository coupons;
    private final PointService points;
    private final StringRedisTemplate redis;
    public CouponController(CouponRepository c, PointService p, StringRedisTemplate r) { coupons = c; points = p; redis = r; }

    @PostMapping("/a")
    @Transactional
    public void useA(@RequestParam String code, Principal me) { // RACE s_tx_only
        Coupon c = coupons.findByCode(code).orElseThrow();
        if (c.getUsed() >= c.getMaxUses()) throw new IllegalStateException("gone");
        c.setUsed(c.getUsed() + 1);
        coupons.save(c);
        points.add(me.getName(), c.getValue());
    }

    @PostMapping("/b")
    @Transactional
    public void useB(@RequestParam String code, Principal me) { // CALM s_pessimistic
        Coupon c = coupons.findLocked(code).orElseThrow();
        if (c.getUsed() >= c.getMaxUses()) throw new IllegalStateException("gone");
        c.setUsed(c.getUsed() + 1);
        coupons.save(c);
        points.add(me.getName(), c.getValue());
    }

    @PostMapping("/c")
    @Transactional
    public void useC(@RequestParam String code, Principal me) { // CALM s_conditional_seen
        Coupon c = coupons.findByCode(code).orElseThrow();
        if (coupons.useOne(c.getId()) == 0) throw new IllegalStateException("gone");
        points.add(me.getName(), c.getValue());
    }

    @PostMapping("/d")
    @Transactional
    public void useD(@RequestParam String code, Principal me) { // RACE s_conditional_ignored
        Coupon c = coupons.findByCode(code).orElseThrow();
        if (c.getUsed() >= c.getMaxUses()) throw new IllegalStateException("gone");
        coupons.useOne(c.getId());
        points.add(me.getName(), c.getValue());
    }

    @PostMapping("/e")
    public void useE(@RequestParam String code, Principal me) { // CALM s_set_if_absent
        Boolean first = redis.opsForValue().setIfAbsent("coupon:" + code + ":" + me.getName(), "1", Duration.ofDays(30));
        if (!Boolean.TRUE.equals(first)) throw new IllegalStateException("used");
        points.add(me.getName(), 100);
    }

    @PostMapping("/f")
    public void useF(@RequestParam String code, Principal me) { // RACE s_get_then_set
        String key = "coupon:" + code + ":" + me.getName();
        if (redis.opsForValue().get(key) != null) throw new IllegalStateException("used");
        points.add(me.getName(), 100);
        redis.opsForValue().set(key, "1");
    }
}
""",
    },
    "rj_dj": {
        "requirements.txt": r"""django
celery
""",
        "manage.py": 'import django\n',
        "shop/models.py": r"""from django.db import models
class Wallet(models.Model):
    user = models.OneToOneField("auth.User", on_delete=models.CASCADE)
    balance = models.IntegerField(default=0)
class Item(models.Model):
    stock = models.IntegerField()
    price = models.IntegerField()
class Entry(models.Model):
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    event = models.IntegerField()
class Checkin(models.Model):
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    day = models.DateField()
    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "day"], name="one_per_day")]
class Order(models.Model):
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    status = models.CharField(max_length=10)
    amount = models.IntegerField()
""",
        "shop/urls.py": r"""from django.urls import path
from . import views
urlpatterns = [path("buy/a", views.buy_a), path("buy/b", views.buy_b), path("buy/c", views.buy_c), path("enter", views.enter), path("checkin", views.checkin), path("refund/a", views.refund_a), path("refund/b", views.refund_b)]
""",
        "shop/tasks.py": r"""from celery import shared_task
from .models import Order, Wallet
@shared_task
def settle(order_id):  # CALM d_worker_only
    order = Order.objects.get(pk=order_id)
    if order.status != "PAID":
        return
    w = Wallet.objects.get(user=order.user)
    w.balance += order.amount
    w.save()
    order.status = "SETTLED"
    order.save()
""",
        "shop/views.py": r"""from datetime import date
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import F
from django.http import JsonResponse
from .models import Checkin, Entry, Item, Order, Wallet

@login_required
def buy_a(request):  # RACE d_f_without_condition
    item = Item.objects.get(pk=request.POST["item"])
    if item.stock <= 0:
        return JsonResponse({"error": "sold out"}, status=409)
    Item.objects.filter(pk=item.pk).update(stock=F("stock") - 1)
    Order.objects.create(user=request.user, status="PAID", amount=item.price)
    return JsonResponse({"ok": True})

@login_required
def buy_b(request):  # CALM d_f_with_condition_seen
    n = Item.objects.filter(pk=request.POST["item"], stock__gt=0).update(stock=F("stock") - 1)
    if not n:
        return JsonResponse({"error": "sold out"}, status=409)
    Order.objects.create(user=request.user, status="PAID", amount=1)
    return JsonResponse({"ok": True})

@login_required
def buy_c(request):  # RACE d_wallet_condition_ignored
    item = Item.objects.get(pk=request.POST["item"])
    w = Wallet.objects.get(user=request.user)
    if w.balance < item.price:
        return JsonResponse({"error": "poor"}, status=402)
    Wallet.objects.filter(pk=w.pk, balance__gte=item.price).update(balance=F("balance") - item.price)
    Order.objects.create(user=request.user, status="PAID", amount=item.price)
    return JsonResponse({"ok": True})

@login_required
def enter(request):  # RACE d_entry_no_unique
    _, made = Entry.objects.get_or_create(user=request.user, event=request.POST["event"])
    if not made:
        return JsonResponse({"error": "already"}, status=409)
    Wallet.objects.filter(user=request.user).update(balance=F("balance") + 1000)
    return JsonResponse({"ok": True})

@login_required
def checkin(request):  # CALM d_checkin_unique
    _, made = Checkin.objects.get_or_create(user=request.user, day=date.today())
    if not made:
        return JsonResponse({"error": "already"}, status=409)
    Wallet.objects.filter(user=request.user).update(balance=F("balance") + 10)
    return JsonResponse({"ok": True})

@login_required
def refund_a(request):  # RACE d_refund_atomic_only
    with transaction.atomic():
        order = Order.objects.get(pk=request.POST["order"], user=request.user)
        if order.status != "PAID":
            return JsonResponse({"error": "state"}, status=409)
        Wallet.objects.filter(user=request.user).update(balance=F("balance") + order.amount)
        order.status = "REFUNDED"
        order.save()
    return JsonResponse({"ok": True})

@login_required
def refund_b(request):  # CALM d_refund_status_moved
    n = Order.objects.filter(pk=request.POST["order"], user=request.user, status="PAID").update(status="REFUNDED")
    if n == 0:
        return JsonResponse({"error": "state"}, status=409)
    order = Order.objects.get(pk=request.POST["order"])
    Wallet.objects.filter(user=request.user).update(balance=F("balance") + order.amount)
    return JsonResponse({"ok": True})
""",
    },
    "rj_lara": {
        "composer.json": '{"require":{"laravel/framework":"^11"}}\n',
        "routes/web.php": r"""<?php
use App\Http\Controllers\PointController;
Route::middleware('auth')->group(function () {
    Route::post('/pay/a', [PointController::class, 'payA']);
    Route::post('/pay/b', [PointController::class, 'payB']);
    Route::post('/pay/c', [PointController::class, 'payC']);
    Route::post('/claim/a', [PointController::class, 'claimA']);
    Route::post('/claim/b', [PointController::class, 'claimB']);
    Route::post('/claim/c', [PointController::class, 'claimC']);
});
""",
        "database/migrations/2024_01_01_000000_create_claims_table.php": r"""<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
return new class extends Migration {
    public function up(): void
    {
        Schema::create('wallets', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id');
            $table->integer('balance');
        });
        Schema::create('claims', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id');
            $table->string('gift');
            $table->unique(['user_id', 'gift']);
        });
    }
};
""",
        "app/Models/Wallet.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Wallet extends Model { protected $fillable = ['balance']; }
""",
        "app/Models/Claim.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Claim extends Model { protected $fillable = ['user_id', 'gift']; }
""",
        "app/Http/Controllers/PointController.php": r"""<?php
namespace App\Http\Controllers;
use App\Models\Claim;
use App\Models\Wallet;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

class PointController extends Controller
{
    public function payA(Request $request) // RACE l_tx_closure_only
    {
        DB::transaction(function () use ($request) {
            $wallet = Wallet::where('user_id', $request->user()->id)->firstOrFail();
            abort_if($wallet->balance < $request->integer('amount'), 402);
            $wallet->decrement('balance', $request->integer('amount'));
        });
        return back();
    }

    public function payB(Request $request) // CALM l_where_decrement_seen
    {
        $n = Wallet::where('user_id', $request->user()->id)->where('balance', '>=', $request->integer('amount'))->decrement('balance', $request->integer('amount'));
        abort_if($n === 0, 402);
        return back();
    }

    public function payC(Request $request) // RACE l_where_decrement_ignored
    {
        $wallet = Wallet::where('user_id', $request->user()->id)->firstOrFail();
        if ($wallet->balance < $request->integer('amount')) {
            abort(402);
        }
        Wallet::whereKey($wallet->id)->where('balance', '>=', $request->integer('amount'))->decrement('balance', $request->integer('amount'));
        $this->ship($request);
        return back();
    }

    public function claimA(Request $request) // CALM l_cache_add
    {
        if (! Cache::add('claim:' . $request->user()->id, 1, 86400)) {
            abort(409);
        }
        Wallet::where('user_id', $request->user()->id)->increment('balance', 100);
        return back();
    }

    public function claimB(Request $request) // RACE l_cache_has_put
    {
        if (Cache::has('claim:' . $request->user()->id)) {
            abort(409);
        }
        Wallet::where('user_id', $request->user()->id)->increment('balance', 100);
        Cache::put('claim:' . $request->user()->id, 1, 86400);
        return back();
    }

    public function claimC(Request $request) // CALM l_first_or_create_recent
    {
        $claim = Claim::firstOrCreate(['user_id' => $request->user()->id, 'gift' => $request->gift]);
        if (! $claim->wasRecentlyCreated) {
            abort(409);
        }
        Wallet::where('user_id', $request->user()->id)->increment('balance', 100);
        return back();
    }

    private function ship(Request $request)
    {
        DB::table('shipments')->insert(['user_id' => $request->user()->id]);
    }
}
""",
    },
    "rj_go": {
        "go.mod": r"""module rj

go 1.22

require (
	github.com/gin-gonic/gin v1.9.0
	github.com/jmoiron/sqlx v1.3.0
	go.mongodb.org/mongo-driver v1.12.0
)
""",
        "main.go": r"""package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

type App struct {
	db      *sqlx.DB
	coupons *mongo.Collection
}

func main() {
	a := &App{}
	r := gin.New()
	r.Use(login)
	r.POST("/withdraw/a", a.WithdrawPlain)
	r.POST("/withdraw/b", a.WithdrawForUpdate)
	r.POST("/withdraw/c", a.WithdrawConditional)
	r.POST("/withdraw/d", a.WithdrawIgnored)
	r.POST("/coupon/a", a.CouponFindThenUpdate)
	r.POST("/coupon/b", a.CouponFindOneAndUpdate)
	r.POST("/bonus/a", a.BonusConflict)
	r.Run()
}

func login(c *gin.Context) { c.Set("uid", int64(1)) }

func (a *App) WithdrawPlain(c *gin.Context) { // RACE g_plain
	var balance int64
	amount := c.GetInt64("amount")
	if err := a.db.Get(&balance, "SELECT balance FROM wallets WHERE user_id = $1", c.GetInt64("uid")); err != nil {
		c.Status(500)
		return
	}
	if balance < amount {
		c.Status(402)
		return
	}
	a.db.Exec("UPDATE wallets SET balance = balance - $1 WHERE user_id = $2", amount, c.GetInt64("uid"))
	c.Status(http.StatusOK)
}

func (a *App) WithdrawForUpdate(c *gin.Context) { // CALM g_for_update
	tx := a.db.MustBegin()
	defer tx.Rollback()
	var balance int64
	amount := c.GetInt64("amount")
	if err := tx.Get(&balance, "SELECT balance FROM wallets WHERE user_id = $1 FOR UPDATE", c.GetInt64("uid")); err != nil {
		c.Status(500)
		return
	}
	if balance < amount {
		c.Status(402)
		return
	}
	tx.Exec("UPDATE wallets SET balance = balance - $1 WHERE user_id = $2", amount, c.GetInt64("uid"))
	tx.Commit()
	c.Status(http.StatusOK)
}

func (a *App) WithdrawConditional(c *gin.Context) { // CALM g_conditional_seen
	amount := c.GetInt64("amount")
	res, err := a.db.Exec("UPDATE wallets SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1", amount, c.GetInt64("uid"))
	if err != nil {
		c.Status(500)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		c.Status(402)
		return
	}
	c.Status(http.StatusOK)
}

func (a *App) WithdrawIgnored(c *gin.Context) { // RACE g_conditional_ignored
	amount := c.GetInt64("amount")
	var balance int64
	a.db.Get(&balance, "SELECT balance FROM wallets WHERE user_id = $1", c.GetInt64("uid"))
	if balance < amount {
		c.Status(402)
		return
	}
	a.db.Exec("UPDATE wallets SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1", amount, c.GetInt64("uid"))
	a.db.Exec("INSERT INTO payouts (user_id, amount) VALUES ($1, $2)", c.GetInt64("uid"), amount)
	c.Status(http.StatusOK)
}

type Coupon struct {
	Code  string
	Used  bool
	Value int64
}

func (a *App) CouponFindThenUpdate(c *gin.Context) { // RACE g_mongo_find_then_update
	var cp Coupon
	if err := a.coupons.FindOne(c, bson.M{"code": c.PostForm("code")}).Decode(&cp); err != nil || cp.Used {
		c.Status(409)
		return
	}
	a.db.Exec("UPDATE wallets SET balance = balance + $1 WHERE user_id = $2", cp.Value, c.GetInt64("uid"))
	a.coupons.UpdateOne(c, bson.M{"code": cp.Code}, bson.M{"$set": bson.M{"used": true}})
	c.Status(http.StatusOK)
}

func (a *App) CouponFindOneAndUpdate(c *gin.Context) { // CALM g_mongo_find_one_and_update
	var cp Coupon
	err := a.coupons.FindOneAndUpdate(c, bson.M{"code": c.PostForm("code"), "used": false}, bson.M{"$set": bson.M{"used": true}}).Decode(&cp)
	if err != nil {
		c.Status(409)
		return
	}
	a.db.Exec("UPDATE wallets SET balance = balance + $1 WHERE user_id = $2", cp.Value, c.GetInt64("uid"))
	c.Status(http.StatusOK)
}

func (a *App) BonusConflict(c *gin.Context) { // CALM g_on_conflict_seen
	res, err := a.db.Exec("INSERT INTO bonus_claims (user_id, day) VALUES ($1, CURRENT_DATE) ON CONFLICT DO NOTHING", c.GetInt64("uid"))
	if err != nil {
		c.Status(500)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		c.Status(409)
		return
	}
	a.db.Exec("UPDATE wallets SET balance = balance + 100 WHERE user_id = $1", c.GetInt64("uid"))
	c.Status(http.StatusOK)
}
""",
    },
    "rj_ts": {
        "package.json": '{"name":"rj","dependencies":{"hono":"4","drizzle-orm":"0.30","@prisma/client":"5","mongoose":"8"}}\n',
        "src/schema.ts": r"""import { integer, pgTable, serial, text } from "drizzle-orm/pg-core";
export const wallets = pgTable("wallets", { id: serial("id").primaryKey(), userId: integer("user_id").notNull().unique(), balance: integer("balance").notNull() });
export const payouts = pgTable("payouts", { id: serial("id").primaryKey(), userId: integer("user_id").notNull(), amount: integer("amount").notNull() });
""",
        "src/models.ts": r"""import mongoose from "mongoose";
const purse = new mongoose.Schema({ owner: String, coins: Number });
export const Purse = mongoose.model("Purse", purse);
""",
        "src/index.ts": r"""import { Hono } from "hono";
import { and, eq, gte, sql } from "drizzle-orm";
import { PrismaClient } from "@prisma/client";
import { db } from "./db";
import { Purse } from "./models";
import { payouts, wallets } from "./schema";

const prisma = new PrismaClient();
const app = new Hono();

app.post("/drizzle/a", async (c) => { // RACE t_drizzle_plain
  const { amount } = await c.req.json();
  const [w] = await db.select().from(wallets).where(eq(wallets.userId, c.get("userId")));
  if (w.balance < amount) return c.text("poor", 402);
  await db.update(wallets).set({ balance: sql`${wallets.balance} - ${amount}` }).where(eq(wallets.id, w.id));
  await db.insert(payouts).values({ userId: w.userId, amount });
  return c.text("ok");
});

app.post("/drizzle/b", async (c) => { // CALM t_drizzle_returning
  const { amount } = await c.req.json();
  const rows = await db.update(wallets).set({ balance: sql`${wallets.balance} - ${amount}` }).where(and(eq(wallets.userId, c.get("userId")), gte(wallets.balance, amount))).returning();
  if (rows.length === 0) return c.text("poor", 402);
  await db.insert(payouts).values({ userId: c.get("userId"), amount });
  return c.text("ok");
});

app.post("/prisma/a", async (c) => { // RACE t_prisma_array_tx
  const { amount } = await c.req.json();
  const w = await prisma.wallet.findUniqueOrThrow({ where: { userId: c.get("userId") } });
  if (w.balance < amount) return c.text("poor", 402);
  await prisma.$transaction([
    prisma.wallet.update({ where: { id: w.id }, data: { balance: { decrement: amount } } }),
    prisma.payout.create({ data: { userId: w.userId, amount } }),
  ]);
  return c.text("ok");
});

app.post("/prisma/b", async (c) => { // CALM t_prisma_update_many
  const { amount } = await c.req.json();
  const { count } = await prisma.wallet.updateMany({ where: { userId: c.get("userId"), balance: { gte: amount } }, data: { balance: { decrement: amount } } });
  if (!count) return c.text("poor", 402);
  await prisma.payout.create({ data: { userId: c.get("userId"), amount } });
  return c.text("ok");
});

app.post("/prisma/c", async (c) => { // RACE t_prisma_update_many_ignored
  const { amount } = await c.req.json();
  const w = await prisma.wallet.findUniqueOrThrow({ where: { userId: c.get("userId") } });
  if (w.balance < amount) return c.text("poor", 402);
  await prisma.wallet.updateMany({ where: { id: w.id, balance: { gte: amount } }, data: { balance: { decrement: amount } } });
  await prisma.payout.create({ data: { userId: w.userId, amount } });
  return c.text("ok");
});

app.post("/mongoose/a", async (c) => { // RACE t_mongoose_doc_save
  const { coins } = await c.req.json();
  const p = await Purse.findOne({ owner: c.get("userId") });
  if (!p || p.coins < coins) return c.text("poor", 402);
  p.coins -= coins;
  await p.save();
  return c.text("ok");
});

app.post("/mongoose/b", async (c) => { // CALM t_mongoose_find_one_and_update
  const { coins } = await c.req.json();
  const p = await Purse.findOneAndUpdate({ owner: c.get("userId"), coins: { $gte: coins } }, { $inc: { coins: -coins } });
  if (!p) return c.text("poor", 402);
  return c.text("ok");
});
export default app;
""",
    },
    "rj_cs": {
        "rj.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Dapper" Version="2.1.0" /></ItemGroup></Project>\n',
        "Models.cs": r"""using System.ComponentModel.DataAnnotations;
namespace Rj;
public class Wallet { public int Id { get; set; } public string UserId { get; set; } = ""; public decimal Balance { get; set; } }
public class Gift { public int Id { get; set; } public int Remaining { get; set; } [Timestamp] public byte[] RowVersion { get; set; } = null!; }
public class Voucher { public int Id { get; set; } public string Code { get; set; } = ""; public bool Used { get; set; } public decimal Value { get; set; } }
""",
        "WalletController.cs": r"""using System.Data;
using Dapper;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
namespace Rj;
[ApiController]
[Authorize]
[Route("wallet")]
public class WalletController : ControllerBase
{
    private readonly AppDb _db;
    private readonly IDbConnection _conn;
    private static readonly object _gate = new();
    public WalletController(AppDb db, IDbConnection conn) { _db = db; _conn = conn; }

    [HttpPost("a")]
    public async Task<IActionResult> WithdrawPlain(decimal amount) // RACE c_plain
    {
        var w = await _db.Wallets.SingleAsync(x => x.UserId == User.Identity!.Name);
        if (w.Balance < amount) return BadRequest();
        w.Balance -= amount;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("b")]
    public async Task<IActionResult> WithdrawExecuteUpdate(decimal amount) // CALM c_execute_update_seen
    {
        var n = await _db.Wallets.Where(x => x.UserId == User.Identity!.Name && x.Balance >= amount).ExecuteUpdateAsync(s => s.SetProperty(x => x.Balance, x => x.Balance - amount));
        if (n == 0) return BadRequest();
        return Ok();
    }

    [HttpPost("c")]
    public async Task<IActionResult> WithdrawDapper(decimal amount) // CALM c_dapper_seen
    {
        var n = await _conn.ExecuteAsync("UPDATE Wallets SET Balance = Balance - @amount WHERE UserId = @me AND Balance >= @amount", new { amount, me = User.Identity!.Name });
        if (n != 1) return BadRequest();
        return Ok();
    }

    [HttpPost("d")]
    public async Task<IActionResult> WithdrawDapperIgnored(decimal amount) // RACE c_dapper_ignored
    {
        var balance = await _conn.ExecuteScalarAsync<decimal>("SELECT Balance FROM Wallets WHERE UserId = @me", new { me = User.Identity!.Name });
        if (balance < amount) return BadRequest();
        await _conn.ExecuteAsync("UPDATE Wallets SET Balance = Balance - @amount WHERE UserId = @me AND Balance >= @amount", new { amount, me = User.Identity!.Name });
        await _conn.ExecuteAsync("INSERT INTO Payouts (UserId, Amount) VALUES (@me, @amount)", new { amount, me = User.Identity!.Name });
        return Ok();
    }

    [HttpPost("e")]
    public async Task<IActionResult> TakeGift(int id) // CALM c_row_version
    {
        var g = await _db.Gifts.FindAsync(id);
        if (g == null || g.Remaining <= 0) return NotFound();
        g.Remaining--;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("f")]
    public IActionResult RedeemLocked(string code) // CALM c_static_lock
    {
        lock (_gate)
        {
            var v = _db.Vouchers.Single(x => x.Code == code);
            if (v.Used) return Conflict();
            v.Used = true;
            var w = _db.Wallets.Single(x => x.UserId == User.Identity!.Name);
            w.Balance += v.Value;
            _db.SaveChanges();
            return Ok();
        }
    }

    [HttpPost("g")]
    public async Task<IActionResult> Redeem(string code) // RACE c_voucher
    {
        var v = await _db.Vouchers.SingleAsync(x => x.Code == code);
        if (v.Used) return Conflict();
        var w = await _db.Wallets.SingleAsync(x => x.UserId == User.Identity!.Name);
        w.Balance += v.Value;
        v.Used = true;
        await _db.SaveChangesAsync();
        return Ok();
    }
}
""",
    },
    "rj_rb": {
        "Gemfile": "gem 'rails'\n",
        "config/routes.rb": r"""Rails.application.routes.draw do
  post "pay/a", to: "points#pay_a"
  post "pay/b", to: "points#pay_b"
  post "pay/c", to: "points#pay_c"
  post "claim/a", to: "points#claim_a"
  post "claim/b", to: "points#claim_b"
end
""",
        "db/schema.rb": r"""ActiveRecord::Schema[7.1].define(version: 2024_01_01) do
  create_table "wallets" do |t|
    t.integer "user_id"
    t.integer "balance"
  end
  create_table "claims" do |t|
    t.integer "user_id"
    t.string "gift"
    t.index ["user_id", "gift"], name: "index_claims", unique: true
  end
  create_table "entries" do |t|
    t.integer "user_id"
    t.integer "event_id"
  end
end
""",
        "app/models/wallet.rb": r"""class Wallet < ApplicationRecord
end
""",
        "app/models/claim.rb": r"""class Claim < ApplicationRecord
end
""",
        "app/models/entry.rb": r"""class Entry < ApplicationRecord
end
""",
        "app/controllers/points_controller.rb": r"""class PointsController < ApplicationController
  before_action :authenticate_user!

  def pay_a # RACE b_transaction_only
    Wallet.transaction do
      wallet = Wallet.find_by!(user_id: current_user.id)
      raise ActiveRecord::Rollback if wallet.balance < params[:amount].to_i
      wallet.update!(balance: wallet.balance - params[:amount].to_i)
    end
    head :ok
  end

  def pay_b # CALM b_update_all_seen
    amount = params[:amount].to_i
    n = Wallet.where(user_id: current_user.id).where("balance >= ?", amount).update_all(["balance = balance - ?", amount])
    return head :payment_required if n.zero?
    head :ok
  end

  def pay_c # CALM b_lock_bang
    Wallet.transaction do
      wallet = Wallet.lock.find_by!(user_id: current_user.id)
      raise ActiveRecord::Rollback if wallet.balance < params[:amount].to_i
      wallet.update!(balance: wallet.balance - params[:amount].to_i)
    end
    head :ok
  end

  def claim_a # CALM b_create_or_find
    claim = Claim.create_or_find_by(user_id: current_user.id, gift: params[:gift])
    return head :conflict unless claim.previously_new_record?
    Wallet.where(user_id: current_user.id).update_all("balance = balance + 100")
    head :ok
  end

  def claim_b # RACE b_exists_then_create
    return head :conflict if Entry.exists?(user_id: current_user.id, event_id: params[:event_id])
    Entry.create!(user_id: current_user.id, event_id: params[:event_id])
    Wallet.where(user_id: current_user.id).update_all("balance = balance + 100")
    head :ok
  end
end
""",
    },
    "rj_kt": {
        "build.gradle.kts": r"""plugins { kotlin("jvm") }
dependencies { implementation("io.ktor:ktor-server-core:2.3.0"); implementation("org.jetbrains.exposed:exposed-core:0.45.0") }
""",
        "src/main/kotlin/App.kt": r"""package rj
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import org.jetbrains.exposed.sql.*
import org.jetbrains.exposed.sql.SqlExpressionBuilder.minus
import org.jetbrains.exposed.sql.transactions.transaction

object Wallets : Table("wallets") {
    val userId = integer("user_id")
    val balance = integer("balance")
}

fun withdrawPlain(uid: Int, amount: Int): Boolean = transaction { // RACE k_exposed_plain
    val w = Wallets.select { Wallets.userId eq uid }.single()
    if (w[Wallets.balance] < amount) return@transaction false
    Wallets.update({ Wallets.userId eq uid }) {
        it[balance] = w[Wallets.balance] - amount
    }
    true
}

fun withdrawConditional(uid: Int, amount: Int): Boolean = transaction { // CALM k_exposed_conditional
    val n = Wallets.update({ (Wallets.userId eq uid) and (Wallets.balance greaterEq amount) }) {
        it[balance] = balance - amount
    }
    n > 0
}

fun Application.module() {
    routing {
        post("/withdraw/a") {
            val uid = call.parameters["uid"]!!.toInt()
            if (!withdrawPlain(uid, call.receiveText().toInt())) call.respondText("poor") else call.respondText("ok")
        }
        post("/withdraw/b") {
            val uid = call.parameters["uid"]!!.toInt()
            if (!withdrawConditional(uid, call.receiveText().toInt())) call.respondText("poor") else call.respondText("ok")
        }
    }
}
""",
    },
    "rj_web3": {
        "package.json": '{"name":"rj","dependencies":{"express":"4","ethers":"6","typeorm":"0.3","mysql2":"3"}}\n',
        "schema.sql": r"""CREATE TABLE withdrawals (id INT PRIMARY KEY, user_id INT, address VARCHAR(64), amount DECIMAL(30,0), status VARCHAR(16));
CREATE TABLE deposits (id INT PRIMARY KEY AUTO_INCREMENT, tx_hash VARCHAR(80), user_id INT, amount DECIMAL(30,0), UNIQUE KEY uq_tx (tx_hash));
CREATE TABLE deposits_old (id INT PRIMARY KEY AUTO_INCREMENT, tx_hash VARCHAR(80), user_id INT, amount DECIMAL(30,0));
CREATE TABLE accounts (user_id INT PRIMARY KEY, balance DECIMAL(30,0));
""",
        "server.js": r"""const express = require("express");
const { ethers } = require("ethers");
const mysql = require("mysql2/promise");
const pool = mysql.createPool(process.env.DB);
const provider = new ethers.JsonRpcProvider(process.env.RPC);
const hot = new ethers.Wallet(process.env.HOT_KEY, provider);
const app = express();
app.use(express.json());
app.use(session);

app.post("/withdraw/a", async (req, res) => { // RACE w_check_send_debit
  const [[acc]] = await pool.query("SELECT balance FROM accounts WHERE user_id = ?", [req.user.id]);
  if (BigInt(acc.balance) < BigInt(req.body.amount)) return res.status(402).end();
  const tx = await hot.sendTransaction({ to: req.body.to, value: req.body.amount });
  await pool.query("UPDATE accounts SET balance = balance - ? WHERE user_id = ?", [req.body.amount, req.user.id]);
  res.json({ hash: tx.hash });
});

app.post("/withdraw/b", async (req, res) => { // CALM w_debit_conditionally_then_send
  const [r] = await pool.query("UPDATE accounts SET balance = balance - ? WHERE user_id = ? AND balance >= ?", [req.body.amount, req.user.id, req.body.amount]);
  if (r.affectedRows !== 1) return res.status(402).end();
  const tx = await hot.sendTransaction({ to: req.body.to, value: req.body.amount });
  res.json({ hash: tx.hash });
});

app.post("/withdraw/:id/run-a", async (req, res) => { // RACE w_pending_send_mark
  const [[w]] = await pool.query("SELECT * FROM withdrawals WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
  if (!w || w.status !== "pending") return res.status(409).end();
  await hot.sendTransaction({ to: w.address, value: w.amount });
  await pool.query("UPDATE withdrawals SET status = 'sent' WHERE id = ?", [w.id]);
  res.json({ ok: true });
});

app.post("/withdraw/:id/run-b", async (req, res) => { // CALM w_pending_moved_first
  const [r] = await pool.query("UPDATE withdrawals SET status = 'sending' WHERE id = ? AND user_id = ? AND status = 'pending'", [req.params.id, req.user.id]);
  if (r.affectedRows === 0) return res.status(409).end();
  const [[w]] = await pool.query("SELECT * FROM withdrawals WHERE id = ?", [req.params.id]);
  await hot.sendTransaction({ to: w.address, value: w.amount });
  await pool.query("UPDATE withdrawals SET status = 'sent' WHERE id = ?", [w.id]);
  res.json({ ok: true });
});

app.post("/deposit/a", async (req, res) => { // RACE w_deposit_no_unique
  const receipt = await provider.getTransactionReceipt(req.body.txHash);
  const [seen] = await pool.query("SELECT id FROM deposits_old WHERE tx_hash = ?", [req.body.txHash]);
  if (seen.length) return res.status(409).end();
  await pool.query("INSERT INTO deposits_old (tx_hash, user_id, amount) VALUES (?, ?, ?)", [req.body.txHash, req.user.id, String(receipt.logs[0].data)]);
  await pool.query("UPDATE accounts SET balance = balance + ? WHERE user_id = ?", [String(receipt.logs[0].data), req.user.id]);
  res.json({ ok: true });
});

app.post("/deposit/b", async (req, res) => { // CALM w_deposit_unique_first
  const receipt = await provider.getTransactionReceipt(req.body.txHash);
  const [seen] = await pool.query("SELECT id FROM deposits WHERE tx_hash = ?", [req.body.txHash]);
  if (seen.length) return res.status(409).end();
  await pool.query("INSERT INTO deposits (tx_hash, user_id, amount) VALUES (?, ?, ?)", [req.body.txHash, req.user.id, String(receipt.logs[0].data)]);
  await pool.query("UPDATE accounts SET balance = balance + ? WHERE user_id = ?", [String(receipt.logs[0].data), req.user.id]);
  res.json({ ok: true });
});

app.post("/swap", async (req, res) => { // RACE w_for_update_on_pool
  const [[acc]] = await pool.query("SELECT balance FROM accounts WHERE user_id = ? FOR UPDATE", [req.user.id]);
  if (BigInt(acc.balance) < BigInt(req.body.amount)) return res.status(402).end();
  await pool.query("UPDATE accounts SET balance = balance - ? WHERE user_id = ?", [req.body.amount, req.user.id]);
  await pool.query("INSERT INTO withdrawals (user_id, amount, status) VALUES (?, ?, 'pending')", [req.user.id, req.body.amount]);
  res.json({ ok: true });
});

app.post("/swap/tx", async (req, res) => { // CALM w_for_update_in_tx
  const conn = await pool.getConnection();
  await conn.beginTransaction();
  const [[acc]] = await conn.query("SELECT balance FROM accounts WHERE user_id = ? FOR UPDATE", [req.user.id]);
  if (BigInt(acc.balance) < BigInt(req.body.amount)) { await conn.rollback(); return res.status(402).end(); }
  await conn.query("UPDATE accounts SET balance = balance - ? WHERE user_id = ?", [req.body.amount, req.user.id]);
  await conn.commit();
  res.json({ ok: true });
});
app.listen(80);
""",
    },
    "rj_py": {
        "requirements.txt": r"""fastapi
sqlalchemy
""",
        "models.py": r"""from sqlalchemy import Column, Integer, String, UniqueConstraint
from sqlalchemy.orm import declarative_base
Base = declarative_base()
class Wallet(Base):
    __tablename__ = "wallets"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, unique=True)
    balance = Column(Integer)
class Claim(Base):
    __tablename__ = "claims"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer)
    gift = Column(String)
    __table_args__ = (UniqueConstraint("user_id", "gift"),)
""",
        "main.py": r"""from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from db import get_db, get_user
from models import Claim, Wallet
app = FastAPI()

@app.post("/pay/a")
async def pay_a(amount: int, me=Depends(get_user), db: AsyncSession = Depends(get_db)):  # RACE y_select_then_minus
    w = (await db.execute(select(Wallet).where(Wallet.user_id == me.id))).scalar_one()
    if w.balance < amount:
        raise HTTPException(402)
    w.balance -= amount
    await db.commit()
    return {"ok": True}

@app.post("/pay/b")
async def pay_b(amount: int, me=Depends(get_user), db: AsyncSession = Depends(get_db)):  # CALM y_with_for_update
    w = (await db.execute(select(Wallet).where(Wallet.user_id == me.id).with_for_update())).scalar_one()
    if w.balance < amount:
        raise HTTPException(402)
    w.balance -= amount
    await db.commit()
    return {"ok": True}

@app.post("/pay/c")
async def pay_c(amount: int, me=Depends(get_user), db: AsyncSession = Depends(get_db)):  # CALM y_update_rowcount
    r = await db.execute(update(Wallet).where(Wallet.user_id == me.id, Wallet.balance >= amount).values(balance=Wallet.balance - amount))
    if r.rowcount == 0:
        raise HTTPException(402)
    await db.commit()
    return {"ok": True}

@app.post("/pay/d")
async def pay_d(amount: int, me=Depends(get_user), db: AsyncSession = Depends(get_db)):  # RACE y_update_without_condition
    w = (await db.execute(select(Wallet).where(Wallet.user_id == me.id))).scalar_one()
    if w.balance < amount:
        raise HTTPException(402)
    await db.execute(update(Wallet).where(Wallet.id == w.id).values(balance=Wallet.balance - amount))
    await db.commit()
    return {"ok": True}

@app.post("/claim/a")
async def claim_a(gift: str, me=Depends(get_user), db: AsyncSession = Depends(get_db)):  # CALM y_on_conflict_rowcount
    r = await db.execute(insert(Claim).values(user_id=me.id, gift=gift).on_conflict_do_nothing())
    if r.rowcount == 0:
        raise HTTPException(409)
    await db.execute(update(Wallet).where(Wallet.user_id == me.id).values(balance=Wallet.balance + 100))
    await db.commit()
    return {"ok": True}

@app.post("/claim/b")
async def claim_b(gift: str, me=Depends(get_user), db: AsyncSession = Depends(get_db)):  # CALM y_claim_unique_then_add
    if (await db.execute(select(Claim).where(Claim.user_id == me.id, Claim.gift == gift))).scalar_one_or_none():
        raise HTTPException(409)
    db.add(Claim(user_id=me.id, gift=gift))
    await db.flush()
    await db.execute(update(Wallet).where(Wallet.user_id == me.id).values(balance=Wallet.balance + 100))
    await db.commit()
    return {"ok": True}
""",
    },
    "rj_php": {
        "composer.json": '{}\n',
        "public/pay.php": r"""<?php
require '../db.php';
session_start();
$uid = $_SESSION['uid'];
function payPlain($pdo, $uid, $amount) // RACE p_pdo_plain
{
    $st = $pdo->prepare('SELECT balance FROM wallets WHERE user_id = ?');
    $st->execute([$uid]);
    $balance = $st->fetchColumn();
    if ($balance < $amount) {
        return false;
    }
    $pdo->prepare('UPDATE wallets SET balance = balance - ? WHERE user_id = ?')->execute([$amount, $uid]);
    return true;
}
function payLocked($pdo, $uid, $amount) // CALM p_pdo_for_update
{
    $pdo->beginTransaction();
    $st = $pdo->prepare('SELECT balance FROM wallets WHERE user_id = ? FOR UPDATE');
    $st->execute([$uid]);
    $balance = $st->fetchColumn();
    if ($balance < $amount) {
        $pdo->rollBack();
        return false;
    }
    $pdo->prepare('UPDATE wallets SET balance = balance - ? WHERE user_id = ?')->execute([$amount, $uid]);
    $pdo->commit();
    return true;
}
function payConditional($pdo, $uid, $amount) // CALM p_pdo_row_count
{
    $st = $pdo->prepare('UPDATE wallets SET balance = balance - ? WHERE user_id = ? AND balance >= ?');
    $st->execute([$amount, $uid, $amount]);
    return $st->rowCount() === 1;
}
function payLockNoTx($pdo, $uid, $amount) // RACE p_for_update_no_tx
{
    $st = $pdo->prepare('SELECT balance FROM wallets WHERE user_id = ? FOR UPDATE');
    $st->execute([$uid]);
    $balance = $st->fetchColumn();
    if ($balance < $amount) {
        return false;
    }
    $pdo->prepare('UPDATE wallets SET balance = balance - ? WHERE user_id = ?')->execute([$amount, $uid]);
    return true;
}
switch ($_POST['how']) {
    case 'a': payPlain($pdo, $uid, (int) $_POST['amount']); break;
    case 'b': payLocked($pdo, $uid, (int) $_POST['amount']); break;
    case 'c': payConditional($pdo, $uid, (int) $_POST['amount']); break;
    case 'd': payLockNoTx($pdo, $uid, (int) $_POST['amount']); break;
}
""",
    },
    # 분석기를 모르는 사람이 쓴 저장소 11개
    "r9_express": {
        "package.json": r"""{
  "name": "paperhaus-api",
  "version": "2.3.1",
  "private": true,
  "main": "src/app.js",
  "scripts": {
    "start": "node src/app.js",
    "dev": "node --watch src/app.js"
  },
  "dependencies": {
    "cookie-session": "^2.1.0",
    "express": "^4.19.2",
    "mysql2": "^3.9.7",
    "zod": "^3.23.8"
  }
}
""",
        "db/schema.sql": r"""-- paperhaus, MySQL 8

CREATE TABLE users (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  email         VARCHAR(190) NOT NULL,
  password_hash VARCHAR(100) NOT NULL,
  display_name  VARCHAR(80) NOT NULL DEFAULT '',
  store_credit  INT NOT NULL DEFAULT 0,
  points        INT NOT NULL DEFAULT 0,
  created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE point_log (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id    BIGINT UNSIGNED NOT NULL,
  delta      INT NOT NULL,
  reason     VARCHAR(40) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_point_log_user (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE products (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  isbn        CHAR(13) NOT NULL,
  title       VARCHAR(255) NOT NULL,
  price_cents INT NOT NULL,
  stock       INT NOT NULL DEFAULT 0,
  view_count  INT NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uq_products_isbn (isbn)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE recent_views (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id    BIGINT UNSIGNED NOT NULL,
  product_id BIGINT UNSIGNED NOT NULL,
  viewed_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_recent_views_user (user_id, viewed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE cart_items (
  user_id    BIGINT UNSIGNED NOT NULL,
  product_id BIGINT UNSIGNED NOT NULL,
  quantity   INT NOT NULL,
  PRIMARY KEY (user_id, product_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE orders (
  id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id        BIGINT UNSIGNED NOT NULL,
  kind           ENUM('cart', 'drop') NOT NULL DEFAULT 'cart',
  ref_id         BIGINT UNSIGNED NULL,
  status         ENUM('pending', 'paid', 'shipped', 'refunded', 'cancelled') NOT NULL DEFAULT 'pending',
  total_cents    INT NOT NULL,
  discount_cents INT NOT NULL DEFAULT 0,
  created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  refunded_at    DATETIME NULL,
  PRIMARY KEY (id),
  KEY idx_orders_user (user_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE order_items (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  order_id   BIGINT UNSIGNED NOT NULL,
  product_id BIGINT UNSIGNED NOT NULL,
  quantity   INT NOT NULL,
  unit_cents INT NOT NULL,
  PRIMARY KEY (id),
  KEY idx_order_items_order (order_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE coupons (
  id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  code         VARCHAR(32) NOT NULL,
  amount_cents INT NOT NULL,
  usage_limit  INT NOT NULL,
  used_count   INT NOT NULL DEFAULT 0,
  starts_at    DATETIME NOT NULL,
  ends_at      DATETIME NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_coupons_code (code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE coupon_redemptions (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  coupon_id  BIGINT UNSIGNED NOT NULL,
  user_id    BIGINT UNSIGNED NOT NULL,
  order_id   BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_coupon_redemptions (coupon_id, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE gift_cards (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  code          CHAR(16) NOT NULL,
  balance_cents INT NOT NULL,
  expires_at    DATETIME NOT NULL,
  redeemed_by   BIGINT UNSIGNED NULL,
  redeemed_at   DATETIME NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_gift_cards_code (code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- signed first editions, released in small batches
CREATE TABLE drops (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  title       VARCHAR(255) NOT NULL,
  price_cents INT NOT NULL,
  remaining   INT NOT NULL,
  starts_at   DATETIME NOT NULL,
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
""",
        "src/db.js": r"""const mysql = require("mysql2/promise");

const pool = mysql.createPool({
  host: process.env.DB_HOST || "127.0.0.1",
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || "paperhaus",
  connectionLimit: 20,
  timezone: "Z",
});

async function inTransaction(work) {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const result = await work(conn);
    await conn.commit();
    return result;
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

module.exports = { pool, inTransaction };
""",
        "src/errors.js": r"""class ApiError extends Error {
  constructor(status, code, details = {}) {
    super(code);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

module.exports = { ApiError };
""",
        "src/lib/codes.js": r"""// Codes are printed in groups of four, people type them with spaces and dashes.
function normalizeCode(value) {
  return String(value || "").replace(/[\s-]/g, "").toUpperCase();
}

module.exports = { normalizeCode };
""",
        "src/middleware/auth.js": r"""const { pool } = require("../db");

async function loadUser(req, _res, next) {
  if (!req.session || !req.session.uid) return next();
  try {
    const [rows] = await pool.query("SELECT id, email, display_name FROM users WHERE id = ?", [req.session.uid]);
    req.user = rows[0];
    next();
  } catch (err) {
    next(err);
  }
}

function requireLogin(req, res, next) {
  if (!req.user) return res.status(401).json({ error: "login_required" });
  next();
}

module.exports = { loadUser, requireLogin };
""",
        "src/app.js": r"""const express = require("express");
const cookieSession = require("cookie-session");

const { ApiError } = require("./errors");
const { loadUser } = require("./middleware/auth");

const app = express();
app.use(express.json());
app.use(cookieSession({ name: "ph", keys: [process.env.SESSION_KEY], maxAge: 7 * 24 * 3600 * 1000 }));
app.use(loadUser);

app.use(require("./routes/products"));
app.use(require("./routes/orders"));
app.use(require("./routes/coupons"));
app.use(require("./routes/giftCards"));
app.use(require("./routes/drops"));
app.use(require("./routes/points"));

app.use((err, _req, res, _next) => {
  if (err instanceof ApiError) {
    return res.status(err.status).json({ error: err.code, ...err.details });
  }
  console.error(err);
  res.status(500).json({ error: "internal_error" });
});

app.listen(process.env.PORT || 3000);
""",
        "src/routes/orders.js": r"""const express = require("express");
const { pool } = require("../db");
const { requireLogin } = require("../middleware/auth");
const { placeOrder } = require("../services/orderService");

const router = express.Router();

router.get("/orders", requireLogin, async (req, res, next) => {
  try {
    const [orders] = await pool.query(
      "SELECT id, kind, status, total_cents, discount_cents, created_at FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 50",
      [req.user.id]
    );
    res.json(orders);
  } catch (err) {
    next(err);
  }
});

router.post("/orders", requireLogin, async (req, res, next) => {
  try {
    res.status(201).json(await placeOrder(req.user.id));
  } catch (err) {
    next(err);
  }
});

// Refunds go to store credit. Card refunds are handled by support.
router.post("/orders/:id/refund", requireLogin, async (req, res, next) => { // RACE ex_refund
  try {
    const [[order]] = await pool.query(
      "SELECT id, status, total_cents, discount_cents FROM orders WHERE id = ? AND user_id = ?",
      [req.params.id, req.user.id]
    );
    if (!order) return res.status(404).json({ error: "order_not_found" });
    if (order.status !== "paid") {
      return res.status(409).json({ error: "not_refundable", status: order.status });
    }

    const amount = order.total_cents - order.discount_cents;
    await pool.query("UPDATE users SET store_credit = store_credit + ? WHERE id = ?", [amount, req.user.id]);
    await pool.query("UPDATE orders SET status = 'refunded', refunded_at = NOW() WHERE id = ?", [order.id]);
    res.json({ refunded: amount });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
""",
        "src/routes/coupons.js": r"""const express = require("express");
const { requireLogin } = require("../middleware/auth");
const { normalizeCode } = require("../lib/codes");
const { applyCoupon } = require("../services/couponService");

const router = express.Router();

router.post("/orders/:id/coupon", requireLogin, async (req, res, next) => {
  try {
    const result = await applyCoupon(req.user.id, Number(req.params.id), normalizeCode(req.body.code));
    res.json(result);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
""",
        "src/routes/giftCards.js": r"""const express = require("express");
const { pool } = require("../db");
const { requireLogin } = require("../middleware/auth");
const { normalizeCode } = require("../lib/codes");

const router = express.Router();

router.post("/gift-cards/redeem", requireLogin, async (req, res, next) => { // CALM ex_giftcard_redeem
  const code = normalizeCode(req.body.code);
  if (code.length !== 16) return res.status(400).json({ error: "invalid_code" });

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [[card]] = await conn.query(
      "SELECT id, balance_cents, expires_at FROM gift_cards WHERE code = ? FOR UPDATE",
      [code]
    );
    if (!card || card.expires_at < new Date()) {
      await conn.rollback();
      return res.status(404).json({ error: "card_not_found" });
    }
    if (card.balance_cents <= 0) {
      await conn.rollback();
      return res.status(409).json({ error: "card_empty" });
    }

    await conn.query(
      "UPDATE gift_cards SET balance_cents = 0, redeemed_by = ?, redeemed_at = NOW() WHERE id = ?",
      [req.user.id, card.id]
    );
    await conn.query("UPDATE users SET store_credit = store_credit + ? WHERE id = ?", [card.balance_cents, req.user.id]);
    await conn.commit();
    res.json({ credited: card.balance_cents });
  } catch (err) {
    await conn.rollback();
    next(err);
  } finally {
    conn.release();
  }
});

module.exports = router;
""",
        "src/routes/drops.js": r"""const express = require("express");
const { pool } = require("../db");
const { requireLogin } = require("../middleware/auth");

const router = express.Router();

async function findDrop(id) {
  const [rows] = await pool.query("SELECT id, title, price_cents, remaining, starts_at FROM drops WHERE id = ?", [id]);
  return rows[0];
}

router.get("/drops/:id", async (req, res, next) => {
  try {
    const drop = await findDrop(req.params.id);
    if (!drop) return res.status(404).json({ error: "drop_not_found" });
    res.json(drop);
  } catch (err) {
    next(err);
  }
});

router.post("/drops/:id/buy", requireLogin, async (req, res, next) => { // RACE ex_drop_buy
  try {
    const drop = await findDrop(req.params.id);
    if (!drop || drop.starts_at > new Date()) {
      return res.status(404).json({ error: "drop_not_open" });
    }
    if (drop.remaining < 1) return res.status(410).json({ error: "sold_out" });

    await pool.query("UPDATE drops SET remaining = remaining - 1 WHERE id = ? AND remaining > 0", [drop.id]);
    const [created] = await pool.query(
      "INSERT INTO orders (user_id, kind, ref_id, status, total_cents) VALUES (?, 'drop', ?, 'pending', ?)",
      [req.user.id, drop.id, drop.price_cents]
    );
    res.status(201).json({ orderId: created.insertId, title: drop.title });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
""",
        "src/routes/points.js": r"""const express = require("express");
const { z } = require("zod");
const { requireLogin } = require("../middleware/auth");
const { exchangePoints } = require("../services/pointsService");

const router = express.Router();

const exchangeBody = z.object({ points: z.number().int().min(100).multipleOf(4) });

router.post("/points/exchange", requireLogin, async (req, res, next) => {
  const body = exchangeBody.safeParse(req.body);
  if (!body.success) return res.status(400).json({ error: "invalid_amount" });
  try {
    res.json(await exchangePoints(req.user.id, body.data.points));
  } catch (err) {
    next(err);
  }
});

module.exports = router;
""",
        "src/routes/products.js": r"""const express = require("express");
const { pool } = require("../db");

const router = express.Router();

router.get("/products", async (req, res, next) => {
  try {
    const like = `%${req.query.q || ""}%`;
    const [rows] = await pool.query(
      "SELECT id, isbn, title, price_cents, stock FROM products WHERE title LIKE ? ORDER BY title LIMIT 100",
      [like]
    );
    res.json(rows);
  } catch (err) {
    next(err);
  }
});

router.get("/products/:id", async (req, res, next) => { // CALM ex_product_view
  try {
    const [[product]] = await pool.query(
      "SELECT id, isbn, title, price_cents, stock, view_count FROM products WHERE id = ?",
      [req.params.id]
    );
    if (!product) return res.status(404).json({ error: "product_not_found" });

    const views = product.view_count + 1;
    await pool.query("UPDATE products SET view_count = ? WHERE id = ?", [views, product.id]);

    if (req.user) {
      const [[seen]] = await pool.query("SELECT id FROM recent_views WHERE user_id = ? AND product_id = ?", [
        req.user.id,
        product.id,
      ]);
      if (seen) {
        await pool.query("UPDATE recent_views SET viewed_at = NOW() WHERE id = ?", [seen.id]);
      } else {
        await pool.query("INSERT INTO recent_views (user_id, product_id) VALUES (?, ?)", [req.user.id, product.id]);
      }
    }
    res.json({ ...product, view_count: views });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
""",
        "src/services/orderService.js": r"""const { inTransaction } = require("../db");
const { ApiError } = require("../errors");

async function placeOrder(userId) { // CALM ex_checkout
  return inTransaction(async (conn) => {
    const [lines] = await conn.query(
      `SELECT ci.product_id, ci.quantity, p.title, p.price_cents
         FROM cart_items ci
         JOIN products p ON p.id = ci.product_id
        WHERE ci.user_id = ?
        ORDER BY ci.product_id`,
      [userId]
    );
    if (lines.length === 0) throw new ApiError(400, "cart_empty");

    let total = 0;
    for (const line of lines) {
      const [result] = await conn.query("UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?", [
        line.quantity,
        line.product_id,
        line.quantity,
      ]);
      if (result.affectedRows === 0) {
        throw new ApiError(409, "out_of_stock", { title: line.title });
      }
      total += line.price_cents * line.quantity;
    }

    const [order] = await conn.query(
      "INSERT INTO orders (user_id, kind, status, total_cents) VALUES (?, 'cart', 'pending', ?)",
      [userId, total]
    );
    await conn.query("INSERT INTO order_items (order_id, product_id, quantity, unit_cents) VALUES ?", [
      lines.map((line) => [order.insertId, line.product_id, line.quantity, line.price_cents]),
    ]);
    await conn.query("DELETE FROM cart_items WHERE user_id = ?", [userId]);
    return { id: order.insertId, total };
  });
}

module.exports = { placeOrder };
""",
        "src/services/couponService.js": r"""const { inTransaction } = require("../db");
const { ApiError } = require("../errors");

function assertUsable(coupon) {
  if (!coupon) throw new ApiError(404, "coupon_not_found");
  const now = new Date();
  if (coupon.starts_at > now || coupon.ends_at < now) throw new ApiError(410, "coupon_expired");
  if (coupon.used_count >= coupon.usage_limit) throw new ApiError(410, "coupon_exhausted");
}

async function applyCoupon(userId, orderId, code) { // RACE ex_coupon_apply
  return inTransaction(async (conn) => {
    const [[coupon]] = await conn.query("SELECT * FROM coupons WHERE code = ?", [code]);
    assertUsable(coupon);

    const [[order]] = await conn.query("SELECT id FROM orders WHERE id = ? AND user_id = ? AND status = 'pending'", [
      orderId,
      userId,
    ]);
    if (!order) throw new ApiError(404, "order_not_found");

    // a coupon counts once per customer
    const [[{ used }]] = await conn.query(
      "SELECT COUNT(*) AS used FROM coupon_redemptions WHERE coupon_id = ? AND user_id = ?",
      [coupon.id, userId]
    );
    if (used > 0) throw new ApiError(409, "coupon_already_used");

    await conn.query("INSERT INTO coupon_redemptions (coupon_id, user_id, order_id) VALUES (?, ?, ?)", [
      coupon.id,
      userId,
      order.id,
    ]);
    await conn.query("UPDATE coupons SET used_count = used_count + 1 WHERE id = ?", [coupon.id]);
    await conn.query("UPDATE orders SET discount_cents = LEAST(total_cents, discount_cents + ?) WHERE id = ?", [
      coupon.amount_cents,
      order.id,
    ]);
    return { orderId: order.id, discount: coupon.amount_cents };
  });
}

module.exports = { applyCoupon };
""",
        "src/services/pointsService.js": r"""const { pool } = require("../db");
const { ApiError } = require("../errors");

const POINTS_PER_CENT = 4;

async function exchangePoints(userId, points) { // RACE ex_points_exchange
  const [[account]] = await pool.query("SELECT points, store_credit FROM users WHERE id = ? FOR UPDATE", [userId]);
  if (points > account.points) {
    throw new ApiError(422, "not_enough_points", { available: account.points });
  }

  const credit = Math.floor(points / POINTS_PER_CENT);
  await pool.query("UPDATE users SET points = points - ?, store_credit = store_credit + ? WHERE id = ?", [
    points,
    credit,
    userId,
  ]);
  await pool.query("INSERT INTO point_log (user_id, delta, reason) VALUES (?, ?, 'exchange')", [userId, -points]);
  return { credit, points: account.points - points };
}

module.exports = { exchangePoints };
""",
    },
    "r9_studio": {
        "package.json": r"""{
  "name": "inkwell",
  "private": true,
  "packageManager": "pnpm@9.1.1",
  "scripts": {
    "dev": "turbo dev",
    "build": "turbo build",
    "lint": "turbo lint"
  },
  "devDependencies": {
    "turbo": "^1.13.3",
    "typescript": "^5.4.5"
  }
}
""",
        "pnpm-workspace.yaml": r"""packages:
  - "apps/*"
  - "services/*"
""",
        "apps/web/package.json": r"""{
  "name": "@inkwell/web",
  "version": "0.14.0",
  "private": true,
  "scripts": {
    "dev": "next dev",
    "build": "prisma generate && next build",
    "start": "next start"
  },
  "dependencies": {
    "@prisma/client": "^5.14.0",
    "ioredis": "^5.4.1",
    "jose": "^5.3.0",
    "nanoid": "^5.0.7",
    "next": "14.2.3",
    "react": "18.3.1",
    "react-dom": "18.3.1",
    "zod": "^3.23.8"
  },
  "devDependencies": {
    "@types/node": "^20.12.12",
    "@types/react": "^18.3.2",
    "prisma": "^5.14.0",
    "typescript": "^5.4.5"
  }
}
""",
        "apps/web/tsconfig.json": r"""{
  "compilerOptions": {
    "target": "ES2022",
    "lib": ["dom", "dom.iterable", "esnext"],
    "strict": true,
    "noEmit": true,
    "module": "esnext",
    "moduleResolution": "bundler",
    "esModuleInterop": true,
    "jsx": "preserve",
    "incremental": true,
    "paths": { "@/*": ["./src/*"] }
  },
  "include": ["next-env.d.ts", "**/*.ts", "**/*.tsx"],
  "exclude": ["node_modules"]
}
""",
        "apps/web/prisma/schema.prisma": r"""generator client {
  provider = "prisma-client-js"
}

datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

enum Plan {
  FREE
  PRO
  TEAM
}

enum JobStatus {
  RUNNING
  DONE
  FAILED
}

model User {
  id            String            @id @default(cuid())
  email         String            @unique
  name          String?
  plan          Plan              @default(FREE)
  credits       Int               @default(50)
  createdAt     DateTime          @default(now())
  conversations Conversation[]
  images        ImageJob[]
  redemptions   PromoRedemption[]
  feedback      Feedback[]
}

model Conversation {
  id        String    @id @default(cuid())
  userId    String
  title     String    @default("Untitled")
  shareId   String?   @unique
  createdAt DateTime  @default(now())
  updatedAt DateTime  @updatedAt
  user      User      @relation(fields: [userId], references: [id])
  messages  Message[]

  @@index([userId, updatedAt])
}

model Message {
  id             String       @id @default(cuid())
  conversationId String
  role           String
  content        String
  creditsUsed    Int          @default(0)
  createdAt      DateTime     @default(now())
  conversation   Conversation @relation(fields: [conversationId], references: [id], onDelete: Cascade)

  @@index([conversationId, createdAt])
}

model ImageJob {
  id        String    @id @default(cuid())
  userId    String
  prompt    String
  size      String
  status    JobStatus @default(RUNNING)
  url       String?
  createdAt DateTime  @default(now())
  user      User      @relation(fields: [userId], references: [id])
}

model PromoCode {
  id          String            @id @default(cuid())
  code        String            @unique
  credits     Int
  maxUses     Int
  uses        Int               @default(0)
  expiresAt   DateTime?
  redemptions PromoRedemption[]
}

model PromoRedemption {
  id        String    @id @default(cuid())
  promoId   String
  userId    String
  createdAt DateTime  @default(now())
  promo     PromoCode @relation(fields: [promoId], references: [id])
  user      User      @relation(fields: [userId], references: [id])

  @@index([promoId, userId])
}

model Feedback {
  id        String   @id @default(cuid())
  userId    String
  campaign  String
  rating    Int
  comment   String?
  createdAt DateTime @default(now())
  user      User     @relation(fields: [userId], references: [id])

  @@unique([userId, campaign])
}
""",
        "apps/web/src/lib/prisma.ts": r"""import { PrismaClient } from "@prisma/client";

const globalForPrisma = globalThis as unknown as { prisma?: PrismaClient };

export const prisma = globalForPrisma.prisma ?? new PrismaClient();

if (process.env.NODE_ENV !== "production") globalForPrisma.prisma = prisma;
""",
        "apps/web/src/lib/redis.ts": r"""import Redis from "ioredis";

export const redis = new Redis(process.env.REDIS_URL ?? "redis://127.0.0.1:6379");
""",
        "apps/web/src/lib/session.ts": r"""import { jwtVerify } from "jose";
import { cookies } from "next/headers";

const secret = new TextEncoder().encode(process.env.SESSION_SECRET);

export async function currentUserId(): Promise<string | null> {
  const token = cookies().get("ink_session")?.value;
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, secret);
    return payload.sub ?? null;
  } catch {
    return null;
  }
}
""",
        "apps/web/src/lib/usage.ts": r"""import type { Plan } from "@prisma/client";

type Limits = { transcribeMinutes: number; dailyExports: number };

export const LIMITS: Record<Plan, Limits> = {
  FREE: { transcribeMinutes: 30, dailyExports: 3 },
  PRO: { transcribeMinutes: 600, dailyExports: 50 },
  TEAM: { transcribeMinutes: 3000, dailyExports: 500 },
};

export function monthKey(kind: string, userId: string, at = new Date()): string {
  return `usage:${kind}:${userId}:${at.toISOString().slice(0, 7)}`;
}

export function dayKey(kind: string, userId: string, at = new Date()): string {
  return `usage:${kind}:${userId}:${at.toISOString().slice(0, 10)}`;
}
""",
        "apps/web/src/lib/inference.ts": r"""const BASE_URL = process.env.INFERENCE_URL ?? "http://inference:8080";

export type ChatTurn = { role: string; content: string };

async function call<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(`${BASE_URL}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${process.env.INFERENCE_TOKEN}`,
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`inference ${path} failed with ${res.status}`);
  return (await res.json()) as T;
}

async function encode(file: File): Promise<string> {
  return Buffer.from(await file.arrayBuffer()).toString("base64");
}

export function creditsFor(message: string): number {
  return Math.max(1, Math.ceil(message.length / 1000));
}

export async function completeChat(turns: ChatTurn[]): Promise<string> {
  const out = await call<{ text: string }>("/v1/chat", { turns, maxTokens: 1024 });
  return out.text;
}

export async function renderImage(prompt: string, size: string): Promise<string> {
  const out = await call<{ url: string }>("/v1/images", { prompt, size });
  return out.url;
}

export async function audioMinutes(file: File): Promise<number> {
  const out = await call<{ seconds: number }>("/v1/audio/probe", { audio: await encode(file) });
  return Math.max(1, Math.ceil(out.seconds / 60));
}

export async function transcribe(file: File): Promise<string> {
  const out = await call<{ text: string }>("/v1/audio/transcriptions", { audio: await encode(file) });
  return out.text;
}

export async function renderPdf(title: string, turns: ChatTurn[]): Promise<Buffer> {
  const out = await call<{ pdf: string }>("/v1/documents/pdf", { title, turns });
  return Buffer.from(out.pdf, "base64");
}
""",
        "apps/web/src/app/api/chat/route.ts": r"""import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";

import { completeChat, creditsFor } from "@/lib/inference";
import { prisma } from "@/lib/prisma";
import { currentUserId } from "@/lib/session";

const bodySchema = z.object({
  conversationId: z.string().cuid(),
  message: z.string().min(1).max(8000),
});

export async function POST(req: NextRequest) { // RACE web_chat_message
  const userId = await currentUserId();
  if (!userId) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });

  const body = bodySchema.safeParse(await req.json().catch(() => null));
  if (!body.success) return NextResponse.json({ error: "invalid_request" }, { status: 400 });
  const { conversationId, message } = body.data;

  const conversation = await prisma.conversation.findFirst({
    where: { id: conversationId, userId },
    include: {
      user: { select: { credits: true } },
      messages: { select: { role: true, content: true }, orderBy: { createdAt: "asc" }, take: 40 },
    },
  });
  if (!conversation) return NextResponse.json({ error: "not_found" }, { status: 404 });

  const cost = creditsFor(message);
  if (conversation.user.credits < cost) {
    return NextResponse.json({ error: "insufficient_credits", needed: cost }, { status: 402 });
  }

  const reply = await completeChat([...conversation.messages, { role: "user", content: message }]);

  await prisma.$transaction([
    prisma.message.createMany({
      data: [
        { conversationId, role: "user", content: message },
        { conversationId, role: "assistant", content: reply, creditsUsed: cost },
      ],
    }),
    prisma.user.update({ where: { id: userId }, data: { credits: { decrement: cost } } }),
  ]);

  return NextResponse.json({ reply, credits: conversation.user.credits - cost });
}
""",
        "apps/web/src/app/api/images/route.ts": r"""import { NextResponse } from "next/server";
import { z } from "zod";

import { renderImage } from "@/lib/inference";
import { prisma } from "@/lib/prisma";
import { currentUserId } from "@/lib/session";

const PRICES = { "512x512": 4, "1024x1024": 10 } as const;

const bodySchema = z.object({
  prompt: z.string().trim().min(3).max(1000),
  size: z.enum(["512x512", "1024x1024"]).default("512x512"),
});

export async function POST(req: Request) { // CALM web_image_generate
  const userId = await currentUserId();
  if (!userId) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });

  const body = bodySchema.safeParse(await req.json().catch(() => null));
  if (!body.success) return NextResponse.json({ error: "invalid_request" }, { status: 400 });

  const { prompt, size } = body.data;
  const price = PRICES[size];
  const { count } = await prisma.user.updateMany({
    where: { id: userId, credits: { gte: price } },
    data: { credits: { decrement: price } },
  });
  if (count === 0) {
    return NextResponse.json({ error: "insufficient_credits", needed: price }, { status: 402 });
  }

  const job = await prisma.imageJob.create({ data: { userId, prompt, size } });
  try {
    const url = await renderImage(prompt, size);
    await prisma.imageJob.update({ where: { id: job.id }, data: { status: "DONE", url } });
    return NextResponse.json({ id: job.id, url }, { status: 201 });
  } catch {
    await prisma.$transaction([
      prisma.imageJob.update({ where: { id: job.id }, data: { status: "FAILED" } }),
      prisma.user.update({ where: { id: userId }, data: { credits: { increment: price } } }),
    ]);
    return NextResponse.json({ error: "render_failed" }, { status: 502 });
  }
}
""",
        "apps/web/src/app/api/transcriptions/route.ts": r"""import { NextResponse } from "next/server";

import { audioMinutes, transcribe } from "@/lib/inference";
import { prisma } from "@/lib/prisma";
import { redis } from "@/lib/redis";
import { currentUserId } from "@/lib/session";
import { LIMITS, monthKey } from "@/lib/usage";

export const runtime = "nodejs";
export const maxDuration = 300;

export async function POST(req: Request) { // RACE web_transcribe
  const userId = await currentUserId();
  if (!userId) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });

  const audio = (await req.formData()).get("audio");
  if (!(audio instanceof File)) {
    return NextResponse.json({ error: "audio_required" }, { status: 400 });
  }

  const { plan } = await prisma.user.findUniqueOrThrow({ where: { id: userId }, select: { plan: true } });
  const allowance = LIMITS[plan].transcribeMinutes;
  const minutes = await audioMinutes(audio);

  const key = monthKey("transcribe", userId);
  const used = Number((await redis.get(key)) ?? 0);
  if (used + minutes > allowance) {
    return NextResponse.json({ error: "monthly_minutes_used", used, allowance }, { status: 402 });
  }

  const text = await transcribe(audio);
  await redis.multi().incrby(key, minutes).expire(key, 40 * 24 * 3600).exec();

  return NextResponse.json({ text, minutesLeft: allowance - used - minutes });
}
""",
        "apps/web/src/app/api/conversations/[id]/export/route.ts": r"""import { NextResponse } from "next/server";

import { renderPdf } from "@/lib/inference";
import { prisma } from "@/lib/prisma";
import { redis } from "@/lib/redis";
import { currentUserId } from "@/lib/session";
import { dayKey, LIMITS } from "@/lib/usage";

type Context = { params: { id: string } };

export async function POST(_req: Request, { params }: Context) { // CALM web_document_export
  const userId = await currentUserId();
  if (!userId) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });

  const conversation = await prisma.conversation.findFirst({
    where: { id: params.id, userId },
    include: { messages: { orderBy: { createdAt: "asc" } }, user: { select: { plan: true } } },
  });
  if (!conversation) return NextResponse.json({ error: "not_found" }, { status: 404 });

  const key = dayKey("export", userId);
  const n = await redis.incr(key);
  if (n === 1) await redis.expire(key, 2 * 24 * 3600);
  if (n > LIMITS[conversation.user.plan].dailyExports) {
    return NextResponse.json({ error: "daily_exports_used" }, { status: 429 });
  }

  const pdf = await renderPdf(conversation.title, conversation.messages);
  return new Response(pdf, {
    headers: {
      "content-type": "application/pdf",
      "content-disposition": `attachment; filename="${conversation.id}.pdf"`,
    },
  });
}
""",
        "apps/web/src/app/api/conversations/[id]/share/route.ts": r"""import { nanoid } from "nanoid";
import { NextResponse } from "next/server";

import { prisma } from "@/lib/prisma";
import { currentUserId } from "@/lib/session";

type Context = { params: { id: string } };

const shareUrl = (shareId: string) => `${process.env.PUBLIC_URL}/s/${shareId}`;

export async function POST(_req: Request, { params }: Context) { // CALM web_share_link
  const userId = await currentUserId();
  if (!userId) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });

  const conversation = await prisma.conversation.findFirst({ where: { id: params.id, userId } });
  if (!conversation) return NextResponse.json({ error: "not_found" }, { status: 404 });

  if (conversation.shareId) {
    return NextResponse.json({ url: shareUrl(conversation.shareId) });
  }

  const shareId = nanoid(16);
  await prisma.conversation.update({ where: { id: conversation.id }, data: { shareId } });
  return NextResponse.json({ url: shareUrl(shareId) }, { status: 201 });
}

export async function DELETE(_req: Request, { params }: Context) {
  const userId = await currentUserId();
  if (!userId) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });

  await prisma.conversation.updateMany({ where: { id: params.id, userId }, data: { shareId: null } });
  return new Response(null, { status: 204 });
}
""",
        "apps/web/src/app/api/feedback/route.ts": r"""import { Prisma } from "@prisma/client";
import { NextResponse } from "next/server";
import { z } from "zod";

import { prisma } from "@/lib/prisma";
import { currentUserId } from "@/lib/session";

const FEEDBACK_CREDITS = 25;

const bodySchema = z.object({
  campaign: z.enum(["onboarding", "editor-v2"]),
  rating: z.number().int().min(1).max(5),
  comment: z.string().max(2000).optional(),
});

export async function POST(req: Request) { // CALM web_feedback_bonus
  const userId = await currentUserId();
  if (!userId) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });

  const body = bodySchema.safeParse(await req.json().catch(() => null));
  if (!body.success) return NextResponse.json({ error: "invalid_request" }, { status: 400 });

  const existing = await prisma.feedback.findFirst({ where: { userId, campaign: body.data.campaign } });
  if (existing) return NextResponse.json({ error: "already_submitted" }, { status: 409 });

  try {
    await prisma.$transaction([
      prisma.feedback.create({ data: { userId, ...body.data } }),
      prisma.user.update({ where: { id: userId }, data: { credits: { increment: FEEDBACK_CREDITS } } }),
    ]);
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      return NextResponse.json({ error: "already_submitted" }, { status: 409 });
    }
    throw err;
  }
  return NextResponse.json({ credited: FEEDBACK_CREDITS }, { status: 201 });
}
""",
        "apps/web/src/app/settings/billing/actions.ts": r""""use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";

import { prisma } from "@/lib/prisma";
import { currentUserId } from "@/lib/session";

export type RedeemState = { error?: string; credits?: number };

export async function redeemPromoCode(_prev: RedeemState, form: FormData): Promise<RedeemState> { // RACE web_promo_redeem
  const userId = await currentUserId();
  if (!userId) redirect("/login");

  const code = String(form.get("code") ?? "").trim().toUpperCase();
  if (!code) return { error: "Please enter a code." };

  const state = await prisma.$transaction(async (tx): Promise<RedeemState> => {
    const promo = await tx.promoCode.findUnique({ where: { code } });
    if (!promo || (promo.expiresAt && promo.expiresAt < new Date())) return { error: "This code is not valid." };
    if (promo.uses >= promo.maxUses) return { error: "This code has been fully claimed." };

    const mine = await tx.promoRedemption.count({ where: { promoId: promo.id, userId } });
    if (mine > 0) return { error: "You have already used this code." };

    await tx.promoRedemption.create({ data: { promoId: promo.id, userId } });
    await tx.promoCode.update({ where: { id: promo.id }, data: { uses: { increment: 1 } } });
    const user = await tx.user.update({
      where: { id: userId },
      data: { credits: { increment: promo.credits } },
      select: { credits: true },
    });
    return { credits: user.credits };
  });

  if (!state.error) revalidatePath("/settings/billing");
  return state;
}
""",
        "apps/web/src/app/settings/billing/page.tsx": r""""use client";

import { useFormState } from "react-dom";

import { redeemPromoCode } from "./actions";

export default function BillingPage() {
  const [state, action] = useFormState(redeemPromoCode, {});

  return (
    <main>
      <h1>Billing</h1>
      <form action={action}>
        <label htmlFor="code">Promo code</label>
        <input id="code" name="code" autoComplete="off" />
        <button type="submit">Redeem</button>
      </form>
      {state.error ? <p role="alert">{state.error}</p> : null}
      {state.credits !== undefined ? <p>You now have {state.credits} credits.</p> : null}
    </main>
  );
}
""",
        "services/billing/package.json": r"""{
  "name": "@inkwell/billing",
  "version": "0.9.2",
  "private": true,
  "scripts": {
    "build": "nest build",
    "start": "node dist/main.js",
    "migrate": "typeorm migration:run -d dist/data-source.js"
  },
  "dependencies": {
    "@nestjs/common": "^10.3.8",
    "@nestjs/core": "^10.3.8",
    "@nestjs/jwt": "^10.2.0",
    "@nestjs/platform-express": "^10.3.8",
    "@nestjs/schedule": "^4.0.2",
    "@nestjs/typeorm": "^10.0.2",
    "class-transformer": "^0.5.1",
    "class-validator": "^0.14.1",
    "pg": "^8.11.5",
    "reflect-metadata": "^0.2.2",
    "rxjs": "^7.8.1",
    "stripe": "^15.7.0",
    "typeorm": "^0.3.20"
  },
  "devDependencies": {
    "@nestjs/cli": "^10.3.2",
    "@types/express": "^4.17.21",
    "@types/node": "^20.12.12",
    "typescript": "^5.4.5"
  }
}
""",
        "services/billing/tsconfig.json": r"""{
  "compilerOptions": {
    "module": "commonjs",
    "target": "ES2022",
    "outDir": "./dist",
    "strict": true,
    "strictPropertyInitialization": false,
    "esModuleInterop": true,
    "experimentalDecorators": true,
    "emitDecoratorMetadata": true
  },
  "include": ["src/**/*.ts"]
}
""",
        "services/billing/src/main.ts": r"""import 'reflect-metadata';
import { ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';

import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ whitelist: true, transform: true }));
  await app.listen(process.env.PORT ?? 4100);
}

bootstrap();
""",
        "services/billing/src/data-source.ts": r"""import { DataSource } from 'typeorm';

export default new DataSource({
  type: 'postgres',
  url: process.env.BILLING_DATABASE_URL,
  entities: [__dirname + '/**/*.entity.js'],
  migrations: [__dirname + '/migrations/*.js'],
});
""",
        "services/billing/src/app.module.ts": r"""import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { ScheduleModule } from '@nestjs/schedule';
import { TypeOrmModule } from '@nestjs/typeorm';

import { Account } from './accounts/account.entity';
import { Invoice } from './invoices/invoice.entity';
import { InvoicesController } from './invoices/invoices.controller';
import { InvoicesService } from './invoices/invoices.service';
import { PaymentGateway } from './invoices/payment.gateway';
import { Partner } from './partners/partner.entity';
import { Payout } from './partners/payout.entity';
import { PayoutsController } from './partners/payouts.controller';
import { PayoutsService } from './partners/payouts.service';
import { Referral } from './referrals/referral.entity';
import { ReferralsController } from './referrals/referrals.controller';
import { ReferralsService } from './referrals/referrals.service';
import { Subscription } from './trials/subscription.entity';
import { TrialExpiryTask } from './trials/trial-expiry.task';
import { TrialsController } from './trials/trials.controller';
import { TrialsService } from './trials/trials.service';
import { Invitation } from './workspaces/invitation.entity';
import { Workspace } from './workspaces/workspace.entity';
import { WorkspacesController } from './workspaces/workspaces.controller';
import { WorkspacesService } from './workspaces/workspaces.service';

const entities = [Account, Invitation, Invoice, Partner, Payout, Referral, Subscription, Workspace];

@Module({
  imports: [
    ScheduleModule.forRoot(),
    JwtModule.register({ global: true, secret: process.env.JWT_SECRET }),
    TypeOrmModule.forRoot({ type: 'postgres', url: process.env.BILLING_DATABASE_URL, entities, synchronize: false }),
    TypeOrmModule.forFeature(entities),
  ],
  controllers: [InvoicesController, PayoutsController, ReferralsController, TrialsController, WorkspacesController],
  providers: [
    InvoicesService,
    PaymentGateway,
    PayoutsService,
    ReferralsService,
    TrialExpiryTask,
    TrialsService,
    WorkspacesService,
  ],
})
export class AppModule {}
""",
        "services/billing/src/auth/jwt-auth.guard.ts": r"""import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import type { Request } from 'express';

@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(private readonly jwt: JwtService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<Request & { userId?: string }>();
    const [scheme, token] = (req.headers.authorization ?? '').split(' ');
    if (scheme !== 'Bearer' || !token) throw new UnauthorizedException();
    try {
      const payload = await this.jwt.verifyAsync<{ sub: string }>(token);
      req.userId = payload.sub;
      return true;
    } catch {
      throw new UnauthorizedException();
    }
  }
}
""",
        "services/billing/src/auth/user-id.decorator.ts": r"""import { createParamDecorator, ExecutionContext } from '@nestjs/common';

export const UserId = createParamDecorator(
  (_data: unknown, context: ExecutionContext): string => context.switchToHttp().getRequest().userId,
);
""",
        "services/billing/src/accounts/account.entity.ts": r"""import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm';

@Entity('accounts')
export class Account {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column('uuid', { name: 'user_id', unique: true })
  userId: string;

  @Column('int', { name: 'credit_balance', default: 0 })
  creditBalance: number;
}
""",
        "services/billing/src/trials/subscription.entity.ts": r"""import { Column, CreateDateColumn, Entity, Index, PrimaryGeneratedColumn } from 'typeorm';

export type TrialPlan = 'pro' | 'team';

@Entity('subscriptions')
@Index('ix_subscriptions_user_kind', ['userId', 'kind'])
export class Subscription {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column('uuid', { name: 'user_id' })
  userId: string;

  @Column('varchar', { length: 16 })
  kind: 'trial' | 'paid';

  @Column('varchar', { length: 16 })
  plan: TrialPlan;

  @Column('varchar', { length: 16 })
  status: 'active' | 'expired' | 'cancelled';

  @Column('timestamptz', { name: 'ends_at' })
  endsAt: Date;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;
}
""",
        "services/billing/src/trials/trials.controller.ts": r"""import { Body, Controller, Post, UseGuards } from '@nestjs/common';
import { IsIn } from 'class-validator';

import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { UserId } from '../auth/user-id.decorator';
import { TrialPlan } from './subscription.entity';
import { TrialsService } from './trials.service';

class StartTrialDto {
  @IsIn(['pro', 'team'])
  plan: TrialPlan;
}

@Controller('trials')
@UseGuards(JwtAuthGuard)
export class TrialsController {
  constructor(private readonly trials: TrialsService) {}

  @Post()
  start(@UserId() userId: string, @Body() dto: StartTrialDto) {
    return this.trials.start(userId, dto.plan);
  }
}
""",
        "services/billing/src/trials/trials.service.ts": r"""import { ConflictException, Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { Account } from '../accounts/account.entity';
import { Subscription, TrialPlan } from './subscription.entity';

const TRIAL_DAYS = 14;

export const TRIAL_CREDITS: Record<TrialPlan, number> = { pro: 500, team: 2000 };

@Injectable()
export class TrialsService {
  constructor(
    @InjectRepository(Subscription) private readonly subscriptions: Repository<Subscription>,
    @InjectRepository(Account) private readonly accounts: Repository<Account>,
  ) {}

  async start(userId: string, plan: TrialPlan): Promise<Subscription> { // RACE bill_start_trial
    const previous = await this.subscriptions.findOne({ where: { userId, kind: 'trial' } });
    if (previous) {
      throw new ConflictException('The free trial has already been used');
    }

    const endsAt = new Date(Date.now() + TRIAL_DAYS * 24 * 3600 * 1000);
    const trial = await this.subscriptions.save(
      this.subscriptions.create({ userId, kind: 'trial', plan, status: 'active', endsAt }),
    );
    await this.accounts.increment({ userId }, 'creditBalance', TRIAL_CREDITS[plan]);
    return trial;
  }
}
""",
        "services/billing/src/trials/trial-expiry.task.ts": r"""import { Injectable, Logger } from '@nestjs/common';
import { Cron, CronExpression } from '@nestjs/schedule';
import { InjectRepository } from '@nestjs/typeorm';
import { LessThan, Repository } from 'typeorm';

import { Account } from '../accounts/account.entity';
import { Subscription } from './subscription.entity';
import { TRIAL_CREDITS } from './trials.service';

@Injectable()
export class TrialExpiryTask {
  private readonly logger = new Logger(TrialExpiryTask.name);

  constructor(
    @InjectRepository(Subscription) private readonly subscriptions: Repository<Subscription>,
    @InjectRepository(Account) private readonly accounts: Repository<Account>,
  ) {}

  @Cron(CronExpression.EVERY_HOUR)
  async run(): Promise<void> { // CALM bill_trial_expiry
    const due = await this.subscriptions.find({
      where: { kind: 'trial', status: 'active', endsAt: LessThan(new Date()) },
    });
    for (const trial of due) {
      const account = await this.accounts.findOneBy({ userId: trial.userId });
      if (account && account.creditBalance > 0) {
        account.creditBalance = Math.max(0, account.creditBalance - TRIAL_CREDITS[trial.plan]);
        await this.accounts.save(account);
      }
      trial.status = 'expired';
      await this.subscriptions.save(trial);
    }
    if (due.length > 0) this.logger.log(`closed ${due.length} trials`);
  }
}
""",
        "services/billing/src/workspaces/workspace.entity.ts": r"""import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm';

@Entity('workspaces')
export class Workspace {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column('uuid', { name: 'owner_id' })
  ownerId: string;

  @Column('varchar', { length: 80 })
  name: string;

  @Column('int', { name: 'seat_limit', default: 3 })
  seatLimit: number;
}
""",
        "services/billing/src/workspaces/invitation.entity.ts": r"""import { Column, CreateDateColumn, Entity, Index, PrimaryGeneratedColumn } from 'typeorm';

@Entity('invitations')
@Index('ix_invitations_workspace', ['workspaceId', 'status'])
export class Invitation {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column('uuid', { name: 'workspace_id' })
  workspaceId: string;

  @Column('varchar', { length: 190 })
  email: string;

  @Column('varchar', { length: 64 })
  token: string;

  @Column('varchar', { length: 16, default: 'pending' })
  status: 'pending' | 'accepted' | 'revoked';

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;
}
""",
        "services/billing/src/workspaces/workspaces.controller.ts": r"""import { Body, Controller, Get, Param, ParseUUIDPipe, Post, UseGuards } from '@nestjs/common';
import { IsEmail } from 'class-validator';

import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { UserId } from '../auth/user-id.decorator';
import { WorkspacesService } from './workspaces.service';

class InviteDto {
  @IsEmail()
  email: string;
}

@Controller('workspaces')
@UseGuards(JwtAuthGuard)
export class WorkspacesController {
  constructor(private readonly workspaces: WorkspacesService) {}

  @Get()
  mine(@UserId() userId: string) {
    return this.workspaces.ownedBy(userId);
  }

  @Post(':id/invitations')
  invite(@Param('id', ParseUUIDPipe) id: string, @UserId() userId: string, @Body() dto: InviteDto) {
    return this.workspaces.invite(id, userId, dto.email.toLowerCase());
  }
}
""",
        "services/billing/src/workspaces/workspaces.service.ts": r"""import { ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectDataSource, InjectRepository } from '@nestjs/typeorm';
import { randomBytes } from 'node:crypto';
import { DataSource, In, Repository } from 'typeorm';

import { Invitation } from './invitation.entity';
import { Workspace } from './workspace.entity';

@Injectable()
export class WorkspacesService {
  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    @InjectRepository(Workspace) private readonly workspaces: Repository<Workspace>,
  ) {}

  ownedBy(userId: string): Promise<Workspace[]> {
    return this.workspaces.findBy({ ownerId: userId });
  }

  async invite(workspaceId: string, ownerId: string, email: string): Promise<Invitation> { // CALM bill_invite_member
    return this.dataSource.transaction(async (em) => {
      const workspace = await em.findOne(Workspace, {
        where: { id: workspaceId, ownerId },
        lock: { mode: 'pessimistic_write' },
      });
      if (!workspace) throw new NotFoundException('Workspace not found');

      const taken = await em.count(Invitation, { where: { workspaceId, status: In(['pending', 'accepted']) } });
      if (taken >= workspace.seatLimit) {
        throw new ForbiddenException(`All ${workspace.seatLimit} seats are in use`);
      }

      return em.save(
        em.create(Invitation, { workspaceId, email, status: 'pending', token: randomBytes(24).toString('hex') }),
      );
    });
  }
}
""",
        "services/billing/src/referrals/referral.entity.ts": r"""import { Column, Entity, Index, PrimaryGeneratedColumn } from 'typeorm';

@Entity('referrals')
export class Referral {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Index('ix_referrals_referrer')
  @Column('uuid', { name: 'referrer_id' })
  referrerId: string;

  @Column('uuid', { name: 'friend_id', unique: true })
  friendId: string;

  // set by the subscription webhook once the friend pays for the first month
  @Column('timestamptz', { name: 'qualified_at', nullable: true })
  qualifiedAt: Date | null;

  @Column('timestamptz', { name: 'claimed_at', nullable: true })
  claimedAt: Date | null;
}
""",
        "services/billing/src/referrals/referrals.controller.ts": r"""import { Controller, HttpCode, Param, ParseUUIDPipe, Post, UseGuards } from '@nestjs/common';

import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { UserId } from '../auth/user-id.decorator';
import { ReferralsService } from './referrals.service';

@Controller('referrals')
@UseGuards(JwtAuthGuard)
export class ReferralsController {
  constructor(private readonly referrals: ReferralsService) {}

  @Post(':id/claim')
  @HttpCode(200)
  claim(@UserId() userId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.referrals.claim(userId, id);
  }
}
""",
        "services/billing/src/referrals/referrals.service.ts": r"""import { Injectable, NotFoundException } from '@nestjs/common';
import { InjectDataSource, InjectRepository } from '@nestjs/typeorm';
import { DataSource, IsNull, Not, Repository } from 'typeorm';

import { Account } from '../accounts/account.entity';
import { Referral } from './referral.entity';

const REFERRAL_CREDITS = 1000;

@Injectable()
export class ReferralsService {
  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    @InjectRepository(Referral) private readonly referrals: Repository<Referral>,
  ) {}

  async claim(userId: string, referralId: string): Promise<{ creditBalance: number }> { // RACE bill_referral_claim
    const referral = await this.referrals.findOneBy({
      id: referralId,
      referrerId: userId,
      qualifiedAt: Not(IsNull()),
      claimedAt: IsNull(),
    });
    if (!referral) throw new NotFoundException('Nothing to claim for this referral');

    const runner = this.dataSource.createQueryRunner();
    await runner.connect();
    await runner.startTransaction();
    try {
      const account = await runner.manager.findOneOrFail(Account, {
        where: { userId },
        lock: { mode: 'pessimistic_write' },
      });
      account.creditBalance += REFERRAL_CREDITS;
      await runner.manager.save(account);
      await runner.manager.update(Referral, { id: referral.id }, { claimedAt: new Date() });
      await runner.commitTransaction();
      return { creditBalance: account.creditBalance };
    } catch (err) {
      await runner.rollbackTransaction();
      throw err;
    } finally {
      await runner.release();
    }
  }
}
""",
        "services/billing/src/partners/partner.entity.ts": r"""import { Column, Entity, OneToMany, PrimaryGeneratedColumn, UpdateDateColumn, VersionColumn } from 'typeorm';

import { Payout } from './payout.entity';

@Entity('partners')
export class Partner {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column('uuid', { name: 'user_id', unique: true })
  userId: string;

  @Column('int', { name: 'earnings_cents', default: 0 })
  earningsCents: number;

  @VersionColumn()
  version: number;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;

  @OneToMany(() => Payout, (payout) => payout.partner)
  payouts: Payout[];
}
""",
        "services/billing/src/partners/payout.entity.ts": r"""import { Column, CreateDateColumn, Entity, JoinColumn, ManyToOne, PrimaryGeneratedColumn } from 'typeorm';

import { Partner } from './partner.entity';

@Entity('payouts')
export class Payout {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @ManyToOne(() => Partner, (partner) => partner.payouts)
  @JoinColumn({ name: 'partner_id' })
  partner: Partner;

  @Column('int', { name: 'amount_cents' })
  amountCents: number;

  @Column('varchar', { length: 16, default: 'queued' })
  status: 'queued' | 'sent' | 'failed';

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;
}
""",
        "services/billing/src/partners/payouts.controller.ts": r"""import { Body, Controller, Get, Post, UseGuards } from '@nestjs/common';
import { IsInt, Min } from 'class-validator';

import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { UserId } from '../auth/user-id.decorator';
import { PayoutsService } from './payouts.service';

class RequestPayoutDto {
  @IsInt()
  @Min(5000)
  amountCents: number;
}

@Controller('partners/me/payouts')
@UseGuards(JwtAuthGuard)
export class PayoutsController {
  constructor(private readonly payouts: PayoutsService) {}

  @Get()
  list(@UserId() userId: string) {
    return this.payouts.list(userId);
  }

  @Post()
  request(@UserId() userId: string, @Body() dto: RequestPayoutDto) {
    return this.payouts.request(userId, dto.amountCents);
  }
}
""",
        "services/billing/src/partners/payouts.service.ts": r"""import { Injectable, NotFoundException, UnprocessableEntityException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { Partner } from './partner.entity';
import { Payout } from './payout.entity';

@Injectable()
export class PayoutsService {
  constructor(
    @InjectRepository(Partner) private readonly partners: Repository<Partner>,
    @InjectRepository(Payout) private readonly payouts: Repository<Payout>,
  ) {}

  list(userId: string): Promise<Payout[]> {
    return this.payouts.find({ where: { partner: { userId } }, order: { createdAt: 'DESC' }, take: 100 });
  }

  async request(userId: string, amountCents: number): Promise<Payout> { // RACE bill_payout_request
    const partner = await this.partners.findOneBy({ userId });
    if (!partner) throw new NotFoundException('Partner account not found');
    if (partner.earningsCents < amountCents) {
      throw new UnprocessableEntityException('Amount exceeds the available earnings');
    }

    partner.earningsCents -= amountCents;
    await this.partners.save(partner);

    return this.payouts.save(this.payouts.create({ partner, amountCents, status: 'queued' }));
  }
}
""",
        "services/billing/src/invoices/invoice.entity.ts": r"""import { Column, Entity, Index, PrimaryGeneratedColumn } from 'typeorm';

@Entity('invoices')
export class Invoice {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Index('ix_invoices_user')
  @Column('uuid', { name: 'user_id' })
  userId: string;

  @Column('int', { name: 'amount_cents' })
  amountCents: number;

  @Column('varchar', { length: 16, default: 'open' })
  status: 'open' | 'paid' | 'refunding' | 'refunded';

  @Column('varchar', { name: 'payment_intent_id', length: 64, nullable: true })
  paymentIntentId: string | null;

  @Column('timestamptz', { name: 'paid_at', nullable: true })
  paidAt: Date | null;

  @Column('timestamptz', { name: 'refunded_at', nullable: true })
  refundedAt: Date | null;
}
""",
        "services/billing/src/invoices/payment.gateway.ts": r"""import { Injectable } from '@nestjs/common';
import Stripe from 'stripe';

@Injectable()
export class PaymentGateway {
  private readonly stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? '');

  async refund(paymentIntentId: string, amountCents: number): Promise<string> {
    const refund = await this.stripe.refunds.create({ payment_intent: paymentIntentId, amount: amountCents });
    return refund.id;
  }
}
""",
        "services/billing/src/invoices/invoices.controller.ts": r"""import { Controller, Get, HttpCode, Param, ParseUUIDPipe, Post, UseGuards } from '@nestjs/common';

import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { UserId } from '../auth/user-id.decorator';
import { InvoicesService } from './invoices.service';

@Controller('invoices')
@UseGuards(JwtAuthGuard)
export class InvoicesController {
  constructor(private readonly invoices: InvoicesService) {}

  @Get()
  list(@UserId() userId: string) {
    return this.invoices.list(userId);
  }

  @Post(':id/refund')
  @HttpCode(204)
  refund(@UserId() userId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.invoices.refund(id, userId);
  }
}
""",
        "services/billing/src/invoices/invoices.service.ts": r"""import { BadRequestException, ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { Invoice } from './invoice.entity';
import { PaymentGateway } from './payment.gateway';

const REFUND_WINDOW_MS = 14 * 24 * 3600 * 1000;

@Injectable()
export class InvoicesService {
  constructor(
    @InjectRepository(Invoice) private readonly invoices: Repository<Invoice>,
    private readonly payments: PaymentGateway,
  ) {}

  list(userId: string): Promise<Invoice[]> {
    return this.invoices.find({ where: { userId }, order: { paidAt: 'DESC' } });
  }

  async refund(invoiceId: string, userId: string): Promise<void> { // CALM bill_refund_invoice
    const invoice = await this.invoices.findOneBy({ id: invoiceId, userId });
    if (!invoice?.paidAt || !invoice.paymentIntentId) throw new NotFoundException('Invoice not found');
    if (Date.now() - invoice.paidAt.getTime() > REFUND_WINDOW_MS) {
      throw new BadRequestException('Refunds are possible within 14 days');
    }

    const result = await this.invoices
      .createQueryBuilder()
      .update(Invoice)
      .set({ status: 'refunding' })
      .where('id = :id AND status = :current', { id: invoiceId, current: 'paid' })
      .execute();
    if (result.affected !== 1) throw new ConflictException('Invoice cannot be refunded');

    try {
      await this.payments.refund(invoice.paymentIntentId, invoice.amountCents);
    } catch (err) {
      await this.invoices.update({ id: invoiceId }, { status: 'paid' });
      throw err;
    }
    await this.invoices.update({ id: invoiceId }, { status: 'refunded', refundedAt: new Date() });
  }
}
""",
        "services/billing/src/migrations/1714550400000-Init.ts": r"""import { MigrationInterface, QueryRunner } from 'typeorm';

export class Init1714550400000 implements MigrationInterface {
  name = 'Init1714550400000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
      CREATE TABLE "accounts" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "user_id" uuid NOT NULL UNIQUE,
        "credit_balance" integer NOT NULL DEFAULT 0
      )`);
    await queryRunner.query(`
      CREATE TABLE "subscriptions" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "user_id" uuid NOT NULL,
        "kind" varchar(16) NOT NULL,
        "plan" varchar(16) NOT NULL,
        "status" varchar(16) NOT NULL,
        "ends_at" timestamptz NOT NULL,
        "created_at" timestamptz NOT NULL DEFAULT now()
      )`);
    await queryRunner.query(`CREATE INDEX "ix_subscriptions_user_kind" ON "subscriptions" ("user_id", "kind")`);
    await queryRunner.query(`
      CREATE TABLE "workspaces" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "owner_id" uuid NOT NULL,
        "name" varchar(80) NOT NULL,
        "seat_limit" integer NOT NULL DEFAULT 3
      )`);
    await queryRunner.query(`
      CREATE TABLE "invitations" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "workspace_id" uuid NOT NULL REFERENCES "workspaces" ("id"),
        "email" varchar(190) NOT NULL,
        "token" varchar(64) NOT NULL,
        "status" varchar(16) NOT NULL DEFAULT 'pending',
        "created_at" timestamptz NOT NULL DEFAULT now()
      )`);
    await queryRunner.query(`CREATE INDEX "ix_invitations_workspace" ON "invitations" ("workspace_id", "status")`);
    await queryRunner.query(`
      CREATE TABLE "referrals" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "referrer_id" uuid NOT NULL,
        "friend_id" uuid NOT NULL UNIQUE,
        "qualified_at" timestamptz,
        "claimed_at" timestamptz
      )`);
    await queryRunner.query(`CREATE INDEX "ix_referrals_referrer" ON "referrals" ("referrer_id")`);
    await queryRunner.query(`
      CREATE TABLE "partners" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "user_id" uuid NOT NULL UNIQUE,
        "earnings_cents" integer NOT NULL DEFAULT 0,
        "version" integer NOT NULL,
        "updated_at" timestamptz NOT NULL DEFAULT now()
      )`);
    await queryRunner.query(`
      CREATE TABLE "payouts" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "partner_id" uuid NOT NULL REFERENCES "partners" ("id"),
        "amount_cents" integer NOT NULL,
        "status" varchar(16) NOT NULL DEFAULT 'queued',
        "created_at" timestamptz NOT NULL DEFAULT now()
      )`);
    await queryRunner.query(`
      CREATE TABLE "invoices" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "user_id" uuid NOT NULL,
        "amount_cents" integer NOT NULL,
        "status" varchar(16) NOT NULL DEFAULT 'open',
        "payment_intent_id" varchar(64),
        "paid_at" timestamptz,
        "refunded_at" timestamptz
      )`);
    await queryRunner.query(`CREATE INDEX "ix_invoices_user" ON "invoices" ("user_id")`);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    for (const table of ['invoices', 'payouts', 'partners', 'referrals', 'invitations', 'workspaces', 'subscriptions', 'accounts']) {
      await queryRunner.query(`DROP TABLE "${table}"`);
    }
  }
}
""",
    },
    "r9_jpa": {
        "settings.gradle": "rootProject.name = 'bidhall'\n",
        "build.gradle": r"""plugins {
    id 'java'
    id 'org.springframework.boot' version '3.2.5'
    id 'io.spring.dependency-management' version '1.1.4'
}

group = 'com.bidhall'
version = '1.8.0'

java {
    sourceCompatibility = JavaVersion.VERSION_17
}

repositories {
    mavenCentral()
}

dependencies {
    implementation 'org.springframework.boot:spring-boot-starter-web'
    implementation 'org.springframework.boot:spring-boot-starter-data-jpa'
    implementation 'org.springframework.boot:spring-boot-starter-validation'
    implementation 'org.springframework.boot:spring-boot-starter-oauth2-resource-server'
    implementation 'org.flywaydb:flyway-core'
    compileOnly 'org.projectlombok:lombok'
    annotationProcessor 'org.projectlombok:lombok'
    runtimeOnly 'org.postgresql:postgresql'
    testImplementation 'org.springframework.boot:spring-boot-starter-test'
}

tasks.named('test') {
    useJUnitPlatform()
}
""",
        "src/main/resources/application.yml": r"""spring:
  datasource:
    url: ${DB_URL:jdbc:postgresql://localhost:5432/bidhall}
    username: ${DB_USER:bidhall}
    password: ${DB_PASSWORD:}
  jpa:
    open-in-view: false
    hibernate:
      ddl-auto: validate
  security:
    oauth2:
      resourceserver:
        jwt:
          jwk-set-uri: ${JWKS_URI}
""",
        "src/main/resources/db/migration/V1__init.sql": r"""CREATE TABLE members (
    id            BIGSERIAL PRIMARY KEY,
    email         VARCHAR(190) NOT NULL UNIQUE,
    nickname      VARCHAR(30)  NOT NULL UNIQUE,
    bio           VARCHAR(500),
    referral_code VARCHAR(12)  NOT NULL UNIQUE,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE TABLE wallets (
    id        BIGSERIAL PRIMARY KEY,
    member_id BIGINT         NOT NULL UNIQUE REFERENCES members (id),
    balance   NUMERIC(19, 2) NOT NULL DEFAULT 0
);

CREATE TABLE wallet_entries (
    id         BIGSERIAL PRIMARY KEY,
    wallet_id  BIGINT         NOT NULL REFERENCES wallets (id),
    amount     NUMERIC(19, 2) NOT NULL,
    memo       VARCHAR(60)    NOT NULL,
    created_at TIMESTAMPTZ    NOT NULL DEFAULT now()
);
CREATE INDEX ix_wallet_entries_wallet ON wallet_entries (wallet_id, created_at);

CREATE TABLE withdrawals (
    id              BIGSERIAL PRIMARY KEY,
    member_id       BIGINT         NOT NULL REFERENCES members (id),
    amount          NUMERIC(19, 2) NOT NULL,
    fee             NUMERIC(19, 2) NOT NULL,
    bank_account_id VARCHAR(40)    NOT NULL,
    status          VARCHAR(16)    NOT NULL,
    requested_at    TIMESTAMPTZ    NOT NULL
);
CREATE INDEX ix_withdrawals_member ON withdrawals (member_id);

CREATE TABLE referrals (
    id         BIGSERIAL PRIMARY KEY,
    inviter_id BIGINT      NOT NULL REFERENCES members (id),
    invitee_id BIGINT      NOT NULL REFERENCES members (id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_referrals_inviter ON referrals (inviter_id);
CREATE INDEX ix_referrals_invitee ON referrals (invitee_id);

CREATE TABLE auctions (
    id            BIGSERIAL PRIMARY KEY,
    seller_id     BIGINT         NOT NULL REFERENCES members (id),
    title         VARCHAR(120)   NOT NULL,
    current_price NUMERIC(19, 2) NOT NULL,
    bid_step      NUMERIC(19, 2) NOT NULL,
    leader_id     BIGINT REFERENCES members (id),
    ends_at       TIMESTAMPTZ    NOT NULL,
    version       BIGINT         NOT NULL DEFAULT 0
);

CREATE TABLE bids (
    id         BIGSERIAL PRIMARY KEY,
    auction_id BIGINT         NOT NULL REFERENCES auctions (id),
    bidder_id  BIGINT         NOT NULL REFERENCES members (id),
    amount     NUMERIC(19, 2) NOT NULL,
    placed_at  TIMESTAMPTZ    NOT NULL
);
CREATE INDEX ix_bids_auction ON bids (auction_id, amount DESC);

CREATE TABLE purchases (
    id            BIGSERIAL PRIMARY KEY,
    auction_id    BIGINT         NOT NULL UNIQUE REFERENCES auctions (id),
    buyer_id      BIGINT         NOT NULL REFERENCES members (id),
    seller_id     BIGINT         NOT NULL REFERENCES members (id),
    price         NUMERIC(19, 2) NOT NULL,
    status        VARCHAR(16)    NOT NULL,
    paid_at       TIMESTAMPTZ,
    cancel_reason VARCHAR(200)
);
""",
        "src/main/java/com/bidhall/BidhallApplication.java": r"""package com.bidhall;

import java.time.Clock;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class BidhallApplication {

    public static void main(String[] args) {
        SpringApplication.run(BidhallApplication.class, args);
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }
}
""",
        "src/main/java/com/bidhall/config/SecurityConfig.java": r"""package com.bidhall.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain api(HttpSecurity http) throws Exception {
        return http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.GET, "/api/auctions/**").permitAll()
                        .anyRequest().authenticated())
                .oauth2ResourceServer(oauth -> oauth.jwt(Customizer.withDefaults()))
                .build();
    }
}
""",
        "src/main/java/com/bidhall/common/ErrorCode.java": r"""package com.bidhall.common;

import org.springframework.http.HttpStatus;

public enum ErrorCode {
    MEMBER_NOT_FOUND(HttpStatus.NOT_FOUND),
    WALLET_NOT_FOUND(HttpStatus.NOT_FOUND),
    AUCTION_NOT_FOUND(HttpStatus.NOT_FOUND),
    PURCHASE_NOT_FOUND(HttpStatus.NOT_FOUND),
    REFERRAL_CODE_NOT_FOUND(HttpStatus.NOT_FOUND),
    SAME_ACCOUNT(HttpStatus.BAD_REQUEST),
    OWN_AUCTION(HttpStatus.FORBIDDEN),
    AUCTION_CLOSED(HttpStatus.GONE),
    BID_TOO_LOW(HttpStatus.CONFLICT),
    NICKNAME_TAKEN(HttpStatus.CONFLICT),
    REFERRAL_ALREADY_USED(HttpStatus.CONFLICT),
    PURCHASE_STATE(HttpStatus.CONFLICT),
    INSUFFICIENT_BALANCE(HttpStatus.UNPROCESSABLE_ENTITY);

    private final HttpStatus status;

    ErrorCode(HttpStatus status) {
        this.status = status;
    }

    public HttpStatus status() {
        return status;
    }
}
""",
        "src/main/java/com/bidhall/common/BusinessException.java": r"""package com.bidhall.common;

public class BusinessException extends RuntimeException {

    private final ErrorCode code;

    public BusinessException(ErrorCode code) {
        super(code.name());
        this.code = code;
    }

    public ErrorCode code() {
        return code;
    }
}
""",
        "src/main/java/com/bidhall/common/ApiExceptionHandler.java": r"""package com.bidhall.common;

import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class ApiExceptionHandler {

    @ExceptionHandler(BusinessException.class)
    ResponseEntity<Map<String, String>> business(BusinessException e) {
        return ResponseEntity.status(e.code().status()).body(Map.of("error", e.code().name()));
    }

    @ExceptionHandler(ObjectOptimisticLockingFailureException.class)
    ResponseEntity<Map<String, String>> stale(ObjectOptimisticLockingFailureException e) {
        return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "PLEASE_RETRY"));
    }
}
""",
        "src/main/java/com/bidhall/member/Member.java": r"""package com.bidhall.member;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Entity
@Table(name = "members")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Member {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String email;

    @Setter
    @Column(nullable = false, unique = true, length = 30)
    private String nickname;

    @Setter
    @Column(length = 500)
    private String bio;

    @Column(name = "referral_code", nullable = false, unique = true, length = 12)
    private String referralCode;
}
""",
        "src/main/java/com/bidhall/member/MemberRepository.java": r"""package com.bidhall.member;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface MemberRepository extends JpaRepository<Member, Long> {

    Optional<Member> findByReferralCode(String referralCode);

    boolean existsByNickname(String nickname);
}
""",
        "src/main/java/com/bidhall/member/MemberService.java": r"""package com.bidhall.member;

import com.bidhall.common.BusinessException;
import com.bidhall.common.ErrorCode;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class MemberService {

    private final MemberRepository memberRepository;

    public MemberService(MemberRepository memberRepository) {
        this.memberRepository = memberRepository;
    }

    @Transactional
    public Member updateProfile(Long memberId, String nickname, String bio) { // CALM jpa_update_profile
        Member member = memberRepository.findById(memberId)
                .orElseThrow(() -> new BusinessException(ErrorCode.MEMBER_NOT_FOUND));
        if (nickname != null && !nickname.equals(member.getNickname())) {
            if (memberRepository.existsByNickname(nickname)) {
                throw new BusinessException(ErrorCode.NICKNAME_TAKEN);
            }
            member.setNickname(nickname);
        }
        member.setBio(bio == null ? null : bio.strip());
        return member;
    }
}
""",
        "src/main/java/com/bidhall/member/MemberController.java": r"""package com.bidhall.member;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/members")
public class MemberController {

    private final MemberService memberService;

    public MemberController(MemberService memberService) {
        this.memberService = memberService;
    }

    public record ProfileRequest(@Size(min = 2, max = 30) String nickname, @Size(max = 500) String bio) {
    }

    public record ProfileView(Long id, String nickname, String bio) {
    }

    @PatchMapping("/me")
    public ProfileView update(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody ProfileRequest request) {
        Member member = memberService.updateProfile(Long.valueOf(jwt.getSubject()), request.nickname(), request.bio());
        return new ProfileView(member.getId(), member.getNickname(), member.getBio());
    }
}
""",
        "src/main/java/com/bidhall/wallet/Wallet.java": r"""package com.bidhall.wallet;

import com.bidhall.common.BusinessException;
import com.bidhall.common.ErrorCode;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Entity
@Table(name = "wallets")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Wallet {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "member_id", nullable = false, unique = true)
    private Long memberId;

    @Setter
    @Column(nullable = false, precision = 19, scale = 2)
    private BigDecimal balance = BigDecimal.ZERO;

    public Wallet(Long memberId) {
        this.memberId = memberId;
    }

    public void deposit(BigDecimal amount) {
        balance = balance.add(amount);
    }

    public void withdraw(BigDecimal amount) {
        if (balance.compareTo(amount) < 0) {
            throw new BusinessException(ErrorCode.INSUFFICIENT_BALANCE);
        }
        balance = balance.subtract(amount);
    }
}
""",
        "src/main/java/com/bidhall/wallet/WalletRepository.java": r"""package com.bidhall.wallet;

import jakarta.persistence.LockModeType;
import java.math.BigDecimal;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface WalletRepository extends JpaRepository<Wallet, Long> {

    Optional<Wallet> findByMemberId(Long memberId);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select w from Wallet w where w.memberId = :memberId")
    Optional<Wallet> loadByMemberId(@Param("memberId") Long memberId);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select w from Wallet w where w.memberId in :memberIds order by w.id")
    List<Wallet> loadByMemberIds(@Param("memberIds") Collection<Long> memberIds);

    @Modifying
    @Query("update Wallet w set w.balance = w.balance + :amount where w.memberId = :memberId")
    int addBalance(@Param("memberId") Long memberId, @Param("amount") BigDecimal amount);
}
""",
        "src/main/java/com/bidhall/wallet/WalletEntry.java": r"""package com.bidhall.wallet;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Entity
@Table(name = "wallet_entries")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class WalletEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "wallet_id", nullable = false)
    private Long walletId;

    @Column(nullable = false, precision = 19, scale = 2)
    private BigDecimal amount;

    @Column(nullable = false, length = 60)
    private String memo;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    public WalletEntry(Long walletId, BigDecimal amount, String memo) {
        this.walletId = walletId;
        this.amount = amount;
        this.memo = memo;
    }
}
""",
        "src/main/java/com/bidhall/wallet/WalletEntryRepository.java": r"""package com.bidhall.wallet;

import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface WalletEntryRepository extends JpaRepository<WalletEntry, Long> {

    List<WalletEntry> findTop50ByWalletIdOrderByIdDesc(Long walletId);
}
""",
        "src/main/java/com/bidhall/wallet/Withdrawal.java": r"""package com.bidhall.wallet;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Entity
@Table(name = "withdrawals")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Withdrawal {

    public enum Status { REQUESTED, SENT, FAILED }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "member_id", nullable = false)
    private Long memberId;

    @Column(nullable = false, precision = 19, scale = 2)
    private BigDecimal amount;

    @Column(nullable = false, precision = 19, scale = 2)
    private BigDecimal fee;

    @Column(name = "bank_account_id", nullable = false, length = 40)
    private String bankAccountId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Status status = Status.REQUESTED;

    @Column(name = "requested_at", nullable = false)
    private Instant requestedAt = Instant.now();

    public Withdrawal(Long memberId, BigDecimal amount, BigDecimal fee, String bankAccountId) {
        this.memberId = memberId;
        this.amount = amount;
        this.fee = fee;
        this.bankAccountId = bankAccountId;
    }
}
""",
        "src/main/java/com/bidhall/wallet/WithdrawalRepository.java": r"""package com.bidhall.wallet;

import org.springframework.data.jpa.repository.JpaRepository;

public interface WithdrawalRepository extends JpaRepository<Withdrawal, Long> {
}
""",
        "src/main/java/com/bidhall/wallet/WalletService.java": r"""package com.bidhall.wallet;

import com.bidhall.common.BusinessException;
import com.bidhall.common.ErrorCode;
import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class WalletService {

    private final WalletRepository walletRepository;
    private final WalletEntryRepository walletEntryRepository;

    public WalletService(WalletRepository walletRepository, WalletEntryRepository walletEntryRepository) {
        this.walletRepository = walletRepository;
        this.walletEntryRepository = walletEntryRepository;
    }

    @Transactional(readOnly = true)
    public List<WalletEntry> history(Long memberId) {
        Wallet wallet = walletRepository.findByMemberId(memberId)
                .orElseThrow(() -> new BusinessException(ErrorCode.WALLET_NOT_FOUND));
        return walletEntryRepository.findTop50ByWalletIdOrderByIdDesc(wallet.getId());
    }

    @Transactional
    public void transfer(Long senderId, Long recipientId, BigDecimal amount) { // CALM jpa_transfer
        if (senderId.equals(recipientId)) {
            throw new BusinessException(ErrorCode.SAME_ACCOUNT);
        }
        Map<Long, Wallet> wallets = walletRepository.loadByMemberIds(List.of(senderId, recipientId)).stream()
                .collect(Collectors.toMap(Wallet::getMemberId, Function.identity()));
        Wallet from = wallets.get(senderId);
        Wallet to = wallets.get(recipientId);
        if (from == null || to == null) {
            throw new BusinessException(ErrorCode.WALLET_NOT_FOUND);
        }

        from.withdraw(amount);
        to.deposit(amount);
        walletEntryRepository.save(new WalletEntry(from.getId(), amount.negate(), "transfer to " + recipientId));
        walletEntryRepository.save(new WalletEntry(to.getId(), amount, "transfer from " + senderId));
    }
}
""",
        "src/main/java/com/bidhall/wallet/WithdrawalService.java": r"""package com.bidhall.wallet;

import com.bidhall.common.BusinessException;
import com.bidhall.common.ErrorCode;
import java.math.BigDecimal;
import java.math.RoundingMode;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class WithdrawalService {

    private static final BigDecimal FEE_RATE = new BigDecimal("0.005");

    private final WalletRepository walletRepository;
    private final WithdrawalRepository withdrawalRepository;

    public WithdrawalService(WalletRepository walletRepository, WithdrawalRepository withdrawalRepository) {
        this.walletRepository = walletRepository;
        this.withdrawalRepository = withdrawalRepository;
    }

    @Transactional
    public synchronized Withdrawal request(Long memberId, BigDecimal amount, String bankAccountId) { // RACE jpa_withdraw_request
        Wallet wallet = walletRepository.findByMemberId(memberId)
                .orElseThrow(() -> new BusinessException(ErrorCode.WALLET_NOT_FOUND));
        BigDecimal fee = amount.multiply(FEE_RATE).setScale(2, RoundingMode.UP);
        BigDecimal total = amount.add(fee);
        if (wallet.getBalance().compareTo(total) < 0) {
            throw new BusinessException(ErrorCode.INSUFFICIENT_BALANCE);
        }
        wallet.setBalance(wallet.getBalance().subtract(total));
        return withdrawalRepository.save(new Withdrawal(memberId, amount, fee, bankAccountId));
    }
}
""",
        "src/main/java/com/bidhall/wallet/WalletController.java": r"""package com.bidhall.wallet;

import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.math.BigDecimal;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/wallet")
public class WalletController {

    private final WalletService walletService;
    private final WithdrawalService withdrawalService;

    public WalletController(WalletService walletService, WithdrawalService withdrawalService) {
        this.walletService = walletService;
        this.withdrawalService = withdrawalService;
    }

    public record TransferRequest(@NotNull Long recipientId, @NotNull @DecimalMin("0.01") BigDecimal amount) {
    }

    public record WithdrawalRequest(@NotNull @DecimalMin("10.00") BigDecimal amount, @NotBlank String bankAccountId) {
    }

    @GetMapping("/entries")
    public List<WalletEntry> entries(@AuthenticationPrincipal Jwt jwt) {
        return walletService.history(Long.valueOf(jwt.getSubject()));
    }

    @PostMapping("/transfers")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void transfer(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody TransferRequest request) {
        walletService.transfer(Long.valueOf(jwt.getSubject()), request.recipientId(), request.amount());
    }

    @PostMapping("/withdrawals")
    @ResponseStatus(HttpStatus.CREATED)
    public Withdrawal withdraw(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody WithdrawalRequest request) {
        return withdrawalService.request(Long.valueOf(jwt.getSubject()), request.amount(), request.bankAccountId());
    }
}
""",
        "src/main/java/com/bidhall/auction/Auction.java": r"""package com.bidhall.auction;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.math.BigDecimal;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Entity
@Table(name = "auctions")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Auction {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "seller_id", nullable = false)
    private Long sellerId;

    @Column(nullable = false, length = 120)
    private String title;

    @Column(name = "current_price", nullable = false, precision = 19, scale = 2)
    private BigDecimal currentPrice;

    @Column(name = "bid_step", nullable = false, precision = 19, scale = 2)
    private BigDecimal bidStep;

    @Column(name = "leader_id")
    private Long leaderId;

    @Column(name = "ends_at", nullable = false)
    private Instant endsAt;

    @Version
    private long version;

    public BigDecimal minimumBid() {
        return leaderId == null ? currentPrice : currentPrice.add(bidStep);
    }

    public void raise(Long bidderId, BigDecimal amount) {
        this.leaderId = bidderId;
        this.currentPrice = amount;
    }
}
""",
        "src/main/java/com/bidhall/auction/Bid.java": r"""package com.bidhall.auction;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Entity
@Table(name = "bids")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Bid {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "auction_id", nullable = false)
    private Long auctionId;

    @Column(name = "bidder_id", nullable = false)
    private Long bidderId;

    @Column(nullable = false, precision = 19, scale = 2)
    private BigDecimal amount;

    @Column(name = "placed_at", nullable = false)
    private Instant placedAt;

    public Bid(Long auctionId, Long bidderId, BigDecimal amount, Instant placedAt) {
        this.auctionId = auctionId;
        this.bidderId = bidderId;
        this.amount = amount;
        this.placedAt = placedAt;
    }
}
""",
        "src/main/java/com/bidhall/auction/AuctionRepository.java": r"""package com.bidhall.auction;

import java.time.Instant;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AuctionRepository extends JpaRepository<Auction, Long> {

    List<Auction> findTop100ByEndsAtAfterOrderByEndsAtAsc(Instant now);
}
""",
        "src/main/java/com/bidhall/auction/BidRepository.java": r"""package com.bidhall.auction;

import org.springframework.data.jpa.repository.JpaRepository;

public interface BidRepository extends JpaRepository<Bid, Long> {
}
""",
        "src/main/java/com/bidhall/auction/AuctionService.java": r"""package com.bidhall.auction;

import com.bidhall.common.BusinessException;
import com.bidhall.common.ErrorCode;
import java.math.BigDecimal;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuctionService {

    private final AuctionRepository auctionRepository;
    private final BidRepository bidRepository;
    private final Clock clock;

    public AuctionService(AuctionRepository auctionRepository, BidRepository bidRepository, Clock clock) {
        this.auctionRepository = auctionRepository;
        this.bidRepository = bidRepository;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<Auction> open() {
        return auctionRepository.findTop100ByEndsAtAfterOrderByEndsAtAsc(clock.instant());
    }

    @Transactional
    public Bid placeBid(Long auctionId, Long bidderId, BigDecimal amount) { // CALM jpa_place_bid
        Auction auction = auctionRepository.findById(auctionId)
                .orElseThrow(() -> new BusinessException(ErrorCode.AUCTION_NOT_FOUND));
        Instant now = clock.instant();
        if (!now.isBefore(auction.getEndsAt())) {
            throw new BusinessException(ErrorCode.AUCTION_CLOSED);
        }
        if (auction.getSellerId().equals(bidderId)) {
            throw new BusinessException(ErrorCode.OWN_AUCTION);
        }
        if (amount.compareTo(auction.minimumBid()) < 0) {
            throw new BusinessException(ErrorCode.BID_TOO_LOW);
        }
        auction.raise(bidderId, amount);
        return bidRepository.save(new Bid(auctionId, bidderId, amount, now));
    }
}
""",
        "src/main/java/com/bidhall/auction/AuctionController.java": r"""package com.bidhall.auction;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import java.math.BigDecimal;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auctions")
public class AuctionController {

    private final AuctionService auctionService;

    public AuctionController(AuctionService auctionService) {
        this.auctionService = auctionService;
    }

    public record BidRequest(@NotNull @Positive BigDecimal amount) {
    }

    @GetMapping
    public List<Auction> open() {
        return auctionService.open();
    }

    @PostMapping("/{auctionId}/bids")
    @ResponseStatus(HttpStatus.CREATED)
    public Bid bid(@PathVariable Long auctionId, @AuthenticationPrincipal Jwt jwt, @Valid @RequestBody BidRequest request) {
        return auctionService.placeBid(auctionId, Long.valueOf(jwt.getSubject()), request.amount());
    }
}
""",
        "src/main/java/com/bidhall/purchase/PurchaseStatus.java": r"""package com.bidhall.purchase;

public enum PurchaseStatus {
    AWAITING_PAYMENT,
    PAID,
    SHIPPED,
    COMPLETED,
    CANCELLED
}
""",
        "src/main/java/com/bidhall/purchase/Purchase.java": r"""package com.bidhall.purchase;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Entity
@Table(name = "purchases")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Purchase {

    private static final Duration CANCEL_WINDOW = Duration.ofDays(2);

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "auction_id", nullable = false, unique = true)
    private Long auctionId;

    @Column(name = "buyer_id", nullable = false)
    private Long buyerId;

    @Column(name = "seller_id", nullable = false)
    private Long sellerId;

    @Column(nullable = false, precision = 19, scale = 2)
    private BigDecimal price;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private PurchaseStatus status;

    @Column(name = "paid_at")
    private Instant paidAt;

    @Column(name = "cancel_reason", length = 200)
    private String cancelReason;

    public boolean isCancellable(Instant now) {
        return status == PurchaseStatus.PAID && paidAt.plus(CANCEL_WINDOW).isAfter(now);
    }

    public void cancel(String reason) {
        this.status = PurchaseStatus.CANCELLED;
        this.cancelReason = reason;
    }
}
""",
        "src/main/java/com/bidhall/purchase/PurchaseRepository.java": r"""package com.bidhall.purchase;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface PurchaseRepository extends JpaRepository<Purchase, Long> {

    Optional<Purchase> findByIdAndBuyerId(Long id, Long buyerId);

    @Modifying(clearAutomatically = true)
    @Query("update Purchase p set p.status = :next where p.id = :id and p.buyerId = :buyerId and p.status = :current")
    int changeStatus(@Param("id") Long id, @Param("buyerId") Long buyerId,
                     @Param("current") PurchaseStatus current, @Param("next") PurchaseStatus next);
}
""",
        "src/main/java/com/bidhall/purchase/PurchaseService.java": r"""package com.bidhall.purchase;

import com.bidhall.common.BusinessException;
import com.bidhall.common.ErrorCode;
import com.bidhall.wallet.Wallet;
import com.bidhall.wallet.WalletEntry;
import com.bidhall.wallet.WalletEntryRepository;
import com.bidhall.wallet.WalletRepository;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Clock;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class PurchaseService {

    private static final BigDecimal COMMISSION_RATE = new BigDecimal("0.08");

    private final PurchaseRepository purchaseRepository;
    private final WalletRepository walletRepository;
    private final WalletEntryRepository walletEntryRepository;
    private final Clock clock;

    public PurchaseService(PurchaseRepository purchaseRepository, WalletRepository walletRepository,
                           WalletEntryRepository walletEntryRepository, Clock clock) {
        this.purchaseRepository = purchaseRepository;
        this.walletRepository = walletRepository;
        this.walletEntryRepository = walletEntryRepository;
        this.clock = clock;
    }

    // The buyer confirms the parcel, then the seller gets the money minus our commission.
    @Transactional
    public Purchase confirmReceipt(Long purchaseId, Long buyerId) { // CALM jpa_confirm_receipt
        int changed = purchaseRepository.changeStatus(purchaseId, buyerId, PurchaseStatus.SHIPPED, PurchaseStatus.COMPLETED);
        if (changed == 0) {
            throw new BusinessException(ErrorCode.PURCHASE_STATE);
        }
        Purchase purchase = purchaseRepository.findById(purchaseId)
                .orElseThrow(() -> new BusinessException(ErrorCode.PURCHASE_NOT_FOUND));
        BigDecimal commission = purchase.getPrice().multiply(COMMISSION_RATE).setScale(2, RoundingMode.HALF_UP);
        walletRepository.addBalance(purchase.getSellerId(), purchase.getPrice().subtract(commission));
        return purchase;
    }

    @Transactional
    public Purchase cancel(Long purchaseId, Long buyerId, String reason) { // RACE jpa_cancel_purchase
        Purchase purchase = purchaseRepository.findByIdAndBuyerId(purchaseId, buyerId)
                .orElseThrow(() -> new BusinessException(ErrorCode.PURCHASE_NOT_FOUND));
        if (!purchase.isCancellable(clock.instant())) {
            throw new BusinessException(ErrorCode.PURCHASE_STATE);
        }

        Wallet wallet = walletRepository.loadByMemberId(buyerId)
                .orElseThrow(() -> new BusinessException(ErrorCode.WALLET_NOT_FOUND));
        wallet.deposit(purchase.getPrice());
        walletEntryRepository.save(new WalletEntry(wallet.getId(), purchase.getPrice(), "purchase " + purchaseId + " cancelled"));
        purchase.cancel(reason);
        return purchase;
    }
}
""",
        "src/main/java/com/bidhall/purchase/PurchaseController.java": r"""package com.bidhall.purchase;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/purchases/{purchaseId}")
public class PurchaseController {

    private final PurchaseService purchaseService;

    public PurchaseController(PurchaseService purchaseService) {
        this.purchaseService = purchaseService;
    }

    public record CancelRequest(@Size(max = 200) String reason) {
    }

    @PostMapping("/receipt")
    public Purchase confirmReceipt(@PathVariable Long purchaseId, @AuthenticationPrincipal Jwt jwt) {
        return purchaseService.confirmReceipt(purchaseId, Long.valueOf(jwt.getSubject()));
    }

    @PostMapping("/cancellation")
    public Purchase cancel(@PathVariable Long purchaseId, @AuthenticationPrincipal Jwt jwt,
                           @Valid @RequestBody CancelRequest request) {
        return purchaseService.cancel(purchaseId, Long.valueOf(jwt.getSubject()), request.reason());
    }
}
""",
        "src/main/java/com/bidhall/referral/Referral.java": r"""package com.bidhall.referral;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Entity
@Table(name = "referrals", indexes = {
        @Index(name = "ix_referrals_inviter", columnList = "inviter_id"),
        @Index(name = "ix_referrals_invitee", columnList = "invitee_id")
})
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Referral {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "inviter_id", nullable = false)
    private Long inviterId;

    @Column(name = "invitee_id", nullable = false)
    private Long inviteeId;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    public Referral(Long inviterId, Long inviteeId) {
        this.inviterId = inviterId;
        this.inviteeId = inviteeId;
    }
}
""",
        "src/main/java/com/bidhall/referral/ReferralRepository.java": r"""package com.bidhall.referral;

import org.springframework.data.jpa.repository.JpaRepository;

public interface ReferralRepository extends JpaRepository<Referral, Long> {

    boolean existsByInviteeId(Long inviteeId);
}
""",
        "src/main/java/com/bidhall/referral/ReferralService.java": r"""package com.bidhall.referral;

import com.bidhall.common.BusinessException;
import com.bidhall.common.ErrorCode;
import com.bidhall.member.Member;
import com.bidhall.member.MemberRepository;
import com.bidhall.wallet.WalletRepository;
import java.math.BigDecimal;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ReferralService {

    private static final BigDecimal INVITER_BONUS = new BigDecimal("10.00");
    private static final BigDecimal INVITEE_BONUS = new BigDecimal("5.00");

    private final MemberRepository memberRepository;
    private final ReferralRepository referralRepository;
    private final WalletRepository walletRepository;

    public ReferralService(MemberRepository memberRepository, ReferralRepository referralRepository,
                           WalletRepository walletRepository) {
        this.memberRepository = memberRepository;
        this.referralRepository = referralRepository;
        this.walletRepository = walletRepository;
    }

    @Transactional
    public BigDecimal enterCode(Long memberId, String code) { // RACE jpa_referral_code
        Member inviter = memberRepository.findByReferralCode(code)
                .orElseThrow(() -> new BusinessException(ErrorCode.REFERRAL_CODE_NOT_FOUND));
        if (inviter.getId().equals(memberId)) {
            throw new BusinessException(ErrorCode.SAME_ACCOUNT);
        }
        if (referralRepository.existsByInviteeId(memberId)) {
            throw new BusinessException(ErrorCode.REFERRAL_ALREADY_USED);
        }

        referralRepository.save(new Referral(inviter.getId(), memberId));
        walletRepository.addBalance(inviter.getId(), INVITER_BONUS);
        walletRepository.addBalance(memberId, INVITEE_BONUS);
        return INVITEE_BONUS;
    }
}
""",
        "src/main/java/com/bidhall/referral/ReferralController.java": r"""package com.bidhall.referral;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.math.BigDecimal;
import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/referrals")
public class ReferralController {

    private final ReferralService referralService;

    public ReferralController(ReferralService referralService) {
        this.referralService = referralService;
    }

    public record CodeRequest(@NotBlank String code) {
    }

    @PostMapping
    public Map<String, BigDecimal> enter(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody CodeRequest request) {
        return Map.of("bonus", referralService.enterCode(Long.valueOf(jwt.getSubject()), request.code().trim()));
    }
}
""",
    },
    "r9_mybatis": {
        "pom.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>

  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.2.5</version>
  </parent>

  <groupId>kr.co.dalmall</groupId>
  <artifactId>dalmall-front-api</artifactId>
  <version>3.11.0</version>

  <properties>
    <java.version>17</java.version>
  </properties>

  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-security</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-validation</artifactId>
    </dependency>
    <dependency>
      <groupId>org.mybatis.spring.boot</groupId>
      <artifactId>mybatis-spring-boot-starter</artifactId>
      <version>3.0.3</version>
    </dependency>
    <dependency>
      <groupId>com.mysql</groupId>
      <artifactId>mysql-connector-j</artifactId>
      <scope>runtime</scope>
    </dependency>
    <dependency>
      <groupId>org.projectlombok</groupId>
      <artifactId>lombok</artifactId>
      <optional>true</optional>
    </dependency>
  </dependencies>

  <build>
    <plugins>
      <plugin>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-maven-plugin</artifactId>
      </plugin>
    </plugins>
  </build>
</project>
""",
        "src/main/resources/application.properties": r"""spring.datasource.url=jdbc:mysql://${DB_HOST:localhost}:3306/dalmall?serverTimezone=Asia/Seoul
spring.datasource.username=${DB_USER:dalmall}
spring.datasource.password=${DB_PASSWORD:}
mybatis.mapper-locations=classpath:mapper/*.xml
mybatis.configuration.map-underscore-to-camel-case=true
""",
        "src/main/resources/schema.sql": r"""CREATE TABLE tb_member (
  member_no BIGINT       NOT NULL AUTO_INCREMENT COMMENT '회원번호',
  login_id  VARCHAR(50)  NOT NULL COMMENT '로그인 아이디',
  passwd    VARCHAR(100) NOT NULL COMMENT '비밀번호',
  role_cd   VARCHAR(10)  NOT NULL DEFAULT 'USER' COMMENT '권한',
  reg_dt    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (member_no),
  UNIQUE KEY ux_member_login (login_id)
) COMMENT '회원';

CREATE TABLE tb_member_point (
  member_no BIGINT   NOT NULL COMMENT '회원번호',
  point     INT      NOT NULL DEFAULT 0 COMMENT '보유 포인트',
  upd_dt    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (member_no)
) COMMENT '회원 포인트';

CREATE TABLE tb_point_hist (
  hist_no   BIGINT      NOT NULL AUTO_INCREMENT,
  member_no BIGINT      NOT NULL,
  amount    INT         NOT NULL,
  reason_cd VARCHAR(20) NOT NULL,
  reg_dt    DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (hist_no),
  KEY ix_point_hist_member (member_no, reg_dt)
) COMMENT '포인트 이력';

CREATE TABLE tb_attendance (
  attend_no  BIGINT   NOT NULL AUTO_INCREMENT,
  member_no  BIGINT   NOT NULL,
  attend_day DATE     NOT NULL COMMENT '출석일',
  streak     INT      NOT NULL DEFAULT 1 COMMENT '연속 출석 일수',
  reg_dt     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (attend_no),
  KEY ix_attendance_member (member_no, attend_day)
) COMMENT '출석';

CREATE TABLE tb_voucher (
  voucher_no BIGINT      NOT NULL AUTO_INCREMENT,
  member_no  BIGINT      NOT NULL,
  pin        CHAR(16)    NOT NULL,
  face_value INT         NOT NULL,
  reg_dt     DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (voucher_no),
  UNIQUE KEY ux_voucher_pin (pin)
) COMMENT '모바일 상품권';

CREATE TABLE tb_coupon (
  coupon_no  BIGINT      NOT NULL AUTO_INCREMENT,
  coupon_nm  VARCHAR(80) NOT NULL,
  disc_amt   INT         NOT NULL COMMENT '할인 금액',
  total_cnt  INT         NOT NULL COMMENT '발급 수량',
  issued_cnt INT         NOT NULL DEFAULT 0 COMMENT '발급된 수량',
  start_dt   DATETIME    NOT NULL,
  end_dt     DATETIME    NOT NULL,
  PRIMARY KEY (coupon_no)
) COMMENT '쿠폰';

CREATE TABLE tb_member_coupon (
  member_coupon_no BIGINT   NOT NULL AUTO_INCREMENT,
  coupon_no        BIGINT   NOT NULL,
  member_no        BIGINT   NOT NULL,
  use_yn           CHAR(1)  NOT NULL DEFAULT 'N',
  reg_dt           DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (member_coupon_no),
  UNIQUE KEY ux_member_coupon (coupon_no, member_no)
) COMMENT '회원 보유 쿠폰';

CREATE TABLE tb_product (
  product_no BIGINT       NOT NULL AUTO_INCREMENT,
  product_nm VARCHAR(200) NOT NULL,
  sale_price INT          NOT NULL,
  stock_qty  INT          NOT NULL DEFAULT 0,
  sale_yn    CHAR(1)      NOT NULL DEFAULT 'Y',
  PRIMARY KEY (product_no)
) COMMENT '상품';

CREATE TABLE tb_order (
  order_no   BIGINT   NOT NULL AUTO_INCREMENT,
  member_no  BIGINT   NOT NULL,
  product_no BIGINT   NOT NULL,
  qty        INT      NOT NULL,
  pay_amt    INT      NOT NULL,
  status_cd  CHAR(2)  NOT NULL DEFAULT '10' COMMENT '10 입금대기, 20 결제완료, 30 배송중, 90 취소',
  order_dt   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  cancel_dt  DATETIME NULL,
  PRIMARY KEY (order_no),
  KEY ix_order_member (member_no, order_dt)
) COMMENT '주문';
""",
        "src/main/resources/mapper/MemberMapper.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="kr.co.dalmall.member.MemberMapper">

  <select id="selectByLoginId" resultType="kr.co.dalmall.member.Member">
    SELECT member_no, login_id, passwd, role_cd
      FROM tb_member
     WHERE login_id = #{loginId}
  </select>

</mapper>
""",
        "src/main/resources/mapper/PointMapper.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="kr.co.dalmall.point.PointMapper">

  <select id="selectMemberPoint" resultType="kr.co.dalmall.point.MemberPoint">
    SELECT member_no, point, upd_dt
      FROM tb_member_point
     WHERE member_no = #{memberNo}
  </select>

  <update id="updateMemberPoint" parameterType="kr.co.dalmall.point.MemberPoint">
    UPDATE tb_member_point
       SET point  = #{point}
         , upd_dt = NOW()
     WHERE member_no = #{memberNo}
  </update>

  <insert id="addPoint">
    INSERT INTO tb_member_point (member_no, point, upd_dt)
    VALUES (#{memberNo}, #{amount}, NOW())
    ON DUPLICATE KEY UPDATE point = point + #{amount}, upd_dt = NOW()
  </insert>

  <insert id="insertHistory">
    INSERT INTO tb_point_hist (member_no, amount, reason_cd)
    VALUES (#{memberNo}, #{amount}, #{reasonCd})
  </insert>

  <insert id="insertVoucher" parameterType="kr.co.dalmall.point.Voucher" useGeneratedKeys="true" keyProperty="voucherNo">
    INSERT INTO tb_voucher (member_no, pin, face_value)
    VALUES (#{memberNo}, #{pin}, #{faceValue})
  </insert>

</mapper>
""",
        "src/main/resources/mapper/AttendanceMapper.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="kr.co.dalmall.attendance.AttendanceMapper">

  <select id="countByDay" resultType="int">
    SELECT COUNT(*)
      FROM tb_attendance
     WHERE member_no = #{memberNo}
       AND attend_day = #{day}
  </select>

  <select id="selectStreak" resultType="java.lang.Integer">
    SELECT MAX(streak)
      FROM tb_attendance
     WHERE member_no = #{memberNo}
       AND attend_day = #{day}
  </select>

  <insert id="insertAttendance">
    INSERT INTO tb_attendance (member_no, attend_day, streak)
    VALUES (#{memberNo}, #{day}, #{streak})
  </insert>

</mapper>
""",
        "src/main/resources/mapper/CouponMapper.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="kr.co.dalmall.coupon.CouponMapper">

  <select id="selectCoupon" resultType="kr.co.dalmall.coupon.Coupon">
    SELECT coupon_no, coupon_nm, disc_amt, total_cnt, issued_cnt, start_dt, end_dt
      FROM tb_coupon
     WHERE coupon_no = #{couponNo}
  </select>

  <select id="countMemberCoupon" resultType="int">
    SELECT COUNT(*)
      FROM tb_member_coupon
     WHERE coupon_no = #{couponNo}
       AND member_no = #{memberNo}
  </select>

  <update id="increaseIssuedCnt">
    UPDATE tb_coupon
       SET issued_cnt = issued_cnt + 1
     WHERE coupon_no = #{couponNo}
       AND issued_cnt &lt; total_cnt
  </update>

  <insert id="insertMemberCoupon">
    INSERT INTO tb_member_coupon (coupon_no, member_no)
    VALUES (#{couponNo}, #{memberNo})
  </insert>

</mapper>
""",
        "src/main/resources/mapper/ProductMapper.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="kr.co.dalmall.product.ProductMapper">

  <sql id="columns">
    product_no, product_nm, sale_price, stock_qty, sale_yn
  </sql>

  <select id="selectProduct" resultType="kr.co.dalmall.product.Product">
    SELECT <include refid="columns"/>
      FROM tb_product
     WHERE product_no = #{productNo}
  </select>

  <select id="selectProductForOrder" resultType="kr.co.dalmall.product.Product">
    SELECT <include refid="columns"/>
      FROM tb_product
     WHERE product_no = #{productNo}
       FOR UPDATE
  </select>

  <update id="updateStock">
    UPDATE tb_product
       SET stock_qty = #{stockQty}
     WHERE product_no = #{productNo}
  </update>

  <update id="restoreStock">
    UPDATE tb_product
       SET stock_qty = stock_qty + #{qty}
     WHERE product_no = #{productNo}
  </update>

</mapper>
""",
        "src/main/resources/mapper/OrderMapper.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="kr.co.dalmall.order.OrderMapper">

  <insert id="insertOrder" parameterType="kr.co.dalmall.order.Order" useGeneratedKeys="true" keyProperty="orderNo">
    INSERT INTO tb_order (member_no, product_no, qty, pay_amt, status_cd)
    VALUES (#{memberNo}, #{productNo}, #{qty}, #{payAmt}, #{statusCd})
  </insert>

  <select id="selectOrder" resultType="kr.co.dalmall.order.Order">
    SELECT order_no, member_no, product_no, qty, pay_amt, status_cd, order_dt
      FROM tb_order
     WHERE order_no = #{orderNo}
  </select>

  <update id="updateToCanceled">
    UPDATE tb_order
       SET status_cd = '90'
         , cancel_dt = NOW()
     WHERE order_no = #{orderNo}
       AND status_cd = '20'
  </update>

</mapper>
""",
        "src/main/java/kr/co/dalmall/DalmallApplication.java": r"""package kr.co.dalmall;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class DalmallApplication {

    public static void main(String[] args) {
        SpringApplication.run(DalmallApplication.class, args);
    }
}
""",
        "src/main/java/kr/co/dalmall/config/SecurityConfig.java": r"""package kr.co.dalmall.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;

@Configuration
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/admin/**").hasRole("ADMIN")
                .requestMatchers("/login", "/error").permitAll()
                .anyRequest().authenticated())
            .csrf(csrf -> csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()))
            .formLogin(Customizer.withDefaults());
        return http.build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
""",
        "src/main/java/kr/co/dalmall/common/BizException.java": r"""package kr.co.dalmall.common;

import lombok.Getter;

@Getter
public class BizException extends RuntimeException {

    private final String code;

    public BizException(String code, String message) {
        super(message);
        this.code = code;
    }
}
""",
        "src/main/java/kr/co/dalmall/common/BizExceptionAdvice.java": r"""package kr.co.dalmall.common;

import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class BizExceptionAdvice {

    @ExceptionHandler(BizException.class)
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public Map<String, String> handle(BizException e) {
        return Map.of("code", e.getCode(), "message", e.getMessage());
    }
}
""",
        "src/main/java/kr/co/dalmall/member/Member.java": r"""package kr.co.dalmall.member;

import lombok.Data;

@Data
public class Member {
    private long memberNo;
    private String loginId;
    private String passwd;
    private String roleCd;
}
""",
        "src/main/java/kr/co/dalmall/member/MemberMapper.java": r"""package kr.co.dalmall.member;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface MemberMapper {

    Member selectByLoginId(@Param("loginId") String loginId);
}
""",
        "src/main/java/kr/co/dalmall/member/LoginMember.java": r"""package kr.co.dalmall.member;

import java.util.List;
import lombok.Getter;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;

@Getter
public class LoginMember extends User {

    private final long memberNo;

    public LoginMember(Member member) {
        super(member.getLoginId(), member.getPasswd(), List.of(new SimpleGrantedAuthority("ROLE_" + member.getRoleCd())));
        this.memberNo = member.getMemberNo();
    }
}
""",
        "src/main/java/kr/co/dalmall/member/LoginMemberService.java": r"""package kr.co.dalmall.member;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class LoginMemberService implements UserDetailsService {

    private final MemberMapper memberMapper;

    @Override
    public UserDetails loadUserByUsername(String username) {
        Member member = memberMapper.selectByLoginId(username);
        if (member == null) {
            throw new UsernameNotFoundException(username);
        }
        return new LoginMember(member);
    }
}
""",
        "src/main/java/kr/co/dalmall/point/MemberPoint.java": r"""package kr.co.dalmall.point;

import java.time.LocalDateTime;
import lombok.Data;

@Data
public class MemberPoint {
    private long memberNo;
    private int point;
    private LocalDateTime updDt;
}
""",
        "src/main/java/kr/co/dalmall/point/Voucher.java": r"""package kr.co.dalmall.point;

import java.util.UUID;
import lombok.Data;

@Data
public class Voucher {
    private long voucherNo;
    private long memberNo;
    private String pin;
    private int faceValue;

    public static Voucher issue(long memberNo, int faceValue) {
        Voucher voucher = new Voucher();
        voucher.memberNo = memberNo;
        voucher.faceValue = faceValue;
        voucher.pin = UUID.randomUUID().toString().replace("-", "").substring(0, 16).toUpperCase();
        return voucher;
    }
}
""",
        "src/main/java/kr/co/dalmall/point/PointMapper.java": r"""package kr.co.dalmall.point;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface PointMapper {

    MemberPoint selectMemberPoint(@Param("memberNo") long memberNo);

    int updateMemberPoint(MemberPoint memberPoint);

    int addPoint(@Param("memberNo") long memberNo, @Param("amount") int amount);

    int insertHistory(@Param("memberNo") long memberNo, @Param("amount") int amount, @Param("reasonCd") String reasonCd);

    int insertVoucher(Voucher voucher);
}
""",
        "src/main/java/kr/co/dalmall/point/PointExchangeService.java": r"""package kr.co.dalmall.point;

import kr.co.dalmall.common.BizException;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class PointExchangeService {

    private final PointMapper pointMapper;

    // 포인트를 모바일 상품권으로 교환, 1포인트 = 1원
    @Transactional
    public Voucher exchange(long memberNo, int faceValue) { // RACE my_point_exchange
        MemberPoint memberPoint = pointMapper.selectMemberPoint(memberNo);
        int balance = memberPoint == null ? 0 : memberPoint.getPoint();
        if (balance < faceValue) {
            throw new BizException("POINT_LACK", "포인트가 부족합니다.");
        }

        memberPoint.setPoint(balance - faceValue);
        pointMapper.updateMemberPoint(memberPoint);
        pointMapper.insertHistory(memberNo, -faceValue, "VOUCHER");

        Voucher voucher = Voucher.issue(memberNo, faceValue);
        pointMapper.insertVoucher(voucher);
        return voucher;
    }
}
""",
        "src/main/java/kr/co/dalmall/point/PointController.java": r"""package kr.co.dalmall.point;

import java.util.Set;
import kr.co.dalmall.common.BizException;
import kr.co.dalmall.member.LoginMember;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/points")
@RequiredArgsConstructor
public class PointController {

    private static final Set<Integer> FACE_VALUES = Set.of(5000, 10000, 30000, 50000);

    private final PointMapper pointMapper;
    private final PointExchangeService pointExchangeService;

    @GetMapping
    public MemberPoint myPoint(@AuthenticationPrincipal LoginMember login) {
        return pointMapper.selectMemberPoint(login.getMemberNo());
    }

    @PostMapping("/vouchers")
    public Voucher exchange(@AuthenticationPrincipal LoginMember login, @RequestParam int faceValue) {
        if (!FACE_VALUES.contains(faceValue)) {
            throw new BizException("FACE_VALUE", "교환할 수 없는 금액입니다.");
        }
        return pointExchangeService.exchange(login.getMemberNo(), faceValue);
    }
}
""",
        "src/main/java/kr/co/dalmall/attendance/AttendanceMapper.java": r"""package kr.co.dalmall.attendance;

import java.time.LocalDate;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface AttendanceMapper {

    int countByDay(@Param("memberNo") long memberNo, @Param("day") LocalDate day);

    Integer selectStreak(@Param("memberNo") long memberNo, @Param("day") LocalDate day);

    int insertAttendance(@Param("memberNo") long memberNo, @Param("day") LocalDate day, @Param("streak") int streak);
}
""",
        "src/main/java/kr/co/dalmall/attendance/AttendanceResult.java": r"""package kr.co.dalmall.attendance;

public record AttendanceResult(boolean checked, int streak, int reward) {

    public static AttendanceResult alreadyChecked() {
        return new AttendanceResult(false, 0, 0);
    }

    public static AttendanceResult of(int streak, int reward) {
        return new AttendanceResult(true, streak, reward);
    }
}
""",
        "src/main/java/kr/co/dalmall/attendance/AttendanceService.java": r"""package kr.co.dalmall.attendance;

import java.time.LocalDate;
import java.time.ZoneId;
import kr.co.dalmall.point.PointMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class AttendanceService {

    private static final ZoneId KST = ZoneId.of("Asia/Seoul");
    private static final int DAILY_REWARD = 50;
    private static final int WEEKLY_REWARD = 500;

    private final AttendanceMapper attendanceMapper;
    private final PointMapper pointMapper;

    @Transactional
    public AttendanceResult checkIn(long memberNo) { // RACE my_attendance
        LocalDate today = LocalDate.now(KST);
        if (attendanceMapper.countByDay(memberNo, today) > 0) {
            return AttendanceResult.alreadyChecked();
        }

        Integer yesterday = attendanceMapper.selectStreak(memberNo, today.minusDays(1));
        int streak = yesterday == null ? 1 : yesterday + 1;
        // 7일 연속 출석이면 주간 보상
        int reward = streak % 7 == 0 ? WEEKLY_REWARD : DAILY_REWARD;

        attendanceMapper.insertAttendance(memberNo, today, streak);
        pointMapper.addPoint(memberNo, reward);
        pointMapper.insertHistory(memberNo, reward, "ATTEND");
        return AttendanceResult.of(streak, reward);
    }
}
""",
        "src/main/java/kr/co/dalmall/attendance/AttendanceController.java": r"""package kr.co.dalmall.attendance;

import kr.co.dalmall.member.LoginMember;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/attendance")
@RequiredArgsConstructor
public class AttendanceController {

    private final AttendanceService attendanceService;

    @PostMapping
    public AttendanceResult checkIn(@AuthenticationPrincipal LoginMember login) {
        return attendanceService.checkIn(login.getMemberNo());
    }
}
""",
        "src/main/java/kr/co/dalmall/coupon/Coupon.java": r"""package kr.co.dalmall.coupon;

import java.time.LocalDateTime;
import lombok.Data;

@Data
public class Coupon {
    private long couponNo;
    private String couponNm;
    private int discAmt;
    private int totalCnt;
    private int issuedCnt;
    private LocalDateTime startDt;
    private LocalDateTime endDt;

    public boolean isOpen(LocalDateTime now) {
        return !now.isBefore(startDt) && now.isBefore(endDt);
    }
}
""",
        "src/main/java/kr/co/dalmall/coupon/CouponMapper.java": r"""package kr.co.dalmall.coupon;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface CouponMapper {

    Coupon selectCoupon(@Param("couponNo") long couponNo);

    int countMemberCoupon(@Param("couponNo") long couponNo, @Param("memberNo") long memberNo);

    int increaseIssuedCnt(@Param("couponNo") long couponNo);

    int insertMemberCoupon(@Param("couponNo") long couponNo, @Param("memberNo") long memberNo);
}
""",
        "src/main/java/kr/co/dalmall/coupon/CouponService.java": r"""package kr.co.dalmall.coupon;

import java.time.LocalDateTime;
import kr.co.dalmall.common.BizException;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class CouponService {

    private final CouponMapper couponMapper;

    // 선착순 쿠폰 발급
    @Transactional
    public Coupon issue(long couponNo, long memberNo) { // CALM my_coupon_issue
        Coupon coupon = couponMapper.selectCoupon(couponNo);
        if (coupon == null || !coupon.isOpen(LocalDateTime.now())) {
            throw new BizException("COUPON_CLOSED", "발급 기간이 아닙니다.");
        }
        if (couponMapper.countMemberCoupon(couponNo, memberNo) > 0) {
            throw new BizException("COUPON_OWNED", "이미 받은 쿠폰입니다.");
        }
        if (couponMapper.increaseIssuedCnt(couponNo) != 1) {
            throw new BizException("COUPON_SOLD_OUT", "쿠폰이 모두 소진되었습니다.");
        }
        try {
            couponMapper.insertMemberCoupon(couponNo, memberNo);
        } catch (DuplicateKeyException e) {
            throw new BizException("COUPON_OWNED", "이미 받은 쿠폰입니다.");
        }
        return coupon;
    }
}
""",
        "src/main/java/kr/co/dalmall/coupon/CouponController.java": r"""package kr.co.dalmall.coupon;

import kr.co.dalmall.member.LoginMember;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/coupons")
@RequiredArgsConstructor
public class CouponController {

    private final CouponService couponService;

    @PostMapping("/{couponNo}/download")
    public Coupon download(@PathVariable long couponNo, @AuthenticationPrincipal LoginMember login) {
        return couponService.issue(couponNo, login.getMemberNo());
    }
}
""",
        "src/main/java/kr/co/dalmall/product/Product.java": r"""package kr.co.dalmall.product;

import lombok.Data;

@Data
public class Product {
    private long productNo;
    private String productNm;
    private int salePrice;
    private int stockQty;
    private String saleYn;
}
""",
        "src/main/java/kr/co/dalmall/product/ProductMapper.java": r"""package kr.co.dalmall.product;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface ProductMapper {

    Product selectProduct(@Param("productNo") long productNo);

    Product selectProductForOrder(@Param("productNo") long productNo);

    int updateStock(@Param("productNo") long productNo, @Param("stockQty") int stockQty);

    int restoreStock(@Param("productNo") long productNo, @Param("qty") int qty);
}
""",
        "src/main/java/kr/co/dalmall/order/Order.java": r"""package kr.co.dalmall.order;

import java.time.LocalDateTime;
import lombok.Data;

@Data
public class Order {
    public static final String WAITING = "10";
    public static final String PAID = "20";

    private long orderNo;
    private long memberNo;
    private long productNo;
    private int qty;
    private int payAmt;
    private String statusCd;
    private LocalDateTime orderDt;
}
""",
        "src/main/java/kr/co/dalmall/order/OrderMapper.java": r"""package kr.co.dalmall.order;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface OrderMapper {

    int insertOrder(Order order);

    Order selectOrder(@Param("orderNo") long orderNo);

    int updateToCanceled(@Param("orderNo") long orderNo);
}
""",
        "src/main/java/kr/co/dalmall/order/OrderService.java": r"""package kr.co.dalmall.order;

import kr.co.dalmall.common.BizException;
import kr.co.dalmall.point.PointMapper;
import kr.co.dalmall.product.Product;
import kr.co.dalmall.product.ProductMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class OrderService {

    private final OrderMapper orderMapper;
    private final ProductMapper productMapper;
    private final PointMapper pointMapper;

    @Transactional
    public long place(long memberNo, long productNo, int qty) { // CALM my_order_place
        Product product = productMapper.selectProductForOrder(productNo);
        if (product == null || !"Y".equals(product.getSaleYn())) {
            throw new BizException("NOT_ON_SALE", "판매 중인 상품이 아닙니다.");
        }
        int left = product.getStockQty() - qty;
        if (left < 0) {
            throw new BizException("OUT_OF_STOCK", "재고가 부족합니다.");
        }
        productMapper.updateStock(productNo, left);

        Order order = new Order();
        order.setMemberNo(memberNo);
        order.setProductNo(productNo);
        order.setQty(qty);
        order.setPayAmt(product.getSalePrice() * qty);
        order.setStatusCd(Order.WAITING);
        orderMapper.insertOrder(order);
        return order.getOrderNo();
    }

    // 배송 전 취소, 결제 금액은 포인트로 돌려준다
    @Transactional
    public void cancel(long memberNo, long orderNo) { // RACE my_order_cancel
        Order order = orderMapper.selectOrder(orderNo);
        if (order == null || order.getMemberNo() != memberNo) {
            throw new BizException("ORDER_NONE", "주문을 찾을 수 없습니다.");
        }
        if (!Order.PAID.equals(order.getStatusCd())) {
            throw new BizException("ORDER_STATUS", "취소할 수 없는 주문입니다.");
        }

        orderMapper.updateToCanceled(orderNo);
        productMapper.restoreStock(order.getProductNo(), order.getQty());
        pointMapper.addPoint(memberNo, order.getPayAmt());
        pointMapper.insertHistory(memberNo, order.getPayAmt(), "ORDER_CANCEL");
    }
}
""",
        "src/main/java/kr/co/dalmall/order/OrderController.java": r"""package kr.co.dalmall.order;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.Map;
import kr.co.dalmall.member.LoginMember;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/orders")
@RequiredArgsConstructor
public class OrderController {

    private final OrderService orderService;

    public record OrderRequest(@Min(1) long productNo, @Min(1) @Max(20) int qty) {
    }

    @PostMapping
    public Map<String, Long> place(@AuthenticationPrincipal LoginMember login, @Valid @RequestBody OrderRequest request) {
        return Map.of("orderNo", orderService.place(login.getMemberNo(), request.productNo(), request.qty()));
    }

    @PostMapping("/{orderNo}/cancel")
    public void cancel(@AuthenticationPrincipal LoginMember login, @PathVariable long orderNo) {
        orderService.cancel(login.getMemberNo(), orderNo);
    }
}
""",
        "src/main/java/kr/co/dalmall/admin/AdminPointService.java": r"""package kr.co.dalmall.admin;

import kr.co.dalmall.common.BizException;
import kr.co.dalmall.point.MemberPoint;
import kr.co.dalmall.point.PointMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class AdminPointService {

    private final PointMapper pointMapper;

    @Transactional
    public int adjust(long memberNo, int delta, String reasonCd) { // CALM my_admin_point_adjust
        MemberPoint memberPoint = pointMapper.selectMemberPoint(memberNo);
        if (memberPoint == null) {
            throw new BizException("MEMBER_NONE", "회원을 찾을 수 없습니다.");
        }
        int next = memberPoint.getPoint() + delta;
        if (next < 0) {
            throw new BizException("POINT_LACK", "보유 포인트보다 많이 차감할 수 없습니다.");
        }
        memberPoint.setPoint(next);
        pointMapper.updateMemberPoint(memberPoint);
        pointMapper.insertHistory(memberNo, delta, reasonCd);
        return next;
    }
}
""",
        "src/main/java/kr/co/dalmall/admin/AdminPointController.java": r"""package kr.co.dalmall.admin;

import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin/members/{memberNo}/points")
@RequiredArgsConstructor
public class AdminPointController {

    private final AdminPointService adminPointService;

    @PostMapping
    public Map<String, Integer> adjust(@PathVariable long memberNo, @RequestParam int delta, @RequestParam String reasonCd) {
        return Map.of("point", adminPointService.adjust(memberNo, delta, reasonCd));
    }
}
""",
    },
    "r9_django": {
        "requirements.txt": r"""Django==5.0.6
djangorestframework==3.15.1
djangorestframework-simplejwt==5.3.1
django-redis==5.4.0
psycopg[binary]==3.1.19
gunicorn==22.0.0
""",
        "manage.py": r"""#!/usr/bin/env python
import os
import sys


def main():
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "meetly.settings")
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()
""",
        "meetly/__init__.py": '',
        "meetly/settings.py": r"""import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost").split(",")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "accounts",
    "events",
    "polls",
    "rewards",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]

ROOT_URLCONF = "meetly.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ]
        },
    }
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("POSTGRES_DB", "meetly"),
        "USER": os.environ.get("POSTGRES_USER", "meetly"),
        "PASSWORD": os.environ.get("POSTGRES_PASSWORD", ""),
        "HOST": os.environ.get("POSTGRES_HOST", "127.0.0.1"),
        "CONN_MAX_AGE": 60,
    }
}

CACHES = {
    "default": {
        "BACKEND": "django_redis.cache.RedisCache",
        "LOCATION": os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/1"),
    }
}

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework_simplejwt.authentication.JWTAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 25,
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
STATIC_URL = "static/"
TIME_ZONE = "UTC"
USE_TZ = True
""",
        "meetly/urls.py": r"""from django.contrib import admin
from django.urls import include, path
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/token/", TokenObtainPairView.as_view()),
    path("api/token/refresh/", TokenRefreshView.as_view()),
    path("api/", include("events.urls")),
    path("api/polls/", include("polls.urls")),
    path("api/rewards/", include("rewards.urls")),
]
""",
        "accounts/__init__.py": '',
        "accounts/models.py": r"""from django.conf import settings
from django.db import models


class Profile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="profile")
    bio = models.CharField(max_length=280, blank=True)
    # credits are bought and pay for events, points come from surveys and promo codes
    credits = models.IntegerField(default=0)
    points = models.IntegerField(default=0)

    def __str__(self):
        return f"profile of {self.user_id}"
""",
        "accounts/migrations/__init__.py": '',
        "accounts/migrations/0001_initial.py": r"""import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = [migrations.swappable_dependency(settings.AUTH_USER_MODEL)]

    operations = [
        migrations.CreateModel(
            name="Profile",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("bio", models.CharField(blank=True, max_length=280)),
                ("credits", models.IntegerField(default=0)),
                ("points", models.IntegerField(default=0)),
                (
                    "user",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="profile",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
        ),
    ]
""",
        "events/__init__.py": '',
        "events/models.py": r"""from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone

CANCEL_NOTICE = timedelta(hours=24)


class Event(models.Model):
    organizer = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="organized_events")
    title = models.CharField(max_length=160)
    starts_at = models.DateTimeField()
    capacity = models.PositiveIntegerField()
    price_credits = models.PositiveIntegerField(default=0)
    is_published = models.BooleanField(default=False)

    @property
    def spots_left(self):
        return self.capacity - self.registrations.filter(status=Registration.Status.CONFIRMED).count()

    def __str__(self):
        return self.title


class Registration(models.Model):
    class Status(models.TextChoices):
        CONFIRMED = "confirmed"
        CANCELLED = "cancelled"
        ATTENDED = "attended"

    event = models.ForeignKey(Event, on_delete=models.CASCADE, related_name="registrations")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="registrations")
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.CONFIRMED)
    paid_credits = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["event", "user"],
                condition=models.Q(status="confirmed"),
                name="uniq_confirmed_registration",
            )
        ]

    def can_cancel(self):
        return self.status == self.Status.CONFIRMED and self.event.starts_at - timezone.now() > CANCEL_NOTICE


class Seat(models.Model):
    event = models.ForeignKey(Event, on_delete=models.CASCADE, related_name="seats")
    label = models.CharField(max_length=8)
    held_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    held_until = models.DateTimeField(null=True, blank=True)
    sold_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["event", "label"], name="uniq_event_seat")]

    def is_taken(self, now):
        if self.sold_at is not None:
            return True
        return self.held_by_id is not None and self.held_until > now
""",
        "events/migrations/__init__.py": '',
        "events/migrations/0001_initial.py": r"""import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = [migrations.swappable_dependency(settings.AUTH_USER_MODEL)]

    operations = [
        migrations.CreateModel(
            name="Event",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("title", models.CharField(max_length=160)),
                ("starts_at", models.DateTimeField()),
                ("capacity", models.PositiveIntegerField()),
                ("price_credits", models.PositiveIntegerField(default=0)),
                ("is_published", models.BooleanField(default=False)),
                (
                    "organizer",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="organized_events",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
        ),
        migrations.CreateModel(
            name="Registration",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                (
                    "status",
                    models.CharField(
                        choices=[("confirmed", "Confirmed"), ("cancelled", "Cancelled"), ("attended", "Attended")],
                        default="confirmed",
                        max_length=12,
                    ),
                ),
                ("paid_credits", models.PositiveIntegerField(default=0)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "event",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, related_name="registrations", to="events.event"
                    ),
                ),
                (
                    "user",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="registrations",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
        ),
        migrations.CreateModel(
            name="Seat",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("label", models.CharField(max_length=8)),
                ("held_until", models.DateTimeField(blank=True, null=True)),
                ("sold_at", models.DateTimeField(blank=True, null=True)),
                (
                    "event",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, related_name="seats", to="events.event"
                    ),
                ),
                (
                    "held_by",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
        ),
        migrations.AddConstraint(
            model_name="registration",
            constraint=models.UniqueConstraint(
                condition=models.Q(("status", "confirmed")),
                fields=("event", "user"),
                name="uniq_confirmed_registration",
            ),
        ),
        migrations.AddConstraint(
            model_name="seat",
            constraint=models.UniqueConstraint(fields=("event", "label"), name="uniq_event_seat"),
        ),
    ]
""",
        "events/serializers.py": r"""from rest_framework import serializers

from .models import Event, Registration, Seat


class EventSerializer(serializers.ModelSerializer):
    spots_left = serializers.IntegerField(read_only=True)

    class Meta:
        model = Event
        fields = ["id", "title", "starts_at", "capacity", "price_credits", "spots_left"]


class RegistrationSerializer(serializers.ModelSerializer):
    event_title = serializers.CharField(source="event.title", read_only=True)

    class Meta:
        model = Registration
        fields = ["id", "event", "event_title", "status", "paid_credits", "created_at"]


class SeatSerializer(serializers.ModelSerializer):
    class Meta:
        model = Seat
        fields = ["event", "label", "held_until"]
""",
        "events/services.py": r"""from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .models import Seat

HOLD_FOR = timedelta(minutes=10)


class SeatUnavailable(Exception):
    pass


def hold_seat(user, event_id, label):  # CALM dj_seat_hold
    now = timezone.now()
    with transaction.atomic():
        seat = Seat.objects.select_for_update().filter(event_id=event_id, label=label).first()
        if seat is None or seat.is_taken(now):
            raise SeatUnavailable(label)
        seat.held_by = user
        seat.held_until = now + HOLD_FOR
        seat.save(update_fields=["held_by", "held_until"])
    return seat
""",
        "events/views.py": r"""from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.db.models import F
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import APIException, ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.models import Profile

from .models import Event, Registration
from .serializers import EventSerializer, RegistrationSerializer, SeatSerializer
from .services import SeatUnavailable, hold_seat


class NotEnoughCredits(APIException):
    status_code = status.HTTP_402_PAYMENT_REQUIRED
    default_detail = "You do not have enough credits for this event."


class EventViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = Event.objects.filter(is_published=True).order_by("starts_at")
    serializer_class = EventSerializer
    permission_classes = [permissions.AllowAny]


class EventRegistrationView(APIView):
    @transaction.atomic
    def post(self, request, event_id):  # RACE dj_event_register
        event = get_object_or_404(Event, pk=event_id, is_published=True)
        if event.starts_at <= timezone.now():
            raise ValidationError("Registration is closed.")
        if event.spots_left <= 0:
            raise ValidationError("This event is full.")

        charged = Profile.objects.filter(user=request.user, credits__gte=event.price_credits).update(
            credits=F("credits") - event.price_credits
        )
        if not charged:
            raise NotEnoughCredits()
        try:
            registration = Registration.objects.create(
                event=event, user=request.user, paid_credits=event.price_credits
            )
        except IntegrityError as exc:
            raise ValidationError("You are already registered.") from exc
        return Response(RegistrationSerializer(registration).data, status=status.HTTP_201_CREATED)


class SeatHoldView(APIView):
    def post(self, request, event_id):
        try:
            seat = hold_seat(request.user, event_id, str(request.data.get("seat", "")))
        except SeatUnavailable:
            return Response({"detail": "This seat is not available."}, status=status.HTTP_409_CONFLICT)
        return Response(SeatSerializer(seat).data, status=status.HTTP_201_CREATED)


class RegistrationViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = RegistrationSerializer

    def get_queryset(self):
        return Registration.objects.filter(user=self.request.user).select_related("event").order_by("-id")

    @action(detail=True, methods=["post"])
    def cancel(self, request, pk=None):  # RACE dj_registration_cancel
        cache_key = f"cancel:{request.user.pk}:{request.headers.get('Idempotency-Key', pk)}"
        previous = cache.get(cache_key)
        if previous is not None:
            return Response(previous)

        registration = self.get_object()
        if not registration.can_cancel():
            raise ValidationError("This registration can no longer be cancelled.")
        registration.status = Registration.Status.CANCELLED
        registration.save(update_fields=["status"])
        Profile.objects.filter(user=request.user).update(credits=F("credits") + registration.paid_credits)

        body = self.get_serializer(registration).data
        cache.set(cache_key, body, timeout=24 * 60 * 60)
        return Response(body)
""",
        "events/urls.py": r"""from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("events", views.EventViewSet, basename="event")
router.register("registrations", views.RegistrationViewSet, basename="registration")

urlpatterns = [
    path("events/<int:event_id>/register/", views.EventRegistrationView.as_view()),
    path("events/<int:event_id>/seat-holds/", views.SeatHoldView.as_view()),
    path("", include(router.urls)),
]
""",
        "polls/__init__.py": '',
        "polls/models.py": r"""from django.conf import settings
from django.db import models


class Poll(models.Model):
    question = models.CharField(max_length=240)
    closes_at = models.DateTimeField()


class PollOption(models.Model):
    poll = models.ForeignKey(Poll, on_delete=models.CASCADE, related_name="options")
    text = models.CharField(max_length=120)


class PollVote(models.Model):
    poll = models.ForeignKey(Poll, on_delete=models.CASCADE, related_name="votes")
    option = models.ForeignKey(PollOption, on_delete=models.CASCADE, related_name="votes")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["poll", "user"], name="uniq_poll_user")]
""",
        "polls/migrations/__init__.py": '',
        "polls/migrations/0001_initial.py": r"""import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = [migrations.swappable_dependency(settings.AUTH_USER_MODEL)]

    operations = [
        migrations.CreateModel(
            name="Poll",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("question", models.CharField(max_length=240)),
                ("closes_at", models.DateTimeField()),
            ],
        ),
        migrations.CreateModel(
            name="PollOption",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("text", models.CharField(max_length=120)),
                (
                    "poll",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, related_name="options", to="polls.poll"
                    ),
                ),
            ],
        ),
        migrations.CreateModel(
            name="PollVote",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                (
                    "option",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, related_name="votes", to="polls.polloption"
                    ),
                ),
                (
                    "poll",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, related_name="votes", to="polls.poll"
                    ),
                ),
                (
                    "user",
                    models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to=settings.AUTH_USER_MODEL),
                ),
            ],
        ),
        migrations.AddConstraint(
            model_name="pollvote",
            constraint=models.UniqueConstraint(fields=("poll", "user"), name="uniq_poll_user"),
        ),
    ]
""",
        "polls/views.py": r"""from django.db.models import Count
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .models import Poll, PollOption, PollVote


@api_view(["GET"])
def results(request, poll_id):
    poll = get_object_or_404(Poll, pk=poll_id)
    options = poll.options.annotate(total=Count("votes")).order_by("-total")
    return Response({"question": poll.question, "options": list(options.values("id", "text", "total"))})


@api_view(["POST"])
def cast_vote(request, poll_id):  # CALM dj_poll_vote
    poll = get_object_or_404(Poll, pk=poll_id)
    if poll.closes_at <= timezone.now():
        return Response({"detail": "Voting has ended."}, status=status.HTTP_410_GONE)
    option = get_object_or_404(PollOption, pk=request.data.get("option"), poll=poll)

    vote = PollVote.objects.filter(poll=poll, user=request.user).first()
    if vote is None:
        PollVote.objects.create(poll=poll, user=request.user, option=option)
    elif vote.option_id != option.pk:
        vote.option = option
        vote.save(update_fields=["option"])
    return Response({"option": option.pk})
""",
        "polls/urls.py": r"""from django.urls import path

from . import views

urlpatterns = [
    path("<int:poll_id>/", views.results),
    path("<int:poll_id>/votes/", views.cast_vote),
]
""",
        "rewards/__init__.py": '',
        "rewards/models.py": r"""from django.conf import settings
from django.db import models


class Survey(models.Model):
    slug = models.SlugField(unique=True)
    title = models.CharField(max_length=160)
    questions = models.JSONField(default=list)
    reward_points = models.PositiveIntegerField(default=0)
    is_open = models.BooleanField(default=True)


class SurveyResponse(models.Model):
    survey = models.ForeignKey(Survey, on_delete=models.CASCADE, related_name="responses")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    answers = models.JSONField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["survey", "user"], name="uniq_survey_user")]


class PromoCode(models.Model):
    code = models.CharField(max_length=24, unique=True)
    points = models.PositiveIntegerField()
    remaining = models.IntegerField()
    ends_at = models.DateTimeField()


class PromoClaim(models.Model):
    promo = models.ForeignKey(PromoCode, on_delete=models.CASCADE, related_name="claims")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["promo", "user"], name="uniq_promo_user")]
""",
        "rewards/migrations/__init__.py": '',
        "rewards/migrations/0001_initial.py": r"""import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = [migrations.swappable_dependency(settings.AUTH_USER_MODEL)]

    operations = [
        migrations.CreateModel(
            name="Survey",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("slug", models.SlugField(unique=True)),
                ("title", models.CharField(max_length=160)),
                ("questions", models.JSONField(default=list)),
                ("reward_points", models.PositiveIntegerField(default=0)),
                ("is_open", models.BooleanField(default=True)),
            ],
        ),
        migrations.CreateModel(
            name="PromoCode",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("code", models.CharField(max_length=24, unique=True)),
                ("points", models.PositiveIntegerField()),
                ("remaining", models.IntegerField()),
                ("ends_at", models.DateTimeField()),
            ],
        ),
        migrations.CreateModel(
            name="SurveyResponse",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("answers", models.JSONField()),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "survey",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, related_name="responses", to="rewards.survey"
                    ),
                ),
                (
                    "user",
                    models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to=settings.AUTH_USER_MODEL),
                ),
            ],
        ),
        migrations.CreateModel(
            name="PromoClaim",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "promo",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, related_name="claims", to="rewards.promocode"
                    ),
                ),
                (
                    "user",
                    models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to=settings.AUTH_USER_MODEL),
                ),
            ],
        ),
        migrations.AddConstraint(
            model_name="surveyresponse",
            constraint=models.UniqueConstraint(fields=("survey", "user"), name="uniq_survey_user"),
        ),
        migrations.AddConstraint(
            model_name="promoclaim",
            constraint=models.UniqueConstraint(fields=("promo", "user"), name="uniq_promo_user"),
        ),
    ]
""",
        "rewards/serializers.py": r"""from rest_framework import serializers

from .models import SurveyResponse


class SurveyResponseSerializer(serializers.ModelSerializer):
    class Meta:
        model = SurveyResponse
        fields = ["id", "answers", "created_at"]
        read_only_fields = ["created_at"]

    def validate_answers(self, value):
        if not isinstance(value, dict) or not value:
            raise serializers.ValidationError("Answers are missing.")
        return value


class PromoClaimSerializer(serializers.Serializer):
    code = serializers.CharField(max_length=24)
""",
        "rewards/services.py": r"""from django.db import IntegrityError, transaction
from django.db.models import F
from django.utils import timezone

from accounts.models import Profile

from .models import PromoClaim, PromoCode


class PromoError(Exception):
    pass


@transaction.atomic
def claim_promo(user, code):  # CALM dj_promo_claim
    promo = PromoCode.objects.filter(code__iexact=code.strip(), ends_at__gt=timezone.now()).first()
    if promo is None:
        raise PromoError("This code is not valid.")

    if not PromoCode.objects.filter(pk=promo.pk, remaining__gt=0).update(remaining=F("remaining") - 1):
        raise PromoError("This code has run out.")
    try:
        PromoClaim.objects.create(promo=promo, user=user)
    except IntegrityError as exc:
        raise PromoError("You have already used this code.") from exc

    Profile.objects.filter(user=user).update(points=F("points") + promo.points)
    return promo.points
""",
        "rewards/views.py": r"""from django.db.models import F
from django.shortcuts import get_object_or_404
from rest_framework import generics
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.models import Profile

from .models import Survey, SurveyResponse
from .serializers import PromoClaimSerializer, SurveyResponseSerializer
from .services import PromoError, claim_promo


class SurveyResponseCreateView(generics.CreateAPIView):
    serializer_class = SurveyResponseSerializer

    def perform_create(self, serializer):  # RACE dj_survey_submit
        survey = get_object_or_404(Survey, slug=self.kwargs["slug"], is_open=True)
        user = self.request.user
        if SurveyResponse.objects.filter(survey=survey, user=user).exists():
            raise ValidationError("You have already answered this survey.")

        Profile.objects.filter(user=user).update(points=F("points") + survey.reward_points)
        serializer.save(survey=survey, user=user)


class PromoClaimView(APIView):
    def post(self, request):
        serializer = PromoClaimSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            points = claim_promo(request.user, serializer.validated_data["code"])
        except PromoError as exc:
            raise ValidationError(str(exc)) from exc
        return Response({"points": points})
""",
        "rewards/urls.py": r"""from django.urls import path

from . import views

urlpatterns = [
    path("surveys/<slug:slug>/responses/", views.SurveyResponseCreateView.as_view()),
    path("promo-claims/", views.PromoClaimView.as_view()),
]
""",
    },
    "r9_fastapi": {
        "requirements.txt": r"""fastapi==0.111.0
uvicorn[standard]==0.29.0
sqlalchemy[asyncio]==2.0.30
asyncpg==0.29.0
alembic==1.13.1
pydantic-settings==2.2.1
python-jose[cryptography]==3.3.0
httpx==0.27.0
redis==5.0.4
""",
        "app/__init__.py": '',
        "app/config.py": r"""from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env")

    database_url: str = "postgresql+asyncpg://harbor@localhost/coinharbor"
    redis_url: str = "redis://localhost:6379/0"
    jwt_secret: str
    chain_gateway_url: str = "http://chain-gateway:8080"
    quotes_url: str = "http://quotes:8080"


settings = Settings()
""",
        "app/db.py": r"""from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.config import settings

engine = create_async_engine(settings.database_url, pool_size=20, max_overflow=10)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


async def get_db() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session


Db = Annotated[AsyncSession, Depends(get_db)]
""",
        "app/models.py": r"""from datetime import datetime
from decimal import Decimal

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Numeric, String, UniqueConstraint, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(190), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Asset(Base):
    __tablename__ = "assets"

    code: Mapped[str] = mapped_column(String(12), primary_key=True)
    min_confirmations: Mapped[int] = mapped_column(default=6)
    withdraw_fee: Mapped[Decimal] = mapped_column(Numeric(28, 10), default=Decimal(0))
    withdrawals_open: Mapped[bool] = mapped_column(default=True)


class Account(Base):
    __tablename__ = "accounts"
    __table_args__ = (
        UniqueConstraint("user_id", "asset", name="uq_accounts_user_asset"),
        CheckConstraint("available >= 0", name="ck_accounts_available"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    asset: Mapped[str] = mapped_column(ForeignKey("assets.code"))
    available: Mapped[Decimal] = mapped_column(Numeric(28, 10), default=Decimal(0))


class DepositAddress(Base):
    __tablename__ = "deposit_addresses"
    __table_args__ = (UniqueConstraint("user_id", "asset", name="uq_deposit_addresses_user_asset"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    asset: Mapped[str] = mapped_column(ForeignKey("assets.code"))
    address: Mapped[str] = mapped_column(String(120), unique=True)


class Deposit(Base):
    __tablename__ = "deposits"
    __table_args__ = (Index("ix_deposits_asset_txid", "asset", "txid"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    asset: Mapped[str] = mapped_column(ForeignKey("assets.code"))
    txid: Mapped[str] = mapped_column(String(100))
    amount: Mapped[Decimal] = mapped_column(Numeric(28, 10))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Withdrawal(Base):
    __tablename__ = "withdrawals"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    asset: Mapped[str] = mapped_column(ForeignKey("assets.code"))
    address: Mapped[str] = mapped_column(String(120))
    amount: Mapped[Decimal] = mapped_column(Numeric(28, 10))
    fee: Mapped[Decimal] = mapped_column(Numeric(28, 10))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Transfer(Base):
    __tablename__ = "transfers"

    id: Mapped[int] = mapped_column(primary_key=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    recipient_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    asset: Mapped[str] = mapped_column(ForeignKey("assets.code"))
    amount: Mapped[Decimal] = mapped_column(Numeric(28, 10))
    note: Mapped[str | None] = mapped_column(String(140))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Conversion(Base):
    __tablename__ = "conversions"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    sell_asset: Mapped[str] = mapped_column(ForeignKey("assets.code"))
    buy_asset: Mapped[str] = mapped_column(ForeignKey("assets.code"))
    sold: Mapped[Decimal] = mapped_column(Numeric(28, 10))
    bought: Mapped[Decimal] = mapped_column(Numeric(28, 10))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Commission(Base):
    __tablename__ = "commissions"

    id: Mapped[int] = mapped_column(primary_key=True)
    affiliate_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    amount: Mapped[Decimal] = mapped_column(Numeric(28, 10))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AffiliatePayout(Base):
    __tablename__ = "affiliate_payouts"

    id: Mapped[int] = mapped_column(primary_key=True)
    affiliate_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    amount: Mapped[Decimal] = mapped_column(Numeric(28, 10))
    address: Mapped[str] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
""",
        "alembic/versions/0001_initial.py": r"""import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

MONEY = sa.Numeric(28, 10)


def _created_at():
    return sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def upgrade():
    op.create_table(
        "users",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("email", sa.String(190), nullable=False, unique=True),
        _created_at(),
    )
    op.create_table(
        "assets",
        sa.Column("code", sa.String(12), primary_key=True),
        sa.Column("min_confirmations", sa.Integer, nullable=False, server_default="6"),
        sa.Column("withdraw_fee", MONEY, nullable=False, server_default="0"),
        sa.Column("withdrawals_open", sa.Boolean, nullable=False, server_default=sa.true()),
    )
    op.create_table(
        "accounts",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("asset", sa.String(12), sa.ForeignKey("assets.code"), nullable=False),
        sa.Column("available", MONEY, nullable=False, server_default="0"),
        sa.UniqueConstraint("user_id", "asset", name="uq_accounts_user_asset"),
        sa.CheckConstraint("available >= 0", name="ck_accounts_available"),
    )
    op.create_table(
        "deposit_addresses",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("asset", sa.String(12), sa.ForeignKey("assets.code"), nullable=False),
        sa.Column("address", sa.String(120), nullable=False, unique=True),
        sa.UniqueConstraint("user_id", "asset", name="uq_deposit_addresses_user_asset"),
    )
    op.create_table(
        "deposits",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("asset", sa.String(12), sa.ForeignKey("assets.code"), nullable=False),
        sa.Column("txid", sa.String(100), nullable=False),
        sa.Column("amount", MONEY, nullable=False),
        _created_at(),
    )
    op.create_index("ix_deposits_asset_txid", "deposits", ["asset", "txid"])
    op.create_table(
        "withdrawals",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("asset", sa.String(12), sa.ForeignKey("assets.code"), nullable=False),
        sa.Column("address", sa.String(120), nullable=False),
        sa.Column("amount", MONEY, nullable=False),
        sa.Column("fee", MONEY, nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        _created_at(),
    )
    op.create_table(
        "transfers",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("sender_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("recipient_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("asset", sa.String(12), sa.ForeignKey("assets.code"), nullable=False),
        sa.Column("amount", MONEY, nullable=False),
        sa.Column("note", sa.String(140)),
        _created_at(),
    )
    op.create_table(
        "conversions",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("sell_asset", sa.String(12), sa.ForeignKey("assets.code"), nullable=False),
        sa.Column("buy_asset", sa.String(12), sa.ForeignKey("assets.code"), nullable=False),
        sa.Column("sold", MONEY, nullable=False),
        sa.Column("bought", MONEY, nullable=False),
        _created_at(),
    )
    op.create_table(
        "commissions",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("affiliate_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("amount", MONEY, nullable=False),
        _created_at(),
    )
    op.create_table(
        "affiliate_payouts",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("affiliate_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("amount", MONEY, nullable=False),
        sa.Column("address", sa.String(120), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        _created_at(),
    )


def downgrade():
    for table in (
        "affiliate_payouts",
        "commissions",
        "conversions",
        "transfers",
        "withdrawals",
        "deposits",
        "deposit_addresses",
        "accounts",
        "assets",
        "users",
    ):
        op.drop_table(table)
""",
        "app/deps.py": r"""from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt

from app.config import settings
from app.db import Db
from app.models import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")


async def get_current_user(token: Annotated[str, Depends(oauth2_scheme)], db: Db) -> User:
    try:
        claims = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
        user_id = int(claims["sub"])
    except (JWTError, KeyError, ValueError) as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token") from exc
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]
""",
        "app/errors.py": r"""class LedgerError(Exception):
    message = "Ledger error"


class InsufficientFunds(LedgerError):
    message = "Insufficient balance"


class AccountNotFound(LedgerError):
    message = "Account not found"
""",
        "app/schemas.py": r"""from decimal import Decimal

from pydantic import BaseModel, ConfigDict, Field

Amount = Field(gt=0, max_digits=28, decimal_places=10)


class OrmModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class WithdrawalIn(BaseModel):
    asset: str
    address: str = Field(min_length=20, max_length=120)
    amount: Decimal = Amount


class WithdrawalOut(OrmModel):
    id: int
    asset: str
    address: str
    amount: Decimal
    fee: Decimal
    status: str


class DepositClaim(BaseModel):
    asset: str
    txid: str = Field(min_length=40, max_length=100)


class DepositOut(OrmModel):
    id: int
    asset: str
    txid: str
    amount: Decimal


class TransferIn(BaseModel):
    recipient_email: str
    asset: str
    amount: Decimal = Amount
    note: str | None = Field(default=None, max_length=140)


class TransferOut(OrmModel):
    id: int
    asset: str
    amount: Decimal


class ConversionIn(BaseModel):
    sell: str
    buy: str
    amount: Decimal = Amount


class ConversionOut(OrmModel):
    id: int
    sell_asset: str
    buy_asset: str
    sold: Decimal
    bought: Decimal


class AffiliatePayoutIn(BaseModel):
    address: str = Field(min_length=20, max_length=120)
    amount: Decimal = Amount


class AffiliatePayoutOut(OrmModel):
    id: int
    amount: Decimal
    address: str
    status: str
""",
        "app/services/__init__.py": '',
        "app/services/ledger.py": r"""from decimal import Decimal

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import AccountNotFound
from app.models import Account


async def credit(db: AsyncSession, user_id: int, asset: str, amount: Decimal) -> None:
    result = await db.execute(
        update(Account)
        .where(Account.user_id == user_id, Account.asset == asset)
        .values(available=Account.available + amount)
    )
    if result.rowcount == 0:
        raise AccountNotFound()
""",
        "app/services/chain.py": r"""from dataclasses import dataclass
from decimal import Decimal

import httpx

from app.config import settings


@dataclass(frozen=True)
class ChainTransaction:
    to_address: str
    amount: Decimal
    confirmations: int


async def get_transaction(asset: str, txid: str) -> ChainTransaction | None:
    async with httpx.AsyncClient(base_url=settings.chain_gateway_url, timeout=10) as client:
        response = await client.get(f"/{asset.lower()}/tx/{txid}")
    if response.status_code == 404:
        return None
    response.raise_for_status()
    body = response.json()
    return ChainTransaction(body["to"], Decimal(body["amount"]), int(body["confirmations"]))
""",
        "app/services/quotes.py": r"""from decimal import Decimal

import httpx

from app.config import settings


async def fetch_rate(sell: str, buy: str) -> Decimal:
    async with httpx.AsyncClient(base_url=settings.quotes_url, timeout=5) as client:
        response = await client.get("/rate", params={"sell": sell, "buy": buy})
    response.raise_for_status()
    return Decimal(response.json()["rate"])
""",
        "app/services/transfers.py": r"""from decimal import Decimal

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import AccountNotFound, InsufficientFunds
from app.models import Account, Transfer
from app.services import ledger


async def send(db: AsyncSession, sender_id: int, recipient_id: int, asset: str, amount: Decimal, note: str | None) -> Transfer:  # CALM fa_internal_transfer
    available = await db.scalar(
        select(Account.available).where(Account.user_id == sender_id, Account.asset == asset)
    )
    if available is None:
        raise AccountNotFound()
    if available < amount:
        raise InsufficientFunds()

    transfer = Transfer(sender_id=sender_id, recipient_id=recipient_id, asset=asset, amount=amount, note=note)
    db.add(transfer)
    try:
        await db.execute(
            update(Account)
            .where(Account.user_id == sender_id, Account.asset == asset)
            .values(available=Account.available - amount)
        )
        await ledger.credit(db, recipient_id, asset, amount)
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise InsufficientFunds() from exc
    return transfer
""",
        "app/services/conversion.py": r"""from decimal import ROUND_DOWN, Decimal

from sqlalchemy import select

from app.db import SessionLocal
from app.errors import AccountNotFound, InsufficientFunds
from app.models import Account, Conversion
from app.services import quotes

SCALE = Decimal("0.0000000001")
SPREAD = Decimal("0.995")


async def convert(user_id: int, sell: str, buy: str, amount: Decimal) -> Conversion:  # CALM fa_convert
    rate = await quotes.fetch_rate(sell, buy)
    async with SessionLocal() as session:
        await session.connection(execution_options={"isolation_level": "SERIALIZABLE"})
        rows = await session.scalars(
            select(Account).where(Account.user_id == user_id, Account.asset.in_([sell, buy]))
        )
        accounts = {account.asset: account for account in rows}
        if sell not in accounts or buy not in accounts:
            raise AccountNotFound()
        if accounts[sell].available < amount:
            raise InsufficientFunds()

        bought = (amount * rate * SPREAD).quantize(SCALE, rounding=ROUND_DOWN)
        accounts[sell].available -= amount
        accounts[buy].available += bought
        conversion = Conversion(user_id=user_id, sell_asset=sell, buy_asset=buy, sold=amount, bought=bought)
        session.add(conversion)
        await session.commit()
    return conversion
""",
        "app/routers/__init__.py": '',
        "app/routers/withdrawals.py": r"""from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select, update

from app.db import Db
from app.deps import CurrentUser
from app.models import Account, Asset, Withdrawal
from app.schemas import WithdrawalIn, WithdrawalOut
from app.services import ledger

router = APIRouter(prefix="/withdrawals", tags=["withdrawals"])


@router.get("", response_model=list[WithdrawalOut])
async def list_withdrawals(user: CurrentUser, db: Db):
    rows = await db.scalars(
        select(Withdrawal).where(Withdrawal.user_id == user.id).order_by(Withdrawal.id.desc()).limit(100)
    )
    return rows.all()


@router.post("", response_model=WithdrawalOut, status_code=status.HTTP_201_CREATED)
async def create_withdrawal(payload: WithdrawalIn, user: CurrentUser, db: Db):  # RACE fa_withdraw_request
    asset = await db.get(Asset, payload.asset)
    if asset is None or not asset.withdrawals_open:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Withdrawals are not open for this asset")

    account = await db.scalar(select(Account).where(Account.user_id == user.id, Account.asset == asset.code))
    total = payload.amount + asset.withdraw_fee
    if account is None or account.available < total:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Insufficient balance")

    await db.execute(select(Account.id).where(Account.id == account.id).with_for_update())
    account.available -= total
    withdrawal = Withdrawal(
        user_id=user.id,
        asset=asset.code,
        address=payload.address,
        amount=payload.amount,
        fee=asset.withdraw_fee,
        status="pending",
    )
    db.add(withdrawal)
    await db.commit()
    return withdrawal


@router.post("/{withdrawal_id}/cancel", response_model=WithdrawalOut)
async def cancel_withdrawal(withdrawal_id: int, user: CurrentUser, db: Db):  # CALM fa_withdraw_cancel
    withdrawal = await db.scalar(
        update(Withdrawal)
        .where(Withdrawal.id == withdrawal_id, Withdrawal.user_id == user.id, Withdrawal.status == "pending")
        .values(status="cancelled")
        .returning(Withdrawal)
    )
    if withdrawal is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This withdrawal can no longer be cancelled")

    await ledger.credit(db, user.id, withdrawal.asset, withdrawal.amount + withdrawal.fee)
    await db.commit()
    return withdrawal
""",
        "app/routers/deposits.py": r"""from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.db import Db
from app.deps import CurrentUser
from app.models import Asset, Deposit, DepositAddress
from app.schemas import DepositClaim, DepositOut
from app.services import chain, ledger

router = APIRouter(prefix="/deposits", tags=["deposits"])


# The wallet scanner sometimes misses a transaction, users can submit the txid themselves.
@router.post("/claims", response_model=DepositOut, status_code=status.HTTP_201_CREATED)
async def claim_deposit(payload: DepositClaim, user: CurrentUser, db: Db):  # RACE fa_deposit_claim
    asset = await db.get(Asset, payload.asset)
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Unknown asset")

    seen = await db.scalar(select(Deposit.id).where(Deposit.asset == asset.code, Deposit.txid == payload.txid))
    if seen is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This transaction has already been credited")

    address = await db.scalar(
        select(DepositAddress.address).where(DepositAddress.user_id == user.id, DepositAddress.asset == asset.code)
    )
    tx = await chain.get_transaction(asset.code, payload.txid)
    if tx is None or tx.to_address != address:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No deposit to your address in this transaction")
    if tx.confirmations < asset.min_confirmations:
        raise HTTPException(status.HTTP_425_TOO_EARLY, "Waiting for confirmations")

    deposit = Deposit(user_id=user.id, asset=asset.code, txid=payload.txid, amount=tx.amount)
    db.add(deposit)
    await ledger.credit(db, user.id, asset.code, tx.amount)
    await db.commit()
    return deposit
""",
        "app/routers/transfers.py": r"""from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.db import Db
from app.deps import CurrentUser
from app.models import User
from app.schemas import ConversionIn, ConversionOut, TransferIn, TransferOut
from app.services import conversion, transfers

router = APIRouter(tags=["transfers"])


@router.post("/transfers", response_model=TransferOut, status_code=status.HTTP_201_CREATED)
async def create_transfer(payload: TransferIn, user: CurrentUser, db: Db):
    recipient_id = await db.scalar(select(User.id).where(User.email == payload.recipient_email.lower()))
    if recipient_id is None or recipient_id == user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Recipient not found")
    return await transfers.send(db, user.id, recipient_id, payload.asset, payload.amount, payload.note)


@router.post("/conversions", response_model=ConversionOut, status_code=status.HTTP_201_CREATED)
async def create_conversion(payload: ConversionIn, user: CurrentUser):
    if payload.sell == payload.buy:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Pick two different assets")
    return await conversion.convert(user.id, payload.sell, payload.buy, payload.amount)
""",
        "app/routers/affiliate.py": r"""import asyncio
from collections import defaultdict

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import func, select

from app.db import Db
from app.deps import CurrentUser
from app.models import AffiliatePayout, Commission
from app.schemas import AffiliatePayoutIn, AffiliatePayoutOut

router = APIRouter(prefix="/affiliate", tags=["affiliate"])

_payout_locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)


@router.post("/payouts", response_model=AffiliatePayoutOut, status_code=status.HTTP_201_CREATED)
async def request_payout(payload: AffiliatePayoutIn, user: CurrentUser, db: Db):  # RACE fa_affiliate_payout
    async with _payout_locks[payload.address]:
        earned = await db.scalar(
            select(func.coalesce(func.sum(Commission.amount), 0)).where(Commission.affiliate_id == user.id)
        )
        paid = await db.scalar(
            select(func.coalesce(func.sum(AffiliatePayout.amount), 0)).where(
                AffiliatePayout.affiliate_id == user.id, AffiliatePayout.status != "failed"
            )
        )
        if payload.amount > earned - paid:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"You can withdraw up to {earned - paid} USDT")

        payout = AffiliatePayout(
            affiliate_id=user.id, amount=payload.amount, address=payload.address, status="queued"
        )
        db.add(payout)
        await db.commit()
    return payout
""",
        "app/routers/rates.py": r"""from fastapi import APIRouter
from redis.asyncio import Redis

from app.config import settings
from app.services import quotes

router = APIRouter(prefix="/rates", tags=["rates"])

redis = Redis.from_url(settings.redis_url, decode_responses=True)

RATE_TTL_SECONDS = 15


@router.get("/{sell}/{buy}")
async def get_rate(sell: str, buy: str):  # CALM fa_rate_lookup
    key = f"rate:{sell.upper()}:{buy.upper()}"
    cached = await redis.get(key)
    if cached is not None:
        return {"sell": sell, "buy": buy, "rate": cached}

    rate = await quotes.fetch_rate(sell.upper(), buy.upper())
    await redis.set(key, str(rate), ex=RATE_TTL_SECONDS)
    await redis.incr("stats:rate-lookups")
    return {"sell": sell, "buy": buy, "rate": str(rate)}
""",
        "app/main.py": r"""from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError

from app.errors import LedgerError
from app.routers import affiliate, deposits, rates, transfers, withdrawals

app = FastAPI(title="Coin Harbor")

app.include_router(withdrawals.router)
app.include_router(deposits.router)
app.include_router(transfers.router)
app.include_router(affiliate.router)
app.include_router(rates.router)


@app.exception_handler(LedgerError)
async def ledger_error(_request: Request, exc: LedgerError):
    return JSONResponse({"detail": exc.message}, status_code=status.HTTP_422_UNPROCESSABLE_ENTITY)


@app.exception_handler(DBAPIError)
async def database_error(_request: Request, exc: DBAPIError):
    if getattr(exc.orig, "sqlstate", None) in {"40001", "40P01"}:
        return JSONResponse({"detail": "Please try again"}, status_code=status.HTTP_409_CONFLICT)
    return JSONResponse({"detail": "Internal error"}, status_code=status.HTTP_500_INTERNAL_SERVER_ERROR)
""",
    },
    "r9_laravel": {
        "composer.json": r"""{
    "name": "questline/api",
    "type": "project",
    "require": {
        "php": "^8.2",
        "laravel/framework": "^11.7",
        "laravel/sanctum": "^4.0",
        "predis/predis": "^2.2"
    },
    "autoload": {
        "psr-4": {
            "App\\": "app/",
            "Database\\Seeders\\": "database/seeders/"
        }
    },
    "minimum-stability": "stable"
}
""",
        ".env.example": r"""APP_NAME=Questline
APP_ENV=local
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_DATABASE=questline
CACHE_STORE=redis
REDIS_HOST=127.0.0.1
QUEUE_CONNECTION=redis
""",
        "routes/api.php": r"""<?php

use App\Http\Controllers\Api\DailyBonusController;
use App\Http\Controllers\Api\InvitationController;
use App\Http\Controllers\Api\PointGiftController;
use App\Http\Controllers\Api\RaffleEntryController;
use App\Http\Controllers\Api\RewardController;
use App\Http\Controllers\Api\TrialController;
use App\Http\Controllers\Api\WheelController;
use Illuminate\Support\Facades\Route;

Route::get('/rewards', [RewardController::class, 'index']);

Route::middleware('auth:sanctum')->group(function () {
    Route::post('/daily-bonus', [DailyBonusController::class, 'store']);
    Route::post('/invitations', [InvitationController::class, 'store']);
    Route::post('/points/gifts', [PointGiftController::class, 'store']);
    Route::post('/raffles/{raffle}/entries', [RaffleEntryController::class, 'store']);
    Route::post('/rewards/{reward}/redemptions', [RewardController::class, 'redeem']);
    Route::post('/trial', [TrialController::class, 'store']);
    Route::post('/wheel/spins', [WheelController::class, 'spin']);
});
""",
        "database/migrations/2024_04_02_000001_create_questline_tables.php": r"""<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('users', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->string('password');
            $table->string('plan', 16)->default('free');
            $table->timestamp('plan_ends_at')->nullable();
            $table->timestamp('trial_started_at')->nullable();
            $table->integer('points')->default(0);
            $table->integer('credits')->default(0);
            $table->unsignedSmallInteger('monthly_invites')->default(5);
            $table->rememberToken();
            $table->timestamps();
        });

        Schema::create('raffles', function (Blueprint $table) {
            $table->id();
            $table->string('title');
            $table->unsignedSmallInteger('entries_per_user')->default(1);
            $table->timestamp('draw_at');
            $table->timestamps();
        });

        Schema::create('raffle_entries', function (Blueprint $table) {
            $table->id();
            $table->foreignId('raffle_id')->constrained()->cascadeOnDelete();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->string('number', 12);
            $table->timestamps();
            $table->index(['raffle_id', 'user_id']);
        });

        Schema::create('wheel_spins', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->string('prize', 40);
            $table->integer('credits');
            $table->timestamps();
        });

        Schema::create('invitations', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->string('email');
            $table->string('token', 64);
            $table->timestamp('accepted_at')->nullable();
            $table->timestamps();
        });

        Schema::create('rewards', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->integer('cost');
            $table->integer('stock')->default(0);
            $table->timestamps();
        });

        Schema::create('reward_redemptions', function (Blueprint $table) {
            $table->id();
            $table->foreignId('reward_id')->constrained();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->integer('cost');
            $table->timestamps();
        });

        Schema::create('point_transfers', function (Blueprint $table) {
            $table->id();
            $table->foreignId('sender_id')->constrained('users');
            $table->foreignId('recipient_id')->constrained('users');
            $table->integer('amount');
            $table->string('note', 140)->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        foreach (['point_transfers', 'reward_redemptions', 'rewards', 'invitations', 'wheel_spins', 'raffle_entries', 'raffles', 'users'] as $table) {
            Schema::dropIfExists($table);
        }
    }
};
""",
        "app/Models/User.php": r"""<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Laravel\Sanctum\HasApiTokens;

class User extends Authenticatable
{
    use HasApiTokens;
    use Notifiable;

    protected $fillable = ['name', 'email', 'password'];

    protected $hidden = ['password', 'remember_token'];

    protected function casts(): array
    {
        return [
            'password' => 'hashed',
            'plan_ends_at' => 'datetime',
            'trial_started_at' => 'datetime',
        ];
    }

    public function invitations(): HasMany
    {
        return $this->hasMany(Invitation::class);
    }

    public function redemptions(): HasMany
    {
        return $this->hasMany(RewardRedemption::class);
    }

    public function spins(): HasMany
    {
        return $this->hasMany(WheelSpin::class);
    }
}
""",
        "app/Models/Raffle.php": r"""<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Raffle extends Model
{
    protected $fillable = ['title', 'entries_per_user', 'draw_at'];

    protected $casts = ['draw_at' => 'datetime'];

    public function entries(): HasMany
    {
        return $this->hasMany(RaffleEntry::class);
    }
}
""",
        "app/Models/RaffleEntry.php": r"""<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class RaffleEntry extends Model
{
    protected $fillable = ['raffle_id', 'user_id', 'number'];
}
""",
        "app/Models/WheelSpin.php": r"""<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class WheelSpin extends Model
{
    protected $fillable = ['prize', 'credits'];
}
""",
        "app/Models/Invitation.php": r"""<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Invitation extends Model
{
    protected $fillable = ['email', 'token'];

    protected $hidden = ['token'];
}
""",
        "app/Models/Reward.php": r"""<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Reward extends Model
{
    protected $fillable = ['name', 'cost', 'stock'];
}
""",
        "app/Models/RewardRedemption.php": r"""<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class RewardRedemption extends Model
{
    protected $fillable = ['reward_id', 'cost'];
}
""",
        "app/Models/PointTransfer.php": r"""<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class PointTransfer extends Model
{
    protected $fillable = ['sender_id', 'recipient_id', 'amount', 'note'];
}
""",
        "app/Exceptions/ApiProblem.php": r"""<?php

namespace App\Exceptions;

use Illuminate\Http\JsonResponse;
use RuntimeException;

class ApiProblem extends RuntimeException
{
    public function __construct(string $message, private readonly int $status = 422)
    {
        parent::__construct($message);
    }

    public function render(): JsonResponse
    {
        return response()->json(['message' => $this->getMessage()], $this->status);
    }
}
""",
        "app/Mail/InvitationMail.php": r"""<?php

namespace App\Mail;

use App\Models\Invitation;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;
use Illuminate\Queue\SerializesModels;

class InvitationMail extends Mailable
{
    use Queueable;
    use SerializesModels;

    public function __construct(public Invitation $invitation)
    {
    }

    public function envelope(): Envelope
    {
        return new Envelope(subject: 'You are invited to Questline');
    }

    public function content(): Content
    {
        return new Content(markdown: 'mail.invitation');
    }
}
""",
        "app/Services/DailyBonusService.php": r"""<?php

namespace App\Services;

use App\Exceptions\ApiProblem;
use App\Models\User;
use Illuminate\Support\Facades\Cache;

class DailyBonusService
{
    private const POINTS = 20;

    public function claim(User $user): int // CALM lv_daily_bonus
    {
        $key = sprintf('daily-bonus:%d:%s', $user->id, now()->toDateString());

        if (! Cache::add($key, true, now()->endOfDay())) {
            throw new ApiProblem('Today\'s bonus has already been collected.', 409);
        }

        $user->increment('points', self::POINTS);

        return $user->points;
    }
}
""",
        "app/Services/PrizeWheel.php": r"""<?php

namespace App\Services;

class PrizeWheel
{
    /** label => [weight, credits] */
    private const SEGMENTS = [
        'Nothing' => [50, 0],
        '10 credits' => [30, 10],
        '50 credits' => [15, 50],
        '500 credits' => [5, 500],
    ];

    /** @return array{label: string, credits: int} */
    public function draw(): array
    {
        $roll = random_int(1, array_sum(array_column(self::SEGMENTS, 0)));
        foreach (self::SEGMENTS as $label => [$weight, $credits]) {
            $roll -= $weight;
            if ($roll <= 0) {
                return ['label' => $label, 'credits' => $credits];
            }
        }

        return ['label' => 'Nothing', 'credits' => 0];
    }
}
""",
        "app/Services/InvitationService.php": r"""<?php

namespace App\Services;

use App\Exceptions\ApiProblem;
use App\Mail\InvitationMail;
use App\Models\Invitation;
use App\Models\User;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;

class InvitationService
{
    public function send(User $inviter, string $email): Invitation // CALM lv_invite_send
    {
        return Cache::lock('invitations:'.$inviter->id, 10)->block(5, function () use ($inviter, $email) {
            $sent = $inviter->invitations()->where('created_at', '>=', now()->startOfMonth())->count();
            if ($sent >= $inviter->monthly_invites) {
                throw new ApiProblem("You can send {$inviter->monthly_invites} invitations a month.");
            }

            $invitation = $inviter->invitations()->create([
                'email' => $email,
                'token' => Str::random(48),
            ]);
            Mail::to($email)->queue(new InvitationMail($invitation));

            return $invitation;
        });
    }
}
""",
        "app/Services/PointGiftService.php": r"""<?php

namespace App\Services;

use App\Exceptions\ApiProblem;
use App\Models\PointTransfer;
use App\Models\User;
use Illuminate\Support\Facades\DB;

class PointGiftService
{
    public function send(User $sender, User $recipient, int $amount, ?string $note): PointTransfer // RACE lv_points_gift
    {
        return DB::transaction(function () use ($sender, $recipient, $amount, $note) {
            $balance = (int) User::query()->whereKey($sender->id)->value('points');
            if ($balance < $amount) {
                throw new ApiProblem("You only have {$balance} points.");
            }

            $sender->decrement('points', $amount);
            $recipient->increment('points', $amount);

            return PointTransfer::create([
                'sender_id' => $sender->id,
                'recipient_id' => $recipient->id,
                'amount' => $amount,
                'note' => $note,
            ]);
        });
    }
}
""",
        "app/Services/RewardShop.php": r"""<?php

namespace App\Services;

use App\Exceptions\ApiProblem;
use App\Models\Reward;
use App\Models\RewardRedemption;
use App\Models\User;
use Illuminate\Support\Facades\DB;

class RewardShop
{
    public function redeem(int $userId, int $rewardId): RewardRedemption // CALM lv_reward_redeem
    {
        return DB::transaction(function () use ($userId, $rewardId) {
            $reward = Reward::query()->lockForUpdate()->findOrFail($rewardId);
            $user = User::query()->lockForUpdate()->findOrFail($userId);

            throw_if($reward->stock < 1, new ApiProblem('This reward is out of stock.', 409));
            throw_if($user->points < $reward->cost, new ApiProblem('Not enough points.'));

            $reward->decrement('stock');
            $user->decrement('points', $reward->cost);

            return $user->redemptions()->create(['reward_id' => $reward->id, 'cost' => $reward->cost]);
        });
    }
}
""",
        "app/Http/Controllers/Controller.php": r"""<?php

namespace App\Http\Controllers;

abstract class Controller
{
}
""",
        "app/Http/Controllers/Api/DailyBonusController.php": r"""<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Services\DailyBonusService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class DailyBonusController extends Controller
{
    public function store(Request $request, DailyBonusService $bonus): JsonResponse
    {
        return response()->json(['points' => $bonus->claim($request->user())]);
    }
}
""",
        "app/Http/Controllers/Api/InvitationController.php": r"""<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Services\InvitationService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class InvitationController extends Controller
{
    public function store(Request $request, InvitationService $invitations): JsonResponse
    {
        $data = $request->validate(['email' => ['required', 'email', 'unique:users,email']]);

        return response()->json($invitations->send($request->user(), $data['email']), 201);
    }
}
""",
        "app/Http/Controllers/Api/PointGiftController.php": r"""<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\PointGiftService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class PointGiftController extends Controller
{
    public function store(Request $request, PointGiftService $gifts): JsonResponse
    {
        $data = $request->validate([
            'to' => ['required', 'email'],
            'amount' => ['required', 'integer', 'min:1', 'max:5000'],
            'note' => ['nullable', 'string', 'max:140'],
        ]);

        $recipient = User::where('email', $data['to'])->whereKeyNot($request->user()->id)->firstOrFail();
        $transfer = $gifts->send($request->user(), $recipient, $data['amount'], $data['note'] ?? null);

        return response()->json($transfer, 201);
    }
}
""",
        "app/Http/Controllers/Api/RaffleEntryController.php": r"""<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\Raffle;
use App\Models\RaffleEntry;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;

class RaffleEntryController extends Controller
{
    public function store(Request $request, Raffle $raffle): JsonResponse // RACE lv_raffle_enter
    {
        abort_if($raffle->draw_at->isPast(), 410, 'Entries are closed.');

        $userId = $request->user()->id;
        $entered = $raffle->entries()->where('user_id', $userId)->count();

        if ($entered < $raffle->entries_per_user) {
            $entry = RaffleEntry::create([
                'raffle_id' => $raffle->id,
                'user_id' => $userId,
                'number' => Str::upper(Str::random(8)),
            ]);

            return response()->json(['number' => $entry->number, 'left' => $raffle->entries_per_user - $entered - 1], 201);
        } else {
            return response()->json(['message' => 'You have used all entries for this raffle.'], 422);
        }
    }
}
""",
        "app/Http/Controllers/Api/RewardController.php": r"""<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\Reward;
use App\Services\RewardShop;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class RewardController extends Controller
{
    public function index(): JsonResponse
    {
        return response()->json(Reward::query()->where('stock', '>', 0)->orderBy('cost')->get());
    }

    public function redeem(Request $request, int $reward, RewardShop $shop): JsonResponse
    {
        return response()->json($shop->redeem($request->user()->id, $reward), 201);
    }
}
""",
        "app/Http/Controllers/Api/TrialController.php": r"""<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class TrialController extends Controller
{
    private const TRIAL_CREDITS = 300;

    public function store(Request $request): JsonResponse // RACE lv_trial_start
    {
        $user = User::query()->whereKey($request->user()->id)->lockForUpdate()->firstOrFail();

        if ($user->trial_started_at !== null) {
            return response()->json(['message' => 'You have already had a free trial.'], 409);
        }

        $user->forceFill([
            'plan' => 'pro',
            'plan_ends_at' => now()->addDays(14),
            'trial_started_at' => now(),
        ])->save();
        $user->increment('credits', self::TRIAL_CREDITS);

        return response()->json(['plan' => $user->plan, 'ends_at' => $user->plan_ends_at], 201);
    }
}
""",
        "app/Http/Controllers/Api/WheelController.php": r"""<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Services\PrizeWheel;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;

class WheelController extends Controller
{
    public function __construct(private readonly PrizeWheel $wheel)
    {
    }

    public function spin(Request $request): JsonResponse // RACE lv_wheel_spin
    {
        $user = $request->user();
        $key = "wheel:{$user->id}:".now()->toDateString();

        if (Cache::has($key)) {
            return response()->json(['message' => 'Come back tomorrow for the next spin.'], 429);
        }

        $prize = $this->wheel->draw();
        if ($prize['credits'] > 0) {
            $user->increment('credits', $prize['credits']);
        }
        $user->spins()->create(['prize' => $prize['label'], 'credits' => $prize['credits']]);
        Cache::put($key, $prize['label'], now()->endOfDay());

        return response()->json($prize);
    }
}
""",
    },
    "r9_php": {
        "composer.json": r"""{
    "name": "flohmarkt/app",
    "description": "Second-hand marketplace",
    "type": "project",
    "require": {
        "php": "^8.1",
        "codeigniter4/framework": "^4.4"
    },
    "autoload": {
        "psr-4": {
            "App\\": "app/",
            "Config\\": "app/Config/"
        }
    }
}
""",
        "app/Config/Routes.php": r"""<?php

use CodeIgniter\Router\RouteCollection;

/** @var RouteCollection $routes */
$routes->get('api/listings/(:num)', 'Listings::show/$1');

$routes->group('api', ['filter' => 'auth'], static function (RouteCollection $routes) {
    $routes->post('auctions/(:num)/bids', 'Auctions::bid/$1');
    $routes->post('contests/(:num)/votes', 'Contests::vote/$1');
    $routes->post('listings/(:num)/boost', 'Listings::boost/$1');
    $routes->post('orders/(:num)/refund', 'Orders::refund/$1');
    $routes->post('payouts', 'Payouts::create');
    $routes->post('vouchers/redeem', 'Vouchers::redeem');
});
""",
        "app/Config/Filters.php": r"""<?php

namespace Config;

use App\Filters\AuthFilter;
use CodeIgniter\Config\BaseConfig;
use CodeIgniter\Filters\SecureHeaders;

class Filters extends BaseConfig
{
    public array $aliases = [
        'auth' => AuthFilter::class,
        'secureheaders' => SecureHeaders::class,
    ];

    public array $globals = [
        'before' => [],
        'after' => ['secureheaders'],
    ];

    public array $methods = [];

    public array $filters = [];
}
""",
        "app/Filters/AuthFilter.php": r"""<?php

namespace App\Filters;

use App\Libraries\CurrentUser;
use CodeIgniter\Filters\FilterInterface;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\HTTP\ResponseInterface;

class AuthFilter implements FilterInterface
{
    public function before(RequestInterface $request, $arguments = null)
    {
        $token = trim(str_ireplace('Bearer', '', $request->getHeaderLine('Authorization')));
        $row = db_connect()->table('api_tokens')->where('token_hash', hash('sha256', $token))->get()->getRow();
        if ($row === null) {
            return service('response')->setStatusCode(401)->setJSON(['error' => 'login required']);
        }
        CurrentUser::set((int) $row->user_id);
    }

    public function after(RequestInterface $request, ResponseInterface $response, $arguments = null)
    {
    }
}
""",
        "app/Libraries/CurrentUser.php": r"""<?php

namespace App\Libraries;

class CurrentUser
{
    private static int $id = 0;

    public static function set(int $id): void
    {
        self::$id = $id;
    }

    public static function id(): int
    {
        return self::$id;
    }
}
""",
        "app/Database/Migrations/2024-03-11-090000_CreateMarketTables.php": r"""<?php

namespace App\Database\Migrations;

use CodeIgniter\Database\Migration;

class CreateMarketTables extends Migration
{
    private const ID = ['type' => 'INT', 'unsigned' => true, 'auto_increment' => true];
    private const REF = ['type' => 'INT', 'unsigned' => true];
    private const CENTS = ['type' => 'INT', 'default' => 0];

    public function up()
    {
        $this->forge->addField([
            'token_hash' => ['type' => 'CHAR', 'constraint' => 64],
            'user_id' => self::REF,
        ]);
        $this->forge->addKey('token_hash', true);
        $this->forge->createTable('api_tokens');

        $this->forge->addField([
            'user_id' => self::REF,
            'balance' => self::CENTS,
        ]);
        $this->forge->addKey('user_id', true);
        $this->forge->createTable('accounts');

        $this->forge->addField([
            'id' => self::ID,
            'user_id' => self::REF,
            'amount' => self::CENTS,
            'memo' => ['type' => 'VARCHAR', 'constraint' => 120],
            'created_at' => ['type' => 'DATETIME', 'null' => true],
        ]);
        $this->forge->addKey('id', true);
        $this->forge->addKey('user_id');
        $this->forge->createTable('account_entries');

        $this->forge->addField([
            'id' => self::ID,
            'user_id' => self::REF,
            'title' => ['type' => 'VARCHAR', 'constraint' => 140],
            'price' => self::CENTS,
            'boosted_until' => ['type' => 'DATETIME', 'null' => true],
        ]);
        $this->forge->addKey('id', true);
        $this->forge->createTable('listings');

        $this->forge->addField([
            'id' => self::ID,
            'user_id' => self::REF,
            'listing_id' => self::REF,
            'created_at' => ['type' => 'DATETIME', 'null' => true],
        ]);
        $this->forge->addKey('id', true);
        $this->forge->addKey(['user_id', 'created_at']);
        $this->forge->createTable('listing_boosts');

        $this->forge->addField([
            'id' => self::ID,
            'listing_id' => self::REF,
            'current_bid' => self::CENTS,
            'bid_step' => ['type' => 'INT', 'default' => 100],
            'leader_id' => ['type' => 'INT', 'unsigned' => true, 'null' => true],
            'ends_at' => ['type' => 'DATETIME'],
        ]);
        $this->forge->addKey('id', true);
        $this->forge->createTable('auctions');

        $this->forge->addField([
            'id' => self::ID,
            'auction_id' => self::REF,
            'user_id' => self::REF,
            'amount' => self::CENTS,
            'created_at' => ['type' => 'DATETIME', 'null' => true],
        ]);
        $this->forge->addKey('id', true);
        $this->forge->addKey('auction_id');
        $this->forge->createTable('bids');

        $this->forge->addField([
            'id' => self::ID,
            'buyer_id' => self::REF,
            'listing_id' => self::REF,
            'amount' => self::CENTS,
            'status' => ['type' => 'VARCHAR', 'constraint' => 16, 'default' => 'open'],
            'shipped_at' => ['type' => 'DATETIME', 'null' => true],
            'refunded_at' => ['type' => 'DATETIME', 'null' => true],
        ]);
        $this->forge->addKey('id', true);
        $this->forge->addKey('buyer_id');
        $this->forge->createTable('orders');

        $this->forge->addField([
            'id' => self::ID,
            'user_id' => self::REF,
            'amount' => self::CENTS,
            'iban' => ['type' => 'VARCHAR', 'constraint' => 34],
            'status' => ['type' => 'VARCHAR', 'constraint' => 16, 'default' => 'new'],
            'created_at' => ['type' => 'DATETIME', 'null' => true],
        ]);
        $this->forge->addKey('id', true);
        $this->forge->createTable('payouts');

        $this->forge->addField([
            'id' => self::ID,
            'code' => ['type' => 'VARCHAR', 'constraint' => 24],
            'amount' => self::CENTS,
            'valid_until' => ['type' => 'DATE'],
        ]);
        $this->forge->addKey('id', true);
        $this->forge->addUniqueKey('code');
        $this->forge->createTable('vouchers');

        $this->forge->addField([
            'voucher_id' => self::REF,
            'user_id' => self::REF,
        ]);
        $this->forge->addKey(['voucher_id', 'user_id'], true);
        $this->forge->createTable('voucher_uses');

        $this->forge->addField([
            'id' => self::ID,
            'contest_id' => self::REF,
            'title' => ['type' => 'VARCHAR', 'constraint' => 140],
            'votes' => ['type' => 'INT', 'unsigned' => true, 'default' => 0],
        ]);
        $this->forge->addKey('id', true);
        $this->forge->createTable('contest_entries');

        $this->forge->addField([
            'id' => self::ID,
            'contest_id' => self::REF,
            'entry_id' => self::REF,
            'user_id' => self::REF,
        ]);
        $this->forge->addKey('id', true);
        $this->forge->addUniqueKey(['contest_id', 'user_id']);
        $this->forge->createTable('contest_votes');
    }

    public function down()
    {
        $tables = [
            'contest_votes', 'contest_entries', 'voucher_uses', 'vouchers', 'payouts', 'orders',
            'bids', 'auctions', 'listing_boosts', 'listings', 'account_entries', 'accounts', 'api_tokens',
        ];
        foreach ($tables as $table) {
            $this->forge->dropTable($table, true);
        }
    }
}
""",
        "app/Database/Migrations/2024-03-11-091500_AddCreditAccountProcedure.php": r"""<?php

namespace App\Database\Migrations;

use CodeIgniter\Database\Migration;

class AddCreditAccountProcedure extends Migration
{
    public function up()
    {
        $this->db->query(file_get_contents(APPPATH . 'Database/Procedures/credit_account.sql'));
    }

    public function down()
    {
        $this->db->query('DROP PROCEDURE IF EXISTS credit_account');
    }
}
""",
        "app/Database/Procedures/credit_account.sql": r"""CREATE PROCEDURE credit_account(IN p_user INT UNSIGNED, IN p_amount INT, IN p_memo VARCHAR(120))
BEGIN
  UPDATE accounts SET balance = balance + p_amount WHERE user_id = p_user;
  INSERT INTO account_entries (user_id, amount, memo, created_at) VALUES (p_user, p_amount, p_memo, NOW());
END
""",
        "app/Models/AccountModel.php": r"""<?php

namespace App\Models;

use CodeIgniter\Model;

class AccountModel extends Model
{
    protected $table = 'accounts';
    protected $primaryKey = 'user_id';
    protected $useAutoIncrement = false;
    protected $returnType = 'array';
    protected $allowedFields = ['user_id', 'balance'];

    public function credit(int $userId, int $amount): void
    {
        $this->builder()->where('user_id', $userId)->increment('balance', $amount);
    }

    public function debit(int $userId, int $amount): bool
    {
        $this->builder()
            ->where('user_id', $userId)
            ->where('balance >=', $amount)
            ->set('balance', 'balance - ' . $amount, false)
            ->update();

        return $this->db->affectedRows() === 1;
    }
}
""",
        "app/Models/AuctionModel.php": r"""<?php

namespace App\Models;

use CodeIgniter\Model;

class AuctionModel extends Model
{
    protected $table = 'auctions';
    protected $returnType = 'array';
    protected $allowedFields = ['listing_id', 'current_bid', 'bid_step', 'leader_id', 'ends_at'];
}
""",
        "app/Models/BidModel.php": r"""<?php

namespace App\Models;

use CodeIgniter\Model;

class BidModel extends Model
{
    protected $table = 'bids';
    protected $returnType = 'array';
    protected $useTimestamps = true;
    protected $updatedField = '';
    protected $allowedFields = ['auction_id', 'user_id', 'amount'];
}
""",
        "app/Models/ListingModel.php": r"""<?php

namespace App\Models;

use CodeIgniter\Model;

class ListingModel extends Model
{
    protected $table = 'listings';
    protected $returnType = 'array';
    protected $allowedFields = ['user_id', 'title', 'price', 'boosted_until'];
}
""",
        "app/Models/ListingBoostModel.php": r"""<?php

namespace App\Models;

use CodeIgniter\Model;

class ListingBoostModel extends Model
{
    protected $table = 'listing_boosts';
    protected $returnType = 'array';
    protected $useTimestamps = true;
    protected $updatedField = '';
    protected $allowedFields = ['user_id', 'listing_id'];

    public function usedThisMonth(int $userId): int
    {
        return $this->where('user_id', $userId)->where('created_at >=', date('Y-m-01 00:00:00'))->countAllResults();
    }
}
""",
        "app/Models/OrderModel.php": r"""<?php

namespace App\Models;

use CodeIgniter\Model;

class OrderModel extends Model
{
    protected $table = 'orders';
    protected $returnType = 'array';
    protected $allowedFields = ['buyer_id', 'listing_id', 'amount', 'status', 'shipped_at', 'refunded_at'];
}
""",
        "app/Models/VoucherModel.php": r"""<?php

namespace App\Models;

use CodeIgniter\Model;

class VoucherModel extends Model
{
    protected $table = 'vouchers';
    protected $returnType = 'array';
    protected $allowedFields = ['code', 'amount', 'valid_until'];
}
""",
        "app/Models/ContestEntryModel.php": r"""<?php

namespace App\Models;

use CodeIgniter\Model;

class ContestEntryModel extends Model
{
    protected $table = 'contest_entries';
    protected $returnType = 'array';
    protected $allowedFields = ['contest_id', 'title', 'votes'];
}
""",
        "app/Controllers/ApiController.php": r"""<?php

namespace App\Controllers;

use App\Libraries\CurrentUser;
use App\Models\AccountModel;
use CodeIgniter\API\ResponseTrait;
use CodeIgniter\Controller;
use CodeIgniter\Database\BaseConnection;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\HTTP\ResponseInterface;
use Psr\Log\LoggerInterface;

abstract class ApiController extends Controller
{
    use ResponseTrait;

    protected BaseConnection $db;
    protected AccountModel $accounts;

    public function initController(RequestInterface $request, ResponseInterface $response, LoggerInterface $logger)
    {
        parent::initController($request, $response, $logger);
        $this->db = db_connect();
        $this->accounts = model(AccountModel::class);
    }

    protected function userId(): int
    {
        return CurrentUser::id();
    }
}
""",
        "app/Controllers/Auctions.php": r"""<?php

namespace App\Controllers;

use App\Models\AuctionModel;
use App\Models\BidModel;

class Auctions extends ApiController
{
    public function bid(int $auctionId) // RACE ci_auction_bid
    {
        $bidderId = $this->userId();
        $amount = (int) $this->request->getVar('amount');

        $auctions = model(AuctionModel::class);
        $auction = $auctions->find($auctionId);
        if ($auction === null || $auction['ends_at'] <= date('Y-m-d H:i:s')) {
            return $this->failNotFound('This auction is closed.');
        }
        if ($amount < $auction['current_bid'] + $auction['bid_step']) {
            return $this->failValidationErrors('Your bid is below the minimum.');
        }

        // the amount of a leading bid stays reserved until somebody bids more
        if (! $this->accounts->debit($bidderId, $amount)) {
            return $this->fail('Not enough balance for this bid.', 402);
        }
        if ($auction['leader_id'] !== null) {
            $this->accounts->credit((int) $auction['leader_id'], (int) $auction['current_bid']);
        }
        $auctions->update($auctionId, ['leader_id' => $bidderId, 'current_bid' => $amount]);
        model(BidModel::class)->insert(['auction_id' => $auctionId, 'user_id' => $bidderId, 'amount' => $amount]);

        return $this->respondCreated(['auction' => $auctionId, 'current_bid' => $amount]);
    }
}
""",
        "app/Controllers/Contests.php": r"""<?php

namespace App\Controllers;

use App\Models\ContestEntryModel;

class Contests extends ApiController
{
    public function vote(int $contestId) // CALM ci_contest_vote
    {
        $entries = model(ContestEntryModel::class);
        $entry = $entries->where('contest_id', $contestId)->find((int) $this->request->getVar('entry_id'));
        if ($entry === null) {
            return $this->failNotFound('Unknown contest entry.');
        }

        $this->db->table('contest_votes')->ignore(true)->insert([
            'contest_id' => $contestId,
            'entry_id' => $entry['id'],
            'user_id' => $this->userId(),
        ]);
        if ($this->db->affectedRows() === 0) {
            return $this->failResourceExists('You have already voted in this contest.');
        }

        $entries->builder()->where('id', $entry['id'])->increment('votes');

        return $this->respondCreated(['entry' => (int) $entry['id']]);
    }
}
""",
        "app/Controllers/Listings.php": r"""<?php

namespace App\Controllers;

use App\Models\ListingBoostModel;
use App\Models\ListingModel;

class Listings extends ApiController
{
    private const FREE_BOOSTS = 3;

    public function show(int $listingId)
    {
        $listing = model(ListingModel::class)->find($listingId);

        return $listing === null ? $this->failNotFound('Listing not found.') : $this->respond($listing);
    }

    public function boost(int $listingId) // CALM ci_listing_boost
    {
        $userId = $this->userId();
        $listings = model(ListingModel::class);
        if ($listings->where('user_id', $userId)->find($listingId) === null) {
            return $this->failNotFound('Listing not found.');
        }

        $name = 'boost:' . $userId;
        $row = $this->db->query('SELECT GET_LOCK(?, 3) AS ok', [$name])->getRow();
        if ((int) ($row->ok ?? 0) !== 1) {
            return $this->fail('Please try again in a moment.', 429);
        }
        try {
            $boosts = model(ListingBoostModel::class);
            if ($boosts->usedThisMonth($userId) >= self::FREE_BOOSTS) {
                return $this->failForbidden('No free boosts left this month.');
            }
            $boosts->insert(['user_id' => $userId, 'listing_id' => $listingId]);
            $until = date('Y-m-d H:i:s', strtotime('+3 days'));
            $listings->update($listingId, ['boosted_until' => $until]);

            return $this->respondCreated(['boosted_until' => $until]);
        } finally {
            $this->db->query('SELECT RELEASE_LOCK(?)', [$name]);
        }
    }
}
""",
        "app/Controllers/Orders.php": r"""<?php

namespace App\Controllers;

use App\Models\OrderModel;

class Orders extends ApiController
{
    public function refund(int $orderId) // RACE ci_order_refund
    {
        $orders = model(OrderModel::class);
        $order = $orders->where('buyer_id', $this->userId())->find($orderId);
        if ($order === null) {
            return $this->failNotFound('Order not found.');
        }

        $refundable = $order['status'] === 'paid' && $order['shipped_at'] === null;
        if (! $refundable) {
            return $this->fail('This order can no longer be refunded.', 409);
        }

        $this->db->query('CALL credit_account(?, ?, ?)', [$order['buyer_id'], $order['amount'], 'refund order ' . $orderId]);
        $orders->update($orderId, ['status' => 'refunded', 'refunded_at' => date('Y-m-d H:i:s')]);

        return $this->respond(['refunded' => (int) $order['amount']]);
    }
}
""",
        "app/Controllers/Payouts.php": r"""<?php

namespace App\Controllers;

class Payouts extends ApiController
{
    private const MIN_AMOUNT = 1000;

    public function create() // CALM ci_payout_request
    {
        $userId = $this->userId();
        $amount = (int) $this->request->getVar('amount');
        $iban = strtoupper(str_replace(' ', '', (string) $this->request->getVar('iban')));
        if ($amount < self::MIN_AMOUNT || strlen($iban) < 15) {
            return $this->failValidationErrors('Please enter a valid amount and IBAN.');
        }

        $this->db->transBegin();
        $account = $this->db->query('SELECT user_id, balance FROM accounts WHERE user_id = ? FOR UPDATE', [$userId])->getRowArray();
        if ($account === null || (int) $account['balance'] < $amount) {
            $this->db->transRollback();

            return $this->fail('Your balance is too low.', 422);
        }

        $this->accounts->update($userId, ['balance' => $account['balance'] - $amount]);
        $this->db->table('payouts')->insert([
            'user_id' => $userId,
            'amount' => $amount,
            'iban' => $iban,
            'created_at' => date('Y-m-d H:i:s'),
        ]);
        $payoutId = $this->db->insertID();
        if ($this->db->transStatus() === false) {
            $this->db->transRollback();

            return $this->failServerError('The payout could not be saved.');
        }
        $this->db->transCommit();

        return $this->respondCreated(['id' => $payoutId, 'amount' => $amount]);
    }
}
""",
        "app/Controllers/Vouchers.php": r"""<?php

namespace App\Controllers;

use App\Models\VoucherModel;

class Vouchers extends ApiController
{
    public function redeem() // RACE ci_voucher_redeem
    {
        $userId = $this->userId();
        $code = strtoupper(trim((string) $this->request->getVar('code')));
        $voucher = model(VoucherModel::class)->where('code', $code)->first();
        if ($voucher === null || $voucher['valid_until'] < date('Y-m-d')) {
            return $this->failNotFound('Voucher not found.');
        }

        $use = ['voucher_id' => $voucher['id'], 'user_id' => $userId];
        if ($this->db->table('voucher_uses')->where($use)->countAllResults() > 0) {
            return $this->failResourceExists('You have already used this voucher.');
        }

        $this->db->table('voucher_uses')->ignore(true)->insert($use);
        $this->accounts->credit($userId, (int) $voucher['amount']);

        return $this->respond(['credited' => (int) $voucher['amount']]);
    }
}
""",
    },
    "r9_go": {
        "go.mod": r"""module github.com/skyforge/backend

go 1.22

require (
	github.com/gin-gonic/gin v1.10.0
	github.com/golang-jwt/jwt/v5 v5.2.1
	github.com/redis/go-redis/v9 v9.5.1
	gorm.io/driver/postgres v1.5.7
	gorm.io/gorm v1.25.10
)
""",
        "migrations/0001_init.up.sql": r"""CREATE TABLE players (
    id            BIGSERIAL PRIMARY KEY,
    nickname      VARCHAR(24) NOT NULL UNIQUE,
    gems          BIGINT      NOT NULL DEFAULT 0,
    best_score    BIGINT      NOT NULL DEFAULT 0,
    streak        INT         NOT NULL DEFAULT 0,
    last_claim_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE apple_receipts (
    id             BIGSERIAL PRIMARY KEY,
    player_id      BIGINT      NOT NULL REFERENCES players (id),
    transaction_id VARCHAR(64) NOT NULL,
    product_id     VARCHAR(64) NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_apple_receipts_transaction ON apple_receipts (transaction_id);
CREATE INDEX idx_apple_receipts_player ON apple_receipts (player_id);

CREATE TABLE google_purchases (
    purchase_token VARCHAR(255) PRIMARY KEY,
    player_id      BIGINT      NOT NULL REFERENCES players (id),
    product_id     VARCHAR(64) NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE gem_transfers (
    id           BIGSERIAL PRIMARY KEY,
    sender_id    BIGINT      NOT NULL REFERENCES players (id),
    recipient_id BIGINT      NOT NULL REFERENCES players (id),
    amount       BIGINT      NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE guilds (
    id       BIGSERIAL PRIMARY KEY,
    name     VARCHAR(40) NOT NULL UNIQUE,
    capacity INT         NOT NULL DEFAULT 30
);

CREATE TABLE guild_members (
    player_id  BIGINT PRIMARY KEY REFERENCES players (id),
    guild_id   BIGINT      NOT NULL REFERENCES guilds (id),
    role       VARCHAR(16) NOT NULL DEFAULT 'member',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_guild_members_guild ON guild_members (guild_id);

CREATE TABLE inventory_items (
    id         BIGSERIAL PRIMARY KEY,
    player_id  BIGINT      NOT NULL REFERENCES players (id),
    sku        VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_inventory_items_player ON inventory_items (player_id);

CREATE TABLE skin_drops (
    id        BIGSERIAL PRIMARY KEY,
    sku       VARCHAR(64) NOT NULL,
    opens_at  TIMESTAMPTZ NOT NULL,
    closes_at TIMESTAMPTZ NOT NULL
);
""",
        "cmd/server/main.go": r"""package main

import (
	"log"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/skyforge/backend/internal/handler"
	"github.com/skyforge/backend/internal/middleware"
	"github.com/skyforge/backend/internal/service"
	"github.com/skyforge/backend/internal/storekit"
)

func main() {
	db, err := gorm.Open(postgres.Open(os.Getenv("DATABASE_URL")), &gorm.Config{})
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: os.Getenv("REDIS_ADDR")})
	stores := storekit.NewClient(os.Getenv("STOREKIT_PROXY_URL"))

	iap := handler.NewIAPHandler(service.NewIAPService(db, stores))
	rewards := handler.NewRewardHandler(service.NewRewardService(db))
	shop := handler.NewShopHandler(db)
	social := handler.NewSocialHandler(db)
	guilds := handler.NewGuildHandler(db)
	drops := handler.NewDropHandler(db, rdb)
	scores := handler.NewScoreHandler(db, rdb)

	r := gin.Default()
	v1 := r.Group("/v1", middleware.Auth([]byte(os.Getenv("JWT_SECRET"))))
	v1.POST("/iap/apple", iap.Apple)
	v1.POST("/iap/google", iap.Google)
	v1.POST("/rewards/daily", rewards.Daily)
	v1.POST("/shop/purchases", shop.Buy)
	v1.POST("/friends/gems", social.SendGems)
	v1.POST("/guilds/:id/members", guilds.Join)
	v1.POST("/drops/:id/claims", drops.Claim)
	v1.POST("/scores", scores.Submit)

	log.Fatal(r.Run(":8080"))
}
""",
        "internal/model/model.go": r"""package model

import "time"

type Player struct {
	ID          uint64 `gorm:"primaryKey"`
	Nickname    string `gorm:"size:24;uniqueIndex"`
	Gems        int64
	BestScore   int64
	Streak      int
	LastClaimAt *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type AppleReceipt struct {
	ID            uint64 `gorm:"primaryKey"`
	PlayerID      uint64 `gorm:"index"`
	TransactionID string `gorm:"size:64;index"`
	ProductID     string `gorm:"size:64"`
	CreatedAt     time.Time
}

type GooglePurchase struct {
	PurchaseToken string `gorm:"primaryKey;size:255"`
	PlayerID      uint64
	ProductID     string `gorm:"size:64"`
	CreatedAt     time.Time
}

type GemTransfer struct {
	ID          uint64 `gorm:"primaryKey"`
	SenderID    uint64
	RecipientID uint64
	Amount      int64
	CreatedAt   time.Time
}

type Guild struct {
	ID       uint64 `gorm:"primaryKey"`
	Name     string `gorm:"size:40;uniqueIndex"`
	Capacity int
}

type GuildMember struct {
	PlayerID  uint64    `gorm:"primaryKey;autoIncrement:false" json:"player_id"`
	GuildID   uint64    `gorm:"index" json:"guild_id"`
	Role      string    `gorm:"size:16" json:"role"`
	CreatedAt time.Time `json:"joined_at"`
}

type InventoryItem struct {
	ID        uint64 `gorm:"primaryKey"`
	PlayerID  uint64 `gorm:"index"`
	SKU       string `gorm:"size:64"`
	CreatedAt time.Time
}

type SkinDrop struct {
	ID       uint64 `gorm:"primaryKey"`
	SKU      string `gorm:"size:64"`
	OpensAt  time.Time
	ClosesAt time.Time
}
""",
        "internal/middleware/auth.go": r"""package middleware

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

const playerKey = "playerID"

func Auth(secret []byte) gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
		var claims jwt.RegisteredClaims
		_, err := jwt.ParseWithClaims(raw, &claims, func(*jwt.Token) (any, error) {
			return secret, nil
		}, jwt.WithValidMethods([]string{"HS256"}))
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "login required"})
			return
		}
		id, err := strconv.ParseUint(claims.Subject, 10, 64)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "login required"})
			return
		}
		c.Set(playerKey, id)
		c.Next()
	}
}

func PlayerID(c *gin.Context) uint64 {
	return c.GetUint64(playerKey)
}
""",
        "internal/storekit/client.go": r"""package storekit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Transaction is what the stores tell us about a completed purchase.
type Transaction struct {
	ID        string `json:"transaction_id"`
	ProductID string `json:"product_id"`
}

// Client talks to the internal proxy that holds the App Store and Play credentials.
type Client struct {
	baseURL string
	http    *http.Client
}

func NewClient(baseURL string) *Client {
	return &Client{baseURL: baseURL, http: &http.Client{Timeout: 10 * time.Second}}
}

func (c *Client) Apple(ctx context.Context, receipt string) (Transaction, error) {
	return c.verify(ctx, "/apple/verify", map[string]string{"receipt": receipt})
}

func (c *Client) Google(ctx context.Context, productID, token string) (Transaction, error) {
	return c.verify(ctx, "/google/verify", map[string]string{"product_id": productID, "token": token})
}

func (c *Client) verify(ctx context.Context, path string, body map[string]string) (Transaction, error) {
	var out Transaction
	payload, err := json.Marshal(body)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return out, fmt.Errorf("storekit: %s returned %d", path, res.StatusCode)
	}
	return out, json.NewDecoder(res.Body).Decode(&out)
}
""",
        "internal/service/errors.go": r"""package service

import "errors"

var (
	ErrInvalidReceipt  = errors.New("receipt could not be verified")
	ErrUnknownProduct  = errors.New("unknown product")
	ErrAlreadyRedeemed = errors.New("this purchase has already been credited")
	ErrAlreadyClaimed  = errors.New("the daily reward has already been claimed")
)
""",
        "internal/service/iap.go": r"""package service

import (
	"context"
	"errors"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/skyforge/backend/internal/model"
	"github.com/skyforge/backend/internal/storekit"
)

var gemPacks = map[string]int64{
	"gems.small":  80,
	"gems.medium": 500,
	"gems.large":  1200,
}

type IAPService struct {
	db     *gorm.DB
	stores *storekit.Client
}

func NewIAPService(db *gorm.DB, stores *storekit.Client) *IAPService {
	return &IAPService{db: db, stores: stores}
}

func (s *IAPService) balance(ctx context.Context, playerID uint64) (int64, error) {
	var player model.Player
	err := s.db.WithContext(ctx).Select("gems").First(&player, playerID).Error
	return player.Gems, err
}

func (s *IAPService) RedeemApple(ctx context.Context, playerID uint64, receipt string) (int64, error) { // RACE go_iap_apple
	purchase, err := s.stores.Apple(ctx, receipt)
	if err != nil {
		return 0, ErrInvalidReceipt
	}
	gems, ok := gemPacks[purchase.ProductID]
	if !ok {
		return 0, ErrUnknownProduct
	}

	var seen model.AppleReceipt
	err = s.db.WithContext(ctx).Where("transaction_id = ?", purchase.ID).First(&seen).Error
	if err == nil {
		return 0, ErrAlreadyRedeemed
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, err
	}

	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		row := model.AppleReceipt{PlayerID: playerID, TransactionID: purchase.ID, ProductID: purchase.ProductID}
		if err := tx.Create(&row).Error; err != nil {
			return err
		}
		return tx.Model(&model.Player{}).Where("id = ?", playerID).Update("gems", gorm.Expr("gems + ?", gems)).Error
	})
	if err != nil {
		return 0, err
	}
	return s.balance(ctx, playerID)
}

func (s *IAPService) RedeemGoogle(ctx context.Context, playerID uint64, productID, token string) (int64, error) { // CALM go_iap_google
	purchase, err := s.stores.Google(ctx, productID, token)
	if err != nil {
		return 0, ErrInvalidReceipt
	}
	gems, ok := gemPacks[purchase.ProductID]
	if !ok {
		return 0, ErrUnknownProduct
	}

	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		row := model.GooglePurchase{PurchaseToken: token, PlayerID: playerID, ProductID: purchase.ProductID}
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrAlreadyRedeemed
		}
		return tx.Exec("UPDATE players SET gems = gems + ?, updated_at = now() WHERE id = ?", gems, playerID).Error
	})
	if err != nil {
		return 0, err
	}
	return s.balance(ctx, playerID)
}
""",
        "internal/service/reward.go": r"""package service

import (
	"context"
	"sync"
	"time"

	"gorm.io/gorm"

	"github.com/skyforge/backend/internal/model"
)

var dailyGems = []int64{10, 15, 20, 25, 30, 40, 100}

type DailyReward struct {
	Day  int   `json:"day"`
	Gems int64 `json:"gems"`
}

type RewardService struct {
	db *gorm.DB
	mu sync.Mutex
}

func NewRewardService(db *gorm.DB) *RewardService {
	return &RewardService{db: db}
}

func sameDay(a, b time.Time) bool {
	return a.UTC().Format(time.DateOnly) == b.UTC().Format(time.DateOnly)
}

func (s RewardService) ClaimDaily(ctx context.Context, playerID uint64) (DailyReward, error) { // RACE go_daily_reward
	s.mu.Lock()
	defer s.mu.Unlock()

	var player model.Player
	if err := s.db.WithContext(ctx).First(&player, playerID).Error; err != nil {
		return DailyReward{}, err
	}

	now := time.Now()
	day := 1
	if player.LastClaimAt != nil {
		if sameDay(*player.LastClaimAt, now) {
			return DailyReward{}, ErrAlreadyClaimed
		}
		if sameDay(player.LastClaimAt.AddDate(0, 0, 1), now) {
			day = player.Streak%len(dailyGems) + 1
		}
	}

	reward := DailyReward{Day: day, Gems: dailyGems[day-1]}
	err := s.db.WithContext(ctx).Model(&player).Updates(map[string]any{
		"gems":          gorm.Expr("gems + ?", reward.Gems),
		"streak":        day,
		"last_claim_at": now,
	}).Error
	return reward, err
}
""",
        "internal/handler/iap.go": r"""package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/skyforge/backend/internal/middleware"
	"github.com/skyforge/backend/internal/service"
)

type IAPHandler struct {
	iap *service.IAPService
}

func NewIAPHandler(iap *service.IAPService) *IAPHandler {
	return &IAPHandler{iap: iap}
}

func (h *IAPHandler) Apple(c *gin.Context) {
	var req struct {
		Receipt string `json:"receipt" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "receipt is required"})
		return
	}
	gems, err := h.iap.RedeemApple(c.Request.Context(), middleware.PlayerID(c), req.Receipt)
	if err != nil {
		iapError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"gems": gems})
}

func (h *IAPHandler) Google(c *gin.Context) {
	var req struct {
		ProductID     string `json:"product_id" binding:"required"`
		PurchaseToken string `json:"purchase_token" binding:"required,max=255"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "product_id and purchase_token are required"})
		return
	}
	gems, err := h.iap.RedeemGoogle(c.Request.Context(), middleware.PlayerID(c), req.ProductID, req.PurchaseToken)
	if err != nil {
		iapError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"gems": gems})
}

func iapError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrAlreadyRedeemed):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, service.ErrInvalidReceipt), errors.Is(err, service.ErrUnknownProduct):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "purchase could not be processed"})
	}
}
""",
        "internal/handler/reward.go": r"""package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/skyforge/backend/internal/middleware"
	"github.com/skyforge/backend/internal/service"
)

type RewardHandler struct {
	rewards *service.RewardService
}

func NewRewardHandler(rewards *service.RewardService) *RewardHandler {
	return &RewardHandler{rewards: rewards}
}

func (h *RewardHandler) Daily(c *gin.Context) {
	reward, err := h.rewards.ClaimDaily(c.Request.Context(), middleware.PlayerID(c))
	if errors.Is(err, service.ErrAlreadyClaimed) {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "reward could not be claimed"})
		return
	}
	c.JSON(http.StatusOK, reward)
}
""",
        "internal/handler/shop.go": r"""package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/skyforge/backend/internal/middleware"
	"github.com/skyforge/backend/internal/model"
)

var errNotEnoughGems = errors.New("not enough gems")

var catalog = map[string]int64{
	"mount.griffin":   900,
	"skin.nightblade": 650,
	"chest.rare":      120,
}

type ShopHandler struct {
	db *gorm.DB
}

func NewShopHandler(db *gorm.DB) *ShopHandler {
	return &ShopHandler{db: db}
}

func (h *ShopHandler) Buy(c *gin.Context) { // CALM go_shop_buy
	var req struct {
		SKU string `json:"sku" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "sku is required"})
		return
	}
	price, ok := catalog[req.SKU]
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "unknown item"})
		return
	}

	var player model.Player
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&player, middleware.PlayerID(c)).Error; err != nil {
			return err
		}
		if player.Gems < price {
			return errNotEnoughGems
		}
		player.Gems -= price
		if err := tx.Model(&player).Select("gems").Updates(&player).Error; err != nil {
			return err
		}
		return tx.Create(&model.InventoryItem{PlayerID: player.ID, SKU: req.SKU}).Error
	})
	switch {
	case errors.Is(err, errNotEnoughGems):
		c.JSON(http.StatusPaymentRequired, gin.H{"error": err.Error(), "gems": player.Gems})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "purchase failed"})
	default:
		c.JSON(http.StatusCreated, gin.H{"sku": req.SKU, "gems": player.Gems})
	}
}
""",
        "internal/handler/social.go": r"""package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/skyforge/backend/internal/middleware"
	"github.com/skyforge/backend/internal/model"
)

type SocialHandler struct {
	db *gorm.DB
}

func NewSocialHandler(db *gorm.DB) *SocialHandler {
	return &SocialHandler{db: db}
}

type sendGemsRequest struct {
	To     string `json:"to" binding:"required"`
	Amount int64  `json:"amount" binding:"required,min=1,max=1000"`
}

func (h *SocialHandler) SendGems(c *gin.Context) { // RACE go_gem_gift
	var req sendGemsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tx := h.db.WithContext(c.Request.Context()).Begin()
	defer tx.Rollback()

	var sender, friend model.Player
	if err := tx.First(&sender, middleware.PlayerID(c)).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "player not found"})
		return
	}
	if sender.Gems < req.Amount {
		c.JSON(http.StatusPaymentRequired, gin.H{"error": "not enough gems", "gems": sender.Gems})
		return
	}
	if err := tx.Where("nickname = ? AND id <> ?", req.To, sender.ID).First(&friend).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "friend not found"})
		return
	}

	tx.Model(&sender).UpdateColumn("gems", gorm.Expr("gems - ?", req.Amount))
	tx.Model(&friend).UpdateColumn("gems", gorm.Expr("gems + ?", req.Amount))
	tx.Create(&model.GemTransfer{SenderID: sender.ID, RecipientID: friend.ID, Amount: req.Amount})
	if err := tx.Commit().Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "gift failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"sent": req.Amount, "to": friend.Nickname})
}
""",
        "internal/handler/guild.go": r"""package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/skyforge/backend/internal/middleware"
	"github.com/skyforge/backend/internal/model"
)

type GuildHandler struct {
	db *gorm.DB
}

func NewGuildHandler(db *gorm.DB) *GuildHandler {
	return &GuildHandler{db: db}
}

func (h *GuildHandler) Join(c *gin.Context) { // RACE go_guild_join
	db := h.db.WithContext(c.Request.Context())

	var guild model.Guild
	if err := db.Where("id = ?", c.Param("id")).First(&guild).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "guild not found"})
		return
	}
	var members int64
	if err := db.Model(&model.GuildMember{}).Where("guild_id = ?", guild.ID).Count(&members).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "try again later"})
		return
	}
	if free := int64(guild.Capacity) - members; free <= 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "guild is full"})
		return
	}

	member := model.GuildMember{PlayerID: middleware.PlayerID(c), GuildID: guild.ID, Role: "member"}
	if err := db.Create(&member).Error; err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "leave your current guild first"})
		return
	}
	c.JSON(http.StatusCreated, member)
}
""",
        "internal/handler/drop.go": r"""package handler

import (
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"

	"github.com/skyforge/backend/internal/middleware"
	"github.com/skyforge/backend/internal/model"
)

// DropHandler hands out limited skins. The ops tool writes drop:<id>:left before a drop opens.
type DropHandler struct {
	db  *gorm.DB
	rdb *redis.Client
}

func NewDropHandler(db *gorm.DB, rdb *redis.Client) *DropHandler {
	return &DropHandler{db: db, rdb: rdb}
}

func (h *DropHandler) Claim(c *gin.Context) { // CALM go_skin_drop
	ctx := c.Request.Context()
	playerID := middleware.PlayerID(c)
	now := time.Now()

	var drop model.SkinDrop
	err := h.db.WithContext(ctx).Where("id = ? AND opens_at <= ? AND closes_at > ?", c.Param("id"), now, now).First(&drop).Error
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "drop is not open"})
		return
	}

	owners := fmt.Sprintf("drop:%d:owners", drop.ID)
	left := fmt.Sprintf("drop:%d:left", drop.ID)
	added, err := h.rdb.SAdd(ctx, owners, playerID).Result()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "try again later"})
		return
	}
	if added == 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "you already have this skin"})
		return
	}
	n, err := h.rdb.Decr(ctx, left).Result()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "try again later"})
		return
	}
	if n < 0 {
		h.rdb.Incr(ctx, left)
		h.rdb.SRem(ctx, owners, playerID)
		c.JSON(http.StatusGone, gin.H{"error": "all skins are gone"})
		return
	}

	if err := h.db.WithContext(ctx).Create(&model.InventoryItem{PlayerID: playerID, SKU: drop.SKU}).Error; err != nil {
		h.rdb.Incr(ctx, left)
		h.rdb.SRem(ctx, owners, playerID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "claim failed"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"sku": drop.SKU, "left": n})
}
""",
        "internal/handler/score.go": r"""package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"

	"github.com/skyforge/backend/internal/middleware"
	"github.com/skyforge/backend/internal/model"
)

type ScoreHandler struct {
	db  *gorm.DB
	rdb *redis.Client
}

func NewScoreHandler(db *gorm.DB, rdb *redis.Client) *ScoreHandler {
	return &ScoreHandler{db: db, rdb: rdb}
}

func (h *ScoreHandler) Submit(c *gin.Context) { // CALM go_score_submit
	var req struct {
		Score int64 `json:"score" binding:"required,min=1"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "score is required"})
		return
	}

	ctx := c.Request.Context()
	var player model.Player
	if err := h.db.WithContext(ctx).First(&player, middleware.PlayerID(c)).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "player not found"})
		return
	}
	if req.Score <= player.BestScore {
		c.JSON(http.StatusOK, gin.H{"best": player.BestScore, "improved": false})
		return
	}

	if err := h.db.WithContext(ctx).Model(&player).Update("best_score", req.Score).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "score could not be saved"})
		return
	}
	h.rdb.ZAdd(ctx, "leaderboard", redis.Z{Score: float64(req.Score), Member: player.ID})
	c.JSON(http.StatusOK, gin.H{"best": req.Score, "improved": true})
}
""",
    },
    "r9_dotnet": {
        "Lumiere.Api.csproj": r"""<Project Sdk="Microsoft.NET.Sdk.Web">

  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="8.0.5" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.SqlServer" Version="8.0.5" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.Design" Version="8.0.5" PrivateAssets="all" />
  </ItemGroup>

</Project>
""",
        "appsettings.json": r"""{
  "ConnectionStrings": {
    "Cinema": "Server=localhost;Database=Lumiere;Trusted_Connection=True;TrustServerCertificate=True"
  },
  "Auth": {
    "Authority": "https://login.lumiere.example",
    "Audience": "lumiere-api"
  }
}
""",
        "Program.cs": r"""using Lumiere.Api.Data;
using Lumiere.Api.Infrastructure;
using Lumiere.Api.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<CinemaContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("Cinema")));

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddScoped<BookingService>();
builder.Services.AddScoped<LoyaltyService>();
builder.Services.AddScoped<VoucherService>();

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = builder.Configuration["Auth:Authority"];
        options.Audience = builder.Configuration["Auth:Audience"];
        options.MapInboundClaims = false;
    });
builder.Services.AddAuthorization();
builder.Services.AddControllers(options => options.Filters.Add<DomainExceptionFilter>());

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

app.Run();
""",
        "Infrastructure/DomainException.cs": r"""namespace Lumiere.Api.Infrastructure;

public class DomainException : Exception
{
    public DomainException(string message, int status = StatusCodes.Status422UnprocessableEntity) : base(message)
    {
        Status = status;
    }

    public int Status { get; }
}
""",
        "Infrastructure/DomainExceptionFilter.cs": r"""using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace Lumiere.Api.Infrastructure;

public class DomainExceptionFilter : IExceptionFilter
{
    public void OnException(ExceptionContext context)
    {
        if (context.Exception is DomainException e)
        {
            context.Result = new ObjectResult(new { error = e.Message }) { StatusCode = e.Status };
            context.ExceptionHandled = true;
        }
    }
}
""",
        "Infrastructure/ClaimsPrincipalExtensions.cs": r"""using System.Security.Claims;

namespace Lumiere.Api.Infrastructure;

public static class ClaimsPrincipalExtensions
{
    public static int GetCustomerId(this ClaimsPrincipal user) => int.Parse(user.FindFirstValue("sub")!);
}
""",
        "Models/Customer.cs": r"""namespace Lumiere.Api.Models;

public class Customer
{
    public int Id { get; set; }
    public required string Email { get; set; }
    public int Points { get; set; }
    public decimal WalletBalance { get; set; }
}

public class PointEntry
{
    public int Id { get; set; }
    public int CustomerId { get; set; }
    public int Delta { get; set; }
    public required string Reason { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

public class NotificationPreference
{
    public int Id { get; set; }
    public int CustomerId { get; set; }
    public bool EmailOffers { get; set; }
    public bool PushReminders { get; set; }
    public string Language { get; set; } = "en";
}
""",
        "Models/Showtime.cs": r"""namespace Lumiere.Api.Models;

public class Showtime
{
    public int Id { get; set; }
    public required string MovieTitle { get; set; }
    public DateTimeOffset StartsAt { get; set; }
    public decimal Price { get; set; }
    public int StandbyLimit { get; set; }
}

public class StandbyEntry
{
    public int Id { get; set; }
    public int ShowtimeId { get; set; }
    public int CustomerId { get; set; }
    public int Position { get; set; }
    public DateTimeOffset JoinedAt { get; set; }
}
""",
        "Models/Ticket.cs": r"""namespace Lumiere.Api.Models;

public enum TicketStatus
{
    Reserved = 0,
    Paid = 1,
    Refunded = 2,
}

public class Ticket
{
    public int Id { get; set; }
    public int ShowtimeId { get; set; }
    public Showtime Showtime { get; set; } = null!;
    public int CustomerId { get; set; }
    public required string SeatNumber { get; set; }
    public decimal Price { get; set; }
    public TicketStatus Status { get; set; }
    public string? PaymentReference { get; set; }
    public int? VoucherId { get; set; }
    public DateTimeOffset? RefundedAt { get; set; }
}
""",
        "Models/GiftCard.cs": r"""namespace Lumiere.Api.Models;

public class GiftCard
{
    public int Id { get; set; }
    public required string Code { get; set; }
    public decimal Balance { get; set; }
    public DateOnly ExpiresOn { get; set; }
    public int Version { get; set; }
}
""",
        "Models/Voucher.cs": r"""namespace Lumiere.Api.Models;

public class Voucher
{
    public int Id { get; set; }
    public required string Code { get; set; }
    public decimal Discount { get; set; }
    public int MaxUses { get; set; }
    public int TimesUsed { get; set; }
    public DateOnly ExpiresOn { get; set; }
}
""",
        "Data/CinemaContext.cs": r"""using Lumiere.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Lumiere.Api.Data;

public class CinemaContext : DbContext
{
    public CinemaContext(DbContextOptions<CinemaContext> options) : base(options)
    {
    }

    public DbSet<Customer> Customers => Set<Customer>();
    public DbSet<PointEntry> PointEntries => Set<PointEntry>();
    public DbSet<NotificationPreference> NotificationPreferences => Set<NotificationPreference>();
    public DbSet<Showtime> Showtimes => Set<Showtime>();
    public DbSet<StandbyEntry> StandbyEntries => Set<StandbyEntry>();
    public DbSet<Ticket> Tickets => Set<Ticket>();
    public DbSet<GiftCard> GiftCards => Set<GiftCard>();
    public DbSet<Voucher> Vouchers => Set<Voucher>();

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.Entity<Customer>(e =>
        {
            e.Property(c => c.Email).HasMaxLength(190);
            e.HasIndex(c => c.Email).IsUnique();
            e.Property(c => c.WalletBalance).HasPrecision(10, 2);
        });
        model.Entity<PointEntry>().Property(p => p.Reason).HasMaxLength(60);
        model.Entity<NotificationPreference>(e =>
        {
            e.HasIndex(p => p.CustomerId);
            e.Property(p => p.Language).HasMaxLength(5);
        });
        model.Entity<Showtime>(e =>
        {
            e.Property(s => s.MovieTitle).HasMaxLength(200);
            e.Property(s => s.Price).HasPrecision(10, 2);
        });
        model.Entity<StandbyEntry>().HasIndex(s => new { s.ShowtimeId, s.CustomerId });
        model.Entity<Ticket>(e =>
        {
            e.Property(t => t.SeatNumber).HasMaxLength(6);
            e.Property(t => t.Price).HasPrecision(10, 2);
            e.Property(t => t.PaymentReference).HasMaxLength(60);
            e.HasIndex(t => new { t.ShowtimeId, t.SeatNumber }).IsUnique().HasFilter("[Status] <> 2");
        });
        model.Entity<GiftCard>(e =>
        {
            e.Property(g => g.Code).HasMaxLength(20);
            e.HasIndex(g => g.Code).IsUnique();
            e.Property(g => g.Balance).HasPrecision(10, 2);
            e.Property(g => g.Version).HasDefaultValue(0);
        });
        model.Entity<Voucher>(e =>
        {
            e.Property(v => v.Code).HasMaxLength(20);
            e.HasIndex(v => v.Code).IsUnique();
            e.Property(v => v.Discount).HasPrecision(10, 2);
        });
    }
}
""",
        "Data/Migrations/20240318101500_Initial.cs": r"""using System;
using Lumiere.Api.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Lumiere.Api.Data.Migrations;

[DbContext(typeof(CinemaContext))]
[Migration("20240318101500_Initial")]
public partial class Initial : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "Customers",
            columns: table => new
            {
                Id = table.Column<int>(nullable: false).Annotation("SqlServer:Identity", "1, 1"),
                Email = table.Column<string>(maxLength: 190, nullable: false),
                Points = table.Column<int>(nullable: false),
                WalletBalance = table.Column<decimal>(precision: 10, scale: 2, nullable: false),
            },
            constraints: table => table.PrimaryKey("PK_Customers", x => x.Id));

        migrationBuilder.CreateTable(
            name: "PointEntries",
            columns: table => new
            {
                Id = table.Column<int>(nullable: false).Annotation("SqlServer:Identity", "1, 1"),
                CustomerId = table.Column<int>(nullable: false),
                Delta = table.Column<int>(nullable: false),
                Reason = table.Column<string>(maxLength: 60, nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(nullable: false),
            },
            constraints: table => table.PrimaryKey("PK_PointEntries", x => x.Id));

        migrationBuilder.CreateTable(
            name: "NotificationPreferences",
            columns: table => new
            {
                Id = table.Column<int>(nullable: false).Annotation("SqlServer:Identity", "1, 1"),
                CustomerId = table.Column<int>(nullable: false),
                EmailOffers = table.Column<bool>(nullable: false),
                PushReminders = table.Column<bool>(nullable: false),
                Language = table.Column<string>(maxLength: 5, nullable: false),
            },
            constraints: table => table.PrimaryKey("PK_NotificationPreferences", x => x.Id));

        migrationBuilder.CreateTable(
            name: "Showtimes",
            columns: table => new
            {
                Id = table.Column<int>(nullable: false).Annotation("SqlServer:Identity", "1, 1"),
                MovieTitle = table.Column<string>(maxLength: 200, nullable: false),
                StartsAt = table.Column<DateTimeOffset>(nullable: false),
                Price = table.Column<decimal>(precision: 10, scale: 2, nullable: false),
                StandbyLimit = table.Column<int>(nullable: false),
            },
            constraints: table => table.PrimaryKey("PK_Showtimes", x => x.Id));

        migrationBuilder.CreateTable(
            name: "StandbyEntries",
            columns: table => new
            {
                Id = table.Column<int>(nullable: false).Annotation("SqlServer:Identity", "1, 1"),
                ShowtimeId = table.Column<int>(nullable: false),
                CustomerId = table.Column<int>(nullable: false),
                Position = table.Column<int>(nullable: false),
                JoinedAt = table.Column<DateTimeOffset>(nullable: false),
            },
            constraints: table => table.PrimaryKey("PK_StandbyEntries", x => x.Id));

        migrationBuilder.CreateTable(
            name: "GiftCards",
            columns: table => new
            {
                Id = table.Column<int>(nullable: false).Annotation("SqlServer:Identity", "1, 1"),
                Code = table.Column<string>(maxLength: 20, nullable: false),
                Balance = table.Column<decimal>(precision: 10, scale: 2, nullable: false),
                ExpiresOn = table.Column<DateOnly>(nullable: false),
                Version = table.Column<int>(nullable: false, defaultValue: 0),
            },
            constraints: table => table.PrimaryKey("PK_GiftCards", x => x.Id));

        migrationBuilder.CreateTable(
            name: "Vouchers",
            columns: table => new
            {
                Id = table.Column<int>(nullable: false).Annotation("SqlServer:Identity", "1, 1"),
                Code = table.Column<string>(maxLength: 20, nullable: false),
                Discount = table.Column<decimal>(precision: 10, scale: 2, nullable: false),
                MaxUses = table.Column<int>(nullable: false),
                TimesUsed = table.Column<int>(nullable: false),
                ExpiresOn = table.Column<DateOnly>(nullable: false),
            },
            constraints: table => table.PrimaryKey("PK_Vouchers", x => x.Id));

        migrationBuilder.CreateTable(
            name: "Tickets",
            columns: table => new
            {
                Id = table.Column<int>(nullable: false).Annotation("SqlServer:Identity", "1, 1"),
                ShowtimeId = table.Column<int>(nullable: false),
                CustomerId = table.Column<int>(nullable: false),
                SeatNumber = table.Column<string>(maxLength: 6, nullable: false),
                Price = table.Column<decimal>(precision: 10, scale: 2, nullable: false),
                Status = table.Column<int>(nullable: false),
                PaymentReference = table.Column<string>(maxLength: 60, nullable: true),
                VoucherId = table.Column<int>(nullable: true),
                RefundedAt = table.Column<DateTimeOffset>(nullable: true),
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Tickets", x => x.Id);
                table.ForeignKey("FK_Tickets_Showtimes_ShowtimeId", x => x.ShowtimeId, "Showtimes", "Id");
            });

        migrationBuilder.CreateIndex("IX_Customers_Email", "Customers", "Email", unique: true);
        migrationBuilder.CreateIndex("IX_GiftCards_Code", "GiftCards", "Code", unique: true);
        migrationBuilder.CreateIndex("IX_NotificationPreferences_CustomerId", "NotificationPreferences", "CustomerId");
        migrationBuilder.CreateIndex(
            name: "IX_StandbyEntries_ShowtimeId_CustomerId",
            table: "StandbyEntries",
            columns: new[] { "ShowtimeId", "CustomerId" });
        migrationBuilder.CreateIndex(
            name: "IX_Tickets_ShowtimeId_SeatNumber",
            table: "Tickets",
            columns: new[] { "ShowtimeId", "SeatNumber" },
            unique: true,
            filter: "[Status] <> 2");
        migrationBuilder.CreateIndex("IX_Vouchers_Code", "Vouchers", "Code", unique: true);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable("Tickets");
        migrationBuilder.DropTable("Vouchers");
        migrationBuilder.DropTable("GiftCards");
        migrationBuilder.DropTable("StandbyEntries");
        migrationBuilder.DropTable("Showtimes");
        migrationBuilder.DropTable("NotificationPreferences");
        migrationBuilder.DropTable("PointEntries");
        migrationBuilder.DropTable("Customers");
    }
}
""",
        "Services/BookingService.cs": r"""using Lumiere.Api.Data;
using Lumiere.Api.Infrastructure;
using Lumiere.Api.Models;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

namespace Lumiere.Api.Services;

public class BookingService
{
    private readonly CinemaContext _db;
    private readonly TimeProvider _clock;

    public BookingService(CinemaContext db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
    }

    public async Task<Ticket> BookAsync(int customerId, int showtimeId, string seatNumber) // CALM cs_seat_book
    {
        var showtime = await _db.Showtimes.FindAsync(showtimeId)
            ?? throw new DomainException("Unknown showtime", StatusCodes.Status404NotFound);
        if (showtime.StartsAt <= _clock.GetUtcNow())
        {
            throw new DomainException("Booking is closed", StatusCodes.Status410Gone);
        }

        var taken = await _db.Tickets.AnyAsync(t =>
            t.ShowtimeId == showtimeId && t.SeatNumber == seatNumber && t.Status != TicketStatus.Refunded);
        if (taken)
        {
            throw new DomainException($"Seat {seatNumber} is taken", StatusCodes.Status409Conflict);
        }

        var ticket = new Ticket
        {
            ShowtimeId = showtimeId,
            CustomerId = customerId,
            SeatNumber = seatNumber,
            Price = showtime.Price,
            Status = TicketStatus.Reserved,
        };
        _db.Tickets.Add(ticket);
        try
        {
            await _db.SaveChangesAsync();
        }
        catch (DbUpdateException e) when (e.InnerException is SqlException { Number: 2601 or 2627 })
        {
            throw new DomainException($"Seat {seatNumber} is taken", StatusCodes.Status409Conflict);
        }

        return ticket;
    }
}
""",
        "Services/LoyaltyService.cs": r"""using System.Security.Cryptography;
using Lumiere.Api.Data;
using Lumiere.Api.Infrastructure;
using Lumiere.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Lumiere.Api.Services;

public class LoyaltyService
{
    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private readonly CinemaContext _db;
    private readonly TimeProvider _clock;

    public LoyaltyService(CinemaContext db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
    }

    /// <summary>Turns points into a personal voucher, 100 points are worth 1.00.</summary>
    public async Task<Voucher> RedeemAsync(int customerId, int points) // CALM cs_points_redeem
    {
        await using var tx = await _db.Database.BeginTransactionAsync();

        var charged = await _db.Customers
            .Where(c => c.Id == customerId && c.Points >= points)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.Points, c => c.Points - points));
        if (charged == 0)
        {
            throw new DomainException("Not enough points");
        }

        var now = _clock.GetUtcNow();
        var voucher = new Voucher
        {
            Code = RandomNumberGenerator.GetString(Alphabet, 12),
            Discount = points / 100m,
            MaxUses = 1,
            ExpiresOn = DateOnly.FromDateTime(now.UtcDateTime.AddMonths(6)),
        };
        _db.Vouchers.Add(voucher);
        _db.PointEntries.Add(new PointEntry { CustomerId = customerId, Delta = -points, Reason = "voucher", CreatedAt = now });
        await _db.SaveChangesAsync();
        await tx.CommitAsync();

        return voucher;
    }
}
""",
        "Services/VoucherService.cs": r"""using Lumiere.Api.Data;
using Lumiere.Api.Infrastructure;
using Lumiere.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Lumiere.Api.Services;

public class VoucherService
{
    private readonly SemaphoreSlim _mutex = new(1, 1);
    private readonly CinemaContext _db;
    private readonly TimeProvider _clock;

    public VoucherService(CinemaContext db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
    }

    public async Task<decimal> ApplyAsync(int customerId, int ticketId, string code) // RACE cs_voucher_apply
    {
        await _mutex.WaitAsync();
        try
        {
            var voucher = await _db.Vouchers.SingleOrDefaultAsync(v => v.Code == code)
                ?? throw new DomainException("Unknown voucher", StatusCodes.Status404NotFound);
            var today = DateOnly.FromDateTime(_clock.GetUtcNow().UtcDateTime);
            var problem = voucher.ExpiresOn < today ? "This voucher has expired"
                : voucher.TimesUsed >= voucher.MaxUses ? "This voucher has been used"
                : null;
            if (problem is not null)
            {
                throw new DomainException(problem);
            }

            var ticket = await _db.Tickets.SingleOrDefaultAsync(t =>
                    t.Id == ticketId && t.CustomerId == customerId && t.Status == TicketStatus.Reserved && t.VoucherId == null)
                ?? throw new DomainException("Unknown ticket", StatusCodes.Status404NotFound);

            voucher.TimesUsed += 1;
            ticket.VoucherId = voucher.Id;
            ticket.Price = Math.Max(0, ticket.Price - voucher.Discount);
            await _db.SaveChangesAsync();
            return ticket.Price;
        }
        finally
        {
            _mutex.Release();
        }
    }
}
""",
        "Controllers/TicketsController.cs": r"""using System.ComponentModel.DataAnnotations;
using Lumiere.Api.Data;
using Lumiere.Api.Infrastructure;
using Lumiere.Api.Models;
using Lumiere.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Lumiere.Api.Controllers;

public record BookingRequest(int ShowtimeId, [Required, RegularExpression("^[A-Z][0-9]{1,2}$")] string SeatNumber);

public record VoucherRequest([Required, StringLength(20)] string Code);

[ApiController]
[Authorize]
[Route("api/tickets")]
public class TicketsController : ControllerBase
{
    private static readonly TimeSpan RefundCutoff = TimeSpan.FromHours(2);

    private readonly CinemaContext _db;
    private readonly BookingService _bookings;
    private readonly VoucherService _vouchers;
    private readonly TimeProvider _clock;

    public TicketsController(CinemaContext db, BookingService bookings, VoucherService vouchers, TimeProvider clock)
    {
        _db = db;
        _bookings = bookings;
        _vouchers = vouchers;
        _clock = clock;
    }

    [HttpGet]
    public Task<List<Ticket>> Mine()
    {
        var customerId = User.GetCustomerId();
        return _db.Tickets.AsNoTracking().Where(t => t.CustomerId == customerId).ToListAsync();
    }

    [HttpPost]
    public async Task<ActionResult<Ticket>> Book(BookingRequest request)
    {
        var ticket = await _bookings.BookAsync(User.GetCustomerId(), request.ShowtimeId, request.SeatNumber);
        return Created($"/api/tickets/{ticket.Id}", ticket);
    }

    [HttpPost("{id:int}/voucher")]
    public async Task<IActionResult> ApplyVoucher(int id, VoucherRequest request)
    {
        var price = await _vouchers.ApplyAsync(User.GetCustomerId(), id, request.Code.Trim().ToUpperInvariant());
        return Ok(new { price });
    }

    // Refunds are paid into the customer's Lumiere wallet.
    [HttpPost("{id:int}/refund")]
    public async Task<IActionResult> Refund(int id) // RACE cs_ticket_refund
    {
        var customerId = User.GetCustomerId();
        await using var tx = await _db.Database.BeginTransactionAsync();

        var ticket = await _db.Tickets
            .Include(t => t.Showtime)
            .SingleOrDefaultAsync(t => t.Id == id && t.CustomerId == customerId);
        if (ticket is null)
        {
            return NotFound();
        }
        if (ticket.Status != TicketStatus.Paid || ticket.Showtime.StartsAt - _clock.GetUtcNow() < RefundCutoff)
        {
            return Conflict(new { error = "This ticket can no longer be refunded" });
        }

        ticket.Status = TicketStatus.Refunded;
        ticket.RefundedAt = _clock.GetUtcNow();
        await _db.SaveChangesAsync();
        await _db.Customers
            .Where(c => c.Id == customerId)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.WalletBalance, c => c.WalletBalance + ticket.Price));
        await tx.CommitAsync();

        return Ok(new { ticket.Id, refunded = ticket.Price });
    }
}
""",
        "Controllers/GiftCardsController.cs": r"""using Lumiere.Api.Data;
using Lumiere.Api.Infrastructure;
using Lumiere.Api.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Lumiere.Api.Controllers;

public record GiftCardPayment(int TicketId);

public record GiftCardReceipt(int TicketId, decimal CardBalance);

[ApiController]
[Authorize]
[Route("api/gift-cards/{code}")]
public class GiftCardsController : ControllerBase
{
    private readonly CinemaContext _db;

    public GiftCardsController(CinemaContext db)
    {
        _db = db;
    }

    [HttpPost("payments")]
    public async Task<ActionResult<GiftCardReceipt>> Pay(string code, GiftCardPayment request) // RACE cs_giftcard_pay
    {
        var customerId = User.GetCustomerId();
        var card = await _db.GiftCards.SingleOrDefaultAsync(g => g.Code == code);
        if (card is null || card.ExpiresOn < DateOnly.FromDateTime(DateTime.UtcNow))
        {
            return NotFound(new { error = "Unknown or expired gift card" });
        }

        var ticket = await _db.Tickets.SingleOrDefaultAsync(t =>
            t.Id == request.TicketId && t.CustomerId == customerId && t.Status == TicketStatus.Reserved);
        if (ticket is null)
        {
            return NotFound(new { error = "Unknown ticket" });
        }

        var remaining = card.Balance - ticket.Price;
        if (remaining < 0)
        {
            return UnprocessableEntity(new { error = "The card balance is too low", card.Balance });
        }

        card.Balance = remaining;
        card.Version++;
        ticket.Status = TicketStatus.Paid;
        ticket.PaymentReference = $"GC-{card.Id}";
        await _db.SaveChangesAsync();

        return new GiftCardReceipt(ticket.Id, remaining);
    }
}
""",
        "Controllers/LoyaltyController.cs": r"""using System.ComponentModel.DataAnnotations;
using Lumiere.Api.Infrastructure;
using Lumiere.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Lumiere.Api.Controllers;

public record RedeemRequest([Range(500, 10000)] int Points);

[ApiController]
[Authorize]
[Route("api/loyalty")]
public class LoyaltyController : ControllerBase
{
    private readonly LoyaltyService _loyalty;

    public LoyaltyController(LoyaltyService loyalty)
    {
        _loyalty = loyalty;
    }

    [HttpPost("vouchers")]
    public async Task<IActionResult> Redeem(RedeemRequest request)
    {
        var voucher = await _loyalty.RedeemAsync(User.GetCustomerId(), request.Points);
        return Ok(new { voucher.Code, voucher.Discount, voucher.ExpiresOn });
    }
}
""",
        "Controllers/StandbyController.cs": r"""using System.Data;
using Lumiere.Api.Data;
using Lumiere.Api.Infrastructure;
using Lumiere.Api.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Lumiere.Api.Controllers;

[ApiController]
[Authorize]
[Route("api/showtimes/{showtimeId:int}/standby")]
public class StandbyController : ControllerBase
{
    private readonly CinemaContext _db;

    public StandbyController(CinemaContext db)
    {
        _db = db;
    }

    [HttpPost]
    public async Task<IActionResult> Join(int showtimeId) // CALM cs_standby_join
    {
        var customerId = User.GetCustomerId();
        var showtime = await _db.Showtimes.FindAsync(showtimeId);
        if (showtime is null)
        {
            return NotFound();
        }

        await using var tx = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var entries = _db.StandbyEntries.Where(s => s.ShowtimeId == showtimeId);
        if (await entries.AnyAsync(s => s.CustomerId == customerId))
        {
            return Conflict(new { error = "You are already on the list" });
        }
        var position = await entries.CountAsync() + 1;
        if (position > showtime.StandbyLimit)
        {
            return Conflict(new { error = "The standby list is full" });
        }

        _db.StandbyEntries.Add(new StandbyEntry
        {
            ShowtimeId = showtimeId,
            CustomerId = customerId,
            Position = position,
            JoinedAt = DateTimeOffset.UtcNow,
        });
        try
        {
            await _db.SaveChangesAsync();
            await tx.CommitAsync();
        }
        catch (DbUpdateException)
        {
            return Conflict(new { error = "Please try again" });
        }

        return Ok(new { position });
    }
}
""",
        "Controllers/PreferencesController.cs": r"""using System.ComponentModel.DataAnnotations;
using Lumiere.Api.Data;
using Lumiere.Api.Infrastructure;
using Lumiere.Api.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Lumiere.Api.Controllers;

public record PreferencesRequest(bool EmailOffers, bool PushReminders, [Required, StringLength(5)] string Language);

[ApiController]
[Authorize]
[Route("api/me/preferences")]
public class PreferencesController : ControllerBase
{
    private readonly CinemaContext _db;

    public PreferencesController(CinemaContext db)
    {
        _db = db;
    }

    [HttpPut]
    public async Task<IActionResult> Save(PreferencesRequest request) // CALM cs_notification_prefs
    {
        var customerId = User.GetCustomerId();
        var preferences = await _db.NotificationPreferences.FirstOrDefaultAsync(p => p.CustomerId == customerId);
        if (preferences is null)
        {
            preferences = new NotificationPreference { CustomerId = customerId };
            _db.NotificationPreferences.Add(preferences);
        }

        preferences.EmailOffers = request.EmailOffers;
        preferences.PushReminders = request.PushReminders;
        preferences.Language = request.Language;
        await _db.SaveChangesAsync();

        return NoContent();
    }
}
""",
    },
    "r9_rails": {
        "Gemfile": r"""source "https://rubygems.org"

ruby "3.3.1"

gem "rails", "~> 7.1.3"
gem "pg", "~> 1.5"
gem "puma", "~> 6.4"
gem "bootsnap", require: false

group :development, :test do
  gem "rspec-rails", "~> 6.1"
end
""",
        "config/routes.rb": r"""Rails.application.routes.draw do
  namespace :api do
    resource :cart, only: :show
    resources :cashouts, only: :create
    resources :merch_orders, only: %i[index create]
    resources :raffles, only: :index do
      resources :tickets, only: :create, controller: "raffle_tickets"
    end
    resources :surveys, only: %i[index show] do
      resource :completion, only: :create, controller: "survey_completions"
    end
    resources :withdrawals, only: %i[index create]
  end
end
""",
        "db/schema.rb": r"""ActiveRecord::Schema[7.1].define(version: 2024_04_22_081500) do
  enable_extension "plpgsql"

  create_table "cart_items", force: :cascade do |t|
    t.bigint "cart_id", null: false
    t.bigint "merch_product_id", null: false
    t.integer "quantity", default: 1, null: false
    t.index ["cart_id"], name: "index_cart_items_on_cart_id"
  end

  create_table "carts", force: :cascade do |t|
    t.bigint "user_id", null: false
    t.string "status", default: "open", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["user_id"], name: "index_carts_on_user_id"
  end

  create_table "merch_orders", force: :cascade do |t|
    t.bigint "user_id", null: false
    t.bigint "merch_product_id", null: false
    t.integer "price_cents", null: false
    t.string "status", default: "awaiting_payment", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["user_id"], name: "index_merch_orders_on_user_id"
  end

  create_table "merch_products", force: :cascade do |t|
    t.string "name", null: false
    t.integer "price_cents", null: false
    t.integer "stock", default: 0, null: false
    t.boolean "active", default: true, null: false
  end

  create_table "point_entries", force: :cascade do |t|
    t.bigint "user_id", null: false
    t.integer "delta", null: false
    t.string "reason", null: false
    t.datetime "created_at", null: false
    t.index ["user_id"], name: "index_point_entries_on_user_id"
  end

  create_table "raffle_tickets", force: :cascade do |t|
    t.bigint "raffle_id", null: false
    t.bigint "user_id", null: false
    t.string "number", null: false
    t.datetime "created_at", null: false
    t.index ["raffle_id", "number"], name: "index_raffle_tickets_on_raffle_id_and_number", unique: true
    t.index ["user_id"], name: "index_raffle_tickets_on_user_id"
  end

  create_table "raffles", force: :cascade do |t|
    t.string "title", null: false
    t.integer "tickets_left", null: false
    t.datetime "closes_at", null: false
    t.integer "lock_version", default: 0, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
  end

  create_table "survey_responses", force: :cascade do |t|
    t.bigint "survey_id", null: false
    t.bigint "user_id", null: false
    t.jsonb "answers", default: {}, null: false
    t.datetime "created_at", null: false
    t.index ["survey_id", "user_id"], name: "index_survey_responses_on_survey_id_and_user_id"
  end

  create_table "surveys", force: :cascade do |t|
    t.string "title", null: false
    t.jsonb "questions", default: [], null: false
    t.integer "reward_cents", default: 0, null: false
    t.boolean "published", default: false, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
  end

  create_table "users", force: :cascade do |t|
    t.string "email", null: false
    t.string "api_token", null: false
    t.integer "points", default: 0, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["api_token"], name: "index_users_on_api_token", unique: true
    t.index ["email"], name: "index_users_on_email", unique: true
  end

  create_table "wallets", force: :cascade do |t|
    t.bigint "user_id", null: false
    t.integer "balance_cents", default: 0, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["user_id"], name: "index_wallets_on_user_id", unique: true
  end

  create_table "withdrawals", force: :cascade do |t|
    t.bigint "wallet_id", null: false
    t.integer "amount_cents", null: false
    t.string "iban", null: false
    t.string "status", default: "pending", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["wallet_id"], name: "index_withdrawals_on_wallet_id"
  end

  add_foreign_key "cart_items", "carts"
  add_foreign_key "cart_items", "merch_products"
  add_foreign_key "carts", "users"
  add_foreign_key "merch_orders", "merch_products"
  add_foreign_key "merch_orders", "users"
  add_foreign_key "point_entries", "users"
  add_foreign_key "raffle_tickets", "raffles"
  add_foreign_key "raffle_tickets", "users"
  add_foreign_key "survey_responses", "surveys"
  add_foreign_key "survey_responses", "users"
  add_foreign_key "wallets", "users"
  add_foreign_key "withdrawals", "wallets"
end
""",
        "app/models/application_record.rb": r"""class ApplicationRecord < ActiveRecord::Base
  primary_abstract_class
end
""",
        "app/models/user.rb": r"""class User < ApplicationRecord
  has_secure_token :api_token

  has_one :wallet, dependent: :destroy
  has_many :carts, dependent: :destroy
  has_many :merch_orders, dependent: :destroy
  has_many :point_entries, dependent: :destroy
  has_many :raffle_tickets, dependent: :destroy
  has_many :survey_responses, dependent: :destroy

  validates :email, presence: true, uniqueness: true

  after_create { create_wallet! }
end
""",
        "app/models/wallet.rb": r"""class Wallet < ApplicationRecord
  InsufficientFunds = Class.new(StandardError)

  belongs_to :user
  has_many :withdrawals, dependent: :restrict_with_exception

  def covers?(amount_cents)
    balance_cents >= amount_cents
  end
end
""",
        "app/models/withdrawal.rb": r"""class Withdrawal < ApplicationRecord
  MINIMUM_CENTS = 1_000

  belongs_to :wallet

  validates :iban, format: { with: /\A[A-Z]{2}\d{2}[A-Z0-9]{11,30}\z/ }
  validates :amount_cents, numericality: { greater_than_or_equal_to: MINIMUM_CENTS }
end
""",
        "app/models/survey.rb": r"""class Survey < ApplicationRecord
  has_many :responses, class_name: "SurveyResponse", dependent: :destroy

  scope :published, -> { where(published: true) }
end
""",
        "app/models/survey_response.rb": r"""class SurveyResponse < ApplicationRecord
  belongs_to :survey
  belongs_to :user

  validates :answers, presence: true
  validates :user_id, uniqueness: { scope: :survey_id, message: "has already completed this survey" }
end
""",
        "app/models/raffle.rb": r"""class Raffle < ApplicationRecord
  has_many :tickets, class_name: "RaffleTicket", dependent: :destroy

  scope :running, -> { where("closes_at > ?", Time.current) }
end
""",
        "app/models/raffle_ticket.rb": r"""class RaffleTicket < ApplicationRecord
  belongs_to :raffle
  belongs_to :user
end
""",
        "app/models/merch_product.rb": r"""class MerchProduct < ApplicationRecord
  scope :active, -> { where(active: true) }

  validates :name, presence: true
end
""",
        "app/models/merch_order.rb": r"""class MerchOrder < ApplicationRecord
  belongs_to :user
  belongs_to :merch_product
end
""",
        "app/models/cart.rb": r"""class Cart < ApplicationRecord
  belongs_to :user
  has_many :items, class_name: "CartItem", dependent: :destroy
end
""",
        "app/models/cart_item.rb": r"""class CartItem < ApplicationRecord
  belongs_to :cart
  belongs_to :merch_product
end
""",
        "app/models/point_entry.rb": r"""class PointEntry < ApplicationRecord
  belongs_to :user
end
""",
        "app/services/survey_completion.rb": r"""class SurveyCompletion
  def initialize(user, survey)
    @user = user
    @survey = survey
  end

  def call(answers) # RACE rb_survey_complete
    response = @survey.responses.new(user: @user, answers: answers)
    return response unless response.valid?

    SurveyResponse.transaction do
      response.save!
      @user.wallet.increment!(:balance_cents, @survey.reward_cents)
    end
    response
  end
end
""",
        "app/services/points_cashout.rb": r"""class PointsCashout
  CENTS_PER_POINT = 2

  NotEnoughPoints = Class.new(StandardError)

  def self.call(user:, points:) # RACE rb_points_cashout
    balance = user.points
    raise NotEnoughPoints if balance < points

    user.transaction do
      user.lock!
      user.update!(points: balance - points)
      user.wallet.increment!(:balance_cents, points * CENTS_PER_POINT)
      user.point_entries.create!(delta: -points, reason: "cashout")
    end
  end
end
""",
        "app/controllers/application_controller.rb": r"""class ApplicationController < ActionController::API
  include ActionController::HttpAuthentication::Token::ControllerMethods

  before_action :authenticate!

  attr_reader :current_user

  rescue_from ActiveRecord::RecordNotFound do
    render_error("not_found", :not_found)
  end

  rescue_from ActiveRecord::RecordInvalid do |error|
    render_error(error.record.errors.full_messages.to_sentence, :unprocessable_entity)
  end

  private

  def authenticate!
    @current_user = authenticate_with_http_token { |token, _options| User.find_by(api_token: token) }
    render_error("unauthorized", :unauthorized) unless @current_user
  end

  def render_error(message, status)
    render json: { error: message }, status: status
  end
end
""",
        "app/controllers/api/surveys_controller.rb": r"""module Api
  class SurveysController < ApplicationController
    def index
      render json: Survey.published.order(created_at: :desc).select(:id, :title, :reward_cents)
    end

    def show
      render json: Survey.published.find(params[:id])
    end
  end
end
""",
        "app/controllers/api/survey_completions_controller.rb": r"""module Api
  class SurveyCompletionsController < ApplicationController
    def create
      survey = Survey.published.find(params[:survey_id])
      answers = params.require(:answers).permit(survey.questions.map { |question| question["key"] }).to_h
      response = SurveyCompletion.new(current_user, survey).call(answers)

      if response.persisted?
        render json: { reward_cents: survey.reward_cents }, status: :created
      else
        render_error(response.errors.full_messages.to_sentence, :unprocessable_entity)
      end
    end
  end
end
""",
        "app/controllers/api/cashouts_controller.rb": r"""module Api
  class CashoutsController < ApplicationController
    def create
      points = Integer(params.require(:points))
      return render_error("minimum_is_500_points", :unprocessable_entity) if points < 500

      PointsCashout.call(user: current_user, points: points)
      render json: { points: current_user.points, balance_cents: current_user.wallet.balance_cents }, status: :created
    rescue PointsCashout::NotEnoughPoints
      render_error("not_enough_points", :unprocessable_entity)
    end
  end
end
""",
        "app/controllers/api/withdrawals_controller.rb": r"""module Api
  class WithdrawalsController < ApplicationController
    def index
      render json: current_user.wallet.withdrawals.order(id: :desc).limit(50)
    end

    def create # CALM rb_withdrawal_create
      amount = Integer(params.require(:amount_cents))
      wallet = current_user.wallet

      withdrawal = wallet.with_lock do
        raise Wallet::InsufficientFunds unless wallet.covers?(amount)

        wallet.update!(balance_cents: wallet.balance_cents - amount)
        wallet.withdrawals.create!(amount_cents: amount, iban: params.require(:iban).delete(" ").upcase)
      end
      render json: withdrawal, status: :created
    rescue Wallet::InsufficientFunds
      render_error("insufficient_funds", :unprocessable_entity)
    end
  end
end
""",
        "app/controllers/api/raffles_controller.rb": r"""module Api
  class RafflesController < ApplicationController
    def index
      render json: Raffle.running.order(:closes_at).select(:id, :title, :tickets_left, :closes_at)
    end
  end
end
""",
        "app/controllers/api/raffle_tickets_controller.rb": r"""module Api
  class RaffleTicketsController < ApplicationController
    def create # CALM rb_raffle_ticket
      raffle = Raffle.running.find(params[:raffle_id])
      quantity = params.fetch(:quantity, 1).to_i.clamp(1, 5)
      return render_error("sold_out", :conflict) if raffle.tickets_left < quantity

      tickets = Raffle.transaction do
        raffle.update!(tickets_left: raffle.tickets_left - quantity)
        Array.new(quantity) { raffle.tickets.create!(user: current_user, number: SecureRandom.alphanumeric(10).upcase) }
      end
      render json: tickets, status: :created
    rescue ActiveRecord::StaleObjectError
      render_error("please_try_again", :conflict)
    end
  end
end
""",
        "app/controllers/api/merch_orders_controller.rb": r"""module Api
  class MerchOrdersController < ApplicationController
    def index
      render json: current_user.merch_orders.order(id: :desc).limit(50)
    end

    def create # RACE rb_merch_order
      product = MerchProduct.active.find(params[:product_id])
      return render_error("out_of_stock", :conflict) unless product.stock.positive?

      order = current_user.merch_orders.create!(merch_product: product, price_cents: product.price_cents)
      product.decrement!(:stock)
      render json: order, status: :created
    end
  end
end
""",
        "app/controllers/api/carts_controller.rb": r"""module Api
  class CartsController < ApplicationController
    def show # CALM rb_current_cart
      cart = current_user.carts.find_by(status: "open")
      cart = current_user.carts.create!(status: "open") if cart.nil?

      render json: cart.as_json(only: %i[id status], include: { items: { only: %i[merch_product_id quantity] } })
    end
  end
end
""",
    },
    # 막지 못하는 잠금 · DB 의 CHECK · 이름을 모르는 칸 · 반복 안의 확인 · 모델이 하는 겹침 검사 · 저장 프로시저
    "rl_java": {
        "pom.xml": '<project><artifactId>rl</artifactId></project>\n',
        "src/main/java/com/shop/Member.java": r"""package com.shop;
import javax.persistence.*;
@Entity
public class Member {
    @Id private Long id;
    private int point;
    public int getPoint() { return point; }
    public void setPoint(int p) { this.point = p; }
}
""",
        "src/main/java/com/shop/MemberRepository.java": r"""package com.shop;
import org.springframework.data.jpa.repository.JpaRepository;
public interface MemberRepository extends JpaRepository<Member, Long> {}
""",
        "src/main/java/com/shop/PointWriter.java": r"""package com.shop;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class PointWriter {
    private final MemberRepository members;
    public PointWriter(MemberRepository members) { this.members = members; }
    @Transactional
    public void spend(Long memberId, int cost) { // CALM j_writer_covered
        Member m = members.findById(memberId).orElseThrow();
        if (m.getPoint() < cost) throw new IllegalStateException("부족");
        m.setPoint(m.getPoint() - cost);
    }
}
""",
        "src/main/java/com/shop/PointService.java": r"""package com.shop;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import org.redisson.api.RLock;
import org.redisson.api.RedissonClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class PointService {
    private static final Object GUARD = new Object();
    private final ReentrantLock gate = new ReentrantLock();
    private final ConcurrentHashMap<Long, Object> locks = new ConcurrentHashMap<>();
    private final MemberRepository members;
    private final RedissonClient redisson;
    private final PointWriter writer;
    public PointService(MemberRepository members, RedissonClient redisson, PointWriter writer) {
        this.members = members; this.redisson = redisson; this.writer = writer;
    }

    public void localLock(Long memberId, int cost) { // RACE j_local_lock
        ReentrantLock lock = new ReentrantLock();
        lock.lock();
        try {
            Member m = members.findById(memberId).orElseThrow();
            if (m.getPoint() < cost) throw new IllegalStateException("부족");
            m.setPoint(m.getPoint() - cost);
            members.save(m);
        } finally {
            lock.unlock();
        }
    }

    public void fieldLock(Long memberId, int cost) { // CALM j_field_lock
        gate.lock();
        try {
            Member m = members.findById(memberId).orElseThrow();
            if (m.getPoint() < cost) throw new IllegalStateException("부족");
            m.setPoint(m.getPoint() - cost);
            members.save(m);
        } finally {
            gate.unlock();
        }
    }

    public void newObject(Long memberId, int cost) { // RACE j_sync_new_object
        synchronized (new Object()) {
            Member m = members.findById(memberId).orElseThrow();
            if (m.getPoint() < cost) throw new IllegalStateException("부족");
            m.setPoint(m.getPoint() - cost);
            members.save(m);
        }
    }

    public void loadedRow(Long memberId, int cost) { // RACE j_sync_loaded_row
        Member m = members.findById(memberId).orElseThrow();
        synchronized (m) {
            if (m.getPoint() < cost) throw new IllegalStateException("부족");
            m.setPoint(m.getPoint() - cost);
            members.save(m);
        }
    }

    public void boxedId(Long memberId, int cost) { // RACE j_sync_boxed_id
        synchronized (memberId) {
            Member m = members.findById(memberId).orElseThrow();
            if (m.getPoint() < cost) throw new IllegalStateException("부족");
            m.setPoint(m.getPoint() - cost);
            members.save(m);
        }
    }

    public void joinedText(Long memberId, int cost) { // RACE j_sync_joined_text
        synchronized ("point:" + memberId) {
            Member m = members.findById(memberId).orElseThrow();
            if (m.getPoint() < cost) throw new IllegalStateException("부족");
            m.setPoint(m.getPoint() - cost);
            members.save(m);
        }
    }

    public void interned(Long memberId, int cost) { // CALM j_sync_interned
        synchronized (("point:" + memberId).intern()) {
            Member m = members.findById(memberId).orElseThrow();
            if (m.getPoint() < cost) throw new IllegalStateException("부족");
            m.setPoint(m.getPoint() - cost);
            members.save(m);
        }
    }

    public void perMember(Long memberId, int cost) { // CALM j_sync_map_entry
        Object lock = locks.computeIfAbsent(memberId, k -> new Object());
        synchronized (lock) {
            Member m = members.findById(memberId).orElseThrow();
            if (m.getPoint() < cost) throw new IllegalStateException("부족");
            m.setPoint(m.getPoint() - cost);
            members.save(m);
        }
    }

    public void staticGuard(Long memberId, int cost) { // CALM j_sync_static
        synchronized (GUARD) {
            Member m = members.findById(memberId).orElseThrow();
            if (m.getPoint() < cost) throw new IllegalStateException("부족");
            m.setPoint(m.getPoint() - cost);
            members.save(m);
        }
    }

    @Transactional
    public void redissonInTx(Long memberId, int cost) { // RACE j_redisson_in_tx
        RLock lock = redisson.getLock("point:" + memberId);
        lock.lock();
        try {
            Member m = members.findById(memberId).orElseThrow();
            if (m.getPoint() < cost) throw new IllegalStateException("부족");
            m.setPoint(m.getPoint() - cost);
        } finally {
            lock.unlock();
        }
    }

    public void redissonOutside(Long memberId, int cost) { // CALM j_redisson_outside
        RLock lock = redisson.getLock("point:" + memberId);
        lock.lock();
        try {
            writer.spend(memberId, cost);
        } finally {
            lock.unlock();
        }
    }

    @DistributedLock(key = "#memberId")
    @Transactional
    public void aopLock(Long memberId, int cost) { // CALM j_lock_annotation
        Member m = members.findById(memberId).orElseThrow();
        if (m.getPoint() < cost) throw new IllegalStateException("부족");
        m.setPoint(m.getPoint() - cost);
    }
}
""",
        "src/main/java/com/shop/PointController.java": r"""package com.shop;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/points")
public class PointController {
    private final PointService points;
    public PointController(PointService points) { this.points = points; }
    @PostMapping("/a") public void a(@RequestAttribute Long memberId, @RequestParam int cost) { points.localLock(memberId, cost); }
    @PostMapping("/b") public void b(@RequestAttribute Long memberId, @RequestParam int cost) { points.fieldLock(memberId, cost); }
    @PostMapping("/c") public void c(@RequestAttribute Long memberId, @RequestParam int cost) { points.newObject(memberId, cost); }
    @PostMapping("/d") public void d(@RequestAttribute Long memberId, @RequestParam int cost) { points.loadedRow(memberId, cost); }
    @PostMapping("/e") public void e(@RequestAttribute Long memberId, @RequestParam int cost) { points.boxedId(memberId, cost); }
    @PostMapping("/f") public void f(@RequestAttribute Long memberId, @RequestParam int cost) { points.joinedText(memberId, cost); }
    @PostMapping("/g") public void g(@RequestAttribute Long memberId, @RequestParam int cost) { points.interned(memberId, cost); }
    @PostMapping("/h") public void h(@RequestAttribute Long memberId, @RequestParam int cost) { points.perMember(memberId, cost); }
    @PostMapping("/i") public void i(@RequestAttribute Long memberId, @RequestParam int cost) { points.staticGuard(memberId, cost); }
    @PostMapping("/j") public void j(@RequestAttribute Long memberId, @RequestParam int cost) { points.redissonInTx(memberId, cost); }
    @PostMapping("/k") public void k(@RequestAttribute Long memberId, @RequestParam int cost) { points.redissonOutside(memberId, cost); }
    @PostMapping("/l") public void l(@RequestAttribute Long memberId, @RequestParam int cost) { points.aopLock(memberId, cost); }
}
""",
    },
    "rl_cs": {
        "Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
        "Data/ShopContext.cs": r"""using Microsoft.EntityFrameworkCore;
namespace Shop.Data;
public class ShopContext : DbContext
{
    public DbSet<Customer> Customers => Set<Customer>();
}
public class Customer { public int Id { get; set; } public int Credits { get; set; } }
""",
        "Services/CreditGate.cs": r"""using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Shop.Data;
namespace Shop.Services;
public class CreditGate
{
    private readonly SemaphoreSlim _one = new(1, 1);
    private readonly IDbContextFactory<ShopContext> _factory;
    public CreditGate(IDbContextFactory<ShopContext> factory) { _factory = factory; }
    public async Task SpendAsync(int id, int cost) // CALM c_singleton_lock
    {
        await _one.WaitAsync();
        try
        {
            await using var db = await _factory.CreateDbContextAsync();
            var c = await db.Customers.SingleAsync(x => x.Id == id);
            if (c.Credits < cost) throw new InvalidOperationException("부족");
            c.Credits -= cost;
            await db.SaveChangesAsync();
        }
        finally { _one.Release(); }
    }
}
""",
        "Program.cs": r"""using Shop.Services;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContextFactory<Shop.Data.ShopContext>();
builder.Services.AddSingleton<CreditGate>();
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
""",
        "Controllers/CreditsController.cs": r"""using System.Collections.Concurrent;
using System.Threading;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Shop.Data;
using Shop.Services;
namespace Shop.Controllers;
[Authorize]
[ApiController]
[Route("credits")]
public class CreditsController : ControllerBase
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static readonly ConcurrentDictionary<int, SemaphoreSlim> PerUser = new();
    private readonly SemaphoreSlim _mine = new(1, 1);
    private readonly object _sync = new();
    private readonly ShopContext _db;
    private readonly CreditGate _gate;
    public CreditsController(ShopContext db, CreditGate gate) { _db = db; _gate = gate; }
    private int UserId => int.Parse(User.FindFirst("sub")!.Value);

    [HttpPost("static")]
    public async Task<IActionResult> StaticLock(int cost) // CALM c_static_lock
    {
        await Gate.WaitAsync();
        try
        {
            var c = await _db.Customers.SingleAsync(x => x.Id == UserId);
            if (c.Credits < cost) return Conflict();
            c.Credits -= cost;
            await _db.SaveChangesAsync();
            return Ok();
        }
        finally { Gate.Release(); }
    }

    [HttpPost("field")]
    public async Task<IActionResult> FieldLock(int cost) // RACE c_controller_field_lock
    {
        await _mine.WaitAsync();
        try
        {
            var c = await _db.Customers.SingleAsync(x => x.Id == UserId);
            if (c.Credits < cost) return Conflict();
            c.Credits -= cost;
            await _db.SaveChangesAsync();
            return Ok();
        }
        finally { _mine.Release(); }
    }

    [HttpPost("sync")]
    public IActionResult SyncField(int cost) // RACE c_lock_statement_field
    {
        lock (_sync)
        {
            var c = _db.Customers.Single(x => x.Id == UserId);
            if (c.Credits < cost) return Conflict();
            c.Credits -= cost;
            _db.SaveChanges();
        }
        return Ok();
    }

    [HttpPost("per-user")]
    public async Task<IActionResult> PerUserLock(int cost) // CALM c_static_map_lock
    {
        var gate = PerUser.GetOrAdd(UserId, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync();
        try
        {
            var c = await _db.Customers.SingleAsync(x => x.Id == UserId);
            if (c.Credits < cost) return Conflict();
            c.Credits -= cost;
            await _db.SaveChangesAsync();
            return Ok();
        }
        finally { gate.Release(); }
    }

    [HttpPost("singleton")]
    public async Task<IActionResult> Singleton(int cost)
    {
        await _gate.SpendAsync(UserId, cost);
        return Ok();
    }
}
""",
    },
    "rl_go": {
        "go.mod": r"""module shop

require (
	github.com/gin-gonic/gin v1.9.1
	gorm.io/gorm v1.25.0
)
""",
        "model.go": r"""package main

type Wallet struct {
	ID      uint
	UserID  uint `gorm:"index"`
	Balance int64
}
""",
        "service.go": r"""package main

import (
	"errors"
	"sync"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var walletMu sync.Mutex

type ByValue struct {
	db *gorm.DB
	mu sync.Mutex
}

type ByPointer struct {
	db *gorm.DB
	mu sync.Mutex
}

type SharedMutex struct {
	db *gorm.DB
	mu *sync.Mutex
}

func (s ByValue) Spend(uid uint, amount int64) error { // RACE g_value_receiver
	s.mu.Lock()
	defer s.mu.Unlock()
	var w Wallet
	if err := s.db.Where("user_id = ?", uid).First(&w).Error; err != nil {
		return err
	}
	if w.Balance < amount {
		return errors.New("insufficient")
	}
	return s.db.Model(&w).Update("balance", w.Balance-amount).Error
}

func (s *ByPointer) Spend(uid uint, amount int64) error { // CALM g_pointer_receiver
	s.mu.Lock()
	defer s.mu.Unlock()
	var w Wallet
	if err := s.db.Where("user_id = ?", uid).First(&w).Error; err != nil {
		return err
	}
	if w.Balance < amount {
		return errors.New("insufficient")
	}
	return s.db.Model(&w).Update("balance", w.Balance-amount).Error
}

func (s SharedMutex) Spend(uid uint, amount int64) error { // CALM g_pointer_mutex
	s.mu.Lock()
	defer s.mu.Unlock()
	var w Wallet
	if err := s.db.Where("user_id = ?", uid).First(&w).Error; err != nil {
		return err
	}
	if w.Balance < amount {
		return errors.New("insufficient")
	}
	return s.db.Model(&w).Update("balance", w.Balance-amount).Error
}

func SpendLocal(db *gorm.DB, uid uint, amount int64) error { // RACE g_local_mutex
	var mu sync.Mutex
	mu.Lock()
	defer mu.Unlock()
	var w Wallet
	if err := db.Where("user_id = ?", uid).First(&w).Error; err != nil {
		return err
	}
	if w.Balance < amount {
		return errors.New("insufficient")
	}
	return db.Model(&w).Update("balance", w.Balance-amount).Error
}

func SpendPackage(db *gorm.DB, uid uint, amount int64) error { // CALM g_package_mutex
	walletMu.Lock()
	defer walletMu.Unlock()
	var w Wallet
	if err := db.Where("user_id = ?", uid).First(&w).Error; err != nil {
		return err
	}
	if w.Balance < amount {
		return errors.New("insufficient")
	}
	return db.Model(&w).Update("balance", w.Balance-amount).Error
}

func spendHandler(db *gorm.DB) gin.HandlerFunc {
	var mu sync.Mutex
	return func(c *gin.Context) { // CALM g_closure_mutex
		mu.Lock()
		defer mu.Unlock()
		var w Wallet
		var req struct{ Amount int64 }
		if err := c.BindJSON(&req); err != nil {
			return
		}
		if err := db.Where("user_id = ?", c.GetUint("uid")).First(&w).Error; err != nil {
			return
		}
		if w.Balance < req.Amount {
			c.JSON(409, gin.H{"error": "insufficient"})
			return
		}
		db.Model(&w).Update("balance", w.Balance-req.Amount)
		c.JSON(200, gin.H{"ok": true})
	}
}
""",
        "main.go": r"""package main

import (
	"sync"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type amountReq struct{ Amount int64 }

func main() {
	var db *gorm.DB
	r := gin.Default()
	a, b, s := ByValue{db: db}, &ByPointer{db: db}, SharedMutex{db: db, mu: &sync.Mutex{}}
	r.POST("/a", func(c *gin.Context) {
		var q amountReq
		c.BindJSON(&q)
		c.JSON(200, a.Spend(c.GetUint("uid"), q.Amount))
	})
	r.POST("/b", func(c *gin.Context) {
		var q amountReq
		c.BindJSON(&q)
		c.JSON(200, b.Spend(c.GetUint("uid"), q.Amount))
	})
	r.POST("/c", func(c *gin.Context) {
		var q amountReq
		c.BindJSON(&q)
		c.JSON(200, s.Spend(c.GetUint("uid"), q.Amount))
	})
	r.POST("/d", func(c *gin.Context) {
		var q amountReq
		c.BindJSON(&q)
		c.JSON(200, SpendLocal(db, c.GetUint("uid"), q.Amount))
	})
	r.POST("/e", func(c *gin.Context) {
		var q amountReq
		c.BindJSON(&q)
		c.JSON(200, SpendPackage(db, c.GetUint("uid"), q.Amount))
	})
	r.POST("/f", spendHandler(db))
	r.Run()
}
""",
    },
    "rl_py": {
        "requirements.txt": r"""fastapi
sqlalchemy
""",
        "app/models.py": r"""from sqlalchemy import Integer, String
from sqlalchemy.orm import DeclarativeBase, mapped_column
class Base(DeclarativeBase):
    pass
class Wallet(Base):
    __tablename__ = "wallets"
    id = mapped_column(Integer, primary_key=True)
    user_id = mapped_column(Integer, index=True)
    balance = mapped_column(Integer, default=0)
""",
        "app/main.py": r"""import asyncio
from collections import defaultdict
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from .deps import current_user, get_db
from .models import Wallet

app = FastAPI()
one = asyncio.Lock()
by_user = defaultdict(asyncio.Lock)
by_key = defaultdict(asyncio.Lock)

class Spend(BaseModel):
    amount: int
    request_id: str

@app.post("/spend/local")
async def spend_local(body: Spend, user=Depends(current_user), db=Depends(get_db)):  # RACE p_local_lock
    lock = asyncio.Lock()
    async with lock:
        w = await db.scalar(select(Wallet).where(Wallet.user_id == user.id))
        if w.balance < body.amount:
            raise HTTPException(409)
        w.balance -= body.amount
        await db.commit()

@app.post("/spend/module")
async def spend_module(body: Spend, user=Depends(current_user), db=Depends(get_db)):  # CALM p_module_lock
    async with one:
        w = await db.scalar(select(Wallet).where(Wallet.user_id == user.id))
        if w.balance < body.amount:
            raise HTTPException(409)
        w.balance -= body.amount
        await db.commit()

@app.post("/spend/user")
async def spend_user(body: Spend, user=Depends(current_user), db=Depends(get_db)):  # CALM p_lock_by_user
    async with by_user[user.id]:
        w = await db.scalar(select(Wallet).where(Wallet.user_id == user.id))
        if w.balance < body.amount:
            raise HTTPException(409)
        w.balance -= body.amount
        await db.commit()

@app.post("/spend/key")
async def spend_key(body: Spend, user=Depends(current_user), db=Depends(get_db)):  # RACE p_lock_by_sent_key
    async with by_key[body.request_id]:
        w = await db.scalar(select(Wallet).where(Wallet.user_id == user.id))
        if w.balance < body.amount:
            raise HTTPException(409)
        w.balance -= body.amount
        await db.commit()
""",
    },
    "rl_ts": {
        "package.json": '{"name":"rl","dependencies":{"express":"4","async-mutex":"0.4","@prisma/client":"5"}}\n',
        "src/app.ts": r"""import express from "express";
import { Mutex } from "async-mutex";
import { PrismaClient } from "@prisma/client";
const prisma = new PrismaClient();
const app = express();
app.use(express.json());
app.use(auth);
const shared = new Mutex();

app.post("/spend/local", async (req, res) => { // RACE t_local_mutex
  const mutex = new Mutex();
  await mutex.runExclusive(async () => {
    const w = await prisma.wallet.findUniqueOrThrow({ where: { userId: req.user.id } });
    if (w.balance < req.body.amount) throw new Error("insufficient");
    await prisma.wallet.update({ where: { id: w.id }, data: { balance: { decrement: req.body.amount } } });
  });
  res.json({ ok: true });
});

app.post("/spend/shared", async (req, res) => { // CALM t_shared_mutex
  await shared.runExclusive(async () => {
    const w = await prisma.wallet.findUniqueOrThrow({ where: { userId: req.user.id } });
    if (w.balance < req.body.amount) throw new Error("insufficient");
    await prisma.wallet.update({ where: { id: w.id }, data: { balance: { decrement: req.body.amount } } });
  });
  res.json({ ok: true });
});
""",
    },
    "ck_node": {
        "package.json": '{"name":"ck","dependencies":{"express":"4","pg":"8"}}\n',
        "migrations/001_init.sql": r"""CREATE TABLE accounts (
  id SERIAL PRIMARY KEY,
  user_id INT NOT NULL,
  balance BIGINT NOT NULL DEFAULT 0 CHECK (balance >= 0)
);
CREATE TABLE vouchers (
  id SERIAL PRIMARY KEY,
  code TEXT NOT NULL,
  remaining INT NOT NULL DEFAULT 0
);
CREATE TABLE promo_codes (
  id SERIAL PRIMARY KEY,
  code TEXT NOT NULL,
  used INT NOT NULL DEFAULT 0,
  max_uses INT NOT NULL,
  CONSTRAINT promo_limit CHECK (used <= max_uses)
);
""",
        "app.js": r"""const express = require("express");
const { Pool } = require("pg");
const pool = new Pool();
const app = express();
app.use(express.json());
app.use(auth);

app.post("/spend/a", async (req, res) => { // CALM k_check_relative
  const { rows } = await pool.query("SELECT id, balance FROM accounts WHERE user_id = $1", [req.user.id]);
  if (rows[0].balance < req.body.amount) return res.status(409).end();
  await pool.query("UPDATE accounts SET balance = balance - $1 WHERE id = $2", [req.body.amount, rows[0].id]);
  res.json({ ok: true });
});

app.post("/spend/b", async (req, res) => { // RACE k_check_but_new_value
  const { rows } = await pool.query("SELECT id, balance FROM accounts WHERE user_id = $1", [req.user.id]);
  if (rows[0].balance < req.body.amount) return res.status(409).end();
  await pool.query("UPDATE accounts SET balance = $1 WHERE id = $2", [rows[0].balance - req.body.amount, rows[0].id]);
  res.json({ ok: true });
});

app.post("/voucher", async (req, res) => { // RACE k_no_check_column
  const { rows } = await pool.query("SELECT id, remaining FROM vouchers WHERE code = $1", [req.body.code]);
  if (!rows[0] || rows[0].remaining <= 0) return res.status(409).end();
  await pool.query("UPDATE vouchers SET remaining = remaining - 1 WHERE id = $1", [rows[0].id]);
  res.json({ ok: true });
});

app.post("/promo", async (req, res) => { // CALM k_check_upper
  const { rows } = await pool.query("SELECT id, used, max_uses FROM promo_codes WHERE code = $1", [req.body.code]);
  if (!rows[0] || rows[0].used >= rows[0].max_uses) return res.status(409).end();
  await pool.query("UPDATE promo_codes SET used = used + 1 WHERE id = $1", [rows[0].id]);
  res.json({ ok: true });
});
""",
    },
    "ck_dj": {
        "requirements.txt": 'django\n',
        "manage.py": 'import django\n',
        "shop/models.py": r"""from django.conf import settings
from django.db import models
class Purse(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    points = models.PositiveIntegerField(default=0)
    tokens = models.IntegerField(default=0)
class Item(models.Model):
    stock = models.IntegerField(default=0)
    class Meta:
        constraints = [models.CheckConstraint(check=models.Q(stock__gte=0), name="stock_not_negative")]
""",
        "shop/views.py": r"""from django.contrib.auth.decorators import login_required
from django.db.models import F
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from .models import Item, Purse

@login_required
def spend_f(request):  # CALM d_positive_f
    cost = int(request.POST["cost"])
    purse = Purse.objects.get(user=request.user)
    if purse.points < cost:
        return JsonResponse({}, status=409)
    Purse.objects.filter(pk=purse.pk).update(points=F("points") - cost)
    return JsonResponse({"ok": True})

@login_required
def spend_save(request):  # RACE d_positive_save
    cost = int(request.POST["cost"])
    purse = Purse.objects.get(user=request.user)
    if purse.points < cost:
        return JsonResponse({}, status=409)
    purse.points = purse.points - cost
    purse.save()
    return JsonResponse({"ok": True})

@login_required
def buy_item(request, pk):  # CALM d_check_constraint_f
    item = get_object_or_404(Item, pk=pk)
    if item.stock < 1:
        return JsonResponse({}, status=409)
    Item.objects.filter(pk=pk).update(stock=F("stock") - 1)
    return JsonResponse({"ok": True})

@login_required
def spend_tokens(request):  # RACE d_plain_integer_f
    cost = int(request.POST["cost"])
    purse = Purse.objects.get(user=request.user)
    if purse.tokens < cost:
        return JsonResponse({}, status=409)
    Purse.objects.filter(pk=purse.pk).update(tokens=F("tokens") - cost, points=F("points") + cost)
    return JsonResponse({"ok": True})
""",
        "shop/urls.py": r"""from django.urls import path
from . import views
urlpatterns = [path("spend-f", views.spend_f), path("spend-save", views.spend_save), path("items/<int:pk>/buy", views.buy_item), path("spend-tokens", views.spend_tokens)]
""",
    },
    "ck_rb": {
        "Gemfile": "gem 'rails'\n",
        "config/routes.rb": r"""Rails.application.routes.draw do
  post "/spend", to: "wallets#spend"
  post "/spend-credits", to: "wallets#spend_credits"
  post "/polls/:poll_id/votes", to: "votes#create"
  post "/ideas/:idea_id/likes", to: "likes#create"
  post "/trips/:trip_id/bookings", to: "bookings#create"
  post "/newsletter", to: "newsletter#create"
end
""",
        "db/schema.rb": r"""ActiveRecord::Schema[7.1].define(version: 2024_05_01_000000) do
  create_table "wallets", force: :cascade do |t|
    t.integer "user_id", null: false
    t.integer "balance", default: 0, null: false
    t.integer "credits", default: 0, null: false
    t.check_constraint "balance >= 0", name: "balance_not_negative"
  end
  create_table "votes", force: :cascade do |t|
    t.integer "user_id", null: false
    t.integer "poll_id", null: false
    t.index ["poll_id"], name: "index_votes_on_poll_id"
  end
  create_table "likes", force: :cascade do |t|
    t.integer "user_id", null: false
    t.integer "idea_id", null: false
    t.index ["user_id", "idea_id"], name: "index_likes_on_user_and_idea", unique: true
  end
  create_table "trips", force: :cascade do |t|
    t.integer "capacity", null: false
  end
  create_table "bookings", force: :cascade do |t|
    t.integer "trip_id", null: false
    t.integer "user_id", null: false
  end
  create_table "subscribers", force: :cascade do |t|
    t.string "email"
  end
end
""",
        "app/models/vote.rb": r"""class Vote < ApplicationRecord
  belongs_to :poll
  belongs_to :user
  validates :user_id, uniqueness: { scope: :poll_id }
end
""",
        "app/models/like.rb": r"""class Like < ApplicationRecord
  belongs_to :idea
  belongs_to :user
  validates :user_id, uniqueness: { scope: :idea_id }
end
""",
        "app/models/wallet.rb": r"""class Wallet < ApplicationRecord
  belongs_to :user
end
""",
        "app/models/subscriber.rb": r"""class Subscriber < ApplicationRecord
  validates :email, uniqueness: true
end
""",
        "app/models/booking.rb": r"""class Booking < ApplicationRecord
  belongs_to :trip
  belongs_to :user
end
""",
        "app/models/trip.rb": r"""class Trip < ApplicationRecord
  has_many :bookings

  def seats_left
    capacity - bookings.count
  end
end
""",
        "app/controllers/wallets_controller.rb": r"""class WalletsController < ApplicationController
  before_action :authenticate_user!

  def spend # CALM b_check_constraint
    wallet = Wallet.find_by!(user_id: current_user.id)
    amount = params[:amount].to_i
    return head :conflict if wallet.balance < amount
    Wallet.where(id: wallet.id).update_all(["balance = balance - ?", amount])
    head :ok
  end

  def spend_credits # RACE b_no_constraint
    wallet = Wallet.find_by!(user_id: current_user.id)
    amount = params[:amount].to_i
    return head :conflict if wallet.credits < amount
    Wallet.where(id: wallet.id).update_all(["credits = credits - ?", amount])
    head :ok
  end
end
""",
        "app/controllers/votes_controller.rb": r"""class VotesController < ApplicationController
  before_action :authenticate_user!

  def create # RACE b_model_uniqueness_only
    Vote.create!(user: current_user, poll_id: params[:poll_id])
    head :created
  end
end
""",
        "app/controllers/likes_controller.rb": r"""class LikesController < ApplicationController
  before_action :authenticate_user!

  def create # CALM b_model_uniqueness_and_index
    Like.create!(user: current_user, idea_id: params[:idea_id])
    head :created
  end
end
""",
        "app/controllers/newsletter_controller.rb": r"""class NewsletterController < ApplicationController
  def create # CALM b_uniqueness_no_value
    Subscriber.create!(email: params[:email])
    head :created
  end
end
""",
        "app/controllers/bookings_controller.rb": r"""class BookingsController < ApplicationController
  before_action :authenticate_user!

  def create # RACE b_computed_seats
    trip = Trip.find(params[:trip_id])
    return head :conflict if trip.seats_left <= 0
    trip.bookings.create!(user: current_user)
    head :created
  end
end
""",
    },
    "gt_js": {
        "package.json": '{"name":"gt","dependencies":{"express":"4","mongoose":"8"}}\n',
        "models.js": r"""const mongoose = require("mongoose");
const Profile = mongoose.model("Profile", new mongoose.Schema({ user: String, gems: Number, welcomeGiftAt: Date, nickname: String, emailConfirmed: Boolean, karma: Number }));
const Card = mongoose.model("Card", new mongoose.Schema({ board: String, position: Number, title: String }));
module.exports = { Profile, Card };
""",
        "app.js": r"""const express = require("express");
const { Profile, Card } = require("./models");
const app = express();
app.use(express.json());
app.use(auth);

app.post("/welcome-gift", async (req, res) => { // RACE m_unknown_flag
  const profile = await Profile.findOne({ user: req.user.id });
  if (profile.welcomeGiftAt) return res.status(409).end();
  profile.welcomeGiftAt = new Date();
  profile.gems += 100;
  await profile.save();
  res.json({ gems: profile.gems });
});

app.post("/welcome-gift/safe", async (req, res) => { // CALM m_unknown_flag_conditional
  const r = await Profile.updateOne({ user: req.user.id, welcomeGiftAt: null }, { $set: { welcomeGiftAt: new Date() }, $inc: { gems: 100 } });
  if (r.modifiedCount === 0) return res.status(409).end();
  res.json({ ok: true });
});

app.post("/daily", async (req, res) => { // CALM m_flag_not_set_here
  const profile = await Profile.findOne({ user: req.user.id });
  if (!profile.emailConfirmed) return res.status(403).end();
  profile.gems += 1;
  await profile.save();
  res.json({ gems: profile.gems });
});

app.post("/nickname", async (req, res) => { // CALM m_fill_not_gate
  const profile = await Profile.findOne({ user: req.user.id });
  if (!profile.nickname) profile.nickname = req.body.nickname;
  profile.gems += 1;
  await profile.save();
  res.json({ ok: true });
});

app.post("/boost", async (req, res) => { // RACE m_unknown_amount
  const profile = await Profile.findOne({ user: req.user.id });
  if (profile.karma < 50) return res.status(409).end();
  await Profile.updateOne({ _id: profile._id }, { $inc: { karma: -50 }, $set: { boosted: true } });
  res.json({ ok: true });
});

app.post("/cards/:id/up", async (req, res) => { // CALM m_position
  const card = await Card.findById(req.params.id);
  if (card.position > 0) {
    card.position -= 1;
    await card.save();
  }
  res.json({ position: card.position });
});
""",
    },
    "gt_php": {
        "composer.json": '{"require":{"laravel/framework":"^11"}}\n',
        "routes/api.php": r"""<?php
use App\Http\Controllers\SpinController;
use Illuminate\Support\Facades\Route;
Route::middleware('auth:sanctum')->group(function () {
    Route::post('/spin', [SpinController::class, 'spin']);
    Route::post('/spin-safe', [SpinController::class, 'spinSafe']);
    Route::post('/teams/{team}/members', [SpinController::class, 'addMember']);
    Route::post('/orders', [SpinController::class, 'checkout']);
    Route::post('/orders-safe', [SpinController::class, 'checkoutSafe']);
});
""",
        "app/Models/Member.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Member extends Model { protected $casts = ['last_spin_on' => 'date']; }
""",
        "app/Models/Team.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Team extends Model {}
""",
        "app/Models/Product.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Product extends Model {}
""",
        "app/Http/Controllers/SpinController.php": r"""<?php
namespace App\Http\Controllers;
use App\Models\Member;
use App\Models\Product;
use App\Models\Team;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
class SpinController extends Controller
{
    public function spin(Request $request) // RACE l_date_flag
    {
        $member = Member::where('user_id', $request->user()->id)->firstOrFail();
        if ($member->last_spin_on?->isToday()) {
            abort(409);
        }
        $member->update(['last_spin_on' => today()]);
        $member->increment('points', random_int(1, 100));
        return ['ok' => true];
    }

    public function spinSafe(Request $request) // CALM l_date_flag_conditional
    {
        $n = Member::where('user_id', $request->user()->id)
            ->where(fn ($q) => $q->whereNull('last_spin_on')->orWhere('last_spin_on', '<', today()))
            ->update(['last_spin_on' => today()]);
        abort_if($n === 0, 409);
        Member::where('user_id', $request->user()->id)->increment('points', random_int(1, 100));
        return ['ok' => true];
    }

    public function addMember(Request $request, Team $team) // RACE l_seats_used
    {
        if ($team->seats_used >= $team->seat_limit) {
            abort(409);
        }
        $team->increment('seats_used');
        $team->members()->attach($request->input('user_id'));
        return ['ok' => true];
    }

    public function checkout(Request $request) // RACE l_loop_stock
    {
        foreach ($request->input('items') as $item) {
            $product = Product::findOrFail($item['id']);
            if ($product->stock < $item['qty']) {
                return response()->json(['message' => '품절'], 409);
            }
        }
        foreach ($request->input('items') as $item) {
            Product::where('id', $item['id'])->decrement('stock', $item['qty']);
        }
        return ['ok' => true];
    }

    public function checkoutSafe(Request $request) // CALM l_loop_stock_locked
    {
        return DB::transaction(function () use ($request) {
            foreach ($request->input('items') as $item) {
                $product = Product::lockForUpdate()->findOrFail($item['id']);
                if ($product->stock < $item['qty']) {
                    abort(409);
                }
                $product->decrement('stock', $item['qty']);
            }
            return ['ok' => true];
        });
    }
}
""",
    },
    "gt_py": {
        "requirements.txt": r"""flask
flask-sqlalchemy
""",
        "app.py": r"""from flask import Flask, abort, g, jsonify, request
from flask_sqlalchemy import SQLAlchemy
app = Flask(__name__)
db = SQLAlchemy(app)

class Player(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    coins = db.Column(db.Integer, default=0)
    tutorial_finished = db.Column(db.Boolean, default=False)
    energy = db.Column(db.Integer, default=100)

class Entry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    event_id = db.Column(db.Integer)
    user_id = db.Column(db.Integer)

class Event(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    entries = db.relationship("Entry")

@app.post("/tutorial")
@login_required
def finish_tutorial():  # RACE y_boolean_flag
    player = Player.query.get(g.user.id)
    if player.tutorial_finished:
        abort(409)
    player.tutorial_finished = True
    player.coins += 50
    db.session.commit()
    return jsonify(ok=True)

@app.post("/tutorial-locked")
@login_required
def finish_tutorial_locked():  # CALM y_boolean_flag_locked
    player = Player.query.with_for_update().get(g.user.id)
    if player.tutorial_finished:
        abort(409)
    player.tutorial_finished = True
    player.coins += 50
    db.session.commit()
    return jsonify(ok=True)

@app.post("/battle")
@login_required
def battle():  # RACE y_unknown_amount
    player = Player.query.get(g.user.id)
    if player.energy < 10:
        abort(409)
    player.energy -= 10
    player.coins += 5
    db.session.commit()
    return jsonify(ok=True)

@app.post("/events/<int:event_id>/entries")
@login_required
def enter(event_id):  # RACE y_loop_has
    event = Event.query.get_or_404(event_id)
    for entry in event.entries:
        if entry.user_id == g.user.id:
            abort(409)
    db.session.add(Entry(event_id=event.id, user_id=g.user.id))
    db.session.commit()
    return jsonify(ok=True)
""",
    },
    "cr_jobs": {
        "package.json": '{"name":"cr","dependencies":{"@nestjs/common":"10","@nestjs/schedule":"4","typeorm":"0.3"}}\n',
        "src/membership.entity.ts": r"""import { Column, Entity, PrimaryGeneratedColumn } from "typeorm";
@Entity()
export class Membership {
  @PrimaryGeneratedColumn() id: number;
  @Column() userId: number;
  @Column() credits: number;
  @Column({ nullable: true }) renewedAt: Date;
}
""",
        "src/membership.service.ts": r"""import { Injectable } from "@nestjs/common";
import { InjectRepository } from "@nestjs/typeorm";
import { Cron, CronExpression } from "@nestjs/schedule";
import { Repository } from "typeorm";
import { Membership } from "./membership.entity";
@Injectable()
export class MembershipService {
  constructor(@InjectRepository(Membership) private readonly memberships: Repository<Membership>) {}

  @Cron(CronExpression.EVERY_HOUR)
  async refill() { // CALM n_cron_only
    const m = await this.memberships.findOne({ where: { renewedAt: null } });
    if (m.renewedAt) return;
    await this.memberships.update(m.id, { renewedAt: new Date() });
    await this.memberships.increment({ id: m.id }, "credits", 100);
  }

  async renew(userId: number) { // RACE n_from_controller
    const m = await this.memberships.findOne({ where: { userId } });
    if (m.renewedAt) throw new Error("already");
    await this.memberships.update(m.id, { renewedAt: new Date() });
    await this.memberships.increment({ id: m.id }, "credits", 100);
  }
}
""",
        "src/membership.controller.ts": r"""import { Controller, Post, Req, UseGuards } from "@nestjs/common";
import { AuthGuard } from "@nestjs/passport";
import { MembershipService } from "./membership.service";
@Controller("membership")
@UseGuards(AuthGuard("jwt"))
export class MembershipController {
  constructor(private readonly service: MembershipService) {}
  @Post("renew")
  renew(@Req() req) {
    return this.service.renew(req.user.id);
  }
}
""",
    },
    "dp_java": {
        "pom.xml": '<project><artifactId>dp</artifactId></project>\n',
        "src/main/java/com/ev/CouponTemplate.java": r"""package com.ev;
import javax.persistence.*;
@Entity
@Table(uniqueConstraints = @UniqueConstraint(columnNames = {"user_id", "event_id"}))
public class CouponTemplate { @Id private Long id; private Long userId; private Long eventId; }
""",
        "src/main/java/com/ev/Coupon.java": r"""package com.ev;
import javax.persistence.*;
@Entity
public class Coupon {
    @Id private Long id;
    private Long userId;
    private Long eventId;
    public Coupon(Long userId, Long eventId) { this.userId = userId; this.eventId = eventId; }
}
""",
        "src/main/java/com/ev/CouponRepository.java": r"""package com.ev;
import org.springframework.data.jpa.repository.JpaRepository;
public interface CouponRepository extends JpaRepository<Coupon, Long> { boolean existsByUserIdAndEventId(Long userId, Long eventId); }
""",
        "src/main/java/com/ev/CouponController.java": r"""package com.ev;
import org.springframework.web.bind.annotation.*;
@RestController
public class CouponController {
    private final CouponRepository coupons;
    public CouponController(CouponRepository coupons) { this.coupons = coupons; }
    @PostMapping("/events/{eventId}/coupon")
    public void issue(@RequestAttribute Long userId, @PathVariable Long eventId) { // RACE e_unique_of_other_table
        if (coupons.existsByUserIdAndEventId(userId, eventId)) throw new IllegalStateException("이미 받았습니다");
        coupons.save(new Coupon(userId, eventId));
    }
}
""",
    },
    "pc_php": {
        "composer.json": '{"require":{"php":"^8.1"}}\n',
        "sql/procs.sql": r"""CREATE PROCEDURE sp_withdraw(IN p_user INT, IN p_amount INT)
BEGIN
  UPDATE wallets SET balance = balance - p_amount WHERE user_id = p_user AND balance >= p_amount;
  IF ROW_COUNT() = 0 THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'insufficient';
  END IF;
END;

CREATE PROCEDURE sp_debit(IN p_user INT, IN p_amount INT)
BEGIN
  UPDATE wallets SET balance = balance - p_amount WHERE user_id = p_user;
END;
""",
        "withdraw.php": r"""<?php
session_start();
if (!isset($_SESSION['uid'])) { http_response_code(401); exit; }
$pdo = new PDO('mysql:host=db;dbname=shop', 'app', getenv('DB_PASS'));

function withdrawSafe(PDO $pdo, int $uid, int $amount): void // CALM h_proc_conditional
{
    $stmt = $pdo->prepare('SELECT balance FROM wallets WHERE user_id = ?');
    $stmt->execute([$uid]);
    if ($stmt->fetchColumn() < $amount) {
        throw new RuntimeException('insufficient');
    }
    $call = $pdo->prepare('CALL sp_withdraw(?, ?)');
    $call->execute([$uid, $amount]);
}

function withdrawPlain(PDO $pdo, int $uid, int $amount): void // RACE h_proc_plain
{
    $stmt = $pdo->prepare('SELECT balance FROM wallets WHERE user_id = ?');
    $stmt->execute([$uid]);
    if ($stmt->fetchColumn() < $amount) {
        throw new RuntimeException('insufficient');
    }
    $call = $pdo->prepare('CALL sp_debit(?, ?)');
    $call->execute([$uid, $amount]);
}

$_POST['mode'] === 'a' ? withdrawSafe($pdo, $_SESSION['uid'], (int) $_POST['amount']) : withdrawPlain($pdo, $_SESSION['uid'], (int) $_POST['amount']);
""",
    },
}
