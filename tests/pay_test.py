"""결제 · 이체 · 환불 · 통지 서명 규칙이 틀린 코드에서만 나오는가 (analyzer/code/pay.py, conds.py).

표본의 줄 끝에 적은 `//= 규칙` 자리에서만 후보가 나와야 한다. 같은 일을 바르게 한 짝(ok)이 함께 있다.
  · 서명을 제대로 확인하는 통지 주소는 로그인이 없어도 '확인이 있는 주소' 로 읽는다
  · 결제 규칙이 까닭을 적은 주소에는 '서명 없는 콜백' · '선행 단계 확인 없음' 같은 일반 후보를 또 내지 않는다
  · 웹훅을 등록하고 지우는 화면, 로그인 대행사가 돌려보내는 주소는 밖에서 알려 오는 통지가 아니다
표본은 이 시험을 위해 지어낸 것이다.

  python tests/pay_test.py
"""
from __future__ import annotations

import csv
import json
import re
import subprocess
import sys
from pathlib import Path

import pay_samples
import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
SRC = {
    "cs": {
        "PaymentsController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("payments")]
public class PaymentsController : ControllerBase {
  private readonly AppDb _db; private readonly IPortOneClient _client;
  public PaymentsController(AppDb db, IPortOneClient client) { _db = db; _client = client; }
  [HttpPost("bad/verify")]
  public async Task<IActionResult> Bad([FromBody] VerifyRequest req) {
    var payment = await _client.GetPaymentAsync(req.ImpUid);
    var order = await _db.Orders.FindAsync(req.OrderId);
    if (payment.Status == "paid") {
      order.Status = OrderStatus.Paid;  //= unbound
      await _db.SaveChangesAsync();
    }
    return Ok();
  }
  [HttpPost("ok/verify")]
  public async Task<IActionResult> Good([FromBody] VerifyRequest req) {
    var payment = await _client.GetPaymentAsync(req.ImpUid);
    var order = await _db.Orders.FindAsync(req.OrderId);
    if (payment.Status != "paid" || payment.Amount != order.Amount || payment.MerchantUid != order.Uid) return BadRequest();
    order.Status = OrderStatus.Paid;
    await _db.SaveChangesAsync();
    return Ok();
  }
}
public class VerifyRequest { public string ImpUid { get; set; } public int OrderId { get; set; } }
""",
        "shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
    },
    "go": {
        "go.mod": """module shop
go 1.22
require github.com/gin-gonic/gin v1.9.1
""",
        "main.go": """package main

import (
	"crypto/hmac"
	"net/http"

	"github.com/gin-gonic/gin"
)

type TransferReq struct {
	To     uint  `json:"to"`
	Amount int64 `json:"amount"`
}
type SafeReq struct {
	To         uint  `json:"to"`
	SendAmount int64 `json:"send_amount" binding:"required,gt=0"`
}

func main() {
	r := gin.Default()
	r.POST("/bad/transfer", badTransfer)
	r.POST("/ok/transfer", okTransfer)
	r.POST("/bad/payment/notify", badNotify)
	r.POST("/ok/payment/notify", okNotify)
	r.Run()
}

func badTransfer(c *gin.Context) {
	var req TransferReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, nil)
		return
	}
	acc := findAccount(c.GetUint("uid"))
	if acc.Balance < req.Amount {
		c.JSON(http.StatusBadRequest, nil)
		return
	}
	acc.Balance -= req.Amount  //= sign
	db.Save(&acc)
	c.JSON(200, acc)
}

func okTransfer(c *gin.Context) {
	var req SafeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, nil)
		return
	}
	acc := findAccount(c.GetUint("uid"))
	if acc.Balance < req.SendAmount {
		c.JSON(http.StatusBadRequest, nil)
		return
	}
	acc.Balance -= req.SendAmount
	db.Save(&acc)
	c.JSON(200, acc)
}

func verifySign(body []byte, sign string) bool {
	if secret == "" {  //= skip
		return true
	}
	return hmac.Equal(mac(body, secret), []byte(sign))
}

func verifySignOk(body []byte, sign string) bool {
	if secret == "" {
		return false
	}
	return hmac.Equal(mac(body, secret), []byte(sign))
}

func badNotify(c *gin.Context) {
	orderID := c.PostForm("order_id")
	status := c.PostForm("trade_status")
	if status == "TRADE_SUCCESS" {
		db.Model(&Order{}).Where("id = ?", orderID).Update("status", "paid")  //= told
	}
	c.String(200, "success")
}

func okNotify(c *gin.Context) {
	body, _ := c.GetRawData()
	if !verifySignOk(body, c.GetHeader("X-Sign")) {
		c.AbortWithStatus(401)
		return
	}
	orderID := c.PostForm("order_id")
	if c.PostForm("trade_status") == "TRADE_SUCCESS" {
		db.Model(&Order{}).Where("id = ?", orderID).Update("status", "paid")
	}
	c.String(200, "success")
}
""",
    },
    "java": {
        "pom.xml": '<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>',
        "src/main/java/shop/ConfirmRequest.java": """package shop;
public class ConfirmRequest {
  private String paymentKey; private String orderId; private long amount;
  public String getPaymentKey() { return paymentKey; }
  public String getOrderId() { return orderId; }
  public long getAmount() { return amount; }
}
""",
        "src/main/java/shop/PaymentController.java": """package shop;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/payments")
public class PaymentController {
  private final PaymentService service;
  PaymentController(PaymentService service) { this.service = service; }
  @PostMapping("/bad/confirm")
  public Order bad(@RequestBody ConfirmRequest req) { return service.confirmBad(req.getPaymentKey(), req.getOrderId(), req.getAmount()); }
  @PostMapping("/ok/confirm")
  public Order ok(@RequestBody ConfirmRequest req) { return service.confirmOk(req.getPaymentKey(), req.getOrderId(), req.getAmount()); }
  @PostMapping("/bad/callback")
  public String callback(@RequestParam String orderNo, @RequestParam String resultCode) {
    Order order = service.find(orderNo);
    if ("0000".equals(resultCode)) {
      order.setStatus(OrderStatus.PAID);  //= told
      service.save(order);
    }
    return "OK";
  }
  @PostMapping("/bad/withdraw")
  public void withdraw(@RequestBody WithdrawRequest req, @AuthenticationPrincipal LoginUser user) { service.withdraw(user.getId(), req.getAmount()); }
  @PostMapping("/ok/withdraw")
  public void withdrawOk(@RequestBody SafeWithdrawRequest req, @AuthenticationPrincipal LoginUser user) { service.withdrawOk(user.getId(), req.getWithdrawAmount()); }
  @PostMapping("/bad/notify")
  public String notify(@RequestHeader(value = "X-Signature", required = false) String signature, @RequestBody String body) {
    if (signature != null && !signer.verifySignature(body, signature)) {  //= skip
      return "FAIL";
    }
    service.markPaid(body);
    return "OK";
  }
  @PostMapping("/ok/notify")
  public String notifyOk(@RequestHeader("X-Signature") String signature, @RequestBody String body) {
    if (signature == null || !signer.verifySignature(body, signature)) {
      return "FAIL";
    }
    service.markPaid(body);
    return "OK";
  }
}
""",
        "src/main/java/shop/PaymentService.java": """package shop;
import java.math.BigDecimal;
@org.springframework.stereotype.Service
public class PaymentService {
  private final OrderRepository orders; private final TossClient tossClient; private final WalletRepository wallets;
  PaymentService(OrderRepository orders, TossClient tossClient, WalletRepository wallets) { this.orders = orders; this.tossClient = tossClient; this.wallets = wallets; }
  public Order confirmBad(String paymentKey, String orderId, long amount) {
    PaymentResult result = tossClient.confirm(paymentKey, orderId, amount);
    Order order = orders.findByOrderNo(result.getOrderId()).orElseThrow();
    order.setStatus(OrderStatus.PAID);  //= amount
    return orders.save(order);
  }
  public Order confirmOk(String paymentKey, String orderId, long amount) {
    Order order = orders.findByOrderNo(orderId).orElseThrow();
    if (order.getTotalAmount() != amount) {
      throw new IllegalArgumentException("금액 불일치");
    }
    PaymentResult result = tossClient.confirm(paymentKey, orderId, amount);
    order.setStatus(OrderStatus.PAID);
    return orders.save(order);
  }
  public void withdraw(Long userId, BigDecimal amount) {
    Wallet wallet = wallets.findByUserId(userId).orElseThrow();
    if (wallet.getBalance().compareTo(amount) < 0) {
      throw new IllegalStateException("잔액 부족");
    }
    wallet.setBalance(wallet.getBalance().subtract(amount));  //= sign
    wallets.save(wallet);
  }
  public void withdrawOk(Long userId, BigDecimal withdrawAmount) {
    Wallet wallet = wallets.findByUserId(userId).orElseThrow();
    if (wallet.getBalance().compareTo(withdrawAmount) < 0) {
      throw new IllegalStateException("잔액 부족");
    }
    wallet.setBalance(wallet.getBalance().subtract(withdrawAmount));
    wallets.save(wallet);
  }
}
""",
        "src/main/java/shop/SafeWithdrawRequest.java": """package shop;
import java.math.BigDecimal;
import jakarta.validation.constraints.*;
public class SafeWithdrawRequest {
  @NotNull
  @Positive
  private BigDecimal withdrawAmount;
  public BigDecimal getWithdrawAmount() { return withdrawAmount; }
}
""",
        "src/main/java/shop/WithdrawRequest.java": """package shop;
import java.math.BigDecimal;
public class WithdrawRequest {
  @jakarta.validation.constraints.NotNull
  private BigDecimal amount;
  private String bank;
  public BigDecimal getAmount() { return amount; }
}
""",
    },
    "js": {
        "package.json": '{"name":"shop","dependencies":{"express":"4.18.2","stripe":"14.0.0","axios":"1.6.0"}}',
        "src/app.js": """const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const { Order, Payment, Wallet } = require('./models');
const app = express();
app.use(express.json());

// told: 요청이 알려 준 결과만 믿는다
app.post('/bad/payment/callback', async (req, res) => {
  const order = await Order.findByPk(req.body.orderId);
  if (req.body.status === 'success') {
    order.status = 'PAID';  //= told
    await order.save();
  }
  res.json({ ok: true });
});
// told: 조건도 없다
app.get('/bad/payment/success', async (req, res) => {
  await Order.update({ status: 'PAID' }, { where: { id: req.query.orderId } });  //= told
  res.redirect('/orders');
});
// unbound: 요청이 준 결제 번호를 조회하지만 주문과 견주지 않는다
app.post('/bad/payment/verify', async (req, res) => {
  const { imp_uid, orderId } = req.body;
  const payment = await iamport.payment.getByImpUid({ imp_uid });
  const order = await Order.findByPk(orderId);
  if (payment.status === 'paid') {
    await order.update({ status: 'PAID' });  //= unbound
  }
  res.json({ ok: true });
});
// 막힘: 금액과 주문 번호를 견준다
app.post('/ok/payment/verify', async (req, res) => {
  const { imp_uid, orderId } = req.body;
  const payment = await iamport.payment.getByImpUid({ imp_uid });
  const order = await Order.findByPk(orderId);
  if (payment.status === 'paid' && payment.amount === order.amount && payment.merchant_uid === order.uid) {
    await order.update({ status: 'PAID' });
  }
  res.json({ ok: true });
});
// amount: 요청이 준 금액으로 승인한다
app.post('/bad/payment/confirm', async (req, res) => {
  const { paymentKey, orderId, amount } = req.body;
  const r = await axios.post('https://api.tosspayments.com/v1/payments/confirm', { paymentKey, orderId, amount }, { headers });
  const order = await Order.findOne({ where: { orderId: r.data.orderId } });
  order.status = 'PAID';  //= amount
  await order.save();
  res.json(order);
});
// 막힘: 승인 전에 저장된 금액과 견준다
app.post('/ok/payment/confirm', async (req, res) => {
  const { paymentKey, orderId, amount } = req.body;
  const order = await Order.findOne({ where: { orderId } });
  if (order.totalAmount !== Number(amount)) return res.status(400).json({ message: '금액이 다릅니다' });
  const r = await axios.post('https://api.tosspayments.com/v1/payments/confirm', { paymentKey, orderId, amount }, { headers });
  order.status = 'PAID';
  await order.save();
  res.json(order);
});
// price: 값을 요청에서 받는다
app.post('/bad/orders', async (req, res) => {
  const { productId, quantity, price } = req.body;
  const order = await Order.create({ productId, quantity, total: price * quantity, userId: req.user.id });  //= price
  res.json(order);
});
app.post('/ok/orders', async (req, res) => {
  const { productId, quantity } = req.body;
  if (!Number.isInteger(quantity) || quantity < 1) return res.status(400).end();
  const product = await Product.findByPk(productId);
  const order = await Order.create({ productId, quantity, total: product.price * quantity, userId: req.user.id });
  res.json(order);
});
// sign: 음수 송금
app.post('/bad/transfer', async (req, res) => {
  const { toAccount, amount } = req.body;
  const from = await Wallet.findOne({ where: { userId: req.user.id } });
  const to = await Wallet.findOne({ where: { id: toAccount } });
  if (from.balance < amount) return res.status(400).end();
  from.balance -= amount;  //= sign
  to.balance += amount;  //= self
  await from.save(); await to.save();
  res.end();
});
app.post('/ok/transfer', async (req, res) => {
  const { toAccount, amount } = req.body;
  if (!(amount > 0)) return res.status(400).end();
  const from = await Wallet.findOne({ where: { userId: req.user.id } });
  const to = await Wallet.findOne({ where: { id: toAccount } });
  if (from.id === to.id) return res.status(400).end();
  if (from.balance < amount) return res.status(400).end();
  from.balance -= amount;
  to.balance += amount;
  await from.save(); await to.save();
  res.end();
});
// skip: 서명이 있을 때만 확인
app.post('/bad/webhook', (req, res) => {
  const sig = req.headers['x-signature'];
  if (sig) {  //= skip
    const mine = crypto.createHmac('sha256', SECRET).update(JSON.stringify(req.body)).digest('hex');
    if (mine !== sig) return res.status(401).end();
  }
  Order.update({ status: 'PAID' }, { where: { id: req.body.orderId } });
  res.end();
});
app.post('/ok/webhook', (req, res) => {
  const sig = req.headers['x-signature'];
  if (!sig) return res.status(401).end();
  const mine = crypto.createHmac('sha256', SECRET).update(JSON.stringify(req.body)).digest('hex');
  if (mine !== sig) return res.status(401).end();
  Order.update({ status: 'PAID' }, { where: { id: req.body.orderId } });
  res.end();
});
app.listen(3000);
""",
        "src/verify.js": """const crypto = require('crypto');
function verifyWebhookBad(req) {
  const secret = process.env.WEBHOOK_SECRET;
  if (!secret) return true;  //= skip
  const mine = crypto.createHmac('sha256', secret).update(req.rawBody).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(mine), Buffer.from(req.headers['x-signature']));
}
function verifyWebhookOk(req) {
  const secret = process.env.WEBHOOK_SECRET;
  if (!secret) return false;
  const mine = crypto.createHmac('sha256', secret).update(req.rawBody).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(mine), Buffer.from(req.headers['x-signature']));
}
function handleUnused(req, res) {
  verifyWebhookOk(req);  //= unused
  crypto.timingSafeEqual(a, b);
  process(req.body);
}
module.exports = { verifyWebhookBad, verifyWebhookOk };
""",
    },
    "jsp": {
        "pom.xml": '<project><artifactId>jsp</artifactId></project>',
        "src/main/webapp/pay/return.jsp": """<%@ page language="java" contentType="text/html; charset=UTF-8" %>
<%@ page import="java.sql.*" %>
<%
  request.setCharacterEncoding("UTF-8");
  String resultCode = request.getParameter("resultCode");
  String oid = request.getParameter("oid");
  if ("0000".equals(resultCode)) {
    PreparedStatement ps = con.prepareStatement("UPDATE orders SET status = 'PAID' WHERE order_no = ?");  //= told
    ps.setString(1, oid);
    ps.executeUpdate();
  }
%>
""",
    },
    "kt": {
        "build.gradle.kts": 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web:3.2.0") }',
        "src/main/kotlin/shop/PointController.kt": """package shop
import org.springframework.web.bind.annotation.*
@RestController
@RequestMapping("/points")
class PointController(private val service: PointService) {
    @PostMapping("/bad/send")
    fun bad(@RequestBody req: SendRequest, @AuthenticationPrincipal user: LoginUser) = service.send(user.id, req.toUserId, req.amount)
    @PostMapping("/ok/send")
    fun ok(@RequestBody req: SendRequest, @AuthenticationPrincipal user: LoginUser) = service.sendOk(user.id, req.toUserId, req.amount)
}
data class SendRequest(val toUserId: Long, val amount: Long)
@Service
class PointService(private val wallets: WalletRepository) {
    @Transactional
    fun send(fromId: Long, toId: Long, amount: Long) {
        val from = wallets.findByUserId(fromId)
        val to = wallets.findByUserId(toId)
        if (from.balance < amount) throw IllegalStateException("부족")
        from.balance -= amount  //= sign
        to.balance += amount
    }
    @Transactional
    fun sendOk(fromId: Long, toId: Long, amount: Long) {
        require(amount > 0) { "금액 오류" }
        val from = wallets.findByUserId(fromId)
        val to = wallets.findByUserId(toId)
        if (from.balance < amount) throw IllegalStateException("부족")
        from.balance -= amount
        to.balance += amount
    }
}
""",
    },
    "php": {
        "composer.json": '{"name":"a/b","require":{"laravel/framework":"^10.0"}}',
        "src/PayController.php": r"""<?php
namespace App\Http\Controllers;
class PayController {
    public function badPayload($request) {
        if (!$secret = $this->getWebhookSecret()) {  //= skip
            return json_decode($request->getContent(), true);
        }
        $event = Webhook::constructEvent($request->getContent(), $request->header('stripe-signature'), $secret);
        return $event->toArray();
    }
    public function verifyBadHost($request, array $params): void {
        if ('localhost' === $request->getUri()->getHost()) {  //= skip
            return;
        }
        $sign = $request->getHeaderLine('Signature');
        if (empty($sign)) {
            throw new InvalidSignException('empty');
        }
        if (!hash_equals($this->mac($request), $sign)) {
            throw new InvalidSignException('bad');
        }
    }
    public function completePurchase($data) {
        $response = $this->gateway->completePurchase($data)->send();
        if ($response->isError()) {
            $this->payment->Status = 'Failed';
        } else {
            $this->payment->Status = 'Captured';  //= unfailed
        }
        if ($response->isPending()) { $this->log('pending'); }
    }
    public function completeOk($data) {
        $response = $this->gateway->completePurchase($data)->send();
        if ($response->isSuccessful()) {
            $this->payment->Status = 'Captured';
        } elseif ($response->isPending()) {
            $this->payment->Status = 'Pending';
        }
    }
    public function notifyBad($request, $hash) {
        $order = Order::whereHash($hash)->first();
        $payment = $this->mollie->payments->get($request->input('id'));
        if ($payment->isPaid()) {
            $order->markAsPaid();  //= unbound
        }
    }
    public function notifyOk($request, $hash) {
        $order = Order::whereHash($hash)->first();
        $payment = $this->mollie->payments->get($request->input('id'));
        if ($payment->isPaid() && $payment->metadata->order_id == $order->id) {
            $order->markAsPaid();
        }
    }
}
""",
    },
    "py": {
        "app/main.py": """import hmac, hashlib, os
from fastapi import FastAPI, Request, Depends, HTTPException
from pydantic import BaseModel, Field
app = FastAPI()
class TransferIn(BaseModel):
    to_account: int
    amount: float
class SafeTransfer(BaseModel):
    to_account: int
    amount_krw: float = Field(gt=0)
class RefundIn(BaseModel):
    payment_id: str
    refund_amount: int
@app.post("/bad/transfer")
def transfer(body: TransferIn, user=Depends(get_user), db=Depends(get_db)):
    sender = db.query(Account).filter(Account.user_id == user.id).first()
    receiver = db.query(Account).filter(Account.id == body.to_account).first()
    if sender.balance < body.amount:
        raise HTTPException(400)
    sender_balance = sender.balance
    receiver_balance = receiver.balance
    sender.balance = sender_balance - body.amount  #= sign,self
    receiver.balance = receiver_balance + body.amount
    db.commit()
@app.post("/ok/transfer")
def transfer_ok(body: SafeTransfer, user=Depends(get_user), db=Depends(get_db)):
    sender = db.query(Account).filter(Account.user_id == user.id).first()
    receiver = db.query(Account).filter(Account.id == body.to_account).first()
    if sender.id == receiver.id:
        raise HTTPException(400)
    if sender.balance < body.amount_krw:
        raise HTTPException(400)
    sender_balance = sender.balance
    receiver_balance = receiver.balance
    sender.balance = sender_balance - body.amount_krw
    receiver.balance = receiver_balance + body.amount_krw
    db.commit()
@app.post("/bad/refund")
def refund(body: RefundIn, user=Depends(get_user)):
    pay = load_payment(body.payment_id, user.id)
    stripe.Refund.create(payment_intent=pay.intent, amount=body.refund_amount)  #= refund
@app.post("/ok/refund")
def refund_ok(body: RefundIn, user=Depends(get_user)):
    pay = load_payment(body.payment_id, user.id)
    if body.refund_amount > pay.amount - pay.refunded:
        raise HTTPException(400)
    stripe.Refund.create(payment_intent=pay.intent, amount=body.refund_amount)
@app.post("/bad/hook")
async def hook(request: Request):
    raw = await request.body()
    if WEBHOOK_SECRET:  #= skip
        mine = hmac.new(WEBHOOK_SECRET, raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mine, request.headers.get("x-sign", "")):
            raise HTTPException(401)
    save(raw)
@app.post("/ok/hook")
async def hook_ok(request: Request):
    raw = await request.body()
    if not WEBHOOK_SECRET:
        raise HTTPException(500)
    mine = hmac.new(WEBHOOK_SECRET, raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mine, request.headers.get("x-sign", "")):
        raise HTTPException(401)
    save(raw)
@app.post("/bad/charge/webhook")
async def topup(request: Request, db=Depends(get_db)):
    data = await request.json()
    verify_signature(request)
    wallet = db.query(Wallet).filter(Wallet.user_id == data["user_id"]).first()
    wallet.balance += data["amount"]  #= again
    db.commit()
""",
        "requirements.txt": """fastapi
stripe
""",
    },
    "rb": {
        "app/controllers/payments_controller.rb": """class PaymentsController < ApplicationController
  def callback
    order = Order.find(params[:order_id])
    if params[:result] == 'success'
      order.update!(status: 'paid')  #= told
    end
    head :ok
  end

  def give
    sender = current_user
    receiver = User.find(params[:user_id])
    amount = params[:amount].to_i
    return head(:bad_request) if sender.points < amount
    sender.points -= amount  #= sign
    receiver.points += amount  #= self
    sender.save!
    receiver.save!
    head :ok
  end

  def give_ok
    sender = current_user
    receiver = User.find(params[:user_id])
    amount = params[:amount].to_i
    return head(:bad_request) if amount <= 0 || sender.points < amount
    return head(:bad_request) if sender.id == receiver.id
    sender.points -= amount
    receiver.points += amount
    sender.save!
    receiver.save!
    head :ok
  end

  def order
    Order.create!(product_id: params[:product_id], price: params[:price], user: current_user)  #= price
    head :created
  end
end
""",
        "config/routes.rb": """Rails.application.routes.draw do
  post '/bad/payments/callback', to: 'payments#callback'
  post '/bad/points/send', to: 'payments#give'
  post '/ok/points/send', to: 'payments#give_ok'
  post '/bad/orders', to: 'payments#order'
end
""",
        "Gemfile": """gem 'rails', '7.1.0'
""",
    },
}
SRC["hooks"] = {
    "package.json": '{"name":"hooks","dependencies":{"express":"4.18.2","stripe":"14.0.0","alipay-sdk":"3.6.1"}}',
    "src/app.js": """const express = require('express');
const crypto = require('crypto');
const stripe = require('stripe')(process.env.STRIPE_KEY);
const AlipaySdk = require('alipay-sdk').default;
const { Order, Hook, Member } = require('./models');
const mailer = require('./mailer');
const alipay = new AlipaySdk({ appId: process.env.ALIPAY_APP });
const app = express();
app.post('/api/stripe/webhook', express.raw({ type: '*/*' }), async (req, res) => {
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    return res.status(400).send('bad signature');
  }
  if (event.type === 'checkout.session.completed') {
    await Order.update({ status: 'PAID' }, { where: { id: event.data.object.metadata.orderId } });
  }
  res.json({ received: true });
});
app.post('/api/alipay/notify', async (req, res) => {
  if (!alipay.checkNotifySign(req.body)) return res.send('fail');
  await Order.update({ status: 'PAID' }, { where: { id: req.body.out_trade_no } });
  res.send('success');
});
app.post('/api/ship/webhook', async (req, res) => {
  await Order.update({ shippedAt: req.body.at }, { where: { id: req.body.orderId } });
  res.end();
});
app.get('/api/webhooks/:id', async (req, res) => { res.json(await Hook.findByPk(req.params.id)); });
app.post('/api/webhooks', async (req, res) => { res.json(await Hook.create({ url: req.body.url })); });
app.delete('/api/webhooks/:id', async (req, res) => { await Hook.destroy({ where: { id: req.params.id } }); res.end(); });
app.get('/oauth/callback', async (req, res) => {
  const member = await Member.findOne({ where: { code: req.query.code } });
  res.json(member);
});
app.post('/create-stripe-payment-intent', async (req, res) => {
  const order = await Order.findByPk(req.body.orderId);
  const intent = await stripe.paymentIntents.create({ amount: order.amount, currency: 'krw' });
  res.json({ secret: intent.client_secret });
});
app.post('/api/invite/email', async (req, res) => {
  await mailer.sendMail({ to: req.body.email, subject: '초대' });
  res.end();
});
app.listen(3000);
""",
    "src/mailer.js": "const nodemailer = require('nodemailer');\nmodule.exports = nodemailer.createTransport({ host: 'localhost' });\n",
}
SRC["epay"] = {
    "go.mod": "module epay\ngo 1.22\nrequire github.com/gin-gonic/gin v1.9.1\n",
    "main.go": """package main

import (
	"github.com/Calcium-Ion/go-epay/epay"
	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.Default()
	r.POST("/epay/notify", epayNotify)
	r.Run()
}

func epayNotify(c *gin.Context) {
	params := map[string]string{"out_trade_no": c.PostForm("out_trade_no"), "sign": c.PostForm("sign")}
	client := getEpayClient()
	if client == nil {
		c.String(200, "fail")
		return
	}
	verifyInfo, err := client.Verify(params)
	if err != nil || !verifyInfo.VerifyStatus {
		c.String(200, "fail")
		return
	}
	db.Model(&Order{}).Where("no = ?", verifyInfo.ServiceTradeNo).Update("status", "paid")
	c.String(200, "success")
}
""",
}
# 잔액을 DB 에 시켜 고치는 꼴: {$inc} · decrement() · balance = balance - ? · F("balance") - x · 매퍼 XML · @Query
SRC.update({
    "db_cs": {
        "w.csproj": r"""<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
""",
        "WalletController.cs": r"""using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
[ApiController]
[Authorize]
[Route("wallet")]
public class WalletController : ControllerBase {
  private readonly AppDb _db;
  public WalletController(AppDb db) { _db = db; }
  [HttpPost("withdraw")]
  public async Task<IActionResult> Withdraw([FromBody] MoveRequest req) {
    await _db.Wallets.Where(w => w.UserId == User.GetUserId()).ExecuteUpdateAsync(s => s.SetProperty(w => w.Balance, w => w.Balance - req.Amount));  //= sign
    return Ok();
  }
  [HttpPost("withdraw-ok")]
  public async Task<IActionResult> WithdrawOk([FromBody] MoveOkRequest req) {
    await _db.Wallets.Where(w => w.UserId == User.GetUserId()).ExecuteUpdateAsync(s => s.SetProperty(w => w.Balance, w => w.Balance - req.Amount));
    return Ok();
  }
}
public class MoveRequest { public decimal Amount { get; set; } }
public class MoveOkRequest { [Range(1, 1000000)] public decimal Amount { get; set; } }
""",
    },
    "db_go": {
        "go.mod": r"""module w
go 1.22
require github.com/gin-gonic/gin v1.9.1
""",
        "main.go": r"""package main

import (
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Req struct {
	Amount int64 `json:"amount"`
}
type OkReq struct {
	Amount int64 `json:"amount" binding:"required,gt=0"`
}

var db *gorm.DB

func Withdraw(c *gin.Context) {
	var req Req
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	db.Model(&Wallet{}).Where("user_id = ?", c.GetInt("uid")).UpdateColumn("balance", gorm.Expr("balance - ?", req.Amount))  //= sign
	c.JSON(200, gin.H{"ok": true})
}

func WithdrawOk(c *gin.Context) {
	var req OkReq
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	db.Model(&Wallet{}).Where("user_id = ?", c.GetInt("uid")).UpdateColumn("balance", gorm.Expr("balance - ?", req.Amount))
	c.JSON(200, gin.H{"ok": true})
}

type Wallet struct {
	UserID  int
	Balance int64
}

func main() {
	r := gin.Default()
	r.POST("/wallet/withdraw", Withdraw)
	r.POST("/wallet/withdraw-ok", WithdrawOk)
	r.Run()
}
""",
    },
    "db_java": {
        "pom.xml": r"""<project><groupId>w</groupId><artifactId>w</artifactId><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
""",
        "src/main/java/com/w/MoveRequest.java": r"""package com.w;
public class MoveRequest { private long amount; public long getAmount() { return amount; } public void setAmount(long v) { this.amount = v; } }
""",
        "src/main/java/com/w/WalletController.java": r"""package com.w;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.core.annotation.AuthenticationPrincipal;

@RestController
@RequestMapping("/wallet")
public class WalletController {
    private final WalletService service;
    public WalletController(WalletService service) { this.service = service; }

    @PostMapping("/withdraw")
    public void withdraw(@AuthenticationPrincipal LoginUser user, @RequestBody MoveRequest req) { service.withdraw(user.getId(), req.getAmount()); }

    @PostMapping("/pay")
    public void pay(@AuthenticationPrincipal LoginUser user, @RequestBody MoveRequest req) { service.pay(user.getId(), req.getAmount()); }

    @PostMapping("/use")
    public void use(@AuthenticationPrincipal LoginUser user, @RequestBody MoveRequest req) { service.use(user.getId(), req.getAmount()); }

    @PostMapping("/spend")
    public void spend(@AuthenticationPrincipal LoginUser user, @RequestBody MoveRequest req) { service.spend(user.getId(), java.math.BigDecimal.valueOf(req.getAmount())); }

    @PostMapping("/withdraw-ok")
    public void withdrawOk(@AuthenticationPrincipal LoginUser user, @RequestBody MoveRequest req) { service.withdrawOk(user.getId(), req.getAmount()); }
}
""",
        "src/main/java/com/w/WalletMapper.java": r"""package com.w;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
@Mapper
public interface WalletMapper {
    int minus(@Param("userId") long userId, @Param("amount") long amount);
}
""",
        "src/main/java/com/w/WalletRepository.java": r"""package com.w;
import org.springframework.data.jpa.repository.*;
public interface WalletRepository extends JpaRepository<Wallet, Long> {
    @Modifying
    @Query("update Wallet w set w.balance = w.balance - :amount where w.userId = :userId")
    int change(long userId, long amount);
    Wallet findByUserId(long userId);
    @Modifying
    @Query("update Wallet w set w.balance = :balance where w.userId = :userId")
    int updateBalance(long userId, java.math.BigDecimal balance);
}
""",
        "src/main/java/com/w/WalletService.java": r"""package com.w;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.jdbc.core.JdbcTemplate;

@Service
public class WalletService {
    private final WalletMapper mapper; private final WalletRepository repo; private final JdbcTemplate jdbc;
    public WalletService(WalletMapper mapper, WalletRepository repo, JdbcTemplate jdbc) { this.mapper = mapper; this.repo = repo; this.jdbc = jdbc; }

    @Transactional
    public void withdraw(long userId, long amount) {
        mapper.minus(userId, amount);  //= sign
    }

    @Transactional
    public void pay(long userId, long amount) {
        repo.change(userId, amount);  //= sign
    }

    @Transactional
    public void use(long userId, long amount) {
        jdbc.update("UPDATE wallet SET balance = balance - ? WHERE user_id = ?", amount, userId);  //= sign
    }

    @Transactional
    public void spend(long userId, java.math.BigDecimal amount) {
        Wallet wallet = repo.findByUserId(userId);
        repo.updateBalance(userId, wallet.getBalance().subtract(amount));  //= sign
    }

    @Transactional
    public void withdrawOk(long userId, long amount) {
        if (amount <= 0) throw new IllegalArgumentException("amount");
        mapper.minus(userId, amount);
    }
}
""",
        "src/main/resources/mapper/WalletMapper.xml": r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="com.w.WalletMapper">
  <update id="minus">
    UPDATE wallet
       SET balance = balance - #{amount}
     WHERE user_id = #{userId}
  </update>
</mapper>
""",
    },
    "db_js": {
        "app.js": r"""const express = require('express');
const app = express();
app.use(express.json());
app.use('/api', require('./wallet'));
app.listen(3000);
""",
        "package.json": r"""{"name":"w","dependencies":{"express":"4"}}
""",
        "wallet.js": r"""const express = require('express');
const { Wallet, Order, prisma, sequelize, db } = require('./models');
const auth = require('./auth');
const router = express.Router();
const catalogue = [{ id: 'a', price: 10 }];

router.post('/store/orders', auth, async (req, res) => {
  const { itemId, quantity } = req.body || {};
  const item = catalogue.find((entry) => entry.id === itemId);
  if (!Number.isInteger(quantity) || quantity === 0 || quantity > 1000) return res.status(400).end();
  const change = -(item.price * quantity);
  const wallet = await Wallet.findOneAndUpdate({ user: req.user.id }, { $inc: { balance: change } }, { new: true });  //= sign
  res.json({ balance: wallet.balance });
});
router.post('/store/orders2', auth, async (req, res) => {
  const { itemId, quantity } = req.body || {};
  const item = catalogue.find((entry) => entry.id === itemId);
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 1000) return res.status(400).end();
  const wallet = await Wallet.findOneAndUpdate({ user: req.user.id }, { $inc: { balance: -(item.price * quantity) } });
  res.json({ balance: wallet.balance });
});
router.post('/wallet/withdraw', auth, async (req, res) => {
  await prisma.wallet.update({ where: { userId: req.user.id }, data: { balance: { decrement: req.body.amount } } });  //= sign
  res.end();
});
router.post('/wallet/send', auth, async (req, res) => {
  const amount = Number(req.body.amount);
  await Wallet.decrement({ balance: amount }, { where: { userId: req.user.id } });  //= sign
  await Wallet.increment('balance', { by: amount, where: { userId: req.body.to } });
  res.end();
});
router.post('/wallet/send-ok', auth, async (req, res) => {
  const amount = Number(req.body.amount);
  if (!(amount > 0)) return res.status(400).end();
  await Wallet.decrement({ balance: amount }, { where: { userId: req.user.id } });
  await Wallet.increment('balance', { by: amount, where: { userId: req.body.to } });
  res.end();
});
router.post('/wallet/pay', auth, async (req, res) => {
  await db('wallets').where({ user_id: req.user.id }).update({ balance: db.raw('balance - ?', [req.body.amount]) });  //= sign
  res.end();
});
router.post('/cart/update', auth, async (req, res) => {
  await Order.updateOne({ user: req.user.id }, { $inc: { views: req.body.count } });
  res.end();
});
module.exports = router;
""",
    },
    # 아래쪽 끝이 음수이거나 화면에만 적혀 있으면 막지 못한다. 라우트를 함수 안에서 달아도 후보는 그 주소의 것 하나다
    "floor": {
        "package.json": r"""{"dependencies":{"express":"^4.19.0","sequelize":"^6.37.0"}}
""",
        "server/app.js": r"""const express = require('express');
const app = express();
const router = express.Router();
require('./routes')(router, require('./models').Wallet);
app.use('/api', express.json(), router);
app.listen(3000);
""",
        "server/models.js": r"""const { Sequelize, DataTypes } = require('sequelize');
const db = new Sequelize(process.env.DB);
exports.Wallet = db.define('wallet', { userId: DataTypes.INTEGER, balance: DataTypes.INTEGER });
""",
        "server/auth.js": r"""module.exports = (req, res, next) => { if (!req.user) return res.status(401).end(); next(); };
""",
        "server/routes.js": r"""const auth = require('./auth');
module.exports = (router, Wallet) => {
  router.post('/wallet/withdraw', auth, async (req, res) => {
    const amount = Number(req.body.amount);
    if (amount < -1000) return res.status(400).end();
    await Wallet.decrement({ balance: amount }, { where: { userId: req.user.id } });  //= sign
    res.end();
  });
  router.post('/wallet/take', auth, async (req, res) => {
    const amount = Number(req.body.amount);
    if (amount <= 0) return res.status(400).end();
    await Wallet.decrement({ balance: amount }, { where: { userId: req.user.id } });
    res.end();
  });
};
""",
        "web/Withdraw.jsx": r"""export default function Withdraw() {
  return <form action="/api/wallet/withdraw" method="post"><input type="number" name="amount" min="1" /></form>;
}
""",
    },
    "db_php": {
        "app/Http/Controllers/WalletController.php": r"""<?php
namespace App\Http\Controllers;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class WalletController extends Controller
{
    public function withdraw(Request $request)
    {
        $amount = $request->input('amount');
        $request->user()->wallet->decrement('balance', $amount);  //= sign
        return response()->json(['ok' => true]);
    }

    public function withdrawOk(Request $request)
    {
        $data = $request->validate(['amount' => 'required|numeric|min:1']);
        $request->user()->wallet->decrement('balance', $data['amount']);
        return response()->json(['ok' => true]);
    }

    public function pay(Request $request)
    {
        $price = $request->input('amount');
        DB::table('wallets')->where('user_id', $request->user()->id)->update(['balance' => DB::raw("balance - $price")]);  //= sign
        return response()->json(['ok' => true]);
    }

    public function spend(Request $request)
    {
        $wallet = $request->user()->wallet;
        $wallet->update(['balance' => $wallet->balance - $request->amount]);  //= sign
        return response()->json(['ok' => true]);
    }
}
""",
        "composer.json": r"""{"require":{"laravel/framework":"^11.0"}}
""",
        "routes/api.php": r"""<?php
use App\Http\Controllers\WalletController;
Route::middleware('auth:sanctum')->group(function () {
    Route::post('/wallet/withdraw', [WalletController::class, 'withdraw']);
    Route::post('/wallet/withdraw-ok', [WalletController::class, 'withdrawOk']);
    Route::post('/wallet/pay', [WalletController::class, 'pay']);
    Route::post('/wallet/spend', [WalletController::class, 'spend']);
});
""",
    },
    "db_py": {
        "app.py": r"""from flask import Flask, request, jsonify
from flask_login import current_user, login_required
from django.db.models import F
from models import Wallet, db, mongo, text

app = Flask(__name__)


@app.route("/wallet/withdraw", methods=["POST"])
@login_required
def withdraw():
    amount = request.json["amount"]
    Wallet.objects.filter(user_id=current_user.id).update(balance=F("balance") - amount)  #= sign
    return jsonify(ok=True)


@app.route("/wallet/withdraw-ok", methods=["POST"])
@login_required
def withdraw_ok():
    amount = int(request.json["amount"])
    if amount <= 0:
        return jsonify(error="amount"), 400
    Wallet.objects.filter(user_id=current_user.id).update(balance=F("balance") - amount)
    return jsonify(ok=True)


@app.route("/points/use", methods=["POST"])
@login_required
def use_points():
    amount = request.json["amount"]
    if amount == 0:
        return jsonify(error="amount"), 400
    mongo.db.users.update_one({"_id": current_user.id}, {"$inc": {"points": -amount}})  #= sign
    return jsonify(ok=True)


@app.route("/wallet/pay", methods=["POST"])
@login_required
def pay():
    db.session.execute(text("UPDATE wallet SET balance = balance - :amount WHERE user_id = :uid"), {"amount": request.json["amount"], "uid": current_user.id})  #= sign
    return jsonify(ok=True)
""",
        "requirements.txt": r"""flask
""",
    },
})
SRC["cart"] = {
    # 재고보다 많은지만 보고 0 보다 큰지는 보지 않는다. 이름이 quantityCheck 여도 본문을 본다
    "package.json": '{"name":"cart","dependencies":{"express":"4"}}',
    "app.js": """const express = require('express');
const cart = require('./routes/cart');
const app = express();
app.use(express.json());
app.post('/cart/items', cart.quantityCheckBefore(), cart.add);
app.post('/cart/ok/items', cart.goodCheckBefore(), cart.add);
app.listen(3000);
""",
    "routes/cart.js": """const { Product, CartItem } = require('../models');

exports.quantityCheckBefore = () => (req, res, next) => {
  quantityCheck(req, res, next, req.body.productId, req.body.quantity);
};

exports.goodCheckBefore = () => (req, res, next) => {
  if (!(req.body.quantity > 0)) return res.status(400).end();
  stockCheck(req, res, next, req.body.productId, req.body.quantity);
};

exports.add = async (req, res) => {
  res.json(await CartItem.create({ productId: req.body.productId, quantity: req.body.quantity }));
};

async function quantityCheck(req, res, next, id, quantity) {
  const product = await Product.findByPk(id);
  if (product.stock >= quantity) {  //= sign
    next();
  } else {
    res.status(400).json({ error: 'out of stock' });
  }
}

async function stockCheck(req, res, next, id, quantity) {
  const product = await Product.findByPk(id);
  if (product.stock < quantity) return res.status(400).json({ error: 'out of stock' });
  next();
}
""",
}
SRC.update(pay_samples.SRC)                                  # 넘치는 곱셈 · 품목 목록의 합계
# 서명을 확인하는 주소 (로그인이 없어도 REQUIRED)
SIGNED = {("go", "/ok/payment/notify"), ("java", "/payments/ok/notify"), ("js", "/ok/webhook"), ("py", "/ok/hook"), ("py", "/bad/charge/webhook"), ("hooks", "/api/stripe/webhook"), ("hooks", "/api/alipay/notify"), ("epay", "/epay/notify"), ("thin", "/api/parcel/webhook")}
SAID = "로그인 대신 보낸 쪽의 서명을 확인한다"
# '서명 없는 콜백' 이라고 적어도 되는 주소
BARE = {("hooks", "/api/ship/webhook"), ("thin", "/api/stock/webhook")}

# 받아서 넘기기만 하는 통지 주소: 넘겨받은 쪽이 서명을 보는지까지 읽어야 한다. code 와 state 를 함께 받는 것은 로그인 대행사가 돌려보낸 요청이다
SRC["thin"] = {
    "package.json": '{"name":"thin","dependencies":{"express":"4.18.2"}}',
    "app.js": """const express = require('express');
const { Parcel, Stock, Login } = require('./desk');
const app = express();
const parcel = new Parcel(), stock = new Stock(), login = new Login();
app.use(express.json());
app.post('/api/parcel/webhook', (req, res, next) => { parcel.receive(req, res).catch(next); });
app.post('/api/stock/webhook', (req, res, next) => { stock.receive(req, res).catch(next); });
app.get('/callback', (req, res, next) => { login.back(req, res).catch(next); });
app.listen(3000);
""",
    "desk.js": """const crypto = require('crypto');
const db = require('./db');
class Parcel {
  async receive(req, res) {
    const mine = crypto.createHmac('sha256', process.env.PARCEL_KEY).update(JSON.stringify(req.body)).digest();
    if (!crypto.timingSafeEqual(mine, Buffer.from(req.get('X-Parcel-Sign') || '', 'hex'))) return res.sendStatus(401);
    await db.query('UPDATE parcels SET state = ? WHERE no = ?', [req.body.state, req.body.no]);
    res.sendStatus(200);
  }
}
class Stock {
  async receive(req, res) {
    await db.query('UPDATE stocks SET amount = ? WHERE sku = ?', [req.body.amount, req.body.sku]);
    res.sendStatus(200);
  }
}
class Login {
  async back(req, res) {
    const code = req.query.code, state = req.query.state;
    const rows = await db.query('SELECT * FROM login_waits WHERE state = ?', [state]);
    if (!rows.length) return res.sendStatus(400);
    await db.query('DELETE FROM login_waits WHERE state = ?', [state]);
    res.redirect('/home?code=' + encodeURIComponent(code));
  }
}
module.exports = { Parcel, Stock, Login };
""",
    "db.js": """const mysql = require('mysql2/promise');
module.exports = mysql.createPool({ host: 'db' });
""",
}
MARK = re.compile(r"  (?://|#)= ([a-z,]+)$")


def main() -> int:
    td, want = tmpdir.make("ca_pay_"), set()
    for repo, files in SRC.items():
        for rel, text in files.items():
            p, lines = td / "src" / repo / rel, []
            for n, line in enumerate(text.split("\n"), 1):
                if m := MARK.search(line):
                    want |= {(repo, rel, n, rule) for rule in m[1].split(",")}
                    line = line[:m.start()]                  # 표시는 떼고 적는다: 표시의 낱말이 판정에 끼지 않게
                lines.append(line)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("\n".join(lines), encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    rows = json.loads((td / "o" / "candidates.json").read_text(encoding="utf-8"))
    pays = [c for c in rows if c["type"] == "PAY"]
    got = {(c["repo"], c["file"], c["line"], c["facts"]["rule"]) for c in pays}
    bad = [f"못 찾음 {k}" for k in sorted(want - got)] + [f"헛것 {k}" for k in sorted(got - want)]
    bad += [f"두 번 나옴 {k}" for k in sorted(got) if sum((c["repo"], c["file"], c["line"], c["facts"]["rule"]) == k for c in pays) > 1]

    with open(td / "o" / "entries.csv", encoding="utf-8-sig", newline="") as fh:
        entries = list(csv.DictReader(fh))
    signed = {(e["repo"], e["path"]) for e in entries if SAID in (e.get("auth_evidence") or "")}
    bad += [f"서명 확인을 못 읽음 {k}" for k in sorted(SIGNED - signed)] + [f"확인이 없거나 건너뛰는데 확인했다고 함 {k}" for k in sorted(signed - SIGNED)]
    bad += [f"{e['repo']} {e['path']}: 서명을 확인하는데 {e['auth']}" for e in entries if (e["repo"], e["path"]) in SIGNED and e["auth"] != "REQUIRED"]

    told = {(c["repo"], (c["entry"] or {}).get("path")) for c in pays if c["facts"]["rule"] in ("told", "unbound", "amount", "skip")} - {(r, None) for r in SRC}
    for c in rows:
        k = c["repo"], (c.get("entry") or {}).get("path")
        if any("외부 콜백" in f for f in c.get("flags") or []) and k not in BARE:
            bad.append(f"밖에서 알려 오는 통지가 아니거나 까닭을 이미 적었는데 '서명 없는 콜백' {k}")
        if k in told | SIGNED and c["type"] in ("STATE_SKIP", "CLIENT_STATE") or k in told | SIGNED and c["type"] == "ABUSE" and c["facts"].get("abuse") == "send":
            bad.append(f"같은 까닭의 후보가 또 나옴 {c['type']} {k}")
    skips = {(c["repo"], c["file"], c["line"]) for c in pays if c["facts"]["rule"] == "skip"}
    bad += [f"서명 확인을 건너뛰는 같은 줄이 일반 규칙으로도 나옴 {c['file']}:{c['line']}" for c in rows if (c.get("facts") or {}).get("rule") in ("optional-signature-check", "unset-secret-skips-verify") and (c["repo"], c["file"], c["line"]) in skips]
    if not {k for c in rows for k in [(c["repo"], (c.get("entry") or {}).get("path"))] if any("외부 콜백" in f for f in c.get("flags") or [])} >= BARE:
        bad.append(f"서명이 없는 통지를 놓침 {BARE}")
    if not any(c["type"] == "ABUSE" and c["entry"].get("path") == "/api/invite/email" for c in rows):
        bad.append("받는 쪽을 요청이 정하는 메일 발송을 놓침 /api/invite/email")
    print("\n".join(bad))
    print(f"결제 표본 {len(SRC)}개: 규칙이 나와야 할 자리 {len(want)}곳, 서명을 확인하는 주소 {len(SIGNED)}개, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
