"""결제 규칙 시험(pay_test.py)의 표본: 수량을 곱하다 넘치는 자리, 요청이 보낸 품목 목록을 돌며 합계를 내는 자리,
요청이 고른 만큼 포인트를 주는 자리.

줄 끝의 `//= 규칙` · `#= 규칙` 자리에서만 후보가 나와야 한다. 이 시험을 위해 지어낸 것이다.
"""
SRC = {
    "wrapjv": {
        "src/OrderController.java": r'''package s;

import java.math.BigDecimal;
import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
    private final ProductRepository products;
    private final WalletService wallet;

    public OrderController(ProductRepository products, WalletService wallet) {
        this.products = products;
        this.wallet = wallet;
    }

    @PostMapping("/orders")
    public String order(@RequestBody OrderRequest req) {
        Product p = products.findById(req.getProductId()).orElseThrow();
        if (req.getQuantity() < 1) {
            throw new IllegalArgumentException("quantity");
        }
        int total = p.getPrice() * req.getQuantity();  //= overflow
        wallet.withdraw(total);
        return "ok";
    }

    @PostMapping("/orders/long")
    public String widened(@RequestBody OrderRequest req) {
        Product p = products.findById(req.getProductId()).orElseThrow();
        if (req.getQuantity() < 1) {
            throw new IllegalArgumentException("quantity");
        }
        long total = p.getPrice() * req.getQuantity();  //= overflow
        wallet.withdraw(total);
        return "ok";
    }

    @PostMapping("/orders/param")
    public String param(@RequestParam Long productId, @RequestParam int count) {
        Product p = products.findById(productId).orElseThrow();
        if (count <= 0) {
            throw new IllegalArgumentException("count");
        }
        wallet.withdraw(p.getPrice() * count);  //= overflow
        return "ok";
    }

    @PostMapping("/orders/cast")
    public String cast(@RequestBody OrderRequest req) {
        Product p = products.findById(req.getProductId()).orElseThrow();
        if (req.getQuantity() < 1) {
            throw new IllegalArgumentException("quantity");
        }
        long total = (long) p.getPrice() * req.getQuantity();
        wallet.withdraw(total);
        return "ok";
    }

    @PostMapping("/orders/stock")
    public String stock(@RequestBody OrderRequest req) {
        Product p = products.findById(req.getProductId()).orElseThrow();
        if (req.getQuantity() < 1 || p.getStock() < req.getQuantity()) {
            throw new IllegalArgumentException("quantity");
        }
        int total = p.getPrice() * req.getQuantity();
        wallet.withdraw(total);
        return "ok";
    }

    @PostMapping("/orders/exact")
    public String exact(@RequestBody OrderRequest req) {
        Product p = products.findById(req.getProductId()).orElseThrow();
        if (req.getQuantity() < 1) {
            throw new IllegalArgumentException("quantity");
        }
        int total = Math.multiplyExact(p.getPrice(), req.getQuantity());
        wallet.withdraw(total);
        return "ok";
    }

    @PostMapping("/orders/big")
    public String big(@RequestBody OrderRequest req) {
        Product p = products.findById(req.getProductId()).orElseThrow();
        if (req.getQuantity() < 1) {
            throw new IllegalArgumentException("quantity");
        }
        BigDecimal total = p.getUnitPrice().multiply(BigDecimal.valueOf(req.getQuantity()));
        wallet.withdraw(total);
        return "ok";
    }

    @PostMapping("/orders/capped")
    public String capped(@RequestBody CappedRequest req) {
        Product p = products.findById(req.getProductId()).orElseThrow();
        int total = p.getPrice() * req.getAmountOfItems();
        wallet.withdraw(total);
        return "ok";
    }

    @GetMapping("/orders/page")
    public int page(@RequestParam int page, @RequestParam int count) {
        int offset = page * count;
        return offset;
    }
}
''',
        "src/OrderRequest.java": r'''package s;

public class OrderRequest {
    private Long productId;
    private int quantity;

    public Long getProductId() {
        return productId;
    }

    public int getQuantity() {
        return quantity;
    }
}
''',
        "src/CappedRequest.java": r'''package s;

import jakarta.validation.constraints.*;

public class CappedRequest {
    private Long productId;

    @Min(1)
    @Max(100)
    private int amountOfItems;

    public Long getProductId() {
        return productId;
    }

    public int getAmountOfItems() {
        return amountOfItems;
    }
}
''',
        "src/Product.java": r'''package s;

import java.math.BigDecimal;
import jakarta.persistence.*;

@Entity
public class Product {
    @Id
    private Long id;
    private int price;
    private int stock;
    private BigDecimal unitPrice;

    public int getPrice() {
        return price;
    }

    public int getStock() {
        return stock;
    }

    public BigDecimal getUnitPrice() {
        return unitPrice;
    }
}
''',
    },
    "wrapgo": {
        "go.mod": r'''module g

require github.com/gin-gonic/gin v1.9.0
''',
        "main.go": r'''package main

import (
	"math"
	"net/http"

	"github.com/gin-gonic/gin"
)

type ImageRequest struct {
	Model string `json:"model"`
	N     int    `json:"n"`
}

type BuyRequest struct {
	Quantity  int   `json:"quantity"`
	ProductID int64 `json:"product_id"`
}

type TagRequest struct {
	Tickets   int   `json:"tickets" binding:"min=1,max=10"`
	ProductID int64 `json:"product_id"`
}

type Product struct {
	Price int
	Ratio float64
}

func Image(c *gin.Context) {
	var req ImageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "bad"})
		return
	}
	quota := int(float64(req.N) * modelPrice(req.Model) * 500000)  //= overflow
	chargeUser(c.GetInt("id"), quota)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func ImageRounded(c *gin.Context) {
	var req ImageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	quota := int(math.Round(float64(req.N) * modelPrice(req.Model)))  //= overflow
	chargeUser(c.GetInt("id"), quota)
}

func ImageCapped(c *gin.Context) {
	var req ImageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	if req.N < 1 || req.N > 10 {
		c.JSON(400, gin.H{"error": "n"})
		return
	}
	quota := int(float64(req.N) * modelPrice(req.Model) * 500000)
	chargeUser(c.GetInt("id"), quota)
}

func ImageFloat(c *gin.Context) {
	var req ImageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	cost := float64(req.N) * modelPrice(req.Model)
	chargeMoney(c.GetInt("id"), cost)
}

func Buy(c *gin.Context) {
	var req BuyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	if req.Quantity <= 0 {
		c.JSON(400, gin.H{"error": "quantity"})
		return
	}
	product := findProduct(req.ProductID)
	total := product.Price * req.Quantity  //= overflow
	chargeUser(c.GetInt("id"), total)
}

func Tickets(c *gin.Context) {
	var req TagRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	product := findProduct(req.ProductID)
	total := product.Price * req.Tickets
	chargeUser(c.GetInt("id"), total)
}

func main() {
	r := gin.Default()
	r.POST("/images", Image)
	r.POST("/images/rounded", ImageRounded)
	r.POST("/images/capped", ImageCapped)
	r.POST("/images/float", ImageFloat)
	r.POST("/buy", Buy)
	r.POST("/tickets", Tickets)
	r.Run()
}
''',
    },
    "wrapcs": {
        "g.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "OrdersController.cs": r'''using Microsoft.AspNetCore.Mvc;

public class OrderRequest
{
    public int ProductId { get; set; }
    public int Quantity { get; set; }
}

public class Product
{
    public int Id { get; set; }
    public int Price { get; set; }
    public decimal ListPrice { get; set; }
}

[ApiController]
[Route("orders")]
public class OrdersController : ControllerBase
{
    private readonly ShopDb _db;

    public OrdersController(ShopDb db)
    {
        _db = db;
    }

    [HttpPost]
    public IActionResult Create([FromBody] OrderRequest req)
    {
        var product = _db.Products.Find(req.ProductId);
        if (req.Quantity < 1) return BadRequest();
        int total = product.Price * req.Quantity;  //= overflow
        _db.Wallets.Find(1).Balance -= total;
        _db.SaveChanges();
        return Ok();
    }

    [HttpPost("list")]
    public IActionResult Listed([FromBody] OrderRequest req)
    {
        var product = _db.Products.Find(req.ProductId);
        if (req.Quantity < 1) return BadRequest();
        decimal total = product.ListPrice * req.Quantity;
        _db.Wallets.Find(1).Balance -= total;
        _db.SaveChanges();
        return Ok();
    }
}
''',
    },
    "wrapkt": {
        "src/Orders.kt": r'''package s

import java.math.BigDecimal
import org.springframework.web.bind.annotation.*

data class OrderRequest(val productId: Long, val quantity: Int)

class Product(val id: Long, val price: Int, val unitPrice: BigDecimal)

@RestController
class OrderController(private val products: ProductRepository, private val wallet: WalletService) {
    @PostMapping("/orders")
    fun order(@RequestBody req: OrderRequest): String {
        val p = products.findById(req.productId).orElseThrow()
        require(req.quantity > 0)
        val total = p.price * req.quantity  //= overflow
        wallet.withdraw(total)
        return "ok"
    }

    @PostMapping("/orders/capped")
    fun capped(@RequestBody req: OrderRequest): String {
        val p = products.findById(req.productId).orElseThrow()
        require(req.quantity in 1..99)
        val total = p.price * req.quantity
        wallet.withdraw(total)
        return "ok"
    }

    @PostMapping("/orders/big")
    fun big(@RequestBody req: OrderRequest): String {
        val p = products.findById(req.productId).orElseThrow()
        require(req.quantity > 0)
        val total = p.unitPrice * req.quantity.toBigDecimal()
        wallet.withdraw(total)
        return "ok"
    }
}
''',
    },
    "wrapjs": {
        "package.json": r'''{"name":"wrapjs","dependencies":{"express":"4"}}
''',
        "app.js": r'''const express = require("express");
const { Product, Wallet } = require("./models");
const app = express();
app.use(express.json());

app.post("/orders", async (req, res) => {
  const product = await Product.findByPk(req.body.productId);
  if (!(req.body.quantity > 0)) return res.status(400).end();
  const total = product.price * req.body.quantity;
  await Wallet.withdraw(req.user.id, total);
  res.json({ total });
});

app.listen(3000);
''',
    },
    "linesjs": {
        "package.json": r'''{"name":"lines","dependencies":{"express":"4","stripe":"14"}}
''',
        "app.js": r'''const express = require('express');
const Stripe = require('stripe');
const { Product, Order } = require('./models');
const stripe = new Stripe(process.env.STRIPE_KEY);
const app = express();
app.use(express.json());

app.post('/checkout/price', async (req, res) => {
  let total = 0;
  for (const item of req.body.items) {
    if (!(item.quantity > 0)) return res.status(400).end();
    total += item.price * item.quantity;
  }
  const intent = await stripe.paymentIntents.create({ amount: total, currency: 'usd' });  //= price
  res.json(intent);
});

app.post('/checkout/reduce', async (req, res) => {
  const { items } = req.body;
  const total = items.reduce((sum, it) => sum + it.price * it.quantity, 0);
  const order = await Order.create({ userId: req.user.id, items, total });  //= price
  res.json(order);
});

app.post('/checkout/qty', async (req, res) => {
  let total = 0;
  for (const item of req.body.items) {
    const product = await Product.findByPk(item.productId);
    total += product.price * item.quantity;  //= sign
  }
  const intent = await stripe.paymentIntents.create({ amount: total, currency: 'usd' });
  res.json(intent);
});

app.post('/checkout/ok', async (req, res) => {
  let total = 0;
  for (const item of req.body.items) {
    if (!Number.isInteger(item.quantity) || item.quantity < 1 || item.quantity > 99) return res.status(400).end();
    const product = await Product.findByPk(item.productId);
    total += product.price * item.quantity;
  }
  const intent = await stripe.paymentIntents.create({ amount: total, currency: 'usd' });
  res.json(intent);
});

app.listen(3000);
''',
    },
    "linespy": {
        "requirements.txt": r'''flask
stripe
''',
        "app.py": r'''import stripe
from flask import Flask, request, jsonify, abort
from models import Product, Order

app = Flask(__name__)


@app.route("/checkout/price", methods=["POST"])
def checkout_price():
    total = 0
    for item in request.json["items"]:
        if item["quantity"] <= 0:
            abort(400)
        total += item["price"] * item["quantity"]
    intent = stripe.PaymentIntent.create(amount=total, currency="usd")  #= price
    return jsonify(intent)


@app.route("/checkout/sum", methods=["POST"])
def checkout_sum():
    items = request.json["items"]
    total = sum(i["price"] * i["quantity"] for i in items)
    intent = stripe.PaymentIntent.create(amount=total, currency="usd")  #= price
    return jsonify(intent)


@app.route("/checkout/qty", methods=["POST"])
def checkout_qty():
    total = 0
    for item in request.json["items"]:
        product = Product.query.get_or_404(item["product_id"])
        total += product.price * item["quantity"]  #= sign
    intent = stripe.PaymentIntent.create(amount=total, currency="usd")
    return jsonify(intent)


@app.route("/checkout/ok", methods=["POST"])
def checkout_ok():
    total = 0
    for item in request.json["items"]:
        if item["quantity"] < 1:
            abort(400)
        product = Product.query.get_or_404(item["product_id"])
        total += product.price * item["quantity"]
    intent = stripe.PaymentIntent.create(amount=total, currency="usd")
    return jsonify(intent)
''',
    },
    "linesphp": {
        "composer.json": r'''{"require":{"laravel/framework":"^10"}}
''',
        "routes/api.php": r'''<?php
use App\Http\Controllers\CheckoutController;
use Illuminate\Support\Facades\Route;
Route::post('/checkout/price', [CheckoutController::class, 'price']);
Route::post('/checkout/qty', [CheckoutController::class, 'qty']);
Route::post('/checkout/ok', [CheckoutController::class, 'ok']);
''',
        "app/Http/Controllers/CheckoutController.php": r'''<?php
namespace App\Http\Controllers;

use App\Models\Product;
use Illuminate\Http\Request;
use Stripe\StripeClient;

class CheckoutController extends Controller
{
    public function price(Request $request, StripeClient $stripe)
    {
        $total = 0;
        foreach ($request->input('items') as $item) {
            if ($item['quantity'] < 1) abort(422);
            $total += $item['price'] * $item['quantity'];
        }
        $intent = $stripe->paymentIntents->create(['amount' => $total, 'currency' => 'usd']);  //= price
        return response()->json($intent);
    }

    public function qty(Request $request, StripeClient $stripe)
    {
        $total = 0;
        foreach ($request->input('items') as $item) {
            $product = Product::findOrFail($item['product_id']);
            $total += $product->price * $item['quantity'];  //= sign
        }
        $intent = $stripe->paymentIntents->create(['amount' => $total, 'currency' => 'usd']);
        return response()->json($intent);
    }

    public function ok(Request $request, StripeClient $stripe)
    {
        $data = $request->validate(['items.*.product_id' => 'required|integer', 'items.*.quantity' => 'required|integer|min:1|max:99']);
        $total = 0;
        foreach ($data['items'] as $item) {
            $product = Product::findOrFail($item['product_id']);
            $total += $product->price * $item['quantity'];
        }
        $intent = $stripe->paymentIntents->create(['amount' => $total, 'currency' => 'usd']);
        return response()->json($intent);
    }
}
''',
    },
    "linesjv": {
        "pom.xml": r'''<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
''',
        "src/CheckoutController.java": r'''package s;

import com.stripe.model.PaymentIntent;
import com.stripe.param.PaymentIntentCreateParams;
import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
public class CheckoutController {
    private final ProductRepository products;
    private final PaymentGateway gateway;

    public CheckoutController(ProductRepository products, PaymentGateway gateway) {
        this.products = products;
        this.gateway = gateway;
    }

    @PostMapping("/checkout/price")
    public String price(@RequestBody CartRequest cart) {
        long total = 0;
        for (CartLine line : cart.getLines()) {
            if (line.getQuantity() < 1 || line.getQuantity() > 99) throw new IllegalArgumentException("quantity");
            total += line.getPrice() * line.getQuantity();
        }
        return gateway.createPayment(total, "usd");  //= price
    }

    @PostMapping("/checkout/qty")
    public String qty(@RequestBody CartRequest cart) {
        long total = 0;
        for (CartLine line : cart.getLines()) {
            Product product = products.findById(line.getProductId()).orElseThrow();
            total += product.getPrice() * line.getQuantity();  //= sign
        }
        return gateway.createPayment(total, "usd");
    }

    @PostMapping("/checkout/ok")
    public String ok(@RequestBody CartRequest cart) {
        long total = 0;
        for (CartLine line : cart.getLines()) {
            if (line.getQuantity() < 1 || line.getQuantity() > 99) throw new IllegalArgumentException("quantity");
            Product product = products.findById(line.getProductId()).orElseThrow();
            total += product.getPrice() * line.getQuantity();
        }
        return gateway.createPayment(total, "usd");
    }
}
''',
        "src/CartRequest.java": r'''package s;

import java.util.List;

public class CartRequest {
    private List<CartLine> lines;

    public List<CartLine> getLines() {
        return lines;
    }
}
''',
        "src/CartLine.java": r'''package s;

public class CartLine {
    private Long productId;
    private long price;
    private int quantity;

    public Long getProductId() {
        return productId;
    }

    public long getPrice() {
        return price;
    }

    public int getQuantity() {
        return quantity;
    }
}
''',
    },
    "linesgo": {
        "go.mod": r'''module lines

require github.com/gin-gonic/gin v1.9.0
''',
        "main.go": r'''package main

import "github.com/gin-gonic/gin"

type Line struct {
	ProductID int64   `json:"product_id"`
	Price     float64 `json:"price"`
	Quantity  int     `json:"quantity"`
}

type Cart struct {
	Lines []Line `json:"lines"`
}

func CheckoutPrice(c *gin.Context) {
	var cart Cart
	if err := c.ShouldBindJSON(&cart); err != nil {
		return
	}
	total := 0.0
	for _, line := range cart.Lines {
		if line.Quantity < 1 || line.Quantity > 99 {
			return
		}
		total += line.Price * float64(line.Quantity)
	}
	c.JSON(200, gateway.CreatePayment(total, "usd"))  //= price
}

func CheckoutQty(c *gin.Context) {
	var cart Cart
	if err := c.ShouldBindJSON(&cart); err != nil {
		return
	}
	total := 0.0
	for _, line := range cart.Lines {
		product := findProduct(line.ProductID)
		total += product.Price * float64(line.Quantity)  //= sign
	}
	c.JSON(200, gateway.CreatePayment(total, "usd"))
}

func main() {
	r := gin.Default()
	r.POST("/checkout/price", CheckoutPrice)
	r.POST("/checkout/qty", CheckoutQty)
	r.Run()
}
''',
    },
    "linescs": {
        "g.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "CheckoutController.cs": r'''using Microsoft.AspNetCore.Mvc;
using System.Linq;

public class CartLine
{
    public int ProductId { get; set; }
    public decimal Price { get; set; }
    public int Quantity { get; set; }
}

public class CartRequest
{
    public List<CartLine> Lines { get; set; }
}

[ApiController]
[Route("checkout")]
public class CheckoutController : ControllerBase
{
    private readonly ShopDb _db;
    private readonly IPaymentGateway _gateway;

    public CheckoutController(ShopDb db, IPaymentGateway gateway)
    {
        _db = db;
        _gateway = gateway;
    }

    [HttpPost("price")]
    public async Task<IActionResult> Price([FromBody] CartRequest cart)
    {
        var total = cart.Lines.Sum(l => l.Price * l.Quantity);
        var payment = await _gateway.CreatePaymentAsync(total, "usd");  //= price
        return Ok(payment);
    }

    [HttpPost("qty")]
    public async Task<IActionResult> Qty([FromBody] CartRequest cart)
    {
        decimal total = 0;
        foreach (var line in cart.Lines)
        {
            var product = await _db.Products.FindAsync(line.ProductId);
            total += product.Price * line.Quantity;  //= sign
        }
        var payment = await _gateway.CreatePaymentAsync(total, "usd");
        return Ok(payment);
    }

    [HttpPost("ok")]
    public async Task<IActionResult> Fine([FromBody] CartRequest cart)
    {
        decimal total = 0;
        foreach (var line in cart.Lines)
        {
            if (line.Quantity < 1 || line.Quantity > 99) return BadRequest();
            var product = await _db.Products.FindAsync(line.ProductId);
            total += product.Price * line.Quantity;
        }
        var payment = await _gateway.CreatePaymentAsync(total, "usd");
        return Ok(payment);
    }
}
''',
    },
    "lineskt": {
        "src/Checkout.kt": r'''package s

import org.springframework.web.bind.annotation.*

data class CartLine(val productId: Long, val price: Long, val quantity: Int)

data class CartRequest(val lines: List<CartLine>)

@RestController
class CheckoutController(private val products: ProductRepository, private val gateway: PaymentGateway) {
    @PostMapping("/checkout/price")
    fun price(@RequestBody cart: CartRequest): String {
        val total = cart.lines.sumOf { it.price * it.quantity }
        return gateway.createPayment(total, "usd")  //= price
    }

    @PostMapping("/checkout/qty")
    fun qty(@RequestBody cart: CartRequest): String {
        var total = 0L
        for (line in cart.lines) {
            val product = products.findById(line.productId).orElseThrow()
            total += product.price * line.quantity  //= sign
        }
        return gateway.createPayment(total, "usd")
    }

    @PostMapping("/checkout/ok")
    fun ok(@RequestBody cart: CartRequest): String {
        var total = 0L
        cart.lines.forEach { line ->
            require(line.quantity in 1..99)
            val product = products.findById(line.productId).orElseThrow()
            total += product.price * line.quantity
        }
        return gateway.createPayment(total, "usd")
    }
}
''',
    },
    "linesrb": {
        "Gemfile": r'''gem 'rails'
gem 'stripe'
''',
        "config/routes.rb": r'''Rails.application.routes.draw do
  post '/checkout/price', to: 'checkout#price'
  post '/checkout/qty', to: 'checkout#qty'
  post '/checkout/ok', to: 'checkout#ok'
end
''',
        "app/controllers/checkout_controller.rb": r'''class CheckoutController < ApplicationController
  def price
    total = params[:items].sum { |i| i[:price].to_i * i[:quantity].to_i }
    intent = Stripe::PaymentIntent.create(amount: total, currency: 'usd')  #= price
    render json: intent
  end

  def qty
    total = 0
    params[:items].each do |item|
      product = Product.find(item[:product_id])
      total += product.price * item[:quantity].to_i  #= sign
    end
    intent = Stripe::PaymentIntent.create(amount: total, currency: 'usd')
    render json: intent
  end

  def ok
    total = 0
    params[:items].each do |item|
      quantity = item[:quantity].to_i
      return head :bad_request if quantity < 1
      product = Product.find(item[:product_id])
      total += product.price * quantity
    end
    intent = Stripe::PaymentIntent.create(amount: total, currency: 'usd')
    render json: intent
  end
end
''',
    },
    "linesst": {
        "pom.xml": r'''<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
''',
        "src/StreamController.java": r'''package s;

import java.math.BigDecimal;
import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
public class StreamController {
    private final ProductRepository products;
    private final PaymentGateway gateway;

    public StreamController(ProductRepository products, PaymentGateway gateway) {
        this.products = products;
        this.gateway = gateway;
    }

    @PostMapping("/checkout/sum")
    public String sum(@RequestBody CartRequest cart) {
        long total = cart.getItems().stream().mapToLong(i -> i.getPrice() * i.getQuantity()).sum();
        return gateway.createPayment(total, "usd");  //= price
    }

    @PostMapping("/checkout/reduce")
    public String reduce(@RequestBody CartRequest cart) {
        BigDecimal total = cart.getItems().stream().map(i -> i.getUnitPrice().multiply(BigDecimal.valueOf(i.getQuantity()))).reduce(BigDecimal.ZERO, BigDecimal::add);
        return gateway.createPayment(total, "usd");  //= price
    }

    @PostMapping("/checkout/stored")
    public String stored(@RequestBody CartRequest cart) {
        List<Product> found = products.findAllById(cart.getProductIds());
        long total = found.stream().mapToLong(p -> p.getPrice()).sum();
        return gateway.createPayment(total, "usd");
    }
}
''',
        "src/CartRequest.java": r'''package s;

import java.math.BigDecimal;
import java.util.List;

public class CartRequest {
    private List<CartItem> items;
    private List<Long> productIds;

    public List<CartItem> getItems() {
        return items;
    }

    public List<Long> getProductIds() {
        return productIds;
    }
}

class CartItem {
    private long price;
    private BigDecimal unitPrice;
    private int quantity;

    public long getPrice() {
        return price;
    }

    public BigDecimal getUnitPrice() {
        return unitPrice;
    }

    public int getQuantity() {
        return quantity;
    }
}
''',
    },
    # 요청이 고른 포인트를 그대로 더하는 자리(gift). 찾아 온 기록에 적힌 만큼 더하는 것은 아니다
    "foundphp": {
        "composer.json": '{"require":{"laravel/framework":"^10"}}\n',
        "routes/web.php": r'''<?php
use App\Http\Controllers\PointController;
Route::middleware('auth')->group(function () {
    Route::post('/points/code', [PointController::class, 'byCode']);
    Route::post('/points/chain', [PointController::class, 'chained']);
    Route::post('/points/free', [PointController::class, 'free']);
});
''',
        "app/Models/PointCard.php": r'''<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class PointCard extends Model { protected $guarded = []; }
''',
        "app/Http/Controllers/PointController.php": r'''<?php
namespace App\Http\Controllers;

use App\Models\PointCard;
use Illuminate\Http\Request;

class PointController extends Controller
{
    public function byCode(Request $request)
    {
        $card = PointCard::where('code', $request->code)->first();
        $request->user()->increment('points', $card->points);
        return back();
    }

    public function chained(Request $request)
    {
        $request->user()->increment('points', PointCard::where('code', $request->code)->first()->points);
        return back();
    }

    public function free(Request $request)
    {
        $request->user()->increment('points', $request->points);  //= gift
        return back();
    }
}
''',
    },
    "foundjs": {
        "package.json": '{"dependencies":{"express":"4","mongoose":"8"}}\n',
        "app.js": r'''const express = require('express');
const { Card, Wallet } = require('./models');
const catalog = require('./catalog');
const app = express();
app.use(express.json());
app.use(require('./auth'));

app.post('/points/code', async (req, res) => {
  const card = await Card.findOne({ code: req.body.code });
  await Wallet.updateOne({ user: req.user.id }, { $inc: { balance: card.amount } });
  res.json({ ok: true });
});

app.post('/points/list', async (req, res) => {
  const pack = catalog.find((x) => x.id === req.body.pack);
  await Wallet.updateOne({ user: req.user.id }, { $inc: { balance: pack.amount } });
  res.json({ ok: true });
});

app.post('/points/free', async (req, res) => {
  await Wallet.updateOne({ user: req.user.id }, { $inc: { balance: req.body.amount } });  //= gift
  res.json({ ok: true });
});

app.listen(3000);
''',
        "models.js": r'''const m = require('mongoose');
module.exports = { Card: m.model('Card', new m.Schema({ code: String, amount: Number })), Wallet: m.model('Wallet', new m.Schema({ user: String, balance: Number })) };
''',
        "catalog.js": "module.exports = [{ id: 'a', amount: 10 }];\n",
        "auth.js": 'module.exports = (req, res, next) => { if (!req.session.user) return res.status(401).end(); req.user = req.session.user; next(); };\n',
    },
    "foundpy": {
        "requirements.txt": r'''flask
flask-login
flask-sqlalchemy
''',
        "app.py": r'''from flask import Flask, jsonify, request
from flask_login import current_user, login_required
from models import Card, db

app = Flask(__name__)


@app.post("/points/code")
@login_required
def by_code():
    card = Card.query.filter_by(code=request.form["code"]).first()
    current_user.points += card.points
    db.session.commit()
    return jsonify(ok=True)


@app.post("/points/sql")
@login_required
def by_sql():
    amount = db.session.execute("SELECT amount FROM cards WHERE code = :c", {"c": request.form["code"]}).scalar()
    current_user.points += amount
    db.session.commit()
    return jsonify(ok=True)


@app.post("/points/free")
@login_required
def free():
    current_user.points += int(request.form["points"])  #= gift
    db.session.commit()
    return jsonify(ok=True)
''',
        "models.py": r'''from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Card(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(20))
    points = db.Column(db.Integer)
    amount = db.Column(db.Integer)
''',
    },
    "foundjv": {
        "pom.xml": '<project><artifactId>foundjv</artifactId><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>\n',
        "src/main/java/p/PointController.java": r'''package p;

import java.util.List;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/points")
public class PointController {
    private final CardRepository cards;
    private final WalletRepository wallets;
    private final List<Pack> packs;

    public PointController(CardRepository cards, WalletRepository wallets, List<Pack> packs) {
        this.cards = cards;
        this.wallets = wallets;
        this.packs = packs;
    }

    @PostMapping("/code")
    public void byCode(@AuthenticationPrincipal Me me, @RequestBody CodeReq req) {
        Card card = cards.findByCode(req.getCode()).orElseThrow();
        Wallet w = wallets.findByUserId(me.getId());
        w.setBalance(w.getBalance() + card.getAmount());
        wallets.save(w);
    }

    @PostMapping("/pack")
    public void byPack(@AuthenticationPrincipal Me me, @RequestBody CodeReq req) {
        Pack pack = packs.stream().filter(p -> p.getCode().equals(req.getCode())).findFirst().get();
        Wallet w = wallets.findByUserId(me.getId());
        w.setBalance(w.getBalance() + pack.getAmount());
        wallets.save(w);
    }

    @PostMapping("/free")
    public void free(@AuthenticationPrincipal Me me, @RequestBody CodeReq req) {
        Wallet w = wallets.findByUserId(me.getId());
        w.setBalance(w.getBalance() + req.getAmount());  //= gift
        wallets.save(w);
    }
}
''',
        "src/main/java/p/CodeReq.java": r'''package p;

public class CodeReq {
    private String code;
    private long amount;
    public String getCode() { return code; }
    public long getAmount() { return amount; }
}
''',
        "src/main/java/p/Card.java": r'''package p;

import jakarta.persistence.*;

@Entity
public class Card {
    @Id private Long id;
    private String code;
    private long amount;
    public String getCode() { return code; }
    public long getAmount() { return amount; }
}
''',
    },
    "foundgo": {
        "go.mod": r'''module found

go 1.22

require (
	github.com/gin-gonic/gin v1.9.0
	gorm.io/gorm v1.25.0
)
''',
        "main.go": r'''package main

import (
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var db *gorm.DB

type Card struct {
	Code   string
	Amount int64
}

type Wallet struct {
	UserID  uint
	Balance int64
}

func byCode(c *gin.Context) {
	var card Card
	db.Where("code = ?", c.PostForm("code")).First(&card)
	db.Model(&Wallet{}).Where("user_id = ?", c.GetUint("uid")).Update("balance", gorm.Expr("balance + ?", card.Amount))
	c.Status(200)
}

type FreeReq struct {
	Amount int64 `json:"amount"`
}

func free(c *gin.Context) {
	var req FreeReq
	if c.ShouldBindJSON(&req) != nil {
		return
	}
	db.Model(&Wallet{}).Where("user_id = ?", c.GetUint("uid")).Update("balance", gorm.Expr("balance + ?", req.Amount))  //= gift
	c.Status(200)
}

func main() {
	r := gin.Default()
	r.POST("/points/code", byCode)
	r.POST("/points/free", free)
	r.Run()
}
''',
    },
    "foundrb": {
        "Gemfile": "gem 'rails'\n",
        "config/routes.rb": r'''Rails.application.routes.draw do
  post '/points/code', to: 'points#by_code'
  post '/points/free', to: 'points#free'
end
''',
        "app/controllers/points_controller.rb": r'''class PointsController < ApplicationController
  before_action :authenticate_user!

  def by_code
    card = Card.find_by(code: params[:code])
    current_user.wallet.increment!(:balance, card.amount)
    head :ok
  end

  def free
    current_user.wallet.increment!(:balance, params[:amount].to_i)  #= gift
    head :ok
  end
end
''',
        "app/models/card.rb": r'''class Card < ApplicationRecord
end
''',
    },
    "foundcs": {
        "Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" /></ItemGroup></Project>\n',
        "PointController.cs": r'''using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Shop;

public class CodeReq { public string Code { get; set; } public decimal Amount { get; set; } }

[Authorize]
[ApiController]
[Route("points")]
public class PointController : ControllerBase
{
    private readonly AppDb _db;
    public PointController(AppDb db) => _db = db;

    [HttpPost("code")]
    public async Task<IActionResult> ByCode([FromBody] CodeReq req)
    {
        var card = await _db.Cards.FirstOrDefaultAsync(c => c.Code == req.Code);
        var wallet = await _db.Wallets.SingleAsync(w => w.UserId == Me());
        wallet.Balance += card.Amount;
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("free")]
    public async Task<IActionResult> Free([FromBody] CodeReq req)
    {
        var wallet = await _db.Wallets.SingleAsync(w => w.UserId == Me());
        wallet.Balance += req.Amount;  //= gift
        await _db.SaveChangesAsync();
        return Ok();
    }
}
''',
    },
    "foundkt": {
        "build.gradle.kts": r'''plugins { kotlin("jvm") }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }
''',
        "src/main/kotlin/p/PointController.kt": r'''package p

import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.*

data class CodeReq(val code: String, val amount: Long)

@RestController
@RequestMapping("/points")
class PointController(private val cards: CardRepository, private val wallets: WalletRepository) {

    @PostMapping("/code")
    fun byCode(@AuthenticationPrincipal me: Me, @RequestBody req: CodeReq) {
        val card = cards.findByCode(req.code) ?: throw IllegalArgumentException()
        val w = wallets.findByUserId(me.id)
        w.balance += card.amount
        wallets.save(w)
    }

    @PostMapping("/free")
    fun free(@AuthenticationPrincipal me: Me, @RequestBody req: CodeReq) {
        val w = wallets.findByUserId(me.id)
        w.balance += req.amount  //= gift
        wallets.save(w)
    }
}
''',
    },
}
