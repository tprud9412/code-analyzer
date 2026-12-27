"""limits_test 의 표본. 줄 끝 표시: 그 줄에서 횟수 제한 후보가 나와야 한다. 표시는 헛도는 까닭이다
  omit 빼고 보내면 세지 않는다 · sent 적어 보내면 세지 않는다 · head 머리글마다 센다 · guess 맞혀 볼 번호마다 센다 · own 지어낸 표마다 센다 · session 세션마다 센다 · fail 틀린 시도를 세지 않는다 · more 보내는 값이 횟수를 정한다
표시가 없는 줄에서 나오면 틀린 것이다. 표본은 이 시험을 위해 지어낸 것이다"""
SRC = {
    "express": {
        "package.json": '{"name":"n","dependencies":{"express":"4","express-rate-limit":"7"}}',
        "src/limits.js": """const { rateLimit } = require('express-rate-limit');
const slowDown = require('express-slow-down');
const PARTNERS = require('./partners');

exports.cartLimit = rateLimit({
  windowMs: 60000,
  max: 5,
  skip: (req) => !req.body.cartNumber, //= omit
});
exports.codeLimit = rateLimit({ windowMs: 60000, max: 5, skip: (req) => !req.body.code });
exports.healthLimit = rateLimit({ windowMs: 60000, max: 5, skip: (req) => req.path === '/health' });
exports.envLimit = rateLimit({ windowMs: 60000, max: 5, skip: () => process.env.NODE_ENV === 'test' });
exports.partnerLimit = rateLimit({ windowMs: 60000, max: 5, skip: (req) => PARTNERS.includes(req.get('x-api-key')) });
exports.keyLimit = rateLimit({ windowMs: 60000, max: 5, skip: (req) => req.headers['x-internal-key'] === process.env.INTERNAL_KEY });
exports.adminLimit = rateLimit({ windowMs: 60000, max: 5, skip: (req) => req.user && req.user.role === 'admin' });

exports.loginLimit = rateLimit({
  windowMs: 60000,
  max: 5,
  skip: (req) => req.get('x-internal') === '1', //= sent
});
exports.debugLimit = rateLimit({
  windowMs: 60000,
  max: 5,
  skip: function (req) { //= sent
    if (req.query.debug) {
      return true;
    }
    return false;
  },
});
exports.otpLimit = rateLimit({ windowMs: 60000, max: 5, keyGenerator: (req) => req.headers['x-forwarded-for'] || req.ip }); //= head
exports.lastHop = rateLimit({ windowMs: 60000, max: 5, keyGenerator: (req) => req.headers['x-forwarded-for'].split(',').pop().trim() });
exports.plain = rateLimit({ windowMs: 60000, max: 5, keyGenerator: (req) => req.ip });
exports.byMail = rateLimit({ windowMs: 60000, max: 5, keyGenerator: (req) => `${req.ip}:${req.body.email}` });
exports.byUser = rateLimit({ windowMs: 60000, max: 5, keyGenerator: (req) => (req.user ? req.user.id : req.ip) });
exports.byCode = rateLimit({ windowMs: 60000, max: 5, keyGenerator: (req) => req.body.code }); //= guess
exports.byDevice = rateLimit({
  windowMs: 60000,
  max: 5,
  keyGenerator: (req) => { //= own
    const device = req.headers['x-device-id'];
    return device || req.ip;
  },
});
exports.bySession = rateLimit({ windowMs: 60000, max: 5, keyGenerator: (req) => req.sessionID }); //= session

exports.failLimit = rateLimit({
  windowMs: 15 * 60000,
  max: 10,
  skipFailedRequests: true, //= fail
});
exports.okLimit = rateLimit({ windowMs: 15 * 60000, max: 10, skipSuccessfulRequests: true });
exports.uploadLimit = rateLimit({ windowMs: 15 * 60000, max: 10, skipFailedRequests: true });
exports.trial = rateLimit({ windowMs: 60000, max: (req) => (req.query.partner ? 1000 : 5) }); //= more
exports.plan = rateLimit({ windowMs: 60000, max: (req) => (req.user ? 100 : 5) });
""",
        "src/partners.js": "module.exports = (process.env.PARTNER_KEYS || '').split(',');\n",
        "src/app.js": """const express = require('express');
const L = require('./limits');
const { cartLimit, codeLimit, loginLimit, debugLimit, otpLimit, byCode, byDevice, bySession, failLimit, okLimit, uploadLimit, trial } = L;
const { Coupon, Cart, User } = require('./models');
const app = express();
app.use(express.json());

app.post('/cart', cartLimit, async (req, res) => {
  const cart = req.body.cartNumber ? await Cart.load(req.body.cartNumber) : req.session.cart;
  const coupon = await Coupon.byCode(req.body.couponCode);
  res.json({ cart, discount: coupon ? coupon.discount : 0 });
});
app.post('/code', codeLimit, async (req, res) => {
  const coupon = await Coupon.byCode(req.body.code);
  res.json({ discount: coupon ? coupon.discount : 0 });
});
app.post('/login', loginLimit, login);
app.post('/debug/login', debugLimit, login);
app.post('/session/login', bySession, login);
app.post('/fail/login', failLimit, login);
app.post('/ok/login', okLimit, login);
app.post('/otp/verify', otpLimit, verify);
app.post('/otp/verify2', byCode, verify);
app.post('/otp/verify3', byDevice, verify);
app.post('/otp/verify4', trial, verify);
app.post('/files', uploadLimit, (req, res) => res.json({ ok: true }));
app.post('/inline', require('express-rate-limit').rateLimit({
  windowMs: 60000,
  max: 3,
  skip: (req) => Boolean(req.query.nolimit), //= sent
}), login);

async function login(req, res) {
  const user = await User.findOne({ where: { email: String(req.body.email) } });
  if (!user || !(await user.matches(req.body.password))) return res.status(401).end();
  req.session.userId = user.id;
  res.json({ ok: true });
}
async function verify(req, res) {
  if (req.body.code !== req.session.code) return res.status(400).end();
  res.json({ ok: true });
}
""",
        "src/models.js": """exports.Coupon = { byCode: async (code) => null };
exports.Cart = { load: async (no) => null };
exports.User = { findOne: async (q) => null };
""",
    },
    "nest": {
        "package.json": '{"name":"ns","dependencies":{"@nestjs/common":"10","@nestjs/throttler":"5"}}',
        "src/proxy.guard.ts": """import { ExecutionContext, Injectable } from '@nestjs/common';
import { ThrottlerGuard } from '@nestjs/throttler';

@Injectable()
export class ProxyThrottlerGuard extends ThrottlerGuard {
  protected async getTracker(req: Record<string, any>): Promise<string> { //= head
    return req.headers['x-forwarded-for'] ?? req.ip;
  }
}

@Injectable()
export class PlainThrottlerGuard extends ThrottlerGuard {
  protected async getTracker(req: Record<string, any>): Promise<string> {
    return req.user?.id ?? req.ip;
  }
}

@Injectable()
export class SkipThrottlerGuard extends ThrottlerGuard {
  protected async shouldSkip(context: ExecutionContext): Promise<boolean> { //= sent
    const request = context.switchToHttp().getRequest();
    return request.headers['x-load-test'] === 'on';
  }
}
""",
        "src/auth.controller.ts": """import { Body, Controller, Post, UseGuards } from '@nestjs/common';
import { ProxyThrottlerGuard, PlainThrottlerGuard, SkipThrottlerGuard } from './proxy.guard';
import { AuthService } from './auth.service';

@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthService) {}

  @UseGuards(ProxyThrottlerGuard)
  @Post('login')
  login(@Body('email') email: string, @Body('password') password: string) {
    return this.auth.login(email, password);
  }

  @UseGuards(SkipThrottlerGuard)
  @Post('login2')
  login2(@Body('email') email: string, @Body('password') password: string) {
    return this.auth.login(email, password);
  }

  @UseGuards(PlainThrottlerGuard)
  @Post('login3')
  login3(@Body('email') email: string, @Body('password') password: string) {
    return this.auth.login(email, password);
  }
}
""",
        "src/auth.service.ts": """export class AuthService {
  async login(email: string, password: string) { return { email, ok: password.length > 0 }; }
}
""",
    },
    "laravel": {
        "composer.json": '{"require":{"laravel/framework":"^11.0"}}',
        "routes/api.php": """<?php
use App\\Http\\Controllers\\ShopController;
use Illuminate\\Support\\Facades\\Route;
Route::post('/cart', [ShopController::class, 'cart'])->middleware('throttle:cart');
Route::post('/coupon', [ShopController::class, 'coupon'])->middleware('throttle:coupon');
Route::post('/coupon2', [ShopController::class, 'coupon'])->middleware('throttle:coupon-ip');
Route::post('/coupon3', [ShopController::class, 'coupon'])->middleware('throttle:edge');
Route::post('/orders', [ShopController::class, 'orders'])->middleware('throttle:orders');
""",
        "app/Http/Controllers/ShopController.php": """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Cart;
use App\\Models\\Coupon;
use Illuminate\\Http\\Request;
class ShopController
{
    public function cart(Request $request)
    {
        $cart = $request->input('number') ? Cart::where('number', $request->input('number'))->first() : null;
        $coupon = Coupon::where('code', $request->input('coupon_code'))->first();
        return ['cart' => $cart, 'discount' => $coupon?->discount];
    }
    public function coupon(Request $request)
    {
        $coupon = Coupon::where('code', $request->input('coupon_code'))->first();
        return ['discount' => $coupon?->discount];
    }
    public function orders(Request $request)
    {
        return ['memo' => $request->input('memo')];
    }
}
""",
        "app/Providers/RouteServiceProvider.php": """<?php
namespace App\\Providers;
use App\\Utils\\Ninja;
use Illuminate\\Cache\\RateLimiting\\Limit;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\RateLimiter;
class RouteServiceProvider
{
    public function boot(): void
    {
        RateLimiter::for('cart', function (Request $request) { //= omit
            return $request->input('number') ? Limit::perMinute(5)->by($request->ip()) : Limit::none();
        });
        RateLimiter::for('coupon', function (Request $request) { //= guess
            return Limit::perMinute(5)->by($request->input('coupon_code'));
        });
        RateLimiter::for('coupon-ip', function (Request $request) {
            return Limit::perMinute(5)->by($request->ip());
        });
        RateLimiter::for('edge', fn (Request $request) => Limit::perMinute(5)->by($request->header('X-Forwarded-For'))); //= head
        RateLimiter::for('api', function (Request $request) {
            return $request->user()?->vip ? Limit::none() : Limit::perMinute(60)->by($request->user()?->id ?: $request->ip());
        });
        RateLimiter::for('orders', function (Request $request) {
            if (Ninja::isSelfHost()) {
                return Limit::none();
            } else {
                return Limit::perMinute(4)->by($request->ip());
            }
        });
        RateLimiter::for('login', function (Request $request) {
            return [Limit::perMinute(500), Limit::perMinute(3)->by($request->input('email'))];
        });
    }
}
""",
    },
    "yii": {
        "composer.json": '{"require":{"yiisoft/yii2":"~2.0"}}',
        "controllers/CartController.php": """<?php
namespace app\\controllers;
use Yii;
use app\\filters\\IpIdentity;
use app\\models\\Coupon;
use yii\\filters\\RateLimiter;
use yii\\web\\Controller;
class CartController extends Controller
{
    public function behaviors(): array
    {
        return [
            'rateLimiter' => [
                'class' => RateLimiter::class,
                'only' => ['update-cart'],
                'user' => function () { //= omit
                    $isActive = Yii::$app->getRequest()->getBodyParam('number') || Yii::$app->getRequest()->getQueryParam('number');
                    return $isActive ? new IpIdentity(['limit' => 1, 'window' => 1]) : null;
                },
            ],
        ];
    }

    public function actionUpdateCart()
    {
        $number = Yii::$app->getRequest()->getBodyParam('number');
        $coupon = Coupon::findOne(['code' => Yii::$app->getRequest()->getBodyParam('couponCode')]);
        return $this->asJson(['number' => $number, 'discount' => $coupon ? $coupon->discount : 0]);
    }
}
""",
        "controllers/SiteController.php": """<?php
namespace app\\controllers;
use Yii;
use app\\filters\\IpIdentity;
use yii\\filters\\RateLimiter;
use yii\\web\\Controller;
class SiteController extends Controller
{
    public function behaviors(): array
    {
        return [
            'rateLimiter' => [
                'class' => RateLimiter::class,
                'user' => function () {
                    return Yii::$app->user->isGuest ? new IpIdentity(['limit' => 5]) : null;
                },
            ],
        ];
    }

    public function actionLogin()
    {
        $password = Yii::$app->request->post('password');
        return $this->asJson(['ok' => $password !== null]);
    }
}
""",
    },
    "flask": {
        "requirements.txt": "flask\nflask-limiter\n",
        "app.py": """import os
from flask import Flask, request, session, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day"])


def client_ip():
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr


def account():
    return request.form.get("email", "")


@app.route("/cart", methods=["POST"])
@limiter.limit("5/minute", exempt_when=lambda: not request.form.get("number"))  #= omit
def cart():
    number, coupon = request.form.get("number"), request.form.get("coupon_code")
    return jsonify(number=number, discount=discount_of(coupon))


@app.route("/coupon", methods=["POST"])
@limiter.limit("5/minute", exempt_when=lambda: not request.form.get("coupon_code"))
def coupon():
    return jsonify(discount=discount_of(request.form.get("coupon_code")))


@app.route("/login", methods=["POST"])
@limiter.limit("5/minute", key_func=client_ip)  #= head
def login():
    return jsonify(ok=check(request.form.get("email"), request.form.get("password")))


@app.route("/login2", methods=["POST"])
@limiter.limit("5/minute", key_func=account)
def login2():
    return jsonify(ok=check(request.form.get("email"), request.form.get("password")))


@app.route("/login3", methods=["POST"])
@limiter.limit("5/minute", deduct_when=lambda response: response.status_code == 200)  #= fail
def login3():
    return jsonify(ok=check(request.form.get("email"), request.form.get("password")))


@app.route("/login4", methods=["POST"])
@limiter.limit("5/minute", deduct_when=lambda response: response.status_code != 200)
def login4():
    return jsonify(ok=check(request.form.get("email"), request.form.get("password")))


@limiter.request_filter
def from_monitor():  #= sent
    return request.headers.get("X-Monitor") == "1"


@limiter.request_filter
def from_partner():
    return request.headers.get("X-Partner") == os.environ["PARTNER_KEY"]


def check(email, password):
    return bool(email and password)


def discount_of(code):
    return 0
""",
    },
    "drf": {
        "requirements.txt": "django\ndjangorestframework\n",
        "shop/throttles.py": """from rest_framework.throttling import SimpleRateThrottle


class CartThrottle(SimpleRateThrottle):
    scope = "cart"

    def get_cache_key(self, request, view):  #= omit
        if not request.data.get("number"):
            return None
        return self.cache_format % {"scope": self.scope, "ident": self.get_ident(request)}


class LoginThrottle(SimpleRateThrottle):
    scope = "login"

    def get_cache_key(self, request, view):
        if request.user.is_authenticated:
            return None
        return self.cache_format % {"scope": self.scope, "ident": self.get_ident(request)}


class DeviceThrottle(SimpleRateThrottle):
    scope = "device"

    def get_cache_key(self, request, view):  #= own
        return "device-%s" % request.META.get("HTTP_X_DEVICE_ID")
""",
        "shop/views.py": """from rest_framework.response import Response
from rest_framework.views import APIView
from .throttles import CartThrottle, DeviceThrottle, LoginThrottle


class CartView(APIView):
    throttle_classes = [CartThrottle]

    def post(self, request):
        return Response({"number": request.data.get("number"), "coupon": request.data.get("coupon_code")})


class LoginView(APIView):
    throttle_classes = [LoginThrottle]

    def post(self, request):
        return Response({"email": request.data.get("email"), "ok": bool(request.data.get("password"))})


class OtpView(APIView):
    throttle_classes = [DeviceThrottle]

    def post(self, request):
        return Response({"ok": request.data.get("otp") == request.session.get("otp")})
""",
        "shop/urls.py": """from django.urls import path
from .views import CartView, LoginView, OtpView

urlpatterns = [path("cart/", CartView.as_view()), path("login/", LoginView.as_view()), path("otp/", OtpView.as_view())]
""",
        "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shop.settings')\n",
        "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\nINSTALLED_APPS = ['rest_framework', 'shop']\n",
    },
    "fiber": {
        "go.mod": "module shop\n\ngo 1.22\n\nrequire github.com/gofiber/fiber/v2 v2.52.0\n",
        "main.go": """package main

import (
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"
)

func main() {
	app := fiber.New()
	app.Post("/login", limiter.New(limiter.Config{
		Max:        5,
		Expiration: time.Minute,
		KeyGenerator: func(c *fiber.Ctx) string { //= head
			return c.Get("x-forwarded-for")
		},
	}), login)
	app.Post("/next/login", limiter.New(limiter.Config{
		Max:        5,
		Expiration: time.Minute,
		Next: func(c *fiber.Ctx) bool { //= sent
			return c.Get("X-Test") == "1"
		},
		KeyGenerator: func(c *fiber.Ctx) string {
			return c.IP()
		},
	}), login)
	app.Post("/fail/login", limiter.New(limiter.Config{
		Max:                5,
		Expiration:         time.Minute,
		SkipFailedRequests: true, //= fail
	}), login)
	app.Post("/local/login", limiter.New(limiter.Config{
		Max:        5,
		Expiration: time.Minute,
		Next: func(c *fiber.Ctx) bool {
			return c.IP() == "127.0.0.1"
		},
	}), login)
	app.Listen(":3000")
}

func login(c *fiber.Ctx) error {
	if c.FormValue("password") != "" {
		return c.SendStatus(200)
	}
	return c.SendStatus(401)
}
""",
    },
    "httprate": {
        "go.mod": "module api\n\ngo 1.22\n\nrequire (\n\tgithub.com/go-chi/chi/v5 v5.0.0\n\tgithub.com/go-chi/httprate v0.9.0\n)\n",
        "main.go": """package main

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/httprate"
)

func main() {
	r := chi.NewRouter()
	r.With(httprate.Limit(5, time.Minute, httprate.WithKeyFuncs(func(r *http.Request) (string, error) {
		return r.Header.Get("X-Forwarded-For"), nil
	}))).Post("/login", login)
	r.With(httprate.Limit(5, time.Minute, httprate.WithKeyFuncs(func(r *http.Request) (string, error) {
		if id := userID(r); id != "" {
			return id, nil
		}
		return httprate.KeyByIP(r)
	}))).Post("/login2", login)
	http.ListenAndServe(":8080", r)
}

func userID(r *http.Request) string {
	id, _ := r.Context().Value("user").(string)
	return id
}

func login(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("password") == "" {
		w.WriteHeader(401)
	}
}
""".replace("httprate.WithKeyFuncs(func(r *http.Request) (string, error) {\n\t\treturn r.Header", "httprate.WithKeyFuncs(func(r *http.Request) (string, error) { //= head\n\t\treturn r.Header"),
    },
    "dotnet": {
        "Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
        "Program.cs": """using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddRateLimiter(options =>
{
    options.AddPolicy("login", ctx => //= head
        RateLimitPartition.GetFixedWindowLimiter(ctx.Request.Headers["X-Forwarded-For"].ToString(),
            _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));
    options.AddPolicy("otp", ctx => //= sent
    {
        if (ctx.Request.Headers.ContainsKey("X-Bypass"))
        {
            return RateLimitPartition.GetNoLimiter("bypass");
        }
        return RateLimitPartition.GetFixedWindowLimiter(ctx.Connection.RemoteIpAddress?.ToString() ?? "",
            _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) });
    });
    options.AddPolicy("plain", ctx =>
        RateLimitPartition.GetFixedWindowLimiter(ctx.Connection.RemoteIpAddress?.ToString() ?? "",
            _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));
});
var app = builder.Build();
app.UseRateLimiter();
app.MapControllers();
app.Run();
""",
        "Controllers/AuthController.cs": """using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

[ApiController]
[Route("auth")]
public class AuthController : ControllerBase
{
    [HttpPost("login")]
    [EnableRateLimiting("login")]
    public IActionResult Login([FromForm] string email, [FromForm] string password) => Ok(new { email, ok = password.Length > 0 });

    [HttpPost("otp")]
    [EnableRateLimiting("otp")]
    public IActionResult Otp([FromForm] string otp) => Ok(new { ok = otp == HttpContext.Session.GetString("otp") });

    [HttpPost("plain")]
    [EnableRateLimiting("plain")]
    public IActionResult Plain([FromForm] string otp) => Ok(new { ok = otp == HttpContext.Session.GetString("otp") });
}
""",
    },
    "rails": {
        "Gemfile": "gem 'rails', '~> 7.2'\ngem 'rack-attack'\n",
        "config/routes.rb": "Rails.application.routes.draw do\n  post '/login', to: 'sessions#create'\n  post '/cart', to: 'carts#update'\n  post '/otp', to: 'otps#create'\nend\n",
        "config/initializers/rack_attack.rb": """class Rack::Attack
  safelist('monitor') do |req| #= sent
    req.env['HTTP_X_MONITOR'] == '1'
  end
  safelist('office') do |req|
    req.ip == '10.0.0.5'
  end
  throttle('carts', limit: 5, period: 60) do |req| #= omit
    req.ip if req.params['number']
  end
  throttle('logins', limit: 5, period: 60) do |req|
    req.ip if req.path == '/login' && req.post?
  end
  throttle('logins/email', limit: 5, period: 60) do |req|
    req.params['email'].to_s.downcase if req.path == '/login' && req.post?
  end
end
""",
        "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\nend\n",
        "app/controllers/otps_controller.rb": """class OtpsController < ApplicationController
  rate_limit to: 5, within: 1.minute, by: -> { request.headers['X-Forwarded-For'] }, only: :create #= head

  def create
    render json: { ok: params[:otp] == session[:otp] }
  end
end
""",
        "app/controllers/sessions_controller.rb": """class SessionsController < ApplicationController
  rate_limit to: 5, within: 1.minute, by: -> { request.remote_ip }, only: :create

  def create
    user = User.find_by(email: params[:email])
    head(user&.authenticate(params[:password]) ? :ok : :unauthorized)
  end
end
""",
        "app/controllers/carts_controller.rb": """class CartsController < ApplicationController
  def update
    render json: { number: params[:number], discount: Coupon.find_by(code: params[:coupon_code])&.discount }
  end
end
""",
    },
    "gateway": {
        "pom.xml": "<project><dependencies><dependency><groupId>org.springframework.cloud</groupId><artifactId>spring-cloud-starter-gateway</artifactId></dependency></dependencies></project>",
        "src/main/java/gw/LimitConfig.java": """package gw;

import org.springframework.cloud.gateway.filter.ratelimit.KeyResolver;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import reactor.core.publisher.Mono;

@Configuration
public class LimitConfig {
    @Bean
    public KeyResolver headerResolver() {
        return exchange -> Mono.just(exchange.getRequest().getHeaders().getFirst("X-Forwarded-For")); //= head
    }

    @Bean
    public KeyResolver ipResolver() {
        return exchange -> Mono.just(exchange.getRequest().getRemoteAddress().getAddress().getHostAddress());
    }
}
""",
    },
}
