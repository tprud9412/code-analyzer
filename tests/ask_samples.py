"""요청 값을 읽는 여러 모양 (ask_forms_test.py 가 쓴다). RUN 이 붙은 줄은 보낸 쪽이 고른 값이 명령으로 가는 자리, NOT 이 붙은 줄은 이름만 비슷하고 요청 값이 아닌 자리다.

표본은 이 시험을 위해 지어낸 것이다.
"""

SRC = {
 'bnext': {
  'package.json': '{"name":"bnext","dependencies":{"next":"14"}}\n',
  'app/api/a/route.ts': """import { exec } from "child_process";
import { z } from "zod";
const Order = z.object({ cmd: z.string(), orderId: z.string() });
export async function POST(req: Request) {
  const body = await req.json();
  exec(body.cmd); // RUN a1
  return Response.json({});
}
export async function PUT(req: Request) {
  const { cmd } = await req.json();
  exec(cmd); // RUN a2
  return Response.json({});
}
export async function PATCH(request: Request) {
  const data = Order.parse(await request.json());
  exec(data.cmd); // RUN a3
  return Response.json({});
}
export async function DELETE(request: Request) {
  const parsed = Order.safeParse(await request.json());
  if (!parsed.success) return Response.json({}, { status: 400 });
  exec(parsed.data.cmd); // RUN a4
  return Response.json({});
}
""",
  'app/api/b/route.ts': """import { exec } from "child_process";
import type { NextRequest } from "next/server";
export async function POST(req: NextRequest) {
  const form = await req.formData();
  const cmd = form.get("cmd") as string;
  exec(cmd); // RUN b1
  return Response.json({});
}
export async function GET(req: NextRequest) {
  const cmd = req.nextUrl.searchParams.get("cmd");
  exec(cmd!); // RUN b2
  return Response.json({});
}
export async function PUT(req: Request) {
  const text = await req.text();
  const payload = JSON.parse(text);
  exec(payload.cmd); // RUN b3
  return Response.json({});
}
export async function PATCH(req: Request) {
  const { searchParams } = new URL(req.url);
  const cmd = searchParams.get("cmd");
  exec(cmd!); // RUN b4
  return Response.json({});
}
""",
  'pages/api/c.ts': """import { exec } from "child_process";
import type { NextApiRequest, NextApiResponse } from "next";
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { cmd } = req.body as { cmd: string };
  exec(cmd); // RUN c1
  res.json({});
}
""",
 },
 'bhono': {
  'package.json': '{"name":"bhono","dependencies":{"hono":"4"}}\n',
  'src/index.ts': """import { Hono } from "hono";
import { exec } from "child_process";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";
const app = new Hono();
app.post("/a", async (c) => {
  const body = await c.req.json();
  exec(body.cmd); // RUN a
  return c.json({});
});
app.post("/b", zValidator("json", z.object({ cmd: z.string() })), async (c) => {
  const { cmd } = c.req.valid("json");
  exec(cmd); // RUN b
  return c.json({});
});
app.post("/c", async (c) => {
  const form = await c.req.parseBody();
  exec(form["cmd"] as string); // RUN c
  return c.json({});
});
app.get("/d", (c) => {
  exec(c.req.query("cmd")!); // RUN d
  return c.json({});
});
export default app;
""",
 },
 'bkoa': {
  'package.json': '{"name":"bkoa","dependencies":{"koa":"2","@koa/router":"12"}}\n',
  'app.js': """const Koa = require("koa");
const Router = require("@koa/router");
const { exec } = require("child_process");
const app = new Koa();
const router = new Router();
router.post("/a", async (ctx) => {
  const { cmd } = ctx.request.body;
  exec(cmd); // RUN a
});
router.post("/b", async (ctx) => {
  const input = ctx.request.body;
  exec(input.cmd); // RUN b
});
router.get("/c", async (ctx) => {
  exec(ctx.query.cmd); // RUN c
});
app.use(router.routes());
app.listen(3000);
""",
 },
 'bnuxt': {
  'package.json': '{"name":"bnuxt","dependencies":{"nuxt":"3"}}\n',
  'nuxt.config.ts': 'export default defineNuxtConfig({})\n',
  'server/api/a.post.ts': """import { exec } from "child_process";
export default defineEventHandler(async (event) => {
  const body = await readBody(event);
  exec(body.cmd); // RUN a
  return {};
});
""",
  'server/api/b.get.ts': """import { exec } from "child_process";
export default defineEventHandler((event) => {
  const { cmd } = getQuery(event);
  exec(cmd as string); // RUN b
  return {};
});
""",
  'server/api/c.post.ts': """import { exec } from "child_process";
import { z } from "zod";
export default defineEventHandler(async (event) => {
  const data = await readValidatedBody(event, z.object({ cmd: z.string() }).parse);
  exec(data.cmd); // RUN c
  return {};
});
""",
 },
 'bexpress': {
  'package.json': '{"name":"bexpress","dependencies":{"express":"4"}}\n',
  'app.js': """const express = require("express");
const { exec } = require("child_process");
const { validationResult, matchedData } = require("express-validator");
const Joi = require("joi");
const app = express();
const schema = Joi.object({ cmd: Joi.string() });
app.post("/a", (req, res) => {
  const data = matchedData(req);
  exec(data.cmd); // RUN a
  res.end();
});
app.post("/b", (req, res) => {
  const { error, value } = schema.validate(req.body);
  if (error) return res.status(400).end();
  exec(value.cmd); // RUN b
  res.end();
});
app.post("/c", (req, res) => {
  const input = { ...req.body };
  exec(input.cmd); // RUN c
  res.end();
});
app.post("/d", async (req, res) => {
  const dto = plainToClass(OrderDto, req.body);
  exec(dto.cmd); // RUN d
  res.end();
});
app.listen(3000);
""",
 },
 'bflask': {
  'app.py': """import json
import os

from flask import Flask, request
from marshmallow import Schema, fields

app = Flask(__name__)


class OrderSchema(Schema):
    cmd = fields.Str()


@app.route("/a", methods=["POST"])
def a():
    data = request.get_json()
    os.system(data["cmd"])  # RUN a
    return "ok"


@app.route("/b", methods=["POST"])
def b():
    data = json.loads(request.data)
    os.system(data["cmd"])  # RUN b
    return "ok"


@app.route("/c", methods=["POST"])
def c():
    data = OrderSchema().load(request.json)
    os.system(data["cmd"])  # RUN c
    return "ok"


@app.route("/d", methods=["POST"])
def d():
    payload = request.get_json(force=True) or {}
    cmd = payload.get("cmd")
    os.system(cmd)  # RUN d
    return "ok"


@app.route("/e", methods=["POST"])
def e():
    os.system(request.values.get("cmd"))  # RUN e
    return "ok"
""",
 },
 'bfastapi': {
  'main.py': """import os

from fastapi import Body, FastAPI, Form, Request
from pydantic import BaseModel

app = FastAPI()


class Order(BaseModel):
    cmd: str
    order_id: int


@app.post("/a")
async def a(order: Order):
    os.system(order.cmd)  # RUN a


@app.post("/b")
async def b(request: Request):
    data = await request.json()
    os.system(data["cmd"])  # RUN b


@app.post("/c")
async def c(cmd: str = Body(...)):
    os.system(cmd)  # RUN c


@app.post("/d")
async def d(request: Request):
    form = await request.form()
    os.system(form["cmd"])  # RUN d


@app.post("/e")
async def e(request: Request):
    order = Order(**(await request.json()))
    os.system(order.cmd)  # RUN e


@app.post("/f")
async def f(request: Request):
    order = Order.model_validate_json(await request.body())
    os.system(order.cmd)  # RUN f


@app.post("/g")
async def g(cmd: str = Form()):
    os.system(cmd)  # RUN g
""",
 },
 'bdjango': {
  'manage.py': 'import django\n',
  'shop/urls.py': """from django.urls import path
from . import views

urlpatterns = [
    path("a/", views.a),
    path("b/", views.b),
    path("c/", views.C.as_view()),
    path("d/", views.D.as_view()),
    path("e/", views.e),
]
""",
  'shop/views.py': """import json
import os

from django.http import JsonResponse
from django.views import View
from rest_framework import serializers
from rest_framework.decorators import api_view
from rest_framework.views import APIView

from .forms import OrderForm


class OrderSerializer(serializers.Serializer):
    cmd = serializers.CharField()


def a(request):
    data = json.loads(request.body)
    os.system(data["cmd"])  # RUN a
    return JsonResponse({})


def b(request):
    form = OrderForm(request.POST)
    if form.is_valid():
        os.system(form.cleaned_data["cmd"])  # RUN b
    return JsonResponse({})


class C(APIView):
    def post(self, request):
        s = OrderSerializer(data=request.data)
        s.is_valid(raise_exception=True)
        os.system(s.validated_data["cmd"])  # RUN c


class D(View):
    def post(self, request):
        os.system(request.POST.get("cmd"))  # RUN d


@api_view(["POST"])
def e(request):
    data = request.data
    os.system(data.get("cmd"))  # RUN e
""",
  'shop/forms.py': """from django import forms


class OrderForm(forms.Form):
    cmd = forms.CharField()
""",
 },
 'bservlet': {
  'pom.xml': '<project></project>\n',
  'src/main/java/s/A.java': """package s;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.gson.Gson;
import java.io.BufferedReader;
import java.util.stream.Collectors;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;
import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;

@WebServlet("/a")
public class A extends HttpServlet {
    private final ObjectMapper mapper = new ObjectMapper();

    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
        Order order = mapper.readValue(request.getInputStream(), Order.class);
        Runtime.getRuntime().exec(order.getCmd()); // RUN a1
    }

    protected void doPut(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
        Order order = new Gson().fromJson(request.getReader(), Order.class);
        Runtime.getRuntime().exec(order.getCmd()); // RUN a2
    }

    protected void doDelete(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
        String body = request.getReader().lines().collect(Collectors.joining());
        JSONObject json = JSON.parseObject(body);
        Runtime.getRuntime().exec(json.getString("cmd")); // RUN a3
    }

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
        StringBuilder sb = new StringBuilder();
        BufferedReader reader = request.getReader();
        String line;
        while ((line = reader.readLine()) != null) {
            sb.append(line);
        }
        Order order = mapper.readValue(sb.toString(), Order.class);
        Runtime.getRuntime().exec(order.getCmd()); // RUN a4
    }
}
""",
  'src/main/java/s/Order.java': """package s;

public class Order {
    private String cmd;
    private Long orderId;

    public String getCmd() {
        return cmd;
    }

    public Long getOrderId() {
        return orderId;
    }
}
""",
 },
 'bspring': {
  'pom.xml': '<project></project>\n',
  'src/main/java/s/C.java': """package s;

import java.util.Map;
import org.springframework.http.HttpEntity;
import org.springframework.http.RequestEntity;
import org.springframework.web.bind.annotation.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

@RestController
public class C {
    private final ObjectMapper mapper = new ObjectMapper();

    @PostMapping("/a")
    public void a(@RequestBody Order order) throws Exception {
        Runtime.getRuntime().exec(order.getCmd()); // RUN a
    }

    @PostMapping("/b")
    public void b(@RequestBody Map<String, String> body) throws Exception {
        Runtime.getRuntime().exec(body.get("cmd")); // RUN b
    }

    @PostMapping("/c")
    public void c(@RequestBody JsonNode node) throws Exception {
        Runtime.getRuntime().exec(node.get("cmd").asText()); // RUN c
    }

    @PostMapping("/d")
    public void d(@RequestBody String raw) throws Exception {
        Order order = mapper.readValue(raw, Order.class);
        Runtime.getRuntime().exec(order.getCmd()); // RUN d
    }

    @PostMapping("/e")
    public void e(HttpEntity<Order> entity) throws Exception {
        Order order = entity.getBody();
        Runtime.getRuntime().exec(order.getCmd()); // RUN e
    }

    @PostMapping("/f")
    public void f(@ModelAttribute Order order) throws Exception {
        Runtime.getRuntime().exec(order.getCmd()); // RUN f
    }

    @PostMapping("/g")
    public void g(@RequestParam Map<String, String> params) throws Exception {
        Runtime.getRuntime().exec(params.get("cmd")); // RUN g
    }
}
""",
  'src/main/java/s/Order.java': """package s;

public class Order {
    private String cmd;
    private Long orderId;

    public String getCmd() {
        return cmd;
    }

    public Long getOrderId() {
        return orderId;
    }
}
""",
 },
 'bktor': {
  'build.gradle.kts': 'plugins {}\n',
  'src/main/kotlin/App.kt': """package s

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import kotlinx.serialization.json.Json

data class Order(val cmd: String, val orderId: Long)

fun Application.module() {
    routing {
        post("/a") {
            val order = call.receive<Order>()
            Runtime.getRuntime().exec(order.cmd) // RUN a
        }
        post("/b") {
            val params = call.receiveParameters()
            Runtime.getRuntime().exec(params["cmd"]) // RUN b
        }
        post("/c") {
            val order = Json.decodeFromString<Order>(call.receiveText())
            Runtime.getRuntime().exec(order.cmd) // RUN c
        }
        get("/d") {
            val cmd = call.request.queryParameters["cmd"]
            Runtime.getRuntime().exec(cmd) // RUN d
        }
    }
}
""",
 },
 'baspnet': {
  'b.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
  'Program.cs': """using System.Diagnostics;
using System.Text.Json;
using Newtonsoft.Json;

var app = WebApplication.Create(args);
app.MapPost("/a", (Order order) => { Process.Start(order.Cmd); }); // RUN a
app.MapPost("/b", async (HttpRequest request) =>
{
    var order = await request.ReadFromJsonAsync<Order>();
    Process.Start(order.Cmd); // RUN b
});
app.MapPost("/c", async (HttpContext context) =>
{
    using var reader = new StreamReader(context.Request.Body);
    var text = await reader.ReadToEndAsync();
    var order = JsonConvert.DeserializeObject<Order>(text);
    Process.Start(order.Cmd); // RUN c
});
app.MapPost("/d", async (HttpContext context) =>
{
    var order = await System.Text.Json.JsonSerializer.DeserializeAsync<Order>(context.Request.Body);
    Process.Start(order.Cmd); // RUN d
});
app.MapPost("/e", async (HttpRequest request) =>
{
    var form = await request.ReadFormAsync();
    Process.Start(form["cmd"]); // RUN e
});
app.Run();

public class Order
{
    public string Cmd { get; set; }
    public int OrderId { get; set; }
}
""",
  'OrdersController.cs': """using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[Route("orders")]
public class OrdersController : Controller
{
    [HttpPost("a")]
    public async Task<IActionResult> A()
    {
        var order = new Order();
        await TryUpdateModelAsync(order);
        Process.Start(order.Cmd); // RUN oa
        return Ok();
    }

    [HttpPost("b")]
    public IActionResult B([FromForm] Order order)
    {
        Process.Start(order.Cmd); // RUN ob
        return Ok();
    }
}
""",
 },
 'bphp': {
  'a.php': """<?php
$input = json_decode(file_get_contents("php://input"), true);
system($input["cmd"]); // RUN a
""",
  'b.php': """<?php
$raw = file_get_contents("php://input");
$data = json_decode($raw);
system($data->cmd); // RUN b
""",
  'c.php': """<?php
extract($_POST);
system($cmd); // RUN c
""",
  'd.php': """<?php
$cmd = filter_input(INPUT_POST, "cmd");
system($cmd); // RUN d
""",
 },
 'blaravel': {
  'artisan': '',
  'composer.json': '{"require":{"laravel/framework":"^10"}}\n',
  'routes/api.php': """<?php
use App\\Http\\Controllers\\OrderController;
Route::post('/a', [OrderController::class, 'a']);
Route::post('/b', [OrderController::class, 'b']);
Route::post('/c', [OrderController::class, 'c']);
Route::post('/d', [OrderController::class, 'd']);
Route::post('/e', [OrderController::class, 'e']);
""",
  'app/Http/Controllers/OrderController.php': """<?php

namespace App\\Http\\Controllers;

use App\\Http\\Requests\\StoreOrder;
use Illuminate\\Http\\Request;

class OrderController extends Controller
{
    public function a(Request $request)
    {
        $data = $request->validate(['cmd' => 'required']);
        system($data['cmd']); // RUN a
    }

    public function b(StoreOrder $request)
    {
        $data = $request->validated();
        system($data['cmd']); // RUN b
    }

    public function c(Request $request)
    {
        $data = $request->json()->all();
        system($data['cmd']); // RUN c
    }

    public function d(Request $request)
    {
        $data = json_decode($request->getContent(), true);
        system($data['cmd']); // RUN d
    }

    public function e()
    {
        system(request('cmd')); // RUN e
    }
}
""",
  'app/Http/Requests/StoreOrder.php': """<?php

namespace App\\Http\\Requests;

use Illuminate\\Foundation\\Http\\FormRequest;

class StoreOrder extends FormRequest
{
    public function rules()
    {
        return ['cmd' => 'required'];
    }
}
""",
 },
 'bsymfony': {
  'composer.json': '{"require":{"symfony/framework-bundle":"^6"}}\n',
  'src/Controller/OrderController.php': """<?php

namespace App\\Controller;

use App\\Dto\\Order;
use Symfony\\Component\\HttpFoundation\\Request;
use Symfony\\Component\\HttpKernel\\Attribute\\MapRequestPayload;
use Symfony\\Component\\Routing\\Attribute\\Route;

class OrderController
{
    #[Route('/a', methods: ['POST'])]
    public function a(Request $request)
    {
        $data = $request->toArray();
        system($data['cmd']); // RUN a
    }

    #[Route('/b', methods: ['POST'])]
    public function b(#[MapRequestPayload] Order $order)
    {
        system($order->cmd); // RUN b
    }

    #[Route('/c', methods: ['POST'])]
    public function c(Request $request)
    {
        system($request->request->get('cmd')); // RUN c
    }

    #[Route('/d', methods: ['POST'])]
    public function d(Request $request)
    {
        $payload = $request->getPayload();
        system($payload->get('cmd')); // RUN d
    }
}
""",
 },
 'brails': {
  'Gemfile': "gem 'rails'\n",
  'config/routes.rb': """Rails.application.routes.draw do
  post "/a", to: "orders#a"
  post "/b", to: "orders#b"
  post "/c", to: "orders#c"
end
""",
  'app/controllers/orders_controller.rb': """class OrdersController < ApplicationController
  def a
    system(order_params[:cmd]) # RUN a
  end

  def b
    data = JSON.parse(request.body.read)
    system(data["cmd"]) # RUN b
  end

  def c
    attrs = params.require(:order).permit(:cmd, :order_id)
    system(attrs[:cmd]) # RUN c
  end

  private

  def order_params
    params.require(:order).permit(:cmd)
  end
end
""",
 },
 'bsinatra': {
  'Gemfile': "gem 'sinatra'\n",
  'app.rb': """require "sinatra"
require "json"

post "/a" do
  data = JSON.parse(request.body.read)
  system(data["cmd"]) # RUN a
end

post "/b" do
  payload = JSON.parse(request.body.string, symbolize_names: true)
  system(payload[:cmd]) # RUN b
end
""",
 },
 'p_ci4': {
  'composer.json': '{"require":{"codeigniter4/framework":"^4"}}\n',
  'app/Config/Routes.php': """<?php
$routes->post('order/a', 'Order::a');
$routes->post('order/b', 'Order::b');
""",
  'app/Controllers/Order.php': """<?php
namespace App\\Controllers;

class Order extends BaseController
{
    public function a()
    {
        $cmd = $this->request->getPost('cmd');
        system($cmd); // RUN a
    }

    public function b()
    {
        $data = $this->request->getJSON(true);
        system($data['cmd']); // RUN b
    }
}
""",
 },
 'p_cake': {
  'composer.json': '{"require":{"cakephp/cakephp":"^4"}}\n',
  'src/Controller/OrdersController.php': """<?php
namespace App\\Controller;

class OrdersController extends AppController
{
    public function add()
    {
        $cmd = $this->request->getData('cmd');
        system($cmd); // RUN a
    }

    public function find()
    {
        $q = $this->request->getQuery('cmd');
        system($q); // RUN b
    }
}
""",
 },
 'p_yii': {
  'composer.json': '{"require":{"yiisoft/yii2":"^2"}}\n',
  'controllers/OrderController.php': """<?php
namespace app\\controllers;

use Yii;
use yii\\web\\Controller;

class OrderController extends Controller
{
    public function actionPay()
    {
        $cmd = Yii::$app->request->post('cmd');
        system($cmd); // RUN a
    }

    public function actionLoad()
    {
        $model = new OrderForm();
        if ($model->load(Yii::$app->request->post())) {
            system($model->cmd); // RUN b
        }
    }
}
""",
 },
 'p_slim': {
  'composer.json': '{"require":{"slim/slim":"^4"}}\n',
  'public/index.php': """<?php
use Slim\\Factory\\AppFactory;
$app = AppFactory::create();
$app->post('/a', function ($request, $response) {
    $data = $request->getParsedBody();
    system($data['cmd']); // RUN a
    return $response;
});
$app->get('/b', function ($request, $response) {
    $q = $request->getQueryParams();
    system($q['cmd']); // RUN b
    return $response;
});
$app->run();
""",
 },
 'p_wp': {
  'plugin.php': """<?php
/* Plugin Name: Pay */
add_action('rest_api_init', function () {
    register_rest_route('pay/v1', '/a', array('methods' => 'POST', 'callback' => 'pay_a', 'permission_callback' => '__return_true'));
});
function pay_a(WP_REST_Request $request) {
    system($request->get_param('cmd')); // RUN a
}
add_action('rest_api_init', function () {
    register_rest_route('pay/v1', '/b', array('methods' => 'POST', 'callback' => 'pay_b', 'permission_callback' => '__return_true'));
});
function pay_b(WP_REST_Request $request) {
    $body = $request->get_json_params();
    system($body['cmd']); // RUN b
}
add_action('wp_ajax_nopriv_pay_c', 'pay_c');
function pay_c() {
    system(sanitize_text_field(wp_unslash($_POST['cmd']))); // RUN c
}
""",
 },
 'p_presta': {
  'config/config.inc.php': '<?php\n',
  'modules/pay/controllers/front/validation.php': """<?php
class PayValidationModuleFrontController extends ModuleFrontController
{
    public function postProcess()
    {
        $cmd = Tools::getValue('cmd');
        system($cmd); // RUN a
    }
}
""",
 },
 'p_magento': {
  'app/code/Pay/Controller/Index/Notify.php': """<?php
namespace Pay\\Controller\\Index;

class Notify extends \\Magento\\Framework\\App\\Action\\Action
{
    public function execute()
    {
        $cmd = $this->getRequest()->getParam('cmd');
        system($cmd); // RUN a
    }
}
""",
  'app/code/Pay/etc/frontend/routes.xml': '<config><router id="standard"><route id="pay" frontName="pay"><module name="Pay" /></route></router></config>\n',
 },
 'p_opencart': {
  'catalog/controller/extension/payment/pay.php': """<?php
class ControllerExtensionPaymentPay extends Controller {
    public function callback() {
        $cmd = $this->request->post['cmd'];
        system($cmd); // RUN a
    }
}
""",
 },
 'p_think': {
  'composer.json': '{"require":{"topthink/framework":"^6"}}\n',
  'app/controller/Order.php': """<?php
namespace app\\controller;

class Order extends BaseController
{
    public function pay()
    {
        $cmd = input('post.cmd');
        system($cmd); // RUN a
    }

    public function load()
    {
        $cmd = $this->request->param('cmd');
        system($cmd); // RUN b
    }
}
""",
 },
 'y_tornado': {
  'app.py': """import json
import os

import tornado.web


class OrderHandler(tornado.web.RequestHandler):
    def post(self):
        os.system(self.get_body_argument("cmd"))  # RUN a

    def put(self):
        data = json.loads(self.request.body)
        os.system(data["cmd"])  # RUN b


app = tornado.web.Application([(r"/orders", OrderHandler)])
""",
 },
 'y_aiohttp': {
  'app.py': """import os

from aiohttp import web


async def a(request):
    data = await request.json()
    os.system(data["cmd"])  # RUN a


async def b(request):
    data = await request.post()
    os.system(data["cmd"])  # RUN b


app = web.Application()
app.router.add_post("/a", a)
app.router.add_post("/b", b)
""",
 },
 'y_sanic': {
  'app.py': """import os

from sanic import Sanic

app = Sanic("x")


@app.post("/a")
async def a(request):
    os.system(request.json["cmd"])  # RUN a


@app.post("/b")
async def b(request):
    os.system(request.json.get("cmd"))  # RUN b
""",
 },
 'y_bottle': {
  'app.py': """import os

from bottle import post, request, run


@post("/a")
def a():
    os.system(request.forms.get("cmd"))  # RUN a


@post("/b")
def b():
    data = request.json
    os.system(data["cmd"])  # RUN b


run()
""",
 },
 'y_falcon': {
  'app.py': """import os

import falcon


class Orders:
    def on_post(self, req, resp):
        data = req.media
        os.system(data["cmd"])  # RUN a

    def on_get(self, req, resp):
        os.system(req.get_param("cmd"))  # RUN b


app = falcon.App()
app.add_route("/orders", Orders())
""",
 },
 'y_pyramid': {
  'app.py': """import os

from pyramid.config import Configurator
from pyramid.view import view_config


@view_config(route_name="a", request_method="POST", renderer="json")
def a(request):
    os.system(request.json_body["cmd"])  # RUN a


@view_config(route_name="b", renderer="json")
def b(request):
    os.system(request.params["cmd"])  # RUN b


def main(global_config, **settings):
    config = Configurator(settings=settings)
    config.add_route("a", "/a")
    config.add_route("b", "/b")
    config.scan()
    return config.make_wsgi_app()
""",
 },
 'y_quart': {
  'app.py': """import os

from quart import Quart, request

app = Quart(__name__)


@app.post("/a")
async def a():
    data = await request.get_json()
    os.system(data["cmd"])  # RUN a


@app.post("/b")
async def b():
    form = await request.form
    os.system(form["cmd"])  # RUN b
""",
 },
 'y_starlette': {
  'app.py': """import os

from starlette.applications import Starlette
from starlette.routing import Route


async def a(request):
    data = await request.json()
    os.system(data["cmd"])  # RUN a


async def b(request):
    os.system(request.query_params["cmd"])  # RUN b


app = Starlette(routes=[Route("/a", a, methods=["POST"]), Route("/b", b)])
""",
 },
 'y_litestar': {
  'app.py': """import os
from dataclasses import dataclass

from litestar import Litestar, post


@dataclass
class Order:
    cmd: str


@post("/a")
async def a(data: Order) -> None:
    os.system(data.cmd)  # RUN a


app = Litestar([a])
""",
 },
 'y_ninja': {
  'manage.py': 'import django\n',
  'shop/api.py': """import os

from ninja import NinjaAPI, Schema

api = NinjaAPI()


class Order(Schema):
    cmd: str


@api.post("/a")
def a(request, payload: Order):
    os.system(payload.cmd)  # RUN a
""",
 },
 'y_restful': {
  'app.py': """import os

from flask import Flask
from flask_restful import Api, Resource, reqparse

app = Flask(__name__)
api = Api(app)
parser = reqparse.RequestParser()
parser.add_argument("cmd")


class Orders(Resource):
    def post(self):
        args = parser.parse_args()
        os.system(args["cmd"])  # RUN a


api.add_resource(Orders, "/orders")
""",
 },
 'y_webargs': {
  'app.py': """import os

from flask import Flask
from webargs import fields
from webargs.flaskparser import use_args, use_kwargs

app = Flask(__name__)


@app.route("/a", methods=["POST"])
@use_args({"cmd": fields.Str()})
def a(args):
    os.system(args["cmd"])  # RUN a


@app.route("/b", methods=["POST"])
@use_kwargs({"cmd": fields.Str()})
def b(cmd):
    os.system(cmd)  # RUN b
""",
 },
 'y_wtf': {
  'app.py': """import os

from flask import Flask
from flask_wtf import FlaskForm
from wtforms import StringField

app = Flask(__name__)


class OrderForm(FlaskForm):
    cmd = StringField()


@app.route("/a", methods=["POST"])
def a():
    form = OrderForm()
    if form.validate_on_submit():
        os.system(form.cmd.data)  # RUN a
    return "ok"
""",
 },
 'y_chalice': {
  'app.py': """import os

from chalice import Chalice

app = Chalice(app_name="x")


@app.route("/a", methods=["POST"])
def a():
    body = app.current_request.json_body
    os.system(body["cmd"])  # RUN a
""",
 },
 'y_lambda': {
  'serverless.yml': """service: x
provider:
  name: aws
functions:
  pay:
    handler: handler.pay
    events:
      - http:
          path: pay
          method: post
""",
  'handler.py': """import json
import os


def pay(event, context):
    body = json.loads(event["body"])
    os.system(body["cmd"])  # RUN a
    return {"statusCode": 200}
""",
 },
 'j_fastify': {
  'package.json': '{"name":"j","dependencies":{"fastify":"4"}}\n',
  'app.js': """const fastify = require("fastify")();
const { exec } = require("child_process");
fastify.post("/a", async (request, reply) => {
  const { cmd } = request.body;
  exec(cmd); // RUN a
});
fastify.route({ method: "POST", url: "/b", handler: async (request, reply) => {
  exec(request.body.cmd); // RUN b
} });
fastify.listen({ port: 3000 });
""",
 },
 'j_hapi': {
  'package.json': '{"name":"j","dependencies":{"@hapi/hapi":"21"}}\n',
  'app.js': """const Hapi = require("@hapi/hapi");
const { exec } = require("child_process");
const server = Hapi.server({ port: 3000 });
server.route({
  method: "POST",
  path: "/a",
  handler: (request, h) => {
    const { cmd } = request.payload;
    exec(cmd); // RUN a
    return {};
  },
});
server.start();
""",
 },
 'j_nest': {
  'package.json': '{"name":"j","dependencies":{"@nestjs/core":"10"}}\n',
  'src/orders.controller.ts': """import { Body, Controller, Post, Query, Get } from "@nestjs/common";
import { exec } from "child_process";
import { OrderDto } from "./order.dto";

@Controller("orders")
export class OrdersController {
  @Post("a")
  a(@Body() dto: OrderDto) {
    exec(dto.cmd); // RUN a
  }

  @Post("b")
  b(@Body("cmd") cmd: string) {
    exec(cmd); // RUN b
  }

  @Get("c")
  c(@Query("cmd") cmd: string) {
    exec(cmd); // RUN c
  }
}
""",
  'src/order.dto.ts': """export class OrderDto {
  cmd: string;
}
""",
 },
 'j_svelte': {
  'package.json': '{"name":"j","devDependencies":{"@sveltejs/kit":"2"}}\n',
  'svelte.config.js': 'export default {};\n',
  'src/routes/a/+server.ts': """import { exec } from "child_process";
export async function POST({ request }) {
  const { cmd } = await request.json();
  exec(cmd); // RUN a
  return new Response();
}
""",
  'src/routes/b/+page.server.ts': """import { exec } from "child_process";
export const actions = {
  default: async ({ request }) => {
    const data = await request.formData();
    exec(data.get("cmd") as string); // RUN b
  },
};
""",
  'src/routes/c/+server.ts': """import { exec } from "child_process";
export async function GET({ url }) {
  exec(url.searchParams.get("cmd")!); // RUN c
  return new Response();
}
""",
 },
 'j_remix': {
  'package.json': '{"name":"j","dependencies":{"@remix-run/node":"2"}}\n',
  'app/routes/orders.tsx': """import { exec } from "child_process";
import type { ActionFunctionArgs, LoaderFunctionArgs } from "@remix-run/node";
export async function action({ request }: ActionFunctionArgs) {
  const form = await request.formData();
  const { cmd } = Object.fromEntries(form);
  exec(cmd as string); // RUN a
  return null;
}
export async function loader({ request, params }: LoaderFunctionArgs) {
  const url = new URL(request.url);
  exec(url.searchParams.get("cmd")!); // RUN b
  return null;
}
""",
 },
 'j_action': {
  'package.json': '{"name":"j","dependencies":{"next":"14"}}\n',
  'app/actions.ts': """"use server";
import { exec } from "child_process";
export async function pay(formData: FormData) {
  exec(formData.get("cmd") as string); // RUN a
}
export async function buy(cmd: string) {
  exec(cmd); // RUN b
}
""",
 },
 'j_trpc': {
  'package.json': '{"name":"j","dependencies":{"@trpc/server":"10","zod":"3"}}\n',
  'src/router.ts': """import { initTRPC } from "@trpc/server";
import { exec } from "child_process";
import { z } from "zod";
const t = initTRPC.create();
export const appRouter = t.router({
  pay: t.procedure.input(z.object({ cmd: z.string() })).mutation(async ({ input }) => {
    exec(input.cmd); // RUN a
  }),
  find: t.procedure.input(z.string()).query(({ input }) => {
    exec(input); // RUN b
  }),
});
""",
 },
 'j_apollo': {
  'package.json': '{"name":"j","dependencies":{"@apollo/server":"4"}}\n',
  'src/index.js': """const { ApolloServer } = require("@apollo/server");
const { exec } = require("child_process");
const typeDefs = `type Query { find(cmd: String): String } type Mutation { pay(input: PayInput): String }`;
const resolvers = {
  Query: {
    find: (_, { cmd }) => {
      exec(cmd); // RUN a
    },
  },
  Mutation: {
    pay: async (_parent, args, ctx) => {
      exec(args.input.cmd); // RUN b
    },
  },
};
new ApolloServer({ typeDefs, resolvers });
""",
 },
 'j_adonis': {
  'package.json': '{"name":"j","dependencies":{"@adonisjs/core":"6"}}\n',
  'start/routes.ts': """import { exec } from "child_process";
import router from "@adonisjs/core/services/router";
import OrdersController from "#controllers/orders_controller";
router.post("/a", [OrdersController, "a"]);
router.post("/b", async ({ request }) => {
  const { cmd } = request.only(["cmd"]);
  exec(cmd); // RUN b
});
""",
  'app/controllers/orders_controller.ts': """import { exec } from "child_process";
export default class OrdersController {
  async a({ request }) {
    const cmd = request.input("cmd");
    exec(cmd); // RUN a
  }
}
""",
 },
 'j_elysia': {
  'package.json': '{"name":"j","dependencies":{"elysia":"1"}}\n',
  'src/index.ts': """import { Elysia } from "elysia";
import { exec } from "child_process";
new Elysia()
  .post("/a", ({ body }) => {
    exec(body.cmd); // RUN a
  })
  .get("/b", ({ query }) => {
    exec(query.cmd); // RUN b
  })
  .listen(3000);
""",
 },
 'j_worker': {
  'wrangler.toml': """name = "x"
main = "src/index.js"
""",
  'package.json': '{"name":"j"}\n',
  'src/index.js': """import { exec } from "child_process";
export default {
  async fetch(request, env) {
    const body = await request.json();
    exec(body.cmd); // RUN a
    return new Response();
  },
};
""",
 },
 'j_firebase': {
  'package.json': '{"name":"j","dependencies":{"firebase-functions":"5"}}\n',
  'index.js': """const functions = require("firebase-functions");
const { onCall, onRequest } = require("firebase-functions/v2/https");
const { exec } = require("child_process");
exports.pay = functions.https.onCall(async (data, context) => {
  exec(data.cmd); // RUN a
});
exports.buy = onCall(async (request) => {
  exec(request.data.cmd); // RUN b
});
exports.hook = functions.https.onRequest((req, res) => {
  exec(req.body.cmd); // RUN c
});
""",
 },
 'j_socket': {
  'package.json': '{"name":"j","dependencies":{"socket.io":"4"}}\n',
  'server.js': """const { Server } = require("socket.io");
const { exec } = require("child_process");
const io = new Server(3000);
io.on("connection", (socket) => {
  socket.on("pay", (msg) => {
    exec(msg.cmd); // RUN a
  });
});
""",
 },
 'j_lambda': {
  'serverless.yml': """service: x
provider:
  name: aws
functions:
  pay:
    handler: handler.pay
    events:
      - httpApi: "POST /pay"
""",
  'handler.js': """const { exec } = require("child_process");
module.exports.pay = async (event) => {
  const { cmd } = JSON.parse(event.body);
  exec(cmd); // RUN a
  return { statusCode: 200 };
};
""",
 },
 'j_loopback': {
  'package.json': '{"name":"j","dependencies":{"@loopback/rest":"14"}}\n',
  'src/controllers/order.controller.ts': """import { post, requestBody, param, get } from "@loopback/rest";
import { exec } from "child_process";
export class OrderController {
  @post("/a")
  async a(@requestBody() order: { cmd: string }) {
    exec(order.cmd); // RUN a
  }
  @get("/b")
  async b(@param.query.string("cmd") cmd: string) {
    exec(cmd); // RUN b
  }
}
""",
 },
 'v_javalin': {
  'pom.xml': '<project></project>\n',
  'src/main/java/App.java': """import io.javalin.Javalin;

public class App {
    public static void main(String[] args) {
        Javalin app = Javalin.create().start(7000);
        app.post("/a", ctx -> {
            Order order = ctx.bodyAsClass(Order.class);
            Runtime.getRuntime().exec(order.cmd); // RUN a
        });
        app.post("/b", ctx -> {
            Runtime.getRuntime().exec(ctx.formParam("cmd")); // RUN b
        });
    }
}
""",
  'src/main/java/Order.java': """public class Order {
    public String cmd;
}
""",
 },
 'v_vertx': {
  'pom.xml': '<project></project>\n',
  'src/main/java/App.java': """import io.vertx.core.AbstractVerticle;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;

public class App extends AbstractVerticle {
    public void start() {
        Router router = Router.router(vertx);
        router.post("/a").handler(this::a);
        vertx.createHttpServer().requestHandler(router).listen(8080);
    }

    private void a(RoutingContext ctx) {
        JsonObject body = ctx.body().asJsonObject();
        Runtime.getRuntime().exec(body.getString("cmd")); // RUN a
    }
}
""",
 },
 'v_micronaut': {
  'build.gradle': '',
  'src/main/java/OrderController.java': """import io.micronaut.http.annotation.*;

@Controller("/orders")
public class OrderController {
    @Post("/a")
    public void a(@Body Order order) throws Exception {
        Runtime.getRuntime().exec(order.getCmd()); // RUN a
    }

    @Get("/b")
    public void b(@QueryValue String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd); // RUN b
    }
}
""",
  'src/main/java/Order.java': """public class Order {
    private String cmd;

    public String getCmd() {
        return cmd;
    }
}
""",
 },
 'v_jaxrs': {
  'pom.xml': '<project></project>\n',
  'src/main/java/OrderResource.java': """import javax.ws.rs.*;

@Path("/orders")
public class OrderResource {
    @POST
    @Path("/a")
    public void a(Order order) throws Exception {
        Runtime.getRuntime().exec(order.getCmd()); // RUN a
    }

    @GET
    @Path("/b")
    public void b(@QueryParam("cmd") String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd); // RUN b
    }
}
""",
  'src/main/java/Order.java': """public class Order {
    private String cmd;

    public String getCmd() {
        return cmd;
    }
}
""",
 },
 'v_struts': {
  'pom.xml': '<project></project>\n',
  'src/main/resources/struts.xml': """<?xml version="1.0"?>
<struts>
  <package name="default" extends="struts-default">
    <action name="pay" class="s.PayAction" method="execute"><result>/ok.jsp</result></action>
  </package>
</struts>
""",
  'src/main/java/s/PayAction.java': """package s;

import com.opensymphony.xwork2.ActionSupport;

public class PayAction extends ActionSupport {
    private String cmd;

    public String execute() throws Exception {
        Runtime.getRuntime().exec(cmd); // RUN a
        return SUCCESS;
    }

    public void setCmd(String cmd) {
        this.cmd = cmd;
    }
}
""",
 },
 'v_play': {
  'build.sbt': 'name := "x"\n',
  'conf/routes': 'POST  /a  controllers.OrderController.a(request: Request)\n',
  'app/controllers/OrderController.java': """package controllers;

import com.fasterxml.jackson.databind.JsonNode;
import play.mvc.*;

public class OrderController extends Controller {
    public Result a(Http.Request request) throws Exception {
        JsonNode json = request.body().asJson();
        Runtime.getRuntime().exec(json.get("cmd").asText()); // RUN a
        return ok();
    }
}
""",
 },
 'v_webflux': {
  'pom.xml': '<project></project>\n',
  'src/main/java/Routes.java': """import org.springframework.context.annotation.*;
import org.springframework.web.reactive.function.server.*;
import reactor.core.publisher.Mono;

@Configuration
public class Routes {
    @Bean
    public RouterFunction<ServerResponse> routes(OrderHandler h) {
        return RouterFunctions.route(RequestPredicates.POST("/a"), h::a);
    }
}
""",
  'src/main/java/OrderHandler.java': """import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.server.*;
import reactor.core.publisher.Mono;

@Component
public class OrderHandler {
    public Mono<ServerResponse> a(ServerRequest request) {
        return request.bodyToMono(Order.class).flatMap(order -> {
            Runtime.getRuntime().exec(order.getCmd()); // RUN a
            return ServerResponse.ok().build();
        });
    }
}
""",
  'src/main/java/Order.java': """public class Order {
    private String cmd;

    public String getCmd() {
        return cmd;
    }
}
""",
 },
 's_fast': {
  'b.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
  'Pay.cs': """using System.Diagnostics;
using FastEndpoints;

public class PayRequest
{
    public string Cmd { get; set; }
}

public class PayEndpoint : Endpoint<PayRequest>
{
    public override void Configure()
    {
        Post("/pay");
        AllowAnonymous();
    }

    public override async Task HandleAsync(PayRequest req, CancellationToken ct)
    {
        Process.Start(req.Cmd); // RUN a
    }
}
""",
 },
 's_grpc': {
  'b.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
  'Program.cs': """var app = WebApplication.Create(args);
app.MapGrpcService<PayService>();
app.Run();
""",
  'PayService.cs': """using System.Diagnostics;
using Grpc.Core;

public class PayService : Pay.PayBase
{
    public override Task<PayReply> Send(PayRequest request, ServerCallContext context)
    {
        Process.Start(request.Cmd); // RUN a
        return Task.FromResult(new PayReply());
    }
}
""",
  'pay.proto': """syntax = "proto3";
service Pay { rpc Send (PayRequest) returns (PayReply); }
message PayRequest { string cmd = 1; }
message PayReply { }
""",
 },
 's_webforms': {
  'Web.config': '<configuration><system.web></system.web></configuration>\n',
  'Pay.aspx': """<%@ Page Language="C#" CodeBehind="Pay.aspx.cs" Inherits="Pay" %>
<form runat="server"><asp:TextBox ID="txtCmd" runat="server" /></form>
""",
  'Pay.aspx.cs': """using System;
using System.Diagnostics;

public partial class Pay : System.Web.UI.Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        Process.Start(Request.QueryString["cmd"]); // RUN a
    }

    protected void btnPay_Click(object sender, EventArgs e)
    {
        Process.Start(txtCmd.Text); // RUN b
    }
}
""",
 },
 'g_misc': {
  'go.mod': """module g

require (
	github.com/go-chi/chi/v5 v5.0.0
	github.com/gorilla/mux v1.8.0
	github.com/julienschmidt/httprouter v1.3.0
)
""",
  'main.go': """package main

import (
	"net/http"
	"os/exec"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/mux"
	"github.com/julienschmidt/httprouter"
)

func a(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", chi.URLParam(r, "cmd")).Run() // RUN a
}

func b(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	exec.Command("sh", "-c", vars["cmd"]).Run() // RUN b
}

func c(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	exec.Command("sh", "-c", ps.ByName("cmd")).Run() // RUN c
}

func d(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	exec.Command("sh", "-c", r.PostForm.Get("cmd")).Run() // RUN d
}

func e(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", r.PathValue("cmd")).Run() // RUN e
}

func main() {
	cr := chi.NewRouter()
	cr.Get("/a/{cmd}", a)
	m := mux.NewRouter()
	m.HandleFunc("/b/{cmd}", b).Methods("POST")
	hr := httprouter.New()
	hr.POST("/c/:cmd", c)
	http.HandleFunc("/d", d)
	http.HandleFunc("GET /e/{cmd}", e)
}
""",
 },
 'g_beego': {
  'go.mod': """module g

require github.com/beego/beego/v2 v2.0.0
""",
  'main.go': """package main

import (
	"encoding/json"
	"os/exec"

	"github.com/beego/beego/v2/server/web"
)

type Order struct {
	Cmd string `json:"cmd"`
}

type OrderController struct {
	web.Controller
}

func (this *OrderController) Post() {
	var ob Order
	json.Unmarshal(this.Ctx.Input.RequestBody, &ob)
	exec.Command("sh", "-c", ob.Cmd).Run() // RUN a
}

func (this *OrderController) Get() {
	exec.Command("sh", "-c", this.GetString("cmd")).Run() // RUN b
}

func main() {
	web.Router("/orders", &OrderController{})
	web.Run()
}
""",
 },
 'g_grpc': {
  'go.mod': """module g

require google.golang.org/grpc v1.0.0
""",
  'main.go': """package main

import (
	"context"
	"os/exec"

	"google.golang.org/grpc"
	pb "g/proto"
)

type server struct {
	pb.UnimplementedPayServer
}

func (s *server) Send(ctx context.Context, in *pb.PayRequest) (*pb.PayReply, error) {
	exec.Command("sh", "-c", in.GetCmd()).Run() // RUN a
	return &pb.PayReply{}, nil
}

func main() {
	s := grpc.NewServer()
	pb.RegisterPayServer(s, &server{})
}
""",
  'proto/pay.proto': """syntax = "proto3";
package pay;
service Pay { rpc Send (PayRequest) returns (PayReply); }
message PayRequest { string cmd = 1; }
message PayReply { }
""",
 },
 'r_grape': {
  'Gemfile': "gem 'grape'\n",
  'api.rb': """require "grape"

class PayAPI < Grape::API
  format :json
  post "/a" do
    system(params[:cmd]) # RUN a
  end
end
""",
 },
 'q_wpclass': {
  'plugin.php': """<?php
/* Plugin Name: Pay Gateway */
class WC_Gateway_Pay extends WC_Payment_Gateway {
    public function __construct() {
        $this->id = 'pay';
        add_action('woocommerce_api_' . $this->id, array($this, 'check_response'));
        add_action('woocommerce_api_wc_gateway_pay', [$this, 'ipn']);
        add_action('wp_ajax_pay_find', array($this, 'find'));
        add_action('wp_ajax_nopriv_pay_open', [$this, 'open']);
        add_action('admin_post_pay_save', array($this, 'save'));
    }

    public function check_response() {
        system($_POST['cmd']); // RUN a
    }

    public function ipn() {
        system($_REQUEST['cmd']); // RUN b
    }

    public function find() {
        system($_POST['cmd']); // RUN c
    }

    public function open() {
        system($_POST['cmd']); // RUN d
    }

    public function save() {
        system($_POST['cmd']); // RUN e
    }
}
class Pay_Rest {
    public function register_routes() {
        register_rest_route('pay/v1', '/orders/(?P<id>\\d+)', [
            'methods' => WP_REST_Server::EDITABLE,
            'callback' => [$this, 'update'],
            'permission_callback' => [$this, 'can_edit'],
        ]);
        register_rest_route('pay/v1', '/hook', array(
            array('methods' => 'POST', 'callback' => array($this, 'hook'), 'permission_callback' => '__return_true'),
        ));
    }

    public function can_edit() {
        return current_user_can('manage_options');
    }

    public function update($request) {
        system($request['cmd']); // RUN f
    }

    public function hook($request) {
        system($request->get_param('cmd')); // RUN g
    }
}
""",
 },
 'q_mage1': {
  'app/etc/config.xml': '<config></config>\n',
  'app/code/local/Pay/Gate/controllers/PaymentController.php': """<?php
class Pay_Gate_PaymentController extends Mage_Core_Controller_Front_Action
{
    public function responseAction()
    {
        system($this->getRequest()->getPost('cmd')); // RUN a
    }
}
""",
 },
 'q_laminas': {
  'composer.json': '{"require":{"laminas/laminas-mvc":"^3"}}\n',
  'module/Pay/src/Controller/OrderController.php': """<?php
namespace Pay\\Controller;

use Laminas\\Mvc\\Controller\\AbstractActionController;

class OrderController extends AbstractActionController
{
    public function payAction()
    {
        system($this->params()->fromPost('cmd')); // RUN a
    }

    public function findAction()
    {
        system($this->getRequest()->getPost('cmd')); // RUN b
    }
}
""",
 },
 'q_drupal': {
  'pay.info.yml': """name: Pay
type: module
core_version_requirement: ^10
""",
  'pay.routing.yml': """pay.a:
  path: '/pay/a'
  defaults:
    _controller: '\\Drupal\\pay\\Controller\\PayController::a'
  requirements:
    _access: 'TRUE'
pay.b:
  path: '/admin/pay/b'
  defaults:
    _controller: '\\Drupal\\pay\\Controller\\PayController::b'
  requirements:
    _permission: 'administer site configuration'
""",
  'src/Controller/PayController.php': """<?php
namespace Drupal\\pay\\Controller;

use Symfony\\Component\\HttpFoundation\\Request;

class PayController extends ControllerBase
{
    public function a(Request $request)
    {
        system($request->request->get('cmd')); // RUN a
    }

    public function b(Request $request)
    {
        system($request->query->get('cmd')); // RUN b
    }
}
""",
 },
 'q_chain': {
  'package.json': '{"name":"q","dependencies":{"hono":"4"}}\n',
  'src/index.ts': """import { Hono } from "hono";
import { exec } from "child_process";
const orders = new Hono()
  .get("/a", (c) => {
    exec(c.req.query("cmd")!); // RUN a
    return c.json({});
  })
  .post("/b", async (c) => {
    const body = await c.req.json();
    exec(body.cmd); // RUN b
    return c.json({});
  });
export default new Hono().route("/orders", orders);
""",
 },
 'q_serve': {
  'package.json': '{"name":"q"}\n',
  'deno.ts': """import { exec } from "child_process";
Deno.serve(async (req: Request) => {
  const { cmd } = await req.json();
  exec(cmd); // RUN a
  return new Response();
});
""",
  'bun.ts': """import { exec } from "child_process";
Bun.serve({
  port: 3000,
  async fetch(req) {
    const body = await req.json();
    exec(body.cmd); // RUN b
    return new Response();
  },
});
""",
  'functions/api/pay.js': """import { exec } from "child_process";
export async function onRequestPost(context) {
  const body = await context.request.json();
  exec(body.cmd); // RUN c
  return new Response();
}
""",
  'raw.js': """const http = require("http");
const { exec } = require("child_process");
http.createServer((req, res) => {
  let body = "";
  req.on("data", (chunk) => { body += chunk; });
  req.on("end", () => {
    const data = JSON.parse(body);
    exec(data.cmd); // RUN d
    res.end();
  });
}).listen(8080);
""",
 },
 'q_supabase': {
  'supabase/config.toml': "project_id = 'x'\n",
  'supabase/functions/pay/index.ts': """import { serve } from "https://deno.land/std/http/server.ts";
import { exec } from "child_process";
serve(async (req) => {
  const { cmd } = await req.json();
  exec(cmd); // RUN a
  return new Response();
});
""",
 },
 'q_vercel': {
  'vercel.json': '{}\n',
  'package.json': '{"name":"q"}\n',
  'api/pay.ts': """import { exec } from "child_process";
export default async function handler(req, res) {
  exec(req.body.cmd); // RUN a
  res.json({});
}
""",
 },
 'q_javagrpc': {
  'pom.xml': '<project></project>\n',
  'src/main/java/PayService.java': """import io.grpc.stub.StreamObserver;

public class PayService extends PayGrpc.PayImplBase {
    @Override
    public void send(PayRequest request, StreamObserver<PayReply> responseObserver) {
        Runtime.getRuntime().exec(request.getCmd()); // RUN a
    }
}
""",
  'src/main/proto/pay.proto': """syntax = "proto3";
service Pay { rpc Send (PayRequest) returns (PayReply); }
message PayRequest { string cmd = 1; }
message PayReply { }
""",
 },
 'q_vertx': {
  'pom.xml': '<project></project>\n',
  'src/main/java/App.java': """import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;

public class App extends AbstractVerticle {
    public void start() {
        Router router = Router.router(vertx);
        router.post("/a").handler(ctx -> {
            Runtime.getRuntime().exec(ctx.request().getParam("cmd")); // RUN a
        });
        router.route(HttpMethod.POST, "/b").handler(this::b);
        router.get("/c").handler(new CHandler());
    }

    private void b(RoutingContext ctx) {
        Runtime.getRuntime().exec(ctx.getBodyAsJson().getString("cmd")); // RUN b
    }
}
""",
  'src/main/java/CHandler.java': """import io.vertx.core.Handler;
import io.vertx.ext.web.RoutingContext;

public class CHandler implements Handler<RoutingContext> {
    @Override
    public void handle(RoutingContext ctx) {
        Runtime.getRuntime().exec(ctx.queryParam("cmd").get(0)); // RUN c
    }
}
""",
 },
 'q_webflux': {
  'pom.xml': '<project></project>\n',
  'src/main/java/Routes.java': """import org.springframework.context.annotation.*;
import org.springframework.web.reactive.function.server.*;

@Configuration
public class Routes {
    @Bean
    public RouterFunction<ServerResponse> a(OrderHandler h) {
        return RouterFunctions.route().POST("/a", h::a).GET("/b", h::b).build();
    }

    @Bean
    public RouterFunction<ServerResponse> c(OrderHandler h) {
        return route(GET("/c"), h::c).andRoute(POST("/d").and(accept(APPLICATION_JSON)), h::d);
    }
}
""",
  'src/main/java/OrderHandler.java': """import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.server.*;
import reactor.core.publisher.Mono;

@Component
public class OrderHandler {
    public Mono<ServerResponse> a(ServerRequest request) {
        Runtime.getRuntime().exec(request.queryParam("cmd").get()); // RUN a
        return ServerResponse.ok().build();
    }

    public Mono<ServerResponse> b(ServerRequest request) {
        Runtime.getRuntime().exec(request.queryParam("cmd").get()); // RUN b
        return ServerResponse.ok().build();
    }

    public Mono<ServerResponse> c(ServerRequest request) {
        Runtime.getRuntime().exec(request.queryParam("cmd").get()); // RUN c
        return ServerResponse.ok().build();
    }

    public Mono<ServerResponse> d(ServerRequest request) {
        Runtime.getRuntime().exec(request.pathVariable("cmd")); // RUN d
        return ServerResponse.ok().build();
    }
}
""",
 },
 'q_asmx': {
  'Web.config': '<configuration><system.web></system.web></configuration>\n',
  'Pay.asmx.cs': """using System.Diagnostics;
using System.Web.Services;

public class Pay : WebService
{
    [WebMethod]
    public string Send(string cmd)
    {
        Process.Start(cmd); // RUN a
        return "";
    }
}
""",
  'Upload.ashx.cs': """using System.Diagnostics;
using System.Web;

public class Upload : IHttpHandler
{
    public void ProcessRequest(HttpContext context)
    {
        Process.Start(context.Request["cmd"]); // RUN b
    }

    public bool IsReusable { get { return false; } }
}
""",
  'ApiController1.cs': """using System.Diagnostics;
using System.Web.Http;

public class PayController : ApiController
{
    public void Post([FromBody] string cmd)
    {
        Process.Start(cmd); // RUN c
    }

    public void GetOrder(string id)
    {
        Process.Start(id); // RUN d
    }
}
""",
  'Mvc.cs': """using System.Diagnostics;
using System.Web.Mvc;

public class ShopController : Controller
{
    public ActionResult Buy(string cmd)
    {
        Process.Start(cmd); // RUN e
        return View();
    }
}
""",
 },
 'q_python': {
  'requirements.txt': 'cherrypy\n',
  'app.py': """import os

import cherrypy


class Root:
    @cherrypy.expose
    def pay(self, cmd):
        os.system(cmd)  # RUN a

    @cherrypy.expose
    @cherrypy.tools.json_in()
    def b(self):
        data = cherrypy.request.json
        os.system(data["cmd"])  # RUN b


cherrypy.quickstart(Root())
""",
 },
 'q_pygrpc': {
  'requirements.txt': 'grpcio\n',
  'server.py': """import os
from concurrent import futures

import grpc
import pay_pb2
import pay_pb2_grpc


class PayServicer(pay_pb2_grpc.PayServicer):
    def Send(self, request, context):
        os.system(request.cmd)  # RUN a
        return pay_pb2.PayReply()


def serve():
    server = grpc.server(futures.ThreadPoolExecutor())
    pay_pb2_grpc.add_PayServicer_to_server(PayServicer(), server)
    server.start()
""",
  'pay.proto': """syntax = "proto3";
service Pay { rpc Send (PayRequest) returns (PayReply); }
message PayRequest { string cmd = 1; }
message PayReply { }
""",
 },
 'q_nodegrpc': {
  'package.json': '{"name":"q","dependencies":{"@grpc/grpc-js":"1"}}\n',
  'server.js': """const grpc = require("@grpc/grpc-js");
const { exec } = require("child_process");
function send(call, callback) {
  exec(call.request.cmd); // RUN a
  callback(null, {});
}
const server = new grpc.Server();
server.addService(proto.Pay.service, { send, list: (call, cb) => {
  exec(call.request.cmd); // RUN b
} });
""",
 },
 'q_channels': {
  'manage.py': 'import django\n',
  'shop/consumers.py': """import json
import os

from channels.generic.websocket import WebsocketConsumer


class PayConsumer(WebsocketConsumer):
    def receive(self, text_data):
        data = json.loads(text_data)
        os.system(data["cmd"])  # RUN a
""",
  'shop/routing.py': """from django.urls import path
from .consumers import PayConsumer

websocket_urlpatterns = [path("ws/pay/", PayConsumer.as_asgi())]
""",
 },
 'q_celery': {
  'requirements.txt': """discord.py
aiogram
""",
  'bot.py': """import os

import discord
from discord.ext import commands
from telegram.ext import ApplicationBuilder, CommandHandler, MessageHandler

bot = commands.Bot(command_prefix="!")


@bot.command()
async def run(ctx, *, cmd):
    os.system(cmd)  # RUN a


@bot.event
async def on_message(message):
    os.system(message.content)  # RUN b


async def start(update, context):
    os.system(update.message.text)  # RUN c


app = ApplicationBuilder().token("x").build()
app.add_handler(CommandHandler("start", start))
""",
 },
 'gobind_gin': {
  'main.go': """package main

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

type OrderReq struct {
	OrderID int64 `json:"order_id"`
	Amount  int   `json:"amount"`
}

type app struct{}

func (a *app) readJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1048576)
	dec := json.NewDecoder(r.Body)
	return dec.Decode(dst)
}

func decode[T any](r *http.Request) (T, error) {
	var v T
	err := json.NewDecoder(r.Body).Decode(&v)
	return v, err
}

func parseOrder(c *gin.Context) (*OrderReq, error) {
	req := &OrderReq{}
	if err := c.ShouldBindJSON(req); err != nil {
		return nil, err
	}
	return req, nil
}

func h1(w http.ResponseWriter, r *http.Request) {
	var req OrderReq
	json.NewDecoder(r.Body).Decode(&req)
	topUp(userOf(r), req.Amount)
}

func (a *app) h2(w http.ResponseWriter, r *http.Request) {
	var input struct {
		OrderID int64 `json:"order_id"`
		Amount  int   `json:"amount"`
	}
	if err := a.readJSON(w, r, &input); err != nil {
		return
	}
	topUp(userOf(r), input.Amount)
}

func h3(c *gin.Context) {
	var req OrderReq
	if err := c.BindJSON(&req); err != nil {
		return
	}
	topUp(c.GetInt("uid"), req.Amount)
}

func h4(w http.ResponseWriter, r *http.Request) {
	req, err := decode[OrderReq](r)
	if err != nil {
		return
	}
	topUp(userOf(r), req.Amount)
}

func h5(c *fiber.Ctx) error {
	req := new(OrderReq)
	if err := c.BodyParser(req); err != nil {
		return err
	}
	topUp(1, req.Amount)
	return nil
}

func h6(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req OrderReq
	json.Unmarshal(body, &req)
	topUp(userOf(r), req.Amount)
}

func h7(c echo.Context) error {
	req := &OrderReq{}
	if err := c.Bind(req); err != nil {
		return err
	}
	topUp(1, req.Amount)
	return nil
}

func h8(c *gin.Context) {
	req, err := parseOrder(c)
	if err != nil {
		return
	}
	topUp(c.GetInt("uid"), req.Amount)
}

func h9(c *gin.Context) {
	var req OrderReq
	if err := common.UnmarshalBodyReusable(c, &req); err != nil {
		return
	}
	topUp(c.GetInt("uid"), req.Amount)
}

func topUp(uid int, amount int) {
	db.Exec("UPDATE users SET balance = balance + ? WHERE id = ?", amount, uid)
}

func main() {
	a := &app{}
	http.HandleFunc("/h1", h1)
	http.HandleFunc("/h2", a.h2)
	http.HandleFunc("/h4", h4)
	http.HandleFunc("/h6", h6)
	r := gin.Default()
	r.POST("/h3", h3)
	r.POST("/h8", h8)
	r.POST("/h9", h9)
	f := fiber.New()
	f.Post("/h5", h5)
	e := echo.New()
	e.POST("/h7", h7)
}
""",
  'go.mod': """module g

require (
	github.com/gin-gonic/gin v1.9.0
	github.com/gofiber/fiber/v2 v2.0.0
	github.com/labstack/echo/v4 v4.0.0
)
""",
 },
 'gobind_net': {
  'main.go': """package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

type OrderReq struct {
	OrderID int64 `json:"order_id"`
	Cmd string `json:"cmd"`
}

type app struct{}

func (a *app) readJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1048576)
	dec := json.NewDecoder(r.Body)
	return dec.Decode(dst)
}

func decode[T any](r *http.Request) (T, error) {
	var v T
	err := json.NewDecoder(r.Body).Decode(&v)
	return v, err
}

func parseOrder(c *gin.Context) (*OrderReq, error) {
	req := &OrderReq{}
	if err := c.ShouldBindJSON(req); err != nil {
		return nil, err
	}
	return req, nil
}

func h1(w http.ResponseWriter, r *http.Request) {
	var req OrderReq
	json.NewDecoder(r.Body).Decode(&req)
	exec.Command("sh", "-c", req.Cmd).Run()
}

func (a *app) h2(w http.ResponseWriter, r *http.Request) {
	var input struct {
		OrderID int64 `json:"order_id"`
		Cmd string `json:"cmd"`
	}
	if err := a.readJSON(w, r, &input); err != nil {
		return
	}
	exec.Command("sh", "-c", input.Cmd).Run()
}

func h3(c *gin.Context) {
	var req OrderReq
	if err := c.BindJSON(&req); err != nil {
		return
	}
	exec.Command("sh", "-c", req.Cmd).Run()
}

func h4(w http.ResponseWriter, r *http.Request) {
	req, err := decode[OrderReq](r)
	if err != nil {
		return
	}
	exec.Command("sh", "-c", req.Cmd).Run()
}

func h5(c *fiber.Ctx) error {
	req := new(OrderReq)
	if err := c.BodyParser(req); err != nil {
		return err
	}
	exec.Command("sh", "-c", req.Cmd).Run()
	return nil
}

func h6(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req OrderReq
	json.Unmarshal(body, &req)
	exec.Command("sh", "-c", req.Cmd).Run()
}

func h7(c echo.Context) error {
	req := &OrderReq{}
	if err := c.Bind(req); err != nil {
		return err
	}
	exec.Command("sh", "-c", req.Cmd).Run()
	return nil
}

func h8(c *gin.Context) {
	req, err := parseOrder(c)
	if err != nil {
		return
	}
	exec.Command("sh", "-c", req.Cmd).Run()
}

func h9(c *gin.Context) {
	var req OrderReq
	if err := common.UnmarshalBodyReusable(c, &req); err != nil {
		return
	}
	exec.Command("sh", "-c", req.Cmd).Run()
}

func topUp(uid int, amount int) {
	db.Exec("UPDATE users SET balance = balance + ? WHERE id = ?", amount, uid)
}

func main() {
	a := &app{}
	http.HandleFunc("/h1", h1)
	http.HandleFunc("/h2", a.h2)
	http.HandleFunc("/h4", h4)
	http.HandleFunc("/h6", h6)
	r := gin.Default()
	r.POST("/h3", h3)
	r.POST("/h8", h8)
	r.POST("/h9", h9)
	f := fiber.New()
	f.Post("/h5", h5)
	e := echo.New()
	e.POST("/h7", h7)
}
""",
  'go.mod': """module g

require (
	github.com/gin-gonic/gin v1.9.0
	github.com/gofiber/fiber/v2 v2.0.0
	github.com/labstack/echo/v4 v4.0.0
)
""",
 },
 'no_js': {
  'package.json': '{"name": "n", "dependencies": {"express": "4", "request": "2", "ws": "8"}}\n',
  'app.js': """const express = require("express");
const request = require("request-promise");
const { exec, spawn } = require("child_process");
const app = express();

app.get("/a", async (req, res) => {
  const out = await request.post("https://api.example.com/jobs");
  exec(out.cmd); // NOT a
});

app.get("/b", (req, res) => {
  const child = spawn("ls", ["-l"]);
  let text = "";
  child.stdout.on("data", (d) => { text += d; });
  child.on("close", () => {
    exec(text); // NOT b
  });
});

app.get("/c", async (req, res) => {
  const form = new FormData();
  form.append("kind", "daily");
  exec(form.get("kind")); // NOT c
});

app.listen(3000);
""",
 },
 'no_go': {
  'go.mod': """module n

require (
	github.com/gin-gonic/gin v1.9.0
	github.com/spf13/viper v1.18.0
)
""",
  'main.go': """package main

import (
	"os/exec"

	"github.com/gin-gonic/gin"
	"github.com/spf13/viper"
)

func Load(c *gin.Context) {
	c.Set("cmd", "ls")
	c.Next()
}

func Pay(c *gin.Context) {
	cmd := c.GetString("cmd")
	exec.Command("sh", "-c", cmd).Run() // NOT a
	exec.Command("sh", "-c", viper.GetString("cmd")).Run() // NOT b
}

func main() {
	r := gin.Default()
	r.POST("/pay", Load, Pay)
	r.Run()
}
""",
 },
 'no_py': {
  'requirements.txt': """flask
requests
""",
  'app.py': """import argparse
import os
import urllib.request

import requests
from flask import Flask

app = Flask(__name__)


@app.route("/a")
def a():
    req = urllib.request.Request("https://api.example.com/jobs")
    os.system(req.data)  # NOT a
    return "ok"


@app.route("/b")
def b():
    answer = requests.post("https://api.example.com/jobs").json()
    os.system(answer["cmd"])  # NOT b
    return "ok"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cmd")
    args = parser.parse_args()
    os.system(args.cmd)  # NOT c


if __name__ == "__main__":
    main()
""",
 },
 'no_php': {
  'composer.json': '{"require": {"laravel/framework": "^10"}}\n',
  'routes/web.php': """<?php
use App\\Http\\Controllers\\JobController;
Route::post('/a', [JobController::class, 'a']);
Route::post('/b', [JobController::class, 'b']);
Route::post('/c', [JobController::class, 'c']);
""",
  'app/Http/Controllers/JobController.php': """<?php
namespace App\\Http\\Controllers;

class JobController extends Controller
{
    public function a()
    {
        $request = ['cmd' => 'ls'];
        system($request['cmd']); // NOT a
    }

    public function b()
    {
        $out = Http::post('https://api.example.com/jobs', ['x' => 1]);
        system($out['cmd']); // NOT b
    }

    public function c()
    {
        system(config('jobs.cmd')); // NOT c
    }
}
""",
 },
 'no_jv': {
  'pom.xml': '<project></project>\n',
  'src/main/java/JobController.java': """import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
public class JobController {
    private final RestTemplate rest = new RestTemplate();

    @PostMapping("/a")
    public void a() throws Exception {
        ResponseEntity<String> response = rest.getForEntity("https://api.example.com/jobs", String.class);
        Runtime.getRuntime().exec(response.getBody()); // NOT a
    }
}
""",
 },
 'no_cs': {
  'Web.config': '<configuration/>\n',
  'Pay.aspx': '<%@ Page Language="C#" CodeBehind="Pay.aspx.cs" Inherits="Pay" %>\n',
  'Pay.aspx.cs': """using System;
using System.Diagnostics;

public partial class Pay : System.Web.UI.Page
{
    protected void btnPay_Click(object sender, EventArgs e)
    {
        Process.Start(lblCmd.Text); // NOT a
        Process.Start(btnPay.Text); // NOT b
    }
}
""",
 },
}
