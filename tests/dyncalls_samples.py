"""dyncalls_test 의 표본. 줄 끝 표시: 그 줄에서 "부를 것을 이름으로 고른다" 가 나와야 한다. 표시는 무엇에서 고르는가이다
  client 우리 열쇠로 연결한 바깥 서비스 · 지갑 · store 데이터베이스의 표 · system 서버의 파일 · 명령 · 전역 이름 · own 우리 클래스의 메서드 · node 체인 노드의 명령 · reflect 타입 · 메서드 · 모듈을 이름으로 찾는다 (C# · Go)
표시가 없는 줄에서 나오면 틀린 것이다. 표본은 이 시험을 위해 지어낸 것이다"""

_HEAD = """const express = require('express');
const _ = require('lodash');
const Stripe = require('stripe');
const stripe = new Stripe(process.env.STRIPE_KEY);
const app = express();
app.use(express.json());
"""
SRC = {
    "pay_js": {
        "package.json": '{"name":"a","dependencies":{"express":"4","stripe":"14","lodash":"4","validator":"13","axios":"1","winston":"3"}}',
        "src/app.js": _HEAD + """const validator = require('validator');
const axios = require('axios');
const winston = require('winston');
const logger = winston.createLogger({ level: 'info' });
const more = require('./handlers');
const ALLOWED = ['products.list', 'prices.list'];
const READS = new Set(['list', 'retrieve']);
app.post('/a1', async (req, res) => {
  const { method, args } = req.body;
  const fn = _.get(stripe, method);
  res.json(await fn.apply(stripe, args)); //= client
});
app.post('/a2', async (req, res) => {
  const out = await stripe[req.body.resource][req.body.action](...req.body.args); //= client
  res.json(out);
});
app.post('/a3', async (req, res) => {
  const name = req.body.method;
  const target = stripe.customers;
  const r = await target[name](req.body.id); //= client
  res.json(r);
});
app.post('/a4', async (req, res) => {
  const [resource, action] = req.body.method.split('.');
  const fn = stripe[resource][action];
  if (typeof fn !== 'function') return res.status(400).end();
  res.json(await fn.apply(stripe[resource], req.body.args)); //= client
});
app.post('/a5', async (req, res) => {
  res.json(await _.get(stripe, req.body.path).call(stripe, req.body.id)); //= client
});
app.get('/a6/:resource', async (req, res) => {
  const rows = await stripe[req.params.resource].list({ limit: 100 }); //= client
  res.json(rows);
});
app.post('/b1', async (req, res) => {
  const { method, args } = req.body;
  if (!ALLOWED.includes(method)) return res.status(400).end();
  res.json(await _.get(stripe, method).apply(stripe, args));
});
app.post('/b2', async (req, res) => {
  const action = req.body.action;
  if (!READS.has(action)) {
    return res.status(400).end();
  }
  res.json(await stripe.customers[action](req.body.id));
});
const handlers = { list: (a) => a, show: (a) => a };
app.post('/b3', async (req, res) => {
  res.json(await handlers[req.body.action](req.body));
});
app.post('/b4', async (req, res) => {
  const act = more[req.body.action];
  if (!act) return res.status(404).end();
  res.json(await act(req.body));
});
app.post('/b5', async (req, res) => {
  const METHODS = { list: 'list', show: 'retrieve' };
  const name = METHODS[req.body.action];
  res.json(await stripe.customers[name](req.body.id));
});
app.post('/b6', async (req, res) => {
  logger[req.body.level](req.body.message);
  console[req.body.level](req.body.message);
  res.json({ ok: validator[req.body.rule](String(req.body.value)) });
});
app.all('/b7', async (req, res) => {
  const out = await axios[req.method.toLowerCase()](process.env.UPSTREAM + '/items', req.body);
  res.json(out.data);
});
app.post('/b8', async (req, res) => {
  const steps = [req.body.a, req.body.b].map((x) => () => x);
  for (let i = 0; i < steps.length; i++) steps[i](req.body);
  res.json(await stripe.customers.retrieve(req.body.id));
});
app.listen(3000);
""",
        "src/handlers.js": """exports.pay = async (body) => body;
exports.cancel = async (body) => body;
""",
    },
    # 부르는 곳과 고르는 곳이 다른 파일에 있다 · 만들어 둔 것을 가져다 쓴다
    "pay_ts": {
        "package.json": '{"name":"b","dependencies":{"express":"4","stripe":"14","lodash.get":"4"}}',
        "tsconfig.json": '{"compilerOptions":{"module":"NodeNext"}}',
        "src/lib/stripe.ts": """import Stripe from 'stripe';
export const stripe = new Stripe(process.env.STRIPE_KEY!, { apiVersion: '2023-10-16' });
""",
        "src/proxy.ts": """import lodashGet from 'lodash.get';
import Stripe from 'stripe';
export const stripeProxy = async ({ stripeArgs, stripeMethod, stripeSecretKey }: any) => {
  const stripe = new Stripe(stripeSecretKey, { apiVersion: '2022-08-01' });
  if (typeof stripeMethod === 'string') {
    const top = stripeMethod.split('.')[0] as keyof Stripe;
    const contextToBind = stripe[top];
    const found = lodashGet(stripe, stripeMethod).bind(contextToBind);
    if (typeof found === 'function') {
      const data = await found(...stripeArgs); //= client
      return { data, status: 200 };
    }
  }
  throw new Error('You must provide a Stripe method to call.');
};
""",
        "src/server.ts": """import express from 'express';
import { stripe } from './lib/stripe';
import { stripeProxy } from './proxy';
const app = express();
app.use(express.json());
app.post('/stripe/rest', async (req, res) => {
  const out = await stripeProxy({ stripeArgs: req.body.stripeArgs, stripeMethod: req.body.stripeMethod, stripeSecretKey: process.env.STRIPE_KEY });
  res.status(out.status).json(out);
});
app.post('/cast', async (req, res) => {
  const { resource, action, args } = req.body;
  const out = await (stripe as any)[resource][action]?.(...args); //= client
  res.json(out);
});
app.post('/typed', async (req, res) => {
  const name = req.body.name as keyof Stripe;
  res.json(await stripe[name]!(req.body.id)); //= client
});
app.listen(3000);
""",
    },
    "nest": {
        "package.json": '{"name":"c","dependencies":{"@nestjs/common":"10","@nestjs/core":"10","stripe":"14","@prisma/client":"5"}}',
        "src/pay.controller.ts": """import { Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import Stripe from 'stripe';
import { PrismaService } from './prisma.service';
import { ReportService } from './report.service';
@Controller('pay')
export class PayController {
  constructor(private readonly stripe: Stripe, private readonly prisma: PrismaService, private readonly reports: ReportService) {}
  @Post('call')
  async call(@Body() dto: any) {
    return this.stripe[dto.resource][dto.action](dto.args); //= client
  }
  @Get('rows/:table')
  async rows(@Param('table') table: string) {
    return this.prisma[table].findMany(); //= store
  }
  @Post('report')
  async report(@Query('kind') kind: string, @Body() dto: any) {
    return this.reports[kind](dto); //= own
  }
  @Post('do/:action')
  async act(@Param('action') action: string, @Body() dto: any) {
    return this[action](dto); //= own
  }
  async wipeAll(dto: any) { return dto; }
}
""",
        "src/prisma.service.ts": """import { Injectable } from '@nestjs/common';
import { PrismaClient } from '@prisma/client';
@Injectable()
export class PrismaService extends PrismaClient {}
""",
        "src/report.service.ts": """import { Injectable } from '@nestjs/common';
@Injectable()
export class ReportService {
  async daily(dto: any) { return dto; }
  async exportAll(dto: any) { return dto; }
}
""",
    },
    "chain": {
        "package.json": '{"name":"d","dependencies":{"express":"4","ethers":"6","web3":"4"}}',
        "src/app.js": """const express = require('express');
const { ethers } = require('ethers');
const Web3 = require('web3');
const provider = new ethers.JsonRpcProvider(process.env.RPC_URL);
const wallet = new ethers.Wallet(process.env.PRIVATE_KEY, provider);
const contract = new ethers.Contract(process.env.ADDR, require('./abi.json'), wallet);
const web3 = new Web3(process.env.RPC_URL);
const vault = new web3.eth.Contract(require('./abi.json'), process.env.VAULT);
const READ = new Set(['eth_call', 'eth_getBalance', 'eth_blockNumber']);
const app = express();
app.use(express.json());
app.post('/tx', async (req, res) => {
  const tx = await contract[req.body.fn](...req.body.args); //= client
  res.json({ hash: tx.hash });
});
app.post('/vault', async (req, res) => {
  const { fn, args } = req.body;
  const out = await vault.methods[fn](...args).send({ from: process.env.FROM }); //= client
  res.json(out);
});
app.post('/rpc', async (req, res) => {
  const { method, params } = req.body;
  res.json(await provider.send(method, params)); //= node
});
app.post('/rpc2', (req, res) => {
  web3.currentProvider.sendAsync({ jsonrpc: '2.0', id: 1, method: req.body.method, params: req.body.params }, (e, r) => res.json(r)); //= node
});
app.post('/rpc3', async (req, res) => {
  const { method, params } = req.body;
  if (!READ.has(method)) return res.status(403).end();
  res.json(await provider.send(method, params));
});
app.post('/rpc4', async (req, res) => {
  res.json(await provider.send('eth_call', [req.body.tx, 'latest']));
});
app.post('/rpc5', async (req, res) => {
  res.json(await web3.currentProvider.request({ method: 'eth_getBalance', params: [req.body.address, 'latest'] }));
});
app.post('/balance', async (req, res) => {
  res.json((await contract.balanceOf(req.body.address)).toString());
});
app.listen(3000);
""",
        "src/abi.json": "[]",
    },
    "stores": {
        "package.json": '{"name":"e","dependencies":{"express":"4","@prisma/client":"5","mongoose":"8"}}',
        "src/db.js": """const { PrismaClient } = require('@prisma/client');
module.exports = new PrismaClient();
""",
        "src/app.js": """const express = require('express');
const fs = require('fs');
const mongoose = require('mongoose');
const prisma = require('./db');
const TABLES = ['product', 'category'];
const app = express();
app.use(express.json());
app.get('/admin/:model', async (req, res) => {
  const rows = await prisma[req.params.model].findMany(); //= store
  res.json(rows);
});
app.get('/m/:name', async (req, res) => {
  const rows = await mongoose.models[req.params.name].find({}); //= store
  res.json(rows);
});
app.get('/safe/:model', async (req, res) => {
  const { model } = req.params;
  if (!TABLES.includes(model)) return res.sendStatus(404);
  res.json(await prisma[model].findMany());
});
app.post('/fs', (req, res) => {
  fs[req.body.op](req.body.path, (e, r) => res.json(r)); //= system
});
app.post('/world', (req, res) => {
  res.json(global[req.body.fn](req.body.arg)); //= system
});
const cache = {};
app.get('/c/:k', (req, res) => {
  res.json(cache[req.params.k].map((x) => x.id));
});
app.listen(3000);
""",
    },
    "py": {
        "requirements.txt": "flask==3.0\nstripe==7.0\nweb3==6.0\npymongo==4.6\n",
        "app.py": """import os
import stripe
from flask import Flask, abort, jsonify, request
from pymongo import MongoClient
from web3 import Web3

stripe.api_key = os.environ["STRIPE_KEY"]
app = Flask(__name__)
w3 = Web3(Web3.HTTPProvider(os.environ["RPC"]))
contract = w3.eth.contract(address=os.environ["ADDR"], abi=[])
db = MongoClient(os.environ["MONGO"]).shop
READS = {"eth_call", "eth_getBalance"}


def daily(x):
    return x


JOBS = {"daily": daily}


@app.post("/a")
def a():
    found = getattr(stripe, request.json["resource"])
    return jsonify(getattr(found, request.json["action"])(**request.json["args"]))  #= client


@app.post("/b")
def b():
    name = request.json["fn"]
    tx = contract.functions[name](*request.json["args"]).transact()  #= client
    return jsonify(tx.hex())


@app.post("/c")
def c():
    return jsonify(globals()[request.json["fn"]](request.json["x"]))  #= system


@app.post("/d")
def d():
    return jsonify(w3.provider.make_request(request.json["method"], request.json["params"]))  #= node


@app.get("/e/<name>")
def e(name):
    return jsonify(list(db[name].find({}, {"_id": 0})))  #= store


@app.post("/ok1")
def ok1():
    return jsonify(JOBS[request.json["job"]](request.json["x"]))


@app.post("/ok2")
def ok2():
    method = request.json["method"]
    if method not in READS:
        abort(403)
    return jsonify(w3.provider.make_request(method, request.json["params"]))
""",
    },
    "php": {
        "composer.json": '{"require":{"stripe/stripe-php":"^13"}}',
        "pay.php": """<?php
require 'vendor/autoload.php';
$stripe = new \\Stripe\\StripeClient(getenv('STRIPE_KEY'));
$action = $_POST['action'];
$out = $stripe->customers->$action($_POST['id']); //= client
echo json_encode($out);
""",
        "safe.php": """<?php
require 'vendor/autoload.php';
$stripe = new \\Stripe\\StripeClient(getenv('STRIPE_KEY'));
$action = $_POST['action'];
if (!in_array($action, ['retrieve', 'all'], true)) {
    http_response_code(400);
    exit;
}
$out = $stripe->customers->$action($_POST['id']);
echo json_encode($out);
""",
        "page.php": """<?php
class Page {
    function run() {
        $m = $_GET['do'];
        $this->$m(); //= own
    }
    function wipe() { return 1; }
}
(new Page)->run();
""",
    },
    "dotnet": {
        "app.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>',
        "Controllers/RunController.cs": """using System;
using System.Reflection;
using Microsoft.AspNetCore.Mvc;
namespace A.Controllers;
[ApiController]
[Route("run")]
public class RunController : ControllerBase
{
    private readonly ReportService _reports;
    public RunController(ReportService reports) { _reports = reports; }
    [HttpPost("type")]
    public IActionResult MakeIt([FromQuery] string name)
    {
        var t = Type.GetType(name); //= reflect
        return Ok(Activator.CreateInstance(t));
    }
    [HttpPost("method")]
    public IActionResult Call([FromQuery] string action)
    {
        var m = _reports.GetType().GetMethod(action); //= reflect
        return Ok(m.Invoke(_reports, null));
    }
    [HttpPost("load")]
    public IActionResult Plug([FromForm] string path)
    {
        var a = Assembly.LoadFrom(path); //= reflect
        return Ok(a.FullName);
    }
    [HttpGet("fixed")]
    public IActionResult Fixed()
    {
        var t = Type.GetType("A.ReportService");
        return Ok(t.GetMethod("Daily").Invoke(_reports, null));
    }
    [HttpPost("safe")]
    public IActionResult Safe([FromQuery] string action)
    {
        var name = action switch { "daily" => "Daily", "weekly" => "Weekly", _ => null };
        if (name == null) return BadRequest();
        return Ok(typeof(ReportService).GetMethod(name).Invoke(_reports, null));
    }
}
""",
        "Services/ReportService.cs": """namespace A;
public class ReportService
{
    public string Daily() { return "d"; }
    public string Weekly() { return "w"; }
    public string Wipe() { return "x"; }
}
""",
    },
    "goreflect": {
        "go.mod": "module y\ngo 1.21\n",
        "main.go": """package main

import (
	"net/http"
	"plugin"
	"reflect"
)

type Jobs struct{}

func (Jobs) Daily() string { return "d" }
func (Jobs) Wipe() string  { return "w" }

func run(w http.ResponseWriter, r *http.Request) {
	m := reflect.ValueOf(Jobs{}).MethodByName(r.FormValue("job")) //= reflect
	out := m.Call(nil)
	w.Write([]byte(out[0].String()))
}

func load(w http.ResponseWriter, r *http.Request) {
	p, err := plugin.Open(r.FormValue("file")) //= reflect
	if err != nil || p == nil {
		http.Error(w, "bad", 400)
	}
}

func daily(w http.ResponseWriter, r *http.Request) {
	reflect.ValueOf(Jobs{}).MethodByName("Daily").Call(nil)
}

func main() {
	http.HandleFunc("/run", run)
	http.HandleFunc("/load", load)
	http.HandleFunc("/daily", daily)
	http.ListenAndServe(":8080", nil)
}
""",
    },
    "go": {
        "go.mod": "module x\ngo 1.21\nrequire github.com/ethereum/go-ethereum v1.13.0\n",
        "main.go": """package main

import (
	"encoding/json"
	"net/http"

	"github.com/ethereum/go-ethereum/rpc"
)

var node *rpc.Client

type call struct {
	Method string        `json:"method"`
	Params []interface{} `json:"params"`
}

func relay(w http.ResponseWriter, r *http.Request) {
	var q call
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		http.Error(w, "bad", 400)
		return
	}
	var out json.RawMessage
	if err := node.CallContext(r.Context(), &out, q.Method, q.Params...); err != nil { //= node
		http.Error(w, "bad", 502)
		return
	}
	w.Write(out)
}

func height(w http.ResponseWriter, r *http.Request) {
	var out string
	node.CallContext(r.Context(), &out, "eth_blockNumber")
	w.Write([]byte(out))
}

func main() {
	http.HandleFunc("/rpc", relay)
	http.HandleFunc("/height", height)
	http.ListenAndServe(":8080", nil)
}
""",
    },
}
