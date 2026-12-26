"""주소에 조회 값만 더하는 표본. NOT 은 호스트가 정해져 있어 다른 서버로 보낼 수 없는 자리, RUN 은 보낸 쪽이 호스트를 정하는 자리"""

SRC = {
    'q_js': {
        'package.json': """{"dependencies":{"express":"4","axios":"1"}}
""",
        'a.js': """const express = require('express');
const axios = require('axios');
const app = express();
const BASE = 'https://api.example.com/v1';
app.get('/a', async (req, res) => {
  const u = new URL(BASE + '/items');
  u.searchParams.append('q', req.query.q);
  const r = await fetch(u.toString()); // NOT append
  res.json(await r.json());
});
app.get('/b', async (req, res) => {
  const u = new URL(`${BASE}/items`);
  Object.entries(req.query).forEach(([key, value]) => {
    if (value !== undefined) u.searchParams.set(key, String(value));
  });
  const r = await fetch(u); // NOT each
  res.json(await r.json());
});
app.get('/c', async (req, res) => {
  const u = new URL(BASE);
  u.search = req.query.q;
  const r = await fetch(u); // NOT search
  res.json(await r.json());
});
app.get('/d', async (req, res) => {
  const u = new URL(BASE);
  u.host = req.query.h;
  const r = await fetch(u); // RUN host
  res.json(await r.json());
});
app.get('/e', async (req, res) => {
  const u = new URL(BASE);
  u.hostname = req.query.h;
  const r = await fetch(u.href); // RUN hostname
  res.json(await r.json());
});
app.get('/f', async (req, res) => {
  const p = new URLSearchParams();
  p.append('q', req.query.q);
  const r = await fetch(BASE + '/items?' + p); // NOT params
  res.json(await r.json());
});
app.get('/g', async (req, res) => {
  const p = new URLSearchParams(req.query);
  const r = await fetch(`${BASE}/items?${p.toString()}`); // NOT all
  res.json(await r.json());
});
app.get('/h', async (req, res) => {
  const u = new URL(req.query.u);
  u.searchParams.append('lang', 'ko');
  const r = await fetch(u); // RUN whole
  res.json(await r.json());
});
app.get('/i', async (req, res) => {
  const r = await axios.get(BASE + '/items', { params: { q: req.query.q } }); // NOT axios
  res.json(r.data);
});
app.get('/j', async (req, res) => {
  const u = new URL('/v1/items', req.query.base);
  u.searchParams.set('q', req.query.q);
  const r = await fetch(u); // RUN base
  res.json(await r.json());
});
app.get('/k', async (req, res) => {
  const u = new URL(BASE);
  u.href = req.query.u;
  const r = await fetch(u); // RUN href
  res.json(await r.json());
});
app.listen(3000);
""",
        'b.ts': """import express, { Request, Response } from 'express';
const app = express();
const BASE = 'https://api.example.com/v1';
async function list(options: Record<string, unknown> = {}): Promise<unknown> {
  const url = new URL(`${BASE}/items`);
  Object.entries(options).forEach(([key, value]) => {
    if (value !== undefined) {
      if (Array.isArray(value)) {
        value.forEach(v => url.searchParams.append(`${key}[]`, v.toString()));
      } else {
        url.searchParams.append(key, String(value));
      }
    }
  });
  const response = await fetch(url.toString()); // NOT typed
  return response.json();
}
async function load(options: { at: string; q: string }): Promise<unknown> {
  const url = new URL(options.at);
  url.searchParams.append('q', options.q);
  const response = await fetch(url.toString()); // RUN typed2
  return response.json();
}
app.get('/list', async (req: Request, res: Response) => { res.json(await list(req.query)); });
app.get('/load', async (req: Request, res: Response) => { res.json(await load(req.query as any)); });
app.listen(3001);
""",
    },
    'q_py': {
        'requirements.txt': """flask
requests
httpx
yarl
furl
""",
        'app.py': """from urllib.parse import urlencode, urlparse, urlunparse
import httpx
import requests
from flask import Flask, request
from furl import furl
from yarl import URL

app = Flask(__name__)
BASE = "https://api.example.com/v1/items"


@app.get("/a")
def a():
    return requests.get(BASE, params={"q": request.args["q"]}).text  # NOT params


@app.get("/b")
def b():
    u = URL(BASE).with_query({"q": request.args["q"]})
    return requests.get(str(u)).text  # NOT with


@app.get("/c")
def c():
    f = furl(BASE)
    f.args["q"] = request.args["q"]
    return requests.get(f.url).text  # NOT furl


@app.get("/d")
def d():
    parts = list(urlparse(BASE))
    parts[4] = urlencode({"q": request.args["q"]})
    return requests.get(urlunparse(parts)).text  # NOT parts


@app.get("/e")
def e():
    u = URL(request.args["u"]).with_query({"lang": "ko"})
    return requests.get(str(u)).text  # RUN whole


@app.get("/f")
def f():
    u = httpx.URL(BASE).copy_with(params={"q": request.args["q"]})
    return httpx.get(u).text  # NOT copy


@app.get("/g")
def g():
    u = httpx.URL(BASE).copy_with(host=request.args["h"])
    return httpx.get(u).text  # RUN host


@app.get("/h")
def h():
    return requests.get(f"{BASE}?{urlencode({'q': request.args['q']})}").text  # NOT encode


@app.get("/i")
def i():
    u = urlparse(BASE)._replace(query=urlencode({"q": request.args["q"]}))
    return requests.get(u.geturl()).text  # NOT replace


@app.get("/j")
def j():
    u = urlparse(BASE)._replace(netloc=request.args["h"])
    return requests.get(u.geturl()).text  # RUN netloc
""",
    },
    'q_java': {
        'pom.xml': """<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
""",
        'src/main/java/Q.java': """import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;
import okhttp3.*;
import org.apache.http.client.utils.URIBuilder;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.impl.client.*;

@RestController
public class Q {
    private static final String BASE = "https://api.example.com/v1/items";
    private final RestTemplate rest = new RestTemplate();
    private final OkHttpClient ok = new OkHttpClient();

    @GetMapping("/a")
    public String a(@RequestParam String q) {
        String u = UriComponentsBuilder.fromHttpUrl(BASE).queryParam("q", q).toUriString();
        return rest.getForObject(u, String.class); // NOT uri
    }

    @GetMapping("/b")
    public String b(@RequestParam String q) {
        UriComponentsBuilder b = UriComponentsBuilder.fromHttpUrl(BASE);
        b.queryParam("q", q);
        return rest.getForObject(b.toUriString(), String.class); // NOT later
    }

    @GetMapping("/c")
    public String c(@RequestParam String q) throws Exception {
        HttpUrl u = HttpUrl.parse(BASE).newBuilder().addQueryParameter("q", q).build();
        return ok.newCall(new Request.Builder().url(u).build()).execute().body().string(); // NOT ok
    }

    @GetMapping("/d")
    public String d(@RequestParam String h) {
        String u = UriComponentsBuilder.newInstance().scheme("https").host(h).path("/v1/items").toUriString();
        return rest.getForObject(u, String.class); // RUN host
    }

    @GetMapping("/e")
    public String e(@RequestParam String u) {
        String to = UriComponentsBuilder.fromHttpUrl(u).queryParam("lang", "ko").toUriString();
        return rest.getForObject(to, String.class); // RUN whole
    }

    @GetMapping("/f")
    public String f(@RequestParam String q) throws Exception {
        URIBuilder b = new URIBuilder(BASE);
        b.addParameter("q", q);
        return new BasicResponseHandler().handleResponse(HttpClients.createDefault().execute(new HttpGet(b.build()))); // NOT apache
    }

    @GetMapping("/g")
    public String g(@RequestParam String h) throws Exception {
        URIBuilder b = new URIBuilder(BASE);
        b.setHost(h);
        return new BasicResponseHandler().handleResponse(HttpClients.createDefault().execute(new HttpGet(b.build()))); // RUN sethost
    }
}
""",
    },
    'q_go': {
        'go.mod': """module q

go 1.22
""",
        'main.go': """package main

import (
	"io"
	"net/http"
	"net/url"
)

const base = "https://api.example.com/v1/items"

func a(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(base)
	qs := u.Query()
	qs.Set("q", r.URL.Query().Get("q"))
	u.RawQuery = qs.Encode()
	resp, _ := http.Get(u.String()) // NOT raw
	io.Copy(w, resp.Body)
}

func b(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", base, nil) // NOT newreq
	qs := req.URL.Query()
	qs.Add("q", r.URL.Query().Get("q"))
	req.URL.RawQuery = qs.Encode()
	resp, _ := http.DefaultClient.Do(req) // NOT do
	io.Copy(w, resp.Body)
}

func c(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(base)
	u.Host = r.URL.Query().Get("h")
	resp, _ := http.Get(u.String()) // RUN host
	io.Copy(w, resp.Body)
}

func d(w http.ResponseWriter, r *http.Request) {
	v := url.Values{}
	v.Set("q", r.URL.Query().Get("q"))
	resp, _ := http.Get(base + "?" + v.Encode()) // NOT values
	io.Copy(w, resp.Body)
}

func e(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(r.URL.Query().Get("u"))
	qs := u.Query()
	qs.Set("lang", "ko")
	u.RawQuery = qs.Encode()
	resp, _ := http.Get(u.String()) // RUN whole
	io.Copy(w, resp.Body)
}

func main() {
	http.HandleFunc("/a", a)
	http.HandleFunc("/b", b)
	http.HandleFunc("/c", c)
	http.HandleFunc("/d", d)
	http.HandleFunc("/e", e)
	http.ListenAndServe(":8080", nil)
}
""",
    },
    'q_cs': {
        'q.csproj': """<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
""",
        'QController.cs': """using System;
using System.Net.Http;
using System.Threading.Tasks;
using System.Web;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;

[ApiController]
[Route("q")]
public class QController : ControllerBase
{
    private const string Base = "https://api.example.com/v1/items";
    private readonly HttpClient http = new HttpClient();

    [HttpGet("a")]
    public async Task<string> A(string q)
    {
        var b = new UriBuilder(Base);
        var qs = HttpUtility.ParseQueryString(b.Query);
        qs["q"] = q;
        b.Query = qs.ToString();
        return await http.GetStringAsync(b.ToString()); // NOT query
    }

    [HttpGet("b")]
    public async Task<string> B(string q)
    {
        var u = QueryHelpers.AddQueryString(Base, "q", q);
        return await http.GetStringAsync(u); // NOT helper
    }

    [HttpGet("c")]
    public async Task<string> C(string h)
    {
        var b = new UriBuilder(Base);
        b.Host = h;
        return await http.GetStringAsync(b.ToString()); // RUN host
    }

    [HttpGet("d")]
    public async Task<string> D(string u)
    {
        var to = QueryHelpers.AddQueryString(u, "lang", "ko");
        return await http.GetStringAsync(to); // RUN whole
    }
}
""",
    },
    'q_php': {
        'composer.json': """{"require": {"guzzlehttp/guzzle": "7"}}
""",
        'a.php': """<?php
const BASE = 'https://api.example.com/v1/items';
$url = BASE . '?' . http_build_query(['q' => $_GET['q']]);
echo file_get_contents($url); // NOT build
""",
        'b.php': """<?php
use GuzzleHttp\\\\Client;
$client = new Client();
$r = $client->get('https://api.example.com/v1/items', ['query' => ['q' => $_GET['q']]]); // NOT guzzle
echo $r->getBody();
""",
        'd.php': """<?php
use GuzzleHttp\\\\Client;
$client = new Client();
$r = $client->request('GET', $_GET['u'], ['query' => ['lang' => 'ko']]); // RUN request
echo $r->getStatusCode();
""",
        'e.php': """<?php
use GuzzleHttp\\\\Client;
$client = new Client();
$r = $client->request('POST', 'https://api.example.com/v1/items', ['json' => ['q' => $_POST['q']]]); // NOT json
echo $r->getStatusCode();
""",
        'c.php': """<?php
$to = $_GET['u'] . '?' . http_build_query(['lang' => 'ko']);
$ch = curl_init($to); // RUN whole
echo curl_exec($ch);
""",
    },
    'q_rb': {
        'Gemfile': """gem 'rails'
""",
        'config/routes.rb': """Rails.application.routes.draw do
  get '/a', to: 'items#a'
  get '/b', to: 'items#b'
  get '/c', to: 'items#c'
end
""",
        'app/controllers/items_controller.rb': """class ItemsController < ApplicationController
  BASE = 'https://api.example.com/v1/items'

  def a
    uri = URI(BASE)
    uri.query = URI.encode_www_form(q: params[:q])
    render json: Net::HTTP.get(uri) # NOT query
  end

  def b
    uri = URI(BASE)
    uri.host = params[:h]
    render json: Net::HTTP.get(uri) # RUN host
  end

  def c
    uri = URI(params[:u])
    uri.query = URI.encode_www_form(lang: 'ko')
    render json: Net::HTTP.get(uri) # RUN whole
  end
end
""",
    },
    'q_kt': {
        'build.gradle.kts': """
""",
        'src/Q.kt': """import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate
import org.springframework.web.util.UriComponentsBuilder
import okhttp3.*
import okhttp3.HttpUrl.Companion.toHttpUrl

const val BASE = "https://api.example.com/v1/items"

@RestController
class Q(private val rest: RestTemplate) {
    private val ok = OkHttpClient()

    @GetMapping("/a")
    fun a(@RequestParam q: String): String? {
        val u = UriComponentsBuilder.fromHttpUrl(BASE).queryParam("q", q).toUriString()
        return rest.getForObject(u, String::class.java) // NOT uri
    }

    @GetMapping("/b")
    fun b(@RequestParam q: String): String {
        val u = BASE.toHttpUrl().newBuilder().addQueryParameter("q", q).build()
        return ok.newCall(Request.Builder().url(u).build()).execute().body!!.string() // NOT ok
    }

    @GetMapping("/c")
    fun c(@RequestParam h: String): String {
        val u = BASE.toHttpUrl().newBuilder().host(h).build()
        return ok.newCall(Request.Builder().url(u).build()).execute().body!!.string() // RUN host
    }
}
""",
    },
    'q_ts': {
        'package.json': """{"dependencies":{"express":"4","typescript":"5"}}
""",
        'a.ts': """import express, { Request, Response } from 'express';
const app = express();
const BASE = 'https://gitlab.example.com/api/v4';
app.get('/a', async (req: Request, res: Response) => {
  let url: URL;
  if (req.query.project) {
    url = new URL(`${BASE}/projects/issues`);
  } else {
    url = new URL(`${BASE}/issues`);
  }
  Object.entries(req.query).forEach(([key, value]) => {
    url.searchParams.append(key, String(value));
  });
  const r = await fetch(url.toString()); // NOT later
  res.json(await r.json());
});
app.get('/b', async (req: Request, res: Response) => {
  let url: URL;
  url = new URL(String(req.query.u));
  url.searchParams.append('page', '1');
  const r = await fetch(url.toString()); // RUN later
  res.json(await r.json());
});
app.get('/c', async (req: Request, res: Response) => {
  let url = '';
  url = `${BASE}/issues?a=1`;
  url += '&q=' + req.query.q;
  const r = await fetch(url); // NOT blank
  res.json(await r.json());
});
app.get('/d', async (req: Request, res: Response) => {
  let url = '';
  url += String(req.query.u);
  const r = await fetch(url); // RUN blank
  res.json(await r.json());
});
""",
    },
}
