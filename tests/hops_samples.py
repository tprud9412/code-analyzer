"""hops_test 의 표본. 요청을 보내는 줄 끝에 `#= hop`(또는 `//= hop`)이 있으면 그 줄에서 나와야 하고, 없으면 나오지 않아야 한다. `hop?` 는 덜 급한 것(P3).
안쪽 주소를 가리는 함수는 모두 멀쩡하다. 다른 것은 요청을 보내는 쪽뿐이다. 표본은 이 시험을 위해 지어낸 것이다"""

JSP = '{"name":"x","dependencies":{"express":"4.19.2","axios":"1.7.0","got":"11.8.0","undici":"6.0.0"}}'
SPRING = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"
PY_GUARD = """import ipaddress
import socket
from urllib.parse import urlparse


def inside(host):
    for info in socket.getaddrinfo(host, None):
        if not ipaddress.ip_address(info[4][0]).is_global:
            return True
    return False


def must_be_outside(url):
    parts = urlparse(url)
    if parts.scheme not in ("http", "https") or inside(parts.hostname):
        raise ValueError("blocked")
    return url
"""
JS_GUARD = """const dns = require('dns').promises;
const ipaddr = require('ipaddr.js');
async function inside(host) {
  const all = await dns.lookup(host, { all: true });
  return all.some((x) => ipaddr.process(x.address).range() !== 'unicast');
}
async function mustBeOutside(raw) {
  const u = new URL(raw);
  if (!/^https?:$/.test(u.protocol) || await inside(u.hostname)) throw new Error('blocked');
  return u;
}
module.exports = { inside, mustBeOutside };
"""
GO_GUARD = """package main

import (
	"errors"
	"net"
	"net/url"
)

func outside(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	ips, err := net.LookupIP(u.Hostname())
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			return nil, errors.New("blocked")
		}
	}
	return u, nil
}
"""
JAVA_GUARD = """package a;
import java.net.*;
public class Outside {
    public static URL check(String raw) throws Exception {
        URL u = new URL(raw);
        InetAddress a = InetAddress.getByName(u.getHost());
        if (a.isSiteLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isAnyLocalAddress()) throw new IllegalArgumentException("blocked");
        return u;
    }
}
"""
PHP_GUARD = """<?php
function must_be_outside($url) {
    $ip = gethostbyname(parse_url($url, PHP_URL_HOST));
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        throw new Exception('blocked');
    }
}
"""
SRC = {
    "py": {
        "requirements.txt": "fastapi\nrequests\naiohttp\nhttpx\n",
        "net.py": PY_GUARD,
        "app.py": """import aiohttp
import httpx
import requests
import requests as web
import urllib.request
from fastapi import FastAPI
from net import inside, must_be_outside
app = FastAPI()


@app.get("/a")
def a(url: str):
    must_be_outside(url)
    return requests.get(url, timeout=5).text  #= hop


@app.get("/b")
async def b(url: str):
    target = must_be_outside(url)
    async with aiohttp.ClientSession() as session:
        async with session.get(target) as r:  #= hop
            return await r.text()


@app.get("/c")
def c(url: str):
    must_be_outside(url)
    return requests.get(url, timeout=5, allow_redirects=False).text


@app.get("/d")
def d(url: str):
    must_be_outside(url)
    return httpx.get(url).text


@app.get("/e")
def e(url: str):
    must_be_outside(url)
    return httpx.get(url, follow_redirects=True).text  #= hop


@app.get("/f")
def f(url: str):
    must_be_outside(url)
    return requests.get(f"https://reader.example.com/{url}").text


@app.get("/g")
def g(url: str):
    must_be_outside(url)
    return download(url)


def download(link):
    return web.get(link, stream=True).content  #= hop


def grab(link):
    must_be_outside(link)
    return requests.get(link, timeout=5, allow_redirects=False).text


@app.get("/k")
def k(url: str):
    try:
        return grab(url)
    except ValueError:
        return requests.get(url, timeout=5).text


@app.get("/h")
def h(url: str, icon: str):
    must_be_outside(url)
    return requests.get("https://icons.example.com/x.png").content


@app.get("/i")
def i(url: str):
    if inside(urlparse(url).hostname):
        return "no"
    with urllib.request.urlopen(url) as r:  #= hop
        return r.read()


@app.get("/j")
def j(url: str):
    for _ in range(4):
        must_be_outside(url)
        r = requests.get(url, allow_redirects=False)
        if r.status_code not in (301, 302, 303, 307, 308):
            return r.text
        url = r.headers["Location"]
    return "too many"
""",
    },
    "js": {
        "package.json": JSP, "net.js": JS_GUARD,
        "index.js": """const express = require('express');
const axios = require('axios');
const got = require('got');
const { inside, mustBeOutside } = require('./net');
const { save } = require('./save');
const app = express();
app.use(express.json());
app.get('/a', async (req, res) => {
  const u = await mustBeOutside(req.query.url);
  const r = await fetch(u.href); //= hop
  res.send(await r.text());
});
app.get('/b', async (req, res) => {
  const u = new URL(req.query.url);
  if (await inside(u.hostname)) return res.status(400).end();
  res.send((await axios.get(u.href, { timeout: 5000 })).data); //= hop
});
app.get('/c', async (req, res) => {
  const u = await mustBeOutside(req.query.url);
  const r = await fetch(u.href, { redirect: 'error' });
  res.send(await r.text());
});
app.get('/d', async (req, res) => {
  const u = await mustBeOutside(req.query.url);
  res.send((await axios.get(u.href, { maxRedirects: 0 })).data);
});
app.post('/e', async (req, res) => {
  const { url } = req.body;
  await mustBeOutside(url);
  await save(url);
  res.json({});
});
app.get('/f', async (req, res) => {
  const u = await mustBeOutside(req.query.url);
  res.send((await got(u, { followRedirect: false })).body);
});
app.get('/g', async (req, res) => {
  const u = await mustBeOutside(req.query.url);
  res.send((await got(u)).body); //= hop
});
app.get('/h', async (req, res) => {
  await mustBeOutside(req.query.url);
  const r = await fetch('https://status.example.com/api', { headers: { note: req.query.note } });
  res.send(await r.text());
});
app.listen(3000);
""",
        "worker.js": """module.exports = {
  async fetch(request, env) {
    return new Response('ok ' + env.NAME);
  },
};
""",
        "save.js": """const fs = require('fs');
async function save(from) {
  const r = await fetch(from); //= hop
  fs.writeFileSync('/data/last.bin', Buffer.from(await r.arrayBuffer()));
}
module.exports = { save };
""",
    },
    # 옮겨 갈 곳 · 다음 쪽을 손으로 따라간다: 처음 주소만 확인하는 것과 매번 확인하는 것
    "py_hand": {
        "requirements.txt": "fastapi\nrequests\nhttpx\n",
        "net.py": PY_GUARD,
        "app.py": """import httpx
import requests
from urllib.parse import urljoin
from fastapi import FastAPI
from net import must_be_outside
app = FastAPI()


@app.get("/a")
def a(url: str):
    must_be_outside(url)
    for _ in range(5):
        r = requests.get(url, allow_redirects=False, timeout=5)  #= hop
        if r.status_code not in (301, 302, 307, 308):
            return r.text
        url = urljoin(url, r.headers["Location"])
    return "too many"


@app.get("/b")
def b(url: str):
    must_be_outside(url)
    items = []
    while url:
        r = httpx.get(url)  #= hop
        items += r.json()["items"]
        url = r.json().get("next")
    return items


@app.get("/c")
def c(url: str):
    must_be_outside(url)
    items = []
    while url:
        r = httpx.get(url)
        items += r.json()["items"]
        url = r.json().get("next")
        if url:
            must_be_outside(url)
    return items


@app.get("/e")
def e(url: str):
    must_be_outside(url)
    items = []
    while url:
        with httpx.stream("GET", url) as answer:  #= hop
            page = answer.json()
        items += page["items"]
        url = page["next"]
    return items


@app.get("/f")
def f(url: str):
    must_be_outside(url)
    sources = iter(["https://a.example.com/feed", "https://b.example.com/feed"])
    out = []
    for _ in range(2):
        source = sources.next
        out.append(requests.get(source, timeout=5).text)
    return out


@app.get("/d")
def d(url: str):
    must_be_outside(url)
    page, items = 1, []
    while page < 10:
        r = httpx.get(url, params={"page": page})
        items += r.json()["items"]
        page += 1
    return items
""",
    },
    "js_hand": {
        "package.json": JSP, "net.js": JS_GUARD,
        "index.js": """const express = require('express');
const { mustBeOutside } = require('./net');
const app = express();
app.get('/a', async (req, res) => {
  let target = await mustBeOutside(req.query.url);
  for (let i = 0; i < 5; i++) {
    const r = await fetch(target, { redirect: 'manual' }); //= hop
    const to = r.headers.get('location');
    if (!to) return res.send(await r.text());
    target = new URL(to, target);
  }
  res.status(400).end();
});
app.get('/b', async (req, res) => {
  let target = req.query.url;
  for (let i = 0; i < 5; i++) {
    await mustBeOutside(target);
    const r = await fetch(target, { redirect: 'manual' });
    const to = r.headers.get('location');
    if (!to) return res.send(await r.text());
    target = new URL(to, target).href;
  }
  res.status(400).end();
});
app.listen(3000);
""",
    },
    # 아무 것도 확인하지 않는 저장소: 다음 쪽을 따라가는 것은 여기서 볼 일이 아니다
    "py_none": {
        "requirements.txt": "requests\n",
        "sync.py": """import requests


def every(url):
    out = []
    while url:
        r = requests.get(url, timeout=5)
        out += r.json()["items"]
        url = r.links.get("next", {}).get("url")
    return out
""",
    },
    # 옮겨 갈 때마다 다시 본다
    "js_again": {
        "package.json": JSP, "net.js": JS_GUARD,
        "index.js": """const express = require('express');
const axios = require('axios');
const { mustBeOutside } = require('./net');
const app = express();
app.get('/a', async (req, res) => {
  const u = await mustBeOutside(req.query.url);
  const r = await axios.get(u.href, { beforeRedirect: (o) => { if (o.hostname === 'localhost') throw new Error('blocked'); } });
  res.send(r.data);
});
app.listen(3000);
""",
    },
    "go": {
        "go.mod": "module a\n\ngo 1.22\n", "net.go": GO_GUARD,
        "main.go": """package main

import (
	"io"
	"net/http"
)

func preview(w http.ResponseWriter, r *http.Request) {
	u, err := outside(r.URL.Query().Get("url"))
	if err != nil {
		http.Error(w, "blocked", 400)
		return
	}
	resp, err := http.Get(u.String()) //= hop
	if err != nil {
		return
	}
	io.Copy(w, resp.Body)
}

func main() {
	http.HandleFunc("/preview", preview)
	http.ListenAndServe(":8080", nil)
}
""",
    },
    # 공용 클라이언트가 옮겨 가라는 답을 따라가지 않는다
    "go_shut": {
        "go.mod": "module a\n\ngo 1.22\n", "net.go": GO_GUARD,
        "main.go": """package main

import (
	"io"
	"net/http"
)

var client = &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}

func preview(w http.ResponseWriter, r *http.Request) {
	u, err := outside(r.URL.Query().Get("url"))
	if err != nil {
		http.Error(w, "blocked", 400)
		return
	}
	resp, err := client.Get(u.String())
	if err != nil {
		return
	}
	io.Copy(w, resp.Body)
}

func main() {
	http.HandleFunc("/preview", preview)
	http.ListenAndServe(":8080", nil)
}
""",
    },
    "java": {
        "pom.xml": SPRING, "src/main/java/a/Outside.java": JAVA_GUARD,
        "src/main/java/a/PreviewController.java": """package a;
import java.net.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
@RestController
public class PreviewController {
    private final RestTemplate rest = new RestTemplate();
    @GetMapping("/a")
    public String a(@RequestParam String url) throws Exception {
        Outside.check(url);
        return rest.getForObject(url, String.class); //= hop
    }
    @GetMapping("/b")
    public byte[] b(@RequestParam String url) throws Exception {
        URL u = Outside.check(url);
        return u.openStream().readAllBytes(); //= hop
    }
    @GetMapping("/c")
    public byte[] c(@RequestParam String url) throws Exception {
        URL u = Outside.check(url);
        HttpURLConnection con = (HttpURLConnection) u.openConnection();
        con.setInstanceFollowRedirects(false);
        return con.getInputStream().readAllBytes();
    }
}
""",
    },
    "cs": {
        "a.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
        "PreviewController.cs": """using System.Net;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class PreviewController : ControllerBase
{
    private static readonly HttpClient _client = new HttpClient();

    private static bool Inside(string host)
    {
        foreach (var ip in Dns.GetHostAddresses(host))
        {
            var b = ip.MapToIPv4().GetAddressBytes();
            if (IPAddress.IsLoopback(ip) || b[0] == 10 || b[0] == 0 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)) return true;
        }
        return false;
    }

    [HttpGet("/a")]
    public async Task<string> A([FromQuery] string url)
    {
        var u = new Uri(url);
        if (Inside(u.Host)) throw new Exception("blocked");
        return await _client.GetStringAsync(u); //= hop
    }
}
""",
    },
    "ruby": {
        "Gemfile": "source 'https://rubygems.org'\ngem 'rails', '7.1.0'\n",
        "config/routes.rb": "Rails.application.routes.draw do\n  get '/preview', to: 'previews#show'\nend\n",
        "app/controllers/previews_controller.rb": """require 'open-uri'
require 'resolv'
require 'ipaddr'

class PreviewsController < ApplicationController
  def show
    uri = URI.parse(params[:url])
    ip = IPAddr.new(Resolv.getaddress(uri.host))
    return head(:bad_request) if ip.private? || ip.loopback? || ip.link_local?
    render plain: URI.open(uri.to_s).read #= hop
  end

  def icon
    uri = URI.parse(params[:url])
    ip = IPAddr.new(Resolv.getaddress(uri.host))
    return head(:bad_request) if ip.private? || ip.loopback? || ip.link_local?
    render plain: URI.open(uri.to_s, redirect: false).read
  end
end
""",
    },
    "php": {
        "net.php": PHP_GUARD,
        "a.php": """<?php
require 'net.php';
$url = $_GET['url'];
must_be_outside($url);
echo file_get_contents($url); //= hop
""",
        "b.php": """<?php
require 'net.php';
$url = $_GET['url'];
must_be_outside($url);
$ch = curl_init($url); //= hop
curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
curl_exec($ch);
""",
        "c.php": """<?php
require 'net.php';
$url = $_GET['url'];
must_be_outside($url);
$ch = curl_init($url);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
echo curl_exec($ch);
""",
        "d.php": """<?php
require 'net.php';
$url = $_GET['url'];
must_be_outside($url);
echo file_get_contents($url, false, stream_context_create(['http' => ['follow_location' => 0]]));
""",
        # 확인하는 함수가 이 저장소에 없고 이름으로만 안다
        "e.php": """<?php
$url = $_GET['url'];
if (!$policy->isTrustedUri($url)) {
    exit('no');
}
echo file_get_contents($url); //= hop?
""",
    },
}
