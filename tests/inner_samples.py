"""inner_test 의 표본. SRC: 저장소 → 파일들. WANT: 저장소 → {파일: 지나가야 하는 갈래}. WANT 에 없는 저장소에서는 아무것도 나오지 않아야 한다.
갈래의 뜻은 analyzer/code/inner.py 의 TELL 에 있다. 표본은 이 시험을 위해 지어낸 것이다"""

SPRING = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"
JAVA = """package a;
import java.net.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
@RestController
public class PreviewController {
    private final RestTemplate rest = new RestTemplate();
    @GetMapping("/preview")
    public String preview(@RequestParam String url) throws Exception {
        if (inside(new URL(url).getHost())) throw new IllegalArgumentException("막힌 주소");
        return rest.getForObject(url, String.class);
    }
    static boolean inside(String host) throws Exception {
        InetAddress a = InetAddress.getByName(host);
        return %s;
    }
}
"""
PY = """import ipaddress
import socket
from urllib.parse import urlparse
import requests
from fastapi import FastAPI, HTTPException
app = FastAPI()
%s

@app.get("/fetch")
def fetch(url: str):
    if blocked(urlparse(url).hostname):
        raise HTTPException(400)
    return requests.get(url, timeout=5, allow_redirects=False).text
"""
JS = """const express = require('express');
const axios = require('axios');
%s
const app = express();
app.get('/preview', async (req, res) => {
  const u = new URL(req.query.url);
  if (%s) return res.status(400).end();
  res.send((await axios.get(u.href, { maxRedirects: 0 })).data);
});
app.listen(3000);
"""
JSP = '{"name":"x","dependencies":{"express":"4.19.2","axios":"1.7.0"}}'
GO = """package main

import (
	"io"
	"net"
	"net/http"
	"net/url"
)

%s

func fetch(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(r.URL.Query().Get("url"))
	ips, _ := net.LookupIP(u.Hostname())
	for _, ip := range ips {
		if blocked(ip) {
			http.Error(w, "blocked", 400)
			return
		}
	}
	resp, err := http.Get(u.String())
	if err != nil {
		return
	}
	io.Copy(w, resp.Body)
}

func main() {
	http.HandleFunc("/fetch", fetch)
	http.ListenAndServe(":8080", nil)
}
"""
PHP = """<?php
function blocked($host) {
%s
}
$url = $_GET['url'];
if (blocked(parse_url($url, PHP_URL_HOST))) {
    http_response_code(400);
    exit;
}
$ch = curl_init($url);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
echo curl_exec($ch);
"""


def java(cond: str) -> dict:
    return {"pom.xml": SPRING, "src/main/java/a/PreviewController.java": JAVA % cond}


def py(body: str) -> dict:
    return {"requirements.txt": "fastapi\nrequests\n", "app.py": PY % body}


def js(body: str, cond: str) -> dict:
    return {"package.json": JSP, "index.js": JS % (body, cond)}


def go(body: str) -> dict:
    return {"go.mod": "module a\n\ngo 1.22\n", "main.go": GO % body}


def php(body: str) -> dict:
    return {"fetch.php": PHP % body}


NETS = """BLOCKED = [ipaddress.ip_network(n) for n in (
%s
)]


def blocked(host):
    for info in socket.getaddrinfo(host, None):
        ip = ipaddress.ip_address(info[4][0])
%s        if any(ip in net for net in BLOCKED):
            return True
    return False
"""
FULL4 = '    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "100.64.0.0/10",\n'
FULL6 = '    "::1/128", "fc00::/7", "fe80::/10",\n'
ALL_TEXT = """  return host === 'localhost' || /^(10|127|0)\\./.test(host) || /^192\\.168\\./.test(host) || /^169\\.254\\./.test(host) || /^172\\.(1[6-9]|2\\d|3[01])\\./.test(host)
    || /^100\\.(6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\./.test(host) || /^\\[?(::1|f[cd]|fe80|::ffff:)/.test(host);
}
"""
SRC = {
    "java_meta": java("a.isSiteLocalAddress() || a.isLoopbackAddress()"),
    "java_ula": java("a.isSiteLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isAnyLocalAddress()"),
    "py_mapped": py(NETS % (FULL4 + FULL6, "")),
    "py_ok": py(NETS % (FULL4 + FULL6, "        ip = getattr(ip, 'ipv4_mapped', None) or ip\n")),
    "py_mids": py(NETS % ('    "10.0.0.0/8", "172.16.0.0/16", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "100.64.0.0/10", "::ffff:0:0/96",\n' + FULL6, "")),
    "py_ask": py("""

def blocked(host):
    ip = ipaddress.ip_address(socket.gethostbyname(host))
    return ip.is_private or ip.is_loopback or ip.is_link_local
"""),
    "py_only_private": py("""

def is_internal_url_host(host):
    ip = ipaddress.ip_address(socket.gethostbyname(host))
    return ip in ipaddress.ip_network("10.0.0.0/8") or ip in ipaddress.ip_network("172.16.0.0/12") or ip in ipaddress.ip_network("192.168.0.0/16")


blocked = is_internal_url_host
"""),
    "py_global": py("""

def blocked(host):
    return any(not ipaddress.ip_address(i[4][0]).is_global for i in socket.getaddrinfo(host, None))
"""),
    # 글로만 견준다: 이름을 풀지 않고, 172.16 하나만 막는다
    "js_text": js("""const inner = [/^127\\./, /^10\\./, /^192\\.168\\./, /^172\\.16\\./, /^169\\.254\\./, /^0\\./];
const blocked = (host) => host === 'localhost' || inner.some((r) => r.test(host));""", "blocked(u.hostname)"),
    # 모든 대역을 글로 막지만 이름을 풀지 않는다. 허용 목록은 비어 있으면 보지 않으므로 막는 것이 아니다. resolvedUrl 은 이름을 푼 것이 아니다
    "js_list_open": js("""const allowedDomains = (process.env.ALLOWED_DOMAINS || '').split(',').filter(Boolean);
function blocked(host) {
  const resolvedUrl = 'https://' + host;
  console.log(resolvedUrl);
  if (allowedDomains.length > 0 && !allowedDomains.includes(host)) return true;
""" + ALL_TEXT, "blocked(u.hostname)"),
    # 정한 서버로만 보낸다: 이름을 풀지 않아도 된다
    "js_list_shut": js("""const allowedDomains = ['img.example.com', 'cdn.example.com'];
function blocked(host) {
  if (!allowedDomains.includes(host)) return true;
""" + ALL_TEXT, "blocked(u.hostname)"),
    "js_octets": js("""const dns = require('dns').promises;
async function blocked(host) {
  const { address } = await dns.lookup(host, { family: 4 });
  const [a, b] = address.split('.').map(Number);
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}""", "await blocked(u.hostname)"),
    "js_octets_ok": js("""const dns = require('dns').promises;
async function blocked(host) {
  const { address } = await dns.lookup(host, { family: 4 });
  const p = address.split('.').map(Number);
  if (p[0] === 10 || p[0] === 127 || p[0] === 0) return true;
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
  if (p[0] === 192 && p[1] === 168) return true;
  if (p[0] === 169 && p[1] === 254) return true;
  return p[0] === 100 && p[1] >= 64 && p[1] <= 127;
}""", "await blocked(u.hostname)"),
    "js_ranges": js("""const toInt = (ip) => ip.split('.').reduce((n, x) => n * 256 + Number(x), 0) >>> 0;
const DENY = [[toInt('0.0.0.0'), 8], [toInt('10.0.0.0'), 8], [toInt('127.0.0.0'), 8], [toInt('169.254.0.0'), 16], [toInt('172.16.0.0'), 12], [toInt('192.168.0.0'), 16]];
const six = (h) => h === '::1' || h === '::' || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd');
function blocked(host) {
  const h = host.replace(/^\\[|\\]$/g, '');
  return h.includes(':') ? six(h) : DENY.some(([base, bits]) => {
    const mask = (0xffffffff << (32 - bits)) >>> 0;
    return (toInt(h) & mask) === (base & mask);
  });
}""", "blocked(u.hostname)"),
    "js_u32": js("""const dns = require('dns').promises;
const num = (ip) => ip.split('.').reduce((n, x) => (n << 8) + Number(x), 0) >>> 0;
async function blocked(host) {
  const n = num((await dns.lookup(host, { family: 4 })).address);
  return (n >>> 24) === 10 || (n >>> 24) === 127 || (n >= 0xac100000 && n <= 0xac1fffff) || (n & 0xffff0000) >>> 0 === 0xc0a80000 || n >>> 0 === 0;
}""", "await blocked(u.hostname)"),
    "js_ipaddr": js("""const dns = require('dns').promises;
const ipaddr = require('ipaddr.js');
async function blocked(host) {
  const all = await dns.lookup(host, { all: true });
  return all.some((x) => ipaddr.parse(x.address).range() !== 'unicast');
}""", "await blocked(u.hostname)"),
    "js_blocklist": js("""const dns = require('dns').promises;
const net = require('net');
const deny = new net.BlockList();
deny.addSubnet('10.0.0.0', 8, 'ipv4');
deny.addSubnet('172.16.0.0', 12, 'ipv4');
deny.addSubnet('192.168.0.0', 16, 'ipv4');
deny.addSubnet('127.0.0.0', 8, 'ipv4');
deny.addAddress('::1', 'ipv6');
async function blocked(host) {
  const { address, family } = await dns.lookup(host);
  return deny.check(address, family === 6 ? 'ipv6' : 'ipv4');
}""", "await blocked(u.hostname)"),
    "js_lib": js("""const isPrivate = require('private-ip');
const dns = require('dns').promises;
const blocked = async (host) => host.startsWith('127.') || host.startsWith('192.168.') || isPrivate((await dns.lookup(host)).address);""", "await blocked(u.hostname)"),
    "go_meta": go("""func blocked(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback()
}"""),
    "go_cgn": go("""func blocked(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
}"""),
    "go_ok": go("""var shared = net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func blocked(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || shared.Contains(ip)
}"""),
    # 사설 대역은 일부러 열어 둔다 (사내 주소로 보내는 웹훅)
    "go_open": go("""// 사내 주소로 보내는 웹훅이 있어 사설 대역은 막지 않는다
func blocked(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
}"""),
    "php_filter": php("""    $ip = gethostbyname($host);
    return !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);"""),
    "php_two": {f: t for f, t in ((x, php("""    return !filter_var(gethostbyname($host), FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);""")["fetch.php"]) for x in ("fetch.php", "preview.php"))},
    "php_span": php("""    $n = ip2long(gethostbyname($host));
    foreach ([['10.0.0.0', '10.255.255.255'], ['172.16.0.0', '172.31.255.255'], ['192.168.0.0', '192.168.255.255'], ['127.0.0.0', '127.255.255.255']] as [$a, $z]) {
        if ($n >= ip2long($a) && $n <= ip2long($z)) return true;
    }
    return false;"""),
    # 목록은 다른 파일에 있다
    "py_far": {"requirements.txt": "fastapi\nrequests\n", "nets.py": 'import ipaddress\n\nDENIED_NETWORKS = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7", "::ffff:0:0/96")]\n',
               "app.py": PY % """from nets import DENIED_NETWORKS


def blocked(host):
    return any(ipaddress.ip_address(i[4][0]) in n for i in socket.getaddrinfo(host, None) for n in DENIED_NETWORKS)
"""},
    # 요청한 쪽의 주소 · 믿는 프록시 · 허용 목록 · 화면을 어디서 열었는지
    "py_client": {"requirements.txt": "flask\nrequests\n", "app.py": """import ipaddress
import requests
from flask import Flask, request, abort
app = Flask(__name__)


def from_office(ip):
    a = ipaddress.ip_address(ip)
    return a in ipaddress.ip_network("10.0.0.0/8") or a in ipaddress.ip_network("192.168.0.0/16") or a.is_loopback


@app.route("/admin/stats")
def stats():
    if not from_office(request.remote_addr):
        abort(403)
    return requests.get("http://stats.internal/all").text
"""},
    # 막는 확인이 아니다: 주소의 갈래에 따라 다른 일을 할 뿐이다 (공인 주소면 공유기에 문을 열어 달라고 한다 · 가까운 순서로 점수를 매긴다)
    "go_kinds": {"go.mod": "module a\n\ngo 1.22\n", "main.go": """package main

import (
	"net"
	"net/http"
	"strings"
)

func start(router string) error {
	l, err := net.Listen("tcp", ":30303")
	if err != nil {
		return err
	}
	tcp := l.Addr().(*net.TCPAddr)
	if !tcp.IP.IsLoopback() && !tcp.IP.IsPrivate() {
		askRouter(router, tcp.Port)
	}
	return nil
}

func askRouter(router string, port int) {
	http.Post(router, "text/plain", strings.NewReader("open"))
}

func nearer(ip net.IP) int {
	switch {
	case ip.IsLoopback():
		return 0
	case ip.IsLinkLocalUnicast():
		return 1
	case ip.IsPrivate():
		return 2
	}
	return 3
}

func main() {
	start("http://192.168.0.1/upnp")
	println(nearer(net.ParseIP("10.0.0.1")))
}
"""},
    # 맨 끝이 try 묶음이고 그 안에 거짓을 돌려주는 줄이 여럿이다: 묶음의 마지막 답은 참이다
    "py_try": {"requirements.txt": "flask\nrequests\n", "app.py": """import ipaddress
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, request

app = Flask(__name__)


def is_safe_url(url):
    try:
        host = urlparse(url).hostname
        if not host:
            return False, "no host"
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return False, "inside"
        return True, "ok"
    except Exception as e:
        return False, str(e)


@app.get("/p")
def p():
    ok, why = is_safe_url(request.args["url"])
    if not ok:
        return why, 400
    return requests.get(request.args["url"], timeout=5, allow_redirects=False).text
"""},
    # 같은 파일에 일부러 열어 둔 목록이 있다: 그 목록에 있을 때도, 맨 끝에서도 참이라고 하지만 막는 확인은 따로 있다
    "py_open_list": {"requirements.txt": "flask\nrequests\n", "app.py": """import ipaddress
import os
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, request

app = Flask(__name__)


def open_hosts():
    hosts = {h.strip() for h in os.environ.get("OPEN_HOSTS", "").split(",") if h.strip()}
    hosts.update({"localhost", "127.0.0.1", "::1"})
    return hosts


def is_safe_url(url):
    host = urlparse(url).hostname
    if not host:
        return False
    if host in open_hosts():
        return True
    for info in socket.getaddrinfo(host, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return False
    return True


@app.get("/p")
def p():
    if not is_safe_url(request.args["url"]):
        return "no", 400
    return requests.get(request.args["url"], timeout=5, allow_redirects=False).text
"""},
    # 정한 것만 지나가는 확인: 안쪽 주소일 때의 답이 맨 끝의 답과 같다. 적지 않은 대역도 막힌다
    "go_only": {"go.mod": "module a\n\ngo 1.26\n", "main.go": """package main

import (
	"net/http"
	"net/netip"
)

type Cloud struct{ nets []netip.Prefix }

func inside(ip netip.Addr) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate()
}

func (c *Cloud) Check(ip netip.Addr) bool {
	if inside(ip) {
		return false
	}
	for _, n := range c.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func main() {
	c := &Cloud{}
	http.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		ip, err := netip.ParseAddr(r.URL.Query().Get("ip"))
		if err != nil || !c.Check(ip) {
			http.Error(w, "no", 400)
			return
		}
		http.Get("http://" + ip.String() + "/x")
	})
	http.ListenAndServe(":8080", nil)
}
"""},
    # Go 1.22.4 부터는 netip 의 물음이 감싼 주소도 알아본다: 남는 것은 100.64.0.0/10 뿐이다
    "go_netip_new": {"go.mod": "module a\n\ngo 1.26.1\n", "main.go": """package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
)

func blockedIP(ip netip.Addr) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() || ip.IsUnspecified()
}

func main() {
	http.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", host)
		if err != nil || len(ips) == 0 || blockedIP(ips[0]) {
			http.Error(w, "no", 400)
			return
		}
		http.Get("http://" + ips[0].String() + "/x")
	})
	http.ListenAndServe(":8080", nil)
}
"""},
    "go_netip_old": {"go.mod": "module a\n\ngo 1.21.3\n", "main.go": """package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
)

func blockedIP(ip netip.Addr) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() || ip.IsUnspecified()
}

func main() {
	http.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", host)
		if err != nil || len(ips) == 0 || blockedIP(ips[0]) {
			http.Error(w, "no", 400)
			return
		}
		http.Get("http://" + ips[0].String() + "/x")
	})
	http.ListenAndServe(":8080", nil)
}
"""},
    "js_proxy": {"package.json": JSP, "index.js": """const express = require('express');
const axios = require('axios');
const app = express();
const TRUSTED_PROXIES = ['10.0.0.0/8', '172.16.0.0/12', '127.0.0.0/8'];
app.set('trust proxy', TRUSTED_PROXIES);
app.get('/rates', async (req, res) => res.json((await axios.get('https://rates.example.com/v1')).data));
app.listen(3000);
"""},
    "js_dev": {"package.json": JSP, "index.js": """const express = require('express');
const app = express();
const isLocalScreen = (name) => ['localhost', '127.0.0.1'].includes(name) || name.startsWith('192.168.') || name.startsWith('10.');
app.get('/config', (req, res) => res.json({ debug: isLocalScreen(req.hostname) }));
app.listen(3000);
"""},
}
WANT = {
    "java_meta": {"src/main/java/a/PreviewController.java": {"meta", "zero", "ula", "cgn", "link6", "wrap"}},
    "java_ula": {"src/main/java/a/PreviewController.java": {"ula", "cgn", "wrap"}},
    "py_mapped": {"app.py": {"mapped", "wrap"}},
    "py_mids": {"app.py": {"mids", "wrap"}},
    "py_ask": {"app.py": {"cgn"}},
    "py_only_private": {"app.py": {"meta", "loop", "zero", "cgn"}},
    "js_text": {"index.js": {"mids", "name", "loop6", "mapped", "ula", "link6", "cgn", "wrap"}},
    "js_list_open": {"index.js": {"name", "wrap"}},
    "js_octets": {"index.js": {"meta"}},
    "js_ranges": {"index.js": {"mapped", "name", "cgn", "wrap"}},
    "js_u32": {"index.js": {"meta", "cgn"}},
    "js_blocklist": {"index.js": {"meta", "zero", "ula", "cgn", "link6", "wrap"}},
    "go_meta": {"main.go": {"meta", "zero", "cgn", "link6", "wrap"}},
    "go_cgn": {"main.go": {"cgn", "wrap"}}, "py_try": {"app.py": {"cgn", "wrap"}}, "py_open_list": {"app.py": {"cgn", "wrap"}},
    "go_netip_new": {"main.go": {"cgn", "wrap"}}, "go_netip_old": {"main.go": {"mapped", "cgn", "wrap"}},
    "php_filter": {"fetch.php": {"cgn"}},
    "php_span": {"fetch.php": {"meta", "zero", "cgn"}},
    "py_far": {"nets.py": {"meta", "zero", "cgn", "link6", "wrap"}},          # 고칠 곳은 목록이다
    "php_two": {"fetch.php": {"cgn"}},                                        # 두 파일의 같은 빈틈은 한 줄로 묶는다
    # 참고 목록에만 있어야 한다: 빠진 것이 감싼 꼴뿐이다
    "js_list_shut": {"index.js": {"wrap"}},
    "py_ok": {"app.py": {"wrap"}}, "py_global": {"app.py": {"wrap"}}, "go_ok": {"main.go": {"wrap"}}, "go_open": {"main.go": {"wrap"}},
}
