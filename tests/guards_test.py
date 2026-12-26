"""막는 코드는 있는데 지나갈 수 있는 확인을 찾는가 (analyzer/code/guards.py).

표본의 줄 끝에 적은 `= 규칙` 자리에서만 후보가 나와야 한다. 같은 일을 바르게 한 짝이 함께 있다.
  · 화면 주소를 만들려고 Host 를 보는 것, 접속 주소를 기록에만 쓰는 것은 확인이 아니다
  · '없음' 이 무제한을 뜻하는 한도, 같은 이메일이 이미 있는지 보는 것은 권한 확인이 아니다
  · 값을 못 찾으면 거절하거나, 믿는 프록시를 정해 두거나, 처음부터 켜져 있으면 나오지 않는다
표본은 이 시험을 위해 지어낸 것이다.

  python tests/guards_test.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
MARK = re.compile(r"\s*(?://|#)= ([\w,]+)$")
SRC = {
    "py": {
        "requirements.txt": "starlette==0.37\nfastapi==0.110\n",
        "near.py": """import hmac
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

LOCAL_NAMES = {"localhost", "127.0.0.1", "::1"}


def _is_local(name):
    return bool(name and name.lower() in LOCAL_NAMES)


class SkipForLocal(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if _is_local(request.url.hostname):  #= near
            return await call_next(request)
        given = request.headers.get("authorization", "")
        if not hmac.compare_digest(given, self.token):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)


class HostOnly(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if not _is_local(request.url.hostname):  #= near
            return JSONResponse({"error": "bad host"}, status_code=421)
        if self.verifier and request.url.path == "/api/stop":
            if not await self.verifier.check(request.headers.get("authorization")):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)


class PeerAddress(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if request.client.host in ("127.0.0.1", "::1"):
            return await call_next(request)
        if not hmac.compare_digest(request.headers.get("authorization", ""), self.token):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)


class HostThenToken(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if not _is_local(request.url.hostname):
            return JSONResponse({"error": "bad host"}, status_code=421)
        token = request.headers.get("authorization", "")
        if not hmac.compare_digest(token, self.token):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)
""",
        "serve.py": """import uvicorn
from app import app


def main():
    uvicorn.run(app, host="0.0.0.0", port=8080)
""",
        "hooks.py": """class Hooks:
    def __init__(self):
        self._tokens = {}
        self._limits = {}

    async def process(self, payload, path, authorization):
        expected_token = self._tokens.get(path)
        if expected_token is not None and authorization != f"Bearer {expected_token}":  #= lost
            raise PermissionError("invalid webhook token")
        await self.deliver(payload)

    async def process_strict(self, payload, path, authorization):
        expected_token = self._tokens.get(path)
        if expected_token is None or authorization != f"Bearer {expected_token}":
            raise PermissionError("invalid webhook token")
        await self.deliver(payload)

    def check_plan_limit(self, plan, used):
        limit = self._limits.get(plan)
        if limit is None:
            return
        if used > limit:
            raise PermissionError("over the allowed limit")

    async def validate_email_owner(self, email, me):
        taken = await self.users.find_by_email(email)
        if taken and taken.id != me.id:
            raise ValueError("email is taken by another owner")
""",
        "runner.py": """import subprocess
from dataclasses import dataclass

SAFE_COMMANDS = {"ls", "cat", "find", "wc"}  #= shell
ALLOWED_COMMANDS = {"ls", "cat", "pwd", "wc"}
SAFE_COMMAND_HELP = "ls shows files"


@dataclass
class SandboxConfig:
    enabled: bool = False
    limit: int = 10


class CommandGuard:
    def __init__(self, config: SandboxConfig):
        self.config = config

    def validate_command(self, cmd):
        if not self.config.enabled:  #= off
            return True
        if cmd[0] not in ALLOWED_COMMANDS:
            raise PermissionError("command is not allowed")
        return True

    def check_arguments(self, cmd, args):
        if cmd == "git":  #= opts
            if any(a in {"--upload-pack", "--exec", "-c"} for a in args):
                raise PermissionError("option is blocked")
        if cmd == "tar":
            if args[0] not in {"tf", "xf"}:
                raise PermissionError("mode is not allowed")

    def run(self, cmd):
        self.validate_command(cmd)
        self.check_arguments(cmd[0], cmd[1:])
        return subprocess.run(cmd, capture_output=True)
""",
        "chat.py": """class ChatSession:
    by_id = {}

    @classmethod
    def get_by_id(cls, session_id):
        return cls.by_id.get(session_id)


def restore_session(sid, session_id, emit):
    if session := ChatSession.get_by_id(session_id):  #= seize
        session.restore(new_socket_id=sid)
        session.emit = emit
        return True
    return False


def restore_own_session(sid, session_id, emit, user):
    if session := ChatSession.get_by_id(session_id):
        if session.user.identifier != user.identifier:
            raise PermissionError("not your session")
        session.restore(new_socket_id=sid)
        session.emit = emit
        return True
    return False
""",
    },
    "js": {
        "package.json": '{"name": "a", "dependencies": {"express": "4"}}',
        "gate.js": """const express = require('express');
const app = express();
const ALLOWED_IPS = ['10.0.0.5', '10.0.0.6'];

function adminGate(req, res, next) {
  const host = (req.headers.host || '').split(':')[0];
  if (host === 'localhost' || host === '127.0.0.1') return next(); //= near
  if (req.get('x-admin-token') !== process.env.ADMIN_TOKEN) return res.status(401).end();
  next();
}

function officeOnly(req, res, next) {
  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  if (!ALLOWED_IPS.includes(ip)) return res.status(403).json({ error: 'forbidden' }); //= addr
  next();
}

function officeBySocket(req, res, next) {
  const ip = req.socket.remoteAddress;
  if (!ALLOWED_IPS.includes(ip)) return res.status(403).json({ error: 'forbidden' });
  next();
}

function selfLink(req, res, next) {
  const scheme = req.headers.host.includes('localhost') ? 'http' : 'https';
  res.locals.base = `${scheme}://${req.headers.host}`;
  next();
}

function trail(req, res, next) {
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  console.log('from', ip);
  next();
}

app.use(trail, selfLink);
app.delete('/admin/users/:id', adminGate, (req, res) => res.json({ ok: true }));
app.get('/office/report', officeOnly, (req, res) => res.json({ ok: true }));
app.get('/office/plan', officeBySocket, (req, res) => res.json({ ok: true }));
app.listen(3000);
""",
        "scope.ts": """type Rule = { roles: string[] };
const RULES: Record<string, Rule> = { publish: { roles: ['editor'] } };

function projectIdOf(path: string): string | undefined {
  const parts = path.split('/');
  return parts[0] === 'projects' ? parts[1] : undefined;
}

export function assertProjectAllowed(path: string, allowed: string[]): void {
  if (allowed.length === 0) return;
  const projectId = projectIdOf(path);
  if (projectId === undefined) { //= lost
    return;
  }
  if (!allowed.includes(projectId)) {
    throw new Error('Access denied');
  }
}

export function assertProjectAllowedStrict(path: string, allowed: string[]): void {
  const projectId = projectIdOf(path);
  if (projectId === undefined) {
    throw new Error('Access denied');
  }
  if (!allowed.includes(projectId)) {
    throw new Error('Access denied');
  }
}

export function hasPermission(action: string, role: string): boolean {
  const rule = RULES[action];
  if (!rule) return true; //= lost
  return rule.roles.includes(role);
}

export function hasPermissionStrict(action: string, role: string): boolean {
  const rule = RULES[action];
  if (!rule) return false;
  return rule.roles.includes(role);
}
""",
    },
    "gin": {
        "go.mod": "module gate\ngo 1.22\nrequire github.com/gin-gonic/gin v1.9.1\n",
        "main.go": """package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func ipLimit(cfg *Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		for i := 0; i < len(cfg.APIAllowedIPs); i++ {
			if cfg.APIAllowedIPs[i].Match(c.ClientIP()) { //= addr
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

func main() {
	r := gin.New()
	r.GET("/report", ipLimit(load()), func(c *gin.Context) { c.JSON(200, gin.H{"ok": true}) })
	_ = r.Run(":8080")
}
""",
        "guard.go": """package main

import (
	"errors"
	"strings"
)

type SecurityConfig struct {
	Enabled bool
	Allowed []string
}

type Config struct {
	Security      SecurityConfig
	APIAllowedIPs []pattern
}

type pattern struct{ text string }

func (p pattern) Match(s string) bool { return strings.HasPrefix(s, p.text) }

func load() *Config {
	return &Config{
		Security: SecurityConfig{
			Enabled: false,
		},
	}
}

type Validator struct{ config SecurityConfig }

func (v *Validator) validateCommand(command string) error {
	if !v.config.Enabled { //= off
		return nil
	}
	for _, a := range v.config.Allowed {
		if strings.Fields(command)[0] == a {
			return nil
		}
	}
	return errors.New("command is not allowed")
}
""",
        "keys.go": """package main

import "errors"

type User struct {
	ID      string
	Deleted bool
	Status  string
}

func (s *Store) Login(name, password string) (*User, error) {
	user := s.byName(name)
	if user == nil || !same(password, user) {
		return nil, errors.New("invalid credentials")
	}
	if user.Deleted {
		return nil, errors.New("deleted")
	}
	if user.Status != "active" {
		return nil, errors.New("not active")
	}
	return user, nil
}

func (s *Store) AuthorizeKey(key string) (*User, error) {
	user := s.byKey(key)
	if user == nil {
		return nil, errors.New("unknown")
	}
	if user.Deleted { //= state
		return nil, errors.New("deleted")
	}
	return user, nil
}
""",
    },
    "ginproxy": {
        "go.mod": "module gate2\ngo 1.22\nrequire github.com/gin-gonic/gin v1.9.1\n",
        "main.go": """package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func ipLimit(cfg *Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		for i := 0; i < len(cfg.AllowedIPs); i++ {
			if cfg.AllowedIPs[i].Match(c.ClientIP()) {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	}
}

func main() {
	r := gin.New()
	_ = r.SetTrustedProxies([]string{"10.0.0.1"})
	r.GET("/report", ipLimit(load()), func(c *gin.Context) { c.JSON(200, gin.H{"ok": true}) })
	_ = r.Run(":8080")
}
""",
        "guard.go": """package main

import (
	"errors"
	"strings"
)

type SecurityConfig struct {
	Enabled bool
	Allowed []string
}

type Config struct {
	Security   SecurityConfig
	AllowedIPs []pattern
}

type pattern struct{ text string }

func (p pattern) Match(s string) bool { return strings.HasPrefix(s, p.text) }

func load() *Config {
	return &Config{Security: SecurityConfig{Enabled: true}}
}

type Validator struct{ config SecurityConfig }

func (v *Validator) validateCommand(command string) error {
	if !v.config.Enabled {
		return nil
	}
	for _, a := range v.config.Allowed {
		if strings.Fields(command)[0] == a {
			return nil
		}
	}
	return errors.New("command is not allowed")
}
""",
    },
    "jv": {
        "pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
        "src/main/java/a/LocalFilter.java": """package a;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.util.Set;

public class LocalFilter implements Filter {
    private static final Set<String> WHITELIST = Set.of("10.1.1.1", "10.1.1.2");

    public void doFilter(ServletRequest rq, ServletResponse rs, FilterChain chain) throws java.io.IOException, ServletException {
        HttpServletRequest request = (HttpServletRequest) rq;
        HttpServletResponse response = (HttpServletResponse) rs;
        if ("localhost".equals(request.getServerName())) { //= near
            chain.doFilter(rq, rs);
            return;
        }
        if (request.getSession().getAttribute("user") == null) {
            response.sendError(401);
            return;
        }
        chain.doFilter(rq, rs);
    }

    static String clientIp(HttpServletRequest request) {
        String ip = request.getHeader("X-Forwarded-For");
        if (ip == null) {
            ip = request.getRemoteAddr();
        }
        return ip;
    }

    boolean checkOffice(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
        String ip = clientIp(request);
        if (!WHITELIST.contains(ip)) { //= addr
            response.sendError(403);
            return false;
        }
        return true;
    }
}
""",
    },
    "php": {
        "composer.json": '{"require": {"php": ">=8"}}',
        "tool.php": """<?php
if ($_SERVER['HTTP_HOST'] !== 'localhost') { //= near
    http_response_code(403);
    exit('local only');
}
echo shell_exec('uptime');
""",
        "Gate.php": """<?php
class Gate
{
    private array $rules = ['publish' => ['editor']];

    public function isAllowed(string $action, string $role): bool
    {
        $rule = $this->rules[$action] ?? null;
        if ($rule === null) { //= lost
            return true;
        }
        return in_array($role, $rule);
    }

    public function isAllowedStrict(string $action, string $role): bool
    {
        $rule = $this->rules[$action] ?? null;
        if ($rule === null) {
            return false;
        }
        return in_array($role, $rule);
    }
}
""",
    },
}


SRC["scope"] = {
    # 볼 수 있는 것의 목록이 없으면 제한을 정하지 않은 것이다. 이름으로 찾은 규칙이 없는 것은 모르는 경우다
    "requirements.txt": "fastapi\n",
    "memory.py": """RULES = {"read": ["viewer", "editor"]}


def check_memory_access(db, memory, app_id):
    accessible_ids = get_accessible_memory_ids(db, app_id)
    if accessible_ids is None:
        return True
    return memory.id in accessible_ids


def has_permission(role, action):
    allowed = RULES.get(action)
    if allowed is None:  #= lost
        return True
    return role in allowed


def get_accessible_memory_ids(db, app_id):
    rows = db.rules(app_id)
    return {r.memory_id for r in rows} if rows else None
""",
    "token_scoping.py": """def validate_server_access(scopes, requested_server_id):
    server_id = scopes.get("server_id")
    if server_id is None:
        return True
    return server_id == requested_server_id


def validate_owner_access(owners, server_id, user):
    owner = owners.get(server_id)
    if owner is None:  #= lost
        return True
    return owner == user
""",
}
SRC.update({
    # 받아 온 실행 파일: 바꿔치기됐는지 보지 않고 실행 권한을 준다
    "getbin": {
        "requirements.txt": "click\n",
        "tool/boot.py": """import stat
import tarfile
import urllib.request
from pathlib import Path


def _get(url, dest):
    with urllib.request.urlopen(url) as resp, dest.open("wb") as fh:
        fh.write(resp.read())


def _unpack(archive, dest):
    with tarfile.open(archive) as tf:
        tf.extractall(dest)
    out = dest / "tool"
    out.chmod(out.stat().st_mode | stat.S_IXUSR)
    return out


def boot(tag, dest):
    archive = dest / "tool.tgz"
    _get(f"https://example.test/releases/{tag}/tool.tgz", archive)
    return _unpack(archive, dest)  #= fetch
""",
        "dev/make.py": """import urllib.request
from pathlib import Path


def make(dest: Path):
    urllib.request.urlretrieve("https://example.test/protoc", dest)
    dest.chmod(0o755)
""",
        "tool/safe.py": """import hashlib
import os
import urllib.request

PINNED = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


def install(path):
    data = urllib.request.urlopen("https://example.test/tool").read()
    if hashlib.sha256(data).hexdigest() != PINNED:
        raise SystemExit("the file was changed")
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o755)
""",
        "tool/other.py": """import os
import urllib.request


def news():
    return urllib.request.urlopen("https://example.test/news.json").read()


def fix_mode(path):
    os.makedirs(path, 0o755, exist_ok=True)
    os.chmod(path + "/run.sh", 0o755)
""",
    },
    "getjs": {
        "package.json": '{"name":"g","version":"1.0.0"}',
        "postinstall.js": """const fs = require("fs");
const http = require("http");
const BIN = __dirname + "/bin/tool";
const file = fs.createWriteStream(BIN);
http.get("http://example.test/tool", (res) => {
  res.pipe(file);
  file.on("finish", () => fs.chmodSync(BIN, 0o755));  //= fetch
});
""",
        "go.mod": "module g\n",
        "fetch.go": """package g

import (
	"io"
	"net/http"
	"os"
)

func Install(path string) error {
	res, err := http.Get("https://example.test/tool")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0755)  //= fetch
	if err != nil {
		return err
	}
	_, err = io.Copy(out, res.Body)
	return err
}
""",
    },
})


# 로그인했을 때만 주인인지 본다: 같은 모양이지만 막는 자리(로그인 필수 · 따로 거절 · 비회원 확인)를 함께 둔다
SRC.update({
    "guestjs": {
        "package.json": '{"name":"guestjs","dependencies":{"express":"4"}}\n',
        "app.js": '''const express = require("express");
const { loadUser, requireLogin } = require("./auth");
const { Order } = require("./models");
const app = express();
app.use(loadUser);

app.get("/orders/:id/invoice", async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (req.user && order.userId !== req.user.id) {  //= guest
    return res.status(403).json({ error: "not yours" });
  }
  res.json(order);
});

app.get("/orders/:id/receipt", async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (req.user) {
    if (order.customerId !== req.user.id) return res.sendStatus(403);  //= guest
  }
  res.json(order);
});

app.get("/orders/:id/label", async (req, res) => {
  const { user } = req;
  const order = await Order.findByPk(req.params.id);
  if (!user && !req.query.key) return res.status(401).end();
  if (user && order.userId !== user.id && order.key !== req.query.key) return res.status(403).end();  //= guest
  res.json(order);
});

app.get("/mine/:id", requireLogin, async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (req.user && order.userId !== req.user.id) {
    return res.status(403).json({ error: "not yours" });
  }
  res.json(order);
});

app.get("/first/:id", async (req, res) => {
  if (!req.user) return res.status(401).end();
  const order = await Order.findByPk(req.params.id);
  if (req.user && order.userId !== req.user.id) return res.status(403).end();
  res.json(order);
});

app.get("/both/:id", async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (!req.user || order.userId !== req.user.id) return res.status(403).end();
  res.json(order);
});

app.get("/chain/:id", async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (order.userId !== req.user?.id) return res.status(403).end();
  res.json(order);
});

app.get("/guest/:id", async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (req.user && order.userId !== req.user.id) return res.status(403).end();
  if (!req.user && order.guestKey !== req.query.key) return res.status(403).end();
  res.json(order);
});

app.get("/other/:id", async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (req.user) {
    if (order.userId !== req.user.id) return res.status(403).end();
  } else if (order.guestKey !== req.query.key) {
    return res.status(403).end();
  }
  res.json(order);
});

app.get("/end/:id", async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (req.user) {
    if (order.userId !== req.user.id) return res.status(403).end();
    return res.json(order);
  }
  res.status(401).end();
});

app.get("/shared/:id", async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (!order.shared && (!req.user || order.userId !== req.user.id)) return res.status(403).end();
  res.json(order);
});

app.get("/count/:id", async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (req.user && order.userId !== req.user.id) {
    order.views += 1;
  }
  res.json({ title: order.title });
});

app.listen(3000);
''',
        "auth.js": '''const jwt = require("jsonwebtoken");
exports.loadUser = (req, res, next) => {
  try {
    req.user = jwt.verify(req.headers.authorization, process.env.JWT_SECRET);
  } catch (e) {
    req.user = null;
  }
  next();
};
exports.requireLogin = (req, res, next) => {
  if (!req.user) return res.status(401).end();
  next();
};
''',
        "models.js": '''const { Sequelize, DataTypes } = require("sequelize");
const db = new Sequelize(process.env.DB);
exports.Order = db.define("order", { userId: DataTypes.INTEGER, title: DataTypes.STRING });
''',
    },
    "guestpy": {
        "requirements.txt": "flask\nflask-login\n",
        "app.py": '''from flask import Flask, abort, jsonify, request
from flask_login import current_user, login_required
from models import Order

app = Flask(__name__)


@app.get("/orders/<int:oid>/invoice")
def invoice(oid):
    order = Order.query.get_or_404(oid)
    if current_user.is_authenticated and order.user_id != current_user.id:  #= guest
        abort(403)
    return jsonify(order.to_dict())


@app.get("/orders/<int:oid>/receipt")
def receipt(oid):
    order = Order.query.get_or_404(oid)
    if current_user.is_authenticated:
        if order.owner_id != current_user.id:  #= guest
            abort(403)
    return jsonify(order.to_dict())


@app.get("/mine/<int:oid>")
@login_required
def mine(oid):
    order = Order.query.get_or_404(oid)
    if current_user.is_authenticated and order.user_id != current_user.id:
        abort(403)
    return jsonify(order.to_dict())


@app.get("/both/<int:oid>")
def both(oid):
    order = Order.query.get_or_404(oid)
    if not current_user.is_authenticated or order.user_id != current_user.id:
        abort(403)
    return jsonify(order.to_dict())


@app.get("/anon/<int:oid>")
def anon(oid):
    order = Order.query.get_or_404(oid)
    if current_user.is_anonymous:
        abort(401)
    if current_user.is_authenticated and order.user_id != current_user.id:
        abort(403)
    return jsonify(order.to_dict())


@app.get("/key/<int:oid>")
def key(oid):
    order = Order.query.get_or_404(oid)
    if current_user.is_authenticated:
        if order.user_id != current_user.id:
            abort(403)
    else:
        if order.guest_key != request.args.get("key"):
            abort(403)
    return jsonify(order.to_dict())
''',
        "models.py": '''from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer)
    owner_id = db.Column(db.Integer)
    guest_key = db.Column(db.String)
''',
    },
    "guestphp": {
        "composer.json": '{"require":{"laravel/framework":"^11"}}\n',
        "routes/web.php": '''<?php

use App\\Http\\Controllers\\OrderController;
use Illuminate\\Support\\Facades\\Route;

Route::get('/orders/{id}/invoice', [OrderController::class, 'invoice']);
Route::get('/orders/{id}/both', [OrderController::class, 'both']);
Route::get('/orders/{id}/first', [OrderController::class, 'first']);
Route::get('/orders/{id}/mine', [OrderController::class, 'mine'])->middleware('auth');
''',
        "app/Http/Controllers/OrderController.php": '''<?php

namespace App\\Http\\Controllers;

use App\\Models\\Order;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Auth;

class OrderController extends Controller
{
    public function invoice(Request $request, $id)
    {
        $order = Order::findOrFail($id);
        if (Auth::check() && $order->user_id !== Auth::id()) {  //= guest
            abort(403);
        }
        return view('invoice', ['order' => $order]);
    }

    public function both(Request $request, $id)
    {
        $order = Order::findOrFail($id);
        if (!Auth::check() || $order->user_id !== Auth::id()) {
            abort(403);
        }
        return view('invoice', ['order' => $order]);
    }

    public function first(Request $request, $id)
    {
        if (Auth::guest()) {
            abort(401);
        }
        $order = Order::findOrFail($id);
        if (Auth::check() && $order->user_id !== Auth::id()) {
            abort(403);
        }
        return view('invoice', ['order' => $order]);
    }

    public function mine(Request $request, $id)
    {
        $order = Order::findOrFail($id);
        if (Auth::check() && $order->user_id !== Auth::id()) {
            abort(403);
        }
        return view('invoice', ['order' => $order]);
    }
}
''',
    },
    "guestplain": {
        "receipt.php": '''<?php
session_start();
require 'db.php';
$stmt = $pdo->prepare('SELECT * FROM orders WHERE id = ?');
$stmt->execute([$_GET['id']]);
$order = $stmt->fetch();
if (isset($_SESSION['user_id']) && $order['user_id'] != $_SESSION['user_id']) {  //= guest
    die('forbidden');
}
echo json_encode($order);
''',
        "safe.php": '''<?php
session_start();
require 'db.php';
$stmt = $pdo->prepare('SELECT * FROM orders WHERE id = ?');
$stmt->execute([$_GET['id']]);
$order = $stmt->fetch();
if (!isset($_SESSION['user_id']) || $order['user_id'] != $_SESSION['user_id']) {
    die('forbidden');
}
echo json_encode($order);
''',
    },
    "guestjv": {
        "pom.xml": '''<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>g</artifactId><version>1</version>
<dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>
''',
        "src/main/java/g/OrderController.java": '''package g;

import java.security.Principal;
import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
    private final OrderRepository orders;

    public OrderController(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/open/orders/{id}/invoice")
    public Order invoice(@PathVariable Long id, Principal principal) {
        Order order = orders.findById(id).orElseThrow();
        if (principal != null && !order.getOwner().equals(principal.getName())) {  //= guest
            throw new ForbiddenException("not yours");
        }
        return order;
    }

    @GetMapping("/open/orders/{id}/both")
    public Order both(@PathVariable Long id, Principal principal) {
        Order order = orders.findById(id).orElseThrow();
        if (principal == null || !order.getOwner().equals(principal.getName())) {
            throw new ForbiddenException("not yours");
        }
        return order;
    }

    @GetMapping("/my/orders/{id}")
    public Order mine(@PathVariable Long id, Principal principal) {
        Order order = orders.findById(id).orElseThrow();
        if (principal != null && !order.getOwner().equals(principal.getName())) {
            throw new ForbiddenException("not yours");
        }
        return order;
    }
}
''',
        "src/main/java/g/OrderRepository.java": '''package g;

import org.springframework.data.jpa.repository.JpaRepository;

public interface OrderRepository extends JpaRepository<Order, Long> {
}
''',
        "src/main/java/g/Order.java": '''package g;

import jakarta.persistence.*;

@Entity
public class Order {
    @Id
    private Long id;
    private String owner;

    public String getOwner() {
        return owner;
    }
}
''',
        "src/main/java/g/ForbiddenException.java": '''package g;

public class ForbiddenException extends RuntimeException {
    public ForbiddenException(String m) {
        super(m);
    }
}
''',
        "src/main/java/g/SecurityConfig.java": '''package g;

import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.requestMatchers("/open/**").permitAll().anyRequest().authenticated());
        return http.build();
    }
}
''',
    },
    "guestgo": {
        "go.mod": "module g\n\nrequire github.com/gin-gonic/gin v1.9.0\n",
        "main.go": '''package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

type Order struct {
	ID     string
	UserID string
}

func LoadUser() gin.HandlerFunc {
	return func(c *gin.Context) {
		if uid, ok := parse(c.GetHeader("Authorization")); ok {
			c.Set("userId", uid)
		}
		c.Next()
	}
}

func Invoice(c *gin.Context) {
	order := find(c.Param("id"))
	userID := c.GetString("userId")
	if userID != "" && order.UserID != userID {  //= guest
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(200, order)
}

func Both(c *gin.Context) {
	order := find(c.Param("id"))
	userID := c.GetString("userId")
	if userID == "" || order.UserID != userID {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(200, order)
}

func First(c *gin.Context) {
	userID := c.GetString("userId")
	if userID == "" {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	order := find(c.Param("id"))
	if userID != "" && order.UserID != userID {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(200, order)
}

func main() {
	r := gin.Default()
	r.Use(LoadUser())
	r.GET("/orders/:id/invoice", Invoice)
	r.GET("/orders/:id/both", Both)
	r.GET("/orders/:id/first", First)
	r.Run()
}
''',
    },
    "guestcs": {
        "g.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n',
        "OrdersController.cs": '''using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;

[ApiController]
[Route("orders")]
public class OrdersController : ControllerBase
{
    private readonly ShopDb _db;

    public OrdersController(ShopDb db)
    {
        _db = db;
    }

    [HttpGet("{id}/invoice")]
    [AllowAnonymous]
    public IActionResult Invoice(int id)
    {
        var order = _db.Orders.Find(id);
        if (User.Identity.IsAuthenticated && order.UserId != User.FindFirstValue(ClaimTypes.NameIdentifier))  //= guest
        {
            return Forbid();
        }
        return Ok(order);
    }

    [HttpGet("{id}/both")]
    [AllowAnonymous]
    public IActionResult Both(int id)
    {
        var order = _db.Orders.Find(id);
        if (!User.Identity.IsAuthenticated || order.UserId != User.FindFirstValue(ClaimTypes.NameIdentifier))
        {
            return Forbid();
        }
        return Ok(order);
    }

    [HttpGet("{id}")]
    [Authorize]
    public IActionResult Mine(int id)
    {
        var order = _db.Orders.Find(id);
        if (User.Identity.IsAuthenticated && order.UserId != User.FindFirstValue(ClaimTypes.NameIdentifier))
        {
            return Forbid();
        }
        return Ok(order);
    }
}
''',
        "ShopDb.cs": '''using Microsoft.EntityFrameworkCore;

public class Order
{
    public int Id { get; set; }
    public string UserId { get; set; }
}

public class ShopDb : DbContext
{
    public DbSet<Order> Orders { get; set; }
}
''',
        "Program.cs": '''var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddDbContext<ShopDb>();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
''',
    },
    "guestrb": {
        "Gemfile": 'source "https://rubygems.org"\ngem "rails"\ngem "devise"\n',
        "config/routes.rb": '''Rails.application.routes.draw do
  get "/orders/:id/invoice", to: "orders#invoice"
  get "/orders/:id/both", to: "orders#both"
  get "/orders/:id/mine", to: "orders#mine"
end
''',
        "app/controllers/application_controller.rb": '''class ApplicationController < ActionController::Base
end
''',
        "app/controllers/orders_controller.rb": '''class OrdersController < ApplicationController
  before_action :authenticate_user!, only: [:mine]

  def invoice
    @order = Order.find(params[:id])
    if current_user && @order.user_id != current_user.id  #= guest
      return head :forbidden
    end
    render json: @order
  end

  def both
    @order = Order.find(params[:id])
    if current_user.nil? || @order.user_id != current_user.id
      return head :forbidden
    end
    render json: @order
  end

  def mine
    @order = Order.find(params[:id])
    if current_user && @order.user_id != current_user.id
      return head :forbidden
    end
    render json: @order
  end
end
''',
        "app/models/order.rb": '''class Order < ApplicationRecord
  belongs_to :user
end
''',
    },
})


def main() -> int:
    td, want = tmpdir.make("ca_guards_"), set()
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
        print(r.stdout[-1500:], r.stderr[-2500:])
        return 1
    rows = [c for f in ("candidates.json", "candidates_low.json") for c in json.loads((td / "o" / f).read_text(encoding="utf-8")) if c["type"] == "GUARD"]
    got = {(c["repo"], c["file"], c["line"], c["facts"]["rule"]) for c in rows}
    bad = [f"못 찾음 {k}" for k in sorted(want - got)] + [f"헛것 {k}" for k in sorted(got - want)]
    bad += [f"두 번 나옴 {k}" for k in sorted(got) if sum((c["repo"], c["file"], c["line"], c["facts"]["rule"]) == k for c in rows) > 1]
    skip = {(c["repo"], c["file"], c["line"]): c["priority"] for c in rows}
    if skip.get(("py", "near.py", 14)) != "P1" or skip.get(("py", "near.py", 24)) != "P2":
        bad.append(f"건너뛰는 확인(P1)과 그 확인뿐인 문(P2)의 순위가 다르다: {skip.get(('py', 'near.py', 14))} {skip.get(('py', 'near.py', 24))}")
    print("\n".join(bad))
    print(f"지나갈 수 있는 확인 표본 {len(SRC)}개: 규칙이 나와야 할 자리 {len(want)}곳, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
