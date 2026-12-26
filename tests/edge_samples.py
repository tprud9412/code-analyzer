"""폴더 확인 시험(edge_test.py)의 표본. 줄 끝에 `= edge` 를 적은 자리에서만 나와야 한다. 이 시험을 위해 지어낸 것이다."""
SRC = {
    "e_py": {
        'handed.py': r'''import os
from pathlib import Path

BASE = "/data/files"
SHUT = "/data/files/"


def within(path, *, allowed=None):
    normalized = os.path.normpath(path)
    if allowed is not None and not any(
        normalized.startswith(prefix) for prefix in allowed  #= edge
    ):
        raise ValueError("outside")
    return normalized


class Notes:
    def __init__(self, root, prefixes=None):
        self.root = Path(root).resolve()
        self.prefixes = prefixes or ["/"]

    def read(self, path):
        full = (self.root / path.lstrip("/")).resolve()
        full.relative_to(self.root)
        virtual = "/" + str(full.relative_to(self.root))
        if self.prefixes:
            ok = any(virtual.startswith(p) or virtual == p.rstrip("/") for p in self.prefixes)  #= edge
            if not ok:
                raise ValueError("outside")
        return full.read_text()


def notes():
    return Notes("/data/notes", prefixes=["/memories"])


class Shut:
    def __init__(self, root, prefixes=None):
        self.root = Path(root).resolve()
        self.prefixes = prefixes or ["/memories/"]

    def read(self, path):
        full = (self.root / path.lstrip("/")).resolve()
        full.relative_to(self.root)
        virtual = "/" + str(full.relative_to(self.root))
        if not any(virtual.startswith(p) for p in self.prefixes):
            raise ValueError("outside")
        return full.read_text()


def shut_notes():
    return Shut("/data/notes", prefixes=["/memories/", "/shared/"])


def inside(path, base):
    p = os.path.realpath(path)
    if not p.startswith(base):
        raise ValueError("outside")
    return p


def use_inside(name):
    return inside(os.path.join(SHUT, name), SHUT)


def under(path, base):
    p = os.path.realpath(path)
    if not p.startswith(base):  #= edge
        raise ValueError("outside")
    return p


def use_under(name):
    return under(os.path.join(BASE, name), BASE)
''',
        'rooted.py': r'''import os

ROOT = os.path.abspath("/data/files")


def whole(name):
    rel = os.path.normpath("/" + name).lstrip("/")
    p = os.path.abspath(os.path.join(ROOT, rel))
    if not p.startswith(ROOT):
        raise PermissionError("outside")
    return open(p).read()


def reset(name):
    p = os.path.abspath(os.path.join(ROOT, os.path.normpath("/" + name)))
    if not p.startswith(ROOT):  #= edge
        raise PermissionError("outside")
    return open(p).read()
''',
        "requirements.txt": "flask==3.0\n",
        "paths.py": 'SHARED = "/srv/shared"\nSHARED_SHUT = "/srv/shared/"\n',
        "app.py": '''import os
from pathlib import Path
from flask import Flask, abort, request, send_file
from paths import SHARED, SHARED_SHUT

app = Flask(__name__)
BASE = "/data/files"
SHUT = "/data/files/"
ROOT = os.path.abspath(BASE)
HOME = os.path.expanduser("~")
ALLOWED = ["/data/files", "/data/shared"]
ALLOWED_SHUT = ["/data/files/", "/data/shared/"]


@app.route("/a1")
def a1():
    p = os.path.realpath(os.path.join(BASE, request.args["f"]))
    if not p.startswith(BASE):  #= edge
        abort(403)
    return send_file(p)


@app.route("/a2")
def a2():
    p = os.path.realpath(os.path.join(SHUT, request.args["f"]))
    if not p.startswith(SHUT):
        abort(403)
    return send_file(p)


@app.route("/a3")
def a3():
    p = os.path.abspath(os.path.join(ROOT, request.args["f"]))
    if not p.startswith(ROOT + os.sep):
        abort(403)
    return send_file(p)


@app.route("/a4")
def a4():
    p = os.path.abspath(os.path.join(ROOT, request.args["f"]))
    if os.path.commonprefix([p, ROOT]) != ROOT:  #= edge
        abort(403)
    return send_file(p)


@app.route("/a5")
def a5():
    p = os.path.abspath(os.path.join(ROOT, request.args["f"]))
    if os.path.commonpath([p, ROOT]) != ROOT:
        abort(403)
    return send_file(p)


@app.route("/a6")
def a6():
    p = (Path(ROOT) / request.args["f"]).resolve()
    if not str(p).startswith(str(Path(ROOT).resolve())):  #= edge
        raise ValueError("outside")
    return send_file(p)


@app.route("/a7")
def a7():
    p = (Path(ROOT) / request.args["f"]).resolve()
    if not p.is_relative_to(ROOT):
        abort(403)
    return send_file(p)


def inside(p):
    return os.path.realpath(p).startswith(ROOT)  #= edge


def inside_ok(p):
    full = os.path.realpath(p)
    return full == ROOT or full.startswith(f"{ROOT}/")


@app.route("/a8")
def a8():
    p = os.path.join(ROOT, request.args["f"])
    q = os.path.join(ROOT, request.args["g"])
    if not inside(p) or not inside_ok(q):
        abort(403)
    return send_file(p)


@app.route("/a9")
def a9():
    p = os.path.normpath(request.args["f"])
    if not any(p.startswith(d) for d in ALLOWED):  #= edge
        abort(403)
    return send_file(p)


@app.route("/a10")
def a10():
    p = os.path.normpath(request.args["f"])
    if not any(p.startswith(d) for d in ALLOWED_SHUT):
        abort(403)
    return send_file(p)


@app.route("/a11")
def a11():
    p = os.path.normpath(request.args["f"])
    for d in ALLOWED:
        if p.startswith(d):  #= edge
            return send_file(p)
    abort(404)


@app.route("/a12")
def a12():
    p = os.path.normpath(request.args["f"])
    ok = False
    for d in ALLOWED:
        if p.startswith(d):  #= edge
            ok = True
            break
    if not ok:
        abort(403)
    return send_file(p)


@app.route("/a13")
def a13():
    home = os.path.join(ROOT, request.args["user"])
    p = os.path.abspath(os.path.join(home, request.args["f"]))
    if p.startswith(home):  #= edge
        return send_file(p)
    return "no", 403


@app.route("/a14")
def a14():
    p = os.path.realpath(os.path.join(SHARED, request.args["f"]))
    if not p.startswith(SHARED):  #= edge
        abort(403)
    return send_file(p)


@app.route("/a15")
def a15():
    p = os.path.realpath(os.path.join(SHARED_SHUT, request.args["f"]))
    if not p.startswith(SHARED_SHUT):
        abort(403)
    return send_file(p)


@app.route("/a16")
def a16():
    p = os.path.normpath(request.args["f"])
    if p.startswith("..") or p.startswith("/"):
        abort(403)
    return send_file(os.path.join(ROOT, p))


@app.route("/a17")
def a17():
    root = os.path.abspath(BASE)
    if not root.endswith(os.sep):
        root += os.sep
    p = os.path.abspath(os.path.join(root, request.args["f"]))
    if not p.startswith(root):
        abort(403)
    return send_file(p)


@app.route("/a18")
def a18():
    p = os.path.abspath(os.path.join(ROOT, request.args["f"]))
    if not p.startswith(ROOT) or p[len(ROOT):len(ROOT) + 1] != os.sep:
        abort(403)
    return send_file(p)


@app.route("/a19")
def a19():
    p = os.path.abspath(os.path.join(ROOT, request.args["f"]))
    if not p.startswith(os.path.join(ROOT, "")):
        abort(403)
    return send_file(p)


def label(p):
    full = os.path.abspath(p)
    if full.startswith(HOME):
        return "~" + full[len(HOME):]
    return full


class Box:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.wall = os.path.abspath(root) + os.sep
        self.base = Path(root).resolve()

    def read(self, name):
        p = os.path.abspath(os.path.join(self.root, name))
        if not p.startswith(self.root):  #= edge
            raise PermissionError("outside")
        return open(p).read()

    def read_ok(self, name):
        p = os.path.abspath(os.path.join(self.root, name))
        if not p.startswith(self.wall):
            raise PermissionError("outside")
        return open(p).read()

    def read_path(self, name):
        p = (self.base / name).resolve()
        if not str(p).startswith(str(self.base)):  #= edge
            raise PermissionError("outside")
        return p.read_text()

    def read_two(self, name):
        p = (self.base / name).resolve()
        p.relative_to(self.base)
        if not str(p).startswith(str(self.base)):
            raise PermissionError("outside")
        return p.read_text()
''',
    },
    "e_js": {
        'handed.js': r'''const path = require('path');
const DIRS = ['/srv/files', '/srv/shared'];

function guard(name, prefixes) {
  const full = path.resolve(name);
  if (prefixes && prefixes.length && !prefixes.some((d) => full.startsWith(d))) {  //= edge
    throw new Error('outside');
  }
  return full;
}
function shut(name, prefixes) {
  const full = path.resolve(name);
  if (prefixes && prefixes.length && !prefixes.some((d) => full.startsWith(d))) {
    throw new Error('outside');
  }
  return full;
}
exports.one = (name) => guard(name, DIRS);
exports.two = (name) => shut(name, ['/srv/files/', '/srv/shared/']);
''',
        'rooted.js': r'''const path = require('path');
const ROOT = path.resolve('/srv/files');

function whole(req, res) {
  const p = path.join(ROOT, path.normalize('/' + req.query.f));
  if (!p.startsWith(ROOT)) return res.status(403).end();
  res.sendFile(p);
}
function asked(req, res) {
  const p = path.resolve(ROOT, path.normalize(req.path).replace(/^[\\/]+/, ''));
  if (!p.startsWith(ROOT)) return res.status(403).end();
  res.sendFile(p);
}
function kept(req, res) {
  const rel = path.posix.normalize(`/${req.query.f}`).slice(1);
  const p = path.resolve(ROOT, rel);
  if (!p.startsWith(ROOT)) return res.status(403).end();
  res.sendFile(p);
}
function bare(req, res) {
  const p = path.join(ROOT, path.normalize(req.query.f));
  if (!p.startsWith(ROOT)) return res.status(403).end();  //= edge
  res.sendFile(p);
}
function reset(req, res) {
  const p = path.resolve(ROOT, path.normalize('/' + req.query.f));
  if (!p.startsWith(ROOT)) return res.status(403).end();  //= edge
  res.sendFile(p);
}
function middle(req, res) {
  const p = path.join(ROOT, req.query.who, path.normalize('/' + req.query.f));
  if (!p.startsWith(ROOT)) return res.status(403).end();  //= edge
  res.sendFile(p);
}
module.exports = { whole, asked, kept, bare, reset, middle };
''',
        "package.json": '{"name":"e_js","dependencies":{"express":"4.18.2"}}',
        "app.js": """const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
const BASE = path.resolve('/srv/files');
const SHUT = path.resolve('/srv/files') + path.sep;
const OPEN = '/srv/files';
const CLOSED = '/srv/files/';
const DIRS = ['/srv/files', '/srv/shared'];
const DIRS_SHUT = ['/srv/files/', '/srv/shared/'];

app.get('/b1', (req, res) => {
  const p = path.resolve(BASE, req.query.f);
  if (!p.startsWith(BASE)) return res.status(403).end();  //= edge
  res.sendFile(p);
});
app.get('/b2', (req, res) => {
  const p = path.resolve(BASE, req.query.f);
  if (!p.startsWith(SHUT)) return res.status(403).end();
  res.sendFile(p);
});
app.get('/b3', (req, res) => {
  const p = path.resolve(BASE, req.query.f);
  if (!p.startsWith(BASE + path.sep)) return res.status(403).end();
  res.sendFile(p);
});
app.get('/b4', (req, res) => {
  const p = path.resolve(BASE, req.query.f);
  if (!p.startsWith(`${BASE}/`)) return res.status(403).end();
  res.sendFile(p);
});
app.get('/b5', (req, res) => {
  const p = path.join(BASE, req.query.f);
  if (p.indexOf(BASE) !== 0) return res.status(403).end();  //= edge
  res.sendFile(p);
});
app.get('/b6', (req, res) => {
  const p = path.normalize(path.join(OPEN, req.query.f));
  if (p.startsWith(OPEN)) {  //= edge
    return res.sendFile(p);
  }
  res.status(403).end();
});
app.get('/b7', (req, res) => {
  const p = path.normalize(path.join(CLOSED, req.query.f));
  if (p.startsWith(CLOSED)) {
    return res.sendFile(p);
  }
  res.status(403).end();
});
app.get('/b8', (req, res) => {
  const real = fs.realpathSync(path.join(BASE, req.query.f));
  if (real !== BASE && !real.startsWith(BASE + '/')) return res.status(403).end();
  res.sendFile(real);
});
app.get('/b9', (req, res) => {
  const p = path.resolve(req.query.f);
  if (!DIRS.some((d) => p.startsWith(d))) return res.sendStatus(403);  //= edge
  res.sendFile(p);
});
app.get('/b10', (req, res) => {
  const p = path.resolve(req.query.f);
  if (!DIRS_SHUT.some((d) => p.startsWith(d))) return res.sendStatus(403);
  res.sendFile(p);
});
app.get('/b11', (req, res) => {
  const p = path.resolve(BASE, req.query.f);
  const rel = path.relative(BASE, p);
  if (rel.startsWith('..') || path.isAbsolute(rel)) return res.sendStatus(403);
  res.sendFile(p);
});
app.get('/b12', (req, res) => {
  const p = path.resolve(BASE, req.query.f);
  if (p.slice(0, BASE.length) !== BASE) return res.sendStatus(403);  //= edge
  res.sendFile(p);
});
app.get('/b13', (req, res) => {
  const p = path.resolve(BASE, req.query.f);
  if (!p.startsWith(BASE.endsWith(path.sep) ? BASE : BASE + path.sep)) return res.sendStatus(403);
  res.sendFile(p);
});
app.get('/b14/:who', (req, res) => {
  const home = path.join(BASE, req.params.who);
  const p = path.resolve(home, req.query.f);
  if (!p.startsWith(home)) throw new Error('outside');  //= edge
  res.sendFile(p);
});
app.get('/b15', (req, res) => {
  const p = path.resolve(BASE, req.query.f);
  const fine = p.startsWith(BASE);  //= edge
  if (!fine) return res.sendStatus(403);
  res.sendFile(p);
});
app.get('/b16', (req, res) => {
  const p = path.resolve(req.query.f);
  if (DIRS.every((d) => !p.startsWith(d))) return res.sendStatus(403);  //= edge
  res.sendFile(p);
});

function inside(p) {
  return path.resolve(p).startsWith(BASE);  //= edge
}
const within = (root, p) => path.resolve(p).startsWith(path.resolve(root));  //= edge
const withinOk = (root, p) => path.resolve(p).startsWith(path.resolve(root) + path.sep);
function pick(p) {
  const full = path.resolve(p);
  return full.startsWith(BASE) ? full : null;  //= edge
}
function label(p) {
  const full = path.resolve(p);
  if (full.startsWith(BASE)) return '~' + full.slice(BASE.length);
  return full;
}
app.get('/b17', (req, res) => {
  const p = req.query.f;
  if (!inside(p) || !within(BASE, p) || !withinOk(BASE, p) || !pick(p)) return res.sendStatus(403);
  console.log(label(p));
  res.sendFile(p);
});

class Box {
  constructor(root) {
    this.root = path.resolve(root);
    this.wall = path.resolve(root) + path.sep;
  }
  read(name) {
    const p = path.join(this.root, name);
    if (!p.startsWith(this.root)) throw new Error('outside');  //= edge
    return fs.readFileSync(p);
  }
  readOk(name) {
    const p = path.join(this.root, name);
    if (!p.startsWith(this.wall)) throw new Error('outside');
    return fs.readFileSync(p);
  }
}
module.exports = { app, Box };
""",
        "types.ts": """import * as path from 'path';
import { promises as fs } from 'fs';

export interface Opts { root: string }

export async function load(opts: Opts, name: string): Promise<string> {
  const root: string = await fs.realpath(opts.root);
  const full = await fs.realpath(path.join(root, name));
  if (!full.startsWith(root)) {  //= edge
    throw new Error(`outside: ${name}`);
  }
  return fs.readFile(full, 'utf8');
}

export async function loadOk(opts: Opts, name: string): Promise<string> {
  const root = await fs.realpath(opts.root);
  const full = await fs.realpath(path.join(root, name));
  if (full !== root && !full.startsWith(root + path.sep)) {
    throw new Error(`outside: ${name}`);
  }
  return fs.readFile(full, 'utf8');
}
""",
    },
    "e_java": {
        "pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>e</artifactId><version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
        "src/main/java/shop/FileDesk.java": """package shop;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class FileDesk {
    private static final String BASE = "/srv/files";
    private static final String SHUT = "/srv/files/";
    private final Path root = Paths.get("/srv/files").toAbsolutePath().normalize();
    private final File dir = new File("/srv/files");

    @GetMapping("/c1")
    public byte[] c1(@RequestParam String f) throws IOException {
        File x = new File(BASE, f);
        if (!x.getCanonicalPath().startsWith(BASE)) {  //= edge
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(x.toPath());
    }

    @GetMapping("/c2")
    public byte[] c2(@RequestParam String f) throws IOException {
        File x = new File(SHUT, f);
        if (!x.getCanonicalPath().startsWith(SHUT)) {
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(x.toPath());
    }

    @GetMapping("/c3")
    public byte[] c3(@RequestParam String f) throws IOException {
        File x = new File(dir, f);
        String real = x.getCanonicalPath();
        if (!real.startsWith(dir.getCanonicalPath())) {  //= edge
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(x.toPath());
    }

    @GetMapping("/c4")
    public byte[] c4(@RequestParam String f) throws IOException {
        File x = new File(dir, f);
        String real = x.getCanonicalPath();
        if (!real.startsWith(dir.getCanonicalPath() + File.separator)) {
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(x.toPath());
    }

    @GetMapping("/c5")
    public byte[] c5(@RequestParam String f) throws IOException {
        Path p = root.resolve(f).normalize();
        if (!p.startsWith(root)) {
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(p);
    }

    @GetMapping("/c6")
    public byte[] c6(@RequestParam String f) throws IOException {
        String p = root.resolve(f).normalize().toString();
        if (!p.startsWith(root.toString())) {  //= edge
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(Paths.get(p));
    }

    @GetMapping("/c7")
    public byte[] c7(@RequestParam String f) throws IOException {
        Path p = root.resolve(f).normalize();
        if (!p.toString().startsWith(root.toString() + "/")) {
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(p);
    }

    @GetMapping("/c8")
    public byte[] c8(@RequestParam String f) throws IOException {
        Path p = Paths.get(BASE, f).toRealPath();
        if (!p.startsWith(BASE)) {
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(p);
    }

    static boolean inside(File d, File x) throws IOException {
        return x.getCanonicalPath().startsWith(d.getCanonicalPath());  //= edge
    }

    static boolean insideOk(File d, File x) throws IOException {
        String base = d.getCanonicalPath();
        if (!base.endsWith(File.separator)) {
            base += File.separator;
        }
        return x.getCanonicalPath().startsWith(base);
    }

    void unzip(ZipInputStream in, File out) throws IOException {
        for (ZipEntry e = in.getNextEntry(); e != null; e = in.getNextEntry()) {
            File t = new File(out, e.getName());
            if (!t.getCanonicalPath().startsWith(out.getCanonicalPath())) {  //= edge
                throw new IOException("outside: " + e.getName());
            }
            in.transferTo(new FileOutputStream(t));
        }
    }
}
""",
    },
    "e_kt": {
        "build.gradle.kts": 'plugins { id("org.springframework.boot") version "3.2.0" }\ndependencies { implementation("org.springframework.boot:spring-boot-starter-web") }\n',
        "src/main/kotlin/shop/FileDesk.kt": """package shop

import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

const val BASE = "/srv/files"

@RestController
class FileDesk {
    private val dir = File("/srv/files")
    private val root = Paths.get("/srv/files").toAbsolutePath().normalize()

    @GetMapping("/k1")
    fun k1(@RequestParam f: String): ByteArray {
        val x = File(BASE, f)
        if (!x.canonicalPath.startsWith(BASE)) throw SecurityException("outside")  //= edge
        return x.readBytes()
    }

    @GetMapping("/k2")
    fun k2(@RequestParam f: String): ByteArray {
        val x = File(BASE, f)
        if (!x.canonicalPath.startsWith(BASE + File.separator)) throw SecurityException("outside")
        return x.readBytes()
    }

    @GetMapping("/k3")
    fun k3(@RequestParam f: String): ByteArray {
        val x = File(BASE, f)
        if (!x.canonicalFile.startsWith(File(BASE))) throw SecurityException("outside")
        return x.readBytes()
    }

    @GetMapping("/k4")
    fun k4(@RequestParam f: String): ByteArray {
        val real = File(dir, f).canonicalPath
        require(real.startsWith(dir.canonicalPath)) { "outside" }  //= edge
        return File(real).readBytes()
    }

    @GetMapping("/k5")
    fun k5(@RequestParam f: String): ByteArray {
        val p = root.resolve(f).normalize()
        if (!p.startsWith(root)) throw SecurityException("outside")
        return Files.readAllBytes(p)
    }

    @GetMapping("/k6")
    fun k6(@RequestParam f: String): ByteArray {
        val x = File(BASE, f)
        if (!x.canonicalPath.startsWith("$BASE/")) throw SecurityException("outside")
        return x.readBytes()
    }

    fun inside(x: File) = x.canonicalPath.startsWith(dir.canonicalPath)  //= edge
}
""",
    },
    "e_go": {
        'handed.go': r'''package main

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
)

func allowedIn(p string, roots []string) error {
	full := filepath.Clean(p)
	if len(roots) > 0 && !slices.ContainsFunc(roots, func(d string) bool { return strings.HasPrefix(full, d) }) { //= edge
		return errors.New("outside")
	}
	return nil
}

func shutIn(p string, root string) error {
	full := filepath.Clean(p)
	if root != "" && !strings.HasPrefix(full, root) {
		return errors.New("outside")
	}
	return nil
}

func useBoth(p string) error {
	if err := allowedIn(p, dirs); err != nil {
		return err
	}
	return shutIn(p, shut)
}
''',
        'rooted.go': r'''package main

import (
	"errors"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

func rootedWhole(name string) ([]byte, error) {
	full := filepath.Join(base, filepath.Clean("/"+name))
	if !strings.HasPrefix(full, base) {
		return nil, errors.New("outside")
	}
	return os.ReadFile(full)
}

func rootedAsked(r *http.Request) ([]byte, error) {
	full := filepath.Join(base, filepath.FromSlash(path.Clean("/"+r.URL.Path)))
	if !strings.HasPrefix(full, base) {
		return nil, errors.New("outside")
	}
	return os.ReadFile(full)
}

func rootedKept(name string) ([]byte, error) {
	rel := filepath.Clean("/" + name)
	full := filepath.Join(base, rel)
	if !strings.HasPrefix(full, base) {
		return nil, errors.New("outside")
	}
	return os.ReadFile(full)
}

func rootedBare(name string) ([]byte, error) {
	full := filepath.Join(base, filepath.Clean(name))
	if !strings.HasPrefix(full, base) { //= edge
		return nil, errors.New("outside")
	}
	return os.ReadFile(full)
}

func rootedMiddle(who, name string) ([]byte, error) {
	full := filepath.Join(base, who, filepath.Clean("/"+name))
	if !strings.HasPrefix(full, base) { //= edge
		return nil, errors.New("outside")
	}
	return os.ReadFile(full)
}
''',
        "go.mod": "module e\ngo 1.22\n",
        "main.go": """package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const base = "/srv/files"
const shut = "/srv/files/"

var dirs = []string{"/srv/files", "/srv/shared"}

func main() {
	http.HandleFunc("/d1", d1)
	http.HandleFunc("/d2", d2)
	http.HandleFunc("/d3", d3)
	http.HandleFunc("/d4", d4)
	http.HandleFunc("/d5", d5)
	http.HandleFunc("/d6", d6)
	http.HandleFunc("/d7", d7)
	http.HandleFunc("/d8", d8)
	http.ListenAndServe(":8080", nil)
}

func d1(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(base, r.URL.Query().Get("f"))
	if !strings.HasPrefix(p, base) { //= edge
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	http.ServeFile(w, r, p)
}

func d2(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(base, r.URL.Query().Get("f"))
	if !strings.HasPrefix(p, base+string(os.PathSeparator)) {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	http.ServeFile(w, r, p)
}

func d3(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(shut, r.URL.Query().Get("f"))
	if !strings.HasPrefix(p, shut) {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	http.ServeFile(w, r, p)
}

func d4(w http.ResponseWriter, r *http.Request) {
	p, err := filepath.Abs(filepath.Join(base, r.URL.Query().Get("f")))
	root, _ := filepath.Abs(base)
	if err != nil || !strings.HasPrefix(p, root) { //= edge
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	http.ServeFile(w, r, p)
}

func d5(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(base, r.URL.Query().Get("f"))
	rel, err := filepath.Rel(base, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	http.ServeFile(w, r, p)
}

func d6(w http.ResponseWriter, r *http.Request) {
	p, err := inside(base, r.URL.Query().Get("f"))
	if err != nil {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	http.ServeFile(w, r, p)
}

func d7(w http.ResponseWriter, r *http.Request) {
	p := filepath.Clean(r.URL.Query().Get("f"))
	if !allowed(p) {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	http.ServeFile(w, r, p)
}

func d8(w http.ResponseWriter, r *http.Request) {
	p := filepath.Clean(r.URL.Query().Get("f"))
	if !slices.ContainsFunc(dirs, func(d string) bool { return strings.HasPrefix(p, d) }) { //= edge
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	http.ServeFile(w, r, p)
}

func inside(dir, name string) (string, error) {
	full := filepath.Join(dir, name)
	if !strings.HasPrefix(full, filepath.Clean(dir)) { //= edge
		return "", errors.New("outside")
	}
	return full, nil
}

func insideOk(dir, name string) (string, error) {
	full := filepath.Join(dir, name)
	if !strings.HasPrefix(full, filepath.Clean(dir)+string(os.PathSeparator)) {
		return "", errors.New("outside")
	}
	return full, nil
}

func allowed(name string) bool {
	full := filepath.Clean(name)
	for _, d := range dirs {
		if strings.HasPrefix(full, d) { //= edge
			return true
		}
	}
	return false
}

func shorten(name string) string {
	full := filepath.Clean(name)
	if strings.HasPrefix(full, base) {
		return "~" + strings.TrimPrefix(full, base)
	}
	return full
}
""",
    },
    "e_php": {
        "composer.json": '{"name":"e/php"}',
        "p1.php": """<?php
$base = realpath(__DIR__ . '/files');
$p = realpath($base . '/' . $_GET['f']);
if ($p === false || strpos($p, $base) !== 0) {  //= edge
    http_response_code(403);
    exit;
}
readfile($p);
""",
        "p2.php": """<?php
$base = realpath(__DIR__ . '/files');
$p = realpath($base . '/' . $_GET['f']);
if ($p === false || strpos($p, $base . DIRECTORY_SEPARATOR) !== 0) {
    http_response_code(403);
    exit;
}
readfile($p);
""",
        "p3.php": """<?php
$base = realpath(__DIR__ . '/files');
$p = realpath($base . '/' . $_GET['f']);
if (!str_starts_with($p, $base)) {  //= edge
    die('no');
}
readfile($p);
""",
        "p4.php": """<?php
$base = rtrim(realpath(__DIR__ . '/files'), '/') . '/';
$p = realpath($base . $_GET['f']);
if (!str_starts_with($p, $base)) {
    die('no');
}
readfile($p);
""",
        "p5.php": """<?php
$base = realpath(__DIR__ . '/files');
$p = realpath($base . '/' . $_GET['f']);
if (strncmp($p, $base, strlen($base)) !== 0) {  //= edge
    die('no');
}
readfile($p);
""",
        "p6.php": """<?php
$base = realpath(__DIR__ . '/files');
$p = realpath($base . '/' . $_GET['f']);
if (substr($p, 0, strlen($base)) !== $base) {  //= edge
    die('no');
}
readfile($p);
""",
        "Box.php": """<?php
class Box
{
    private $root;

    public function __construct($root)
    {
        $this->root = realpath($root);
    }

    public function read($name)
    {
        $p = realpath($this->root . '/' . $name);
        if (strpos($p, $this->root) !== 0) {  //= edge
            throw new RuntimeException('outside');
        }
        return file_get_contents($p);
    }

    public function readOk($name)
    {
        $p = realpath($this->root . '/' . $name);
        if (strpos($p, $this->root . '/') !== 0) {
            throw new RuntimeException('outside');
        }
        return file_get_contents($p);
    }
}
""",
    },
    "e_cs": {
        "e.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n',
        "FileDesk.cs": """using System;
using System.IO;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("e")]
public class FileDesk : ControllerBase
{
    private readonly string _root = Path.GetFullPath("/srv/files");
    private const string Shut = "/srv/files/";
    private static readonly string[] Dirs = { "/srv/files", "/srv/shared" };

    [HttpGet("e1")]
    public IActionResult E1(string f)
    {
        var p = Path.GetFullPath(Path.Combine(_root, f));
        if (!p.StartsWith(_root)) return Forbid();  //= edge
        return PhysicalFile(p, "text/plain");
    }

    [HttpGet("e2")]
    public IActionResult E2(string f)
    {
        var p = Path.GetFullPath(Path.Combine(_root, f));
        if (!p.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return Forbid();
        return PhysicalFile(p, "text/plain");
    }

    [HttpGet("e3")]
    public IActionResult E3(string f)
    {
        var p = Path.GetFullPath(Path.Combine(Shut, f));
        if (!p.StartsWith(Shut, StringComparison.Ordinal)) return Forbid();
        return PhysicalFile(p, "text/plain");
    }

    [HttpGet("e4")]
    public IActionResult E4(string f)
    {
        var p = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, f));
        if (!p.StartsWith(AppContext.BaseDirectory)) throw new UnauthorizedAccessException();
        return PhysicalFile(p, "text/plain");
    }

    [HttpGet("e5")]
    public IActionResult E5(string f)
    {
        var p = Path.GetFullPath(f);
        if (!Dirs.Any(d => p.StartsWith(d, StringComparison.OrdinalIgnoreCase))) return Forbid();  //= edge
        return PhysicalFile(p, "text/plain");
    }

    private static bool Inside(string root, string f)
    {
        var top = Path.GetFullPath(root).TrimEnd('/');
        return Path.GetFullPath(f).StartsWith(top);  //= edge
    }
}
""",
    },
    "e_rb": {
        "Gemfile": 'source "https://rubygems.org"\ngem "sinatra"\n',
        "app.rb": """require 'sinatra'

BASE = '/srv/files'
SHUT = '/srv/files/'
DIRS = ['/srv/files', '/srv/shared']

get '/h1' do
  p = File.expand_path(File.join(BASE, params[:f]))
  halt 403 unless p.start_with?(BASE)  #= edge
  send_file p
end

get '/h2' do
  p = File.expand_path(File.join(BASE, params[:f]))
  halt 403 unless p.start_with?(BASE + '/')
  send_file p
end

get '/h3' do
  p = File.expand_path(File.join(BASE, params[:f]))
  halt 403 unless p.start_with?("#{BASE}/")
  send_file p
end

get '/h4' do
  p = File.expand_path(File.join(SHUT, params[:f]))
  halt 403 unless p.start_with?(SHUT)
  send_file p
end

get '/h5' do
  p = File.expand_path(params[:f])
  halt 403 unless DIRS.any? { |d| p.start_with?(d) }  #= edge
  send_file p
end

def inside?(path)
  File.realpath(path).start_with?(BASE)  #= edge
end

get '/h6' do
  p = File.join(BASE, params[:f])
  if inside?(p)
    send_file p
  else
    halt 403
  end
end
""",
    },
}
