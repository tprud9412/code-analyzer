"""갈래마다 담는 값이 다른 자리의 표본. RUN:유형 은 밖에서 보낸 값이 닿는 줄, NOT:유형 은 그 앞에서 모두 덮어쓴 줄.

branch: 갈래마다 하나씩만 보낸 값을 담는다 · 갈래 뒤에서 덮는다 · 모든 갈래가 덮는다
turn: 칸 하나만 덮기 · 겹친 반복문 · 이름 붙은 break · 먼저 떠나는 갈래 · 예외 · 블록 안의 같은 이름 · 이어 붙이기
bind: 선언의 오른쪽에서 바깥의 것에 담는다 (err := c.Bind(&r) 가 새로 만든 이름은 err 뿐이다)
"""

SRC = {
    'branch_js': {
        'package.json': """{"name": "w_js", "dependencies": {"express": "4"}}""",
        'app.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');
const app = express();
const BASE = '/srv/files';
const log = (x) => console.log(x);

const m = Number(process.env.M);
const xs = [];
function work() { return JSON.parse('{}'); }

app.get('/1', (req, res) => {
  let d = 'x';
  if (m) {
    d = req.query.q;
  } else {
    d = 'v2';
  }
  exec('ls ' + d); // RUN:CMDI ifelse1
});
app.get('/2', (req, res) => {
  let d = 'x';
  if (m) {
    d = 'v1';
  } else {
    d = req.query.q;
  }
  exec('ls ' + d); // RUN:CMDI ifelse2
});
app.get('/3', (req, res) => {
  let d = 'x';
  if (m) {
    d = req.query.q;
  } else {
    d = req.query.q;
  }
  d = 'z';
  exec('ls ' + d); // NOT:CMDI ifelseafter
});
app.get('/4', (req, res) => {
  let d = 'x';
  d = req.query.q;
  if (m) {
    d = 'v1';
  } else {
    d = 'v2';
  }
  exec('ls ' + d); // NOT:CMDI ifelseall
});
app.get('/5', (req, res) => {
  let d = 'x';
  if (m === 1) {
    d = req.query.q;
  } else if (m === 2) {
    d = 'v2';
  } else {
    d = 'v3';
  }
  exec('ls ' + d); // RUN:CMDI elseif1
});
app.get('/6', (req, res) => {
  let d = 'x';
  if (m === 1) {
    d = 'v1';
  } else if (m === 2) {
    d = req.query.q;
  } else {
    d = 'v3';
  }
  exec('ls ' + d); // RUN:CMDI elseif2
});
app.get('/7', (req, res) => {
  let d = 'x';
  if (m === 1) {
    d = 'v1';
  } else if (m === 2) {
    d = 'v2';
  } else {
    d = req.query.q;
  }
  exec('ls ' + d); // RUN:CMDI elseif3
});
app.get('/8', (req, res) => {
  let d = 'x';
  if (m === 1) {
    d = req.query.q;
  } else if (m === 2) {
    d = req.query.q;
  } else {
    d = req.query.q;
  }
  d = 'z';
  exec('ls ' + d); // NOT:CMDI elseifafter
});
app.get('/9', (req, res) => {
  let d = 'x';
  d = req.query.q;
  if (m === 1) {
    d = 'v1';
  } else if (m === 2) {
    d = 'v2';
  } else {
    d = 'v3';
  }
  exec('ls ' + d); // NOT:CMDI elseifall
});
app.get('/10', (req, res) => {
  let d = 'x';
  if (m) d = req.query.q;
  else d = 'v2';
  exec('ls ' + d); // RUN:CMDI bare1
});
app.get('/11', (req, res) => {
  let d = 'x';
  if (m) d = 'v1';
  else d = req.query.q;
  exec('ls ' + d); // RUN:CMDI bare2
});
app.get('/12', (req, res) => {
  let d = 'x';
  if (m) d = req.query.q;
  else d = req.query.q;
  d = 'z';
  exec('ls ' + d); // NOT:CMDI bareafter
});
app.get('/13', (req, res) => {
  let d = 'x';
  d = req.query.q;
  if (m) d = 'v1';
  else d = 'v2';
  exec('ls ' + d); // NOT:CMDI bareall
});
app.get('/14', (req, res) => {
  let d = 'x';
  switch (m) {
    case 1:
      d = req.query.q;
      break;
    case 2:
      d = 'v2';
      break;
    default:
      d = 'v3';
  }
  exec('ls ' + d); // RUN:CMDI switch1
});
app.get('/15', (req, res) => {
  let d = 'x';
  switch (m) {
    case 1:
      d = 'v1';
      break;
    case 2:
      d = req.query.q;
      break;
    default:
      d = 'v3';
  }
  exec('ls ' + d); // RUN:CMDI switch2
});
app.get('/16', (req, res) => {
  let d = 'x';
  switch (m) {
    case 1:
      d = 'v1';
      break;
    case 2:
      d = 'v2';
      break;
    default:
      d = req.query.q;
  }
  exec('ls ' + d); // RUN:CMDI switch3
});
app.get('/17', (req, res) => {
  let d = 'x';
  switch (m) {
    case 1:
      d = req.query.q;
      break;
    case 2:
      d = req.query.q;
      break;
    default:
      d = req.query.q;
  }
  d = 'z';
  exec('ls ' + d); // NOT:CMDI switchafter
});
app.get('/18', (req, res) => {
  let d = 'x';
  d = req.query.q;
  switch (m) {
    case 1:
      d = 'v1';
      break;
    case 2:
      d = 'v2';
      break;
    default:
      d = 'v3';
  }
  exec('ls ' + d); // NOT:CMDI switchall
});
app.get('/19', (req, res) => {
  let d = 'x';
  try {
    work();
    d = req.query.q;
  } catch (e) {
    d = 'v2';
  }
  exec('ls ' + d); // RUN:CMDI trycatch1
});
app.get('/20', (req, res) => {
  let d = 'x';
  try {
    work();
    d = 'v1';
  } catch (e) {
    d = req.query.q;
  }
  exec('ls ' + d); // RUN:CMDI trycatch2
});
app.get('/21', (req, res) => {
  let d = 'x';
  try {
    work();
    d = req.query.q;
  } catch (e) {
    d = req.query.q;
  }
  d = 'z';
  exec('ls ' + d); // NOT:CMDI trycatchafter
});
app.get('/22', (req, res) => {
  let d = 'x';
  for (const x of xs) {
    if (x.a) {
      d = req.query.q;
      break;
    }
    d = 'v2';
  }
  exec('ls ' + d); // RUN:CMDI loop1
});
app.get('/23', (req, res) => {
  let d = 'x';
  for (const x of xs) {
    if (x.a) {
      d = 'v1';
      break;
    }
    d = req.query.q;
  }
  exec('ls ' + d); // RUN:CMDI loop2
});
app.get('/24', (req, res) => {
  let d = 'x';
  for (const x of xs) {
    if (x.a) {
      d = req.query.q;
      break;
    }
    d = req.query.q;
  }
  d = 'z';
  exec('ls ' + d); // NOT:CMDI loopafter
});
app.get('/25', (req, res) => {
  let d = 'x';
  if (m) {
    if (xs.length) {
      d = req.query.q;
    } else {
      d = 'v2';
    }
  } else {
    d = 'v3';
  }
  exec('ls ' + d); // RUN:CMDI nested1
});
app.get('/26', (req, res) => {
  let d = 'x';
  if (m) {
    if (xs.length) {
      d = 'v1';
    } else {
      d = req.query.q;
    }
  } else {
    d = 'v3';
  }
  exec('ls ' + d); // RUN:CMDI nested2
});
app.get('/27', (req, res) => {
  let d = 'x';
  if (m) {
    if (xs.length) {
      d = 'v1';
    } else {
      d = 'v2';
    }
  } else {
    d = req.query.q;
  }
  exec('ls ' + d); // RUN:CMDI nested3
});
app.get('/28', (req, res) => {
  let d = 'x';
  if (m) {
    if (xs.length) {
      d = req.query.q;
    } else {
      d = req.query.q;
    }
  } else {
    d = req.query.q;
  }
  d = 'z';
  exec('ls ' + d); // NOT:CMDI nestedafter
});
app.get('/29', (req, res) => {
  let d = 'x';
  d = req.query.q;
  if (m) {
    if (xs.length) {
      d = 'v1';
    } else {
      d = 'v2';
    }
  } else {
    d = 'v3';
  }
  exec('ls ' + d); // NOT:CMDI nestedall
});
app.listen(3000);
""",
    },
    'branch_py': {
        'requirements.txt': """flask==3.0
""",
        'app.py': """import base64
import os
import re
from urllib.parse import unquote
from flask import Flask, abort, request
app = Flask(__name__)
BASE = '/srv/files'
m = 1
xs = []
MODE = os.environ.get('MODE')


def work():
    return int('1')


@app.route('/1')
def f1():
    d = 'x'
    if m:
        d = request.args.get('q')
    else:
        d = 'v2'
    os.system('ls ' + d) # RUN:CMDI ifelse1
    return 'ok'


@app.route('/2')
def f2():
    d = 'x'
    if m:
        d = 'v1'
    else:
        d = request.args.get('q')
    os.system('ls ' + d) # RUN:CMDI ifelse2
    return 'ok'


@app.route('/3')
def f3():
    d = 'x'
    if m:
        d = request.args.get('q')
    else:
        d = request.args.get('q')
    d = 'z'
    os.system('ls ' + d) # NOT:CMDI ifelseafter
    return 'ok'


@app.route('/4')
def f4():
    d = 'x'
    d = request.args.get('q')
    if m:
        d = 'v1'
    else:
        d = 'v2'
    os.system('ls ' + d) # NOT:CMDI ifelseall
    return 'ok'


@app.route('/5')
def f5():
    d = 'x'
    if m == 1:
        d = request.args.get('q')
    elif m == 2:
        d = 'v2'
    else:
        d = 'v3'
    os.system('ls ' + d) # RUN:CMDI elseif1
    return 'ok'


@app.route('/6')
def f6():
    d = 'x'
    if m == 1:
        d = 'v1'
    elif m == 2:
        d = request.args.get('q')
    else:
        d = 'v3'
    os.system('ls ' + d) # RUN:CMDI elseif2
    return 'ok'


@app.route('/7')
def f7():
    d = 'x'
    if m == 1:
        d = 'v1'
    elif m == 2:
        d = 'v2'
    else:
        d = request.args.get('q')
    os.system('ls ' + d) # RUN:CMDI elseif3
    return 'ok'


@app.route('/8')
def f8():
    d = 'x'
    if m == 1:
        d = request.args.get('q')
    elif m == 2:
        d = request.args.get('q')
    else:
        d = request.args.get('q')
    d = 'z'
    os.system('ls ' + d) # NOT:CMDI elseifafter
    return 'ok'


@app.route('/9')
def f9():
    d = 'x'
    d = request.args.get('q')
    if m == 1:
        d = 'v1'
    elif m == 2:
        d = 'v2'
    else:
        d = 'v3'
    os.system('ls ' + d) # NOT:CMDI elseifall
    return 'ok'


@app.route('/10')
def f10():
    d = 'x'
    match m:
        case 1:
            d = request.args.get('q')
        case 2:
            d = 'v2'
        case _:
            d = 'v3'
    os.system('ls ' + d) # RUN:CMDI match1
    return 'ok'


@app.route('/11')
def f11():
    d = 'x'
    match m:
        case 1:
            d = 'v1'
        case 2:
            d = request.args.get('q')
        case _:
            d = 'v3'
    os.system('ls ' + d) # RUN:CMDI match2
    return 'ok'


@app.route('/12')
def f12():
    d = 'x'
    match m:
        case 1:
            d = 'v1'
        case 2:
            d = 'v2'
        case _:
            d = request.args.get('q')
    os.system('ls ' + d) # RUN:CMDI match3
    return 'ok'


@app.route('/13')
def f13():
    d = 'x'
    match m:
        case 1:
            d = request.args.get('q')
        case 2:
            d = request.args.get('q')
        case _:
            d = request.args.get('q')
    d = 'z'
    os.system('ls ' + d) # NOT:CMDI matchafter
    return 'ok'


@app.route('/14')
def f14():
    d = 'x'
    d = request.args.get('q')
    match m:
        case 1:
            d = 'v1'
        case 2:
            d = 'v2'
        case _:
            d = 'v3'
    os.system('ls ' + d) # NOT:CMDI matchall
    return 'ok'


@app.route('/15')
def f15():
    d = 'x'
    try:
        work()
        d = request.args.get('q')
    except ValueError:
        d = 'v2'
    os.system('ls ' + d) # RUN:CMDI trycatch1
    return 'ok'


@app.route('/16')
def f16():
    d = 'x'
    try:
        work()
        d = 'v1'
    except ValueError:
        d = request.args.get('q')
    os.system('ls ' + d) # RUN:CMDI trycatch2
    return 'ok'


@app.route('/17')
def f17():
    d = 'x'
    try:
        work()
        d = request.args.get('q')
    except ValueError:
        d = request.args.get('q')
    d = 'z'
    os.system('ls ' + d) # NOT:CMDI trycatchafter
    return 'ok'


@app.route('/18')
def f18():
    d = 'x'
    try:
        work()
    except ValueError:
        d = request.args.get('q')
    else:
        d = 'v2'
    os.system('ls ' + d) # RUN:CMDI tryelse1
    return 'ok'


@app.route('/19')
def f19():
    d = 'x'
    try:
        work()
    except ValueError:
        d = 'v1'
    else:
        d = request.args.get('q')
    os.system('ls ' + d) # RUN:CMDI tryelse2
    return 'ok'


@app.route('/20')
def f20():
    d = 'x'
    try:
        work()
    except ValueError:
        d = request.args.get('q')
    else:
        d = request.args.get('q')
    d = 'z'
    os.system('ls ' + d) # NOT:CMDI tryelseafter
    return 'ok'


@app.route('/21')
def f21():
    d = 'x'
    for x in xs:
        if x:
            d = request.args.get('q')
            break
        d = 'v2'
    os.system('ls ' + d) # RUN:CMDI loop1
    return 'ok'


@app.route('/22')
def f22():
    d = 'x'
    for x in xs:
        if x:
            d = 'v1'
            break
        d = request.args.get('q')
    os.system('ls ' + d) # RUN:CMDI loop2
    return 'ok'


@app.route('/23')
def f23():
    d = 'x'
    for x in xs:
        if x:
            d = request.args.get('q')
            break
        d = request.args.get('q')
    d = 'z'
    os.system('ls ' + d) # NOT:CMDI loopafter
    return 'ok'


@app.route('/24')
def f24():
    d = 'x'
    for x in xs:
        if x:
            d = request.args.get('q')
            break
    else:
        d = 'v2'
    os.system('ls ' + d) # RUN:CMDI forelse1
    return 'ok'


@app.route('/25')
def f25():
    d = 'x'
    for x in xs:
        if x:
            d = 'v1'
            break
    else:
        d = request.args.get('q')
    os.system('ls ' + d) # RUN:CMDI forelse2
    return 'ok'


@app.route('/26')
def f26():
    d = 'x'
    for x in xs:
        if x:
            d = request.args.get('q')
            break
    else:
        d = request.args.get('q')
    d = 'z'
    os.system('ls ' + d) # NOT:CMDI forelseafter
    return 'ok'


@app.route('/27')
def f27():
    d = 'x'
    if m:
        if xs:
            d = request.args.get('q')
        else:
            d = 'v2'
    else:
        d = 'v3'
    os.system('ls ' + d) # RUN:CMDI nested1
    return 'ok'


@app.route('/28')
def f28():
    d = 'x'
    if m:
        if xs:
            d = 'v1'
        else:
            d = request.args.get('q')
    else:
        d = 'v3'
    os.system('ls ' + d) # RUN:CMDI nested2
    return 'ok'


@app.route('/29')
def f29():
    d = 'x'
    if m:
        if xs:
            d = 'v1'
        else:
            d = 'v2'
    else:
        d = request.args.get('q')
    os.system('ls ' + d) # RUN:CMDI nested3
    return 'ok'


@app.route('/30')
def f30():
    d = 'x'
    if m:
        if xs:
            d = request.args.get('q')
        else:
            d = request.args.get('q')
    else:
        d = request.args.get('q')
    d = 'z'
    os.system('ls ' + d) # NOT:CMDI nestedafter
    return 'ok'


@app.route('/31')
def f31():
    d = 'x'
    d = request.args.get('q')
    if m:
        if xs:
            d = 'v1'
        else:
            d = 'v2'
    else:
        d = 'v3'
    os.system('ls ' + d) # NOT:CMDI nestedall
    return 'ok'


""",
    },
    'branch_java': {
        'pom.xml': """<project><artifactId>w</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>""",
        'src/main/java/shop/Run.java': r"""package shop;

import java.io.*;
import java.net.URLDecoder;
import java.util.regex.*;
import javax.servlet.http.*;
import org.apache.commons.codec.binary.Base64;
import org.springframework.web.bind.annotation.*;

@RestController
public class Run {
    private static final String BASE = "/srv/files";
    private boolean on;
    private static final Pattern WORD = Pattern.compile("^[a-z]+$");
    private static final Pattern PART = Pattern.compile("[a-z]+");

    static boolean isValidName(String v) {
        boolean fine = false;
        Pattern p = Pattern.compile("^[\\w.]+$");
        Matcher m = p.matcher(v);
        if (m.find()) {
            return true;
        }
        return fine;
    }

    static boolean isValidServer(String v) {
        boolean fine = false;
        Pattern p = Pattern.compile("^[\\w.]+(\\s*;\\s*(cat|less)\\s*/etc/hosts)?$");
        Matcher m = p.matcher(v);
        if (m.find()) {
            return true;
        }
        return fine;
    }

    private int m;
    private java.util.List<String> xs;
    void work() throws Exception { }
    InputStream open() { return null; }

    @GetMapping("/1")
    public void f1(HttpServletRequest req) throws Exception {
        String d = "x";
        if (on) {
            d = req.getParameter("q");
        } else {
            d = "v2";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI ifelse1
    }

    @GetMapping("/2")
    public void f2(HttpServletRequest req) throws Exception {
        String d = "x";
        if (on) {
            d = "v1";
        } else {
            d = req.getParameter("q");
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI ifelse2
    }

    @GetMapping("/3")
    public void f3(HttpServletRequest req) throws Exception {
        String d = "x";
        if (on) {
            d = req.getParameter("q");
        } else {
            d = req.getParameter("q");
        }
        d = "z";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI ifelseafter
    }

    @GetMapping("/4")
    public void f4(HttpServletRequest req) throws Exception {
        String d = "x";
        d = req.getParameter("q");
        if (on) {
            d = "v1";
        } else {
            d = "v2";
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI ifelseall
    }

    @GetMapping("/5")
    public void f5(HttpServletRequest req) throws Exception {
        String d = "x";
        if (m == 1) {
            d = req.getParameter("q");
        } else if (m == 2) {
            d = "v2";
        } else {
            d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI elseif1
    }

    @GetMapping("/6")
    public void f6(HttpServletRequest req) throws Exception {
        String d = "x";
        if (m == 1) {
            d = "v1";
        } else if (m == 2) {
            d = req.getParameter("q");
        } else {
            d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI elseif2
    }

    @GetMapping("/7")
    public void f7(HttpServletRequest req) throws Exception {
        String d = "x";
        if (m == 1) {
            d = "v1";
        } else if (m == 2) {
            d = "v2";
        } else {
            d = req.getParameter("q");
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI elseif3
    }

    @GetMapping("/8")
    public void f8(HttpServletRequest req) throws Exception {
        String d = "x";
        if (m == 1) {
            d = req.getParameter("q");
        } else if (m == 2) {
            d = req.getParameter("q");
        } else {
            d = req.getParameter("q");
        }
        d = "z";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI elseifafter
    }

    @GetMapping("/9")
    public void f9(HttpServletRequest req) throws Exception {
        String d = "x";
        d = req.getParameter("q");
        if (m == 1) {
            d = "v1";
        } else if (m == 2) {
            d = "v2";
        } else {
            d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI elseifall
    }

    @GetMapping("/10")
    public void f10(HttpServletRequest req) throws Exception {
        String d = "x";
        if (on) d = req.getParameter("q");
        else d = "v2";
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI bare1
    }

    @GetMapping("/11")
    public void f11(HttpServletRequest req) throws Exception {
        String d = "x";
        if (on) d = "v1";
        else d = req.getParameter("q");
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI bare2
    }

    @GetMapping("/12")
    public void f12(HttpServletRequest req) throws Exception {
        String d = "x";
        if (on) d = req.getParameter("q");
        else d = req.getParameter("q");
        d = "z";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI bareafter
    }

    @GetMapping("/13")
    public void f13(HttpServletRequest req) throws Exception {
        String d = "x";
        d = req.getParameter("q");
        if (on) d = "v1";
        else d = "v2";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI bareall
    }

    @GetMapping("/14")
    public void f14(HttpServletRequest req) throws Exception {
        String d = "x";
        switch (m) {
            case 1:
                d = req.getParameter("q");
                break;
            case 2:
                d = "v2";
                break;
            default:
                d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI switch1
    }

    @GetMapping("/15")
    public void f15(HttpServletRequest req) throws Exception {
        String d = "x";
        switch (m) {
            case 1:
                d = "v1";
                break;
            case 2:
                d = req.getParameter("q");
                break;
            default:
                d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI switch2
    }

    @GetMapping("/16")
    public void f16(HttpServletRequest req) throws Exception {
        String d = "x";
        switch (m) {
            case 1:
                d = "v1";
                break;
            case 2:
                d = "v2";
                break;
            default:
                d = req.getParameter("q");
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI switch3
    }

    @GetMapping("/17")
    public void f17(HttpServletRequest req) throws Exception {
        String d = "x";
        switch (m) {
            case 1:
                d = req.getParameter("q");
                break;
            case 2:
                d = req.getParameter("q");
                break;
            default:
                d = req.getParameter("q");
        }
        d = "z";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI switchafter
    }

    @GetMapping("/18")
    public void f18(HttpServletRequest req) throws Exception {
        String d = "x";
        d = req.getParameter("q");
        switch (m) {
            case 1:
                d = "v1";
                break;
            case 2:
                d = "v2";
                break;
            default:
                d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI switchall
    }

    @GetMapping("/19")
    public void f19(HttpServletRequest req) throws Exception {
        String d = "x";
        switch (m) {
            case 1 -> d = req.getParameter("q");
            case 2 -> d = "v2";
            default -> d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI arrow1
    }

    @GetMapping("/20")
    public void f20(HttpServletRequest req) throws Exception {
        String d = "x";
        switch (m) {
            case 1 -> d = "v1";
            case 2 -> d = req.getParameter("q");
            default -> d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI arrow2
    }

    @GetMapping("/21")
    public void f21(HttpServletRequest req) throws Exception {
        String d = "x";
        switch (m) {
            case 1 -> d = "v1";
            case 2 -> d = "v2";
            default -> d = req.getParameter("q");
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI arrow3
    }

    @GetMapping("/22")
    public void f22(HttpServletRequest req) throws Exception {
        String d = "x";
        switch (m) {
            case 1 -> d = req.getParameter("q");
            case 2 -> d = req.getParameter("q");
            default -> d = req.getParameter("q");
        }
        d = "z";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI arrowafter
    }

    @GetMapping("/23")
    public void f23(HttpServletRequest req) throws Exception {
        String d = "x";
        d = req.getParameter("q");
        switch (m) {
            case 1 -> d = "v1";
            case 2 -> d = "v2";
            default -> d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI arrowall
    }

    @GetMapping("/24")
    public void f24(HttpServletRequest req) throws Exception {
        String d = "x";
        try {
            work();
            d = req.getParameter("q");
        } catch (Exception e) {
            d = "v2";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI trycatch1
    }

    @GetMapping("/25")
    public void f25(HttpServletRequest req) throws Exception {
        String d = "x";
        try {
            work();
            d = "v1";
        } catch (Exception e) {
            d = req.getParameter("q");
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI trycatch2
    }

    @GetMapping("/26")
    public void f26(HttpServletRequest req) throws Exception {
        String d = "x";
        try {
            work();
            d = req.getParameter("q");
        } catch (Exception e) {
            d = req.getParameter("q");
        }
        d = "z";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI trycatchafter
    }

    @GetMapping("/27")
    public void f27(HttpServletRequest req) throws Exception {
        String d = "x";
        try (InputStream in = open()) {
            in.read();
            d = req.getParameter("q");
        } catch (Exception e) {
            d = "v2";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI tryres1
    }

    @GetMapping("/28")
    public void f28(HttpServletRequest req) throws Exception {
        String d = "x";
        try (InputStream in = open()) {
            in.read();
            d = "v1";
        } catch (Exception e) {
            d = req.getParameter("q");
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI tryres2
    }

    @GetMapping("/29")
    public void f29(HttpServletRequest req) throws Exception {
        String d = "x";
        try (InputStream in = open()) {
            in.read();
            d = req.getParameter("q");
        } catch (Exception e) {
            d = req.getParameter("q");
        }
        d = "z";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI tryresafter
    }

    @GetMapping("/30")
    public void f30(HttpServletRequest req) throws Exception {
        String d = "x";
        for (String x : xs) {
            if (x.isEmpty()) {
                d = req.getParameter("q");
                break;
            }
            d = "v2";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI loop1
    }

    @GetMapping("/31")
    public void f31(HttpServletRequest req) throws Exception {
        String d = "x";
        for (String x : xs) {
            if (x.isEmpty()) {
                d = "v1";
                break;
            }
            d = req.getParameter("q");
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI loop2
    }

    @GetMapping("/32")
    public void f32(HttpServletRequest req) throws Exception {
        String d = "x";
        for (String x : xs) {
            if (x.isEmpty()) {
                d = req.getParameter("q");
                break;
            }
            d = req.getParameter("q");
        }
        d = "z";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI loopafter
    }

    @GetMapping("/33")
    public void f33(HttpServletRequest req) throws Exception {
        String d = "x";
        if (on) {
            if (m == 1) {
                d = req.getParameter("q");
            } else {
                d = "v2";
            }
        } else {
            d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI nested1
    }

    @GetMapping("/34")
    public void f34(HttpServletRequest req) throws Exception {
        String d = "x";
        if (on) {
            if (m == 1) {
                d = "v1";
            } else {
                d = req.getParameter("q");
            }
        } else {
            d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI nested2
    }

    @GetMapping("/35")
    public void f35(HttpServletRequest req) throws Exception {
        String d = "x";
        if (on) {
            if (m == 1) {
                d = "v1";
            } else {
                d = "v2";
            }
        } else {
            d = req.getParameter("q");
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI nested3
    }

    @GetMapping("/36")
    public void f36(HttpServletRequest req) throws Exception {
        String d = "x";
        if (on) {
            if (m == 1) {
                d = req.getParameter("q");
            } else {
                d = req.getParameter("q");
            }
        } else {
            d = req.getParameter("q");
        }
        d = "z";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI nestedafter
    }

    @GetMapping("/37")
    public void f37(HttpServletRequest req) throws Exception {
        String d = "x";
        d = req.getParameter("q");
        if (on) {
            if (m == 1) {
                d = "v1";
            } else {
                d = "v2";
            }
        } else {
            d = "v3";
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI nestedall
    }

}
""",
    },
    'branch_kt': {
        'build.gradle.kts': """plugins { kotlin("jvm") }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }
""",
        'src/main/kotlin/shop/Run.kt': """package shop

import java.io.File
import java.util.regex.Pattern
import javax.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*

const val BASE = "/srv/files"
val WORD: Pattern = Pattern.compile("^[a-z]+$")

fun <T> pick(x: T): T = x

@RestController
class Run(private val mode: Boolean, private val m: Int, private val xs: List<String>) {
    fun work() { }

    @GetMapping("/1")
    fun f1(req: HttpServletRequest) {
        var d = "x"
        if (mode) {
            d = req.getParameter("q")
        } else {
            d = "v2"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI ifelse1
    }

    @GetMapping("/2")
    fun f2(req: HttpServletRequest) {
        var d = "x"
        if (mode) {
            d = "v1"
        } else {
            d = req.getParameter("q")
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI ifelse2
    }

    @GetMapping("/3")
    fun f3(req: HttpServletRequest) {
        var d = "x"
        if (mode) {
            d = req.getParameter("q")
        } else {
            d = req.getParameter("q")
        }
        d = "z"
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI ifelseafter
    }

    @GetMapping("/4")
    fun f4(req: HttpServletRequest) {
        var d = "x"
        d = req.getParameter("q")
        if (mode) {
            d = "v1"
        } else {
            d = "v2"
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI ifelseall
    }

    @GetMapping("/5")
    fun f5(req: HttpServletRequest) {
        var d = "x"
        if (m == 1) {
            d = req.getParameter("q")
        } else if (m == 2) {
            d = "v2"
        } else {
            d = "v3"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI elseif1
    }

    @GetMapping("/6")
    fun f6(req: HttpServletRequest) {
        var d = "x"
        if (m == 1) {
            d = "v1"
        } else if (m == 2) {
            d = req.getParameter("q")
        } else {
            d = "v3"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI elseif2
    }

    @GetMapping("/7")
    fun f7(req: HttpServletRequest) {
        var d = "x"
        if (m == 1) {
            d = "v1"
        } else if (m == 2) {
            d = "v2"
        } else {
            d = req.getParameter("q")
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI elseif3
    }

    @GetMapping("/8")
    fun f8(req: HttpServletRequest) {
        var d = "x"
        if (m == 1) {
            d = req.getParameter("q")
        } else if (m == 2) {
            d = req.getParameter("q")
        } else {
            d = req.getParameter("q")
        }
        d = "z"
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI elseifafter
    }

    @GetMapping("/9")
    fun f9(req: HttpServletRequest) {
        var d = "x"
        d = req.getParameter("q")
        if (m == 1) {
            d = "v1"
        } else if (m == 2) {
            d = "v2"
        } else {
            d = "v3"
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI elseifall
    }

    @GetMapping("/10")
    fun f10(req: HttpServletRequest) {
        var d = "x"
        if (mode) d = req.getParameter("q") else d = "v2"
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI bare1
    }

    @GetMapping("/11")
    fun f11(req: HttpServletRequest) {
        var d = "x"
        if (mode) d = "v1" else d = req.getParameter("q")
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI bare2
    }

    @GetMapping("/12")
    fun f12(req: HttpServletRequest) {
        var d = "x"
        if (mode) d = req.getParameter("q") else d = req.getParameter("q")
        d = "z"
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI bareafter
    }

    @GetMapping("/13")
    fun f13(req: HttpServletRequest) {
        var d = "x"
        d = req.getParameter("q")
        if (mode) d = "v1" else d = "v2"
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI bareall
    }

    @GetMapping("/14")
    fun f14(req: HttpServletRequest) {
        var d = "x"
        when (m) {
            1 -> d = req.getParameter("q")
            2 -> d = "v2"
            else -> d = "v3"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI when1
    }

    @GetMapping("/15")
    fun f15(req: HttpServletRequest) {
        var d = "x"
        when (m) {
            1 -> d = "v1"
            2 -> d = req.getParameter("q")
            else -> d = "v3"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI when2
    }

    @GetMapping("/16")
    fun f16(req: HttpServletRequest) {
        var d = "x"
        when (m) {
            1 -> d = "v1"
            2 -> d = "v2"
            else -> d = req.getParameter("q")
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI when3
    }

    @GetMapping("/17")
    fun f17(req: HttpServletRequest) {
        var d = "x"
        when (m) {
            1 -> d = req.getParameter("q")
            2 -> d = req.getParameter("q")
            else -> d = req.getParameter("q")
        }
        d = "z"
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI whenafter
    }

    @GetMapping("/18")
    fun f18(req: HttpServletRequest) {
        var d = "x"
        d = req.getParameter("q")
        when (m) {
            1 -> d = "v1"
            2 -> d = "v2"
            else -> d = "v3"
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI whenall
    }

    @GetMapping("/19")
    fun f19(req: HttpServletRequest) {
        var d = "x"
        when {
            m == 1 -> {
                d = req.getParameter("q")
            }
            m == 2 -> {
                d = "v2"
            }
            else -> {
                d = "v3"
            }
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI whenbody1
    }

    @GetMapping("/20")
    fun f20(req: HttpServletRequest) {
        var d = "x"
        when {
            m == 1 -> {
                d = "v1"
            }
            m == 2 -> {
                d = req.getParameter("q")
            }
            else -> {
                d = "v3"
            }
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI whenbody2
    }

    @GetMapping("/21")
    fun f21(req: HttpServletRequest) {
        var d = "x"
        when {
            m == 1 -> {
                d = "v1"
            }
            m == 2 -> {
                d = "v2"
            }
            else -> {
                d = req.getParameter("q")
            }
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI whenbody3
    }

    @GetMapping("/22")
    fun f22(req: HttpServletRequest) {
        var d = "x"
        when {
            m == 1 -> {
                d = req.getParameter("q")
            }
            m == 2 -> {
                d = req.getParameter("q")
            }
            else -> {
                d = req.getParameter("q")
            }
        }
        d = "z"
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI whenbodyafter
    }

    @GetMapping("/23")
    fun f23(req: HttpServletRequest) {
        var d = "x"
        d = req.getParameter("q")
        when {
            m == 1 -> {
                d = "v1"
            }
            m == 2 -> {
                d = "v2"
            }
            else -> {
                d = "v3"
            }
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI whenbodyall
    }

    @GetMapping("/24")
    fun f24(req: HttpServletRequest) {
        var d = "x"
        try {
            work()
            d = req.getParameter("q")
        } catch (e: Exception) {
            d = "v2"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI trycatch1
    }

    @GetMapping("/25")
    fun f25(req: HttpServletRequest) {
        var d = "x"
        try {
            work()
            d = "v1"
        } catch (e: Exception) {
            d = req.getParameter("q")
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI trycatch2
    }

    @GetMapping("/26")
    fun f26(req: HttpServletRequest) {
        var d = "x"
        try {
            work()
            d = req.getParameter("q")
        } catch (e: Exception) {
            d = req.getParameter("q")
        }
        d = "z"
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI trycatchafter
    }

    @GetMapping("/27")
    fun f27(req: HttpServletRequest) {
        var d = "x"
        for (x in xs) {
            if (x.isEmpty()) {
                d = req.getParameter("q")
                break
            }
            d = "v2"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI loop1
    }

    @GetMapping("/28")
    fun f28(req: HttpServletRequest) {
        var d = "x"
        for (x in xs) {
            if (x.isEmpty()) {
                d = "v1"
                break
            }
            d = req.getParameter("q")
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI loop2
    }

    @GetMapping("/29")
    fun f29(req: HttpServletRequest) {
        var d = "x"
        for (x in xs) {
            if (x.isEmpty()) {
                d = req.getParameter("q")
                break
            }
            d = req.getParameter("q")
        }
        d = "z"
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI loopafter
    }

    @GetMapping("/30")
    fun f30(req: HttpServletRequest) {
        var d = "x"
        if (mode) {
            if (m == 1) {
                d = req.getParameter("q")
            } else {
                d = "v2"
            }
        } else {
            d = "v3"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI nested1
    }

    @GetMapping("/31")
    fun f31(req: HttpServletRequest) {
        var d = "x"
        if (mode) {
            if (m == 1) {
                d = "v1"
            } else {
                d = req.getParameter("q")
            }
        } else {
            d = "v3"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI nested2
    }

    @GetMapping("/32")
    fun f32(req: HttpServletRequest) {
        var d = "x"
        if (mode) {
            if (m == 1) {
                d = "v1"
            } else {
                d = "v2"
            }
        } else {
            d = req.getParameter("q")
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI nested3
    }

    @GetMapping("/33")
    fun f33(req: HttpServletRequest) {
        var d = "x"
        if (mode) {
            if (m == 1) {
                d = req.getParameter("q")
            } else {
                d = req.getParameter("q")
            }
        } else {
            d = req.getParameter("q")
        }
        d = "z"
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI nestedafter
    }

    @GetMapping("/34")
    fun f34(req: HttpServletRequest) {
        var d = "x"
        d = req.getParameter("q")
        if (mode) {
            if (m == 1) {
                d = "v1"
            } else {
                d = "v2"
            }
        } else {
            d = "v3"
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI nestedall
    }

}
""",
    },
    'branch_go': {
        'go.mod': """module shop

go 1.22
""",
        'main.go': """package main

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var base = "/srv/files"
var word = regexp.MustCompile("^[a-z]+$")
var mode = os.Getenv("MODE") != ""

var m = len(os.Args)
var xs = []string{}
var ch = make(chan int)

func f1(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if mode {
		d = r.FormValue("q")
	} else {
		d = "v2"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI ifelse1
}

func f2(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if mode {
		d = "v1"
	} else {
		d = r.FormValue("q")
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI ifelse2
}

func f3(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if mode {
		d = r.FormValue("q")
	} else {
		d = r.FormValue("q")
	}
	d = "z"
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI ifelseafter
}

func f4(w http.ResponseWriter, r *http.Request) {
	d := "x"
	d = r.FormValue("q")
	if mode {
		d = "v1"
	} else {
		d = "v2"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI ifelseall
}

func f5(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if m == 1 {
		d = r.FormValue("q")
	} else if m == 2 {
		d = "v2"
	} else {
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI elseif1
}

func f6(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if m == 1 {
		d = "v1"
	} else if m == 2 {
		d = r.FormValue("q")
	} else {
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI elseif2
}

func f7(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if m == 1 {
		d = "v1"
	} else if m == 2 {
		d = "v2"
	} else {
		d = r.FormValue("q")
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI elseif3
}

func f8(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if m == 1 {
		d = r.FormValue("q")
	} else if m == 2 {
		d = r.FormValue("q")
	} else {
		d = r.FormValue("q")
	}
	d = "z"
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI elseifafter
}

func f9(w http.ResponseWriter, r *http.Request) {
	d := "x"
	d = r.FormValue("q")
	if m == 1 {
		d = "v1"
	} else if m == 2 {
		d = "v2"
	} else {
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI elseifall
}

func f10(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch m {
	case 1:
		d = r.FormValue("q")
	case 2:
		d = "v2"
	default:
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI switch1
}

func f11(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch m {
	case 1:
		d = "v1"
	case 2:
		d = r.FormValue("q")
	default:
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI switch2
}

func f12(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch m {
	case 1:
		d = "v1"
	case 2:
		d = "v2"
	default:
		d = r.FormValue("q")
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI switch3
}

func f13(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch m {
	case 1:
		d = r.FormValue("q")
	case 2:
		d = r.FormValue("q")
	default:
		d = r.FormValue("q")
	}
	d = "z"
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI switchafter
}

func f14(w http.ResponseWriter, r *http.Request) {
	d := "x"
	d = r.FormValue("q")
	switch m {
	case 1:
		d = "v1"
	case 2:
		d = "v2"
	default:
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI switchall
}

func f15(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch {
	case m == 1:
		d = r.FormValue("q")
	case m == 2:
		d = "v2"
	default:
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI tagless1
}

func f16(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch {
	case m == 1:
		d = "v1"
	case m == 2:
		d = r.FormValue("q")
	default:
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI tagless2
}

func f17(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch {
	case m == 1:
		d = "v1"
	case m == 2:
		d = "v2"
	default:
		d = r.FormValue("q")
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI tagless3
}

func f18(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch {
	case m == 1:
		d = r.FormValue("q")
	case m == 2:
		d = r.FormValue("q")
	default:
		d = r.FormValue("q")
	}
	d = "z"
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI taglessafter
}

func f19(w http.ResponseWriter, r *http.Request) {
	d := "x"
	d = r.FormValue("q")
	switch {
	case m == 1:
		d = "v1"
	case m == 2:
		d = "v2"
	default:
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI taglessall
}

func f20(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch any(m).(type) {
	case int:
		d = r.FormValue("q")
	case string:
		d = "v2"
	default:
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI types1
}

func f21(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch any(m).(type) {
	case int:
		d = "v1"
	case string:
		d = r.FormValue("q")
	default:
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI types2
}

func f22(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch any(m).(type) {
	case int:
		d = "v1"
	case string:
		d = "v2"
	default:
		d = r.FormValue("q")
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI types3
}

func f23(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch any(m).(type) {
	case int:
		d = r.FormValue("q")
	case string:
		d = r.FormValue("q")
	default:
		d = r.FormValue("q")
	}
	d = "z"
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI typesafter
}

func f24(w http.ResponseWriter, r *http.Request) {
	d := "x"
	d = r.FormValue("q")
	switch any(m).(type) {
	case int:
		d = "v1"
	case string:
		d = "v2"
	default:
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI typesall
}

func f25(w http.ResponseWriter, r *http.Request) {
	d := "x"
	select {
	case <-ch:
		d = r.FormValue("q")
	default:
		d = "v2"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI select1
}

func f26(w http.ResponseWriter, r *http.Request) {
	d := "x"
	select {
	case <-ch:
		d = "v1"
	default:
		d = r.FormValue("q")
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI select2
}

func f27(w http.ResponseWriter, r *http.Request) {
	d := "x"
	select {
	case <-ch:
		d = r.FormValue("q")
	default:
		d = r.FormValue("q")
	}
	d = "z"
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI selectafter
}

func f28(w http.ResponseWriter, r *http.Request) {
	d := "x"
	d = r.FormValue("q")
	select {
	case <-ch:
		d = "v1"
	default:
		d = "v2"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI selectall
}

func f29(w http.ResponseWriter, r *http.Request) {
	d := "x"
	for _, x := range xs {
		if x == "" {
			d = r.FormValue("q")
			break
		}
		d = "v2"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI loop1
}

func f30(w http.ResponseWriter, r *http.Request) {
	d := "x"
	for _, x := range xs {
		if x == "" {
			d = "v1"
			break
		}
		d = r.FormValue("q")
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI loop2
}

func f31(w http.ResponseWriter, r *http.Request) {
	d := "x"
	for _, x := range xs {
		if x == "" {
			d = r.FormValue("q")
			break
		}
		d = r.FormValue("q")
	}
	d = "z"
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI loopafter
}

func f32(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if mode {
		if m == 1 {
			d = r.FormValue("q")
		} else {
			d = "v2"
		}
	} else {
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI nested1
}

func f33(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if mode {
		if m == 1 {
			d = "v1"
		} else {
			d = r.FormValue("q")
		}
	} else {
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI nested2
}

func f34(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if mode {
		if m == 1 {
			d = "v1"
		} else {
			d = "v2"
		}
	} else {
		d = r.FormValue("q")
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI nested3
}

func f35(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if mode {
		if m == 1 {
			d = r.FormValue("q")
		} else {
			d = r.FormValue("q")
		}
	} else {
		d = r.FormValue("q")
	}
	d = "z"
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI nestedafter
}

func f36(w http.ResponseWriter, r *http.Request) {
	d := "x"
	d = r.FormValue("q")
	if mode {
		if m == 1 {
			d = "v1"
		} else {
			d = "v2"
		}
	} else {
		d = "v3"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI nestedall
}

func main() {
	http.HandleFunc("/1", f1)
	http.HandleFunc("/2", f2)
	http.HandleFunc("/3", f3)
	http.HandleFunc("/4", f4)
	http.HandleFunc("/5", f5)
	http.HandleFunc("/6", f6)
	http.HandleFunc("/7", f7)
	http.HandleFunc("/8", f8)
	http.HandleFunc("/9", f9)
	http.HandleFunc("/10", f10)
	http.HandleFunc("/11", f11)
	http.HandleFunc("/12", f12)
	http.HandleFunc("/13", f13)
	http.HandleFunc("/14", f14)
	http.HandleFunc("/15", f15)
	http.HandleFunc("/16", f16)
	http.HandleFunc("/17", f17)
	http.HandleFunc("/18", f18)
	http.HandleFunc("/19", f19)
	http.HandleFunc("/20", f20)
	http.HandleFunc("/21", f21)
	http.HandleFunc("/22", f22)
	http.HandleFunc("/23", f23)
	http.HandleFunc("/24", f24)
	http.HandleFunc("/25", f25)
	http.HandleFunc("/26", f26)
	http.HandleFunc("/27", f27)
	http.HandleFunc("/28", f28)
	http.HandleFunc("/29", f29)
	http.HandleFunc("/30", f30)
	http.HandleFunc("/31", f31)
	http.HandleFunc("/32", f32)
	http.HandleFunc("/33", f33)
	http.HandleFunc("/34", f34)
	http.HandleFunc("/35", f35)
	http.HandleFunc("/36", f36)
}
""",
    },
    'branch_cs': {
        'shop.csproj': """<Project Sdk="Microsoft.NET.Sdk.Web"></Project>""",
        'Controllers/RunController.cs': """using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("run")]
public class RunController : ControllerBase {
    private readonly string root = "/srv/files";
    private readonly bool mode;

    private readonly int m;
    private readonly string[] xs;
    void Work() { }
    Stream Open() { return null; }

    [HttpGet("1")]
    public void F1() {
        string d = "x";
        if (mode) {
            d = Request.Query["q"];
        } else {
            d = "v2";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Ifelse1
    }

    [HttpGet("2")]
    public void F2() {
        string d = "x";
        if (mode) {
            d = "v1";
        } else {
            d = Request.Query["q"];
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Ifelse2
    }

    [HttpGet("3")]
    public void F3() {
        string d = "x";
        if (mode) {
            d = Request.Query["q"];
        } else {
            d = Request.Query["q"];
        }
        d = "z";
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Ifelseafter
    }

    [HttpGet("4")]
    public void F4() {
        string d = "x";
        d = Request.Query["q"];
        if (mode) {
            d = "v1";
        } else {
            d = "v2";
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Ifelseall
    }

    [HttpGet("5")]
    public void F5() {
        string d = "x";
        if (m == 1) {
            d = Request.Query["q"];
        } else if (m == 2) {
            d = "v2";
        } else {
            d = "v3";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Elseif1
    }

    [HttpGet("6")]
    public void F6() {
        string d = "x";
        if (m == 1) {
            d = "v1";
        } else if (m == 2) {
            d = Request.Query["q"];
        } else {
            d = "v3";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Elseif2
    }

    [HttpGet("7")]
    public void F7() {
        string d = "x";
        if (m == 1) {
            d = "v1";
        } else if (m == 2) {
            d = "v2";
        } else {
            d = Request.Query["q"];
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Elseif3
    }

    [HttpGet("8")]
    public void F8() {
        string d = "x";
        if (m == 1) {
            d = Request.Query["q"];
        } else if (m == 2) {
            d = Request.Query["q"];
        } else {
            d = Request.Query["q"];
        }
        d = "z";
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Elseifafter
    }

    [HttpGet("9")]
    public void F9() {
        string d = "x";
        d = Request.Query["q"];
        if (m == 1) {
            d = "v1";
        } else if (m == 2) {
            d = "v2";
        } else {
            d = "v3";
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Elseifall
    }

    [HttpGet("10")]
    public void F10() {
        string d = "x";
        if (mode) d = Request.Query["q"];
        else d = "v2";
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Bare1
    }

    [HttpGet("11")]
    public void F11() {
        string d = "x";
        if (mode) d = "v1";
        else d = Request.Query["q"];
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Bare2
    }

    [HttpGet("12")]
    public void F12() {
        string d = "x";
        if (mode) d = Request.Query["q"];
        else d = Request.Query["q"];
        d = "z";
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Bareafter
    }

    [HttpGet("13")]
    public void F13() {
        string d = "x";
        d = Request.Query["q"];
        if (mode) d = "v1";
        else d = "v2";
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Bareall
    }

    [HttpGet("14")]
    public void F14() {
        string d = "x";
        switch (m) {
            case 1:
                d = Request.Query["q"];
                break;
            case 2:
                d = "v2";
                break;
            default:
                d = "v3";
                break;
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Switch1
    }

    [HttpGet("15")]
    public void F15() {
        string d = "x";
        switch (m) {
            case 1:
                d = "v1";
                break;
            case 2:
                d = Request.Query["q"];
                break;
            default:
                d = "v3";
                break;
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Switch2
    }

    [HttpGet("16")]
    public void F16() {
        string d = "x";
        switch (m) {
            case 1:
                d = "v1";
                break;
            case 2:
                d = "v2";
                break;
            default:
                d = Request.Query["q"];
                break;
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Switch3
    }

    [HttpGet("17")]
    public void F17() {
        string d = "x";
        switch (m) {
            case 1:
                d = Request.Query["q"];
                break;
            case 2:
                d = Request.Query["q"];
                break;
            default:
                d = Request.Query["q"];
                break;
        }
        d = "z";
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Switchafter
    }

    [HttpGet("18")]
    public void F18() {
        string d = "x";
        d = Request.Query["q"];
        switch (m) {
            case 1:
                d = "v1";
                break;
            case 2:
                d = "v2";
                break;
            default:
                d = "v3";
                break;
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Switchall
    }

    [HttpGet("19")]
    public void F19() {
        string d = "x";
        try {
            Work();
            d = Request.Query["q"];
        } catch (Exception) {
            d = "v2";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Trycatch1
    }

    [HttpGet("20")]
    public void F20() {
        string d = "x";
        try {
            Work();
            d = "v1";
        } catch (Exception) {
            d = Request.Query["q"];
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Trycatch2
    }

    [HttpGet("21")]
    public void F21() {
        string d = "x";
        try {
            Work();
            d = Request.Query["q"];
        } catch (Exception) {
            d = Request.Query["q"];
        }
        d = "z";
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Trycatchafter
    }

    [HttpGet("22")]
    public void F22() {
        string d = "x";
        foreach (var x in xs) {
            if (x == "") {
                d = Request.Query["q"];
                break;
            }
            d = "v2";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Loop1
    }

    [HttpGet("23")]
    public void F23() {
        string d = "x";
        foreach (var x in xs) {
            if (x == "") {
                d = "v1";
                break;
            }
            d = Request.Query["q"];
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Loop2
    }

    [HttpGet("24")]
    public void F24() {
        string d = "x";
        foreach (var x in xs) {
            if (x == "") {
                d = Request.Query["q"];
                break;
            }
            d = Request.Query["q"];
        }
        d = "z";
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Loopafter
    }

    [HttpGet("25")]
    public void F25() {
        string d = "x";
        using (var s = Open()) {
            if (mode) {
                d = Request.Query["q"];
            } else {
                d = "v2";
            }
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Using1
    }

    [HttpGet("26")]
    public void F26() {
        string d = "x";
        using (var s = Open()) {
            if (mode) {
                d = "v1";
            } else {
                d = Request.Query["q"];
            }
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Using2
    }

    [HttpGet("27")]
    public void F27() {
        string d = "x";
        using (var s = Open()) {
            if (mode) {
                d = Request.Query["q"];
            } else {
                d = Request.Query["q"];
            }
        }
        d = "z";
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Usingafter
    }

    [HttpGet("28")]
    public void F28() {
        string d = "x";
        d = Request.Query["q"];
        using (var s = Open()) {
            if (mode) {
                d = "v1";
            } else {
                d = "v2";
            }
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Usingall
    }

    [HttpGet("29")]
    public void F29() {
        string d = "x";
        if (mode) {
            if (m == 1) {
                d = Request.Query["q"];
            } else {
                d = "v2";
            }
        } else {
            d = "v3";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Nested1
    }

    [HttpGet("30")]
    public void F30() {
        string d = "x";
        if (mode) {
            if (m == 1) {
                d = "v1";
            } else {
                d = Request.Query["q"];
            }
        } else {
            d = "v3";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Nested2
    }

    [HttpGet("31")]
    public void F31() {
        string d = "x";
        if (mode) {
            if (m == 1) {
                d = "v1";
            } else {
                d = "v2";
            }
        } else {
            d = Request.Query["q"];
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Nested3
    }

    [HttpGet("32")]
    public void F32() {
        string d = "x";
        if (mode) {
            if (m == 1) {
                d = Request.Query["q"];
            } else {
                d = Request.Query["q"];
            }
        } else {
            d = Request.Query["q"];
        }
        d = "z";
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Nestedafter
    }

    [HttpGet("33")]
    public void F33() {
        string d = "x";
        d = Request.Query["q"];
        if (mode) {
            if (m == 1) {
                d = "v1";
            } else {
                d = "v2";
            }
        } else {
            d = "v3";
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Nestedall
    }

}
""",
    },
    'branch_rb': {
        'Gemfile': """gem 'rails'
""",
        'config/routes.rb': """Rails.application.routes.draw do
  get '/1', to: 'run#x1'
  get '/2', to: 'run#x2'
  get '/3', to: 'run#x3'
  get '/4', to: 'run#x4'
  get '/5', to: 'run#x5'
  get '/6', to: 'run#x6'
  get '/7', to: 'run#x7'
  get '/8', to: 'run#x8'
  get '/9', to: 'run#x9'
  get '/10', to: 'run#x10'
  get '/11', to: 'run#x11'
  get '/12', to: 'run#x12'
  get '/13', to: 'run#x13'
  get '/14', to: 'run#x14'
  get '/15', to: 'run#x15'
  get '/16', to: 'run#x16'
  get '/17', to: 'run#x17'
  get '/18', to: 'run#x18'
  get '/19', to: 'run#x19'
  get '/20', to: 'run#x20'
  get '/21', to: 'run#x21'
  get '/22', to: 'run#x22'
  get '/23', to: 'run#x23'
  get '/24', to: 'run#x24'
  get '/25', to: 'run#x25'
  get '/26', to: 'run#x26'
  get '/27', to: 'run#x27'
  get '/28', to: 'run#x28'
  get '/29', to: 'run#x29'
  get '/30', to: 'run#x30'
  get '/31', to: 'run#x31'
  get '/32', to: 'run#x32'
  get '/33', to: 'run#x33'
  get '/34', to: 'run#x34'
  get '/35', to: 'run#x35'
  get '/36', to: 'run#x36'
  get '/37', to: 'run#x37'
  get '/38', to: 'run#x38'
  get '/39', to: 'run#x39'
  get '/40', to: 'run#x40'
  get '/41', to: 'run#x41'
  get '/42', to: 'run#x42'
  get '/43', to: 'run#x43'
  get '/44', to: 'run#x44'
  get '/45', to: 'run#x45'
  get '/46', to: 'run#x46'
  get '/47', to: 'run#x47'
  get '/48', to: 'run#x48'
  get '/49', to: 'run#x49'
end
""",
        'app/controllers/run_controller.rb': """class RunController < ApplicationController
  BASE = '/srv/files'
  MODE = ENV['MODE']

  def m
    ENV['M'].to_i
  end

  def xs
    []
  end

  def work
    1
  end

  def x1
    d = 'x'
    if m
      d = params[:q]
    else
      d = 'v2'
    end
    system("ls #{d}") # RUN:CMDI ifelse1
    head :ok
  end

  def x2
    d = 'x'
    if m
      d = 'v1'
    else
      d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI ifelse2
    head :ok
  end

  def x3
    d = 'x'
    if m
      d = params[:q]
    else
      d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI ifelseafter
    head :ok
  end

  def x4
    d = 'x'
    d = params[:q]
    if m
      d = 'v1'
    else
      d = 'v2'
    end
    system("ls #{d}") # NOT:CMDI ifelseall
    head :ok
  end

  def x5
    d = 'x'
    if m == 1
      d = params[:q]
    elsif m == 2
      d = 'v2'
    else
      d = 'v3'
    end
    system("ls #{d}") # RUN:CMDI elseif1
    head :ok
  end

  def x6
    d = 'x'
    if m == 1
      d = 'v1'
    elsif m == 2
      d = params[:q]
    else
      d = 'v3'
    end
    system("ls #{d}") # RUN:CMDI elseif2
    head :ok
  end

  def x7
    d = 'x'
    if m == 1
      d = 'v1'
    elsif m == 2
      d = 'v2'
    else
      d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI elseif3
    head :ok
  end

  def x8
    d = 'x'
    if m == 1
      d = params[:q]
    elsif m == 2
      d = params[:q]
    else
      d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI elseifafter
    head :ok
  end

  def x9
    d = 'x'
    d = params[:q]
    if m == 1
      d = 'v1'
    elsif m == 2
      d = 'v2'
    else
      d = 'v3'
    end
    system("ls #{d}") # NOT:CMDI elseifall
    head :ok
  end

  def x10
    d = 'x'
    unless m
      d = params[:q]
    else
      d = 'v2'
    end
    system("ls #{d}") # RUN:CMDI unless1
    head :ok
  end

  def x11
    d = 'x'
    unless m
      d = 'v1'
    else
      d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI unless2
    head :ok
  end

  def x12
    d = 'x'
    unless m
      d = params[:q]
    else
      d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI unlessafter
    head :ok
  end

  def x13
    d = 'x'
    d = params[:q]
    unless m
      d = 'v1'
    else
      d = 'v2'
    end
    system("ls #{d}") # NOT:CMDI unlessall
    head :ok
  end

  def x14
    d = 'x'
    d = params[:q]
    d = 'v2' if m
    system("ls #{d}") # RUN:CMDI tail1
    head :ok
  end

  def x15
    d = 'x'
    d = 'v1'
    d = params[:q] if m
    system("ls #{d}") # RUN:CMDI tail2
    head :ok
  end

  def x16
    d = 'x'
    d = params[:q]
    d = params[:q] if m
    d = 'z'
    system("ls #{d}") # NOT:CMDI tailafter
    head :ok
  end

  def x17
    d = 'x'
    d = params[:q]
    d = 'v2' unless m
    system("ls #{d}") # RUN:CMDI tailun1
    head :ok
  end

  def x18
    d = 'x'
    d = 'v1'
    d = params[:q] unless m
    system("ls #{d}") # RUN:CMDI tailun2
    head :ok
  end

  def x19
    d = 'x'
    d = params[:q]
    d = params[:q] unless m
    d = 'z'
    system("ls #{d}") # NOT:CMDI tailunafter
    head :ok
  end

  def x20
    d = 'x'
    case m
    when 1
      d = params[:q]
    when 2
      d = 'v2'
    else
      d = 'v3'
    end
    system("ls #{d}") # RUN:CMDI case1
    head :ok
  end

  def x21
    d = 'x'
    case m
    when 1
      d = 'v1'
    when 2
      d = params[:q]
    else
      d = 'v3'
    end
    system("ls #{d}") # RUN:CMDI case2
    head :ok
  end

  def x22
    d = 'x'
    case m
    when 1
      d = 'v1'
    when 2
      d = 'v2'
    else
      d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI case3
    head :ok
  end

  def x23
    d = 'x'
    case m
    when 1
      d = params[:q]
    when 2
      d = params[:q]
    else
      d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI caseafter
    head :ok
  end

  def x24
    d = 'x'
    d = params[:q]
    case m
    when 1
      d = 'v1'
    when 2
      d = 'v2'
    else
      d = 'v3'
    end
    system("ls #{d}") # NOT:CMDI caseall
    head :ok
  end

  def x25
    d = 'x'
    case m
    when 1 then d = params[:q]
    when 2 then d = 'v2'
    else d = 'v3'
    end
    system("ls #{d}") # RUN:CMDI casethen1
    head :ok
  end

  def x26
    d = 'x'
    case m
    when 1 then d = 'v1'
    when 2 then d = params[:q]
    else d = 'v3'
    end
    system("ls #{d}") # RUN:CMDI casethen2
    head :ok
  end

  def x27
    d = 'x'
    case m
    when 1 then d = 'v1'
    when 2 then d = 'v2'
    else d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI casethen3
    head :ok
  end

  def x28
    d = 'x'
    case m
    when 1 then d = params[:q]
    when 2 then d = params[:q]
    else d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI casethenafter
    head :ok
  end

  def x29
    d = 'x'
    d = params[:q]
    case m
    when 1 then d = 'v1'
    when 2 then d = 'v2'
    else d = 'v3'
    end
    system("ls #{d}") # NOT:CMDI casethenall
    head :ok
  end

  def x30
    d = 'x'
    case m
    when 1
      d = params[:q]
    when 2
      d = 'v2'
    end
    system("ls #{d}") # RUN:CMDI caseonly1
    head :ok
  end

  def x31
    d = 'x'
    case m
    when 1
      d = 'v1'
    when 2
      d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI caseonly2
    head :ok
  end

  def x32
    d = 'x'
    case m
    when 1
      d = params[:q]
    when 2
      d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI caseonlyafter
    head :ok
  end

  def x33
    d = 'x'
    begin
      work
      d = params[:q]
    rescue StandardError
      d = 'v2'
    end
    system("ls #{d}") # RUN:CMDI trycatch1
    head :ok
  end

  def x34
    d = 'x'
    begin
      work
      d = 'v1'
    rescue StandardError
      d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI trycatch2
    head :ok
  end

  def x35
    d = 'x'
    begin
      work
      d = params[:q]
    rescue StandardError
      d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI trycatchafter
    head :ok
  end

  def x36
    d = 'x'
    begin
      work
    rescue StandardError
      d = params[:q]
    else
      d = 'v2'
    end
    system("ls #{d}") # RUN:CMDI tryelse1
    head :ok
  end

  def x37
    d = 'x'
    begin
      work
    rescue StandardError
      d = 'v1'
    else
      d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI tryelse2
    head :ok
  end

  def x38
    d = 'x'
    begin
      work
    rescue StandardError
      d = params[:q]
    else
      d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI tryelseafter
    head :ok
  end

  def x39
    d = 'x'
    xs.each do |x|
      if x
        d = params[:q]
        break
      end
      d = 'v2'
    end
    system("ls #{d}") # RUN:CMDI loop1
    head :ok
  end

  def x40
    d = 'x'
    xs.each do |x|
      if x
        d = 'v1'
        break
      end
      d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI loop2
    head :ok
  end

  def x41
    d = 'x'
    xs.each do |x|
      if x
        d = params[:q]
        break
      end
      d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI loopafter
    head :ok
  end

  def x42
    d = 'x'
    while m
      if xs
        d = params[:q]
        break
      end
      d = 'v2'
    end
    system("ls #{d}") # RUN:CMDI whileloop1
    head :ok
  end

  def x43
    d = 'x'
    while m
      if xs
        d = 'v1'
        break
      end
      d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI whileloop2
    head :ok
  end

  def x44
    d = 'x'
    while m
      if xs
        d = params[:q]
        break
      end
      d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI whileloopafter
    head :ok
  end

  def x45
    d = 'x'
    if m
      if xs
        d = params[:q]
      else
        d = 'v2'
      end
    else
      d = 'v3'
    end
    system("ls #{d}") # RUN:CMDI nested1
    head :ok
  end

  def x46
    d = 'x'
    if m
      if xs
        d = 'v1'
      else
        d = params[:q]
      end
    else
      d = 'v3'
    end
    system("ls #{d}") # RUN:CMDI nested2
    head :ok
  end

  def x47
    d = 'x'
    if m
      if xs
        d = 'v1'
      else
        d = 'v2'
      end
    else
      d = params[:q]
    end
    system("ls #{d}") # RUN:CMDI nested3
    head :ok
  end

  def x48
    d = 'x'
    if m
      if xs
        d = params[:q]
      else
        d = params[:q]
      end
    else
      d = params[:q]
    end
    d = 'z'
    system("ls #{d}") # NOT:CMDI nestedafter
    head :ok
  end

  def x49
    d = 'x'
    d = params[:q]
    if m
      if xs
        d = 'v1'
      else
        d = 'v2'
      end
    else
      d = 'v3'
    end
    system("ls #{d}") # NOT:CMDI nestedall
    head :ok
  end

end
""",
    },
    'branch_php': {
        'composer.json': """{}""",
        'ifelse1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m) {
    $d = $_GET['q'];
} else {
    $d = 'v2';
}
system('ls ' . $d); // RUN:CMDI ifelse1
""",
        'ifelse2.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m) {
    $d = 'v1';
} else {
    $d = $_GET['q'];
}
system('ls ' . $d); // RUN:CMDI ifelse2
""",
        'ifelseafter.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m) {
    $d = $_GET['q'];
} else {
    $d = $_GET['q'];
}
$d = 'z';
system('ls ' . $d); // NOT:CMDI ifelseafter
""",
        'ifelseall.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
$d = $_GET['q'];
if ($m) {
    $d = 'v1';
} else {
    $d = 'v2';
}
system('ls ' . $d); // NOT:CMDI ifelseall
""",
        'elseif1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m == 1) {
    $d = $_GET['q'];
} elseif ($m == 2) {
    $d = 'v2';
} else {
    $d = 'v3';
}
system('ls ' . $d); // RUN:CMDI elseif1
""",
        'elseif2.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m == 1) {
    $d = 'v1';
} elseif ($m == 2) {
    $d = $_GET['q'];
} else {
    $d = 'v3';
}
system('ls ' . $d); // RUN:CMDI elseif2
""",
        'elseif3.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m == 1) {
    $d = 'v1';
} elseif ($m == 2) {
    $d = 'v2';
} else {
    $d = $_GET['q'];
}
system('ls ' . $d); // RUN:CMDI elseif3
""",
        'elseifafter.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m == 1) {
    $d = $_GET['q'];
} elseif ($m == 2) {
    $d = $_GET['q'];
} else {
    $d = $_GET['q'];
}
$d = 'z';
system('ls ' . $d); // NOT:CMDI elseifafter
""",
        'elseifall.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
$d = $_GET['q'];
if ($m == 1) {
    $d = 'v1';
} elseif ($m == 2) {
    $d = 'v2';
} else {
    $d = 'v3';
}
system('ls ' . $d); // NOT:CMDI elseifall
""",
        'colon1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m == 1):
    $d = $_GET['q'];
elseif ($m == 2):
    $d = 'v2';
else:
    $d = 'v3';
endif;
system('ls ' . $d); // RUN:CMDI colon1
""",
        'colon2.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m == 1):
    $d = 'v1';
elseif ($m == 2):
    $d = $_GET['q'];
else:
    $d = 'v3';
endif;
system('ls ' . $d); // RUN:CMDI colon2
""",
        'colon3.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m == 1):
    $d = 'v1';
elseif ($m == 2):
    $d = 'v2';
else:
    $d = $_GET['q'];
endif;
system('ls ' . $d); // RUN:CMDI colon3
""",
        'colonafter.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m == 1):
    $d = $_GET['q'];
elseif ($m == 2):
    $d = $_GET['q'];
else:
    $d = $_GET['q'];
endif;
$d = 'z';
system('ls ' . $d); // NOT:CMDI colonafter
""",
        'colonall.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
$d = $_GET['q'];
if ($m == 1):
    $d = 'v1';
elseif ($m == 2):
    $d = 'v2';
else:
    $d = 'v3';
endif;
system('ls ' . $d); // NOT:CMDI colonall
""",
        'switch1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
switch ($m) {
    case 1:
        $d = $_GET['q'];
        break;
    case 2:
        $d = 'v2';
        break;
    default:
        $d = 'v3';
}
system('ls ' . $d); // RUN:CMDI switch1
""",
        'switch2.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
switch ($m) {
    case 1:
        $d = 'v1';
        break;
    case 2:
        $d = $_GET['q'];
        break;
    default:
        $d = 'v3';
}
system('ls ' . $d); // RUN:CMDI switch2
""",
        'switch3.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
switch ($m) {
    case 1:
        $d = 'v1';
        break;
    case 2:
        $d = 'v2';
        break;
    default:
        $d = $_GET['q'];
}
system('ls ' . $d); // RUN:CMDI switch3
""",
        'switchafter.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
switch ($m) {
    case 1:
        $d = $_GET['q'];
        break;
    case 2:
        $d = $_GET['q'];
        break;
    default:
        $d = $_GET['q'];
}
$d = 'z';
system('ls ' . $d); // NOT:CMDI switchafter
""",
        'switchall.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
$d = $_GET['q'];
switch ($m) {
    case 1:
        $d = 'v1';
        break;
    case 2:
        $d = 'v2';
        break;
    default:
        $d = 'v3';
}
system('ls ' . $d); // NOT:CMDI switchall
""",
        'swcolon1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
switch ($m):
    case 1:
        $d = $_GET['q'];
        break;
    default:
        $d = 'v2';
endswitch;
system('ls ' . $d); // RUN:CMDI swcolon1
""",
        'swcolon2.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
switch ($m):
    case 1:
        $d = 'v1';
        break;
    default:
        $d = $_GET['q'];
endswitch;
system('ls ' . $d); // RUN:CMDI swcolon2
""",
        'swcolonafter.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
switch ($m):
    case 1:
        $d = $_GET['q'];
        break;
    default:
        $d = $_GET['q'];
endswitch;
$d = 'z';
system('ls ' . $d); // NOT:CMDI swcolonafter
""",
        'swcolonall.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
$d = $_GET['q'];
switch ($m):
    case 1:
        $d = 'v1';
        break;
    default:
        $d = 'v2';
endswitch;
system('ls ' . $d); // NOT:CMDI swcolonall
""",
        'trycatch1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
try {
    work();
    $d = $_GET['q'];
} catch (Exception $e) {
    $d = 'v2';
}
system('ls ' . $d); // RUN:CMDI trycatch1
""",
        'trycatch2.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
try {
    work();
    $d = 'v1';
} catch (Exception $e) {
    $d = $_GET['q'];
}
system('ls ' . $d); // RUN:CMDI trycatch2
""",
        'trycatchafter.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
try {
    work();
    $d = $_GET['q'];
} catch (Exception $e) {
    $d = $_GET['q'];
}
$d = 'z';
system('ls ' . $d); // NOT:CMDI trycatchafter
""",
        'loop1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
foreach ($xs as $x) {
    if ($x) {
        $d = $_GET['q'];
        break;
    }
    $d = 'v2';
}
system('ls ' . $d); // RUN:CMDI loop1
""",
        'loop2.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
foreach ($xs as $x) {
    if ($x) {
        $d = 'v1';
        break;
    }
    $d = $_GET['q'];
}
system('ls ' . $d); // RUN:CMDI loop2
""",
        'loopafter.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
foreach ($xs as $x) {
    if ($x) {
        $d = $_GET['q'];
        break;
    }
    $d = $_GET['q'];
}
$d = 'z';
system('ls ' . $d); // NOT:CMDI loopafter
""",
        'nested1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m) {
    if ($xs) {
        $d = $_GET['q'];
    } else {
        $d = 'v2';
    }
} else {
    $d = 'v3';
}
system('ls ' . $d); // RUN:CMDI nested1
""",
        'nested2.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m) {
    if ($xs) {
        $d = 'v1';
    } else {
        $d = $_GET['q'];
    }
} else {
    $d = 'v3';
}
system('ls ' . $d); // RUN:CMDI nested2
""",
        'nested3.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m) {
    if ($xs) {
        $d = 'v1';
    } else {
        $d = 'v2';
    }
} else {
    $d = $_GET['q'];
}
system('ls ' . $d); // RUN:CMDI nested3
""",
        'nestedafter.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
if ($m) {
    if ($xs) {
        $d = $_GET['q'];
    } else {
        $d = $_GET['q'];
    }
} else {
    $d = $_GET['q'];
}
$d = 'z';
system('ls ' . $d); // NOT:CMDI nestedafter
""",
        'nestedall.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
$d = 'x';
$d = $_GET['q'];
if ($m) {
    if ($xs) {
        $d = 'v1';
    } else {
        $d = 'v2';
    }
} else {
    $d = 'v3';
}
system('ls ' . $d); // NOT:CMDI nestedall
""",
    },
    'turn_js': {
        'package.json': """{"name": "w_js", "dependencies": {"express": "4"}}""",
        'app.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');
const app = express();
const BASE = '/srv/files';
const log = (x) => console.log(x);

const m = Number(process.env.M);
const xs = [];
function work() { return JSON.parse('{}'); }

function flag(n) { return process.env['F' + n] === '1'; }

app.get('/1', (req, res) => {
  let o = req.body;
  if (!o.cmd) {
    o.cmd = 'ls';
  }
  exec('ls ' + o.cmd); // RUN:CMDI slotdef
});
app.get('/2', (req, res) => {
  let o = req.body;
  o.cmd = 'ls';
  exec('ls ' + o.cmd); // NOT:CMDI slotkill
});
app.get('/3', (req, res) => {
  let o = req.body;
  o.x = 'ls';
  exec('ls ' + o.cmd); // RUN:CMDI slotother
});
app.get('/4', (req, res) => {
  let o = {};
  o.cmd = 'ls';
  o = req.body;
  exec('ls ' + o.cmd); // RUN:CMDI slotrenew
});
app.get('/5', (req, res) => {
  let o = {};
  o.cmd = req.query.q;
  o = {};
  o.cmd = 'ls';
  exec('ls ' + o.cmd); // NOT:CMDI slotclear
});
app.get('/6', (req, res) => {
  let o = {};
  o.cmd = req.query.q;
  o.cmd = 'ls';
  exec('ls ' + o.cmd); // NOT:CMDI slottwice
});
app.get('/7', (req, res) => {
  let o = {};
  o.cmd = req.query.q;
  if (flag(1)) {
    o.cmd = 'ls';
  }
  exec('ls ' + o.cmd); // RUN:CMDI slotif
});
app.get('/8', (req, res) => {
  let o = {};
  o.cmd = req.query.q;
  if (flag(1)) {
    o.cmd = 'ls';
  } else {
    o.cmd = 'id';
  }
  exec('ls ' + o.cmd); // NOT:CMDI slotboth
});
app.get('/9', (req, res) => {
  let d = 'x';
  for (const x of xs) {
    d = req.query.q;
    if (flag(1)) {
      continue;
    }
    d = 'a';
  }
  exec('ls ' + d); // RUN:CMDI goon
});
app.get('/10', (req, res) => {
  let d = 'x';
  for (const x of xs) {
    d = req.query.q;
    console.log(d);
    d = 'a';
  }
  exec('ls ' + d); // NOT:CMDI goon0
});
app.get('/11', (req, res) => {
  let d = 'x';
  outer: for (const x of xs) {
    while (flag(7)) {
      if (flag(1)) {
        d = req.query.q;
        break outer;
      }
      d = 'a';
    }
    d = 'b';
  }
  exec('ls ' + d); // RUN:CMDI outer
});
app.get('/12', (req, res) => {
  let d = 'x';
  for (const x of xs) {
    while (flag(7)) {
      if (flag(1)) {
        d = req.query.q;
        break;
      }
      d = 'a';
    }
    d = 'b';
  }
  exec('ls ' + d); // NOT:CMDI inneronly
});
app.get('/13', (req, res) => {
  let d = req.query.q;
  do {
    d = 'a';
    work();
  } while (flag(7));
  exec('ls ' + d); // NOT:CMDI dofirst
});
app.get('/14', (req, res) => {
  let d = 'x';
  do {
    work();
    d = req.query.q;
  } while (flag(7));
  exec('ls ' + d); // RUN:CMDI dolast
});
app.get('/15', (req, res) => {
  let d = req.query.q;
  while (flag(7)) {
    d = 'a';
  }
  exec('ls ' + d); // RUN:CMDI zero
});
app.get('/16', (req, res) => {
  let d = req.query.q;
  while (true) {
    d = 'a';
    if (flag(1)) {
      break;
    }
  }
  exec('ls ' + d); // NOT:CMDI ever
});
app.get('/17', (req, res) => {
  let d = 'x';
  while (true) {
    d = req.query.q;
    if (flag(1)) {
      break;
    }
    d = 'a';
  }
  exec('ls ' + d); // RUN:CMDI ever1
});
app.get('/18', (req, res) => {
  let d = 'ls';
  for (const x of xs) {
    exec('ls ' + d); // RUN:CMDI carried
    d = req.query.q;
  }
});
app.get('/19', (req, res) => {
  let d = 'ls';
  for (const x of xs) {
    d = 'ls';
    exec('ls ' + d); // NOT:CMDI nocarry
    d = req.query.q;
  }
});
app.get('/20', (req, res) => {
  let d = 'x';
  if (flag(1)) {
    d = req.query.q;
    console.log(d);
    return res.end();
  }
  exec('ls ' + d); // NOT:CMDI early
});
app.get('/21', (req, res) => {
  let d = 'x';
  if (flag(1)) {
    d = req.query.q;
    if (flag(2)) {
      return res.end();
    }
  }
  exec('ls ' + d); // RUN:CMDI early1
});
app.get('/22', (req, res) => {
  let d = 'x';
  try {
    d = req.query.q;
    work();
    d = 'y';
  }
  catch (e) {
    exec('ls ' + d); // RUN:CMDI throwback
  }
});
app.get('/23', (req, res) => {
  let d = 'x';
  try {
    d = req.query.q;
    work();
  }
  finally {
    d = 'z';
  }
  exec('ls ' + d); // NOT:CMDI final
});
app.get('/24', (req, res) => {
  let d = 'x';
  try {
    d = req.query.q;
    work();
    return res.end();
  }
  catch (e) {
    d = 'a';
  }
  exec('ls ' + d); // NOT:CMDI tryleave
});
app.get('/25', (req, res) => {
  let d = 'x';
  try {
    d = req.query.q;
    work();
  }
  catch (e) {
    d = 'a';
    return res.end();
  }
  exec('ls ' + d); // RUN:CMDI catchleave
});
app.get('/26', (req, res) => {
  let d = 'x';
  console.log(d);
   {
    let d = req.query.q;
    console.log(d);
  }
  exec('ls ' + d); // NOT:CMDI shade
});
app.get('/27', (req, res) => {
  let d = req.query.q;
  console.log(d);
   {
    let d = 'x';
    console.log(d);
  }
  exec('ls ' + d); // RUN:CMDI shade1
});
app.get('/28', (req, res) => {
  let d = 'ls ';
  d += req.query.q;
  exec('ls ' + d); // RUN:CMDI addafter
});
app.get('/29', (req, res) => {
  let d = 'ls ';
  d += req.query.q;
  d = 'id';
  exec('ls ' + d); // NOT:CMDI addreset
});
app.get('/30', (req, res) => {
  let d = 'ls ';
  if (flag(1)) {
    d += req.query.q;
  } else {
    d += '-l';
  }
  exec('ls ' + d); // RUN:CMDI addif
});
app.get('/31', (req, res) => {
  let d = req.query.q;
  d = d + ' -l';
  d = d + ' -a';
  exec('ls ' + d); // RUN:CMDI selfadd
});
app.get('/32', (req, res) => {
  let d = 'x';
  if (flag(1)) { d = req.query.q; } else { d = 'v'; }
  exec('ls ' + d); // RUN:CMDI oneline
});
app.get('/33', (req, res) => {
  let d = req.query.q;
  console.log(d);
  if (flag(1)) { d = 'a'; } else { d = 'v'; }
  exec('ls ' + d); // NOT:CMDI oneline0
});
app.get('/34', (req, res) => {
  let d = 'x';
  switch (m) {
    case 1:
      d = req.query.q;
    case 2:
      exec('ls ' + d); // RUN:CMDI swfall
      break;
  }
});
app.get('/35', (req, res) => {
  let d = 'x';
  switch (m) {
    case 1:
      d = req.query.q;
      console.log(d);
      break;
    case 2:
      exec('ls ' + d); // NOT:CMDI swstop
      break;
  }
});
app.get('/36', (req, res) => {
  let d = 'x';
  for (const x of xs) {
    switch (m) {
      case 1:
        d = req.query.q;
        break;
      default:
        work();
        break;
    }
    if (flag(1)) {
      break;
    }
    d = 'a';
  }
  exec('ls ' + d); // RUN:CMDI swloop
});
app.get('/37', (req, res) => {
  let d = req.query.q;
  let k = d;
  d = 'a';
  console.log(k);
  exec('ls ' + d); // NOT:CMDI twovars
});
app.get('/38', (req, res) => {
  let d = req.query.q;
  let k = d;
  d = 'a';
  console.log(d);
  exec('ls ' + k); // RUN:CMDI twovars1
});
app.get('/39', (req, res) => {
  let d = 'x';
  if (flag(1)) {
    if (flag(2)) {
      if (flag(3)) {
        d = req.query.q;
      } else {
        d = 'a';
      }
    } else {
      d = 'b';
    }
  } else {
    d = 'c';
  }
  exec('ls ' + d); // RUN:CMDI deep
});
app.get('/40', (req, res) => {
  let d = req.query.q;
  console.log(d);
  if (flag(1)) {
    if (flag(2)) {
      if (flag(3)) {
        d = 'd';
      } else {
        d = 'a';
      }
    } else {
      d = 'b';
    }
  } else {
    d = 'c';
  }
  exec('ls ' + d); // NOT:CMDI deep0
});
app.get('/41', (req, res) => {
  let d = req.query.q;
  if (flag(1)) {
    d = 'a';
    console.log(d);
    return res.end();
  } else {
    work();
  }
  exec('ls ' + d); // RUN:CMDI leaveall
});
app.get('/42', (req, res) => {
  let d = 'x';
  for (const x of xs) {
    if (flag(1)) {
      d = req.query.q;
      console.log(d);
      return res.end();
    }
  }
  exec('ls ' + d); // NOT:CMDI loopleave
});
app.listen(3000);
""",
    },
    'turn_py': {
        'requirements.txt': """flask==3.0
""",
        'app.py': """import base64
import os
import re
from urllib.parse import unquote
from flask import Flask, abort, request
app = Flask(__name__)
BASE = '/srv/files'
m = 1
xs = []
MODE = os.environ.get('MODE')


def work():
    return int('1')


def flag(n):
    return os.environ.get('F%d' % n) == '1'


@app.route('/1')
def f1():
    o = request.get_json()
    if not o.get('cmd'):
        o['cmd'] = 'ls'
    os.system('ls ' + o['cmd']) # RUN:CMDI slotdef
    return 'ok'


@app.route('/2')
def f2():
    o = request.get_json()
    o['cmd'] = 'ls'
    os.system('ls ' + o['cmd']) # NOT:CMDI slotkill
    return 'ok'


@app.route('/3')
def f3():
    o = request.get_json()
    o['x'] = 'ls'
    os.system('ls ' + o['cmd']) # RUN:CMDI slotother
    return 'ok'


@app.route('/4')
def f4():
    o = {}
    o['cmd'] = 'ls'
    o = request.get_json()
    os.system('ls ' + o['cmd']) # RUN:CMDI slotrenew
    return 'ok'


@app.route('/5')
def f5():
    o = {}
    o['cmd'] = request.args.get('q')
    o = {}
    o['cmd'] = 'ls'
    os.system('ls ' + o['cmd']) # NOT:CMDI slotclear
    return 'ok'


@app.route('/6')
def f6():
    o = {}
    o['cmd'] = request.args.get('q')
    o['cmd'] = 'ls'
    os.system('ls ' + o['cmd']) # NOT:CMDI slottwice
    return 'ok'


@app.route('/7')
def f7():
    o = {}
    o['cmd'] = request.args.get('q')
    if flag(1):
        o['cmd'] = 'ls'
    os.system('ls ' + o['cmd']) # RUN:CMDI slotif
    return 'ok'


@app.route('/8')
def f8():
    o = {}
    o['cmd'] = request.args.get('q')
    if flag(1):
        o['cmd'] = 'ls'
    else:
        o['cmd'] = 'id'
    os.system('ls ' + o['cmd']) # NOT:CMDI slotboth
    return 'ok'


@app.route('/9')
def f9():
    d = 'x'
    for x in xs:
        d = request.args.get('q')
        if flag(1):
            continue
        d = 'a'
    os.system('ls ' + d) # RUN:CMDI goon
    return 'ok'


@app.route('/10')
def f10():
    d = 'x'
    for x in xs:
        d = request.args.get('q')
        print(d)
        d = 'a'
    os.system('ls ' + d) # NOT:CMDI goon0
    return 'ok'


@app.route('/11')
def f11():
    d = 'x'
    for x in xs:
        while flag(7):
            if flag(1):
                d = request.args.get('q')
                break
            d = 'a'
        d = 'b'
    os.system('ls ' + d) # NOT:CMDI inneronly
    return 'ok'


@app.route('/12')
def f12():
    d = request.args.get('q')
    while flag(7):
        d = 'a'
    os.system('ls ' + d) # RUN:CMDI zero
    return 'ok'


@app.route('/13')
def f13():
    d = request.args.get('q')
    while True:
        d = 'a'
        if flag(1):
            break
    os.system('ls ' + d) # NOT:CMDI ever
    return 'ok'


@app.route('/14')
def f14():
    d = 'x'
    while True:
        d = request.args.get('q')
        if flag(1):
            break
        d = 'a'
    os.system('ls ' + d) # RUN:CMDI ever1
    return 'ok'


@app.route('/15')
def f15():
    d = 'ls'
    for x in xs:
        os.system('ls ' + d) # RUN:CMDI carried
        d = request.args.get('q')
    return 'ok'


@app.route('/16')
def f16():
    d = 'ls'
    for x in xs:
        d = 'ls'
        os.system('ls ' + d) # NOT:CMDI nocarry
        d = request.args.get('q')
    return 'ok'


@app.route('/17')
def f17():
    d = 'x'
    if flag(1):
        d = request.args.get('q')
        print(d)
        return 'no'
    os.system('ls ' + d) # NOT:CMDI early
    return 'ok'


@app.route('/18')
def f18():
    d = 'x'
    if flag(1):
        d = request.args.get('q')
        if flag(2):
            return 'no'
    os.system('ls ' + d) # RUN:CMDI early1
    return 'ok'


@app.route('/19')
def f19():
    d = 'x'
    try:
        d = request.args.get('q')
        work()
        d = 'y'
    except ValueError:
        os.system('ls ' + d) # RUN:CMDI throwback
    return 'ok'


@app.route('/20')
def f20():
    d = 'x'
    try:
        d = request.args.get('q')
        work()
    finally:
        d = 'z'
    os.system('ls ' + d) # NOT:CMDI final
    return 'ok'


@app.route('/21')
def f21():
    d = 'x'
    try:
        d = request.args.get('q')
        work()
        return 'no'
    except ValueError:
        d = 'a'
    os.system('ls ' + d) # NOT:CMDI tryleave
    return 'ok'


@app.route('/22')
def f22():
    d = 'x'
    try:
        d = request.args.get('q')
        work()
    except ValueError:
        d = 'a'
        return 'no'
    os.system('ls ' + d) # RUN:CMDI catchleave
    return 'ok'


@app.route('/23')
def f23():
    d = 'ls '
    d += request.args.get('q')
    os.system('ls ' + d) # RUN:CMDI addafter
    return 'ok'


@app.route('/24')
def f24():
    d = 'ls '
    d += request.args.get('q')
    d = 'id'
    os.system('ls ' + d) # NOT:CMDI addreset
    return 'ok'


@app.route('/25')
def f25():
    d = 'ls '
    if flag(1):
        d += request.args.get('q')
    else:
        d += '-l'
    os.system('ls ' + d) # RUN:CMDI addif
    return 'ok'


@app.route('/26')
def f26():
    d = request.args.get('q')
    d = d + ' -l'
    d = d + ' -a'
    os.system('ls ' + d) # RUN:CMDI selfadd
    return 'ok'


@app.route('/27')
def f27():
    d = 'x'
    d = request.args.get('q') if flag(1) else 'v'
    os.system('ls ' + d) # RUN:CMDI oneline
    return 'ok'


@app.route('/28')
def f28():
    d = request.args.get('q')
    k = d
    d = 'a'
    print(k)
    os.system('ls ' + d) # NOT:CMDI twovars
    return 'ok'


@app.route('/29')
def f29():
    d = request.args.get('q')
    k = d
    d = 'a'
    print(d)
    os.system('ls ' + k) # RUN:CMDI twovars1
    return 'ok'


@app.route('/30')
def f30():
    d = 'x'
    if flag(1):
        if flag(2):
            if flag(3):
                d = request.args.get('q')
            else:
                d = 'a'
        else:
            d = 'b'
    else:
        d = 'c'
    os.system('ls ' + d) # RUN:CMDI deep
    return 'ok'


@app.route('/31')
def f31():
    d = request.args.get('q')
    print(d)
    if flag(1):
        if flag(2):
            if flag(3):
                d = 'd'
            else:
                d = 'a'
        else:
            d = 'b'
    else:
        d = 'c'
    os.system('ls ' + d) # NOT:CMDI deep0
    return 'ok'


@app.route('/32')
def f32():
    d = request.args.get('q')
    if flag(1):
        d = 'a'
        print(d)
        return 'no'
    else:
        work()
    os.system('ls ' + d) # RUN:CMDI leaveall
    return 'ok'


@app.route('/33')
def f33():
    d = 'x'
    for x in xs:
        if flag(1):
            d = request.args.get('q')
            print(d)
            return 'no'
    os.system('ls ' + d) # NOT:CMDI loopleave
    return 'ok'


""",
    },
    'turn_java': {
        'pom.xml': """<project><artifactId>w</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>""",
        'src/main/java/shop/Run.java': r"""package shop;

import java.io.*;
import java.net.URLDecoder;
import java.util.regex.*;
import javax.servlet.http.*;
import org.apache.commons.codec.binary.Base64;
import org.springframework.web.bind.annotation.*;

@RestController
public class Run {
    private static final String BASE = "/srv/files";
    private boolean on;
    private static final Pattern WORD = Pattern.compile("^[a-z]+$");
    private static final Pattern PART = Pattern.compile("[a-z]+");

    static boolean isValidName(String v) {
        boolean fine = false;
        Pattern p = Pattern.compile("^[\\w.]+$");
        Matcher m = p.matcher(v);
        if (m.find()) {
            return true;
        }
        return fine;
    }

    static boolean isValidServer(String v) {
        boolean fine = false;
        Pattern p = Pattern.compile("^[\\w.]+(\\s*;\\s*(cat|less)\\s*/etc/hosts)?$");
        Matcher m = p.matcher(v);
        if (m.find()) {
            return true;
        }
        return fine;
    }

    private int m;
    private java.util.List<String> xs;
    void work() throws Exception { }
    InputStream open() { return null; }

    boolean flag(int n) { return m == n; }

    @GetMapping("/1")
    public void f1(HttpServletRequest req) throws Exception {
        Map<String, String> o = new HashMap<>();
        o.put("cmd", req.getParameter("q"));
        o = new HashMap<>();
        o.put("cmd", "ls");
        Runtime.getRuntime().exec("ls " + o.get("cmd")); // NOT:CMDI slotclear
    }

    @GetMapping("/2")
    public void f2(HttpServletRequest req) throws Exception {
        Map<String, String> o = new HashMap<>();
        o.put("cmd", req.getParameter("q"));
        o.put("cmd", "ls");
        Runtime.getRuntime().exec("ls " + o.get("cmd")); // NOT:CMDI slottwice
    }

    @GetMapping("/3")
    public void f3(HttpServletRequest req) throws Exception {
        Map<String, String> o = new HashMap<>();
        o.put("cmd", req.getParameter("q"));
        if (flag(1)) {
            o.put("cmd", "ls");
        }
        Runtime.getRuntime().exec("ls " + o.get("cmd")); // RUN:CMDI slotif
    }

    @GetMapping("/4")
    public void f4(HttpServletRequest req) throws Exception {
        Map<String, String> o = new HashMap<>();
        o.put("cmd", req.getParameter("q"));
        if (flag(1)) {
            o.put("cmd", "ls");
        } else {
            o.put("cmd", "id");
        }
        Runtime.getRuntime().exec("ls " + o.get("cmd")); // NOT:CMDI slotboth
    }

    @GetMapping("/5")
    public void f5(HttpServletRequest req) throws Exception {
        String d = "x";
        for (String x : xs) {
            d = req.getParameter("q");
            if (flag(1)) {
                continue;
            }
            d = "a";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI goon
    }

    @GetMapping("/6")
    public void f6(HttpServletRequest req) throws Exception {
        String d = "x";
        for (String x : xs) {
            d = req.getParameter("q");
            System.out.println(d);
            d = "a";
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI goon0
    }

    @GetMapping("/7")
    public void f7(HttpServletRequest req) throws Exception {
        String d = "x";
        outer: for (String x : xs) {
            while (flag(7)) {
                if (flag(1)) {
                    d = req.getParameter("q");
                    break outer;
                }
                d = "a";
            }
            d = "b";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI outer
    }

    @GetMapping("/8")
    public void f8(HttpServletRequest req) throws Exception {
        String d = "x";
        for (String x : xs) {
            while (flag(7)) {
                if (flag(1)) {
                    d = req.getParameter("q");
                    break;
                }
                d = "a";
            }
            d = "b";
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI inneronly
    }

    @GetMapping("/9")
    public void f9(HttpServletRequest req) throws Exception {
        String d = req.getParameter("q");
        do {
            d = "a";
            work();
        } while (flag(7));
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI dofirst
    }

    @GetMapping("/10")
    public void f10(HttpServletRequest req) throws Exception {
        String d = "x";
        do {
            work();
            d = req.getParameter("q");
        } while (flag(7));
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI dolast
    }

    @GetMapping("/11")
    public void f11(HttpServletRequest req) throws Exception {
        String d = req.getParameter("q");
        while (flag(7)) {
            d = "a";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI zero
    }

    @GetMapping("/12")
    public void f12(HttpServletRequest req) throws Exception {
        String d = req.getParameter("q");
        while (true) {
            d = "a";
            if (flag(1)) {
                break;
            }
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI ever
    }

    @GetMapping("/13")
    public void f13(HttpServletRequest req) throws Exception {
        String d = "x";
        while (true) {
            d = req.getParameter("q");
            if (flag(1)) {
                break;
            }
            d = "a";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI ever1
    }

    @GetMapping("/14")
    public void f14(HttpServletRequest req) throws Exception {
        String d = "ls";
        for (String x : xs) {
            Runtime.getRuntime().exec("ls " + d); // RUN:CMDI carried
            d = req.getParameter("q");
        }
    }

    @GetMapping("/15")
    public void f15(HttpServletRequest req) throws Exception {
        String d = "ls";
        for (String x : xs) {
            d = "ls";
            Runtime.getRuntime().exec("ls " + d); // NOT:CMDI nocarry
            d = req.getParameter("q");
        }
    }

    @GetMapping("/16")
    public void f16(HttpServletRequest req) throws Exception {
        String d = "x";
        if (flag(1)) {
            d = req.getParameter("q");
            System.out.println(d);
            return;
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI early
    }

    @GetMapping("/17")
    public void f17(HttpServletRequest req) throws Exception {
        String d = "x";
        if (flag(1)) {
            d = req.getParameter("q");
            if (flag(2)) {
                return;
            }
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI early1
    }

    @GetMapping("/18")
    public void f18(HttpServletRequest req) throws Exception {
        String d = "x";
        try {
            d = req.getParameter("q");
            work();
            d = "y";
        }
        catch (Exception e) {
            Runtime.getRuntime().exec("ls " + d); // RUN:CMDI throwback
        }
    }

    @GetMapping("/19")
    public void f19(HttpServletRequest req) throws Exception {
        String d = "x";
        try {
            d = req.getParameter("q");
            work();
        }
        finally {
            d = "z";
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI final
    }

    @GetMapping("/20")
    public void f20(HttpServletRequest req) throws Exception {
        String d = "x";
        try {
            d = req.getParameter("q");
            work();
            return;
        }
        catch (Exception e) {
            d = "a";
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI tryleave
    }

    @GetMapping("/21")
    public void f21(HttpServletRequest req) throws Exception {
        String d = "x";
        try {
            d = req.getParameter("q");
            work();
        }
        catch (Exception e) {
            d = "a";
            return;
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI catchleave
    }

    @GetMapping("/22")
    public void f22(HttpServletRequest req) throws Exception {
        String d = "ls ";
        d += req.getParameter("q");
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI addafter
    }

    @GetMapping("/23")
    public void f23(HttpServletRequest req) throws Exception {
        String d = "ls ";
        d += req.getParameter("q");
        d = "id";
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI addreset
    }

    @GetMapping("/24")
    public void f24(HttpServletRequest req) throws Exception {
        String d = "ls ";
        if (flag(1)) {
            d += req.getParameter("q");
        } else {
            d += "-l";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI addif
    }

    @GetMapping("/25")
    public void f25(HttpServletRequest req) throws Exception {
        String d = req.getParameter("q");
        d = d + " -l";
        d = d + " -a";
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI selfadd
    }

    @GetMapping("/26")
    public void f26(HttpServletRequest req) throws Exception {
        String d = "x";
        if (flag(1)) { d = req.getParameter("q"); } else { d = "v"; }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI oneline
    }

    @GetMapping("/27")
    public void f27(HttpServletRequest req) throws Exception {
        String d = req.getParameter("q");
        System.out.println(d);
        if (flag(1)) { d = "a"; } else { d = "v"; }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI oneline0
    }

    @GetMapping("/28")
    public void f28(HttpServletRequest req) throws Exception {
        String d = "x";
        switch (m) {
            case 1:
                d = req.getParameter("q");
            case 2:
                Runtime.getRuntime().exec("ls " + d); // RUN:CMDI swfall
                break;
        }
    }

    @GetMapping("/29")
    public void f29(HttpServletRequest req) throws Exception {
        String d = "x";
        switch (m) {
            case 1:
                d = req.getParameter("q");
                System.out.println(d);
                break;
            case 2:
                Runtime.getRuntime().exec("ls " + d); // NOT:CMDI swstop
                break;
        }
    }

    @GetMapping("/30")
    public void f30(HttpServletRequest req) throws Exception {
        String d = "x";
        for (String x : xs) {
            switch (m) {
                case 1:
                    d = req.getParameter("q");
                    break;
                default:
                    work();
                    break;
            }
            if (flag(1)) {
                break;
            }
            d = "a";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI swloop
    }

    @GetMapping("/31")
    public void f31(HttpServletRequest req) throws Exception {
        String d = req.getParameter("q");
        String k = d;
        d = "a";
        System.out.println(k);
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI twovars
    }

    @GetMapping("/32")
    public void f32(HttpServletRequest req) throws Exception {
        String d = req.getParameter("q");
        String k = d;
        d = "a";
        System.out.println(d);
        Runtime.getRuntime().exec("ls " + k); // RUN:CMDI twovars1
    }

    @GetMapping("/33")
    public void f33(HttpServletRequest req) throws Exception {
        String d = "x";
        if (flag(1)) {
            if (flag(2)) {
                if (flag(3)) {
                    d = req.getParameter("q");
                } else {
                    d = "a";
                }
            } else {
                d = "b";
            }
        } else {
            d = "c";
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI deep
    }

    @GetMapping("/34")
    public void f34(HttpServletRequest req) throws Exception {
        String d = req.getParameter("q");
        System.out.println(d);
        if (flag(1)) {
            if (flag(2)) {
                if (flag(3)) {
                    d = "d";
                } else {
                    d = "a";
                }
            } else {
                d = "b";
            }
        } else {
            d = "c";
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI deep0
    }

    @GetMapping("/35")
    public void f35(HttpServletRequest req) throws Exception {
        String d = req.getParameter("q");
        if (flag(1)) {
            d = "a";
            System.out.println(d);
            return;
        } else {
            work();
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI leaveall
    }

    @GetMapping("/36")
    public void f36(HttpServletRequest req) throws Exception {
        String d = "x";
        for (String x : xs) {
            if (flag(1)) {
                d = req.getParameter("q");
                System.out.println(d);
                return;
            }
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI loopleave
    }

}
""",
    },
    'turn_kt': {
        'build.gradle.kts': """plugins { kotlin("jvm") }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }
""",
        'src/main/kotlin/shop/Run.kt': """package shop

import java.io.File
import java.util.regex.Pattern
import javax.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*

const val BASE = "/srv/files"
val WORD: Pattern = Pattern.compile("^[a-z]+$")

fun <T> pick(x: T): T = x

@RestController
class Run(private val mode: Boolean, private val m: Int, private val xs: List<String>) {
    fun work() { }

    fun flag(n: Int): Boolean = m == n

    @GetMapping("/1")
    fun f1(req: HttpServletRequest) {
        var o = mutableMapOf<String, String>()
        o["cmd"] = req.getParameter("q")
        o = mutableMapOf<String, String>()
        o["cmd"] = "ls"
        Runtime.getRuntime().exec("ls " + o["cmd"]) // NOT:CMDI slotclear
    }

    @GetMapping("/2")
    fun f2(req: HttpServletRequest) {
        var o = mutableMapOf<String, String>()
        o["cmd"] = req.getParameter("q")
        o["cmd"] = "ls"
        Runtime.getRuntime().exec("ls " + o["cmd"]) // NOT:CMDI slottwice
    }

    @GetMapping("/3")
    fun f3(req: HttpServletRequest) {
        var o = mutableMapOf<String, String>()
        o["cmd"] = req.getParameter("q")
        if (flag(1)) {
            o["cmd"] = "ls"
        }
        Runtime.getRuntime().exec("ls " + o["cmd"]) // RUN:CMDI slotif
    }

    @GetMapping("/4")
    fun f4(req: HttpServletRequest) {
        var o = mutableMapOf<String, String>()
        o["cmd"] = req.getParameter("q")
        if (flag(1)) {
            o["cmd"] = "ls"
        } else {
            o["cmd"] = "id"
        }
        Runtime.getRuntime().exec("ls " + o["cmd"]) // NOT:CMDI slotboth
    }

    @GetMapping("/5")
    fun f5(req: HttpServletRequest) {
        var d = "x"
        for (x in xs) {
            d = req.getParameter("q")
            if (flag(1)) {
                continue
            }
            d = "a"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI goon
    }

    @GetMapping("/6")
    fun f6(req: HttpServletRequest) {
        var d = "x"
        for (x in xs) {
            d = req.getParameter("q")
            println(d)
            d = "a"
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI goon0
    }

    @GetMapping("/7")
    fun f7(req: HttpServletRequest) {
        var d = "x"
        outer@ for (x in xs) {
            while (flag(7)) {
                if (flag(1)) {
                    d = req.getParameter("q")
                    break@outer
                }
                d = "a"
            }
            d = "b"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI outer
    }

    @GetMapping("/8")
    fun f8(req: HttpServletRequest) {
        var d = "x"
        for (x in xs) {
            while (flag(7)) {
                if (flag(1)) {
                    d = req.getParameter("q")
                    break
                }
                d = "a"
            }
            d = "b"
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI inneronly
    }

    @GetMapping("/9")
    fun f9(req: HttpServletRequest) {
        var d = req.getParameter("q")
        do {
            d = "a"
            work()
        } while (flag(7))
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI dofirst
    }

    @GetMapping("/10")
    fun f10(req: HttpServletRequest) {
        var d = "x"
        do {
            work()
            d = req.getParameter("q")
        } while (flag(7))
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI dolast
    }

    @GetMapping("/11")
    fun f11(req: HttpServletRequest) {
        var d = req.getParameter("q")
        while (flag(7)) {
            d = "a"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI zero
    }

    @GetMapping("/12")
    fun f12(req: HttpServletRequest) {
        var d = req.getParameter("q")
        while (true) {
            d = "a"
            if (flag(1)) {
                break
            }
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI ever
    }

    @GetMapping("/13")
    fun f13(req: HttpServletRequest) {
        var d = "x"
        while (true) {
            d = req.getParameter("q")
            if (flag(1)) {
                break
            }
            d = "a"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI ever1
    }

    @GetMapping("/14")
    fun f14(req: HttpServletRequest) {
        var d = "ls"
        for (x in xs) {
            Runtime.getRuntime().exec("ls " + d) // RUN:CMDI carried
            d = req.getParameter("q")
        }
    }

    @GetMapping("/15")
    fun f15(req: HttpServletRequest) {
        var d = "ls"
        for (x in xs) {
            d = "ls"
            Runtime.getRuntime().exec("ls " + d) // NOT:CMDI nocarry
            d = req.getParameter("q")
        }
    }

    @GetMapping("/16")
    fun f16(req: HttpServletRequest) {
        var d = "x"
        if (flag(1)) {
            d = req.getParameter("q")
            println(d)
            return
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI early
    }

    @GetMapping("/17")
    fun f17(req: HttpServletRequest) {
        var d = "x"
        if (flag(1)) {
            d = req.getParameter("q")
            if (flag(2)) {
                return
            }
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI early1
    }

    @GetMapping("/18")
    fun f18(req: HttpServletRequest) {
        var d = "x"
        try {
            d = req.getParameter("q")
            work()
            d = "y"
        }
        catch (e: Exception) {
            Runtime.getRuntime().exec("ls " + d) // RUN:CMDI throwback
        }
    }

    @GetMapping("/19")
    fun f19(req: HttpServletRequest) {
        var d = "x"
        try {
            d = req.getParameter("q")
            work()
        }
        finally {
            d = "z"
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI final
    }

    @GetMapping("/20")
    fun f20(req: HttpServletRequest) {
        var d = "x"
        try {
            d = req.getParameter("q")
            work()
            return
        }
        catch (e: Exception) {
            d = "a"
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI tryleave
    }

    @GetMapping("/21")
    fun f21(req: HttpServletRequest) {
        var d = "x"
        try {
            d = req.getParameter("q")
            work()
        }
        catch (e: Exception) {
            d = "a"
            return
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI catchleave
    }

    @GetMapping("/22")
    fun f22(req: HttpServletRequest) {
        var d = "x"
        println(d)
        if (true) {
            var d = req.getParameter("q")
            println(d)
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI shade
    }

    @GetMapping("/23")
    fun f23(req: HttpServletRequest) {
        var d = req.getParameter("q")
        println(d)
        if (true) {
            var d = "x"
            println(d)
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI shade1
    }

    @GetMapping("/24")
    fun f24(req: HttpServletRequest) {
        var d = "ls "
        d += req.getParameter("q")
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI addafter
    }

    @GetMapping("/25")
    fun f25(req: HttpServletRequest) {
        var d = "ls "
        d += req.getParameter("q")
        d = "id"
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI addreset
    }

    @GetMapping("/26")
    fun f26(req: HttpServletRequest) {
        var d = "ls "
        if (flag(1)) {
            d += req.getParameter("q")
        } else {
            d += "-l"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI addif
    }

    @GetMapping("/27")
    fun f27(req: HttpServletRequest) {
        var d = req.getParameter("q")
        d = d + " -l"
        d = d + " -a"
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI selfadd
    }

    @GetMapping("/28")
    fun f28(req: HttpServletRequest) {
        var d = "x"
        if (flag(1)) { d = req.getParameter("q") } else { d = "v" }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI oneline
    }

    @GetMapping("/29")
    fun f29(req: HttpServletRequest) {
        var d = req.getParameter("q")
        var k = d
        d = "a"
        println(k)
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI twovars
    }

    @GetMapping("/30")
    fun f30(req: HttpServletRequest) {
        var d = req.getParameter("q")
        var k = d
        d = "a"
        println(d)
        Runtime.getRuntime().exec("ls " + k) // RUN:CMDI twovars1
    }

    @GetMapping("/31")
    fun f31(req: HttpServletRequest) {
        var d = "x"
        if (flag(1)) {
            if (flag(2)) {
                if (flag(3)) {
                    d = req.getParameter("q")
                } else {
                    d = "a"
                }
            } else {
                d = "b"
            }
        } else {
            d = "c"
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI deep
    }

    @GetMapping("/32")
    fun f32(req: HttpServletRequest) {
        var d = req.getParameter("q")
        println(d)
        if (flag(1)) {
            if (flag(2)) {
                if (flag(3)) {
                    d = "d"
                } else {
                    d = "a"
                }
            } else {
                d = "b"
            }
        } else {
            d = "c"
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI deep0
    }

    @GetMapping("/33")
    fun f33(req: HttpServletRequest) {
        var d = req.getParameter("q")
        if (flag(1)) {
            d = "a"
            println(d)
            return
        } else {
            work()
        }
        Runtime.getRuntime().exec("ls " + d) // RUN:CMDI leaveall
    }

    @GetMapping("/34")
    fun f34(req: HttpServletRequest) {
        var d = "x"
        for (x in xs) {
            if (flag(1)) {
                d = req.getParameter("q")
                println(d)
                return
            }
        }
        Runtime.getRuntime().exec("ls " + d) // NOT:CMDI loopleave
    }

}
""",
    },
    'turn_go': {
        'go.mod': """module shop

go 1.22
""",
        'main.go': """package main

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var base = "/srv/files"
var word = regexp.MustCompile("^[a-z]+$")
var mode = os.Getenv("MODE") != ""

var m = len(os.Args)
var xs = []string{}
var ch = make(chan int)

func flag(n int) bool { return m == n }

func work() {}

func f1(w http.ResponseWriter, r *http.Request) {
	o := map[string]string{}
	o["cmd"] = r.FormValue("q")
	o = map[string]string{}
	o["cmd"] = "ls"
	exec.Command("sh", "-c", "ls "+o["cmd"]).Run() // NOT:CMDI slotclear
}

func f2(w http.ResponseWriter, r *http.Request) {
	o := map[string]string{}
	o["cmd"] = r.FormValue("q")
	o["cmd"] = "ls"
	exec.Command("sh", "-c", "ls "+o["cmd"]).Run() // NOT:CMDI slottwice
}

func f3(w http.ResponseWriter, r *http.Request) {
	o := map[string]string{}
	o["cmd"] = r.FormValue("q")
	if flag(1) {
		o["cmd"] = "ls"
	}
	exec.Command("sh", "-c", "ls "+o["cmd"]).Run() // RUN:CMDI slotif
}

func f4(w http.ResponseWriter, r *http.Request) {
	o := map[string]string{}
	o["cmd"] = r.FormValue("q")
	if flag(1) {
		o["cmd"] = "ls"
	} else {
		o["cmd"] = "id"
	}
	exec.Command("sh", "-c", "ls "+o["cmd"]).Run() // NOT:CMDI slotboth
}

func f5(w http.ResponseWriter, r *http.Request) {
	d := "x"
	for _, x := range xs {
		_ = x
		d = r.FormValue("q")
		if flag(1) {
			continue
		}
		d = "a"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI goon
}

func f6(w http.ResponseWriter, r *http.Request) {
	d := "x"
	for _, x := range xs {
		_ = x
		d = r.FormValue("q")
		fmt.Println(d)
		d = "a"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI goon0
}

func f7(w http.ResponseWriter, r *http.Request) {
	d := "x"
	outer: for _, x := range xs {
		_ = x
		for flag(7) {
			if flag(1) {
				d = r.FormValue("q")
				break outer
			}
			d = "a"
		}
		d = "b"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI outer
}

func f8(w http.ResponseWriter, r *http.Request) {
	d := "x"
	for _, x := range xs {
		_ = x
		for flag(7) {
			if flag(1) {
				d = r.FormValue("q")
				break
			}
			d = "a"
		}
		d = "b"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI inneronly
}

func f9(w http.ResponseWriter, r *http.Request) {
	d := r.FormValue("q")
	for flag(7) {
		d = "a"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI zero
}

func f10(w http.ResponseWriter, r *http.Request) {
	d := r.FormValue("q")
	for {
		d = "a"
		if flag(1) {
			break
		}
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI ever
}

func f11(w http.ResponseWriter, r *http.Request) {
	d := "x"
	for {
		d = r.FormValue("q")
		if flag(1) {
			break
		}
		d = "a"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI ever1
}

func f12(w http.ResponseWriter, r *http.Request) {
	d := "ls"
	for _, x := range xs {
		_ = x
		exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI carried
		d = r.FormValue("q")
	}
}

func f13(w http.ResponseWriter, r *http.Request) {
	d := "ls"
	for _, x := range xs {
		_ = x
		d = "ls"
		exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI nocarry
		d = r.FormValue("q")
	}
}

func f14(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if flag(1) {
		d = r.FormValue("q")
		fmt.Println(d)
		return
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI early
}

func f15(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if flag(1) {
		d = r.FormValue("q")
		if flag(2) {
			return
		}
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI early1
}

func f16(w http.ResponseWriter, r *http.Request) {
	d := "x"
	fmt.Println(d)
	{
		d := r.FormValue("q")
		fmt.Println(d)
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI shade
}

func f17(w http.ResponseWriter, r *http.Request) {
	d := r.FormValue("q")
	fmt.Println(d)
	{
		d := "x"
		fmt.Println(d)
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI shade1
}

func f18(w http.ResponseWriter, r *http.Request) {
	d := "ls "
	d += r.FormValue("q")
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI addafter
}

func f19(w http.ResponseWriter, r *http.Request) {
	d := "ls "
	d += r.FormValue("q")
	d = "id"
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI addreset
}

func f20(w http.ResponseWriter, r *http.Request) {
	d := "ls "
	if flag(1) {
		d += r.FormValue("q")
	} else {
		d += "-l"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI addif
}

func f21(w http.ResponseWriter, r *http.Request) {
	d := r.FormValue("q")
	d = d + " -l"
	d = d + " -a"
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI selfadd
}

func f22(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if flag(1) { d = r.FormValue("q") } else { d = "v" }
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI oneline
}

func f23(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch m {
	case 1:
		d = r.FormValue("q")
		fallthrough
	case 2:
		exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI swfall
		work()
	}
}

func f24(w http.ResponseWriter, r *http.Request) {
	d := "x"
	switch m {
	case 1:
		d = r.FormValue("q")
		fmt.Println(d)
		work()
	case 2:
		exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI swstop
		work()
	}
}

func f25(w http.ResponseWriter, r *http.Request) {
	d := "x"
	for _, x := range xs {
		_ = x
		switch m {
		case 1:
			d = r.FormValue("q")
			work()
		default:
			work()
			work()
		}
		if flag(1) {
			break
		}
		d = "a"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI swloop
}

func f26(w http.ResponseWriter, r *http.Request) {
	d := r.FormValue("q")
	k := d
	d = "a"
	fmt.Println(k)
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI twovars
}

func f27(w http.ResponseWriter, r *http.Request) {
	d := r.FormValue("q")
	k := d
	d = "a"
	fmt.Println(d)
	exec.Command("sh", "-c", "ls "+k).Run() // RUN:CMDI twovars1
}

func f28(w http.ResponseWriter, r *http.Request) {
	d := "x"
	if flag(1) {
		if flag(2) {
			if flag(3) {
				d = r.FormValue("q")
			} else {
				d = "a"
			}
		} else {
			d = "b"
		}
	} else {
		d = "c"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI deep
}

func f29(w http.ResponseWriter, r *http.Request) {
	d := r.FormValue("q")
	fmt.Println(d)
	if flag(1) {
		if flag(2) {
			if flag(3) {
				d = "d"
			} else {
				d = "a"
			}
		} else {
			d = "b"
		}
	} else {
		d = "c"
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI deep0
}

func f30(w http.ResponseWriter, r *http.Request) {
	d := r.FormValue("q")
	if flag(1) {
		d = "a"
		fmt.Println(d)
		return
	} else {
		work()
	}
	exec.Command("sh", "-c", "ls "+d).Run() // RUN:CMDI leaveall
}

func f31(w http.ResponseWriter, r *http.Request) {
	d := "x"
	for _, x := range xs {
		_ = x
		if flag(1) {
			d = r.FormValue("q")
			fmt.Println(d)
			return
		}
	}
	exec.Command("sh", "-c", "ls "+d).Run() // NOT:CMDI loopleave
}

func main() {
	http.HandleFunc("/1", f1)
	http.HandleFunc("/2", f2)
	http.HandleFunc("/3", f3)
	http.HandleFunc("/4", f4)
	http.HandleFunc("/5", f5)
	http.HandleFunc("/6", f6)
	http.HandleFunc("/7", f7)
	http.HandleFunc("/8", f8)
	http.HandleFunc("/9", f9)
	http.HandleFunc("/10", f10)
	http.HandleFunc("/11", f11)
	http.HandleFunc("/12", f12)
	http.HandleFunc("/13", f13)
	http.HandleFunc("/14", f14)
	http.HandleFunc("/15", f15)
	http.HandleFunc("/16", f16)
	http.HandleFunc("/17", f17)
	http.HandleFunc("/18", f18)
	http.HandleFunc("/19", f19)
	http.HandleFunc("/20", f20)
	http.HandleFunc("/21", f21)
	http.HandleFunc("/22", f22)
	http.HandleFunc("/23", f23)
	http.HandleFunc("/24", f24)
	http.HandleFunc("/25", f25)
	http.HandleFunc("/26", f26)
	http.HandleFunc("/27", f27)
	http.HandleFunc("/28", f28)
	http.HandleFunc("/29", f29)
	http.HandleFunc("/30", f30)
	http.HandleFunc("/31", f31)
}
""",
    },
    'turn_cs': {
        'shop.csproj': """<Project Sdk="Microsoft.NET.Sdk.Web"></Project>""",
        'Controllers/RunController.cs': """using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("run")]
public class RunController : ControllerBase {
    private readonly string root = "/srv/files";
    private readonly bool mode;

    private readonly int m;
    private readonly string[] xs;
    void Work() { }
    Stream Open() { return null; }

    bool flag(int n) { return m == n; }

    [HttpGet("1")]
    public void F1() {
        var o = new Dictionary<string, string>();
        o["cmd"] = Request.Query["q"].ToString();
        o = new Dictionary<string, string>();
        o["cmd"] = "ls";
        Process.Start("cmd.exe", "/c dir " + o["cmd"]); // NOT:CMDI Slotclear
    }

    [HttpGet("2")]
    public void F2() {
        var o = new Dictionary<string, string>();
        o["cmd"] = Request.Query["q"].ToString();
        o["cmd"] = "ls";
        Process.Start("cmd.exe", "/c dir " + o["cmd"]); // NOT:CMDI Slottwice
    }

    [HttpGet("3")]
    public void F3() {
        var o = new Dictionary<string, string>();
        o["cmd"] = Request.Query["q"].ToString();
        if (flag(1)) {
            o["cmd"] = "ls";
        }
        Process.Start("cmd.exe", "/c dir " + o["cmd"]); // RUN:CMDI Slotif
    }

    [HttpGet("4")]
    public void F4() {
        var o = new Dictionary<string, string>();
        o["cmd"] = Request.Query["q"].ToString();
        if (flag(1)) {
            o["cmd"] = "ls";
        } else {
            o["cmd"] = "id";
        }
        Process.Start("cmd.exe", "/c dir " + o["cmd"]); // NOT:CMDI Slotboth
    }

    [HttpGet("5")]
    public void F5() {
        string d = "x";
        foreach (var x in xs) {
            d = Request.Query["q"].ToString();
            if (flag(1)) {
                continue;
            }
            d = "a";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Goon
    }

    [HttpGet("6")]
    public void F6() {
        string d = "x";
        foreach (var x in xs) {
            d = Request.Query["q"].ToString();
            Console.WriteLine(d);
            d = "a";
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Goon0
    }

    [HttpGet("7")]
    public void F7() {
        string d = "x";
        foreach (var x in xs) {
            while (flag(7)) {
                if (flag(1)) {
                    d = Request.Query["q"].ToString();
                    break;
                }
                d = "a";
            }
            d = "b";
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Inneronly
    }

    [HttpGet("8")]
    public void F8() {
        string d = Request.Query["q"].ToString();
        do {
            d = "a";
            Work();
        } while (flag(7));
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Dofirst
    }

    [HttpGet("9")]
    public void F9() {
        string d = "x";
        do {
            Work();
            d = Request.Query["q"].ToString();
        } while (flag(7));
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Dolast
    }

    [HttpGet("10")]
    public void F10() {
        string d = Request.Query["q"].ToString();
        while (flag(7)) {
            d = "a";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Zero
    }

    [HttpGet("11")]
    public void F11() {
        string d = Request.Query["q"].ToString();
        while (true) {
            d = "a";
            if (flag(1)) {
                break;
            }
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Ever
    }

    [HttpGet("12")]
    public void F12() {
        string d = "x";
        while (true) {
            d = Request.Query["q"].ToString();
            if (flag(1)) {
                break;
            }
            d = "a";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Ever1
    }

    [HttpGet("13")]
    public void F13() {
        string d = "ls";
        foreach (var x in xs) {
            Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Carried
            d = Request.Query["q"].ToString();
        }
    }

    [HttpGet("14")]
    public void F14() {
        string d = "ls";
        foreach (var x in xs) {
            d = "ls";
            Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Nocarry
            d = Request.Query["q"].ToString();
        }
    }

    [HttpGet("15")]
    public void F15() {
        string d = "x";
        if (flag(1)) {
            d = Request.Query["q"].ToString();
            Console.WriteLine(d);
            return;
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Early
    }

    [HttpGet("16")]
    public void F16() {
        string d = "x";
        if (flag(1)) {
            d = Request.Query["q"].ToString();
            if (flag(2)) {
                return;
            }
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Early1
    }

    [HttpGet("17")]
    public void F17() {
        string d = "x";
        try {
            d = Request.Query["q"].ToString();
            Work();
            d = "y";
        }
        catch (Exception) {
            Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Throwback
        }
    }

    [HttpGet("18")]
    public void F18() {
        string d = "x";
        try {
            d = Request.Query["q"].ToString();
            Work();
        }
        finally {
            d = "z";
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Final
    }

    [HttpGet("19")]
    public void F19() {
        string d = "x";
        try {
            d = Request.Query["q"].ToString();
            Work();
            return;
        }
        catch (Exception) {
            d = "a";
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Tryleave
    }

    [HttpGet("20")]
    public void F20() {
        string d = "x";
        try {
            d = Request.Query["q"].ToString();
            Work();
        }
        catch (Exception) {
            d = "a";
            return;
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Catchleave
    }

    [HttpGet("21")]
    public void F21() {
        string d = "ls ";
        d += Request.Query["q"].ToString();
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Addafter
    }

    [HttpGet("22")]
    public void F22() {
        string d = "ls ";
        d += Request.Query["q"].ToString();
        d = "id";
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Addreset
    }

    [HttpGet("23")]
    public void F23() {
        string d = "ls ";
        if (flag(1)) {
            d += Request.Query["q"].ToString();
        } else {
            d += "-l";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Addif
    }

    [HttpGet("24")]
    public void F24() {
        string d = Request.Query["q"].ToString();
        d = d + " -l";
        d = d + " -a";
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Selfadd
    }

    [HttpGet("25")]
    public void F25() {
        string d = "x";
        if (flag(1)) { d = Request.Query["q"].ToString(); } else { d = "v"; }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Oneline
    }

    [HttpGet("26")]
    public void F26() {
        string d = Request.Query["q"].ToString();
        Console.WriteLine(d);
        if (flag(1)) { d = "a"; } else { d = "v"; }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Oneline0
    }

    [HttpGet("27")]
    public void F27() {
        string d = Request.Query["q"].ToString();
        string k = d;
        d = "a";
        Console.WriteLine(k);
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Twovars
    }

    [HttpGet("28")]
    public void F28() {
        string d = Request.Query["q"].ToString();
        string k = d;
        d = "a";
        Console.WriteLine(d);
        Process.Start("cmd.exe", "/c dir " + k); // RUN:CMDI Twovars1
    }

    [HttpGet("29")]
    public void F29() {
        string d = "x";
        if (flag(1)) {
            if (flag(2)) {
                if (flag(3)) {
                    d = Request.Query["q"].ToString();
                } else {
                    d = "a";
                }
            } else {
                d = "b";
            }
        } else {
            d = "c";
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Deep
    }

    [HttpGet("30")]
    public void F30() {
        string d = Request.Query["q"].ToString();
        Console.WriteLine(d);
        if (flag(1)) {
            if (flag(2)) {
                if (flag(3)) {
                    d = "d";
                } else {
                    d = "a";
                }
            } else {
                d = "b";
            }
        } else {
            d = "c";
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Deep0
    }

    [HttpGet("31")]
    public void F31() {
        string d = Request.Query["q"].ToString();
        if (flag(1)) {
            d = "a";
            Console.WriteLine(d);
            return;
        } else {
            Work();
        }
        Process.Start("cmd.exe", "/c dir " + d); // RUN:CMDI Leaveall
    }

    [HttpGet("32")]
    public void F32() {
        string d = "x";
        foreach (var x in xs) {
            if (flag(1)) {
                d = Request.Query["q"].ToString();
                Console.WriteLine(d);
                return;
            }
        }
        Process.Start("cmd.exe", "/c dir " + d); // NOT:CMDI Loopleave
    }

}
""",
    },
    'turn_rb': {
        'Gemfile': """gem 'rails'
""",
        'config/routes.rb': """Rails.application.routes.draw do
  get '/1', to: 'run#x1'
  get '/2', to: 'run#x2'
  get '/3', to: 'run#x3'
  get '/4', to: 'run#x4'
  get '/5', to: 'run#x5'
  get '/6', to: 'run#x6'
  get '/7', to: 'run#x7'
  get '/8', to: 'run#x8'
  get '/9', to: 'run#x9'
  get '/10', to: 'run#x10'
  get '/11', to: 'run#x11'
  get '/12', to: 'run#x12'
  get '/13', to: 'run#x13'
  get '/14', to: 'run#x14'
  get '/15', to: 'run#x15'
  get '/16', to: 'run#x16'
  get '/17', to: 'run#x17'
  get '/18', to: 'run#x18'
  get '/19', to: 'run#x19'
  get '/20', to: 'run#x20'
  get '/21', to: 'run#x21'
  get '/22', to: 'run#x22'
  get '/23', to: 'run#x23'
  get '/24', to: 'run#x24'
  get '/25', to: 'run#x25'
  get '/26', to: 'run#x26'
  get '/27', to: 'run#x27'
  get '/28', to: 'run#x28'
  get '/29', to: 'run#x29'
  get '/30', to: 'run#x30'
  get '/31', to: 'run#x31'
  get '/32', to: 'run#x32'
  get '/33', to: 'run#x33'
  get '/34', to: 'run#x34'
  get '/35', to: 'run#x35'
  get '/36', to: 'run#x36'
end
""",
        'app/controllers/run_controller.rb': """class RunController < ApplicationController
  BASE = '/srv/files'
  MODE = ENV['MODE']

  def m
    ENV['M'].to_i
  end

  def xs
    []
  end

  def work
    1
  end

  def flag(n)
    ENV['F'] == n.to_s
  end

  def x1
    o = params.to_unsafe_h
    if o[:cmd].nil?
      o[:cmd] = 'ls'
    end
    system('ls ' + o[:cmd]) # RUN:CMDI slotdef
    head :ok
  end

  def x2
    o = params.to_unsafe_h
    o[:cmd] = 'ls'
    system('ls ' + o[:cmd]) # NOT:CMDI slotkill
    head :ok
  end

  def x3
    o = params.to_unsafe_h
    o[:x] = 'ls'
    system('ls ' + o[:cmd]) # RUN:CMDI slotother
    head :ok
  end

  def x4
    o = {}
    o[:cmd] = 'ls'
    o = params.to_unsafe_h
    system('ls ' + o[:cmd]) # RUN:CMDI slotrenew
    head :ok
  end

  def x5
    o = {}
    o[:cmd] = params[:q]
    o = {}
    o[:cmd] = 'ls'
    system('ls ' + o[:cmd]) # NOT:CMDI slotclear
    head :ok
  end

  def x6
    o = {}
    o[:cmd] = params[:q]
    o[:cmd] = 'ls'
    system('ls ' + o[:cmd]) # NOT:CMDI slottwice
    head :ok
  end

  def x7
    o = {}
    o[:cmd] = params[:q]
    if flag(1)
      o[:cmd] = 'ls'
    end
    system('ls ' + o[:cmd]) # RUN:CMDI slotif
    head :ok
  end

  def x8
    o = {}
    o[:cmd] = params[:q]
    if flag(1)
      o[:cmd] = 'ls'
    else
      o[:cmd] = 'id'
    end
    system('ls ' + o[:cmd]) # NOT:CMDI slotboth
    head :ok
  end

  def x9
    d = 'x'
    for x in xs
      d = params[:q]
      if flag(1)
        next
      end
      d = 'a'
    end
    system('ls ' + d) # RUN:CMDI goon
    head :ok
  end

  def x10
    d = 'x'
    for x in xs
      d = params[:q]
      puts d
      d = 'a'
    end
    system('ls ' + d) # NOT:CMDI goon0
    head :ok
  end

  def x11
    d = 'x'
    for x in xs
      while flag(7)
        if flag(1)
          d = params[:q]
          break
        end
        d = 'a'
      end
      d = 'b'
    end
    system('ls ' + d) # NOT:CMDI inneronly
    head :ok
  end

  def x12
    d = params[:q]
    begin
      d = 'a'
      work
    end while flag(7)
    system('ls ' + d) # NOT:CMDI dofirst
    head :ok
  end

  def x13
    d = 'x'
    begin
      work
      d = params[:q]
    end while flag(7)
    system('ls ' + d) # RUN:CMDI dolast
    head :ok
  end

  def x14
    d = params[:q]
    while flag(7)
      d = 'a'
    end
    system('ls ' + d) # RUN:CMDI zero
    head :ok
  end

  def x15
    d = params[:q]
    while true
      d = 'a'
      if flag(1)
        break
      end
    end
    system('ls ' + d) # NOT:CMDI ever
    head :ok
  end

  def x16
    d = 'x'
    while true
      d = params[:q]
      if flag(1)
        break
      end
      d = 'a'
    end
    system('ls ' + d) # RUN:CMDI ever1
    head :ok
  end

  def x17
    d = 'ls'
    for x in xs
      system('ls ' + d) # RUN:CMDI carried
      d = params[:q]
    end
    head :ok
  end

  def x18
    d = 'ls'
    for x in xs
      d = 'ls'
      system('ls ' + d) # NOT:CMDI nocarry
      d = params[:q]
    end
    head :ok
  end

  def x19
    d = 'x'
    if flag(1)
      d = params[:q]
      puts d
      return head(:ok)
    end
    system('ls ' + d) # NOT:CMDI early
    head :ok
  end

  def x20
    d = 'x'
    if flag(1)
      d = params[:q]
      if flag(2)
        return head(:ok)
      end
    end
    system('ls ' + d) # RUN:CMDI early1
    head :ok
  end

  def x21
    d = 'x'
    begin
      d = params[:q]
      work
      d = 'y'
    rescue StandardError
      system('ls ' + d) # RUN:CMDI throwback
    end
    head :ok
  end

  def x22
    d = 'x'
    begin
      d = params[:q]
      work
    ensure
      d = 'z'
    end
    system('ls ' + d) # NOT:CMDI final
    head :ok
  end

  def x23
    d = 'x'
    begin
      d = params[:q]
      work
      return head(:ok)
    rescue StandardError
      d = 'a'
    end
    system('ls ' + d) # NOT:CMDI tryleave
    head :ok
  end

  def x24
    d = 'x'
    begin
      d = params[:q]
      work
    rescue StandardError
      d = 'a'
      return head(:ok)
    end
    system('ls ' + d) # RUN:CMDI catchleave
    head :ok
  end

  def x25
    d = 'ls '
    d += params[:q]
    system('ls ' + d) # RUN:CMDI addafter
    head :ok
  end

  def x26
    d = 'ls '
    d += params[:q]
    d = 'id'
    system('ls ' + d) # NOT:CMDI addreset
    head :ok
  end

  def x27
    d = 'ls '
    if flag(1)
      d += params[:q]
    else
      d += '-l'
    end
    system('ls ' + d) # RUN:CMDI addif
    head :ok
  end

  def x28
    d = params[:q]
    d = d + ' -l'
    d = d + ' -a'
    system('ls ' + d) # RUN:CMDI selfadd
    head :ok
  end

  def x29
    d = 'x'
    if flag(1) then d = params[:q] else d = 'v' end
    system('ls ' + d) # RUN:CMDI oneline
    head :ok
  end

  def x30
    d = params[:q]
    puts d
    if flag(1) then d = 'a' else d = 'v' end
    system('ls ' + d) # NOT:CMDI oneline0
    head :ok
  end

  def x31
    d = params[:q]
    k = d
    d = 'a'
    puts k
    system('ls ' + d) # NOT:CMDI twovars
    head :ok
  end

  def x32
    d = params[:q]
    k = d
    d = 'a'
    puts d
    system('ls ' + k) # RUN:CMDI twovars1
    head :ok
  end

  def x33
    d = 'x'
    if flag(1)
      if flag(2)
        if flag(3)
          d = params[:q]
        else
          d = 'a'
        end
      else
        d = 'b'
      end
    else
      d = 'c'
    end
    system('ls ' + d) # RUN:CMDI deep
    head :ok
  end

  def x34
    d = params[:q]
    puts d
    if flag(1)
      if flag(2)
        if flag(3)
          d = 'd'
        else
          d = 'a'
        end
      else
        d = 'b'
      end
    else
      d = 'c'
    end
    system('ls ' + d) # NOT:CMDI deep0
    head :ok
  end

  def x35
    d = params[:q]
    if flag(1)
      d = 'a'
      puts d
      return head(:ok)
    else
      work
    end
    system('ls ' + d) # RUN:CMDI leaveall
    head :ok
  end

  def x36
    d = 'x'
    for x in xs
      if flag(1)
        d = params[:q]
        puts d
        return head(:ok)
      end
    end
    system('ls ' + d) # NOT:CMDI loopleave
    head :ok
  end

end
""",
    },
    'turn_php': {
        'composer.json': """{}""",
        'slotdef.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$o = $_POST;
if (empty($o['cmd'])) {
    $o['cmd'] = 'ls';
}
system('ls ' . $o['cmd']); // RUN:CMDI slotdef
""",
        'slotkill.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$o = $_POST;
$o['cmd'] = 'ls';
system('ls ' . $o['cmd']); // NOT:CMDI slotkill
""",
        'slotother.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$o = $_POST;
$o['x'] = 'ls';
system('ls ' . $o['cmd']); // RUN:CMDI slotother
""",
        'slotrenew.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$o = [];
$o['cmd'] = 'ls';
$o = $_POST;
system('ls ' . $o['cmd']); // RUN:CMDI slotrenew
""",
        'slotclear.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$o = [];
$o['cmd'] = $_GET['q'];
$o = [];
$o['cmd'] = 'ls';
system('ls ' . $o['cmd']); // NOT:CMDI slotclear
""",
        'slottwice.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$o = [];
$o['cmd'] = $_GET['q'];
$o['cmd'] = 'ls';
system('ls ' . $o['cmd']); // NOT:CMDI slottwice
""",
        'slotif.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$o = [];
$o['cmd'] = $_GET['q'];
if (flag(1)) {
    $o['cmd'] = 'ls';
}
system('ls ' . $o['cmd']); // RUN:CMDI slotif
""",
        'slotboth.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$o = [];
$o['cmd'] = $_GET['q'];
if (flag(1)) {
    $o['cmd'] = 'ls';
} else {
    $o['cmd'] = 'id';
}
system('ls ' . $o['cmd']); // NOT:CMDI slotboth
""",
        'goon.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
foreach ($xs as $x) {
    $d = $_GET['q'];
    if (flag(1)) {
        continue;
    }
    $d = 'a';
}
system('ls ' . $d); // RUN:CMDI goon
""",
        'goon0.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
foreach ($xs as $x) {
    $d = $_GET['q'];
    error_log($d);
    $d = 'a';
}
system('ls ' . $d); // NOT:CMDI goon0
""",
        'outer.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
outer: foreach ($xs as $x) {
    while (flag(7)) {
        if (flag(1)) {
            $d = $_GET['q'];
            break 2;
        }
        $d = 'a';
    }
    $d = 'b';
}
system('ls ' . $d); // RUN:CMDI outer
""",
        'inneronly.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
foreach ($xs as $x) {
    while (flag(7)) {
        if (flag(1)) {
            $d = $_GET['q'];
            break;
        }
        $d = 'a';
    }
    $d = 'b';
}
system('ls ' . $d); // NOT:CMDI inneronly
""",
        'dofirst.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = $_GET['q'];
do {
    $d = 'a';
    work();
} while (flag(7));
system('ls ' . $d); // NOT:CMDI dofirst
""",
        'dolast.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
do {
    work();
    $d = $_GET['q'];
} while (flag(7));
system('ls ' . $d); // RUN:CMDI dolast
""",
        'zero.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = $_GET['q'];
while (flag(7)) {
    $d = 'a';
}
system('ls ' . $d); // RUN:CMDI zero
""",
        'ever.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = $_GET['q'];
while (true) {
    $d = 'a';
    if (flag(1)) {
        break;
    }
}
system('ls ' . $d); // NOT:CMDI ever
""",
        'ever1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
while (true) {
    $d = $_GET['q'];
    if (flag(1)) {
        break;
    }
    $d = 'a';
}
system('ls ' . $d); // RUN:CMDI ever1
""",
        'carried.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'ls';
foreach ($xs as $x) {
    system('ls ' . $d); // RUN:CMDI carried
    $d = $_GET['q'];
}
""",
        'nocarry.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'ls';
foreach ($xs as $x) {
    $d = 'ls';
    system('ls ' . $d); // NOT:CMDI nocarry
    $d = $_GET['q'];
}
""",
        'early.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
if (flag(1)) {
    $d = $_GET['q'];
    error_log($d);
    return;
}
system('ls ' . $d); // NOT:CMDI early
""",
        'early1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
if (flag(1)) {
    $d = $_GET['q'];
    if (flag(2)) {
        return;
    }
}
system('ls ' . $d); // RUN:CMDI early1
""",
        'throwback.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
try {
    $d = $_GET['q'];
    work();
    $d = 'y';
}
catch (Exception $e) {
    system('ls ' . $d); // RUN:CMDI throwback
}
""",
        'final.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
try {
    $d = $_GET['q'];
    work();
}
finally {
    $d = 'z';
}
system('ls ' . $d); // NOT:CMDI final
""",
        'tryleave.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
try {
    $d = $_GET['q'];
    work();
    return;
}
catch (Exception $e) {
    $d = 'a';
}
system('ls ' . $d); // NOT:CMDI tryleave
""",
        'catchleave.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
try {
    $d = $_GET['q'];
    work();
}
catch (Exception $e) {
    $d = 'a';
    return;
}
system('ls ' . $d); // RUN:CMDI catchleave
""",
        'addafter.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'ls ';
$d .= $_GET['q'];
system('ls ' . $d); // RUN:CMDI addafter
""",
        'addreset.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'ls ';
$d .= $_GET['q'];
$d = 'id';
system('ls ' . $d); // NOT:CMDI addreset
""",
        'addif.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'ls ';
if (flag(1)) {
    $d .= $_GET['q'];
} else {
    $d .= '-l';
}
system('ls ' . $d); // RUN:CMDI addif
""",
        'selfadd.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = $_GET['q'];
$d = $d . ' -l';
$d = $d . ' -a';
system('ls ' . $d); // RUN:CMDI selfadd
""",
        'oneline.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
if (flag(1)) { $d = $_GET['q']; } else { $d = 'v'; }
system('ls ' . $d); // RUN:CMDI oneline
""",
        'oneline0.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = $_GET['q'];
error_log($d);
if (flag(1)) { $d = 'a'; } else { $d = 'v'; }
system('ls ' . $d); // NOT:CMDI oneline0
""",
        'swfall.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
switch ($m) {
    case 1:
        $d = $_GET['q'];
    case 2:
        system('ls ' . $d); // RUN:CMDI swfall
        break;
}
""",
        'swstop.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
switch ($m) {
    case 1:
        $d = $_GET['q'];
        error_log($d);
        break;
    case 2:
        system('ls ' . $d); // NOT:CMDI swstop
        break;
}
""",
        'swloop.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
foreach ($xs as $x) {
    switch ($m) {
        case 1:
            $d = $_GET['q'];
            break;
        default:
            work();
            break;
    }
    if (flag(1)) {
        break;
    }
    $d = 'a';
}
system('ls ' . $d); // RUN:CMDI swloop
""",
        'twovars.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = $_GET['q'];
$k = $d;
$d = 'a';
error_log($k);
system('ls ' . $d); // NOT:CMDI twovars
""",
        'twovars1.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = $_GET['q'];
$k = $d;
$d = 'a';
error_log($d);
system('ls ' . $k); // RUN:CMDI twovars1
""",
        'deep.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
if (flag(1)) {
    if (flag(2)) {
        if (flag(3)) {
            $d = $_GET['q'];
        } else {
            $d = 'a';
        }
    } else {
        $d = 'b';
    }
} else {
    $d = 'c';
}
system('ls ' . $d); // RUN:CMDI deep
""",
        'deep0.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = $_GET['q'];
error_log($d);
if (flag(1)) {
    if (flag(2)) {
        if (flag(3)) {
            $d = 'd';
        } else {
            $d = 'a';
        }
    } else {
        $d = 'b';
    }
} else {
    $d = 'c';
}
system('ls ' . $d); // NOT:CMDI deep0
""",
        'leaveall.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = $_GET['q'];
if (flag(1)) {
    $d = 'a';
    error_log($d);
    return;
} else {
    work();
}
system('ls ' . $d); // RUN:CMDI leaveall
""",
        'loopleave.php': """<?php
$m = (int) getenv('M');
$xs = [];
function work() { return 1; }
function flag($n) { return getenv('F' . $n) === '1'; }
$d = 'x';
foreach ($xs as $x) {
    if (flag(1)) {
        $d = $_GET['q'];
        error_log($d);
        return;
    }
}
system('ls ' . $d); // NOT:CMDI loopleave
""",
    },
    'bind_go': {
        'go.mod': """module shop

go 1.21

require github.com/gin-gonic/gin v1.9.0
""",
        'main.go': """package main

import (
	"encoding/json"
	"os/exec"

	"github.com/gin-gonic/gin"
)

type Req struct {
	S string `json:"s"`
	T string `json:"t"`
}

func ifhead(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", "ls "+r.S).Run() // RUN:CMDI ifhead
}

func elsehead(c *gin.Context) {
	var r Req
	if c.Query("m") == "1" {
		r.S = "a"
	} else if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", "ls "+r.S).Run() // RUN:CMDI elsehead
}

func blockdecl(c *gin.Context) {
	var r Req
	if c.Query("m") == "1" {
		err := c.ShouldBindJSON(&r)
		if err != nil {
			return
		}
	}
	exec.Command("sh", "-c", "ls "+r.S).Run() // RUN:CMDI blockdecl
}

func switchhead(c *gin.Context) {
	var r Req
	switch err := c.ShouldBindJSON(&r); {
	case err != nil:
		return
	}
	exec.Command("sh", "-c", "ls "+r.S).Run() // RUN:CMDI switchhead
}

func forhead(c *gin.Context) {
	var r Req
	for i := 0; i < 3; i++ {
		if err := json.NewDecoder(c.Request.Body).Decode(&r); err == nil {
			break
		}
	}
	exec.Command("sh", "-c", "ls "+r.S).Run() // RUN:CMDI forhead
}

func shadow(c *gin.Context) {
	q := "a"
	if q := c.Query("q"); q != "" {
		exec.Command("sh", "-c", "ls "+q).Run() // RUN:CMDI shadowin
	}
	exec.Command("sh", "-c", "ls "+q).Run() // NOT:CMDI shadowout
}

func pair(c *gin.Context) {
	q, ok := "a", false
	if !ok {
		q, ok := c.GetQuery("q")
		_, _ = q, ok
	}
	exec.Command("sh", "-c", "ls "+q).Run() // NOT:CMDI pair
}

func pairset(c *gin.Context) {
	q, ok := "a", false
	if !ok {
		q, ok = c.GetQuery("q")
	}
	exec.Command("sh", "-c", "ls "+q).Run() // RUN:CMDI pairset
}

func fixedafter(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	r.S = "a"
	exec.Command("sh", "-c", "ls "+r.S).Run() // NOT:CMDI fixedafter
	exec.Command("sh", "-c", "ls "+r.T).Run() // RUN:CMDI otherslot
}

func rangehead(c *gin.Context) {
	x := "a"
	for _, x := range c.QueryArray("q") {
		exec.Command("sh", "-c", "ls "+x).Run() // RUN:CMDI rangein
	}
	exec.Command("sh", "-c", "ls "+x).Run() // NOT:CMDI rangeout
}

func rangeset(c *gin.Context) {
	x := "a"
	for _, x = range c.QueryArray("q") {
	}
	exec.Command("sh", "-c", "ls "+x).Run() // RUN:CMDI rangeset
}

func main() {
	r := gin.Default()
	r.POST("/a", ifhead)
	r.POST("/b", elsehead)
	r.POST("/c", blockdecl)
	r.POST("/d", switchhead)
	r.POST("/e", forhead)
	r.GET("/f", shadow)
	r.GET("/g", pair)
	r.GET("/h", pairset)
	r.POST("/i", fixedafter)
	r.GET("/j", rangehead)
	r.GET("/k", rangeset)
	r.Run()
}
""",
    },
    'bind_js': {
        'package.json': """{"name": "bind_js", "dependencies": {"express": "4"}}
""",
        'app.js': """const express = require("express");
const { exec } = require("child_process");
const app = express();
app.use(express.json());

app.post("/a", (req, res) => {
  const o = {};
  if (req.query.m) {
    const n = Object.assign(o, req.body);
    console.log(n.id);
  }
  exec("ls " + o.cmd); // RUN:CMDI blockdecl
  res.json({});
});

app.get("/b", (req, res) => {
  let d = "a";
  {
    let d = req.query.q;
    console.log(d);
  }
  exec("ls " + d); // NOT:CMDI shadow
  res.json({});
});

app.get("/c", (req, res) => {
  let last = "a";
  for (let i = 0, n = 3; (last = req.query["q" + i]) && i < n; i++) {
    console.log(i);
  }
  exec("ls " + last); // RUN:CMDI forcond
  res.json({});
});

app.get("/d", (req, res) => {
  let last = "a";
  for (let i = 0, last = req.query.q; i < 3; i++) {
    exec("ls " + last); // RUN:CMDI forinit
  }
  exec("ls " + last); // NOT:CMDI forinitout
  res.json({});
});

app.get("/e", (req, res) => {
  let d = "a";
  if (req.query.m) {
    const n = (d = req.query.q);
    console.log(n);
  }
  exec("ls " + d); // RUN:CMDI nested
  res.json({});
});

app.get("/f", (req, res) => {
  let a = "a", b = "b";
  if (req.query.m) {
    let { a, c: b } = req.query;
    console.log(a, b);
  }
  exec("ls " + a + b); // NOT:CMDI destructured
  res.json({});
});

app.get("/g", (req, res) => {
  let a = "a", b = "b";
  if (req.query.m) {
    ({ a, c: b } = req.query);
  }
  exec("ls " + b); // RUN:CMDI destructset
  res.json({});
});

app.listen(3000);
""",
    },
    'bind_java': {
        'pom.xml': """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
""",
        'src/main/java/shop/A.java': """package shop;

import java.io.BufferedReader;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.*;

@RestController
public class A {
    @PostMapping("/a")
    public String a(HttpServletRequest request) throws Exception {
        String line = "a";
        String last = "a";
        BufferedReader in = request.getReader();
        while ((line = in.readLine()) != null) {
            last = line;
        }
        Runtime.getRuntime().exec("ls " + last); // RUN:CMDI whileread
        return "";
    }

    @PostMapping("/b")
    public String b(HttpServletRequest request) throws Exception {
        String line = "a";
        BufferedReader in = request.getReader();
        while ((line = in.readLine()) != null) {
            if (line.startsWith("x")) {
                break;
            }
        }
        Runtime.getRuntime().exec("ls " + line); // RUN:CMDI whilecond
        return "";
    }

    @GetMapping("/c")
    public String c(@RequestParam String q) throws Exception {
        String d = "a";
        if (q.length() > 3) {
            String n = d = q;
            System.out.println(n);
        }
        Runtime.getRuntime().exec("ls " + d); // RUN:CMDI nested
        return "";
    }

    @GetMapping("/d")
    public String d(@RequestParam String q) throws Exception {
        String d = "a";
        for (String n = "b", m = q; n != null; n = null) {
            Runtime.getRuntime().exec("ls " + m); // RUN:CMDI forinit
        }
        Runtime.getRuntime().exec("ls " + d); // NOT:CMDI fixed
        return "";
    }
}
""",
    },
    'bind_cs': {
        'shop.csproj': """<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
""",
        'A.cs': """using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("a")]
public class AController : ControllerBase
{
    [HttpGet("a")]
    public string A(string q)
    {
        string d = "a";
        if (q.Length > 3)
        {
            var n = d = q;
            System.Console.WriteLine(n);
        }
        Process.Start("sh", "-c " + d); // RUN:CMDI nested
        return "";
    }

    [HttpGet("b")]
    public string B(string q)
    {
        string d = "a";
        while ((d = Request.Query["q"]) != null)
        {
            break;
        }
        Process.Start("sh", "-c " + d); // RUN:CMDI whilecond
        return "";
    }

    [HttpGet("c")]
    public string C(string q)
    {
        for (var i = q; i != null; i = null)
        {
            Process.Start("sh", "-c " + i); // RUN:CMDI forinit
        }
        return "";
    }
}
""",
    },
}
