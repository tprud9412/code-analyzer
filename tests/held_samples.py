"""객체 없이 담아 둔 값(PHP 의 정적 속성 · 전역 변수) 표본. RUN:유형 은 밖에서 보낸 값이 닿는 줄, NOT:유형 은 닿지 않는 줄.

이 시험을 위해 지어낸 코드다. 규칙을 고치면서 함께 맞췄으므로, 여기서 다 맞는다는 것이 처음 보는 코드에서도 다 맞는다는 뜻은 아니다.
"""

SRC = {
    'held_php': {
        'composer.json': """{"name": "a/s"}""",
        'index.php': """<?php
class Box
{
    public static $req = null;
    public static $mode = 'ls';
    private static $own;
    protected static $map = [];

    public static function fill()
    {
        self::$req = $_GET['q'];
        static::$own = $_GET['w'];
        self::$map['cmd'] = $_GET['m'];
        self::$map['fix'] = 'ls';
        self::$mode = 'id';
    }

    public static function inner()
    {
        system('ls ' . self::$own); // RUN:CMDI inner
        system('ls ' . static::$own); // RUN:CMDI lateinner
        system('ls ' . self::$mode); // NOT:CMDI fixedinner
        system('ls ' . self::$map['cmd']); // RUN:CMDI slot
        system('ls ' . self::$map['fix']); // NOT:CMDI slotfix
    }
}

class Other
{
    public static $req = 'ls';
    public static function run()
    {
        system('ls ' . self::$req); // NOT:CMDI sameName
    }
}

Box::fill();
Box::inner();
Other::run();
$r = Box::$req;
system('ls ' . $r); // RUN:CMDI outer
system('ls ' . Box::$req); // RUN:CMDI outerdirect
system('ls ' . Box::$mode); // NOT:CMDI outerfixed
system('ls ' . Other::$req); // NOT:CMDI otherclass
""",
        'over.php': """<?php
class Flag
{
    public static $cmd;
}
function put()
{
    Flag::$cmd = $_GET['q'];
}
function gone()
{
    $req = $_GET['z'];
    Flag::$cmd = 'ls';
    system('ls ' . Flag::$cmd); // NOT:CMDI rewritten
    error_log($req);
}
function local()
{
    $cmd = $_GET['z'];
    error_log($cmd);
    system('ls ' . Fixed::$cmd); // NOT:CMDI localname
}
class Fixed
{
    public static $cmd = 'ls';
}
put();
gone();
local();
system('ls ' . Flag::$cmd); // RUN:CMDI fromother
""",
        'glob.php': """<?php
function take()
{
    global $cmd, $mode;
    $cmd = $_GET['q'];
    $mode = 'ls';
    $GLOBALS['deep'] = $_GET['d'];
}
function useit()
{
    global $cmd, $mode;
    system('ls ' . $cmd); // RUN:CMDI global
    system('ls ' . $mode); // NOT:CMDI globalfixed
    system('ls ' . $GLOBALS['deep']); // RUN:CMDI globals
}
take();
useit();
""",
        'top.php': """<?php
include 'lib/take.php';
$base = $_GET['b'];
$fine = 'ls';
take_it();
system('ls ' . $took); // RUN:CMDI topread
include 'lib/view.php';
""",
        'lib/take.php': """<?php
function take_it()
{
    global $took;
    $took = $_GET['q'];
}
function late()
{
    global $base, $fine;
    system('ls ' . $base); // RUN:CMDI setbytop
    system('ls ' . $fine); // NOT:CMDI setbytopfixed
}
late();
""",
        'lib/view.php': """<?php
system('ls ' . $base); // RUN:CMDI included
system('ls ' . $fine); // NOT:CMDI includedfixed
""",
        'far.php': """<?php
function far()
{
    global $base;
    system('ls ' . $base); // NOT:CMDI notlinked
}
far();
""",
        'kid.php': """<?php
class Base
{
    public static $cmd;
    protected static $tool = 'ls';
}
class Kid extends Base
{
    public static function set($v)
    {
        parent::$cmd = $v;
    }
    public static function go()
    {
        system('ls ' . self::$cmd); // RUN:CMDI inherited
        system('ls ' . static::$tool); // NOT:CMDI inheritedfixed
        system('ls ' . static::get()); // RUN:CMDI getter
    }
    public static function get()
    {
        return Base::$cmd;
    }
}
Kid::set($_GET['q']);
Kid::go();
""",
        'once.php': """<?php
class One
{
    private static $it = null;
    public static function get()
    {
        if (self::$it === null) {
            self::$it = new PDO('sqlite::memory:');
        }
        return self::$it;
    }
    public static function clean($q)
    {
        self::$word = preg_replace('/[^a-z]/', '', $q);
    }
    public static $word;
}
One::clean($_GET['q']);
One::get()->query('select 1'); // NOT:SQLI single
system('ls ' . One::$word); // NOT:CMDI cleaned
""",
        'site/conf.php': """<?php
$dir = '/tmp';
$link = 'ls ' . $dir;
""",
        'site/top.php': """<?php
$picked = $_GET['p'];
""",
        'site/a/index.php': """<?php
include('home.php');
system('ls ' . $dir); // NOT:CMDI othershome
""",
        'site/a/home.php': """<?php
include '../conf.php';
system($link); // NOT:CMDI othersscreen
function side()
{
    global $dir, $link;
    system('ls ' . $dir); // NOT:CMDI othersglobal
    system($link); // NOT:CMDI othersjoined
}
side();
""",
        'site/b/index.php': """<?php
include('home.php');
system('ls ' . $dir); // RUN:CMDI ownhome
""",
        'site/b/home.php': """<?php
include '../conf.php';
$dir = $_GET['d'];
system('ls ' . $dir); // RUN:CMDI ownscreen
function near()
{
    global $dir;
    system('ls ' . $dir); // RUN:CMDI ownglobal
}
near();
""",
        'site/c/deep/index.php': """<?php
include '../../top.php';
system('ls ' . $picked); // RUN:CMDI twoup
include dirname(__DIR__, 2) . '/conf.php';
system($link); // NOT:CMDI twoupfixed
""",
    },
}
