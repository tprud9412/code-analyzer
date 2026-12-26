"""DB 에서 읽고 · 바꾸고 · 새로 적고 · 잠그는 자리를 구문 나무에서 알아본다 (확인과 바꾸기를 짝짓는 races.py 가 쓴다).

읽기    Coupon.findOne({code}) · cur.fetchone()[0] · rs.getInt("balance") · db.Where(…).First(&w) · mapper.selectBalance(id)   → 무엇의 기록인가 · 어느 칸인가
바꾸기  coupon.used += 1 뒤 save · increment('used') · {$inc: {used: 1}} · UPDATE … SET used = used + 1 · repo.setBalance(id, b - x)  → 어느 칸을 더하는가 빼는가
적기    Entry.create(…) · INSERT INTO entries (…) · $user->coupons()->create(…)                                                → 무엇을 어느 열로 적는가
잠금    SELECT … FOR UPDATE · select_for_update · @Lock · withLock · SET NX · synchronized · 직렬화 격리
유일 조건 · 버전 칸   모델 · 마이그레이션 · SQL · prisma 에 적힌 것 (class Schemas)

정규식을 쓰지 않는다. 스키마가 저장소에 없으면 '모른다' 로 답한다.
"""
from __future__ import annotations

from typing import NamedTuple

from ..common import read_text, walk_files
from . import each
from .abuse import words_of as _words
from .anon import _INDEX, _LAMBDA, _LOOP, _MEMBER, _NAME, _NOT
from .conds import _BINARY, _CALL, _CASE, _FUNCS, _LIFT, _NEW, _PAIR, _STRING, _WRAP, Body, _in, head_of, literal, terms
from .tries import _split

_SUM = _BINARY | {"binary_operator"}                          # 파이썬의 셈은 이름이 다르다
_TEXTS = _STRING | {"template_string", "concatenated_string", "heredoc", "string_value", "raw_string", "tagged_template_expression", "text_block", "heredoc_body", "chained_string"}
_NEWBORN = _NEW | {"composite_literal", "object", "dictionary", "array_creation_expression", "hash", "anonymous_object_creation_expression"}

# ---------------------------------------------------------------------------- 낱말
# 바뀌는 값: 돈이 되는 것 · 다 쓰면 없는 것 · 쓴 만큼 올라가는 것
MONEY = frozenset(("balance", "balances", "credit", "credits", "point", "points", "mileage", "cash", "wallet", "money", "fund", "funds", "coin", "coins", "deposit", "quota", "reward", "rewards", "bonus", "cashback", "gem", "gems", "diamond", "diamonds", "gold", "earning", "earnings", "잔액", "포인트"))
SPARE = frozenset(("stock", "stocks", "inventory", "seat", "seats", "ticket", "tickets", "slot", "slots", "spot", "spots", "available", "availability", "remaining", "remain", "remains", "quantity", "qty", "재고"))
USED = frozenset(("used", "usage", "usages", "uses", "usedcount", "usecount", "usagecount", "timesused", "redeemed", "redemptions", "consumed", "claimed", "issued", "issuedcount", "sold", "soldcount", "reserved", "booked", "joined",
                  "participants", "participantcount", "attendees", "applicants", "enrolled", "votes", "vote", "votecount", "likes", "likecount", "likescount", "winners"))
# 한 번 지나가면 바뀌어야 하는 상태
SPENT = frozenset(("used", "usedat", "isused", "redeemed", "redeemedat", "isredeemed", "claimed", "claimedat", "claimedby", "isclaimed", "consumed", "consumedat", "spent", "refunded", "refundedat", "isrefunded", "refundable", "upgradable",
                   "upgradeable", "cancellable", "cancelable", "claimable", "redeemable", "usable", "withdrawable", "exchangeable", "rewarded", "rewardedat", "received", "receivedat", "isreceived", "credited", "creditedat", "withdrawn",
                   "joined", "participated", "attended", "attendedat", "voted", "votedby", "liked", "likedby", "issuedat", "granted", "grantedat", "applied", "appliedat", "lastcheckin", "lastcheckinat", "lastclaim", "lastclaimed", "lastclaimedat",
                   "lastattendance", "checkedin", "openedat", "settled", "settledat", "processed", "processedat", "paidout", "exhausted", "soldout", "useyn"))
STATE = frozenset(("status", "state", "stage"))
# 무엇의 기록인가를 말해 주지 않는 낱말
_DULL = frozenset(("db", "database", "object", "objects", "prisma", "table", "model", "entity", "repository", "repo", "dao", "mapper", "service", "store", "session", "em", "entitymanager", "manager", "query", "connection", "conn", "tx", "trx",
                   "transaction", "this", "self", "ctx", "context", "client", "knex", "collection", "data", "new", "await", "create", "save", "insert", "add", "find", "get", "first", "last", "one", "all", "where", "filter", "by", "id", "select",
                   "for", "update", "exist", "exists", "count", "any", "async", "or", "fail", "default", "null", "none", "throw", "orelsethrow", "orelse", "orfail", "firstorfail", "lock", "forupdate", "selectforupdate", "execute", "fetch",
                   "load", "scan", "row", "result", "current", "my", "the", "of", "is", "has", "to", "with", "in", "not", "and", "list", "record", "info", "detail", "findone", "findfirst", "findunique", "documents", "existing", "old", "user",
                   "member", "customer", "account", "req", "request", "res", "app", "api", "main", "public", "dbo", "name", "code", "type", "value", "many", "raw", "sequelize", "orm", "sql", "cur", "cursor", "stmt", "rs", "statement", "jdbc", "template",
                   "firstorcreate", "getorcreate", "cnt", "rows", "vo", "dto", "do", "check", "try", "if", "else", "return", "false", "true", "ref", "doc", "docs", "snap", "snapshot", "builder", "int", "string", "str", "bool", "boolean", "float", "long",
                   "double", "decimal", "integer", "number", "uint", "bigdecimal", "int64", "float64", "void", "map", "array", "optional", "class", "ids", "key", "now", "own", "held", "locked", "fresh"))
_STORE = frozenset(("db", "database", "prisma", "table", "repository", "repositories", "repo", "dao", "mapper", "session", "em", "entitymanager", "query", "connection", "conn", "tx", "trx", "transaction", "knex", "collection", "objects", "model",
                    "models", "orm", "sequelize", "mongo", "pool", "cursor", "cur", "pdo", "mysqli", "stmt", "statement", "jdbctemplate", "jdbc", "template", "dbcontext", "datasource", "gorm", "wpdb", "store", "sql", "supabase", "rs", "resultset"))
_NOT_STORE = frozenset(("axios", "http", "https", "fetch", "document", "math", "json", "promise", "array", "date", "factory", "logger", "log", "console", "window", "map", "headers", "cookies", "params", "config", "process", "stripe", "paypal",
                        "gateway", "sdk", "provider", "request", "req", "form", "schema", "validator", "faker", "zod", "yup", "joi", "jwt", "formdata", "searchparams", "localstorage", "sessionstorage", "redis", "cache"))
_ASKER = frozenset(("req", "request", "body", "dto", "params", "param", "input", "inputs", "form", "payload", "args", "command", "cmd", "_post", "_get", "_request", "json", "query", "rq", "vo", "reqbody", "requestbody", "formdata", "searchparams"))          # 보낸 쪽이 정한 값을 담는 이름
_PEOPLE = frozenset(("user", "currentuser", "me", "loginuser", "authuser", "member", "customer", "player", "principal"))

_NIL = ("null", "none", "nil", "undefined", "none()", "")
_MORE, _LESS = frozenset(("inc", "increment", "incr", "incrby", "increase", "increasing")), frozenset(("dec", "decrement", "decr", "decrby", "decrease"))
_STEP_TAIL = frozenset(("by", "h", "fields", "field", "column", "each", "quietly", "counter", "counters", "fieldby", "incrementcounter", "decrementcounter", "incrementeach", "incrementquietly", "decrementeach", "incrementby", "decrementby"))
_ROW = frozenset(("findone", "findoneby", "findoneorfail", "findbypk", "findbyid", "findfirst", "findunique", "finduniqueorthrow", "findfirstorthrow", "find", "findby", "first", "firstasync", "firstorfail", "firstordefault", "firstordefaultasync",
                  "single", "singleasync", "singleordefault", "singleordefaultasync", "findasync", "get", "getornone", "getone", "one", "oneornone", "scalar", "scalarone", "scalaroneornone", "fetch", "fetchone", "fetchrow", "fetchassoc",
                  "fetchobject", "fetchall", "all", "take", "last", "queryforobject", "queryrow", "queryrowcontext", "selectone", "getsingleresult", "getresult", "getresultlist", "query", "execute", "exec", "tolistasync", "tolist", "findall",
                  "findmany", "value", "pluck", "load", "scan", "refresh", "getoneornullresult", "getonlyresult", "firstwhere", "findorfail", "findoneandupdate", "maybesingle", "selectfirst", "unique", "getreferencebyid", "getobjector404",
                  "queryfirst", "queryfirstordefault", "queryfirstordefaultasync", "queryfirstasync", "querysingle", "querysingleasync", "querysingleordefault", "querysingleordefaultasync", "queryasync", "executequery", "executescalar", "executescalarasync",
                  "queryraw", "$queryraw", "$queryrawunsafe", "select", "selectlist", "selectmap", "queryformap", "queryforlist", "mysqliquery", "pgquery", "pgqueryparams", "fetchcolumn", "getvar", "getrow", "getresults", "findandmodify", "limit", "executereader",
                  "executereaderasync", "selectbyid", "selectbyprimarykey", "findwithfor", "sole", "firstor", "querycontext", "getcontext", "eq"))
_ROW_HEAD = ("findby", "findone", "findfirst", "getby", "selectby", "loadby", "fetchby", "findall", "select", "findwith", "findwhere")
_HAS = frozenset(("exists", "exist", "any", "anyasync", "doesntexist", "doesnotexist", "isexist", "existsasync"))
_COUNT = frozenset(("count", "countasync", "countdocuments", "longcount", "longcountasync", "countby", "estimateddocumentcount", "sum", "sumasync", "aggregate", "aggregateasync"))
_ONE_COL = frozenset(("value", "pluck", "sum", "sumasync", "max", "min", "avg", "average", "maximum", "minimum"))          # 칸 하나만 읽는 부르기: ->value('points')
# 읽어 온 줄에 값을 채워 그 줄을 돌려주는 부르기 · 값 하나를 모양이나 부호만 보는 부르기
_FILLS = frozenset(("fill", "forcefill", "setattribute", "assignattributes", "setrawattributes", "loadmissing", "loadcount", "makehidden", "makevisible", "tap"))
_ABOUT = frozenset(("positive", "negative", "zero", "nonzero", "ispositive", "isnegative", "iszero", "signum", "sign", "abs", "round", "floor", "ceil", "truncate", "toi", "tof", "tod", "toint", "tolong", "todouble", "todecimal", "tofixed", "tonumber", "tostring", "intvalue",
                    "longvalue", "doublevalue", "floatvalue", "intpart", "presence", "orzero", "coerceatleast", "coerceatmost"))
_CASTS = frozenset(("int", "int64", "int32", "uint", "uint64", "uint32", "float64", "float", "number", "parseint", "parsefloat", "intval", "floatval", "decimal", "str", "string", "strval"))          # 값의 형만 바꾸는 함수
_TOP = frozenset(("max", "maximum", "limit", "limits", "capacity", "cap", "allowed", "allowance", "ceiling", "per"))          # 넘지 말아야 할 값의 이름
_PLACE = frozenset(("position", "pos", "order", "sort", "index", "idx", "rank", "ranking", "offset", "page", "level", "depth", "version", "revision", "row", "col", "column", "width", "height", "lat", "lng", "top", "bottom", "priority", "seq", "sequence", "age",
                    "attempt", "attempts", "tries", "retry", "retries", "fail", "fails", "failed", "failures", "error", "errors", "timeout", "ttl", "expires", "expiry", "rate", "ratio", "percent", "temp", "temperature"))          # 견주고 빼도 쓰는 양이 아닌 칸
_LEFT = frozenset(("left", "remaining", "remain", "remains", "available", "availability", "free", "vacant", "vacancy", "vacancies", "room"))          # 모두 쓰면 0 이 되는 값의 이름
_NEWS = frozenset(("create", "createasync", "insert", "insertasync", "insertone", "insertoneasync", "save", "saveasync", "saveandflush", "persist", "persistasync", "add", "addasync", "attach", "insertgetid", "saveorfail", "push", "forcecreate",
                   "insertselective", "store", "register", "sync", "syncwithoutdetaching", "values", "insertonconflict", "insertorignore", "insertignore", "insertandgetid"))
_IF_NEW = ("onconflict", "insertorignore", "insertignore", "skipduplicates: true", "orignore(")          # 이미 있으면 적지 않는다
_FIND_OR_NEW = frozenset(("firstorcreate", "getorcreate", "findorcreate", "findorcreateby", "findorinitializeby", "updateorcreate", "firstornew", "createorfirst"))
_KEEPS = frozenset(("save", "saveasync", "saveorfail", "saveandflush", "savequietly", "update", "updateasync", "persist", "merge", "updatebyid", "put", "push", "updatebyprimarykey", "updatebyprimarykeyselective", "updateselective", "store", "set",
                    "updatebyidselective", "saveorupdate", "updateall", "replaceone", "replaceoneasync", "saveall"))
_FLUSH = frozenset(("commit", "flush", "savechanges", "savechangesasync", "commitasync", "flushasync"))
_SETS = frozenset(("update", "updates", "set", "values", "updateone", "updatemany", "findoneandupdate", "findbyidandupdate", "updatecolumn", "updatecolumns", "updateattribute", "updateattributes", "updateasync", "patch", "executeupdateasync",
                   "executeupdate", "setproperty", "updateall", "updatebyid", "updatequietly", "forcefill", "fill", "findandmodify", "upsert", "updateitem", "save", "merge", "updateoneasync", "updatemanyasync", "createormerge", "transactwriteitems", "transactwrite"))
_ASKS = frozenset(("where", "andwhere", "orwhere", "filter", "filterby", "wherecolumn", "whereraw", "having", "scopes", "eq", "lt", "gt", "gte", "lte", "andwhereraw", "wherenull", "wherenot", "whereexists", "match", "whereeq", "ge", "le", "exclude", "is", "neq",
                   "wherein", "wherebetween"))
_ASK_KEYS = frozenset(("where", "filter", "query", "criteria", "selector", "conditionexpression", "keyconditionexpression", "condition"))
_TWO_BOXES = frozenset(("updateone", "updatemany", "findoneandupdate", "findandmodify", "updateoneasync", "updatemanyasync"))          # (조건, 바꿀 값)
# update(값, 설정) 의 설정 칸. 이것이 아니면 update(조건, 값) 이다
_OPTIONS = ("where", "transaction", "hooks", "returning", "silent", "individualhooks", "fields", "limit", "logging", "validate", "paranoid", "sideeffects", "session", "new:", "upsert", "'where", '"where')

# 읽은 것을 모양만 바꾸어 돌려주는 이어 부르기
_SAME_ROW = frozenset(("lean", "exec", "toarray", "tolist", "orelse", "orelsethrow", "orelsenull", "orelseget", "get", "first", "last", "next", "unwrap", "expect", "data", "json", "then", "catch", "refresh", "fresh", "load", "populate", "select", "session", "limit",
                       "orderby", "order", "sort", "take", "skip", "todict", "modeldump", "value", "toobject", "asnotracking", "include", "with", "single", "maybesingle", "all", "fetch", "fetchone", "fetchall", "fetchassoc", "fetchrow", "fetchobject", "fetcharray",
                       "getresult", "result", "scalar", "scalars", "one", "oneornone", "getdata", "rows", "maketuple", "returning", "groupby", "distinct", "mysqlifetchassoc", "mysqlifetchrow", "mysqlifetcharray", "mysqlifetchobject", "pgfetchassoc", "pgfetchrow", "pgfetcharray",
                       "current", "reset", "firstordefault", "getraworiginal", "setparameter", "bind", "bindvalue", "bindparam", "execute", "join", "leftjoin", "innerjoin", "from", "using", "error", "err", "storeresult"))
_IF_HAS = frozenset(("ispresent", "isempty", "exists", "exist", "empty", "any", "present?", "nil?", "blank?", "any?", "empty?", "isnotempty", "isnull", "hasnext", "includes", "contains", "some", "find", "has", "inarray", "include?", "indexof", "containskey", "every", "isset", "boolean", "bool",
                     "anymatch", "nonematch", "stream", "filter", "exists?", "member?", "isdirty", "read", "readasync", "hasrows"))
_IF_COUNT = frozenset(("count", "size", "length", "len", "rowcount", "numrows", "mysqlinumrows", "pgnumrows", "sizeof", "rowsaffected", "affectedrows", "count?"))
# 아직 묻지 않은 질의를 만드는 부르기
_QUERY = frozenset(("doc", "collection", "from", "table", "query", "createquerybuilder", "querybuilder", "model", "objects", "newquery", "asqueryable", "document", "select", "ref", "child", "createquery", "prepare", "join", "include", "with", "orderby", "scoped", "unscoped"))
# 있었던 일을 남기는 글의 낱말: 그 안의 entry 는 응모가 아니다 (HistoryEntry)
_TRACES = frozenset(("history", "log", "audit", "journal", "activity", "trail", "notification", "timeline"))
# 값을 셈하거나 모양만 바꾸는 부르기: 이름에 담긴 값을 거슬러 갈 때 이 안으로만 더 들어간다
_PURE = frozenset(("max", "min", "round", "floor", "ceil", "abs", "int", "number", "parseint", "parsefloat", "intval", "floatval", "float", "str", "string", "strval", "tostring", "decimal", "bigdecimal", "bcsub", "bcadd", "bccomp", "bcmul", "bcdiv", "subtract", "minus",
                   "add", "plus", "sub", "mul", "multiply", "times", "compareto", "tofixed", "math", "isnull", "isempty", "empty", "isset", "tonumber", "valueof", "intvalue", "longvalue", "doublevalue", "newfromint", "newfromfloat", "intpart", "is", "bool", "boolean"))
_SWAY = frozenset(("delta", "diff", "difference", "change", "adjust", "adjustment", "variation", "offset"))          # 양수일 수도 음수일 수도 있는 양의 이름
# 돈을 내보내는 함수 이름의 첫 낱말
_DOES = frozenset(("process", "issue", "create", "do", "execute", "submit", "initiate", "perform", "trigger", "pay", "give", "grant", "complete", "approve", "send", "request"))
# 부른 함수가 돌려준 묶음에서 이런 칸을 보면 그 함수의 답을 보는 것이다: const r = await check(coupon); if (!r.ok) …
_ANSWER = frozenset(("ok", "valid", "success", "succeeded", "allowed", "allow", "eligible", "result", "error", "err", "exist", "exists", "found", "can", "is", "has", "data", "body", "value", "count", "length", "size", "code", "message", "passed", "available", "already"))
# 열쇠로 적어 둔 표시를 묻고 적는 부르기
_FLAG_ASK = frozenset(("get", "getasync", "exists", "has", "haskey", "sismember", "ismember", "getbit", "hexists", "stringget", "stringgetasync", "keyexists", "keyexistsasync"))
_FLAG_PUT = frozenset(("set", "setex", "setasync", "put", "sadd", "add", "setbit", "hset", "stringset", "stringsetasync", "forever", "write", "incr", "incrby", "hincrby", "increment"))
_RATE = frozenset(("rate", "ratelimit", "limit", "limiter", "throttle", "attempt", "attempts", "tries", "fail", "fails", "failed", "failure", "failures", "rl"))          # 몇 번 했는지를 세는 열쇠의 낱말: 한 번만 하려는 표시가 아니다
# 같은 일을 프로세스의 메모리에 둔 묶음에 하는 것: const used = new Set() · private done = new Map() · seen := map[string]bool{}
_SHELF_ASK = _FLAG_ASK | {"includes", "contains", "containskey", "indexof", "load", "trygetvalue", "getordefault"}
_SHELF_PUT = _FLAG_PUT | {"push", "append", "store", "tryadd", "putifabsent", "insert"}
_SHELVES = frozenset(("set", "map", "weakset", "weakmap", "record", "hashset", "hashmap", "linkedhashset", "treeset", "concurrenthashmap", "concurrentmap", "concurrentskiplistset", "mutableset", "mutablemap", "concurrentdictionary", "dictionary", "concurrentbag", "keysetview"))
_SHELF_TEXT = ("newset", "newmap", "newweakset", "newweakmap", "set(", "dict(", "{}", "[]", "defaultdict(", "object.create(null", "ttlcache(", "lrucache(", "newlru", "newttlcache")
_DONE = SPENT | USED | {"seen", "done", "handled", "minted", "airdropped", "sent", "finished", "completed", "nonce", "nonces", "last", "paid", "already", "drip", "drips", "claims", "claim", "refunds"}          # 이미 한 것을 모아 두는 묶음의 이름
# 적어 넣으면서 이미 있었는지를 알려 주는 부르기
_TELLS_NEW = frozenset(("sadd", "setnx", "hsetnx", "incr", "setifabsent", "putifabsent", "tryadd"))
# 체인 위로 코인 · 토큰을 내보내는 부르기
_SENDS = frozenset(("sendtransaction", "sendtransactionasync", "sendrawtransaction", "sendrawtransactionasync", "sendsignedtransaction", "sendandconfirmtransaction", "sendandconfirmrawtransaction", "signandsendtransaction", "ethsendtransaction", "ethsendrawtransaction",
                    "sendtoaddress", "sendmany", "sendcoins", "sendtokens", "sendtoken", "sendether", "sendeth", "sendsol", "sendfunds", "sendnative", "transfertokens", "transfertoken", "transferfunds", "transfereth", "transferether", "broadcasttransaction", "broadcasttx",
                    "minttokens", "mintto", "transferchecked", "writecontract"))
_TOKENS = frozenset(("token", "contract", "erc20", "erc721", "erc1155", "usdt", "usdc", "weth", "dai", "signer", "jetton", "nft", "spl"))
# 프로세스 안에서만 통하는 잠금의 형: 새로 만든 것 · 복사한 것은 아무도 함께 쓰지 않는다
_BARE_LOCKS = frozenset(("reentrantlock", "reentrantreadwritelock", "stampedlock", "object", "mutex", "rwmutex", "semaphoreslim", "semaphore", "lock", "rlock", "asynclock", "boundedsemaphore", "nslock"))
_BOXED = frozenset(("long", "integer", "string", "bigdecimal", "biginteger", "uuid", "int", "double", "guid"))          # 값이 같아도 다른 객체일 수 있는 형: synchronized (userId)
_FRESH_KEY = frozenset(("uuid", "uuidv4", "uuid4", "random", "randomuuid", "randomuuidv4", "nanoid", "now", "timestamp", "ulid", "cuid", "guid", "newguid", "randombytes"))          # 부를 때마다 달라지는 키
# 들고 있던 줄을 다시 읽는 부르기
_AGAIN = frozenset(("withlock", "lock", "reload", "refresh", "refreshfromdb", "refreshforupdate"))
# 요청 · 응답 · 연결을 들고 다니는 이름
_PLUMB = frozenset(("c", "ctx", "context", "r", "w", "rw", "req", "res", "request", "response", "resp", "next", "g", "tx", "trx", "db", "conn", "session", "em", "client", "logger", "log", "app", "router", "pool", "cur", "cursor", "con", "connection", "http", "io", "redis",
                    "service", "repository", "repo", "config", "options", "opts", "callback", "cb", "done", "event", "exchange"))
# 이름이 이렇게 끝나는 클래스 · 형은 일을 하는 물건이지 기록이 아니다
NOT_ROW = ("repository", "repositories", "repo", "dao", "mapper", "service", "controller", "manager", "handler", "factory", "request", "response", "dto", "validator", "exception", "error", "config", "helper", "util", "utils", "listener", "resolver", "provider", "client",
           "context", "builder", "serializer", "test", "adaptor", "adapter", "gateway", "driver", "connector", "parser", "processor", "facade", "usecase", "interactor", "delegate", "logger")
# 받는 쪽의 값을 콜백에 넘기는 부르기
_HANDS = frozenset(("then", "ifpresent", "ifpresentorelse", "map", "flatmap", "let", "also", "tap", "tapasync", "andthen", "whencomplete", "thenapply", "thenaccept", "thencompose", "subscribe", "foreach", "each"))
_BOXES = frozenset(("data", "rows", "value", "result", "results", "item", "items", "entity", "error", "err", "records", "dataValues", "datavalues", "attributes", "recordset"))
_LOCKED = ("forupdate", "for update", "pessimistic", "updlock", "locking{", "advisorylock", "advisoryxactlock", "getlock(", "setnx", "setifabsent", "putifabsent", "redlock", "runexclusive", "withlock", "trylock", "lock in share", "sharedlock",
           "serializable", "withoutoverlapping", "distributedlock", "acquirelock", "idempot", "singleflight", "runtransaction", "withtransaction", "starttransaction(session")
_LOCK_CALL = frozenset(("lock", "withlock", "acquire", "acquireasync", "trylock", "acquirelock", "getlock", "runexclusive", "setnx", "lockforupdate", "sharedlock", "waitasync", "trylockasync", "lockasync", "obtainlock", "lockrow", "lockinsharemode"))
_FETCHES = ("get", "find", "load", "fetch", "select", "read", "with", "lock", "acquire", "obtain", "run", "exec", "do", "is")          # 잠그면서 읽어 오는(또는 잠근 채 일하는) 함수 이름의 머리
_LOCK_RUN = frozenset(("using", "run", "with", "execute", "do", "hold", "synchronize", "schedule", "wrap", "call", "runinlock"))          # redlock.using([key], 5000, async () => { … })
_VERBS = _ROW | _HAS | _COUNT | _NEWS | _FIND_OR_NEW | _KEEPS | _FLUSH | _SETS | _ASKS | _SAME_ROW | _LOCK_CALL | _MORE | _LESS | _QUERY | frozenset((
    "$transaction", "withcontext", "wherekey", "withtrashed", "onlytrashed", "onwriteconnection", "build", "clauses", "nolock", "withdeleted", "getrepository", "incrementeach", "incrementquietly", "decrementquietly", "delete", "remove", "destroy", "locking", "user", "currentuser", "auth", "getmanager", "createqueryrunner", "getquery", "run", "forupdate", "selectforupdate"))          # 무엇의 기록인지 말해 주지 않는 부르기
_VERSION_MARKS = frozenset(("Version", "Timestamp", "ConcurrencyCheck"))          # TypeORM 의 @VersionColumn 은 save() 가 올리기만 하고 견주지 않는다
# 찾지 못하면 스스로 멈추는 읽기: 여기를 지나왔다면 그 조건에 맞는 줄이 있었다
_MUST = frozenset(("sole", "getsingleresult", "queryforobject", "orelsethrow", "getlistor404", "aget_object_or_404", "takeorfail"))
_MUST_IN = {"python": ("one", "scalarone"), "csharp": ("single", "singleasync", "first", "firstasync", "querysingle", "querysingleasync", "queryfirst", "queryfirstasync"), "kotlin": ("single", "first"), "java": ("single",)}
# 조건을 인자로 바로 받는 읽기: findOne({code, used: false}) · objects.get(code=…, used=False) · FirstOrDefaultAsync(c => c.Code == code && !c.Used)
_PICKS = frozenset(("findone", "get", "first", "find", "findfirst", "findby", "findoneby", "findonebyorfail", "findoneorfail", "findall", "findmany", "getobjector404", "getornone", "exists", "any", "anyasync", "count", "countasync", "countdocuments", "firstordefault",
                    "firstordefaultasync", "firstasync", "single", "singleasync", "singleordefault", "singleordefaultasync", "countby", "existsby", "aget", "filterby"))
_FLIPS = frozenset(("negate", "negated", "neg", "unaryminus"))          # price.negate() 는 -price 다
# 줄을 고르는 값이 아니라 어떻게 읽을지를 적은 칸
_NOT_KEYS = frozenset(("lock", "transaction", "session", "skiplocked", "nowait", "select", "include", "attributes", "relations", "withforupdate", "with_for_update", "mode", "strength", "order", "orderby", "raw", "options", "isolationlevel"))
_WHOSE = _PEOPLE | {"owner", "account", "wallet", "buyer", "seller", "merchant", "store", "shop"}          # 줄에 적힌 '누구의 것' 칸: order.userId 로 찾은 지갑은 다른 주문과 함께 쓴다
_HOLDS = _CALL | _MEMBER | _LIFT | {"arguments", "argument_list", "argument", "value_arguments", "value_argument", "call_suffix"}          # 한 식 안에서 부르기를 담는 것


class Load(NamedTuple):
    """DB 에서 읽어 온 것"""
    who: frozenset                                           # 무엇의 기록인가
    how: str                                                 # row 줄 · count 몇 줄 · has 있는가
    line: int
    at: int                                                  # 읽은 자리 (바이트)
    on: frozenset = frozenset()                              # 그 줄의 어느 칸인가 (비면 줄 전체)
    cols: tuple = ()                                         # SELECT 에 적은 열
    said: str = ""                                           # 읽는 글 (누구의 것을 찾는가)
    loose: bool = False                                      # 받은 이름 · 부른 함수의 글로 미루어 본 것: 줄이 없다는 근거로는 쓰지 않는다
    asked: frozenset = frozenset()                           # 줄을 고를 때 견준 칸: where('used', 0)->first() 는 '아직 안 쓴 것이 있는가' 를 묻는다


class Act(NamedTuple):
    """바꾸는 일 하나"""
    node: object
    line: int
    kind: str                                                # take 뺀다 · use 쓴 만큼 올린다 · give 준다 · mark 썼다고 적는다 · once 새로 적는다 · set 받은 값을 넣는다
    on: frozenset                                            # 바뀌는 칸의 낱말
    who: frozenset                                           # 무엇의 기록인가
    obj: str                                                 # 들고 있는 객체의 칸이면 그 객체의 이름. DB 에 바로 시키면 빈 글
    said: str
    tied: bool = False                                       # 확인이 같은 문장에 들어 있다
    keys: frozenset = frozenset()                            # once: 적는 열
    loose: bool = False                                      # once: 적는 열을 다 볼 수 없다 (…dto) · set: 받은 이름이다
    saved: bool = True                                       # DB 로 간다 (거짓이면 부르는 쪽이 저장하는지 보아야 한다)
    own: tuple = ()                                          # 부른 함수가 스스로 한 확인 (글, 파일, 줄, 규칙)
    held: str = ""                                           # 부른 함수가 안에서 건 잠금
    firm: bool = False                                       # 확인이 어긋나면 부른 함수가 스스로 멈춘다
    step: bool = False                                       # '그만큼' 바꾸라고 적었다 (used + ? · -= x). 거짓이면 읽은 값으로 셈한 새 값을 넣는다
    read: Load | None = None                                 # 셈에 쓴 값을 읽은 자리
    much: frozenset = frozenset()                            # 양으로 넘긴 이름들 (칸이면 .칸이름)
    dbside: bool = False                                     # 셈을 DB 가 한다 (balance = balance - ?): 스키마의 CHECK 조건이 지킨다
    when: int = 0                                            # 그 양이 0 보다 클 때만 하는 일(1) · 작을 때만 하는 일(-1)


def words_of(s: str) -> set:
    """이름을 이루는 낱말. 루비의 used? · increment! 도 같은 낱말이다"""
    return _words(s.replace("?", " ").replace("!", " ") if "?" in s or "!" in s else s)


def one(w: str) -> str:
    """여럿을 하나로: entries → entry · coupons → coupon"""
    if len(w) > 4 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 4 and w.endswith(("ches", "shes", "sses", "xes")):
        return w[:-2]
    return w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith(("ss", "us", "is")) else w


def whose(s: str) -> set:
    """이름에서 무엇의 기록인가: this.userCoupons → {coupon, usercoupon}. 한두 글자 이름(w · k)은 아무것도 말해 주지 않는다"""
    out = {one(w) for w in terms(s) if len(w) > 2 or not w.isascii()} - _DULL
    return out | {"transaction"} if "Transaction" in s and s.strip("&*[]$ ").split("{")[0].split("(")[0].removeprefix("new ") in ("Transaction", "Transactions") else out          # 거래 기록이라는 이름의 모델


def low_of(s: str) -> str:
    return s.lower().replace("_", "")


def record(s: str) -> set:
    """표 · 모델의 이름에서 무엇의 기록인가. Account 하나뿐이면 그것이 곧 기록의 이름이다"""
    return whose(s) or ({"account"} if one(low_of(s).strip("&*[]$'\"` ")) == "account" else set())


def kind_name(s: str) -> str:
    """객체를 만들거나 가리키는 글에서 클래스의 이름: &model.GuildMember{…} → GuildMember · Wallet.builder() → Wallet · AuctionModel::class → AuctionModel"""
    s = s.strip().lstrip("&*[]( ").removeprefix("new ").split("{")[0].split("(")[0].split("::")[0].strip("$\"'`: [")
    ws = s.rsplit("\\", 1)[-1].split(".")
    return next((w for w in ws if w[:1].isupper() and w.lower() not in ("models", "model", "entities", "entity", "domain", "app", "db")), ws[0])


def exact(name: str) -> set:
    """기록의 온전한 이름을 글로 적어 두었을 때의 표시: new Deposit(…) 은 deposit_addresses 의 줄이 아니다"""
    return {"¶" + one(low_of(name))} if name.replace("_", "a").isalnum() else set()


def full_of(on) -> str:
    """칸 하나의 온전한 이름: {last, claim, at, lastclaimat} → lastclaimat"""
    return max(on, key=lambda w: (len(w), w), default="") if len(on) < 9 else ""


def dated(col: str) -> bool:
    """때를 적는 칸인가: last_claim_at · checked_in_on · attendance_date"""
    return len(col) > 3 and col.endswith(("at", "on", "date", "day", "time", "until", "month"))


_PURSE = frozenset(one(w) for w in MONEY) | {"account", "purse", "asset", "holding", "ledger", "vault"}          # 가진 것을 담아 두는 기록
_AMOUNT = frozenset(("amount", "value", "available", "availability", "remaining", "remain", "remains", "quantity", "qty"))          # 그런 기록에서는 양을 말하는 칸: wallet.available
_NUMBER = frozenset(("balance", "amount", "price", "total", "sum", "value", "quantity", "qty", "stock", "remaining", "available"))          # 셈하는 칸의 이름: balance.add(x) 는 더하기지 넣기가 아니다


def short(s: str, n: int = 90) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n] + "…"


def ref(s: str) -> tuple:
    """칸 하나를 가리키는 글 → (객체, 칸): $w->balance · self.balance · row['balance'] · @balance"""
    at = s.lstrip().startswith("@") and "." not in s
    s = s.strip().lstrip("$@&*(").replace("?->", ".").replace("->", ".").replace("?.", ".").replace("!.", ".").replace("::", ".")
    if s.endswith("]") and (i := s.rfind("[")) > 0:
        k = s[i + 1:-1].strip().strip("\"'`:")
        return (s[:i].strip(), k) if k.replace("_", "a").isalnum() and not k[:1].isdigit() else ("", "")
    a, _, z = s.rpartition(".")
    if not z.replace("_", "a").isalnum():
        return "", ""
    return (plain(a), z) if a else ("this" if at else "", z)


def _tail(s: str) -> str:
    """다른 것의 칸 하나면 그 칸의 이름: data['applied'] · dto.getApplied() · $row->applied → applied"""
    s = s.strip().removesuffix("()")
    a, z = ref(s)
    return low_of(z).removeprefix("get") if a else ""


def plain(s: str) -> str:
    """객체를 가리키는 글을 한 꼴로: $this->coupon · self.coupon · @coupon → this.coupon"""
    s = s.strip()
    s = "this." + s[1:] if s.startswith("@") and s[1:2].isalpha() else s
    s = s.lstrip("$&*@(").replace("?->", ".").replace("->", ".").replace("?.", ".").replace("!.", ".").replace("::", ".")
    return "this" + s[4:] if s == "self" or s.startswith("self.") else s


def cols_of(s: str) -> set:
    """적는 열의 이름 (끝의 id 는 떼고 견준다): user_id · userId → user"""
    out = set()
    for t in _split(s[:1500]):
        t = t.lstrip("$:@").lower().replace("_", "")
        if t[:1].isalpha():
            out.add(t[:-2] if t.endswith("id") and len(t) > 3 else t)
    return out


# ---------------------------------------------------------------------------- SQL 한 문장
def _flat(sql: str) -> str:
    """SQL 글을 한 줄로: 따옴표 · 잇는 + 를 걷어 낸다"""
    s = sql.replace("\\n", " ").replace("`", "").replace("\\\"", "").replace("\"\"\"", " ").replace('" +', " ").replace('+ "', " ").replace('" .', " ").replace('. "', " ").replace('"', " ").replace("[", " ").replace("]", " ").replace("&gt;", ">").replace("&lt;", "<")
    for tag, by in (("<set>", " set "), ("</set>", " "), ("<where>", " where "), ("</where>", " "), ("<![CDATA", " ")):
        s = s.replace(tag, by)
    return " ".join(s.split())


def verb_of(sql: str) -> str:
    """이 글이 하는 일: select · update · insert · delete · 빈 글"""
    low = _flat(sql).lower()
    at = [(i, w) for w in ("select ", "update ", "insert ", "delete ") if (i := low.find(w)) >= 0 and (i == 0 or not low[i - 1].isalnum())]
    return min(at)[1].strip() if at and min(at)[0] < 200 else ""


def dml(sql: str) -> tuple | None:
    """UPDATE · INSERT 한 문장 → (무엇을, 표, [(열, 값)], 조건, 온 글). 다른 문장이면 None"""
    s = _flat(sql)
    verb = verb_of(sql)
    if verb not in ("update", "insert"):
        return None
    i = s.lower().find(verb + " ")
    s, low = s[i:], s[i:].lower()
    if verb == "insert":
        k = low.find("into ")
        table, _, rest = s[k + 5 if k >= 0 else 7:].partition("(")
        return ("insert", table.split()[0], [(c.strip(), "") for c in rest.partition(")")[0].split(",")], "", low) if table.split() else None
    a = low.find(" set ")
    if a < 0:
        return None
    z = low.find(" where ", a)
    sets, d, cur = [], 0, ""
    for ch in s[a + 5:z if z >= 0 else len(s)] + ",":
        d += (ch == "(") - (ch == ")")
        if ch == "," and d <= 0:
            c, eq, v = cur.partition("=")
            if eq:
                sets.append((c.strip().rsplit(".", 1)[-1], v.strip()))
            cur, d = "", 0
        else:
            cur += ch
    head = s[7:a].split()
    return "update", head[0] if head else "", sets, s[z + 7:] if z >= 0 else "", low


def way(col: str, value: str) -> int:
    """SQL 에서 그 열에 더하는가(1) 빼는가(-1). 셈이 아니면 0: balance - ? · used+1 · COALESCE(point, 0) + 100"""
    ts, c = [t.strip("\"'") for t in _split(value) if t not in ("(", ")", "\"", "'")], col.lower()
    for i, t in enumerate(ts):
        if t.lower() != c or t[:1] in ":@#$":
            continue
        nxt = next((x for x in ts[i + 1:i + 5] if x in ("+", "-")), "") if ts[i + 1:i + 2] == [","] else ts[i + 1] if i + 1 < len(ts) else ""
        if nxt in ("+", "-"):
            return 1 if nxt == "+" else -1
        if i and ts[i - 1] == "+":
            return 1
    return 0


def picked(sql: str) -> tuple:
    """SELECT 에 적은 열: SELECT w.balance, used AS u FROM … → (balance, used)"""
    s = _flat(sql)
    low = s.lower()
    i, j = low.find("select "), low.find(" from ")
    if i < 0 or j < i:
        return ()
    out, d, cur = [], 0, ""
    for ch in s[i + 7:j] + ",":
        d += (ch == "(") - (ch == ")")
        if ch == "," and d <= 0:
            out.append(cur.strip().split(" ")[0].rsplit(".", 1)[-1] if "(" not in cur else cur.strip())
            cur = ""
        else:
            cur += ch
    return tuple(out)


def tables(sql: str) -> set:
    ws, out = _flat(sql).lower().replace(",", " ").split(), set()
    for a, b in zip(ws, ws[1:]):
        if a in ("from", "join", "into", "update"):
            b = b.strip("()'")
            b = b.rpartition("}")[2] or b                    # {$wpdb->prefix}gift_cards
            out |= {"transaction"} if one(b) == "transaction" else record(b)
    return out


# ---------------------------------------------------------------------------- 함수 하나
def peel(n):
    """값의 모양만 바꾸는 껍질을 벗긴다: await · 괄호 · 형 바꿈"""
    while n is not None and (n.type in _LIFT or n.type in ("equals_value_clause", "non_null_assertion_expression", "postfix_unary_expression", "condition_clause", "literal_element")) and n.named_child_count >= 1:
        n = n.named_children[-1] if n.type in ("equals_value_clause", "cast_expression", "type_conversion_expression") else n.named_children[0]
    return n


def inside_fn(n, box) -> bool:
    """box 안에 적은 다른 함수의 안쪽인가: const f = async () => { await X.findOne() }"""
    at = n
    while at is not None and at.id != box.id:
        at = at.parent
        if at is not None and at.type in _FUNCS:
            return True
    return False


class Seen:
    """함수 하나가 DB 에서 읽고 바꾸는 것"""

    def __init__(self, R, fid: str, b: Body, deep: int = 0):
        self.R, self.L, self.g, self.fid, self.b, self.fn, self.deep = R, R.L, R.g, fid, b, b.fn, deep
        self.asks, self.boxes, self.leaks = None, {}, {}     # 조건에서 묻는 칸 · 잠그는 문장이 붙드는 것 · 막지 못하는 잠금
        self.cls = R.L.cls_by_fid.get(fid) or {}
        self.fields = {str(x).lstrip("$"): str(t or "") for x, t in (self.cls.get("fields") or {}).items()}
        self.args = [str(p).lstrip("$*&").split(":")[0].split("=")[0].strip() for p in self.fn.get("params") or []]
        self.types = {str(k).lstrip("$"): str(t or "").split("\\")[-1].strip("?*[]") for k, t in {**(self.fn.get("local_types") or {}), **(self.fn.get("param_types") or {})}.items()}
        a, z = self.fn["line"], self.fn.get("end_line") or self.fn["line"]
        for x in self.g.funcs_in_file(self.fn["repo"], self.fn["file"]) if self.fn["kind"] != "file" else ():          # 안에 적은 콜백의 이름들: db.Transaction(func(tx *gorm.DB) error { var w Wallet … })
            if x["kind"] == "anon" and x["id"] != fid and a <= x["line"] and (x.get("end_line") or x["line"]) <= z:
                for k, t in {**(x.get("local_types") or {}), **(x.get("param_types") or {})}.items():
                    self.types.setdefault(str(k).lstrip("$"), str(t or "").split("\\")[-1].strip("?*[]"))
        self.start = b.node.start_byte
        self.reads_at, self.sqls, self.rows, self.shelves, self.picks = {}, {}, {}, {}, {}
        self.links = self._links()
        self.defs = self._defs()
        self._loads()
        self.kept, self.flush = self._kept()
        self.locks = self._locks()
        self.acts = self._acts()

    # ------------------------------------------------------------------ 부르기가 이르는 곳
    def _links(self) -> dict:
        """(이름, 줄) → [(이르는 함수들, 매퍼 문장)]. 안에 적은 콜백이 부르는 것도 함께 본다"""
        g, fn, at = self.g, self.fn, {}
        a, z = (1, 10 ** 9) if fn["kind"] == "file" else (fn["line"], fn.get("end_line") or fn["line"])
        own = [self.fid] + [x["id"] for x in g.funcs_in_file(fn["repo"], fn["file"]) if x["kind"] == "anon" and x["id"] != self.fid and a <= x["line"] and (x.get("end_line") or x["line"]) <= z]
        for f in own:
            es = g.fwd_by_call(f)
            for c in g._calls_by_caller.get(f, ()):
                i = self.L.call_idx.get(id(c))
                ds = [e["dst"] for e in es.get(i, ()) if e["type"] == "call" and e["dst"] in g.funcs and e.get("confidence") != "low"]
                st = g.statement(f, i) if i is not None else None
                if ds or st:
                    at.setdefault((str(c["name"]).rsplit(".", 1)[-1].lower(), c["line"]), []).append((ds, st))
            for e in g.fwd.get(f, ()):                       # prepare('CALL sp_debit(?, ?)'): 인자를 뒤에서 넘기는 프로시저
                if e["type"] == "call" and e.get("call_idx") is None and (p := g.funcs.get(e["dst"])) and p["lang"] == "sql":
                    for c in g._calls_by_caller.get(f, ()):
                        if c["line"] == e.get("line") and any(p["name"].lower() in str(a.get("text") or "").lower() for a in c["args"][:1]):
                            at.setdefault((str(c["name"]).rsplit(".", 1)[-1].lower(), c["line"]), []).append(([e["dst"]], None))
        return at

    def dst(self, c) -> list:
        return self.links.get((c.name.lower(), c.line), [])

    def callees(self, c) -> list:
        got = [d for ds, _st in self.dst(c) for d in ds[:2]]
        if not got and c.recv and c.recv != "new" and self.R.own_name(self.fn["repo"], c.name) and (r := self.recv(c.node)) is not None:          # purse = Purse.objects.get(…); purse.add(-price)
            row = self.of(r)
            if row is not None and row.how == "row" and not row.on and (d := self.R.own_method(self.fn["repo"], row.who, c.name)):
                got = [d]
        return got

    def _defs(self) -> dict:
        """이름 → [(넣기, 꺼낸 칸)] 적은 차례대로. const { used, max: top } = coupon · [row] = … · a, b = cur.fetchone()"""
        at = {}
        for p in self.b.puts:
            if p.pair:
                continue
            to = p.to.strip()
            if to[:1] in "{[(" or to.startswith("list(") or "," in to and to.replace(",", "").replace(" ", "").replace("_", "a").replace("$", "").isalnum():
                box = to[:1] == "{"
                for i, x in enumerate(to.removeprefix("list").strip("({[]}) ").split(",")):
                    key, colon, name = x.partition(":")
                    name = (name or key).split("=")[0].strip(" {}[]$")
                    if name.isidentifier():
                        at.setdefault(name, []).append((p, (key.strip(" {}[]$") if box else i)))
            elif to.lstrip("$@").replace("_", "a").isalnum():
                at.setdefault(to.lstrip("$@"), []).append((p, ""))
        return at

    # ------------------------------------------------------------------ SQL
    def sql(self, c) -> list:
        """이 부르기가 보내는 SQL 글들: 인자에 적은 것 · 이름에 담아 둔 것 · 앞서 준비한 문장 · 매퍼와 @Query 에 적은 것"""
        if c.node.id in self.sqls:
            return self.sqls[c.node.id]
        self.sqls[c.node.id] = out = []
        for x, s in zip(c.nodes[:3], c.args):
            out += self._sql_in(x, s)
        if not c.args and self.b.t(c.node).rstrip().endswith("`"):          # tx.$queryRaw`SELECT …`
            out.append(self.b.t(c.node).partition("`")[2])
        if len(c.args) == 1 and c.nodes[0].type == "template_string" and not out:
            out += [c.args[0]] if verb_of(c.args[0]) else []
        g = self.g
        for ds, st in self.dst(c):
            if st:
                said = ""
                for l in self.L.src.lines(st["repo"], st["file"])[st["line"] - 1:st["line"] + 60]:
                    said += " " + l
                    if any(t in l for t in ("</update", "</insert", "</select", "</statement", "</delete")):
                        break
                said = said[said.find(">") + 1:]
                for t in ("</update", "</insert", "</select", "</statement", "</delete"):
                    said = said.partition(t)[0]
                out.append(said)
            for d in ds:
                if not g.funcs[d].get("has_body", True):
                    out += [str(v) for a in g.funcs[d].get("annotations") or [] for v in [*a.get("args", []), *(a.get("kv") or {}).values()] if " " in str(v) and verb_of(str(v))]
        if not out and c.recv and c.recv != "new":           # $stmt->execute() · $stmt->fetch() · cur.fetchone()
            out += self._before(c)
        return out

    def _sql_in(self, x, s: str) -> list:
        if len(s) > 6000:
            return []
        if x.type in _TEXTS or x.type in _SUM or x.type in _CALL:
            return [s] if verb_of(s) and (x.type not in _CALL or '"' in s or "`" in s or "'" in s) and not (x.type in _CALL and x.id in self.b.by and self.b.by[x.id].name.lower() not in ("text", "sprintf", "format", "sql", "raw", "literal", "trim", "f", "query", "expr", "prepare")) else []
        name = s.strip().lstrip("$").rsplit(".", 1)[-1]
        if name.isidentifier() and len(name) < 60:
            got = [p.value for p, _k in self.defs.get(name, ()) if len(p.value) < 6000 and p.node.start_byte < x.start_byte and verb_of(p.value)][-2:]
            const = str((self.cls.get("consts") or {}).get(name) or "")
            return got or ([const] if verb_of(const) else [])
        return []

    def _before(self, c) -> list:
        """받는 쪽 이름이 앞서 준비하거나 실행한 문장"""
        name, low, n = plain(c.recv), low_of(c.name), self.recv(c.node)
        for _ in range(3):                                   # $st->get_result()->fetch_assoc(): 문장을 들고 있는 이름까지 거슬러 간다
            if n is None or n.id not in self.b.by or self.b.by[n.id].args or low_of(self.b.by[n.id].name) not in ("getresult", "storeresult", "mappings", "scalars", "executequery"):
                break
            n = self.recv(n)
            name = plain(self.b.t(n)) if n is not None else ""
        if not name.replace(".", "a").replace("_", "a").isalnum() or not low.startswith(("exec", "fetch", "first", "one", "all", "scalar", "get", "rowcount", "num", "bind", "scan", "run", "next", "read", "many", "store", "close")) or low.startswith("getconn"):
            return []
        for p, _k in reversed(self.defs.get(name, ())):
            if p.node.start_byte < c.node.start_byte:
                for x in self.b.calls:
                    if _in(x.node, p.node) and x.node.id != c.node.id and (got := self._direct(x)):
                        return got
        got = []
        for x in self.b.calls:                               # 커서: 바로 앞에 실행한 문장
            if x.node.start_byte < c.node.start_byte and plain(x.recv) == name and low_of(x.name) in ("execute", "query", "exec") and (s := self._direct(x)):
                got = s
        return got

    def _direct(self, c) -> list:
        return [s for x, a in zip(c.nodes[:3], c.args) for s in self._sql_in(x, a)]

    # ------------------------------------------------------------------ 이어 부르기
    def recv(self, n):
        """이 부르기의 받는 쪽 마디"""
        return peel(self.b.run._parts(n)[1]) if n.type in _CALL else None

    def chain(self, c) -> tuple:
        """이어 부른 이름들과 부르기들: Coupon::where('code', $x)->first() → ([first, where, Coupon], [first(…), where(…)])"""
        b, names, calls, n = self.b, [c.name], [c], c.node
        for _ in range(16):
            r = self.recv(n)
            for _i in range(6):
                if r is None or not (r.type in _MEMBER or r.type in _INDEX or r.type == "call" and r.id not in b.by) or not r.named_children:
                    break
                if r.type in _MEMBER:
                    names.append(b.t(r.named_children[-1]))
                r = peel(r.named_children[0])
            if r is None:
                break
            if r.id not in b.by:
                name = b.t(r)[:120]
                names.append(str(self.cls.get("name") or name) if name in ("self", "static", "cls") and (b.fam == "php" or name == "cls") else name)          # self::load($id) 는 이 클래스의 기록을 읽는다
                if (r := self._query(b.t(r), n.start_byte)) is None or len(calls) > 12:          # const ref = db.collection("coupons").doc(code); … ref.get()
                    break
            c = b.by[r.id]
            names.append(c.name)
            calls.append(c)
            n = r
        return names, calls

    def _query(self, name: str, at: int):
        """이름에 담아 둔 질의 · 문서 자리를 만든 부르기의 마디. 읽어 온 줄이면 None"""
        name = name.strip().lstrip("$")
        p = next((p for p, k in reversed(self.defs.get(name, ())) if k == "" and p.node.end_byte <= at), None) if name.isidentifier() else None
        v = peel(p.val) if p is not None else None
        c = self.b.by.get(v.id) if v is not None else None
        if c is None or c.recv == "new" or not c.recv and not (low_of(c.name) in ("model", "getrepository", "repository", "collection", "table") and c.args and (c.nodes[0].type in _STRING or "class" in c.args[0] or c.args[0].strip()[:1].isupper())):
            return None
        return v if low_of(c.name) in _ASKS | _QUERY | {"getrepository"} else None

    def in_store(self, names: list) -> bool:
        """이 이어 부르기가 DB 를 향하는가"""
        head = names[-1].lstrip("$&(*").strip()
        w = set().union(*(words_of(x) for x in names[1:])) if len(names) > 1 else set()
        if w & _NOT_STORE and not w & {"prisma", "repository", "objects", "repo", "dao"}:
            return False
        if w & _STORE:
            return True
        if head[:1].isupper() and head.replace("_", "a").replace("\\", "a").isalnum() and self.b.fam in ("js", "python", "ruby", "php", "kotlin") and len(names) > 1:
            return True
        for x in names[-2:]:
            x = x.lstrip("$_*& ").strip()
            t = self.fields.get(x) or self.fields.get("_" + x) or self.types.get(x) or ""
            if words_of(t.split("<")[0]) & _STORE:
                return True
        return False

    @staticmethod
    def kin(names: list) -> set:
        """이어 부른 이름들이 말하는 기록: [first, where, coupons, user] → {coupon}. where · first 같은 부르기는 말해 주지 않는다"""
        out = set().union(*(record(x) for x in names if low_of(x).rstrip("!?") not in _VERBS or low_of(x) == "order" and x[:1] == "O")) if names else set()          # Order.objects 의 Order 는 정렬이 아니다
        return out | {"transaction"} if any(x == "transaction" and low_of(y) in ("prisma", "tx", "trx", "db", "client", "this") for x, y in zip(names, names[1:])) else out          # prisma.transaction.create

    def entity(self, calls: list) -> set:
        """인자에 적은 기록의 이름: session.get(Wallet, id) · db.Model(&Entry{}) · from(entries) · em.find(Wallet.class, id)"""
        out = set()
        for x in calls:
            for v, s in zip(x.nodes[:1], x.args):
                if low_of(x.name) not in _ASKS and (q := self._query(s, x.node.start_byte)) is not None:          # t.get(ref) · updateDoc(ref, …)
                    names, more = self.chain(self.b.by[q.id])
                    if (self.in_store(names) or low_of(names[-1]) in ("select", "from", "table", "collection", "doc")) and len(more) < len(calls) + 12:
                        out |= self.kin(names) | self.entity([y for y in more if y is not x])
                    continue
                low, said, kind = low_of(x.name), v.type in _TEXTS, kind_name(s) if v.type not in _LAMBDA and "(" not in s.split("{")[0] else ""
                s = s.strip().lstrip("&*[]").split("{")[0].split("::")[0].split(".")[0].strip("$\"'`: ")
                s = kind if kind[:1].isupper() and s not in self.rows else s          # &model.GuildMember{}
                if low in ("model", "update", "merge", "refresh") and not said and s in self.rows and (held := self.load(s, x.node.start_byte)) is not None:          # DB.Model(&w)
                    out |= held.who
                elif s.replace("_", "a").isalnum() and (s[:1].isupper() or low in ("from", "table", "query", "collection", "model", "into", "doc") or low in ("update", "insert") and not said):
                    out |= record(s)
        return out

    # ------------------------------------------------------------------ 읽기
    def reads(self, c) -> Load | None:
        """DB 에서 읽는 부르기면 무엇을 읽는가"""
        k = c.node.id
        if k not in self.reads_at:
            self.reads_at[k] = None
            self.reads_at[k] = self._reads(c)
        return self.reads_at[k]

    def _reads(self, c) -> Load | None:
        if c.recv == "new" or not c.name:
            return None
        low = low_of(c.name).rstrip("!?")
        at, said = c.node.start_byte, short(self.b.t(c.node), 300)
        if (key := self._meta(c, low, ("get",))) >= 0:       # get_user_meta($uid, 'points', true)
            return Load(frozenset(whose(c.name)), "row", c.line, at, on=frozenset(words_of(c.args[key].strip("\"'"))), said=said)
        if (key := self._flag(c, low, _FLAG_ASK)) is not None:          # redis.get(`attend:${event}:${uid}`)
            return Load(self._mark(c.recv, key) if self._shelf(c.recv) else self._key(key), "has", c.line, at, said=said + " " + key)
        how = "has" if low in _HAS or low.startswith("exists") else "count" if low in _COUNT or low.startswith("count") else "row" if low in _ROW or low.startswith(_ROW_HEAD) or low.endswith(("or404", "orfail", "orthrow", "ornotfound")) else ""
        sql = self.sql(c)
        if sql and (verb_of(sql[0]) == "select" or "returning" in sql[0].lower()):
            cols, who = picked(sql[0]), set().union(*(tables(s) for s in sql))
            if cols and "count(" in " ".join(cols).lower():
                how = "count"
            elif cols and "exists(" in " ".join(cols).lower().replace(" ", ""):
                how = "has"
            return Load(frozenset(who), how or "row", c.line, at, cols=cols, said=said + " " + short(sql[0], 300), asked=frozenset(terms(_flat(sql[0]).lower().partition(" where ")[2]) & (SPENT | STATE | MONEY | SPARE)) if verb_of(sql[0]) == "select" else frozenset())
        if sql or not how:                                   # 우리 함수가 읽어서 돌려준다: getWallet(userId) · couponService.findCoupon(code)
            if sql or not low.startswith(("get", "find", "load", "fetch", "select", "read", "retrieve", "lookup")) or not self.callees(c) or (r := self.recv(c.node)) is not None and self.of(r) is not None:
                return None                                  # wallet.getBalance() 는 읽어 온 줄의 칸이다
            return Load(frozenset(whose(c.name.split("By")[0])), "row", c.line, at, on=frozenset(words_of(c.name.split("By")[0].split("For")[0]) & (MONEY | SPARE | USED)), said=said)
        names, calls = self.chain(c)
        of = self.entity(calls)
        if not (self.in_store(names) or low.startswith(("findby", "existsby", "countby", "findone", "findfirst", "findunique")) and len(names) > 1 or low == "getobjector404" and of):
            r = self.recv(c.node)                            # $user->coupons()->where(…)->exists(): 읽어 온 기록에 딸린 것
            for _ in range(8):
                if r is None or r.id not in self.b.by:
                    break
                r = self.recv(r)
            if r is None or len(names) < 2 or low in ("get", "find", "value", "select", "take", "all", "first", "last") and self.b.fam == "js" or (base := self.of(r)) is None or base.on and not base.loose:
                return None
        who, on = self.kin(names[1:]) | of, frozenset()
        if low not in _VERBS:                                # findCouponByCode(…)
            who |= whose(c.name.split("By")[0].split("_by")[0])
        if self.b.fam == "go":                               # db.Where(…).First(&seen): 담을 곳의 형이 곧 기록이다
            who = set().union(who, *(whose(self.types.get(a.strip()[1:].split(".")[0], "")) for a in c.args if a.lstrip().startswith("&")))
        if low in _ONE_COL and c.args and (c.nodes[0].type in _STRING or c.args[0][:1] in ":'\""):          # ->value('points')
            on = frozenset(words_of(c.args[0].strip("\"'`: ")))
        elif self.b.fam == "python" and (got := self._chosen(c)) is not None:          # db.scalar(select(func.sum(Commission.amount)).where(…))
            who, how, on = who | got[0], got[1] or how, got[2]
        return Load(frozenset(who), how, c.line, at, on, said=said, asked=self._wanted(c, calls) if low not in _SETS else frozenset())          # findOneAndUpdate 는 고르면서 바꾼다

    def _chosen(self, c) -> tuple | None:
        """SQLAlchemy 의 질의를 받는 부르기가 고르는 것: scalar(select(Deposit.id).where(…)) → ({deposit}, 읽는 법, 칸)"""
        v = peel(c.nodes[0]) if c.nodes else None
        v = self._query(self.b.t(v), c.node.start_byte) if v is not None and v.type in _NAME else v
        if v is None or v.id not in self.b.by:
            return None
        calls = self.chain(self.b.by[v.id])[1]
        base = next((x for x in reversed(calls) if low_of(x.name) in ("select", "exists")), None)
        if base is None:
            return None
        def models(xs) -> tuple:
            who, cols, stack = set(), [], list(xs)
            while stack:
                n = stack.pop()
                name = self.b.t(n.named_children[0] if n.type in _MEMBER and n.named_children else n)
                if n.type in _MEMBER | _NAME and name[:1].isupper() and name.isidentifier():
                    who |= whose(name) or {one(name.lower())}
                    cols += [self.b.t(n.named_children[-1])] if n.type in _MEMBER else [""]
                    continue
                stack.extend(n.named_children)
            return who, cols

        who, cols = models(base.nodes)
        for x in calls if not who else ():                   # select(func.count()).select_from(Entry) · select(func.count()).where(Entry.user_id == …)
            who = who or models(x.nodes)[0]
        inner = {low_of(x.name) for x in self.b.calls if any(_in(x.node, n) for n in base.nodes)}
        how = "has" if low_of(base.name) == "exists" or any(low_of(x.name) == "exists" for x in calls) else "count" if inner & {"count", "sum"} else ""
        return who, how, frozenset(words_of(cols[0])) if len(cols) == 1 and cols[0] not in ("", "id") and how != "count" else frozenset()

    def _wanted(self, c, calls: list) -> frozenset:
        """줄을 고를 때 견준 칸들: where('used', 0) · findOne({used: false}) · findByCodeAndUsedFalse(code) · select(X).where(X.used == False)"""
        b, box = self.b, [c.node]
        for x in calls:
            if low_of(x.name) not in _ASKS:
                box += [q for s in x.args[:2] if (q := self._query(s, x.node.start_byte)) is not None]
        said = [self.where(c, calls)]
        for y in b.calls:
            if (low_of(y.name) in _ASKS or low_of(y.name).startswith("where")) and any(_in(y.node, n) for n in box):
                said += y.args
        low = low_of(c.name).rstrip("!")
        if low in _PICKS:
            said += c.args
        if "by" in low and low.startswith(("find", "get", "select", "load", "exists", "count")):
            said.append(c.name.partition("By")[2])
        return frozenset(terms(" ".join(said)) & (SPENT | STATE | MONEY | SPARE))

    def must(self, c) -> bool:
        """찾지 못하면 그 자리에서 멈추는 읽기인가: firstOrFail() · get_object_or_404(…) · findById(id).orElseThrow() · objects.get(…) · scalar_one()"""
        fam, n = self.b.fam, c.node
        for _ in range(8):
            if (x := self.b.by.get(n.id)) is not None:
                low = low_of(x.name)
                if low in _MUST or low.endswith(("orfail", "orthrow", "or404")) or low in _MUST_IN.get(fam, ()) or fam == "ruby" and (x.name.endswith("!") or low == "find") or fam == "python" and low in ("get", "aget") and "objects" in x.recv:
                    return True
            n = n.parent
            if n is None or n.type not in _HOLDS:
                break
        return False

    @staticmethod
    def _meta(c, low: str, heads: tuple) -> int:
        """이름을 붙여 적어 둔 값을 읽고 쓰는 부르기면 그 이름이 몇째 인자인가 (WordPress): update_user_meta($uid, 'points', …) → 1"""
        if not low.startswith(heads) or not low.endswith(("meta", "option", "metadata")):
            return -1
        return next((i for i, x in enumerate(c.nodes[:3]) if x.type in _STRING and words_of(c.args[i].strip("\"'")) & (MONEY | SPARE | USED | SPENT | STATE)), -1)

    def _flag(self, c, low: str, verbs: frozenset) -> str | None:
        """열쇠 하나로 '이미 했다' 를 적어 두는 저장소(redis · cache)의 부르기면 그 열쇠의 글"""
        if not c.args or not c.recv or c.recv == "new":
            return None
        if low in (_SHELF_ASK if verbs is _FLAG_ASK else _SHELF_PUT) and self._shelf(c.recv):
            key = self._named(c.args[0].strip(), c.node.start_byte)
            return key if self._mark(c.recv, key) else None
        if low not in verbs:
            return None
        head = c.recv.split("(")[0]
        w = words_of(head) | {x for n in (plain(head).split(".")[-1],) for x in words_of((self.fields.get(n) or self.types.get(n) or "").split("<")[0])}
        if not w & {"redis", "cache", "memcached", "redistemplate", "stringredistemplate", "kv"}:
            return None
        return self._named(c.args[0].strip(), c.node.start_byte)

    def _named(self, s: str, at: int) -> str:
        """열쇠의 글. 이름이면 담긴 글까지 잇는다: to := c.PostForm("address")"""
        if (name := s.lstrip("$")).isidentifier():
            s = next((f"{name} {p.value}" for p, k in reversed(self.defs.get(name, ())) if k == "" and p.node.start_byte < at), s)
        return s[:300]

    def _shelf(self, name: str) -> bool:
        """프로세스의 메모리에 두는 묶음인가: 파일에 둔 const used = new Set() · 클래스의 칸 this.done. PHP 는 요청마다 새로 시작하므로 아니다"""
        name = plain(name)
        if name not in self.shelves:
            self.shelves[name] = self.b.fam in ("js", "python", "java", "kotlin", "csharp", "go") and self._is_shelf(name)
        return self.shelves[name]

    def _is_shelf(self, name: str) -> bool:
        head, _, last = name.rpartition(".")
        if not last.isidentifier() or head not in ("", "this", self.fn.get("recv_var")) or not head and (name in self.defs or name in self.args) or self.L._is_model_class(self.fn["repo"], self.cls.get("name") or ""):
            return False
        t = low_of(self.fields.get(last) or "").replace("readonly", "").strip("*? ")
        if t.split("<")[0].split("[")[0].rsplit(".", 1)[-1] in _SHELVES:
            return True
        return any(low_of(x).replace(" ", "").startswith(_SHELF_TEXT) for x in self._made_at(last))

    def _made_at(self, name: str) -> list:
        """파일이나 생성자에서 그 이름에 넣은 글: by_user = defaultdict(asyncio.Lock)"""
        g, fn = self.g, self.fn
        homes = [g.file_scope.get((fn["repo"], fn["file"]))] + [m for m in self.cls.get("methods") or [] if m in g.funcs and g.funcs[m]["name"] in ("__init__", "constructor")]
        return [a.get("text") or "" for f in homes if f in g.funcs for k in (name, "this." + name) for a in (g.funcs[f].get("assigns") or {}).get(k, ())]

    def _locky(self, x) -> bool:
        """잠금을 담은 이름인가: one = asyncio.Lock() · by_user = defaultdict(asyncio.Lock) 를 with 로 붙든다"""
        name = plain(self.b.t(x)).split("[")[0].split("(")[0].removeprefix("this.")
        said = [p.value for p, k in self.defs.get(name, ()) if k == ""][-1:] or self._made_at(name) if name.isidentifier() else []
        return any(w in low_of(t) for t in said for w in ("lock(", ".lock", "mutex(", "semaphore(", "limiter("))

    @staticmethod
    def _key(key: str) -> frozenset:
        """열쇠가 말하는 것. 같은 열쇠를 물은 뒤에 적으면 이름이 무엇이든 '이미 했다' 는 표시다. 몇 번 했는지를 세는 열쇠(rate:…)는 아니다"""
        return frozenset(whose(key) | (set() if words_of(key[:80]) & _RATE else {"§" + low_of("".join(key.split()))}))

    @staticmethod
    def _mark(name: str, key: str) -> frozenset:
        """메모리에 적어 둔 표시가 말하는 것: claimed[address] → {claimed, address, §claimed}. 이미 한 것을 모아 두는 이름이 아니면 빈 묶음"""
        return frozenset(whose(key) | whose(name) | {"§" + low_of(plain(name))}) if (words_of(name) | words_of(key[:60])) & _DONE else frozenset()

    def _loads(self) -> None:
        """이름 → [(담은 자리, 읽어 온 것)]"""
        b, at = self.b, self.rows
        for name, t in self.types.items():                   # 틀이 주소의 번호로 찾아 넣어 준 기록: refund(Service $service)
            if name in self.args and self.L._is_model_class(self.fn["repo"], t):
                at[name] = [(self.start, Load(frozenset(whose(t)), "row", self.fn["line"], self.start))]
        jobs = [(p.node.start_byte, "put", p) for p in b.puts if not p.pair] + [(c.node.start_byte, "out", c) for c in b.calls if any(a.lstrip().startswith("&") for a in c.args) or low_of(c.name) == "bindresult"]
        self.turns, stack = [], [b.node]
        while stack:                                         # for entry in event.entries: · foreach ($rows as $row)
            n = stack.pop()
            if n.type in _LOOP and (got := each.turn(n, b.fam)) is not None and (names := each.names_in(got[0], b.src)):
                self.turns.append((n, names))
                jobs.append((got[1].end_byte, "turn", (names, got[1])))
            if n.end_byte - n.start_byte > 20:
                stack.extend(n.named_children)
        keys = {}
        for name, ps in self.defs.items():
            for p, key in ps:
                keys.setdefault(id(p), []).append((name, key))
        for pos, what, x in sorted(jobs, key=lambda j: (j[0], j[1])):
            if what == "put":
                if id(x) not in keys:
                    continue
                got = self.of(x.val)
                for name, key in keys[id(x)]:
                    one_ = got
                    if got is not None and key != "":
                        if isinstance(key, int):             # a, b = cur.fetchone(): 몇째 열인가. JS 의 [rows] 는 줄들이다
                            one_ = got._replace(on=frozenset(words_of(got.cols[key]))) if b.fam != "js" and key < len(got.cols) else got
                        elif low_of(key) in ("count", "error", "err"):
                            one_ = got._replace(how="count" if low_of(key) == "count" else "has")
                        elif low_of(key) not in _BOXES:
                            one_ = got._replace(on=frozenset(words_of(key)), who=got.who | (frozenset(whose(key)) if not words_of(key) & (MONEY | SPARE | USED | SPENT | STATE) else frozenset()))
                    if self.b.fam == "go" and name.lower().startswith("err") and one_ is not None:
                        one_ = one_._replace(how="has", on=frozenset())
                    at.setdefault(name, []).append((x.node.end_byte, one_))
            elif what == "turn":
                if (got := self.of(x[1])) is not None and not got.loose:
                    for name in x[0]:
                        at.setdefault(name, []).append((pos, got._replace(on=frozenset(), how="row", who=got.who | frozenset(whose(name)))))
            elif low_of(x.name) == "bindresult":             # $stmt->bind_result($balance)
                cols = next((picked(s) for s in self.sql(x) if verb_of(s) == "select"), ())
                for i, a in enumerate(x.args):
                    at.setdefault(a.strip().lstrip("&$"), []).append((pos, Load(frozenset(), "row", x.line, pos, on=frozenset(words_of(cols[i])) if i < len(cols) else frozenset(), cols=cols)))
            else:                                            # db.Where(…).First(&w) · row.Scan(&balance) · .Count(&n)
                got = self._scan(x) or self.reads(x)
                if got is not None:
                    i = 0
                    for a in x.args:
                        a = a.strip()
                        if a.startswith("&") and (name := a[1:].split(".")[0]).isidentifier():
                            t, col = self.types.get(name, ""), a[1:].partition(".")[2]
                            on = words_of(got.cols[i]) if low_of(x.name) == "scan" and i < len(got.cols) and "(" not in got.cols[i] else words_of(name) if low_of(x.name) == "scan" and not col else set()
                            at.setdefault(name, []).append((pos, got._replace(who=got.who | frozenset(whose(t)), on=frozenset(on), how="count" if low_of(x.name) == "count" else got.how)))
                            i += 1
        for c in b.calls:                                    # db.query("SELECT …", (err, rows) => …) · repo.findById(id).ifPresent(c -> …)
            if c.nodes and (cb := c.nodes[-1]).type in _LAMBDA | {"annotated_lambda"} and (names := each.taken(cb, b.src, b.fam)):
                low = low_of(c.name)
                got = self.reads(c) if low not in _HANDS else self.of(r) if (r := self.recv(c.node)) is not None else None
                i = 1 if low not in _HANDS and len(names) > 1 and names[0] and names[0][0].lower().startswith("err") else 0
                if got is not None and not got.loose and i < len(names):
                    for name in names[i]:
                        at.setdefault(name, []).append((cb.start_byte, got))
        for c in b.calls:                                    # coupon.with_lock · coupon.reload · em.refresh(coupon): 그 자리에서 다시 읽는다
            if low_of(c.name).rstrip("!") in _AGAIN:
                for name in (plain(c.recv), *(plain(x) for x in c.args[:1])):
                    if (old := next((l for pos, l in reversed(sorted(at.get(name, ()), key=lambda x: x[0])) if pos < c.node.end_byte and l is not None), None)) is not None:
                        at[name].append((c.node.start_byte, old._replace(at=c.node.start_byte, loose=False)))
        for name in at:
            at[name].sort(key=lambda x: x[0])

    def _scan(self, c) -> Load | None:
        """s.db.QueryRow("SELECT …", id).Scan(&balance)"""
        r = self.recv(c.node)
        return self.of(r) if low_of(c.name) in ("scan", "structscan", "decode", "one", "all") and r is not None else None

    def load(self, name: str, at: int) -> Load | None:
        """그 자리에서 이 이름이 담고 있는 것"""
        got = None
        for pos, l in self.rows.get(name, ()):
            if pos > at:
                break
            got = l
        return got

    def of(self, n, deep: int = 0) -> Load | None:
        """식의 값이 DB 에서 온 것이면 무엇인가: (await Coupon.findOne(…)).used → coupon 의 used"""
        n = peel(n)
        if n is None or deep > 10:
            return None
        t, b = n.type, self.b
        if t in _FUNCS:
            return None
        if n.id in b.by:
            c = b.by[n.id]
            if c.recv == "new":
                return None
            if (got := self.reads(c)) is not None:
                return got
            low, r = low_of(c.name).rstrip("!"), self.recv(n)
            if (p := self._person(b.t(n), n.start_byte)) is not None:
                return p
            if r is not None and (got := self.of(r, deep + 1)) is not None:
                return self._next(got, c, low)
            if low in _CASTS and c.nodes and r is None:       # int64(guild.Capacity)
                return self.of(c.nodes[0], deep + 1)
            if low in _IF_COUNT | _IF_HAS | _SAME_ROW and c.nodes and (got := next((x for a in c.nodes[:2] if (x := self.of(a, deep + 1)) is not None), None)) is not None:          # len(rows) · Boolean(had) · mysqli_fetch_assoc($r)
                return got._replace(how="count") if low in _IF_COUNT else got._replace(how="has") if low in _IF_HAS else got
            return None
        if t in _MEMBER and n.named_children:
            name, base = b.t(n.named_children[-1]).lstrip("?.!"), n.named_children[0]
            if b.t(base) in ("this", "$this", "self", "@") or t == "instance_variable":
                return self._field(name)
            if (p := self._person(b.t(n), n.start_byte)) is not None:
                return p
            got = self.of(base, deep + 1)
            if got is not None and got.how == "row" and not got.on and (d := self.R.own_method(self.fn["repo"], got.who, name)) and self.g.funcs[d].get("end_line", 0) - self.g.funcs[d]["line"] < 40:          # event.spots_left: 클래스가 셈해서 내놓는 값이다
                said = self.R.text(d)[:1500]
                return got._replace(on=frozenset(terms(said)), how="count" if "count(" in said or "aggregate(" in said else "row")
            return self._col(got, name) if got is not None else None
        if t in _INDEX and len(n.named_children) > 1:
            if self._shelf(box := b.t(n.named_children[0])):          # if (claimed[address]) …
                who = self._mark(box, key := self._named(b.t(n.named_children[-1]).strip("[]() "), n.start_byte))
                return Load(who, "has", b.line(n), n.start_byte, said=short(b.t(n)) + " " + key) if who else None
            got, k = self.of(n.named_children[0], deep + 1), b.t(n.named_children[-1]).strip("[]() ")
            if got is None:
                return None
            if k[:1] in "\"'`:":
                return self._col(got, k.strip("\"'`:"))
            if words_of(last := k.rsplit(".", 1)[-1]) & (MONEY | SPARE | USED | SPENT | STATE) and last.isidentifier() and ("." in k and k[:1].isupper() or self.fn["lang"] == "kotlin"):          # w[Wallets.balance] (Exposed · SQLAlchemy)
                return self._col(got, last)
            if k.isdigit() and int(k) < len(got.cols) and b.fam != "js" and got.cols[0] != "*":          # row[0] 은 첫 열이다 (JS 의 rows[0] 은 첫 줄)
                col = got.cols[int(k)]
                return got._replace(on=frozenset(words_of(col))) if "(" not in col else got._replace(how="count" if "count" in col.lower() else got.how)
            return got
        if t == "instance_variable":
            return self._field(b.t(n).lstrip("@"))
        if t in _NAME or t in ("constant",):
            name = b.t(n).lstrip("$")
            if name in self.rows:
                return self.load(name, n.start_byte)
            if name in self.args or name in self.defs:
                if name in self.args and name not in self.defs and not words_of(name) & _ASKER and not ((name.lower() in _PLUMB or low_of(self.types.get(name) or name).endswith(NOT_ROW)) and not self.L._is_model_class(self.fn["repo"], self.types.get(name, ""))) and \
                        not self._scalar(name):
                    return Load(frozenset(whose(name) | whose(self.types.get(name, ""))), "row", self.fn["line"], self.start, loose=True)
                return self._person(name, n.start_byte)
            return self._person(name, n.start_byte) or self._field(name, True)
        if t in _SUM:
            x, op, y = b.two(n)
            if op in ("||", "or", "??", "?:"):
                return self.of(x, deep + 1)
            if op in ("in", "not in") and y is not None and self._shelf(b.t(y)):          # if nonce in used:
                who = self._mark(b.t(y), key := self._named(b.t(x).strip(), n.start_byte))
                return Load(who, "has", b.line(n), n.start_byte, said=short(b.t(n)) + " " + key) if who else None
            got = [g for g in (self.of(x, deep + 1), self.of(y, deep + 1)) if g is not None]
            if not got:
                return None
            if op in ("+", "-") and any(g.how == "count" for g in got):          # capacity - members
                return next(g for g in got if g.how == "count")._replace(on=frozenset().union(*(g.on for g in got)))
            return got[0]._replace(on=frozenset().union(*(g.on for g in got)), how="has" if op in ("==", "===", "!=", "!==", "is", "is not", "in", ">", "<", ">=", "<=") and not got[0].on and got[0].how == "row" else got[0].how)
        if t in _NOT and n.named_children:
            got = self.of(n.named_children[-1], deep + 1)
            return got._replace(how="has") if got is not None and not got.on and got.how == "row" else got
        if t in ("ternary_expression", "conditional_expression") and len(n.named_children) == 3:          # p == null ? 0 : p.getPoint(): 값은 두 갈래에 있다. 둘 다 글자면 조건이 곧 답이다
            x, y, z = n.named_children
            return next((g for k in ((x, z, y) if b.fam == "python" else (y, z, x)) if (g := self.of(k, deep + 1)) is not None), None)
        return None

    def _scalar(self, name: str) -> bool:
        """받은 이름이 수나 글자 하나인가 (형을 적었을 때만 안다)"""
        t = self.types.get(name, "").lower()
        return t in ("int", "long", "integer", "string", "str", "number", "float", "double", "decimal", "bigdecimal", "boolean", "bool", "uint", "int64", "int32", "uint64", "float64", "uuid", "guid", "short", "byte") or \
            not t and not words_of(name) & (_PEOPLE | {one(w) for w in MONEY | SPARE} | {"coupon", "order", "event", "voucher", "item", "service", "payment", "gift", "account", "product", "wallet"})

    def _person(self, s: str, at: int) -> Load | None:
        """로그인한 사람의 기록: req.user · current_user · auth()->user() · Auth::user()"""
        low = plain(s).lower().replace("_", "").replace(" ", "").removesuffix("()")
        tail = low.rsplit(".", 1)[-1]
        if len(low) > 60 or tail not in _PEOPLE or low in self.defs or any(ch in low for ch in "'\"[{=,"):
            return None
        head = low.rsplit(".", 1)[0] if "." in low else ""
        if head and head.split("(")[0].split(".")[0] not in ("req", "request", "ctx", "c", "context", "auth", "this", "session", "g", "r", "res", "locals", "security", "securitycontext", "guard", "self") or not head and low in ("user", "member", "customer", "player") and self.b.fam != "ruby" and low not in self.args:
            return None
        return Load(frozenset(("user",)), "row", self.fn["line"], self.start, loose=True)

    def _field(self, name: str, bare: bool = False) -> Load | None:
        """이 객체의 칸: 기록 자신의 칸(balance) · 들고 있는 기록(public Coupon $coupon)"""
        t = self.fields.get(name)
        if t is None:
            t = self.fields.get("_" + name) if not bare else None
        if t is not None:
            t = t.split("\\")[-1].strip("?")
            if self.L._is_model_class(self.fn["repo"], t) and not bare or self.fn["lang"] == "php" and self.L._is_model_class(self.fn["repo"], t):
                return Load(frozenset(whose(t)), "row", self.fn["line"], self.start)
        me = self.cls.get("name") or ""
        if not me or bare and t is None and self.b.fam != "ruby" or name in self.args or name in self.defs:
            return None
        if words_of(name) & (MONEY | SPARE | USED | SPENT | STATE | {"max", "limit", "capacity"}) or t is not None and not bare:
            return Load(frozenset(whose(me)), "row", self.fn["line"], self.start, on=frozenset(words_of(name)), loose=True)
        return None

    @staticmethod
    def _col(got: Load, name: str) -> Load:
        """읽어 온 줄에서 칸 하나"""
        low = low_of(name)
        if low in ("length", "size", "count", "rowcount", "rowsaffected", "affectedrows", "numrows"):
            return got._replace(how="count")
        if low in _BOXES:
            return got._replace(how="has") if low in ("error", "err") else got
        if low in ("hasvalue", "exists", "ispresent"):
            return got._replace(how="has") if not got.on else got
        w = words_of(name)
        return got._replace(on=frozenset(w), who=got.who if w & (MONEY | SPARE | USED | SPENT | STATE) else got.who | frozenset(whose(name)))

    def _next(self, got: Load, c, low: str) -> Load | None:
        """읽어 온 것에 이어 부른 것"""
        bare = low.rstrip("?")
        if low == "from" and len(c.args) == 1:               # db.select().from(wallets)
            return got._replace(who=got.who | frozenset(whose(c.args[0].strip("\"'` "))))
        if low in _SAME_ROW and not (c.args and c.nodes[0].type in _STRING) or low in _FILLS or got.on and bare in _ABOUT:          # product.stock.positive? 는 stock 을 보는 것이다
            return got
        if low in _IF_COUNT:
            return got._replace(how="count")
        if low in _IF_HAS or bare in _IF_HAS:                # event.participants.includes(user.id): 무엇이 들어 있는지를 묻는다
            return got._replace(how="has", said=" ".join(c.args)) if got.on and c.args else got._replace(how="has")
        if c.args and c.nodes[0].type in _STRING and (low.startswith("get") or low in ("value", "field", "column", "attribute", "pluck", "getattribute", "fetch", "data", "offsetget")):          # rs.getInt("balance")
            return self._col(got, c.args[0].strip("\"'`:"))
        body = [d for d in self.callees(c) if self.g.funcs[d].get("has_body", True) and self.g.funcs[d].get("end_line", 0) - self.g.funcs[d]["line"] < 40]
        if got.on and not body and low.startswith(("is", "was", "equal", "same", "before", "after", "between", "diff")):          # $member->last_spin_on->isToday()
            return got
        if body and not c.args and got.how == "row" and not got.on and any(w in (said := self.R.text(body[0])[:1500]) for w in (".count", "count(", "->count", ".size", ".length", "aggregate(")) and not low.startswith(("get", "is", "has", "can")):          # trip.seats_left 는 정원에서 예약 수를 뺀 것이다
            return got._replace(on=frozenset(terms(said)), how="count")
        if low.startswith(("get", "is", "has", "can", "should")) or not c.args:
            w = words_of(c.name) - {"get", "is", "has", "can", "should"}
            if body and not w & (MONEY | SPARE | USED | SPENT | STATE):          # coupon.isExhausted() → 그 함수가 보는 칸
                return got._replace(on=frozenset(terms(self.R.text(body[0])[:1500])))
            if not w & (MONEY | SPARE | USED | SPENT | STATE) and not c.args and self.b.fam in ("php", "ruby", "python", "js"):          # $user->coupons(): 딸린 기록들
                return got._replace(who=got.who | frozenset(whose(c.name)), on=frozenset(w))
            return got._replace(on=frozenset(w))
        if body:
            return got._replace(on=frozenset(terms(self.R.text(body[0])[:1500])))
        return got if low.startswith(("order", "with", "and", "or", "where", "set")) else None

    def _atoms(self, n) -> list:
        """조건을 && · || · ! 로 나눈 조각들. 이름에 담아 둔 조건은 그 안까지: const ok = !u.claimedAt; if (!ok) …"""
        out, stack, b = [], [n], self.b
        while stack and len(out) < 24:
            x = peel(stack.pop())
            if x is None:
                continue
            a, op, z = b.two(x) if x.type in _BINARY else (None, "", None)
            name = b.t(x).lstrip("$") if x.type in _NAME else ""
            if op in ("&&", "||", "and", "or"):
                stack += [k for k in (z, a) if k is not None]
            elif x.type in _NOT and x.id not in b.by and x.named_children:
                stack.append(x.named_children[-1])
            elif name and name not in self.rows and (p := next((p for p, k in reversed(self.defs.get(name, ())) if k == "" and p.node.end_byte <= x.start_byte), None)) is not None and p.val is not None and p.val.type not in _FUNCS:
                stack.append(p.val)
            else:
                out.append(x)
        return out

    def asked(self) -> tuple:
        """조건에서 묻는 칸들의 온전한 이름 → (비었는가 · 참인가 · 오늘인가를 묻는 칸, 크기를 견주는 칸, 정한 수와 크기를 견주는 칸).
        이름이 낱말표에 없어도 뒤에서 그 칸을 채우면 '이미 했다' 는 표시고, 그 칸에서 빼면 쓰는 양이다"""
        if self.asks is None:
            self.asks = gate, size, top = set(), set(), set()
            for i in self.R._ifs(self.b)[:60]:
                if (cond := self.b.split(i)[0]) is None or cond.end_byte - cond.start_byte > 600:
                    continue
                for x in self._atoms(cond):
                    said = self.b.t(x)
                    op = self.b.two(x)[1] if x.type in _BINARY else ""
                    sized = op in ("<", ">", "<=", ">=")
                    if op and not sized and not (op in ("==", "===", "!=", "!==", "is", "is not", "<>") and any(literal(self.b.t(k)) and self.b.t(k).strip("\"'").lower() in _NIL + ("true", "false") for k in x.named_children)):
                        continue
                    for l in self.mentions(x):
                        col = full_of(l.on) if l.how == "row" else ""
                        if not col or words_of(col) & _PLACE or l.on & _PLACE:
                            continue
                        if not sized or dated(col):
                            gate.add(col)
                        else:
                            size.add(col)
                            if (terms(said) - l.on) & _TOP:
                                top.add(col)
        return self.asks

    def told(self, on, node=None) -> bool:
        """낱말표에는 없지만 앞의 조건이 물은 칸인가"""
        col = full_of(on)
        return bool(col) and any(col in s for s in self.asked())

    def much(self, *nodes) -> frozenset:
        """양을 적은 글에 나오는 이름들과 칸들: -copy.PreConsumed → {copy, .preconsumed}"""
        out, stack = set(), [x for x in nodes if x is not None]
        while stack:
            x = stack.pop()
            if x.type in _NAME:
                out.add(self.b.t(x).lstrip("$"))
            elif x.type in _MEMBER and x.named_children:
                out.add("." + low_of(self.b.t(x.named_children[-1])).lstrip("?.!$"))
            stack.extend(x.named_children)
        return frozenset(out)

    def _added(self, v, on: set) -> list:
        """셈에서 더하거나 뺀 쪽: this.balance.add(amount) → amount · w.balance - price → price"""
        v = peel(v)
        if v is None:
            return []
        if v.type in _SUM:
            x, op, y = self.b.two(v)
            return [k for k, other in ((y, x), (x, y)) if op in ("+", "-") and terms(self.b.t(other)) & on][:1]
        c = self.b.by.get(v.id)
        low = low_of(c.name) if c is not None else ""
        return c.nodes[1:2] if low in ("bcadd", "bcsub") else c.nodes[:1] if low in ("add", "plus", "subtract", "minus", "sub") else []

    def below(self, x, deep: int = 0) -> bool:
        """음수로 적은 양인가: -price · price.negate() · price * -1 · 0 - price. 0 보다 작다고 확인한 이름 앞의 - 는 양수다 (if (d > 0) … else increase(id, -d))"""
        x, b = peel(x), self.b
        if x is None or deep > 4:
            return False
        s, c = b.t(x).strip(), b.by.get(x.id)
        if c is not None:
            low = low_of(c.name)
            if low in ("multiply", "times", "mul", "bcmul", "multipliedby") and c.nodes:
                return any(self.below(k, deep + 1) for k in c.nodes[:2])
            flip = low in _FLIPS or low in ("subtract", "minus", "sub", "bcsub") and (c.recv if len(c.args) < 2 else c.args[0]).strip("'\"").rsplit(".", 1)[-1].lower() in ("0", "zero")
        elif x.type in _SUM:
            a, op, z = b.two(x)
            if op in ("*", "/"):
                return self.below(a, deep + 1) != self.below(z, deep + 1)
            flip = op == "-" and b.t(a).strip() in ("0", "0.0")
        elif s.lstrip("$").isidentifier():                   # const delta = -price
            p = next((p for p, k in reversed(self.defs.get(s.lstrip("$"), ())) if k == "" and p.node.end_byte <= x.start_byte), None)
            return p is not None and p.val is not None and not b.t(p.node)[:max(0, len(b.t(p.node)) - len(p.value))].rstrip().endswith(("+=", "-=")) and self.below(p.val, deep + 1)
        else:
            flip = s.startswith("-")
        return flip and self.lean(x, self.much(x)) >= 0

    def lean(self, node, names: frozenset) -> int:
        """이 자리에 이르려면 그 이름이 0 보다 커야 하는가(1) 작아야 하는가(-1)"""
        for n in self.b.needs(node):
            ts = [t for t in _split(n.text) if t not in ("(", ")")]
            if len(ts) >= 3 and ts[-1] in ("0", "0.0") and ts[-2] in ("<", ">", "<=", ">=") and ts[-3].lstrip("$") in names and len(ts) < 12:
                return 1 if (">" in ts[-2]) == n.want else -1
        return 0

    def _is_left(self, got: Load, a: Act) -> bool:
        """양으로 넘긴 값이 바로 그 남은 값인가 (가진 것을 모두 빼기): 같은 기록의 같은 칸이다"""
        x, y = ({w for w in s if w != "user" and not any(m in w for m in MONEY)} for s in (got.who, a.who))
        return bool(got.on & a.on and (x & y or not x and not y))

    def _tells(self, c, d: str) -> bool:
        """부른 함수의 답이 DB 의 값을 말해 주는가: 스스로 읽거나, 읽어 온 것을 넘겨받거나, 기록 자신의 함수일 때"""
        f = self.g.funcs[d]
        return f.get("has_body", True) and f.get("end_line", 0) - f["line"] < 40 and (
            any(self.of(a) is not None for a in c.nodes) or bool(f.get("cls")) and f.get("cls") == self.fn.get("cls") and self.L._is_model_class(f["repo"], f["cls"]) or self.R.knows(d))

    def mentions(self, n, a: Act | None = None) -> list:
        """조건에 나오는 DB 의 값들. a 의 양만 보는 것은 남은 값을 보는 것이 아니다 (if (delta > 0) decrease(id, delta))"""
        out, stack, much = [], [(n, False, False)], a.much if a is not None else frozenset()
        while stack:
            x, sized, dug = stack.pop()
            if x.type in _LAMBDA or x.type in _STRING:
                continue
            if much and (x.type in _NAME and self.b.t(x).lstrip("$") in much or x.type in _MEMBER and x.named_children and "." + low_of(self.b.t(x.named_children[-1])).lstrip("?.!$") in much) and ((got := self.of(x)) is None or not self._is_left(got, a)):
                continue
            if x.type in _SUM and self.b.two(x)[1] in ("in", "not in") and (got := self.of(x)) is not None and got.how == "has":          # nonce in used
                out.append(got)
                continue
            if x.type in _SUM or x.type in _NOT and x.id not in self.b.by:
                sized = x.type in _SUM and self.b.two(x)[1] in ("<", ">", "<=", ">=", "==", "===", "!=", "!==", "+", "-") and not any(self.b.t(k).strip().lower() in _NIL for k in x.named_children)
                stack.extend((k, sized, dug) for k in x.named_children)
                continue
            got = self.of(x)
            if got is not None:
                if sized and not got.on and got.how == "row" and len(got.cols) == 1 and got.cols[0].replace("_", "a").isalnum() and not got.cols[0].isdigit():          # balance = SELECT balance …; balance < amount
                    got = got._replace(on=frozenset(words_of(got.cols[0])))
                out.append(got)
                continue                                     # event.participants.includes(user.id) 의 인자는 견주는 값이다
            if x.id in self.b.by and (ds := self.callees(self.b.by[x.id])):          # this.canUse(coupon) · hasJoined(user, event)
                if self._tells(self.b.by[x.id], ds[0]):
                    low = self.R.text(ds[0])
                    who = {w for w in terms(low[:1500]) if w in ONCE_WORDS}
                    out.append(Load(frozenset(one(w) for w in who), "has", self.fn["line"], x.start_byte, on=frozenset(terms(low[:1500])), said=short(self.b.t(x), 200) + " " + short(low, 400)))
            if x.type in _NAME and ((name := self.b.t(x).lstrip("$")) in self.defs and name not in self.rows or self.load(name, x.start_byte) is None):
                for p, _k in self.defs.get(name, ())[-3:]:   # const left = c.max - c.used
                    if p.node.end_byte <= x.start_byte and p.val is not None and p.val.end_byte - p.val.start_byte < 400 and not _in(x, p.node) and p.val.type not in _FUNCS and len(out) < 20:
                        stack.append((p.val, sized, True))
            if (x.type in _MEMBER or x.type in _INDEX) and x.named_child_count > 1 and x.parent is not None and x.parent.id not in self.b.by and \
                    not words_of(self.b.t(x.named_children[-1]).strip("[]'\"` ")) & (MONEY | SPARE | USED | SPENT | STATE | _ANSWER | {"max", "limit", "capacity"}):          # data['client_id']: 그 함수가 본 것이 아니라 옮겨 담은 칸이다
                continue
            if dug and x.id in self.b.by and low_of(self.b.by[x.id].name) not in _PURE:          # 다른 함수에 넘긴 값은 답이 아니다: const r = await send(order.total)
                continue
            stack.extend((k, False, dug) for k in x.named_children)
        return out

    # ------------------------------------------------------------------ 저장 · 잠금
    def _kept(self) -> tuple:
        """(저장한 객체의 이름들, 한꺼번에 저장하는가)"""
        kept, flush = set(), False
        for c in self.b.calls:
            low = low_of(c.name).rstrip("!")
            if low in _KEEPS:
                kept |= {x for a in (c.recv if c.recv != "new" else "", *(a for a in c.args[:2] if len(a) < 60)) if (x := plain(a)).replace(".", "a").replace("_", "a").isalnum()}
                if not c.recv and self.b.fam == "ruby":
                    kept.add("this")
            flush = flush or low in _FLUSH
        flush = flush or any("transactional" in str(a.get("name")).lower() for a in [*(self.fn.get("annotations") or []), *(self.cls.get("annotations") or [])])
        return kept, flush

    def _notes(self, f: dict) -> str:
        """함수에 붙은 표시들의 글. 주소나 설명을 적은 표시(@PostMapping("/spend-locked"))는 이름만 본다"""
        return low_of(" ".join(str(a.get("name")) + (" " + " ".join(map(str, [*a.get("args", []), *(a.get("kv") or {}).values()])) if words_of(str(a.get("name"))) & {"transactional", "transaction", "atomic", "lock", "isolation", "retryable", "query"} else "") for a in f.get("annotations") or []))

    def _locks(self) -> list:
        """잠금을 거는 자리 [(시작하는 자리, 줄, 글, 끝나는 자리)]. 끝을 모르면 0"""
        b, out, fn = self.b, [], self.fn
        rowed = self.rowed = set()                           # 줄에 건 잠금이 시작하는 자리: 트랜잭션이 끝나면 풀린다 (자동 커밋이면 그 문장이 끝날 때)
        for c in b.calls:
            low = low_of(c.name).rstrip("!")
            if low in _BARE_LOCKS and self._bare(c.node):    # asyncio.Lock() 은 잠금을 만드는 것이지 거는 것이 아니다
                continue
            w = words_of(c.name)
            head = low_of(" ".join(a for a in c.args if len(a) < 300))
            run = c.node.end_byte if any(x.type in _LAMBDA | {"annotated_lambda", "block"} for x in c.nodes) else 0          # lock.withLock { … } 은 그 안만 지킨다
            put = (self._starts(c.node), c.line, short(b.t(c.node)), run or self._arm(c.node))
            held = c.nodes[0] if low == "synchronized" and c.nodes else self.recv(c.node)          # 붙드는 물건
            if w & {"locked", "withlocked"} and not low.startswith(_FETCHES) and self.callees(c):          # payLocked($id): 그 함수 안에서 잠그고 푼다. 돌아온 뒤에는 풀려 있다
                continue
            if low in _LOCK_CALL or any(x in low or x in head and x != "idempot" for x in _LOCKED) or low in _LOCK_RUN and run and words_of(c.recv[-60:]) & {"redlock", "lock", "locks", "locker", "mutex", "semaphore"} or w & {"forupdate", "withlock", "locked", "lockforupdate", "withlocked"} or \
                    low in ("set", "setasync", "add", "setex") and ("nx" in terms(head) or low == "add" and words_of(c.recv) & {"cache", "redis", "memcached"}):
                if not w & {"unlock", "account", "login", "blocked"}:
                    out.append(put)
                    if low in ("lockforupdate", "sharedlock", "forupdate", "lockinsharemode") or "locking{" in head or "for update" in head or b.fam == "ruby" and low == "lock" and not run:
                        rowed.add(put[0])
                    elif not any(x in low or x in head for x in ("advisory", "pessimistic", "updlock", "transaction", "serializable")):
                        self._weak(put[0], held, c.node, bool(run))
                    continue
            if any("for update" in _flat(s).lower() or "updlock" in s.lower() or "_lock(" in s.lower() for s in self.sql(c)):
                out.append(put)
                if not any("_lock(" in s.lower() for s in self.sql(c)):
                    rowed.add(put[0])
                continue
            ds = self.callees(c)
            if head_of(c.name) in ("lock", "acquire", "obtain") and not w & {"account", "login", "blocked", "icon", "file"} and (any(self.R._locks_of(d) for d in ds) if ds else any(head_of(x.name) in ("unlock", "release") for x in b.calls)):          # LockOrder(no) · defer UnlockOrder(no)
                out.append(put)
                continue
            for d in ds if low.startswith(_FETCHES[:10]) or low.startswith("trylock") else ():
                f = self.g.funcs[d]
                said = low_of(self.R.text(d)) if f.get("has_body", True) and f.get("end_line", 0) - f["line"] < 60 else ""
                if "pessimistic" in self._notes(f) or any(x in said for x in ("forupdate", "for update", "pessimistic", "advisory")):
                    out.append(put)
                    if ("forupdate" in said or "for update" in said) and not any(x in said for x in ("pessimistic", "advisory", "with_for_update")):
                        rowed.add(put[0])
        for p in b.puts:
            if p.pair and p.to.lower() in ("lock", "with_for_update") and p.value.strip().lower() not in ("false", "none", "null") or p.pair and "serializable" in p.value.lower() and "isolation" in p.to.lower():
                near = "serializable" not in p.value.lower()          # lock: … 은 바로 그 읽기의 것이고, 격리 수준은 트랜잭션 전체의 것이다
                out.append((self._starts(self._call_of(p.node, near)), p.line, short(b.t(p.node)), 0))
                if b.fam == "js" and (p.value.strip().lower() == "true" or ".lock." in p.value.lower()):          # Sequelize
                    rowed.add(out[-1][0])
        if b.fam == "php" and fn["name"] in ("handle", "__invoke") and (any("ShouldBeUnique" in str(x) for x in [*(self.cls.get("bases") or []), *(self.cls.get("up") or [])]) or any(self.g.funcs[m]["name"] == "middleware" and "withoutoverlapping" in self.R.text(m) for m in self.cls.get("methods") or [] if m in self.g.funcs)):
            out.append((b.node.start_byte, fn["line"], "겹쳐 돌지 않게 한 작업", 0))
        head = b.t(b.node)[:400].partition("{")[0].lower()
        notes = self._notes(fn) + " " + self._notes(self.cls)
        sync = "synchronized " in head and b.fam in ("java", "kotlin")
        if sync:
            self._weak(b.node.start_byte, None, b.node, True)
        if sync or "serializable" in notes or "lock" in notes and "block" not in notes or "idempot" in notes or "synchronized" in notes.split():
            out.append((b.node.start_byte, fn["line"], "함수에 건 잠금", 0))
        stack = [b.node]
        while stack:                                         # synchronized (x) { … } · lock (x) { … } · with lock:
            n = stack.pop()
            if n.type in ("synchronized_statement", "lock_statement") or n.type == "with_statement" and (any(x in b.t(n)[:160].split(":\n")[0].lower() for x in ("lock", "mutex", "semaphore")) or (x := self._held_by(n)) is not None and self._locky(x)):
                out.append((n.start_byte, b.line(n), short(b.t(n).split("\n")[0]), n.end_byte))
                if (box := self._held_by(n)) is not None:
                    self.boxes[n.start_byte] = box
                    self._weak(n.start_byte, box, n, True)
            if n.end_byte - n.start_byte > 20:
                stack.extend(n.named_children)
        return out

    @staticmethod
    def _held_by(n):
        """잠그는 문장이 붙드는 것의 마디: with locks[key]: · synchronized (x) { … } · lock (x) { … }"""
        x = next((k for k in n.named_children if k.type not in _WRAP and "comment" not in k.type), None)
        while x is not None and x.type in ("with_clause", "with_item", "parenthesized_expression", "as_pattern") and x.named_children:
            x = x.named_children[0]
        return x

    def _weak(self, at: int, box, node, ends: bool) -> None:
        """잠근 것처럼 보이지만 막지 못하면 그 까닭을 적어 둔다 → (까닭, 틈만 남는가)"""
        if why := self._hollow(box, node) if box is not None else "":
            self.leaks[at] = why, False
        elif any(w in low_of(str(a.get("name"))) for a in [*(self.fn.get("annotations") or []), *(self.cls.get("annotations") or [])] for w in ("transactional", "atomic")) and (ends or any(head_of(c.name) in ("unlock", "release") for c in self.b.calls)):
            self.leaks[at] = "트랜잭션이 함수 밖에서 열리고 닫힌다: 잠금이 커밋보다 먼저 풀려, 그 틈에 들어온 요청은 바뀌기 전의 값을 읽는다", True

    def _home(self, n):
        """이 자리를 담은 가장 안쪽 함수"""
        while n is not None and n.id != self.b.node.id and n.type not in _FUNCS:
            n = n.parent
        return n.id if n is not None else 0

    def _hollow(self, x, node) -> str:
        """나란히 온 요청이 함께 쓰지 않는 물건에 건 잠금인가: 요청마다 새로 만든 것 · 복사한 것"""
        b, x = self.b, peel(x)
        if x is None or b.fam in ("php", "ruby"):
            return ""
        s, new = plain(b.t(x)), "잠그는 물건이 요청마다 새로 만들어진다: 나란히 온 요청은 저마다 다른 것을 잠근다"
        if self._bare(x):                                    # synchronized (new Object()) · with threading.Lock():
            return new
        head, _, last = s.rpartition(".")
        field = last if head in ("this", self.fn.get("recv_var") or "this") or not head and last in self.fields and last not in self.args and last not in self.defs else ""
        if b.fam == "go" and not head and s in (self.fn.get("local_types") or {}) and s not in self.args and low_of(self.types.get(s, "")).rsplit(".", 1)[-1] in _BARE_LOCKS:          # var mu sync.Mutex
            return new if self._home(node) == b.node.id else ""
        if s.isidentifier() and s not in ("this", "self") and not field:
            p = next((p for p, k in reversed(self.defs.get(s, ())) if k == "" and p.node.end_byte <= node.start_byte), None)
            if p is not None and p.val is not None:
                return new if self._bare(peel(p.val)) and self._home(p.node) == self._home(node) else ""
            t = low_of(self.types.get(s, "")).rsplit(".", 1)[-1]
            if node.type not in ("synchronized_statement", "lock_statement") and not (b.fam == "java" and node.type in _CALL and low_of(b.by[node.id].name if node.id in b.by else "") == "synchronized"):
                return ""
            l = self.load(s, node.start_byte)
            if l is not None and l.how == "row" and not l.loose or s in self.args and t in _BOXED:          # synchronized (order) · synchronized (userId): 읽어 온 줄과 상자에 담은 값은 요청마다 다른 객체다
                return new
            return ""
        c = b.by.get(x.id)
        if c is not None and node.type in ("synchronized_statement", "lock_statement") and (low_of(c.name) in ("tostring", "valueof", "concat", "format") and c.recv or low_of(c.name).startswith("get") and not c.args and (l := self.of(x)) is not None and not l.loose) or x.type in _SUM and node.type in ("synchronized_statement", "lock_statement") and '"' in b.t(x):          # synchronized ("order" + id) · synchronized (user.getId())
            return new
        said = self._declared(field) if field else ""
        if not said:
            return ""
        if b.fam == "go":
            mine = b.t(b.node).partition("{")[0]
            if said and "*" not in said and mine.startswith("func (") and "*" not in mine[6:].partition(")")[0]:          # func (s Service) … 와 mu sync.Mutex
                return "값으로 받은 리시버라 부를 때마다 잠금까지 복사된다: 저마다 자기 것을 잠근다"
        elif b.fam == "csharp" and said and "static" not in said.split() and self.R.fleeting(self.fn["repo"], self.cls):
            return "요청마다 새로 만드는 객체의 칸에 둔 잠금이다 (static 이 아니다): 나란히 온 요청은 저마다 다른 것을 잠근다"
        return ""

    def _bare(self, x) -> bool:
        """그 자리에서 새로 만드는, 프로세스 안에서만 통하는 잠금인가. 열쇠를 받는 것(redis.lock(key))은 아니다"""
        if x is None:
            return False
        c = self.b.by.get(x.id)
        if c is not None:
            return low_of(c.name) in _BARE_LOCKS and (c.recv in ("new", "", "threading", "asyncio", "multiprocessing", "anyio")) and all(a.strip().isdigit() or a.strip().lower() in ("true", "false") for a in c.args) or c.name == "new" and "sync." in " ".join(c.args)
        s = self.b.t(x).strip().lstrip("&")
        return x.type in _NEWBORN | {"unary_expression"} and s.split("{")[0].split("(")[0].removeprefix("new ").strip().rsplit(".", 1)[-1].lower() in _BARE_LOCKS and s.rstrip()[-2:] in ("{}", "()")

    def _declared(self, name: str) -> str:
        """클래스에 그 칸을 적은 줄: private static readonly SemaphoreSlim _mutex = new(1, 1);"""
        c = self.cls
        for l in self.L.src.lines(self.fn["repo"], c.get("file") or self.fn["file"])[(c.get("line") or 1) - 1:c.get("end_line") or 0]:
            ts = [t for t in _split(l) if t[:1].isalpha() or t[:1] == "_"]
            if name in ts and ts and ts[0] not in ("func", "return") and any(low_of(t) in _BARE_LOCKS for t in ts if t != name):
                return " ".join(ts) + (" *" if "*" in l else "")
        return ""

    def _arm(self, n) -> int:
        """이 줄이 switch 의 한 갈래에 있으면 그 갈래의 끝: 다른 갈래까지 잠그지는 않는다. 아니면 0"""
        while n.parent is not None and n.id != self.b.node.id:
            n = n.parent
            if n.type in _CASE:
                return n.end_byte
        return 0

    @staticmethod
    def _starts(n) -> int:
        """이 부르기를 담은 식의 시작: (await session.execute(select(X).with_for_update())).scalar_one() 은 읽으면서 잠근다"""
        while n.parent is not None and n.parent.type in _HOLDS:
            n = n.parent
        return n.start_byte

    # ------------------------------------------------------------------ 어느 줄을 잠갔는가
    def keyed(self, at: int) -> tuple:
        """그 자리에서 시작하는 식이 고르는 줄 → (무엇의 기록인가, 찾는 값들의 글)"""
        if at not in self.picks:
            self.picks[at] = frozenset(), set()
            b = self.b
            if (box := self.boxes.get(at)) is not None:      # with locks[address]: · synchronized (lockOf(id)): 이름에 건 잠금이다
                p = next((p for p, k in reversed(self.defs.get(b.t(box).lstrip("$"), ())) if k == "" and p.val is not None and p.node.end_byte <= at), None) if box.type in _NAME else None
                box = peel(p.val) if p is not None else box
                self.picks[at] = frozenset(("§",)), self._values(box.named_children[-1], 1) if box.type in _INDEX and box.named_child_count > 1 else self._values(box) if box.type in _CALL else set()
                return self.picks[at]
            one_ = next((c for c in b.calls if c.node.start_byte == at or c.node.start_byte > at and self._starts(c.node) == at), None)          # const w = await m.findOne(…): 읽은 자리는 await 뒤다
            if one_ is not None:
                here = [c for c in b.calls if self._starts(c.node) == self._starts(one_.node)]
                top = max(here, key=lambda c: c.node.end_byte)
                for x in (plain(top.recv), *(plain(a) for a in top.args[:1])) if self._locks_name(top) or low_of(top.name) in _AGAIN else ():          # order.with_lock do … · em.lock(order, …): 들고 있던 줄을 잠근다
                    if (l := self.load(x, top.node.start_byte - 1)) is not None and l.how == "row" and l.at < top.node.start_byte:
                        self.picks[at] = self.keyed(l.at)[0] or l.who, self.keyed(l.at)[1]
                        return self.picks[at]
                ats = {c.node.start_byte for c in here}
                who = frozenset().union(*(l.who for c in here if (l := self.reads(c)) is not None), *(l.who for ls in self.rows.values() for _p, l in ls if l is not None and l.at in ats))
                vals = self._values(top.node)
                if not vals and top.recv and (ran := [x for x in b.calls if x.node.end_byte <= top.node.start_byte and plain(x.recv) == plain(top.recv) and low_of(x.name) in ("execute", "query", "exec")]):          # cur.execute("… WHERE id = %s", (uid,)); cur.fetchone()
                    vals = self._values(ran[-1].node)
                if not who and any(self._locks_name(c) for c in here):
                    who = frozenset(("§",))                  # 기록이 아니라 이름에 건 잠금
                self.picks[at] = who, vals
        return self.picks[at]

    @staticmethod
    def _locks_name(c) -> bool:
        return low_of(c.name).rstrip("!") in _LOCK_CALL | _LOCK_RUN or "lock" in words_of(c.name)

    def _values(self, n, deep: int = 0, own: frozenset = frozenset()) -> set:
        """찾는 데 쓴 값들의 글: get(id=request.POST["order"], user=request.user) → {request.POST["order"], request.user}"""
        b, out = self.b, set()

        def add(x) -> None:
            s = plain(b.t(x))
            head = s.split(".")[0].split("[")[0].split("(")[0]
            if not s or len(s) > 90 or head in own or s in _PLUMB or head[:1].isupper() and head not in ("Auth",) or literal(s):
                return
            if s.isidentifier() and deep < 3 and self.load(s, x.start_byte) is None:
                p, k = next(((p, k) for p, k in reversed(self.defs.get(s, ())) if p.node.end_byte <= x.start_byte), (None, ""))
                if p is not None and k != "" and isinstance(k, str) and len(p.value) < 60:
                    out.add(plain(p.value) + "." + k)
                    return
                if p is not None and k == "" and p.val is not None and p.val.end_byte - p.val.start_byte < 120 and (more := self._values(p.val, deep + 1, own) if p.val.type in _CALL or peel(p.val).type in _CALL else {plain(b.t(peel(p.val)))}):
                    out.update(more)
                    return
            out.add(s)

        def walk(x, arg: bool, own_: frozenset) -> None:
            nonlocal own
            x = peel(x)
            if x is None:
                return
            own = own | own_
            c = b.by.get(x.id)
            if c is not None:
                if arg and all(a.type in _STRING for a in map(peel, c.nodes) if a is not None):          # me.getName() · Auth::id() · c.Param("id")
                    return add(x)
                if (r := self.recv(x)) is not None:
                    walk(r, False, own_)
                for a in c.nodes:
                    if b.t(a)[:1] == "&":                    # db.First(&order, …): 담을 곳이다
                        continue
                    if a.type in _LAMBDA | {"annotated_lambda"} and (self._locks_name(c) or low_of(c.name) == "block" or a.end_byte - a.start_byte > 200):          # 잠근 동안 할 일이지 열쇠가 아니다
                        continue
                    walk(a, True, own_)
            elif x.type in _PAIR:
                k = x.child_by_field_name("key") or x.child_by_field_name("name") or (x.named_children[0] if x.named_child_count > 1 else None)
                if k is None or low_of(b.t(k).strip("\"'`:[] ")) not in _NOT_KEYS:
                    walk(x.child_by_field_name("value") or x.named_children[-1], True, own_)
            elif x.type in _LAMBDA:
                names = frozenset(w for ws in each.taken(x, b.src, b.fam) for w in ws)
                for k in x.named_children[-1:]:
                    walk(k, True, own_ | names)
            elif x.type in _MEMBER or x.type in _INDEX or x.type in _NAME:
                if arg:
                    add(x)
                elif x.named_children:
                    walk(x.named_children[0], False, own_)
            else:
                for k in x.named_children:
                    walk(k, arg, own_)

        walk(n, deep > 0, own)
        return out

    def elsewhere(self, at: int, ck_at: int) -> str:
        """at 에서 건 잠금이 ck_at 에서 읽은 값을 지키지 못하는가: other 보낸 쪽이 다른 줄을 골라 비켜 갈 수 있다 · half 한 사람의 요청만 막는다 · 빈 글 지킨다(모르면 지킨다고 본다)"""
        (who, keys), (whom, vals) = self.keyed(at), self.keyed(ck_at)
        if not who or not whom or who & whom or not keys or not vals:
            return ""
        more = set(vals)
        for v in vals:
            root, _, col = v.partition(".")
            l = self.load(root, ck_at)
            if l is None or l.how != "row" or l.loose:
                continue
            if l.who & who:
                if not terms(col) & _WHOSE:
                    return ""                                # 잠근 줄의 번호로 찾은 것이다: { orderId: order.id }
            else:
                more |= self.keyed(l.at)[1]
        odd = keys - more
        if not odd:
            return ""
        return "half" if all(terms(k) & (_WHOSE | {"auth", "session", "uid"}) for k in odd) else "other"

    def _call_of(self, n, near: bool = False):
        """이 설정을 받는 부르기: prisma.$transaction(f, {isolationLevel: …}) 은 f 를 감싼다"""
        at, best = n.parent, n
        while at is not None and at.type not in _WRAP:
            if at.id in self.b.by:
                best = at
                if near:
                    break
            at = at.parent
        return best

    # ------------------------------------------------------------------ 바꾸는 일
    def sign(self, v, on: set, deep: int = 0) -> int:
        """그 값에 더한 것인가(1) 뺀 것인가(-1). 셈이 아니면 0"""
        v, b = peel(v), self.b
        if v is None:
            return 0
        s = b.t(v)
        if v.type in _SUM:
            x, op, y = b.two(v)
            if op in ("+", "-") and x is not None:
                for one_ in (x, y) if op == "+" else (x,):
                    got = self.of(one_)
                    if terms(b.t(one_)) & on or got is not None and got.on & on:
                        return 1 if op == "+" else -1
                    if (k := self.sign(one_, on, deep + 1)) and deep < 3:
                        return k
            return 0
        if v.id in b.by:
            c = b.by[v.id]
            low = low_of(c.name)
            if low in ("subtract", "minus", "sub", "bcsub") and terms(c.recv + " " + " ".join(c.args[:1])) & on:
                return -1
            if low in ("add", "plus", "bcadd", "sum") and terms(c.recv + " " + " ".join(c.args[:1])) & on:
                return 1
            if low in ("raw", "literal", "expr", "text", "expression", "sql", "f") and (c.args or s.endswith("`")):          # sql`${wallets.balance} - ${amount}`
                a = (s.partition("`")[2] if s.endswith("`") and "(" not in s[:len(c.name) + 1] else c.args[0]).strip("\"'`").replace("${", "").replace("}", "")
                return next((k for w in _split(a)[:8] if words_of(w) & on and (k := way(w, a))), 0)
            if low in ("increment", "decrement") and c.args:          # firestore.FieldValue.increment(100) · increment(-1)
                return -1 if low == "decrement" or c.args[0].strip().startswith("-") else 1
            if low in _SAME_ROW | {"max", "min", "round", "floor", "math", "int", "tofixed", "number", "parseint", "intval", "decimal", "bigdecimal", "tostring", "strval", "str"}:
                return next((k for a in c.nodes if (k := self.sign(a, on, deep + 1))), 0) if deep < 4 else 0
            return 0
        if v.type in _TEXTS or v.type in _LAMBDA:            # sql`${coupons.used} + 1` · () => "used + 1"
            low = s.replace("${", "").replace("}", "")
            return 1 if "+" in low and terms(low.partition("+")[0]) & on else -1 if " - " in low and terms(low.partition(" - ")[0]) & on else 0
        name = s.strip().lstrip("$")
        if name.isidentifier() and deep < 3:
            for p, _k in reversed(self.defs.get(name, ())):
                if p.node.start_byte < v.start_byte:
                    code = b.t(p.node)
                    head = code[:max(0, len(code) - len(p.value))].rstrip()
                    if head.endswith(("+=", "-=")) and words_of(name) & on:          # balance -= amount; repo.save(id, balance)
                        return 1 if head.endswith("+=") else -1
                    return self.sign(p.val, on, deep + 1)
        return 0

    @staticmethod
    def what(on: set, who: set, sign: int) -> str:
        """그 칸을 그만큼 바꾸는 것이 무슨 일인가"""
        if on & USED and on & {"left", "remaining", "remain", "remains", "available", "rest"}:          # uses_left
            return "take" if sign < 0 else ""
        if on & USED or on & {"count", "cnt"} and {one(w) for w in who} & (ONCE_WORDS | {"event", "promotion", "promo", "course", "class"}):
            return "use" if sign > 0 else ""
        if on & MONEY or on & _AMOUNT and who & _PURSE:      # wallet.available · asset.quantity
            return "take" if sign < 0 else "give"
        if on & SPARE:
            return "" if sign > 0 or on & {"quantity", "qty"} and who & {"cart", "basket", "cartitem", "orderitem", "line"} else "take"
        return ""

    def _kind(self, on: set, who: set, sign: int, value: str) -> str:
        """칸 하나에 넣는 것이 무슨 일인가"""
        if sign:
            return self.what(on, who, sign) or self._drawn(on, sign)
        v = value.strip().lower().strip("()\"'")
        return "mark" if (on & (SPENT | STATE) or full_of(on) in self.asked()[0]) and v not in ("false", "0", "null", "none", "nil", "undefined", "", "n") else ""

    def _drawn(self, on: set, sign: int) -> str:
        """이름은 모르지만 크기를 확인한 칸에서 빼면 쓰는 것이고, 정한 수와 견준 칸에 더하면 쓴 만큼 올리는 것이다"""
        col = full_of(on)
        if not col or on & (MONEY | SPARE | USED | {"quantity", "qty"}):
            return ""
        return "take" if sign < 0 and col in self.asked()[1] else "use" if sign > 0 and col in self.asked()[2] else ""

    def where(self, c, calls: list) -> str:
        """바꿀 줄을 고르는 조건의 글: 이어 부른 where · filter 의 인자, where 칸, 첫 인자(Mongo)"""
        b, out = self.b, []
        for x in calls:
            if low_of(x.name).rstrip("!") in _ASKS or low_of(x.name).startswith("where"):
                out += x.args
        low = low_of(c.name).rstrip("!")
        up, deep = c.node.parent, 0
        while up is not None and deep < 24 and up.type not in _WRAP:          # update(Coupon).where(…).values(…): 뒤에 이어 부른 것도 본다
            if up.id in b.by and up.id != c.node.id:
                k = low_of(b.by[up.id].name)
                if k in _ASKS:
                    out += b.by[up.id].args
                elif k.startswith("executeupdate"):          # Where(w => …).ExecuteUpdateAsync(s => s.SetProperty(…))
                    out.append(self.where(b.by[up.id], self.chain(b.by[up.id])[1]))
            up, deep = up.parent, deep + 1
        for i, x in enumerate(c.nodes[:3]):
            if i == 0 and len(c.nodes) > 1 and (low in _TWO_BOXES or low in ("update", "updateasync") and c.args[0].lstrip()[:1] in "{[" and c.args[1].lstrip()[:1] in "{[" and not low_of(c.args[1].lstrip("{[ \n")).startswith(_OPTIONS)):
                out.append(c.args[i])
                continue
            for p in b.puts:
                if p.pair and low_of(p.to) in _ASK_KEYS and _in(p.node, x):
                    out.append(p.value)
        return " ".join(out)

    def _path(self, n) -> tuple:
        """이 묶음의 칸 → (바깥 칸 이름들, 그 묶음을 받는 부르기, 몇째 인자)"""
        b, keys, x = self.b, [], n.parent
        for _ in range(16):
            if x is None or x.type in _WRAP:
                return keys, None, 0
            if x.type in _PAIR:
                k = x.child_by_field_name("key") or x.child_by_field_name("name") or (x.named_children[0] if x.named_children else None)
                keys.append(b.t(k).strip("\"'`:[] ") if k is not None else "")
            elif x.id in b.by:
                c = b.by[x.id]
                return keys, c, next((i for i, a in enumerate(c.nodes) if _in(n, a)), 0)
            elif x.type in _LAMBDA:
                return keys, None, 0
            x = x.parent
        return keys, None, 0

    def _tie(self, where: str, on: set) -> bool:
        """바꾸는 문장의 조건이 바뀌는 칸을 함께 보는가"""
        return bool(terms(where) & (on - {"count", "at", "is", "cnt"}) or terms(where) & {"version", "lockversion", "rowversion"})

    def _acts(self) -> list:
        out = self._in_memory()
        for c in self.b.calls:
            if c.recv == "new" or not c.name:
                continue
            got = self._sql_act(c)
            if got is None:
                got = self._step_act(c)
            if got is None:
                got = self._pair_of_args(c) + self._new_act(c)
                if not got and self.deep < 3:
                    got = self._through(c)
                got = got or self._paid_out(c)
            out += got
        return sorted(out + self._boxed() + self._shelved() + self._tabled(), key=lambda a: (a.node.start_byte, a.kind))

    def _table_of(self, n):
        """이 넣기가 표를 고치는 묶음 안에 있으면 그 부르기 (Kotlin Exposed): Wallets.update({ 조건 }) { it[balance] = … }"""
        if self.fn["lang"] != "kotlin":
            return None
        while n is not None and n.type not in _LAMBDA and n.type not in _WRAP or n is not None and n.type in _BINARY:
            n = n.parent
        while n is not None and n.type in _LAMBDA | {"annotated_lambda"}:
            n = n.parent
        c = self.b.by.get(n.id) if n is not None else None
        c = self.b.by.get(n.named_children[0].id) if c is not None and not c.name else c          # update({ … }) { … }: 앞의 묶음까지가 부르기 하나다
        return c if c is not None and low_of(c.name) in ("update", "insert", "insertignore", "insertandgetid", "upsert", "updatereturning", "insertreturning") and c.recv[:1].isupper() else None

    def _tabled(self) -> list:
        out = []
        for p in self.b.puts:
            c = None if p.pair or not p.to.rstrip().endswith("]") else self._table_of(p.node)
            if c is None or not low_of(c.name).startswith("up"):
                continue
            on, who = words_of(ref(p.to)[1]), frozenset(record(c.recv))
            if not on & (USED | MONEY | SPARE | SPENT | STATE | {"amount", "count", "cnt", "value"}) and not self.told(on):
                continue
            v = peel(p.val)
            left = self.b.two(v)[0] if v is not None and v.type in _SUM else None
            step = left is not None and left.type not in _INDEX          # balance - amount 는 DB 가 셈하고, w[balance] - amount 는 읽은 값에서 셈한 것이다
            if kind := self._kind(on, who, sign := self.sign(p.val, on), p.value):
                asked = " ".join(self.b.t(x) for x in c.nodes[:1] if not _in(p.node, x))
                out.append(Act(c.node, c.line, kind, frozenset(on), who, "", short(self.b.t(c.node)), self._tie(asked, on), step=step, dbside=step, read=self._read_of(p.val, on) if sign and not step else None, much=self.much(p.val) if step else frozenset()))
        return out

    def _shelved(self) -> list:
        """메모리의 묶음에 적는다: claimed[address] = true"""
        out = []
        for p in self.b.puts:
            to = p.to.strip()
            i = to.rfind("[")
            if p.pair or not to.endswith("]") or i <= 0 or not self._shelf(to[:i]) or p.value.strip().lower() in ("false", "null", "none", "nil", "undefined", "0"):
                continue
            if who := self._mark(to[:i], key := self._named(to[i + 1:-1].strip(), p.node.start_byte)):
                out.append(Act(p.node, p.line, "once", frozenset(("flag", "memory")), who, "", short(self.b.t(p.node)), keys=frozenset(cols_of(key)), loose=True))
        return out

    def _in_memory(self) -> list:
        """들고 있는 객체의 칸을 바꾼다: coupon.used += 1 · setUsed(true) · c.used++"""
        b, out = self.b, []

        def put(left, to: str, sign: int, node, line: int, value: str, step: bool = True, val=None) -> None:
            obj, at = ref(to)
            if not sign and _tail(value) == low_of(at) and not words_of(at) & STATE:
                return                                       # payment.applied = data['applied']: 받은 칸을 옮겨 적는다
            if not at or not obj and (self.fields.get(at) is None or at in self.args or at in self.defs and self.defs[at][0][0].node.start_byte < node.start_byte and self.b.fam != "java"):
                return
            obj = "this" if not obj or obj == self.fn.get("recv_var") else obj
            on = words_of(at)
            if not on & (USED | MONEY | SPARE | SPENT | STATE | {"amount", "count", "cnt", "value"}) and not self.told(on):
                return
            left = peel(left) if not isinstance(left, _Recv) else left
            base = left.named_children[0] if left is not None and left.named_children and (left.type in _MEMBER or left.type in _INDEX or left.type in _CALL) else None
            got = self.of(base) if base is not None else None
            who = whose(obj.split(".")[-1]) | (set(got.who) if got is not None else set()) | (whose(self.cls.get("name") or "") if obj == "this" else set())
            if kind := self._kind(on, who, sign, value):
                root = obj.split(".")[0]
                saved = obj in self.kept or root in self.kept and root != "this" or "this" in self.kept and root == "this" or self.flush and got is not None and not (got.loose and root in self.args and root not in _PEOPLE)
                if saved or root == "this" or root in self.args or got is not None:
                    out.append(Act(node, line, kind, frozenset(on), frozenset(who), obj, short(b.t(node)), saved=saved, step=step, read=got if got is not None and not got.loose else None, much=self.much(*([val] if step else self._added(val, on)))))

        for p in b.puts:
            if p.pair or p.to.rstrip().endswith("]") and self._table_of(p.node) is not None:
                continue
            f = p.node.child_by_field_name
            setter = p.node.type in _CALL
            left = f("left") or f("name") or (p.node.named_children[0] if p.node.named_children else None)
            if setter:                                       # c.setUsed(true) → 받는 쪽이 c 다
                left = p.node
            code, at = b.t(p.node), ref(p.to)[1]
            head = code[:max(0, len(code) - len(p.value))].rstrip()
            sign = 1 if head.endswith("+=") else -1 if head.endswith("-=") else self.sign(p.val, words_of(at)) if at else 0
            put(left if not setter else _Recv(self.recv(p.node)), p.to, sign, p.node, p.line, p.value, head.endswith(("+=", "-=")), p.val)
        for n, plus in b.steps:                              # c.used++ · --$c->stock
            put(n.named_children[0] if n.named_children else None, b.t(n).strip("+-; "), plus, n, b.line(n), "1")
        return out

    def _sql_act(self, c) -> list | None:
        """SQL 한 문장을 보내는 부르기. 아니면 None"""
        sql, low = self.sql(c), low_of(c.name)
        if not sql and low == "updateall" and c.args and (part := c.args[0].strip("[ ").split('",')[0].split("',")[0].strip("\"'")) and " = " in part:          # update_all(["balance = balance - ?", amount])
            sql = [f"update {' '.join(sorted(self.kin(self.chain(c)[0][1:])))[:60].split(' ')[0] or 'x'} set {part}"]
        if not sql:
            return None
        if low in ("prepare", "preparestatement", "createcommand", "preparecontext", "createnativequery", "createquery", "createsqlquery") and (self._runs_later(c) or self._handed_on(c)):
            return []                                        # 준비만 한 문장은 실행하는 자리에서 본다
        if low.startswith(("fetch", "rowcount", "num", "bind", "close", "next", "get", "affected", "lastinsert", "setstring", "setint", "setlong", "setparameter", "setobject", "error")) and not self._direct(c) and not any(st for _d, st in self.dst(c)):
            return []
        got = next((d for s in sql if (d := dml(s)) is not None), None)
        if got is None:
            return []
        verb, table, sets, where, said = got
        who, node, out = record(table.rpartition("}")[2] or table), c.node, []
        if verb == "insert":
            keys = cols_of(" ".join(x for x, _v in sets))
            more = next((said.partition(w)[2] for w in (" on duplicate key update ", " do update set ") if w in said), "")
            for col, v in (dml(f"update {table} set {more}") or ("", "", (), "", ""))[2] if more else ():          # 있으면 더한다: 새로 적는 일이 아니라 주는 일이다
                on = words_of(col)
                if (sign := way(col, v.replace(table.lower() + ".", "").replace("t.", ""))) and (kind := self._kind(on, who, sign, v)):
                    out.append(Act(node, c.line, kind, frozenset(on), frozenset(who | exact(table)), "", short(self.b.t(node)), step=True, dbside=True, much=self.much(*c.nodes[1:])))
            if out:
                return out
            tied = any(x in said for x in ("on conflict", "on duplicate", "insert ignore", "not exists", "merge into"))
            return [Act(node, c.line, "once", frozenset(), frozenset(who | exact(table)), "", short(self.b.t(node)), tied, frozenset(keys), not keys)]
        every = set().union(*(words_of(col) for col, _v in sets)) if sets else set()
        for col, v in sets:
            on, sign, step, read = words_of(col), way(col, v), True, None
            if sign and (mark := next((t for t in v.split() if t in ("?", "%s") or t[:1] in ":@$" and len(t) > 1), "")) and self.below(self._bound(c, sql[0], mark)):
                sign = -sign                                 # SET point = point + ? 에 -price 를 넣는다
            if not on & (USED | MONEY | SPARE | SPENT | STATE | {"amount", "count", "cnt", "value"}) and not self.told(on):
                continue
            x = None if sign else self._bound(c, sql[0], v)
            if x is not None:
                sign, step = self.sign(x, on), False
                read = self._read_of(x, on) if sign else None
                if not sign and self.deep and peel(x) is not None and self.b.t(peel(x)).lstrip("$").split(".")[0] in self.args:          # 받은 값을 그대로 넣는다: 셈은 부르는 쪽이 했다
                    out.append(Act(node, c.line, "set", frozenset(on), frozenset(who), self.b.t(peel(x)).lstrip("$"), short(self.b.t(node)), self._tie(where, every), loose=True))
                    continue
            if kind := self._kind(on, who, sign, v if x is None else self.b.t(x)):
                out.append(Act(node, c.line, kind, frozenset(on), frozenset(who), "", short(self.b.t(node)), self._tie(where, every), step=step, dbside=bool(sign) and step, read=read, much=self.much(*c.nodes[1:]) if step else frozenset()))
        return out

    def _read_of(self, v, on: set) -> Load | None:
        """셈한 새 값(balance - x)에 쓴 값을 읽은 자리"""
        return next((l for l in self.mentions(v) if not l.loose and (l.on & on or len(l.cols) == 1)), None)

    def _stepped(self, v) -> bool:
        """DB 에 셈을 시키는 값인가: raw("used + 1") · F("used") + 1 · sql`…` · increment(1)"""
        v = peel(v)
        if v is None:
            return False
        if v.type in _SUM:
            return self._stepped(self.b.two(v)[0])
        return v.type in _TEXTS or v.type in _LAMBDA or v.id in self.b.by and low_of(self.b.by[v.id].name) in ("raw", "literal", "expr", "text", "expression", "sql", "f", "increment", "decrement") or v.type in _MEMBER and v.named_children[0].id not in self.b.by and self.b.t(v.named_children[0])[:1].isupper()

    def _runs_later(self, c) -> bool:
        """준비한 문장을 이름에 담아 두고 뒤에서 실행하는가"""
        name = next((n for n, ps in self.defs.items() for p, _k in ps if _in(c.node, p.node)), "")
        return bool(name) and any(plain(x.recv) == name and low_of(x.name).startswith(("execute", "exec", "run", "query")) for x in self.b.calls)

    def _handed_on(self, c) -> bool:
        """준비한 문장을 바로 다른 부르기에 넘기는가: $wpdb->query($wpdb->prepare(…))"""
        at = c.node.parent
        while at is not None and at.type not in _WRAP and at.id not in self.b.by:
            at = at.parent
        return at is not None and at.id in self.b.by and any(_in(c.node, x) for x in self.b.by[at.id].nodes) and bool(self.sql(self.b.by[at.id]))

    def _bound(self, c, sql: str, v: str):
        """SQL 의 자리표에 들어가는 값의 마디: ? · %s · $1 · :name · @name · #{name} · 글에 끼워 넣은 $new"""
        v = v.strip().strip("'")
        if v[:1] == "$" and v[1:].isidentifier() and v[1:] in self.defs or v[:1] == "{" and v.strip("{$}").isidentifier() or v[:2] in ("${", "{$"):
            name = v.strip("{$}")
            return next((p.val for p, _k in reversed(self.defs.get(name, ())) if p.node.start_byte < c.node.start_byte), None)
        rest = [x for x, s in zip(c.nodes, c.args) if not self._sql_in(x, s)]
        vals = []
        for x in rest:
            vals += list(x.named_children) if x.type in ("array", "list", "tuple", "array_creation_expression", "expression_list") else [x]
        vals = [x.named_children[-1] if x.type == "array_element_initializer" and x.named_children else x for x in vals]
        if v in ("?", "%s", "%d") or v[:1] == "$" and v[1:].isdigit():
            flat, mark = _flat(sql), "?" if v == "?" else "%"
            i = int(v[1:]) - 1 if v[1:].isdigit() else flat.count(mark, 0, max(0, flat.find("=", flat.lower().find(" set ")) if flat.count("=") == 1 else self._spot(flat, v)))
            return vals[i] if 0 <= i < len(vals) else None
        name = v.strip(":@#{}").split(",")[0].split(".")[-1]
        if v[:1] in ":@#" and name.isidentifier():
            for p in self.b.puts:
                if p.pair and p.to.lstrip(":@") == name and any(_in(p.node, x) for x in c.nodes):
                    return p.val
            for ds, _st in self.dst(c):                      # 매퍼: #{balance} 는 받은 이름이거나 받은 객체의 칸이다
                for d in ds[:1]:
                    ps = [str(p).split(":")[0].split("=")[0].strip().split(" ")[-1] for p in self.g.funcs[d].get("params") or []]
                    if name in ps and ps.index(name) < len(c.nodes):
                        return c.nodes[ps.index(name)]
            for x in c.args[:2]:
                box = plain(x)
                for p in reversed(self.b.puts):
                    if not p.pair and p.node.start_byte < c.node.start_byte and ref(p.to) == (box, name):
                        return p.val
        return None

    @staticmethod
    def _spot(flat: str, v: str) -> int:
        return flat.lower().find(" set ") + 5

    def _step_act(self, c) -> list | None:
        """increment('used') · increment({used: 1}) · decrement('stock', qty). 아니면 None"""
        w = words_of(c.name)
        if not w & (_MORE | _LESS) or not w <= _MORE | _LESS | _STEP_TAIL:
            return None
        names, calls = self.chain(c)
        if names[-1].rsplit(".", 1)[-1].lower() in ("fieldvalue", "increment") or "FieldValue" in c.recv:
            return []
        r = self.recv(c.node)
        got = self.of(r) if r is not None else None
        who = self.kin(names[1:]) | (set(got.who) if got is not None else set()) | self.entity(calls)
        key = self._flag(c, low_of(c.name), _FLAG_PUT | _LESS)          # redis.decr(`stock:${id}`)
        who |= self._key(key) if key is not None else set()
        sign, where = -1 if w & _LESS else 1, self.where(c, calls)
        cols = [s.strip("\"'`: ") for x, s in zip(c.nodes[:3], c.args) if x.type in _STRING or x.type in ("simple_symbol", "string", "template_string", "encapsed_string")][:1]
        pairs = [p for p in self.b.puts if p.pair and any(_in(p.node, x) for x in c.nodes[:1]) and low_of(p.to) not in _ASK_KEYS]
        cols += [p.to for p in pairs]
        if not cols and c.args and c.args[0].startswith(":"):
            cols = [c.args[0].strip(": ")]
        out = []
        for col in cols:
            on = words_of(col)
            neg = any(a.strip().startswith("-") for a in c.args[1:2])
            if kind := self.what(on, who, -sign if neg else sign) or self._drawn(on, -sign if neg else sign):
                out.append(Act(c.node, c.line, kind, frozenset(on), frozenset(who), "", short(self.b.t(c.node)), self._tie(where, on), step=True, dbside=True, much=self.much(*c.nodes[1:], *(p.val for p in pairs))))
        if key is not None and sign > 0 and not cols and len(c.args) > 1 and any(w[:1] == "§" for w in who):          # redis.incrby(key, minutes): 표시가 아니라 쓴 만큼 올리는 것이다
            act = Act(c.node, c.line, "use", frozenset(("usage",)), frozenset(who), "", short(self.b.t(c.node)), step=True, much=self.much(*c.nodes[1:]))
            return None if self.R.looked(self, act) else [act]
        return out if out or cols and key is None else None

    def _pair_of_args(self, c) -> list:
        """update("used", k.Used+1) · SetProperty(w => w.Balance, w => w.Balance - x)"""
        low = low_of(c.name).rstrip("!")
        meta = self._meta(c, low, ("update", "set", "add"))
        if low not in _SETS and meta < 0 or len(c.args) < 2:
            return []
        for i in range(min(3, len(c.args) - 1)):
            x = c.nodes[i]
            lam = x.type in _LAMBDA and len(c.args[i]) < 60
            if x.type not in _STRING and x.type not in ("simple_symbol", "string") and not lam:
                continue
            col = ref(c.args[i].rpartition("=>")[2].strip())[1] if lam else c.args[i].strip("\"'`: ")
            on = words_of(col)
            if not on & (USED | MONEY | SPARE | SPENT | STATE) and not self.told(on):
                continue
            names, calls = self.chain(c)
            if words_of(names[-1]) & {"redis", "cache", "localstorage", "session", "cookies"}:
                return []
            who = self.kin(names[1:]) | self.entity(calls) | (whose(c.name) if meta >= 0 else set())
            v = c.nodes[i + 1]
            if v.type in _LAMBDA and v.named_children:
                v = v.named_children[-1]
            if kind := self._kind(on, who, sign := self.sign(v, on), self.b.t(v)):
                step = bool(sign) and (lam or self._stepped(v))
                return [Act(c.node, c.line, kind, frozenset(on), frozenset(who), "", short(self.b.t(c.node)), self._tie(self.where(c, calls), on), step=step, dbside=step, read=self._read_of(v, on) if sign and not step else None, much=self.much(v) - {"." + low_of(col)} if step else frozenset())]
        return []

    def _boxed(self) -> list:
        """update({used: c.used + 1}) · {$inc: {used: 1}} · {stock: {decrement: 1}} · update(balance=F("balance") - x)"""
        b, out = self.b, []
        for p in b.puts:
            if not p.pair:
                continue
            own_key = low_of(p.to).lstrip("$")
            step = 1 if own_key in _MORE else -1 if own_key in _LESS else 0
            if not step and not words_of(p.to) & (USED | MONEY | SPARE | SPENT | STATE | {"amount", "count", "cnt", "value"}) and not self.told(words_of(p.to)):
                continue
            keys, c, i = self._path(p.node)
            if c is None or c.recv == "new":
                continue
            low = low_of(c.name).rstrip("!")
            if low not in _SETS or any(low_of(k) in _ASK_KEYS for k in keys) or own_key in ("where", "data", "set", "lock", "transaction") or low in _TWO_BOXES and i == 0 and len(c.args) > 1 or step and not keys:          # prisma 의 updateMany({where, data}) 는 묶음 하나로 받는다
                continue
            names, calls = self.chain(c)
            where = self.where(c, calls)
            if low in ("update", "updateasync") and i == 0 and len(c.args) > 1 and c.args[0] in where:
                continue
            col = keys[0] if step else p.to
            on, v = words_of(col), p.value.strip()
            r = self.recv(c.node)
            got = self.of(r) if r is not None else None
            who = self.kin(names[1:]) | self.entity(calls) | (set(got.who) if got is not None else set()) | (whose(self.cls.get("name") or "") if not c.recv else set())
            ups = [low_of(k).lstrip("$") for k in keys]
            if step or "inc" in ups:
                sign = (step or 1) * (-1 if v.startswith("-") else 1)
            else:
                sign = self.sign(p.val, on)
            kind = ("use" if on & (USED | SPENT) else "") if "push" in ups or "addtoset" in ups else self._kind(on, who, sign, v)
            if kind:
                near = " ".join(q.to for q in b.puts if q.pair and q.node.parent is not None and p.node.parent is not None and q.node.parent.id == p.node.parent.id)
                rel = bool(step) or "inc" in ups or bool(sign) and self._stepped(p.val)
                out.append(Act(c.node, c.line, kind, frozenset(on), frozenset(who), "", short(b.t(c.node)), self._tie(where, on | (terms(near) & (SPENT | STATE))), step=rel, dbside=rel, read=self._read_of(p.val, on) if sign and not rel else None, much=self.much(p.val) - {"." + low_of(col)} if rel else frozenset()))
        return out

    # ------------------------------------------------------------------ 새로 적기 · 돌려주기 · 부른 함수
    def _new_act(self, c) -> list:
        """새 줄을 적는 부르기. 이미 있던 줄을 저장하는 것이면 아니다"""
        b, low = self.b, low_of(c.name).rstrip("!")
        found = low in _FIND_OR_NEW
        if (key := self._flag(c, low, _FLAG_PUT)) is not None:          # redis.set(`attend:…`, "1"): NX 가 없으면 덮어쓴다 (있으면 _locks 가 잠금으로 본다)
            kept = self._shelf(c.recv)
            return [Act(c.node, c.line, "once", frozenset(("flag", "memory") if kept else ("flag",)), self._mark(c.recv, key) if kept else self._key(key), "", short(b.t(c.node)), keys=frozenset(cols_of(key)), loose=True)]
        if low not in _NEWS and not found:
            return []
        if low == "save" and b.fam == "python" and (kind := self._serial(c)):          # serializer.save(user=…)
            return [Act(c.node, c.line, "once", frozenset(), frozenset(whose(kind) | exact(kind)), "", short(b.t(c.node)), keys=frozenset(cols_of(" ".join(c.args))), loose=True)]
        a = c.args[0].strip() if c.args else ""
        name, of, said = a.lstrip("&$*"), set(), " ".join(c.args[:3])
        if not c.args:                                       # $entry->save()
            if low not in ("save", "saveasync", "saveorfail", "persist"):
                return []
            name = plain(c.recv)
        if name.isidentifier() and not found and low not in ("attach", "sync", "syncwithoutdetaching"):
            got = self._born(name, c.node.start_byte)
            if got is None:
                if name not in self.args or not c.args or not words_of(name + " " + self.types.get(name, "")) & {"entity", "vo", "dto", "entry", "request", "command"} and not self.types.get(name):
                    return []
                of, said = whose(self.types.get(name, "") + " " + name), "…"          # insert(vo): 무엇을 적는지는 부르는 쪽에 있다
            else:
                of, said = got
        elif a:
            head = kind_name(a) if "(" in a or "{" in a else a.split(".")[0].strip("[ ")
            of = whose(head) | (exact(head) if "(" in a or "{" in a else set()) if head.isidentifier() and head[:1].isupper() else set()
        names, calls = self.chain(c)
        r = self.recv(c.node)
        got = self.of(r) if r is not None else None
        who = of | self.kin(names[1:]) | self.entity(calls)
        who -= {"entry"} if who & _TRACES else set()
        rel = names[1].lstrip("$@") if len(names) > 1 else ""
        linked = low in ("push", "add", "attach", "sync", "syncwithoutdetaching")
        if linked and got is not None and got.how == "row" and not self.in_store(names) and (not got.on and c.recv.lstrip("$@").replace("_", "a").isalnum() or got.on & _NUMBER or got.on & MONEY and c.node.parent is not None and c.node.parent.type != "expression_statement"):
            return []                                        # this.balance.add(amount) 은 더하기고, purse.add(n) 은 그 클래스의 함수다
        if linked and not (self.in_store(names) or got is not None and (plain(c.recv).rsplit(".", 1)[0] in self.kept or low.startswith(("attach", "sync")) or b.fam in ("python", "java", "kotlin", "csharp"))):
            return []
        if not linked and not (self.in_store(names) or not c.args and c.recv or got is not None or low in ("insertone", "insertgetid", "insertselective")):
            return []
        keys = cols_of(said)
        open_ = "..." in said or "…" in said or "**" in said or "->all()" in said or "->validated()" in said or not keys or name.isidentifier() and said == name
        top = c.node
        while top.parent is not None and top.parent.type in _HOLDS and top.parent.type not in ("arguments", "argument_list", "argument"):
            top = top.parent                                 # insert(claims).values(…).onConflictDoNothing()
        tied = any(x in low_of(b.t(top)) for x in _IF_NEW)
        return [Act(c.node, c.line, "once", frozenset(words_of(rel) - _STORE) if linked else frozenset(), frozenset(who), "", short(b.t(c.node)), tied, frozenset(keys), open_, own=("", "", 0, "found") if found else ())]

    def _born(self, name: str, at: int) -> tuple | None:
        """이 함수가 만든 새 객체 → (무엇인가, 채운 글). 읽어 온 것이면 None"""
        if self.load(name, at) is not None:
            return None
        for p, _k in reversed([x for x in self.defs.get(name, ()) if x[0].node.start_byte < at]):
            v = peel(p.val)
            if v is None:
                return None
            t = self.b.t(v)
            c = self.b.by.get(v.id)
            if v.type in _NEWBORN or t.startswith("&") or v.type in _CALL and (c is None or low_of(c.name) in ("build", "new", "make", "create", "tobuilder", "of", "from", "getnew") or c.name[:1].isupper()):
                more = " ".join(q.to.rsplit(".", 1)[-1].rsplit(">", 1)[-1] for q in self.b.puts if not q.pair and ref(q.to)[0] == name)          # $e = new Entry; $e->user_id = …
                head = "" if v.type in ("object", "dictionary", "hash", "array_creation_expression") else kind_name(t.lstrip("&").removeprefix("new ").lstrip("("))
                rel = t.split("(")[0].rsplit(".", 2)[-2] if c is not None and low_of(c.name) == "new" and t.split("(")[0].count(".") > 1 and not head[:1].isupper() else ""          # @survey.responses.new(…)
                return whose(head + " " + rel + " " + name) | (exact(head) if head[:1].isupper() else set()), t + " " + more
            return None
        return None

    def _serial(self, c) -> str:
        """DRF 의 직렬화 객체를 저장해 새로 적는 것이면 그 모델의 이름: perform_create(self, serializer) 의 serializer.save(…)"""
        name = plain(c.recv)
        if not low_of(name).endswith("serializer"):
            return ""
        kind = str((self.cls.get("attrs") or {}).get("serializer_class") or "") if name in self.args and self.fn["name"] == "perform_create" else ""
        for p, k in reversed(self.defs.get(name, ())):
            made = self.b.by.get(peel(p.val).id) if k == "" and p.node.start_byte < c.node.start_byte and p.val is not None else None
            if made is not None:                             # XSerializer(row, data=…) 는 있던 줄을 고친다
                kind = "" if made.args and "=" not in made.args[0].split("(")[0] or any(a.startswith("instance") for a in made.args) else str((self.cls.get("attrs") or {}).get("serializer_class") or "") if made.name == "get_serializer" else made.name
                break
        kind = kind.strip().rsplit(".", 1)[-1]
        if not kind.isidentifier():
            return ""
        for x in self.g.classes.get(kind, ()):
            if x["repo"] == self.fn["repo"]:
                for l in self.L.src.lines(x["repo"], x["file"])[x["line"] - 1:x.get("end_line") or x["line"] + 60]:
                    if l.strip().startswith("model =") or l.strip().startswith("model="):
                        return l.partition("=")[2].split("#")[0].strip().rsplit(".", 1)[-1]
        return kind.removesuffix("Serializer")

    def _paid_out(self, c) -> list:
        """돈 · 코인을 밖으로 내보내는 부르기: stripe.refunds.create(…) · refundPayment(order) · signer.sendTransaction(…) · token.transfer(to, amount)"""
        if (on := self._pays(c)) and not self._same_key(c):
            return [Act(c.node, c.line, "give", on, frozenset(whose(c.recv[-60:]) - {"new"}), "", short(self.b.t(c.node)))]
        return []

    def _same_key(self, c) -> bool:
        """같은 일이면 같은 멱등 키를 함께 보내는가: 결제사가 두 번째 것을 걸러 준다. 부를 때마다 만드는 키 · 보낸 쪽이 고르는 키는 아니다"""
        b = self.b
        keys = [(p.value, p.node) for p in b.puts if p.pair and "idempot" in low_of(p.to) and any(_in(p.node, x) for x in c.nodes)] + [(x.args[0], x.node) for x in b.calls if x.args and "idempotencykey" in low_of(x.name)]
        for s, at in keys:
            s = self._named(s.strip(), at.start_byte)
            if not terms(s) & _FRESH_KEY and not ("idempot" in low_of(s) and terms(s) & (_ASKER | {"header", "headers"})):
                return True
        return False

    def _pays(self, c) -> frozenset:
        w, low = words_of(c.name), low_of(c.name)
        up = terms(c.recv[-80:]) if c.recv and c.recv != "new" else set()
        if low in _SENDS or low in ("transfer", "safetransfer", "mint", "safemint", "transferfrom") and up & _TOKENS or low == "send" and ".methods." in c.recv:
            return frozenset(("payout",))
        said = {"refund", "refunds", "payout", "payouts", "reward"}
        if w & said and head_of(c.name) in said | _DOES and not w & {"log", "notify", "history", "refundable", "event", "mail", "email", "exception", "error", "policy", "type", "status", "amount", "id", "reason", "route", "view", "page", "form", "test", "mock", "widget", "count", "sum", "total", "notification",
                                                                    "button", "label", "text", "message", "url", "link", "redirect", "available", "eligible", "line", "lines", "item", "items", "rate", "percent", "description", "title", "date", "at", "by"} or up & said and low_of(c.name) in ("create", "issue", "process", "execute", "submit", "send"):
            if not words_of(c.recv) & {"math", "date", "logger", "log", "console", "expect", "cy", "router", "app", "route"}:
                return frozenset((w | up) & said)
        return frozenset()

    def _through(self, c) -> list:
        """부른 함수가 하는 일: coupon.markUsed() · wallets.withdraw(id, amount) · repo.updateBalance(id, b - x)"""
        out = []
        for d in self.callees(c):
            if d == self.fid:
                continue
            for a in self.R.effects(d, self.deep + 1):
                said = short(f"{self.b.t(c.node)} → {a.said}", 130)
                ps = [str(p).lstrip("$*&").split(":")[0].split("=")[0].strip().split(" ")[-1] for p in self.g.funcs[d].get("params") or []]
                if self.g.funcs[d]["lang"] == "sql":         # query('CALL credit_account(?, ?)', [$id, $amount])
                    xs = [k for x in c.nodes[1:] for k in (x.named_children if x.type in ("array", "list", "tuple", "array_creation_expression") else [x])]
                    at = [xs[ps.index(w)] for w in sorted(a.much) if w in ps and ps.index(w) < len(xs)]
                    kind = {"take": "give", "give": "take"}.get(a.kind, a.kind) if any(self.below(x) for x in at) else a.kind
                    out.append(a._replace(node=c.node, line=c.line, kind=kind, said=said, much=self.much(*at)))
                    continue
                if a.kind == "set":                          # 받은 값을 그대로 적는 함수: 여기서 넣은 값의 셈을 본다
                    k, _, col = a.obj.partition(".")
                    x = c.nodes[ps.index(k)] if k in ps and ps.index(k) < len(c.nodes) else None
                    if x is not None and col:
                        x = next((p.val for p in reversed(self.b.puts) if not p.pair and p.node.start_byte < c.node.start_byte and ref(p.to) == (plain(self.b.t(x)), col.removeprefix("get").removesuffix("()")[:1].lower() + col.removeprefix("get").removesuffix("()")[1:])), None)
                    if x is not None and (kind := self._kind(set(a.on), set(a.who), self.sign(x, set(a.on)), self.b.t(x))):
                        out.append(a._replace(node=c.node, line=c.line, kind=kind, obj="", said=said, loose=False, step=False, read=self._read_of(x, set(a.on))))
                    continue
                at = [c.nodes[ps.index(w)] for w in sorted(a.much) if w in ps and ps.index(w) < len(c.nodes)]          # 양으로 넘긴 인자
                if (neg := any(self.below(x) for x in at)) and a.when > 0 or a.when < 0 and at and not neg and not any(terms(self.b.t(x)) & _SWAY for x in at):
                    continue                                 # adjust(id, -x): 양수일 때만 빼는 갈래로는 가지 않는다
                if neg and not a.when:                       # addPoints(id, -price) 는 빼는 것이다
                    if (kind := {"take": "give", "give": "take"}.get(a.kind, "")) == "":
                        continue
                    a = a._replace(kind=kind)
                a = a._replace(much=self.much(*at), when=0)
                if a.saved or not a.obj:
                    out.append(a._replace(node=c.node, line=c.line, said=said, obj="", saved=True))
                    continue
                if a.obj == "this" or a.obj.startswith("this."):          # w.withdraw(x) 는 w 의 칸을 바꾼다
                    r = self.recv(c.node)
                    if r is None:                            # 같은 객체의 다른 함수
                        out.append(a._replace(node=c.node, line=c.line, said=said, saved="this" in self.kept))
                        continue
                    obj = plain(self.b.t(r))
                else:
                    k = a.obj.split(".")[0]
                    r = c.nodes[ps.index(k)] if k in ps and ps.index(k) < len(c.nodes) else None
                    obj = plain(self.b.t(r)) if r is not None else ""
                if not obj:
                    continue
                got, root = self.of(r), obj.split(".")[0]
                saved = obj in self.kept or root in self.kept and root != "this" or self.flush and got is not None and not (got.loose and root in self.args)
                if saved or got is not None or root in self.args:
                    out.append(a._replace(node=c.node, line=c.line, obj=obj, said=said, saved=saved, who=a.who | (got.who if got is not None else frozenset()), read=got if got is not None and not got.loose else a.read))
        return out


class _Recv:
    """setX(값) 의 받는 쪽을 넣기의 왼쪽처럼 보이게 한다"""
    type = "member_expression"

    def __init__(self, n):
        self.named_children = [n] if n is not None else []


# 그 기록이 하나뿐이어야 뜻이 있는 것 (한 사람이 한 번)
ONCE_WORDS = frozenset(("entry", "participation", "participant", "participate", "attendee", "attendance", "checkin", "vote", "like", "claim", "redemption", "reward", "winner", "stamp", "referral", "enrollment", "enrolment", "application", "applicant",
                        "coupon", "usercoupon", "couponuse", "couponusage", "couponissue", "voucher", "gift", "giftcard", "ticket", "reservation", "booking", "seat", "trial", "refund", "withdrawal", "payout", "bonus", "point", "credit", "cashback", "apply", "join",
                        "nonce", "airdrop", "faucet"))
# 새로 적으면 누군가 무엇을 얻는 기록: 줄어든 것이 없는데 이것이 적히면 공짜로 나간다
GOODS = ONCE_WORDS | {"order", "purchase", "payment", "shipment", "shipping", "delivery", "license", "licence", "subscription", "transfer", "mint", "prize", "pass", "membership", "invoice"}
# 돈 · 포인트를 줄 때 이미 처리한 거래인지 찾아보는 기록
ONCE_GIVEN = ONCE_WORDS | {"deposit", "payment", "transaction", "topup", "charge", "recharge", "webhook", "webhookevent", "event", "receipt", "invoice", "purchase", "order", "txhash", "mint", "drop", "transfer", "settlement", "claimed"}


# ---------------------------------------------------------------------------- 스키마
class Schemas:
    """저장소의 스키마에 적힌 유일 조건과 버전 칸: 모델 · 마이그레이션 · SQL · prisma"""

    def __init__(self, g):
        self.g, self.repos = g, {}

    def unique(self, repo: str, who: set, keys: set, open_: bool = False) -> str:
        """같은 줄이 두 번 생기지 못하게 하는 유일 조건 → 그 자리. 표는 있는데 조건이 없으면 '-', 표를 찾지 못했으면 빈 글"""
        rules, known, _v, fulls = self._of(repo)[:4]
        sure = next((w[1:] for w in who if w[:1] == "¶" and w[1:] in fulls), "")          # 클래스나 표의 이름을 그대로 적었다
        mine = sure or max((w for w in who if w in fulls), key=len, default="")          # deposits 의 조건은 deposits_old 를 막지 않는다
        for names, cols, where, full in rules:
            if names & who and cols and (cols <= keys or open_ and len(cols) > 1) and not (full and full != mine and (full in mine or sure)):
                return f"유일 조건 {where}"
        return "-" if who & known else ""

    def floor(self, repo: str, who: set, col: str, less: bool) -> tuple:
        """그 칸이 0 아래로(정한 수 위로) 가지 못하게 하는 CHECK 조건 → (그 자리, 어느 DB 에서나 막는가). 없으면 ('', False)"""
        got = [(where, sure) for names, c, down, where, sure in self._of(repo)[5] if c == col and down == less and (names & who or not who or not names)]
        return max(got, key=lambda x: x[1], default=("", False))

    def soft(self, repo: str, who: set) -> tuple | None:
        """모델이 저장하기 전에 찾아보고 겹치면 막는 조건 (Rails 의 uniqueness 검사) → (파일, 줄, 글). DB 의 조건이 아니라 '찾아본 뒤 적는' 확인이다"""
        return next(((f, no, l) for name, f, no, l in self._of(repo)[4] if name & who and (len(name) == 1 or name - {max(name, key=len)} <= who)), None)          # @survey.responses.new(…) 는 SurveyResponse 다

    def versioned(self, repo: str) -> set:
        """저장할 때 버전을 견주는 기록들의 온전한 이름. SafePurse 에 있는 버전 칸은 Purse 를 지키지 않는다"""
        return self._of(repo)[2]

    def _of(self, repo: str) -> tuple:
        if repo not in self.repos:
            self.repos[repo] = self._read(repo)
        return self.repos[repo]

    def _read(self, repo: str) -> tuple:
        rules, known, vers, fulls, soft, floors = [], set(), set(), set(), [], []
        for cs in self.g.classes.values():
            for c in cs:
                if c["repo"] == repo and any(a.get("name") in _VERSION_MARKS for v in (c.get("field_annos") or {}).values() for a in v):
                    vers.add(one(low_of(c["name"])))
        for rel, text in self._files(repo):
            low = text.lower()
            has = "unique" in low
            bound = "check" in low or "unsigned" in low or "positive" in low and "integerfield" in low
            if not has and not bound and not any(w in low for w in ("create table", "schema::create", "create_table", "model ", "@entity", "models.model", "schema(", ".define(", "db.model", "base)", "@table", "gorm")):
                continue
            name, full, ls, pend, told = set(), "", text.split("\n"), [], _describes(rel.rsplit(".", 1)[-1].lower(), low)
            for i, l in enumerate(ls):
                if (h := _header(l)):
                    name, full = whose(h) or {one(h.lower())}, one(low_of(h))
                    if told or "class " not in l and "struct" not in l:
                        known |= name
                        fulls.add(full)
                    rules += [(name, c, w, full) for c, w in pend]
                    pend = []
                k = l.lower()
                if "lock_version" in k or "version_id_col" in k or "optimisticconcurrency: true" in k or "isrowversion" in k or "isconcurrencytoken" in k:
                    vers.add(full)
                if bound and ("check" in k or "unsigned" in k or "positive" in k):
                    floors += [(record(t) if t else name, col, down, f"{rel}:{i + 1}", sure) for t, col, down, sure in _floors(" ".join(x.strip() for x in ls[i:i + 3]) if "check" in k else l)]
                if not has or "unique" not in k:
                    continue
                if any(w in k for w in ("uniqueness", "uniquevalidator", "uniquetogethervalidator", "unique_for_")):
                    if full and "uniqueness" in k and "validates" in k:
                        soft.append((name, rel, i + 1, l.strip()))
                    continue
                cols, alone = _unique(ls, i)
                if not cols:
                    continue
                own = whose(alone) if alone else set()
                if own:
                    rules.append((own, cols, f"{rel}:{i + 1}", one(low_of(alone))))
                elif l.lstrip().startswith(("@", "[")) and not l[:1].isspace() and not _header(l):          # 선언 위에 붙인 것은 바로 뒤의 선언의 것이다
                    pend.append((cols, f"{rel}:{i + 1}"))
                else:
                    rules.append((name, cols, f"{rel}:{i + 1}", full))
        return rules, known, vers, fulls, soft, floors

    def texts(self, repo: str):
        """소스와 설정 파일의 글 (작은 글자로)"""
        for p in walk_files(self.g.root / repo):
            if p.name.lower().endswith((".java", ".kt", ".cs", ".php", ".js", ".ts", ".go", ".rb", ".xml", ".yml", ".yaml", ".properties", ".mjs")) and p.stat().st_size < 400_000:
                yield (read_text(p) or "").lower()

    def _files(self, repo: str):
        root = self.g.root / repo
        for p in walk_files(root):
            low = p.name.lower()
            if low.endswith((".prisma", ".sql", ".rb", ".php", ".py", ".java", ".kt", ".ts", ".js", ".cs", ".go", ".mjs")) and p.stat().st_size < 400_000:
                rel = p.relative_to(root).as_posix()
                if low.endswith((".prisma", ".sql")) or any(w in rel.lower() for w in ("model", "migrat", "schema", "entit", "domain", "db", "table", "context", "store", "repo")) or low.endswith((".java", ".kt", ".cs", ".go")):
                    yield rel, read_text(p) or ""


def _describes(ext: str, low: str) -> bool:
    """이 파일의 클래스가 표의 열을 적은 것인가. Laravel · Rails 의 모델에는 열이 적혀 있지 않다"""
    return any(w in low for w in {"php": ("orm\\",), "rb": (), "java": ("@entity", "@table", "@document"), "kt": ("@entity", "@table", "@document"), "cs": ("dbcontext", "[table(", "[index(", "[key]", "ientitytypeconfiguration"), "go": ("gorm",),
                                   "py": ("models.model", "db.model", "declarative", "(base)", "base):", "sqlmodel", "mapped_column", "column(")}.get(ext, ("@entity", "@schema", "schema(", ".define(", ".init(", "table(")))


def _header(l: str) -> str:
    """표나 모델 하나를 여는 줄이면 그 이름"""
    s = l.strip()
    low = s.lower()
    for w in ("create table if not exists ", "create table "):
        if low.startswith(w):
            return s[len(w):].split("(")[0].strip(" `\"[]").rsplit(".", 1)[-1].strip("`\"[]")
    for w in ("Schema::create(", "Schema::table(", "create_table ", "change_table ", "create_table(", "op.create_table(", "sequelize.define(", ".define(", "mongoose.model(", "pgTable(", "mysqlTable(", "sqliteTable(", "createTable(", "modelBuilder.Entity<"):
        if (i := s.find(w)) >= 0:
            return s[i + len(w):].lstrip("('\":`").split("'")[0].split('"')[0].split(",")[0].split(">")[0].strip("`: ")
    ws = s.split()
    if len(ws) > 1 and ws[0] == "model" and s.endswith("{"):
        return ws[1]
    if len(ws) > 2 and ws[0] == "type" and "struct" in ws:
        return ws[1]
    if "class" in ws[:5] and ws.index("class") + 1 < len(ws):
        name = ws[ws.index("class") + 1].split("(")[0].split(":")[0].split("<")[0].strip("{")
        return "" if name in ("Meta", "Config", "Builder", "Options") else name
    if (i := s.find("= new Schema(")) > 0 or (i := s.find("= new mongoose.Schema(")) > 0:
        return s[:i].split()[-1].replace("Schema", "").replace("schema", "")
    return ""


def _floors(l: str) -> list:
    """값의 끝을 정한 줄 → [(표 이름이 같은 줄에 있으면 그 이름, 칸, 아래 끝인가, 어느 DB 에서나 막는가)]
    CHECK (balance >= 0) · CheckConstraint("used <= max_uses") · Q(balance__gte=0) · PositiveIntegerField · UNSIGNED (MySQL 만)"""
    low, out = l.lower(), []
    s = low.strip()
    if s.startswith(("#", "//", "*", "--")):
        return []
    if "positive" in low.split("#")[0] and "integerfield" in low.replace("smallint", "int").replace("bigint", "int"):
        col = low_of(s.split("=")[0].strip(" (\"'").split('"')[0])
        return [("", col, True, True)] if col.isalnum() else []
    if (i := low.find("check")) >= 0:
        table = low.partition("alter table ")[2].split("add")[0].strip(" `\"[]").rsplit(".", 1)[-1] if "alter table " in low else low.partition("add_check_constraint")[2].split(",")[0].strip(" :(\"'") if "add_check_constraint" in low else ""
        ts = [t for t in _split(low[i:]) if t not in ("(", ")", "[", "]", '"', "'", "`", "\\")]
        for a, op, z in zip(ts, ts[1:], ts[2:]):
            if a.endswith(("__gte", "__gt")) and op == "=" and z in ("0", "-"):
                out.append((table, low_of(a.rsplit("__", 1)[0]), True, True))
            elif op in (">=", ">") and z in ("0", "-") and a[:1].isalpha():
                out.append((table, low_of(a), True, True))
            elif op in ("<=", "<") and z[:1].isalpha() and a[:1].isalpha():
                out.append((table, low_of(a), False, True))
        return out
    if "unsigned" in low and not any(w in low for w in ("auto_increment", "unsigned char", "unsigned int ", "unsigned long")) or "int unsigned" in low and "auto_increment" not in low:
        if "$table->unsigned" in low:                        # $table->unsignedInteger('balance')
            col = low.partition("$table->unsigned")[2].partition("(")[2].strip("'\" ").split("'")[0].split('"')[0]
        elif "->unsigned()" in low:
            col = low.partition("$table->")[2].partition("(")[2].strip("'\" ").split("'")[0].split('"')[0]
        else:                                                # balance INT UNSIGNED NOT NULL · 'balance' => ['type' => 'INT', 'unsigned' => true]
            col = (s.split("=>")[0] if "=>" in s else s).strip().strip("`'\" ,").split(" ")[0].strip("`'\",")
        return [("", low_of(col), True, False)] if col.replace("_", "a").isalnum() else []
    return []


def _unique(ls: list, i: int) -> tuple:
    """유일 조건 하나 → (열들, 표 이름이 같은 줄에 있으면 그 이름)"""
    l = ls[i]
    low = l.lower()
    if low.lstrip().startswith(("#", "//", "*", "--")):
        return set(), ""
    k = low.find("unique")
    rest = " ".join(x.strip() for x in ls[i:i + 6])
    r = rest[rest.lower().find("unique"):]
    if "add_index" in low:                                   # add_index :entries, [:user_id, :event_id], unique: true
        body = low.partition("add_index")[2].strip("( ")
        return cols_of(body.partition(",")[2].partition("unique")[0]) - {"name"}, body.split(",")[0].strip(" :\"'")
    if "create unique index" in low or "add unique" in low or "add constraint" in low:
        j = rest.lower().find(" on ") if "index" in low else -1
        name = rest[j + 4:].split("(")[0].strip(" `\"") if j >= 0 else ""
        return cols_of((rest[j + 4:] if j >= 0 else r).partition("(")[2].partition(")")[0]), name.rsplit(".", 1)[-1]
    if ".index(" in low[:k]:                                 # entrySchema.index({ user: 1, event: 1 }, { unique: true })
        a = l.find(".index(")
        return cols_of(l[a + 7:].partition("}")[0]), l[:a].strip().split()[-1].replace("Schema", "") if l[:a].strip() else ""
    if "[index(" in low:                                     # [Index(nameof(UserId), nameof(EventId), IsUnique = true)]
        return {c for c in cols_of(l[low.find("[index(") + 7:].partition("IsUnique")[0]) if c != "nameof"}, ""
    if "hasindex" in low[:k + 1] or "isunique" in low:       # HasIndex(e => new { e.UserId, e.EventId }).IsUnique()
        body = l.partition("HasIndex(")[2] or " ".join(x.strip() for x in ls[max(0, i - 2):i + 1]).partition("HasIndex(")[2]
        return {c for c in cols_of(body.partition("IsUnique")[0]) if len(c) > 1 and c not in ("new", "nameof")}, ""
    if "uniqueindex" in low and "gorm" in low:               # UserID uint `gorm:"uniqueIndex:idx_user_event"`
        tag = low.partition("uniqueindex")[2].strip(": ").split('"')[0].split(",")[0].split(";")[0]
        cols = set()
        for x in ls[max(0, i - 12):i + 12]:
            if tag and "uniqueindex:" + tag in x.lower() and x.split():
                cols |= cols_of(x.split()[0])
        return cols or cols_of(l.split()[0]), ""
    if any(w in low for w in ("fields:", "fields =", "fields=", "columnnames", "unique_together", "uniqueconstraint", "@@unique", "@unique(", "unique(", "unique key", "unique (", "unique index", "->unique([")) and any(c in r for c in "([{"):
        cut = min(x for x in (r.find(c) for c in "([{") if x >= 0)
        body, d = "", 0
        for ch in r[cut:]:
            d += (ch in "([{") - (ch in ")]}")
            body += ch
            if d == 0:
                break
        inner = min((x for x in (body.find(c, 1) for c in "([{") if x > 0), default=0)
        if inner:                                            # UniqueConstraint(fields=["user", "day"], name="one_a_day")
            body = body[inner + 1:].split("]")[0].split(")")[0].split("}")[0]
        body = ",".join(x for x in body.split(",") if not any(k + s in x.lower().replace(" ", "") for k in ("name", "map", "where", "condition") for s in ("=", ":")) or "columnname" in x.lower())
        cols = cols_of(body) - {"name", "fields", "true", "unique", "columnnames", "uniqueconstraint", "t", "on", "constraint", "key"}
        if cols and "indexes" not in rest[:rest.lower().find("unique")].lower():
            return cols, ""
    if "unique: true" in low and "fields" in rest.lower():   # indexes: [{ unique: true, fields: ['userId', 'eventId'] }]
        return cols_of(rest[rest.lower().find("fields"):].partition("[")[2].partition("]")[0]), ""
    if "columns" in low[:k] or "index" in low[:k]:           # t.index ["user_id", "event_id"], unique: true · @Index(['user', 'event'], { unique: true })
        return cols_of(l.partition("[")[2].partition("]")[0]), ""
    if "->unique()" in low:                                  # $table->string('code')->unique()
        a = l[:low.find("->unique()")]
        return cols_of(a[max(a.rfind(";"), a.rfind("{")) + 1:].partition("(")[2].partition(")")[0].split(",")[0]), ""
    if low.lstrip().startswith("@column") and i + 1 < len(ls):
        nxt = next((x for x in ls[i + 1:i + 4] if x.strip() and not x.strip().startswith("@")), "")
        ws = nxt.strip().rstrip(";").split("=")[0].split(":")[0].split()
        return cols_of(ws[-1] if ws else ""), ""
    word = l.strip().lstrip("@$").split("=")[0].split(":")[0].split("(")[0].split()          # code = CharField(unique=True) · code String @unique
    return cols_of(word[0]) if word else set(), ""
