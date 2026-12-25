"""설정을 이름으로 묻는 자리의 값을 읽는다 (필드에 넣어 주는 자바의 @Value · XML 은 filled.py).

  config('gate.open')                                      config/gate.php                                  Laravel
  app.config['OPEN_PATHS']                                 class Config: OPEN_PATHS = [...]                 Flask
  settings.open_paths                                      class Settings(BaseSettings): open_paths = [...] pydantic
  config.get('auth.open') · configService.get('auth.open') config/default.json · config/default.js          Node
  Configuration.GetSection("Auth:Open") · opts.OpenPaths   appsettings.json                                 ASP.NET Core
  viper.GetStringSlice("auth.open") · cfg.Auth.Open        config.yaml                                      Go
  process.env.OPEN · os.getenv('OPEN') · ENV['OPEN']       .env

여기서도 모르는 것은 모른다고 답한다. 틀린 값을 아는 척하면 막힌 기능을 열린 것으로 보게 된다."""
from __future__ import annotations

from .address import ENV, Lit
from .imported import JS

_CONF = frozenset(("config", "conf", "cfg", "configuration", "configservice", "viper", "nconf", "settings", "appsettings", "appconfig", "appsetting"))
_GETS = frozenset(("get", "getstring", "getstringslice", "getorthrow", "getvalue", "getsection", "value", "fetch"))


def _names_config(s: str) -> bool:
    return any(w in s.lower() for w in ("config", "setting"))


class Asked:
    def __init__(self, consts):
        self.c, self.g, self.sv, self.filled, self.memo = consts, consts.g, consts.box.sv, consts.filled, {}

    # ------------------------------------------------------------ 묻는 말인가
    def call(self, run, low: str, head: str, key: str) -> tuple:
        """부르기로 묻는 것 → (설정을 묻는 말인가, 값)"""
        fn, hl = run.fn, head.lower().lstrip("\\")
        up = hl.rpartition(".")[0]
        last = up.rpartition(".")[2].lstrip("_$@")
        if low in ("getenv", "lookupenv") and up in ("", "os", "env") or low == "env" and not up and run.fam == "php" or low in ("get", "fetch") and up in ENV:
            return True, self.env(fn, key)
        if run.fam == "php" and hl in ("config", "config.get"):
            return True, self.once(fn, key, self._php)
        if run.fam == "python" and low == "get" and last == "config":
            return True, self.once(fn, key, self._flask)
        if low in _GETS and last in _CONF and run.fam in ("js", "go", "csharp"):
            return True, self.once(fn, key, self._file)
        return False, None

    def path(self, run, path: str):
        """점이나 대괄호로 묻는 것: process.env.OPEN · app.config.OPEN · config.Auth:Open · cfg.Auth.Open · settings.open_paths"""
        head, _, key = path.rpartition(".")
        low, fn = head.lower().lstrip("$@"), run.fn
        if not key or "(" in path:
            return None
        if low in ENV:
            return self.env(fn, key)
        segs = [s.lstrip("$@_") for s in path.split(".")]
        if run.fam == "ruby":                                # Rails.application.config.x.open_paths · Settings.auth.open
            i = next((i for i, s in enumerate(segs[:-1]) if s in ("config", "configuration")), None) if segs[0] == "Rails" else None
            return self.once(fn, ".".join(segs[i + 1:]), self._rails) if i is not None else self.once(fn, ".".join(segs[1:]), self._file) if segs[0] == "Settings" else None
        if run.fam == "python":
            return self.once(fn, key, self._flask) if low.rpartition(".")[2] == "config" else self.once(fn, path, self._object) if len(segs) == 2 else None
        if run.fam == "csharp" and len(segs) < 4 and (v := self._options(fn, [s for s in segs if s not in ("Value", "CurrentValue", "this")])) is not None:
            return v
        i = next((i for i, s in enumerate(segs[:-1]) if s.lower() in _CONF), None)
        return self.once(fn, ".".join(segs[i + 1:]), self._file) if i is not None and run.fam in ("js", "go", "csharp") else None

    def once(self, fn: dict, key: str, how):
        k = (fn["repo"], fn["file"], key, how.__name__)
        if k not in self.memo:
            self.memo[k] = None                              # 서로를 가리키는 값
            self.memo[k] = how(fn, key)
        return self.memo[k]

    # ------------------------------------------------------------ 값
    def env(self, fn: dict, key: str):
        """환경 변수: 저장소에 함께 둔 .env"""
        v = self.filled.setting(fn["repo"], fn["file"], key, only=".env")
        return self.filled.cast(v, False)

    def _file(self, fn: dict, key: str):
        """설정 파일(json · yaml · toml)에 적힌 값. 코드로 적은 설정 파일이면 거기 적힌 묶음에서 찾는다"""
        v = self.filled.setting(fn["repo"], fn["file"], key.replace(":", ".").replace("__", "."))
        return self.filled.cast(v, False) if v is not None else self._js(fn, key.replace(":", ".")) if fn["lang"] in JS else None

    def _js(self, fn: dict, key: str):
        """config/default.js 의 module.exports = { auth: { open: [...] } } · export default () => ({ auth: { … } })"""
        segs = key.split(".")
        files = sorted((f for (r, f) in self.g.file_scope if r == fn["repo"] and f.endswith((".js", ".ts", ".cjs", ".mjs")) and _names_config(f) and f != fn["file"] and self.sv.same(r, f, fn["file"])),
                       key=lambda f: ("default" not in f.rsplit("/", 1)[-1], len(f), f))
        for f in files[:40]:
            top = self.g.funcs[self.g.file_scope[(fn["repo"], f)]]
            if segs[0] not in "\n".join(self.g._file_lines(fn["repo"], f) or []):
                continue
            tree = self.c.box._tree(fn["repo"], f, top["lang"])
            todo = [tree[0].root_node] if tree else []
            while todo:                                      # 바깥 묶음부터
                n = todo.pop(0)
                if n.type == "object" and any(p.type == "pair" and tree[1][p.children[0].start_byte:p.children[0].end_byte].decode("utf-8", "replace").strip("\"'") == segs[0] for p in n.named_children):
                    return self.dig(self.c.work(top, tree[1], n), segs)
                todo += n.named_children
        return None

    def _php(self, fn: dict, key: str):
        """config('gate.open') → config/gate.php 가 돌려주는 배열의 open"""
        segs = key.split(".")
        for (r, f), fid in self.g.file_scope.items():
            if r != fn["repo"] or not ("/" + f).endswith(f"/config/{segs[0]}.php") or not self.sv.same(r, f, fn["file"]):
                continue
            tree = self.c.box._tree(r, f, "php")
            back = next((n for n in tree[0].root_node.named_children if n.type == "return_statement" and n.named_children), None) if tree else None
            return self.dig(self.c.work(self.g.funcs[fid], tree[1], back.named_children[0]), segs[1:]) if back else None
        return None

    def _rails(self, fn: dict, key: str):
        """Rails.configuration.open_paths: config/ 아래에서 config.open_paths = [...] 로 넣어 둔 것. 환경마다 다르면 모른다"""
        g, repo, got = self.g, fn["repo"], []
        for (r, f), fid in g.file_scope.items():
            if r != repo or not f.endswith(".rb") or "config/" not in f or not self.sv.same(repo, f, fn["file"]) or key.rpartition(".")[2] not in "\n".join(g._file_lines(repo, f) or []):
                continue
            tree = self.c.box._tree(repo, f, "ruby")
            todo = [tree[0].root_node] if tree else []
            while todo:
                n = todo.pop()
                if n.type == "assignment" and tree[1][n.start_byte:n.children[0].end_byte].decode("utf-8", "replace").endswith("config." + key):
                    got.append(self.c.work(g.funcs[fid], tree[1], n.named_children[-1]))
                todo += n.named_children
        return self.agreed(got)

    @staticmethod
    def agreed(got: list):
        """여러 곳에 적혀 있으면 모두 같을 때만 안다"""
        return got[0] if got and isinstance(got[0], (Lit, tuple)) and all(v == got[0] for v in got) else None

    @staticmethod
    def dig(v, segs: list):
        """묶음 안에서 이름을 따라 내려간다"""
        for s in segs:
            v = v.at(s) if hasattr(v, "at") else None
        return v if isinstance(v, (Lit, tuple)) else None

    def _flask(self, fn: dict, key: str):
        """app.config['OPEN_PATHS']: class Config 나 config.py 에 적은 것 (from_object · from_pyfile), app.config['OPEN_PATHS'] = [...]"""
        if not key.isidentifier() or not key.isupper():
            return None
        g, repo, got = self.g, fn["repo"], []
        for (r, f), fid in g.file_scope.items():
            if r != repo or not f.endswith(".py") or not self.sv.same(repo, f, fn["file"]) or key not in "\n".join(g._file_lines(repo, f) or []):
                continue
            got += [self.c.at((repo, f, "python", cls, name)) for cls, name in self.c.scan(repo, f, "python") if name == key and _names_config(cls or f)]
            tree = self.c.box._tree(repo, f, "python")
            todo = [tree[0].root_node] if tree else []
            while todo:
                n = todo.pop()
                left = n.child_by_field_name("left") if n.type == "assignment" else None
                if left is not None and left.type == "subscript" and "".join(tree[1][left.start_byte:left.end_byte].decode("utf-8", "replace").split()).replace('"', "'").endswith(f"config['{key}']"):
                    got.append(self.c.work(g.funcs[fid], tree[1], n.child_by_field_name("right")))
                elif n.type == "keyword_argument" and (n.parent.parent.child_by_field_name("function") or n).end_byte and tree[1][n.start_byte:n.end_byte].startswith(key.encode()) and \
                        tree[1][n.parent.parent.start_byte:n.start_byte].decode("utf-8", "replace").split("(")[0].endswith(("config.update", "config.from_mapping")):
                    got.append(self.c.work(g.funcs[fid], tree[1], n.child_by_field_name("value")))
                todo += n.named_children
        return self.agreed(got)

    def _object(self, fn: dict, path: str):
        """settings.open_paths: settings = Settings() 이고 class Settings 에 open_paths 가 적혀 있다"""
        name, key = path.split(".")
        g, repo = self.g, fn["repo"]
        at = self.c.find(fn, [name]) if name.isidentifier() else None
        said = ""
        if at is not None and at[2] == "python":
            n, _fixed, _more, src = self.c.scan(*at[:3])[at[3:]]
            said = src[n.start_byte:n.end_byte].decode("utf-8", "replace") if n.type == "call" else ""
        kinds = [str((fn.get("param_types") or {}).get(name) or ""), said.split("(")[0].split(".")[-1]]
        for k in list(kinds):                                # settings = get_settings()
            kinds += [str((f["assigns"].get("<return>") or [{"text": ""}])[-1]["text"]).split("(")[0] for f in (g.funcs[i] for i in g.by_name.get((repo, k), [])[:4]) if f["file"].endswith(".py")] if k else []
        for k in kinds:
            for c in g.classes.get((repo, k)) or [] if k else ():
                if self.sv.same(repo, c["file"], fn["file"]) and (c["name"], key) in self.c.scan(repo, c["file"], "python"):
                    return self.c.at((repo, c["file"], "python", c["name"], key), True)
        return None

    def _options(self, fn: dict, segs: list):
        """_options.Value.OpenPaths: services.Configure<AuthOptions>(configuration.GetSection("Auth"))"""
        if len(segs) != 2:
            return None
        g, repo = self.g, fn["repo"]
        kinds = [(fn.get("param_types") or {}).get(segs[0])] + [t for c in g.resolver.own_class(fn) or [] for k, t in (c.get("fields") or {}).items() if k.lstrip("_") == segs[0]]
        if any(str(k or "").startswith("IOptions") for k in kinds):                                    # IOptions<AuthOptions> _options: 안의 이름은 글에서 읽는다
            kinds += [x.split("<", 1)[1].split(">")[0] for x in g._file_lines(repo, fn["file"]) or [] if "IOptions" in x and "<" in x and segs[0] in x]
        for k in (str(k or "").split("<")[-1].rstrip(">?") for k in kinds):
            for head in self.filled.heads().get((repo, k), ()):
                if (v := self.filled.setting(repo, fn["file"], f"{head}.{segs[1]}")) is not None:
                    return self.filled.cast(v, False)
        return None
