"""객체 없이 담아 두는 값 (PHP).

  class Box { static $req; }      Box::$req = $_GET["q"];   …   system(Box::$req);
  function take() { global $cmd; $cmd = $_GET["q"]; }       …   function go() { global $cmd; system($cmd); }

PHP 는 요청마다 새로 시작하므로, 정적 속성과 전역 변수는 한 요청 안에서 값을 건네는 통로다.
담는 자리와 꺼내는 자리를 이름으로 잇는다. 이름은 담은 클래스까지 같아야 하고, 전역 변수는 한 요청에서 함께 도는 파일끼리만 같은 것으로 본다.
config.php 를 a.php 와 b.php 가 따로 불러들이면, a.php 가 담은 값은 b.php 로 가지 않는다."""
from __future__ import annotations

from collections import defaultdict

_MOST = 12                                                   # 한 이름에 담는 자리를 몇 곳까지 따라가는가


class Held:
    def __init__(self, g):
        self.g, self._rows, self._ups, self._tops = g, {}, {}, {}

    # ------------------------------------------------------------------ 어느 자리인가
    def seat(self, fn: dict, name: str, key: str = "") -> tuple | None:
        """이 함수에서 이 이름이 가리키는 자리: ("Box", "req") · ("", "cmd"). 이 함수만의 이름이면 None"""
        if fn["lang"] != "php":
            return None
        if "::" in name:
            cls, _, prop = name.partition("::")
            return self._declared(fn["repo"], cls, prop), prop
        if name == "GLOBALS":
            return ("", key) if key and "|" not in key else None
        if name in (fn.get("globals") or ()) or fn.get("kind") == "file":
            return "", name
        return None

    def _declared(self, repo: str, cls: str, prop: str) -> str:
        """class A { static $x; } class B extends A {}: B::$x 는 A::$x 다"""
        at, seen = cls, set()
        while at and at not in seen:
            seen.add(at)
            recs = self.g.classes.get((repo, at)) or ()
            if any(prop in (c.get("statics") or ()) for c in recs):
                return at
            at = next((b for c in recs for b in c.get("bases") or ()), "")
        return cls

    # ------------------------------------------------------------------ 누가 담는가
    def _index(self, repo: str) -> dict:
        if repo not in self._rows:
            box = self._rows[repo] = defaultdict(list)
            for f in self.g.funcs_in_repo(repo):
                if f["lang"] != "php":
                    continue
                for name, rows in f["assigns"].items():
                    for a in rows:
                        if not a.get("from_include") and not a.get("dead") and name[:1] != "<" and (at := self.seat(f, name, a.get("key") or "")):
                            box[at].append((f, a))
        return self._rows[repo]

    def puts(self, fn: dict, name: str, key: str = "", now: frozenset | None = None) -> list | None:
        """다른 함수가 이 자리에 담은 것들 [(함수, 담은 기록)]. 이 함수만의 이름이면 None. now: 여기까지 따라오며 좁힌 화면들 (both)"""
        at = self.seat(fn, name, key)
        if at is None:
            return None
        rows = [(f, a) for f, a in self._index(fn["repo"]).get(at) or () if f["id"] != fn["id"]]
        if not at[0] and rows:
            mine = self._screens(fn, now)
            rows = [(f, a) for f, a in rows if not mine.isdisjoint(self._screens(f))]
        if key and name != "GLOBALS":                        # Box::$opts["cmd"]: 다른 칸에 담은 것은 뺀다
            rows = [(f, a) for f, a in rows if a.get("key", key) == key]
        return rows[:_MOST]

    def both(self, fn: dict, other: dict, now: frozenset | None = None) -> frozenset:
        """두 함수의 파일이 함께 도는 화면들"""
        return self._screens(fn, now) & self._screens(other)

    def _screens(self, fn: dict, now: frozenset | None = None) -> frozenset:
        """이 함수의 파일이 도는 화면들: 이 파일 자신과, 거슬러 올라가며 이 파일을 불러들이는 파일들"""
        repo, file = fn["repo"], fn["file"]
        if (repo, file) not in self._tops:
            if repo not in self._ups:
                self._ups[repo] = {f["file"]: f["brought_by"] for f in self.g.funcs_in_repo(repo) if f.get("kind") == "file" and f.get("brought_by")}
            self._tops[(repo, file)] = _walk(file, self._ups[repo])
        return self._tops[(repo, file)] if now is None else self._tops[(repo, file)] & now


def _walk(start: str, step: dict) -> frozenset:
    seen, work = {start}, [start]
    while work and len(seen) < 5000:
        new = [x for x in dict.fromkeys(step.get(work.pop()) or ()) if x not in seen]
        seen.update(new)
        work += new
    return frozenset(seen)
