"""호출 기록이 g.calls 의 몇 번째인가: 적힌 자리(cid)로, 또는 기록 자체로 찾는다.

호출이 2백만 개인 앱에서는 모두 적어 둔 표만 몇백 MB 다. 묻는 파일의 것만 만들고, 많아지면 오래 안 물은 파일부터 버린다.
"""
from __future__ import annotations

from collections import defaultdict

MOST = 400_000                       # 한 번에 들고 있을 호출 수 (이보다 작은 저장소는 버리는 일이 없다)


class CallNos:
    def __init__(self, g):
        self.g, self.runs, self.near, self.held = g, defaultdict(list), {}, 0          # runs: (레포, 파일) → [[처음, 끝), …]
        who = at = run = None
        for i, c in enumerate(g.calls):
            if c["caller"] != who:
                who = c["caller"]
                fn = g.funcs.get(who)
                k = (fn["repo"], fn["file"]) if fn else None
                if k != at or run is None:
                    at, run = k, [i, i]
                    if k:
                        self.runs[k].append(run)
            run[1] = i + 1

    def __getstate__(self):
        return {**self.__dict__, "near": {}, "held": 0}              # 객체 번호(id)는 다시 읽으면 달라진다

    def calls(self, repo: str, file: str):
        """그 파일의 (번호, 호출) 들"""
        for a, z in self.runs.get((repo, file), ()):
            for i in range(a, z):
                yield i, self.g.calls[i]

    def _file(self, repo: str, file: str) -> tuple[dict, dict]:
        got = self.near.pop((repo, file), None)
        if got is None:
            got = {}, {}
            for i, c in self.calls(repo, file):
                got[1][id(c)] = i
                if c.get("cid"):
                    got[0][c["cid"]] = i
            self.held += len(got[1])
            while self.held > MOST and self.near:
                self.held -= len(self.near.pop(next(iter(self.near)))[1])
        self.near[(repo, file)] = got
        return got

    def get(self, k: tuple) -> int | None:
        """(레포, 파일, 자리 cid) 에 적힌 호출의 번호"""
        return self._file(k[0], k[1])[0].get(k[2])

    def of(self, c: dict) -> int | None:
        """이 호출 기록의 번호"""
        fn = self.g.funcs.get(c["caller"])
        return self._file(fn["repo"], fn["file"])[1].get(id(c)) if fn else None
