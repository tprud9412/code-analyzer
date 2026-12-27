"""저장소가 쓰는 라이브러리를 package.json 에서 읽는다.

find · findOne · where 처럼 이름이 흔한 기능이 어느 라이브러리의 것인지 가리는 데 쓴다. 몽고DB 라면 조건에 {"$ne": null} 을 넣어 지나갈 수 있지만,
SQL 만 쓰는 저장소(TypeORM · Knex · 5 버전부터의 Sequelize)에서는 그 글자가 연산자로 읽히지 않는다. Prisma 는 연산자 이름이 기호 없는 보통 낱말이다: {"not": ""}
"""
from __future__ import annotations

import json
from pathlib import Path

from ..common import read_text, walk_files
from .queries import cells

_MONGO = {"mongoose", "mongodb", "monk", "typegoose", "nedb", "nedb-promises", "camo", "minimongo", "marsdb", "nano", "rxdb", "couchbase", "ottoman", "keystone", "payload", "linvodb3",
          "tingodb", "lokijs", "promised-mongo", "strapi", "sails", "loopback", "waterline", "meteor", "parse-server", "directus", "acebase", "arangojs", "mingo", "sift"}
_MONGO_HEAD = ("mongo", "@typegoose/", "@nestjs/mongoose", "@seald-io/nedb", "pouchdb", "sails-", "loopback-", "@loopback/", "@mikro-orm/mongodb", "strapi-", "@strapi/", "@payloadcms/",
               "@keystonejs/", "meteor-", "@feathersjs/mongo", "@databases/mongo", "@shelf/jest-mongodb", "agenda")
_SQL = {"typeorm", "sequelize", "sequelize-typescript", "@sequelize/core", "prisma", "@prisma/client", "knex", "mikro-orm", "@mikro-orm/core", "objection", "bookshelf", "pg", "pg-promise",
        "mysql", "mysql2", "mariadb", "sqlite3", "better-sqlite3", "drizzle-orm", "kysely", "slonik", "massive", "mssql", "tedious", "oracledb", "@nestjs/typeorm", "@nestjs/sequelize"}


class Libs:
    def __init__(self, root):
        self.root, self._js, self._alias = Path(root), {}, {}

    def js(self, repo: str) -> dict:
        """저장소의 package.json 들에 적힌 라이브러리 → 버전들 (node_modules 는 보지 않는다)"""
        if repo not in self._js:
            got = self._js[repo] = {}
            for f in walk_files(self.root / repo):
                if f.name != "package.json":
                    continue
                try:
                    doc = json.loads(read_text(f) or "{}")
                except ValueError:
                    continue
                for part in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies") if isinstance(doc, dict) else ():
                    for k, v in (doc[part].items() if isinstance(doc.get(part), dict) else ()):
                        got.setdefault(k.lower(), set()).add(str(v))
        return self._js[repo]

    def only_sql(self, repo: str) -> str:
        """몽고DB 계열은 없고 SQL 라이브러리만 쓰는 저장소면 그 이름들. 아니거나 모르면 "" """
        libs = self.js(repo)
        if any(k in _MONGO or k.startswith(_MONGO_HEAD) for k in libs):
            return ""
        if self.aliased(repo):
            return ""
        return " · ".join(sorted(k for k in libs if k in _SQL)[:3])

    def aliased(self, repo: str) -> bool:
        """Sequelize 가 {"$gt": 0} 을 연산자로 읽는가: 5 버전 전이거나, 글자로 적은 연산자를 다시 켜 두었다(operatorsAliases)"""
        libs = self.js(repo)
        if any(old(v) for v in libs.get("sequelize", ())):
            return True
        if repo not in self._alias:
            self._alias[repo] = False
            for f in walk_files(self.root / repo) if any("sequelize" in k for k in libs) else ():
                if f.suffix in (".js", ".ts", ".cjs", ".mjs", ".json") and f.stat().st_size < 200_000 and "operatorsAliases" in (s := read_text(f) or "") and any(
                        not x.lstrip(" \"':").startswith(("false", "0")) for x in s.split("operatorsAliases")[1:]):
                    self._alias[repo] = True
                    break
        return self._alias[repo]

    def by_where(self, repo: str, text: str) -> str:
        """조건을 where 칸에 담는 SQL 라이브러리의 조회면 그 이름: User.findOne({ where: { id: x } }). 몽고DB 는 조건을 칸 없이 그대로 넘긴다"""
        libs = self.js(repo)
        if not any(k == "where" for k, _v in cells(text)):
            return ""
        if any("sequelize" in k for k in libs):
            return "" if self.aliased(repo) else "Sequelize"
        return "TypeORM" if "typeorm" in libs and "mongodb" not in libs else ""

    def home(self, repo: str, file: str) -> str:
        """이 파일이 속한 꾸러미의 폴더: 위로 올라가며 처음 만나는 package.json 의 자리"""
        at = Path(file).parent
        while str(at) not in (".", "") and not (self.root / repo / at / "package.json").is_file():
            at = at.parent
        return at.as_posix()

    def prisma(self, repo: str) -> bool:
        return any(k == "prisma" or k.startswith("@prisma/") for k in self.js(repo))


def old(said: str) -> bool:
    """적힌 버전이 5 보다 낮은가: ^4.13.10 · ~3.0 · 4.x. 읽지 못하면 낮다고 본다"""
    n = said.lstrip("^~>=v ").split(".")[0].split("-")[0].strip()
    return not n.isdigit() or int(n) < 5
