"""저장소가 쓰는 라이브러리를 package.json 에서 읽는다.

find · findOne · where 처럼 이름이 흔한 기능이 어느 라이브러리의 것인지 가리는 데 쓴다. 몽고DB 라면 조건에 {"$ne": null} 을 넣어 지나갈 수 있지만,
SQL 만 쓰는 저장소(TypeORM · Prisma · Knex)에서는 그 글자가 연산자로 읽히지 않는다.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..common import read_text, walk_files

_MONGO = {"mongoose", "mongodb", "monk", "typegoose", "nedb", "nedb-promises", "camo", "minimongo", "marsdb", "nano", "rxdb", "couchbase", "ottoman", "keystone", "payload", "linvodb3",
          "tingodb", "lokijs", "promised-mongo", "strapi", "sails", "loopback", "waterline", "meteor", "parse-server", "directus", "acebase", "arangojs", "mingo", "sift"}
_MONGO_HEAD = ("mongo", "@typegoose/", "@nestjs/mongoose", "@seald-io/nedb", "pouchdb", "sails-", "loopback-", "@loopback/", "@mikro-orm/mongodb", "strapi-", "@strapi/", "@payloadcms/",
               "@keystonejs/", "meteor-", "@feathersjs/mongo", "@databases/mongo", "@shelf/jest-mongodb", "agenda")
_SQL = {"typeorm", "sequelize", "sequelize-typescript", "@sequelize/core", "prisma", "@prisma/client", "knex", "mikro-orm", "@mikro-orm/core", "objection", "bookshelf", "pg", "pg-promise",
        "mysql", "mysql2", "mariadb", "sqlite3", "better-sqlite3", "drizzle-orm", "kysely", "slonik", "massive", "mssql", "tedious", "oracledb", "@nestjs/typeorm", "@nestjs/sequelize"}


class Libs:
    def __init__(self, root):
        self.root, self._js = Path(root), {}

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
        if any(old(v) for v in libs.get("sequelize", ())):             # 5 버전 전의 Sequelize 는 {"$gt": 0} 을 연산자로 읽는다
            return ""
        return " · ".join(sorted(k for k in libs if k in _SQL)[:3])


def old(said: str) -> bool:
    """적힌 버전이 5 보다 낮은가: ^4.13.10 · ~3.0 · 4.x. 읽지 못하면 낮다고 본다"""
    n = said.lstrip("^~>=v ").split(".")[0].split("-")[0].strip()
    return not n.isdigit() or int(n) < 5
