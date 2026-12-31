"""passby_test.py 가 함께 돌리는 표본: 물어보고 그 답을 보지 않는 확인 · 이 기록과 이어지지 않은 EXISTS · 요청이 누구인지를 바꿔 정하는 것 ·
로그인한 사람으로 만든 저장소 객체. 이 시험을 위해 지어낸 것이고, 답을 적는 법은 passby_test.py 의 첫머리에 있다."""

SRC = {
    "heed-chi": {
        "go.mod": "module example.test/kiln\n\ngo 1.22\n\nrequire (\n\tgithub.com/go-chi/chi/v5 v5.0.12\n\tgithub.com/jmoiron/sqlx v1.3.5\n)\n",
        "web/routes.go": '''package web

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"example.test/kiln/store"
)

type Handler struct {
	db *store.DB
}

func (h *Handler) Routes() http.Handler {
	r := chi.NewRouter()
	r.Use(h.signedIn)

	r.Get("/a/glazes/{glazeID}", h.glazeA)
	r.Get("/b/glazes/{glazeID}", h.glazeB)
	r.Get("/c/glazes/{glazeID}", h.glazeC)
	r.With(h.glazeOwner).Put("/d/glazes/{glazeID}", h.glazeD)

	r.Route("/e/kilns", func(r chi.Router) {
		r.Use(h.kilnOwner)
		r.Put("/{kilnID}", h.kilnE)
	})
	r.Route("/f/kilns/{kilnID}", func(r chi.Router) {
		r.Use(h.kilnOwner)
		r.Put("/", h.kilnF)
	})
	r.Route("/g/kilns", func(r chi.Router) {
		r.With(h.kilnOwner).Put("/{kilnID}", h.kilnG)
	})

	r.Delete("/h/firings/{firingID}", h.firingH)
	r.Delete("/i/firings/{firingID}", h.firingI)
	r.Delete("/j/firings/{firingID}", h.firingJ)

	r.Get("/k/reports/{reportID}", h.reportK)
	r.Get("/l/reports/{reportID}", h.reportL)

	r.Post("/m/notes/{noteID}", h.noteM)
	r.Post("/n/notes/{noteID}", h.noteN)
	return r
}
''',
        "web/auth.go": '''package web

import (
	"context"
	"net/http"
	"strings"
)

type memberKey struct{}

type Member struct {
	ID    int64
	Staff bool
}

func memberFrom(ctx context.Context) Member {
	m, _ := ctx.Value(memberKey{}).(Member)
	return m
}

func (h *Handler) signedIn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		id, staff, err := h.db.Session(r.Context(), token)
		if err != nil {
			http.Error(w, "sign in", http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), memberKey{}, Member{ID: id, Staff: staff})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
''',
        "web/guards.go": '''package web

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func (h *Handler) glazeOwner(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mine, err := h.db.HasGlaze(r.Context(), number(r, "glazeID"), memberFrom(r.Context()).ID)
		switch {
		case err != nil:
			http.Error(w, "try later", http.StatusInternalServerError)
		case !mine:
			http.Error(w, "no such glaze", http.StatusNotFound)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

func (h *Handler) kilnOwner(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if chi.URLParam(r, "kilnID") == "" {
			next.ServeHTTP(w, r)
			return
		}
		kiln, err := h.db.Kiln(r.Context(), number(r, "kilnID"))
		if err != nil {
			http.Error(w, "no such kiln", http.StatusNotFound)
			return
		}
		if kiln.OwnerID != memberFrom(r.Context()).ID {
			http.Error(w, "not yours", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
''',
        "web/handlers.go": '''package web

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
)

func number(r *http.Request, name string) int64 {
	n, _ := strconv.ParseInt(chi.URLParam(r, name), 10, 64)
	return n
}

func show(w http.ResponseWriter, v any, err error) {
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(v)
}

// 열림 GET /a/glazes/{glazeID} [답을 보지] 예 · 아니오를 버리고 오류만 본다
func (h *Handler) glazeA(w http.ResponseWriter, r *http.Request) {
	glazeID := number(r, "glazeID")
	if _, err := h.db.HasGlaze(r.Context(), glazeID, memberFrom(r.Context()).ID); err != nil {
		http.Error(w, "try later", http.StatusInternalServerError)
		return
	}
	glaze, err := h.db.Glaze(r.Context(), glazeID)
	show(w, glaze, err)
}

// 막힘 GET /b/glazes/{glazeID} 답을 본다
func (h *Handler) glazeB(w http.ResponseWriter, r *http.Request) {
	glazeID := number(r, "glazeID")
	mine, err := h.db.HasGlaze(r.Context(), glazeID, memberFrom(r.Context()).ID)
	if err != nil || !mine {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	glaze, err := h.db.Glaze(r.Context(), glazeID)
	show(w, glaze, err)
}

// 막힘 GET /c/glazes/{glazeID} 없으면 오류로 답하는 함수다
func (h *Handler) glazeC(w http.ResponseWriter, r *http.Request) {
	glazeID := number(r, "glazeID")
	if _, err := h.db.OwnedGlaze(r.Context(), glazeID, memberFrom(r.Context()).ID); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	glaze, err := h.db.Glaze(r.Context(), glazeID)
	show(w, glaze, err)
}

// 막힘 PUT /d/glazes/{glazeID} 앞에 선 함수가 switch 로 가른다
func (h *Handler) glazeD(w http.ResponseWriter, r *http.Request) {
	err := h.db.RenameGlaze(r.Context(), number(r, "glazeID"), r.FormValue("name"))
	show(w, "ok", err)
}

// 열림 PUT /e/kilns/{kilnID} chi 의 Use 는 주소를 고르기 전에 돌아서 번호가 비어 있다
func (h *Handler) kilnE(w http.ResponseWriter, r *http.Request) {
	err := h.db.SetKiln(r.Context(), number(r, "kilnID"), r.FormValue("label"))
	show(w, "ok", err)
}

// 막힘 PUT /f/kilns/{kilnID} 번호가 묶음의 주소에 있다
func (h *Handler) kilnF(w http.ResponseWriter, r *http.Request) {
	err := h.db.LabelKiln(r.Context(), number(r, "kilnID"), r.FormValue("label"))
	show(w, "ok", err)
}

// 막힘 PUT /g/kilns/{kilnID} With 는 주소를 고른 다음에 돈다
func (h *Handler) kilnG(w http.ResponseWriter, r *http.Request) {
	err := h.db.MarkKiln(r.Context(), number(r, "kilnID"), r.FormValue("label"))
	show(w, "ok", err)
}

// 열림 DELETE /h/firings/{firingID} 어느 공방이든 관리자이면 참이다
func (h *Handler) firingH(w http.ResponseWriter, r *http.Request) {
	gone, err := h.db.DropFiring(r.Context(), number(r, "firingID"), memberFrom(r.Context()).ID)
	if err == nil && !gone {
		http.Error(w, "managers only", http.StatusForbidden)
		return
	}
	show(w, gone, err)
}

// 막힘 DELETE /i/firings/{firingID} 그 기록의 공방에서 관리자인지 본다
func (h *Handler) firingI(w http.ResponseWriter, r *http.Request) {
	gone, err := h.db.RemoveFiring(r.Context(), number(r, "firingID"), memberFrom(r.Context()).ID)
	if err == nil && !gone {
		http.Error(w, "managers only", http.StatusForbidden)
		return
	}
	show(w, gone, err)
}

// 막힘 DELETE /j/firings/{firingID} 안쪽에서 같은 번호로 다시 찾는다
func (h *Handler) firingJ(w http.ResponseWriter, r *http.Request) {
	gone, err := h.db.CancelFiring(r.Context(), number(r, "firingID"), memberFrom(r.Context()).ID)
	if err == nil && !gone {
		http.Error(w, "managers only", http.StatusForbidden)
		return
	}
	show(w, gone, err)
}

// actingMember lets partners look at the studio of a customer.
func actingMember(r *http.Request) int64 {
	if v := r.Header.Get("X-Acting-For"); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			return id
		}
	}
	return memberFrom(r.Context()).ID
}

// supportedMember lets the staff look at the studio of a customer.
func supportedMember(r *http.Request) int64 {
	me := memberFrom(r.Context())
	if v := r.Header.Get("X-Acting-For"); v != "" && me.Staff {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			return id
		}
	}
	return me.ID
}

// 열림 GET /k/reports/{reportID} 헤더로 누구인지를 바꿔 적는다
func (h *Handler) reportK(w http.ResponseWriter, r *http.Request) {
	report, err := h.db.Report(r.Context(), number(r, "reportID"), actingMember(r))
	show(w, report, err)
}

// 막힘 GET /l/reports/{reportID} 직원만 바꿔 적을 수 있다
func (h *Handler) reportL(w http.ResponseWriter, r *http.Request) {
	report, err := h.db.Report(r.Context(), number(r, "reportID"), supportedMember(r))
	show(w, report, err)
}

// 막힘 POST /m/notes/{noteID} 로그인한 사람의 것만 고치는 저장소다
func (h *Handler) noteM(w http.ResponseWriter, r *http.Request) {
	shelf := h.db.ShelfOf(memberFrom(r.Context()).ID)
	note, err := shelf.Rewrite(r.Context(), number(r, "noteID"), r.FormValue("text"))
	show(w, note, err)
}

// 열림 POST /n/notes/{noteID} 저장소의 주인을 요청이 적어 보낸다
func (h *Handler) noteN(w http.ResponseWriter, r *http.Request) {
	owner, _ := strconv.ParseInt(r.FormValue("ownerId"), 10, 64)
	shelf := h.db.ShelfOf(owner)
	note, err := shelf.Rewrite(r.Context(), number(r, "noteID"), r.FormValue("text"))
	show(w, note, err)
}
''',
        "store/store.go": '''package store

import (
	"context"

	"github.com/jmoiron/sqlx"
)

type DB struct {
	x *sqlx.DB
}

type Glaze struct {
	ID     int64  `db:"id"`
	Name   string `db:"name"`
	Recipe string `db:"recipe"`
}

type Kiln struct {
	ID      int64  `db:"id"`
	OwnerID int64  `db:"owner_id"`
	Label   string `db:"label"`
}

type Report struct {
	ID   int64  `db:"id"`
	Body string `db:"body"`
}

type Note struct {
	ID   int64  `db:"id"`
	Text string `db:"text"`
}

func (d *DB) Session(ctx context.Context, token string) (int64, bool, error) {
	var row struct {
		ID    int64 `db:"member_id"`
		Staff bool  `db:"staff"`
	}
	err := d.x.GetContext(ctx, &row, `SELECT member_id, staff FROM sessions WHERE token = $1 AND expires_at > now()`, token)
	return row.ID, row.Staff, err
}

func (d *DB) HasGlaze(ctx context.Context, glazeID, memberID int64) (bool, error) {
	var has bool
	err := d.x.GetContext(ctx, &has, `SELECT EXISTS (SELECT 1 FROM glazes WHERE id = $1 AND owner_id = $2)`, glazeID, memberID)
	return has, err
}

func (d *DB) OwnedGlaze(ctx context.Context, glazeID, memberID int64) (int64, error) {
	var id int64
	err := d.x.GetContext(ctx, &id, `SELECT id FROM glazes WHERE id = $1 AND owner_id = $2`, glazeID, memberID)
	return id, err
}

func (d *DB) Glaze(ctx context.Context, glazeID int64) (*Glaze, error) {
	var g Glaze
	err := d.x.GetContext(ctx, &g, `SELECT id, name, recipe FROM glazes WHERE id = $1`, glazeID)
	return &g, err
}

func (d *DB) RenameGlaze(ctx context.Context, glazeID int64, name string) error {
	_, err := d.x.ExecContext(ctx, `UPDATE glazes SET name = $2 WHERE id = $1`, glazeID, name)
	return err
}

func (d *DB) Kiln(ctx context.Context, kilnID int64) (*Kiln, error) {
	var k Kiln
	err := d.x.GetContext(ctx, &k, `SELECT id, owner_id, label FROM kilns WHERE id = $1`, kilnID)
	return &k, err
}

func (d *DB) SetKiln(ctx context.Context, kilnID int64, label string) error {
	_, err := d.x.ExecContext(ctx, `UPDATE kilns SET label = $2 WHERE id = $1`, kilnID, label)
	return err
}

func (d *DB) LabelKiln(ctx context.Context, kilnID int64, label string) error {
	_, err := d.x.ExecContext(ctx, `UPDATE kilns SET label = $2, relabelled = true WHERE id = $1`, kilnID, label)
	return err
}

func (d *DB) MarkKiln(ctx context.Context, kilnID int64, label string) error {
	_, err := d.x.ExecContext(ctx, `UPDATE kilns SET mark = $2 WHERE id = $1`, kilnID, label)
	return err
}

func (d *DB) DropFiring(ctx context.Context, firingID, memberID int64) (bool, error) {
	res, err := d.x.ExecContext(ctx, `
		DELETE FROM firings
		 WHERE id = $1
		   AND EXISTS (SELECT 1 FROM studio_members WHERE member_id = $2 AND role = 'manager')`, firingID, memberID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (d *DB) RemoveFiring(ctx context.Context, firingID, memberID int64) (bool, error) {
	res, err := d.x.ExecContext(ctx, `
		DELETE FROM firings f
		 WHERE f.id = $1
		   AND EXISTS (SELECT 1 FROM studio_members s WHERE s.studio_id = f.studio_id AND s.member_id = $2 AND s.role = 'manager')`, firingID, memberID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (d *DB) CancelFiring(ctx context.Context, firingID, memberID int64) (bool, error) {
	res, err := d.x.ExecContext(ctx, `
		UPDATE firings SET cancelled = true
		 WHERE id = $1
		   AND EXISTS (SELECT 1 FROM firing_members WHERE firing_id = $1 AND member_id = $2)`, firingID, memberID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (d *DB) Report(ctx context.Context, reportID, memberID int64) (*Report, error) {
	var out Report
	err := d.x.GetContext(ctx, &out, `SELECT id, body FROM reports WHERE id = $1 AND member_id = $2`, reportID, memberID)
	return &out, err
}

type Shelf struct {
	x      *sqlx.DB
	holder int64
}

func (d *DB) ShelfOf(memberID int64) *Shelf {
	return &Shelf{x: d.x, holder: memberID}
}

func (s *Shelf) Rewrite(ctx context.Context, noteID int64, text string) (*Note, error) {
	var n Note
	err := s.x.GetContext(ctx, &n, `UPDATE notes SET text = $1 WHERE id = $2 AND written_by = $3 RETURNING id, text`, text, noteID, s.holder)
	return &n, err
}
''',
    },
    "heed-express": {
        "package.json": '{"name": "heed", "dependencies": {"express": "4", "pg": "8", "jsonwebtoken": "9"}}\n',
        "src/db.js": '''const { Pool } = require("pg");
const pool = new Pool();

async function holds(sheetId, memberId) {
  const { rows } = await pool.query("SELECT count(*)::int AS n FROM sheets WHERE id = $1 AND owner_id = $2", [sheetId, memberId]);
  return rows[0].n > 0;
}

async function mustHold(sheetId, memberId) {
  const { rows } = await pool.query("SELECT count(*)::int AS n FROM sheets WHERE id = $1 AND owner_id = $2", [sheetId, memberId]);
  if (rows[0].n === 0) throw new Error("not found");
}

class SheetShelf {
  constructor(db, holder) {
    this.db = db;
    this.holder = holder;
  }

  async rename(sheetId, title) {
    const { rowCount } = await this.db.query("UPDATE sheets SET title = $1 WHERE id = $2 AND owner_id = $3", [title, sheetId, this.holder]);
    return rowCount === 1;
  }
}

module.exports = { pool, holds, mustHold, SheetShelf };
''',
        "src/app.js": '''const express = require("express");
const jwt = require("jsonwebtoken");
const { pool, holds, mustHold, SheetShelf } = require("./db");

const app = express();
app.use(express.json());
app.use((req, res, next) => {
  try {
    req.user = jwt.verify(String(req.headers.authorization || "").slice(7), process.env.KEY);
    next();
  } catch (e) {
    res.sendStatus(401);
  }
});

const actingFor = (req) => req.get("x-acting-for") || req.user.id;

class Desk {
  get(req) {
    return req.query.as ? req.query.as : req.user.id;
  }
}
const desk = new Desk();

function supporting(req) {
  if (req.user.role === "admin" && req.get("x-acting-for")) return req.get("x-acting-for");
  return req.user.id;
}

// 열림 DELETE /a/sheets/:id [답을 보지] 물어보기만 한다
app.delete("/a/sheets/:id", async (req, res) => {
  await holds(req.params.id, req.user.id);
  await pool.query("DELETE FROM sheets WHERE id = $1", [req.params.id]);
  res.sendStatus(204);
});

// 막힘 DELETE /b/sheets/:id
app.delete("/b/sheets/:id", async (req, res) => {
  if (!(await holds(req.params.id, req.user.id))) return res.sendStatus(404);
  await pool.query("DELETE FROM sheets WHERE id = $1", [req.params.id]);
  res.sendStatus(204);
});

// 막힘 DELETE /c/sheets/:id 아니면 던지는 함수다
app.delete("/c/sheets/:id", async (req, res) => {
  await mustHold(req.params.id, req.user.id);
  await pool.query("DELETE FROM sheets WHERE id = $1", [req.params.id]);
  res.sendStatus(204);
});

// 열림 DELETE /d/sheets/:id 어느 모임이든 관리자이면 참이다
app.delete("/d/sheets/:id", async (req, res) => {
  const { rowCount } = await pool.query(
    "DELETE FROM sheets WHERE id = $1 AND EXISTS (SELECT 1 FROM members WHERE member_id = $2 AND role = 'admin')",
    [req.params.id, req.user.id],
  );
  res.sendStatus(rowCount ? 204 : 403);
});

// 막힘 DELETE /e/sheets/:id 그 기록의 모임에서 관리자인지 본다
app.delete("/e/sheets/:id", async (req, res) => {
  const { rowCount } = await pool.query(
    "DELETE FROM sheets WHERE id = $1 AND EXISTS (SELECT 1 FROM members m WHERE m.team_id = sheets.team_id AND m.member_id = $2 AND m.role = 'admin')",
    [req.params.id, req.user.id],
  );
  res.sendStatus(rowCount ? 204 : 403);
});

// 열림 GET /f/sheets/:id 누구인지를 헤더로 바꿔 적는다
app.get("/f/sheets/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM sheets WHERE id = $1 AND owner_id = $2", [req.params.id, actingFor(req)]);
  res.json(rows[0] || null);
});

// 막힘 GET /g/sheets/:id 관리자만 바꿔 적을 수 있다
app.get("/g/sheets/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM sheets WHERE id = $1 AND owner_id = $2", [req.params.id, supporting(req)]);
  res.json(rows[0] || null);
});

// 열림 GET /h/sheets/:id 요청이 주인을 적어 보내면 그것을 쓴다
app.get("/h/sheets/:id", async (req, res) => {
  const owner = req.query.owner || req.user.id;
  const { rows } = await pool.query("SELECT * FROM sheets WHERE id = $1 AND owner_id = $2", [req.params.id, owner]);
  res.json(rows[0] || null);
});

// 막힘 PUT /i/sheets/:id 로그인한 사람의 것만 고치는 객체다
app.put("/i/sheets/:id", async (req, res) => {
  const shelf = new SheetShelf(pool, req.user.id);
  res.json({ ok: await shelf.rename(req.params.id, req.body.title) });
});

// 열림 PUT /j/sheets/:id 객체의 주인을 요청이 적어 보낸다
app.put("/j/sheets/:id", async (req, res) => {
  const shelf = new SheetShelf(pool, req.body.owner);
  res.json({ ok: await shelf.rename(req.params.id, req.body.title) });
});

// 막힘 GET /k/sheets/:id 로그인한 사람이 먼저다
app.get("/k/sheets/:id", async (req, res) => {
  const who = req.user.id || req.query.member;
  const { rows } = await pool.query("SELECT * FROM sheets WHERE id = $1 AND owner_id = $2", [req.params.id, who]);
  res.json(rows[0] || null);
});

// 막힘 GET /l/sheets/:id 로그인했으면 언제나 바꿔 담는다
app.get("/l/sheets/:id", async (req, res) => {
  let who = req.query.member;
  if (req.user) who = req.user.id;
  const { rows } = await pool.query("SELECT * FROM sheets WHERE id = $1 AND owner_id = $2", [req.params.id, who]);
  res.json(rows[0] || null);
});

// 막힘 GET /m/sheets/:id 로그인하지 않았을 때만 바꿔 담는다
app.get("/m/sheets/:id", async (req, res) => {
  let who = req.user?.id;
  if (!who) who = req.query.member;
  const { rows } = await pool.query("SELECT * FROM sheets WHERE id = $1 AND owner_id = $2", [req.params.id, who]);
  res.json(rows[0] || null);
});

// 열림 GET /n/sheets/:id 적어 보내면 바꿔 담는다
app.get("/n/sheets/:id", async (req, res) => {
  let who = req.user.id;
  if (req.query.member) who = req.query.member;
  const { rows } = await pool.query("SELECT * FROM sheets WHERE id = $1 AND owner_id = $2", [req.params.id, who]);
  res.json(rows[0] || null);
});

// 열림 GET /o/sheets/:id 이름이 get 인 도우미가 적어 보낸 사람을 돌려준다
app.get("/o/sheets/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM sheets WHERE id = $1 AND owner_id = $2", [req.params.id, desk.get(req)]);
  res.json(rows[0] || null);
});

app.listen(3000);
''',
    },
    "heed-fastapi": {
        "requirements.txt": "fastapi==0.110\nsqlalchemy==2.0\npython-jose==3.3\n",
        "app/deps.py": '''from fastapi import Depends, Header, HTTPException
from jose import jwt
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import Member


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def current_member(authorization: str = Header(...), db: Session = Depends(get_db)) -> Member:
    claims = jwt.decode(authorization[7:], "k", algorithms=["HS256"])
    member = db.get(Member, claims["sub"])
    if member is None:
        raise HTTPException(status_code=401)
    return member
''',
        "app/db.py": '''from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

engine = create_engine("sqlite:///app.db")
SessionLocal = sessionmaker(bind=engine)
''',
        "app/models.py": '''from sqlalchemy import Column, ForeignKey, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class Member(Base):
    __tablename__ = "members"
    id = Column(Integer, primary_key=True)
    name = Column(String)


class Recipe(Base):
    __tablename__ = "recipes"
    id = Column(Integer, primary_key=True)
    cook_id = Column(Integer, ForeignKey("members.id"))
    title = Column(String)
''',
        "app/shelf.py": '''from sqlalchemy import text

from .models import Recipe


def is_cook(db, recipe_id: int, member_id: int) -> bool:
    return db.query(Recipe).filter(Recipe.id == recipe_id, Recipe.cook_id == member_id).count() > 0


class Shelf:
    def __init__(self, db, holder: int):
        self.db = db
        self.holder = holder

    def take(self, recipe_id: int):
        return self.db.query(Recipe).filter(Recipe.id == recipe_id, Recipe.cook_id == self.holder).one()


def drop_loose(db, recipe_id: int, member_id: int) -> int:
    done = db.execute(text("DELETE FROM recipes WHERE id = :id AND EXISTS (SELECT 1 FROM editors WHERE member_id = :me)"), {"id": recipe_id, "me": member_id})
    db.commit()
    return done.rowcount


def drop_tied(db, recipe_id: int, member_id: int) -> int:
    done = db.execute(text("DELETE FROM recipes WHERE id = :id AND EXISTS (SELECT 1 FROM editors e WHERE e.recipe_id = recipes.id AND e.member_id = :me)"), {"id": recipe_id, "me": member_id})
    db.commit()
    return done.rowcount
''',
        "app/main.py": '''from fastapi import Depends, FastAPI, Header, HTTPException

from .deps import current_member, get_db
from .models import Recipe
from .shelf import Shelf, drop_loose, drop_tied, is_cook

app = FastAPI()


# 열림 DELETE /a/recipes/{recipe_id} [답을 보지] 물어보기만 한다
@app.delete("/a/recipes/{recipe_id}")
def drop_a(recipe_id: int, db=Depends(get_db), member=Depends(current_member)):
    is_cook(db, recipe_id, member.id)
    db.query(Recipe).filter(Recipe.id == recipe_id).delete()
    db.commit()
    return {"ok": True}


# 막힘 DELETE /b/recipes/{recipe_id}
@app.delete("/b/recipes/{recipe_id}")
def drop_b(recipe_id: int, db=Depends(get_db), member=Depends(current_member)):
    if not is_cook(db, recipe_id, member.id):
        raise HTTPException(status_code=404)
    db.query(Recipe).filter(Recipe.id == recipe_id).delete()
    db.commit()
    return {"ok": True}


# 열림 DELETE /c/recipes/{recipe_id} 어느 글이든 편집자이면 참이다
@app.delete("/c/recipes/{recipe_id}")
def drop_c(recipe_id: int, db=Depends(get_db), member=Depends(current_member)):
    if not drop_loose(db, recipe_id, member.id):
        raise HTTPException(status_code=403)
    return {"ok": True}


# 막힘 DELETE /d/recipes/{recipe_id}
@app.delete("/d/recipes/{recipe_id}")
def drop_d(recipe_id: int, db=Depends(get_db), member=Depends(current_member)):
    if not drop_tied(db, recipe_id, member.id):
        raise HTTPException(status_code=403)
    return {"ok": True}


# 열림 GET /e/recipes/{recipe_id} 헤더로 누구인지를 바꿔 적는다
@app.get("/e/recipes/{recipe_id}")
def show_e(recipe_id: int, x_acting_for: int | None = Header(None), db=Depends(get_db), member=Depends(current_member)):
    who = x_acting_for or member.id
    recipe = db.query(Recipe).filter(Recipe.id == recipe_id, Recipe.cook_id == who).first()
    if recipe is None:
        raise HTTPException(status_code=404)
    return recipe


# 막힘 GET /f/recipes/{recipe_id} 로그인한 사람의 것만 꺼내는 객체다
@app.get("/f/recipes/{recipe_id}")
def show_f(recipe_id: int, db=Depends(get_db), member=Depends(current_member)):
    return Shelf(db, member.id).take(recipe_id)


# 열림 GET /g/recipes/{recipe_id} 객체의 주인을 요청이 적어 보낸다
@app.get("/g/recipes/{recipe_id}")
def show_g(recipe_id: int, cook: int, db=Depends(get_db), member=Depends(current_member)):
    return Shelf(db, cook).take(recipe_id)
''',
    },
    "heed-spring": {
        "pom.xml": "<project><artifactId>heed</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>\n",
        "src/main/java/h/SecurityConfig.java": '''package h;

@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.anyRequest().authenticated());
        return http.build();
    }
}
''',
        "src/main/java/h/PlanRepository.java": '''package h;

public interface PlanRepository extends JpaRepository<Plan, Long> {
    boolean existsByIdAndOwnerId(Long id, Long ownerId);
    Optional<Plan> findByIdAndOwnerId(Long id, Long ownerId);
}
''',
        "src/main/java/h/PlanService.java": '''package h;

@Service
public class PlanService {
    private final PlanRepository plans;
    private final JdbcTemplate jdbc;

    PlanService(PlanRepository plans, JdbcTemplate jdbc) {
        this.plans = plans;
        this.jdbc = jdbc;
    }

    boolean owns(Long planId, Long memberId) {
        return plans.existsByIdAndOwnerId(planId, memberId);
    }

    void requireOwner(Long planId, Long memberId) {
        if (!plans.existsByIdAndOwnerId(planId, memberId)) {
            throw new AccessDeniedException("not yours");
        }
    }

    int dropLoose(Long planId, Long memberId) {
        return jdbc.update("DELETE FROM plan WHERE id = ? AND EXISTS (SELECT 1 FROM team_member WHERE member_id = ? AND role = 'LEAD')", planId, memberId);
    }

    int dropTied(Long planId, Long memberId) {
        return jdbc.update("DELETE FROM plan p WHERE p.id = ? AND EXISTS (SELECT 1 FROM team_member t WHERE t.team_id = p.team_id AND t.member_id = ? AND t.role = 'LEAD')", planId, memberId);
    }
}
''',
        "src/main/java/h/PlanController.java": '''package h;

@RestController
public class PlanController {
    private final PlanRepository plans;
    private final PlanService service;

    PlanController(PlanRepository plans, PlanService service) {
        this.plans = plans;
        this.service = service;
    }

    private Long actingFor(HttpServletRequest request, LoginMember me) {
        String given = request.getHeader("X-Acting-For");
        return given != null ? Long.valueOf(given) : me.getId();
    }

    // 열림 DELETE /a/plans/{id} [답을 보지] 물어보기만 한다
    @DeleteMapping("/a/plans/{id}")
    public void a(@PathVariable Long id, @AuthenticationPrincipal LoginMember me) {
        service.owns(id, me.getId());
        plans.deleteById(id);
    }

    // 막힘 DELETE /b/plans/{id}
    @DeleteMapping("/b/plans/{id}")
    public void b(@PathVariable Long id, @AuthenticationPrincipal LoginMember me) {
        if (!service.owns(id, me.getId())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        plans.deleteById(id);
    }

    // 막힘 DELETE /c/plans/{id} 아니면 던지는 함수다
    @DeleteMapping("/c/plans/{id}")
    public void c(@PathVariable Long id, @AuthenticationPrincipal LoginMember me) {
        service.requireOwner(id, me.getId());
        plans.deleteById(id);
    }

    // 열림 DELETE /d/plans/{id} [답을 보지] 저장소에 바로 물어보고 답을 버린다
    @DeleteMapping("/d/plans/{id}")
    public void d(@PathVariable Long id, @AuthenticationPrincipal LoginMember me) {
        plans.existsByIdAndOwnerId(id, me.getId());
        plans.deleteById(id);
    }

    // 열림 DELETE /e/plans/{id} 어느 팀이든 맡고 있으면 참이다
    @DeleteMapping("/e/plans/{id}")
    public void e(@PathVariable Long id, @AuthenticationPrincipal LoginMember me) {
        if (service.dropLoose(id, me.getId()) == 0) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
    }

    // 막힘 DELETE /f/plans/{id}
    @DeleteMapping("/f/plans/{id}")
    public void f(@PathVariable Long id, @AuthenticationPrincipal LoginMember me) {
        if (service.dropTied(id, me.getId()) == 0) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
    }

    // 열림 GET /g/plans/{id} 헤더로 누구인지를 바꿔 적는다
    @GetMapping("/g/plans/{id}")
    public Plan g(@PathVariable Long id, HttpServletRequest request, @AuthenticationPrincipal LoginMember me) {
        return plans.findByIdAndOwnerId(id, actingFor(request, me)).orElseThrow();
    }

    // 막힘 GET /h/plans/{id}
    @GetMapping("/h/plans/{id}")
    public Plan h(@PathVariable Long id, @AuthenticationPrincipal LoginMember me) {
        return plans.findByIdAndOwnerId(id, me.getId()).orElseThrow();
    }
}
''',
    },
    "heed-rails": {
        "Gemfile": 'source "https://rubygems.org"\ngem "rails", "~> 7.1"\n',
        "config/routes.rb": '''Rails.application.routes.draw do
  resources :hives, only: %i[show update destroy] do
    member do
      post :smoke
      post :split
      post :feed
      post :weigh
      post :label
      get :card
      get :map
      get :sheet
    end
  end
end
''',
        "app/models/hive.rb": '''class Hive < ApplicationRecord
  belongs_to :keeper
end
''',
        "app/controllers/application_controller.rb": '''class ApplicationController < ActionController::API
  before_action :authenticate_keeper!

  private

  attr_reader :current_keeper

  def authenticate_keeper!
    @current_keeper = KeeperSession.keeper_for(request)
    render json: { error: "please sign in" }, status: :unauthorized if @current_keeper.nil?
  end
end
''',
        "app/controllers/hives_controller.rb": '''class HivesController < ApplicationController
  before_action :find_hive
  before_action :keeper_only, only: :destroy
  before_action :ask_keeper, only: :smoke
  before_action :turn_away, only: :split
  before_action :turn_back, only: :feed
  before_action :stop_stranger, only: :weigh
  before_action :keeper_or_raise, only: :label, unless: :shared_link?
  before_action :keeper_or_raise, only: :card, unless: :public_season?
  before_action :only_if_found, only: :map
  before_action :note_stranger, only: :sheet

  # 열림 GET /hives/{id}
  def show
    render json: @hive
  end

  # 막힘 DELETE /hives/{id} 관계끼리 견준다. 로그인한 사람은 앞에서 담아 둔 것
  def destroy
    @hive.destroy!
    head :no_content
  end

  # 열림 POST /hives/{id}/smoke false 를 돌려줘도 레일스는 멈추지 않는다
  def smoke
    @hive.update!(smoked_at: Time.current)
    render json: @hive
  end

  # 막힘 POST /hives/{id}/split 답을 정하고 나온다
  def split
    @hive.update!(split_at: Time.current)
    render json: @hive
  end

  # 막힘 POST /hives/{id}/feed 본인이면 나오고 아니면 답을 정한다
  def feed
    @hive.update!(fed_at: Time.current)
    render json: @hive
  end

  # 막힘 POST /hives/{id}/weigh render 와 return 을 함께 적었다
  def weigh
    @hive.update!(weight: params[:weight])
    render json: @hive
  end

  # 열림 POST /hives/{id}/label 요청이 보낸 값이 있으면 확인을 건너뛴다
  def label
    @hive.update!(label: params[:label])
    render json: @hive
  end

  # 막힘 GET /hives/{id}/card 건너뛰는 때를 요청이 고르지 못한다
  def card
    render json: { name: @hive.name, notes: @hive.notes }
  end

  # 막힘 GET /hives/{id}/map 없는 벌통이면 그냥 나온다
  def map
    render json: { lat: @hive&.lat, lng: @hive&.lng }
  end

  # 열림 GET /hives/{id}/sheet 적어 두기만 한다
  def sheet
    render json: { honey: @hive.honey, notes: @hive.notes }
  end

  private

  def find_hive
    @hive = Hive.find_by(id: params[:id])
  end

  def shared_link?
    params[:share].present?
  end

  def public_season?
    Date.current.month == 6
  end

  def keeper_only
    head :not_found unless @hive.keeper == current_keeper
  end

  def ask_keeper
    return true if @hive.keeper_id == current_keeper.id

    logger.warn("hive #{@hive.id} asked by #{current_keeper.id}")
    false
  end

  def turn_away
    if @hive.keeper_id != current_keeper.id
      render json: { error: "forbidden" }, status: :forbidden
      return
    end
    logger.info("hive #{@hive.id} opened")
  end

  def turn_back
    return if @hive.keeper_id == current_keeper.id

    render json: { error: "forbidden" }, status: :forbidden
  end

  def stop_stranger
    render(json: { error: "forbidden" }, status: :forbidden) and return unless @hive.keeper_id == current_keeper.id
  end

  def keeper_or_raise
    return if @hive.keeper_id == current_keeper.id

    raise ActionController::Forbidden, "hive #{@hive.id}"
  end

  def only_if_found
    return if @hive.nil?

    head :forbidden unless @hive.keeper_id == current_keeper.id
  end

  def note_stranger
    return if @hive.keeper_id == current_keeper.id

    logger.warn("hive #{@hive.id} opened by #{current_keeper.id}")
  end
end
''',
    },
    "heed-bulk": {                                            # 한꺼번에 하는 일: 형제들은 고른 것마다 확인하는데 하나만 도우미에 사람을 넘기고 만다
        "requirements.txt": "Django==5.1\n",
        "vault/models.py": '''from django.conf import settings
from django.db import models


class Reel(models.Model):
    title = models.CharField(max_length=200)
    keeper = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)

    def can_be_changed(self, request):
        return self.keeper_id == request.user.id


class Crate(models.Model):
    title = models.CharField(max_length=200)
    keeper = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
''',
        "vault/checks.py": '''from django.core.exceptions import PermissionDenied


def check_reel_permissions(request, reels):
    for reel in reels:
        if not reel.can_be_changed(request):
            raise PermissionDenied
''',
        "vault/admin.py": '''from django.contrib import admin
from django.contrib.admin.utils import get_deleted_objects
from django.core.exceptions import PermissionDenied

from .checks import check_reel_permissions
from .models import Crate, Reel


class CrateAdmin(admin.ModelAdmin):
    actions = ["move_reels", "copy_reels", "press_reels", "drop_reels"]

    # 막힘 POST /admin/CrateAdmin/?action=move_reels
    def move_reels(self, request, reels, crates):
        check_reel_permissions(request, reels)
        reels.update(crate=crates.first())

    # 막힘 POST /admin/CrateAdmin/?action=copy_reels
    def copy_reels(self, request, reels, crates):
        check_reel_permissions(request, reels)
        for reel in reels:
            reel.pk = None
            reel.save()

    # 막힘 POST /admin/CrateAdmin/?action=press_reels
    def press_reels(self, request, reels, crates):
        check_reel_permissions(request, reels)
        reels.update(pressed=True)

    # 열림 POST /admin/CrateAdmin/?action=drop_reels [형제는 확인]
    def drop_reels(self, request, reels, crates):
        if not self.has_delete_permission(request):
            raise PermissionDenied
        gone, count, lacking, kept = get_deleted_objects(reels, request.user, self.admin_site)
        if request.POST.get("post"):
            if lacking:
                raise PermissionDenied
            inside = [crate.id for crate in crates]
            for reel in Reel.objects.filter(crate__in=inside):
                reel.delete()


admin.site.register(Crate, CrateAdmin)
''',
    },
    "heed-gather": {                                          # 내 목록과 견주지만, 덧붙여 보여 줄 이름을 고를 뿐이다
        "go.mod": "module example.test/wells\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgithub.com/jmoiron/sqlx v1.3.5\n)\n",
        "main.go": '''package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
)

type Handler struct {
	db *sqlx.DB
}

type Well struct {
	ID     string `db:"id" json:"id"`
	Name   string `db:"name" json:"name"`
	CrewID string `db:"crew_id" json:"crewId"`
}

type Crew struct {
	ID   string `db:"id"`
	Name string `db:"name"`
}

type Pump struct {
	WellID string `db:"well_id"`
	CrewID string `db:"crew_id"`
}

func routes(h *Handler) *gin.Engine {
	r := gin.New()
	wells := r.Group("/wells", h.signedIn)
	wells.GET("/:id/graph", h.graph)
	wells.GET("/:id/share", h.share)
	wells.GET("/:id/card", h.card)
	wells.GET("/:id/map", h.chart)
	wells.GET("/:id/log", h.log)
	return r
}

func (h *Handler) signedIn(c *gin.Context) {
	var userID string
	if err := h.db.Get(&userID, "SELECT user_id FROM sessions WHERE token = $1", c.GetHeader("Authorization")); err != nil {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	c.Set("userID", userID)
	c.Next()
}

func (h *Handler) crewsOf(userID string) []Crew {
	var crews []Crew
	_ = h.db.Select(&crews, "SELECT c.id, c.name FROM crews c JOIN crew_members m ON m.crew_id = c.id WHERE m.user_id = $1", userID)
	return crews
}

// 열림 GET /wells/{id}/graph
func (h *Handler) graph(c *gin.Context) {
	id := c.Param("id")
	var well Well
	if err := h.db.Get(&well, "SELECT id, name, crew_id FROM wells WHERE id = $1", id); err != nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	crews := h.crewsOf(c.GetString("userID"))
	var pumps []Pump
	_ = h.db.Select(&pumps, "SELECT well_id, crew_id FROM pumps WHERE well_id = $1", id)
	names := []string{}
	for _, pump := range pumps {
		for _, crew := range crews {
			if crew.ID == pump.CrewID {
				names = append(names, crew.Name)
				break
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"well": well, "crews": names})
}

// 막힘 GET /wells/{id}/share
func (h *Handler) share(c *gin.Context) {
	var well Well
	if err := h.db.Get(&well, "SELECT id, name, crew_id FROM wells WHERE id = $1", c.Param("id")); err != nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	mine := false
	for _, crew := range h.crewsOf(c.GetString("userID")) {
		if crew.ID == well.CrewID {
			mine = true
		}
	}
	if !mine {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(http.StatusOK, well)
}

func runs(well Well, crew Crew) bool {
	if well.CrewID == crew.ID {
		return true
	}
	return false
}

// 열림 GET /wells/{id}/map
func (h *Handler) chart(c *gin.Context) {
	var well Well
	if err := h.db.Get(&well, "SELECT id, name, crew_id FROM wells WHERE id = $1", c.Param("id")); err != nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	marks := []string{}
	for _, crew := range h.crewsOf(c.GetString("userID")) {
		if runs(well, crew) {
			marks = append(marks, crew.Name)
		}
	}
	c.JSON(http.StatusOK, gin.H{"well": well, "marks": marks})
}

// 막힘 GET /wells/{id}/log
func (h *Handler) log(c *gin.Context) {
	var well Well
	if err := h.db.Get(&well, "SELECT id, name, crew_id FROM wells WHERE id = $1", c.Param("id")); err != nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	for _, crew := range h.crewsOf(c.GetString("userID")) {
		if runs(well, crew) {
			c.JSON(http.StatusOK, well)
			return
		}
	}
	c.AbortWithStatus(http.StatusForbidden)
}

// 막힘 GET /wells/{id}/card
func (h *Handler) card(c *gin.Context) {
	var well Well
	if err := h.db.Get(&well, "SELECT id, name, crew_id FROM wells WHERE id = $1", c.Param("id")); err != nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	for _, crew := range h.crewsOf(c.GetString("userID")) {
		if crew.ID == well.CrewID {
			c.JSON(http.StatusOK, well)
			return
		}
	}
	c.AbortWithStatus(http.StatusForbidden)
}
''',
    },
    "heed-chosen": {                                          # 이름이 user · organization 이어도 이 주소 앞에서 보낸 번호로 고른 것이면 로그인한 사람이 아니다
        "go.mod": "module example.test/reef\n\ngo 1.22\n\nrequire (\n\tgithub.com/go-chi/chi/v5 v5.0.12\n\tgithub.com/jmoiron/sqlx v1.3.5\n)\n",
        "routes.go": '''package reef

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/jmoiron/sqlx"
)

type Handler struct {
	db *sqlx.DB
}

func (h *Handler) Routes() http.Handler {
	r := chi.NewRouter()

	r.With(h.sharingStation).Get("/open/{station}/bulletins/{bulletinID}", h.bulletin)

	r.Group(func(r chi.Router) {
		r.Use(h.signedIn)
		r.With(h.pickStation).Get("/stations/{station}/dives/{diveID}", h.dive)
		r.With(h.memberStation).Get("/stations/{station}/tanks/{tankID}", h.tank)
		r.With(h.myStation).Get("/own/buoys/{buoyID}", h.buoy)
		r.Route("/divers/{diverID}", func(r chi.Router) {
			r.Use(h.diverCtx)
			r.Get("/medical", h.medical)
			r.Get("/log", h.log)
			r.With(h.selfOnly).Get("/gear", h.gear)
		})
	})
	return r
}
''',
        "front.go": '''package reef

import (
	"context"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

type Station struct {
	ID    string `db:"id"`
	Slug  string `db:"slug"`
	Title string `db:"title"`
}

type User struct {
	ID        string `db:"id" json:"id"`
	Name      string `db:"name" json:"name"`
	Medical   string `db:"medical" json:"medical"`
	StationID string `db:"station_id" json:"stationId"`
}

func (h *Handler) signedIn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		viewer, err := h.verify(r.Context(), token)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), "viewer", viewer)))
	})
}

func (h *Handler) verify(ctx context.Context, token string) (*User, error) {
	var u User
	err := h.db.GetContext(ctx, &u, "SELECT u.* FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = $1 AND s.expires_at > now()", token)
	return &u, err
}

func (h *Handler) sharingStation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var all []Station
		if err := h.db.SelectContext(r.Context(), &all, "SELECT id, slug, title FROM stations WHERE shares_bulletins"); err != nil {
			http.Error(w, "stations", http.StatusInternalServerError)
			return
		}
		slug := chi.URLParam(r, "station")
		var found *Station
		for i := range all {
			if all[i].Slug == slug {
				found = &all[i]
				break
			}
		}
		if found == nil {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), "organization", *found)))
	})
}

func (h *Handler) pickStation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slug := chi.URLParam(r, "station")
		var chosen *Station
		for _, s := range h.stations(r.Context()) {
			if s.Slug == slug {
				s := s
				chosen = &s
			}
		}
		if chosen == nil {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), "organization", *chosen)))
	})
}

func (h *Handler) stations(ctx context.Context) []Station {
	var all []Station
	_ = h.db.SelectContext(ctx, &all, "SELECT id, slug, title FROM stations")
	return all
}

func (h *Handler) memberStation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		viewer := r.Context().Value("viewer").(*User)
		var s Station
		err := h.db.GetContext(r.Context(), &s, "SELECT s.id, s.slug, s.title FROM stations s JOIN station_members m ON m.station_id = s.id WHERE s.slug = $1 AND m.user_id = $2", chi.URLParam(r, "station"), viewer.ID)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), "organization", s)))
	})
}

func (h *Handler) myStation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		viewer := r.Context().Value("viewer").(*User)
		for _, s := range h.stations(r.Context()) {
			if s.ID == viewer.StationID {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), "organization", s)))
				return
			}
		}
		http.NotFound(w, r)
	})
}

func (h *Handler) diverCtx(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var u User
		if err := h.db.GetContext(r.Context(), &u, "SELECT id, name, medical, station_id FROM users WHERE id = $1", chi.URLParam(r, "diverID")); err != nil {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), "user", &u)))
	})
}

func (h *Handler) selfOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := r.Context().Value("user").(*User)
		viewer, _ := r.Context().Value("viewer").(*User)
		if user == nil || viewer == nil || user.ID != viewer.ID {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
''',
        "handlers.go": '''package reef

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
)

type Row struct {
	ID        string `db:"id" json:"id"`
	StationID string `db:"station_id" json:"stationId"`
	Body      string `db:"body" json:"body"`
}

func organization(r *http.Request) Station {
	return r.Context().Value("organization").(Station)
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// 열림 GET /open/{station}/bulletins/{bulletinID} [로그인을 보지]
func (h *Handler) bulletin(w http.ResponseWriter, r *http.Request) {
	org := organization(r)
	var row Row
	if err := h.db.GetContext(r.Context(), &row, "SELECT id, station_id, body FROM bulletins WHERE station_id = $1 AND id = $2", org.ID, chi.URLParam(r, "bulletinID")); err != nil {
		http.NotFound(w, r)
		return
	}
	reply(w, row)
}

// 열림 GET /stations/{station}/dives/{diveID}
func (h *Handler) dive(w http.ResponseWriter, r *http.Request) {
	org := organization(r)
	var row Row
	if err := h.db.GetContext(r.Context(), &row, "SELECT id, station_id, body FROM dives WHERE station_id = $1 AND id = $2", org.ID, chi.URLParam(r, "diveID")); err != nil {
		http.NotFound(w, r)
		return
	}
	reply(w, row)
}

// 막힘 GET /stations/{station}/tanks/{tankID}
func (h *Handler) tank(w http.ResponseWriter, r *http.Request) {
	org := organization(r)
	var row Row
	if err := h.db.GetContext(r.Context(), &row, "SELECT id, station_id, body FROM tanks WHERE station_id = $1 AND id = $2", org.ID, chi.URLParam(r, "tankID")); err != nil {
		http.NotFound(w, r)
		return
	}
	reply(w, row)
}

// 막힘 GET /own/buoys/{buoyID}
func (h *Handler) buoy(w http.ResponseWriter, r *http.Request) {
	org := organization(r)
	var row Row
	if err := h.db.GetContext(r.Context(), &row, "SELECT id, station_id, body FROM buoys WHERE station_id = $1 AND id = $2", org.ID, chi.URLParam(r, "buoyID")); err != nil {
		http.NotFound(w, r)
		return
	}
	reply(w, row)
}

// 열림 GET /divers/{diverID}/medical
func (h *Handler) medical(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*User)
	var rows []Row
	if err := h.db.SelectContext(r.Context(), &rows, "SELECT id, station_id, body FROM medical_notes WHERE user_id = $1", user.ID); err != nil {
		http.Error(w, "notes", http.StatusInternalServerError)
		return
	}
	reply(w, map[string]any{"diver": user, "notes": rows})
}

// 막힘 GET /divers/{diverID}/log
func (h *Handler) log(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*User)
	viewer := r.Context().Value("viewer").(*User)
	if user.ID != viewer.ID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var rows []Row
	if err := h.db.SelectContext(r.Context(), &rows, "SELECT id, station_id, body FROM dive_logs WHERE user_id = $1", user.ID); err != nil {
		http.Error(w, "logs", http.StatusInternalServerError)
		return
	}
	reply(w, rows)
}

// 막힘 GET /divers/{diverID}/gear
func (h *Handler) gear(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*User)
	var rows []Row
	if err := h.db.SelectContext(r.Context(), &rows, "SELECT id, station_id, body FROM gear WHERE user_id = $1", user.ID); err != nil {
		http.Error(w, "gear", http.StatusInternalServerError)
		return
	}
	reply(w, rows)
}
''',
    },
    "heed-vague": {                                           # 앞에서 담아 둔 것이 누구인지 읽지 못해도, 로그인을 보지 않는다고 말하지는 않는다
        "go.mod": '''module example.test/harbor

go 1.22

require (
	github.com/gorilla/mux v1.8.1
	github.com/jmoiron/sqlx v1.3.5
)
''',
        "security/context.go": '''package security

import (
	"context"
	"errors"
	"net/http"
)

type (
	contextKey int

	// RestrictedRequestContext is what a restricted request carries
	RestrictedRequestContext struct {
		IsAdmin  bool
		PersonID int
		Crews    []int
	}
)

const contextRestrictedRequest contextKey = iota

func storeRestrictedRequestContext(request *http.Request, requestContext *RestrictedRequestContext) context.Context {
	return context.WithValue(request.Context(), contextRestrictedRequest, requestContext)
}

// RetrieveRestrictedRequestContext returns what the bouncer stored
func RetrieveRestrictedRequestContext(request *http.Request) (*RestrictedRequestContext, error) {
	contextData := request.Context().Value(contextRestrictedRequest)
	if contextData == nil {
		return nil, errors.New("Unable to find restricted request data in request context")
	}
	return contextData.(*RestrictedRequestContext), nil
}
''',
        "security/bouncer.go": '''package security

import (
	"net/http"

	"example.test/harbor/store"
)

type Bouncer struct {
	Store  *store.Store
	Tokens *Tokens
}

func (b *Bouncer) Restricted(h http.Handler) http.Handler {
	h = b.withContext(h)
	h = b.withLogin(h)
	return h
}

func (b *Bouncer) withLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := b.Tokens.Parse(r.Header.Get("Authorization")); err != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (b *Bouncer) withContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := b.Tokens.Parse(r.Header.Get("Authorization"))
		if err != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		requestContext, err := b.newRestrictedContextRequest(data.PersonID)
		if err != nil {
			http.Error(w, "Unable to create restricted request context", http.StatusInternalServerError)
			return
		}
		next.ServeHTTP(w, r.WithContext(storeRestrictedRequestContext(r, requestContext)))
	})
}

func (b *Bouncer) newRestrictedContextRequest(personID int) (*RestrictedRequestContext, error) {
	crews, err := b.Store.CrewIDsOf(personID)
	return &RestrictedRequestContext{PersonID: personID, Crews: crews}, err
}
''',
        "security/tokens.go": '''package security

type TokenData struct {
	PersonID int
}

type Tokens struct {
	secret []byte
}

func (t *Tokens) Parse(header string) (*TokenData, error) {
	return parse(t.secret, header)
}
''',
        "store/store.go": '''package store

import "github.com/jmoiron/sqlx"

type Store struct {
	DB *sqlx.DB
}

type Crew struct {
	ID   int    `db:"id" json:"id"`
	Name string `db:"name" json:"name"`
}

func (s *Store) CrewIDsOf(personID int) ([]int, error) {
	var ids []int
	err := s.DB.Select(&ids, "SELECT crew_id FROM crew_members WHERE person_id = $1", personID)
	return ids, err
}

func (s *Store) Crews() ([]Crew, error) {
	var crews []Crew
	err := s.DB.Select(&crews, "SELECT id, name FROM crews")
	return crews, err
}
''',
        "api/handler.go": '''package api

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/gorilla/mux"

	"example.test/harbor/security"
	"example.test/harbor/store"
)

type Handler struct {
	*mux.Router
	store *store.Store
}

type gate interface {
	Restricted(http.Handler) http.Handler
}

func NewHandler(bouncer gate, s *store.Store) *Handler {
	h := &Handler{Router: mux.NewRouter(), store: s}
	router := h.NewRoute().Subrouter()
	router.Use(bouncer.Restricted)
	router.Handle("/crews", http.HandlerFunc(h.crewList)).Methods(http.MethodGet)
	return h
}

// 막힘 GET /crews
func (h *Handler) crewList(w http.ResponseWriter, r *http.Request) {
	crews, err := h.store.Crews()
	if err != nil {
		http.Error(w, "Unable to retrieve crews", http.StatusInternalServerError)
		return
	}
	securityContext, err := security.RetrieveRestrictedRequestContext(r)
	if err != nil {
		http.Error(w, "Unable to retrieve info from request context", http.StatusInternalServerError)
		return
	}
	mine := []store.Crew{}
	for _, crew := range crews {
		if securityContext.IsAdmin || slices.Contains(securityContext.Crews, crew.ID) {
			mine = append(mine, crew)
		}
	}
	_ = json.NewEncoder(w).Encode(mine)
}
''',
    },
}
