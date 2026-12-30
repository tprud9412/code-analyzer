"""주소가 어느 처리 함수로 가고, 그 주소가 문을 지나는지 스택마다 본다

  python tests/router_test.py          python tests/router_test.py chi      (하나만, 판정을 모두 찍는다)

여러 파일에 나뉜 라우터, 이름이 같은 처리 함수, 함수가 만들어 돌려준 라우터, 묶음 안의 묶음, 라우트보다 뒤에 적은 검사를 모았다.
SRC 의 한 덩이가 파일 하나다 (=== 경로). WANT: 묶음 → {"메서드 주소": (판정, 처리 함수)}. 여기 없는 주소가 나와도 틀린 것이다.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

sys.stdout.reconfigure(encoding="utf-8")
SRC, WANT = {}, {}
R, U, P = "REQUIRED", "UNKNOWN", "PUBLIC"

# Go gin: 다른 패키지의 생성자가 받은 묶음
SRC["gin"] = r'''
=== cmd/server/main.go
package main

import (
	"github.com/gin-gonic/gin"
	"harbor/internal/auth"
	"harbor/internal/boat"
	"harbor/internal/dock"
	"harbor/internal/store"
)

func main() {
	r := gin.New()
	db := store.Open()
	open := r.Group("/open")
	dock.Register(open, db)
	api := r.Group("/api/v1")
	api.Use(auth.Required())
	h := boat.NewHandler(boat.NewService(db))
	h.Routes(api.Group("/boats"))
	r.Run()
}
=== go.mod
module harbor
go 1.21
require github.com/gin-gonic/gin v1.9.0
=== internal/auth/auth.go
package auth

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func Required() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, err := jwt.Parse(c.GetHeader("Authorization"), key); err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}
=== internal/boat/handler.go
package boat

import "github.com/gin-gonic/gin"

type Handler struct {
	svc Service
}

func NewHandler(s Service) *Handler { return &Handler{svc: s} }

func (h *Handler) Routes(g *gin.RouterGroup) {
	g.GET("", h.List)
	g.DELETE("/:id", h.Remove)
}

func (h *Handler) List(c *gin.Context) { c.JSON(200, h.svc.Find(c.Query("name"))) }

func (h *Handler) Remove(c *gin.Context) { h.svc.Remove(c.Param("id")) }
=== internal/boat/service.go
package boat

import "harbor/internal/store"

type Service interface {
	Find(name string) []string
	Remove(id string)
}

type service struct{ db *store.DB }

func NewService(db *store.DB) Service { return &service{db: db} }

func (s *service) Find(name string) []string { return s.db.Find("boat", name) }

func (s *service) Remove(id string) { s.db.Remove("boat", id) }
=== internal/dock/dock.go
package dock

import (
	"github.com/gin-gonic/gin"
	"harbor/internal/store"
)

type api struct{ db *store.DB }

func Register(g *gin.RouterGroup, db *store.DB) {
	a := &api{db: db}
	g.GET("/docks", a.List)
	g.DELETE("/docks/:id", a.Remove)
}

func (a *api) List(c *gin.Context) { c.JSON(200, a.db.Find("dock", c.Query("name"))) }

func (a *api) Remove(c *gin.Context) { a.db.Remove("dock", c.Param("id")) }
=== internal/store/store.go
package store

import "database/sql"

type DB struct{ con *sql.DB }

func Open() *DB { return &DB{} }

func (d *DB) Find(table, name string) []string {
	rows, _ := d.con.Query("select name from " + table + " where name = '" + name + "'")
	return scan(rows)
}

func (d *DB) Remove(table, id string) { d.con.Exec("delete from "+table+" where id = ?", id) }

func scan(rows *sql.Rows) []string { return nil }
'''
WANT["gin"] = {
    "GET /api/v1/boats": (R, "internal/boat/handler.go Handler.List"),
    "DELETE /api/v1/boats/{id}": (R, "internal/boat/handler.go Handler.Remove"),
    "GET /open/docks": (U, "internal/dock/dock.go api.List"),
    "DELETE /open/docks/{id}": (U, "internal/dock/dock.go api.Remove"),
}

# Go chi: r.Route · r.With · r.Group
SRC["chi"] = r'''
=== go.mod
module harbor
go 1.21
require github.com/go-chi/chi/v5 v5.0.0
=== main.go
package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"harbor/web"
)

func main() {
	r := chi.NewRouter()
	r.Get("/health", web.Health)
	r.Group(func(r chi.Router) {
		r.Use(web.Login)
		r.Get("/boats", web.Boats)
		r.Mount("/admin", web.Admin())
	})
	r.Route("/open", func(r chi.Router) {
		r.Get("/docks", web.Docks)
	})
	http.ListenAndServe(":80", r)
}
=== web/web.go
package web

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func Login(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user(r) == nil {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func Admin() http.Handler {
	r := chi.NewRouter()
	r.Delete("/boats/{id}", Drop)
	return r
}

func Health(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }
func Boats(w http.ResponseWriter, r *http.Request)  { w.Write(all("boat")) }
func Docks(w http.ResponseWriter, r *http.Request)  { w.Write(all("dock")) }
func Drop(w http.ResponseWriter, r *http.Request)   { drop(chi.URLParam(r, "id")) }
'''
WANT["chi"] = {
    "DELETE /admin/boats/{id}": (R, "web/web.go Drop"),
    "GET /boats": (R, "web/web.go Boats"),
    "GET /health": (U, "web/web.go Health"),
    "GET /open/docks": (U, "web/web.go Docks"),
}

# Go net/http: 감싼 mux · ServeHTTP 구조체
SRC["gostd"] = r'''
=== auth/auth.go
package auth

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

func Login(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := jwt.Parse(r.Header.Get("Authorization"), key); err != nil {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { log.Println(r.URL); next.ServeHTTP(w, r) })
}

func Role(name string) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if roleOf(r) != name {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next(w, r)
		}
	}
}
=== go.mod
module harbor
go 1.22
require github.com/golang-jwt/jwt/v5 v1.0.0
=== main.go
package main

import (
	"log"
	"net/http"

	"harbor/auth"
)

type server struct{ db *DB }

func (s *server) handleList() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { w.Write(s.db.All()) }
}

func (s *server) drop(w http.ResponseWriter, r *http.Request) { s.db.Drop(r.PathValue("id")) }

type tides struct{ db *DB }

func (t tides) ServeHTTP(w http.ResponseWriter, r *http.Request) { t.db.Drop(r.FormValue("id")) }

func main() {
	s := &server{db: open()}
	api := http.NewServeMux()
	api.HandleFunc("GET /boats", s.handleList())
	api.HandleFunc("DELETE /boats/{id}", auth.Role("admin")(s.drop))
	api.Handle("POST /tides", tides{db: s.db})
	mux := http.NewServeMux()
	mux.Handle("/api/", http.StripPrefix("/api", auth.Login(api)))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.Handle("/open/tides", &tides{db: s.db})
	log.Fatal(http.ListenAndServe(":80", auth.Trace(mux)))
}
'''
WANT["gostd"] = {
    "GET /api/boats": (R, "main.go server.<anon>"),
    "DELETE /api/boats/{id}": (R, "main.go server.drop"),
    "POST /api/tides": (R, "main.go tides.ServeHTTP"),
    "GET /health": (U, "main.go route_GET_/health"),
    "ANY /open/tides": (U, "main.go tides.ServeHTTP"),
}

# Go net/http: 서버 전체를 감쌌다
SRC["gowhole"] = r'''
=== auth/auth.go
package auth

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

func Login(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := jwt.Parse(r.Header.Get("Authorization"), key); err != nil {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { log.Println(r.URL); next.ServeHTTP(w, r) })
}

func Role(name string) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if roleOf(r) != name {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next(w, r)
		}
	}
}
=== go.mod
module harbor
go 1.22
require github.com/golang-jwt/jwt/v5 v1.0.0
=== main.go
package main

import (
	"net/http"

	"harbor/auth"
	"harbor/web"
)

func main() {
	srv := &http.Server{Addr: ":80", Handler: auth.Login(web.Routes())}
	srv.ListenAndServe()
}
=== web/web.go
package web

import "net/http"

func Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/boats", list)
	return mux
}

func list(w http.ResponseWriter, r *http.Request) { w.Write(all()) }
'''
WANT["gowhole"] = {
    "ANY /boats": (R, "web/web.go list"),
}

# Go gorilla/mux: PathPrefix().Subrouter() 와 Use
SRC["gorilla"] = r'''
=== auth/auth.go
package auth

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

func Login(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := jwt.Parse(r.Header.Get("Authorization"), key); err != nil {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { log.Println(r.URL); next.ServeHTTP(w, r) })
}

func Role(name string) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if roleOf(r) != name {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next(w, r)
		}
	}
}
=== boat/boat.go
package boat

import (
	"net/http"

	"github.com/gorilla/mux"
)

type Handler struct{ db *DB }

func New(db *DB) *Handler { return &Handler{db: db} }

func (h *Handler) Register(r *mux.Router) {
	r.HandleFunc("", h.list).Methods("GET")
	r.HandleFunc("/{id}", h.drop).Methods("DELETE", "POST")
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) { w.Write(h.db.All()) }
func (h *Handler) drop(w http.ResponseWriter, r *http.Request) { h.db.Drop(mux.Vars(r)["id"]) }
=== dock/dock.go
package dock

import (
	"net/http"

	"github.com/gorilla/mux"
)

func Mount(r *mux.Router) { r.HandleFunc("/{id}", drop).Methods("DELETE") }

func drop(w http.ResponseWriter, r *http.Request) { store.Drop(mux.Vars(r)["id"]) }
=== go.mod
module harbor
go 1.22
require github.com/gorilla/mux v1.0.0
require github.com/golang-jwt/jwt/v5 v1.0.0
=== main.go
package main

import (
	"net/http"

	"github.com/gorilla/mux"
	"harbor/auth"
	"harbor/boat"
	"harbor/dock"
)

func main() {
	r := mux.NewRouter()
	v1 := r.PathPrefix("/v1").Subrouter()
	boat.New(db()).Register(v1.PathPrefix("/boats").Subrouter())
	dock.Mount(r.PathPrefix("/docks").Subrouter())
	v1.HandleFunc("/ping", ping).Methods(http.MethodGet)
	v1.Use(auth.Login)
	r.Path("/pong").Methods("GET").HandlerFunc(ping2)
	http.ListenAndServe(":80", r)
}

func ping(w http.ResponseWriter, r *http.Request)  {}
func ping2(w http.ResponseWriter, r *http.Request) {}
'''
WANT["gorilla"] = {
    "DELETE /docks/{id}": (U, "dock/dock.go drop"),
    "GET /pong": (U, "main.go ping2"),
    "GET /v1/boats": (R, "boat/boat.go Handler.list"),
    "DELETE,POST /v1/boats/{id}": (R, "boat/boat.go Handler.drop"),
    "GET /v1/ping": (R, "main.go ping"),
}

# Go echo: 묶음을 다른 파일의 메서드에 넘긴다
SRC["echo"] = r'''
=== go.mod
module harbor
go 1.22
require github.com/labstack/echo/v4 v1.0.0
require github.com/golang-jwt/jwt/v5 v1.0.0
=== server/routes.go
package server

import "github.com/labstack/echo/v4"

func (s *Server) boats() {
	s.api.GET("/boats", s.listBoats)
	s.open.GET("/boats/:id", s.oneBoat)
}

func (s *Server) docks() {
	g := s.api.Group("/docks")
	g.DELETE("/:id", s.dropDock)
	s.echo.DELETE("/docks/:id", s.dropOld)
}

func (s *Server) listBoats(c echo.Context) error { return c.JSON(200, s.db.All()) }
func (s *Server) oneBoat(c echo.Context) error   { return c.JSON(200, s.db.One(c.Param("id"))) }
func (s *Server) dropDock(c echo.Context) error  { return s.db.Drop(c.Param("id")) }
func (s *Server) dropOld(c echo.Context) error   { return s.db.Drop(c.Param("id")) }
=== server/server.go
package server

import (
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

type Server struct {
	echo *echo.Echo
	api  *echo.Group
	open *echo.Group
	db   *DB
}

func New(db *DB) *Server {
	s := &Server{echo: echo.New(), db: db}
	s.echo.Use(middleware.Logger())
	s.api = s.echo.Group("/api", mustLogin)
	s.open = s.echo.Group("/open")
	s.boats()
	s.docks()
	return s
}

func mustLogin(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if c.Get("user") == nil {
			return echo.ErrUnauthorized
		}
		return next(c)
	}
}
'''
WANT["echo"] = {
    "GET /api/boats": (R, "server/routes.go Server.listBoats"),
    "DELETE /api/docks/{id}": (R, "server/routes.go Server.dropDock"),
    "DELETE /docks/{id}": (U, "server/routes.go Server.dropOld"),
    "GET /open/boats/{id}": (U, "server/routes.go Server.oneBoat"),
}

# Go echo: 주소 없이 검사만 거는 묶음 · 다른 이름을 붙인 검사 함수 · 상수로 적은 묶음 주소
SRC["echo2"] = r'''
=== go.mod
module lists
go 1.22
require github.com/labstack/echo/v4 v1.0.0
=== main.go
package main

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

const apiPrefix = "/api"

type Auth struct{ db *DB }

func (a *Auth) Middleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if a.db.Session(c.Request()) == nil {
			return echo.NewHTTPError(http.StatusUnauthorized)
		}
		return next(c)
	}
}

func (a *Auth) Perm(next echo.HandlerFunc, name string) echo.HandlerFunc {
	return func(c echo.Context) error {
		if !a.db.Session(c.Request()).Has(name) {
			return echo.NewHTTPError(http.StatusForbidden)
		}
		return next(c)
	}
}

type App struct {
	auth *Auth
	db   *DB
}

func routes(e *echo.Echo, a *App) {
	{
		g := e.Group("", a.auth.Middleware)
		g.GET("/lists", a.lists)
	}
	{
		pm := a.auth.Perm
		g := e.Group("")
		g.DELETE("/lists/:id", pm(a.drop, "lists:manage"))
		g.GET("/health", a.health)
	}
	{
		g := e.Group(apiPrefix, a.auth.Middleware)
		g.GET("/subs", a.subs)
	}
}

func (a *App) lists(c echo.Context) error  { return c.JSON(200, a.db.Lists()) }
func (a *App) drop(c echo.Context) error   { return a.db.Drop(c.Param("id")) }
func (a *App) subs(c echo.Context) error   { return c.JSON(200, a.db.Subs()) }
func (a *App) health(c echo.Context) error { return c.JSON(200, a.db.Ping()) }

func main() {
	e := echo.New()
	routes(e, newApp())
	e.Start(":80")
}
'''
WANT["echo2"] = {
    "GET /lists": (R, "main.go App.lists"),
    "DELETE /lists/{id}": (R, "main.go App.drop"),
    "GET /health": (U, "main.go App.health"),
    "GET /api/subs": (R, "main.go App.subs"),
}

# Go fiber: 적은 순서대로 걸린다
SRC["fiber"] = r'''
=== go.mod
module harbor
go 1.22
require github.com/gofiber/fiber/v2 v1.0.0
=== main.go
package main

import (
	"github.com/gofiber/fiber/v2"
	jwtware "github.com/gofiber/contrib/jwt"
	"harbor/routes"
)

func main() {
	app := fiber.New()
	routes.Open(app)
	api := app.Group("/api", jwtware.New(jwtware.Config{SigningKey: key}))
	routes.Boats(api)
	app.Route("/docks", func(r fiber.Router) {
		r.Delete("/:id", routes.DropDock)
	})
	app.Listen(":80")
}
=== routes/routes.go
package routes

import "github.com/gofiber/fiber/v2"

const boats = "/boats"

func Open(r fiber.Router) { r.Get("/ping", Ping) }

func Boats(r fiber.Router) {
	r.Get(boats, List)
	r.Delete(boats+"/:id", Drop)
}

func Ping(c *fiber.Ctx) error     { return c.SendString("pong") }
func List(c *fiber.Ctx) error     { return c.JSON(all()) }
func Drop(c *fiber.Ctx) error     { return drop(c.Params("id")) }
func DropDock(c *fiber.Ctx) error { return drop(c.Params("id")) }
'''
WANT["fiber"] = {
    "GET /api/boats": (R, "routes/routes.go List"),
    "DELETE /api/boats/{id}": (R, "routes/routes.go Drop"),
    "DELETE /docks/{id}": (U, "routes/routes.go DropDock"),
    "GET /ping": (U, "routes/routes.go Ping"),
}

# Go: 감싼 처리 함수와 메서드 값
SRC["goref"] = r'''
=== auth/auth.go
package auth

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

func Login(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := jwt.Parse(r.Header.Get("Authorization"), key); err != nil {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { log.Println(r.URL); next.ServeHTTP(w, r) })
}

func Role(name string) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if roleOf(r) != name {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next(w, r)
		}
	}
}
=== boat/boat.go
package boat

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

type Handler struct{}

func New() *Handler { return &Handler{} }

func (h *Handler) Routes(r chi.Router) { r.Get("/", h.list) }
func (h *Handler) Staff(r chi.Router)  { r.Delete("/{id}", h.drop) }

func (h *Handler) list(w http.ResponseWriter, r *http.Request) { w.Write(all()) }
func (h *Handler) drop(w http.ResponseWriter, r *http.Request) { drop(chi.URLParam(r, "id")) }
=== go.mod
module harbor
go 1.22
require github.com/go-chi/chi/v5 v1.0.0
require github.com/golang-jwt/jwt/v5 v1.0.0
=== main.go
package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"harbor/auth"
	"harbor/boat"
)

func main() {
	r := chi.NewRouter()
	h := boat.New()
	r.Route("/boats", h.Routes)
	r.With(auth.Login).Route("/staff/boats", h.Staff)
	r.With(auth.Login).Get("/me", me)
	adm := admin(r)
	adm.Delete("/users/{id}", dropUser)
	r.Get("/late", late)
	http.ListenAndServe(":80", r)
}

func admin(r chi.Router) chi.Router {
	g := chi.NewRouter()
	g.Use(auth.Login)
	r.Mount("/admin", g)
	return g
}

func me(w http.ResponseWriter, r *http.Request)       {}
func late(w http.ResponseWriter, r *http.Request)     {}
func dropUser(w http.ResponseWriter, r *http.Request) { drop(chi.URLParam(r, "id")) }
'''
WANT["goref"] = {
    "DELETE /admin/users/{id}": (R, "main.go dropUser"),
    "GET /boats": (U, "boat/boat.go Handler.list"),
    "GET /late": (U, "main.go late"),
    "GET /me": (R, "main.go me"),
    "DELETE /staff/boats/{id}": (R, "boat/boat.go Handler.drop"),
}

# Go alice 사슬
SRC["goalice"] = r'''
=== auth/auth.go
package auth

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

func Login(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := jwt.Parse(r.Header.Get("Authorization"), key); err != nil {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { log.Println(r.URL); next.ServeHTTP(w, r) })
}

func Role(name string) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if roleOf(r) != name {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next(w, r)
		}
	}
}
=== go.mod
module harbor
go 1.22
require github.com/justinas/alice v1.0.0
require github.com/golang-jwt/jwt/v5 v1.0.0
=== main.go
package main

import (
	"net/http"

	"github.com/justinas/alice"
	"harbor/auth"
)

type application struct{ db *DB }

func (app *application) routes() http.Handler {
	mux := http.NewServeMux()
	open := alice.New(auth.Trace)
	mux.Handle("GET /boats", open.ThenFunc(app.list))
	locked := open.Append(auth.Login)
	mux.Handle("DELETE /boats/{id}", locked.ThenFunc(app.drop))
	return alice.New(auth.Trace).Then(mux)
}

func (app *application) list(w http.ResponseWriter, r *http.Request) { w.Write(app.db.All()) }
func (app *application) drop(w http.ResponseWriter, r *http.Request) { app.db.Drop(r.PathValue("id")) }

func main() {
	app := &application{db: open()}
	http.ListenAndServe(":80", app.routes())
}
'''
WANT["goalice"] = {
    "GET /boats": (U, "main.go application.list"),
    "DELETE /boats/{id}": (R, "main.go application.drop"),
}

# Express: app 을 다른 파일의 함수에 넘긴다
SRC["exfiles"] = r'''
=== app.js
const express = require('express');
const lock = require('./lock');
const app = express();
require('./open')(app);
const api = express.Router();
require('./boats')(api);
app.use('/api', lock, api);
const { mountDocks } = require('./docks');
mountDocks(app, lock);
app.listen(80);
=== boats.js
module.exports = (r) => {
  r.get('/boats', list);
  r.delete('/boats/:id', remove);
};
function list(req, res) { res.json(db.all('boat')); }
function remove(req, res) { db.drop('boat', req.params.id); res.end(); }
=== docks.js
exports.mountDocks = (app, guard) => {
  app.get('/docks', guard, (req, res) => res.json(db.all('dock')));
};
=== lock.js
const jwt = require('jsonwebtoken');
module.exports = (req, res, next) => { try { req.user = jwt.verify(req.headers.authorization, process.env.K); next(); } catch (e) { res.sendStatus(401); } };
=== open.js
module.exports = function (app) {
  app.get('/ping', (req, res) => res.send('pong'));
  app.delete('/tides/:id', (req, res) => { db.drop('tide', req.params.id); res.end(); });
};
=== package.json
{"dependencies": {"express": "4"}}
'''
WANT["exfiles"] = {
    "GET /api/boats": (R, "boats.js list"),
    "DELETE /api/boats/:id": (R, "boats.js remove"),
    "GET /docks": (R, "docks.js <callback:app.get>"),
    "GET /ping": (U, "open.js <callback:app.get>"),
    "DELETE /tides/:id": (U, "open.js <callback:app.delete>"),
}

# Express: 이름이 같은 처리 함수
SRC["exnames"] = r'''
=== admin/boat.js
exports.list = (req, res) => { res.json(db.all()); };
exports.remove = (req, res) => { db.drop(req.params.id); res.sendStatus(204); };
=== app.js
const express = require('express');
const adminCtl = require('./admin/boat');
const { list, remove } = require('./open/boat');
const lock = require('./lock');
const Berth = require('./open/berth');
const berth = new Berth();
const ctl = { admin: require('./admin/boat'), open: require('./open/boat') };
const app = express();
app.get('/admin/boats', lock, adminCtl.list);
app.delete('/admin/boats/:id', lock, (req, res) => adminCtl.remove(req, res));
app.get('/boats', list);
app.delete('/boats/:id', remove);
app.get('/berths', berth.list);
app.get('/two/boats', ctl.open.list);
app.get('/three/boats', lock, ctl.admin.list);
app.get('/four/boats', require('./open/boat').list);
=== lock.js
const jwt = require('jsonwebtoken');
module.exports = (req, res, next) => { try { req.user = jwt.verify(req.headers.authorization, process.env.K); next(); } catch (e) { res.sendStatus(401); } };
=== open/berth.js
class Berth { list(req, res) { res.json(db.berths()); } }
module.exports = Berth;
=== open/boat.js
exports.list = (req, res) => { res.json(db.all()); };
exports.remove = (req, res) => { db.drop(req.params.id); res.sendStatus(204); };
=== package.json
{"dependencies": {"express": "4"}}
'''
WANT["exnames"] = {
    "GET /admin/boats": (R, "admin/boat.js list"),
    "DELETE /admin/boats/:id": (R, "app.js <callback:app.delete>"),
    "GET /berths": (U, "open/berth.js Berth.list"),
    "GET /boats": (U, "open/boat.js list"),
    "DELETE /boats/:id": (U, "open/boat.js remove"),
    "GET /four/boats": (U, "open/boat.js list"),
    "GET /three/boats": (R, "admin/boat.js list"),
    "GET /two/boats": (U, "open/boat.js list"),
}

# Express: 라우터를 만들어 돌려주는 함수
SRC["exmade"] = r'''
=== app.js
const express = require('express');
const lock = require('./lock');
const { makeBoats } = require('./boats');
const nested = require('./nested');
const early = require('./early');
const late = require('./late');
const app = express();
app.use('/boats', makeBoats(db));
app.use('/staff', lock, makeBoats(db2));
app.use('/n', nested);
app.use(early);
app.use('/early2', early);
app.use(lock);
app.use(late);
app.use('/late2', late);
app.get('/me', (req, res) => res.json(req.user));
app.listen(80);
=== boats.js
const express = require('express');
exports.makeBoats = function (db) {
  const r = express.Router();
  r.get('/', (req, res) => res.json(db.all('boat')));
  r.delete('/:id', (req, res) => { db.drop('boat', req.params.id); res.end(); });
  return r;
};
=== early.js
const router = require('express').Router();
router.get('/docks', (req, res) => res.json(db.all('dock')));
module.exports = router;
=== late.js
const router = require('express').Router();
router.delete('/docks/:id', (req, res) => { db.drop('dock', req.params.id); res.end(); });
module.exports = router;
=== lock.js
const jwt = require('jsonwebtoken');
module.exports = (req, res, next) => { try { req.user = jwt.verify(req.headers.authorization, process.env.K); next(); } catch (e) { res.sendStatus(401); } };
=== nested.js
const express = require('express');
const lock = require('./lock');
const router = express.Router();
const inner = express.Router();
inner.delete('/tides/:id', (req, res) => { db.drop('tide', req.params.id); res.end(); });
router.get('/tides', (req, res) => res.json(db.all('tide')));
router.use('/admin', lock, inner);
module.exports = router;
=== package.json
{"dependencies": {"express": "4"}}
'''
WANT["exmade"] = {
    "GET /boats": (U, "boats.js <callback:r.get>"),
    "DELETE /boats/:id": (U, "boats.js <callback:r.delete>"),
    "GET /docks": (U, "early.js <callback:router.get>"),
    "DELETE /docks/:id": (R, "late.js <callback:router.delete>"),
    "GET /early2/docks": (U, "early.js <callback:router.get>"),
    "DELETE /late2/docks/:id": (R, "late.js <callback:router.delete>"),
    "GET /me": (R, "app.js <callback:app.get>"),
    "DELETE /n/admin/tides/:id": (R, "nested.js <callback:inner.delete>"),
    "GET /n/tides": (U, "nested.js <callback:router.get>"),
    "GET /staff": (R, "boats.js <callback:r.get>"),
    "DELETE /staff/:id": (R, "boats.js <callback:r.delete>"),
}

# Express: 클래스가 라우터를 갖는다
SRC["exclass"] = r'''
=== package.json
{"dependencies": {"express": "4"}}
=== src/boat.routes.ts
import { Router } from 'express';
export class BoatRoutes {
  public router: Router = Router();
  constructor() { this.routes(); }
  private routes() {
    this.router.get('/', this.list);
    this.router.delete('/:id', this.remove.bind(this));
  }
  private list(req, res) { res.json(db.all('boat')); }
  private remove(req, res) { db.drop('boat', req.params.id); res.end(); }
}
=== src/dock.routes.ts
import { Router } from 'express';
export class DockRoutes {
  public router: Router = Router();
  constructor() {
    this.router.get('/', (req, res) => res.json(db.all('dock')));
  }
}
=== src/guard.ts
import jwt from 'jsonwebtoken';
export const mustLogin = (req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.K); next(); } catch (e) { res.sendStatus(401); }
};
=== src/server.ts
import express, { Application } from 'express';
import { BoatRoutes } from './boat.routes';
import { DockRoutes } from './dock.routes';
import { mustLogin } from './guard';

export class Server {
  public app: Application;
  constructor() {
    this.app = express();
    this.app.use(express.json());
    this.app.get('/ping', (req, res) => res.send('pong'));
    this.app.use('/docks', new DockRoutes().router);
    this.app.use(mustLogin);
    this.app.use('/boats', new BoatRoutes().router);
  }
}
'''
WANT["exclass"] = {
    "GET /boats": (R, "src/boat.routes.ts BoatRoutes.list"),
    "DELETE /boats/:id": (R, "src/boat.routes.ts BoatRoutes.remove"),
    "GET /docks": (U, "src/dock.routes.ts <callback:this.router.get>"),
    "GET /ping": (U, "src/server.ts <callback:this.app.get>"),
}

# Express: 주소 없이 단 라우터
SRC["exmethod"] = r'''
=== package.json
{"dependencies": {"express": "4", "koa": "2", "fastify": "4", "hono": "4"}}
=== src/app.ts
import express, { Application } from 'express';
import { mustLogin } from './guard';
import boatRouter from './boat.routes';
import { DockRoutes } from './dock.routes';
import { TideRoutes } from './tide.routes';

class App {
  public express: Application;
  constructor() {
    this.express = express();
    this.openRoutes();
    this.setMiddlewares();
    this.setRoutes();
  }
  private setRoutes(): void {
    this.express.use('/boats', boatRouter);
    new DockRoutes(this.express);
    new TideRoutes().register(this.express);
  }
  private openRoutes(): void {
    this.express.get('/ping', (req, res) => res.send('pong'));
    this.express.post('/signals', (req, res) => { db.add('signal', req.body); res.end(); });
  }
  private setMiddlewares(): void {
    this.express.use(express.json());
    this.express.use(mustLogin);
  }
}
export default new App().express;
=== src/boat.controller.ts
export class BoatController {
  constructor(private readonly svc: BoatService) {}
  list = async (req, res) => { res.json(db.all('boat')); };
  async remove(req, res) { db.drop('boat', req.params.id); res.end(); }
}
=== src/boat.routes.ts
import { Router } from 'express';
import { BoatController } from './boat.controller';
const router = Router();
const ctl = new BoatController();
router.get('/', ctl.list);
router.delete('/:id', ctl.remove.bind(ctl));
export default router;
=== src/dock.controller.ts
export class DockController {
  async list(req, res) { res.json(db.all('dock')); }
  async remove(req, res) { db.drop('dock', req.params.id); res.end(); }
}
=== src/dock.routes.ts
import { Application } from 'express';
import { DockController } from './dock.controller';
export class DockRoutes {
  private ctl = new DockController();
  constructor(private app: Application) {
    this.app.get('/docks', this.ctl.list);
    this.app.route('/docks/:id').delete(this.ctl.remove);
  }
}
=== src/guard.ts
import jwt from 'jsonwebtoken';
export const mustLogin = (req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.K); next(); } catch (e) { res.sendStatus(401); }
};
=== src/tide.routes.ts
import { Express } from 'express';
export class TideRoutes {
  register(web: Express) {
    web.get('/tides', this.list);
  }
  list(req, res) { res.json(db.all('tide')); }
}
'''
WANT["exmethod"] = {
    "GET /boats": (R, "src/boat.controller.ts BoatController.list"),
    "DELETE /boats/:id": (R, "src/boat.controller.ts BoatController.remove"),
    "GET /docks": (R, "src/dock.controller.ts DockController.list"),
    "DELETE /docks/:id": (R, "src/dock.controller.ts DockController.remove"),
    "GET /ping": (U, "src/app.ts <callback:this.express.get>"),
    "POST /signals": (U, "src/app.ts <callback:this.express.post>"),
    "GET /tides": (R, "src/tide.routes.ts TideRoutes.list"),
}

# Express: 표를 돌며 단다
SRC["extable"] = r'''
=== app.js
const express = require('express');
const lock = require('./lock');
const audit = require('./audit');
const routes = require('./routes');
const { cranes, sheds } = require('./more');
const app = express();
app.use('/v1', routes);
app.use('/v2', [audit, lock], cranes, sheds);
app.use('/v3', [audit], cranes);
app.listen(80);
=== audit.js
module.exports = (req, res, next) => { log.info(req.url); next(); };
=== boats.js
const router = require('express').Router();
router.route('/:id').get((req, res) => res.json(db.one('boat', req.params.id))).delete((req, res) => { db.drop('boat', req.params.id); res.end(); });
module.exports = router;
=== docks.js
const { Router } = require('express');
const r = Router();
r.get('/', list).post('/', add);
function list(req, res) { res.json(db.all('dock')); }
function add(req, res) { db.add('dock', req.body); res.end(); }
module.exports = r;
=== lock.js
const jwt = require('jsonwebtoken');
module.exports = (req, res, next) => { try { req.user = jwt.verify(req.headers.authorization, process.env.K); next(); } catch (e) { res.sendStatus(401); } };
=== more.js
const express = require('express');
const cranes = express.Router();
const sheds = express.Router();
cranes.delete('/cranes/:id', (req, res) => { db.drop('crane', req.params.id); res.end(); });
sheds.delete('/sheds/:id', (req, res) => { db.drop('shed', req.params.id); res.end(); });
module.exports = { cranes, sheds };
=== package.json
{"dependencies": {"express": "4", "koa": "2", "fastify": "4", "hono": "4"}}
=== routes.js
const express = require('express');
const boats = require('./boats');
const docks = require('./docks');
const lock = require('./lock');
const router = express.Router();
const table = [
  { path: '/boats', route: boats },
  { path: '/docks', route: docks },
];
const closed = [{ path: '/keep', route: boats }];
table.forEach((r) => {
  router.use(r.path, r.route);
});
for (const r of closed) router.use(r.path, lock, r.route);
module.exports = router;
'''
WANT["extable"] = {
    "DELETE /v1/boats/:id": (U, "boats.js <callback:router.route('/:id').delete>"),
    "GET /v1/boats/:id": (U, "boats.js <callback:router.route('/:id').get>"),
    "GET /v1/docks": (U, "docks.js list"),
    "POST /v1/docks": (U, "docks.js add"),
    "DELETE /v1/keep/:id": (R, "boats.js <callback:router.route('/:id').delete>"),
    "GET /v1/keep/:id": (R, "boats.js <callback:router.route('/:id').get>"),
    "DELETE /v2/cranes/:id": (R, "more.js <callback:cranes.delete>"),
    "DELETE /v2/sheds/:id": (R, "more.js <callback:sheds.delete>"),
    "DELETE /v3/cranes/:id": (U, "more.js <callback:cranes.delete>"),
}

# Express: 적은 순서와 app.all
SRC["exorder"] = r'''
=== app.js
const express = require('express');
const lock = require('./lock');
const app = express();
function openOnes() {
  app.get('/ping', (req, res) => res.send('pong'));
}
function closedOnes() {
  app.delete('/boats/:id', (req, res) => { db.drop('boat', req.params.id); res.end(); });
}
openOnes();
app.all('/api/*', lock);
app.get('/api/tides', (req, res) => res.json(db.all('tide')));
app.get('/apis', (req, res) => res.json(db.all('api')));
app.use(lock);
closedOnes();
db.connect().then(() => {
  app.delete('/docks/:id', (req, res) => { db.drop('dock', req.params.id); res.end(); });
  app.listen(80);
});
=== lock.js
const jwt = require('jsonwebtoken');
module.exports = (req, res, next) => { try { req.user = jwt.verify(req.headers.authorization, process.env.K); next(); } catch (e) { res.sendStatus(401); } };
=== package.json
{"dependencies": {"express": "4", "koa": "2", "fastify": "4", "hono": "4"}}
'''
WANT["exorder"] = {
    "ALL /api/*": (R, "lock.js exports"),
    "GET /api/tides": (R, "app.js <callback:app.get>"),
    "GET /apis": (U, "app.js <callback:app.get>"),
    "DELETE /boats/:id": (R, "app.js <callback:app.delete>"),
    "DELETE /docks/:id": (R, "app.js <callback:app.delete>"),
    "GET /ping": (U, "app.js <callback:app.get>"),
}

# Express: .unless 로 뺀 주소
SRC["exunless"] = r'''
=== app.js
const express = require('express');
const { expressjwt } = require('express-jwt');
const app = express();
app.use(expressjwt({ secret: process.env.K, algorithms: ['HS256'] }).unless({ path: ['/login', /^\/docs\/.*/] }));
app.post('/login', (req, res) => { res.json(sign(req.body)); });
app.get('/docs/:page', (req, res) => { res.json(db.one('page', req.params.page)); });
app.delete('/boats/:id', (req, res) => { db.drop('boat', req.params.id); res.end(); });
app.listen(80);
=== package.json
{"dependencies": {"express": "4", "koa": "2", "fastify": "4", "hono": "4"}}
'''
WANT["exunless"] = {
    "DELETE /boats/:id": (R, "app.js <callback:app.delete>"),
    "GET /docs/:page": (P, "app.js <callback:app.get>"),
    "POST /login": (P, "app.js <callback:app.post>"),
}

# Express: 상수로 뺀 주소
SRC["exunless2"] = r'''
=== app.js
const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
const OPEN = ['/login', '/docks'];
app.use((req, res, next) => {
  if (OPEN.includes(req.path)) return next();
  try { req.user = jwt.verify(req.headers.authorization, process.env.K); next(); } catch (e) { res.sendStatus(401); }
});
app.post('/login', (req, res) => { res.json(sign(req.body)); });
app.get('/docks', (req, res) => { res.json(db.all('dock')); });
app.delete('/boats/:id', (req, res) => { db.drop('boat', req.params.id); res.end(); });
app.listen(80);
=== package.json
{"dependencies": {"express": "4", "koa": "2", "fastify": "4", "hono": "4"}}
'''
WANT["exunless2"] = {
    "DELETE /boats/:id": (R, "app.js <callback:app.delete>"),
    "GET /docks": (P, "app.js <callback:app.get>"),
    "POST /login": (P, "app.js <callback:app.post>"),
}

# Koa: router.routes()
SRC["koause"] = r'''
=== app.js
const Koa = require('koa');
const open = require('./open');
const boats = require('./boats');
const app = new Koa();
app.use(open.routes());
app.use(async (ctx, next) => { if (!ctx.session.user) { ctx.throw(401); } await next(); });
app.use(boats.routes()).use(boats.allowedMethods());
app.listen(80);
=== boats.js
const Router = require('@koa/router');
const router = new Router({ prefix: '/boats' });
router.delete('/:id', async (ctx) => { db.drop('boat', ctx.params.id); });
module.exports = router;
=== open.js
const Router = require('@koa/router');
const router = new Router({ prefix: '/open' });
router.get('/docks', async (ctx) => { ctx.body = db.all('dock'); });
module.exports = router;
=== package.json
{"dependencies": {"koa": "2", "@koa/router": "12"}}
'''
WANT["koause"] = {
    "DELETE /boats/:id": (R, "boats.js <callback:router.delete>"),
    "GET /open/docks": (U, "open.js <callback:router.get>"),
}

# Koa: 라우터 안의 라우터
SRC["koanest"] = r'''
=== admin.js
const Koa = require('koa');
const Router = require('koa-router');
const admin = new Koa();
const router = new Router();
admin.use(async (ctx, next) => { if (!ctx.session.admin) { ctx.throw(403); } await next(); });
router.delete('/users/:id', async (ctx) => { db.drop('user', ctx.params.id); });
admin.use(router.routes());
module.exports = admin;
=== app.js
const Koa = require('koa');
const Router = require('koa-router');
const mount = require('koa-mount');
const boats = require('./boats');
const admin = require('./admin');
const app = new Koa();
const api = new Router({ prefix: '/api' });
const lock = async (ctx, next) => { if (!ctx.session.user) { ctx.throw(401); } await next(); };
api.use('/boats', boats.routes(), boats.allowedMethods());
api.use('/keep', lock, boats.routes());
app.use(api.routes()).use(api.allowedMethods());
app.use(mount('/admin', admin));
app.listen(80);
=== boats.js
const Router = require('koa-router');
const router = new Router();
router
  .get('/', async (ctx) => { ctx.body = db.all('boat'); })
  .delete('/:id', async (ctx) => { db.drop('boat', ctx.params.id); });
module.exports = router;
=== package.json
{"dependencies": {"express": "4", "koa": "2", "fastify": "4", "hono": "4"}}
'''
WANT["koanest"] = {
    "DELETE /admin/users/:id": (R, "admin.js <callback:router.delete>"),
    "GET /api/boats": (U, "boats.js <callback:router.get>"),
    "DELETE /api/boats/:id": (U, "boats.js <callback:router.delete>"),
    "GET /api/keep": (R, "boats.js <callback:router.get>"),
    "DELETE /api/keep/:id": (R, "boats.js <callback:router.delete>"),
}

# Fastify: addHook 은 그 묶음에만 걸린다
SRC["fastify"] = r'''
=== boats.js
module.exports = async function (fastify, opts) {
  fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify(); } catch (e) { reply.code(401).send(); } });
  fastify.get('/', async (request, reply) => db.all('boat'));
  fastify.delete('/:id', async (request, reply) => { db.drop('boat', request.params.id); });
};
=== docks.js
async function docks(app, opts) {
  app.get('/docks', async (request, reply) => db.all('dock'));
}
module.exports = docks;
=== package.json
{"dependencies": {"express": "4", "koa": "2", "fastify": "4", "hono": "4"}}
=== server.js
const fastify = require('fastify')({ logger: true });
const boats = require('./boats');
const docks = require('./docks');
fastify.register(boats, { prefix: '/boats' });
fastify.register(docks);
fastify.get('/ping', async () => 'pong');
fastify.listen({ port: 80 });
'''
WANT["fastify"] = {
    "GET /boats": (R, "boats.js <callback:fastify.get>"),
    "DELETE /boats/:id": (R, "boats.js <callback:fastify.delete>"),
    "GET /docks": (U, "docks.js <callback:app.get>"),
    "GET /ping": (U, "server.js <callback:fastify.get>"),
}

# Fastify: fastify-plugin 으로 감싸면 부모에 걸린다
SRC["fastifyfp"] = r'''
=== boats.js
module.exports = async function (fastify, opts) {
  fastify.get('/', async (request, reply) => db.all('boat'));
};
=== guard.js
const fp = require('fastify-plugin');
module.exports = fp(async function (fastify, opts) {
  fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify(); } catch (e) { reply.code(401).send(); } });
});
=== server.js
const fastify = require('fastify')({ logger: true });
const fp = require('fastify-plugin');
fastify.register(require('./guard'));
fastify.register(require('./boats'), { prefix: '/boats' });
fastify.register(async (app) => {
  app.addHook('preHandler', async (request, reply) => { if (!request.headers['x-staff-key'] || request.headers['x-staff-key'] !== process.env.KEY) { return reply.code(403).send(); } });
  app.delete('/docks/:id', async (request, reply) => { db.drop('dock', request.params.id); });
});
fastify.get('/ping', async () => 'pong');
fastify.listen({ port: 80 });
'''
WANT["fastifyfp"] = {
    "GET /boats": (R, "boats.js <callback:fastify.get>"),
    "DELETE /docks/:id": (R, "server.js <callback:app.delete>"),
    "GET /ping": (R, "server.js <callback:fastify.get>"),
}

# Fastify: 감싸지 않으면 걸리지 않는다
SRC["fastifynofp"] = r'''
=== boats.js
module.exports = async function (fastify, opts) {
  fastify.get('/', async (request, reply) => db.all('boat'));
};
=== guard.js
const fp = require('fastify-plugin');
module.exports = async function (fastify, opts) {
  fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify(); } catch (e) { reply.code(401).send(); } });
};
=== server.js
const fastify = require('fastify')({ logger: true });
const fp = require('fastify-plugin');
fastify.register(require('./guard'));
fastify.register(require('./boats'), { prefix: '/boats' });
fastify.register(async (app) => {
  app.addHook('preHandler', async (request, reply) => { if (!request.headers['x-staff-key'] || request.headers['x-staff-key'] !== process.env.KEY) { return reply.code(403).send(); } });
  app.delete('/docks/:id', async (request, reply) => { db.drop('dock', request.params.id); });
});
fastify.get('/ping', async () => 'pong');
fastify.listen({ port: 80 });
'''
WANT["fastifynofp"] = {
    "GET /boats": (U, "boats.js <callback:fastify.get>"),
    "DELETE /docks/:id": (R, "server.js <callback:app.delete>"),
    "GET /ping": (U, "server.js <callback:fastify.get>"),
}

# Hono: app.route 로 단 앱
SRC["hono"] = r'''
=== package.json
{"dependencies": {"express": "4", "koa": "2", "fastify": "4", "hono": "4"}}
=== src/boats.ts
import { Hono } from 'hono';
const boats = new Hono();
boats.get('/', (c) => c.json(db.all('boat')));
boats.delete('/:id', (c) => { db.drop('boat', c.req.param('id')); return c.body(null, 204); });
export default boats;
=== src/docks.ts
import { Hono } from 'hono';
const docks = new Hono().get('/', (c) => c.json(db.all('dock'))).delete('/:id', (c) => { db.drop('dock', c.req.param('id')); return c.body(null, 204); });
export default docks;
=== src/index.ts
import { Hono } from 'hono';
import { jwt } from 'hono/jwt';
import boats from './boats';
import docks from './docks';
const app = new Hono();
app.get('/ping', (c) => c.text('pong'));
app.use('/boats/*', jwt({ secret: process.env.K }));
app.route('/boats', boats);
app.route('/docks', docks);
export default app;
'''
WANT["hono"] = {
    "GET /boats": (R, "src/boats.ts <callback:boats.get>"),
    "DELETE /boats/:id": (R, "src/boats.ts <callback:boats.delete>"),
    "GET /docks": (U, "src/docks.ts <callback:new Hono().get>"),
    "DELETE /docks/:id": (U, "src/docks.ts <callback:docks.delete>"),
    "GET /ping": (U, "src/index.ts <callback:app.get>"),
}

# ASP.NET Minimal API: 묶음을 다른 파일의 확장 메서드에 넘긴다
SRC["minimal"] = r'''
=== Boats.cs
namespace Harbor;
public static class Boats {
    public static RouteGroupBuilder MapBoats(this RouteGroupBuilder g) {
        g.MapGet("/", List);
        g.MapDelete("/{id}", Remove);
        return g;
    }
    static IResult List(Db db) => Results.Ok(db.All("boat"));
    static IResult Remove(string id, Db db) { db.Drop("boat", id); return Results.NoContent(); }
}
=== Docks.cs
namespace Harbor;
public static class Docks {
    public static void MapDocks(this IEndpointRouteBuilder g) {
        g.MapGet("/docks", List);
        g.MapDelete("/docks/{id}", Remove);
    }
    static IResult List(Db db) => Results.Ok(db.All("dock"));
    static IResult Remove(string id, Db db) { db.Drop("dock", id); return Results.NoContent(); }
}
=== Harbor.csproj
<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
=== Program.cs
using Harbor;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/ping", () => "pong");
app.MapGroup("/boats").RequireAuthorization().MapBoats();
var open = app.MapGroup("/open");
open.MapDocks();
var staff = app.MapGroup("/staff").RequireAuthorization();
staff.MapDelete("/tides/{id}", (string id, Db db) => { db.Drop("tide", id); return Results.NoContent(); });
app.Run();
'''
WANT["minimal"] = {
    "GET /boats": (R, "Boats.cs Boats.List"),
    "DELETE /boats/{id}": (R, "Boats.cs Boats.Remove"),
    "GET /open/docks": (U, "Docks.cs Docks.List"),
    "DELETE /open/docks/{id}": (U, "Docks.cs Docks.Remove"),
    "GET /ping": (U, "Program.cs <anon>"),
    "DELETE /staff/tides/{id}": (R, "Program.cs <anon>"),
}

# Go: 패키지가 다르고 이름이 같은 처리 함수
SRC["gonames"] = r'''
=== admin/boat.go
package admin

import "github.com/gin-gonic/gin"

func Lock() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, err := parse(c.GetHeader("Authorization")); err != nil {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func List(c *gin.Context) { c.JSON(200, all()) }

type Boat struct{}

func (b *Boat) Remove(c *gin.Context) { drop(c.Param("id")) }
=== go.mod
module harbor
go 1.21
require github.com/gin-gonic/gin v1.9.0
=== main.go
package main

import (
	"github.com/gin-gonic/gin"
	"harbor/admin"
	pub "harbor/open"
)

func main() {
	r := gin.Default()
	a := r.Group("/admin", admin.Lock())
	a.GET("/boats", admin.List)
	r.GET("/boats", pub.List)
	h := pub.NewBoat()
	r.DELETE("/boats/:id", h.Remove)
	r.Run()
}
=== open/boat.go
package open

import "github.com/gin-gonic/gin"

func List(c *gin.Context) { c.JSON(200, all()) }

type Boat struct{}

func NewBoat() *Boat { return &Boat{} }

func (b *Boat) Remove(c *gin.Context) { drop(c.Param("id")) }
'''
WANT["gonames"] = {
    "GET /admin/boats": (R, "admin/boat.go List"),
    "GET /boats": (U, "open/boat.go List"),
    "DELETE /boats/{id}": (U, "open/boat.go Boat.Remove"),
}

# Laravel: 네임스페이스가 다르고 이름이 같은 컨트롤러
SRC["larnames"] = r'''
=== app/Http/Controllers/Admin/BoatController.php
<?php
namespace App\Http\Controllers\Admin;
use App\Http\Controllers\Controller;
class BoatController extends Controller {
    public function index() { return Boat::all(); }
    public function destroy($id) { Boat::destroy($id); return response()->noContent(); }
}
=== app/Http/Controllers/Admin/PhotoController.php
<?php
namespace App\Http\Controllers\Admin;
use App\Http\Controllers\Controller;
class PhotoController extends Controller {
    public function index() { return Photo::all(); }
    public function destroy($id) { Photo::destroy($id); return response()->noContent(); }
}
=== app/Http/Controllers/Api/BoatController.php
<?php
namespace App\Http\Controllers\Api;
use App\Http\Controllers\Controller;
class BoatController extends Controller {
    public function index() { return Boat::all(); }
    public function destroy($id) { Boat::destroy($id); return response()->noContent(); }
}
=== app/Http/Controllers/Api/PhotoController.php
<?php
namespace App\Http\Controllers\Api;
use App\Http\Controllers\Controller;
class PhotoController extends Controller {
    public function index() { return Photo::all(); }
    public function destroy($id) { Photo::destroy($id); return response()->noContent(); }
}
=== composer.json
{"require": {"laravel/framework": "^10.0"}}
=== routes/web.php
<?php
use App\Http\Controllers\Admin\BoatController as AdminBoat;
use App\Http\Controllers\Api\BoatController;
use App\Http\Controllers\Admin;
use Illuminate\Support\Facades\Route;

Route::middleware(['auth'])->prefix('admin')->group(function () {
    Route::get('/boats', [AdminBoat::class, 'index']);
    Route::delete('/boats/{id}', [Admin\BoatController::class, 'destroy']);
});
Route::get('/boats', [BoatController::class, 'index']);
Route::delete('/boats/{id}', [\App\Http\Controllers\Api\BoatController::class, 'destroy']);
Route::get('/old/boats', 'Api\BoatController@index');
Route::resource('photos', Admin\PhotoController::class)->only(['index']);
'''
WANT["larnames"] = {
    "GET /admin/boats": (R, "app/Http/Controllers/Admin/BoatController.php BoatController.index"),
    "DELETE /admin/boats/{id}": (R, "app/Http/Controllers/Admin/BoatController.php BoatController.destroy"),
    "GET /boats": (U, "app/Http/Controllers/Api/BoatController.php BoatController.index"),
    "DELETE /boats/{id}": (U, "app/Http/Controllers/Api/BoatController.php BoatController.destroy"),
    "GET /old/boats": (U, "app/Http/Controllers/Api/BoatController.php BoatController.index"),
    "GET /photos": (U, "app/Http/Controllers/Admin/PhotoController.php PhotoController.index"),
}

# Laravel: 라우트 파일을 묶음으로 불러온다
SRC["larfiles"] = r'''
=== app/Http/Controllers/Admin/BoatController.php
<?php
namespace App\Http\Controllers\Admin;
class BoatController extends Controller {
    public function index() { return Boat::all(); }
    public function chain() { return Boat::all(); }
    public function destroy($id) { Boat::destroy($id); return response()->noContent(); }
}
=== app/Http/Controllers/Api/BoatController.php
<?php
namespace App\Http\Controllers\Api;
class BoatController extends Controller {
    public function index() { return Boat::all(); }
    public function chain() { return Boat::all(); }
    public function destroy($id) { Boat::destroy($id); return response()->noContent(); }
}
=== app/Http/Controllers/BoatController.php
<?php
namespace App\Http\Controllers;
class BoatController extends Controller {
    public function index() { return Boat::all(); }
    public function chain() { return Boat::all(); }
    public function destroy($id) { Boat::destroy($id); return response()->noContent(); }
}
=== app/Http/Controllers/Staff/BoatController.php
<?php
namespace App\Http\Controllers\Staff;
class BoatController extends Controller {
    public function index() { return Boat::all(); }
    public function chain() { return Boat::all(); }
    public function destroy($id) { Boat::destroy($id); return response()->noContent(); }
}
=== app/Providers/RouteServiceProvider.php
<?php
namespace App\Providers;
use Illuminate\Support\Facades\Route;
class RouteServiceProvider extends ServiceProvider {
    public function map() {
        Route::middleware('web')->namespace('App\Http\Controllers')->group(base_path('routes/web.php'));
        Route::prefix('admin')->middleware(['web', 'auth'])->namespace('App\Http\Controllers\Admin')->group(base_path('routes/admin.php'));
        Route::prefix('api')->middleware('api')->namespace('App\Http\Controllers\Api')->group(base_path('routes/api.php'));
    }
}
=== composer.json
{"require": {"laravel/framework": "^10.0"}}
=== routes/admin.php
<?php
Route::get('/boats', 'BoatController@index');
Route::delete('/boats/{id}', 'BoatController@destroy');
=== routes/api.php
<?php
Route::get('/boats', 'BoatController@index');
Route::middleware('auth:sanctum')->group(function () {
    Route::delete('/boats/{id}', 'BoatController@destroy');
});
=== routes/extra.php
<?php
Route::delete('/boats/{id}', 'BoatController@destroy');
=== routes/web.php
<?php
Route::get('/boats', 'BoatController@index');
Route::group(['middleware' => 'auth', 'prefix' => 'staff', 'namespace' => 'Staff'], function () {
    Route::get('/boats', 'BoatController@index');
    require __DIR__ . '/extra.php';
});
Route::get('/chain', 'BoatController@chain')->middleware('auth');
'''
WANT["larfiles"] = {
    "GET /admin/boats": (R, "app/Http/Controllers/Admin/BoatController.php BoatController.index"),
    "DELETE /admin/boats/{id}": (R, "app/Http/Controllers/Admin/BoatController.php BoatController.destroy"),
    "GET /api/boats": (U, "app/Http/Controllers/Api/BoatController.php BoatController.index"),
    "DELETE /api/boats/{id}": (R, "app/Http/Controllers/Api/BoatController.php BoatController.destroy"),
    "GET /boats": (U, "app/Http/Controllers/BoatController.php BoatController.index"),
    "GET /chain": (R, "app/Http/Controllers/BoatController.php BoatController.chain"),
    "GET /staff/boats": (R, "app/Http/Controllers/Staff/BoatController.php BoatController.index"),
    "DELETE /staff/boats/{id}": (R, "app/Http/Controllers/Staff/BoatController.php BoatController.destroy"),
}

# Laravel: 묶음과 주소에 middleware 를 여럿 적은 꼴. 로그인 확인이 첫 번째가 아니어도 읽어야 한다
SRC["larlist"] = r'''
=== composer.json
{"require": {"laravel/framework": "^10.0"}}
=== app/Http/Kernel.php
<?php
namespace App\Http;
class Kernel extends HttpKernel {
    protected $routeMiddleware = [
        'auth' => \App\Http\Middleware\Authenticate::class,
        'token_auth' => \App\Http\Middleware\TokenAuth::class,
        'locale' => \App\Http\Middleware\SetLocale::class,
        'throttle' => \Illuminate\Routing\Middleware\ThrottleRequests::class,
    ];
}
=== app/Http/Middleware/TokenAuth.php
<?php
namespace App\Http\Middleware;
class TokenAuth {
    public function handle($request, Closure $next) {
        $user = User::where('api_token', $request->header('X-Token'))->first();
        if (!$user) { return response()->json(['message' => 'no'], 401); }
        auth()->login($user);
        return $next($request);
    }
}
=== app/Http/Middleware/SetLocale.php
<?php
namespace App\Http\Middleware;
class SetLocale {
    public function handle($request, Closure $next) { app()->setLocale($request->query('lang', 'ko')); return $next($request); }
}
=== app/Http/Controllers/BoatController.php
<?php
namespace App\Http\Controllers;
class BoatController extends Controller {
    public function destroy($id) { Boat::destroy($id); return response('', 204); }
}
=== routes/web.php
<?php
use App\Http\Controllers\BoatController;
use App\Http\Middleware\SetLocale;
use App\Http\Middleware\TokenAuth;
use Illuminate\Auth\Middleware\Authenticate;
Route::group(['middleware' => ['throttle:api', 'token_auth', 'locale'], 'prefix' => 'second'], function () {
    Route::delete('/boats/{id}', [BoatController::class, 'destroy']);
});
Route::group(['prefix' => 'oldarray', 'middleware' => array('web', 'auth')], function () {
    Route::delete('/boats/{id}', [BoatController::class, 'destroy']);
});
Route::prefix('classes')->middleware(['web', TokenAuth::class])->group(function () {
    Route::delete('/boats/{id}', [BoatController::class, 'destroy']);
});
Route::group(['prefix' => 'open', 'middleware' => ['throttle:api', 'locale']], function () {
    Route::delete('/boats/{id}', [BoatController::class, 'destroy']);
    Route::delete('/late/{id}', [BoatController::class, 'destroy'])->middleware(['throttle:60,1', 'auth']);
    Route::delete('/two/{id}', [BoatController::class, 'destroy'])->middleware('throttle:60,1', 'token_auth');
    Route::delete('/lang/{id}', [BoatController::class, 'destroy'])->middleware([SetLocale::class]);
});
'''
_BOAT = "app/Http/Controllers/BoatController.php BoatController.destroy"
SRC["larnest"] = r'''
=== composer.json
{"require": {"laravel/framework": "^10.0"}}
=== app/Http/Kernel.php
<?php
namespace App\Http;
class Kernel extends HttpKernel {
    protected $routeMiddleware = ['auth' => \App\Http\Middleware\Authenticate::class];
}
=== app/Http/Controllers/BoatController.php
<?php
namespace App\Http\Controllers;
class BoatController extends Controller {
    public function destroy($id) { Boat::destroy($id); return response('', 204); }
}
=== routes/web.php
<?php
use App\Http\Controllers\BoatController;
Route::prefix('/yard')->group(function () {
    Route::prefix('/dock')->middleware('auth')->group(function () {
        Route::delete('/boats/{id}', [BoatController::class, 'destroy']);
    });
    Route::delete('/boats/{id}', [BoatController::class, 'destroy']);
});
Route::name('bay.')->group(static function () {
    Route::group(['prefix' => 'bay', 'middleware' => ['auth']], function () {
        Route::delete('/boats/{id}', [BoatController::class, 'destroy']);
    });
    Route::delete('/shore/boats/{id}', [BoatController::class, 'destroy']);
});
Route::middleware('auth')->group(function () {
    Route::controller(BoatController::class)->prefix('ship')->group(function () {
        Route::delete('/boats/{id}', 'destroy');
    });
    Route::delete('/sea/boats/{id}', [BoatController::class, 'destroy']);
});
'''
WANT["larnest"] = {"DELETE /yard/dock/boats/{id}": (R, _BOAT), "DELETE /yard/boats/{id}": (U, _BOAT), "DELETE /bay/boats/{id}": (R, _BOAT), "DELETE /shore/boats/{id}": (U, _BOAT),
                   "DELETE /ship/boats/{id}": (R, _BOAT), "DELETE /sea/boats/{id}": (R, _BOAT)}
WANT["larlist"] = {"DELETE /second/boats/{id}": (R, _BOAT), "DELETE /oldarray/boats/{id}": (R, _BOAT), "DELETE /classes/boats/{id}": (R, _BOAT), "DELETE /open/boats/{id}": (U, _BOAT),
                   "DELETE /open/late/{id}": (R, _BOAT), "DELETE /open/two/{id}": (R, _BOAT), "DELETE /open/lang/{id}": (U, _BOAT)}

# Lumen: 배열에 적은 middleware
SRC["lumen"] = r'''
=== app/Http/Controllers/BoatController.php
<?php
namespace App\Http\Controllers;
class BoatController extends Controller {
    public function index() { return Boat::all(); }
    public function tide($id) { Tide::destroy($id); }
    public function destroy($id) { Boat::destroy($id); return response('', 204); }
}
=== app/Http/Controllers/Staff/BoatController.php
<?php
namespace App\Http\Controllers\Staff;
class BoatController extends Controller {
    public function index() { return Boat::all(); }
    public function tide($id) { Tide::destroy($id); }
    public function destroy($id) { Boat::destroy($id); return response('', 204); }
}
=== composer.json
{"require": {"laravel/lumen-framework": "^9.0"}}
=== routes/web.php
<?php
$router->get('/ping', function () { return 'pong'; });
$router->group(['prefix' => 'api', 'middleware' => 'auth', 'namespace' => 'Staff'], function () use ($router) {
    $router->get('/boats', 'BoatController@index');
    $router->delete('/boats/{id}', ['uses' => 'BoatController@destroy']);
});
$router->delete('/boats/{id}', 'BoatController@destroy');
$router->delete('/tides/{id}', ['middleware' => 'auth', 'uses' => 'BoatController@tide']);
'''
WANT["lumen"] = {
    "GET /api/boats": (R, "app/Http/Controllers/Staff/BoatController.php BoatController.index"),
    "DELETE /api/boats/{id}": (R, "app/Http/Controllers/Staff/BoatController.php BoatController.destroy"),
    "DELETE /boats/{id}": (U, "app/Http/Controllers/BoatController.php BoatController.destroy"),
    "GET /ping": (U, "routes/web.php <closure>"),
    "DELETE /tides/{id}": (R, "app/Http/Controllers/BoatController.php BoatController.tide"),
}

# Slim: 묶음 안의 묶음과 뒤에 이어 건 검사
SRC["slim"] = r'''
=== app/middleware.php
<?php
declare(strict_types=1);
use App\SessionLoad;
use Slim\App;
return function (App $app) {
    $app->add(SessionLoad::class);
    $app->addRoutingMiddleware();
};
=== app/routes.php
<?php
declare(strict_types=1);
use App\ListBoats;
use App\DropBoat;
use App\NeedUser;
use App\Track;
use Slim\App;
use Slim\Interfaces\RouteCollectorProxyInterface as Group;
return function (App $app) {
    $app->get('/', function ($request, $response) { $response->getBody()->write('hi'); return $response; });
    $app->group('/boats', function (Group $group) {
        $group->get('', ListBoats::class);
        $group->group('/staff', function (Group $inner) {
            $inner->delete('/{id}', DropBoat::class)->setName('drop');
        })->add(NeedUser::class);
    });
    $app->group('/docks', function (Group $group) {
        $group->delete('/{id}', DropBoat::class . ':dock');
    })->add(Track::class);
    $lock = function ($request, $handler) {
        if (empty($_SESSION['user'])) {
            $response = new \Slim\Psr7\Response();
            return $response->withHeader('Location', '/login')->withStatus(302);
        }
        return $handler->handle($request);
    };
    $app->delete('/tides/{id}', DropBoat::class . ':tide')->add($lock);
    $app->delete('/piers/{id}', DropBoat::class . ':pier')->add(function ($request, $handler) {
        $user = $request->getAttribute('user');
        if ($user === null) { throw new \Slim\Exception\HttpUnauthorizedException($request); }
        return $handler->handle($request);
    });
};
=== composer.json
{"require": {"slim/slim": "^4.0"}}
=== public/index.php
<?php
use DI\ContainerBuilder;
use Slim\Factory\AppFactory;
require __DIR__ . '/../vendor/autoload.php';
$app = AppFactory::create();
$middleware = require __DIR__ . '/../app/middleware.php';
$middleware($app);
$routes = require __DIR__ . '/../app/routes.php';
$routes($app);
$app->run();
=== src/DropBoat.php
<?php
namespace App;
class DropBoat {
    public function __invoke($request, $response, $args) { $this->db->drop('Boat', $args['id']); return $response; }
    public function dock($request, $response, $args) { $this->db->drop('Dock', $args['id']); return $response; }
    public function tide($request, $response, $args) { $this->db->drop('Tide', $args['id']); return $response; }
    public function pier($request, $response, $args) { $this->db->drop('Pier', $args['id']); return $response; }
}
=== src/ListBoats.php
<?php
namespace App;
class ListBoats { public function __invoke($request, $response) { $response->getBody()->write(json_encode($this->db->all('Boat'))); return $response; } }
=== src/NeedUser.php
<?php
namespace App;
use Psr\Http\Server\MiddlewareInterface;
class NeedUser implements MiddlewareInterface {
    public function process($request, $handler) {
        if (!$request->getAttribute('user')) { throw new HttpUnauthorizedException($request); }
        return $handler->handle($request);
    }
}
=== src/SessionLoad.php
<?php
namespace App;
use Psr\Http\Server\MiddlewareInterface;
class SessionLoad implements MiddlewareInterface {
    public function process($request, $handler) {
        if (isset($_SESSION['user'])) { $request = $request->withAttribute('user', $_SESSION['user']); }
        return $handler->handle($request);
    }
}
=== src/Track.php
<?php
namespace App;
use Psr\Http\Server\MiddlewareInterface;
class Track implements MiddlewareInterface {
    public function process($request, $handler) {
        $this->log->info('call', ['user' => $request->getAttribute('user')]);
        return $handler->handle($request);
    }
}
'''
WANT["slim"] = {
    "GET /": (U, "app/routes.php <closure>"),
    "GET /boats": (U, "src/ListBoats.php ListBoats.__invoke"),
    "DELETE /boats/staff/{id}": (R, "src/DropBoat.php DropBoat.__invoke"),
    "DELETE /docks/{id}": (U, "src/DropBoat.php DropBoat.dock"),
    "DELETE /piers/{id}": (R, "src/DropBoat.php DropBoat.pier"),
    "DELETE /tides/{id}": (R, "src/DropBoat.php DropBoat.tide"),
}

# Slim: 앱 전체에 건 라이브러리 검사와 빼 둔 주소
SRC["slimjwt"] = r'''
=== app/middleware.php
<?php
declare(strict_types=1);
use App\SessionLoad;
use Slim\App;
return function (App $app) {
    $app->add(new \Tuupola\Middleware\JwtAuthentication(["path" => ["/boats", "/docks"], "ignore" => ["/boats/staff"], "secret" => getenv("JWT_SECRET")]));
    $app->addRoutingMiddleware();
};
=== app/routes.php
<?php
declare(strict_types=1);
use App\ListBoats;
use App\DropBoat;
use App\NeedUser;
use App\Track;
use Slim\App;
use Slim\Interfaces\RouteCollectorProxyInterface as Group;
return function (App $app) {
    $app->get('/', function ($request, $response) { $response->getBody()->write('hi'); return $response; });
    $app->group('/boats', function (Group $group) {
        $group->get('', ListBoats::class);
        $group->group('/staff', function (Group $inner) {
            $inner->delete('/{id}', DropBoat::class)->setName('drop');
        });
    });
    $app->group('/docks', function (Group $group) {
        $group->delete('/{id}', DropBoat::class . ':dock');
    })->add(Track::class);
    $lock = function ($request, $handler) {
        if (empty($_SESSION['user'])) {
            $response = new \Slim\Psr7\Response();
            return $response->withHeader('Location', '/login')->withStatus(302);
        }
        return $handler->handle($request);
    };
    $app->delete('/tides/{id}', DropBoat::class . ':tide')->add($lock);
    $app->delete('/piers/{id}', DropBoat::class . ':pier')->add(function ($request, $handler) {
        $user = $request->getAttribute('user');
        if ($user === null) { throw new \Slim\Exception\HttpUnauthorizedException($request); }
        return $handler->handle($request);
    });
};
=== composer.json
{"require": {"slim/slim": "^4.0"}}
=== public/index.php
<?php
use DI\ContainerBuilder;
use Slim\Factory\AppFactory;
require __DIR__ . '/../vendor/autoload.php';
$app = AppFactory::create();
$middleware = require __DIR__ . '/../app/middleware.php';
$middleware($app);
$routes = require __DIR__ . '/../app/routes.php';
$routes($app);
$app->run();
=== src/DropBoat.php
<?php
namespace App;
class DropBoat {
    public function __invoke($request, $response, $args) { $this->db->drop('Boat', $args['id']); return $response; }
    public function dock($request, $response, $args) { $this->db->drop('Dock', $args['id']); return $response; }
    public function tide($request, $response, $args) { $this->db->drop('Tide', $args['id']); return $response; }
    public function pier($request, $response, $args) { $this->db->drop('Pier', $args['id']); return $response; }
}
=== src/ListBoats.php
<?php
namespace App;
class ListBoats { public function __invoke($request, $response) { $response->getBody()->write(json_encode($this->db->all('Boat'))); return $response; } }
=== src/NeedUser.php
<?php
namespace App;
use Psr\Http\Server\MiddlewareInterface;
class NeedUser implements MiddlewareInterface {
    public function process($request, $handler) {
        if (!$request->getAttribute('user')) { throw new HttpUnauthorizedException($request); }
        return $handler->handle($request);
    }
}
=== src/SessionLoad.php
<?php
namespace App;
use Psr\Http\Server\MiddlewareInterface;
class SessionLoad implements MiddlewareInterface {
    public function process($request, $handler) {
        if (isset($_SESSION['user'])) { $request = $request->withAttribute('user', $_SESSION['user']); }
        return $handler->handle($request);
    }
}
=== src/Track.php
<?php
namespace App;
use Psr\Http\Server\MiddlewareInterface;
class Track implements MiddlewareInterface {
    public function process($request, $handler) {
        $this->log->info('call', ['user' => $request->getAttribute('user')]);
        return $handler->handle($request);
    }
}
'''
WANT["slimjwt"] = {
    "GET /": (U, "app/routes.php <closure>"),
    "GET /boats": (R, "src/ListBoats.php ListBoats.__invoke"),
    "DELETE /boats/staff/{id}": (U, "src/DropBoat.php DropBoat.__invoke"),
    "DELETE /docks/{id}": (R, "src/DropBoat.php DropBoat.dock"),
    "DELETE /piers/{id}": (R, "src/DropBoat.php DropBoat.pier"),
    "DELETE /tides/{id}": (R, "src/DropBoat.php DropBoat.tide"),
}

# Rails: namespace · scope module
SRC["railsnames"] = r'''
=== app/controllers/admin/boats_controller.rb
module Admin
  class BoatsController < ApplicationController
    before_action :authenticate_user!
    def index
      render json: Boat.all
    end
    def destroy
      Boat.find(params[:id]).destroy
    end
  end
end
=== app/controllers/api/v1/boats_controller.rb
class Api::V1::BoatsController < ApplicationController
  def index
    render json: Boat.all
  end
end
=== app/controllers/boats_controller.rb
class BoatsController < ApplicationController
  def index
    render json: Boat.all
  end
  def destroy
    Boat.find(params[:id]).destroy
  end
end
=== config/routes.rb
Rails.application.routes.draw do
  resources :boats, only: [:index, :destroy]
  namespace :admin do
    resources :boats, only: [:index, :destroy]
  end
  namespace :api do
    namespace :v1 do
      get 'boats', to: 'boats#index'
    end
  end
  scope module: 'admin', path: 'staff' do
    get 'boats', to: 'boats#index'
  end
  get 'old/boats', to: 'api/v1/boats#index'
end
=== Gemfile
gem 'rails'
'''
WANT["railsnames"] = {
    "GET /admin/boats": (R, "app/controllers/admin/boats_controller.rb BoatsController.index"),
    "DELETE /admin/boats/{id}": (R, "app/controllers/admin/boats_controller.rb BoatsController.destroy"),
    "GET /api/v1/boats": (U, "app/controllers/api/v1/boats_controller.rb BoatsController.index"),
    "GET /boats": (U, "app/controllers/boats_controller.rb BoatsController.index"),
    "DELETE /boats/{id}": (U, "app/controllers/boats_controller.rb BoatsController.destroy"),
    "GET /old/boats": (U, "app/controllers/api/v1/boats_controller.rb BoatsController.index"),
    "GET /staff/boats": (R, "app/controllers/admin/boats_controller.rb BoatsController.index"),
}

# Django: 앱마다 이름이 같은 뷰
SRC["djangonames"] = r'''
=== crane/__init__.py

=== crane/urls.py
from django.urls import path
from django.contrib.auth.decorators import login_required
from . import views
urlpatterns = [
    path("", views.index),
    path("detail/", login_required(views.detail)),
]
=== crane/views.py
from django.http import JsonResponse
def index(request):
    return JsonResponse({"a": "crane"})
def detail(request):
    return JsonResponse({"a": "crane one"})
=== dock/__init__.py

=== dock/urls.py
from django.urls import path
from .views import boats
from dock.views import ships as sh
urlpatterns = [
    path("boats/", boats.index),
    path("ships/", sh.index),
    path("ships/one/", sh.detail),
]
=== dock/views/__init__.py

=== dock/views/boats.py
from django.http import JsonResponse
def index(request):
    return JsonResponse({"a": "dock boats"})
=== dock/views/ships.py
from django.http import JsonResponse
def index(request):
    return JsonResponse({"a": "dock ships"})
def detail(request):
    return JsonResponse({"a": "dock ship"})
=== harbor/__init__.py

=== harbor/urls.py
from django.urls import include, path
import tide.views
from crane import views as crane_views
from tide.views import index as tide_index, Berth
urlpatterns = [
    path("dock/", include("dock.urls")),
    path("crane/", include("crane.urls")),
    path("shed/", include("shed.urls")),
    path("tide/", tide.views.index),
    path("tide2/", tide_index),
    path("crane2/", crane_views.index),
    path("berth/", Berth.as_view()),
    path("berth2/", tide.views.Berth.as_view()),
]
=== requirements.txt
Django==4.2
=== shed/__init__.py

=== shed/urls.py
from django.urls import path
from .views import *
urlpatterns = [
    path("", index),
    path("detail/", detail),
    path("berth/", Berth.as_view()),
]
=== shed/views.py
from django.http import JsonResponse
from django.views import View
def index(request):
    return JsonResponse({"a": "shed"})
def detail(request):
    return JsonResponse({"a": "shed one"})
class Berth(View):
    def get(self, request):
        return JsonResponse({"a": "shed berth"})
=== tide/__init__.py

=== tide/views.py
from django.http import JsonResponse
from django.views import View
def index(request):
    return JsonResponse({"a": "tide"})
class Berth(View):
    def get(self, request):
        return JsonResponse({"a": "tide berth"})
'''
WANT["djangonames"] = {
    "GET /berth": (U, "tide/views.py Berth.get"),
    "GET /berth2": (U, "tide/views.py Berth.get"),
    "ANY /crane": (U, "crane/views.py index"),
    "ANY /crane/detail": (R, "crane/views.py detail"),
    "ANY /crane2": (U, "crane/views.py index"),
    "ANY /dock/boats": (U, "dock/views/boats.py index"),
    "ANY /dock/ships": (U, "dock/views/ships.py index"),
    "ANY /dock/ships/one": (U, "dock/views/ships.py detail"),
    "ANY /shed": (U, "shed/views.py index"),
    "GET /shed/berth": (U, "shed/views.py Berth.get"),
    "ANY /shed/detail": (U, "shed/views.py detail"),
    "ANY /tide": (U, "tide/views.py index"),
    "ANY /tide2": (U, "tide/views.py index"),
}

# Django: 뷰가 받는 요청 방식
SRC["djangoverbs"] = r'''
=== src/requirements.txt
Django==4.2
djangorestframework==3.15
=== src/urls.py
from django.urls import path
from . import views
urlpatterns = [
    path('a/<int:pk>/', views.a), path('b/', views.b), path('c/', views.c), path('d/', views.d), path('e/', views.e), path('f/', views.f), path('g/', views.g),
]
=== src/views.py
from rest_framework.decorators import api_view
from django.views.decorators.http import require_POST, require_http_methods, require_GET
from django.http import JsonResponse
@api_view(['GET', 'DELETE'])
def a(request, pk):
    return JsonResponse({})
@api_view()
def b(request):
    return JsonResponse({})
@api_view(["POST"])
def c(request):
    return JsonResponse({})
@require_POST
def d(request):
    return JsonResponse({})
@require_http_methods(["PUT", "PATCH"])
def e(request):
    return JsonResponse({})
@api_view(http_method_names=['PATCH'])
def f(request):
    return JsonResponse({})
def g(request):
    return JsonResponse({})
'''
WANT["djangoverbs"] = {
    "GET,DELETE /a/<int:pk>": (U, "views.py a"),
    "GET /b": (U, "views.py b"),
    "POST /c": (U, "views.py c"),
    "POST /d": (U, "views.py d"),
    "PUT,PATCH /e": (U, "views.py e"),
    "PATCH /f": (U, "views.py f"),
    "ANY /g": (U, "views.py g"),
}

# ------------------------------------------------------------------ 자바스크립트: 검사를 내보내고 가져오는 모양들 (F 는 검사가 든 파일)
BODY = "try { req.user = jwt.verify(req.headers.authorization, process.env.K); next(); } catch (e) { res.status(401).end(); }"
FORMS = {
 "m1": ("module.exports = function (req, res, next) { %s };", "const crewOnly = require('./F');", "crewOnly"),
 "m2": ("module.exports = function onlyCrew(req, res, next) { %s };", "const crewOnly = require('./F');", "crewOnly"),
 "m3": ("module.exports = (req, res, next) => { %s };", "const crewOnly = require('./F');", "crewOnly"),
 "m4": ("module.exports = async (req, res, next) => { %s };", "const crewOnly = require('./F');", "crewOnly"),
 "m5": ("exports = module.exports = function (req, res, next) { %s };", "const crewOnly = require('./F');", "crewOnly"),
 "m6": ("module.exports = { onlyCrew: function (req, res, next) { %s } };", "const { onlyCrew } = require('./F');", "onlyCrew"),
 "m7": ("exports.onlyCrew = (req, res, next) => { %s };", "const { onlyCrew } = require('./F');", "onlyCrew"),
 "m8": ("exports.onlyCrew = (req, res, next) => { %s };", "const g = require('./F');", "g.onlyCrew"),
 "m9": ("export default (req, res, next) => { %s };", "import crewOnly from './F';", "crewOnly"),
 "m10": ("export default function (req, res, next) { %s }", "import crewOnly from './F';", "crewOnly"),
 "m11": ("export default async function onlyCrew(req, res, next) { %s }", "import crewOnly from './F';", "crewOnly"),
 "m12": ("module.exports.onlyCrew = function (req, res, next) { %s };", "const { onlyCrew } = require('./F');", "onlyCrew"),
 "m13": ("const onlyCrew = (req, res, next) => { %s };\nmodule.exports = onlyCrew;", "const crewOnly = require('./F');", "crewOnly"),
 "m14": ("function onlyCrew(req, res, next) { %s }\nmodule.exports = { onlyCrew };", "const { onlyCrew } = require('./F');", "onlyCrew"),
 "m15": ("module.exports = function (role) { return function (req, res, next) { %s }; };", "const crewOnly = require('./F');", "crewOnly('staff')"),
 "m16": ("module.exports = (role) => (req, res, next) => { %s };", "const crewOnly = require('./F');", "crewOnly('staff')"),
 "m17": ("module.exports = { onlyCrew(req, res, next) { %s } };", "const { onlyCrew } = require('./F');", "onlyCrew"),
 "m18": ("module.exports = { onlyCrew: (req, res, next) => { %s } };", "const g = require('./F');", "g.onlyCrew"),
 "m19": ("export const onlyCrew = async (req, res, next) => { %s };", "import { onlyCrew } from './F';", "onlyCrew"),
 "m20": ("export const onlyCrew = async (req, res, next) => { %s };", "import * as g from './F';", "g.onlyCrew"),
 "m21": ("class Crew { only(req, res, next) { %s } }\nmodule.exports = new Crew();", "const g = require('./F');", "g.only"),
 "m22": ("class Crew { static only(req, res, next) { %s } }\nmodule.exports = Crew;", "const g = require('./F');", "g.only"),
 "m23": ("module.exports = function (app) { return (req, res, next) => { %s }; };", "const crewOnly = require('./F')(app);", "crewOnly"),
 "m24": ("module.exports = () => async (req, res, next) => { %s };", "const crewOnly = require('./F');", "crewOnly()"),
 "m25": ("module.exports = function (req, res, next) { %s };", "", "require('./F')"),
 "m26": ("exports.onlyCrew = (req, res, next) => { %s };", "", "require('./F').onlyCrew"),
}


def exports(td: Path) -> tuple:
    """모양마다 작은 앱 하나씩. 검사를 건 /cranes 는 막히고 걸지 않은 /piers 는 열려 있어야 한다"""
    from analyzer.common import FAULTS
    top, bad, n = td / "exports", [], 0
    for k, (make, imp, use) in FORMS.items():
        for ext in ("js", "ts"):
            d, esm = top / (k + ext), make.startswith("export ")
            d.mkdir(parents=True)
            (d / "package.json").write_text('{"name": "%s", "dependencies": {"express": "4", "jsonwebtoken": "9"}}' % (k + ext), encoding="utf-8")
            (d / f"lock.{ext}").write_text(("import jwt from 'jsonwebtoken';\n" if esm else "const jwt = require('jsonwebtoken');\n") + make % BODY + "\n", encoding="utf-8")
            (d / f"app.{ext}").write_text(("import express from 'express';\n" if esm else "const express = require('express');\n") + "const app = express();\n" + imp.replace("./F", "./lock") +
                                          "\nfunction crane(req, res) { res.json(load(req.params.id)); }\nfunction pier(req, res) { res.json(load(req.params.id)); }\n"
                                          f"app.get('/{k}{ext}/cranes/:id', {use.replace('./F', './lock')}, crane);\napp.get('/{k}{ext}/piers/:id', pier);\n", encoding="utf-8")
    del FAULTS[:]
    got = judge(top, td / "cache_exports")
    for k, (make, _imp, _use) in FORMS.items():
        for ext in ("js", "ts"):
            for path, want in (("cranes", R), ("piers", U)):
                n, have = n + 1, got.get(f"GET /{k}{ext}/{path}/:id")
                if not have or have[0][0] != want:
                    bad.append(f"{make[:60]} ({ext}) — /{path} 는 {want} 이어야 하는데 {have}")
    return bad + [f"exports: 분석 중 실패 {x}" for x in FAULTS[:2]], n



def judge(src: Path, cache: Path) -> dict:
    """주소 → [(판정, 처리 함수)]"""
    from gate_off_test import graph_of
    g, out = graph_of(src, cache), {}
    for e in g.registrations():
        a, f = e.get("judged") or g.auth[e["fid"]], g.funcs[e["fid"]]
        if (a.get("decisive") or {}).get("kind") != "php-mvc-file" and e["framework"] != "php-file":           # 웹 루트 안의 파일마다 하나씩 붙는 주소
            out.setdefault(e["method"] + " " + e["path"], []).append((a["status"], f"{f['file']} {f['cls'] + '.' if f['cls'] else ''}{f['name']}"))
    return out


def check(td: Path, src: dict, want: dict, only: list) -> tuple:
    """표본마다 주소 · 판정 · 처리 함수를 맞춰 본다 → (틀린 것, 본 주소 수)"""
    from analyzer.common import FAULTS
    from gate_off_test import write
    bad, n = [], 0
    for name, text in src.items():
        if only and name not in only:
            continue
        write(td / name, text)
        del FAULTS[:]
        got = judge(td / name, td / ("cache_" + name))
        if only:
            print(name, *(f"\n  {k:34} {v}" for k, v in got.items()), sep="")
        for k in {*want[name], *got}:
            n += 1
            if [want[name].get(k)] != got.get(k):
                bad.append(f"{name}: {k} — {want[name].get(k) or '없어야 할 주소'} 인데 {got.get(k) or '찾지 못함'}")
        if FAULTS:
            bad.append(f"{name}: 분석 중 실패 {FAULTS[:2]}")
    return bad, n


# Express: 점 앞에서 줄을 바꿔 이어 적은 라우터와, 주소 옆에 바로 적은 미들웨어
SRC["lines"] = r'''
=== package.json
{"dependencies": {"express": "^4.18.0", "passport": "^0.7.0"}}
=== src/app.js
const express = require('express');
const app = express();
app.use(express.json());
app.use('/boats', require('./boats'));
app.use('/docks', require('./docks'));
app.listen(3000);
=== src/lock.js
const jwt = require('jsonwebtoken');
exports.lock = (req, res, next) => {
  try {
    req.user = jwt.verify(req.headers.authorization, process.env.KEY);
    next();
  } catch (e) {
    res.sendStatus(401);
  }
};
exports.crew = (role) => (req, res, next) => {
  if (!req.user || req.user.role !== role) return res.sendStatus(403);
  next();
};
=== src/boats.js
const { lock } = require('./lock');
const boats = require('./store');
const router = require('express').Router();
const list = (req, res) => res.json(boats.all());
const show = (req, res) => res.json(boats.one(req.params.id));
const add = (req, res) => res.json(boats.add(req.body));
const drop = (req, res) => res.json(boats.drop(req.params.id));
const ID = '/:id';

router
  .route('/')
  .get(list)
  .post(lock, add);

router
  // 한 척
  .route(`${ID}/keep`)
  .all(function (req, res, next) {
    if (!req.session.user) return res.sendStatus(401);
    next();
  })
  .get(show)
  .delete(drop);

router.route(ID)
  .get(show)
  .delete(lock, drop);
module.exports = router;
=== src/docks.js
const passport = require('passport');
const { lock, crew } = require('./lock');
const boats = require('./store');
const router = require('express').Router();
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const move = (req, res) => res.json(boats.move(req.params.id, req.body.dock));

router.put('/same/:id', (req, res, next) => lock(req, res, next), move);
router.put('/made/:id', (req, res, next) => crew('chief')(req, res, next), move);
router.put('/lib/:id', (req, res, next) => {
  return passport.authenticate('jwt', { session: false })(req, res, next);
}, move);
router.put('/ask/:id', (req, res, next) => {
  if (req.session && req.session.userId) {
    return next();
  }
  return res.status(401).json({ error: 'login' });
}, move);
router.put('/short/:id', (req, res, next) => (req.user ? next() : res.sendStatus(401)), move);
router.put('/wrapped/:id', wrap(async (req, res, next) => {
  if (!req.user) return res.sendStatus(401);
  next();
}), move);
router.put('/many/:id', [(req, res, next) => {
  if (!req.user) return res.sendStatus(401);
  next();
}], move);
router.put('/marked/:id', (req, res, next) => {
  req.authenticated = !!req.user;
  next();
}, move);
router.put('/noted/:id', wrap(async (req, res, next) => {
  console.log('auth', req.user);
  next();
}), move);
module.exports = router;
=== src/store.js
const db = require('better-sqlite3')('boats.db');
exports.all = () => db.prepare('SELECT * FROM boats').all();
exports.one = (id) => db.prepare('SELECT * FROM boats WHERE id = ?').get(id);
exports.add = (b) => db.prepare('INSERT INTO boats (name) VALUES (?)').run(b.name);
exports.drop = (id) => db.prepare('DELETE FROM boats WHERE id = ?').run(id);
exports.move = (id, dock) => db.prepare('UPDATE boats SET dock = ? WHERE id = ?').run(dock, id);
'''
WANT["lines"] = {
    "GET /boats": (U, "src/boats.js list"),
    "POST /boats": (R, "src/boats.js add"),
    "GET /boats/:id": (U, "src/boats.js show"),
    "DELETE /boats/:id": (R, "src/boats.js drop"),
    "ALL /boats/:id/keep": (R, "src/boats.js <callback:router.all>"),
    "GET /boats/:id/keep": (R, "src/boats.js show"),
    "DELETE /boats/:id/keep": (R, "src/boats.js drop"),
    **{f"PUT /docks/{x}/:id": (R, "src/docks.js move") for x in ("same", "made", "lib", "ask", "short", "wrapped", "many")},
    **{f"PUT /docks/{x}/:id": (U, "src/docks.js move") for x in ("marked", "noted")},
}

# Symfony: 앞에 / 가 없는 경로, Request::METHOD_GET, 클래스에 적은 앞부분, 말마다 다른 경로, 자리표시에 붙은 조건, 문서 주석
SRC["symfony"] = r'''
=== composer.json
{"require": {"symfony/framework-bundle": "^6.4"}}
=== src/Controller/BoatController.php
<?php
namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

#[Route('/api', name: 'boat_')]
class BoatController extends AbstractController
{
    #[Route(path: 'boats/list', name: 'list')]
    public function list(): JsonResponse { return $this->json([]); }

    #[Route(path: '/boats/{id}', name: 'show', requirements: ['id' => '\d+'], methods: [Request::METHOD_GET, Request::METHOD_HEAD])]
    public function show(int $id): JsonResponse { return $this->json(['id' => $id]); }

    #[Route('/boats/{id<\d+>}/{page?1}', methods: 'DELETE')]
    public function drop(int $id): JsonResponse { return $this->json([]); }

    #[Route(path: ['en' => '/about', 'ko' => '/intro'], name: 'about', methods: ['GET'])]
    public function about(): JsonResponse { return $this->json([]); }
}
=== src/Controller/DockController.php
<?php
namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Annotation\Route;

class DockController extends AbstractController
{
    /**
     * @Route("/docks/{id}", methods={"PUT", "PATCH"})
     */
    public function save(int $id): JsonResponse { return $this->json([]); }
}
'''
WANT["symfony"] = {
    "ANY /api/boats/list": (U, "src/Controller/BoatController.php BoatController.list"),
    "GET,HEAD /api/boats/{id}": (U, "src/Controller/BoatController.php BoatController.show"),
    "DELETE /api/boats/{id}/{page}": (U, "src/Controller/BoatController.php BoatController.drop"),
    "GET /api/about": (U, "src/Controller/BoatController.php BoatController.about"),
    "PUT,PATCH /docks/{id}": (U, "src/Controller/DockController.php DockController.save"),
}


def main() -> int:
    td, only = tmpdir.make("ca_router_"), sys.argv[1:]
    bad, n = check(td, SRC, WANT, only)
    if not only or "exports" in only:
        more, k = exports(td)
        bad, n = bad + more, n + k
    print("\n".join(bad))
    print(f"주소와 처리 함수: 묶음 {len(only or SRC)}개, 주소 {n}개 가운데 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
