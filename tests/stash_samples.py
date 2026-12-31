"""stash_test.py 가 돌리는 Go 표본: 미들웨어가 요청에 담아 둔 것을 처리 함수가 꺼내 쓰는 모양. 이 시험을 위해 지어낸 것이다.
답을 적는 법은 passby_test.py 의 첫머리와 같다."""

SRC = {
    "pins-gin": {
        "go.mod": "module example.test/pins\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgorm.io/gorm v1.25.0\n)\n",
        "main.go": '''package main

import (
	"github.com/gin-gonic/gin"

	"example.test/pins/handlers"
	"example.test/pins/middleware"
)

func main() {
	r := gin.New()
	r.Use(middleware.Login())

	r.GET("/a/pins/:pinID", handlers.ReadPin)
	r.GET("/b/pins/:pinID", handlers.ReadOwnPin)
	r.PUT("/c/pins/:pinID", handlers.EditPin)
	r.PUT("/d/pins/:pinID", handlers.EditPinLoose)
	r.POST("/e/pins/:pinID/copy", handlers.CopyPin)
	r.POST("/f/pins/remove", handlers.RemovePins)
	r.POST("/g/pins/remove", handlers.RemoveOwnPins)
	r.GET("/h/pins/:pinID", handlers.ReadByName)

	boards := r.Group("/boards/:boardID", middleware.LoadBoard())
	boards.GET("", handlers.ReadBoard)
	boards.DELETE("", handlers.DeleteBoard)
	boards.GET("/pins/:pinID", handlers.BoardPin)
	boards.DELETE("/pins/:pinID", handlers.DropBoardPin)
	boards.PATCH("/move", handlers.MoveBoard)

	open := r.Group("/open/:boardID", middleware.OnlyLoad())
	open.DELETE("", handlers.DeleteOpenBoard)

	slack := r.Group("/slack/:boardID", middleware.SaysNo())
	slack.DELETE("", handlers.DeleteSlackBoard)
	r.Run()
}
''',
        "middleware/login.go": '''package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"example.test/pins/store"
)

const UserKey = "user"

func Login() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
		user, err := store.UserByToken(token)
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set(UserKey, user)
		c.Next()
	}
}

func Me(c *gin.Context) *store.User {
	return c.MustGet(UserKey).(*store.User)
}
''',
        "middleware/board.go": '''package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"example.test/pins/store"
)

func LoadBoard() gin.HandlerFunc {
	return func(c *gin.Context) {
		var board store.Board
		if err := store.DB.First(&board, "id = ?", c.Param("boardID")).Error; err != nil {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		if board.OwnerID != Me(c).ID {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Set("board", &board)
		c.Next()
	}
}

// 담아 두기만 하고 누구의 것인지 보지 않는다
func OnlyLoad() gin.HandlerFunc {
	return func(c *gin.Context) {
		var board store.Board
		if err := store.DB.First(&board, "id = ?", c.Param("boardID")).Error; err != nil {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		c.Set("board", &board)
		c.Next()
	}
}

// 아니라고 답만 하고 이어서 간다
func SaysNo() gin.HandlerFunc {
	return func(c *gin.Context) {
		var board store.Board
		if err := store.DB.First(&board, "id = ?", c.Param("boardID")).Error; err != nil {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		if board.OwnerID != Me(c).ID {
			c.JSON(http.StatusForbidden, gin.H{"error": "not yours"})
		}
		c.Set("board", &board)
		c.Next()
	}
}
''',
        "store/store.go": '''package store

import "gorm.io/gorm"

var DB *gorm.DB

type User struct {
	ID   uint
	Name string
}

type Board struct {
	ID      uint
	OwnerID uint
	Title   string
}

type Pin struct {
	ID        uint
	BoardID   uint
	OwnerID   uint
	OwnerName string
	Text      string
}

func UserByToken(token string) (*User, error) {
	var u User
	err := DB.Joins("JOIN sessions ON sessions.user_id = users.id").Where("sessions.token = ?", token).First(&u).Error
	return &u, err
}

func PinsOf(userID uint) (map[string]Pin, error) {
	var rows []Pin
	if err := DB.Where("owner_id = ?", userID).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := map[string]Pin{}
	for _, p := range rows {
		out[p.Key()] = p
	}
	return out, nil
}
''',
        "handlers/pins.go": '''package handlers

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"example.test/pins/middleware"
	"example.test/pins/store"
)

// 열림 GET /a/pins/{pinID} 로그인만 본다
func ReadPin(c *gin.Context) {
	var pin store.Pin
	if err := store.DB.First(&pin, "id = ?", c.Param("pinID")).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.JSON(http.StatusOK, pin)
}

// 막힘 GET /b/pins/{pinID} 담아 둔 사람으로 조회를 좁힌다
func ReadOwnPin(c *gin.Context) {
	user := c.MustGet("user").(*store.User)
	var pin store.Pin
	if err := store.DB.First(&pin, "id = ? AND owner_id = ?", c.Param("pinID"), user.ID).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.JSON(http.StatusOK, pin)
}

// 막힘 PUT /c/pins/{pinID} 찾은 것을 견준다
func EditPin(c *gin.Context) {
	me := middleware.Me(c)
	var pin store.Pin
	if err := store.DB.First(&pin, "id = ?", c.Param("pinID")).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if pin.OwnerID != me.ID {
		c.Status(http.StatusNotFound)
		return
	}
	store.DB.Model(&pin).Update("text", c.PostForm("text"))
	c.JSON(http.StatusOK, pin)
}

// 열림 PUT /d/pins/{pinID} [답만] return 이 없다
func EditPinLoose(c *gin.Context) {
	me := middleware.Me(c)
	var pin store.Pin
	if err := store.DB.First(&pin, "id = ?", c.Param("pinID")).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if pin.OwnerID != me.ID {
		c.JSON(http.StatusForbidden, gin.H{"error": "not yours"})
	}
	store.DB.Model(&pin).Update("text", c.PostForm("text"))
}

// 막힘 POST /e/pins/{pinID}/copy 내 것만 모은 묶음에 있는지 본다
func CopyPin(c *gin.Context) {
	mine, err := store.PinsOf(middleware.Me(c).ID)
	if err != nil {
		c.Status(http.StatusInternalServerError)
		return
	}
	pin, ok := mine[c.Param("pinID")]
	if !ok {
		c.Status(http.StatusNotFound)
		return
	}
	pin.ID = 0
	store.DB.Create(&pin)
	c.JSON(http.StatusCreated, pin)
}

type idList struct {
	PinIDs []uint `json:"pinIds"`
}

// 열림 POST /f/pins/remove 보낸 번호를 그대로 지운다
func RemovePins(c *gin.Context) {
	var in idList
	if err := c.ShouldBindJSON(&in); err != nil {
		c.Status(http.StatusBadRequest)
		return
	}
	store.DB.Where("id IN ?", in.PinIDs).Delete(&store.Pin{})
	c.Status(http.StatusNoContent)
}

// 막힘 POST /g/pins/remove 내 것 가운데서만
func RemoveOwnPins(c *gin.Context) {
	var in idList
	if err := c.ShouldBindJSON(&in); err != nil {
		c.Status(http.StatusBadRequest)
		return
	}
	store.DB.Where("id IN ? AND owner_id = ?", in.PinIDs, middleware.Me(c).ID).Delete(&store.Pin{})
	c.Status(http.StatusNoContent)
}

// 막힘 GET /h/pins/{pinID} 이름을 대소문자 없이 견준다
func ReadByName(c *gin.Context) {
	var pin store.Pin
	if err := store.DB.First(&pin, "id = ?", c.Param("pinID")).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if !strings.EqualFold(pin.OwnerName, middleware.Me(c).Name) {
		c.Status(http.StatusNotFound)
		return
	}
	c.JSON(http.StatusOK, pin)
}
''',
        "handlers/boards.go": '''package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"example.test/pins/store"
)

func board(c *gin.Context) *store.Board {
	return c.MustGet("board").(*store.Board)
}

// 막힘 GET /boards/{boardID} 미들웨어가 확인하고 담아 준 것
func ReadBoard(c *gin.Context) {
	c.JSON(http.StatusOK, board(c))
}

// 막힘 DELETE /boards/{boardID}
func DeleteBoard(c *gin.Context) {
	b := board(c)
	store.DB.Where("board_id = ?", b.ID).Delete(&store.Pin{})
	store.DB.Delete(&store.Board{}, b.ID)
	c.Status(http.StatusNoContent)
}

// 열림 GET /boards/{boardID}/pins/{pinID} 핀이 그 보드의 것인지 보지 않는다
func BoardPin(c *gin.Context) {
	var pin store.Pin
	if err := store.DB.First(&pin, "id = ?", c.Param("pinID")).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.JSON(http.StatusOK, pin)
}

// 막힘 DELETE /boards/{boardID}/pins/{pinID} 확인한 보드의 핀만
func DropBoardPin(c *gin.Context) {
	b := board(c)
	res := store.DB.Where("id = ? AND board_id = ?", c.Param("pinID"), b.ID).Delete(&store.Pin{})
	if res.RowsAffected == 0 {
		c.Status(http.StatusNotFound)
		return
	}
	c.Status(http.StatusNoContent)
}

type moveBody struct {
	BoardID uint   `json:"boardId"`
	Title   string `json:"title"`
}

// 열림 PATCH /boards/{boardID}/move 주소의 보드를 확인하고 본문에 든 보드를 고친다
func MoveBoard(c *gin.Context) {
	var in moveBody
	if err := c.ShouldBindJSON(&in); err != nil {
		c.Status(http.StatusBadRequest)
		return
	}
	store.DB.Model(&store.Board{}).Where("id = ?", in.BoardID).Update("title", in.Title)
	c.Status(http.StatusNoContent)
}

// 열림 DELETE /open/{boardID} 미들웨어는 담아 두기만 했다
func DeleteOpenBoard(c *gin.Context) {
	store.DB.Delete(&store.Board{}, board(c).ID)
	c.Status(http.StatusNoContent)
}

// 열림 DELETE /slack/{boardID} [답만] 미들웨어가 멈추지 않는다
func DeleteSlackBoard(c *gin.Context) {
	store.DB.Delete(&store.Board{}, board(c).ID)
	c.Status(http.StatusNoContent)
}
''',
    },
    "notes-chi": {
        "go.mod": "module example.test/notes\n\ngo 1.22\n\nrequire (\n\tgithub.com/go-chi/chi/v5 v5.1.0\n\tgithub.com/jmoiron/sqlx v1.4.0\n)\n",
        "main.go": '''package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"example.test/notes/api"
)

func main() {
	s := api.New()
	r := chi.NewRouter()
	r.Use(s.Authenticate)
	r.Get("/a/notes/{noteID}", s.ReadNote)
	r.Get("/b/notes/{noteID}", s.ReadOwnNote)
	r.Delete("/c/notes/{noteID}", s.DeleteNote)
	r.Get("/d/notes/{noteID}", s.ReadShared)
	r.Post("/e/notes/{noteID}/pin", s.PinNote)
	r.Route("/books/{bookID}", func(r chi.Router) {
		r.Use(s.BookCtx)
		r.Get("/", s.ReadBook)
		r.Put("/", s.RenameBook)
		r.Get("/notes/{noteID}", s.BookNote)
		r.Delete("/notes/{noteID}", s.DropBookNote)
	})
	r.Route("/shelves/{shelfID}", func(r chi.Router) {
		r.Use(s.ShelfCtx)
		r.Delete("/", s.DeleteShelf)
	})
	http.ListenAndServe(":8080", r)
}
''',
        "api/context.go": '''package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

type ctxKey int

const (
	userKey ctxKey = iota
	bookKey
	shelfKey
)

func (s *Server) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, err := s.userByToken(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if err != nil {
			http.Error(w, "login first", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, user)))
	})
}

func currentUser(r *http.Request) *User {
	u, _ := r.Context().Value(userKey).(*User)
	return u
}

func (s *Server) BookCtx(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		book, err := s.bookFor(r.Context(), chi.URLParam(r, "bookID"), currentUser(r).ID)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		ctx := context.WithValue(r.Context(), bookKey, book)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func bookFrom(ctx context.Context) *Book {
	b, _ := ctx.Value(bookKey).(*Book)
	return b
}

// 담아 두기만 한다
func (s *Server) ShelfCtx(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var shelf Shelf
		if err := s.db.GetContext(r.Context(), &shelf, "SELECT * FROM shelves WHERE id = $1", chi.URLParam(r, "shelfID")); err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), shelfKey, &shelf)))
	})
}
''',
        "api/store.go": '''package api

import (
	"context"
	"os"

	"github.com/jmoiron/sqlx"
)

type Server struct {
	db *sqlx.DB
}

type User struct {
	ID   int64  `db:"id"`
	Name string `db:"name"`
}

type Book struct {
	ID      int64  `db:"id"`
	OwnerID int64  `db:"owner_id"`
	Title   string `db:"title"`
}

type Shelf struct {
	ID      int64 `db:"id"`
	OwnerID int64 `db:"owner_id"`
}

type Note struct {
	ID      int64  `db:"id"`
	BookID  int64  `db:"book_id"`
	OwnerID int64  `db:"owner_id"`
	Body    string `db:"body"`
}

func New() *Server {
	return &Server{db: sqlx.MustConnect("postgres", os.Getenv("DATABASE_URL"))}
}

func (s *Server) userByToken(ctx context.Context, token string) (*User, error) {
	var u User
	err := s.db.GetContext(ctx, &u, "SELECT u.* FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = $1", token)
	return &u, err
}

func (s *Server) bookFor(ctx context.Context, bookID string, userID int64) (*Book, error) {
	var b Book
	err := s.db.GetContext(ctx, &b, "SELECT * FROM books WHERE id = $1 AND owner_id = $2", bookID, userID)
	return &b, err
}

func (s *Server) note(ctx context.Context, noteID string) (*Note, error) {
	var n Note
	err := s.db.GetContext(ctx, &n, "SELECT * FROM notes WHERE id = $1", noteID)
	return &n, err
}

func (s *Server) noteIDs(ctx context.Context, userID int64) ([]string, error) {
	var ids []string
	err := s.db.SelectContext(ctx, &ids, "SELECT id FROM notes WHERE owner_id = $1", userID)
	return ids, err
}
''',
        "api/notes.go": '''package api

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"
)

// 열림 GET /a/notes/{noteID} 로그인만 본다
func (s *Server) ReadNote(w http.ResponseWriter, r *http.Request) {
	n, err := s.note(r.Context(), chi.URLParam(r, "noteID"))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(n)
}

// 막힘 GET /b/notes/{noteID}
func (s *Server) ReadOwnNote(w http.ResponseWriter, r *http.Request) {
	n, err := s.note(r.Context(), chi.URLParam(r, "noteID"))
	if err != nil || n.OwnerID != currentUser(r).ID {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(n)
}

// 열림 DELETE /c/notes/{noteID} [답만] return 이 없다
func (s *Server) DeleteNote(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "noteID")
	n, err := s.note(r.Context(), id)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if n.OwnerID != currentUser(r).ID {
		http.Error(w, "forbidden", http.StatusForbidden)
	}
	s.db.ExecContext(r.Context(), "DELETE FROM notes WHERE id = $1", id)
	w.WriteHeader(http.StatusNoContent)
}

// 막힘 GET /d/notes/{noteID} 내 번호들 가운데 있을 때만
func (s *Server) ReadShared(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "noteID")
	mine, err := s.noteIDs(r.Context(), currentUser(r).ID)
	if err != nil || !slices.Contains(mine, id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	n, err := s.note(r.Context(), id)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(n)
}

// 열림 POST /e/notes/{noteID}/pin 로그인한 사람은 적어 넣기만 한다
func (s *Server) PinNote(w http.ResponseWriter, r *http.Request) {
	s.db.ExecContext(r.Context(), "UPDATE notes SET pinned_by = $1 WHERE id = $2", currentUser(r).ID, chi.URLParam(r, "noteID"))
	w.WriteHeader(http.StatusNoContent)
}
''',
        "api/books.go": '''package api

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
)

// 막힘 GET /books/{bookID} 미들웨어가 내 것만 찾아 담는다
func (s *Server) ReadBook(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(bookFrom(r.Context()))
}

// 막힘 PUT /books/{bookID}
func (s *Server) RenameBook(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Title string `json:"title"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	s.db.ExecContext(r.Context(), "UPDATE books SET title = $1 WHERE id = $2", in.Title, chi.URLParam(r, "bookID"))
	w.WriteHeader(http.StatusNoContent)
}

// 열림 GET /books/{bookID}/notes/{noteID} 노트가 그 책의 것인지 보지 않는다
func (s *Server) BookNote(w http.ResponseWriter, r *http.Request) {
	n, err := s.note(r.Context(), chi.URLParam(r, "noteID"))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(n)
}

// 막힘 DELETE /books/{bookID}/notes/{noteID} 책까지 함께 건다
func (s *Server) DropBookNote(w http.ResponseWriter, r *http.Request) {
	book := bookFrom(r.Context())
	s.db.ExecContext(r.Context(), "DELETE FROM notes WHERE id = $1 AND book_id = $2", chi.URLParam(r, "noteID"), book.ID)
	w.WriteHeader(http.StatusNoContent)
}

// 열림 DELETE /shelves/{shelfID} 미들웨어는 담아 두기만 했다
func (s *Server) DeleteShelf(w http.ResponseWriter, r *http.Request) {
	shelf := r.Context().Value(shelfKey).(*Shelf)
	s.db.ExecContext(r.Context(), "DELETE FROM shelves WHERE id = $1", shelf.ID)
	w.WriteHeader(http.StatusNoContent)
}
''',
    },
    "plans-spec": {
        "go.mod": "module example.test/plans\n\ngo 1.22\n\nrequire (\n\tgithub.com/go-chi/chi/v5 v5.1.0\n\tgithub.com/oapi-codegen/runtime v1.1.1\n\tgorm.io/gorm v1.25.0\n)\n",
        "api/openapi.yaml": '''openapi: 3.0.0
info: {title: plans, version: "1"}
paths:
  /api/v1/plans/{id}:
    get:
      operationId: getPlan
    delete:
      operationId: deletePlan
    put:
      operationId: updatePlan
''',
        "internal/server/server.gen.go": '''// Package server provides primitives to interact with the openapi HTTP API.
//
// Code generated by github.com/oapi-codegen/oapi-codegen/v2 version v2.4.1 DO NOT EDIT.
package server

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/oapi-codegen/runtime"
)

type ServerInterface interface {
	// (GET /api/v1/plans/{id})
	GetPlan(w http.ResponseWriter, r *http.Request, id int64)
	// (DELETE /api/v1/plans/{id})
	DeletePlan(w http.ResponseWriter, r *http.Request, id int64)
	// (PUT /api/v1/plans/{id})
	UpdatePlan(w http.ResponseWriter, r *http.Request, id int64)
}

type ServerInterfaceWrapper struct {
	Handler ServerInterface
}

func (siw *ServerInterfaceWrapper) GetPlan(w http.ResponseWriter, r *http.Request) {
	var id int64
	if err := runtime.BindStyledParameterWithOptions("simple", "id", chi.URLParam(r, "id"), &id, runtime.BindStyledParameterOptions{}); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	siw.Handler.GetPlan(w, r, id)
}

func (siw *ServerInterfaceWrapper) DeletePlan(w http.ResponseWriter, r *http.Request) {
	var id int64
	if err := runtime.BindStyledParameterWithOptions("simple", "id", chi.URLParam(r, "id"), &id, runtime.BindStyledParameterOptions{}); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	siw.Handler.DeletePlan(w, r, id)
}

func (siw *ServerInterfaceWrapper) UpdatePlan(w http.ResponseWriter, r *http.Request) {
	var id int64
	if err := runtime.BindStyledParameterWithOptions("simple", "id", chi.URLParam(r, "id"), &id, runtime.BindStyledParameterOptions{}); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	siw.Handler.UpdatePlan(w, r, id)
}

type ChiServerOptions struct {
	BaseURL    string
	BaseRouter chi.Router
}

func Handler(si ServerInterface) http.Handler {
	return HandlerWithOptions(si, ChiServerOptions{})
}

func HandlerFromMux(si ServerInterface, r chi.Router) http.Handler {
	return HandlerWithOptions(si, ChiServerOptions{
		BaseRouter: r,
	})
}

func HandlerWithOptions(si ServerInterface, options ChiServerOptions) http.Handler {
	r := options.BaseRouter
	if r == nil {
		r = chi.NewRouter()
	}
	wrapper := ServerInterfaceWrapper{Handler: si}
	r.Group(func(r chi.Router) {
		r.Get(options.BaseURL+"/api/v1/plans/{id}", wrapper.GetPlan)
	})
	r.Group(func(r chi.Router) {
		r.Delete(options.BaseURL+"/api/v1/plans/{id}", wrapper.DeletePlan)
	})
	r.Group(func(r chi.Router) {
		r.Put(options.BaseURL+"/api/v1/plans/{id}", wrapper.UpdatePlan)
	})
	return r
}

type GetPlanRequestObject struct {
	Id int64 `json:"id"`
}

type DeletePlanRequestObject struct {
	Id int64 `json:"id"`
}

type UpdatePlanRequestObject struct {
	Id   int64 `json:"id"`
	Body *PlanUpdate
}

type PlanUpdate struct {
	Name string `json:"name"`
}

type GetPlanResponseObject interface{ VisitGetPlanResponse(w http.ResponseWriter) error }
type DeletePlanResponseObject interface{ VisitDeletePlanResponse(w http.ResponseWriter) error }
type UpdatePlanResponseObject interface{ VisitUpdatePlanResponse(w http.ResponseWriter) error }

type StrictServerInterface interface {
	GetPlan(ctx context.Context, request GetPlanRequestObject) (GetPlanResponseObject, error)
	DeletePlan(ctx context.Context, request DeletePlanRequestObject) (DeletePlanResponseObject, error)
	UpdatePlan(ctx context.Context, request UpdatePlanRequestObject) (UpdatePlanResponseObject, error)
}

func NewStrictHandler(ssi StrictServerInterface) ServerInterface {
	return &strictHandler{ssi: ssi}
}

type strictHandler struct {
	ssi StrictServerInterface
}

func (sh *strictHandler) GetPlan(w http.ResponseWriter, r *http.Request, id int64) {
	response, err := sh.ssi.GetPlan(r.Context(), GetPlanRequestObject{Id: id})
	if err == nil {
		response.VisitGetPlanResponse(w)
	}
}

func (sh *strictHandler) DeletePlan(w http.ResponseWriter, r *http.Request, id int64) {
	response, err := sh.ssi.DeletePlan(r.Context(), DeletePlanRequestObject{Id: id})
	if err == nil {
		response.VisitDeletePlanResponse(w)
	}
}

func (sh *strictHandler) UpdatePlan(w http.ResponseWriter, r *http.Request, id int64) {
	response, err := sh.ssi.UpdatePlan(r.Context(), UpdatePlanRequestObject{Id: id})
	if err == nil {
		response.VisitUpdatePlanResponse(w)
	}
}
''',
        "internal/auth/auth.go": '''package auth

import (
	"context"
	"net/http"
	"strings"
)

type User struct {
	Username string
	OrgID    int64
}

type userKeyType struct{}

var userKey userKeyType

func Authenticator(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, err := parse(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if err != nil {
			http.Error(w, "authentication failed", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, user)))
	})
}

func MustHaveUser(ctx context.Context) User {
	val := ctx.Value(userKey)
	if val == nil {
		panic("no user")
	}
	return val.(User)
}
''',
        "internal/service/plan.go": '''package service

import (
	"context"

	"gorm.io/gorm"
)

type Plan struct {
	ID    int64
	OrgID int64
	Name  string
}

type PlanService struct {
	db *gorm.DB
}

func (s *PlanService) Find(ctx context.Context, id int64) (*Plan, error) {
	var plan Plan
	if err := s.db.WithContext(ctx).First(&plan, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return &plan, nil
}

// 명세의 이름과 같지만 주소가 아니다
func (s *PlanService) DeletePlan(ctx context.Context, id int64) error {
	return s.db.WithContext(ctx).Delete(&Plan{}, "id = ?", id).Error
}

func (s *PlanService) Rename(ctx context.Context, id int64, name string) error {
	return s.db.WithContext(ctx).Model(&Plan{}).Where("id = ?", id).Update("name", name).Error
}
''',
        "internal/handlers/plan_test.go": '''package handlers

import "context"

type fakePlans struct{}

func (f *fakePlans) DeletePlan(_ context.Context, id int64) error { return nil }
''',
        "internal/handlers/plan.go": '''package handlers

import (
	"context"

	"example.test/plans/internal/auth"
	"example.test/plans/internal/server"
	"example.test/plans/internal/service"
)

type ServiceHandler struct {
	plans *service.PlanService
}

// 막힘 GET /api/v1/plans/{id} 같은 조직의 것인지 본다
func (h *ServiceHandler) GetPlan(ctx context.Context, request server.GetPlanRequestObject) (server.GetPlanResponseObject, error) {
	user := auth.MustHaveUser(ctx)
	plan, err := h.plans.Find(ctx, request.Id)
	if err != nil {
		return nil, err
	}
	if plan.OrgID != user.OrgID {
		return server.GetPlan403JSONResponse{Message: "forbidden"}, nil
	}
	return server.GetPlan200JSONResponse(*plan), nil
}

// 열림 DELETE /api/v1/plans/{id} 누구의 것인지 보지 않는다
func (h *ServiceHandler) DeletePlan(ctx context.Context, request server.DeletePlanRequestObject) (server.DeletePlanResponseObject, error) {
	if err := h.plans.DeletePlan(ctx, request.Id); err != nil {
		return nil, err
	}
	return server.DeletePlan200JSONResponse{}, nil
}

// 막힘 PUT /api/v1/plans/{id}
func (h *ServiceHandler) UpdatePlan(ctx context.Context, request server.UpdatePlanRequestObject) (server.UpdatePlanResponseObject, error) {
	user := auth.MustHaveUser(ctx)
	plan, err := h.plans.Find(ctx, request.Id)
	if err != nil {
		return nil, err
	}
	if user.OrgID != plan.OrgID {
		return server.UpdatePlan403JSONResponse{Message: "forbidden"}, nil
	}
	return server.UpdatePlan200JSONResponse{}, h.plans.Rename(ctx, request.Id, request.Body.Name)
}
''',
        "main.go": '''package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"example.test/plans/internal/auth"
	"example.test/plans/internal/handlers"
	"example.test/plans/internal/server"
)

func main() {
	router := chi.NewRouter()
	router.Use(auth.Authenticator)
	server.HandlerFromMux(server.NewStrictHandler(handlers.New()), router)
	http.ListenAndServe(":8080", router)
}
''',
    },
}

# 로그인을 확인하는가: 명세에서 만든 함수에 라우터를 넘겨 다는 것도 그 라우터의 미들웨어를 지난다
LOGIN = {("plans-spec", "GET /api/v1/plans/{id}"): "REQUIRED", ("plans-spec", "DELETE /api/v1/plans/{id}"): "REQUIRED"}
