"""passby_test.py 가 함께 돌리는 표본: 주인을 견주는 곳이 처리 함수가 아니라 틀이 정해 둔 자리(파이프 · 인터셉터 · 라우트 바인딩 · 전역 조건 · 정책 · before_action · 의존성)에 있는 것과,
같은 자리에 있어도 막지 못하는 것. 이 시험을 위해 지어낸 것이다. 답을 적는 법은 passby_test.py 의 첫머리와 같다."""

SRC = {
    "front-nest": {
        "package.json": '{"name": "albums", "dependencies": {"@nestjs/common": "10", "@nestjs/core": "10", "@nestjs/passport": "10", "@prisma/client": "6"}}\n',
        "src/prisma.service.ts": '''import { Injectable } from '@nestjs/common';
import { PrismaClient } from '@prisma/client';

@Injectable()
export class PrismaService extends PrismaClient {}
''',
        "src/album.pipes.ts": '''import { Inject, Injectable, Logger, NotFoundException, PipeTransform, Scope } from '@nestjs/common';
import { REQUEST } from '@nestjs/core';
import { PrismaService } from './prisma.service';

@Injectable({ scope: Scope.REQUEST })
export class MyAlbumPipe implements PipeTransform {
  constructor(private readonly prisma: PrismaService, @Inject(REQUEST) private readonly request: any) {}

  async transform(value: string) {
    const album = await this.prisma.album.findUnique({ where: { id: value } });
    if (!album || album.ownerId !== this.request.user.id) {
      throw new NotFoundException('album');
    }
    return album;
  }
}

@Injectable()
export class AlbumPipe implements PipeTransform {
  constructor(private readonly prisma: PrismaService) {}

  async transform(value: string) {
    const album = await this.prisma.album.findUnique({ where: { id: value } });
    if (!album) throw new NotFoundException('album');
    return album;
  }
}

@Injectable({ scope: Scope.REQUEST })
export class WatchedAlbumPipe implements PipeTransform {
  private readonly log = new Logger('albums');
  constructor(private readonly prisma: PrismaService, @Inject(REQUEST) private readonly request: any) {}

  async transform(value: string) {
    const album = await this.prisma.album.findUnique({ where: { id: value } });
    if (album.ownerId !== this.request.user.id) {
      this.log.warn(`album ${value} opened by ${this.request.user.id}`);
    }
    return album;
  }
}
''',
        "src/albums.controller.ts": '''import { Body, Controller, Delete, Get, Param, Patch, Req, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { AlbumPipe, MyAlbumPipe, WatchedAlbumPipe } from './album.pipes';
import { PrismaService } from './prisma.service';

@Controller('albums')
@UseGuards(AuthGuard('jwt'))
export class AlbumsController {
  constructor(private readonly prisma: PrismaService) {}

  // 막힘 GET /albums/a/:albumId 파이프가 주인을 본다
  @Get('a/:albumId')
  a(@Param('albumId', MyAlbumPipe) album: any) {
    return this.prisma.photo.findMany({ where: { albumId: album.id } });
  }

  // 열림 GET /albums/b/:albumId 파이프는 있는지만 본다
  @Get('b/:albumId')
  b(@Param('albumId', AlbumPipe) album: any) {
    return this.prisma.photo.findMany({ where: { albumId: album.id } });
  }

  // 열림 DELETE /albums/c/:albumId 파이프가 적어 두기만 한다
  @Delete('c/:albumId')
  c(@Param('albumId', WatchedAlbumPipe) album: any) {
    return this.prisma.album.delete({ where: { id: album.id } });
  }

  // 막힘 DELETE /albums/d/:albumId
  @Delete('d/:albumId')
  async d(@Param('albumId', MyAlbumPipe) album: any) {
    await this.prisma.album.delete({ where: { id: album.id } });
  }

  // 막힘 PATCH /albums/e/:photoId 내 기록에 딸린 것만 고친다
  @Patch('e/:photoId')
  e(@Param('photoId') photoId: string, @Body() body: { title: string }, @Req() req: any) {
    return this.prisma.user.update({
      where: { id: req.user.id },
      data: { photos: { update: { where: { id: photoId }, data: { title: body.title } } } },
    });
  }

  // 열림 PATCH /albums/f/:photoId 고칠 것은 번호로만 고른다
  @Patch('f/:photoId')
  async f(@Param('photoId') photoId: string, @Body() body: { title: string }) {
    return this.prisma.photo.update({ where: { id: photoId }, data: { title: body.title } });
  }
}
''',
    },
    "front-spring": {
        "pom.xml": "<project><artifactId>notes</artifactId><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>\n",
        "src/main/java/app/SecurityConfig.java": '''package app;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
@EnableMethodSecurity
public class SecurityConfig {
    @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();
    }
}
''',
        "src/main/java/app/WebConfig.java": '''package app;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.*;
@Configuration
public class WebConfig implements WebMvcConfigurer {
    private final NoteOwnerInterceptor noteOwner;
    private final NoteWatchInterceptor noteWatch;
    public WebConfig(NoteOwnerInterceptor noteOwner, NoteWatchInterceptor noteWatch) { this.noteOwner = noteOwner; this.noteWatch = noteWatch; }
    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(noteOwner).addPathPatterns("/notes/a/*", "/notes/b/**").excludePathPatterns("/notes/b/*/open");
        registry.addInterceptor(noteWatch).addPathPatterns("/notes/c/**");
    }
}
''',
        "src/main/java/app/NoteOwnerInterceptor.java": '''package app;
import jakarta.servlet.http.*;
import java.util.Map;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.*;
@Component
public class NoteOwnerInterceptor implements HandlerInterceptor {
    private final NoteRepository notes;
    public NoteOwnerInterceptor(NoteRepository notes) { this.notes = notes; }
    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        if (!(handler instanceof HandlerMethod)) {
            return true;
        }
        Map<String, String> vars = (Map<String, String>) request.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE);
        Long noteId = Long.parseLong(vars.get("noteId"));
        LoginUser me = (LoginUser) SecurityContextHolder.getContext().getAuthentication().getPrincipal();
        Note note = notes.findById(noteId).orElseThrow();
        if (!note.getOwnerId().equals(me.getId())) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return false;
        }
        return true;
    }
}
''',
        "src/main/java/app/NoteWatchInterceptor.java": '''package app;
import jakarta.servlet.http.*;
import java.util.Map;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.*;
@Component
public class NoteWatchInterceptor implements HandlerInterceptor {
    private final NoteRepository notes;
    public NoteWatchInterceptor(NoteRepository notes) { this.notes = notes; }
    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        Map<String, String> vars = (Map<String, String>) request.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE);
        Long noteId = Long.parseLong(vars.get("noteId"));
        LoginUser me = (LoginUser) SecurityContextHolder.getContext().getAuthentication().getPrincipal();
        Note note = notes.findById(noteId).orElseThrow();
        if (!note.getOwnerId().equals(me.getId())) {
            System.out.println(me.getId() + " opened " + noteId);
        }
        return true;
    }
}
''',
        "src/main/java/app/Note.java": '''package app;
import jakarta.persistence.*;
@Entity
public class Note {
    @Id private Long id;
    private Long ownerId;
    private String title;
    public Long getId() { return id; }
    public Long getOwnerId() { return ownerId; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
}
''',
        "src/main/java/app/NoteRepository.java": '''package app;
import org.springframework.data.jpa.repository.JpaRepository;
public interface NoteRepository extends JpaRepository<Note, Long> {}
''',
        "src/main/java/app/NoteService.java": '''package app;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
@Service
public class NoteService {
    private final NoteRepository notes;
    public NoteService(NoteRepository notes) { this.notes = notes; }

    @PreAuthorize("@guard.owns(#noteId, principal)")
    public Note open(Long noteId) {
        return notes.findById(noteId).orElseThrow();
    }

    public void rename(Long noteId, String title) {
        Note note = open(noteId);
        note.setTitle(title);
        notes.save(note);
    }
}
''',
        "src/main/java/app/ShareService.java": '''package app;
import org.springframework.stereotype.Service;
@Service
public class ShareService {
    private final NoteService notes;
    private final ShareRepository shares;
    public ShareService(NoteService notes, ShareRepository shares) { this.notes = notes; this.shares = shares; }
    public void share(Long noteId, String email) {
        Note note = notes.open(noteId);
        shares.save(new Share(note, email));
    }
}
''',
        "src/main/java/app/NoteController.java": '''package app;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/notes")
public class NoteController {
    private final NoteRepository notes;
    private final NoteService service;
    private final ShareService shares;
    public NoteController(NoteRepository notes, NoteService service, ShareService shares) { this.notes = notes; this.service = service; this.shares = shares; }

    // 막힘 GET /notes/a/{noteId} 인터셉터가 주인을 본다
    @GetMapping("/a/{noteId}")
    public Note a(@PathVariable Long noteId) { return notes.findById(noteId).orElseThrow(); }

    // 열림 GET /notes/a/{noteId}/raw 별표 하나는 한 칸만 걸린다
    @GetMapping("/a/{noteId}/raw")
    public String raw(@PathVariable Long noteId) { return notes.findById(noteId).orElseThrow().getTitle(); }

    // 막힘 DELETE /notes/b/{noteId}/trash 별표 둘은 아래까지 걸린다
    @DeleteMapping("/b/{noteId}/trash")
    public void trash(@PathVariable Long noteId) { notes.deleteById(noteId); }

    // 열림 GET /notes/b/{noteId}/open 빼 둔 주소다
    @GetMapping("/b/{noteId}/open")
    public Note opened(@PathVariable Long noteId) { return notes.findById(noteId).orElseThrow(); }

    // 열림 DELETE /notes/c/{noteId} 인터셉터가 적어 두기만 한다
    @DeleteMapping("/c/{noteId}")
    public void c(@PathVariable Long noteId) { notes.deleteById(noteId); }

    // 막힘 POST /notes/d/{noteId}/share 다른 빈을 부르면 @PreAuthorize 가 돈다
    @PostMapping("/d/{noteId}/share")
    public void share(@PathVariable Long noteId, @RequestParam String email) { shares.share(noteId, email); }

    // 열림 PUT /notes/e/{noteId} 같은 클래스 안에서 부르면 돌지 않는다
    @PutMapping("/e/{noteId}")
    public void rename(@PathVariable Long noteId, @RequestParam String title) { service.rename(noteId, title); }
}
''',
    },
    "front-laravel": {
        "composer.json": '{"name": "shop/desk", "require": {"laravel/framework": "^11.0", "laravel/sanctum": "^4.0"}}\n',
        "app/Providers/AppServiceProvider.php": '''<?php

namespace App\\Providers;

use App\\Models\\Order;
use Illuminate\\Support\\Facades\\Route;
use Illuminate\\Support\\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        Route::bind('ticket', fn (string $value) => request()->user()->tickets()->findOrFail($value));

        Route::bind('order', function (string $value) {
            return Order::where('id', $value)->firstOrFail();
        });
    }
}
''',
        "app/Models/Invoice.php": '''<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Builder;
use Illuminate\\Database\\Eloquent\\Model;

class Invoice extends Model
{
    protected static function booted(): void
    {
        static::addGlobalScope('owner', function (Builder $query) {
            $query->where('user_id', auth()->id());
        });
    }
}
''',
        "app/Models/Article.php": '''<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Builder;
use Illuminate\\Database\\Eloquent\\Model;

class Article extends Model
{
    protected static function booted(): void
    {
        static::addGlobalScope('published', function (Builder $query) {
            $query->whereNotNull('published_at');
        });
    }
}
''',
        "app/Models/OwnerScope.php": '''<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Builder;
use Illuminate\\Database\\Eloquent\\Model;
use Illuminate\\Database\\Eloquent\\Scope;
use Illuminate\\Support\\Facades\\Auth;

class OwnerScope implements Scope
{
    public function apply(Builder $builder, Model $model): void
    {
        $builder->where($model->getTable() . '.user_id', Auth::id());
    }
}
''',
        "app/Models/HasOwner.php": '''<?php

namespace App\\Models;

trait HasOwner
{
    protected static function bootHasOwner(): void
    {
        static::addGlobalScope(new OwnerScope());
    }
}
''',
        "app/Models/Receipt.php": '''<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Receipt extends Model
{
    use HasOwner;
}
''',
        "app/Models/Vault.php": '''<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Vault extends Model
{
    public function resolveRouteBinding($value, $field = null)
    {
        return auth()->user()->vaults()->where('id', $value)->firstOrFail();
    }
}
''',
        "app/Models/Order.php": '''<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Order extends Model
{
}
''',
        "app/Models/Ticket.php": '''<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Ticket extends Model
{
}
''',
        "routes/api.php": '''<?php

use App\\Http\\Controllers\\DeskController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::get('/tickets/{ticket}', [DeskController::class, 'ticket']);
    Route::get('/orders/{order}', [DeskController::class, 'order']);
    Route::get('/invoices/{invoice}', [DeskController::class, 'invoice']);
    Route::delete('/invoices/{id}/drop', [DeskController::class, 'dropInvoice']);
    Route::get('/invoices/{id}/any', [DeskController::class, 'anyInvoice']);
    Route::delete('/articles/{article}', [DeskController::class, 'dropArticle']);
    Route::delete('/receipts/{receipt}', [DeskController::class, 'dropReceipt']);
    Route::delete('/vaults/{vault}', [DeskController::class, 'dropVault']);
});
''',
        "app/Http/Controllers/DeskController.php": '''<?php

namespace App\\Http\\Controllers;

use App\\Models\\Article;
use App\\Models\\Invoice;
use App\\Models\\Order;
use App\\Models\\Receipt;
use App\\Models\\Ticket;
use App\\Models\\Vault;

class DeskController extends Controller
{
    // 막힘 GET /api/tickets/{ticket} 바인딩이 내 것에서만 찾는다
    public function ticket(Ticket $ticket)
    {
        return response()->json($ticket->load('messages'));
    }

    // 열림 GET /api/orders/{order} 바인딩이 번호로만 찾는다
    public function order(Order $order)
    {
        return response()->json($order->load('lines'));
    }

    // 막힘 GET /api/invoices/{invoice} 모델에 걸어 둔 조건이 바인딩에도 붙는다
    public function invoice(Invoice $invoice)
    {
        return response()->json($invoice->load('lines'));
    }

    // 막힘 DELETE /api/invoices/{id}/drop
    public function dropInvoice(int $id)
    {
        Invoice::findOrFail($id)->delete();

        return response()->noContent();
    }

    // 열림 GET /api/invoices/{id}/any 걸어 둔 조건을 떼고 찾는다
    public function anyInvoice(int $id)
    {
        return response()->json(Invoice::withoutGlobalScopes()->findOrFail($id));
    }

    // 열림 DELETE /api/articles/{article} 걸어 둔 조건이 주인을 보지 않는다
    public function dropArticle(Article $article)
    {
        $article->delete();

        return response()->noContent();
    }

    // 막힘 DELETE /api/receipts/{receipt} 트레이트가 건다
    public function dropReceipt(Receipt $receipt)
    {
        $receipt->delete();

        return response()->noContent();
    }

    // 막힘 DELETE /api/vaults/{vault} 모델이 스스로 고른다
    public function dropVault(Vault $vault)
    {
        $vault->delete();

        return response()->noContent();
    }
}
''',
    },
    "front-policy": {
        "composer.json": '{"name": "shop/dock", "require": {"laravel/framework": "^10.0", "laravel/sanctum": "^3.0"}}\n',
        "app/Models/Boat.php": '''<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Boat extends Model
{
    protected $fillable = ['name', 'user_id'];
}
''',
        "app/Models/Rope.php": '''<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Rope extends Model
{
    protected $fillable = ['length', 'user_id'];
}
''',
        "app/Policies/BoatPolicy.php": '''<?php

namespace App\\Policies;

use App\\Models\\Boat;
use App\\Models\\User;

class BoatPolicy
{
    public function view(User $user, Boat $boat): bool
    {
        return $boat->user_id === $user->id;
    }

    public function update(User $user, Boat $boat): bool
    {
        return $boat->user_id === $user->id;
    }

    public function delete(User $user, Boat $boat): bool
    {
        return $boat->user_id === $user->id;
    }
}
''',
        "app/Policies/RopePolicy.php": '''<?php

namespace App\\Policies;

use App\\Models\\Rope;
use App\\Models\\User;

class RopePolicy
{
    public function view(User $user, Rope $rope): bool
    {
        return $rope->user_id === $user->id;
    }

    public function update(User $user, Rope $rope): bool
    {
        return $rope->user_id === $user->id;
    }

    public function delete(User $user, Rope $rope): bool
    {
        return $rope->user_id === $user->id;
    }
}
''',
        "routes/api.php": '''<?php

use App\\Http\\Controllers\\BoatController;
use App\\Http\\Controllers\\RopeController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::get('/boats/{boat}', [BoatController::class, 'show'])->middleware('can:view,boat');
    Route::put('/boats/{boat}', [BoatController::class, 'update'])->can('update', 'boat');
    Route::delete('/boats/{boat}', [BoatController::class, 'destroy']);
    Route::put('/ropes/{rope}', [RopeController::class, 'update']);
    Route::delete('/ropes/{rope}', [RopeController::class, 'destroy']);
    Route::post('/ropes/{rope}/cut', [RopeController::class, 'cut']);
});
''',
        "app/Http/Controllers/BoatController.php": '''<?php

namespace App\\Http\\Controllers;

use App\\Models\\Boat;
use Illuminate\\Http\\Request;

class BoatController extends Controller
{
    // 막힘 GET /api/boats/{boat}
    public function show(Boat $boat)
    {
        return response()->json($boat);
    }

    // 막힘 PUT /api/boats/{boat}
    public function update(Request $request, Boat $boat)
    {
        $boat->update($request->only('name'));
        return response()->json($boat);
    }

    // 열림 DELETE /api/boats/{boat}
    public function destroy(Boat $boat)
    {
        $boat->delete();
        return response()->noContent();
    }
}
''',
        "app/Http/Controllers/RopeController.php": '''<?php

namespace App\\Http\\Controllers;

use App\\Models\\Rope;
use Illuminate\\Http\\Request;

class RopeController extends Controller
{
    public function __construct()
    {
        $this->authorizeResource(Rope::class, 'rope');
    }

    // 막힘 PUT /api/ropes/{rope}
    public function update(Request $request, Rope $rope)
    {
        $rope->update($request->only('length'));
        return response()->json($rope);
    }

    // 막힘 DELETE /api/ropes/{rope}
    public function destroy(Rope $rope)
    {
        $rope->delete();
        return response()->noContent();
    }

    // 열림 POST /api/ropes/{rope}/cut 자원 기능의 이름이 아니어서 앞에 걸리지 않는다
    public function cut(Request $request, Rope $rope)
    {
        $rope->update(['length' => $request->integer('length')]);
        return response()->json($rope);
    }
}
''',
    },
    "front-aspnet": {
        "Desk.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n',
        "Program.cs": '''using Microsoft.AspNetCore.Authorization;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("MyBoard", p => p.Requirements.Add(new MyBoardRequirement()));
    options.AddPolicy("AnyBoard", p => p.Requirements.Add(new AnyBoardRequirement()));
});
builder.Services.AddScoped<IAuthorizationHandler, MyBoardHandler>();
builder.Services.AddScoped<IAuthorizationHandler, AnyBoardHandler>();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
''',
        "AppDb.cs": '''using Microsoft.EntityFrameworkCore;
public class AppDb : DbContext
{
    private readonly ICurrentUser _currentUser;
    public AppDb(DbContextOptions<AppDb> options, ICurrentUser currentUser) : base(options) { _currentUser = currentUser; }
    public DbSet<Draft> Drafts => Set<Draft>();
    public DbSet<Board> Boards => Set<Board>();
    public DbSet<Poster> Posters => Set<Poster>();
    protected override void OnModelCreating(ModelBuilder model)
    {
        model.Entity<Draft>().HasQueryFilter(d => d.OwnerId == _currentUser.Id);
        model.Entity<Poster>().HasQueryFilter(p => !p.IsDeleted);
    }
}
''',
        "Boards.cs": '''using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.EntityFrameworkCore;

public class MyBoardRequirement : IAuthorizationRequirement { }
public class AnyBoardRequirement : IAuthorizationRequirement { }

public class MyBoardHandler : AuthorizationHandler<MyBoardRequirement>
{
    private readonly AppDb _db;
    private readonly IHttpContextAccessor _http;
    public MyBoardHandler(AppDb db, IHttpContextAccessor http) { _db = db; _http = http; }

    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, MyBoardRequirement requirement)
    {
        var boardId = Guid.Parse(_http.HttpContext!.Request.RouteValues["boardId"]!.ToString()!);
        var me = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
        var board = await _db.Boards.FindAsync(boardId);
        if (board is null || board.OwnerId != me)
        {
            context.Fail();
            return;
        }
        context.Succeed(requirement);
    }
}

public class AnyBoardHandler : AuthorizationHandler<AnyBoardRequirement>
{
    private readonly AppDb _db;
    private readonly IHttpContextAccessor _http;
    public AnyBoardHandler(AppDb db, IHttpContextAccessor http) { _db = db; _http = http; }

    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, AnyBoardRequirement requirement)
    {
        var boardId = Guid.Parse(_http.HttpContext!.Request.RouteValues["boardId"]!.ToString()!);
        var board = await _db.Boards.FindAsync(boardId);
        if (board is not null && context.User.Identity!.IsAuthenticated)
        {
            context.Succeed(requirement);
        }
    }
}

public class OwnsBoardAttribute : ActionFilterAttribute
{
    public override async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var boardId = (Guid)context.ActionArguments["boardId"]!;
        var me = context.HttpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
        var db = context.HttpContext.RequestServices.GetRequiredService<AppDb>();
        if (!await db.Boards.AnyAsync(b => b.Id == boardId && b.OwnerId == me))
        {
            context.Result = new NotFoundResult();
            return;
        }
        await next();
    }
}

public class BoardWatchFilter : IActionFilter
{
    private readonly AppDb _db;
    private readonly ILogger<BoardWatchFilter> _log;
    public BoardWatchFilter(AppDb db, ILogger<BoardWatchFilter> log) { _db = db; _log = log; }
    public void OnActionExecuting(ActionExecutingContext context)
    {
        var boardId = (Guid)context.ActionArguments["boardId"]!;
        var me = context.HttpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
        var board = _db.Boards.Find(boardId);
        if (board.OwnerId != me)
        {
            _log.LogWarning("{Me} opened {Board}", me, boardId);
        }
    }
    public void OnActionExecuted(ActionExecutedContext context) { }
}

public class BoardOwnerFilter : IActionFilter
{
    private readonly AppDb _db;
    public BoardOwnerFilter(AppDb db) { _db = db; }
    public void OnActionExecuting(ActionExecutingContext context)
    {
        var boardId = (Guid)context.ActionArguments["boardId"]!;
        var me = context.HttpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
        var board = _db.Boards.Find(boardId);
        if (board == null || board.OwnerId != me)
        {
            context.Result = new ForbidResult();
        }
    }
    public void OnActionExecuted(ActionExecutedContext context) { }
}
''',
        "Controllers/DeskController.cs": '''using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Authorize]
[Route("desk")]
public class DeskController : ControllerBase
{
    private readonly AppDb _db;
    public DeskController(AppDb db) { _db = db; }

    // 막힘 GET /desk/drafts/{id} 모델에 걸어 둔 조건이 붙는다
    [HttpGet("drafts/{id}")]
    public async Task<IActionResult> Draft(Guid id) => Ok(await _db.Drafts.AsNoTracking().FirstOrDefaultAsync(d => d.Id == id));

    // 열림 GET /desk/drafts/{id}/any 걸어 둔 조건을 떼고 찾는다
    [HttpGet("drafts/{id}/any")]
    public async Task<IActionResult> AnyDraft(Guid id) => Ok(await _db.Drafts.IgnoreQueryFilters().FirstOrDefaultAsync(d => d.Id == id));

    // 열림 GET /desk/posters/{id} 걸어 둔 조건이 주인을 보지 않는다
    [HttpGet("posters/{id}")]
    public async Task<IActionResult> Poster(Guid id) => Ok(await _db.Posters.FirstOrDefaultAsync(p => p.Id == id));

    // 막힘 DELETE /desk/a/{boardId} 정책이 주인을 본다
    [HttpDelete("a/{boardId}")]
    [Authorize(Policy = "MyBoard")]
    public async Task<IActionResult> A(Guid boardId)
    {
        await _db.Boards.Where(b => b.Id == boardId).ExecuteDeleteAsync();
        return NoContent();
    }

    // 열림 DELETE /desk/b/{boardId} 정책은 있는지만 본다
    [HttpDelete("b/{boardId}")]
    [Authorize(Policy = "AnyBoard")]
    public async Task<IActionResult> B(Guid boardId)
    {
        await _db.Boards.Where(b => b.Id == boardId).ExecuteDeleteAsync();
        return NoContent();
    }

    // 막힘 DELETE /desk/c/{boardId} 필터 표시가 주인을 본다
    [HttpDelete("c/{boardId}")]
    [OwnsBoard]
    public async Task<IActionResult> C(Guid boardId)
    {
        await _db.Boards.Where(b => b.Id == boardId).ExecuteDeleteAsync();
        return NoContent();
    }

    // 열림 DELETE /desk/d/{boardId} 필터가 적어 두기만 한다
    [HttpDelete("d/{boardId}")]
    [ServiceFilter(typeof(BoardWatchFilter))]
    public async Task<IActionResult> D(Guid boardId)
    {
        await _db.Boards.Where(b => b.Id == boardId).ExecuteDeleteAsync();
        return NoContent();
    }

    // 막힘 DELETE /desk/e/{boardId} 답을 정해 두면 틀이 거기서 멈춘다
    [HttpDelete("e/{boardId}")]
    [ServiceFilter(typeof(BoardOwnerFilter))]
    public async Task<IActionResult> E(Guid boardId)
    {
        await _db.Boards.Where(b => b.Id == boardId).ExecuteDeleteAsync();
        return NoContent();
    }
}
''',
    },
    "front-rails": {
        "Gemfile": '''gem "rails"
gem "devise"
''',
        "config/routes.rb": '''Rails.application.routes.draw do
  resources :boats, only: %i[show update destroy] do
    post :sail, on: :member
    post :paint, on: :member
  end
  resources :logbooks, only: %i[show destroy]
  resources :trips, only: %i[show]
end
''',
        "app/models/boat.rb": '''class Boat < ApplicationRecord
  belongs_to :captain, class_name: "User"

  def captained_by?(user)
    captain_id == user.id
  end

  def seaworthy_for?(user)
    inspected_at.present?
  end
end
''',
        "app/models/logbook.rb": '''class Logbook < ApplicationRecord
  default_scope { where(user_id: Current.user&.id) }
end
''',
        "app/models/trip.rb": '''class Trip < ApplicationRecord
  default_scope { order(created_at: :desc) }
end
''',
        "app/controllers/application_controller.rb": '''class ApplicationController < ActionController::API
  before_action :authenticate_user!
end
''',
        "app/controllers/boats_controller.rb": '''class BoatsController < ApplicationController
  before_action :set_boat
  before_action :captain_only, only: :destroy
  before_action :warn_stranger, only: :sail
  before_action :worthy_only, only: :paint

  # 열림 GET /boats/{id}
  def show
    render json: @boat
  end

  # 막힘 PATCH /boats/{id} 앞에서 찾아 둔 것을 여기에서 견준다
  def update
    return head :forbidden unless @boat.captain_id == current_user.id
    @boat.update!(params.require(:boat).permit(:name))
    render json: @boat
  end

  # 막힘 DELETE /boats/{id} before_action 이 답하면 여기까지 오지 않는다
  def destroy
    @boat.destroy!
    head :no_content
  end

  # 열림 POST /boats/{id}/sail before_action 이 적어 두기만 한다
  def sail
    @boat.update!(sailed_at: Time.current)
    head :no_content
  end

  # 열림 POST /boats/{id}/paint 넘겨받은 사람을 보지 않는다
  def paint
    @boat.update!(color: params[:color])
    head :no_content
  end

  private

  def set_boat
    @boat = Boat.find(params[:id])
  end

  def captain_only
    head :forbidden unless @boat.captained_by?(current_user)
  end

  def warn_stranger
    Rails.logger.warn("boat #{@boat.id} by #{current_user.id}") unless @boat.captained_by?(current_user)
  end

  def worthy_only
    head :forbidden unless @boat.seaworthy_for?(current_user)
  end
end
''',
        "app/controllers/logbooks_controller.rb": '''class LogbooksController < ApplicationController
  # 막힘 GET /logbooks/{id} 모델에 걸어 둔 조건이 붙는다
  def show
    render json: Logbook.find(params[:id])
  end

  # 열림 DELETE /logbooks/{id} 걸어 둔 조건을 떼고 찾는다
  def destroy
    Logbook.unscoped.find(params[:id]).destroy!
    head :no_content
  end
end
''',
        "app/controllers/trips_controller.rb": '''class TripsController < ApplicationController
  # 열림 GET /trips/{id} 걸어 둔 것은 차례뿐이다
  def show
    render json: Trip.find(params[:id])
  end
end
''',
    },
    "front-pundit": {
        "Gemfile": '''gem "rails"
gem "devise"
gem "pundit"
''',
        "config/routes.rb": '''Rails.application.routes.draw do
  resources :boats, only: %i[show update destroy] do
    post :sail, on: :member
    post :paint, on: :member
    post :sink, on: :member
  end
  resources :harbors, only: %i[show update]
end
''',
        "app/models/boat.rb": '''class Boat < ApplicationRecord
  belongs_to :captain, class_name: "User"
end
''',
        "app/models/harbor.rb": '''class Harbor < ApplicationRecord
  belongs_to :keeper, class_name: "User"
end
''',
        "app/policies/application_policy.rb": '''class ApplicationPolicy
  attr_reader :user, :record

  def initialize(user, record)
    @user = user
    @record = record
  end

  class Scope
    def initialize(user, scope)
      @user = user
      @scope = scope
    end
  end
end
''',
        "app/policies/boat_policy.rb": '''class BoatPolicy < ApplicationPolicy
  def show?
    record.captain_id == user.id
  end

  def update?
    record.captain_id == user.id
  end

  def destroy?
    record.captain_id == user.id
  end

  def paint?
    user.present?
  end
end
''',
        "app/policies/harbor_policy.rb": '''class HarborPolicy < ApplicationPolicy
  class Scope < Scope
    def resolve
      @scope.where(keeper_id: @user.id)
    end
  end
end
''',
        "app/controllers/application_controller.rb": '''class ApplicationController < ActionController::API
  include Pundit::Authorization
  before_action :authenticate_user!
end
''',
        "app/controllers/boats_controller.rb": '''class BoatsController < ApplicationController
  before_action :set_boat
  before_action -> { authorize @boat, :destroy? }, only: :sink

  # 막힘 GET /boats/{id}
  def show
    authorize @boat
    render json: @boat
  end

  # 막힘 PATCH /boats/{id}
  def update
    authorize @boat
    @boat.update!(params.require(:boat).permit(:name))
    render json: @boat
  end

  # 막힘 DELETE /boats/{id}
  def destroy
    return head :forbidden unless policy(@boat).destroy?
    @boat.destroy!
    head :no_content
  end

  # 열림 POST /boats/{id}/sail
  def sail
    @boat.update!(sailed_at: Time.current)
    head :no_content
  end

  # 막힘 POST /boats/{id}/sink
  def sink
    @boat.update!(sunk_at: Time.current)
    head :no_content
  end

  private

  def set_boat
    @boat = Boat.find(params[:id])
  end
end
''',
        "app/controllers/harbors_controller.rb": '''class HarborsController < ApplicationController
  before_action :set_harbor

  # 막힘 GET /harbors/{id}
  def show
    render json: @harbor
  end

  # 막힘 PATCH /harbors/{id}
  def update
    @harbor.update!(params.require(:harbor).permit(:name))
    render json: @harbor
  end

  private

  def set_harbor
    @harbor = policy_scope(Harbor).find(params[:id])
  end
end
''',
    },
    "front-cancan": {
        "Gemfile": '''gem "rails"
gem "devise"
gem "cancancan"
''',
        "config/routes.rb": '''Rails.application.routes.draw do
  resources :boats, only: %i[show update destroy]
  resources :ropes, only: %i[show update]
  resources :nets, only: %i[show update]
end
''',
        "app/models/ability.rb": '''class Ability
  include CanCan::Ability

  def initialize(user)
    can :manage, Boat, captain_id: user.id
    can :manage, Rope, owner_id: user.id
    can :manage, Net, owner_id: user.id
  end
end
''',
        "app/models/boat.rb": '''class Boat < ApplicationRecord
end
''',
        "app/models/rope.rb": '''class Rope < ApplicationRecord
end
''',
        "app/models/net.rb": '''class Net < ApplicationRecord
end
''',
        "app/controllers/application_controller.rb": '''class ApplicationController < ActionController::API
  include CanCan::ControllerAdditions
  before_action :authenticate_user!
end
''',
        "app/controllers/boats_controller.rb": '''class BoatsController < ApplicationController
  load_and_authorize_resource

  # 막힘 GET /boats/{id}
  def show
    render json: @boat
  end

  # 막힘 PATCH /boats/{id}
  def update
    @boat.update!(params.require(:boat).permit(:name))
    render json: @boat
  end

  # 막힘 DELETE /boats/{id}
  def destroy
    Boat.find(params[:id]).destroy!
    head :no_content
  end
end
''',
        "app/controllers/ropes_controller.rb": '''class RopesController < ApplicationController
  load_and_authorize_resource only: :show

  # 막힘 GET /ropes/{id}
  def show
    render json: @rope
  end

  # 열림 PATCH /ropes/{id}
  def update
    rope = Rope.find(params[:id])
    rope.update!(params.require(:rope).permit(:length))
    render json: rope
  end
end
''',
        "app/controllers/nets_controller.rb": '''class NetsController < ApplicationController
  before_action :set_net

  # 막힘 GET /nets/{id}
  def show
    authorize! :read, @net
    render json: @net
  end

  # 열림 PATCH /nets/{id}
  def update
    @net.update!(params.require(:net).permit(:size))
    render json: @net
  end

  private

  def set_net
    @net = Net.find(params[:id])
  end
end
''',
    },
    "front-fastapi": {
        "requirements.txt": '''fastapi
sqlalchemy
''',
        "app/deps.py": '''from typing import Annotated

from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from .db import get_db
from .models import Recipe, User
from .tokens import read_token

bearer = OAuth2PasswordBearer(tokenUrl="token")


def current_user(token: str = Depends(bearer), db: Session = Depends(get_db)) -> User:
    user = db.get(User, read_token(token))
    if user is None:
        raise HTTPException(401)
    return user


def my_recipe(recipe_id: int, db: Session = Depends(get_db), me: User = Depends(current_user)) -> Recipe:
    recipe = db.get(Recipe, recipe_id)
    if recipe is None or recipe.owner_id != me.id:
        raise HTTPException(404)
    return recipe


def any_recipe(recipe_id: int, db: Session = Depends(get_db), me: User = Depends(current_user)) -> Recipe:
    recipe = db.get(Recipe, recipe_id)
    if recipe is None:
        raise HTTPException(404)
    return recipe


MyRecipe = Annotated[Recipe, Depends(my_recipe)]
AnyRecipe = Annotated[Recipe, Depends(any_recipe)]
''',
        "app/main.py": '''from fastapi import Depends, FastAPI
from sqlalchemy.orm import Session

from .db import get_db
from .deps import AnyRecipe, MyRecipe, any_recipe, current_user, my_recipe
from .models import Recipe

app = FastAPI(dependencies=[Depends(current_user)])


# 막힘 GET /a/recipes/{recipe_id} 의존성이 주인을 본다
@app.get("/a/recipes/{recipe_id}")
def a(recipe: Recipe = Depends(my_recipe)):
    return recipe


# 열림 GET /b/recipes/{recipe_id} 의존성은 있는지만 본다
@app.get("/b/recipes/{recipe_id}")
def b(recipe: Recipe = Depends(any_recipe)):
    return recipe


# 막힘 DELETE /c/recipes/{recipe_id}
@app.delete("/c/recipes/{recipe_id}")
def c(recipe: MyRecipe, db: Session = Depends(get_db)):
    db.delete(recipe)
    db.commit()


# 열림 DELETE /d/recipes/{recipe_id}
@app.delete("/d/recipes/{recipe_id}")
def d(recipe: AnyRecipe, db: Session = Depends(get_db)):
    db.delete(recipe)
    db.commit()


# 막힘 DELETE /e/recipes/{recipe_id} 주소에 걸어 둔 의존성
@app.delete("/e/recipes/{recipe_id}", dependencies=[Depends(my_recipe)])
def e(recipe_id: int, db: Session = Depends(get_db)):
    db.query(Recipe).filter(Recipe.id == recipe_id).delete()
    db.commit()


# 열림 DELETE /f/recipes/{recipe_id}
@app.delete("/f/recipes/{recipe_id}", dependencies=[Depends(any_recipe)])
def f(recipe_id: int, db: Session = Depends(get_db)):
    db.query(Recipe).filter(Recipe.id == recipe_id).delete()
    db.commit()
''',
    },
    "front-flask": {
        "requirements.txt": '''flask
flask-login
flask-sqlalchemy
''',
        "guards.py": '''from functools import wraps

from flask import abort, current_app
from flask_login import current_user

from models import Sheet


def owns_sheet(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        sheet = Sheet.query.get_or_404(kwargs["sheet_id"])
        if sheet.owner_id != current_user.id:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def watch_sheet(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        sheet = Sheet.query.get_or_404(kwargs["sheet_id"])
        if sheet.owner_id != current_user.id:
            current_app.logger.warning("%s opened %s", current_user.id, sheet.id)
        return view(*args, **kwargs)
    return wrapped
''',
        "app.py": '''from flask import Flask, jsonify
from flask_login import login_required

from guards import owns_sheet, watch_sheet
from models import Sheet, db

app = Flask(__name__)


# 막힘 DELETE /a/sheets/<int:sheet_id> 표시가 주인을 본다
@app.delete("/a/sheets/<int:sheet_id>")
@login_required
@owns_sheet
def a(sheet_id):
    db.session.delete(Sheet.query.get(sheet_id))
    db.session.commit()
    return "", 204


# 열림 DELETE /b/sheets/<int:sheet_id> 표시가 적어 두기만 한다
@app.delete("/b/sheets/<int:sheet_id>")
@login_required
@watch_sheet
def b(sheet_id):
    db.session.delete(Sheet.query.get(sheet_id))
    db.session.commit()
    return "", 204
''',
    },
    "front-django": {
        "requirements.txt": "django\n",
        "sheets/urls.py": '''from django.urls import path

from . import views

urlpatterns = [
    path("a/sheets/<int:pk>/", views.Rename.as_view()),
    path("b/sheets/<int:pk>/", views.Retitle.as_view()),
    path("c/sheets/<int:pk>/", views.Remove.as_view()),
    path("d/sheets/<int:pk>/", views.Peek.as_view()),
]
''',
        "sheets/models.py": '''from django.conf import settings
from django.db import models


class Sheet(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    title = models.CharField(max_length=80)
''',
        "sheets/views.py": '''from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404
from django.views import View
from django.views.generic import DeleteView, UpdateView
from django.http import JsonResponse

from .models import Sheet


# 막힘 PUT /a/sheets/<int:pk> 틀이 먼저 묻는 test_func 가 주인을 본다
class Rename(LoginRequiredMixin, UserPassesTestMixin, UpdateView):
    model = Sheet
    fields = ["title"]

    def test_func(self):
        return self.get_object().owner == self.request.user


# 열림 PUT /b/sheets/<int:pk> 켜 둔 계정인지만 본다
class Retitle(LoginRequiredMixin, UserPassesTestMixin, UpdateView):
    model = Sheet
    fields = ["title"]

    def test_func(self):
        return self.request.user.is_active


# 막힘 ANY /c/sheets/<int:pk> dispatch 에서 먼저 본다
class Remove(LoginRequiredMixin, DeleteView):
    model = Sheet
    success_url = "/"

    def dispatch(self, request, *args, **kwargs):
        if self.get_object().owner_id != request.user.id:
            raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)


# 열림 GET /d/sheets/<int:pk>
class Peek(LoginRequiredMixin, View):
    def get(self, request, pk):
        sheet = get_object_or_404(Sheet, pk=pk)
        return JsonResponse({"title": sheet.title})
''',
    },
    "front-asks": {
        "package.json": '{"name": "tiles", "dependencies": {"express": "4", "mongoose": "8", "jsonwebtoken": "9"}}\n',
        "models.js": '''const mongoose = require('mongoose');
const Tile = mongoose.model('Tile', new mongoose.Schema({ makerId: String, crew: [String], color: String, state: String }));
module.exports = { Tile };
''',
        "reach.js": '''exports.reaches = (tile, who) => tile.makerId === who.id || tile.crew.includes(who.id);
exports.ready = (tile, who) => tile.state === 'ready';
''',
        "app.js": '''const express = require('express');
const jwt = require('jsonwebtoken');
const { Tile } = require('./models');
const { reaches, ready } = require('./reach');
const app = express();
app.use(express.json());
app.use((req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.KEY); next(); } catch (e) { res.sendStatus(401); }
});

// 막힘 DELETE /a/tiles/:id 이름을 모르는 물음이지만 아니면 돌려보낸다
app.delete('/a/tiles/:id', async (req, res) => {
  const tile = await Tile.findById(req.params.id);
  if (!tile || !reaches(tile, req.user)) return res.status(404).end();
  await tile.deleteOne();
  res.sendStatus(204);
});

// 열림 DELETE /b/tiles/:id 넘겨받은 사람을 보지 않는다
app.delete('/b/tiles/:id', async (req, res) => {
  const tile = await Tile.findById(req.params.id);
  if (!ready(tile, req.user)) return res.status(404).end();
  await tile.deleteOne();
  res.sendStatus(204);
});

// 열림 DELETE /c/tiles/:id 묻고 나서 멈추지 않는다
app.delete('/c/tiles/:id', async (req, res) => {
  const tile = await Tile.findById(req.params.id);
  if (!reaches(tile, req.user)) res.status(403);
  await tile.deleteOne();
  res.end();
});

app.listen(3000);
''',
    },
}
