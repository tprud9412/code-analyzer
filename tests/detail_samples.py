"""확인하는 줄이 있어도 세부에서 갈리는 것들 (passby_test 가 돌린다). 적는 법은 passby_test 와 같다"""
SRC = {
    "det-nest": {
        "package.json": '{ "name": "det-nest", "dependencies": { "@nestjs/common": "^10.0.0", "@nestjs/core": "^10.0.0", "@nestjs/passport": "^10.0.0", "typeorm": "^0.3.0", "@nestjs/typeorm": "^10.0.0", "rxjs": "^7.0.0" } }\n',
        "src/entities.ts": '''import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm';

@Entity()
export class Note {
  @PrimaryGeneratedColumn() id: number;
  @Column() ownerId: number;
  @Column() text: string;
}

@Entity()
export class Pet {
  @PrimaryGeneratedColumn() id: number;
  @Column() ownerId: number;
  @Column() name: string;
}
''',
        "src/guards.ts": '''import { CallHandler, CanActivate, ExecutionContext, Injectable, NestInterceptor, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { map, Observable } from 'rxjs';
import { Repository } from 'typeorm';
import { Note, Pet } from './entities';

type AuthedRequest = { user: { id: number }; params: Record<string, string> };

@Injectable()
export class OwnNoteGuard implements CanActivate {
  constructor(@InjectRepository(Note) private readonly notes: Repository<Note>) {}
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest();
    const note = await this.notes.findOneBy({ id: Number(request.params.id) });
    if (!note || note.ownerId !== request.user.id) throw new NotFoundException();
    return true;
  }
}

@Injectable()
export class HastyNoteGuard implements CanActivate {
  constructor(@InjectRepository(Note) private readonly notes: Repository<Note>) {}
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest();
    const note = this.notes.findOneBy({ id: Number(request.params.id), ownerId: request.user.id });
    if (!note) throw new NotFoundException();
    return true;
  }
}

@Injectable()
export class OwnPetGuard implements CanActivate {
  constructor(@InjectRepository(Pet) private readonly pets: Repository<Pet>) {}
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<AuthedRequest>();
    const pet = await this.pets.findOneBy({ id: Number(request.params.id) });
    return pet !== null && pet.ownerId === request.user.id;
  }
}

@Injectable()
export class OwnerOnlyInterceptor implements NestInterceptor {
  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const { user } = context.switchToHttp().getRequest<AuthedRequest>();
    return next.handle().pipe(
      map((note: Note) => {
        if (note.ownerId !== user.id) throw new NotFoundException();
        return note;
      }),
    );
  }
}
''',
        "src/notes.controller.ts": '''import { Body, Controller, Delete, Get, Param, ParseIntPipe, Patch, UseGuards, UseInterceptors } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Note } from './entities';
import { HastyNoteGuard, OwnerOnlyInterceptor, OwnNoteGuard } from './guards';

@Controller('notes')
@UseGuards(AuthGuard('jwt'))
export class NotesController {
  constructor(@InjectRepository(Note) private readonly notes: Repository<Note>) {}

  // 막힘 DELETE /notes/a/:id 가드는 주소의 이름 id 로 보고, 기능은 noteId 로 받는다
  @Delete('a/:id')
  @UseGuards(OwnNoteGuard)
  dropA(@Param('id', ParseIntPipe) noteId: number) {
    return this.notes.delete(noteId);
  }

  // 열림 DELETE /notes/b/:id 찾는 일을 기다리지 않는다: 약속은 늘 있는 값이다
  @Delete('b/:id')
  @UseGuards(HastyNoteGuard)
  dropB(@Param('id', ParseIntPipe) noteId: number) {
    return this.notes.delete(noteId);
  }

  // 막힘 GET /notes/c/:id 내보내기 전에 주인을 본다
  @Get('c/:id')
  @UseInterceptors(OwnerOnlyInterceptor)
  oneC(@Param('id', ParseIntPipe) id: number) {
    return this.notes.findOneByOrFail({ id });
  }

  // 열림 PATCH /notes/d/:id 내보낼 때 보면 이미 고친 뒤다
  @Patch('d/:id')
  @UseInterceptors(OwnerOnlyInterceptor)
  async editD(@Param('id', ParseIntPipe) id: number, @Body('text') text: string) {
    await this.notes.update(id, { text });
    return this.notes.findOneByOrFail({ id });
  }

  // 열림 GET /notes/e/:id
  @Get('e/:id')
  oneE(@Param('id', ParseIntPipe) noteId: number) {
    return this.notes.findOneBy({ id: noteId });
  }
}
''',
        "src/crud.controller.ts": '''import { Controller, Get, Param, ParseIntPipe, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Note, Pet } from './entities';
import { OwnPetGuard } from './guards';

export abstract class CrudController<T extends { id: number }> {
  protected constructor(protected readonly rows: Repository<T>) {}

  @Get(':id')
  one(@Param('id', ParseIntPipe) id: number) {
    return this.rows.findOneBy({ id } as any);
  }
}

export abstract class ArchiveController<T extends { id: number }> {
  protected constructor(protected readonly rows: Repository<T>) {}

  @Get(':id/archive')
  archived(@Param('id', ParseIntPipe) id: number) {
    return this.rows.findOneBy({ id } as any);
  }
}

// 막힘 GET /pets/:id/archive 물려받은 기능 앞에 이 클래스의 가드가 선다
@Controller('pets')
@UseGuards(AuthGuard('jwt'), OwnPetGuard)
export class PetsController extends ArchiveController<Pet> {
  constructor(@InjectRepository(Pet) pets: Repository<Pet>) {
    super(pets);
  }
}

@Controller('owners/pets')
@UseGuards(AuthGuard('jwt'), OwnPetGuard)
export class OwnersPetsController extends CrudController<Pet> {
  constructor(@InjectRepository(Pet) pets: Repository<Pet>) {
    super(pets);
  }
}

// 열림 GET /scraps/:id 같은 기능을 물려받은 둘 가운데 이쪽은 로그인만 본다
@Controller('scraps')
@UseGuards(AuthGuard('jwt'))
export class ScrapsController extends CrudController<Note> {
  constructor(@InjectRepository(Note) notes: Repository<Note>) {
    super(notes);
  }
}
''',
    },
    "det-fastify": {
        "package.json": '{ "name": "det-fastify", "type": "module", "dependencies": { "fastify": "^5.0.0", "@prisma/client": "^6.0.0", "fastify-plugin": "^5.0.0", "@fastify/jwt": "^9.0.0" } }\n',
        "src/plugins/auth.js": '''import fp from 'fastify-plugin'
import jwt from '@fastify/jwt'

export default fp(async function auth(app) {
  await app.register(jwt, { secret: process.env.JWT_SECRET })
  app.decorateRequest('member', null)
  app.addHook('onRequest', async (request, reply) => {
    try {
      const claims = await request.jwtVerify()
      request.member = { id: claims.sub }
    } catch {
      return reply.code(401).send({ message: 'Sign in first' })
    }
  })
})
''',
        "src/app.js": '''import Fastify from 'fastify'
import { PrismaClient } from '@prisma/client'
import auth from './plugins/auth.js'
import notes from './notes.js'
import pinned from './pinned.js'

const app = Fastify()
app.decorate('prisma', new PrismaClient())
app.register(auth)
app.register(notes, { prefix: '/api/notes' })
app.register(pinned, { prefix: '/api/pinned' })
app.listen({ port: 3000 })
''',
        "src/owns.js": '''export function owns(model, { key, ownerField }) {
  return async function check(request, reply) {
    const rawId = request.params?.[key] ?? request.body?.[key]
    if (rawId === undefined) return
    const record = await request.server.prisma[model].findUnique({
      where: { id: Number(rawId) },
      select: { [ownerField]: true }
    })
    if (!record || record[ownerField] !== request.member.id) {
      return reply.code(404).send({ message: 'Not found' })
    }
  }
}

export function ownsSent(model, key) {
  return async function checkSent(request, reply) {
    const record = await request.server.prisma[model].findUnique({ where: { id: Number(request.body[key]) } })
    if (!record || record.authorId !== request.member.id) {
      return reply.code(404).send({ message: 'Not found' })
    }
  }
}
''',
        "src/notes.js": '''import { owns, ownsSent } from './owns.js'

const mine = owns('note', { key: 'noteId', ownerField: 'authorId' })
const sent = ownsSent('note', 'noteId')

export default async function notes(app) {
  // 막힘 DELETE /api/notes/a/:noteId
  app.delete('/a/:noteId', { onRequest: mine }, async (request, reply) => {
    await app.prisma.note.delete({ where: { id: Number(request.params.noteId) } })
    return reply.code(204).send()
  })

  // 열림 PUT /api/notes/b 본문은 아직 읽히지 않아서 번호가 없는 것으로 보고 지나간다
  app.put('/b', { onRequest: mine }, async (request) => {
    return app.prisma.note.update({ where: { id: request.body.noteId }, data: { pinned: true } })
  })

  // 막힘 PUT /api/notes/c 본문을 읽은 뒤에 돈다
  app.put('/c', { preHandler: sent }, async (request) => {
    return app.prisma.note.update({ where: { id: request.body.noteId }, data: { pinned: true } })
  })

  // 열림 PUT /api/notes/d 본문을 읽기 전에 돈다
  app.put('/d', { onRequest: [sent] }, async (request) => {
    return app.prisma.note.update({ where: { id: request.body.noteId }, data: { pinned: true } })
  })

  // 막힘 PUT /api/notes/e/:noteId
  app.put('/e/:noteId', { preHandler: mine }, async (request) => {
    return app.prisma.note.update({ where: { id: Number(request.params.noteId) }, data: { pinned: true } })
  })

  // 열림 POST /api/notes/f [하나라도] 하나라도 자기 것이면 보낸 번호 모두를 바꾼다
  app.post('/f', async (request, reply) => {
    const { ids } = request.body
    const own = await app.prisma.note.findMany({ where: { id: { in: ids }, authorId: request.member.id }, select: { id: true } })
    if (own.length === 0) return reply.code(404).send({ message: 'Not found' })
    return app.prisma.note.updateMany({ where: { id: { in: ids } }, data: { done: true } })
  })

  // 막힘 POST /api/notes/g 찾은 수와 보낸 수를 견준다
  app.post('/g', async (request, reply) => {
    const { ids } = request.body
    const own = await app.prisma.note.findMany({ where: { id: { in: ids }, authorId: request.member.id }, select: { id: true } })
    if (own.length !== ids.length) return reply.code(404).send({ message: 'Not found' })
    return app.prisma.note.updateMany({ where: { id: { in: ids } }, data: { done: true } })
  })

  // 막힘 POST /api/notes/h 찾은 것만 바꾼다
  app.post('/h', async (request, reply) => {
    const { ids } = request.body
    const own = await app.prisma.note.findMany({ where: { id: { in: ids }, authorId: request.member.id }, select: { id: true } })
    if (own.length === 0) return reply.code(404).send({ message: 'Not found' })
    return app.prisma.note.updateMany({ where: { id: { in: own.map((note) => note.id) } }, data: { done: true } })
  })

  // 막힘 POST /api/notes/i 빠진 번호가 있으면 멈춘다
  app.post('/i', async (request, reply) => {
    const { ids } = request.body
    const own = await app.prisma.note.findMany({ where: { id: { in: ids }, authorId: request.member.id }, select: { id: true } })
    const mineIds = new Set(own.map((note) => note.id))
    const missing = ids.filter((id) => !mineIds.has(id))
    if (missing.length > 0) return reply.code(404).send({ message: 'Not found' })
    return app.prisma.note.updateMany({ where: { id: { in: ids } }, data: { done: true } })
  })
}
''',
        "src/pinned.js": '''import { ownsSent } from './owns.js'

export default async function pinned(app) {
  app.addHook('preParsing', ownsSent('note', 'noteId'))

  // 열림 PUT /api/pinned/a
  app.put('/a', async (request) => {
    return app.prisma.note.update({ where: { id: request.body.noteId }, data: { pinned: true } })
  })
}
''',
    },
    "det-spring": {
        "pom.xml": '<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>det-spring</artifactId><version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>\n',
        "src/main/java/com/x/Security.java": '''package com.x;

import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class Security {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http.csrf(c -> c.disable()).authorizeHttpRequests(a -> a.anyRequest().authenticated()).oauth2ResourceServer(o -> o.jwt(j -> {})).build();
    }
}
''',
        "src/main/java/com/x/Permit.java": '''package com.x;

import jakarta.persistence.*;

@Entity
public class Permit {
    @Id @GeneratedValue private Long id;
    private String holderId;
    private int renewals;

    public Long getId() { return id; }
    public String getHolderId() { return holderId; }
    public int getRenewals() { return renewals; }
    public void renew() { renewals++; }
}
''',
        "src/main/java/com/x/PermitRepository.java": '''package com.x;

import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface PermitRepository extends JpaRepository<Permit, Long> {
    List<Permit> findAllByIdInAndHolderId(List<Long> ids, String holderId);
}
''',
        "src/main/java/com/x/AController.java": '''package com.x;

import java.security.Principal;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

// 막힘 POST /a/{permitId}/renew 먼저 도는 메서드가 주인의 것만 넘긴다
// 막힘 DELETE /a/{permitId}
@RestController
@RequestMapping("/a/{permitId}")
public class AController {
    private final PermitRepository permits;

    public AController(PermitRepository permits) { this.permits = permits; }

    @ModelAttribute("permit")
    public Permit permit(@PathVariable Long permitId, Principal me) {
        return permits.findById(permitId)
                .filter(p -> p.getHolderId().equals(me.getName()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    @PostMapping("/renew")
    public Permit renew(@ModelAttribute(name = "permit", binding = false) Permit permit) {
        permit.renew();
        return permits.save(permit);
    }

    @DeleteMapping
    public void drop(@PathVariable Long permitId) { permits.deleteById(permitId); }
}
''',
        "src/main/java/com/x/BController.java": '''package com.x;

import org.springframework.web.bind.annotation.*;

// 열림 POST /b/{permitId}/renew 먼저 도는 메서드는 찾기만 한다
// 열림 DELETE /b/{permitId}
@RestController
@RequestMapping("/b/{permitId}")
public class BController {
    private final PermitRepository permits;

    public BController(PermitRepository permits) { this.permits = permits; }

    @ModelAttribute("permit")
    public Permit permit(@PathVariable Long permitId) { return permits.findById(permitId).orElseThrow(); }

    @PostMapping("/renew")
    public Permit renew(@ModelAttribute("permit") Permit permit) {
        permit.renew();
        return permits.save(permit);
    }

    @DeleteMapping
    public void drop(@PathVariable Long permitId) { permits.deleteById(permitId); }
}
''',
        "src/main/java/com/x/CController.java": '''package com.x;

import java.security.Principal;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

// 막힘 DELETE /c/{id} 주소의 이름은 id, 기능 안의 이름은 permitId
@RestController
@RequestMapping("/c/{id}")
public class CController {
    private final PermitRepository permits;

    public CController(PermitRepository permits) { this.permits = permits; }

    @ModelAttribute
    public void mine(@PathVariable("id") Long permitId, Principal me, Model model) {
        Permit permit = permits.findById(permitId).orElseThrow();
        if (!permit.getHolderId().equals(me.getName())) {
            throw new AccessDeniedException("not yours");
        }
        model.addAttribute("permit", permit);
    }

    @DeleteMapping
    public void drop(@PathVariable("id") Long permitId) { permits.deleteById(permitId); }
}
''',
        "src/main/java/com/x/DController.java": '''package com.x;

import java.security.Principal;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

// 열림 DELETE /d/{permitId} 먼저 도는 메서드는 화면에 표시만 한다
@RestController
@RequestMapping("/d/{permitId}")
public class DController {
    private final PermitRepository permits;

    public DController(PermitRepository permits) { this.permits = permits; }

    @ModelAttribute
    public void mine(@PathVariable Long permitId, Principal me, Model model) {
        Permit permit = permits.findById(permitId).orElseThrow();
        if (!permit.getHolderId().equals(me.getName())) {
            model.addAttribute("readonly", true);
        }
    }

    @DeleteMapping
    public void drop(@PathVariable Long permitId) { permits.deleteById(permitId); }
}
''',
        "src/main/java/com/x/BulkController.java": '''package com.x;

import java.security.Principal;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class BulkController {
    private final PermitRepository permits;

    public BulkController(PermitRepository permits) { this.permits = permits; }

    // 열림 POST /e/permits/drop [하나라도]
    @PostMapping("/e/permits/drop")
    public void dropE(@RequestParam List<Long> ids, Principal me) {
        List<Permit> own = permits.findAllByIdInAndHolderId(ids, me.getName());
        if (own.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        permits.deleteAllById(ids);
    }

    // 열림 POST /h/permits/drop 아무 확인도 없다
    @PostMapping("/h/permits/drop")
    public void dropH(@RequestParam List<Long> ids) {
        permits.deleteAllById(ids);
    }

    // 막힘 POST /f/permits/drop
    @PostMapping("/f/permits/drop")
    public void dropF(@RequestParam List<Long> ids, Principal me) {
        List<Permit> own = permits.findAllByIdInAndHolderId(ids, me.getName());
        if (own.size() != ids.size()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        permits.deleteAllById(ids);
    }

    // 막힘 POST /g/permits/drop
    @PostMapping("/g/permits/drop")
    public void dropG(@RequestParam List<Long> ids, Principal me) {
        List<Permit> own = permits.findAllByIdInAndHolderId(ids, me.getName());
        if (own.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        permits.deleteAll(own);
    }
}
''',
    },
    "det-drf": {
        "requirements.txt": "Django==5.1\ndjangorestframework==3.15\n",
        "manage.py": "import os, sys\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')\nfrom django.core.management import execute_from_command_line\nexecute_from_command_line(sys.argv)\n",
        "config/settings.py": """INSTALLED_APPS = ['django.contrib.auth', 'django.contrib.contenttypes', 'rest_framework', 'plans']
ROOT_URLCONF = 'config.urls'
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': ['rest_framework.authentication.TokenAuthentication'],
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
}
""",
        "config/urls.py": """from django.urls import include, path
from rest_framework.routers import DefaultRouter

from plans import views

router = DefaultRouter()
router.register('a/plans', views.PlanAViewSet, basename='plan-a')
router.register('b/plans', views.PlanBViewSet, basename='plan-b')

urlpatterns = [
    path('', include(router.urls)),
    path('c/plans/<int:pk>/', views.PlanCView.as_view()),
    path('d/plans/<int:pk>/', views.PlanDView.as_view()),
    path('e/plans/<int:pk>/', views.PlanEView.as_view()),
    path('f/plans/<int:pk>/', views.plan_f),
    path('g/plans/<int:pk>/', views.plan_g),
    path('h/plans/<int:pk>/', views.plan_h),
    path('i/plans/<int:pk>/', views.plan_i),
    path('j/plans/done/', views.plans_done_j),
    path('k/plans/done/', views.plans_done_k),
]
""",
        "plans/__init__.py": "",
        "plans/models.py": """from django.conf import settings
from django.db import models


class Plan(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='plans')
    coach = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name='coached')
    title = models.CharField(max_length=120)
    done = models.BooleanField(default=False)
""",
        "plans/serializers.py": """from rest_framework import serializers

from .models import Plan


class PlanSerializer(serializers.ModelSerializer):
    class Meta:
        model = Plan
        fields = ['id', 'title', 'done']
""",
        "plans/access.py": """from rest_framework.filters import BaseFilterBackend
from rest_framework.permissions import BasePermission


class IsPlanOwner(BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.owner_id == request.user.pk


class MineOnly(BaseFilterBackend):
    def filter_queryset(self, request, queryset, view):
        return queryset.filter(owner=request.user)


class OwnedMixin:
    def get_queryset(self):
        return super().get_queryset().filter(owner=self.request.user)
""",
        "plans/views.py": """from django.core.cache import cache
from django.http import Http404
from django.shortcuts import get_object_or_404
from rest_framework import generics, viewsets
from rest_framework.decorators import api_view
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .access import IsPlanOwner, MineOnly, OwnedMixin
from .models import Plan
from .serializers import PlanSerializer


# 막힘 GET /a/plans/{pk} 뷰셋의 기본 동작은 주소 하나로 본다. 고치고 지우는 것에는 모두 주인 확인이 붙는다
class PlanAViewSet(viewsets.ModelViewSet):
    queryset = Plan.objects.all()
    serializer_class = PlanSerializer

    def get_permissions(self):
        if self.action in ('update', 'partial_update', 'destroy'):
            return [IsAuthenticated(), IsPlanOwner()]
        return [IsAuthenticated()]


# 열림 GET /b/plans/{pk} partial_update 와 destroy 는 적지 않았다
class PlanBViewSet(viewsets.ModelViewSet):
    queryset = Plan.objects.all()
    serializer_class = PlanSerializer

    def get_permissions(self):
        if self.action == 'update':
            return [IsAuthenticated(), IsPlanOwner()]
        return [IsAuthenticated()]


# 막힘 GET /c/plans/<int:pk>
class PlanCView(OwnedMixin, generics.RetrieveAPIView):
    queryset = Plan.objects.all()
    serializer_class = PlanSerializer


# 열림 GET /d/plans/<int:pk> 섞어 넣은 것이 틀의 클래스 뒤에 서서 쓰이지 않는다
class PlanDView(generics.RetrieveAPIView, OwnedMixin):
    queryset = Plan.objects.all()
    serializer_class = PlanSerializer


# 막힘 GET /e/plans/<int:pk> 거르개가 get_object() 에서도 돈다
class PlanEView(generics.RetrieveAPIView):
    queryset = Plan.objects.all()
    serializer_class = PlanSerializer
    filter_backends = [MineOnly]


# 막힘 GET /f/plans/<int:pk>
@api_view(['GET'])
def plan_f(request, pk):
    plan = get_object_or_404(Plan, pk=pk)
    if request.user.pk not in (plan.owner_id, plan.coach_id):
        raise Http404
    return Response(PlanSerializer(plan).data)


# 열림 GET /g/plans/<int:pk> [담아 둔 답] 주인이 한 번 본 뒤에는 남도 같은 것을 받는다
@api_view(['GET'])
def plan_g(request, pk):
    summary = cache.get(f'plan:{pk}')
    if summary is None:
        plan = get_object_or_404(Plan, pk=pk, owner=request.user)
        summary = PlanSerializer(plan).data
        cache.set(f'plan:{pk}', summary, 300)
    return Response(summary)


# 막힘 GET /h/plans/<int:pk> 열쇠에 사람이 들어 있다
@api_view(['GET'])
def plan_h(request, pk):
    summary = cache.get(f'plan:{request.user.pk}:{pk}')
    if summary is None:
        plan = get_object_or_404(Plan, pk=pk, owner=request.user)
        summary = PlanSerializer(plan).data
        cache.set(f'plan:{request.user.pk}:{pk}', summary, 300)
    return Response(summary)


# 막힘 GET /i/plans/<int:pk> 먼저 확인하고 꺼낸다
@api_view(['GET'])
def plan_i(request, pk):
    plan = get_object_or_404(Plan, pk=pk, owner=request.user)
    summary = cache.get(f'plan:{pk}')
    if summary is None:
        summary = PlanSerializer(plan).data
        cache.set(f'plan:{pk}', summary, 300)
    return Response(summary)


# 열림 POST /j/plans/done [하나라도]
@api_view(['POST'])
def plans_done_j(request):
    ids = request.data['ids']
    own = Plan.objects.filter(id__in=ids, owner=request.user)
    if not own.exists():
        raise Http404
    Plan.objects.filter(id__in=ids).update(done=True)
    return Response(status=204)


# 막힘 POST /k/plans/done
@api_view(['POST'])
def plans_done_k(request):
    ids = request.data['ids']
    own = Plan.objects.filter(id__in=ids, owner=request.user)
    if own.count() != len(set(ids)):
        raise Http404
    Plan.objects.filter(id__in=ids).update(done=True)
    return Response(status=204)
""",
    },
    "det-laravel": {
        "composer.json": '{ "name": "x/det-laravel", "require": { "php": "^8.2", "laravel/framework": "^11.0", "laravel/sanctum": "^4.0" }, "autoload": { "psr-4": { "App\\\\": "app/" } } }\n',
        "artisan": "#!/usr/bin/env php\n<?php\n",
        "routes/api.php": """<?php

use App\\Http\\Controllers\\PlanController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::put('/a/plans/{plan}', [PlanController::class, 'updateA']);
    Route::put('/b/plans/{plan}', [PlanController::class, 'updateB']);
    Route::delete('/c/plans/{plan}/days/{day}', [PlanController::class, 'dropDay'])
        ->middleware('can:update,plan')
        ->scopeBindings();
    Route::delete('/d/plans/{plan}/days/{day}', [PlanController::class, 'dropDayD'])
        ->middleware('can:update,plan');
    Route::put('/e/plans/{plan}', [PlanController::class, 'updateE']);
    Route::put('/f/plans/{plan}', [PlanController::class, 'updateF']);
    Route::get('/g/plans/{id}', [PlanController::class, 'showG']);
    Route::get('/h/plans/{id}', [PlanController::class, 'showH']);
    Route::post('/i/plans/done', [PlanController::class, 'doneI']);
    Route::post('/j/plans/done', [PlanController::class, 'doneJ']);
});
""",
        "app/Models/Plan.php": """<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;
use Illuminate\\Database\\Eloquent\\Relations\\HasMany;

class Plan extends Model
{
    protected $guarded = [];

    public function days(): HasMany
    {
        return $this->hasMany(Day::class);
    }
}
""",
        "app/Models/Day.php": """<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Day extends Model
{
    protected $guarded = [];
}
""",
        "app/Policies/PlanPolicy.php": """<?php

namespace App\\Policies;

use App\\Models\\Plan;
use App\\Models\\User;

class PlanPolicy
{
    public function view(User $user, Plan $plan): bool
    {
        return $plan->user_id === $user->id;
    }

    public function update(User $user, Plan $plan): bool
    {
        return $plan->user_id === $user->id;
    }
}
""",
        "app/Http/Requests/UpdatePlanRequest.php": """<?php

namespace App\\Http\\Requests;

use Illuminate\\Foundation\\Http\\FormRequest;

class UpdatePlanRequest extends FormRequest
{
    public function authorize(): bool
    {
        return $this->user()->can('update', $this->route('plan'));
    }

    public function rules(): array
    {
        return ['title' => ['required', 'string', 'max:120']];
    }
}
""",
        "app/Http/Requests/RenamePlanRequest.php": """<?php

namespace App\\Http\\Requests;

use Illuminate\\Foundation\\Http\\FormRequest;

class RenamePlanRequest extends FormRequest
{
    public function authorize(): bool
    {
        return $this->user() !== null;
    }

    public function rules(): array
    {
        return ['title' => ['required', 'string', 'max:120']];
    }
}
""",
        "app/Http/Controllers/PlanController.php": """<?php

namespace App\\Http\\Controllers;

use App\\Http\\Requests\\RenamePlanRequest;
use App\\Http\\Requests\\UpdatePlanRequest;
use App\\Models\\Day;
use App\\Models\\Plan;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Cache;

class PlanController extends Controller
{
    // 막힘 PUT /api/a/plans/{plan} FormRequest 의 authorize() 가 먼저 묻는다
    public function updateA(UpdatePlanRequest $request, Plan $plan)
    {
        $plan->update($request->validated());
        return $plan;
    }

    // 열림 PUT /api/b/plans/{plan} 로그인했는지만 본다
    public function updateB(RenamePlanRequest $request, Plan $plan)
    {
        $plan->update($request->validated());
        return $plan;
    }

    // 막힘 DELETE /api/c/plans/{plan}/days/{day} 날은 그 계획에 딸린 것에서만 찾는다
    public function dropDay(Plan $plan, Day $day)
    {
        $day->delete();
        return response()->noContent();
    }

    // 열림 DELETE /api/d/plans/{plan}/days/{day}
    public function dropDayD(Plan $plan, Day $day)
    {
        $day->delete();
        return response()->noContent();
    }

    // 열림 PUT /api/e/plans/{plan} 보낸 것을 채운 뒤에 묻는다: 주인 칸까지 바뀌어 있다
    public function updateE(Request $request, Plan $plan)
    {
        $plan->fill($request->all());
        $this->authorize('update', $plan);
        $plan->save();
        return $plan;
    }

    // 막힘 PUT /api/f/plans/{plan}
    public function updateF(Request $request, Plan $plan)
    {
        $this->authorize('update', $plan);
        $plan->fill($request->only('title'));
        $plan->save();
        return $plan;
    }

    // 열림 GET /api/g/plans/{id} [담아 둔 답]
    public function showG(int $id)
    {
        return Cache::remember("plan.$id", 300, function () use ($id) {
            $plan = Plan::findOrFail($id);
            $this->authorize('view', $plan);
            return $plan;
        });
    }

    // 막힘 GET /api/h/plans/{id}
    public function showH(int $id)
    {
        $plan = Plan::findOrFail($id);
        $this->authorize('view', $plan);
        return Cache::remember("plan.$id", 300, fn () => $plan->load('days'));
    }

    // 열림 POST /api/i/plans/done [하나라도]
    public function doneI(Request $request)
    {
        $ids = $request->input('ids');
        $own = Plan::whereIn('id', $ids)->where('user_id', $request->user()->id)->get();
        abort_if($own->isEmpty(), 404);
        Plan::whereIn('id', $ids)->update(['done' => true]);
        return response()->noContent();
    }

    // 막힘 POST /api/j/plans/done
    public function doneJ(Request $request)
    {
        $ids = $request->input('ids');
        $own = Plan::whereIn('id', $ids)->where('user_id', $request->user()->id)->get();
        abort_if($own->count() !== count($ids), 404);
        Plan::whereIn('id', $ids)->update(['done' => true]);
        return response()->noContent();
    }
}
""",
    },
}

SRC |= {
    "det-gin": {
        "go.mod": "module detgin\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgithub.com/jmoiron/sqlx v1.4.0\n\tgithub.com/redis/go-redis/v9 v9.5.0\n)\n",
        "gate.go": """package main

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
)

type Gate struct{ db *sqlx.DB }

// SignedIn 은 토큰의 주인을 steward 라는 이름으로 담아 둔다
func (g *Gate) SignedIn() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
		var id int64
		if err := g.db.Get(&id, "SELECT person_id FROM tokens WHERE hash = $1 AND expires_at > now()", digest(raw)); err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "sign in"})
			return
		}
		c.Set("steward", id)
		c.Next()
	}
}

// OwnPlot 은 남의 것이면 멈춘다
func (g *Gate) OwnPlot() gin.HandlerFunc {
	return func(c *gin.Context) {
		var holder int64
		if err := g.db.Get(&holder, "SELECT holder FROM plots WHERE id = $1", c.Param("id")); err != nil || holder != c.GetInt64("steward") {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		c.Next()
	}
}

// LoosePlot 은 답만 보내고 멈추지 않는다: return 만으로는 다음 것이 그대로 돈다
func (g *Gate) LoosePlot() gin.HandlerFunc {
	return func(c *gin.Context) {
		var holder int64
		if err := g.db.Get(&holder, "SELECT holder FROM plots WHERE id = $1", c.Param("id")); err != nil || holder != c.GetInt64("steward") {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		c.Next()
	}
}

func digest(raw string) string { return raw }
""",
        "main.go": """package main

import (
	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
	"github.com/redis/go-redis/v9"
)

func main() {
	db := sqlx.MustConnect("pgx", "postgres://localhost/plots")
	gate := &Gate{db: db}
	h := &Plots{db: db, cache: redis.NewClient(&redis.Options{Addr: "localhost:6379"})}
	r := gin.New()
	api := r.Group("/api", gate.SignedIn())
	api.GET("/a/plots/:id", h.ShowA)
	api.GET("/b/plots/:id", h.ShowB)
	api.DELETE("/c/plots/:id", gate.OwnPlot(), h.Drop)
	api.DELETE("/d/plots/:id", gate.LoosePlot(), h.DropD)
	api.PATCH("/e/plots/:ref", h.RenameE)
	api.PATCH("/f/plots/:ref", h.RenameF)
	api.PUT("/g/plots/:id", h.SaveG)
	api.PUT("/h/plots/:id", h.SaveH)
	api.GET("/i/plots/:id", h.ShowI)
	api.GET("/j/plots/:id", h.ShowJ)
	_ = r.Run(":8080")
}
""",
        "plots.go": """package main

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
	"github.com/redis/go-redis/v9"
)

type Plot struct {
	ID     int64  `db:"id" json:"id"`
	Holder int64  `db:"holder" json:"holder"`
	Name   string `db:"name" json:"name"`
}

type Plots struct {
	db    *sqlx.DB
	cache *redis.Client
}

const onePlot = `SELECT id, holder, name FROM plots WHERE id = $1 AND holder = $2`
const oneOrShared = `SELECT id, holder, name FROM plots WHERE id = $1 OR holder = $2`

// 막힘 GET /api/a/plots/{id} 로그인한 사람을 이름이 아니라 담아 둔 자리로 안다
func (h *Plots) ShowA(c *gin.Context) {
	var p Plot
	if err := h.db.Get(&p, onePlot, c.Param("id"), c.GetInt64("steward")); err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.JSON(http.StatusOK, p)
}

// 열림 GET /api/b/plots/{id} [또는] 상수로 적은 질의에서 두 조건이 OR 로 이어진다
func (h *Plots) ShowB(c *gin.Context) {
	var p Plot
	if err := h.db.Get(&p, oneOrShared, c.Param("id"), c.GetInt64("steward")); err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.JSON(http.StatusOK, p)
}

// 막힘 DELETE /api/c/plots/{id}
func (h *Plots) Drop(c *gin.Context) {
	h.db.MustExec("DELETE FROM plots WHERE id = $1", c.Param("id"))
	c.Status(http.StatusNoContent)
}

// 열림 DELETE /api/d/plots/{id} 앞의 것이 Abort 를 부르지 않는다
func (h *Plots) DropD(c *gin.Context) {
	h.db.MustExec("DELETE FROM plots WHERE id = $1", c.Param("id"))
	c.Status(http.StatusNoContent)
}

// 열림 PATCH /api/e/plots/{ref} 번호의 이름이 ref 뿐이다
func (h *Plots) RenameE(c *gin.Context) {
	h.db.MustExec("UPDATE plots SET name = $1 WHERE id = $2", c.PostForm("name"), c.Param("ref"))
	c.Status(http.StatusNoContent)
}

// 막힘 PATCH /api/f/plots/{ref}
func (h *Plots) RenameF(c *gin.Context) {
	h.db.MustExec("UPDATE plots SET name = $1 WHERE id = $2 AND holder = $3", c.PostForm("name"), c.Param("ref"), c.GetInt64("steward"))
	c.Status(http.StatusNoContent)
}

// 열림 PUT /api/g/plots/{id} 이미 있는 번호면 남의 것도 덮어쓴다
func (h *Plots) SaveG(c *gin.Context) {
	h.db.MustExec("INSERT INTO plots (id, holder, name) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name", c.Param("id"), c.GetInt64("steward"), c.PostForm("name"))
	c.Status(http.StatusNoContent)
}

// 막힘 PUT /api/h/plots/{id} 덮어쓸 때도 주인을 본다
func (h *Plots) SaveH(c *gin.Context) {
	h.db.MustExec("INSERT INTO plots (id, holder, name) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name WHERE plots.holder = EXCLUDED.holder", c.Param("id"), c.GetInt64("steward"), c.PostForm("name"))
	c.Status(http.StatusNoContent)
}

// 열림 GET /api/i/plots/{id} [담아 둔 답] 담아 둔 답은 누가 묻는지 보지 않고 내준다
func (h *Plots) ShowI(c *gin.Context) {
	key := "plot:" + c.Param("id")
	if raw, err := h.cache.Get(c, key).Bytes(); err == nil {
		c.Data(http.StatusOK, "application/json", raw)
		return
	}
	var p Plot
	if err := h.db.Get(&p, onePlot, c.Param("id"), c.GetInt64("steward")); err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	raw, _ := json.Marshal(p)
	h.cache.Set(c, key, raw, 5*time.Minute)
	c.Data(http.StatusOK, "application/json", raw)
}

// 막힘 GET /api/j/plots/{id} 주인을 먼저 본다
func (h *Plots) ShowJ(c *gin.Context) {
	var p Plot
	if err := h.db.Get(&p, onePlot, c.Param("id"), c.GetInt64("steward")); err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	key := "plot-report:" + c.Param("id")
	if raw, err := h.cache.Get(c, key).Bytes(); err == nil {
		c.Data(http.StatusOK, "application/json", raw)
		return
	}
	raw, _ := json.Marshal(p)
	h.cache.Set(c, key, raw, 5*time.Minute)
	c.Data(http.StatusOK, "application/json", raw)
}
""",
    },
    "det-sqlc": {
        "go.mod": '''module detsqlc

go 1.22

require (
	github.com/go-chi/chi/v5 v5.1.0
	github.com/jackc/pgx/v5 v5.6.0
)
''',
        "db/db.go": '''// Code generated by sqlc. DO NOT EDIT.
package db

import (
	"context"
	"database/sql"
)

type DBTX interface {
	ExecContext(context.Context, string, ...interface{}) (sql.Result, error)
	QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...interface{}) *sql.Row
}

func New(db DBTX) *Queries { return &Queries{db: db} }

type Queries struct{ db DBTX }
''',
        "db/plots.sql.go": '''// Code generated by sqlc. DO NOT EDIT.
package db

import "context"

type Plot struct {
	ID     int64
	Holder int64
	Name   string
}

const getPlot = `-- name: GetPlot :one
SELECT id, holder, name FROM plots
WHERE id = $1 LIMIT 1
`

func (q *Queries) GetPlot(ctx context.Context, id int64) (Plot, error) {
	row := q.db.QueryRowContext(ctx, getPlot, id)
	var i Plot
	err := row.Scan(&i.ID, &i.Holder, &i.Name)
	return i, err
}

const getOwnPlot = `-- name: GetOwnPlot :one
SELECT id, holder, name FROM plots
WHERE id = $1 AND holder = $2 LIMIT 1
`

type GetOwnPlotParams struct {
	ID     int64
	Holder int64
}

func (q *Queries) GetOwnPlot(ctx context.Context, arg GetOwnPlotParams) (Plot, error) {
	row := q.db.QueryRowContext(ctx, getOwnPlot, arg.ID, arg.Holder)
	var i Plot
	err := row.Scan(&i.ID, &i.Holder, &i.Name)
	return i, err
}

const deletePlot = `-- name: DeletePlot :exec
DELETE FROM plots
WHERE id = $1
`

func (q *Queries) DeletePlot(ctx context.Context, id int64) error {
	_, err := q.db.ExecContext(ctx, deletePlot, id)
	return err
}

const deleteOwnPlot = `-- name: DeleteOwnPlot :exec
DELETE FROM plots
WHERE id = $1 AND holder = $2
`

type DeleteOwnPlotParams struct {
	ID     int64
	Holder int64
}

func (q *Queries) DeleteOwnPlot(ctx context.Context, arg DeleteOwnPlotParams) error {
	_, err := q.db.ExecContext(ctx, deleteOwnPlot, arg.ID, arg.Holder)
	return err
}

const renamePlot = `-- name: RenamePlot :exec
UPDATE plots SET name = $2
WHERE id = $1
`

type RenamePlotParams struct {
	ID   int64
	Name string
}

func (q *Queries) RenamePlot(ctx context.Context, arg RenamePlotParams) error {
	_, err := q.db.ExecContext(ctx, renamePlot, arg.ID, arg.Name)
	return err
}
''',
        "main.go": '''package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"detsqlc/db"
)

type personKey struct{}

type Server struct {
	queries *db.Queries
	sql     *sql.DB
}

func (s *Server) signedIn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := s.personOf(r.Header.Get("Authorization"))
		if err != nil {
			http.Error(w, "sign in", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), personKey{}, id)))
	})
}

func (s *Server) personOf(token string) (int64, error) {
	var id int64
	err := s.sql.QueryRow("SELECT person_id FROM tokens WHERE hash = $1", token).Scan(&id)
	return id, err
}

func personID(r *http.Request) int64 {
	id, _ := r.Context().Value(personKey{}).(int64)
	return id
}

func plotID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	return id
}

// 열림 GET /a/plots/{id}
func (s *Server) showA(w http.ResponseWriter, r *http.Request) {
	plot, err := s.queries.GetPlot(r.Context(), plotID(r))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_ = json.NewEncoder(w).Encode(plot)
}

// 막힘 GET /b/plots/{id} 질의에 주인 조건이 있다
func (s *Server) showB(w http.ResponseWriter, r *http.Request) {
	plot, err := s.queries.GetOwnPlot(r.Context(), db.GetOwnPlotParams{ID: plotID(r), Holder: personID(r)})
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_ = json.NewEncoder(w).Encode(plot)
}

// 열림 DELETE /c/plots/{id}
func (s *Server) dropC(w http.ResponseWriter, r *http.Request) {
	if err := s.queries.DeletePlot(r.Context(), plotID(r)); err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// 막힘 DELETE /d/plots/{id}
func (s *Server) dropD(w http.ResponseWriter, r *http.Request) {
	if err := s.queries.DeleteOwnPlot(r.Context(), db.DeleteOwnPlotParams{ID: plotID(r), Holder: personID(r)}); err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// 막힘 PATCH /e/plots/{id} 찾은 기록의 주인을 본다
func (s *Server) renameE(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	plot, err := s.queries.GetPlot(r.Context(), id)
	if err != nil || plot.Holder != personID(r) {
		http.NotFound(w, r)
		return
	}
	if err := s.queries.RenamePlot(r.Context(), db.RenamePlotParams{ID: id, Name: r.FormValue("name")}); err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// 열림 PATCH /f/plots/{id}
func (s *Server) renameF(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.queries.RenamePlot(r.Context(), db.RenamePlotParams{ID: id, Name: r.FormValue("name")}); err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func main() {
	conn, _ := sql.Open("pgx", "postgres://localhost/plots")
	s := &Server{queries: db.New(conn), sql: conn}
	r := chi.NewRouter()
	r.Group(func(r chi.Router) {
		r.Use(s.signedIn)
		r.Get("/a/plots/{id}", s.showA)
		r.Get("/b/plots/{id}", s.showB)
		r.Delete("/c/plots/{id}", s.dropC)
		r.Delete("/d/plots/{id}", s.dropD)
		r.Patch("/e/plots/{id}", s.renameE)
		r.Patch("/f/plots/{id}", s.renameF)
	})
	_ = http.ListenAndServe(":8080", r)
}
''',
    },
    "det-express": {
        "package.json": '{ "name": "det-express", "dependencies": { "express": "^4.19.2", "mongoose": "^8.0.0", "ioredis": "^5.0.0", "pg": "^8.0.0", "jsonwebtoken": "^9.0.0" } }\n',
        "app.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const Redis = require('ioredis');
const { Pool } = require('pg');
const { Sheet } = require('./models');

const app = express();
const redis = new Redis();
const pool = new Pool();
app.use(express.json());
app.use((req, res, next) => {
  try {
    req.user = jwt.verify((req.get('authorization') || '').slice(7), process.env.JWT_SECRET);
    next();
  } catch {
    res.sendStatus(401);
  }
});

// 열림 GET /a/sheets/:id [담아 둔 답] 주인이 한 번 본 뒤에는 남도 같은 답을 받는다
app.get('/a/sheets/:id', async (req, res) => {
  const held = await redis.get(`sheet:${req.params.id}`);
  if (held) return res.json(JSON.parse(held));
  const sheet = await Sheet.findOne({ _id: req.params.id, owner: req.user.id });
  if (!sheet) return res.sendStatus(404);
  await redis.set(`sheet:${req.params.id}`, JSON.stringify(sheet), 'EX', 300);
  res.json(sheet);
});

// 막힘 GET /b/sheets/:id 열쇠에 사람이 들어 있다
app.get('/b/sheets/:id', async (req, res) => {
  const key = `sheet:${req.user.id}:${req.params.id}`;
  const held = await redis.get(key);
  if (held) return res.json(JSON.parse(held));
  const sheet = await Sheet.findOne({ _id: req.params.id, owner: req.user.id });
  if (!sheet) return res.sendStatus(404);
  await redis.set(key, JSON.stringify(sheet), 'EX', 300);
  res.json(sheet);
});

// 막힘 GET /c/sheets/:id 담아 둔 것도 주인을 본 뒤에 낸다
app.get('/c/sheets/:id', async (req, res) => {
  const held = await redis.get(`sheet:${req.params.id}`);
  const sheet = held ? JSON.parse(held) : await Sheet.findById(req.params.id).lean();
  if (!sheet || String(sheet.owner) !== req.user.id) return res.sendStatus(404);
  res.json(sheet);
});

// 열림 POST /d/sheets/archive [하나라도] 하나라도 찾으면 보낸 번호를 모두 바꾼다
app.post('/d/sheets/archive', async (req, res) => {
  const { sheetIds } = req.body;
  const mine = await Sheet.countDocuments({ _id: { $in: sheetIds }, owner: req.user.id });
  if (!mine) return res.sendStatus(404);
  await Sheet.updateMany({ _id: { $in: sheetIds } }, { archived: true });
  res.sendStatus(204);
});

// 막힘 POST /e/sheets/archive 수가 같은지 본다
app.post('/e/sheets/archive', async (req, res) => {
  const { sheetIds } = req.body;
  const mine = await Sheet.countDocuments({ _id: { $in: sheetIds }, owner: req.user.id });
  if (mine !== new Set(sheetIds).size) return res.sendStatus(404);
  await Sheet.updateMany({ _id: { $in: sheetIds } }, { archived: true });
  res.sendStatus(204);
});

// 열림 POST /f/sheets/archive [하나라도] 손으로 적은 질의도 같다
app.post('/f/sheets/archive', async (req, res) => {
  const { sheetIds } = req.body;
  const { rows } = await pool.query('SELECT id FROM sheets WHERE id = ANY($1) AND owner = $2', [sheetIds, req.user.id]);
  if (rows.length === 0) return res.sendStatus(404);
  await pool.query('UPDATE sheets SET archived = true WHERE id = ANY($1)', [sheetIds]);
  res.sendStatus(204);
});

// 막힘 POST /g/sheets/archive 찾은 것만 바꾼다
app.post('/g/sheets/archive', async (req, res) => {
  const { sheetIds } = req.body;
  const { rows } = await pool.query('SELECT id FROM sheets WHERE id = ANY($1) AND owner = $2', [sheetIds, req.user.id]);
  if (rows.length === 0) return res.sendStatus(404);
  await pool.query('UPDATE sheets SET archived = true WHERE id = ANY($1)', [rows.map((row) => row.id)]);
  res.sendStatus(204);
});

function viewer(req) {
  return req.user ? req.user.id : null;
}

// 막힘 DELETE /h/sheets/:id 로그인한 사람을 돌려주는 짧은 함수
app.delete('/h/sheets/:id', async (req, res) => {
  const sheet = await Sheet.findById(req.params.id);
  if (!sheet || String(sheet.owner) !== viewer(req)) return res.sendStatus(404);
  await sheet.deleteOne();
  res.sendStatus(204);
});

// 열림 DELETE /i/sheets/:id 기다리지 않은 찾기는 늘 있는 값이다
app.delete('/i/sheets/:id', async (req, res) => {
  const sheet = Sheet.findOne({ _id: req.params.id, owner: req.user.id });
  if (!sheet) return res.sendStatus(404);
  await Sheet.deleteOne({ _id: req.params.id });
  res.sendStatus(204);
});

app.listen(3000);
""",
        "models.js": """const mongoose = require('mongoose');

const sheetSchema = new mongoose.Schema({
  owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  title: String,
  archived: Boolean,
});
module.exports = { Sheet: mongoose.model('Sheet', sheetSchema) };
""",
    },
}

SRC |= {
    "det-csharp": {
        "DetCsharp.csproj": """<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup><TargetFramework>net8.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" />
    <PackageReference Include="MediatR" Version="12.0.0" />
  </ItemGroup>
</Project>
""",
        "Program.cs": """using DetCsharp;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<Store>(o => o.UseNpgsql("Host=localhost"));
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<Person>();
builder.Services.AddMemoryCache();
builder.Services.AddMediatR(o => o.RegisterServicesFromAssemblyContaining<Program>());
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization(o => o.AddPolicy("PermitHolder", p => p.Requirements.Add(new HolderRequirement())));
builder.Services.AddSingleton<IAuthorizationHandler, HolderHandler>();
builder.Services.AddControllers();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers().RequireAuthorization();
app.Run();
""",
        "Store.cs": """using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;

namespace DetCsharp;

public class Person(IHttpContextAccessor http)
{
    public string Id => http.HttpContext!.User.FindFirstValue(ClaimTypes.NameIdentifier)!;
}

public class Permit { public int Id { get; set; } public string HolderId { get; set; } = ""; public string Title { get; set; } = ""; public bool Closed { get; set; } }
public class Locker { public int Id { get; set; } public string HolderId { get; set; } = ""; public string Label { get; set; } = ""; }

public class Store(DbContextOptions<Store> options, Person me) : DbContext(options)
{
    public DbSet<Permit> Permits => Set<Permit>();
    public DbSet<Locker> Boxes => Set<Locker>();

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.Entity<Locker>().HasQueryFilter(x => x.HolderId == me.Id);
    }
}

public class HolderRequirement : IAuthorizationRequirement { }

public class HolderHandler : AuthorizationHandler<HolderRequirement, Permit>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, HolderRequirement need, Permit permit)
    {
        if (permit.HolderId == context.User.FindFirstValue(ClaimTypes.NameIdentifier)) context.Succeed(need);
        return Task.CompletedTask;
    }
}
""",
        "PermitsController.cs": """using System.Security.Claims;
using MediatR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace DetCsharp;

public record DropMany(List<int> Ids);

[ApiController]
[Authorize]
public class PermitsController(Store db, IAuthorizationService access, IMemoryCache cache, IMediator mediator) : ControllerBase
{
    private string Me => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    // 막힘 GET /a/boxes/{id} 모델에 걸어 둔 조건이 질의에 붙는다. 자료의 이름(Boxes)과 모델(Locker)이 다르다
    [HttpGet("/a/boxes/{id}")]
    public async Task<IActionResult> BoxA(int id)
    {
        var box = await db.Boxes.FirstOrDefaultAsync(x => x.Id == id);
        return box is null ? NotFound() : Ok(box);
    }

    // 열림 GET /b/boxes/{id} 걸어 둔 조건을 떼고 찾는다
    [HttpGet("/b/boxes/{id}")]
    public async Task<IActionResult> BoxB(int id)
    {
        var box = await db.Boxes.IgnoreQueryFilters().FirstOrDefaultAsync(x => x.Id == id);
        return box is null ? NotFound() : Ok(box);
    }

    // 막힘 PUT /c/permits/{id}/close 답을 보고 멈춘다
    [HttpPut("/c/permits/{id}/close")]
    public async Task<IActionResult> CloseC(int id)
    {
        var permit = await db.Permits.FindAsync(id);
        if (permit is null) return NotFound();
        var allowed = await access.AuthorizeAsync(User, permit, "PermitHolder");
        if (!allowed.Succeeded) return Forbid();
        permit.Closed = true;
        await db.SaveChangesAsync();
        return NoContent();
    }

    // 열림 PUT /d/permits/{id}/close 물어보기만 하고 그 답을 보지 않는다
    [HttpPut("/d/permits/{id}/close")]
    public async Task<IActionResult> CloseD(int id)
    {
        var permit = await db.Permits.FindAsync(id);
        if (permit is null) return NotFound();
        await access.AuthorizeAsync(User, permit, "PermitHolder");
        permit.Closed = true;
        await db.SaveChangesAsync();
        return NoContent();
    }

    // 열림 GET /e/permits/{id} [담아 둔 답] 없을 때만 주인을 본다
    [HttpGet("/e/permits/{id}")]
    public async Task<IActionResult> ShowE(int id)
    {
        var permit = await cache.GetOrCreateAsync($"permit:{id}", async entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5);
            return await db.Permits.FirstOrDefaultAsync(x => x.Id == id && x.HolderId == Me);
        });
        return permit is null ? NotFound() : Ok(permit);
    }

    // 막힘 GET /f/permits/{id} 열쇠에 사람이 들어 있다
    [HttpGet("/f/permits/{id}")]
    public async Task<IActionResult> ShowF(int id)
    {
        var permit = await cache.GetOrCreateAsync($"permit:{Me}:{id}", async entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5);
            return await db.Permits.FirstOrDefaultAsync(x => x.Id == id && x.HolderId == Me);
        });
        return permit is null ? NotFound() : Ok(permit);
    }

    // 열림 POST /g/permits/drop [하나라도]
    [HttpPost("/g/permits/drop")]
    public async Task<IActionResult> DropG(DropMany body)
    {
        var own = await db.Permits.Where(x => body.Ids.Contains(x.Id) && x.HolderId == Me).ToListAsync();
        if (own.Count == 0) return NotFound();
        await db.Permits.Where(x => body.Ids.Contains(x.Id)).ExecuteDeleteAsync();
        return NoContent();
    }

    // 막힘 POST /h/permits/drop 찾은 것만 지운다
    [HttpPost("/h/permits/drop")]
    public async Task<IActionResult> DropH(DropMany body)
    {
        var own = await db.Permits.Where(x => body.Ids.Contains(x.Id) && x.HolderId == Me).ToListAsync();
        if (own.Count == 0) return NotFound();
        db.Permits.RemoveRange(own);
        await db.SaveChangesAsync();
        return NoContent();
    }

    // 막힘 PUT /i/permits/{id} 시키는 쪽에 로그인한 사람을 함께 넘긴다
    [HttpPut("/i/permits/{id}")]
    public async Task<IActionResult> RenameI(int id, [FromBody] string title) =>
        await mediator.Send(new RenamePermit(id, title, Me)) ? NoContent() : NotFound();

    // 열림 PUT /j/permits/{id} 받는 쪽이 번호만 본다
    [HttpPut("/j/permits/{id}")]
    public async Task<IActionResult> RenameJ(int id, [FromBody] string title) =>
        await mediator.Send(new RetitlePermit(id, title)) ? NoContent() : NotFound();
}
""",
        "Commands.cs": """using MediatR;
using Microsoft.EntityFrameworkCore;

namespace DetCsharp;

public record RenamePermit(int Id, string Title, string HolderId) : IRequest<bool>;
public record RetitlePermit(int Id, string Title) : IRequest<bool>;

public class RenamePermitHandler(Store db) : IRequestHandler<RenamePermit, bool>
{
    public async Task<bool> Handle(RenamePermit command, CancellationToken stop)
    {
        var permit = await db.Permits.FirstOrDefaultAsync(x => x.Id == command.Id && x.HolderId == command.HolderId, stop);
        if (permit is null) return false;
        permit.Title = command.Title;
        await db.SaveChangesAsync(stop);
        return true;
    }
}

public class RetitlePermitHandler(Store db) : IRequestHandler<RetitlePermit, bool>
{
    public async Task<bool> Handle(RetitlePermit command, CancellationToken stop)
    {
        var permit = await db.Permits.FirstOrDefaultAsync(x => x.Id == command.Id, stop);
        if (permit is null) return false;
        permit.Title = command.Title;
        await db.SaveChangesAsync(stop);
        return true;
    }
}
""",
    },
    "det-rails": {
        "Gemfile": 'source "https://rubygems.org"\ngem "rails", "~> 7.1"\ngem "devise"\n',
        "config/routes.rb": """Rails.application.routes.draw do
  devise_for :users
  post "a/plans/finish", to: "plans#finish_a"
  post "b/plans/finish", to: "plans#finish_b"
  post "c/plans/finish", to: "plans#finish_c"
  get "d/plans/:id", to: "plans#show_d"
  get "e/plans/:id", to: "plans#show_e"
  get "f/plans/:id", to: "plans#show_f"
end
""",
        "app/models/user.rb": "class User < ApplicationRecord\n  devise :database_authenticatable\n  has_many :plans\nend\n",
        "app/models/plan.rb": "class Plan < ApplicationRecord\n  belongs_to :user\nend\n",
        "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n",
        "app/controllers/plans_controller.rb": """class PlansController < ApplicationController
  # 열림 POST /a/plans/finish [하나라도]
  def finish_a
    ids = params.require(:plan_ids)
    return head :not_found unless current_user.plans.where(id: ids).exists?

    Plan.where(id: ids).update_all(done: true)
    head :no_content
  end

  # 막힘 POST /b/plans/finish 찾은 것만 고친다
  def finish_b
    ids = params.require(:plan_ids)
    current_user.plans.where(id: ids).update_all(done: true)
    head :no_content
  end

  # 막힘 POST /c/plans/finish 수가 다르면 멈춘다
  def finish_c
    ids = params.require(:plan_ids).uniq
    return head :not_found if current_user.plans.where(id: ids).count != ids.size

    Plan.where(id: ids).update_all(done: true)
    head :no_content
  end

  # 열림 GET /d/plans/{id} [담아 둔 답] 주인이 한 번 본 뒤에는 남도 같은 답을 받는다
  def show_d
    plan = Rails.cache.fetch("plan/#{params[:id]}", expires_in: 5.minutes) do
      current_user.plans.find(params[:id]).as_json
    end
    render json: plan
  end

  # 막힘 GET /e/plans/{id} 열쇠에 사람이 들어 있다
  def show_e
    plan = Rails.cache.fetch("user/#{current_user.id}/plan/#{params[:id]}", expires_in: 5.minutes) do
      current_user.plans.find(params[:id]).as_json
    end
    render json: plan
  end

  # 막힘 GET /f/plans/{id} 주인을 먼저 본다
  def show_f
    plan = current_user.plans.find(params[:id])
    render json: Rails.cache.fetch("plan-report/#{plan.id}", expires_in: 5.minutes) { plan.as_json }
  end
end
""",
    },
    "det-acts": {
        "requirements.txt": "Django==5.1\ndjangorestframework==3.15\n",
        "manage.py": "import os, sys\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')\nfrom django.core.management import execute_from_command_line\nexecute_from_command_line(sys.argv)\n",
        "config/settings.py": """INSTALLED_APPS = ['django.contrib.auth', 'django.contrib.contenttypes', 'rest_framework', 'marina']
ROOT_URLCONF = 'config.urls'
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': ['rest_framework.authentication.TokenAuthentication'],
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
}
""",
        "config/urls.py": """from django.urls import include, path
from rest_framework.routers import SimpleRouter

from marina import views

router = SimpleRouter()
router.register('a/boats', views.BoatAViewSet, basename='boat-a')
router.register('b/boats', views.BoatBViewSet, basename='boat-b')
router.register('c/boats', views.BoatCViewSet, basename='boat-c')
router.register('d/boats', views.BoatDViewSet, basename='boat-d')

urlpatterns = [
    path('', include(router.urls)),
    path('e/boats/<int:pk>/', views.BoatEView.as_view()),
    path('f/boats/<int:pk>/', views.BoatFView.as_view()),
    path('g/boats/<int:pk>/', views.BoatGView.as_view()),
    path('h/crew/<int:pk>/', views.CrewHView.as_view()),
    path('i/crew/<int:pk>/', views.CrewIView.as_view()),
    path('j/boats/<int:pk>/', views.BoatJView.as_view()),
    path('k/boats/<int:pk>/', views.BoatKView.as_view()),
    path('l/boats/<int:pk>/', views.BoatLView.as_view()),
]
""",
        "marina/__init__.py": "",
        "marina/models.py": """from django.conf import settings
from django.db import models


class Boat(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='boats')
    name = models.CharField(max_length=80)
    berth = models.CharField(max_length=20, blank=True)
    listed = models.BooleanField(default=False)


class CrewNote(models.Model):
    boat = models.ForeignKey(Boat, on_delete=models.CASCADE, related_name='crew_notes')
    body = models.TextField()
""",
        "marina/serializers.py": """from rest_framework import serializers

from .models import Boat


class BoatSerializer(serializers.ModelSerializer):
    class Meta:
        model = Boat
        fields = ['id', 'name', 'berth']
""",
        "marina/access.py": """from rest_framework.permissions import BasePermission


class IsBoatOwner(BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.owner_id == request.user.pk
""",
        "marina/views.py": """import logging

from django.db import transaction
from django.shortcuts import get_object_or_404
from rest_framework import generics, mixins, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .access import IsBoatOwner
from .models import Boat, CrewNote
from .serializers import BoatSerializer

logger = logging.getLogger(__name__)


class BoatAViewSet(mixins.ListModelMixin, viewsets.GenericViewSet):
    serializer_class = BoatSerializer

    def get_queryset(self):
        boats = Boat.objects.order_by('name')
        if self.action in ('list', 'retrieve'):
            boats = boats.filter(owner=self.request.user)
        return boats

    # 막힘 GET /a/boats/{pk}
    def retrieve(self, request, pk=None):
        return Response(self.get_serializer(self.get_object()).data)

    # 열림 POST /a/boats/{pk}/launch 이 기능에서는 get_queryset() 이 거르지 않는다
    @action(detail=True, methods=['post'])
    def launch(self, request, pk=None):
        boat = self.get_object()
        boat.berth = ''
        boat.save(update_fields=['berth'])
        return Response(self.get_serializer(boat).data)


class BoatBViewSet(mixins.ListModelMixin, viewsets.GenericViewSet):
    serializer_class = BoatSerializer

    def get_queryset(self):
        if self.action == 'list':
            return Boat.objects.filter(listed=True)
        return Boat.objects.filter(owner=self.request.user)

    # 막힘 GET /b/boats/{pk}
    def retrieve(self, request, pk=None):
        return Response(self.get_serializer(self.get_object()).data)

    # 막힘 POST /b/boats/{pk}/launch
    @action(detail=True, methods=['post'])
    def launch(self, request, pk=None):
        boat = self.get_object()
        boat.berth = ''
        boat.save(update_fields=['berth'])
        return Response(self.get_serializer(boat).data)


class BoatCViewSet(viewsets.GenericViewSet):
    queryset = Boat.objects.all()
    serializer_class = BoatSerializer
    permission_classes = [IsAuthenticated, IsBoatOwner]

    # 막힘 GET /c/boats/{pk}/trips
    @action(detail=True, methods=['get'])
    def trips(self, request, pk=None):
        return Response(self.get_serializer(self.get_object()).data)

    # 열림 GET /c/boats/{pk}/logbook 여기 적은 권한이 클래스의 것을 대신한다
    @action(detail=True, methods=['get'], permission_classes=[IsAuthenticated])
    def logbook(self, request, pk=None):
        return Response(self.get_serializer(self.get_object()).data)


class BoatDViewSet(viewsets.GenericViewSet):
    queryset = Boat.objects.all()
    serializer_class = BoatSerializer
    permission_classes = [IsAuthenticated]

    # 막힘 GET /d/boats/{pk}/papers 클래스에는 없고 여기에만 있다
    @action(detail=True, methods=['get'], permission_classes=[IsAuthenticated, IsBoatOwner])
    def papers(self, request, pk=None):
        return Response(self.get_serializer(self.get_object()).data)


# 열림 PATCH /e/boats/<int:pk> get_object() 를 새로 적어서 기록을 보는 권한이 불리지 않는다
class BoatEView(generics.UpdateAPIView):
    serializer_class = BoatSerializer
    permission_classes = [IsAuthenticated, IsBoatOwner]

    def get_object(self):
        return get_object_or_404(Boat.objects.select_related('owner'), pk=self.kwargs['pk'])

    def patch(self, request, *args, **kwargs):
        return self.partial_update(request, *args, **kwargs)


# 막힘 PATCH /f/boats/<int:pk>
class BoatFView(generics.UpdateAPIView):
    serializer_class = BoatSerializer
    permission_classes = [IsAuthenticated, IsBoatOwner]

    def get_object(self):
        boat = get_object_or_404(Boat.objects.select_related('owner'), pk=self.kwargs['pk'])
        self.check_object_permissions(self.request, boat)
        return boat

    def patch(self, request, *args, **kwargs):
        return self.partial_update(request, *args, **kwargs)


# 막힘 DELETE /g/boats/<int:pk>
class BoatGView(mixins.DestroyModelMixin, generics.GenericAPIView):
    queryset = Boat.objects.all()
    serializer_class = BoatSerializer
    permission_classes = [IsAuthenticated, IsBoatOwner]

    def delete(self, request, *args, **kwargs):
        return self.destroy(request, *args, **kwargs)


# 막힘 DELETE /h/crew/<int:pk>
class CrewHView(mixins.DestroyModelMixin, generics.GenericAPIView):
    queryset = CrewNote.objects.select_related('boat')

    def delete(self, request, *args, **kwargs):
        return self.destroy(request, *args, **kwargs)

    def perform_destroy(self, instance):
        if instance.boat.owner_id != self.request.user.pk:
            raise PermissionDenied('not your boat')
        instance.delete()


# 열림 DELETE /i/crew/<int:pk>
class CrewIView(mixins.DestroyModelMixin, generics.GenericAPIView):
    queryset = CrewNote.objects.select_related('boat')

    def delete(self, request, *args, **kwargs):
        return self.destroy(request, *args, **kwargs)

    def perform_destroy(self, instance):
        logger.info('note %s removed by %s', instance.pk, self.request.user.pk)
        instance.delete()


class BoatJView(APIView):
    # 열림 PUT /j/boats/<int:pk> [늦음] 저장한 뒤에야 누구의 것인지 본다
    def put(self, request, pk):
        boat = get_object_or_404(Boat, pk=pk)
        serializer = BoatSerializer(boat, data=request.data)
        serializer.is_valid(raise_exception=True)
        saved = serializer.save(berth=request.data.get('berth', ''))
        if saved.owner_id != request.user.pk:
            logger.warning('boat %s does not belong to %s', pk, request.user.pk)
            raise PermissionDenied('not your boat')
        return Response(serializer.data)


class BoatKView(APIView):
    # 막힘 PUT /k/boats/<int:pk>
    def put(self, request, pk):
        boat = get_object_or_404(Boat, pk=pk)
        if boat.owner_id != request.user.pk:
            logger.warning('boat %s does not belong to %s', pk, request.user.pk)
            raise PermissionDenied('not your boat')
        serializer = BoatSerializer(boat, data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data)


class BoatLView(APIView):
    # 막힘 PUT /l/boats/<int:pk> 거래 안에서 던지면 저장한 것도 되돌아간다
    def put(self, request, pk):
        with transaction.atomic():
            boat = get_object_or_404(Boat, pk=pk)
            serializer = BoatSerializer(boat, data=request.data)
            serializer.is_valid(raise_exception=True)
            saved = serializer.save()
            if saved.owner_id != request.user.pk:
                raise PermissionDenied('not your boat')
        return Response(serializer.data)
""",
    },
    "det-token": {
        "Gemfile": "source 'https://rubygems.org'\ngem 'rails', '~> 7.1'\n",
        "config/routes.rb": """Rails.application.routes.draw do
  delete '/a/boats/:id', to: 'boats#destroy_a'
  delete '/b/boats/:id', to: 'boats#destroy_b'
  get '/c/boats/:id', to: 'boats#show_c'
  get '/d/boats/:id', to: 'boats#show_d'
end
""",
        "db/schema.rb": """ActiveRecord::Schema[7.1].define(version: 2026_01_10_100000) do
  create_table "boats", force: :cascade do |t|
    t.bigint "rower_id", null: false
    t.string "name"
  end
end
""",
        "app/models/boat.rb": "class Boat < ApplicationRecord\n  belongs_to :rower\nend\n",
        "app/models/rower.rb": "class Rower < ApplicationRecord\n  has_many :boats\n  has_many :club_tickets\nend\n",
        "app/models/club_ticket.rb": "class ClubTicket < ApplicationRecord\n  belongs_to :rower\n\n  def self.live(token)\n    where('expires_at > ?', Time.current).find_by(digest: Digest::SHA256.hexdigest(token))\n  end\nend\n",
        "app/controllers/application_controller.rb": """class ApplicationController < ActionController::API
  include ActionController::HttpAuthentication::Token::ControllerMethods

  before_action :require_rower!

  private

  attr_reader :rower

  def require_rower!
    ticket = authenticate_with_http_token { |token, _options| ClubTicket.live(token) }
    return render(json: { error: 'sign in first' }, status: :unauthorized) if ticket.nil?

    @rower = ticket.rower
  end
end
""",
        "app/controllers/boats_controller.rb": """class BoatsController < ApplicationController
  # 막힘 DELETE /a/boats/{id}
  def destroy_a
    rower.boats.find(params[:id]).destroy!
    head :no_content
  end

  # 열림 DELETE /b/boats/{id}
  def destroy_b
    Boat.find(params[:id]).destroy!
    head :no_content
  end

  # 막힘 GET /c/boats/{id}
  def show_c
    boat = Boat.find(params[:id])
    return head :not_found if boat.rower_id != @rower.id

    render json: boat
  end

  # 열림 GET /d/boats/{id} 누가 보았는지 적기만 한다
  def show_d
    boat = Boat.find(params[:id])
    Rails.logger.info("boat #{boat.id} seen by #{rower.id}")
    render json: boat
  end
end
""",
    },
    "det-seat": {
        "DetSeat.csproj": """<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>
  <ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" /></ItemGroup>
</Project>
""",
        "Program.cs": """using DetSeat;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication("Bearer").AddJwtBearer();
builder.Services.AddAuthorization();
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<SignedInRower>();
builder.Services.AddDbContext<MarinaDb>(o => o.UseNpgsql(builder.Configuration.GetConnectionString("Marina")));

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGroup("/api").RequireAuthorization().MapBoats();
app.Run();
""",
        "Store.cs": """using System.Security.Claims;
using Microsoft.EntityFrameworkCore;

namespace DetSeat;

public class Boat
{
    public Guid Id { get; set; }
    public Guid RowerId { get; set; }
    public string Name { get; set; } = "";
}

public class MarinaDb(DbContextOptions<MarinaDb> options) : DbContext(options)
{
    public DbSet<Boat> Boats => Set<Boat>();
}

public sealed class SignedInRower(IHttpContextAccessor accessor)
{
    public Guid Id =>
        Guid.TryParse(accessor.HttpContext?.User.FindFirstValue(ClaimTypes.NameIdentifier), out var id)
            ? id
            : throw new InvalidOperationException("nobody is signed in");
}
""",
        "BoatEndpoints.cs": """using Microsoft.EntityFrameworkCore;

namespace DetSeat;

public static class BoatEndpoints
{
    public static void MapBoats(this RouteGroupBuilder api)
    {
        var boats = api.MapGroup("/boats");
        boats.MapGet("/{id:guid}", GetBoat);
        boats.MapDelete("/{id:guid}", SinkBoat);
        boats.MapPut("/{id:guid}/name", RenameBoat);
    }

    // 막힘 GET /api/boats/{id}
    private static async Task<IResult> GetBoat(Guid id, MarinaDb db, SignedInRower rower, CancellationToken ct)
    {
        var boat = await db.Boats.AsNoTracking()
            .Where(b => b.Id == id && b.RowerId == rower.Id)
            .SingleOrDefaultAsync(ct);
        return boat is null ? Results.NotFound() : Results.Ok(boat);
    }

    // 열림 DELETE /api/boats/{id}
    private static async Task<IResult> SinkBoat(Guid id, MarinaDb db, SignedInRower rower, ILogger<Boat> logger, CancellationToken ct)
    {
        var boat = await db.Boats.SingleOrDefaultAsync(b => b.Id == id, ct);
        if (boat is null) return Results.NotFound();
        logger.LogInformation("boat {Boat} removed by {Rower}", id, rower.Id);
        db.Boats.Remove(boat);
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    // 막힘 PUT /api/boats/{id}/name
    private static async Task<IResult> RenameBoat(Guid id, string name, MarinaDb db, SignedInRower rower, ILogger<Boat> logger, CancellationToken ct)
    {
        var boat = await db.Boats.SingleOrDefaultAsync(b => b.Id == id, ct);
        if (boat is null || boat.RowerId != rower.Id)
        {
            logger.LogWarning("rower {Rower} asked for boat {Boat}", rower.Id, id);
            return Results.NotFound();
        }
        boat.Name = name;
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }
}
""",
    },
    "det-self-spring": {
        "pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>det-self</artifactId><version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>\n",
        "src/main/java/marina/Sailor.java": """package marina;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;

@Entity
public class Sailor {
    @Id private Long id;
    private String name;
    public Long getId() { return id; }
}
""",
        "src/main/java/marina/Boat.java": """package marina;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.ManyToOne;

@Entity
public class Boat {
    @Id private Long id;
    @ManyToOne private Sailor owner;
    private String name;
    private boolean moored;

    public void rename(String to, Long askedBy) {
        if (!owner.getId().equals(askedBy)) {
            throw new BoatNotFoundException(id);
        }
        this.name = to;
    }

    public void moor(Long askedBy) {
        if (!owner.getId().equals(askedBy)) {
            System.out.println("someone else moors " + id);
        }
        this.moored = true;
    }

    public String getName() { return name; }
}
""",
        "src/main/java/marina/BoatNotFoundException.java": """package marina;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.NOT_FOUND)
public class BoatNotFoundException extends RuntimeException {
    public BoatNotFoundException(Long id) { super("no boat " + id); }
}
""",
        "src/main/java/marina/BoatRepository.java": """package marina;

import org.springframework.data.jpa.repository.JpaRepository;

public interface BoatRepository extends JpaRepository<Boat, Long> {}
""",
        "src/main/java/marina/SecurityConfig.java": """package marina;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).oauth2ResourceServer(o -> o.jwt(j -> {})).build();
    }
}
""",
        "src/main/java/marina/BoatService.java": """package marina;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class BoatService {
    private final BoatRepository boats;

    public BoatService(BoatRepository boats) { this.boats = boats; }

    @Transactional
    public void rename(Long boatId, String to, Long askedBy) {
        Boat boat = boats.findById(boatId).orElseThrow(() -> new BoatNotFoundException(boatId));
        boat.rename(to, askedBy);
    }

    @Transactional
    public void moor(Long boatId, Long askedBy) {
        Boat boat = boats.findById(boatId).orElseThrow(() -> new BoatNotFoundException(boatId));
        boat.moor(askedBy);
    }
}
""",
        "src/main/java/marina/BoatController.java": """package marina;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
public class BoatController {
    private final BoatService boats;

    public BoatController(BoatService boats) { this.boats = boats; }

    // 막힘 PUT /a/boats/{boatId}/name 찾아 온 기록이 스스로 확인한다
    @PutMapping("/a/boats/{boatId}/name")
    public void rename(@PathVariable Long boatId, @RequestParam String to, @AuthenticationPrincipal SignedIn me) {
        boats.rename(boatId, to, me.id());
    }

    // 열림 PUT /b/boats/{boatId}/moor 견주기만 하고 떠나지 않는다
    @PutMapping("/b/boats/{boatId}/moor")
    public void moor(@PathVariable Long boatId, @AuthenticationPrincipal SignedIn me) {
        boats.moor(boatId, me.id());
    }
}
""",
        "src/main/java/marina/SignedIn.java": "package marina;\n\npublic record SignedIn(Long id, String name) {}\n",
    },
    "det-self-express": {
        "package.json": '{ "name": "det-self-express", "dependencies": { "express": "^4.19.2", "mongoose": "^8.0.0", "jsonwebtoken": "^9.0.0" } }\n',
        "app.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const { Boat } = require('./boat');

const app = express();
app.use(express.json());
app.use((req, res, next) => {
  const [, token] = (req.get('authorization') || '').split(' ');
  if (!token) return res.status(401).end();
  req.user = jwt.verify(token, process.env.JWT_SECRET);
  next();
});

// 막힘 PUT /a/boats/:boatId
app.put('/a/boats/:boatId', async (req, res) => {
  const boat = await Boat.findById(req.params.boatId);
  if (!boat) return res.status(404).end();
  await boat.rename(req.body.name, req.user.id);
  res.json(boat);
});

// 열림 PUT /b/boats/:boatId/moor
app.put('/b/boats/:boatId/moor', async (req, res) => {
  const boat = await Boat.findById(req.params.boatId);
  if (!boat) return res.status(404).end();
  await boat.moor(req.user.id);
  res.json(boat);
});

app.listen(3000);
""",
        "boat.js": """const { Schema, model } = require('mongoose');

const boatSchema = new Schema({ owner: String, name: String, mooredBy: String });

boatSchema.methods.rename = async function (name, askedBy) {
  if (this.owner !== askedBy) {
    throw new Error('not your boat');
  }
  this.name = name;
  return this.save();
};

boatSchema.methods.moor = async function (askedBy) {
  this.mooredBy = askedBy;
  return this.save();
};

module.exports = { Boat: model('Boat', boatSchema) };
""",
    },
    "det-self-csharp": {
        "DetSelf.csproj": """<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>
  <ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" /></ItemGroup>
</Project>
""",
        "Program.cs": """using DetSelf;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication("Bearer").AddJwtBearer();
builder.Services.AddAuthorization(o => o.FallbackPolicy = o.DefaultPolicy);
builder.Services.AddControllers();
builder.Services.AddDbContext<MarinaDb>(o => o.UseNpgsql(builder.Configuration.GetConnectionString("Marina")));

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
""",
        "Boat.cs": """using Microsoft.EntityFrameworkCore;

namespace DetSelf;

public class Boat
{
    public Guid Id { get; private set; }
    public Guid OwnerId { get; private set; }
    public string Name { get; private set; } = "";
    public DateTime? MooredAt { get; private set; }

    public void Rename(string to, Guid askedBy)
    {
        if (OwnerId != askedBy) throw new UnauthorizedAccessException("not your boat");
        Name = to;
    }

    public void Moor(Guid askedBy)
    {
        MooredAt = DateTime.UtcNow;
    }
}

public class MarinaDb(DbContextOptions<MarinaDb> options) : DbContext(options)
{
    public DbSet<Boat> Boats => Set<Boat>();
}
""",
        "BoatsController.cs": """using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DetSelf;

[ApiController]
[Authorize]
public class BoatsController(MarinaDb db) : ControllerBase
{
    private Guid Me => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    // 막힘 PUT /a/boats/{id}/name
    [HttpPut("/a/boats/{id:guid}/name")]
    public async Task<IActionResult> Rename(Guid id, [FromQuery] string to)
    {
        var boat = await db.Boats.FirstOrDefaultAsync(b => b.Id == id);
        if (boat is null) return NotFound();
        boat.Rename(to, Me);
        await db.SaveChangesAsync();
        return NoContent();
    }

    // 열림 PUT /b/boats/{id}/moor
    [HttpPut("/b/boats/{id:guid}/moor")]
    public async Task<IActionResult> Moor(Guid id)
    {
        var boat = await db.Boats.FirstOrDefaultAsync(b => b.Id == id);
        if (boat is null) return NotFound();
        boat.Moor(Me);
        await db.SaveChangesAsync();
        return NoContent();
    }
}
""",
    },
    "det-self-laravel": {
        "composer.json": '{ "name": "det/self", "require": { "laravel/framework": "^11.0", "laravel/sanctum": "^4.0" } }\n',
        "artisan": "#!/usr/bin/env php\n<?php\n",
        "routes/api.php": """<?php

use App\\Http\\Controllers\\BoatController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::put('/a/boats/{id}/name', [BoatController::class, 'rename']);
    Route::put('/b/boats/{id}/moor', [BoatController::class, 'moor']);
});
""",
        "app/Models/Boat.php": """<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Boat extends Model
{
    protected $fillable = ['name'];

    public function rename(string $to, int $askedBy): void
    {
        if ($this->owner_id !== $askedBy) {
            abort(403);
        }
        $this->name = $to;
        $this->save();
    }

    public function moor(int $askedBy): void
    {
        $this->moored_by = $askedBy;
        $this->save();
    }
}
""",
        "app/Http/Controllers/BoatController.php": """<?php

namespace App\\Http\\Controllers;

use App\\Models\\Boat;
use Illuminate\\Http\\Request;

class BoatController extends Controller
{
    // 막힘 PUT /api/a/boats/{id}/name
    public function rename(Request $request, int $id)
    {
        $boat = Boat::findOrFail($id);
        $boat->rename($request->string('name'), $request->user()->id);

        return response()->noContent();
    }

    // 열림 PUT /api/b/boats/{id}/moor
    public function moor(Request $request, int $id)
    {
        $boat = Boat::findOrFail($id);
        $boat->moor($request->user()->id);

        return response()->noContent();
    }
}
""",
    },
    "det-self-go": {
        "go.mod": "module marina\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgorm.io/gorm v1.25.0\n)\n",
        "boat.go": """package main

import (
	"errors"

	"gorm.io/gorm"
)

var errNotFound = errors.New("no such boat")

type Boat struct {
	ID       string `gorm:"primaryKey"`
	OwnerID  string
	Name     string
	MooredBy string
}

func (b *Boat) Rename(db *gorm.DB, to, askedBy string) error {
	if b.OwnerID != askedBy {
		return errNotFound
	}
	b.Name = to
	return db.Save(b).Error
}

func (b *Boat) Moor(db *gorm.DB, askedBy string) error {
	b.MooredBy = askedBy
	return db.Save(b).Error
}
""",
        "main.go": """package main

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type api struct{ db *gorm.DB }

func signedIn(c *gin.Context) {
	id, err := parseToken(strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer "))
	if err != nil {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	c.Set("sailorID", id)
	c.Next()
}

// 막힘 PUT /a/boats/{boatID}
func (a *api) rename(c *gin.Context) {
	var boat Boat
	if err := a.db.First(&boat, "id = ?", c.Param("boatID")).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if err := boat.Rename(a.db, c.Query("to"), c.GetString("sailorID")); err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.JSON(http.StatusOK, boat)
}

// 열림 PUT /b/boats/{boatID}
func (a *api) moor(c *gin.Context) {
	var boat Boat
	if err := a.db.First(&boat, "id = ?", c.Param("boatID")).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if err := boat.Moor(a.db, c.GetString("sailorID")); err != nil {
		c.Status(http.StatusInternalServerError)
		return
	}
	c.JSON(http.StatusOK, boat)
}

func main() {
	a := &api{}
	r := gin.Default()
	g := r.Group("/", signedIn)
	g.PUT("/a/boats/:boatID", a.rename)
	g.PUT("/b/boats/:boatID", a.moor)
	r.Run()
}
""",
        "token.go": """package main

import (
	"errors"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func parseToken(raw string) (string, error) {
	claims := &jwt.RegisteredClaims{}
	token, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return []byte(os.Getenv("JWT_SECRET")), nil })
	if err != nil || !token.Valid {
		return "", errors.New("bad token")
	}
	return claims.Subject, nil
}
""",
    },
    "det-self-django": {
        "requirements.txt": "Django==5.1\n",
        "manage.py": "import os, sys\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')\nfrom django.core.management import execute_from_command_line\nexecute_from_command_line(sys.argv)\n",
        "config/settings.py": "INSTALLED_APPS = ['django.contrib.auth', 'django.contrib.contenttypes', 'marina']\nROOT_URLCONF = 'config.urls'\nMIDDLEWARE = ['django.contrib.sessions.middleware.SessionMiddleware', 'django.contrib.auth.middleware.AuthenticationMiddleware']\n",
        "config/urls.py": "from django.urls import path\n\nfrom marina import views\n\nurlpatterns = [\n    path('a/boats/<int:boat_id>/name/', views.rename),\n    path('b/boats/<int:boat_id>/moor/', views.moor),\n]\n",
        "marina/__init__.py": "",
        "marina/models.py": """from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.db import models


class Boat(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    name = models.CharField(max_length=80)
    moored_by = models.IntegerField(null=True)

    def rename(self, to, asked_by):
        if self.owner_id != asked_by:
            raise PermissionDenied('not your boat')
        self.name = to
        self.save(update_fields=['name'])

    def moor(self, asked_by):
        self.moored_by = asked_by
        self.save(update_fields=['moored_by'])
""",
        "marina/views.py": """from django.contrib.auth.decorators import login_required
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_POST

from .models import Boat


# 막힘 POST /a/boats/<int:boat_id>/name
@login_required
@require_POST
def rename(request, boat_id):
    boat = get_object_or_404(Boat, pk=boat_id)
    boat.rename(request.POST['name'], request.user.pk)
    return HttpResponse(status=204)


# 열림 POST /b/boats/<int:boat_id>/moor
@login_required
@require_POST
def moor(request, boat_id):
    boat = get_object_or_404(Boat, pk=boat_id)
    boat.moor(request.user.pk)
    return HttpResponse(status=204)
""",
    },
    "det-self-rails": {
        "Gemfile": "source 'https://rubygems.org'\ngem 'rails', '~> 7.1'\ngem 'devise'\n",
        "config/routes.rb": "Rails.application.routes.draw do\n  devise_for :users\n  put '/a/boats/:id', to: 'boats#rename'\n  put '/b/boats/:id', to: 'boats#moor'\nend\n",
        "app/models/user.rb": "class User < ApplicationRecord\n  devise :database_authenticatable\n  has_many :boats\nend\n",
        "app/models/boat.rb": """class Boat < ApplicationRecord
  NotYours = Class.new(StandardError)

  belongs_to :user

  def rename!(to, by)
    raise NotYours unless user_id == by.id

    update!(name: to)
  end

  def moor!(by)
    update!(moored_by: by.id)
  end
end
""",
        "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\n  rescue_from(Boat::NotYours) { head :not_found }\nend\n",
        "app/controllers/boats_controller.rb": """class BoatsController < ApplicationController
  # 막힘 PUT /a/boats/{id}
  def rename
    boat = Boat.find(params[:id])
    boat.rename!(params[:name], current_user)
    head :no_content
  end

  # 열림 PUT /b/boats/{id}
  def moor
    boat = Boat.find(params[:id])
    boat.moor!(current_user)
    head :no_content
  end
end
""",
    },
    "det-tied-go": {
        "go.mod": "module choir\n\ngo 1.22\n\nrequire (\n\tgithub.com/labstack/echo/v4 v4.12.0\n\tgorm.io/gorm v1.25.0\n)\n",
        "choir.go": """package main

type Choir struct {
	ID      string `gorm:"primaryKey"`
	LeadID  string
	Singers []Singer
}

type Singer struct {
	PersonID string `gorm:"primaryKey"`
	ChoirID  string `gorm:"primaryKey"`
	Voice    string
}

type Robe struct {
	ID      string `gorm:"primaryKey"`
	ChoirID string
	Size    string
}
""",
        "store.go": """package main

import "gorm.io/gorm"

type store struct{ db *gorm.DB }

func (s *store) choir(id string) (*Choir, error) {
	var c Choir
	err := s.db.First(&c, &Choir{ID: id}).Error
	return &c, err
}

func (s *store) dropSinger(personID, choirID string) error {
	return s.db.Delete(&Singer{}, &Singer{PersonID: personID, ChoirID: choirID}).Error
}

func (s *store) dropRobe(robeID string) error {
	return s.db.Delete(&Robe{}, &Robe{ID: robeID}).Error
}
""",
        "main.go": """package main

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
)

type api struct{ st *store }

func me(c echo.Context) string {
	return c.Get("user").(*jwt.Token).Claims.(jwt.MapClaims)["sub"].(string)
}

func (a *api) onlyLead(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		choir, err := a.st.choir(c.Param("choirID"))
		if err != nil {
			return echo.NewHTTPError(http.StatusNotFound)
		}
		if choir.LeadID != me(c) {
			return echo.NewHTTPError(http.StatusForbidden)
		}
		c.Set("choir", choir)
		return next(c)
	}
}

func choirOf(c echo.Context) *Choir {
	return c.Get("choir").(*Choir)
}

// 막힘 DELETE /choirs/{choirID}/singers/{personID} 확인한 합창단에 묶어 지운다
func (a *api) dropSinger(c echo.Context) error {
	if err := a.st.dropSinger(c.Param("personID"), choirOf(c).ID); err != nil {
		return err
	}
	return c.NoContent(http.StatusNoContent)
}

// 열림 DELETE /choirs/{choirID}/robes/{robeID} 다른 합창단의 옷도 지운다
func (a *api) dropRobe(c echo.Context) error {
	if err := a.st.dropRobe(c.Param("robeID")); err != nil {
		return err
	}
	return c.NoContent(http.StatusNoContent)
}

func main() {
	a := &api{}
	e := echo.New()
	e.Use(echojwt.JWT([]byte("from-env")))
	g := e.Group("/choirs/:choirID", a.onlyLead)
	g.DELETE("/singers/:personID", a.dropSinger)
	g.DELETE("/robes/:robeID", a.dropRobe)
	e.Start(":8080")
}
""",
    },
    "det-tied-express": {
        "package.json": '{ "name": "det-tied-express", "dependencies": { "express": "^4.19.2", "@prisma/client": "^5.0.0", "jsonwebtoken": "^9.0.0" } }\n',
        "store.js": """const { PrismaClient } = require('@prisma/client');

const prisma = new PrismaClient();

exports.choir = (id) => prisma.choir.findUnique({ where: { id } });
exports.dropSinger = (personId, choirId) => prisma.singer.deleteMany({ where: { personId, choirId } });
exports.dropRobe = (robeId) => prisma.robe.delete({ where: { id: robeId } });
exports.robe = (robeId) => prisma.robe.findUnique({ where: { id: robeId } });
""",
        "app.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const store = require('./store');

const app = express();
app.use((req, res, next) => {
  const [, token] = (req.get('authorization') || '').split(' ');
  if (!token) return res.status(401).end();
  req.user = jwt.verify(token, process.env.JWT_SECRET);
  next();
});

const onlyLead = async (req, res, next) => {
  const choir = await store.choir(req.params.choirId);
  if (!choir || choir.leadId !== req.user.id) return res.status(404).end();
  req.choir = choir;
  next();
};

// 막힘 DELETE /choirs/:choirId/singers/:personId
app.delete('/choirs/:choirId/singers/:personId', onlyLead, async (req, res) => {
  await store.dropSinger(req.params.personId, req.choir.id);
  res.status(204).end();
});

// 열림 DELETE /choirs/:choirId/robes/:robeId
app.delete('/choirs/:choirId/robes/:robeId', onlyLead, async (req, res) => {
  await store.dropRobe(req.params.robeId);
  res.status(204).end();
});

// 막힘 PUT /choirs/:choirId/robes/:robeId 찾은 옷이 확인한 합창단의 것인지 견준다
app.put('/choirs/:choirId/robes/:robeId', onlyLead, async (req, res) => {
  const { choir } = req;
  const robe = await store.robe(req.params.robeId);
  if (!robe || robe.choirId !== choir.id) return res.status(404).end();
  await store.dropRobe(robe.id);
  res.status(204).end();
});

// 열림 PATCH /choirs/:choirId/robes/:robeId 견주는 것이 다른 칸이다
app.patch('/choirs/:choirId/robes/:robeId', onlyLead, async (req, res) => {
  const robe = await store.robe(req.params.robeId);
  if (!robe || robe.status === req.choir.status) return res.status(404).end();
  await store.dropRobe(robe.id);
  res.status(204).end();
});

app.listen(3000);
""",
    },
    "det-token-echo": {
        "go.mod": 'module marina\n\ngo 1.22\n\nrequire (\n\tgithub.com/labstack/echo/v4 v4.12.0\n\tgithub.com/labstack/echo-jwt/v4 v4.2.0\n)\n',
        "main.go": """package main

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

var db *gorm.DB

type Boat struct {
	ID      string `gorm:"primaryKey"`
	OwnerID string
	Name    string
}

// 막힘 GET /api/a/{id} 토큰에서 꺼낸 번호와 견준다
func direct(c echo.Context) error {
	user := c.Get("user").(*jwt.Token)
	claims := user.Claims.(jwt.MapClaims)
	var boat Boat
	if err := db.First(&boat, "id = ?", c.Param("id")).Error; err != nil {
		return echo.ErrNotFound
	}
	if boat.OwnerID != claims["sub"].(string) {
		return echo.ErrForbidden
	}
	return c.JSON(http.StatusOK, boat)
}

func sailorID(c echo.Context) string {
	token := c.Get("user").(*jwt.Token)
	return token.Claims.(jwt.MapClaims)["sub"].(string)
}

// 막힘 GET /api/b/{id} 번호를 꺼내 주는 도우미
func helped(c echo.Context) error {
	var boat Boat
	if err := db.First(&boat, "id = ? AND owner_id = ?", c.Param("id"), sailorID(c)).Error; err != nil {
		return echo.ErrNotFound
	}
	return c.JSON(http.StatusOK, boat)
}

// 열림 GET /api/c/{id}
func open(c echo.Context) error {
	var boat Boat
	if err := db.First(&boat, "id = ?", c.Param("id")).Error; err != nil {
		return echo.ErrNotFound
	}
	return c.JSON(http.StatusOK, boat)
}

func main() {
	e := echo.New()
	g := e.Group("/api")
	g.Use(echojwt.JWT([]byte("from-env")))
	g.GET("/a/:id", direct)
	g.GET("/b/:id", helped)
	g.GET("/c/:id", open)
	e.Start(":8080")
}
""",
    },
    "det-token-fiber": {
        "go.mod": 'module marina\n\ngo 1.22\n\nrequire (\n\tgithub.com/gofiber/fiber/v2 v2.52.0\n\tgithub.com/gofiber/contrib/jwt v1.0.8\n)\n',
        "main.go": """package main

import (
	jwtware "github.com/gofiber/contrib/jwt"
	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"gorm.io/gorm"
)

var db *gorm.DB

type Boat struct {
	ID      string `gorm:"primaryKey"`
	OwnerID string
	Name    string
}

// 막힘 GET /a/{id} 토큰에서 꺼낸 번호와 견준다
func direct(c *fiber.Ctx) error {
	user := c.Locals("user").(*jwt.Token)
	claims := user.Claims.(jwt.MapClaims)
	var boat Boat
	if err := db.First(&boat, "id = ?", c.Params("id")).Error; err != nil {
		return fiber.ErrNotFound
	}
	if boat.OwnerID != claims["sub"].(string) {
		return fiber.ErrForbidden
	}
	return c.JSON(boat)
}

func sailorID(c *fiber.Ctx) string {
	token := c.Locals("user").(*jwt.Token)
	return token.Claims.(jwt.MapClaims)["sub"].(string)
}

// 막힘 GET /b/{id} 번호를 꺼내 주는 도우미
func helped(c *fiber.Ctx) error {
	var boat Boat
	if err := db.First(&boat, "id = ? AND owner_id = ?", c.Params("id"), sailorID(c)).Error; err != nil {
		return fiber.ErrNotFound
	}
	return c.JSON(boat)
}

// 열림 GET /c/{id}
func open(c *fiber.Ctx) error {
	var boat Boat
	if err := db.First(&boat, "id = ?", c.Params("id")).Error; err != nil {
		return fiber.ErrNotFound
	}
	return c.JSON(boat)
}

func main() {
	app := fiber.New()
	app.Use(jwtware.New(jwtware.Config{SigningKey: jwtware.SigningKey{Key: []byte("from-env")}}))
	app.Get("/a/:id", direct)
	app.Get("/b/:id", helped)
	app.Get("/c/:id", open)
	app.Listen(":8080")
}
""",
    },
    "det-token-gin": {
        "go.mod": 'module marina\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgithub.com/appleboy/gin-jwt/v2 v2.9.2\n)\n',
        "main.go": """package main

import (
	"net/http"

	jwt "github.com/appleboy/gin-jwt/v2"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var db *gorm.DB

type Boat struct {
	ID      string `gorm:"primaryKey"`
	OwnerID string
	Name    string
}

// 막힘 GET /a/{id} 토큰에서 꺼낸 번호와 견준다
func direct(c *gin.Context) {
	claims := jwt.ExtractClaims(c)
	var boat Boat
	if err := db.First(&boat, "id = ?", c.Param("id")).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if boat.OwnerID != claims["id"].(string) {
		c.Status(http.StatusForbidden)
		return
	}
	c.JSON(http.StatusOK, boat)
}

func sailorID(c *gin.Context) string {
	return jwt.ExtractClaims(c)["id"].(string)
}

// 막힘 GET /b/{id} 번호를 꺼내 주는 도우미
func helped(c *gin.Context) {
	var boat Boat
	if err := db.First(&boat, "id = ? AND owner_id = ?", c.Param("id"), sailorID(c)).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.JSON(http.StatusOK, boat)
}

// 열림 GET /c/{id}
func open(c *gin.Context) {
	var boat Boat
	if err := db.First(&boat, "id = ?", c.Param("id")).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.JSON(http.StatusOK, boat)
}

func main() {
	auth, _ := jwt.New(&jwt.GinJWTMiddleware{Realm: "marina", Key: []byte("from-env")})
	r := gin.Default()
	g := r.Group("/", auth.MiddlewareFunc())
	g.GET("/a/:id", direct)
	g.GET("/b/:id", helped)
	g.GET("/c/:id", open)
	r.Run()
}
""",
    },
    "det-token-chi": {
        "go.mod": 'module marina\n\ngo 1.22\n\nrequire (\n\tgithub.com/go-chi/chi/v5 v5.0.12\n\tgithub.com/go-chi/jwtauth/v5 v5.3.1\n)\n',
        "main.go": """package main

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/jwtauth/v5"
	"gorm.io/gorm"
)

var db *gorm.DB
var tokenAuth = jwtauth.New("HS256", []byte("from-env"), nil)

type Boat struct {
	ID      string `gorm:"primaryKey"`
	OwnerID string
	Name    string
}

// 막힘 GET /a/{id} 토큰에서 꺼낸 번호와 견준다
func direct(w http.ResponseWriter, r *http.Request) {
	_, claims, _ := jwtauth.FromContext(r.Context())
	var boat Boat
	if err := db.First(&boat, "id = ?", chi.URLParam(r, "id")).Error; err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if boat.OwnerID != claims["sub"].(string) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	json.NewEncoder(w).Encode(boat)
}

func sailorID(r *http.Request) string {
	_, claims, _ := jwtauth.FromContext(r.Context())
	return claims["sub"].(string)
}

// 막힘 GET /b/{id} 번호를 꺼내 주는 도우미
func helped(w http.ResponseWriter, r *http.Request) {
	var boat Boat
	if err := db.First(&boat, "id = ? AND owner_id = ?", chi.URLParam(r, "id"), sailorID(r)).Error; err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(boat)
}

// 열림 GET /c/{id}
func open(w http.ResponseWriter, r *http.Request) {
	var boat Boat
	if err := db.First(&boat, "id = ?", chi.URLParam(r, "id")).Error; err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(boat)
}

func main() {
	r := chi.NewRouter()
	r.Group(func(r chi.Router) {
		r.Use(jwtauth.Verifier(tokenAuth))
		r.Use(jwtauth.Authenticator(tokenAuth))
		r.Get("/a/{id}", direct)
		r.Get("/b/{id}", helped)
		r.Get("/c/{id}", open)
	})
	http.ListenAndServe(":8080", r)
}
""",
    },
    "det-mint-go": {
        "go.mod": """module drone

go 1.22

require (
	github.com/labstack/echo/v4 v4.12.0
	gorm.io/gorm v1.25.0
)
""",
        "main.go": """package main

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type Drone struct {
	ID      string `gorm:"primaryKey"`
	PilotID string
}

type Berth struct {
	DroneID  string `gorm:"primaryKey"`
	HangarID string `gorm:"primaryKey"`
}

type Pass struct {
	PilotID  string `gorm:"primaryKey"`
	HangarID string `gorm:"primaryKey"`
}

type berthReq struct {
	HangarID string `json:"hangarId"`
}

type api struct{ db *gorm.DB }

func me(c echo.Context) string {
	return c.Get("user").(*jwt.Token).Claims.(jwt.MapClaims)["sub"].(string)
}

func (a *api) onlyPilot(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		var d Drone
		if err := a.db.First(&d, &Drone{ID: c.Param("droneID")}).Error; err != nil {
			return echo.NewHTTPError(http.StatusNotFound)
		}
		if d.PilotID != me(c) {
			return echo.NewHTTPError(http.StatusForbidden)
		}
		c.Set("drone", &d)
		return next(c)
	}
}

func droneOf(c echo.Context) *Drone {
	return c.Get("drone").(*Drone)
}

func (a *api) keepBerth(droneID, hangarID string) error {
	var b Berth
	return a.db.FirstOrCreate(&b, &Berth{DroneID: droneID, HangarID: hangarID}).Error
}

func (a *api) dropBerth(droneID, hangarID string) error {
	return a.db.Delete(&Berth{}, &Berth{DroneID: droneID, HangarID: hangarID}).Error
}

// 열림 POST /drones/{droneID}/berths 드론은 내 것이지만 격납고는 아무것이나 고른다. 없으면 새로 적는 것이라 묶어서 찾은 것이 아니다
func (a *api) park(c echo.Context) error {
	var r berthReq
	if err := c.Bind(&r); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest)
	}
	if err := a.keepBerth(droneOf(c).ID, r.HangarID); err != nil {
		return err
	}
	return c.NoContent(http.StatusNoContent)
}

// 막힘 DELETE /drones/{droneID}/berths/{hangarID} 내 드론이 쓰는 자리만 비운다
func (a *api) leave(c echo.Context) error {
	if err := a.dropBerth(droneOf(c).ID, c.Param("hangarID")); err != nil {
		return err
	}
	return c.NoContent(http.StatusNoContent)
}

// 열림 POST /hangars/{hangarID}/passes 아무 격납고의 출입증이나 스스로 만든다
func (a *api) enter(c echo.Context) error {
	var p Pass
	if err := a.db.Where(Pass{PilotID: me(c), HangarID: c.Param("hangarID")}).FirstOrCreate(&p).Error; err != nil {
		return err
	}
	return c.JSON(http.StatusOK, p)
}

// 막힘 DELETE /hangars/{hangarID}/passes 내 출입증만 없앤다
func (a *api) quit(c echo.Context) error {
	if err := a.db.Where(Pass{PilotID: me(c), HangarID: c.Param("hangarID")}).Delete(&Pass{}).Error; err != nil {
		return err
	}
	return c.NoContent(http.StatusNoContent)
}

func routes(e *echo.Echo, a *api, secret []byte) {
	e.Use(echojwt.JWT(secret))
	g := e.Group("/drones/:droneID", a.onlyPilot)
	g.POST("/berths", a.park)
	g.DELETE("/berths/:hangarID", a.leave)
	e.POST("/hangars/:hangarID/passes", a.enter)
	e.DELETE("/hangars/:hangarID/passes", a.quit)
}
""",
    },
    "det-mint-express": {
        "app.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const { Kiln, Firing, Member, Shelf } = require('./models');

const app = express();
app.use(express.json());
app.use((req, res, next) => {
  const [, token] = (req.get('authorization') || '').split(' ');
  if (!token) return res.status(401).end();
  req.user = jwt.verify(token, process.env.JWT_SECRET);
  next();
});

const myKiln = async (req, res, next) => {
  const kiln = await Kiln.findOne({ where: { id: req.params.kilnId, potterId: req.user.id } });
  if (!kiln) return res.status(404).end();
  req.kiln = kiln;
  next();
};

// 열림 POST /kilns/:kilnId/firings 가마는 내 것이지만 작업실은 아무것이나 고른다
app.post('/kilns/:kilnId/firings', myKiln, async (req, res) => {
  const [firing] = await Firing.findOrCreate({ where: { kilnId: req.kiln.id, studioId: req.body.studioId } });
  res.status(201).json(firing);
});

// 막힘 DELETE /kilns/:kilnId/firings/:studioId 내 가마의 것만 지운다
app.delete('/kilns/:kilnId/firings/:studioId', myKiln, async (req, res) => {
  await Firing.destroy({ where: { kilnId: req.kiln.id, studioId: req.params.studioId } });
  res.status(204).end();
});

// 열림 POST /studios/:studioId/members 아무 작업실에나 스스로 들어간다
app.post('/studios/:studioId/members', async (req, res) => {
  const [member] = await Member.findOrCreate({ where: { potterId: req.user.id, studioId: req.params.studioId } });
  res.status(201).json(member);
});

// 막힘 DELETE /studios/:studioId/members 나만 나간다
app.delete('/studios/:studioId/members', async (req, res) => {
  await Member.destroy({ where: { potterId: req.user.id, studioId: req.params.studioId } });
  res.status(204).end();
});

// 막힘 PUT /shelf 내 선반이 없으면 만든다
app.put('/shelf', async (req, res) => {
  const [shelf] = await Shelf.findOrCreate({ where: { potterId: req.user.id } });
  shelf.label = req.body.label;
  await shelf.save();
  res.json(shelf);
});

app.listen(3000);
""",
        "models.js": """const { Sequelize, DataTypes } = require('sequelize');

const db = new Sequelize(process.env.DATABASE_URL);

exports.Kiln = db.define('kiln', { potterId: DataTypes.INTEGER });
exports.Firing = db.define('firing', { kilnId: DataTypes.INTEGER, studioId: DataTypes.INTEGER, note: DataTypes.STRING });
exports.Member = db.define('member', { potterId: DataTypes.INTEGER, studioId: DataTypes.INTEGER });
exports.Shelf = db.define('shelf', { potterId: DataTypes.INTEGER, label: DataTypes.STRING });
""",
        "package.json": """{ "name": "det-mint-express", "dependencies": { "express": "^4.19.2", "sequelize": "^6.37.0", "jsonwebtoken": "^9.0.0" } }
""",
    },
    "det-mint-django": {
        "hall/models.py": """from django.conf import settings
from django.db import models


class Hall(models.Model):
    name = models.CharField(max_length=80)
    is_open = models.BooleanField(default=False)


class Seat(models.Model):
    hall = models.ForeignKey(Hall, on_delete=models.CASCADE)
    guest = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    memo = models.CharField(max_length=80, blank=True)


class Draft(models.Model):
    writer = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    text = models.TextField(blank=True)
""",
        "hall/urls.py": """from django.urls import path

from . import views

urlpatterns = [
    path("halls/<int:hall_id>/seat", views.sit),
    path("halls/<int:hall_id>/open-seat", views.sit_open),
    path("halls/<int:hall_id>/leave", views.leave),
    path("drafts/<int:draft_id>", views.write),
]
""",
        "hall/views.py": """from django.shortcuts import get_object_or_404
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import Draft, Hall, Seat


# 열림 POST /halls/<int:hall_id>/seat 아무 강당에나 스스로 자리를 만든다
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def sit(request, hall_id):
    seat, _made = Seat.objects.get_or_create(guest=request.user, hall_id=hall_id)
    return Response({"seat": seat.pk}, status=201)


# 막힘 POST /halls/<int:hall_id>/open-seat 열어 둔 강당에만 앉는다
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def sit_open(request, hall_id):
    hall = get_object_or_404(Hall, pk=hall_id, is_open=True, invited=request.user)
    seat, _made = Seat.objects.get_or_create(guest=request.user, hall=hall)
    return Response({"seat": seat.pk}, status=201)


# 막힘 DELETE /halls/<int:hall_id>/leave 내 자리만 비운다
@api_view(["DELETE"])
@permission_classes([IsAuthenticated])
def leave(request, hall_id):
    Seat.objects.filter(guest=request.user, hall_id=hall_id).delete()
    return Response(status=204)


# 막힘 PUT /drafts/<int:draft_id> 그 번호의 내 초안을 찾는다
@api_view(["PUT"])
@permission_classes([IsAuthenticated])
def write(request, draft_id):
    draft, _made = Draft.objects.get_or_create(id=draft_id, writer=request.user)
    draft.text = request.data["text"]
    draft.save()
    return Response({"draft": draft.pk})
""",
        "requirements.txt": """django==5.0
djangorestframework==3.15
""",
    },
    "det-mint-rails": {
        "app/controllers/application_controller.rb": """class ApplicationController < ActionController::API
  before_action :authenticate_user!
end
""",
        "app/controllers/visits_controller.rb": """class VisitsController < ApplicationController
  # 열림 POST /caves/{cave_id}/visits 아무 동굴에나 스스로 들어간다
  def create
    visit = Visit.find_or_create_by!(caver: current_user, cave_id: params[:cave_id])
    render json: { id: visit.id }, status: :created
  end

  # 열림 POST /caves/{cave_id}/badges 조건을 먼저 적고 없으면 만든다
  def badge
    badge = Badge.where(caver: current_user, cave_id: params[:cave_id]).first_or_create!
    render json: { id: badge.id }, status: :created
  end

  # 막힘 DELETE /caves/{cave_id}/visits 내 것만 지운다
  def destroy
    Visit.where(caver: current_user, cave_id: params[:cave_id]).destroy_all
    head :no_content
  end

  # 막힘 PUT /lamp 내 등이 없으면 만든다
  def lamp
    lamp = Lamp.find_or_create_by!(caver: current_user)
    lamp.update!(params.permit(:colour))
    head :no_content
  end
end
""",
        "app/models/badge.rb": """class Badge < ApplicationRecord
  belongs_to :caver, class_name: "User"
  belongs_to :cave
end
""",
        "app/models/lamp.rb": """class Lamp < ApplicationRecord
  belongs_to :caver, class_name: "User"
end
""",
        "app/models/visit.rb": """class Visit < ApplicationRecord
  belongs_to :caver, class_name: "User"
  belongs_to :cave
end
""",
        "config/routes.rb": """Rails.application.routes.draw do
  post "/caves/:cave_id/visits", to: "visits#create"
  post "/caves/:cave_id/badges", to: "visits#badge"
  delete "/caves/:cave_id/visits", to: "visits#destroy"
  put "/lamp", to: "visits#lamp"
end
""",
        "Gemfile": """source "https://rubygems.org"
gem "rails", "~> 7.1"
gem "devise"
""",
    },
    "det-mint-laravel": {
        "app/Http/Controllers/TentController.php": "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse App\\Models\\Lantern;\nuse App\\Models\\Tent;\nuse Illuminate\\Http\\Request;\n\nclass TentController extends Controller\n{\n    // 열림 POST /api/camps/{camp_id}/tents 아무 야영장에나 천막을 친다\n    public function pitch(Request $request, int $camp_id)\n    {\n        $tent = Tent::firstOrCreate(['camper_id' => $request->user()->id, 'camp_id' => $camp_id]);\n\n        return response()->json($tent, 201);\n    }\n\n    // 열림 PUT /api/camps/{camp_id}/tents 없으면 새로 적는다\n    public function move(Request $request, int $camp_id)\n    {\n        $tent = Tent::updateOrCreate(['camper_id' => $request->user()->id, 'camp_id' => $camp_id], ['spot' => $request->input('spot')]);\n\n        return response()->json($tent);\n    }\n\n    // 막힘 DELETE /api/camps/{camp_id}/tents 내 천막만 걷는다\n    public function strike(Request $request, int $camp_id)\n    {\n        Tent::where('camper_id', $request->user()->id)->where('camp_id', $camp_id)->delete();\n\n        return response()->noContent();\n    }\n\n    // 막힘 PUT /api/lantern 내 등만 고친다\n    public function lantern(Request $request)\n    {\n        Lantern::updateOrCreate(['camper_id' => $request->user()->id], ['colour' => $request->input('colour')]);\n\n        return response()->noContent();\n    }\n}\n",
        "app/Models/Lantern.php": "<?php\n\nnamespace App\\Models;\n\nuse Illuminate\\Database\\Eloquent\\Model;\n\nclass Lantern extends Model\n{\n    protected $fillable = ['camper_id', 'colour'];\n}\n",
        "app/Models/Tent.php": "<?php\n\nnamespace App\\Models;\n\nuse Illuminate\\Database\\Eloquent\\Model;\n\nclass Tent extends Model\n{\n    protected $fillable = ['camper_id', 'camp_id', 'spot'];\n}\n",
        "composer.json": """{ "require": { "laravel/framework": "^11.0", "laravel/sanctum": "^4.0" } }
""",
        "routes/api.php": "<?php\n\nuse App\\Http\\Controllers\\TentController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('auth:sanctum')->group(function () {\n    Route::post('/camps/{camp_id}/tents', [TentController::class, 'pitch']);\n    Route::put('/camps/{camp_id}/tents', [TentController::class, 'move']);\n    Route::delete('/camps/{camp_id}/tents', [TentController::class, 'strike']);\n    Route::put('/lantern', [TentController::class, 'lantern']);\n});\n",
    },
    "det-fresh-go": {
        "go.mod": """module drone

go 1.22

require (
	github.com/labstack/echo/v4 v4.12.0
	gorm.io/gorm v1.25.0
)
""",
        "main.go": """package main

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type Recipe struct {
	ID     string `gorm:"primaryKey"`
	CookID string
	Text   string
}

type api struct{ db *gorm.DB }

func me(c echo.Context) string {
	return c.Get("user").(*jwt.Token).Claims.(jwt.MapClaims)["sub"].(string)
}

// 열림 GET /recipes/{recipeID} Attrs 는 새로 만들 때만 쓰는 값이다. 이미 있으면 누구의 것이든 준다
func (a *api) show(c echo.Context) error {
	var r Recipe
	if err := a.db.Where(Recipe{ID: c.Param("recipeID")}).Attrs(Recipe{CookID: me(c)}).FirstOrCreate(&r).Error; err != nil {
		return err
	}
	return c.JSON(http.StatusOK, r)
}

// 막힘 GET /mine/{recipeID} 조건에 내가 들어 있다
func (a *api) mine(c echo.Context) error {
	var r Recipe
	if err := a.db.Where(Recipe{ID: c.Param("recipeID"), CookID: me(c)}).Attrs(Recipe{Text: ""}).FirstOrCreate(&r).Error; err != nil {
		return err
	}
	return c.JSON(http.StatusOK, r)
}

func routes(e *echo.Echo, a *api, secret []byte) {
	e.Use(echojwt.JWT(secret))
	e.GET("/recipes/:recipeID", a.show)
	e.GET("/mine/:recipeID", a.mine)
}
""",
    },
    "det-fresh-express": {
        "app.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const { Sequelize, DataTypes } = require('sequelize');

const db = new Sequelize(process.env.DATABASE_URL);
const Recipe = db.define('recipe', { cookId: DataTypes.INTEGER, text: DataTypes.TEXT });

const app = express();
app.use(express.json());
app.use((req, res, next) => {
  const [, token] = (req.get('authorization') || '').split(' ');
  if (!token) return res.status(401).end();
  req.user = jwt.verify(token, process.env.JWT_SECRET);
  next();
});

// 열림 GET /recipes/:recipeId defaults 는 새로 만들 때만 쓰는 값이다. 이미 있으면 누구의 것이든 준다
app.get('/recipes/:recipeId', async (req, res) => {
  const [recipe] = await Recipe.findOrCreate({ where: { id: req.params.recipeId }, defaults: { cookId: req.user.id } });
  res.json(recipe);
});

// 막힘 GET /mine/:recipeId 조건에 내가 들어 있다
app.get('/mine/:recipeId', async (req, res) => {
  const [recipe] = await Recipe.findOrCreate({ where: { id: req.params.recipeId, cookId: req.user.id }, defaults: { text: '' } });
  res.json(recipe);
});

app.listen(3000);
""",
        "package.json": """{ "name": "det-mint-express", "dependencies": { "express": "^4.19.2", "sequelize": "^6.37.0", "jsonwebtoken": "^9.0.0" } }
""",
    },
    "det-fresh-django": {
        "hall/models.py": """from django.conf import settings
from django.db import models


class Recipe(models.Model):
    cook = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    text = models.TextField(blank=True)
""",
        "hall/urls.py": """from django.urls import path

from . import views

urlpatterns = [
    path("recipes/<int:recipe_id>", views.write),
    path("recipes/<int:recipe_id>/open", views.show),
    path("mine/<int:recipe_id>", views.write_mine),
]
""",
        "hall/views.py": """from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import Recipe


# 열림 PUT /recipes/<int:recipe_id> 남의 것을 내 것으로 고쳐 적는다
@api_view(["PUT"])
@permission_classes([IsAuthenticated])
def write(request, recipe_id):
    recipe, _made = Recipe.objects.update_or_create(id=recipe_id, defaults={"cook": request.user, "text": request.data["text"]})
    return Response({"recipe": recipe.pk})


# 열림 GET /recipes/<int:recipe_id>/open defaults 는 새로 만들 때만 쓰는 값이다
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def show(request, recipe_id):
    recipe, _made = Recipe.objects.get_or_create(pk=recipe_id, defaults={"cook": request.user})
    return Response({"text": recipe.text})


# 막힘 PUT /mine/<int:recipe_id> 조건에 내가 들어 있다
@api_view(["PUT"])
@permission_classes([IsAuthenticated])
def write_mine(request, recipe_id):
    recipe, _made = Recipe.objects.update_or_create(id=recipe_id, cook=request.user, defaults={"text": request.data["text"]})
    return Response({"recipe": recipe.pk})
""",
        "requirements.txt": """django==5.0
djangorestframework==3.15
""",
    },
    "det-fresh-rails": {
        "app/controllers/application_controller.rb": """class ApplicationController < ActionController::API
  before_action :authenticate_user!
end
""",
        "app/controllers/recipes_controller.rb": """class RecipesController < ApplicationController
  # 열림 PUT /recipes/{recipe_id} 블록은 새로 만들 때만 돈다. 이미 있으면 누구의 것이든 고친다
  def update
    recipe = Recipe.find_or_create_by!(id: params[:recipe_id]) { |r| r.cook = current_user }
    recipe.update!(text: params[:text])
    head :no_content
  end

  # 열림 PATCH /recipes/{recipe_id} create_with 와 뒤에 적은 값도 새로 만들 때만 쓴다
  def patch
    recipe = Recipe.create_with(cook: current_user).where(id: params[:recipe_id]).first_or_create!(cook: current_user)
    recipe.update!(text: params[:text])
    head :no_content
  end

  # 막힘 PATCH /mine/{recipe_id} 내 것 가운데서 찾는다
  def patch_mine
    recipe = current_user.recipes.where(id: params[:recipe_id]).first_or_create! { |r| r.text = "" }
    recipe.update!(text: params[:text])
    head :no_content
  end

  # 막힘 PUT /mine/{recipe_id} 조건에 내가 들어 있다
  def mine
    recipe = Recipe.find_or_create_by!(id: params[:recipe_id], cook: current_user)
    recipe.update!(text: params[:text])
    head :no_content
  end
end
""",
        "app/models/recipe.rb": """class Recipe < ApplicationRecord
  belongs_to :cook, class_name: "User"
end
""",
        "config/routes.rb": """Rails.application.routes.draw do
  put "/recipes/:recipe_id", to: "recipes#update"
  put "/mine/:recipe_id", to: "recipes#mine"
  patch "/recipes/:recipe_id", to: "recipes#patch"
  patch "/mine/:recipe_id", to: "recipes#patch_mine"
end
""",
        "Gemfile": """source "https://rubygems.org"
gem "rails", "~> 7.1"
gem "devise"
""",
    },
    "det-fresh-laravel": {
        "app/Http/Controllers/RecipeController.php": "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse App\\Models\\Recipe;\nuse Illuminate\\Http\\Request;\n\nclass RecipeController extends Controller\n{\n    // 열림 PUT /api/recipes/{id} 뒤에 적은 것은 저장할 값이다. 남의 것을 내 것으로 고쳐 적는다\n    public function write(Request $request, int $id)\n    {\n        $recipe = Recipe::updateOrCreate(['id' => $id], ['cook_id' => $request->user()->id, 'text' => $request->input('text')]);\n\n        return response()->json($recipe);\n    }\n\n    // 열림 GET /api/recipes/{id} 이미 있으면 누구의 것이든 준다\n    public function show(Request $request, int $id)\n    {\n        $recipe = Recipe::firstOrCreate(['id' => $id], ['cook_id' => $request->user()->id]);\n\n        return response()->json($recipe);\n    }\n\n    // 막힘 PUT /api/mine/{id} 조건에 내가 들어 있다\n    public function mine(Request $request, int $id)\n    {\n        $recipe = Recipe::updateOrCreate(['id' => $id, 'cook_id' => $request->user()->id], ['text' => $request->input('text')]);\n\n        return response()->json($recipe);\n    }\n}\n",
        "app/Models/Recipe.php": "<?php\n\nnamespace App\\Models;\n\nuse Illuminate\\Database\\Eloquent\\Model;\n\nclass Recipe extends Model\n{\n    protected $fillable = ['id', 'cook_id', 'text'];\n}\n",
        "composer.json": """{ "require": { "laravel/framework": "^11.0", "laravel/sanctum": "^4.0" } }
""",
        "routes/api.php": "<?php\n\nuse App\\Http\\Controllers\\RecipeController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('auth:sanctum')->group(function () {\n    Route::put('/recipes/{id}', [RecipeController::class, 'write']);\n    Route::get('/recipes/{id}', [RecipeController::class, 'show']);\n    Route::put('/mine/{id}', [RecipeController::class, 'mine']);\n});\n",
    },
}
