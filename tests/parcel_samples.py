"""여러 값을 한 객체에 담아 넘기는 작은 앱들: 명령 객체 · 레코드 · 빌더 · 만들어 돌려주는 함수 · 메시지 버스. passby_test.py 가 읽는다.

담은 것 안에 로그인한 사람의 값이 있다고 확인한 것이 아니다. 받는 쪽이 그 칸을 조건으로 쓰는지를 본다."""

PARCELS = {
    "box-spring": {
        "build.gradle": "plugins { id 'org.springframework.boot' version '3.3.0' }\ndependencies { implementation 'org.springframework.boot:spring-boot-starter-web'\n implementation 'org.springframework.boot:spring-boot-starter-security' }\n",
        "src/main/java/tray/TrayController.java": '''package tray;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/trays")
class TrayController {
    private final TrayService trays;

    TrayController(TrayService trays) {
        this.trays = trays;
    }

    // 열림 PUT /trays/{trayId}/title
    @PutMapping("/{trayId}/title")
    void retitle(@PathVariable Long trayId, @RequestBody TitleForm form, @AuthenticationPrincipal Member member) {
        trays.retitle(new RetitleTray(trayId, form.title(), member.getId()));
    }

    // 막힘 PUT /trays/{trayId}/colour
    @PutMapping("/{trayId}/colour")
    void recolour(@PathVariable Long trayId, @RequestBody TitleForm form, @AuthenticationPrincipal Member member) {
        trays.recolour(new RetitleTray(trayId, form.title(), member.getId()));
    }

    // 막힘 DELETE /trays/{trayId}
    @DeleteMapping("/{trayId}")
    void drop(@PathVariable Long trayId, @AuthenticationPrincipal Member member) {
        trays.drop(DropTray.of(trayId, member));
    }

    // 열림 DELETE /trays/{trayId}/lid
    @DeleteMapping("/{trayId}/lid")
    void dropLid(@PathVariable Long trayId, @AuthenticationPrincipal Member member) {
        trays.dropLid(DropTray.of(trayId, member));
    }

    // 열림 POST /trays/{trayId}/pack
    @PostMapping("/{trayId}/pack")
    void pack(@PathVariable Long trayId, @AuthenticationPrincipal Member member) {
        PackTray command = PackTray.builder().trayId(trayId).packerId(member.getId()).build();
        trays.pack(command);
    }

    // 막힘 POST /trays/{trayId}/unpack
    @PostMapping("/{trayId}/unpack")
    void unpack(@PathVariable Long trayId, @AuthenticationPrincipal Member member) {
        PackTray command = PackTray.builder().trayId(trayId).packerId(member.getId()).build();
        trays.unpack(command);
    }

    // 막힘 POST /trays/{trayId}/weigh
    @PostMapping("/{trayId}/weigh")
    void weigh(@PathVariable Long trayId, @RequestBody WeighForm form, @AuthenticationPrincipal Member member) {
        trays.weigh(form.toCommand(trayId, member.getId()));
    }

    // 열림 POST /trays/{trayId}/tare
    @PostMapping("/{trayId}/tare")
    void tare(@PathVariable Long trayId, @RequestBody WeighForm form, @AuthenticationPrincipal Member member) {
        trays.tare(form.toCommand(trayId, member.getId()));
    }
}
''',
        "src/main/java/tray/Commands.java": '''package tray;

import lombok.Builder;
import lombok.Getter;

record TitleForm(String title) {}

record RetitleTray(Long trayId, String title, Long editorId) {}

record DropTray(Long trayId, Long keeperId) {
    static DropTray of(Long trayId, Member member) {
        return new DropTray(trayId, member.getId());
    }
}

record WeighTray(Long trayId, Long keeperId, int grams) {}

record WeighForm(int grams) {
    WeighTray toCommand(Long trayId, Long memberId) {
        return new WeighTray(trayId, memberId, grams);
    }
}

@Getter
@Builder
class PackTray {
    private final Long trayId;
    private final Long packerId;
}
''',
        "src/main/java/tray/TrayRepository.java": '''package tray;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

interface TrayRepository extends JpaRepository<Tray, Long> {
    Optional<Tray> findByIdAndKeeperId(Long id, Long keeperId);
}
''',
        "src/main/java/tray/Tray.java": '''package tray;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

@Entity
@Getter
@Setter
class Tray {
    @Id
    private Long id;
    private Long keeperId;
    private String title;
    private Long editedBy;
    private boolean packed;
    private int grams;
    private boolean lid;
}
''',
        "src/main/java/tray/TrayService.java": '''package tray;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional
class TrayService {
    private final TrayRepository trays;

    TrayService(TrayRepository trays) {
        this.trays = trays;
    }

    void retitle(RetitleTray command) {
        Tray tray = trays.findById(command.trayId()).orElseThrow();
        tray.setTitle(command.title());
        tray.setEditedBy(command.editorId());
    }

    void recolour(RetitleTray command) {
        Tray tray = trays.findByIdAndKeeperId(command.trayId(), command.editorId()).orElseThrow();
        tray.setTitle(command.title());
    }

    void drop(DropTray command) {
        Tray tray = trays.findByIdAndKeeperId(command.trayId(), command.keeperId()).orElseThrow();
        trays.delete(tray);
    }

    void dropLid(DropTray command) {
        Tray tray = trays.findById(command.trayId()).orElseThrow();
        tray.setLid(false);
    }

    void pack(PackTray command) {
        Tray tray = trays.findById(command.getTrayId()).orElseThrow();
        tray.setPacked(true);
        tray.setEditedBy(command.getPackerId());
    }

    void unpack(PackTray command) {
        Tray tray = trays.findById(command.getTrayId()).orElseThrow();
        if (!tray.getKeeperId().equals(command.getPackerId())) {
            throw new AccessDeniedException("not your tray");
        }
        tray.setPacked(false);
    }

    void weigh(WeighTray command) {
        Tray tray = trays.findById(command.trayId()).orElseThrow();
        if (!tray.getKeeperId().equals(command.keeperId())) {
            throw new AccessDeniedException("not your tray");
        }
        tray.setGrams(command.grams());
    }

    void tare(WeighTray command) {
        Tray tray = trays.findById(command.trayId()).orElseThrow();
        tray.setGrams(tray.getGrams() - command.grams());
    }
}
''',
    },
    "box-nest": {
        "package.json": '{"name": "box-nest", "dependencies": {"@nestjs/common": "10", "@nestjs/cqrs": "10", "typeorm": "0.3"}}\n',
        "src/jars.controller.ts": '''import { Controller, Delete, Param, Post, Req, UseGuards } from "@nestjs/common";
import { CommandBus } from "@nestjs/cqrs";
import { JwtAuthGuard } from "./jwt-auth.guard";
import { DropJarCommand, SealJarCommand } from "./jar.commands";

@Controller("jars")
@UseGuards(JwtAuthGuard)
export class JarsController {
  constructor(private readonly commands: CommandBus) {}

  // 막힘 DELETE /jars/:id
  @Delete(":id")
  drop(@Param("id") id: string, @Req() req) {
    return this.commands.execute(new DropJarCommand(id, req.user.id));
  }

  // 열림 POST /jars/:id/seal
  @Post(":id/seal")
  seal(@Param("id") id: string, @Req() req) {
    return this.commands.execute(new SealJarCommand(id, req.user.id));
  }
}
''',
        "src/jar.commands.ts": '''export class DropJarCommand {
  constructor(public readonly jarId: string, public readonly keeperId: string) {}
}

export class SealJarCommand {
  constructor(public readonly jarId: string, public readonly sealedBy: string) {}
}
''',
        "src/jar.entity.ts": '''import { Column, Entity, PrimaryColumn } from "typeorm";

@Entity()
export class Jar {
  @PrimaryColumn() id: string;
  @Column() keeperId: string;
  @Column() sealed: boolean;
  @Column() sealedBy: string;
}
''',
        "src/jar.handlers.ts": '''import { NotFoundException } from "@nestjs/common";
import { CommandHandler, ICommandHandler } from "@nestjs/cqrs";
import { InjectRepository } from "@nestjs/typeorm";
import { Repository } from "typeorm";
import { DropJarCommand, SealJarCommand } from "./jar.commands";
import { Jar } from "./jar.entity";

@CommandHandler(DropJarCommand)
export class DropJarHandler implements ICommandHandler<DropJarCommand> {
  constructor(@InjectRepository(Jar) private readonly jars: Repository<Jar>) {}

  async execute(command: DropJarCommand) {
    const { jarId, keeperId } = command;
    const jar = await this.jars.findOneBy({ id: jarId, keeperId });
    if (!jar) throw new NotFoundException();
    await this.jars.remove(jar);
  }
}

@CommandHandler(SealJarCommand)
export class SealJarHandler implements ICommandHandler<SealJarCommand> {
  constructor(@InjectRepository(Jar) private readonly jars: Repository<Jar>) {}

  async execute(command: SealJarCommand) {
    const jar = await this.jars.findOneBy({ id: command.jarId });
    if (!jar) throw new NotFoundException();
    jar.sealed = true;
    jar.sealedBy = command.sealedBy;
    await this.jars.save(jar);
  }
}
''',
        "src/jwt-auth.guard.ts": '''import { Injectable } from "@nestjs/common";
import { AuthGuard } from "@nestjs/passport";

@Injectable()
export class JwtAuthGuard extends AuthGuard("jwt") {}
''',
    },
    "box-symfony": {
        "composer.json": '{"require": {"symfony/framework-bundle": "7.*", "symfony/messenger": "7.*", "doctrine/orm": "3.*"}}\n',
        "src/Controller/NoteController.php": '''<?php

namespace App\\Controller;

use App\\Message\\DropNote;
use App\\Message\\PinNote;
use Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;
use Symfony\\Component\\HttpFoundation\\Response;
use Symfony\\Component\\Messenger\\MessageBusInterface;
use Symfony\\Component\\Routing\\Attribute\\Route;
use Symfony\\Component\\Security\\Http\\Attribute\\IsGranted;

#[IsGranted('ROLE_USER')]
class NoteController extends AbstractController
{
    public function __construct(private MessageBusInterface $bus) {}

    // 막힘 DELETE /notes/{id}
    #[Route('/notes/{id}', methods: ['DELETE'])]
    public function drop(int $id): Response
    {
        $this->bus->dispatch(new DropNote($id, $this->getUser()->getId()));
        return new Response('', 204);
    }

    // 열림 POST /notes/{id}/pin
    #[Route('/notes/{id}/pin', methods: ['POST'])]
    public function pin(int $id): Response
    {
        $this->bus->dispatch(new PinNote($id, $this->getUser()->getId()));
        return new Response('', 204);
    }
}
''',
        "src/Message/DropNote.php": '''<?php

namespace App\\Message;

final class DropNote
{
    public function __construct(public readonly int $noteId, public readonly int $writerId) {}
}
''',
        "src/Message/PinNote.php": '''<?php

namespace App\\Message;

final class PinNote
{
    public function __construct(public readonly int $noteId, public readonly int $pinnedBy) {}
}
''',
        "src/MessageHandler/DropNoteHandler.php": '''<?php

namespace App\\MessageHandler;

use App\\Message\\DropNote;
use App\\Repository\\NoteRepository;
use Doctrine\\ORM\\EntityManagerInterface;
use Symfony\\Component\\Messenger\\Attribute\\AsMessageHandler;

#[AsMessageHandler]
final class DropNoteHandler
{
    public function __construct(private NoteRepository $notes, private EntityManagerInterface $em) {}

    public function __invoke(DropNote $message): void
    {
        $note = $this->notes->findOneBy(['id' => $message->noteId, 'writer' => $message->writerId]);
        if ($note === null) {
            throw new \\DomainException('no such note');
        }
        $this->em->remove($note);
        $this->em->flush();
    }
}
''',
        "src/MessageHandler/PinNoteHandler.php": '''<?php

namespace App\\MessageHandler;

use App\\Message\\PinNote;
use App\\Repository\\NoteRepository;
use Doctrine\\ORM\\EntityManagerInterface;
use Symfony\\Component\\Messenger\\Attribute\\AsMessageHandler;

#[AsMessageHandler]
final class PinNoteHandler
{
    public function __construct(private NoteRepository $notes, private EntityManagerInterface $em) {}

    public function __invoke(PinNote $message): void
    {
        $note = $this->notes->find($message->noteId);
        $note->setPinned(true);
        $note->setPinnedBy($message->pinnedBy);
        $this->em->flush();
    }
}
''',
        "src/Repository/NoteRepository.php": '''<?php

namespace App\\Repository;

use App\\Entity\\Note;
use Doctrine\\Bundle\\DoctrineBundle\\Repository\\ServiceEntityRepository;

class NoteRepository extends ServiceEntityRepository
{
}
''',
        "src/Entity/Note.php": '''<?php

namespace App\\Entity;

use Doctrine\\ORM\\Mapping as ORM;

#[ORM\\Entity]
class Note
{
    #[ORM\\Id]
    #[ORM\\Column]
    private int $id;

    #[ORM\\ManyToOne]
    private User $writer;

    #[ORM\\Column]
    private bool $pinned = false;

    public function setPinned(bool $pinned): void { $this->pinned = $pinned; }
}
''',
    },
    "box-fastapi": {
        "requirements.txt": "fastapi==0.115\nsqlalchemy==2.0\n",
        "app/orders.py": '''from dataclasses import dataclass

from sqlalchemy import select

from .models import Spool


@dataclass
class RenameSpool:
    spool_id: int
    title: str
    maker_id: int


class SpoolService:
    def __init__(self, db):
        self.db = db

    def rename(self, order: RenameSpool):
        spool = self.db.scalar(select(Spool).where(Spool.id == order.spool_id))
        spool.title = order.title
        spool.renamed_by = order.maker_id
        self.db.commit()

    def rename_own(self, order: RenameSpool):
        spool = self.db.scalar(select(Spool).where(Spool.id == order.spool_id, Spool.maker_id == order.maker_id))
        if spool is None:
            raise LookupError("no such spool")
        spool.title = order.title
        self.db.commit()
''',
        "app/models.py": '''from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Spool(Base):
    __tablename__ = "spools"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str]
    maker_id: Mapped[int]
    renamed_by: Mapped[int]
''',
        "app/main.py": '''from fastapi import Depends, FastAPI
from pydantic import BaseModel

from .auth import current_user
from .db import get_db
from .orders import RenameSpool, SpoolService

app = FastAPI()


class Title(BaseModel):
    title: str


# 열림 PUT /spools/{spool_id}/title
@app.put("/spools/{spool_id}/title")
def rename(spool_id: int, body: Title, user=Depends(current_user), db=Depends(get_db)):
    SpoolService(db).rename(RenameSpool(spool_id=spool_id, title=body.title, maker_id=user.id))
    return {"ok": True}


# 막힘 PUT /spools/{spool_id}/own-title
@app.put("/spools/{spool_id}/own-title")
def rename_own(spool_id: int, body: Title, user=Depends(current_user), db=Depends(get_db)):
    SpoolService(db).rename_own(RenameSpool(spool_id=spool_id, title=body.title, maker_id=user.id))
    return {"ok": True}
''',
        "app/auth.py": '''from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer

from .tokens import read_token

bearer = OAuth2PasswordBearer(tokenUrl="token")


def current_user(token: str = Depends(bearer)):
    user = read_token(token)
    if user is None:
        raise HTTPException(401)
    return user
''',
    },
    "box-kotlin": {
        "build.gradle.kts": 'plugins { id("org.springframework.boot") version "3.3.0"; kotlin("jvm") version "2.0.0" }\n',
        "src/main/kotlin/lamp/LampController.kt": '''package lamp

import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.*

@RestController
@RequestMapping("/lamps")
class LampController(private val lamps: LampService) {

    // 열림 PUT /lamps/{lampId}/title
    @PutMapping("/{lampId}/title")
    fun retitle(@PathVariable lampId: Long, @RequestBody form: TitleForm, @AuthenticationPrincipal me: Member) {
        lamps.retitle(RetitleLamp(lampId = lampId, title = form.title, keeperId = me.id))
    }

    // 막힘 DELETE /lamps/{lampId}
    @DeleteMapping("/{lampId}")
    fun drop(@PathVariable lampId: Long, @AuthenticationPrincipal me: Member) {
        lamps.drop(DropLamp(lampId, me.id))
    }
}

data class TitleForm(val title: String)
data class RetitleLamp(val lampId: Long, val title: String, val keeperId: Long)
data class DropLamp(val lampId: Long, val keeperId: Long)
''',
        "src/main/kotlin/lamp/LampService.kt": '''package lamp

import org.springframework.data.jpa.repository.JpaRepository
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional

interface LampRepository : JpaRepository<Lamp, Long> {
    fun findByIdAndKeeperId(id: Long, keeperId: Long): Lamp?
}

@Service
class LampService(private val lamps: LampRepository) {

    @Transactional
    fun retitle(command: RetitleLamp) {
        val lamp = lamps.findById(command.lampId).orElseThrow()
        lamp.title = command.title
        lamp.editedBy = command.keeperId
    }

    @Transactional
    fun drop(command: DropLamp) {
        val lamp = lamps.findByIdAndKeeperId(command.lampId, command.keeperId) ?: throw NoSuchElementException()
        lamps.delete(lamp)
    }
}
''',
        "src/main/kotlin/lamp/Lamp.kt": '''package lamp

import jakarta.persistence.*

@Entity
class Lamp(
    @Id val id: Long,
    var title: String,
    val keeperId: Long,
    var editedBy: Long?,
)
''',
    },
}
