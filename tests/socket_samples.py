"""웹소켓 표본. OWN: 보낸 번호로 자료를 고를 때 연결한 사람의 것만 고르는가 (SAFE 그렇다 · IDOR 아니다)
DOOR: 연결을 맺을 때 로그인을 확인하는가 (IN 확인한다 · OUT 확인하지 않는다). 표시는 메시지를 받는 함수를 적은 줄에 있다"""

OWN = {
    'u_ws': {
        'package.json': """{"dependencies":{"ws":"8","jsonwebtoken":"9","mongoose":"8"}}
""",
        'a.js': """const { WebSocketServer } = require('ws');
const jwt = require('jsonwebtoken');
const { Order } = require('./models');
function cookieValue(header = '', name) {
  for (const part of header.split(';')) {
    const [k, v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v);
  }
  return null;
}
function attach(server) {
  const wss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (request, socket, head) => {
    let identity;
    try {
      const token = cookieValue(request.headers.cookie, 'auth_token');
      identity = jwt.verify(token, process.env.KEY);
    } catch (e) { socket.destroy(); return; }
    wss.handleUpgrade(request, socket, head, (ws) => { wss.emit('connection', ws, request, identity.user); });
  });
  wss.on('connection', (ws, _req, username) => {
    ws.on('message', async (raw) => { // SAFE a
      const m = JSON.parse(raw.toString());
      await Order.findOneAndUpdate({ _id: m.id, username }, { $set: { read: true } });
    });
  });
}
module.exports = { attach };
""",
        'b.js': """const WebSocket = require('ws');
const jwt = require('jsonwebtoken');
const { Order } = require('./models');
const wss = new WebSocket.Server({ port: 8080 });
wss.on('connection', (ws, req) => {
  let user;
  const token = new URL(req.url, 'http://localhost').searchParams.get('token');
  try { user = jwt.verify(token, process.env.KEY); } catch (e) { ws.close(); return; }
  ws.on('message', async (raw) => { // SAFE b
    const m = JSON.parse(raw);
    await Order.updateOne({ _id: m.id, owner: user.id }, { state: 'done' });
  });
});
""",
        'c.js': """const WebSocket = require('ws');
const jwt = require('jsonwebtoken');
const { Order } = require('./models');
const wss = new WebSocket.Server({ port: 8081 });
wss.on('connection', (ws, req) => {
  let user;
  try { user = jwt.verify(req.headers['sec-websocket-protocol'], process.env.KEY); } catch (e) { return ws.close(4001, 'unauthorized'); }
  ws.on('message', async (raw) => { // IDOR c
    const m = JSON.parse(raw);
    await Order.updateOne({ _id: m.id }, { state: 'done' });
  });
});
""",
        'd.js': """const WebSocket = require('ws');
const { Order } = require('./models');
const wss = new WebSocket.Server({ port: 8082 });
wss.on('connection', (ws, req) => {
  ws.userId = checkToken(req.headers.authorization);
  ws.on('message', async (raw) => { // SAFE d
    const m = JSON.parse(raw);
    await Order.updateOne({ _id: m.id, owner: ws.userId }, { state: 'done' });
  });
});
""",
    },
    'u_io': {
        'package.json': """{"dependencies":{"socket.io":"4","jsonwebtoken":"9","mongoose":"8"}}
""",
        'a.js': """const { Server } = require('socket.io');
const jwt = require('jsonwebtoken');
const { Order } = require('./models');
const io = new Server(3000);
io.use((socket, next) => {
  try {
    socket.user = jwt.verify(socket.handshake.auth.token, process.env.KEY);
    next();
  } catch (e) { next(new Error('unauthorized')); }
});
io.on('connection', (socket) => {
  socket.on('cancel', async (id) => { // SAFE a
    await Order.updateOne({ _id: id, owner: socket.user.id }, { state: 'cancel' });
  });
  socket.on('finishOrder', async (id) => { // IDOR b
    await Order.updateOne({ _id: id }, { state: 'close' });
  });
  const userId = socket.user.id;
  socket.on('paid', async ({ id }) => { // SAFE c
    await Order.updateOne({ _id: id, userId }, { state: 'paid' });
  });
  socket.on('drop', async ({ id }) => { // SAFE d
    const order = await Order.findById(id);
    if (order.userId !== userId) return;
    await order.deleteOne();
  });
});
""",
    },
    'u_py': {
        'requirements.txt': """fastapi
sqlalchemy
""",
        'app.py': """from fastapi import FastAPI, WebSocket, Depends
from sqlalchemy.orm import Session
from .auth import get_current_user
from .db import get_db
from .models import Order, User

app = FastAPI()


@app.websocket('/a')
async def a(ws: WebSocket, user: User = Depends(get_current_user), db: Session = Depends(get_db)):  # SAFE a
    await ws.accept()
    while True:
        data = await ws.receive_json()
        db.query(Order).filter(Order.id == data['id'], Order.owner_id == user.id).delete()


@app.websocket('/b')
async def b(ws: WebSocket, user: User = Depends(get_current_user), db: Session = Depends(get_db)):  # IDOR b
    await ws.accept()
    while True:
        data = await ws.receive_json()
        db.query(Order).filter(Order.id == data['id']).delete()
""",
    },
}

DOOR = {
    'w_cb': {
        'package.json': """{"dependencies":{"ws":"8","jsonwebtoken":"9"}}
""",
        'a.js': """const WebSocket = require('ws');
const jwt = require('jsonwebtoken');
const { Order } = require('./models');
const wss = new WebSocket.Server({ port: 1 });
wss.on('connection', (ws, req) => {
  const token = new URL(req.url, 'http://x').searchParams.get('token');
  jwt.verify(token, process.env.KEY, (err, user) => {
    if (err) { ws.close(1008, 'bad token'); return; }
    ws.user = user;
    ws.on('message', async (raw) => { // IN cb
      const m = JSON.parse(raw);
      await Order.create({ owner: ws.user.id, memo: m.memo });
    });
  });
});
""",
        'b.js': """const WebSocket = require('ws');
const jwt = require('jsonwebtoken');
const { Order } = require('./models');
const wss = new WebSocket.Server({
  port: 2,
  verifyClient: (info, done) => {
    try {
      info.req.user = jwt.verify(info.req.headers['x-token'], process.env.KEY);
      done(true);
    } catch (e) {
      done(false, 401, 'Unauthorized');
    }
  },
});
wss.on('connection', (ws, req) => {
  ws.on('message', async (raw) => { // IN client
    const m = JSON.parse(raw);
    await Order.create({ owner: req.user.id, memo: m.memo });
  });
});
""",
        'c.js': """const WebSocket = require('ws');
const { Order } = require('./models');
const wss = new WebSocket.Server({ port: 3 });
wss.on('connection', (ws, req) => {
  const token = new URL(req.url, 'http://x').searchParams.get('token');
  if (!token) { ws.close(); return; }
  ws.on('message', async (raw) => { // OUT there
    const m = JSON.parse(raw);
    await Order.create({ memo: m.memo });
  });
});
""",
        'd.js': """const WebSocket = require('ws');
const { Order } = require('./models');
const wss = new WebSocket.Server({ port: 4 });
wss.on('connection', (ws, req) => {
  console.log('connected', req.socket.remoteAddress);
  ws.on('message', async (raw) => { // OUT open
    const m = JSON.parse(raw);
    await Order.create({ memo: m.memo });
  });
});
""",
        'e.js': """const WebSocket = require('ws');
const jwt = require('jsonwebtoken');
const { Order } = require('./models');
const wss = new WebSocket.Server({ port: 5 });
wss.on('connection', (ws, req) => {
  let user = null;
  try { user = jwt.verify(req.headers['x-token'], process.env.KEY); } catch (e) { console.log('guest'); }
  ws.on('message', async (raw) => { // OUT guest
    const m = JSON.parse(raw);
    await Order.create({ owner: user && user.id, memo: m.memo });
  });
});
""",
        'f.ts': """import { WebSocketServer } from 'ws';
import { getSession } from './session';
import { prisma } from './db';
const wss = new WebSocketServer({ port: 6 });
wss.on('connection', async (ws, req) => {
  const session = await getSession(req);
  if (!session) {
    ws.close(4401, 'unauthorized');
    return;
  }
  ws.on('message', async (raw) => { // IN session
    const m = JSON.parse(raw.toString());
    await prisma.order.create({ data: { owner: session.userId, memo: m.memo } });
  });
});
""",
    },
    'w_fn': {
        'package.json': """{"dependencies":{"ws":"8"}}
""",
        'a.js': """const WebSocket = require('ws');
const { authenticate } = require('./auth/session');
const { Order } = require('./models');
const wss = new WebSocket.Server({ port: 1 });
wss.on('connection', async (ws, req) => {
  const user = await authenticate(req);
  if (!user) {
    ws.close(4001);
    return;
  }
  ws.on('message', async (raw) => { // IN away
    const m = JSON.parse(raw);
    await Order.create({ owner: user.id, memo: m.memo });
  });
});
""",
        'b.js': """const WebSocket = require('ws');
const { rooms } = require('./rooms');
const { Order } = require('./models');
const wss = new WebSocket.Server({ port: 2 });
wss.on('connection', (ws, req) => {
  if (rooms.size > 100) {
    ws.close(1013, 'busy');
    return;
  }
  const user = req.headers['x-name'];
  ws.on('message', async (raw) => { // OUT busy
    const m = JSON.parse(raw);
    await Order.create({ owner: user, memo: m.memo });
  });
});
""",
    },
    'w_up': {
        'package.json': """{"dependencies":{"ws":"8","jsonwebtoken":"9"}}
""",
        'ws.js': """const { WebSocketServer } = require('ws');
const { Order } = require('./models');
const wss = new WebSocketServer({ noServer: true });
wss.on('connection', (ws, req, user) => {
  ws.on('message', async (raw) => { // IN up
    const m = JSON.parse(raw);
    await Order.create({ owner: user.id, memo: m.memo });
  });
});
module.exports = wss;
""",
        'server.js': """const http = require('http');
const jwt = require('jsonwebtoken');
const app = require('./app');
const wss = require('./ws');
const server = http.createServer(app);
server.on('upgrade', (req, socket, head) => {
  const token = (req.headers.cookie || '').split('token=')[1];
  jwt.verify(token, process.env.KEY, (err, user) => {
    if (err) {
      socket.write('HTTP/1.1 401 Unauthorized\\r\\n\\r\\n');
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req, user));
  });
});
server.listen(3000);
""",
    },
    'w_uq': {
        'package.json': """{"dependencies":{"ws":"8"}}
""",
        'ws.js': """const http = require('http');
const { WebSocketServer } = require('ws');
const { Order } = require('./models');
const server = http.createServer();
const wss = new WebSocketServer({ noServer: true });
wss.on('connection', (ws, req, user) => {
  ws.on('message', async (raw) => { // OUT name
    const m = JSON.parse(raw);
    await Order.create({ owner: user, memo: m.memo });
  });
});
server.on('upgrade', (req, socket, head) => {
  const user = new URL(req.url, 'http://x').searchParams.get('user');
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req, user));
});
server.listen(3000);
""",
    },
    'w_io': {
        'package.json': """{"dependencies":{"socket.io":"4","jsonwebtoken":"9"}}
""",
        'a.js': """const { Server } = require('socket.io');
const { Order } = require('./models');
const { authenticate } = require('./auth');
const io = new Server(3000);
io.use(authenticate);
io.on('connection', (socket) => {
  socket.on('add', async (m) => { // IN use
    await Order.create({ owner: socket.user.id, memo: m.memo });
  });
});
""",
        'auth.js': """const jwt = require('jsonwebtoken');
function authenticate(socket, next) {
  const token = socket.handshake.auth.token;
  jwt.verify(token, process.env.KEY, (err, decoded) => {
    if (err) return next(new Error('Authentication error'));
    socket.user = decoded;
    next();
  });
}
module.exports = { authenticate };
""",
        'b.js': """const { Server } = require('socket.io');
const { Order } = require('./models');
const io = new Server(3001);
io.use((socket, next) => {
  console.log('connect', socket.id);
  next();
});
io.on('connection', (socket) => {
  socket.on('add', async (m) => { // OUT log
    await Order.create({ memo: m.memo });
  });
});
""",
        'c.js': """const { Server } = require('socket.io');
const jwt = require('jsonwebtoken');
const { Order } = require('./models');
const io = new Server(3002);
io.on('connection', (socket) => {
  const user = check(socket.handshake.auth.token);
  if (!user) return socket.disconnect(true);
  socket.on('add', async (m) => { // IN gone
    await Order.create({ owner: user.id, memo: m.memo });
  });
});
function check(token) {
  try {
    return jwt.verify(token, process.env.KEY);
  } catch (e) {
    return null;
  }
}
""",
        'd.js': """const { Server } = require('socket.io');
const jwt = require('jsonwebtoken');
const { Order } = require('./models');
const io = new Server(3003);
const admin = io.of('/admin');
admin.use((socket, next) => {
  try { socket.user = jwt.verify(socket.handshake.auth.token, process.env.KEY); next(); } catch (e) { next(e); }
});
admin.on('connection', (socket) => {
  socket.on('add', async (m) => { // IN space
    await Order.create({ owner: socket.user.id, memo: m.memo });
  });
});
io.on('connection', (socket) => {
  socket.on('hello', async (m) => { // OUT main
    await Order.create({ memo: m.memo });
  });
});
""",
    },
    'w_nest': {
        'package.json': """{"dependencies":{"@nestjs/core":"10","@nestjs/websockets":"10","@nestjs/jwt":"10"}}
""",
        'src/a.gateway.ts': """import { WebSocketGateway, SubscribeMessage, MessageBody, ConnectedSocket, OnGatewayConnection } from '@nestjs/websockets';
import { JwtService } from '@nestjs/jwt';
import { Socket } from 'socket.io';
import { OrderService } from './order.service';

@WebSocketGateway()
export class AGateway implements OnGatewayConnection {
  constructor(private readonly jwt: JwtService, private readonly orders: OrderService) {}

  async handleConnection(client: Socket) {
    try {
      client.data.user = this.jwt.verify(client.handshake.auth.token);
    } catch (e) {
      client.disconnect(true);
    }
  }

  @SubscribeMessage('add')
  async add(@ConnectedSocket() client: Socket, @MessageBody() dto: { memo: string }) { // IN nest
    return this.orders.create({ owner: client.data.user.id, memo: dto.memo });
  }
}
""",
        'src/b.gateway.ts': """import { WebSocketGateway, SubscribeMessage, MessageBody } from '@nestjs/websockets';
import { OrderService } from './order.service';

@WebSocketGateway({ namespace: 'b' })
export class BGateway {
  constructor(private readonly orders: OrderService) {}

  handleConnection(client: any) {
    console.log('connected', client.id);
  }

  @SubscribeMessage('add')
  async add(@MessageBody() dto: { memo: string }) { // OUT nest
    return this.orders.create({ memo: dto.memo });
  }
}
""",
        'src/order.service.ts': """import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Order } from './order.entity';

@Injectable()
export class OrderService {
  constructor(@InjectRepository(Order) private readonly repo: Repository<Order>) {}

  create(o: any) {
    return this.repo.save(o);
  }
}
""",
    },
    'w_fl': {
        'requirements.txt': """flask
flask-socketio
flask-login
""",
        'app.py': """from flask import Flask
from flask_login import current_user
from flask_socketio import SocketIO, emit
from .models import db, Order

app = Flask(__name__)
socketio = SocketIO(app)


@socketio.on('connect')
def connect():
    if not current_user.is_authenticated:
        return False
    emit('hi', {})


@socketio.on('add')
def add(data):  # IN flask
    db.session.add(Order(owner=current_user.id, memo=data['memo']))
    db.session.commit()
""",
    },
    'w_fo': {
        'requirements.txt': """flask
flask-socketio
""",
        'app.py': """from flask import Flask, request
from flask_socketio import SocketIO, emit
from .models import db, Order

app = Flask(__name__)
socketio = SocketIO(app)
clients = set()


@socketio.on('connect')
def connect():
    clients.add(request.sid)
    emit('hi', {})


@socketio.on('add')
def add(data):  # OUT flask
    db.session.add(Order(memo=data['memo']))
    db.session.commit()
""",
    },
    'w_fa': {
        'requirements.txt': """fastapi
pyjwt
""",
        'app.py': """import jwt
from fastapi import FastAPI, WebSocket
from .db import db

app = FastAPI()
KEY = 'x'


@app.websocket('/a')
async def a(ws: WebSocket, token: str):  # IN fast
    try:
        user = jwt.decode(token, KEY, algorithms=['HS256'])
    except jwt.PyJWTError:
        await ws.close(code=1008)
        return
    await ws.accept()
    while True:
        data = await ws.receive_json()
        db.orders.insert_one({'owner': user['sub'], 'memo': data['memo']})


@app.websocket('/b')
async def b(ws: WebSocket):  # OUT fast
    await ws.accept()
    while True:
        data = await ws.receive_json()
        db.orders.insert_one({'memo': data['memo']})
""",
    },
    'w_java': {
        'pom.xml': """<project></project>
""",
        'src/main/java/A.java': """import javax.websocket.*;
import javax.websocket.server.ServerEndpoint;

@ServerEndpoint("/a")
public class A {
    private final OrderDao dao = new OrderDao();
    @OnOpen
    public void open(Session session) throws Exception {
        if (session.getUserPrincipal() == null) {
            session.close();
            return;
        }
        System.out.println("open");
    }
    @OnMessage
    public void message(String text, Session session) { // IN java
        dao.insert(session.getUserPrincipal().getName(), text);
    }
}
""",
        'src/main/java/B.java': """import javax.websocket.*;
import javax.websocket.server.ServerEndpoint;

@ServerEndpoint("/b")
public class B {
    private final OrderDao dao = new OrderDao();
    @OnOpen
    public void open(Session session) {
        System.out.println("open");
    }
    @OnMessage
    public void message(String text, Session session) { // OUT java
        dao.insert("x", text);
    }
}
""",
    },
    'w_sp': {
        'build.gradle': """
""",
        'src/main/java/Conf.java': """import org.springframework.context.annotation.Configuration;
import org.springframework.web.socket.config.annotation.*;

@Configuration
@EnableWebSocket
public class Conf implements WebSocketConfigurer {
    public void registerWebSocketHandlers(WebSocketHandlerRegistry registry) {
        registry.addHandler(new OrderHandler(), "/ws").addInterceptors(new AuthShake());
    }
}
""",
        'src/main/java/AuthShake.java': """import java.util.Map;
import org.springframework.http.server.*;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.server.HandshakeInterceptor;

public class AuthShake implements HandshakeInterceptor {
    public boolean beforeHandshake(ServerHttpRequest request, ServerHttpResponse response, WebSocketHandler h, Map<String, Object> attributes) {
        if (request.getPrincipal() == null) {
            return false;
        }
        attributes.put("userId", request.getPrincipal().getName());
        return true;
    }
    public void afterHandshake(ServerHttpRequest request, ServerHttpResponse response, WebSocketHandler h, Exception e) { }
}
""",
        'src/main/java/OrderHandler.java': """import org.springframework.web.socket.*;
import org.springframework.web.socket.handler.TextWebSocketHandler;

public class OrderHandler extends TextWebSocketHandler {
    private final OrderDao dao = new OrderDao();
    @Override
    protected void handleTextMessage(WebSocketSession session, TextMessage message) { // IN spring
        dao.insert((String) session.getAttributes().get("userId"), message.getPayload());
    }
}
""",
    },
}
