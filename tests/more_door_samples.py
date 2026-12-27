"""틀이 주소와 로그인 여부를 정하는 서비스의 표본, 두 번째 (places_test.py). jsplaces.py · moreplaces.py 가 읽는 틀.

이 시험을 위해 지어낸 것이다. 규칙과 기대를 같은 사람이 적었으므로, 틀의 실제 동작과 다르면 둘 다 틀릴 수 있다.
저장소마다 로그인이 걸린 주소와 걸리지 않은 주소를 함께 둔다.
  PUBLIC 코드에 공개라고 적혀 있다 · OPEN 저장소에 로그인 장치가 있는데 이 주소에는 걸려 있지 않다 · UNKNOWN 저장소 어디에도 로그인 장치가 없다
"""
SRC = {
    # ================================================================== JavaScript · TypeScript
    "payload": {
        "package.json": '{"dependencies":{"payload":"3.1.0","next":"15"}}',
        "src/payload.config.ts": r'''import { buildConfig } from 'payload'
import { Orders } from './collections/Orders'
import { Settings } from './globals/Settings'
export default buildConfig({
  collections: [Orders],
  globals: [Settings],
  endpoints: [
    { path: '/health', method: 'get', handler: async (req) => Response.json({ q: req.query.q }) },
  ],
})
''',
        "src/collections/Orders.ts": r'''import type { CollectionConfig } from 'payload'
import { refund } from '../endpoints/refund'
import { cancel } from '../endpoints/cancel'
export const Orders: CollectionConfig = {
  slug: 'orders',
  fields: [{ name: 'total', type: 'number' }],
  endpoints: [
    { path: '/:id/refund', method: 'post', handler: refund },
    { path: '/:id/cancel', method: 'post', handler: cancel },
  ],
}
''',
        "src/globals/Settings.ts": r'''import type { GlobalConfig } from 'payload'
export const Settings: GlobalConfig = {
  slug: 'settings',
  fields: [],
  endpoints: [{ path: '/rebuild', method: 'post', handler: async (req) => { await rebuild(); return Response.json({}) } }],
}
''',
        "src/endpoints/refund.ts": r'''import type { PayloadHandler } from 'payload'
export const refund: PayloadHandler = async (req) => {
  if (!req.user) return Response.json({ error: 'login' }, { status: 401 })
  const { amount } = await req.json()
  return Response.json(await pay.refund(req.routeParams.id, amount))
}
''',
        "src/endpoints/cancel.ts": r'''export const cancel = async (req) => {
  return Response.json(await orders.cancel(req.routeParams.id))
}
''',
    },
    "strapi": {
        "package.json": '{"dependencies":{"@strapi/strapi":"4.20.0"}}',
        "src/api/order/content-types/order/schema.json": '{"kind":"collectionType","info":{"singularName":"order","pluralName":"orders"}}',
        "src/api/order/routes/order.js": r'''const { createCoreRouter } = require('@strapi/strapi').factories;
module.exports = createCoreRouter('api::order.order', { config: { find: { auth: false }, create: {} } });
''',
        "src/api/order/routes/custom.js": r'''module.exports = {
  routes: [
    { method: 'POST', path: '/orders/:id/pay', handler: 'order.pay', config: { auth: false } },
    { method: 'GET', path: '/orders/mine', handler: 'api::order.order.mine' },
  ],
};
''',
        "src/api/order/controllers/order.js": r'''const { createCoreController } = require('@strapi/strapi').factories;
module.exports = createCoreController('api::order.order', ({ strapi }) => ({
  async find(ctx) {
    return strapi.db.query('api::order.order').findMany({ where: ctx.query });
  },
  async pay(ctx) {
    const { amount } = ctx.request.body;
    return charge(ctx.params.id, amount);
  },
  async mine(ctx) {
    return listOrders(ctx.state.user.id);
  },
}));
''',
        "src/plugins/loyalty/server/routes/admin.js": r'''module.exports = {
  type: 'admin',
  routes: [{ method: 'POST', path: '/points', handler: 'loyalty.grant', config: { policies: [] } }],
};
''',
        "src/plugins/loyalty/server/controllers/loyalty.js": r'''module.exports = ({ strapi }) => ({
  async grant(ctx) {
    return addPoints(ctx.request.body.user, ctx.request.body.points);
  },
});
''',
    },
    "molec": {
        "package.json": '{"dependencies":{"moleculer":"0.14","moleculer-web":"0.10"}}',
        "services/wallet.service.js": r'''module.exports = {
  name: "wallet",
  settings: { rest: "/wallet" },
  actions: {
    balance: { rest: "GET /:id", auth: "required", async handler(ctx) { return this.find(ctx.params.id); } },
    transfer: { rest: { method: "POST", path: "/transfer" }, handler: async function (ctx) { return move(ctx.params.from, ctx.params.to, ctx.params.amount); } },
    recount: { async handler(ctx) { return this.recount(); } },
  },
};
''',
    },
    "bunapp": {
        "package.json": '{"devDependencies":{"@types/bun":"1"}}',
        "index.ts": r'''import { charge } from "./charge";
Bun.serve({
  port: 3000,
  routes: {
    "/api/status": () => new Response("ok"),
    "/api/orders/:id": { GET: async (req) => Response.json(await find(req.params.id)), POST: charge },
  },
});
''',
        "charge.ts": r'''export async function charge(req: Request) {
  const { amount } = await req.json();
  return Response.json(await pay(amount));
}
''',
    },
    "bauth": {
        "package.json": '{"dependencies":{"better-auth":"1.2"}}',
        "src/coupon.ts": r'''import { createAuthEndpoint, sessionMiddleware } from "better-auth/api";
import type { BetterAuthPlugin } from "better-auth";
export const coupon = () => ({
  id: "coupon",
  endpoints: {
    redeem: createAuthEndpoint("/coupon/redeem", { method: "POST", use: [sessionMiddleware] }, async (ctx) => redeem(ctx.context.session.user.id, ctx.body.code)),
    check: createAuthEndpoint("/coupon/check", { method: "GET" }, async (ctx) => lookup(ctx.query.code)),
    grant: createAuthEndpoint("/coupon/grant", { method: "POST", metadata: { SERVER_ONLY: true } }, async (ctx) => grant(ctx.body.userId)),
  },
}) satisfies BetterAuthPlugin;
''',
    },
    "encore": {
        "package.json": '{"dependencies":{"encore.dev":"1.40"}}',
        "order/order.ts": r'''import { api } from "encore.dev/api";
interface PayIn { id: string; amount: number }
export const pay = api({ expose: true, auth: true, method: "POST", path: "/orders/:id/pay" }, async (p: PayIn) => charge(p.id, p.amount));
export const status = api({ expose: true, method: "GET", path: "/orders/:id" }, async (p: { id: string }) => find(p.id));
export const recount = api({ method: "POST", path: "/internal/recount" }, async () => recountAll());
''',
    },
    "convex": {
        "package.json": '{"dependencies":{"convex":"1.12"}}',
        "convex/orders.ts": r'''import { mutation, query, internalMutation } from "./_generated/server";
import { v } from "convex/values";
export const pay = mutation({
  args: { orderId: v.id("orders"), amount: v.number() },
  handler: async (ctx, args) => {
    const who = await ctx.auth.getUserIdentity();
    if (!who) throw new Error("login");
    return await ctx.db.patch(args.orderId, { paid: args.amount });
  },
});
export const list = query({ args: { owner: v.string() }, handler: async (ctx, { owner }) => ctx.db.query("orders").filter((q) => q.eq(q.field("owner"), owner)).collect() });
export const sweep = internalMutation({ args: {}, handler: async (ctx) => {} });
''',
    },
    "meteorapp": {
        "package.json": '{"dependencies":{"meteor-node-stubs":"1"}}',
        "server/methods.js": r'''import { Meteor } from 'meteor/meteor';
Meteor.methods({
  'orders.refund'(orderId, amount) {
    if (!this.userId) throw new Meteor.Error('login');
    return refund(orderId, amount);
  },
  async 'orders.gift'({ to, amount }) {
    return gift(to, amount);
  },
});
Meteor.publish('orders', function (owner) {
  return Orders.find({ owner });
});
''',
    },
    "feathersapp": {
        "package.json": '{"dependencies":{"@feathersjs/feathers":"5","@feathersjs/express":"5","@feathersjs/authentication":"5"}}',
        "src/services/payments/payments.service.js": r'''const { Payments } = require('./payments.class');
const hooks = require('./payments.hooks');
module.exports = function (app) {
  app.use('/payments', new Payments(app));
  const service = app.service('payments');
  service.hooks(hooks);
};
''',
        "src/services/payments/payments.class.js": r'''exports.Payments = class Payments {
  async find(params) { return list(params.query.owner); }
  async create(data, params) { return charge(data.amount, params.user.id); }
};
''',
        "src/services/payments/payments.hooks.js": r'''const { authenticate } = require('@feathersjs/authentication').hooks;
module.exports = { before: { all: [], create: [authenticate('jwt')] } };
''',
    },
    "astrolive": {
        "package.json": '{"dependencies":{"astro":"5"}}',
        "astro.config.mjs": "import { defineConfig } from 'astro/config'\nexport default defineConfig({ output: 'server' })\n",
        "src/pages/api/orders/[id].ts": r'''import type { APIRoute } from 'astro';
export const GET: APIRoute = async ({ params, locals }) => {
  if (!locals.user) return new Response(null, { status: 401 });
  return Response.json(await find(params.id));
};
export const POST: APIRoute = async ({ request }) => {
  const { amount } = await request.json();
  return Response.json(await charge(amount));
};
''',
        "src/actions/index.ts": r'''import { defineAction } from 'astro:actions';
import { z } from 'astro:schema';
export const server = {
  gift: defineAction({ input: z.object({ to: z.string() }), handler: async ({ to }) => gift(to) }),
  cart: { clear: defineAction({ handler: async (_input, ctx) => clear(ctx.locals.user.id) }) },
};
''',
    },
    "astrostatic": {
        "package.json": '{"dependencies":{"astro":"5"}}',
        "astro.config.mjs": "import { defineConfig } from 'astro/config'\nexport default defineConfig({})\n",
        "src/pages/feed.json.ts": "export async function GET() { return Response.json([]) }\n",
        "src/pages/api/hook.ts": "export const prerender = false\nexport async function POST({ request }) { return Response.json(await hook(await request.json())) }\n",
    },
    "medusa": {
        "package.json": '{"dependencies":{"@medusajs/framework":"2.1","@medusajs/medusa":"2.1"}}',
        "src/api/store/gift-cards/[code]/route.ts": r'''import type { MedusaRequest, MedusaResponse } from "@medusajs/framework/http";
export const GET = async (req: MedusaRequest, res: MedusaResponse) => { res.json(await lookup(req.params.code)); };
export const POST = async (req: MedusaRequest, res: MedusaResponse) => { res.json(await redeem(req.params.code, req.body.amount)); };
''',
        "src/api/admin/refunds/route.ts": "export const POST = async (req, res) => { res.json(await refund(req.body.id)); };\n",
        "src/api/store/customers/me/points/route.ts": "export async function GET(req, res) { res.json(await points(req.auth_context.actor_id)); }\n",
        "src/api/loyalty/route.ts": "export const POST = async (req, res) => { res.json(await grant(req.body.id)); };\n",
        "src/api/middlewares.ts": r'''import { defineMiddlewares, authenticate } from "@medusajs/framework/http";
export default defineMiddlewares({ routes: [{ matcher: "/loyalty*", method: ["POST"], middlewares: [authenticate("customer", ["session", "bearer"])] }] });
''',
    },
    "sailsapp": {
        "package.json": '{"dependencies":{"sails":"1.5"}}',
        "config/routes.js": r'''module.exports.routes = {
  'POST /api/v1/orders/pay': { action: 'orders/pay' },
  'GET /api/v1/me': 'UserController.me',
  'POST /api/v1/login': { action: 'entrance/login' },
};
''',
        "config/policies.js": r'''module.exports.policies = {
  '*': 'is-logged-in',
  'entrance/*': true,
};
''',
        "api/controllers/orders/pay.js": r'''module.exports = {
  friendlyName: 'Pay',
  inputs: { amount: { type: 'number', required: true } },
  fn: async function (inputs) { return charge(this.req.me.id, inputs.amount); },
};
''',
        "api/controllers/entrance/login.js": "module.exports = { inputs: { email: { type: 'string' } }, fn: async function ({ email, password }) { return login(email, password); } };\n",
        "api/controllers/UserController.js": "module.exports = { me: async function (req, res) { return res.json(await User.findOne({ id: req.session.userId })); } };\n",
        "api/policies/is-logged-in.js": "module.exports = async function (req, res, proceed) { if (req.session.userId) { return proceed(); } return res.redirect('/login'); };\n",
    },
    "rctl": {
        "package.json": '{"dependencies":{"routing-controllers":"0.10","class-validator":"0.14"}}',
        "src/OrderController.ts": r'''import { JsonController, Get, Post, Param, Body, Authorized, QueryParam } from 'routing-controllers';
@JsonController('/orders')
export class OrderController {
  @Get('/:id')
  one(@Param('id') id: number, @QueryParam('full') full: boolean) { return find(id, full); }

  @Authorized()
  @Post('/:id/pay')
  pay(@Param('id') id: number, @Body() body: PayIn) { return charge(id, body.amount); }
}
''',
    },
    "orpcapp": {
        "package.json": '{"dependencies":{"@orpc/server":"1.2"}}',
        "src/base.ts": r'''import { os, ORPCError } from '@orpc/server';
export const requireAuth = os.$context<Ctx>().middleware(async ({ context, next }) => {
  if (!context.user) throw new ORPCError('UNAUTHORIZED');
  return next({ context: { user: context.user } });
});
''',
        "src/router.ts": r'''import { os } from '@orpc/server';
import { z } from 'zod';
import { requireAuth } from './base';
export const pay = os.use(requireAuth).route({ method: 'POST', path: '/orders/{id}/pay' }).input(z.object({ id: z.string(), amount: z.number() })).handler(async ({ input, context }) => charge(input.id, input.amount));
export const lookup = os.route({ method: 'GET', path: '/gift-cards/{code}' }).input(z.object({ code: z.string() })).handler(async ({ input }) => find(input.code));
''',
    },
    "tsrest": {
        "package.json": '{"dependencies":{"@ts-rest/core":"3","@ts-rest/express":"3","express":"4"}}',
        "src/contract.ts": r'''import { initContract } from '@ts-rest/core';
const c = initContract();
export const contract = c.router({
  pay: { method: 'POST', path: '/orders/:id/pay', body: null, responses: {} },
  getOne: { method: 'GET', path: '/orders/:id', responses: {} },
});
''',
        "src/auth.ts": "import jwt from 'jsonwebtoken';\nexport const authenticateToken = (req, res, next) => {\n  try { req.user = jwt.verify((req.headers.authorization || '').slice(7), process.env.JWT_SECRET); } catch (e) { return res.status(401).end(); }\n  next();\n};\n",
        "src/server.ts": r'''import { initServer, createExpressEndpoints } from '@ts-rest/express';
import { contract } from './contract';
import { authenticateToken } from './auth';
const s = initServer();
const router = s.router(contract, {
  pay: { middleware: [authenticateToken], handler: async ({ params: { id }, body }) => ({ status: 200, body: await charge(id, body.amount) }) },
  getOne: async ({ params }) => ({ status: 200, body: await find(params.id) }),
});
createExpressEndpoints(contract, router, app);
''',
    },
    "honoapi": {
        "package.json": '{"dependencies":{"hono":"4","@hono/zod-openapi":"0.18"}}',
        "src/index.ts": r'''import { OpenAPIHono, createRoute, z } from '@hono/zod-openapi';
import { requireAuth } from './auth';
const app = new OpenAPIHono();
const payRoute = createRoute({ method: 'post', path: '/orders/{id}/pay', middleware: [requireAuth] as const, request: {}, responses: {} });
app.openapi(payRoute, async (c) => c.json(await charge(c.req.param('id'), (await c.req.json()).amount)));
app.openapi(createRoute({ method: 'get', path: '/orders/{id}', responses: {} }), (c) => c.json(find(c.req.param('id'))));
export default app;
''',
        "src/auth.ts": "import { verify } from 'hono/jwt';\nexport const requireAuth = async (c, next) => {\n  try { c.set('user', await verify((c.req.header('authorization') || '').slice(7), c.env.JWT_SECRET)); } catch (e) { return c.json({}, 401); }\n  await next();\n};\n",
    },
    "polkaapp": {
        "package.json": '{"dependencies":{"polka":"0.5"}}',
        "server.js": r'''const polka = require('polka');
const requireLogin = (req, res, next) => { if (!req.headers.cookie) { res.statusCode = 401; return res.end(); } next(); };
polka()
  .get('/orders/:id', (req, res) => res.end(find(req.params.id)))
  .post('/orders/:id/pay', requireLogin, (req, res) => res.end(charge(req.params.id, req.body.amount)))
  .listen(3000);
''',
    },
    "routetable": {
        "package.json": '{"dependencies":{"mylib":"1"}}',
        "src/routes.ts": r'''import { pay } from './pay';
export const routes = [
  { method: 'POST', path: '/orders/:id/pay', handler: pay },
  { method: 'GET', path: '/orders', handler: (req, res) => res.json(find(req.query.owner)) },
];
''',
        "src/pay.ts": "export async function pay(req, res) { res.json(await charge(req.params.id, req.body.amount)); }\n",
    },
    # ================================================================== Python
    "frappeapp": {
        "requirements.txt": "frappe\n",
        "shop/api.py": r'''import frappe

@frappe.whitelist(allow_guest=True, methods=["POST"])
def redeem(code, amount):
    return do_redeem(code, amount)

@frappe.whitelist()
def orders(owner):
    return frappe.get_all("Order", filters={"owner": owner})
''',
        "shop/shop/doctype/order/order.py": r'''import frappe
from frappe.model.document import Document

class Order(Document):
    @frappe.whitelist()
    def refund(self, amount):
        return pay_back(self.name, amount)

    def validate(self):
        pass
''',
    },
    "odooapp": {
        "__manifest__.py": "{'name': 'pay', 'depends': ['web']}\n",
        "controllers/main.py": r'''from odoo import http
from odoo.http import request

class Pay(http.Controller):
    @http.route('/pay/notify', type='http', auth='public', methods=['POST'], csrf=False)
    def notify(self, **post):
        return request.env['pay.order'].sudo().browse(int(post['id'])).mark_paid()

    @http.route(['/my/orders', '/my/orders/page/<int:page>'], type='http', auth='user', website=True)
    def orders(self, page=1, **kw):
        return request.render('pay.orders', {})
''',
    },
    "fabapp": {
        "requirements.txt": "flask-appbuilder\n",
        "app/views.py": r'''from flask import request
from flask_appbuilder import BaseView, expose, has_access
from flask_appbuilder.api import BaseApi, protect

class ReportView(BaseView):
    route_base = "/reports"

    @expose("/run/<int:rid>", methods=["POST"])
    @has_access
    def run(self, rid):
        return run_it(rid, request.form["q"])

    @expose("/public/<token>")
    def public(self, token):
        return show(token)

class OrderApi(BaseApi):
    resource_name = "order"

    @expose("/refund", methods=["POST"])
    @protect()
    def refund(self):
        return pay_back(request.json["id"])
''',
    },
    "fadmin": {
        "requirements.txt": "flask-admin\n",
        "app/admin.py": r'''from flask import request
from flask_admin import BaseView, expose
from flask_login import current_user

class Refunds(BaseView):
    def is_accessible(self):
        return current_user.is_authenticated and current_user.is_admin

    @expose("/", methods=["GET", "POST"])
    def index(self):
        return pay_back(request.form["id"])

class Exports(BaseView):
    @expose("/dump")
    def dump(self):
        return dump(request.args["table"])
''',
    },
    "hassapp": {
        "manifest.json": '{"domain":"pay"}',
        "custom_components/pay/views.py": r'''from homeassistant.components.http import HomeAssistantView

class HookView(HomeAssistantView):
    url = "/api/pay/hook/{hook_id}"
    name = "api:pay:hook"
    requires_auth = False

    async def post(self, request, hook_id):
        return await run(hook_id, await request.json())

class StateView(HomeAssistantView):
    url = "/api/pay/state"
    name = "api:pay:state"

    async def get(self, request):
        return self.json(state(request.query["id"]))
''',
    },
    "jupext": {
        "requirements.txt": "jupyter_server\n",
        "ext/handlers.py": r'''from jupyter_server.base.handlers import APIHandler
from jupyter_server.utils import url_path_join
import tornado

class RunHandler(APIHandler):
    @tornado.web.authenticated
    def post(self):
        run(self.get_json_body()["cmd"])

class PingHandler(APIHandler):
    def get(self):
        self.finish(self.get_argument("q"))

def setup_handlers(web_app):
    base = web_app.settings["base_url"]
    web_app.add_handlers(".*$", [
        (url_path_join(base, "ext", "run"), RunHandler),
        (url_path_join(base, "ext", "ping"), PingHandler),
    ])
''',
    },
    "dashapp": {
        "requirements.txt": "dash\n",
        "app.py": r'''from dash import Dash, Input, Output, State, callback
app = Dash(__name__)

@app.callback(Output("out", "children"), Input("go", "n_clicks"), State("cmd", "value"))
def run(n, cmd):
    return run_it(cmd)

@callback(Output("list", "children"), Input("q", "value"))
def search(q):
    return find(q)
''',
    },
    "web2pyapp": {
        "applications/shop/controllers/default.py": r'''def index():
    return dict(form=SQLFORM(db.orders))

@auth.requires_login()
def refund():
    return dict(r=pay_back(request.vars.id))

def lookup():
    return dict(r=find(request.args(0)))

def _helper():
    return 1
''',
    },
    "webpyapp": {
        "app.py": r'''import web
urls = (
    '/orders/(\d+)/pay', 'Pay',
    '/orders', 'Orders',
)

class Pay:
    def POST(self, oid):
        i = web.input()
        return charge(oid, i.amount)

class Orders:
    def GET(self):
        return find(web.input(owner='').owner)

app = web.application(urls, globals())
''',
    },
    "restx": {
        "requirements.txt": "flask-restx\nflask-jwt-extended\n",
        "api/orders.py": r'''from flask_restx import Namespace, Resource
from flask_jwt_extended import jwt_required
ns = Namespace("orders", description="orders")

@ns.route("/<int:oid>")
@ns.param("oid", "order")
class One(Resource):
    def get(self, oid):
        return find(oid)

@ns.route("/<int:oid>/pay", "/pay/<int:oid>")
class Pay(Resource):
    @jwt_required()
    def post(self, oid):
        return charge(oid, ns.payload["amount"])
''',
        "app.py": r'''from flask import Flask
from flask_restx import Api
from api.orders import ns as orders_ns
app = Flask(__name__)
api = Api(app)
api.add_namespace(orders_ns)
''',
    },
    "smorest": {
        "requirements.txt": "flask-smorest\n",
        "app.py": r'''from flask import Flask
from flask.views import MethodView
from flask_login import login_required
from flask_smorest import Api, Blueprint
blp = Blueprint("orders", __name__, url_prefix="/orders")

@blp.route("/<int:oid>")
class One(MethodView):
    def get(self, oid):
        return find(oid)

    @login_required
    @blp.arguments(PaySchema)
    def post(self, data, oid):
        return charge(oid, data["amount"])

app = Flask(__name__)
Api(app).register_blueprint(blp)
''',
    },
    "nicegui": {
        "requirements.txt": "nicegui\n",
        "main.py": r'''from nicegui import app, ui

@ui.page('/orders/{oid}')
def order(oid: str, q: str = ''):
    ui.html(q)
''',
    },
    # ================================================================== PHP
    "rhymix": {
        "modules/pay/conf/module.xml": r'''<?xml version="1.0" encoding="utf-8"?>
<module>
  <grants>
    <grant name="view" default="guest"><title xml:lang="ko">보기</title></grant>
  </grants>
  <actions>
    <action name="procPayCreate" type="controller" permission="member" />
    <action name="procPayNotify" type="controller" permission="guest" check_csrf="false" />
    <action name="dispPayList" type="view" standalone="true" />
    <action name="procPayAdminRefund" type="controller" ruleset="refund" />
  </actions>
</module>
''',
        "modules/pay/pay.class.php": "<?php\nclass pay extends ModuleObject\n{\n}\n",
        "modules/pay/pay.controller.php": r'''<?php
class payController extends pay
{
    function procPayCreate()
    {
        $obj = Context::getRequestVars();
        $logged_info = Context::get('logged_info');
        return charge($logged_info->member_srl, $obj->amount);
    }

    function procPayNotify()
    {
        return executeQuery('pay.updateDone', Context::get('order_srl'));
    }
}
''',
        "modules/pay/pay.view.php": r'''<?php
class payView extends pay
{
    function dispPayList()
    {
        Context::set('list', find(Context::get('owner')));
    }
}
''',
        "modules/pay/pay.admin.controller.php": r'''<?php
class payAdminController extends pay
{
    function procPayAdminRefund()
    {
        return refund(Context::get('order_srl'));
    }
}
''',
    },
    "mwiki": {
        "extension.json": r'''{"name":"Pay","APIModules":{"payrefund":{"class":"MediaWiki\\Extension\\Pay\\ApiRefund"}},"SpecialPages":{"PayList":"MediaWiki\\Extension\\Pay\\SpecialPayList"},
"RestRoutes":[{"path":"/pay/{id}","method":"POST","class":"MediaWiki\\Extension\\Pay\\PayHandler"}],"manifest_version":2}''',
        "includes/ApiRefund.php": r'''<?php
namespace MediaWiki\Extension\Pay;
class ApiRefund extends \ApiBase {
    public function execute() {
        $this->checkUserRightsAny( 'payrefund' );
        $p = $this->extractRequestParams();
        refund( $p['id'] );
    }
}
''',
        "includes/SpecialPayList.php": r'''<?php
namespace MediaWiki\Extension\Pay;
class SpecialPayList extends \SpecialPage {
    public function execute( $par ) {
        $this->getOutput()->addHTML( $this->getRequest()->getVal( 'q' ) );
    }
}
''',
        "includes/PayHandler.php": r'''<?php
namespace MediaWiki\Extension\Pay;
class PayHandler extends \MediaWiki\Rest\SimpleHandler {
    public function run( $id ) { return charge( $id ); }
}
''',
    },
    "moodle": {
        "version.php": "<?php\ndefined('MOODLE_INTERNAL') || die();\n$plugin->component = 'local_pay';\n",
        "db/services.php": r'''<?php
defined('MOODLE_INTERNAL') || die();
$functions = [
    'local_pay_lookup' => [
        'classname' => 'local_pay\external\lookup',
        'description' => 'gift card',
        'type' => 'read',
        'ajax' => true,
        'loginrequired' => false,
    ],
    'local_pay_refund' => ['classname' => 'local_pay_external', 'methodname' => 'refund', 'classpath' => 'local/pay/externallib.php', 'type' => 'write', 'capabilities' => 'local/pay:refund'],
];
''',
        "classes/external/lookup.php": "<?php\nnamespace local_pay\\external;\nclass lookup extends \\core_external\\external_api {\n    public static function execute($code) { return find($code); }\n}\n",
        "externallib.php": "<?php\nclass local_pay_external extends external_api {\n    public static function refund($id, $amount) { return pay_back($id, $amount); }\n}\n",
    },
    "nette": {
        "composer.json": '{"require":{"nette/application":"^3"}}',
        "app/UI/Order/OrderPresenter.php": r'''<?php
namespace App\UI\Order;
final class OrderPresenter extends \Nette\Application\UI\Presenter
{
    protected function startup(): void
    {
        parent::startup();
        if (!$this->getUser()->isLoggedIn()) {
            $this->redirect('Sign:in');
        }
    }
    public function actionPay(int $id, string $amount): void { charge($id, $amount); }
    public function handleGift(string $to): void { gift($to); }
}
''',
        "app/UI/Home/HomePresenter.php": r'''<?php
namespace App\UI\Home;
final class HomePresenter extends \Nette\Application\UI\Presenter
{
    public function renderDefault(string $q = ''): void { $this->template->rows = find($q); }
}
''',
    },
    "typo3": {
        "composer.json": '{"require":{"typo3/cms-core":"^12"}}',
        "ext_localconf.php": r'''<?php
$GLOBALS['TYPO3_CONF_VARS']['FE']['eID_include']['shop_pay'] = \V\Shop\Eid\Pay::class . '::run';
''',
        "Classes/Eid/Pay.php": "<?php\nnamespace V\\Shop\\Eid;\nuse TYPO3\\CMS\\Core\\Utility\\GeneralUtility;\nclass Pay {\n    public function run() { return charge(GeneralUtility::_GP('id')); }\n}\n",
        "Classes/Controller/OrderController.php": r'''<?php
namespace V\Shop\Controller;
use TYPO3\CMS\Extbase\Mvc\Controller\ActionController;
class OrderController extends ActionController
{
    public function payAction(int $id, string $amount) { charge($id, $amount); return $this->htmlResponse(); }
}
''',
    },
    "october": {
        "composer.json": '{"require":{"october/rain":"^3"}}',
        "plugins/acme/shop/components/Cart.php": r'''<?php namespace Acme\Shop\Components;
use Cms\Classes\ComponentBase;
class Cart extends ComponentBase
{
    public function componentDetails() { return []; }
    public function onPay() { return charge(post('id'), post('amount')); }
}
''',
        "plugins/acme/shop/controllers/Orders.php": r'''<?php namespace Acme\Shop\Controllers;
use Backend\Classes\Controller;
class Orders extends Controller
{
    protected $publicActions = ['hook'];
    public function refund($id) { return pay_back($id); }
    public function hook() { return notify(post('id')); }
}
''',
    },
    "hyperf": {
        "composer.json": '{"require":{"hyperf/http-server":"^3"}}',
        "app/Controller/OrderController.php": r'''<?php
namespace App\Controller;
use App\Middleware\AuthMiddleware;
use Hyperf\HttpServer\Annotation\Controller;
use Hyperf\HttpServer\Annotation\GetMapping;
use Hyperf\HttpServer\Annotation\Middleware;
use Hyperf\HttpServer\Annotation\PostMapping;
#[Controller(prefix: '/orders')]
class OrderController
{
    #[PostMapping(path: '{id}/pay')]
    #[Middleware(AuthMiddleware::class)]
    public function pay(int $id, \Hyperf\HttpServer\Contract\RequestInterface $request) { return charge($id, $request->input('amount')); }

    #[GetMapping(path: 'lookup')]
    public function lookup(\Hyperf\HttpServer\Contract\RequestInterface $request) { return find($request->input('code')); }
}
''',
        "app/Middleware/AuthMiddleware.php": r'''<?php
namespace App\Middleware;
class AuthMiddleware implements \Psr\Http\Server\MiddlewareInterface
{
    public function process($request, $handler): \Psr\Http\Message\ResponseInterface
    {
        $user = \Firebase\JWT\JWT::decode(substr($request->getHeaderLine('Authorization'), 7), new \Firebase\JWT\Key(env('JWT_SECRET'), 'HS256'));
        return $handler->handle($request->withAttribute('user', $user));
    }
}
''',
    },
    "apiplat": {
        "composer.json": '{"require":{"api-platform/core":"^3","symfony/framework-bundle":"^6"}}',
        "src/Entity/Order.php": r'''<?php
namespace App\Entity;
use ApiPlatform\Metadata\ApiResource;
use ApiPlatform\Metadata\Get;
use ApiPlatform\Metadata\Post;
#[ApiResource(operations: [
    new Post(uriTemplate: '/orders/{id}/pay', processor: \App\State\PayProcessor::class, security: "is_granted('ROLE_USER')"),
    new Get(uriTemplate: '/orders/{id}/receipt', provider: \App\State\ReceiptProvider::class),
])]
class Order { public ?int $id = null; }
''',
        "src/State/PayProcessor.php": "<?php\nnamespace App\\State;\nclass PayProcessor implements \\ApiPlatform\\State\\ProcessorInterface {\n    public function process(mixed $data, $operation, array $uriVariables = [], array $context = []) { return charge($uriVariables['id'], $data->amount); }\n}\n",
        "src/State/ReceiptProvider.php": "<?php\nnamespace App\\State;\nclass ReceiptProvider implements \\ApiPlatform\\State\\ProviderInterface {\n    public function provide($operation, array $uriVariables = [], array $context = []) { return receipt($uriVariables['id']); }\n}\n",
    },
    "fatfree": {
        "composer.json": '{"require":{"bcosca/fatfree-core":"*"}}',
        "public/index.php": r'''<?php
$f3 = \Base::instance();
$f3->route('POST /orders/@id/pay', 'Order->pay');
$f3->route('GET|HEAD /orders', function ($f3) { echo find($f3->get('GET.owner')); });
$f3->run();
''',
        "app/Order.php": "<?php\nclass Order {\n    public function pay($f3, $params) { return charge($params['id'], $f3->get('POST.amount')); }\n}\n",
    },
    "flight": {
        "composer.json": '{"require":{"flightphp/core":"^3"}}',
        "public/index.php": r'''<?php
Flight::route('POST /orders/@id/pay', ['Order', 'pay']);
Flight::route('GET /orders', function () { echo find(Flight::request()->query['owner']); });
Flight::start();
''',
        "app/Order.php": "<?php\nclass Order {\n    public static function pay($id) { return charge($id, Flight::request()->data->amount); }\n}\n",
    },
    "fastroute": {
        "composer.json": '{"require":{"nikic/fast-route":"^1"}}',
        "src/routes.php": r'''<?php
return function (FastRoute\RouteCollector $r) {
    $r->addRoute('POST', '/orders/{id:\d+}/pay', 'Order@pay');
    $r->addRoute(['GET', 'HEAD'], '/orders', [Order::class, 'index']);
};
''',
        "src/Order.php": "<?php\nclass Order {\n    public function pay($vars) { return charge($vars['id'], $_POST['amount']); }\n    public function index($vars) { return find($_GET['owner']); }\n}\n",
    },
    "yiitwo": {
        "composer.json": '{"require":{"yiisoft/yii2":"~2.0"}}',
        "controllers/OrderController.php": r'''<?php
namespace app\controllers;
use yii\web\Controller;
use yii\filters\AccessControl;
class OrderController extends Controller
{
    public function behaviors()
    {
        return ['access' => ['class' => AccessControl::class, 'only' => ['pay-now'], 'rules' => [['allow' => true, 'roles' => ['@']]]]];
    }
    public function actionPayNow($id) { return charge($id, \Yii::$app->request->post('amount')); }
    public function actionLookUp($code) { return find($code); }
}
''',
    },
    # ================================================================== Java · Kotlin
    "jaxws": {
        "pom.xml": "<project><dependencies><dependency><groupId>org.apache.cxf</groupId><artifactId>cxf-rt-frontend-jaxws</artifactId></dependency></dependencies></project>",
        "src/main/java/a/PayPort.java": "package a;\nimport javax.jws.*;\n@WebService\npublic interface PayPort {\n  @WebMethod String refund(@WebParam(name = \"id\") String id);\n}\n",
        "src/main/java/a/PayPortImpl.java": "package a;\npublic class PayPortImpl implements PayPort {\n  public String refund(String id) { return payBack(id); }\n  private String log(String s) { return s; }\n}\n",
        "src/main/java/a/OrderWs.java": "package a;\nimport javax.jws.*;\n@WebService(serviceName = \"OrderService\")\npublic class OrderWs {\n  @WebMethod public String pay(@WebParam(name = \"id\") String id, @WebParam(name = \"amount\") int amount) { return charge(id, amount); }\n  @WebMethod(exclude = true) public void setDao(Dao d) { this.dao = d; }\n}\n",
    },
    "springws": {
        "pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web-services</artifactId></dependency></dependencies></project>",
        "src/main/java/a/PayEndpoint.java": "package a;\nimport org.springframework.ws.server.endpoint.annotation.*;\n@Endpoint\npublic class PayEndpoint {\n  @PayloadRoot(namespace = \"http://a/pay\", localPart = \"payRequest\")\n  @ResponsePayload\n  public PayResponse pay(@RequestPayload PayRequest request) { return charge(request.getId()); }\n}\n",
    },
    "actuator": {
        "pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-actuator</artifactId></dependency></dependencies></project>",
        "src/main/java/a/JobsEndpoint.java": "package a;\nimport org.springframework.boot.actuate.endpoint.annotation.*;\nimport org.springframework.stereotype.Component;\n@Component\n@Endpoint(id = \"jobs\")\npublic class JobsEndpoint {\n  @ReadOperation\n  public Object all() { return jobs(); }\n  @WriteOperation\n  public Object run(@Selector String name, String args) { return start(name, args); }\n  public void refresh() { }\n}\n",
    },
    "datarest": {
        "pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-rest</artifactId></dependency></dependencies></project>",
        "src/main/java/a/OrderRepository.java": "package a;\nimport org.springframework.data.jpa.repository.*;\nimport org.springframework.data.repository.query.Param;\nimport org.springframework.data.rest.core.annotation.*;\n@RepositoryRestResource(path = \"orders\")\npublic interface OrderRepository extends JpaRepository<Order, Long> {\n  java.util.List<Order> findByOwner(@Param(\"owner\") String owner);\n  @RestResource(exported = false)\n  java.util.List<Order> findByCard(@Param(\"card\") String card);\n}\n",
    },
    "dwrapp": {
        "src/main/webapp/WEB-INF/dwr.xml": "<!DOCTYPE dwr PUBLIC \"-//GetAhead Limited//DTD Direct Web Remoting 3.0//EN\" \"http://getahead.org/dwr/dwr30.dtd\">\n<dwr>\n  <allow>\n    <create creator=\"new\" javascript=\"PayDwr\">\n      <param name=\"class\" value=\"a.PayDwr\"/>\n      <exclude method=\"reset\"/>\n    </create>\n  </allow>\n</dwr>\n",
        "src/main/java/a/PayDwr.java": "package a;\npublic class PayDwr {\n  public String pay(String id, int amount) { return charge(id, amount); }\n  public void reset() { clear(); }\n}\n",
        "src/main/java/a/PointRemote.java": "package a;\nimport org.directwebremoting.annotations.*;\n@RemoteProxy(name = \"PointService\")\npublic class PointRemote {\n  @RemoteMethod\n  public int use(String user, int point) { return use2(user, point); }\n  public int use2(String user, int point) { return 0; }\n}\n",
    },
    "gwtapp": {
        "src/main/java/a/client/PayService.java": "package a.client;\nimport com.google.gwt.user.client.rpc.*;\n@RemoteServiceRelativePath(\"pay\")\npublic interface PayService extends RemoteService {\n  String pay(String id, int amount);\n}\n",
        "src/main/java/a/server/PayServiceImpl.java": "package a.server;\nimport com.google.gwt.user.server.rpc.RemoteServiceServlet;\nimport a.client.PayService;\npublic class PayServiceImpl extends RemoteServiceServlet implements PayService {\n  public String pay(String id, int amount) { return charge(id, amount); }\n  public String helper(String s) { return s; }\n}\n",
    },
    "jenkins": {
        "pom.xml": "<project><parent><groupId>org.jenkins-ci.plugins</groupId><artifactId>plugin</artifactId></parent></project>",
        "src/main/java/a/HookAction.java": "package a;\nimport hudson.model.UnprotectedRootAction;\nimport org.kohsuke.stapler.*;\npublic class HookAction implements UnprotectedRootAction {\n  public String getUrlName() { return \"pay-hook\"; }\n  public HttpResponse doNotify(StaplerRequest req) { return run(req.getParameter(\"job\")); }\n}\n",
        "src/main/java/a/PayBuilder.java": "package a;\nimport hudson.tasks.*;\nimport hudson.util.FormValidation;\nimport jenkins.model.Jenkins;\nimport org.kohsuke.stapler.*;\nimport org.kohsuke.stapler.verb.POST;\npublic class PayBuilder extends Builder {\n  public static class DescriptorImpl extends BuildStepDescriptor<Builder> {\n    @POST\n    public FormValidation doTestConnection(@QueryParameter String url) { Jenkins.get().checkPermission(Jenkins.ADMINISTER); return call(url); }\n    public FormValidation doCheckUrl(@QueryParameter String url) { return call(url); }\n    public void doSomethingInternal(String a) { }\n  }\n}\n",
    },
    "jsfapp": {
        "src/main/webapp/pay.xhtml": "<html xmlns:h=\"http://xmlns.jcp.org/jsf/html\"><h:form><h:inputText value=\"#{payBean.id}\"/><h:commandButton action=\"#{payBean.pay}\"/></h:form></html>\n",
        "src/main/java/a/PayBean.java": "package a;\nimport jakarta.inject.Named;\nimport jakarta.enterprise.context.RequestScoped;\n@Named\n@RequestScoped\npublic class PayBean {\n  private String id;\n  public String getId() { return id; }\n  public void setId(String v) { this.id = v; }\n  public String pay() { return charge(id); }\n}\n",
    },
    "hilla": {
        "src/main/java/a/PayEndpoint.java": "package a;\nimport com.vaadin.hilla.Endpoint;\nimport com.vaadin.flow.server.auth.AnonymousAllowed;\nimport jakarta.annotation.security.PermitAll;\n@Endpoint\npublic class PayEndpoint {\n  @AnonymousAllowed\n  public String lookup(String code) { return find(code); }\n  @PermitAll\n  public String pay(String id, int amount) { return charge(id, amount); }\n}\n",
    },
    "kickstart": {
        "src/main/java/a/PayMutation.java": "package a;\nimport graphql.kickstart.tools.*;\nimport graphql.schema.DataFetchingEnvironment;\nimport org.springframework.stereotype.Component;\n@Component\npublic class PayMutation implements GraphQLMutationResolver {\n  public Order pay(Long id, int amount, DataFetchingEnvironment env) { return charge(id, amount); }\n}\n",
        "src/main/java/a/PayQuery.java": "package a;\nimport graphql.kickstart.tools.*;\nimport org.springframework.stereotype.Component;\n@Component\npublic class PayQuery implements GraphQLQueryResolver {\n  public Order getOrder(Long id) { return find(id); }\n}\n",
    },
    "quarkroute": {
        "src/main/java/a/PayRoutes.java": "package a;\nimport io.quarkus.vertx.web.*;\nimport io.vertx.ext.web.RoutingContext;\n@RouteBase(path = \"orders\")\npublic class PayRoutes {\n  @Route(path = \":id/pay\", methods = Route.HttpMethod.POST)\n  void pay(RoutingContext rc) { rc.end(charge(rc.pathParam(\"id\"), rc.request().getParam(\"amount\"))); }\n}\n",
    },
    "helidon": {
        "src/main/java/a/PayService.java": "package a;\nimport io.helidon.webserver.http.*;\npublic class PayService implements HttpService {\n  @Override\n  public void routing(HttpRules rules) {\n    rules.post(\"/orders/{id}/pay\", this::pay)\n         .get(\"/orders\", this::list);\n  }\n  private void pay(ServerRequest req, ServerResponse res) { res.send(charge(req.path().pathParameters().get(\"id\"))); }\n  private void list(ServerRequest req, ServerResponse res) { res.send(find(req.query().get(\"owner\"))); }\n}\n",
    },
    "undertow": {
        "src/main/java/a/Main.java": "package a;\nimport io.undertow.*;\nimport io.undertow.server.*;\npublic class Main {\n  public static void main(String[] a) {\n    HttpHandler h = Handlers.routing()\n        .post(\"/orders/{id}/pay\", new PayHandler())\n        .get(\"/orders\", new ListHandler());\n    Undertow.builder().setHandler(h).build().start();\n  }\n}\n",
        "src/main/java/a/PayHandler.java": "package a;\nimport io.undertow.server.*;\npublic class PayHandler implements HttpHandler {\n  public void handleRequest(HttpServerExchange ex) { charge(ex.getQueryParameters().get(\"id\").getFirst()); }\n}\n",
        "src/main/java/a/ListHandler.java": "package a;\nimport io.undertow.server.*;\npublic class ListHandler implements HttpHandler {\n  public void handleRequest(HttpServerExchange ex) { ex.getResponseSender().send(find(ex.getQueryParameters().get(\"owner\").getFirst())); }\n}\n",
    },
    "httpfourk": {
        "src/main/kotlin/App.kt": r'''import org.http4k.core.*
import org.http4k.core.Method.*
import org.http4k.routing.*

val app = routes(
    "/orders/{id}/pay" bind POST to ::pay,
    "/orders" bind Method.GET to ::list
)

fun pay(req: Request): Response = Response(Status.OK).body(charge(req.path("id")!!, req.form("amount")))
fun list(req: Request): Response = Response(Status.OK).body(find(req.query("owner")))
''',
    },
    # ================================================================== C#
    "abpapp": {
        "Shop.Application.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"Volo.Abp.Ddd.Application\"/></ItemGroup></Project>",
        "Orders/OrderAppService.cs": r'''using Microsoft.AspNetCore.Authorization;
using Volo.Abp.Application.Services;
namespace Shop.Orders;
public class OrderAppService : ApplicationService, IOrderAppService
{
    [Authorize]
    public async Task<OrderDto> CreateAsync(CreateOrderDto input) { return await Charge(input.Amount); }
    public async Task<OrderDto> GetAsync(Guid id) { return await Find(id); }
    public async Task PayNowAsync(Guid id, PayDto input) { await Charge(id, input.Amount); }
    private void Log(string s) { }
}
''',
    },
    "sstack": {
        "x.csproj": "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><ItemGroup><PackageReference Include=\"ServiceStack\"/></ItemGroup></Project>",
        "Orders.cs": r'''using ServiceStack;
[Route("/orders/{Id}/pay", "POST")]
[Authenticate]
public class PayOrder : IReturn<OrderResponse> { public int Id { get; set; } public int Amount { get; set; } }

[Route("/orders/{Id}", "GET")]
public class GetOrder : IReturn<OrderResponse> { public int Id { get; set; } }

public class OrderServices : Service
{
    public object Post(PayOrder request) { return Charge(request.Id, request.Amount); }
    public object Get(GetOrder request) { return Find(request.Id); }
}
''',
    },
    "nancyapp": {
        "x.csproj": "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><ItemGroup><PackageReference Include=\"Nancy\"/></ItemGroup></Project>",
        "OrderModule.cs": r'''using Nancy;
using Nancy.Security;
public class OrderModule : NancyModule
{
    public OrderModule() : base("/orders")
    {
        this.RequiresAuthentication();
        Post("/{id}/pay", args => Charge(args.id, this.Request.Form["amount"]));
    }
}
public class OpenModule : NancyModule
{
    public OpenModule()
    {
        Get("/lookup", _ => Find(this.Request.Query["code"]));
    }
}
''',
    },
    "wcfapp": {
        "IPay.cs": "using System.ServiceModel;\nusing System.ServiceModel.Web;\n[ServiceContract]\npublic interface IPay\n{\n    [OperationContract]\n    string Refund(int id);\n    [OperationContract]\n    [WebInvoke(Method = \"POST\", UriTemplate = \"/orders/pay\")]\n    string Pay(PayIn input);\n}\n",
        "PayService.svc.cs": "public class PayService : IPay\n{\n    public string Refund(int id) { return PayBack(id); }\n    public string Pay(PayIn input) { return Charge(input.Id); }\n    public string Helper(string s) { return s; }\n}\n",
    },
    # ================================================================== Go
    "gozero": {
        "go.mod": "module x\nrequire github.com/zeromicro/go-zero v1\n",
        "internal/handler/routes.go": r'''package handler

import (
	"net/http"

	"github.com/zeromicro/go-zero/rest"
	"x/internal/handler/order"
	"x/internal/svc"
)

func RegisterHandlers(server *rest.Server, serverCtx *svc.ServiceContext) {
	server.AddRoutes(
		[]rest.Route{
			{
				Method:  http.MethodPost,
				Path:    "/orders/:id/pay",
				Handler: order.PayHandler(serverCtx),
			},
		},
		rest.WithJwt(serverCtx.Config.Auth.AccessSecret),
		rest.WithPrefix("/api"),
	)

	server.AddRoutes(
		[]rest.Route{
			{Method: http.MethodGet, Path: "/lookup", Handler: order.LookupHandler(serverCtx)},
		},
	)
}
''',
        "internal/handler/order/payhandler.go": "package order\n\nimport (\n\t\"net/http\"\n\t\"github.com/zeromicro/go-zero/rest/httpx\"\n\t\"x/internal/svc\"\n\t\"x/internal/types\"\n)\n\nfunc PayHandler(svcCtx *svc.ServiceContext) http.HandlerFunc {\n\treturn func(w http.ResponseWriter, r *http.Request) {\n\t\tvar req types.PayReq\n\t\tif err := httpx.Parse(r, &req); err != nil {\n\t\t\treturn\n\t\t}\n\t\tcharge(req.Id, req.Amount)\n\t}\n}\n",
        "internal/handler/order/lookuphandler.go": "package order\n\nimport (\n\t\"net/http\"\n\t\"x/internal/svc\"\n)\n\nfunc LookupHandler(svcCtx *svc.ServiceContext) http.HandlerFunc {\n\treturn func(w http.ResponseWriter, r *http.Request) {\n\t\tfind(r.FormValue(\"code\"))\n\t}\n}\n",
    },
    "humaapp": {
        "go.mod": "module x\nrequire github.com/danielgtaylor/huma/v2 v2\n",
        "main.go": "package main\n\nimport (\n\t\"context\"\n\t\"net/http\"\n\t\"github.com/danielgtaylor/huma/v2\"\n)\n\ntype PayIn struct {\n\tID   string `path:\"id\"`\n\tBody struct{ Amount int }\n}\n\nfunc register(api huma.API) {\n\thuma.Register(api, huma.Operation{\n\t\tOperationID: \"pay\",\n\t\tMethod:      http.MethodPost,\n\t\tPath:        \"/orders/{id}/pay\",\n\t}, func(ctx context.Context, in *PayIn) (*Out, error) {\n\t\treturn charge(in.ID, in.Body.Amount)\n\t})\n\thuma.Get(api, \"/orders\", list)\n}\n\nfunc list(ctx context.Context, in *ListIn) (*Out, error) { return find(in.Owner) }\n",
    },
    "gorestful": {
        "go.mod": "module x\nrequire github.com/emicklei/go-restful/v3 v3\n",
        "orders.go": "package main\n\nimport restful \"github.com/emicklei/go-restful/v3\"\n\ntype OrderResource struct{}\n\nfunc (o OrderResource) WebService() *restful.WebService {\n\tws := new(restful.WebService)\n\tws.Path(\"/orders\").Consumes(restful.MIME_JSON)\n\tws.Route(ws.POST(\"/{id}/pay\").Filter(requireAuth).To(o.pay))\n\tws.Route(ws.GET(\"/{id}\").To(o.find).Doc(\"one\"))\n\treturn ws\n}\n\nfunc (o OrderResource) Admin() *restful.WebService {\n\tadm := new(restful.WebService)\n\tadm.Path(\"/admin\")\n\tadm.Filter(requireAuth)\n\tadm.Route(adm.POST(\"/refund\").To(o.refund))\n\treturn adm\n}\n\nfunc (o OrderResource) refund(req *restful.Request, resp *restful.Response) { payBack(req.QueryParameter(\"id\")) }\n\nfunc (o OrderResource) pay(req *restful.Request, resp *restful.Response)  { charge(req.PathParameter(\"id\"), req.QueryParameter(\"amount\")) }\nfunc (o OrderResource) find(req *restful.Request, resp *restful.Response) { lookup(req.PathParameter(\"id\")) }\n\nfunc requireAuth(req *restful.Request, resp *restful.Response, chain *restful.FilterChain) {\n\tif _, err := jwt.Parse(req.HeaderParameter(\"Authorization\"), keyOf); err != nil {\n\t\tresp.WriteHeader(401)\n\t\treturn\n\t}\n\tchain.ProcessFilter(req, resp)\n}\n",
    },
    "goframe": {
        "go.mod": "module x\nrequire github.com/gogf/gf/v2 v2\n",
        "api/order.go": "package api\n\nimport \"github.com/gogf/gf/v2/frame/g\"\n\ntype PayReq struct {\n\tg.Meta `path:\"/orders/{Id}/pay\" method:\"post\"`\n\tId     int\n\tAmount int\n}\n",
        "internal/controller/order.go": "package controller\n\nimport (\n\t\"context\"\n\t\"x/api\"\n)\n\ntype Order struct{}\n\nfunc (c *Order) Pay(ctx context.Context, req *api.PayReq) (res *api.PayRes, err error) { return charge(req.Id, req.Amount) }\n",
    },
    "revel": {
        "go.mod": "module x\nrequire github.com/revel/revel v1\n",
        "conf/routes": "module:testrunner\n\nPOST    /orders/:id/pay    Order.Pay\nGET     /orders            Order.List\n",
        "app/controllers/order.go": "package controllers\n\nimport \"github.com/revel/revel\"\n\ntype Order struct {\n\t*revel.Controller\n}\n\nfunc (c Order) Pay(id int, amount int) revel.Result { return c.RenderJSON(charge(id, amount)) }\nfunc (c Order) List(owner string) revel.Result      { return c.RenderJSON(find(owner)) }\n",
    },
    "oapi": {
        "go.mod": "module x\nrequire github.com/oapi-codegen/runtime v1\nrequire github.com/labstack/echo/v4 v4\n",
        "api/openapi.yaml": "openapi: 3.0.0\ninfo: {title: x, version: '1'}\npaths:\n  /orders/{id}/pay:\n    post:\n      operationId: payOrder\n      responses:\n        '200': {description: ok}\n",
        "server.go": "package main\n\nimport \"github.com/labstack/echo/v4\"\n\ntype Server struct{}\n\nfunc (s *Server) PayOrder(ctx echo.Context, id string) error {\n\tvar b In\n\tctx.Bind(&b)\n\treturn charge(id, b.Amount)\n}\n",
    },
    # ================================================================== Ruby
    "hanami": {
        "Gemfile": "gem 'hanami'\n",
        "config/routes.rb": "module Shop\n  class Routes < Hanami::Routes\n    post '/orders/:id/pay', to: 'orders.pay'\n  end\nend\n",
        "app/actions/orders/pay.rb": "module Shop\n  module Actions\n    module Orders\n      class Pay < Shop::Action\n        def handle(request, response)\n          response.body = charge(request.params[:id], request.params[:amount])\n        end\n      end\n    end\n  end\nend\n",
    },
    "roda": {
        "Gemfile": "gem 'roda'\n",
        "app.rb": r'''require 'roda'
class App < Roda
  route do |r|
    r.on 'orders' do
      r.post Integer, 'pay' do |id|
        charge(id, r.params['amount'])
      end
    end
    r.get 'lookup' do
      find(r.params['code'])
    end
  end
end
''',
    },
    "rackapp": {
        "Gemfile": "gem 'rack'\n",
        "config.ru": "class App\n  def call(env)\n    req = Rack::Request.new(env)\n    [200, {}, [charge(req.params['id'])]]\n  end\nend\nrun App.new\n",
    },
    "aadmin": {
        "Gemfile": "gem 'rails'\ngem 'activeadmin'\n",
        "app/admin/orders.rb": "ActiveAdmin.register Order do\n  member_action :refund, method: :post do\n    pay_back(resource, params[:amount])\n  end\n  collection_action :export do\n    dump(params[:q])\n  end\nend\n",
    },
}
WANT = {
    "payload": [
        ("GET", "/api/health", "OPEN"),
        ("POST", "/api/orders/{id}/refund", "REQUIRED"),
        ("POST", "/api/orders/{id}/cancel", "OPEN"),
        ("POST", "/api/globals/settings/rebuild", "OPEN"),
    ],
    "strapi": [
        ("GET", "/api/orders", "PUBLIC"),
        ("POST", "/api/orders/{id}/pay", "PUBLIC"),
        ("GET", "/api/orders/mine", "LIKELY"),
        ("POST", "/loyalty/points", "REQUIRED"),
    ],
    "molec": [
        ("GET", "/api/wallet/{id}", "REQUIRED"),
        ("POST", "/api/wallet/transfer", "OPEN"),
    ],
    "bunapp": [
        ("ANY", "/api/status", "UNKNOWN"),
        ("GET", "/api/orders/{id}", "UNKNOWN"),
        ("POST", "/api/orders/{id}", "UNKNOWN"),
    ],
    "bauth": [
        ("POST", "/api/auth/coupon/redeem", "REQUIRED"),
        ("GET", "/api/auth/coupon/check", "OPEN"),
    ],
    "encore": [
        ("POST", "/orders/{id}/pay", "REQUIRED"),
        ("GET", "/orders/{id}", "PUBLIC"),
    ],
    "convex": [
        ("POST", "/api/mutation#orders.pay", "REQUIRED"),
        ("POST", "/api/query#orders.list", "OPEN"),
    ],
    "meteorapp": [
        ("DDP", "/method/orders.refund", "REQUIRED"),
        ("DDP", "/method/orders.gift", "OPEN"),
        ("DDP", "/subscribe/orders", "OPEN"),
    ],
    "feathersapp": [
        ("GET", "/payments", "OPEN"),
        ("POST", "/payments", "REQUIRED"),
    ],
    "astrolive": [
        ("GET", "/api/orders/{id}", "REQUIRED"),
        ("POST", "/api/orders/{id}", "OPEN"),
        ("POST", "/_actions/gift", "OPEN"),
        ("POST", "/_actions/cart.clear", "OPEN"),
    ],
    "astrostatic": [
        ("POST", "/api/hook", "UNKNOWN"),
    ],
    "medusa": [
        ("GET", "/store/gift-cards/{code}", "OPEN"),
        ("POST", "/store/gift-cards/{code}", "OPEN"),
        ("POST", "/admin/refunds", "REQUIRED"),
        ("GET", "/store/customers/me/points", "REQUIRED"),
        ("POST", "/loyalty", "REQUIRED"),
    ],
    "sailsapp": [
        ("POST", "/api/v1/orders/pay", "REQUIRED"),
        ("GET", "/api/v1/me", "REQUIRED"),
        ("POST", "/api/v1/login", "PUBLIC"),
    ],
    "rctl": [
        ("GET", "/orders/{id}", "OPEN"),
        ("POST", "/orders/{id}/pay", "REQUIRED"),
    ],
    "orpcapp": [
        ("POST", "/orders/{id}/pay", "REQUIRED"),
        ("GET", "/gift-cards/{code}", "OPEN"),
    ],
    "tsrest": [
        ("POST", "/orders/{id}/pay", "REQUIRED"),
        ("GET", "/orders/{id}", "OPEN"),
    ],
    "honoapi": [
        ("POST", "/orders/{id}/pay", "REQUIRED"),
        ("GET", "/orders/{id}", "OPEN"),
    ],
    "polkaapp": [
        ("GET", "/orders/:id", "OPEN"),
        ("POST", "/orders/:id/pay", "REQUIRED"),
    ],
    "routetable": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
        ("GET", "/orders", "UNKNOWN"),
    ],
    "frappeapp": [
        ("POST", "/api/method/shop.api.redeem", "PUBLIC"),
        ("ANY", "/api/method/shop.api.orders", "REQUIRED"),
        ("ANY", "/api/method/run_doc_method?method=refund", "REQUIRED"),
    ],
    "odooapp": [
        ("POST", "/pay/notify", "PUBLIC"),
        ("ANY", "/my/orders", "REQUIRED"),
        ("ANY", "/my/orders/page/<int:page>", "REQUIRED"),
    ],
    "fabapp": [
        ("POST", "/reports/run/<int:rid>", "REQUIRED"),
        ("GET", "/reports/public/<token>", "OPEN"),
        ("POST", "/api/v1/order/refund", "REQUIRED"),
    ],
    "fadmin": [
        ("GET,POST", "/admin/refunds/", "REQUIRED"),
        ("GET", "/admin/exports/dump", "PUBLIC"),
    ],
    "hassapp": [
        ("POST", "/api/pay/hook/{hook_id}", "PUBLIC"),
        ("GET", "/api/pay/state", "REQUIRED"),
    ],
    "jupext": [
        ("POST", "/ext/run", "REQUIRED"),
        ("GET", "/ext/ping", "UNKNOWN"),
    ],
    "dashapp": [
        ("POST", "/_dash-update-component#run", "UNKNOWN"),
        ("POST", "/_dash-update-component#search", "UNKNOWN"),
    ],
    "web2pyapp": [
        ("ANY", "/shop/default/index", "OPEN"),
        ("ANY", "/shop/default/refund", "REQUIRED"),
        ("ANY", "/shop/default/lookup", "OPEN"),
    ],
    "webpyapp": [
        ("POST", "/orders/{oid}/pay", "UNKNOWN"),
        ("GET", "/orders", "UNKNOWN"),
    ],
    "restx": [
        ("GET", "/orders/<int:oid>", "OPEN"),
        ("POST", "/orders/<int:oid>/pay", "REQUIRED"),
        ("POST", "/orders/pay/<int:oid>", "REQUIRED"),
    ],
    "smorest": [
        ("GET", "/orders/<int:oid>", "OPEN"),
        ("POST", "/orders/<int:oid>", "REQUIRED"),
    ],
    "nicegui": [
        ("GET", "/orders/{oid}", "UNKNOWN"),
    ],
    "rhymix": [
        ("POST", "/index.php?module=pay&act=procPayCreate", "REQUIRED"),
        ("POST", "/index.php?module=pay&act=procPayNotify", "PUBLIC"),
        ("GET", "/index.php?module=pay&act=dispPayList", "PUBLIC"),
        ("POST", "/index.php?module=pay&act=procPayAdminRefund", "REQUIRED"),
    ],
    "mwiki": [
        ("ANY", "/api.php?action=payrefund", "REQUIRED"),
        ("ANY", "/index.php?title=Special:PayList", "OPEN"),
        ("POST", "/rest.php/pay/{id}", "OPEN"),
    ],
    "moodle": [
        ("POST", "/webservice/rest/server.php?wsfunction=local_pay_lookup", "PUBLIC"),
        ("POST", "/webservice/rest/server.php?wsfunction=local_pay_refund", "REQUIRED"),
    ],
    "nette": [
        ("ANY", "/order/pay", "REQUIRED"),
        ("ANY", "/order/?do=gift", "REQUIRED"),
        ("ANY", "/home/default", "UNKNOWN"),
    ],
    "typo3": [
        ("ANY", "/index.php?eID=shop_pay", "PUBLIC"),
        ("ANY", "/index.php?tx_EXT_PLUGIN[controller]=Order&tx_EXT_PLUGIN[action]=pay", "UNKNOWN"),
    ],
    "october": [
        ("POST", "/PAGE#onPay", "OPEN"),
        ("ANY", "/backend/acme/shop/orders/refund", "REQUIRED"),
        ("ANY", "/backend/acme/shop/orders/hook", "PUBLIC"),
    ],
    "hyperf": [
        ("POST", "/orders/{id}/pay", "REQUIRED"),
        ("GET", "/orders/lookup", "OPEN"),
    ],
    "apiplat": [
        ("POST", "/api/orders/{id}/pay", "REQUIRED"),
        ("GET", "/api/orders/{id}/receipt", "OPEN"),
    ],
    "fatfree": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
        ("GET", "/orders", "UNKNOWN"),
    ],
    "flight": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
        ("GET", "/orders", "UNKNOWN"),
    ],
    "fastroute": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
        ("GET,HEAD", "/orders", "UNKNOWN"),
    ],
    "yiitwo": [
        ("ANY", "/order/pay-now", "REQUIRED"),
        ("ANY", "/order/look-up", "OPEN"),
    ],
    "jaxws": [
        ("POST", "/services/PayPortImpl#refund", "UNKNOWN"),
        ("POST", "/services/OrderService#pay", "UNKNOWN"),
    ],
    "springws": [
        ("POST", "/ws#payRequest", "UNKNOWN"),
    ],
    "actuator": [
        ("GET", "/actuator/jobs", "UNKNOWN"),
        ("POST", "/actuator/jobs/{name}", "UNKNOWN"),
    ],
    "datarest": [
        ("GET", "/orders/search/findByOwner", "UNKNOWN"),
    ],
    "dwrapp": [
        ("POST", "/dwr/call/plaincall/PayDwr.pay.dwr", "UNKNOWN"),
        ("POST", "/dwr/call/plaincall/PointService.use.dwr", "UNKNOWN"),
    ],
    "gwtapp": [
        ("POST", "/pay#pay", "UNKNOWN"),
    ],
    "jenkins": [
        ("ANY", "/pay-hook/notify", "PUBLIC"),
        ("POST", "/descriptorByName/a.DescriptorImpl/testConnection", "REQUIRED"),
        ("ANY", "/descriptorByName/a.DescriptorImpl/checkUrl", "OPEN"),
    ],
    "jsfapp": [
        ("POST", "/PAGE.xhtml#payBean.id", "UNKNOWN"),
        ("POST", "/PAGE.xhtml#payBean.pay", "UNKNOWN"),
    ],
    "hilla": [
        ("POST", "/connect/PayEndpoint/lookup", "PUBLIC"),
        ("POST", "/connect/PayEndpoint/pay", "REQUIRED"),
    ],
    "kickstart": [
        ("POST", "/graphql#Mutation.pay", "UNKNOWN"),
        ("POST", "/graphql#Query.order", "UNKNOWN"),
    ],
    "quarkroute": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
    ],
    "helidon": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
        ("GET", "/orders", "UNKNOWN"),
    ],
    "undertow": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
        ("GET", "/orders", "UNKNOWN"),
    ],
    "httpfourk": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
        ("GET", "/orders", "UNKNOWN"),
    ],
    "abpapp": [
        ("POST", "/api/app/order", "REQUIRED"),
        ("GET", "/api/app/order/{id}", "OPEN"),
        ("POST", "/api/app/order/{id}/pay-now", "OPEN"),
    ],
    "sstack": [
        ("POST", "/orders/{Id}/pay", "REQUIRED"),
        ("GET", "/orders/{Id}", "OPEN"),
    ],
    "nancyapp": [
        ("POST", "/orders/{id}/pay", "REQUIRED"),
        ("GET", "/lookup", "OPEN"),
    ],
    "wcfapp": [
        ("POST", "/PayService.svc/Refund", "UNKNOWN"),
        ("POST", "/PayService.svc/orders/pay", "UNKNOWN"),
    ],
    "gozero": [
        ("POST", "/api/orders/{id}/pay", "REQUIRED"),
        ("GET", "/lookup", "OPEN"),
    ],
    "humaapp": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
        ("GET", "/orders", "UNKNOWN"),
    ],
    "gorestful": [
        ("POST", "/admin/refund", "REQUIRED"),
        ("POST", "/orders/{id}/pay", "REQUIRED"),
        ("GET", "/orders/{id}", "OPEN"),
    ],
    "goframe": [
        ("POST", "/orders/{Id}/pay", "UNKNOWN"),
    ],
    "revel": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
        ("GET", "/orders", "UNKNOWN"),
    ],
    "oapi": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
    ],
    "hanami": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
    ],
    "roda": [
        ("POST", "/orders/{id}/pay", "UNKNOWN"),
        ("GET", "/lookup", "UNKNOWN"),
    ],
    "rackapp": [
        ("ANY", "/*", "UNKNOWN"),
    ],
    "aadmin": [
        ("POST", "/admin/orders/{id}/refund", "REQUIRED"),
        ("GET", "/admin/orders/export", "REQUIRED"),
    ],
}
