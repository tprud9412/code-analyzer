"""틀이 주소와 로그인 여부를 정하는 서비스의 표본 (places_test.py). WANT: 저장소 → [(요청 방식, 주소, 로그인 판정)].

이 시험을 위해 지어낸 것이다. 규칙과 기대를 같은 사람이 적었으므로, 틀의 실제 동작과 다르면 둘 다 틀릴 수 있다.
"""
SRC = {
    "presta": {
        "modules/pay/pay.php": r'''<?php
class Pay extends PaymentModule
{
    public function getContent()
    {
        $v = Tools::getValue('PAY_KEY');
        Configuration::updateValue('PAY_KEY', $v);
        return '';
    }
}
''',
        "modules/pay/controllers/front/validation.php": r'''<?php
class PayValidationModuleFrontController extends ModuleFrontController
{
    public function postProcess()
    {
        $id = (int) Tools::getValue('id_order');
        $order = new Order($id);
        $order->setCurrentState(2);
    }
}
''',
        "modules/pay/controllers/front/cards.php": r'''<?php
class PayCardsModuleFrontController extends ModuleFrontController
{
    public $auth = true;

    public function initContent()
    {
        $id = Tools::getValue('id_card');
        Db::getInstance()->delete('pay_card', 'id_card = ' . (int) $id);
    }
}
''',
        "modules/pay/controllers/admin/AdminPayController.php": r'''<?php
class AdminPayController extends ModuleAdminController
{
    public function postProcess()
    {
        Configuration::updateValue('A', Tools::getValue('a'));
    }

    public function ajaxProcessRefund()
    {
        $this->module->refund(Tools::getValue('id_order'));
    }
}
''',
    },
    "mage": {
        "app/code/Shop/Pay/etc/frontend/routes.xml": r'''<config><router id="standard"><route id="pay" frontName="paygate"><module name="Shop_Pay" /></route></router></config>
''',
        "app/code/Shop/Pay/etc/adminhtml/routes.xml": r'''<config><router id="admin"><route id="paya" frontName="payadmin"><module name="Shop_Pay" /></route></router></config>
''',
        "app/code/Shop/Pay/etc/di.xml": r'''<config><preference for="Shop\Pay\Api\CardInterface" type="Shop\Pay\Model\CardService" /></config>
''',
        "app/code/Shop/Pay/etc/webapi.xml": r'''<?xml version="1.0"?>
<routes>
    <route url="/V1/pay/cards/:cardId" method="DELETE">
        <service class="Shop\Pay\Api\CardInterface" method="remove"/>
        <resources><resource ref="anonymous"/></resources>
    </route>
    <route url="/V1/pay/mine" method="GET">
        <service class="Shop\Pay\Api\CardInterface" method="mine"/>
        <resources><resource ref="self"/></resources>
    </route>
    <route url="/V1/pay/refund" method="POST">
        <service class="Shop\Pay\Api\CardInterface" method="refund"/>
        <resources><resource ref="Shop_Pay::refund"/></resources>
    </route>
</routes>
''',
        "app/code/Shop/Pay/Api/CardInterface.php": r'''<?php
namespace Shop\Pay\Api;

interface CardInterface
{
    public function remove($cardId);
    public function mine();
    public function refund($orderId, $amount);
}
''',
        "app/code/Shop/Pay/Model/CardService.php": r'''<?php
namespace Shop\Pay\Model;

use Shop\Pay\Api\CardInterface;

class CardService implements CardInterface
{
    public function remove($cardId)
    {
        $this->repo->deleteById($cardId);
    }

    public function mine()
    {
        return $this->repo->getList($this->session->getCustomerId());
    }

    public function refund($orderId, $amount)
    {
        $this->gateway->refund($orderId, $amount);
    }
}
''',
        "app/code/Shop/Pay/Controller/Notify/Index.php": r'''<?php
namespace Shop\Pay\Controller\Notify;

use Magento\Framework\App\Action\HttpPostActionInterface;

class Index implements HttpPostActionInterface
{
    public function execute()
    {
        $id = $this->request->getParam('order_id');
        $this->orders->pay($id);
    }
}
''',
        "app/code/Shop/Pay/Controller/Adminhtml/Order/Refund.php": r'''<?php
namespace Shop\Pay\Controller\Adminhtml\Order;

use Magento\Backend\App\Action;

class Refund extends Action
{
    public function execute()
    {
        $this->orders->refund($this->getRequest()->getParam('id'));
    }
}
''',
        "app/code/Shop/Pay/etc/schema.graphqls": r'''type Mutation {
    paySaveCard(input: CardInput!): Card @resolver(class: "Shop\\Pay\\Model\\Resolver\\SaveCard")
}
''',
        "app/code/Shop/Pay/Model/Resolver/SaveCard.php": r'''<?php
namespace Shop\Pay\Model\Resolver;

use Magento\Framework\GraphQl\Query\ResolverInterface;

class SaveCard implements ResolverInterface
{
    public function resolve($field, $context, $info, array $value = null, array $args = null)
    {
        return $this->repo->save($args['input']['card_id']);
    }
}
''',
    },
    "ocart": {
        "upload/catalog/controller/extension/payment/pay.php": r'''<?php
class ControllerExtensionPaymentPay extends Controller {
    public function index() {
        return $this->load->view('extension/payment/pay');
    }

    public function callback() {
        $id = $this->request->post['order_id'];
        $this->model_checkout_order->addOrderHistory($id, 2);
    }

    protected function helper() {
        return $this->request->post['x'];
    }
}
''',
        "upload/admin/controller/sale/order.php": r'''<?php
class ControllerSaleOrder extends Controller {
    public function delete() {
        $this->model_sale_order->deleteOrder($this->request->get['order_id']);
    }
}
''',
        "upload/admin/controller/common/login.php": r'''<?php
class ControllerCommonLogin extends Controller {
    public function index() {
        $this->user->login($this->request->post['username'], $this->request->post['password']);
    }
}
''',
    },
    "cake": {
        "composer.json": r'''{"require": {"cakephp/cakephp": "^5"}}
''',
        "src/Controller/AppController.php": r'''<?php
namespace App\Controller;

use Cake\Controller\Controller;

class AppController extends Controller
{
    public function initialize(): void
    {
        parent::initialize();
        $this->loadComponent('Authentication.Authentication');
    }
}
''',
        "src/Controller/OrdersController.php": r'''<?php
namespace App\Controller;

class OrdersController extends AppController
{
    public function beforeFilter($event)
    {
        parent::beforeFilter($event);
        $this->Authentication->allowUnauthenticated(['notify']);
    }

    public function notify()
    {
        $id = $this->request->getData('order_id');
        $this->Orders->updateAll(['paid' => 1], ['id' => $id]);
    }

    public function cancel($id = null)
    {
        $order = $this->Orders->get($id);
        $this->Orders->delete($order);
    }
}
''',
    },
    "think": {
        "application/api/controller/Order.php": r'''<?php
namespace app\api\controller;

use app\common\controller\Api;

class Order extends Api
{
    protected $noNeedLogin = ['notify'];
    protected $noNeedRight = '*';

    public function notify()
    {
        $id = input('post.order_id/d');
        db('order')->where('id', $id)->update(['paid' => 1]);
    }

    public function cancel()
    {
        $id = $this->request->param('id');
        db('order')->where('id', $id)->delete();
    }
}
''',
        "composer.json": r'''{"require": {"topthink/framework": "^5"}}
''',
    },
    "drup": {
        "modules/pay/pay.routing.yml": r'''pay.notify:
  path: '/pay/notify'
  defaults:
    _controller: '\Drupal\pay\Controller\PayController::notify'
  methods: [POST]
  requirements:
    _access: 'TRUE'
pay.refund:
  path: '/pay/{order}/refund'
  defaults:
    _controller: '\Drupal\pay\Controller\PayController::refund'
  requirements:
    _permission: 'administer pay'
pay.mine:
  path: '/pay/mine'
  defaults:
    _controller: '\Drupal\pay\Controller\PayController::mine'
  requirements:
    _user_is_logged_in: 'TRUE'
pay.settings:
  path: '/admin/pay'
  defaults:
    _form: '\Drupal\pay\Form\SettingsForm'
  requirements:
    _role: 'administrator'
''',
        "modules/pay/src/Controller/PayController.php": r'''<?php
namespace Drupal\pay\Controller;

class PayController extends ControllerBase
{
    public function notify(Request $request)
    {
        $this->orders->paid($request->request->get('id'));
    }

    public function refund($order)
    {
        $this->orders->refund($order);
    }

    public function mine()
    {
        return $this->orders->of($this->currentUser()->id());
    }
}
''',
        "modules/pay/src/Form/SettingsForm.php": r'''<?php
namespace Drupal\pay\Form;

class SettingsForm extends ConfigFormBase
{
    public function submitForm(array &$form, FormStateInterface $form_state)
    {
        $this->config('pay.settings')->set('key', $form_state->getValue('key'))->save();
    }
}
''',
    },
    "nextc": {
        "appinfo/routes.php": r'''<?php
return [
    'routes' => [
        ['name' => 'wallet#pay', 'url' => '/api/pay', 'verb' => 'POST'],
        ['name' => 'wallet#notify', 'url' => '/api/notify', 'verb' => 'POST'],
        ['name' => 'wallet#reset', 'url' => '/api/reset/{id}', 'verb' => 'POST'],
    ],
];
''',
        "lib/Controller/WalletController.php": r'''<?php
namespace OCA\Wallet\Controller;

use OCP\AppFramework\Controller;

class WalletController extends Controller {
    /**
     * @NoAdminRequired
     */
    public function pay($id) {
        return $this->service->pay($id);
    }

    #[PublicPage]
    #[NoCSRFRequired]
    public function notify($id) {
        return $this->service->paid($id);
    }

    public function reset($id) {
        return $this->service->reset($id);
    }
}
''',
    },
    "wp": {
        "pay.php": r'''<?php
/* Plugin Name: Pay */
class Pay_Api {
    public function __construct() {
        add_action('rest_api_init', array($this, 'routes'));
        add_action('wp_ajax_pay_cancel', array($this, 'cancel'));
        add_action('wp_ajax_nopriv_pay_quote', array($this, 'quote'));
        add_action('woocommerce_api_pay_gateway', array($this, 'ipn'));
    }

    public function routes() {
        register_rest_route('pay/v1', '/orders/(?P<id>\\d+)', array(
            'methods' => WP_REST_Server::DELETABLE,
            'callback' => array($this, 'remove'),
            'permission_callback' => array($this, 'admin_only'),
        ));
        register_rest_route('pay/v1', '/hook', array(
            'methods' => 'POST',
            'callback' => array($this, 'hook'),
            'permission_callback' => array($this, 'anyone'),
        ));
        register_rest_route('pay/v1', '/open', ['methods' => 'POST', 'callback' => [$this, 'open'], 'permission_callback' => '__return_true']);
    }

    public function admin_only() {
        return current_user_can('manage_woocommerce');
    }

    public function anyone() {
        return true;
    }

    public function remove($request) {
        wp_delete_post($request['id']);
    }

    public function hook($request) {
        update_post_meta($request->get_param('order_id'), 'paid', 1);
    }

    public function open($request) {
        update_post_meta($request->get_param('order_id'), 'paid', 1);
    }

    public function cancel() {
        wp_delete_post($_POST['id']);
    }

    public function quote() {
        update_option('quote', $_POST['q']);
    }

    public function ipn() {
        update_post_meta($_POST['order_id'], 'paid', 1);
    }
}
''',
    },
    "fast": {
        "Endpoints.cs": r'''using FastEndpoints;

public class PayEndpoint : Endpoint<PayRequest>
{
    public override void Configure()
    {
        Post("/pay");
        AllowAnonymous();
    }

    public override async Task HandleAsync(PayRequest req, CancellationToken ct)
    {
        await db.Orders.Where(o => o.Id == req.OrderId).ExecuteUpdateAsync(s => s.SetProperty(o => o.Paid, true));
    }
}

public class RefundEndpoint : Endpoint<RefundRequest>
{
    public override void Configure()
    {
        Post("/refund");
        Roles("Admin");
    }

    public override async Task HandleAsync(RefundRequest req, CancellationToken ct)
    {
        await gateway.Refund(req.OrderId, req.Amount);
    }
}
''',
    },
    "fire": {
        "package.json": r'''{"name": "f", "dependencies": {"firebase-functions": "5"}}
''',
        "index.js": r'''const functions = require("firebase-functions");
const { onCall, HttpsError } = require("firebase-functions/v2/https");
const admin = require("firebase-admin");

exports.pay = functions.https.onCall(async (data, context) => {
  await admin.firestore().doc("orders/" + data.orderId).update({ paid: true });
});

exports.cancel = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "login");
  }
  await admin.firestore().doc("orders/" + request.data.orderId).delete();
});
''',
    },
    "adon": {
        "package.json": r'''{"name": "a", "dependencies": {"@adonisjs/core": "6"}}
''',
        "start/routes.ts": r'''import router from "@adonisjs/core/services/router";
import { middleware } from "#start/kernel";
import OrdersController from "#controllers/orders_controller";

router.post("/notify", [OrdersController, "notify"]);
router.group(() => {
  router.delete("/orders/:id", [OrdersController, "remove"]);
}).prefix("/api").use(middleware.auth());
router.group(() => {
  router.post("/coupons/:code", async ({ params }) => {
    await Coupon.query().where("code", params.code).delete();
  });
}).prefix("/api/v2").use(middleware.auth());
router.get("/health", async () => "ok");
''',
        "app/controllers/orders_controller.ts": r'''export default class OrdersController {
  async notify({ request }) {
    await Order.query().where("id", request.input("id")).update({ paid: true });
  }

  async remove({ params }) {
    const order = await Order.findOrFail(params.id);
    await order.delete();
  }
}
''',
    },
    "loop": {
        "package.json": r'''{"name": "l", "dependencies": {"@loopback/rest": "14"}}
''',
        "src/order.controller.ts": r'''import { authenticate } from "@loopback/authentication";
import { del, param, post, requestBody } from "@loopback/rest";

export class OrderController {
  @post("/notify")
  async notify(@requestBody() body: { id: string }) {
    await this.orders.updateById(body.id, { paid: true });
  }

  @authenticate("jwt")
  @del("/orders/{id}")
  async remove(@param.path.string("id") id: string) {
    await this.orders.deleteById(id);
  }
}
''',
    },
    "gorpc": {
        "go.mod": r'''module g

require google.golang.org/grpc v1.60.0
''',
        "main.go": r'''package main

import (
	"context"

	"google.golang.org/grpc"
	pb "g/pb"
)

type server struct {
	pb.UnimplementedPayServer
}

func (s *server) Refund(ctx context.Context, in *pb.RefundRequest) (*pb.RefundReply, error) {
	db.Exec("UPDATE orders SET refunded = 1 WHERE id = ?", in.GetOrderId())
	return &pb.RefundReply{}, nil
}

func main() {
	s := grpc.NewServer(grpc.UnaryInterceptor(AuthInterceptor))
	pb.RegisterPayServer(s, &server{})
}
''',
    },
    "csrpc": {
        "Program.cs": r'''var builder = WebApplication.CreateBuilder(args);
builder.Services.AddGrpc();
var app = builder.Build();
app.MapGrpcService<PayService>();
app.MapGrpcService<AdminService>().RequireAuthorization();
app.Run();
''',
        "PayService.cs": r'''using Grpc.Core;

public class PayService : Pay.PayBase
{
    public override Task<PayReply> Refund(PayRequest request, ServerCallContext context)
    {
        db.Execute("UPDATE orders SET refunded = 1 WHERE id = @id", new { id = request.OrderId });
        return Task.FromResult(new PayReply());
    }

    [Authorize]
    public override Task<PayReply> Cancel(PayRequest request, ServerCallContext context)
    {
        db.Execute("DELETE FROM orders WHERE id = @id", new { id = request.OrderId });
        return Task.FromResult(new PayReply());
    }
}
''',
        "AdminService.cs": r'''using Grpc.Core;

public class AdminService : Admin.AdminBase
{
    public override Task<PayReply> Purge(PayRequest request, ServerCallContext context)
    {
        db.Execute("DELETE FROM orders");
        return Task.FromResult(new PayReply());
    }
}
''',
    },
    "bee": {
        "go.mod": r'''module b

require github.com/beego/beego/v2 v2.0.0
''',
        "routers/router.go": r'''package routers

import (
	"b/controllers"

	"github.com/beego/beego/v2/server/web"
)

func init() {
	web.Router("/notify", &controllers.OrderController{}, "post:Notify")
	ns := web.NewNamespace("/v1",
		web.NSBefore(AuthFilter),
		web.NSRouter("/orders/:id", &controllers.OrderController{}, "delete:Remove"),
	)
	web.AddNamespace(ns)
}

func AuthFilter(ctx *context.Context) {
	if ctx.Input.Session("uid") == nil {
		ctx.Abort(401, "login")
	}
}
''',
        "controllers/order.go": r'''package controllers

import "github.com/beego/beego/v2/server/web"

type OrderController struct {
	web.Controller
}

func (c *OrderController) Notify() {
	id := c.GetString("id")
	models.MarkPaid(id)
}

func (c *OrderController) Remove() {
	id := c.Ctx.Input.Param(":id")
	models.DeleteOrder(id)
}
''',
    },
    "grad": {
        "requirements.txt": r'''gradio
''',
        "app.py": r'''import gradio as gr
import openai


def answer(message, history):
    return openai.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": message}])


def clear(state):
    return []


with gr.Blocks() as demo:
    box = gr.Textbox()
    btn = gr.Button()
    btn.click(fn=answer, inputs=[box], outputs=[box])
    gr.ChatInterface(answer)

demo.launch()
''',
    },
    "gradauth": {
        "requirements.txt": r'''gradio
''',
        "app.py": r'''import gradio as gr


def pay(amount):
    return amount


demo = gr.Interface(fn=pay, inputs="number", outputs="text")
demo.launch(auth=("a", "b"))
''',
    },
    "stream": {
        "requirements.txt": r'''streamlit
''',
        "app.py": r'''import subprocess

import streamlit as st

q = st.text_input("q")
if st.button("go"):
    subprocess.run("grep " + q, shell=True)
''',
    },
    "streamauth": {
        "requirements.txt": r'''streamlit
''',
        "app.py": r'''import subprocess

import streamlit as st

if not st.user.is_logged_in:
    st.login()
    st.stop()
q = st.text_input("q")
subprocess.run("grep " + q, shell=True)
''',
    },
    "sock": {
        "package.json": r'''{"name": "s", "dependencies": {"ws": "8"}}
''',
        "server.js": r'''const { WebSocketServer } = require("ws");
const wss = new WebSocketServer({ port: 8080, path: "/trade" });
wss.on("connection", (ws, req) => {
  ws.on("message", (data) => {
    const order = JSON.parse(data);
    db.query("UPDATE wallets SET balance = balance - " + order.amount);
  });
});
''',
        "feed.js": r'''const WebSocket = require("ws");
const feed = new WebSocket("wss://stream.example.com/ws");
feed.on("message", (data) => {
  db.query("INSERT INTO prices VALUES (" + JSON.parse(data).p + ")");
});
''',
    },
    "sockpy": {
        "requirements.txt": r'''flask-socketio
websockets
''',
        "app.py": r'''import asyncio
import json

import websockets
from flask import Flask
from flask_socketio import SocketIO

app = Flask(__name__)
socketio = SocketIO(app)


@socketio.on("pay")
def pay(order):
    db.execute("UPDATE wallets SET balance = balance - " + order["amount"])


async def trade(websocket):
    async for message in websocket:
        order = json.loads(message)
        db.execute("UPDATE wallets SET balance = balance - " + order["amount"])


async def main():
    async with websockets.serve(trade, "0.0.0.0", 8765):
        await asyncio.Future()
''',
    },
    "sockjv": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/TradeSocket.java": r'''import jakarta.websocket.OnMessage;
import jakarta.websocket.Session;
import jakarta.websocket.server.ServerEndpoint;

@ServerEndpoint("/trade")
public class TradeSocket {
    @OnMessage
    public void order(String message, Session session) throws Exception {
        jdbc.execute("UPDATE wallets SET balance = balance - " + message);
    }
}
''',
        "src/main/java/ChatController.java": r'''import org.springframework.messaging.handler.annotation.MessageMapping;
import org.springframework.stereotype.Controller;

@Controller
public class ChatController {
    @MessageMapping("/pay")
    public void pay(PayOrder order) {
        jdbc.execute("UPDATE wallets SET balance = balance - " + order.getAmount());
    }
}
''',
        "src/main/java/PushHandler.java": r'''import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;
import org.springframework.web.socket.handler.TextWebSocketHandler;

public class PushHandler extends TextWebSocketHandler {
    @Override
    protected void handleTextMessage(WebSocketSession session, TextMessage message) throws Exception {
        jdbc.execute("UPDATE wallets SET balance = balance - " + message.getPayload());
    }
}
''',
    },
    "p2p": {
        "go.mod": r'''module node

go 1.22
''',
        "network/topic_resolver.go": r'''package network

import "context"

type topicResolver struct {
	topics map[string]string
}

func (r *topicResolver) FindTopic(ctx context.Context, name string) (string, error) {
	return r.topics[name], nil
}

func (r *topicResolver) DeleteTopic(ctx context.Context, name string) error {
	delete(r.topics, name)
	return nil
}
''',
    },
    "gql": {
        "go.mod": r'''module shop

go 1.22

require github.com/99designs/gqlgen v0.17.49
''',
        "graph/schema.graphqls": r'''type Order { id: ID! }
type Mutation { cancelOrder(id: ID!): Boolean! }
''',
        "graph/resolver.go": r'''package graph

import "context"

type mutationResolver struct{ *Resolver }

func (r *mutationResolver) CancelOrder(ctx context.Context, id string) (bool, error) {
	return true, r.DB.Exec("DELETE FROM orders WHERE id = ?", id).Error
}
''',
    },
}
WANT = {
    "p2p": [
    ],
    "gql": [
        ("POST", "/graphql#Mutation.cancelOrder", "UNKNOWN"),
    ],
    "presta": [
        ("ANY", "/index.php?fc=module&module=pay&controller=validation", "UNKNOWN"),
        ("ANY", "/index.php?fc=module&module=pay&controller=cards", "REQUIRED"),
        ("ANY", "/admin/index.php?controller=AdminPay", "REQUIRED"),
        ("ANY", "/admin/index.php?controller=AdminPay&ajax=1&action=Refund", "REQUIRED"),
        ("ANY", "/admin/index.php?controller=AdminModules&configure=pay", "REQUIRED"),
    ],
    "mage": [
        ("DELETE", "/rest/V1/pay/cards/{cardId}", "PUBLIC"),
        ("GET", "/rest/V1/pay/mine", "REQUIRED"),
        ("POST", "/rest/V1/pay/refund", "REQUIRED"),
        ("POST", "/paygate/notify/index", "UNKNOWN"),
        ("ANY", "/admin/payadmin/order/refund", "REQUIRED"),
        ("POST", "/graphql#Mutation.paySaveCard", "UNKNOWN"),
    ],
    "ocart": [
        ("ANY", "/index.php?route=extension/payment/pay", "UNKNOWN"),
        ("ANY", "/index.php?route=extension/payment/pay/callback", "UNKNOWN"),
        ("ANY", "/admin/index.php?route=sale/order/delete", "REQUIRED"),
        ("ANY", "/admin/index.php?route=common/login", "UNKNOWN"),
    ],
    "cake": [
        ("ANY", "/orders/notify", "PUBLIC"),
        ("ANY", "/orders/cancel", "REQUIRED"),
    ],
    "think": [
        ("ANY", "/api/order/notify", "PUBLIC"),
        ("ANY", "/api/order/cancel", "REQUIRED"),
    ],
    "drup": [
        ("POST", "/pay/notify", "PUBLIC"),
        ("ANY", "/pay/{order}/refund", "REQUIRED"),
        ("ANY", "/pay/mine", "REQUIRED"),
        ("ANY", "/admin/pay", "REQUIRED"),
    ],
    "nextc": [
        ("POST", "/index.php/apps/nextc/api/pay", "REQUIRED"),
        ("POST", "/index.php/apps/nextc/api/notify", "PUBLIC"),
        ("POST", "/index.php/apps/nextc/api/reset/{id}", "REQUIRED"),
    ],
    "wp": [
        ("DELETE", "/wp-json/pay/v1/orders/{id}", "REQUIRED"),
        ("POST", "/wp-json/pay/v1/hook", "PUBLIC"),
        ("POST", "/wp-json/pay/v1/open", "PUBLIC"),
        ("POST", "/wp-admin/admin-ajax.php?action=pay_cancel", "REQUIRED"),
        ("POST", "/wp-admin/admin-ajax.php?action=pay_quote", "PUBLIC"),
        ("ANY", "/?wc-api=pay_gateway", "PUBLIC"),
    ],
    "fast": [
        ("POST", "/pay", "PUBLIC"),
        ("POST", "/refund", "REQUIRED"),
    ],
    "fire": [
        ("POST", "/pay", "UNKNOWN"),
        ("POST", "/cancel", "REQUIRED"),
    ],
    "adon": [
        ("POST", "/notify", "UNKNOWN"),
        ("DELETE", "/api/orders/{id}", "REQUIRED"),
        ("POST", "/api/v2/coupons/{code}", "REQUIRED"),
        ("GET", "/health", "UNKNOWN"),
    ],
    "loop": [
        ("POST", "/notify", "UNKNOWN"),
        ("DELETE", "/orders/{id}", "REQUIRED"),
    ],
    "gorpc": [
        ("GRPC", "/Pay/Refund", "LIKELY"),
    ],
    "csrpc": [
        ("GRPC", "/Pay/Refund", "UNKNOWN"),
        ("GRPC", "/Pay/Cancel", "REQUIRED"),
        ("GRPC", "/Admin/Purge", "REQUIRED"),
    ],
    "bee": [
        ("POST", "/notify", "UNKNOWN"),
        ("DELETE", "/v1/orders/{id}", "REQUIRED"),
    ],
    "grad": [
        ("POST", "/gradio_api/call/answer", "UNKNOWN"),
    ],
    "gradauth": [
        ("POST", "/gradio_api/call/pay", "REQUIRED"),
    ],
    "stream": [
        ("WS", "/", "UNKNOWN"),
    ],
    "streamauth": [
        ("WS", "/", "REQUIRED"),
    ],
    "sock": [
        ("WS", "/trade", "UNKNOWN"),
    ],
    "sockpy": [
        ("WS", "/#pay", "UNKNOWN"),
        ("WS", "/", "UNKNOWN"),
    ],
    "sockjv": [
        ("WS", "/trade", "UNKNOWN"),
        ("WS", "/pay", "UNKNOWN"),
        ("WS", "/ws/push-handler", "UNKNOWN"),
    ],
}
