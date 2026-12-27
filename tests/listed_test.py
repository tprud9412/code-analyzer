"""컨트롤러 안에 '어느 기능에 거는가' 를 적어 둔 검사와, 처리 함수의 이름·표시를 보고 빼 주는 검사를 읽는가

  python tests/listed_test.py            python tests/listed_test.py act_rl      (하나만, 판정을 모두 찍는다)

목록에서 빠진 기능에는 검사가 돌지 않는다. 컨트롤러에 auth 라고 적혀 있다는 것만 보고 '로그인 필요' 라고 하면 바로 그 기능을 놓친다.
SRC 의 한 덩이가 파일 하나다 (=== 경로). WANT: 묶음 → {"메서드 주소": (판정, 돌지 않는 검사의 종류)}
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

sys.stdout.reconfigure(encoding="utf-8")
SRC, WANT = {}, {}
R, U, P, L = "REQUIRED", "UNKNOWN", "PUBLIC", "LIKELY"

# ------------------------------------------------------------------ PHP 이벤트에 걸어 둔 검사
SRC["evt_sf"] = r'''
=== composer.json
{"name":"a/sf","require":{"symfony/framework-bundle":"^6.4"}}
=== src/EventSubscriber/LoginSubscriber.php
<?php
namespace App\EventSubscriber;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

class LoginSubscriber implements EventSubscriberInterface
{
    public function __construct(private TokenStore $tokens) {}

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['onKernelRequest', 10],
            KernelEvents::RESPONSE => 'onResponse',
        ];
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        $request = $event->getRequest();
        if (str_starts_with($request->getPathInfo(), '/open')) {
            return;
        }
        if (!$request->getSession()->get('user_id')) {
            throw new AccessDeniedHttpException('login');
        }
    }

    public function onResponse($event): void
    {
        $event->getResponse()->headers->set('X-App', '1');
    }
}
=== src/Controller/OrderController.php
<?php
namespace App\Controller;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

class OrderController extends AbstractController
{
    #[Route('/order/save', methods: ['POST'])]
    public function save(Request $request)
    {
        $o = new Order();
        $o->setMemo($request->request->get('memo'));
        $this->em->persist($o);
        $this->em->flush();
        return $this->json(['ok' => 1]);
    }

    #[Route('/open/order/save', methods: ['POST'])]
    public function openSave(Request $request)
    {
        $o = new Order();
        $o->setMemo($request->request->get('memo'));
        $this->em->persist($o);
        $this->em->flush();
        return $this->json(['ok' => 1]);
    }
}
'''
WANT["evt_sf"] = {"POST /order/save": (R, ""), "POST /open/order/save": (P, "")}
SRC["evt_sa"] = r'''
=== composer.json
{"name":"a/sa","require":{"symfony/framework-bundle":"^7.0"}}
=== src/EventListener/TokenListener.php
<?php
namespace App\EventListener;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\TerminateEvent;

final class TokenListener
{
    #[AsEventListener(event: 'kernel.request')]
    public function check(RequestEvent $event): void
    {
        $token = $event->getRequest()->headers->get('X-Token');
        if (!$this->tokens->isValid($token)) {
            $event->setResponse(new JsonResponse(['error' => 'login'], 401));
        }
    }

    #[AsEventListener]
    public function done(TerminateEvent $event): void
    {
        $this->log->info('done');
    }
}
=== src/Controller/PayController.php
<?php
namespace App\Controller;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

class PayController
{
    #[Route('/pay/save', methods: ['POST'])]
    public function save(Request $request)
    {
        $p = new Pay();
        $p->setMemo($request->request->get('memo'));
        $this->em->persist($p);
        $this->em->flush();
        return new JsonResponse(['ok' => 1]);
    }
}
'''
WANT["evt_sa"] = {"POST /pay/save": (R, "")}
SRC["evt_sn"] = r'''
=== composer.json
{"name":"a/sn","require":{"symfony/framework-bundle":"^6.4"}}
=== src/EventSubscriber/LateLoginSubscriber.php
<?php
namespace App\EventSubscriber;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\KernelEvents;

class LateLoginSubscriber implements EventSubscriberInterface
{
    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::TERMINATE => 'checkLogin', KernelEvents::REQUEST => 'note'];
    }

    public function checkLogin($event): void
    {
        if (!$event->getRequest()->getSession()->get('user_id')) {
            throw new AccessDeniedHttpException('login');
        }
    }

    public function note($event): void
    {
        $this->log->info($event->getRequest()->getPathInfo());
    }
}
=== src/Controller/MemoController.php
<?php
namespace App\Controller;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

class MemoController
{
    #[Route('/memo/save', methods: ['POST'])]
    public function save(Request $request)
    {
        $m = new Memo();
        $m->setText($request->request->get('text'));
        $this->em->persist($m);
        $this->em->flush();
        return new JsonResponse(['ok' => 1]);
    }
}
'''
WANT["evt_sn"] = {"POST /memo/save": (U, "")}
SRC["evt_ph"] = r'''
=== app/Module.php
<?php
namespace Shop;
class Module
{
    public function registerServices($di)
    {
        $eventsManager = new EventsManager();
        $eventsManager->attach('dispatch:beforeExecuteRoute', new SecurityPlugin());
        $eventsManager->attach('dispatch:beforeException', new NotFoundPlugin());
    }
}
=== app/SecurityPlugin.php
<?php
namespace Shop;
class SecurityPlugin extends Injectable
{
    public function beforeExecuteRoute(Event $event, Dispatcher $dispatcher)
    {
        $auth = $this->session->get('auth');
        if (!$auth) {
            $this->response->redirect('/login');
            return false;
        }
        return true;
    }
}
=== app/controllers/BoardController.php
<?php
namespace Shop\Controllers;
class BoardController extends ControllerBase
{
    public function actionSave()
    {
        $row = Board::findFirst($_POST['id']);
        $row->title = $_POST['title'];
        $row->save();
    }
}
'''
WANT["evt_ph"] = {"ANY /board/save": (R, "")}
SRC["evt_lm"] = r'''
=== module/Application/src/Module.php
<?php
namespace Application;
class Module
{
    public function onBootstrap(MvcEvent $e)
    {
        $events = $e->getApplication()->getEventManager();
        $events->attach(MvcEvent::EVENT_DISPATCH, [$this, 'checkLogin'], 100);
        $events->attach(MvcEvent::EVENT_RENDER, [$this, 'layout']);
    }

    public function checkLogin(MvcEvent $e)
    {
        $auth = $e->getApplication()->getServiceManager()->get(AuthenticationService::class);
        if (!$auth->hasIdentity()) {
            $response = $e->getResponse();
            $response->getHeaders()->addHeaderLine('Location', '/login');
            $response->setStatusCode(302);
            return $response;
        }
    }

    public function layout($e)
    {
        $e->getViewModel()->setTemplate('main');
    }
}
=== module/Application/src/Controller/NoteController.php
<?php
namespace Application\Controller;
class NoteController extends AbstractActionController
{
    public function actionSave()
    {
        $row = $this->notes->find($_POST['id']);
        $row->text = $_POST['text'];
        $row->save();
    }
}
'''
WANT["evt_lm"] = {"ANY /note/save": (L, "")}
SRC["evt_own"] = r'''
=== index.php
<?php
require 'vendor/autoload.php';
$app = new App\App();
$app->boot();
$app->run();
=== src/App.php
<?php
namespace App;

class App
{
    public function boot()
    {
        $this->dispatcher->addListener(Events::KERNEL_PRE_EXECUTE, '\\App\\Guard::adminOnly');
        $this->dispatcher->addListener('PRE_REMOVE_ENTITY', '\\App\\Guard::never');
    }
}
=== src/Guard.php
<?php
namespace App;

class Guard
{
    public static function adminOnly($event)
    {
        $user = $event->getApp()->auth->user();
        if (!$user) {
            throw new UnauthorizedException();
        }
        if (!$event->getApp()->auth->has_role('admin')) {
            throw new ForbiddenException();
        }
    }

    public static function never($event)
    {
        throw new ForbiddenException();
    }
}
=== src/Controller/Product.php
<?php
namespace App\Controller;

class Product extends Controller
{
    public function action_save()
    {
        $row = $this->db->get('product', $_POST['id']);
        $row->name = $_POST['name'];
        $row->save();
    }
}
'''
WANT["evt_own"] = {"ANY /product/save": (R, "")}

# 관리자 화면에서만 확인하는 이벤트 검사: 요청이 없거나 관리자 주소가 아니면 그냥 돌아간다
SRC["evt_adm"] = r'''
=== index.php
<?php
require 'vendor/autoload.php';
$app = new Shop\App();
$app->boot();
$app->run();
=== src/App.php
<?php
namespace Shop;

class App
{
    public function boot()
    {
        $this->dispatcher->addListener(Events::KERNEL_BEFORE_ACTION, '\\Shop\\Admin\\Doorman::staffOnly');
    }
}
=== src/Http/Request.php
<?php
namespace Shop\Http;

class Request
{
    public function isBackOffice()
    {
        return $this->param('namespace') === 'Shop\\Admin\\';
    }
}
=== src/Admin/Doorman.php
<?php
namespace Shop\Admin;

class Doorman
{
    public static function staffOnly($event)
    {
        $request = $event->getRequest();
        if (!$request || !$request->isBackOffice()) {
            return;
        }
        $user = $event->getApp()->auth->user();
        if (!$user) {
            throw new UnauthorizedException();
        }
        if (!$event->getApp()->auth->has_role('admin')) {
            throw new ForbiddenException();
        }
    }
}
=== src/Admin/Controller/Stock.php
<?php
namespace Shop\Admin\Controller;

class Stock extends Controller
{
    public function action_save()
    {
        $row = $this->db->get('stock', $_POST['id']);
        $row->count = $_POST['count'];
        $row->save();
    }
}
=== src/Controller/Review.php
<?php
namespace Shop\Controller;

class Review extends Controller
{
    public function action_save()
    {
        $row = $this->db->get('review', $_POST['id']);
        $row->text = $_POST['text'];
        $row->save();
    }
}
'''
WANT["evt_adm"] = {"ANY /stock/save": (R, ""), "ANY /review/save": (U, "")}

# 한 묶음(REST)이 스스로 내는 이벤트에 건 검사: 다른 묶음의 기능에는 걸리지 않는다
SRC["evt_mod"] = r'''
=== index.php
<?php
require 'vendor/autoload.php';
$app = new Shop\App();
$app->run();
=== src/Rest/Events.php
<?php
namespace Shop\Rest;

class Events
{
    const BEFORE_CONTROLLER = 'rest.before_controller';
}
=== src/Rest/Service.php
<?php
namespace Shop\Rest;

class Service
{
    public function __construct($app)
    {
        $app->dispatcher->addListener(Events::BEFORE_CONTROLLER, [$this, 'needToken'], 100);
    }

    public function needToken($event)
    {
        $user = $this->tokens->find($event->getRequest()->header('Authorization'));
        if (!$user) {
            throw new UnauthorizedException();
        }
        $event->getController()->setUser($user);
    }
}
=== src/Rest/Controller/Order.php
<?php
namespace Shop\Rest\Controller;

class Order extends Controller
{
    public function action_put()
    {
        $row = $this->db->get('orders', $_POST['id']);
        $row->memo = $_POST['memo'];
        $row->save();
    }
}
=== src/Controller/Review.php
<?php
namespace Shop\Controller;

class Review extends Controller
{
    public function action_save()
    {
        $row = $this->db->get('review', $_POST['id']);
        $row->text = $_POST['text'];
        $row->save();
    }
}
'''
WANT["evt_mod"] = {"ANY /order/put": (R, ""), "ANY /review/save": (U, "")}

# ------------------------------------------------------------------ 컨트롤러에 적은 only · except 목록 (Laravel · Yii2)
SRC["lar_lar"] = r'''
=== composer.json
{"name":"a/lar","require":{"laravel/framework":"^10.0"}}
=== app/Http/Controllers/AController.php
<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
class AController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth')->except(['show', 'peek']);
    }

    public function show(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }

    public function store(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }
}
=== app/Http/Controllers/BController.php
<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
class BController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth')->only('store');
    }

    public function store(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }

    public function destroy(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }
}
=== app/Http/Controllers/CController.php
<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
class CController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth', ['except' => ['show']]);
    }

    public function show(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }

    public function store(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }
}
=== app/Http/Controllers/DController.php
<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
class DController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth', ['only' => ['store', 'update']]);
    }

    public function update(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }

    public function destroy(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }
}
=== app/Http/Controllers/EController.php
<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
class EController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function show(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }

    public function store(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }
}
=== app/Http/Controllers/FController.php
<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
use Illuminate\Routing\Controllers\HasMiddleware;
use Illuminate\Routing\Controllers\Middleware;
class FController extends Controller implements HasMiddleware
{
    public static function middleware(): array
    {
        return [new Middleware('auth', except: ['show'])];
    }

    public function show(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }

    public function store(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }
}
=== app/Http/Controllers/GController.php
<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
use Illuminate\Routing\Controllers\HasMiddleware;
use Illuminate\Routing\Controllers\Middleware;
class GController extends Controller implements HasMiddleware
{
    public static function middleware(): array
    {
        return ['auth', new Middleware('log', only: ['show'])];
    }

    public function show(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }
}
=== app/Http/Controllers/HController.php
<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
class HController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth')->only('store');
        $this->middleware('auth:admin')->only('destroy');
    }

    public function store(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }

    public function destroy(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }
}
=== app/Http/Controllers/IController.php
<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
class IController extends Controller
{
    public function __construct()
    {
        $this->middleware(function ($request, $next) {
            if (!Auth::check()) {
                return redirect('/join');
            }
            return $next($request);
        });
    }

    public function store(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }
}
=== app/Http/Controllers/JController.php
<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
class JController extends Controller
{
    public function __construct()
    {
        $this->middleware(function ($request, $next) {
            $this->user = session('user');
            return $next($request);
        });
    }

    public function store(Request $request, $id = null)
    {
        $row = Post::find($id);
        $row->title = $request->input('title');
        $row->save();
        return response()->json($row);
    }
}
=== routes/web.php
<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\AController;
use App\Http\Controllers\BController;
use App\Http\Controllers\CController;
use App\Http\Controllers\DController;
use App\Http\Controllers\EController;
use App\Http\Controllers\FController;
use App\Http\Controllers\GController;
use App\Http\Controllers\HController;
use App\Http\Controllers\IController;
use App\Http\Controllers\JController;
Route::post('/a/show/{id}', [AController::class, 'show']);
Route::post('/a/store/{id}', [AController::class, 'store']);
Route::post('/b/store/{id}', [BController::class, 'store']);
Route::post('/b/destroy/{id}', [BController::class, 'destroy']);
Route::post('/c/show/{id}', [CController::class, 'show']);
Route::post('/c/store/{id}', [CController::class, 'store']);
Route::post('/d/update/{id}', [DController::class, 'update']);
Route::post('/d/destroy/{id}', [DController::class, 'destroy']);
Route::post('/e/show/{id}', [EController::class, 'show']);
Route::post('/e/store/{id}', [EController::class, 'store']);
Route::post('/f/show/{id}', [FController::class, 'show']);
Route::post('/f/store/{id}', [FController::class, 'store']);
Route::post('/g/show/{id}', [GController::class, 'show']);
Route::post('/h/store/{id}', [HController::class, 'store']);
Route::post('/h/destroy/{id}', [HController::class, 'destroy']);
Route::post('/i/store/{id}', [IController::class, 'store']);
Route::post('/j/store/{id}', [JController::class, 'store']);
'''
WANT["lar_lar"] = {"POST /a/show/{id}": (U, "left-out"), "POST /a/store/{id}": (R, ""), "POST /b/store/{id}": (R, ""), "POST /b/destroy/{id}": (U, "left-out"), "POST /c/show/{id}": (U, "left-out"), "POST /c/store/{id}": (R, ""), "POST /d/update/{id}": (R, ""), "POST /d/destroy/{id}": (U, "left-out"), "POST /e/show/{id}": (R, ""), "POST /e/store/{id}": (R, ""), "POST /f/show/{id}": (U, "left-out"), "POST /f/store/{id}": (R, ""), "POST /g/show/{id}": (R, ""), "POST /h/store/{id}": (R, ""), "POST /h/destroy/{id}": (R, ""), "POST /i/store/{id}": (R, ""), "POST /j/store/{id}": (U, "")}
SRC["lar_yii"] = r'''
=== composer.json
{"name":"a/yii","require":{"yiisoft/yii2":"~2.0.45"}}
=== controllers/PostController.php
<?php
namespace app\controllers;
use yii\filters\AccessControl;
use yii\web\Controller;

class PostController extends Controller
{
    public function behaviors()
    {
        return [
            'access' => [
                'class' => AccessControl::class,
                'only' => ['create', 'update-title'],
                'rules' => [
                    ['allow' => true, 'actions' => ['create'], 'roles' => ['?']],
                    ['allow' => true, 'roles' => ['@']],
                ],
            ],
            'verbs' => ['class' => VerbFilter::class, 'actions' => ['delete' => ['POST']]],
        ];
    }

    public function actionCreate()
    {
        $p = new Post();
        $p->title = Yii::$app->request->post('title');
        $p->save();
    }

    public function actionUpdateTitle($id)
    {
        $p = Post::findOne($id);
        $p->title = Yii::$app->request->post('title');
        $p->save();
    }

    public function actionDelete($id)
    {
        Post::findOne($id)->delete();
    }
}
=== controllers/StaffController.php
<?php
namespace app\controllers;

class StaffController extends BaseController
{
    public function actionDelete($id)
    {
        Post::findOne($id)->delete();
    }

    public function actionLogin()
    {
        $p = new LoginLog();
        $p->who = Yii::$app->request->post('who');
        $p->save();
    }
}
=== controllers/BaseController.php
<?php
namespace app\controllers;
use yii\filters\AccessControl;
use yii\web\Controller;

class BaseController extends Controller
{
    public function behaviors()
    {
        return array_merge(parent::behaviors(), [
            'access' => [
                'class' => AccessControl::className(),
                'rules' => [
                    ['actions' => ['login', 'error'], 'allow' => true],
                    ['allow' => true, 'roles' => ['admin']],
                ],
            ],
        ]);
    }
}
'''
WANT["lar_yii"] = {"ANY /post/create": (P, ""), "ANY /post/update-title": (R, ""), "ANY /post/delete": (U, "left-out"), "ANY /staff/delete": (R, ""), "ANY /staff/login": (P, "")}

# ------------------------------------------------------------------ 기능마다 다르게 거는 검사
SRC["act_drf"] = r'''
=== requirements.txt
django==4.2
djangorestframework==3.15
=== shop/settings.py
INSTALLED_APPS = ['rest_framework', 'shop']
REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}
=== shop/urls.py
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from . import views
router = DefaultRouter()
router.register('orders', views.OrderViewSet)
router.register('notes', views.NoteViewSet)
router.register('files', views.FileViewSet)
urlpatterns = [path('api/', include(router.urls))]
=== shop/views.py
from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny, IsAuthenticated, IsAdminUser
from .models import Order, Note, File

class OrderViewSet(viewsets.ModelViewSet):
    queryset = Order.objects.all()

    def get_permissions(self):
        if self.action in ('list', 'destroy'):
            return [AllowAny()]
        return [IsAuthenticated()]

    def list(self, request):
        return Response(Order.objects.all().values())

    def destroy(self, request, pk=None):
        Order.objects.filter(pk=pk).delete()
        return Response(status=204)

    def update(self, request, pk=None):
        Order.objects.filter(pk=pk).update(memo=request.data['memo'])
        return Response(status=204)

class NoteViewSet(viewsets.ModelViewSet):
    queryset = Note.objects.all()
    permission_classes = [IsAuthenticated]

    @action(detail=True, methods=['post'], permission_classes=[AllowAny])
    def pin(self, request, pk=None):
        Note.objects.filter(pk=pk).update(pinned=True)
        return Response(status=204)

    @action(detail=True, methods=['post'])
    def unpin(self, request, pk=None):
        Note.objects.filter(pk=pk).update(pinned=False)
        return Response(status=204)

class FileViewSet(viewsets.ModelViewSet):
    queryset = File.objects.all()
    permission_classes_by_action = {'destroy': [AllowAny], 'default': [IsAuthenticated]}

    def get_permissions(self):
        return [p() for p in self.permission_classes_by_action.get(self.action, self.permission_classes_by_action['default'])]

    def destroy(self, request, pk=None):
        File.objects.filter(pk=pk).delete()
        return Response(status=204)

    def update(self, request, pk=None):
        File.objects.filter(pk=pk).update(name=request.data['name'])
        return Response(status=204)
'''
WANT["act_drf"] = {"GET /api/orders": (P, ""), "PUT /api/orders/{pk}": (R, ""), "DELETE /api/orders/{pk}": (P, ""), "GET /api/orders/{pk}": (R, ""), "POST /api/orders": (R, ""), "POST /api/notes/{pk}/pin": (P, ""), "POST /api/notes/{pk}/unpin": (R, ""), "PUT /api/files/{pk}": (R, ""), "DELETE /api/files/{pk}": (P, ""), "GET /api/files": (R, "")}
SRC["act_dj"] = r'''
=== requirements.txt
django==4.2
=== shop/settings.py
INSTALLED_APPS = ['shop']
MIDDLEWARE = ['django.contrib.auth.middleware.AuthenticationMiddleware']
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [
    path('memo/<int:pk>/', views.MemoView.as_view()),
    path('late/<int:pk>/', views.LateView.as_view()),
    path('first/<int:pk>/', views.FirstView.as_view()),
    path('all/<int:pk>/', views.AllView.as_view()),
]
=== shop/views.py
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpResponse
from django.utils.decorators import method_decorator
from django.views import View
from .models import Memo

@method_decorator(login_required, name='post')
class MemoView(View):
    def post(self, request, pk):
        Memo.objects.filter(pk=pk).update(text=request.POST['text'])
        return HttpResponse('ok')

    def delete(self, request, pk):
        Memo.objects.filter(pk=pk).delete()
        return HttpResponse('ok')

class LateView(View, LoginRequiredMixin):
    def post(self, request, pk):
        Memo.objects.filter(pk=pk).update(text=request.POST['text'])
        return HttpResponse('ok')

class FirstView(LoginRequiredMixin, View):
    def post(self, request, pk):
        Memo.objects.filter(pk=pk).update(text=request.POST['text'])
        return HttpResponse('ok')

@method_decorator(login_required, name='dispatch')
class AllView(View):
    def post(self, request, pk):
        Memo.objects.filter(pk=pk).update(text=request.POST['text'])
        return HttpResponse('ok')
'''
WANT["act_dj"] = {"POST /memo/<int:pk>": (R, ""), "DELETE /memo/<int:pk>": (U, "left-out"), "POST /late/<int:pk>": (U, "left-out"), "POST /first/<int:pk>": (R, ""), "POST /all/<int:pk>": (R, "")}
SRC["act_fl"] = r'''
=== requirements.txt
flask
flask-restful
=== app.py
from flask import Flask, request
from flask.views import MethodView
from flask_login import login_required
from flask_restful import Api, Resource
app = Flask(__name__)
api = Api(app)

class Cart(MethodView):
    @login_required
    def post(self, cid):
        db.session.query(CartRow).filter_by(id=cid).update({'n': request.form['n']})
        return 'ok'

    def delete(self, cid):
        db.session.query(CartRow).filter_by(id=cid).delete()
        return 'ok'

class Box(MethodView):
    decorators = [login_required]
    def delete(self, bid):
        db.session.query(BoxRow).filter_by(id=bid).delete()
        return 'ok'

class Tag(Resource):
    method_decorators = {'post': [login_required]}
    def post(self, tid):
        db.session.query(TagRow).filter_by(id=tid).update({'n': request.form['n']})
        return 'ok'

    def delete(self, tid):
        db.session.query(TagRow).filter_by(id=tid).delete()
        return 'ok'

app.add_url_rule('/cart/<int:cid>', view_func=Cart.as_view('cart'))
app.add_url_rule('/box/<int:bid>', view_func=Box.as_view('box'))
api.add_resource(Tag, '/tag/<int:tid>')
'''
WANT["act_fl"] = {"POST /cart/<int:cid>": (R, ""), "DELETE /cart/<int:cid>": (U, ""), "DELETE /box/<int:bid>": (R, ""), "POST /tag/<int:tid>": (R, ""), "DELETE /tag/<int:tid>": (U, "left-out")}
SRC["act_sp"] = r'''
=== pom.xml
<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>
=== src/main/java/app/Sec.java
package app;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
@EnableMethodSecurity
public class Sec {
    @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.anyRequest().permitAll());
        return http.build();
    }
}
=== src/main/java/app/RowController.java
package app;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/rows")
@PreAuthorize("isAuthenticated()")
public class RowController {
    private final RowRepository rows;
    public RowController(RowRepository rows) { this.rows = rows; }
    @PostMapping("/{id}/memo")
    public void memo(@PathVariable Long id, @RequestBody String memo) { rows.updateMemo(id, memo); }
    @PreAuthorize("permitAll()")
    @DeleteMapping("/{id}")
    public void drop(@PathVariable Long id) { rows.deleteById(id); }
}
'''
WANT["act_sp"] = {"POST /rows/{id}/memo": (R, ""), "DELETE /rows/{id}": (P, "")}
SRC["act_ns"] = r'''
=== package.json
{"name":"ns","dependencies":{"@nestjs/common":"^10.0.0","@nestjs/passport":"^10.0.0"}}
=== src/jwt.guard.ts
import { ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { AuthGuard } from '@nestjs/passport';
@Injectable()
export class JwtAuthGuard extends AuthGuard('jwt') {
  constructor(private reflector: Reflector) { super(); }
  canActivate(context: ExecutionContext) {
    const isPublic = this.reflector.getAllAndOverride<boolean>('isPublic', [context.getHandler(), context.getClass()]);
    if (isPublic) { return true; }
    return super.canActivate(context);
  }
}
=== src/public.decorator.ts
import { SetMetadata } from '@nestjs/common';
export const Public = () => SetMetadata('isPublic', true);
=== src/doc.controller.ts
import { Body, Controller, Delete, Param, Post, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from './jwt.guard';
import { Public } from './public.decorator';
@Controller('docs')
@UseGuards(JwtAuthGuard)
export class DocController {
  constructor(private readonly repo: Repository<Doc>) {}
  @Post(':id')
  edit(@Param('id') id: string, @Body() body: any) { return this.repo.update(id, body); }
  @Public()
  @Delete(':id')
  drop(@Param('id') id: string) { return this.repo.delete(id); }
}
'''
WANT["act_ns"] = {"POST /docs/:id": (R, ""), "DELETE /docs/:id": (P, "")}
SRC["act_rl"] = r'''
=== Gemfile
gem 'rails'
gem 'devise'
=== config/routes.rb
Rails.application.routes.draw do
  resources :posts
  resources :tags
end
=== app/controllers/application_controller.rb
class ApplicationController < ActionController::Base
  before_action :authenticate_user!
end
=== app/controllers/posts_controller.rb
class PostsController < ApplicationController
  skip_before_action :authenticate_user!, only: [:index, :destroy]
  def destroy
    Post.find(params[:id]).destroy
    head :no_content
  end
  def update
    Post.find(params[:id]).update(title: params[:title])
    head :no_content
  end
end
=== app/controllers/tags_controller.rb
class TagsController < ActionController::Base
  before_action :authenticate_user!, except: %i[destroy]
  def destroy
    Tag.find(params[:id]).destroy
    head :no_content
  end
  def update
    Tag.find(params[:id]).update(name: params[:name])
    head :no_content
  end
end
'''
WANT["act_rl"] = {"PATCH /posts/{id}": (R, ""), "DELETE /posts/{id}": (U, "left-out"), "PATCH /tags/{id}": (R, ""), "DELETE /tags/{id}": (U, "left-out")}
SRC["act_rc"] = r'''
=== Gemfile
gem 'rails'
gem 'devise'
gem 'doorkeeper'
=== config/routes.rb
Rails.application.routes.draw do
  resources :rows
  resources :helps
  resources :mails
  resources :apps
  resources :desks
end
=== app/controllers/application_controller.rb
class ApplicationController < ActionController::Base
  before_action :authenticate_user!, unless: :devise_controller?
end
=== app/controllers/member_controller.rb
class MemberController < ActionController::Base
  before_action :require_login, unless: :open_page?
  private
  def open_page?
    controller_name == 'helps'
  end
  def require_login
    redirect_to '/login' unless session[:user_id]
  end
end
=== app/controllers/rows_controller.rb
class RowsController < ApplicationController
  def destroy
    Row.find(params[:id]).destroy
    head :no_content
  end
end
=== app/controllers/helps_controller.rb
class HelpsController < MemberController
  def destroy
    Help.find(params[:id]).destroy
    head :no_content
  end
end
=== app/controllers/mails_controller.rb
class MailsController < MemberController
  def destroy
    Mail.find(params[:id]).destroy
    head :no_content
  end
end
=== app/controllers/apps_controller.rb
class AppsController < ActionController::Base
  before_action -> { doorkeeper_authorize! :write }, only: %i[destroy]
  def destroy
    App.find(params[:id]).destroy
    head :no_content
  end
  def update
    App.find(params[:id]).update(name: params[:name])
    head :no_content
  end
end
=== app/controllers/desks_controller.rb
class DesksController < ActionController::Base
  before_action :authenticate_user!, if: -> { request.format.html? }
  def destroy
    Desk.find(params[:id]).destroy
    head :no_content
  end
end
'''
WANT["act_rc"] = {"DELETE /rows/{id}": (R, ""), "DELETE /helps/{id}": (U, "left-out"), "DELETE /mails/{id}": (R, ""), "DELETE /apps/{id}": (R, ""), "PATCH /apps/{id}": (U, "left-out"), "DELETE /desks/{id}": (L, "")}
SRC["act_lr"] = r'''
=== composer.json
{"require":{"laravel/framework":"^10.0"}}
=== routes/web.php
<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\PhotoController;
use App\Http\Controllers\ShotController;
Route::resource('photos', PhotoController::class)->only(['update', 'destroy'])->middleware('auth');
Route::middleware('auth')->group(function () {
    Route::resource('shots', ShotController::class)->only(['update', 'destroy'])->withoutMiddleware('auth');
});
=== app/Http/Controllers/PhotoController.php
<?php
namespace App\Http\Controllers;
use App\Models\Photo;
class PhotoController extends Controller
{
    public function update(Request $request, $id) { Photo::find($id)->update(['name' => $request->input('name')]); }
    public function destroy($id) { Photo::find($id)->delete(); }
}
=== app/Http/Controllers/ShotController.php
<?php
namespace App\Http\Controllers;
use App\Models\Shot;
class ShotController extends Controller
{
    public function update(Request $request, $id) { Shot::find($id)->update(['name' => $request->input('name')]); }
    public function destroy($id) { Shot::find($id)->delete(); }
}
'''
WANT["act_lr"] = {"PUT /photos/{photo}": (R, ""), "DELETE /photos/{photo}": (R, ""), "PUT /shots/{shot}": (P, ""), "DELETE /shots/{shot}": (P, "")}

# ------------------------------------------------------------------ 처리 함수의 이름 · 표시 · 라우트 이름을 보고 빼 주는 검사
SRC["who_lr"] = r'''
=== composer.json
{"require":{"laravel/framework":"^10.0"}}
=== app/Http/Kernel.php
<?php
namespace App\Http;
class Kernel extends HttpKernel
{
    protected $middleware = [
        \App\Http\Middleware\MemberGate::class,
    ];
}
=== app/Http/Middleware/MemberGate.php
<?php
namespace App\Http\Middleware;
use Closure;
use Illuminate\Http\Request;
class MemberGate
{
    public function handle(Request $request, Closure $next)
    {
        if ($request->routeIs('open.*', 'login')) {
            return $next($request);
        }
        if (!session('member_id')) {
            return redirect('/login');
        }
        return $next($request);
    }
}
=== routes/web.php
<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\RowController;
Route::post('/rows/{id}', [RowController::class, 'edit'])->name('rows.edit');
Route::post('/free/rows/{id}', [RowController::class, 'freeEdit'])->name('open.rows.edit');
=== app/Http/Controllers/RowController.php
<?php
namespace App\Http\Controllers;
use App\Models\Row;
class RowController extends Controller
{
    public function edit(Request $request, $id) { Row::find($id)->update(['name' => $request->input('name')]); }
    public function freeEdit(Request $request, $id) { Row::find($id)->update(['name' => $request->input('name')]); }
}
'''
WANT["who_lr"] = {"POST /rows/{id}": (R, ""), "POST /free/rows/{id}": (P, "")}
SRC["who_sp"] = r'''
=== pom.xml
<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
=== src/main/java/app/WebConfig.java
package app;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.*;
@Configuration
public class WebConfig implements WebMvcConfigurer {
    public void addInterceptors(InterceptorRegistry r) { r.addInterceptor(new MemberInterceptor()).addPathPatterns("/**"); }
}
=== src/main/java/app/MemberInterceptor.java
package app;
import javax.servlet.http.*;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
public class MemberInterceptor implements HandlerInterceptor {
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) throws Exception {
        if (!(handler instanceof HandlerMethod)) { return true; }
        HandlerMethod hm = (HandlerMethod) handler;
        if (hm.getMethod().getName().startsWith("open")) { return true; }
        if (req.getSession().getAttribute("memberId") == null) {
            res.sendError(401);
            return false;
        }
        return true;
    }
}
=== src/main/java/app/RowController.java
package app;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/rows")
public class RowController {
    private final RowRepository rows;
    public RowController(RowRepository rows) { this.rows = rows; }
    @PostMapping("/{id}/memo")
    public void memo(@PathVariable Long id, @RequestBody String memo) { rows.updateMemo(id, memo); }
    @DeleteMapping("/{id}")
    public void openDrop(@PathVariable Long id) { rows.deleteById(id); }
}
'''
WANT["who_sp"] = {"POST /rows/{id}/memo": (R, ""), "DELETE /rows/{id}": (P, "")}
SRC["who_dj"] = r'''
=== requirements.txt
django==4.2
=== shop/settings.py
INSTALLED_APPS = ['shop']
MIDDLEWARE = ['shop.gate.LoginGate']
=== shop/gate.py
from django.shortcuts import redirect

def login_exempt(view):
    view.login_exempt = True
    return view

class LoginGate:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view_func, view_args, view_kwargs):
        if getattr(view_func, 'login_exempt', False):
            return None
        if not request.user.is_authenticated:
            return redirect('/login')
        return None
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [path('memo/<int:pk>/edit', views.edit), path('memo/<int:pk>/drop', views.drop)]
=== shop/views.py
from django.http import HttpResponse
from .gate import login_exempt
from .models import Memo

def edit(request, pk):
    Memo.objects.filter(pk=pk).update(text=request.POST['text'])
    return HttpResponse('ok')

@login_exempt
def drop(request, pk):
    Memo.objects.filter(pk=pk).delete()
    return HttpResponse('ok')
'''
WANT["who_dj"] = {"ANY /memo/<int:pk>/edit": (R, ""), "ANY /memo/<int:pk>/drop": (P, "")}
SRC["who_cs"] = r'''
=== app.csproj
<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
=== Program.cs
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();
app.UseMiddleware<KeyGate>();
app.MapControllers();
app.Run();
=== KeyGate.cs
using Microsoft.AspNetCore.Authorization;
public class KeyGate
{
    private readonly RequestDelegate _next;
    public KeyGate(RequestDelegate next) { _next = next; }
    public async Task InvokeAsync(HttpContext context)
    {
        var endpoint = context.GetEndpoint();
        if (endpoint?.Metadata?.GetMetadata<IAllowAnonymous>() != null)
        {
            await _next(context);
            return;
        }
        if (context.Session.GetString("memberId") == null)
        {
            context.Response.StatusCode = 401;
            return;
        }
        await _next(context);
    }
}
=== RowController.cs
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("rows")]
public class RowController : ControllerBase
{
    private readonly AppDb _db;
    public RowController(AppDb db) { _db = db; }
    [HttpPost("{id}")]
    public IActionResult Edit(int id, [FromBody] RowDto d) { var r = _db.Rows.Find(id); r.Name = d.Name; _db.SaveChanges(); return Ok(); }
    [AllowAnonymous]
    [HttpDelete("{id}")]
    public IActionResult Drop(int id) { var r = _db.Rows.Find(id); _db.Rows.Remove(r); _db.SaveChanges(); return Ok(); }
}
'''
WANT["who_cs"] = {"POST /rows/{id}": (R, ""), "DELETE /rows/{id}": (P, "")}
SRC["who_fa"] = r'''
=== requirements.txt
flask
=== app.py
from flask import Flask, request, session, redirect
app = Flask(__name__)

def door(fn):
    fn.is_free = True
    return fn

@app.before_request
def gate():
    view = app.view_functions.get(request.endpoint)
    if view is None or getattr(view, 'is_free', False):
        return
    if 'uid' not in session:
        return redirect('/login')

@app.route('/rows/<int:rid>', methods=['POST'])
def edit(rid):
    db.session.query(Row).filter_by(id=rid).update({'n': request.form['n']})
    return 'ok'

@app.route('/rows/<int:rid>', methods=['DELETE'])
@door
def drop(rid):
    db.session.query(Row).filter_by(id=rid).delete()
    return 'ok'
'''
WANT["who_fa"] = {"POST /rows/<int:rid>": (R, ""), "DELETE /rows/<int:rid>": (P, "")}

def main() -> int:
    from gate_off_test import judge, write
    from analyzer.common import FAULTS
    td, bad, n = tmpdir.make("ca_listed_"), [], 0
    only = sys.argv[1:]
    for name, text in SRC.items():
        if only and name not in only:
            continue
        write(td / name, text)
        del FAULTS[:]
        got = judge(td / name, td / ("cache_" + name))
        if only:
            print(name, *(f"\n  {k:34} {v}" for k, v in got.items()), sep="")
        for k, (st, kind) in WANT[name].items():
            n += 1
            have = got.get(k)
            if have is None:
                bad.append(f"{name}: {k} 를 찾지 못함 (찾은 것: {', '.join(got)})")
            elif have[0] != st or (kind not in have[1] if kind else have[1]):
                bad.append(f"{name}: {k} — {st} {kind or '(말 없음)'} 이어야 하는데 {have}")
        if FAULTS:
            bad.append(f"{name}: 분석 중 실패 {FAULTS[:2]}")
    print("\n".join(bad))
    print(f"기능마다 다르게 거는 검사: 묶음 {len(only or SRC)}개, 주소 {n}개 가운데 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
