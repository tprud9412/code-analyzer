"""livewire_test 가 분석하는 작은 저장소. 자리마다 표시를 달아 둔다 (tests/marked.py 의 규칙과 같다).

IDOR 표시: 이 함수에는 '남의 번호를 넣을 수 있다' 는 후보가 나와야 한다(# 대신 // MINE: 이름) · 나오면 안 된다(// SAFE: 이름)"""

SRC = {
    "lw/composer.json": '{"require": {"laravel/framework": "^11.0", "livewire/livewire": "^3.5"}}\n',
    "lw/routes/web.php": r"""<?php

use App\Http\Controllers\ShopController;
use App\Livewire\Admin\Users as AdminUsers;
use App\Livewire\Orders;
use App\Livewire\Search;
use Illuminate\Support\Facades\Route;

Route::get('/search', Search::class)->name('search');
Route::get('/shop', [ShopController::class, 'index']);
Route::view('/about', 'about');

Route::middleware(['auth'])->group(function () {
    Route::get('/orders/{order}', Orders\Show::class);
    Route::get('/orders/{order}/items', Orders\Items::class);
    Route::get('/profile', \App\Livewire\Profile::class);
    Route::view('/home', 'home');
});
Route::get('/admin/users', AdminUsers::class)->middleware(['auth', 'can:admin']);
Route::livewire('/wizard', 'wizard');
""",
    "lw/app/Http/Controllers/ShopController.php": r"""<?php

namespace App\Http\Controllers;

class ShopController extends Controller
{
    public function index()
    {
        return view('shop.index', ['title' => 'Shop']);
    }
}
""",
    "lw/app/Models/Order.php": r"""<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Order extends Model
{
    protected $guarded = [];
}
""",
    "lw/app/Models/OrderItem.php": r"""<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class OrderItem extends Model
{
    protected $guarded = [];
}
""",
    "lw/app/Services/Mailer.php": r"""<?php

namespace App\Services;

class Mailer
{
    public function send(string $to, string $text): void
    {
        mail($to, 'order', $text);
    }
}
""",
    "lw/app/Enums/Tab.php": r"""<?php

namespace App\Enums;

enum Tab: string
{
    case Open = 'open';
    case Closed = 'closed';
}
""",
    "lw/app/Traits/Sorts.php": r"""<?php

namespace App\Traits;

use Illuminate\Support\Facades\DB;

trait Sorts
{
    public $sortField = 'id';

    public function sortBy($field)
    {
        $this->sortField = $field;
    }

    public function sorted()
    {
        return DB::select('select * from goods order by ' . $this->sortField); // RUN:SQLI trait_field
    }

    public function topOf($kind)
    {
        return DB::select("select * from goods where kind = '" . $kind . "'"); // RUN:SQLI trait_arg
    }
}
""",
    # 우리 쪽 바탕 클래스를 한 번 거쳐 물려받는다
    "lw/app/Livewire/Component.php": r"""<?php

namespace App\Livewire;

use Illuminate\Support\Facades\DB;

abstract class Component extends \Livewire\Component
{
    public function paginationView()
    {
        return 'components.pagination';
    }

    public function noteOf($word)
    {
        return DB::select("select * from notes where word = '" . $word . "'"); // RUN:SQLI base_arg
    }

    protected function inner($word)
    {
        return DB::select("select * from notes where word = '" . $word . "'"); // NOT:SQLI base_hidden
    }
}
""",
    "lw/app/Livewire/Search.php": r"""<?php

namespace App\Livewire;

use App\Enums\Tab;
use App\Services\Mailer;
use App\Traits\Sorts;
use Illuminate\Support\Facades\DB;
use Livewire\Attributes\Computed;
use Livewire\Attributes\Locked;
use Livewire\Attributes\On;
use Livewire\Attributes\Url;
use Livewire\WithPagination;

class Search extends Component
{
    use Sorts, WithPagination;

    public $sort = 'name';

    #[Url]
    public string $term = '';

    #[Locked]
    public $table = 'goods';

    public int $size = 10;

    public ?Tab $tab = null;

    public array $filter = [];

    protected $column = 'id';

    public static $seen = 'x';

    public function mount()
    {
        $this->column = 'name';
        DB::select("select count(*) from goods order by " . $this->sort); // NOT:SQLI at_mount
    }

    public function byName($name)
    {
        return DB::select("select * from goods where name = '" . $name . "'"); // RUN:SQLI action_arg
    }

    public function bySize(int $size)
    {
        return DB::select("select * from goods where size = " . $size); // NOT:SQLI action_int
    }

    public function byTerm()
    {
        return DB::select("select * from goods where name = '" . $this->term . "'"); // RUN:SQLI action_prop
    }

    public function byTable()
    {
        return DB::select("select * from " . $this->table); // NOT:SQLI locked_prop
    }

    public function byColumn()
    {
        return DB::select("select * from goods order by " . $this->column); // NOT:SQLI protected_prop
    }

    public function byLimit()
    {
        return DB::select("select * from goods limit " . $this->size); // NOT:SQLI int_prop
    }

    public function byStatic()
    {
        return DB::select("select * from goods order by " . self::$seen); // NOT:SQLI static_prop
    }

    public function byFilter()
    {
        return DB::select("select * from goods where kind = '" . $this->filter['kind'] . "'"); // RUN:SQLI array_prop
    }

    public function byOwn()
    {
        $this->sort = 'name';
        return DB::select("select * from goods order by " . $this->sort); // NOT:SQLI overwritten_prop
    }

    public function byChoice()
    {
        if (! in_array($this->sort, ['name', 'price'], true)) {
            return [];
        }
        return DB::select("select * from goods order by " . $this->sort); // NOT:SQLI checked_prop
    }

    public function byClosure()
    {
        return DB::transaction(function () {
            return DB::select("select * from goods order by " . $this->sort); // RUN:SQLI closure_prop
        });
    }

    public function updatedTerm($value)
    {
        DB::insert("insert into words values ('" . $value . "')"); // RUN:SQLI hook_value
    }

    public function updated($name, $value)
    {
        DB::insert("insert into changes values ('" . $value . "')"); // RUN:SQLI any_hook_value
    }

    public function updatedNothing($value)
    {
        DB::insert("insert into words values ('" . $value . "')"); // NOT:SQLI hook_of_nothing
    }

    #[On('goods-changed')]
    public function reload($word)
    {
        DB::select("select * from goods where name = '" . $word . "'"); // RUN:SQLI event_arg
    }

    public function notify(Mailer $mailer, $text)
    {
        $mailer->send('shop@example.test', 'x');
        system('logger ' . $text); // RUN:CMDI action_second_arg
    }

    #[Computed]
    public function rows()
    {
        return DB::select("select * from goods where name like '%" . $this->term . "%'"); // RUN:SQLI computed_prop
    }

    protected function hidden($word)
    {
        DB::select("select * from goods where name = '" . $word . "'"); // NOT:SQLI hidden_arg
    }

    private function part()
    {
        return DB::select("select * from goods order by " . $this->sort); // RUN:SQLI called_from_render
    }

    public static function make($word)
    {
        return DB::select("select * from goods where name = '" . $word . "'"); // NOT:SQLI static_method
    }

    public function render()
    {
        $this->part();
        return view('livewire.search', ['rows' => DB::select("select * from goods order by " . $this->sort)]); // RUN:SQLI render_prop
    }
}
""",
    "lw/app/Livewire/Orders/Show.php": r"""<?php

namespace App\Livewire\Orders;

use App\Livewire\Component;
use App\Models\Order;
use App\Models\OrderItem;

class Show extends Component
{
    public $orderId;

    public $paid;

    public function mount(Order $order)
    {
        $this->authorize('view', $order);
        $this->orderId = $order->id;
    }

    public function cancel() // MINE: cancel
    {
        Order::findOrFail($this->orderId)->delete();
    }

    public function removeItem($id) // MINE: removeItem
    {
        OrderItem::findOrFail($id)->delete();
    }

    public function dropItem($id) // SAFE: dropItem
    {
        auth()->user()->items()->findOrFail($id)->delete();
    }

    public function close(Order $order) // MINE: close
    {
        $order->update(['closed' => true]);
    }

    public function finish(Order $order) // SAFE: finish
    {
        $this->authorize('update', $order);
        $order->update(['closed' => true]);
    }

    public function render()
    {
        return view('livewire.orders.show');
    }
}
""",
    # 같은 이름의 클래스가 폴더마다 있다. 여기는 번호를 잠갔다
    "lw/app/Livewire/Orders/Items.php": r"""<?php

namespace App\Livewire\Orders;

use App\Livewire\Component;
use App\Models\Order;
use Livewire\Attributes\Locked;

class Items extends Component
{
    #[Locked]
    public $orderId;

    public Order $order;

    public $first;

    public function mount(Order $order)
    {
        $this->authorize('view', $order);
        $this->order = $order;
        $this->orderId = $order->id;
        $this->first = Order::where('user_id', auth()->id())->first();
    }

    public function empty() // SAFE: empty
    {
        Order::findOrFail($this->orderId)->delete();
    }

    public function mark() // SAFE: mark
    {
        $this->order->update(['seen' => true]);
    }

    public function star() // SAFE: star
    {
        Order::findOrFail($this->first->id)->update(['star' => true]);
    }

    public function render()
    {
        return view('livewire.orders.items');
    }
}
""",
    "lw/app/Livewire/Forms/ProfileForm.php": r"""<?php

namespace App\Livewire\Forms;

use Illuminate\Support\Facades\DB;
use Livewire\Attributes\Locked;
use Livewire\Attributes\Validate;
use Livewire\Form;

class ProfileForm extends Form
{
    #[Validate('required')]
    public $nick = '';

    #[Locked]
    public $code = '';

    public function store()
    {
        DB::update("update users set nick = '" . $this->nick . "'"); // RUN:SQLI form_field
        DB::update("update users set code = '" . $this->code . "'"); // NOT:SQLI form_locked
    }
}
""",
    "lw/app/Livewire/Profile.php": r"""<?php

namespace App\Livewire;

use App\Livewire\Forms\ProfileForm;
use Illuminate\Support\Facades\DB;

class Profile extends Component
{
    public ProfileForm $form;

    public function save()
    {
        $this->form->store();
        DB::insert("insert into log values ('" . $this->form->nick . "')"); // RUN:SQLI form_from_outside
    }

    public function render()
    {
        return view('livewire.profile');
    }
}
""",
    "lw/app/Livewire/Admin/Users.php": r"""<?php

namespace App\Livewire\Admin;

use App\Livewire\Component;
use Illuminate\Support\Facades\DB;

class Users extends Component
{
    public $word = '';

    public function find()
    {
        return DB::select("select * from users where name = '" . $this->word . "'"); // RUN:SQLI admin_prop
    }

    public function render()
    {
        return view('livewire.admin.users');
    }
}
""",
    # 화면 안에 끼워 넣은 컴포넌트들
    "lw/app/Livewire/Cart.php": r"""<?php

namespace App\Livewire;

class Cart extends Component
{
    public $coupon = '';

    public function apply()
    {
        session(['coupon' => $this->coupon]);
    }

    public function render()
    {
        return view('livewire.cart');
    }
}
""",
    "lw/app/Livewire/NavMenu.php": r"""<?php

namespace App\Livewire;

class NavMenu extends Component
{
    public function open($name)
    {
        session(['menu' => $name]);
    }

    public function render()
    {
        return view('livewire.nav-menu');
    }
}
""",
    "lw/app/Livewire/Bell.php": r"""<?php

namespace App\Livewire;

class Bell extends Component
{
    public function ring($id)
    {
        session(['bell' => $id]);
    }

    public function render()
    {
        return view('livewire.bell');
    }
}
""",
    "lw/app/Livewire/Greeter.php": r"""<?php

namespace App\Livewire;

class Greeter extends Component
{
    public function hello($id)
    {
        session(['hello' => $id]);
    }

    public function render()
    {
        return view('livewire.greeter');
    }
}
""",
    # 다른 컴포넌트의 화면 안에, 이름을 변수로 적어 놓인다
    "lw/app/Livewire/Wizard.php": r"""<?php

namespace App\Livewire;

use App\Livewire\Steps\Address;
use App\Livewire\Steps\Pay;

class Wizard extends Component
{
    public int $step = 0;

    protected array $steps = [Address::class, Pay::class];

    public function next()
    {
        $this->step++;
    }

    public function component(): string
    {
        return $this->steps[$this->step];
    }

    public function render()
    {
        return view('livewire.wizard');
    }
}
""",
    "lw/app/Livewire/Steps/Address.php": r"""<?php

namespace App\Livewire\Steps;

use App\Livewire\Component;

class Address extends Component
{
    public $zip = '';

    public function store()
    {
        session(['zip' => $this->zip]);
    }

    public function render()
    {
        return view('livewire.steps.address');
    }
}
""",
    "lw/app/Livewire/Steps/Pay.php": r"""<?php

namespace App\Livewire\Steps;

use App\Livewire\Component;

class Pay extends Component
{
    public $card = '';

    public function store()
    {
        session(['card' => $this->card]);
    }

    public function render()
    {
        return view('livewire.steps.pay');
    }
}
""",
    # 아무 화면에도 놓이지 않았다
    "lw/app/Livewire/Lonely.php": r"""<?php

namespace App\Livewire;

class Lonely extends Component
{
    public function go($id)
    {
        session(['go' => $id]);
    }

    public function render()
    {
        return view('livewire.lonely');
    }
}
""",
    # 이름만 비슷한 것: 화면 조각(blade 컴포넌트)은 요청으로 움직일 수 없다
    "lw/app/View/Components/Alert.php": r"""<?php

namespace App\View\Components;

use Illuminate\Support\Facades\DB;
use Illuminate\View\Component;

class Alert extends Component
{
    public $kind = 'info';

    public function wide($name)
    {
        return DB::select("select * from alerts where name = '" . $name . "'"); // NOT:SQLI blade_component
    }

    public function render()
    {
        return view('components.alert', ['rows' => DB::select("select * from alerts where kind = '" . $this->kind . "'")]); // NOT:SQLI blade_component_prop
    }
}
""",
    "lw/config/livewire.php": "<?php\n\nreturn [\n    'class_namespace' => 'App\\\\Livewire',\n    'layout' => 'layouts.app',\n];\n",
    "lw/resources/views/layouts/app.blade.php": """<html>
<body>
    @include('partials.nav')
    <main>{{ $slot ?? '' }} @yield('content')</main>
</body>
</html>
""",
    "lw/resources/views/partials/nav.blade.php": """<nav>
    @if(auth()->check())
        <livewire:bell />
    @else
        <livewire:greeter />
    @endif
    {{-- <livewire:lonely /> --}}
</nav>
""",
    "lw/resources/views/home.blade.php": """@extends('layouts.member')
@section('content')
    <h1>Home</h1>
    @livewire('nav-menu', ['wide' => true])
@endsection
""",
    "lw/resources/views/layouts/member.blade.php": "<html><body>@yield('content')</body></html>\n",
    "lw/resources/views/about.blade.php": "<h1>About</h1>\n",
    "lw/resources/views/shop/index.blade.php": """@extends('layouts.member')
@section('content')
    <livewire:cart :wide="true" />
@endsection
""",
    "lw/resources/views/livewire/search.blade.php": '<div><input wire:model.live="term"><button wire:click="byName(\'x\')">Find</button></div>\n',
    "lw/resources/views/livewire/orders/show.blade.php": '<div><button wire:click="cancel">Cancel</button></div>\n',
    "lw/resources/views/livewire/orders/items.blade.php": "<div></div>\n",
    "lw/resources/views/livewire/profile.blade.php": '<form wire:submit="save"><input wire:model="form.nick"></form>\n',
    "lw/resources/views/livewire/admin/users.blade.php": "<div></div>\n",
    "lw/resources/views/livewire/cart.blade.php": "<div></div>\n",
    "lw/resources/views/livewire/nav-menu.blade.php": "<div></div>\n",
    "lw/resources/views/livewire/bell.blade.php": "<div></div>\n",
    "lw/resources/views/livewire/greeter.blade.php": "<div></div>\n",
    "lw/resources/views/livewire/lonely.blade.php": "<div></div>\n",
    "lw/resources/views/livewire/wizard.blade.php": "<div>@livewire($this->component(), ['step' => $step], key($step))</div>\n",
    "lw/resources/views/livewire/steps/address.blade.php": "<div></div>\n",
    "lw/resources/views/livewire/steps/pay.blade.php": "<div></div>\n",
}

# (메서드, 주소, 로그인): REQUIRED · UNKNOWN(로그인 없이 열린다) · "?"(어느 화면에 놓였는지 모른다)
WANT = [
    ("GET", "/search", "UNKNOWN"), ("GET", "/shop", "UNKNOWN"), ("GET", "/about", "UNKNOWN"), ("GET", "/home", "REQUIRED"), ("GET", "/orders/{order}", "REQUIRED"),
    ("GET", "/orders/{order}/items", "REQUIRED"), ("GET", "/profile", "REQUIRED"), ("GET", "/admin/users", "REQUIRED"), ("GET", "/wizard", "UNKNOWN"),
    *((("POST", "/livewire/update#search." + x, "UNKNOWN")) for x in ("byName", "bySize", "byTerm", "byTable", "byColumn", "byLimit", "byStatic", "byFilter", "byOwn", "byChoice", "byClosure", "$term", "$*",
                                                                 "reload", "notify", "$refresh", "sortBy", "sorted", "topOf", "noteOf")),
    *((("POST", "/livewire/update#orders.show." + x, "REQUIRED")) for x in ("cancel", "removeItem", "dropItem", "close", "finish", "$refresh")),
    *((("POST", "/livewire/update#orders.items." + x, "REQUIRED")) for x in ("empty", "mark", "star", "$refresh")),
    ("POST", "/livewire/update#profile.save", "REQUIRED"), ("POST", "/livewire/update#profile.$refresh", "REQUIRED"),
    ("POST", "/livewire/update#admin.users.find", "REQUIRED"), ("POST", "/livewire/update#admin.users.$refresh", "REQUIRED"),
    ("POST", "/livewire/update#cart.apply", "UNKNOWN"), ("POST", "/livewire/update#cart.$refresh", "UNKNOWN"),
    ("POST", "/livewire/update#nav-menu.open", "REQUIRED"), ("POST", "/livewire/update#nav-menu.$refresh", "REQUIRED"),
    ("POST", "/livewire/update#bell.ring", "REQUIRED"), ("POST", "/livewire/update#bell.$refresh", "REQUIRED"),
    ("POST", "/livewire/update#greeter.hello", "UNKNOWN"), ("POST", "/livewire/update#greeter.$refresh", "UNKNOWN"),
    ("POST", "/livewire/update#wizard.next", "UNKNOWN"), ("POST", "/livewire/update#wizard.component", "UNKNOWN"), ("POST", "/livewire/update#wizard.$refresh", "UNKNOWN"),
    ("POST", "/livewire/update#steps.address.store", "UNKNOWN"), ("POST", "/livewire/update#steps.address.$refresh", "UNKNOWN"),
    ("POST", "/livewire/update#steps.pay.store", "UNKNOWN"), ("POST", "/livewire/update#steps.pay.$refresh", "UNKNOWN"),
    ("POST", "/livewire/update#lonely.go", "?"), ("POST", "/livewire/update#lonely.$refresh", "?"),
    # 바탕 클래스의 public 메서드는 물려받은 컴포넌트마다 부를 수 있다. 바탕 클래스 자신은 화면에 놓을 수 없다
    *((("POST", f"/livewire/update#{x}.noteOf", "REQUIRED")) for x in ("orders.show", "orders.items", "profile", "admin.users", "nav-menu", "bell")),
    *((("POST", f"/livewire/update#{x}.noteOf", "UNKNOWN")) for x in ("cart", "greeter", "wizard", "steps.address", "steps.pay")), ("POST", "/livewire/update#lonely.noteOf", "?"),
]
