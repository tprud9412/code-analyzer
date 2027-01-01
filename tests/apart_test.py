"""로그인한 사람이 나오는 줄이 요청이 보낸 번호와 정말 묶여 있는가. 이름만 나란히 적은 것은 주인 확인이 아니다 (모두 지어낸 코드다)

  상관없는 조회  me = Member.get(user=나); course = Course.get(pk=보낸 번호). 내 회원 정보를 찾은 것은 그 강좌의 주인을 본 것이 아니다
  나란히 싣기    render("order.html", order=Order.query.get(보낸 번호), user=나). 화면에 나를 함께 넘겨도 조건이 되지 않는다
  보여 주기만    if (order.owner === 나) mine = true; render({ order, mine }). 고치기 단추를 보일지만 정하고 주문은 누구에게나 준다
  이어서 찾기    course.org.member_set.filter(user=나).exists(). 찾은 기록에서 이어 부른 조회는 그 번호와 묶인 확인이다
  로그인만 보기  관리 기능에 단 @PreAuthorize("isAuthenticated()") 는 로그인했는지만 본다. 관리자인지 본 것이 아니다
  쓰지 않는 번호  한 클래스가 /orders 와 /orders/{번호} 를 함께 맡아 인자로 적기만 한 번호는 아무것도 고르지 않는다
  모델에 대고    Order.query.get(번호) · Order.get(id=번호) · session.execute(select(Order).where(…)). 파이썬 ORM 마다 다른 찾기도 찾기다

  python tests/apart_test.py
"""
import contextlib
import io
import json
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402
from analyzer.code import run  # noqa: E402
from apart_samples import SRC  # noqa: E402

# 저장소 → 물어야 하는 주소의 첫 마디들(또는 메서드). 나머지는 막은 것이라 묻지 않아야 한다. 적지 않은 저장소는 이름이 o 로 끝나는 주소가 열린 것, c 로 끝나는 주소가 막은 것이다
OPEN = {"school": "abcdefqr", "node18": "ae", "lara18": "a", "rails18": "a", "go18": "a", "java18": "a",
        "flask19": "abc", "django19": "de", "node19": "fgh", "lara19": "ij", "rails19": "k", "go19": "m", "java19": "l", "unread": ("DELETE",)}

FLASK = """from flask import Flask, abort, jsonify
from flask_login import LoginManager, current_user, login_required
{more}

app = Flask(__name__)
login_manager = LoginManager(app)
{model}
"""
FAST = """import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
{more}

from .users import KEY, User, find_user

app = FastAPI()
{model}

async def current_user(authorization: str = Header()):
    claims = jwt.decode(authorization, KEY, algorithms=["HS256"])
    user = await find_user(claims["sub"])
    if user is None:
        raise HTTPException(status_code=401)
    return user
"""
VIEW = """

@app.route("/{n}{k}/<int:order_id>")
@login_required
def view_{n}{k}(order_id):
    order = {find}
{check}    return jsonify({{"total": order.total}})
"""
ROUTE = """

@app.get("/{n}{k}/{{order_id}}")
async def view_{n}{k}(order_id: int, user: User = Depends(current_user)):
    order = {find}
{check}    return {{"total": order.total}}
"""
USERS = 'KEY = "x"\n\n\nclass User:\n    id: int\n\n\nasync def find_user(sub):\n    return None\n'
# ORM 마다 번호로 찾는 꼴: 저장소 → (필요한 것, 불러오기, 모델, 찾는 꼴들)
ORMS = {
    "flask_sqlalchemy": ("flask\nflask-login\nflask-sqlalchemy\n", "from flask_sqlalchemy import SQLAlchemy\nfrom sqlalchemy import select\nfrom sqlalchemy.orm import joinedload",
                         "db = SQLAlchemy(app)\n\n\nclass Order(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n    user_id = db.Column(db.Integer)\n    total = db.Column(db.Integer)",
                         ["Order.query.get(order_id)", "Order.query.options(joinedload(Order.lines)).get(order_id)", "Order.query.with_for_update().get(order_id)",
                          "db.session.execute(select(Order).where(Order.id == order_id)).scalar_one()", "db.session.execute(db.select(Order).where(Order.id == order_id)).scalar_one()",
                          "db.session.scalars(select(Order).filter_by(id=order_id)).first()", "db.get_or_404(Order, order_id)", "db.session.get(Order, order_id)",
                          "Order.query.filter(Order.id == order_id).one()", "Order.query.filter_by(id=order_id).first_or_404()", "db.session.query(Order).options(joinedload(Order.lines)).get(order_id)"]),
    "peewee": ("flask\nflask-login\npeewee\n", "from peewee import IntegerField, Model", "\n\nclass Order(Model):\n    user_id = IntegerField()\n    total = IntegerField()",
               ["Order.get(Order.id == order_id)", "Order.get_by_id(order_id)", "Order.get_or_none(Order.id == order_id)", "Order.get(id=order_id)", "Order.select().where(Order.id == order_id).get()"]),
    "mongoengine": ("flask\nflask-login\nmongoengine\n", "from mongoengine import Document, IntField", "\n\nclass Order(Document):\n    user_id = IntField()\n    total = IntField()",
                    ["Order.objects.get(id=order_id)", "Order.objects(id=order_id).first()", "Order.objects.get_or_404(id=order_id)"]),
    "tortoise": ("fastapi\ntortoise-orm\npyjwt\n", "from tortoise import fields\nfrom tortoise.models import Model", "\n\nclass Order(Model):\n    id = fields.IntField(pk=True)\n    user_id = fields.IntField()\n    total = fields.IntField()",
                 ["await Order.get(id=order_id)", "await Order.get_or_none(id=order_id)", "await Order.filter(id=order_id).first()", "await Order.get(pk=order_id).prefetch_related('lines')"]),
    "beanie": ("fastapi\nbeanie\npyjwt\n", "from beanie import Document", "\n\nclass Order(Document):\n    user_id: int\n    total: int", ["await Order.get(order_id)", "await Order.find_one(Order.id == order_id)"]),
    "sqlmodel": ("fastapi\nsqlmodel\npyjwt\n", "from sqlmodel import Field, Session, SQLModel, create_engine, select", "engine = create_engine('sqlite://')\n\n\nclass Order(SQLModel, table=True):\n    id: int = Field(primary_key=True)\n    user_id: int\n    total: int",
                 ["Session(engine).get(Order, order_id)", "Session(engine).exec(select(Order).where(Order.id == order_id)).one()"]),
}
CONFIGS = "from flask import Flask, jsonify\nfrom flask_login import LoginManager, current_user, login_required\n\napp = Flask(__name__)\nlogin_manager = LoginManager(app)\n\n\nclass Config:\n    pass\n\n\nclass Labels(dict):\n    pass\n" \
          "\n\n@app.route('/c/<int:label_id>')\n@login_required\ndef label(label_id):\n    return jsonify({'label': Labels.get(label_id), 'theme': Config.get(label_id), 'me': current_user.name})\n"

UNREAD = """from django.urls import path
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Order


class OrderView(APIView):
    permission_classes = [IsAuthenticated]

    def put(self, request, order_id=None):
        order = Order.objects.get(id=order_id)
        if order.user != request.user:
            return Response(status=403)
        order.note = request.data["note"]
        order.save()
        return Response({"id": order.id})

    def post(self, request, order_id=None):
        \"\"\"주문을 새로 만든다. order_id 는 고칠 때만 쓴다\"\"\"
        order = Order.objects.create(user=request.user, note=request.data["note"])
        return Response({"id": order.id})

    def delete(self, request, order_id=None):
        Order.objects.filter(id=order_id).delete()
        return Response(status=204)


urlpatterns = [path("orders/<int:order_id>", OrderView.as_view())]
"""
MODELS = "from django.db import models\n\n\nclass Order(models.Model):\n    user = models.ForeignKey('auth.User', on_delete=models.CASCADE)\n    note = models.TextField()\n"


def made() -> dict:
    """ORM 마다 막은 것(c)과 막지 않은 것(o)을 짝으로 적은 저장소들"""
    out = {}
    for name, (needs, more, model, finds) in ORMS.items():
        flask = needs.startswith("flask")
        head, body, no, me = (FLASK, VIEW, "abort(403)", "current_user") if flask else (FAST, ROUTE, "raise HTTPException(status_code=403)", "user")
        text = head.format(more=more, model=model)
        for i, find in enumerate(finds):
            for k in "oc":
                text += body.format(n=chr(97 + i), k=k, find=find, check=f"    if order.user_id != {me}.id:\n        {no}\n" if k == "c" else "")
        out[name] = {"requirements.txt": needs, "app/main.py" if not flask else "main.py": text, **({} if flask else {"app/users.py": USERS, "app/__init__.py": ""})}
    return {**out, "not_a_model": {"requirements.txt": "flask\nflask-login\n", "app.py": CONFIGS},
            "unread": {"requirements.txt": "django\ndjangorestframework\n", "manage.py": "import django\n", "shop/__init__.py": "", "shop/urls.py": UNREAD, "shop/models.py": MODELS}}


def main() -> int:
    td, every = tmpdir.make("ca_apart_"), {**SRC, **made()}
    for repo, files in every.items():
        for name, text in files.items():
            p = td / "src" / repo / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
    bad, got = [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만", "[blind]"))], {}
    for f in ("candidates_low", "authz_inventory", "candidates"):
        for c in json.loads((td / "out" / f"{f}.json").read_text(encoding="utf-8")):
            if c.get("type") == "AUTHZ":
                got[(c["repo"], c["entry"]["method"], c["entry"]["path"])] = f == "candidates", c["flags"]
    n = [0, 0]
    for (repo, how, path), (asked, flags) in sorted(got.items()):
        parts = path.replace(".", "/").split("/")
        want = bool({next(x for x in parts if x and x != "api"), how} & set(OPEN[repo])) if repo in OPEN else any(len(x) == 2 and x[1] == "o" for x in parts)
        n[want] += 1
        if asked != want:
            bad.append(f"{repo} {how} {path}: {'물어야 하는데 묻지 않는다' if want else '막은 것인데 묻는다'} {flags}")
    for repo in every:
        if not any(r == repo for r, _m, _p in got):
            bad.append(f"{repo}: 진입점이 하나도 없다")
    print("\n".join(["실패:", *bad]) if bad else f"통과: 나를 함께 적었을 뿐 묶이지 않은 주소 {n[1]}곳은 묻고, 묶어서 막은 주소 {n[0]}곳은 묻지 않는다")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
