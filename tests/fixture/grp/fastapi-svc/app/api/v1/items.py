from fastapi import APIRouter, Depends
from sqlalchemy import text

router = APIRouter()
ALLOWED_SORTS = {"name": "i.name", "price": "i.price", "new": "i.created_at DESC"}

@router.get("/")
def list_items(sort: str = "name", ids: str = "", q: str = "", db=Depends(lambda: None)):
    order = ALLOWED_SORTS.get(sort, "i.name")
    id_list = [int(x) for x in ids.split(",") if x]
    placeholders = ", ".join(f":id{i}" for i in range(len(id_list)))
    params = {f"id{i}": v for i, v in enumerate(id_list)}
    params["q"] = f"%{q}%"
    sql = f"SELECT * FROM items i WHERE i.id IN ({placeholders}) AND i.name LIKE :q ORDER BY {order}"
    return db.execute(text(sql), params).fetchall()

@router.get("/by-sort")
def by_sort(sort: str = "name", db=Depends(lambda: None)):
    col = ALLOWED_SORTS[sort]
    return db.execute(text(f"SELECT * FROM items i ORDER BY {col}")).fetchall()

@router.get("/unsafe")
def unsafe(name: str, db=Depends(lambda: None)):
    return db.execute(text(f"SELECT * FROM items WHERE name = '{name}'")).fetchall()
