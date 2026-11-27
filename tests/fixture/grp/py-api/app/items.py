from fastapi import APIRouter, Depends
from sqlalchemy import text

router = APIRouter()

@router.get("/items/search")
def search(q: str, user=Depends(get_current_user)):
    return db.execute(text(f"SELECT * FROM items WHERE name = '{q}'"))
