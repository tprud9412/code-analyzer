from fastapi import APIRouter, Depends
from sqlalchemy import text

router = APIRouter()

@router.put("/{user_id}/nickname")
def set_nickname(user_id: int, nickname: str, db=Depends(lambda: None)):
    db.execute(text("UPDATE users SET nickname = :n WHERE id = :id"), {"n": nickname, "id": user_id})
    db.commit()
    return {"ok": True}
