from fastapi import APIRouter, Request
from slowapi import Limiter
from slowapi.util import get_remote_address

router = APIRouter()
limiter = Limiter(key_func=get_remote_address)

@router.post("/refresh")
@limiter.limit("10/minute")
def refresh(request: Request, refresh_token: str):
    return {"access": refresh_token}

@router.post("/logout")
def logout(request: Request):
    return {"ok": True}
