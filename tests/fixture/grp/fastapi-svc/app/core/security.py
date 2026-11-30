import jwt
from fastapi import Depends, HTTPException, Request

def get_current_user(request: Request):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    try:
        return jwt.decode(token, "k", algorithms=["HS256"])
    except Exception:
        raise HTTPException(status_code=401)
