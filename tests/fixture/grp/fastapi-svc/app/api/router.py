from fastapi import APIRouter, Depends
from app.core.security import get_current_user
from app.api.v1 import auth, users, items, pricing

api_router = APIRouter()
v1_public = APIRouter(prefix="/v1")
v1_protected = APIRouter(
    prefix="/v1",
    dependencies=[Depends(get_current_user)],
)
v1_public.include_router(auth.router, prefix="/auth", tags=["auth"])
v1_protected.include_router(users.router, prefix="/users", tags=["users"])
v1_protected.include_router(items.router, prefix="/items")
v1_protected.include_router(pricing.router, prefix="/pricing-lab")
api_router.include_router(v1_public)
api_router.include_router(v1_protected)
