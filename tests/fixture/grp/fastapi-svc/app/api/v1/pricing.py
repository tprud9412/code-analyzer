import httpx
from fastapi import APIRouter, HTTPException

router = APIRouter()
BASE_URL = "https://rates.example-bank.com"
SERVICE_CATALOG = {"fx": "fx-rates", "gold": "gold-price", "bond": "bond-yield"}

@router.get("/official-rates")
def official_rates(service_code: str):
    if service_code not in SERVICE_CATALOG:
        raise HTTPException(status_code=400)
    path = SERVICE_CATALOG[service_code]
    r = httpx.get(f"{BASE_URL}/v1/{path}", timeout=5)
    return r.json()

@router.get("/proxy")
def proxy(url: str):
    return httpx.get(url).text
