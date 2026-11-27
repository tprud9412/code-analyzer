from fastapi import FastAPI
from app.services.cmd import run_cmd

app = FastAPI()


@app.get("/lab/py")
def handler(c: str):
    run_cmd(c)
