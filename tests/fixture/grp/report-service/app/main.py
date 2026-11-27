import os
from fastapi import FastAPI

app = FastAPI()

def build(name):
    cmd = "gen-report --name " + name
    os.system(cmd)

@app.get("/internal/report")
def report(name: str):
    build(name)
    return {"ok": True}
