"""Run:  uvicorn patchguard.web:app --host 0.0.0.0 --port 8000"""
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .service import scan_text

WEB = Path(__file__).resolve().parent.parent / "web"
app = FastAPI(title="Patchwright", docs_url=None, redoc_url=None)


class ScanRequest(BaseModel):
    text: str
    filename: str = "pasted.py"


@app.post("/api/scan")
def scan(req: ScanRequest) -> dict:
    try:
        return scan_text(req.text, req.filename)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/health")
def health() -> dict:
    return {"ok": True}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(WEB / "index.html")
