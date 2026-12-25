"""FastAPI backend.  Run:  uvicorn app.main:app --reload"""
import json
import os
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

from . import combine, db

HERE = Path(__file__).parent
app = FastAPI(title="ScamShield BD", docs_url="/api/docs", openapi_url="/api/openapi.json")

if os.environ.get("VERCEL"):
    # Vercel only lets us write to /tmp, and wipes it now and then. Start with the
    # labelled demo rows so that the dashboard is not empty in a presentation.
    os.environ.setdefault("SCAMSHIELD_DB", "/tmp/scamshield.db")
    demo_file = HERE / "demo_rows.json"
    if demo_file.exists() and not Path(db.db_path()).exists():
        from .demo import rows_from_file
        db.add_rows(rows_from_file(demo_file))


class CheckInput(BaseModel):
    text: str = Field(max_length=5000)

    @field_validator("text")
    @classmethod
    def not_empty(cls, value):
        if not value.strip():
            raise ValueError("Paste a message or a link first")
        return value


@app.post("/api/check")
def check(body: CheckInput):
    result = combine.check(body.text)
    db.save(result)
    return result


@app.get("/api/stats")
def stats(days: Literal["0", "7", "30", "90"] = "30"):
    return db.stats(int(days))


@app.get("/api/results")
def results():
    path = HERE / "results.json"
    if not path.exists():
        raise HTTPException(404, "Run evaluate.py first")
    return json.loads(path.read_text(encoding="utf-8"))


@app.get("/api/health")
def health():
    return {"ok": True, "ml_model": combine.model is not None}
