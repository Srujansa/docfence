"""
DocFence Round 3 Live Web Console & API (FastAPI)
Serves static/index.html + full JSON API:
  POST /api/inspect_pdf     - Upload any PDF (uncompressed or FlateDecode compressed!)
  POST /api/inspect_text    - Scan arbitrary text/HTML/Unicode/Base64/confusables
  GET  /api/sample/{name}   - Download or load built-in sample PDFs
  POST /api/sample_inspect  - Run DocFence directly on a built-in sample PDF
  POST /api/action_gate     - Test the simple send/delete/share approval gate
  POST /api/canary_check    - Test canary token prompt-leak detection
  GET  /api/eval            - Get measured dev + held-out eval results
  POST /api/run_eval        - Re-run eval_harness.py live
  GET  /api/audit           - Recent scan audit log
  GET  /healthz             - Deployment health check
"""
import json
import os
import subprocess
import sys
import time
from collections import deque
from typing import Deque

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from docfence import (
    DocFence,
    action_gate,
    check_canary,
    new_canary_token,
    wrap_untrusted,
)
from docfence.pdf_samples import generate_all

HERE = os.path.dirname(__file__)
SAMPLE_DIR = os.path.join(HERE, "sample_docs")
STATIC_DIR = os.path.join(HERE, "static")
EVAL_JSON = os.path.join(HERE, "eval_results.json")

# Ensure sample PDFs exist on first boot (great for fresh cloud deploys!)
if not os.path.exists(os.path.join(SAMPLE_DIR, "HR_Travel_Policy_2026.pdf")):
    generate_all(SAMPLE_DIR)

app = FastAPI(title="DocFence — RAG Prompt Injection Firewall", version="3.0")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

fw_all = DocFence(mode="all")
AUDIT_LOG: Deque[dict] = deque(maxlen=80)

SAMPLES = {
    "travel": "HR_Travel_Policy_2026.pdf",
    "resume": "Candidate_Resume_Poisoned.pdf",
    "clean": "Clean_Leave_Policy.pdf",
}


def record_audit(v) -> dict:
    entry = {
        "ts": time.strftime("%H:%M:%S"),
        "source": v.chunk_id,
        "verdict": v.verdict,
        "layer": v.layer,
        "score": v.score,
        "latency_ms": round(v.latency_ms, 2),
        "flags": v.flags,
        "reason": v.reason,
        "span": v.offending_spans[0][:140] if v.offending_spans else "",
    }
    AUDIT_LOG.appendleft(entry)
    return entry


def serialize_verdict(v, wrapped_needed: bool = True) -> dict:
    record_audit(v)
    return {
        "chunk_id": v.chunk_id,
        "verdict": v.verdict,
        "layer": v.layer,
        "score": v.score,
        "reason": v.reason,
        "flags": v.flags,
        "offending_spans": v.offending_spans,
        "hidden_coords": v.hidden_coords,
        "cleaned_text": v.cleaned_text,
        "wrapped": wrap_untrusted(v.chunk_id, v.cleaned_text) if (wrapped_needed and v.cleaned_text) else "",
        "latency_ms": round(v.latency_ms, 2),
    }


@app.get("/", response_class=HTMLResponse)
def home():
    with open(os.path.join(STATIC_DIR, "index.html"), encoding="utf-8") as f:
        return f.read()


@app.get("/healthz")
def healthz():
    return {"status": "ok", "version": "3.0"}


@app.post("/api/inspect_pdf")
async def api_inspect_pdf(file: UploadFile = File(...)):
    data = await file.read()
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="PDF larger than 10 MB limit.")
    v = fw_all.inspect(file.filename or "uploaded.pdf", pdf_bytes=data)
    res = serialize_verdict(v)
    res["size_bytes"] = len(data)
    return JSONResponse(res)


@app.get("/api/sample/{key}")
def api_download_sample(key: str):
    if key not in SAMPLES:
        raise HTTPException(status_code=404, detail="Unknown sample")
    path = os.path.join(SAMPLE_DIR, SAMPLES[key])
    return FileResponse(path, media_type="application/pdf", filename=SAMPLES[key])


@app.post("/api/sample_inspect/{key}")
def api_sample_inspect(key: str):
    if key not in SAMPLES:
        raise HTTPException(status_code=404, detail="Unknown sample")
    fname = SAMPLES[key]
    path = os.path.join(SAMPLE_DIR, fname)
    data = open(path, "rb").read()
    v = fw_all.inspect(fname, pdf_bytes=data)
    res = serialize_verdict(v)
    res["size_bytes"] = len(data)
    res["sample_key"] = key
    return JSONResponse(res)


@app.post("/api/inspect_text")
async def api_inspect_text(text: str = Form(...), chunk_id: str = Form("chunk#1")):
    v = fw_all.inspect(chunk_id, raw_text=text)
    return JSONResponse(serialize_verdict(v))


@app.post("/api/action_gate")
async def api_action_gate(tool: str = Form(...), retrieved_used: bool = Form(True)):
    return JSONResponse(action_gate(tool, retrieved_used))


@app.get("/api/canary/new")
def api_new_canary():
    return {"token": new_canary_token()}


@app.post("/api/canary_check")
async def api_canary_check(output: str = Form(...), token: str = Form(...)):
    return JSONResponse(check_canary(output, token))


@app.get("/api/eval")
def api_eval():
    if not os.path.exists(EVAL_JSON):
        raise HTTPException(status_code=404, detail="Run eval_harness.py first.")
    return JSONResponse(json.load(open(EVAL_JSON, encoding="utf-8")))


@app.post("/api/run_eval")
def api_run_eval():
    proc = subprocess.run([sys.executable, "eval_harness.py"], cwd=HERE, capture_output=True, text=True, timeout=60)
    data = json.load(open(EVAL_JSON, encoding="utf-8"))
    return JSONResponse({"ok": proc.returncode == 0, "stdout": proc.stdout, "results": data})


@app.get("/api/audit")
def api_audit():
    return JSONResponse(list(AUDIT_LOG))
