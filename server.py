"""VulnLens: FastAPI server for the AI-assisted vulnerability management dashboard.

Run:  python server.py            (opens http://127.0.0.1:8000)
      python server.py --port 8080 --no-browser
"""
import argparse
import csv
import io
import json
import threading
import webbrowser
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import core

ROOT = Path(__file__).parent
STATIC = ROOT / "static"
MAX_UPLOAD = 25 * 1024 * 1024
LOCK = threading.RLock()

app = FastAPI(title="VulnLens", docs_url=None, redoc_url=None, openapi_url=None)
# Defends against DNS-rebinding: only answer requests addressed to the local machine.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    # CSRF guard: browsers cannot add this header cross-site without a CORS preflight, which we never allow.
    if request.method not in ("GET", "HEAD") and request.headers.get("x-vulnlens") != "1":
        return JSONResponse({"detail": "Missing X-VulnLens header"}, status_code=403)
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    return resp


# ==============================================================================
# State (single user, in memory)
# ==============================================================================
def _new_job():
    return {"running": False, "done": 0, "completed": 0, "total": 0, "current": "", "error": None}


STATE = {
    "sources": {},   # name -> {raw, override, mapping, fmt, findings, error, columns}
    "assets": [],    # list of {asset, exposure, business_criticality, data_classification, owner}
    "weights": dict(core.DEFAULT_WEIGHTS),
    "settings": {"ollama_url": "http://localhost:11434", "model": "hf.co/DevQuasar/fdtn-ai.Foundation-Sec-8B-Instruct-GGUF:Q4_K_M",
                 "top_n": 8, "timeout": 300, "use_intel": True},
    "ai": {},        # "<finding key>|<model>" -> result
    "pat_ai": None,  # (text, status)
    "baseline": None,
    "job": _new_job(),
}


def reparse(name):
    src = STATE["sources"][name]
    mapping_json = json.dumps(src["mapping"], sort_keys=True) if src["mapping"] else ""
    fmt, fs, err = core.parse_file(name, src["raw"], src["override"], mapping_json)
    src.update(fmt=fmt, findings=fs, error=err)
    src["columns"] = []
    if fmt == "csv":
        text = src["raw"].decode("utf-8", "replace").lstrip("\ufeff")
        src["columns"] = core.csv_columns(text)
        if not src["mapping"]:
            src["guess"] = core.guess_csv_mapping(src["columns"])


def add_source(name, raw):
    name = Path(name or "upload").name[:120] or "upload"
    with LOCK:
        prev = STATE["sources"].get(name, {})
        STATE["sources"][name] = {"raw": raw, "override": prev.get("override", ""),
                                  "mapping": prev.get("mapping", {})}
        reparse(name)
    return name


def merged_findings():
    merged = {}
    for src in STATE["sources"].values():
        for f in src.get("findings", []):
            merged[f["key"]] = f
    return list(merged.values())


def sync_assets(names):
    have = {a["asset"] for a in STATE["assets"]}
    for n in names:
        if n not in have:
            STATE["assets"].append({"asset": n, **core.SAMPLE_ASSETS.get(n, core.DEFAULT_ASSET)})


def build_scored():
    """Returns (scored findings, intel status). Intel lookups are cached by core."""
    with LOCK:
        findings = merged_findings()
        sync_assets(sorted({f["asset"] for f in findings}))
        assets = [dict(a) for a in STATE["assets"]]
        weights = dict(STATE["weights"])
        use_intel = STATE["settings"]["use_intel"]
    cves = tuple(sorted({f["cve"] for f in findings if f["cve"]}))
    if use_intel and cves:
        kev, kev_s = core.fetch_kev()
        epss, epss_s = core.fetch_epss(cves)
        status = f"CISA KEV {kev_s}, EPSS {epss_s}"
    else:
        kev, epss, status = [], {}, "live lookup off or no CVEs (KEV/EPSS not applied)"
    return core.score_findings(findings, assets, kev, epss, weights), status


def slim(f):
    return {
        "key": f["key"], "fp": f["fp"], "id": f["id"], "title": f["title"], "tool": f["tool"],
        "asset": f["asset"], "location": f["location"], "severity": f["severity"], "cve": f["cve"],
        "cwe": f["cwe"], "fix": f["fix"], "patterns": f["patterns"],
        "cvss": f["intel"]["cvss"], "cvss_src": f["intel"]["cvss_source"], "kev": f["intel"]["kev"],
        "epss": f["intel"]["epss"], "raw": f["raw_parts"], "parts": f["score_parts"],
        "score": f["baseline_score"], "description": f["description"][:600], "refs": f["allowed_references"],
        "asset_ctx": f["asset_context"]}


def ai_key(f):
    return f"{f['key']}|{STATE['settings']['model']}"


def get_ai(f):
    return STATE["ai"].get(ai_key(f)) or core.fallback_analysis(f)


def weights_note():
    w = STATE["weights"]
    if w == core.DEFAULT_WEIGHTS:
        return ""
    labels = {"sev": "Severity", "asset": "Asset criticality", "exposure": "Exposure",
              "intel": "Exploit intel", "cvss": "CVSS"}
    return "Custom score weights: " + ", ".join(f"{labels[k]} x{v}" for k, v in w.items())


# ==============================================================================
# Request models
# ==============================================================================
class AssetRow(BaseModel):
    asset: str
    exposure: str
    business_criticality: str
    data_classification: str = ""
    owner: str = ""


class AssetsBody(BaseModel):
    assets: list[AssetRow]


class WeightsBody(BaseModel):
    weights: dict[str, float]


class SettingsBody(BaseModel):
    ollama_url: str | None = None
    model: str | None = None
    top_n: int | None = None
    timeout: int | None = None
    use_intel: bool | None = None


class SourceBody(BaseModel):
    override: str | None = None
    mapping: dict[str, str] | None = None


class AIRunBody(BaseModel):
    keys: list[str] | None = None
    force: bool = False


class BaselineBody(BaseModel):
    label: str = "Scan 1"


# ==============================================================================
# API: data
# ==============================================================================
@app.get("/api/state")
def api_state():
    with LOCK:
        sources = [{"name": n, "fmt": s.get("fmt"), "count": len(s.get("findings", [])), "error": s.get("error", ""),
                    "override": s["override"], "size": len(s["raw"]), "columns": s.get("columns", []),
                    "mapping": s["mapping"] or s.get("guess", {})} for n, s in STATE["sources"].items()]
        bl = STATE["baseline"]
        return {"sources": sources, "settings": STATE["settings"], "weights": STATE["weights"],
                "default_weights": core.DEFAULT_WEIGHTS, "csv_fields": core.CSV_FIELDS,
                "exposures": core.EXPOSURES, "criticalities": core.CRITICALITIES,
                "baseline": ({"label": bl["label"], "saved_at": bl["saved_at"], "count": len(bl["findings"])}
                             if bl else None),
                "job": STATE["job"]}


@app.post("/api/upload")
async def api_upload(files: list[UploadFile] = File(...)):
    added = []
    for f in files:
        raw = await f.read(MAX_UPLOAD + 1)
        if len(raw) > MAX_UPLOAD:
            raise HTTPException(413, f"{f.filename}: file larger than 25 MB")
        added.append(add_source(f.filename, raw))
    return {"added": added}


@app.post("/api/sample")
def api_sample():
    add_source("sample_trivy.json", json.dumps(core.SAMPLE_TRIVY).encode())
    add_source("sample_semgrep.json", json.dumps(core.SAMPLE_SEMGREP).encode())
    return {"ok": True}


@app.post("/api/clear")
def api_clear():
    with LOCK:
        STATE["sources"].clear()
        STATE["ai"].clear()
        STATE["pat_ai"] = None
    return {"ok": True}


@app.delete("/api/sources/{name}")
def api_delete_source(name: str):
    with LOCK:
        STATE["sources"].pop(name, None)
    return {"ok": True}


@app.put("/api/sources/{name}")
def api_update_source(name: str, body: SourceBody):
    with LOCK:
        if name not in STATE["sources"]:
            raise HTTPException(404, "Unknown source")
        if body.override is not None:
            STATE["sources"][name]["override"] = body.override.strip()[:80]
        if body.mapping is not None:
            STATE["sources"][name]["mapping"] = {k: v for k, v in body.mapping.items() if v}
        reparse(name)
    return {"ok": True}


@app.get("/api/findings")
def api_findings():
    scored, status = build_scored()
    return {"findings": [slim(f) for f in scored], "assets": STATE["assets"], "intel_status": status}


@app.put("/api/assets")
def api_assets(body: AssetsBody):
    rows = []
    for a in body.assets:
        if a.exposure not in core.EXPOSURES or a.business_criticality not in core.CRITICALITIES:
            raise HTTPException(422, "Invalid exposure or criticality")
        rows.append({"asset": a.asset[:120], "exposure": a.exposure, "business_criticality": a.business_criticality,
                     "data_classification": a.data_classification[:120], "owner": a.owner[:120]})
    with LOCK:
        STATE["assets"] = rows
    return {"ok": True}


@app.put("/api/weights")
def api_weights(body: WeightsBody):
    with LOCK:
        for k, v in body.weights.items():
            if k in core.DEFAULT_WEIGHTS:
                STATE["weights"][k] = max(0.0, min(2.0, float(v)))
    return {"weights": STATE["weights"]}


@app.put("/api/settings")
def api_settings(body: SettingsBody):
    with LOCK:
        s = STATE["settings"]
        if body.ollama_url is not None:
            if not body.ollama_url.startswith(("http://", "https://")):
                raise HTTPException(422, "Ollama URL must start with http:// or https://")
            s["ollama_url"] = body.ollama_url.strip().rstrip("/")
        if body.model is not None:
            s["model"] = body.model.strip()[:200]
        if body.top_n is not None:
            s["top_n"] = max(1, min(30, body.top_n))
        if body.timeout is not None:
            s["timeout"] = max(30, min(1800, body.timeout))
        if body.use_intel is not None:
            s["use_intel"] = body.use_intel
    return {"settings": s}


@app.post("/api/intel/refresh")
def api_intel_refresh():
    core.fetch_kev.clear()
    core.fetch_epss.clear()
    core.ollama_models.clear()
    return {"ok": True}


@app.get("/api/models")
def api_models():
    return {"models": core.ollama_models(STATE["settings"]["ollama_url"])}


# ==============================================================================
# API: AI
# ==============================================================================

def _ai_worker(items, base, model, timeout, force):
    job = STATE["job"]

    try:
        for i, f in enumerate(items):
            job.update(
                current=f["id"][:60],
                done=i,
                completed=i
            )

            k = f"{f['key']}|{model}"
            prev = STATE["ai"].get(k)

            fresh = (
                prev
                and prev["_ai_status"] == "AI Generated"
                and prev.get("_score_at") == f["baseline_score"]
            )

            if force or not fresh:
                res = core.analyze_finding(f, base, model, timeout)
                res["_score_at"] = f["baseline_score"]
                STATE["ai"][k] = res

            # Update progress after each finding
            job.update(
                done=i + 1,
                completed=i + 1
            )

        job.update(
            done=len(items),
            completed=len(items),
            current=""
        )

    except Exception as e:
        job["error"] = f"{type(e).__name__}: {e}"

    finally:
        job["running"] = False



@app.post("/api/ai/run")
def api_ai_run(body: AIRunBody):
    scored, _ = build_scored()
    with LOCK:
        if STATE["job"]["running"]:
            raise HTTPException(409, "An AI job is already running")
        s = STATE["settings"]
        items = [f for f in scored if f["key"] in set(body.keys)] if body.keys else scored[:s["top_n"]]
        if not items:
            raise HTTPException(404, "No findings to analyze")
        STATE["job"].update(_new_job())
        STATE["job"].update(running=True, total=len(items), done=0, completed=0, current="",error="")
        threading.Thread(target=_ai_worker, daemon=True,
                         args=(items, s["ollama_url"], s["model"], s["timeout"], body.force)).start()
    return {"started": len(items)}


@app.get("/api/ai")
def api_ai():
    scored, _ = build_scored()
    model = STATE["settings"]["model"]
    results = {}
    for f in scored:
        r = STATE["ai"].get(f"{f['key']}|{model}")
        if r:
            results[f["key"]] = {**r, "stale": r.get("_score_at") != f["baseline_score"]}
    return {"results": results, "job": STATE["job"]}


@app.get("/api/patterns")
def api_patterns():
    scored, _ = build_scored()
    pat = STATE["pat_ai"]
    return {"rows": core.pattern_table(scored), "summary": pat[0] if pat else "", "status": pat[1] if pat else ""}


@app.post("/api/patterns/summarize")
def api_patterns_summarize():
    scored, _ = build_scored()
    s = STATE["settings"]
    STATE["pat_ai"] = core.summarize_patterns(core.pattern_table(scored), s["ollama_url"], s["model"], s["timeout"])
    return {"summary": STATE["pat_ai"][0], "status": STATE["pat_ai"][1]}


# ==============================================================================
# API: rescan / baseline
# ==============================================================================
@app.post("/api/baseline")
def api_baseline_save(body: BaselineBody):
    scored, _ = build_scored()
    with LOCK:
        STATE["baseline"] = core.snapshot(scored, body.label.strip()[:80])
    return {"ok": True}


@app.put("/api/baseline")
def api_baseline_load(data: dict):
    if not isinstance(data.get("findings"), dict):
        raise HTTPException(422, "Not a valid baseline file")
    clean = {"label": str(data.get("label", "baseline"))[:80], "saved_at": str(data.get("saved_at", ""))[:40],
             "findings": {str(k)[:40]: {kk: v.get(kk) for kk in
                                        ("id", "title", "asset", "tool", "severity", "score", "location")}
                          for k, v in data["findings"].items() if isinstance(v, dict)}}
    with LOCK:
        STATE["baseline"] = clean
    return {"ok": True}


@app.delete("/api/baseline")
def api_baseline_clear():
    with LOCK:
        STATE["baseline"] = None
    return {"ok": True}


@app.get("/api/rescan")
def api_rescan():
    bl = STATE["baseline"]
    if not bl:
        return {"baseline": None}
    scored, _ = build_scored()
    fixed, new, persisting = core.compare_scans(bl, scored)
    total = len(bl["findings"])
    return {"baseline": {"label": bl["label"], "saved_at": bl["saved_at"], "count": total},
            "fixed": fixed, "new": [slim(f) for f in new],
            "persisting": [{"id": c["id"], "asset": c["asset"], "severity": c["severity"],
                            "then": o["score"], "now": c["baseline_score"]} for o, c in persisting],
            "progress": round(100 * len(fixed) / total) if total else 0}


# ==============================================================================
# API: export
# ==============================================================================
def _download(content, filename, media):
    return Response(content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/api/export/report.md")
def export_report():
    scored, status = build_scored()
    s = STATE["settings"]
    pat = STATE["pat_ai"]
    extra = ""
    if STATE["baseline"]:
        extra = core.rescan_markdown(STATE["baseline"], *core.compare_scans(STATE["baseline"], scored))
    report = core.build_report(scored, get_ai, s["top_n"], s["model"], core.pattern_table(scored),
                               pat[0] if pat else "", status, weights_note(), extra)
    return _download(report, "report.md", "text/markdown")


def _csv_safe(v):
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v  # neutralise spreadsheet formulas


@app.get("/api/export/findings.csv")
def export_csv():
    scored, _ = build_scored()
    cols = ["score", "severity", "id", "asset", "tool", "location", "cve", "cwe", "cvss", "cvss_src",
            "kev", "epss", "title", "fix"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for f in scored:
        r = slim(f)
        w.writerow([_csv_safe(r[c]) for c in cols])
    return _download(buf.getvalue(), "findings.csv", "text/csv")


@app.get("/api/export/findings.json")
def export_json():
    scored, _ = build_scored()
    top = {f["key"] for f in scored[:STATE["settings"]["top_n"]]}
    out = [{**slim(f), "ai": get_ai(f) if f["key"] in top else None} for f in scored]
    return _download(json.dumps(out, indent=2, default=str), "findings.json", "application/json")


@app.get("/api/export/baseline.json")
def export_baseline():
    if not STATE["baseline"]:
        raise HTTPException(404, "No baseline saved")
    return _download(json.dumps(STATE["baseline"], indent=2), "baseline.json", "application/json")


# ==============================================================================
# Static front end
# ==============================================================================
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


if __name__ == "__main__":
    import uvicorn

    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    url = f"http://127.0.0.1:{a.port}"
    print(f"VulnLens running at {url}  (Ctrl+C to stop)")
    if not a.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host="127.0.0.1", port=a.port, log_level="warning")