from contextlib import asynccontextmanager
import fcntl
import hmac
import json
import os
import time
import httpx
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import runner
from .evidence import canonical
from .github import GitHub, repository_name, validate_scope
from .store import Conflict, Store, TERMINAL, now
from .worker import Worker
from .workflows import WORKFLOWS, INPUT_TYPES, coverage_for
from .advisories import AdvisoryCatalog

STATIC = Path(__file__).resolve().parent.parent / "static"


def origin_key(value):
    """Compare complete origins; never infer trust from forwarded headers."""
    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname or "*" in parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path or parsed.query or parsed.fragment):
            return None
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        return (parsed.scheme, parsed.hostname.lower(), port)
    except ValueError:
        return None


class ScanInput(BaseModel):
    repository: str = Field(max_length=200)
    revision: str = Field(default="", max_length=200, pattern=r"^[^\x00-\x1f]*$")
    subdirectory: str = Field(default="", max_length=500)
    inputType: Literal['repository'] = 'repository'
    analysisType: Literal["source", "secrets", "iac", "combined", "dependencies", "semantic"] = "source"
    analysisTypes: list[Literal["source", "secrets", "iac", "dependencies", "semantic"]] | None = Field(default=None, min_length=1, max_length=5)
    language: Literal["cpp", "python", "shell"] | None = "cpp"
    mode: Literal["default", "custom"] = "default"
    toolIds: list[Literal["cppcheck", "flawfinder", "bandit", "shellcheck", "gitleaks", "trivy", "trivy-vuln", "semgrep"]] = Field(default_factory=list, max_length=8)
    groupBy: Literal["file", "type"] = "file"

    @field_validator("repository")
    @classmethod
    def valid_repository(cls, value):
        return repository_name(value)

    @field_validator("subdirectory")
    @classmethod
    def valid_scope(cls, value):
        return validate_scope(value)


class ReviewInput(BaseModel):
    status: Literal["unreviewed", "confirmed", "false_positive", "accepted_risk"]
    note: str = Field(default="", max_length=4000)
    version: int = Field(ge=0)


def effective_config(config):
    data = config.model_dump()
    if config.analysisType == "combined" and not config.analysisTypes:
        raise ValueError("Use analysisTypes to select the checks for a combined analysis")
    requested = set(config.analysisTypes or [config.analysisType])
    types = [key for key in WORKFLOWS if key in requested]
    if any(kind in types for kind in ('source','semantic')) and config.language is None:
        raise ValueError("Select a source language")
    if 'semantic' in types and config.language!='python':
        raise ValueError('The reviewed data-flow profile currently supports Python web frameworks only')
    compatible = [key for key, tool in runner.TOOLS.items() if tool["analysisType"] in types
                  and (tool["language"] is None or tool["language"] == config.language)]
    data["toolIds"] = compatible if config.mode == "default" else sorted(set(config.toolIds))
    if not data["toolIds"]:
        raise ValueError("Select at least one scanner")
    if not set(data["toolIds"]).issubset(compatible):
        raise ValueError("Selected scanners are incompatible with the requested workflow or source language")
    if any(not any(runner.TOOLS[tool]["analysisType"] == kind for tool in data["toolIds"]) for kind in types):
        raise ValueError("Select at least one compatible scanner for each selected check")
    if not any(kind in types for kind in ('source','semantic')):
        data["language"] = None
    data["analysisTypes"] = types
    data["analysisType"] = types[0] if len(types) == 1 else "combined"
    data["coverage"] = coverage_for(types)
    return data



def create_app(directory=None, start_worker=None, access_token=None, public_origin=None):
    if start_worker is None:
        start_worker = os.getenv('FLAME_RUN_WORKER','1') != '0'
    configured_origin = os.getenv("FLAME_PUBLIC_ORIGIN", "") if public_origin is None else public_origin
    trusted_origin = origin_key(configured_origin.rstrip("/")) if configured_origin else None
    if configured_origin and trusted_origin is None:
        raise ValueError("FLAME_PUBLIC_ORIGIN must be one HTTP(S) origin without a path, credentials, query or fragment")
    store = Store(directory or os.getenv("FLAME_DATA_DIR", ".flame"))
    token = os.getenv("FLAME_ACCESS_TOKEN", "") if access_token is None else access_token
    catalog=AdvisoryCatalog(os.getenv('FLAME_ADVISORY_DIR') or store.directory/'advisories',read_only=os.getenv('FLAME_RUN_WORKER','1')=='0')
    worker = Worker(store,advisories=catalog)

    @asynccontextmanager
    async def lifespan(app):
        lock = (store.directory / "server.lock").open("w")
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("Only one FLAME process may use a data directory")
            if start_worker:
                worker.start()
            yield
        finally:
            catalog.close()
            if start_worker:
                worker.close()
            lock.close()

    app = FastAPI(title="FLAME Analysis", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store
    app.state.advisories = catalog

    @app.middleware("http")
    async def access(request: Request, call_next):
        if request.url.path.startswith("/api/"):
            origin = request.headers.get("origin")
            origin_value = origin_key(origin) if origin else None
            local_origin = origin_key(f'{request.url.scheme}://{request.headers.get("host", "")}')
            if origin and (origin_value is None or origin_value not in {local_origin, trusted_origin}):
                return JSONResponse({"detail": "Cross-origin API requests are not allowed"}, status_code=403)
            supplied = request.headers.get("authorization", "").removeprefix("Bearer ")
            if token and not hmac.compare_digest(supplied.encode(), token.encode()):
                return JSONResponse({"detail": "Enter the workspace access token"}, status_code=401)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(KeyError)
    async def missing(request, error):
        return JSONResponse({"detail": "Scan or finding not found"}, status_code=404)

    @app.exception_handler(Conflict)
    async def conflict(request, error):
        return JSONResponse({"detail": str(error)}, status_code=409)

    @app.exception_handler(ValueError)
    async def invalid(request, error):
        return JSONResponse({"detail": str(error)}, status_code=400)

    @app.exception_handler(httpx.HTTPError)
    async def upstream_failure(request, error):
        return JSONResponse({"detail": "GitHub could not complete the request. Check the repository and retry later."}, status_code=502)

    @app.get("/api/tools")
    def tools():
        if os.getenv('FLAME_RUN_WORKER','1') == '0':
            try:
                state=json.loads((store.directory/'worker-state'/'capabilities.json').read_text())
                heartbeat=json.loads((store.directory/'worker-state'/'heartbeat.json').read_text())
                fresh=0 <= time.time()-state['at'] < 90 and 0 <= time.time()-heartbeat['at'] < 45 and heartbeat['alive'] is True
                installed=set(state['tools']) & runner.TOOLS.keys() if fresh else set()
            except (OSError,ValueError,KeyError,TypeError):
                installed=set()
        else:
            image = runner.image_id()
            try:
                installed = runner.available_tools(image) if image else set()
            except (ValueError, OSError):
                installed = set()
        ready = len(installed) == len(runner.TOOLS)
        return {"tools": [{"id": key, **value, "available": key in installed} for key, value in runner.TOOLS.items()],
                "languages": [{"id": key, "name": value["name"]} for key, value in runner.LANGUAGES.items()],
                "workflows": [{"id": key, **value} for key, value in WORKFLOWS.items()],
                "inputTypes":INPUT_TYPES,"advisories":advisory_status(),
                "publicOnly": True, "javaAvailable": False,
                "message": "Repository scanners ready. Dependency checks also require a fresh advisory database." if ready else "Some scanners are missing. Rebuild the scanner image to install the current checks."}

    @app.get('/api/advisories')
    def advisory_status():
        result=catalog.status()
        if os.getenv('FLAME_RUN_WORKER','1')=='0':
            try:
                state=json.loads((store.directory/'worker-state'/'advisories.json').read_text())
                if 0 <= time.time()-state['at'] < 45:
                    result.update(updating=state['status']['updating'],lastError=state['status']['lastError'])
            except (OSError,ValueError,KeyError,TypeError):
                pass
            result['updating']=result['updating'] or store.control_pending('advisories_refresh')
        return result

    @app.post('/api/advisories/refresh',status_code=202)
    def refresh_advisories():
        if os.getenv('FLAME_RUN_WORKER','1')=='0':
            store.request_control('advisories_refresh')
            return advisory_status()
        return catalog.refresh()

    @app.get("/api/revisions")
    def revisions(repository: str):
        github = GitHub()
        try:
            return github.revisions(repository_name(repository))
        finally:
            github.close()


    @app.post("/api/validate")
    def validate(config: ScanInput):
        data = effective_config(config)
        github = GitHub()
        try:
            installed = {tool['id'] for tool in tools()['tools'] if tool['available']}
            return {**data, **github.resolve(data["repository"], data["revision"]),
                    "scannerAvailable": all(tool in installed for tool in data["toolIds"])}
        finally:
            github.close()

    @app.post("/api/scans", status_code=202)
    def create_scan(config: ScanInput, idempotency_key: str = Header(min_length=1, max_length=200)):
        return store.create(effective_config(config), idempotency_key)

    @app.get("/api/scans")
    def list_scans(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
                   view: Literal["all", "latest", "active"] = "all"):
        return {"items": store.list(limit, offset, view=view), "nextOffset": offset + limit}

    @app.get("/api/scans/{scan_id}")
    def scan_detail(scan_id: str):
        doc = store.get(scan_id)
        doc["findingCount"] = len(doc.pop("findings"))
        return doc

    @app.post("/api/scans/{scan_id}/cancel")
    def cancel(scan_id: str):
        def change(doc):
            if doc["state"] == "queued":
                doc["state"] = "cancelled"
            elif doc["state"] not in TERMINAL:
                doc["state"] = "cancelling"
        return {"state": store.update(scan_id, change)["state"]}

    @app.get("/api/scans/{scan_id}/events")
    def events(scan_id: str, after: int = Query(0, ge=0)):
        store.get(scan_id)
        return {"items": store.events(scan_id, after)}

    @app.get("/api/scans/{scan_id}/findings")
    def findings(scan_id: str, q: str = "", status: str = "", tool: str = "", group: str = "file",
                 limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)):
        scan = store.get(scan_id)
        values = [f for f in scan["findings"] if (not status or f["review"]["status"] == status)
                  and (not tool or any(o["tool"] == tool for o in f["observations"]))
                  and q.lower() in (f["path"] + " " + f["message"] + " " + f["rule"]).lower()]
        if group == "type":
            values.sort(key=lambda f: (f["rule"], f["path"], f["line"] or 0, f["id"]))
        items = values[offset:offset + limit]
        for f in items:
            f["sourceUrl"] = (f'https://github.com/{scan["repository"]}/blob/{scan["commit"]}/{quote(f["path"], safe="/")}'
                              + (f'#L{f["line"]}' if f["line"] and f["line"] > 0 else "")) if f["path"] else None
        return {"items": items, "total": len(values)}

    @app.patch("/api/scans/{scan_id}/findings/{finding_id}/review")
    def review(scan_id: str, finding_id: str, input: ReviewInput):
        return store.review(scan_id, finding_id, input.status, input.note, input.version)

    @app.get("/api/scans/{scan_id}/findings/{finding_id}/review/history")
    def review_history(scan_id: str, finding_id: str, after: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=100)):
        return {"items": store.reviews(scan_id, finding_id, after, limit)}

    def report_response(saved, format):
        import hashlib
        payload = canonical(saved['manifest']) if format == 'json' else saved[format]
        return Response(payload, media_type={'text': 'text/plain', 'csv': 'text/csv', 'json': 'application/json'}[format],
                        headers={'Content-Disposition': f"attachment; filename=flame-{saved['scan_id']}-{saved['id'][:12]}.{'txt' if format == 'text' else format}",
                                 'ETag': '"' + hashlib.sha256(payload.encode()).hexdigest() + '"',
                                 'X-Flame-Evidence-ID': saved['id']})

    @app.get("/api/scans/{scan_id}/report")
    def report(scan_id: str, format: Literal['text', 'csv', 'json'] = 'text'):
        return report_response(store.save_report(scan_id), format)

    @app.get("/api/scans/{scan_id}/reports")
    def reports(scan_id: str, limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)):
        return {'items': store.reports(scan_id, limit, offset)}

    @app.get("/api/scans/{scan_id}/reports/{report_id}")
    def saved_report(scan_id: str, report_id: str, format: Literal['text', 'csv', 'json'] = 'json'):
        return report_response(store.report(scan_id, report_id), format)

    @app.get("/api/scans/{scan_id}/raw/{artifact}")
    def raw(scan_id: str, artifact: str):
        scan = store.get(scan_id)
        allowed = {f"{tool}.{stream}" for tool in runner.TOOLS for stream in ("stdout", "stderr")}
        if artifact not in allowed or scan["state"] not in TERMINAL:
            raise HTTPException(404, "Artifact unavailable")
        # Use the validated ID from the stored record, never a user-supplied filesystem path.
        path = store.directory / "artifacts" / scan["id"] / artifact
        if not path.is_file():
            raise HTTPException(404, "Artifact unavailable")
        return FileResponse(path, media_type="text/plain", filename=artifact)

    app.mount("/assets", StaticFiles(directory=STATIC), name="assets")

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    return app
