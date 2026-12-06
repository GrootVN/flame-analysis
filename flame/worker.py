import fcntl
import re
import shutil
import os
import threading
import time
from contextlib import nullcontext

from . import runner
from .evidence import application_provenance
from .findings import consolidate, parse_output
from .github import GitHub
from .job_contract import validate_job
from .store import TERMINAL
from .workflows import WORKFLOWS, coverage_for, eligible_files, selected_checks
from .inventory import inventory
from .advisories import AdvisoryCatalog

class Worker:
    def __init__(self, store, github_factory=None, advisories=None):
        self.worker_lock = None
        self.store = store
        self.github_factory = github_factory
        self.advisories=advisories or AdvisoryCatalog(os.getenv('FLAME_ADVISORY_DIR') or store.directory/'advisories')
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.loop, daemon=True)

    def cancelled(self, scan_id):
        return self.stop.is_set() or self.store.get(scan_id)["state"] in {"cancelling", "cancelled"}

    def state(self, scan_id, state):
        def change(doc):
            if doc["state"] == "cancelling" or self.stop.is_set():
                raise InterruptedError("Scan cancelled")
            if doc["state"] in TERMINAL:
                raise InterruptedError("Scan already finalized")
            doc["state"] = state
        return self.store.update(scan_id, change)

    def start(self):
        self.worker_lock = (self.store.directory/'worker.lock').open('w')
        try:
            fcntl.flock(self.worker_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            self.worker_lock.close()
            raise RuntimeError('Only one scanner worker may use a data directory')
        # Remove orphan containers and workspaces before classifying interrupted jobs.
        for scan in self.store.list(limit=10000):
            if scan["state"] not in TERMINAL:
                if re.fullmatch(r"[0-9a-f]{32}",scan["id"]):
                    runner.cleanup(scan["id"])
        work_root=self.store.directory/'work'
        if work_root.is_symlink():
            raise RuntimeError('Worker checkout root must not be a symbolic link')
        work_root.mkdir(mode=0o750,exist_ok=True)
        work_root.chmod(0o750)
        for child in work_root.iterdir():
            if child.is_symlink() or child.is_file():
                child.unlink()
            else:
                shutil.rmtree(child)
        self.store.recover()
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=40)
        if self.thread.is_alive():
            raise RuntimeError('Worker did not stop; retaining execution lock until process exit')
        if self.worker_lock:
            self.worker_lock.close()

    def loop(self):
        while not self.stop.is_set():
            scan = self.store.claim()
            if scan:
                try:
                    self.run(scan)
                except (ValueError,TypeError,KeyError):
                    self.store.update(scan['id'],lambda d:d.update(state='failed',warnings=['Persisted job contract is invalid']))
            else:
                self.stop.wait(0.3)

    def run(self, scan):
        # Reject corrupted/forged queue data before paths or Docker arguments exist.
        validate_job(scan)
        scan_id = scan["id"]
        workspace = self.store.directory / "work" / scan_id
        source = workspace / "source"
        artifacts = self.store.directory / "artifacts" / scan_id
        github = (self.github_factory or GitHub)()
        tool_runs = []
        types = selected_checks(scan)
        files_by_check = {}

        def save_runs():
            checks = []
            for kind in types:
                ids = [tool for tool in scan["toolIds"] if runner.TOOLS[tool]["analysisType"] == kind]
                runs = [run for run in tool_runs if run["tool"] in ids]
                states = [run["state"] for run in runs]
                state = "waiting"
                if "running" in states or (states and len(runs) < len(ids)):
                    state = "running"
                elif states:
                    state = ("completed" if all(s == "completed" for s in states) else
                             "cancelled" if "cancelled" in states else
                             "partial" if any(s in {"completed", "partial"} for s in states) else "failed")
                checks.append({"analysisType": kind, "state": state, "toolIds": ids,
                               "eligibleFiles": len(files_by_check.get(kind, []))})
            self.store.update(scan_id, lambda doc: doc.update(toolRuns=tool_runs, checkRuns=checks))

        try:
            self.store.update(scan_id, lambda doc: doc.update(applicationProvenance=application_provenance()))
            workspace.mkdir(mode=0o750,parents=True)
            artifacts.mkdir(mode=0o750,parents=True)
            target = github.resolve(scan["repository"], scan["revision"])
            if scan.get('expectedCommit') and target['commit'] != scan['expectedCommit']:
                raise ValueError('Resolved commit does not match the required PR head SHA')
            self.store.update(scan_id, lambda doc: doc.update(target))
            self.store.event(scan_id, "checkout", f'Fetching immutable commit {target["commit"]}')
            github.snapshot(target["repository"], target["commit"], source, lambda: self.cancelled(scan_id))
            selected = source / scan["subdirectory"]
            if not selected.is_dir():
                raise ValueError("Selected directory does not exist in this revision")
            language = scan.get("language", "cpp")
            project_inventory=inventory(selected,source)
            self.store.update(scan_id,lambda doc:doc.update(inventory=project_inventory))
            files_by_check = {kind: eligible_files(selected, kind, language, runner.LANGUAGES) for kind in types}
            files = set().union(*(set(paths) for paths in files_by_check.values()))
            if not files:
                label = ", ".join(WORKFLOWS[kind]["name"] for kind in types)
                tool_runs.extend({"tool": tool, "analysisType": runner.TOOLS[tool]["analysisType"], "state": "failed",
                                  "eligibleFiles": 0, "artifactsAvailable": False,
                                  "error": "No supported input files found for this check in the selected directory"}
                                 for tool in scan["toolIds"])
                self.store.update(scan_id, lambda doc: doc.update(eligibleFiles=0, coverage=coverage_for(types)))
                save_runs()
                raise ValueError(f'No supported input files found for {label} in the selected directory')
            self.store.update(scan_id, lambda doc: doc.update(eligibleFiles=len(files), coverage=coverage_for(types)))
            save_runs()
            resolved_image = runner.image_id()
            if not resolved_image:
                raise ValueError("Scanner image unavailable. Build scanners.Dockerfile before starting scans.")
            version_text = runner.versions(resolved_image)
            installed = runner.available_tools(resolved_image)
            self.store.update(scan_id, lambda doc: doc.update(scannerImage=resolved_image, scannerVersions=version_text))
            self.state(scan_id, "running")
            observations = []
            for tool in scan["toolIds"]:
                if self.cancelled(scan_id):
                    raise InterruptedError("Scan cancelled")
                kind = runner.TOOLS[tool]["analysisType"]
                run = {"tool": tool, "analysisType": kind, "state": "running", "parserVersion": runner.TOOLS[tool]["parserVersion"],
                       "eligibleFiles": len(files_by_check[kind]), "artifactsAvailable": False}
                tool_runs.append(run)
                save_runs()
                self.store.event(scan_id, "tool", f"Running {tool}")
                try:
                    if not files_by_check[kind]:
                        raise ValueError(f'No supported input files found for {WORKFLOWS[kind]["name"]} in the selected directory')
                    if tool not in installed:
                        raise ValueError("Scanner missing from the image. Rebuild scanners.Dockerfile.")
                    if kind=='semantic' and not {'FastAPI','Flask','Django'}.intersection(project_inventory['frameworks']):
                        raise ValueError('No supported Python web framework detected in this scope; a source model must be validated before tracing it')
                    with self.advisories.pin() if tool=='trivy-vuln' else nullcontext(None) as advisory:
                        if advisory:
                            run['advisory']={key:value for key,value in advisory.items() if key!='path'}
                            raw=runner.execute(scan_id,tool,source,scan['subdirectory'],artifacts,lambda:self.cancelled(scan_id),resolved_image=resolved_image,advisory=advisory)
                        else:
                            raw = runner.execute(scan_id, tool, source, scan["subdirectory"], artifacts,
                                                 lambda: self.cancelled(scan_id), resolved_image=resolved_image)
                    parsed = parse_output(tool, raw)
                    observations.extend(parsed.observations)
                    run.update(state="partial" if parsed.errors else "completed", observations=len(parsed.observations))
                    run.update(parsed.details)
                    if parsed.assessed_files is not None:
                        run["assessedFiles"] = parsed.assessed_files
                        if parsed.assessed_files == 0:
                            run["state"] = "failed"
                    if parsed.errors:
                        run["coverageErrors"] = parsed.errors
                        run["error"] = "No supported inputs were assessed." if parsed.assessed_files == 0 else "Some files could not be processed. Inspect captured output for details."
                except InterruptedError:
                    run.update(state="cancelled")
                    raise
                except Exception as error:
                    run.update(state="failed", error=str(error))
                finally:
                    run["artifactsAvailable"] = any((artifacts / f"{tool}.{stream}").is_file() for stream in ("stdout", "stderr"))
                    save_runs()
                    self.store.event(scan_id, "tool", f'{tool}: {run["state"]}')
            self.state(scan_id, "processing")
            findings = consolidate(observations)
            successful = sum(run["state"] == "completed" for run in tool_runs)
            usable = any(run["state"] in {"completed", "partial"} for run in tool_runs)
            outcome = "completed" if successful == len(tool_runs) else "partial" if usable else "failed"
            def finish(doc):
                if doc["state"] == "cancelling" or self.stop.is_set():
                    raise InterruptedError("Scan cancelled")
                doc.update(state=outcome, findings=findings, observationCount=len(observations))
                if outcome != "completed":
                    doc["warnings"].append("Coverage is incomplete. Inspect individual tool outcomes and raw outputs.")
            self.store.update(scan_id, finish)
        except Exception as error:
            def fail(doc):
                if doc["state"] in TERMINAL:
                    return
                cancelled = isinstance(error, InterruptedError) or doc["state"] == "cancelling"
                doc["state"] = "cancelled" if cancelled else "failed"
                doc["warnings"].append(str(error) if isinstance(error, (ValueError, InterruptedError)) else "Scan preparation or processing failed. Check service diagnostics.")
            self.store.update(scan_id, fail)
        finally:
            github.close()
            runner.cleanup(scan_id)
            shutil.rmtree(workspace, ignore_errors=True)
