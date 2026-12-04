import shutil
import threading
import time

from . import runner
from .findings import consolidate, parse_output
from .github import GitHub
from .store import TERMINAL
from .workflows import WORKFLOWS, coverage_for, eligible_files

class Worker:
    def __init__(self, store):
        self.store = store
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
        # Remove orphan containers and workspaces before classifying interrupted jobs.
        for scan in self.store.list(limit=10000):
            if scan["state"] not in TERMINAL:
                runner.cleanup(scan["id"])
        shutil.rmtree(self.store.directory / "work", ignore_errors=True)
        self.store.recover()
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=40)

    def loop(self):
        while not self.stop.is_set():
            scan = self.store.claim()
            if scan:
                self.run(scan)
            else:
                self.stop.wait(0.3)

    def run(self, scan):
        scan_id = scan["id"]
        workspace = self.store.directory / "work" / scan_id
        source = workspace / "source"
        artifacts = self.store.directory / "artifacts" / scan_id
        github = GitHub()
        tool_runs = []
        try:
            workspace.mkdir(parents=True)
            artifacts.mkdir(parents=True)
            target = github.resolve(scan["repository"], scan["revision"])
            self.store.update(scan_id, lambda doc: doc.update(target))
            self.store.event(scan_id, "checkout", f'Fetching immutable commit {target["commit"]}')
            github.snapshot(target["repository"], target["commit"], source, lambda: self.cancelled(scan_id))
            selected = source / scan["subdirectory"]
            if not selected.is_dir():
                raise ValueError("Selected directory does not exist in this revision")
            language = scan.get("language", "cpp")
            analysis_type = scan.get("analysisType", "source")
            files = eligible_files(selected, analysis_type, language, runner.LANGUAGES)
            if not files:
                label = runner.LANGUAGES[language]["name"] if analysis_type == "source" else WORKFLOWS[analysis_type]["name"]
                raise ValueError(f'No supported input files found for {label} in the selected directory')
            self.store.update(scan_id, lambda doc: doc.update(eligibleFiles=len(files), coverage=coverage_for(analysis_type)))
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
                run = {"tool": tool, "state": "running", "parserVersion": runner.TOOLS[tool]["parserVersion"]}
                tool_runs.append(run)
                self.store.update(scan_id, lambda doc: doc.update(toolRuns=tool_runs))
                self.store.event(scan_id, "tool", f"Running {tool}")
                try:
                    if tool not in installed:
                        raise ValueError("Scanner missing from the image. Rebuild scanners.Dockerfile.")
                    raw = runner.execute(scan_id, tool, source, scan["subdirectory"], artifacts,
                                         lambda: self.cancelled(scan_id), resolved_image=resolved_image)
                    parsed = parse_output(tool, raw)
                    observations.extend(parsed.observations)
                    run.update(state="partial" if parsed.errors else "completed", observations=len(parsed.observations))
                    if parsed.assessed_files is not None:
                        run["assessedFiles"] = parsed.assessed_files
                        if parsed.assessed_files == 0:
                            run["state"] = "failed"
                    if parsed.errors:
                        run["coverageErrors"] = parsed.errors
                        run["error"] = "No supported configuration inputs were assessed." if parsed.assessed_files == 0 else "Some files could not be processed. Inspect captured output for details."
                except InterruptedError:
                    run.update(state="cancelled")
                    raise
                except Exception as error:
                    run.update(state="failed", error=str(error))
                finally:
                    self.store.update(scan_id, lambda doc: doc.update(toolRuns=tool_runs))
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
