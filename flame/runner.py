"""Credential-free, network-disabled scanner containers."""
import os
from pathlib import Path
import re
from functools import lru_cache
import subprocess
import time

IMAGE = os.getenv("FLAME_SCANNER_IMAGE", "flame-scanners:local")
TOOLS = {
    "cppcheck": {"name": "Cppcheck", "analysisType": "source", "language": "cpp", "parserVersion": "xml-v2-1"},
    "flawfinder": {"name": "Flawfinder", "analysisType": "source", "language": "cpp", "parserVersion": "csv-1"},
    "bandit": {"name": "Bandit", "analysisType": "source", "language": "python", "parserVersion": "json-1"},
    "shellcheck": {"name": "ShellCheck", "analysisType": "source", "language": "shell", "parserVersion": "json-wrapper-1"},
    "gitleaks": {"name": "Gitleaks", "analysisType": "secrets", "language": None, "parserVersion": "redacted-json-1"},
    "trivy": {"name": "Trivy configuration", "analysisType": "iac", "language": None, "parserVersion": "misconfig-json-1"},
    "trivy-vuln": {"name": "Trivy dependencies", "analysisType": "dependencies", "language": None, "parserVersion": "resolved-npm-1"},
    "semgrep": {"name": "Semgrep Python data flow", "analysisType": "semantic", "language": "python", "parserVersion": "python-web-v1"},
}
LANGUAGES = {
    "cpp": {"name": "C / C++", "extensions": {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hxx", ".hh"}},
    "python": {"name": "Python", "extensions": {".py"}},
    "shell": {"name": "Shell scripts", "extensions": {".sh", ".bash", ".ksh"}},
}
MAX_OUTPUT = 8 * 1024 * 1024


def source_mount(source):
    """Mount only this checkout, including when the app runs inside Compose."""
    volume = os.getenv("FLAME_WORK_VOLUME", "")
    if not volume:
        return f"type=bind,src={source},dst=/src,readonly"
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]+", volume):
        raise ValueError("Invalid FLAME_WORK_VOLUME name")
    root = Path(os.getenv("FLAME_DATA_DIR", ".flame")).resolve()
    relative = Path(source).resolve().relative_to(root)
    if relative == Path("."):
        raise ValueError("Only a checkout subdirectory may be mounted into a scanner")
    return f"type=volume,src={volume},dst=/src,volume-subpath={relative.as_posix()},readonly"


def advisory_mount(root, readonly=True):
    volume=os.getenv('FLAME_ADVISORY_VOLUME','')
    if volume:
        if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]+',volume): raise ValueError('Invalid advisory volume name')
        mounted=f'type=volume,src={volume},dst=/advisories'
    else:
        mounted=f'type=bind,src={root},dst=/advisories'
    return mounted+(',readonly' if readonly else '')


def advisory_stage_mount(root, ident):
    if not re.fullmatch(r'[0-9a-f]{32}',ident): raise ValueError('Invalid advisory stage')
    volume=os.getenv('FLAME_ADVISORY_VOLUME','')
    if volume:
        if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]+',volume): raise ValueError('Invalid advisory volume name')
        return f'type=volume,src={volume},dst=/advisories,volume-subpath=versions/{ident}'
    return f'type=bind,src={Path(root)/"versions"/ident},dst=/advisories'


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=15, **kwargs)


def image_id():
    try:
        result = docker("image", "inspect", IMAGE, "--format", "{{.Id}}")
        return result.stdout.strip() if result.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


@lru_cache(maxsize=8)
def available_tools(resolved_image):
    """Probe by immutable image ID so rebuilding invalidates old capabilities."""
    try:
        result = docker("run", "--rm", "--network=none", "--read-only", "--user", "65534:65534",
                        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory=128m", "--pids-limit=32",
                        resolved_image, "sh", "-c",
                        'for tool in cppcheck flawfinder bandit shellcheck gitleaks trivy semgrep; do if command -v "$tool" >/dev/null; then echo "$tool"; fi; done; if command -v trivy >/dev/null; then echo trivy-vuln; fi')
        if result.returncode:
            raise ValueError("Could not inspect scanner image capabilities")
        return frozenset(result.stdout.split()) & TOOLS.keys()
    except OSError as error:
        raise ValueError("Docker is unavailable") from error


def cleanup(scan_id):
    for tool in TOOLS:
        try:
            docker("rm", "-f", f"flame-{scan_id}-{tool}")
        except (OSError, subprocess.SubprocessError):
            pass


def execute(scan_id, tool, source, scope, artifact_directory, cancelled, timeout=180, resolved_image=None, advisory=None):
    name = f"flame-{scan_id}-{tool}"
    output = artifact_directory / f"{tool}.stdout"
    errors = artifact_directory / f"{tool}.stderr"
    target = "/src" + ("/" + scope if scope else "")
    if tool == "cppcheck":
        command = ["cppcheck", "--enable=warning,style,performance,portability", "--xml", "--xml-version=2", "--quiet", target]
    elif tool == "flawfinder":
        command = ["flawfinder", "--csv", "--quiet", target]
    elif tool == "bandit":
        command = ["bandit", "--quiet", "--recursive", "--format", "json", "--ignore-nosec", "--ini", "/opt/flame/bandit.ini", "--exit-zero", target]
    elif tool == "shellcheck":
        command = ["python3", "/opt/flame/shellcheck_scan.py", target]
    elif tool == "gitleaks":
        command = ["python3", "/opt/flame/gitleaks_scan.py", target]
    elif tool == "trivy":
        command = ["python3", "/opt/flame/trivy_scan.py", target]
    elif tool == 'semgrep':
        command = ['python3','/opt/flame/semgrep_scan.py',target]
    elif tool == 'trivy-vuln':
        if not advisory: raise ValueError('A fresh pinned advisory database is required')
        command = ['python3','/opt/flame/dependency_scan.py',target,'/advisories/versions/'+advisory['id']]
    else:
        raise ValueError("Unsupported scanner")
    common = ["docker", "run", "--rm", "--name", name, "--network=none", "--read-only", "--user", "65534:65534",
              "--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory="+('1024m' if tool=='semgrep' else '512m'), "--cpus=1", "--pids-limit=64",
              "--log-driver=none", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--mount",
              source_mount(source)]
    if tool == 'trivy-vuln': common += ['--mount',advisory_mount(Path(advisory['path']).parent.parent)]
    common.append(resolved_image or IMAGE)
    start = time.monotonic()
    try:
        # The API may read scanner evidence but cannot modify worker-owned bytes.
        flags=os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW
        with os.fdopen(os.open(output,flags,0o640),'wb') as stdout, os.fdopen(os.open(errors,flags,0o640),'wb') as stderr:
            process = subprocess.Popen([*common, *command], stdout=stdout, stderr=stderr)
            try:
                while process.poll() is None:
                    if cancelled():
                        raise InterruptedError("Scan cancelled")
                    if time.monotonic() - start > timeout:
                        raise ValueError("Scanner exceeded its time limit")
                    if output.stat().st_size + errors.stat().st_size > MAX_OUTPUT:
                        raise ValueError("Scanner output exceeded its size limit")
                    time.sleep(0.1)
                if cancelled():
                    raise InterruptedError("Scan cancelled")
                if output.stat().st_size + errors.stat().st_size > MAX_OUTPUT:
                    raise ValueError("Scanner output exceeded its size limit")
                # Bandit uses --exit-zero; the ShellCheck wrapper handles its findings exit code.
                if process.returncode != 0:
                    raise ValueError(f"Scanner exited with code {process.returncode}; inspect raw output")
                return (errors if tool == "cppcheck" else output).read_text(errors="replace")
            finally:
                if process.poll() is None:
                    try:
                        docker("rm", "-f", name)
                    finally:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
    finally:
        # Keep retained artifacts bounded even if a scanner wrote a burst before polling.
        for path in (output, errors):
            if path.exists() and path.stat().st_size > MAX_OUTPUT:
                with path.open("r+b") as data:
                    data.truncate(MAX_OUTPUT)


def versions(resolved_image):
    result = docker("run", "--rm", "--network=none", "--read-only", "--user", "65534:65534", "--cap-drop=ALL",
                    "--security-opt=no-new-privileges", "--memory=256m", "--pids-limit=32", '--tmpfs','/tmp:rw,noexec,nosuid,size=32m','-e','HOME=/tmp', resolved_image,
                    "sh", "-c", 'for tool in cppcheck flawfinder bandit shellcheck gitleaks trivy semgrep; do if command -v "$tool" >/dev/null; then echo "$tool:"; if [ "$tool" = semgrep ]; then "$tool" --version --disable-version-check --metrics=off || exit; else "$tool" --version || exit; fi; fi; done')
    if result.returncode:
        raise ValueError("Could not inspect scanner versions")
    return result.stdout.strip()
