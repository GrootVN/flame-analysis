"""Credential-free, network-disabled scanner containers."""
import os
from pathlib import Path
import subprocess
import time

IMAGE = os.getenv("FLAME_SCANNER_IMAGE", "flame-scanners:local")
TOOLS = {
    "cppcheck": {"name": "Cppcheck", "language": "cpp", "parserVersion": "xml-v2-1"},
    "flawfinder": {"name": "Flawfinder", "language": "cpp", "parserVersion": "csv-1"},
}
MAX_OUTPUT = 8 * 1024 * 1024


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=15, **kwargs)


def image_id():
    try:
        result = docker("image", "inspect", IMAGE, "--format", "{{.Id}}")
        return result.stdout.strip() if result.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def cleanup(scan_id):
    for tool in TOOLS:
        try:
            docker("rm", "-f", f"flame-{scan_id}-{tool}")
        except (OSError, subprocess.SubprocessError):
            pass


def execute(scan_id, tool, source, scope, artifact_directory, cancelled, timeout=180, resolved_image=None):
    name = f"flame-{scan_id}-{tool}"
    output = artifact_directory / f"{tool}.stdout"
    errors = artifact_directory / f"{tool}.stderr"
    target = "/src" + ("/" + scope if scope else "")
    if tool == "cppcheck":
        command = ["cppcheck", "--enable=warning,style,performance,portability", "--xml", "--xml-version=2", "--quiet", target]
    else:
        command = ["flawfinder", "--csv", "--quiet", target]
    common = ["docker", "run", "--rm", "--name", name, "--network=none", "--read-only", "--user", "65534:65534",
              "--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory=512m", "--cpus=1", "--pids-limit=64",
              "--log-driver=none", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--mount",
              f"type=bind,src={source},dst=/src,readonly", resolved_image or IMAGE]
    start = time.monotonic()
    try:
        with output.open("wb") as stdout, errors.open("wb") as stderr:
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
                # These exact command modes do not request a findings-specific exit code.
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
                    "--security-opt=no-new-privileges", "--memory=128m", "--pids-limit=32", resolved_image,
                    "sh", "-c", "cppcheck --version; flawfinder --version")
    if result.returncode:
        raise ValueError("Could not inspect scanner versions")
    return result.stdout.strip()
