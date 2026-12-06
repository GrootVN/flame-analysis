"""Public GitHub input resolution and bounded, link-free source snapshots."""
from pathlib import Path, PurePosixPath
import re
import tarfile
from urllib.parse import quote

import httpx

MAX_ARCHIVE = 50 * 1024 * 1024
MAX_EXTRACTED = 100 * 1024 * 1024
MAX_FILES = 20000


def repository_name(value):
    value = value.strip().removeprefix("https://github.com/").removesuffix(".git").rstrip("/")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", value):
        raise ValueError("Use a GitHub owner/repository or https://github.com/owner/repository URL")
    return value


def validate_scope(value):
    value = value.strip()
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "\\" in value or "\x00" in value:
        raise ValueError("Directory must remain inside the repository")
    return "" if str(path) == "." else str(path)


class GitHub:
    def __init__(self, token=None):
        # Only explicit trusted-client credentials; never inherit host git credentials.
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "flame-analysis"}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        self.client = httpx.Client(timeout=30, headers=headers)

    def close(self):
        self.client.close()

    def get(self, path, params=None):
        response = self.client.get("https://api.github.com/" + path, params=params)
        if response.status_code == 403:
            raise ValueError("GitHub denied the request or its public API rate limit was reached. Try again later.")
        if response.status_code == 404:
            raise ValueError("Repository or revision unavailable. This release supports public GitHub repositories only.")
        response.raise_for_status()
        return response.json()

    def resolve(self, repository, revision):
        repo = self.get("repos/" + repository)
        if repo.get('private'):
            raise ValueError('Private repositories are not supported by this scanner workflow')
        ref = revision or repo["default_branch"]
        commit = self.get(f"repos/{repository}/commits/{quote(ref, safe='')}")
        return {"repository": repo["full_name"], "repositoryId": repo["id"], "revision": ref, "commit": commit["sha"]}

    def revisions(self, repository):
        repo = self.get("repos/" + repository)
        branches = self.get(f"repos/{repository}/branches", {"per_page": 100})
        tags = self.get(f"repos/{repository}/tags", {"per_page": 100})
        return {"defaultBranch": repo["default_branch"], "branches": [b["name"] for b in branches], "tags": [t["name"] for t in tags],
                "note": "First 100 branches and tags shown; any revision can also be entered directly."}

    def snapshot(self, repository, sha, destination, cancelled):
        archive = destination.parent / "source.tar.gz"
        try:
            with self.client.stream("GET", f"https://codeload.github.com/{repository}/tar.gz/{sha}") as response:
                response.raise_for_status()
                size = 0
                with archive.open("wb") as output:
                    for chunk in response.iter_bytes():
                        if cancelled():
                            raise InterruptedError("Scan cancelled")
                        size += len(chunk)
                        if size > MAX_ARCHIVE:
                            raise ValueError("Repository archive exceeds the 50 MiB limit")
                        output.write(chunk)
            unpack(archive, destination, cancelled)
        finally:
            archive.unlink(missing_ok=True)


def unpack(archive, destination, cancelled=lambda: False):
    destination.mkdir(parents=True, exist_ok=True)
    destination.chmod(0o755)
    total = 0
    count = 0
    root = None
    with tarfile.open(archive, "r:gz") as source:
        for member in source:
            if cancelled():
                raise InterruptedError("Scan cancelled")
            count += 1
            if count > MAX_FILES:
                raise ValueError("Repository archive contains too many entries")
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or "\\" in member.name:
                raise ValueError("Unsafe archive path")
            if not path.parts:
                continue
            if root is None:
                root = path.parts[0]
            if path.parts[0] != root:
                raise ValueError("Unexpected repository archive layout")
            relative = Path(*path.parts[1:])
            if member.issym() or member.islnk() or not (member.isdir() or member.isfile()):
                raise ValueError("Repository snapshots containing links or special files are not supported")
            if not relative.parts:
                if not member.isdir():
                    raise ValueError("Invalid repository archive root")
                continue
            target = destination / relative
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                total += member.size
                if total > MAX_EXTRACTED:
                    raise ValueError("Repository expands beyond the 100 MiB limit")
                target.parent.mkdir(parents=True, exist_ok=True)
                with source.extractfile(member) as data, target.open("xb") as output:
                    while chunk := data.read(65536):
                        output.write(chunk)
                target.chmod(0o644)
    # Host umasks may create private directories; scanner UID needs read/traverse access
    # inside its read-only bind mount. No write or executable-file permissions are granted.
    for path in destination.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
