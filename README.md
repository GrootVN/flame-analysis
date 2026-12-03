# FLAME repository analysis

A working GitHub-based source analysis workspace for Wokkah, inspired by FLAME. Select a public GitHub repository/revision, run compatible scanners, inspect saved findings and original evidence, record review decisions, and export text/CSV reports.

**New to the project? Read [Getting started](docs/getting-started.md) and [Docker explained](docs/docker-explained.md).** These guides explain which terminal to use on Windows, what to install, and how to run your first scan. See the [scanner catalog](docs/scanners.md) for the available tools and cost information.

| Source language | Included scanners | Scanner subscription |
| --- | --- | --- |
| C / C++ | Cppcheck, Flawfinder | None |
| Python | Bandit | None |
| Shell scripts | ShellCheck | None |

## Start here

The runnable implementation is on **[feat/repository-analysis](https://github.com/GrootVN/flame-analysis/tree/feat/repository-analysis)** and is under review in [pull request #1](https://github.com/GrootVN/flame-analysis/pull/1). Clone that branch using the command below. The GitHub repository contains source code; there is no hosted application or one-click installer yet.

### 1. Prepare your computer

- **Linux:** install Git, Python 3.12 or newer with virtual-environment support, and Docker Engine. Start Docker and make sure your user can run `docker info`.
- **Windows:** use WSL2 with an Ubuntu distribution, plus Docker Desktop configured to use Linux containers and WSL integration for that distribution. Run all commands below in the **Ubuntu/WSL terminal**, not PowerShell or Command Prompt. Install Git and Python 3.12+ with virtual-environment support inside WSL. If you do not have WSL, start with [Microsoft's WSL installation guide](https://learn.microsoft.com/en-us/windows/wsl/install); for Docker integration, see [Docker's WSL guide](https://docs.docker.com/desktop/features/wsl/).
- Native Windows Python is not supported: this release uses Linux filesystem locking and Docker bind mounts. macOS has not been verified.

Check prerequisites in your Linux/WSL terminal:

```sh
git --version
python3 --version
docker info
```

Python must report 3.12 or newer, and `docker info` must successfully contact the daemon. Docker must run locally and have access to the same source paths as the app.

### 2. Download the implementation

```sh
git clone --branch feat/repository-analysis https://github.com/GrootVN/flame-analysis.git
cd flame-analysis
```

If you already cloned the repository, run these inside its folder instead:

```sh
git fetch origin
git switch feat/repository-analysis
git pull --ff-only
```

### 3. Install and start

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
docker build -f scanners.Dockerfile -t flame-scanners:local .
python -m flame
```

The Docker build installs Cppcheck, Flawfinder, Bandit, and ShellCheck and may take several minutes on the first run. Keep the final command running in your terminal, then open **[http://127.0.0.1:3000](http://127.0.0.1:3000)** in your browser.

### 4. Run your first scan

1. Enter `david-a-wheeler/flawfinder` in **GitHub repository**. This public repository includes C/C++ test examples with findings to inspect.
2. Click **Load revisions** and keep its default branch. Leave **Directory** empty to scan the whole repository.
3. Keep **C / C++ source** and the default scanners, then click **Start analysis**.
4. Wait for the final outcome. Click a finding to see its evidence and its exact source revision on GitHub.
5. Choose a review status, add a note, and click **Save review**. Use **Export text** or **Export CSV** to download results.

History and review decisions remain available after a browser refresh or server restart. The example repository can change, so your finding counts may differ from our acceptance test.

For your own repository, choose **Python** or **Shell scripts** when appropriate. Default mode selects compatible scanners automatically. Scan a mixed-language repository once per language. After updating from the original C/C++ release, rebuild the image to install the added tools.

### 5. Stop and restart

Press **Ctrl+C** in the server terminal to stop it. On later runs, open a Linux/WSL terminal in the project folder and run:

```sh
. .venv/bin/activate
python -m flame
```

You do not need to reinstall dependencies or rebuild the scanner image each time. Run `git pull --ff-only` to get branch updates; reinstall requirements or rebuild the image when those files change.

Scans and reviews are stored in `.flame/flame.sqlite`; raw outputs are in `.flame/artifacts/`. Keep that directory to preserve history. Do not commit it to GitHub. See [Operations](https://github.com/GrootVN/flame-analysis/blob/feat/repository-analysis/docs/operations.md) for backups and recovery.

### Troubleshooting

| Problem | What to do |
| --- | --- |
| `requirements.txt` or `scanners.Dockerfile` is missing | Switch to `feat/repository-analysis` using step 2. |
| `python3 -m venv` fails | Install your distribution's Python virtual-environment package; on Ubuntu this is commonly `python3-venv`. Verify Python is at least 3.12. |
| Docker is unavailable or permission is denied | Start Docker; on Windows enable WSL integration for your Ubuntu distribution. Verify `docker info` works from the same terminal. |
| The page says scanners are not installed | Run the Docker build command in step 3, then refresh the page. |
| `fcntl` cannot be imported | You are using native Windows Python. Run the application inside Linux/WSL2. |
| Port 3000 is already occupied | Start with `PORT=3001 python -m flame` and open `http://127.0.0.1:3001`. |
| No supported source files found | Match the source language to the repository: C/C++, Python (`.py`), or shell (`.sh`, `.bash`, `.ksh`). Java and compiled-code analysis are not implemented. |
| Scan is partial or failed | Read the execution messages and download raw scanner output for details. |
| Repository/revision unavailable | Check the spelling and revision. Private repositories are not supported in this release. |
| GitHub API rate limit reached | Wait for the public API limit to reset and retry. No GitHub login is required or used by this release. |

The server binds to loopback by default. Run one process per data directory. No GitHub token is required for public repositories; unauthenticated GitHub API rate limits apply.

To listen beyond localhost, configure `FLAME_HOST` and `FLAME_ACCESS_TOKEN`. Remote binding without a token is refused by the entry point. Use TLS through an authenticated reverse proxy for remote use. All token holders share one owner's workspace; this is not a multi-tenant deployment.

## Verify

```sh
python -m unittest discover -s tests -v
node --check static/app.js
```

Node.js is only needed for the JavaScript syntax check above, not for running the application. The optional real GitHub/Docker/browser check is documented in [Operations](https://github.com/GrootVN/flame-analysis/blob/feat/repository-analysis/docs/operations.md).

## Review documents

- [System architecture](docs/architecture.md)
- [API and data contract](docs/api-and-data.md)
- [Implementation and acceptance plan](docs/implementation-plan.md)
- [Operations and implemented API](https://github.com/GrootVN/flame-analysis/blob/feat/repository-analysis/docs/operations.md)
- [Beginner setup guide](docs/getting-started.md)
- [Docker explained](docs/docker-explained.md)
- [Scanner choices and costs](docs/scanners.md)

## Scope

Select a GitHub repository and revision, run compatible static analysis tools, consolidate findings while retaining scanner evidence, review results, and export text/CSV reports.

The current release uses manual public-repository scans for C/C++, Python, and shell scripts. Private GitHub App access, Java tools, PR triggers, GitHub checks, automatic builds, submodule traversal, Git LFS hydration, and cross-scan review carryover are deferred. Finding consolidation merges exact equivalents within a scanner; cross-tool rule equivalence requires further validated mappings.

## Current status

Implemented as a standalone FastAPI application, SQLite-backed single-worker queue, Docker scanner runner, and dependency-free browser interface. This repository was empty, so there was no existing Wokkah application to integrate. The architecture and API design documents describe the broader intended system; [Operations](https://github.com/GrootVN/flame-analysis/blob/feat/repository-analysis/docs/operations.md) distinguishes the actual first-release API and limitations.

## Source and interpretation

Based on US10762211B2, “Source code diagnostic instrument”: https://patents.google.com/patent/US10762211B2/en

The patent describes configuration, multiple scanner execution, parsing, duplicate removal, and reporting. Repository selection, persisted history, interactive review, progress replay, and isolated workers are proposed product and engineering extensions.
