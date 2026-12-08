# FLAME repository analysis

Check a public GitHub repository for possible code problems, exposed credentials, or deployment-file mistakes. Review the findings in your browser and download a report. Source checks support **C/C++, Python, and shell scripts**; credential, deployment, dependency and Python web data-flow checks can run alongside source checks.

[Run with Docker](#run-locally-with-docker-recommended) · [Run your first scan](#run-your-first-scan) · [Troubleshooting](#troubleshooting) · [Technical reference](docs/technical-reference.md)

The runnable application is on **[feat/repository-analysis](https://github.com/GrootVN/flame-analysis/tree/feat/repository-analysis)** while [pull request #1](https://github.com/GrootVN/flame-analysis/pull/1) is under review. Use the clone command below to get that branch. This is an application you run on your computer; GitHub does not host a running version.

## Run locally with Docker (recommended)

You need **Git and Docker Desktop** with its **Linux engine running** (Docker Engine 26 or newer). No local Python or separate Ubuntu distribution is needed for this option. Install [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/) and finish its first-run setup, then open **PowerShell**:

```powershell
git clone --branch feat/repository-analysis https://github.com/GrootVN/flame-analysis.git
cd flame-analysis
powershell -NoProfile -ExecutionPolicy Bypass -File .\Start-Flame.ps1
```

Already have `C:\dev\flame-analysis`? Update it instead of cloning again:

```powershell
cd C:\dev\flame-analysis
git switch feat/repository-analysis
git pull --ff-only
powershell -NoProfile -ExecutionPolicy Bypass -File .\Start-Flame.ps1
```

The launcher builds the app and scanners, starts FLAME in the background, and opens your browser. First-time downloads may take several minutes. Open **http://localhost:3000** in Edge. If prompted, use the `FLAME_ACCESS_TOKEN` value from the locally generated **`.env`** file; keep that file private. The PowerShell execution-policy option applies only to this launcher process.

FLAME listens only on your computer's loopback interface. Docker runs Python and the web server inside the app container. Its shared data volume persists across restarts; each scanner receives only its own read-only checkout subdirectory. The non-root web app has no Docker socket. A separate non-root worker controls Docker and receives no web access token; scanner containers receive neither the socket nor network access. The worker remains a trusted Docker-administrator component.

**Stop / start again** (from the project folder):

```powershell
docker compose stop flame worker
docker compose up -d --wait flame
```

You can close PowerShell after starting. Keep Docker Desktop running; closing it or shutting down your PC takes the site offline. `restart: unless-stopped` lets the service return when Docker starts, unless you explicitly stopped it. Your results live in the **`flame-analysis-data` Docker volume**; advisory snapshots use **`flame-advisories`**. `docker compose down` keeps it; avoid `down -v` or deleting the volume if you want to keep results. Earlier Python runs in the host `.flame` folder are separate and are not automatically migrated.

**Update:** run `git pull --ff-only`, then run `Start-Flame.ps1` again. View service errors with `docker compose logs --tail 100 flame`. To use another local port, add `FLAME_PORT=3001` to `.env` before starting; open the URL printed by the launcher.

On Linux/macOS, or to run Compose manually, create a private `.env` containing `FLAME_ACCESS_TOKEN=<your-long-random-token>`, then run `docker compose --profile build build` followed by `docker compose up -d --wait flame`. Docker Engine 26+ and Compose are required. Container data uses a named volume so paths work consistently across hosts.

<details>
<summary><strong>Alternative: run the Python server directly in Linux/Ubuntu</strong></summary>

## Before you start

You need **Git, Python 3.12 or newer, and Docker** on Linux or Ubuntu through WSL2 on Windows. A GitHub login is not needed to scan public repositories. Private repositories and native Windows Python are not supported yet; macOS has not been verified.

**What is Docker?** Docker prepares the scanners in an **image**—a reusable toolbox—and runs them in temporary **containers**. FLAME starts the containers for you. They inspect the downloaded code without changing or executing it. Build the image during setup, then reuse it for your scans. Keep Docker running while using FLAME.

<details>
<summary><strong>Windows: set up Ubuntu and Docker Desktop first</strong></summary>

1. Open **PowerShell as Administrator** and install Ubuntu:

   ```powershell
   wsl --install -d Ubuntu
   ```

2. Restart if prompted. Open **Ubuntu** from the Start menu and create its Linux username and password.
3. Install and start [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/). Use Linux containers and enable **Settings → Resources → WSL Integration → Ubuntu**. See [Docker's WSL integration guide](https://docs.docker.com/desktop/features/wsl/).
4. In the **Ubuntu terminal**, install the basic packages:

   ```bash
   sudo apt update
   sudo apt install -y git python3 python3-venv
   ```

Continue below in **Ubuntu**, not at a Windows `C:\...>` prompt. If WSL installation fails, follow [Microsoft's installation guide](https://learn.microsoft.com/en-us/windows/wsl/install).

</details>

On Linux, install Git, Python with virtual-environment support, and Docker Engine using your distribution's instructions.

Check these in your **Ubuntu/Linux terminal**:

```bash
python3 --version
git --version
docker info
```

Python must report **3.12 or newer**, and `docker info` must show Docker server information without an error.

## Install and open

Run these commands one line at a time in your **Ubuntu/Linux terminal**:

```bash
cd ~
git clone --branch feat/repository-analysis https://github.com/GrootVN/flame-analysis.git
cd flame-analysis
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
docker build -f scanners.Dockerfile -t flame-scanners:local .
python -m flame
```

The Docker build downloads and installs the scanners; the first build may take several minutes. Keep the final command running, then open **[http://localhost:3000](http://localhost:3000)** in your browser. On Windows, your normal Windows browser works.

Already cloned the repository? Run `git fetch origin`, `git switch feat/repository-analysis`, and `git pull --ff-only` inside its folder before continuing with the virtual-environment commands above.


</details>

## Run your first scan

1. Enter **`david-a-wheeler/flawfinder`** in GitHub repository.
2. Click **Load revisions** and keep the default branch. Leave Directory empty to check the whole repository.
3. Keep **Review source code**, **C / C++ source**, and the default scanners, then click **Start analysis**.
4. Click a finding to read its evidence and open the exact source revision on GitHub.
5. Save a review decision, or use **Export text / Export CSV** to download the results.

Start by choosing **Repository**, **Running application**, or **Built artifact**. Repository analysis is available now; the other input groups explain their missing prerequisites and cannot be started yet. This keeps unrelated configuration out of the repository form.

For your own repository, tick **one or more** boxes under **What do you want to check?** You can combine the three basic checks with optional checks under **Additional repository checks**. Default mode selects compatible tools for every checked category; Advanced Options lets you choose a subset, with at least one scanner per selected check. Source checks also require a matching language. Scan mixed-language repositories once per language.

| Your question | Workflow and tool | Important limit |
| --- | --- | --- |
| Does source contain known unsafe patterns? | Review source code; tools below | Static checks for the selected language, not complete application security analysis |
| Does this version expose a credential? | Find exposed credentials; Gitleaks | Selected snapshot only; values are redacted; no history, push protection or credential verification |
| Do deployment files contain risky settings? | Review deployment files; Trivy | Dockerfiles and Kubernetes manifests only; no dependency, built-image or live-environment assessment |

All selected checks share one downloaded revision. Results show each check’s candidate-file count and outcome. If one check has no supported inputs or fails, other checks continue and the overall result is **partial** when usable results exist.

Under **Additional repository checks**:

- **Dependency vulnerabilities:** resolved npm `package-lock.json` v2/v3 plus its matching `package.json`. Other ecosystems, missing versions and inconsistent locks are reported as incomplete. This checks the lockfile inventory, not an installed application or built image.
- **Python web data flow:** a reviewed Semgrep rule pack for Flask/FastAPI/Django-style request accessors reaching SQL statements or file paths. It selects Python and checks flows within functions; it does not promise complete framework or cross-file coverage.

Before the first dependency scan, open **Advanced options → Dependency database → Update advisory database**. This downloads public advisory data separately. Scans then stay offline, pin an immutable database version and record its timestamp/checksum. Missing, stale or invalid data blocks a clean dependency assessment. Refresh when prompted; normal source/credential/configuration checks do not require this download.

Combined-result scope notes are grouped into expandable sections per check, rather than one long warning list. Results include a collapsed **Repository inventory** showing detected languages, framework hints and dependency gaps. Basic setup remains focused on three checks; scanner choices and database maintenance stay in Advanced options.

Every saved result and exported report includes **scope limits and follow-up steps**. Check these before interpreting a result. Confirmed exposed credentials need provider-side revocation/rotation; deleting the source line alone does not resolve exposure.

| Choose | Tools used | What they check |
| --- | --- | --- |
| C / C++ | Cppcheck, Flawfinder | Programming errors and potentially unsafe patterns |
| Python | Bandit | Common Python security issues |
| Shell scripts | ShellCheck | Shell syntax, quoting, and scripting mistakes |

These tools run locally with **no scanner subscription or API key**. They use your computer's resources. A finding is a warning to investigate, not proof of a vulnerability. A completed scan does not prove the code is problem-free. **Partial** means coverage is incomplete; inspect the execution messages and raw output.

Broader data-flow/dependency coverage remains staged. Runtime/API testing is grouped under **Running application**; release verification and native fuzzing are grouped under **Built artifact**. These stages remain unavailable until staging targets, artifacts, trusted policies or harnesses exist and are validated. The [use-case decisions and backlog](docs/technical-reference.md#use-cases-and-integration-decisions) explain those gaps.

To submit more work, click **New analysis** while a scan runs. Queued and running jobs appear under **In progress**. **Final results** shows one latest finished result per repository, replacing repeated sidebar entries as new runs finish. Each run still has its own settings, results and cancellation control; existing saved reports remain accessible by their links. Analyses and their scanners run **one at a time** to stay within the local resource budget.

## Stop, restart, and update the Python alternative

**Stop:** press **Ctrl+C** in the server terminal.

**Start another day:** open Ubuntu/Linux, go to the project folder, and run:

```bash
cd ~/flame-analysis
source .venv/bin/activate
python -m flame
```

**Update:** stop FLAME, then run these in the project folder:

```bash
git pull --ff-only
source .venv/bin/activate
python -m pip install -r requirements.txt
docker build -f scanners.Dockerfile -t flame-scanners:local .
python -m flame
```

Rebuilding installs new or updated scanners; restarting alone does not update an image. You do not need to rebuild between ordinary scans. Keep the **`.flame` folder** to preserve scan history, reviews, and raw output. It is ignored by Git.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| `'source' is not recognized` or `fcntl` cannot be imported | You are using Windows Command Prompt/Python. Run the app in Ubuntu through WSL2. |
| Docker is unknown or cannot connect | Start Docker Desktop/Engine; on Windows enable Ubuntu's WSL integration. Verify `docker info` in Ubuntu. |
| `python3 -m venv` fails | Install the virtual-environment package for your Python, such as `python3-venv` on Ubuntu. Verify Python is at least 3.12. |
| Local Docker app fails to start | Run `docker compose logs --tail 100 flame`. Check Docker is using Linux containers and Engine 26+. Re-run the launcher after Docker is ready. |
| `requirements.txt` is missing | Open the project folder and switch to `feat/repository-analysis`. |
| A scanner is missing or Start analysis is disabled | Wait for scanner detection. If a tool is missing, rebuild the image and refresh the page. |
| Port 3000 is occupied | Run `PORT=3001 python -m flame` and open `http://localhost:3001`. |
| No supported input files found | Match the workflow and directory: supported source, files for credential discovery, or Dockerfile/Kubernetes candidates. |
| No configuration inputs were assessed | No recognized supported resources were checked; this is not a clean assessment. |
| Repository or revision unavailable | Check the name/revision. Private repositories are not supported. |
| GitHub API rate limit reached | Wait for the public API limit to reset and retry. |
| `Cross-origin API requests are not allowed` behind a proxy | Configure `FLAME_PUBLIC_ORIGIN` to the exact public URL origin and restart; see [remote configuration](docs/technical-reference.md#configuration-and-access). |
| Scan is partial or failed | Read the execution messages and download raw scanner output for details. |

## For developers and administrators

The [technical reference](docs/technical-reference.md) contains [architecture diagrams](docs/technical-reference.md#architecture), [use-case decisions and deferred integrations](docs/technical-reference.md#use-cases-and-integration-decisions), API details, scanner behavior and licenses, configuration, backups, and tests. Everything needed to start using FLAME is on this page.


## PR automation and saved evidence

Public PRs can run the [pinned-engine scanning workflow](docs/technical-reference.md#automatic-pull-request-scanning). Every result identifies the exact PR head inspected; report mode and finding-threshold mode are explicit. Required incomplete scans fail.

Exports now preserve immutable evidence snapshots with scanner/image/application provenance. Open **Saved reports** for prior snapshots or **Review history** inside a finding for recorded decisions. All current reviewers still share the workspace identity.

The [validation command](docs/technical-reference.md#deduplication-and-false-positive-validation) tests safe deduplication and evaluates independently labeled corpora. The <2% false-positive target has not yet been established by an empirical study.


## Security hardening and upgrades

The launcher now stops the API/worker before the one-time data migration, then restarts both. Existing SQLite history, reviews and reports move atomically from `flame.sqlite` into `database/flame.sqlite` inside the same data directory/volume. Docker initialization saves a migration backup and refuses links or active service locks. Keep the entire volume; do not use `down -v` during an upgrade.

The API runs as UID 10001 with a read-only root filesystem and no Docker socket. The worker runs as UID 10002 and owns scanner workspaces/raw evidence; the API can read those records but cannot modify their files. SQLite alone is in a group-writable database directory. A short-lived root initializer migrates ownership without Docker access. The PowerShell launcher discovers and saves the actual Docker socket group automatically. For direct Compose use on native Linux, set `FLAME_DOCKER_GID` to the daemon socket group; Docker Desktop normally uses 0.

The image supplies an API healthcheck; the worker has its own heartbeat healthcheck. XML scan reports reject DTDs, entities and external references. These changes do not add multi-tenant authorization or prove the <2% false-positive target.
