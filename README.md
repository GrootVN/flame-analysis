# FLAME repository analysis

Check a public GitHub repository for possible code problems, exposed credentials, or deployment-file mistakes. Review the findings in your browser and download a report. Source checks support **C/C++, Python, and shell scripts**; credential and deployment checks can run alongside source checks.

[Install and open](#install-and-open) · [Run your first scan](#run-your-first-scan) · [Troubleshooting](#troubleshooting) · [Technical reference](docs/technical-reference.md)

The runnable application is on **[feat/repository-analysis](https://github.com/GrootVN/flame-analysis/tree/feat/repository-analysis)** while [pull request #1](https://github.com/GrootVN/flame-analysis/pull/1) is under review. Use the clone command below to get that branch. This is an application you run on your computer; GitHub does not host a running version.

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

## Run your first scan

1. Enter **`david-a-wheeler/flawfinder`** in GitHub repository.
2. Click **Load revisions** and keep the default branch. Leave Directory empty to check the whole repository.
3. Keep **Review source code**, **C / C++ source**, and the default scanners, then click **Start analysis**.
4. Click a finding to read its evidence and open the exact source revision on GitHub.
5. Save a review decision, or use **Export text / Export CSV** to download the results.

For your own repository, tick **one or more** boxes under **What do you want to check?** You can combine source, credential and deployment checks in one analysis. Default mode selects compatible tools for every checked category; Advanced Options lets you choose a subset, with at least one scanner per selected check. Source checks also require a matching language. Scan mixed-language repositories once per language.

| Your question | Workflow and tool | Important limit |
| --- | --- | --- |
| Does source contain known unsafe patterns? | Review source code; tools below | Static checks for the selected language, not complete application security analysis |
| Does this version expose a credential? | Find exposed credentials; Gitleaks | Selected snapshot only; values are redacted; no history, push protection or credential verification |
| Do deployment files contain risky settings? | Review deployment files; Trivy | Dockerfiles and Kubernetes manifests only; no dependency, built-image or live-environment assessment |

All selected checks share one downloaded revision. Results show each check’s candidate-file count and outcome. If one check has no supported inputs or fails, other checks continue and the overall result is **partial** when usable results exist.

Every saved result and exported report includes **scope limits and follow-up steps**. Check these before interpreting a result. Confirmed exposed credentials need provider-side revocation/rotation; deleting the source line alone does not resolve exposure.

| Choose | Tools used | What they check |
| --- | --- | --- |
| C / C++ | Cppcheck, Flawfinder | Programming errors and potentially unsafe patterns |
| Python | Bandit | Common Python security issues |
| Shell scripts | ShellCheck | Shell syntax, quoting, and scripting mistakes |

These tools run locally with **no scanner subscription or API key**. They use your computer's resources. A finding is a warning to investigate, not proof of a vulnerability. A completed scan does not prove the code is problem-free. **Partial** means coverage is incomplete; inspect the execution messages and raw output.

Deeper source analysis, dependency scanning, runtime/API testing, fuzzing and release-integrity checks appear under **Checks that need future integration**. They cannot be started until their required inputs and integrations exist. The [use-case decisions and backlog](docs/technical-reference.md#use-cases-and-integration-decisions) explain those gaps.

To submit more work, click **New analysis** while a scan runs. Queued and running jobs appear under **In progress**. **Final results** shows one latest finished result per repository, replacing repeated sidebar entries as new runs finish. Each run still has its own settings, results and cancellation control; existing saved reports remain accessible by their links. Analyses and their scanners run **one at a time** to stay within the local resource budget.

## Stop, restart, and update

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
