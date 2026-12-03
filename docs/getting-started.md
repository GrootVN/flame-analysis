# Getting started with FLAME

FLAME checks source code for possible problems. You give it the address of a public GitHub repository, choose the kind of code, and review the findings in your browser. You do not need to install the individual scanners yourself.

The application runs on your computer. GitHub stores the project source; visiting the GitHub page does not launch the application.

## What you need

| Item | What it does |
| --- | --- |
| Git | Downloads the project from GitHub |
| Python 3.12 or newer | Runs the FLAME application |
| Docker | Runs the code-checking tools in separate containers |
| A web browser | Displays the FLAME interface |

Use Linux or Ubuntu through WSL2 on Windows. Native Windows Python is not supported. A GitHub account or token is not needed for scans of public repositories. Private repositories are not supported yet.

## Windows: prepare the right terminal

These instructions use two different terminals. Commands labeled **PowerShell** belong in Windows; commands labeled **Ubuntu** belong in WSL. Do not paste the Ubuntu commands at a `C:\...>` prompt.

1. Open **PowerShell as Administrator** and run:

   ```powershell
   wsl --install -d Ubuntu
   ```

2. Restart if prompted. Open **Ubuntu** from the Start menu and finish creating its Linux username and password.
3. Install [Docker Desktop for Windows](https://docs.docker.com/desktop/setup/install/windows-install/), start it, and use Linux containers.
4. In Docker Desktop, enable **Settings → Resources → WSL Integration** for your Ubuntu distribution. See the [official WSL integration guide](https://docs.docker.com/desktop/features/wsl/) if the settings differ in your version.
5. In the **Ubuntu terminal**, install the basic packages:

   ```bash
   sudo apt update
   sudo apt install -y git python3 python3-venv
   python3 --version
   docker info
   ```

Python must be version 3.12 or newer. `docker info` should show Docker server information rather than an error. If your Ubuntu version provides an older Python, install/use a supported Python 3.12+ environment before continuing.

You can also follow [Microsoft's WSL installation guide](https://learn.microsoft.com/en-us/windows/wsl/install).

## Linux: prepare your computer

Install Git, Python 3.12+ with virtual-environment support, and Docker Engine using your distribution's instructions. Start Docker and verify your user can run `docker info` without an error. Continue in your Linux terminal.

## Download, install, and start

In **Ubuntu or Linux**, run these commands one line at a time:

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

The implementation is on `feat/repository-analysis` while [pull request #1](https://github.com/GrootVN/flame-analysis/pull/1) is under review. That branch contains the executable application.

The virtual environment (`.venv`) keeps this project's Python packages together. The Docker build prepares the scanners and needs an internet connection; it may take several minutes. The scanners themselves run without network access.

Keep the final command running and open **[http://localhost:3000](http://localhost:3000)** in your browser. On Windows, use your normal Windows browser. Keep Docker Desktop running too.

## Your first scan

1. Enter `david-a-wheeler/flawfinder` in **GitHub repository**.
2. Click **Load revisions**, then keep the selected default branch. A revision is the version of the repository to inspect.
3. Leave **Directory** empty to check the whole repository.
4. Choose **C / C++ source**. Keep the default scanners and click **Start analysis**.
5. Wait for the scan to finish. Click a finding to see its explanation, original evidence, and link to the source code.
6. Save a review decision or use **Export text / Export CSV** to download a report.

The additional Python and Shell options are available after updating to the scanner expansion on the implementation branch and rebuilding the Docker image. Choose **Python** for `.py` code or **Shell scripts** for `.sh`, `.bash`, and `.ksh` files. FLAME automatically selects compatible scanners. A mixed-language repository can be scanned once per language.

A finding is a warning to investigate, not proof that the code is broken. A completed scan also does not prove that the code has no vulnerabilities. If a tool cannot inspect some files, FLAME shows an incomplete result instead of treating it as a clean scan.

## Stop, restart, and update

To stop FLAME, press **Ctrl+C** in its terminal. To start it another day:

```bash
cd ~/flame-analysis
source .venv/bin/activate
python -m flame
```

To update an existing copy, stop the app and run:

```bash
git pull --ff-only
source .venv/bin/activate
python -m pip install -r requirements.txt
docker build -f scanners.Dockerfile -t flame-scanners:local .
python -m flame
```

Keep the `.flame` folder: it stores your history, findings, decisions, and raw output. It is ignored by Git and should not be uploaded with your code.

## Common problems

| Message or symptom | Meaning and next step |
| --- | --- |
| `'source' is not recognized` | You are in Windows Command Prompt. Open Ubuntu and run the Linux instructions there. |
| `'docker' is not recognized` | Install/start Docker Desktop and enable Ubuntu's WSL integration. Run `docker info` in Ubuntu. |
| `fcntl` cannot be imported | Windows Python is running the app. Use Python inside Ubuntu/WSL instead. |
| The virtual environment cannot be created | Install the virtual-environment package for your Python, such as `python3-venv` on Ubuntu. |
| Docker cannot connect to its daemon | Start Docker Desktop/Engine and check its integration with your terminal. |
| A scanner is missing or the start button is disabled | Run the Docker build command again to install the current scanner set, then refresh the browser. |
| `requirements.txt` is missing | Verify you are in the `flame-analysis` directory on the implementation branch. |
| Port 3000 is occupied | Run `PORT=3001 python -m flame`, then open `http://localhost:3001`. |
| No supported files found | Check the selected language and directory. Extensionless shell scripts are not included in this release. |
| Partial or failed outcome | Open the execution messages and raw scanner outputs to see what could not be checked. |

For more detail, read [Docker explained](docker-explained.md), the [scanner catalog](scanners.md), and [technical operations](https://github.com/GrootVN/flame-analysis/blob/feat/repository-analysis/docs/operations.md).
