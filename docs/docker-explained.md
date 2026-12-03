# Docker explained

Docker runs programs in separate environments called **containers**. Each environment has the program and the dependencies it needs. FLAME uses this to run code-checking tools without asking you to install each tool directly on your computer.

## Three terms

| Term | Plain-language meaning | In FLAME |
| --- | --- | --- |
| Dockerfile | A recipe for preparing the tools | `scanners.Dockerfile` |
| Image | The prepared environment, saved for reuse | `flame-scanners:local` |
| Container | A running copy of that environment | A temporary scanner inspecting your source code |

Building an image is like preparing a toolbox. Starting a container is like taking that toolbox to do a job.

## Where Docker fits

```mermaid
flowchart LR
    A[Browser interface] --> B[FLAME Python application]
    B --> C[Download exact GitHub revision]
    C --> D[Scanners in Docker containers]
    D --> E[Saved findings and reports]
    E --> A
```

Your Python application manages the scan. Docker runs only the scanners in this release. The interface opens in your browser.

FLAME gives scanner containers read-only access to the downloaded source. The containers cannot change that source, have no network access, and have limits on CPU, memory, time, and output. FLAME removes the containers after execution and retains results separately in `.flame`.

## Windows: Docker Desktop and WSL2

**Docker Desktop** manages the container engine. **WSL2** supplies the Ubuntu environment where FLAME's Python application runs. Docker Desktop's WSL integration lets that application start scanner containers.

Keep Docker Desktop running and use an Ubuntu terminal for the project commands. Installing Docker Desktop does not mean every existing Windows terminal will immediately recognize the `docker` command; verify it from the terminal you will actually use.

## Commands you will use

Check that Docker is running:

```bash
docker info
```

Prepare or update the scanners, from the project directory:

```bash
docker build -f scanners.Dockerfile -t flame-scanners:local .
```

See the prepared image:

```bash
docker image ls flame-scanners
```

You do not have to type `docker run` for each scan. FLAME starts and removes the scanner containers for you.

## When do I rebuild?

Rebuild after a project update that changes `scanners.Dockerfile` or `scanner-support/`, or when the interface says a scanner is missing. Rebuilding installs the newly configured tools. Restarting the app alone does not update an existing image.

You usually do not need to rebuild between scans. The first build downloads software; later builds can reuse unchanged layers.

## Cost

The integrated scanner tools do not require a paid scanner subscription or API key. They use your computer's processing power and storage. Cloud hosting, if you choose it later, is a separate cost. Docker Desktop's terms depend on how it is used; see [Docker's subscription overview](https://docs.docker.com/subscription/) for your situation.

## Docker is not a complete virtual computer

A container isolates a process and its environment. It is generally lighter than a full virtual machine. On Windows, Docker Desktop uses a Linux environment to run our Linux containers. You do not need to manage that environment manually for each scan.

Return to [Getting started](getting-started.md) for the full installation sequence.
