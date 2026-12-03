# Scanner catalog and low-cost choices

FLAME combines independent code-checking programs. Each one inspects a particular language or kind of issue. The integrated tools run locally without a scanner subscription or API key. Local computing and storage still have a cost.

Research checked December 3, 2026. The implementation on [feat/repository-analysis](https://github.com/GrootVN/flame-analysis/tree/feat/repository-analysis) includes the four adapters below. Rebuild the scanner image to install the additions.

## Included tools

| Tool | Language selection | What it looks for | Upstream license | Scanner subscription |
| --- | --- | --- | --- | --- |
| [Cppcheck](https://github.com/danmar/cppcheck) | C / C++ | Programming errors and suspicious behavior | GPL-3.0 | None |
| [Flawfinder](https://github.com/david-a-wheeler/flawfinder) | C / C++ | Potentially unsafe functions and patterns | GPL-2.0-or-later | None |
| [Bandit](https://github.com/PyCQA/bandit) — added | Python | Common Python security issues, such as unsafe process execution | Apache-2.0 | None |
| [ShellCheck](https://github.com/koalaman/shellcheck) — added | Shell scripts | Shell syntax, quoting, and scripting mistakes | GPL-3.0 | None |

Licenses above identify the tools' upstream licenses, not a license for this repository. Preserve their notices and consult their actual license files if redistributing scanner software or images.

## Why add Bandit and ShellCheck?

**Bandit** extends FLAME to Python without requiring a project build or a hosted service. It reads Python syntax rather than executing repository code. It provides structured findings with rule IDs, severity, confidence, and CWE identifiers where available. See [Bandit's introduction](https://github.com/PyCQA/bandit), [command reference](https://bandit.readthedocs.io/en/latest/man/bandit.html), and [JSON format](https://bandit.readthedocs.io/en/latest/formatters/json.html).

**ShellCheck** catches mistakes in scripts commonly used for setup and automation. It does not need to execute those scripts or connect to a paid service. FLAME uses its JSON format, preserving SC rule IDs, locations, and native severity. See [ShellCheck's introduction](https://github.com/koalaman/shellcheck) and [command/exit-code reference](https://github.com/koalaman/shellcheck/blob/master/shellcheck.1.md).

These tools add different language coverage; they do not replace the existing C/C++ checks. One scan uses one selected language. For a mixed repository, run separate scans for each language.

## How to enable them

In your Linux/Ubuntu terminal, stop the app and run these commands from the implementation checkout:

```bash
git pull --ff-only
source .venv/bin/activate
python -m pip install -r requirements.txt
docker build -f scanners.Dockerfile -t flame-scanners:local .
python -m flame
```

Select **Python** or **Shell scripts** under Source language. Default mode selects the compatible scanner automatically. Advanced Options → Custom lets you choose a compatible subset. The interface detects tools actually present in the image; an older image prompts a rebuild.

For a small demonstration, scan `GrootVN/flame-analysis` at revision `feat/repository-analysis`. Choose Python with Directory `tests/fixtures/scanners/python`, or Shell scripts with Directory `tests/fixtures/scanners/shell`. These intentionally flagged examples are static-analysis fixtures, not application code to run.

## Scope and interpretation

- C/C++ extensions: `.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hpp`, `.hxx`, `.hh`.
- Python extension: `.py`. Bandit uses the Python syntax supported by the interpreter in the scanner image; newer syntax may be reported as a processing error.
- Shell extensions: `.sh`, `.bash`, `.ksh`. Extensionless scripts and unsupported shells such as PowerShell/fish are not included. ShellCheck itself diagnoses unsupported syntax/shells.
- Repository `.bandit` and `.shellcheckrc` configuration files are not loaded. ShellCheck inline directives still apply. Bandit `# nosec` suppressions are ignored to expose the full configured scan.
- Each scanner runs in a separate restricted container without network access. Repository code and scripts are not executed.
- Bandit processing errors and ShellCheck read/invocation failures make coverage incomplete. Any usable findings and original output are retained and the scan is labeled partial or failed, rather than reported as a clean success.
- Findings are review prompts, not automatic confirmation of a vulnerability. Tool severity scales remain separate.
- Exact duplicate observations within a tool are consolidated. Cross-tool equivalence is not inferred.

## Version strategy

Bandit is pinned to **1.9.4**, the release verified from [PyPI](https://pypi.org/project/bandit/1.9.4/). It is installed into a container-only virtual environment; no new host scanner package is needed. Cppcheck, Flawfinder, and ShellCheck use Debian Bookworm packages. The image ID and actual reported versions are saved with each scan. Distribution versions may lag upstream; upgrades should be rebuilt and tested before replacing a known image.

## Other option considered

[Semgrep Community Edition](https://docs.semgrep.dev/semgrep-ce-languages) supports multiple languages and remains a candidate for a future adapter. It is not included in this change: a useful integration needs an explicit, versioned rule bundle with known licensing and offline availability. Some proprietary Semgrep features and rule offerings differ from the community engine. We chose the narrower Bandit/ShellCheck integrations first because their built-in checks fit the current offline runner.
