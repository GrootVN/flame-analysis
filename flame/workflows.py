"""User questions and bounded coverage; tool count is not a security verdict."""
from .config_inputs import candidates
from .dependency_inputs import inputs
WORKFLOWS = {
    "source": {
        "name": "Review source code", "available": True,
        "description": "Check supported C/C++, Python, or shell source for unsafe patterns.",
        "limitations": ["Language-specific static checks only; no complete data-flow, business-logic, runtime, dependency, or backdoor assurance."],
        "nextSteps": ["Review findings and security-sensitive changes with a teammate; use runtime and dependency checks when those workflows are integrated."],
    },
    "secrets": {
        "name": "Find exposed credentials", "available": True,
        "description": "Search the selected source snapshot across file types; detected values are redacted.",
        "limitations": ["Selected snapshot only: no Git history, push protection, cloud-store discovery, or live credential verification.", "Binary content and nested archives are outside this workflow's coverage."],
        "nextSteps": ["For a confirmed leak, revoke or rotate the credential with its provider; deleting the file is not sufficient.", "History scanning and pre-commit/push prevention require later Git integration."],
    },
    "iac": {
        "name": "Review deployment files", "available": True,
        "description": "Check local Dockerfiles and Kubernetes manifests using Trivy's embedded checks.",
        "limitations": ["Static Dockerfile/Kubernetes checks only: no Terraform/Helm resolution, built-image vulnerabilities, live cluster state, or cloud IAM validation.", "Checks are bundled with the pinned Trivy release, not automatically refreshed during a scan."],
        "nextSteps": ["Validate the built image and deployed environment separately; those integrations need artifact inputs and current advisory data."],
    },
    "semantic": {
        "name": "Python web data flow", "available": True,
        "description": "Reviewed Semgrep rules trace Python web request parameters into SQL statements and file paths.",
        "limitations": ["Python Flask/FastAPI/Django-style request accessors only; intrafunction analysis, two reviewed rules, no complete interfile/framework or business-logic coverage."],
        "nextSteps": ["Review modeled sources and sinks for your framework; other languages and CodeQL build extraction need separate validation."],
    },
    "dependencies": {
        "name": "Dependency vulnerabilities", "available": True,
        "description": "Compare resolved npm package-lock v2/v3 inventories with a fresh, pinned Trivy advisory database, offline.",
        "limitations": ["npm lockfile inventory only, including development packages; no installed/built-image assurance. Other ecosystems, unsupported versions and unresolved inputs are incomplete coverage.", "Requires a separately refreshed advisory database no older than 48 hours, with freshness checked against upstream metadata."],
        "nextSteps": ["Regenerate inconsistent lockfiles; upgrade vulnerable packages and review advisories. Supply resolved inputs before adding other ecosystems or SBOM analysis."],
    },
    "runtime": {
        "name": "Test a running web application or API", "available": False,
        "description": "Needs an authorized test deployment, target allowlist, authentication/context and test data; ZAP and Schemathesis address complementary checks.",
    },
    "fuzzing": {
        "name": "Find crashes with unusual inputs", "available": False,
        "description": "Needs an isolated instrumented build, a useful fuzz harness, seed corpus and crash reproduction before adding AFL++/libFuzzer.",
    },
    "release": {
        "name": "Verify release and supply-chain integrity", "available": False,
        "description": "Needs built artifacts, SBOM/provenance/signatures, trusted policy and maintained malware rules; YARA or ClamAV alone cannot establish absence of a backdoor.",
    },
}


def selected_checks(scan):
    return scan.get("analysisTypes") or [scan.get("analysisType", "source")]


def coverage_for(analysis_type):
    types = [analysis_type] if isinstance(analysis_type, str) else analysis_type
    multiple = len(types) > 1
    checks = [{"id": key, "name": WORKFLOWS[key]["name"],
               "scope": WORKFLOWS[key]["description"],
               "limitations": list(WORKFLOWS[key].get("limitations", [])),
               "nextSteps": list(WORKFLOWS[key].get("nextSteps", []))} for key in types]
    return {"scope": " ".join(check["scope"] for check in checks),
            "limitations": [(check["name"] + ": " if multiple else "") + note for check in checks for note in check["limitations"]],
            "nextSteps": [(check["name"] + ": " if multiple else "") + note for check in checks for note in check["nextSteps"]],
            "checks": checks}


def eligible_files(directory, analysis_type, language, languages):
    files = [path for path in directory.rglob("*") if path.is_file()]
    if analysis_type == "secrets":
        return files
    if analysis_type == "iac":
        return candidates(directory)
    if analysis_type == "dependencies":
        return inputs(directory)
    if analysis_type == "semantic":
        return [p for p in files if p.suffix == ".py"]
    extensions = languages[language]["extensions"]
    return [p for p in files if p.suffix.lower() in extensions]


INPUT_TYPES = [
    {"id":"repository","name":"Repository","available":True,"description":"Code, resolved dependency lockfiles and deployment configuration.","checks":["source","secrets","iac","dependencies","semantic"]},
    {"id":"runtime","name":"Running application","available":False,"description":"Requires an authorized staging target, API schema, authentication and resettable test data.","checks":["runtime"]},
    {"id":"artifact","name":"Built artifact","available":False,"description":"Requires immutable release artifacts, SBOM/provenance and trusted identities; native fuzzing also needs an instrumented harness and corpus.","checks":["release","fuzzing"]},
]
