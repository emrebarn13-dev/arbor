# Arbor

**Application security analysis for local source repositories.**

Arbor brings static analysis, dependency vulnerabilities, secret detection and configuration findings into a Windows desktop workspace. It preserves scanner evidence, connects findings to their reported file locations, and produces remediation reports for developers and coding assistants.

Version **1.4.0** · Windows x64 · English interface and reports

## Architecture and maintenance

The Architecture workspace maps static Python and JavaScript/TypeScript imports with file/line evidence. Maintenance priorities combine explainable file-level decision points, incoming/outgoing links and optional local Git change frequency. Git is optional; missing and shallow history are disclosed. Analysis runs locally without executing project code and exports a saved JSON snapshot. See [architecture scope and scoring](ARCHITECTURE.md).

## Capabilities

- Run Semgrep, OSV-Scanner, Gitleaks, Trivy and pip-audit from one workspace.
- Install supported scanners from Settings with verified downloads and private tool directories.
- Inspect findings by severity, scanner, file, rule and review status.
- Correlate dependency findings conservatively while retaining original observations and conflicting metadata.
- Explore project structure, declared JavaScript dependencies and scanner-reported locations in an interactive graph.
- Record reasoned review decisions, optional expiry dates and local audit history.
- Compare scans with coverage-aware absent and unverified states.
- Export JSON, CSV, Markdown, PDF, SARIF 2.1.0, CycloneDX 1.6 and developer handoff reports.
- Run headless scans with explicit CI policies and machine-readable exit codes.

## Windows installation

Use one of the versioned distribution artifacts:

| Artifact | Use |
| --- | --- |
| `Arbor-Setup-1.4.0-x64.exe` | Per-user installation with an English setup wizard |
| `Arbor-1.4.0-x64.exe` | Standalone portable launcher |
| `Arbor-1.4.0-x64-Portable.zip` | Extractable application folder, including CLI entry point |

**Requirements:** Windows 10 version 1809 or later / Windows 11, x64, .NET Framework 4.8 and Microsoft WebView2 Runtime. Setup installs WebView2 through the official Microsoft bootstrapper when missing; this requires internet access. Python and Node.js are not required for packaged installations. Release executables are currently unsigned.

Arbor opens in its own resizable desktop window. The interface and generated reports use English; original scanner text, user content and paths are preserved. Native Windows common dialogs follow the operating system language.

Application data is stored under `%LOCALAPPDATA%\Arbor\data`. Uninstalling preserves this directory. Scanner installations are optional and managed separately through **Settings**.

## Scan a project

1. Add an absolute local repository path in **Projects**.
2. Open **Settings** and install or verify the scanners required for the project.
3. Create a scan, select scanners, and review the authorization and network disclosure.
4. Inspect findings and source observations; record review decisions where appropriate.
5. Export a scan report or use **Copy finding report** / **Download report** for a single finding.

Handoff reports include reported paths and lines, supporting observations, recorded relationships, remediation guidance and verification steps. Reports use the stored scan snapshot and do not reread live source files. They are not automatically sent to an AI provider.

## Scanner coverage

| Scanner | Analysis | Scope |
| --- | --- | --- |
| Semgrep | Static application security analysis | Security-audit rules plus a supplementary Python request-to-SQL rule |
| OSV-Scanner | Dependency vulnerabilities | Supported source manifests; call analysis disabled |
| Gitleaks | Potential secrets | Working-tree files; Git history is not scanned |
| Trivy | Vulnerabilities, misconfigurations and secrets | Filesystem analysis; categories remain separate |
| pip-audit | Python dependency vulnerabilities | Root `requirements.txt` with plain, fully pinned requirements |

Missing tools, incompatible CLIs and incomplete scanner execution are reported as coverage failures. An empty result is meaningful only within the coverage of the completed scanners. Scanners may contact advisory services or download rules and vulnerability databases.

For managed installation behavior and executable overrides, see [scanner installation](backend/INSTALLATION.md) and [security model](SECURITY.md).

## Architecture

```text
Windows desktop window (WinForms + WebView2)
                     |
             Local loopback API
                     |
       FastAPI / SQLAlchemy / SQLite
                     |
      Scanner subprocesses and parsers
```

The frontend uses Next.js, React and TypeScript with React Flow and Recharts. Desktop builds embed a static frontend and frozen Python backend. The window starts its own API instance and stops it on closure. Application navigation remains on the local origin; user-selected external references open in the default browser.

## Development

Requirements: Python 3.12, Node.js 20.9 or later, and npm. Run these commands from the repository root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
npm --prefix frontend ci
```

Start the API:

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal, start the frontend from the repository root:

```powershell
npm --prefix frontend run dev
```

The development interface is available at `http://127.0.0.1:3000`; API requests are forwarded to `127.0.0.1:8000`. The browser is used for development only. Packaged Windows builds use the desktop host.

Set `ARBOR_DATA_DIR` before starting the backend to override development storage. Keep scan output and Arbor data outside the repository being scanned.

### Validation

```powershell
Push-Location backend
..\.venv\Scripts\python.exe -m pytest -q
Pop-Location
npm --prefix frontend run typecheck
npm --prefix frontend run build
```

Release 1.3.0 validation includes 90 backend tests, production frontend compilation, real WebView2 startup/shutdown checks, isolated installation/uninstallation, and seven report export formats. Detailed evidence and untested paths are documented in [VALIDATION.md](VALIDATION.md).

### Desktop build

Install the dependencies in `desktop/requirements-build.lock.txt` into a dedicated Python build environment, install frontend dependencies, and run:

```powershell
./desktop/Build-Windows.ps1 -Python C:\build-venv\Scripts\python.exe -OutputDirectory C:\release
```

The build additionally requires the .NET Framework C# compiler and Inno Setup 6. WebView2 artifacts are hash-pinned; the Microsoft runtime bootstrapper signature is checked. See [desktop packaging](desktop/README.md) for build and smoke-test details.

## CI integration

The headless CLI uses the same scanner runner and parsers as the desktop application. Provision scanners before running a job.

```powershell
# From backend, with the Python environment activated
python -m app.cli C:\repos\project --scanners semgrep osv-scanner gitleaks --authorized --network-acknowledged --output C:\reports\arbor --data-dir C:\ci-data\arbor
```

| Exit code | Meaning |
| --- | --- |
| `0` | Selected scanners completed and policy passed |
| `1` | Scan completed; policy blocked one or more issues |
| `2` | Configuration, execution, coverage or report-write failure |

See [CI documentation](backend/CI.md) for policies, expiring exceptions and output artifacts.

## Security and limitations

Arbor is designed for a single trusted user on loopback. It does not provide multi-user authentication, OS sandboxing or encrypted storage. Scanner processes and their configurations must be trusted. Arbor does not execute project code or install project dependencies, but third-party scanners operate with the current user's permissions.

Findings require review. Arbor does not establish exploitability or reachability, prove that a project is secure, or certify compliance with OWASP, ASVS, SOC 2 or ISO standards. Graph relationships reflect recorded evidence; they do not infer call graphs or exploit paths. DAST and automatic AI patch generation are not implemented.

Reports can contain local paths and scanner-authored content. Review them before sharing. See [SECURITY.md](SECURITY.md) for trust boundaries and [STANDARDS.md](STANDARDS.md) for interoperability and coverage limits.

## Documentation

- [Desktop packaging and runtime](desktop/README.md)
- [Managed scanner installation](backend/INSTALLATION.md)
- [Headless CLI and CI policies](backend/CI.md)
- [Security model](SECURITY.md)
- [Standards, coverage and limits](STANDARDS.md)
- [Validation evidence](VALIDATION.md)

Third-party software remains subject to its respective licenses. Packaged distributions include collected notices under `ThirdPartyNotices`.
