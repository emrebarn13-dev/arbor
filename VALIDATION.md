# v1.4.0 architecture and maintenance validation

- Full backend suite: 98 tests passed. After changing JSON export to a same-origin download endpoint, all 8 architecture tests passed again. Existing tests were unchanged.
- TypeScript and Next.js Webpack static production build passed. Python 3.11 build environment was recreated after the previous bundled runtime was removed; exact tested versions are recorded in the desktop lockfile.
- Fixtures cover Python relative imports, JS/TS/TSX parsing, aliases, re-exports, emitted-JS-to-TS resolution, computed imports, malformed configuration, syntax errors, size limits and root escape prevention. Inspected fixture code raises if executed; it was not executed.
- Real local Git fixture: changed-commit counts, shallow clone disclosure and parent repository rejection passed. No remote repository was fetched for analysis.
- Frozen service: bundled Python/TypeScript parsers resolved both expected edges across four fixture files, used local Git history, saved and reloaded the snapshot, and returned identical JSON export content.
- Arbor self-analysis: 65 parsed source files, 64 resolved local import observations, zero parser errors. Local history was unavailable for that checkout, correctly producing structural-only indicators.
- UI QA against the frozen service verified map edges, import line evidence, maintenance table, score explanations, refresh and downloaded JSON contents. Native window content/version was observed, but automated control input was unavailable while the QA window was minimized; interactions were tested through the same bundled interface in a browser.
- Real WebView2 folder and portable smoke checks passed: version 1.4.0, English interface, no application browser launch and owned-service shutdown after window close. Final repackaging adds license/documentation only; application behavior is unchanged.
- Installer compiled. Per-user installation flow is unchanged and was not repeated for this release. Existing installation and user scan data were not modified. Generated fixture databases and logs are excluded from distribution.

Static imports are not a runtime call graph. Maintenance priority is an explainable heuristic and is not a security severity, standardized cyclomatic complexity measure or defect probability. See ARCHITECTURE.md for supported resolution and coverage limits.

---

# v1.3.0 English desktop validation

- Backend: 90 tests passed; TypeScript/Next.js Webpack production build and frozen packaging passed.
- Real WebView2 folder, standalone portable and installed desktop smoke checks passed: English UI, no application browser launch, and owned service stopped after window closure.
- Native desktop QA verified finding details, English date controls, copy success confirmation and Save Arbor report. Saved Markdown bytes matched the scoped frozen API report. Clipboard contents were not independently read.
- Seven export formats verified on an isolated 23-issue saved fixture: JSON, CSV, Markdown, PDF, SARIF, CycloneDX and handoff. PDF text and English handoff headings checked. No user repository was scanned or changed.
- English Inno setup and uninstall passed with a separate QA AppId and workspace target; saved data survived uninstall. Production registration was untouched. Shortcuts were not tested.
- Existing WebView2 Runtime was used. Missing-runtime installation is implemented with the signed Microsoft bootstrapper but was not exercised; no clean-VM validation. Native Windows common controls retain OS language.
- Build SDK and bootstrapper hashes were verified; Microsoft bootstrapper signature was valid. Release binaries are unsigned.

---

# v1.2.0 report validation

- Backend: 90 tests passed. Added single/full-scan handoff reports, direct finding locations versus dataflow/declaration roles, Windows/POSIX path boundaries, no invented lines, snapshot-only operation with live file reads prohibited, review metadata, masking and safe JSON fences, missing-finding 404 and active-scan 409.
- TypeScript and Next.js static production build passed. The build uses supported Webpack mode after the local Turbopack CSS worker failed to connect; runtime features and framework versions are unchanged.
- Final frozen API exported all 23 issues from the previously generated five-scanner test snapshot and a correctly scoped single SQL finding. No new user repository was scanned. Reports contain file paths, evidence, remediation/verification guidance and scope limitations, with no AI API dependency.
- Browser QA: whole-scan download link and finding-scoped copy/download controls visible; copy success confirmation observed. The IAB clipboard bridge returned an empty read, so OS clipboard byte contents were not independently verified through that bridge. Report bytes and finding selection were verified through the frozen API.
- Frozen CLI produced `arbor.handoff.md` on a real Gitleaks clean scan. Folder and standalone portable EXEs passed health/version/UI/JavaScript/settings smoke checks with isolated data.
- Fixed portable extraction beyond legacy 260-character paths using application-local .NET switches and Windows extended paths; retested in the same long workspace directory. No registry/system setting was changed.
- Inno Setup 1.2.0 compiled successfully. Per-user install/uninstall flow is unchanged; it was not reinstalled for this report-only release. Previous isolated installer validation remains recorded below. Existing user installation/data were not modified.

The report uses recorded relationships only. It does not infer an import/call graph, read live source files, generate a patch or verify exploitability. Reports may contain sensitive paths and scanner prose; users choose whether and where to share them.

---

# v1.1.0 validation · 2026-11-26

- Backend: 76 tests passed, including parser metadata, ecosystem names, alias bridges, version/manifest boundaries, preserved observations, legacy review migration, expiry, reason/audit enforcement, coverage-aware comparisons, malformed manifests, CI policy and failure handling.
- Official OASIS SARIF 2.1.0 and CycloneDX 1.6 schema tests run offline, with CVSS 3.1 and 4.0 examples. Schema source URLs and SHA-256 are in `backend/tests/schemas/SOURCES.json`.
- Real Semgrep 1.187.0: 16 inert Python cases, four vulnerable/four safe per CWE-78 and CWE-89. Initial production pack missed all four SQL examples; the supplementary Arbor rule detected them without flagging the safe examples. This rule was developed using this corpus, so results are internal regression evidence, not independent/general detection accuracy. Per-case outcomes, version and rules hash are retained in `validation/`.
- Real OSV-Scanner and pip-audit: scanned generated `urllib3==1.26.5` metadata without installing/importing it. Both completed; 30 source observations correlated into 10 issues with all source observations preserved. Explicit Go/Rust call-analysis disable flags and `--no-resolve` are used. OSV reads all packages for observed inventory.
- Real Trivy: generated Dockerfile and requirements metadata, no image build or execution. Completed; 12 observations across dependency/configuration and one inventory component. Telemetry disabled; rule/database cache isolated to workspace.
- Frozen Gitleaks API/CLI: clean pass, potential credential block, missing executable failure, active exception pass, expired exception block, review reason enforcement, audit record, all six exports, and secret redaction checked. Fixtures use synthetic credentials.
- Final frozen five-scanner integration: Semgrep, OSV-Scanner, Gitleaks, Trivy and pip-audit all completed in one CLI scan of the generated inert project. 53 observations produced 23 issues, including 10 correlated dependency issues and 10 issues with CVSS. Its complete SARIF and CycloneDX outputs passed the official schemas. These are test-project counts, not user application findings.
- Next.js production/static build and TypeScript check passed. Browser QA exercised the finding detail, CWE/source evidence, reasoned review save and visible audit history; narrow viewport had no horizontal document overflow.
- Folder launcher and single-file portable EXE passed instance-specific health/version, bundled UI/JavaScript, settings and empty-history smoke checks with PATH restricted to Windows system directories.
- Isolated Inno installer (separate QA AppId) installed and launched, then uninstalled successfully, preserving its separate test database. Existing production AppId and user installation were not used. Shortcut placement and a clean VM were not tested.

Release remains unsigned. There is no DAST, Ghidra integration, hosted CI upload, ASVS certification, OS isolation or multi-user access control. See STANDARDS.md for exact scope.

The sections below are historical validation notes for earlier releases; their scanner gaps do not override the v1.1.0 checks above.

---

# Arbor validation

## Windows v1.0.1: managed scanner installs

- 40 backend tests passed, including fixed tool names/origin validation, SHA-256 mismatch rejection, archive traversal/symlink checks, failed-install publication, and bulk selection.
- Production/static frontend build passed with the Settings installation UI.
- Real downloads and version checks passed for all five catalog tools: Semgrep 1.187.0, OSV-Scanner 2.7.1, Gitleaks 8.30.1, Trivy 0.76.2, pip-audit 2.10.1. Python tools use private CPython 3.13.17 runtimes; no global Python/PATH changes were made.
- Semgrep's generated Windows console launchers were regenerated after relocation and checked. A harmless local test rule matched the expected sample through Arbor's runner (test rule, not a security finding). The local scan required running outside the tool sandbox because its RPC socketpair call was restricted there.
- Frozen EXE API installed Gitleaks, detected it immediately, performed a real scan of a harmless local sample, and handled a repeated install request idempotently. The separate frozen UI also downloaded and installed Trivy.
- Browser verified Install, Install missing scanners, live extraction progress, disabled in-progress controls, Retry after failure, and Ready after successful installation. The preview contains real tool availability, not fixtures.
- Packaged launcher and standalone portable EXE v1.0.1 passed smoke checks.
- Installer smoke testing uses a distinct test AppId to avoid altering an existing Arbor installation's uninstall registration.
- Final isolated v1.0.1 installer, installed-app smoke check, and uninstall all exited 0; its database remained after uninstall. The HKCU test registration required execution outside the tool sandbox. No existing Arbor installation was replaced during validation.
- The packaged Python runtime's additional CA-policy data file is included; HTTPS verification remains enabled.

- Next.js production build and TypeScript check: passed.
- Backend: 23 pytest tests passed. One upstream Starlette/httpx deprecation warning remains.
- Browser: added the actual Arbor source directory, verified detected Python/TypeScript and declared Next.js/React dependencies, missing-tool statuses, explicit scan scope, disabled start with no available scanners, evidence graph, and desktop/narrow layouts.
- Real process integration: pip-audit 2.10.1 ran through Arbor's runner on three generated pinned dependency entries; exit 0, completed, zero findings. This check is dependency metadata only, not a security certification of Arbor or the user's repositories.
- Semgrep, OSV-Scanner, Gitleaks, and Trivy were not installed; their parser fixtures and failure handling were tested, but real binary execution remains unverified.
- ZAP and AI are not enabled.
- PDF exporter: generated real-run and clearly labeled fixture QA reports, rendered all pages, and inspected text/layout and secret masking. QA PDFs are temporary validation artifacts, not shipped findings.

The application does not ship seeded findings. Parser fixtures are test-only synthetic records in real scanner output formats.

## Red / white identity revision

- Production build and TypeScript validation passed after the visual revision.
- Verified the 1440px desktop dashboard, light React Flow graph and its search, scan confirmation modal, and Settings at 720px.
- The 720px view had no horizontal document overflow.
- New geometric SVG A mark, lowercase wordmark, matching favicon, and reusable logo asset.
- Palette and research references are documented in DESIGN.md.

## Windows v1.0.0 packaging

- Windows x64 C# launcher compiled with product/file version 1.0.0.0.
- Next.js static export bundled with a PyInstaller-frozen Python 3.12 service. No Node.js process is required at runtime.
- Packaged-folder smoke check: passed (health, version, UI HTML, bundled JavaScript, settings, empty scan history).
- Standalone EXE: passed the same checks after extracting its embedded runtime, with PATH restricted to Windows system directories and no PYTHONPATH.
- Frozen backend integration: project discovery, evidence graph, denied cross-origin mutation, truthful unavailable-scanner failure, and JSON/CSV/Markdown/PDF exports passed. No external target was scanned.
- Inno Setup Turkish silent install into an isolated workspace directory: exit 0. Installed application's smoke check: exit 0. Uninstall: exit 0; test database outside the application directory remained intact. Final installation log had no exception or shortcut-permission error.
- Default Start Menu/Desktop shortcut placement was not tested because test installation used /NOICONS.
- No clean virtual-machine or different-Windows-version certification was performed. Artifacts are unsigned. External scanner executable validation gaps documented above still apply.

## Unreleased code reliability integrations — 2026-12-11

- Backend: 103 tests passed, including real Ruff 0.17.7 and Biome 2.6.10 subprocess runs against intentionally faulty Python and TypeScript fixtures. Existing security adapters and Git-history checks remain covered.
- Correctness fixtures detected Python F821/B006 and TypeScript undeclared-variable/unreachable-code diagnostics. Tests verify project linter policies cannot disable Arbor's policy and source files are unchanged.
- Frontend: production Next.js build and TypeScript validation passed.
- Managed installation: official release assets downloaded and matched pinned SHA-256 digests. Both tools installed into a separate test tools directory through the actual extraction/publication/version-check path using the verified cached assets. Normal HTTPS download behavior uses the existing installer.
- Validation does not establish comprehensive bug detection or full type checking. No new EXE or GitHub Release was published for these source changes.

## Unreleased language expansion — 2026-12-11

- 107 backend tests passed with real Ruff, Biome, PMD, ShellCheck and Cppcheck paths enabled; Next.js production build and TypeScript checks passed.
- Actual subprocess fixtures detected Java `EqualsNull`, shell `SC2086` and C++ `nullPointer`, with correct relative source paths and lines. Fixtures were unchanged after scanning.
- PMD and ShellCheck official ZIP downloads matched publisher GitHub SHA-256 digests. Real managed-install extraction, version checks and publication passed using those verified cached archives. PMD ran with installed Java 8.
- Cppcheck official MSI matched its publisher digest and was administratively extracted into a separate test directory, without installing it system-wide. Its executable was used for the real C++ fixture. Product installation remains manual-only.
- Tests cover new source discovery, excluded dependency files, unmatched source scope, malformed XML, XML declarations/entities, PMD processing failures and manual-only tool exclusion from bulk installation.
- No new EXE, Git push or release publication was performed for these source changes. Desktop interactive UI was not manually exercised in this update.

## Arbor 1.5.0 release validation — 2026-12-11

- 107 backend tests passed after the version update. Production Next.js export, TypeScript checks, PyInstaller service, C# launchers, Inno Setup installer and portable archive builds completed.
- Frozen service CLI ran Ruff, Biome, PMD, Cppcheck and ShellCheck against isolated fixtures: all five tools completed, producing seven reliability issues. JSON, SARIF, CycloneDX and developer handoff reports were written. Exit code 1 correctly reflects the default untriaged-findings policy, not execution failure.
- Real WebView2 desktop smoke checks passed for the folder application and standalone portable EXE. Backend/static JavaScript/settings checks passed. A fresh isolated workspace returned an empty scan history.
- Payload and portable ZIP inspection found no user databases, scan logs or managed tool receipts; new Biome and PMD policy files are bundled. External scanners and Java remain separate installations.
- Installer compilation passed; the unchanged installation/uninstallation flow was not repeated. Binaries are unsigned.
