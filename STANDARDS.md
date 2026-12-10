# v1.4.0 coverage and limits

The desktop host uses same-origin WebView2 navigation with host objects and web messages disabled. External references open only on user action. This does not create a multi-user security boundary.

This is a single-user local security analysis workbench. Schema validation is format interoperability evidence; it is not an OWASP, ASVS, SOC 2 or ISO certification.

| Area | Implemented and checked | Limit |
| --- | --- | --- |
| Finding provenance | Original classification, safe evidence, advisory aliases, source observations; conservative dependency correlation | SAST and secret findings are not guessed to be duplicates across scanners; differing ecosystem/version/manifest remains separate |
| Severity | Scanner classification kept separately from original rule level; CVSS 3.0/3.1/4.0 base vectors calculated and attributed | No inferred CVSS vectors, exploitability, reachability, EPSS or KEV claims |
| CWE | Scanner-provided IDs retained; Arbor supplementary SQL rule explicitly maps CWE-89 | No claim that all CWE or OWASP categories are covered |
| SARIF | Version 2.1.0; rule/result/location/source properties, incomplete execution notifications, reasoned suppressions | Validated against the OASIS schema; no authenticated upload into GitHub/GitLab was performed |
| SBOM | CycloneDX 1.6; observed package-lock records, package.json declarations, simple requirements pins and scanner inventory; PURLs where supported | Marked incomplete; unsupported manifests and unresolved constraints are disclosed; no fabricated transitive build/runtime graph or VEX assertions |
| Triage | Open/reviewed/accepted risk/false positive/manual resolved; reasons for disposition, optional expiry, local before/after audit records | Single local user, no identity attribution, RBAC, tamper-evident audit or approval workflow |
| History | Immutable scanner snapshots, fingerprint/alias identity where available; missing coverage distinguished from absence | Absence/manual resolution is not verification of a fix; semantic renames and changed versions are not automatically linked |
| CI | Same runner, JSON policy, exact time-limited suppressions, complete/blocked/incomplete exit codes | No hosted CI account integration or branch protection configured |
| Accuracy | Real Semgrep 1.187.0 on 16 labelled, inert Python cases: CWE-78 and CWE-89, positive and negative examples | Small internal regression corpus; supplementary SQL rule was developed using these examples. Not independent/held-out evaluation or general accuracy evidence |
| Local execution | Loopback, origin/header checks, redacted secrets, bounded output, timeouts, no project build/install | No OS isolation, multi-user authentication or guaranteed child-process-tree termination |
| Developer handoff | Snapshot-based Markdown, single finding/full scan, file index, explicit source/flow/declaration relationships, remediation and verification guidance; local copy/download | No live source snippets, inferred call graph, AI API requests, automatic patch or verified fix |
| Dynamic testing | Disabled | Authorized target scoping, authentication/session handling, safe DAST orchestration and fix verification remain unimplemented |

OWASP ASVS includes requirements that need application design review, authorization/session testing and runtime verification. Arbor's static/dependency/secret/configuration findings can support those activities, but cannot establish that an application meets ASVS. Ghidra integration remains deferred.

Benchmark provenance and per-case outcomes are under `validation/`; the runner is `backend/benchmarks/run.py`. Upstream Semgrep registry rules are fetched by the scanner and are not bundled in this release. The supplementary Arbor SQL rule is included under `backend/app/rules/` and follows intraprocedural request-to-query patterns; developers must review database APIs, sanitization and reachability.

## Architecture scope

Static module import resolution and maintenance indicators are described in [ARCHITECTURE.md](ARCHITECTURE.md). They are distinct from the existing security evidence graph and scan snapshots. Unresolved imports, parse failures, analysis limits and missing/shallow Git history are disclosed. Maintenance scores are policy heuristics, not standardized complexity, defect probability or vulnerability severity.
