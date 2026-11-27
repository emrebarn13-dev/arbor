# Headless CI execution

The Python entry point and bundled Windows CLI use the same scanner runner and parsers as the UI. They never install project dependencies or run repository code. Provision the external scanners before the job. A missing/incompatible scanner fails coverage; it cannot silently pass a gate.

From the Arbor backend directory, with backend requirements installed:

```powershell
python -m app.cli C:\repos\authorized-project --scanners semgrep osv-scanner gitleaks --authorized --network-acknowledged --output C:\reports\arbor --data-dir C:\ci-data\arbor
$scanExit = $LASTEXITCODE
# Publish C:\reports\arbor as a CI artifact even when the gate blocks.
exit $scanExit
```

The installed or extracted portable folder also contains `Arbor.CLI.cmd`:

```powershell
& 'C:\path\Arbor\Arbor.CLI.cmd' C:\repos\authorized-project --scanners gitleaks --authorized --network-acknowledged --output C:\reports\arbor --data-dir "$env:LOCALAPPDATA\Arbor\data"
exit $LASTEXITCODE
```

Use a dedicated `--data-dir` for parallel jobs and keep both output/data directories outside the scanned project. Scanners installed through Arbor reside in that data directory's `tools` subdirectory. Alternatively provision trusted executables on PATH or use absolute `ARBOR_*_PATH` overrides. Existing environment PATH and scanner configuration are trusted administrator input. UI review decisions are not imported into CI gates; reviewed exceptions must be explicitly committed in the job policy.

Outputs: `arbor.json` (issues and original observations), `arbor.sarif`, `arbor.cdx.json`, `arbor.handoff.md` (AI/developer Markdown handoff), and `gate.json`. Upload SARIF to a compatible code-scanning service using its own documented permissions; Arbor does not automatically upload results. Retain reports according to your repository's sensitivity requirements.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Every selected scanner completed and the policy passed |
| 1 | Complete scan; one or more issues blocked by policy |
| 2 | Configuration, execution, coverage or report-write failure |

The default version 1 gate blocks critical/high findings and unknown/untriaged findings, including potential credentials. To change it, pass `--policy C:\ci\arbor-policy.json`:

```json
{
  "version": 1,
  "fail_severities": ["critical", "high"],
  "fail_unknown": true,
  "suppressions": []
}
```

An exception must contain an exact `issue_id`, a `reason` of at least 10 characters, and timezone-aware ISO `expires_at`. Expired exceptions do not suppress issues. Active exceptions are recorded in the gate report and SARIF, with their reason. No broad regex or scanner-wide suppression is accepted.

For reproducible/offline Semgrep rules, provide `--semgrep-rules C:\ci\reviewed-rules.json`. This **replaces** the default registry pack and bundled supplementary rule; provide the complete reviewed rule set. Record its hash with CI artifacts. This does not make advisory scanners offline. The default Semgrep registry pack can change upstream; Arbor does not claim reproducibility of an unpinned remote pack.

Running with `--authorized --network-acknowledged` is an explicit statement by the operator. No DAST or live network target scan is performed.
