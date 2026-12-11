# Managed scanner installation

Settings includes a per-tool Install/Retry action and an Install missing scanners action for Windows x64. Only the ten fixed scanner names are accepted by the API. Downloads never occur automatically or as part of a scan.

Tools install to `ARBOR_DATA_DIR/tools/<name>/current`. On desktop this normally means `%LOCALAPPDATA%\Arbor\data\tools`. No PATH, registry, system Python, or administrator configuration is changed. Existing environment overrides and installed tools remain supported. A validated private tool is discovered without restarting Arbor.

The bundled `app/tool_catalog.json` fixes release versions, official HTTPS URLs, and SHA-256 digests. GitHub release redirects are restricted to GitHub's known release asset hosts. Downloads are checked before extraction or execution. ZIP path traversal, symbolic links, excessive file counts, and oversized archives are rejected. ZIP output is limited to 1 GiB and downloads to 512 MiB per file.

Native tools use official Windows release binaries. Semgrep and pip-audit get separate private CPython runtimes, pip, and their pinned root package wheels. CPython's original `venv` and `ensurepip` standard-library packages are supplied from the matching verified official source release because the embeddable distribution omits them. Transitive dependencies are resolved by pip from PyPI using prebuilt wheels only; repository build scripts and source distributions are not permitted. Root artifact checksums are pinned; transitive package versions are constrained by their publishers rather than a separately bundled complete dependency lock.

Installations are serialized and expose queued/download/verify/extract/install/check states. Progress values denote milestones, with byte progress within each root download; the dependency-install stage remains at its milestone until pip completes. Version-check success is required before publication and before a scanner is shown as managed and ready. Failure preserves any existing tool and exposes Retry. A redacted installer output tail is kept as `install.log` inside the tool's folder; no repository data is part of installation output.

If Arbor is closed during installation, an unpublished staging folder may remain after abrupt process termination; it is never considered an installed scanner. A normal handled failure removes its own unpublished stage. Installed tools, license notices, and private runtime support remain with user data when the application is upgraded or uninstalled.

One-click installation currently supports Windows x64 only. Other platforms retain manual installation guidance. Installation validates executables and version reporting; it does not establish security coverage or prove that every scanner accepts every project format.

Ruff 0.17.7 and Biome 2.6.10 use official standalone Windows x64 binaries, pinned by SHA-256. Neither needs Node.js or an additional Python runtime. Ruff’s platform directory is normalized during installation. Available starting with v1.5.0.

PMD 7.30.0 and ShellCheck 0.12.0 are optional verified ZIP installations. PMD uses the installed Java runtime via an explicit classpath containing only its official distribution libraries; Arbor does not invoke project batch files, Maven or Gradle. A Java version check is part of PMD installation. Java is not automatically installed. ShellCheck runs as a standalone executable.

Cppcheck 2.22.0 is a manual-only integration: install its official Windows distribution, add `cppcheck` to PATH, or configure an absolute `ARBOR_CPPCHECK_PATH`. Install missing scanners skips manual-only entries. Arbor does not run its MSI automatically. These integrations are available starting with v1.5.0.
