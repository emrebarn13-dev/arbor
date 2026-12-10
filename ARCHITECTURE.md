# Architecture and maintenance analysis

Arbor 1.4.0 adds an explicit **Architecture** workspace. Select a project, choose a 30/90/365-day history window, and click **Analyze architecture**. Refresh after source changes. Analysis results are saved locally and can be exported as JSON without rerunning analysis.

## Static module map

- Python uses the standard AST parser; JavaScript, JSX, TypeScript and TSX use pinned Tree-sitter parsers.
- Resolved edges include importer path, import line, literal specifier and target path. Selecting a node shows its recorded imports and incoming relationships.
- Python absolute imports resolve against the project root and `src`. Relative imports resolve from their package directory. This does not execute imports or discover runtime `sys.path` modifications.
- JavaScript/TypeScript supports relative imports, re-exports, literal `require()`/`import()` and nearest strict-JSON `tsconfig.json`/`jsconfig.json` path aliases. Emitted `.js` specifiers may resolve to TypeScript source.
- Unresolved and external imports remain explicitly marked. Computed imports, inherited/JSONC configs, package exports and bundler plugins are not guessed. Literal `require()` can be shadowed and is labelled as syntactic evidence.
- No function call graph, live service map, reachability or exploit path is inferred.

## Maintenance priorities

Each successfully parsed file receives a deterministic policy score, not a security severity or defect prediction:

| Factor | Points | Saturation |
| --- | --- | --- |
| File-level decision points | 0–40 | 40 decisions |
| Distinct incoming + outgoing modules | 0–30 | 20 links |
| Changed non-merge commits in the selected window | 0–30 | 10 commits |

Decision points count language branch/loop/exception/conditional constructs and logical operators. They are not a standardized per-function cyclomatic complexity measurement. Functions and line counts are also shown for context.

When usable history is absent, change frequency remains `null` (unknown) and the structural factors are rescaled from 70 to 100. The UI labels this **Structure only**. Scores with different bases, periods or analysis coverage are not directly comparable. Low fan-in does not prove a file is unused: framework entry points and dynamic references may not be represented.

## Local Git scope

GitHub authentication and network access are not needed. Install Git on the local machine to enable history indicators. Only the selected repository root and local HEAD are inspected. Normal clones carry reachable remote history; ZIP downloads do not. Shallow history and the commit cap are disclosed. No fetch, checkout, hooks or project scripts are run.

The snapshot records HEAD, selected period, number of inspected non-merge commits, shallow state and whether tracked working-tree modifications were present. Maintenance metrics describe current working-tree source; history metrics describe local commits. Untracked files are included in source discovery but have no committed history. Renames are not followed; commits outside local HEAD and unpushed work elsewhere are absent. Parent repository history is not silently applied to a selected subdirectory.

## Limits and persistence

- Same discovery exclusions as security scans; symlinks and paths resolving outside the selected root are excluded.
- Up to 1,500 successfully parsed files, 500 KB per file, 16 MB read source, and the existing 20,000-file discovery limit. Errors and skipped supported files are listed.
- Git output is bounded at 8 MB, each Git command at 12 seconds, history at 1,000 commits. No author names, emails, commit messages or patches are stored.
- Graph display supports 400 files; the evidence table shows up to 500 matching imports and maintenance rows. JSON contains the complete bounded analysis.
- Snapshots include relative paths, source hashes, metrics and import metadata, not full source text. Treat exports as potentially sensitive project information.
- Architecture snapshots are separate from security scan snapshots. Existing scans, finding identities and review history are not rewritten.

## Troubleshooting

| Symptom | First place to inspect |
| --- | --- |
| Missing/incorrect import | `backend/app/source_parser.py` (syntax extraction), then `architecture.py` (resolution) |
| Unexpected priority | `architecture.py` scoring factors and the JSON snapshot's coverage |
| Git unavailable/limited | Git installation, repository root, HEAD and shallow state; `git_history.py` |
| API persistence/refresh issue | Architecture endpoints in `backend/app/main.py` |
| UI graph/table issue | `frontend/components/Architecture.tsx` and `Surface.tsx` |
