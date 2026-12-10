"""Evidence-backed module graph and transparent maintenance indicators."""
import hashlib
import json
from pathlib import Path, PurePosixPath
from .core import now
from .discovery import discover
from .source_parser import parse_python, parse_javascript
from .git_history import history

EXTENSIONS = {'.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts'}
MAX_FILES = 1500
MAX_FILE_BYTES = 500_000
MAX_TOTAL_BYTES = 16_000_000


def analyze(root, days=90):
    root = Path(root).resolve()
    inventory = discover(root)
    files = {}
    coverage = []
    total_bytes = 0
    candidates = [item['path'] for item in inventory['files'] if Path(item['path']).suffix in EXTENSIONS]
    for relative in candidates:
        if len(files) >= MAX_FILES:
            coverage.append({'path': relative, 'status': 'file_limit'})
            continue
        file = root / relative
        try:
            # Recheck symlinks and containment after discovery, including parent directories.
            if any(part.is_symlink() for part in [file, *file.parents] if part != root and part.is_relative_to(root)):
                raise ValueError('Symlink excluded')
            if not file.resolve().is_relative_to(root):
                raise ValueError('Outside project')
            if file.stat().st_size > MAX_FILE_BYTES or total_bytes + file.stat().st_size > MAX_TOTAL_BYTES:
                coverage.append({'path': relative, 'status': 'size_limit'})
                continue
            with file.open('rb') as stream:
                content = stream.read(MAX_FILE_BYTES + 1)
            if len(content) > MAX_FILE_BYTES:
                raise ValueError('File grew beyond budget')
            total_bytes += len(content)
            parsed = parse_python(content) if file.suffix == '.py' else parse_javascript(content, file.suffix)
            files[relative] = {**parsed, 'path': relative, 'lines': len(content.splitlines()),
                               'sha256': hashlib.sha256(content).hexdigest()}
            coverage.append({'path': relative, 'status': 'parsed', 'parser': parsed['parser']})
        except (OSError, ValueError, SyntaxError, UnicodeError, RecursionError, LookupError):
            coverage.append({'path': relative, 'status': 'unreadable_or_parse_error'})
    paths = set(files)
    relationships = []
    config_warnings = set()
    alias_cache = {}

    def existing(base, python=False):
        candidates = [base]
        if python:
            candidates += [base+'.py', base+'/__init__.py']
        else:
            # TypeScript commonly uses emitted .js specifiers for source .ts modules.
            if base.endswith(('.js', '.jsx', '.mjs', '.cjs')):
                stem = base.rsplit('.', 1)[0]
                candidates += [stem+extension for extension in ['.ts', '.tsx', '.mts', '.cts']]
            candidates += [base+extension for extension in ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts']]
            candidates += [base+'/index'+extension for extension in ['.ts', '.tsx', '.js', '.jsx']]
        return next((candidate for candidate in candidates if candidate in paths), None)

    def normalize(base):
        parts = []
        for part in PurePosixPath(base).parts:
            if part == '..':
                if not parts:
                    return None
                parts.pop()
            elif part not in {'.', ''}:
                parts.append(part)
        return '/'.join(parts)

    def python_targets(relative, item):
        specifier = item['specifier'].replace('.', '/')
        if item['level']:
            parent = PurePosixPath(relative).parent
            for _ in range(item['level'] - 1):
                if str(parent) == '.':
                    return []
                parent = parent.parent
            bases = [normalize(str(parent)+'/'+specifier)]
        else:
            bases = [specifier, 'src/'+specifier]
        targets = set()
        for base in bases:
            if base is None:
                continue
            target = existing(base.rstrip('/'), python=True)
            if target:
                targets.add(target)
            for member in item['members']:
                target = existing((base.rstrip('/')+'/'+member).lstrip('/'), python=True)
                if target:
                    targets.add(target)
        return sorted(targets)

    def javascript_target(relative, item):
        specifier = item['specifier']
        if item.get('kind') == 'dynamic-unresolved':
            return None
        parent = PurePosixPath(relative).parent
        if specifier.startswith('.'):
            base = normalize(str(parent)+'/'+specifier)
            return existing(base) if base is not None else None
        # Nearest strict-JSON tsconfig/jsconfig only; no config evaluation or inheritance.
        for directory in [root / parent, *(root / parent).parents]:
            if not directory.is_relative_to(root):
                break
            config = next((directory/name for name in ['tsconfig.json', 'jsconfig.json'] if (directory/name).is_file()), None)
            if config is None:
                continue
            if config not in alias_cache:
                try:
                    if config.is_symlink() or config.stat().st_size > 100_000:
                        raise ValueError()
                    doc = json.loads(config.read_text(encoding='utf-8-sig'))
                    options = doc.get('compilerOptions', {})
                    if not isinstance(options, dict):
                        raise ValueError()
                    if 'extends' in doc:
                        config_warnings.add('Configuration inheritance is not resolved: '+config.relative_to(root).as_posix())
                    alias_cache[config] = options
                except (ValueError, OSError, AttributeError):
                    config_warnings.add('Configuration could not be read as strict JSON: '+config.relative_to(root).as_posix())
                    alias_cache[config] = {}
            options = alias_cache[config]
            config_base = directory.relative_to(root).as_posix()
            base_url = options.get('baseUrl', '.')
            if not isinstance(base_url, str):
                return None
            aliases = options.get('paths', {})
            if not isinstance(aliases, dict):
                return None
            for pattern, replacements in aliases.items():
                if not isinstance(replacements, list) or pattern.count('*') > 1:
                    continue
                prefix, _, suffix = pattern.partition('*')
                if (('*' not in pattern and specifier != pattern) or
                    ('*' in pattern and (not specifier.startswith(prefix) or not specifier.endswith(suffix)))):
                    continue
                middle = specifier[len(prefix):len(specifier)-len(suffix) if suffix else None]
                for replacement in replacements:
                    if not isinstance(replacement, str):
                        continue
                    base = normalize(config_base+'/'+base_url+'/'+replacement.replace('*', middle))
                    target = existing(base) if base is not None else None
                    if target:
                        return target
            if 'baseUrl' in options:
                base = normalize(config_base+'/'+base_url+'/'+specifier)
                if base is not None:
                    return existing(base)
            break
        return None

    for relative, details in files.items():
        for item in details['imports']:
            targets = python_targets(relative, item) if relative.endswith('.py') else [javascript_target(relative, item)]
            targets = [target for target in targets if target]
            for target in targets or [None]:
                relationships.append({'source': relative, 'target': target, 'specifier': item['specifier'],
                                      'line': item['line'], 'kind': item.get('kind', 'static'),
                                      'status': 'resolved' if target else 'external_or_unresolved'})
    outgoing = {path: set() for path in files}
    incoming = {path: set() for path in files}
    for edge in relationships:
        if edge['target']:
            outgoing[edge['source']].add(edge['target'])
            incoming[edge['target']].add(edge['source'])
    git = history(root, days)
    history_available = git['status'] in {'available', 'limited'}
    hotspots = []
    for path, details in files.items():
        decisions = details['decision_points']
        degree = len(incoming[path]) + len(outgoing[path])
        changes = git['changes'].get(path, 0) if history_available else None
        complexity_points = round(40 * min(decisions / 40, 1), 1)
        coupling_points = round(30 * min(degree / 20, 1), 1)
        history_points = round(30 * min(changes / 10, 1), 1) if changes is not None else None
        score = round((complexity_points + coupling_points + (history_points or 0)) * (1 if history_available else 100/70), 1)
        hotspots.append({'path': path, 'score': score, 'decision_points': decisions, 'functions': details['functions'],
                         'lines': details['lines'], 'fan_in': len(incoming[path]), 'fan_out': len(outgoing[path]),
                         'changes': changes, 'score_basis': 'structure_and_local_history' if history_available else 'structure_only',
                         'factors': {'complexity': complexity_points, 'coupling': coupling_points, 'history': history_points}})
    return {'analyzed_at': now(), 'schema_version': 1, 'languages': ['Python', 'JavaScript', 'TypeScript'],
            'files': [{key: value for key, value in details.items() if key != 'imports'} for details in files.values()],
            'relationships': relationships, 'coverage': coverage, 'discovery_truncated': inventory['truncated'],
            'git': {key: value for key, value in git.items() if key != 'changes'},
            'hotspots': sorted(hotspots, key=lambda row: (-row['score'], row['path'])),
            'scoring': 'Decision points: up to 40 points (40 decisions). Distinct incoming/outgoing modules: up to 30 points (20 links). Changed commits: up to 30 points (10 commits). Without history, structural points are rescaled from 70 to 100. Structural and historical scores are not directly comparable.',
            'limitations': ['Static module imports only; no function call graph, runtime reachability, or exploitability.',
                           'Python absolute imports resolve against project root and src only. JavaScript package exports, bundler plugins, inherited/JSONC configs, and computed imports are not resolved.',
                           'require() calls can be shadowed; literal-call edges are syntactic evidence, not runtime proof.',
                           'Decision points are a file-level maintenance heuristic, not a standardized cyclomatic complexity metric or bug probability.',
                           'A saved analysis is independent of scanner snapshots. Refresh it after source changes.'] + sorted(config_warnings)}
