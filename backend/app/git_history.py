"""Bounded, read-only Git history. No fetch, checkout, hooks, or project code."""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

MAX_HISTORY_BYTES = 8_000_000
MAX_COMMITS = 1000


def history(root, days=90):
    result = {'status': 'unavailable', 'days': days, 'commit': None, 'shallow': None,
              'working_tree_modified': None, 'commits_inspected': 0, 'truncated': False, 'changes': {},
              'limitations': ['Only commits reachable from local HEAD in the selected period are counted. Uncommitted and unpushed work on other computers is absent. Renames are not followed.']}
    executable = shutil.which('git')
    if not executable:
        result['status'] = 'git_not_installed'
        return result
    environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    environment.update(GIT_TERMINAL_PROMPT='0', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_OPTIONAL_LOCKS='0', GIT_NO_REPLACE_OBJECTS='1')
    prefix = [executable, '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath='+os.devnull,
              '-c', 'diff.external=', '-C', str(root)]

    def run(arguments):
        # File-backed capture avoids unbounded in-memory output. Stop the child at the cap.
        import time
        with tempfile.TemporaryFile() as output:
            process = subprocess.Popen(prefix + arguments, stdout=output, stderr=subprocess.DEVNULL,
                                       env=environment, creationflags=0x08000000 if os.name == 'nt' else 0)
            started = time.monotonic()
            try:
                while process.poll() is None:
                    if time.monotonic() - started > 12 or os.fstat(output.fileno()).st_size > MAX_HISTORY_BYTES:
                        raise TimeoutError('History budget exceeded')
                    time.sleep(0.02)
                if process.returncode or os.fstat(output.fileno()).st_size > MAX_HISTORY_BYTES:
                    raise ValueError('Git history unavailable or over budget')
                output.seek(0)
                return output.read(MAX_HISTORY_BYTES)
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
    try:
        repository_root = Path(os.fsdecode(run(['rev-parse', '--show-toplevel']).strip())).resolve()
        if repository_root != Path(root).resolve():
            result['status'] = 'project_is_not_repository_root'
            return result
        result['commit'] = run(['rev-parse', '--verify', 'HEAD']).decode().strip()
        result['working_tree_modified'] = bool(run(['status', '--porcelain=v1', '-z', '--untracked-files=no']))
        result['shallow'] = run(['rev-parse', '--is-shallow-repository']).strip() == b'true'
        output = run(['log', 'HEAD', '--since='+str(days)+'.days.ago', '--max-count='+str(MAX_COMMITS + 1),
                      '--no-renames', '--no-merges', '--no-ext-diff', '--no-textconv',
                      '--format=%x1e%H', '--name-only', '-z', '--', '.'])
        records = output.split(b'\x1e')[1:]
        result['truncated'] = len(records) > MAX_COMMITS
        for record in records[:MAX_COMMITS]:
            parts = record.split(b'\x00')
            # With -z Git separates the commit header and first filename with a newline.
            files = {os.fsdecode(part[1:] if part.startswith(b'\n') else part) for part in parts[1:] if part.strip(b'\n')}
            for file in files:
                result['changes'][file] = result['changes'].get(file, 0) + 1
        result['commits_inspected'] = min(len(records), MAX_COMMITS)
        result['status'] = 'limited' if result['shallow'] or result['truncated'] else 'available'
    except (OSError, ValueError, TimeoutError):
        result['status'] = 'unavailable'
    return result
