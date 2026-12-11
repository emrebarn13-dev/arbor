"""Read-only source selection for language-specific analyzers."""
from pathlib import Path
from .discovery import discover


def source_files(root, suffixes):
    inventory = discover(root)
    if inventory['truncated']:
        raise ValueError('Scanner source inventory exceeded its file limit; narrow the scope')
    files = [str(root / item['path']) for item in inventory['files']
             if Path(item['path']).suffix.lower() in suffixes]
    if not files:
        raise ValueError('Scanner has no matching source files in this project')
    # Windows process arguments are limited to approximately 32K characters.
    if sum(len(path) + 3 for path in files) > 24000:
        raise ValueError('Scanner source arguments exceed the safe limit; narrow the scope')
    return files
