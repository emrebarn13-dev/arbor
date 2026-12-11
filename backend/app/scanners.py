"""Security and code reliability scanner adapters."""
import shutil
import os
import sys
from pathlib import Path
from .core import normalize

TOOLS = {
 'semgrep': {'install':'Native Windows scanner; install with Arbor','url':'https://semgrep.dev/docs/getting-started/'},
 'osv-scanner': {'install':'Install OSV-Scanner v2 from official releases','url':'https://github.com/google/osv-scanner/releases'},
 'gitleaks': {'install':'Install Gitleaks v8 from official releases','url':'https://github.com/gitleaks/gitleaks/releases'},
 'trivy': {'install':'Install Trivy from official releases','url':'https://trivy.dev/latest/getting-started/installation/'},
 'pip-audit': {'install':'pip install pip-audit','url':'https://github.com/pypa/pip-audit'},
 'ruff': {'install':'Install with Arbor','url':'https://docs.astral.sh/ruff/','domain':'reliability','description':'Python: selected correctness and bugbear rules; no style checks'},
 'biome': {'install':'Install with Arbor','url':'https://biomejs.dev/linter/','domain':'reliability','description':'JavaScript/TypeScript: selected correctness rules; no formatting'},
 'pmd': {'install':'Install with Arbor; Java runtime required','url':'https://pmd.github.io/pmd/pmd_userdocs_installation.html','domain':'reliability','description':'Java: selected error-prone rules; requires Java on PATH; no project build'},
 'cppcheck': {'install':'Install the official Windows Cppcheck distribution and add cppcheck to PATH','url':'https://cppcheck.sourceforge.io/','domain':'reliability','description':'C/C++: errors, warnings and portability; manual installation; no compilation'},
 'shellcheck': {'install':'Install with Arbor','url':'https://www.shellcheck.net/','domain':'reliability','description':'Bash/sh: static shell diagnostics; scripts are never executed'},
}
SEMGREP_CONFIGS=['p/security-audit',str(Path(__file__).with_name('rules')/'python-sql.json')]

def executable(name):
    override=os.environ.get('ARBOR_'+name.upper().replace('-','_')+'_PATH')
    if override:
        p=Path(override)
        return str(p.resolve()) if p.is_absolute() and p.is_file() else None
    from .tool_installer import managed_prefix
    managed=managed_prefix(name)
    if managed:return managed[0]
    return shutil.which(name,path=str(__import__('pathlib').Path(sys.executable).parent)+os.pathsep+os.environ.get('PATH',''))

def availability():
    from .tool_installer import info as install_info
    return [{'name':name,'available':bool(executable(name)),'path':executable(name),'installation':install_info(name),**info} for name, info in TOOLS.items()]

def command(name, root):
    from .storage import DATA
    if name in {'pmd','shellcheck'}:
        from .language_tools import source_files
        files=source_files(root,{'.java'} if name=='pmd' else {'.sh','.bash','.ksh'})
        from .tool_installer import managed_prefix
        prefix=managed_prefix(name)
        if name=='pmd':
            if not prefix:raise ValueError('Scanner PMD requires a managed installation and Java on PATH')
            if any(',' in path for path in files):raise ValueError('Scanner PMD source paths cannot contain commas; use a different project location')
            return prefix+['check','--no-cache','--no-progress','--format','json','--rulesets',str(Path(__file__).with_name('rules')/'pmd-java.xml'),'--dir',','.join(files)]
        import re
        for path in files:
            if Path(path).stat().st_size>2*1024*1024:raise ValueError('Scanner shell source exceeds the 2 MiB limit; narrow the scope')
            text=Path(path).read_text(encoding='utf-8',errors='replace')
            if re.search(r'external-sources\s*=\s*true',text):raise ValueError('Scanner ShellCheck external-source directives are not allowed')
        return (prefix or [executable(name) or name])+['--norc','--format=json','--severity=info','--',*files]
    args = {
      'semgrep':['semgrep','scan','--config','p/security-audit','--json','--metrics=off','--disable-version-check',str(root)],
      'osv-scanner':['osv-scanner','scan','source','--format','json','--no-call-analysis=go','--no-call-analysis=rust','--no-resolve','--all-packages','-r',str(root)],
      'gitleaks':['gitleaks','dir',str(root),'--report-format','json','--report-path','-','--redact=100','--no-banner','--exit-code','10'],
      'trivy':['trivy','fs','--format','json','--disable-telemetry','--scanners','vuln,misconfig,secret',str(root)],
      'pip-audit':['pip-audit','--format','json','--cache-dir',str(DATA/'cache'/'pip-audit'),'--disable-pip','--no-deps','-r',str(root/'requirements.txt')],
      'ruff':['ruff','check','--isolated','--no-cache','--output-format','json','--select','F601,F602,F621,F622,F631,F632,F634,F701,F702,F704,F706,F707,F722,F821,F822,F823,F901,B006,B008,B012,B016,B018,B019,B023,B904',str(root)],
      'biome':['biome','lint','--reporter=json','--max-diagnostics=none','--no-errors-on-unmatched','--config-path='+str(Path(__file__).with_name('rules')/'biome.json'),str(root)],
      'cppcheck':['cppcheck','--xml','--xml-version=2','--enable=warning,portability','--error-exitcode=10',str(root)],
    }[name]
    args[0]=executable(name) or name
    if name=='semgrep':
        if os.environ.get('ARBOR_SEMGREP_RULES'):
            rules=Path(os.environ['ARBOR_SEMGREP_RULES'])
            if not rules.is_absolute() or not rules.is_file():raise ValueError('Scanner local rules configuration is invalid')
            configs=[str(rules)]
        else:configs=SEMGREP_CONFIGS
        i=args.index('--config');args[i:i+2]=[v for config in configs for v in ['--config',config]]
        # Keep rule IDs independent of the local snapshot directory.
        args.insert(2,'--no-rewrite-rule-ids')
        args.insert(2,'--dataflow-traces')
    from .tool_installer import managed_prefix
    managed=managed_prefix(name)
    if managed and args[0]==managed[0]:args=managed+args[1:]
    return args


from .parsers import parse
