"""Adapters for Semgrep 1.x, OSV-Scanner 2.x, Gitleaks 8.x, Trivy, pip-audit."""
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
}
SEMGREP_CONFIGS=['p/security-audit',str(Path(__file__).with_name('rules')/'python-sql.json')]

def executable(name):
    override=os.environ.get('ARBOR_'+name.upper().replace('-','_')+'_PATH')
    if override:
        from pathlib import Path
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
    args = {
      'semgrep':['semgrep','scan','--config','p/security-audit','--json','--metrics=off','--disable-version-check',str(root)],
      'osv-scanner':['osv-scanner','scan','source','--format','json','--no-call-analysis=go','--no-call-analysis=rust','--no-resolve','--all-packages','-r',str(root)],
      'gitleaks':['gitleaks','dir',str(root),'--report-format','json','--report-path','-','--redact=100','--no-banner','--exit-code','10'],
      'trivy':['trivy','fs','--format','json','--disable-telemetry','--scanners','vuln,misconfig,secret',str(root)],
      'pip-audit':['pip-audit','--format','json','--cache-dir',str(DATA/'cache'/'pip-audit'),'--disable-pip','--no-deps','-r',str(root/'requirements.txt')],
    }[name]
    args[0]=executable(name) or name
    if name=='semgrep':
        if os.environ.get('ARBOR_SEMGREP_RULES'):
            from pathlib import Path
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
