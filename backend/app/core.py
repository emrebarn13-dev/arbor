import hashlib
import re
from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, Field

def now():
    return datetime.now(timezone.utc).isoformat()

def redact(value):
    if isinstance(value, dict):
        return {k: ('[REDACTED]' if k.lower() in {'secret', 'match', 'password', 'token', 'apikey', 'api_key', 'authorization'} else redact(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str):
        value = re.sub(r'(?i)(?:bearer\s+)[\w.\-]+', 'Bearer [REDACTED]', value)
        value = re.sub(r'(?i)((?:password|secret|token|api[_-]?key)\s*[=:]\s*)[^\s,;]+', r'\1[REDACTED]', value)
        value = re.sub(r'(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]+|sk-[A-Za-z0-9_-]{16,})', '[REDACTED]', value)
        value = re.sub(r'://[^\s/@:]+:[^\s/@]+@', '://[REDACTED]@', value)
    return value

class Finding(BaseModel):
    schema_version: int = 2
    id: str = ''
    title: str
    description: str | None = None
    category: str
    severity: Literal['critical','high','medium','low','info','unknown'] = 'unknown'
    original_severity: str | None = None
    severity_basis: str = 'unavailable'
    rule_level: str | None = None
    aliases: list[str] = Field(default_factory=list)
    cwes: list[str] = Field(default_factory=list)
    cvss: list[dict] = Field(default_factory=list)
    ecosystem: str | None = None
    purl: str | None = None
    scanner_fingerprint: str | None = None
    dataflow: list[dict] = Field(default_factory=list)
    needs_triage: bool = True
    confidence: str | None = None
    scanner: str
    rule_id: str | None = None
    vulnerability_id: str | None = None
    affected_component: str | None = None
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    evidence: dict = Field(default_factory=dict)
    remediation: str | None = None
    references: list[str] = Field(default_factory=list)
    first_seen: str = Field(default_factory=now)
    last_seen: str = Field(default_factory=now)
    status: str = 'open'
    priority: int = 0
    priority_factors: list[str] = Field(default_factory=list)

def normalize(scanner, **data):
    original=data.pop('severity',None)
    data.setdefault('original_severity',str(original) if original is not None else None)
    severity = str(original or 'unknown').lower()
    severity = {'informational':'info','moderate':'medium'}.get(severity, severity)
    if severity not in {'critical','high','medium','low','info'}: severity = 'unknown'
    f = Finding(scanner=scanner, severity=severity, **redact(data))
    f.aliases=sorted({v.upper() for v in [*f.aliases,f.vulnerability_id] if v})
    f.cwes=sorted({m.upper() for c in f.cwes for m in re.findall(r'CWE-\d+',str(c),re.I)})
    f.cvss=validated_cvss(f.cvss)
    if severity!='unknown':f.severity_basis='scanner classification'
    elif f.cvss:
        score=max(v['score'] for v in f.cvss)
        f.severity='critical' if score>=9 else 'high' if score>=7 else 'medium' if score>=4 else 'low' if score>0 else 'info'
        f.severity_basis='calculated from scanner-provided CVSS vector'
    key = [scanner, f.rule_id, f.vulnerability_id, f.affected_component, f.file_path, f.scanner_fingerprint or f.line_start]
    if f.category=='dependency':key.extend([f.ecosystem,f.installed_version])
    f.id = hashlib.sha256(str(key).encode()).hexdigest()[:24]
    f.priority = {'critical':90,'high':70,'medium':45,'low':20,'info':5,'unknown':0}[f.severity]
    f.needs_triage=f.severity=='unknown'
    f.priority_factors = [f'Policy severity: {f.severity} ({f.severity_basis})']
    if f.category=='reliability':
        # Linter error/warning levels describe diagnostics, not security impact.
        f.severity='unknown';f.severity_basis='not assessed: code reliability diagnostic, not security severity'
        f.needs_triage=True;f.priority=30
        f.priority_factors=['Arbor reliability-review-v1: static correctness diagnostic requires review (priority 30); runtime impact is not confirmed']
    if f.fixed_version:
        f.priority_factors.append('Fix available; does not change technical severity')
    if f.confidence:f.priority_factors.append('Scanner confidence: '+f.confidence)
    if f.category=='secret':
        f.priority=max(70,f.priority);f.needs_triage=True
        f.priority_factors.append('Arbor secret-review-v1: potential credentials require review (minimum priority 70); validity is not confirmed')
    return f.model_dump()

def validated_cvss(entries):
    from cvss import CVSS3, CVSS4
    from cvss.exceptions import CVSSError
    out=[]
    for entry in entries:
        vector=entry.get('vector')
        if not isinstance(vector,str):continue
        try:
            cls=CVSS4 if vector.startswith('CVSS:4.0/') else CVSS3 if vector.startswith(('CVSS:3.0/','CVSS:3.1/')) else None
            if cls is None:continue
            cls(vector)  # Validate the complete provider vector before extracting base metrics.
            required={'AV','AC','AT','PR','UI','VC','VI','VA','SC','SI','SA'} if cls is CVSS4 else {'AV','AC','PR','UI','S','C','I','A'}
            parts=vector.split('/')
            base='/'.join([parts[0],*(part for part in parts[1:] if part.split(':',1)[0] in required)])
            score=float(cls(base).scores()[0])
            item={'vector':base,'original_vector':vector,'score':score,'version':vector.split('/')[0].split(':')[1],'source':entry.get('source','scanner'),'method':'base vector calculation'}
            if item not in out:out.append(item)
        except (CVSSError,ValueError,TypeError,KeyError):continue
    return out

def compare(before, after):
    a, b = {f['id']:f for f in before}, {f['id']:f for f in after}
    return {'new': [b[k] for k in b.keys()-a.keys()], 'absent': [a[k] for k in a.keys()-b.keys()],
            'unchanged': [b[k] for k in a.keys() & b.keys() if a[k]['severity']==b[k]['severity']],
            'severity_changed': [{'before':a[k], 'after':b[k]} for k in a.keys() & b.keys() if a[k]['severity']!=b[k]['severity']]}
