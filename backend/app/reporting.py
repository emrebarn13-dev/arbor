import csv
import io
import json
from collections import Counter
from .core import redact

def export_report(project, scan, format, finding_id=None):
    if format=='handoff':
        from .handoff import handoff_report
        return handoff_report(project,scan,finding_id).encode('utf-8'),'text/markdown'
    if format in {'sarif','cyclonedx'}:
        from .standards import sarif,cyclonedx
        doc=sarif(project,scan) if format=='sarif' else cyclonedx(project,scan)
        return json.dumps(doc,indent=2).encode(), 'application/sarif+json' if format=='sarif' else 'application/vnd.cyclonedx+json'
    data = redact({'product':'Arbor','project':project,'scan':scan,'limitations':['Absence of findings is not proof of security.','Failed, unavailable, cancelled or timed out scanners leave coverage gaps.','Absent findings in comparisons are not verified fixes.']})
    if format == 'json': return json.dumps(data,indent=2).encode(), 'application/json'
    findings = sorted(data['scan']['findings'],key=lambda f:(-f['priority'],f['category']))
    if format == 'csv':
        buf = io.StringIO(newline='')
        w = csv.writer(buf)
        def safe(v):
            v = str(v if v is not None else '')
            return "'"+v if v.lstrip().startswith(('=','+','-','@')) else v
        w.writerow(['Arbor report',safe(project['name']),scan['created_at'],scan['status']])
        w.writerow(['Scanner','Status','Exit code','Seconds','Error'])
        for tool in scan['tools']: w.writerow([safe(tool.get(k)) for k in ['name','status','exit_code','duration','error']])
        w.writerow(['Limitations',*data['limitations']])
        fields = ['id','title','severity','original_severity','severity_basis','cwes','cvss','aliases','category','scanner','file_path','line_start','affected_component','installed_version','fixed_version','evidence','sources','remediation','status','review']
        w.writerow(fields)
        for f in findings: w.writerow([safe(f.get(k)) for k in fields])
        return buf.getvalue().encode('utf-8-sig'),'text/csv'
    lines = ['# Arbor security report',f"Project: {project['name']}",f"Path: {project['path']}",f"Scan: {scan['created_at']} | {scan['status']}",'## Coverage']
    for t in scan['tools']: lines.append(f"- {t['name']}: {t['status']} | exit {t.get('exit_code')} | {t.get('duration',0)}s | {t.get('error','')}")
    lines += ['## Summary',json.dumps(dict(Counter(f['severity'] for f in findings))), '## Findings']
    for f in findings:
        lines += [f"### {f['severity'].upper()} / {f['category']}: {f['title']}",f"Scanner: {f['scanner']} | {f.get('file_path')}:{f.get('line_start')}",f"Evidence: {json.dumps(f['evidence'])}",f"Remediation: {f.get('remediation') or 'Review the referenced advisory or rule for remediation.'}",f"Fixed version: {f.get('fixed_version') or 'Unavailable'}",f"References: {', '.join(f['references'])}"]
    lines += ['## Limitations',*data['limitations']]
    if format == 'markdown': return '\n\n'.join(lines).encode(),'text/markdown'
    if format == 'pdf':
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet
        from xml.sax.saxutils import escape
        buf = io.BytesIO(); styles = getSampleStyleSheet(); flow=[]
        for line in lines:
            style = styles['Heading1'] if line.startswith('# ') else styles['Heading2'] if line.startswith('##') else styles['BodyText']
            flow += [Paragraph(escape(line.lstrip('# ')),style),Spacer(1,8)]
        def footer(canvas,doc):
            canvas.setFont('Helvetica',8)
            canvas.setFillColorRGB(.4,.45,.45)
            canvas.drawString(42,25,'Arbor | Local security intelligence')
            canvas.drawRightString(doc.pagesize[0]-42,25,f'Page {doc.page}')
        SimpleDocTemplate(buf,title='Arbor security report',author='Arbor',leftMargin=42,rightMargin=42).build(flow,onFirstPage=footer,onLaterPages=footer)
        return buf.getvalue(),'application/pdf'
    raise ValueError('Unknown report format')
