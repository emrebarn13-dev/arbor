'use client';
import {useState} from 'react';
import {X,ExternalLink} from 'lucide-react';
import {Finding,copyHandoff,handoffUrl} from '../lib/api';
function localExpiry(value?:string|null){if(!value)return '';const d=new Date(value);return Number.isFinite(d.getTime())?new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16):''}
export type ReviewDecision={status:string;reason:string;expires_at:string|null};
export default function FindingDetail({finding,scanId,scanStatus,onClose,onReview,onGraph,status}:{finding:Finding;scanId:string;scanStatus:string;onClose:()=>void;onReview:(decision:ReviewDecision)=>Promise<unknown>;onGraph:()=>void;status:string}){
 const [decision,setDecision]=useState(status),[reason,setReason]=useState(finding.review?.reason||''),[expiry,setExpiry]=useState(localExpiry(finding.review?.expires_at)),[saving,setSaving]=useState(false),[saved,setSaved]=useState(false),[error,setError]=useState('');
 const requiresReason=['accepted_risk','false_positive','resolved'].includes(decision);
 const [copying,setCopying]=useState(false),[copied,setCopied]=useState(false),[reportError,setReportError]=useState('');
 async function copyReport(){setCopying(true);setCopied(false);setReportError('');try{await copyHandoff(scanId,finding.id);setCopied(true)}catch(e){setReportError((e as Error).message)}finally{setCopying(false)}}
 async function save(){setSaving(true);setError('');setSaved(false);try{await onReview({status:decision,reason,expires_at:expiry?new Date(expiry).toISOString():null});setSaved(true)}catch(e){setError((e as Error).message)}finally{setSaving(false)}}
 return <div className="drawer-backdrop" onClick={onClose}><aside className="drawer" role="dialog" aria-label="Finding details" onClick={e=>e.stopPropagation()}>
 <div className="row"><span className="eyebrow">FINDING DETAILS</span><button aria-label="Close detail" onClick={onClose}><X size={18}/></button></div>
 <span className={'badge '+finding.severity}>{finding.severity}</span><h2>{finding.title}</h2><p>{finding.description||'Review the scanner evidence and advisory before deciding on remediation.'}</p>
 {finding.needs_triage&&<div className="note">Manual triage required. Credential validity and exploitability are not confirmed.</div>}
 {finding.severity_conflict&&<div className="note">Sources disagree on severity. The highest reported classification is displayed; each source is preserved below.</div>}
 <dl><dt>Sources</dt><dd>{finding.scanner}</dd><dt>Location</dt><dd>{finding.file_path||'Unavailable'}{finding.line_start?':'+finding.line_start:''}</dd><dt>Installed → fixed</dt><dd>{finding.installed_version||'Unavailable'} → {finding.fixed_version||'Unavailable'}</dd><dt>CWE</dt><dd>{finding.cwes?.join(', ')||'Not provided'}</dd><dt>Severity basis</dt><dd>{finding.severity_basis||'Legacy record: unavailable'}</dd><dt>Arbor priority</dt><dd>{finding.priority}/100 · policy score</dd></dl>
 <p className="muted">{finding.priority_factors.join(' · ')}. Priority is not a CVSS score. Exposure and reachability are not established.</p>
 {!!finding.cvss?.length&&<><h3>CVSS base scores</h3>{finding.cvss.map((c,i)=><div key={i}><strong>{c.score} · CVSS {c.version}</strong><p className="muted">{c.source}</p><code className="wrap">{c.vector}</code></div>)}</>}
 <h3>Source observations</h3>{(finding.sources||[finding]).map((f,i)=><details key={i} open={i===0}><summary>{f.scanner} · {f.original_severity||'severity unavailable'}</summary><pre>{JSON.stringify({rule:f.rule_id,aliases:f.aliases,severity:f.severity,severity_basis:f.severity_basis,evidence:f.evidence,dataflow:f.dataflow},null,2)}</pre></details>)}
 <h3>Remediation</h3><p>{finding.remediation||'Consult the scanner rule or vulnerability advisory for supported remediation guidance.'}</p>
 <h3>AI / developer report</h3><p>File paths, observed relationships, evidence and remediation guidance for this finding. Review the report before sharing it with your coding assistant.</p><div className="row"><button disabled={copying||scanStatus==='running'} onClick={copyReport}>{copying?'Preparing…':'Copy finding report'}</button>{scanStatus!=='running'&&<a className="text-button" href={handoffUrl(scanId,finding.id)} download>Download report (.md)</a>}</div>{copied&&<p role="status">Report copied. Paste it into your coding assistant.</p>}{reportError&&<p role="alert" className="error-text">{reportError}</p>}
 <h3>Review decision</h3>{finding.review_expired&&<p className="error-text">Previous review expired; this issue is open again.</p>}{!!finding.review_conflicts?.length&&<p className="error-text">Previous source reviews conflict. A new issue review is required.</p>}
 <label className="field">Status<select value={decision} onChange={e=>{setDecision(e.target.value);setSaved(false)}}><option value="open">Open</option><option value="reviewed">Reviewed</option><option value="accepted_risk">Accepted risk</option><option value="false_positive">False positive</option><option value="resolved">Resolved (manual decision)</option></select></label>
 <label className="field">Reason {requiresReason?'(at least 10 characters)':'(optional)'}<textarea rows={3} maxLength={2000} value={reason} onChange={e=>{setReason(e.target.value);setSaved(false)}}/></label>
 <label className="field">Expiry (optional, local time)<input type="datetime-local" value={expiry} onChange={e=>{setExpiry(e.target.value);setSaved(false)}}/></label>
 <p className="muted">Manual resolution does not verify a fix. Decisions are recorded in the local audit history.</p>
 <button className="primary full" disabled={saving||(requiresReason&&reason.trim().length<10)} onClick={save}>{saving?'Saving…':'Save review'}</button>{saved&&<p role="status">Review saved.</p>}{error&&<p role="alert" className="error-text">{error}</p>}
 <button className="full" onClick={onGraph}>View affected component</button>{finding.references.filter(u=>/^https?:\/\//.test(u)).map(u=><a className="reference" href={u} key={u} target="_blank" rel="noreferrer">{u}<ExternalLink size={12}/></a>)}
 </aside></div>
}
