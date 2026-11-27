'use client';
import {useEffect,useState} from 'react';
import {api} from '../lib/api';
type Entry={id:string;issue_id:string;created_at:string;before?:{status:string}|null;after:{status:string;reason:string;expires_at?:string|null}};
export default function AuditHistory({projectId}:{projectId:string}){
 const [entries,setEntries]=useState<Entry[]>([]),[error,setError]=useState('');
 useEffect(()=>{api<Entry[]>('/audit?project_id='+projectId).then(setEntries).catch(e=>setError(e.message))},[projectId]);
 return <section className="panel"><div className="panel-title"><div><h3>Review audit history</h3><p>Local decision log · not a tamper-evident compliance log</p></div></div>{error&&<p className="error-text padded">{error}</p>}{!entries.length?<p className="padded muted">No review decisions recorded.</p>:entries.map(e=><div className="execution" key={e.id}><div className="row"><strong>{e.before?.status||'open'} → {e.after.status.replace('_',' ')}</strong><small>{new Date(e.created_at).toLocaleString('en-US')}</small></div><small className="mono">Issue {e.issue_id}</small><p>{e.after.reason||'No reason supplied'}</p>{e.after.expires_at&&<small>Expires {new Date(e.after.expires_at).toLocaleString('en-US')}</small>}</div>)}</section>
}
