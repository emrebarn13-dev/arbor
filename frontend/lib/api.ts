export type Finding = {id:string; title:string; severity:string; category:string; scanner:string; scanners?:string[]; original_severity?:string|null;severity_basis?:string;rule_id?:string;aliases?:string[];cwes?:string[];cvss?:{score:number;vector:string;version:string;source:string}[];dataflow?:unknown[];sources?:Finding[];needs_triage?:boolean;severity_conflict?:boolean;review?:{reason:string;expires_at?:string|null};review_expired?:boolean;review_conflicts?:unknown[]; file_path:string|null; line_start:number|null; priority:number; priority_factors:string[]; evidence:Record<string,unknown>; remediation:string|null; description:string|null; fixed_version:string|null; installed_version:string|null; references:string[]; status:string};
export type Project = {id:string;name:string;path:string;archived:boolean;discovery:{languages:string[];frameworks:{name:string;evidence:string}[];files:{path:string;kind:string}[];dependencies:unknown[];limitations:string[];truncated:boolean}};
export type Tool = {name:string;domain?:string;description?:string;available:boolean;path:string|null;install:string;url:string;installation:{supported:boolean;version:string;source:string;destination:string;status:string;progress:number;message?:string}};
export type Scan = {id:string;project_id:string;created_at:string;status:string;selected:string[];observation_count?:number;tools:{name:string;status:string;duration?:number;error?:string;exit_code?:number}[];findings:Finding[]};
export async function api<T>(path:string, init?:RequestInit):Promise<T> {
 const r=await fetch('/api'+path,{...init,headers:{'Content-Type':'application/json','X-Arbor-Client':'local',...init?.headers}});
 if(!r.ok){const body=await r.json().catch(()=>({detail:'Backend unavailable'}));throw new Error(typeof body.detail==='string'?body.detail:JSON.stringify(body.detail));}return r.json();
}
export function handoffUrl(scanId:string,findingId?:string){return '/api/scans/'+encodeURIComponent(scanId)+'/export/handoff'+(findingId?'?finding_id='+encodeURIComponent(findingId):'')}
export async function copyHandoff(scanId:string,findingId?:string){
 const r=await fetch(handoffUrl(scanId,findingId));
 if(!r.ok){const body=await r.json().catch(()=>({detail:'Report unavailable'}));throw new Error(typeof body.detail==='string'?body.detail:'Report unavailable')}
 const text=await r.text();
 if(!navigator.clipboard?.writeText)throw new Error('Clipboard unavailable. Download the report instead.');
 try{await navigator.clipboard.writeText(text)}catch{throw new Error('Clipboard access was denied. Download the report instead.')}
}
