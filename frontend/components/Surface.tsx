'use client';
import {useMemo,useState} from 'react';
import {ReactFlow,Background,Controls,MiniMap,MarkerType, type Node} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
type Item={id:string;label:string;type:string;evidence:unknown;severity?:string};
export type Graph={nodes:Item[];edges:{source:string;target:string;label:string;inferred:boolean}[];limitations:string[]};
export default function Surface({graph,query,description}:{graph:Graph;query:string;description?:string}){
 const [selected,setSelected]=useState<Item|null>(null); const [kind,setKind]=useState('all');
 const shown=useMemo(()=>{
   const matched=new Set(graph.nodes.filter(n=>n.label.toLowerCase().includes(query.toLowerCase())).map(n=>n.id));
   const related=new Set(matched);
   if(query)for(const edge of graph.edges)if(matched.has(edge.source)||matched.has(edge.target)){related.add(edge.source);related.add(edge.target)}
   return graph.nodes.filter(n=>(kind==='all'||n.type===kind)&&related.has(n.id));
 },[graph,query,kind]);
 const nodes:Node[]=shown.map((n,i)=>({id:n.id,position:{x:(i%4)*260,y:Math.floor(i/4)*125},data:{label:n.label},style:{background:n.type==='finding'?'#fff1f1':n.type==='application'?'#202124':'#ffffff',border:'1px solid '+(n.type==='finding'?'#c42b31':'#d8d9dd'),color:n.type==='application'?'#ffffff':'#303239',borderRadius:5,fontSize:12,width:215,padding:14}}));
 const ids=new Set(shown.map(n=>n.id)); const edges=graph.edges.filter(e=>ids.has(e.source)&&ids.has(e.target)).map((e,i)=>({...e,id:String(i),markerEnd:{type:MarkerType.ArrowClosed},style:{stroke:'#9c9da5'},labelStyle:{fill:'#61636c',fontSize:10},labelBgStyle:{fill:'#fafafa'}}));
 return <><div className="row graph-toolbar"><span>{shown.length} components · {edges.length} relationships</span><select aria-label="Graph node type" value={kind} onChange={e=>setKind(e.target.value)}><option value="all">All component types</option><option value="application">Application</option><option value="file">Files</option><option value="dependency">Dependencies</option><option value="finding">Findings</option></select></div><div className="graph-canvas"><ReactFlow nodes={nodes} edges={edges} fitView onNodeClick={(_,node)=>setSelected(graph.nodes.find(n=>n.id===node.id)||null)} colorMode="light"><Background color="#dcdde1" gap={24}/><Controls/><MiniMap nodeColor="#bc6165" maskColor="#f5f5f5cc"/></ReactFlow></div>{selected&&<div className="panel graph-evidence"><div className="row"><h3>{selected.label}</h3><button onClick={()=>setSelected(null)}>Close</button></div><p>Evidence · {selected.type}</p><pre>{JSON.stringify(selected.evidence,null,2)}</pre></div>}<p className="muted footnote">{description||'Edges represent file containment, manifest declarations, and scanner-reported locations. No reachability is assumed.'}</p></>
}
