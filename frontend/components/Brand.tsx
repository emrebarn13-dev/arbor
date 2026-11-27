export function ArborMark({size=32}:{size?:number}) {
 return <svg width={size} height={size} viewBox="0 0 40 40" fill="none" aria-hidden="true"><path d="M3 34 16 6h7L10 34H3Zm20-28 14 28h-8L18.5 12.5 23 6Z" fill="currentColor"/><path d="M13 24h14l3 6H10l3-6Z" fill="currentColor"/></svg>;
}
export default function Brand(){return <span className="brand-lockup"><span className="brand-mark"><ArborMark/></span><span className="brand-name">arbor<span className="brand-period">.</span></span></span>}
