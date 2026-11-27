import type { Metadata } from 'next';
import './globals.css';
export const metadata: Metadata={title:'Arbor · Application Security Intelligence',description:'See the structure. Find the weaknesses.'};
export default function RootLayout({children}:{children:React.ReactNode}){return <html lang="en"><body>{children}</body></html>}
