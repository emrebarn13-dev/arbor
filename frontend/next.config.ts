import type { NextConfig } from 'next';
const desktop = process.env.ARBOR_DESKTOP_BUILD === '1';
const config: NextConfig = { turbopack:{root:process.cwd()}, ...(desktop ? {output:'export' as const} : {async rewrites() { return [{source:'/api/:path*',destination:'http://127.0.0.1:8000/api/:path*'}]; }}) };
export default config;
