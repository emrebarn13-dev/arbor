"""Build-time SDK/bootstrapper retrieval. No runtime installation is performed."""
import hashlib,json,shutil,sys,urllib.request,zipfile
from pathlib import Path
source=Path(__file__).parent
lock=json.loads((source/'webview2.lock.json').read_text(encoding='utf-8'))
cache=Path(sys.argv[1]);payload=Path(sys.argv[2]);cache.mkdir(parents=True,exist_ok=True)
def verified(path,url,digest):
    if not path.exists():
        with urllib.request.urlopen(url,timeout=90) as r:path.write_bytes(r.read())
    if hashlib.sha256(path.read_bytes()).hexdigest()!=digest:raise ValueError('WebView2 package checksum mismatch; refresh the reviewed lock file before rebuilding.')
package=cache/'sdk.nupkg';bootstrap=cache/'MicrosoftEdgeWebview2Setup.exe'
verified(package,lock['url'],lock['sha256']);verified(bootstrap,lock['bootstrapper']['url'],lock['bootstrapper']['sha256'])
files={'lib/net462/Microsoft.Web.WebView2.Core.dll':'Microsoft.Web.WebView2.Core.dll','lib/net462/Microsoft.Web.WebView2.WinForms.dll':'Microsoft.Web.WebView2.WinForms.dll','runtimes/win-x64/native/WebView2Loader.dll':'WebView2Loader.dll'}
notice=payload/'ThirdPartyNotices/Microsoft.Web.WebView2';notice.mkdir(parents=True,exist_ok=True)
with zipfile.ZipFile(package) as z:
    for name,dest in files.items():(payload/dest).write_bytes(z.read(name))
    for name in ['LICENSE.txt','NOTICE.txt']:(notice/name).write_bytes(z.read(name))
shutil.copyfile(bootstrap,payload/bootstrap.name)
(notice/'provenance.json').write_text(json.dumps(lock,indent=2),encoding='utf-8')
print('Prepared pinned WebView2 SDK, x64 loader, Microsoft runtime bootstrapper and notices.')
