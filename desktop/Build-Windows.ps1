param(
    [string]$Python = '',
    [string]$OutputDirectory = '',
    [string]$InnoCompiler = 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
)
$ErrorActionPreference='Stop'
$repoRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $Python) {$Python=Join-Path $repoRoot '.venv\Scripts\python.exe'}
if (-not $OutputDirectory) {$OutputDirectory=Join-Path $repoRoot 'release'}
$Python=(Resolve-Path -LiteralPath $Python).Path
$buildRoot=Join-Path $repoRoot '.desktop-build'
$env:PYINSTALLER_CONFIG_DIR=Join-Path $buildRoot 'cache'
$payload=Join-Path $OutputDirectory 'Arbor'
New-Item -ItemType Directory -Force -Path $buildRoot,$payload | Out-Null
function Check-Exit {if ($LASTEXITCODE -ne 0) {throw "Build command failed with exit code $LASTEXITCODE"}}
# Install desktop/requirements-build.txt into a clean build environment first.
& $Python (Join-Path $PSScriptRoot 'prepare_assets.py'); Check-Exit
Push-Location (Join-Path $repoRoot 'frontend')
$previousMode=$env:ARBOR_DESKTOP_BUILD
try {$env:ARBOR_DESKTOP_BUILD='1'; & npm.cmd run build; Check-Exit} finally {$env:ARBOR_DESKTOP_BUILD=$previousMode;Pop-Location}
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $Python (Join-Path $PSScriptRoot 'prepare_webview2.py') (Join-Path $buildRoot 'webview2') $payload;Check-Exit
$runtimeSignature=Get-AuthenticodeSignature (Join-Path $payload 'MicrosoftEdgeWebview2Setup.exe')
if($runtimeSignature.Status -ne 'Valid' -or $runtimeSignature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation'){throw 'WebView2 bootstrapper Microsoft signature could not be verified'}
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /codepage:65001 "/out:$(Join-Path $payload 'Arbor.exe')" "/win32icon:$(Join-Path $PSScriptRoot 'Arbor.ico')" /reference:System.Windows.Forms.dll /reference:System.Drawing.dll "/reference:$(Join-Path $payload 'Microsoft.Web.WebView2.Core.dll')" "/reference:$(Join-Path $payload 'Microsoft.Web.WebView2.WinForms.dll')" (Join-Path $PSScriptRoot 'Launcher.cs') (Join-Path $PSScriptRoot 'DesktopWindow.cs');Check-Exit
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Arbor.ico') -Destination $payload
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Arbor.CLI.cmd') -Destination $payload
$runtimeSupport=@()
$pythonBase=& $Python -c 'import sys; print(sys.base_prefix)'
$tlsPolicy=Join-Path $pythonBase 'Lib\codex-rejected-cas.pem'
if(Test-Path -LiteralPath $tlsPolicy){$runtimeSupport=@('--add-data',"${tlsPolicy}:.")}
& $Python -m PyInstaller --noconfirm --clean --onedir --console --name Arbor.Service --distpath $payload --workpath (Join-Path $buildRoot 'pyinstaller') --specpath $buildRoot --paths (Join-Path $repoRoot 'backend') --add-data "$(Join-Path $repoRoot 'frontend\out'):frontend" --add-data "$(Join-Path $repoRoot 'backend\app\tool_catalog.json'):app" @runtimeSupport --add-data "$(Join-Path $repoRoot 'backend\app\rules'):app/rules" --collect-all reportlab --collect-all tree_sitter --collect-all tree_sitter_javascript --collect-all tree_sitter_typescript --hidden-import uvicorn.logging --hidden-import uvicorn.loops.auto --hidden-import uvicorn.protocols.http.h11_impl --hidden-import uvicorn.lifespan.on --hidden-import sqlalchemy.dialects.sqlite --hidden-import sqlalchemy.dialects.sqlite.pysqlite --version-file (Join-Path $PSScriptRoot 'version.txt') --icon (Join-Path $PSScriptRoot 'Arbor.ico') (Join-Path $PSScriptRoot 'service.py');Check-Exit
& $Python (Join-Path $PSScriptRoot 'collect_notices.py') $payload $repoRoot;Check-Exit
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'install-info.txt') -Destination (Join-Path $payload 'READ-ME.txt')
Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE') -Destination $payload
Copy-Item -LiteralPath (Join-Path $repoRoot 'ARCHITECTURE.md') -Destination $payload
& $InnoCompiler "/DPayload=$payload" "/DReleaseOutput=$OutputDirectory" (Join-Path $PSScriptRoot 'installer.iss');Check-Exit
$embedded=Join-Path $buildRoot 'payload.zip'
& $Python (Join-Path $PSScriptRoot 'package_payload.py') $payload $embedded (Join-Path $OutputDirectory 'Arbor-1.4.0-x64-Portable.zip');Check-Exit
$frameworkDirectory=Split-Path $compiler
& $compiler /nologo /target:winexe /platform:x64 /optimize+ "/out:$(Join-Path $OutputDirectory 'Arbor-1.4.0-x64.exe')" "/win32icon:$(Join-Path $PSScriptRoot 'Arbor.ico')" /reference:System.Windows.Forms.dll "/reference:$(Join-Path $frameworkDirectory 'System.IO.Compression.dll')" "/reference:$(Join-Path $frameworkDirectory 'System.IO.Compression.FileSystem.dll')" "/resource:$embedded,Arbor.Payload.zip" (Join-Path $PSScriptRoot 'Portable.cs');Check-Exit
Get-ChildItem $OutputDirectory -File | Where-Object {$_.Extension -in '.exe','.zip'} | Get-FileHash -Algorithm SHA256
