# Windows desktop packaging

Arbor 1.4.0 uses a C#/.NET Framework 4.8 WinForms window with Microsoft WebView2, a frozen Python/FastAPI service, and a static Next.js export. The window owns its loopback service and shuts it down when closed. Application navigation stays local; user-clicked external references open in the default browser.

The setup wizard, Arbor-owned UI, date formatting and generated reports use English. User data and original scanner text are preserved. Native Windows common dialog controls follow the Windows language.

`Arbor-Setup-1.4.0-x64.exe` installs per user. `Arbor-1.4.0-x64.exe` extracts its embedded payload into a hash-specific runtime cache. The portable ZIP contains the same folder payload. Data stays under `%LOCALAPPDATA%\Arbor\data`; the WebView2 profile uses `%LOCALAPPDATA%\Arbor\webview-profile`. Use `--data-dir <absolute path>` for isolated storage. Uninstall preserves user data.

Requirements: Windows 10 1809+ / Windows 11 x64, .NET Framework 4.8 and WebView2 Runtime. Setup runs the bundled official Microsoft bootstrapper if the runtime is missing (internet required). The portable host offers runtime installation if needed. Python and Node.js are bundled or build-only; scanner executables remain optional installations from Settings.

## Rebuild

Use Python 3.12 x64 with `requirements-build.lock.txt`, Node.js 20.9+, the .NET Framework compiler and Inno Setup 6. Run `npm ci` in frontend, then:

```powershell
./desktop/Build-Windows.ps1 -Python C:\absolute\build-venv\Scripts\python.exe -OutputDirectory C:\absolute\release
```

`prepare_webview2.py` obtains the hash-pinned SDK/bootstrapper in `webview2.lock.json`; the build also checks the bootstrapper's Microsoft Authenticode signature. SDK notices ship in the payload. See [Microsoft distribution guidance](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution). Builds are unsigned.

## Smoke checks

```powershell
./Arbor-1.4.0-x64.exe --desktop-smoke-test --data-dir C:\absolute\isolated-test-data
```

This starts a real WebView2 window, checks English HTML and a connected overview, writes `desktop-validation.json`, then closes the window and owned service. `--smoke-test` retains the backend/static asset checks without a window. Neither scans a repository.

The service listens on loopback and authenticates shutdown with an instance token. The host disables host objects, web messages and default permission requests; navigation is restricted to its local origin. This is a single-user local trust boundary.

Local Git is optional for architecture history indicators. The runtime does not bundle or install Git; static architecture analysis works without it. Parser binaries are bundled with the application.
