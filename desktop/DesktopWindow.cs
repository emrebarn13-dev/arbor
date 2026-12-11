using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

sealed class ArborWindow : Form {
    readonly LocalService service;
    readonly WebView2 view = new WebView2();
    readonly Panel startup = new Panel {Dock=DockStyle.Fill,BackColor=Color.White};
    readonly Label status = new Label {AutoSize=false,Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleCenter,ForeColor=Color.FromArgb(80,83,94)};
    readonly Button install = new Button {Text="Install WebView2 Runtime",Dock=DockStyle.Bottom,Height=45,Visible=false};
    readonly CancellationTokenSource lifetime = new CancellationTokenSource();
    readonly System.Windows.Forms.Timer monitor = new System.Windows.Forms.Timer {Interval=3000};
    readonly bool smoke;
    Task initialization;
    bool closing,closed;
    public int ExitCode {get;private set;}

    public ArborWindow(string dataRoot,bool desktopSmoke) {
        service=new LocalService(dataRoot);smoke=desktopSmoke;
        Text="Arbor — Application Security Intelligence";
        Size=new Size(Math.Min(1440,Screen.PrimaryScreen.WorkingArea.Width-60),Math.Min(940,Screen.PrimaryScreen.WorkingArea.Height-60));MinimumSize=new Size(960,640);
        StartPosition=FormStartPosition.CenterScreen;BackColor=Color.White;
        Font=new Font("Segoe UI",9);AutoScaleMode=AutoScaleMode.Dpi;
        var icon=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Arbor.ico");
        if(File.Exists(icon))Icon=new Icon(icon);
        view.Dock=DockStyle.Fill;view.DefaultBackgroundColor=Color.White;
        startup.Controls.Add(status);startup.Controls.Add(install);
        Controls.Add(view);Controls.Add(startup);startup.BringToFront();
        status.Text="Starting Arbor…";
        install.Click+=async(s,e)=>{
            install.Enabled=false;
            try {
                status.Text="Installing Microsoft Edge WebView2 Runtime…";
                await Task.Run(()=>{
                    var path=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"MicrosoftEdgeWebview2Setup.exe");
                    if(!File.Exists(path))throw new FileNotFoundException("The WebView2 installer is missing. Reinstall Arbor using the setup wizard.");
                    using(var process=Process.Start(new ProcessStartInfo(path,"/silent /install"){UseShellExecute=false,CreateNoWindow=true,WindowStyle=ProcessWindowStyle.Hidden})) {
                        if(!process.WaitForExit(180000))throw new Exception("Runtime installation is still running. Complete it and restart Arbor.");
                        if(process.ExitCode!=0)throw new Exception("WebView2 installation did not complete. Check your internet connection and restart Arbor.");
                    }
                });
                status.Text="WebView2 Runtime installation completed. Close this window and restart Arbor.";
            }catch(Exception ex){status.Text=ex.Message;install.Enabled=true;}
        };
        Shown+=(s,e)=>{initialization=InitializeAsync();};
        FormClosing+=OnClosing;
        monitor.Tick+=(s,e)=>{
            if(!closing&&!service.IsRunning){monitor.Stop();status.Text="The local security service stopped. Close this window and restart Arbor.";startup.Show();startup.BringToFront();}
        };
    }

    bool IsLocal(string address) {
        Uri uri,origin;
        return Uri.TryCreate(address,UriKind.Absolute,out uri)&&Uri.TryCreate(service.Url,UriKind.Absolute,out origin)&&uri.Scheme==origin.Scheme&&uri.Host==origin.Host&&uri.Port==origin.Port;
    }
    static void OpenReference(string address) {
        Uri uri;
        if(Uri.TryCreate(address,UriKind.Absolute,out uri)&&(uri.Scheme=="https"||uri.Scheme=="http"))
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri){UseShellExecute=true});
    }

    async Task InitializeAsync() {
        try {
            await Task.Run(()=>service.Start(lifetime.Token));
            lifetime.Token.ThrowIfCancellationRequested();
            status.Text="Loading your security workspace…";
            var options=new CoreWebView2EnvironmentOptions {Language="en-US",ReleaseChannels=CoreWebView2ReleaseChannels.Stable};
            var environment=await CoreWebView2Environment.CreateAsync(null,Path.Combine(service.DataRoot,"webview-profile"),options);
            lifetime.Token.ThrowIfCancellationRequested();
            await view.EnsureCoreWebView2Async(environment);
            if(closing)return;
            var core=view.CoreWebView2;
            core.Settings.AreDevToolsEnabled=false;
            core.Settings.AreHostObjectsAllowed=false;
            core.Settings.IsWebMessageEnabled=false;
            core.Settings.IsStatusBarEnabled=false;
            core.Settings.IsPasswordAutosaveEnabled=false;
            core.Settings.IsGeneralAutofillEnabled=false;
            core.NavigationStarting+=(s,e)=>{if(!IsLocal(e.Uri))e.Cancel=true;};
            core.NewWindowRequested+=(s,e)=>{
                e.Handled=true;
                if(e.IsUserInitiated)try{OpenReference(e.Uri);}catch(Exception){MessageBox.Show(this,"The reference could not be opened.","Arbor",MessageBoxButtons.OK,MessageBoxIcon.Information);}
            };
            core.PermissionRequested+=(s,e)=>{e.State=CoreWebView2PermissionState.Deny;};
            core.DownloadStarting+=(s,e)=>{
                if(!IsLocal(e.DownloadOperation.Uri)){e.Cancel=true;return;}
                var deferral=e.GetDeferral();e.Handled=true;
                // A native Save dialog keeps report downloads inside the desktop workflow.
                BeginInvoke(new Action(()=>{
                    try {
                        using(var dialog=new SaveFileDialog {Title="Save Arbor report",FileName=Path.GetFileName(e.ResultFilePath),Filter="Arbor reports|*.md;*.json;*.sarif;*.csv;*.pdf|All files|*.*",OverwritePrompt=true,RestoreDirectory=true}) {
                            if(dialog.ShowDialog(this)==DialogResult.OK)e.ResultFilePath=dialog.FileName;
                            else e.Cancel=true;
                        }
                    }catch(Exception){e.Cancel=true;}
                    finally{deferral.Complete();}
                }));
            };
            core.ProcessFailed+=(s,e)=>{if(!closing){status.Text="The desktop interface stopped. Close this window and restart Arbor.";startup.Show();startup.BringToFront();}};
            core.NavigationCompleted+=async(s,e)=>{
                if(closing)return;
                if(!e.IsSuccess){status.Text="The workspace could not be loaded. Close this window and restart Arbor.";FailSmoke("Navigation failed: "+e.WebErrorStatus);return;}
                startup.Hide();monitor.Start();
                if(smoke)await VerifyDesktopAsync();
            };
            core.Navigate(service.Url);
        }catch(OperationCanceledException){}
        catch(WebView2RuntimeNotFoundException){status.Text="Microsoft Edge WebView2 Runtime is required to display Arbor. Install it below, then restart Arbor.";install.Visible=true;FailSmoke("WebView2 Runtime is unavailable.");}
        catch(Exception ex){status.Text="Arbor could not start. "+ex.Message;FailSmoke(ex.ToString());}
    }

    async Task VerifyDesktopAsync() {
        try {
            for(int attempt=0;attempt<100&&!closing;attempt++) {
                string result=await view.CoreWebView2.ExecuteScriptAsync("document.title.includes('Arbor') && document.body.innerText.includes('Local backend connected') && document.body.innerText.includes('Security overview') && document.documentElement.lang === 'en'");
                if(result=="true") {
                    File.WriteAllText(Path.Combine(service.DataRoot,"desktop-validation.json"),"{\"status\":\"passed\",\"version\":\"1.5.0\",\"windowed\":true,\"external_browser_launched\":false,\"webview\":true,\"english_ui\":true,\"service_url\":\""+service.Url+"\"}");
                    Close();return;
                }
                await Task.Delay(200);
            }
            FailSmoke("The embedded workspace did not become ready.");
        }catch(Exception ex){FailSmoke(ex.ToString());}
    }
    void FailSmoke(string error) {
        if(!smoke)return;
        ExitCode=1;File.WriteAllText(Path.Combine(service.DataRoot,"desktop-validation-error.txt"),error);
        BeginInvoke(new Action(Close));
    }
    async void OnClosing(object sender,FormClosingEventArgs e) {
        if(closed)return;
        e.Cancel=true;if(closing)return;closing=true;lifetime.Cancel();monitor.Stop();
        try {
            if(initialization!=null)await initialization;
            view.Dispose();
            await Task.Run(()=>service.Dispose());
        }finally{monitor.Dispose();closed=true;Close();}
    }
}
