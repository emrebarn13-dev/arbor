using System;
using System.Drawing;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

[assembly: AssemblyTitle("Arbor")]
[assembly: AssemblyProduct("Arbor")]
[assembly: AssemblyCompany("Arbor")]
[assembly: AssemblyVersion("1.5.0.0")]
[assembly: AssemblyFileVersion("1.5.0.0")]

sealed class LocalService : IDisposable {
    public string Url, Instance = Guid.NewGuid().ToString("N"), DataRoot;
    Process process;
    public LocalService(string dataRoot) { DataRoot = dataRoot; }
    public string Request(string path, string method = "GET") {
        var request = (HttpWebRequest)WebRequest.Create(Url + path);
        request.Proxy = null; request.Timeout = 2000; request.ReadWriteTimeout = 2000;
        request.Method = method;
        if (method != "GET") {
            request.Headers["X-Arbor-Client"] = "local";
            request.Headers["X-Arbor-Instance"] = Instance;
            request.ContentLength = 0;
        }
        using(var response = request.GetResponse())
        using(var reader = new StreamReader(response.GetResponseStream())) return reader.ReadToEnd();
    }
    public bool IsRunning { get { try {return process!=null&&!process.HasExited;}catch(InvalidOperationException){return false;} } }
    public void Start(CancellationToken cancellation = default(CancellationToken)) {
        cancellation.ThrowIfCancellationRequested();
        Directory.CreateDirectory(DataRoot);
        Directory.CreateDirectory(Path.Combine(DataRoot,"logs"));
        var listener = new TcpListener(IPAddress.Loopback,0);
        listener.Start(); int port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop();
        Url = "http://127.0.0.1:" + port;
        string service = Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Arbor.Service","Arbor.Service.exe");
        if(!File.Exists(service)) throw new Exception("The local service was not found. Extract the complete Arbor folder or reinstall the application.");
        var start = new ProcessStartInfo(service) { UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden, WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory };
        start.EnvironmentVariables["ARBOR_DATA_DIR"] = Path.Combine(DataRoot,"data");
        start.EnvironmentVariables["ARBOR_DESKTOP_PORT"] = port.ToString();
        start.EnvironmentVariables["ARBOR_DESKTOP_ORIGIN"] = Url;
        start.EnvironmentVariables["ARBOR_INSTANCE_ID"] = Instance;
        // Inherit the user's PATH so installed scanner executables remain discoverable.
        process = Process.Start(start);
        for(int attempt=0;attempt<150;attempt++) {
            cancellation.ThrowIfCancellationRequested();
            if(process.HasExited) throw new Exception("The Arbor service could not start. Check the installation files and your Windows security software logs.");
            try { if(Request("/api/health").Contains(Instance)) return; } catch(WebException) { }
            Thread.Sleep(200);
        }
        throw new Exception("The local service did not become ready within 30 seconds.");
    }
    public void Dispose() {
        if(process == null) return;
        try {
            if(!process.HasExited) {
                try { Request("/api/desktop/shutdown","POST"); } catch(WebException) { }
                if(!process.WaitForExit(8000)) process.Kill();
            }
        } catch(InvalidOperationException) { }
        finally { process.Dispose(); process=null; }
    }
}

static class Program {
    [STAThread] static int Main(string[] args) {
        AppContext.SetSwitch("Switch.System.IO.UseLegacyPathHandling",false);
        AppContext.SetSwitch("Switch.System.IO.BlockLongPaths",false);
        Thread.CurrentThread.CurrentCulture=System.Globalization.CultureInfo.GetCultureInfo("en-US");
        Thread.CurrentThread.CurrentUICulture=System.Globalization.CultureInfo.GetCultureInfo("en-US");
        string dataRoot=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Arbor");
        for(int i=0;i<args.Length-1;i++) if(args[i]=="--data-dir") dataRoot=Path.GetFullPath(args[i+1]);
        bool smoke=Array.IndexOf(args,"--smoke-test")>=0;
        if(smoke) {
            Directory.CreateDirectory(dataRoot);
            using(var service=new LocalService(dataRoot)) {
                try {
                    service.Start();
                    string health=service.Request("/api/health"),html=service.Request("/"),settings=service.Request("/api/settings"),scans=service.Request("/api/scans");
                    if(!html.Contains("Arbor") || !health.Contains("1.5.0") || !settings.Contains("scanners")) throw new Exception("Health/UI/settings check failed");
                    var asset=Regex.Match(html,"src=\"([^\"]+\\.js[^\"]*)\"");
                    if(!asset.Success || service.Request(asset.Groups[1].Value.Replace("&amp;","&")).Length<10) throw new Exception("Bundled JavaScript check failed");
                    File.WriteAllText(Path.Combine(dataRoot,"validation.json"),"{\"status\":\"passed\",\"version\":\"1.5.0\",\"health\":true,\"ui\":true,\"javascript\":true,\"settings\":true,\"scans\":"+scans+"}");
                    return 0;
                } catch(Exception ex) {File.WriteAllText(Path.Combine(dataRoot,"validation-error.txt"),ex.ToString());return 1;}
            }
        }
        bool desktopSmoke=Array.IndexOf(args,"--desktop-smoke-test")>=0;
        bool first;
        string workspaceKey;
        byte[] workspaceBytes=Encoding.UTF8.GetBytes(Path.GetFullPath(dataRoot).TrimEnd('\\').ToUpperInvariant());
        using(var sha=System.Security.Cryptography.SHA256.Create())workspaceKey=BitConverter.ToString(sha.ComputeHash(workspaceBytes)).Replace("-","").Substring(0,24);
        using(var mutex=new Mutex(true,"Local\\Arbor-3-"+Environment.UserName+"-"+workspaceKey,out first)) {
            if(!first){MessageBox.Show("Arbor is already running for this workspace. Return to its existing window.","Arbor");return 0;}
            Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
            var window=new ArborWindow(dataRoot,desktopSmoke);
            Application.Run(window);
            int exitCode=window.ExitCode;
            mutex.ReleaseMutex();return exitCode;
        }
    }
}
