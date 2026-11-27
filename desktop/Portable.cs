using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Windows.Forms;
[assembly: AssemblyTitle("Arbor Portable")]
[assembly: AssemblyProduct("Arbor")]
[assembly: AssemblyCompany("Arbor")]
[assembly: AssemblyVersion("1.3.0.0")]
[assembly: AssemblyFileVersion("1.3.0.0")]
static class Portable {
    static string ExtendedPath(string value) {
        if(value.StartsWith(@"\\?\"))return value;
        return value.StartsWith(@"\\")?@"\\?\UNC\"+value.Substring(2):@"\\?\"+value;
    }
    static string Quote(string value) {return "\""+value.Replace("\"","\\\"")+"\"";}
    [STAThread] static int Main(string[] args) {
        Thread.CurrentThread.CurrentCulture=System.Globalization.CultureInfo.GetCultureInfo("en-US");
        Thread.CurrentThread.CurrentUICulture=System.Globalization.CultureInfo.GetCultureInfo("en-US");
        AppContext.SetSwitch("Switch.System.IO.UseLegacyPathHandling",false);
        AppContext.SetSwitch("Switch.System.IO.BlockLongPaths",false);
        bool smoke=Array.IndexOf(args,"--smoke-test")>=0;
        bool desktopSmoke=Array.IndexOf(args,"--desktop-smoke-test")>=0;
        string dataRoot=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Arbor");
        for(int i=0;i<args.Length-1;i++) if(args[i]=="--data-dir") dataRoot=Path.GetFullPath(args[i+1]);
        try {
            using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Arbor.Payload.zip")) {
                string hash;
                using(var sha=SHA256.Create()) hash=BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","").Substring(0,16);
                stream.Position=0;
                string runtime=Path.Combine(dataRoot,"runtime","1.3.0-"+hash);
                using(var mutex=new Mutex(false,"Local\\Arbor-Unpack-"+hash)) {
                    mutex.WaitOne();
                    try {
                        if(!File.Exists(ExtendedPath(Path.Combine(runtime,".complete")))) {
                            string temporary=runtime+"-"+Guid.NewGuid().ToString("N");
                            Directory.CreateDirectory(ExtendedPath(temporary));
                            using(var archive=new ZipArchive(stream,ZipArchiveMode.Read,true)) {
                                foreach(var entry in archive.Entries) {
                                    string destination=Path.GetFullPath(Path.Combine(temporary,entry.FullName));
                                    if(!destination.StartsWith(Path.GetFullPath(temporary)+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase)) throw new Exception("Invalid embedded package path");
                                    if(entry.FullName.EndsWith("/")){Directory.CreateDirectory(ExtendedPath(destination));continue;}
                                    Directory.CreateDirectory(ExtendedPath(Path.GetDirectoryName(destination)));
                                    entry.ExtractToFile(ExtendedPath(destination));
                                }
                            }
                            File.WriteAllText(ExtendedPath(Path.Combine(temporary,".complete")),hash);
                            Directory.Move(ExtendedPath(temporary),ExtendedPath(runtime));
                        }
                    } finally {mutex.ReleaseMutex();}
                }
                string arguments="--data-dir "+Quote(dataRoot)+(smoke?" --smoke-test":"")+(desktopSmoke?" --desktop-smoke-test":"");
                var start=new ProcessStartInfo(Path.Combine(runtime,"Arbor.exe"),arguments){UseShellExecute=false,CreateNoWindow=true,WindowStyle=ProcessWindowStyle.Hidden,WorkingDirectory=runtime};
                using(var child=Process.Start(start)){child.WaitForExit();return child.ExitCode;}
            }
        } catch(Exception ex) {
            if(smoke||desktopSmoke){Directory.CreateDirectory(dataRoot);File.WriteAllText(Path.Combine(dataRoot,"portable-error.txt"),ex.ToString());}
            else MessageBox.Show(ex.Message,"Arbor could not start",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
    }
}
