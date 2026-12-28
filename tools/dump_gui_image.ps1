$ErrorActionPreference = 'Continue'
$cs = @'
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public class GuiDump {
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr h, int cls, byte[] info, int len, out int retLen);

    public static string DumpByName(string name, int timeoutMs, string outPath) {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs) {
            Process[] ps = Process.GetProcessesByName(name);
            if (ps != null && ps.Length > 0) {
                int pid = ps[0].Id;
                System.Threading.Thread.Sleep(900);
                string res = DumpPid(pid, outPath);
                if (res.StartsWith("OK")) return res + " elapsed=" + sw.ElapsedMilliseconds;
                return "ERR " + res + " elapsed=" + sw.ElapsedMilliseconds;
            }
            System.Threading.Thread.Sleep(5);
        }
        return "TIMEOUT no process " + name;
    }

    static string DumpPid(int pid, string outPath) {
        IntPtr h = OpenProcess(0x0410, false, pid); // QUERY_INFORMATION|VM_READ
        if (h == IntPtr.Zero) return "OpenProcess err=" + Marshal.GetLastWin32Error();
        try {
            byte[] pbi = new byte[0x30];
            int rl;
            int st = NtQueryInformationProcess(h, 0, pbi, pbi.Length, out rl);
            if (st != 0) return "NtQueryInformationProcess st=" + st;
            IntPtr peb = (IntPtr)BitConverter.ToInt64(pbi, 8);
            byte[] pebBuf = new byte[0x200];
            IntPtr got;
            if (!ReadProcessMemory(h, peb, pebBuf, (IntPtr)pebBuf.Length, out got)) return "PEB read err=" + Marshal.GetLastWin32Error();
            IntPtr baseAddr = (IntPtr)BitConverter.ToInt64(pebBuf, 0x10);
            byte[] hdr = new byte[0x1000];
            if (!ReadProcessMemory(h, baseAddr, hdr, (IntPtr)hdr.Length, out got)) return "hdr read err=" + Marshal.GetLastWin32Error();
            if (hdr[0] != (byte)'M' || hdr[1] != (byte)'Z') return "no MZ at base " + baseAddr.ToInt64().ToString("X");
            int lfanew = BitConverter.ToInt32(hdr, 0x3c);
            byte[] nt = new byte[0x300];
            if (!ReadProcessMemory(h, (IntPtr)(baseAddr.ToInt64() + lfanew), nt, (IntPtr)nt.Length, out got)) return "nt read err";
            int sizeOfImage = BitConverter.ToInt32(nt, 0x50);
            int ep = BitConverter.ToInt32(nt, 0x28);
            if (sizeOfImage <= 0x1000 || sizeOfImage > 0x10000000) return "bad sizeOfImage " + sizeOfImage.ToString("X");
            byte[] img = new byte[sizeOfImage];
            int done = 0, fail = 0;
            byte[] chunk = new byte[0x10000];
            while (done < sizeOfImage) {
                int want = Math.Min(chunk.Length, sizeOfImage - done);
                for (int off = 0; off < want; off += 0x1000) {
                    int want2 = Math.Min(0x1000, want - off);
                    byte[] page = new byte[want2];
                    IntPtr r2;
                    if (ReadProcessMemory(h, (IntPtr)(baseAddr.ToInt64() + done + off), page, (IntPtr)want2, out r2)) {
                        Buffer.BlockCopy(page, 0, chunk, off, want2);
                    } else { fail++; for (int k = 0; k < want2; k++) chunk[off + k] = 0; }
                }
                Buffer.BlockCopy(chunk, 0, img, done, want);
                done += want;
            }
            File.WriteAllBytes(outPath, img);
            return "OK pid=" + pid + " base=0x" + baseAddr.ToInt64().ToString("X") + " sizeOfImage=0x" + sizeOfImage.ToString("X") + " ep=0x" + ep.ToString("X") + " failPages=" + fail + " path=" + outPath;
        } catch (Exception e) {
            return "EXC " + e.Message;
        } finally {
            CloseHandle(h);
        }
    }
}
'@
Add-Type -TypeDefinition $cs -Language CSharp
$dst = 'C:\Program Files\GameGuard\ggtestgui.exe'
try { (New-Object System.Net.WebClient).DownloadFile('http://192.168.56.1:8080/uploaded/cur_ggggikjc.exe', $dst); Write-Output ("dl=" + (Get-Item $dst).Length) } catch { Write-Output ("dl fail " + $_.Exception.Message) }
New-Item -ItemType Directory -Force 'C:\gglab\guidump' | Out-Null
$out = 'C:\gglab\guidump\gui_testgui_image.bin'
Remove-Item $out -Force -ErrorAction SilentlyContinue
. 'C:\gglab\s1helper.ps1'
$r = [S1Launch3]::RunExe($dst, '', 'Administrator', '1234', 1)
Write-Output ("RunExe ret=" + $r)
$res = [GuiDump]::DumpByName('ggtestgui', 5000, $out)
Write-Output ("DUMP " + $res)
if (Test-Path $out) {
  $fi = Get-Item $out
  Write-Output ("dumped size=" + $fi.Length)
  try {
    $bytes = [IO.File]::ReadAllBytes($out)
    $wc = New-Object System.Net.WebClient
    $wc.UploadData('http://192.168.56.1:8080/upload/gui_testgui_image.bin', 'POST', $bytes) | Out-Null
    Write-Output "uploaded gui_testgui_image.bin"
  } catch { Write-Output ("upload fail: " + $_.Exception.Message) }
}
Get-Process -Name ggtestgui -ErrorAction SilentlyContinue | Select-Object Id,SessionId | Format-Table -AutoSize | Out-String | Write-Output
