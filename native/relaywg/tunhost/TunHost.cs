// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// twindesk-tunhost.exe: starts Relay's relaywg-client.exe as administrator for shared/phonetun.js and
// carries its named pipe, which Node can't secure. Runs as the user (not elevated), one per tunnel.
//
//   twindesk-tunhost.exe <relaywg-client.exe> <wintun.dll> <sha256 exe> <sha256 dll> [client flags…]
//
//   1. Both files are copied into a fresh folder of their own (%TEMP%\twindesk-tun-<random>), opened
//      there without write or delete sharing (nobody can change or swap them while this runs: the
//      client runs from them and loads wintun.dll from its own folder) and hashed through those very
//      handles; a hash that isn't the one the build wrote (hashes.json) stops it before any prompt.
//      Left: a same-user process could have changed the app's files (and hashes.json) before this
//      ran. The proper fix is an installed, administrator-owned copy (not in a portable build).
//   2. The pipe: a random name, one instance, open only to Administrators and SYSTEM (the elevated
//      client), none over the network; the user itself can't open it.
//   3. One UAC prompt (ShellExecuteEx "runas") for the copy; its process ID is kept, and the one
//      connection on the pipe must come from exactly that process (GetNamedPipeClientProcessId), or
//      the pipe is dropped before anything (the private key) is written to it.
//   4. Then it relays: stdin lines to the client, the client's lines to stdout. stdin closing (Node
//      gone, TwinDesk quit or crashed) closes the pipe, and the client takes its adapter, routes and
//      filters down; the client exiting is said (TUNHOST EXIT <code>) and ends this.
//
// Its own lines on stdout: TUNHOST LAUNCHED <pid> | TUNHOST CONNECTED | TUNHOST FAIL <why> <text> |
// TUNHOST EXIT <code>; why: usage, missing, hash, declined, launch, exited, timeout, client, error.
using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;

static class TunHost
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct SHELLEXECUTEINFO
    {
        public int cbSize; public uint fMask; public IntPtr hwnd;
        public string lpVerb; public string lpFile; public string lpParameters; public string lpDirectory;
        public int nShow; public IntPtr hInstApp; public IntPtr lpIDList; public string lpClass;
        public IntPtr hkeyClass; public uint dwHotKey; public IntPtr hIcon; public IntPtr hProcess;
    }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ShellExecuteEx(ref SHELLEXECUTEINFO i);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetNamedPipeClientProcessId(SafeHandle pipe, out uint pid);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    const uint SEE_MASK_NOCLOSEPROCESS = 0x40, SEE_MASK_NOASYNC = 0x100;
    const int ERROR_CANCELLED = 1223;
    const int CONNECT_MS = 90000; // the UAC prompt is in between
    static readonly object outLock = new object();
    static TextWriter stdout;

    static void Say(string s) { lock (outLock) { stdout.Write(s + "\n"); stdout.Flush(); } }
    static int Fail(string why, string text) { Say("TUNHOST FAIL " + why + " " + text.Replace('\r', ' ').Replace('\n', ' ')); return 1; }

    static int Main(string[] a)
    {
        stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false));
        try { return Run(a); }
        catch (Exception e) { return Fail("error", e.Message); }
    }

    static string Sha256(FileStream f)
    {
        using (SHA256 sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(f)).Replace("-", "").ToLowerInvariant();
    }

    static int Run(string[] a)
    {
        if (a.Length < 4) return Fail("usage", "tunhost <exe> <dll> <sha-exe> <sha-dll> [flags]");
        for (int i = 4; i < a.Length; i++)
            if (a[i].Length == 0 || a[i].IndexOfAny(new[] { ' ', '"', '\t' }) >= 0) return Fail("usage", "bad flag");
        if (!File.Exists(a[0]) || !File.Exists(a[1])) return Fail("missing", "relaywg-client.exe or wintun.dll is missing");

        string dir = Path.Combine(Path.GetTempPath(), "twindesk-tun-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string exe = Path.Combine(dir, "relaywg-client.exe"), dll = Path.Combine(dir, "wintun.dll");
        FileStream fe = null, fd = null;
        IntPtr proc = IntPtr.Zero;
        NamedPipeServerStream pipe = null;
        try
        {
            File.Copy(a[0], exe);
            File.Copy(a[1], dll);
            fe = new FileStream(exe, FileMode.Open, FileAccess.Read, FileShare.Read);
            fd = new FileStream(dll, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (Directory.GetFileSystemEntries(dir).Length != 2) return Fail("hash", "unexpected files beside the tunnel client");
            if (!string.Equals(Sha256(fe), a[2], StringComparison.OrdinalIgnoreCase)) return Fail("hash", "relaywg-client.exe isn't the one this TwinDesk was built with");
            if (!string.Equals(Sha256(fd), a[3], StringComparison.OrdinalIgnoreCase)) return Fail("hash", "wintun.dll isn't the one this TwinDesk was built with");

            string name = "twindesk-wg-" + Guid.NewGuid().ToString("N");
            PipeSecurity ps = new PipeSecurity();
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
            // The owner (this user) gets no implicit WRITE_DAC on it either.
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier("S-1-3-4"), PipeAccessRights.ReadPermissions, AccessControlType.Allow));
            pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, ps);

            StringBuilder args = new StringBuilder();
            for (int i = 4; i < a.Length; i++) args.Append(a[i]).Append(' ');
            args.Append("-config-pipe ").Append(name);
            SHELLEXECUTEINFO info = new SHELLEXECUTEINFO();
            info.cbSize = Marshal.SizeOf(typeof(SHELLEXECUTEINFO));
            info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            info.lpVerb = "runas";
            info.lpFile = exe;
            info.lpParameters = args.ToString();
            info.lpDirectory = dir;
            info.nShow = 0; // hidden
            if (!ShellExecuteEx(ref info))
            {
                int err = Marshal.GetLastWin32Error();
                return err == ERROR_CANCELLED ? Fail("declined", "Administrator permission wasn't given") : Fail("launch", "couldn't start as administrator (" + err + ")");
            }
            proc = info.hProcess;
            uint pid = proc == IntPtr.Zero ? 0 : GetProcessId(proc);
            if (pid == 0) return Fail("launch", "no process to watch");
            Say("TUNHOST LAUNCHED " + pid);

            IAsyncResult ar = pipe.BeginWaitForConnection(null, null);
            DateTime end = DateTime.UtcNow.AddMilliseconds(CONNECT_MS);
            while (!ar.AsyncWaitHandle.WaitOne(250))
            {
                if (WaitForSingleObject(proc, 0) == 0) { uint c; GetExitCodeProcess(proc, out c); return Fail("exited", "the tunnel client exited with " + c + " before connecting"); }
                if (DateTime.UtcNow > end) { TerminateProcess(proc, 1); return Fail("timeout", "the tunnel client never connected"); }
            }
            pipe.EndWaitForConnection(ar);
            uint cpid;
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out cpid) || cpid != pid)
            {
                try { pipe.Disconnect(); } catch { }
                TerminateProcess(proc, 1);
                return Fail("client", "another process (" + cpid + ") opened the tunnel's pipe");
            }
            Say("TUNHOST CONNECTED");

            NamedPipeServerStream p = pipe;
            StreamWriter toClient = new StreamWriter(p, new UTF8Encoding(false));
            toClient.AutoFlush = true;
            Thread fromClient = new Thread(delegate ()
            {
                try
                {
                    StreamReader r = new StreamReader(p, new UTF8Encoding(false));
                    string line;
                    while ((line = r.ReadLine()) != null) Say(line);
                }
                catch { }
            });
            fromClient.IsBackground = true;
            fromClient.Start();
            Thread fromNode = new Thread(delegate ()
            {
                try
                {
                    StreamReader r = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false));
                    string line;
                    while ((line = r.ReadLine()) != null) toClient.Write(line + "\n");
                }
                catch { }
                try { p.Close(); } catch { } // Node gone or done: the pipe closing takes the tunnel down
            });
            fromNode.IsBackground = true;
            fromNode.Start();

            while (WaitForSingleObject(proc, 500) != 0)
            {
                // Node closed its side and the client still runs 15 s later: it's stuck.
                if (!fromNode.IsAlive && WaitForSingleObject(proc, 15000) != 0) { TerminateProcess(proc, 1); break; }
            }
            fromClient.Join(1000);
            uint code;
            GetExitCodeProcess(proc, out code);
            Say("TUNHOST EXIT " + code);
            return 0;
        }
        finally
        {
            if (pipe != null) try { pipe.Dispose(); } catch { }
            if (proc != IntPtr.Zero) CloseHandle(proc);
            if (fe != null) fe.Dispose();
            if (fd != null) fd.Dispose();
            for (int i = 0; i < 20; i++) { try { Directory.Delete(dir, true); break; } catch { Thread.Sleep(250); } }
        }
    }
}
