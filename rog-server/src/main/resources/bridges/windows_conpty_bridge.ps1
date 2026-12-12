Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($args.Count -lt 4) {
    [Console]::Error.WriteLine("Usage: windows_conpty_bridge.ps1 <cols> <rows> <cwd> <cmd> [args...]")
    exit 2
}

$initCols = [int]$args[0]
$initRows = [int]$args[1]
$workDir = [string]$args[2]
$cmdVec = @()
for ($i = 3; $i -lt $args.Count; $i++) {
    $cmdVec += [string]$args[$i]
}

Add-Type -Language CSharp -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class RogWinConPtyBridge {
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private static readonly IntPtr PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = (IntPtr)0x00020016;
    private const uint HANDLE_FLAG_INHERIT = 0x00000001;
    private const uint INFINITE = 0xFFFFFFFF;

    private const byte OP_DATA = 0x01;
    private const byte OP_RESIZE = 0x02;
    private const byte OP_SIGNAL = 0x03;
    private const byte OP_CLOSE = 0x04;

    [StructLayout(LayoutKind.Sequential)]
    private struct COORD {
        public short X;
        public short Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public int bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFOEX {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, int nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int CreatePseudoConsole(COORD size, IntPtr hInput, IntPtr hOutput, uint dwFlags, out IntPtr phPC);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int ResizePseudoConsole(IntPtr hPC, COORD size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void ClosePseudoConsole(IntPtr hPC);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessW(
        string lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref STARTUPINFOEX lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    private static short ClampShort(int v, int min, int max) {
        return (short)(v < min ? min : (v > max ? max : v));
    }

    private static string QuoteWinArg(string arg) {
        if (string.IsNullOrEmpty(arg)) return "\"\"";
        bool needsQuotes = false;
        foreach (char c in arg) {
            if (c == ' ' || c == '\t' || c == '"') {
                needsQuotes = true;
                break;
            }
        }
        if (!needsQuotes) return arg;
        StringBuilder sb = new StringBuilder();
        sb.Append('"');
        int backslashes = 0;
        foreach (char c in arg) {
            if (c == '\\') {
                backslashes++;
            } else if (c == '"') {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            } else {
                if (backslashes > 0) {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
        }
        if (backslashes > 0) {
            sb.Append('\\', backslashes * 2);
        }
        sb.Append('"');
        return sb.ToString();
    }

    private static bool ReadExact(Stream s, byte[] buf, int len) {
        int off = 0;
        while (off < len) {
            int n = s.Read(buf, off, len - off);
            if (n <= 0) return false;
            off += n;
        }
        return true;
    }

    public static int Run(int cols, int rows, string cwd, string[] argv) {
        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
        sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
        sa.bInheritHandle = 1;

        IntPtr ptyInRead = IntPtr.Zero, ptyInWrite = IntPtr.Zero;
        IntPtr ptyOutRead = IntPtr.Zero, ptyOutWrite = IntPtr.Zero;
        IntPtr hPC = IntPtr.Zero;
        IntPtr attrList = IntPtr.Zero;
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();

        try {
            if (!CreatePipe(out ptyInRead, out ptyInWrite, ref sa, 0)) return 71;
            if (!CreatePipe(out ptyOutRead, out ptyOutWrite, ref sa, 0)) return 71;

            SetHandleInformation(ptyInWrite, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(ptyOutRead, HANDLE_FLAG_INHERIT, 0);

            COORD size = new COORD();
            size.X = ClampShort(cols, 20, 240);
            size.Y = ClampShort(rows, 5, 200);

            int hr = CreatePseudoConsole(size, ptyInRead, ptyOutWrite, 0, out hPC);
            CloseHandle(ptyInRead);
            ptyInRead = IntPtr.Zero;
            CloseHandle(ptyOutWrite);
            ptyOutWrite = IntPtr.Zero;
            if (hr != 0) return 71;

            IntPtr lpSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref lpSize);
            attrList = Marshal.AllocHGlobal(lpSize);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref lpSize)) return 71;
            if (!UpdateProcThreadAttribute(attrList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hPC, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) {
                return 71;
            }

            STARTUPINFOEX si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
            si.lpAttributeList = attrList;

            StringBuilder cmdLine = new StringBuilder();
            for (int i = 0; i < argv.Length; i++) {
                if (i > 0) cmdLine.Append(' ');
                cmdLine.Append(QuoteWinArg(argv[i]));
            }

            string targetDir = (!string.IsNullOrWhiteSpace(cwd) && Directory.Exists(cwd)) ? cwd : null;
            if (!CreateProcessW(null, cmdLine, IntPtr.Zero, IntPtr.Zero, false, EXTENDED_STARTUPINFO_PRESENT, IntPtr.Zero, targetDir, ref si, out pi)) {
                return 71;
            }
            CloseHandle(pi.hThread);
            pi.hThread = IntPtr.Zero;

            FileStream ptyIn = new FileStream(new SafeFileHandle(ptyInWrite, true), FileAccess.Write, 8192, false);
            ptyInWrite = IntPtr.Zero;
            FileStream ptyOut = new FileStream(new SafeFileHandle(ptyOutRead, true), FileAccess.Read, 16384, false);
            ptyOutRead = IntPtr.Zero;

            Stream stdIn = Console.OpenStandardInput();
            Stream stdOut = Console.OpenStandardOutput();
            object ptyWriteLock = new object();
            IntPtr hPcCopy = hPC;
            IntPtr hProcCopy = pi.hProcess;

            Thread outPump = new Thread(() => {
                byte[] buf = new byte[16384];
                try {
                    while (true) {
                        int n = ptyOut.Read(buf, 0, buf.Length);
                        if (n <= 0) break;
                        stdOut.Write(buf, 0, n);
                        stdOut.Flush();
                    }
                } catch {
                }
            });
            outPump.IsBackground = true;
            outPump.Start();

            Thread inPump = new Thread(() => {
                byte[] hdr = new byte[5];
                try {
                    while (ReadExact(stdIn, hdr, 5)) {
                        byte op = hdr[0];
                        int len = ((hdr[1] & 0xFF) << 24) | ((hdr[2] & 0xFF) << 16) | ((hdr[3] & 0xFF) << 8) | (hdr[4] & 0xFF);
                        if (len < 0 || len > 1048576) break;
                        byte[] payload = len > 0 ? new byte[len] : null;
                        if (len > 0 && !ReadExact(stdIn, payload, len)) break;

                        if (op == OP_DATA && len > 0) {
                            lock (ptyWriteLock) {
                                ptyIn.Write(payload, 0, len);
                                ptyIn.Flush();
                            }
                        } else if (op == OP_RESIZE && len == 4) {
                            COORD rz = new COORD();
                            rz.X = ClampShort(((payload[0] & 0xFF) << 8) | (payload[1] & 0xFF), 20, 240);
                            rz.Y = ClampShort(((payload[2] & 0xFF) << 8) | (payload[3] & 0xFF), 5, 200);
                            ResizePseudoConsole(hPcCopy, rz);
                        } else if (op == OP_SIGNAL && len == 4) {
                            int sig = ((payload[0] & 0xFF) << 24) | ((payload[1] & 0xFF) << 16) | ((payload[2] & 0xFF) << 8) | (payload[3] & 0xFF);
                            if (sig == 2) {
                                lock (ptyWriteLock) {
                                    ptyIn.WriteByte(0x03);
                                    ptyIn.Flush();
                                }
                            } else if (sig == 9 || sig == 15) {
                                TerminateProcess(hProcCopy, 130);
                            }
                        } else if (op == OP_CLOSE) {
                            try { ptyIn.Close(); } catch { }
                            break;
                        }
                    }
                } catch {
                }
            });
            inPump.IsBackground = true;
            inPump.Start();

            WaitForSingleObject(pi.hProcess, INFINITE);
            uint code = 0;
            GetExitCodeProcess(pi.hProcess, out code);

            ClosePseudoConsole(hPC);
            hPC = IntPtr.Zero;
            outPump.Join(400);
            try { ptyIn.Dispose(); } catch { }
            try { ptyOut.Dispose(); } catch { }
            return (int)(code & 0xFF);
        } finally {
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            if (hPC != IntPtr.Zero) ClosePseudoConsole(hPC);
            if (attrList != IntPtr.Zero) {
                DeleteProcThreadAttributeList(attrList);
                Marshal.FreeHGlobal(attrList);
            }
            if (ptyInRead != IntPtr.Zero) CloseHandle(ptyInRead);
            if (ptyInWrite != IntPtr.Zero) CloseHandle(ptyInWrite);
            if (ptyOutRead != IntPtr.Zero) CloseHandle(ptyOutRead);
            if (ptyOutWrite != IntPtr.Zero) CloseHandle(ptyOutWrite);
        }
    }
}
"@

$exitCode = [RogWinConPtyBridge]::Run($initCols, $initRows, $workDir, [string[]]$cmdVec)
exit $exitCode
