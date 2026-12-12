param(
    [Parameter(Mandatory = $true)]
    [int]$Port,
    [string]$Title = "Chaos Pocket Terminal"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$tokFile = $env:ROG_DESKTOP_ATTACH_TOKEN_FILE
$env:ROG_DESKTOP_ATTACH_TOKEN_FILE = $null
if ([string]::IsNullOrWhiteSpace($tokFile) -or -not [System.IO.File]::Exists($tokFile)) {
    [Console]::Error.WriteLine("Missing ROG_DESKTOP_ATTACH_TOKEN_FILE capability grant.")
    exit 78
}

$tokenHex = ""
try {
    $tokenHex = [System.IO.File]::ReadAllText($tokFile, [System.Text.Encoding]::ASCII).Trim()
} finally {
    try {
        [System.IO.File]::Delete($tokFile)
    } catch {
    }
}

if ($tokenHex.Length -ne 64) {
    [Console]::Error.WriteLine("Invalid desktop capability token length.")
    exit 78
}

try {
    [Console]::TreatControlCAsInput = $true
} catch {
}

Add-Type -Language CSharp -TypeDefinition @"
using System;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class RogWinConsoleAttach {
    private const int STD_INPUT_HANDLE = -10;
    private const int STD_OUTPUT_HANDLE = -11;

    private const uint ENABLE_PROCESSED_INPUT = 0x0001;
    private const uint ENABLE_LINE_INPUT = 0x0002;
    private const uint ENABLE_ECHO_INPUT = 0x0004;
    private const uint ENABLE_VIRTUAL_TERMINAL_INPUT = 0x0200;

    private const uint ENABLE_PROCESSED_OUTPUT = 0x0001;
    private const uint ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004;
    private const uint DISABLE_NEWLINE_AUTO_RETURN = 0x0008;

    private const uint CP_UTF8 = 65001;

    private const int CTRL_C_EVENT = 0;
    private const int CTRL_BREAK_EVENT = 1;
    private const int CTRL_CLOSE_EVENT = 2;
    private const int CTRL_LOGOFF_EVENT = 5;
    private const int CTRL_SHUTDOWN_EVENT = 6;

    private const byte OP_DATA = 0x01;
    private const byte OP_RESIZE = 0x02;
    private const byte OP_EXIT = 0x03;
    private const byte OP_PING = 0x04;
    private const byte OP_PONG = 0x05;
    private const byte OP_WINDOW_CLOSED = 0x06;

    [StructLayout(LayoutKind.Sequential)]
    private struct COORD {
        public short X;
        public short Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SMALL_RECT {
        public short Left;
        public short Top;
        public short Right;
        public short Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CONSOLE_SCREEN_BUFFER_INFO {
        public COORD dwSize;
        public COORD dwCursorPosition;
        public ushort wAttributes;
        public SMALL_RECT srWindow;
        public COORD dwMaximumWindowSize;
    }

    private delegate bool ConsoleCtrlDelegate(int ctrlType);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetConsoleCP();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetConsoleOutputCP();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCP(uint wCodePageID);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleOutputCP(uint wCodePageID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool SetConsoleTitleW(string lpConsoleTitle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetConsoleScreenBufferInfo(IntPtr hConsoleOutput, out CONSOLE_SCREEN_BUFFER_INFO info);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite, out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ReadConsoleW(IntPtr hConsoleInput, [Out] char[] lpBuffer, uint nNumberOfCharsToRead, out uint lpNumberOfCharsRead, IntPtr pInputControl);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate handlerRoutine, bool add);

    private static volatile bool sStopping = false;
    private static TcpClient sClient;
    private static Stream sStream;
    private static readonly object sWriteLock = new object();
    private static ConsoleCtrlDelegate sCtrlHandler;

    private static int Clamp(int val, int min, int max) {
        return val < min ? min : (val > max ? max : val);
    }

    private static void QueryViewport(IntPtr hOut, out int cols, out int rows) {
        CONSOLE_SCREEN_BUFFER_INFO info;
        if (GetConsoleScreenBufferInfo(hOut, out info)) {
            cols = Clamp(info.srWindow.Right - info.srWindow.Left + 1, 20, 240);
            rows = Clamp(info.srWindow.Bottom - info.srWindow.Top + 1, 5, 200);
        } else {
            cols = 80;
            rows = 24;
        }
    }

    private static void ReadFully(Stream stream, byte[] buffer, int count) {
        int off = 0;
        while (off < count) {
            int n = stream.Read(buffer, off, count - off);
            if (n <= 0) {
                throw new EndOfStreamException();
            }
            off += n;
        }
    }

    private static void SendFrame(byte opcode, byte[] payload, int len) {
        lock (sWriteLock) {
            Stream st = sStream;
            if (st == null) {
                return;
            }
            byte[] hdr = new byte[5];
            hdr[0] = opcode;
            hdr[1] = (byte)((len >> 24) & 0xFF);
            hdr[2] = (byte)((len >> 16) & 0xFF);
            hdr[3] = (byte)((len >> 8) & 0xFF);
            hdr[4] = (byte)(len & 0xFF);
            st.Write(hdr, 0, 5);
            if (len > 0 && payload != null) {
                st.Write(payload, 0, len);
            }
            st.Flush();
        }
    }

    private static bool OnConsoleCtrl(int ctrlType) {
        if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT) {
            return true;
        }
        if (ctrlType == CTRL_CLOSE_EVENT || ctrlType == CTRL_LOGOFF_EVENT || ctrlType == CTRL_SHUTDOWN_EVENT) {
            sStopping = true;
            try {
                SendFrame(OP_WINDOW_CLOSED, null, 0);
            } catch {
            }
            try {
                if (sClient != null) {
                    sClient.Close();
                }
            } catch {
            }
            return false;
        }
        return false;
    }

    public static int Run(int port, string tokenHex, string title) {
        IntPtr hIn = GetStdHandle(STD_INPUT_HANDLE);
        IntPtr hOut = GetStdHandle(STD_OUTPUT_HANDLE);

        uint origInMode = 0, origOutMode = 0;
        bool hasInMode = GetConsoleMode(hIn, out origInMode);
        bool hasOutMode = GetConsoleMode(hOut, out origOutMode);
        uint origInCp = GetConsoleCP();
        uint origOutCp = GetConsoleOutputCP();

        int exitCode = 0;
        try {
            if (!string.IsNullOrEmpty(title)) {
                SetConsoleTitleW(title);
            }
            SetConsoleCP(CP_UTF8);
            SetConsoleOutputCP(CP_UTF8);

            if (hasOutMode) {
                uint desiredOut = origOutMode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN;
                if (!SetConsoleMode(hOut, desiredOut)) {
                    SetConsoleMode(hOut, origOutMode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                }
            }
            if (hasInMode) {
                uint desiredIn = (origInMode | ENABLE_VIRTUAL_TERMINAL_INPUT) & ~(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT);
                SetConsoleMode(hIn, desiredIn);
            }

            sCtrlHandler = new ConsoleCtrlDelegate(OnConsoleCtrl);
            SetConsoleCtrlHandler(sCtrlHandler, true);

            int initCols, initRows;
            QueryViewport(hOut, out initCols, out initRows);

            sClient = new TcpClient();
            sClient.NoDelay = true;
            sClient.Connect("127.0.0.1", port);
            sStream = sClient.GetStream();

            byte[] hs = new byte[74];
            byte[] magic = Encoding.ASCII.GetBytes("ROGDM1");
            byte[] tokBytes = Encoding.ASCII.GetBytes(tokenHex);
            Buffer.BlockCopy(magic, 0, hs, 0, 6);
            Buffer.BlockCopy(tokBytes, 0, hs, 6, 64);
            hs[70] = (byte)((initCols >> 8) & 0xFF);
            hs[71] = (byte)(initCols & 0xFF);
            hs[72] = (byte)((initRows >> 8) & 0xFF);
            hs[73] = (byte)(initRows & 0xFF);
            Array.Clear(tokBytes, 0, tokBytes.Length);

            sStream.Write(hs, 0, 74);
            sStream.Flush();

            byte[] ack = new byte[8];
            ReadFully(sStream, ack, 8);
            string ackMagic = Encoding.ASCII.GetString(ack, 0, 6);
            if (ackMagic != "ROGDOK" || ack[6] != 0x00) {
                return 78;
            }

            Thread inputThread = new Thread(() => {
                char[] cbuf = new char[256];
                byte[] ubuf = new byte[1024];
                Encoder utf8Enc = Encoding.UTF8.GetEncoder();
                while (!sStopping) {
                    uint readChars = 0;
                    if (!ReadConsoleW(hIn, cbuf, (uint)cbuf.Length, out readChars, IntPtr.Zero) || readChars == 0) {
                        if (sStopping) break;
                        Thread.Sleep(10);
                        continue;
                    }
                    try {
                        int byteCount = utf8Enc.GetBytes(cbuf, 0, (int)readChars, ubuf, 0, false);
                        if (byteCount > 0) {
                            SendFrame(OP_DATA, ubuf, byteCount);
                        }
                    } catch {
                        break;
                    }
                }
            });
            inputThread.IsBackground = true;
            inputThread.Start();

            Thread resizeThread = new Thread(() => {
                int lastC = initCols;
                int lastR = initRows;
                while (!sStopping) {
                    Thread.Sleep(120);
                    if (sStopping) break;
                    int curC, curR;
                    QueryViewport(hOut, out curC, out curR);
                    if (curC != lastC || curR != lastR) {
                        lastC = curC;
                        lastR = curR;
                        byte[] rz = new byte[4];
                        rz[0] = (byte)((curC >> 8) & 0xFF);
                        rz[1] = (byte)(curC & 0xFF);
                        rz[2] = (byte)((curR >> 8) & 0xFF);
                        rz[3] = (byte)(curR & 0xFF);
                        try {
                            SendFrame(OP_RESIZE, rz, 4);
                        } catch {
                            break;
                        }
                    }
                }
            });
            resizeThread.IsBackground = true;
            resizeThread.Start();

            byte[] hdr = new byte[5];
            while (!sStopping) {
                ReadFully(sStream, hdr, 5);
                byte op = hdr[0];
                int len = ((hdr[1] & 0xFF) << 24) | ((hdr[2] & 0xFF) << 16) | ((hdr[3] & 0xFF) << 8) | (hdr[4] & 0xFF);
                if (len < 0 || len > 1048576) {
                    break;
                }
                byte[] payload = len > 0 ? new byte[len] : null;
                if (len > 0) {
                    ReadFully(sStream, payload, len);
                }
                if (op == OP_DATA && len > 0) {
                    uint written = 0;
                    WriteFile(hOut, payload, (uint)len, out written, IntPtr.Zero);
                } else if (op == OP_PING) {
                    SendFrame(OP_PONG, payload, len);
                } else if (op == OP_EXIT && len == 4) {
                    int rawExit = ((payload[0] & 0xFF) << 24) | ((payload[1] & 0xFF) << 16) | ((payload[2] & 0xFF) << 8) | (payload[3] & 0xFF);
                    exitCode = rawExit & 0xFF;
                    sStopping = true;
                    break;
                }
            }
        } catch (EndOfStreamException) {
        } catch (IOException) {
        } finally {
            sStopping = true;
            try {
                if (sClient != null) sClient.Close();
            } catch {
            }
            if (sCtrlHandler != null) {
                SetConsoleCtrlHandler(sCtrlHandler, false);
            }
            if (hasInMode) SetConsoleMode(hIn, origInMode);
            if (hasOutMode) SetConsoleMode(hOut, origOutMode);
            if (origInCp != 0) SetConsoleCP(origInCp);
            if (origOutCp != 0) SetConsoleOutputCP(origOutCp);
        }
        return exitCode;
    }
}
"@

$rc = [RogWinConsoleAttach]::Run($Port, $tokenHex, $Title)
exit $rc
