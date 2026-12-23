"""Starting programs: fixed binary locations, a clean environment, whole-tree cleanup."""
from __future__ import annotations

import ctypes
import os
import signal
import subprocess
from pathlib import Path

from mcp.server.mcpserver.exceptions import ToolError

from config import Settings

WINDOWS = os.name == "nt"

# Only these variables reach commands. Secrets cannot leak through names we did not guess.
KEEP = {"ALLUSERSPROFILE", "APPDATA", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432",
        "COMPUTERNAME", "COMSPEC", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "NUMBER_OF_PROCESSORS", "OS",
        "PATH", "PATHEXT", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "PROGRAMDATA", "PROGRAMFILES",
        "PROGRAMFILES(X86)", "PROGRAMW6432", "PSMODULEPATH", "PUBLIC", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP",
        "TMP", "USERDOMAIN", "USERNAME", "USERPROFILE", "WINDIR",
        "HOME", "LANG", "SHELL", "TERM", "USER", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT"}


def clean_env(settings: Settings) -> dict[str, str]:
    keep = KEEP | settings.pass_env
    return {name: value for name, value in os.environ.items() if name.upper() in keep}


def system32(*parts: str) -> str:
    root = os.environ.get("SystemRoot")
    if not root or not os.path.isabs(root):
        raise ToolError("SystemRoot is not set.")
    return os.path.join(root, "System32", *parts)


def find_powershell(settings: Settings) -> str:
    if settings.powershell:
        candidates = [settings.powershell]
    elif WINDOWS:  # fixed install locations; PATH is never searched
        candidates = [os.path.join(os.environ.get(v, ""), "PowerShell", "7", "pwsh.exe")
                      for v in ("ProgramW6432", "ProgramFiles")]
        candidates.append(system32("WindowsPowerShell", "v1.0", "powershell.exe"))
    else:
        candidates = ["/usr/bin/pwsh", "/usr/local/bin/pwsh"]
    for candidate in candidates:
        if os.path.isabs(candidate) and os.path.isfile(candidate):
            return candidate
    raise ToolError("PowerShell was not found. Set TERMINAL_MCP_POWERSHELL to its full path.")


class Tree:
    """A process plus everything it starts. Windows: Job Object. Elsewhere: process group."""

    def __init__(self, args, **options):
        self.job = None
        if not WINDOWS:
            self.process = subprocess.Popen(args, start_new_session=True, **options)
            return

        from ctypes import wintypes as w
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        ntdll = ctypes.WinDLL("ntdll")

        def declare(function, result, *arguments):
            function.restype, function.argtypes = result, list(arguments)

        declare(kernel.CreateJobObjectW, w.HANDLE, ctypes.c_void_p, w.LPCWSTR)
        declare(kernel.SetInformationJobObject, w.BOOL, w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD)
        declare(kernel.AssignProcessToJobObject, w.BOOL, w.HANDLE, w.HANDLE)
        declare(kernel.QueryInformationJobObject, w.BOOL, w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.c_void_p)
        declare(kernel.TerminateJobObject, w.BOOL, w.HANDLE, w.UINT)
        declare(kernel.CloseHandle, w.BOOL, w.HANDLE)
        declare(ntdll.NtResumeProcess, ctypes.c_long, w.HANDLE)
        self.kernel = kernel

        class Basic(ctypes.Structure):
            _fields_ = [("a", ctypes.c_int64), ("b", ctypes.c_int64), ("flags", w.DWORD),
                        ("c", ctypes.c_size_t), ("d", ctypes.c_size_t), ("e", w.DWORD),
                        ("f", ctypes.c_size_t), ("g", w.DWORD), ("h", w.DWORD)]

        class Extended(ctypes.Structure):
            _fields_ = [("basic", Basic), ("io", ctypes.c_uint64 * 6), ("memory", ctypes.c_size_t * 4)]

        job = kernel.CreateJobObjectW(None, None)
        if not job:
            raise ToolError("Could not create a job object.")
        limits = Extended()
        limits.basic.flags = 0x2000  # kill everything if the last handle closes, even on a crash
        process = None
        try:
            if not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
                raise ToolError("Could not set up the job object.")
            flags = 0x4 | subprocess.CREATE_NO_WINDOW  # 0x4: start suspended, so nothing escapes the job
            process = subprocess.Popen(args, creationflags=flags, **options)
            handle = int(process._handle)
            if not kernel.AssignProcessToJobObject(job, handle) or ntdll.NtResumeProcess(handle) != 0:
                raise ToolError("Could not contain the new process.")
        except BaseException:
            if process:
                process.kill()
            kernel.CloseHandle(job)
            raise
        self.process, self.job = process, job

    def has_processes(self) -> bool:
        if not WINDOWS:
            try:
                os.killpg(self.process.pid, 0)
                return True
            except OSError:
                return False
        if not self.job:
            return False
        info = (ctypes.c_uint32 * 12)()  # JOBOBJECT_BASIC_ACCOUNTING_INFORMATION; [10] is ActiveProcesses
        ok = self.kernel.QueryInformationJobObject(self.job, 1, ctypes.byref(info), ctypes.sizeof(info), None)
        return bool(ok and info[10])

    def kill(self) -> None:
        if WINDOWS:
            if self.job:
                self.kernel.TerminateJobObject(self.job, 1)
        else:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except OSError:
                pass
        self.process.kill()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass

    def close(self) -> None:
        """Releases the job handle. Anything still running in it is ended."""
        if WINDOWS:
            if self.job:
                self.kernel.CloseHandle(self.job)
                self.job = None
        elif self.has_processes():
            self.kill()
