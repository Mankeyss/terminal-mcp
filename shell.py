"""One persistent PowerShell: started on first use, closed when idle."""
from __future__ import annotations

import base64
import collections
import queue
import subprocess
import threading
import time
import uuid

from commands import ANSI, powershell_args
from config import Settings
from process import Tree, clean_env

# The loop sleeps on ReadLine between commands, so an idle shell uses no CPU.
# Each request carries its own one-time end marker.
HOST = r"""
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) } catch {}
$__out = New-Object IO.StreamWriter([Console]::OpenStandardOutput(), (New-Object Text.UTF8Encoding $false))
$__out.AutoFlush = $true
while ($null -ne ($__line = [Console]::In.ReadLine())) {
    $__marker, $__data = $__line.Split(' ')
    $__ok = $null; $__errors = $Error.Count; $global:LASTEXITCODE = 0
    try {
        $__src = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($__data))
        . ([ScriptBlock]::Create($__src + "`n`$__ok = `$?")) *>&1 |
            Microsoft.PowerShell.Utility\Out-String -Stream -Width 200 | ForEach-Object { $__out.WriteLine($_) }
    } catch { $__ok = $false; $__out.WriteLine(($_ | Microsoft.PowerShell.Utility\Out-String)) }
    # 'return' skips the line that sets $__ok, so fall back to whether errors were added.
    if ($null -eq $__ok) { $__ok = $Error.Count -eq $__errors }
    $__code = if ($LASTEXITCODE) { $LASTEXITCODE } elseif ($__ok) { 0 } else { 1 }
    $__out.WriteLine("")
    $__out.WriteLine("$__marker $__code")
}
"""


class Shell:
    def __init__(self, settings: Settings):
        self.s = settings
        self.lock = threading.Lock()
        self.tree = None
        self.timer = None
        self.generation = 0

    def _start(self):
        args = powershell_args(self.s, HOST)
        args[1:1] = ["-InputFormat", "None"]
        self.tree = Tree(args, cwd=str(self.s.home), env=clean_env(self.s),
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.lines = queue.Queue(maxsize=1000)  # bounded, so memory cannot pile up
        self.dead = threading.Event()
        self.reader = threading.Thread(target=self._read, daemon=True,
                                       args=(self.tree.process.stdout, self.lines, self.dead))
        self.reader.start()

    @staticmethod
    def _read(pipe, lines, dead):
        with pipe:
            while True:
                chunk = pipe.readline(8192)
                while not dead.is_set():
                    try:
                        lines.put(chunk, timeout=0.2)
                        break
                    except queue.Full:
                        pass
                if not chunk:
                    return

    def _stop(self):
        """Ends the shell and everything it started. Caller holds the lock."""
        if self.timer:
            self.timer.cancel()
            self.timer = None
        tree, self.tree = self.tree, None
        if tree is None:
            return False
        self.dead.set()
        tree.kill()
        try:
            tree.process.stdin.close()
        except OSError:
            pass
        self.reader.join(timeout=2)
        tree.close()
        return True

    def close(self):
        with self.lock:
            return self._stop()

    def _expire(self, generation):
        if self.lock.acquire(blocking=False):
            try:
                if generation == self.generation:
                    self._stop()
            finally:
                self.lock.release()

    def run(self, command: str, seconds: float) -> str:
        with self.lock:
            self.generation += 1
            if self.timer:
                self.timer.cancel()
            note = ""
            if self.tree is None or self.tree.process.poll() is not None:
                if self.tree is not None:
                    note = f"[the previous shell ended by itself, code {self.tree.process.poll()}]\n"
                self._stop()
                self._start()
                note += "[new shell]\n"
            while not self.lines.empty():  # drop late output from earlier commands
                self.lines.get_nowait()
            marker = "__done_" + uuid.uuid4().hex
            output, size, status = collections.deque(), 0, None
            try:
                data = base64.b64encode(command.encode("utf-8"))
                self.tree.process.stdin.write(marker.encode() + b" " + data + b"\n")
                self.tree.process.stdin.flush()
                deadline = time.monotonic() + seconds
                while status is None:
                    remaining = deadline - time.monotonic()
                    try:
                        if remaining <= 0:
                            raise queue.Empty
                        chunk = self.lines.get(timeout=remaining)
                    except queue.Empty:
                        self._stop()
                        status = "timed out; the shell was closed. Use run_command for long jobs"
                        break
                    text = chunk.decode("utf-8", "replace").replace("\r\n", "\n")
                    words = text.split()
                    if not chunk:
                        try:
                            code = self.tree.process.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            code = "unknown"
                        self._stop()
                        status = f"the shell exited (code {code}); its variables are gone"
                    elif len(words) == 2 and words[0] == marker:
                        status = "exit code " + words[1]
                    else:
                        output.append(ANSI.sub("", text))
                        size += len(output[-1])
                        while size > 20_000:
                            size -= len(output.popleft())
                            note = "[older output omitted]\n"
            except OSError:
                self._stop()
                status = "the shell stopped unexpectedly"
            if self.tree is not None:
                self.timer = threading.Timer(self.s.shell_idle, self._expire, args=(self.generation,))
                self.timer.daemon = True
                self.timer.start()
            return f"status: {status}\n{note}{''.join(output).rstrip() or '(no output)'}"
