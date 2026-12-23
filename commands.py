"""One-off commands, their output, and the table of running sessions."""
from __future__ import annotations

import base64
import codecs
import html
import itertools
import re
import subprocess
import threading
import time

from mcp.server.mcpserver.exceptions import ToolError

from config import Settings
from process import WINDOWS, Tree, clean_env, find_powershell, system32

MAX_BUFFER = 200_000
MAX_REPLY = 20_000
MAX_RUNNING = 10
# Colour codes (CSI) and window titles or links (OSC).
ANSI = re.compile(r"\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)?)")


def encoded(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def powershell_args(settings: Settings, script: str) -> list[str]:
    args = [find_powershell(settings), "-NoLogo", "-NoProfile", "-NonInteractive",
            "-OutputFormat", "Text", "-EncodedCommand", encoded(script)]
    if len(args[-1]) > 32_000:
        raise ToolError("Command is too long. Save it as a .ps1 file and run that.")
    return args


def build(settings: Settings, command: str, shell: str):
    if shell == "cmd":
        if not WINDOWS:
            raise ToolError("cmd is only available on Windows.")
        if "\n" in command or "\r" in command:
            raise ToolError("cmd commands must be a single line.")
        if len(command) > 8_000:
            raise ToolError("Command is too long for cmd.")
        cmd = system32("cmd.exe")
        return f'"{cmd}" /d /s /c "chcp 65001>nul & {command}"'
    return powershell_args(settings, (
        "$ProgressPreference = 'SilentlyContinue'\n"
        "try { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) } catch {}\n"
        "$global:LASTEXITCODE = 0\n"
        f"{command}\n"
        "$ok = $?\n"
        "if ($LASTEXITCODE) { exit $LASTEXITCODE }\n"
        "if (-not $ok) { exit 1 }\n"))


def plain_errors(text: str) -> str:
    if "#< CLIXML" not in text:
        return text
    def decode(value):
        value = re.sub(r"_x([0-9A-Fa-f]{4})_", lambda m: chr(int(m[1], 16)), value)
        return html.unescape(value)
    def block(match):
        return "".join(decode(m) for m in re.findall(r'<S S="(?:Error|Warning)">(.*?)</S>', match[0], re.S))
    text = re.sub(r"<Objs\b.*?</Objs>", block, text, flags=re.S)
    return text.replace("#< CLIXML\r\n", "").replace("#< CLIXML\n", "").replace("#< CLIXML", "")


class Session:
    def __init__(self, sid, settings, command, shell, cwd, interactive):
        self.id, self.command, self.started = sid, command, time.monotonic()
        self.buffer, self.dropped = "", 0
        self.lock = threading.Lock()
        self.tree = Tree(build(settings, command, shell), cwd=cwd, env=clean_env(settings),
                         stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        with self.tree.process.stdout as pipe:
            while True:
                chunk = pipe.read1(4096)
                with self.lock:
                    self.buffer += decoder.decode(chunk, final=not chunk)
                    overflow = len(self.buffer) - MAX_BUFFER
                    if overflow > 0:
                        self.buffer, self.dropped = self.buffer[overflow:], self.dropped + overflow
                if not chunk:
                    return

    @property
    def code(self):
        return self.tree.process.poll()

    def wait(self, seconds):
        try:
            self.tree.process.wait(timeout=max(0, min(seconds, 600)))
        except subprocess.TimeoutExpired:
            return
        self.reader.join(timeout=2)  # a background child may keep the pipe open

    def report(self):
        with self.lock:
            text, self.buffer = self.buffer, ""
            dropped, self.dropped = self.dropped, 0
        text = ANSI.sub("", plain_errors(text)).replace("\r\n", "\n")
        if len(text) > MAX_REPLY:
            half = MAX_REPLY // 2
            dropped += len(text) - MAX_REPLY
            text = f"{text[:half]}\n... [middle cut] ...\n{text[-half:]}"
        if self.code is None:
            status = f"running (session_id={self.id}; use read_output or stop_command)"
        else:
            status = f"finished, exit code {self.code}"
            if self.tree.has_processes():
                status += f" (background processes remain; session_id={self.id}, stop_command ends them)"
        note = f"\n[{dropped} characters omitted]" if dropped else ""
        return f"status: {status}{note}\n{text or '(no new output)'}"

    def kill(self):
        self.tree.kill()
        self.reader.join(timeout=2)

    def dispose(self):
        if self.tree.process.stdin:
            try:
                self.tree.process.stdin.close()
            except OSError:
                pass
        self.tree.close()


class Sessions:
    def __init__(self, settings: Settings):
        self.s = settings
        self.table: dict[int, Session] = {}
        self.ids = itertools.count(1)
        self.lock = threading.Lock()

    def start(self, command, shell, cwd, interactive) -> Session:
        with self.lock:  # check and add together, so the limit holds
            done = [s for s in self.table.values() if s.code is not None and not s.tree.has_processes()]
            for old in done[:-20]:
                old.dispose()
                del self.table[old.id]
            if sum(s.code is None for s in self.table.values()) >= MAX_RUNNING:
                raise ToolError("Too many commands are running. Stop one first.")
            session = Session(next(self.ids), self.s, command, shell, cwd, interactive)
            self.table[session.id] = session
        return session

    def get(self, session_id) -> Session:
        session = self.table.get(session_id)
        if not session:
            raise ToolError(f"No session {session_id}. Use list_sessions.")
        return session

    def close(self):
        with self.lock:
            for session in self.table.values():
                try:
                    session.kill()
                    session.dispose()
                except Exception:  # one failure must not stop the other cleanups
                    pass
            self.table.clear()


