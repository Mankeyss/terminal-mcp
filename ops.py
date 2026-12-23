"""Everyday file and system tasks, so that PowerShell is rarely needed."""
from __future__ import annotations

import csv
import ctypes
import fnmatch
import io
import os
import platform
import shutil
import subprocess
import time
import uuid
from pathlib import Path

from mcp.server.mcpserver.exceptions import ToolError

from config import inside, real
from policy import Policy
from process import WINDOWS, clean_env, system32

MAX_COPY_BYTES = 2_000_000_000
MAX_ITEMS = 20_000


def is_link(path) -> bool:
    """Symbolic link or Windows junction."""
    if os.path.islink(path):
        return True
    try:
        return bool(getattr(os.lstat(path), "st_file_attributes", 0) & 0x400)  # reparse point
    except OSError:
        return False


def size_text(size: float) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024


def recycle(path: str, state: Path) -> str:
    """Moves to the Recycle Bin. Windows warns first if it could only delete for good."""
    if not WINDOWS:
        bin_folder = state / "trash"
        bin_folder.mkdir(parents=True, exist_ok=True)
        shutil.move(path, bin_folder / f"{uuid.uuid4().hex[:8]}-{os.path.basename(path)}")
        return "the trash folder"
    from ctypes import wintypes as w

    class Operation(ctypes.Structure):
        _fields_ = [("hwnd", w.HWND), ("func", w.UINT), ("source", w.LPCWSTR), ("target", w.LPCWSTR),
                    ("flags", w.WORD), ("aborted", w.BOOL), ("mappings", ctypes.c_void_p), ("title", w.LPCWSTR)]

    buffer = ctypes.create_unicode_buffer(path + "\0")  # the list must end with two NULs
    # delete; allow undo, no extra confirmation, warn before any permanent deletion
    operation = Operation(None, 3, ctypes.cast(buffer, w.LPCWSTR), None, 0x40 | 0x10 | 0x4000, False, None, None)
    code = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(operation))
    if code or operation.aborted or os.path.lexists(path):
        raise ToolError(f"Windows did not move it to the Recycle Bin (code {code}).")
    return "the Recycle Bin"


class Ops:
    def __init__(self, policy: Policy):
        self.p = policy

    # ----- checks -----
    def _existing(self, path: str, change: bool) -> str:
        """An existing file or folder. Changing it must not touch links or protected places."""
        given = os.path.abspath(os.path.expanduser(path))
        if change and is_link(given):
            raise ToolError("That is a link or junction. Changing it is left to the user.")
        target = self.p.resolve(path, write=change)
        if not os.path.exists(target):
            raise ToolError("It does not exist.")
        if change:
            self._not_vital(target)
        return target

    def _not_vital(self, target: str) -> None:
        s = self.p.s
        if os.path.dirname(target) == target or real(target) == real(s.home) or real(target) in s.allowed:
            raise ToolError("Drives, your user folder and allowed root folders cannot be changed.")
        if any(inside(place, target) for place in s.secret_places() + s.frozen_places()):
            raise ToolError("That folder contains protected files.")

    def _new(self, path: str) -> str:
        target = self.p.resolve(path, write=True)
        if os.path.lexists(target):
            raise ToolError("The destination already exists. Nothing is overwritten.")
        return target

    def _contents(self, target: str) -> tuple[int, int, list[str]]:
        """(number of items, bytes, first names). Refuses links, which could lead elsewhere."""
        if os.path.isfile(target):
            return 1, os.path.getsize(target), []
        count, size, names = 0, 0, []
        for folder, subfolders, files in os.walk(target, onerror=self._unreadable):
            for name in subfolders + files:
                full = os.path.join(folder, name)
                if is_link(full):
                    raise ToolError(f"The folder contains a link or junction: {full}")
                count += 1
                if count > MAX_ITEMS:
                    raise ToolError(f"More than {MAX_ITEMS} items. Do this one yourself or in smaller parts.")
                if name in files:
                    size += os.path.getsize(full)
                if len(names) < 30:
                    names.append(os.path.relpath(full, target))
        return count, size, names

    @staticmethod
    def _unreadable(error):
        raise ToolError(f"Cannot read part of the folder: {error.filename}")

    def _describe(self, target: str) -> str:
        if os.path.isfile(target):
            return f"{target}\nfile, {size_text(os.path.getsize(target))}"
        count, size, names = self._contents(target)
        more = "\n  ..." if count > len(names) else ""
        return f"{target}\nfolder with {count} items, {size_text(size)}" + "".join(f"\n  {n}" for n in names) + more

    # ----- changes -----
    def create_folder(self, path):
        target = self.p.resolve(path, write=True)
        if os.path.isdir(target):
            return f"Already exists: {target}"
        parent = os.path.dirname(target)
        while not os.path.isdir(parent) and os.path.dirname(parent) != parent:
            parent = os.path.dirname(parent)
        self.p.trust(parent)
        self.p.log(f"CREATE FOLDER {target!r}")
        try:
            os.makedirs(target, exist_ok=True)
        except OSError as error:
            raise ToolError(f"Could not create the folder: {error.strerror}")
        return f"Created {target}"

    def transfer(self, source, destination, move: bool):
        word = "Move" if move else "Copy"
        origin = self._existing(source, change=move)
        if not move and os.path.isdir(origin):
            if any(inside(place, origin) for place in self.p.s.secret_places()):
                raise ToolError("That folder contains protected files.")
        target = self._new(destination)
        if inside(target, origin):
            raise ToolError("The destination is inside the source.")
        self.p.trust(os.path.dirname(origin))
        summary = self._describe(origin)
        if not move and self._contents(origin)[1] > MAX_COPY_BYTES:
            raise ToolError("Too large to copy this way.")
        if not self.p.s.auto_edit:
            self.p.confirm(f"{word} this?", f"{summary}\n\nTO:\n{target}")
        if self._existing(source, change=move) != origin or self._new(destination) != target:
            raise ToolError("Something changed while waiting. Nothing was done.")
        self._contents(origin)  # no link may have appeared meanwhile
        self.p.log(f"{word.upper()} {origin!r} -> {target!r}")
        try:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if move:
                shutil.move(origin, target)
            elif os.path.isdir(origin):
                shutil.copytree(origin, target)
            else:
                shutil.copy2(origin, target)
        except (OSError, shutil.Error) as error:
            raise ToolError(f"{word} failed: {error}")
        return f"{'Moved' if move else 'Copied'} to {target}"

    def delete(self, path):
        target = self._existing(path, change=True)
        summary = self._describe(target)
        self.p.confirm("Delete this? It goes to the Recycle Bin.", summary)  # always asks
        if self._existing(path, change=True) != target:
            raise ToolError("Something changed while waiting. Nothing was deleted.")
        self._contents(target)
        self.p.log(f"DELETE {target!r}")
        try:
            where = recycle(target, self.p.s.state)
        except OSError as error:
            raise ToolError(f"Could not delete: {error.strerror}")
        return f"Moved {target} to {where}."

    # ----- looking -----
    def info(self, path):
        target = self._existing(path, change=False)
        self.p.trust(os.path.dirname(target))
        stats = os.stat(target)
        when = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
        self.p.log(f"INFO {target!r}")
        kind = "folder" if os.path.isdir(target) else f"file, {size_text(stats.st_size)}"
        return f"{target}\n{kind}\nchanged {when(stats.st_mtime)}, created {when(stats.st_ctime)}"

    def _walk(self, root, deadline):
        """Yields (folder, file names), skipping links and protected places."""
        for folder, subfolders, names in os.walk(root):
            if time.monotonic() > deadline:
                return
            subfolders[:] = [d for d in subfolders if not is_link(os.path.join(folder, d))
                             and not self.p.is_secret(os.path.join(folder, d))]
            yield folder, [n for n in names if not is_link(os.path.join(folder, n))
                           and not self.p.is_secret(os.path.join(folder, n))]

    def _folder(self, path):
        root = self._existing(path, change=False)
        if not os.path.isdir(root):
            raise ToolError("Not a folder.")
        self.p.trust(root)
        return root

    def find(self, path, name_pattern, max_results=100):
        root = self._folder(path)
        self.p.log(f"FIND {root!r}")
        limit, found, deadline = max(1, min(max_results, 500)), [], time.monotonic() + 30
        for folder, names in self._walk(root, deadline):
            for name in names + [os.path.basename(folder) + os.sep]:
                if fnmatch.fnmatch(name.rstrip(os.sep).lower(), name_pattern.lower()):
                    found.append(folder + os.sep if name.endswith(os.sep) else os.path.join(folder, name))
                    if len(found) >= limit:
                        return "\n".join(found + ["[result limit reached]"])
        if time.monotonic() > deadline:
            found.append("[stopped after 30 seconds; the list is incomplete]")
        return "\n".join(found) or "No matches."

    def sizes(self, path):
        root = self._folder(path)
        self.p.log(f"SIZES {root!r}")
        totals, deadline = {}, time.monotonic() + 45
        for folder, names in self._walk(root, deadline):
            relative = os.path.relpath(folder, root)
            for name in names:
                top = name if relative == "." else relative.split(os.sep)[0] + os.sep
                try:
                    totals[top] = totals.get(top, 0) + os.path.getsize(os.path.join(folder, name))
                except OSError:
                    pass
        rows = [f"{size_text(v):>10}  {k}" for k, v in sorted(totals.items(), key=lambda i: -i[1])[:25]]
        note = "\n[stopped after 45 seconds; sizes are too low]" if time.monotonic() > deadline else ""
        return f"{root}: {size_text(sum(totals.values()))}\n" + "\n".join(rows) + note

    # ----- system -----
    def system_info(self):
        lines = [f"{platform.system()} {platform.release()} ({platform.version()})", f"CPU threads: {os.cpu_count()}"]
        if WINDOWS:
            class Memory(ctypes.Structure):
                _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32)] + [
                    (n, ctypes.c_uint64) for n in ("total", "free", "pt", "pf", "vt", "vf", "ve")]
            memory = Memory(length=ctypes.sizeof(Memory))
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
                lines.append(f"Memory: {size_text(memory.free)} free of {size_text(memory.total)}")
            drives = [f"{c}:\\" for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" if os.path.exists(f"{c}:\\")]
        else:
            drives = ["/"]
        for drive in drives:
            try:
                use = shutil.disk_usage(drive)
                lines.append(f"{drive}  {size_text(use.free)} free of {size_text(use.total)}")
            except OSError:
                lines.append(f"{drive}  not ready")
        self.p.log("SYSTEM INFO")
        return "\n".join(lines)

    def _tool(self, *args) -> str:
        done = subprocess.run(args, capture_output=True, stdin=subprocess.DEVNULL, timeout=30,
                              env=clean_env(self.p.s), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        text = done.stdout.decode("oem" if WINDOWS else "utf-8", "replace")
        if done.returncode:
            raise ToolError(done.stderr.decode("oem" if WINDOWS else "utf-8", "replace").strip() or "It failed.")
        return text

    def _processes(self) -> list[tuple[str, int, int]]:
        """(name, pid, memory in bytes)"""
        rows = []
        if WINDOWS:
            for row in csv.reader(io.StringIO(self._tool(system32("tasklist.exe"), "/FO", "CSV", "/NH"))):
                if len(row) >= 5 and row[1].isdigit():
                    rows.append((row[0], int(row[1]), int("".join(filter(str.isdigit, row[4])) or 0) * 1024))
        else:
            for line in self._tool("/bin/ps", "-eo", "pid=,rss=,comm=").splitlines():
                pid, rss, name = line.split(None, 2)
                rows.append((name, int(pid), int(rss) * 1024))
        return rows

    def list_processes(self, name_filter="", limit=25):
        rows = [r for r in self._processes() if name_filter.lower() in r[0].lower()]
        self.p.log("LIST PROCESSES")
        rows.sort(key=lambda r: -r[2])
        return "\n".join(f"{pid:>7}  {size_text(mem):>10}  {name}" for name, pid, mem in rows[:max(1, min(limit, 100))]) \
            or "No matching processes."

    def stop_process(self, pid):
        if pid <= 4 or pid in (os.getpid(), os.getppid()):
            raise ToolError("That process cannot be stopped from here.")
        match = [r for r in self._processes() if r[1] == pid]
        if not match:
            raise ToolError("No process with that ID.")
        name = match[0][0]
        self.p.confirm("Stop this program? Unsaved work is lost.", f"{name} (process ID {pid})")
        if not any(r[0] == name and r[1] == pid for r in self._processes()):
            raise ToolError("That process is already gone.")
        self.p.log(f"STOP PROCESS {pid} {name!r}")
        if WINDOWS:
            self._tool(system32("taskkill.exe"), "/PID", str(pid), "/F")
        else:
            os.kill(pid, 9)
        return f"Stopped {name} ({pid})."

    def open_path(self, path):
        target = self._existing(path, change=False)
        self.p.confirm("Open this? Programs and scripts will run.", target)
        if self._existing(path, change=False) != target:
            raise ToolError("Something changed while waiting.")
        self.p.log(f"OPEN {target!r}")
        if not WINDOWS:
            raise ToolError("Opening is only available on Windows.")
        try:
            os.startfile(target)
        except OSError as error:
            raise ToolError(f"Could not open it: {error.strerror}")
        return f"Opened {target}"
