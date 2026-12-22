# terminal-mcp: let an AI use PowerShell and CMD on Windows

An MCP server with five tools:

| Tool | What it does |
|---|---|
| `run_command` | Runs PowerShell or CMD. Slow commands keep running and return a session ID. |
| `read_output` | Gets new output from a running command. |
| `send_input` | Types a line into a command started with `interactive=true`. |
| `stop_command` | Kills a command and its child processes. |
| `list_sessions` | Lists commands. |

## Install

1. Install Python 3.10 or newer: `winget install Python.Python.3.13`, then open a new PowerShell window.
2. Download this repository and set it up (replace `YOUR-NAME`):

```powershell
git clone https://github.com/YOUR-NAME/terminal-mcp.git C:\terminal-mcp
cd C:\terminal-mcp
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Connect it

**Claude desktop app:** Settings > Developer > Edit Config. Add `terminal-mcp` inside `mcpServers`,
keeping any servers already there (such as Roblox Studio):

```json
{
  "mcpServers": {
    "terminal-mcp": {
      "command": "C:\\terminal-mcp\\.venv\\Scripts\\python.exe",
      "args": ["C:\\terminal-mcp\\server.py"]
    }
  }
}
```

Then quit the app completely (also from the system tray) and open it again.

**Claude Code:**

```powershell
claude mcp add terminal-mcp -- C:\terminal-mcp\.venv\Scripts\python.exe C:\terminal-mcp\server.py
```

Try: "Use terminal-mcp to show my PowerShell version and list the files in my home folder."

## Safety

The AI gets the same power as your Windows account.

- Keep tool approval on and read each command before you allow it. This is the real protection.
- Do not run the app as Administrator.
- The blocklist only catches obvious accidents. It is easy to get around.
- Web pages or files the AI reads can contain text that tries to make it run commands.
- Every command is logged to `%USERPROFILE%\.terminal-mcp\commands.log`.

Optional environment variables: `TERMINAL_MCP_POWERSHELL` (path to a specific PowerShell),
`TERMINAL_MCP_LOG` (log file path), `TERMINAL_MCP_ALLOW_DANGEROUS=1` (turns the blocklist off; not recommended).

## Limits

- Each command gets a new shell, so `cd` and variables do not carry over.
- It is not a real terminal: full-screen programs (vim, some installers) will not work.

## Known issues

- A multi-line `cmd` command likely runs only its first line.
- The blocklist misses paths written with forward slashes, such as `C:/`.
- Stopping a command or closing the server may leave background processes running.
- Developed and tested mainly with PowerShell 7 on Linux; Windows coverage is limited.
