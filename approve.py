"""The approval window. Runs as its own process.

Reads {"title", "text", "seconds"} as JSON on stdin. Exit code 10 means Yes;
anything else, including a crash or a closed window, means No.
"""
import json
import sys
import tkinter as tk

YES = 10


def main() -> int:
    request = json.load(sys.stdin)
    root = tk.Tk()
    root.title("terminal-mcp: " + request["title"])
    root.attributes("-topmost", True)
    root.geometry("760x480")
    result = {"code": 1}

    def answer(code):
        result["code"] = code
        root.destroy()

    tk.Label(root, text=request["title"], font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=12, pady=(12, 4))
    buttons = tk.Frame(root)
    buttons.pack(side="bottom", fill="x", padx=12, pady=12)

    frame = tk.Frame(root)
    frame.pack(fill="both", expand=True, padx=12)
    bar = tk.Scrollbar(frame)
    bar.pack(side="right", fill="y")
    box = tk.Text(frame, wrap="char", font=("Consolas", 10), yscrollcommand=bar.set, takefocus=0)
    box.insert("1.0", request["text"])
    box.configure(state="disabled")
    box.pack(fill="both", expand=True)
    bar.configure(command=box.yview)

    # No keyboard shortcut and no focus for Yes, so typing cannot approve anything.
    yes = tk.Button(buttons, text="Yes, allow", width=16, state="disabled", takefocus=0,
                    command=lambda: answer(YES))
    no = tk.Button(buttons, text="No", width=16, default="active", command=lambda: answer(1))
    no.pack(side="right")
    yes.pack(side="right", padx=8)
    lines = request["text"].count("\n") + 1
    tk.Label(buttons, text=f"{lines} lines, {len(request['text'])} characters. Scroll to see all.").pack(side="left")

    root.bind("<Escape>", lambda _: answer(1))
    root.after(1500, lambda: yes.configure(state="normal"))
    root.after(int(request["seconds"] * 1000), lambda: answer(1))
    no.focus_set()
    root.mainloop()
    return result["code"]


if __name__ == "__main__":
    sys.exit(main())
