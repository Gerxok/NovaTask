# NovaTask

A modern, lightweight Windows task manager written in Python (`pywebview` + `psutil`, web UI).

## Features

- **Smooth UI:** animated background, glass cards, animated transitions and live charts
- **Live dashboard:** CPU, memory, disk and network cards with real-time graphs
- **Processes:** CPU, memory, threads, user, grouping by app, sorting, context menu
- **Color coding:** 🔵 Microsoft/Windows · 🟡 apps with a visible window · 🔴 suspicious · ⚪ other
- **Hidden processes:** the *Window* column shows `Visible` / `Hidden` / `None`
- **Smart search:** `chrome`, `cpu>10`, `mem>500`, `pid:123`, `type:suspicious`, `win:hidden`, `path:temp`, `co:microsoft`
- **Actions:** end process, end process tree, suspend/resume, change priority, open file location
- **Details:** path, size, dates, publisher, version, parent, command line, SHA-256 + VirusTotal lookup
- **Performance tab:** up to 15 minutes of history, avg/peak stats, top CPU and memory consumers, insights
- **Startup manager:** list, enable/disable and remove autorun entries (registry and Startup folders)

> "Suspicious" is a heuristic (temp/downloads paths, fake system names, double extensions,
> hidden/encoded command lines). It is **not** an antivirus.

## Run from source

```bash
pip install -r requirements.txt
python main.py
```

Run as administrator to see and manage system processes and machine-wide startup entries.

## Build an .exe

```bash
pyinstaller --noconsole --onefile --name NovaTask --icon icon.ico --add-data "ui;ui" main.py
```

The result is in `dist/NovaTask.exe`. Add `--uac-admin` to always ask for administrator rights.

## Requirements

Windows 10/11 (WebView2 runtime, preinstalled), Python 3.9+.

## License

MIT
