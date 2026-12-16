"""NovaTask - modern Windows task manager. Python backend (psutil) + web UI (pywebview)."""
import ctypes
import hashlib
import os
import re
import struct
import subprocess
import sys
import threading
import time
import webbrowser
import winreg as wr

import psutil
import webview

APP = "NovaTask"
WINDIR = os.environ.get("WINDIR", r"C:\Windows").lower() + "\\"
SYS_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
             "wininit.exe", "explorer.exe", "taskhostw.exe", "dwm.exe", "conhost.exe", "spoolsv.exe",
             "runtimebroker.exe", "fontdrvhost.exe"}
PSEUDO = {"System", "Registry", "Memory Compression", "Secure System", "System Idle Process"}
SUS_DIRS = ("\\temp\\", "\\downloads\\", "\\$recycle.bin\\", "\\users\\public\\")
SUS_CMD = ("-enc ", "-encodedcommand", "-windowstyle hidden", "-w hidden", "frombase64string",
           "downloadstring", "invoke-expression")
IGNORE_TITLES = ("Default IME", "MSCTFIME UI", "GDI+ Window", "CiceroUIWndFrame")
PRIO = {"Low": "IDLE_PRIORITY_CLASS", "Below normal": "BELOW_NORMAL_PRIORITY_CLASS",
        "Normal": "NORMAL_PRIORITY_CLASS", "Above normal": "ABOVE_NORMAL_PRIORITY_CLASS",
        "High": "HIGH_PRIORITY_CLASS"}
URL_OK = ("https://www.virustotal.com/", "https://www.google.com/search")


# ---------------------------------------------------------------- helpers
def fmt_size(b):
    units, i, b = ("B", "KB", "MB", "GB", "TB"), 0, float(b)
    while b >= 1024 and i < 4:
        b /= 1024
        i += 1
    return f"{b:.0f} {units[i]}" if i == 0 else f"{b:.1f} {units[i]}"


def ts(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))


def version_info(path):
    out = {}
    if not path or not os.path.isfile(path):
        return out
    try:
        v = ctypes.windll.version
        size = v.GetFileVersionInfoSizeW(path, None)
        if not size:
            return out
        buf = ctypes.create_string_buffer(size)
        if not v.GetFileVersionInfoW(path, 0, size, buf):
            return out
        lp, ln = ctypes.c_void_p(), ctypes.c_uint()
        if not v.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(lp), ctypes.byref(ln)) or ln.value < 4:
            return out
        lang, cp = struct.unpack("<HH", ctypes.string_at(lp.value, 4))
        for k in ("CompanyName", "FileDescription", "FileVersion", "ProductName"):
            if v.VerQueryValueW(buf, f"\\StringFileInfo\\{lang:04x}{cp:04x}\\{k}",
                                ctypes.byref(lp), ctypes.byref(ln)) and ln.value:
                out[k] = ctypes.wstring_at(lp.value, ln.value).strip("\0 ")
    except Exception:
        pass
    return out


def suspicious(name, exe, cmd, company=""):
    n, e, c = name.lower(), exe.lower(), cmd.lower()
    if n in SYS_NAMES and e and not e.startswith(WINDIR):
        return "System process name running outside the Windows folder"
    if re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|zip|rar)\.(exe|scr|com)$", n):
        return "Double file extension"
    if any(d in e for d in SUS_DIRS) and "microsoft" not in company.lower():
        return "Runs from a temp / downloads / public folder"
    if any(k in c for k in SUS_CMD):
        return "Hidden or encoded command line"
    return ""


def window_states():
    u = ctypes.windll.user32
    u.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    u.IsWindowVisible.argtypes = [ctypes.c_void_p]
    u.GetWindowTextW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]
    vis, hid, pid, buf = set(), set(), ctypes.c_ulong(), ctypes.create_unicode_buffer(256)

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def cb(h, _):
        u.GetWindowThreadProcessId(h, ctypes.byref(pid))
        u.GetWindowTextW(h, buf, 256)
        t = buf.value
        if t and not t.startswith(IGNORE_TITLES):
            (vis if u.IsWindowVisible(h) else hid).add(pid.value)
        return True

    u.EnumWindows(cb, 0)
    return vis, hid - vis


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------- startup entries
RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPR = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
REG_SRC = [("Registry (user)", wr.HKEY_CURRENT_USER, "Run", 0),
           ("Registry (machine)", wr.HKEY_LOCAL_MACHINE, "Run", 0),
           ("Registry (machine, 32-bit)", wr.HKEY_LOCAL_MACHINE, "Run32", wr.KEY_WOW64_32KEY)]
FOLDERS = [("Startup folder (user)", wr.HKEY_CURRENT_USER,
            os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup")),
           ("Startup folder (all users)", wr.HKEY_LOCAL_MACHINE,
            os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup"))]


def startup_entries():
    out = []
    for label, root, ap, flag in REG_SRC:
        try:
            with wr.OpenKey(root, RUN, 0, wr.KEY_READ | flag) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = wr.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    out.append(dict(name=name, cmd=str(val), src=label, kind="reg", root=root, ap=ap, flag=flag))
        except OSError:
            pass
    for label, root, folder in FOLDERS:
        if os.path.isdir(folder):
            for f in os.listdir(folder):
                if f.lower() != "desktop.ini":
                    out.append(dict(name=f, cmd=os.path.join(folder, f), src=label, kind="folder",
                                    root=root, ap="StartupFolder", flag=0))
    return out


def is_enabled(e):
    try:
        with wr.OpenKey(e["root"], APPR + "\\" + e["ap"], 0, wr.KEY_READ) as k:
            v, _ = wr.QueryValueEx(k, e["name"])
            return not (v and v[0] & 1)
    except OSError:
        return True


def set_startup(e, enable):
    with wr.CreateKeyEx(e["root"], APPR + "\\" + e["ap"], 0, wr.KEY_SET_VALUE) as k:
        wr.SetValueEx(k, e["name"], 0, wr.REG_BINARY, (b"\x02" if enable else b"\x03") + b"\x00" * 11)


def remove_startup(e):
    if e["kind"] == "reg":
        with wr.OpenKey(e["root"], RUN, 0, wr.KEY_SET_VALUE | e["flag"]) as k:
            wr.DeleteValue(k, e["name"])
    else:
        os.remove(e["cmd"])
    try:
        with wr.OpenKey(e["root"], APPR + "\\" + e["ap"], 0, wr.KEY_SET_VALUE) as k:
            wr.DeleteValue(k, e["name"])
    except OSError:
        pass


def cmd_exe(cmd):
    cmd = os.path.expandvars(cmd.strip())
    if cmd.startswith('"'):
        return cmd[1:].split('"')[0]
    m = re.match(r"(.+?\.(exe|bat|cmd|com|lnk|scr))", cmd, re.I)
    return m.group(1) if m else cmd.split(" ")[0]


# ---------------------------------------------------------------- API exposed to the web UI
# Names starting with "_" are private (pywebview does not expose them).
class Api:
    def __init__(self):
        self._rows, self._cache, self._vcache, self._services = [], {}, {}, {}
        self._ph, self._ticks, self._entries, self._alive = {}, 0, [], True
        self._ncpu = psutil.cpu_count() or 1
        self._admin = is_admin()
        psutil.cpu_percent()
        self._last = (time.time(), psutil.net_io_counters(), psutil.disk_io_counters())
        threading.Thread(target=self._collect, daemon=True).start()

    # ----- background collection -----
    def _ver(self, exe):
        if exe not in self._vcache:
            self._vcache[exe] = version_info(exe)
        return self._vcache[exe]

    def _static(self, p, i):
        exe = cmd = ""
        try:
            exe = p.exe() or ""
        except psutil.Error:
            pass
        try:
            cmd = " ".join(p.cmdline())
        except psutil.Error:
            pass
        ver = self._ver(exe)
        co, user, name = ver.get("CompanyName", ""), i["username"] or "", i["name"] or ""
        ms = ("microsoft" in co.lower() or exe.lower().startswith(WINDIR)
              or (not exe and (user.upper().startswith("NT AUTHORITY") or name in PSEUDO or i["pid"] in (0, 4))))
        return dict(ct=i["create_time"], exe=exe, cmd=cmd, company=co, desc=ver.get("FileDescription", ""),
                    ms=bool(ms), sus=suspicious(name, exe, cmd, co))

    def _collect(self):
        attrs = ["pid", "name", "cpu_percent", "memory_info", "num_threads", "status", "username", "create_time"]
        tick = 0
        while self._alive:
            try:
                if tick % 7 == 0:
                    try:
                        self._services = {s.pid(): s.name() for s in psutil.win_service_iter() if s.pid()}
                    except Exception:
                        pass
                vis, hid = window_states()
                rows = []
                for p in psutil.process_iter(attrs):
                    i = p.info
                    pid = i["pid"]
                    c = self._cache.get(pid)
                    if not c or c["ct"] != i["create_time"]:
                        c = self._cache[pid] = self._static(p, i)
                    win = "Visible" if pid in vis else "Hidden" if pid in hid else "None"
                    cat = "sus" if c["sus"] else "app" if win == "Visible" else "ms" if c["ms"] else "other"
                    mi = i["memory_info"]
                    rows.append(dict(pid=pid, name=i["name"] or "?", cpu=round((i["cpu_percent"] or 0) / self._ncpu, 1),
                                     mem=mi.rss if mi else 0, thr=i["num_threads"] or 0, st=i["status"] or "",
                                     user=(i["username"] or "").split("\\")[-1], win=win, cat=cat, exe=c["exe"],
                                     cmd=c["cmd"], company=c["company"], desc=c["desc"], reason=c["sus"],
                                     svc=self._services.get(pid, "")))
                live = {r["pid"] for r in rows}
                for k in [k for k in self._cache if k not in live]:
                    del self._cache[k]
                self._track(rows)
                self._rows = rows
            except Exception:
                pass
            tick += 1
            time.sleep(1.2)

    def _track(self, rows):
        self._ticks += 1
        agg = {}
        for r in rows:
            a = agg.setdefault(r["name"].lower(), [r["name"], 0.0, 0])
            a[1] += r["cpu"]
            a[2] += r["mem"]
        for k, (nm, c, m) in agg.items():
            h = self._ph.setdefault(k, dict(name=nm, cpu_sum=0.0, cpu_peak=0.0, mem_peak=0))
            h["cpu_sum"] += c
            h["cpu_peak"] = max(h["cpu_peak"], c)
            h["mem_peak"] = max(h["mem_peak"], m)

    def _each(self, pids, fn):
        errs = []
        for pid in pids:
            try:
                fn(psutil.Process(pid))
            except psutil.NoSuchProcess:
                pass
            except Exception as e:
                errs.append(f"PID {pid}: {e}")
        return dict(ok=not errs, error="\n".join(errs[:4]) + ("\nTry running as administrator." if errs else ""))

    # ----- state polled by the UI -----
    def get_state(self):
        now, net, dio = time.time(), psutil.net_io_counters(), psutil.disk_io_counters()
        t0, n0, d0 = self._last
        dt = max(now - t0, 0.1)
        down, up = (net.bytes_recv - n0.bytes_recv) / dt, (net.bytes_sent - n0.bytes_sent) / dt
        dr = ((dio.read_bytes - d0.read_bytes) + (dio.write_bytes - d0.write_bytes)) / dt if dio else 0
        self._last = (now, net, dio)
        vm, t = psutil.virtual_memory(), max(self._ticks, 1)
        ph = list(self._ph.values())
        top_cpu = [dict(name=h["name"], avg=h["cpu_sum"] / t, peak=h["cpu_peak"])
                   for h in sorted(ph, key=lambda h: h["cpu_sum"], reverse=True)[:6]]
        top_mem = [dict(name=h["name"], peak=h["mem_peak"])
                   for h in sorted(ph, key=lambda h: h["mem_peak"], reverse=True)[:6]]
        return dict(cpu=psutil.cpu_percent(), ram=vm.percent, ram_used=vm.used, ram_total=vm.total,
                    disk=dr, down=down, up=up, cores=self._ncpu, admin=self._admin,
                    rows=self._rows, top_cpu=top_cpu, top_mem=top_mem)

    # ----- process actions -----
    def kill(self, pids):
        return self._each(pids, lambda p: p.kill())

    def kill_tree(self, pids):
        def f(p):
            for c in p.children(recursive=True):
                try:
                    c.kill()
                except psutil.Error:
                    pass
            p.kill()
        return self._each(pids, f)

    def suspend(self, pids):
        return self._each(pids, lambda p: p.resume() if p.status() == psutil.STATUS_STOPPED else p.suspend())

    def priority(self, pids, name):
        cls = getattr(psutil, PRIO.get(name, ""), None)
        if cls is None:
            return dict(ok=False, error="Priority classes are Windows-only.")
        return self._each(pids, lambda p: p.nice(cls))

    def open_location(self, path):
        if path and os.path.exists(path):
            subprocess.Popen(f'explorer /select,"{path}"')
            return dict(ok=True)
        return dict(ok=False, error="File path is not available.")

    def open_url(self, url):
        if url.startswith(URL_OK):
            webbrowser.open(url)
        return dict(ok=True)

    def info(self, pid=None, path=""):
        out = []
        if pid:
            try:
                p = psutil.Process(pid)
                out.append(["Started", ts(p.create_time())])
                par = p.parent()
                out.append(["Parent", f"{par.name()} ({par.pid})" if par else "-"])
                conns = getattr(p, "net_connections", None) or p.connections
                out.append(["Connections", str(len(conns()))])
                out.append(["Command line", " ".join(p.cmdline()) or "n/a"])
            except Exception:
                pass
        out.append(["Path", path or "n/a"])
        if path and os.path.isfile(path):
            st, ver = os.stat(path), version_info(path)
            out += [["Size", fmt_size(st.st_size)], ["Created", ts(st.st_ctime)], ["Modified", ts(st.st_mtime)],
                    ["Company", ver.get("CompanyName", "n/a")], ["Description", ver.get("FileDescription", "n/a")],
                    ["Product", ver.get("ProductName", "n/a")], ["Version", ver.get("FileVersion", "n/a")]]
        return out

    def sha256(self, path):
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for ch in iter(lambda: f.read(1 << 20), b""):
                    h.update(ch)
            return dict(ok=True, hash=h.hexdigest())
        except Exception as e:
            return dict(ok=False, error=str(e))

    # ----- startup -----
    def startup_list(self):
        self._entries, out = startup_entries(), []
        for i, e in enumerate(self._entries):
            exe = cmd_exe(e["cmd"])
            e["exe"] = exe
            co = "" if exe.lower().endswith(".lnk") else self._ver(exe).get("CompanyName", "")
            e["sus"] = suspicious(os.path.basename(exe), exe, e["cmd"], co)
            cat = "sus" if e["sus"] else "ms" if "microsoft" in co.lower() else "other"
            out.append(dict(id=i, name=e["name"], enabled=is_enabled(e), src=e["src"], company=co,
                            cmd=e["cmd"], exe=exe, reason=e["sus"], cat=cat))
        return out

    def startup_toggle(self, i, enable):
        try:
            set_startup(self._entries[i], bool(enable))
            return dict(ok=True)
        except Exception as e:
            return dict(ok=False, error=f"{e}\nSystem-wide entries need administrator rights.")

    def startup_remove(self, i):
        try:
            remove_startup(self._entries[i])
            return dict(ok=True)
        except Exception as e:
            return dict(ok=False, error=f"{e}\nSystem-wide entries need administrator rights.")


def res(*p):
    return os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), *p)


if __name__ == "__main__":
    api = Api()
    webview.create_window(APP, res("ui", "index.html"), js_api=api, width=1280, height=840,
                          min_size=(1040, 700), background_color="#0b0c10")
    webview.start()
