"""Wi-Fi Scanner. Use only on your own network, or one you have permission to scan.
Install:  py -m pip install scapy pystray pillow      (Windows also needs Npcap)
Run:      py wifi_scanner12.py
"""
import csv
import ipaddress
import json
import os
import socket
import sys
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from tkinter import filedialog, messagebox, simpledialog, ttk

from scapy.all import ARP, Ether, conf, get_if_hwaddr, srp

try:                                    # optional: tray icon + notifications
    import pystray
    from PIL import Image, ImageDraw
except Exception:
    pystray = None

PORTS = {22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS",
         443: "HTTPS", 445: "File sharing", 3389: "Remote desktop", 8080: "Web"}

BG, PANEL, LINE = "#0f1b2d", "#172640", "#263a5c"
TEXT, MUTED, ACCENT, OK = "#e8eef7", "#8fa3c0", "#4da3ff", "#3ddc97"
WARN = "#ffb454"
BAD = "#ff6b6b"
INTERVALS = {"30 seconds": 30, "1 minute": 60, "5 minutes": 300, "15 minutes": 900}
RISKY = ("23 Telnet", "3389 Remote desktop")
APP = Path(sys.executable if getattr(sys, "frozen", False) else __file__)
if sys.platform == "linux":
    # Keep user data in the invoking user's home, even when launched with sudo.
    import pwd
    sudo_user = os.environ.get("SUDO_USER")
    data_home = Path(pwd.getpwnam(sudo_user).pw_dir) if sudo_user else Path.home()
    data_dir = data_home / ".local" / "share" / "wifi-scanner"
    data_dir.mkdir(parents=True, exist_ok=True)
    DATA = data_dir / "devices.json"
else:
    DATA = APP.with_name("devices.json")


def vendor(mac):
    if int(mac[:2], 16) & 2:            # randomized MAC (common on phones)
        return "Private address"
    try:
        found = conf.manufdb._get_manuf(mac)
    except Exception:
        return "Unknown"
    return "Unknown" if found.lower() == mac.lower() else found


def latency():
    """Time to open a connection to the internet, in ms (None = offline)."""
    start = time.perf_counter()
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=2).close()
    except OSError:
        return None
    return round((time.perf_counter() - start) * 1000)


def load():
    data = {"names": {}, "known": [], "history": [],
            "trusted": [], "hourly": {}, "interval": 60, "alerts": True}
    try:
        data.update(json.loads(DATA.read_text(encoding="utf-8")))
    except FileNotFoundError:
        pass
    except (OSError, ValueError):       # keep the damaged file
        DATA.replace(DATA.with_suffix(".bak"))
    return data


def local_network():
    iface, my_ip, gateway = conf.route.route("8.8.8.8")
    network = ipaddress.ip_network(f"{my_ip}/24", strict=False)
    return iface, str(network), my_ip, gateway


def details(item):
    mac, ip, my_ip, gateway = *item[:2], *item[2:]
    try:
        name = socket.gethostbyaddr(ip)[0]
    except OSError:
        name = "Unknown"
    found = []
    for port, label in PORTS.items():
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex((ip, port)) == 0:
                found.append(f"{port} {label}")
    kind = "This PC" if ip == my_ip else "Router" if ip == gateway else "Device"
    return mac, (kind, name, ip, mac, ", ".join(found) or "None found")


def scan():
    iface, network, my_ip, gateway = local_network()
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
    answers, _ = srp(packet, iface=iface, timeout=3, verbose=0)
    devices = {r.hwsrc: r.psrc for _, r in answers}
    devices[get_if_hwaddr(iface)] = my_ip
    items = [(mac, ip, my_ip, gateway) for mac, ip in devices.items()]
    with ThreadPoolExecutor(max_workers=32) as pool:
        return dict(pool.map(details, items))


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Wi-Fi Scanner")
        self.k = self.winfo_fpixels("1i") / 96          # screen scaling
        self.geometry(f"{self.px(1100)}x{self.px(600)}")
        self.minsize(self.px(860), self.px(460))
        self.configure(bg=BG)
        self.seen, self.online, self.busy = {}, set(), False
        self.data, self.missed = load(), {}
        self.style_widgets()

        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", padx=24, pady=(20, 14))
        tk.Label(header, text="Wi-Fi Scanner", bg=BG, fg=TEXT,
                 font=("Segoe UI Semibold", 20)).pack(side="left")
        self.button = ttk.Button(header, text="Scan now", style="Main.TButton",
                                 command=self.start_scan)
        self.button.pack(side="right")
        ttk.Button(header, text="Router settings",
                   command=self.router).pack(side="right", padx=10)
        cards = tk.Frame(self, bg=BG)
        cards.pack(fill="x", padx=24)
        self.now = self.card(cards, "Connected now", OK)
        self.total = self.card(cards, "Seen since start", ACCENT)
        self.last = self.card(cards, "Last scan", TEXT)
        self.net = self.card(cards, "Internet latency", OK)

        search_row = tk.Frame(self, bg=BG)
        search_row.pack(fill="x", padx=24, pady=(16, 8))
        tk.Label(search_row, text="Search", bg=BG, fg=MUTED,
                 font=("Segoe UI", 10)).pack(side="left", padx=(0, 8))
        self.query = tk.StringVar()
        self.query.trace_add("write", lambda *_: self.show())
        tk.Entry(search_row, textvariable=self.query, bg=PANEL, fg=TEXT,
                 insertbackground=TEXT, relief="flat", width=32,
                 font=("Segoe UI", 11)).pack(side="left", ipady=5)

        for text, action in (("Settings", self.settings), ("History graph", self.graph),
                             ("Export CSV", self.export), ("Rename", self.rename),
                             ("Trust / Untrust", self.trust)):
            ttk.Button(search_row, text=text, command=action).pack(side="right", padx=(8, 0))

        self.status = tk.Label(self, bg=BG, fg=MUTED, anchor="w",
                               font=("Segoe UI", 10))
        self.status.pack(side="bottom", fill="x", padx=24, pady=10)

        box = tk.Frame(self, bg=PANEL)
        box.pack(fill="both", expand=True, padx=24)
        cols = ("Type", "Name", "IP address", "MAC address", "Vendor", "Open ports", "Status")
        self.table = ttk.Treeview(box, columns=cols, show="headings")
        for col, width in zip(cols, (70, 150, 110, 140, 130, 250, 70)):
            self.table.heading(col, text=col, anchor="w")
            self.table.column(col, width=self.px(width))
        self.table.tag_configure("off", foreground=MUTED)
        self.table.tag_configure("risk", foreground=WARN)
        self.table.tag_configure("unknown", foreground=BAD)
        self.table.bind("<Double-1>", lambda e: self.rename())
        bar = ttk.Scrollbar(box, orient="vertical", command=self.table.yview)
        self.table.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.table.pack(side="left", fill="both", expand=True)
        self.timer, self.tray, self.wanted = None, None, None
        self.start_tray()
        self.start_scan()

    def start_tray(self):
        if sys.platform != "win32" or not pystray:
            return
        image = Image.new("RGB", (64, 64), BG)
        draw = ImageDraw.Draw(image)
        for r in (26, 16, 6):
            draw.arc((32 - r, 44 - r, 32 + r, 44 + r), 225, 315, fill=ACCENT, width=5)
        def ask(what):                  # tray thread only leaves a request
            return lambda *_: setattr(self, "wanted", what)
        menu = pystray.Menu(pystray.MenuItem("Open", ask("open"), default=True),
                            pystray.MenuItem("Quit", ask("quit")))
        self.tray = pystray.Icon("wifi_scanner", image, "Wi-Fi Scanner", menu)
        self.tray.run_detached()
        self.protocol("WM_DELETE_WINDOW", self.withdraw)
        self.poll_tray()

    def poll_tray(self):
        what, self.wanted = self.wanted, None
        if what == "quit":
            self.tray.stop()
            self.destroy()
            return
        if what == "open":
            self.deiconify()
            self.lift()
        self.after(300, self.poll_tray)

    def px(self, n):
        return int(n * self.k)

    def style_widgets(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure("TButton", background=PANEL, foreground=TEXT, borderwidth=0,
                    focuscolor=ACCENT, padding=(16, 8), font=("Segoe UI", 10))
        s.map("TButton", background=[("active", LINE)])
        s.configure("Main.TButton", background=ACCENT, foreground=BG)
        s.map("Main.TButton", background=[("disabled", LINE), ("active", "#7bbcff")])
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                    foreground=TEXT, borderwidth=0, rowheight=self.px(30),
                    font=("Segoe UI", 10))
        s.configure("Treeview.Heading", background=LINE, foreground=TEXT,
                    relief="flat", padding=8, font=("Segoe UI Semibold", 10))
        s.map("Treeview.Heading", background=[("active", LINE)])
        s.map("Treeview", background=[("selected", ACCENT)],
              foreground=[("selected", BG)])

    def card(self, parent, title, color):
        frame = tk.Frame(parent, bg=PANEL, padx=18, pady=12)
        frame.pack(side="left", fill="x", expand=True, padx=(0, 10))
        value = tk.Label(frame, text="-", bg=PANEL, fg=color,
                         font=("Segoe UI Semibold", 22))
        value.pack(anchor="w")
        tk.Label(frame, text=title, bg=PANEL, fg=MUTED,
                 font=("Segoe UI", 10)).pack(anchor="w")
        return value

    def schedule(self):
        if self.timer:
            self.after_cancel(self.timer)
        self.timer = self.after(self.data["interval"] * 1000, self.start_scan)

    def start_scan(self):
        if self.busy:
            return
        self.busy, self.result = True, None
        self.button.config(text="Scanning...")
        self.button.state(["disabled"])
        self.status.config(text="Scanning your network...")
        threading.Thread(target=self.worker, daemon=True).start()
        self.after(200, self.check)

    def worker(self):
        try:
            self.ping = latency()
            self.result = (scan(), None)
        except Exception as e:
            self.result = (None, e)

    def check(self):
        if self.result is None:
            self.after(200, self.check)
            return
        rows, error = self.result
        self.busy = False
        self.button.config(text="Scan now")
        self.button.state(["!disabled"])
        self.schedule()
        self.net.config(text="Offline" if self.ping is None else f"{self.ping} ms",
                        fg=BAD if self.ping is None else OK)
        if error:
            if sys.platform == "win32":
                hint = "Check Npcap or run as administrator."
            elif sys.platform == "linux":
                hint = "Run with sudo to allow ARP network scanning."
            else:
                hint = "Check the required network-capture permissions."
            self.status.config(text=f"Scan failed: {error}. {hint}")
            return
        new = self.track(rows)
        hour = time.strftime("%Y-%m-%d %H")
        hourly = self.data["hourly"]
        hourly[hour] = max(len(rows), hourly.get(hour, 0))
        self.data["hourly"] = dict(sorted(hourly.items())[-168:])
        self.save()
        self.seen.update(rows)
        self.now.config(text=len(rows))
        self.total.config(text=len(self.seen))
        self.last.config(text=time.strftime("%H:%M:%S"))
        risky = sum(any(p in r[4] for p in RISKY) for r in rows.values())
        self.status.config(text=f"Warning: {risky} device(s) with Telnet or Remote desktop open (orange)."
                           if risky else "Scan complete. No risky ports found among those checked.")
        self.show()
        if new and self.data["alerts"]:
            lines = "\n".join(f"{rows[m][2]}   {m}   {vendor(m)}" for m in new)
            if self.tray:
                self.tray.notify(lines[:250], "New device on your network")
            if self.state() != "withdrawn":
                self.bell()
                messagebox.showwarning("New device on your network", lines)

    def save(self):
        try:
            DATA.write_text(json.dumps(self.data, indent=1), encoding="utf-8")
        except OSError as e:
            self.status.config(text=f"Could not save: {e}")

    def log(self, event, mac, ip):
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        self.data["history"] = (self.data["history"] + [[now, event, mac, ip]])[-5000:]

    def track(self, rows):
        """Record joins and leaves, return devices never seen before."""
        first_run = not self.data["known"]
        new = [] if first_run else [m for m in rows if m not in self.data["known"]]
        self.data["known"] += [m for m in rows if m not in self.data["known"]]
        for mac, row in rows.items():
            self.missed[mac] = 0
            if mac not in self.online:
                self.log("Joined", mac, row[2])
        for mac in self.online - set(rows):
            self.missed[mac] += 1
            if self.missed[mac] >= 2:        # sleeping phones can miss one scan
                self.log("Left", mac, self.seen[mac][2])
        self.online = set(rows) | {m for m in self.online if self.missed[m] < 2}
        self.save()
        return new

    def rename(self):
        picked = self.table.selection()
        if not picked:
            self.status.config(text="Select a device first, then click Rename device.")
            return
        mac = picked[0]
        name = simpledialog.askstring("Rename device", f"Name for {mac}:", parent=self)
        if name is None:
            return
        if name.strip():
            self.data["names"][mac] = name.strip()
        else:
            self.data["names"].pop(mac, None)
        self.save()
        self.show()

    def export(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="wifi_history.csv",
                                            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                out = csv.writer(f)
                out.writerow(["Time", "Event", "Name", "MAC address", "IP address"])
                for when, event, mac, ip in self.data["history"]:
                    out.writerow([when, event, self.data["names"].get(mac, ""), mac, ip])
            self.status.config(text=f"History exported to {path}")
        except OSError as e:
            self.status.config(text=f"Export failed: {e}")

    def trust(self):
        picked = self.table.selection()
        if not picked:
            self.status.config(text="Select one or more devices first.")
            return
        for mac in picked:
            if mac in self.data["trusted"]:
                self.data["trusted"].remove(mac)
            else:
                self.data["trusted"].append(mac)
        self.save()
        self.show()

    def popup(self, title):
        win = tk.Toplevel(self, bg=BG, padx=20, pady=16)
        win.title(title)
        win.transient(self)
        return win

    def graph(self):
        win = self.popup("Devices per hour, today")
        w, h = self.px(640), self.px(280)
        canvas = tk.Canvas(win, width=w, height=h, bg=PANEL, highlightthickness=0)
        canvas.pack()
        day = time.strftime("%Y-%m-%d")
        counts = [self.data["hourly"].get(f"{day} {i:02d}", 0) for i in range(24)]
        top, step = max(counts + [1]), (w - self.px(20)) / 24
        for i, n in enumerate(counts):
            x = self.px(10) + i * step
            y = h - self.px(30) - n / top * (h - self.px(70))
            if n:
                canvas.create_rectangle(x + 3, y, x + step - 3, h - self.px(30), fill=ACCENT, width=0)
                canvas.create_text(x + step / 2, y - self.px(10), text=n, fill=TEXT)
            canvas.create_text(x + step / 2, h - self.px(14), text=f"{i:02d}", fill=MUTED)

    def settings(self):
        win = self.popup("Settings")
        tk.Label(win, text="Scan every", bg=BG, fg=TEXT).grid(row=0, column=0, sticky="w")
        current = next((k for k, v in INTERVALS.items() if v == self.data["interval"]), "1 minute")
        every = ttk.Combobox(win, values=list(INTERVALS), state="readonly", width=14)
        every.set(current)
        every.grid(row=0, column=1, padx=(12, 0))
        alerts = tk.BooleanVar(value=self.data["alerts"])
        tk.Checkbutton(win, text="Alert me about new devices", variable=alerts, bg=BG, fg=TEXT,
                       selectcolor=PANEL, activebackground=BG,
                       activeforeground=TEXT).grid(row=1, column=0, columnspan=2, pady=12, sticky="w")

        def apply():
            self.data["interval"], self.data["alerts"] = INTERVALS[every.get()], alerts.get()
            self.save()
            if not self.busy:
                self.schedule()
            win.destroy()

        ttk.Button(win, text="Save", style="Main.TButton", command=apply).grid(row=2, column=1, sticky="e")

    def show(self):
        if not hasattr(self, "table"):
            return
        picked = self.table.selection()
        self.table.delete(*self.table.get_children())
        query = self.query.get().lower()
        for mac, (kind, host, ip, _, ports) in self.seen.items():
            on = mac in self.online
            row = (kind, self.data["names"].get(mac, host), ip, mac, vendor(mac), ports,
                   "Online" if on else "Offline")
            if query in " ".join(row).lower():
                tag = "off" if not on else "unknown" if mac not in self.data["trusted"] else "risk" if any(p in ports for p in RISKY) else ""
                self.table.insert("", "end", iid=mac, values=row, tags=(tag,))
        self.table.selection_set([m for m in picked if self.table.exists(m)])

    def router(self):
        webbrowser.open(f"http://{local_network()[3]}")


if __name__ == "__main__":
    try:                                    # sharp text on Windows
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (ImportError, AttributeError, OSError):
        pass
    App().mainloop()