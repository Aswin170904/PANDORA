import threading
import time
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from collections import defaultdict, Counter
import pyshark
import asyncio
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from datetime import datetime
import csv

# Tunables
PORT_SCAN_THRESHOLD = 10
PORT_SCAN_WINDOW = 5        # seconds
DDOS_THRESHOLD = 100
DDOS_WINDOW = 1             # seconds
MAX_PACKET_SIZE = 5000      # bytes
ALERT_COOLDOWN = 30         # seconds between repeated alerts of same type+ip

class PacketSnifferGUI:
    def __init__(self, master):
        self.master = master
        self.master.title("PANDORA")
        self.master.geometry("1000x620")
        self.master.configure(bg="white")

        self.sniffing = False

        # store tuples (timestamp_iso, summary_str)
        self.all_packets_summary = []
        self.packet_protocols = Counter()
        self.talker_stats = Counter()
        self.port_scan_tracker = defaultdict(list)   # src_ip -> [(port, ts), ...]
        self.ddos_tracker = defaultdict(list)        # dst_ip -> [ts, ...]
        self.alert_cooldowns = {}                    # (alert_type, ip) -> last_alert_ts
        self.lock = threading.Lock()

        # You should update these device strings to match your environment.
        self.interface_map = {
            "Wi-Fi": r"\Device\NPF_{0B4EEE4D-74C6-4F76-B796-9D1FCFF2F800}",
            "Ethernet": r"\Device\NPF_{B556DE9C-E244-4B68-A437-9FC164094CC1}",
            "Ethernet 2": r"\Device\NPF_{B478E30D-D445-4FDF-9C9B-AEA96082642F}"
        }

        # UI Top Controls
        tk.Label(master, text="Interface:", bg="white").pack(side=tk.LEFT, padx=5)
        self.interface_var = tk.StringVar()
        self.interface_dropdown = ttk.Combobox(master, textvariable=self.interface_var, values=list(self.interface_map.keys()))
        if self.interface_map:
            self.interface_dropdown.current(0)
        self.interface_dropdown.pack(side=tk.LEFT)

        self.start_button = tk.Button(master, text="Start", command=self.start_sniffing)
        self.stop_button = tk.Button(master, text="Stop", command=self.stop_sniffing, state=tk.DISABLED)
        self.summary_button = tk.Button(master, text="Summary", command=self.show_summary)
        self.export_button = tk.Button(master, text="Export", command=self.export_summary)

        self.start_button.pack(side=tk.LEFT, padx=10)
        self.stop_button.pack(side=tk.LEFT)
        self.summary_button.pack(side=tk.LEFT, padx=10)
        self.export_button.pack(side=tk.LEFT, padx=10)

        # Packet Log
        self.text_area = scrolledtext.ScrolledText(master, font=("Consolas", 10), wrap=tk.WORD, bg="white", fg="black")
        self.text_area.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.text_area.tag_config("tcp", foreground="#1E90FF")
        self.text_area.tag_config("udp", foreground="#32CD32")
        self.text_area.tag_config("arp", foreground="#FFA500")
        self.text_area.tag_config("icmp", foreground="#FF69B4")
        self.text_area.tag_config("malformed", foreground="#FF0000")
        self.text_area.tag_config("default", foreground="#000000")

    def start_sniffing(self):
        if self.sniffing:
            return
        self.sniffing = True
        self.start_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        thread = threading.Thread(target=self.sniff_packets, daemon=True)
        thread.start()

    def stop_sniffing(self):
        self.sniffing = False
        self.start_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)

    def show_popup(self, alert):
        # throttle UI creation slightly on main thread
        def _show():
            popup = tk.Toplevel(self.master)
            popup.title("⚠️ Anomaly Detected")
            popup.geometry("420x150")
            popup.configure(bg="white")
            tk.Label(popup, text=alert, wraplength=380, fg="red", font=("Arial", 12, "bold"), bg="white").pack(pady=20)
            tk.Button(popup, text="Dismiss", command=popup.destroy).pack()
            popup.after(8000, popup.destroy)
        self.master.after(0, _show)

    def show_summary(self):
        summary = tk.Toplevel(self.master)
        summary.title("📊 Packet Summary")
        summary.geometry("950x600")
        summary.configure(bg="white")

        main_frame = tk.Frame(summary, bg="white")
        main_frame.pack(fill=tk.BOTH, expand=True)

        left_frame = tk.Frame(main_frame, bg="white")
        left_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=10)

        right_frame = tk.Frame(main_frame, bg="white")
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=10)

        tk.Label(left_frame, text="Search (IP or protocol):", bg="white").pack(pady=5)
        filter_entry = tk.Entry(left_frame)
        filter_entry.pack()

        result_box = scrolledtext.ScrolledText(left_frame, height=15)
        result_box.pack(padx=5, pady=5, fill=tk.BOTH, expand=True)

        def search_filter():
            result_box.delete(1.0, tk.END)
            query = filter_entry.get().lower().strip()
            with self.lock:
                for ts, line in self.all_packets_summary:
                    if not query or query in line.lower() or query in ts.lower():
                        result_box.insert(tk.END, f"{ts} | {line}\n")

        tk.Button(left_frame, text="Search", command=search_filter).pack(pady=5)

        tk.Label(left_frame, text="Top Talkers:", bg="white", font=("Arial", 10, "bold")).pack(pady=5)
        with self.lock:
            top_talkers = self.talker_stats.most_common(5)
        top_text = "\n".join(f"{ip} - {count} packets" for ip, count in top_talkers) if top_talkers else "None"
        tk.Label(left_frame, text=top_text, bg="white", justify=tk.LEFT).pack()

        # Pie chart for protocols
        fig, ax = plt.subplots(figsize=(6, 6))
        with self.lock:
            protocols = list(self.packet_protocols.keys())
            counts = list(self.packet_protocols.values())
        if not protocols:
            protocols, counts = ["None"], [1]
        ax.pie(counts, labels=protocols, autopct='%1.1f%%', startangle=90)
        ax.axis('equal')
        chart = FigureCanvasTkAgg(fig, master=right_frame)
        chart.get_tk_widget().pack(fill=tk.BOTH, expand=True)
        # close figure to release memory (canvas keeps embedded image)
        plt.close(fig)

    def log_packet(self, message, tag_override=None):
        tag = "default"
        lower = message.lower()
        if tag_override:
            tag = tag_override
        else:
            if "tcp" in lower: tag = "tcp"
            elif "udp" in lower: tag = "udp"
            elif "arp" in lower: tag = "arp"
            elif "icmp" in lower: tag = "icmp"
            elif "malformed" in lower or "[error]" in lower: tag = "malformed"
        # must run on main thread
        def _insert():
            self.text_area.insert(tk.END, message + "\n", tag)
            self.text_area.see(tk.END)
        self.master.after(0, _insert)

    def sniff_packets(self):
        # Each thread needs its own event loop when using async libs.
        asyncio.set_event_loop(asyncio.new_event_loop())
        capture = None
        try:
            # safe default for interface mapping
            iface = self.interface_map.get(self.interface_var.get(), next(iter(self.interface_map.values()), None))
            if iface is None:
                raise RuntimeError("No capture interface configured in interface_map.")
            capture = pyshark.LiveCapture(interface=iface)
            # iterate packets; sniff_continuously is a generator
            for packet in capture.sniff_continuously():
                if not self.sniffing:
                    break
                # schedule packet processing on main thread
                self.master.after(0, lambda pkt=packet: self.process_packet(pkt))
        except Exception as e:
            # show error once
            self.master.after(0, lambda: self.show_popup(f"Sniffing Error: {e}"))
        finally:
            try:
                if capture:
                    capture.close()
            except Exception:
                pass
            # ensure UI buttons are corrected when capture thread exits
            self.master.after(0, lambda: (self.start_button.config(state=tk.NORMAL), self.stop_button.config(state=tk.DISABLED)))
            self.sniffing = False

    def process_packet(self, packet):
        try:
            # use ISO timestamp so export has real capture time if available
            try:
                # pyshark frame_info.time may exist; fall back to now
                ts_text = getattr(packet.frame_info, "time", None)
                if ts_text:
                    # pyshark gives a human-readable time -> keep it, but also include ISO now
                    timestamp = datetime.now().isoformat(sep=' ', timespec='seconds')
                else:
                    timestamp = datetime.now().isoformat(sep=' ', timespec='seconds')
            except Exception:
                timestamp = datetime.now().isoformat(sep=' ', timespec='seconds')

            proto = "OTHER"
            src_ip = dst_ip = "?"
            is_mac_only = False

            if hasattr(packet, "ip"):
                src_ip = getattr(packet.ip, "src", "?")
                dst_ip = getattr(packet.ip, "dst", "?")
            else:
                try:
                    src_ip = getattr(packet.eth, "src", "?")
                    dst_ip = getattr(packet.eth, "dst", "?")
                    is_mac_only = True
                except Exception:
                    pass

            with self.lock:
                self.talker_stats[src_ip] += 1

            detail = ""
            if hasattr(packet, "tcp"):
                proto = "TCP"
                sport, dport = getattr(packet.tcp, "srcport", "?"), getattr(packet.tcp, "dstport", "?")
                detail = f"TCP {sport} → {dport}"
                # dport might be string; store as-is
                self.detect_port_scan(src_ip, dport)
            elif hasattr(packet, "udp"):
                proto = "UDP"
                sport, dport = getattr(packet.udp, "srcport", "?"), getattr(packet.udp, "dstport", "?")
                detail = f"UDP {sport} → {dport}"
            elif hasattr(packet, "arp"):
                proto = "ARP"
                psrc = getattr(packet.arp, "psrc", "?")
                pdst = getattr(packet.arp, "pdst", "?")
                detail = f"ARP {psrc} → {pdst}"
            elif hasattr(packet, "icmp"):
                proto = "ICMP"
                detail = "ICMP Ping"

            with self.lock:
                self.packet_protocols[proto] += 1

            # ddos detection
            self.detect_ddos(dst_ip)

            label = "MAC" if is_mac_only else ""
            packet_str = f"{src_ip} → {dst_ip} | {detail} {label}".strip()
            with self.lock:
                self.all_packets_summary.append((timestamp, packet_str))

            # log to text area
            self.log_packet(f"[{timestamp}] {packet_str}")

            # packet length (robust parsing)
            pkt_len = 0
            try:
                pkt_len = int(getattr(packet.frame_info, "len", 0))
            except Exception:
                try:
                    pkt_len = int(getattr(packet, "length", 0))
                except Exception:
                    pkt_len = 0

            if pkt_len > MAX_PACKET_SIZE:
                if self._alert_allowed("large_packet", src_ip):
                    self.show_popup(f"Large Packet from {src_ip}: {pkt_len} bytes")

        except Exception as e:
            self.log_packet(f"[ERROR] Failed: {e}", tag_override="malformed")

    def _alert_allowed(self, alert_type, ip_key):
        """Return True if an alert of (alert_type, ip_key) is allowed now (cooldown respected)."""
        now = time.time()
        key = (alert_type, ip_key)
        last = self.alert_cooldowns.get(key, 0)
        if now - last > ALERT_COOLDOWN:
            self.alert_cooldowns[key] = now
            return True
        return False

    def detect_port_scan(self, src_ip, dport):
        # dport may be string or non-numeric; we keep uniqueness as string
        with self.lock:
            now = time.time()
            self.port_scan_tracker[src_ip].append((str(dport), now))
            # prune older entries beyond window
            self.port_scan_tracker[src_ip] = [(p, t) for p, t in self.port_scan_tracker[src_ip] if now - t <= PORT_SCAN_WINDOW]
            ports = set(p for p, _ in self.port_scan_tracker[src_ip])
            if len(ports) > PORT_SCAN_THRESHOLD:
                if self._alert_allowed("port_scan", src_ip):
                    self.show_popup(f"Port Scan Detected from {src_ip} (unique ports: {len(ports)})")

    def detect_ddos(self, dst_ip):
        with self.lock:
            now = time.time()
            self.ddos_tracker[dst_ip].append(now)
            # prune
            self.ddos_tracker[dst_ip] = [t for t in self.ddos_tracker[dst_ip] if now - t <= DDOS_WINDOW]
            if len(self.ddos_tracker[dst_ip]) > DDOS_THRESHOLD:
                if self._alert_allowed("ddos", dst_ip):
                    self.show_popup(f"DDoS Detected: {len(self.ddos_tracker[dst_ip])} packets to {dst_ip}")

    def export_summary(self):
        # export real timestamps preserved in all_packets_summary
        filename = "exported_summary_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".csv"
        try:
            with self.lock:
                rows = list(self.all_packets_summary)
            with open(filename, mode='w', newline='', encoding='utf-8') as file:
                writer = csv.writer(file)
                writer.writerow(["Capture Timestamp", "Summary Entry"])
                for ts, line in rows:
                    writer.writerow([ts, line])
            messagebox.showinfo("Export Complete", f"Summary exported as '{filename}'")
        except Exception as e:
            messagebox.showerror("Export Failed", str(e))


if __name__ == "__main__":
    root = tk.Tk()
    app = PacketSnifferGUI(root)
    root.mainloop()
