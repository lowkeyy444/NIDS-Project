from flask import Flask, render_template, request, redirect, url_for
from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list, get_if_addr, ARP
import sqlite3
import os
from collections import defaultdict
from datetime import datetime
import pytz
import threading

app = Flask(__name__)

WIFI_IP = "172.19.98.229"  # Set your IP here
INTERFACE = None

# Identify correct network interface
for iface in get_if_list():
    try:
        if get_if_addr(iface) == WIFI_IP:
            INTERFACE = iface
            break
    except Exception as e:
        print(f"[WARNING] Could not check interface {iface}: {e}")

if not INTERFACE:
    print("[ERROR] Could not find the correct Wi-Fi interface.")
    exit(1)

# Attack tracking dictionaries
scan_attempts = defaultdict(int)
ddos_attempts = defaultdict(int)
syn_flood_attempts = defaultdict(int)
icmp_flood_attempts = defaultdict(int)
dns_tunneling_attempts = defaultdict(int)
arp_table = {}
xmas_scan_attempts = defaultdict(int)
null_scan_attempts = defaultdict(int)
ack_scan_attempts = defaultdict(int)
ip_frag_attempts = defaultdict(int)

DB_FILE = "nids_logs.db"

# Initialize database
def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT,
                        src_ip TEXT,
                        attack_type TEXT
                      )''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS blocked_ips (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ip TEXT UNIQUE,
                        timestamp TEXT
                      )''')
    conn.commit()
    conn.close()
    print("[*] Database initialized.")

init_db()

# IP Block Check
def is_ip_blocked(ip):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM blocked_ips WHERE ip = ?", (ip,))
    result = cursor.fetchone()
    conn.close()
    return result is not None

# Visual-only block
def block_ip_visually(ip):
    if not is_ip_blocked(ip):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        try:
            cursor.execute("INSERT OR IGNORE INTO blocked_ips (ip, timestamp) VALUES (?, ?)", (ip, timestamp))
            conn.commit()
            print(f"[INFO] IP {ip} blocked (visual only).")
        except Exception as e:
            print(f"[ERROR] Failed to block IP: {e}")
        finally:
            conn.close()

# Log attack and block
def log_attack(src_ip, attack_type):
    try:
        local_timezone = pytz.timezone("Asia/Kolkata")
        now_utc = datetime.utcnow()
        now_local = now_utc.replace(tzinfo=pytz.utc).astimezone(local_timezone)
        timestamp = now_local.strftime("%Y-%m-%d %H:%M:%S")

        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO logs (timestamp, src_ip, attack_type) VALUES (?, ?, ?)",
                       (timestamp, src_ip, attack_type))
        conn.commit()
        conn.close()
        print(f"[ALERT] {attack_type} from {src_ip} | Time: {timestamp}")
        block_ip_visually(src_ip)
    except Exception as e:
        print(f"[ERROR] Failed to log attack: {e}")

# --- Detection Functions ---
def detect_port_scan(packet):
    if packet.haslayer(TCP):
        src_ip = packet[IP].src
        if src_ip == WIFI_IP:
            return
        scan_attempts[src_ip] += 1
        if scan_attempts[src_ip] > 10:
            log_attack(src_ip, "Port Scan")

def detect_ddos(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        if src_ip == WIFI_IP:
            return
        ddos_attempts[src_ip] += 1
        if ddos_attempts[src_ip] > 1000:
            log_attack(src_ip, "DDoS Attack")

def detect_syn_flood(packet):
    if packet.haslayer(TCP) and packet[TCP].flags == "S":
        src_ip = packet[IP].src
        if src_ip == WIFI_IP:
            return
        syn_flood_attempts[src_ip] += 1
        if syn_flood_attempts[src_ip] > 100:
            log_attack(src_ip, "SYN Flood")

def detect_icmp_flood(packet):
    if packet.haslayer(ICMP):
        src_ip = packet[IP].src
        if src_ip == WIFI_IP:
            return
        icmp_flood_attempts[src_ip] += 1
        if icmp_flood_attempts[src_ip] > 200:
            log_attack(src_ip, "ICMP Flood")

def detect_dns_tunneling(packet):
    if packet.haslayer(UDP) and packet[UDP].dport == 53:
        src_ip = packet[IP].src
        if src_ip == WIFI_IP:
            return
        dns_tunneling_attempts[src_ip] += 1
        if dns_tunneling_attempts[src_ip] > 50:
            log_attack(src_ip, "Potential DNS Tunneling")

def detect_arp_spoof(packet):
    if packet.haslayer(ARP) and packet[ARP].op == 2:
        sender_ip = packet[ARP].psrc
        sender_mac = packet[ARP].hwsrc
        if sender_ip in arp_table and arp_table[sender_ip] != sender_mac:
            log_attack(sender_ip, "ARP Spoofing")
        else:
            arp_table[sender_ip] = sender_mac

def detect_xmas_scan(packet):
    if packet.haslayer(TCP) and packet[TCP].flags == 0x29:
        src_ip = packet[IP].src
        if src_ip != WIFI_IP:
            xmas_scan_attempts[src_ip] += 1
            if xmas_scan_attempts[src_ip] > 10:
                log_attack(src_ip, "XMAS Scan")

def detect_null_scan(packet):
    if packet.haslayer(TCP) and packet[TCP].flags == 0x00:
        src_ip = packet[IP].src
        if src_ip != WIFI_IP:
            null_scan_attempts[src_ip] += 1
            if null_scan_attempts[src_ip] > 10:
                log_attack(src_ip, "NULL Scan")

def detect_ack_scan(packet):
    if packet.haslayer(TCP) and packet[TCP].flags == 0x10:
        src_ip = packet[IP].src
        if src_ip != WIFI_IP:
            ack_scan_attempts[src_ip] += 1
            if ack_scan_attempts[src_ip] > 10:
                log_attack(src_ip, "ACK Scan")

def detect_ip_frag_flood(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        if src_ip != WIFI_IP and (packet[IP].flags == 1 or packet[IP].frag > 0):
            ip_frag_attempts[src_ip] += 1
            if ip_frag_attempts[src_ip] > 20:
                log_attack(src_ip, "IP Fragmentation Flood")

# Sniffing Callback
def packet_callback(packet):
    if IP in packet:
        detect_port_scan(packet)
        detect_ddos(packet)
        detect_syn_flood(packet)
        detect_icmp_flood(packet)
        detect_dns_tunneling(packet)
        detect_xmas_scan(packet)
        detect_null_scan(packet)
        detect_ack_scan(packet)
        detect_ip_frag_flood(packet)
    if ARP in packet:
        detect_arp_spoof(packet)

# Start packet sniffing
def start_sniffing():
    print(f"[*] Sniffing on {INTERFACE}")
    try:
        sniff(iface=INTERFACE, prn=packet_callback, store=0)
    except Exception as e:
        print(f"[ERROR] Sniffing failed: {e}")

# Optional: clear logs at start
def delete_all_entries():
    try:
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM logs")
        conn.commit()
        conn.close()
        print("[*] Logs cleared.")
    except Exception as e:
        print(f"[ERROR] Failed to clear logs: {e}")

# --- Flask Routes ---
@app.route('/')
def dashboard():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM logs")
    logs = cursor.fetchall()
    cursor.execute("SELECT ip FROM blocked_ips")
    blocked = set(ip[0] for ip in cursor.fetchall())
    cursor.execute("SELECT attack_type, COUNT(*) FROM logs GROUP BY attack_type")
    stats = cursor.fetchall()
    conn.close()

    attack_types = [row[0] for row in stats]
    attack_counts = [row[1] for row in stats]

    return render_template('index.html', logs=logs, blocked_ips=blocked,
                           attack_types=attack_types, attack_counts=attack_counts)

@app.route('/blocked_ips')
def blocked_ips():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM blocked_ips")
    blocked = cursor.fetchall()
    conn.close()
    return render_template('blocked_ips.html', blocked_ips=blocked)

@app.route('/block_ip/<ip>')
def manual_block_ip(ip):
    block_ip_visually(ip)
    return redirect(url_for('blocked_ips'))

@app.route('/unblock_ip/<ip>')
def unblock_ip(ip):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    try:
        cursor.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
        conn.commit()
        print(f"[*] Unblocked IP: {ip}")
    except Exception as e:
        print(f"[ERROR] Failed to unblock IP: {e}")
    finally:
        conn.close()
    return redirect(url_for('blocked_ips'))

@app.route('/stats')
def stats():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT attack_type, COUNT(*) FROM logs GROUP BY attack_type")
    stats = cursor.fetchall()
    conn.close()
    attack_types = [row[0] for row in stats]
    attack_counts = [row[1] for row in stats]
    return render_template('stats.html', attack_types=attack_types, attack_counts=attack_counts)

@app.route('/clear_blocked_ips')
def clear_blocked_ips():
    try:
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM blocked_ips")
        conn.commit()
        conn.close()
        print("[*] All blocked IPs cleared.")
    except Exception as e:
        print(f"[ERROR] Failed to clear blocked IPs: {e}")
    return redirect(url_for('blocked_ips'))


# --- Start App ---
if __name__ == "__main__":
    # delete_all_entries()  # Optional: Clear logs on start
    sniff_thread = threading.Thread(target=start_sniffing, daemon=True)
    sniff_thread.start()
    app.run(debug=True, use_reloader=False)
