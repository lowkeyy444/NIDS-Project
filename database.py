import sqlite3
from datetime import datetime

# Connect to SQLite (creates nids_logs.db if it doesn't exist)
conn = sqlite3.connect('nids_logs.db')
cursor = conn.cursor()

# Create or update logs table without geo_location column
cursor.execute("""
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        src_ip TEXT,
        attack_type TEXT
    )
""")

# Create a new table for blocked IPs
cursor.execute("""
    CREATE TABLE IF NOT EXISTS blocked_ips (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT UNIQUE,
        timestamp TEXT
    )
""")

# Commit and close the connection
conn.commit()
conn.close()

print("✅ Database updated with 'logs' and 'blocked_ips' tables!")
