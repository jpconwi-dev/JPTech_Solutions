#!/usr/bin/env python3
"""Sync a PisoWiFi SQLite database and Orange Pi telemetry with Neon."""

import json
import os
import re
import socket
import sqlite3
import ssl
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from pg8000.native import Connection

VENDO_ID = "JPTech_Vendo_01"
DB_PATH = "/home/jpconwi/Piso-WiFi/config/piso_wifi.db"
NEON_URL = os.environ["NEON_DATABASE_URL"]


def conn():
    parsed = urlparse(NEON_URL)
    return Connection(
        user=parsed.username,
        password=parsed.password,
        host=parsed.hostname,
        port=parsed.port or 5432,
        database=parsed.path.lstrip("/"),
        ssl_context=ssl.create_default_context(),
    )


def rows(connection, statement, **params):
    result = connection.run(statement, **params)
    names = [column["name"] for column in (connection.columns or [])]
    return [dict(zip(names, row)) for row in result]


def table_cols(local, table):
    try:
        return {row[1] for row in local.execute(f'PRAGMA table_info("{table}")')}
    except sqlite3.Error:
        return set()


def value(row, *names, default=None):
    for name in names:
        if name in row and row[name] is not None:
            return row[name]
    return default


def local_rows(local, table):
    if not table_cols(local, table):
        return []
    return [dict(row) for row in local.execute(f'SELECT * FROM "{table}"')]


def iso_text(raw, *, fallback_now=False):
    """Return an ISO timestamp string suitable for Neon TEXT/TIMESTAMPTZ columns."""
    if raw is None or str(raw).strip() == "":
        return datetime.now(timezone.utc).isoformat() if fallback_now else None
    if isinstance(raw, datetime):
        parsed = raw
    else:
        text = str(raw).strip()
        try:
            if text.replace(".", "", 1).isdigit():
                parsed = datetime.fromtimestamp(float(text), timezone.utc)
            else:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except (ValueError, OverflowError, OSError):
            return datetime.now(timezone.utc).isoformat() if fallback_now else None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def run_iptables(mac, allow):
    if not mac or not re.fullmatch(r"[0-9a-fA-F:]{17}", str(mac)):
        raise ValueError("Invalid MAC address for firewall command")
    for target in ("ACCEPT", "DROP"):
        subprocess.run(
            ["iptables", "-D", "FORWARD", "-m", "mac", "--mac-source", mac, "-j", target],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    target = "ACCEPT" if allow else "DROP"
    subprocess.run(["iptables", "-A", "FORWARD", "-m", "mac", "--mac-source", mac, "-j", target], check=True)


def run_commands(neon, local):
    pending = rows(
        neon,
        "SELECT id,action,payload FROM vendo_commands WHERE vendo_id=:v AND status='PENDING' ORDER BY id LIMIT 100",
        v=VENDO_ID,
    )
    for command in pending:
        payload = command["payload"]
        if isinstance(payload, str):
            payload = json.loads(payload)
        action = command["action"]
        mac = payload.get("mac_address")
        code = payload.get("code")
        try:
            users = table_cols(local, "users")
            vouchers = table_cols(local, "vouchers")
            if action in ("DELETE_USER", "ADD_TIME", "PAUSE_USER", "RESUME_USER") and not users:
                raise RuntimeError("SQLite users table not found")
            if action == "DELETE_USER":
                local.execute("DELETE FROM users WHERE mac_address=?", (mac,))
                run_iptables(mac, False)
            elif action in ("PAUSE_USER", "RESUME_USER"):
                if "status" not in users:
                    raise RuntimeError("SQLite users.status column not found")
                local.execute("UPDATE users SET status=? WHERE mac_address=?", ("paused" if action == "PAUSE_USER" else "active", mac))
                run_iptables(mac, action == "RESUME_USER")
            elif action == "ADD_TIME":
                balance_col = next((col for col in ("time_balance", "remaining_time", "minutes") if col in users), None)
                if not balance_col:
                    raise RuntimeError("No recognized balance column in SQLite users")
                local.execute(f'UPDATE users SET "{balance_col}"=COALESCE("{balance_col}",0)+? WHERE mac_address=?', (int(payload["minutes"]), mac))
            elif action == "DELETE_VOUCHER":
                if not vouchers:
                    raise RuntimeError("SQLite vouchers table not found")
                code_col = "code" if "code" in vouchers else "voucher_code" if "voucher_code" in vouchers else None
                if not code_col:
                    raise RuntimeError("SQLite voucher code column not found")
                local.execute(f'DELETE FROM vouchers WHERE "{code_col}"=?', (code,))
            elif action == "CREATE_VOUCHER":
                if not vouchers:
                    raise RuntimeError("SQLite vouchers table not found")
                code_col = "code" if "code" in vouchers else "voucher_code" if "voucher_code" in vouchers else None
                minutes_col = next((col for col in ("time_minutes", "minutes", "duration") if col in vouchers), None)
                if not code_col or not minutes_col:
                    raise RuntimeError("No recognized voucher code/duration columns in SQLite vouchers")
                columns = [code_col, minutes_col]
                values = [code, int(payload["minutes"])]
                expiry_col = next((col for col in ("expires_at", "expiry", "expiration") if col in vouchers), None)
                expiry = iso_text(payload.get("expires_at"))
                if expiry_col:
                    columns.append(expiry_col)
                    values.append(expiry)
                quoted = ",".join(f'"{column}"' for column in columns)
                marks = ",".join("?" for _ in values)
                local.execute(f"INSERT OR IGNORE INTO vouchers({quoted}) VALUES({marks})", values)
            else:
                raise RuntimeError(f"Unknown command action: {action}")
            local.commit()
            neon.run("UPDATE vendo_commands SET status='EXECUTED',executed_at=NOW() WHERE id=:id", id=command["id"])
            print("command", command["id"], action, "executed")
        except Exception as error:
            local.rollback()
            print("command", command["id"], action, "failed:", error)
            neon.run("UPDATE vendo_commands SET status='FAILED',executed_at=NOW() WHERE id=:id", id=command["id"])


def push(neon, local):
    pending = rows(neon, "SELECT action,payload FROM vendo_commands WHERE vendo_id=:v AND status='PENDING'", v=VENDO_ID)
    for item in pending:
        if isinstance(item["payload"], str):
            item["payload"] = json.loads(item["payload"])
    blocked_macs = {item["payload"].get("mac_address") for item in pending if item["action"] == "DELETE_USER"}
    blocked_codes = {item["payload"].get("code") for item in pending if item["action"] == "DELETE_VOUCHER"}

    for item in local_rows(local, "transactions"):
        local_id = value(item, "local_id", "id", "transaction_id")
        if local_id is None:
            continue
        neon.run(
            "INSERT INTO vendo_transactions(vendo_id,local_id,user_id,amount,minutes,created_at) "
            "VALUES(:v,:id,:user_id,:amount,:minutes,:created_at) "
            "ON CONFLICT(vendo_id,local_id) DO UPDATE SET user_id=EXCLUDED.user_id,amount=EXCLUDED.amount,minutes=EXCLUDED.minutes,created_at=EXCLUDED.created_at",
            v=VENDO_ID,
            id=str(local_id),
            user_id=value(item, "user_id", "mac_address"),
            amount=value(item, "amount", "total", default=0) or 0,
            minutes=value(item, "minutes", "time_minutes", default=0) or 0,
            created_at=iso_text(value(item, "created_at", "timestamp"), fallback_now=True),
        )

    for item in local_rows(local, "users"):
        mac = value(item, "mac_address", "mac", "mac_addr")
        if not mac or mac in blocked_macs:
            continue
        neon.run(
            "INSERT INTO vendo_users(vendo_id,mac_address,time_balance,status,plan,updated_at) "
            "VALUES(:v,:mac,:balance,:status,:plan,NOW()) "
            "ON CONFLICT(vendo_id,mac_address) DO UPDATE SET time_balance=EXCLUDED.time_balance,status=EXCLUDED.status,plan=EXCLUDED.plan,updated_at=NOW()",
            v=VENDO_ID,
            mac=str(mac),
            balance=value(item, "time_balance", "remaining_time", "minutes", default=0) or 0,
            status=value(item, "status", default="active") or "active",
            plan=value(item, "plan"),
        )

    for item in local_rows(local, "vouchers"):
        code = value(item, "code", "voucher_code")
        if not code or code in blocked_codes:
            continue
        used_raw = value(item, "is_used", "used", default=False)
        used = str(used_raw).lower() in ("1", "true", "yes", "used")
        neon.run(
            "INSERT INTO vendo_vouchers(vendo_id,code,time_minutes,is_used,used_by,expires_at) "
            "VALUES(:v,:code,:minutes,:used,:used_by,:expires_at) "
            "ON CONFLICT(vendo_id,code) DO UPDATE SET time_minutes=EXCLUDED.time_minutes,is_used=EXCLUDED.is_used,used_by=EXCLUDED.used_by,expires_at=EXCLUDED.expires_at",
            v=VENDO_ID,
            code=str(code),
            minutes=value(item, "time_minutes", "minutes", "duration", default=0) or 0,
            used=used,
            used_by=value(item, "used_by"),
            expires_at=iso_text(value(item, "expires_at", "expiry", "expiration")),
        )


def telemetry(neon):
    ping = None
    try:
        started = time.monotonic()
        with socket.create_connection(("1.1.1.1", 53), timeout=2) as connection:
            ping = max(1, int((time.monotonic() - started) * 1000))
    except OSError:
        pass

    disk = subprocess.check_output(["df", "-B1", DB_PATH], text=True).splitlines()[-1].split()
    total_bytes, used_bytes = int(disk[1]), int(disk[2])
    used_percent = round(used_bytes / total_bytes * 100, 1) if total_bytes else 0
    try:
        with open("/sys/class/thermal/thermal_zone0/temp", encoding="utf-8") as source:
            cpu_temp = round(int(source.read().strip()) / 1000, 1)
    except (OSError, ValueError):
        cpu_temp = None
    try:
        with open("/proc/meminfo", encoding="utf-8") as source:
            memory = {line.split(":", 1)[0]: int(line.split(":", 1)[1].strip().split()[0]) for line in source if ":" in line}
        ram_percent = round((1 - memory["MemAvailable"] / memory["MemTotal"]) * 100, 1)
    except (OSError, KeyError, ValueError, ZeroDivisionError):
        ram_percent = None
    try:
        with open("/proc/uptime", encoding="utf-8") as source:
            uptime_seconds = int(float(source.read().split()[0]))
    except (OSError, ValueError, IndexError):
        uptime_seconds = 0
    try:
        with open("/proc/mounts", encoding="utf-8") as source:
            root_mount = next((line for line in source if " / " in line), "")
        root_read_write = "rw," in root_mount or root_mount.rstrip().endswith(" rw")
    except OSError:
        root_read_write = True
    try:
        logs = subprocess.run(["dmesg"], capture_output=True, text=True, check=False).stdout.lower()
    except OSError:
        logs = ""
    io_errors = any("mmc" in line and any(word in line for word in ("error", "fail", "timeout", "i/o")) for line in logs.splitlines())
    sd_status = "Critical" if not root_read_write else "Warning" if io_errors or used_percent >= 90 else "Healthy"
    wan_online = ping is not None
    db_size = neon.run("SELECT ROUND((pg_database_size(current_database()) / 1048576.0)::numeric, 2)")[0][0]

    neon.run(
        "INSERT INTO vendo_telemetry(vendo_id,ping_ms,wan_online,sd_used_gb,sd_total_gb,sd_used_percent,sd_health_status,neon_db_size_mb,cpu_temp_c,ram_used_percent,uptime_seconds,last_heartbeat) "
        "VALUES(:v,:ping,:online,:used,:total,:percent,:health,:size,:temp,:ram,:uptime,NOW()) "
        "ON CONFLICT(vendo_id) DO UPDATE SET ping_ms=EXCLUDED.ping_ms,wan_online=EXCLUDED.wan_online,sd_used_gb=EXCLUDED.sd_used_gb,sd_total_gb=EXCLUDED.sd_total_gb,sd_used_percent=EXCLUDED.sd_used_percent,sd_health_status=EXCLUDED.sd_health_status,neon_db_size_mb=EXCLUDED.neon_db_size_mb,cpu_temp_c=EXCLUDED.cpu_temp_c,ram_used_percent=EXCLUDED.ram_used_percent,uptime_seconds=EXCLUDED.uptime_seconds,last_heartbeat=NOW()",
        v=VENDO_ID,
        ping=ping,
        online=wan_online,
        used=round(used_bytes / 1_000_000_000, 2),
        total=round(total_bytes / 1_000_000_000, 2),
        percent=used_percent,
        health=sd_status,
        size=db_size,
        temp=cpu_temp,
        ram=ram_percent,
        uptime=uptime_seconds,
    )


def main():
    local = sqlite3.connect(DB_PATH)
    local.row_factory = sqlite3.Row
    neon = None
    try:
        neon = conn()
        run_commands(neon, local)
        push(neon, local)
        telemetry(neon)
    finally:
        local.close()
        if neon is not None:
            neon.close()


if __name__ == "__main__":
    main()
