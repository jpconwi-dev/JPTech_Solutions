#!/usr/bin/env python3
"""Orange Pi polling agent. Configure NEON_DATABASE_URL; install pg8000."""
import json, os, re, socket, sqlite3, subprocess, time
from datetime import datetime, timezone
from decimal import Decimal
from pg8000.native import Connection

VENDO_ID = "JPTech_Vendo_01"
DB_PATH = "/home/jpconwi/Piso-WiFi/config/piso_wifi.db"
NEON_URL = os.environ["NEON_DATABASE_URL"]

def conn():
    from urllib.parse import urlparse
    u=urlparse(NEON_URL)
    return Connection(user=u.username,password=u.password,host=u.hostname,port=u.port or 5432,database=u.path.lstrip("/"),ssl_context=True)

def sql(c, query, *args): return c.run(query,*args)
def rows(c,q,*a):
    result=sql(c,q,*a)
    return [dict(zip([x['name'] for x in c.columns],r)) for r in result]

def table_cols(local,table):
    try: return {r[1] for r in local.execute(f'PRAGMA table_info("{table}")')}
    except sqlite3.Error: return set()

def value(row, *names, default=None):
    for n in names:
        if n in row.keys() and row[n] is not None: return row[n]
    return default

def local_rows(local, table):
    if not table_cols(local,table): return []
    return [dict(r) for r in local.execute(f'SELECT * FROM "{table}"')]

def run_iptables(mac, allow):
    # Assumes the deployed captive portal uses the FORWARD chain. Keep this in sync with its firewall policy.
    action="ACCEPT" if allow else "DROP"
    subprocess.run(["iptables","-D","FORWARD","-m","mac","--mac-source",mac,"-j",action],check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    subprocess.run(["iptables","-A","FORWARD","-m","mac","--mac-source",mac,"-j",action],check=False)

def run_commands(neon, local):
    commands=rows(neon,"SELECT id,action,payload FROM vendo_commands WHERE vendo_id=:v AND status='PENDING' ORDER BY id LIMIT 100",v=VENDO_ID)
    for cmd in commands:
        p=cmd['payload']; act=cmd['action']; mac=p.get('mac_address'); code=p.get('code')
        try:
            if act in ('DELETE_USER','PAUSE_USER','RESUME_USER','ADD_TIME') and not table_cols(local,'users'): raise RuntimeError('SQLite users table not found')
            if act=='DELETE_USER':
                local.execute('DELETE FROM users WHERE mac_address=?',(mac,)); run_iptables(mac,False)
            elif act in ('PAUSE_USER','RESUME_USER'):
                local.execute('UPDATE users SET status=? WHERE mac_address=?',('paused' if act=='PAUSE_USER' else 'active',mac)); run_iptables(mac,act=='RESUME_USER')
            elif act=='ADD_TIME':
                cols=table_cols(local,'users'); col=next((x for x in ('time_balance','remaining_time','minutes') if x in cols),None)
                if not col: raise RuntimeError('No recognized balance column in users')
                local.execute(f'UPDATE users SET "{col}"=COALESCE("{col}",0)+? WHERE mac_address=?',(int(p['minutes']),mac))
            elif act=='DELETE_VOUCHER':
                if not table_cols(local,'vouchers'): raise RuntimeError('SQLite vouchers table not found')
                local.execute('DELETE FROM vouchers WHERE code=?',(code,))
            elif act=='CREATE_VOUCHER':
                if not table_cols(local,'vouchers'): raise RuntimeError('SQLite vouchers table not found')
                cols=table_cols(local,'vouchers'); code_col='code' if 'code' in cols else 'voucher_code'
                mins_col=next((x for x in ('time_minutes','minutes','duration') if x in cols),None)
                if not mins_col: raise RuntimeError('No recognized voucher duration column')
                local.execute(f'INSERT OR IGNORE INTO vouchers("{code_col}","{mins_col}") VALUES(?,?)',(code,int(p['minutes'])))
            else: raise RuntimeError('Unknown action '+act)
            local.commit(); sql(neon,"UPDATE vendo_commands SET status='EXECUTED',executed_at=NOW() WHERE id=:id",id=cmd['id'])
        except Exception as e:
            local.rollback(); print('command',cmd['id'],'failed:',e)
            sql(neon,"UPDATE vendo_commands SET status='FAILED',executed_at=NOW() WHERE id=:id",id=cmd['id'])

def push(neon, local):
    pending=rows(neon,"SELECT action,payload FROM vendo_commands WHERE vendo_id=:v AND status='PENDING'",v=VENDO_ID)
    blocked_macs={x['payload'].get('mac_address') for x in pending if x['action']=='DELETE_USER'}
    blocked_codes={x['payload'].get('code') for x in pending if x['action']=='DELETE_VOUCHER'}
    for r in local_rows(local,'transactions'):
        local_id=value(r,'local_id','id','transaction_id'); amount=value(r,'amount','total',default=0)
        if local_id is None: continue
        sql(neon,"INSERT INTO vendo_transactions(vendo_id,local_id,user_id,amount,minutes,created_at) VALUES(:v,:id,:u,:a,:m,:t) ON CONFLICT(vendo_id,local_id) DO UPDATE SET user_id=EXCLUDED.user_id,amount=EXCLUDED.amount,minutes=EXCLUDED.minutes,created_at=EXCLUDED.created_at",v=VENDO_ID,id=str(local_id),u=value(r,'user_id','mac_address'),a=amount,m=value(r,'minutes','time_minutes',default=0),t=value(r,'created_at','timestamp',default=datetime.now(timezone.utc)))
    for r in local_rows(local,'users'):
        mac=value(r,'mac_address','mac','mac_addr');
        if not mac or mac in blocked_macs: continue
        sql(neon,"INSERT INTO vendo_users(vendo_id,mac_address,time_balance,status,plan,updated_at) VALUES(:v,:mac,:bal,:status,:plan,NOW()) ON CONFLICT(vendo_id,mac_address) DO UPDATE SET time_balance=EXCLUDED.time_balance,status=EXCLUDED.status,plan=EXCLUDED.plan,updated_at=NOW()",v=VENDO_ID,mac=mac,bal=value(r,'time_balance','remaining_time','minutes',default=0),status=value(r,'status',default='active'),plan=value(r,'plan'))
    for r in local_rows(local,'vouchers'):
        code=value(r,'code','voucher_code');
        if not code or code in blocked_codes: continue
        sql(neon,"INSERT INTO vendo_vouchers(vendo_id,code,time_minutes,is_used,used_by,expires_at) VALUES(:v,:code,:m,:used,:by,:exp) ON CONFLICT(vendo_id,code) DO UPDATE SET time_minutes=EXCLUDED.time_minutes,is_used=EXCLUDED.is_used,used_by=EXCLUDED.used_by,expires_at=EXCLUDED.expires_at",v=VENDO_ID,code=code,m=value(r,'time_minutes','minutes','duration',default=0),used=bool(value(r,'is_used','used',default=False)),by=value(r,'used_by'),exp=value(r,'expires_at'))

def telemetry(neon):
    ping=None
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); s.settimeout(2); t=time.monotonic(); s.connect(('8.8.8.8',53)); ping=int((time.monotonic()-t)*1000); s.close()
    except OSError: pass
    out=subprocess.check_output(['df','-B1','/'],text=True).splitlines()[-1].split(); total=int(out[1]); used=int(out[2]); pct=float(out[4].rstrip('%'))
    try: temp=int(open('/sys/class/thermal/thermal_zone0/temp').read().strip())/1000
    except Exception: temp=None
    try:
        mem={k:int(v) for k,v in (line.split(':') for line in open('/proc/meminfo') if ':' in line)}; ram=round((1-mem['MemAvailable']/mem['MemTotal'])*100,1)
    except Exception: ram=None
    uptime=float(open('/proc/uptime').read().split()[0]); mounts=open('/proc/mounts').read(); rw=bool(re.search(r'\s/\s[^\n]*\brw[,)]',mounts))
    logs=subprocess.run(['dmesg'],capture_output=True,text=True).stdout.lower(); errors=any('mmc' in line and any(x in line for x in ('error','fail','timeout','i/o')) for line in logs.splitlines())
    health='Critical' if not rw else 'Warning' if errors or pct>=90 else 'Healthy'
    size=sql(neon,'SELECT pg_database_size(current_database()) / 1048576.0')[0][0]
    sql(neon,"INSERT INTO vendo_telemetry(vendo_id,ping_ms,wan_online,sd_used_gb,sd_total_gb,sd_used_percent,sd_health_status,neon_db_size_mb,cpu_temp_c,ram_used_percent,uptime_seconds,last_heartbeat) VALUES(:v,:p,:online,:used,:total,:pct,:health,:size,:temp,:ram,:up,NOW()) ON CONFLICT(vendo_id) DO UPDATE SET ping_ms=EXCLUDED.ping_ms,wan_online=EXCLUDED.wan_online,sd_used_gb=EXCLUDED.sd_used_gb,sd_total_gb=EXCLUDED.sd_total_gb,sd_used_percent=EXCLUDED.sd_used_percent,sd_health_status=EXCLUDED.sd_health_status,neon_db_size_mb=EXCLUDED.neon_db_size_mb,cpu_temp_c=EXCLUDED.cpu_temp_c,ram_used_percent=EXCLUDED.ram_used_percent,uptime_seconds=EXCLUDED.uptime_seconds,last_heartbeat=NOW()",v=VENDO_ID,p=ping,online=ping is not None,used=round(used/1e9,2),total=round(total/1e9,2),pct=pct,health=health,size=size,temp=temp,ram=ram,up=int(uptime))

def main():
    local=sqlite3.connect(DB_PATH); local.row_factory=sqlite3.Row
    try:
        neon=conn()
        try: run_commands(neon,local); push(neon,local); telemetry(neon)
        finally: neon.close()
    finally: local.close()
if __name__=='__main__': main()
