"""
Windows 主机安全 Agent
=====================
部署在 Windows 主机上，通过 REST API 推送安全数据到中心服务器。
采集项: 进程(签名验证)/端口/事件日志/Defender状态/补丁/启动项

部署方式:
1. 安装 Python 3.8+
2. pip install psutil requests pywin32
3. 配置 AGENT_SERVER_URL 和 AGENT_HOST_ID
4. 创建计划任务: schtasks /create /tn "SecurityAgent" /tr "python agent.py" /sc hourly
"""
import os
import sys
import json
import hashlib
import subprocess
import socket
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

import psutil

# ========== 配置 ==========
AGENT_SERVER_URL = os.environ.get("SECURITY_SERVER", "http://10.0.0.1:8007/api")
AGENT_HOST_ID = int(os.environ.get("AGENT_HOST_ID", "1"))
AGENT_SECRET = os.environ.get("AGENT_SECRET", "")

# ========== 木马特征库 ==========
TROJAN_PROCESS_PATTERNS = [
    {"name": "已知远控木马", "pattern": r"(njRAT|darkcomet|poisonivy|quasarrat|asyncrat|nanocore|orcus)", "risk": "critical"},
    {"name": "勒索软件", "pattern": r"(wannacry|ryuk|conti|revil|lockbit|maze|dharma)", "risk": "critical"},
    {"name": "挖矿程序", "pattern": r"(xmrig|minergate|nicehash|phoenixminer|trex\.exe)", "risk": "critical"},
    {"name": "键盘记录", "pattern": r"(keylogger|keylog|hook.*keyboard)", "risk": "high"},
    {"name": "凭证窃取", "pattern": r"(mimikatz|procdump.*lsass|sekurlsa|wdigest)", "risk": "critical"},
    {"name": "横向移动", "pattern": r"(psexec|wmiexec|smbexec|atexec)", "risk": "high"},
    {"name": "PowerShell下载执行", "pattern": r"(powershell.*IEX.*New-Object.*Net\.WebClient|Invoke-Expression.*WebClient)", "risk": "high"},
    {"name": "DLL劫持", "pattern": r"(\.dll.*temp|AppData.*\.dll|DLL.*Search.*Order)", "risk": "medium"},
    {"name": "可疑脚本", "pattern": r"(wscript|cscript|mshta|regsvr32.*scrobj)", "risk": "medium"},
]

SUSPICIOUS_PATHS = [
    r"C:\\Windows\\Temp\\", r"C:\\Users\\Public\\",
    r"AppData\\Local\\Temp\\", r"\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\",
]

SUSPICIOUS_PORTS = {4444, 5555, 6667, 7777, 8888, 9999, 1337, 31337, 44444}


class WindowsAgent:
    def __init__(self):
        self.hostname = socket.gethostname()
        self.timestamp = datetime.now(timezone.utc).isoformat()

    def collect_all(self) -> Dict:
        return {
            "host_id": AGENT_HOST_ID,
            "hostname": self.hostname,
            "timestamp": self.timestamp,
            "processes": self.scan_processes(),
            "ports": self.scan_ports(),
            "event_logs": self.scan_event_logs(),
            "defender": self.check_defender(),
            "patches": self.check_patches(),
            "startup_items": self.scan_startup(),
            "scheduled_tasks": self.scan_scheduled_tasks(),
        }

    # ========== 进程扫描 (含签名验证) ==========

    def scan_processes(self) -> Dict:
        suspicious = []
        all_procs = []

        for proc in psutil.process_iter(['pid', 'ppid', 'name', 'exe', 'cmdline', 'username', 'cpu_percent', 'memory_info']):
            try:
                info = proc.info
                exe_path = info['exe'] or ''
                cmdline = ' '.join(info['cmdline'] or [])
                name = info['name'] or ''

                proc_data = {
                    "pid": info['pid'], "ppid": info['ppid'],
                    "name": name, "exe_path": exe_path,
                    "user": info['username'], "cmdline": cmdline[:500],
                }
                all_procs.append(proc_data)

                # 1. 特征匹配
                for rule in TROJAN_PROCESS_PATTERNS:
                    if __import__('re').search(rule['pattern'], f"{name} {exe_path} {cmdline}", re.IGNORECASE):
                        suspicious.append({**proc_data, "rule": rule['name'], "risk": rule['risk']})
                        break

                # 2. 可疑路径检查
                for sp in SUSPICIOUS_PATHS:
                    if sp.lower() in exe_path.lower():
                        if proc_data not in suspicious:
                            suspicious.append({**proc_data, "rule": "可疑路径执行", "risk": "medium"})
                        break

                # 3. 无签名可执行文件
                if exe_path and exe_path.lower().endswith('.exe'):
                    sig_status = self._check_signature(exe_path)
                    if sig_status == "unsigned" and ("temp" in exe_path.lower() or "appdata" in exe_path.lower()):
                        if proc_data not in suspicious:
                            suspicious.append({**proc_data, "rule": "无签名临时目录可执行文件", "risk": "high"})

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        return {
            "total": len(all_procs),
            "suspicious": len(suspicious),
            "details": suspicious[:20],
        }

    def _check_signature(self, exe_path: str) -> str:
        """检查 PE 文件数字签名"""
        try:
            result = subprocess.run(
                ['powershell', '-Command',
                 f"Get-AuthenticodeSignature -FilePath '{exe_path}' | Select-Object -ExpandProperty Status"],
                capture_output=True, text=True, timeout=10,
            )
            status = result.stdout.strip()
            if status == "Valid":
                return "signed"
            elif status == "NotSigned":
                return "unsigned"
            return "invalid"
        except Exception:
            return "unknown"

    # ========== 端口扫描 ==========

    def scan_ports(self) -> Dict:
        suspicious = []
        all_ports = []

        for conn in psutil.net_connections(kind='inet'):
            if conn.status == 'LISTEN':
                port = conn.laddr.port
                proc_name = ""
                pid = conn.pid or 0
                try:
                    proc_name = psutil.Process(pid).name() if pid else ""
                except:
                    pass

                all_ports.append({"port": port, "protocol": "tcp", "process": proc_name, "pid": pid})

                if port in SUSPICIOUS_PORTS:
                    suspicious.append({"port": port, "process": proc_name, "rule": "后门端口"})

        return {"total": len(all_ports), "suspicious": len(suspicious), "details": suspicious}

    # ========== Windows 事件日志 ==========

    def scan_event_logs(self) -> Dict:
        """分析关键安全事件"""
        events = {
            "failed_logins": self._get_event_count("Security", 4625, 100),  # 失败登录
            "success_logins": self._get_event_count("Security", 4624, 100),  # 成功登录
            "privilege_escalation": self._get_event_count("Security", 4672, 50),  # 特权分配
            "account_created": self._get_event_count("Security", 4720, 20),  # 账户创建
            "audit_cleared": self._get_event_count("Security", 1102, 5),  # 审计日志清除
            "firewall_changes": self._get_event_count("Security", 4946, 20),  # 防火墙修改
        }

        suspicious = []
        if events.get("audit_cleared", 0) > 0:
            suspicious.append("审计日志被清除 — 可能的反取证行为")
        if events.get("failed_logins", 0) > 10:
            suspicious.append(f"大量失败登录: {events['failed_logins']} 次")

        return {**events, "suspicious": suspicious}

    def _get_event_count(self, log_name: str, event_id: int, limit: int) -> int:
        try:
            result = subprocess.run(
                ['powershell', '-Command',
                 f"Get-WinEvent -FilterHashtable @{{LogName='{log_name}';ID={event_id}}} -MaxEvents {limit} -ErrorAction SilentlyContinue | Measure-Object | Select-Object -ExpandProperty Count"],
                capture_output=True, text=True, timeout=30,
            )
            return int(result.stdout.strip() or 0)
        except Exception:
            return -1

    # ========== Windows Defender 状态 ==========

    def check_defender(self) -> Dict:
        try:
            result = subprocess.run(
                ['powershell', '-Command', "Get-MpComputerStatus | ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=30,
            )
            if result.stdout.strip():
                status = json.loads(result.stdout)
                return {
                    "antivirus_enabled": status.get("AntivirusEnabled", False),
                    "realtime_protection": status.get("RealTimeProtectionEnabled", False),
                    "last_scan": status.get("AntivirusSignatureLastUpdated", ""),
                    "threats_found": status.get("InitialScanResults", ""),
                }
        except Exception as e:
            return {"error": str(e)}
        return {"status": "unknown"}

    # ========== 补丁检查 ==========

    def check_patches(self) -> Dict:
        """检查缺失的关键补丁"""
        try:
            result = subprocess.run(
                ['powershell', '-Command',
                 "Get-HotFix | Select-Object HotFixID,InstalledOn,Description | ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=30,
            )
            patches = json.loads(result.stdout) if result.stdout.strip() else []
            if isinstance(patches, dict):
                patches = [patches]
            return {
                "installed_count": len(patches),
                "latest": patches[:3] if patches else [],
            }
        except Exception as e:
            return {"error": str(e)}

    # ========== 启动项检查 ==========

    def scan_startup(self) -> Dict:
        suspicious = []
        startup_paths = [
            os.path.expandvars(r"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            os.path.expandvars(r"%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
        ]
        items = []
        for sp in startup_paths:
            if os.path.exists(sp):
                for f in os.listdir(sp):
                    fp = os.path.join(sp, f)
                    items.append({"path": fp, "name": f})
                    if f.lower().endswith(('.exe', '.bat', '.ps1', '.vbs', '.js')):
                        if not self._check_signature(fp) == "signed":
                            suspicious.append({"path": fp, "name": f, "rule": "未签名启动项"})

        return {"total": len(items), "suspicious": len(suspicious), "details": suspicious}

    # ========== 计划任务 ==========

    def scan_scheduled_tasks(self) -> Dict:
        suspicious = []
        try:
            result = subprocess.run(
                ['schtasks', '/query', '/fo', 'CSV', '/v'],
                capture_output=True, text=True, timeout=30,
            )
            lines = result.stdout.strip().split('\n')[1:]
            for line in lines:
                if any(k in line.lower() for k in ['update', 'upgrade', 'chrome', 'firefox', 'edge', 'onedrive']):
                    parts = line.split('","')
                    task_name = parts[1] if len(parts) > 1 else ""
                    task_path = parts[7] if len(parts) > 7 else ""

                    # 检查从临时目录执行的任务
                    if "temp" in task_path.lower() or "appdata" in task_path.lower():
                        suspicious.append({"name": task_name.strip('"'), "path": task_path.strip('"'),
                                           "rule": "临时目录计划任务"})
        except Exception:
            pass

        return {"suspicious": len(suspicious), "details": suspicious}

    # ========== 数据推送 ==========

    def push_to_server(self, data: Dict) -> bool:
        try:
            import requests
            resp = requests.post(
                f"{AGENT_SERVER_URL}/hosts/{AGENT_HOST_ID}/collect",
                json=data,
                headers={"Authorization": f"Bearer {AGENT_SECRET}", "Content-Type": "application/json"},
                timeout=30,
            )
            return resp.status_code == 200
        except Exception as e:
            print(f"推送失败: {e}")
            return False


# ========== 主入口 ==========

if __name__ == "__main__":
    agent = WindowsAgent()
    print(f"[{agent.timestamp}] 开始采集 {agent.hostname}...")

    data = agent.collect_all()

    # 输出摘要
    procs = data['processes']
    ports = data['ports']
    logs = data['event_logs']
    print(f"  进程: {procs['total']} (可疑 {procs['suspicious']})")
    print(f"  端口: {ports['total']} (可疑 {ports['suspicious']})")
    print(f"  登录失败: {logs.get('failed_logins', '?')}")
    print(f"  Defender: {data['defender'].get('antivirus_enabled', '?')}")

    # 推送
    if AGENT_SERVER_URL and AGENT_HOST_ID:
        success = agent.push_to_server(data)
        print(f"  推送: {'OK' if success else 'FAILED'}")
    else:
        print("  跳过推送 (未配置 AGENT_SERVER_URL)")
        # 本地保存
        with open(f"agent_report_{int(time.time())}.json", "w") as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)
