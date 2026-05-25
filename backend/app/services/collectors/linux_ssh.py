"""
Linux SSH 无Agent采集器
========================
通过 SSH 远程采集 Linux 主机安全状态，无需安装客户端。
采集项: 进程/端口/登录日志/已安装包/文件完整性/ClamAV
"""
import json
import hashlib
import re
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timezone
from dataclasses import dataclass

import paramiko
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.base import (
    HostInfo, HostVulnerability, SuspiciousProcess,
    FileIntegrityEvent, HostLoginEvent, MalwareScanResult,
    HostAlert, CVERecord,
)


@dataclass
class ProcessInfo:
    pid: int
    ppid: int
    name: str
    exe_path: str
    cmdline: str
    user: str
    cpu_percent: float
    memory_mb: float


@dataclass
class ListeningPort:
    port: int
    protocol: str
    process_name: str
    pid: int


class LinuxSSHCollector:
    """
    Linux SSH 远程采集器 — 核心检测流程:
    1. 进程扫描 → 木马特征匹配 / 隐藏进程检测
    2. 端口监听 → C2通信检测 / 后门端口
    3. 登录日志 → 暴力破解 / 异常IP/时间
    4. 已安装包 → CVE 漏洞匹配
    5. 关键文件哈希 → 文件完整性 (passwd/shadow/crontab/ssh keys)
    6. ClamAV → 病毒扫描 (如果已安装)
    """

    # ===== 木马进程特征库 =====
    TROJAN_PATTERNS = [
        {"name": "常见挖矿程序", "pattern": r"(xmrig|minerd|cpuminer|ccminer|t-rex|phoenixminer)", "risk": "critical"},
        {"name": "反弹Shell", "pattern": r"(bash -i.*>&|/dev/tcp/|nc -e|python -c.*socket)", "risk": "critical"},
        {"name": "DDoS工具", "pattern": r"(slowloris|hping3|goldeneye|loic|hoic|pyloris)", "risk": "high"},
        {"name": "后门程序", "pattern": r"(backdoor|bind-shell|reverse-shell|webshell|shell\.php)", "risk": "critical"},
        {"name": "信息窃取", "pattern": r"(mimikatz|pwdump|fgdump|cewl|hydra|medusa)", "risk": "high"},
        {"name": "rootkit", "pattern": r"(\.hide|\.ko.*hide|syscall.*hook|adore-ng|knark|suckit)", "risk": "critical"},
        {"name": "可疑HTTP服务", "pattern": r"(python.*SimpleHTTP|node.*http-server|php -S)", "risk": "medium"},
        {"name": "Kerberoasting", "pattern": r"(GetUserSPNs|kerberoast|rubeus)", "risk": "high"},
    ]

    # ===== 后门端口 =====
    BACKDOOR_PORTS = {4444, 5555, 6666, 6667, 7777, 8888, 9999, 1337, 31337, 44444, 54321}

    # ===== 关键监控文件 =====
    CRITICAL_FILES = [
        "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers",
        "/etc/crontab", "/var/spool/cron/",
        "/root/.ssh/authorized_keys", "/etc/ssh/sshd_config",
        "/etc/hosts", "/etc/resolv.conf",
    ]

    def __init__(self, host: HostInfo, session: AsyncSession):
        self.host = host
        self.session = session
        self._ssh: Optional[paramiko.SSHClient] = None

    # ==================== 主采集流程 ====================

    async def collect_all(self) -> Dict:
        """全量采集一次，返回检测摘要"""
        try:
            await self._connect()
            summary = {
                "host_id": self.host.id,
                "processes": await self._scan_processes(),
                "ports": await self._scan_ports(),
                "logins": await self._scan_logins(),
                "vulnerabilities": await self._scan_vulnerabilities(),
                "file_integrity": await self._check_file_integrity(),
                "malware": await self._run_clamav(),
            }
            self._update_host_status("online")
            return summary
        except Exception as e:
            self._update_host_status("offline")
            return {"host_id": self.host.id, "error": str(e)}
        finally:
            self._disconnect()

    # ==================== 进程扫描 ====================

    async def _scan_processes(self) -> Dict:
        """扫描所有进程，检测木马特征"""
        output = self._run("ps aux --no-headers 2>/dev/null || ps aux")
        processes = self._parse_ps(output)
        suspicious = []

        for proc in processes:
            for rule in self.TROJAN_PATTERNS:
                full_text = f"{proc.name} {proc.exe_path} {proc.cmdline}"
                if re.search(rule["pattern"], full_text, re.IGNORECASE):
                    sp = SuspiciousProcess(
                        host_id=self.host.id,
                        pid=proc.pid, ppid=proc.ppid,
                        name=proc.name, exe_path=proc.exe_path,
                        cmdline=proc.cmdline, user=proc.user,
                        cpu_percent=proc.cpu_percent,
                        memory_mb=proc.memory_mb,
                        detection_rule=rule["name"],
                        risk_level=rule["risk"],
                        risk_reason=f"进程匹配特征: {rule['name']}",
                        detected_at=datetime.now(timezone.utc),
                    )
                    self.session.add(sp)
                    suspicious.append(sp)

                    # 生成告警
                    self.session.add(HostAlert(
                        host_id=self.host.id,
                        alert_type="process",
                        title=f"检测到可疑进程: {proc.name}",
                        description=f"PID {proc.pid} ({proc.exe_path}) 匹配规则「{rule['name']}」",
                        severity=rule["risk"],
                        source_table="suspicious_processes",
                    ))
                    break

        await self.session.flush()
        return {
            "total": len(processes),
            "suspicious": len(suspicious),
            "details": [{"pid": s.pid, "name": s.name, "rule": s.detection_rule} for s in suspicious],
        }

    # ==================== 端口扫描 ====================

    async def _scan_ports(self) -> Dict:
        """扫描监听端口，检测后门"""
        output = self._run("ss -tlnp 2>/dev/null || netstat -tlnp")
        ports = self._parse_ports(output)
        suspicious = []

        for port_info in ports:
            port = port_info.port
            if port in self.BACKDOOR_PORTS:
                sp = SuspiciousProcess(
                    host_id=self.host.id, pid=port_info.pid,
                    name=port_info.process_name, exe_path="",
                    cmdline="", user="root",
                    listening_ports=[{"port": port, "protocol": port_info.protocol}],
                    detection_rule="后门端口检测",
                    risk_level="critical",
                    risk_reason=f"监听已知后门端口 {port}",
                    detected_at=datetime.now(timezone.utc),
                )
                self.session.add(sp)
                suspicious.append(sp)

        return {"total": len(ports), "suspicious_ports": len(suspicious),
                "details": [f"{p.port}/{p.protocol} ({p.process_name})" for p in ports]}

    # ==================== 登录日志分析 ====================

    async def _scan_logins(self) -> Dict:
        """分析认证日志，检测暴力破解和异常登录"""
        # 失败登录
        failed = self._run("grep 'Failed password' /var/log/auth.log 2>/dev/null | tail -200 || true")
        failed_entries = self._parse_auth_failures(failed)

        # 按 IP 聚合
        ip_counts: Dict[str, int] = {}
        for entry in failed_entries:
            ip = entry.get("ip", "unknown")
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

        suspicious = []
        for ip, count in ip_counts.items():
            if count >= 5:
                event = HostLoginEvent(
                    host_id=self.host.id, username="multiple",
                    source_ip=ip, event_type="bruteforce",
                    auth_method="password", service="ssh",
                    failure_count=count, is_suspicious=True,
                    suspicion_reason=f"短时间内 {count} 次失败登录",
                    detected_at=datetime.now(timezone.utc),
                )
                self.session.add(event)
                suspicious.append(event)

                self.session.add(HostAlert(
                    host_id=self.host.id, alert_type="login",
                    title=f"SSH暴力破解检测: {ip}",
                    description=f"来源IP {ip} 在短时间内尝试 {count} 次失败登录",
                    severity="high",
                ))

        # 成功登录 — 检查异常时间/来源
        success = self._run("grep 'Accepted' /var/log/auth.log 2>/dev/null | tail -50 || true")
        now_hour = datetime.now().hour
        for line in success.split("\n"):
            if line and ("root" in line):
                # 非工作时间 root 登录
                if now_hour < 7 or now_hour > 22:
                    ip_match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
                    src_ip = ip_match.group(1) if ip_match else "unknown"
                    event = HostLoginEvent(
                        host_id=self.host.id, username="root",
                        source_ip=src_ip, event_type="success",
                        auth_method="password", service="ssh",
                        is_suspicious=True,
                        suspicion_reason=f"非工作时间 root 登录 ({now_hour}:00)",
                        detected_at=datetime.now(timezone.utc),
                    )
                    self.session.add(event)
                    suspicious.append(event)

        await self.session.flush()
        return {"failed_ips": len(ip_counts), "suspicious_logins": len(suspicious)}

    # ==================== 漏洞扫描 ====================

    async def _scan_vulnerabilities(self) -> Dict:
        """对比已安装包版本与 CVE 知识库"""
        # 获取已安装包列表（Ubuntu/Debian）
        packages = self._run("dpkg -l 2>/dev/null | grep '^ii' | awk '{print $2,$3}' || rpm -qa --queryformat '%{NAME} %{VERSION}\\n'")
        installed = {}
        for line in packages.split("\n"):
            parts = line.strip().split()
            if len(parts) >= 2:
                installed[parts[0].lower()] = parts[1]

        # 获取内核版本
        kernel = self._run("uname -r").strip()
        installed["linux"] = kernel

        # 匹配 CVE 知识库
        result = await self.session.execute(
            select(CVERecord).order_by(CVERecord.cvss_v3_score.desc()).limit(500)
        )
        cves = result.scalars().all()

        vulns = []
        for cve in cves:
            if not cve.affected_products:
                continue
            matched = False
            for product in cve.affected_products:
                product_str = str(product).lower()
                for pkg_name, pkg_ver in installed.items():
                    if pkg_name in product_str or product_str.split(":")[-1] in pkg_name:
                        hv = HostVulnerability(
                            host_id=self.host.id,
                            cve_id=cve.cve_id,
                            package_name=pkg_name,
                            installed_version=pkg_ver,
                            severity=cve.severity,
                            cvss_score=cve.cvss_v3_score,
                            description=cve.description,
                            is_exploitable=(cve.cvss_v3_score or 0) >= 7.0,
                            remediation=f"升级 {pkg_name} 到修复版本",
                            detected_at=datetime.now(timezone.utc),
                        )
                        self.session.add(hv)
                        vulns.append(hv)
                        matched = True
                        break
                if matched:
                    break

        if vulns:
            for v in vulns[:5]:
                self.session.add(HostAlert(
                    host_id=self.host.id, alert_type="vulnerability",
                    title=f"漏洞: {v.cve_id} ({v.severity})",
                    description=v.description[:200] if v.description else "",
                    severity=v.severity.lower() if v.severity else "high",
                ))

        await self.session.flush()
        return {"packages_scanned": len(installed), "vulnerabilities_found": len(vulns)}

    # ==================== 文件完整性检查 ====================

    async def _check_file_integrity(self) -> Dict:
        """检查关键文件哈希"""
        events = []
        for filepath in self.CRITICAL_FILES:
            if "*" in filepath or not filepath.startswith("/"):
                continue
            # 获取文件哈希
            result = self._run(f"test -f {filepath} && sha256sum {filepath} 2>/dev/null || echo 'NOT_FOUND'")
            if "NOT_FOUND" in result:
                continue
            parts = result.strip().split()
            if len(parts) >= 2:
                new_hash = parts[0]
                # 简单对比: 首次采集记录哈希供后续对比
                event = FileIntegrityEvent(
                    host_id=self.host.id, file_path=filepath,
                    event_type="baseline", new_hash=new_hash,
                    detected_at=datetime.now(timezone.utc),
                )
                self.session.add(event)
                events.append(event)

        await self.session.flush()
        return {"files_checked": len(events)}

    # ==================== ClamAV 病毒扫描 ====================

    async def _run_clamav(self) -> Dict:
        """运行 ClamAV 扫描（如果已安装）"""
        # 快速扫描关键目录
        output = self._run("which clamscan >/dev/null 2>&1 && clamscan -r --no-summary /tmp /var/tmp /dev/shm 2>/dev/null || echo 'CLAMAV_NOT_FOUND'")

        if "CLAMAV_NOT_FOUND" in output:
            return {"engine": "not_installed", "threats": 0}

        threats = []
        for line in output.split("\n"):
            if ": " in line and "FOUND" in line:
                parts = line.split(": ")
                file_path = parts[0].strip()
                threat_name = parts[1].replace("FOUND", "").strip()
                threat_type = self._classify_threat(threat_name)

                mr = MalwareScanResult(
                    host_id=self.host.id, scan_engine="clamav",
                    file_path=file_path, threat_name=threat_name,
                    threat_type=threat_type, action_taken="quarantined",
                    detected_at=datetime.now(timezone.utc),
                )
                self.session.add(mr)
                threats.append(mr)

                self.session.add(HostAlert(
                    host_id=self.host.id, alert_type="malware",
                    title=f"病毒检测: {threat_name}",
                    description=f"文件 {file_path} 被检测为 {threat_type}",
                    severity="critical" if threat_type in ("trojan", "rootkit", "ransomware") else "high",
                ))

        await self.session.flush()
        return {"engine": "clamav", "threats": len(threats)}

    # ==================== SSH 连接管理 ====================

    async def _connect(self):
        self._ssh = paramiko.SSHClient()
        self._ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self._ssh.connect(
            hostname=self.host.ssh_host or self.host.ip_address,
            port=self.host.ssh_port or 22,
            username=self.host.ssh_user or "root",
            key_filename=self.host.ssh_key_file or None,
            timeout=10,
        )

    def _disconnect(self):
        if self._ssh:
            self._ssh.close()
            self._ssh = None

    def _run(self, command: str) -> str:
        if not self._ssh:
            return ""
        try:
            stdin, stdout, stderr = self._ssh.exec_command(command, timeout=30)
            return stdout.read().decode("utf-8", errors="replace")
        except Exception as e:
            return f"ERROR: {e}"

    def _update_host_status(self, status: str):
        self.host.status = status
        if status == "online":
            self.host.agent_last_seen = datetime.now(timezone.utc)

    # ==================== 解析工具 ====================

    def _parse_ps(self, output: str) -> List[ProcessInfo]:
        processes = []
        for line in output.split("\n"):
            parts = line.split(None, 10)
            if len(parts) < 11:
                continue
            try:
                processes.append(ProcessInfo(
                    pid=int(parts[1]), ppid=int(parts[2]),
                    cpu_percent=float(parts[2]) if len(parts) > 2 else 0,
                    memory_mb=float(parts[3]) / 1024 if len(parts) > 3 else 0,
                    user=parts[0], name=parts[10].split()[0] if parts[10] else "",
                    exe_path=parts[10] if len(parts) > 10 else "",
                    cmdline=" ".join(parts[10:]) if len(parts) > 10 else "",
                ))
            except (ValueError, IndexError):
                continue
        return processes

    def _parse_ports(self, output: str) -> List[ListeningPort]:
        ports = []
        for line in output.split("\n"):
            if "LISTEN" not in line:
                continue
            match = re.search(r":(\d+)\s+.*?(?:users:.*?\"(.+?)\".*?pid=(\d+))?", line)
            if match:
                port = int(match.group(1))
                proc_name = match.group(2) or "unknown"
                pid = int(match.group(3)) if match.group(3) else 0
                proto = "tcp6" if "tcp6" in line else "tcp"
                ports.append(ListeningPort(port=port, protocol=proto,
                                           process_name=proc_name, pid=pid))
        return ports

    def _parse_auth_failures(self, output: str) -> List[Dict]:
        entries = []
        for line in output.split("\n"):
            ip_match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
            user_match = re.search(r"for (?:invalid user )?(\w+)", line)
            if ip_match:
                entries.append({
                    "ip": ip_match.group(1),
                    "user": user_match.group(1) if user_match else "unknown",
                })
        return entries

    def _classify_threat(self, name: str) -> str:
        name_lower = name.lower()
        if any(k in name_lower for k in ["trojan", "backdoor", "rat"]):
            return "trojan"
        if any(k in name_lower for k in ["rootkit", "kernel"]):
            return "rootkit"
        if any(k in name_lower for k in ["ransom", "encrypt"]):
            return "ransomware"
        if any(k in name_lower for k in ["adware", "pup", "potentially"]):
            return "adware"
        return "virus"
