"""主机安全 API"""
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.database import get_db
from app.models.base import (
    HostInfo, HostVulnerability, SuspiciousProcess,
    FileIntegrityEvent, HostLoginEvent, MalwareScanResult, HostAlert,
)
from app.utils.auth import get_current_user
from app.utils.security import validate_ip, validate_hostname

router = APIRouter(prefix="/api/hosts", tags=["主机安全"])


class HostCreate(BaseModel):
    hostname: str
    ip_address: str
    os_type: str = "linux"
    ssh_host: str = None
    ssh_port: int = 22
    ssh_user: str = "root"
    importance: int = 2

    class Config:
        populate_by_name = True
        extra = "ignore"


@router.get("")
async def list_hosts(
    os_type: Optional[str] = None,
    status: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    query = select(HostInfo)
    if os_type:
        query = query.where(HostInfo.os_type == os_type)
    if status:
        query = query.where(HostInfo.status == status)
    query = query.order_by(HostInfo.importance.desc())

    result = await db.execute(query)
    hosts = result.scalars().all()

    return {
        "data": [
            {
                "id": h.id, "hostname": h.hostname, "ip_address": h.ip_address,
                "os_type": h.os_type, "os_version": h.os_version,
                "status": h.status, "importance": h.importance,
                "agent_last_seen": str(h.agent_last_seen) if h.agent_last_seen else None,
            }
            for h in hosts
        ],
        "total": len(hosts),
    }


@router.post("")
async def create_host(
    req: HostCreate,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") not in ("admin", "operator"):
        raise HTTPException(status_code=403, detail="无权限")

    if not validate_hostname(req.hostname):
        raise HTTPException(status_code=400, detail="无效的主机名格式")
    if not validate_ip(req.ip_address):
        raise HTTPException(status_code=400, detail="无效的 IP 地址")
    if req.os_type not in ("linux", "windows"):
        raise HTTPException(status_code=400, detail="系统类型仅支持 linux/windows")

    host = HostInfo(
        hostname=req.hostname, ip_address=req.ip_address,
        os_type=req.os_type, ssh_host=req.ssh_host or req.ip_address,
        ssh_port=req.ssh_port, ssh_user=req.ssh_user,
        importance=req.importance,
    )
    db.add(host)
    await db.flush()
    return {"id": host.id, "message": "主机已添加"}


@router.post("/{host_id}/collect")
async def trigger_collection(
    host_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """触发 Linux SSH 全量采集"""
    result = await db.execute(select(HostInfo).where(HostInfo.id == host_id))
    host = result.scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=404, detail="主机不存在")
    if host.os_type != "linux":
        raise HTTPException(status_code=400, detail="仅支持 Linux SSH 采集")

    from app.services.collectors.linux_ssh import LinuxSSHCollector
    collector = LinuxSSHCollector(host, db)
    summary = await collector.collect_all()
    await db.commit()
    return summary


@router.post("/{host_id}/agent-report")
async def receive_agent_report(
    host_id: int,
    report: dict,
    db: AsyncSession = Depends(get_db),
):
    """接收 Windows Agent 推送的数据"""
    result = await db.execute(select(HostInfo).where(HostInfo.id == host_id))
    host = result.scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=404, detail="主机不存在")

    processes = report.get("processes", {})
    event_logs = report.get("event_logs", {})
    defender = report.get("defender", {})

    # 处理可疑进程
    for sp in processes.get("details", []):
        proc = SuspiciousProcess(
            host_id=host_id, pid=sp.get("pid", 0), name=sp.get("name", ""),
            exe_path=sp.get("exe_path", ""), cmdline=sp.get("cmdline", ""),
            user=sp.get("user", ""),
            detection_rule=sp.get("rule", ""),
            risk_level=sp.get("risk", "medium"),
            risk_reason=f"Windows Agent 检测: {sp.get('rule', '')}",
            detected_at=host.agent_last_seen,
        )
        db.add(proc)
        db.add(HostAlert(
            host_id=host_id, alert_type="process",
            title=f"可疑进程: {sp.get('name', '')}",
            description=f"匹配规则「{sp.get('rule', '')}」",
            severity=sp.get("risk", "medium"),
        ))

    # Defender 状态
    if not defender.get("antivirus_enabled"):
        db.add(HostAlert(
            host_id=host_id, alert_type="malware",
            title="Windows Defender 已关闭",
            description="实时保护未启用",
            severity="critical",
        ))

    # 更新主机状态
    host.status = "online"
    from datetime import datetime as dt, timezone as tz
    host.agent_last_seen = dt.now(tz.utc)
    host.os_version = defender.get("engine_version", host.os_version)

    await db.flush()
    await db.commit()
    return {"message": "数据已接收", "processes": len(processes.get("details", []))}


# ========== 可疑进程 ==========

@router.get("/{host_id}/processes")
async def get_host_processes(
    host_id: int,
    risk_level: Optional[str] = None,
    resolved: Optional[bool] = False,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    query = select(SuspiciousProcess).where(SuspiciousProcess.host_id == host_id)
    if risk_level:
        query = query.where(SuspiciousProcess.risk_level == risk_level)
    if not resolved:
        query = query.where(SuspiciousProcess.resolved == False)
    query = query.order_by(SuspiciousProcess.detected_at.desc()).limit(limit)

    result = await db.execute(query)
    procs = result.scalars().all()

    return {
        "data": [
            {
                "id": p.id, "pid": p.pid, "name": p.name,
                "exe_path": p.exe_path, "cmdline": p.cmdline,
                "user": p.user, "risk_level": p.risk_level,
                "risk_reason": p.risk_reason, "detection_rule": p.detection_rule,
                "signature_status": p.signature_status,
                "listening_ports": p.listening_ports,
                "outbound_connections": p.outbound_connections,
                "detected_at": str(p.detected_at) if p.detected_at else None,
                "resolved": p.resolved,
            }
            for p in procs
        ],
        "total": len(procs),
    }


# ========== 病毒/木马 ==========

@router.get("/{host_id}/malware")
async def get_host_malware(
    host_id: int,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    result = await db.execute(
        select(MalwareScanResult)
        .where(MalwareScanResult.host_id == host_id)
        .order_by(MalwareScanResult.detected_at.desc())
        .limit(limit)
    )
    scans = result.scalars().all()

    return {
        "data": [
            {
                "id": s.id, "file_path": s.file_path,
                "threat_name": s.threat_name, "threat_type": s.threat_type,
                "scan_engine": s.scan_engine, "action_taken": s.action_taken,
                "detected_at": str(s.detected_at) if s.detected_at else None,
            }
            for s in scans
        ],
        "total": len(scans),
    }


# ========== 登录事件 ==========

@router.get("/{host_id}/logins")
async def get_host_logins(
    host_id: int,
    event_type: Optional[str] = None,
    is_suspicious: Optional[bool] = None,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    query = select(HostLoginEvent).where(HostLoginEvent.host_id == host_id)
    if event_type:
        query = query.where(HostLoginEvent.event_type == event_type)
    if is_suspicious is not None:
        query = query.where(HostLoginEvent.is_suspicious == is_suspicious)
    query = query.order_by(HostLoginEvent.detected_at.desc()).limit(limit)

    result = await db.execute(query)
    logins = result.scalars().all()

    return {
        "data": [
            {
                "id": l.id, "username": l.username,
                "source_ip": l.source_ip, "event_type": l.event_type,
                "auth_method": l.auth_method, "service": l.service,
                "failure_count": l.failure_count,
                "is_suspicious": l.is_suspicious,
                "suspicion_reason": l.suspicion_reason,
                "detected_at": str(l.detected_at) if l.detected_at else None,
            }
            for l in logins
        ],
        "total": len(logins),
    }


# ========== 告警汇总 ==========

@router.get("/alerts")
async def list_host_alerts(
    host_id: Optional[int] = None,
    severity: Optional[str] = None,
    alert_type: Optional[str] = None,
    status: Optional[str] = "open",
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    query = select(HostAlert)
    if host_id:
        query = query.where(HostAlert.host_id == host_id)
    if severity:
        query = query.where(HostAlert.severity == severity)
    if alert_type:
        query = query.where(HostAlert.alert_type == alert_type)
    if status:
        query = query.where(HostAlert.status == status)
    query = query.order_by(HostAlert.triggered_at.desc()).limit(limit)

    result = await db.execute(query)
    alerts = result.scalars().all()

    return {
        "data": [
            {
                "id": a.id, "host_id": a.host_id,
                "alert_type": a.alert_type, "title": a.title,
                "description": a.description, "severity": a.severity,
                "status": a.status,
                "triggered_at": str(a.triggered_at) if a.triggered_at else None,
            }
            for a in alerts
        ],
        "total": len(alerts),
    }


# ========== 漏洞查询 ==========

@router.get("/{host_id}/vulnerabilities")
async def get_host_vulns(
    host_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    result = await db.execute(
        select(HostVulnerability)
        .where(HostVulnerability.host_id == host_id)
        .order_by(HostVulnerability.cvss_score.desc())
        .limit(100)
    )
    vulns = result.scalars().all()

    return {
        "data": [
            {
                "cve_id": v.cve_id, "package": v.package_name,
                "installed": v.installed_version, "fixed": v.fixed_version,
                "severity": v.severity, "cvss": v.cvss_score,
                "exploitable": v.is_exploitable,
            }
            for v in vulns
        ],
        "total": len(vulns),
    }
