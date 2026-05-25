"""知识库路由 — CVE / MITRE ATT&CK 查询"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.utils.auth import get_current_user
from app.config import settings
from app.services.knowledge.syncer import KnowledgeBase, CVESyncer, MITREATTACKSyncer

router = APIRouter(prefix="/api/knowledge", tags=["知识库"])


@router.get("/cves")
async def search_cves(
    keyword: Optional[str] = None,
    severity: Optional[str] = None,
    vendor: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    kb = KnowledgeBase(db)
    cves = await kb.search_cves(keyword=keyword, severity=severity, vendor=vendor, limit=limit)
    return {
        "data": [
            {
                "cve_id": c.cve_id, "description": (c.description or "")[:200],
                "severity": c.severity, "cvss_score": c.cvss_v3_score,
                "exploitability_score": c.exploitability_score,
            }
            for c in cves
        ],
        "total": len(cves),
    }


@router.get("/cves/{cve_id}")
async def get_cve_detail(
    cve_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    kb = KnowledgeBase(db)
    cve = await kb.get_cve_by_id(cve_id)
    if not cve:
        return {"error": "CVE not found"}

    return {
        "cve_id": cve.cve_id,
        "description": cve.description,
        "severity": cve.severity,
        "cvss_v3_score": cve.cvss_v3_score,
        "cvss_v3_vector": cve.cvss_v3_vector,
        "attack_vector": cve.attack_vector,
        "attack_complexity": cve.attack_complexity,
        "exploitability_score": cve.exploitability_score,
        "impact_score": cve.impact_score,
        "cwe_ids": cve.cwe_ids,
        "affected_products": cve.affected_products,
        "published_date": str(cve.published_date) if cve.published_date else None,
    }


@router.get("/attck")
async def search_techniques(
    tactic: Optional[str] = None,
    keyword: Optional[str] = None,
    limit: int = Query(50, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    kb = KnowledgeBase(db)
    techniques = await kb.search_techniques(tactic=tactic, keyword=keyword, limit=limit)
    return {
        "data": [
            {
                "technique_id": t.technique_id,
                "name": t.name,
                "tactic": t.tactic,
                "description": (t.description or "")[:200],
                "mitigation": (t.mitigation or "")[:200],
            }
            for t in techniques
        ],
        "total": len(techniques),
    }


@router.get("/device/{device_id}/vulnerabilities")
async def get_device_vulnerabilities(
    device_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """获取设备关联的CVE漏洞"""
    from app.models.base import Device
    from sqlalchemy import select

    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalar_one_or_none()
    if not device:
        return {"error": "设备不存在"}

    kb = KnowledgeBase(db)
    cves = await kb.get_vulnerabilities_for_device(
        vendor=device.vendor or "", model=device.model
    )

    return {
        "device_id": device_id,
        "device_name": device.name,
        "vendor": device.vendor,
        "model": device.model,
        "vulnerabilities": [
            {
                "cve_id": c.cve_id, "severity": c.severity,
                "cvss_score": c.cvss_v3_score,
                "description": (c.description or "")[:150],
            }
            for c in cves
        ],
        "total": len(cves),
    }


@router.post("/sync/cve")
async def sync_cve_knowledge(
    full_sync: bool = False,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """手动触发 CVE 同步"""
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="仅管理员可触发同步")

    syncer = CVESyncer(db)
    stats = await syncer.sync(full_sync=full_sync)
    return {"message": "CVE同步完成", "stats": stats}


@router.post("/sync/attck")
async def sync_attack_knowledge(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """手动触发 MITRE ATT&CK 同步"""
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="仅管理员可触发同步")

    syncer = MITREATTACKSyncer(db)
    stats = await syncer.sync()
    return {"message": "ATT&CK同步完成", "stats": stats}


# ========== 存储配置 ==========

@router.get("/storage/status")
async def get_storage_status(
    current_user: dict = Depends(get_current_user),
):
    """查看知识库存储配置状态"""
    from app.services.knowledge.storage import get_storage
    storage = get_storage()
    backend_type = type(storage).__name__

    info = {"backend": backend_type}
    if backend_type == "LocalStorage":
        info["path"] = str(storage.base_path)
        info["exists"] = storage.base_path.exists()
        # 统计文件数
        cve_files = await storage.list("cve/")
        attack_files = await storage.list("attack/")
        history_files = await storage.list("sync_history/")
        info["files"] = {
            "cve_exports": len([f for f in cve_files if f.endswith('.json') or f.endswith('.gz')]),
            "attack_exports": len([f for f in attack_files if f.endswith('.json') or f.endswith('.gz')]),
            "sync_history": len([f for f in history_files if f.endswith('.json')]),
        }
    elif backend_type == "S3Storage":
        info["endpoint"] = storage.endpoint or "AWS S3"
        info["bucket"] = storage.bucket
        info["region"] = storage.region

    info["auto_sync"] = {
        "enabled": settings.KB_AUTO_SYNC_ENABLED,
        "hour": settings.KB_AUTO_SYNC_HOUR,
    }

    return info


@router.post("/sync/run")
async def run_full_sync(
    full_sync: bool = False,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """执行完整知识库同步 (CVE + ATT&CK + 导出)"""
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="仅管理员可执行同步")

    from app.services.knowledge.auto_sync import run_kb_sync
    stats = await run_kb_sync(full_sync=full_sync)
    return {"message": "知识库同步完成", "stats": stats}


# ========== 存储配置更新 ==========

class StorageConfigUpdate(BaseModel):
    backend: str = "local"       # local / s3 / minio
    local_path: str = ""          # 本地路径 (backend=local 时)
    s3_endpoint: str = ""         # S3/MinIO 地址
    s3_bucket: str = ""           # 桶名
    s3_access_key: str = ""       # Access Key
    s3_secret_key: str = ""       # Secret Key
    s3_region: str = "us-east-1"  # 区域
    auto_sync_enabled: bool = True
    auto_sync_hour: int = 3       # 每天几点同步


@router.post("/storage/config")
async def update_storage_config(
    req: StorageConfigUpdate,
    current_user: dict = Depends(get_current_user),
):
    """更新知识库存储配置 (运行时, 重启后需重新设置)"""
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="仅管理员可修改存储配置")

    from app.config import settings
    from app.services.knowledge.storage import reset_storage, get_storage

    # 更新运行时配置
    settings.KB_STORAGE_BACKEND = req.backend
    settings.KB_LOCAL_PATH = req.local_path or settings.KB_LOCAL_PATH
    settings.KB_S3_ENDPOINT = req.s3_endpoint
    settings.KB_S3_BUCKET = req.s3_bucket or settings.KB_S3_BUCKET
    settings.KB_S3_ACCESS_KEY = req.s3_access_key
    settings.KB_S3_SECRET_KEY = req.s3_secret_key
    settings.KB_S3_REGION = req.s3_region or settings.KB_S3_REGION
    settings.KB_AUTO_SYNC_ENABLED = req.auto_sync_enabled
    settings.KB_AUTO_SYNC_HOUR = req.auto_sync_hour

    # 重置存储实例使其重新初始化
    await reset_storage()
    storage = get_storage()

    # 验证存储可用性
    backend_type = type(storage).__name__
    test_key = "_config_test"
    try:
        await storage.save(test_key, b"ok")
        await storage.delete(test_key)
        status = "ok"
    except Exception as e:
        status = f"error: {e}"

    return {
        "status": status,
        "backend": backend_type,
        "configured": {
            "backend": req.backend,
            "local_path": settings.KB_LOCAL_PATH if req.backend == "local" else None,
            "s3_endpoint": settings.KB_S3_ENDPOINT if req.backend != "local" else None,
            "s3_bucket": settings.KB_S3_BUCKET if req.backend != "local" else None,
        },
        "auto_sync": {
            "enabled": settings.KB_AUTO_SYNC_ENABLED,
            "hour": settings.KB_AUTO_SYNC_HOUR,
        },
    }
