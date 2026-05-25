"""告警管理路由"""
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime, timezone

from app.database import get_db
from app.models.base import Alert, AlertRule
from app.utils.auth import get_current_user

router = APIRouter(prefix="/api/alerts", tags=["告警管理"])


@router.get("")
async def list_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = "open",
    device_id: Optional[int] = None,
    is_root_cause: Optional[bool] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    query = select(Alert)
    if severity:
        query = query.where(Alert.severity == severity)
    if status:
        query = query.where(Alert.status == status)
    if device_id:
        query = query.where(Alert.device_id == device_id)
    if is_root_cause is not None:
        query = query.where(Alert.is_root_cause == is_root_cause)

    query = query.order_by(Alert.triggered_at.desc())

    result = await db.execute(query)
    all_alerts = result.scalars().all()
    total = len(all_alerts)
    start = (page - 1) * page_size

    return {
        "data": [
            {
                "id": a.id, "title": a.title, "severity": a.severity,
                "status": a.status, "device_id": a.device_id,
                "metric_name": a.metric_name, "metric_value": a.metric_value,
                "correlation_group": a.correlation_group,
                "is_root_cause": a.is_root_cause,
                "attack_stage": a.attack_stage,
                "triggered_at": str(a.triggered_at) if a.triggered_at else None,
            }
            for a in all_alerts[start:start + page_size]
        ],
        "total": total, "page": page, "page_size": page_size,
    }


@router.post("/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") not in ("admin", "operator", "analyst"):
        raise HTTPException(status_code=403, detail="无权限操作告警")
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404)
    alert.status = "acknowledged"
    alert.acknowledged_at = datetime.now(timezone.utc)
    alert.acknowledged_by = current_user["id"]
    await db.flush()
    return {"message": "告警已确认"}


@router.post("/{alert_id}/resolve")
async def resolve_alert(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") not in ("admin", "operator", "analyst"):
        raise HTTPException(status_code=403, detail="无权限操作告警")
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404)
    alert.status = "resolved"
    alert.resolved_at = datetime.now(timezone.utc)
    alert.resolved_by = current_user["id"]
    await db.flush()
    return {"message": "告警已解决"}


# ========== 告警规则 ==========

@router.get("/rules")
async def list_alert_rules(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    result = await db.execute(select(AlertRule).order_by(AlertRule.id))
    rules = result.scalars().all()
    return {
        "data": [
            {
                "id": r.id, "name": r.name, "metric_name": r.metric_name,
                "operator": r.operator, "threshold": r.threshold,
                "severity": r.severity, "is_active": r.is_active,
                "cooldown_minutes": r.cooldown_minutes,
            }
            for r in rules
        ]
    }


class RuleCreate(BaseModel):
    name: str
    metric_name: str
    operator: str
    threshold: float
    severity: str = "warning"
    cooldown_minutes: int = 5
    device_type_filter: str = None

    class Config:
        populate_by_name = True


@router.post("/rules")
async def create_alert_rule(
    req: RuleCreate,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") not in ("admin", "operator"):
        raise HTTPException(status_code=403)
    rule = AlertRule(
        name=req.name, metric_name=req.metric_name,
        operator=req.operator, threshold=req.threshold,
        severity=req.severity, cooldown_minutes=req.cooldown_minutes,
        device_type_filter=req.device_type_filter,
    )
    db.add(rule)
    await db.flush()
    return {"id": rule.id, "message": "规则已创建"}
