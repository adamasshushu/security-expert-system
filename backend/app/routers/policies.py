"""安全策略路由"""
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import timezone

from app.database import get_db
from app.models.base import SecurityPolicy, PolicyChangeLog, PolicyConflictCheck
from app.utils.auth import get_current_user

router = APIRouter(prefix="/api/policies", tags=["安全策略"])


class PolicyCreate(BaseModel):
    device_id: int
    name: str
    source_ip: str = None
    source_port: str = None
    destination_ip: str = None
    destination_port: str = None
    protocol: str = "tcp"
    action: str = "deny"
    priority: int = 0
    description: str = None

    class Config:
        populate_by_name = True


@router.get("")
async def list_policies(
    device_id: Optional[int] = None,
    action: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    query = select(SecurityPolicy)
    if device_id:
        query = query.where(SecurityPolicy.device_id == device_id)
    if action:
        query = query.where(SecurityPolicy.action == action)
    query = query.order_by(SecurityPolicy.priority)

    result = await db.execute(query)
    policies = result.scalars().all()

    return {
        "data": [
            {
                "id": p.id, "name": p.name, "device_id": p.device_id,
                "source_ip": p.source_ip, "destination_ip": p.destination_ip,
                "protocol": p.protocol, "action": p.action,
                "priority": p.priority, "is_active": p.is_active,
                "is_applied": p.is_applied,
            }
            for p in policies
        ],
        "total": len(policies),
    }


@router.post("")
async def create_policy(
    req: PolicyCreate,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") not in ("admin", "operator"):
        raise HTTPException(status_code=403)

    policy = SecurityPolicy(
        device_id=req.device_id, name=req.name,
        source_ip=req.source_ip, source_port=req.source_port,
        destination_ip=req.destination_ip, destination_port=req.destination_port,
        protocol=req.protocol, action=req.action,
        priority=req.priority, description=req.description,
        created_by=current_user["id"],
    )
    db.add(policy)
    await db.flush()

    # 冲突检测
    await _check_conflicts(db, policy)

    return {"id": policy.id, "name": policy.name, "message": "策略已创建"}


async def _check_conflicts(db: AsyncSession, new_policy: SecurityPolicy):
    """检测与现有策略的冲突"""
    result = await db.execute(
        select(SecurityPolicy)
        .where(
            SecurityPolicy.device_id == new_policy.device_id,
            SecurityPolicy.id != new_policy.id,
            SecurityPolicy.is_active == True,
        )
    )
    existing = result.scalars().all()

    for ep in existing:
        # 简化冲突检测: 相同五元组 + 不同动作 = 冲突
        if (
            ep.source_ip == new_policy.source_ip and
            ep.destination_ip == new_policy.destination_ip and
            ep.protocol == new_policy.protocol and
            ep.action != new_policy.action
        ):
            conflict = PolicyConflictCheck(
                policy_a_id=new_policy.id,
                policy_b_id=ep.id,
                conflict_type="opposite",
                description=f"策略 {new_policy.name} 与 {ep.name} 动作冲突",
                severity="high",
            )
            db.add(conflict)


@router.get("/conflicts")
async def list_conflicts(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    result = await db.execute(select(PolicyConflictCheck).order_by(PolicyConflictCheck.checked_at.desc()))
    conflicts = result.scalars().all()
    return {
        "data": [
            {
                "id": c.id, "policy_a_id": c.policy_a_id,
                "policy_b_id": c.policy_b_id,
                "conflict_type": c.conflict_type,
                "description": c.description,
                "severity": c.severity,
            }
            for c in conflicts
        ],
        "total": len(conflicts),
    }


@router.delete("/{policy_id}")
async def delete_policy(
    policy_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403)
    result = await db.execute(select(SecurityPolicy).where(SecurityPolicy.id == policy_id))
    policy = result.scalar_one_or_none()
    if not policy:
        raise HTTPException(status_code=404)
    await db.delete(policy)
    await db.flush()
    return {"message": "策略已删除"}
