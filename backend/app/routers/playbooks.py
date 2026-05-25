"""应急预案 & 知识库路由"""
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.database import get_db
from app.models.base import Playbook, PlaybookExecution
from app.utils.auth import get_current_user

router = APIRouter(prefix="/api/playbooks", tags=["应急预案"])


class PlaybookCreate(BaseModel):
    name: str
    description: str = None
    steps: List[dict]
    severity_level: str = "high"
    is_auto_execute: bool = False
    approval_required: bool = True
    trigger_condition: str = None

    class Config:
        populate_by_name = True


@router.get("")
async def list_playbooks(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    result = await db.execute(select(Playbook).order_by(Playbook.id))
    playbooks = result.scalars().all()
    return {
        "data": [
            {
                "id": p.id, "name": p.name, "description": p.description,
                "steps": p.steps, "severity_level": p.severity_level,
                "is_auto_execute": p.is_auto_execute,
                "approval_required": p.approval_required,
            }
            for p in playbooks
        ]
    }


@router.post("")
async def create_playbook(
    req: PlaybookCreate,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") not in ("admin", "operator"):
        raise HTTPException(status_code=403)

    playbook = Playbook(
        name=req.name, description=req.description,
        steps=req.steps, severity_level=req.severity_level,
        is_auto_execute=req.is_auto_execute,
        approval_required=req.approval_required,
        trigger_condition=req.trigger_condition,
        created_by=current_user["id"],
    )
    db.add(playbook)
    await db.flush()
    return {"id": playbook.id, "name": playbook.name, "message": "预案已创建"}


@router.get("/executions")
async def list_executions(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    result = await db.execute(
        select(PlaybookExecution).order_by(PlaybookExecution.created_at.desc()).limit(50)
    )
    execs = result.scalars().all()
    return {
        "data": [
            {
                "id": e.id, "playbook_id": e.playbook_id,
                "status": e.status, "triggered_by_alert_id": e.triggered_by_alert_id,
                "result_summary": e.result_summary,
                "started_at": str(e.started_at) if e.started_at else None,
                "completed_at": str(e.completed_at) if e.completed_at else None,
            }
            for e in execs
        ]
    }
