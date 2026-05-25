"""拓扑管理路由"""
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.database import get_db
from app.models.base import Device, TopologyEdge
from app.utils.auth import get_current_user

router = APIRouter(prefix="/api/topology", tags=["网络拓扑"])


class EdgeCreate(BaseModel):
    source_id: int
    target_id: int
    source_port: str = None
    target_port: str = None
    link_type: str = "physical"
    bandwidth_mbps: int = None

    class Config:
        populate_by_name = True


@router.get("")
async def get_topology(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """获取完整拓扑数据（设备节点 + 连线）"""
    result = await db.execute(select(Device))
    devices = result.scalars().all()

    result = await db.execute(select(TopologyEdge))
    edges = result.scalars().all()

    source_names = {d.id: d.name for d in devices}

    return {
        "nodes": [
            {
                "id": d.id, "label": d.name, "type": d.device_type,
                "ip": d.ip_address, "status": d.status,
                "importance": d.importance,
                "x": d.pos_x or 0, "y": d.pos_y or 0,
            }
            for d in devices
        ],
        "edges": [
            {
                "id": e.id, "source": e.source_id, "target": e.target_id,
                "source_port": e.source_port, "target_port": e.target_port,
                "link_type": e.link_type, "status": e.status,
                "source_label": source_names.get(e.source_id, ""),
                "target_label": source_names.get(e.target_id, ""),
            }
            for e in edges
        ],
    }


@router.post("/edges")
async def add_edge(
    req: EdgeCreate,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") not in ("admin", "operator"):
        raise HTTPException(status_code=403)

    # 检查设备存在
    for did in (req.source_id, req.target_id):
        r = await db.execute(select(Device).where(Device.id == did))
        if not r.scalar_one_or_none():
            raise HTTPException(status_code=400, detail=f"设备 {did} 不存在")

    edge = TopologyEdge(
        source_id=req.source_id, target_id=req.target_id,
        source_port=req.source_port, target_port=req.target_port,
        link_type=req.link_type, bandwidth_mbps=req.bandwidth_mbps,
    )
    db.add(edge)
    await db.flush()
    return {"id": edge.id, "message": "连接已添加"}


@router.delete("/edges/{edge_id}")
async def delete_edge(
    edge_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403)
    result = await db.execute(select(TopologyEdge).where(TopologyEdge.id == edge_id))
    edge = result.scalar_one_or_none()
    if not edge:
        raise HTTPException(status_code=404)
    await db.delete(edge)
    await db.flush()
    return {"message": "连接已删除"}


@router.put("/devices/{device_id}/position")
async def update_device_position(
    device_id: int,
    x: float,
    y: float,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(status_code=404)
    device.pos_x = x
    device.pos_y = y
    await db.flush()
    return {"message": "位置已更新"}
