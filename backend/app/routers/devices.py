"""设备管理路由"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.database import get_db
from app.models.base import Device, DeviceInterface
from app.utils.auth import get_current_user
from app.utils.security import validate_ip, validate_device_type

router = APIRouter(prefix="/api/devices", tags=["设备管理"])


class DeviceCreate(BaseModel):
    name: str
    ip_address: str
    device_type: str
    vendor: str = None
    model: str = None
    snmp_community: str = None
    snmp_version: str = "v2c"
    ssh_username: str = None
    ssh_password: str = None
    importance: int = 1
    location: str = None

    class Config:
        populate_by_name = True
        extra = "ignore"


@router.get("")
async def list_devices(
    device_type: Optional[str] = None,
    status: Optional[str] = None,
    keyword: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    query = select(Device)
    if device_type:
        query = query.where(Device.device_type == device_type)
    if status:
        query = query.where(Device.status == status)
    if keyword:
        query = query.where(Device.name.contains(keyword))
    query = query.order_by(Device.importance.desc(), Device.id)

    result = await db.execute(query)
    all_devs = result.scalars().all()
    total = len(all_devs)
    start = (page - 1) * page_size
    page_devs = all_devs[start:start + page_size]

    return {
        "data": [
            {
                "id": d.id, "name": d.name, "ip_address": d.ip_address,
                "device_type": d.device_type, "vendor": d.vendor,
                "model": d.model, "status": d.status,
                "importance": d.importance, "location": d.location,
                "last_seen": str(d.last_seen) if d.last_seen else None,
            }
            for d in page_devs
        ],
        "total": total, "page": page, "page_size": page_size,
    }


@router.post("")
async def create_device(
    req: DeviceCreate,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") not in ("admin", "operator"):
        raise HTTPException(status_code=403, detail="无权限")

    if not validate_ip(req.ip_address):
        raise HTTPException(status_code=400, detail="无效的 IP 地址")
    if not validate_device_type(req.device_type):
        raise HTTPException(status_code=400, detail=f"不支持的设备类型: {req.device_type}")

    device = Device(
        name=req.name, ip_address=req.ip_address,
        device_type=req.device_type, vendor=req.vendor,
        model=req.model, snmp_community=req.snmp_community,
        snmp_version=req.snmp_version,
        ssh_username=req.ssh_username, ssh_password=req.ssh_password,
        importance=req.importance, location=req.location,
    )
    db.add(device)
    await db.flush()
    return {"id": device.id, "name": device.name, "message": "设备已添加"}


@router.get("/{device_id}")
async def get_device_detail(
    device_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(status_code=404, detail="设备不存在")

    # 接口
    result = await db.execute(
        select(DeviceInterface).where(DeviceInterface.device_id == device_id)
    )
    interfaces = result.scalars().all()

    return {
        "id": device.id, "name": device.name,
        "ip_address": device.ip_address, "mac": device.mac_address,
        "device_type": device.device_type, "vendor": device.vendor,
        "model": device.model, "firmware": device.firmware_version,
        "status": device.status, "importance": device.importance,
        "location": device.location,
        "interfaces": [
            {"name": i.name, "status": i.status, "ip": i.ip_address,
             "in_bps": i.in_traffic_bps, "out_bps": i.out_traffic_bps}
            for i in interfaces
        ],
    }


@router.delete("/{device_id}")
async def delete_device(
    device_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="仅管理员可删除")
    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(status_code=404)
    await db.delete(device)
    await db.flush()
    return {"message": "设备已删除"}
