"""
专家系统 API — 根因分析 / 攻击路径预测 / 自动响应
"""
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.utils.auth import get_current_user
from app.services.expert.causal_reasoning import CausalReasoningEngine
from app.services.expert.attack_graph import AttackGraphGenerator
from app.services.alerts.noise_reducer import AlertNoiseReducer

router = APIRouter(prefix="/api/expert", tags=["专家系统"])


# ========== 请求模型 ==========

class RootCauseRequest(BaseModel):
    alert_ids: List[int]
    max_hypotheses: int = 3


class AttackPathRequest(BaseModel):
    compromised_device_ids: List[int]
    max_paths: int = 5


class AutoResponseRequest(BaseModel):
    alert_id: int
    auto_execute: bool = False


# ========== 根因分析 ==========

@router.post("/root-cause")
async def analyze_root_cause(
    req: RootCauseRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
    因果推理: 给定告警集群，推理最可能根因。
    
    算法:
    1. 按时间排序告警
    2. 计算因果强度 (时间衰减 + 拓扑距离 + 攻击链匹配)
    3. 匹配历史案例
    4. 生成证据链与处置建议
    """
    engine = CausalReasoningEngine(db)
    hypotheses = await engine.analyze_root_cause(
        req.alert_ids, req.max_hypotheses
    )

    return {
        "hypotheses": [
            {
                "root_cause_alert_id": h.root_cause_alert_id,
                "explanation": h.explanation,
                "confidence": h.confidence,
                "affected_alerts": h.affected_alerts,
                "evidence_chain": h.evidence_chain,
                "recommended_actions": h.recommended_actions,
            }
            for h in hypotheses
        ],
        "total_alerts_analyzed": len(req.alert_ids),
    }


# ========== 攻击路径预测 ==========

@router.post("/attack-paths")
async def predict_attack_paths(
    req: AttackPathRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
    攻击路径预测: 从已攻陷设备 BFS 搜索可达高价值目标。
    
    基于攻击图 (设备拓扑 + CVE漏洞 + MITRE ATT&CK) 计算:
    - 可到达的目标设备
    - 每条路径的攻击技术序列
    - 成功概率
    """
    # 确保攻击图是最新的
    generator = AttackGraphGenerator(db)
    await generator.generate()

    # 预测攻击路径
    engine = CausalReasoningEngine(db)
    paths = await engine.predict_attack_paths(
        req.compromised_device_ids, req.max_paths
    )

    return {
        "attack_paths": [
            {
                "nodes": p.nodes,
                "techniques": p.techniques,
                "probability": p.total_probability,
                "risk_level": p.risk_level,
                "description": p.description,
            }
            for p in paths
        ],
        "compromised_devices": req.compromised_device_ids,
    }


# ========== 自动响应 ==========

@router.post("/auto-response")
async def trigger_auto_response(
    req: AutoResponseRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
    自动响应: 基于告警自动推荐/执行应急预案。
    
    流程:
    1. 加载告警详情
    2. 匹配应急预案
    3. 检查自动执行权限
    4. 返回执行计划
    """
    from sqlalchemy import select
    from app.models.base import Alert, Playbook, PlaybookExecution

    # 加载告警
    result = await db.execute(select(Alert).where(Alert.id == req.alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="告警不存在")

    # 匹配预案
    result = await db.execute(
        select(Playbook)
        .where(Playbook.severity_level == alert.severity)
        .order_by(Playbook.id)
        .limit(3)
    )
    playbooks = result.scalars().all()

    matched = []
    for pb in playbooks:
        executed = False
        if req.auto_execute and pb.is_auto_execute and not pb.approval_required:
            execution = PlaybookExecution(
                playbook_id=pb.id,
                triggered_by_alert_id=alert.id,
                status="approved" if not pb.approval_required else "pending",
                created_at=alert.triggered_at,
            )
            db.add(execution)
            await db.flush()
            executed = True

        matched.append({
            "playbook_id": pb.id,
            "name": pb.name,
            "description": pb.description,
            "is_auto_execute": pb.is_auto_execute,
            "approval_required": pb.approval_required,
            "steps": pb.steps,
            "executed": executed,
        })

    return {
        "alert_id": req.alert_id,
        "alert_severity": alert.severity,
        "matched_playbooks": matched,
        "auto_execute_requested": req.auto_execute,
    }


# ========== 告警降噪 ==========

@router.post("/reduce-noise")
async def reduce_alert_noise(
    alert_ids: List[int] = None,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
    告警降噪处理:
    1. 检测告警风暴并自动抑制
    2. 关联聚合
    3. 动态调整严重度
    """
    reducer = AlertNoiseReducer(db)

    # 1. 噪声检测
    suppressed = await reducer.detect_noise_storm()

    # 2. 关联聚合
    if alert_ids:
        groups = await reducer.correlate_alerts(alert_ids)
    else:
        groups = {}

    return {
        "suppressed_alerts": suppressed,
        "suppressed_count": len(suppressed),
        "correlation_groups": {k: len(v) for k, v in groups.items()},
    }


# ========== 攻击图刷新 ==========

@router.post("/attack-graph/refresh")
async def refresh_attack_graph(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """手动刷新攻击图"""
    if current_user.get("role") not in ("admin", "operator"):
        raise HTTPException(status_code=403, detail="无权限")

    generator = AttackGraphGenerator(db)
    nodes, edges = await generator.generate()

    return {
        "message": "攻击图已刷新",
        "nodes_count": len(nodes),
        "edges_count": len(edges),
        "graph_version": nodes[0].graph_version if nodes else None,
    }
