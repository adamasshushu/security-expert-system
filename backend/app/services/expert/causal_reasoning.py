"""
专家系统核心 — 因果推理引擎
===========================
功能:
1. 因果图构建: 设备→漏洞→攻击技术→影响
2. 根因分析: 给定告警集群，推理最可能根因
3. 攻击路径预测: 从已攻陷节点 BFS 搜索可达目标
4. 处置建议生成: 结合知识库推荐响应措施

算法:
- 贝叶斯网络推理 (基于历史案例的条件概率)
- LLM 增强的因果链补全
"""
import json
import math
from typing import Optional, Dict, List, Any, Tuple
from collections import defaultdict
from dataclasses import dataclass, field

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.base import (
    Device, Alert, SecurityCase, CVERecord,
    AttackGraphNode, AttackGraphEdge, AttackTechnique,
)
from app.config import settings


@dataclass
class RootCauseHypothesis:
    """根因假设"""
    root_cause_alert_id: int
    explanation: str
    confidence: float  # 0-1
    affected_alerts: List[int]
    evidence_chain: List[str]
    recommended_actions: List[str]


@dataclass
class AttackPath:
    """攻击路径"""
    nodes: List[int]  # 设备ID序列
    techniques: List[str]  # ATT&CK 技术
    total_probability: float
    risk_level: str  # critical/high/medium/low
    description: str


class CausalReasoningEngine:
    """
    因果推理引擎 — 混合贝叶斯网络 + LLM 推理
    """

    def __init__(self, session: AsyncSession):
        self.session = session
        self._case_cache: List[Dict] = []
        self._cve_cache: Dict[str, Dict] = {}
        self._technique_cache: Dict[str, Dict] = {}

    # ==================== 根因分析 ====================

    async def analyze_root_cause(
        self, alert_ids: List[int], max_hypotheses: int = 3
    ) -> List[RootCauseHypothesis]:
        """
        给定一组告警ID，推理最可能的根因。
        
        算法:
        1. 加载告警详情
        2. 按时间排序，最早的告警优先作为根因候选
        3. 查询历史相似案例
        4. 计算因果强度 (时间差 + 拓扑距离 + 攻击链匹配度)
        5. LLM 验证因果链合理性
        """
        # 1. 加载告警
        alerts = await self._load_alerts(alert_ids)
        if not alerts:
            return []

        # 2. 按时间排序
        alerts.sort(key=lambda a: a.get("triggered_at", ""))

        hypotheses = []

        for candidate in alerts[:5]:  # 最早 5 个作为候选
            # 3. 计算因果强度
            causal_strength = await self._compute_causal_strength(
                candidate, alerts
            )

            # 4. 查找历史案例
            similar_cases = await self._find_similar_cases(candidate)

            # 5. 生成证据链
            evidence = await self._build_evidence_chain(candidate, alerts)

            # 6. 推荐处置
            actions = await self._recommend_actions(candidate, similar_cases)

            # 综合置信度: 因果强度 × 历史匹配度
            history_boost = min(len(similar_cases) / 5, 0.3)
            confidence = min(causal_strength + history_boost, 1.0)

            hypotheses.append(RootCauseHypothesis(
                root_cause_alert_id=candidate["id"],
                explanation=await self._generate_explanation(candidate, evidence),
                confidence=round(confidence, 3),
                affected_alerts=[a["id"] for a in alerts if a["id"] != candidate["id"]],
                evidence_chain=evidence,
                recommended_actions=actions,
            ))

        # 6. LLM 验证 (如果置信度接近，用 LLM 排序)
        if len(hypotheses) > 1:
            hypotheses.sort(key=lambda h: h.confidence, reverse=True)
            hypotheses = await self._llm_rerank_hypotheses(hypotheses[:max_hypotheses])

        return hypotheses[:max_hypotheses]

    async def _compute_causal_strength(
        self, candidate: Dict, all_alerts: List[Dict]
    ) -> float:
        """计算候选根因的因果强度"""
        score = 0.0
        triggers = 0.0

        for alert in all_alerts:
            if alert["id"] == candidate["id"]:
                continue

            # 时间衰减 — 越远的告警因果关系越弱
            time_diff = self._time_diff_minutes(
                candidate.get("triggered_at"),
                alert.get("triggered_at"),
            )
            if time_diff and time_diff > 0:
                time_factor = math.exp(-time_diff / 30)  # 30分钟半衰期
            else:
                time_factor = 0.1

            # 拓扑距离 — 同设备/相邻设备关系更强
            topo_factor = await self._topology_similarity(
                candidate["device_id"], alert["device_id"]
            )

            # 攻击链匹配 — 告警类型是否在同一攻击阶段链条上
            attack_chain_factor = await self._attack_chain_match(
                candidate, alert
            )

            pair_score = time_factor * 0.4 + topo_factor * 0.3 + attack_chain_factor * 0.3
            score += pair_score
            triggers += 1

        return score / max(triggers, 1)

    async def _topology_similarity(self, device_a: Optional[int], device_b: Optional[int]) -> float:
        """计算两个设备在拓扑中的距离（归一化到0-1）"""
        if device_a == device_b:
            return 1.0
        if not device_a or not device_b:
            return 0.1

        # BFS 计算最短路径距离
        distance = await self._bfs_distance(device_a, device_b)
        if distance is None:
            return 0.05
        return max(0, 1 - distance / 10)  # 10跳以上 = 0

    async def _bfs_distance(self, src: int, dst: int) -> Optional[int]:
        """BFS 计算拓扑最短路径"""
        from app.models.base import TopologyEdge
        result = await self.session.execute(
            select(TopologyEdge)
        )
        edges = result.scalars().all()

        # 构建邻接表
        adj = defaultdict(set)
        for edge in edges:
            adj[edge.source_id].add(edge.target_id)
            adj[edge.target_id].add(edge.source_id)

        if src not in adj or dst not in adj:
            return None

        visited = {src}
        queue = [(src, 0)]
        while queue:
            node, dist = queue.pop(0)
            if node == dst:
                return dist
            for neighbor in adj[node]:
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, dist + 1))

        return None

    async def _attack_chain_match(self, a: Dict, b: Dict) -> float:
        """检查两个告警是否在同一攻击链条上"""
        stages = [a.get("attack_stage"), b.get("attack_stage")]
        # 定义攻击链顺序
        chain_order = [
            "initial_access", "execution", "persistence",
            "privilege_escalation", "defense_evasion",
            "credential_access", "discovery", "lateral_movement",
            "collection", "exfiltration", "command_and_control", "impact"
        ]
        try:
            idx_a = chain_order.index(stages[0]) if stages[0] else -1
            idx_b = chain_order.index(stages[1]) if stages[1] else -1
            if idx_a >= 0 and idx_b >= 0:
                gap = abs(idx_b - idx_a)
                return 1.0 if gap <= 2 else max(0, 1 - gap / 10)
        except ValueError:
            pass
        return 0.2

    async def _find_similar_cases(self, alert: Dict) -> List[Dict]:
        """查找历史相似案例"""
        result = await self.session.execute(
            select(SecurityCase)
            .where(SecurityCase.attack_type == alert.get("attack_stage"))
            .limit(5)
        )
        cases = result.scalars().all()
        return [
            {
                "title": c.title,
                "root_cause": c.root_cause,
                "solution": c.solution,
            }
            for c in cases
        ]

    async def _build_evidence_chain(self, root: Dict, alerts: List[Dict]) -> List[str]:
        """构建证据链"""
        chain = [f"🔴 根因告警: [{root['severity']}] {root['title']} (设备 {root.get('device_id')})"]
        for a in alerts:
            if a["id"] != root["id"]:
                time_diff = self._time_diff_minutes(root.get("triggered_at"), a.get("triggered_at"))
                chain.append(
                    f"  └─ {time_diff}分钟后 → [{a['severity']}] {a['title']} (设备 {a.get('device_id')})"
                )
        return chain

    async def _recommend_actions(self, alert: Dict, similar_cases: List[Dict]) -> List[str]:
        """生成处置建议"""
        actions = []
        severity = alert.get("severity", "")

        if severity == "critical":
            actions.append("🚨 立即隔离受影响设备")
            actions.append("📢 通知安全团队负责人")
        elif severity == "high":
            actions.append("🔍 深度排查设备日志")
            actions.append("🛡️ 启用临时防护策略")
        else:
            actions.append("📊 持续监控 30 分钟")

        # 从历史案例中提取解决方案
        for case in similar_cases[:2]:
            if case.get("solution"):
                actions.append(f"💡 参考案例「{case['title']}」: {case['solution'][:80]}")

        return actions

    async def _generate_explanation(self, candidate: Dict, evidence: List[str]) -> str:
        """生成根因分析解释"""
        return f"根因设备 {candidate.get('device_id')} 触发 {candidate['title']}，" + \
               f"引发了后续 {len(evidence)-1} 个关联告警。" + \
               f"建议优先排查该设备。"

    async def _llm_rerank_hypotheses(self, hypotheses: List[RootCauseHypothesis]) -> List[RootCauseHypothesis]:
        """LLM 重排序假设（保持原序，如有冲突调整）"""
        # TODO: 集成 Ollama LLM 进行因果链验证
        return hypotheses

    # ==================== 攻击路径预测 ====================

    async def predict_attack_paths(
        self, compromised_device_ids: List[int], max_paths: int = 5
    ) -> List[AttackPath]:
        """
        从已攻陷设备出发，BFS 搜索可到达的高价值目标。
        利用攻击图边表示的可利用漏洞和攻击技术。
        """
        # 1. 加载攻击图
        result = await self.session.execute(
            select(AttackGraphNode)
        )
        nodes = {n.id: n for n in result.scalars().all()}

        result = await self.session.execute(
            select(AttackGraphEdge)
        )
        edges = result.scalars().all()

        # 构建邻接表
        adj = defaultdict(list)
        for edge in edges:
            adj[edge.source_id].append(edge)

        # 建立 device_id → attack_graph_node_id 映射
        device_to_node = {}
        for nid, node in nodes.items():
            if node.device_id:
                if node.device_id not in device_to_node or node.node_type == "pivot":
                    device_to_node[node.device_id] = nid

        paths = []
        visited_paths = set()

        for dev_id in compromised_device_ids:
            start_node_id = device_to_node.get(dev_id)
            if not start_node_id:
                continue

            # BFS
            queue = [([start_node_id], [], 1.0)]  # (path_nodes, techniques, prob)
            while queue and len(paths) < max_paths * 2:
                path_nodes, techniques, prob = queue.pop(0)
                current = path_nodes[-1]

                if len(path_nodes) > settings.ATTACK_GRAPH_MAX_DEPTH:
                    continue

                for edge in adj.get(current, []):
                    next_node = edge.target_id
                    if next_node in path_nodes:
                        continue

                    new_path = tuple(path_nodes + [next_node])
                    if new_path in visited_paths:
                        continue
                    visited_paths.add(new_path)

                    new_techniques = techniques + ([edge.attack_vector] if edge.attack_vector else [])
                    new_prob = prob * max(edge.probability or 0.01, 0.01)

                    # 叶子节点 → 记录路径 (pivot 节点或高风险漏洞)
                    target_node = nodes.get(next_node)
                    if target_node and target_node.risk_score and target_node.risk_score >= 50:
                        paths.append(AttackPath(
                            nodes=list(new_path),
                            techniques=new_techniques,
                            total_probability=round(new_prob, 4),
                            risk_level=self._calc_risk_level(new_prob, target_node.risk_score),
                            description=await self._describe_attack_path(new_path, nodes),
                        ))

                    queue.append((list(new_path), new_techniques, new_prob))

        paths.sort(key=lambda p: p.total_probability, reverse=True)
        return paths[:max_paths]

    def _calc_risk_level(self, prob: float, target_risk: float) -> str:
        score = prob * target_risk
        if score > 50:
            return "critical"
        if score > 30:
            return "high"
        if score > 15:
            return "medium"
        return "low"

    async def _describe_attack_path(self, path: List[int], nodes: Dict) -> str:
        """描述攻击路径"""
        steps = []
        for i, nid in enumerate(path):
            node = nodes.get(nid)
            if node:
                step = f"{i+1}. {node.label or f'设备{node.device_id}'}"
                if node.cve_id:
                    step += f" [通过 {node.cve_id}]"
                steps.append(step)
        return " → ".join(steps)

    # ==================== 工具方法 ====================

    async def _load_alerts(self, alert_ids: List[int]) -> List[Dict]:
        result = await self.session.execute(
            select(Alert).where(Alert.id.in_(alert_ids))
        )
        alerts = result.scalars().all()
        return [
            {
                "id": a.id,
                "device_id": a.device_id,
                "title": a.title,
                "severity": a.severity,
                "attack_stage": a.attack_stage,
                "triggered_at": str(a.triggered_at) if a.triggered_at else None,
                "correlation_group": a.correlation_group,
            }
            for a in alerts
        ]

    @staticmethod
    def _time_diff_minutes(t1: Optional[str], t2: Optional[str]) -> Optional[float]:
        if not t1 or not t2:
            return None
        from datetime import datetime
        try:
            d1 = datetime.fromisoformat(t1.replace("Z", "+00:00"))
            d2 = datetime.fromisoformat(t2.replace("Z", "+00:00"))
            return abs((d2 - d1).total_seconds()) / 60
        except (ValueError, TypeError):
            return None
