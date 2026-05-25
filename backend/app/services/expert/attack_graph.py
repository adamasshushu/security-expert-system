"""
攻击图生成器
============
基于网络拓扑 + 设备漏洞 + MITRE ATT&CK 生成攻击图
每个节点 = (设备, 漏洞, 攻击技术) 的组合
每条边 = 攻击者可利用的转移路径

算法:
1. 从外网入口开始 BFS
2. 每个节点检查: 设备上存在哪些漏洞
3. 漏洞是否允许横向移动/提权
4. 递归直到到达高价值目标
"""
from typing import List, Dict, Set, Tuple, Optional
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.base import (
    Device, TopologyEdge, CVERecord,
    AttackGraphNode, AttackGraphEdge, AttackTechnique,
)
from app.config import settings


class AttackGraphGenerator:
    """攻击图自动生成器"""

    # CVE 到 ATT&CK 技术的映射 (简化版)
    CVE_TO_ATTACK: Dict[str, List[str]] = {
        "privilege_escalation": ["T1068", "T1055"],
        "remote_code_execution": ["T1203", "T1210"],
        "authentication_bypass": ["T1078", "T1133"],
        "information_disclosure": ["T1083", "T1046"],
        "denial_of_service": ["T1498", "T1499"],
        "sql_injection": ["T1190"],
        "xss": ["T1189"],
        "path_traversal": ["T1005"],
        "buffer_overflow": ["T1203"],
    }

    def __init__(self, session: AsyncSession):
        self.session = session
        self._devices: Dict[int, Device] = {}
        self._edges: List[TopologyEdge] = []
        self._cves: Dict[str, CVERecord] = {}
        self._adj: Dict[int, List[int]] = defaultdict(list)

    async def generate(self, version: str = None) -> Tuple[List[AttackGraphNode], List[AttackGraphEdge]]:
        """
        生成完整攻击图。
        返回 (节点列表, 边列表)
        """
        if not version:
            version = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

        # 清除旧版本
        await self._clean_old_version(version)

        # 1. 加载数据
        await self._load_topology()

        # 2. 识别入口节点 (外网可达设备)
        entry_nodes = self._identify_entry_points()

        # 3. BFS 生成攻击路径
        nodes: List[AttackGraphNode] = []
        edges: List[AttackGraphEdge] = []
        node_map: Dict[str, AttackGraphNode] = {}  # key = f"{device_id}:{cve_id}:{tech_id}"

        # 创建入口节点
        for dev_id in entry_nodes:
            attacker_node = AttackGraphNode(
                graph_version=version,
                node_type="attacker",
                label="外部攻击者",
                risk_score=0,
            )
            nodes.append(attacker_node)

            # 为入口设备的漏洞创建节点
            dev_vulns = await self._get_device_vulnerabilities(dev_id)
            for cve_id, cve in dev_vulns.items():
                attack_techs = self._infer_attack_techniques(cve)
                for tech_id in attack_techs:
                    vuln_node = self._create_vuln_node(
                        version, dev_id, cve, tech_id
                    )
                    key = f"{dev_id}:{cve_id}:{tech_id}"
                    if key not in node_map:
                        nodes.append(vuln_node)
                        node_map[key] = vuln_node


            # 先持久化所有节点，再创建边（节点 ID 需要 flush 后才能获取）
            for n in nodes:
                self.session.add(n)
            await self.session.flush()

            # 边: attacker → 漏洞节点
            for dev_id in entry_nodes:
                dev_vulns = await self._get_device_vulnerabilities(dev_id)
                for cve_id, cve in dev_vulns.items():
                    attack_techs = self._infer_attack_techniques(cve)
                    for tech_id in attack_techs:
                        key = f"{dev_id}:{cve_id}:{tech_id}"
                        vuln_node = node_map.get(key)
                        if vuln_node:
                            edges.append(AttackGraphEdge(
                                graph_version=version,
                                source_id=attacker_node.id,
                                target_id=vuln_node.id,
                                edge_type="exploit",
                                probability=cve.exploitability_score or 0.5,
                                attack_vector=f"{cve_id}",
                            ))

            # BFS
            await self._bfs_generate(
                version, dev_id, nodes, edges, node_map,
                depth=1, visited=set(),
            )

        # 4. 持久化（节点已在上面 flush，这里只 flush 边）
        if edges:
            for e in edges:
                if e.source_id and e.target_id:
                    self.session.add(e)
            await self.session.flush()

        return nodes, edges

    async def _bfs_generate(
        self,
        version: str,
        device_id: int,
        nodes: List[AttackGraphNode],
        edges: List[AttackGraphEdge],
        node_map: Dict[str, AttackGraphNode],
        depth: int,
        visited: Set[int],
    ):
        """BFS 递归生成攻击路径"""
        if depth > settings.ATTACK_GRAPH_MAX_DEPTH or device_id in visited:
            return

        visited.add(device_id)
        neighbors = self._adj.get(device_id, [])

        # 第一步: 创建所有新节点
        new_nodes = []  # (node, neighbor_id)
        for neighbor_id in neighbors:
            if neighbor_id in visited:
                continue

            pivot_node = AttackGraphNode(
                graph_version=version, node_type="pivot",
                device_id=neighbor_id,
                label=self._devices.get(neighbor_id, Device(name=f"设备{neighbor_id}")).name,
                risk_score=50,
            )
            nodes.append(pivot_node)
            new_nodes.append((pivot_node, neighbor_id))

            neighbor_vulns = await self._get_device_vulnerabilities(neighbor_id)
            for cve_id, cve in neighbor_vulns.items():
                techs = self._infer_attack_techniques(cve)
                for tech_id in techs:
                    key = f"{neighbor_id}:{cve_id}:{tech_id}"
                    if key in node_map:
                        continue
                    vuln_node = self._create_vuln_node(version, neighbor_id, cve, tech_id)
                    nodes.append(vuln_node)
                    node_map[key] = vuln_node
                    new_nodes.append((vuln_node, neighbor_id))

        # 刷新获取 ID
        for n, _ in new_nodes:
            self.session.add(n)
        await self.session.flush()

        # 第二步: 创建边
        # 找当前设备对应的 pivot/lateral 节点
        prev_node = None
        for n in nodes:
            if n.device_id == device_id and n.node_type in ("pivot", "vulnerability"):
                if not prev_node or n.node_type == "pivot":
                    prev_node = n

        for pivot_node, neighbor_id in new_nodes:
            # 边: prev → pivot
            if prev_node and pivot_node.node_type == "pivot":
                edges.append(AttackGraphEdge(
                    graph_version=version,
                    source_id=prev_node.id, target_id=pivot_node.id,
                    edge_type="pivot", probability=0.8,
                    attack_vector="lateral_movement",
                ))

        # 边: pivot → vuln (每个 neighbor)
        for neighbor_id in neighbors:
            if neighbor_id in visited:
                continue
            # 找到此 neighbor 的 pivot 节点
            pivot_node = None
            for n in reversed(nodes):
                if n.device_id == neighbor_id and n.node_type == "pivot":
                    pivot_node = n
                    break
            if not pivot_node:
                continue

            neighbor_vulns = await self._get_device_vulnerabilities(neighbor_id)
            for cve_id, cve in neighbor_vulns.items():
                techs = self._infer_attack_techniques(cve)
                for tech_id in techs:
                    key = f"{neighbor_id}:{cve_id}:{tech_id}"
                    vuln_node = node_map.get(key)
                    if vuln_node:
                        edges.append(AttackGraphEdge(
                            graph_version=version,
                            source_id=pivot_node.id, target_id=vuln_node.id,
                            edge_type="exploit",
                            probability=cve.exploitability_score or 0.3,
                            attack_vector=cve_id,
                        ))

        # 递归
        for neighbor_id in neighbors:
            await self._bfs_generate(
                version, neighbor_id, nodes, edges, node_map,
                depth + 1, visited,
            )

    # ==================== 辅助方法 ====================

    async def _load_topology(self):
        """加载设备和拓扑"""
        result = await self.session.execute(select(Device))
        self._devices = {d.id: d for d in result.scalars().all()}

        result = await self.session.execute(select(TopologyEdge))
        self._edges = list(result.scalars().all())

        for edge in self._edges:
            self._adj[edge.source_id].append(edge.target_id)
            self._adj[edge.target_id].append(edge.source_id)

        # 加载 CVE 缓存
        result = await self.session.execute(
            select(CVERecord).limit(1000)
        )
        self._cves = {c.cve_id: c for c in result.scalars().all()}

    def _identify_entry_points(self) -> List[int]:
        """识别外网入口设备 — 处于拓扑边缘或有公网IP"""
        entry = []
        for dev_id, dev in self._devices.items():
            # 防火墙/路由器通常是入口
            if dev.device_type in ("h3c_firewall", "sangfor_firewall", "h3c_router"):
                entry.append(dev_id)
        return entry

    async def _get_device_vulnerabilities(self, device_id: int) -> Dict[str, CVERecord]:
        """获取设备关联的CVE漏洞"""
        device = self._devices.get(device_id)
        if not device:
            return {}

        # 按厂商 + 型号匹配 CVE
        matched = {}
        for cve_id, cve in self._cves.items():
            affected = cve.affected_products or []
            for product in affected:
                product_str = str(product).lower()
                if device.vendor and device.vendor.lower() in product_str:
                    matched[cve_id] = cve
                    break
                if device.model and device.model.lower() in product_str:
                    matched[cve_id] = cve
                    break
        return matched

    def _infer_attack_techniques(self, cve: CVERecord) -> List[str]:
        """从 CVE 推断可能的 ATT&CK 技术"""
        techniques = []
        desc_lower = (cve.description or "").lower()

        for attack_type, tech_ids in self.CVE_TO_ATTACK.items():
            if attack_type.replace("_", " ") in desc_lower:
                techniques.extend(tech_ids)
                break

        # 有明确 CWE 的尝试匹配
        if cve.cwe_ids:
            for cwe in cve.cwe_ids:
                cwe_str = str(cwe).lower()
                if "79" in cwe_str:  # XSS
                    techniques.append("T1189")
                elif "89" in cwe_str:  # SQLi
                    techniques.append("T1190")
                elif "22" in cwe_str:  # Path Traversal
                    techniques.append("T1005")
                elif "119" in cwe_str:  # Buffer Overflow
                    techniques.append("T1203")
                elif "287" in cwe_str:  # Auth Bypass
                    techniques.append("T1078")

        if not techniques:
            techniques.append("T1210")  # 默认: 漏洞利用

        return techniques[:3]

    def _create_vuln_node(
        self, version: str, device_id: int,
        cve: CVERecord, tech_id: str,
    ) -> AttackGraphNode:
        return AttackGraphNode(
            graph_version=version,
            node_type="vulnerability",
            device_id=device_id,
            cve_id=cve.cve_id,
            attack_technique_id=tech_id,
            label=f"{cve.cve_id} ({cve.severity or '?'})",
            risk_score=(cve.cvss_v3_score or 50),
            exploitability_score=cve.exploitability_score,
            impact_score=cve.impact_score,
        )

    async def _clean_old_version(self, new_version: str):
        """清理旧版本攻击图"""
        # 仅保留最新 3 个版本
        result = await self.session.execute(
            select(AttackGraphNode.graph_version).distinct().order_by(
                AttackGraphNode.graph_version.desc()
            ).limit(10)
        )
        versions = [r[0] for r in result.all()]
        versions_to_remove = versions[3:]  # 保留最新3个

        for v in versions_to_remove:
            result = await self.session.execute(
                select(AttackGraphNode).where(AttackGraphNode.graph_version == v)
            )
            for node in result.scalars().all():
                await self.session.delete(node)
        await self.session.flush()
