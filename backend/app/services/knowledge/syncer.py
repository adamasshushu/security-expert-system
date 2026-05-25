"""
知识库管理 — NVD CVE + MITRE ATT&CK 本地同步
===========================================
功能:
1. NVD CVE 2.0 API 全量增量同步
2. MITRE ATT&CK STIX 数据导入
3. 本地检索与关联查询
"""
import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Optional

import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.base import CVERecord, AttackTechnique
from app.config import settings


class CVESyncer:
    """NVD CVE 同步器"""

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    PAGE_SIZE = 2000  # NVD 最大每页

    def __init__(self, session: AsyncSession):
        self.session = session
        self._client: Optional[httpx.AsyncClient] = None

    async def sync(self, full_sync: bool = False) -> Dict[str, int]:
        """
        同步 CVE 数据。
        full_sync=True: 全量同步 (首次使用)
        full_sync=False: 增量同步 (最近 24h)
        """
        self._client = httpx.AsyncClient(timeout=60)
        stats = {"created": 0, "updated": 0, "errors": 0}

        try:
            if full_sync:
                await self._full_sync(stats)
            else:
                await self._incremental_sync(stats)
        finally:
            await self._client.aclose()

        return stats

    async def _full_sync(self, stats: Dict[str, int]):
        """全量同步 — 从最近修改的 CVE 开始"""
        print(f"[CVE同步] 开始全量同步...")
        start_index = 0
        total_results = None

        while total_results is None or start_index < total_results:
            try:
                data = await self._fetch_page(start_index)
                if data is None:
                    break

                total_results = data.get("totalResults", 0)
                vulnerabilities = data.get("vulnerabilities", [])

                for vuln in vulnerabilities:
                    await self._process_cve(vuln.get("cve", {}), stats)

                start_index += len(vulnerabilities)
                print(f"[CVE同步] 进度: {start_index}/{total_results}")

                # 限速: NVD API 限制 5 req/30s (无 API Key)
                if not settings.NVD_API_KEY:
                    await asyncio.sleep(6)

            except Exception as e:
                stats["errors"] += 1
                print(f"[CVE同步] 错误: {e}")
                await asyncio.sleep(10)

        print(f"[CVE同步] 全量同步完成: 新增 {stats['created']}, 更新 {stats['updated']}")

    async def _incremental_sync(self, stats: Dict[str, int]):
        """增量同步 — 最近 24 小时修改的 CVE"""
        since = datetime.now(timezone.utc) - timedelta(
            hours=settings.CVE_SYNC_INTERVAL_HOURS
        )
        print(f"[CVE同步] 增量同步 (since {since.isoformat()[:19]})")

        start_index = 0
        while True:
            try:
                data = await self._fetch_page(
                    start_index,
                    last_mod_start=since.strftime("%Y-%m-%dT%H:%M:%S.000"),
                )
                if data is None:
                    break

                vulnerabilities = data.get("vulnerabilities", [])
                if not vulnerabilities:
                    break

                for vuln in vulnerabilities:
                    await self._process_cve(vuln.get("cve", {}), stats)

                start_index += len(vulnerabilities)
                if start_index >= data.get("totalResults", 0):
                    break

                await asyncio.sleep(6)

            except Exception as e:
                stats["errors"] += 1
                print(f"[CVE同步] 错误: {e}")
                break

        print(f"[CVE同步] 增量同步完成: 新增 {stats['created']}, 更新 {stats['updated']}")

    async def _fetch_page(
        self, start_index: int,
        last_mod_start: Optional[str] = None,
    ) -> Optional[Dict]:
        """获取一页 CVE 数据"""
        params = {
            "startIndex": start_index,
            "resultsPerPage": self.PAGE_SIZE,
        }
        if last_mod_start:
            params["lastModStartDate"] = last_mod_start
            params["lastModEndDate"] = datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.000"
            )

        headers = {}
        if settings.NVD_API_KEY:
            headers["apiKey"] = settings.NVD_API_KEY

        try:
            resp = await self._client.get(
                self.BASE_URL, params=params, headers=headers
            )
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPError as e:
            print(f"[CVE同步] HTTP错误: {e}")
            return None

    async def _process_cve(self, cve_data: Dict, stats: Dict[str, int]):
        """处理单个 CVE 记录"""
        cve_id = cve_data.get("id", "")
        if not cve_id:
            return

        # CVSS v3 metrics
        metrics = cve_data.get("metrics", {})
        cvss_v3 = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {})
        if not cvss_v3:
            cvss_v3 = metrics.get("cvssMetricV30", [{}])[0].get("cvssData", {})

        # Description
        descriptions = cve_data.get("descriptions", [])
        desc_en = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"), ""
        )

        # Weaknesses (CWE)
        weaknesses = cve_data.get("weaknesses", [])
        cwe_ids = [
            w["value"]
            for w in weaknesses[0].get("description", [])
            if w.get("value", "").startswith("CWE-")
        ] if weaknesses else []

        # Affected products
        affected = []
        for node in cve_data.get("configurations", []):
            for match in node.get("nodes", []):
                for cpe in match.get("cpeMatch", []):
                    criteria = cpe.get("criteria", "")
                    if criteria:
                        # 提取厂商:产品
                        parts = criteria.split(":")
                        if len(parts) >= 4:
                            vendor = parts[3]
                            product = parts[4]
                            affected.append(f"{vendor}:{product}")

        # Published date
        published = cve_data.get("published", "")
        modified = cve_data.get("lastModified", "")

        # 检查是否已存在
        result = await self.session.execute(
            select(CVERecord).where(CVERecord.cve_id == cve_id)
        )
        existing = result.scalar_one_or_none()

        if existing:
            # 更新
            existing.description = desc_en or existing.description
            existing.severity = cvss_v3.get("baseSeverity", existing.severity)
            existing.cvss_v3_score = cvss_v3.get("baseScore", existing.cvss_v3_score)
            existing.cvss_v3_vector = cvss_v3.get("vectorString", existing.cvss_v3_vector)
            existing.exploitability_score = metrics.get("cvssMetricV31", [{}])[0].get("exploitabilityScore")
            existing.impact_score = metrics.get("cvssMetricV31", [{}])[0].get("impactScore")
            existing.affected_products = affected
            existing.cwe_ids = cwe_ids
            existing.last_modified = datetime.fromisoformat(modified.replace("Z", "+00:00")) if modified else None
            stats["updated"] += 1
        else:
            # 新建
            record = CVERecord(
                cve_id=cve_id,
                description=desc_en,
                severity=cvss_v3.get("baseSeverity"),
                cvss_v3_score=cvss_v3.get("baseScore"),
                cvss_v3_vector=cvss_v3.get("vectorString"),
                attack_vector=cvss_v3.get("attackVector"),
                attack_complexity=cvss_v3.get("attackComplexity"),
                privileges_required=cvss_v3.get("privilegesRequired"),
                user_interaction=cvss_v3.get("userInteraction"),
                scope=cvss_v3.get("scope"),
                exploitability_score=metrics.get("cvssMetricV31", [{}])[0].get("exploitabilityScore"),
                impact_score=metrics.get("cvssMetricV31", [{}])[0].get("impactScore"),
                affected_products=affected,
                cwe_ids=cwe_ids,
                references=cve_data.get("references", [])[:10],
                published_date=datetime.fromisoformat(published.replace("Z", "+00:00")) if published else None,
                last_modified=datetime.fromisoformat(modified.replace("Z", "+00:00")) if modified else None,
            )
            self.session.add(record)
            stats["created"] += 1

        await self.session.flush()


class MITREATTACKSyncer:
    """MITRE ATT&CK 同步器 — STIX 2.1 格式"""

    STIX_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

    def __init__(self, session: AsyncSession):
        self.session = session

    async def sync(self) -> Dict[str, int]:
        """同步 MITRE ATT&CK 企业版"""
        stats = {"created": 0, "updated": 0}

        async with httpx.AsyncClient(timeout=120) as client:
            try:
                resp = await client.get(self.STIX_URL)
                resp.raise_for_status()
                data = resp.json()
            except Exception as e:
                print(f"[ATT&CK同步] 下载失败: {e}")
                return stats

        objects = data.get("objects", [])
        techniques = [
            obj for obj in objects
            if obj.get("type") == "attack-pattern" and not obj.get("revoked", False)
        ]

        for obj in techniques:
            tech_id = next(
                (ref["external_id"] for ref in obj.get("external_references", [])
                 if ref.get("source_name") == "mitre-attack"),
                None
            )
            if not tech_id:
                continue

            # Tactics
            kill_chain = obj.get("kill_chain_phases", [])
            tactic = kill_chain[0].get("phase_name") if kill_chain else None

            # Platforms
            platforms = obj.get("x_mitre_platforms", [])

            # Detection
            detection = obj.get("x_mitre_detection", "")

            # Mitigation
            mitigations = []
            for rel in objects:
                if rel.get("type") == "relationship" and rel.get("target_ref") == obj["id"]:
                    if "mitigates" in rel.get("relationship_type", ""):
                        mitigations.append(rel.get("description", ""))

            # 查找已有
            result = await self.session.execute(
                select(AttackTechnique).where(AttackTechnique.technique_id == tech_id)
            )
            existing = result.scalar_one_or_none()

            if existing:
                existing.name = obj.get("name", existing.name)
                existing.description = obj.get("description", existing.description)
                existing.detection = detection or existing.detection
                existing.mitigation = "\n".join(mitigations) or existing.mitigation
                stats["updated"] += 1
            else:
                record = AttackTechnique(
                    technique_id=tech_id,
                    name=obj.get("name", tech_id),
                    description=obj.get("description", ""),
                    tactic=tactic,
                    platform=",".join(platforms) if platforms else None,
                    detection=detection,
                    mitigation="\n".join(mitigations),
                )
                self.session.add(record)
                stats["created"] += 1

        await self.session.flush()
        print(f"[ATT&CK同步] 完成: 新增 {stats['created']}, 更新 {stats['updated']}")
        return stats


# ==================== 知识库检索 ====================

class KnowledgeBase:
    """统一知识库查询接口"""

    def __init__(self, session: AsyncSession):
        self.session = session

    async def search_cves(
        self, keyword: str = None, severity: str = None,
        vendor: str = None, limit: int = 50,
    ) -> List[CVERecord]:
        """搜索 CVE 漏洞"""
        query = select(CVERecord)

        if keyword:
            query = query.where(CVERecord.description.contains(keyword))
        if severity:
            query = query.where(CVERecord.severity == severity.upper())
        if vendor:
            # JSON 字段模糊匹配
            query = query.where(CVERecord.affected_products.cast(str).contains(vendor))

        query = query.order_by(CVERecord.cvss_v3_score.desc()).limit(limit)
        result = await self.session.execute(query)
        return list(result.scalars().all())

    async def search_techniques(
        self, tactic: str = None, keyword: str = None, limit: int = 50,
    ) -> List[AttackTechnique]:
        """搜索 ATT&CK 技术"""
        query = select(AttackTechnique)

        if tactic:
            query = query.where(AttackTechnique.tactic == tactic)
        if keyword:
            query = query.where(
                AttackTechnique.description.contains(keyword)
            )

        query = query.limit(limit)
        result = await self.session.execute(query)
        return list(result.scalars().all())

    async def get_cve_by_id(self, cve_id: str) -> Optional[CVERecord]:
        result = await self.session.execute(
            select(CVERecord).where(CVERecord.cve_id == cve_id)
        )
        return result.scalar_one_or_none()

    async def get_vulnerabilities_for_device(
        self, vendor: str, model: str = None, limit: int = 20,
    ) -> List[CVERecord]:
        """获取设备关联漏洞"""
        query = select(CVERecord)
        # 按厂商过滤
        vendor_lower = vendor.lower()
        result = await self.session.execute(
            query.order_by(CVERecord.cvss_v3_score.desc()).limit(500)
        )
        all_cves = result.scalars().all()

        matched = []
        for cve in all_cves:
            if cve.affected_products:
                for product in cve.affected_products:
                    if vendor_lower in str(product).lower():
                        matched.append(cve)
                        break
            if len(matched) >= limit:
                break

        return matched
