"""
告警降噪引擎
============
功能:
1. 告警去重: 相同设备+指标的窗口内合并
2. 告警关联: 时间和拓扑相关告警聚合为事件组
3. 智能分级: 基于上下文动态调整严重度
4. 噪声抑制: 高频低价值告警自动降级
"""
import hashlib
from typing import List, Dict, Optional, Tuple
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_
from app.models.base import Alert, AlertRule, Device
from app.config import settings


class AlertNoiseReducer:
    """告警降噪处理器"""

    def __init__(self, session: AsyncSession):
        self.session = session

    # ==================== 去重 ====================

    async def deduplicate(
        self, device_id: int, metric_name: str, value: float
    ) -> Tuple[bool, Optional[int]]:
        """
        检查是否与最近窗口内的告警重复。
        返回 (是否重复, 已有告警ID)
        """
        window_start = datetime.now(timezone.utc) - timedelta(
            minutes=settings.ALERT_DEDUP_WINDOW_MINUTES
        )

        fingerprint = self._make_fingerprint(device_id, metric_name)

        result = await self.session.execute(
            select(Alert).where(
                and_(
                    Alert.fingerprint == fingerprint,
                    Alert.triggered_at >= window_start,
                    Alert.status.in_(["open", "acknowledged"]),
                )
            ).order_by(Alert.triggered_at.desc()).limit(1)
        )
        existing = result.scalar_one_or_none()

        if existing:
            # 更新告警值（取最差值）
            if metric_name in ("cpu_usage", "memory_usage", "disk_usage", "packet_loss", "latency_ms"):
                if value > (existing.metric_value or 0):
                    existing.metric_value = value
                    await self.session.flush()
            return True, existing.id

        return False, None

    async def mark_fingerprint(self, alert_id: int, device_id: int, metric_name: str):
        """为告警打上去重指纹"""
        result = await self.session.execute(
            select(Alert).where(Alert.id == alert_id)
        )
        alert = result.scalar_one_or_none()
        if alert:
            alert.fingerprint = self._make_fingerprint(device_id, metric_name)
            await self.session.flush()

    # ==================== 关联聚合 ====================

    async def correlate_alerts(
        self, alert_ids: List[int]
    ) -> Dict[str, List[int]]:
        """
        将告警列表聚合为关联组。
        返回: {correlation_group_id: [alert_ids]}
        """
        alerts = await self._load_alerts(alert_ids)
        groups = defaultdict(list)

        # 策略1: 相同 correlation_group 已有
        for a in alerts:
            if a.correlation_group:
                groups[a.correlation_group].append(a.id)

        # 策略2: 时间和拓扑距离聚类
        ungrouped = [a for a in alerts if not a.correlation_group]
        visited = set()

        for i, a in enumerate(ungrouped):
            if i in visited:
                continue
            group_id = f"auto_{a.id}"
            groups[group_id].append(a.id)
            visited.add(i)

            for j, b in enumerate(ungrouped):
                if j in visited or j == i:
                    continue

                # 时间窗口内
                time_diff = self._time_diff(a.triggered_at, b.triggered_at)
                if time_diff and time_diff < settings.ALERT_CORRELATION_WINDOW_MINUTES:
                    # 拓扑距离
                    topo_dist = await self._topo_distance(a.device_id, b.device_id)
                    if topo_dist is not None and topo_dist <= 3:
                        # 同一设备或3跳以内
                        groups[group_id].append(b.id)
                        visited.add(j)

        return dict(groups)

    # ==================== 动态分级 ====================

    async def adjust_severity(self, alert_id: int) -> Optional[str]:
        """
        基于上下文动态调整告警严重度。
        返回调整后的 severity 或 None（不调整）
        """
        result = await self.session.execute(
            select(Alert).where(Alert.id == alert_id)
        )
        alert = result.scalar_one_or_none()
        if not alert or not alert.device_id:
            return None

        original = alert.severity

        # 1. 设备重要度加权
        result = await self.session.execute(
            select(Device).where(Device.id == alert.device_id)
        )
        device = result.scalar_one_or_none()
        if device and device.importance >= 4:
            # 高重要性设备 → 升级严重度
            upgrade_map = {
                "warning": "high",
                "info": "warning",
            }
            new_sev = upgrade_map.get(original)
            if new_sev:
                alert.severity = new_sev
                await self.session.flush()
                return new_sev

        # 2. 时间上下文 — 非工作时间告警降级
        now = datetime.now()
        if now.hour < 7 or now.hour > 22:
            if original in ("warning", "info"):
                # 非工作时间噪声 → 降级
                alert.severity = "info"
                alert.status = "suppressed"
                await self.session.flush()
                return "info"

        return None

    # ==================== 噪声检测 ====================

    async def detect_noise_storm(self) -> List[int]:
        """
        检测告警风暴 — 窗口内超过阈值的同类型告警。
        返回应被抑制的告警ID列表。
        """
        window_start = datetime.now(timezone.utc) - timedelta(
            minutes=settings.ALERT_CORRELATION_WINDOW_MINUTES
        )

        # 统计每个 (device_id, metric_name) 的告警数量
        result = await self.session.execute(
            select(
                Alert.device_id,
                Alert.metric_name,
                func.count(Alert.id).label("cnt"),
            )
            .where(
                and_(
                    Alert.triggered_at >= window_start,
                    Alert.status == "open",
                )
            )
            .group_by(Alert.device_id, Alert.metric_name)
            .having(func.count(Alert.id) > settings.ALERT_NOISE_THRESHOLD)
        )
        noisy = result.all()

        suppressed_ids = []
        for (device_id, metric, count) in noisy:
            # 获取这些告警
            result = await self.session.execute(
                select(Alert)
                .where(
                    and_(
                        Alert.device_id == device_id,
                        Alert.metric_name == metric,
                        Alert.triggered_at >= window_start,
                        Alert.status == "open",
                    )
                )
                .limit(settings.ALERT_NOISE_THRESHOLD)
            )
            alerts = result.scalars().all()
            for a in alerts:
                a.status = "suppressed"
                a.description = (a.description or "") + " [自动抑制: 告警风暴检测]"
                suppressed_ids.append(a.id)
            await self.session.flush()

        return suppressed_ids

    # ==================== 工具方法 ====================

    @staticmethod
    def _make_fingerprint(device_id: int, metric_name: str) -> str:
        raw = f"{device_id}:{metric_name}"
        window = int(datetime.now(timezone.utc).timestamp()) // (settings.ALERT_DEDUP_WINDOW_MINUTES * 60)
        return hashlib.md5(f"{raw}:{window}".encode()).hexdigest()[:16]

    async def _load_alerts(self, ids: List[int]) -> List[Alert]:
        result = await self.session.execute(
            select(Alert).where(Alert.id.in_(ids))
        )
        return list(result.scalars().all())

    async def _topo_distance(self, dev_a: Optional[int], dev_b: Optional[int]) -> Optional[int]:
        if dev_a == dev_b:
            return 0
        if not dev_a or not dev_b:
            return None
        from app.services.expert.causal_reasoning import CausalReasoningEngine
        engine = CausalReasoningEngine(self.session)
        return await engine._bfs_distance(dev_a, dev_b)

    @staticmethod
    def _time_diff(t1, t2) -> Optional[float]:
        if not t1 or not t2:
            return None
        try:
            if isinstance(t1, str):
                t1 = datetime.fromisoformat(t1.replace("Z", "+00:00"))
            if isinstance(t2, str):
                t2 = datetime.fromisoformat(t2.replace("Z", "+00:00"))
            return abs((t2 - t1).total_seconds()) / 60
        except (ValueError, TypeError):
            return None
