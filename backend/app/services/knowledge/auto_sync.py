"""
知识库自动同步服务 — 后台定时任务 (CVE + ATT&CK)
=============================================
支持:
- 每天定时全量/增量同步
- 同步结果持久化到配置的存储后端
- 同步历史记录
"""
import asyncio
import json
from datetime import datetime, timezone
from typing import Dict

from app.config import settings
from app.database import async_session_factory
from app.services.knowledge.syncer import CVESyncer, MITREATTACKSyncer
from app.services.knowledge.storage import get_storage


async def run_kb_sync(full_sync: bool = False) -> Dict:
    """
    执行一次知识库同步
    返回同步统计
    """
    stats = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cve": {},
        "attack": {},
        "errors": [],
    }

    storage = get_storage()

    async with async_session_factory() as db:
        try:
            # 1. CVE 同步
            print("[自动同步] 开始 CVE 同步...")
            cve_syncer = CVESyncer(db)
            cve_stats = await cve_syncer.sync(full_sync=full_sync)
            await db.commit()
            stats["cve"] = cve_stats
            print(f"[自动同步] CVE 完成: 新增 {cve_stats['created']}, 更新 {cve_stats['updated']}")

            # 2. ATT&CK 同步
            print("[自动同步] 开始 MITRE ATT&CK 同步...")
            attack_syncer = MITREATTACKSyncer(db)
            attack_stats = await attack_syncer.sync()
            await db.commit()
            stats["attack"] = attack_stats
            print(f"[自动同步] ATT&CK 完成: 新增 {attack_stats['created']}, 更新 {attack_stats['updated']}")

            # 3. 导出 CVE 数据到存储后端
            await _export_cves_to_storage(db, storage, stats)

            # 4. 导出 ATT&CK 数据到存储后端
            await _export_attck_to_storage(db, storage, stats)

        except Exception as e:
            error_msg = f"同步失败: {e}"
            print(f"[自动同步] {error_msg}")
            stats["errors"].append(error_msg)
            await db.rollback()

    # 5. 保存同步历史
    await _save_sync_history(storage, stats)

    return stats


async def _export_cves_to_storage(db, storage, stats: Dict):
    """导出 CVE 数据到存储后端"""
    from sqlalchemy import select
    from app.models.base import CVERecord

    result = await db.execute(select(CVERecord).order_by(CVERecord.cvss_v3_score.desc()).limit(10000))
    cves = result.scalars().all()

    if cves:
        data = [
            {
                "cve_id": c.cve_id,
                "description": c.description,
                "severity": c.severity,
                "cvss_score": c.cvss_v3_score,
                "cvss_vector": c.cvss_v3_vector,
                "attack_vector": c.attack_vector,
                "attack_complexity": c.attack_complexity,
                "exploitability_score": c.exploitability_score,
                "impact_score": c.impact_score,
                "cwe_ids": c.cwe_ids,
                "affected_products": c.affected_products,
                "published_date": str(c.published_date) if c.published_date else None,
            }
            for c in cves
        ]

        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        key = f"cve/exports/cve_dump_{date_str}.json"
        payload = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        path = await storage.save(
            key, payload,
            metadata={
                "count": len(data),
                "type": "cve_export",
                "date": date_str,
            }
        )
        stats["cve_export"] = {"count": len(data), "path": path}
        print(f"[自动同步] CVE 导出: {len(data)} 条 → {path}")


async def _export_attck_to_storage(db, storage, stats: Dict):
    """导出 ATT&CK 数据到存储后端"""
    from sqlalchemy import select
    from app.models.base import AttackTechnique

    result = await db.execute(select(AttackTechnique))
    techniques = result.scalars().all()

    if techniques:
        data = [
            {
                "technique_id": t.technique_id,
                "name": t.name,
                "tactic": t.tactic,
                "description": t.description,
                "platform": t.platform,
                "detection": t.detection,
                "mitigation": t.mitigation,
            }
            for t in techniques
        ]

        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        key = f"attack/exports/attck_dump_{date_str}.json"
        payload = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        path = await storage.save(
            key, payload,
            metadata={
                "count": len(data),
                "type": "attack_export",
                "date": date_str,
            }
        )
        stats["attack_export"] = {"count": len(data), "path": path}
        print(f"[自动同步] ATT&CK 导出: {len(data)} 条 → {path}")


async def _save_sync_history(storage, stats: Dict):
    """保存同步历史记录"""
    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    hour_str = datetime.now(timezone.utc).strftime("%H%M")
    key = f"sync_history/{date_str}/sync_{hour_str}.json"
    payload = json.dumps(stats, ensure_ascii=False, indent=2).encode("utf-8")
    await storage.save(key, payload, metadata={"type": "sync_history"})


async def run_auto_sync_loop():
    """后台循环 — 每天定时执行同步"""
    if not settings.KB_AUTO_SYNC_ENABLED:
        print("[自动同步] 已禁用 (KB_AUTO_SYNC_ENABLED=false)")
        return

    print(f"[自动同步] 已启用 — 每天 {settings.KB_AUTO_SYNC_HOUR:02d}:00 执行")

    # 启动时判断是否立即执行首次同步
    first_run = True

    while True:
        now = datetime.now(timezone.utc)
        target_hour = settings.KB_AUTO_SYNC_HOUR

        # 计算到下次执行的时间
        if first_run:
            # 首次运行: 如果当前小时 == 目标小时，立即执行
            if now.hour == target_hour and now.minute < 5:
                seconds_until = 10
                first_run = False
            else:
                # 计算到下一个目标小时
                if now.hour >= target_hour:
                    next_run = now.replace(hour=target_hour, minute=0, second=0, microsecond=0)
                    # 明天
                    from datetime import timedelta
                    next_run += timedelta(days=1)
                else:
                    next_run = now.replace(hour=target_hour, minute=0, second=0, microsecond=0)
                seconds_until = (next_run - now).total_seconds()
                first_run = False
        else:
            # 每天同一时间
            from datetime import timedelta
            seconds_until = 24 * 3600  # 24小时

        print(f"[自动同步] 下次执行: {seconds_until/3600:.1f} 小时后")
        await asyncio.sleep(min(seconds_until, 3600))  # 每小时检查一次

        now = datetime.now(timezone.utc)
        if now.hour == target_hour and now.minute < 5:
            print(f"[自动同步] ====== 开始每日同步 ({now.isoformat()[:19]}) ======")
            try:
                stats = await run_kb_sync(full_sync=False)
                total = stats["cve"].get("created", 0) + stats["cve"].get("updated", 0)
                print(f"[自动同步] ====== 每日同步完成: CVE {total} 条 ======")
            except Exception as e:
                print(f"[自动同步] ====== 同步异常: {e} ======")
