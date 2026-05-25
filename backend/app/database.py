"""
数据库连接 — PostgreSQL 优先，SQLite 用于 PoC
"""
import os
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy import event

from app.config import settings

connect_args = {}
if "sqlite" in settings.DATABASE_URL:
    connect_args = {"check_same_thread": False}

engine = create_async_engine(
    settings.DATABASE_URL,
    echo=settings.DEBUG,
    connect_args=connect_args,
    pool_size=20,
    max_overflow=40,
)

if "sqlite" in settings.DATABASE_URL:
    @event.listens_for(engine.sync_engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA busy_timeout=5000;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA cache_size=-50000;")
        cursor.close()

async_session_factory = async_sessionmaker(
    engine, class_=AsyncSession, expire_on_commit=False,
)


class Base(DeclarativeBase):
    pass


async def get_db():
    async with async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def init_db():
    async with engine.begin() as conn:
        from app.models.base import (
            User, Device, DeviceInterface, TopologyEdge,
            DeviceMetric, AlertRule, Alert,
            SecurityPolicy, PolicyChangeLog, PolicyConflictCheck,
            Playbook, PlaybookExecution,
            AttackGraphNode, AttackGraphEdge,
            CVERecord, AttackTechnique, SecurityCase,
            AuditLog, SystemConfig,
            HostInfo, HostVulnerability, SuspiciousProcess,
            FileIntegrityEvent, HostLoginEvent, MalwareScanResult, HostAlert,
        )
        await conn.run_sync(Base.metadata.create_all)
