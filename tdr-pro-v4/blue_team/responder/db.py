from __future__ import annotations
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base, Mapped, mapped_column
from sqlalchemy import Integer, String, Text, JSON, Enum, DateTime, ForeignKey, Boolean, func, select, UniqueConstraint
from datetime import datetime
from typing import Optional
from .models import IncidentState, Severity
from common.config import settings

Base = declarative_base()

class UserORM(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

class IncidentORM(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    state: Mapped[IncidentState] = mapped_column(Enum(IncidentState), default=IncidentState.detected)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.medium)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text())
    source: Mapped[str] = mapped_column(String(128))
    indicators: Mapped[dict] = mapped_column(JSON, default=dict)

class ActionORM(Base):
    __tablename__ = "actions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(Integer, ForeignKey("incidents.id"))
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(255))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    executed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    error: Mapped[Optional[str]] = mapped_column(Text(), nullable=True)
    actor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    rollback_of: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

class AuditEventORM(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    kind: Mapped[str] = mapped_column(String(64))
    entity: Mapped[str] = mapped_column(String(64))
    entity_id: Mapped[str] = mapped_column(String(64))
    actor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    data: Mapped[dict] = mapped_column(JSON, default=dict)

engine = create_async_engine(settings.DATABASE_URL, future=True, echo=False)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)

async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

async def orm_count_by_state(session: AsyncSession, state: IncidentState) -> int:
    res = await session.execute(select(func.count(IncidentORM.id)).where(IncidentORM.state == state))
    return int(res.scalar() or 0)

async def create_user(session: AsyncSession, email: str, password_hash: str, role: str) -> UserORM:
    u = UserORM(email=email, password_hash=password_hash, role=role)
    session.add(u)
    await session.commit()
    await session.refresh(u)
    return u

async def get_user_by_email(session: AsyncSession, email: str) -> Optional[UserORM]:
    res = await session.execute(select(UserORM).where(UserORM.email == email))
    return res.scalar_one_or_none()

async def create_incident(session: AsyncSession, actor: str | None, **kw) -> IncidentORM:
    inc = IncidentORM(**kw)
    session.add(inc)
    await session.commit()
    await session.refresh(inc)
    await add_audit(session, "create", "incident", str(inc.id), actor, kw)
    return inc

async def update_incident_state(session: AsyncSession, inc_id: int, new_state: IncidentState, actor: str | None) -> IncidentORM:
    inc = await session.get(IncidentORM, inc_id)
    if not inc:
        raise ValueError("Incident not found")
    inc.state = new_state
    await session.commit()
    await session.refresh(inc)
    await add_audit(session, "state_change", "incident", str(inc.id), actor, {"state": new_state.value})
    return inc

async def record_action(session: AsyncSession, actor: str | None, **kw) -> ActionORM:
    act = ActionORM(**kw, actor=actor)
    session.add(act)
    await session.commit()
    await session.refresh(act)
    await add_audit(session, "action", "action", str(act.id), actor, kw)
    return act

async def add_audit(session: AsyncSession, kind: str, entity: str, entity_id: str, actor: str | None, data: dict) -> None:
    ae = AuditEventORM(kind=kind, entity=entity, entity_id=entity_id, actor=actor, data=data)
    session.add(ae)
    await session.commit()
