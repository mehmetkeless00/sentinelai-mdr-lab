from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditLog


def record(
    db: Session, actor: str, action: str, entity_type: str, entity_id: object, **details
) -> None:
    """Add an audit row to the caller's transaction, so the change and its record are atomic."""
    db.add(AuditLog(actor=actor, action=action, entity_type=entity_type,
                    entity_id=str(entity_id), details=details))


def history(db: Session, entity_type: str, entity_id: object, limit: int = 200) -> list[AuditLog]:
    return list(db.scalars(
        select(AuditLog)
        .where(AuditLog.entity_type == entity_type, AuditLog.entity_id == str(entity_id))
        .order_by(AuditLog.id.desc()).limit(limit)
    ))
