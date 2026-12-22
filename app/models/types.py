from datetime import datetime, timezone
from sqlalchemy import JSON
from sqlalchemy.dialects.postgresql import JSONB

# SQLite geliştirme ortamında JSON, PostgreSQL üretim ortamında JSONB olarak eşlenir
JSONB_COMPAT = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
