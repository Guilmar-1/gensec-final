from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class Asset(BaseModel):
    """Represents an internal asset record."""

    id: Optional[int] = None
    name: str = Field(min_length=1, max_length=255)
    asset_type: str = Field(min_length=1, max_length=100)
    environment: str = Field(min_length=1, max_length=100)
    owner: str = Field(min_length=1, max_length=255)
    notes: str = Field(default="", max_length=2000)
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
