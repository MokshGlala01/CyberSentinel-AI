"""Pydantic schemas for private Supabase Storage signed URL operations."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class SignedUrlRequest(BaseModel):
    """Request a short-lived signed URL scoped to the caller's organization."""

    model_config = ConfigDict(extra="forbid")

    bucket: Literal["evidence", "reports"]
    object_path: str = Field(
        ...,
        min_length=3,
        max_length=512,
        description="Relative path within the organization namespace, e.g., INC-041/dump.bin",
    )
    action: Literal["download", "upload"] = "download"


class SignedUrlResponse(BaseModel):
    """Short-lived signed URL payload."""

    bucket: Literal["evidence", "reports"]
    organization_id: UUID
    scoped_path: str
    action: Literal["download", "upload"]
    expires_in_seconds: int
    signed_url: str
