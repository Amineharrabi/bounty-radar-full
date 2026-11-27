"""Pydantic models for API input. Output documents are plain dicts (rendered as JSON or XML)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from bounty_radar.scope.platforms import PLATFORMS


class HunterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    handle: str = Field(pattern=r"^[A-Za-z0-9_-]{3,32}$")
    email: str | None = Field(default=None, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=254)


class HunterUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str | None = Field(default=None, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=254)


class WebhookIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=2048)
    format: Literal["generic", "discord", "slack"] = "generic"

    @field_validator("url")
    @classmethod
    def https_only(cls, v: str) -> str:
        if not v.lower().startswith("https://"):
            raise ValueError("webhook.url must use https")
        return v


class WatchlistIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    program_ids: list[str] = Field(default_factory=list, max_length=500)
    platforms: list[Literal["hackerone", "bugcrowd", "intigriti", "yeswehack"]] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list, max_length=50)
    min_score: int = Field(default=0, ge=0, le=100)
    include_scope_changes: bool = False
    include_unverified: bool = False   # also push hits whose CT history could not be checked
    webhook: WebhookIn | None = None
    active: bool = True

    @field_validator("keywords")
    @classmethod
    def lower_keywords(cls, v: list[str]) -> list[str]:
        return [k.strip().lower() for k in v if k.strip()]

    @model_validator(mode="after")
    def needs_target(self):
        if not self.program_ids and not self.platforms:
            raise ValueError("at least one of program_ids or platforms is required")
        return self


class WatchlistPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=100)
    program_ids: list[str] | None = None
    platforms: list[Literal["hackerone", "bugcrowd", "intigriti", "yeswehack"]] | None = None
    keywords: list[str] | None = None
    min_score: int | None = Field(default=None, ge=0, le=100)
    include_scope_changes: bool | None = None
    include_unverified: bool | None = None
    webhook: WebhookIn | None = None
    active: bool | None = None


assert set(PLATFORMS) == {"hackerone", "bugcrowd", "intigriti", "yeswehack"}
