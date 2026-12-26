"""Asset registry built from GRC API-01 (``GET /api/v1/assets/profile``).

Blue uses it twice:

* to weight alerts by business criticality (SRS rubric 411-3, "consumes GRC asset
  criticality to weight alerts");
* to decide whether containment may run automatically (tier 3/4) or must wait for a
  human (tier 1/2), M07-02.

The response is validated strictly: a malformed profile is refused rather than guessed.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from blue_team.events import UUID4_RE


class AssetProfile(BaseModel):
    model_config = ConfigDict(extra="ignore")  # STD s.2: ignore unknown fields in GRC responses

    asset_id: str = Field(pattern=UUID4_RE.pattern)
    hostname: str
    ip_or_url: str
    criticality_tier: int = Field(ge=1, le=4)
    mtd_minutes: int = Field(ge=0)
    rpo_minutes: int = Field(ge=0)
    applicable_standards: list[str] = []

    @property
    def ip(self) -> str | None:
        value = self.ip_or_url
        if "://" in value:
            value = urlparse(value).hostname or ""
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None

    @property
    def host_key(self) -> str:
        host = urlparse(self.ip_or_url).hostname if "://" in self.ip_or_url else None
        return (host or self.hostname).lower()


#: Criticality weight used to rank alerts (tier 1 = most critical).
TIER_WEIGHT = {1: 1.0, 2: 0.8, 3: 0.55, 4: 0.35}


@dataclass
class AssetRegistry:
    assets: list[AssetProfile]

    def __post_init__(self) -> None:
        self._by_key: dict[str, AssetProfile] = {}
        # An asset's own name wins over another asset that merely shares its URL host
        # (the chatbot lives under the Flask lab's host). Short names resolve too.
        for a in self.assets:
            for key in {a.host_key, a.ip or ""} - {""}:
                self._by_key.setdefault(key, a)
        for a in self.assets:
            name = a.hostname.lower()
            self._by_key[name] = a
            self._by_key[name.removesuffix(".corp.lab")] = a

    def find(self, key: str | None) -> AssetProfile | None:
        if not key:
            return None
        k = key.lower().split(".corp.lab")[0] if key.lower().endswith(".corp.lab") else key.lower()
        return self._by_key.get(k)

    def tier_of(self, key: str | None, default: int = 4) -> int:
        a = self.find(key)
        return a.criticality_tier if a else default

    @classmethod
    def from_payload(cls, payload: object) -> AssetRegistry:
        if isinstance(payload, dict):
            payload = [payload]
        if not isinstance(payload, list):
            raise ValueError("API-01 response must be an asset object or a list of them")
        return cls([AssetProfile.model_validate(p) for p in payload])

    @classmethod
    def from_file(cls, path: Path) -> AssetRegistry:
        return cls.from_payload(json.loads(path.read_text(encoding="utf-8")))
