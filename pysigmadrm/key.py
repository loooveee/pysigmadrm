from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Key:
    """A content key recovered from a SigmaDRM license, normalized across DRM engines."""

    kid: str  # hex, no dashes
    key: str  # hex
    type: str = "CONTENT"

    def __str__(self) -> str:
        return f"{self.kid}:{self.key}"
