from __future__ import annotations

from pathlib import Path
from typing import Union

from pysigmadrm.exceptions import SigmaError

# Underlying engines are imported lazily so that importing pysigmadrm doesn't pull pyplayready
# or pywidevine (heavy crypto deps, and the toolkit's protobuf-3/4 split can clash on import).

SYSTEMS = {".prd": "playready", ".wvd": "widevine"}


class Device:
    """A CDM device for the underlying DRM system. Wraps a pyplayready .prd or pywidevine .wvd."""

    def __init__(self, inner, system: str):
        self.inner = inner
        self.system = system

    @classmethod
    def load(cls, path: Union[str, Path]) -> "Device":
        path = Path(path)
        system = SYSTEMS.get(path.suffix.lower())
        if not system:
            raise SigmaError(f"Unknown device type {path.suffix!r}; expected .prd or .wvd")
        if system == "playready":
            from pyplayready.device import Device as PRDevice

            return cls(PRDevice.load(path), system)
        from pywidevine.device import Device as WVDevice

        return cls(WVDevice.load(path), system)

    def _make_engine_cdm(self):
        if self.system == "playready":
            from pyplayready.cdm import Cdm as PRCdm

            return PRCdm.from_device(self.inner)
        from pywidevine.cdm import Cdm as WVCdm

        return WVCdm.from_device(self.inner)
