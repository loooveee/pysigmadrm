from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Union

from pysigmadrm import license as _license
from pysigmadrm.authorization import Authorization
from pysigmadrm.device import Device
from pysigmadrm.exceptions import SigmaLicenseError
from pysigmadrm.key import Key

# SigmaDRM is a license-server + session-auth wrapper over standard CENC Widevine / PlayReady /
# FairPlay — not a new cipher. So this Cdm reuses a real engine CDM (pyplayready / pywidevine)
# for the challenge/parse/key crypto, and adds only the SigmaDRM transport (the custom-data
# header + the /license/verify/<system> endpoint + the {"license": b64} unwrap).
#
# Prefer PlayReady: Sigma's optional WASM "license encryption" (sigma_drm.js / SigmaPacker)
# packs only the Widevine path. Widevine works here when an app has license-encryption off.


class Cdm:
    """SigmaDRM CDM. Lifecycle mirrors pywidevine; works for any SigmaDRM site.

    Low-level (you POST yourself):
        cdm = Cdm.from_device(Device.load("dev.prd"))
        sid = cdm.open()
        challenge = cdm.get_license_challenge(sid, pssh)
        # POST challenge to cdm.license_url(target) with authorization.headers(), unwrap {license}
        cdm.parse_license(sid, license_)
        keys = cdm.get_keys(sid)
        cdm.close(sid)

    High-level (library does the POST):
        keys = cdm.obtain_keys(pssh, authorization, host="license.example.com")
    """

    def __init__(self, engine_cdm, system: str):
        self._cdm = engine_cdm
        self.system = system

    @classmethod
    def from_device(cls, device: Device) -> "Cdm":
        return cls(device._make_engine_cdm(), device.system)

    def open(self) -> bytes:
        return self._cdm.open()

    def close(self, session_id) -> None:
        self._cdm.close(session_id)

    def license_url(self, target: str) -> str:
        return _license.license_url(target, self.system)

    def get_license_challenge(self, session_id, pssh: str):
        """Build the DRM challenge to POST. Returns str (PlayReady) or bytes (Widevine)."""
        if self.system == "playready":
            from pyplayready.system.pssh import PSSH as PRPSSH
            from pyplayready.misc.revocation_list import RevocationList

            wrm = PRPSSH(pssh).wrm_headers[0] if isinstance(pssh, str) else pssh
            return self._cdm.get_license_challenge(
                session_id, wrm, rev_lists=RevocationList.SupportedListIds
            )
        from pywidevine.pssh import PSSH as WVPSSH

        return self._cdm.get_license_challenge(
            session_id, WVPSSH(pssh) if isinstance(pssh, str) else pssh
        )

    def parse_license(self, session_id, license_) -> None:
        self._cdm.parse_license(session_id, license_)

    def get_keys(self, session_id, type_: Optional[str] = "CONTENT") -> List[Key]:
        """Content keys, normalized to pysigmadrm.Key across engines."""
        keys: List[Key] = []
        for k in self._cdm.get_keys(session_id):
            if self.system == "playready":
                keys.append(Key(kid=k.key_id.hex, key=k.key.hex()))
            else:
                if type_ and k.type != type_:
                    continue
                keys.append(Key(kid=k.kid.hex, key=k.key.hex(), type=k.type))
        return keys

    def obtain_keys(
        self,
        pssh: str,
        authorization: Authorization,
        host: Optional[str] = None,
        url: Optional[str] = None,
        http=None,
    ) -> List[Key]:
        """Full flow: challenge -> SigmaDRM POST -> unwrap -> parse -> content keys."""
        target = url or host or _license.VENDOR_HOST
        authorization.check_not_expired()
        if http is None:
            import requests

            http = requests.Session()

        session_id = self.open()
        try:
            challenge = self.get_license_challenge(session_id, pssh)
            license_ = _license.request_license(
                http, target, self.system, challenge, authorization,
                decode=(self.system == "playready"),
            )
            self.parse_license(session_id, license_)
            keys = self.get_keys(session_id)
        finally:
            self.close(session_id)

        if not keys:
            raise SigmaLicenseError(
                "License parsed but held no content keys — the device is likely revoked by "
                "this merchant. Try another device or a remote CDM."
            )
        return keys


def obtain_keys(
    device: Union[str, Path, Device],
    pssh: str,
    authorization: Authorization,
    host: Optional[str] = None,
    url: Optional[str] = None,
    http=None,
) -> List[Key]:
    """One-shot: device (path or Device) + PSSH + Authorization -> [Key]."""
    if not isinstance(device, Device):
        device = Device.load(device)
    return Cdm.from_device(device).obtain_keys(pssh, authorization, host=host, url=url, http=http)
