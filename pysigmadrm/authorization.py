from __future__ import annotations

import base64
import json
import time
from typing import Optional

from pysigmadrm.exceptions import SessionExpired, SigmaAuthError

# SigmaDRM's entire auth surface is the `custom-data` header:
#   base64( JSON{ userId, sessionId, merchantId, appId } )
#   - merchantId / appId : static per app, from the site's player/drmConfig.
#   - userId             : the end-user id; MUST match the sessionId JWT's sdi.user.
#   - sessionId          : per-playback token, usually a JWT, expires fast.
# This is identical on every SigmaDRM deployment, which is why it lives in the library.


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def decode_jwt(token: str) -> Optional[dict]:
    """Decode a sessionId JWT payload (no signature check — the client only reads it).

    Returns the payload with `sdi` parsed from its stringified JSON, or None if `token`
    isn't a JWT (e.g. an opaque callback-mode session).
    """
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception:
        return None
    sdi = payload.get("sdi")
    if isinstance(sdi, str):
        try:
            payload["sdi"] = json.loads(sdi)
        except Exception:
            pass
    return payload


class Authorization:
    """The four SigmaDRM identifiers, and the `custom-data` header derived from them."""

    def __init__(
        self,
        merchant_id: str,
        app_id: str,
        session_id: str,
        user_id: Optional[str] = None,
    ):
        self.merchant_id = merchant_id
        self.app_id = app_id
        self.session_id = session_id
        self.user_id = user_id

    @classmethod
    def from_custom_data(cls, custom_data_b64: str) -> "Authorization":
        """Rebuild from a `custom-data` header captured from a real license request."""
        data = json.loads(base64.b64decode(custom_data_b64))
        return cls(
            merchant_id=data["merchantId"],
            app_id=data["appId"],
            session_id=data["sessionId"],
            user_id=data.get("userId") or None,
        )

    def claims(self) -> Optional[dict]:
        """The decoded sessionId JWT payload (with `sdi` parsed), or None if opaque."""
        return decode_jwt(self.session_id)

    def resolve_user_id(self) -> str:
        """userId from the field, else the sessionId JWT's sdi.user (server cross-checks it)."""
        if self.user_id:
            return self.user_id
        sdi = (self.claims() or {}).get("sdi")
        user = sdi.get("user") if isinstance(sdi, dict) else None
        if not user:
            raise SigmaAuthError(
                "userId is required and could not be derived from the sessionId JWT. "
                "Provide user_id explicitly."
            )
        self.user_id = str(user)
        return self.user_id

    def check_not_expired(self, skew: int = 0) -> None:
        """Raise SessionExpired if the sessionId JWT is past exp. No-op for opaque sessions."""
        exp = (self.claims() or {}).get("exp")
        if exp is not None and time.time() + skew >= exp:
            raise SessionExpired(
                f"sessionId expired at {exp} (now {int(time.time())}). Capture a fresh one."
            )

    def custom_data(self) -> str:
        return base64.b64encode(
            json.dumps(
                {
                    "userId": self.resolve_user_id(),
                    "sessionId": self.session_id,
                    "merchantId": self.merchant_id,
                    "appId": self.app_id,
                }
            ).encode()
        ).decode()

    def headers(self) -> dict:
        """Headers for a SigmaDRM license POST."""
        return {
            "Content-Type": "application/octet-stream",
            "custom-data": self.custom_data(),
        }
