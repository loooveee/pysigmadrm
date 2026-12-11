class SigmaError(Exception):
    """Base error for pysigmadrm."""


class SessionExpired(SigmaError):
    """The sessionId (JWT) is past its `exp`. Fetch a fresh playback/get-link response."""


class SigmaAuthError(SigmaError):
    """License server rejected the auth (bad/missing userId, stale sessionId, wrong merchant/app)."""


class SigmaLicenseError(SigmaError):
    """License server returned no license (empty response / revoked device / server fault)."""
