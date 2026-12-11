"""Offline self-check for the SigmaDRM auth layer (no network, no engine deps needed).

Run: python -m pytest tests/  OR  python tests/test_authorization.py
"""
import base64
import json
import time

from pysigmadrm.authorization import Authorization, decode_jwt
from pysigmadrm.exceptions import SessionExpired, SigmaAuthError
from pysigmadrm.license import license_url


def _make_jwt(sdi: dict, exp: int) -> str:
    def seg(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    # sdi is a *stringified* JSON inside the payload, as SigmaDRM issues it.
    return ".".join(
        [
            seg({"alg": "HS256", "typ": "JWT"}),
            seg({"jti": "x", "sdi": json.dumps(sdi), "iat": exp - 60, "exp": exp}),
            "sig",
        ]
    )


def test_userid_derived_from_jwt_sdi():
    tok = _make_jwt({"user": "u123", "merchant": "m"}, exp=int(time.time()) + 600)
    assert Authorization("m", "app", tok).resolve_user_id() == "u123"


def test_custom_data_is_valid_and_complete():
    tok = _make_jwt({"user": "42"}, exp=int(time.time()) + 600)
    data = json.loads(base64.b64decode(Authorization("m", "app", tok).custom_data()))
    assert data == {"userId": "42", "sessionId": tok, "merchantId": "m", "appId": "app"}


def test_from_custom_data_roundtrip():
    tok = _make_jwt({"user": "42"}, exp=int(time.time()) + 600)
    a1 = Authorization("m", "app", tok, user_id="42")
    a2 = Authorization.from_custom_data(a1.custom_data())
    assert (a2.merchant_id, a2.app_id, a2.session_id, a2.user_id) == ("m", "app", tok, "42")


def test_expired_session_raises():
    tok = _make_jwt({"user": "42"}, exp=int(time.time()) - 1)
    try:
        Authorization("m", "app", tok).check_not_expired()
        assert False, "expected SessionExpired"
    except SessionExpired:
        pass


def test_missing_userid_raises():
    tok = _make_jwt({"merchant": "m"}, exp=int(time.time()) + 600)  # no sdi.user
    try:
        Authorization("m", "app", tok).custom_data()
        assert False, "expected SigmaAuthError"
    except SigmaAuthError:
        pass


def test_opaque_session_not_a_jwt():
    assert decode_jwt("opaque-session-token") is None


def test_license_url_building():
    assert license_url("license.sigmadrm.com", "playready") == \
        "https://license.sigmadrm.com/license/verify/playready"
    assert license_url("https://drm.example.com/", "widevine") == \
        "https://drm.example.com/license/verify/widevine"
    full = "https://x/license/verify/playready"
    assert license_url(full, "widevine") == full  # already a full endpoint, left as-is


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok  {name}")
    print("all passed")
