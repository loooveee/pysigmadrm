from __future__ import annotations

import base64
from typing import Optional, Union

from pysigmadrm.authorization import Authorization
from pysigmadrm.exceptions import SigmaAuthError, SigmaLicenseError

VENDOR_HOST = "license.sigmadrm.com"  # default; most merchants self-host (e.g. sdrm.<domain>)


def license_url(target: str, system: str) -> str:
    """Build the license endpoint. `target` may be a full URL or just a host."""
    if "/license/verify/" in target:
        return target
    host = target.rstrip("/")
    if "://" not in host:
        host = "https://" + host
    return f"{host}/license/verify/{system}"


def request_license(
    http,
    target: str,
    system: str,
    challenge: Union[str, bytes],
    authorization: Authorization,
    decode: bool = True,
) -> Union[str, bytes]:
    """POST a DRM challenge to SigmaDRM, unwrap {"license": "<b64>"}, return the raw license.

    `decode=True` returns str (for PlayReady SOAP/XML); pass decode=False for binary
    licenses (Widevine) to get bytes.
    """
    url = license_url(target, system)
    r = http.post(url, data=challenge, headers=authorization.headers())

    body = None
    try:
        body = r.json()
    except ValueError:
        pass

    if isinstance(body, dict) and body.get("license"):
        raw = base64.b64decode(body["license"])
        if not decode:
            return raw
        try:
            return raw.decode()
        except UnicodeDecodeError:
            return raw

    # SigmaDRM signals auth/entitlement failures as an error object, sometimes with HTTP 200.
    if isinstance(body, dict) and (body.get("msg") or body.get("ec") is not None):
        raise SigmaAuthError(
            f"[{r.status_code}] ec={body.get('ec')} msg={body.get('msg')!r}. "
            "Check userId matches the sessionId JWT's sdi.user and refresh the sessionId."
        )
    if r.status_code != 200:
        raise SigmaLicenseError(f"License request failed: [{r.status_code}] {r.text[:200]}")

    # Some deployments return the raw license with no JSON wrapper.
    return r.text if decode else r.content
