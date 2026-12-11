# pysigmadrm

A SigmaDRM CDM library, shaped like [`pywidevine`](https://github.com/devine-dl/pywidevine).
Use it to recover content keys from **any** site that uses SigmaDRM — it is not tied to a
particular service.

SigmaDRM is **not a new cipher** — it is a license-server + session-auth
wrapper around standard CENC Widevine / PlayReady / FairPlay. So there is no native CDM to
reimplement. `pysigmadrm` implements the universal SigmaDRM layer and delegates the DRM crypto
to a real engine CDM:

- **PlayReady** via [`pyplayready`](https://git.gay/ready-dl/pyplayready) — `.prd` devices
- **Widevine** via [`pywidevine`](https://github.com/devine-dl/pywidevine) — `.wvd` devices

What the library owns (identical on every SigmaDRM deployment):

- the `custom-data` auth header: `base64(JSON{userId, sessionId, merchantId, appId})`
- the endpoint pattern: `<host>/license/verify/<system>`
- the `{"license": "<b64>"}` response unwrap
- sessionId JWT semantics (userId derivation, expiry)

What the caller provides (site-specific, exactly as pywidevine leaves to you): the PSSH, a
device, and the four identifiers (captured from the site's player/network traffic).

> **Prefer PlayReady.** Sigma's optional WASM "license encryption" (`sigma_drm.js` /
> SigmaPacker) packs only the *Widevine* path. The Widevine path works here only when a site
> has license-encryption disabled; PlayReady is always clean.

## Install

```bash
pip install -e .                 # installs pysigmadrm + requests, click
```

Then install the DRM engine(s) you need — these do the actual CDM crypto and are **not** bundled:

```bash
# PlayReady (.prd devices) — recommended path, not on PyPI:
pip install git+https://git.gay/ready-dl/pyplayready
#   or from a local checkout:
pip install -e /path/to/pyplayready

# Widevine (.wvd devices):
pip install pywidevine
```

## Library

High-level — the library performs the license POST:

```python
from pysigmadrm import Device, Cdm, Authorization

device = Device.load("device.prd")              # or "device.wvd"
cdm = Cdm.from_device(device)

auth = Authorization(
    merchant_id="<merchantId>",                 # static, from the site's drmConfig
    app_id="<appId>",                           # static, from the site's drmConfig
    session_id="<sessionId>",                   # per-playback token (expires fast)
    # user_id is auto-derived from the sessionId JWT's sdi.user if omitted
)

for key in cdm.obtain_keys("<PSSH>", auth, host="<license host>"):
    print(key)                                  # <kid>:<key>
```

Low-level — mirror pywidevine and POST the challenge yourself:

```python
sid = cdm.open()
challenge = cdm.get_license_challenge(sid, pssh)
resp = requests.post(cdm.license_url("<host>"), data=challenge, headers=auth.headers())
license_ = base64.b64decode(resp.json()["license"])          # unwrap
cdm.parse_license(sid, license_.decode())                    # str for PlayReady
keys = cdm.get_keys(sid)
cdm.close(sid)
```

Already captured a `custom-data` header from devtools? Skip the IDs:

```python
auth = Authorization.from_custom_data("<base64 custom-data>")
```

## CLI

```bash
pysigmadrm license DEVICE "<PSSH>" -m <merchant> -a <app> -s <sessionId> -H <license host>
pysigmadrm license DEVICE "<PSSH>" -c "<base64 custom-data>" -H <license host>
pysigmadrm decode-token "<sessionId JWT>"      # inspect sdi.user / exp when debugging 401s
```

`DEVICE` is a `.prd` (PlayReady) or `.wvd` (Widevine) file — the system is detected from the
extension.

## Gotchas (handled by the library)

- **`userId` must match** the sessionId JWT's `sdi.user`, or the server returns
  `401 {"ec":..,"msg":"Invalid token"}`. Omit `user_id` and it is derived from the JWT.
- **`sessionId` expires fast** (JWT `exp`, often minutes). `obtain_keys()` checks `exp` first
  and raises `SessionExpired`; always capture a fresh token.
- **License host is usually self-hosted** (`drm.<domain>` / `sdrm.<domain>`), not
  `license.sigmadrm.com`. Pass it via `host=` / `-H`.
- **Empty license** = the device is likely revoked by that merchant → swap device / use a
  remote CDM.
- Once you have `kid:key`, content is standard CENC → decrypt with `mp4decrypt` / shaka-packager.
```
