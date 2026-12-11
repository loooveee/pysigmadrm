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

## Research notes

How a SigmaDRM license exchange is structured, for anyone studying the protocol or building
analysis tooling on top of this library. The library handles the protocol; identifying the
inputs for a given deployment is the manual part.

1. **Recognising SigmaDRM.** A license request is a `POST` to `.../license/verify/{playready|widevine}`
   carrying a base64 `custom-data` header; the client bundle references `sigma_drm.js` /
   `SigmaPacker` / `custom-data`.
2. **PlayReady is the clean path.** SigmaDRM's optional WASM "license encryption" packs only the
   Widevine path, so PlayReady challenges can be reproduced directly with a `.prd` device.
3. **PSSH.** For DASH, the `<ContentProtection>` element for
   `urn:uuid:9a04f079-9840-4286-ab92-e65be0885f95` carries the PlayReady `<cenc:pssh>`.
4. **The four identifiers** (decode the `custom-data` header, or read them from the service's
   own player configuration):
   - `merchantId`, `appId` — static per application.
   - `sessionId` — per-session token; short-lived (JWT `exp`, often minutes).
   - `userId` — must match the sessionId JWT's `sdi.user`; omit it and the library derives it.
     Use `pysigmadrm decode-token <jwt>` to inspect.
5. **License host** — frequently self-hosted (`drm.<domain>` / `sdrm.<domain>`) rather than
   `license.sigmadrm.com`.
6. The returned license is standard CENC; a recovered `kid:key` is consumed by standard tools.

### Vendor endpoints (defaults; deployments often self-host)

| System        | Production                                            |
|---------------|-------------------------------------------------------|
| Widevine      | `license.sigmadrm.com/license/verify/widevine`        |
| PlayReady     | `license.sigmadrm.com/license/verify/playready`       |
| FairPlay      | `license.sigmadrm.com/license/verify/fairplay`        |
| FairPlay cert | `cert.sigmadrm.com/app/fairplay/{merchantId}/{appId}` |

(Staging mirrors these as `license-staging.` / `cert-staging.`.)

### Authorization modes

Configured per app: **Allow All**, **Deny All**, **JWT**, **Callback**, plus a **License Proxy**
model. In JWT mode the `sessionId` is a JWT whose `sdi` (a stringified JSON) carries the rights
the server enforces: `user`, `merchant`, `asset`, and CRT options `keyExpireTime`,
`securityLevel`, `hdcpLevel`, `storeLicense`, `storeLicenseTime`, `allowRoot`.

## Disclaimer

1. This project is for educational and security-research purposes only.
2. It requires a valid DRM device (`.prd` / `.wvd`), which is **not** provided by this project.
3. This project does not condone piracy or any action against the terms of any DRM system.
4. All work here is the result of reverse-engineering, publicly available research, and trial
   and error.
5. Do not use this software to access any content for which you do not hold the legal rights or
   explicit permission.
6. The authors and contributors are not responsible for any misuse or for any illegal activity
   performed with this software.
7. By using this software you agree to comply with all applicable laws and regulations.
