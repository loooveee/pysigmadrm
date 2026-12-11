import json
import logging
from pathlib import Path
from typing import Optional

import click

from pysigmadrm import __version__
from pysigmadrm.authorization import Authorization, decode_jwt


@click.group(invoke_without_command=True)
@click.option("-v", "--version", is_flag=True, default=False, help="Print version information.")
@click.option("-d", "--debug", is_flag=True, default=False, help="Enable DEBUG level logs.")
def main(version: bool, debug: bool) -> None:
    """SigmaDRM CDM — recover content keys from any SigmaDRM site (like pywidevine)."""
    logging.basicConfig(level=logging.DEBUG if debug else logging.INFO)
    logging.getLogger().info("pysigmadrm version %s", __version__)
    if version:
        return


def _authorization(custom_data, merchant, app, user, session_id) -> Authorization:
    if custom_data:
        return Authorization.from_custom_data(custom_data)
    if not (merchant and app and session_id):
        raise click.UsageError(
            "Provide either --custom-data (a captured base64 header) or "
            "--merchant, --app and --session together."
        )
    return Authorization(merchant_id=merchant, app_id=app, session_id=session_id, user_id=user)


@main.command(name="license")
@click.argument("device", type=Path)
@click.argument("pssh", type=str)
@click.option("-c", "--custom-data", type=str, help="Captured base64 `custom-data` header.")
@click.option("-m", "--merchant", type=str, help="merchantId (from the site's drmConfig).")
@click.option("-a", "--app", type=str, help="appId (from the site's drmConfig).")
@click.option("-u", "--user", type=str, help="userId (else derived from the sessionId JWT).")
@click.option("-s", "--session", "session_id", type=str, help="sessionId (per-playback token).")
@click.option("-H", "--host", type=str, help="License host, e.g. license.sigmadrm.com.")
@click.option("--url", type=str, help="Full license URL (overrides --host).")
def license_(device, pssh, custom_data, merchant, app, user, session_id, host, url):
    """Recover kid:key for a SigmaDRM PSSH using a .prd (PlayReady) or .wvd (Widevine) device."""
    from pysigmadrm.cdm import obtain_keys

    log = logging.getLogger("license")
    authorization = _authorization(custom_data, merchant, app, user, session_id)
    for key in obtain_keys(device, pssh, authorization, host=host, url=url):
        log.info("%s", key)


@main.command(name="decode-token")
@click.argument("session_id", type=str)
def decode_token(session_id):
    """Decode a sessionId JWT — show sdi (user/asset/CRT), iat, exp. Helps debug 'Invalid token'."""
    claims = decode_jwt(session_id)
    if claims is None:
        click.echo("Not a JWT (opaque callback-mode session).")
        return
    click.echo(json.dumps(claims, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
