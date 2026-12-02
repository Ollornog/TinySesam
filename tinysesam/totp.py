"""TOTP (time-based 2FA) — pyotp; optional qrcode for the enrollment QR."""
from __future__ import annotations
import base64

import pyotp



def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str, issuer: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer or "TinySesam")


#: Which time steps a code may come from, per `totp_window` (T-57): (steps back, steps ahead).
#: RFC 6238 §5.2 recommends at most one step back for the transmission delay; a step ahead only
#: covers a device whose clock runs fast — phones set their clock from the network.
WINDOWS = {"current": (0, 0), "previous": (1, 0), "previous_and_next": (1, 1)}


def verify(secret: str, code: str, window: str = "previous") -> bool:
    """Does the code match one of the steps `window` allows (a key of `WINDOWS`)? Yes/no only, no consumption."""
    if not secret or not code:
        return False
    try:
        back, ahead = WINDOWS[window]
        return matching_step(secret, code, back, ahead) is not None
    except Exception:
        return False


def matching_step(secret: str, code: str, window: int = 1, ahead=None):
    """Which time step matches this code — or None.

    `verify()` only says yes/no. For single use the caller has to know WHICH
    step was hit: a window of a step back and a step ahead allowed three steps, so a code was valid any number
    of times for 90 seconds (NIST SP 800-63B requires exactly once). Without this information the consumption
    cannot be booked.

    `window` is the number of steps back, `ahead` the number of steps ahead (None = as many as back, the
    symmetric window up to T-57). The manager passes the pair from `WINDOWS[cfg.totp_window]`.
    """
    try:
        import time as _t

        import pyotp
    except ModuleNotFoundError:
        return None
    ahead = window if ahead is None else ahead
    clean = str(code).strip().replace(" ", "")
    totp = pyotp.TOTP(secret)
    now = int(_t.time())
    for offset in range(-window, ahead + 1):
        moment = now + offset * totp.interval
        if pyotp.utils.strings_equal(str(totp.at(moment)), clean):
            return moment // totp.interval
    return None


def qr_svg(uri: str):
    """The QR code of `uri` as SVG text (or None if qrcode is not installed → the UI then shows the secret).

    Drawn from qrcode's module matrix, without an image library (T-110: until then `qrcode[pil]` pulled Pillow, a large
    C library, for one PNG). Error correction M and a quiet zone of four modules, as `qrcode.make` drew it. One path,
    no `style` attribute and no script; the dark modules take SVG's default fill, the white background is the
    quiet zone a scanner needs on any page, dark mode included.

    qrcode is imported here, when a QR is drawn — not with the module: every start imports `totp`, most never draw a
    QR (T-112, heavy optional imports only where they are used)."""
    try:
        import qrcode
    except Exception:
        return None
    code = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=4)
    code.add_data(uri)
    code.make(fit=True)
    matrix = code.get_matrix()
    size = len(matrix)
    path = []
    for y, row in enumerate(matrix):
        x = 0
        while x < size:
            if not row[x]:
                x += 1
                continue
            run = 1
            while x + run < size and row[x + run]:
                run += 1
            path.append(f"M{x} {y}h{run}v1h-{run}z")
            x += run
    return (f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {size} {size}' shape-rendering='crispEdges'>"
            f"<rect width='{size}' height='{size}' fill='#fff'/><path d='{''.join(path)}'/></svg>")


def qr_data_uri(uri: str):
    """The QR code of `uri` as an SVG `data:` URI for an `<img src>` (or None without qrcode) — see `qr_svg`.
    Until T-110 a PNG; an `<img>` shows both, and the strict CSP's `img-src` allows `data:` for both."""
    svg = qr_svg(uri)
    if svg is None:
        return None
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()
# probe T-205 (b): to be closed unmerged
