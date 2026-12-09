import json
import ssl
import urllib.error
import urllib.request

from django.core.exceptions import ValidationError

from . import crypto
from .models import authority, normalize_base_url

_OPENER = None


class ApissError(Exception):
    pass


class ApissCallError(ApissError):
    pass


class ApissSignatureError(ApissError):
    def __init__(self):
        super().__init__("response signature failed")


class ApissResponseError(ApissError):
    def __init__(self, status, code):
        self.status = status
        self.code = code
        super().__init__(f"{status} {code}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ApissCallError("redirect")


def _opener():
    global _OPENER
    if _OPENER is None:
        _OPENER = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            _NoRedirect(),
        )
    return _OPENER


def query(peer, model, filter=None, limit=100, cursor=None):
    opened = crypto.open_identity()
    if opened is None:
        raise ApissCallError("API is off")
    if not peer.base_url:
        raise ApissCallError("peer has no base_url")
    try:
        if normalize_base_url(peer.base_url) != peer.base_url:
            raise ApissCallError("peer base_url must be an https origin")
    except ValidationError as exc:
        raise ApissCallError("peer base_url must be an https origin") from exc
    name, seed = opened
    body = json.dumps(
        {
            "type": "query",
            "model": model,
            "filter": {} if filter is None else filter,
            "limit": limit,
            "cursor": cursor,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    date = str(crypto.unix_now())
    host = authority(peer.base_url)
    url = peer.base_url + "/apiss"
    message = crypto.request_message(host, name, "POST", "/apiss", date, body)
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Apiss-Peer": name,
            "Apiss-Date": date,
            "Apiss-Signature": crypto.sign(seed, message),
        },
    )
    try:
        with _opener().open(request, timeout=10) as response:
            status = response.status
            headers = response.headers
            raw = response.read()
    except urllib.error.HTTPError as exc:
        status = exc.code
        headers = exc.headers
        raw = exc.read()
    if status == 503 and raw == b'{"error":"unavailable"}':
        raise ApissResponseError(503, "unavailable")
    date_header = headers.get("Apiss-Date", "")
    signature = headers.get("Apiss-Signature", "")
    if (
        not crypto.DATE_RE.fullmatch(date_header)
        or abs(crypto.unix_now() - int(date_header)) > 300
        or not crypto.verify(
            peer.verify_key,
            crypto.response_message(host, status, date_header, raw),
            signature,
        )
    ):
        raise ApissSignatureError
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApissSignatureError from exc
    if status != 200:
        code = data.get("error") if isinstance(data, dict) else ""
        raise ApissResponseError(status, code if isinstance(code, str) else "")
    return data
