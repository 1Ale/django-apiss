import json
import logging

import django
from django.core.serializers.json import DjangoJSONEncoder
from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt

from . import crypto
from .crypto import DATE_RE, NAME_RE
from .models import Peer
from .query import ApiError, NotFound, run_query

logger = logging.getLogger("apiss")

UNAVAILABLE = b'{"error":"unavailable"}'
METHOD = b'{"error":"method"}'
BAD = b'{"error":"bad request"}'
NOT_FOUND = b'{"error":"not found"}'
TOO_LARGE = b'{"error":"body too large"}'
MEDIA = b'{"error":"unsupported media type"}'
UNAUTHORIZED = b'{"error":"unauthorized"}'
MAX_BODY = 65536


def accepted_methods():
    if django.VERSION >= (6, 2):
        return ("POST", "QUERY")
    return ("POST",)


def _peer_log(request):
    raw = request.headers.get("Apiss-Peer", "")
    return raw if NAME_RE.fullmatch(raw) else "-"


def _finish(request, status, body, *, seed=None):
    response = HttpResponse(body, status=status, content_type="application/json; charset=utf-8")
    response["Cache-Control"] = "no-store"
    if status == 405:
        response["Allow"] = ", ".join(accepted_methods())
    if seed is not None:
        date = str(crypto.unix_now())
        message = crypto.response_message(request.get_host().lower(), status, date, body)
        response["Apiss-Date"] = date
        response["Apiss-Signature"] = crypto.sign(seed, message)
    logger.info("%s %s", _peer_log(request), status)
    return response


def _media_ok(value):
    if not value:
        return False
    return value.strip().lower() in {
        "application/json",
        "application/json; charset=utf-8",
        "application/json;charset=utf-8",
    }


def _json_value(value):
    if isinstance(value, list):
        return all(item is None or isinstance(item, (str, int, float, bool)) for item in value)
    return value is None or isinstance(value, (str, int, float, bool))


@csrf_exempt
def endpoint(request):
    opened = crypto.open_identity()
    if opened is None:
        return _finish(request, 503, UNAVAILABLE)
    _name, seed = opened
    if request.method not in accepted_methods():
        return _finish(request, 405, METHOD, seed=seed)
    if request.META.get("QUERY_STRING") or request.path != "/apiss":
        return _finish(request, 400, BAD, seed=seed)
    length = request.META.get("CONTENT_LENGTH")
    if length is not None:
        if not str(length).isdigit() or int(length) > MAX_BODY:
            status, body = (413, TOO_LARGE) if str(length).isdigit() else (400, BAD)
            return _finish(request, status, body, seed=seed)
    raw = request.body
    if len(raw) > MAX_BODY:
        return _finish(request, 413, TOO_LARGE, seed=seed)
    if not _media_ok(request.headers.get("Content-Type", "")):
        return _finish(request, 415, MEDIA, seed=seed)
    peer_name = request.headers.get("Apiss-Peer", "")
    date = request.headers.get("Apiss-Date", "")
    signature = request.headers.get("Apiss-Signature", "")
    if not NAME_RE.fullmatch(peer_name) or not DATE_RE.fullmatch(date):
        return _finish(request, 401, UNAUTHORIZED, seed=seed)
    signature_bytes = crypto.b64url_decode(signature)
    if signature_bytes is None or len(signature_bytes) != 64:
        return _finish(request, 401, UNAUTHORIZED, seed=seed)
    if abs(crypto.unix_now() - int(date)) > 300:
        return _finish(request, 401, UNAUTHORIZED, seed=seed)
    peer = Peer.objects.filter(name=peer_name, is_active=True).first()
    if peer is None:
        return _finish(request, 401, UNAUTHORIZED, seed=seed)
    message = crypto.request_message(
        request.get_host().lower(),
        peer_name,
        request.method,
        request.path,
        date,
        raw,
    )
    if not crypto.verify(peer.verify_key, message, signature):
        return _finish(request, 401, UNAUTHORIZED, seed=seed)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return _finish(request, 400, BAD, seed=seed)
    if not isinstance(data, dict) or not isinstance(data.get("type"), str):
        return _finish(request, 400, BAD, seed=seed)
    if data["type"] != "query":
        return _finish(request, 400, BAD, seed=seed)
    model_label = data.get("model")
    raw_filter = data.get("filter", {})
    limit = data.get("limit", 100)
    cursor = data.get("cursor", None)
    if (
        not isinstance(model_label, str)
        or model_label.count(".") != 1
        or model_label.startswith(".")
        or model_label.endswith(".")
        or not isinstance(raw_filter, dict)
        or any(not isinstance(key, str) or not _json_value(item) for key, item in raw_filter.items())
        or isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= 200
        or (cursor is not None and not isinstance(cursor, str))
    ):
        return _finish(request, 400, BAD, seed=seed)
    try:
        page = run_query(peer, model_label, raw_filter, limit, cursor)
    except NotFound:
        return _finish(request, 404, NOT_FOUND, seed=seed)
    except ApiError:
        return _finish(request, 400, BAD, seed=seed)
    body = json.dumps(
        page,
        cls=DjangoJSONEncoder,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return _finish(request, 200, body, seed=seed)
