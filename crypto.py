import base64
import hashlib
import hmac
import json
import re
import time

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings
from django.core.serializers.json import DjangoJSONEncoder

NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
DATE_RE = re.compile(r"^[1-9][0-9]{0,16}$")
_B64_RE = re.compile(r"^[A-Za-z0-9_-]*$")


def unix_now():
    return int(time.time())


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value):
    if not isinstance(value, str) or not _B64_RE.fullmatch(value):
        return None
    try:
        return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception:
        return None


def _hkdf(secret, info):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(secret.encode("utf-8"))


def _fernet(secret):
    # Fernet wants the standard padded urlsafe form of these 32 bytes.
    return Fernet(base64.urlsafe_b64encode(_hkdf(secret, b"apiss-v1")))


def seal(data):
    return _fernet(settings.SECRET_KEY).encrypt(data).decode("ascii")


def open_secret(token):
    secrets = [settings.SECRET_KEY, *getattr(settings, "SECRET_KEY_FALLBACKS", ())]
    last = None
    for secret in secrets:
        try:
            return _fernet(secret).decrypt(token.encode("ascii"))
        except (InvalidToken, ValueError, TypeError) as exc:
            last = exc
    if last is not None:
        raise last
    raise InvalidToken()


def open_identity():
    from .models import Identity

    row = Identity.objects.first()
    if row is None:
        return None
    try:
        name = open_secret(row.name).decode("utf-8")
        seed = open_secret(row.signing_key)
    except Exception:
        return None
    if not NAME_RE.fullmatch(name) or len(seed) != 32:
        return None
    return name, seed


def new_seed():
    return Ed25519PrivateKey.generate().private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_b64(seed):
    raw = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )
    return b64url_encode(raw)


def sign(seed, message):
    return b64url_encode(
        Ed25519PrivateKey.from_private_bytes(seed).sign(message.encode("utf-8"))
    )


def verify(public, message, signature):
    raw_pub = b64url_decode(public)
    raw_sig = b64url_decode(signature)
    if raw_pub is None or raw_sig is None or len(raw_pub) != 32 or len(raw_sig) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(raw_pub).verify(
            raw_sig, message.encode("utf-8")
        )
    except Exception:
        return False
    return True


def request_message(host, peer, method, path, date, body):
    digest = hashlib.sha256(body).hexdigest()
    return f"apiss-req-v1\n{host}\n{peer}\n{method}\n{path}\n{date}\n{digest}"


def response_message(host, status, date, body):
    digest = hashlib.sha256(body).hexdigest()
    return f"apiss-res-v1\n{host}\n{status}\n{date}\n{digest}"


def _cursor_key():
    return _hkdf(settings.SECRET_KEY, b"apiss-cursor-v1")


def filter_hash(raw_filter):
    canon = json.dumps(
        raw_filter, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def make_cursor(peer, model, raw_filter, pk):
    payload = json.dumps(
        {"f": filter_hash(raw_filter), "m": model, "p": peer, "pk": pk},
        cls=DjangoJSONEncoder,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    mac = hmac.new(_cursor_key(), payload, hashlib.sha256).digest()
    return b64url_encode(payload) + "." + b64url_encode(mac)


def open_cursor(token):
    if not isinstance(token, str) or token.count(".") != 1:
        return None
    payload_b64, mac_b64 = token.split(".", 1)
    payload = b64url_decode(payload_b64)
    mac = b64url_decode(mac_b64)
    if payload is None or mac is None:
        return None
    expected = hmac.new(_cursor_key(), payload, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        return None
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or set(data) != {"f", "m", "p", "pk"}:
        return None
    return data
