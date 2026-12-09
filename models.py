import ipaddress
from urllib.parse import urlsplit

from django.apps import apps
from django.core.exceptions import FieldDoesNotExist, ValidationError
from django.db import models

from .crypto import NAME_RE, b64url_decode, b64url_encode

FORBIDDEN_APPS = frozenset(
    {
        "apiss",
        "auth",
        "sessions",
        "admin",
        "contenttypes",
        "account",
        "socialaccount",
    }
)


def host_ascii(hostname):
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return hostname.encode("idna").decode("ascii")
    return hostname


def authority(url):
    parts = urlsplit(url)
    host = host_ascii(parts.hostname)
    try:
        ipaddress.IPv6Address(parts.hostname)
    except ValueError:
        pass
    else:
        host = f"[{host}]"
    if parts.port and parts.port != 443:
        return f"{host}:{parts.port}"
    return host


def normalize_base_url(value):
    if value == "":
        return ""
    parts = urlsplit(value.strip())
    if (
        parts.scheme != "https"
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or parts.path not in ("",)
        or not parts.hostname
    ):
        raise ValidationError("Enter an https origin with an empty path.")
    return "https://" + authority(value.strip())


def canonical_verify_key(value):
    raw = b64url_decode(value.strip().rstrip("="))
    if raw is None or len(raw) != 32:
        raise ValidationError("Enter the 32-byte verify key in base64url.")
    return b64url_encode(raw)


def load_concrete(app_label, object_name):
    if app_label in FORBIDDEN_APPS:
        return None
    try:
        model = apps.get_model(app_label, object_name)
    except LookupError:
        return None
    if (
        model is None
        or model._meta.proxy
        or model._meta.swapped
        or model._meta.app_label != app_label
        or model._meta.object_name != object_name
        or model._meta.app_label in FORBIDDEN_APPS
    ):
        return None
    return model


def concrete_models():
    found = []
    for model in apps.get_models():
        if load_concrete(model._meta.app_label, model._meta.object_name) is model:
            found.append(model)
    return sorted(found, key=lambda model: (model._meta.app_label, model._meta.object_name))


def forward_field(model, name):
    if name == "pk":
        return model._meta.pk
    try:
        field = model._meta.get_field(name)
    except FieldDoesNotExist:
        return None
    if getattr(field, "many_to_many", False) and not getattr(field, "auto_created", False):
        return field
    if getattr(field, "concrete", False) and not getattr(field, "auto_created", False):
        return field
    return None


class Identity(models.Model):
    locked = models.BooleanField(default=True, unique=True, editable=False)
    name = models.TextField()
    signing_key = models.TextField()

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(locked=True),
                name="apiss_identity_one",
            )
        ]

    def save(self, *args, **kwargs):
        self.locked = True
        super().save(*args, **kwargs)

    def __str__(self):
        return "Identity"


class Peer(models.Model):
    name = models.CharField(max_length=64, unique=True)
    base_url = models.CharField(max_length=255, blank=True, default="")
    verify_key = models.CharField(max_length=43, unique=True)
    is_active = models.BooleanField(default=True)

    def clean(self):
        super().clean()
        self.name = (self.name or "").strip()
        if not NAME_RE.fullmatch(self.name):
            raise ValidationError({"name": "Use 1–64 characters: letters, digits, dot, underscore, hyphen."})
        self.base_url = normalize_base_url(self.base_url or "")
        self.verify_key = canonical_verify_key(self.verify_key)

    def __str__(self):
        return self.name


class AuthorizedModel(models.Model):
    peer = models.ForeignKey(Peer, on_delete=models.CASCADE, related_name="authorized_models")
    app_label = models.CharField(max_length=100)
    model = models.CharField(max_length=100)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["peer", "app_label", "model"],
                name="apiss_one_model_per_peer",
            )
        ]

    def clean(self):
        super().clean()
        if load_concrete(self.app_label, self.model) is None:
            raise ValidationError("This model is not available.")

    def __str__(self):
        return f"{self.app_label}.{self.model}"


class AuthorizedField(models.Model):
    authorized_model = models.ForeignKey(
        AuthorizedModel, on_delete=models.CASCADE, related_name="fields"
    )
    name = models.CharField(max_length=128)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["authorized_model", "name"],
                name="apiss_one_field",
            )
        ]

    def clean(self):
        super().clean()
        if not self.authorized_model_id:
            return
        model = load_concrete(self.authorized_model.app_label, self.authorized_model.model)
        if model is None or "__" in (self.name or "") or forward_field(model, self.name) is None:
            raise ValidationError({"name": "Enter a field of this model."})

    def __str__(self):
        return self.name


class MatchGroup(models.Model):
    authorized_model = models.ForeignKey(
        AuthorizedModel, on_delete=models.CASCADE, related_name="groups"
    )

    def __str__(self):
        return f"group {self.pk}"


class Condition(models.Model):
    group = models.ForeignKey(MatchGroup, on_delete=models.CASCADE, related_name="conditions")
    lookup = models.CharField(max_length=255)
    value = models.JSONField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["group", "lookup"],
                name="apiss_one_lookup",
            )
        ]

    def clean(self):
        super().clean()
        if not self.group_id:
            return
        from .query import ApiError, validate_policy_lookup

        model = load_concrete(
            self.group.authorized_model.app_label,
            self.group.authorized_model.model,
        )
        if model is None:
            raise ValidationError("This model is not available.")
        try:
            validate_policy_lookup(model, self.lookup, self.value)
        except ApiError as exc:
            raise ValidationError(
                {"lookup": "Enter a lookup on a concrete field of this model."}
            ) from exc

    def __str__(self):
        return self.lookup
