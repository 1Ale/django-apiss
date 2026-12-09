from django.core.exceptions import FieldError, ValidationError
from django.db.models import Q

from .crypto import filter_hash, make_cursor, open_cursor
from .models import AuthorizedModel, forward_field, load_concrete


class ApiError(Exception):
    pass


class NotFound(ApiError):
    pass


def _scalar(value):
    return value is None or isinstance(value, (str, int, float, bool))


def _value_ok(lookup, value):
    if lookup.endswith("__in"):
        if not isinstance(value, list) or not all(_scalar(item) for item in value):
            raise ApiError
        return
    if isinstance(value, list) or not _scalar(value):
        raise ApiError


def _registered(field, name, method):
    try:
        return getattr(field, method)(name)
    except Exception:
        return None


def _tail_ok(field, tail):
    current = field
    for index, name in enumerate(tail):
        lookup = _registered(current, name, "get_lookup")
        transform = _registered(current, name, "get_transform")
        if index == len(tail) - 1 and lookup is not None:
            return
        if transform is None:
            raise ApiError
        output = transform.__dict__.get("output_field")
        if isinstance(output, type):
            current = output()
        elif output is not None:
            current = output
    if tail and _registered(current, "exact", "get_lookup") is None:
        raise ApiError


def _compiles(model, lookup, value):
    try:
        str(model._default_manager.filter(**{lookup: value}).query)
    except (FieldError, ValidationError, ValueError, TypeError) as exc:
        raise ApiError from exc


def parse_lookup(model, lookup, *, allow_hops):
    if not isinstance(lookup, str):
        raise ApiError
    parts = lookup.split("__")
    if not parts or any(part == "" for part in parts):
        raise ApiError
    hops = []
    current = model
    index = 0
    terminal = None
    while index < len(parts):
        field = forward_field(current, parts[index])
        if field is None:
            break
        rest = parts[index + 1 :]
        related = getattr(field, "related_model", None)
        continues = (
            rest
            and getattr(field, "is_relation", False)
            and related is not None
            and forward_field(related, rest[0]) is not None
        )
        if continues:
            if not allow_hops:
                raise ApiError
            hops.append(field)
            current = related
            index += 1
            continue
        terminal = field
        index += 1
        break
    if terminal is None:
        raise ApiError
    synthesized = False
    if getattr(terminal, "many_to_many", False):
        if not allow_hops:
            raise ApiError
        # The id list is the relation itself, not a request for the pk column.
        hops.append(terminal)
        current = terminal.related_model
        terminal = current._meta.pk
        synthesized = True
    tail = parts[index:]
    _tail_ok(terminal, tail)
    return hops, terminal, tail, synthesized


def _lookup_string(field, tail):
    return "__".join([field.name, *tail])


def validate_policy_lookup(model, lookup, value):
    _value_ok(lookup, value)
    _hops, terminal, tail, synthesized = parse_lookup(model, lookup, allow_hops=False)
    if synthesized:
        raise ApiError
    _compiles(model, _lookup_string(terminal, tail), value)


class _Scope:
    def __init__(self, peer):
        self.peer = peer
        self.rows = {}
        self.names = {}

    def row(self, model):
        key = model._meta.label
        if key not in self.rows:
            if load_concrete(model._meta.app_label, model._meta.object_name) is not model:
                self.rows[key] = None
            else:
                self.rows[key] = AuthorizedModel.objects.filter(
                    peer=self.peer,
                    app_label=model._meta.app_label,
                    model=model._meta.object_name,
                ).first()
        if self.rows[key] is None:
            raise ApiError
        return self.rows[key]

    def field_names(self, model):
        key = model._meta.label
        if key not in self.names:
            self.names[key] = set(
                self.row(model).fields.order_by("pk").values_list("name", flat=True)
            )
        return self.names[key]


def _server_queryset(model, row):
    groups = list(row.groups.order_by("pk").prefetch_related("conditions"))
    if not groups:
        return model._default_manager.none()
    loaded = [(group, list(group.conditions.all())) for group in groups]
    if any(not conditions for _group, conditions in loaded):
        return model._default_manager.all()
    parts = []
    for _group, conditions in loaded:
        lookups = {}
        for condition in conditions:
            validate_policy_lookup(model, condition.lookup, condition.value)
            lookups[condition.lookup] = condition.value
        parts.append(lookups)
    query = Q(**parts[0])
    for extra in parts[1:]:
        query = query | Q(**extra)
    return model._default_manager.filter(query)


def _authorize(scope, model, hops, terminal, synthesized):
    current = model
    for field in hops:
        if field.name not in scope.field_names(current):
            raise ApiError
        current = field.related_model
        scope.row(current)
    if not synthesized and terminal.name not in scope.field_names(current):
        raise ApiError


def _apply_client(qs, scope, model, raw_filter):
    for lookup, value in raw_filter.items():
        _value_ok(lookup, value)
        hops, terminal, tail, synthesized = parse_lookup(model, lookup, allow_hops=True)
        _authorize(scope, model, hops, terminal, synthesized)
        inner = _lookup_string(terminal, tail)
        if not hops:
            _compiles(model, inner, value)
            qs = qs.filter(**{inner: value})
            continue
        final_model = terminal.model
        _compiles(final_model, inner, value)
        current = _server_queryset(final_model, scope.row(final_model)).filter(**{inner: value})
        current = current.values("pk")
        for field in reversed(hops[1:]):
            owner = field.model
            current = _server_queryset(owner, scope.row(owner)).filter(
                **{f"{field.name}__in": current}
            )
            current = current.values("pk")
        qs = qs.filter(**{f"{hops[0].name}__in": current})
    return qs


def _row_pk(model, row, columns):
    if model._meta.pk.attname in row and model._meta.pk.attname in columns:
        return row[model._meta.pk.attname]
    if model._meta.pk.name in row and model._meta.pk.name in columns:
        return row[model._meta.pk.name]
    return row["pk"]


def run_query(peer, model_label, raw_filter, limit, cursor):
    app_label, _, object_name = model_label.partition(".")
    model = load_concrete(app_label, object_name)
    if model is None:
        raise NotFound
    scope = _Scope(peer)
    try:
        row = scope.row(model)
    except ApiError:
        raise NotFound
    names = list(row.fields.order_by("pk").values_list("name", flat=True))
    if not names:
        return {"model": model_label, "results": [], "next": None}
    resolved = []
    for name in names:
        field = forward_field(model, name)
        if field is None:
            raise ApiError
        resolved.append(field)
    # A many-to-many name authorizes a hop. It is not a column in the row.
    columns = [field.name for field in resolved if not getattr(field, "many_to_many", False)]
    if not columns:
        return {"model": model_label, "results": [], "next": None}
    scope.names[model._meta.label] = set(names)
    qs = _server_queryset(model, row)
    qs = _apply_client(qs, scope, model, raw_filter)
    if cursor is not None:
        opened = open_cursor(cursor)
        digest = filter_hash(raw_filter)
        if (
            opened is None
            or opened["p"] != peer.name
            or opened["m"] != model_label
            or opened["f"] != digest
        ):
            raise ApiError
        try:
            pk = model._meta.pk.to_python(opened["pk"])
        except (ValidationError, ValueError, TypeError) as exc:
            raise ApiError from exc
        qs = qs.filter(pk__gt=pk)
    hidden_pk = model._meta.pk.name not in columns and model._meta.pk.attname not in columns
    values = [*columns, "pk"] if hidden_pk else columns
    try:
        fetched = list(qs.order_by("pk").values(*values)[: limit + 1])
    except (FieldError, ValidationError, ValueError, TypeError) as exc:
        raise ApiError from exc
    more = len(fetched) > limit
    page = fetched[:limit]
    nxt = None
    if more and page:
        nxt = make_cursor(peer.name, model_label, raw_filter, _row_pk(model, page[-1], columns))
    return {
        "model": model_label,
        "results": [{name: item[name] for name in columns} for item in page],
        "next": nxt,
    }
