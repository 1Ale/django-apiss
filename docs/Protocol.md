# Server-to-server API

**Status:** agreed on 2026-12-09, adjusted the same day.  
**App:** `apiss`, Django, self-contained. The same app is installed in the other service. It does not import the host project's models.  
Models, fields, JSON keys, and error bodies are in English.

**Path:** `POST /apiss` for every request. The request type is in the body, under `type`.

A channel between two installations, or between an installation and another service. It exposes data and it fetches data. Both directions use the same signature. What each peer may read is policy in this app, not a second secret.

This replaces a Bearer token with a hash. The secret does not travel in the request. A party that only verifies stores the public key and, with the database leaked, cannot speak as anyone.

## 1. What the signature secures

Each installation has an Ed25519 key pair.

| Name | What it is | Where it lives |
|------|------------|----------------|
| Signing key | private seed, 32 bytes | `Identity` model, encrypted with this Django's `SECRET_KEY` |
| Name | who this installation claims to be when it calls | the same model, encrypted the same way |
| Verify key | public key, 32 bytes | on the `Peer` that accepts requests from this installation, in the clear |

The signature proves who sent the request and binds the JSON bytes. Whoever sees the HTTP at the Cloudflare edge can read the body and cannot issue another request or change the response without breaking the signature.

The signature does not hide the body from that edge. Data that must not pass through Cloudflare does not use the tunnel's public hostname.

A peer that receives only the verify key cannot impersonate this installation toward the others. There is one signing key per deploy.

mTLS does not identify the peer when the tunnel terminates TLS at Cloudflare: the client certificate stops at the edge, not in Django.

`django.core.signing` does not encrypt. The payload is readable to anyone who reads the column. Encryption is Fernet (`cryptography`, already installed). The Fernet key is HKDF-SHA256 of the `SECRET_KEY` as UTF-8, `info` `apiss-v1`, 32 bytes, then base64url. On read, try the `SECRET_KEY` and then each entry in `SECRET_KEY_FALLBACKS`. On write, always encrypt with the current `SECRET_KEY`. Changing the `SECRET_KEY` without the previous one in `SECRET_KEY_FALLBACKS` makes `Identity` unreadable: generate another pair and paste the verify key onto the peers again.

Ed25519 keys and the signature are base64url (RFC 4648 §5) without padding, on both sides. The public key is 32 bytes (43 characters). The signature is 64 bytes (86 characters).

## 2. Identity

A single `Identity` row. The admin does not allow a second one. The form asks for the name and offers to generate the pair. The seed is not shown again after it is saved. The verify key, derived from the seed, is shown so it can be copied.

| Form field | Persisted |
|------------|-----------|
| `name` | Fernet. Charset `[A-Za-z0-9._-]`, 1 to 64 characters. This is the `Apiss-Peer` this installation sends when it calls |
| signing key | Fernet of the seed |

Missing seed, unreadable ciphertext, or empty name: the route responds 503 (§9) and the admin reports that the API is off. Without a name, no outbound request is sent. An inbound request still works if the seed decrypts: the caller sends their own name, and the response is signed with this installation's seed.

The test pair in §11 is not installed on a deployment.

## 3. What the peer may read

The field list applies after the groups are unioned. There is one field list per model. A foreign key points at one row, not at the set of rows of that model. That is why the authorized model is not repeated in order to express OR. OR is a child group. Fields point at the single `AuthorizedModel`.

```
Peer
  AuthorizedModel          one per peer + model
    AuthorizedField        columns, once each
    MatchGroup             one filter; repeat means OR
      Condition            one lookup; the group is AND
```

### `Peer`

| Field | Rule |
|-------|------|
| `name` | unique, charset `[A-Za-z0-9._-]`, 1 to 64 characters. This is the `Apiss-Peer` that peer sends when it calls us. It is part of the signed message |
| `base_url` | optional. Empty when the peer only calls us. When set: `https`, no user or password, no query, no fragment, empty path. Store it without a trailing slash |
| `verify_key` | required, unique, base64url of the public key (32 bytes), in the clear |
| `is_active` | default true. An inactive peer fails as an anonymous request (§9) |

A set `base_url` is what allows calling that peer. Its response is signed and checked with `verify_key`.

There is no last-used field. Updating a row while handling the request would write to the database, and the method would stop being a read on the day it becomes QUERY.

### `AuthorizedModel`

| Field | Rule |
|-------|------|
| `peer` | FK, CASCADE |
| `app_label` | Django app that owns the model |
| `model` | class name |

Unique on (`peer`, `app_label`, `model`).

The admin only offers concrete models of this instance. These apps are excluded, and evaluation refuses them even if the row exists: `apiss`, `auth`, `sessions`, `admin`, `contenttypes`, `account`, and `socialaccount`. They hold the signing key itself, the session, the password hash, and the login token.

### `AuthorizedField`

| Field | Rule |
|-------|------|
| `authorized_model` | FK, CASCADE |
| `name` | concrete field or forward many-to-many on that model. No `__`. Not a reverse relation |

Unique on (`authorized_model`, `name`). An empty list returns no column. A response with no column returns no row and does not query the database: empty `results`, null `next`, status 200.

Each row's JSON carries only those names. A foreign key returns the id, not the related object. The contents of a `FileField` are not included. The name stored on the field is.

### `MatchGroup` and `Condition`

A `MatchGroup` belongs to one `AuthorizedModel`. Several groups are OR. Each group is one filter object, the same shape as the client `filter` in §5. The conditions in a group are the keys of that object.

| Field | Rule |
|-------|------|
| `group` | FK to `MatchGroup`, CASCADE |
| `lookup` | Django lookup path on this model. A concrete field, then optional transforms and a lookup (`code__gte`, `name__lower__icontains`). No relation hop. With no lookup at the end, Django uses `exact` |
| `value` | JSON: a scalar, `null`, or a list of those (`__in`). A nested object is refused |

Unique on (`group`, `lookup`).

The lookup is resolved the way a client filter key is (§5), with `get_transform` and `get_lookup`, starting from this model. A segment that is a relation is refused. A policy lookup may name a concrete field that is not an `AuthorizedField`. That filters rows without returning the column. The client filter may only name an authorized field (§5).

`value` is prepared the same way as a client filter value for that lookup. A lookup that does not resolve, a relation, or a value the lookup does not accept is a 400. The condition is not dropped.

An `AuthorizedModel` with no `MatchGroup` matches no row. A group with no condition is `{}`, every row. If any group in the OR has no condition, the server filter does not restrict rows. The other groups no longer restrict anything.

A range is two conditions in the same group: `code__gte` and `code__lte`.

## 4. How the queryset is built

None of this runs SQL until the page is sliced in §5. For one model, the union is a `Q` combined with OR, not `QuerySet.union()`. Django's `union()` refuses a later `filter`, and the client filter has to be applied before execution. The policy and the request are both filters. The policy runs first. The request filter only narrows.

1. Server filter. An `AuthorizedModel` with no group is `none()`. A group with no condition matches every row, and the server filter is omitted. Otherwise each group is `Q(**its filter dict)` and those `Q` objects are OR. Do not fold this with `|=` starting from an empty `Q()`: Django drops the empty side, so that fold neither matches every row nor matches none.
2. `none()` when there is no group. The base queryset when a group is empty. Otherwise `Model.objects.filter(that_Q)`.
3. `values()` with only the `AuthorizedField` names. An empty list stops here: no SQL, empty response.
4. The request filter, already checked (§5), applied with `filter(**…)`. It only narrows. There is no `exclude`.
5. `order_by("pk")`, optional cursor `pk__gt`, slice `[:limit + 1]`. This is the only evaluation. The extra row only decides whether `next` is set. There is no `COUNT`.

A relation in the request filter becomes a subquery on the related model, under that model's policy for the same peer (its groups and its authorized fields). The subquery stays lazy. If the related model has no `AuthorizedModel`, or the requested field is not on its list, the filter responds 400 and does not run. A policy lookup cannot take this path. A relation in the policy is a 400 (§3).

## 5. Client filter and pages

The `query` type reads one model. Body:

```json
{"type":"query","model":"app_label.Model","filter":{},"limit":100,"cursor":null}
```

| Key | Rule |
|-----|------|
| `type` | `query` |
| `model` | `app_label.Model`, one dot |
| `filter` | object of lookup → value. Missing means `{}`. A value is a scalar, `null`, or a list (`__in`). A nested object responds 400 |
| `limit` | integer. Missing means 100. Maximum 200. Anything else is 400 |
| `cursor` | opaque, or `null` on the first page |

Keys in `filter` are Django lookups, including relations, transforms, and comparisons: `author__best_friends__first_name__lower__icontains`. The last part may be the lookup (`exact`, `icontains`, `gte`, …). With no lookup at the end, Django uses `exact`.

Each segment is resolved from the model, using the `get_transform` and `get_lookup` registered on it. A transform or a lookup is not a column. Each segment that is a field must be an `AuthorizedField` of the model that owns that step, for this peer. An unknown or unauthorized field is 400. `values()` does not stop the `WHERE` from reading another column. Checking the list is what stops it.

The cursor is an HMAC (HKDF of the `SECRET_KEY`, `info` `apiss-cursor-v1`) over the peer, the model, a hash of the canonical `filter`, and the last `pk`. Canonical form: `json.dumps(filter, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`. A cursor that does not open, or that belongs to another filter, responds 400.

The page:

```json
{"model":"app_label.Model","results":[],"next":null}
```

`next` is the next page's cursor, or `null` on the last page. Each page is a complete HTTP response, with its own `Apiss-Date` and `Apiss-Signature`.

There is no stream of a single JSON document. The signature covers the whole body, and the caller checks it before parsing. A stream would force the client to buffer everything before checking, which is the large body again. A page of at most 200 rows, built at the slice, stays far from that.

Cloudflare's 100 MB limit is the request upload (Free and Pro; Business is 200 MB). This route already refuses a request larger than 64 KiB. Cloudflare does not put the same cap on the response body. The tunnel may buffer the response. A signed page avoids both: it does not assemble the table in memory, and it does not depend on the buffer handing over one giant JSON at the end.

## 6. HTTP

`POST /apiss`, no trailing slash, no query string. HTTPS directly. Traefik's HTTP→HTTPS redirect is a 302 and may drop the body. The client does not follow redirects.

The body is a JSON object. `Content-Type` is `application/json` or `application/json; charset=utf-8`. Maximum body size is 65536 bytes. The signature covers the raw bytes. Reformatting the JSON changes the signature.

On a query, the view does not write an audit record, does not touch `request.session`, and does not write `Peer`, `AuthorizedModel`, `AuthorizedField`, `MatchGroup`, `Condition`, or `Identity`. `@csrf_exempt` on this view. A staff session in the browser does not authorize the route.

`Cache-Control: no-store` on every response. No CORS headers.

This repository's Django is 5.2. Django 6.1 also does not treat QUERY as a safe method. QUERY (RFC 10008) is accepted once the project is on Django 6.2. The view stays the same: the method that arrived is the method line of the signature, and the path stays `/apiss`. POST and QUERY may coexist during the migration. Traefik 2.11 and the Cloudflare tunnel forward QUERY. Until then the only accepted method is POST.

Outbound client: 10 second timeout, TLS certificate verification on, no redirect following. URL = `base_url` + `/apiss`. The timeout applies per page. A caller that reads several pages sends several requests.

The app's route is included in the project's urlconf. The app does not know which project it is installed in.

## 7. Headers and the canonical message

Canonical names: `Apiss-Peer`, `Apiss-Date`, `Apiss-Signature`. HTTP treats different capitalizations as the same header.

| Header | Request | Response |
|--------|---------|----------|
| `Apiss-Peer` | the caller's `name`, as stored on the receiver's `Peer` | absent |
| `Apiss-Date` | unix seconds, decimal, no sign and no leading zero | the same, from the responder's clock |
| `Apiss-Signature` | base64url of the Ed25519 signature, no padding | the same, made with the responder's signing key |

The request `Apiss-Date` enters the message as the exact digits of the header. Window: an absolute difference from the receiver's clock greater than 300 seconds is refused. Both sides use integer seconds. Inside the window the same request may be replayed. A replayed page returns the same page. A nonce waits until an operation must not be replayed.

Request message, UTF-8, seven lines joined by `\n` (LF), with no `\n` after the last line:

```
apiss-req-v1
{host}
{Apiss-Peer}
{METHOD}
{path}
{Apiss-Date}
{sha256 of the body, lowercase hex}
```

Response message, five lines, same line-break rule:

```
apiss-res-v1
{host}
{status}
{Apiss-Date}
{sha256 of the body, lowercase hex}
```

| Line | Rule |
|------|------|
| prefix | `apiss-req-v1` or `apiss-res-v1`. The prefix binds Ed25519. There is no algorithm field chosen by the caller |
| host | authority of the called URL, lowercase, with `:port` only when it is not 443. The receiver uses `request.get_host()` lowercased. The proxy must preserve Host. IDNA is punycode |
| method | the verb on the wire, uppercase (`POST`, later `QUERY`) |
| path | `request.path`, always `/apiss` |
| status | the HTTP status in decimal |
| sha256 | hash of the raw body bytes, before JSON is parsed |

The caller signs `apiss-req-v1` with its own signing key. The responder signs `apiss-res-v1`, including on the §9 errors, except the 503. The client checks the response with the verify key it stored for that host and discards the body if the signature or the date fails. Check before parsing.

A response signature is not a request. A signature made for one host is not valid on another installation that also has that verify key.

## 8. Policy example

Peer `proj`, one `AuthorizedModel` for `catalog.Item`, fields `code` and `active`.

The policy is two filters, OR. Group 1:

```json
{"active": true, "code__gte": "A", "code__lte": "M"}
```

Group 2:

```json
{"code": "XYZ"}
```

The queryset is group 1 or group 2. `XYZ` outside the A–M range is included by group 2. Another model with no `AuthorizedModel` for this peer responds 404.

A third group with no condition, on the same `AuthorizedModel`, is `{}` and would return the whole table. The field list would still be `code` and `active`. No group at all would return no row.

A request that narrows further:

```json
{"type":"query","model":"catalog.Item","filter":{"code__startswith":"AB"},"limit":100}
```

The server filter is applied first, then this one. `code` is authorized, so the lookup is applied. `text__icontains` responds 400 when `text` is not on the list. The policy may filter on a field that is not on that list. The request may not.

## 9. Check order and errors

The bodies below are the exact bytes, UTF-8, with no trailing newline. JSON responses use `Content-Type: application/json; charset=utf-8`.

| When | Status | Body | Signed |
|------|--------|------|--------|
| identity missing or ciphertext unreadable | 503 | `{"error":"unavailable"}` | no |
| method not in the accepted list | 405, `Allow: POST` | `{"error":"method"}` | yes |
| query string, JSON that is not an object, missing or unknown `type`, invalid filter or cursor, `limit` out of range, policy lookup that does not resolve, condition value the lookup does not accept | 400 | `{"error":"bad request"}` | yes |
| model outside this peer's policy, or a forbidden app | 404 | `{"error":"not found"}` | yes |
| body larger than 65536 bytes | 413 | `{"error":"body too large"}` | yes |
| `Content-Type` outside §6 | 415 | `{"error":"unsupported media type"}` | yes |
| missing or malformed header, date outside the window, unknown or inactive peer, invalid signature | 401 | `{"error":"unauthorized"}` | yes |

Every 401 case returns the same status and the same body. The peer name is not a secret. The response does not say which check failed.

Order:

1. The identity decrypts. Otherwise 503, and stop.
2. The method is accepted. Otherwise 405.
3. No query string. The path is `/apiss`.
4. Body size.
5. `Content-Type`.
6. The three headers are present. `Apiss-Date` matches `^[1-9][0-9]{0,16}$`. `Apiss-Signature` decodes to 64 bytes. `Apiss-Peer` matches the `name` charset.
7. The date is within ±300 s.
8. An active `Peer` with that `name`.
9. Ed25519 verifies the `apiss-req-v1` message with that row's `verify_key`.
10. The body parses as a JSON object whose `type` is a string.
11. `type` is known. `query` follows §4 and §5.

One `apiss` log line per request: the `Apiss-Peer` name (or `-`) and the status. No body, no signature, no seed.

## 10. Connecting two services

1. In the admin, one `Identity`: a name and a generated pair. Copy the verify key. A restart is not required. Encryption uses the `SECRET_KEY` the process already has.
2. Each side creates a `Peer` with the other side's name and the other side's verify key.
3. The side that will call fills in `base_url`. The side that only receives leaves `base_url` empty.
4. The side that exposes data creates the `AuthorizedModel`, the `AuthorizedField` rows, and the `MatchGroup` rows with their conditions.

Example, one service only reads the other. On the service that exposes data: peer `proj` with proj's verify key, no URL, and the authorized models. On the service that reads: an identity named `proj`, and a peer with the other service's URL and its verify key. The request carries `Apiss-Peer: proj`. The response is checked with the responder's verify key.

Rotating the pair is a prearranged window: generate another pair on `Identity`, paste the new verify key onto the peer. One verify key per row. A second key in parallel waits until that window becomes a problem.

## 11. Test vector

An obvious key, only so both sides can check the implementation. Do not use it on a deployment.

Seed (32 bytes `00 01 … 1f`):

```
AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8
```

Verify key:

```
A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg
```

Request. Raw body, 18 bytes: `{"type":"example"}`. The `type` `example` is not an operation. It exists so there is something to sign.

```
apiss-req-v1
peer.example.com
proj
POST
/apiss
1760000000
fd7ffe71af98b52b67816ffb06b9585e361c6c8d5f1924bbc73fce29a8881029
```

`Apiss-Signature` of that request:

```
MgirI4_US-xs8rhHWB3AmzZcFf1vtmijI8JpXps-wA2X2bE3jOqo4iBBcR-KdncRxE0RizAnX_vEbcm2gv8lAQ
```

A 401 response with the normative body, date `1760000001`. The response message has no path:

```
apiss-res-v1
peer.example.com
401
1760000001
782eeaa7f1915f6783146f8180751785584f0f24bd4e503165c7fc4a597da600
```

`Apiss-Signature` of that response:

```
UnrIj8Pf6jjGiZv9UTCHpnPrshEVCRhivEm7wkBhfB4dfKzgAFkTD_L48LoUfhs2k8JgUU5ttZe9xez_1kbTDw
```

SHA-256 of an empty body, for an edge check: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

## 12. Outside this design

- Any `type` other than `query`.
- QUERY before Django 6.2.
- Bearer, a PSK in the body, HMAC of a secret shared between peers, JWT, RFC 9421, an `alg` field on the header.
- A nonce in Redis, rate limiting, a second verify key during rotation.
- Encrypting the body against the Cloudflare edge.
- `exclude`, or OR, in the client filter. OR across rows is a `MatchGroup`.
- A relation lookup in the policy filter. Relations belong to the client filter (§5).
- A stream of a single JSON document. The signed page is the slice.
- An environment variable that belongs only to apiss. The encryption secret is Django's `SECRET_KEY`.
