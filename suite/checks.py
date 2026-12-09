import json
from unittest.mock import patch

from django.conf import settings
from django.db import IntegrityError, connection
from django.test import Client, SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext, override_settings

from apiss.forms import IdentityForm
from apiss.client import ApissCallError, ApissSignatureError, _NoRedirect, query
from apiss.crypto import (
    b64url_encode,
    open_identity,
    open_secret,
    public_b64,
    request_message,
    response_message,
    seal,
    sign,
    verify,
)
from apiss.models import (
    AuthorizedField,
    AuthorizedModel,
    Condition,
    Identity,
    MatchGroup,
    Peer,
    authority,
)
from apiss.query import ApiError, NotFound, run_query
from apiss.suite.models import Author, Item

SEED = bytes(range(32))
PUBLIC = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
REQUEST_SIG = "MgirI4_US-xs8rhHWB3AmzZcFf1vtmijI8JpXps-wA2X2bE3jOqo4iBBcR-KdncRxE0RizAnX_vEbcm2gv8lAQ"
RESPONSE_SIG = "UnrIj8Pf6jjGiZv9UTCHpnPrshEVCRhivEm7wkBhfB4dfKzgAFkTD_L48LoUfhs2k8JgUU5ttZe9xez_1kbTDw"
WHEN = 1760000000
MAX_BODY = 65536


class VectorTests(SimpleTestCase):
    def test_section_11_signatures(self):
        body = b'{"type":"example"}'
        request = request_message(
            "peer.example.com", "proj", "POST", "/apiss", "1760000000", body
        )
        self.assertEqual(sign(SEED, request), REQUEST_SIG)
        self.assertTrue(verify(PUBLIC, request, REQUEST_SIG))
        response = response_message(
            "peer.example.com", 401, "1760000001", b'{"error":"unauthorized"}'
        )
        self.assertEqual(sign(SEED, response), RESPONSE_SIG)
        self.assertEqual(public_b64(SEED), PUBLIC)

    def test_ipv6_authority_keeps_brackets(self):
        self.assertEqual(authority("https://[::1]"), "[::1]")
        self.assertEqual(authority("https://[::1]:8443"), "[::1]:8443")

    def test_secret_key_fallback_decrypts(self):
        token = seal(b"proj")
        old = settings.SECRET_KEY
        with override_settings(
            SECRET_KEY="replacement-secret-key-for-apiss-fallback",
            SECRET_KEY_FALLBACKS=[old],
        ):
            self.assertEqual(open_secret(token), b"proj")


def _peer(public=PUBLIC, **kwargs):
    return Peer.objects.create(name=kwargs.pop("name", "proj"), verify_key=public, **kwargs)


def _identity(name="proj", seed=SEED):
    return Identity.objects.create(name=seal(name.encode()), signing_key=seal(seed))


def _allow(peer, model, fields):
    row = AuthorizedModel.objects.create(
        peer=peer,
        app_label=model._meta.app_label,
        model=model._meta.object_name,
    )
    for name in fields:
        AuthorizedField.objects.create(authorized_model=row, name=name)
    return row


class PolicyTests(TestCase):
    def setUp(self):
        self.peer = _peer()

    def test_groups_are_or_and_the_request_filter_narrows(self):
        row = _allow(self.peer, Item, ["code", "active"])
        first = MatchGroup.objects.create(authorized_model=row)
        Condition.objects.create(group=first, lookup="active", value=True)
        Condition.objects.create(group=first, lookup="code__gte", value="A")
        Condition.objects.create(group=first, lookup="code__lte", value="M")
        second = MatchGroup.objects.create(authorized_model=row)
        Condition.objects.create(group=second, lookup="code", value="XYZ")
        Item.objects.create(code="AB", active=True)
        Item.objects.create(code="ZZ", active=True)
        Item.objects.create(code="XYZ", active=False)
        Item.objects.create(code="AM", active=True)

        page = run_query(self.peer, "catalog.Item", {}, 100, None)
        self.assertEqual({row["code"] for row in page["results"]}, {"AB", "XYZ", "AM"})
        narrowed = run_query(
            self.peer, "catalog.Item", {"code__startswith": "AB"}, 100, None
        )
        self.assertEqual([row["code"] for row in narrowed["results"]], ["AB"])

    def test_unauthorized_lookup_is_rejected(self):
        row = _allow(self.peer, Item, ["code", "active"])
        MatchGroup.objects.create(authorized_model=row)
        Item.objects.create(code="AB", text="hidden")
        with self.assertRaises(ApiError):
            run_query(self.peer, "catalog.Item", {"text__icontains": "hid"}, 100, None)

    def test_no_group_matches_nothing_and_an_empty_group_matches_every_row(self):
        row = _allow(self.peer, Item, ["code"])
        Item.objects.create(code="AB")
        Item.objects.create(code="ZZ")
        self.assertEqual(run_query(self.peer, "catalog.Item", {}, 100, None)["results"], [])
        MatchGroup.objects.create(authorized_model=row)
        page = run_query(self.peer, "catalog.Item", {}, 100, None)
        self.assertEqual([item["code"] for item in page["results"]], ["AB", "ZZ"])
        self.assertEqual(set(page["results"][0]), {"code"})

    def test_empty_field_list_does_not_query_the_model(self):
        _allow(self.peer, Item, [])
        Item.objects.create(code="AB")
        with CaptureQueriesContext(connection) as captured:
            page = run_query(self.peer, "catalog.Item", {"text__icontains": "x"}, 100, None)
        self.assertEqual(page, {"model": "catalog.Item", "results": [], "next": None})
        self.assertFalse(any("catalog_item" in query["sql"] for query in captured.captured_queries))

    def test_relation_filter_uses_the_related_policy(self):
        item_row = _allow(self.peer, Item, ["code", "author"])
        MatchGroup.objects.create(authorized_model=item_row)
        author_row = _allow(self.peer, Author, ["name"])
        group = MatchGroup.objects.create(authorized_model=author_row)
        Condition.objects.create(group=group, lookup="name__gte", value="M")
        amy = Author.objects.create(name="Amy")
        zoe = Author.objects.create(name="Zoe")
        Item.objects.create(code="A", author=amy)
        Item.objects.create(code="Z", author=zoe)
        missed = run_query(
            self.peer, "catalog.Item", {"author__name__icontains": "a"}, 100, None
        )
        self.assertEqual(missed["results"], [])
        hit = run_query(
            self.peer, "catalog.Item", {"author__name__icontains": "e"}, 100, None
        )
        self.assertEqual([row["code"] for row in hit["results"]], ["Z"])

    def test_relation_without_a_policy_is_rejected(self):
        item_row = _allow(self.peer, Item, ["code", "author"])
        MatchGroup.objects.create(authorized_model=item_row)
        with self.assertRaises(ApiError):
            run_query(self.peer, "catalog.Item", {"author__name": "Zoe"}, 100, None)

    def test_many_to_many_filter_stays_inside_the_policy(self):
        row = _allow(self.peer, Author, ["name", "best_friends"])
        MatchGroup.objects.create(authorized_model=row)
        amy = Author.objects.create(name="Amy")
        zoe = Author.objects.create(name="Zoe")
        zoe.best_friends.add(amy)
        page = run_query(
            self.peer,
            "catalog.Author",
            {"best_friends__name__lower__icontains": "amy"},
            100,
            None,
        )
        self.assertEqual(page["results"], [{"name": "Zoe"}])

    def test_cursor_is_bound_to_the_filter(self):
        row = _allow(self.peer, Item, ["code"])
        MatchGroup.objects.create(authorized_model=row)
        for code in ("AB", "AM", "XYZ"):
            Item.objects.create(code=code)
        first = run_query(self.peer, "catalog.Item", {}, 1, None)
        self.assertEqual(first["results"], [{"code": "AB"}])
        self.assertIsNotNone(first["next"])
        second = run_query(self.peer, "catalog.Item", {}, 1, first["next"])
        self.assertEqual(second["results"], [{"code": "AM"}])
        with self.assertRaises(ApiError):
            run_query(self.peer, "catalog.Item", {"code": "AB"}, 1, first["next"])

    def test_forbidden_model_is_not_found_even_when_the_row_exists(self):
        AuthorizedModel.objects.create(peer=self.peer, app_label="auth", model="User")
        with self.assertRaises(NotFound):
            run_query(self.peer, "auth.User", {}, 100, None)

    def test_a_second_identity_cannot_be_stored(self):
        _identity()
        with self.assertRaises(IntegrityError):
            _identity(name="other", seed=bytes(range(32, 64)))

    def test_the_form_shows_the_verify_key_and_not_the_seed(self):
        form = IdentityForm(data={"plain_name": "proj", "generate": "on"})
        self.assertTrue(form.is_valid(), form.errors)
        saved = form.save()
        opened = open_identity()
        self.assertEqual(opened[0], "proj")
        again = IdentityForm(instance=saved)
        self.assertEqual(again["verify_key"].value(), public_b64(opened[1]))
        self.assertNotIn(b64url_encode(opened[1]), saved.signing_key)


class HttpTests(TestCase):
    def _post(self, body, seed=SEED, signature=None, peer="proj"):
        if signature is None:
            signature = sign(
                seed,
                request_message(
                    "peer.example.com", peer, "POST", "/apiss", str(WHEN), body
                ),
            )
        return Client().post(
            "/apiss",
            data=body,
            content_type="application/json",
            HTTP_HOST="peer.example.com",
            headers={
                "Apiss-Peer": peer,
                "Apiss-Date": str(WHEN),
                "Apiss-Signature": signature,
            },
        )

    @patch("apiss.crypto.unix_now", return_value=WHEN)
    def test_unknown_type_is_a_signed_400(self, _now):
        _identity()
        _peer()
        body = b'{"type":"example"}'
        with self.assertLogs("apiss", level="INFO") as logs:
            response = self._post(body, signature=REQUEST_SIG)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.content, b'{"error":"bad request"}')
        self.assertEqual(response["Cache-Control"], "no-store")
        self.assertNotIn("Apiss-Peer", response)
        message = response_message(
            "peer.example.com", 400, response["Apiss-Date"], response.content
        )
        self.assertTrue(verify(PUBLIC, message, response["Apiss-Signature"]))
        self.assertIn("proj 400", "\n".join(logs.output))
        self.assertNotIn("example", "\n".join(logs.output))

    @patch("apiss.crypto.unix_now", return_value=WHEN)
    def test_get_is_405(self, _now):
        _identity()
        response = Client().get("/apiss", HTTP_HOST="peer.example.com")
        self.assertEqual(response.status_code, 405)
        self.assertEqual(response["Allow"], "POST")
        self.assertEqual(response.content, b'{"error":"method"}')
        message = response_message(
            "peer.example.com", 405, response["Apiss-Date"], response.content
        )
        self.assertTrue(verify(PUBLIC, message, response["Apiss-Signature"]))

    def test_missing_identity_is_an_unsigned_503(self):
        response = Client().post(
            "/apiss",
            data=b"{}",
            content_type="application/json",
            HTTP_HOST="peer.example.com",
        )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.content, b'{"error":"unavailable"}')
        self.assertNotIn("Apiss-Signature", response)
        self.assertEqual(response["Cache-Control"], "no-store")

    @patch("apiss.crypto.unix_now", return_value=WHEN)
    def test_bad_signature_and_inactive_peer_look_the_same(self, _now):
        _identity()
        _peer()
        body = b'{"type":"example"}'
        bad = self._post(body, signature="A" * 86)
        inactive = Peer.objects.get()
        inactive.is_active = False
        inactive.save(update_fields=["is_active"])
        same = self._post(body, signature=REQUEST_SIG)
        self.assertEqual(bad.status_code, 401)
        self.assertEqual(bad.content, same.content)
        self.assertEqual(bad.content, b'{"error":"unauthorized"}')
        for response in (bad, same):
            message = response_message(
                "peer.example.com", 401, response["Apiss-Date"], response.content
            )
            self.assertTrue(verify(PUBLIC, message, response["Apiss-Signature"]))

    @patch("apiss.crypto.unix_now", return_value=WHEN)
    def test_oversized_body_is_413(self, _now):
        _identity()
        _peer()
        response = self._post(b"{" + b"x" * MAX_BODY)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.content, b'{"error":"body too large"}')

    @patch("apiss.crypto.unix_now", return_value=WHEN)
    def test_signed_query_page(self, _now):
        _identity()
        peer = _peer()
        row = _allow(peer, Item, ["code"])
        MatchGroup.objects.create(authorized_model=row)
        Item.objects.create(code="AB")
        body = json.dumps(
            {
                "type": "query",
                "model": "catalog.Item",
                "filter": {},
                "limit": 100,
                "cursor": None,
            },
            separators=(",", ":"),
        ).encode()
        response = self._post(body)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            json.loads(response.content),
            {"model": "catalog.Item", "results": [{"code": "AB"}], "next": None},
        )
        message = response_message(
            "peer.example.com", 200, response["Apiss-Date"], response.content
        )
        self.assertTrue(verify(PUBLIC, message, response["Apiss-Signature"]))


class ClientTests(TestCase):
    def test_http_origin_is_not_called(self):
        _identity()
        peer = Peer(name="remote", verify_key=PUBLIC, base_url="http://peer.example.com")
        with self.assertRaises(ApissCallError):
            query(peer, "catalog.Item")

    def test_redirect_is_not_followed(self):
        with self.assertRaises(ApissCallError):
            _NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://elsewhere")

    @patch("apiss.crypto.unix_now", return_value=WHEN)
    def test_response_is_verified_before_use(self, _now):
        our_seed = bytes(range(1, 33))
        remote_seed = bytes(range(2, 34))
        _identity(seed=our_seed)
        peer = Peer(
            name="remote",
            verify_key=public_b64(remote_seed),
            base_url="https://peer.example.com",
        )
        page = b'{"model":"catalog.Item","results":[],"next":null}'
        signature = sign(
            remote_seed,
            response_message("peer.example.com", 200, str(WHEN), page),
        )

        class Opener:
            def open(self, request, timeout):
                self.request = request
                return _Response(
                    200,
                    {"Apiss-Date": str(WHEN), "Apiss-Signature": signature},
                    page,
                )

        opener = Opener()
        with patch("apiss.client._opener", return_value=opener):
            self.assertEqual(query(peer, "catalog.Item")["results"], [])
        sent = opener.request.data
        message = request_message(
            "peer.example.com", "proj", "POST", "/apiss", str(WHEN), sent
        )
        self.assertTrue(
            verify(public_b64(our_seed), message, opener.request.get_header("Apiss-signature"))
        )

        class Bad:
            def open(self, request, timeout):
                return _Response(
                    200,
                    {"Apiss-Date": str(WHEN), "Apiss-Signature": signature},
                    b'{"leak":"SECRET-BODY"}',
                )

        with patch("apiss.client._opener", return_value=Bad()):
            with self.assertRaises(ApissSignatureError) as caught:
                query(peer, "catalog.Item")
        self.assertNotIn("SECRET-BODY", str(caught.exception))


class _Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False
