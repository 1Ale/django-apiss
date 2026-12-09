# apiss

Signed server-to-server queries for Django. The protocol is [docs/Protocol.md](docs/Protocol.md).

The repository root is the `apiss` package. Keep the directory named `apiss` when it sits next to other apps. A PyPI install does not care what the checkout was called.

## Install

Use one of these.

### PyPI

```sh
pip install apiss
```

### Clone or submodule next to the other apps

From the Django project root, whose `manage.py` already puts that directory on `PYTHONPATH`:

```sh
git clone <url> apiss
git submodule add <url> apiss
```

### Editable install of a checkout

```sh
pip install -e ./apiss
```

## Wire-up

```python
INSTALLED_APPS = [
    # ...
    "apiss",
]

urlpatterns = [
    path("", include("apiss.urls")),
]
```

The route is `POST /apiss` with no trailing slash, included at the root of the host that signs the request.

In the admin, create one Identity and copy its verify key. On the other side, create a Peer with that name and key. To expose rows, add an AuthorizedModel, its fields, and match groups.

From a checkout named `apiss`, the protocol checks are:

```sh
PYTHONPATH=.. django-admin test apiss.suite.checks --settings=apiss.suite.settings
```
