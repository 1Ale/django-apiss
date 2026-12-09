SECRET_KEY = "test-secret-key-for-apiss-not-a-deployment-secret"
SECRET_KEY_FALLBACKS = []
DEBUG = True
ALLOWED_HOSTS = ["peer.example.com", "testserver", "localhost"]
INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "apiss",
    "apiss.suite",
]
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    }
}
USE_TZ = True
ROOT_URLCONF = "apiss.suite.urls"
MIDDLEWARE = []
MIGRATION_MODULES = {"catalog": None}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
