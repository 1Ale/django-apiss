from django.apps import AppConfig


class SuiteConfig(AppConfig):
    default = True
    name = "apiss.suite"
    label = "catalog"

    def ready(self):
        from django.db.models import CharField
        from django.db.models.functions import Lower

        CharField.register_lookup(Lower)
