from django.contrib import admin, messages
from django.http import HttpResponseRedirect
from django.urls import reverse

from .crypto import open_identity
from .forms import AuthorizedModelForm, IdentityForm
from .models import AuthorizedField, AuthorizedModel, Condition, Identity, MatchGroup, Peer


class IdentityAdmin(admin.ModelAdmin):
    form = IdentityForm

    def has_add_permission(self, request):
        if Identity.objects.exists():
            return False
        return super().has_add_permission(request)

    def response_add(self, request, obj, post_url_continue=None):
        return HttpResponseRedirect(reverse("admin:apiss_identity_change", args=[obj.pk]))

    def _report(self, request):
        if open_identity() is None:
            messages.error(request, "The API is off.")

    def changelist_view(self, request, extra_context=None):
        self._report(request)
        return super().changelist_view(request, extra_context)

    def change_view(self, request, object_id, form_url="", extra_context=None):
        self._report(request)
        return super().change_view(request, object_id, form_url, extra_context)

    @admin.display(description="API")
    def api_status(self, obj):
        return "on" if open_identity() else "off"

    list_display = ("api_status",)


class PeerAdmin(admin.ModelAdmin):
    list_display = ("name", "is_active", "base_url")
    search_fields = ("name",)


class AuthorizedModelAdmin(admin.ModelAdmin):
    form = AuthorizedModelForm
    list_display = ("peer", "app_label", "model")


admin.site.register(Identity, IdentityAdmin)
admin.site.register(Peer, PeerAdmin)
admin.site.register(AuthorizedModel, AuthorizedModelAdmin)
admin.site.register(AuthorizedField)
admin.site.register(MatchGroup)
admin.site.register(Condition)
