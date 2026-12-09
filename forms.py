from django import forms

from .crypto import NAME_RE, new_seed, open_identity, public_b64, seal
from .models import AuthorizedModel, Identity, concrete_models, load_concrete


class IdentityForm(forms.ModelForm):
    plain_name = forms.CharField(
        label="Name",
        max_length=64,
        help_text="1–64 characters: letters, digits, dot, underscore, hyphen. This is the Apiss-Peer sent when this installation calls.",
    )
    generate = forms.BooleanField(
        label="Generate a new key pair",
        required=False,
        help_text="The signing key is not shown again.",
    )
    verify_key = forms.CharField(label="Verify key", required=False, disabled=True)

    class Meta:
        model = Identity
        exclude = ("locked", "name", "signing_key")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            opened = open_identity()
            if opened:
                self.fields["plain_name"].initial = opened[0]
                self.fields["verify_key"].initial = public_b64(opened[1])
        else:
            self.fields["generate"].required = True
            self.fields["generate"].initial = True

    def clean_plain_name(self):
        name = self.cleaned_data["plain_name"].strip()
        if not NAME_RE.fullmatch(name):
            raise forms.ValidationError(
                "Use 1–64 characters: letters, digits, dot, underscore, hyphen."
            )
        return name

    def save(self, commit=True):
        obj = super().save(commit=False)
        obj.locked = True
        obj.name = seal(self.cleaned_data["plain_name"].encode())
        if not obj.signing_key or self.cleaned_data.get("generate"):
            obj.signing_key = seal(new_seed())
        if commit:
            obj.save()
        return obj


class AuthorizedModelForm(forms.ModelForm):
    target = forms.ChoiceField(label="Model")

    class Meta:
        model = AuthorizedModel
        fields = ("peer",)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["target"].choices = [
            (
                f"{model._meta.app_label}.{model._meta.object_name}",
                f"{model._meta.app_label}.{model._meta.object_name}",
            )
            for model in concrete_models()
        ]
        if self.instance.pk:
            self.fields["target"].initial = f"{self.instance.app_label}.{self.instance.model}"

    def clean(self):
        cleaned = super().clean()
        target = cleaned.get("target")
        if not target:
            return cleaned
        app_label, object_name = target.split(".", 1)
        self.instance.app_label = app_label
        self.instance.model = object_name
        if load_concrete(app_label, object_name) is None:
            raise forms.ValidationError("This model is not available.")
        return cleaned
