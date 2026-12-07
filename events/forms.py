from django import forms
from django.contrib.auth import get_user_model

from events.models import Alert


class AlertStatusForm(forms.Form):
    status = forms.ChoiceField(choices=Alert.Status.choices)
    note = forms.CharField(
        required=False,
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 4}),
    )


class AlertAssignmentForm(forms.Form):
    assignee = forms.ModelChoiceField(
        queryset=get_user_model().objects.order_by("username"),
        required=False,
        empty_label="Unassigned",
    )
