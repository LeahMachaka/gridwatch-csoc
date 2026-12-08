from django import forms
from django.contrib.auth import get_user_model

from events.models import Alert, Case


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


class CasePromoteForm(forms.Form):
    ACTION_CREATE = "create"
    ACTION_LINK = "link"

    action = forms.ChoiceField(
        choices=(
            (ACTION_CREATE, "Create a new case"),
            (ACTION_LINK, "Add to an existing open case"),
        )
    )
    case = forms.ModelChoiceField(
        queryset=Case.objects.none(),
        required=False,
        label="Existing open case",
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["case"].queryset = Case.objects.filter(
            status__in=[Case.Status.OPEN, Case.Status.IN_PROGRESS]
        ).order_by("-created_at")

    def clean(self):
        cleaned_data = super().clean()
        if cleaned_data.get("action") == self.ACTION_LINK and not cleaned_data.get(
            "case"
        ):
            self.add_error("case", "Choose an open case.")
        return cleaned_data


class CaseNoteForm(forms.Form):
    body = forms.CharField(max_length=5000, widget=forms.Textarea(attrs={"rows": 5}))


class CaseStatusForm(forms.Form):
    status = forms.ChoiceField(
        choices=(
            (Case.Status.OPEN, "Open"),
            (Case.Status.IN_PROGRESS, "In progress"),
        )
    )


class CaseAssignmentForm(forms.Form):
    owner = forms.ModelChoiceField(
        queryset=get_user_model().objects.order_by("username"),
        required=False,
        empty_label="Unassigned",
    )


class CaseCloseForm(forms.Form):
    outcome = forms.ChoiceField(choices=Case.Outcome.choices)
    summary = forms.CharField(max_length=3000, widget=forms.Textarea(attrs={"rows": 5}))
