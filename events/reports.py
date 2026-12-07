from datetime import timezone as datetime_timezone
from io import BytesIO
from xml.sax.saxutils import escape

from django.conf import settings
from django.utils import timezone
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    LongTable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from events.detection.rules import load_rules
from events.models import Case, Event


def _utc_text(value):
    if value is None:
        return ""
    if timezone.is_naive(value):
        value = timezone.make_aware(value, datetime_timezone.utc)
    return value.astimezone(datetime_timezone.utc).isoformat()


def build_report_data(case):
    case = (
        Case.objects.select_related("owner")
        .prefetch_related("alerts", "notes__author")
        .get(pk=case.pk)
    )
    alerts = list(case.alerts.order_by("pk"))
    event_queryset = (
        Event.objects.filter(alerts__cases=case).distinct().order_by("event_time", "pk")
    )
    event_count = event_queryset.count()
    events = list(event_queryset[:51])
    host_values = set(
        event_queryset.order_by()
        .exclude(host_or_device="")
        .values_list("host_or_device", flat=True)
        .distinct()
    )
    user_values = set(
        event_queryset.order_by()
        .exclude(user__isnull=True)
        .exclude(user="")
        .values_list("user", flat=True)
        .distinct()
    )
    source_addresses = set(
        event_queryset.order_by()
        .exclude(src_ip__isnull=True)
        .values_list("src_ip", flat=True)
        .distinct()
    )
    techniques = []
    seen_techniques = set()
    for alert in alerts:
        technique = alert.attack_technique
        if technique and technique not in seen_techniques:
            seen_techniques.add(technique)
            technique_path = technique.replace(".", "/")
            techniques.append(
                {
                    "id": technique,
                    "link": (f"https://attack.mitre.org/techniques/{technique_path}/"),
                }
            )

    linked_rule_ids = {alert.rule_id for alert in alerts}
    rule_recommendations = {}
    for rule in load_rules(settings.RULES_DIR):
        if rule.id in linked_rule_ids:
            rule_recommendations[rule.id] = rule.recommendations
    recommendations = []
    seen_recommendations = set()
    for alert in alerts:
        for recommendation in rule_recommendations.get(alert.rule_id, ()):
            if recommendation not in seen_recommendations:
                seen_recommendations.add(recommendation)
                recommendations.append(recommendation)

    timeline = [
        {
            "time": _utc_text(event.event_time),
            "source_type": event.get_source_type_display(),
            "action": event.action,
            "outcome": event.get_outcome_display(),
            "user": event.user or "",
            "src_ip": event.src_ip or "",
            "raw": event.raw[:160],
        }
        for event in events[:50]
    ]
    notes = [
        {
            "time": _utc_text(note.created_at),
            "author": note.author.get_username() if note.author else "System",
            "body": note.body,
        }
        for note in case.notes.select_related("author").order_by("created_at", "pk")
    ]

    return {
        "case_id": case.pk,
        "title": case.title,
        "status": case.get_status_display(),
        "outcome": case.get_outcome_display() if case.outcome else "",
        "severity": case.get_severity_display(),
        "owner": case.owner.get_username() if case.owner else "Unassigned",
        "created_at": _utc_text(case.created_at),
        "closed_at": _utc_text(case.closed_at),
        "generated_at": _utc_text(timezone.now()),
        "description": case.description,
        "closing_summary": case.closing_summary,
        "alerts": [
            {
                "rule_id": alert.rule_id,
                "title": alert.rule_title,
                "severity": alert.get_severity_display(),
                "technique": alert.attack_technique,
                "group_key": alert.group_key,
                "first_event_time": _utc_text(alert.first_event_time),
                "last_event_time": _utc_text(alert.last_event_time),
                "event_count": alert.event_count,
            }
            for alert in alerts
        ],
        "techniques": techniques,
        "affected_assets": {
            "hosts": sorted(host_values),
            "users": sorted(user_values),
            "source_addresses": sorted(source_addresses),
        },
        "timeline": timeline[:50],
        "omitted_events": max(0, event_count - len(timeline[:50])),
        "timeline_note": (
            f"{event_count - min(event_count, 50)} additional events were omitted."
            if event_count > 50
            else ""
        ),
        "notes": notes,
        "recommendations": recommendations,
    }


def build_report_pdf(data):
    output = BytesIO()
    report_title = f"GridWatch incident report {data['case_id']}".replace(
        chr(0x2014),
        "-",
    )
    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=17 * mm,
        bottomMargin=19 * mm,
        title=report_title,
        author="GridWatch",
    )
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            alignment=TA_CENTER,
            fontSize=18,
            leading=22,
            spaceAfter=5 * mm,
        )
    )
    styles.add(
        ParagraphStyle(
            name="ReportSection",
            parent=styles["Heading2"],
            fontSize=12,
            leading=15,
            spaceBefore=5 * mm,
            spaceAfter=2 * mm,
            keepWithNext=True,
        )
    )
    styles.add(
        ParagraphStyle(
            name="ReportCell",
            parent=styles["BodyText"],
            fontSize=7,
            leading=9,
            wordWrap="CJK",
        )
    )
    styles.add(
        ParagraphStyle(
            name="ReportBody",
            parent=styles["BodyText"],
            fontSize=9,
            leading=12,
            wordWrap="CJK",
        )
    )

    def paragraph(value, style="ReportBody"):
        safe_text = escape(str(value).replace(chr(0x2014), "-")).replace(
            "\n",
            "<br/>",
        )
        return Paragraph(safe_text or " ", styles[style])

    def table(rows, widths, *, repeat_rows=0):
        wrapped_rows = [
            [paragraph(value, "ReportCell") for value in row] for row in rows
        ]
        result = LongTable(
            wrapped_rows,
            colWidths=widths,
            repeatRows=repeat_rows,
            splitByRow=1,
            splitInRow=1,
            hAlign="LEFT",
        )
        result.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8edf2")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#17212b")),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#aab4bf")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        return result

    story = [
        paragraph(f"Incident report: {data['title']}", "ReportTitle"),
        paragraph(f"Generated (UTC): {data['generated_at']}"),
        Spacer(1, 3 * mm),
        paragraph("Case summary", "ReportSection"),
    ]
    summary_rows = [
        ["Case ID", data["case_id"]],
        ["Status", data["status"]],
        ["Outcome", data["outcome"] or "Not closed"],
        ["Severity", data["severity"]],
        ["Owner", data["owner"]],
        ["Created (UTC)", data["created_at"]],
        ["Closed (UTC)", data["closed_at"]],
    ]
    summary_table = Table(
        [
            [paragraph(label, "ReportCell"), paragraph(value, "ReportCell")]
            for label, value in summary_rows
        ],
        colWidths=[35 * mm, 145 * mm],
        hAlign="LEFT",
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#aab4bf")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f3f5f7")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.extend(
        [
            summary_table,
            paragraph("Executive summary", "ReportSection"),
            paragraph(data["description"] or "No case description provided."),
        ]
    )
    if data["closing_summary"]:
        story.extend(
            [
                Spacer(1, 2 * mm),
                paragraph("Closing summary", "ReportSection"),
                paragraph(data["closing_summary"]),
            ]
        )

    story.append(paragraph("ATT&CK techniques", "ReportSection"))
    story.append(
        table(
            [["Technique", "Reference"]]
            + [[item["id"], item["link"]] for item in data["techniques"]],
            [35 * mm, 145 * mm],
            repeat_rows=1,
        )
    )

    story.append(paragraph("Affected assets", "ReportSection"))
    assets = data["affected_assets"]
    asset_rows = [["Asset type", "Values"]]
    for label, key in (
        ("Hosts", "hosts"),
        ("Users", "users"),
        ("Source addresses", "source_addresses"),
    ):
        asset_rows.append([label, ", ".join(assets[key]) or "None recorded"])
    story.append(table(asset_rows, [35 * mm, 145 * mm], repeat_rows=1))

    story.append(paragraph("Alerts", "ReportSection"))
    alert_rows = [
        [
            "Rule",
            "Severity",
            "Technique",
            "Group key",
            "First event (UTC)",
            "Last event (UTC)",
            "Count",
        ]
    ]
    alert_rows.extend(
        [
            item["rule_id"] + " " + item["title"],
            item["severity"],
            item["technique"],
            item["group_key"],
            item["first_event_time"],
            item["last_event_time"],
            item["event_count"],
        ]
        for item in data["alerts"]
    )
    story.append(
        table(
            alert_rows,
            [36 * mm, 16 * mm, 17 * mm, 36 * mm, 27 * mm, 27 * mm, 12 * mm],
            repeat_rows=1,
        )
    )

    story.append(paragraph("Evidence timeline", "ReportSection"))
    timeline_rows = [
        ["Time (UTC)", "Source", "Action", "Outcome", "User", "Source IP", "Raw"]
    ]
    timeline_rows.extend(
        [
            item["time"],
            item["source_type"],
            item["action"],
            item["outcome"],
            item["user"],
            item["src_ip"],
            item["raw"],
        ]
        for item in data["timeline"]
    )
    story.append(
        table(
            timeline_rows,
            [25 * mm, 20 * mm, 24 * mm, 17 * mm, 22 * mm, 22 * mm, 41 * mm],
            repeat_rows=1,
        )
    )
    if data["timeline_note"]:
        story.append(paragraph(data["timeline_note"]))

    story.append(paragraph("Analyst notes", "ReportSection"))
    if data["notes"]:
        notes_table = [["Time (UTC)", "Author", "Note"]]
        notes_table.extend(
            [[note["time"], note["author"], note["body"]] for note in data["notes"]]
        )
        story.append(table(notes_table, [35 * mm, 30 * mm, 106 * mm], repeat_rows=1))
    else:
        story.append(paragraph("No analyst notes recorded."))

    story.append(paragraph("Recommendations", "ReportSection"))
    if data["recommendations"]:
        for recommendation in data["recommendations"]:
            story.append(paragraph(f"- {recommendation}"))
    else:
        story.append(paragraph("No rule recommendations are available."))

    def draw_footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#4b5560"))
        canvas.drawString(
            15 * mm,
            10 * mm,
            "GridWatch incident report, confidential",
        )
        canvas.drawRightString(
            A4[0] - 15 * mm,
            10 * mm,
            f"Page {doc.page}",
        )
        canvas.restoreState()

    document.build(story, onFirstPage=draw_footer, onLaterPages=draw_footer)
    return output.getvalue()
