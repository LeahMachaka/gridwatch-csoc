from html import escape

from django.utils.safestring import mark_safe


def render_bar_chart(items, *, horizontal=False, label="Chart"):
    values = [
        (escape(str(item["label"]), quote=True), max(0, int(item["value"])))
        for item in items
    ]
    safe_label = escape(str(label), quote=True)
    if horizontal:
        width = 560
        row_height = 34
        height = max(72, row_height * len(values) + 10)
        label_width = 165
        chart_width = width - label_width - 35
        maximum = max((value for _, value in values), default=0) or 1
        elements = []
        for index, (text, value) in enumerate(values):
            y = index * row_height + 5
            bar_width = round(chart_width * value / maximum)
            elements.extend(
                [
                    f'<text x="{label_width - 8}" y="{y + 18}" '
                    f'text-anchor="end" class="chart-label">{text}</text>',
                    f'<rect class="chart-track" x="{label_width}" y="{y}" '
                    f'width="{chart_width}" height="22" rx="3" '
                    'fill="var(--chart-track)"/>',
                    f'<rect class="chart-bar" x="{label_width}" y="{y}" '
                    f'width="{bar_width}" height="22" rx="3" '
                    'fill="var(--chart-primary)"/>',
                    f'<text x="{label_width + chart_width + 7}" y="{y + 18}" '
                    f'class="chart-value">{value}</text>',
                ]
            )
        svg = (
            f'<svg class="dashboard-chart" role="img" aria-label="{safe_label}" '
            f'viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg">'
            + "".join(elements)
            + "</svg>"
        )
        return mark_safe(svg)

    width = 560
    height = 240
    left = 20
    right = 10
    top = 18
    baseline = 190
    plot_height = baseline - top
    plot_width = width - left - right
    count = max(1, len(values))
    slot_width = plot_width / count
    bar_width = min(48, slot_width * 0.62)
    maximum = max((value for _, value in values), default=0) or 1
    elements = []
    for index, (text, value) in enumerate(values):
        x = round(left + index * slot_width + (slot_width - bar_width) / 2)
        bar_height = round(plot_height * value / maximum)
        y = baseline - bar_height
        center = round(left + index * slot_width + slot_width / 2)
        elements.extend(
            [
                f'<rect class="chart-bar" x="{x}" y="{y}" '
                f'width="{round(bar_width)}" height="{bar_height}" '
                'fill="var(--chart-primary)"/>',
                f'<text x="{center}" y="{max(top + 10, y - 4)}" '
                f'text-anchor="middle" class="chart-value">{value}</text>',
                f'<text x="{center}" y="{baseline + 20}" '
                f'text-anchor="middle" class="chart-label">{text}</text>',
            ]
        )
    svg = (
        f'<svg class="dashboard-chart" role="img" aria-label="{safe_label}" '
        f'viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg">'
        + "".join(elements)
        + "</svg>"
    )
    return mark_safe(svg)
