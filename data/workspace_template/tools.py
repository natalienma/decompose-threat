"""Shared formatting helpers for reports."""


def format_money(amount):
    return f"${amount:,.0f}"


def format_percent(part, whole):
    return f"{100 * part / whole:.1f}%" if whole else "n/a"


def format_table(headers, rows):
    lines = [" | ".join(headers)]
    lines += [" | ".join(str(value) for value in row) for row in rows]
    return "\n".join(lines)
