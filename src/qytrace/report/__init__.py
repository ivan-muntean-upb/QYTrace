"""Report generation subsystem (HTML / JSON)."""

from qytrace.report.html_report import generate_html_report
from qytrace.report.json_report import generate_json_report

__all__ = ["generate_json_report", "generate_html_report"]
