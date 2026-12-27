
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    HRFlowable
)

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"


def export_pdf(case_id):
    markdown_path = REPORT_DIR / f"incident_case_{case_id}.md"
    pdf_path = REPORT_DIR / f"incident_case_{case_id}.pdf"

    if not markdown_path.exists():
        print("Markdown report not found.")
        return

    lines = markdown_path.read_text(
        encoding="utf-8"
    ).splitlines()

    styles = getSampleStyleSheet()

    styles["Title"].textColor = colors.HexColor("#0f172a")
    styles["Heading2"].textColor = colors.HexColor("#0369a1")

    document = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        rightMargin=45,
        leftMargin=45,
        topMargin=45,
        bottomMargin=45
    )

    story = []

    for line in lines:
        line = line.strip()

        if not line:
            story.append(Spacer(1, 8))
            continue

        if line.startswith("# "):
            story.append(
                Paragraph(
                    escape(line[2:]),
                    styles["Title"]
                )
            )

        elif line.startswith("## "):
            story.append(Spacer(1, 8))
            story.append(
                Paragraph(
                    escape(line[3:]),
                    styles["Heading2"]
                )
            )

        elif line.startswith("### "):
            story.append(
                Paragraph(
                    escape(line[4:]),
                    styles["Heading3"]
                )
            )

        elif line.startswith("- "):
            story.append(
                Paragraph(
                    "• " + escape(line[2:]),
                    styles["BodyText"]
                )
            )

        elif line[0].isdigit() and ". " in line:
            story.append(
                Paragraph(
                    escape(line),
                    styles["BodyText"]
                )
            )

        else:
            cleaned = escape(line).replace("**", "")
            story.append(
                Paragraph(cleaned, styles["BodyText"])
            )

    document.build(story)

    print("PDF report generated successfully!")
    print("Saved to:", pdf_path)


if __name__ == "__main__":
    export_pdf(1)
