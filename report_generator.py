from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.colors import red, green, orange


def generate_report(result, filename):

    pdf_name = "Security_Report.pdf"

    doc = SimpleDocTemplate(pdf_name)

    styles = getSampleStyleSheet()

    title = styles["Title"]
    title.alignment = TA_CENTER

    heading = styles["Heading2"]

    normal = styles["BodyText"]

    story = []

    # Title
    story.append(Paragraph("AI Intrusion Detection System", title))
    story.append(Paragraph("Security Analysis Report", heading))
    story.append(Spacer(1, 20))

    # File Info
    story.append(Paragraph(f"<b>Dataset:</b> {filename}", normal))
    story.append(Paragraph(f"<b>Date:</b> {result['date']}", normal))
    story.append(Spacer(1, 20))

    # Statistics
    story.append(Paragraph(f"<b>Total Packets:</b> {result['total']}", normal))
    story.append(Paragraph(f"<b>Normal Packets:</b> {result['normal']}", normal))
    story.append(Paragraph(f"<b>Attack Packets:</b> {result['attack']}", normal))
    story.append(Paragraph(f"<b>Attack Percentage:</b> {result['attack_percentage']}%", normal))
    story.append(Spacer(1, 20))

    # Risk
    if result["risk"] == "LOW":
        color = green
    elif result["risk"] == "MEDIUM":
        color = orange
    else:
        color = red

    story.append(
        Paragraph(
            f"<font color='{color.hexval()}'><b>Threat Level: {result['risk']}</b></font>",
            heading,
        )
    )

    story.append(Spacer(1, 20))

    # Recommendation
    if result["risk"] == "LOW":
        recommendation = "Network traffic appears normal. Continue monitoring."
    elif result["risk"] == "MEDIUM":
        recommendation = "Some suspicious activity detected. Investigate further."
    elif result["risk"] == "HIGH":
        recommendation = "High number of attacks detected. Immediate investigation recommended."
    else:
        recommendation = "Critical threat detected. Take immediate action."

    story.append(Paragraph("<b>Recommendation</b>", heading))
    story.append(Paragraph(recommendation, normal))

    doc.build(story)

    return pdf_name