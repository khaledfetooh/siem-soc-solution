"""CSV and PDF report export."""
import csv
import io
from collections import Counter
from datetime import datetime, timedelta

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from database import SecurityAlert, NetworkPacket, SecurityScan, Vulnerability
from sentinel.mitre import mitre_for
from sentinel.models import AIDetection, IPRule

SEV_COLORS = {"critical": "#d41f1f", "high": "#f26a35", "medium": "#c98a1a", "low": "#2f86b8"}


def _since(days):
    return datetime.utcnow() - timedelta(days=days)


def csv_export(kind, days=7):
    buf = io.StringIO()
    w = csv.writer(buf)
    since = _since(days)
    if kind == "alerts":
        w.writerow(["id", "time_utc", "severity", "type", "title", "source_ip", "mitre_id", "mitre_tactic", "acknowledged", "description"])
        for a in SecurityAlert.query.filter(SecurityAlert.timestamp >= since).order_by(SecurityAlert.timestamp.desc()):
            m = mitre_for(a.alert_type) or {}
            w.writerow([a.id, a.timestamp.isoformat(), a.severity, a.alert_type, a.title, a.source_ip,
                        m.get("id", ""), m.get("tactic", ""), a.acknowledged, a.description])
    elif kind == "packets":
        w.writerow(["time_utc", "source", "destination", "protocol", "length", "risk_level", "info"])
        for p in NetworkPacket.query.filter(NetworkPacket.timestamp >= since).order_by(NetworkPacket.timestamp.desc()).limit(50000):
            w.writerow([p.timestamp.isoformat(), p.source, p.destination, p.protocol, p.length, p.risk_level, p.info])
    elif kind == "ai":
        w.writerow(["time_utc", "src", "dst", "dst_port", "label", "confidence", "anomaly_score"])
        for d in AIDetection.query.filter(AIDetection.timestamp >= since).order_by(AIDetection.timestamp.desc()):
            w.writerow([d.timestamp.isoformat(), d.src, d.dst, d.dport, d.label, round(d.confidence or 0, 3), d.anomaly_score])
    elif kind == "blocklist":
        w.writerow(["ip", "list", "reason", "source", "firewall", "active", "created_utc"])
        for r in IPRule.query.order_by(IPRule.created_at.desc()):
            w.writerow([r.ip, r.kind, r.reason, r.source, r.enforcement, r.active, r.created_at.isoformat()])
    else:
        raise ValueError("unknown report kind")
    return buf.getvalue()


def pdf_report(days=7, username="admin"):
    since = _since(days)
    alerts = SecurityAlert.query.filter(SecurityAlert.timestamp >= since).order_by(SecurityAlert.timestamp.desc()).all()
    ai = AIDetection.query.filter(AIDetection.timestamp >= since).count()
    rules = IPRule.query.filter_by(kind="black", active=True).all()
    scans = SecurityScan.query.filter(SecurityScan.timestamp >= since).count()
    vulns = Vulnerability.query.filter(Vulnerability.timestamp >= since).count()
    pk = NetworkPacket.query.filter(NetworkPacket.timestamp >= since)
    total_pk, danger_pk = pk.count(), pk.filter_by(risk_level="Danger").count()

    st = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=st["Title"], textColor=colors.HexColor("#53a051"), fontSize=22, alignment=0)
    h2 = ParagraphStyle("h2", parent=st["Heading2"], textColor=colors.HexColor("#171d21"), spaceBefore=12)
    small = ParagraphStyle("s", parent=st["BodyText"], fontSize=8, leading=10)

    def table(data, widths):
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#171d21")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8), ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#c9d1d8")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f6f8")]), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                            bottomMargin=15 * mm, title="Sentinel SOC Security Report")
    sev = Counter(a.severity for a in alerts)
    el = [Paragraph("Sentinel SOC", h1),
          Paragraph(f"Security report - last {days} day(s) - generated {datetime.utcnow():%Y-%m-%d %H:%M} UTC by {username}", st["BodyText"]),
          Paragraph("Executive summary", h2),
          table([["Metric", "Value"], ["Total alerts", len(alerts)], ["Critical / High", f"{sev['critical']} / {sev['high']}"],
                 ["Medium / Low", f"{sev['medium']} / {sev['low']}"], ["AI-flagged flows", ai],
                 ["Packets captured (dangerous)", f"{total_pk} ({danger_pk})"],
                 ["Security scans / vulnerabilities", f"{scans} / {vulns}"], ["Active blocked IPs", len(rules)]],
                [80 * mm, 60 * mm])]
    src = Counter(a.source_ip for a in alerts if a.source_ip).most_common(8)
    el += [Paragraph("Top attack sources", h2),
           table([["Source IP", "Alerts"]] + ([[s, c] for s, c in src] or [["none", 0]]), [80 * mm, 30 * mm])]
    tech = {}
    for a in alerts:
        m = mitre_for(a.alert_type)
        if m:
            t = tech.setdefault(m["id"], [m["id"], Paragraph(m["name"], small), m["tactic"], 0])
            t[3] += 1
    el += [Paragraph("MITRE ATT&amp;CK coverage", h2),
           table([["ID", "Technique", "Tactic", "Hits"]] + (sorted(tech.values(), key=lambda x: -x[3]) or [["-", "none observed", "-", 0]]),
                 [22 * mm, 80 * mm, 45 * mm, 15 * mm])]
    rows = [["Time (UTC)", "Severity", "Title", "Source", "MITRE"]]
    for a in alerts[:40]:
        rows.append([a.timestamp.strftime("%m-%d %H:%M"), a.severity.upper(), Paragraph(a.title, small), a.source_ip or "-",
                     (mitre_for(a.alert_type) or {}).get("id", "-")])
    t = table(rows, [26 * mm, 20 * mm, 82 * mm, 28 * mm, 22 * mm])
    for i, a in enumerate(alerts[:40], start=1):
        t.setStyle(TableStyle([("TEXTCOLOR", (1, i), (1, i), colors.HexColor(SEV_COLORS.get(a.severity, "#333"))),
                               ("FONTNAME", (1, i), (1, i), "Helvetica-Bold")]))
    el += [Paragraph("Alerts (latest 40)", h2), t, Paragraph("Blocked IPs", h2),
           table([["IP", "Reason", "Source"]] + ([[r.ip, Paragraph(r.reason or "", small), r.source] for r in rules[:30]] or [["none", "", ""]]),
                 [32 * mm, 110 * mm, 30 * mm])]
    doc.build(el)
    return out.getvalue()
