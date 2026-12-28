
import io
import re

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
)

styles = getSampleStyleSheet()

BG = colors.HexColor("#121318")
CARD = colors.HexColor("#1a1b21")
PANEL = colors.HexColor("#1e1f25")
BORDER = colors.HexColor("#2a2b32")
TEXT = colors.HexColor("#e3e1e9")
TEXT_MUTED = colors.HexColor("#bacbb9")
TEXT_FAINT = colors.HexColor("#859585")
ACCENT = colors.HexColor("#6dff9a")
ACCENT_STRONG = colors.HexColor("#00e575")
ACCENT_BG = colors.HexColor("#153323")

RISK_HEX = {
    "critical": "e5484d", "kritik": "e5484d",
    "high": "f1a10d", "yuksek": "f1a10d",
    "medium": "e0b429", "orta": "e0b429",
    "low": "00e575", "dusuk": "00e575",
    "info": "3b82f6",
    "unknown": "6b6d78", "bilinmiyor": "6b6d78",
}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}

PAGE_W, PAGE_H = A4
CONTENT_W = PAGE_W - 4 * cm

EYEBROW = ParagraphStyle("Eyebrow", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.5,
                          textColor=ACCENT, leading=11)
TITLE = ParagraphStyle("ReportTitle", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=19,
                        leading=24, textColor=TEXT)
H2 = ParagraphStyle("H2", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=12.5,
                     leading=16, textColor=TEXT, spaceBefore=4, spaceAfter=2)
H2_SUB = ParagraphStyle("H2Sub", parent=styles["Normal"], fontSize=8.8, leading=12, textColor=TEXT_MUTED,
                         spaceAfter=6)
H3 = ParagraphStyle("H3", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=9.3,
                     leading=12, textColor=TEXT)
BODY = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9, leading=14, textColor=TEXT_MUTED)
BODY_LIGHT = ParagraphStyle("BodyLight", parent=BODY, textColor=TEXT)
MONO = ParagraphStyle("Mono", parent=styles["Normal"], fontName="Courier", fontSize=8.3, leading=12, textColor=TEXT)
META_LABEL = ParagraphStyle("MetaLabel", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=7.8,
                             leading=11, textColor=TEXT_MUTED)
META_VALUE = ParagraphStyle("MetaValue", parent=styles["Normal"], fontSize=8.3, leading=11, textColor=TEXT)
STAT_LABEL = ParagraphStyle("StatLabel", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=7.3,
                             leading=10, textColor=TEXT_MUTED)
STAT_VALUE = ParagraphStyle("StatValue", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=15,
                             leading=19, textColor=TEXT)
CHIP_NUM = ParagraphStyle("ChipNum", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.5,
                           leading=11, textColor=TEXT, alignment=1)
PILL_TEXT = ParagraphStyle("PillText", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=7.3,
                            leading=10, alignment=1)
FOOTER_STYLE = ParagraphStyle("Footer", parent=styles["Normal"], fontSize=7.3, textColor=TEXT_MUTED)
MUTED_ITALIC = ParagraphStyle("MutedItalic", parent=BODY, fontName="Helvetica-Oblique", fontSize=8.3,
                               textColor=TEXT_FAINT)
APPENDIX_H2 = ParagraphStyle("AppendixH2", parent=H2, fontSize=11, textColor=TEXT_MUTED)


def _risk_hex(level):
    return RISK_HEX.get((level or "").lower(), "6b6d78")


def _risk_color(level):
    return colors.HexColor("#" + _risk_hex(level))


def _severity_rank(level):
    return SEVERITY_RANK.get((level or "unknown").lower(), 5)


def _normalize(s):
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower())


def _p(text, style=BODY):
    return Paragraph("" if text is None else str(text), style)


def _hx(text):
    if text is None:
        return ""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _mono_inline(text, color=TEXT):
    return f'<font face="Courier" size="8" color="#{color.hexval()[2:]}">{_hx(text)}</font>'


PILL_W = 2.75 * cm


def _severity_pill(level):
    hexval = _risk_hex(level)
    label = (level or "unknown").upper()
    style = ParagraphStyle("pill", parent=PILL_TEXT, textColor=colors.HexColor("#" + hexval),
                            wordWrap=None)
    t = Table([[Paragraph(f"&#9679;&nbsp;{label}", style)]], colWidths=[PILL_W])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.Color(*_rgb(hexval), alpha=0.14)),
        ("BOX", (0, 0), (-1, -1), 0.6, colors.Color(*_rgb(hexval), alpha=0.4)),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def _rgb(hex6):
    return (int(hex6[0:2], 16) / 255, int(hex6[2:4], 16) / 255, int(hex6[4:6], 16) / 255)


def _panel(rows_of_elements, bg=PANEL, border=BORDER, pad=10):
    inner = Table([[el] for el in rows_of_elements], colWidths=[CONTENT_W - 2 * pad])
    inner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("BOX", (0, 0), (-1, -1), 0.75, border),
        ("LEFTPADDING", (0, 0), (-1, -1), pad),
        ("RIGHTPADDING", (0, 0), (-1, -1), pad),
        ("TOPPADDING", (0, 0), (-1, -1), pad),
        ("BOTTOMPADDING", (0, 0), (-1, -1), pad),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    return inner


def _numbered_item(number, title, desc_lines, extra=None):
    chip = Table([[Paragraph(str(number), CHIP_NUM)]], colWidths=[0.68 * cm], rowHeights=[0.68 * cm])
    chip.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#292a2f")),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    text_block = [Paragraph(f"<b>{_hx(title)}</b>", H3)] if title else []
    line_style = BODY if title else BODY_LIGHT
    for line in desc_lines:
        text_block.append(Paragraph(line, line_style))
    if extra:
        text_block.append(Paragraph(extra, MUTED_ITALIC))
    chip_col_w = 1.1 * cm
    text_col_w = CONTENT_W - chip_col_w
    row = Table([[chip, text_block]], colWidths=[chip_col_w, text_col_w])
    row.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PANEL),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 11), ("RIGHTPADDING", (0, 0), (-1, -1), 11),
        ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    return KeepTogether([row, Spacer(1, 8)])


def _finding_row(title, desc, level, is_last=False):
    left_content = [Paragraph(f"<b>{_hx(title)}</b>", ParagraphStyle("ft", parent=H3, fontSize=8.8))]
    if desc:
        left_content.append(Paragraph(desc, ParagraphStyle("fd", parent=BODY, fontSize=8.3, spaceBefore=2)))
    left_w = CONTENT_W - PILL_W
    row = Table([[left_content, _severity_pill(level)]], colWidths=[left_w, PILL_W])
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, -1), PANEL),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (1, 0), (1, 0), "RIGHT"),
        ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("LINEBELOW", (0, 0), (-1, -1), 0.6, BORDER if not is_last else colors.transparent),
    ]
    row.setStyle(TableStyle(style_cmds))
    return row


def _findings_list(items):
    rows = [_finding_row(t, d, lv, is_last=(i == len(items) - 1)) for i, (t, d, lv) in enumerate(items)]
    wrapper = Table([[r] for r in rows], colWidths=[CONTENT_W])
    wrapper.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.75, BORDER),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    return wrapper


def _divider_space():
    return Spacer(1, 18)



def _get_mode(result):
    return (result.get("_meta") or {}).get("mode", "lab")


def _target_label(result):
    if _get_mode(result) == "real":
        return (result.get("_meta") or {}).get("target") or "the target"
    return "the lab environment"


def _nuclei_sections(result):
    mode = _get_mode(result)
    nuclei = result.get("nuclei") or {}
    if mode == "real":
        label = (result.get("_meta") or {}).get("target") or "Target"
        return [(label, nuclei.get("target"))]
    return [("Juice Shop", nuclei.get("nuclei_juice")), ("DVWA", nuclei.get("nuclei_dvwa"))]


def _nuclei_all_findings(result):
    out = []
    for _, section in _nuclei_sections(result):
        if section and not section.get("error") and not section.get("skipped"):
            out.extend(section.get("findings") or [])
    return out


def _match_raw_finding(bulgu, raw_findings, used_ids):
    exact_key = _normalize(bulgu.get("kaynak_bulgu_adi"))
    if exact_key:
        for f in raw_findings:
            if id(f) in used_ids:
                continue
            candidate = _normalize(f.get("name") or f.get("template_id"))
            if candidate and candidate == exact_key:
                used_ids.add(id(f))
                return f
    target = _normalize(bulgu.get("baslik"))
    if not target:
        return None
    for f in raw_findings:
        if id(f) in used_ids:
            continue
        candidate = _normalize(f.get("name") or f.get("template_id"))
        if candidate and (candidate in target or target in candidate):
            used_ids.add(id(f))
            return f
    return None


def _overall_risk_level(analysis, counts):
    if analysis and analysis.get("genel_risk_seviyesi"):
        return analysis["genel_risk_seviyesi"]
    for level in ("critical", "high", "medium", "low"):
        if counts.get(level):
            return level
    return "low" if counts.get("info") else "low"



def _document_header(record, result, overall_risk, branding):
    mode = _get_mode(result)
    eyebrow_text = (branding.get("company_name") or "SECURITY INTELLIGENCE").upper()
    left = [
        Paragraph(f"&#9632;&nbsp;{_hx(eyebrow_text)}", EYEBROW),
        Spacer(1, 6),
        Paragraph("Executive Security Report", TITLE),
        Spacer(1, 8),
    ]
    meta_bits = [f'<font color="#{TEXT_MUTED.hexval()[2:]}" size="7.8"><b>TARGET:</b></font> ' +
                 _mono_inline(record.target)]
    meta_bits.append(f'<font color="#{TEXT_MUTED.hexval()[2:]}" size="7.8"><b>MODE:</b></font> ' +
                      ("Live Target" if mode == "real" else "Lab (isolated environment)"))
    meta_bits.append(f'<font color="#{TEXT_MUTED.hexval()[2:]}" size="7.8"><b>DATE:</b></font> ' +
                      _hx(str(record.finished_at or record.created_at)))
    left.append(Paragraph("  &nbsp;&#8226;&nbsp;  ".join(meta_bits), META_VALUE))

    left_cell = Table([[e] for e in left], colWidths=[CONTENT_W - 3.6 * cm])
    left_cell.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    header_row = Table([[left_cell, _severity_pill(overall_risk)]], colWidths=[CONTENT_W - 3.6 * cm, 3.6 * cm])
    header_row.setStyle(TableStyle([
        ("VALIGN", (0, 0), (0, 0), "TOP"), ("VALIGN", (1, 0), (1, 0), "TOP"),
        ("ALIGN", (1, 0), (1, 0), "RIGHT"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
    ]))
    elements = [header_row, Spacer(1, 14),
                Table([[""]], colWidths=[CONTENT_W], rowHeights=[1],
                      style=TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.75, BORDER)])),
                Spacer(1, 18)]
    return elements



def _executive_summary(result, analysis, all_findings, nmap, sub):
    elements = [Paragraph("Executive Summary", H2), Spacer(1, 6)]

    target = _target_label(result)
    total = len(all_findings)
    serious = sum(1 for f in all_findings if (f.get("severity") or "").lower() in ("critical", "high"))

    if analysis and analysis.get("ozet"):
        elements.append(Paragraph(analysis["ozet"], BODY))
    elif total == 0:
        elements.append(Paragraph(
            f"An automated security assessment of {_mono_inline(target, TEXT_MUTED)} did not identify any "
            f"vulnerability findings at this time - overall, the target's security posture appears healthy "
            f"for the checks performed.", BODY))
    else:
        tone = ("identified high-risk exposures that could allow unauthorized access or data compromise"
                if serious else "identified some lower-severity issues worth addressing")
        elements.append(Paragraph(
            f"An automated security assessment of {_mono_inline(target, TEXT_MUTED)} {tone}. In total, "
            f"{total} finding(s) were identified, {serious} of which are rated critical or high severity. "
            f"A full breakdown is provided below, followed by a prioritized action plan.", BODY))

    elements.append(Spacer(1, 16))

    port_count = sum(len(h.get("ports") or []) for h in (nmap or {}).get("hosts", [])) if nmap and not nmap.get("error") else 0
    sub_count = len((sub or {}).get("subdomains") or []) if sub and not sub.get("error") else 0

    stats = [
        ("NETWORK EXPOSURE", f"{port_count} Open Port{'s' if port_count != 1 else ''}"),
        ("ATTACK SURFACE", f"{sub_count} Subdomain{'s' if sub_count != 1 else ''}"),
        ("IDENTIFIED ISSUES", f"{total} Vulnerabilit{'ies' if total != 1 else 'y'}"),
    ]
    col_w = (CONTENT_W - 2 * 0.45 * cm) / 3
    cells = []
    for label, value in stats:
        block = Table([[Paragraph(label, STAT_LABEL)], [Paragraph(value, STAT_VALUE)]], colWidths=[col_w])
        block.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), PANEL),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ("LEFTPADDING", (0, 0), (-1, -1), 13), ("RIGHTPADDING", (0, 0), (-1, -1), 13),
            ("TOPPADDING", (0, 0), (0, 0), 13), ("BOTTOMPADDING", (0, 0), (0, 0), 2),
            ("TOPPADDING", (0, 1), (0, 1), 2), ("BOTTOMPADDING", (0, 1), (0, 1), 13),
        ]))
        cells.append(block)
    stat_row = Table([cells], colWidths=[col_w, col_w, col_w], spaceBefore=0)
    stat_row.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (1, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (0, 0), 9), ("LEFTPADDING", (1, 0), (1, 0), 4.5),
        ("RIGHTPADDING", (1, 0), (1, 0), 4.5), ("LEFTPADDING", (2, 0), (2, 0), 9),
    ]))
    elements.append(stat_row)
    return elements



def _action_plan_section(analysis):
    bulgular = (analysis or {}).get("bulgular") or []
    ordered = sorted(bulgular, key=lambda b: _severity_rank(b.get("risk_seviyesi")))
    actionable = [b for b in ordered if b.get("onerilen_aksiyon")]
    if not actionable:
        return []
    elements = [Paragraph("Prioritized Remediation Actions", H2), Spacer(1, 10)]
    for i, b in enumerate(actionable, start=1):
        elements.append(_numbered_item(i, None, [_hx(b["onerilen_aksiyon"])]))
    return elements



def _key_findings_section(result, analysis, all_findings):
    elements = [Paragraph("Key Findings Overview", H2), Spacer(1, 10)]
    bulgular = (analysis or {}).get("bulgular") or []

    if not bulgular and not all_findings:
        elements.append(_panel([Paragraph("No vulnerability findings were identified during this assessment.", BODY)],
                                bg=ACCENT_BG, border=colors.HexColor("#2f6b47")))
        return elements

    used_ids = set()
    items = []

    if bulgular:
        ordered = sorted(bulgular, key=lambda b: _severity_rank(b.get("risk_seviyesi")))
        for b in ordered:
            raw = _match_raw_finding(b, all_findings, used_ids)
            desc_bits = [t for t in (b.get("aciklama"), b.get("neden_onemli")) if t]
            desc = " ".join(desc_bits)
            if raw:
                tech = []
                if raw.get("matched_at"):
                    tech.append(_mono_inline(raw["matched_at"], TEXT_MUTED))
                if raw.get("cve_id"):
                    tech.append(f'<b>{_hx(raw["cve_id"])}</b>')
                if raw.get("cvss_score") is not None:
                    tech.append(f'CVSS {raw["cvss_score"]}')
                if tech:
                    desc = (desc + "<br/><font size=\"7.6\" color=\"#" + TEXT_FAINT.hexval()[2:] + "\">" +
                            " &nbsp;&#183;&nbsp; ".join(tech) + "</font>")
            items.append((b.get("baslik", "Untitled finding"), desc, b.get("risk_seviyesi")))

    leftover = [f for f in all_findings if id(f) not in used_ids]
    for f in sorted(leftover, key=lambda f: _severity_rank(f.get("severity"))):
        name = f.get("name") or f.get("template_id") or "Unnamed finding"
        desc = f.get("aciklama") or ""
        tech = []
        if f.get("matched_at"):
            tech.append(_mono_inline(f["matched_at"], TEXT_MUTED))
        if f.get("cve_id"):
            tech.append(f'<b>{_hx(f["cve_id"])}</b>')
        if f.get("cvss_score") is not None:
            tech.append(f'CVSS {f["cvss_score"]}')
        if tech:
            desc = (desc + ("<br/>" if desc else "") + "<font size=\"7.6\" color=\"#" +
                     TEXT_FAINT.hexval()[2:] + "\">" + " &nbsp;&#183;&nbsp; ".join(tech) + "</font>")
        items.append((name, desc, f.get("severity")))

    elements.append(_findings_list(items))
    return elements



def _diff_section(result):
    diff = result.get("fark_motoru")
    elements = [Paragraph("Changes Since Last Assessment", H2), Spacer(1, 8)]

    if diff is None:
        elements.append(_panel([Paragraph(
            "This is the first completed assessment of this target, so there is no previous "
            "result to compare against.", BODY)]))
        return elements

    pieces = []
    nmap_diff = diff.get("nmap", {})
    new_ports = nmap_diff.get("yeni_acilan_portlar") or []
    closed_ports = nmap_diff.get("kapanan_portlar") or []
    if new_ports:
        pieces.append(Paragraph(f'<font color="#{_risk_hex("high")}"><b>Newly opened ports:</b></font> ' +
                                 ", ".join(map(str, new_ports)), BODY_LIGHT))
    if closed_ports:
        pieces.append(Paragraph("<b>Closed ports:</b> " + ", ".join(map(str, closed_ports)), BODY_LIGHT))
    if not new_ports and not closed_ports:
        pieces.append(Paragraph("<b>Ports:</b> No change.", BODY))

    nuclei_diff = diff.get("nuclei") or {}
    any_nuclei_change = False
    for _, fark in nuclei_diff.items():
        fark = fark or {}
        new_f = fark.get("yeni_bulgular") or []
        gone_f = fark.get("giderilen_bulgular") or []
        if new_f or gone_f:
            any_nuclei_change = True
            if new_f:
                names = ", ".join((b.get("name") or b.get("template_id")) for b in new_f)
                pieces.append(Paragraph(f'<font color="#{_risk_hex("high")}"><b>New findings ({len(new_f)}):</b></font> {names}', BODY_LIGHT))
            if gone_f:
                names = ", ".join((b.get("name") or b.get("template_id")) for b in gone_f)
                pieces.append(Paragraph(f'<font color="#{_risk_hex("low")}"><b>Resolved findings ({len(gone_f)}):</b></font> {names}', BODY_LIGHT))
    if not any_nuclei_change:
        pieces.append(Paragraph("<b>Vulnerability findings:</b> No change since the last assessment.", BODY))

    sub_diff = diff.get("subdomains", {})
    new_sub = len(sub_diff.get("yeni_subdomainler") or [])
    gone_sub = len(sub_diff.get("kaybolan_subdomainler") or [])
    if new_sub or gone_sub:
        pieces.append(Paragraph(f"<b>Subdomains:</b> {new_sub} newly seen, {gone_sub} no longer seen, "
                                 f"{sub_diff.get('degismeyen_sayisi', 0)} unchanged.", BODY))
    else:
        pieces.append(Paragraph(f"<b>Subdomains:</b> No change ({sub_diff.get('degismeyen_sayisi', 0)} unchanged).", BODY))

    overall_changed = bool(new_ports or closed_ports or any_nuclei_change or new_sub or gone_sub)
    if overall_changed:
        elements.append(_panel(pieces, bg=colors.HexColor("#2a2210"), border=colors.HexColor("#5a4a1a")))
    else:
        elements.append(_panel(
            [Paragraph("No changes were detected since the last assessment of this target - ports, "
                       "vulnerability findings and subdomains all remain the same.", BODY)],
            bg=ACCENT_BG, border=colors.HexColor("#2f6b47")))
    return elements



TOOL_TITLES = {
    "lookup_cve": "CVE Lookup (NVD)",
    "run_targeted_nuclei_scan": "Targeted Vulnerability Scan (Nuclei)",
}


def _decision_process_section(analysis):
    elements = [
        Paragraph("Agent Decision Process", H2),
        Paragraph("Summary of how the automated agent investigated the target and validated findings.", H2_SUB),
    ]
    steps = (analysis or {}).get("agent_karar_sureci") or []
    if not steps:
        elements.append(_panel([Paragraph(
            "The agent reviewed the initial scan results directly and did not need to run any additional "
            "investigative tool calls (such as CVE lookups or targeted re-scans) to reach its conclusions.",
            BODY)]))
        return elements

    for step in steps:
        tool = step.get("arac", "")
        title = TOOL_TITLES.get(tool, tool.replace("_", " ").title() or "Investigation Step")
        desc_lines = []
        if step.get("girdi_metni"):
            desc_lines.append(_hx(step["girdi_metni"]))
        if step.get("sonuc_metni"):
            desc_lines.append(_hx(step["sonuc_metni"]))
        extra = f'Reason: {step["neden"]}' if step.get("neden") else None
        elements.append(_numbered_item(step.get("adim", "?"), title, desc_lines, extra))
    return elements



def _appendix(result):
    elements = [
        Paragraph("Technical Appendix", APPENDIX_H2),
        Paragraph("Raw, unfiltered scan output, for your technical team's reference.", MUTED_ITALIC),
        Spacer(1, 10),
    ]

    nmap = result.get("nmap")
    elements.append(Paragraph("Network Port Scan", H3))
    if not nmap or nmap.get("error") or nmap.get("skipped"):
        elements.append(Paragraph((nmap or {}).get("message", "No data."), BODY))
    else:
        rows = [["Port", "Status", "Service", "Details"]]
        for host in nmap.get("hosts", []):
            for port in host.get("ports", []):
                rows.append([port.get("port"), port.get("state"), port.get("service") or "-",
                             port.get("product") or "-"])
        if len(rows) == 1:
            elements.append(Paragraph("No open ports were found.", BODY))
        else:
            data = [[Paragraph(str(c), META_VALUE if i else H3) for c in row] for i, row in enumerate(rows)]
            t = Table(data, colWidths=[2.6 * cm, 2.4 * cm, 3.2 * cm, CONTENT_W - 8.2 * cm], repeatRows=1)
            t.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("BACKGROUND", (0, 0), (-1, 0), PANEL),
                ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            elements.append(t)
    elements.append(Spacer(1, 10))

    sub = result.get("subdomains")
    elements.append(Paragraph("Subdomain Enumeration", H3))
    names = (sub or {}).get("subdomains") or []
    if not sub or sub.get("error"):
        elements.append(Paragraph((sub or {}).get("message", "No data."), BODY))
    elif not names:
        elements.append(Paragraph("No subdomains were found.", BODY))
    else:
        shown = names[:30]
        elements.append(Paragraph(_mono_inline(", ".join(shown), TEXT_MUTED), MONO))
        if len(names) > len(shown):
            elements.append(Paragraph(f"... and {len(names) - len(shown)} more.", MUTED_ITALIC))
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("Technology Detection", H3))
    technologies = result.get("technologies") or {}
    if _get_mode(result) == "real":
        sources = [(_target_label(result), technologies.get("target"))]
    else:
        sources = [("Juice Shop", technologies.get("juice_shop")), ("DVWA", technologies.get("dvwa"))]
    for label, data in sources:
        items = (data or {}).get("technologies") or []
        names = [t.get("name") if isinstance(t, dict) else str(t) for t in items]
        names = [n for n in names if n]
        elements.append(Paragraph(f'<b>{_hx(label)}:</b> ' + (", ".join(names) if names else "no technology detected"), BODY))
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("Full Vulnerability Scan Output", H3))
    rows = [["Finding", "Severity", "Location", "CVE", "CVSS"]]
    any_rows = False
    for _, section in _nuclei_sections(result):
        if not section or section.get("error") or section.get("skipped"):
            continue
        for f in section.get("findings") or []:
            any_rows = True
            rows.append([f.get("name") or f.get("template_id") or "-", (f.get("severity") or "unknown").upper(),
                         f.get("matched_at") or "-", f.get("cve_id") or "-",
                         f.get("cvss_score") if f.get("cvss_score") is not None else "-"])
    if not any_rows:
        elements.append(Paragraph("No findings were reported.", BODY))
    else:
        data = [[Paragraph(str(c), META_VALUE if i else H3) for c in row] for i, row in enumerate(rows)]
        t = Table(data, colWidths=[4.6 * cm, 2 * cm, 4.4 * cm, 2 * cm, 1.8 * cm], repeatRows=1)
        t.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("BACKGROUND", (0, 0), (-1, 0), PANEL),
            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(t)
    return elements


def _on_page(canvas_obj, doc, branding):
    canvas_obj.saveState()
    canvas_obj.setFillColor(BG)
    canvas_obj.rect(0, 0, PAGE_W, PAGE_H, stroke=0, fill=1)

    canvas_obj.setStrokeColor(BORDER)
    canvas_obj.line(2 * cm, 1.5 * cm, PAGE_W - 2 * cm, 1.5 * cm)
    canvas_obj.setFont("Helvetica", 7.2)
    canvas_obj.setFillColor(TEXT_MUTED)
    canvas_obj.drawString(2 * cm, 1.1 * cm, f"Generated by {branding.get('company_name') or 'Sentinel'}")
    right = f"Page {doc.page}"
    if branding.get("prepared_by"):
        right = f"Prepared by {branding['prepared_by']}  ·  {right}"
    canvas_obj.drawRightString(PAGE_W - 2 * cm, 1.1 * cm, right)
    canvas_obj.restoreState()


def generate_scan_report_pdf(record, branding: dict | None = None) -> bytes:
    branding = branding or {}
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        topMargin=2.2 * cm, bottomMargin=2.2 * cm, leftMargin=2 * cm, rightMargin=2 * cm,
    )

    result = record.result or {}
    analysis = record.analysis or {}
    all_findings = _nuclei_all_findings(result)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    for f in all_findings:
        sev = (f.get("severity") or "unknown").lower()
        counts[sev if sev in counts else "unknown"] += 1
    overall_risk = _overall_risk_level(analysis, counts)

    story = []
    story += _document_header(record, result, overall_risk, branding)
    story += _executive_summary(result, analysis, all_findings, result.get("nmap"), result.get("subdomains"))
    story.append(_divider_space())
    action_plan = _action_plan_section(analysis)
    if action_plan:
        story += action_plan
        story.append(_divider_space())
    story += _key_findings_section(result, analysis, all_findings)
    story.append(_divider_space())
    story += _diff_section(result)
    story.append(_divider_space())
    story += _decision_process_section(analysis)
    story.append(_divider_space())
    story += _appendix(result)

    def _page_cb(c, d):
        _on_page(c, d, branding)

    doc.build(story, onFirstPage=_page_cb, onLaterPages=_page_cb)
    return buf.getvalue()
