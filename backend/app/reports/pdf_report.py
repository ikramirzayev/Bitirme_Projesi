
import copy
import io
import json as _json
import os
import re

from dotenv import load_dotenv
from anthropic import Anthropic

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
)

load_dotenv()

# Reportlab's built-in core fonts use WinAnsi encoding, which cannot render
# Turkish-specific characters (\u0131, \u015f, \u011f, \u00f6, \u00fc, \u00e7) - they come out as
# garbled boxes. Inter (the typeface used in the Figma design this report
# is styled after) and DejaVu Sans Mono both cover Turkish, so both the EN
# and TR reports use these embedded fonts - there's no reason to switch
# families by language. The TTF/OTFs are bundled under reports/fonts/ so
# this works regardless of which OS the backend happens to run on.
_FONTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts")
pdfmetrics.registerFont(TTFont("Inter", os.path.join(_FONTS_DIR, "Inter-Regular.ttf")))
pdfmetrics.registerFont(TTFont("Inter-Medium", os.path.join(_FONTS_DIR, "Inter-Medium.ttf")))
pdfmetrics.registerFont(TTFont("Inter-SemiBold", os.path.join(_FONTS_DIR, "Inter-SemiBold.ttf")))
pdfmetrics.registerFont(TTFont("Inter-Italic", os.path.join(_FONTS_DIR, "Inter-Italic.ttf")))
pdfmetrics.registerFont(TTFont("DejaVuSansMono", os.path.join(_FONTS_DIR, "DejaVuSansMono.ttf")))
pdfmetrics.registerFontFamily(
    "Inter", normal="Inter", bold="Inter-SemiBold",
    italic="Inter-Italic", boldItalic="Inter-SemiBold",
)

styles = getSampleStyleSheet()

# Light-mode palette, matching the Figma design
# "Sentinel - Executive PDF Report View (Light Mode)" (node 27:2).
PAGE_BG = colors.HexColor("#ffffff")
PANEL = colors.HexColor("#f2f4f6")
BORDER = colors.HexColor("#e2e8f0")
TEXT = colors.HexColor("#0f172a")
TEXT_MUTED = colors.HexColor("#475569")
TEXT_FAINT = colors.HexColor("#94a3b8")
ACCENT = colors.HexColor("#006d34")
ACCENT_BG = colors.HexColor("#006d341a")
ACCENT_BORDER = colors.HexColor("#006d3440")
POSITIVE_BG = colors.HexColor("#ecfdf5")
POSITIVE_BORDER = colors.HexColor("#a7f3d0")
WARNING_BG = colors.HexColor("#fffbeb")
WARNING_BORDER = colors.HexColor("#fde68a")

# Each severity gets its own background/border/dot/text colors (hex,
# without "#"), matching the finding-row and risk-badge pills in the design.
RISK_STYLE = {
    "critical": {"bg": "fef2f2", "border": "fecaca", "dot": "dc2626", "text": "991b1b"},
    "high": {"bg": "fff7ed", "border": "fed7aa", "dot": "ea580c", "text": "9a3412"},
    "medium": {"bg": "fefce8", "border": "fef08a", "dot": "ca8a04", "text": "854d0e"},
    "low": {"bg": "ecfdf5", "border": "a7f3d0", "dot": "059669", "text": "065f46"},
    "info": {"bg": "eff6ff", "border": "bfdbfe", "dot": "2563eb", "text": "1e40af"},
    "unknown": {"bg": "f1f5f9", "border": "e2e8f0", "dot": "64748b", "text": "475569"},
}
_RISK_ALIASES = {
    "kritik": "critical", "yuksek": "high", "orta": "medium",
    "dusuk": "low", "bilinmiyor": "unknown",
}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
SEVERITY_LABEL = {
    "en": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
           "info": "Info", "unknown": "Unknown"},
    "tr": {"critical": "Kritik", "high": "Y\u00fcksek", "medium": "Orta", "low": "D\u00fc\u015f\u00fck",
           "info": "Bilgi", "unknown": "Bilinmiyor"},
}

PAGE_W, PAGE_H = A4
CONTENT_W = PAGE_W - 4 * cm

EYEBROW = ParagraphStyle("Eyebrow", parent=styles["Normal"], fontName="Inter-Medium", fontSize=8,
                          textColor=TEXT_MUTED, leading=10, tracking=0.4)
TITLE = ParagraphStyle("ReportTitle", parent=styles["Normal"], fontName="Inter-SemiBold", fontSize=19,
                        leading=24, textColor=TEXT)
H2 = ParagraphStyle("H2", parent=styles["Normal"], fontName="Inter-SemiBold", fontSize=12.5,
                     leading=16, textColor=TEXT, spaceBefore=4, spaceAfter=2)
H2_SUB = ParagraphStyle("H2Sub", parent=styles["Normal"], fontName="Inter", fontSize=8.8, leading=12,
                         textColor=TEXT_MUTED, spaceAfter=6)
H3 = ParagraphStyle("H3", parent=styles["Normal"], fontName="Inter-Medium", fontSize=9.3,
                     leading=12, textColor=TEXT)
BODY = ParagraphStyle("Body", parent=styles["Normal"], fontName="Inter", fontSize=9, leading=14, textColor=TEXT_MUTED)
BODY_LIGHT = ParagraphStyle("BodyLight", parent=BODY, textColor=TEXT)
MONO = ParagraphStyle("Mono", parent=styles["Normal"], fontName="DejaVuSansMono", fontSize=8.3, leading=12, textColor=TEXT)
META_LABEL = ParagraphStyle("MetaLabel", parent=styles["Normal"], fontName="Inter-Medium", fontSize=7.8,
                             leading=11, textColor=TEXT_MUTED)
META_VALUE = ParagraphStyle("MetaValue", parent=styles["Normal"], fontName="Inter", fontSize=8.3, leading=11, textColor=TEXT)
STAT_LABEL = ParagraphStyle("StatLabel", parent=styles["Normal"], fontName="Inter-Medium", fontSize=7.3,
                             leading=10, textColor=TEXT_MUTED)
STAT_VALUE = ParagraphStyle("StatValue", parent=styles["Normal"], fontName="Inter-SemiBold", fontSize=15,
                             leading=19, textColor=TEXT)
CHIP_NUM = ParagraphStyle("ChipNum", parent=styles["Normal"], fontName="Inter-Medium", fontSize=8.5,
                           leading=11, textColor=TEXT, alignment=1)
PILL_TEXT = ParagraphStyle("PillText", parent=styles["Normal"], fontName="Inter-Medium", fontSize=7.3,
                            leading=10, alignment=1)
FOOTER_STYLE = ParagraphStyle("Footer", parent=styles["Normal"], fontName="Inter-Medium", fontSize=7.3, textColor=TEXT_MUTED)
MUTED_ITALIC = ParagraphStyle("MutedItalic", parent=BODY, fontName="Inter-Italic", fontSize=8.3,
                               textColor=TEXT_FAINT)
APPENDIX_H2 = ParagraphStyle("AppendixH2", parent=H2, fontSize=11, textColor=TEXT_MUTED)

_ALL_STYLES = {
    "EYEBROW": EYEBROW, "TITLE": TITLE, "H2": H2, "H2_SUB": H2_SUB, "H3": H3,
    "BODY": BODY, "BODY_LIGHT": BODY_LIGHT, "MONO": MONO, "META_LABEL": META_LABEL,
    "META_VALUE": META_VALUE, "STAT_LABEL": STAT_LABEL, "STAT_VALUE": STAT_VALUE,
    "CHIP_NUM": CHIP_NUM, "PILL_TEXT": PILL_TEXT, "FOOTER_STYLE": FOOTER_STYLE,
    "MUTED_ITALIC": MUTED_ITALIC, "APPENDIX_H2": APPENDIX_H2,
}


def _styles(lang):
    # The style set no longer varies by language - Inter/DejaVu Sans Mono
    # cover both English and Turkish text, so lang is accepted for API
    # symmetry with _t() but doesn't change which fonts are used.
    return _ALL_STYLES


def _mono_font(lang):
    return "DejaVuSansMono"


def _base_font(lang):
    return "Inter"


# ---------------------------------------------------------------------------
# Static report chrome, in English and Turkish. The dynamic, AI-generated
# content (executive summary prose, finding descriptions, agent reasoning)
# is produced in English by the scan's own analysis pipeline and is
# translated separately, on demand, by _translate_dynamic_content_to_turkish
# below - this dict only covers the fixed labels/headings around it.
# ---------------------------------------------------------------------------
PDF_STRINGS = {
    "en": {
        "exec_security_report": "Executive Security Report",
        "target_label": "TARGET:",
        "mode_label": "MODE:",
        "date_label": "DATE:",
        "live_target": "Live Target",
        "lab_isolated": "Lab (isolated environment)",

        "executive_summary_title": "Executive Summary",
        "exec_summary_no_findings": (
            "An automated security assessment of {target} did not identify any "
            "vulnerability findings at this time - overall, the target's security "
            "posture appears healthy for the checks performed."
        ),
        "exec_summary_with_findings": (
            "An automated security assessment of {target} {tone}. In total, "
            "{total} finding(s) were identified, {serious} of which are rated "
            "critical or high severity. A full breakdown is provided below, "
            "followed by a prioritized action plan."
        ),
        "tone_serious": "identified high-risk exposures that could allow unauthorized access or data compromise",
        "tone_minor": "identified some lower-severity issues worth addressing",
        "stat_network_exposure": "NETWORK EXPOSURE",
        "stat_open_ports": "{n} Open Port{plural}",
        "stat_attack_surface": "ATTACK SURFACE",
        "stat_subdomains": "{n} Subdomain{plural}",
        "stat_identified_issues": "IDENTIFIED ISSUES",
        "stat_vulnerabilities": "{n} Vulnerabilit{suffix}",

        "prioritized_actions_title": "Prioritized Remediation Actions",

        "key_findings_title": "Key Findings Overview",
        "no_vuln_findings": "No vulnerability findings were identified during this assessment.",
        "untitled_finding": "Untitled finding",
        "unnamed_finding": "Unnamed finding",

        "changes_title": "Changes Since Last Assessment",
        "first_assessment": (
            "This is the first completed assessment of this target, so there is "
            "no previous result to compare against."
        ),
        "newly_opened_ports": "Newly opened ports:",
        "closed_ports_label": "Closed ports:",
        "ports_no_change": "Ports: No change.",
        "new_findings_prefix": "New findings ({n}):",
        "resolved_findings_prefix": "Resolved findings ({n}):",
        "vuln_no_change": "Vulnerability findings: No change since the last assessment.",
        "subdomains_change": "Subdomains: {new} newly seen, {gone} no longer seen, {unchanged} unchanged.",
        "subdomains_no_change": "Subdomains: No change ({unchanged} unchanged).",
        "no_changes_detected": (
            "No changes were detected since the last assessment of this target - "
            "ports, vulnerability findings and subdomains all remain the same."
        ),

        "agent_decision_title": "Agent Decision Process",
        "agent_decision_sub": "Summary of how the automated agent investigated the target and validated findings.",
        "agent_no_steps": (
            "The agent reviewed the initial scan results directly and did not need "
            "to run any additional investigative tool calls (such as CVE lookups "
            "or targeted re-scans) to reach its conclusions."
        ),
        "reason_prefix": "Reason: {reason}",
        "investigation_step": "Investigation Step",
        "tool_cve_lookup": "CVE Lookup (NVD)",
        "tool_targeted_nuclei": "Targeted Vulnerability Scan (Nuclei)",

        "appendix_title": "Technical Appendix",
        "appendix_sub": "Raw, unfiltered scan output, for your technical team's reference.",
        "network_port_scan": "Network Port Scan",
        "no_data": "No data.",
        "no_open_ports": "No open ports were found.",
        "th_port": "Port", "th_status": "Status", "th_service": "Service", "th_details": "Details",
        "subdomain_enum": "Subdomain Enumeration",
        "no_subdomains_found": "No subdomains were found.",
        "and_n_more": "... and {n} more.",
        "technology_detection": "Technology Detection",
        "no_tech_detected": "no technology detected",
        "full_vuln_output": "Full Vulnerability Scan Output",
        "no_findings_reported": "No findings were reported.",
        "th_finding": "Finding", "th_severity": "Severity", "th_location": "Location",
        "th_cve": "CVE", "th_cvss": "CVSS",

        "footer_generated_by": "Generated by {company}",
        "footer_page": "Page {page}",
        "footer_prepared_by": "Prepared by {name}  \u00b7  {page}",
    },
    "tr": {
        "exec_security_report": "Y\u00f6netici G\u00fcvenlik Raporu",
        "target_label": "HEDEF:",
        "mode_label": "MOD:",
        "date_label": "TAR\u0130H:",
        "live_target": "Canl\u0131 Hedef",
        "lab_isolated": "Lab (izole ortam)",

        "executive_summary_title": "Y\u00f6netici \u00d6zeti",
        "exec_summary_no_findings": (
            "{target} i\u00e7in yap\u0131lan otomatik g\u00fcvenlik de\u011ferlendirmesi \u015fu anda herhangi bir "
            "a\u00e7\u0131k bulgusu tespit etmedi - genel olarak hedefin g\u00fcvenlik duru\u015fu yap\u0131lan "
            "kontroller i\u00e7in sa\u011fl\u0131kl\u0131 g\u00f6r\u00fcn\u00fcyor."
        ),
        "exec_summary_with_findings": (
            "{target} i\u00e7in yap\u0131lan otomatik g\u00fcvenlik de\u011ferlendirmesi {tone}. Toplamda {total} "
            "bulgu tespit edildi, bunlardan {serious} tanesi kritik veya y\u00fcksek risk seviyesinde. "
            "A\u015fa\u011f\u0131da tam d\u00f6k\u00fcm ve ard\u0131ndan \u00f6nceliklendirilmi\u015f bir eylem plan\u0131 sunulmaktad\u0131r."
        ),
        "tone_serious": "yetkisiz eri\u015fime veya veri ihlaline yol a\u00e7abilecek y\u00fcksek riskli a\u00e7\u0131klar tespit etti",
        "tone_minor": "ele al\u0131nmas\u0131 gereken baz\u0131 d\u00fc\u015f\u00fck \u00f6nem seviyeli sorunlar tespit etti",
        "stat_network_exposure": "A\u011e MARUZ\u0130YET\u0130",
        "stat_open_ports": "{n} A\u00e7\u0131k Port",
        "stat_attack_surface": "SALDIRI Y\u00dcZEY\u0130",
        "stat_subdomains": "{n} Subdomain",
        "stat_identified_issues": "TESP\u0130T ED\u0130LEN SORUNLAR",
        "stat_vulnerabilities": "{n} A\u00e7\u0131k",

        "prioritized_actions_title": "\u00d6nceliklendirilmi\u015f D\u00fczeltme Eylemleri",

        "key_findings_title": "Temel Bulgular \u00d6zeti",
        "no_vuln_findings": "Bu de\u011ferlendirme s\u0131ras\u0131nda herhangi bir a\u00e7\u0131k bulgusu tespit edilmedi.",
        "untitled_finding": "Ba\u015fl\u0131ks\u0131z bulgu",
        "unnamed_finding": "\u0130simsiz bulgu",

        "changes_title": "Son De\u011ferlendirmeden Bu Yana De\u011fi\u015fiklikler",
        "first_assessment": (
            "Bu, bu hedefin ilk tamamlanm\u0131\u015f de\u011ferlendirmesi, bu y\u00fczden kar\u015f\u0131la\u015ft\u0131r\u0131lacak "
            "\u00f6nceki bir sonu\u00e7 yok."
        ),
        "newly_opened_ports": "Yeni a\u00e7\u0131lan portlar:",
        "closed_ports_label": "Kapanan portlar:",
        "ports_no_change": "Portlar: De\u011fi\u015fiklik yok.",
        "new_findings_prefix": "Yeni bulgular ({n}):",
        "resolved_findings_prefix": "Giderilen bulgular ({n}):",
        "vuln_no_change": "A\u00e7\u0131k bulgular\u0131: Son de\u011ferlendirmeden bu yana de\u011fi\u015fiklik yok.",
        "subdomains_change": "Subdomainler: {new} yeni g\u00f6r\u00fcld\u00fc, {gone} art\u0131k g\u00f6r\u00fclm\u00fcyor, {unchanged} de\u011fi\u015fmedi.",
        "subdomains_no_change": "Subdomainler: De\u011fi\u015fiklik yok ({unchanged} de\u011fi\u015fmedi).",
        "no_changes_detected": (
            "Bu hedefin son de\u011ferlendirmesinden bu yana herhangi bir de\u011fi\u015fiklik tespit edilmedi - "
            "portlar, a\u00e7\u0131k bulgular\u0131 ve subdomainlerin hepsi ayn\u0131 kal\u0131yor."
        ),

        "agent_decision_title": "Ajan Karar S\u00fcreci",
        "agent_decision_sub": "Otomatik ajan\u0131n hedefi nas\u0131l ara\u015ft\u0131rd\u0131\u011f\u0131n\u0131n ve bulgular\u0131 nas\u0131l do\u011frulad\u0131\u011f\u0131n\u0131n \u00f6zeti.",
        "agent_no_steps": (
            "Ajan, ba\u015flang\u0131\u00e7 tarama sonu\u00e7lar\u0131n\u0131 do\u011frudan inceledi ve sonu\u00e7lar\u0131na ula\u015fmak i\u00e7in "
            "ek ara\u015ft\u0131rma ara\u00e7 \u00e7a\u011fr\u0131lar\u0131 (CVE sorgular\u0131 veya hedefli yeniden taramalar gibi) "
            "\u00e7al\u0131\u015ft\u0131rmas\u0131na gerek kalmad\u0131."
        ),
        "reason_prefix": "Sebep: {reason}",
        "investigation_step": "Ara\u015ft\u0131rma Ad\u0131m\u0131",
        "tool_cve_lookup": "CVE Sorgusu (NVD)",
        "tool_targeted_nuclei": "Hedefli A\u00e7\u0131k Taramas\u0131 (Nuclei)",

        "appendix_title": "Teknik Ek",
        "appendix_sub": "Teknik ekibinizin referans\u0131 i\u00e7in ham, filtrelenmemi\u015f tarama \u00e7\u0131kt\u0131s\u0131.",
        "network_port_scan": "A\u011f Port Taramas\u0131",
        "no_data": "Veri yok.",
        "no_open_ports": "A\u00e7\u0131k port bulunamad\u0131.",
        "th_port": "Port", "th_status": "Durum", "th_service": "Servis", "th_details": "Detaylar",
        "subdomain_enum": "Subdomain Ke\u015ffi",
        "no_subdomains_found": "Subdomain bulunamad\u0131.",
        "and_n_more": "... ve {n} tane daha.",
        "technology_detection": "Teknoloji Tespiti",
        "no_tech_detected": "teknoloji tespit edilmedi",
        "full_vuln_output": "Tam A\u00e7\u0131k Taramas\u0131 \u00c7\u0131kt\u0131s\u0131",
        "no_findings_reported": "Bulgu raporlanmad\u0131.",
        "th_finding": "Bulgu", "th_severity": "Risk Seviyesi", "th_location": "Konum",
        "th_cve": "CVE", "th_cvss": "CVSS",

        "footer_generated_by": "{company} taraf\u0131ndan olu\u015fturuldu",
        "footer_page": "Sayfa {page}",
        "footer_prepared_by": "Haz\u0131rlayan: {name}  \u00b7  {page}",
    },
}


def _t(lang, key, **kwargs):
    dict_ = PDF_STRINGS.get(lang) or PDF_STRINGS["en"]
    raw = dict_.get(key, PDF_STRINGS["en"].get(key, key))
    return raw.format(**kwargs) if kwargs else raw


def _risk_key(level):
    key = (level or "unknown").lower()
    return _RISK_ALIASES.get(key, key if key in RISK_STYLE else "unknown")


def _risk_style(level):
    return RISK_STYLE[_risk_key(level)]


def _risk_hex(level):
    return _risk_style(level)["dot"]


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


def _mono_inline(text, color=TEXT, lang="en"):
    return f'<font face="{_mono_font(lang)}" size="8" color="#{color.hexval()[2:]}">{_hx(text)}</font>'


PILL_W = 2.75 * cm


def _severity_label(level, lang):
    labels = SEVERITY_LABEL.get(lang) or SEVERITY_LABEL["en"]
    return labels[_risk_key(level)]


def _severity_pill(level, lang="en", big=False):
    rs = _risk_style(level)
    label = _severity_label(level, lang)
    if big:
        label = f"{label} Risk"
    style = ParagraphStyle("pill", parent=_styles(lang)["PILL_TEXT"], textColor=colors.HexColor("#" + rs["text"]),
                            fontSize=8.2 if big else 7.3, leading=11 if big else 10, wordWrap=None)
    t = Table([[Paragraph(f"&#9679;&nbsp;{_hx(label)}", style)]], colWidths=[3.4 * cm if big else PILL_W])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#" + rs["bg"])),
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#" + rs["border"])),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6 if big else 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6 if big else 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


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


def _numbered_item(number, title, desc_lines, extra=None, lang="en"):
    S = _styles(lang)
    chip = Table([[Paragraph(str(number), S["CHIP_NUM"])]], colWidths=[0.68 * cm], rowHeights=[0.68 * cm])
    chip.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PAGE_BG),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    text_block = [Paragraph(f"<b>{_hx(title)}</b>", S["H3"])] if title else []
    line_style = S["BODY"] if title else S["BODY_LIGHT"]
    for line in desc_lines:
        text_block.append(Paragraph(line, line_style))
    if extra:
        text_block.append(Paragraph(extra, S["MUTED_ITALIC"]))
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


def _finding_row(title, desc, level, is_last=False, lang="en"):
    S = _styles(lang)
    left_content = [Paragraph(f"<b>{_hx(title)}</b>", ParagraphStyle("ft", parent=S["H3"], fontSize=8.8))]
    if desc:
        left_content.append(Paragraph(desc, ParagraphStyle("fd", parent=S["BODY"], fontSize=8.3, spaceBefore=2)))
    left_w = CONTENT_W - PILL_W
    row = Table([[left_content, _severity_pill(level, lang)]], colWidths=[left_w, PILL_W])
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, -1), PAGE_BG),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (1, 0), (1, 0), "RIGHT"),
        ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("LINEBELOW", (0, 0), (-1, -1), 0.6, BORDER if not is_last else colors.transparent),
    ]
    row.setStyle(TableStyle(style_cmds))
    return row


def _findings_list(items, lang="en"):
    rows = [_finding_row(t, d, lv, is_last=(i == len(items) - 1), lang=lang) for i, (t, d, lv) in enumerate(items)]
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


def _target_label(result, lang):
    if _get_mode(result) == "real":
        return (result.get("_meta") or {}).get("target") or "the target"
    return _t(lang, "lab_isolated")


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


def _document_header(record, result, overall_risk, branding, lang):
    S = _styles(lang)
    mode = _get_mode(result)
    eyebrow_text = (branding.get("company_name") or "SECURITY INTELLIGENCE").upper()
    left = [
        Paragraph(f'<font color="#{ACCENT.hexval()[2:]}">&#9632;</font>&nbsp;{_hx(eyebrow_text)}', S["EYEBROW"]),
        Spacer(1, 6),
        Paragraph(_t(lang, "exec_security_report"), S["TITLE"]),
        Spacer(1, 8),
    ]
    meta_bits = [f'<font color="#{TEXT_MUTED.hexval()[2:]}" size="7.8"><b>{_t(lang, "target_label")}</b></font> ' +
                 _mono_inline(record.target, lang=lang)]
    meta_bits.append(f'<font color="#{TEXT_MUTED.hexval()[2:]}" size="7.8"><b>{_t(lang, "mode_label")}</b></font> ' +
                      (_t(lang, "live_target") if mode == "real" else _t(lang, "lab_isolated")))
    meta_bits.append(f'<font color="#{TEXT_MUTED.hexval()[2:]}" size="7.8"><b>{_t(lang, "date_label")}</b></font> ' +
                      _hx(str(record.finished_at or record.created_at)))
    left.append(Paragraph("  &nbsp;&#8226;&nbsp;  ".join(meta_bits), S["META_VALUE"]))

    left_cell = Table([[e] for e in left], colWidths=[CONTENT_W - 3.6 * cm])
    left_cell.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    header_row = Table([[left_cell, _severity_pill(overall_risk, lang, big=True)]], colWidths=[CONTENT_W - 3.6 * cm, 3.6 * cm])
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


def _executive_summary(result, analysis, all_findings, nmap, sub, lang):
    S = _styles(lang)
    elements = [Paragraph(_t(lang, "executive_summary_title"), S["H2"]), Spacer(1, 6)]

    target = _target_label(result, lang)
    total = len(all_findings)
    serious = sum(1 for f in all_findings if (f.get("severity") or "").lower() in ("critical", "high"))

    if analysis and analysis.get("ozet"):
        elements.append(Paragraph(analysis["ozet"], S["BODY"]))
    elif total == 0:
        elements.append(Paragraph(
            _t(lang, "exec_summary_no_findings", target=_mono_inline(target, TEXT_MUTED, lang)), S["BODY"]))
    else:
        tone = _t(lang, "tone_serious") if serious else _t(lang, "tone_minor")
        elements.append(Paragraph(
            _t(lang, "exec_summary_with_findings", target=_mono_inline(target, TEXT_MUTED, lang),
               tone=tone, total=total, serious=serious), S["BODY"]))

    elements.append(Spacer(1, 16))

    port_count = sum(len(h.get("ports") or []) for h in (nmap or {}).get("hosts", [])) if nmap and not nmap.get("error") else 0
    sub_count = len((sub or {}).get("subdomains") or []) if sub and not sub.get("error") else 0
    vuln_suffix = "ies" if total != 1 else "y" if lang == "en" else ""

    stats = [
        (_t(lang, "stat_network_exposure"), _t(lang, "stat_open_ports", n=port_count, plural="s" if port_count != 1 and lang == "en" else "")),
        (_t(lang, "stat_attack_surface"), _t(lang, "stat_subdomains", n=sub_count, plural="s" if sub_count != 1 and lang == "en" else "")),
        (_t(lang, "stat_identified_issues"), _t(lang, "stat_vulnerabilities", n=total, suffix=vuln_suffix)),
    ]
    col_w = (CONTENT_W - 2 * 0.45 * cm) / 3
    cells = []
    for label, value in stats:
        block = Table([[Paragraph(label, S["STAT_LABEL"])], [Paragraph(value, S["STAT_VALUE"])]], colWidths=[col_w])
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


def _action_plan_section(analysis, lang):
    bulgular = (analysis or {}).get("bulgular") or []
    ordered = sorted(bulgular, key=lambda b: _severity_rank(b.get("risk_seviyesi")))
    actionable = [b for b in ordered if b.get("onerilen_aksiyon")]
    if not actionable:
        return []
    elements = [Paragraph(_t(lang, "prioritized_actions_title"), _styles(lang)["H2"]), Spacer(1, 10)]
    for i, b in enumerate(actionable, start=1):
        elements.append(_numbered_item(i, None, [_hx(b["onerilen_aksiyon"])], lang=lang))
    return elements


def _key_findings_section(result, analysis, all_findings, lang):
    S = _styles(lang)
    elements = [Paragraph(_t(lang, "key_findings_title"), S["H2"]), Spacer(1, 10)]
    bulgular = (analysis or {}).get("bulgular") or []

    if not bulgular and not all_findings:
        elements.append(_panel([Paragraph(_t(lang, "no_vuln_findings"), S["BODY"])],
                                bg=POSITIVE_BG, border=POSITIVE_BORDER))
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
                    tech.append(_mono_inline(raw["matched_at"], TEXT_MUTED, lang))
                if raw.get("cve_id"):
                    tech.append(f'<b>{_hx(raw["cve_id"])}</b>')
                if raw.get("cvss_score") is not None:
                    tech.append(f'CVSS {raw["cvss_score"]}')
                if tech:
                    desc = (desc + "<br/><font size=\"7.6\" color=\"#" + TEXT_FAINT.hexval()[2:] + "\">" +
                            " &nbsp;&#183;&nbsp; ".join(tech) + "</font>")
            items.append((b.get("baslik", _t(lang, "untitled_finding")), desc, b.get("risk_seviyesi")))

    leftover = [f for f in all_findings if id(f) not in used_ids]
    for f in sorted(leftover, key=lambda f: _severity_rank(f.get("severity"))):
        name = f.get("name") or f.get("template_id") or _t(lang, "unnamed_finding")
        desc = f.get("aciklama") or ""
        tech = []
        if f.get("matched_at"):
            tech.append(_mono_inline(f["matched_at"], TEXT_MUTED, lang))
        if f.get("cve_id"):
            tech.append(f'<b>{_hx(f["cve_id"])}</b>')
        if f.get("cvss_score") is not None:
            tech.append(f'CVSS {f["cvss_score"]}')
        if tech:
            desc = (desc + ("<br/>" if desc else "") + "<font size=\"7.6\" color=\"#" +
                     TEXT_FAINT.hexval()[2:] + "\">" + " &nbsp;&#183;&nbsp; ".join(tech) + "</font>")
        items.append((name, desc, f.get("severity")))

    elements.append(_findings_list(items, lang))
    return elements


def _diff_section(result, lang):
    S = _styles(lang)
    diff = result.get("fark_motoru")
    elements = [Paragraph(_t(lang, "changes_title"), S["H2"]), Spacer(1, 8)]

    if diff is None:
        elements.append(_panel([Paragraph(_t(lang, "first_assessment"), S["BODY"])]))
        return elements

    pieces = []
    nmap_diff = diff.get("nmap", {})
    new_ports = nmap_diff.get("yeni_acilan_portlar") or []
    closed_ports = nmap_diff.get("kapanan_portlar") or []
    if new_ports:
        pieces.append(Paragraph(f'<font color="#{_risk_hex("high")}"><b>{_t(lang, "newly_opened_ports")}</b></font> ' +
                                 ", ".join(map(str, new_ports)), S["BODY_LIGHT"]))
    if closed_ports:
        pieces.append(Paragraph(f'<b>{_t(lang, "closed_ports_label")}</b> ' + ", ".join(map(str, closed_ports)), S["BODY_LIGHT"]))
    if not new_ports and not closed_ports:
        pieces.append(Paragraph(_t(lang, "ports_no_change"), S["BODY"]))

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
                pieces.append(Paragraph(f'<font color="#{_risk_hex("high")}"><b>{_t(lang, "new_findings_prefix", n=len(new_f))}</b></font> {names}', S["BODY_LIGHT"]))
            if gone_f:
                names = ", ".join((b.get("name") or b.get("template_id")) for b in gone_f)
                pieces.append(Paragraph(f'<font color="#{_risk_hex("low")}"><b>{_t(lang, "resolved_findings_prefix", n=len(gone_f))}</b></font> {names}', S["BODY_LIGHT"]))
    if not any_nuclei_change:
        pieces.append(Paragraph(_t(lang, "vuln_no_change"), S["BODY"]))

    sub_diff = diff.get("subdomains", {})
    new_sub = len(sub_diff.get("yeni_subdomainler") or [])
    gone_sub = len(sub_diff.get("kaybolan_subdomainler") or [])
    if new_sub or gone_sub:
        pieces.append(Paragraph(_t(lang, "subdomains_change", new=new_sub, gone=gone_sub,
                                    unchanged=sub_diff.get("degismeyen_sayisi", 0)), S["BODY"]))
    else:
        pieces.append(Paragraph(_t(lang, "subdomains_no_change", unchanged=sub_diff.get("degismeyen_sayisi", 0)), S["BODY"]))

    overall_changed = bool(new_ports or closed_ports or any_nuclei_change or new_sub or gone_sub)
    if overall_changed:
        elements.append(_panel(pieces, bg=WARNING_BG, border=WARNING_BORDER))
    else:
        elements.append(_panel(
            [Paragraph(_t(lang, "no_changes_detected"), S["BODY"])],
            bg=POSITIVE_BG, border=POSITIVE_BORDER))
    return elements


def _decision_process_section(analysis, lang):
    S = _styles(lang)
    elements = [
        Paragraph(_t(lang, "agent_decision_title"), S["H2"]),
        Paragraph(_t(lang, "agent_decision_sub"), S["H2_SUB"]),
    ]
    steps = (analysis or {}).get("agent_karar_sureci") or []
    if not steps:
        elements.append(_panel([Paragraph(_t(lang, "agent_no_steps"), S["BODY"])]))
        return elements

    tool_titles = {
        "lookup_cve": _t(lang, "tool_cve_lookup"),
        "run_targeted_nuclei_scan": _t(lang, "tool_targeted_nuclei"),
    }

    for step in steps:
        tool = step.get("arac", "")
        title = tool_titles.get(tool, tool.replace("_", " ").title() or _t(lang, "investigation_step"))
        desc_lines = []
        if step.get("girdi_metni"):
            desc_lines.append(_hx(step["girdi_metni"]))
        if step.get("sonuc_metni"):
            desc_lines.append(_hx(step["sonuc_metni"]))
        extra = _t(lang, "reason_prefix", reason=step["neden"]) if step.get("neden") else None
        elements.append(_numbered_item(step.get("adim", "?"), title, desc_lines, extra, lang=lang))
    return elements


def _appendix(result, lang):
    S = _styles(lang)
    elements = [
        Paragraph(_t(lang, "appendix_title"), S["APPENDIX_H2"]),
        Paragraph(_t(lang, "appendix_sub"), S["MUTED_ITALIC"]),
        Spacer(1, 10),
    ]

    nmap = result.get("nmap")
    elements.append(Paragraph(_t(lang, "network_port_scan"), S["H3"]))
    if not nmap or nmap.get("error") or nmap.get("skipped"):
        elements.append(Paragraph((nmap or {}).get("message", _t(lang, "no_data")), S["BODY"]))
    else:
        rows = [[_t(lang, "th_port"), _t(lang, "th_status"), _t(lang, "th_service"), _t(lang, "th_details")]]
        for host in nmap.get("hosts", []):
            for port in host.get("ports", []):
                rows.append([port.get("port"), port.get("state"), port.get("service") or "-",
                             port.get("product") or "-"])
        if len(rows) == 1:
            elements.append(Paragraph(_t(lang, "no_open_ports"), S["BODY"]))
        else:
            data = [[Paragraph(str(c), S["META_VALUE"] if i else S["H3"]) for c in row] for i, row in enumerate(rows)]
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
    elements.append(Paragraph(_t(lang, "subdomain_enum"), S["H3"]))
    names = (sub or {}).get("subdomains") or []
    if not sub or sub.get("error"):
        elements.append(Paragraph((sub or {}).get("message", _t(lang, "no_data")), S["BODY"]))
    elif not names:
        elements.append(Paragraph(_t(lang, "no_subdomains_found"), S["BODY"]))
    else:
        shown = names[:30]
        elements.append(Paragraph(_mono_inline(", ".join(shown), TEXT_MUTED, lang), S["MONO"]))
        if len(names) > len(shown):
            elements.append(Paragraph(_t(lang, "and_n_more", n=len(names) - len(shown)), S["MUTED_ITALIC"]))
    elements.append(Spacer(1, 10))

    elements.append(Paragraph(_t(lang, "technology_detection"), S["H3"]))
    technologies = result.get("technologies") or {}
    if _get_mode(result) == "real":
        sources = [(_target_label(result, lang), technologies.get("target"))]
    else:
        sources = [("Juice Shop", technologies.get("juice_shop")), ("DVWA", technologies.get("dvwa"))]
    for label, data in sources:
        items = (data or {}).get("technologies") or []
        names = [t.get("name") if isinstance(t, dict) else str(t) for t in items]
        names = [n for n in names if n]
        elements.append(Paragraph(f'<b>{_hx(label)}:</b> ' + (", ".join(names) if names else _t(lang, "no_tech_detected")), S["BODY"]))
    elements.append(Spacer(1, 10))

    elements.append(Paragraph(_t(lang, "full_vuln_output"), S["H3"]))
    rows = [[_t(lang, "th_finding"), _t(lang, "th_severity"), _t(lang, "th_location"), _t(lang, "th_cve"), _t(lang, "th_cvss")]]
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
        elements.append(Paragraph(_t(lang, "no_findings_reported"), S["BODY"]))
    else:
        data = [[Paragraph(str(c), S["META_VALUE"] if i else S["H3"]) for c in row] for i, row in enumerate(rows)]
        t = Table(data, colWidths=[4.6 * cm, 2 * cm, 4.4 * cm, 2 * cm, 1.8 * cm], repeatRows=1)
        t.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("BACKGROUND", (0, 0), (-1, 0), PANEL),
            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(t)
    return elements


def _on_page(canvas_obj, doc, branding, lang):
    canvas_obj.saveState()
    canvas_obj.setFillColor(PAGE_BG)
    canvas_obj.rect(0, 0, PAGE_W, PAGE_H, stroke=0, fill=1)

    canvas_obj.setStrokeColor(BORDER)
    canvas_obj.line(2 * cm, 1.5 * cm, PAGE_W - 2 * cm, 1.5 * cm)
    canvas_obj.setFont(_base_font(lang), 7.2)
    canvas_obj.setFillColor(TEXT_MUTED)
    canvas_obj.drawString(2 * cm, 1.1 * cm, _t(lang, "footer_generated_by", company=branding.get("company_name") or "Sentinel"))
    page_text = _t(lang, "footer_page", page=doc.page)
    right = page_text
    if branding.get("prepared_by"):
        right = _t(lang, "footer_prepared_by", name=branding["prepared_by"], page=page_text)
    canvas_obj.drawRightString(PAGE_W - 2 * cm, 1.1 * cm, right)
    canvas_obj.restoreState()


# ---------------------------------------------------------------------------
# On-demand translation of the AI-generated analysis content. The scan's
# own stored analysis/finding explanations are produced in English (see the
# "Translate ... AI analysis prompts/output to English" change), so a
# Turkish-language report translates that already-generated prose here,
# once per PDF download, rather than re-running the whole analysis agent a
# second time in a different language.
# ---------------------------------------------------------------------------
_translate_client = None


def _get_translate_client():
    global _translate_client
    if _translate_client is None:
        _translate_client = Anthropic()
    return _translate_client


def _translate_analysis_to_turkish(analysis, all_findings):
    if not analysis and not all_findings:
        return analysis

    payload = {
        "ozet": (analysis or {}).get("ozet"),
        "bulgular": [
            {
                "baslik": b.get("baslik"),
                "aciklama": b.get("aciklama"),
                "neden_onemli": b.get("neden_onemli"),
                "onerilen_aksiyon": b.get("onerilen_aksiyon"),
            }
            for b in (analysis or {}).get("bulgular") or []
        ],
        "agent_karar_sureci": [
            {
                "girdi_metni": s.get("girdi_metni"),
                "sonuc_metni": s.get("sonuc_metni"),
                "neden": s.get("neden"),
            }
            for s in (analysis or {}).get("agent_karar_sureci") or []
        ],
        "finding_aciklamalari": [f.get("aciklama") for f in all_findings],
    }

    try:
        client = _get_translate_client()
        resp = client.messages.create(
            model="claude-haiku-5-5",
            max_tokens=4096,
            system=(
                "You translate cybersecurity report text from English to Turkish. "
                "You will be given a JSON object. Translate every non-null string "
                "value to natural, professional Turkish, matching the tone of a "
                "security report. Keep null values as null and keep list lengths "
                "unchanged. Do not translate CVE IDs, URLs, template IDs, or "
                "product/tool names (Nmap, Nuclei, DVWA, Juice Shop, etc.). "
                "Preserve the exact JSON structure and all keys. Reply with ONLY "
                "the translated JSON object - no commentary, no markdown fences."
            ),
            messages=[{"role": "user", "content": _json.dumps(payload, ensure_ascii=False)}],
        )
        text = "".join(
            block.text for block in resp.content if getattr(block, "type", None) == "text"
        ).strip()
        if text.startswith("```"):
            text = text.strip("`")
            if text.startswith("json"):
                text = text[4:]
        translated = _json.loads(text)
    except Exception:
        # Translation is a best-effort enhancement on top of the English
        # report - if the API call or JSON parsing fails for any reason,
        # fall back to the original English content rather than breaking
        # the report generation.
        return analysis

    new_analysis = dict(analysis or {})
    if translated.get("ozet") is not None:
        new_analysis["ozet"] = translated["ozet"]

    orig_bulgular = (analysis or {}).get("bulgular") or []
    tr_bulgular = translated.get("bulgular") or []
    new_bulgular = []
    for i, b in enumerate(orig_bulgular):
        nb = dict(b)
        if i < len(tr_bulgular) and tr_bulgular[i]:
            tb = tr_bulgular[i]
            for key in ("baslik", "aciklama", "neden_onemli", "onerilen_aksiyon"):
                if tb.get(key) is not None:
                    nb[key] = tb[key]
        new_bulgular.append(nb)
    new_analysis["bulgular"] = new_bulgular

    orig_steps = (analysis or {}).get("agent_karar_sureci") or []
    tr_steps = translated.get("agent_karar_sureci") or []
    new_steps = []
    for i, s in enumerate(orig_steps):
        ns = dict(s)
        if i < len(tr_steps) and tr_steps[i]:
            ts = tr_steps[i]
            for key in ("girdi_metni", "sonuc_metni", "neden"):
                if ts.get(key) is not None:
                    ns[key] = ts[key]
        new_steps.append(ns)
    new_analysis["agent_karar_sureci"] = new_steps

    # Mutate the finding dicts (which are references into the caller's
    # result/findings structure) in place, so every place that reads from
    # them - key findings list and the technical appendix table alike -
    # picks up the translated explanation automatically.
    tr_explanations = translated.get("finding_aciklamalari") or []
    for i, f in enumerate(all_findings):
        if i < len(tr_explanations) and tr_explanations[i]:
            f["aciklama"] = tr_explanations[i]

    return new_analysis


def generate_scan_report_pdf(record, branding: dict | None = None, lang: str = "en") -> bytes:
    branding = branding or {}
    lang = lang if lang in PDF_STRINGS else "en"
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        topMargin=2.2 * cm, bottomMargin=2.2 * cm, leftMargin=2 * cm, rightMargin=2 * cm,
    )

    result = record.result or {}
    analysis = record.analysis or {}

    if lang == "tr":
        # Work on a deep copy so the original English content stored in
        # the database (and used when lang="en") is never mutated.
        result = copy.deepcopy(result)
        analysis = copy.deepcopy(analysis)
        all_findings = _nuclei_all_findings(result)
        analysis = _translate_analysis_to_turkish(analysis, all_findings)
    else:
        all_findings = _nuclei_all_findings(result)

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    for f in all_findings:
        sev = (f.get("severity") or "unknown").lower()
        counts[sev if sev in counts else "unknown"] += 1
    overall_risk = _overall_risk_level(analysis, counts)

    story = []
    story += _document_header(record, result, overall_risk, branding, lang)
    story += _executive_summary(result, analysis, all_findings, result.get("nmap"), result.get("subdomains"), lang)
    story.append(_divider_space())
    action_plan = _action_plan_section(analysis, lang)
    if action_plan:
        story += action_plan
        story.append(_divider_space())
    story += _key_findings_section(result, analysis, all_findings, lang)
    story.append(_divider_space())
    story += _diff_section(result, lang)
    story.append(_divider_space())
    story += _decision_process_section(analysis, lang)
    story.append(_divider_space())
    story += _appendix(result, lang)

    def _page_cb(c, d):
        _on_page(c, d, branding, lang)

    doc.build(story, onFirstPage=_page_cb, onLaterPages=_page_cb)
    return buf.getvalue()
