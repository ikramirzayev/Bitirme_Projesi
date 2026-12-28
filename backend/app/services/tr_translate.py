"""Shared on-demand English -> Turkish translation for AI-generated scan
content.

The scan pipeline (app.agent.analyzer, app.finding_explanations) always
produces its prose in English and that's what is stored in the database -
this module translates a *copy* of that content to Turkish, on request,
for whichever surface needs it in Turkish right now (the PDF report in
app.reports.pdf_report, and the live app's scan-status/analyze/scan-detail
endpoints in app.routers.scan / app.routers.analyze). English stays the
single source of truth; nothing here is ever written back to the database.
"""

import json as _json

from dotenv import load_dotenv
from anthropic import Anthropic

load_dotenv()

_translate_client = None


def _get_translate_client():
    global _translate_client
    if _translate_client is None:
        _translate_client = Anthropic()
    return _translate_client


def get_mode(result):
    return (result.get("_meta") or {}).get("mode", "lab")


def nuclei_sections(result):
    """(label, nuclei_section) pairs for every nuclei run in this scan.

    In real mode this is the apex target plus every chained subdomain
    (result.nuclei.subdomains is a dict keyed by hostname) - earlier this
    helper only looked at the apex, which silently dropped every chained
    subdomain's findings from counts/translation/appendix tables.
    """
    nuclei = (result or {}).get("nuclei") or {}
    if get_mode(result) == "real":
        label = (result.get("_meta") or {}).get("target") or "Target"
        sections = [(label, nuclei.get("target"))]
        sections += list((nuclei.get("subdomains") or {}).items())
        return sections
    return [("Juice Shop", nuclei.get("nuclei_juice")), ("DVWA", nuclei.get("nuclei_dvwa"))]


def nuclei_all_findings(result):
    out = []
    for _, section in nuclei_sections(result):
        if section and not section.get("error") and not section.get("skipped"):
            out.extend(section.get("findings") or [])
    return out


# Finding explanations are template-based (every host matching the same
# nuclei/kesh1fg template gets the same English "aciklama" text), so
# caching by the original English text - process-wide, not per scan - lets
# a live scan's frequent status polling reuse a translation instead of
# re-calling the API on every poll tick.
_aciklama_cache: dict[str, str] = {}


def _translate_texts_batch(texts):
    """Translate a list of distinct strings to Turkish in one API call.
    Returns {original: translated} for whichever ones succeeded; on any
    failure returns {} so the caller just keeps serving the English text.
    """
    if not texts:
        return {}
    try:
        client = _get_translate_client()
        resp = client.messages.create(
            model="claude-haiku-5-5",
            max_tokens=4096,
            system=(
                "You translate short cybersecurity finding descriptions from "
                "English to Turkish. You will be given a JSON array of strings. "
                "Translate each one to natural, professional Turkish, matching "
                "the tone of a security report. Do not translate CVE IDs, URLs, "
                "template IDs, or product/tool names. Reply with ONLY a JSON "
                "array of the translated strings, in the same order, same "
                "length - no commentary, no markdown fences."
            ),
            messages=[{"role": "user", "content": _json.dumps(texts, ensure_ascii=False)}],
        )
        text = "".join(
            block.text for block in resp.content if getattr(block, "type", None) == "text"
        ).strip()
        if text.startswith("```"):
            text = text.strip("`")
            if text.startswith("json"):
                text = text[4:]
        translated = _json.loads(text)
        if not isinstance(translated, list) or len(translated) != len(texts):
            return {}
        return {orig: tr for orig, tr in zip(texts, translated) if tr}
    except Exception:
        return {}


def translate_findings_cached(all_findings):
    """Translate finding `aciklama` texts to Turkish in place, using the
    process-wide cache above. Safe (and cheap) to call on every poll of a
    running scan's status - only text never seen before triggers an API
    call, and that call covers every new, distinct text in one request.
    """
    missing = []
    for f in all_findings:
        text = f.get("aciklama")
        if text and text not in _aciklama_cache:
            missing.append(text)
    if missing:
        unique_missing = list(dict.fromkeys(missing))
        _aciklama_cache.update(_translate_texts_batch(unique_missing))
    for f in all_findings:
        text = f.get("aciklama")
        if text and text in _aciklama_cache:
            f["aciklama"] = _aciklama_cache[text]


def translate_analysis_to_turkish(analysis, all_findings):
    """Return a Turkish copy of `analysis`, and mutate `all_findings`'
    `aciklama` fields in place to Turkish too.

    `all_findings` must be a list of the *actual* finding dicts referenced
    from the result structure the caller intends to serve (e.g. straight
    from nuclei_all_findings(result) on a deep-copied result) - mutating
    them in place is what makes the translated explanation show up
    automatically everywhere that structure gets read from afterwards.

    On any failure (no API key, network error, bad JSON from the model)
    this falls back to returning the original English `analysis` unchanged
    and leaves `all_findings` untouched, so a translation hiccup never
    breaks the caller - it just serves English instead of Turkish.
    """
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

    tr_explanations = translated.get("finding_aciklamalari") or []
    for i, f in enumerate(all_findings):
        if i < len(tr_explanations) and tr_explanations[i]:
            f["aciklama"] = tr_explanations[i]

    return new_analysis
