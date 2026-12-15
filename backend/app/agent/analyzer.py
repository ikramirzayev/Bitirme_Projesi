import json
import os
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field
from anthropic import Anthropic

from app.agent.tools import TOOLS, execute_tool

load_dotenv()

client = Anthropic()


class Bulgu(BaseModel):
    model_config = ConfigDict(extra="forbid")

    baslik: str = Field(description="Short title of the vulnerability/finding, in English")
    risk_seviyesi: str = Field(description="low, medium, high, or critical")
    aciklama: str = Field(description="Technical explanation of what the finding is, in English")
    neden_onemli: str = Field(description="WHY this finding is risky - a concrete explanation starting with 'because...', in English")
    onerilen_aksiyon: str = Field(description="A concrete, actionable step to verify/fix this finding, in English")


class AnalizSonucu(BaseModel):
    model_config = ConfigDict(extra="forbid")

    genel_risk_seviyesi: str = Field(description="low, medium, high, or critical - summary of the whole scan")
    ozet: str = Field(description="A 2-3 sentence overall summary, in English, written as if explaining to a non-technical manager")
    bulgular: list[Bulgu] = Field(description="List of findings ordered by importance (most critical first), at most 6 findings")


AGENT_SYSTEM_PROMPT = """You are an experienced penetration testing expert and
an AI agent capable of making your own decisions. You will be given raw scan
results (Nmap, Nuclei, Wappalyzer, Sublist3r output). Your job is to review
this data, use the tools available to you to gather ADDITIONAL INFORMATION
wherever you find it incomplete or unclear, and ultimately prepare enough
material for concrete, well-justified findings.

YOUR DECISION PROCESS:
1. RECON: First, carefully review the scan data you have.
2. EVALUATION: For every possible finding, ask yourself - "do I need
   additional information to confirm or deepen this?"
   - If you see a CVE ID in the data but don't know its official
     description/CVSS score -> use the lookup_cve tool.
   - If a port/service is unclear and you suspect a specific vulnerability
     class (e.g. sqli, xss, exposed-panels) -> trigger an additional, focused
     scan with run_targeted_nuclei_scan.
3. RECOMMENDATION: Once you have enough information, stop using tools; the
   next message will ask you for the final report.

RULES:
- Don't call tools unnecessarily - only when there is genuine ambiguity.
- Make at most a few tool calls (time/cost is limited).
- Rely only on the data you have (initial scan + tool results); never make
  things up.

Write all of your findings and output text in English.
"""

FINAL_SYSTEM_PROMPT = """Based on all the information you've just gathered
(the initial scan result + any additional data from tool calls), produce
concrete, actionable findings of the kind that would appear in a human
pentester's report.

RULES:
- For every finding, the 'neden_onemli' field MUST include a concrete
  justification.
- If a tool call got you an official CVE/CVSS record, cite it explicitly.
- Rely only on the data you have; never assume or invent something that
  isn't in the data.
- If the scan produced no meaningful findings, say so honestly.
- Use technical but understandable language.
- Give at most 6 findings, choosing the most important ones - keep it
  concise.
- Write every text field (baslik, aciklama, neden_onemli, onerilen_aksiyon,
  ozet) in English. The risk_seviyesi / genel_risk_seviyesi fields must be
  one of: low, medium, high, critical.
"""

MAX_AGENT_ITERATIONS = 4


def _girdi_metni(arac: str, girdi: dict) -> str:
    """Arac girdisini arayuzde tek satirda gosterilecek, insan-okunabilir bir
    cumleye cevirir."""
    if arac == "lookup_cve":
        return f"Queried NVD for {girdi.get('cve_id', '?')}"
    if arac == "run_targeted_nuclei_scan":
        return (
            f"Additional scan on {girdi.get('target', '?')} "
            f"with tags '{girdi.get('tags', '?')}'"
        )
    return str(girdi)


def _sonuc_metni(arac: str, sonuc: dict) -> str:
    """Arac sonucunu arayuzde tek satirda gosterilecek, insan-okunabilir bir
    cumleye cevirir."""
    if isinstance(sonuc, dict) and sonuc.get("error"):
        return f"Error: {sonuc['error']}"
    if arac == "lookup_cve":
        if isinstance(sonuc, dict) and sonuc.get("not_found"):
            return "No record found in NVD"
        cvss = sonuc.get("cvss_score") if isinstance(sonuc, dict) else None
        return f"CVSS score: {cvss}" if cvss is not None else "NVD record retrieved"
    if arac == "run_targeted_nuclei_scan":
        count = sonuc.get("count") if isinstance(sonuc, dict) else None
        return f"{count} findings detected" if count is not None else "Scan completed"
    return "Completed"


def run_agent_loop(scan_data: dict) -> tuple[list, list]:
    """Claude'a arac kullanma hakki tanir; Claude arac istedigi surece calisip
    sonucu geri besler, arac istemeyi biraktiginda konusma gecmisini VE
    arayuzde gosterilecek arac-cagrisi adimlarini (steps) doner."""
    messages = [{
        "role": "user",
        "content": f"Review the following scan results:\n\n{scan_data}",
    }]

    steps = []

    for i in range(MAX_AGENT_ITERATIONS):
        response = client.messages.create(
            model="claude-haiku-5-5",
            max_tokens=4096,
            system=AGENT_SYSTEM_PROMPT,
            messages=messages,
            tools=TOOLS,
        )

        assistant_content = [
            block for block in response.content if block.type != "thinking"
        ]
        messages.append({"role": "assistant", "content": assistant_content})

        if response.stop_reason != "tool_use":
            break  # Claude artik arac istemiyor, hazir

        tool_results = []
        for block in response.content:
            if block.type == "tool_use":
                print(f"[agent] arac cagrisi (adim {i + 1}): {block.name}({block.input})")
                result = execute_tool(block.name, block.input)
                steps.append({
                    "adim": len(steps) + 1,
                    "arac": block.name,
                    "girdi_metni": _girdi_metni(block.name, block.input),
                    "neden": block.input.get("neden", ""),
                    "sonuc_metni": _sonuc_metni(block.name, result),
                })
                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": json.dumps(result, ensure_ascii=False),
                })

        messages.append({"role": "user", "content": tool_results})

    return messages, steps


def analyze_scan_results(scan_data: dict) -> dict:
    schema = AnalizSonucu.model_json_schema()

    conversation, agent_steps = run_agent_loop(scan_data)

    conversation.append({
        "role": "user",
        "content": (
            "Now, based on all the information you've gathered, produce the "
            "FINAL report as structured JSON."
        ),
    })

    response = client.messages.create(
        model="claude-haiku-5-5",
        max_tokens=8192,
        system=FINAL_SYSTEM_PROMPT,
        messages=conversation,
        output_config={"format": {"type": "json_schema", "schema": schema}},
    )

    print(f"[analyzer] stop_reason = {response.stop_reason}")

    if response.stop_reason == "max_tokens":
        raise RuntimeError("Claude's response hit the max_tokens limit and was cut off.")
    if response.stop_reason == "refusal":
        raise RuntimeError("Claude stopped the response with 'refusal' - this may indicate a schema mismatch.")

    text = next(b.text for b in response.content if b.type == "text")
    data = json.loads(text)
    sonuc = AnalizSonucu.model_validate(data).model_dump()
    sonuc["agent_karar_sureci"] = agent_steps
    return sonuc