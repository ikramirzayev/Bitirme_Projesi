import { useState, useRef, useEffect } from "react";
import "./App.css";
import iconShield from "./assets/figma/icon-shield.svg";
import iconSearch from "./assets/figma/icon-search.svg";
import iconPlay from "./assets/figma/icon-play.svg";
import iconTarget from "./assets/figma/icon-target.svg";
import iconCheck from "./assets/figma/icon-check.svg";
import iconClock from "./assets/figma/icon-clock.svg";
import iconTag from "./assets/figma/icon-tag.svg";

const API_BASE = "http://localhost:8000";

const BAGLANTI_HATASI_MESAJI =
  "Could not reach the backend. Make sure the server (uvicorn) is running and try again.";

function kullaniciyaGosterilecekHata(err) {
  if (err instanceof TypeError) {
    return BAGLANTI_HATASI_MESAJI;
  }
  return err.message || BAGLANTI_HATASI_MESAJI;
}

const LAB_MODULE_LABELS = {
  nmap: "Nmap Port Scan",
  subdomains: "Subdomain Scan (Sublist3r)",
  tech_juice: "Technology Detection - Juice Shop",
  tech_dvwa: "Technology Detection - DVWA",
  nuclei_juice: "Vulnerability Scan - Juice Shop (Nuclei)",
  nuclei_dvwa: "Vulnerability Scan - DVWA (Nuclei)",
  kesh1fg_juice: "Path Discovery - Juice Shop (kesh1fg)",
  kesh1fg_dvwa: "Path Discovery - DVWA (kesh1fg)",
};

const REAL_MODULE_LABELS = {
  nmap: "Nmap Port Scan",
  subdomains: "Subdomain Scan (Sublist3r)",
  tech_target: "Technology Detection",
  nuclei_target: "Vulnerability Scan (Nuclei)",
  kesh1fg_target: "Path Discovery (kesh1fg)",
};

const MODULE_LABELS_BY_MODE = {
  lab: LAB_MODULE_LABELS,
  real: REAL_MODULE_LABELS,
};

const MODULE_LABELS = LAB_MODULE_LABELS;

function riskEtiketiEn(seviye) {
  const s = (seviye || "").toLowerCase();
  if (s === "kritik") return "CRITICAL";
  if (s === "yuksek") return "HIGH";
  if (s === "orta") return "MEDIUM";
  if (s === "dusuk") return "LOW";
  return (seviye || "UNKNOWN").toUpperCase();
}

function riskRengi(seviye) {
  const s = (seviye || "").toLowerCase();
  if (s === "kritik" || s === "critical") return "risk-kritik";
  if (s === "yuksek" || s === "high") return "risk-yuksek";
  if (s === "orta" || s === "medium") return "risk-orta";
  if (s === "dusuk" || s === "low") return "risk-dusuk";
  return "risk-bilinmiyor";
}

function severityRengi(sev) {
  const s = (sev || "").toLowerCase();
  if (s === "critical") return "risk-kritik";
  if (s === "high") return "risk-yuksek";
  if (s === "medium") return "risk-orta";
  if (s === "low") return "risk-dusuk";
  if (s === "info") return "risk-info";
  return "risk-bilinmiyor";
}

function durumTr(durum) {
  const s = (durum || "").toLowerCase();
  if (s === "open") return "Open";
  if (s === "closed") return "Closed";
  if (s === "filtered") return "Filtered";
  return durum;
}

function cardAccent(seviye) {
  const s = (seviye || "").toLowerCase();
  if (s === "kritik" || s === "critical") return "card-kritik";
  if (s === "yuksek" || s === "high") return "card-yuksek";
  if (s === "orta" || s === "medium") return "card-orta";
  if (s === "dusuk" || s === "low") return "card-dusuk";
  if (s === "info") return "card-info";
  return "card-bilinmiyor";
}

function statusPillClass(status) {
  const s = (status || "").toLowerCase();
  if (s === "finished") return "risk-dusuk";
  if (s === "running") return "risk-orta";
  if (s === "error") return "risk-kritik";
  return "risk-bilinmiyor";
}

function formatDateTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

const SEV_RANK = {
  kritik: 0, critical: 0,
  yuksek: 1, high: 1,
  orta: 2, medium: 2,
  dusuk: 3, low: 3,
  info: 4,
  bilinmiyor: 5, unknown: 5,
};
function sevRank(sev) {
  const r = SEV_RANK[(sev || "").toLowerCase()];
  return r === undefined ? 5 : r;
}

function countNucleiFindings(result) {
  if (!result) return 0;
  const mode = result._meta?.mode || "lab";
  const nuclei = result.nuclei || {};
  const sections =
    mode === "real"
      ? [nuclei.target, ...Object.values(nuclei.subdomains || {})]
      : [nuclei.nuclei_juice, nuclei.nuclei_dvwa];
  return sections.reduce(
    (sum, s) => sum + (s && !s.error && !s.skipped ? (s.findings?.length || 0) : 0),
    0
  );
}

function NucleiFindings({ title, data }) {
  if (!data) return null;
  if (data.error) {
    return (
      <div className="sub-section">
        <h3>{title}</h3>
        <p className="status error">{data.message}</p>
      </div>
    );
  }
  if (data.skipped || !Array.isArray(data.findings)) {
    return (
      <div className="sub-section">
        <h3>{title}</h3>
        <p className="muted">
          {data.message || "Nuclei was skipped for this scan - no findings to show."}
        </p>
      </div>
    );
  }
  const sorted = [...data.findings].sort(
    (a, b) => sevRank(a.severity) - sevRank(b.severity)
  );
  return (
    <div className="sub-section">
      <h3>{title}</h3>
      {data.count === 0 ? (
        <p className="muted">No findings.</p>
      ) : (
        <div className="finding-list">
          {sorted.map((f, i) => (
            <div key={i} className="finding-card-flat">
              <div className="finding-header">
                <span className="finding-title">{f.name || f.template_id}</span>
                <span className={`risk-pill ${severityRengi(f.severity)}`}>
                  {(f.severity || "unknown").toUpperCase()}
                </span>
              </div>
              {f.aciklama && <p className="finding-text">{f.aciklama}</p>}
              {f.matched_at && (
                <p className="finding-text" style={{ fontSize: "0.78rem", color: "var(--sn-text-faint)" }}>
                  {f.matched_at}
                </p>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function FarkMotoruPanel({ data }) {
  if (data === undefined) return null;

  if (data === null) {
    return (
      <div className="results result-section">
        <h2>Diff Engine (Change Analysis)</h2>
        <p className="muted">
          No previously completed scan was found for this target - no comparison could be made.
          The next scan will be compared against this one.
        </p>
      </div>
    );
  }

  const nucleiBolumleri =
    data.mode === "real"
      ? [{ baslik: "Target", fark: data.nuclei?.target }]
      : [
          { baslik: "Juice Shop", fark: data.nuclei?.juice_shop },
          { baslik: "DVWA", fark: data.nuclei?.dvwa },
        ];

  const keshBolumleri =
    data.mode === "real"
      ? [{ baslik: "Target", fark: data.kesh1fg?.target }]
      : [
          { baslik: "Juice Shop", fark: data.kesh1fg?.juice_shop },
          { baslik: "DVWA", fark: data.kesh1fg?.dvwa },
        ];

  return (
    <div className="results result-section">
      <h2>Diff Engine (Change Analysis)</h2>
      <p className="muted">This scan is being compared against the previous scan of the same target.</p>

      <div className="sub-section">
        <h3>Nmap Ports</h3>
        {data.nmap.yeni_acilan_portlar.length === 0 && data.nmap.kapanan_portlar.length === 0 ? (
          <p className="muted">No change in port status.</p>
        ) : (
          <>
            {data.nmap.yeni_acilan_portlar.length > 0 && (
              <p className="fark-yeni">
                Newly opened ports: {data.nmap.yeni_acilan_portlar.join(", ")}
              </p>
            )}
            {data.nmap.kapanan_portlar.length > 0 && (
              <p className="fark-giderilen">
                Closed ports: {data.nmap.kapanan_portlar.join(", ")}
              </p>
            )}
          </>
        )}
      </div>

      {nucleiBolumleri.map(({ baslik, fark }) => (
        <div className="sub-section" key={baslik}>
          <h3>Nuclei - {baslik}</h3>
          {!fark || (fark.yeni_bulgular.length === 0 && fark.giderilen_bulgular.length === 0) ? (
            <p className="muted">
              No change in findings ({fark?.degismeyen_sayisi ?? 0} findings unchanged).
            </p>
          ) : (
            <>
              {fark.yeni_bulgular.length > 0 && (
                <div className="fark-liste">
                  <p className="fark-liste-baslik fark-yeni">
                    New findings ({fark.yeni_bulgular.length})
                  </p>
                  {fark.yeni_bulgular.map((b, i) => (
                    <p key={i} className="fark-liste-item">{b.name || b.template_id}</p>
                  ))}
                </div>
              )}
              {fark.giderilen_bulgular.length > 0 && (
                <div className="fark-liste">
                  <p className="fark-liste-baslik fark-giderilen">
                    Findings no longer present ({fark.giderilen_bulgular.length})
                  </p>
                  {fark.giderilen_bulgular.map((b, i) => (
                    <p key={i} className="fark-liste-item">{b.name || b.template_id}</p>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      ))}

      {keshBolumleri.map(({ baslik, fark }) => (
        <div className="sub-section" key={`kesh-${baslik}`}>
          <h3>Path Discovery (kesh1fg) - {baslik}</h3>
          {!fark || (fark.yeni_bulgular.length === 0 && fark.giderilen_bulgular.length === 0) ? (
            <p className="muted">
              No change in discovered paths ({fark?.degismeyen_sayisi ?? 0} unchanged).
            </p>
          ) : (
            <>
              {fark.yeni_bulgular.length > 0 && (
                <div className="fark-liste">
                  <p className="fark-liste-baslik fark-yeni">
                    New paths ({fark.yeni_bulgular.length})
                  </p>
                  {fark.yeni_bulgular.map((b, i) => (
                    <p key={i} className="fark-liste-item">
                      {b.path} ({b.status_code})
                    </p>
                  ))}
                </div>
              )}
              {fark.giderilen_bulgular.length > 0 && (
                <div className="fark-liste">
                  <p className="fark-liste-baslik fark-giderilen">
                    Paths no longer present ({fark.giderilen_bulgular.length})
                  </p>
                  {fark.giderilen_bulgular.map((b, i) => (
                    <p key={i} className="fark-liste-item">
                      {b.path} ({b.status_code})
                    </p>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      ))}

      <div className="sub-section">
        <h3>Subdomains</h3>
        <p className="muted">
          Newly seen: {data.subdomains.yeni_subdomainler.length} ·{" "}
          No longer seen: {data.subdomains.kaybolan_subdomainler.length} ·{" "}
          Unchanged: {data.subdomains.degismeyen_sayisi}
        </p>
      </div>
    </div>
  );
}

const TOOL_TITLES = {
  lookup_cve: "CVE Lookup (NVD)",
  run_targeted_nuclei_scan: "Targeted Vulnerability Scan (Nuclei)",
};

function AgentKararSureci({ steps }) {
  if (!steps || steps.length === 0) {
    return (
      <p className="muted">
        The agent reviewed the initial scan results directly and did not need to run any
        additional investigative tool calls (such as CVE lookups or targeted re-scans) to reach
        its conclusions.
      </p>
    );
  }
  return (
    <div className="timeline">
      {steps.map((s, i) => {
        const title =
          TOOL_TITLES[s.arac] ||
          (s.arac
            ? s.arac.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())
            : `Step ${s.adim}`);
        const isLast = i === steps.length - 1;
        return (
          <div className="timeline-step" key={i}>
            <span className={`timeline-marker ${isLast ? "done" : ""}`}>{s.adim}</span>
            <div className="timeline-header">
              <span className="timeline-title">{title}</span>
            </div>
            <div className="timeline-cols">
              <div className="timeline-col">
                <div className="timeline-col-label">Agent Reasoning</div>
                <div className="timeline-col-value">
                  {s.girdi_metni}
                  {s.neden ? ` — ${s.neden}` : ""}
                </div>
              </div>
              <div className="timeline-col">
                <div className="timeline-col-label">Result Summary</div>
                <div className="timeline-col-value">{s.sonuc_metni}</div>
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

function TechList({ data, label }) {
  return (
    <div className="sub-section" style={{ marginTop: label ? undefined : 0 }}>
      {label && <h3>{label}</h3>}
      {data?.error ? (
        <p className="status error">{data.message}</p>
      ) : (data?.technologies || []).length === 0 ? (
        <p className="muted">No technology detected.</p>
      ) : (
        <div className="tech-chip-row">
          {data.technologies.map((t, i) => (
            <span className="tech-chip" key={i}>
              <span className="tech-chip-dot" />
              {t.technology}
              {t.versions && t.versions.length > 0 ? ` ${t.versions.join(", ")}` : ""}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

function PathList({ data, label }) {
  const found = data?.found || [];
  return (
    <div className="sub-section" style={{ marginTop: label ? undefined : 0 }}>
      {label && <h3>{label}</h3>}
      {data?.error ? (
        <p className="status error">{data.message}</p>
      ) : found.length === 0 ? (
        <p className="muted">No hidden paths were found.</p>
      ) : (
        <>
          {found.map((p, i) => (
            <div className="bento-row" key={i}>
              <span className="bento-row-name">{p.path}</span>
              <span className="tech-chip" style={{ marginLeft: "0.5rem" }}>
                {p.status_code}
              </span>
            </div>
          ))}
        </>
      )}
    </div>
  );
}

function getPortsArray(nmapResult) {
  if (!nmapResult) return [];
  if (Array.isArray(nmapResult.ports)) return nmapResult.ports;
  if (Array.isArray(nmapResult.hosts)) {
    return nmapResult.hosts.flatMap((h) => h.ports || []);
  }
  return [];
}

function getField(obj, keys) {
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return "-";
}

function VulnOutput({ result, subdomainsExpanded, onToggleSubdomains }) {
  if (!result)
    return null;

  const mode = result._meta?.mode || "lab";
  const realTargetLabel = result._meta?.target || "Target";

  const allSubdomains = result.subdomains?.subdomains || [];
  const visibleSubdomains = subdomainsExpanded
    ? allSubdomains
    : allSubdomains.slice(0, 3);

  const nmapPorts = getPortsArray(result.nmap);

  return (
    <>
      <div className="results result-section">
        <h2>Port Discovery &amp; Services</h2>
        <p className="bento-card-desc" style={{ marginBottom: "0.8rem" }}>
          Discovered listening endpoints detected via the port scan.
        </p>
        {result.nmap?.error ? (
          <p className="status error">{result.nmap.message}</p>
        ) : (
          <>
            <table className="host-card">
              <thead>
                <tr>
                  <th>Port</th>
                  <th>Status</th>
                  <th>Service</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {nmapPorts.map((p, i) => {
                  const stateRaw = getField(p, ["state", "durum", "Durum"]);
                  const isOpen = /open|acik/i.test(String(stateRaw));
                  return (
                    <tr key={i}>
                      <td>{getField(p, ["port", "Port"])}</td>
                      <td>
                        <span className={`status-dot ${isOpen ? "is-open" : ""}`} />
                        {durumTr(stateRaw)}
                      </td>
                      <td>{getField(p, ["service", "servis", "Servis"])}</td>
                      <td>
                        {p.product || p.version
                          ? `${p.product || ""} ${p.version || ""}`.trim()
                          : "-"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {nmapPorts.length === 0 && (
              <>
                <p className="muted">No port data found, or the field names don't match.</p>
                <pre className="debug-dump">
                  {JSON.stringify(result.nmap, null, 2)}
                </pre>
              </>
            )}
          </>
        )}
      </div>

      <div className="bento-grid">
        <div className="bento-card">
          <div className="bento-card-header">
            <h2>Discovered Subdomains</h2>
            <span className="bento-card-count">
              {visibleSubdomains.length} of {allSubdomains.length} visible
            </span>
          </div>
          <p className="bento-card-desc">DNS record correlation mapped to this host instance.</p>
          {result.subdomains?.error ? (
            <p className="status error">{result.subdomains.message}</p>
          ) : allSubdomains.length === 0 ? (
            <p className="muted">No subdomains were found.</p>
          ) : (
            <>
              {visibleSubdomains.map((s, i) => (
                <div className="bento-row" key={i}>
                  <span className="bento-row-name">{s}</span>
                </div>
              ))}
              {allSubdomains.length > 3 && (
                <button className="detail-btn" onClick={onToggleSubdomains}>
                  {subdomainsExpanded
                    ? "Show Less"
                    : `Show all ${allSubdomains.length} subdomains`}
                </button>
              )}
              {result.subdomains?.note && <p className="note">{result.subdomains.note}</p>}
            </>
          )}
        </div>

        <div className="bento-card">
          <div className="bento-card-header">
            <h2>Technology Stack</h2>
          </div>
          <p className="bento-card-desc">
            Signatures verified against passive runtime fingerprinting.
          </p>
          {mode === "real" ? (
            <>
              <TechList data={result.technologies?.target} label={realTargetLabel} />
              {Object.entries(result.technologies?.subdomains || {}).map(([host, data]) => (
                <TechList key={host} data={data} label={host} />
              ))}
            </>
          ) : (
            <>
              <TechList data={result.technologies?.juice_shop} label="Juice Shop" />
              <TechList data={result.technologies?.dvwa} label="DVWA" />
            </>
          )}
        </div>

        <div className="bento-card">
          <div className="bento-card-header">
            <h2>Discovered Paths</h2>
          </div>
          <p className="bento-card-desc">
            Hidden directories/files found via baseline-calibrated path probing (kesh1fg).
          </p>
          {mode === "real" ? (
            <>
              <PathList data={result.kesh1fg?.target} label={realTargetLabel} />
              {Object.entries(result.kesh1fg?.subdomains || {}).map(([host, data]) => (
                <PathList key={host} data={data} label={host} />
              ))}
            </>
          ) : (
            <>
              <PathList data={result.kesh1fg?.juice_shop} label="Juice Shop" />
              <PathList data={result.kesh1fg?.dvwa} label="DVWA" />
            </>
          )}
        </div>
      </div>

      <div className="results result-section">
        <h2>Security Findings</h2>
        <p className="bento-card-desc" style={{ marginBottom: "0.8rem" }}>
          Automated template rule evaluations, ordered by priority.
        </p>
        {mode === "real" ? (
          <>
            {/* The bare apex target (e.g. ikrampentest.me) has no real app
                behind it, so nuclei is skipped for it - showing that skip
                message here just adds noise. Only render it when nuclei
                actually ran against the target (i.e. it wasn't skipped);
                the chained shop./vulnerable. subdomains below always show. */}
            {!result.nuclei?.target?.skipped && (
              <NucleiFindings title={realTargetLabel} data={result.nuclei?.target} />
            )}
            {Object.entries(result.nuclei?.subdomains || {}).map(([host, data]) => (
              <NucleiFindings key={host} title={host} data={data} />
            ))}
          </>
        ) : (
          <>
            <NucleiFindings title="Juice Shop" data={result.nuclei?.nuclei_juice} />
            <NucleiFindings title="DVWA" data={result.nuclei?.nuclei_dvwa} />
          </>
        )}
      </div>

      <FarkMotoruPanel data={result.fark_motoru} />
    </>
  );
}

function AnalysisPanel({ analysis, meta }) {
  const [openFindings, setOpenFindings] = useState({});

  function toggleFinding(i) {
    setOpenFindings((s) => ({ ...s, [i]: !s[i] }));
  }

  if (!analysis) return null;

  const bulgular = analysis.bulgular || [];
  const sortedBulgular = [...bulgular].sort(
    (a, b) => sevRank(a.risk_seviyesi) - sevRank(b.risk_seviyesi)
  );
  const topFinding = sortedBulgular[0];
  const actionable = sortedBulgular.filter((b) => b.onerilen_aksiyon);

  return (
    <div className="results result-section ai-analysis">
      <div className={`risk-badge ${riskRengi(analysis.genel_risk_seviyesi)}`}>
        {riskEtiketiEn(analysis.genel_risk_seviyesi)} Risk Detected
      </div>
      <h2 className="ai-analysis-title">Intelligence &amp; Executive Summary</h2>
      <p className="ai-summary">{analysis.ozet}</p>

      <div className="stat-tile-row">
        <div className="stat-tile">
          <span className="stat-tile-label">Host Endpoint</span>
          <span className="stat-tile-value" style={{ fontSize: "0.95rem" }}>
            {meta?.target || "-"}
          </span>
        </div>
        <div className="stat-tile">
          <span className="stat-tile-label">Primary Concern</span>
          <span className="stat-tile-value" style={{ fontSize: "0.95rem" }}>
            {topFinding ? topFinding.baslik : "None identified"}
          </span>
        </div>
        <div className="stat-tile">
          <span className="stat-tile-label">Findings Reviewed</span>
          <span className="stat-tile-value">{meta?.findingsCount ?? bulgular.length}</span>
        </div>
        <div className="stat-tile">
          <span className="stat-tile-label">Analysis Duration</span>
          <span className="stat-tile-value">{meta?.durationLabel || "-"}</span>
        </div>
      </div>

      {actionable.length > 0 && (
        <div className="sub-section">
          <h3>Prioritized Remediation Actions</h3>
          <div className="remediation-grid">
            {actionable.map((b, i) => (
              <div className="remediation-item" key={i}>
                <span className={`remediation-chip ${i === 0 ? "first" : ""}`}>{i + 1}</span>
                <div className="remediation-text">
                  <strong>{b.baslik}</strong>
                  <span>{b.onerilen_aksiyon}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="sub-section agent-steps-section">
        <h3>Agent Decision Process</h3>
        <p className="muted" style={{ marginTop: "-0.3rem" }}>
          A step-by-step trace of how the agent investigated the target and made decisions.
        </p>
        <AgentKararSureci steps={analysis.agent_karar_sureci} />
      </div>

      <div className="sub-section">
        <h3>Detailed Findings</h3>
        {sortedBulgular.length > 0 ? (
          sortedBulgular.map((b, i) => (
            <div key={i} className={`finding-card ${cardAccent(b.risk_seviyesi)}`}>
              <div className="finding-header">
                <span className="finding-title">{b.baslik}</span>
                <span className={`risk-pill ${riskRengi(b.risk_seviyesi)}`}>
                  {riskEtiketiEn(b.risk_seviyesi)}
                </span>
              </div>
              <p className="finding-text">{b.aciklama}</p>
              <button
                type="button"
                className="finding-detail-toggle"
                onClick={() => toggleFinding(i)}
              >
                {openFindings[i] ? "Hide Details ▾" : "View Details ▸"}
              </button>
              {openFindings[i] && (
                <>
                  <p className="finding-why">
                    <b>Why it matters:</b> {b.neden_onemli}
                  </p>
                  <p className="finding-action">
                    <b>Recommended action:</b> {b.onerilen_aksiyon}
                  </p>
                </>
              )}
            </div>
          ))
        ) : (
          <p className="muted">No significant findings were reported.</p>
        )}
      </div>
    </div>
  );
}

function ScanHistoryPanel() {
  const [scans, setScans] = useState([]);
  const [listLoading, setListLoading] = useState(true);
  const [listError, setListError] = useState(null);

  const [selectedJobId, setSelectedJobId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState(null);
  const [subdomainsExpanded, setSubdomainsExpanded] = useState(false);
  const detailRef = useRef(null);

  useEffect(() => {
    if (selectedJobId && detailRef.current) {
      detailRef.current.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, [selectedJobId]);

  useEffect(() => {
    let cancelled = false;

    async function loadScans() {
      setListLoading(true);
      setListError(null);
      try {
        const res = await fetch(`${API_BASE}/scans`);
        if (!res.ok) throw new Error("Could not load scan history.");
        const data = await res.json();
        const sorted = [...data].sort(
          (a, b) => new Date(b.created_at) - new Date(a.created_at)
        );
        if (!cancelled) setScans(sorted);
      } catch (err) {
        if (!cancelled) setListError(kullaniciyaGosterilecekHata(err));
      } finally {
        if (!cancelled) setListLoading(false);
      }
    }

    loadScans();
    return () => {
      cancelled = true;
    };
  }, []);

  async function viewDetail(jobId) {
    setSelectedJobId(jobId);
    setDetail(null);
    setDetailError(null);
    setSubdomainsExpanded(false);
    setDetailLoading(true);
    try {
      const res = await fetch(`${API_BASE}/scans/${jobId}`);
      if (!res.ok) {
        const errBody = await res.json();
        throw new Error(errBody.detail || "Could not load scan detail.");
      }
      const data = await res.json();
      setDetail(data);
    } catch (err) {
      setDetailError(kullaniciyaGosterilecekHata(err));
    } finally {
      setDetailLoading(false);
    }
  }

  function closeDetail() {
    setSelectedJobId(null);
    setDetail(null);
    setDetailError(null);
  }

  return (
    <section className="history-wrap">
      <div className="results result-section">
        <h2>Scan History</h2>

        {listLoading && <p className="muted">Loading scan history...</p>}
        {listError && <p className="status error">{listError}</p>}

        {!listLoading && !listError && (
          scans.length === 0 ? (
            <p className="muted">No scans yet.</p>
          ) : (
            <table className="host-card history-table">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Created At</th>
                  <th>Finished At</th>
                  <th>Job ID</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.job_id}>
                    <td>{s.target}</td>
                    <td>
                      <span className={`risk-pill ${statusPillClass(s.status)}`}>
                        {(s.status || "unknown").toUpperCase()}
                      </span>
                    </td>
                    <td>{formatDateTime(s.created_at)}</td>
                    <td>{formatDateTime(s.finished_at)}</td>
                    <td className="history-jobid">{s.job_id.slice(0, 8)}</td>
                    <td>
                      <div className="history-actions">
                        <button
                          className="detail-btn"
                          onClick={() => viewDetail(s.job_id)}
                          disabled={detailLoading && selectedJobId === s.job_id}
                        >
                          {detailLoading && selectedJobId === s.job_id ? "Loading..." : "View"}
                        </button>
                        {s.status === "finished" && (
                          <a
                            className="detail-btn"
                            href={`${API_BASE}/scans/${s.job_id}/report.pdf`}
                          >
                            PDF
                          </a>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        )}
      </div>

      {selectedJobId && (
        <div ref={detailRef}>
          {detailLoading && (
            <div className="results result-section">
              <p className="muted">Loading...</p>
            </div>
          )}
          {detailError && (
            <div className="results result-section">
              <p className="status error">{detailError}</p>
            </div>
          )}

          {detail && (() => {
            const portCount = getPortsArray(detail.result?.nmap).length;
            const subCount = (detail.result?.subdomains?.subdomains || []).length;
            const findingsCount = countNucleiFindings(detail.result);
            let durationLabel = "-";
            if (detail.created_at && detail.finished_at) {
              const secs = Math.max(
                0,
                Math.round(
                  (new Date(detail.finished_at) - new Date(detail.created_at)) / 1000
                )
              );
              durationLabel = formatElapsed(secs);
            }
            return (
              <>
                <div className="scan-hero">
                  <div>
                    <span className="scan-hero-status-pill">
                      <span className="scan-hero-status-dot" />
                      {(detail.status || "unknown").replace(/^./, (c) => c.toUpperCase())}
                    </span>
                    <h1 className="scan-hero-title">{detail.target}</h1>
                    <p className="scan-hero-subtitle">
                      {detail.finished_at && detail.created_at
                        ? `Audit completed in ${durationLabel}`
                        : `Status: ${detail.status}`}
                      {" • Automated reconnaissance profile"}
                    </p>
                    <div className="scan-hero-meta">
                      <span>{formatDateTime(detail.created_at)}</span>
                      <span>
                        {portCount} open port{portCount === 1 ? "" : "s"} • {subCount}{" "}
                        subdomain{subCount === 1 ? "" : "s"}
                      </span>
                    </div>
                  </div>
                  <div className="scan-hero-actions">
                    <a
                      className="btn-secondary"
                      href={`${API_BASE}/scans/${selectedJobId}/report.pdf`}
                    >
                      Export PDF
                    </a>
                    <button type="button" className="btn-secondary" onClick={closeDetail}>
                      Close
                    </button>
                  </div>
                </div>
                <VulnOutput
                  result={detail.result}
                  subdomainsExpanded={subdomainsExpanded}
                  onToggleSubdomains={() => setSubdomainsExpanded((v) => !v)}
                />
                <AnalysisPanel
                  key={selectedJobId}
                  analysis={detail.analysis}
                  meta={{ target: detail.target, findingsCount, durationLabel }}
                />
              </>
            );
          })()}
        </div>
      )}
    </section>
  );
}

function VulnerabilitiesPanel() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [query, setQuery] = useState("");

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(`${API_BASE}/vulnerabilities`);
        if (!res.ok) throw new Error("Could not load vulnerabilities.");
        const json = await res.json();
        if (!cancelled) setData(json);
      } catch (err) {
        if (!cancelled) setError(kullaniciyaGosterilecekHata(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, []);

  const findings = (data?.findings || []).filter((f) => {
    if (severityFilter !== "all" && f.severity !== severityFilter) return false;
    if (query) {
      const haystack = `${f.name || ""} ${f.target || ""} ${f.cve_id || ""}`.toLowerCase();
      if (!haystack.includes(query.toLowerCase())) return false;
    }
    return true;
  });

  return (
    <section className="history-wrap">
      <div className="results result-section">
        <h2>Vulnerabilities</h2>
        <p className="muted">
          Aggregated Nuclei findings across every completed scan (lab and real-target alike).
        </p>

        <div className="panel-filters">
          <input
            type="text"
            className="settings-input"
            placeholder="Search by name, target or CVE..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <select
            className="settings-select"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
          >
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
            <option value="unknown">Unknown</option>
          </select>
        </div>

        {loading && <p className="muted">Loading...</p>}
        {error && <p className="status error">{error}</p>}

        {!loading && !error && (
          findings.length === 0 ? (
            <p className="muted">
              {data && data.count === 0
                ? "No findings yet - run a scan first."
                : "No findings match the current filter."}
            </p>
          ) : (
            <div className="finding-list">
              {findings.map((f, i) => (
                <div key={`${f.job_id}-${f.template_id}-${i}`} className={`finding-card ${cardAccent(f.severity)}`}>
                  <div className="finding-header">
                    <span className="finding-title">{f.name}</span>
                    <span className={`risk-pill ${severityRengi(f.severity)}`}>
                      {(f.severity || "unknown").toUpperCase()}
                    </span>
                  </div>
                  <p className="finding-text">
                    <b>{f.target}</b> · {f.source}
                    {f.cve_id ? ` · ${f.cve_id}` : ""}
                    {typeof f.cvss_score === "number" ? ` · CVSS ${f.cvss_score}` : ""}
                  </p>
                  {f.matched_at && <p className="finding-text">{f.matched_at}</p>}
                  <p className="muted">{formatDateTime(f.scanned_at)}</p>
                </div>
              ))}
            </div>
          )
        )}
      </div>
    </section>
  );
}

function IntegrationsPanel() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(`${API_BASE}/integrations`);
        if (!res.ok) throw new Error("Could not load integration status.");
        const json = await res.json();
        if (!cancelled) setData(json);
      } catch (err) {
        if (!cancelled) setError(kullaniciyaGosterilecekHata(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, []);

  const rows = data
    ? [
        { label: "Nmap", info: data.nmap },
        { label: "Nuclei", info: data.nuclei },
        { label: "Sublist3r", info: data.sublist3r },
        { label: "Anthropic API (Claude AI analysis)", info: data.anthropic_api },
        { label: "NVD CVE Lookup", info: data.nvd_cve_lookup },
      ]
    : [];

  return (
    <section className="history-wrap">
      <div className="results result-section">
        <h2>Integrations</h2>
        <p className="muted">
          This project doesn't connect to third-party SaaS tools - this page instead shows
          whether the external tools and services the scanning engine depends on are
          installed and reachable.
        </p>

        {loading && <p className="muted">Loading...</p>}
        {error && <p className="status error">{error}</p>}

        {!loading && !error && (
          <table className="host-card history-table">
            <thead>
              <tr>
                <th>Component</th>
                <th>Status</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const ok = r.info.installed ?? r.info.configured;
                return (
                  <tr key={r.label}>
                    <td>{r.label}</td>
                    <td>
                      <span className={`risk-pill ${ok ? "risk-dusuk" : "risk-kritik"}`}>
                        {ok ? "OK" : "MISSING"}
                      </span>
                    </td>
                    <td>{r.info.version || r.info.path || r.info.note || "-"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

function SettingsPanel({ onSaved }) {
  const [form, setForm] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState(null);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(`${API_BASE}/settings`);
        if (!res.ok) throw new Error("Could not load settings.");
        const json = await res.json();
        if (!cancelled) setForm(json);
      } catch (err) {
        if (!cancelled) setError(kullaniciyaGosterilecekHata(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, []);

  function toggleSeverity(level) {
    setForm((f) => {
      const varMi = f.default_nuclei_severity.includes(level);
      const yeni = varMi
        ? f.default_nuclei_severity.filter((x) => x !== level)
        : [...f.default_nuclei_severity, level];
      return { ...f, default_nuclei_severity: yeni };
    });
  }

  async function save() {
    setSaving(true);
    setError(null);
    setSaveMessage(null);
    try {
      const res = await fetch(`${API_BASE}/settings`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(form),
      });
      if (!res.ok) {
        const errBody = await res.json();
        throw new Error(errBody.detail || "Could not save settings.");
      }
      const saved = await res.json();
      setForm(saved);
      setSaveMessage("Settings saved.");
      if (onSaved) onSaved(saved);
    } catch (err) {
      setError(kullaniciyaGosterilecekHata(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="history-wrap">
      <div className="results result-section">
        <h2>Settings</h2>
        <p className="muted">
          Defaults applied to every new scan, and the branding used on generated PDF reports.
        </p>

        {loading && <p className="muted">Loading...</p>}
        {error && <p className="status error">{error}</p>}

        {!loading && form && (
          <>
            <div className="settings-group">
              <h4>Default Nmap Scan Depth</h4>
              <select
                className="settings-select"
                value={form.default_nmap_profile}
                onChange={(e) => setForm((f) => ({ ...f, default_nmap_profile: e.target.value }))}
              >
                <option value="quick">Quick</option>
                <option value="standard">Standard</option>
                <option value="deep">Deep</option>
              </select>
            </div>

            <div className="settings-group">
              <h4>Default Nuclei Risk Level</h4>
              {["info", "low", "medium", "high", "critical"].map((level) => (
                <label className="settings-checkbox" key={level}>
                  <input
                    type="checkbox"
                    checked={form.default_nuclei_severity.includes(level)}
                    onChange={() => toggleSeverity(level)}
                  />
                  {level[0].toUpperCase() + level.slice(1)}
                </label>
              ))}
            </div>

            <div className="settings-group">
              <h4>Report Branding</h4>
              <label className="settings-label">
                Company / Team Name
                <input
                  type="text"
                  className="settings-input"
                  value={form.report_company_name || ""}
                  onChange={(e) => setForm((f) => ({ ...f, report_company_name: e.target.value }))}
                  placeholder="e.g. Acme Security Ltd."
                />
              </label>
              <label className="settings-label">
                Prepared By
                <input
                  type="text"
                  className="settings-input"
                  value={form.report_prepared_by || ""}
                  onChange={(e) => setForm((f) => ({ ...f, report_prepared_by: e.target.value }))}
                  placeholder="e.g. Ikram Irzayev"
                />
              </label>
            </div>

            <div className="panel-filters">
              <button type="button" className="detail-btn" onClick={save} disabled={saving}>
                {saving ? "Saving..." : "Save Settings"}
              </button>
              {saveMessage && <span className="muted">{saveMessage}</span>}
            </div>
          </>
        )}
      </div>
    </section>
  );
}

function formatElapsed(totalSeconds) {
  const m = Math.floor(totalSeconds / 60);
  const s = totalSeconds % 60;
  return `${m}m ${s}s`;
}

function ScanProgressCard({ target, percent, progress, elapsedSec, activeJobId, mode }) {
  const moduleLabels = MODULE_LABELS_BY_MODE[mode] || LAB_MODULE_LABELS;
  const moduleKeys = Object.keys(moduleLabels);
  const doneCount = moduleKeys.filter((k) => progress[k] === "done").length;
  const firstPendingIndex = moduleKeys.findIndex((k) => progress[k] !== "done");

  return (
    <section className="scan-progress-wrap">
      <div className="progress-top-card">
        <div className="progress-meta-row">
          <div className="progress-meta-live">
            <span className="live-dot" />
            <span className="live-label">ACTIVE SCAN</span>
          </div>
          <div className="progress-meta-right">
            <span className="meta-item">
              <span className="meta-key">Target:</span>
              <span className="meta-value-chip">{target}</span>
            </span>
            <span className="meta-sep">•</span>
            <span className="meta-item">
              <span className="meta-key">Elapsed time:</span>
              <span className="meta-value">{formatElapsed(elapsedSec)}</span>
            </span>
          </div>
        </div>

        <div className="progress-gauge">
          <div className="progress-gauge-row">
            <span className="progress-gauge-label">Scan Workflow</span>
            <span className="progress-gauge-percent">{percent}%</span>
          </div>
          <div className="progress-bar-track">
            <div className="progress-bar-fill" style={{ width: `${percent}%` }} />
          </div>
        </div>

        <div className="progress-footnote">
          <span className="footnote-left">
            <img src={iconTag} alt="" />
            Job ID: {activeJobId ? activeJobId.slice(0, 8) : "-"}
          </span>
          <span className="footnote-right">
            {doneCount} / {moduleKeys.length} modules completed
          </span>
        </div>
      </div>

      <div className="module-checklist">
        {moduleKeys.map((key, i) => {
          const label = moduleLabels[key];
          const isDone = progress[key] === "done";
          const isRunning = !isDone && i === firstPendingIndex;
          const status = isDone ? "done" : isRunning ? "running" : "pending";

          return (
            <div key={key} className={`module-card module-card-${status}`}>
              <div className="module-card-left">
                <div className={`module-icon module-icon-${status}`}>
                  {status === "done" && <img src={iconCheck} alt="" />}
                  {status === "running" && <span className="module-spinner" />}
                  {status === "pending" && <img src={iconClock} alt="" />}
                </div>
                <div className="module-text">
                  <p className="module-title">{label}</p>
                  <p className="module-subtitle">
                    {status === "done"
                      ? "Completed"
                      : status === "running"
                      ? "Running..."
                      : "Waiting"}
                  </p>
                </div>
              </div>
              <span className={`module-pill module-pill-${status}`}>
                {status === "done" ? "Done" : status === "running" ? "Running" : "Waiting"}
              </span>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function SentinelHeader({ view, onNavigate }) {
  return (
    <header className="sentinel-header">
      <div className="sentinel-header-inner">
        <div className="sentinel-header-left">
          <a
            className="sentinel-brand"
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              onNavigate("scan");
            }}
          >
            <img src={iconShield} alt="" className="sentinel-brand-icon" />
            <span>Sentinel</span>
          </a>
          <nav className="sentinel-nav">
            <button
              type="button"
              className={`sentinel-nav-link sentinel-nav-btn ${view === "scan" ? "active" : ""}`}
              onClick={() => onNavigate("scan")}
            >
              Overview
            </button>
            <button
              type="button"
              className={`sentinel-nav-link sentinel-nav-btn ${view === "history" ? "active" : ""}`}
              onClick={() => onNavigate("history")}
            >
              Scans
            </button>
            <button
              type="button"
              className={`sentinel-nav-link sentinel-nav-btn ${view === "vulnerabilities" ? "active" : ""}`}
              onClick={() => onNavigate("vulnerabilities")}
            >
              Vulnerabilities
            </button>
            <button
              type="button"
              className={`sentinel-nav-link sentinel-nav-btn ${view === "integrations" ? "active" : ""}`}
              onClick={() => onNavigate("integrations")}
            >
              Integrations
            </button>
            <button
              type="button"
              className={`sentinel-nav-link sentinel-nav-btn ${view === "settings" ? "active" : ""}`}
              onClick={() => onNavigate("settings")}
            >
              Settings
            </button>
          </nav>
        </div>
        <div className="sentinel-header-right">
          <a
            className="sentinel-new-scan-btn"
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              onNavigate("scan");
            }}
          >
            <span>New Scan</span>
          </a>
        </div>
      </div>
    </header>
  );
}

function App() {
  const [view, setView] = useState("scan");

  const [target, setTarget] = useState("127.0.0.1");
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState({});
  const [percent, setPercent] = useState(0);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [lastJobId, setLastJobId] = useState(null);
  const [subdomainsExpanded, setSubdomainsExpanded] = useState(false);

  const [analysis, setAnalysis] = useState(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);
  const [analysisError, setAnalysisError] = useState(null);

  const [activeJobId, setActiveJobId] = useState(null);
  const [elapsedSec, setElapsedSec] = useState(0);
  const scanStartRef = useRef(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settings, setSettings] = useState({
    mode: "lab",
    authorized: false,
    tools: { nmap: true, subdomains: true, tech: true, nuclei: true, kesh1fg: true },
    nmap_profile: "deep",
    nuclei_severity: ["low", "medium", "high", "critical"],
    scope: { include: "", exclude: "" },
  });

  useEffect(() => {
    let cancelled = false;
    async function loadDefaults() {
      try {
        const res = await fetch(`${API_BASE}/settings`);
        if (!res.ok) return;
        const defaults = await res.json();
        if (cancelled) return;
        setSettings((s) => ({
          ...s,
          nmap_profile: defaults.default_nmap_profile || s.nmap_profile,
          nuclei_severity: defaults.default_nuclei_severity || s.nuclei_severity,
        }));
      } catch {}
    }
    loadDefaults();
    return () => {
      cancelled = true;
    };
  }, []);

  function toggleTool(name) {
    setSettings((s) => ({ ...s, tools: { ...s.tools, [name]: !s.tools[name] } }));
  }

  function toggleSeverity(level) {
    setSettings((s) => {
      const varMi = s.nuclei_severity.includes(level);
      const yeni = varMi
        ? s.nuclei_severity.filter((x) => x !== level)
        : [...s.nuclei_severity, level];
      return { ...s, nuclei_severity: yeni };
    });
  }

  const totalModules = Object.keys(
    MODULE_LABELS_BY_MODE[settings.mode] || LAB_MODULE_LABELS
  ).length;

  const isRealModeBlocked = settings.mode === "real" && !settings.authorized;

  const startScan = async () => {
    if (isRealModeBlocked) {
      setError(
        "To scan a real target, please confirm in Advanced Settings that you are authorized to test it."
      );
      return;
    }

    setSettingsOpen(false);

    setLoading(true);
    setError(null);
    setResult(null);
    setAnalysis(null);
    setAnalysisError(null);
    setProgress({});
    setPercent(0);
    setSubdomainsExpanded(false);
    setLastJobId(null);
    setActiveJobId(null);
    setElapsedSec(0);
    scanStartRef.current = Date.now();

    try {
      const startRes = await fetch(`${API_BASE}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          settings: {
            ...settings,
            scope: {
              include: settings.scope.include.split(",").map((s) => s.trim()).filter(Boolean),
              exclude: settings.scope.exclude.split(",").map((s) => s.trim()).filter(Boolean),
            },
          },
        }),
      });

      if (!startRes.ok) {
        const errBody = await startRes.json();
        throw new Error(errBody.detail || "Could not start the scan.");
      }

      const { job_id } = await startRes.json();
      setActiveJobId(job_id);

      const intervalId = setInterval(async () => {
        try {
          setElapsedSec(Math.round((Date.now() - scanStartRef.current) / 1000));

          const statusRes = await fetch(`${API_BASE}/scan/status/${job_id}`);
          if (!statusRes.ok) {
            clearInterval(intervalId);
            setLoading(false);
            setError("Could not retrieve scan status.");
            return;
          }

          const statusData = await statusRes.json();
          setProgress(statusData.progress || {});

          // Only count the fixed, known module keys here (same set the
          // checklist below renders) - the backend's progress object can
          // also contain extra per-subdomain entries (nuclei_sub::host,
          // tech_sub::host, etc.) once subdomains are chained into the
          // scan, and counting those too would inflate doneCount past
          // totalModules and push percent over 100%.
          const knownModuleKeys = Object.keys(
            MODULE_LABELS_BY_MODE[settings.mode] || LAB_MODULE_LABELS
          );
          const doneCount = knownModuleKeys.filter(
            (k) => (statusData.progress || {})[k] === "done"
          ).length;
          let computedPercent = Math.round((doneCount / totalModules) * 100);
          // In real mode, nuclei/tech/kesh1fg additionally run per chained
          // subdomain (shop./vulnerable.) behind the scenes once they're
          // discovered. Those extra sub-scans aren't part of the fixed
          // checklist above, so the single "nuclei_target" (etc.) entry
          // can flip to "done" - and the bar to 100% - well before the
          // backend is actually finished with every chained host. Don't
          // claim 100% until the job itself reports "finished".
          if (statusData.status !== "finished") {
            computedPercent = Math.min(computedPercent, 99);
          }
          setPercent(computedPercent);

          if (statusData.status === "finished") {
            clearInterval(intervalId);
            setResult(statusData.result);
            setLoading(false);
            setLastJobId(job_id);
          } else if (statusData.status === "error") {
            clearInterval(intervalId);
            setLoading(false);
            setError(statusData.error || "An error occurred during the scan.");
          }
        } catch (pollErr) {
          clearInterval(intervalId);
          setLoading(false);
          setError(kullaniciyaGosterilecekHata(pollErr));
        }
      }, 1200);
    } catch (err) {
      setLoading(false);
      setError(kullaniciyaGosterilecekHata(err));
    }
  };

  const runAnalysis = async () => {
    if (!lastJobId) return;
    setAnalysisLoading(true);
    setAnalysisError(null);
    setAnalysis(null);
    try {
      const analyzeRes = await fetch(`${API_BASE}/analyze/${lastJobId}`, {
        method: "POST",
      });
      if (!analyzeRes.ok) {
        const errBody = await analyzeRes.json();
        throw new Error(errBody.detail || "Analysis failed.");
      }
      const analyzeData = await analyzeRes.json();
      setAnalysis(analyzeData);
    } catch (analyzeErr) {
      setAnalysisError(kullaniciyaGosterilecekHata(analyzeErr));
    } finally {
      setAnalysisLoading(false);
    }
  };

  return (
    <div className="app-shell" id="top">
      <SentinelHeader view={view} onNavigate={setView} />

      {view === "history" ? (
        <ScanHistoryPanel />
      ) : view === "vulnerabilities" ? (
        <VulnerabilitiesPanel />
      ) : view === "integrations" ? (
        <IntegrationsPanel />
      ) : view === "settings" ? (
        <SettingsPanel
          onSaved={(saved) =>
            setSettings((s) => ({
              ...s,
              nmap_profile: saved.default_nmap_profile || s.nmap_profile,
              nuclei_severity: saved.default_nuclei_severity || s.nuclei_severity,
            }))
          }
        />
      ) : (
        <>
          <section className="scan-hero">
            <div className="scan-hero-icon">
              <img src={iconTarget} alt="" />
            </div>
            <h1>New Security Scan</h1>
            <p className="subtitle">
              Enter a target for automated recon with Nmap, Sublist3r, Wappalyzer
              and Nuclei, plus AI-powered findings from Claude.
            </p>

            <div className="scan-controls">
              <div className="scan-input-wrap">
                <img src={iconSearch} alt="" className="scan-input-icon" />
                <input
                  type="text"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder="e.g. 127.0.0.1 or api.example.com"
                  disabled={loading}
                />
              </div>
              <button onClick={startScan} disabled={loading || isRealModeBlocked}>
                {!loading && <img src={iconPlay} alt="" className="btn-play-icon" />}
                {loading ? "Scanning..." : "Start Scan"}
              </button>
            </div>
            {isRealModeBlocked && (
              <p className="status error mode-blocked-hint">
                Real-target mode selected - please confirm authorization in Advanced Settings before starting.
              </p>
            )}
            <div className="settings-block">
              <button
                type="button"
                className="settings-toggle"
                onClick={() => setSettingsOpen((v) => !v)}
              >
                {settingsOpen ? "▾" : "▸"} Advanced Settings
              </button>

              {settingsOpen && (
                <div className="settings-panel">
                  <div className="settings-group">
                    <h4>Scan Mode</h4>
                    <label className="settings-radio">
                      <input
                        type="radio"
                        name="scan-mode"
                        checked={settings.mode === "lab"}
                        onChange={() =>
                          setSettings((s) => ({ ...s, mode: "lab" }))
                        }
                      />
                      Lab (isolated Juice Shop / DVWA environment)
                    </label>
                    <label className="settings-radio">
                      <input
                        type="radio"
                        name="scan-mode"
                        checked={settings.mode === "real"}
                        onChange={() =>
                          setSettings((s) => ({ ...s, mode: "real" }))
                        }
                      />
                      Real Target (scan the target entered above)
                    </label>
                  </div>

                  {settings.mode === "real" && (
                    <div className="settings-group settings-group-warning">
                      <h4>Authorization Required</h4>
                      <label className="settings-checkbox">
                        <input
                          type="checkbox"
                          checked={settings.authorized}
                          onChange={() =>
                            setSettings((s) => ({ ...s, authorized: !s.authorized }))
                          }
                        />
                        I confirm I am authorized to test this target (e.g. it is
                        in a bug bounty program's scope, or it is my own server).
                      </label>
                      <p className="settings-warning-text">
                        Scanning a target without authorization may be illegal.
                        Real-target scans also use gentler default settings
                        (lower concurrency and request rate) than the lab mode.
                      </p>
                    </div>
                  )}

                  <div className="settings-group">
                    <h4>Tools to Use in Scan</h4>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.nmap} onChange={() => toggleTool("nmap")} />
                      Nmap (Port Scan)
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.subdomains} onChange={() => toggleTool("subdomains")} />
                      Subdomain Scan
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.tech} onChange={() => toggleTool("tech")} />
                      Technology Detection
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.nuclei} onChange={() => toggleTool("nuclei")} />
                      Nuclei (Vulnerability Scan)
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.kesh1fg} onChange={() => toggleTool("kesh1fg")} />
                      Path Discovery (kesh1fg)
                    </label>
                  </div>

                  <div className={`settings-group ${!settings.tools.nmap ? "settings-group-disabled" : ""}`}>
                    <h4>Nmap Scan Depth</h4>
                    <select
                      className="settings-select"
                      value={settings.nmap_profile}
                      disabled={!settings.tools.nmap}
                      onChange={(e) => setSettings((s) => ({ ...s, nmap_profile: e.target.value }))}
                    >
                      <option value="quick">Quick</option>
                      <option value="standard">Standard</option>
                      <option value="deep">Deep</option>
                    </select>
                  </div>

                  <div className={`settings-group ${!settings.tools.nuclei ? "settings-group-disabled" : ""}`}>
                    <h4>Nuclei Risk Level</h4>
                    <label className="settings-checkbox">
                      <input type="checkbox" disabled={!settings.tools.nuclei} checked={settings.nuclei_severity.includes("low")} onChange={() => toggleSeverity("low")} />
                      Low
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" disabled={!settings.tools.nuclei} checked={settings.nuclei_severity.includes("medium")} onChange={() => toggleSeverity("medium")} />
                      Medium
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" disabled={!settings.tools.nuclei} checked={settings.nuclei_severity.includes("high")} onChange={() => toggleSeverity("high")} />
                      High
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" disabled={!settings.tools.nuclei} checked={settings.nuclei_severity.includes("critical")} onChange={() => toggleSeverity("critical")} />
                      Critical
                    </label>
                  </div>

                  <div className="settings-group">
                    <h4>Scope Filter</h4>
                    <label className="settings-label">
                      Include (comma-separated, e.g. *.internal.com)
                      <input
                        type="text"
                        className="settings-input"
                        value={settings.scope.include}
                        onChange={(e) => setSettings((s) => ({ ...s, scope: { ...s.scope, include: e.target.value } }))}
                        placeholder="leave empty to include everything"
                      />
                    </label>
                    <label className="settings-label">
                      Exclude (comma-separated, e.g. test.*)
                      <input
                        type="text"
                        className="settings-input"
                        value={settings.scope.exclude}
                        onChange={(e) => setSettings((s) => ({ ...s, scope: { ...s.scope, exclude: e.target.value } }))}
                        placeholder="can be left empty"
                      />
                    </label>
                  </div>
                </div>
              )}
            </div>
            <div className="scan-hero-tags">
              <span><i /> IPv4 / IPv6</span>
              <span><i /> Domain / Hostname</span>
              <span><i /> Docker Targets</span>
            </div>
          </section>

          {loading && (
            <ScanProgressCard
              target={target}
              percent={percent}
              progress={progress}
              elapsedSec={elapsedSec}
              activeJobId={activeJobId}
              mode={settings.mode}
            />
          )}

          {error && <p className="status error">{error}</p>}

          <VulnOutput
            result={result}
            subdomainsExpanded={subdomainsExpanded}
            onToggleSubdomains={() => setSubdomainsExpanded((v) => !v)}
          />

          {result && !loading && (
            <div className="analyze-trigger">
              <button onClick={runAnalysis} disabled={analysisLoading}>
                {analysisLoading ? "Analyzing..." : "Run AI Analysis"}
              </button>
            </div>
          )}

          {analysisError && (
            <p className="status error">AI Analysis: {analysisError}</p>
          )}

          <AnalysisPanel key={lastJobId || "none"} analysis={analysis} />
        </>
      )}

    </div>
  );
}

export default App;
