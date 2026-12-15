import { useState, useRef, useEffect } from "react";
import "./App.css";
import iconShield from "./assets/figma/icon-shield.svg";
import iconSearch from "./assets/figma/icon-search.svg";
import iconPlay from "./assets/figma/icon-play.svg";
import iconPlus from "./assets/figma/icon-plus.svg";
import iconUser from "./assets/figma/icon-user.svg";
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

const MODULE_LABELS = {
  nmap: "Nmap Port Scan",
  subdomains: "Subdomain Scan (Sublist3r)",
  tech_juice: "Technology Detection - Juice Shop",
  tech_dvwa: "Technology Detection - DVWA",
  nuclei_juice: "Vulnerability Scan - Juice Shop (Nuclei)",
  nuclei_dvwa: "Vulnerability Scan - DVWA (Nuclei)",
};

function riskEtiketiEn(seviye) {
  const s = (seviye || "").toLowerCase();
  if (s === "kritik") return "CRITICAL";
  if (s === "yuksek") return "HIGH";
  if (s === "orta") return "MEDIUM";
  if (s === "dusuk") return "LOW";
  return (seviye || "UNKNOWN").toUpperCase();
}

function riskRengi(seviye) {
  // Hem eski Turkce (gecmis DB kayitlari) hem yeni Ingilizce (analyzer.py
  // artik Ingilizce risk_seviyesi uretiyor) degerlerini destekler.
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
  return (
    <div className="sub-section">
      <h3>{title}</h3>
      {data.count === 0 ? (
        <p className="muted">No findings.</p>
      ) : (
        <div className="finding-list">
          {data.findings.map((f, i) => (
        <div key={i} className={`finding-card ${cardAccent(f.severity)}`}>
          <div className="finding-header">
            <span className="finding-title">{f.name || f.template_id}</span>
            <span className={`risk-pill ${severityRengi(f.severity)}`}>
              {(f.severity || "unknown").toUpperCase()}
            </span>
          </div>
          <p className="finding-text">{f.matched_at}</p>
          {f.aciklama && <p className="finding-why">{f.aciklama}</p>}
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

  const nucleiBolumleri = [
    { baslik: "Juice Shop", fark: data.nuclei?.juice_shop },
    { baslik: "DVWA", fark: data.nuclei?.dvwa },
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

function AgentKararSureci({ steps }) {
  if (!steps || steps.length === 0) {
    return (
      <p className="muted">
        The agent found the initial scan data sufficient and produced the
        final report without calling any additional tools.
      </p>
    );
  }
  return (
    <div className="agent-steps">
      {steps.map((s, i) => (
        <div key={i} className="agent-step-card">
          <div className="agent-step-header">
            <span className="agent-step-badge">Step {s.adim}</span>
            <span className="agent-step-tool">{s.girdi_metni}</span>
          </div>
          {s.neden && (
            <p className="agent-step-neden">
              <b>Rationale:</b> {s.neden}
            </p>
          )}
          <p className="agent-step-result">{s.sonuc_metni}</p>
        </div>
      ))}
    </div>
  );
}

function TechList({ data }) {
  if (data?.error) {
    return <p className="status error">{data.message}</p>;
  }
  const items = data?.technologies || [];
  if (items.length === 0) {
    return <p className="muted">No technology detected.</p>;
  }
  return (
    <ul className="tech-list">
      {items.map((t, i) => (
        <li key={i}>
          {t.technology}
          {t.versions && t.versions.length > 0 ? ` (${t.versions.join(", ")})` : ""}
        </li>
      ))}
    </ul>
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
  if (!result) return null;

  const allSubdomains = result.subdomains?.subdomains || [];
  const visibleSubdomains = subdomainsExpanded
    ? allSubdomains
    : allSubdomains.slice(0, 3);

  const nmapPorts = getPortsArray(result.nmap);

  return (
    <>
      <div className="results result-section">
        <h2>Nmap Port Scan</h2>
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
                {nmapPorts.map((p, i) => (
                  <tr key={i}>
                    <td>{getField(p, ["port", "Port"])}</td>
                    <td>{durumTr(getField(p, ["state", "durum", "Durum"]))}</td>
                    <td>{getField(p, ["service", "servis", "Servis"])}</td>
                    <td>
                      {p.product || p.version
                        ? `${p.product || ""} ${p.version || ""}`.trim()
                        : "-"}
                    </td>
                  </tr>
                ))}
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

      <div className="results result-section">
        <h2>Subdomain Scan</h2>
        {result.subdomains?.error ? (
          <p className="status error">{result.subdomains.message}</p>
        ) : (
          <>
            <ul className="subdomain-list">
              {visibleSubdomains.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ul>
            {allSubdomains.length > 3 && (
              <button className="detail-btn" onClick={onToggleSubdomains}>
                {subdomainsExpanded
                  ? "Show Less"
                  : `View Details (${allSubdomains.length} subdomains)`}
              </button>
            )}
            {result.subdomains?.note && (
              <p className="note">{result.subdomains.note}</p>
            )}
          </>
        )}
      </div>

      <div className="results result-section">
        <h2>Technology Detection</h2>
        <div className="sub-section">
          <h3>Juice Shop</h3>
          <TechList data={result.technologies?.juice_shop} />
        </div>
        <div className="sub-section">
          <h3>DVWA</h3>
          <TechList data={result.technologies?.dvwa} />
        </div>
      </div>

      <div className="results result-section">
        <h2>Vulnerability Scan (Nuclei)</h2>
        <NucleiFindings title="Juice Shop" data={result.nuclei?.nuclei_juice} />
        <NucleiFindings title="DVWA" data={result.nuclei?.nuclei_dvwa} />
      </div>

      <FarkMotoruPanel data={result.fark_motoru} />
    </>
  );
}

function AnalysisPanel({ analysis }) {
  const [agentStepsOpen, setAgentStepsOpen] = useState(false);
  const [openFindings, setOpenFindings] = useState({});

  function toggleFinding(i) {
    setOpenFindings((s) => ({ ...s, [i]: !s[i] }));
  }

  if (!analysis) return null;

  return (
    <div className="results result-section ai-analysis">
      <h2>AI Analysis</h2>
      <div className={`risk-badge ${riskRengi(analysis.genel_risk_seviyesi)}`}>
        Overall Risk: {riskEtiketiEn(analysis.genel_risk_seviyesi)}
      </div>
      <p className="ai-summary">{analysis.ozet}</p>

      <div className="sub-section agent-steps-section">
        <button
          type="button"
          className="collapsible-header"
          onClick={() => setAgentStepsOpen((v) => !v)}
        >
          <h3>{agentStepsOpen ? "▾" : "▸"} Agent Decision Process</h3>
        </button>
        {agentStepsOpen && <AgentKararSureci steps={analysis.agent_karar_sureci} />}
      </div>

      {analysis.bulgular && analysis.bulgular.length > 0 ? (
        analysis.bulgular.map((b, i) => (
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
                        <button className="detail-btn" onClick={() => viewDetail(s.job_id)}>
                          View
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
        <div className="results result-section history-detail">
          <div className="history-detail-header">
            <h2>Scan Detail - {detail?.target || selectedJobId.slice(0, 8)}</h2>
            <button className="detail-btn" onClick={closeDetail}>
              Close
            </button>
          </div>

          {detailLoading && <p className="muted">Loading...</p>}
          {detailError && <p className="status error">{detailError}</p>}

          {detail && (
            <>
              <p className="muted">
                Status: {detail.status} · Created: {formatDateTime(detail.created_at)} ·{" "}
                Finished: {formatDateTime(detail.finished_at)}
              </p>
              <VulnOutput
                result={detail.result}
                subdomainsExpanded={subdomainsExpanded}
                onToggleSubdomains={() => setSubdomainsExpanded((v) => !v)}
              />
              <AnalysisPanel key={selectedJobId} analysis={detail.analysis} />
            </>
          )}
        </div>
      )}
    </section>
  );
}

function formatElapsed(totalSeconds) {
  const m = Math.floor(totalSeconds / 60);
  const s = totalSeconds % 60;
  return `${m}m ${s}s`;
}

function ScanProgressCard({ target, percent, progress, elapsedSec, activeJobId }) {
  const moduleKeys = Object.keys(MODULE_LABELS);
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
          const label = MODULE_LABELS[key];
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
            <span className="sentinel-nav-link">Vulnerabilities</span>
            <span className="sentinel-nav-link">Integrations</span>
            <span className="sentinel-nav-link">Settings</span>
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
            <img src={iconPlus} alt="" />
            <span>New Scan</span>
          </a>
          <span className="sentinel-avatar">
            <img src={iconUser} alt="" />
          </span>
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
    tools: { nmap: true, subdomains: true, tech: true, nuclei: true },
    nmap_profile: "deep",
    nuclei_severity: ["low", "medium", "high", "critical"],
    scope: { include: "", exclude: "" },
  });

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

  const totalModules = Object.keys(MODULE_LABELS).length;

  const startScan = async () => {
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

          const doneCount = Object.values(statusData.progress || {}).filter(
            (s) => s === "done"
          ).length;
          setPercent(Math.round((doneCount / totalModules) * 100));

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
              <button onClick={startScan} disabled={loading}>
                {!loading && <img src={iconPlay} alt="" className="btn-play-icon" />}
                {loading ? "Scanning..." : "Start Scan"}
              </button>
            </div>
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

      <footer className="app-footer">
        <p>Senior Capstone Project - Ikram Irzayev - Computer Engineering</p>
      </footer>
    </div>
  );
}

export default App;