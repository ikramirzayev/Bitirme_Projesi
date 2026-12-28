import { useState, useRef, useEffect } from "react";
import "./App.css";
import iconShield from "./assets/figma/icon-shield.svg";
import iconSearch from "./assets/figma/icon-search.svg";
import iconPlay from "./assets/figma/icon-play.svg";
import iconTarget from "./assets/figma/icon-target.svg";
import iconCheck from "./assets/figma/icon-check.svg";
import iconClock from "./assets/figma/icon-clock.svg";
import iconTag from "./assets/figma/icon-tag.svg";
import { LangProvider, useLang } from "./i18n.jsx";
import { AuthProvider, useAuth, authFetch } from "./auth.jsx";
import LoginPage from "./LoginPage.jsx";

const API_BASE = "http://localhost:8000";

function kullaniciyaGosterilecekHata(err, t) {
  if (err instanceof TypeError) {
    return t("could_not_reach_backend");
  }
  return err.message || t("could_not_reach_backend");
}

const LAB_MODULE_TKEYS = {
  nmap: "mod_nmap",
  subdomains: "mod_subdomains",
  tech_juice: "mod_tech_juice",
  tech_dvwa: "mod_tech_dvwa",
  nuclei_juice: "mod_nuclei_juice",
  nuclei_dvwa: "mod_nuclei_dvwa",
  kesh1fg_juice: "mod_kesh1fg_juice",
  kesh1fg_dvwa: "mod_kesh1fg_dvwa",
  katana_juice: "mod_katana_juice",
  katana_dvwa: "mod_katana_dvwa",
};

const REAL_MODULE_TKEYS = {
  nmap: "mod_nmap",
  subdomains: "mod_subdomains",
  tech_target: "mod_tech_target",
  nuclei_target: "mod_nuclei_target",
  kesh1fg_target: "mod_kesh1fg_target",
  katana_target: "mod_katana_target",
};

const MODULE_TKEYS_BY_MODE = {
  lab: LAB_MODULE_TKEYS,
  real: REAL_MODULE_TKEYS,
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

function durumEtiketi(durum, t) {
  const s = (durum || "").toLowerCase();
  if (s === "open") return t("state_open");
  if (s === "closed") return t("state_closed");
  if (s === "filtered") return t("state_filtered");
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
  const { t } = useLang();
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
        <p className="muted">{data.message || t("nuclei_skipped_default")}</p>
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
        <p className="muted">{t("no_findings")}</p>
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
  const { t } = useLang();
  if (data === undefined) return null;

  if (data === null) {
    return (
      <div className="results result-section">
        <h2>{t("diff_engine_title")}</h2>
        <p className="muted">{t("diff_no_previous")}</p>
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
      <h2>{t("diff_engine_title")}</h2>
      <p className="muted">{t("diff_comparing")}</p>

      <div className="sub-section">
        <h3>{t("nmap_ports_title")}</h3>
        {data.nmap.yeni_acilan_portlar.length === 0 && data.nmap.kapanan_portlar.length === 0 ? (
          <p className="muted">{t("no_port_change")}</p>
        ) : (
          <>
            {data.nmap.yeni_acilan_portlar.length > 0 && (
              <p className="fark-yeni">
                {t("newly_opened_ports")} {data.nmap.yeni_acilan_portlar.join(", ")}
              </p>
            )}
            {data.nmap.kapanan_portlar.length > 0 && (
              <p className="fark-giderilen">
                {t("closed_ports")} {data.nmap.kapanan_portlar.join(", ")}
              </p>
            )}
          </>
        )}
      </div>

      {nucleiBolumleri.map(({ baslik, fark }) => (
        <div className="sub-section" key={baslik}>
          <h3>{t("nuclei_section_title")} {baslik}</h3>
          {!fark || (fark.yeni_bulgular.length === 0 && fark.giderilen_bulgular.length === 0) ? (
            <p className="muted">{t("no_finding_change", { n: fark?.degismeyen_sayisi ?? 0 })}</p>
          ) : (
            <>
              {fark.yeni_bulgular.length > 0 && (
                <div className="fark-liste">
                  <p className="fark-liste-baslik fark-yeni">
                    {t("new_findings", { n: fark.yeni_bulgular.length })}
                  </p>
                  {fark.yeni_bulgular.map((b, i) => (
                    <p key={i} className="fark-liste-item">{b.name || b.template_id}</p>
                  ))}
                </div>
              )}
              {fark.giderilen_bulgular.length > 0 && (
                <div className="fark-liste">
                  <p className="fark-liste-baslik fark-giderilen">
                    {t("findings_no_longer_present", { n: fark.giderilen_bulgular.length })}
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
          <h3>{t("path_discovery_diff_title")} {baslik}</h3>
          {!fark || (fark.yeni_bulgular.length === 0 && fark.giderilen_bulgular.length === 0) ? (
            <p className="muted">{t("no_path_change", { n: fark?.degismeyen_sayisi ?? 0 })}</p>
          ) : (
            <>
              {fark.yeni_bulgular.length > 0 && (
                <div className="fark-liste">
                  <p className="fark-liste-baslik fark-yeni">
                    {t("new_paths", { n: fark.yeni_bulgular.length })}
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
                    {t("paths_no_longer_present", { n: fark.giderilen_bulgular.length })}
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
        <h3>{t("subdomains_diff_title")}</h3>
        <p className="muted">
          {t("newly_seen")} {data.subdomains.yeni_subdomainler.length} ·{" "}
          {t("no_longer_seen")} {data.subdomains.kaybolan_subdomainler.length} ·{" "}
          {t("unchanged")} {data.subdomains.degismeyen_sayisi}
        </p>
      </div>
    </div>
  );
}

const TOOL_TITLE_TKEYS = {
  lookup_cve: "tool_title_cve_lookup",
  run_targeted_nuclei_scan: "tool_title_targeted_nuclei",
};

function AgentKararSureci({ steps }) {
  const { t } = useLang();
  if (!steps || steps.length === 0) {
    return <p className="muted">{t("agent_no_steps")}</p>;
  }
  return (
    <div className="timeline">
      {steps.map((s, i) => {
        const title =
          (s.arac && TOOL_TITLE_TKEYS[s.arac] ? t(TOOL_TITLE_TKEYS[s.arac]) : null) ||
          (s.arac
            ? s.arac.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())
            : t("step_label", { n: s.adim }));
        const isLast = i === steps.length - 1;
        return (
          <div className="timeline-step" key={i}>
            <span className={`timeline-marker ${isLast ? "done" : ""}`}>{s.adim}</span>
            <div className="timeline-header">
              <span className="timeline-title">{title}</span>
            </div>
            <div className="timeline-cols">
              <div className="timeline-col">
                <div className="timeline-col-label">{t("agent_reasoning")}</div>
                <div className="timeline-col-value">
                  {s.girdi_metni}
                  {s.neden ? ` — ${s.neden}` : ""}
                </div>
              </div>
              <div className="timeline-col">
                <div className="timeline-col-label">{t("result_summary")}</div>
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
  const { t } = useLang();
  return (
    <div className="sub-section" style={{ marginTop: label ? undefined : 0 }}>
      {label && <h3>{label}</h3>}
      {data?.error ? (
        <p className="status error">{data.message}</p>
      ) : (data?.technologies || []).length === 0 ? (
        <p className="muted">{t("no_technology")}</p>
      ) : (
        <div className="tech-chip-row">
          {data.technologies.map((tech, i) => (
            <span className="tech-chip" key={i}>
              <span className="tech-chip-dot" />
              {tech.technology}
              {tech.versions && tech.versions.length > 0 ? ` ${tech.versions.join(", ")}` : ""}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

function PathList({ data, label }) {
  const { t } = useLang();
  const found = data?.found || [];
  return (
    <div className="sub-section" style={{ marginTop: label ? undefined : 0 }}>
      {label && <h3>{label}</h3>}
      {data?.error ? (
        <p className="status error">{data.message}</p>
      ) : found.length === 0 ? (
        <p className="muted">{t("no_hidden_paths")}</p>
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

function UrlList({ data, label }) {
  const { t } = useLang();
  const endpoints = data?.endpoints || [];
  return (
    <div className="sub-section" style={{ marginTop: label ? undefined : 0 }}>
      {label && <h3>{label}</h3>}
      {data?.error ? (
        <p className="status error">{data.message}</p>
      ) : endpoints.length === 0 ? (
        <p className="muted">{t("no_crawled_endpoints")}</p>
      ) : (
        <>
          {endpoints.map((e, i) => (
            <div className="bento-row" key={i}>
              <span className="bento-row-name">{e.url}</span>
              <span className="tech-chip" style={{ marginLeft: "0.5rem" }}>
                {e.method}
              </span>
            </div>
          ))}
          {data?.truncated && (
            <p className="muted">{t("crawled_endpoints_truncated")}</p>
          )}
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
  const { t } = useLang();
  if (!result)
    return null;

  const mode = result._meta?.mode || "lab";
  const realTargetLabel = result._meta?.target || t("target_label");

  const allSubdomains = result.subdomains?.subdomains || [];
  const visibleSubdomains = subdomainsExpanded
    ? allSubdomains
    : allSubdomains.slice(0, 3);

  const nmapPorts = getPortsArray(result.nmap);

  return (
    <>
      <div className="results result-section">
        <h2>{t("port_discovery_title")}</h2>
        <p className="bento-card-desc" style={{ marginBottom: "0.8rem" }}>
          {t("port_discovery_desc")}
        </p>
        {result.nmap?.error ? (
          <p className="status error">{result.nmap.message}</p>
        ) : (
          <>
            <table className="host-card">
              <thead>
                <tr>
                  <th>{t("th_port")}</th>
                  <th>{t("th_status")}</th>
                  <th>{t("th_service")}</th>
                  <th>{t("th_details")}</th>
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
                        {durumEtiketi(stateRaw, t)}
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
                <p className="muted">{t("no_port_data")}</p>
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
            <h2>{t("discovered_subdomains")}</h2>
            <span className="bento-card-count">
              {t("of_visible", { n: visibleSubdomains.length, m: allSubdomains.length })}
            </span>
          </div>
          <p className="bento-card-desc">{t("dns_correlation_desc")}</p>
          {result.subdomains?.error ? (
            <p className="status error">{result.subdomains.message}</p>
          ) : allSubdomains.length === 0 ? (
            <p className="muted">{t("no_subdomains")}</p>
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
                    ? t("show_less")
                    : t("show_all_subdomains", { n: allSubdomains.length })}
                </button>
              )}
              {result.subdomains?.note && <p className="note">{result.subdomains.note}</p>}
            </>
          )}
        </div>

        <div className="bento-card">
          <div className="bento-card-header">
            <h2>{t("technology_stack")}</h2>
          </div>
          <p className="bento-card-desc">{t("tech_stack_desc")}</p>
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
            <h2>{t("discovered_paths")}</h2>
          </div>
          <p className="bento-card-desc">{t("discovered_paths_desc")}</p>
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

        <div className="bento-card">
          <div className="bento-card-header">
            <h2>{t("crawled_endpoints")}</h2>
          </div>
          <p className="bento-card-desc">{t("crawled_endpoints_desc")}</p>
          {mode === "real" ? (
            <>
              <UrlList data={result.katana?.target} label={realTargetLabel} />
              {Object.entries(result.katana?.subdomains || {}).map(([host, data]) => (
                <UrlList key={host} data={data} label={host} />
              ))}
            </>
          ) : (
            <>
              <UrlList data={result.katana?.juice_shop} label="Juice Shop" />
              <UrlList data={result.katana?.dvwa} label="DVWA" />
            </>
          )}
        </div>
      </div>

      <div className="results result-section">
        <h2>{t("security_findings")}</h2>
        <p className="bento-card-desc" style={{ marginBottom: "0.8rem" }}>
          {t("security_findings_desc")}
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
  const { t } = useLang();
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
        {riskEtiketiEn(analysis.genel_risk_seviyesi)} {t("risk_detected_suffix")}
      </div>
      <h2 className="ai-analysis-title">{t("intelligence_title")}</h2>
      <p className="ai-summary">{analysis.ozet}</p>

      <div className="stat-tile-row">
        <div className="stat-tile">
          <span className="stat-tile-label">{t("host_endpoint")}</span>
          <span className="stat-tile-value" style={{ fontSize: "0.95rem" }}>
            {meta?.target || "-"}
          </span>
        </div>
        <div className="stat-tile">
          <span className="stat-tile-label">{t("primary_concern")}</span>
          <span className="stat-tile-value" style={{ fontSize: "0.95rem" }}>
            {topFinding ? topFinding.baslik : t("none_identified")}
          </span>
        </div>
        <div className="stat-tile">
          <span className="stat-tile-label">{t("findings_reviewed")}</span>
          <span className="stat-tile-value">{meta?.findingsCount ?? bulgular.length}</span>
        </div>
        <div className="stat-tile">
          <span className="stat-tile-label">{t("analysis_duration")}</span>
          <span className="stat-tile-value">{meta?.durationLabel || "-"}</span>
        </div>
      </div>

      {actionable.length > 0 && (
        <div className="sub-section">
          <h3>{t("prioritized_actions")}</h3>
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
        <h3>{t("agent_decision_process")}</h3>
        <p className="muted" style={{ marginTop: "-0.3rem" }}>
          {t("agent_decision_desc")}
        </p>
        <AgentKararSureci steps={analysis.agent_karar_sureci} />
      </div>

      <div className="sub-section">
        <h3>{t("detailed_findings")}</h3>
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
                {openFindings[i] ? t("hide_details") : t("view_details")}
              </button>
              {openFindings[i] && (
                <>
                  <p className="finding-why">
                    <b>{t("why_it_matters")}</b> {b.neden_onemli}
                  </p>
                  <p className="finding-action">
                    <b>{t("recommended_action")}</b> {b.onerilen_aksiyon}
                  </p>
                </>
              )}
            </div>
          ))
        ) : (
          <p className="muted">{t("no_significant_findings")}</p>
        )}
      </div>
    </div>
  );
}

function ScanHistoryPanel() {
  const { t, lang } = useLang();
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
    // Re-fetch the open scan's detail whenever the language toggle changes,
    // so switching to TR translates its findings/analysis without having
    // to close and reopen it.
    if (selectedJobId) viewDetail(selectedJobId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lang]);

  useEffect(() => {
    let cancelled = false;

    async function loadScans() {
      setListLoading(true);
      setListError(null);
      try {
        const res = await authFetch(`${API_BASE}/scans`);
        if (!res.ok) throw new Error(t("could_not_load_history"));
        const data = await res.json();
        const sorted = [...data].sort(
          (a, b) => new Date(b.created_at) - new Date(a.created_at)
        );
        if (!cancelled) setScans(sorted);
      } catch (err) {
        if (!cancelled) setListError(kullaniciyaGosterilecekHata(err, t));
      } finally {
        if (!cancelled) setListLoading(false);
      }
    }

    loadScans();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function viewDetail(jobId) {
    setSelectedJobId(jobId);
    setDetail(null);
    setDetailError(null);
    setSubdomainsExpanded(false);
    setDetailLoading(true);
    try {
      const res = await authFetch(`${API_BASE}/scans/${jobId}?lang=${lang}`);
      if (!res.ok) {
        const errBody = await res.json();
        throw new Error(errBody.detail || t("could_not_load_detail"));
      }
      const data = await res.json();
      setDetail(data);
    } catch (err) {
      setDetailError(kullaniciyaGosterilecekHata(err, t));
    } finally {
      setDetailLoading(false);
    }
  }

  function closeDetail() {
    setSelectedJobId(null);
    setDetail(null);
    setDetailError(null);
  }

  // The PDF endpoint requires the same bearer token as everything else now,
  // so a plain <a href> can't be used for it (the browser's top-level
  // navigation sends no Authorization header). Fetch it as a blob instead
  // and trigger the download through a throwaway <a>/object URL.
  async function downloadPdf(jobId, pdfLang, onError) {
    try {
      const res = await authFetch(`${API_BASE}/scans/${jobId}/report.pdf?lang=${pdfLang}`);
      if (!res.ok) throw new Error(t("could_not_load_detail"));
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sentinel-report-${jobId.slice(0, 8)}-${pdfLang}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      onError(kullaniciyaGosterilecekHata(err, t));
    }
  }

  return (
    <section className="history-wrap">
      <div className="results result-section">
        <h2>{t("scan_history_title")}</h2>

        {listLoading && <p className="muted">{t("loading_history")}</p>}
        {listError && <p className="status error">{listError}</p>}

        {!listLoading && !listError && (
          scans.length === 0 ? (
            <p className="muted">{t("no_scans_yet")}</p>
          ) : (
            <table className="host-card history-table">
              <thead>
                <tr>
                  <th>{t("th_target")}</th>
                  <th>{t("th_status")}</th>
                  <th>{t("th_created")}</th>
                  <th>{t("th_finished")}</th>
                  <th>{t("th_jobid")}</th>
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
                          {detailLoading && selectedJobId === s.job_id
                            ? t("loading_btn")
                            : t("view_btn")}
                        </button>
                        {s.status === "finished" && (
                          <>
                            <button
                              type="button"
                              className="detail-btn"
                              onClick={() => downloadPdf(s.job_id, "en", setListError)}
                            >
                              {t("pdf_btn")} (EN)
                            </button>
                            <button
                              type="button"
                              className="detail-btn"
                              onClick={() => downloadPdf(s.job_id, "tr", setListError)}
                            >
                              {t("pdf_btn")} (TR)
                            </button>
                          </>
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
              <p className="muted">{t("loading")}</p>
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
              durationLabel = formatElapsed(secs, lang);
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
                        ? t("audit_completed_in", { dur: durationLabel })
                        : `${t("status_colon")} ${detail.status}`}
                      {" • "}
                      {t("automated_recon_profile")}
                    </p>
                    <div className="scan-hero-meta">
                      <span>{formatDateTime(detail.created_at)}</span>
                      <span>
                        {portCount} {t("open_ports_suffix", { plural: portCount === 1 ? "" : "s" })} •{" "}
                        {subCount} {t("subdomains_suffix", { plural: subCount === 1 ? "" : "s" })}
                      </span>
                    </div>
                  </div>
                  <div className="scan-hero-actions">
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => downloadPdf(selectedJobId, "en", setDetailError)}
                    >
                      {t("export_pdf")} (EN)
                    </button>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => downloadPdf(selectedJobId, "tr", setDetailError)}
                    >
                      {t("export_pdf")} (TR)
                    </button>
                    <button type="button" className="btn-secondary" onClick={closeDetail}>
                      {t("close_btn")}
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
  const { t } = useLang();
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
        const res = await authFetch(`${API_BASE}/vulnerabilities`);
        if (!res.ok) throw new Error(t("could_not_load_vulns"));
        const json = await res.json();
        if (!cancelled) setData(json);
      } catch (err) {
        if (!cancelled) setError(kullaniciyaGosterilecekHata(err, t));
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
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
        <h2>{t("vulnerabilities_title")}</h2>
        <p className="muted">{t("vulnerabilities_desc")}</p>

        <div className="panel-filters">
          <input
            type="text"
            className="settings-input"
            placeholder={t("search_placeholder")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <select
            className="settings-select"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
          >
            <option value="all">{t("all_severities")}</option>
            <option value="critical">{t("critical")}</option>
            <option value="high">{t("high")}</option>
            <option value="medium">{t("medium")}</option>
            <option value="low">{t("low")}</option>
            <option value="info">{t("info")}</option>
            <option value="unknown">{t("unknown")}</option>
          </select>
        </div>

        {loading && <p className="muted">{t("loading")}</p>}
        {error && <p className="status error">{error}</p>}

        {!loading && !error && (
          findings.length === 0 ? (
            <p className="muted">
              {data && data.count === 0
                ? t("no_findings_yet_run_scan")
                : t("no_findings_match_filter")}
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
  const { t, lang } = useLang();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const res = await authFetch(`${API_BASE}/integrations?lang=${lang}`);
        if (!res.ok) throw new Error(t("could_not_load_integrations"));
        const json = await res.json();
        if (!cancelled) setData(json);
      } catch (err) {
        if (!cancelled) setError(kullaniciyaGosterilecekHata(err, t));
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lang]);

  const rows = data
    ? [
        { label: "Nmap", info: data.nmap },
        { label: "Nuclei", info: data.nuclei },
        { label: "Katana", info: data.katana },
        { label: "Sublist3r", info: data.sublist3r },
        { label: t("integ_anthropic"), info: data.anthropic_api },
        { label: t("integ_nvd"), info: data.nvd_cve_lookup },
      ]
    : [];

  return (
    <section className="history-wrap">
      <div className="results result-section">
        <h2>{t("integrations_title")}</h2>
        <p className="muted">{t("integrations_desc")}</p>

        {loading && <p className="muted">{t("loading")}</p>}
        {error && <p className="status error">{error}</p>}

        {!loading && !error && (
          <table className="host-card history-table">
            <thead>
              <tr>
                <th>{t("th_component")}</th>
                <th>{t("th_status")}</th>
                <th>{t("th_details2")}</th>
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
                        {ok ? t("ok_label") : t("missing_label")}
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
  const { t } = useLang();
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
        const res = await authFetch(`${API_BASE}/settings`);
        if (!res.ok) throw new Error(t("could_not_load_settings"));
        const json = await res.json();
        if (!cancelled) setForm(json);
      } catch (err) {
        if (!cancelled) setError(kullaniciyaGosterilecekHata(err, t));
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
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
      const res = await authFetch(`${API_BASE}/settings`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(form),
      });
      if (!res.ok) {
        const errBody = await res.json();
        throw new Error(errBody.detail || t("could_not_save_settings"));
      }
      const saved = await res.json();
      setForm(saved);
      setSaveMessage(t("settings_saved"));
      if (onSaved) onSaved(saved);
    } catch (err) {
      setError(kullaniciyaGosterilecekHata(err, t));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="history-wrap">
      <div className="results result-section">
        <h2>{t("settings_title")}</h2>
        <p className="muted">{t("settings_desc")}</p>

        {loading && <p className="muted">{t("loading")}</p>}
        {error && <p className="status error">{error}</p>}

        {!loading && form && (
          <>
            <div className="settings-group">
              <h4>{t("default_nmap_depth")}</h4>
              <select
                className="settings-select"
                value={form.default_nmap_profile}
                onChange={(e) => setForm((f) => ({ ...f, default_nmap_profile: e.target.value }))}
              >
                <option value="quick">{t("quick")}</option>
                <option value="standard">{t("standard")}</option>
                <option value="deep">{t("deep")}</option>
              </select>
            </div>

            <div className="settings-group">
              <h4>{t("default_nuclei_risk")}</h4>
              {["info", "low", "medium", "high", "critical"].map((level) => (
                <label className="settings-checkbox" key={level}>
                  <input
                    type="checkbox"
                    checked={form.default_nuclei_severity.includes(level)}
                    onChange={() => toggleSeverity(level)}
                  />
                  {t(level)}
                </label>
              ))}
            </div>

            <div className="settings-group">
              <h4>{t("report_branding")}</h4>
              <label className="settings-label">
                {t("company_name_label")}
                <input
                  type="text"
                  className="settings-input"
                  value={form.report_company_name || ""}
                  onChange={(e) => setForm((f) => ({ ...f, report_company_name: e.target.value }))}
                  placeholder={t("company_name_placeholder")}
                />
              </label>
              <label className="settings-label">
                {t("prepared_by_label")}
                <input
                  type="text"
                  className="settings-input"
                  value={form.report_prepared_by || ""}
                  onChange={(e) => setForm((f) => ({ ...f, report_prepared_by: e.target.value }))}
                  placeholder={t("prepared_by_placeholder")}
                />
              </label>
            </div>

            <div className="panel-filters">
              <button type="button" className="detail-btn" onClick={save} disabled={saving}>
                {saving ? t("saving") : t("save_settings")}
              </button>
              {saveMessage && <span className="muted">{saveMessage}</span>}
            </div>
          </>
        )}
      </div>
    </section>
  );
}

function formatElapsed(totalSeconds, lang) {
  const m = Math.floor(totalSeconds / 60);
  const s = totalSeconds % 60;
  if (lang === "tr") return `${m}dk ${s}sn`;
  return `${m}m ${s}s`;
}

function ScanProgressCard({ target, percent, progress, elapsedSec, activeJobId, mode }) {
  const { t, lang } = useLang();
  const moduleTkeys = MODULE_TKEYS_BY_MODE[mode] || LAB_MODULE_TKEYS;
  const moduleKeys = Object.keys(moduleTkeys);
  const doneCount = moduleKeys.filter((k) => progress[k] === "done").length;
  const firstPendingIndex = moduleKeys.findIndex((k) => progress[k] !== "done");

  return (
    <section className="scan-progress-wrap">
      <div className="progress-top-card">
        <div className="progress-meta-row">
          <div className="progress-meta-live">
            <span className="live-dot" />
            <span className="live-label">{t("active_scan")}</span>
          </div>
          <div className="progress-meta-right">
            <span className="meta-item">
              <span className="meta-key">{t("target_label")}</span>
              <span className="meta-value-chip">{target}</span>
            </span>
            <span className="meta-sep">•</span>
            <span className="meta-item">
              <span className="meta-key">{t("elapsed_time_label")}</span>
              <span className="meta-value">{formatElapsed(elapsedSec, lang)}</span>
            </span>
          </div>
        </div>

        <div className="progress-gauge">
          <div className="progress-gauge-row">
            <span className="progress-gauge-label">{t("scan_workflow")}</span>
            <span className="progress-gauge-percent">{percent}%</span>
          </div>
          <div className="progress-bar-track">
            <div className="progress-bar-fill" style={{ width: `${percent}%` }} />
          </div>
        </div>

        <div className="progress-footnote">
          <span className="footnote-left">
            <img src={iconTag} alt="" />
            {t("job_id_label")} {activeJobId ? activeJobId.slice(0, 8) : "-"}
          </span>
          <span className="footnote-right">
            {doneCount} / {moduleKeys.length} {t("modules_completed_suffix")}
          </span>
        </div>
      </div>

      <div className="module-checklist">
        {moduleKeys.map((key, i) => {
          const label = t(moduleTkeys[key]);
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
                      ? t("module_completed")
                      : status === "running"
                      ? t("module_running")
                      : t("module_waiting")}
                  </p>
                </div>
              </div>
              <span className={`module-pill module-pill-${status}`}>
                {status === "done" ? t("done_label") : status === "running" ? t("running_label") : t("waiting_label")}
              </span>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function SentinelHeader({ view, onNavigate }) {
  const { t, lang, setLang } = useLang();
  const { logout } = useAuth();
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
            <span>{t("brand_name")}</span>
          </a>
          <nav className="sentinel-nav">
            <button
              type="button"
              className={`sentinel-nav-link sentinel-nav-btn ${view === "scan" ? "active" : ""}`}
              onClick={() => onNavigate("scan")}
            >
              {t("nav_overview")}
            </button>
            <button
              type="button"
              className={`sentinel-nav-link sentinel-nav-btn ${view === "history" ? "active" : ""}`}
              onClick={() => onNavigate("history")}
            >
              {t("nav_scans")}
            </button>
            <button
              type="button"
              className={`sentinel-nav-link sentinel-nav-btn ${view === "vulnerabilities" ? "active" : ""}`}
              onClick={() => onNavigate("vulnerabilities")}
            >
              {t("nav_vulnerabilities")}
            </button>
            <button
              type="button"
              className={`sentinel-nav-link sentinel-nav-btn ${view === "integrations" ? "active" : ""}`}
              onClick={() => onNavigate("integrations")}
            >
              {t("nav_integrations")}
            </button>
            <button
              type="button"
              className={`sentinel-nav-link sentinel-nav-btn ${view === "settings" ? "active" : ""}`}
              onClick={() => onNavigate("settings")}
            >
              {t("nav_settings")}
            </button>
          </nav>
        </div>
        <div className="sentinel-header-right">
          <div className="lang-toggle" role="group" aria-label="Language">
            <button
              type="button"
              className={`lang-toggle-btn ${lang === "en" ? "active" : ""}`}
              onClick={() => setLang("en")}
            >
              EN
            </button>
            <button
              type="button"
              className={`lang-toggle-btn ${lang === "tr" ? "active" : ""}`}
              onClick={() => setLang("tr")}
            >
              TR
            </button>
          </div>
          <a
            className="sentinel-new-scan-btn"
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              onNavigate("scan");
            }}
          >
            <span>{t("new_scan")}</span>
          </a>
          <button type="button" className="btn-secondary logout-btn" onClick={logout}>
            {t("logout")}
          </button>
        </div>
      </div>
    </header>
  );
}

function AppInner() {
  const { t, lang } = useLang();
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
    tools: { nmap: true, subdomains: true, tech: true, nuclei: true, kesh1fg: true, katana: true },
    nmap_profile: "deep",
    nuclei_severity: ["low", "medium", "high", "critical"],
    scope: { include: "", exclude: "" },
  });

  useEffect(() => {
    let cancelled = false;
    async function loadDefaults() {
      try {
        const res = await authFetch(`${API_BASE}/settings`);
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
    MODULE_TKEYS_BY_MODE[settings.mode] || LAB_MODULE_TKEYS
  ).length;

  const isRealModeBlocked = settings.mode === "real" && !settings.authorized;

  const startScan = async () => {
    if (isRealModeBlocked) {
      setError(t("auth_required_error"));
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
      const startRes = await authFetch(`${API_BASE}/scan`, {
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
        throw new Error(errBody.detail || t("could_not_start_scan"));
      }

      const { job_id } = await startRes.json();
      setActiveJobId(job_id);

      const intervalId = setInterval(async () => {
        try {
          setElapsedSec(Math.round((Date.now() - scanStartRef.current) / 1000));

          const statusRes = await authFetch(`${API_BASE}/scan/status/${job_id}?lang=${lang}`);
          if (!statusRes.ok) {
            clearInterval(intervalId);
            setLoading(false);
            setError(t("could_not_retrieve_status"));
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
            MODULE_TKEYS_BY_MODE[settings.mode] || LAB_MODULE_TKEYS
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
            setError(statusData.error || t("scan_error_generic"));
          }
        } catch (pollErr) {
          clearInterval(intervalId);
          setLoading(false);
          setError(kullaniciyaGosterilecekHata(pollErr, t));
        }
      }, 1200);
    } catch (err) {
      setLoading(false);
      setError(kullaniciyaGosterilecekHata(err, t));
    }
  };

  const runAnalysis = async () => {
    if (!lastJobId) return;
    setAnalysisLoading(true);
    setAnalysisError(null);
    setAnalysis(null);
    try {
      const analyzeRes = await authFetch(`${API_BASE}/analyze/${lastJobId}?lang=${lang}`, {
        method: "POST",
      });
      if (!analyzeRes.ok) {
        const errBody = await analyzeRes.json();
        throw new Error(errBody.detail || t("analysis_failed"));
      }
      const analyzeData = await analyzeRes.json();
      setAnalysis(analyzeData);
    } catch (analyzeErr) {
      setAnalysisError(kullaniciyaGosterilecekHata(analyzeErr, t));
    } finally {
      setAnalysisLoading(false);
    }
  };

  useEffect(() => {
    // Re-run the AI analysis in the new language whenever the toggle
    // changes, as long as one has already been generated for this scan -
    // otherwise switching to TR after analyzing in EN would leave the
    // executive summary/findings/decision steps stuck in English.
    if (analysis && lastJobId) runAnalysis();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lang]);

  useEffect(() => {
    // Likewise, re-fetch the just-finished scan's own result (the Security
    // Findings panel's nuclei/kesh1fg finding descriptions) in the new
    // language - this is the result already shown on screen, not the
    // separate AI analysis above.
    if (!lastJobId || !result) return;
    let cancelled = false;
    authFetch(`${API_BASE}/scan/status/${lastJobId}?lang=${lang}`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!cancelled && data && data.result) setResult(data.result);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lang]);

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
            <h1>{t("hero_title")}</h1>
            <p className="subtitle">{t("hero_subtitle")}</p>

            <div className="scan-controls">
              <div className="scan-input-wrap">
                <img src={iconSearch} alt="" className="scan-input-icon" />
                <input
                  type="text"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder={t("target_placeholder")}
                  disabled={loading}
                />
              </div>
              <button onClick={startScan} disabled={loading || isRealModeBlocked}>
                {!loading && <img src={iconPlay} alt="" className="btn-play-icon" />}
                {loading ? t("scanning") : t("start_scan")}
              </button>
            </div>
            {isRealModeBlocked && (
              <p className="status error mode-blocked-hint">{t("real_mode_blocked")}</p>
            )}
            <div className="settings-block">
              <button
                type="button"
                className="settings-toggle"
                onClick={() => setSettingsOpen((v) => !v)}
              >
                {settingsOpen ? "▾" : "▸"} {t("advanced_settings")}
              </button>

              {settingsOpen && (
                <div className="settings-panel">
                  <div className="settings-group">
                    <h4>{t("scan_mode_title")}</h4>
                    <label className="settings-radio">
                      <input
                        type="radio"
                        name="scan-mode"
                        checked={settings.mode === "lab"}
                        onChange={() =>
                          setSettings((s) => ({ ...s, mode: "lab" }))
                        }
                      />
                      {t("lab_mode_label")}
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
                      {t("real_mode_label")}
                    </label>
                  </div>

                  {settings.mode === "real" && (
                    <div className="settings-group settings-group-warning">
                      <h4>{t("auth_required_title")}</h4>
                      <label className="settings-checkbox">
                        <input
                          type="checkbox"
                          checked={settings.authorized}
                          onChange={() =>
                            setSettings((s) => ({ ...s, authorized: !s.authorized }))
                          }
                        />
                        {t("auth_checkbox_label")}
                      </label>
                      <p className="settings-warning-text">{t("auth_warning_text")}</p>
                    </div>
                  )}

                  <div className="settings-group">
                    <h4>{t("tools_title")}</h4>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.nmap} onChange={() => toggleTool("nmap")} />
                      {t("tool_nmap")}
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.subdomains} onChange={() => toggleTool("subdomains")} />
                      {t("tool_subdomains")}
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.tech} onChange={() => toggleTool("tech")} />
                      {t("tool_tech")}
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.nuclei} onChange={() => toggleTool("nuclei")} />
                      {t("tool_nuclei")}
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.kesh1fg} onChange={() => toggleTool("kesh1fg")} />
                      {t("tool_kesh1fg")}
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" checked={settings.tools.katana} onChange={() => toggleTool("katana")} />
                      {t("tool_katana")}
                    </label>
                  </div>

                  <div className={`settings-group ${!settings.tools.nmap ? "settings-group-disabled" : ""}`}>
                    <h4>{t("nmap_depth_title")}</h4>
                    <select
                      className="settings-select"
                      value={settings.nmap_profile}
                      disabled={!settings.tools.nmap}
                      onChange={(e) => setSettings((s) => ({ ...s, nmap_profile: e.target.value }))}
                    >
                      <option value="quick">{t("quick")}</option>
                      <option value="standard">{t("standard")}</option>
                      <option value="deep">{t("deep")}</option>
                    </select>
                  </div>

                  <div className={`settings-group ${!settings.tools.nuclei ? "settings-group-disabled" : ""}`}>
                    <h4>{t("nuclei_risk_title")}</h4>
                    <label className="settings-checkbox">
                      <input type="checkbox" disabled={!settings.tools.nuclei} checked={settings.nuclei_severity.includes("low")} onChange={() => toggleSeverity("low")} />
                      {t("low")}
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" disabled={!settings.tools.nuclei} checked={settings.nuclei_severity.includes("medium")} onChange={() => toggleSeverity("medium")} />
                      {t("medium")}
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" disabled={!settings.tools.nuclei} checked={settings.nuclei_severity.includes("high")} onChange={() => toggleSeverity("high")} />
                      {t("high")}
                    </label>
                    <label className="settings-checkbox">
                      <input type="checkbox" disabled={!settings.tools.nuclei} checked={settings.nuclei_severity.includes("critical")} onChange={() => toggleSeverity("critical")} />
                      {t("critical")}
                    </label>
                  </div>

                  <div className="settings-group">
                    <h4>{t("scope_title")}</h4>
                    <label className="settings-label">
                      {t("scope_include_label")}
                      <input
                        type="text"
                        className="settings-input"
                        value={settings.scope.include}
                        onChange={(e) => setSettings((s) => ({ ...s, scope: { ...s.scope, include: e.target.value } }))}
                        placeholder={t("scope_include_placeholder")}
                      />
                    </label>
                    <label className="settings-label">
                      {t("scope_exclude_label")}
                      <input
                        type="text"
                        className="settings-input"
                        value={settings.scope.exclude}
                        onChange={(e) => setSettings((s) => ({ ...s, scope: { ...s.scope, exclude: e.target.value } }))}
                        placeholder={t("scope_exclude_placeholder")}
                      />
                    </label>
                  </div>
                </div>
              )}
            </div>
            <div className="scan-hero-tags">
              <span><i /> {t("tag_ipv4")}</span>
              <span><i /> {t("tag_domain")}</span>
              <span><i /> {t("tag_docker")}</span>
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
                {analysisLoading ? t("analyzing") : t("run_ai_analysis")}
              </button>
            </div>
          )}

          {analysisError && (
            <p className="status error">{t("ai_analysis_prefix")} {analysisError}</p>
          )}

          <AnalysisPanel key={lastJobId || "none"} analysis={analysis} />
        </>
      )}

    </div>
  );
}

function Gate() {
  const { isAuthenticated } = useAuth();
  return isAuthenticated ? <AppInner /> : <LoginPage />;
}

function App() {
  return (
    <LangProvider>
      <AuthProvider>
        <Gate />
      </AuthProvider>
    </LangProvider>
  );
}

export default App;
