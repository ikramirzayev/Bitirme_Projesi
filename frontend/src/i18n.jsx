import { createContext, useContext, useState, useCallback } from "react";

export const TRANSLATIONS = {
  en: {
    nav_overview: "Overview",
    nav_scans: "Scans",
    nav_vulnerabilities: "Vulnerabilities",
    nav_integrations: "Integrations",
    nav_settings: "Settings",
    new_scan: "New Scan",
    brand_name: "Sentinel",

    login_title: "Sign in to Sentinel",
    login_subtitle: "Enter the admin credentials to access the pentest console.",
    login_username_label: "Username",
    login_password_label: "Password",
    login_submit: "Sign In",
    login_submitting: "Signing in...",
    login_error_generic: "Could not sign in. Please try again.",
    login_error_invalid: "Incorrect username or password.",
    logout: "Log Out",

    hero_title: "New Security Scan",
    hero_subtitle:
      "Enter a target for automated recon with Nmap, Sublist3r, Wappalyzer and Nuclei, plus AI-powered findings from Claude.",
    target_placeholder: "e.g. 127.0.0.1 or api.example.com",
    start_scan: "Start Scan",
    scanning: "Scanning...",
    real_mode_blocked:
      "Real-target mode selected - please confirm authorization in Advanced Settings before starting.",
    advanced_settings: "Advanced Settings",

    scan_mode_title: "Scan Mode",
    lab_mode_label: "Lab (isolated Juice Shop / DVWA environment)",
    real_mode_label: "Real Target (scan the target entered above)",

    auth_required_title: "Authorization Required",
    auth_checkbox_label:
      "I confirm I am authorized to test this target (e.g. it is in a bug bounty program's scope, or it is my own server).",
    auth_warning_text:
      "Scanning a target without authorization may be illegal. Real-target scans also use gentler default settings (lower concurrency and request rate) than the lab mode.",

    tools_title: "Tools to Use in Scan",
    tool_nmap: "Nmap (Port Scan)",
    tool_subdomains: "Subdomain Scan",
    tool_tech: "Technology Detection",
    tool_nuclei: "Nuclei (Vulnerability Scan)",
    tool_kesh1fg: "Path Discovery (kesh1fg)",
    tool_katana: "Web Crawling (Katana)",

    nmap_depth_title: "Nmap Scan Depth",
    quick: "Quick",
    standard: "Standard",
    deep: "Deep",

    nuclei_risk_title: "Nuclei Risk Level",
    low: "Low",
    medium: "Medium",
    high: "High",
    critical: "Critical",
    info: "Info",
    unknown: "Unknown",

    scope_title: "Scope Filter",
    scope_include_label: "Include (comma-separated, e.g. *.internal.com)",
    scope_include_placeholder: "leave empty to include everything",
    scope_exclude_label: "Exclude (comma-separated, e.g. test.*)",
    scope_exclude_placeholder: "can be left empty",

    tag_ipv4: "IPv4 / IPv6",
    tag_domain: "Domain / Hostname",
    tag_docker: "Docker Targets",

    active_scan: "ACTIVE SCAN",
    elapsed_time_label: "Elapsed time:",
    target_label: "Target:",
    scan_workflow: "Scan Workflow",
    job_id_label: "Job ID:",
    modules_completed_suffix: "modules completed",

    module_completed: "Completed",
    module_running: "Running...",
    module_waiting: "Waiting",
    done_label: "Done",
    running_label: "Running",
    waiting_label: "Waiting",

    port_discovery_title: "Port Discovery & Services",
    port_discovery_desc: "Discovered listening endpoints detected via the port scan.",
    th_port: "Port",
    th_status: "Status",
    th_service: "Service",
    th_details: "Details",
    no_port_data: "No port data found, or the field names don't match.",
    state_open: "Open",
    state_closed: "Closed",
    state_filtered: "Filtered",

    discovered_subdomains: "Discovered Subdomains",
    of_visible: "{n} of {m} visible",
    dns_correlation_desc: "DNS record correlation mapped to this host instance.",
    no_subdomains: "No subdomains were found.",
    show_less: "Show Less",
    show_all_subdomains: "Show all {n} subdomains",

    technology_stack: "Technology Stack",
    tech_stack_desc: "Signatures verified against passive runtime fingerprinting.",
    no_technology: "No technology detected.",

    discovered_paths: "Discovered Paths",
    discovered_paths_desc:
      "Hidden directories/files found via baseline-calibrated path probing (kesh1fg).",
    no_hidden_paths: "No hidden paths were found.",

    crawled_endpoints: "Crawled Endpoints",
    crawled_endpoints_desc: "Pages and links discovered by crawling the target (Katana).",
    no_crawled_endpoints: "No endpoints were discovered.",
    crawled_endpoints_truncated: "List truncated - more endpoints were found than shown here.",

    security_findings: "Security Findings",
    security_findings_desc: "Automated template rule evaluations, ordered by priority.",
    nuclei_skipped_default: "Nuclei was skipped for this scan - no findings to show.",
    no_findings: "No findings.",

    diff_engine_title: "Diff Engine (Change Analysis)",
    diff_no_previous:
      "No previously completed scan was found for this target - no comparison could be made. The next scan will be compared against this one.",
    diff_comparing: "This scan is being compared against the previous scan of the same target.",
    nmap_ports_title: "Nmap Ports",
    no_port_change: "No change in port status.",
    newly_opened_ports: "Newly opened ports:",
    closed_ports: "Closed ports:",
    nuclei_section_title: "Nuclei -",
    no_finding_change: "No change in findings ({n} findings unchanged).",
    new_findings: "New findings ({n})",
    findings_no_longer_present: "Findings no longer present ({n})",
    path_discovery_diff_title: "Path Discovery (kesh1fg) -",
    no_path_change: "No change in discovered paths ({n} unchanged).",
    new_paths: "New paths ({n})",
    paths_no_longer_present: "Paths no longer present ({n})",
    subdomains_diff_title: "Subdomains",
    newly_seen: "Newly seen:",
    no_longer_seen: "No longer seen:",
    unchanged: "Unchanged:",

    agent_no_steps:
      "The agent reviewed the initial scan results directly and did not need to run any additional investigative tool calls (such as CVE lookups or targeted re-scans) to reach its conclusions.",
    agent_reasoning: "Agent Reasoning",
    result_summary: "Result Summary",
    step_label: "Step {n}",

    intelligence_title: "Intelligence & Executive Summary",
    risk_detected_suffix: "Risk Detected",
    host_endpoint: "Host Endpoint",
    primary_concern: "Primary Concern",
    none_identified: "None identified",
    findings_reviewed: "Findings Reviewed",
    analysis_duration: "Analysis Duration",

    prioritized_actions: "Prioritized Remediation Actions",
    agent_decision_process: "Agent Decision Process",
    agent_decision_desc:
      "A step-by-step trace of how the agent investigated the target and made decisions.",
    detailed_findings: "Detailed Findings",
    hide_details: "Hide Details \u25be",
    view_details: "View Details \u25b8",
    why_it_matters: "Why it matters:",
    recommended_action: "Recommended action:",
    no_significant_findings: "No significant findings were reported.",

    scan_history_title: "Scan History",
    loading_history: "Loading scan history...",
    no_scans_yet: "No scans yet.",
    th_target: "Target",
    th_created: "Created At",
    th_finished: "Finished At",
    th_jobid: "Job ID",
    view_btn: "View",
    loading_btn: "Loading...",
    pdf_btn: "PDF",

    loading: "Loading...",
    audit_completed_in: "Audit completed in {dur}",
    status_colon: "Status:",
    automated_recon_profile: "Automated reconnaissance profile",
    open_ports_suffix: "open port{plural}",
    subdomains_suffix: "subdomain{plural}",
    export_pdf: "Export PDF",
    close_btn: "Close",

    vulnerabilities_title: "Vulnerabilities",
    vulnerabilities_desc:
      "Aggregated Nuclei findings across every completed scan (lab and real-target alike).",
    search_placeholder: "Search by name, target or CVE...",
    all_severities: "All severities",
    no_findings_yet_run_scan: "No findings yet - run a scan first.",
    no_findings_match_filter: "No findings match the current filter.",

    integrations_title: "Integrations",
    integrations_desc:
      "This project doesn't connect to third-party SaaS tools - this page instead shows whether the external tools and services the scanning engine depends on are installed and reachable.",
    th_component: "Component",
    th_details2: "Details",
    ok_label: "OK",
    missing_label: "MISSING",
    integ_anthropic: "Anthropic API (Claude AI analysis)",
    integ_nvd: "NVD CVE Lookup",

    settings_title: "Settings",
    settings_desc:
      "Defaults applied to every new scan, and the branding used on generated PDF reports.",
    default_nmap_depth: "Default Nmap Scan Depth",
    default_nuclei_risk: "Default Nuclei Risk Level",
    report_branding: "Report Branding",
    company_name_label: "Company / Team Name",
    company_name_placeholder: "e.g. Acme Security Ltd.",
    prepared_by_label: "Prepared By",
    prepared_by_placeholder: "e.g. Ikram Irzayev",
    save_settings: "Save Settings",
    saving: "Saving...",
    settings_saved: "Settings saved.",

    could_not_reach_backend:
      "Could not reach the backend. Make sure the server (uvicorn) is running and try again.",
    could_not_load_history: "Could not load scan history.",
    could_not_load_detail: "Could not load scan detail.",
    could_not_load_vulns: "Could not load vulnerabilities.",
    could_not_load_integrations: "Could not load integration status.",
    could_not_load_settings: "Could not load settings.",
    could_not_save_settings: "Could not save settings.",
    could_not_start_scan: "Could not start the scan.",
    could_not_retrieve_status: "Could not retrieve scan status.",
    scan_error_generic: "An error occurred during the scan.",
    analysis_failed: "Analysis failed.",
    auth_required_error:
      "To scan a real target, please confirm in Advanced Settings that you are authorized to test it.",

    run_ai_analysis: "Run AI Analysis",
    analyzing: "Analyzing...",
    ai_analysis_prefix: "AI Analysis:",

    mod_nmap: "Nmap Port Scan",
    mod_subdomains: "Subdomain Scan (Sublist3r)",
    mod_tech_juice: "Technology Detection - Juice Shop",
    mod_tech_dvwa: "Technology Detection - DVWA",
    mod_nuclei_juice: "Vulnerability Scan - Juice Shop (Nuclei)",
    mod_nuclei_dvwa: "Vulnerability Scan - DVWA (Nuclei)",
    mod_kesh1fg_juice: "Path Discovery - Juice Shop (kesh1fg)",
    mod_kesh1fg_dvwa: "Path Discovery - DVWA (kesh1fg)",
    mod_katana_juice: "Web Crawling - Juice Shop (Katana)",
    mod_katana_dvwa: "Web Crawling - DVWA (Katana)",
    mod_tech_target: "Technology Detection",
    mod_nuclei_target: "Vulnerability Scan (Nuclei)",
    mod_kesh1fg_target: "Path Discovery (kesh1fg)",
    mod_katana_target: "Web Crawling (Katana)",

    tool_title_cve_lookup: "CVE Lookup (NVD)",
    tool_title_targeted_nuclei: "Targeted Vulnerability Scan (Nuclei)",
  },

  tr: {
    nav_overview: "Genel Bakış",
    nav_scans: "Taramalar",
    nav_vulnerabilities: "Açıklar",
    nav_integrations: "Entegrasyonlar",
    nav_settings: "Ayarlar",
    new_scan: "Yeni Tarama",
    brand_name: "Sentinel",

    login_title: "Sentinel'e Giriş Yap",
    login_subtitle: "Pentest konsoluna erişmek için admin bilgilerinizi girin.",
    login_username_label: "Kullanıcı Adı",
    login_password_label: "Şifre",
    login_submit: "Giriş Yap",
    login_submitting: "Giriş yapılıyor...",
    login_error_generic: "Giriş yapılamadı. Lütfen tekrar deneyin.",
    login_error_invalid: "Kullanıcı adı veya şifre hatalı.",
    logout: "Çıkış Yap",

    hero_title: "Yeni Güvenlik Taraması",
    hero_subtitle:
      "Nmap, Sublist3r, Wappalyzer ve Nuclei ile otomatik keşif, üstüne Claude'dan AI destekli bulgular için bir hedef girin.",
    target_placeholder: "örn. 127.0.0.1 veya api.example.com",
    start_scan: "Taramayı Başlat",
    scanning: "Taranıyor...",
    real_mode_blocked:
      "Gerçek hedef modu seçildi - başlamadan önce lütfen Gelişmiş Ayarlar'da yetkilendirmeyi onaylayın.",
    advanced_settings: "Gelişmiş Ayarlar",

    scan_mode_title: "Tarama Modu",
    lab_mode_label: "Lab (izole Juice Shop / DVWA ortamı)",
    real_mode_label: "Gerçek Hedef (yukarıda girilen hedefi tara)",

    auth_required_title: "Yetkilendirme Gerekli",
    auth_checkbox_label:
      "Bu hedefi test etmeye yetkili olduğumu onaylıyorum (örn. bir bug bounty programının kapsamında veya kendi sunucum).",
    auth_warning_text:
      "Yetkilendirme olmadan bir hedefi taramak yasa dışı olabilir. Gerçek hedef taramaları ayrıca lab moduna göre daha yumuşak varsayılan ayarlar kullanır (daha düşük eşzamanlılık ve istek hızı).",

    tools_title: "Taramada Kullanılacak Araçlar",
    tool_nmap: "Nmap (Port Taraması)",
    tool_subdomains: "Subdomain Taraması",
    tool_tech: "Teknoloji Tespiti",
    tool_nuclei: "Nuclei (Açık Taraması)",
    tool_kesh1fg: "Path Discovery (kesh1fg)",
    tool_katana: "Web Tarama/Crawling (Katana)",

    nmap_depth_title: "Nmap Tarama Derinliği",
    quick: "Hızlı",
    standard: "Standart",
    deep: "Derin",

    nuclei_risk_title: "Nuclei Risk Seviyesi",
    low: "Düşük",
    medium: "Orta",
    high: "Yüksek",
    critical: "Kritik",
    info: "Bilgi",
    unknown: "Bilinmiyor",

    scope_title: "Kapsam Filtresi",
    scope_include_label: "Dahil et (virgülle ayrılmış, örn. *.internal.com)",
    scope_include_placeholder: "boş bırakılırsa her şey dahil edilir",
    scope_exclude_label: "Hariç tut (virgülle ayrılmış, örn. test.*)",
    scope_exclude_placeholder: "boş bırakılabilir",

    tag_ipv4: "IPv4 / IPv6",
    tag_domain: "Domain / Hostname",
    tag_docker: "Docker Hedefleri",

    active_scan: "AKTİF TARAMA",
    elapsed_time_label: "Geçen süre:",
    target_label: "Hedef:",
    scan_workflow: "Tarama İş Akışı",
    job_id_label: "İş ID:",
    modules_completed_suffix: "modül tamamlandı",

    module_completed: "Tamamlandı",
    module_running: "Çalışıyor...",
    module_waiting: "Bekliyor",
    done_label: "Tamam",
    running_label: "Çalışıyor",
    waiting_label: "Bekliyor",

    port_discovery_title: "Port Keşfi ve Servisler",
    port_discovery_desc: "Port taraması ile tespit edilen dinleyen uç noktalar.",
    th_port: "Port",
    th_status: "Durum",
    th_service: "Servis",
    th_details: "Detaylar",
    no_port_data: "Port verisi bulunamadı veya alan adları eşleşmiyor.",
    state_open: "Açık",
    state_closed: "Kapalı",
    state_filtered: "Filtrelenmiş",

    discovered_subdomains: "Keşfedilen Subdomainler",
    of_visible: "{m} subdomainin {n} tanesi görünür",
    dns_correlation_desc: "Bu host örneğine eşlenen DNS kayıt ilişkilendirmesi.",
    no_subdomains: "Hiç subdomain bulunamadı.",
    show_less: "Daha Az Göster",
    show_all_subdomains: "Tüm {n} subdomaini göster",

    technology_stack: "Teknoloji Yığını",
    tech_stack_desc: "Pasif çalışma zamanı parmak izi çıkarımına karşı doğrulanan imzalar.",
    no_technology: "Teknoloji tespit edilmedi.",

    discovered_paths: "Keşfedilen Path'ler",
    discovered_paths_desc:
      "Baseline kalibreli path probing (kesh1fg) ile bulunan gizli dizin/dosyalar.",
    no_hidden_paths: "Gizli path bulunamadı.",

    crawled_endpoints: "Taranan URL'ler",
    crawled_endpoints_desc: "Hedef siteyi tarayarak (Katana) keşfedilen sayfalar ve linkler.",
    no_crawled_endpoints: "Hiç URL keşfedilmedi.",
    crawled_endpoints_truncated: "Liste kısaltıldı - burada gösterilenden daha fazla URL bulundu.",

    security_findings: "Güvenlik Bulguları",
    security_findings_desc: "Önceliğe göre sıralanmış otomatik şablon kuralı değerlendirmeleri.",
    nuclei_skipped_default: "Bu tarama için Nuclei atlandı - gösterilecek bulgu yok.",
    no_findings: "Bulgu yok.",

    diff_engine_title: "Fark Motoru (Değişim Analizi)",
    diff_no_previous:
      "Bu hedef için daha önce tamamlanmış bir tarama bulunamadı - karşılaştırma yapılamadı. Bir sonraki tarama bununla karşılaştırılacak.",
    diff_comparing: "Bu tarama, aynı hedefin önceki taramasıyla karşılaştırılıyor.",
    nmap_ports_title: "Nmap Portları",
    no_port_change: "Port durumunda değişiklik yok.",
    newly_opened_ports: "Yeni açılan portlar:",
    closed_ports: "Kapanan portlar:",
    nuclei_section_title: "Nuclei -",
    no_finding_change: "Bulgularda değişiklik yok ({n} bulgu değişmedi).",
    new_findings: "Yeni bulgular ({n})",
    findings_no_longer_present: "Artık mevcut olmayan bulgular ({n})",
    path_discovery_diff_title: "Path Discovery (kesh1fg) -",
    no_path_change: "Keşfedilen path'lerde değişiklik yok ({n} değişmedi).",
    new_paths: "Yeni path'ler ({n})",
    paths_no_longer_present: "Artık mevcut olmayan path'ler ({n})",
    subdomains_diff_title: "Subdomainler",
    newly_seen: "Yeni görülen:",
    no_longer_seen: "Artık görülmeyen:",
    unchanged: "Değişmeyen:",

    agent_no_steps:
      "Ajan, başlangıç tarama sonuçlarını doğrudan inceledi ve sonuçlarına ulaşmak için ek araştırma araç çağrıları (CVE sorguları veya hedefli yeniden taramalar gibi) çalıştırmasına gerek kalmadı.",
    agent_reasoning: "Ajan Muhakemesi",
    result_summary: "Sonuç Özeti",
    step_label: "Adım {n}",

    intelligence_title: "İstihbarat ve Yönetici Özeti",
    risk_detected_suffix: "Risk Tespit Edildi",
    host_endpoint: "Host Uç Noktası",
    primary_concern: "Birincil Endişe",
    none_identified: "Hiçbiri belirlenmedi",
    findings_reviewed: "İncelenen Bulgular",
    analysis_duration: "Analiz Süresi",

    prioritized_actions: "Önceliklendirilmiş Düzeltme Eylemleri",
    agent_decision_process: "Ajan Karar Süreci",
    agent_decision_desc:
      "Ajanın hedefi nasıl araştırdığının ve kararlarını nasıl verdiğinin adım adım izi.",
    detailed_findings: "Detaylı Bulgular",
    hide_details: "Detayları Gizle \u25be",
    view_details: "Detayları Gör \u25b8",
    why_it_matters: "Neden önemli:",
    recommended_action: "Önerilen eylem:",
    no_significant_findings: "Önemli bir bulgu raporlanmadı.",

    scan_history_title: "Tarama Geçmişi",
    loading_history: "Tarama geçmişi yükleniyor...",
    no_scans_yet: "Henüz tarama yok.",
    th_target: "Hedef",
    th_created: "Oluşturulma",
    th_finished: "Bitiş",
    th_jobid: "İş ID",
    view_btn: "Görüntüle",
    loading_btn: "Yükleniyor...",
    pdf_btn: "PDF",

    loading: "Yükleniyor...",
    audit_completed_in: "Denetim {dur} içinde tamamlandı",
    status_colon: "Durum:",
    automated_recon_profile: "Otomatik keşif profili",
    open_ports_suffix: "açık port",
    subdomains_suffix: "subdomain",
    export_pdf: "PDF Dışa Aktar",
    close_btn: "Kapat",

    vulnerabilities_title: "Açıklar",
    vulnerabilities_desc:
      "Tamamlanan her taramadaki (hem lab hem gerçek hedef) Nuclei bulgularının toplamı.",
    search_placeholder: "İsim, hedef veya CVE'ye göre ara...",
    all_severities: "Tüm risk seviyeleri",
    no_findings_yet_run_scan: "Henüz bulgu yok - önce bir tarama çalıştırın.",
    no_findings_match_filter: "Mevcut filtreyle eşleşen bulgu yok.",

    integrations_title: "Entegrasyonlar",
    integrations_desc:
      "Bu proje üçüncü taraf SaaS araçlarına bağlanmaz - bu sayfa bunun yerine tarama motorunun bağımlı olduğu harici araç ve servislerin kurulu ve erişilebilir olup olmadığını gösterir.",
    th_component: "Bileşen",
    th_details2: "Detaylar",
    ok_label: "TAMAM",
    missing_label: "EKSİK",
    integ_anthropic: "Anthropic API (Claude AI analizi)",
    integ_nvd: "NVD CVE Sorgusu",

    settings_title: "Ayarlar",
    settings_desc:
      "Her yeni taramaya uygulanan varsayılanlar ve üretilen PDF raporlarında kullanılan marka bilgisi.",
    default_nmap_depth: "Varsayılan Nmap Tarama Derinliği",
    default_nuclei_risk: "Varsayılan Nuclei Risk Seviyesi",
    report_branding: "Rapor Markalaşması",
    company_name_label: "Şirket / Takım Adı",
    company_name_placeholder: "örn. Acme Security Ltd.",
    prepared_by_label: "Hazırlayan",
    prepared_by_placeholder: "örn. İkram İrzayev",
    save_settings: "Ayarları Kaydet",
    saving: "Kaydediliyor...",
    settings_saved: "Ayarlar kaydedildi.",

    could_not_reach_backend:
      "Backend'e ulaşılamadı. Sunucunun (uvicorn) çalıştığından emin olun ve tekrar deneyin.",
    could_not_load_history: "Tarama geçmişi yüklenemedi.",
    could_not_load_detail: "Tarama detayı yüklenemedi.",
    could_not_load_vulns: "Açıklar yüklenemedi.",
    could_not_load_integrations: "Entegrasyon durumu yüklenemedi.",
    could_not_load_settings: "Ayarlar yüklenemedi.",
    could_not_save_settings: "Ayarlar kaydedilemedi.",
    could_not_start_scan: "Tarama başlatılamadı.",
    could_not_retrieve_status: "Tarama durumu alınamadı.",
    scan_error_generic: "Tarama sırasında bir hata oluştu.",
    analysis_failed: "Analiz başarısız oldu.",
    auth_required_error:
      "Gerçek bir hedefi taramak için lütfen Gelişmiş Ayarlar'da bu hedefi test etmeye yetkili olduğunuzu onaylayın.",

    run_ai_analysis: "AI Analizini Çalıştır",
    analyzing: "Analiz ediliyor...",
    ai_analysis_prefix: "AI Analizi:",

    mod_nmap: "Nmap Port Taraması",
    mod_subdomains: "Subdomain Taraması (Sublist3r)",
    mod_tech_juice: "Teknoloji Tespiti - Juice Shop",
    mod_tech_dvwa: "Teknoloji Tespiti - DVWA",
    mod_nuclei_juice: "Açık Taraması - Juice Shop (Nuclei)",
    mod_nuclei_dvwa: "Açık Taraması - DVWA (Nuclei)",
    mod_kesh1fg_juice: "Path Discovery - Juice Shop (kesh1fg)",
    mod_kesh1fg_dvwa: "Path Discovery - DVWA (kesh1fg)",
    mod_katana_juice: "Web Tarama - Juice Shop (Katana)",
    mod_katana_dvwa: "Web Tarama - DVWA (Katana)",
    mod_tech_target: "Teknoloji Tespiti",
    mod_nuclei_target: "Açık Taraması (Nuclei)",
    mod_kesh1fg_target: "Path Discovery (kesh1fg)",
    mod_katana_target: "Web Tarama (Katana)",

    tool_title_cve_lookup: "CVE Sorgusu (NVD)",
    tool_title_targeted_nuclei: "Hedefli Açık Taraması (Nuclei)",
  },
};

const LANG_STORAGE_KEY = "sentinel_lang";

function detectInitialLang() {
  try {
    const stored = localStorage.getItem(LANG_STORAGE_KEY);
    if (stored === "tr" || stored === "en") return stored;
  } catch {}
  return "en";
}

function interpolate(str, vars) {
  if (!vars) return str;
  return str.replace(/\{(\w+)\}/g, (match, key) =>
    Object.prototype.hasOwnProperty.call(vars, key) ? String(vars[key]) : match
  );
}

export const LangContext = createContext({
  lang: "en",
  setLang: () => {},
  t: (key) => key,
});

export function LangProvider({ children }) {
  const [lang, setLangState] = useState(detectInitialLang);

  const setLang = useCallback((next) => {
    setLangState(next);
    try {
      localStorage.setItem(LANG_STORAGE_KEY, next);
    } catch {}
  }, []);

  const t = useCallback(
    (key, vars) => {
      const dict = TRANSLATIONS[lang] || TRANSLATIONS.en;
      const raw = dict[key] ?? TRANSLATIONS.en[key] ?? key;
      return interpolate(raw, vars);
    },
    [lang]
  );

  return (
    <LangContext.Provider value={{ lang, setLang, t }}>
      {children}
    </LangContext.Provider>
  );
}

export function useLang() {
  return useContext(LangContext);
}
