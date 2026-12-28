import { useState } from "react";
import iconShield from "./assets/figma/icon-shield.svg";
import { useLang } from "./i18n.jsx";
import { useAuth } from "./auth.jsx";

const API_BASE = "http://localhost:8000";

export default function LoginPage() {
  const { t } = useLang();
  const { login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      if (!res.ok) {
        if (res.status === 401) throw new Error(t("login_error_invalid"));
        throw new Error(t("login_error_generic"));
      }
      const data = await res.json();
      login(data.access_token, data.username);
    } catch (err) {
      setError(err.message || t("login_error_generic"));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="app-shell login-shell">
      <div className="login-card result-section">
        <div className="login-brand">
          <img src={iconShield} alt="" className="sentinel-brand-icon" />
          <span>{t("brand_name")}</span>
        </div>
        <h2>{t("login_title")}</h2>
        <p className="muted">{t("login_subtitle")}</p>

        <form onSubmit={handleSubmit}>
          <div className="field">
            <label>{t("login_username_label")}</label>
            <input
              type="text"
              className="settings-input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoFocus
              autoComplete="username"
              required
            />
          </div>
          <div className="field">
            <label>{t("login_password_label")}</label>
            <input
              type="password"
              className="settings-input"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </div>

          {error && <p className="status error">{error}</p>}

          <button type="submit" className="btn-primary login-submit" disabled={submitting}>
            {submitting ? t("login_submitting") : t("login_submit")}
          </button>
        </form>
      </div>
    </div>
  );
}
