import { useEffect, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  Search,
  Activity,
  Database,
  BrainCircuit,
  RadioTower,
  RefreshCw,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Server,
  LockKeyhole,
  Zap,
} from "lucide-react";

import "./App.css";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";

function App() {
  const [domain, setDomain] = useState("");
  const [result, setResult] = useState(null);
  const [stats, setStats] = useState({
    total_requests: 0,
    allowed_requests: 0,
    blocked_requests: 0,
    dga_detections: 0,
    tunnel_detections: 0,
    invalid_requests: 0,
  });

  const [logs, setLogs] = useState([]);
  const [health, setHealth] = useState("Checking...");
  const [loading, setLoading] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);

  // =========================================================
  // LOAD DASHBOARD DATA
  // =========================================================

  const loadDashboard = async () => {
    try {
      const [statsResponse, logsResponse, healthResponse] =
        await Promise.all([
          fetch(`${API_BASE}/stats`),
          fetch(`${API_BASE}/logs`),
          fetch(`${API_BASE}/health`),
        ]);

      if (statsResponse.ok) {
        const statsData = await statsResponse.json();

        if (statsData.statistics) {
          setStats(statsData.statistics);
        }
      }

      if (logsResponse.ok) {
        const logsData = await logsResponse.json();

        if (Array.isArray(logsData.logs)) {
          setLogs(logsData.logs);
        }
      }

      if (healthResponse.ok) {
        const healthData = await healthResponse.json();

        setHealth(
          healthData.status === "healthy"
            ? "Operational"
            : "Unavailable"
        );
      } else {
        setHealth("Unavailable");
      }

      setLastUpdated(new Date());
    } catch (error) {
      console.error("Dashboard connection error:", error);
      setHealth("Offline");
    }
  };

  // =========================================================
  // INITIAL LOAD + AUTO REFRESH
  // =========================================================

  useEffect(() => {
    loadDashboard();

    const interval = setInterval(() => {
      loadDashboard();
    }, 5000);

    return () => clearInterval(interval);
  }, []);

  // =========================================================
  // DOMAIN INSPECTION
  // =========================================================

  const inspectDomain = async () => {
    const cleanDomain = domain.trim();

    if (!cleanDomain || loading) {
      return;
    }

    setLoading(true);
    setResult(null);

    try {
      const response = await fetch(`${API_BASE}/check`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          domain: cleanDomain,
        }),
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();

      setResult(data);

      // Refresh statistics/logs after inspection
      await loadDashboard();
    } catch (error) {
      console.error("Domain inspection error:", error);

      setResult({
        action: "ERROR",
        domain: cleanDomain,
        reason: "Unable to connect to the security gateway.",
      });
    } finally {
      setLoading(false);
    }
  };

  // =========================================================
  // ENTER KEY
  // =========================================================

  const handleKeyDown = (event) => {
    if (event.key === "Enter") {
      inspectDomain();
    }
  };

  // =========================================================
  // RESULT TYPE
  // =========================================================

  const getResultType = () => {
    if (!result) return "";

    const action = String(result.action || "").toUpperCase();

    if (action === "ALLOW") {
      return "result-safe";
    }

    if (action === "BLOCK") {
      return "result-danger";
    }

    if (action === "ERROR") {
      return "result-warning";
    }

    return "result-warning";
  };

  // =========================================================
  // RESULT ICON
  // =========================================================

  const getResultIcon = () => {
    if (!result) return null;

    const action = String(result.action || "").toUpperCase();

    if (action === "ALLOW") {
      return <CheckCircle2 size={21} />;
    }

    if (action === "BLOCK") {
      return <ShieldAlert size={21} />;
    }

    return <AlertTriangle size={21} />;
  };

  // =========================================================
  // RESULT LABEL
  // =========================================================

  const getResultLabel = () => {
    if (!result) return "";

    const action = String(result.action || "").toUpperCase();

    if (action === "ALLOW") {
      return "DOMAIN ALLOWED";
    }

    if (action === "BLOCK") {
      return "THREAT BLOCKED";
    }

    if (action === "ERROR") {
      return "INSPECTION ERROR";
    }

    return action || "INSPECTION RESULT";
  };

  // =========================================================
  // STAT CARD
  // =========================================================

  const StatCard = ({
    icon,
    title,
    value,
    description,
  }) => {
    return (
      <div className="stat-card glass">
        <div className="stat-top">
          <span>{title}</span>
          {icon}
        </div>

        <div className="stat-number">
          {Number(value || 0).toLocaleString()}
        </div>

        <div className="stat-description">
          {description}
        </div>
      </div>
    );
  };

  // =========================================================
  // LOG PARSER
  // =========================================================

  const parseLog = (log) => {
    if (typeof log !== "string") {
      return {
        domain: "Unknown request",
        action: "UNKNOWN",
        reason: "",
      };
    }

    try {
      const parsed = JSON.parse(log);

      return {
        domain:
          parsed.domain ||
          parsed.host ||
          parsed.query ||
          "Unknown domain",

        action:
          parsed.action ||
          parsed.status ||
          "UNKNOWN",

        reason:
          parsed.reason ||
          parsed.message ||
          "",
      };
    } catch {
      const blocked =
        log.toUpperCase().includes("BLOCK");

      return {
        domain: log,
        action: blocked ? "BLOCK" : "ALLOW",
        reason: "",
      };
    }
  };

  // =========================================================
  // ACTIVITY ROW
  // =========================================================

  const ActivityRow = ({ log }) => {
    const item = parseLog(log);

    const blocked =
      String(item.action).toUpperCase() === "BLOCK";

    return (
      <div className="activity-row">
        <div
          className={`activity-status ${
            blocked
              ? "activity-blocked"
              : "activity-allowed"
          }`}
        >
          {blocked ? (
            <XCircle size={16} />
          ) : (
            <CheckCircle2 size={16} />
          )}
        </div>

        <div className="activity-domain">
          <span>{item.domain}</span>

          <small>
            {item.reason ||
              (blocked
                ? "Request blocked by security policy"
                : "Request allowed by security policy")}
          </small>
        </div>

        <div
          className={`activity-action ${
            blocked ? "blocked-text" : ""
          }`}
        >
          {blocked ? "BLOCKED" : "ALLOWED"}
        </div>
      </div>
    );
  };

  return (
    <div className="app-shell">

      {/* =====================================================
          AMBIENT LIGHT
      ===================================================== */}

      <div className="ambient ambient-one" />
      <div className="ambient ambient-two" />
      <div className="ambient ambient-three" />

      {/* =====================================================
          TOPBAR
      ===================================================== */}

      <header className="topbar glass">

        <div className="brand">

          <div className="brand-mark">
            <ShieldCheck size={18} />
          </div>

          <div>
            <div className="brand-name">
              DNS Security Gateway
            </div>

            <div className="brand-subtitle">
              Secure Resolution Layer
            </div>
          </div>

        </div>

        <div className="topbar-right">

          <div className="system-state">

            <span className="state-dot" />

            {health}

          </div>

          <button
            className="icon-button"
            onClick={loadDashboard}
            title="Refresh dashboard"
          >
            <RefreshCw size={16} />
          </button>

        </div>

      </header>

      {/* =====================================================
          MAIN CONTENT
      ===================================================== */}

      <main className="content">

        {/* ===================================================
            HERO
        =================================================== */}

        <section className="hero">

          <div>

            <div className="eyebrow">
              <Zap size={11} />
              REAL-TIME DNS PROTECTION
            </div>

            <h1>
              Network security,
              <br />
              <span>made visible.</span>
            </h1>

            <p>
              Inspect domains, monitor DNS activity and
              observe the security engines protecting
              every request through the gateway.
            </p>

          </div>

          <div className="hero-status glass">

            <div className="hero-status-icon">
              <Server size={18} />
            </div>

            <div>

              <div className="hero-status-title">
                Gateway {health}
              </div>

              <div className="hero-status-text">
                {lastUpdated
                  ? `Updated ${lastUpdated.toLocaleTimeString()}`
                  : "Waiting for gateway"}
              </div>

            </div>

          </div>

        </section>

        {/* ===================================================
            STATISTICS
        =================================================== */}

        <section className="stats-grid">

          <StatCard
            icon={<Activity size={16} />}
            title="DNS REQUESTS"
            value={stats.total_requests}
            description="Total requests inspected"
          />

          <StatCard
            icon={<CheckCircle2 size={16} />}
            title="ALLOWED"
            value={stats.allowed_requests}
            description="Requests passed safely"
          />

          <StatCard
            icon={<ShieldAlert size={16} />}
            title="BLOCKED"
            value={stats.blocked_requests}
            description="Threats prevented"
          />

          <StatCard
            icon={<BrainCircuit size={16} />}
            title="DGA DETECTIONS"
            value={stats.dga_detections}
            description="Algorithmic domains detected"
          />

        </section>

        {/* ===================================================
            DOMAIN INSPECTOR
        =================================================== */}

        <section className="inspector glass">

          <div className="section-heading">

            <div>

              <div className="section-label">
                SECURITY INSPECTOR
              </div>

              <h2>
                Inspect a domain
              </h2>

              <p>
                Submit a domain to the gateway security engine.
              </p>

            </div>

            <div className="inspector-icon">
              <Search size={18} />
            </div>

          </div>

          <div className="search-row">

            <div className="input-shell">

              <Search size={17} />

              <input
                type="text"
                value={domain}
                onChange={(event) =>
                  setDomain(event.target.value)
                }
                onKeyDown={handleKeyDown}
                placeholder="Enter a domain, e.g. example.com"
                autoComplete="off"
              />

            </div>

            <button
              className="inspect-button"
              onClick={inspectDomain}
              disabled={loading || !domain.trim()}
            >

              {loading ? (
                <>
                  <RefreshCw
                    size={15}
                    className="spin"
                  />

                  <span>Scanning</span>
                </>
              ) : (
                <>
                  Inspect
                  <span>→</span>
                </>
              )}

            </button>

          </div>

          {/* =================================================
              INSPECTION RESULT
          ================================================= */}

          {result && (

            <div
              className={`inspection-result ${getResultType()}`}
            >

              <div className="result-icon">
                {getResultIcon()}
              </div>

              <div className="result-main">

                <div className="result-label">
                  {getResultLabel()}
                </div>

                <div className="result-domain">
                  {result.domain || domain}
                </div>

                <div className="result-reason">
                  {result.reason ||
                    "Security engine completed the inspection."}
                </div>

              </div>

              <div className="result-action">
                {String(
                  result.action || "UNKNOWN"
                ).toUpperCase()}
              </div>

            </div>

          )}

        </section>

        {/* ===================================================
            LOWER GRID
        =================================================== */}

        <section className="lower-grid">

          {/* =================================================
              ACTIVITY PANEL
          ================================================= */}

          <div className="activity-panel glass">

            <div className="panel-heading">

              <div>

                <div className="section-label">
                  LIVE MONITOR
                </div>

                <h2>
                  Recent DNS activity
                </h2>

              </div>

              <Activity size={18} />

            </div>

            <div className="activity-list">

              {logs.length === 0 ? (

                <div className="empty-state">
                  No DNS activity recorded yet.
                </div>

              ) : (

                logs
                  .slice()
                  .reverse()
                  .slice(0, 8)
                  .map((log, index) => (
                    <ActivityRow
                      key={`${index}-${log}`}
                      log={log}
                    />
                  ))

              )}

            </div>

          </div>

          {/* =================================================
              SECURITY ENGINES
          ================================================= */}

          <div className="engine-panel glass">

            <div className="panel-heading">

              <div>

                <div className="section-label">
                  PROTECTION STACK
                </div>

                <h2>
                  Security engines
                </h2>

              </div>

              <LockKeyhole size={18} />

            </div>

            <div className="engine-list">

              <div className="engine-row">

                <div className="engine-icon">
                  <ShieldCheck size={16} />
                </div>

                <div className="engine-info">

                  <span>
                    Blocklist
                  </span>

                  <small>
                    Known malicious hosts
                  </small>

                </div>

                <div className="engine-state">
                  <span className="active-dot" />
                  Active
                </div>

              </div>

              <div className="engine-row">

                <div className="engine-icon">
                  <BrainCircuit size={16} />
                </div>

                <div className="engine-info">

                  <span>
                    DGA Detection
                  </span>

                  <small>
                    XGBoost domain analysis
                  </small>

                </div>

                <div className="engine-state">
                  <span className="active-dot" />
                  Active
                </div>

              </div>

              <div className="engine-row">

                <div className="engine-icon">
                  <RadioTower size={16} />
                </div>

                <div className="engine-info">

                  <span>
                    DNS Tunneling
                  </span>

                  <small>
                    Suspicious query detection
                  </small>

                </div>

                <div className="engine-state">
                  <span className="active-dot" />
                  Active
                </div>

              </div>

              <div className="engine-row">

                <div className="engine-icon">
                  <Database size={16} />
                </div>

                <div className="engine-info">

                  <span>
                    DNS Cache
                  </span>

                  <small>
                    300 second TTL cache
                  </small>

                </div>

                <div className="engine-state">
                  <span className="active-dot" />
                  Active
                </div>

              </div>

              <div className="engine-row">

                <div className="engine-icon">
                  <Activity size={16} />
                </div>

                <div className="engine-info">

                  <span>
                    Request Logger
                  </span>

                  <small>
                    Security event recording
                  </small>

                </div>

                <div className="engine-state">
                  <span className="active-dot" />
                  Active
                </div>

              </div>

            </div>

          </div>

        </section>

        {/* ===================================================
            FOOTER
        =================================================== */}

        <footer>

          <span>
            DNS Security Gateway
          </span>

          <span className="footer-divider">
            •
          </span>

          <span>
            Real-time protection
          </span>

          <span className="footer-version">
            API v1.0.0
          </span>

        </footer>

      </main>

    </div>
  );
}

export default App;