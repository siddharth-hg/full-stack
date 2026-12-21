const API_BASE = "http://127.0.0.1:5000/api";

function getStoredToken() {
  return localStorage.getItem("auth_token") || sessionStorage.getItem("auth_token");
}

function saveToken(token, rememberMe) {
  localStorage.removeItem("auth_token");
  sessionStorage.removeItem("auth_token");
  if (rememberMe) {
    localStorage.setItem("auth_token", token);
  } else {
    sessionStorage.setItem("auth_token", token);
  }
}

function clearToken() {
  localStorage.removeItem("auth_token");
  sessionStorage.removeItem("auth_token");
}

function App() {
  const [user, setUser] = React.useState(null);
  const [loadingSession, setLoadingSession] = React.useState(true);

  React.useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setLoadingSession(false);
      return;
    }
    fetch(`${API_BASE}/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((res) => (res.ok ? res.json() : Promise.reject()))
      .then((data) => setUser(data.user))
      .catch(() => {
        clearToken();
        setUser(null);
      })
      .finally(() => setLoadingSession(false));
  }, []);

  if (loadingSession) {
    return <div className="auth-wrapper"><p>Checking session...</p></div>;
  }

  return user ? (
    <Dashboard user={user} onLogout={() => { clearToken(); setUser(null); }} />
  ) : (
    <LoginPage onLoginSuccess={(u) => setUser(u)} />
  );
}

function LoginPage({ onLoginSuccess }) {
  const [email, setEmail] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [rememberMe, setRememberMe] = React.useState(false);
  const [showPassword, setShowPassword] = React.useState(false);
  const [error, setError] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const [lockSeconds, setLockSeconds] = React.useState(0);
  const [showForgot, setShowForgot] = React.useState(false);
  const [resetEmail, setResetEmail] = React.useState("");
  const [resetMsg, setResetMsg] = React.useState("");

  React.useEffect(() => {
    if (lockSeconds <= 0) return;
    const t = setInterval(() => setLockSeconds((s) => Math.max(0, s - 1)), 1000);
    return () => clearInterval(t);
  }, [lockSeconds]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    const trimmedEmail = email.trim();
    if (!trimmedEmail) return setError("Email address is required.");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) return setError("Please enter a valid email address.");
    if (!password) return setError("Password is required.");
    if (password.length < 6) return setError("Password must be at least 6 characters.");

    setSubmitting(true);
    try {
      const res = await fetch(`${API_BASE}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: trimmedEmail, password, rememberMe }),
      });
      const data = await res.json();
      if (!res.ok) {
        if (data.locked && data.remainingSeconds) setLockSeconds(data.remainingSeconds);
        setError(data.error || "Login failed.");
        return;
      }
      saveToken(data.token, rememberMe);
      onLoginSuccess(data.user);
    } catch {
      setError("Unable to reach the Python backend server on port 5000.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleReset = async (e) => {
    e.preventDefault();
    setResetMsg("");
    const res = await fetch(`${API_BASE}/auth/forgot-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: resetEmail.trim() }),
    });
    const data = await res.json();
    setResetMsg(data.message || data.error);
  };

  return (
    <div className="auth-wrapper">
      <div className="auth-card">
        <div className="brand">
          <div className="brand-badge">SA</div>
          <strong>SecureAuth Portal</strong>
        </div>
        <h1>Welcome back</h1>
        <p className="subtitle">Sign in to access your protected dashboard.</p>

        {error && <div className="alert alert-error" role="alert">{error}</div>}

        <form onSubmit={handleSubmit} noValidate>
          <div className="form-group">
            <label htmlFor="email">Email Address</label>
            <div className="input-wrap">
              <input id="email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="name@example.com" autoComplete="email" />
            </div>
          </div>

          <div className="form-group">
            <label htmlFor="password">Password</label>
            <div className="input-wrap">
              <input id="password" type={showPassword ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Enter your password" autoComplete="current-password" />
              <button type="button" className="toggle-pw" onClick={() => setShowPassword(!showPassword)} aria-label="Toggle password visibility">
                {showPassword ? "Hide" : "Show"}
              </button>
            </div>
          </div>

          <div className="row-between">
            <label className="checkbox-label">
              <input type="checkbox" checked={rememberMe} onChange={(e) => setRememberMe(e.target.checked)} />
              Remember me
            </label>
            <button type="button" className="link-btn" onClick={() => { setShowForgot(true); setResetMsg(""); }}>
              Forgot password?
            </button>
          </div>

          <button type="submit" className="btn-primary" disabled={submitting || lockSeconds > 0}>
            {lockSeconds > 0 ? `Locked (${lockSeconds}s)` : submitting ? "Signing in..." : "Sign in"}
          </button>
        </form>

        <div className="demo-box">
          <p>Demo Accounts (Autofill)</p>
          <div className="demo-grid">
            <button type="button" className="demo-btn" onClick={() => { setEmail("admin@example.com"); setPassword("Admin@123"); }}>
              <strong>Admin</strong><br />admin@example.com
            </button>
            <button type="button" className="demo-btn" onClick={() => { setEmail("user@example.com"); setPassword("User@123"); }}>
              <strong>User</strong><br />user@example.com
            </button>
          </div>
        </div>
      </div>

      {showForgot && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="modal-card">
            <h3>Reset Password</h3>
            <p className="subtitle" style={{ marginTop: 6 }}>Enter your email to receive a reset link.</p>
            {resetMsg && <div className="alert alert-success">{resetMsg}</div>}
            <form onSubmit={handleReset}>
              <div className="form-group">
                <label htmlFor="reset-email">Email Address</label>
                <div className="input-wrap">
                  <input id="reset-email" type="email" value={resetEmail} onChange={(e) => setResetEmail(e.target.value)} placeholder="name@example.com" required />
                </div>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button type="submit" className="btn-primary">Send Link</button>
                <button type="button" className="btn-logout" onClick={() => setShowForgot(false)}>Close</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

function Dashboard({ user, onLogout }) {
  const [summary, setSummary] = React.useState(null);

  React.useEffect(() => {
    const token = getStoredToken();
    fetch(`${API_BASE}/dashboard/summary`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => setSummary(data))
      .catch(() => {});
  }, []);

  const handleLogout = async () => {
    const token = getStoredToken();
    try {
      await fetch(`${API_BASE}/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
    } catch {}
    onLogout();
  };

  return (
    <div>
      <nav className="navbar">
        <div className="brand" style={{ marginBottom: 0 }}>
          <div className="brand-badge">SA</div>
          <strong>SecureAuth Portal</strong>
        </div>
        <div className="nav-right">
          <span className="role-pill">{user.role}</span>
          <span>{user.name}</span>
          <button className="btn-logout" onClick={handleLogout}>Sign Out</button>
        </div>
      </nav>

      <main className="dashboard-container">
        <section className="welcome-banner">
          <h2>Welcome, {user.name}</h2>
          <p style={{ opacity: 0.9, marginTop: 6 }}>Signed in as {user.email} • Authenticated via Python Flask JWT API</p>
        </section>

        <section className="metrics-grid">
          {summary && Object.entries(summary.metrics).map(([k, v]) => (
            <div className="metric-card" key={k}>
              <div className="metric-label">{k.replace(/([A-Z])/g, " $1").toUpperCase()}</div>
              <div className="metric-value">{v ?? "—"}</div>
            </div>
          ))}
        </section>

        <section className="panel">
          <h3>Recent Authentication Audit Logs</h3>
          <table>
            <thead>
              <tr><th>Email</th><th>Event</th><th>IP Address</th><th>Timestamp (UTC)</th></tr>
            </thead>
            <tbody>
              {(summary?.auditLogs || []).map((log, i) => (
                <tr key={i}>
                  <td>{log.email}</td>
                  <td>{log.event}</td>
                  <td>{log.ip_address}</td>
                  <td>{log.timestamp}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </main>
    </div>
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(<App />);
