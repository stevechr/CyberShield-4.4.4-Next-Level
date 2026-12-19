
      const API = "/api";
      async function apiFetch(path, opts = {}) {
        const h = new Headers(opts.headers || {});
        if (opts.body && !(opts.body instanceof FormData)) h.set("Content-Type", "application/json");
        const r = await fetch(API + path, { ...opts, headers: h, cache: "no-store" });
        const data = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(data.detail || `Error ${r.status}`);
        return data;
      }
      function esc(v) { return String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
      function msg(el, text, isErr) { el.innerHTML = `<div class="notice ${isErr ? "error" : ""}">${esc(text)}</div>`; }
      function reportFilename(host, suffix) {
        const safeHost = String(host || "scan").replace(/[^a-z0-9.-]+/gi, "-").replace(/^-+|-+$/g, "").slice(0, 100) || "scan";
        return `cybersoft-shield-${safeHost}-${suffix}`;
      }
      function downloadReport(filename, content, mime) {
        const url = URL.createObjectURL(new Blob([content], { type: mime }));
        const link = document.createElement("a");
        link.href = url;
        link.download = filename;
        link.style.display = "none";
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.setTimeout(() => URL.revokeObjectURL(url), 60000);
      }
      document.getElementById("authScanEnabled").addEventListener("change", e => {
        document.getElementById("authScanFields").style.display = e.target.checked ? "block" : "none";
      });
      function collectAuthScan() {
        if (!document.getElementById("authScanEnabled").checked) return null;
        const value = id => document.getElementById(id).value.trim();
        const login = { login_url:value("authLoginUrl"), username:value("authUsername"), password:document.getElementById("authPassword").value,
          protected_path:value("authProtectedPath") || "/", username_field:value("authUsernameField"), password_field:value("authPasswordField"), success_text:value("authSuccessText") };
        if (!login.login_url || !login.username || !login.password) throw new Error("Enter the HTTPS login URL, username, and password, or turn off the sign-in check.");
        return login;
      }

      // --- Status ---
      async function loadQuota() {
        try {
          const s = await apiFetch("/free-scan/status");
          if (s.scope) document.getElementById("quotaNote").textContent = s.scope;
        } catch (_) { }
      }

      // --- Sign-in gate ---
      let signInRequired = false;
      let signedInUser = null;
      let signInPrompted = false;
      let signInReturnFocus = null;
      let scanExhausted = false;

      function signInOpen() {
        const gate = document.getElementById("signInGate");
        if (gate.style.display === "flex") return;
        signInReturnFocus = document.activeElement;
        gate.style.display = "flex";
        const google = document.getElementById("googleSignInBtn");
        const target = google.style.display !== "none" ? google : document.getElementById("signInClose");
        try { target.focus(); } catch (_) {}
      }

      function signInClose() {
        const gate = document.getElementById("signInGate");
        if (gate.style.display === "none") return;
        gate.style.display = "none";
        if (signInReturnFocus && signInReturnFocus.focus) { try { signInReturnFocus.focus(); } catch (_) {} }
        signInReturnFocus = null;
      }

      function renderSignIn(status = {}) {
        const needed = document.getElementById("signInNeeded");
        const bar = document.getElementById("signedInBar");
        const scanBtn = document.getElementById("scanBtn");
        document.getElementById("googleSignInBtn").style.display = status.google_login_configured ? "inline-block" : "none";
        document.getElementById("emailSignInBtn").style.display = status.email_login_configured ? "inline-block" : "none";
        if (!signInRequired) {
          needed.style.display = "none"; bar.style.display = "none"; signInClose(); scanExhausted = false; scanBtn.disabled = false; return;
        }
        if (signedInUser) {
          needed.style.display = "none";
          bar.style.display = "flex";
          document.getElementById("signedInEmail").textContent = signedInUser.email || "your account";
          signInClose();
          const remaining = status.scans_remaining;
          const allowance = status.free_scans_per_account || 0;
          scanExhausted = allowance > 0 && typeof remaining === "number" && remaining <= 0;
          document.getElementById("scanAllowance").textContent = allowance > 0 && typeof remaining === "number"
            ? (remaining > 0 ? `· ${remaining} free scan${remaining === 1 ? "" : "s"} left` : "· Free scan used")
            : "";
          scanBtn.disabled = scanExhausted;
        } else {
          scanExhausted = false;
          needed.style.display = "flex";
          bar.style.display = "none";
          scanBtn.disabled = true;
          if (!signInPrompted && (status.google_login_configured || status.email_login_configured)) {
            signInPrompted = true;
            signInOpen();
          }
        }
      }

      async function loadSignIn() {
        let status = {};
        try { status = await apiFetch("/free-scan/status"); } catch (_) {}
        signInRequired = !!status.sign_in_required;
        if (status.scope) document.getElementById("quotaNote").textContent = status.scope;
        try { signedInUser = (await apiFetch("/user-monitoring/auth/me")).user; } catch (_) { signedInUser = null; }
        renderSignIn(status);
        const googleState = new URLSearchParams(location.search).get("google");
        if (googleState) {
          history.replaceState({}, "", location.pathname);
          if (googleState !== "success") {
            msg(document.getElementById("signInMsg"), googleState === "cancelled" ? "Google sign-in was cancelled." : "Google sign-in failed. Please try again.", true);
            signInOpen();
          }
        }
      }

      document.getElementById("signInClose").onclick = signInClose;
      document.getElementById("signInOpenBtn").onclick = signInOpen;
      document.getElementById("signInGate").addEventListener("click", e => { if (e.target.id === "signInGate") signInClose(); });
      document.addEventListener("keydown", e => { if (e.key === "Escape") signInClose(); });

      document.getElementById("signOutBtn").onclick = async () => {
        try { await apiFetch("/user-monitoring/auth/logout", { method: "POST" }); } catch (_) {}
        location.reload();
      };

      // --- Scan ---
      function sevColor(sev) {
        return { critical: "#ff4d5c", high: "#ff8c42", medium: "#f3c66f", low: "#72aaff", info: "#4b7a99" }[sev] || "#4b7a99";
      }
      function checkLabel(type) {
        return { https_head: "HTTPS connection", http_head: "HTTP connection" }[type] || type.replace(/_/g, " ");
      }
      function checkIcon(status) { return status === "passed" ? "PASS" : "FAIL"; }
      function tlsDetail(ev) {
        if (!ev) return "";
        if (ev.status_code !== undefined) {
          let d = `HTTP ${ev.status_code}`;
          if (ev.tls) d += ` · TLS valid`;
          if (ev.tls_days_left !== undefined) d += ` · ${ev.tls_days_left}d left`;
          if (ev.latency_ms !== undefined) d += ` · ${ev.latency_ms}ms`;
          return d;
        }
        return ev.reason || "";
      }

      let lastFreeScanResult = null;
      function renderResults(r) {
        lastFreeScanResult = r;
        if (typeof r.scans_remaining === "number") {
          scanExhausted = r.scans_remaining <= 0;
          document.getElementById("scanAllowance").textContent = scanExhausted
            ? "· Free scan used"
            : `· ${r.scans_remaining} free scan${r.scans_remaining === 1 ? "" : "s"} left`;
        }
        const res = r.result;
        const historyKey = `cs_scan_history:${r.hostname}`;
        let prior = null;
        try {
          const history = JSON.parse(localStorage.getItem(historyKey) || "[]");
          prior = history[history.length - 1] || null;
          history.push({ completed_at: res.completed_at, risk_score: res.risk_summary?.score, fingerprints: (res.findings || []).map(f => f.fingerprint) });
          localStorage.setItem(historyKey, JSON.stringify(history.slice(-10)));
        } catch (_) {}
        if (prior) {
          const priorSet = new Set(prior.fingerprints || []);
          const currentSet = new Set((res.findings || []).map(f => f.fingerprint));
          const newCount = [...currentSet].filter(v => !priorSet.has(v)).length;
          const resolvedCount = [...priorSet].filter(v => !currentSet.has(v)).length;
          document.getElementById("findingTrend").textContent = `Compared with previous scan: ${newCount} new finding(s), ${resolvedCount} resolved finding(s), score ${prior.risk_score ?? "n/a"} → ${res.risk_summary?.score ?? "n/a"}.`;
        } else {
          document.getElementById("findingTrend").textContent = "First saved baseline for this hostname. Retest later to compare remediation progress.";
        }
        document.getElementById("resultsHost").textContent = r.hostname;
        document.getElementById("resultsTime").textContent =
          `Completed ${new Date(res.completed_at).toLocaleString()} · Web basic scope`;

        // Score ring
        const scoreRisk = res.risk_summary || {};
        const total = res.findings.length;
        const crit = res.findings.filter(f => f.severity === "critical").length;
        const high = res.findings.filter(f => f.severity === "high").length;
        const color = crit > 0 ? "var(--danger)" : high > 0 ? "#f97316" : total === 0 ? "var(--emerald)" : "var(--gold)";
        const grade = scoreRisk.grade || (crit > 0 ? "D" : high > 0 ? "C" : total <= 1 ? "A" : total <= 3 ? "B" : "C");
        const ring = document.getElementById("scoreRing");
        ring.textContent = grade;
        ring.title = scoreRisk.method ? `${scoreRisk.label || "Risk result"} · ${scoreRisk.score}/100 · ${scoreRisk.method}` : `${scoreRisk.score || 0}/100`;
        ring.style.borderColor = color;
        ring.style.color = color;

        // IP, CMS, Hosting, TLS Expiry & Website Description
        const ips = (res.resolved_addresses && res.resolved_addresses.length) ? res.resolved_addresses.join(", ") : (res.primary_ip || "Unavailable");
        const cms = res.cms || {};
        const cmsText = (cms.name && cms.name !== "Not detected"
          ? `${cms.name} (${cms.confidence} confidence)${cms.server ? " · " + cms.server : ""}`
          : `Not detected${cms.server ? " · Server: " + cms.server : ""}`)
          + ((cms.technologies && cms.technologies.length) ? ` · Stack: ${cms.technologies.join(", ")}` : "");
        const hosting = res.hosting || {};
        const hostingText = hosting.provider ? `${hosting.provider}${hosting.ptr && hosting.ptr !== hosting.provider ? " (" + hosting.ptr + ")" : ""}` : "Unknown";
        const httpsCheck = (res.checks || []).find(c => c.type === "https_head");
        const tlsExp = res.tls_expires_at || (httpsCheck && httpsCheck.evidence && httpsCheck.evidence.tls_expires_at) || null;
        const tlsDays = httpsCheck && httpsCheck.evidence && httpsCheck.evidence.tls_days_left;
        const tlsExpText = tlsExp ? `${tlsExp}${tlsDays !== undefined && tlsDays !== null ? ` (${tlsDays}d left)` : ""}` : "No TLS / Unavailable";
        const siteInfo = res.site_info || {};
        const rawDesc = siteInfo.description || siteInfo.title || "No meta description found";
        const descText = rawDesc.length > 110 ? rawDesc.slice(0, 107).replace(/\s+\S*$/, "") + "…" : rawDesc;
        document.getElementById("metaGrid").innerHTML = `
    <div class="check-cell"><div class="check-dot" style="background:#60a5fa"></div><div class="check-info"><b>Resolved IP</b><span style="font-family:ui-monospace,monospace">${esc(ips)}</span></div></div>
    <div class="check-cell"><div class="check-dot" style="background:#a78bfa"></div><div class="check-info"><b>Detected CMS</b><span>${esc(cmsText)}</span></div></div>
    <div class="check-cell"><div class="check-dot" style="background:#38bdf8"></div><div class="check-info"><b>Hosting / Edge</b><span>${esc(hostingText)}</span></div></div>
    <div class="check-cell"><div class="check-dot" style="background:#10b981"></div><div class="check-info"><b>TLS Expiring Date</b><span>${esc(tlsExpText)}</span></div></div>
    <div class="check-cell" style="grid-column:1/-1"><div class="check-dot" style="background:#94a3b8"></div><div class="check-info"><b>Website Description</b><span>${esc(descText)}</span></div></div>`;

        // Checks grid
        document.getElementById("checksGrid").innerHTML = res.checks.map(c => `
    <div class="check-cell" style="border-color:${c.status === "passed" ? "var(--badge-up-line)" : "var(--badge-down-line)"}">
      <div class="check-dot" style="background:${c.status==='passed'?'var(--emerald)':'var(--danger)'}"></div>
      <div class="check-info"><b>${esc(checkLabel(c.type))}</b><span>${esc(tlsDetail(c.evidence))}</span></div>
    </div>`).join("");

        const auth = res.authenticated_page;
        const authBox = document.getElementById("authScanResult");
        if (auth) {
          authBox.style.display = "block";
          authBox.innerHTML = `<b>Protected-page check</b><div class="muted small" style="margin-top:6px">Status: ${esc(auth.status)} · HTTP ${esc(auth.protected_status_code ?? auth.login_status_code ?? "unavailable")} · Path: ${esc(auth.protected_path || "")}</div>${auth.success_text_matched?'<div class="notice">The configured success text was found on the protected page.</div>':''}${(auth.limitations||[]).map(x=>`<div class="notice">${esc(x)}</div>`).join("")}`;
        } else { authBox.style.display = "none"; authBox.innerHTML = ""; }

        // Findings (ordered: critical, high, medium, low, info)
        const sevOrder = ["critical", "high", "medium", "low", "info"];
        const fl = document.getElementById("findingsList");
        if (res.findings.length === 0) {
          fl.innerHTML = `<div class="clean-banner"><h3 style="color:var(--emerald);margin:0 0 6px">All checks passed!</h3><p class="muted">No findings on this baseline scan. Consider a full VA assessment for deeper coverage.</p></div>`;
        } else {
          const sorted = [...res.findings].sort((a, b) => {
            const ia = sevOrder.indexOf((a.severity || "").toLowerCase());
            const ib = sevOrder.indexOf((b.severity || "").toLowerCase());
            return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
          });
          const counts = sevOrder.map(s => {
            const n = sorted.filter(f => (f.severity || "").toLowerCase() === s).length;
            return `<span class="sev ${s}" style="margin-right:6px">${s}: ${n}</span>`;
          }).join("");
          fl.innerHTML = `<div style="margin-bottom:14px">${counts}</div>` + sorted.map(f => `
      <div class="finding-row ${esc(f.severity)}">
        <span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>
        <b style="font-size:14px">${esc(f.title)}</b>
        <p class="muted small" style="margin:4px 0 6px">${esc(f.description)}</p>
        ${f.evidence ? `<details class="muted small"><summary>Evidence</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(JSON.stringify(f.evidence, null, 2))}</pre></details>` : ""}
        <div style="font-size:12px;color:var(--rec-ink)">Recommendation: ${esc(f.recommendation)}</div>
        ${f.remediation ? `<div class="muted small" style="margin-top:8px">Priority: ${esc(f.remediation.priority)} · Owner: ${esc(f.remediation.owner)} · Retest: ${esc(f.remediation.verification)}</div>` : ""}
      </div>`).join("");
        }

        // Risk summary
        const risk = res.risk_summary || {};
        const riskCounts = risk.counts || {};
        const summaryText = risk.label ? `${risk.label} · Score ${risk.score}/100` : (crit > 0 ? "Critical risk" : high > 0 ? "High risk" : "Baseline reviewed");
        document.getElementById("findingsSection").insertAdjacentHTML("afterbegin", `
          <div class="muted small" style="margin:0 0 12px">${summaryText}</div>
          <div class="risk-count-grid" style="display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-bottom:12px">
            ${Object.entries(riskCounts).map(([k, v]) => {
              const label = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" }[k] || k;
              return `<div class="sev ${k}" style="font-size:13px;text-align:center">${label}: ${v}</div>`;
            }).join("")}
          </div>`);

        document.getElementById("resultsCard").style.display = "block";
        document.getElementById("resultsCard").scrollIntoView({ behavior: "smooth", block: "start" });
        const qHost = new URLSearchParams(location.search).get("host");
      if (qHost) document.getElementById("hostInput").value = qHost;
      loadQuota();
      }

      document.getElementById("scanBtn").onclick = async () => {
        if (signInRequired && !signedInUser) { msg(document.getElementById("scanMsg"), "Sign in with Google before scanning.", true); return; }
        const host = document.getElementById("hostInput").value.trim();
        if (!host) { msg(document.getElementById("scanMsg"), "Please enter a hostname.", true); return; }
        if (!document.getElementById("consentCb").checked) {
          msg(document.getElementById("scanMsg"), "Please tick the authorisation checkbox before scanning.", true); return;
        }
        let login;
        try { login = collectAuthScan(); } catch (e) { msg(document.getElementById("scanMsg"), e.message, true); return; }
        document.getElementById("scanMsg").innerHTML = "";
        document.getElementById("progressHost").textContent = host;
        document.getElementById("progressWrap").style.display = "block";
        document.getElementById("resultsCard").style.display = "none";
        document.getElementById("scanBtn").disabled = true;
        document.getElementById("scanBtn").textContent = "Scanning…";
        const steps = ["Resolving DNS…", `Connecting to ${host}…`, "Probing HTTPS…", "Checking HTTP redirect…", "Auditing security headers…", "Building report…"];
        let si = 0;
        const stepTimer = setInterval(() => { document.getElementById("progressText").textContent = steps[Math.min(si++, steps.length - 1)]; }, 3500);
        try {
          const payload = { hostname: host, confirmed_authorised: true };
          if (login) payload.login = login;
          const r = await apiFetch("/free-scan", { method: "POST", body: JSON.stringify(payload) });
          clearInterval(stepTimer);
          document.getElementById("progressWrap").style.display = "none";
          renderResults(r);
        } catch (e) {
          clearInterval(stepTimer);
          document.getElementById("progressWrap").style.display = "none";
          msg(document.getElementById("scanMsg"), e.message, true);
          if (/sign in/i.test(e.message)) loadSignIn();
          if (/free scan is used/i.test(e.message)) {
            scanExhausted = true;
            document.getElementById("scanAllowance").textContent = "· Free scan used";
          }
        } finally {
          document.getElementById("authPassword").value = "";
          document.getElementById("scanBtn").disabled = scanExhausted;
          document.getElementById("scanBtn").textContent = "Run Scan";
        }
      };

      document.getElementById("hostInput").addEventListener("keydown", e => {
        if (e.key === "Enter") document.getElementById("scanBtn").click();
      });

      document.getElementById("scanAgainBtn").onclick = () => {
        document.getElementById("resultsCard").style.display = "none";
        document.getElementById("hostInput").focus();
      };

      document.getElementById("downloadCsvBtn").onclick = () => {
        if (!lastFreeScanResult) return;
        const res = lastFreeScanResult.result || {};
        const order = ["critical", "high", "medium", "low", "info"];
        const findings = [...(res.findings || [])].sort((a, b) => order.indexOf((a.severity || "").toLowerCase()) - order.indexOf((b.severity || "").toLowerCase()));
        const rows = [["Severity","Finding","Description","Evidence","Recommendation","Fingerprint"], ...findings.map(f => [f.severity || "", f.title || "", f.description || "", f.evidence ? JSON.stringify(f.evidence) : "", f.recommendation || "", f.fingerprint || ""])];
        const csv = rows.map(row => row.map(v => { let value=String(v ?? ""); if (/^[\s]*[=+@-]/.test(value)) value="'"+value; return `"${value.replaceAll('"','""')}"`; }).join(",")).join("\r\n");
        downloadReport(reportFilename(lastFreeScanResult.hostname, "findings.csv"), "\ufeff" + csv, "text/csv;charset=utf-8");
      };

      document.getElementById("downloadJsonBtn").onclick = () => {
        if (!lastFreeScanResult) return;
        downloadReport(reportFilename(lastFreeScanResult.hostname, `${new Date().toISOString().slice(0,10)}.json`), JSON.stringify(lastFreeScanResult, null, 2), "application/json;charset=utf-8");
      };
      document.getElementById("printReportBtn").onclick = () => window.print();

      // --- Findings filter ---
      const allFindings = () => Array.from(document.querySelectorAll("#findingsList > .finding-row"));
      const updateFindingTrend = () => {
        const activeFilter = document.querySelector(".finding-filter.active");
        const filter = activeFilter ? activeFilter.dataset.filter : "all";
        const trendEl = document.getElementById("findingTrend");
        const findings = allFindings();
        const total = findings.length;
        const visible = filter === "all" ? total : findings.filter(f => f.classList.contains(esc(filter))).length;
        trendEl.innerHTML = `Showing ${visible} of ${total} finding${total === 1 ? "" : "s"}: ${visible === 0 ? "none" : ""}`;
        findings.forEach(f => f.style.display = filter === "all" || f.classList.contains(esc(filter)) ? "flex" : "none");
      };
      document.querySelectorAll(".finding-filter").forEach(button => {
        button.onclick = () => {
          document.querySelectorAll(".finding-filter").forEach(b => b.classList.remove("active"));
          button.classList.add("active");
          const filter = button.dataset.filter;
          document.querySelectorAll(".finding-row").forEach(row => {
            row.style.display = filter === "all" || row.classList.contains(filter) ? "block" : "none";
          });
        };
      });
      updateFindingTrend();
      loadSignIn();
    
