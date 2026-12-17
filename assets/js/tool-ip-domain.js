(() => {
  const $ = (id) => document.getElementById(id);
  const shell = $("tool-ip-domain");
  if (!shell) return;

  const PROXY_BASE = (shell.dataset.iocProxy || "").trim().replace(/\/+$/, "");
  const esc = (s) =>
    String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const escKql = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');

  let lastResult = null;
  let kqlPlatform = "xdr";
  let lastKql = "";

  const fetchJsonTimeout = async (url, ms = 9000) => {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), ms) : null;
    try {
      const res = await fetch(url, { signal: controller ? controller.signal : undefined });
      const data = await res.json().catch(() => null);
      return { ok: res.ok, status: res.status, data };
    } catch (_) {
      return { ok: false, status: 0, data: null };
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  // Fail-safe browser fallback if Cloudflare Worker is ever unreachable (uses public DoH + RDAP)
  const fallbackClientLookup = async (raw) => {
    const cleaned = String(raw || "")
      .trim()
      .replace(/^hxxps?:\/\//i, "")
      .replace(/^https?:\/\//i, "")
      .replace(/\[\.\]/g, ".")
      .replace(/\(\.\)/g, ".")
      .split("/")[0]
      .replace(/:\d+$/, "")
      .replace(/\.$/, "")
      .toLowerCase();
    const isIp = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(cleaned);
    const doh = async (name, type) => {
      const r = await fetchJsonTimeout(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, 4500);
      return r.ok && r.data && Array.isArray(r.data.Answer) ? r.data.Answer.map((a) => String(a.data || "").trim()) : [];
    };
    const [aRecs, mxRecs, rdapRes] = await Promise.all([
      isIp ? Promise.resolve([]) : doh(cleaned, "A"),
      isIp ? Promise.resolve([]) : doh(cleaned, "MX"),
      fetchJsonTimeout(isIp ? `https://rdap.org/ip/${encodeURIComponent(cleaned)}` : `https://rdap.org/domain/${encodeURIComponent(cleaned)}`, 5000)
    ]);
    const rdapData = rdapRes.ok ? rdapRes.data : null;
    const regEv = rdapData && Array.isArray(rdapData.events)
      ? rdapData.events.find((e) => String(e.eventAction || "").toLowerCase() === "registration")
      : null;
    const created = regEv ? regEv.eventDate : "";
    const ageDays = created ? Math.max(0, Math.floor((Date.now() - Date.parse(created)) / 86400000)) : null;
    const tags = [{ label: "⚠ Fallback Mode (Worker Offline)", tone: "warn", detail: "Showing direct DoH + RDAP + KQL sweep" }];
    if (ageDays !== null) {
      tags.push({
        label: ageDays < 30 ? `🍼 Newly Registered (${ageDays}d old)` : ageDays < 90 ? `⚠ Young Domain (${ageDays}d old)` : `🏛 Established (${(ageDays / 365.25).toFixed(1)} yrs)`,
        tone: ageDays < 30 ? "danger" : ageDays < 90 ? "warn" : "cyan",
        detail: `Created ${created.slice(0, 10)}`
      });
    }
    if (rdapData?.country) {
      tags.push({ label: `🌍 ${rdapData.country}`, tone: "cyan", detail: "RDAP country" });
    }
    return {
      query: cleaned,
      type: isIp ? "ip" : "domain",
      tags,
      sources: ["Cloudflare DoH", rdapData ? "RDAP" : ""].filter(Boolean),
      degraded: ["Live Worker Proxy"],
      dns: { a: aRecs, aaaa: [], mx: mxRecs, ptr: [] },
      rdap: rdapData ? { name: rdapData.name || "", country: rdapData.country || "", created, ageDays, handle: rdapData.handle || "" } : null
    };
  };

  const buildSweepKql = (data, platform) => {
    if (!data || !data.query) return "";
    const ts = platform === "sentinel" ? "TimeGenerated" : "Timestamp";
    const q = escKql(data.query);
    if (data.type === "ip") {
      return [
        `// ${platform === "sentinel" ? "Microsoft Sentinel" : "Defender XDR"} IP Sweep for ${data.query}`,
        `let Lookback = 30d;`,
        `let TargetIP = "${q}";`,
        `union`,
        `(\n    DeviceNetworkEvents\n    | where ${ts} > ago(Lookback)\n    | where RemoteIP == TargetIP\n    | project EventTime = ${ts}, Source = "DeviceNetworkEvents", Entity = DeviceName, Detail = strcat(InitiatingProcessFileName, " -> ", RemoteIP, ":", RemotePort, " ", RemoteUrl)\n),`,
        `(\n    EmailEvents\n    | where ${ts} > ago(Lookback)\n    | where SenderIPv4 == TargetIP\n    | project EventTime = ${ts}, Source = "EmailEvents", Entity = RecipientEmailAddress, Detail = strcat("From: ", SenderFromAddress, " | Subj: ", Subject)\n),`,
        `(\n    AADSignInEventsBeta\n    | where ${ts} > ago(Lookback)\n    | where IPAddress == TargetIP\n    | project EventTime = ${ts}, Source = "EntraSignIn", Entity = AccountUpn, Detail = strcat("App: ", Application, " | ErrorCode: ", ErrorCode)\n)`,
        `| order by EventTime desc`
      ].join("\n");
    }
    const extraIps = (data.dns && Array.isArray(data.dns.a) ? data.dns.a : []).slice(0, 6);
    return [
      `// ${platform === "sentinel" ? "Microsoft Sentinel" : "Defender XDR"} Domain Sweep for ${data.query}`,
      `let Lookback = 30d;`,
      `let TargetDomain = "${q}";`,
      extraIps.length ? `let ResolvedIPs = dynamic([${extraIps.map((i) => `"${escKql(i)}"`).join(", ")}]);` : "",
      `union`,
      `(\n    DeviceNetworkEvents\n    | where ${ts} > ago(Lookback)\n    | where RemoteUrl has TargetDomain${extraIps.length ? " or RemoteIP in (ResolvedIPs)" : ""}\n    | project EventTime = ${ts}, Source = "DeviceNetworkEvents", Entity = DeviceName, Detail = strcat(InitiatingProcessFileName, " -> ", RemoteUrl, " (", RemoteIP, ")")\n),`,
      `(\n    UrlClickEvents\n    | where ${ts} > ago(Lookback)\n    | where Url has TargetDomain\n    | project EventTime = ${ts}, Source = "UrlClickEvents", Entity = AccountUpn, Detail = strcat(ActionType, " -> ", Url)\n),`,
      `(\n    EmailEvents\n    | where ${ts} > ago(Lookback)\n    | where SenderFromDomain =~ TargetDomain or SenderMailFromDomain =~ TargetDomain\n    | project EventTime = ${ts}, Source = "EmailEvents", Entity = RecipientEmailAddress, Detail = strcat("From: ", SenderFromAddress, " | Subj: ", Subject)\n)`,
      `| order by EventTime desc`
    ].filter(Boolean).join("\n");
  };

  const renderKql = () => {
    lastKql = buildSweepKql(lastResult, kqlPlatform);
    $("id-kql").textContent = lastKql;
  };

  const renderResult = (data) => {
    lastResult = data;
    $("id-type-badge").textContent = data.type === "ip" ? "IPv4" : "DOMAIN";
    $("id-title").textContent = data.query;

    // Easy-to-read triage tags
    const toneClass = (t) =>
      t === "danger" ? "badge-danger" :
      t === "warn" ? "badge-warn" :
      t === "ok" ? "badge-accent" :
      t === "cyan" ? "badge-cyan" : "badge-muted";

    $("id-tags").innerHTML = (data.tags || []).map((t) =>
      `<span class="badge triage-pill ${toneClass(t.tone)}" title="${esc(t.detail || "")}">${esc(t.label)}</span>`
    ).join("");

    const srcStr = (data.sources || []).length ? `Sources: ${data.sources.join(", ")}` : "Local validation only";
    const degStr = (data.degraded || []).length ? ` · Unavailable: ${data.degraded.join(", ")}` : "";
    $("id-sources-line").textContent = srcStr + degStr;

    // External pivots + share button
    const qEnc = encodeURIComponent(data.query);
    const pivots = [
      data.type === "domain"
        ? `<a class="mini-tab" href="/tools/email-dns/?domain=${qEnc}">🛡 Audit Email DNS ↗</a>`
        : "",
      `<a class="mini-tab" href="https://www.virustotal.com/gui/${data.type === "ip" ? "ip-address" : "domain"}/${qEnc}" target="_blank" rel="noopener">VirusTotal ↗</a>`,
      `<a class="mini-tab" href="https://otx.alienvault.com/indicator/${data.type === "ip" ? "ip" : "domain"}/${qEnc}" target="_blank" rel="noopener">OTX ↗</a>`,
      data.type === "ip"
        ? `<a class="mini-tab" href="https://www.abuseipdb.com/check/${qEnc}" target="_blank" rel="noopener">AbuseIPDB ↗</a>`
        : "",
      data.type === "ip"
        ? `<a class="mini-tab" href="https://viz.greynoise.io/ip/${qEnc}" target="_blank" rel="noopener">GreyNoise ↗</a>`
        : "",
      `<button type="button" id="id-share" class="btn-outline" style="padding:0.25rem 0.6rem; font-size:0.75rem;">🔗 Share</button>`
    ];
    $("id-pivots").innerHTML = pivots.join("");
    const shareBtn = $("id-share");
    if (shareBtn) {
      shareBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(window.location.href);
          const orig = shareBtn.textContent;
          shareBtn.textContent = "✓ Copied!";
          setTimeout(() => { shareBtn.textContent = orig; }, 1500);
        } catch (_) {}
      });
    }

    // Detail cards
    const cards = [];

    // 1. Registration / Ownership (RDAP)
    if (data.rdap || data.hostRdap) {
      const r = data.rdap || data.hostRdap;
      const rows = [
        ["Org / Name", r.name || "—"],
        ["Registrar", r.registrar || "—"],
        ["Country", r.country || data.otx?.country || "—"],
        ["ASN", data.otx?.asn || "—"],
        ["CIDR / Range", r.cidr || data.hostRdap?.cidr || "—"],
        ["Registered", r.created ? `${r.created.slice(0, 10)}${r.ageDays !== null ? ` (${r.ageDays} days old)` : ""}` : "—"],
        ["Expires", r.expires ? r.expires.slice(0, 10) : "—"],
        ["Abuse Email", r.abuseEmail || "—"]
      ].filter(([, v]) => v && v !== "—");
      cards.push(`
        <div class="tool-section-card">
          <h4>Ownership &amp; RDAP Metadata</h4>
          <div class="tool-kv-grid">${rows.map(([k, v]) => `<div class="tool-kv-row"><span class="tool-kv-key">${esc(k)}</span><span class="tool-kv-val mono">${esc(v)}</span></div>`).join("")}</div>
        </div>
      `);
    }

    // 2. DNS / Resolution
    if (data.dns) {
      const aLinks = (data.dns.a || []).map((ip) =>
        `<button type="button" class="mini-tab" data-pivot-q="${esc(ip)}">${esc(ip)} 🔍</button>`
      ).join(" ");
      cards.push(`
        <div class="tool-section-card">
          <h4>DNS &amp; Resolution</h4>
          <div class="tool-kv-grid">
            ${aLinks ? `<div class="tool-kv-row"><span class="tool-kv-key">IPv4 (A)</span><span class="tool-kv-val">${aLinks}</span></div>` : ""}
            ${(data.dns.aaaa || []).length ? `<div class="tool-kv-row"><span class="tool-kv-key">IPv6 (AAAA)</span><span class="tool-kv-val mono">${esc(data.dns.aaaa.join(", "))}</span></div>` : ""}
            ${(data.dns.ptr || []).length ? `<div class="tool-kv-row"><span class="tool-kv-key">Reverse PTR</span><span class="tool-kv-val mono">${esc(data.dns.ptr.join(", "))}</span></div>` : ""}
            ${(data.dns.mx || []).length ? `<div class="tool-kv-row"><span class="tool-kv-key">MX</span><span class="tool-kv-val mono">${esc(data.dns.mx.join(", "))}</span></div>` : ""}
          </div>
        </div>
      `);
    }

    // 3. Threat Intelligence (OTX + ThreatFox + URLhaus + GreyNoise)
    const threatLines = [];
    if (data.greynoise) {
      threatLines.push(`GreyNoise: ${data.greynoise.classification.toUpperCase()} | RIOT=${data.greynoise.riot} | Noise=${data.greynoise.noise}${data.greynoise.name ? ` (${data.greynoise.name})` : ""}`);
    }
    if (data.otx) {
      threatLines.push(`AlienVault OTX: ${data.otx.pulseCount} pulse(s)${data.otx.validations?.length ? ` · Validations: ${data.otx.validations.join(", ")}` : ""}`);
      (data.otx.pulses || []).slice(0, 4).forEach((p) => threatLines.push(`  • ${p.name}`));
    }
    if ((data.threatfox || []).length > 0) {
      threatLines.push(`ThreatFox: ${data.threatfox.length} active IOC match(es)`);
      data.threatfox.slice(0, 4).forEach((t) => threatLines.push(`  • ${t.malware} (${t.threatType}) [${t.confidence}%] ${t.ioc}`));
    }
    if (data.urlhaus && data.urlhaus.urlCount > 0) {
      threatLines.push(`URLhaus: ${data.urlhaus.urlCount} malicious URL(s)`);
      (data.urlhaus.recentUrls || []).slice(0, 3).forEach((u) => threatLines.push(`  • [${u.status}] ${u.threat}: ${u.url.replace(/^https?:\/\//i, "hxxp://").replace(/\./g, "[.]")}`));
    }
    cards.push(`
      <div class="tool-section-card">
        <h4>Threat Intelligence Hits</h4>
        <pre class="tool-mini-pre">${esc(threatLines.length ? threatLines.join("\n") : "No threat intel hits reported.")}</pre>
      </div>
    `);

    // 4. Shodan InternetDB (Open Ports & Exposed CVEs)
    if (data.shodan) {
      const cveChips = (data.shodan.vulns || []).map((c) =>
        `<a class="badge badge-danger" href="/hunting/builder/?cve=${encodeURIComponent(c)}" title="Open in CVE → IOC KQL Builder">${esc(c)} ⚡</a>`
      ).join(" ");
      cards.push(`
        <div class="tool-section-card">
          <h4>Exposure (Shodan InternetDB · ${esc(data.shodan.ip)})</h4>
          <div class="tool-kv-grid">
            <div class="tool-kv-row"><span class="tool-kv-key">Open Ports</span><span class="tool-kv-val mono">${esc((data.shodan.ports || []).join(", ") || "None indexed")}</span></div>
            <div class="tool-kv-row"><span class="tool-kv-key">Tags</span><span class="tool-kv-val mono">${esc((data.shodan.tags || []).join(", ") || "—")}</span></div>
            <div class="tool-kv-row"><span class="tool-kv-key">Hostnames</span><span class="tool-kv-val mono">${esc((data.shodan.hostnames || []).join(", ") || "—")}</span></div>
            ${cveChips ? `<div class="tool-kv-row"><span class="tool-kv-key">Exposed CVEs</span><span class="tool-kv-val" style="display:flex; flex-wrap:wrap; gap:0.3rem;">${cveChips}</span></div>` : ""}
          </div>
        </div>
      `);
    }

    $("id-cards").innerHTML = cards.join("");
    $("id-cards").querySelectorAll("[data-pivot-q]").forEach((btn) => {
      btn.addEventListener("click", () => runLookup(btn.dataset.pivotQ));
    });

    renderKql();
    $("id-results").classList.remove("is-hidden");
  };

  const runLookup = async (raw) => {
    const q = String(raw || "").trim();
    if (!q) return;
    $("id-input").value = q;
    const btn = $("id-run");
    const statusEl = $("id-status");
    btn.textContent = "⏳ Triaging...";
    statusEl.textContent = `Querying threat intel, RDAP, Shodan InternetDB, GreyNoise & DNS for ${q}...`;

    try {
      const u = new URL(window.location.href);
      u.searchParams.set("q", q);
      window.history.replaceState({}, "", u.toString());
    } catch (_) {}

    try {
      let result = null;
      if (PROXY_BASE) {
        const res = await fetchJsonTimeout(`${PROXY_BASE}/intel?q=${encodeURIComponent(q)}`, 10000);
        if (res.status === 400 && res.data?.error) {
          statusEl.textContent = res.data.error;
          return;
        }
        if (res.ok && res.data && res.data.query) {
          result = res.data;
        }
      }
      if (!result) {
        result = await fallbackClientLookup(q);
      }
      statusEl.textContent = `Triage complete for ${result.query}.`;
      renderResult(result);
    } finally {
      btn.textContent = "🔍 Triage";
    }
  };

  $("id-run").addEventListener("click", () => runLookup($("id-input").value));
  $("id-input").addEventListener("keydown", (e) => { if (e.key === "Enter") runLookup($("id-input").value); });
  document.querySelectorAll("[data-demo-q]").forEach((b) => {
    b.addEventListener("click", () => runLookup(b.dataset.demoQ));
  });
  document.querySelectorAll("[data-id-plat]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-id-plat]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      kqlPlatform = b.dataset.idPlat;
      renderKql();
    });
  });
  $("id-copy-kql").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastKql);
      const b = $("id-copy-kql");
      const orig = b.textContent;
      b.textContent = "✓ Copied!";
      setTimeout(() => { b.textContent = orig; }, 1600);
    } catch (_) {}
  });

  const params = new URLSearchParams(window.location.search);
  if (params.get("q")) {
    runLookup(params.get("q"));
  }
})();
