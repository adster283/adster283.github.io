(() => {
  const $ = (id) => document.getElementById(id);
  const shell = $("cve-hunter");
  const codeEl = $("kb-code-preview");
  if (!shell || !codeEl) return;

  const IOC_PROXY_URL = (shell.dataset.iocProxy || "").trim().replace(/\/+$/, "");
  const IOC_DB_URL = (shell.dataset.iocDb || "/cve-iocs.json").trim();

  const state = {
    cve: "",
    platform: "xdr",
    lookback: "30d",
    intel: null,
    extraIocs: { ips: [], domains: [], hashes: [], keywords: [] }
  };

  let cachedIocDb = null;
  let lastKql = "";
  let lastFilename = "CVE-IOC-Hunt.kql";
  let activeRequestId = 0;

  const fetchWithTimeout = async (url, timeoutMs = 5000) => {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    try {
      return await fetch(url, controller ? { signal: controller.signal } : undefined);
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  const fetchJsonSafe = async (url, fallback, timeoutMs = 5000) => {
    try {
      const res = await fetchWithTimeout(url, timeoutMs);
      if (!res.ok) return { ok: false, data: fallback };
      const data = await res.json();
      return { ok: true, data };
    } catch (_) {
      return { ok: false, data: fallback };
    }
  };

  const fetchTextSafe = async (url, fallback = "", timeoutMs = 5000) => {
    try {
      const res = await fetchWithTimeout(url, timeoutMs);
      if (!res.ok) return { ok: false, data: fallback };
      const data = await res.text();
      return { ok: true, data };
    } catch (_) {
      return { ok: false, data: fallback };
    }
  };

  const escHtml = (s) =>
    String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const escKql = (s) => String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"');

  const uniq = (arr) => Array.from(new Set((arr || []).map((x) => String(x || "").trim()).filter(Boolean)));

  const fmtDynamic = (arr) => {
    const clean = uniq(arr);
    if (clean.length === 0) return "dynamic([])";
    const q = clean.map((s) => `"${escKql(s)}"`);
    if (q.join(", ").length <= 64) return `dynamic([${q.join(", ")}])`;
    const rows = [];
    for (let i = 0; i < q.length; i += 3) {
      rows.push(`    ${q.slice(i, i + 3).join(", ")}`);
    }
    return `dynamic([\n${rows.join(",\n")}\n])`;
  };

  const loadIocDb = async () => {
    if (cachedIocDb) return cachedIocDb;
    const res = await fetchJsonSafe(IOC_DB_URL, null, 4000);
    if (res.ok && res.data && typeof res.data === "object" && res.data.cves && typeof res.data.cves === "object") {
      cachedIocDb = res.data;
      return cachedIocDb;
    }
    return { cves: {} };
  };

  // Extract real exploit HTTP paths & signatures from ProjectDiscovery Nuclei CVE YAML templates
  const parseNucleiYaml = (yamlText) => {
    if (!yamlText) return [];
    const found = [];

    // Match path lines like: "{{BaseURL}}/SetupWizard.aspx" or "GET /cgi-bin/..."
    const baseUrlPaths = yamlText.match(/\{\{(?:BaseURL|RootURL)\}\}(\/[^\s"'`{}]+)/gi) || [];
    baseUrlPaths.forEach((m) => {
      const p = m.replace(/\{\{(?:BaseURL|RootURL)\}\}/i, "").split("?")[0].trim();
      if (p.length >= 4 && p !== "/" && !/^\/(index|login|robots\.txt|favicon\.ico)/i.test(p)) {
        found.push(p);
      }
    });

    const httpLines = yamlText.match(/\b(?:GET|POST|PUT|DELETE|PATCH)\s+(\/[^\s"'`{}]+)/g) || [];
    httpLines.forEach((m) => {
      const p = m.replace(/^[A-Z]+\s+/, "").split("?")[0].trim();
      if (p.length >= 4 && p !== "/" && !/^\/(index|login|robots\.txt|favicon\.ico)/i.test(p)) {
        found.push(p);
      }
    });

    // Catch classic exploit payload indicators (e.g., jndi:ldap, ../.., cmd=, /+CSCOE+/, /dana-na/)
    const sigs = yamlText.match(/(?:jndi:(?:ldap|rmi|dns)|\/\+CSCOE\+\/|\/dana-na\/|\/SetupWizard\.aspx|\/cgi-bin\/[A-Za-z0-9_.-]+|\/api\/v[0-9]\/[A-Za-z0-9_/-]+)/gi) || [];
    sigs.forEach((s) => found.push(s));

    return uniq(found).slice(0, 12);
  };

  // Extract keywords/products from CVE description when no Nuclei template exists
  const extractSummaryKeywords = (cve, summary, packages) => {
    const kws = [cve];
    (packages || []).forEach((p) => { if (p && p.length >= 3) kws.push(p); });
    const text = String(summary || "");
    const pathHits = text.match(/(?:\/[A-Za-z0-9_.-]{2,}){2,}/g) || [];
    pathHits.forEach((p) => {
      if (!/^\/(etc|usr|var|bin|lib)\/?$/i.test(p)) kws.push(p);
    });
    const binHits = text.match(/\b[A-Za-z0-9_-]+\.(?:exe|dll|aspx|jsp|php|cgi|jar|so)\b/gi) || [];
    binHits.forEach((b) => kws.push(b));
    return uniq(kws).slice(0, 12);
  };

  // Refang & extract IPs, domains/URLs, hashes from any pasted text
  const extractIocsFromText = (raw) => {
    const clean = String(raw || "")
      .replace(/hxxps?/gi, (m) => (m.toLowerCase().startsWith("hxxps") ? "https" : "http"))
      .replace(/\[\.\]/g, ".")
      .replace(/\(\.\)/g, ".")
      .replace(/\[:\]/g, ":");

    const ipMatches = clean.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [];
    const ips = uniq(ipMatches).filter((ip) =>
      !/^(10\.|127\.|0\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)
    );

    const hashMatches = clean.match(/\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g) || [];
    const hashes = uniq(hashMatches.map((h) => h.toLowerCase()));

    const urlMatches = clean.match(/https?:\/\/[^\s"'<>)\]]+/gi) || [];
    const domMatches = clean.match(/\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|me|co|uk|nz|au|de|fr|nl|tk|pw|su|vip|online|site|cloud|shop|live)\b/gi) || [];
    const domains = uniq([...urlMatches, ...domMatches.map((d) => d.toLowerCase())]).filter(
      (d) => !/(nvd\.nist\.gov|github\.com|cisa\.gov|microsoft\.com|first\.org|otx\.alienvault\.com)/i.test(d)
    );

    return { ips, domains, hashes };
  };

  // Build surgical, ready-to-run Defender XDR / Sentinel KQL query for this CVE + IOCs
  const buildKql = () => {
    const intel = state.intel;
    if (!intel || !state.cve) {
      return `// Enter any CVE ID above (e.g. CVE-2026-131524 or CVE-2021-44228)\n// and click "Generate IOC Query" to build a ready-to-paste Defender XDR / Sentinel hunt.`;
    }

    const cve = state.cve;
    const tsCol = state.platform === "sentinel" ? "TimeGenerated" : "Timestamp";
    const ips = uniq([...(intel.ips || []), ...state.extraIocs.ips]);
    const domains = uniq([...(intel.domains || []), ...state.extraIocs.domains]);
    const hashes = uniq([...(intel.hashes || []), ...state.extraIocs.hashes]);
    const keywords = uniq([...(intel.keywords || []), ...state.extraIocs.keywords]);
    const software = uniq(intel.software || []);

    const hasIps = ips.length > 0;
    const hasDomains = domains.length > 0;
    const hasHashes = hashes.length > 0;
    const hasKeywords = keywords.length > 0;
    const hasSoftware = software.length > 0;

    const lines = [];
    lines.push(`// Name: ${cve}-IOC-and-Exposure-Hunt`);
    lines.push(`// Purpose: Hunt known IOCs (IPs, domains/URLs, hashes, exploit keywords) & TVM exposure for ${cve}.`);
    if (intel.sources.length > 0) {
      lines.push(`// Intel Sources: ${intel.sources.join(", ")}`);
    }
    lines.push(`// Platform: ${state.platform === "sentinel" ? "Microsoft Sentinel (TimeGenerated)" : "Defender XDR Advanced Hunting (Timestamp)"} | Lookback: ${state.lookback}`);
    lines.push(`// *************************************************************************`);
    lines.push(`let Lookback = ${state.lookback};`);
    lines.push(`let TargetCve = "${escKql(cve)}";`);
    if (hasIps) lines.push(`let KnownIocIPs = ${fmtDynamic(ips)};`);
    if (hasDomains) lines.push(`let KnownIocDomains = ${fmtDynamic(domains)};`);
    if (hasHashes) lines.push(`let KnownIocHashes = ${fmtDynamic(hashes)};`);
    if (hasKeywords) lines.push(`let ExploitKeywords = ${fmtDynamic(keywords)};`);
    if (hasSoftware) lines.push(`let TargetSoftware = ${fmtDynamic(software)};`);

    const legs = [];

    // 1. Direct TVM CVE Exposure
    legs.push([
      `    DeviceTvmSoftwareVulnerabilities`,
      `    | where CveId =~ TargetCve`,
      `    | project EventTime = datetime(null), DeviceId, DeviceName,`,
      `              Signal = "Vulnerable (TVM CVE)",`,
      `              Indicator = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),`,
      `              Detail = strcat("Severity: ", VulnerabilitySeverityLevel, " | Fix: ", RecommendedSecurityUpdate)`
    ].join("\n"));

    // 2. Software Inventory fallback (useful for 0-days before TVM maps the CVE)
    if (hasSoftware) {
      legs.push([
        `    DeviceTvmSoftwareInventory`,
        `    | where SoftwareName has_any (TargetSoftware)`,
        `    | project EventTime = datetime(null), DeviceId, DeviceName,`,
        `              Signal = "Affected software installed",`,
        `              Indicator = strcat(SoftwareName, " ", SoftwareVersion),`,
        `              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)`
      ].join("\n"));
    }

    // 3. Network IOCs (Known Malicious IPs + Domains/URLs + Exploit URI Paths)
    if (hasIps || hasDomains || hasKeywords) {
      const netConds = [];
      if (hasIps) netConds.push(`RemoteIP in (KnownIocIPs)`);
      if (hasDomains) netConds.push(`RemoteUrl has_any (KnownIocDomains)`);
      if (hasKeywords) netConds.push(`RemoteUrl has_any (ExploitKeywords)`);
      const isDirectIoc = hasIps || hasDomains;
      const sigExpr = isDirectIoc
        ? `iff(${[hasIps ? "RemoteIP in (KnownIocIPs)" : "", hasDomains ? "RemoteUrl has_any (KnownIocDomains)" : ""].filter(Boolean).join(" or ")}, "Known IOC hit (Network)", "Exploit keyword hit (Network)")`
        : `"Exploit keyword hit (Network)"`;

      legs.push([
        `    DeviceNetworkEvents`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | where ${netConds.join("\n        or ")}`,
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Signal = ${sigExpr},`,
        `              Indicator = strcat(RemoteIP, ":", tostring(RemotePort), iff(isnotempty(RemoteUrl), strcat(" | ", RemoteUrl), "")),`,
        `              Detail = strcat("Proc: ", InitiatingProcessFileName, " | Action: ", ActionType, " | Cmd: ", InitiatingProcessCommandLine)`
      ].join("\n"));
    }

    // 4. Process Command-Line & Hash IOCs
    if (hasHashes || hasKeywords) {
      const pConds = [];
      if (hasHashes) pConds.push(`SHA256 in~ (KnownIocHashes) or SHA1 in~ (KnownIocHashes) or MD5 in~ (KnownIocHashes)`);
      if (hasKeywords) pConds.push(`ProcessCommandLine has_any (ExploitKeywords) or FileName has_any (ExploitKeywords)`);
      const pSig = hasHashes
        ? `iff(SHA256 in~ (KnownIocHashes) or SHA1 in~ (KnownIocHashes) or MD5 in~ (KnownIocHashes), "Known IOC hit (Process Hash)", "Exploit keyword hit (Process)")`
        : `"Exploit keyword hit (Process)"`;

      legs.push([
        `    DeviceProcessEvents`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | where ${pConds.join("\n        or ")}`,
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Signal = ${pSig},`,
        `              Indicator = iff(isnotempty(SHA256), strcat(FileName, " [", SHA256, "]"), FileName),`,
        `              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Account: ", AccountName, " | Cmd: ", ProcessCommandLine)`
      ].join("\n"));
    }

    // 5. File Hash IOCs (dropped payloads / webshells)
    if (hasHashes) {
      legs.push([
        `    DeviceFileEvents`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | where SHA256 in~ (KnownIocHashes) or SHA1 in~ (KnownIocHashes) or MD5 in~ (KnownIocHashes)`,
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Signal = "Known IOC hit (File Hash)",`,
        `              Indicator = strcat(FileName, " [", coalesce(SHA256, SHA1, MD5), "]"),`,
        `              Detail = strcat("Path: ", FolderPath, " | Action: ", ActionType, " | InitProc: ", InitiatingProcessFileName)`
      ].join("\n"));
    }

    // 6. Related Defender Alerts
    const alertConds = [`Title contains TargetCve`];
    if (hasSoftware) alertConds.push(`Title has_any (TargetSoftware)`);
    legs.push([
      `    AlertInfo`,
      `    | where ${tsCol} > ago(Lookback)`,
      `    | where ${alertConds.join(" or ")}`,
      `    | project AlertId, AlertTime = ${tsCol}, Title, Severity`,
      `    | join kind=inner (`,
      `        AlertEvidence`,
      `        | where ${tsCol} > ago(Lookback)`,
      `        | where isnotempty(DeviceId)`,
      `        | summarize by AlertId, DeviceId`,
      `    ) on AlertId`,
      `    | project EventTime = AlertTime, DeviceId, DeviceName = "",`,
      `              Signal = "Related Defender alert",`,
      `              Indicator = Title,`,
      `              Detail = strcat("Alert: ", AlertId, " | Severity: ", Severity)`
    ].join("\n"));

    lines.push(`union`);
    lines.push(legs.map((l) => `(\n${l}\n)`).join(",\n"));
    lines.push(`| where isnotempty(DeviceId)`);
    lines.push(`| summarize`);
    lines.push(`    ObservedName = take_any(DeviceName),`);
    lines.push(`    IocHits = countif(Signal startswith "Known IOC hit"),`);
    lines.push(`    KeywordHits = countif(Signal startswith "Exploit keyword hit"),`);
    lines.push(`    AlertHits = countif(Signal == "Related Defender alert"),`);
    lines.push(`    IsVulnerableCve = countif(Signal == "Vulnerable (TVM CVE)") > 0,`);
    lines.push(`    IsSoftwarePresent = countif(Signal == "Affected software installed") > 0,`);
    lines.push(`    MatchedIndicators = make_set(Indicator, 20),`);
    lines.push(`    LastActivity = max(EventTime),`);
    lines.push(`    Evidence = make_set_if(strcat(tostring(EventTime), " | ", Signal, " | ", Detail), Signal !in ("Vulnerable (TVM CVE)", "Affected software installed"), 20)`);
    lines.push(`  by DeviceId`);
    lines.push(`| join kind=leftouter (`);
    lines.push(`    DeviceInfo`);
    lines.push(`    | where ${tsCol} > ago(Lookback)`);
    lines.push(`    | summarize arg_max(${tsCol}, *) by DeviceId`);
    lines.push(`    | project DeviceId, InventoryName = DeviceName, OSPlatform, DeviceCategory, IsInternetFacing, ExposureLevel, PublicIP`);
    lines.push(`) on DeviceId`);
    lines.push(`| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId)`);
    lines.push(`| extend TriagePriority = case(`);
    lines.push(`    IocHits > 0, "1 - CRITICAL: Confirmed Known IOC hit — Isolate & Investigate",`);
    lines.push(`    AlertHits > 0 or KeywordHits > 0, "2 - HIGH: Related alert or exploit keyword observed",`);
    lines.push(`    IsVulnerableCve and IsInternetFacing == true, "3 - URGENT PATCH: Vulnerable internet-facing host",`);
    lines.push(`    IsVulnerableCve and ExposureLevel =~ "High", "4 - ELEVATED: Vulnerable high-exposure host",`);
    lines.push(`    IsVulnerableCve, "5 - PATCH: Vulnerable internal host",`);
    lines.push(`    "6 - AUDIT: Target software installed (verify version)"`);
    lines.push(`)`);
    lines.push(`| extend PatchWave = case(`);
    lines.push(`    IocHits > 0 or AlertHits > 0, "IR / Isolate",`);
    lines.push(`    IsInternetFacing == true, "Wave 1",`);
    lines.push(`    ExposureLevel =~ "High", "Wave 2",`);
    lines.push(`    IsVulnerableCve, "Wave 3",`);
    lines.push(`    "Wave 4"`);
    lines.push(`)`);
    lines.push(`| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform, IsInternetFacing, PublicIP, ExposureLevel, IocHits, KeywordHits, AlertHits, IsVulnerableCve, MatchedIndicators, LastActivity, Evidence`);
    lines.push(`| order by TriagePriority asc, IocHits desc, LastActivity desc`);

    return lines.join("\n");
  };

  // Lightweight KQL syntax highlighter
  const highlightKql = (code) => {
    const esc = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
    return code.split("\n").map((line) => {
      if (/^\s*\/\//.test(line)) return `<span class="hl-cmt">${esc(line)}</span>`;
      const parts = line.split(/("(?:[^"\\]|\\.)*")/g);
      return parts.map((part, idx) => {
        if (idx % 2 === 1) return `<span class="hl-str">${esc(part)}</span>`;
        let html = esc(part);
        html = html.replace(/\b(DeviceTvmSoftwareVulnerabilities|DeviceTvmSoftwareInventory|DeviceProcessEvents|DeviceNetworkEvents|DeviceFileEvents|AlertInfo|AlertEvidence|DeviceInfo)\b/g, '<span class="hl-tbl">$1</span>');
        html = html.replace(/\b(let|union|where|project|extend|summarize|join|by|on|order|asc|desc|case|iff|dynamic|and|or|not|in~|in|has_any|contains|startswith|strcat|make_set_if|make_set|countif|arg_max|take_any|coalesce|isnotempty|tostring|datetime|ago|max)\b/g, '<span class="hl-kw">$1</span>');
        html = html.replace(/\b(\d+[dh]?|true|false|null)\b/g, '<span class="hl-num">$1</span>');
        return html;
      }).join("");
    }).join("\n");
  };

  const renderOutput = () => {
    const kql = buildKql();
    lastKql = kql;
    lastFilename = state.cve ? `${state.cve}-IOC-Hunt.kql` : "CVE-IOC-Hunt.kql";
    codeEl.innerHTML = highlightKql(kql);
    $("kb-filename").textContent = lastFilename;
    $("kb-stat-lines").textContent = `${kql.split("\n").length} lines`;
    $("kb-stat-platform").textContent = `${state.platform === "sentinel" ? "Sentinel" : "Defender XDR"} · ${state.lookback}`;
    renderIntelCard();
  };

  const renderIntelCard = () => {
    const card = $("kb-intel-card");
    const pivots = $("kb-pivots");
    const intel = state.intel;
    if (!intel || !state.cve) {
      card.classList.add("is-hidden");
      pivots.innerHTML = "";
      return;
    }

    const cve = state.cve;
    const ips = uniq([...(intel.ips || []), ...state.extraIocs.ips]);
    const domains = uniq([...(intel.domains || []), ...state.extraIocs.domains]);
    const hashes = uniq([...(intel.hashes || []), ...state.extraIocs.hashes]);
    const keywords = uniq([...(intel.keywords || []), ...state.extraIocs.keywords]);
    const pocs = Array.isArray(intel.pocs) ? intel.pocs : [];
    const degraded = Array.isArray(intel.degraded) ? intel.degraded : [];

    const pocHtml = pocs.length > 0
      ? `<div class="cve-poc-list" style="margin-top:0.5rem; margin-bottom:0;"><span class="badge badge-danger">PoCs (${pocs.length})</span>${pocs.map((p) => `<a class="badge badge-muted" href="${escHtml(p.url)}" target="_blank" rel="noopener">★${p.stars} ${escHtml(p.name)}</a>`).join("")}</div>`
      : "";

    const degradedHtml = degraded.length > 0
      ? `<span class="badge badge-muted" title="Fallback active: baseline CVE KQL &amp; available sources are still included">⚠ Fallback (${escHtml(degraded.join(", "))})</span>`
      : "";

    card.classList.remove("is-hidden");
    card.innerHTML = `
      <div class="cve-intel-top">
        <span class="badge badge-accent">✓ ${escHtml(cve)}</span>
        ${intel.cvss > 0 ? `<span class="cvss-pill ${intel.cvss >= 9.8 ? "cvss-max" : "cvss-high"}">CVSS ${intel.cvss.toFixed(1)}</span>` : ""}
        ${intel.epssPct ? `<span class="epss-pill ${intel.epss >= 0.5 ? "epss-crit" : intel.epss >= 0.1 ? "epss-high" : "epss-med"}">EPSS ${escHtml(intel.epssPct)}</span>` : ""}
        <span class="badge ${ips.length > 0 ? "badge-danger" : "badge-muted"}">${ips.length} IPs</span>
        <span class="badge ${domains.length > 0 ? "badge-danger" : "badge-muted"}">${domains.length} Domains/URLs</span>
        <span class="badge ${hashes.length > 0 ? "badge-danger" : "badge-muted"}">${hashes.length} Hashes</span>
        <span class="badge ${keywords.length > 0 ? "badge-cyan" : "badge-muted"}">${keywords.length} Exploit Keywords</span>
        ${(intel.sources || []).map((s) => `<span class="badge badge-muted">${escHtml(s)}</span>`).join("")}
        ${degradedHtml}
      </div>
      ${intel.summary ? `<p class="cve-intel-desc">${escHtml(intel.summary.slice(0, 290))}${intel.summary.length > 290 ? "…" : ""}</p>` : ""}
      ${pocHtml}
    `;

    pivots.innerHTML = `
      <a class="mini-tab" href="https://otx.alienvault.com/indicator/cve/${encodeURIComponent(cve)}" target="_blank" rel="noopener">OTX ↗</a>
      <a class="mini-tab" href="https://viz.greynoise.io/query/cve:${encodeURIComponent(cve)}" target="_blank" rel="noopener">GreyNoise ↗</a>
      <a class="mini-tab" href="https://www.virustotal.com/gui/search/${encodeURIComponent(cve)}" target="_blank" rel="noopener">VirusTotal ↗</a>
      <a class="mini-tab" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}" target="_blank" rel="noopener">NVD ↗</a>
    `;
  };

  const generateForCve = async (rawInput) => {
    const m = String(rawInput || "").toUpperCase().match(/CVE-\d{4}-\d{4,7}/);
    const card = $("kb-intel-card");
    if (!m) {
      card.classList.remove("is-hidden");
      card.innerHTML = `<div class="metric-dim mono">Enter a valid CVE ID like <code>CVE-2026-131524</code> or <code>CVE-2021-44228</code>.</div>`;
      return;
    }

    const cve = m[0];
    const year = cve.split("-")[1];
    const reqId = ++activeRequestId;
    state.cve = cve;
    state.extraIocs = { ips: [], domains: [], hashes: [], keywords: [] };
    $("kb-cve-input").value = cve;

    const btn = $("kb-go-btn");
    btn.textContent = "⏳ Pulling IOCs...";
    card.classList.remove("is-hidden");
    card.innerHTML = `<div class="metric-dim mono">Pulling IOCs, Nuclei exploit paths, PoC-in-GitHub, GHSA &amp; FIRST EPSS for ${escHtml(cve)}...</div>`;

    try {
      const [iocDb, proxyWrap, ghsaWrap, epssWrap, pocWrap, nucleiWrap] = await Promise.all([
        loadIocDb(),
        IOC_PROXY_URL
          ? fetchJsonSafe(`${IOC_PROXY_URL}?cve=${encodeURIComponent(cve)}`, null, 6500)
          : Promise.resolve({ ok: true, data: null }),
        fetchJsonSafe(`https://api.github.com/advisories?cve_id=${encodeURIComponent(cve)}`, [], 5000),
        fetchJsonSafe(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cve)}`, null, 5000),
        fetchJsonSafe(`https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/${year}/${cve}.json`, [], 5000),
        fetchTextSafe(`https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/${year}/${cve}.yaml`, "", 5000)
      ]);

      // Ignore stale responses if the user triggered another CVE lookup
      if (reqId !== activeRequestId) return;

      const proxyRes = proxyWrap && proxyWrap.ok && proxyWrap.data && typeof proxyWrap.data === "object" ? proxyWrap.data : null;
      const ghsaRes = ghsaWrap ? ghsaWrap.data : [];
      const epssRes = epssWrap ? epssWrap.data : null;
      const pocRes = pocWrap ? pocWrap.data : [];
      const nucleiRes = nucleiWrap ? nucleiWrap.data : "";

      const degraded = [];
      if (IOC_PROXY_URL) {
        if (!proxyWrap.ok || !proxyRes) {
          degraded.push("Live Proxy offline");
        } else if (Array.isArray(proxyRes.degraded) && proxyRes.degraded.length > 0) {
          degraded.push(...proxyRes.degraded.map((d) => `${d} unavailable`));
        }
      }

      const adv = Array.isArray(ghsaRes) && ghsaRes.length > 0 ? ghsaRes[0] : null;
      const summary = adv ? (adv.description || adv.summary || "") : "";
      const cvss = adv ? Math.max(adv.cvss?.score || 0, adv.cvss_severities?.cvss_v3?.score || 0, adv.cvss_severities?.cvss_v4?.score || 0) : 0;
      const pkgs = adv && Array.isArray(adv.vulnerabilities)
        ? adv.vulnerabilities.map((v) => v?.package?.name).filter(Boolean)
        : [];

      const epssRow = epssRes && Array.isArray(epssRes.data) && epssRes.data[0] ? epssRes.data[0] : null;
      const epss = epssRow ? parseFloat(epssRow.epss) : null;
      const epssPct = epss !== null && !Number.isNaN(epss) ? `${(epss * 100).toFixed(2)}%` : "";

      const baked = (iocDb && iocDb.cves && iocDb.cves[cve]) ? iocDb.cves[cve] : null;
      const livePocs = Array.isArray(pocRes)
        ? pocRes.sort((a, b) => (b.stargazers_count || 0) - (a.stargazers_count || 0)).slice(0, 5).map((p) => ({
            name: p.name, url: p.html_url, stars: p.stargazers_count || 0
          }))
        : [];
      const nucleiKeywords = parseNucleiYaml(nucleiRes);
      const summaryKeywords = extractSummaryKeywords(cve, summary, pkgs);

      const sources = [];
      if (proxyRes && Array.isArray(proxyRes.sources)) sources.push(...proxyRes.sources);
      if (baked && Array.isArray(baked.sources)) sources.push(...baked.sources);
      if (adv) sources.push("GHSA");
      if (epssPct) sources.push("FIRST EPSS");
      if (nucleiKeywords.length > 0) sources.push("Nuclei Templates");
      if (livePocs.length > 0) sources.push("PoC-in-GitHub");
      if (sources.length === 0) sources.push("Baseline CVE Hunt");

      // Detect vendor/product names for inventory leg
      const swGuess = [...pkgs];
      const swPatterns = [
        ["cisco", /(cisco|secure firewall|asa|ftd|anyconnect)/i],
        ["fortinet", /(fortinet|fortiweb|fortigate|fortios|forticlient)/i],
        ["apache", /(apache|tomcat|httpd|activemq)/i],
        ["iis", /(\biis\b|internet information services|http\.sys)/i],
        ["exchange", /exchange server/i],
        ["vmware", /(vmware|esxi|vcenter|vmtools)/i],
        ["ivanti", /(ivanti|connect secure|pulse secure)/i],
        ["citrix", /(citrix|netscaler)/i],
        ["screenconnect", /(screenconnect|connectwise)/i],
        ["openssl", /openssl/i],
        ["7-zip", /(7-zip|7zip)/i],
        ["log4j", /log4j/i]
      ];
      swPatterns.forEach(([name, re]) => { if (re.test(summary)) swGuess.push(name); });

      state.intel = {
        summary,
        cvss,
        epss,
        epssPct,
        software: uniq(swGuess),
        ips: uniq([...(Array.isArray(proxyRes?.ips) ? proxyRes.ips : []), ...(Array.isArray(baked?.ips) ? baked.ips : [])]),
        domains: uniq([...(Array.isArray(proxyRes?.domains) ? proxyRes.domains : []), ...(Array.isArray(baked?.domains) ? baked.domains : [])]),
        hashes: uniq([...(Array.isArray(proxyRes?.hashes) ? proxyRes.hashes : []), ...(Array.isArray(baked?.hashes) ? baked.hashes : [])]),
        keywords: uniq([...nucleiKeywords, ...summaryKeywords]),
        pocs: livePocs.length > 0 ? livePocs : (Array.isArray(baked?.pocs) ? baked.pocs : []),
        sources: uniq(sources),
        degraded: uniq(degraded)
      };

      renderOutput();
    } catch (_) {
      if (reqId !== activeRequestId) return;
      // Fail-safe fallback: always render a working baseline CVE KQL query
      state.intel = {
        summary: "",
        cvss: 0,
        epss: null,
        epssPct: "",
        software: [],
        ips: [],
        domains: [],
        hashes: [],
        keywords: [cve],
        pocs: [],
        sources: ["Baseline CVE Hunt"],
        degraded: ["External APIs unavailable"]
      };
      renderOutput();
    } finally {
      if (reqId === activeRequestId) {
        btn.textContent = "⚡ Generate IOC Query";
      }
    }
  };

  // Event bindings
  $("kb-go-btn").addEventListener("click", () => generateForCve($("kb-cve-input").value));
  $("kb-cve-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      generateForCve($("kb-cve-input").value);
    }
  });

  document.querySelectorAll("[data-quick-cve]").forEach((btn) => {
    btn.addEventListener("click", () => generateForCve(btn.dataset.quickCve));
  });

  document.querySelectorAll("[data-platform]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-platform]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.platform = btn.dataset.platform;
      renderOutput();
    });
  });

  document.querySelectorAll("[data-lookback]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-lookback]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.lookback = btn.dataset.lookback;
      renderOutput();
    });
  });

  $("kb-copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastKql);
      const orig = $("kb-copy").textContent;
      $("kb-copy").textContent = "✓ Copied!";
      setTimeout(() => { $("kb-copy").textContent = orig; }, 1600);
    } catch (_) {}
  });

  $("kb-download").addEventListener("click", () => {
    const blob = new Blob([lastKql], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = lastFilename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  $("kb-extra-add").addEventListener("click", () => {
    const raw = $("kb-extra-raw").value;
    if (!raw.trim()) return;
    const f = extractIocsFromText(raw);
    state.extraIocs.ips = uniq([...state.extraIocs.ips, ...f.ips]);
    state.extraIocs.domains = uniq([...state.extraIocs.domains, ...f.domains]);
    state.extraIocs.hashes = uniq([...state.extraIocs.hashes, ...f.hashes]);
    const count = f.ips.length + f.domains.length + f.hashes.length;
    $("kb-extra-status").textContent = count > 0 ? `+ Merged ${f.ips.length} IPs, ${f.domains.length} domains, ${f.hashes.length} hashes` : "No IPs, domains, or hashes detected";
    $("kb-extra-raw").value = "";
    renderOutput();
  });

  $("kb-extra-clear").addEventListener("click", () => {
    state.extraIocs = { ips: [], domains: [], hashes: [], keywords: [] };
    $("kb-extra-status").textContent = "Cleared extra IOCs";
    renderOutput();
  });

  // Auto-run if ?cve= query param is provided, otherwise pre-load a hot KEV example!
  const params = new URLSearchParams(window.location.search);
  const initialCve = params.get("cve") || "CVE-2024-1709";
  generateForCve(initialCve);
})();
