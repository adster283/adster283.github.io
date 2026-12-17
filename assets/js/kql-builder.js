(() => {
  const $ = (id) => document.getElementById(id);
  const shell = $("cve-hunter");
  const codeEl = $("kb-code-preview");
  if (!shell || !codeEl) return;

  const IOC_PROXY_URL = (shell.dataset.iocProxy || "").trim().replace(/\/+$/, "");
  const IOC_DB_URL = (shell.dataset.iocDb || "/cve-iocs.json").trim();
  const MAX_BULK_CVES = 15;

  const state = {
    cves: [],
    mode: "both", // "both" | "ioc" | "device"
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

  const extractCves = (raw) => {
    const matches = String(raw || "").toUpperCase().match(/CVE-\d{4}-\d{4,7}/g) || [];
    return uniq(matches);
  };

  const syncShareUrl = () => {
    if (!state.cves.length) return;
    try {
      const url = new URL(window.location.href);
      url.searchParams.delete("cve");
      url.searchParams.delete("cves");
      if (state.cves.length === 1) {
        url.searchParams.set("cve", state.cves[0]);
      } else {
        url.searchParams.set("cves", state.cves.join(","));
      }
      url.searchParams.set("mode", state.mode);
      url.searchParams.set("platform", state.platform);
      url.searchParams.set("lookback", state.lookback);
      window.history.replaceState({}, "", url.toString());
    } catch (_) {}
  };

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

    const sigs = yamlText.match(/(?:jndi:(?:ldap|rmi|dns)|\/\+CSCOE\+\/|\/dana-na\/|\/SetupWizard\.aspx|\/cgi-bin\/[A-Za-z0-9_.-]+|\/api\/v[0-9]\/[A-Za-z0-9_/-]+)/gi) || [];
    sigs.forEach((s) => found.push(s));

    return uniq(found).slice(0, 12);
  };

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

  const buildKql = () => {
    const intel = state.intel;
    if (!intel || state.cves.length === 0) {
      return `// Enter one or more CVE IDs above (e.g. CVE-2024-1709 or paste a full advisory)\n// and choose "IOC + Devices", "IOC Hunt", or "Affected Devices" to build your KQL.`;
    }

    const cves = state.cves;
    const isBulk = cves.length > 1;
    const label = isBulk ? `${cves.length}-CVEs-Bulk` : cves[0];
    const mode = state.mode || "both";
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

    // ------------------------------------------------------------------------
    // MODE A: AFFECTED DEVICES ONLY (Fast Defender TVM + Software Inventory)
    // ------------------------------------------------------------------------
    if (mode === "device") {
      const lines = [];
      lines.push(`// Name: ${label}-Affected-Devices`);
      lines.push(`// Purpose: Identify all devices vulnerable to ${cves.join(", ")} via Defender TVM${hasSoftware ? " + installed software inventory" : ""}.`);
      lines.push(`// Platform: ${state.platform === "sentinel" ? "Microsoft Sentinel (TimeGenerated)" : "Defender XDR Advanced Hunting (Timestamp)"} | Lookback: ${state.lookback}`);
      lines.push(`// *************************************************************************`);
      lines.push(`let Lookback = ${state.lookback};`);
      if (isBulk) {
        lines.push(`let TargetCves = ${fmtDynamic(cves)};`);
      } else {
        lines.push(`let TargetCve = "${escKql(cves[0])}";`);
      }
      if (hasSoftware) lines.push(`let TargetSoftware = ${fmtDynamic(software)};`);

      const devLegs = [];
      devLegs.push([
        `    DeviceTvmSoftwareVulnerabilities`,
        `    | where ${isBulk ? "CveId in~ (TargetCves)" : "CveId =~ TargetCve"}`,
        `    | project DeviceId, DeviceName,`,
        `              MatchType = "TVM Confirmed CVE",`,
        `              CveId,`,
        `              Software = strcat(SoftwareName, " ", SoftwareVersion),`,
        `              Severity = VulnerabilitySeverityLevel,`,
        `              Fix = RecommendedSecurityUpdate`
      ].join("\n"));

      if (hasSoftware) {
        devLegs.push([
          `    DeviceTvmSoftwareInventory`,
          `    | where SoftwareName has_any (TargetSoftware)`,
          `    | project DeviceId, DeviceName,`,
          `              MatchType = "Software Installed (Verify Version)",`,
          `              CveId = "",`,
          `              Software = strcat(SoftwareName, " ", SoftwareVersion),`,
          `              Severity = "",`,
          `              Fix = ""`
        ].join("\n"));
      }

      if (devLegs.length > 1) {
        lines.push(`union`);
        lines.push(devLegs.map((l) => `(\n${l}\n)`).join(",\n"));
      } else {
        lines.push(devLegs[0].replace(/^    /gm, ""));
      }

      lines.push(`| where isnotempty(DeviceId)`);
      lines.push(`| summarize`);
      lines.push(`    ObservedName = take_any(DeviceName),`);
      lines.push(`    ConfirmedCveHits = countif(MatchType == "TVM Confirmed CVE"),`);
      lines.push(`    ConfirmedCves = make_set_if(CveId, isnotempty(CveId), 20),`);
      lines.push(`    AffectedSoftware = make_set(Software, 20),`);
      lines.push(`    Severities = make_set_if(Severity, isnotempty(Severity), 5),`);
      lines.push(`    RecommendedFixes = make_set_if(Fix, isnotempty(Fix), 10)`);
      lines.push(`  by DeviceId`);
      lines.push(`| join kind=leftouter (`);
      lines.push(`    DeviceInfo`);
      lines.push(`    | where ${tsCol} > ago(Lookback)`);
      lines.push(`    | summarize arg_max(${tsCol}, *) by DeviceId`);
      lines.push(`    | project DeviceId, InventoryName = DeviceName, OSPlatform, OSVersion, DeviceCategory, IsInternetFacing, ExposureLevel, PublicIP, LoggedOnUsers`);
      lines.push(`) on DeviceId`);
      lines.push(`| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId)`);
      lines.push(`| extend CveConfirmed = iff(ConfirmedCveHits > 0, "YES - Confirmed Vulnerable (TVM)", "Software Present - Verify Version")`);
      lines.push(`| extend TriagePriority = case(`);
      lines.push(`    ConfirmedCveHits > 0 and IsInternetFacing == true, "1 - URGENT PATCH: Confirmed vulnerable internet-facing host",`);
      lines.push(`    ConfirmedCveHits > 0 and ExposureLevel =~ "High", "2 - HIGH: Confirmed vulnerable high-exposure host",`);
      lines.push(`    ConfirmedCveHits > 0, "3 - PATCH: Confirmed vulnerable internal host",`);
      lines.push(`    IsInternetFacing == true, "4 - AUDIT: Target software on internet-facing host",`);
      lines.push(`    "5 - AUDIT: Target software installed (verify version)"`);
      lines.push(`)`);
      lines.push(`| extend PatchWave = case(`);
      lines.push(`    ConfirmedCveHits > 0 and IsInternetFacing == true, "Wave 1",`);
      lines.push(`    ConfirmedCveHits > 0 and ExposureLevel =~ "High", "Wave 2",`);
      lines.push(`    ConfirmedCveHits > 0, "Wave 3",`);
      lines.push(`    "Wave 4"`);
      lines.push(`)`);
      lines.push(`| project TriagePriority, PatchWave, CveConfirmed, DeviceName, DeviceId, OSPlatform, OSVersion, DeviceCategory, IsInternetFacing, PublicIP, ExposureLevel, ConfirmedCves, AffectedSoftware, RecommendedFixes, LoggedOnUsers`);
      lines.push(`| order by TriagePriority asc, ConfirmedCveHits desc, IsInternetFacing desc`);
      return lines.join("\n");
    }

    // ------------------------------------------------------------------------
    // MODE B: IOC HUNT ONLY  |  MODE C: COMBINED (IOC + DEVICES)
    // ------------------------------------------------------------------------
    const includeDevices = mode === "both";
    const lines = [];
    lines.push(`// Name: ${label}-${includeDevices ? "IOC-and-Device-Hunt" : "IOC-Hunt"}`);
    lines.push(`// Purpose: Hunt ${includeDevices ? "known IOCs, exploit paths, alerts & TVM affected devices" : "post-exploitation IOCs (IPs, domains/URLs, hashes, exploit paths & alerts) only"} for ${cves.join(", ")}.`);
    if (intel.sources.length > 0) {
      lines.push(`// Intel Sources: ${intel.sources.join(", ")}`);
    }
    if (!hasIps && !hasDomains && !hasHashes) {
      lines.push(`// Tip: No public IP/domain/hash IOCs reported yet — hunting exploit keywords & Defender alerts (expand "+ Paste extra IOCs" to add custom indicators).`);
    }
    lines.push(`// Platform: ${state.platform === "sentinel" ? "Microsoft Sentinel (TimeGenerated)" : "Defender XDR Advanced Hunting (Timestamp)"} | Lookback: ${state.lookback}`);
    lines.push(`// *************************************************************************`);
    lines.push(`let Lookback = ${state.lookback};`);
    if (isBulk) {
      lines.push(`let TargetCves = ${fmtDynamic(cves)};`);
    } else {
      lines.push(`let TargetCve = "${escKql(cves[0])}";`);
    }
    if (hasIps) lines.push(`let KnownIocIPs = ${fmtDynamic(ips)};`);
    if (hasDomains) lines.push(`let KnownIocDomains = ${fmtDynamic(domains)};`);
    if (hasHashes) lines.push(`let KnownIocHashes = ${fmtDynamic(hashes)};`);
    if (hasKeywords) lines.push(`let ExploitKeywords = ${fmtDynamic(keywords)};`);
    if (hasSoftware) lines.push(`let TargetSoftware = ${fmtDynamic(software)};`);

    const legs = [];

    if (includeDevices) {
      // 1. Direct TVM CVE Exposure
      legs.push([
        `    DeviceTvmSoftwareVulnerabilities`,
        `    | where ${isBulk ? "CveId in~ (TargetCves)" : "CveId =~ TargetCve"}`,
        `    | project EventTime = datetime(null), DeviceId, DeviceName,`,
        `              Signal = "Vulnerable (TVM CVE)",`,
        `              Indicator = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),`,
        `              Detail = strcat("Severity: ", VulnerabilitySeverityLevel, " | Fix: ", RecommendedSecurityUpdate)`
      ].join("\n"));

      // 2. Software Inventory fallback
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
    }

    // 3. Network IOCs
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

    // 5. File Hash IOCs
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
    const alertConds = [isBulk ? `Title has_any (TargetCves)` : `Title contains TargetCve`];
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
    if (includeDevices) {
      lines.push(`    IsVulnerableCve = countif(Signal == "Vulnerable (TVM CVE)") > 0,`);
      lines.push(`    IsSoftwarePresent = countif(Signal == "Affected software installed") > 0,`);
    }
    lines.push(`    MatchedIndicators = make_set(Indicator, 25),`);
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
    if (includeDevices) {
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
    } else {
      lines.push(`| extend TriagePriority = case(`);
      lines.push(`    IocHits > 0, "1 - CRITICAL: Confirmed Known IOC hit — Isolate & Investigate",`);
      lines.push(`    AlertHits > 0, "2 - HIGH: Related Defender alert triggered",`);
      lines.push(`    "3 - MEDIUM: Exploit path or keyword observed"`);
      lines.push(`)`);
      lines.push(`| project TriagePriority, DeviceName, DeviceId, OSPlatform, IsInternetFacing, PublicIP, ExposureLevel, IocHits, KeywordHits, AlertHits, MatchedIndicators, LastActivity, Evidence`);
      lines.push(`| order by TriagePriority asc, IocHits desc, LastActivity desc`);
    }

    return lines.join("\n");
  };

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
    const modeSuffix = state.mode === "device" ? "Affected-Devices" : (state.mode === "ioc" ? "IOC-Hunt" : "IOC-and-Devices");
    const modeLabel = state.mode === "device" ? "Affected Devices" : (state.mode === "ioc" ? "IOC Hunt" : "IOC + Devices");
    lastFilename = state.cves.length > 1
      ? `Bulk-${state.cves.length}-CVEs-${modeSuffix}.kql`
      : (state.cves[0] ? `${state.cves[0]}-${modeSuffix}.kql` : `CVE-${modeSuffix}.kql`);
    codeEl.innerHTML = highlightKql(kql);
    $("kb-filename").textContent = lastFilename;
    $("kb-stat-lines").textContent = `${kql.split("\n").length} lines`;
    $("kb-stat-platform").textContent = `${state.platform === "sentinel" ? "Sentinel" : "Defender XDR"} · ${modeLabel} · ${state.lookback}`;
    syncShareUrl();
    renderIntelCard();
  };

  const renderIntelCard = () => {
    const card = $("kb-intel-card");
    const pivots = $("kb-pivots");
    const intel = state.intel;
    if (!intel || state.cves.length === 0) {
      card.classList.add("is-hidden");
      pivots.innerHTML = "";
      return;
    }

    const cves = state.cves;
    const isBulk = cves.length > 1;
    const primaryCve = cves[0];
    const ips = uniq([...(intel.ips || []), ...state.extraIocs.ips]);
    const domains = uniq([...(intel.domains || []), ...state.extraIocs.domains]);
    const hashes = uniq([...(intel.hashes || []), ...state.extraIocs.hashes]);
    const keywords = uniq([...(intel.keywords || []), ...state.extraIocs.keywords]);
    const pocs = Array.isArray(intel.pocs) ? intel.pocs : [];
    const degraded = Array.isArray(intel.degraded) ? intel.degraded : [];

    const cveBadgesHtml = isBulk
      ? `<span class="badge badge-accent">✓ ${cves.length} CVEs Merged</span>${cves.map((c) => `<a class="badge badge-muted" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}" target="_blank" rel="noopener">${escHtml(c)}</a>`).join("")}`
      : `<span class="badge badge-accent">✓ ${escHtml(primaryCve)}</span>`;

    const pocHtml = pocs.length > 0
      ? `<div class="cve-poc-list" style="margin-top:0.5rem; margin-bottom:0;"><span class="badge badge-danger">PoCs (${pocs.length})</span>${pocs.slice(0, 8).map((p) => `<a class="badge badge-muted" href="${escHtml(p.url)}" target="_blank" rel="noopener">★${p.stars} ${escHtml(p.name)}</a>`).join("")}</div>`
      : "";

    const degradedHtml = degraded.length > 0
      ? `<span class="badge badge-muted" title="Fallback active: baseline CVE KQL &amp; available sources are still included">⚠ Fallback (${escHtml(degraded.join(", "))})</span>`
      : "";

    card.classList.remove("is-hidden");
    card.innerHTML = `
      <div class="cve-intel-top">
        ${cveBadgesHtml}
        ${intel.cvss > 0 ? `<span class="cvss-pill ${intel.cvss >= 9.8 ? "cvss-max" : "cvss-high"}">CVSS ${intel.cvss.toFixed(1)}</span>` : ""}
        ${intel.epssPct ? `<span class="epss-pill ${intel.epss >= 0.5 ? "epss-crit" : intel.epss >= 0.1 ? "epss-high" : "epss-med"}">EPSS ${escHtml(intel.epssPct)}</span>` : ""}
        <span class="badge ${ips.length > 0 ? "badge-danger" : "badge-muted"}">${ips.length} IPs</span>
        <span class="badge ${domains.length > 0 ? "badge-danger" : "badge-muted"}">${domains.length} Domains/URLs</span>
        <span class="badge ${hashes.length > 0 ? "badge-danger" : "badge-muted"}">${hashes.length} Hashes</span>
        <span class="badge ${keywords.length > 0 ? "badge-cyan" : "badge-muted"}">${keywords.length} Exploit Keywords</span>
        ${(intel.sources || []).map((s) => `<span class="badge badge-muted">${escHtml(s)}</span>`).join("")}
        ${degradedHtml}
      </div>
      ${intel.summary ? `<p class="cve-intel-desc">${escHtml(intel.summary.slice(0, 320))}${intel.summary.length > 320 ? "…" : ""}</p>` : ""}
      ${pocHtml}
    `;

    pivots.innerHTML = `
      <a class="mini-tab" href="/cve/?id=${encodeURIComponent(primaryCve)}" style="border-color:var(--accent); color:var(--accent);">🔎 Full CVE Breakdown →</a>
      <a class="mini-tab" href="https://otx.alienvault.com/indicator/cve/${encodeURIComponent(primaryCve)}" target="_blank" rel="noopener">OTX ↗</a>
      <a class="mini-tab" href="https://viz.greynoise.io/query/cve:${encodeURIComponent(primaryCve)}" target="_blank" rel="noopener">GreyNoise ↗</a>
      <a class="mini-tab" href="https://www.virustotal.com/gui/search/${encodeURIComponent(primaryCve)}" target="_blank" rel="noopener">VirusTotal ↗</a>
      <a class="mini-tab" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(primaryCve)}" target="_blank" rel="noopener">NVD ↗</a>
    `;
  };

  const fetchSingleCveIntel = async (cve, iocDb) => {
    const year = cve.split("-")[1];
    const [detailWrap, ghsaWrap, epssWrap, pocWrap, nucleiWrap] = await Promise.all([
      IOC_PROXY_URL
        ? fetchJsonSafe(`${IOC_PROXY_URL}/cve?id=${encodeURIComponent(cve)}`, null, 7500)
        : Promise.resolve({ ok: false, data: null }),
      fetchJsonSafe(`https://api.github.com/advisories?cve_id=${encodeURIComponent(cve)}`, [], 5000),
      fetchJsonSafe(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cve)}`, null, 5000),
      fetchJsonSafe(`https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/${year}/${cve}.json`, [], 5000),
      fetchTextSafe(`https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/${year}/${cve}.yaml`, "", 5000)
    ]);

    let proxyRes = detailWrap && detailWrap.ok && detailWrap.data && typeof detailWrap.data === "object" && !detailWrap.data.error ? detailWrap.data : null;
    // Fallback to direct CVE.org CNA if Worker /cve failed
    let directCveOrg = null;
    if (!proxyRes) {
      const orgWrap = await fetchJsonSafe(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(cve)}`, null, 5500);
      if (orgWrap.ok && orgWrap.data?.containers?.cna) directCveOrg = orgWrap.data.containers.cna;
    }

    const ghsaRes = ghsaWrap ? ghsaWrap.data : [];
    const epssRes = epssWrap ? epssWrap.data : null;
    const pocRes = pocWrap ? pocWrap.data : [];
    const nucleiRes = nucleiWrap ? nucleiWrap.data : "";

    const degraded = [];
    if (IOC_PROXY_URL) {
      if (!proxyRes) {
        degraded.push("Live Proxy offline");
      } else if (Array.isArray(proxyRes.degraded) && proxyRes.degraded.length > 0) {
        degraded.push(...proxyRes.degraded.map((d) => `${d} unavailable`));
      }
    }

    const adv = Array.isArray(ghsaRes) && ghsaRes.length > 0 ? ghsaRes[0] : null;
    const directDesc = directCveOrg?.descriptions?.find((d) => /^en/i.test(d.lang || ""))?.value || directCveOrg?.descriptions?.[0]?.value || "";
    const summary = proxyRes?.description || directDesc || (adv ? (adv.description || adv.summary || "") : "");
    const cvss = Math.max(
      proxyRes?.cvss?.score || 0,
      adv ? Math.max(adv.cvss?.score || 0, adv.cvss_severities?.cvss_v3?.score || 0, adv.cvss_severities?.cvss_v4?.score || 0) : 0
    );
    const pkgs = adv && Array.isArray(adv.vulnerabilities)
      ? adv.vulnerabilities.map((v) => v?.package?.name).filter(Boolean)
      : [];
    const affectedProducts = [
      ...(Array.isArray(proxyRes?.affected) ? proxyRes.affected.flatMap((a) => [a.product, a.vendor]) : []),
      ...(Array.isArray(directCveOrg?.affected) ? directCveOrg.affected.flatMap((a) => [a.product, a.vendor]) : [])
    ].filter((s) => s && s !== "Unknown" && s !== "Open Source" && !/^(n\/a|multiple|various|unspecified)$/i.test(s) && s.length >= 3 && s.length <= 48);

    const epssRow = epssRes && Array.isArray(epssRes.data) && epssRes.data[0] ? epssRes.data[0] : null;
    const epss = proxyRes?.epss?.score != null ? proxyRes.epss.score : (epssRow ? parseFloat(epssRow.epss) : null);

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
    if (directCveOrg) sources.push("CVE.org CNA");
    if (baked && Array.isArray(baked.sources)) sources.push(...baked.sources);
    if (adv) sources.push("GHSA");
    if (epss !== null && !Number.isNaN(epss)) sources.push("FIRST EPSS");
    if (nucleiKeywords.length > 0) sources.push("Nuclei Templates");
    if (livePocs.length > 0) sources.push("PoC-in-GitHub");

    const swGuess = [...affectedProducts, ...pkgs];
    const swPatterns = [
      ["cisco", /(cisco|secure firewall|asa|ftd|anyconnect|ios xe|webex)/i],
      ["fortinet", /(fortinet|fortiweb|fortigate|fortios|forticlient|fortianalyzer|fortimanager)/i],
      ["palo alto", /(palo alto|pan-os|globalprotect|cortex xdr)/i],
      ["zscaler", /(zscaler|client connector)/i],
      ["netskope", /netskope/i],
      ["ubiquiti", /(ubiquiti|unifi|edgeos)/i],
      ["veeam", /veeam/i],
      ["hyper-v", /hyper-v/i],
      ["vmware", /(vmware|esxi|vcenter|vmtools|broadcom)/i],
      ["ivanti", /(ivanti|connect secure|pulse secure|epmm)/i],
      ["citrix", /(citrix|netscaler)/i],
      ["f5", /(f5|big-ip)/i],
      ["juniper", /(juniper|junos)/i],
      ["sonicwall", /sonicwall/i],
      ["apache", /(apache|tomcat|httpd|activemq)/i],
      ["nginx", /nginx/i],
      ["php", /\bphp\b/i],
      ["iis", /(\biis\b|internet information services|http\.sys)/i],
      ["exchange", /exchange server/i],
      ["sharepoint", /sharepoint/i],
      ["screenconnect", /(screenconnect|connectwise)/i],
      ["openssl", /openssl/i],
      ["7-zip", /(7-zip|7zip)/i],
      ["log4j", /log4j/i],
      ["gitlab", /gitlab/i],
      ["jenkins", /jenkins/i],
      ["atlassian", /(atlassian|confluence|jira|bitbucket)/i],
      ["moveit", /(moveit|goanywhere|cleo)/i],
      ["postgresql", /(postgresql|postgres|mysql|mariadb|mongodb|redis)/i],
      ["nodejs", /(node\.js|nodejs|python|\.net)/i]
    ];
    swPatterns.forEach(([name, re]) => { if (re.test(summary)) swGuess.push(name); });

    return {
      cve,
      summary,
      cvss,
      epss,
      software: uniq(swGuess),
      ips: uniq([...(Array.isArray(proxyRes?.ips) ? proxyRes.ips : []), ...(Array.isArray(baked?.ips) ? baked.ips : [])]),
      domains: uniq([...(Array.isArray(proxyRes?.domains) ? proxyRes.domains : []), ...(Array.isArray(baked?.domains) ? baked.domains : [])]),
      hashes: uniq([...(Array.isArray(proxyRes?.hashes) ? proxyRes.hashes : []), ...(Array.isArray(baked?.hashes) ? baked.hashes : [])]),
      keywords: uniq([...nucleiKeywords, ...summaryKeywords]),
      pocs: livePocs.length > 0 ? livePocs : (Array.isArray(baked?.pocs) ? baked.pocs : []),
      sources: uniq(sources),
      degraded: uniq(degraded)
    };
  };

  const generateForInput = async (rawInput) => {
    const extracted = extractCves(rawInput);
    const card = $("kb-intel-card");
    if (extracted.length === 0) {
      card.classList.remove("is-hidden");
      card.innerHTML = `<div class="metric-dim mono">No CVE IDs detected. Enter one or more CVEs like <code>CVE-2024-1709</code> or paste an advisory containing CVE IDs.</div>`;
      return;
    }

    const cves = extracted.slice(0, MAX_BULK_CVES);
    const truncated = extracted.length > MAX_BULK_CVES;
    const reqId = ++activeRequestId;
    state.cves = cves;
    state.extraIocs = { ips: [], domains: [], hashes: [], keywords: [] };
    $("kb-cve-input").value = cves.join(", ");

    const btn = $("kb-go-btn");
    btn.textContent = cves.length > 1 ? `⏳ Pulling ${cves.length} CVEs...` : "⏳ Pulling IOCs...";
    card.classList.remove("is-hidden");
    card.innerHTML = `<div class="metric-dim mono">Pulling live IOCs, Nuclei exploit paths, PoC-in-GitHub, GHSA &amp; FIRST EPSS for ${cves.length > 1 ? `${cves.length} CVEs` : escHtml(cves[0])}${truncated ? ` (capped to first ${MAX_BULK_CVES})` : ""}...</div>`;

    try {
      const iocDb = await loadIocDb();
      const results = [];
      // Batch 3 CVEs concurrently so bulk advisory pulls stay fast and polite
      for (let i = 0; i < cves.length; i += 3) {
        const chunk = cves.slice(i, i + 3);
        const batch = await Promise.all(chunk.map((c) => fetchSingleCveIntel(c, iocDb)));
        if (reqId !== activeRequestId) return;
        results.push(...batch);
      }

      const maxCvss = Math.max(0, ...results.map((r) => r.cvss || 0));
      const validEpss = results.map((r) => r.epss).filter((v) => v !== null && !Number.isNaN(v));
      const maxEpss = validEpss.length > 0 ? Math.max(...validEpss) : null;
      const epssPct = maxEpss !== null ? `${(maxEpss * 100).toFixed(2)}%` : "";

      const mergedSources = uniq(results.flatMap((r) => r.sources));
      if (mergedSources.length === 0) mergedSources.push("Baseline CVE Hunt");

      const mergedPocs = [];
      const seenPocUrl = new Set();
      results.flatMap((r) => r.pocs).forEach((p) => {
        if (p && p.url && !seenPocUrl.has(p.url)) {
          seenPocUrl.add(p.url);
          mergedPocs.push(p);
        }
      });

      const mergedDegraded = uniq(results.flatMap((r) => r.degraded));
      if (truncated) mergedDegraded.push(`Capped to first ${MAX_BULK_CVES} of ${extracted.length} CVEs`);

      const summary = cves.length === 1
        ? results[0].summary
        : `Merged ${cves.length} CVEs into a single Defender/Sentinel exposure + post-exploitation IOC hunt (${results.filter((r) => r.ips.length || r.domains.length || r.hashes.length).length} with direct IOCs).`;

      state.intel = {
        summary,
        cvss: maxCvss,
        epss: maxEpss,
        epssPct,
        software: uniq(results.flatMap((r) => r.software)),
        ips: uniq(results.flatMap((r) => r.ips)),
        domains: uniq(results.flatMap((r) => r.domains)),
        hashes: uniq(results.flatMap((r) => r.hashes)),
        keywords: uniq(results.flatMap((r) => r.keywords)),
        pocs: mergedPocs.sort((a, b) => (b.stars || 0) - (a.stars || 0)).slice(0, 10),
        sources: mergedSources,
        degraded: mergedDegraded
      };

      renderOutput();
    } catch (_) {
      if (reqId !== activeRequestId) return;
      state.intel = {
        summary: "",
        cvss: 0,
        epss: null,
        epssPct: "",
        software: [],
        ips: [],
        domains: [],
        hashes: [],
        keywords: [...cves],
        pocs: [],
        sources: ["Baseline CVE Hunt"],
        degraded: ["External APIs unavailable"]
      };
      renderOutput();
    } finally {
      if (reqId === activeRequestId) {
        btn.textContent = "⚡ Generate KQL";
      }
    }
  };

  // Event bindings
  $("kb-go-btn").addEventListener("click", () => generateForInput($("kb-cve-input").value));
  $("kb-cve-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      generateForInput($("kb-cve-input").value);
    }
  });

  // Bulk advisory paste drawer
  const bulkRun = $("kb-bulk-run");
  const bulkClear = $("kb-bulk-clear");
  const bulkRaw = $("kb-bulk-raw");
  const bulkStatus = $("kb-bulk-status");
  if (bulkRun && bulkRaw) {
    bulkRun.addEventListener("click", () => {
      const found = extractCves(bulkRaw.value);
      if (bulkStatus) {
        bulkStatus.textContent = found.length > 0
          ? `Extracted ${found.length} unique CVE(s)${found.length > MAX_BULK_CVES ? ` (using first ${MAX_BULK_CVES})` : ""}`
          : "No CVE IDs found in pasted text";
      }
      if (found.length > 0) generateForInput(found.join(", "));
    });
  }
  if (bulkClear && bulkRaw) {
    bulkClear.addEventListener("click", () => {
      bulkRaw.value = "";
      if (bulkStatus) bulkStatus.textContent = "";
    });
  }

  document.querySelectorAll("[data-quick-cve]").forEach((btn) => {
    btn.addEventListener("click", () => generateForInput(btn.dataset.quickCve));
  });

  document.querySelectorAll("[data-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-mode]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.mode = btn.dataset.mode || "both";
      renderOutput();
    });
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

  const shareBtn = $("kb-share");
  if (shareBtn) {
    shareBtn.addEventListener("click", async () => {
      syncShareUrl();
      try {
        await navigator.clipboard.writeText(window.location.href);
        const orig = shareBtn.textContent;
        shareBtn.textContent = "✓ Share Link Copied!";
        setTimeout(() => { shareBtn.textContent = orig; }, 1800);
      } catch (_) {}
    });
  }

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

  // Restore shareable URL parameters (?cve= / ?cves= / ?mode= / ?platform= / ?lookback=)
  const params = new URLSearchParams(window.location.search);
  const paramMode = (params.get("mode") || "").toLowerCase();
  if (["both", "ioc", "device"].includes(paramMode)) {
    state.mode = paramMode;
    document.querySelectorAll("[data-mode]").forEach((b) => {
      b.classList.toggle("active", b.dataset.mode === paramMode);
    });
  }
  const paramPlatform = (params.get("platform") || "").toLowerCase();
  if (paramPlatform === "sentinel" || paramPlatform === "xdr") {
    state.platform = paramPlatform;
    document.querySelectorAll("[data-platform]").forEach((b) => {
      b.classList.toggle("active", b.dataset.platform === paramPlatform);
    });
  }
  const paramLookback = (params.get("lookback") || "").toLowerCase();
  if (["7d", "30d", "90d"].includes(paramLookback)) {
    state.lookback = paramLookback;
    document.querySelectorAll("[data-lookback]").forEach((b) => {
      b.classList.toggle("active", b.dataset.lookback === paramLookback);
    });
  }

  const firstHotChip = document.querySelector("[data-quick-cve]");
  const defaultCve = firstHotChip ? firstHotChip.dataset.quickCve : "CVE-2024-1709";
  const initialInput = params.get("cves") || params.get("cve") || defaultCve;
  generateForInput(initialInput);
})();
