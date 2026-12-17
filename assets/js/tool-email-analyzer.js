(() => {
  const $ = (id) => document.getElementById(id);
  if (!$("tool-email-analyzer")) return;

  const esc = (s) =>
    String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const escKql = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  const uniq = (arr) => Array.from(new Set((arr || []).filter(Boolean)));
  const defang = (s) => String(s || "").replace(/^https?:\/\//i, (m) => m.toLowerCase().startsWith("https") ? "hxxps://" : "hxxp://").replace(/\./g, "[.]");

  const SAMPLE_HEADER = `Return-Path: <bounce-9841@xn--microsft-login-8kb.xyz>
Delivered-To: analyst@company.co.nz
Received: from mail-outbound.company.co.nz (10.0.1.5) by mx1.company.co.nz with ESMTPS (TLS1.3); Thu, 17 Dec 2026 17:14:22 +0000
Received: from relay-04.cheapvps-host.ru ([185.220.101.45]) by mail-outbound.company.co.nz with SMTP; Thu, 17 Dec 2026 17:06:10 +0000
Authentication-Results: mx1.company.co.nz;
    spf=softfail (domain of transitioning bounce-9841@xn--microsft-login-8kb.xyz does not designate 185.220.101.45 as permitted sender) smtp.mailfrom=xn--microsft-login-8kb.xyz;
    dkim=fail reason="signature verification failed" header.d=microsoft.com;
    dmarc=fail (p=REJECT sp=REJECT dis=QUARANTINE) header.from=microsoft.com
From: "=?UTF-8?B?TWljcm9zb2Z0IDM2NSBTZWN1cml0eQ==?=" <security-alerts@microsoft.com>
Reply-To: urgent-verify@support-desk-auth.top
To: analyst@company.co.nz
Subject: Urgent: Password Expiry Notice — Action Required
Date: Thu, 17 Dec 2026 17:05:55 +0000
Message-ID: <20261217170555.9841@cheapvps-host.ru>
X-Originating-IP: [185.220.101.45]
X-Mailer: PHPMailer 6.5.0

Please verify your account immediately:
https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Flogin-verify-m365.top%2Fauth%3Fuser%3Danalyst&data=05`;

  let lastKql = "";
  let lastDefangedText = "";

  const extractEmail = (val) => {
    const m = String(val || "").match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}/i);
    return m ? m[0].toLowerCase() : "";
  };
  const domainOf = (email) => (email && email.includes("@") ? email.split("@")[1].toLowerCase() : "");

  const unwrapSafeLink = (u) => {
    try {
      if (/safelinks\.protection\.outlook\.com/i.test(u)) {
        const parsed = new URL(u);
        const target = parsed.searchParams.get("url");
        if (target) return decodeURIComponent(target);
      }
    } catch (_) {}
    return u;
  };

  const parseHeaders = (rawText) => {
    const norm = String(rawText || "").replace(/\r\n/g, "\n");
    const splitIdx = norm.indexOf("\n\n");
    const headerPart = splitIdx !== -1 ? norm.slice(0, splitIdx) : norm;
    const bodyPart = splitIdx !== -1 ? norm.slice(splitIdx + 2) : "";

    const unfoldedLines = [];
    for (const line of headerPart.split("\n")) {
      if (/^[ \t]+/.test(line) && unfoldedLines.length > 0) {
        unfoldedLines[unfoldedLines.length - 1] += " " + line.trim();
      } else if (line.includes(":")) {
        unfoldedLines.push(line);
      }
    }

    const headers = [];
    const byName = {};
    for (const line of unfoldedLines) {
      const idx = line.indexOf(":");
      if (idx === -1) continue;
      const name = line.slice(0, idx).trim();
      const key = name.toLowerCase();
      const val = line.slice(idx + 1).trim();
      headers.push({ name, key, val });
      if (!byName[key]) byName[key] = [];
      byName[key].push(val);
    }

    return { headers, byName, headerPart, bodyPart };
  };

  const parseAuthVerdict = (authHeader, proto) => {
    const re = new RegExp(`\\b${proto}\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)`, "i");
    const m = String(authHeader || "").match(re);
    return m ? m[1].toLowerCase() : "missing";
  };

  const parseHops = (receivedList) => {
    const hops = (receivedList || []).slice().reverse().map((raw) => {
      const fromMatch = raw.match(/\bfrom\s+([^\s;()]+(?:\s*\([^)]*\))?)/i);
      const byMatch = raw.match(/\bby\s+([^\s;()]+)/i);
      const withMatch = raw.match(/\bwith\s+([A-Z0-9_-]+(?:\s*\([^)]*\))?)/i);
      const semiIdx = raw.lastIndexOf(";");
      const dateStr = semiIdx !== -1 ? raw.slice(semiIdx + 1).trim() : "";
      const ts = dateStr ? Date.parse(dateStr.replace(/\s*\([^)]*\)\s*$/, "")) : NaN;
      const hasTls = /\b(ESMTPS|SMTPS|TLS|STARTTLS)\b/i.test(raw);
      return {
        raw,
        from: fromMatch ? fromMatch[1] : "—",
        by: byMatch ? byMatch[1] : "—",
        proto: withMatch ? withMatch[1] : "—",
        hasTls,
        ts: Number.isNaN(ts) ? null : ts
      };
    });

    for (let i = 0; i < hops.length; i++) {
      if (i === 0 || !hops[i].ts || !hops[i - 1].ts) {
        hops[i].delaySec = null;
      } else {
        hops[i].delaySec = Math.round((hops[i].ts - hops[i - 1].ts) / 1000);
      }
    }
    return hops;
  };

  const formatDelay = (sec) => {
    if (sec === null) return "Origin";
    if (sec < 0) return `${sec}s (clock skew)`;
    if (sec < 60) return `+${sec}s`;
    if (sec < 3600) return `+${Math.floor(sec / 60)}m ${sec % 60}s`;
    return `+${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`;
  };

  const analyze = () => {
    const raw = $("ea-input").value.trim();
    if (!raw) return;

    const { byName, bodyPart } = parseHeaders(raw);
    const get1 = (k) => (byName[k] && byName[k][0]) || "";

    const fromRaw = get1("from");
    const replyRaw = get1("reply-to");
    const rpRaw = get1("return-path");
    const toRaw = get1("to");
    const subject = get1("subject");
    const dateHdr = get1("date");
    const msgId = get1("message-id");
    const xMailer = get1("x-mailer") || get1("user-agent");
    const xOrigIp = get1("x-originating-ip");
    const authJoined = [...(byName["authentication-results"] || []), ...(byName["arc-authentication-results"] || []), ...(byName["received-spf"] || [])].join(" ; ");

    const fromEmail = extractEmail(fromRaw);
    const replyEmail = extractEmail(replyRaw);
    const rpEmail = extractEmail(rpRaw);
    const fromDom = domainOf(fromEmail);
    const replyDom = domainOf(replyEmail);
    const rpDom = domainOf(rpEmail);

    const spf = parseAuthVerdict(authJoined, "spf");
    const dkim = parseAuthVerdict(authJoined, "dkim");
    const dmarc = parseAuthVerdict(authJoined, "dmarc");
    const arc = parseAuthVerdict(authJoined, "arc");

    const hops = parseHops(byName["received"] || []);

    // Extract IPs, URLs, domains
    const allIps = uniq((raw.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || []))
      .filter((ip) => !/^(10\.|127\.|0\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip));
    const rawUrls = uniq((raw.match(/https?:\/\/[^\s"'<>)\]]+/gi) || []).map(unwrapSafeLink));
    const urlDomains = rawUrls.map((u) => { try { return new URL(u).hostname.toLowerCase(); } catch (_) { return ""; } }).filter(Boolean);
    const domains = uniq([fromDom, replyDom, rpDom, ...urlDomains]);
    const origIp = (xOrigIp.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/) || [])[0] || allIps[allIps.length - 1] || allIps[0] || "";

    // Build Analyst Hints
    const hints = [];
    const addHint = (level, title, detail) => hints.push({ level, title, detail });

    if (dmarc === "fail") addHint("danger", "DMARC Failed", "Message failed DMARC alignment/enforcement — strong spoofing or unauthorized sender indicator.");
    else if (dmarc === "pass") addHint("ok", "DMARC Passed", "Header From aligned with passing SPF or DKIM.");
    else addHint("warn", "No DMARC Verdict Found", "Authentication-Results did not include a DMARC result.");

    if (spf === "fail" || spf === "softfail") addHint("danger", `SPF ${spf.toUpperCase()}`, "Sending IP is not authorized by the Return-Path domain's SPF record.");
    else if (spf === "pass") addHint("ok", "SPF Passed", "Sending server IP authorized by envelope domain's SPF.");

    if (dkim === "fail") addHint("danger", "DKIM Signature Failed", "Message body/headers may have been altered in transit or forged.");
    else if (dkim === "missing" || dkim === "none") addHint("warn", "No Passing DKIM Signature", "Unsigned messages are higher risk for spoofing.");

    if (fromDom && rpDom && fromDom !== rpDom) {
      addHint("warn", `From vs Return-Path Mismatch (${fromDom} ≠ ${rpDom})`, "Envelope sender differs from visible From domain. Common in spoofing or unaligned bulk mailers.");
    }
    if (fromDom && replyDom && fromDom !== replyDom) {
      addHint("danger", `Reply-To Hijack / Mismatch (${fromDom} → ${replyDom})`, "Replies are redirected to a different domain — classic BEC / credential phishing pattern.");
    }
    if (/xn--/i.test(`${fromDom} ${rpDom} ${replyDom} ${rawUrls.join(" ")}`)) {
      addHint("danger", "Punycode (IDN Homoglyph) Domain Detected", "Contains an 'xn--' internationalized domain that may visually impersonate a trusted brand.");
    }
    if (/=\?[^?]+\?[BQ]\?/i.test(fromRaw)) {
      addHint("warn", "RFC 2047 Encoded Display Name", "From display name uses Base64/Quoted-Printable encoding (sometimes used to obfuscate lookalike characters).");
    }
    if (hops.some((h) => h.delaySec !== null && h.delaySec > 300)) {
      addHint("warn", "Unusual Relay Delay (> 5 min)", "One or more mail hops took over 5 minutes — check the timeline below for greylisting, queueing, or suspicious relays.");
    }
    if (hops.some((h) => !h.hasTls && h.proto !== "—")) {
      addHint("warn", "Unencrypted SMTP Hop Observed", "At least one Received hop did not report ESMTPS/TLS encryption.");
    }
    if (xMailer && /(phpmailer|python|curl|king phisher|gophish|swaks)/i.test(xMailer)) {
      addHint("danger", `Suspicious Mailer Header (${xMailer})`, "Commonly associated with scripted bulk/phishing senders.");
    }

    // Render Auth Badges
    const verdictBadge = (label, v) => {
      const cls = v === "pass" ? "badge-accent" : (v === "fail" || v === "softfail") ? "badge-danger" : "badge-warn";
      return `<span class="badge ${cls}">${label}: ${esc(v.toUpperCase())}</span>`;
    };
    $("ea-auth-badges").innerHTML = [
      verdictBadge("SPF", spf),
      verdictBadge("DKIM", dkim),
      verdictBadge("DMARC", dmarc),
      arc !== "missing" ? verdictBadge("ARC", arc) : "",
      `<span class="badge badge-muted">${hops.length} Hops</span>`,
      `<span class="badge badge-muted">${allIps.length} Public IPs</span>`,
      `<span class="badge badge-muted">${rawUrls.length} URLs</span>`
    ].join("");

    // Render explicit opt-in pivot buttons (discloses network lookup)
    const pivotHtml = [];
    if (fromDom) {
      pivotHtml.push(`<a class="mini-tab" href="/tools/email-dns/?domain=${encodeURIComponent(fromDom)}" title="Opens live DNS audit (sends domain to 1.1.1.1)">🌐 Audit DNS: ${esc(fromDom)} ↗</a>`);
    }
    if (origIp) {
      pivotHtml.push(`<a class="mini-tab" href="/tools/ip-domain/?q=${encodeURIComponent(origIp)}" title="Opens live IP triage (sends IP to Worker)">🌐 Triage IP: ${esc(origIp)} ↗</a>`);
    }
    $("ea-pivots").innerHTML = pivotHtml.join("");

    // Summary KV grid
    const kv = [
      ["From", fromRaw || "—"],
      ["Return-Path", rpRaw || "—"],
      ["Reply-To", replyRaw || "—"],
      ["To", toRaw || "—"],
      ["Subject", subject || "—"],
      ["Date", dateHdr || "—"],
      ["Message-ID", msgId || "—"],
      ["Originating IP", origIp || "—"],
      ["Mailer", xMailer || "—"]
    ];
    $("ea-summary-grid").innerHTML = kv.map(([k, v]) =>
      `<div class="tool-kv-row"><span class="tool-kv-key">${esc(k)}</span><span class="tool-kv-val mono">${esc(v)}</span></div>`
    ).join("");

    // Hints
    $("ea-hints").innerHTML = hints.map((h) => {
      const icon = h.level === "danger" ? "🔴" : h.level === "warn" ? "⚠" : "✓";
      return `<div class="hint-item hint-${h.level}"><strong>${icon} ${esc(h.title)}</strong><span>${esc(h.detail)}</span></div>`;
    }).join("");

    // Hops table
    $("ea-hops-body").innerHTML = hops.length
      ? hops.map((h, i) => `<tr>
          <td class="mono">${i + 1}</td>
          <td class="mono ${h.delaySec > 300 ? "text-danger" : ""}">${esc(formatDelay(h.delaySec))}</td>
          <td class="mono" style="font-size:0.76rem;">${esc(h.from)}<br><span class="metric-dim">→ ${esc(h.by)}</span></td>
          <td><span class="badge ${h.hasTls ? "badge-accent" : "badge-warn"}">${esc(h.proto)}</span></td>
          <td class="mono" style="font-size:0.75rem;">${h.ts ? esc(new Date(h.ts).toISOString().replace("T", " ").slice(0, 19) + "Z") : "—"}</td>
        </tr>`).join("")
      : `<tr><td colspan="5" class="metric-dim">No <code>Received:</code> headers found.</td></tr>`;

    // Defanged IOCs
    const defIps = allIps.map(defang);
    const defDoms = domains.map(defang);
    const defUrls = rawUrls.map(defang);
    lastDefangedText = [
      defIps.length ? `IPs:\n${defIps.join("\n")}` : "",
      defDoms.length ? `Domains:\n${defDoms.join("\n")}` : "",
      defUrls.length ? `URLs:\n${defUrls.join("\n")}` : ""
    ].filter(Boolean).join("\n\n");

    const iocListHtml = (title, items) =>
      `<div class="tool-ioc-col"><h4>${title} (${items.length})</h4>${items.length ? `<pre class="tool-mini-pre">${esc(items.join("\n"))}</pre>` : `<div class="metric-dim mono">None detected</div>`}</div>`;
    $("ea-iocs").innerHTML = iocListHtml("Public IPs", defIps) + iocListHtml("Domains", defDoms) + iocListHtml("URLs (SafeLinks unwrapped)", defUrls);

    // Defender XDR EmailEvents + UrlClickEvents KQL
    const conds = [];
    if (fromEmail) conds.push(`SenderFromAddress =~ "${escKql(fromEmail)}"`);
    if (rpDom && rpDom !== fromDom) conds.push(`SenderMailFromDomain =~ "${escKql(rpDom)}"`);
    if (origIp) conds.push(`SenderIPv4 == "${escKql(origIp)}"`);
    if (subject) conds.push(`Subject contains "${escKql(subject.slice(0, 60))}"`);
    if (msgId) conds.push(`InternetMessageId =~ "${escKql(msgId)}"`);
    if (conds.length === 0) conds.push(`DeliveryAction != "Blocked"`);

    const kqlLines = [
      `// Defender XDR Email & Click Hunt (generated locally in-browser)`,
      `let Lookback = 14d;`,
      `let TargetEmails = EmailEvents`,
      `    | where Timestamp > ago(Lookback)`,
      `    | where ${conds.join("\n        or ")}`,
      `    | project Timestamp, NetworkMessageId, InternetMessageId, SenderFromAddress, SenderMailFromDomain, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation, ThreatTypes;`,
      `TargetEmails`,
      `| join kind=leftouter (`,
      `    UrlClickEvents`,
      `    | where Timestamp > ago(Lookback)`,
      `    | project ClickTime = Timestamp, NetworkMessageId, ClickedUrl = Url, ClickAction = ActionType, AccountUpn`,
      `) on NetworkMessageId`,
      `| order by Timestamp desc`
    ];
    if (rawUrls.length > 0) {
      kqlLines.push(``);
      kqlLines.push(`// Optional: Direct URL click hunt across all recipients`);
      kqlLines.push(`// UrlClickEvents | where Timestamp > ago(Lookback) | where Url has_any (${rawUrls.slice(0, 8).map((u) => `"${escKql(u)}"`).join(", ")})`);
    }
    lastKql = kqlLines.join("\n");
    $("ea-kql").textContent = lastKql;
    $("ea-results").classList.remove("is-hidden");
  };

  // Drag-and-drop & file loader (strictly local FileReader + Web Crypto SHA-256)
  const loadLocalFile = async (file) => {
    if (!file) return;
    const buf = await file.arrayBuffer();
    const text = new TextDecoder("utf-8", { fatal: false }).decode(buf);
    let sha256 = "";
    try {
      const digest = await crypto.subtle.digest("SHA-256", buf);
      sha256 = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
    } catch (_) {}
    $("ea-file-meta").textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)${sha256 ? ` · SHA256: ${sha256}` : ""}`;
    $("ea-input").value = text;
    analyze();
  };

  const dz = $("ea-dropzone");
  const fileInput = $("ea-file-input");
  $("ea-file-btn").addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", () => { if (fileInput.files[0]) loadLocalFile(fileInput.files[0]); });
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("is-dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("is-dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("is-dragover");
    if (e.dataTransfer.files[0]) loadLocalFile(e.dataTransfer.files[0]);
  });

  $("ea-run").addEventListener("click", analyze);
  $("ea-sample").addEventListener("click", () => {
    $("ea-input").value = SAMPLE_HEADER;
    $("ea-file-meta").textContent = "Sample phishing header loaded locally";
    analyze();
  });
  $("ea-clear").addEventListener("click", () => {
    $("ea-input").value = "";
    $("ea-file-meta").textContent = "";
    $("ea-results").classList.add("is-hidden");
  });
  $("ea-copy-kql").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastKql);
      const b = $("ea-copy-kql");
      const orig = b.textContent;
      b.textContent = "✓ Copied!";
      setTimeout(() => { b.textContent = orig; }, 1600);
    } catch (_) {}
  });
  $("ea-copy-iocs").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastDefangedText || "None");
      const b = $("ea-copy-iocs");
      const orig = b.textContent;
      b.textContent = "✓ Copied!";
      setTimeout(() => { b.textContent = orig; }, 1600);
    } catch (_) {}
  });
})();
