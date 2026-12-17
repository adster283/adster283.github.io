(() => {
  const $ = (id) => document.getElementById(id);
  if (!$("tool-email-dns")) return;

  const esc = (s) =>
    String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const COMMON_DKIM_SELECTORS = ["selector1", "selector2", "google", "default", "k1", "s1", "s2", "dkim", "mail", "protonmail"];

  const doh = async (name, type = "TXT") => {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), 5000) : null;
    try {
      const res = await fetch(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
        { headers: { Accept: "application/dns-json" }, signal: controller ? controller.signal : undefined }
      );
      if (!res.ok) return [];
      const json = await res.json();
      if (!json || !Array.isArray(json.Answer)) return [];
      return json.Answer
        .filter((a) => !type || type === "ANY" || a.type === ({ A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, CAA: 257 }[type] || a.type))
        .map((a) => String(a.data || "").replace(/^"|"$/g, "").replace(/"\s*"/g, "").trim())
        .filter(Boolean);
    } catch (_) {
      return [];
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  // Recursive SPF DNS lookup counter (RFC 7208 limit = 10)
  const countSpfLookups = async (spfRecord, depth = 0, seen = new Set()) => {
    if (!spfRecord || depth > 4) return { count: 0, includes: [] };
    const tokens = spfRecord.split(/\s+/);
    let count = 0;
    const subLookups = [];
    const includes = [];

    for (const tok of tokens) {
      const clean = tok.replace(/^[+\-~?]/, "");
      if (/^include:/i.test(clean)) {
        count++;
        const dom = clean.slice(8).toLowerCase();
        includes.push(dom);
        if (dom && !seen.has(dom)) {
          seen.add(dom);
          subLookups.push(dom);
        }
      } else if (/^redirect=/i.test(clean)) {
        count++;
        const dom = clean.slice(9).toLowerCase();
        includes.push(dom);
        if (dom && !seen.has(dom)) {
          seen.add(dom);
          subLookups.push(dom);
        }
      } else if (/^(a|mx|ptr|exists)(:|\/|$)/i.test(clean)) {
        count++;
      }
    }

    if (subLookups.length > 0 && depth < 3) {
      const nested = await Promise.all(
        subLookups.slice(0, 12).map(async (d) => {
          const txts = await doh(d, "TXT");
          const rec = txts.find((t) => /^v=spf1\b/i.test(t));
          return rec ? countSpfLookups(rec, depth + 1, seen) : { count: 0, includes: [] };
        })
      );
      nested.forEach((n) => {
        count += n.count;
        includes.push(...n.includes);
      });
    }
    return { count, includes: Array.from(new Set(includes)) };
  };

  const detectMailProvider = (mxList) => {
    const joined = mxList.join(" ").toLowerCase();
    if (/mail\.protection\.outlook\.com|eo\.outlook\.com/.test(joined)) return "Microsoft 365 / Exchange Online";
    if (/google\.com|googlemail\.com|aspmx\.l\.google/.test(joined)) return "Google Workspace";
    if (/pphosted\.com|ppe-hosted\.com/.test(joined)) return "Proofpoint";
    if (/mimecast\.com/.test(joined)) return "Mimecast";
    if (/mx\.cloudflare\.net/.test(joined)) return "Cloudflare Email Routing";
    if (/protonmail\.ch/.test(joined)) return "Proton Mail";
    if (/messagingengine\.com/.test(joined)) return "Fastmail";
    if (/barracudanetworks\.com/.test(joined)) return "Barracuda";
    if (/messagelabs\.com/.test(joined)) return "Broadcom / Symantec Email";
    if (/amazonses\.com/.test(joined)) return "Amazon SES";
    return mxList.length ? "Custom / Self-Hosted MX" : "No MX (Non-Mail Domain)";
  };

  const cleanDomainInput = (raw) => {
    let s = String(raw || "").trim().toLowerCase();
    if (s.includes("@")) s = s.split("@").pop();
    s = s.replace(/^https?:\/\//i, "").replace(/\[\.\]/g, ".").split("/")[0].replace(/\.$/, "");
    return s;
  };

  const auditDomain = async (rawDomain) => {
    const domain = cleanDomainInput(rawDomain);
    const customSel = ($("ed-selector").value || "").trim().toLowerCase().replace(/[^a-z0-9._-]/g, "");
    const statusEl = $("ed-status");

    if (!/^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(domain)) {
      statusEl.textContent = "Enter a valid domain name (e.g. ncsc.govt.nz or microsoft.com).";
      return;
    }

    $("ed-domain").value = domain;
    try {
      const u = new URL(window.location.href);
      u.searchParams.set("domain", domain);
      window.history.replaceState({}, "", u.toString());
    } catch (_) {}

    const btn = $("ed-run");
    btn.textContent = "⏳ Querying 1.1.1.1...";
    statusEl.textContent = `Querying MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT & BIMI for ${domain} via Cloudflare DoH...`;

    try {
      const selectors = Array.from(new Set(customSel ? [customSel, ...COMMON_DKIM_SELECTORS] : COMMON_DKIM_SELECTORS));

      const [mx, rootTxt, dmarcTxt, mtaStsTxt, tlsRptTxt, bimiTxt, caa, ...dkimResults] = await Promise.all([
        doh(domain, "MX"),
        doh(domain, "TXT"),
        doh(`_dmarc.${domain}`, "TXT"),
        doh(`_mta-sts.${domain}`, "TXT"),
        doh(`_smtp._tls.${domain}`, "TXT"),
        doh(`default._bimi.${domain}`, "TXT"),
        doh(domain, "CAA"),
        ...selectors.map(async (sel) => {
          const vals = await doh(`${sel}._domainkey.${domain}`, "TXT");
          const rec = vals.find((v) => /v=DKIM1|p=/i.test(v));
          if (rec) return { selector: sel, record: rec };
          const cn = await doh(`${sel}._domainkey.${domain}`, "CNAME");
          if (cn.length > 0) return { selector: sel, record: `CNAME → ${cn[0]}` };
          return null;
        })
      ]);

      const spfRecords = rootTxt.filter((t) => /^v=spf1\b/i.test(t));
      const spf = spfRecords[0] || "";
      const spfAnalysis = spf ? await countSpfLookups(spf) : { count: 0, includes: [] };
      const dmarc = dmarcTxt.find((t) => /^v=DMARC1\b/i.test(t)) || "";
      const mtaSts = mtaStsTxt.find((t) => /^v=STSv1\b/i.test(t)) || "";
      const tlsRpt = tlsRptTxt.find((t) => /^v=TLSRPTv1\b/i.test(t)) || "";
      const bimi = bimiTxt.find((t) => /^v=BIMI1\b/i.test(t)) || "";
      const dkimFound = dkimResults.filter(Boolean);
      const provider = detectMailProvider(mx);

      // Compute posture score & hints
      let score = 0;
      const hints = [];
      const addHint = (level, title, detail) => hints.push({ level, title, detail });

      // SPF scoring (30 pts)
      if (spfRecords.length > 1) {
        score += 5;
        addHint("danger", `Multiple SPF Records (${spfRecords.length})`, "RFC 7208 forbids multiple v=spf1 TXT records — causes PermError and breaks SPF authentication. Merge them into one record.");
      } else if (!spf) {
        addHint("danger", "Missing SPF Record", `No v=spf1 record published. Add a TXT record (or "v=spf1 -all" if this domain does not send email).`);
      } else {
        if (/\+all\b/i.test(spf)) {
          addHint("danger", "Dangerous SPF (+all)", "+all allows ANY server on the internet to spoof email from this domain! Change to ~all or -all immediately.");
        } else if (/-all\b/i.test(spf)) {
          score += 30;
          addHint("ok", "SPF Hard Fail (-all)", `Strict SPF enforcement active (${spfAnalysis.count}/10 DNS lookups).`);
        } else if (/~all\b/i.test(spf)) {
          score += 24;
          addHint("ok", "SPF SoftFail (~all)", `Good SPF baseline (${spfAnalysis.count}/10 DNS lookups). Pair with DMARC p=quarantine/reject.`);
        } else {
          score += 12;
          addHint("warn", "Weak SPF Qualifier", "SPF does not end in -all or ~all (uses ?all or no qualifier).");
        }
        if (spfAnalysis.count > 10) {
          score -= 15;
          addHint("danger", `SPF Exceeds 10 DNS Lookup Limit (${spfAnalysis.count}/10)`, "Exceeding 10 recursive lookups causes SPF PermError failures at receivers. Flatten or prune unused include: mechanisms.");
        } else if (spfAnalysis.count >= 8) {
          addHint("warn", `SPF Approaching Lookup Limit (${spfAnalysis.count}/10)`, "Close to the RFC 7208 cap of 10 DNS lookups — watch before adding more SaaS senders.");
        }
      }

      // DMARC scoring (40 pts)
      const dmarcP = (dmarc.match(/\bp\s*=\s*(none|quarantine|reject)/i) || [])[1]?.toLowerCase() || "";
      const dmarcSp = (dmarc.match(/\bsp\s*=\s*(none|quarantine|reject)/i) || [])[1]?.toLowerCase() || "";
      const dmarcRua = (dmarc.match(/\brua\s*=\s*([^;\s]+)/i) || [])[1] || "";
      if (!dmarc) {
        addHint("danger", "Missing DMARC Record (_dmarc)", `Anyone can spoof From: @${domain} without DMARC enforcement. Start with: v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}`);
      } else if (dmarcP === "reject") {
        score += 40;
        addHint("ok", "DMARC Enforced (p=reject)", `Strongest anti-spoofing posture.${dmarcRua ? ` Aggregate reports sent to ${dmarcRua}.` : ""}`);
      } else if (dmarcP === "quarantine") {
        score += 30;
        addHint("ok", "DMARC Quarantine (p=quarantine)", "Unauthorized mail is quarantined. Consider graduating to p=reject once reports are clean.");
      } else {
        score += 12;
        addHint("warn", "DMARC Monitoring Only (p=none)", "p=none collects reports but does NOT block spoofed emails. Move to p=quarantine or p=reject.");
      }
      if (dmarc && dmarcSp === "none" && dmarcP !== "none") {
        addHint("warn", "Subdomain DMARC Weakened (sp=none)", "Subdomains inherit sp=none instead of enforcement.");
      }

      // DKIM scoring (15 pts)
      if (dkimFound.length > 0) {
        score += 15;
        addHint("ok", `DKIM Selectors Found (${dkimFound.map((d) => d.selector).join(", ")})`, "Published DKIM keys detected on common selectors.");
      } else {
        addHint("warn", "No Common DKIM Selectors Detected", "None of the standard selectors (selector1, selector2, google, default, etc.) matched. Enter a custom selector above if known.");
      }

      // Transport security (MTA-STS + TLS-RPT = 15 pts)
      if (mtaSts) {
        score += 10;
        addHint("ok", "MTA-STS Published", "Protects inbound SMTP from TLS downgrade & MITM attacks.");
      } else {
        addHint("warn", "No MTA-STS (_mta-sts)", "Consider publishing MTA-STS + TLS-RPT to enforce TLS for inbound mail delivery.");
      }
      if (tlsRpt) score += 5;

      const grade = score >= 90 ? "A+" : score >= 80 ? "A" : score >= 68 ? "B" : score >= 52 ? "C" : score >= 35 ? "D" : "F";
      const gradeCls = score >= 80 ? "grade-a" : score >= 60 ? "grade-b" : score >= 40 ? "grade-c" : "grade-f";

      $("ed-grade").textContent = grade;
      $("ed-grade").className = `dns-grade-badge ${gradeCls}`;
      $("ed-domain-title").textContent = domain;
      $("ed-pivot-intel").href = `/tools/ip-domain/?q=${encodeURIComponent(domain)}`;

      $("ed-summary-tags").innerHTML = [
        `<span class="badge badge-cyan">📬 ${esc(provider)}</span>`,
        `<span class="badge ${spf && spfAnalysis.count <= 10 ? "badge-accent" : "badge-danger"}">SPF: ${spf ? `${spfAnalysis.count}/10 lookups` : "Missing"}</span>`,
        `<span class="badge ${dmarcP === "reject" || dmarcP === "quarantine" ? "badge-accent" : dmarc ? "badge-warn" : "badge-danger"}">DMARC: ${dmarcP ? `p=${dmarcP}` : "Missing"}</span>`,
        `<span class="badge ${dkimFound.length ? "badge-accent" : "badge-muted"}">DKIM: ${dkimFound.length ? `${dkimFound.length} selector(s)` : "Not found"}</span>`,
        `<span class="badge ${mtaSts ? "badge-accent" : "badge-muted"}">MTA-STS: ${mtaSts ? "Yes" : "No"}</span>`,
        bimi ? `<span class="badge badge-cyan">BIMI: Yes</span>` : ""
      ].join("");

      $("ed-hints").innerHTML = hints.map((h) => {
        const icon = h.level === "danger" ? "🔴" : h.level === "warn" ? "⚠" : "✓";
        return `<div class="hint-item hint-${h.level}"><strong>${icon} ${esc(h.title)}</strong><span>${esc(h.detail)}</span></div>`;
      }).join("");

      const card = (title, badge, body) => `
        <div class="tool-section-card">
          <div class="tool-section-head">
            <h4 style="margin:0;">${title}</h4>
            <span class="badge ${badge.cls}">${esc(badge.text)}</span>
          </div>
          <pre class="tool-mini-pre">${esc(body || "Not published")}</pre>
        </div>`;

      $("ed-records").innerHTML = [
        card("MX Records", { text: `${mx.length} record(s)`, cls: mx.length ? "badge-cyan" : "badge-muted" }, mx.join("\n")),
        card("SPF (TXT)", { text: spf ? `${spfAnalysis.count}/10 lookups` : "Missing", cls: spf && spfAnalysis.count <= 10 ? "badge-accent" : "badge-danger" }, spfRecords.join("\n\n") + (spfAnalysis.includes.length ? `\n\nIncludes: ${spfAnalysis.includes.join(", ")}` : "")),
        card("DMARC (_dmarc)", { text: dmarcP ? `p=${dmarcP}` : "Missing", cls: dmarcP === "reject" || dmarcP === "quarantine" ? "badge-accent" : dmarc ? "badge-warn" : "badge-danger" }, dmarc),
        card("DKIM Selectors", { text: dkimFound.length ? `${dkimFound.length} found` : "None matched", cls: dkimFound.length ? "badge-accent" : "badge-muted" }, dkimFound.map((d) => `[${d.selector}._domainkey]\n${d.record}`).join("\n\n")),
        card("MTA-STS & TLS-RPT", { text: mtaSts ? "Configured" : "Not set", cls: mtaSts ? "badge-accent" : "badge-muted" }, [mtaSts ? `_mta-sts: ${mtaSts}` : "_mta-sts: (not set)", tlsRpt ? `_smtp._tls: ${tlsRpt}` : "_smtp._tls: (not set)"].join("\n")),
        card("BIMI & CAA", { text: bimi || caa.length ? "Present" : "Not set", cls: bimi || caa.length ? "badge-cyan" : "badge-muted" }, [bimi ? `BIMI: ${bimi}` : "BIMI: (not set)", caa.length ? `CAA:\n${caa.join("\n")}` : "CAA: (not set)"].join("\n\n"))
      ].join("");

      statusEl.textContent = `Completed live DNS audit for ${domain} via Cloudflare 1.1.1.1 DoH.`;
      $("ed-results").classList.remove("is-hidden");
    } finally {
      btn.textContent = "🛡 Audit Domain";
    }
  };

  $("ed-run").addEventListener("click", () => auditDomain($("ed-domain").value));
  $("ed-domain").addEventListener("keydown", (e) => { if (e.key === "Enter") auditDomain($("ed-domain").value); });
  $("ed-selector").addEventListener("keydown", (e) => { if (e.key === "Enter") auditDomain($("ed-domain").value); });
  document.querySelectorAll("[data-demo-domain]").forEach((b) => {
    b.addEventListener("click", () => auditDomain(b.dataset.demoDomain));
  });
  $("ed-share").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      const b = $("ed-share");
      const orig = b.textContent;
      b.textContent = "✓ Copied!";
      setTimeout(() => { b.textContent = orig; }, 1600);
    } catch (_) {}
  });

  const params = new URLSearchParams(window.location.search);
  if (params.get("domain")) {
    auditDomain(params.get("domain"));
  }
})();
