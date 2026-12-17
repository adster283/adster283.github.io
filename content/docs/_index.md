---
title: "Site Docs & Quick-Start Guide"
description: "Everything included in secnotes and how to use each feature — Threat Radar, Priority Infra highlights, 1-Click CVE/Bulk KQL Hunting, User Investigations, Privacy-First SOC Tools, Guides, and Command Palette shortcuts."
---

Welcome to **secnotes** — a fast, static, privacy-first SOC workbench built for security analysts and engineers. Read this page top-to-bottom in ~2 minutes to learn every feature built into the site.

---

## 1. Quick Map — What's Inside

| Section | URL | What It's For |
| --- | --- | --- |
| **Threat Radar (Home)** | [`/`](/) | Live CISA KEVs (48h fresh), NCSC NZ advisories, Critical CVEs (CVSS 9.5+), EPSS scores, priority infra highlights, breach news & ransomware leaks |
| **Live CVE Deep-Dive** | [`/cve/`](/cve/) | Look up **any CVE** live (even brand-new vendor advisories not yet on the homepage) → affected products & fixed versions, CVSS vector breakdown, EPSS, KEV/SSVC, IOCs, PoCs & ready-to-run KQL |
| **Hunting & KQL Catalog** | [`/hunting/`](/hunting/) | 28+ ready-to-paste Defender XDR / Sentinel KQL queries: Software Exposure Reports, **User Investigation Templates**, and Threat Hunts |
| **CVE → IOC KQL Builder** | [`/hunting/builder/`](/hunting/builder/) | Drop in 1 CVE, a comma list, or a **full security advisory** → pulls live OTX, ThreatFox, Nuclei, PoC-in-GitHub & EPSS into one shareable KQL hunt |
| **Analyst Tools** | [`/tools/`](/tools/) | 6 everyday SOC utilities (3 **100% local in-browser**, 3 **live DNS/Cert/Threat lookups** with explicit disclosure) |
| **Technical Guides** | [`/guides/`](/guides/) | Deep field guides (*Everything Email* & *Malware Analysis*) with Mermaid diagrams and Focus Mode |
| **Useful Resources** | [`/wiki/`](/wiki/) | Searchable, starred directory of free & open-source threat intel, KQL repos, sandboxes, DFIR & NZ cyber links |
| **CISA KEV & NCSC NZ** | [`/kev/`](/kev/) | Full searchable/filterable KEV + NCSC NZ table with EPSS ≥ 10%, Ransomware, and Priority Infra filters |

---

## 2. Command Palette (`⌘K` / `Ctrl+K` / `/`)

Press **`Ctrl+K`** (Windows/Linux), **`⌘K`** (macOS), or **`/`** from anywhere on the site to open the Command Palette.

- **Instant search:** Search across all Tools, Guides, KQL Templates, User Investigations, Wiki resources, and live KEVs. Use `↑` / `↓` and `Enter` to jump straight there.
- **Smart SOC actions (auto-detected as you type):**
  - Type or paste **`CVE-2026-22719`** (any CVE — even brand-new vendor advisories not in our local snapshot!) → instant jump to **🔎 Live CVE Breakdown & KQL** (or paste multiple CVEs for **⚡ Bulk Hunt**)
  - Type or paste an **IPv4 address** (raw or defanged `1[.]2[.]3[.]4`) → instant jump to **🔍 IP & Domain Threat Triage**
  - Type or paste a **domain name** → instant jumps to **🔍 Domain Triage** and **🛡 Email DNS Audit**

---

## 3. Homepage Threat Radar & Priority Infra Tints

The homepage feeds rebuild automatically **every 1 hour** via GitHub Actions (with live browser EPSS hydration), and the homepage itself **auto-refreshes every 60 minutes** so it can stay up 24/7 on office TV dashboards (click `Auto-refresh` in the status bar to pause/resume). Every CVE, KEV, and advisory is sorted **newest at the top** with live **`NEW <1H` / `<2H` / `<4H` / `<12H` / `<48H`** freshness pills.

### Priority Critical Infrastructure Highlights
High-impact enterprise infrastructure is subtly tinted and badged across **Fresh KEVs**, **Critical CVEs**, and [`/kev/`](/kev/) so critical alerts jump off the screen:

- **Amber (`NET / EDGE`):** Cisco, Palo Alto (PAN-OS / GlobalProtect), Ubiquiti / UniFi, Fortinet, Zscaler, Netskope, Ivanti, Citrix, F5 BIG-IP, Juniper, SonicWall
- **Cobalt Blue (`MICROSOFT`):** Microsoft Core (Windows Server/OS, Exchange, SharePoint, IIS, AD, Entra/Azure/M365, SQL) — *auto-patching Microsoft Edge browser noise is excluded*
- **Violet (`VIRT / BACKUP`):** VMware / Broadcom (ESXi / vCenter), Microsoft Hyper-V, Veeam

Click **`★ Infra`** on either homepage panel (or **`★ Priority Infra`** on [`/kev/`](/kev/)) to isolate highlighted critical infrastructure in one click.

---

## 4. Two-Mode CVE Hunting & Bulk Advisory Mode

### Dual-Option `⚡ Hunt` Picker (on every CVE)
Clicking **`⚡ Hunt`** on any KEV, Critical CVE, or NCSC NZ alert opens a two-option picker so you never mix up exposure auditing with post-exploitation hunting:

1. **Software Installed & Running KQL (Exposure & Triage):** One-click copies the matched collection template (e.g., *Fortinet*, *Palo Alto*, *Veeam/Hyper-V*, *Zscaler/Netskope*, *IIS/Exchange*) with the CVE pre-filled — outputs ranked `TriagePriority`, `PatchWave`, and `RecommendedActions`.
2. **Post-Exploitation IOC Hunt KQL:** Opens the live IOC Builder (or quick-copies a ready-to-run IOC hunt) correlating known malicious IPs, domains, hashes, Nuclei exploit URI paths, and Defender alerts.

### Bulk CVE-to-KQL & Shareable Links ([`/hunting/builder/`](/hunting/builder/))
- **3 One-Click Query Modes:** Switch cleanly between **`⚡ IOC + Devices`** (combined correlation), **`🎯 IOC Hunt`** (post-exploitation IPs, domains, hashes, Nuclei exploit paths & Defender alerts only), and **`💻 Affected Devices`** (fast Defender TVM + installed software inventory only).
- **Single or Bulk:** Enter one CVE, a comma-separated list (`CVE-2024-1709, CVE-2021-44228`), or expand **📋 Bulk Advisory Mode** to paste an entire NCSC NZ / CISA / Patch Tuesday bulletin. All unique CVEs (up to 15) are extracted and merged into **one unified Defender XDR or Sentinel KQL query**.
- **Extra IOC Paste:** Expand **`+ Paste extra IOCs`** to drop in raw or defanged IPs, URLs, or hashes from a ticket — they auto-refang and merge straight into the KQL.
- **Shareable URLs:** Click **🔗 Copy Share Link** to share the exact CVE(s), query mode (`both` / `ioc` / `device`), platform (`xdr` / `sentinel`), and lookback (`7d` / `30d` / `90d`) with a teammate.

### User Investigation Templates ([`/hunting/templates/`](/hunting/templates/))
Filter by **`User Investigation`** to grab plug-and-play KQL templates where you drop in a user's **Display Name, UPN/Email, SamAccountName, or Entra Object ID** and immediately summarize:
- Login successes vs failures, countries/cities/IPs, apps, MFA & Conditional Access failure reasons
- Full endpoint + M365 activity timeline (devices accessed, OAuth consents, inbox rules, URL clicks, Defender alerts)
- BEC & mailbox takeover blast radius (suspicious sign-ins correlated with forwarding rules and outbound phishing waves)

---

## 5. Analyst Tools Workbench ([`/tools/`](/tools/))

Every tool displays a prominent privacy banner at the top so you always know whether data stays local:

| Tool | Processing | What It Does |
| --- | --- | --- |
| **[Email Header & `.eml` Forensics Analyzer](/tools/email-analyzer/)** | **🔒 100% In-Browser** | Drop an `.eml` (local SHA-256) or paste headers → risk verdict, hop timeline + delays, SPF/DKIM/DMARC/ARC, **M365 `SCL`/`SFV`/`CAT`/`compauth` decoder**, MIME attachment checks, spoofing hints, searchable raw headers, Markdown triage report export, and Defender `EmailEvents` KQL |
| **[SecChef (CyberChef-Lite)](/tools/secchef/)** | **🔒 100% In-Browser** | Chainable decoder: Base64, PowerShell `-enc` (UTF-16LE), SafeLinks / Proofpoint / Mimecast URL unwrap, Entra JWT decode, IOC extract & defang/refang, SHA-256/SHA-1, and Epoch/Windows FILETIME → UTC & NZ time |
| **[Regex & KQL Pattern Tester](/tools/regex/)** | **🔒 100% In-Browser** | Live multi-line log highlighting, capture groups table, SOC presets (IPv4, CVEs, LOLBins, PowerShell `-enc`, Windows paths, SHA-256), and 1-click KQL `matches regex @"..."` + `dynamic([])` export |
| **[Email DNS Security Auditor](/tools/email-dns/)** | **🌐 Live (1.1.1.1 DoH)** | Sends only the domain name to Cloudflare DoH → checks MX provider, SPF + recursive DNS lookup counter (warns >8 / fails >10), common + custom DKIM selectors, DMARC, MTA-STS, TLS-RPT, BIMI, and grades posture A–F |
| **[IP & Domain Threat Triage](/tools/ip-domain/)** | **🌐 Live (Worker + RDAP/DoH)** | Sends only the public IP/domain to the Cloudflare Worker (private RFC1918 IPs are blocked locally) → easy-to-read tags (**⭐ Popular Site**, **🟢 Benign RIOT**, **🍼 Young Domain / 🏛 Established**, **🌍 Country**, **🔴 OTX/ThreatFox/URLhaus**, **🔓 Open Ports/CVEs**) + 1-click Defender/Sentinel sweep KQL |
| **[Cert Transparency, Subdomains & Lookalike Recon](/tools/cert-recon/)** | **🌐 Live (Worker + crt.sh + 1.1.1.1)** | Inspects `crt.sh` Certificate Transparency logs for subdomains & recent TLS certs, audits HTTPS security headers (`HSTS`/`CSP`), detects live resolving typosquatting/lookalike domains (flagging active MX phishing risk), and builds a Defender lookalike hunt KQL |

---

## 6. Privacy & Fail-Safe Design

- **Zero data leaves your browser on local tools:** Email Header/`.eml` Analyzer, SecChef, and Regex Tester make **zero** outbound requests. Outbound pivots (like checking a sender domain's DNS) only run if you explicitly click the pivot link.
- **No exposed API keys:** OTX and abuse.ch API keys live strictly as encrypted Cloudflare Worker secrets and GitHub Actions secrets — never in browser JS.
- **Fail-safe degradation everywhere:**
  - If an upstream feed (OTX, ThreatFox, URLhaus, Shodan, GreyNoise) slows down or goes offline, it times out cleanly after 6s while all other sources still return.
  - If the Cloudflare Worker is ever unavailable, the CVE Builder falls back to pre-baked `/cve-iocs.json` + Nuclei/PoC-in-GitHub/GHSA/EPSS + baseline KQL, and the IP/Domain tool falls back to direct browser DoH + RDAP + KQL sweep generation.
  - If a scheduled GitHub Actions feed run hits an upstream outage, the site still builds and deploys cleanly using cached snapshots.

---

## 7. Quick Shortcuts Cheat Sheet

- **`⌘K` / `Ctrl+K` / `/`** — Open Command Palette from any page
- **`ESC`** — Close Command Palette or Hunt Picker modal
- **`⇔ Focus Mode`** — Hide sidebars inside any Guide chapter for wide reading
- **Copy KQL** — Every code block and hunting query page has a 1-click Copy button
