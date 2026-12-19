# ~/secnotes — Open-Source Threat Radar & Privacy-First SOC Workbench

[![Build & Deploy SecNotes](https://github.com/adster283/adster283.github.io/actions/workflows/hugo.yml/badge.svg)](https://github.com/adster283/adster283.github.io/actions/workflows/hugo.yml)

**Live Demo:** [https://adster283.github.io/](https://adster283.github.io/)

`secnotes` is a fast, **$0/month**, privacy-first Security Operations Center (SOC) workbench and always-up threat radar built with **Hugo**, **GitHub Actions**, **GitHub Pages**, and an optional fail-safe **Cloudflare Worker** proxy.

It is designed so a security team can keep the homepage running 24/7 on a SOC TV, triage IPs/domains/URLs/file hashes and breaking CVEs in seconds, and generate ready-to-paste **Microsoft Defender XDR / Microsoft Sentinel KQL** queries — without paying for a backend server, database, or SaaS subscription.

---

## Core Design Principles

- **🔒 Privacy-First & Zero Telemetry:** No analytics, no tracking pixels, no user accounts, and no database. Offline analyst tools (`.eml` analyzer, IOC extractor, SecChef, Regex tester, local file hashing) execute **100% in your browser** — raw emails, logs, and files never leave your device. Every live lookup tool explicitly discloses the exact indicator sent and whether it is edge-cached.
- **🛡️ Fail-Safe, Never Fail-Closed:** Every external API call has an explicit timeout (`AbortController`), runs in parallel via `Promise.allSettled`, uses tiered automatic backups (e.g., `ipwho.is` if IPinfo is unset/rate-limited, OPSWAT MetaDefender + MalwareBazaar if VirusTotal hits 4 req/min), and degrades cleanly to 1-click pre-filled external triage links on HTTP `429` or outages. Even if your Cloudflare Worker goes offline, the static site, hourly feeds, KQL catalog, and local tools keep working.
- **🔐 Hardened Static + Edge Baseline:** Strict Content Security Policy (CSP) with zero inline executable `<script>` tags, Subresource Integrity (SRI) on all self-hosted assets, `Referrer-Policy: no-referrer`, strict Worker CORS allowlist, per-IP sliding-window rate limiting, and zero API keys in browser storage.

---

## What It's Capable Of

### 1. Live Threat Radar & Always-Up SOC TV Dashboard (`/`)
- **Automated 1-Hour Feed Sync:** GitHub Actions refreshes **CISA KEV**, **NCSC NZ Advisories**, **Critical CVEs (CVSS 9.5+)**, **FIRST EPSS**, **Security News Wire**, and **Breach / Ransomware Leak** feeds every hour (`0 * * * *`), sorted newest-at-the-top with live `<1H / <2H / <4H / <12H / <48H` freshness badges.
- **TV Mode & Breaking Alerts:** Built-in 60-minute auto-refresh (pauseable), top Flash Alert ticker, and a non-blocking **New CVE (`<1H`) Toast** that auto-dismisses after 30 seconds for unattended screens.
- **Priority Critical Infrastructure Tints:** Subtle color coding & 1-click filters for **Enterprise Networking/Edge** (Cisco, Palo Alto, Fortinet, UniFi, Zscaler, Netskope, Ivanti, Citrix, F5, SonicWall), **Microsoft Core** (excluding auto-patching browsers), **Virtualization & Backup** (VMware, Hyper-V, Veeam), and **Cloud / K8s**, plus clickable `[Vendor]` + `[Product]` pills on every card.
- **Environment Exclusions (CVE / Vendor / Product Suppression):** Mark specific CVEs, entire vendors (e.g., *Cisco*, *Oracle*, *WordPress*), or specific products as non-applicable to hide them from your live dashboard while keeping them 100% searchable via `⌘K` (local browser storage with JSON Export/Import).
- **1-Click Teams / Slack Briefs:** Copy a clean summary for any single CVE or generate a 12h / 24h / 48h standup threat brief.

### 2. Live Any-CVE Deep-Dive & Grouped/Related CVEs (`/cve/?id=CVE-YYYY-NNNN`)
- Look up **any CVE** — even brand-new vendor advisories not yet on the homepage.
- Aggregates **CVE.org CNA**, **NVD 2.0**, **Shodan CVEDB**, **GitHub Security Advisories (GHSA)**, **FIRST EPSS**, **CISA KEV/SSVC**, **AlienVault OTX**, **ThreatFox**, **Nuclei Templates**, and **PoC-in-GitHub**.
- **Automatic Related / Grouped CVE Discovery:** Detects sibling CVEs from the same vendor advisory, release wave (±14 days), or affected product — with a 1-click button to hunt all related CVEs together in the KQL Builder.
- Generates live Defender XDR / Sentinel KQL directly from discovered affected products, fixed versions, and IOCs.

### 3. Interactive KQL Builder & 38+ Hunting Templates (`/hunting/` & `/hunting/builder/`)
- **4 Builder Target Modes:**
  - **⚡ CVE(s) / Advisory:** Single CVE, comma list, or paste an entire advisory (up to 15 CVEs). Auto-resolves affected vendor/product/runtime + fixed versions and merges related CVEs in 1 click.
  - **💻 Software / Tech:** 22 grouped all-in-one stacks (*All Web Hosting*, *All Web Runtimes*, *All VPN & Remote Access*) + dedicated per-tech presets (*IIS*, *Apache*, *Nginx*, *Python*, *Node.js*, *Next.js*, *.NET*, *PHP*, *Fortinet*, *Cisco*, *Palo Alto*, *Adobe*, *VMware*, *Veeam*, *RMM*, etc.) or custom software/binaries.
  - **🎯 IOCs Only:** Paste raw/defanged IPs, domains, URLs, or hashes for post-exploitation hunting.
  - **🖥 Bulk Device Export (AI / Copilot Ready):** Enter a compromised `DeviceName` + lookback or exact UTC window, select any combination of 7 Defender tables (`Process`, `File`, `Network`, `Logons`, `Registry`, `Image Loads`, `Alerts`), export either a **Unified AI Timeline (1 CSV)** or **Per-Table Full Dumps (Split)** (avoiding Defender's 10k row cap), and 1-click copy an engineered **AI / Copilot DFIR Timeline Prompt**.
- **Flexible Controls:** Toggle **Defender XDR / Sentinel**, **Single-Tenant / Multi-Tenant (`TenantName`/`TenantId`)**, **Output Detail** (`Quick List`, `Triage Summary` with dynamically built plain-English `TriageSummary` sentence + Top 15 Defender CVEs per host, or `Full Dump`), and optional 7-day `DeviceNetworkEvents` inbound exposure & notable open ports.
- **Dead-Simple Pre-Made Templates + Inline Customizer:** Dedicated & grouped templates across **Email Investigation**, **Device Investigation**, **User Investigation**, **Web & App**, **VPN & Edge**, **Microsoft & OS**, **Virt/Backup/RMM**, and **Threat Hunts** — 1-click ready to copy by default, with an optional collapsed **`⚙ Customize Query`** drawer on every template page.

### 4. Analyst Tools Workbench (`/tools/`)

| Tool | Processing | Capabilities |
| --- | --- | --- |
| **Email Header & `.eml` Analyzer** | 🔒 100% In-Browser | Drop `.eml` (local SHA-256) or paste headers → risk verdict, hop timeline, SPF/DKIM/DMARC/ARC, M365 `SCL`/`SFV`/`CAT`/`compauth` decoder, MIME checks, Markdown report & KQL |
| **IOC Extractor & Defanger/Refanger** | 🔒 100% In-Browser | Paste messy tickets/logs/emails → auto-extracts & deduplicates public/private IPs, domains, URLs, emails, MD5/SHA1/SHA256 & CVEs, 1-click defang/refang, triage pivots & bulk KQL sweep |
| **SecChef (CyberChef-Lite)** | 🔒 100% In-Browser | Chainable Base64, PowerShell `-enc` (UTF-16LE), SafeLinks/Proofpoint/Mimecast unwrap, Entra JWT decode, hashes & Epoch/Windows FILETIME → UTC/NZT |
| **Regex & KQL Pattern Tester** | 🔒 100% In-Browser | Multi-line log highlighting, capture groups, SOC presets & KQL `matches regex` / `dynamic([])` export |
| **Unified IOC & File Hash Triage** | 🌐 Live (IOC/Hash Only · Files Stay Local) | Drag-and-drop local file hasher (0 bytes uploaded) + IP/Domain/URL/Hash triage across VirusTotal, AbuseIPDB, IPinfo (+ `ipwho.is` auto-backup), OPSWAT MetaDefender, MalwareBazaar, ThreatFox, URLhaus, URLScan, OTX, Shodan, GreyNoise & RDAP — with shared edge caching, freshness badges, 429 fallbacks, sandbox pivots & KQL sweep |
| **Email DNS Security Auditor** | 🌐 Live (1.1.1.1 DoH) | MX provider, SPF + recursive lookup counter, DKIM selectors, DMARC, MTA-STS, TLS-RPT, BIMI & posture grade A–F |
| **Cert & Lookalike Domain Recon** | 🌐 Live (Worker + crt.sh + DoH) | Certificate Transparency subdomains, HTTPS security headers & live resolving phishing/typosquatting lookalikes |

### 5. Instant Command Palette (`⌘K` / `Ctrl+K` / `/`)
Search every tool, KQL query, template, guide, resource, and KEV — or paste any **CVE**, **MD5/SHA-1/SHA-256 hash**, **IPv4**, or **domain** for immediate SOC pivot actions.

---

## Architecture — How It Was Made

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ GitHub Actions (.github/workflows/hugo.yml — on push + hourly cron)        │
│   1. scripts/deploy-worker.sh  -> Deploys Cloudflare Worker & syncs keys   │
│   2. scripts/fetch-feeds.sh    -> Pulls CISA KEV, NCSC NZ, NVD CVSS 9.5+,  │
│                                   EPSS, OTX/ThreatFox IOCs, News & Leaks   │
│   3. hugo --gc --minify        -> Compiles static site + SRI fingerprints  │
│   4. Deploy to GitHub Pages    -> Served free over HTTPS                   │
└───────────────────────────────────────┬────────────────────────────────────┘
                                        │
          ┌─────────────────────────────┴─────────────────────────────┐
          ▼                                                           ▼
┌──────────────────────────────┐                     ┌──────────────────────────────────┐
│ Browser (Static Hugo Site)   │                     │ Cloudflare Worker (Free Tier)    │
│ • Zero backend / Zero DB     │  GET /intel /cve    │ workers/cve-ioc-proxy/worker.js  │
│ • 4 local-only tools (0 net) │ ──────────────────► │ • Strict CORS allowlist          │
│ • Web Crypto local file hash │ ◄────────────────── │ • Per-IP sliding rate limiter    │
│ • localStorage UI prefs only │   Cached JSON +     │ • Shared edge cache (6h / 24h)   │
│ • Strict CSP + SRI assets    │   429 fallback URLs │ • Encrypted API secrets only     │
└──────────────────────────────┘                     └────────────────┬─────────────────┘
                                                                      │ Parallel + Timeouts
                                                                      ▼
                                                     VirusTotal · AbuseIPDB · IPinfo (+ipwho.is)
                                                     OPSWAT MetaDefender · MalwareBazaar · OTX
                                                     ThreatFox · URLhaus · URLScan · Shodan
                                                     GreyNoise · CVE.org · NVD 2.0 · GHSA · RDAP
```

**Tech Stack:**
- **Static Site Generator:** [Hugo Extended](https://gohugo.io/) (`v0.147.9`) — custom zero-dependency theme (no React, no npm runtime bundles, no external CSS frameworks).
- **Edge Proxy:** Single-file ES module Cloudflare Worker ([`workers/cve-ioc-proxy/worker.js`](workers/cve-ioc-proxy/worker.js)) deployed via Wrangler v4.
- **Automation:** GitHub Actions ([`.github/workflows/hugo.yml`](.github/workflows/hugo.yml)) + Dependabot ([`.github/dependabot.yml`](.github/dependabot.yml)).

---

## Self-Host Your Own Copy for Free ($0/Month & Your Own API Limits)

Spinning up your own copy gives your team **your own dedicated free-tier API quotas**, your own Cloudflare Worker edge cache, and full control to add custom internal KQL templates and guides.

### Option A — Quick Static Site Only (~3 Minutes, $0)
*Includes all KQL templates, local-only SOC tools, hourly threat feeds, KEV/CVSS radar, and public fallback lookups — no Cloudflare account required.*

1. **Fork this repository** on GitHub.
   - *(Tip: If you want the URL `https://<your-username>.github.io/`, name your fork `<your-username>.github.io`. Any other repo name deploys cleanly to `https://<your-username>.github.io/<repo-name>/`.)*
2. **Update `hugo.yaml`** with your URL and repo:
   ```yaml
   baseURL: https://<your-username>.github.io/
   params:
     repoURL: "https://github.com/<your-username>/<your-repo>"
     iocProxyURL: "" # Leave blank for static-only mode, or set your Worker URL in Option B
   ```
3. **Enable GitHub Pages:**
   - Go to your repo's **Settings → Pages**.
   - Under **Build and deployment → Source**, select **GitHub Actions**.
4. **Run the first build:**
   - Go to the **Actions** tab → **Build & Deploy SecNotes** → click **Run workflow**.
   - Your site will be live in ~2 minutes and will auto-refresh feeds every hour!

---

### Option B — Full Live Threat Intel + Your Own Cloudflare Worker (~10 Minutes, $0)
*Unlocks live VirusTotal, AbuseIPDB, IPinfo, OPSWAT MetaDefender, MalwareBazaar, OTX, ThreatFox, URLhaus, URLScan, Shodan, GreyNoise, Any-CVE Deep-Dive, and shared team edge caching — all on free tiers.*

#### Step 1: Claim Your Free Cloudflare Workers Subdomain
1. Create a free account at [dash.cloudflare.com](https://dash.cloudflare.com/).
2. Open **Workers & Pages** in the left sidebar once — Cloudflare will ask you to claim your free `*.workers.dev` subdomain (e.g., `yourname.workers.dev`).
3. Copy your **Account ID** (visible on the right sidebar of the Workers & Pages overview page).
4. Create an API token: go to **My Profile → API Tokens → Create Token → Edit Cloudflare Workers** template → select your account → create and copy the token.

#### Step 2: Update the CORS Allowlist & Fallback URL to Your Domain
Because the Worker enforces a **strict CORS allowlist** for security, update these 3 files in your fork to point to **your** GitHub Pages URL (replacing `adster283.github.io` and `cve-ioc-proxy.cloudflare-perfectly165.workers.dev`):

1. **`workers/cve-ioc-proxy/worker.js`** (near top, `ALLOWED_ORIGINS`):
   ```js
   const ALLOWED_ORIGINS = new Set([
     "https://<your-username>.github.io",
     "http://localhost:1313",
     "http://127.0.0.1:1313"
   ]);
   ```
2. **`hugo.yaml`**:
   ```yaml
   baseURL: https://<your-username>.github.io/
   params:
     repoURL: "https://github.com/<your-username>/<your-repo>"
     iocProxyURL: "https://cve-ioc-proxy.<your-cf-subdomain>.workers.dev"
   ```
3. **`static/_headers`** (if you ever deploy to Cloudflare Pages instead of GitHub Pages): replace the `connect-src` Worker hostname with yours. *(Note: `layouts/_default/baseof.html` automatically injects `site.Params.iocProxyURL` into the page CSP for you!)*

#### Step 3: Grab Free Threat-Intel API Keys (All Optional & Fail-Safe)
You can add **all 6** or just the ones you want — any secret you skip degrades gracefully to backup feeds and 1-click fallback links:

| GitHub Secret Name | Free Signup Link | Free Tier Limit | Powers |
| --- | --- | --- | --- |
| `CLOUDFLARE_API_TOKEN` | [dash.cloudflare.com](https://dash.cloudflare.com/profile/api-tokens) | 100,000 req/day | Auto-deploys your Worker & syncs secrets |
| `CLOUDFLARE_ACCOUNT_ID` | [dash.cloudflare.com](https://dash.cloudflare.com/) | Free | Identifies your Cloudflare account |
| `OTX_API_KEY` | [otx.alienvault.com](https://otx.alienvault.com/) | Generous free tier | CVE IOCs, IP/Domain/File Hash threat pulses |
| `ABUSECH_AUTH_KEY` | [auth.abuse.ch](https://auth.abuse.ch/) | Free community key | **ThreatFox**, **URLhaus** & **MalwareBazaar** (1 key powers all 3!) |
| `VIRUSTOTAL_API_KEY` | [virustotal.com](https://www.virustotal.com/) | 4 req/min · 500/day | Multi-AV detections for IPs, domains, URLs & hashes |
| `ABUSEIPDB_API_KEY` | [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api) | 1,000 checks/day | IP abuse confidence %, reports, ISP, Tor & usage type |
| `IPINFO_TOKEN` | [ipinfo.io/signup](https://ipinfo.io/signup) | Unlimited Lite (Country + ASN) | Geo/ASN enrichment (auto-falls back to free `ipwho.is` if unset) |
| `METADEFENDER_API_KEY` | [metadefender.opswat.com](https://metadefender.opswat.com/) | ~1,000 lookups/day | Independent Tier-2 Multi-AV hash scanner backup |

#### Step 4: Add Secrets to Your GitHub Repository
Either add them in **GitHub Repo → Settings → Secrets and variables → Actions → New repository secret**, or run with the GitHub CLI (`gh`):

```bash
REPO="<your-username>/<your-repo>"

# Required for auto-deploying your Cloudflare Worker
gh secret set CLOUDFLARE_API_TOKEN  -R "$REPO"
gh secret set CLOUDFLARE_ACCOUNT_ID -R "$REPO"

# Optional free threat-intel keys (add whichever you want — all fail-safe)
gh secret set OTX_API_KEY           -R "$REPO"
gh secret set ABUSECH_AUTH_KEY      -R "$REPO"
gh secret set VIRUSTOTAL_API_KEY    -R "$REPO"
gh secret set ABUSEIPDB_API_KEY     -R "$REPO"
gh secret set IPINFO_TOKEN          -R "$REPO"
gh secret set METADEFENDER_API_KEY  -R "$REPO"
```

#### Step 5: Deploy & Verify
1. Push your `hugo.yaml` / `worker.js` changes (or trigger **Actions → Build & Deploy SecNotes → Run workflow**).
2. Open the workflow log for **Deploy Cloudflare IOC Proxy & Resolve URL (fail-safe)** — you'll see confirmation of every synced secret plus your live `/health` check:
   ```json
   {
     "ok": true,
     "service": "cve-ioc-proxy",
     "configured": {
       "otx": true, "threatfox": true, "urlhaus": true, "malwarebazaar": true,
       "virustotal": true, "abuseipdb": true, "ipinfo": true, "metadefender": true
     }
   }
   ```
3. Visit your live site — everything is ready!

---

## Local Development & Customizing Content

Install [Hugo Extended](https://gohugo.io/installation/) (`v0.147+`), then:

```bash
# Optional: refresh KEV, NCSC NZ, Critical CVEs & News locally
./scripts/fetch-feeds.sh data

# Start live local preview at http://localhost:1313
hugo server -D
```

### Repository Layout

```text
├── .github/workflows/hugo.yml      # Hourly feed refresh, Worker deploy & GitHub Pages build
├── .github/dependabot.yml          # Weekly GitHub Actions dependency auditing
├── workers/cve-ioc-proxy/          # Cloudflare Worker (multi-API triage, CVE lookup, edge cache)
├── scripts/
│   ├── deploy-worker.sh            # Fail-safe Wrangler deployer & Worker secret syncer
│   └── fetch-feeds.sh              # Fail-safe CISA KEV, NCSC NZ, NVD, EPSS, IOC & news fetcher
├── content/
│   ├── hunting/                    # Threat hunts + interactive KQL builder
│   │   └── templates/              # 35+ Exposure, Email, Device & User Investigation templates
│   ├── tools/                      # 7 Analyst Tools (4 local-only, 3 live)
│   ├── guides/                     # Multi-chapter technical field guides
│   ├── wiki/                       # Searchable Useful Cybersecurity Resources directory
│   └── docs/                       # In-site Quick-Start Handbook
├── layouts/                        # Zero-dependency Hugo templates & partials
│   └── partials/
│       ├── match-priority-infra.html   # Edit to customize your org's highlighted infra vendors
│       └── extract-cve-product.html    # Vendor & product pill classifier
└── assets/                         # Fingerprinted CSS & vanilla JS (SRI-protected)
```

### Adding Your Own KQL Queries or Guides
```bash
hugo new hunting/templates/my-custom-app-exposure-report.md
hugo new hunting/my-custom-threat-hunt.md
hugo new guides/my-guide/01-intro.md
```

---

## Security & Operational Notes

- **Repository hygiene:** Keep write access restricted to trusted maintainers, keep GitHub Secret Scanning & Push Protection enabled, and review Dependabot PRs.
- **API keys:** Never commit API keys to git or store them in browser `localStorage`. All keys are passed strictly through encrypted GitHub Secrets → Cloudflare Worker Secrets.
- **Local browser state:** Only non-secret UI preferences (theme, hidden CVEs/vendors/products, welcome banner dismissed, recent non-secret lookup cache) are stored in browser `localStorage`. Clearing browser data or switching devices resets local preferences.

---

## License

Open source — feel free to fork, adapt to your SOC's stack, and self-host for your team.
