# secnotes (`adster283.github.io`)

Static security knowledge base, Defender/Sentinel KQL hunting library, homelab project logs, and automated CISA KEV + security news feed.

Built with **Hugo** (custom zero-dependency theme, no npm/Node.js, no runtime backend) and deployed to GitHub Pages via GitHub Actions.

## Structure

- **`content/guides/`** — Multi-chapter technical guides (`everything-email/`, `malware-analysis/`). Add any new folder with an `_index.md` to create a new guide series.
- **`content/hunting/`** — Microsoft Defender XDR & Sentinel KQL hunting queries with CVE, platform, severity, and KQL table filtering + one-click **Copy KQL**.
- **`content/projects/`** — Homelab builds and setup guides.
- **`content/kev/`** — Full CISA KEV tracker view (powered by `data/kev.json`).
- **`scripts/fetch-feeds.sh`** — Fetches the latest CISA KEV catalog and security news RSS feeds (BleepingComputer, The Hacker News, CISA, MSRC) at build time. Runs automatically on push and every 6 hours via `.github/workflows/hugo.yml`.

## Adding Content

All content lives directly in this repo (edit in VS Code or via CLI):

```bash
# New KQL hunting query (uses archetypes/hunting.md)
hugo new hunting/cve-2026-xxxxx-hunt.md

# New project or setup guide (uses archetypes/projects.md)
hugo new projects/my-homelab-setup.md

# New guide chapter (uses archetypes/guides.md)
hugo new guides/my-topic/01-intro.md
```

## Local Preview

```bash
# Optional: refresh KEV & security news feeds locally
./scripts/fetch-feeds.sh data

# Run Hugo dev server
hugo server -D
```
