# adster283.github.io

Personal Security & Cloud Engineering Knowledge Base, Blog, and Project Log built with **Hugo** + **E25DX** (zero `npm` / Node.js dependencies).

## Structure

- **`content/en/kb/`** — Multi-topic Knowledge Base (each topic is a subfolder synced from Obsidian)
- **`content/en/blog/`** — Short stories, phishing teardowns, and homelab write-ups
- **`content/en/projects/`** — Active engineering projects & build logs (e.g., `ctf-platform`)
- **`content/en/about.md`** — Skills, interests, and links

## Syncing Notes from Obsidian

1. Add any public Obsidian folder to `obsidian-sync.json` under `kbTopics`.
2. Run:
   ```powershell
   .\sync-obsidian.ps1 -Push
   ```
3. GitHub Actions builds Hugo and deploys to `https://adster283.github.io/` in ~20 seconds.
