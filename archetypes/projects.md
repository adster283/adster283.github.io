---
title: "{{ replace .File.ContentBaseName "-" " " | title }}"
date: {{ .Date | time.Format "2006-01-02" }}
summary: "Short summary of the project or setup guide."
status: "active" # active | completed | wip
stack: []        # e.g. ["Docker", "Linux", "Cloudflare"]
repo: ""         # Optional GitHub repo URL
tags: ["project", "homelab"]
---
