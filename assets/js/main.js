(() => {
  const escapeHtml = (s) =>
    String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // 1. Theme toggle (dark default, persisted in localStorage)
  const root = document.documentElement;
  const toggleBtn = document.getElementById("theme-toggle");
  const updateThemeIcon = (theme) => {
    if (!toggleBtn) return;
    toggleBtn.setAttribute("aria-label", theme === "light" ? "Switch to dark mode" : "Switch to light mode");
    toggleBtn.innerHTML = theme === "light"
      ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>'
      : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>';
  };

  const currentTheme = root.getAttribute("data-theme") || "dark";
  updateThemeIcon(currentTheme);

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const next = (root.getAttribute("data-theme") || "dark") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      localStorage.setItem("secnotes-theme", next);
      updateThemeIcon(next);
      window.dispatchEvent(new CustomEvent("secnotes:themechange", { detail: { theme: next } }));
    });
  }

  // 1b. Mobile Navigation Drawer & Smart Collapsible Sidebars
  const navToggle = document.getElementById("nav-toggle");
  const mobileNav = document.getElementById("mobile-nav");
  if (navToggle && mobileNav) {
    const closeMobileNav = () => {
      mobileNav.classList.remove("open");
      navToggle.setAttribute("aria-expanded", "false");
    };
    navToggle.addEventListener("click", (e) => {
      e.stopPropagation();
      const open = mobileNav.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(open));
    });
    document.addEventListener("click", (e) => {
      if (mobileNav.classList.contains("open") && !mobileNav.contains(e.target) && e.target !== navToggle) {
        closeMobileNav();
      }
    });
    window.addEventListener("resize", () => {
      if (window.innerWidth > 760) closeMobileNav();
    });
  }

  // Collapse guide/wiki sidebars by default on phones; keep open on desktop
  const syncDrawers = () => {
    const isMobile = window.innerWidth <= 820;
    document.querySelectorAll("details.mobile-drawer").forEach((el) => {
      if (isMobile) {
        if (!el.dataset.userToggled) el.removeAttribute("open");
      } else {
        el.setAttribute("open", "");
      }
    });
  };
  document.querySelectorAll("details.mobile-drawer").forEach((el) => {
    el.addEventListener("toggle", () => {
      if (window.innerWidth <= 820) el.dataset.userToggled = "true";
    });
  });
  syncDrawers();
  window.addEventListener("resize", syncDrawers);

  // 2. Guide Focus / Wide Reading Mode toggle
  const wideBtn = document.getElementById("wide-mode-toggle");
  if (wideBtn) {
    const applyWide = (enabled) => {
      document.body.classList.toggle("wide-reading", enabled);
      wideBtn.classList.toggle("active", enabled);
      wideBtn.textContent = enabled ? "⇥ Show Sidebars" : "⇔ Focus Mode";
    };
    const savedWide = localStorage.getItem("secnotes-wide") === "true";
    applyWide(savedWide);
    wideBtn.addEventListener("click", () => {
      const next = !document.body.classList.contains("wide-reading");
      localStorage.setItem("secnotes-wide", String(next));
      applyWide(next);
    });
  }

  // 3. Copy buttons on code blocks + Top-of-page Quick Copy KQL button
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const wrap = btn.closest(".code-block-wrap");
      const codeEl = wrap && wrap.querySelector("pre code, pre");
      if (!codeEl) return;
      try {
        await navigator.clipboard.writeText(codeEl.innerText);
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = orig;
          btn.classList.remove("copied");
        }, 1600);
      } catch (_) {
        btn.textContent = "Failed";
      }
    });
  });

  const quickCopyBtn = document.getElementById("quick-copy-kql");
  if (quickCopyBtn) {
    quickCopyBtn.addEventListener("click", async () => {
      const firstCode = document.querySelector(".code-block-wrap pre code, .code-block-wrap pre");
      if (!firstCode) return;
      try {
        await navigator.clipboard.writeText(firstCode.innerText);
        const orig = quickCopyBtn.textContent;
        quickCopyBtn.textContent = "✓ KQL Copied!";
        setTimeout(() => { quickCopyBtn.textContent = orig; }, 1800);
      } catch (_) {
        quickCopyBtn.textContent = "Copy Failed";
      }
    });
  }

  // 3b. Home Flash Alert Notification Banner (cycles non-browser KEV / CVSS 9.5+ from last 8h, with graceful fallback)
  const BROWSER_SILENCE_RE = /(google chrome|chromium|microsoft edge|mozilla firefox|apple safari|opera browser|brave browser|vivaldi|webkit|blink in google|v8 in google|dawn in google)/i;
  const epssRegistry = {};
  const formatEpssClass = (val) => {
    if (val === null || val === undefined || Number.isNaN(val)) return "epss-na";
    if (val >= 0.5) return "epss-crit";
    if (val >= 0.1) return "epss-high";
    if (val >= 0.01) return "epss-med";
    return "epss-low";
  };
  const formatEpssPct = (val) => {
    if (val === null || val === undefined || Number.isNaN(val)) return "—";
    const pct = val * 100;
    return pct >= 10 ? `${pct.toFixed(1)}%` : `${pct.toFixed(2)}%`;
  };

  let refreshFlashBadges = null;
  const flashBanner = document.getElementById("flash-banner");
  if (flashBanner) {
    try {
      const rawItems = JSON.parse(flashBanner.dataset.items || "[]")
        .filter((it) => it && !BROWSER_SILENCE_RE.test(it.summary || ""));
      // Deduplicate by CVE ID (keeping entry with CVSS score / KEV status merged)
      const byCve = new Map();
      rawItems.forEach((item) => {
        if (!item || !item.cveID) return;
        const prev = byCve.get(item.cveID);
        if (!prev) {
          byCve.set(item.cveID, { ...item });
        } else {
          byCve.set(item.cveID, {
            ...prev,
            inKev: prev.inKev || item.inKev,
            isNcscNz: prev.isNcscNz || item.isNcscNz,
            score: prev.score || item.score,
            epss: prev.epss !== "" && prev.epss != null ? prev.epss : item.epss,
            epssPct: prev.epssPct || item.epssPct,
            kind: (prev.inKev || item.inKev) && (prev.score || item.score) ? "KEV + CVSS" : (prev.inKev || item.inKev ? "KEV" : prev.kind),
            publishedAt: (new Date(item.publishedAt) > new Date(prev.publishedAt)) ? item.publishedAt : prev.publishedAt
          });
        }
      });

      const nowMs = Date.now();
      const allDeduped = Array.from(byCve.values())
        .map((it) => ({ ...it, ts: Date.parse(it.publishedAt || "") || 0 }))
        .sort((a, b) => b.ts - a.ts);

      const H8 = 8 * 3600 * 1000;
      const H24 = 24 * 3600 * 1000;
      const H48 = 48 * 3600 * 1000;

      let activeItems = allDeduped.filter((it) => it.ts > 0 && (nowMs - it.ts) <= H8);
      let windowLabel = "FLASH · 8H";
      if (activeItems.length === 0) {
        activeItems = allDeduped.filter((it) => it.ts > 0 && (nowMs - it.ts) <= H24);
        windowLabel = "FLASH · 24H";
      }
      if (activeItems.length === 0) {
        activeItems = allDeduped.filter((it) => it.ts > 0 && (nowMs - it.ts) <= H48).slice(0, 10);
        windowLabel = "FLASH · 48H";
      }
      if (activeItems.length === 0) {
        activeItems = allDeduped.slice(0, 8);
        windowLabel = "TOP ALERTS";
      }

      const formatAge = (ts) => {
        if (!ts) return "";
        const diffMin = Math.max(1, Math.floor((Date.now() - ts) / 60000));
        if (diffMin < 60) return `${diffMin}m ago`;
        const diffHr = Math.floor(diffMin / 60);
        if (diffHr < 48) return `${diffHr}h ago`;
        return `${Math.floor(diffHr / 24)}d ago`;
      };

      const labelEl = document.getElementById("flash-window-label");
      const linkEl = document.getElementById("flash-link");
      const badgesEl = document.getElementById("flash-badges");
      const cveEl = document.getElementById("flash-cve");
      const textEl = document.getElementById("flash-text");
      const ageEl = document.getElementById("flash-age");
      const counterEl = document.getElementById("flash-counter");
      const progressBar = document.getElementById("flash-progress-bar");
      const prevBtn = document.getElementById("flash-prev");
      const nextBtn = document.getElementById("flash-next");
      const pauseBtn = document.getElementById("flash-pause");
      const closeBtn = document.getElementById("flash-close");

      if (activeItems.length === 0) {
        flashBanner.classList.add("is-hidden");
      } else {
        if (labelEl) labelEl.textContent = windowLabel;
        let idx = 0;
        let paused = false;
        let hovered = false;
        const INTERVAL_MS = 5500;
        let elapsed = 0;
        let lastTick = performance.now();

        const buildFlashBadges = (it) => {
          const parts = [];
          if (it.isNcscNz) {
            parts.push('<span class="badge badge-cyan">✦ NCSC NZ</span>');
          }
          if (it.score) {
            const cls = parseFloat(it.score) >= 9.8 ? "cvss-pill cvss-max" : "cvss-pill cvss-high";
            parts.push(`<span class="${cls}">${escapeHtml(it.score)}</span>`);
          }
          if (it.inKev) {
            parts.push('<span class="badge badge-danger">CISA KEV</span>');
          }
          const live = epssRegistry[it.cveID];
          const epssVal = live ? live.epss : (it.epss !== "" && it.epss != null ? parseFloat(it.epss) : null);
          if (epssVal !== null && !Number.isNaN(epssVal)) {
            parts.push(`<span class="epss-pill ${formatEpssClass(epssVal)}">EPSS ${escapeHtml(formatEpssPct(epssVal))}</span>`);
          }
          return parts.join("");
        };

        const renderSlide = (newIdx, animate = true) => {
          idx = (newIdx + activeItems.length) % activeItems.length;
          const it = activeItems[idx];
          const apply = () => {
            if (linkEl) linkEl.href = it.url || "#";
            if (badgesEl) badgesEl.innerHTML = buildFlashBadges(it);
            if (cveEl) cveEl.textContent = it.cveID;
            if (textEl) textEl.textContent = it.summary;
            if (ageEl) ageEl.textContent = formatAge(it.ts);
            if (counterEl) counterEl.textContent = `${idx + 1} / ${activeItems.length}`;
            elapsed = 0;
            if (progressBar) progressBar.style.width = "0%";
          };

          if (animate && linkEl) {
            linkEl.classList.add("is-fading");
            setTimeout(() => {
              apply();
              linkEl.classList.remove("is-fading");
            }, 160);
          } else {
            apply();
          }
        };

        refreshFlashBadges = () => {
          if (badgesEl && activeItems[idx]) {
            badgesEl.innerHTML = buildFlashBadges(activeItems[idx]);
          }
        };

        renderSlide(0, false);

        const step = (now) => {
          const dt = now - lastTick;
          lastTick = now;
          if (!paused && !hovered && activeItems.length > 1 && !flashBanner.classList.contains("is-hidden")) {
            elapsed += dt;
            if (progressBar) {
              progressBar.style.width = `${Math.min(100, (elapsed / INTERVAL_MS) * 100)}%`;
            }
            if (elapsed >= INTERVAL_MS) {
              renderSlide(idx + 1, true);
            }
          }
          requestAnimationFrame(step);
        };
        requestAnimationFrame(step);

        flashBanner.addEventListener("mouseenter", () => { hovered = true; });
        flashBanner.addEventListener("mouseleave", () => { hovered = false; });

        if (prevBtn) prevBtn.addEventListener("click", () => renderSlide(idx - 1, true));
        if (nextBtn) nextBtn.addEventListener("click", () => renderSlide(idx + 1, true));
        if (pauseBtn) {
          pauseBtn.addEventListener("click", () => {
            paused = !paused;
            pauseBtn.textContent = paused ? "▶" : "⏸";
            pauseBtn.setAttribute("aria-label", paused ? "Resume cycling" : "Pause cycling");
          });
        }
        if (closeBtn) {
          closeBtn.addEventListener("click", () => {
            flashBanner.classList.add("is-hidden");
          });
        }
      }
    } catch (_) {
      flashBanner.classList.add("is-hidden");
    }
  }

  // 3c. Live FIRST.org EPSS Score Hydration (batches all CVEs on page into 1 CORS request, cached 15 min)
  const hydrateEpssScores = async () => {
    const pills = Array.from(document.querySelectorAll("[data-epss-cve]"));
    if (pills.length === 0) return;

    const cves = Array.from(new Set(
      pills.map((el) => el.dataset.epssCve).filter((id) => id && /^CVE-\d{4}-\d+$/i.test(id))
    ));
    if (cves.length === 0) return;

    const CACHE_KEY = "secnotes-epss-cache-v1";
    const CACHE_TTL = 15 * 60 * 1000;
    let cache = {};
    try {
      const parsed = JSON.parse(sessionStorage.getItem(CACHE_KEY) || "{}");
      if (parsed && parsed.ts && (Date.now() - parsed.ts) < CACHE_TTL && parsed.map) {
        cache = parsed.map;
      }
    } catch (_) {}

    const applyMap = (map) => {
      Object.assign(epssRegistry, map);
      pills.forEach((el) => {
        const id = el.dataset.epssCve;
        const entry = map[id];
        const compact = el.closest("td") !== null; // KEV table has its own EPSS column header
        el.classList.remove("epss-crit", "epss-high", "epss-med", "epss-low", "epss-na");
        if (entry && entry.epss !== null && !Number.isNaN(entry.epss)) {
          const cls = formatEpssClass(entry.epss);
          const pctStr = formatEpssPct(entry.epss);
          el.classList.add(cls);
          el.textContent = compact ? pctStr : `EPSS ${pctStr}`;
          const pctl = entry.percentile != null ? `${(entry.percentile * 100).toFixed(1)}th percentile` : "";
          el.title = `FIRST EPSS: ${pctStr} probability of exploitation in next 30 days${pctl ? ` (${pctl})` : ""}${entry.date ? ` · Updated ${entry.date}` : ""}`;
          const row = el.closest(".kev-row");
          if (row) row.dataset.epss = String(entry.epss);
        } else if (el.textContent.includes("…")) {
          el.classList.add("epss-na");
          el.textContent = compact ? "—" : "EPSS —";
          el.title = "Not yet scored by FIRST EPSS (brand-new CVE)";
        }
      });
      if (typeof refreshFlashBadges === "function") refreshFlashBadges();
    };

    const missing = cves.filter((id) => !(id in cache));
    if (Object.keys(cache).length > 0) applyMap(cache);
    if (missing.length === 0) return;

    // Fetch missing CVEs in chunks of 80 (FIRST API limit is 100 per call)
    const freshMap = { ...cache };
    for (let i = 0; i < missing.length; i += 80) {
      const chunk = missing.slice(i, i + 80);
      try {
        const res = await fetch(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(chunk.join(","))}`);
        if (!res.ok) continue;
        const json = await res.json();
        const foundSet = new Set();
        if (json && Array.isArray(json.data)) {
          json.data.forEach((d) => {
            if (!d.cve) return;
            foundSet.add(d.cve);
            freshMap[d.cve] = {
              epss: parseFloat(d.epss),
              percentile: d.percentile != null ? parseFloat(d.percentile) : null,
              date: d.date || ""
            };
          });
        }
        chunk.forEach((id) => {
          if (!foundSet.has(id)) freshMap[id] = { epss: null, percentile: null, date: "" };
        });
      } catch (_) {}
    }

    try {
      sessionStorage.setItem(CACHE_KEY, JSON.stringify({ ts: Date.now(), map: freshMap }));
    } catch (_) {}
    applyMap(freshMap);
  };
  hydrateEpssScores();

  // 4. Home: Fresh CISA KEV 48h vs Latest 20 toggle
  const kevModeBtns = document.querySelectorAll("[data-kev-mode]");
  const kevHomeItems = Array.from(document.querySelectorAll(".kev-home-item"));
  if (kevModeBtns.length > 0 && kevHomeItems.length > 0) {
    kevModeBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        kevModeBtns.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        const mode = btn.dataset.kevMode;
        kevHomeItems.forEach((item) => {
          const isFresh = item.dataset.fresh === "true";
          const isNcsc = item.dataset.ncsc === "true";
          const hide =
            (mode === "fresh" && !isFresh) ||
            (mode === "ncsc" && !isNcsc);
          item.classList.toggle("is-hidden", hide);
        });
      });
    });
  }

  // 5. Home: Critical CVEs (CVSS 9.5+) filter pills + No Browsers toggle
  const cvssFilterBtns = document.querySelectorAll("[data-cvss-filter]");
  const cvssNoBrowsersBtn = document.querySelector("[data-cvss-nobrowsers]");
  const cvssHomeItems = Array.from(document.querySelectorAll(".cvss-home-item"));
  if (cvssFilterBtns.length > 0 && cvssHomeItems.length > 0) {
    let activeCvssMode = "all";
    let hideBrowsers = false;

    const applyCvssFilters = () => {
      let visible = 0;
      cvssHomeItems.forEach((item) => {
        const score = parseFloat(item.dataset.score || "0");
        const inKev = item.dataset.inkev === "true";
        const isBrowser = item.dataset.browser === "true";
        const matchMode =
          activeCvssMode === "all" ||
          (activeCvssMode === "9.8" && score >= 9.8) ||
          (activeCvssMode === "kev" && inKev);
        const matchBrowser = !hideBrowsers || !isBrowser;
        const show = matchMode && matchBrowser;
        item.classList.toggle("is-hidden", !show);
        if (show) visible++;
      });
      const emptyEl = document.getElementById("cvss-empty");
      if (emptyEl) emptyEl.style.display = visible === 0 ? "block" : "none";
    };

    cvssFilterBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        cvssFilterBtns.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeCvssMode = btn.dataset.cvssFilter || "all";
        applyCvssFilters();
      });
    });

    if (cvssNoBrowsersBtn) {
      cvssNoBrowsersBtn.addEventListener("click", () => {
        hideBrowsers = !hideBrowsers;
        cvssNoBrowsersBtn.classList.toggle("active", hideBrowsers);
        applyCvssFilters();
      });
    }
  }

  // 6. Home: Breaches tab switcher (Breach News vs Ransomware Leaks)
  const breachTabBtns = document.querySelectorAll("[data-breach-tab]");
  const storiesList = document.getElementById("breaches-stories-list");
  const victimsList = document.getElementById("breaches-victims-list");
  if (breachTabBtns.length > 0 && storiesList && victimsList) {
    breachTabBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        breachTabBtns.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        const tab = btn.dataset.breachTab;
        storiesList.classList.toggle("is-hidden", tab !== "stories");
        victimsList.classList.toggle("is-hidden", tab !== "victims");
      });
    });
  }

  // 7. Home: Security News source filter
  let activeNewsSource = "all";
  const applyNewsSourceFilter = () => {
    const newsList = document.getElementById("secnews-list");
    if (!newsList) return;
    newsList.querySelectorAll(".news-item").forEach((item) => {
      const src = (item.dataset.source || "").toLowerCase();
      const show = activeNewsSource === "all" || src === activeNewsSource.toLowerCase();
      item.classList.toggle("is-hidden", !show);
    });
  };
  document.querySelectorAll("[data-news-source]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-news-source]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeNewsSource = btn.dataset.newsSource || "all";
      applyNewsSourceFilter();
    });
  });

  // 8. Browser Live Feed Hydration (auto-runs when static JSON is empty, or on clicking "↻ Live")
  const BREACH_RE = /(breach|hacked|hackers|ransomware|extortion|cyberattack|cyber attack|compromis|data leak|stolen data|leaks data|intrusion|zero-day|0-day|actively exploited|backdoor|supply chain)/i;
  const RSS_SOURCES = [
    { name: "The Hacker News", url: "https://feeds.feedburner.com/TheHackersNews", defaultCat: "news" },
    { name: "BleepingComputer", url: "https://www.bleepingcomputer.com/feed/", defaultCat: "news" },
    { name: "DataBreaches.net", url: "https://databreaches.net/feed/", defaultCat: "breach" },
    { name: "The Record", url: "https://therecord.media/feed", defaultCat: "news" },
    { name: "CISA", url: "https://www.cisa.gov/cybersecurity-advisories/all.xml", defaultCat: "advisory" }
  ];

  const fetchRssViaBridge = async (src) => {
    const endpoint = `https://api.rss2json.com/v1/api.json?rss_url=${encodeURIComponent(src.url)}`;
    const res = await fetch(endpoint);
    if (!res.ok) return [];
    const data = await res.json();
    if (!data || !Array.isArray(data.items)) return [];
    return data.items.slice(0, 8).map((it) => {
      const title = (it.title || "").trim();
      const pubDate = (it.pubDate || "").replace(" ", "T");
      const date = pubDate ? pubDate.slice(0, 10) : "";
      const category = src.defaultCat === "news" && BREACH_RE.test(title) ? "breach" : src.defaultCat;
      return {
        source: src.name,
        title,
        link: it.link || "#",
        isoDate: pubDate,
        date,
        category
      };
    });
  };

  const fetchRansomwareVictims = async () => {
    const res = await fetch("https://api.ransomware.live/v2/recentvictims");
    if (!res.ok) return [];
    const data = await res.json();
    const arr = Array.isArray(data) ? data : (data.victims || []);
    return arr.slice(0, 15).map((v) => ({
      victim: v.victim || v.post_title || "Unknown",
      group: v.group || v.group_name || "unknown",
      country: v.country || "",
      sector: v.activity || v.sector || "",
      discovered: String(v.discovered || v.published || "").slice(0, 10),
      url: v.permalink || v.claim_url || "https://www.ransomware.live/"
    }));
  };

  const renderNewsItems = (el, items) => {
    if (!el || items.length === 0) return;
    el.innerHTML = items.slice(0, 14).map((it) => {
      const tag = it.category === "breach"
        ? '<span class="badge badge-danger">HACK</span>'
        : it.category === "advisory"
          ? '<span class="badge badge-warn">ADVISORY</span>'
          : "";
      return `<a class="news-item" href="${escapeHtml(it.link)}" target="_blank" rel="noopener" data-source="${escapeHtml(it.source)}">
        <div class="news-item-top">
          <div class="radar-item-ids">
            <span class="news-source">${escapeHtml(it.source)}</span>
            ${tag}
          </div>
          <span>${escapeHtml(it.date)}</span>
        </div>
        <div class="news-title">${escapeHtml(it.title)}</div>
      </a>`;
    }).join("");
    el.dataset.hydrated = "live";
    applyNewsSourceFilter();
  };

  const renderBreachStories = (el, items) => {
    if (!el || items.length === 0) return;
    el.innerHTML = items.slice(0, 12).map((it) => `
      <a class="news-item" href="${escapeHtml(it.link)}" target="_blank" rel="noopener">
        <div class="news-item-top">
          <div class="radar-item-ids">
            <span class="badge badge-danger">BREACH</span>
            <span class="news-source">${escapeHtml(it.source)}</span>
          </div>
          <span>${escapeHtml(it.date)}</span>
        </div>
        <div class="news-title">${escapeHtml(it.title)}</div>
      </a>`).join("");
    el.dataset.hydrated = "live";
  };

  const renderVictims = (el, victims) => {
    if (!el || victims.length === 0) return;
    el.innerHTML = victims.slice(0, 14).map((v) => `
      <a class="news-item" href="${escapeHtml(v.url)}" target="_blank" rel="noopener">
        <div class="news-item-top">
          <div class="radar-item-ids">
            <span class="badge badge-danger">${escapeHtml(String(v.group).toUpperCase())}</span>
            ${v.country ? `<span class="badge badge-muted">${escapeHtml(v.country)}</span>` : ""}
            ${v.sector ? `<span class="metric-dim">${escapeHtml(v.sector)}</span>` : ""}
          </div>
          <span>${escapeHtml(v.discovered)}</span>
        </div>
        <div class="news-title">${escapeHtml(v.victim)}</div>
      </a>`).join("");
    el.dataset.hydrated = "live";
  };

  const hydrateLiveFeeds = async (force = false) => {
    const newsEl = document.getElementById("secnews-list");
    const storiesEl = document.getElementById("breaches-stories-list");
    const victimsEl = document.getElementById("breaches-victims-list");
    const refreshBtn = document.getElementById("refresh-feeds-btn");
    const statusBadge = document.getElementById("news-status-badge");
    if (!newsEl && !storiesEl && !victimsEl) return;

    const needsNews = force || (newsEl && newsEl.dataset.hydrated === "empty") || (storiesEl && storiesEl.dataset.hydrated === "empty");
    const needsVictims = force || (victimsEl && victimsEl.dataset.hydrated === "empty");
    if (!needsNews && !needsVictims) return;

    if (refreshBtn) refreshBtn.textContent = "↻ Syncing...";

    try {
      const [rssResults, victimsResult] = await Promise.all([
        needsNews ? Promise.allSettled(RSS_SOURCES.map(fetchRssViaBridge)) : Promise.resolve([]),
        needsVictims ? fetchRansomwareVictims().catch(() => []) : Promise.resolve([])
      ]);

      if (needsNews) {
        const merged = rssResults
          .filter((r) => r.status === "fulfilled")
          .flatMap((r) => r.value)
          .filter((it) => it.title && it.link);
        const deduped = Array.from(new Map(merged.map((it) => [it.link, it])).values())
          .sort((a, b) => String(b.isoDate).localeCompare(String(a.isoDate)));

        if (deduped.length > 0) {
          renderNewsItems(newsEl, deduped);
          const breachItems = deduped.filter((it) => it.category === "breach");
          renderBreachStories(storiesEl, breachItems.length > 0 ? breachItems : deduped);
          if (statusBadge) statusBadge.textContent = "LIVE SYNC";
        } else {
          if (newsEl && newsEl.dataset.hydrated === "empty") {
            newsEl.innerHTML = '<div class="empty-terminal" style="border:none;"><div class="cmd">$ ./scripts/fetch-feeds.sh data</div><div>Run the feed script locally or deploy via GitHub Actions to populate RSS headlines offline.</div></div>';
          }
          if (storiesEl && storiesEl.dataset.hydrated === "empty") {
            storiesEl.innerHTML = '<div class="empty-terminal" style="border:none;"><div class="cmd">$ ./scripts/fetch-feeds.sh data</div><div>Breach headlines auto-populate via GitHub Actions (DataBreaches.net, BleepingComputer, The Hacker News).</div></div>';
          }
        }
      }

      if (needsVictims) {
        if (victimsResult.length > 0) {
          renderVictims(victimsEl, victimsResult);
        } else if (victimsEl && victimsEl.dataset.hydrated === "empty") {
          victimsEl.innerHTML = '<div class="empty-terminal" style="border:none;"><div class="cmd">$ curl api.ransomware.live/v2/recentvictims</div><div>Ransomware.live leak tracker auto-populates on GitHub Actions deploy or live browser sync.</div></div>';
        }
      }
    } finally {
      if (refreshBtn) refreshBtn.textContent = "↻ Live";
    }
  };

  const refreshBtn = document.getElementById("refresh-feeds-btn");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => hydrateLiveFeeds(true));
  }
  hydrateLiveFeeds(false);

  // 9. Hunting page live filter (category, kind, platform, severity, text/CVE/table)
  const huntSearch = document.getElementById("hunt-search");
  const huntCards = Array.from(document.querySelectorAll(".hunt-card"));
  if (huntCards.length > 0) {
    let activeKind = "all";
    let activeCat = "all";
    let activePlatform = "all";
    let activeSeverity = "all";

    const applyHuntFilters = () => {
      const q = (huntSearch ? huntSearch.value : "").trim().toLowerCase();
      let visible = 0;
      huntCards.forEach((card) => {
        const kind = (card.dataset.kind || "hunt").toLowerCase();
        const cat = (card.dataset.cat || "").toLowerCase();
        const platforms = (card.dataset.platforms || "").toLowerCase();
        const severity = (card.dataset.severity || "").toLowerCase();
        const haystack = (card.dataset.search || "").toLowerCase();
        const matchKind = activeKind === "all" || kind === activeKind;
        const matchCat = activeCat === "all" || cat === activeCat;
        const matchPlatform = activePlatform === "all" || platforms.includes(activePlatform);
        const matchSeverity = activeSeverity === "all" || severity === activeSeverity;
        const matchQuery = !q || haystack.includes(q);
        const show = matchKind && matchCat && matchPlatform && matchSeverity && matchQuery;
        card.style.display = show ? "" : "none";
        if (show) visible++;
      });

      document.querySelectorAll(".hunt-section-group").forEach((group) => {
        const anyVisible = Array.from(group.querySelectorAll(".hunt-card")).some((c) => c.style.display !== "none");
        group.style.display = anyVisible ? "" : "none";
      });

      const emptyEl = document.getElementById("hunt-empty");
      if (emptyEl) emptyEl.style.display = visible === 0 ? "block" : "none";
    };

    if (huntSearch) huntSearch.addEventListener("input", applyHuntFilters);

    document.querySelectorAll("[data-filter-cat]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-cat]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeCat = (btn.dataset.filterCat || "all").toLowerCase();
        applyHuntFilters();
      });
    });

    document.querySelectorAll("[data-filter-kind]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-kind]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeKind = (btn.dataset.filterKind || "all").toLowerCase();
        applyHuntFilters();
      });
    });

    document.querySelectorAll("[data-filter-platform]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-platform]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activePlatform = btn.dataset.filterPlatform.toLowerCase();
        applyHuntFilters();
      });
    });

    document.querySelectorAll("[data-filter-severity]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-severity]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeSeverity = btn.dataset.filterSeverity.toLowerCase();
        applyHuntFilters();
      });
    });
  }

  // 10. KEV page live filter (search + 48h fresh + ransomware)
  const kevSearch = document.getElementById("kev-search");
  const kevRows = Array.from(document.querySelectorAll(".kev-row"));
  if (kevRows.length > 0) {
    let activeKevFilter = "all";
    const applyKevFilters = () => {
      const q = (kevSearch ? kevSearch.value : "").trim().toLowerCase();
      kevRows.forEach((row) => {
        const matchText = !q || (row.dataset.search || "").toLowerCase().includes(q);
        const matchPill =
          activeKevFilter === "all" ||
          (activeKevFilter === "fresh" && row.dataset.fresh === "true") ||
          (activeKevFilter === "ncsc" && row.dataset.ncsc === "true") ||
          (activeKevFilter === "highepss" && parseFloat(row.dataset.epss || "0") >= 0.1) ||
          (activeKevFilter === "ransomware" && row.dataset.ransomware === "true");
        row.style.display = matchText && matchPill ? "" : "none";
      });
    };
    if (kevSearch) kevSearch.addEventListener("input", applyKevFilters);
    document.querySelectorAll("[data-kev-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-kev-filter]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeKevFilter = btn.dataset.kevFilter || "all";
        applyKevFilters();
      });
    });
  }

  // 10b. FMHY-Style Wiki Live Search, Star Filter & Tag Filter
  const wikiSearch = document.getElementById("wiki-search");
  const wikiItems = Array.from(document.querySelectorAll(".wiki-item"));
  if (wikiItems.length > 0) {
    let onlyStarred = false;
    let activeWikiTag = "all";
    const starBtn = document.getElementById("wiki-star-toggle");
    const catCards = document.getElementById("wiki-category-cards");

    const applyWikiFilters = () => {
      const q = (wikiSearch ? wikiSearch.value : "").trim().toLowerCase();
      let visible = 0;

      wikiItems.forEach((item) => {
        const isStarred = item.dataset.starred === "true";
        const tags = (item.dataset.tags || "").toLowerCase();
        const haystack = (item.dataset.search || "").toLowerCase();
        const matchStar = !onlyStarred || isStarred;
        const matchTag = activeWikiTag === "all" || tags.split(/\s+/).includes(activeWikiTag);
        const matchQuery = !q || haystack.includes(q);
        const show = matchStar && matchTag && matchQuery;
        item.style.display = show ? "" : "none";
        if (show) visible++;
      });

      document.querySelectorAll(".wiki-group").forEach((group) => {
        const any = Array.from(group.querySelectorAll(".wiki-item")).some((i) => i.style.display !== "none");
        group.style.display = any ? "" : "none";
      });

      document.querySelectorAll(".wiki-category-block").forEach((block) => {
        const any = Array.from(block.querySelectorAll(".wiki-item")).some((i) => i.style.display !== "none");
        block.style.display = any ? "" : "none";
      });

      if (catCards) {
        const filtering = Boolean(q) || onlyStarred || activeWikiTag !== "all";
        catCards.style.display = filtering ? "none" : "";
      }

      const emptyEl = document.getElementById("wiki-empty");
      if (emptyEl) emptyEl.style.display = visible === 0 ? "block" : "none";
    };

    if (wikiSearch) wikiSearch.addEventListener("input", applyWikiFilters);

    if (starBtn) {
      starBtn.addEventListener("click", () => {
        onlyStarred = !onlyStarred;
        starBtn.classList.toggle("active", onlyStarred);
        starBtn.dataset.wikiStar = String(onlyStarred);
        applyWikiFilters();
      });
    }

    document.querySelectorAll("[data-wiki-tag]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-wiki-tag]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeWikiTag = (btn.dataset.wikiTag || "all").toLowerCase();
        applyWikiFilters();
      });
    });
  }

  // 11. Command Palette Search Modal (/ or Ctrl+K)
  const modal = document.getElementById("search-modal");
  const modalInput = document.getElementById("search-modal-input");
  const modalResults = document.getElementById("search-modal-results");
  const openBtn = document.getElementById("search-open");
  let indexData = null;

  const loadIndex = async () => {
    if (indexData) return indexData;
    try {
      const res = await fetch("/index.json");
      indexData = await res.json();
    } catch (_) {
      indexData = [];
    }
    return indexData;
  };

  const renderResults = (query) => {
    if (!modalResults || !indexData) return;
    const q = query.trim().toLowerCase();
    const matches = q
      ? indexData.filter((item) => item.searchText.includes(q)).slice(0, 14)
      : indexData.slice(0, 8);

    if (matches.length === 0) {
      modalResults.innerHTML = `<div class="search-empty">No matches for "${escapeHtml(query)}"</div>`;
      return;
    }

    modalResults.innerHTML = matches.map((item) => {
      const ext = item.external ? ' target="_blank" rel="noopener"' : "";
      const badgeClass =
        item.type === "KEV" ? "badge-danger" :
        String(item.type).startsWith("CVSS") || item.type === "WIKI" ? "badge-warn" :
        item.type === "KQL" ? "badge-cyan" : "badge-accent";
      return `<a class="search-result-item" href="${escapeHtml(item.url)}"${ext}>
        <div class="search-result-top">
          <span class="badge ${badgeClass}">${escapeHtml(item.type)}</span>
          <span class="search-result-title">${escapeHtml(item.title)}</span>
        </div>
        <div class="search-result-summary">${escapeHtml(item.summary)}</div>
      </a>`;
    }).join("");
  };

  const openSearch = async () => {
    if (!modal) return;
    modal.classList.add("open");
    await loadIndex();
    renderResults(modalInput ? modalInput.value : "");
    if (modalInput) modalInput.focus();
  };

  const closeSearch = () => {
    if (!modal) return;
    modal.classList.remove("open");
  };

  if (openBtn) openBtn.addEventListener("click", openSearch);
  if (modal) {
    modal.addEventListener("click", (e) => {
      if (e.target === modal) closeSearch();
    });
  }
  if (modalInput) {
    modalInput.addEventListener("input", () => renderResults(modalInput.value));
  }

  document.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName) || "";
    const inInput = tag === "INPUT" || tag === "TEXTAREA" || e.target.isContentEditable;
    if ((e.key === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !inInput)) {
      e.preventDefault();
      openSearch();
    } else if (e.key === "Escape" && modal && modal.classList.contains("open")) {
      closeSearch();
    }
  });
})();
