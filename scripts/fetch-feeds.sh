#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${1:-data}"
mkdir -p "$DATA_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

NOW_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
CUTOFF_48H="$(date -u -d '2 days ago' +"%Y-%m-%d" 2>/dev/null || date -u -v-2d +"%Y-%m-%d")"
NVD_START="$(date -u -d '14 days ago' +"%Y-%m-%dT00:00:00.000" 2>/dev/null || date -u -v-14d +"%Y-%m-%dT00:00:00.000")"
NVD_END="$(date -u +"%Y-%m-%dT%H:%M:%S.000")"

# ============================================================================
# 1. CISA KEV Catalog (with 48-hour freshness tagging)
# ============================================================================
echo "[*] Fetching CISA KEV catalog (48h cutoff: $CUTOFF_48H)..."
KEV_FETCHED=false
for kev_url in \
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" \
  "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"; do
  if curl -fsSL --max-time 20 -A "secnotes-feed-fetcher/1.0" "$kev_url" -o "$TMP_DIR/kev_raw.json"; then
    KEV_FETCHED=true
    break
  fi
done

if [ "$KEV_FETCHED" = true ]; then
  jq --arg fetched "$NOW_UTC" --arg cutoff "$CUTOFF_48H" '
    (.vulnerabilities | sort_by(.dateAdded) | reverse) as $sorted
    | ($sorted | map(select(.dateAdded >= $cutoff)) | length) as $freshCount
    | {
        catalogVersion: .catalogVersion,
        dateReleased: .dateReleased,
        totalCount: .count,
        fetchedAt: $fetched,
        cutoff48h: $cutoff,
        fresh48hCount: $freshCount,
        vulnerabilities: (
          $sorted
          | .[0:50]
          | map({
              cveID: .cveID,
              vendorProject: .vendorProject,
              product: .product,
              vulnerabilityName: .vulnerabilityName,
              dateAdded: .dateAdded,
              dueDate: .dueDate,
              isFresh48h: (.dateAdded >= $cutoff),
              shortDescription: .shortDescription,
              requiredAction: .requiredAction,
              knownRansomwareCampaignUse: .knownRansomwareCampaignUse,
              cwes: (.cwes // [])
            })
        )
      }
  ' "$TMP_DIR/kev_raw.json" > "$DATA_DIR/kev.json"
  echo "[+] Saved $(jq '.vulnerabilities | length' "$DATA_DIR/kev.json") KEV entries ($(jq '.fresh48hCount' "$DATA_DIR/kev.json") added in last 48h) to $DATA_DIR/kev.json"
else
  echo "[!] Warning: Failed to fetch CISA KEV feed; keeping existing data if present."
  [ -f "$DATA_DIR/kev.json" ] || echo '{"totalCount":0,"fetchedAt":"","cutoff48h":"","fresh48hCount":0,"vulnerabilities":[]}' > "$DATA_DIR/kev.json"
fi

# Build a JSON array of all KEV CVE IDs for cross-referencing critical CVEs
if [ "$KEV_FETCHED" = true ]; then
  jq '[.vulnerabilities[].cveID]' "$TMP_DIR/kev_raw.json" > "$TMP_DIR/kev_ids.json"
elif [ -f "$DATA_DIR/kev.json" ]; then
  jq '[.vulnerabilities[].cveID]' "$DATA_DIR/kev.json" > "$TMP_DIR/kev_ids.json"
else
  echo '[]' > "$TMP_DIR/kev_ids.json"
fi

# ============================================================================
# 2. High-Impact Critical CVEs (CVSS >= 9.5) — NVD API 2.0 + GitHub Advisories
# ============================================================================
echo "[*] Fetching latest Critical CVEs (CVSS >= 9.5)..."
CRIT_NDJSON="$TMP_DIR/critical_cves.ndjson"
: > "$CRIT_NDJSON"

# Source A: NVD API 2.0 (last 14 days, CRITICAL severity)
NVD_URL="https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${NVD_START}&pubEndDate=${NVD_END}&cvssV3Severity=CRITICAL&resultsPerPage=100"
if curl -fsSL --max-time 25 -A "secnotes-feed-fetcher/1.0" "$NVD_URL" -o "$TMP_DIR/nvd_raw.json" 2>/dev/null; then
  jq -c '
    (.vulnerabilities // [])[]
    | .cve as $c
    | (
        [
          ($c.metrics.cvssMetricV31[]?.cvssData.baseScore // 0),
          ($c.metrics.cvssMetricV30[]?.cvssData.baseScore // 0),
          ($c.metrics.cvssMetricV40[]?.cvssData.baseScore // 0)
        ] | max // 0
      ) as $score
    | select($score >= 9.5)
    | {
        cveID: $c.id,
        cvssScore: $score,
        cvssVector: (
          $c.metrics.cvssMetricV31[0].cvssData.vectorString
          // $c.metrics.cvssMetricV40[0].cvssData.vectorString
          // $c.metrics.cvssMetricV30[0].cvssData.vectorString
          // ""
        ),
        publishedAt: ($c.published // ""),
        date: (($c.published // "")[0:10]),
        summary: (
          ($c.descriptions // [] | map(select(.lang == "en")) | .[0].value)
          // ($c.descriptions[0].value)
          // ""
        ),
        source: "NVD",
        url: ("https://nvd.nist.gov/vuln/detail/" + $c.id),
        cwes: ([($c.weaknesses // [])[].description[]?.value] | map(select(startswith("CWE-"))) | unique)
      }
  ' "$TMP_DIR/nvd_raw.json" >> "$CRIT_NDJSON" 2>/dev/null || true
fi

# Source B: GitHub Security Advisories API (real-time CVSS 9.5+ CVEs, also works in restricted envs)
GH_ADVISORY_URL="https://api.github.com/advisories?severity=critical&per_page=100"
if curl -fsSL --max-time 20 -A "secnotes-feed-fetcher/1.0" -H "Accept: application/vnd.github+json" "$GH_ADVISORY_URL" -o "$TMP_DIR/ghsa_raw.json" 2>/dev/null; then
  jq -c '
    .[]
    | select(.cve_id != null and .cve_id != "")
    | (
        [
          (.cvss.score // 0),
          (.cvss_severities.cvss_v3.score // 0),
          (.cvss_severities.cvss_v4.score // 0)
        ] | max // 0
      ) as $score
    | select($score >= 9.5)
    | {
        cveID: .cve_id,
        cvssScore: $score,
        cvssVector: (
          .cvss_severities.cvss_v3.vector_string
          // .cvss.vector_string
          // .cvss_severities.cvss_v4.vector_string
          // ""
        ),
        publishedAt: (.published_at // ""),
        date: ((.published_at // "")[0:10]),
        summary: (.description // .summary // ""),
        source: "GHSA",
        url: ("https://nvd.nist.gov/vuln/detail/" + .cve_id),
        advisoryUrl: (.html_url // ""),
        cwes: ([(.cwes // [])[].cwe_id] | unique)
      }
  ' "$TMP_DIR/ghsa_raw.json" >> "$CRIT_NDJSON" 2>/dev/null || true
fi

if [ -s "$CRIT_NDJSON" ]; then
  jq -s --arg fetched "$NOW_UTC" --slurpfile kevIds "$TMP_DIR/kev_ids.json" '
    ($kevIds[0] // []) as $kevs
    | group_by(.cveID)
    | map(sort_by(.cvssScore) | reverse | .[0])
    | map(. + { inKev: ((.cveID) as $id | ($kevs | index($id)) != null) })
    | sort_by([.date, .cvssScore, .publishedAt])
    | reverse
    | .[0:30]
    | {
        fetchedAt: $fetched,
        minCvss: 9.5,
        count: length,
        cves: .
      }
  ' "$CRIT_NDJSON" > "$DATA_DIR/critical_cves.json"
  echo "[+] Saved $(jq '.count' "$DATA_DIR/critical_cves.json") CVSS >= 9.5 CVEs to $DATA_DIR/critical_cves.json"
else
  echo "[!] Warning: Failed to fetch CVSS >= 9.5 CVEs; keeping existing data if present."
  [ -f "$DATA_DIR/critical_cves.json" ] || echo '{"fetchedAt":"","minCvss":9.5,"count":0,"cves":[]}' > "$DATA_DIR/critical_cves.json"
fi

# ============================================================================
# 2b. FIRST.org EPSS Enrichment (batch lookup for all KEV + Critical CVEs)
# ============================================================================
echo "[*] Enriching KEV and Critical CVEs with FIRST.org EPSS scores..."
ALL_CVE_LIST="$(jq -rn \
  --slurpfile kev "$DATA_DIR/kev.json" \
  --slurpfile crit "$DATA_DIR/critical_cves.json" '
  [
    ($kev[0].vulnerabilities // [] | .[].cveID),
    ($crit[0].cves // [] | .[].cveID)
  ]
  | map(select(. != null and startswith("CVE-")))
  | unique
  | .[0:100]
  | join(",")
')"

if [ -n "$ALL_CVE_LIST" ] && curl -fsSL --max-time 20 -A "secnotes-feed-fetcher/1.0" "https://api.first.org/data/v1/epss?cve=${ALL_CVE_LIST}" -o "$TMP_DIR/epss_raw.json" 2>/dev/null; then
  jq '
    (.data // [])
    | map({
        key: .cve,
        value: {
          epss: ((.epss // "0") | tonumber),
          epssPct: (((( (.epss // "0") | tonumber ) * 1000 | round) / 10 | tostring) + "%"),
          epssPercentile: ((.percentile // "0") | tonumber),
          epssDate: (.date // "")
        }
      })
    | from_entries
  ' "$TMP_DIR/epss_raw.json" > "$TMP_DIR/epss_map.json"

  EPSS_COUNT="$(jq 'length' "$TMP_DIR/epss_map.json")"
  if [ "$EPSS_COUNT" -gt 0 ]; then
    jq --slurpfile em "$TMP_DIR/epss_map.json" '
      ($em[0] // {}) as $m
      | .vulnerabilities |= map(. + ($m[.cveID] // {epss: null, epssPct: "", epssPercentile: null, epssDate: ""}))
    ' "$DATA_DIR/kev.json" > "$TMP_DIR/kev_enriched.json" && mv "$TMP_DIR/kev_enriched.json" "$DATA_DIR/kev.json"

    jq --slurpfile em "$TMP_DIR/epss_map.json" '
      ($em[0] // {}) as $m
      | .cves |= map(. + ($m[.cveID] // {epss: null, epssPct: "", epssPercentile: null, epssDate: ""}))
    ' "$DATA_DIR/critical_cves.json" > "$TMP_DIR/crit_enriched.json" && mv "$TMP_DIR/crit_enriched.json" "$DATA_DIR/critical_cves.json"

    echo "[+] Enriched $EPSS_COUNT CVEs with live FIRST EPSS scores"
  fi
else
  echo "[!] Warning: FIRST.org EPSS API unreachable here; browser live EPSS hydration will populate scores on load."
fi

# ============================================================================
# 3. Security News RSS Feeds + Auto-Classification (Breach / Advisory / News)
# ============================================================================
parse_rss() {
  local source_name="$1"
  local feed_url="$2"
  local max_items="${3:-10}"
  local default_cat="${4:-news}"
  local xml_file="$TMP_DIR/feed.xml"

  if ! curl -fsSL --max-time 15 -A "Mozilla/5.0 (compatible; secnotes-feed-fetcher/1.0)" "$feed_url" -o "$xml_file"; then
    echo "[!] Warning: Failed to fetch $source_name ($feed_url)" >&2
    return 0
  fi

  tr '\r\n' '  ' < "$xml_file" \
    | sed 's/<item[^>]*>/\n<item>/g' \
    | grep '^<item>' \
    | head -n "$max_items" \
    | while IFS= read -r item; do
        title="$(printf '%s' "$item" | sed -n 's/.*<title[^>]*>\(.*\)<\/title>.*/\1/p' | sed 's/<!\[CDATA\[//g; s/\]\]>//g; s/&amp;/\&/g; s/&quot;/"/g; s/&#039;/'"'"'/g; s/&#39;/'"'"'/g; s/&lt;/</g; s/&gt;/>/g; s/&#8217;/'"'"'/g; s/&#8216;/'"'"'/g; s/&#8220;/"/g; s/&#8221;/"/g; s/&#8211;/-/g; s/&#8212;/—/g; s/^[[:space:]]*//; s/[[:space:]]*$//')"
        link="$(printf '%s' "$item" | sed -n 's/.*<link[^>]*>\([^<]*\)<\/link>.*/\1/p' | sed 's/<!\[CDATA\[//g; s/\]\]>//g; s/^[[:space:]]*//; s/[[:space:]]*$//')"
        pubdate="$(printf '%s' "$item" | sed -n 's/.*<pubDate[^>]*>\([^<]*\)<\/pubDate>.*/\1/p' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"

        if [ -n "$title" ] && [ -n "$link" ]; then
          iso_date="$(date -u -d "$pubdate" +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "")"
          short_date="$(date -u -d "$pubdate" +"%Y-%m-%d" 2>/dev/null || echo "")"
          category="$default_cat"
          if [ "$default_cat" = "news" ]; then
            if printf '%s' "$title" | grep -iqE '(breach|hacked|hackers|ransomware|extortion|cyberattack|cyber attack|compromis|data leak|stolen data|leaks data|intrusion|zero-day|0-day|actively exploited|backdoor|supply chain)'; then
              category="breach"
            fi
          fi
          jq -nc \
            --arg source "$source_name" \
            --arg title "$title" \
            --arg link "$link" \
            --arg pubDate "$pubdate" \
            --arg isoDate "$iso_date" \
            --arg date "$short_date" \
            --arg category "$category" \
            '{source: $source, title: $title, link: $link, pubDate: $pubDate, isoDate: $isoDate, date: $date, category: $category}'
        fi
      done
}

echo "[*] Fetching security news & breach RSS feeds..."
NEWS_NDJSON="$TMP_DIR/news.ndjson"
: > "$NEWS_NDJSON"

parse_rss "The Hacker News" "https://feeds.feedburner.com/TheHackersNews" 10 "news" >> "$NEWS_NDJSON"
parse_rss "BleepingComputer" "https://www.bleepingcomputer.com/feed/" 10 "news" >> "$NEWS_NDJSON"
parse_rss "DataBreaches.net" "https://databreaches.net/feed/" 10 "breach" >> "$NEWS_NDJSON"
parse_rss "The Record" "https://therecord.media/feed" 8 "news" >> "$NEWS_NDJSON"
parse_rss "SecurityWeek" "https://feeds.feedburner.com/securityweek" 8 "news" >> "$NEWS_NDJSON"
parse_rss "CISA" "https://www.cisa.gov/cybersecurity-advisories/all.xml" 6 "advisory" >> "$NEWS_NDJSON"
parse_rss "MSRC" "https://msrc.microsoft.com/blog/feed" 6 "advisory" >> "$NEWS_NDJSON"

if [ -s "$NEWS_NDJSON" ]; then
  jq -s --arg fetched "$NOW_UTC" '{
    fetchedAt: $fetched,
    items: (
      unique_by(.link)
      | sort_by(.isoDate)
      | reverse
      | .[0:36]
    )
  }' "$NEWS_NDJSON" > "$DATA_DIR/secnews.json"
  echo "[+] Saved $(jq '.items | length' "$DATA_DIR/secnews.json") news items to $DATA_DIR/secnews.json"
else
  echo "[!] Warning: No RSS news items fetched; keeping existing data if present."
  [ -f "$DATA_DIR/secnews.json" ] || echo '{"fetchedAt":"","items":[]}' > "$DATA_DIR/secnews.json"
fi

# ============================================================================
# 4. Latest Hacks & Breaches (Ransomware.live Victims + Breach/Hack Headlines)
# ============================================================================
echo "[*] Fetching Ransomware.live recent victims & building breaches feed..."
VICTIMS_JSON="[]"
if curl -fsSL --max-time 20 -A "secnotes-feed-fetcher/1.0" "https://api.ransomware.live/v2/recentvictims" -o "$TMP_DIR/ransomware_raw.json" 2>/dev/null; then
  VICTIMS_JSON="$(jq '
    (if type == "array" then . else (.victims // []) end)
    | .[0:20]
    | map({
        victim: (.victim // .post_title // "Unknown"),
        group: (.group // .group_name // "unknown"),
        country: (.country // ""),
        sector: (.activity // .sector // ""),
        discovered: ((.discovered // .published // "")[0:10]),
        url: (.permalink // .claim_url // "https://www.ransomware.live/")
      })
  ' "$TMP_DIR/ransomware_raw.json" 2>/dev/null || echo '[]')"
fi

BREACH_STORIES_JSON="[]"
if [ -s "$NEWS_NDJSON" ]; then
  BREACH_STORIES_JSON="$(jq -s '
    unique_by(.link)
    | map(select(.category == "breach"))
    | sort_by(.isoDate)
    | reverse
    | .[0:16]
  ' "$NEWS_NDJSON" 2>/dev/null || echo '[]')"
elif [ -f "$DATA_DIR/secnews.json" ]; then
  BREACH_STORIES_JSON="$(jq '[.items[]? | select(.category == "breach")] | .[0:16]' "$DATA_DIR/secnews.json" 2>/dev/null || echo '[]')"
fi

if [ "$VICTIMS_JSON" != "[]" ] || [ "$BREACH_STORIES_JSON" != "[]" ] || [ ! -f "$DATA_DIR/breaches.json" ]; then
  jq -n \
    --arg fetched "$NOW_UTC" \
    --argjson victims "$VICTIMS_JSON" \
    --argjson stories "$BREACH_STORIES_JSON" \
    '{
      fetchedAt: $fetched,
      victims: $victims,
      stories: $stories
    }' > "$DATA_DIR/breaches.json"
  echo "[+] Saved $(jq '.stories | length' "$DATA_DIR/breaches.json") breach stories and $(jq '.victims | length' "$DATA_DIR/breaches.json") ransomware victims to $DATA_DIR/breaches.json"
else
  echo "[!] Keeping existing $DATA_DIR/breaches.json"
fi

# ============================================================================
# 5. NCSC New Zealand Alerts (https://www.ncsc.govt.nz/alerts/)
# ============================================================================
echo "[*] Fetching NCSC NZ vulnerability alerts..."
NCSC_NDJSON="$TMP_DIR/ncsc_nz.ndjson"
: > "$NCSC_NDJSON"

if curl -fsSL --max-time 20 -A "Mozilla/5.0 (compatible; secnotes-feed-fetcher/1.0)" "https://www.ncsc.govt.nz/alerts/" -o "$TMP_DIR/ncsc_alerts.html" 2>/dev/null; then
  # Extract alert links (/alerts/<slug>) and nearby titles/CVEs/dates cleanly
  tr '\r\n' '  ' < "$TMP_DIR/ncsc_alerts.html" \
    | grep -oE '<a[^>]+href="/alerts/[^"#?]+/"[^>]*>[^<]{8,220}</a>' \
    | head -n 15 \
    | while IFS= read -r anchor; do
        href="$(printf '%s' "$anchor" | sed -n 's/.*href="\([^"]*\)".*/\1/p')"
        title="$(printf '%s' "$anchor" | sed -n 's/.*>\([^<]*\)<\/a>.*/\1/p' | sed 's/&amp;/\&/g; s/&#039;/'"'"'/g; s/&quot;/"/g; s/^[[:space:]]*//; s/[[:space:]]*$//')"
        [ -z "$href" ] && continue
        [ -z "$title" ] && continue
        cve_id="$(printf '%s %s' "$title" "$href" | grep -oE 'CVE-[0-9]{4}-[0-9]{4,7}' | head -n 1 || true)"
        slug="$(printf '%s' "$href" | sed 's|^/alerts/||; s|/$||')"
        jq -nc \
          --arg id "NCSC-NZ-${slug}" \
          --arg title "$title" \
          --arg cveID "$cve_id" \
          --arg date "$(date -u +"%Y-%m-%d")" \
          --arg pub "$NOW_UTC" \
          --arg url "https://www.ncsc.govt.nz${href}" \
          '{
            id: $id,
            title: $title,
            cveID: $cveID,
            vendorProject: "NCSC NZ",
            product: "New Zealand Advisory",
            date: $date,
            publishedAt: $pub,
            isFresh48h: true,
            summary: ("NCSC NZ Alert: " + $title),
            url: $url
          }'
      done >> "$NCSC_NDJSON"
fi

if [ -s "$NCSC_NDJSON" ]; then
  jq -s --arg fetched "$NOW_UTC" '{
    fetchedAt: $fetched,
    source: "https://www.ncsc.govt.nz/alerts/",
    alerts: (unique_by(.url) | .[0:12])
  }' "$NCSC_NDJSON" > "$DATA_DIR/ncsc_nz.json"
  echo "[+] Saved $(jq '.alerts | length' "$DATA_DIR/ncsc_nz.json") NCSC NZ alerts to $DATA_DIR/ncsc_nz.json"
else
  echo "[!] Warning: NCSC NZ alerts page unreachable here; keeping existing $DATA_DIR/ncsc_nz.json"
  [ -f "$DATA_DIR/ncsc_nz.json" ] || echo '{"fetchedAt":"","source":"https://www.ncsc.govt.nz/alerts/","alerts":[]}' > "$DATA_DIR/ncsc_nz.json"
fi
