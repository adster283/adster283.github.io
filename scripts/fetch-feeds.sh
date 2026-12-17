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
        publishedAt: (($c.published // "") | if (. != "" and (test("(Z|[+-][0-9]{2}:[0-9]{2})$") | not)) then . + "Z" else . end),
        date: (($c.published // "")[0:10]),
        vendor: (([($c.configurations // [])[].nodes[]?.cpeMatch[]? | select(.vulnerable != false and .criteria != null) | (.criteria | split(":")[3])] | .[0]) // ""),
        product: (([($c.configurations // [])[].nodes[]?.cpeMatch[]? | select(.vulnerable != false and .criteria != null) | (.criteria | split(":")[4])] | .[0]) // ""),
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
        vendor: (.vulnerabilities[0].package.ecosystem // ""),
        product: (.vulnerabilities[0].package.name // ""),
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
    | sort_by([.publishedAt, .cvssScore, .cveID])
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
    | awk -v max="$max_items" '/^<item>/{if (++c <= max) print}' \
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

parse_rss "The Hacker News" "https://feeds.feedburner.com/TheHackersNews" 10 "news" >> "$NEWS_NDJSON" || true
parse_rss "BleepingComputer" "https://www.bleepingcomputer.com/feed/" 10 "news" >> "$NEWS_NDJSON" || true
parse_rss "DataBreaches.net" "https://databreaches.net/feed/" 10 "breach" >> "$NEWS_NDJSON" || true
parse_rss "The Record" "https://therecord.media/feed" 8 "news" >> "$NEWS_NDJSON" || true
parse_rss "SecurityWeek" "https://feeds.feedburner.com/securityweek" 8 "news" >> "$NEWS_NDJSON" || true
parse_rss "CISA" "https://www.cisa.gov/cybersecurity-advisories/all.xml" 6 "advisory" >> "$NEWS_NDJSON" || true
parse_rss "MSRC" "https://msrc.microsoft.com/blog/feed" 6 "advisory" >> "$NEWS_NDJSON" || true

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
    | awk 'NR <= 15' \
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
      done >> "$NCSC_NDJSON" || true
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

# ============================================================================
# 6. CVE -> Known IOCs & Public PoCs (PoC-in-GitHub + optional OTX & ThreatFox)
# ============================================================================
echo "[*] Enriching top KEV & Critical CVEs with PoCs and IOCs..."
IOC_NDJSON="$TMP_DIR/cve_iocs.ndjson"
: > "$IOC_NDJSON"

merge_json_arrays() {
  local a="${1:-[]}"
  local b="${2:-[]}"
  local limit="${3:-40}"
  [ -n "$a" ] || a="[]"
  [ -n "$b" ] || b="[]"
  jq -nc --argjson a "$a" --argjson b "$b" --argjson lim "$limit" \
    '((if ($a | type) == "array" then $a else [] end) + (if ($b | type) == "array" then $b else [] end)) | map(select(. != null and . != "")) | unique | .[0:$lim]' \
    2>/dev/null || printf '%s' "$a"
}

[ -f "$DATA_DIR/kev.json" ] || echo '{"vulnerabilities":[]}' > "$DATA_DIR/kev.json"
[ -f "$DATA_DIR/critical_cves.json" ] || echo '{"cves":[]}' > "$DATA_DIR/critical_cves.json"

TOP_IOC_CVES="$(jq -rn \
  --slurpfile kev "$DATA_DIR/kev.json" \
  --slurpfile crit "$DATA_DIR/critical_cves.json" '
  [
    ($kev[0].vulnerabilities[0:20] // [] | .[].cveID),
    ($crit[0].cves[0:15] // [] | .[].cveID)
  ]
  | map(select(. != null and startswith("CVE-")))
  | unique
  | .[0:30]
  | .[]
' 2>/dev/null || true)"

OTX_FAILS=0
OTX_TRIPPED=false
TF_FAILS=0
TF_TRIPPED=false

for cve in $TOP_IOC_CVES; do
  year="$(printf '%s' "$cve" | cut -d'-' -f2)"
  pocs_json="[]"
  ips_json="[]"
  domains_json="[]"
  hashes_json="[]"
  sources_json="[]"

  # 6a. Public GitHub PoCs (no API key required)
  if curl -fsSL --max-time 6 -A "secnotes-feed-fetcher/1.0" \
      "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/${year}/${cve}.json" \
      -o "$TMP_DIR/poc_${cve}.json" 2>/dev/null; then
    pocs_json="$(jq -c '
      (if type == "array" then . else [] end)
      | sort_by(.stargazers_count // 0) | reverse | .[0:5]
      | map({name: .name, url: .html_url, stars: (.stargazers_count // 0), desc: (.description // "")})
    ' "$TMP_DIR/poc_${cve}.json" 2>/dev/null || echo '[]')"
    [ -n "$pocs_json" ] || pocs_json="[]"
    if [ "$pocs_json" != "[]" ]; then
      sources_json="$(merge_json_arrays "$sources_json" '["PoC-in-GitHub"]' 10)"
    fi
  fi

  # 6b. AlienVault OTX Pulse IOCs (auto-enabled when OTX_API_KEY secret is set)
  if [ -n "${OTX_API_KEY:-}" ] && [ "$OTX_TRIPPED" = false ]; then
    if curl -fsSL --max-time 10 -H "X-OTX-API-KEY: ${OTX_API_KEY}" \
        "https://otx.alienvault.com/api/v1/indicators/cve/${cve}/general" \
        -o "$TMP_DIR/otx_${cve}.json" 2>/dev/null; then
      OTX_FAILS=0
      otx_had_iocs=false
      pulse_ids="$(jq -r '(.pulse_info.pulses // [])[0:5][]?.id // empty' "$TMP_DIR/otx_${cve}.json" 2>/dev/null || true)"
      for pid in $pulse_ids; do
        if curl -fsSL --max-time 8 -H "X-OTX-API-KEY: ${OTX_API_KEY}" \
            "https://otx.alienvault.com/api/v1/pulses/${pid}/indicators?limit=40" \
            -o "$TMP_DIR/otx_p_${pid}.json" 2>/dev/null; then
          p_ips="$(jq -c '[(.results // [])[]? | select(.type == "IPv4") | .indicator]' "$TMP_DIR/otx_p_${pid}.json" 2>/dev/null || echo '[]')"
          p_doms="$(jq -c '[(.results // [])[]? | select(.type == "domain" or .type == "hostname" or .type == "URL") | .indicator]' "$TMP_DIR/otx_p_${pid}.json" 2>/dev/null || echo '[]')"
          p_hash="$(jq -c '[(.results // [])[]? | select(.type == "FileHash-SHA256" or .type == "FileHash-SHA1" or .type == "FileHash-MD5") | (.indicator | ascii_downcase)]' "$TMP_DIR/otx_p_${pid}.json" 2>/dev/null || echo '[]')"
          [ -n "$p_ips" ] || p_ips="[]"
          [ -n "$p_doms" ] || p_doms="[]"
          [ -n "$p_hash" ] || p_hash="[]"
          if [ "$p_ips" != "[]" ] || [ "$p_doms" != "[]" ] || [ "$p_hash" != "[]" ]; then
            otx_had_iocs=true
          fi
          ips_json="$(merge_json_arrays "$ips_json" "$p_ips" 40)"
          domains_json="$(merge_json_arrays "$domains_json" "$p_doms" 40)"
          hashes_json="$(merge_json_arrays "$hashes_json" "$p_hash" 40)"
        fi
      done
      if [ "$otx_had_iocs" = true ]; then
        sources_json="$(merge_json_arrays "$sources_json" '["AlienVault OTX"]' 10)"
      fi
    else
      OTX_FAILS=$((OTX_FAILS + 1))
      if [ "$OTX_FAILS" -ge 3 ]; then
        OTX_TRIPPED=true
        echo "[!] Warning: AlienVault OTX failed 3 consecutive requests; skipping remaining OTX lookups for this run."
      fi
    fi
  fi

  # 6c. abuse.ch ThreatFox IOCs by CVE tag (auto-enabled when ABUSECH_AUTH_KEY secret is set)
  if [ -n "${ABUSECH_AUTH_KEY:-}" ] && [ "$TF_TRIPPED" = false ]; then
    if curl -fsSL --max-time 10 -X POST \
        -H "Auth-Key: ${ABUSECH_AUTH_KEY}" \
        -H "Content-Type: application/json" \
        -d "{\"query\":\"taginfo\",\"tag\":\"${cve}\",\"limit\":40}" \
        "https://threatfox-api.abuse.ch/api/v1/" \
        -o "$TMP_DIR/tf_${cve}.json" 2>/dev/null; then
      TF_FAILS=0
      tf_ips="$(jq -c '[ (if (.data | type) == "array" then .data else [] end)[] | select(.ioc_type == "ip:port" or .ioc_type == "ip") | (.ioc | split(":")[0]) ]' "$TMP_DIR/tf_${cve}.json" 2>/dev/null || echo '[]')"
      tf_doms="$(jq -c '[ (if (.data | type) == "array" then .data else [] end)[] | select(.ioc_type == "domain" or .ioc_type == "url") | .ioc ]' "$TMP_DIR/tf_${cve}.json" 2>/dev/null || echo '[]')"
      tf_hash="$(jq -c '[ (if (.data | type) == "array" then .data else [] end)[] | select(.ioc_type == "sha256_hash" or .ioc_type == "sha1_hash" or .ioc_type == "md5_hash") | (.ioc | ascii_downcase) ]' "$TMP_DIR/tf_${cve}.json" 2>/dev/null || echo '[]')"
      [ -n "$tf_ips" ] || tf_ips="[]"
      [ -n "$tf_doms" ] || tf_doms="[]"
      [ -n "$tf_hash" ] || tf_hash="[]"
      ips_json="$(merge_json_arrays "$ips_json" "$tf_ips" 40)"
      domains_json="$(merge_json_arrays "$domains_json" "$tf_doms" 40)"
      hashes_json="$(merge_json_arrays "$hashes_json" "$tf_hash" 40)"
      if [ "$tf_ips" != "[]" ] || [ "$tf_doms" != "[]" ] || [ "$tf_hash" != "[]" ]; then
        sources_json="$(merge_json_arrays "$sources_json" '["ThreatFox"]' 10)"
      fi
    else
      TF_FAILS=$((TF_FAILS + 1))
      if [ "$TF_FAILS" -ge 3 ]; then
        TF_TRIPPED=true
        echo "[!] Warning: abuse.ch ThreatFox failed 3 consecutive requests; skipping remaining ThreatFox lookups for this run."
      fi
    fi
  fi

  if [ "$pocs_json" != "[]" ] || [ "$ips_json" != "[]" ] || [ "$domains_json" != "[]" ] || [ "$hashes_json" != "[]" ]; then
    jq -nc \
      --arg cve "$cve" \
      --argjson pocs "$pocs_json" \
      --argjson ips "$ips_json" \
      --argjson domains "$domains_json" \
      --argjson hashes "$hashes_json" \
      --argjson sources "$sources_json" \
      '{cve: $cve, sources: $sources, pocs: $pocs, ips: $ips, domains: $domains, hashes: $hashes}' >> "$IOC_NDJSON" || true
  fi
done

mkdir -p static
if [ -s "$IOC_NDJSON" ]; then
  EXISTING_IOC_FILE="$TMP_DIR/existing_cve_iocs.json"
  if [ -f "$DATA_DIR/cve_iocs.json" ] && jq -e '.cves | type == "object"' "$DATA_DIR/cve_iocs.json" >/dev/null 2>&1; then
    cp "$DATA_DIR/cve_iocs.json" "$EXISTING_IOC_FILE"
  else
    echo '{"fetchedAt":"","cves":{}}' > "$EXISTING_IOC_FILE"
  fi

  # Merge fresh IOCs with previously cached entries so a temporary API outage
  # never wipes out previously collected IOCs for a CVE.
  if jq -s --arg fetched "$NOW_UTC" --slurpfile prev "$EXISTING_IOC_FILE" '
    ($prev[0].cves // {}) as $old
    | (map({key: .cve, value: .}) | from_entries) as $fresh
    | ($fresh | keys) as $freshKeys
    | (
        reduce (($old | keys) + $freshKeys | unique)[] as $k (
          {};
          ($old[$k] // {cve: $k, sources: [], pocs: [], ips: [], domains: [], hashes: []}) as $o
          | ($fresh[$k] // null) as $n
          | if $n == null then
              . + {($k): $o}
            else
              . + {($k): {
                cve: $k,
                sources: ((($n.sources // []) + ($o.sources // [])) | unique),
                pocs: (if (($n.pocs // []) | length) > 0 then $n.pocs else ($o.pocs // []) end),
                ips: ((($n.ips // []) + ($o.ips // [])) | unique | .[0:40]),
                domains: ((($n.domains // []) + ($o.domains // [])) | unique | .[0:40]),
                hashes: ((($n.hashes // []) + ($o.hashes // [])) | unique | .[0:40])
              }}
            end
        )
      ) as $merged
    | (
        ($freshKeys + (($old | keys) - $freshKeys))
        | .[0:60]
        | map({key: ., value: $merged[.]})
        | from_entries
      ) as $capped
    | { fetchedAt: $fetched, cves: $capped }
  ' "$IOC_NDJSON" > "$TMP_DIR/cve_iocs_merged.json"; then
    mv "$TMP_DIR/cve_iocs_merged.json" "$DATA_DIR/cve_iocs.json"
    cp "$DATA_DIR/cve_iocs.json" static/cve-iocs.json
    echo "[+] Saved PoC/IOC enrichment for $(jq '.cves | length' "$DATA_DIR/cve_iocs.json") CVEs to $DATA_DIR/cve_iocs.json & static/cve-iocs.json"
  else
    echo "[!] Warning: Failed to merge IOC enrichment; keeping existing $DATA_DIR/cve_iocs.json"
    [ -f "$DATA_DIR/cve_iocs.json" ] || echo '{"fetchedAt":"","cves":{}}' > "$DATA_DIR/cve_iocs.json"
    cp "$DATA_DIR/cve_iocs.json" static/cve-iocs.json
  fi
else
  echo "[!] Warning: No fresh CVE IOCs fetched this run; keeping existing $DATA_DIR/cve_iocs.json"
  [ -f "$DATA_DIR/cve_iocs.json" ] || echo '{"fetchedAt":"","cves":{}}' > "$DATA_DIR/cve_iocs.json"
  cp "$DATA_DIR/cve_iocs.json" static/cve-iocs.json
fi
