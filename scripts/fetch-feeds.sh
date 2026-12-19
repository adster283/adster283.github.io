#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${1:-data}"
mkdir -p "$DATA_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

NOW_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
CUTOFF_48H="$(date -u -d '2 days ago' +"%Y-%m-%d" 2>/dev/null || date -u -v-2d +"%Y-%m-%d")"
CUTOFF_30D="$(date -u -d '30 days ago' +"%Y-%m-%d" 2>/dev/null || date -u -v-30d +"%Y-%m-%d")"
CUTOFF_30D_ISO="${CUTOFF_30D}T00:00:00Z"
NVD_RECENT_START="$(date -u -d '4 days ago' +"%Y-%m-%dT00:00:00.000" 2>/dev/null || date -u -v-4d +"%Y-%m-%dT00:00:00.000")"
NVD_MOD_START="$(date -u -d '3 days ago' +"%Y-%m-%dT00:00:00.000" 2>/dev/null || date -u -v-3d +"%Y-%m-%dT00:00:00.000")"
NVD_START="$(date -u -d '14 days ago' +"%Y-%m-%dT00:00:00.000" 2>/dev/null || date -u -v-14d +"%Y-%m-%dT00:00:00.000")"
NVD_END="$(date -u +"%Y-%m-%dT%H:%M:%S.000")"
EUVD_START="$(date -u -d '14 days ago' +"%Y-%m-%d" 2>/dev/null || date -u -v-14d +"%Y-%m-%d")"
DATE_14D_ISO="$(date -u -d '14 days ago' +"%Y-%m-%dT00:00:00Z" 2>/dev/null || date -u -v-14d +"%Y-%m-%dT00:00:00Z")"

# Shared jq helper to normalize ENISA EUVD human-readable timestamps ("Apr 16, 2025, 7:00:16 AM") into strict UTC ISO-8601
JQ_PARSE_EUVD_DATE='
def parse_euvd_date:
  (. // "") | tostring | gsub("^\\s+|\\s+$"; "")
  | if test("^[0-9]{4}-[0-9]{2}-[0-9]{2}") then
      if test("T[0-9]{2}:[0-9]{2}") then
        (if test("(Z|[+-][0-9]{2}:[0-9]{2})$") then . else . + "Z" end)
      else .[0:10] + "T12:00:00Z" end
    elif test("^[A-Za-z]{3}\\s+[0-9]{1,2},\\s+[0-9]{4}") then
      (capture("^(?<mon>[A-Za-z]{3})\\s+(?<day>[0-9]{1,2}),\\s+(?<yr>[0-9]{4})(?:,\\s+(?<hr>[0-9]{1,2}):(?<min>[0-9]{2}):(?<sec>[0-9]{2})\\s+(?<ampm>AM|PM))?")) as $m
      | ({"Jan":"01","Feb":"02","Mar":"03","Apr":"04","May":"05","Jun":"06","Jul":"07","Aug":"08","Sep":"09","Oct":"10","Nov":"11","Dec":"12"}[$m.mon] // "01") as $mm
      | (if ($m.day | length) == 1 then "0" + $m.day else $m.day end) as $dd
      | (
          if $m.hr == null then "12:00:00"
          else
            (($m.hr | tonumber) as $h
             | (if $m.ampm == "PM" and $h < 12 then $h + 12 elif $m.ampm == "AM" and $h == 12 then 0 else $h end) as $h24
             | ((if $h24 < 10 then "0" + ($h24|tostring) else ($h24|tostring) end) + ":" + $m.min + ":" + $m.sec))
          end
        ) as $tm
      | ($m.yr + "-" + $mm + "-" + $dd + "T" + $tm + "Z")
    else "" end;
'

# ============================================================================
# 1. Multi-Source KEV Catalog (CISA KEV + ENISA EUVD Exploited + Optional VulnCheck)
#    Deduplicated cleanly by CVE ID (or EUVD ID for non-CVE exploited vulns)
# ============================================================================
echo "[*] Fetching Multi-Source KEV feeds (CISA KEV + ENISA EUVD + CIRCL/Shadowserver KEV, 48h cutoff: $CUTOFF_48H)..."
KEV_NDJSON="$TMP_DIR/kev_merged.ndjson"
: > "$KEV_NDJSON"
CISA_CATALOG_VER=""
CISA_DATE_RELEASED=""
CISA_TOTAL_COUNT=0
KEV_FETCHED=false

# 1a. CISA KEV (Primary US Federal Exploited Catalog)
for kev_url in \
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" \
  "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"; do
  if curl -fsSL --max-time 20 -A "secnotes-feed-fetcher/1.0" "$kev_url" -o "$TMP_DIR/kev_raw.json"; then
    KEV_FETCHED=true
    break
  fi
done

if [ "$KEV_FETCHED" = true ]; then
  CISA_CATALOG_VER="$(jq -r '.catalogVersion // ""' "$TMP_DIR/kev_raw.json" 2>/dev/null || echo "")"
  CISA_DATE_RELEASED="$(jq -r '.dateReleased // ""' "$TMP_DIR/kev_raw.json" 2>/dev/null || echo "")"
  CISA_TOTAL_COUNT="$(jq -r '.count // (.vulnerabilities | length) // 0' "$TMP_DIR/kev_raw.json" 2>/dev/null || echo 0)"
  jq -c --arg cutoff "$CUTOFF_48H" '
    (.vulnerabilities // [])
    | sort_by(.dateAdded) | reverse
    | .[0:60]
    | .[]
    | {
        cveID: .cveID,
        euvdID: "",
        kevSources: ["CISA KEV"],
        vendorProject: (.vendorProject // ""),
        product: (.product // ""),
        vulnerabilityName: (.vulnerabilityName // ""),
        dateAdded: (.dateAdded // ""),
        dueDate: (.dueDate // ""),
        isFresh48h: ((.dateAdded // "") >= $cutoff),
        shortDescription: (.shortDescription // ""),
        requiredAction: (.requiredAction // ""),
        knownRansomwareCampaignUse: (.knownRansomwareCampaignUse // "Unknown"),
        cwes: (.cwes // []),
        url: ("https://nvd.nist.gov/vuln/detail/" + .cveID),
        priorityRank: 1
      }
  ' "$TMP_DIR/kev_raw.json" >> "$KEV_NDJSON" 2>/dev/null || true
fi

# 1b. ENISA EU Vulnerability Database (EUVD) — Official EU Exploited Vulnerabilities (last 30d only!)
for euvd_exp_url in \
  "https://euvdservices.enisa.europa.eu/api/search?exploited=true&fromDate=${CUTOFF_30D}&size=40" \
  "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"; do
  if curl -fsSL --max-time 20 -A "secnotes-feed-fetcher/1.0" -H "Accept: application/json" "$euvd_exp_url" -o "$TMP_DIR/euvd_exp_raw.json" 2>/dev/null; then
    jq -c --arg cutoff "$CUTOFF_48H" --arg cutoff30 "$CUTOFF_30D" "${JQ_PARSE_EUVD_DATE}"'
      (if type == "array" then . elif (.items | type) == "array" then .items else [] end)
      | .[]
      | (
          .cveId
          // (
            ((.aliases // "") | if type == "array" then join("\n") else tostring end)
            | capture("(?<c>CVE-[0-9]{4}-[0-9]{4,7})")?.c
          )
          // .id
          // ""
        ) as $id
      | select($id != "")
      | ((.datePublished | parse_euvd_date) as $pIso | (if $pIso != "" then $pIso else (.dateUpdated | parse_euvd_date) end)) as $iso
      | ($iso[0:10]) as $dt
      | select($dt != "" and $dt >= $cutoff30)
      | ((.enisaIdVendor // [])[0].vendor.name // .assigner // "") as $vend
      | ((.enisaIdProduct // [])[0].product.name // "") as $prod
      | {
          cveID: $id,
          euvdID: (.id // ""),
          kevSources: ["ENISA EUVD"],
          vendorProject: $vend,
          product: $prod,
          vulnerabilityName: (if $prod != "" then ($vend + " " + $prod + " Exploited Vulnerability") else ("ENISA Exploited: " + $id) end),
          dateAdded: $dt,
          dueDate: "",
          isFresh48h: ($dt >= $cutoff),
          shortDescription: (.description // ""),
          requiredAction: "Apply vendor mitigations or patches immediately (flagged actively exploited by ENISA EUVD).",
          knownRansomwareCampaignUse: "Unknown",
          cwes: [],
          url: (if ($id | startswith("CVE-")) then ("https://nvd.nist.gov/vuln/detail/" + $id) else ("https://euvd.enisa.europa.eu/vulnerability/" + (.id // $id)) end),
          priorityRank: 2
        }
    ' "$TMP_DIR/euvd_exp_raw.json" >> "$KEV_NDJSON" 2>/dev/null || true
    break
  fi
done

# 1c. CIRCL Vulnerability-Lookup Multi-KEV API (Shadowserver KEV + GCVE-BCP-07 + Community KEV, unauthenticated)
if curl -fsSL --max-time 20 -A "secnotes-feed-fetcher/1.0" -H "Accept: application/json" \
    "https://vulnerability.circl.lu/api/kev?per_page=50" -o "$TMP_DIR/circl_kev_raw.json" 2>/dev/null; then
  jq -c --arg cutoff "$CUTOFF_48H" --arg cutoff30 "$CUTOFF_30D" '
    (if type == "array" then . elif (.data | type) == "array" then .data else [] end)[]
    | (.vulnerability.vulnId // .vulnId // .cveID // .id // "") as $id
    | select($id != "")
    | ((.dates.added // .dateAdded // .added // "") | tostring | .[0:10]) as $dt
    | select($dt != "" and $dt >= $cutoff30)
    | ((.source.name // "CIRCL KEV") | tostring) as $rawSrc
    | (
        if ($rawSrc | test("shadowserver"; "i")) then "Shadowserver KEV"
        elif ($rawSrc | test("cisa"; "i")) then "CISA KEV"
        elif ($rawSrc | test("enisa|euvd"; "i")) then "ENISA EUVD"
        elif ($rawSrc | test("vulncheck"; "i")) then "VulnCheck KEV"
        else "CIRCL KEV"
        end
      ) as $srcLabel
    | {
        cveID: $id,
        euvdID: (if ($id | startswith("EUVD-")) then $id else "" end),
        kevSources: [$srcLabel],
        vendorProject: (.vulnerability.vendor // .vendorProject // ""),
        product: (.vulnerability.product // .product // ""),
        vulnerabilityName: (.status_reason // ($srcLabel + " Exploited: " + $id)),
        dateAdded: $dt,
        dueDate: ((.dates.due_date // "") | tostring | .[0:10]),
        isFresh48h: ($dt >= $cutoff),
        shortDescription: (.status_reason // (.evidence[0].description // ("Flagged actively exploited via " + $rawSrc + "."))),
        requiredAction: ("Investigate and patch immediately (flagged actively exploited by " + $srcLabel + ")."),
        knownRansomwareCampaignUse: (if ((.characteristics.ransomware_use // "") | tostring | test("known"; "i")) then "Known" else "Unknown" end),
        cwes: [],
        url: (if ($id | startswith("CVE-")) then ("https://nvd.nist.gov/vuln/detail/" + $id) else ("https://vulnerability.circl.lu/vuln/" + $id) end),
        priorityRank: (if $srcLabel == "CISA KEV" then 1 else 2 end)
      }
  ' "$TMP_DIR/circl_kev_raw.json" >> "$KEV_NDJSON" 2>/dev/null || true
fi

# 1d. Optional VulnCheck Community KEV (auto-enabled if VULNCHECK_API_KEY secret is set)
if [ -n "${VULNCHECK_API_KEY:-}" ]; then
  if curl -fsSL --max-time 20 -H "Authorization: Bearer ${VULNCHECK_API_KEY}" -H "Accept: application/json" \
      "https://api.vulncheck.com/v3/index/vulncheck-kev?limit=40" -o "$TMP_DIR/vc_kev_raw.json" 2>/dev/null; then
    jq -c --arg cutoff "$CUTOFF_48H" '
      (.data // [])[]
      | ((.cve // [])[0] // "") as $id
      | select($id != "" and ($id | startswith("CVE-")))
      | ((.date_added // "")[0:10]) as $dt
      | {
          cveID: $id,
          euvdID: "",
          kevSources: ["VulnCheck KEV"],
          vendorProject: (.vendorProject // ""),
          product: (.product // ""),
          vulnerabilityName: (.vulnerabilityName // ("VulnCheck Exploited: " + $id)),
          dateAdded: $dt,
          dueDate: (.dueDate // ""),
          isFresh48h: ($dt >= $cutoff),
          shortDescription: (.shortDescription // ""),
          requiredAction: (.required_action // "Apply vendor security update immediately (flagged exploited by VulnCheck KEV)."),
          knownRansomwareCampaignUse: (.knownRansomwareCampaignUse // "Unknown"),
          cwes: (.cwes // []),
          url: ("https://nvd.nist.gov/vuln/detail/" + $id),
          priorityRank: 2
        }
    ' "$TMP_DIR/vc_kev_raw.json" >> "$KEV_NDJSON" 2>/dev/null || true
  fi
fi

if [ -s "$KEV_NDJSON" ]; then
  jq -s \
    --arg fetched "$NOW_UTC" \
    --arg cutoff "$CUTOFF_48H" \
    --arg ver "$CISA_CATALOG_VER" \
    --arg rel "$CISA_DATE_RELEASED" \
    --argjson total "${CISA_TOTAL_COUNT:-0}" '
    group_by(.cveID)
    | map(
        sort_by(.priorityRank) as $g
        | ($g[0]) as $primary
        | {
            cveID: $primary.cveID,
            euvdID: ([$g[].euvdID | select(. != "")] | .[0] // ""),
            kevSources: ([$g[].kevSources[]] | unique),
            vendorProject: ([$g[].vendorProject | select(. != "" and . != "n/a")] | .[0] // ""),
            product: ([$g[].product | select(. != "" and . != "n/a")] | .[0] // ""),
            vulnerabilityName: ([$g[].vulnerabilityName | select(. != "")] | .[0] // $primary.cveID),
            dateAdded: ([$g[].dateAdded | select(. != "")] | max // ""),
            dueDate: ([$g[].dueDate | select(. != "")] | .[0] // ""),
            isFresh48h: (any($g[]; .isFresh48h == true)),
            shortDescription: ([$g[].shortDescription | select(. != "")] | max_by(length) // ""),
            requiredAction: ([$g[].requiredAction | select(. != "")] | .[0] // ""),
            knownRansomwareCampaignUse: (if any($g[]; .knownRansomwareCampaignUse == "Known") then "Known" else "Unknown" end),
            cwes: ([$g[].cwes[]] | unique),
            url: $primary.url
          }
      )
    | sort_by([.dateAdded, (if (.kevSources | index("CISA KEV")) != null then 1 else 0 end), .cveID])
    | reverse
    | .[0:65]
    | {
        catalogVersion: $ver,
        dateReleased: $rel,
        totalCount: (if $total > 0 then $total else length end),
        fetchedAt: $fetched,
        cutoff48h: $cutoff,
        fresh48hCount: (map(select(.isFresh48h == true)) | length),
        sources: ([.[].kevSources[]] | unique),
        vulnerabilities: .
      }
  ' "$KEV_NDJSON" > "$DATA_DIR/kev.json"
  echo "[+] Saved $(jq '.vulnerabilities | length' "$DATA_DIR/kev.json") deduplicated KEV entries ($(jq '.fresh48hCount' "$DATA_DIR/kev.json") in last 48h; sources: $(jq -r '.sources | join(", ")' "$DATA_DIR/kev.json")) to $DATA_DIR/kev.json"
else
  echo "[!] Warning: Failed to fetch KEV feeds; keeping existing data if present."
  [ -f "$DATA_DIR/kev.json" ] || echo '{"totalCount":0,"fetchedAt":"","cutoff48h":"","fresh48hCount":0,"sources":[],"vulnerabilities":[]}' > "$DATA_DIR/kev.json"
fi

# Build combined array of ALL KEV CVE IDs (full CISA catalog + EUVD/VulnCheck merged entries) for cross-referencing
{
  if [ "$KEV_FETCHED" = true ]; then
    jq -c '[.vulnerabilities[].cveID]' "$TMP_DIR/kev_raw.json" 2>/dev/null || echo '[]'
  fi
  if [ -f "$DATA_DIR/kev.json" ]; then
    jq -c '[.vulnerabilities[].cveID]' "$DATA_DIR/kev.json" 2>/dev/null || echo '[]'
  fi
} | jq -s 'add | map(select(. != null and . != "")) | unique' > "$TMP_DIR/kev_ids.json" 2>/dev/null || echo '[]' > "$TMP_DIR/kev_ids.json"

# ============================================================================
# 2. High-Impact Critical Vulnerabilities (CVSS >= 9.0)
#    Multi-Source: NVD 2.0 (Recent 4d + LastMod 3d + 14d), ENISA EUVD (9.0+ v3/v4),
#    CIRCL Vulnerability-Lookup (CNA-fast), and GitHub Advisories (incl. non-CVE GHSA)
# ============================================================================
echo "[*] Fetching latest Critical Vulnerabilities (CVSS >= 9.0 across NVD, ENISA EUVD, CIRCL & GHSA)..."
CRIT_NDJSON="$TMP_DIR/critical_cves.ndjson"
: > "$CRIT_NDJSON"

parse_nvd_critical() {
  local raw_file="$1"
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
    | select($score >= 9.0)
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
  ' "$raw_file" 2>/dev/null || true
}

# Source A1: NVD API 2.0 — Tight last-4-days window (resultsPerPage=2000 prevents oldest-first truncation!)
if curl -fsSL --max-time 25 -A "secnotes-feed-fetcher/1.0" \
    "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${NVD_RECENT_START}&pubEndDate=${NVD_END}&resultsPerPage=2000" \
    -o "$TMP_DIR/nvd_recent.json" 2>/dev/null; then
  parse_nvd_critical "$TMP_DIR/nvd_recent.json" >> "$CRIT_NDJSON"
fi

# Source A2: NVD API 2.0 — Recently modified/re-scored CRITICAL CVEs in last 3 days (catches Dell/vendor CVEs scored after initial reserve!)
if curl -fsSL --max-time 25 -A "secnotes-feed-fetcher/1.0" \
    "https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=${NVD_MOD_START}&lastModEndDate=${NVD_END}&cvssV3Severity=CRITICAL&resultsPerPage=500" \
    -o "$TMP_DIR/nvd_mod.json" 2>/dev/null; then
  parse_nvd_critical "$TMP_DIR/nvd_mod.json" >> "$CRIT_NDJSON"
fi

# Source A3: NVD API 2.0 — Deeper 14-day window (resultsPerPage=500)
if curl -fsSL --max-time 25 -A "secnotes-feed-fetcher/1.0" \
    "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${NVD_START}&pubEndDate=${NVD_RECENT_START}&cvssV3Severity=CRITICAL&resultsPerPage=500" \
    -o "$TMP_DIR/nvd_older.json" 2>/dev/null; then
  parse_nvd_critical "$TMP_DIR/nvd_older.json" >> "$CRIT_NDJSON"
fi

# Source B: ENISA EUVD Critical Vulnerabilities (CVSS 9.0–10.0, covers CVSS v3 + v4 + fast CNA records like Dell/Broadcom/Cisco!)
for euvd_crit_url in \
  "https://euvdservices.enisa.europa.eu/api/search?fromScore=9.0&toScore=10&fromDate=${EUVD_START}&size=100" \
  "https://euvdservices.enisa.europa.eu/api/criticalvulnerabilities"; do
  if curl -fsSL --max-time 20 -A "secnotes-feed-fetcher/1.0" -H "Accept: application/json" "$euvd_crit_url" -o "$TMP_DIR/euvd_crit.json" 2>/dev/null; then
    jq -c "${JQ_PARSE_EUVD_DATE}"'
      (if type == "array" then . elif (.items | type) == "array" then .items else [] end)
      | .[]
      | ((.baseScore // 0) | tonumber? // 0) as $score
      | select($score >= 9.0)
      | (
          .cveId
          // (
            ((.aliases // "") | if type == "array" then join("\n") else tostring end)
            | capture("(?<c>CVE-[0-9]{4}-[0-9]{4,7})")?.c
          )
          // .id
          // ""
        ) as $id
      | select($id != "")
      | ((.datePublished | parse_euvd_date) as $pIso | (if $pIso != "" then $pIso else (.dateUpdated | parse_euvd_date) end)) as $pub
      | select($pub != "")
      | {
          cveID: $id,
          cvssScore: $score,
          cvssVector: (.baseScoreVector // .vectorString // ""),
          publishedAt: $pub,
          date: ($pub[0:10]),
          vendor: ((.enisaIdVendor // [])[0].vendor.name // ""),
          product: ((.enisaIdProduct // [])[0].product.name // ""),
          summary: (.description // ""),
          source: "ENISA EUVD",
          url: (if ($id | startswith("CVE-")) then ("https://nvd.nist.gov/vuln/detail/" + $id) else ("https://euvd.enisa.europa.eu/vulnerability/" + (.id // $id)) end),
          advisoryUrl: (if (.id // "") != "" then ("https://euvd.enisa.europa.eu/vulnerability/" + .id) else "" end),
          cwes: []
        }
    ' "$TMP_DIR/euvd_crit.json" >> "$CRIT_NDJSON" 2>/dev/null || true
    break
  fi
done

# Source C: CIRCL Vulnerability-Lookup (modern multi-source API covering CVE, GHSA, EUVD, PYSEC, RUSTSEC, GO, JVNDB & GCVE!)
for circl_url in \
  "https://vulnerability.circl.lu/api/vulnerability/last?per_page=100" \
  "https://cve.circl.lu/api/last/100"; do
  if curl -fsSL --max-time 20 -A "secnotes-feed-fetcher/1.0" -H "Accept: application/json" "$circl_url" -o "$TMP_DIR/circl_last.json" 2>/dev/null; then
    jq -c '
      (if type == "array" then . elif (.data | type) == "array" then .data else [] end)[]
      | (
          .cveMetadata.cveId
          // .id
          // .vulnerability.vulnId
          // ""
        ) as $id
      | select($id != "" and ($id | test("^(CVE|GHSA|EUVD|PYSEC|RUSTSEC|GO|GCVE|JVNDB|GSD|CNVD)-")))
      | (
          [
            (.cvss // 0 | tonumber? // 0),
            (.cvss3 // 0 | tonumber? // 0),
            (.containers.cna.metrics[]?.cvssV3_1.baseScore // 0),
            (.containers.cna.metrics[]?.cvssV3_0.baseScore // 0),
            (.containers.cna.metrics[]?.cvssV4_0.baseScore // 0),
            (.containers.adp[]?.metrics[]?.cvssV3_1.baseScore // 0),
            (.containers.adp[]?.metrics[]?.cvssV4_0.baseScore // 0),
            (.database_specific.cvss.score // 0 | tonumber? // 0)
          ] | max // 0
        ) as $score
      | select($score >= 9.0)
      | ((.cveMetadata.datePublished // .published // .Published // .modified // "") | tostring) as $rawPub
      | ($rawPub | if (. != "" and (test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T") and (test("(Z|[+-][0-9]{2}:[0-9]{2})$") | not))) then . + "Z" else . end) as $pub
      | {
          cveID: $id,
          cvssScore: $score,
          cvssVector: (.containers.cna.metrics[0].cvssV3_1.vectorString // .containers.cna.metrics[0].cvssV4_0.vectorString // .["cvss-vector"] // ""),
          publishedAt: $pub,
          date: ($pub[0:10]),
          vendor: (.containers.cna.affected[0].vendor // .affected[0].package.ecosystem // ""),
          product: (.containers.cna.affected[0].product // .affected[0].package.name // ""),
          summary: ((.containers.cna.descriptions // [] | map(select(.lang == "en" or (.lang // "" | startswith("en")))) | .[0].value) // .summary // .details // ""),
          source: (if ($id | startswith("CVE-")) then "CIRCL" else ("CIRCL " + ($id | split("-")[0])) end),
          url: (if ($id | startswith("CVE-")) then ("https://nvd.nist.gov/vuln/detail/" + $id) else ("https://vulnerability.circl.lu/vuln/" + $id) end),
          advisoryUrl: ("https://vulnerability.circl.lu/vuln/" + $id),
          cwes: []
        }
    ' "$TMP_DIR/circl_last.json" >> "$CRIT_NDJSON" 2>/dev/null || true
    break
  fi
done

# Source D: GitHub Security Advisories API (CVSS >= 9.0 — includes non-CVE GHSA criticals too!)
GH_ADVISORY_URL="https://api.github.com/advisories?severity=critical&per_page=100"
if curl -fsSL --max-time 20 -A "secnotes-feed-fetcher/1.0" -H "Accept: application/vnd.github+json" "$GH_ADVISORY_URL" -o "$TMP_DIR/ghsa_raw.json" 2>/dev/null; then
  jq -c '
    .[]
    | (if (.cve_id // "") != "" then .cve_id else (.ghsa_id // "") end) as $id
    | select($id != "")
    | (
        [
          (.cvss.score // 0),
          (.cvss_severities.cvss_v3.score // 0),
          (.cvss_severities.cvss_v4.score // 0)
        ] | max // 0
      ) as $score
    | select($score >= 9.0)
    | {
        cveID: $id,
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
        url: (if ($id | startswith("CVE-")) then ("https://nvd.nist.gov/vuln/detail/" + $id) else (.html_url // "") end),
        advisoryUrl: (.html_url // ""),
        cwes: ([(.cwes // [])[].cwe_id] | unique)
      }
  ' "$TMP_DIR/ghsa_raw.json" >> "$CRIT_NDJSON" 2>/dev/null || true
fi

if [ -s "$CRIT_NDJSON" ]; then
  jq -s --arg fetched "$NOW_UTC" --arg minDate "$DATE_14D_ISO" --slurpfile kevIds "$TMP_DIR/kev_ids.json" '
    ($kevIds[0] // []) as $kevs
    | map(select((.publishedAt // "") == "" or (.publishedAt >= $minDate)))
    | group_by(.cveID)
    | map(
        sort_by([.cvssScore, (if (.vendor // "") != "" then 1 else 0 end), (.summary | length)]) | reverse as $g
        | ($g[0]) as $best
        | {
            cveID: $best.cveID,
            cvssScore: ([$g[].cvssScore] | max),
            cvssVector: ([$g[].cvssVector | select(. != "")] | .[0] // ""),
            publishedAt: ([$g[].publishedAt | select(. != "")] | max // ""),
            date: ([$g[].date | select(. != "")] | max // ""),
            vendor: ([$g[].vendor | select(. != "" and . != "n/a" and . != "unknown")] | .[0] // ""),
            product: ([$g[].product | select(. != "" and . != "n/a" and . != "unknown")] | .[0] // ""),
            summary: ([$g[].summary | select(. != "")] | max_by(length) // ""),
            source: $best.source,
            sources: ([$g[].source | select(. != "")] | unique),
            url: $best.url,
            advisoryUrl: ([$g[].advisoryUrl? | select(. != null and . != "")] | .[0] // ""),
            cwes: ([$g[].cwes[]?] | unique),
            inKev: (($best.cveID) as $id | ($kevs | index($id)) != null)
          }
      )
    | sort_by([.publishedAt, .cvssScore, .cveID])
    | reverse
    | .[0:120]
    | {
        fetchedAt: $fetched,
        minCvss: 9.0,
        count: length,
        count98: (map(select(.cvssScore >= 9.8)) | length),
        count95: (map(select(.cvssScore >= 9.5)) | length),
        count90to94: (map(select(.cvssScore >= 9.0 and .cvssScore < 9.5)) | length),
        sources: ([.[].sources[]] | unique),
        cves: .
      }
  ' "$CRIT_NDJSON" > "$DATA_DIR/critical_cves.json"
  echo "[+] Saved $(jq '.count' "$DATA_DIR/critical_cves.json") CVSS >= 9.0 vulns ($(jq '.count98' "$DATA_DIR/critical_cves.json") are 9.8+, $(jq '.count90to94' "$DATA_DIR/critical_cves.json") are 9.0-9.4; sources: $(jq -r '.sources | join(", ")' "$DATA_DIR/critical_cves.json")) to $DATA_DIR/critical_cves.json"
else
  echo "[!] Warning: Failed to fetch CVSS >= 9.0 vulns; keeping existing data if present."
  [ -f "$DATA_DIR/critical_cves.json" ] || echo '{"fetchedAt":"","minCvss":9.0,"count":0,"count98":0,"count95":0,"sources":[],"cves":[]}' > "$DATA_DIR/critical_cves.json"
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
# 5. Multi-Source Advisories: Direct Vendor PSIRTs (19) + National/Zero-Day CERTs
#    Vendors: Cisco, Fortinet, Palo Alto, SonicWall, Juniper, Citrix, Ivanti, Ubiquiti,
#             Microsoft MSRC, Veeam, Cloudflare, AWS, Google Cloud, HPE, Red Hat, Oracle,
#             Okta, QNAP, Synology
#    CERTs/Zero-Day: NCSC NZ, CISA Advisories, Zero Day Initiative (ZDI), CERT-FR
# ============================================================================
echo "[*] Fetching 19 Vendor PSIRT & 4 CERT Advisory feeds (Cisco, Fortinet, Palo Alto, Microsoft MSRC, Veeam, Cloudflare, AWS, GCP, HPE, Red Hat, Oracle, Okta, QNAP, Synology + CISA/ZDI/NCSC/CERT-FR)..."
NCSC_NDJSON="$TMP_DIR/ncsc_nz.ndjson"
: > "$NCSC_NDJSON"

# 5a. NCSC New Zealand Alerts
if curl -fsSL --max-time 15 -A "Mozilla/5.0 (compatible; secnotes-feed-fetcher/1.0)" "https://www.ncsc.govt.nz/alerts/" -o "$TMP_DIR/ncsc_alerts.html" 2>/dev/null; then
  tr '\r\n' '  ' < "$TMP_DIR/ncsc_alerts.html" \
    | grep -oE '<a[^>]+href="/alerts/[^"#?]+/"[^>]*>[^<]{8,220}</a>' \
    | awk 'NR <= 10' \
    | while IFS= read -r anchor; do
        href="$(printf '%s' "$anchor" | sed -n 's/.*href="\([^"]*\)".*/\1/p')"
        title="$(printf '%s' "$anchor" | sed -n 's/.*>\([^<]*\)<\/a>.*/\1/p' | sed 's/&amp;/\&/g; s/&#039;/'"'"'/g; s/&quot;/"/g; s/^[[:space:]]*//; s/[[:space:]]*$//')"
        [ -z "$href" ] && continue
        [ -z "$title" ] && continue
        cve_id="$(printf '%s %s' "$title" "$href" | grep -oE 'CVE-[0-9]{4}-[0-9]{4,7}' | head -n 1 || true)"
        slug="$(printf '%s' "$href" | sed 's|^/alerts/||; s|/$||')"
        jq -nc \
          --arg id "NCSC-NZ-${slug}" \
          --arg src "NCSC NZ" \
          --arg kind "cert" \
          --arg title "$title" \
          --arg cveID "$cve_id" \
          --arg date "$(date -u +"%Y-%m-%d")" \
          --arg pub "$NOW_UTC" \
          --arg url "https://www.ncsc.govt.nz${href}" \
          '{
            id: $id,
            advisorySource: $src,
            advisoryKind: $kind,
            title: $title,
            cveID: $cveID,
            vendorProject: "",
            product: "",
            date: $date,
            publishedAt: $pub,
            isFresh48h: true,
            summary: ("NCSC NZ Advisory: " + $title),
            url: $url
          }'
      done >> "$NCSC_NDJSON" || true
fi

# Clean HTML/CDATA/entities from RSS & Atom XML fields (decode entities BEFORE stripping tags!)
# Uses ASCII "|" as a block separator so field extraction works under any locale.
clean_xml_text() {
  sed -E \
    -e 's/<!\[CDATA\[//g' \
    -e 's/\]\]>//g' \
    -e 's/&amp;/\&/g' \
    -e 's/&amp;/\&/g' \
    -e 's/&lt;/</g' \
    -e 's/&gt;/>/g' \
    -e 's/&quot;/"/g' \
    -e "s/(&#039;|&#39;|&#x27;|&apos;|&rsquo;|&lsquo;)/'/g" \
    -e 's/(&ldquo;|&rdquo;)/"/g' \
    -e 's/(&nbsp;|&#160;)/ /g' \
    -e 's/(&mdash;|&#8212;|&ndash;|&#8211;)/ - /g' \
    -e 's/<\/(p|li|h[1-6]|div|tr|td|th|dd|dt)>/ | /gi' \
    -e 's/<br[[:space:]]*\/?>/ | /gi' \
    -e 's/<[^>]*>//g' \
    -e 's/Expand All[[:space:]]*\+//gi' \
    -e 's/Collapse All[[:space:]]*-//gi' \
    -e 's/[[:space:]]+/ /g' \
    -e 's/( \| )+/ | /g' \
    -e 's/^[[:space:]|-]+//; s/[[:space:]|-]+$//'
}

# Helper to pull RSS 2.0 / Atom advisory feeds (Vendor PSIRTs & CERTs) fail-safely
parse_advisory_rss() {
  local src_label="$1"
  local feed_url="$2"
  local max_items="${3:-6}"
  local adv_kind="${4:-cert}"
  local vendor_name="${5:-}"
  local title_filter="${6:-}"
  local xml_file="$TMP_DIR/adv_feed.xml"
  if ! curl -fsSL --max-time 15 -L -A "Mozilla/5.0 (compatible; secnotes-feed-fetcher/1.0)" "$feed_url" -o "$xml_file" 2>/dev/null; then
    echo "[!] Advisory feed unreachable (${src_label}); skipping cleanly." >&2
    return 0
  fi
  # Drain full stream in awk without early exit so sed never emits Broken pipe on large XML feeds
  tr '\r\n' '  ' < "$xml_file" \
    | sed 's/<item[^>]*>/\n<item>/g; s/<entry[^>]*>/\n<item>/g' \
    | awk -v max="$((max_items * 3))" '/^<item>/{if (c < max) { print; c++ }}' \
    | {
      kept=0
      while IFS= read -r item; do
        [ "$kept" -ge "$max_items" ] && continue
        raw_title="$(printf '%s' "$item" | sed -n 's/.*<title[^>]*>\(.*\)<\/title>.*/\1/p' | head -n 1)"
        title="$(printf '%s' "$raw_title" | clean_xml_text | cut -c1-200)"
        [ -z "$title" ] && continue
        if [ -n "$title_filter" ] && ! printf '%s' "$title" | grep -qiE "$title_filter"; then
          continue
        fi

        link="$(printf '%s' "$item" | sed -n 's/.*<link[^>]*>\([^<]*\)<\/link>.*/\1/p' | sed 's/<!\[CDATA\[//g; s/\]\]>//g; s/^[[:space:]]*//; s/[[:space:]]*$//' | head -n 1)"
        if [ -z "$link" ]; then
          link="$(printf '%s' "$item" | sed -n 's/.*<link[^>]*href=["'\'']\([^"'\'']*\)["'\''].*/\1/p' | head -n 1)"
        fi
        [ -z "$link" ] && continue

        pubdate="$(printf '%s' "$item" | sed -n 's/.*<pubDate[^>]*>\([^<]*\)<\/pubDate>.*/\1/p' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | head -n 1)"
        if [ -z "$pubdate" ]; then
          pubdate="$(printf '%s' "$item" | sed -n 's/.*<published[^>]*>\([^<]*\)<\/published>.*/\1/p' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | head -n 1)"
        fi
        if [ -z "$pubdate" ]; then
          pubdate="$(printf '%s' "$item" | sed -n 's/.*<updated[^>]*>\([^<]*\)<\/updated>.*/\1/p' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | head -n 1)"
        fi
        if [ -z "$pubdate" ]; then
          pubdate="$(printf '%s' "$item" | sed -n 's/.*<dc:date[^>]*>\([^<]*\)<\/dc:date>.*/\1/p' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | head -n 1)"
        fi

        iso_date="$(date -u -d "$pubdate" +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "")"
        [ -z "$iso_date" ] && continue
        short_date="${iso_date:0:10}"

        # Extract full description / summary / content before truncating so CVE & CISA fields aren't lost
        raw_desc="$(printf '%s' "$item" | sed -n 's/.*<description[^>]*>\(.*\)<\/description>.*/\1/p' | head -n 1)"
        if [ -z "$raw_desc" ]; then
          raw_desc="$(printf '%s' "$item" | sed -n 's/.*<summary[^>]*>\(.*\)<\/summary>.*/\1/p' | head -n 1)"
        fi
        if [ -z "$raw_desc" ]; then
          raw_desc="$(printf '%s' "$item" | sed -n 's/.*<content[^>]*>\(.*\)<\/content>.*/\1/p' | head -n 1)"
        fi
        full_desc="$(printf '%s' "$raw_desc" | cut -c1-8000 | clean_xml_text)"

        # Extract CVE ID and/or Non-CVE vulnerability ID (GHSA, EUVD, PYSEC, RUSTSEC, GO, JVNDB, GCVE, ZDI, USN, DSA, RHSA, ICSA, WID-SEC)
        cve_id="$(printf '%s %s %s' "$title" "$full_desc" "$link" | grep -oE 'CVE-[0-9]{4}-[0-9]{4,7}' | head -n 1 || true)"
        alt_vuln_id="$(printf '%s %s %s' "$title" "$full_desc" "$link" | grep -oE '(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|EUVD-[0-9]{4}-[0-9]{4,7}|PYSEC-[0-9]{4}-[0-9]{1,6}|RUSTSEC-[0-9]{4}-[0-9]{4}|GO-[0-9]{4}-[0-9]{4}|JVNDB-[0-9]{4}-[0-9]{5,7}|GCVE-[0-9]+-[0-9]{4}-[0-9]+|ZDI-[0-9]{2}-[0-9]{3,5}|USN-[0-9]{4,6}-[0-9]+|DSA-[0-9]{4,6}-[0-9]+|RHSA-[0-9]{4}:[0-9]{4,6}|ICS[M]?A-[0-9]{2}-[0-9]{3}-[0-9]+|WID-SEC-[0-9]{4}-[0-9]+)' | head -n 1 || true)"

        item_vendor="$vendor_name"
        item_product=""
        if [ -n "$vendor_name" ]; then
          item_product="${src_label} Advisory"
        fi
        item_cvss=""
        item_subtype=""
        summary="$full_desc"

        # Smart structured extraction for CISA Advisories (ICS HTML Table + List + Cybersecurity Alerts)
        if [ "$src_label" = "CISA ADV" ]; then
          if printf '%s %s' "$link" "$title" | grep -qiE 'ics-advisories|ics-medical-advisories|icsa-|icsma-'; then
            item_subtype="ics"
          else
            item_subtype="cyber"
          fi

          # 1) CISA ICS HTML Table row format: "... | v3 9.8 | Vendor Name | Equipment Name | ..."
          cisa_tbl_row="$(printf '%s' "$full_desc" | sed -nE 's/.*\|[[:space:]]*v[34](\.[01])?[[:space:]]+(10\.0|[0-9]\.[0-9])[[:space:]]*\|[[:space:]]*([^|]+)[[:space:]]*\|[[:space:]]*([^|]+).*/\2\t\3\t\4/p' | head -n 1)"
          cisa_cvss=""
          cisa_vendor=""
          cisa_equip=""
          if [ -n "$cisa_tbl_row" ]; then
            cisa_cvss="$(printf '%s' "$cisa_tbl_row" | cut -f1)"
            cisa_vendor="$(printf '%s' "$cisa_tbl_row" | cut -f2 | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | cut -c1-60)"
            cisa_equip="$(printf '%s' "$cisa_tbl_row" | cut -f3 | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | cut -c1-80)"
          fi

          # 2) Fallback CVSS extraction (handles both "v3 9.8" and "CVSS v3.1 9.8")
          if [ -z "$cisa_cvss" ]; then
            cisa_cvss="$(printf '%s' "$full_desc" | grep -oE '(CVSS[[:space:]]*)?v[34](\.[01])?[[:space:]:]+(10\.0|[0-9]\.[0-9])' | grep -oE '(10\.0|[0-9]\.[0-9])$' | head -n 1 || true)"
          fi
          [ -n "$cisa_cvss" ] && item_cvss="$cisa_cvss"

          # 3) Fallback Vendor/Equipment from bullet-list format (only when table row didn't match)
          cisa_exec="$(printf '%s' "$full_desc" | sed -E 's/.*EXECUTIVE SUMMARY//i; s/2\.[[:space:]]*RISK EVALUATION.*//i')"
          [ -z "$cisa_exec" ] && cisa_exec="$full_desc"
          if [ -z "$cisa_vendor" ]; then
            cand_v="$(printf '%s' "$cisa_exec" | sed -nE 's/.*Vendors?:[[:space:]]*([^|;]+).*/\1/p' | sed 's/^[[:space:]:|-]*//; s/[[:space:]:|-]*$//' | cut -c1-60)"
            if [ -n "$cand_v" ] && ! printf '%s' "$cand_v" | grep -qiE '^(equipment|cvss|vulnerabilit|fix|update|none)$'; then
              cisa_vendor="$cand_v"
            fi
          fi
          if [ -z "$cisa_equip" ]; then
            cand_e="$(printf '%s' "$cisa_exec" | sed -nE 's/.*Equipment:[[:space:]]*([^|;]+).*/\1/p' | sed 's/^[[:space:]:|-]*//; s/[[:space:]:|-]*$//' | cut -c1-80)"
            if [ -n "$cand_e" ] && ! printf '%s' "$cand_e" | grep -qiE '^(vulnerabilit|cvss|vendor|none)$'; then
              cisa_equip="$cand_e"
            fi
          fi

          cisa_attn="$(printf '%s' "$cisa_exec" | sed -nE 's/.*ATTENTION:[[:space:]]*([^|;]+).*/\1/p' | sed 's/^[[:space:]:|-]*//; s/[[:space:]:|-]*$//' | cut -c1-100)"
          cisa_vuln="$(printf '%s' "$cisa_exec" | sed -nE 's/.*Vulnerabilit(y|ies):[[:space:]]*([^|;]+).*/\2/p' | sed 's/^[[:space:]:|-]*//; s/[[:space:]:|-]*$//' | cut -c1-120)"
          if printf '%s' "$cisa_vuln" | grep -qiE '^(expand|collapse|cve-[0-9]|none)$'; then cisa_vuln=""; fi
          cisa_risk="$(printf '%s' "$full_desc" | sed -nE 's/.*2\.[[:space:]]*RISK EVALUATION[[:space:]|:-]*([^|]+).*/\1/p' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | cut -c1-200)"

          if [ -n "$cisa_vendor" ]; then item_vendor="$cisa_vendor"; fi
          if [ -n "$cisa_equip" ]; then item_product="$cisa_equip"; fi

          if [ -n "$cisa_risk" ] || [ -n "$cisa_attn" ] || [ -n "$cisa_vuln" ]; then
            parts=""
            [ -n "$cisa_risk" ] && parts="${cisa_risk}"
            if [ -n "$cisa_vuln" ]; then
              parts="${parts:+${parts} · }Vulns: ${cisa_vuln}"
            fi
            if [ -n "$cisa_attn" ]; then
              parts="${parts:+${parts} · }${cisa_attn}"
            fi
            summary="$parts"
          else
            # Strip CISA Drupal boilerplate prefixes for general Cybersecurity Advisories
            summary="$(printf '%s' "$full_desc" | sed -E \
              -e 's/^(View CSAF[[:space:]|-]*)+//i' \
              -e 's/^[0-9]+\.[[:space:]]*EXECUTIVE SUMMARY[[:space:]|:-]*//i' \
              -e 's/^Summary[[:space:]|:-]*//i' \
              -e 's/^Overview[[:space:]|:-]*//i' \
              -e 's/^[[:space:]|-]+//')"
          fi
        fi

        # Extract CVSS from vendor advisory descriptions if present and not already set
        if [ -z "$item_cvss" ]; then
          cand_cvss="$(printf '%s' "$full_desc" | sed -E 's/CVSS[[:space:]]*v?[0-9]+(\.[0-9]+)?/CVSS_SCORE /gi' | grep -oE 'CVSS_SCORE[^0-9]{0,24}(10\.0|[0-9]\.[0-9])' | grep -oE '(10\.0|[0-9]\.[0-9])$' | head -n 1 || true)"
          [ -n "$cand_cvss" ] && item_cvss="$cand_cvss"
        fi

        # Replace ASCII block separators with clean middots and truncate cleanly at word boundary
        summary="$(printf '%s' "${summary:-$title}" | sed -E 's/[[:space:]]*\|[[:space:]]*/ · /g; s/[[:space:]]+/ /g; s/^[[:space:]·-]+//; s/[[:space:]·-]+$//')"
        if [ "${#summary}" -gt 235 ]; then
          summary="$(printf '%s' "$summary" | cut -c1-232 | sed -E 's/[[:space:]][^[:space:]]*$//')…"
        fi

        fresh="false"
        if [ "$short_date" \> "$CUTOFF_48H" ] || [ "$short_date" = "$CUTOFF_48H" ]; then fresh="true"; fi
        kept=$((kept + 1))

        jq -nc \
          --arg id "${src_label}-${short_date}-$(printf '%s' "$link" | cksum | awk '{print $1}')" \
          --arg src "$src_label" \
          --arg kind "$adv_kind" \
          --arg subtype "$item_subtype" \
          --arg vendor "$item_vendor" \
          --arg product "$item_product" \
          --arg cvss "$item_cvss" \
          --arg title "$title" \
          --arg cveID "$cve_id" \
          --arg altVulnId "$alt_vuln_id" \
          --arg date "$short_date" \
          --arg pub "$iso_date" \
          --argjson fresh "$fresh" \
          --arg summary "${summary:-$title}" \
          --arg url "$link" \
          '{
            id: $id,
            advisorySource: $src,
            advisoryKind: $kind,
            advisorySubType: $subtype,
            title: $title,
            cveID: $cveID,
            altVulnId: $altVulnId,
            cvssScore: (if $cvss != "" then ($cvss | tonumber? // 0) else 0 end),
            vendorProject: $vendor,
            product: $product,
            date: $date,
            publishedAt: $pub,
            isFresh48h: $fresh,
            summary: $summary,
            url: $url
          }'
      done
    }
}

# 5b. Direct Network, Cloud, Enterprise & Distro Vendor PSIRT Feeds (21 official feeds, all fail-safe!)
# Network / Edge / Firewall / VPN
parse_advisory_rss "Cisco PSIRT" "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml" 5 "vendor" "Cisco" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Fortinet PSIRT" "https://filestore.fortinet.com/fortiguard/rss/ir.xml" 5 "vendor" "Fortinet" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Palo Alto" "https://security.paloaltonetworks.com/rss.xml" 5 "vendor" "Palo Alto Networks" >> "$NCSC_NDJSON" || true
parse_advisory_rss "SonicWall PSIRT" "https://psirtapi.global.sonicwall.com/api/v1/feed/rss.xml" 4 "vendor" "SonicWall" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Juniper PSIRT" "https://supportportal.juniper.net/knowledgerss?type=Security" 4 "vendor" "Juniper" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Citrix" "https://support.citrix.com/feed/products/all/securitybulletins.rss" 4 "vendor" "Citrix" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Ivanti" "https://www.ivanti.com/blog/topics/security-advisory/rss" 4 "vendor" "Ivanti" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Ubiquiti" "https://community.ui.com/rss/releases/Security/f3f45fa2-1784-4594-b48d-28baf317b208" 4 "vendor" "Ubiquiti" >> "$NCSC_NDJSON" || true

# Enterprise, Cloud, Identity, Backup, NAS & Linux Distros
parse_advisory_rss "Microsoft MSRC" "https://api.msrc.microsoft.com/update-guide/rss" 5 "vendor" "Microsoft" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Veeam" "https://www.veeam.com/services/open/kb/security-feed" 5 "vendor" "Veeam" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Cloudflare" "https://blog.cloudflare.com/tag/security/rss/" 4 "vendor" "Cloudflare" >> "$NCSC_NDJSON" || true
parse_advisory_rss "AWS Security" "https://aws.amazon.com/security/security-bulletins/feed" 5 "vendor" "AWS" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Google Cloud" "https://cloud.google.com/feeds/google-cloud-security-bulletins.xml" 5 "vendor" "Google Cloud" >> "$NCSC_NDJSON" || true
parse_advisory_rss "HPE Security" "https://support.hpe.com/hpesc/public/api/document/sec_bull_rss_feed" 4 "vendor" "HPE" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Red Hat RHSA" "https://access.redhat.com/security/data/metrics/rhsa.rss" 4 "vendor" "Red Hat" "(Critical|Important)" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Oracle CSAF" "https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml" 4 "vendor" "Oracle" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Okta Trust" "https://feeds.feedburner.com/OktaTrustRSS" 4 "vendor" "Okta" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Ubuntu USN" "https://ubuntu.com/security/notices/rss.xml" 4 "vendor" "Ubuntu" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Debian DSA" "https://www.debian.org/security/dsa-long" 4 "vendor" "Debian" >> "$NCSC_NDJSON" || true
parse_advisory_rss "QNAP PSIRT" "https://www.qnap.com/en/security-advisory/feed" 4 "vendor" "QNAP" >> "$NCSC_NDJSON" || true
parse_advisory_rss "Synology PSIRT" "https://www.synology.com/api/rssfeed/security/en-global" 4 "vendor" "Synology" >> "$NCSC_NDJSON" || true

# 5c. National CERTs, Zero-Day & CIRCL-Monitored Non-CVE Vulnerability Authorities
parse_advisory_rss "CISA ADV" "https://www.cisa.gov/cybersecurity-advisories/all.xml" 8 "cert" "" >> "$NCSC_NDJSON" || true
parse_advisory_rss "ZDI" "https://www.zerodayinitiative.com/rss/published/" 5 "cert" "" >> "$NCSC_NDJSON" || true
parse_advisory_rss "CERT-EU" "https://cert.europa.eu/publications/security-advisories-rss" 5 "cert" "" >> "$NCSC_NDJSON" || true
parse_advisory_rss "CERT-FR" "https://www.cert.ssi.gouv.fr/alerte/feed/" 4 "cert" "" >> "$NCSC_NDJSON" || true
parse_advisory_rss "CERT-Bund" "https://vulnerability.circl.lu/recent/csaf_certbund.atom" 5 "cert" "" >> "$NCSC_NDJSON" || true
parse_advisory_rss "JVNDB" "https://vulnerability.circl.lu/recent/jvndb.atom" 4 "cert" "" >> "$NCSC_NDJSON" || true
parse_advisory_rss "PYSEC" "https://vulnerability.circl.lu/recent/pysec.atom" 4 "cert" "Python" >> "$NCSC_NDJSON" || true
parse_advisory_rss "RustSec" "https://rustsec.org/feed.xml" 3 "cert" "Rust" >> "$NCSC_NDJSON" || true

if [ -s "$NCSC_NDJSON" ]; then
  # Deduplicate advisories by URL, enforce 30-day recency window, cap per-source at 5 so no single vendor floods the radar, and skip CVEs already in top KEV
  jq -s --arg fetched "$NOW_UTC" --arg cutoff30 "$CUTOFF_30D_ISO" --slurpfile kevFile "$DATA_DIR/kev.json" '
    ([$kevFile[0].vulnerabilities[]?.cveID | select(. != null and . != "")]) as $topKevIds
    | unique_by(.url)
    | map(select((.publishedAt // "") != "" and (.publishedAt >= $cutoff30)))
    | map(select((.cveID // "") as $cid | $cid == "" or (($topKevIds | index($cid)) == null)))
    | group_by(.advisorySource)
    | map(sort_by(.publishedAt) | reverse | .[0:5])
    | add // []
    | sort_by(.publishedAt)
    | reverse
    | .[0:75]
    | {
        fetchedAt: $fetched,
        sources: ([.[].advisorySource] | unique),
        vendorCount: (map(select(.advisoryKind == "vendor")) | length),
        certCount: (map(select(.advisoryKind != "vendor")) | length),
        alerts: .
      }
  ' "$NCSC_NDJSON" > "$DATA_DIR/ncsc_nz.json"
  echo "[+] Saved $(jq '.alerts | length' "$DATA_DIR/ncsc_nz.json") deduplicated advisories ($(jq '.vendorCount' "$DATA_DIR/ncsc_nz.json") vendor PSIRTs + $(jq '.certCount' "$DATA_DIR/ncsc_nz.json") CERT/Non-CVE; sources: $(jq -r '.sources | join(", ")' "$DATA_DIR/ncsc_nz.json")) to $DATA_DIR/ncsc_nz.json"
  jq -r '[.alerts[] | select(.advisorySource == "CISA ADV")][0:2][] | "    [CISA sample] \(.advisorySubType // "adv") | vendor=\(.vendorProject) | prod=\(.product) | cvss=\(.cvssScore) | cve=\(.cveID) | \(.summary[0:120])"' "$DATA_DIR/ncsc_nz.json" 2>/dev/null || true
else
  echo "[!] Warning: Advisory feeds unreachable here; keeping existing $DATA_DIR/ncsc_nz.json"
  [ -f "$DATA_DIR/ncsc_nz.json" ] || echo '{"fetchedAt":"","sources":[],"vendorCount":0,"certCount":0,"alerts":[]}' > "$DATA_DIR/ncsc_nz.json"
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

# ============================================================================
# 7. Unified Radar Snapshot for Dynamic Curated RSS Feeds (static/radar-feed.json)
#    Powers Cloudflare Worker GET /rss?silence=<token>&minCvss=9.8&include=all
# ============================================================================
mkdir -p static
if jq -n \
  --arg generated "$NOW_UTC" \
  --slurpfile kev "$DATA_DIR/kev.json" \
  --slurpfile adv "$DATA_DIR/ncsc_nz.json" \
  --slurpfile crit "$DATA_DIR/critical_cves.json" '
  [
    ($kev[0].vulnerabilities // [] | .[0:45][] | {
      id: (.cveID // ""),
      kind: "kev",
      source: ((.kevSources // ["CISA KEV"]) | join(", ")),
      title: ((.cveID // "") + " — " + (.vendorProject // "") + " " + (.product // "") + ": " + (.vulnerabilityName // "")),
      summary: (.shortDescription // ""),
      vendor: (.vendorProject // ""),
      product: (.product // ""),
      cvssScore: 0,
      inKev: true,
      publishedAt: (if ((.dateAdded // "") | length) == 10 then (.dateAdded + "T12:00:00Z") else $generated end),
      url: (if ((.cveID // "") | startswith("CVE-")) then ("https://adster283.github.io/cve/?id=" + .cveID) else (.url // "https://adster283.github.io/") end)
    }),
    ($adv[0].alerts // [] | .[0:75][] | {
      id: (if (.cveID // "") != "" then .cveID elif (.altVulnId // "") != "" then .altVulnId else (.id // "") end),
      kind: (if (.advisoryKind // "cert") == "vendor" then "vendor" else "cert" end),
      source: (.advisorySource // "Advisory"),
      title: (
        "[" + (.advisorySource // "Advisory") + "] " +
        (if (.cveID // "") != "" then (.cveID + " — ") elif (.altVulnId // "") != "" then (.altVulnId + " — ") else "" end) +
        (.title // "")
      ),
      summary: (.summary // ""),
      vendor: (.vendorProject // ""),
      product: (.product // ""),
      cvssScore: (.cvssScore // 0),
      inKev: false,
      publishedAt: (.publishedAt // (if ((.date // "") | length) == 10 then (.date + "T12:00:00Z") else $generated end)),
      url: (.url // "https://adster283.github.io/")
    }),
    ($crit[0].cves // [] | .[0:100][] | {
      id: (.cveID // ""),
      kind: "cve",
      source: (.source // "NVD"),
      title: ((.cveID // "") + " (CVSS " + ((.cvssScore // 0) | tostring) + ")" + (if (.vendor // "") != "" then (" — " + .vendor + (if (.product // "") != "" then (" " + .product) else "" end)) else "" end)),
      summary: (.summary // ""),
      vendor: (.vendor // ""),
      product: (.product // ""),
      cvssScore: (.cvssScore // 0),
      inKev: (.inKev // false),
      publishedAt: (.publishedAt // (if ((.date // "") | length) == 10 then (.date + "T12:00:00Z") else $generated end)),
      url: (if ((.cveID // "") | startswith("CVE-")) then ("https://adster283.github.io/cve/?id=" + .cveID) else (.advisoryUrl // .url // "https://adster283.github.io/") end)
    })
  ]
  | map(select(.id != ""))
  | sort_by(.publishedAt)
  | reverse
  | { generatedAt: $generated, count: length, items: . }
' > static/radar-feed.json 2>/dev/null; then
  echo "[+] Built unified radar RSS feed snapshot ($(jq '.count' static/radar-feed.json) items) at static/radar-feed.json"
else
  echo "[!] Warning: Could not build static/radar-feed.json; writing empty fallback."
  echo '{"generatedAt":"","count":0,"items":[]}' > static/radar-feed.json
fi
