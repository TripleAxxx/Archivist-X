#!/bin/bash

# Archivist-X: Advanced Attack Surface Discovery from Historical Data
# Requirements: waybackurls, gau, httpx, unfurl, anew

# Color coding for better UX
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

if [ -z "$1" ]; then
    echo -e "${RED}Usage: $0 <target.com>${NC}"
    exit 1
fi

TARGET="$1"
OUT_DIR="results_$TARGET"
mkdir -p "$OUT_DIR"
ALL_URLS="$OUT_DIR/all_urls_raw.txt"

echo -e "${BLUE}[*] Phase 1: Aggregating Historical Data (Wayback + GAU)${NC}"
# Use both waybackurls and gau for better coverage
echo "$TARGET" | waybackurls > "$ALL_URLS"
echo "$TARGET" | gau --subs >> "$ALL_URLS"
# Sort and unique in-place to keep it efficient
sort -u "$ALL_URLS" -o "$ALL_URLS"

URL_COUNT=$(wc -l < "$ALL_URLS")
echo -e "${GREEN}[+] Aggregated $URL_COUNT unique historical URLs.${NC}"

# --- Discovery Modules ---

# 1. SENSITIVE FILE DISCOVERY
# Expanded extensions: .env, .git, .action, .do, .yaml, .pem, .key, etc.
echo -e "${BLUE}[*] Phase 2: Hunting for High-Value Files...${NC}"
grep -E '\.(env|config|bak|sql|zip|tar|gz|7z|rar|log|git|svn|json|xml|yaml|yml|pem|key|crt|pub|sh|bat|exe|bin|do|action|jspa)$' "$ALL_URLS" | sort -u > "$OUT_DIR/potential_leaks.txt"

# 2. API & ENDPOINT MAPPING
echo -e "${BLUE}[*] Phase 3: Mapping API Surface & Documentation...${NC}"
grep -E '(api|v1|v2|v3|graphql|swagger|rest|soap|wsdl|json-rpc)' "$ALL_URLS" | sort -u > "$OUT_DIR/api_endpoints.txt"

# 3. JAVASCRIPT ANALYSIS (Potential Secrets/Routes)
echo -e "${BLUE}[*] Phase 4: Segregating JS Assets...${NC}"
grep '\.js$' "$ALL_URLS" | grep -v '\.json' | sort -u > "$OUT_DIR/js_assets.txt"

# 4. PARAMETER MINING (XSS/SQLi/SSRF Targets)
echo -e "${BLUE}[*] Phase 5: Extracting Injection Points...${NC}"
grep '?' "$ALL_URLS" | unfurl format %s://%d%p?%q | sort -u > "$OUT_DIR/param_targets.txt"
# Extract unique keys for wordlists
unfurl keys "$ALL_URLS" | sort -u > "$OUT_DIR/unique_param_names.txt"

# --- LIVE VERIFICATION (The "Efficient" Part) ---

echo -e "${YELLOW}[!] Starting Live Verification (Threads: 50)...${NC}"

# Define a function for httpx to avoid repetition
verify_live() {
    local input=$1
    local output=$2
    local filter_code=$3
    cat "$input" | httpx -silent -threads 50 -mc "$filter_code" -status-code -content-length -title -o "$output"
}

# Live Check: High Value Leaks (We want 200s, but also 403s which might indicate hidden files)
verify_live "$OUT_DIR/potential_leaks.txt" "$OUT_DIR/live_leaks.txt" "200,403"

# Live Check: APIs
verify_live "$OUT_DIR/api_endpoints.txt" "$OUT_DIR/live_apis.txt" "200,201,401,403,405"

# Live Check: JS Files (Check for Tech Stack)
cat "$OUT_DIR/js_assets.txt" | httpx -silent -threads 50 -mc 200 -tech-detect -o "$OUT_DIR/live_js.txt"

# Final Comprehensive Report (Selective)
echo -e "${BLUE}[*] Creating Final Intelligence Report...${NC}"
cat "$ALL_URLS" | httpx -silent -threads 100 -fc 404,500,502 -title -status-code -tech-detect -o "$OUT_DIR/recon_final.txt"

echo -e "---"
echo -e "${GREEN}[+] Scan Complete! Summary of Findings:${NC}"
echo -e "    - Potential Leaks: $(wc -l < "$OUT_DIR/live_leaks.txt" 2>/dev/null || echo 0)"
echo -e "    - API Endpoints: $(wc -l < "$OUT_DIR/live_apis.txt" 2>/dev/null || echo 0)"
echo -e "    - Live JS Files: $(wc -l < "$OUT_DIR/live_js.txt" 2>/dev/null || echo 0)"
echo -e "    - Output Directory: ./${OUT_DIR}"
