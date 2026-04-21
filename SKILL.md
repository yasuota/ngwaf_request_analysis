---
name: waf-fp-analysis
description: Analyze Fastly NG WAF request logs (CVS format) to identify false positives and false negatives, distinguish legitimate blocked traffic from real attacks, and provide actionable tuning recommendations. Use this skill whenever the user uploads WAF log files (.csv), asks about blocked requests, wants to review WAF detections, or asks whether a block was a false positive or a missed attack. 
---

# WAF False Positive / False Negative Analyzer

Analyze Fastly NG WAF request logs to identify False Positives (legitimate traffic incorrectly blocked) and False Negatives (attacks that slipped through), and provide actionable tuning recommendations.

Before starting analysis, confirm the following with the user:
- Customer's business type (what kind of service they run)
- Expected countries of end users
- Response code used when blocking (default is 406)
- Whether Immediate Block is enabled
- Whether Bot Management is enabled

---

## Input Data

### WAF Raw Logs (CSV)

| Field | Description | Purpose |
|---|---|---|
| `timestamp` | Request time (UTC) | Time-series analysis |
| `method` | HTTP method | Matching against rule conditions |
| `uri` | Request path | Matching against rule conditions |
| `remote_ip` | Client IP address | IP cross-referencing |
| `country` | ISO 3166-1 country code | Geographic risk assessment |
| `user_agent` | User-Agent string | Bot detection |
| `response_code` | HTTP status returned by WAF (406 = blocked) | FP detection |
| `signals.id` | Signal identifier key | Signal name |
| `signals.value` | Signal value | Evidence for the signal detection |
| `block_label` | Unique block rule ID | Key for cross-referencing with config JSON |
| `client.as.number` | ASN | Autonomous System Number |
| `client.as.organization` | AS Name | AS organization name |
| `ja3` / `ja4` | TLS fingerprint | Bot and scanner detection (optional) |

### Sample signals Entry

``` signals
{
  "id": "SQLI",
  "value": "msockid='nvOpzp; AND 1=1 OR (<'\">iKO))"
}
```

### WAF Config JSON (2 files required)

| File | Scope | Contents |
|---|---|---|
| `configuration-{corp}.json` | Account-wide | Global rules (corpScope: global) |
| `configuration-{corp}-{workspace}.json` | Workspace-level | Individual rules, custom tags, templates |

**Cross-referencing principle:**
- `block_label` in the WAF request log = `rules[].id` in the WAF config → **Always match by ID (unique and reliable)**
- Once matched, attach `reason` as a human-readable label in the output

---

## Signal Reference

### Attack Signals

| Signal ID | Description | FP Risk |
|---|---|---|
| `LOG4J-JNDI` | Log4Shell (CVE-2021-44228) JNDI injection | Low (almost certainly an attack) |
| `SQLI` | SQL injection | Medium |
| `XSS` | Cross-site scripting | Medium |
| `CMDEXE` | OS command injection | Low–Medium |
| `TRAVERSAL` | Directory traversal | Medium |
| `USERAGENT` | Known attack tool User-Agent | Medium |
| `BACKDOOR` | Web shell or backdoor access attempt | Low |
| `AWS-SSRF` | SSRF attack targeting AWS credentials | Low |
| `CODEINJECTION` | PHP code injection | Low–Medium |
| `INSECURE-AUTH` | Insecure authentication (e.g., JWT None Algorithm) | Medium |
| `NULLBYTE` | Null byte in request (abnormal or potentially malicious) | Medium |
| `OOB-DOMAIN` | Out-of-Band domain (used in penetration testing or vulnerability probing) | Medium |

### Anomaly Signals

| Signal ID | Description | FP Risk |
|---|---|---|
| `ABNORMALPATH` | Path differs before and after normalization (e.g., `/foo/./bar` → `/foo/bar`) | Medium |
| `BHH` | HTTP smuggling attempt (malformed TE/CL headers) | Low |
| `SCANNER` | Known scanner tool detected | Low–Medium |
| `IMPOSTOR` | Impersonating Googlebot or Bingbot | Medium |
| `MALFORMED-DATA` | Request body doesn't match Content-Type (programming error or malicious) | Medium |
| `NO-CONTENT-TYPE` | POST/PUT/PATCH request missing Content-Type header | High (can occur with legitimate clients) |
| `NOUA` | User-Agent header is missing or empty | Medium |
| `PRIVATEFILE` | Access attempt to sensitive files like .htaccess | Low |
| `RESPONSESPLIT` | HTTP response splitting via CRLF injection | Low |
| `NOTUTF8` | Invalid UTF-8 encoding (possible encoding evasion) | Medium |
| `DATACENTER` | Request from a known cloud, hosting, or datacenter network | High (API, CI/CD, VPN, etc.) |
| `BLOCKED` | Indicates the request was blocked (always present in block logs) | — |

### Bot Signals (only relevant when Bot Management is enabled)

| Signal ID | Description | FP Risk |
|---|---|---|
| `BOT-ANALYSIS` | Records that bot analysis was performed — not a detection signal | N/A |
| `VERIFIED-BOT` | Confirmed legitimate bot (e.g., Googlebot) | Not an FP |
| `VERIFIED-BOT.AI-CRAWLER` | AI training crawler (e.g., GPTBot) | Not an FP |
| `VERIFIED-BOT.AI-FETCHER` | AI query fetcher (e.g., OpenAI SearchBot) | Not an FP |
| `SUSPECTED-BOT` | Suspected bot traffic | High (includes legitimate tools and monitoring) |
| `SUSPECTED-BAD-BOT` | Suspected malicious bot | Low–Medium |

### IP Reputation Signals

| Signal ID | Description |
|---|---|
| `SIGSCI-IP` | Known malicious IP from Fastly's threat intelligence |
| `TORNODE` | Tor exit node |
| `SANS` | IP flagged by the SANS Internet Storm Center threat list |

For any signal not listed above, infer its meaning from the signal name and use judgment accordingly.

---

## Reading the Config JSON

### Key Fields in rules[]

| Field | Description |
|---|---|
| `id` | Rule ID — the key used to match against `block_label` |
| `type` | `request` / `rateLimit` / `templatedSignal` / `signal` |
| `enabled` | `false` means the rule is inactive → **potential cause of FN** |
| `corpScope: "global"` | Rule applies across all workspaces in the account |
| `actions[].type` | `block` / `blockImmediate` / `excludeSignal` |
| `reason` | Human-readable label (do not use as a matching key — attach to output as reference only) |
| `rateLimit.threshold` | Requests must exceed this count before blocking kicks in |

### Key Fields in configuredTemplates[]

| Field | Description |
|---|---|
| `detections[].enabled` | `false` → detection template is inactive → **potential cause of FN** |
| `alerts[].action` | `blockImmediate` = block immediately / `info` = log only |

---

## False Positive Detection

1. **Check attack signals and their values**
   - Even if `signals[].value` contains a suspicious payload, use your own knowledge to double-check whether it's a genuine attack
   - Attack signal present + actual payload in `value` → likely a real attack
   - `value` is empty → payload unconfirmed; proceed with caution

2. **Identify the rule that triggered the block**
   - Match `block_label` against `rules[].id` in the config JSON
   - Review `reason`, `conditions`, and `type` to understand the rule's intent

3. **Evaluate request context**
   - `VERIFIED-BOT` signal on a blocked request → clear FP
   - Cross-check against the customer's business and expected user countries
   - Check whether requests from legitimate ISPs in expected countries are being blocked (using AS info)

| Classification | Criteria | Recommended Action |
|---|---|---|
| **Real attack** | Attack payload present in `value` | Keep blocking |
| **FP (confirmed)** | No attack signals, or `VERIFIED-BOT` was blocked | Add to allowlist or remove rule |
| **FP (suspected)** | Attack signal present but request appears legitimate | Investigate further |
| **Gray zone** | Only `DATACENTER` or `SUSPECTED-BOT` signals | Decide based on business requirements |

---

## False Negative Detection

A False Negative is a request in the allow log that should have been blocked — for example, an IP repeatedly sending attack traffic that the WAF failed to catch.

| Classification | Criteria | Recommended Action |
|---|---|---|
| **Confirmed miss** | Attack signal present + `response_code: 200` | Add a block rule immediately |
| **Suspected miss** | Attack signal present but `value` is empty | Investigate further |
| **Below threshold** | Attack signal present but `blockImmediate` not configured | Consider enabling `blockImmediate` |
| **Intentionally allowed** | `VERIFIED-BOT` or `DATACENTER` explicitly permitted | No action needed |

---

## Analysis Steps

1. **Review input files**

2. **Build a rule map from the config JSON**
   - Create a map of `rules[].id` → full rule object from both account and workspace configs
   - List all rules with `enabled: false` separately (FN candidates)

3. **Analyze block logs** (FP detection)
   - Match `block_label` against the rule map
   - Group by presence of attack signals → compile FP candidates

4. **Analyze allow logs** (FN detection)
   - Extract requests tagged with attack or IP reputation signals
   - Check `response_code` to determine if the attack reached the origin
   - Use config JSON to identify why the request was allowed → compile FN candidates

5. **Present recommendations**

---

## Output Format

### Summary
- Analysis period / total request counts (allow / block)
- Block breakdown (real attacks / FP candidates / gray zone)
- Allow breakdown (normal traffic / FN candidates)

### False Positive Candidates
| timestamp | remote_ip / country | method | uri | signals | triggered rule (reason) | classification | recommended action |

### False Negative Candidates
| timestamp | remote_ip / country | method | uri | dangerous signals | detected value | response_code | severity | recommended action |

### Confirmed Attacks
| timestamp | remote_ip / country | method | uri | attack signals | detected value |

### Tuning Recommendations
- **FP remediation**: allowlist candidates, rule exclusion candidates
- **FN remediation**: block rules to add, `blockImmediate` recommendations, disabled rules to re-enable

---

## Notes

- `BOT-ANALYSIS` is a processing record, not an attack detection signal
- `406 Not Acceptable` is the default block response code for Fastly NG WAF
- The `reason` field is a human-readable label — never use it as a matching key; only include it in output as supplementary information
