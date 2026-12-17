# TRACE

**Third-party Risk & Attack-surface Correlation Engine**: an AI-powered external attack surface management (EASM) and supply chain intelligence platform.

TRACE finds what an organisation exposes to the internet and proves each asset is theirs. It predicts hosts that public sources miss, keeps only the CVEs whose real preconditions hold, maps every third party to what it could break, and works out the cheapest set of fixes that removes the most risk. Every finding carries its evidence and a confidence score.

> Built for UC4 of the AU Bank hackathon. The bundled demo uses **Acme Lab**, a fictional organisation on the reserved `.example` domain. Lab scans replay recorded observations through the real engines; nothing in the demo touches the internet.

## What it answers

| Question in the brief | How TRACE answers it |
|---|---|
| What is exposed? | Passive discovery (certificate transparency, DNS) plus an ML model that predicts unseen subdomains |
| What do we depend on? | Third parties from CNAME, MX, SPF, NS and page scripts, with blast-radius simulation |
| What is vulnerable? | CVE Precondition Reasoner: only CVEs whose preconditions hold are reported |
| What has changed? | Snapshot diff between scans: new assets, versions, vendors, CVEs, APIs |
| Where is the greatest risk? | Attack paths from the internet to tagged crown-jewel assets |
| What should we fix first? | Cost-aware optimiser: the cheapest fixes that cut the most modelled risk |

## Results on the Acme Lab benchmark

`python -m benchmark.run` measures every engine against hand-written ground truth (`lab/acme_lab/ground_truth.json`).

| Area | Result |
|---|---|
| Discovery | 21/21 owned hosts found; 86% without the predictor. The predictor found 3 hidden hosts from 20 DNS queries |
| Attribution | Precision 1.00, recall 1.00 over 31 candidates; 10/10 decoys rejected; phishing look-alike flagged |
| Confidence calibration | Expected calibration error 0.037 raw, 0.017 calibrated (leave-one-out) |
| Environment classification | 90% accuracy over 21 hosts (two production sites read as UAT) |
| API inventory | All 7 endpoints found; both shadow APIs flagged |
| Technology detection | 22/22 product and version items correct |
| CVE mapping | Precision 0.29 with plain version matching, 0.83 with TRACE; false positives 12 → 1; recall 1.00 |
| Third parties | 8/8 vendors found; subdomain takeover found |
| Monitoring | 3/3 planted changes detected in scan 2 |
| Remediation | The first 5 fixes (effort 1 each) remove 63% of modelled crown-jewel risk; the full 9-fix plan (effort 10) removes 97% |
| Speed | Full pipeline in 0.04 s (median) for 31 hosts |

The lab is small and was designed by the team, so these numbers show the method works end to end. They are not a claim about accuracy on the open internet. The remaining CVE false positive is real: CVE-2023-25577 depends on whether an endpoint parses multipart forms, which cannot be seen from outside, so TRACE reports it as *Likely* and names the missing evidence.

## Quick start

```bash
pip install -r requirements.txt
python -m benchmark.run              # measures the engines and fits the calibration map
python -m trace_easm serve           # dashboard and API on http://127.0.0.1:8000
```

The server runs lab scan 1 on first start. In the dashboard, **Run next scan** replays scan 2 so you can see change detection.

Command line:

```bash
python -m trace_easm scan --lab 1    # replay lab scan 1 and print the summary
python -m trace_easm scan --lab 2    # replay scan 2 and diff it against scan 1
python -m pytest -q                  # 11 tests
```

Docker:

```bash
docker compose up --build            # http://localhost:8000
```

## Live demo hosting

* **Static demo (free, no server):** the GitHub Pages workflow in `.github/workflows/pages.yml` runs the pipeline and publishes the dashboard with its real output (`python scripts/export_static.py` does the same locally into `site/`). Enable it under *Settings → Pages → Source: GitHub Actions*.
* **Full app with API:** `render.yaml` deploys the Docker image on Render's free tier (*New → Blueprint*). Any Docker host works.

## Scanning a new domain in one line

No code changes or scope file are needed for a new target:

```bash
# Public test site: the owner's page inviting scans turns on the safe active checks
python -m trace_easm scan --domain testphp.vulnweb.com --public-test-site https://docs.invicti.com/appsec/authorized-target-scanning-policy

# Your own domain with written permission (email, ticket id ...)
python -m trace_easm scan --domain example.com --authorised-by "CISO approval email 2026-12-17"

# Any other domain: passive only (certificate transparency and DNS, no probes)
python -m trace_easm scan --domain example.com
```

Several seeds at once: `--domain au.bank.in,aubank.in`. Indian `.bank.in` and `.co.in` names are scoped to the bank's own domain (`au.bank.in`), never the shared suffix.

Live scans are deliberately slow: about 3 seconds between hosts with random jitter, so a production site behind a WAF sees light, irregular traffic. Set `TRACE_PAUSE=10` for an even gentler overnight run.

TRACE builds the scope from the domain (apex, `www`, the host you gave, one crown jewel for the site's data), saves it to `scopes/<domain>.yaml` and runs the scan. The dashboard shortens host names for whichever domain was scanned. For a richer result, edit the saved file (known inventory, crown jewels, business tags) and rerun with `--live scopes/<domain>.yaml`.

### Bank-branded SaaS hosts

The panel said a vendor host such as `aubank.<saas>.com` that shows the bank's logo is in scope. TRACE contacts such a host only if it is approved by exact name, with the written approval as the reason:

```bash
python -m trace_easm scan --domain au.bank.in,aubank.in --authorised-by "HackerEarth email 2026-12-18" \
  --approve-host aubank.example-saas.com
```

Wildcards (`*.vendor.com`) and whole vendor domains (`vendor.com`) are refused, because they would cover the vendor's other customers. Without `--authorised-by` the approval is refused. Approved hosts join the inventory, get the same gentle checks as the bank's own hosts, and every request to them is logged with the approval reference. Check the logo or favicon yourself before approving a host.

The API takes the same shortcut: `POST /api/scans {"mode": "live", "domain": "testphp.vulnweb.com", "public_test_site": "https://..."}` (needs `TRACE_ALLOW_LIVE=1`).

## Scanning real public test sites

`scopes/vulnweb.yaml` points TRACE at the Acunetix/Invicti test sites (`*.vulnweb.com`), which Invicti lists as test websites designed for safe scanner testing ([policy](https://docs.invicti.com/appsec/authorized-target-scanning-policy)). The scope file records that authorisation in place of a TXT record.

```bash
python -m trace_easm scan --live scopes/vulnweb.yaml   # needs internet access (e.g. Codespaces)
python -m trace_easm serve                             # pick the live scan in the scan menu
```

Keep it light: run one scan at a time. TRACE pauses between hosts and sends only GET requests. The lab answer key does not apply here, so the Benchmark tab still shows lab results.

## Scanning a real domain

Only scan domains your organisation owns and has authorised you to assess.

1. Copy `scope.example.yaml` to `scope.yaml` and list your seed domains, keywords, known inventory and crown jewels.
2. Add the `trace-verify=...` TXT record to each seed domain. Without it, TRACE stays passive.
3. Run `python -m trace_easm scan --live scope.yaml`, or start the server with `TRACE_ALLOW_LIVE=1`.

What a live scan does:

* **Without authorisation (default): fully passive.** Certificate-transparency search (crt.sh), public DNS, and the threat-intel lookups below. TRACE sends no request at all to the target's servers.
* **With authorisation** (`--authorised-by`, `--public-test-site` or the TXT proof): one home-page, favicon and robots.txt request per host, same-origin JavaScript, and a short list of safe GET probes for API specifications (`/openapi.json`, `/swagger.json`, `/graphql`, ...). Only for hosts inside the authorised domains.
* **Never:** requests to hosts outside the authorised domains (other companies, payment gateways, look-alike sites). Redirects that leave the authorised domains are recorded, not followed. No logins, no payloads, no exploitation, no port scanning.
* **Gentle by design:** about 3 s between hosts and 1 s between requests (random jitter), and a hard cap of 1,000 HTTP requests per scan (`TRACE_PAUSE`, `TRACE_REQUEST_PAUSE`, `TRACE_MAX_REQUESTS`). The User-Agent names TRACE so the bank's SOC can recognise the traffic.
* **Ownership needs evidence, not just a name.** A host under the bank's own domains is the bank's. Any other host is only claimed with a real link (shared certificate, network, registrant, name servers, analytics ID, favicon or matching page). Look-alike names with no link are never put in the inventory; if they look like phishing (brand + a lure word such as kyc, login or netbanking) they appear as threat-intel leads instead.
* **Every decision is in the audit log**, including each request that was refused and why.
* **Robust discovery:** crt.sh is retried three times, then Cert Spotter is used for the seed domains. If certificates still give few hosts (or the sites are HTTP-only and never had a certificate), TRACE checks about 40 common names under the seed domains by DNS. Assets from the previous scan are always re-checked, so "removed" means the name no longer resolves.
* **Honest results:** a host that could not be reached is marked *Unreachable* with the error, and hosts in a passive scan are marked *Passive only*, so "nothing found" is never confused with "not checked".
* **Look-alike domains on the bank's own name servers** are shown as *Needs review* (probably a defensive registration), not as phishing alarms.

Data that leaves the machine: only the public seed domain names (to crt.sh, Cert Spotter as a fallback, GitHub code search, OTX, URLhaus) and look-alike names (to DNS). Discovered host names are not shared with third-party services unless `TRACE_INTEL_SHARE_HOSTS=1`. The direct Anthropic API is off unless `TRACE_ALLOW_EXTERNAL_LLM=1`; use Bedrock in ap-south-1 instead (below).

The live collectors have been written against the same data contract as the lab, but they were not exercised against the internet in the build environment. Run one live scan on a domain you control before relying on them. ASN and RDAP lookups are not in the live build yet.

## How it works

```mermaid
flowchart LR
  S[Scope guard<br/>allow-list + DNS TXT proof] --> C[Collectors<br/>CT, DNS, HTTP, JS, probes]
  C --> D[Candidate hosts]
  D --> AT[Attribution<br/>weak supervision + calibrated LR]
  AT --> P[Subdomain predictor]
  P --> AT
  AT --> EN[Environment + Prod Twin]
  AT --> T[Technology detection]
  T --> CV[CVE Precondition Reasoner]
  AT --> AP[API inventory]
  AT --> TP[Third parties]
  EN & CV & AP & TP --> G[Evidence graph]
  G --> R[Risk scores + attack paths]
  R --> O[Fix optimiser]
  G --> M[Snapshot diff]
  R & O & M --> UI[Dashboard + API]
  UI -. analyst feedback .-> AT
```

| Engine | Method | File |
|---|---|---|
| Discovery | Hostnames from certificate transparency and DNS | `trace_easm/engines/discovery.py` |
| Subdomain prediction | Learns the environment-by-function naming grammar of attributed hosts (`uat-api`, `qa-auth`), ranks unseen combinations, checks them with DNS | `discovery.py` |
| Attribution | 10 features (shared certificate, analytics ID, favicon hash, ASN, registrant, nameservers, page similarity...). 8 labelling functions vote; a Dawid-Skene-style label model learns their accuracy; a logistic regression trains on the weak labels. Exact linear SHAP values explain each decision. Isotonic calibration on labelled data | `attribution.py` |
| Environment | Whole-token hostname rules plus a TF-IDF text classifier trained on a separate generic corpus (`intel/env_corpus.json`). Prod Twin = non-production page very similar to a production page | `environment.py` |
| Technology | Header, HTML, script-path and banner fingerprints with version, distribution, CPE, evidence and confidence | `tech.py` |
| APIs | Endpoints from JavaScript bundles, archived URLs, OpenAPI specs, WSDL and GraphQL introspection; undocumented = shadow API | `apis.py` |
| CVE reasoning | Version range match, then each structured precondition (version, distribution backport, authorised probe, open port, JavaScript sink, or not observable) is checked by code. Verdicts: Applicable, Likely, Not applicable, Unknown | `cve.py` |
| LLM | Extracts structured preconditions from CVE text; results are cached in `intel/cves.json`. It never decides a verdict | `llm.py` |
| Third parties | Vendor catalogue matching on CNAME, MX, SPF, NS and script hosts; missing integrity hashes; dangling CNAMEs | `thirdparty.py` |
| Risk | `R = C x (0.25 E + 0.20 A + 0.15 S + 0.25 X + 0.15 B)`; attack graph with modelled edge probabilities; noisy-OR per crown jewel | `risk.py` |
| Optimiser | Greedy weighted set cover over attack-graph edges | `risk.py` |
| Monitoring | Diff between stored snapshots | `diff.py` |

Path probabilities are modelling assumptions used to rank risk, not forecasts. Noisy-OR treats paths as independent, which overstates risk when paths share steps.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Status |
| GET | `/api/scans` | List stored scans |
| POST | `/api/scans` | `{"mode":"lab","step":2}` or `{"mode":"live"}` (needs `TRACE_ALLOW_LIVE=1`) |
| GET | `/api/scans/{id}` | Full result (`latest` works) |
| POST | `/api/simulate/compromise` | Blast radius of a vendor |
| POST | `/api/remediation/evaluate` | Risk and paths left after a set of fixes |
| POST/GET | `/api/feedback` | Analyst confirm or reject labels |
| GET | `/api/benchmark` | Benchmark results |
| POST | `/api/demo/reset` | Clear and rerun lab scan 1 |

Interactive docs: `/docs`.

## Project layout

```
trace_easm/          backend package
  collectors/        lab replay and live collectors
  engines/           discovery, attribution, environment, tech, apis, cve, llm, thirdparty, risk, diff
  pipeline.py        one scan end to end
  api.py, store.py   FastAPI app and SQLite snapshots
  web/index.html     dashboard (single file, no build step)
intel/               CVE cache with preconditions, backports, vendor catalogue, environment corpus
lab/                 Acme Lab generator, two recorded scans, scope file, ground truth
benchmark/           run.py, results.json, RESULTS.md
scripts/             export_static.py for the static demo
tests/               pytest suite
```

## Limitations

* The lab is small and designed by the team; results on real domains will be lower.
* EPSS values in the offline cache are illustrative placeholders; live mode should refresh CVSS, EPSS and CISA KEV.
* The vendor catalogue lists the lab's fictional vendors; production use needs a real catalogue.
* Registrable domains use the last two labels; production use needs the Public Suffix List.
* SQLite stores snapshots; move to PostgreSQL for multi-user or large scopes.

## Keeping data inside the bank (LLM via Amazon Bedrock)

The pipeline does not need an LLM at scan time: CVE preconditions are pre-extracted into `intel/cves.json`. When new CVEs are added, only public advisory text is sent to the model, never scan results. To keep even that inside the bank's AWS account in India:

```bash
pip install "anthropic[bedrock]"
export TRACE_LLM_PROVIDER=bedrock TRACE_BEDROCK_REGION=ap-south-1
export TRACE_LLM_MODEL=<Claude model ID from the Bedrock console>
```

## Threat intelligence (Phase 4)

The **Threat intel** tab shows leaked credentials, secrets in public code, threat-feed indicators and look-alike sites that concern the organisation.

How a mention becomes a lead:

1. **Is it about us?** Evidence-weighted log-odds: our apex domain in an email, host or URL (+4.5), an IP of one of our assets (+3), a phishing domain imitating the brand (+5), the brand named in the text (+1.2), and only another organisation's domains (−4). Similar-sounding companies (acme-labs vs acme-lab) are filtered out as **Not ours**. Unclear items stay visible as **Needs review**.
2. **Corroborated or just a lead?** Corroborated needs two independent sources, or one reliable source plus a match from TRACE's own scan. A single source stays a **Lead**, as the bank's guardrails ask.
3. **Impact.** Confidence = P(ours) × (1 − Π(1 − source reliability)), with Admiralty-style reliability A–E. Corroborated leaked credentials and secrets become entry points in the attack graph, so they appear in attack paths and get a fix in the remediation plan.

Passwords and secret values are never stored: only a flag and a masked value (`AKIA••••MNOP`, `j••••@domain`). TRACE never tries a credential.

Live sources (each is skipped, and shown as skipped, if its key is missing):

| Source | What it finds | Setting |
|---|---|---|
| Typosquat DNS sweep | Registered look-alike domains (brand on other TLDs, brand + login/kyc/netbanking, homoglyphs, typos) | none |
| Public GitHub code search | Public files naming the bank's domain that contain a secret | `GITHUB_TOKEN` (already set in Codespaces) |
| AlienVault OTX | Community threat pulses mentioning our domains and hosts | `OTX_API_KEY` (free account) |
| abuse.ch URLhaus | Malware URLs hosted on our domains | `URLHAUS_AUTH_KEY` (free account) |
| Approved provider feed | Breach-data or dark-web monitoring exports the bank already licenses | `TRACE_INTEL_FEED=path/to/export.json` |

TRACE does not visit criminal forums, buy data or use leaked credentials. Dark-web coverage comes from a lawful provider's export in the same JSON format as `lab/acme_lab/intel_feed.json`.

Seed every domain the bank owns (`--domain au.bank.in,aubank.in`), otherwise its own second domain shows up as a look-alike. Look-alike leads say to check for defensive registrations first.