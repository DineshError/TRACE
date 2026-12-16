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

## Scanning a real domain

Only scan domains your organisation owns and has authorised you to assess.

1. Copy `scope.example.yaml` to `scope.yaml` and list your seed domains, keywords, known inventory and crown jewels.
2. Add the `trace-verify=...` TXT record to each seed domain. Without it, TRACE stays passive.
3. Run `python -m trace_easm scan --live scope.yaml`, or start the server with `TRACE_ALLOW_LIVE=1`.

What a live scan does:

* **Passive:** certificate transparency search (crt.sh) and public DNS lookups.
* **Public fetch:** one request to each candidate's home page (as a browser would) to read its title, headers, analytics IDs and favicon for attribution.
* **Active, in scope only:** same-origin JavaScript and a short list of safe probes for API specifications (`/openapi.json`, `/swagger.json`, `/graphql`, ...). The scope guard refuses any active check outside the allowed apex domains or before ownership is verified, and logs every decision.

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
