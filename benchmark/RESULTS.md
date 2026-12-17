# TRACE benchmark (Acme Lab)

Small lab built by the team. Shows the method end to end; not an accuracy claim for the open internet.

| Area | Metric | Result |
|---|---|---|
| Discovery | Owned hosts found | 21/21 (100%); 86% without the predictor |
| Discovery | Subdomain predictor | 3 hidden hosts found from 20 DNS queries |
| Attribution | Precision / recall / F1 | 1.00 / 1.00 / 1.00 over 31 candidates |
| Attribution | Decoys rejected | 10/10; look-alike flagged: True |
| Calibration | ECE raw -> calibrated (LOO) | 0.0358 -> 0.0144 (n=31) |
| Environment | Accuracy | 90% (21 hosts) |
| Prod Twins | Precision / recall | 1.00 / 1.00 |
| APIs | Recall / shadow API F1 | 1.00 / 1.00 |
| Technology | Product+version accuracy | 100% of 22 |
| CVE mapping | Precision naive -> TRACE | 0.29 -> 0.83 (recall 1.00) |
| CVE mapping | False positives removed | 92% (12 -> 1) |
| CVE mapping | Same, safe live checks only | precision 0.83, recall 1.00, false positives 1 (no exploit-style requests) |
| Third parties | Precision / recall | 1.00 / 1.00; takeover found: True |
| Threat intel | Org-matching precision / recall | 1.00 / 0.89 over 13 mentions; look-alike companies rejected 4 of 4 |
| Threat intel | Corroboration precision / recall | 1.00 / 1.00; new leads in scan 2: 2 of 2 |
| Monitoring | Planted changes detected | 3/3 |
| Performance | Full pipeline, median | 0.047 s for 31 hosts |
