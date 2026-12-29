# Corpus changes

Every move of a recorded expectation, with the reason given at the time.

## 2026-12-28 03:18:28

Reason: initial recording of the corpus expectations from the committed rules

* port_scan: new noise: NS-B001 x1, NS-R001 x1, NS-R006 x1, NS-R017 x1 fired without an expectation
* dns_anomaly: new noise: NS-B001 x1, NS-R003 x1, NS-R006 x1, NS-R013 x1, NS-R017 x1 fired without an expectation
* beacon: new noise: NS-R004 x1, NS-R012 x1 fired without an expectation
* exfiltration: new noise: NS-R007 x1, NS-R014 x1 fired without an expectation
* brute_force: new noise: NS-R008 x1 fired without an expectation
* tls_fingerprints: new noise: NS-R011 x1 fired without an expectation
* cloud_metadata: new noise: NS-R022 x1 fired without an expectation

## 2026-12-28 03:29:46

Reason: rule dependencies: a scan classification now requires a scan finding, and a baseline deviation on a scanning host is explained by the scan (NS-R017 dropped on dns_anomaly, NS-B001 dropped on port_scan)

* port_scan: went blind: NS-B001 produced nothing (expected 1)
* dns_anomaly: went blind: NS-R017 produced nothing (expected 1)

