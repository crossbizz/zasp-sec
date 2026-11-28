# Maintaining the framework reference index

The production service and offline scanner embed the reviewed JSON snapshots. Each edition has a source URL and a SHA-256 digest in [releases.json](releases.json). The OWASP sources are the published Agentic 2026 and LLM 2025 PDFs and the LLM 2026 project's final index. ATLAS includes the 2026.10 and 2026.11 releases. ATT&CK includes Enterprise 19.1 and the Enterprise, Mobile and ICS domains of 20.1. Each domain has its own edition and denominator. The public governance indexes cover NIST AI RMF 1.0 subcategories, the articles of the original and consolidated EU AI Act, and section headings, standards and implementation specifications in the 2025 annual edition of the HIPAA Security Rule.

To reproduce one release, download the exact source URL from its lock, keep it outside the repository and run the importer. The examples below assume the repository root. The importer reads local bytes and checks their digest before parsing. PDF extraction requires Poppler's pdftotext and ATLAS extraction requires PyYAML. The customer runtime requires neither.

```sh
python3 scripts/framework-catalog/catalog.py import mitre_atlas 2026.11 /tmp/ATLAS-2026.11.yaml --check
python3 scripts/framework-catalog/catalog.py import mitre_attack_enterprise 20.1 /tmp/enterprise-attack-20.1.json --check
python3 scripts/framework-catalog/catalog.py diff services/platform/compliancemap/data/owasp_llm_top10-2025.json services/platform/compliancemap/data/owasp_llm_top10-2026.json
python3 -m unittest discover -s scripts/framework-catalog
go -C services/platform test ./compliancemap
```

To add an edition, review the upstream license and commit, add its source digest and teach the importer its reviewed format and expected counts. Import it as a new snapshot. Compare both editions and review changed IDs before adding qualified rule mappings. ATLAS UUID changes flag reassignment. OWASP ranks can change meaning, so title changes request a manual reassignment review. Retain previously shipped releases, historical titles and original exports.

The MITRE indexes cover active techniques, sub-techniques and mitigations. The importer checks each sub-technique’s published parent. Tactics organize techniques and stay outside that denominator, as do groups, case studies, software and detection analytics. ATLAS 2026.10 also preserves the retired AML.T0057 lookup for historical evidence. The 19.1 Enterprise index now uses the domain’s complete STIX collection, including the original T1059 identity. Product applicability and the scope of each reviewed association live in [reviews.go](../../services/platform/compliancemap/reviews.go). [Rule reviews](../../services/platform/compliancemap/rule_reviews.go) give the prerequisites and reason for each edition-specific link. Per-surface values remain unassessed until reviewed. An observed write, read, digest change or invocation alone cannot establish adversary behavior.

## Attribution

OWASP risk headings are reproduced and arranged by edition from the OWASP GenAI Security Project, under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). These derived OWASP indexes are available under the same license. The JSON snapshots and release locks identify the original work for each edition.

The ATLAS index uses MITRE ATLAS data, copyright 2021–2026 MITRE, under the [MITRE notice](../../services/platform/compliancemap/data/MITRE-ATLAS-NOTICE.txt) and [Apache License 2.0](../../services/platform/compliancemap/data/APACHE-2.0.txt). The transformation selects identifiers, UUIDs, titles and parent relationships and adds Zasp's retired-ID record.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. The ATT&CK indexes retain published identifiers, titles, STIX identities and parent relationships for each supported domain. [ATT&CK license](../../services/platform/compliancemap/data/MITRE-ATTACK-LICENSE.txt)

## Weekly upstream review

The read-only **Review upstream framework reference changes** workflow checks the pinned MITRE and OWASP file paths, published MITRE tags and official OWASP edition directories every Tuesday. For NIST, EU and HIPAA editions it also checks the bytes at the pinned document URL against the reviewed digest. Discovering new NIST, EU or HIPAA editions requires a separate publication review. Its job summary and 60-day JSON artifact identify changed file blob IDs, moved or removed tags and new editions requiring human review. For a new indexed LLM edition it reports per-rank title changes. MITRE bundles and PDFs receive a file-level diff for review through the importer. Historical editions keep their pin checks. New-edition notifications use the latest reviewed edition of each framework. Git blob IDs identify the changed repository objects. The checked-in SHA-256 values identify the exact reviewed source bytes.

Run `python3 scripts/framework-catalog/watch.py NEW_OUTPUT_DIR` for a local review. An unavailable upstream returns a failing status and a partial artifact. An observed upstream change never modifies a lock, rule, release or tenant record. Confirm publication, review the normalized diff, applicability and historical links before introducing another edition. The push/PR catalog fixture job covers renamed controls, changed tags, removed files and unavailable sources without network access.
