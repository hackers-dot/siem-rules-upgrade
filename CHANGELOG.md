# Changelog

All notable changes to siem-rules-upgrade. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

siem-rules-upgrade is a community project, not affiliated with or endorsed by Wazuh, Inc.

## [Unreleased]

### Added

- `convert --field-map PATH`: your own 4.x -> WCS field rows, same format as `data/field_map.yaml`.
  They are marked user-provided in the report notes and in `metadata.description` of each YAML file.
  With `--wcs-fields`, a user-mapped field missing from WCS makes the rule needs_review. A field the
  bundled map already maps differently is reported as a conflict; the bundled row is kept unless
  `--prefer-user-map` is given.
- `examples/`: Sysmon, custom JSON application and Office 365 rules with their results, checked by
  golden tests against stand-in parent rules.

## [0.1.1] - 2026-12-12

Maintenance release. No change to the converter.

### Fixed

- README screenshot now shows on PyPI (absolute image URL). Other README links to repository
  files are now absolute GitHub URLs, so they work on PyPI too.

### Changed

- CI actions updated to their Node 24 versions: `actions/checkout@v7`, `actions/setup-python@v7`,
  `actions/upload-artifact@v7`, `actions/download-artifact@v8`.

## [0.1.0] - 2026-12-12

First public release: a Wazuh 5 migration readiness tool for Wazuh 4.x custom rules.

### Added

- `inspect`: parse 4.x XML rules (lenient, like Wazuh 4.x: repeated tags concatenated, entities
  kept, edge spaces kept) and list every construct that cannot be converted, as blocking or note.
- `flatten`: merge `if_sid` parent chains into each rule, one path per parent (Wazuh 5 has no
  `if_sid`).
- Pattern translator for `osmatch`, `osregex`, `pcre2` and `<action>` strings, verified against
  Wazuh 4.14.11 with a `wazuh-logtest` oracle (61 experiments, 211 strings) and a differential test
  (2 × 200 patterns from the default ruleset, 0 disagreements).
- `convert`: Wazuh 5 Sigma-format YAML with a status per rule (`converted`, `needs_review`,
  `not_converted`) and `report.json`; nothing is dropped silently.
- `data/field_map.yaml`: 4.x field → WCS field rows, each with an official source;
  `check-fields` checks them against a WCS `fields.csv`.
- `data/level_map.yaml`: the official 4.x → 5.x level table.
- `data/product_map.yaml`: 4.x decoders and integrations → Wazuh 5 integration names;
  `wazuh.integration.name` is added to the detection; `--auto-product` sets `logsource.product`.
- `<program_name>` converted to `process.name` (official table).
- MITRE ATT&CK names and tactics from a bundled copy of ATT&CK v20.1 (`tools/update_mitre.py`).
- `data/recommendations.yaml`: an explanation, Wazuh 5 action, official link and "live check
  needed" flag for every blocking reason and todo.
- `convert --html`: one offline HTML report with totals, a work estimate, and one section per
  rule (original XML, flattened conditions, YAML, todos, recommendations, search box).
- A 20-rule SOC benchmark in `samples/benchmark/`.
- `docs/upstream-findings.md`: problems found in Wazuh's own ruleset and docs (reported upstream).

### Known limitations

- Not validated against a live Wazuh 5 install.
- Windows header fields, free-text parents, correlation rules, `if_group`, CDB lists and
  compliance mapping block or need review (see README, "Limitations").

[0.1.1]: https://github.com/hackers-dot/siem-rules-upgrade/releases/tag/v0.1.1
[0.1.0]: https://github.com/hackers-dot/siem-rules-upgrade/releases/tag/v0.1.0
