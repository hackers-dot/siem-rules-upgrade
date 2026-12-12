# Office 365 example

Four custom rules on Office 365 audit events. They are children of the default Office 365 rules (915xx).

```
siem-rules-upgrade convert examples/o365/o365_rules.xml --ruleset /var/ossec/ruleset/rules --auto-product --html --out out/examples/o365
```

![Readiness report for the Office 365 example](../../docs/img/examples/o365.png)

| Rule | Detects | Parent | Result | Main reason |
|---|---|---|---|---|
| 110201 | Inbox rule created or changed | 91533 | not_converted | `office365.RecordType` and `office365.Operation` not mapped |
| 110202 | User added to an admin role | 91539 | not_converted | Same as 110201 |
| 110203 | One user downloads 20 files in 5 minutes | (if_matched_sid 91537) | not_converted | Correlation (`frequency`, `same_field`); `office365.Operation` not mapped |
| 110204 | File shared with an anonymous link | 91544 | not_converted | Same as 110201 |

Why they stop: the parents select events by `office365.RecordType`, and the rules by `office365.Operation`. No official Wazuh 5 page shows which WCS field the o365 integration writes these to, so the tool does not guess. The parent condition `integration: office365` is translated to `wazuh.integration.name: o365`.

What to do next:
1. Run a real Office 365 audit event through Log test on Wazuh 5 and note where RecordType and Operation end up.
2. Add those fields with `--field-map` (reason: your Log test result; source: an https link to your note), then run again.
3. Rebuild 110203 by hand: Wazuh 5 rules look at one event at a time, so the tool does not convert counting rules.
