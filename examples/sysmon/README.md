# Sysmon example

Five custom rules on Sysmon events from Windows agents. Each one is a child of a default Sysmon rule.

```
siem-rules-upgrade convert examples/sysmon/sysmon_rules.xml --ruleset /var/ossec/ruleset/rules --auto-product --html --out out/examples/sysmon
```

![Readiness report for the Sysmon example](../../docs/img/examples/sysmon.png)

| Rule | Detects | Parent | Result | Main reason |
|---|---|---|---|---|
| 110001 | certutil.exe downloads a file | 61603 (event 1) | not_converted | Windows header fields from the parents |
| 110002 | PowerShell connects to port 4444 | 61605 (event 3) | not_converted | header fields; `win.eventdata.destinationPort` not mapped |
| 110003 | Value written under a Run key | 61615 (event 13) | not_converted | header fields; `win.eventdata.targetObject` not mapped |
| 110004 | Script created in a Startup folder | 61613 (event 11) | not_converted | header fields; `win.eventdata.targetFilename` not mapped |
| 110005 | lsass.exe loads an unsigned DLL | 61609 (event 7) | not_converted | Windows header fields from the parents |

Why all five stop: through `if_sid`, every rule inherits checks on `win.system.providerName` (60000), `win.system.channel` (60004) and `win.system.severityValue` (61600). No official Wazuh 5 page says which WCS field holds these values, so the tool does not guess. In 110001 and 110005 the rules' own fields map, so only these inherited checks block them.

What to do next:
1. Run a real Sysmon event of each type through Log test on Wazuh 5 and note which fields hold the channel and event ID.
2. Write the detection by hand from the "Flattened conditions" part of the report, using those fields.
3. For 110002-110004, confirm the WCS field with Log test (fields.csv has `destination.port`, `registry.path` and `file.path`), then add it with `--field-map`.
