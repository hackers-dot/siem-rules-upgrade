# siem-rules-upgrade

[![tests](https://github.com/hackers-dot/siem-rules-upgrade/actions/workflows/tests.yml/badge.svg)](https://github.com/hackers-dot/siem-rules-upgrade/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/siem-rules-upgrade)](https://pypi.org/project/siem-rules-upgrade/)
[![Python](https://img.shields.io/pypi/pyversions/siem-rules-upgrade)](https://pypi.org/project/siem-rules-upgrade/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/hackers-dot/siem-rules-upgrade/blob/main/LICENSE)

Wazuh 5 cannot import custom Wazuh 4.x XML rules. This tool reads your custom rules and tells you, rule by rule, what breaks in Wazuh 5 and what to do.
It writes Wazuh 5 YAML only where the conversion is backed by official docs or tests.

> siem-rules-upgrade is an unofficial, independent community tool for Wazuh. It is **not affiliated
> with or endorsed by Wazuh, Inc.** "Wazuh" is a trademark of Wazuh, Inc. and is used here only to say which product
> this tool works with.

![Screenshot of the HTML readiness report](https://raw.githubusercontent.com/hackers-dot/siem-rules-upgrade/main/docs/img/report.png)

## Quick start

You need Python 3.11 or newer.

```bash
pip install siem-rules-upgrade
```

Copy two folders from your Wazuh 4.x manager. Nothing is changed there.

```bash
sudo tar czf ruleset.tgz -C /var/ossec/ruleset rules   # default rules (the parents of yours)
sudo tar czf custom.tgz  -C /var/ossec/etc rules       # your custom rules
```

Unpack both on your computer and run:

```bash
siem-rules-upgrade convert custom/rules --ruleset ruleset/rules --auto-product --out out --html
```

Then open `out/report.html` in a browser.

## What you get

- A status for every rule: `converted`, `needs_review` or `not_converted`.
- The reason for each problem, what to do in Wazuh 5, and a link to the official docs.
- A work estimate: rules grouped by what blocks them.
- Wazuh 5 YAML files for the rules that can be converted, and `report.json` for scripts.
- Everything runs offline. Your rules never leave your computer.

Details, options and test numbers: [How it works](https://github.com/hackers-dot/siem-rules-upgrade/blob/main/docs/HOW-IT-WORKS.md).

## Examples

- [Sysmon](https://github.com/hackers-dot/siem-rules-upgrade/tree/main/examples/sysmon): five rules on Sysmon events, and why the Windows parent rules block them.
- [Custom JSON app](https://github.com/hackers-dot/siem-rules-upgrade/tree/main/examples/json-app): four rules on an in-house login log, with your own field map.
- [Office 365](https://github.com/hackers-dot/siem-rules-upgrade/tree/main/examples/o365): four rules on Office 365 audit events, including a counting rule.

## Limitations

- Alpha. Not yet tested on a live Wazuh 5 install.
- Few rules convert fully today. The report is the main result.
- Rules under the default Windows parents are blocked: no official page says where Wazuh 5 stores the provider, channel and severity.
- Rules that search the raw log (`<match>`, `<regex>`) are blocked. Wazuh 5 does not index the raw log.
- Not handled yet: counting rules (`frequency`), `if_group`, CDB lists and compliance mapping.

## Why I built this

I'm a cybersecurity student getting ready for SOC and vulnerability assessment roles. I set up Wazuh in a home lab to learn how a SIEM really works.

When I read that Wazuh 5 can't migrate custom 4.x rules, I wanted to know how much work that actually means for a team. I started by reading rules, then testing them, and this tool is the result.

The most surprising part was Wazuh 4's own regex. In OS_Regex a `.` is a normal dot and `\.` means "any character", the opposite of what I expected. I also found small bugs in Wazuh's own rule files and sent a fix upstream ([PR #42382](https://github.com/wazuh/wazuh/pull/42382)).

I used Claude Code as a coding assistant. I checked the results against a real Wazuh 4.14 install, and I review every change myself. If you spot a mistake, please open an issue.

## About the author

Anant Kumar, cybersecurity student from India
GitHub: [@hackers-dot](https://github.com/hackers-dot) 
LinkedIn: https://www.linkedin.com/in/anant-kumar-9a2923319/

## License

[MIT](https://github.com/hackers-dot/siem-rules-upgrade/blob/main/LICENSE). The package contains no Wazuh rule files; your ruleset is read at runtime only.
It includes MITRE ATT&CK® data, © 2026 The MITRE Corporation, reproduced and distributed with the permission of The MITRE Corporation ([details](https://github.com/hackers-dot/siem-rules-upgrade/blob/main/docs/HOW-IT-WORKS.md#mitre-attck-attribution)).

siem-rules-upgrade is a community project, not affiliated with or endorsed by Wazuh, Inc.
