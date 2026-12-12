# Custom JSON application example

Four rules on the JSON log of an in-house login service, such as `{"app":{"name":"login-service","user":"alice","src_ip":"203.0.113.7","result":"failure","country":"NL","mfa":"true"}}`. Only our team knows these fields, so `my_field_map.yaml` maps them to WCS fields. Every target field is in the WCS fields.csv (v5.0.0-rc2). The report and each YAML file (`metadata.description`) say which mappings came from `my_field_map.yaml`.

```
siem-rules-upgrade convert examples/json-app/login_service_rules.xml --ruleset /var/ossec/ruleset/rules --auto-product --html --field-map examples/json-app/my_field_map.yaml --product login-service --out out/examples/json-app
```

`login-service` is the title of the Wazuh 5 integration the team creates for this log (not an official Wazuh integration); it becomes `logsource.product`.

![Readiness report for the JSON application example](../../docs/img/examples/json-app.png)

| Rule | Detects | Result | Main reason |
|---|---|---|---|
| 110100 | Groups all login service events (level 0) | not_converted | Expected: its conditions are copied into each child rule |
| 110101 | Failed login | needs_review | Check that `login-service` covers what `decoded_as json` selected in 4.x |
| 110102 | admin logs in from a blocked address | needs_review | Same as 110101 |
| 110103 | Successful login without MFA | not_converted | `app.mfa`: WCS has no field for it |
| 110104 | Login from an unexpected country | needs_review | Same as 110101 |

What to do next:
1. In Wazuh 5, create the custom integration titled `login-service`, with a decoder that writes the JSON fields to `service.name`, `user.name`, `source.ip`, `event.outcome` and `source.geo.country_iso_code`. `event.outcome` only accepts fixed values, so write exactly `success` or `failure`.
2. Run the command again with `--wcs-fields fields.csv`, then check each rule with Log test on a real event before you enable it.
3. For 110103, decide where your decoder stores the MFA flag, then write that rule by hand.
