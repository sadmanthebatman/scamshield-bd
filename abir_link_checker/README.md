# Abir's part: link checker and threat report (Member 3)

1. **Link checker:** scores a link from 0 to 100 and gives the reasons. It never opens the link.
2. **Threat report:** turns a scam SMS into a short security report with blocked-out links, phone numbers, MITRE ATT&CK codes, a fingerprint and advice.

| File | What it does |
| --- | --- |
| `link_checker.py` | The link checker |
| `threat_report.py` | The threat report |
| `test_link_checker.py`, `test_threat_report.py` | Automatic tests |
| `evaluate_links.py` | Measures accuracy on a list of links |

## How to use it

Run your code from the main project folder.

```python
from abir_link_checker.link_checker import check_message_links
from abir_link_checker.threat_report import make_report, report_text

result = check_message_links(sms_text)      # riskiest link, or None if there is no link
report = report_text(make_report(sms_text)) # text to show or download
```

Link labels: `safe` (official site), `unknown` (no known warning signs), `suspicious`, `dangerous`.

## Results

| Test | Scam links flagged | False alarms |
| --- | --- | --- |
| Reported scam links not used to build the rules (OpenPhish) | 129 of 273 (47%) | 5 of 132 (4%) |
| Bangla SMS with links (BangalaBarta, also used to adjust the rules) | 182 of 268 (68%) | 0 of 142 |

The first row is the fair test. The second row will look better than real use.
