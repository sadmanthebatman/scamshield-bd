# Link checker and threat report

ScamShield BD, Role 3, by Abir.

1. **Link checker:** scores a link from 0 to 100 and gives the reasons. It reads the link as text and never opens it.
2. **Threat report:** turns a scam SMS into a short security report with safe-to-read links, phone numbers, MITRE ATT&CK codes, a fingerprint and advice.

The website uses both. `backend/app/combine.py` compares the link score with the ML and rule scores, and the result page shows the threat report.

## Files

| File | What it is |
| --- | --- |
| `link_checker.py` | The link checker |
| `threat_report.py` | The threat report |
| `demo.py` | A live demo with four sample messages |
| `test_link_checker.py`, `test_threat_report.py` | 60 automatic tests |
| `evaluate_links.py` | Measures accuracy on a list of links |

## Run it

Run these from the main project folder.

```sh
pip install tldextract pytest
python abir_link_checker/demo.py
python abir_link_checker/demo.py "paste any SMS here"
python -m pytest abir_link_checker
```

To use it in code:

```python
from abir_link_checker.link_checker import check_message_links
from abir_link_checker.threat_report import make_report, report_text

result = check_message_links(sms_text)      # riskiest link, or None if there is no link
report = report_text(make_report(sms_text)) # text to show or download
```

Link labels: `safe` (official site), `unknown` (no strong warning signs), `suspicious`, `dangerous`.
`unknown` does not prove that a link is safe.

## What was done

1. **Built the link checker.** It finds the real domain, compares it with a list of official Bangladeshi sites and adds points for each warning sign.
2. **Covered common attack tricks:** fake company names, misspellings, look-alike foreign letters, `@` signs, raw IP addresses, free hosting pages, app (APK) downloads, and WhatsApp or Telegram links.
3. **Tested it on real scam links.** The first version caught only 8% of the new links, so the rules were improved. It now catches 47%.
4. **Adjusted the rules with BangalaBarta.** Phone companies also use short links, so those now score lower. WhatsApp and Telegram links appeared only in the scams, so those now score higher.
5. **Built the threat report** with MITRE ATT&CK codes and a SHA-256 fingerprint that can match the same SMS without storing its text.

## Results

| Test | Scam links flagged | False alarms |
| --- | --- | --- |
| Reported scam links not used to build the rules ([OpenPhish](https://github.com/openphish/public_feed)) | 129 of 273 (47%) | 5 of 132 (4%) |
| Bangla SMS with links (BangalaBarta, also used to adjust the rules) | 182 of 268 (68%) | 0 of 142 |

The first row is the fair test. The second row looks better than real use.

## Limits

- It misses about half of new scam links, mainly those on normal-looking domains.
- It does not follow short links, so it cannot show where they lead.
- It can flag honest pages on free hosting services by mistake.
- The MITRE ATT&CK codes describe this type of scam. They do not prove who sent it.
