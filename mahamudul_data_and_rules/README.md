# Data and message rules

ScamShield BD, Role 1, by Mahamudul.

This folder has our data, the message rules and the notebooks that test them.

## Use the rules

Copy `message_rules.py` and `text_cleaner.py` into your own folder. Then:

```python
from message_rules import check_message

result = check_message("Apni lottery te 5 lakh taka jitechen")
print(result["score"], result["label"], result["scam_type"])
# 40 suspicious Fake prize
```

`result["reasons"]` is a list of sentences to show the user.

## Files

| File | What it is |
|---|---|
| `1_clean_data.ipynb` | Cleans three datasets and makes the training and test files |
| `2_check_rules.ipynb` | Tests the message rules |
| `3_extra_data.ipynb` | Shows what the extra data changes for a simple ML model |
| `message_rules.py` | The 18 message rules |
| `text_cleaner.py` | The cleaning function that every part of the project uses |
| `train.csv` | 3,471 messages for training |
| `test.csv`, `telegram_test.csv`, `own_test_messages.csv` | Messages for testing. Never train on them |
| `practice_messages.csv` | 120 messages we wrote to improve the rules |
| `message_rules_version1.py`, `message_rules_version2.py` | Older versions of the rules, only for comparison |
| `bangalabarta.csv`, `financial_scams.csv`, `bttc.csv` | The original datasets |
| `table_*.csv`, `chart_*.png` | Results for the report |
| `report_section.tex`, `report_references.tex` | The report section for this part |
| `handover_notes.txt` | Notes for the other members |

## Results of the rules alone

| Test messages | Scams caught | False alarms |
|---|---|---|
| BangalaBarta | 73 of 87 | 7 of 123 |
| Financial scams | 49 of 61 | 1 of 41 |
| Everyday SMS (BTTC) | no scams in this group | 20 of 558 |
| Telegram posts (BTTC) | 1,035 of 1,848 | 15 of 186 |
| Our own 50 messages | 13 of 25 | 0 of 25 |

## Run the notebooks

The notebooks read the files from Google Drive. Put all files of this folder in a folder named `ScamShield-BD` in My Drive. Then open the notebooks in Google Colab and run them in order.

## Be careful

The data files contain scam messages with links and phone numbers. Don't open the links and don't call the numbers.

## Datasets and licences

| Dataset | Authors | Licence |
|---|---|---|
| [BangalaBarta](https://doi.org/10.17632/jfkfbw3gzh.3) (2026) | Md Farhan Shahriyar, Gazi Tanbhir | [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/) |
| [Financial scams detection dataset](https://doi.org/10.17632/znsk27yk3h.2) (2025) | Al Rafi Ahmed, Gazi Faizul Islam | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| [BTTC](https://doi.org/10.17632/5wrm959d6f.1) (2026) | Labib Tahmid, Istiak Abedin, Kawsar Ahmed, Zinedin Hassan Chowdhury, Babe Sultana | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |

We put the labels in one format, cleaned the text, removed copies and split the messages into training and test files.

`train.csv` and `test.csv` contain BangalaBarta messages, so they have the licence CC BY-NC-SA 4.0. `telegram_test.csv` comes only from BTTC.
