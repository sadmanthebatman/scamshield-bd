# ScamShield BD | Role 6 · Integration and testing

## Results section for the group report

We evaluated the deployed-format JSON classifier, message rules and URL checker on 2,954 labelled examples from five sources. The classifier was fitted on 3,471 training rows. An exact string comparison found no training messages in the three evaluation files. This check cannot exclude paraphrases or near duplicates. A score of 30 or above counted as a warning, so both suspicious and dangerous predictions counted as positive.

| Source | Caught | Missed | False alarms | Correctly safe | Precision | Recall | False alarm rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| BangalaBarta | 81 | 6 | 8 | 115 | 91.0% | 93.1% | 6.5% |
| Financial scams | 57 | 4 | 3 | 38 | 95.0% | 93.4% | 7.3% |
| Everyday SMS | 0 | 0 | 24 | 534 | — | — | 4.3% |
| Telegram posts | 1,217 | 631 | 20 | 166 | 98.4% | 65.9% | 10.8% |
| Team examples | 16 | 9 | 3 | 22 | 84.2% | 64.0% | 12.0% |

On BangalaBarta, ML alone caught 75 scams with two false alarms. Combining the detectors caught six more scams at the cost of six more false alarms. On Telegram, adding link analysis to ML and rules increased detections from 1,153 to 1,217 without increasing the 20 false alarms. On everyday SMS, adding link analysis increased false alarms from 22 to 24. The all-safe set is reported using false alarm rate. Recall has no positive denominator and the project suppresses precision for this set, where all 24 alerts were wrong.

Telegram accounts for 2,034 of the 2,954 examples. Its high proportion of scams makes precision difficult to generalize. The system missed 631 Telegram scams. Reviewing those errors by language and scam type would help test whether unfamiliar wording explains the lower recall. Future threshold changes should use validation data and fresh held-out examples.

## Integration and testing workflow

The shared backend selects the highest effective score from ML, message rules and URL analysis. Role 6 adds a deduplicated list of reasons, uses the same warning threshold in evaluation and reports missed scams and correctly accepted messages.

Nine additional cases cover the six boundary scores (0, 29, 30, 59, 60, 100), mixed input with and without ML, metric denominators and consistency of published counts. The API tests verify dashboard totals using temporary databases. Telegram results measure labelled posts only.

## Reproduce on Windows

Run from the repository root with Python 3.12 in PowerShell.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python -m pip install -r backend/requirements-dev.txt
.\.venv\Scripts\python role6_integration_and_testing/run_role6.py
```

The runner copies the shared backend, rules and link checker into a temporary directory. It installs this folder’s versions of combine.py, evaluate.py and test_backend.py at the backend paths described above. It then trains, evaluates, runs both test suites and compares the output with results.json. The verified run passed 32 backend tests and 60 link and report tests.

The shared website remains unchanged. For a manual trial in a clean development checkout, run `git apply role6_integration_and_testing/backend.patch` from the repository root, then run `python evaluate.py` from backend with the environment activated. Follow the main README for website startup.

Watch [demo.mp4](demo.mp4) for the OTP, PIN scam, standalone URL, dashboard and evaluation walkthrough.

