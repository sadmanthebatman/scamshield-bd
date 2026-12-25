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

## Viva walkthrough

**Opening answer (about 40 seconds)**

“My role was to check that the three detectors work together and measure the trade-off between catching scams and warning innocent users. The repository already contained the maximum-score logic. I extended the API with a common reasons list, added missed scams and correctly accepted messages to the evaluation, and tested the thresholds through the API and dashboard. On BangalaBarta the combined system caught 81 of 87 scams, but it also warned eight legitimate users out of 123. That is why I report both recall and false alarms.”

**Which files should I show?**

1. Follow the Check button in frontend/components/Checker.tsx to POST /api/check in backend/app/main.py. Empty or oversized messages fail validation.
2. Open backend/app/team.py for the teammate imports and backend/app/combine.py for check(). A message can use all three detectors. Standalone URLs bypass the text detectors. The checker inspects URL strings without visiting them.
3. The TF-IDF logistic regression model estimates a probability. Below 0.50 it contributes zero. Otherwise its probability times 100 is rounded. Rules and URL analysis assign points. The highest effective score wins. Ties prefer rules, then links, then ML. Zero gives no winner.
4. Example with hypothetical scores of 10, 60 and 0 gives 60, dangerous. Averaging gives 23.3 and hides the strong warning. The maximum can also amplify a mistaken rule. A score of 60 does not mean a 60% chance of fraud.
5. Show score, label and deduplicated reasons in the API response. The website uses the individual explanations. db.py stores scores and metadata including time, type and label. It has no message or URL column. /api/stats summarizes checks. /api/results reads offline test measurements from results.json.
6. Open backend/evaluate.py for the five comparisons and backend/tests/test_backend.py for the automated checks. The last four functions add nine cases, including six boundary values.

**How do I calculate the metrics?**

Use BangalaBarta. TP means a caught scam, FN a missed scam, FP a false warning and TN a correctly accepted message.

- Precision asks how many warnings were right. TP / (TP + FP) = 81 / 89 = 91.0%.
- Recall asks how many scams were caught. TP / (TP + FN) = 81 / 87 = 93.1%.
- False alarm rate asks how many legitimate messages were flagged. FP / (FP + TN) = 8 / 123 = 6.5%.

**What is integration testing?** A unit test can check the metric formula alone. An integration test sends a request through FastAPI and verifies the verdict appears in SQLite-backed dashboard totals. The boundary tests control the rule score to isolate cutoffs. The mixed-input test uses the real rule and URL modules with and without ML.

**Why 29, 30, 59 and 60?** They sit on both sides of the two label changes. Testing only obvious examples would miss an incorrect greater-than comparison.

**If ML is unavailable?** Rules and URL checks still run. ML-only patterns may be missed. Check /api/health for model availability.

**Did you test a bot?** Telegram posts are a labelled dataset. The main branch contains no Telegram bot to connect. The implementation uses Next.js and FastAPI.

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
