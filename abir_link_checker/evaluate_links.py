"""Measure the link checker on a labelled CSV and print results for the report.

PhiUSIIL dataset (label 0 = phishing, 1 = safe):
  python evaluate_links.py PhiUSIIL_Phishing_URL_Dataset.csv --url URL --label label --scam 0 --sample 5000
Your own file with columns url,label (scam/safe):
  python evaluate_links.py my_links.csv
A link counts as flagged when it is suspicious or dangerous."""
import argparse, csv, random
from link_checker import check_link

p = argparse.ArgumentParser()
p.add_argument("csv"); p.add_argument("--url", default="url"); p.add_argument("--label", default="label")
p.add_argument("--scam", default="scam"); p.add_argument("--sample", type=int, default=0)
a = p.parse_args()

with open(a.csv, encoding="utf-8-sig", newline="") as f:
    rows = [(r[a.url], r[a.label].strip() == a.scam) for r in csv.DictReader(f)]
if a.sample and a.sample < len(rows):
    rows = random.Random(42).sample(rows, a.sample)

tp = fp = tn = fn = 0
missed, wrong = [], []
for url, is_scam in rows:
    flagged = check_link(url)["score"] >= 30
    if is_scam and flagged: tp += 1
    elif is_scam: fn += 1; missed.append(url)
    elif flagged: fp += 1; wrong.append(url)
    else: tn += 1

pct = lambda x, y: f"{100 * x / y:.1f}%" if y else "n/a"
print(f"Links tested: {len(rows)}\nScam caught: {tp}   Scam missed: {fn}\nSafe passed: {tn}   False alarms: {fp}")
print(f"Accuracy:  {pct(tp + tn, len(rows))}\nPrecision: {pct(tp, tp + fp)}\nRecall:    {pct(tp, tp + fn)}\nFalse alarm rate: {pct(fp, fp + tn)}")
print("\nMissed examples:", *missed[:5], sep="\n  "); print("\nFalse alarm examples:", *wrong[:5], sep="\n  ")
