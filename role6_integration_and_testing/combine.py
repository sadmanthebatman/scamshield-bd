"""Joins the three parts: ML model, message rules and link checker.

The highest score decides: safe 0-29, suspicious 30-59, dangerous 60-100.
"""
import re

from .ml_model import load_model
from .team import (RULES, check_link, check_message, check_message_links, defang,
                   extract_links, get_label, make_report, report_text)

ML_LIMIT = 0.50     # from Mahamudul's handover notes: below 50 the ML score counts as safe
FLAGGED = 30
ML_REASON = "Our ML model found that this message is similar to known scams."
STRONG_TYPES = {rule["type"] for rule in RULES if rule["points"] >= 40}

model = load_model()


def as_link(text):
    """Return the link(s) when the input is nothing but links, otherwise None."""
    text = text.strip()
    links = extract_links(text)
    if links:
        rest = text
        for link in sorted(links, key=len, reverse=True):
            rest = rest.replace(link, " ")
        return text if not re.search(r"\w", rest) else None
    # Things such as 103.21.44.7/login, which the SMS link finder skips.
    if re.fullmatch(r"\S+", text) and "." in text and "@" not in text:
        if re.match(r"\d+(\.\d+){3}([:/?#]|$)", text):
            return "http://" + text
    return None


def _strong_type(rules_result):
    """The strongest 40 or 60 point rule. Weak signs do not name a scam."""
    return rules_result["scam_type"] if rules_result["scam_type"] in STRONG_TYPES else None


def check(text, ml=...):
    """Check one message or link and return everything the website shows."""
    ml = model if ml is ... else ml
    only_link = as_link(text)
    kind = "link" if only_link else "message"
    text = only_link or text

    link = check_message_links(text)
    link_score = link["score"] if link else 0
    probability = rules = None
    ml_score = rule_score = 0
    if kind == "message":
        rules = check_message(text)
        rule_score = rules["score"]
        if ml:
            probability = ml.predict(text)
            ml_score = round(100 * probability) if probability >= ML_LIMIT else 0

    score = max(ml_score, rule_score, link_score)
    label = get_label(score)
    # In a tie, prefer the part that can explain itself.
    decided_by = "none" if score == 0 else next(
        name for name, value in (("rules", rule_score), ("link", link_score), ("ml", ml_score))
        if value == score)

    scam_type = None
    if score >= FLAGGED:
        scam_type = (_strong_type(rules) if rules else None) \
            or ("Risky link" if link_score >= FLAGGED else "Other")

    report = make_report(text, {"score": score, "label": label})
    result = {
        "kind": kind, "score": score, "label": label,
        "scam_type": scam_type, "decided_by": decided_by,
        "ml": {"available": ml is not None, "used": probability is not None,
               "raw_score": None if probability is None else round(100 * probability),
               "score": ml_score, "reasons": [ML_REASON] if ml_score else []},
        "rules": {"used": rules is not None, "score": rule_score,
                  "reasons": rules["reasons"] if rules else []},
        "link": {"used": link is not None, "score": link_score,
                 "label": link["label"] if link else None,
                 "domain": defang(link["domain"]) if link else None,
                 "count": len(extract_links(text)),
                 "reasons": [r.replace(link["domain"], defang(link["domain"]))
                             for r in link["reasons"]] if link else []},
        "report": report, "report_text": report_text(report),
    }
    # Shared API contract for clients that do not display individual scores.
    result["reasons"] = list(dict.fromkeys(
        reason for part in ("rules", "link", "ml") for reason in result[part]["reasons"]
    ))
    return result
