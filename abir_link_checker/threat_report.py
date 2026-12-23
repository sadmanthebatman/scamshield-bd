"""ScamShield BD - threat report by Abir (Member 3).

Turns one scam SMS into a short security report:
  * indicators (IOCs): links, domains and phone numbers, written so nobody can tap them
  * the attack techniques used, with MITRE ATT&CK codes
  * a SHA-256 fingerprint, so two reports of the same SMS can be matched
  * what the user should do

It does NOT decide whether the SMS is a scam. That is combine.py's job (Member 6).

    from abir_link_checker.threat_report import make_report, report_text
    print(report_text(make_report(sms_text)))

The SMS itself is never stored in the report. Nothing is sent anywhere.
"""
import hashlib
import re
import sys
import unicodedata
from datetime import datetime, timezone

try:
    from .link_checker import check_link, extract_links
except ImportError:                                   # when run as a single file
    from link_checker import check_link, extract_links

_BANGLA_DIGITS = str.maketrans("০১২৩৪৫৬৭৮৯", "0123456789")
_BD_MOBILE = re.compile(r"(?<!\d)(?:\+?88)?[ -]?(01[3-9](?:[ -]?\d){8})(?!\d)")
_FOREIGN = re.compile(r"(?<!\d)\+(?!88)(\d(?:[ -]?\d){7,14})(?!\d)")
_CHAT_NUMBER = re.compile(r"(?:wa\.me/|whatsapp\.com/send/?\?phone=)\+?(\d{8,15})", re.I)

SMISHING = ("T1660", "Phishing", "Scam sent by SMS")
FAKE_DOMAIN = ("T1583.001", "Acquire Infrastructure: Domains", "Uses a look-alike or bait domain")
WEB_SERVICE = ("T1583.006", "Acquire Infrastructure: Web Services",
               "Hides behind a chat app, short link or free hosting service")
DOMAIN_SIGNS = {"brand", "global_brand", "misspelled", "mixed_script", "bait_name"}
SERVICE_SIGNS = {"chat", "shortener", "free_hosting", "code_hosting"}


def defang(link):
    """http://a.com/x -> hxxp://a[.]com/x  (cannot be tapped by accident)"""
    link = re.sub(r"^http", "hxxp", link, flags=re.I)
    head, slash, tail = link.partition("://") if "://" in link else ("", "", link)
    host, cut, path = re.match(r"([^/?#]*)([/?#]?)(.*)", tail, re.S).groups()
    return head + slash + host.replace("[.]", ".").replace(".", "[.]") + cut + path


def find_phones(text):
    """Bangladeshi and foreign numbers, including Bangla digits and WhatsApp links."""
    text = str(text or "").translate(_BANGLA_DIGITS)
    phones = ["+88" + re.sub(r"\D", "", m) for m in _BD_MOBILE.findall(text)]
    phones += ["+" + re.sub(r"\D", "", m) for m in _FOREIGN.findall(text)]
    phones += ["+" + ("88" + m if re.fullmatch(r"01\d{9}", m) else m)
               for m in _CHAT_NUMBER.findall(text)]
    return list(dict.fromkeys(phones))


def fingerprint(text):
    """Same SMS -> same code, even if spacing or capital letters differ."""
    text = unicodedata.normalize("NFKC", str(text or "")).casefold()
    return hashlib.sha256(" ".join(text.split()).encode("utf-8")).hexdigest()


def make_report(text, verdict=None):
    """Build the report. verdict is the optional final result from combine.py."""
    links = [r for r in map(check_link, extract_links(text)) if r["label"] != "invalid"]
    suspects = [r for r in links if r["label"] != "safe"]         # leave out official sites
    phones = find_phones(text)
    signs = {s for r in suspects for s in r["signs"]}

    techniques = [SMISHING] if suspects or phones else []
    if signs & DOMAIN_SIGNS:
        techniques.append(FAKE_DOMAIN)
    if signs & SERVICE_SIGNS:
        techniques.append(WEB_SERVICE)

    actions = ["Do not share your PIN, OTP or password with anyone."]
    if suspects:
        actions.append("Do not open the link. If you already did, change your password or PIN.")
    if phones:
        actions.append("Do not call, message or send money to the number. Block it.")
    actions.append("Contact the company through its official app or website and report the SMS.")

    return {
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "fingerprint": fingerprint(text),
        "verdict": {k: verdict[k] for k in ("score", "label")} if verdict else None,
        "links": [{"link": defang(r["url"]), "domain": defang(r["domain"]),
                   "score": r["score"], "label": r["label"],
                   "reasons": [x.replace(r["domain"], defang(r["domain"])) for x in r["reasons"]]}
                  for r in suspects],
        "phones": phones,
        "techniques": [{"id": i, "name": n, "why": w} for i, n, w in techniques],
        "actions": actions,
    }


def report_text(report):
    """The same report as plain text, ready to copy or print."""
    out = ["SCAMSHIELD BD - THREAT REPORT", f"Created: {report['created']}",
           f"SMS fingerprint (SHA-256): {report['fingerprint']}"]
    if report["verdict"]:
        out.append(f"Result: {report['verdict']['label']} ({report['verdict']['score']}/100)")
    out.append("\nINDICATORS TO CHECK OR BLOCK")
    for item in report["links"]:
        out.append(f"  Link:  {item['link']}  [{item['label']}, {item['score']}/100]")
        out += [f"         - {reason}" for reason in item["reasons"]]
    out += [f"  Phone: {phone}" for phone in report["phones"]]
    if not report["links"] and not report["phones"]:
        out.append("  None found in this SMS")
    if report["techniques"]:
        out.append("\nPOSSIBLE TECHNIQUES IF THIS IS A SCAM (MITRE ATT&CK)")
        out += [f"  {t['id']}  {t['name']}: {t['why']}" for t in report["techniques"]]
    out.append("\nWHAT TO DO")
    out += [f"  {n}. {action}" for n, action in enumerate(report["actions"], 1)]
    return "\n".join(out)


if __name__ == "__main__":
    sample = ("আপনার bKash একাউন্ট বন্ধ! যাচাই করুন: http://bkash-verify.xyz/pin "
              "অথবা কল করুন ০১৭০০-০০০০০০")
    print(report_text(make_report(" ".join(sys.argv[1:]) or sample)))
