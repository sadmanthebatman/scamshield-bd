"""Live demo of Abir's part. Made-up messages; no link is opened.

    python abir_link_checker/demo.py            shows four sample SMS, one at a time
    python abir_link_checker/demo.py "any SMS"  checks your own message
"""
import sys

try:
    from .link_checker import check_message_links
    from .threat_report import make_report, report_text
except ImportError:
    from link_checker import check_message_links
    from threat_report import make_report, report_text

SAMPLES = [
    ("Fake bKash site",
     "আপনার bKash একাউন্ট বন্ধ! যাচাই করুন: http://bkash-verify.xyz/pin অথবা কল করুন ০১৭০০-০০০০০০"),
    ("Real name placed in front",
     "Nagad: your account is on hold. Login: https://nagad.com.bd.login-secure.top"),
    ("Job offer on WhatsApp",
     "ঘরে বসে দিনে ৫০০০ টাকা আয় করুন। যোগাযোগ: https://wa.me/8801800000000"),
    ("Official bKash link",
     "See our new offers at https://www.bkash.com/en"),
]


def show(title, sms):
    print("\n" + "=" * 64 + f"\n{title}\nSMS: {sms}\n" + "-" * 64)
    result = check_message_links(sms)
    if result is None:
        print("No link in this SMS. The message rules and ML model decide.")
        return
    print(f"RESULT: {result['label'].upper()}  {result['score']}/100")
    print(f"Real domain: {result['domain']}")
    for reason in result["reasons"]:
        print("  -", reason)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        text = " ".join(sys.argv[1:])
        show("Your message", text)
        print("\n" + report_text(make_report(text)))
    else:
        for number, (title, sms) in enumerate(SAMPLES, 1):
            show(f"{number}. {title}", sms)
            if sys.stdin.isatty():
                input("\nPress Enter for the next one...")
        print("\n" + "=" * 64 + "\nThreat report for message 1\n")
        print(report_text(make_report(SAMPLES[0][1])))
