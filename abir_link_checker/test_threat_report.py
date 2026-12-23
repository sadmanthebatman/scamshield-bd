from link_checker import check_link
from threat_report import defang, find_phones, fingerprint, make_report, report_text

SMS = "bKash বন্ধ! http://bkash-verify.xyz/pin কল ০১৭০০-০০০০০০ বা wa.me/8801800000000"

def test_defang_cannot_be_tapped_but_can_be_checked():
    assert defang("http://bkash-verify.xyz/a.b") == "hxxp://bkash-verify[.]xyz/a.b"
    assert defang("bit.ly/x") == "bit[.]ly/x"
    assert check_link(defang("http://bkash-verify.xyz"))["score"] == check_link("http://bkash-verify.xyz")["score"]

def test_phones():
    assert find_phones("০১৭০০-০০০০০০") == ["+8801700000000"]
    assert find_phones("+880 1700 000000, 8801700000000") == ["+8801700000000"]
    assert find_phones("+44 7700 900123") == ["+447700900123"]
    assert find_phones("Tk 1000, code 482913, 16247") == []

def test_fingerprint():
    assert fingerprint("Win  NOW ") == fingerprint("win now") != fingerprint("win later")

def test_report():
    r = make_report(SMS, {"score": 95, "label": "dangerous", "reasons": []})
    assert r["phones"] == ["+8801700000000", "+8801800000000"]
    assert [t["id"] for t in r["techniques"]] == ["T1660", "T1583.001", "T1583.006"]
    text = report_text(r)
    assert "http://" not in text and "bkash-verify.xyz" not in text and "বন্ধ" not in text and "95/100" in text

def test_plain_and_official_messages():
    assert make_report("Dinner at 8?")["techniques"] == []
    assert make_report("See https://www.bkash.com")["links"] == []
    assert report_text(make_report("")) and report_text(make_report(None))
