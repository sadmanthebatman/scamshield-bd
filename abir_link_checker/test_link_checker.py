"""Run with:  pip install pytest   then   python -m pytest -q
The scam links are made-up examples. Do not open them."""
import pytest
from link_checker import check_link, check_message_links, extract_links

SAFE = [
    "https://www.bkash.com/en/about", "http://www.bkash.com", "https://nagad.com.bd/",
    "https://www.dutchbanglabank.com", "https://www.islamibankbd.com/login",
    "https://www.upaybd.com", "https://passport.gov.bd", "https://www.bracu.ac.bd",
    "https://www.prothomalo.com/business/bkash-offer-news", "https://github.com/login",
    "https://www.google.com/search?q=bkash", "https://junagadh.nic.in",
    "https://www.rocket.com", "https://nagarbarta.com", "https://bikash.com.np",
    "https://www.facebook.com/bkash", "https://bikash-photography.com",
]
SCAM = [
    "bkash-verify.xyz", "https://nagad.com.bd.login-secure.top", "http://bkaash.com/gift",
    "http://103.21.44.7/bkash/login", "https://bkash.com@evil-site.com/pin",
    "https://bk\u0430sh.com", "http://nagad-bonus.shop", "https://bkash.weebly.com/verify",
    "https://islami-bank-bd.online/kyc", "http://n4gad.com/offer",
    "https://rocket-offer.top", "http://bit.ly/win-bkash",
    "https://example-pay.com/bkash.apk", "hxxp://bkash-gift[.]club",
    "http://dbbl-update.site/account", "https://mybkashoffer.com",
    "https://pubalibangla.com.verify.xyz",
]

@pytest.mark.parametrize("url", SAFE)
def test_safe_links(url):
    assert check_link(url)["score"] < 30, check_link(url)

def test_safe_label_is_only_for_official_sites():
    assert check_link("https://www.bkash.com/en")["label"] == "safe"
    assert check_link("https://github.com")["label"] == "unknown"

@pytest.mark.parametrize("url", ["https://www.google.com.bd", "https://www.roblox.com/games",
                                 "https://web.whatsapp.com", "https://m.facebook.com/login"])
def test_real_global_sites(url):
    assert check_link(url)["score"] < 30, check_link(url)

@pytest.mark.parametrize("url", ["https://roblox.com.example-games.com", "https://coinbase-signin.web.app",
                                 "https://my-shop-offer.pages.dev", "https://whatsapp-win.top"])
def test_fake_global_sites_and_free_hosting(url):
    assert check_link(url)["score"] >= 30, check_link(url)

@pytest.mark.parametrize("url", SCAM)
def test_scam_links(url):
    assert check_link(url)["label"] in ("suspicious", "dangerous"), check_link(url)

def test_output_format():
    r = check_link("bkash-verify.xyz")
    assert set(r) == {"score", "label", "reasons", "url", "domain", "signs"}
    assert 0 <= r["score"] <= 100 and r["reasons"]

def test_finds_real_domain():
    assert check_link("https://nagad.com.bd.login-secure.top")["domain"] == "login-secure.top"

@pytest.mark.parametrize("bad", ["", None, "hello", "http://", "not a link", "http://[bad"])
def test_bad_input_does_not_crash(bad):
    assert check_link(bad)["label"] == "invalid"

def test_hidden_ip():
    assert check_link("http://1729768455/login")["domain"] == "103.26.44.7"

def test_extract_links():
    assert extract_links("আপনার bKash বন্ধ। যাচাই করুন: bkash-verify.xyz।") == ["bkash-verify.xyz"]
    assert extract_links("Pay 9.30 today.Call us or mail a@bkash.com") == []
    assert extract_links("See https://a.com/x, and b.top/y!") == ["https://a.com/x", "b.top/y"]

def test_rules_learned_from_bangla_messages():
    assert check_link("https://cutt.ly/wwE5YMXC")["score"] < 30          # phone company offers
    assert check_link("https://wa.me/8801000000000")["score"] >= 30      # private chat
    assert check_link("verifybankcard.com/UpdateBD")["score"] >= 30
    assert extract_links("B.Sc pass") == []

def test_message_returns_riskiest():
    r = check_message_links("Visit https://www.bkash.com or http://bkash-win.top")
    assert r["domain"] == "bkash-win.top"
    assert check_message_links("Dear customer, your bill is due") is None
