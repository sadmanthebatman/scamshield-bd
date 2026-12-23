"""ScamShield BD - link checker by Abir (Member 3).

check_link(url)      -> {"score", "label", "reasons", "url", "domain", "signs"}
extract_links(text)  -> list of links found in an SMS
check_message_links(text) -> result for the riskiest link, or None if no link

Labels: safe (official site), unknown (no known warning signs, 0-29),
suspicious (30-59), dangerous (60-100), invalid (not a link).

Links are analysed as TEXT ONLY. This file never opens or downloads a link.
Setup:  pip install tldextract
Try it: python link_checker.py "http://bkash-verify.xyz"
"""
import ipaddress
import re
import sys
import unicodedata
from urllib.parse import unquote, urlsplit

import tldextract

# Uses the domain list bundled with tldextract, so it works offline.
_extract = tldextract.TLDExtract(suffix_list_urls=())
# Second reader that also knows hosting services such as pages.dev and web.app.
_extract_hosting = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

# ---------------------------------------------------------------- settings
POINTS = {
    "brand": 50, "global_brand": 50, "free_hosting": 30, "code_hosting": 20,
    "random_name": 20, "misspelled": 40, "ip": 40, "at_sign": 40, "mixed_script": 40,
    "apk": 40, "shortener": 20, "brand_path": 25, "risky_ending": 20, "chat": 30, "bait_name": 40,
    "keyword": 15, "subdomains": 15, "http": 10, "long": 10, "port": 10,
}

# Bank domains come from Bangladesh Bank's list of scheduled banks:
# https://www.bb.org.bd/en/index.php/links/links/9
OFFICIAL = {
    # mobile money and phone operators
    "bkash.com", "nagad.com.bd", "upaybd.com", "grameenphone.com", "robi.com.bd",
    "teletalk.com.bd", "banglalink.net",
    # banks
    "abbl.com", "agranibank.org", "al-arafahbank.com", "bankasia-bd.com",
    "basicbankplc.com", "bdbl.com.bd", "bracbank.com", "citizensbankbd.com",
    "communitybankbd.com", "dhakabankltd.com", "dutchbanglabank.com", "ebl.com.bd",
    "eximbankbd.com", "fsiblbd.com", "globalislamibankbd.com", "ificbank.com.bd",
    "islamibankbd.com", "jamunabankbd.com", "janatabank-bd.com", "krishibank.org.bd",
    "meghnabank.com.bd", "mblbd.com", "midlandbankbd.net", "modhumotibankplc.com",
    "mutualtrustbank.com", "nblbd.com", "nccbank.com.bd", "nrbbankbd.com",
    "nrbcommercialbank.com", "onebankbd.com", "padmabankbd.com", "premierbankltd.com",
    "primebank.com.bd", "pubalibangla.com", "rupalibank.com.bd", "sbacbank.com",
    "shimantobank.com", "siblbd.com", "sjiblbd.com", "sonalibank.com.bd",
    "southeastbank.com.bd", "standardbankbd.com", "thecitybank.com",
    "trustbank.com.bd", "ucb.com.bd", "unionbank.com.bd", "uttarabank-bd.com",
    "bb.org.bd",
}

# Names scammers copy. These are distinctive, so one match is enough.
BRANDS = {
    "bkash": "bKash", "nagad": "Nagad", "upaybd": "upay", "dbbl": "Dutch-Bangla Bank",
    "dutchbangla": "Dutch-Bangla Bank", "bracbank": "BRAC Bank",
    "islamibank": "Islami Bank", "sonalibank": "Sonali Bank",
    "janatabank": "Janata Bank", "agranibank": "Agrani Bank",
    "rupalibank": "Rupali Bank", "pubalibank": "Pubali Bank",
    "grameenphone": "Grameenphone", "banglalink": "Banglalink", "teletalk": "Teletalk",
}
# Also ordinary words or used abroad, so they count only beside another sign.
WEAK_BRANDS = {
    "rocket": "Rocket", "upay": "upay", "robi": "Robi", "citybank": "City Bank",
    "primebank": "Prime Bank", "ebl": "Eastern Bank",
}
# Real words one letter away from a brand (Nagar = town, Bikash = a name).
WEAK_LOOKALIKES = {"nagar", "bikash"}

# International names copied in scams, with their real domains.
GLOBAL_BRANDS = {
    "facebook": {"facebook.com", "facebook.net"}, "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"}, "telegram": {"telegram.org"},
    "messenger": {"messenger.com"}, "tiktok": {"tiktok.com"}, "youtube": {"youtube.com"},
    "gmail": {"gmail.com"}, "google": {"google.com"}, "microsoft": {"microsoft.com"},
    "outlook": {"outlook.com"}, "icloud": {"icloud.com"}, "netflix": {"netflix.com"},
    "paypal": {"paypal.com", "paypal.me"}, "binance": {"binance.com"},
    "coinbase": {"coinbase.com"}, "metamask": {"metamask.io"}, "payoneer": {"payoneer.com"},
    "roblox": {"roblox.com"}, "steamcommunity": {"steamcommunity.com"},
    "linkedin": {"linkedin.com"}, "fiverr": {"fiverr.com"}, "upwork": {"upwork.com"},
    "amazon": {"amazon.com"}, "walmart": {"walmart.com"}, "daraz": {"daraz.com"},
    "foodpanda": {"foodpanda.com"}, "pathao": {"pathao.com"}, "dhl": {"dhl.com"},
    "fedex": {"fedex.com"}, "usps": {"usps.com"}, "aramex": {"aramex.com"},
}
# These run a separate site per country, such as google.com.bd.
COUNTRY_SITES = {"google", "amazon", "daraz", "foodpanda"}

# Services where anyone can publish a page for free. tldextract knows many more.
FREE_HOSTING = {
    "godaddysites.com", "gitbook.io", "framer.app", "weebly.com", "wixsite.com",
    "square.site", "systeme.io", "typedream.app", "webflow.io", "cprapid.com",
    "trycloudflare.com", "wordpress.com", "webnode.page", "jimdosite.com",
}
CODE_HOSTING = {"github.io", "gitlab.io", "readthedocs.io", "blogspot.com"}   # many honest pages

KEYWORDS = {
    "verify", "verification", "login", "signin", "secure", "security", "update",
    "confirm", "unlock", "blocked", "suspend", "suspended", "account", "wallet",
    "otp", "pin", "password", "kyc", "gift", "bonus", "prize", "reward", "winner",
    "win", "lottery", "offer", "cashback", "free", "claim", "refund", "helpline",
    "support", "rewards", "track", "tracking", "parcel", "delivery",
}
# Words scammers join together to build a name, such as verifybankcard.com.
ACTION_WORDS = ("verification", "verify", "activate", "update", "reset", "change", "secure",
                "confirm", "unlock", "claim", "increase", "complete", "clean", "win", "free")
OBJECT_WORDS = ("transaction", "insurance", "identity", "password", "payment", "account",
                "credit", "mobile", "number", "wallet", "topup", "limit", "phone", "email",
                "debit", "bank", "card", "info", "gift", "pin", "otp", "sim", "bd")
_BAIT_NAME = re.compile("(?:" + "|".join(ACTION_WORDS + OBJECT_WORDS) + "){2,}")

RISKY_ENDINGS = {
    "top", "xyz", "click", "icu", "buzz", "cyou", "cfd", "sbs", "rest", "tk", "ml",
    "ga", "cf", "gq", "loan", "win", "vip", "club", "live", "online", "site",
    "shop", "store", "fun", "work", "link", "monster", "bond", "homes", "help", "cc",
    "lol", "pw", "quest", "beauty", "hair", "autos",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd", "ow.ly", "cutt.ly",
    "rb.gy", "rebrand.ly", "shorturl.at", "t.ly", "tiny.cc", "s.id", "buff.ly",
    "bitly.com", "tny.im", "short.gy",
}
CHAT_LINKS = {"wa.me", "t.me", "chat.whatsapp.com", "api.whatsapp.com", "forms.gle"}

# Letters from other alphabets that look like English letters.
_LOOKALIKE = str.maketrans("аеорсухкѕіјһԁոɡν", "aeopcyxksijhdngv")


# ---------------------------------------------------------------- helpers
def _label(score):
    # "safe" is kept for official sites. A low score only means "nothing found".
    return "dangerous" if score >= 60 else "suspicious" if score >= 30 else "unknown"


def _edit_distance(a, b):
    """How many single-letter changes turn a into b (a swap of neighbours is 1)."""
    before, prev = None, list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        row = [i]
        for j, y in enumerate(b, 1):
            best = min(prev[j] + 1, row[-1] + 1, prev[j - 1] + (x != y))
            if i > 1 and j > 1 and x == b[j - 2] and a[i - 2] == y:
                best = min(best, before[j - 2] + 1)
            row.append(best)
        before, prev = prev, row
    return prev[-1]


def _clean(url):
    """Undo common hiding tricks and add a scheme when there is none."""
    url = unicodedata.normalize("NFKC", str(url or "")).strip().strip("<>\"'")
    url = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", url)          # invisible letters
    url = re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", url, flags=re.I)   # bkash[.]com
    url = re.sub(r"^hxxp", "http", url, flags=re.I)
    has_scheme = bool(re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I))
    return (url if has_scheme else "http://" + url), has_scheme


def _as_ip(host):
    """Return an IP address, including ones hidden as a plain or hex number."""
    try:
        if re.fullmatch(r"\d{8,10}|0x[0-9a-f]{1,8}", host):
            return ipaddress.ip_address(int(host, 0))
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _unicode_host(host):
    out = []
    for part in host.split("."):
        if part.startswith("xn--"):
            try:
                part = part.encode("ascii").decode("idna")
            except UnicodeError:
                pass
        out.append(part)
    return ".".join(out)


def _mixed_script(text):
    """English letters mixed with Cyrillic, Greek or Armenian look-alikes."""
    scripts = {unicodedata.name(ch, "?").split()[0] for ch in text if ch.isalpha()}
    return len(scripts) > 1 and bool(scripts & {"CYRILLIC", "GREEK", "ARMENIAN"})


def _words(host_part):
    """Words in the host: split on dots and hyphens, plus each label joined up."""
    words = []
    for label in host_part.split("."):
        words += label.split("-")
        if "-" in label:
            words.append(label.replace("-", ""))
    return [w for w in dict.fromkeys(words) if w]


def _contains_brand(word, brand):
    # Short names must start or end the word, so "junagadh" is not Nagad.
    if len(brand) >= 8:
        return brand in word
    return word.startswith(brand) or word.endswith(brand)


def _trim_keywords(word):
    """bkaashoffer -> bkaash, so a misspelling is seen beside another word."""
    for key in sorted(KEYWORDS, key=len, reverse=True):
        if word.endswith(key) and len(word) - len(key) >= 4:
            return word[: -len(key)]
        if word.startswith(key) and len(word) - len(key) >= 4:
            return word[len(key):]
    return word


def _find_brand(words):
    """Return (kind, brand name): exact, misspelled, weak or None."""
    for word in words:
        for key, name in BRANDS.items():
            if _contains_brand(word, key) or _contains_brand(_trim_keywords(word), key):
                return "exact", name
    weak = None
    for word in words:
        core = _trim_keywords(word)
        if core in WEAK_LOOKALIKES:
            weak = weak or ("weak", "bKash" if core == "bikash" else "Nagad")
            continue
        plain = core.translate(str.maketrans("034578", "oeastb"))
        for spelling in {core, plain, plain.replace("1", "l"), plain.replace("1", "i")}:
            for key, name in BRANDS.items():
                if len(key) >= 5 and abs(len(spelling) - len(key)) <= 1 \
                        and _edit_distance(spelling, key) <= 1:
                    return "misspelled", name
        for key, name in WEAK_BRANDS.items():
            if core == key or word == key + "bd":
                weak = weak or ("weak", name)
    return weak or (None, None)


def _find_global_brand(words, domain, ext):
    for word in words:
        core = _trim_keywords(word)
        for name, real in GLOBAL_BRANDS.items():
            hit = name in (word, core) or (len(name) >= 7 and _contains_brand(word, name))
            if not hit and len(name) >= 8 and abs(len(core) - len(name)) <= 1:
                hit = _edit_distance(core, name) <= 1
            if not hit or domain in real:
                continue
            if name in COUNTRY_SITES and ext.domain == name \
                    and ext.suffix.split(".")[-1] not in RISKY_ENDINGS:
                continue
            return name
    return None


def _looks_random(host_part):
    """True for names no person would choose, such as reyyi58476jlmbnzcas."""
    if re.search(r"\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}", host_part):
        return True
    for word in re.split(r"[.\-_]", host_part):
        if len(word) < 8 or not word.isascii():
            continue
        switches = len(re.findall(r"[a-z](?=\d)|\d(?=[a-z])", word))
        if switches >= 3 or re.search(r"[bcdfghjklmnpqrstvwxz]{6,}", word) \
                or re.search(r"\d{5,}", word):
            return True
    return False


# ---------------------------------------------------------------- main check
def check_link(url):
    """Score one link from 0 to 100 and explain the score."""
    full, has_scheme = _clean(url)
    invalid = {"score": 0, "label": "invalid", "reasons": ["This is not a valid link"],
               "url": str(url or ""), "domain": "", "signs": []}
    try:
        parts = urlsplit(full)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        return invalid
    if not host or re.search(r"\s", host):
        return invalid

    host = _unicode_host(host)
    ip = _as_ip(host)
    ext = _extract(host)
    if not ip and not (ext.domain and ext.suffix) and ext.suffix not in ("gov.bd", "mil.bd"):
        return invalid
    domain = str(ip) if ip else ".".join(p for p in (ext.domain, ext.suffix) if p)

    found, signs = [], []                       # (points, reason) and sign names

    def add(sign, reason):
        found.append((POINTS[sign], reason))
        signs.append(sign)

    result = {"url": str(url), "domain": domain, "signs": signs}
    if domain in OFFICIAL or ext.suffix in ("gov.bd", "mil.bd"):
        return {"score": 0, "label": "safe",
                "reasons": [f"{domain} is an official site"], **result}

    path = unquote(parts.path + "?" + parts.query).lower()

    # 1. Where does the link really go?
    if ip:
        add("ip", f"Uses a raw IP address ({ip}) instead of a website name")
    if "@" in parts.netloc:
        add("at_sign", f"Uses an @ sign to hide the real site, which is {domain}")
    if _mixed_script(host):
        add("mixed_script", "Uses foreign letters that look like English letters")
    if domain in SHORTENERS:
        add("shortener", "Short link that hides the real address")
    if domain in CHAT_LINKS or host in CHAT_LINKS:
        add("chat", "Opens a private chat or form, not a company website")

    hosting = _extract_hosting(host)
    if not ip and (hosting.is_private or domain in FREE_HOSTING):
        service = hosting.suffix if hosting.is_private else domain
        if service in CODE_HOSTING:
            add("code_hosting", f"Page on {service}, where anyone can publish")
        else:
            add("free_hosting", f"Page on {service}, a service where anyone can publish")

    # 2. General warning signs
    if not ip and _looks_random(".".join(p for p in (ext.subdomain, ext.domain) if p)):
        add("random_name", "The site name looks random or computer-made")
    if not ip and ext.suffix.split(".")[-1] in RISKY_ENDINGS:
        add("risky_ending", f"Unusual ending (.{ext.suffix}) often used in throwaway sites")
    host_words = [] if ip else _words(".".join(p for p in (ext.subdomain, ext.domain) if p)
                                     .translate(_LOOKALIKE))
    tokens = set(host_words) | set(re.split(r"[^a-z0-9]+", path))
    hits = sorted(tokens & KEYWORDS)
    if hits:
        add("keyword", "Uses pressure or bait words: " + ", ".join(hits[:3]))
    if re.search(r"\.apk\b", path):
        add("apk", "Downloads an Android app from outside the Play Store")

    name = ext.domain.replace("-", "")
    if not ip and _BAIT_NAME.fullmatch(name) and any(w in name for w in ACTION_WORDS):
        add("bait_name", "The site name is made only of bait words, not a company name")

    # 3. Is it pretending to be a known company?
    before_at = unquote(parts.netloc.rpartition("@")[0]).lower()
    kind, brand = _find_brand(host_words + _words(before_at))
    copied = next((d for d in sorted(OFFICIAL)
                   if ("." + ext.subdomain + ".").find("." + d + ".") >= 0), None)
    strong = [p for p, _ in found if p > POINTS["keyword"]]     # more than bait words
    host_bait = set(host_words) & KEYWORDS
    if kind == "exact":
        add("brand", f"Uses the name {brand}, but {domain} is not on our official list")
    elif copied:
        add("brand", f"Puts the official name {copied} in front, but the real site is {domain}")
    elif kind == "misspelled":
        add("misspelled", f"Looks like a misspelling of {brand}")
    elif kind == "weak" and (strong or host_bait):
        add("misspelled", f"May be copying {brand}, but {domain} is not on our official list")
    elif _find_global_brand(host_words, domain, ext):
        name = _find_global_brand(host_words, domain, ext)
        add("global_brand", f"Uses the name {name}, but the real site is {domain}")
    elif strong:
        for key, name in BRANDS.items():
            if any(_contains_brand(w, key) for w in re.split(r"[^a-z0-9]+", path) if w):
                add("brand_path", f"Mentions {name} inside a link with other warning signs")
                break

    # 4. Smaller signs
    if not ip and len([p for p in ext.subdomain.split(".") if p and p != "www"]) >= 3:
        add("subdomains", "Has many extra parts before the real domain")
    if has_scheme and parts.scheme.lower() == "http":
        add("http", "Not encrypted (http, not https)")
    if port and port not in (80, 443):
        add("port", f"Uses an unusual port number ({port})")
    if len(full) > 100:
        add("long", "Very long link")

    found.sort(key=lambda item: -item[0])
    score = min(100, sum(points for points, _ in found))
    reasons = [f"{reason} (+{points})" for points, reason in found] or \
              ["No known warning signs, but this does not prove the link is safe"]
    return {"score": score, "label": _label(score), "reasons": reasons, **result}


# ---------------------------------------------------------------- for Member 6
_LINK = re.compile(
    r"(?:h(?:tt|xx)ps?://[^\s<>\"']+)"
    r"|(?<![\w@.\-])(?:[a-z0-9\-]+(?:\.|\[\.\]))+[a-z]{2,}(?::\d+)?(?:[/?][^\s<>\"']*)?", re.I)


def extract_links(text):
    """Find links in an SMS, with or without http in front."""
    links = []
    for match in _LINK.finditer(str(text or "")):
        link = match.group().rstrip(".,;:!?)]}।’”")
        if text[match.end():match.end() + 1] == "@":           # email address
            continue
        if not re.match(r"h(tt|xx)p", link, re.I):
            host = re.split(r"[/:?]", _clean(link)[0][7:])[0]
            last = host.split(".")[-1]
            if not _extract(host).suffix:                       # not a real ending
                continue
            if "/" not in link and (last.istitle() or len(host.split(".")[-2]) == 1):
                continue                                        # "today.Call us", "B.Sc"
        if link not in links:
            links.append(link)
    return links


def check_message_links(text):
    """Check every link in a message and return the riskiest result."""
    results = [check_link(link) for link in extract_links(text)]
    results = [r for r in results if r["label"] != "invalid"]
    return max(results, key=lambda r: r["score"]) if results else None


if __name__ == "__main__":
    for item in sys.argv[1:] or ["https://www.bkash.com/en", "http://bkash-verify.xyz",
                                 "https://nagad.com.bd.login-secure.top/pin"]:
        r = check_link(item)
        print(f"\n{r['url']}\n  {r['label'].upper()}  score {r['score']}/100")
        for reason in r["reasons"]:
            print("  -", reason)
