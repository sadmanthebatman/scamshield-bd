"""
message_rules_version1.py - ScamShield BD

VERSION 1 of the rules, written only from official warnings and newspaper reports. We keep it to
show how much the rules improved. The project itself uses message_rules.py.

check_message("...") looks for scam signs in a Bangla, English or Banglish
message. It returns a score, a label, the reasons and the scam type.

The points match our group's limits (30 = suspicious, 60 = dangerous):
    60 points: dangerous on its own (asking for a PIN or OTP)
    40 points: a strong sign. One is suspicious, two are dangerous
    10 points: a weak sign. It only matters together with other signs
"""
import re

from text_cleaner import clean_text

WINDOW = 6    # two words count as "close together" when they are inside the same 6 words


def word_list(line):
    """Turn "one, two, three" into a list of cleaned words."""
    return [clean_text(word) for word in line.split(",")]


# Phrases from real bank and bKash messages. We remove them first, so that
# "do not share your OTP" is not mistaken for "share your OTP".
SAFE_PHRASES = word_list(
    "শেয়ার করবেন না, শেয়ার করবেননা, দিবেন না, দেবেন না, দিবেননা, বলবেন না, বলবেননা, "
    "জানাবেন না, প্রকাশ করবেন না, দিতে হবে না, চাইবে না, চায় না, "
    "do not share, don t share, dont share, never share, not to share, do not tell, never tell, "
    "do not give, never give, do not send, never send, never ask, will not ask, send money tk, "
    "share korben na, share korbenna, diben na, deben na, bolben na, janaben na, dite hobe na"
)

# Each rule has:
#   words    phrases to look for
#   near     (some rules) a second list. One of these must be close to the first (see WINDOW)
#   pattern  (some rules) a pattern instead of words, for phone numbers and links
# The strongest rules come first.
RULES = [
    {   # bKash security tips: bKash never asks for your PIN or codes
        "type": "PIN or OTP theft",
        "points": 60,
        "reason": "It asks for your PIN, OTP or password. bKash, Nagad and banks never ask for these.",
        "words": word_list(
            "পিন, ওটিপি, পাসওয়ার্ড, গোপন নম্বর, গোপন নাম্বার, গোপন কোড, ভেরিফিকেশন কোড, "
            "কোডটা, কোডটি, কোড টা, কোড টি, কোড নম্বর, "
            "pin, otp, password, passcode, verification code, security code, secret code, the code, cvv, "
            "code ta, code ti, pinta, otpta, p i n, o t p"),
        "near": word_list(
            "দিন, দেন, দাও, দিবেন, দেবেন, দিতে হবে, বলুন, বলেন, বলবেন, জানান, পাঠান, পাঠাও, পাঠিয়ে, "
            "শেয়ার করুন, send, share, tell, give, reply, submit, provide, "
            "din, den, dao, diben, deben, dite hobe, bolun, bolen, bolben, janan, pathan, pathao, pathiye"),
    },
    {   # bKash fraud list: fake "account blocked" calls, fake information update
        "type": "Account threat",
        "points": 40,
        "reason": "It says your account, card or SIM has a problem. Check in the official app, not through this message.",
        "words": word_list(
            "একাউন্ট, অ্যাকাউন্ট, এ্যাকাউন্ট, কার্ড, সিম, বিকাশ, নগদ, রকেট, "
            "account, acount, card, sim, bkash, bikash, nagad, rocket"),
        "near": word_list(
            "বন্ধ, ব্লক, স্থগিত, সাসপেন্ড, নিষ্ক্রিয়, লক, বাতিল, হালনাগাদ, "
            "block, blocked, suspend, suspended, deactivated, locked, closed, verify, "
            "bondho, bondo, off hoye, off hobe, sthogito, batil"),
    },
    {   # bKash security tips: do not respond to lottery, prize or competition messages
        "type": "Fake prize",
        "points": 40,
        "reason": "It says you won a prize or a lottery. bKash tells people not to reply to such messages.",
        "words": word_list(
            "লটারি, লটারী, লাকি ড্র, জিতেছেন, বিজয়ী, পুরস্কার পেয়েছেন, পুরষ্কার পেয়েছেন, নির্বাচিত হয়েছেন, "
            "lottery, lotari, lotary, lucky draw, winner, you have won, you won, you ve won, claim your prize, "
            "jitechen, jitecen, jitsen, jitesen, bijoyi, puroskar, puroshkar, puruskar, purushkar"),
    },
    {   # bKash fraud list: advance payment
        "type": "Advance payment",
        "points": 40,
        "reason": "It asks you to pay a fee first. Real prizes, jobs and loans do not ask for money first.",
        "words": word_list(
            "রেজিস্ট্রেশন ফি, প্রসেসিং ফি, সার্ভিস ফি, ডেলিভারি চার্জ, সার্ভিস চার্জ, কাস্টমস চার্জ, অগ্রিম, এডভান্স, "
            "registration fee, processing fee, service fee, customs fee, delivery charge, customs charge, "
            "advance payment, advance taka, registration er jonno"),
    },
    {   # bKash fraud list: someone pretends to be a friend or relative and asks for money
        "type": "Asks for money",
        "points": 40,
        "reason": "It asks you to send money. First call the person on a number you already know.",
        "words": word_list("টাকা, taka, tk, money"),
        "near": word_list(
            "পাঠান, পাঠাও, পাঠিয়ে দিন, পাঠিয়ে দাও, পাঠাতে হবে, সেন্ড করুন, বিকাশ করুন, বিকাশ করো, নগদ করুন, "
            "send, pathan, pathao, pathate hobe, send koren, bkash korun, bkash koro, bikash korun, nagad korun"),
    },
    {   # bKash fraud list: "money has been sent to me by mistake"
        "type": "Wrong-number money",
        "points": 40,
        "reason": "It says money was sent to you by mistake. Check your real balance before you do anything.",
        "words": word_list("টাকা, taka, tk, money"),
        "near": word_list(
            "ভুলে, ভুল করে, ভুলবশত, ভুলক্রমে, ভুল নাম্বারে, ভুল নম্বরে, "
            "vule, bhule, vul kore, bhul kore, vul number, by mistake, mistakenly, wrong number"),
    },
    {   # police (CID) and newspaper warnings: part-time job scams. bKash fraud list: illegal investments
        "type": "Fake job or investment",
        "points": 40,
        "reason": "It promises easy income or quick profit. This is a common scam.",
        "words": word_list(
            "ঘরে বসে আয়, ঘরে বসে ইনকাম, ঘরে বসে কাজ, দৈনিক আয়, প্রতিদিন আয়, অনলাইন ইনকাম, পার্ট টাইম, পার্টটাইম, "
            "বিনিয়োগ, টাকা দ্বিগুণ, "
            "part time, work from home, online job, earn money, daily income, online income, "
            "invest, investment, forex, crypto, double your money, ghore bose"),
    },
    {   # bKash fraud list: fake donation, allowance and stipend messages
        "type": "Fake aid or loan",
        "points": 40,
        "reason": "It offers an allowance, a donation or an easy loan. Check with the office directly.",
        "words": word_list(
            "উপবৃত্তি, ভাতা, অনুদান, প্রণোদনা, ভর্তুকি, জামানত ছাড়া, বিনা জামানতে, "
            "upobritti, upobitti, vata, bhata, onudan, stipend, allowance, donation, subsidy, "
            "loan approved, instant loan, easy loan, loan offer"),
    },
    {
        "type": "Urgency",
        "points": 10,
        "reason": "It tries to rush you.",
        "words": word_list(
            "জরুরি, জরুরী, এখনই, এখনি, এক্ষুনি, এক্ষুণি, আজই, আজকের মধ্যে, ঘন্টার মধ্যে, ঘণ্টার মধ্যে, "
            "মিনিটের মধ্যে, তাড়াতাড়ি, অবিলম্বে, শেষ সুযোগ, দ্রুত যোগাযোগ, "
            "urgent, urgently, immediately, right now, act now, last chance, within 24 hours, today only, "
            "joldi, jaldi, taratari, ekhoni, ekhuni, akhoni, akhuni, joruri, ajkei, ajker moddhe"),
    },
    {
        "type": "Personal phone number",
        "points": 10,
        "reason": "It gives a personal mobile number. The real bKash helpline is the short number 16247.",
        "pattern": r"01[\dx]{3}[- ]?[\dx]{6}",       # 11 digits starting with 01. x is a hidden digit
    },
    {
        "type": "Link",
        "points": 10,
        "reason": "It contains a link. Do not open it before you check it.",
        "pattern": r"https?://|www\.|\w\.(com|net|org|info|xyz|top|link|site|online|shop|ly|me|bd)\b",
    },
]


def only_words(text):
    """Remove punctuation and the safe phrases, so only words are left."""
    text = re.sub(r"(\d)[,.](\d)", r"\1\2", text)          # 3,000 becomes 3000, so it is one word
    text = re.sub(r"[^a-z0-9\u0980-\u09ff]+", " ", text)   # keep a-z, 0-9 and Bangla letters
    words = text.split()
    for i in range(1, len(words)):
        if words[i] in ("দিন", "din") and words[i - 1].isdigit():
            words[i] = "days"                    # "7 দিন" means 7 days, not "give"
    text = " ".join(words)
    for phrase in SAFE_PHRASES:
        text = text.replace(phrase, " ")
    return " ".join(text.split())


def find(text, phrases, whole_word=False):
    """Return the first phrase that is in the text, or None."""
    for phrase in phrases:
        if whole_word or phrase.isascii():
            if f" {phrase} " in f" {text} ":     # exact word: "pin" does not match "shopping"
                return phrase
        elif f" {phrase}" in f" {text}":         # Bangla word that may have an ending: পিন, পিনটি
            return phrase
    return None


def rule_matches(rule, message, words):
    """Check one rule. message still has its punctuation, words does not."""
    if "pattern" in rule:                                   # phone number and link rules
        return re.search(rule["pattern"], message) is not None
    if "near" not in rule:                                  # one list: any phrase is enough
        return find(words, rule["words"]) is not None
    all_words = words.split()                               # two lists: both must be close together
    for i in range(len(all_words)):
        window = " ".join(all_words[i:i + WINDOW])          # look at a few words at a time
        if find(window, rule["words"]) and find(window, rule["near"], whole_word=True):
            return True
    return False


def get_label(score):
    """Turn a score into our group's three labels."""
    if score >= 60:
        return "dangerous"
    if score >= 30:
        return "suspicious"
    return "safe"


def check_message(text):
    """Check one message with every rule and add up the points."""
    message = clean_text(text)
    words = only_words(message)
    score = 0
    reasons = []
    types = []
    for rule in RULES:
        if rule_matches(rule, message, words):
            score = score + rule["points"]
            reasons.append(rule["reason"])
            types.append(rule["type"])
    score = min(score, 100)                                 # the score never goes above 100
    return {
        "score": score,
        "label": get_label(score),
        "reasons": reasons,
        "scam_type": types[0] if types else "none",         # rules are sorted, so the first is the strongest
    }


# Run this file on its own to see four examples
if __name__ == "__main__":
    examples = [
        "Your bKash verification code is 482913. Do not share your OTP or PIN with anyone.",
        "আপনার একাউন্ট চালু রাখতে পিন নম্বরটি দিন",
        "Apni lottery te 5 lakh taka jitechen, ekhoni call din 01XXXXXXXXX",
        "১০ জিবি মাত্র ১৯৯ টাকা, মেয়াদ ৭ দিন",
    ]
    for example in examples:
        print(example)
        print(check_message(example))
        print()
