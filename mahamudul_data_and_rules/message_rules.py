"""
message_rules.py - ScamShield BD, Role 1: data and message rules

check_message("...") looks for scam signs in a Bangla, English or Banglish
message. It returns a score, a label, the reasons and the scam type.

The points match our group's limits (30 = suspicious, 60 = dangerous):
    60 points: dangerous on its own (asking for a PIN or OTP)
    40 points: a strong sign. One is suspicious, two are dangerous
    10 points: a weak sign. It only matters together with other signs
"""
import re

from text_cleaner import clean_text

WINDOW = 9    # "close together" means inside the same 9 words. 9 and 10 gave the best F1 in training, almost the same


def word_list(line):
    """Turn "one, two, three" into a list of cleaned words."""
    return [clean_text(word) for word in line.split(",")]


# Harmless phrases. We remove them first, so that "do not share your OTP" is not
# mistaken for "share your OTP", and "takes 3 days" is not mistaken for "PIN is needed".
SAFE_PHRASES = word_list(
    "শেয়ার করবেন না, শেয়ার করবেননা, দিবেন না, দেবেন না, দিবেননা, বলবেন না, বলবেননা, "
    "জানাবেন না, প্রকাশ করবেন না, দিতে হবে না, চাইবে না, চায় না, "
    "do not share, don t share, dont share, never share, not to share, do not tell, never tell, "
    "do not give, never give, do not send, never send, never ask, will not ask, send money tk, income tax, "
    "share korben na, share korbenna, diben na, deben na, bolben na, janaben na, dite hobe na, "
    "days লাগবে, মিনিট লাগবে, ঘন্টা লাগবে, ঘণ্টা লাগবে, days lagbe, minute lagbe, ghonta lagbe, "
    "ব্যাংক বন্ধ, bank bondho, bank closed, bank is closed, বন্ধ সিম, প্রতিদিন চার্জ, চার্জ প্রতিদিন, "
    "your pathao, for pathao, pathao otp, pathao app, pathao food, pathao অ্যাপ, পাঠাও otp, পাঠাও অ্যাপ, পাঠাও ফুড, "
    "বন্ধ থাকবে, bondho thakbe, use it to verify, code to verify, otp to verify, if unauthorized, if unauthorised"
)

# Each rule has:
#   words    phrases to look for
#   near     (some rules) a second list. One of these must be close to the first (see WINDOW)
#   pattern  (some rules) a pattern instead of words, for phone numbers and links
# The comment above each rule says where the idea came from. "3 / 0" means the rule matched
# 3 scams and 0 safe messages in train.csv (592 scams, 2,879 safe messages).
RULES = [
    # ---------- 60 points: dangerous on its own ----------
    {   # bKash security tips: bKash never asks for your PIN or codes. Training: 41 / 1
        "type": "PIN or OTP theft",
        "points": 60,
        "reason": "It asks for your PIN, OTP or password. bKash, Nagad and banks never ask for these.",
        "words": word_list(
            "পিন, ওটিপি, পাসওয়ার্ড, গোপন নম্বর, গোপন নাম্বার, গোপন কোড, ভেরিফিকেশন কোড, সংখ্যার কোড, ডিজিটের কোড, "
            "কোডটা, কোডটি, কোড টা, কোড টি, কোড নম্বর, "
            "pin, otp, password, passcode, verification code, security code, secret code, the code, that code, cvv, "
            "code ta, code ti, digit code, digit er code, pinta, otpta, p i n, o t p"),
        "near": word_list(
            "দিন, দেন, দাও, দিবেন, দেবেন, দিতে হবে, প্রদান করুন, বলুন, বলেন, বলবেন, জানান, পাঠান, পাঠাও, পাঠিয়ে, "
            "শেয়ার করুন, লাগবে, দরকার, "
            "send, share, tell, give, reply, submit, provide, need your, forward, text me, "
            "sending, submitting, entering, with otp, via otp, using otp, using your otp, verify otp, otp now, otp required, bank otp, "
            "din, den, dao, dio, dien, diyen, diben, deben, dite hobe, bolun, bolen, bolben, janan, janaben, "
            "pathan, pathao, pathiye, pathaiyen, lagbe, dorkar"),
    },
    # ---------- 40 points: strong signs ----------
    {   # bKash fraud list: gambling. Training: 46 / 1
        "type": "Betting or casino",
        "points": 40,
        "reason": "It invites you to bet or gamble. bKash warns people about these offers.",
        "words": word_list(
            "বাজি, ক্যাসিনো, কেসিনো, বেটিং, বেট করুন, জুয়া, "
            "casino, betting, bet now, place a bet, baji, jua"),
    },
    {   # bKash security tips: do not respond to lottery, prize or competition messages. Training: 135 / 41
        "type": "Fake prize",
        "points": 40,
        "reason": "It offers a prize, a gift or a lottery. bKash tells people not to reply to such messages.",
        "words": word_list(
            "লটারি, লটারী, লাকি ড্র, জিতেছেন, জিতুন, জেতার সুযোগ, জিতে নিন, বিজয়ী, ভাগ্যবান, পুরস্কার, পুরষ্কার, "
            "লক্ষ টাকা পেয়েছে, লাখ টাকা পেয়েছে, নির্বাচিত হয়েছেন, উপহার, গিফট কার্ড, গিফট ভাউচার, দাবি করুন, দাবি করতে, "
            "lottery, lotari, lotary, lucky draw, winner, you have won, you won, you ve won, number won, prize, gift card, "
            "claim your, you have been selected, selected for a free, selected for exclusive, to claim, giveaway, reply yes, lucky customer, free gift, "
            "jitechen, jitecen, jitsen, jitesen, jite nin, lakh taka peyeche, lakh taka paisen, gift peyechen, gift paben, "
            "bijoyi, puroskar, puroshkar, puruskar, purushkar, upohar"),
    },
    {   # bKash fraud list: "money has been sent to you by mistake". Training: 0 / 1
        "type": "Wrong-number money",
        "points": 40,
        "reason": "It says money was sent to you by mistake. Check your real balance before you do anything.",
        "words": word_list("টাকা, taka, tk, money"),
        "near": word_list(
            "ভুলে, ভুল করে, ভুলবশত, ভুলক্রমে, ভুল নাম্বারে, ভুল নম্বরে, "
            "vule, bhule, vul e, bhul e, vul kore, bhul kore, vul number, by mistake, mistakenly, accidentally, wrong number"),
    },
    {   # police (CID) and newspaper warnings: job scams. bKash fraud list: illegal investments. Training: 103 / 5
        "type": "Fake job or investment",
        "points": 40,
        "reason": "It promises easy income or quick profit. This is a common scam.",
        "words": word_list(
            "ইনকাম, উপার্জন, রোজগার, আয় করুন, আয় করতে, ঘরে বসে কাজ, পার্ট টাইম, পার্টটাইম, রেফার, মাইনিং, "
            "মাসিক বেতন, বেতন প্রতিদিন, বেতন পাবেন, আকর্ষণীয় চাকরি, চাকরির সুযোগ, চাকরির প্রস্তাব, কাজের ভিসা, "
            "ইনভেস্ট, বিনিয়োগ, দ্বিগুণ, টাকা রাখলে, নিশ্চিত লাভ, ট্রেডিং, ক্রিপ্টো, বিটকয়েন, "
            "income, inkam, earn money, can earn, earn up to, earn daily, "
            "part time, work from home, online job, online work, online task, easy job, no experience, refer korle, mining, monthly salary, daily salary, high salary, "
            "ghore bose, work visa, kaj er visa, "
            "invest, investment, double your money, taka rakhle, digun, crypto, bitcoin, forex, trading, usdt"),
    },
    {   # training data: money and "every day" close together. Training: 28 / 3
        "type": "Daily income offer",
        "points": 40,
        "reason": "It promises money every day. Real jobs do not work like this.",
        "words": word_list("টাকা, taka, tk, bdt"),
        "near": word_list(
            "প্রতিদিন, দৈনিক, দিনে, ডেইলি, ডেলি, "
            "daily, per day, a day, every day, protidin, doinik, dine"),
    },
    {   # bKash fraud list: fake donation, allowance and stipend messages. Training: 13 / 0
        "type": "Fake aid",
        "points": 40,
        "reason": "It offers an allowance, a stipend or a donation. Check with the office directly.",
        "words": word_list(
            "উপবৃত্তি, ভাতা, অনুদান, প্রণোদনা, ভর্তুকি, স্কলারশিপ, সরকারি সহায়তা, "
            "upobritti, upobitti, vata, bhata, onudan, sorkari sohayota, sorkar theke, "
            "stipend, allowance, donation, subsidy, scholarship, government grant, relief fund"),
        "near": word_list(
            "যোগাযোগ, কল, ক্লিক, লিংকে, নির্বাচন, নির্বাচিত, নিশ্চিত, এসেছে, তুলতে, নিতে, পেতে, আবেদন করতে, "
            "দেওয়া হচ্ছে, contact, call, click, claim, selected, register, approved, "
            "jogajog, link, tulte, nite, pete, asche, esheche, dicche, nirbachito"),
    },
    {   # training data: easy loan offers. A reminder about a real loan does not match. Training: 21 / 2
        "type": "Easy loan offer",
        "points": 40,
        "reason": "It offers a loan that is too easy. Real banks check your papers first.",
        "words": word_list("লোন, ঋণ, loan, lon"),
        "near": word_list(
            "জামানত, ছাড়া, ছাড়াই, সহজ, সহজে, নিশ্চিত, অনুমোদিত, পেতে, পান, নিন, সুবিধা, "
            "approved, approval, instant, easy, offer, without, no, zero, any purpose, minutes, "
            "paben, nin, charai, chara, sohoj, sohoje, shohoje"),
    },
    {   # bKash fraud list: advance payment. Training: 6 / 0
        "type": "Advance payment",
        "points": 40,
        "reason": "It asks you to pay first. Real prizes, jobs and loans do not ask for money first.",
        "words": word_list(
            "রেজিস্ট্রেশন ফি, রেজিষ্ট্রেশন ফি, প্রসেসিং ফি, সার্ভিস ফি, জয়েনিং ফি, এড ফি, কাস্টমস চার্জ, অগ্রিম টাকা, অগ্রিম পেমেন্ট, এডভান্স, "
            "আগে পাঠাতে, আগে দিতে, আগে বিকাশ, আগে পেমেন্ট, "
            "registration fee, processing fee, service fee, joining fee, customs fee, customs charge, "
            "charge first, fee first, pay first, advance taka, advance dite, agrim, age pathate, age dite, age bkash, age payment"),
    },
    {   # newspaper warnings: scammers ask for national ID and card details. Training: 24 / 0
        "type": "Asks for personal details",
        "points": 40,
        "reason": "It asks for your ID, card or bank details. Do not send them in a message.",
        "words": word_list(
            "এনআইডি, জাতীয় পরিচয়পত্র, কার্ডের তথ্য, কার্ড নম্বর, ব্যাংকের তথ্য, ব্যাংকের বিবরণ, ব্যক্তিগত তথ্য, "
            "আপনার তথ্য, পাসপোর্ট, "
            "nid, your details, your information, card number, card er number, card details, bank details, account number, "
            "personal information, account details, payment information, payment info, billing info, credentials, social security"),
        "near": word_list(
            "দিন, দেন, প্রদান করুন, পাঠান, লিখুন, লেখান, নিশ্চিত, যাচাই, প্রয়োজন, লাগবে, জানান, "
            "send, give, reply, submit, provide, confirm, verify, update, change, "
            "din, den, diyen, pathan, lekhan, likhun, lagbe, janan"),
    },
    {   # bKash fraud list: "your account is blocked", "update your information". Training: 161 / 6
        "type": "Account threat",
        "points": 40,
        "reason": "It says your account or card needs action. Check in the official app, not through this message.",
        "words": word_list(
            "একাউন্ট, অ্যাকাউন্ট, এ্যাকাউন্ট, ব্যাংক, কার্ড, সিম, বিকাশ, নগদ, রকেট, ইমেল, ইমেইল, ফেসবুক, "
            "মোবাইল নম্বর, পরিচয়, সংযোগ, "
            "account, acount, bank, card, sim, bkash, bikash, nagad, rocket, email, facebook, identity, "
            "login, password, transaction, wallet, paypal, apple id"),
        "near": word_list(
            "বন্ধ, ব্লক, স্থগিত, সাসপেন্ড, নিষ্ক্রিয়, লক, বাতিল, ত্রুটি, সমস্যা, সন্দেহজনক, অজানা, অবৈধ লেনদেন, "
            "হালনাগাদ, আপডেট, যাচাই, ভেরিফাই, লগইন করুন, পুনরায় চালু, কল করুন, "
            "block, blocked, suspend, suspended, deactivated, disconnected, locked, closed, frozen, restricted, hacked, "
            "problem, verify, not verified, update, confirm your, suspicious, unusual, unauthorized, unrecognized, expired, failed login, at risk, suspension, "
            "log in now, "
            "bondho, bondo, off hoye, off hobe, sthogito, batil, somossa, login korun, call korun"),
    },
    {   # bKash fraud list: someone pretends to be a friend or relative. Training: 7 / 15 (see the report)
        "type": "Asks for money",
        "points": 40,
        "reason": "It asks you to send money. First call the person on a number you already know.",
        "words": word_list("টাকা, taka, tk, money"),
        "near": word_list(
            "পাঠান, পাঠাও, পাঠালে, পাঠিয়ে দিন, পাঠিয়ে দাও, পাঠাতে হবে, সেন্ড করুন, বিকাশ করুন, বিকাশ করো, নগদ করুন, "
            "send, can you transfer, please transfer, "
            "pathan, pathao, pathaiyo, pathaiyen, pathaile, pathate hobe, pathaye den, send koren, "
            "bkash korun, bkash koro, bkash koiro, bkash koren, bikash korun, nagad korun"),
    },
    {   # training data: "pay now to avoid legal action". Training: 8 / 0
        "type": "Fake bill or fine",
        "points": 40,
        "reason": "It threatens you to make you pay a bill or a fine. Check it in the official app or office first.",
        "words": word_list("bill, fee, fine, fines, dues, loan, overdue, payment required, বিল, বকেয়া, জরিমানা, ঋণ, bokeya, jorimana"),
        "near": word_list(
            "pay immediately, legal action, avoid penalty, avoid penalties, avoid fees, avoid disconnect, cut off, must be cleared, "
            "আইনি ব্যবস্থা, মামলা, mamla"),
    },
    {   # training data: "click here", "click this link". Training: 109 / 0
        "type": "Pushes a link",
        "points": 40,
        "reason": "It pushes you to click a link. Open the official app or website yourself instead.",
        "words": word_list(
            "এখানে ক্লিক, এখানে লগইন, লিংকে ক্লিক, লিঙ্কে ক্লিক, লিংক ক্লিক, এই লিংকে, এই লিঙ্কে, নিচের লিংকে, "
            "নিচের লিঙ্কে, লিংকে যান, লিঙ্কে যান, লিঙ্কটি অনুসরণ, "
            "click here, click the link, click this link, click link, visiting this link, secure link, provided link, "
            "tap here, tap the link, open the link, follow the link, "
            "link e click, ekhane click, ei link e, nicher link, link e jan, link e giye"),
    },
    # ---------- 10 points: weak signs ----------
    {   # Training: 155 / 223
        "type": "Urgency",
        "points": 10,
        "reason": "It tries to rush you.",
        "words": word_list(
            "জরুরি, জরুরী, এখনই, এখনি, এক্ষুনি, এক্ষুণি, আজই, আজকের মধ্যে, ঘন্টার মধ্যে, ঘণ্টার মধ্যে, "
            "মিনিটের মধ্যে, তাড়াতাড়ি, জলদি, অবিলম্বে, শেষ সুযোগ, দেরি না করে, দ্রুত, "
            "urgent, urgently, immediately, right now, act now, last chance, within 24 hours, today only, "
            "joldi, jaldi, taratari, ekhoni, ekhuni, akhoni, akhuni, joruri, ajkei, ajker moddhe, druto"),
    },
    {   # Training: 122 / 46
        "type": "Personal phone number",
        "points": 10,
        "reason": "It gives a personal mobile number. The real bKash helpline is the short number 16247.",
        "pattern": r"01[\dx]{3}[- ]?[\dx]{6}",       # 11 digits starting with 01. x is a hidden digit
    },
    {   # Training: 191 / 716
        "type": "Link",
        "points": 10,
        "reason": "It contains a link. Do not open it before you check it.",
        "pattern": r"https?://|www\.|\w\.(com|net|org|info|xyz|top|link|site|online|shop|ly|me|bd)\b",
    },
    {   # Training: 77 / 3
        "type": "Moves the chat",
        "points": 10,
        "reason": "It moves you to WhatsApp, Telegram or inbox, where nobody checks the messages.",
        "words": word_list("ইনবক্স, হোয়াটসঅ্যাপ, টেলিগ্রাম, inbox, whatsapp, telegram, imo, wa me, t me"),
    },
]


def only_words(text):
    """Remove punctuation and the safe phrases, so only words are left."""
    text = re.sub(r"(\d)[,.](\d)", r"\1\2", text)          # 3,000 becomes 3000, so it is one word
    text = re.sub(r"[^a-z0-9\u0980-\u09ff]+", " ", text)   # keep a-z, 0-9 and Bangla letters
    text = re.sub(r"\d{4,} to verify", " ", text)          # real code messages say "use 482913 to verify your account"
    words = text.split()
    if words and words[0] == "pathao":           # the first word is the company Pathao, not the word "send"
        words = words[1:]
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
