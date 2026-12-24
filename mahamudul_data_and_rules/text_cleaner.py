"""
text_cleaner.py - ScamShield BD

One cleaning function for the whole project. The notebooks, the ML model and
the message rules all use it, so a message looks the same everywhere.
"""
import re
import unicodedata

# Turns the Bangla digits ০-৯ into 0-9
BANGLA_DIGITS = str.maketrans("০১২৩৪৫৬৭৮৯", "0123456789")

# Characters you cannot see that sometimes hide between letters
INVISIBLE = ["\u200b", "\u200c", "\u200d", "\ufeff"]


def clean_text(text):
    """Return the message in one standard form. The meaning does not change."""
    text = str(text)
    for character in INVISIBLE:
        text = text.replace(character, "")       # remove invisible characters
    text = unicodedata.normalize("NFC", text)    # the same Bangla letter always gets the same code
    text = text.translate(BANGLA_DIGITS)         # ০১৭ becomes 017
    text = text.lower()                          # OTP becomes otp
    text = re.sub(r"\s+", " ", text)             # many spaces or new lines become one space
    return text.strip()
