"""Imports the other members' files from their own folders, unchanged."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = ROOT / "mahamudul_data_and_rules"
for folder in (ROOT, RULES_DIR):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from abir_link_checker.link_checker import check_link, check_message_links, extract_links  # noqa: E402,F401
from abir_link_checker.threat_report import defang, make_report, report_text  # noqa: E402,F401
from message_rules import RULES, check_message, get_label  # noqa: E402,F401
from text_cleaner import clean_text  # noqa: E402,F401
