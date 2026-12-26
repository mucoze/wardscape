"""Prints one Markdown table row for the step summary from a JSON report with history.

Usage: summary.py REPORT.json DISPLAY_NAME. Reads only counts and one date from the report; no
title, message or resource name reaches the summary.
"""

import json
import sys
from collections import Counter
from pathlib import Path


def main() -> int:
    report = json.loads(Path(sys.argv[1]).read_text())
    history = report.get("history")
    if history is None:
        return 1
    labels = Counter(item["history"]["label"] for item in report["findings"] if item.get("history"))
    compared = "history started" if history["started"] else history["previous_collected_at"]
    cells = [
        labels["new"],
        labels["returning"],
        labels["unchanged"],
        len(history["resolved"]),
        len(history["no_longer_present"]),
        len(history["now_unknown"]),
        compared,
    ]
    name = sys.argv[2].replace("|", "\\|").replace("`", "'").replace("\n", " ")
    print("| `" + name + "` | " + " | ".join(str(cell) for cell in cells) + " |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
