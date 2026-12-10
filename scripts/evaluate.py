"""Measure how often the analyzer gives the expected verdict on the labelled test sets.

Run from the project root:
  python scripts\\evaluate.py              full system, feeds on
  python scripts\\evaluate.py --no-feeds   our own checks only (feeds report 'not listed')

--no-feeds isolates the structure, lookalike and certificate checks. The feeds report
'not listed', so the 'never Safe without a feed answer' rule does not apply.
"""
import csv
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.analyzer import analyze_url  # noqa: E402
from backend.feeds import NOT_LISTED, FeedResult  # noqa: E402

NO_FEEDS = [("NoFeeds", lambda url: FeedResult("NoFeeds", NOT_LISTED, "feeds switched off for this test"))]

TEST_FILES = [
    ROOT / "data" / "testset.csv",
    ROOT / "data" / "testset_phishing.csv",
    ROOT / "data" / "testset_openphish.csv",
]


def load_rows():
    rows = []
    for path in TEST_FILES:
        if path.exists():
            # utf-8-sig also reads files saved by Windows PowerShell, which may add a byte-order mark
            with path.open(encoding="utf-8-sig", newline="") as handle:
                rows.extend(csv.DictReader(line for line in handle if line.strip() and not line.startswith("#")))
    return rows


def main():
    no_feeds = "--no-feeds" in sys.argv
    output = ROOT / "data" / ("evaluation_no_feeds.csv" if no_feeds else "evaluation_results.csv")
    mode = "own checks only (no feeds)" if no_feeds else "full system (feeds on)"

    rows = load_rows()
    if not rows:
        print("No test rows found. Check the files in data\\.")
        return

    print(f"Mode: {mode}\n")
    results = []
    for row in rows:
        if no_feeds:
            result = analyze_url(row["url"], providers=NO_FEEDS)
        else:
            result = analyze_url(row["url"])  # no cache, so every run uses the live feeds
        correct = result.verdict == row["expected"]
        results.append({
            "group": row["group"],
            "url": row["url"],
            "expected": row["expected"],
            "got": result.verdict,
            "score": result.score,
            "correct": "yes" if correct else "no",
            "top_reason": result.reasons[0] if result.reasons else "",
        })
        print(f"{'OK  ' if correct else 'MISS'} {row['group']:<17} {result.verdict:<11} {result.score:>3}  {row['url']}")

    with output.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)

    totals = defaultdict(lambda: [0, 0])
    for item in results:
        totals[item["group"]][1] += 1
        if item["correct"] == "yes":
            totals[item["group"]][0] += 1

    print("\nSummary by group (correct / total)")
    for group, (ok, total) in totals.items():
        print(f"  {group:<17} {ok} / {total}")
    overall_ok = sum(ok for ok, _ in totals.values())
    overall_total = sum(total for _, total in totals.values())
    print(f"  {'overall':<17} {overall_ok} / {overall_total}")
    print(f"\nMode: {mode}. Full results saved to {output}")


if __name__ == "__main__":
    main()