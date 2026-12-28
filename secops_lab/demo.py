"""Review an anonymized sign-in offline before seeing what happened next."""

import argparse
import json
from pathlib import Path
import re
from textwrap import fill

from . import iam_queue


ROOT = Path(__file__).resolve().parents[1]
CHOICES = ("Close", "Verify", "Escalate")


def load_cases(review):
    path = ROOT / ("private/iam-review.json" if review else "data/iam-sample.json")
    if review and not path.is_file():
        raise ValueError("Run python3 scripts/build_iam_sample.py to prepare local review cases.")
    packet = json.loads(path.read_text(encoding="utf-8"))
    prefix = "R" if review else "P"
    cases = {}
    for case in packet["cases"]:
        name = case["case"]
        if not re.fullmatch(prefix + r"[0-9]{2}", name) or name in cases:
            raise ValueError(f"Invalid or repeated case ID in {path.name}")
        cases[name] = case
    if not cases:
        raise ValueError(f"No cases found in {path.name}")
    return cases


def duration(seconds):
    parts = []
    for length, unit in ((86400, "d"), (3600, "h"), (60, "m"), (1, "s")):
        value, seconds = divmod(seconds, length)
        if value:
            parts.append(f"{value}{unit}")
    return " ".join(parts) or "0s"


def show_comparison(event):
    client = {True: "match", False: "differ", None: "unavailable"}[event["same_client"]]
    address = {True: "matches", False: "differs", None: "unavailable"}[event["same_address"]]
    print(f"  Browser and OS families {client}. Network address {address}.")


def show_history(label, count, latest, hide_age=False):
    print(f"{label:<40} {count}")
    if latest:
        age = "" if hide_age else f"  ({duration(latest['seconds_ago'])} earlier)"
        print(f"  Latest event #{latest['source_event_id']}{age}")
        show_comparison(latest)
    elif count:
        print("  The latest events share a timestamp. No single comparison is available.")


def show_known(name, event_id, known, review):
    print(f"\n{name}  |  Successful sign-in  |  Source event #{event_id}")
    print("What was known at sign-in\n")
    show_history("Prior sign-ins in 30 days", known["sign_ins_30d"], known["previous_sign_in"])
    show_history("Password limit warnings in 30 minutes", known["warnings_30m"],
                 known["latest_warning"], hide_age=review)
    for label, key in (("Completed password resets", "reset_ids_24h"),
                       ("Session mismatch flags", "mismatch_ids_24h")):
        ids = known[key]
        references = "  " + ", ".join(f"#{i}" for i in ids) if ids else ""
        print(f"{label + ' in 24 hours':<40} {len(ids)}{references}")
    print()


def show_later(events):
    print("\nNext 7 days")
    if not events:
        print("No further activity of the tracked kinds was recorded for this account.")
    for event in events:
        delay = duration(event["first_after_seconds"])
        print(f"{event['activity']} (x{event['count']})  |  First after {delay}"
              f"  |  Event #{event['first_source_event_id']}")
        if "same_client" in event:
            show_comparison(event)
    print("The log has no incident labels. It can't confirm who signed in.")


def ask(prompt):
    while True:
        answer = input(prompt + " > ")
        if answer.strip().lower() in ("q", "quit"):
            raise EOFError
        if answer.strip():
            return answer
        print("Please enter a response or q to quit.")


def practice_decision():
    while True:
        answer = ask("[1] Close   [2] Verify   [3] Escalate").strip().lower()
        for index, choice in enumerate(CHOICES, 1):
            if answer in (str(index), choice.lower()):
                print(f"You chose {choice.lower()}.")
                return
        print("Choose 1, 2 or 3.")


def note_path(name):
    return ROOT / "private" / "iam-decisions" / f"{name}.json"


def review_decision(name, event_id):
    path = note_path(name)
    if path.exists():
        note = json.loads(path.read_text(encoding="utf-8"))
        if (not isinstance(note, dict) or note.get("case") != name
                or note.get("source_event_id") != event_id
                or any(not isinstance(note.get(k), str) or not note[k].strip()
                       for k in ("decision", "reasoning"))):
            raise ValueError(f"Saved review for {name} is incomplete or belongs to another sign-in.")
        print(f"Saved decision  {note['decision']}\nYour reasoning  {note['reasoning']}")
        return

    decision = ask("What would you do?")
    reasoning = ask("Why?")
    note = {"case": name, "source_event_id": event_id, "decision": decision, "reasoning": reasoning}
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    contents = json.dumps(note, indent=2, ensure_ascii=False) + "\n"
    with path.open("x", encoding="utf-8") as output:
        output.write(contents)
    print(f"Saved your review in {path.relative_to(ROOT)}.")


def choose(cases, review, requested):
    if not requested:
        options = [name + "*" if review and note_path(name).exists() else name for name in cases]
        print("\n" + fill("  ".join(options), width=76))
        if any(name.endswith("*") for name in options):
            print("* Saved. Select it to read your review.")
    while True:
        answer = (requested or ask("Choose a case by ID or number")).strip().upper()
        if re.fullmatch(r"[0-9]{1,2}", answer):
            answer = ("R" if review else "P") + answer.zfill(2)
        if answer in cases:
            return cases[answer]
        if requested:
            raise ValueError(f"Choose one of {', '.join(cases)}.")
        print("Choose a listed case or q to quit.")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m secops_lab.demo", description=__doc__)
    parser.add_argument("--case", help="Open a single case, for example P04")
    parser.add_argument("--review", action="store_true", help="Record your own local review")
    parser.add_argument("--queue", action="store_true", help="Show the four-column practice queue")
    parser.add_argument("--queue-csv", type=Path, metavar="FILE", help="Export the practice queue")
    args = parser.parse_args(argv)
    queue_requested = args.queue or args.queue_csv
    if queue_requested and (args.review or args.case is not None):
        parser.error("Use the practice queue separately from --review and --case.")
    try:
        cases = load_cases(args.review)
        if queue_requested:
            queue = iam_queue.rows(cases.values())
            if args.queue:
                iam_queue.display(queue)
            if args.queue_csv:
                iam_queue.export_csv(queue, args.queue_csv)
                print(f"Wrote {len(queue)} cases to {args.queue_csv}.")
            return
        mode = "local review" if args.review else "practice"
        print(f"IAM-UEBA v1  |  {len(cases)} {mode} cases  |  q to quit")
        if args.review:
            print("Your decision and reasoning will be saved locally before the follow-up.")
        elif not args.case:
            print("Run with --queue to see the suggested review order.")
        while True:
            case = choose(cases, args.review, args.case)
            name, event_id = case["case"], case["source_event_id"]
            show_known(name, event_id, case["known"], args.review)
            if args.review:
                review_decision(name, event_id)
            else:
                practice_decision()
            show_later(case["later"])
            if args.case:
                break
    except (EOFError, KeyboardInterrupt):
        print("\nReview ended.")
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
