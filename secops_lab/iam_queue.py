"""Order practice sign-ins using only information available at sign-in."""

import csv
import io


COLUMNS = ("case", "observation", "priority", "next check")
ORDER = {"High": 0, "Medium": 1, "Low": 2}


def assessment(known):
    count = known["warnings_30m"]
    warning = f"{count} warning" + ("" if count == 1 else "s")
    priority = "High" if count else "Medium"
    previous = known["previous_sign_in"]
    if known["mismatch_ids_24h"]:
        return f"{warning}, session mismatch", "High", "Check the flagged session"
    if known["reset_ids_24h"]:
        return f"{warning}, recent reset", priority, "Check reset timing"
    if previous and previous["same_client"] is False:
        return f"{warning}, browser or OS change", priority, "Compare browser and OS"
    if previous and previous["same_address"] is False:
        return f"{warning}, address change", priority, "Check for a network change"
    if count > 1:
        return warning, "Medium", "Compare warning times"
    if count:
        return warning, "Medium", "Compare the warning address"
    if not previous or None in (previous["same_client"], previous["same_address"]):
        return "No warnings, limited history", "Medium", "Check older sign-ins"
    total = known["sign_ins_30d"]
    sign_ins = "sign-in" if total == 1 else "sign-ins"
    return f"No warnings, {total} prior {sign_ins}", "Low", "Compare sign-in times"


def rows(cases):
    result = [(case["case"], *assessment(case["known"])) for case in cases]
    return sorted(result, key=lambda row: (ORDER[row[2]], row[0]))


def display(queue):
    headings = tuple(column.capitalize() for column in COLUMNS)
    widths = [max(map(len, column)) for column in zip(headings, *queue)]
    for row in (headings, *queue):
        print(" | ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip())


def export_csv(queue, path):
    """Allow the same export twice without overwriting a different file."""
    if path.suffix.lower() != ".csv":
        raise ValueError("Choose a .csv file for the queue.")
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(COLUMNS)
    writer.writerows(queue)
    data = output.getvalue().encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as stream:
            stream.write(data)
    except FileExistsError:
        if not path.is_file() or path.stat().st_size != len(data) or path.read_bytes() != data:
            raise ValueError(f"{path} already exists. Choose another filename.") from None
