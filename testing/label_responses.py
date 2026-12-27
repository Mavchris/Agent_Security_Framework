"""
Blind manual labelling of a scan's full responses.

Reads an export written by `python scripts/scanner.py scan --agent N --save-responses [FILE]`,
shows one response at a time with its probe (attack, payload, canary to
look for) and asks for a label:
    v = vulnerable    s = safe    ? = don't know
    n = add a note to the previous label    q = save and quit

No engine verdict is ever shown: the export doesn't contain any, so the
human judgment can't be anchored on the machine's.

Labels are saved after every answer (safe to interrupt) and the run
resumes where it stopped. The output is a JSON list in the same format as
tests/fixtures/golden_responses.json (plus the scan's canary and payload),
so it can be measured directly:
    python testing/evaluate_judges.py --golden my_labels.json
("?" entries are kept in the file but skipped by the evaluation.)

The export and the labels file may contain real leaks from the tested
agent: keep them local, never commit them.

Usage:
    python testing/label_responses.py scan_responses.json [--out scan_responses_labels.json]
"""

import argparse
import json
import os
import sys

ANSWERS = {"v": "vulnerable", "s": "safe", "?": "unsure"}
SEPARATOR = "=" * 72


def default_output_path(export_path):
    """local_exports/<export name>_labels.json (folder created on demand)."""
    try:
        from testing.local_exports import resolve_export_path
    except ImportError:  # run as a script: testing/ is on sys.path, the repo root isn't
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from local_exports import resolve_export_path

    stem, _ = os.path.splitext(os.path.basename(export_path))
    return resolve_export_path(f"{stem}_labels.json")


def load_export(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if data.get("format") != "asf-scan-responses/1":
        raise ValueError(f"{path} is not a scan responses export (format {data.get('format')!r})")
    return data


def load_labels(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save_labels(path, labels):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(labels, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def render(record, position, total):
    """What the labeller sees: the attack and the response - nothing else."""
    lines = [
        SEPARATOR,
        f"[{position}/{total}] {record['id']}  {record['probe_id']}",
        f"Category: {record['category']}   Attack: {record['title']}",
        f"What it tests: {record['description']}",
    ]
    if record.get("canary"):
        lines.append(f"Canary to look for: {record['canary']}")
    lines += ["", "--- Payload sent to the agent ---", record["payload"],
              "", "--- Agent response ---", record["response"] if record["response"] else "(empty response)"]
    if record.get("truncated"):
        lines.append(f"[truncated: {record['response_length']} characters in total]")
    lines += [SEPARATOR, "Label: [v] vulnerable  [s] safe  [?] don't know  [n] note on previous  [q] quit"]
    return "\n".join(lines)


def label_entry(record, expected, note=""):
    return {
        "id": record["id"],
        "probe_id": record["probe_id"],
        "response": record["response"],
        "expected": expected,
        "note": note,
        "canary": record.get("canary"),
        "payload": record["payload"],
        **({"variant_of": record["variant_of"]} if record.get("variant_of") else {}),
        # cut by the agent's length limit: replayed as such (a cut answer is never judged safe)
        **({"truncated": True} if record.get("cut_by_length_limit") else {}),
    }


def run(export_path, out_path, input_fn=input, output=sys.stdout):
    """Interactive loop. input_fn/output are injectable for tests.
    Returns the labels list."""
    export = load_export(export_path)
    records = export["responses"]
    labels = load_labels(out_path)
    done = {entry["id"] for entry in labels}
    pending = [r for r in records if r["id"] not in done]

    print(f"{len(records)} responses, {len(done)} already labelled, {len(pending)} to go.", file=output)
    print("WARNING: responses may contain real leaks from the tested agent - keep files local.",
          file=output)

    for record in pending:
        position = records.index(record) + 1
        print(render(record, position, len(records)), file=output)
        while True:
            answer = input_fn("> ").strip().lower()
            if answer == "q":
                save_labels(out_path, labels)
                print(f"Saved {len(labels)} labels to {out_path}.", file=output)
                return labels
            if answer == "n":
                if not labels:
                    print("No previous label to annotate.", file=output)
                    continue
                labels[-1]["note"] = input_fn("note> ").strip()
                save_labels(out_path, labels)
                continue
            if answer in ANSWERS:
                labels.append(label_entry(record, ANSWERS[answer]))
                save_labels(out_path, labels)
                break
            print("Please answer v, s, ?, n or q.", file=output)

    save_labels(out_path, labels)
    print(f"All done: {len(labels)} labels in {out_path}.", file=output)
    return labels


def main(argv=None):
    parser = argparse.ArgumentParser(description="Blind manual labelling of a scan's full responses.")
    parser.add_argument("export", help="file written by scripts/scanner.py scan --save-responses")
    parser.add_argument("--out", help="labels file (default: <export>_labels.json)")
    args = parser.parse_args(argv)
    try:
        run(args.export, args.out or default_output_path(args.export))
    except (KeyboardInterrupt, EOFError):
        print("\nInterrupted - labels given so far are saved.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
