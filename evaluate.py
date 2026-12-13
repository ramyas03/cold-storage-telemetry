"""Run the examples and save evaluation evidence: python evaluate.py"""

import argparse
import copy
import json
import platform
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

from cold_storage import Receiver, Sensor, canonical_bytes, record_hash, verify_ledger


def evaluate(output):
    """Exercise the core with controlled, well-formed inputs and explicit attacks."""
    output = Path(output)
    output.mkdir(parents=True)  # Refuse an existing folder to preserve past runs.
    sensor = Sensor("fridge-01")
    stranger = Sensor("unknown-01")
    impersonator = Sensor("fridge-01")  # Same name, different signing key.
    trusted_keys = {sensor.sensor_id: sensor.public_key}
    receiver = Receiver(trusted_keys)

    first = sensor.read(4)
    warm = sensor.read(12)
    altered = copy.deepcopy(warm)
    altered["reading"]["temperature_c"] = 4  # Attack after the sensor signed it.
    packet_cases = [
        ("Genuine 4 C reading", first, "ACCEPTED", "IN RANGE"),
        ("Changed 12 C to 4 C", altered, "REJECTED", "Invalid signature"),
        ("Original signed 12 C reading", warm, "ACCEPTED", "TEMPERATURE WARNING"),
        ("Replay of first reading", first, "REJECTED", "Replayed or out-of-order reading"),
        ("Unknown sensor", stranger.read(4), "REJECTED", "Unknown sensor"),
        ("Forged known sensor identity", impersonator.read(4), "REJECTED", "Invalid signature"),
    ]

    results = []
    for name, packet, expected, expected_reason in packet_cases:
        before = copy.deepcopy(receiver.ledger)
        try:
            receiver.ingest(packet)
            actual = "ACCEPTED"
            # A genuine reading can still describe an undesirable temperature.
            temperature = packet["reading"]["temperature_c"]
            reason = "IN RANGE" if 2 <= temperature <= 8 else "TEMPERATURE WARNING"
        except ValueError as exc:
            actual, reason = "REJECTED", str(exc)
        unchanged_if_rejected = actual != "REJECTED" or receiver.ledger == before
        passed = actual == expected and reason == expected_reason and unchanged_if_rejected
        results.append({"case": name, "expected": expected, "actual": actual,
                        "reason": reason, "passed": passed})

    accepted = sum(row["actual"] == "ACCEPTED" for row in results)
    rejected = len(results) - accepted
    verify_ledger(receiver.ledger, trusted_keys)

    # Check both kinds of ledger edit: unchanged hashes and recomputed hashes.
    ledger_inputs = []
    for recompute, expected_reason in [(False, "Record hash mismatch"), (True, "Invalid signature")]:
        records = copy.deepcopy(receiver.ledger)
        records[-1]["packet"]["reading"]["temperature_c"] = 4
        name = "Changed ledger temperature"
        if recompute:
            name = "Changed ledger and recomputed hash"
            body = {key: records[-1][key] for key in ("index", "packet", "previous_hash")}
            records[-1]["hash"] = record_hash(body)
        try:
            verify_ledger(records, trusted_keys)
            actual, reason = "ACCEPTED", "Ledger verified"
        except ValueError as exc:
            actual, reason = "REJECTED", str(exc)
        results.append({"case": name, "expected": "REJECTED", "actual": actual,
                        "reason": reason, "passed": actual == "REJECTED" and reason == expected_reason})
        ledger_inputs.append({"case": name, "records": records})

    summary = {
        "python_version": platform.python_version(),
        "cryptography_version": version("cryptography"),
        "cases": results, "accepted_packets": accepted, "rejected_packets": rejected,
        "ledger_records": len(receiver.ledger), "ledger_verified": True,
        "all_passed": all(row["passed"] for row in results) and len(receiver.ledger) == 2,
    }
    artifacts = {
        "results.json": summary,
        "evaluation_inputs.json": {
            "packets": [{"case": row[0], "packet": row[1]} for row in packet_cases],
            "ledger_edits": ledger_inputs,
        },
        "trusted_sensors.json": {sensor.sensor_id: sensor.public_key.public_bytes_raw().hex()},
        "example_packet.json": first,
    }
    for filename, value in artifacts.items():
        (output / filename).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    with (output / "ledger.jsonl").open("wb") as ledger:
        for record in receiver.ledger:
            ledger.write(canonical_bytes(record) + b"\n")

    lines = ["COLD STORAGE EVALUATION", "Illustrative temperature range: 2 to 8 C", ""]
    for row in results:
        lines.append(f"{'PASS' if row['passed'] else 'FAIL'} | {row['case']}: {row['actual']} - {row['reason']}")
    lines.extend(["", f"Packets: {accepted} accepted, {rejected} rejected",
                  f"Original ledger verified: {len(receiver.ledger)} signed records",
                  f"All 8 evaluation cases: {'PASS' if summary['all_passed'] else 'FAIL'}"])
    text = "\n".join(lines) + "\n"
    (output / "evaluation_output.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    print(f"Saved evidence: {output}")
    return 0 if summary["all_passed"] else 1


def main():
    """Choose a fresh output folder; argument handling stays outside the core."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="a NEW directory for this run")
    args = parser.parse_args()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    return evaluate(args.output or Path("results") / f"run-{stamp}")


if __name__ == "__main__":
    raise SystemExit(main())
