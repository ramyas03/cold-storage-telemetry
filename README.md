# Digitally Signed Temperature Readings for Cold Storage

**Ramya Subramanian | 106123106 | CSPE71 Advanced Cryptography | NIT Tiruchirappalli**

A simulated sensor signs its readings. The receiver verifies the signature and
reading number before adding a packet to a local hash-linked ledger.

## Run the evaluation

Use Python 3.11 or later. From this folder on macOS or Linux:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python evaluate.py
```

On Windows PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe evaluate.py
```

Each run saves evidence in a new folder under `results/` and prints its location.
To choose the folder, use `python evaluate.py --output results/my-evaluation`.
The folder must not already exist. Exit code 0 means every expected outcome
passed; a failed evaluation returns a nonzero exit code.

## Read the code in this order

1. `Sensor.read()` creates and signs a reading inside the simulated sensor.
2. `verify_packet()` looks up the enrolled public key and verifies the signature.
3. `Receiver.ingest()` checks the sequence number and commits the accepted packet.
4. `verify_ledger()` checks the saved signatures, reading order and hash links.

These functions are in `cold_storage.py`. Each documents its purpose and
assumptions. `evaluate.py` supplies the examples, simulates attacks, checks the
expected outcomes, and handles printing and files.

## Input contract

`results/sample/example_packet.json` is a real signed example. Its matching
public key is in `results/sample/trusted_sensors.json`. Each evaluation creates
fresh keys, so use the keys and packets from the same run.

A packet contains a `reading` dictionary and a hexadecimal `signature`:

| Reading field   | Assumed format       | Why it is signed                                   |
| --------------- | -------------------- | -------------------------------------------------- |
| `sensor_id`     | Nonempty string      | Binds the reading to the enrolled identity         |
| `sequence`      | Positive integer     | Stops an accepted reading being reused in this run |
| `timestamp`     | UTC timestamp string | Detects changes to the reported measurement time   |
| `temperature_c` | Integer in Celsius   | Detects changes to the reported temperature        |

The core assumes these fields and types are present. **Well formed does not mean
authentic:** values or signatures can be changed, and verification must catch
that. The core does not sanitize arbitrary external input. An application using
it would check incoming formats before calling it.

`canonical_bytes()` uses the same JSON ordering and spacing at both ends.
Signatures authenticate exact bytes, so this small encoding rule is necessary.
All four reading fields are covered by the signature. The receiver uses its
enrolled key registry, never a key supplied by the packet.

## Evaluation and submission files

The evaluator checks six packet cases: genuine 4 C, altered 12 C to 4 C, genuine
12 C, replay, unknown sensor, and a forged registered identity. It also checks
two ledger edits: a changed temperature, and the same change with a recomputed
hash. All eight checks should pass. **Two packets are accepted, four are
rejected, and the original ledger contains two records.**

The illustrative temperature range is 2 to 8 C. The genuine 12 C reading is
recorded with a warning; an authentic reading can describe an undesirable
temperature.

| File                                    | Purpose                                             |
| --------------------------------------- | --------------------------------------------------- |
| `cold_storage.py`                       | Cryptographic core                                  |
| `evaluate.py`                           | Evaluation cases and evidence generation            |
| `requirements.txt`                      | Dependency needed to run the project                |
| `Cold_Storage_Report.pdf`               | Short project report                                |
| `results/sample/example_packet.json`    | One readable, correctly signed input                |
| `results/sample/evaluation_inputs.json` | All submitted packets and edited ledgers            |
| `results/sample/ledger.jsonl`           | Original accepted records, one JSON object per line |
| `results/sample/trusted_sensors.json`   | Public key for this saved run                       |
| `results/sample/results.json`           | Expected and actual results for each case           |
| `results/sample/evaluation_output.txt`  | Saved readable output                               |

## Assumptions and limits

- The sensor is simulated in one Python process. A signature proves possession
  of the enrolled key; it does not prove the physical temperature or protect
  the key from someone controlling the process.
- Replay state lasts for one receiver instance. Each evaluation starts fresh.
  Sequence gaps are allowed; older readings are rejected. Signed timestamps
  are metadata, not a check that a reading was received recently.
- The local ledger is a list of records saved by the evaluator. It has no
  consensus or restart recovery. Hashes detect unrecomputed edits, but deleting
  records and recomputing links can leave a valid subset. Proving completeness
  would need an independently stored checkpoint.

## References

- Assignment: _CSPE71 Advanced Cryptography Mini Project_, 15 October 2026,
  Ramya Subramanian's row on page 3.
- [Cryptography 50.0.2 Ed25519 documentation](https://cryptography.io/en/50.0.2/hazmat/primitives/asymmetric/ed25519/).
