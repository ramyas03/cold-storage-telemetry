"""Cryptographic core: sign a reading, verify it, then commit it to a ledger.

Inputs follow results/sample/example_packet.json: a reading and a hex signature.
The reading has a string sensor_id, positive integer sequence, UTC timestamp
string, and integer temperature_c. We assume this format is well formed, but
the values and signature may have been changed by an attacker. A surrounding
application would validate external input formats before calling this module.
"""

import hashlib
import json
from copy import deepcopy
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


GENESIS_HASH = "0" * 64  # The first record has no predecessor.


def canonical_bytes(value):
    """Give signing, verification and hashing the same JSON bytes.

    Field order and whitespace must not change the bytes being verified.
    This encoding is shared by both ends of our small, fixed-format demo.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def record_hash(body):
    """Hash a record's contents and previous link, excluding its own hash."""
    return hashlib.sha256(canonical_bytes(body)).hexdigest()


class Sensor:
    """Simulate signing inside a sensor before its reading leaves the device.

    A Python object is a teaching boundary, not hardware protection for a key.
    """

    def __init__(self, sensor_id):
        """Create a new signing key and counter for this simulated sensor."""
        self.sensor_id = sensor_id
        self._private_key = Ed25519PrivateKey.generate()
        self._sequence = 0

    @property
    def public_key(self):
        """Let the receiver enroll a verification key without the private key."""
        return self._private_key.public_key()

    def read(self, temperature_c):
        """Simulate measuring an integer Celsius value and sign all four fields."""
        self._sequence += 1
        reading = {
            "sensor_id": self.sensor_id,
            "sequence": self._sequence,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "temperature_c": temperature_c,
        }
        signature = self._private_key.sign(canonical_bytes(reading))
        return {"reading": reading, "signature": signature.hex()}


def verify_packet(packet, trusted_keys):
    """Authenticate a well-formed packet using the receiver's enrolled keys.

    A key supplied by the packet itself would let an attacker choose their own
    identity. We instead look up the key registered for this sensor ID.
    """
    reading = packet["reading"]
    key = trusted_keys.get(reading["sensor_id"])
    if key is None:
        raise ValueError("Unknown sensor")
    try:
        key.verify(bytes.fromhex(packet["signature"]), canonical_bytes(reading))
    except InvalidSignature as exc:
        raise ValueError("Invalid signature") from exc
    return reading


class Receiver:
    """Keep accepted packets and replay state in memory for one evaluation run."""

    def __init__(self, trusted_keys):
        """Use keys enrolled by the operator; start with an empty ledger."""
        self.trusted_keys = dict(trusted_keys)
        self.ledger = []
        self.last_sequence = {}

    def ingest(self, packet):
        """Commit only an authentic reading newer than this sensor's last one.

        A signature stays valid when copied, so replay needs a separate check.
        Sequence gaps are allowed; older and repeated readings are rejected.
        """
        reading = verify_packet(packet, self.trusted_keys)
        sensor_id = reading["sensor_id"]
        if reading["sequence"] <= self.last_sequence.get(sensor_id, 0):
            raise ValueError("Replayed or out-of-order reading")

        previous_hash = self.ledger[-1]["hash"] if self.ledger else GENESIS_HASH
        body = {
            "index": len(self.ledger) + 1,
            # Store a snapshot so later edits to the input do not alter history.
            "packet": deepcopy(packet),
            "previous_hash": previous_hash,
        }
        self.ledger.append({**body, "hash": record_hash(body)})
        self.last_sequence[sensor_id] = reading["sequence"]


def verify_ledger(records, trusted_keys):
    """Check signatures, reading order and hash links in well-formed records.

    Hash links detect unrecomputed edits, not missing history. An attacker can
    delete records and rebuild links; completeness needs an external checkpoint.
    """
    previous_hash = GENESIS_HASH
    last_sequence = {}
    for index, record in enumerate(records, start=1):
        if record["index"] != index:
            raise ValueError("Wrong record index")
        if record["previous_hash"] != previous_hash:
            raise ValueError("Broken previous-hash link")
        body = {name: record[name] for name in ("index", "packet", "previous_hash")}
        if record["hash"] != record_hash(body):
            raise ValueError("Record hash mismatch")
        # Hashes are public: recomputing one must not bypass signature checking.
        reading = verify_packet(record["packet"], trusted_keys)
        sensor_id = reading["sensor_id"]
        if reading["sequence"] <= last_sequence.get(sensor_id, 0):
            raise ValueError("Replayed or out-of-order reading")
        last_sequence[sensor_id] = reading["sequence"]
        previous_hash = record["hash"]
