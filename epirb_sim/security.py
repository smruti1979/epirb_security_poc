"""
epirb_sim.security
===================
A proposed mitigation layer for the vulnerability class described in
arXiv:2302.08361 (COSPAS-SARSAT lacks message authentication / freshness
checks, enabling replay and spoofing).

This bolts a standard, well-understood cryptographic construction onto the
demo frame from `codec.py`:
  - HMAC-SHA256 (truncated) over the message bits + a shared key, to give
    authenticity/integrity ("could this frame only have come from a beacon
    that holds the key?").
  - A monotonically increasing sequence counter + a receiver-side replay
    window, to give freshness ("have I already seen this exact frame?").

None of this depends on RF specifics — it operates purely on the bit
payload, so it's a legitimate, portable design sketch a recruiter can
evaluate as "here's how I'd fix it," independent of the toy codec used
for the demo.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass, field


TAG_BYTES = 4  # truncated HMAC tag length (demo-sized; real design would use more)


def sign_frame(frame_bits: int, key: bytes, timestamp: int) -> bytes:
    """Compute a truncated HMAC-SHA256 tag over the frame bits + timestamp."""
    msg = frame_bits.to_bytes((frame_bits.bit_length() + 7) // 8 or 1, "big")
    msg += timestamp.to_bytes(4, "big")
    digest = hmac.new(key, msg, hashlib.sha256).digest()
    return digest[:TAG_BYTES]


def verify_tag(frame_bits: int, key: bytes, timestamp: int, tag: bytes) -> bool:
    expected = sign_frame(frame_bits, key, timestamp)
    return hmac.compare_digest(expected, tag)


@dataclass
class AuthenticatedTransmission:
    """What actually goes 'over the air' in the hardened design."""
    frame_bits: int
    timestamp: int
    tag: bytes
    beacon_id: int


@dataclass
class ReplayGuard:
    """Receiver-side state: tracks last-seen sequence + timestamp per beacon."""

    replay_window_seconds: float = 30.0
    _last_seq: dict = field(default_factory=dict)
    _seen_frames: set = field(default_factory=set)

    def check(self, tx: AuthenticatedTransmission, seq: int, now: float, key: bytes):
        """
        Returns (accepted: bool, reasons: list[str])
        Applies three independent checks, any of which can reject the frame:
          1. HMAC authenticity
          2. Exact-duplicate replay detection
          3. Sequence-number freshness (must be strictly increasing per beacon)
        """
        reasons = []

        auth_ok = verify_tag(tx.frame_bits, key, tx.timestamp, tx.tag)
        if not auth_ok:
            reasons.append("HMAC authentication FAILED (unknown key or tampered payload)")

        frame_signature = (tx.beacon_id, tx.frame_bits, tx.timestamp, tx.tag)
        if frame_signature in self._seen_frames:
            reasons.append("Exact duplicate of a previously received transmission (replay)")
        else:
            self._seen_frames.add(frame_signature)

        last = self._last_seq.get(tx.beacon_id)
        if last is not None and seq <= last:
            reasons.append(
                f"Sequence number {seq} is not newer than last accepted ({last}) for this beacon"
            )
        else:
            if auth_ok:
                self._last_seq[tx.beacon_id] = seq

        if abs(now - tx.timestamp) > self.replay_window_seconds:
            reasons.append(
                f"Timestamp outside freshness window (>{self.replay_window_seconds:.0f}s old/skewed)"
            )

        accepted = len(reasons) == 0
        return accepted, reasons
