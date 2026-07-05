"""
epirb_sim.scenario
===================
Drives the three demo narratives end-to-end, entirely in memory:

  1. Normal      — a legitimate beacon transmits once, receiver accepts it.
  2. Replay       — an attacker captures a legitimate transmission and
                     re-sends the identical bits later.
  3. Spoof        — an attacker, without ever having the beacon's key,
                     fabricates a brand-new distress message (fake position,
                     fake ID) and transmits it.

Each scenario is run twice: once against a "legacy" receiver (mirrors the
real-world COSPAS-SARSAT behavior described in the paper: no
authentication, no freshness check — decodes the bits, checks parity,
and that's it), and once against the "hardened" receiver (HMAC + replay
guard from security.py). This is what makes the vulnerability *and* the
fix visible side by side.

Nothing here touches RF hardware, sockets, or the network. It's pure
Python data structures being passed from one in-memory "actor" to another.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from .codec import BeaconMessage, Protocol, decode_bits
from .security import AuthenticatedTransmission, ReplayGuard, sign_frame

SHARED_KEY = b"demo-shared-secret-not-for-production"


@dataclass
class Step:
    actor: str      # who performs this step, e.g. "Beacon", "Attacker", "MCC (receiver)"
    action: str      # short description
    detail: str = ""  # extra detail (bits, verdicts, etc.)
    kind: str = "info"  # info | success | danger | warning


@dataclass
class ScenarioResult:
    title: str
    steps: list
    final_verdict: str      # "ACCEPTED" or "REJECTED"
    secure_mode: bool


def _legit_message(seq: int = 1) -> BeaconMessage:
    return BeaconMessage(
        protocol=Protocol.EPIRB_MARITIME,
        country_code=369,          # example MID
        beacon_id=0xA1B2C3D4,
        lat=37.8199,                # e.g. a coastal location
        lon=-122.4783,
        seq=seq,
    )


def _legacy_receive(frame_bits: int) -> tuple:
    """Legacy receiver: decode + parity check only, no auth, no freshness."""
    decoded = decode_bits(frame_bits)
    accepted = decoded.parity_ok
    reasons = [] if accepted else ["Parity check failed — corrupted frame discarded"]
    return decoded, accepted, reasons


def run_normal(secure: bool) -> ScenarioResult:
    steps = []
    msg = _legit_message(seq=1)
    frame = msg.to_bits()
    steps.append(Step("Beacon", "Generates a genuine distress message",
                       f"protocol={msg.protocol.name}, id={msg.beacon_id:08X}, "
                       f"lat={msg.lat:.4f}, lon={msg.lon:.4f}"))

    if secure:
        ts = int(time.time())
        tag = sign_frame(frame, SHARED_KEY, ts)
        tx = AuthenticatedTransmission(frame, ts, tag, msg.beacon_id)
        steps.append(Step("Beacon", "Signs the frame with HMAC + timestamp before transmitting",
                           f"tag={tag.hex()}, ts={ts}"))
        guard = ReplayGuard()
        accepted, reasons = guard.check(tx, msg.seq, time.time(), SHARED_KEY)
        decoded = decode_bits(frame)
        steps.append(Step("MCC (receiver)", "Verifies HMAC, sequence, and timestamp",
                           "; ".join(reasons) if reasons else "All checks passed",
                           "success" if accepted else "danger"))
    else:
        decoded, accepted, reasons = _legacy_receive(frame)
        steps.append(Step("MCC (receiver)", "Decodes frame, checks parity only",
                           "; ".join(reasons) if reasons else "Parity OK — message accepted",
                           "success" if accepted else "danger"))

    steps.append(Step("MCC (receiver)", "Dispatch decision",
                       f"Decoded position: {decoded.lat:.4f}, {decoded.lon:.4f}  "
                       f"(beacon {decoded.beacon_id:08X})",
                       "success" if accepted else "warning"))

    return ScenarioResult(
        title="Normal operation",
        steps=steps,
        final_verdict="ACCEPTED" if accepted else "REJECTED",
        secure_mode=secure,
    )


def run_replay(secure: bool) -> ScenarioResult:
    steps = []
    msg = _legit_message(seq=1)
    frame = msg.to_bits()
    steps.append(Step("Beacon", "Transmits a genuine distress message (once)",
                       f"id={msg.beacon_id:08X}, lat={msg.lat:.4f}, lon={msg.lon:.4f}"))

    if secure:
        ts = int(time.time())
        tag = sign_frame(frame, SHARED_KEY, ts)
        tx = AuthenticatedTransmission(frame, ts, tag, msg.beacon_id)
        guard = ReplayGuard()
        ok1, _ = guard.check(tx, msg.seq, time.time(), SHARED_KEY)
        steps.append(Step("MCC (receiver)", "Accepts the original transmission",
                           "HMAC + sequence + timestamp all valid", "success"))
        steps.append(Step("Attacker", "Passively records the RF burst (eavesdrop)",
                           "Captured identical bits — but cannot forge a new valid tag "
                           "without the shared key"))
        steps.append(Step("Attacker", "Re-transmits the exact same recording 10 minutes later",
                           "Same frame_bits, same tag, same timestamp"))
        accepted, reasons = guard.check(tx, msg.seq, time.time(), SHARED_KEY)
        steps.append(Step("MCC (receiver)", "Re-evaluates the replayed transmission",
                           "; ".join(reasons) if reasons else "Accepted",
                           "success" if not accepted else "danger"))
    else:
        decoded, ok1, _ = _legacy_receive(frame)
        steps.append(Step("MCC (receiver)", "Accepts the original transmission",
                           "Parity OK", "success"))
        steps.append(Step("Attacker", "Passively records the RF burst (eavesdrop)",
                           "Captured identical bits — trivial, since the signal is "
                           "public/unencrypted RF"))
        steps.append(Step("Attacker", "Re-transmits the exact same recording 10 minutes later",
                           "Bit-for-bit identical frame"))
        decoded2, accepted, reasons = _legacy_receive(frame)
        steps.append(Step("MCC (receiver)", "Re-evaluates the replayed transmission",
                           "No timestamp/nonce field exists to distinguish it from the "
                           "original — parity still checks out",
                           "danger" if accepted else "success"))

    return ScenarioResult(
        title="Replay attack",
        steps=steps,
        final_verdict="ACCEPTED (attack succeeded)" if accepted else "REJECTED (attack blocked)",
        secure_mode=secure,
    )


def run_spoof(secure: bool) -> ScenarioResult:
    steps = []
    steps.append(Step("Attacker", "Has never seen a real beacon transmission and does not "
                                    "hold any beacon's secret key"))
    fake = BeaconMessage(
        protocol=Protocol.EPIRB_MARITIME,
        country_code=369,
        beacon_id=0xDEADBEEF,             # fabricated ID
        lat=25.7617, lon=-80.1918,          # fabricated position (e.g. far offshore)
        seq=1,
    )
    frame = fake.to_bits()
    steps.append(Step("Attacker", "Fabricates a brand-new distress message from scratch",
                       f"fake id={fake.beacon_id:08X}, lat={fake.lat:.4f}, lon={fake.lon:.4f}",
                       "warning"))
    steps.append(Step("Attacker", "Transmits the forged frame"))

    if secure:
        ts = int(time.time())
        # Attacker doesn't have SHARED_KEY, so it either guesses a tag or sends garbage.
        forged_tag = bytes.fromhex("00000000")
        tx = AuthenticatedTransmission(frame, ts, forged_tag, fake.beacon_id)
        guard = ReplayGuard()
        accepted, reasons = guard.check(tx, fake.seq, time.time(), SHARED_KEY)
        steps.append(Step("MCC (receiver)", "Verifies HMAC over the received frame",
                           "; ".join(reasons) if reasons else "Accepted",
                           "success" if not accepted else "danger"))
    else:
        decoded, accepted, reasons = _legacy_receive(frame)
        steps.append(Step("MCC (receiver)", "Decodes frame, checks parity only",
                           "Well-formed bits + correct parity — nothing to distinguish "
                           "this from a genuine beacon",
                           "danger" if accepted else "success"))

    return ScenarioResult(
        title="Spoofing attack",
        steps=steps,
        final_verdict="ACCEPTED (attack succeeded)" if accepted else "REJECTED (attack blocked)",
        secure_mode=secure,
    )
