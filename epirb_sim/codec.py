"""
epirb_sim.codec
================
Educational, simplified simulation of a COSPAS-SARSAT-style 406 MHz distress
beacon message.

IMPORTANT — SAFETY NOTE
------------------------
This module intentionally does NOT reproduce the real C/S T.001 bit layout
or the real BCH(31,21)/BCH(21,12) generator polynomials used by actual
EPIRB/ELT/PLB beacons. Doing so would make this codec capable of producing
a message that could be fed into RF/SDR hardware and transmitted as a real
(spoofed) distress signal on 406.025 MHz — which is illegal and dangerous,
since it can trigger a real search-and-rescue response.

Instead, this is a *structurally analogous* toy protocol: same idea
(fixed fields + a systematic parity/error-detection block), same
vulnerability class (no authentication, no freshness/replay protection),
but a different, simplified bit layout and a generic demo parity code.
It exists purely to demonstrate the security concepts from the paper
"COSPAS-SARSAT & Cybersecurity" (arXiv:2302.08361) in a safe, RF-free,
in-memory sandbox.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import IntEnum


# --------------------------------------------------------------------------
# Simplified systematic parity code (stand-in for the real BCH blocks)
# --------------------------------------------------------------------------
# Generic GF(2) polynomial division — a teaching-grade error-detection code,
# not the real beacon spec's generator polynomial.
_DEMO_GENERATOR = 0b1_0110_0011   # arbitrary 9-bit generator (demo only)
_DEMO_GEN_LEN = _DEMO_GENERATOR.bit_length()
_PARITY_LEN = _DEMO_GEN_LEN - 1  # 8 parity bits


def _gf2_remainder(dividend: int, dividend_len: int) -> int:
    reg = dividend
    for i in range(dividend_len - 1, _PARITY_LEN - 1, -1):
        if (reg >> i) & 1:
            reg ^= _DEMO_GENERATOR << (i - _PARITY_LEN)
    return reg & ((1 << _PARITY_LEN) - 1)


def compute_parity(data: int, data_len: int) -> int:
    """Compute demo systematic parity bits for `data_len` bits of `data`."""
    return _gf2_remainder(data << _PARITY_LEN, data_len + _PARITY_LEN)


def check_parity(codeword: int, codeword_len: int) -> bool:
    """Return True if the parity bits in `codeword` are self-consistent."""
    return _gf2_remainder(codeword, codeword_len) == 0


# --------------------------------------------------------------------------
# Message model
# --------------------------------------------------------------------------
class Protocol(IntEnum):
    USER_LOCATION = 0
    NATIONAL_LOCATION = 1
    TEST = 2
    ELT_AVIATION = 3
    EPIRB_MARITIME = 4


# Field widths (bits) for the simplified demo frame
_W_PROTOCOL = 4
_W_COUNTRY = 10
_W_BEACON_ID = 32
_W_LAT = 11          # scaled fixed-point latitude
_W_LON = 12          # scaled fixed-point longitude
_W_SEQ = 8           # sequence / nonce counter (only meaningful in hardened mode)

_CORE_LEN = _W_PROTOCOL + _W_COUNTRY + _W_BEACON_ID + _W_LAT + _W_LON + _W_SEQ
_FRAME_LEN = _CORE_LEN + _PARITY_LEN


@dataclass
class BeaconMessage:
    protocol: Protocol
    country_code: int      # MID-style numeric country code, 0-1023
    beacon_id: int          # 32-bit unique beacon identifier
    lat: float               # degrees, -90..90
    lon: float               # degrees, -180..180
    seq: int = 0             # sequence/nonce counter
    tx_time: float = field(default_factory=time.time)  # not part of the RF bits;
    # kept out-of-band here purely so the simulator can reason about timing.

    # -- encoding helpers -------------------------------------------------
    def _lat_bits(self) -> int:
        scaled = int(round((self.lat + 90) * ((1 << _W_LAT) - 1) / 180))
        return scaled & ((1 << _W_LAT) - 1)

    def _lon_bits(self) -> int:
        scaled = int(round((self.lon + 180) * ((1 << _W_LON) - 1) / 360))
        return scaled & ((1 << _W_LON) - 1)

    def to_bits(self) -> int:
        """Pack the message into the simplified demo frame (int of _FRAME_LEN bits)."""
        core = 0
        core = (core << _W_PROTOCOL) | (int(self.protocol) & ((1 << _W_PROTOCOL) - 1))
        core = (core << _W_COUNTRY) | (self.country_code & ((1 << _W_COUNTRY) - 1))
        core = (core << _W_BEACON_ID) | (self.beacon_id & ((1 << _W_BEACON_ID) - 1))
        core = (core << _W_LAT) | self._lat_bits()
        core = (core << _W_LON) | self._lon_bits()
        core = (core << _W_SEQ) | (self.seq & ((1 << _W_SEQ) - 1))

        parity = compute_parity(core, _CORE_LEN)
        return (core << _PARITY_LEN) | parity

    def to_bitstring(self) -> str:
        return format(self.to_bits(), f"0{_FRAME_LEN}b")

    @staticmethod
    def frame_len() -> int:
        return _FRAME_LEN


@dataclass
class DecodedFrame:
    parity_ok: bool
    protocol: Protocol
    country_code: int
    beacon_id: int
    lat: float
    lon: float
    seq: int
    raw_bits: str


def decode_bits(frame: int) -> DecodedFrame:
    """Decode a raw integer frame (as produced by to_bits()) back into fields."""
    parity_ok = check_parity(frame, _FRAME_LEN)
    core = frame >> _PARITY_LEN

    seq = core & ((1 << _W_SEQ) - 1)
    core >>= _W_SEQ
    lon_bits = core & ((1 << _W_LON) - 1)
    core >>= _W_LON
    lat_bits = core & ((1 << _W_LAT) - 1)
    core >>= _W_LAT
    beacon_id = core & ((1 << _W_BEACON_ID) - 1)
    core >>= _W_BEACON_ID
    country_code = core & ((1 << _W_COUNTRY) - 1)
    core >>= _W_COUNTRY
    protocol_raw = core & ((1 << _W_PROTOCOL) - 1)

    lat = lat_bits * 180 / ((1 << _W_LAT) - 1) - 90
    lon = lon_bits * 360 / ((1 << _W_LON) - 1) - 180

    try:
        protocol = Protocol(protocol_raw)
    except ValueError:
        protocol = Protocol.USER_LOCATION

    return DecodedFrame(
        parity_ok=parity_ok,
        protocol=protocol,
        country_code=country_code,
        beacon_id=beacon_id,
        lat=lat,
        lon=lon,
        seq=seq,
        raw_bits=format(frame, f"0{_FRAME_LEN}b"),
    )
