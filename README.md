# COSPAS-SARSAT Beacon Security POC (Streamlit)

An interactive, **RF-free, in-memory** demonstration of the vulnerability
class described in *"COSPAS-SARSAT & Cybersecurity"*
([arXiv:2302.08361](https://arxiv.org/abs/2302.08361)): 406 MHz distress
beacon messages have no cryptographic authentication or freshness check,
so a legacy receiver cannot distinguish a genuine transmission from a
replayed or spoofed one. This POC also implements and demonstrates a
mitigation (HMAC + sequence/timestamp).

## Scope and safety design

This project is built to be safely shareable and runnable by anyone,
without any risk of interacting with real search-and-rescue systems:

- **No RF, no SDR, no sockets.** Every "transmission" is just a Python
  object passed from one in-memory function to another.
- **Not the real protocol.** The bit layout and parity code
  (`epirb_sim/codec.py`) are a simplified, structurally-analogous stand-in
  for the real C/S T.001 spec — same *idea* (fixed fields + a parity
  block), different bits and a different (much smaller, generic) parity
  polynomial. It cannot be used to construct a signal a real EPIRB
  receiver or MEOSAR satellite would accept.
- **Purpose:** to make the *security reasoning* from the paper concrete
  and demoable — "no authentication → replay/spoofing possible" and
  "add authentication + freshness → both attacks blocked" — for a
  portfolio/interview walkthrough, not to build an operational tool.

## What it demonstrates

| Scenario | Legacy receiver (as in the real world today) | Hardened receiver (proposed fix) |
|---|---|---|
| Normal transmission | Accepted | Accepted |
| Replay (attacker re-sends a captured message) | **Accepted** — no freshness check exists | Rejected — duplicate/stale sequence number |
| Spoofing (attacker fabricates a new message) | **Accepted** — no authenticity check exists | Rejected — invalid HMAC tag |

## Project structure

```
epirb_poc/
├── app.py                 # Streamlit UI
├── epirb_sim/
│   ├── codec.py            # simplified message format + demo parity code
│   ├── security.py         # HMAC signing + replay/freshness guard
│   └── scenario.py         # ties it together into the 3 demo narratives
├── requirements.txt
└── README.md
```

## Running it

```bash
pip install -r requirements.txt
streamlit run app.py
```

Then open the local URL Streamlit prints (usually http://localhost:8501).

## Suggested walkthrough for an interview

1. Start on **Normal operation**, legacy mode — show a clean accept.
2. Switch to **Replay attack**, legacy mode — point out the receiver
   accepts the exact same bits twice; explain this maps to the real
   protocol's lack of a freshness/nonce field.
3. Switch to **Spoofing attack**, legacy mode — same idea, but now the
   attacker never even needed a real message to start from.
4. Toggle **hardened receiver** on for both attacks — show both get
   rejected, and explain *why* (HMAC tag invalid / sequence not fresh),
   referencing `epirb_sim/security.py`.
5. Use the "run all three side by side" panel at the bottom to give a
   one-glance summary.
6. Talk through the safety design choices above — shows judgment about
   responsible disclosure/POC-building for safety-critical systems, which
   is itself a relevant signal for a security role.

## Extending it further (talking points, not required for the demo)

- Swap the toy parity code for a proper Reed-Solomon/BCH library to show
  error-correction understanding without touching the real spec.
- Add a small Streamlit chart of message acceptance over simulated time
  to visualize the replay window.
- Discuss real-world mitigation paths mentioned in the paper's future-work
  section (e.g., second-generation beacon protocols, distress signal
  authentication proposals) and how they compare to this toy HMAC design.
