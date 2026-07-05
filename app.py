import streamlit as st

from epirb_sim.codec import BeaconMessage
from epirb_sim.scenario import run_normal, run_replay, run_spoof

st.set_page_config(page_title="COSPAS-SARSAT Beacon Security POC", page_icon="🛰️", layout="wide")

KIND_STYLE = {
    "success": ("✅", "#1e7e34", "#e6f4ea"),
    "danger": ("🚨", "#a71d2a", "#fbe7e9"),
    "warning": ("⚠️", "#8a6d3b", "#fff6e0"),
    "info": ("ℹ️", "#31708f", "#eef7fb"),
}

ACTOR_ICON = {
    "Beacon": "📡",
    "Attacker": "🕵️",
    "MCC (receiver)": "🛰️",
}


def render_step(step):
    icon, color, bg = KIND_STYLE.get(step.kind, KIND_STYLE["info"])
    actor_icon = ACTOR_ICON.get(step.actor, "•")
    st.markdown(
        f"""
        <div style="border-left:4px solid {color}; background:{bg};
                    padding:10px 14px; border-radius:6px; margin-bottom:8px;">
            <b>{actor_icon} {step.actor}</b> — {icon} {step.action}
            <div style="color:#444; font-size:0.9em; margin-top:4px;">{step.detail}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_scenario(result):
    st.subheader(result.title)
    for step in result.steps:
        render_step(step)

    verdict = result.final_verdict
    if "attack succeeded" in verdict or verdict == "REJECTED" and result.title == "Normal operation":
        banner_color = "#a71d2a"
    elif "blocked" in verdict or verdict == "ACCEPTED":
        banner_color = "#1e7e34"
    else:
        banner_color = "#8a6d3b"

    st.markdown(
        f"""
        <div style="background:{banner_color}; color:white; padding:12px 16px;
                    border-radius:8px; font-weight:600; font-size:1.05em; margin-top:6px;">
            Final receiver verdict: {verdict}
        </div>
        """,
        unsafe_allow_html=True,
    )


# --------------------------------------------------------------------------
# Sidebar
# --------------------------------------------------------------------------
st.sidebar.title("🛰️ Beacon Security POC")
st.sidebar.markdown(
    "Based on the vulnerability analysis in "
    "[arXiv:2302.08361](https://arxiv.org/abs/2302.08361) — "
    "*COSPAS-SARSAT & Cybersecurity*."
)
st.sidebar.info(
    "This is a fully **in-memory, RF-free simulation**. No SDR, no real "
    "406 MHz signaling, no real beacon protocol bits — a simplified stand-in "
    "protocol is used deliberately so this can never be repurposed against "
    "real search-and-rescue infrastructure."
)

scenario_name = st.sidebar.radio(
    "Scenario",
    ["Normal operation", "Replay attack", "Spoofing attack"],
)
secure_mode = st.sidebar.toggle(
    "🔒 Enable hardened receiver (HMAC + nonce/timestamp)",
    value=False,
    help="Off = mirrors the real-world legacy protocol (decode + parity check only, "
         "no authentication). On = the proposed mitigation from the paper's future-work "
         "section.",
)

st.sidebar.markdown("---")
st.sidebar.caption(
    "Toggle the scenario and hardening mode, then compare the receiver's verdict. "
    "Legacy mode accepts both attacks; hardened mode rejects both."
)

# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
st.title("Distress Beacon Protocol Security — Interactive POC")
st.caption(
    "Demonstrates the replay/spoofing vulnerability class described in the paper, "
    "and a cryptographic mitigation, using a simplified in-memory protocol."
)

col1, col2 = st.columns([2, 1])

with col1:
    if scenario_name == "Normal operation":
        result = run_normal(secure_mode)
    elif scenario_name == "Replay attack":
        result = run_replay(secure_mode)
    else:
        result = run_spoof(secure_mode)
    render_scenario(result)

with col2:
    st.subheader("Why this matters")
    if scenario_name == "Replay attack":
        st.write(
            "The real COSPAS-SARSAT 406 MHz protocol has no field that ties a message "
            "to a specific point in time or marks it as 'already used.' Anyone who can "
            "receive the RF burst can record and re-broadcast it later, and a legacy "
            "receiver has no way to tell it apart from a fresh distress call."
        )
    elif scenario_name == "Spoofing attack":
        st.write(
            "Because beacon messages aren't cryptographically signed, anyone who knows "
            "the (public) frame format can construct a well-formed message with an "
            "arbitrary ID and position. The legacy receiver's only check is structural "
            "(parity), not 'did this really come from a real beacon.'"
        )
    else:
        st.write(
            "This is the baseline: a genuine beacon transmits, the receiver decodes it "
            "and (in hardened mode) verifies authenticity and freshness before "
            "dispatching a rescue."
        )

    st.subheader("Mitigation used here")
    st.markdown(
        "- **HMAC-SHA256** tag over the payload → authenticity & integrity\n"
        "- **Sequence counter** per beacon → rejects replays\n"
        "- **Timestamp window** → rejects stale/skewed transmissions\n"
    )

    with st.expander("Show simplified frame layout"):
        st.code(
            "| protocol(4) | country(10) | beacon_id(32) | lat(11) | lon(12) | seq(8) | parity(8) |",
            language="text",
        )
        st.caption(
            f"Total simplified frame length: {BeaconMessage.frame_len()} bits. "
            "This layout and the parity generator polynomial are simplified teaching "
            "constructs, not the real C/S T.001 spec."
        )

st.markdown("---")
st.subheader("Run all three scenarios side-by-side")
run_cols = st.columns(3)
for c, fn, name in zip(
    run_cols,
    [run_normal, run_replay, run_spoof],
    ["Normal", "Replay", "Spoof"],
):
    with c:
        st.markdown(f"**{name}**")
        for secure in (False, True):
            r = fn(secure)
            mode_label = "Hardened" if secure else "Legacy"
            ok = "ACCEPTED" in r.final_verdict and "succeeded" not in r.final_verdict.lower() \
                 or "blocked" in r.final_verdict
            color = "#1e7e34" if ok else "#a71d2a"
            st.markdown(
                f"<div style='padding:6px 10px;border-radius:6px;background:{color};"
                f"color:white;font-size:0.85em;margin-bottom:4px;'>"
                f"{mode_label}: {r.final_verdict}</div>",
                unsafe_allow_html=True,
            )

st.markdown("---")
st.caption(
    "Educational demo only. No RF hardware, real beacon protocol implementation, or "
    "transmission capability is included or intended."
)
