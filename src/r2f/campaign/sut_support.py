"""Exploratory stop policy and raw provenance, not a SUT attribution gate.

Repetition is not a substitute for controls or execution qualification. Replay
belongs to the canonical runner's auto_replay path, with explicit domains and
its existing receipts, source fences and attempt accounting. No inline runtime
attempts or deferred-to-candidate promotion are performed here.
"""
from copy import deepcopy

POLICY_SCHEMA = "r2f.exploratory-candidate-policy/v1"
DEFAULT_CONFIRM_REPEATS = 0


def validate_policy(value):
    """Validate the optional profile/CLI candidate policy.

    Omitted policy keeps the historical behaviour (no repeats, no early stop)
    so existing profile bytes and evidence stay valid.
    """
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"schema", "confirm_repeats", "stop_on_candidate"}:
        raise ValueError("candidate_policy requires schema/confirm_repeats/stop_on_candidate")
    if value["schema"] != POLICY_SCHEMA:
        raise ValueError("unsupported candidate_policy schema")
    repeats = value["confirm_repeats"]
    if type(repeats) is not int or repeats != 0:
        raise ValueError("inline_confirmation_unsupported: confirm_repeats must be 0; "
                         "use canonical auto_replay with explicit replay domains")
    if type(value["stop_on_candidate"]) is not bool:
        raise ValueError("candidate_policy.stop_on_candidate must be a boolean")
    return deepcopy(value)


def policy_from(profile, *, confirm_repeats=None, stop_on_candidate=None):
    """Resolve CLI overrides over the profile declaration, never guessing."""
    declared = validate_policy(profile.get("candidate_policy"))
    repeats = (declared or {}).get("confirm_repeats", DEFAULT_CONFIRM_REPEATS)
    stop = (declared or {}).get("stop_on_candidate", False)
    if confirm_repeats is not None:
        if type(confirm_repeats) is not int or confirm_repeats != 0:
            raise ValueError("inline_confirmation_unsupported: confirm_repeats must be 0; "
                             "use canonical auto_replay with explicit replay domains")
        repeats = confirm_repeats
    if stop_on_candidate is not None:
        if type(stop_on_candidate) is not bool:
            raise ValueError("stop_on_candidate must be a boolean")
        stop = stop_on_candidate
    return {"schema": POLICY_SCHEMA, "confirm_repeats": repeats,
            "stop_on_candidate": stop}



def provenance(row, *, observation_path):
    """Minimal canonical provenance for an executed exploratory row."""
    return {
        "source_manifest": deepcopy(row.get("source_manifest") or {}),
        "runtime_execution": deepcopy(row.get("runtime_execution_metadata")),
        "raw_sha256": row.get("raw_sha256"),
        "observation_path": observation_path,
    }

