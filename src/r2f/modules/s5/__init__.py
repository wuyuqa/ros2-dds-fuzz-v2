"""S5_WIRE_CDR_PAYLOAD blackbox wire fuzzing module."""

from .facts import S5FactProducer
from .module import S5Module, register
from .mutators import S5MutationProvider, S5_OPERATORS, get_s5_operator, materialize_wire_packets
from .oracles import (
    RULE_CROSS_RMW_DIFF,
    RULE_MALFORMED_ACCEPTED,
    RULE_POST_MUTATION_DOS,
    RULE_SIGNAL_CRASH,
    S5Oracle,
    evaluate_cross_rmw_differential,
)
from .runner import (
    S5_CAPSULE_SCHEMA,
    S5_PROFILE_SCHEMA,
    S5_REPLAY_SCHEMA,
    audit_s5_replay,
    build_s5_plan,
    is_s5_capsule,
    is_s5_profile,
    is_s5_replay_report,
    replay_s5_capsule,
    run_s5_cycle,
)
from .targets import S5_EXECUTION_ORDER, WIRE_CDR_BOUNDS_TARGET, WIRE_CDR_INTEROP_TARGET, s5_targets

__all__ = [
    "RULE_CROSS_RMW_DIFF",
    "RULE_MALFORMED_ACCEPTED",
    "RULE_POST_MUTATION_DOS",
    "RULE_SIGNAL_CRASH",
    "S5FactProducer",
    "S5Module",
    "S5MutationProvider",
    "S5Oracle",
    "S5_CAPSULE_SCHEMA",
    "S5_EXECUTION_ORDER",
    "S5_OPERATORS",
    "S5_PROFILE_SCHEMA",
    "S5_REPLAY_SCHEMA",
    "WIRE_CDR_BOUNDS_TARGET",
    "WIRE_CDR_INTEROP_TARGET",
    "audit_s5_replay",
    "build_s5_plan",
    "evaluate_cross_rmw_differential",
    "get_s5_operator",
    "is_s5_capsule",
    "is_s5_profile",
    "is_s5_replay_report",
    "materialize_wire_packets",
    "register",
    "replay_s5_capsule",
    "run_s5_cycle",
    "s5_targets",
]
