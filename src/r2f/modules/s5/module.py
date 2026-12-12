"""S5_WIRE_CDR_PAYLOAD registry module integrated into r2f.core.Registry."""

from __future__ import annotations

from r2f.core.interfaces import ExecutionServices
from r2f.runtime.rtps_wire_carrier import RtpsWireCarrier

from .facts import S5FactProducer
from .mutators import S5MutationProvider
from .oracles import S5Oracle
from .targets import S5_EXECUTION_ORDER, s5_targets


class S5Module:
    """Registry module for S5_WIRE_CDR_PAYLOAD blackbox wire CDR fuzzing."""

    id = "s5"
    execution_order = S5_EXECUTION_ORDER

    def __init__(self, *, carrier=None):
        self.targets = s5_targets()
        wire_carrier = RtpsWireCarrier() if carrier is None else carrier
        services = ExecutionServices(
            mutation_provider=S5MutationProvider(),
            carrier=wire_carrier,
            fact_producer=S5FactProducer(),
            oracle=S5Oracle(),
        )
        self.services = {target_id: services for target_id in self.targets}

    def resolve_rule_lineage(self, target_id: str, rule_id: str) -> dict:
        if target_id not in self.targets:
            raise KeyError(target_id)
        target = self.targets[target_id]
        if rule_id not in target.rule_contract:
            raise KeyError(f"unknown S5 rule_id {rule_id} for target {target_id}")
        return {
            "module_id": self.id,
            "target_id": target_id,
            "rule_id": rule_id,
            "description": target.rule_contract[rule_id],
            "taxonomy": "DDS_three.S5_WIRE_CDR_PAYLOAD",
        }

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "targets": {key: value.to_dict() for key, value in self.targets.items()},
            "execution_order": list(self.execution_order),
        }


def register(registry, *, carrier=None) -> S5Module:
    """Register S5Module onto a shared r2f.core.Registry instance."""
    module = S5Module(carrier=carrier)
    registry.register(module)
    return module
