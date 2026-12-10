"""S8_ENTITY_API_LIFECYCLE_STATUS registry module integrated into r2f.core.Registry."""

from __future__ import annotations

from r2f.core.interfaces import ExecutionServices
from r2f.runtime.rcl_lifecycle_carrier import RclLifecycleCarrier

from .facts import S8FactProducer
from .mutators import S8MutationProvider
from .oracles import S8Oracle
from .targets import S8_EXECUTION_ORDER, s8_targets


class S8Module:
    """Registry module for S8_ENTITY_API_LIFECYCLE_STATUS external blackbox fuzzing."""

    id = "s8"
    execution_order = S8_EXECUTION_ORDER

    def __init__(self, *, carrier=None):
        self.targets = s8_targets()
        lc_carrier = RclLifecycleCarrier() if carrier is None else carrier
        services = ExecutionServices(
            mutation_provider=S8MutationProvider(),
            carrier=lc_carrier,
            fact_producer=S8FactProducer(),
            oracle=S8Oracle(),
        )
        self.services = {tid: services for tid in self.targets}

    def resolve_rule_lineage(self, target_id: str, rule_id: str) -> dict:
        if target_id not in self.targets:
            raise KeyError(target_id)
        target = self.targets[target_id]
        if rule_id not in target.rule_contract:
            raise KeyError(f"unknown S8 rule_id {rule_id} for target {target_id}")
        return {
            "module_id": self.id,
            "target_id": target_id,
            "rule_id": rule_id,
            "description": target.rule_contract[rule_id],
            "taxonomy": "DDS_three.S8_ENTITY_API_LIFECYCLE_STATUS",
        }

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "targets": {k: v.to_dict() for k, v in self.targets.items()},
            "execution_order": list(self.execution_order),
        }


def register(registry, *, carrier=None) -> S8Module:
    """Register S8Module onto a shared r2f.core.Registry instance."""
    module = S8Module(carrier=carrier)
    registry.register(module)
    return module
