"""S2_QOS_POLICY_HISTORY_RESOURCE registry module integrated into r2f.core.Registry."""

from __future__ import annotations

from r2f.core.interfaces import ExecutionServices
from r2f.runtime.qos_resource_carrier import QoSResourceCarrier

from .facts import S2FactProducer
from .mutators import S2MutationProvider
from .oracles import S2Oracle
from .targets import S2_EXECUTION_ORDER, s2_targets


class S2Module:
    """Registry module for S2_QOS_POLICY_HISTORY_RESOURCE pure external/public blackbox fuzzing."""

    id = "s2"
    execution_order = S2_EXECUTION_ORDER

    def __init__(self, *, carrier=None):
        self.targets = s2_targets()
        qos_carrier = QoSResourceCarrier() if carrier is None else carrier
        services = ExecutionServices(
            mutation_provider=S2MutationProvider(),
            carrier=qos_carrier,
            fact_producer=S2FactProducer(),
            oracle=S2Oracle(),
        )
        self.services = {tid: services for tid in self.targets}

    def resolve_rule_lineage(self, target_id: str, rule_id: str) -> dict:
        if target_id not in self.targets:
            raise KeyError(target_id)
        target = self.targets[target_id]
        if rule_id not in target.rule_contract:
            raise KeyError(f"unknown S2 rule_id {rule_id} for target {target_id}")
        return {
            "module_id": self.id,
            "target_id": target_id,
            "rule_id": rule_id,
            "description": target.rule_contract[rule_id],
            "taxonomy": "DDS_three.S2_QOS_POLICY_HISTORY_RESOURCE",
        }

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "targets": {k: v.to_dict() for k, v in self.targets.items()},
            "execution_order": list(self.execution_order),
        }


def register(registry, *, carrier=None) -> S2Module:
    """Register S2Module onto a shared r2f.core.Registry instance."""
    module = S2Module(carrier=carrier)
    registry.register(module)
    return module
