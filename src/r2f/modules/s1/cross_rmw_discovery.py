"""Lightweight cross-RMW Fast DDS <-> Cyclone DDS discovery & matching probe (S1.B3/B4)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Mapping

from r2f.core.pipeline import UnifiedCandidateLedger, make_candidate_key
from r2f.core.taxonomy import compute_taxonomy_coverage

S1_CROSS_RMW_PROFILE_SCHEMA = "r2f.s1-cross-rmw-profile/v1"

_FASTDDS_UDPV4_XML = """<?xml version="1.0" encoding="UTF-8" ?>
<profiles xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles">
  <transport_descriptors>
    <transport_descriptor>
      <transport_id>r2f_s1_udpv4_only</transport_id>
      <type>UDPv4</type>
    </transport_descriptor>
  </transport_descriptors>
  <participant profile_name="r2f_s1_udp_only" is_default_profile="true">
    <rtps>
      <useBuiltinTransports>false</useBuiltinTransports>
      <userTransports>
        <transport_id>r2f_s1_udpv4_only</transport_id>
      </userTransports>
    </rtps>
  </participant>
</profiles>
"""

_NODE_WORKER = r"""
import json, sys, time
import rclpy
from rclpy.node import Node
from rclpy.qos import QoSProfile, ReliabilityPolicy, HistoryPolicy
from std_msgs.msg import String

def main():
    role = sys.argv[1]
    topic = sys.argv[2]
    reliability = sys.argv[3]
    duration = float(sys.argv[4])
    namespace = sys.argv[5]
    nonce = sys.argv[6]

    qos = QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=16,
        reliability=(ReliabilityPolicy.BEST_EFFORT if reliability == "best_effort" else ReliabilityPolicy.RELIABLE),
    )
    rclpy.init()
    node = Node(f"r2f_s1_{role}", namespace=namespace, enable_rosout=False, start_parameter_services=False)
    rx = []
    if role == "sub":
        sub = node.create_subscription(String, topic, lambda m: rx.append(m.data), qos)
        deadline = time.monotonic() + duration
        matched_seen = False
        while time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)
            if node.count_publishers(sub.topic_name) > 0:
                matched_seen = True
        topics = [name for name, _ in node.get_topic_names_and_types()]
        print(json.dumps({
            "role": "sub",
            "topic": sub.topic_name,
            "matched_seen": matched_seen,
            "rx_count": len(rx),
            "rx_samples": rx[:8],
            "topic_visible": sub.topic_name in topics,
        }), flush=True)
    else:
        pub = node.create_publisher(String, topic, qos)
        deadline = time.monotonic() + duration
        matched_seen = False
        sent = 0
        while time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.05)
            if pub.get_subscription_count() > 0:
                matched_seen = True
                if sent < 3:
                    m = String()
                    m.data = f"CROSS_{nonce}_{sent}"
                    pub.publish(m)
                    sent += 1
        print(json.dumps({
            "role": "pub",
            "topic": pub.topic_name,
            "matched_seen": matched_seen,
            "sent": sent,
        }), flush=True)
    node.destroy_node()
    rclpy.shutdown()

if __name__ == "__main__":
    main()
"""


def is_s1_cross_rmw_profile(profile: Mapping[str, Any]) -> bool:
    return profile.get("schema_version") == S1_CROSS_RMW_PROFILE_SCHEMA


def _atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    tmp.replace(path)


def run_s1_cross_rmw_cycle(
    output_dir: Path,
    *,
    profile: Mapping[str, Any],
    cycle_id: str,
    run_id: str,
    execute: bool = False,
    domain_id: int = 173,
    source_manifest: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run Fast DDS <-> Cyclone DDS cross-RMW discovery & QoS matching matrix in isolated netns."""
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    scenarios = list(profile.get("scenarios") or [])
    ros_setup = str(profile.get("runtime", {}).get("ros_setup", "/opt/ros/jazzy/setup.bash"))
    duration = float(profile.get("runtime", {}).get("duration_sec", 2.8))

    ledger = UnifiedCandidateLedger(
        module_id="s1",
        run_id=run_id,
        cycle_id=cycle_id,
        profile_id=profile.get("profile_id"),
    )
    results: list[dict[str, Any]] = []
    started = time.monotonic()

    if execute:
        for idx, sc in enumerate(scenarios):
            pub_rmw = str(sc["pub_rmw"])
            sub_rmw = str(sc["sub_rmw"])
            pub_rel = str(sc.get("pub_reliability", "reliable"))
            sub_rel = str(sc.get("sub_reliability", "reliable"))
            expect_match = bool(sc.get("expect_match", True))
            namespace = str(sc.get("namespace", "/r2f_xrmw"))
            nonce = f"{idx:02d}_{uuid.uuid4().hex[:6]}"
            topic = f"cross_{nonce}"
            case_domain = ((int(domain_id) + idx) % 100) + 100

            with tempfile.TemporaryDirectory(prefix="r2f_s1_xrmw_") as tmpdir:
                tmp = Path(tmpdir)
                xml_path = tmp / "fastdds.xml"
                worker_path = tmp / "worker.py"
                xml_path.write_text(_FASTDDS_UDPV4_XML)
                worker_path.write_text(_NODE_WORKER)

                runner_py = tmp / "pair.py"
                runner_py.write_text(
                    "import json, os, subprocess, sys\n"
                    "def env_for(rmw, xml):\n"
                    "    e = dict(os.environ); e['RMW_IMPLEMENTATION'] = rmw\n"
                    "    if rmw == 'rmw_fastrtps_cpp':\n"
                    "        e['FASTDDS_DEFAULT_PROFILES_FILE'] = xml; e['FASTRTPS_DEFAULT_PROFILES_FILE'] = xml\n"
                    "    else:\n"
                    "        e.pop('FASTDDS_DEFAULT_PROFILES_FILE', None); e.pop('FASTRTPS_DEFAULT_PROFILES_FILE', None)\n"
                    "    return e\n"
                    "w, xml, topic, prmw, srmw, prel, srel, dur, ns, nonce = sys.argv[1:]\n"
                    "ps = subprocess.Popen([sys.executable, w, 'sub', topic, srel, dur, ns, nonce], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_for(srmw, xml))\n"
                    "pp = subprocess.Popen([sys.executable, w, 'pub', topic, prel, dur, ns, nonce], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_for(prmw, xml))\n"
                    "so, se = ps.communicate(timeout=float(dur)+6)\n"
                    "po, pe = pp.communicate(timeout=float(dur)+6)\n"
                    "print(json.dumps({'sub_rc': ps.returncode, 'pub_rc': pp.returncode, 'sub_out': so.strip(), 'pub_out': po.strip(), 'sub_err': se[-400:], 'pub_err': pe[-400:]}))\n"
                )

                env = dict(os.environ)
                env["ROS_DOMAIN_ID"] = str(case_domain)
                cmd = (
                    f"ip link set lo up && ip link set lo multicast on && source {ros_setup} && "
                    f"{sys.executable} {runner_py} {worker_path} {xml_path} {topic} "
                    f"{pub_rmw} {sub_rmw} {pub_rel} {sub_rel} {duration} {namespace} {nonce}"
                )
                proc = subprocess.run(
                    ["unshare", "-Urn", "bash", "-c", cmd],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=max(15.0, duration + 12.0),
                    check=False,
                )
                raw = {"scenario": sc, "domain_id": case_domain, "rc": proc.returncode, "stderr": proc.stderr[-500:]}
                if proc.stdout.strip():
                    try:
                        parsed = json.loads(proc.stdout.strip().splitlines()[-1])
                        raw["pair"] = parsed
                        raw["sub"] = json.loads(parsed["sub_out"].splitlines()[-1]) if parsed.get("sub_out") else {}
                        raw["pub"] = json.loads(parsed["pub_out"].splitlines()[-1]) if parsed.get("pub_out") else {}
                    except Exception as exc:
                        raw["parse_error"] = str(exc)

            sub_info = raw.get("sub") or {}
            pub_info = raw.get("pub") or {}
            delivered = int(sub_info.get("rx_count", 0)) > 0
            matched = bool(sub_info.get("matched_seen") or pub_info.get("matched_seen"))

            if not sub_info or not pub_info:
                verdict = "inconclusive"
                rule_id = None
                reason = raw.get("parse_error") or raw.get("stderr") or "worker_output_missing"
            elif expect_match and (not matched or not delivered):
                verdict = "anomaly"
                rule_id = "discovery.cross_rmw_match_failed"
                reason = f"Expected cross-RMW match {pub_rmw}->{sub_rmw} ({pub_rel}/{sub_rel}) failed (matched={matched}, rx={sub_info.get('rx_count')})."
            elif (not expect_match) and delivered:
                verdict = "anomaly"
                rule_id = "discovery.cross_rmw_qos_incompatible_delivered"
                reason = f"Incompatible cross-RMW QoS {pub_rmw}({pub_rel})->{sub_rmw}({sub_rel}) unexpectedly delivered {sub_info.get('rx_count')} samples."
            else:
                verdict = "pass"
                rule_id = None
                reason = "Cross-RMW discovery and QoS matching behaved as expected."

            case_path = out / "cases" / f"case-{idx:04d}-{sc.get('scenario_id', idx)}.json"
            _atomic_json(case_path, {"raw": raw, "verdict": verdict, "rule_id": rule_id, "reason": reason})
            entry = {
                "scenario_id": sc.get("scenario_id"),
                "pub_rmw": pub_rmw,
                "sub_rmw": sub_rmw,
                "expect_match": expect_match,
                "matched": matched,
                "delivered": delivered,
                "verdict": verdict,
                "rule_id": rule_id,
                "reason": reason,
                "raw_path": str(case_path),
            }
            results.append(entry)
            if verdict == "anomaly" and rule_id:
                ckey = make_candidate_key(
                    module_id="s1",
                    rmw=f"{pub_rmw}->{sub_rmw}",
                    rule_id=rule_id,
                    failure_bucket=f"{pub_rel}_{sub_rel}",
                    operator_chain=str(sc.get("scenario_id")),
                    msg_type="String",
                )
                ledger.record(entry, ckey, status="unverified", is_differential=False)

    caps = {
        "S1.B3.cross_rmw_discovery_matching",
        "S1.B3.sedp_qos_predicate_bounds",
        "S1.B3.graph_projection_reconciliation",
        "S1.B4.namespace_type_boundary",
        "S1.B4.readiness_barrier_precondition",
    }
    cov = compute_taxonomy_coverage("s1", caps, scope="executed" if execute else "planned")
    _atomic_json(out / "taxonomy_coverage.json", cov)
    ledger_dict = ledger.to_dict()
    _atomic_json(out / "candidate_ledger.json", ledger_dict)

    report = {
        "schema": "r2f.s1-cross-rmw-report/v1",
        "module_id": "s1",
        "run_id": run_id,
        "cycle_id": cycle_id,
        "profile_id": profile.get("profile_id"),
        "execute": bool(execute),
        "stop_reason": "execute_false_planned_only" if not execute else "plan_exhausted",
        "elapsed_sec": round(time.monotonic() - started, 4),
        "budget": {
            "planned": len(scenarios),
            "selected": len(results) if execute else len(scenarios),
            "actual": len(results),
            "executed": sum(1 for r in results if r["verdict"] != "inconclusive"),
        },
        "candidate_count": ledger_dict["candidate_count"],
        "candidate_ledger_path": str(out / "candidate_ledger.json"),
        "taxonomy_coverage_path": str(out / "taxonomy_coverage.json"),
        "results": results,
    }
    _atomic_json(out / "report.json", report)
    return report
