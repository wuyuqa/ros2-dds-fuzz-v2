"""Pure external blackbox ROS 2 / DDS entity lifecycle, callback, executor, WaitSet & Service/Action carrier for S8.

Strictly scoped to local sandboxed QA inside ``unshare -Urn`` loopback:
- Spawns a standard normal ROS 2 ``target_node`` (configurable executor:
  ``single_threaded``, ``multi_threaded``, ``events_executor``, or ``waitset_loop``)
  exposing standard Pub/Sub + ``EventCallbacks`` + ``ChangeState`` lifecycle service
  + ``SetBool`` business/filter services + ``LookupTransform`` ``ActionServer``.
- Spawns a separate external ``stimulus_peer`` process (plus loopback RTPS wire
  packet injector when requested) that drives external concurrency, churn,
  boundary ``INFO_TS`` / sequence-jump packets, and post-stimulus health probes.
- Redirects child stderr to temporary files to prevent 64 KB pipe buffer deadlocks,
  samples ``/proc/<pid>`` RSS/VmSize/FD/CPU side-channels, and checks matched
  callback zero-conservation after all external peers exit.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping

from .rtps_wire_carrier import _FASTDDS_UDPV4_XML, _signal_name


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_S8_TARGET_NODE_WORKER = r"""
import faulthandler, json, sys, threading, time, traceback
faulthandler.enable()
import rclpy
from rclpy.action import ActionServer, CancelResponse
from rclpy.callback_groups import ReentrantCallbackGroup
from rclpy.duration import Duration
from rclpy.event_handler import PublisherEventCallbacks, SubscriptionEventCallbacks
from rclpy.executors import MultiThreadedExecutor, SingleThreadedExecutor
from rclpy.experimental import EventsExecutor
from rclpy.node import Node
from rclpy.qos import (
    DurabilityPolicy,
    HistoryPolicy,
    LivelinessPolicy,
    QoSProfile,
    ReliabilityPolicy,
    qos_profile_services_default,
)
from rclpy.service_introspection import ServiceIntrospectionState
from lifecycle_msgs.srv import ChangeState
from std_msgs.msg import String
from std_srvs.srv import SetBool
from tf2_msgs.action import LookupTransform


def main():
    cfg = json.loads(Path_read(sys.argv[1]))
    prefix = cfg["prefix"]
    exec_mode = cfg.get("executor_mode", "single_threaded")
    sub_rel = cfg.get("reliability", "reliable")
    sub_dur_pol = cfg.get("durability", "volatile")
    deadline_ms = int(cfg.get("deadline_ms") or 0)
    liveliness_ms = int(cfg.get("liveliness_lease_ms") or 0)
    liveliness_kind = cfg.get("liveliness", "automatic")
    raw_take_info = bool(cfg.get("raw_take_info", False))
    enable_introspection = bool(cfg.get("service_introspection", False))
    init_cft = cfg.get("initial_cft_expression")
    target_duration = float(cfg.get("target_duration_sec", 3.0))

    rclpy.init()
    cbg = ReentrantCallbackGroup()
    node = Node(f"r2f_s8_target_{cfg['nonce'][:10]}", enable_rosout=False, start_parameter_services=False)

    state = {
        "sub": None,
        "pub": None,
        "entity_generation": 0,
        "lifecycle_active": True,
        "transitions": 0,
        "rx_count": 0,
        "rx_samples": [],
        "rx_source_timestamps": [],
        "sub_matched_events": [],
        "pub_matched_events": [],
        "cur_sub_matched": [],
        "cur_pub_matched": [],
        "incompat_qos_events": [],
        "incompat_type_events": [],
        "deadline_events": [],
        "liveliness_events": [],
        "message_lost_events": [],
        "unsupported_callbacks": [],
        "op_calls": 0,
        "filter_calls": 0,
        "filter_errors": [],
        "action_accepted": 0,
        "action_succeeded": 0,
        "action_canceled": 0,
        "unhandled_errors": [],
    }

    def make_qos(rel_override=None):
        rel = rel_override or sub_rel
        q = QoSProfile(
            history=HistoryPolicy.KEEP_LAST,
            depth=int(cfg.get("depth_qos", 24)),
            reliability=(ReliabilityPolicy.BEST_EFFORT if rel == "best_effort" else ReliabilityPolicy.RELIABLE),
            durability=(DurabilityPolicy.TRANSIENT_LOCAL if sub_dur_pol == "transient_local" else DurabilityPolicy.VOLATILE),
        )
        if deadline_ms > 0:
            q.deadline = Duration(nanoseconds=deadline_ms * 1_000_000)
        if liveliness_ms > 0:
            q.liveliness = (
                LivelinessPolicy.MANUAL_BY_TOPIC
                if liveliness_kind == "manual_by_topic"
                else LivelinessPolicy.AUTOMATIC
            )
            q.liveliness_lease_duration = Duration(nanoseconds=liveliness_ms * 1_000_000)
        return q

    def on_msg(msg):
        state["rx_count"] += 1
        if len(state["rx_samples"]) < 24:
            state["rx_samples"].append(msg.data[:120])

    def build_entities(toggle_qos=False):
        if state["sub"] is not None:
            return
        state["entity_generation"] += 1
        state["cur_sub_matched"] = []
        state["cur_pub_matched"] = []
        rel_use = ("best_effort" if (toggle_qos and state["entity_generation"] % 2 == 0 and sub_rel == "reliable") else sub_rel)
        q = make_qos(rel_use)

        for omit_incompat_type in (False, True):
            try:
                skw = {
                    "matched": lambda ev: (
                        state["sub_matched_events"].append([
                            int(ev.total_count), int(ev.total_count_change),
                            int(ev.current_count), int(ev.current_count_change),
                        ]),
                        state["cur_sub_matched"].append([
                            int(ev.total_count), int(ev.total_count_change),
                            int(ev.current_count), int(ev.current_count_change),
                        ]),
                    ),
                    "incompatible_qos": lambda ev: state["incompat_qos_events"].append([
                        int(ev.total_count), int(ev.total_count_change),
                        int(getattr(ev, "last_policy_kind", getattr(ev, "last_policy_id", 0))),
                    ]),
                    "deadline": lambda ev: state["deadline_events"].append([
                        int(ev.total_count), int(ev.total_count_change),
                    ]),
                    "liveliness": lambda ev: state["liveliness_events"].append([
                        int(ev.alive_count), int(ev.not_alive_count),
                    ]),
                    "message_lost": lambda ev: state["message_lost_events"].append([
                        int(ev.total_count), int(ev.total_count_change),
                    ]),
                }
                if not omit_incompat_type:
                    skw["incompatible_type"] = lambda ev: state["incompat_type_events"].append([
                        int(ev.total_count), int(ev.total_count_change),
                    ])
                scbs = SubscriptionEventCallbacks(**skw)
                sub_kwargs = {"event_callbacks": scbs, "callback_group": cbg}
                if init_cft:
                    from rclpy.subscription_content_filter_options import ContentFilterOptions
                    sub_kwargs["content_filter_options"] = ContentFilterOptions(
                        filter_expression=str(init_cft), expression_parameters=["seed_ok"]
                    )
                state["sub"] = node.create_subscription(String, f"{prefix}/data", on_msg, q, **sub_kwargs)
                break
            except Exception as exc:
                state["unsupported_callbacks"].append(f"sub:{type(exc).__name__}:{exc}")

        if state["sub"] is None:
            state["sub"] = node.create_subscription(String, f"{prefix}/data", on_msg, q, callback_group=cbg)

        for omit_incompat_type in (False, True):
            try:
                pkw = {
                    "matched": lambda ev: (
                        state["pub_matched_events"].append([
                            int(ev.total_count), int(ev.total_count_change),
                            int(ev.current_count), int(ev.current_count_change),
                        ]),
                        state["cur_pub_matched"].append([
                            int(ev.total_count), int(ev.total_count_change),
                            int(ev.current_count), int(ev.current_count_change),
                        ]),
                    ),
                    "incompatible_qos": lambda ev: state["incompat_qos_events"].append([
                        int(ev.total_count), int(ev.total_count_change),
                        int(getattr(ev, "last_policy_kind", getattr(ev, "last_policy_id", 0))),
                    ]),
                }
                if not omit_incompat_type:
                    pkw["incompatible_type"] = lambda ev: state["incompat_type_events"].append([
                        int(ev.total_count), int(ev.total_count_change),
                    ])
                pcbs = PublisherEventCallbacks(**pkw)
                # Separate outbound topic (/out) prevents self-matching with /data subscription
                state["pub"] = node.create_publisher(String, f"{prefix}/out", q, event_callbacks=pcbs, callback_group=cbg)
                break
            except Exception as exc:
                state["unsupported_callbacks"].append(f"pub:{type(exc).__name__}:{exc}")

        if state["pub"] is None:
            state["pub"] = node.create_publisher(String, f"{prefix}/out", q, callback_group=cbg)
        state["lifecycle_active"] = True

    def destroy_entities():
        if state["sub"] is not None:
            node.destroy_subscription(state["sub"])
            state["sub"] = None
        if state["pub"] is not None:
            node.destroy_publisher(state["pub"])
            state["pub"] = None
        state["cur_sub_matched"] = []
        state["cur_pub_matched"] = []
        state["lifecycle_active"] = False

    def on_change_state(req, resp):
        tid = int(req.transition.id)
        label = str(req.transition.label or "")
        state["transitions"] += 1
        try:
            if tid in (1, 3):
                build_entities(toggle_qos=("toggle_qos" in label))
            elif tid in (2, 4):
                destroy_entities()
            resp.success = True
        except Exception as exc:
            state["unhandled_errors"].append(f"change_state:{type(exc).__name__}:{exc}")
            resp.success = False
        return resp

    def on_op(req, resp):
        state["op_calls"] += 1
        if state["pub"] is not None and req.data:
            try:
                state["pub"].publish(String(data=f"ack_{state['op_calls']}"))
            except Exception as exc:
                state["unhandled_errors"].append(f"op_pub:{type(exc).__name__}:{exc}")
        resp.success = True
        resp.message = f"op_{state['op_calls']}"
        return resp

    def on_set_filter(req, resp):
        state["filter_calls"] += 1
        sub = state["sub"]
        if sub is None:
            resp.success = False
            resp.message = "no_sub"
            return resp
        mode = cfg.get("filter_mutation_mode", "oversized_sql")
        if req.data:
            expr, params = "data = %0 OR data LIKE 'HEALTH%'", ["seed_ok"]
        else:
            if mode == "syntax_invalid":
                expr, params = "SELECT * FROM ((INVALID_SQL %0", ["bad"]
            elif mode == "too_many_params":
                expr, params = "data = %0", [f"p{i}" for i in range(105)]
            elif mode == "reset_empty":
                expr, params = "", []
            else:
                expr = " OR ".join([f"data = 'long_clause_token_{i:03d}'" for i in range(24)])
                params = []
        try:
            sub.set_content_filter(expr, params)
            resp.success = True
            resp.message = "applied"
        except Exception as exc:
            state["filter_errors"].append(f"{type(exc).__name__}:{exc}")
            resp.success = False
            resp.message = f"{type(exc).__name__}"
        return resp

    def execute_action_cb(goal_handle):
        state["action_accepted"] += 1
        try:
            hold_sec = float(cfg.get("action_hold_sec", 0.035))
            end_t = time.monotonic() + hold_sec
            while time.monotonic() < end_t:
                if goal_handle.is_cancel_requested:
                    goal_handle.canceled()
                    state["action_canceled"] += 1
                    return LookupTransform.Result()
                time.sleep(0.005)
            if goal_handle.is_cancel_requested:
                goal_handle.canceled()
                state["action_canceled"] += 1
                return LookupTransform.Result()
            goal_handle.succeed()
            state["action_succeeded"] += 1
            return LookupTransform.Result()
        except Exception as exc:
            state["unhandled_errors"].append(f"action_exec:{type(exc).__name__}:{exc}")
            return LookupTransform.Result()

    build_entities(toggle_qos=False)
    srv_lc = node.create_service(ChangeState, f"{prefix}/change_state", on_change_state, callback_group=cbg)
    srv_op = node.create_service(SetBool, f"{prefix}/op", on_op, callback_group=cbg)
    srv_flt = node.create_service(SetBool, f"{prefix}/set_filter", on_set_filter, callback_group=cbg)
    if enable_introspection:
        srv_op.configure_introspection(
            node.get_clock(), qos_profile_services_default, ServiceIntrospectionState.CONTENTS
        )

    act_srv = ActionServer(
        node,
        LookupTransform,
        f"{prefix}/lookup",
        execute_callback=execute_action_cb,
        cancel_callback=lambda gh: CancelResponse.ACCEPT,
        callback_group=cbg,
    )

    print(json.dumps({"event": "ready", "ts": round(time.monotonic(), 4), "executor_mode": exec_mode}), flush=True)
    deadline = time.monotonic() + max(target_duration, 6.5)
    stop_ev = threading.Event()

    def _watch_stdin():
        try:
            sys.stdin.readline()
        except Exception:
            pass
        stop_ev.set()

    threading.Thread(target=_watch_stdin, daemon=True).start()

    if exec_mode == "waitset_loop" or raw_take_info:
        from rclpy.impl.implementation_singleton import rclpy_implementation as _impl
        while (not stop_ev.is_set()) and time.monotonic() < deadline:
            try:
                sub = state["sub"]
                ev_handlers = list(sub.event_handlers) if sub is not None else []
                ws = _impl.WaitSet(1 if sub is not None else 0, 0, 0, 0, 3, len(ev_handlers), node.context.handle)
                ws.clear_entities()
                if sub is not None:
                    ws.add_subscription(sub.handle)
                ws.add_service(srv_lc.handle)
                ws.add_service(srv_op.handle)
                ws.add_service(srv_flt.handle)
                for eh in ev_handlers:
                    eh.add_to_wait_set(ws)
                ws.wait(20_000_000)

                if sub is not None:
                    while True:
                        with sub.handle:
                            res = sub.handle.take_message(sub.msg_type, False)
                        if res is None:
                            break
                        msg, info = res
                        on_msg(msg)
                        if len(state["rx_source_timestamps"]) < 32:
                            state["rx_source_timestamps"].append({
                                "data": msg.data[:64],
                                "source_timestamp": info.get("source_timestamp"),
                                "received_timestamp": info.get("received_timestamp"),
                            })
                    for idx, eh in enumerate(ev_handlers):
                        if ws.is_ready("event", idx):
                            ev_data = eh.take_data()
                            if ev_data is not None:
                                eh.callback(ev_data)

                for s_obj, s_cb in ((srv_lc, on_change_state), (srv_op, on_op), (srv_flt, on_set_filter)):
                    with s_obj.handle:
                        sreq = s_obj.handle.service_take_request(s_obj.srv_type.Request)
                    if sreq is not None and sreq[0] is not None:
                        req_msg, hdr = sreq
                        resp_msg = s_cb(req_msg, s_obj.srv_type.Response())
                        with s_obj.handle:
                            s_obj.handle.service_send_response(resp_msg, hdr.request_id)
            except Exception as exc:
                state["unhandled_errors"].append(f"waitset_loop:{type(exc).__name__}:{exc}:{traceback.format_exc()[-240:]}")
                break
    else:
        if exec_mode == "events_executor":
            executor = EventsExecutor()
        elif exec_mode == "multi_threaded":
            executor = MultiThreadedExecutor(num_threads=4)
        else:
            executor = SingleThreadedExecutor()
        executor.add_node(node)
        try:
            while (not stop_ev.is_set()) and time.monotonic() < deadline:
                executor.spin_once(timeout_sec=0.03)
        except Exception as exc:
            state["unhandled_errors"].append(f"executor_spin:{type(exc).__name__}:{exc}:{traceback.format_exc()[-240:]}")
        finally:
            try:
                executor.shutdown()
            except Exception as exc:
                state["unhandled_errors"].append(f"executor_shutdown:{type(exc).__name__}:{exc}")

    summary = {k: v for k, v in state.items() if k not in ("sub", "pub")}
    summary["event"] = "summary"
    print(json.dumps(summary, ensure_ascii=False), flush=True)

    try:
        destroy_entities()
        act_srv.destroy()
        node.destroy_service(srv_lc)
        node.destroy_service(srv_op)
        node.destroy_service(srv_flt)
        node.destroy_node()
        rclpy.shutdown()
    except Exception as exc:
        print(json.dumps({"event": "teardown_error", "error": f"{type(exc).__name__}:{exc}"}), flush=True)


def Path_read(p):
    with open(p, "r", encoding="utf-8") as f:
        return f.read()


if __name__ == "__main__":
    main()
"""


_S8_STIMULUS_PEER_WORKER = r"""
import json, os, socket, struct, subprocess, sys, time
sys.path.insert(0, sys.argv[2])
import rclpy
from rclpy.duration import Duration
from rclpy.executors import SingleThreadedExecutor
from rclpy.node import Node
from rclpy.qos import (
    DurabilityPolicy,
    HistoryPolicy,
    LivelinessPolicy,
    QoSProfile,
    ReliabilityPolicy,
)
from action_msgs.srv import CancelGoal
from lifecycle_msgs.srv import ChangeState
from std_msgs.msg import Int32, String
from std_srvs.srv import SetBool
from tf2_msgs.action import LookupTransform
from unique_identifier_msgs.msg import UUID

from r2f.runtime.rtps_discovery_carrier import (
    ENTITY_PARTICIPANT,
    ENTITY_SEDP_PUB_READER,
    ENTITY_SEDP_PUB_WRITER,
    ENTITY_SPDP_READER,
    ENTITY_SPDP_WRITER,
    ENTITY_UNKNOWN,
    FLAG_DATA_PRESENT,
    FLAG_ENDIAN_LE,
    FLAG_INLINE_QOS,
    FLAG_KEY_PRESENT,
    PID_DURABILITY,
    PID_ENDPOINT_GUID,
    PID_KEY_HASH,
    PID_PARTICIPANT_GUID,
    PID_PARTICIPANT_LEASE_DURATION,
    PID_PROTOCOL_VERSION,
    PID_RELIABILITY,
    PID_SENTINEL,
    PID_STATUS_INFO,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    PID_VENDORID,
    build_rtps_builtin_data_packet,
    cdr_string_param,
    encode_parameter_list,
    extract_metatraffic_unicast_port,
    parse_rtps_builtin_packet,
)
from r2f.runtime.rtps_wire_carrier import parse_rtps_data_packet


def pad4(b: bytes) -> bytes:
    r = len(b) % 4
    return b if r == 0 else b + (b"\x00" * (4 - r))


def build_info_ts_packet(tpl, sn: int, ts_mode: str, text: str) -> bytes:
    hdr = tpl.header[:20]
    info_dst = b""
    off = 0
    pfx = tpl.prefix_submessages
    while off + 4 <= len(pfx):
        sid, fl, otn = struct.unpack("<BBH", pfx[off : off + 4])
        if sid == 0x0E and off + 4 + otn <= len(pfx):
            info_dst = pfx[off : off + 4 + otn]
            break
        if otn == 0:
            break
        off += 4 + otn
    if ts_mode == "invalidate":
        info_ts = struct.pack("<BBH", 0x09, 0x03, 0)
    elif ts_mode == "none":
        info_ts = b""
    else:
        sec, frac = {
            "zero": (0, 0),
            "time_invalid_ff": (0xFFFFFFFF, 0xFFFFFFFF),
            "time_infinite_2038_ff": (0x7FFFFFFF, 0xFFFFFFFF),
            "year_2038_half": (0x7FFFFFFF, 0x80000000),
            "int32_min": (0x80000000, 0),
            "uint32_fe_ff": (0xFFFFFFFE, 0xFFFFFFFF),
        }.get(ts_mode, (0, 0))
        info_ts = struct.pack("<BBHII", 0x09, 0x01, 8, sec, frac)
    raw_s = text.encode("utf-8") + b"\x00"
    cdr = b"\x00\x01\x00\x00" + struct.pack("<I", len(raw_s)) + pad4(raw_s)
    hi = (sn >> 32) & 0xFFFFFFFF
    lo = sn & 0xFFFFFFFF
    hi_s = hi if hi < 0x80000000 else hi - 0x100000000
    dbody = (
        struct.pack("<HH", 0, 16)
        + tpl.reader_entity_id
        + tpl.writer_entity_id
        + struct.pack("<iI", hi_s, lo)
        + cdr
    )
    dsub = struct.pack("<BBH", 0x15, 0x05, len(dbody)) + dbody
    return hdr + info_dst + info_ts + dsub


def spin_until(ctx_node, fut, timeout_sec: float) -> bool:
    end_t = time.monotonic() + timeout_sec
    while time.monotonic() < end_t:
        if fut.done():
            return True
        rclpy.spin_once(ctx_node, timeout_sec=0.015)
    return fut.done()


def main():
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        cfg = json.loads(f.read())

    prefix = cfg["prefix"]
    steps = list(cfg.get("steps") or [])
    sub_rel = cfg.get("reliability", "reliable")
    sub_dur_pol = cfg.get("durability", "volatile")
    deadline_ms = int(cfg.get("deadline_ms") or 0)
    liveliness_ms = int(cfg.get("liveliness_lease_ms") or 0)
    liveliness_kind = cfg.get("liveliness", "automatic")

    receipt = {
        "steps_executed": [],
        "stimulus_actions_sent": 0,
        "wire_packets_sent": 0,
        "injected_packets": [],
        "duplicate_goal_results": [],
        "action_race_statuses": [],
        "service_timeouts": 0,
        "ensure_active_end": True,
        "post_health_op_ok": None,
        "post_health_action_ok": None,
        "post_health_pub_sent": 0,
        "peer_errors": [],
    }

    def make_qos(rel=None, dur=None):
        r = rel or sub_rel
        d = dur or sub_dur_pol
        q = QoSProfile(
            history=HistoryPolicy.KEEP_LAST,
            depth=16,
            reliability=(ReliabilityPolicy.BEST_EFFORT if r == "best_effort" else ReliabilityPolicy.RELIABLE),
            durability=(DurabilityPolicy.TRANSIENT_LOCAL if d == "transient_local" else DurabilityPolicy.VOLATILE),
        )
        if deadline_ms > 0:
            q.deadline = Duration(nanoseconds=deadline_ms * 1_000_000)
        if liveliness_ms > 0:
            q.liveliness = (
                LivelinessPolicy.MANUAL_BY_TOPIC
                if liveliness_kind == "manual_by_topic"
                else LivelinessPolicy.AUTOMATIC
            )
            q.liveliness_lease_duration = Duration(nanoseconds=liveliness_ms * 1_000_000)
        return q

    rclpy.init()
    drv = Node(f"r2f_s8_peer_{cfg['nonce'][:10]}", enable_rosout=False, start_parameter_services=False)

    cli_lc = drv.create_client(ChangeState, f"{prefix}/change_state")
    cli_op = drv.create_client(SetBool, f"{prefix}/op")
    cli_flt = drv.create_client(SetBool, f"{prefix}/set_filter")
    cli_send = drv.create_client(LookupTransform.Impl.SendGoalService, f"{prefix}/lookup/_action/send_goal")
    cli_cancel = drv.create_client(LookupTransform.Impl.CancelGoalService, f"{prefix}/lookup/_action/cancel_goal")
    cli_res = drv.create_client(LookupTransform.Impl.GetResultService, f"{prefix}/lookup/_action/get_result")

    if not cli_op.wait_for_service(timeout_sec=2.0):
        receipt["peer_errors"].append("target_op_service_not_ready")

    for st in steps:
        kind = st.get("kind")
        receipt["steps_executed"].append(kind)
        try:
            if kind == "lifecycle_churn":
                rounds = int(st.get("rounds", 6))
                toggle_qos = bool(st.get("toggle_qos", False))
                cli_lc.wait_for_service(timeout_sec=1.0)
                for r in range(rounds):
                    for tid in (2, 1, 3, 4, 1):
                        req = ChangeState.Request()
                        req.transition.id = tid
                        req.transition.label = "toggle_qos" if toggle_qos else ""
                        f = cli_lc.call_async(req)
                        receipt["stimulus_actions_sent"] += 1
                        if not spin_until(drv, f, 0.35):
                            receipt["service_timeouts"] += 1
                receipt["ensure_active_end"] = True

            elif kind == "inflight_pub_during_cleanup":
                rounds = int(st.get("rounds", 8))
                toggle_qos = bool(st.get("toggle_qos", True))
                pub = drv.create_publisher(String, f"{prefix}/data", make_qos())
                sub = drv.create_subscription(String, f"{prefix}/out", lambda m: None, make_qos())
                eph_pub = None
                for i in range(rounds * 4):
                    pub.publish(String(data=f"inflight_{i}"))
                    receipt["stimulus_actions_sent"] += 1
                    if i % 3 == 0:
                        if eph_pub is None:
                            eph_pub = drv.create_publisher(String, f"{prefix}/data", make_qos("best_effort"))
                        else:
                            drv.destroy_publisher(eph_pub)
                            eph_pub = None
                    if i % 2 == 0:
                        req = ChangeState.Request()
                        req.transition.id = 2 if (i // 2) % 2 == 0 else 1
                        req.transition.label = "toggle_qos" if toggle_qos else ""
                        cli_lc.call_async(req)
                    rclpy.spin_once(drv, timeout_sec=0.015)
                if eph_pub is not None:
                    drv.destroy_publisher(eph_pub)
                req = ChangeState.Request()
                req.transition.id = 1
                f = cli_lc.call_async(req)
                spin_until(drv, f, 0.4)
                drv.destroy_publisher(pub)
                drv.destroy_subscription(sub)

            elif kind == "multi_peer_join_leave":
                peer_count = int(st.get("peer_count", 4))
                waves = int(st.get("waves", 2))
                for w in range(waves):
                    sub_ctxs = []
                    for p_i in range(peer_count):
                        c_i = rclpy.Context()
                        rclpy.init(context=c_i)
                        ex_i = SingleThreadedExecutor(context=c_i)
                        n_i = Node(f"s8_ep_{w}_{p_i}", context=c_i, enable_rosout=False, start_parameter_services=False)
                        ex_i.add_node(n_i)
                        p_obj = n_i.create_publisher(String, f"{prefix}/data", make_qos())
                        s_obj = n_i.create_subscription(String, f"{prefix}/out", lambda m: None, make_qos())
                        p_obj.publish(String(data=f"wave_{w}_{p_i}"))
                        receipt["stimulus_actions_sent"] += 1
                        sub_ctxs.append((c_i, ex_i, n_i, p_obj, s_obj))
                    t_hold = time.monotonic() + float(st.get("hold_sec", 0.22))
                    while time.monotonic() < t_hold:
                        for _, ex_i, _, p_obj, _ in sub_ctxs:
                            p_obj.publish(String(data=f"hold_{w}"))
                            ex_i.spin_once(timeout_sec=0.005)
                    for c_i, ex_i, n_i, p_obj, s_obj in sub_ctxs:
                        ex_i.shutdown()
                        n_i.destroy_publisher(p_obj)
                        n_i.destroy_subscription(s_obj)
                        n_i.destroy_node()
                        rclpy.shutdown(context=c_i)

            elif kind == "incompatible_qos_and_type_burst":
                burst = int(st.get("count", 3))
                bad_q = QoSProfile(
                    history=HistoryPolicy.KEEP_LAST,
                    depth=4,
                    reliability=ReliabilityPolicy.BEST_EFFORT,
                    durability=DurabilityPolicy.VOLATILE,
                )
                ents = []
                for i in range(burst):
                    p_bq = drv.create_publisher(String, f"{prefix}/data", bad_q)
                    s_bq = drv.create_subscription(String, f"{prefix}/out", lambda m: None, bad_q)
                    ents.append(("pub", p_bq))
                    ents.append(("sub", s_bq))
                    receipt["stimulus_actions_sent"] += 2
                    try:
                        p_bt = drv.create_publisher(Int32, f"{prefix}/data", make_qos())
                        ents.append(("pub", p_bt))
                        receipt["stimulus_actions_sent"] += 1
                    except Exception:
                        pass
                t_end = time.monotonic() + 0.35
                while time.monotonic() < t_end:
                    rclpy.spin_once(drv, timeout_sec=0.02)
                for et, obj in ents:
                    if et == "pub":
                        drv.destroy_publisher(obj)
                    else:
                        drv.destroy_subscription(obj)

            elif kind == "deadline_liveliness_msglost_race":
                pub = drv.create_publisher(String, f"{prefix}/data", make_qos())
                t0 = time.monotonic()
                while pub.get_subscription_count() < 1 and time.monotonic() - t0 < 0.8:
                    rclpy.spin_once(drv, timeout_sec=0.02)
                for k in range(3):
                    pub.publish(String(data=f"seed_dl_{k}"))
                    receipt["stimulus_actions_sent"] += 1
                    rclpy.spin_once(drv, timeout_sec=0.02)
                # Deliberate stall exceeding deadline & liveliness lease window
                time.sleep(float(st.get("stall_sec", 0.38)))
                pub.publish(String(data="post_stall"))
                rclpy.spin_once(drv, timeout_sec=0.03)
                drv.destroy_publisher(pub)

            elif kind in ("wire_edge_info_ts", "wire_msglost_sn_wrap"):
                pub = drv.create_publisher(String, f"{prefix}/data", make_qos())
                t0 = time.monotonic()
                while pub.get_subscription_count() < 1 and time.monotonic() - t0 < 0.9:
                    rclpy.spin_once(drv, timeout_sec=0.02)

                s_raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
                s_raw.bind(("lo", 0))
                s_raw.settimeout(0.04)
                marker = f"S8TPL_{cfg['nonce'][:8]}"
                tpl = None
                w_end = time.monotonic() + 0.8
                while time.monotonic() < w_end and tpl is None:
                    pub.publish(String(data=marker))
                    rclpy.spin_once(drv, timeout_sec=0.01)
                    try:
                        fr = s_raw.recv(65535)
                    except socket.timeout:
                        continue
                    if len(fr) >= 42 and struct.unpack("!H", fr[12:14])[0] == 0x0800 and fr[23] == 17:
                        ihl = (fr[14] & 0x0F) * 4
                        uo = 14 + ihl
                        sp, dp, ulen, _ = struct.unpack("!HHHH", fr[uo : uo + 8])
                        pay = fr[uo + 8 : uo + ulen]
                        if pay.startswith(b"RTPS"):
                            dt = parse_rtps_data_packet(pay, src_port=sp, dst_port=dp, require_user_writer=True)
                            if dt is not None and marker.encode("utf-8") in dt.cdr_payload:
                                tpl = dt
                s_raw.close()

                if tpl is not None:
                    usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    base = tpl.writer_seq_num
                    if kind == "wire_edge_info_ts":
                        ts_modes = list(st.get("ts_modes") or [
                            "zero", "invalidate", "time_invalid_ff",
                            "time_infinite_2038_ff", "int32_min", "uint32_fe_ff",
                        ])
                        for idx_m, tm in enumerate(ts_modes):
                            pkt = build_info_ts_packet(tpl, base + idx_m + 1, tm, f"TS_{tm}")
                            usock.sendto(pkt, ("127.0.0.1", tpl.dst_port))
                            receipt["wire_packets_sent"] += 1
                            receipt["stimulus_actions_sent"] += 1
                            receipt["injected_packets"].append({
                                "dst_port": tpl.dst_port, "ts_mode": tm,
                                "seq_num": base + idx_m + 1, "raw_len": len(pkt), "raw_hex": pkt.hex(),
                            })
                            time.sleep(0.02)
                    else:
                        jump_sns = list(st.get("jump_sns") or [base + 15, 0x7FFFFFFF, 0x80000010, base + 20])
                        for j_sn in jump_sns:
                            pkt = build_info_ts_packet(tpl, int(j_sn), "zero", f"SN_{j_sn}")
                            usock.sendto(pkt, ("127.0.0.1", tpl.dst_port))
                            receipt["wire_packets_sent"] += 1
                            receipt["stimulus_actions_sent"] += 1
                            receipt["injected_packets"].append({
                                "dst_port": tpl.dst_port, "seq_num": int(j_sn),
                                "raw_len": len(pkt), "raw_hex": pkt.hex(),
                            })
                            time.sleep(0.02)
                        # Send legitimate publisher sample right after sequence jump to test reader survival
                        for h_i in range(3):
                            pub.publish(String(data=f"SAME_PUB_AFTER_JUMP_{h_i}"))
                            rclpy.spin_once(drv, timeout_sec=0.02)
                    usock.close()
                time.sleep(0.12)
                drv.destroy_publisher(pub)

            elif kind == "wire_spdp_only_dispose_match":
                # Capture authentic SPDP/SEDP packet from lo to learn target metatraffic port & GuidPrefix
                s_raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
                s_raw.bind(("lo", 0))
                s_raw.settimeout(0.05)
                pub_tmp = drv.create_publisher(String, f"{prefix}/probe_disc", make_qos())
                spdp_tpl = None
                w_end = time.monotonic() + 0.7
                while time.monotonic() < w_end and spdp_tpl is None:
                    rclpy.spin_once(drv, timeout_sec=0.01)
                    try:
                        fr = s_raw.recv(65535)
                    except socket.timeout:
                        continue
                    if len(fr) >= 42 and struct.unpack("!H", fr[12:14])[0] == 0x0800 and fr[23] == 17:
                        ihl = (fr[14] & 0x0F) * 4
                        uo = 14 + ihl
                        sp, dp, ulen, _ = struct.unpack("!HHHH", fr[uo : uo + 8])
                        pay = fr[uo + 8 : uo + ulen]
                        bt = parse_rtps_builtin_packet(pay, src_port=sp, dst_port=dp, wanted_writers=(ENTITY_SPDP_WRITER,))
                        if bt is not None:
                            spdp_tpl = bt
                s_raw.close()
                drv.destroy_publisher(pub_tmp)

                if spdp_tpl is not None:
                    domain_id = int(os.environ.get("ROS_DOMAIN_ID", "150"))
                    spdp_mc_port = 7400 + 250 * domain_id
                    meta_uc = extract_metatraffic_unicast_port(spdp_tpl.parameters, spdp_mc_port + 10)
                    syn_gp = bytes.fromhex("010f5858") + os.urandom(8)
                    syn_pguid = syn_gp + ENTITY_PARTICIPANT
                    syn_wguid = syn_gp + bytes.fromhex("00002203")

                    # Clone SPDP parameters with syn_gp
                    spdp_params = []
                    for pid, val in spdp_tpl.parameters:
                        if pid == PID_PARTICIPANT_GUID:
                            spdp_params.append((pid, syn_pguid))
                        elif pid == PID_PARTICIPANT_LEASE_DURATION:
                            spdp_params.append((pid, struct.pack("<iI", 10, 0)))
                        else:
                            spdp_params.append((pid, val))
                    spdp_pkt = build_rtps_builtin_data_packet(
                        protocol_header_prefix=spdp_tpl.header[:8],
                        sender_guid_prefix=syn_gp,
                        dest_guid_prefix=None,
                        reader_entity_id=ENTITY_SPDP_READER,
                        writer_entity_id=ENTITY_SPDP_WRITER,
                        seq_num=1,
                        pl_body=encode_parameter_list(spdp_params),
                    )
                    rel_val = struct.pack("<III", 2 if sub_rel != "best_effort" else 1, 0, 0)
                    dur_val = struct.pack("<I", 1 if sub_dur_pol == "transient_local" else 0)
                    sedp_params = [
                        (PID_ENDPOINT_GUID, syn_wguid),
                        (PID_PARTICIPANT_GUID, syn_pguid),
                        (PID_TOPIC_NAME, cdr_string_param(f"rt{prefix}/data".encode("utf-8"))),
                        (PID_TYPE_NAME, cdr_string_param(b"std_msgs::msg::dds_::String_")),
                        (PID_PROTOCOL_VERSION, bytes([2, 3, 0, 0])),
                        (PID_VENDORID, bytes([0x01, 0x0F, 0, 0])),
                        (PID_RELIABILITY, rel_val),
                        (PID_DURABILITY, dur_val),
                    ]
                    sedp_pkt = build_rtps_builtin_data_packet(
                        protocol_header_prefix=spdp_tpl.header[:8],
                        sender_guid_prefix=syn_gp,
                        dest_guid_prefix=None,
                        reader_entity_id=ENTITY_SEDP_PUB_READER,
                        writer_entity_id=ENTITY_SEDP_PUB_WRITER,
                        seq_num=1,
                        pl_body=encode_parameter_list(sedp_params),
                        append_heartbeat=True,
                        heartbeat_count=1,
                    )
                    iqos_dispose = encode_parameter_list([
                        (PID_KEY_HASH, syn_pguid),
                        (PID_STATUS_INFO, bytes([0, 0, 0, 3])),
                    ])
                    spdp_dispose = build_rtps_builtin_data_packet(
                        protocol_header_prefix=spdp_tpl.header[:8],
                        sender_guid_prefix=syn_gp,
                        dest_guid_prefix=None,
                        reader_entity_id=ENTITY_SPDP_READER,
                        writer_entity_id=ENTITY_SPDP_WRITER,
                        seq_num=2,
                        pl_body=encode_parameter_list([(PID_PARTICIPANT_GUID, syn_pguid)]),
                        data_flags=(FLAG_ENDIAN_LE | FLAG_INLINE_QOS | FLAG_KEY_PRESENT),
                        inline_qos=iqos_dispose,
                    )
                    usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    for dst_p in {spdp_mc_port, meta_uc}:
                        usock.sendto(spdp_pkt, ("127.0.0.1", dst_p))
                    time.sleep(0.06)
                    for dst_p in {spdp_mc_port, meta_uc}:
                        usock.sendto(sedp_pkt, ("127.0.0.1", dst_p))
                    time.sleep(0.22)
                    # Dispose ONLY participant via SPDP(UD) without SEDP endpoint dispose!
                    for dst_p in {spdp_mc_port, meta_uc}:
                        usock.sendto(spdp_dispose, ("127.0.0.1", dst_p))
                    usock.close()
                    receipt["wire_packets_sent"] += 3
                    receipt["stimulus_actions_sent"] += 3
                    receipt["injected_packets"].extend([
                        {"stage": "spdp_announce", "raw_len": len(spdp_pkt), "raw_hex": spdp_pkt.hex()},
                        {"stage": "sedp_writer", "raw_len": len(sedp_pkt), "raw_hex": sedp_pkt.hex()},
                        {"stage": "spdp_dispose_only", "raw_len": len(spdp_dispose), "raw_hex": spdp_dispose.hex()},
                    ])
                    time.sleep(0.25)

            elif kind == "action_duplicate_goal_uuid":
                cli_send.wait_for_service(timeout_sec=1.5)
                dup_uuid = UUID(uuid=[int(st.get("uuid_byte", 42)) % 256] * 16)
                copies = int(st.get("copies", 2))
                futs = []
                for c_idx in range(copies):
                    req = LookupTransform.Impl.SendGoalService.Request()
                    req.goal_id = dup_uuid
                    req.goal.target_frame = f"dup_{c_idx}"
                    req.goal.source_frame = "base"
                    futs.append(cli_send.call_async(req))
                    receipt["stimulus_actions_sent"] += 1
                end_w = time.monotonic() + float(st.get("wait_sec", 0.9))
                while time.monotonic() < end_w and not all(f.done() for f in futs):
                    rclpy.spin_once(drv, timeout_sec=0.015)
                for f in futs:
                    if f.done():
                        res = f.result()
                        receipt["duplicate_goal_results"].append(bool(res.accepted) if res is not None else "none")
                    else:
                        receipt["duplicate_goal_results"].append("timeout")

            elif kind == "action_send_cancel_result_race":
                cli_send.wait_for_service(timeout_sec=1.5)
                cli_cancel.wait_for_service(timeout_sec=1.5)
                cli_res.wait_for_service(timeout_sec=1.5)
                burst = int(st.get("burst", 8))
                res_futs = []
                # Unknown goal_id GetResult probe
                unk_req = LookupTransform.Impl.GetResultService.Request()
                unk_req.goal_id = UUID(uuid=[251] * 16)
                f_unk = cli_res.call_async(unk_req)
                receipt["stimulus_actions_sent"] += 1

                for b_i in range(burst):
                    gid = UUID(uuid=[(b_i + 17) % 250] * 16)
                    s_req = LookupTransform.Impl.SendGoalService.Request()
                    s_req.goal_id = gid
                    s_req.goal.target_frame = f"race_{b_i}"
                    cli_send.call_async(s_req)
                    c_req = CancelGoal.Request()
                    if b_i % 2 == 0:
                        c_req.goal_info.goal_id = gid
                    cli_cancel.call_async(c_req)
                    g_req = LookupTransform.Impl.GetResultService.Request()
                    g_req.goal_id = gid
                    res_futs.append(cli_res.call_async(g_req))
                    receipt["stimulus_actions_sent"] += 3
                    rclpy.spin_once(drv, timeout_sec=0.01)

                end_w = time.monotonic() + 0.65
                while time.monotonic() < end_w:
                    rclpy.spin_once(drv, timeout_sec=0.015)
                if f_unk.done() and f_unk.result() is not None:
                    receipt["action_race_statuses"].append(int(f_unk.result().status))
                for rf in res_futs:
                    if rf.done() and rf.result() is not None:
                        receipt["action_race_statuses"].append(int(rf.result().status))

            elif kind == "service_introspection_abrupt_drop":
                burst = int(st.get("burst", 14))
                helper_code = (
                    "import os, sys, rclpy\n"
                    "from rclpy.node import Node\n"
                    "from std_srvs.srv import SetBool\n"
                    "rclpy.init()\n"
                    "n = Node('s8_abrupt_cli', enable_rosout=False, start_parameter_services=False)\n"
                    f"c = n.create_client(SetBool, { (prefix + '/op')!r })\n"
                    "c.wait_for_service(timeout_sec=1.0)\n"
                    f"for i in range({burst}):\n"
                    "    r = SetBool.Request(); r.data = (i % 2 == 0)\n"
                    "    c.call_async(r)\n"
                    "    rclpy.spin_once(n, timeout_sec=0.005)\n"
                    "os._exit(0)\n"
                )
                hp = subprocess.Popen([sys.executable, "-c", helper_code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                hp.wait(timeout=3.0)
                receipt["stimulus_actions_sent"] += burst

            elif kind == "external_filter_reconfig_race":
                cli_flt.wait_for_service(timeout_sec=1.5)
                pub = drv.create_publisher(String, f"{prefix}/data", make_qos())
                rounds = int(st.get("rounds", 6))
                for r in range(rounds):
                    pub.publish(String(data="seed_ok" if r % 2 == 0 else f"drop_{r}"))
                    req = SetBool.Request()
                    req.data = (r % 2 == 1)  # False -> invalid/oversized filter, True -> valid filter
                    f = cli_flt.call_async(req)
                    receipt["stimulus_actions_sent"] += 2
                    spin_until(drv, f, 0.25)
                # End on valid filter and send matching sample
                req_ok = SetBool.Request()
                req_ok.data = True
                f_ok = cli_flt.call_async(req_ok)
                spin_until(drv, f_ok, 0.3)
                pub.publish(String(data="HEALTH_FILTER_OK"))
                rclpy.spin_once(drv, timeout_sec=0.03)
                drv.destroy_publisher(pub)

            elif kind == "waitset_wake_and_cleanup_race":
                pub = drv.create_publisher(String, f"{prefix}/data", make_qos())
                rounds = int(st.get("rounds", 10))
                for r in range(rounds):
                    pub.publish(String(data=f"ws_wake_{r}"))
                    op_req = SetBool.Request()
                    op_req.data = True
                    cli_op.call_async(op_req)
                    if st.get("with_cleanup", True) and r % 3 == 0:
                        lc_req = ChangeState.Request()
                        lc_req.transition.id = 2 if (r // 3) % 2 == 0 else 1
                        cli_lc.call_async(lc_req)
                    receipt["stimulus_actions_sent"] += 2
                    rclpy.spin_once(drv, timeout_sec=0.015)
                lc_req = ChangeState.Request()
                lc_req.transition.id = 1
                f_lc = cli_lc.call_async(lc_req)
                spin_until(drv, f_lc, 0.35)
                drv.destroy_publisher(pub)

            elif kind in ("discovery_data_cleanup_microchurn", "balanced_multi_round_hygiene"):
                rounds = int(st.get("rounds", 6))
                with_lc = (kind == "discovery_data_cleanup_microchurn")
                for r in range(rounds):
                    c_r = rclpy.Context()
                    rclpy.init(context=c_r)
                    ex_r = SingleThreadedExecutor(context=c_r)
                    n_r = Node(f"s8_hyg_{r}", context=c_r, enable_rosout=False, start_parameter_services=False)
                    ex_r.add_node(n_r)
                    p_r = n_r.create_publisher(String, f"{prefix}/data", make_qos())
                    s_r = n_r.create_subscription(String, f"{prefix}/out", lambda m: None, make_qos())
                    for k in range(4):
                        p_r.publish(String(data=f"hyg_{r}_{k}"))
                        ex_r.spin_once(timeout_sec=0.01)
                    if with_lc:
                        for tid in (2, 1):
                            lc_req = ChangeState.Request()
                            lc_req.transition.id = tid
                            f_lc = cli_lc.call_async(lc_req)
                            spin_until(drv, f_lc, 0.25)
                    else:
                        op_req = SetBool.Request()
                        op_req.data = True
                        f_op = cli_op.call_async(op_req)
                        spin_until(drv, f_op, 0.25)
                    receipt["stimulus_actions_sent"] += 5
                    ex_r.shutdown()
                    n_r.destroy_publisher(p_r)
                    n_r.destroy_subscription(s_r)
                    n_r.destroy_node()
                    rclpy.shutdown(context=c_r)
        except Exception as exc:
            receipt["peer_errors"].append(f"step_{kind}:{type(exc).__name__}:{exc}")

    # Post-stimulus health probe on /op service, /lookup ActionServer, and /data Publisher before peer exit
    try:
        op_req = SetBool.Request()
        op_req.data = True
        f_op = cli_op.call_async(op_req)
        receipt["post_health_op_ok"] = bool(spin_until(drv, f_op, 0.55) and f_op.result() is not None and f_op.result().success)

        if (
            cfg.get("executor_mode", "single_threaded") != "waitset_loop"
            and not bool(cfg.get("raw_take_info", False))
            and cli_send.service_is_ready()
        ):
            a_req = LookupTransform.Impl.SendGoalService.Request()
            a_req.goal_id = UUID(uuid=[249] * 16)
            a_req.goal.target_frame = "health_probe"
            f_act = cli_send.call_async(a_req)
            receipt["post_health_action_ok"] = bool(spin_until(drv, f_act, 0.6) and f_act.result() is not None and f_act.result().accepted)

        h_pub = drv.create_publisher(String, f"{prefix}/data", make_qos())
        t0 = time.monotonic()
        while h_pub.get_subscription_count() < 1 and time.monotonic() - t0 < 0.35:
            rclpy.spin_once(drv, timeout_sec=0.015)
        for h_idx in range(2):
            h_pub.publish(String(data=f"HEALTH_POST_{h_idx}"))
            receipt["post_health_pub_sent"] += 1
            rclpy.spin_once(drv, timeout_sec=0.015)
        drv.destroy_publisher(h_pub)
    except Exception as exc:
        receipt["peer_errors"].append(f"post_health:{type(exc).__name__}:{exc}")

    drv.destroy_client(cli_lc)
    drv.destroy_client(cli_op)
    drv.destroy_client(cli_flt)
    drv.destroy_client(cli_send)
    drv.destroy_client(cli_cancel)
    drv.destroy_client(cli_res)
    drv.destroy_node()
    rclpy.shutdown()
    print(json.dumps(receipt, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
"""


_NETNS_S8_ORCHESTRATOR = r"""
import json, os, subprocess, sys, tempfile, threading, time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from r2f.runtime.rcl_lifecycle_carrier import (
    _S8_STIMULUS_PEER_WORKER,
    _S8_TARGET_NODE_WORKER,
)
from r2f.runtime.rtps_wire_carrier import _signal_name


def sample_proc(pid):
    if pid is None:
        return None
    status_path = Path(f"/proc/{pid}/status")
    if not status_path.exists():
        return None
    out = {}
    try:
        for line in status_path.read_text().splitlines():
            if line.startswith(("VmRSS:", "VmSize:", "Threads:")):
                k, v = line.split(":", 1)
                parts = v.strip().split()
                if parts and parts[0].isdigit():
                    out[k] = int(parts[0])
        fd_dir = Path(f"/proc/{pid}/fd")
        if fd_dir.exists():
            out["fd_count"] = len(list(fd_dir.iterdir()))
        stat_text = Path(f"/proc/{pid}/stat").read_text()
        rp = stat_text.rfind(")")
        if rp > 0:
            fields = stat_text[rp + 2 :].split()
            if len(fields) > 13:
                out["cpu_ticks"] = int(fields[11]) + int(fields[12])
    except OSError:
        return None
    return out


def _env_for_rmw(base_env, rmw, fastdds_xml_path, malloc_perturb=None):
    env = dict(base_env)
    env["RMW_IMPLEMENTATION"] = rmw
    if rmw == "rmw_fastrtps_cpp":
        env["FASTDDS_DEFAULT_PROFILES_FILE"] = fastdds_xml_path
        env["FASTRTPS_DEFAULT_PROFILES_FILE"] = fastdds_xml_path
    else:
        env.pop("FASTDDS_DEFAULT_PROFILES_FILE", None)
        env.pop("FASTRTPS_DEFAULT_PROFILES_FILE", None)
    if malloc_perturb is not None and str(malloc_perturb) != "":
        env["MALLOC_PERTURB_"] = str(malloc_perturb)
    return env


def main():
    src_root = sys.argv[1]
    spec_path = Path(sys.argv[2])
    result_path = Path(sys.argv[3])
    fastdds_xml = sys.argv[4]

    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    rmw = spec["rmw"]
    target_dur = float(spec.get("target_duration_sec", 3.1))
    malloc_perturb = spec.get("malloc_perturb", 42)
    env_run = _env_for_rmw(os.environ, rmw, fastdds_xml, malloc_perturb=malloc_perturb)

    with tempfile.NamedTemporaryFile("w", suffix="_target.py", delete=False) as tf, \
         tempfile.NamedTemporaryFile("w", suffix="_peer.py", delete=False) as pf:
        tf.write(_S8_TARGET_NODE_WORKER)
        pf.write(_S8_STIMULUS_PEER_WORKER)
        target_py, peer_py = tf.name, pf.name

    target_lines = []
    ready_ev = threading.Event()

    with tempfile.TemporaryFile(mode="w+b") as target_errf, \
         tempfile.TemporaryFile(mode="w+b") as peer_errf:
        t_start = time.monotonic()
        p_target = subprocess.Popen(
            [sys.executable, target_py, str(spec_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=target_errf,
            text=True,
            env=env_run,
        )

        def _read_target():
            assert p_target.stdout is not None
            for ln in p_target.stdout:
                s = ln.strip()
                if s:
                    target_lines.append(s)
                    if '"event": "ready"' in s:
                        ready_ev.set()

        t_reader = threading.Thread(target=_read_target, daemon=True)
        t_reader.start()
        target_ready = ready_ev.wait(timeout=3.2)
        proc_pre = sample_proc(p_target.pid)
        proc_peak = dict(proc_pre or {})

        stop_mon = threading.Event()
        def _monitor_proc():
            while not stop_mon.is_set():
                snap = sample_proc(p_target.pid)
                if snap:
                    for k in ("VmRSS", "VmSize", "fd_count", "Threads", "cpu_ticks"):
                        if k in snap:
                            proc_peak[k] = max(int(proc_peak.get(k, 0)), int(snap[k]))
                time.sleep(0.06)

        mon_thr = threading.Thread(target=_monitor_proc, daemon=True)
        mon_thr.start()

        peer_receipt = {}
        peer_timed_out = False
        peer_rc = None
        if target_ready:
            p_peer = subprocess.Popen(
                [sys.executable, peer_py, str(spec_path), src_root],
                stdout=subprocess.PIPE,
                stderr=peer_errf,
                text=True,
                env=env_run,
            )
            try:
                peer_out, _ = p_peer.communicate(timeout=max(4.0, target_dur + 2.0))
                peer_rc = p_peer.returncode
            except subprocess.TimeoutExpired:
                peer_timed_out = True
                p_peer.kill()
                peer_out, _ = p_peer.communicate()
                peer_rc = p_peer.returncode
            for ln in (peer_out or "").splitlines():
                ln_s = ln.strip()
                if ln_s.startswith("{") and ln_s.endswith("}"):
                    try:
                        peer_receipt = json.loads(ln_s)
                    except json.JSONDecodeError:
                        pass

        # Give target_node a 0.42s quiet settle window after stimulus_peer exits, then signal clean stop
        if p_target.poll() is None:
            time.sleep(0.42)
            try:
                if p_target.stdin is not None:
                    p_target.stdin.write("STOP\n")
                    p_target.stdin.flush()
                    p_target.stdin.close()
            except OSError:
                pass

        target_timed_out = False
        try:
            p_target.wait(timeout=2.5)
        except subprocess.TimeoutExpired:
            target_timed_out = True
            p_target.kill()
            p_target.wait()

        stop_mon.set()
        mon_thr.join(timeout=0.3)
        t_reader.join(timeout=0.4)
        proc_post = sample_proc(p_target.pid)

        target_errf.seek(0)
        peer_errf.seek(0)
        target_stderr_tail = target_errf.read().decode("utf-8", errors="replace")[-1600:]
        peer_stderr_tail = peer_errf.read().decode("utf-8", errors="replace")[-1000:]

    for tmp_p in (target_py, peer_py):
        try:
            os.unlink(tmp_p)
        except OSError:
            pass

    target_summary = {}
    teardown_error = None
    for ln in target_lines:
        if ln.startswith("{") and ln.endswith("}"):
            try:
                obj = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if obj.get("event") == "summary":
                target_summary = obj
            elif obj.get("event") == "teardown_error":
                teardown_error = obj.get("error")

    rss_delta_kb = 0
    vmsize_delta_kb = 0
    fd_delta = 0
    if proc_pre and proc_peak:
        rss_delta_kb = max(0, int(proc_peak.get("VmRSS", 0)) - int(proc_pre.get("VmRSS", 0)))
        vmsize_delta_kb = max(0, int(proc_peak.get("VmSize", 0)) - int(proc_pre.get("VmSize", 0)))
        fd_delta = max(0, int(proc_peak.get("fd_count", 0)) - int(proc_pre.get("fd_count", 0)))

    raw = {
        "schema": "r2f.s8-lifecycle-raw/v1",
        "rmw": rmw,
        "operator_id": spec.get("operator_id"),
        "operator_chain": spec.get("operator_chain"),
        "family": spec.get("family"),
        "executor_mode": spec.get("executor_mode", "single_threaded"),
        "target_ready": bool(target_ready),
        "target_returncode": p_target.returncode,
        "target_signal": _signal_name(p_target.returncode),
        "target_timed_out": target_timed_out,
        "teardown_error": teardown_error,
        "target_stderr_tail": target_stderr_tail,
        "target_summary": target_summary,
        "peer_returncode": peer_rc,
        "peer_timed_out": peer_timed_out,
        "peer_stderr_tail": peer_stderr_tail,
        "peer_receipt": peer_receipt,
        "injected_packets": peer_receipt.get("injected_packets", []),
        "proc_metrics": {
            "pre": proc_pre,
            "peak": proc_peak,
            "post": proc_post,
            "rss_delta_kb": rss_delta_kb,
            "vmsize_delta_kb": vmsize_delta_kb,
            "fd_delta": fd_delta,
        },
        "elapsed_sec": round(time.monotonic() - t_start, 4),
    }
    result_path.write_text(json.dumps(raw, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
"""


class RclLifecycleCarrier:
    """Isolated loopback two-process external blackbox carrier for S8_ENTITY_API_LIFECYCLE_STATUS."""

    carrier_id = "rcl_lifecycle_loopback"

    def accepts(self, scenario) -> bool:
        return scenario.carrier == self.carrier_id

    def apply(
        self,
        scenario,
        prepared: dict[str, Any],
        *,
        execution: Mapping[str, Any],
    ) -> dict[str, Any]:
        out_dir = Path(execution["output_dir"]).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        rmw = str(execution.get("rmw") or scenario.rmw)
        domain_id = int(execution.get("domain_id", 165))
        ros_setup = str(execution.get("ros_setup", "/opt/ros/jazzy/setup.bash"))
        target_dur = float(execution.get("target_duration_sec", prepared.get("target_duration_sec", 3.1)))
        malloc_perturb = execution.get("malloc_perturb", 42)

        spec = {
            **prepared,
            "rmw": rmw,
            "domain_id": domain_id,
            "target_duration_sec": target_dur,
            "malloc_perturb": malloc_perturb,
        }
        spec_path = out_dir / "s8_lifecycle_spec.json"
        raw_path = out_dir / "s8_lifecycle_raw.json"
        fastdds_xml_path = out_dir / "fastdds_udpv4.xml"
        orch_script_path = out_dir / "_run_s8_netns.py"

        spec_path.write_text(json.dumps(spec, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        fastdds_xml_path.write_text(_FASTDDS_UDPV4_XML, encoding="utf-8")
        orch_script_path.write_text(_NETNS_S8_ORCHESTRATOR, encoding="utf-8")

        src_root = str(Path(__file__).resolve().parents[2])
        env = dict(os.environ)
        env["ROS_DOMAIN_ID"] = str(domain_id)
        env["RMW_IMPLEMENTATION"] = rmw

        inner_cmd = (
            f"ip link set lo up && "
            f"ip link set lo multicast on && "
            f"source {ros_setup} && "
            f"exec {sys.executable} {orch_script_path} {src_root} {spec_path} {raw_path} {fastdds_xml_path}"
        )
        outer_timeout = max(12.0, target_dur + 9.0)
        with tempfile.TemporaryFile(mode="w+b") as outer_errf:
            proc = subprocess.Popen(
                ["unshare", "-Urn", "bash", "-lc", inner_cmd],
                stdout=subprocess.PIPE,
                stderr=outer_errf,
                text=True,
                env=env,
            )
            outer_timed_out = False
            try:
                outer_out, _ = proc.communicate(timeout=outer_timeout)
            except subprocess.TimeoutExpired:
                outer_timed_out = True
                proc.kill()
                outer_out, _ = proc.communicate()
            outer_errf.seek(0)
            outer_err = outer_errf.read().decode("utf-8", errors="replace")[-1200:]

        try:
            orch_script_path.unlink(missing_ok=True)
        except OSError:
            pass

        if raw_path.is_file():
            raw_bytes = raw_path.read_bytes()
            raw_data = json.loads(raw_bytes.decode("utf-8"))
        else:
            raw_data = {
                "schema": "r2f.s8-lifecycle-raw/v1",
                "rmw": rmw,
                "operator_id": prepared.get("operator_id"),
                "target_ready": False,
                "target_returncode": proc.returncode,
                "target_signal": _signal_name(proc.returncode),
                "target_timed_out": outer_timed_out,
                "outer_stdout": (outer_out or "")[-800:],
                "outer_stderr": outer_err,
                "target_summary": {},
                "peer_receipt": {},
                "proc_metrics": {"rss_delta_kb": 0, "vmsize_delta_kb": 0, "fd_delta": 0},
            }
            raw_bytes = (json.dumps(raw_data, sort_keys=True, indent=2) + "\n").encode("utf-8")
            raw_path.write_bytes(raw_bytes)

        return {
            "carrier_id": self.carrier_id,
            "raw_path": str(raw_path),
            "raw_sha256": _sha256_bytes(raw_bytes),
            "raw": raw_data,
        }
