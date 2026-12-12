"""Bidirectional loopback RTPS control & temporal QoS carrier for S3_RTPS_DELIVERY_TEMPORAL.

Strictly scoped to local sandboxed QA inside ``unshare -Urn`` loopback:
- Captures bidirectional RTPS session templates (Pub->Sub DATA/HEARTBEAT and
  Sub->Pub ACKNACK) to route mutated control packets to either Reader or Writer.
- Mounts ROS 2 SubscriptionEventCallbacks & PublisherEventCallbacks
  (deadline, liveliness, message_lost) and supports TRANSIENT_LOCAL late joiners,
  KEEP_LAST(1)/KEEP_ALL history pressure, and Lifespan/Deadline/Liveliness QoS.
- Monitors BOTH publisher and subscriber (/proc RSS/VmSize/FD/CPU, exit signal,
  teardown deadlock timeout) and counts post-injection RTPS wire traffic to
  detect retransmit-storm amplification.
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


_S3_SUB_WORKER = r"""
import json, sys, time
import rclpy
from rclpy.duration import Duration
from rclpy.event_handler import SubscriptionEventCallbacks
from rclpy.node import Node
from rclpy.qos import (
    DurabilityPolicy,
    HistoryPolicy,
    LivelinessPolicy,
    QoSProfile,
    ReliabilityPolicy,
)
from std_msgs.msg import String

def main():
    cfg = json.loads(sys.argv[1])
    qos = QoSProfile(
        history=(HistoryPolicy.KEEP_ALL if cfg.get("history") == "keep_all" else HistoryPolicy.KEEP_LAST),
        depth=int(cfg.get("depth", 16)),
        reliability=(ReliabilityPolicy.BEST_EFFORT if cfg.get("reliability") == "best_effort" else ReliabilityPolicy.RELIABLE),
        durability=(DurabilityPolicy.TRANSIENT_LOCAL if cfg.get("durability") == "transient_local" else DurabilityPolicy.VOLATILE),
    )
    if cfg.get("deadline_ms"):
        qos.deadline = Duration(nanoseconds=int(cfg["deadline_ms"]) * 1_000_000)
    if cfg.get("lifespan_ms"):
        qos.lifespan = Duration(nanoseconds=int(cfg["lifespan_ms"]) * 1_000_000)
    if cfg.get("liveliness_lease_ms"):
        qos.liveliness = (
            LivelinessPolicy.MANUAL_BY_TOPIC
            if cfg.get("liveliness") == "manual_by_topic"
            else LivelinessPolicy.AUTOMATIC
        )
        qos.liveliness_lease_duration = Duration(nanoseconds=int(cfg["liveliness_lease_ms"]) * 1_000_000)

    rclpy.init()
    node = Node("r2f_s3_sub", enable_rosout=False, start_parameter_services=False)

    def on_deadline(ev):
        print(json.dumps({
            "event": "qos", "kind": "requested_deadline_missed", "ts": round(time.monotonic(), 4),
            "total_count": int(ev.total_count), "total_count_change": int(ev.total_count_change),
        }), flush=True)

    def on_liveliness(ev):
        print(json.dumps({
            "event": "qos", "kind": "liveliness_changed", "ts": round(time.monotonic(), 4),
            "alive_count": int(ev.alive_count), "not_alive_count": int(ev.not_alive_count),
            "alive_count_change": int(ev.alive_count_change), "not_alive_count_change": int(ev.not_alive_count_change),
        }), flush=True)

    def on_msg_lost(ev):
        print(json.dumps({
            "event": "qos", "kind": "message_lost", "ts": round(time.monotonic(), 4),
            "total_count": int(ev.total_count), "total_count_change": int(ev.total_count_change),
        }), flush=True)

    cbs = SubscriptionEventCallbacks(
        deadline=on_deadline,
        liveliness=on_liveliness,
        message_lost=on_msg_lost,
    )

    def cb(msg):
        val = msg.data
        print(json.dumps({
            "event": "rx", "ts": round(time.monotonic(), 4),
            "value": val[:256], "length": len(val),
        }, ensure_ascii=False), flush=True)

    try:
        node.create_subscription(String, cfg["topic"], cb, qos, event_callbacks=cbs)
    except Exception:
        # Fallback if RMW doesn't support one of the optional callbacks
        node.create_subscription(String, cfg["topic"], cb, qos)

    print(json.dumps({"event": "ready", "ts": round(time.monotonic(), 4)}), flush=True)
    deadline = time.monotonic() + float(cfg.get("sub_duration_sec", 3.6))
    while time.monotonic() < deadline:
        rclpy.spin_once(node, timeout_sec=0.04)
    print(json.dumps({"event": "done", "ts": round(time.monotonic(), 4)}), flush=True)
    node.destroy_node()
    rclpy.shutdown()

if __name__ == "__main__":
    main()
"""

_S3_PUB_WORKER = r"""
import json, sys, time
import rclpy
from rclpy.duration import Duration
from rclpy.event_handler import PublisherEventCallbacks
from rclpy.node import Node
from rclpy.qos import (
    DurabilityPolicy,
    HistoryPolicy,
    LivelinessPolicy,
    QoSProfile,
    ReliabilityPolicy,
)
from std_msgs.msg import String

def main():
    cfg = json.loads(sys.argv[1])
    nonce = cfg["nonce"]
    qos = QoSProfile(
        history=(HistoryPolicy.KEEP_ALL if cfg.get("history") == "keep_all" else HistoryPolicy.KEEP_LAST),
        depth=int(cfg.get("depth", 16)),
        reliability=(ReliabilityPolicy.BEST_EFFORT if cfg.get("reliability") == "best_effort" else ReliabilityPolicy.RELIABLE),
        durability=(DurabilityPolicy.TRANSIENT_LOCAL if cfg.get("durability") == "transient_local" else DurabilityPolicy.VOLATILE),
    )
    if cfg.get("deadline_ms"):
        qos.deadline = Duration(nanoseconds=int(cfg["deadline_ms"]) * 1_000_000)
    if cfg.get("lifespan_ms"):
        qos.lifespan = Duration(nanoseconds=int(cfg["lifespan_ms"]) * 1_000_000)
    if cfg.get("liveliness_lease_ms"):
        qos.liveliness = (
            LivelinessPolicy.MANUAL_BY_TOPIC
            if cfg.get("liveliness") == "manual_by_topic"
            else LivelinessPolicy.AUTOMATIC
        )
        qos.liveliness_lease_duration = Duration(nanoseconds=int(cfg["liveliness_lease_ms"]) * 1_000_000)

    rclpy.init()
    node = Node("r2f_s3_pub", enable_rosout=False, start_parameter_services=False)

    def on_deadline(ev):
        print(json.dumps({
            "event": "qos", "kind": "offered_deadline_missed", "ts": round(time.monotonic(), 4),
            "total_count": int(ev.total_count), "total_count_change": int(ev.total_count_change),
        }), flush=True)

    def on_liveliness(ev):
        print(json.dumps({
            "event": "qos", "kind": "liveliness_lost", "ts": round(time.monotonic(), 4),
            "total_count": int(ev.total_count), "total_count_change": int(ev.total_count_change),
        }), flush=True)

    cbs = PublisherEventCallbacks(deadline=on_deadline, liveliness=on_liveliness)
    try:
        pub = node.create_publisher(String, cfg["topic"], qos, event_callbacks=cbs)
    except Exception:
        pub = node.create_publisher(String, cfg["topic"], qos)

    late_join = float(cfg.get("late_joiner_delay_sec", 0.0)) > 0.0
    if not late_join:
        wait_end = time.monotonic() + 3.5
        while pub.get_subscription_count() == 0 and time.monotonic() < wait_end:
            rclpy.spin_once(node, timeout_sec=0.04)
        time.sleep(0.14)

    seed_count = int(cfg.get("seed_count", 2))
    payload_pad = "P" * int(cfg.get("seed_payload_bytes", 0))
    for i in range(seed_count):
        m = String()
        m.data = f"SEED_{nonce}_{i}" + (f"_{payload_pad}" if payload_pad else "")
        pub.publish(m)
        rclpy.spin_once(node, timeout_sec=0.04)
        time.sleep(0.05)

    print(json.dumps({"event": "seed_sent", "matched": pub.get_subscription_count(), "seed_count": seed_count}), flush=True)

    for raw_cmd in sys.stdin:
        cmd = raw_cmd.strip()
        if cmd == "health":
            for i in range(5):
                m = String()
                m.data = f"HEALTH_{nonce}_{i}"
                pub.publish(m)
                rclpy.spin_once(node, timeout_sec=0.04)
                time.sleep(0.07)
            print(json.dumps({"event": "health_sent", "count": 5}), flush=True)
        elif cmd.startswith("burst_pub "):
            cnt = int(cmd.split(" ", 1)[1])
            for i in range(cnt):
                m = String()
                m.data = f"BURST_{nonce}_{i}_" + ("B" * 256)
                pub.publish(m)
                rclpy.spin_once(node, timeout_sec=0.01)
            print(json.dumps({"event": "burst_sent", "count": cnt}), flush=True)
        elif cmd.startswith("spin "):
            sec = float(cmd.split(" ", 1)[1])
            end_t = time.monotonic() + sec
            while time.monotonic() < end_t:
                rclpy.spin_once(node, timeout_sec=0.04)
            print(json.dumps({"event": "spin_done"}), flush=True)
        elif cmd == "quit":
            break

    time.sleep(0.12)
    node.destroy_node()
    rclpy.shutdown()

if __name__ == "__main__":
    main()
"""

_S3_NETNS_HARNESS = r"""
import hashlib, json, os, socket, struct, subprocess, sys, threading, time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from r2f.runtime.rtps_delivery_carrier import _S3_PUB_WORKER, _S3_SUB_WORKER
from r2f.runtime.rtps_wire_carrier import (
    SUBMSG_ACKNACK,
    SUBMSG_DATA,
    SUBMSG_DATA_FRAG,
    SUBMSG_GAP,
    SUBMSG_HEARTBEAT,
    SUBMSG_HEARTBEAT_FRAG,
    SUBMSG_NACK_FRAG,
    _signal_name,
    classify_rtps_submessages,
    parse_rtps_control_packet,
    parse_rtps_data_packet,
)
from r2f.modules.s3.mutators import materialize_s3_packets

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
            fields = stat_text[rp + 2:].split()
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
    spec = json.loads(Path(sys.argv[2]).read_text())
    result_path = Path(sys.argv[3])
    fastdds_xml = sys.argv[4]

    rmw = spec["rmw"]
    sub_dur = float(spec.get("sub_duration_sec", 3.6))
    late_delay = float(spec.get("late_joiner_delay_sec", 0.0))
    malloc_perturb = spec.get("malloc_perturb")
    mutation_spec = spec["mutation_spec"]
    target_dir = spec.get("target_direction", "reader")

    data_templates = []
    hb_templates = []
    ack_templates = []
    sniff_lock = threading.Lock()
    stop_sniff = threading.Event()
    counting_traffic = threading.Event()
    sniff_error = []
    traffic = {
        "total_packets": 0, "total_bytes": 0,
        "data": 0, "data_frag": 0, "heartbeat": 0, "acknack": 0,
        "gap": 0, "nack_frag": 0, "heartbeat_frag": 0,
    }
    SM_NAME = {
        SUBMSG_DATA: "data", SUBMSG_DATA_FRAG: "data_frag",
        SUBMSG_HEARTBEAT: "heartbeat", SUBMSG_ACKNACK: "acknack",
        SUBMSG_GAP: "gap", SUBMSG_NACK_FRAG: "nack_frag",
        SUBMSG_HEARTBEAT_FRAG: "heartbeat_frag",
    }

    def sniff_loop():
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.bind(("lo", 0))
            sock.settimeout(0.05)
        except OSError as exc:
            sniff_error.append(f"{type(exc).__name__}: {exc}")
            return
        try:
            while not stop_sniff.is_set():
                try:
                    frame = sock.recv(65535)
                except socket.timeout:
                    continue
                if len(frame) < 42 or struct.unpack("!H", frame[12:14])[0] != 0x0800:
                    continue
                ihl = (frame[14] & 0x0F) * 4
                if frame[14 + 9] != 17:
                    continue
                uo = 14 + ihl
                if uo + 8 > len(frame):
                    continue
                sp, dp, ulen, _ = struct.unpack("!HHHH", frame[uo : uo + 8])
                pay = frame[uo + 8 : uo + ulen]
                if not pay.startswith(b"RTPS"):
                    continue
                if counting_traffic.is_set():
                    with sniff_lock:
                        traffic["total_packets"] += 1
                        traffic["total_bytes"] += len(pay)
                        for sm_id in classify_rtps_submessages(pay):
                            k = SM_NAME.get(sm_id)
                            if k:
                                traffic[k] += 1
                else:
                    dt = parse_rtps_data_packet(pay, src_port=sp, dst_port=dp, require_user_writer=True)
                    if dt is not None:
                        with sniff_lock:
                            data_templates.append(dt)
                    ct_ack = parse_rtps_control_packet(pay, src_port=sp, dst_port=dp, wanted_submsg_ids=(SUBMSG_ACKNACK,), require_user_writer=True)
                    if ct_ack is not None:
                        with sniff_lock:
                            ack_templates.append(ct_ack)
                    ct_hb = parse_rtps_control_packet(pay, src_port=sp, dst_port=dp, wanted_submsg_ids=(SUBMSG_HEARTBEAT,), require_user_writer=True)
                    if ct_hb is not None:
                        with sniff_lock:
                            hb_templates.append(ct_hb)
        finally:
            sock.close()

    sniffer = threading.Thread(target=sniff_loop, daemon=True)
    sniffer.start()

    env_both = _env_for_rmw(os.environ, rmw, fastdds_xml, malloc_perturb=malloc_perturb)
    worker_cfg_str = json.dumps(spec)

    sub_lines = []
    pub_lines = []

    def _start_sub():
        p = subprocess.Popen(
            [sys.executable, "-c", _S3_SUB_WORKER, worker_cfg_str],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_both,
        )
        def _r():
            assert p.stdout is not None
            for ln in p.stdout:
                sub_lines.append((time.monotonic(), ln.strip()))
        t = threading.Thread(target=_r, daemon=True)
        t.start()
        return p, t

    p_sub = None
    t_sub = None
    if late_delay <= 0.0:
        p_sub, t_sub = _start_sub()

    p_pub = subprocess.Popen(
        [sys.executable, "-c", _S3_PUB_WORKER, worker_cfg_str],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_both,
    )
    pub_seed_ready = threading.Event()
    seed_info = {}
    def _read_pub():
        assert p_pub.stdout is not None
        for ln in p_pub.stdout:
            s = ln.strip()
            pub_lines.append((time.monotonic(), s))
            if not pub_seed_ready.is_set() and '"seed_sent"' in s:
                try:
                    seed_info.update(json.loads(s))
                except json.JSONDecodeError:
                    pass
                pub_seed_ready.set()
    t_pub = threading.Thread(target=_read_pub, daemon=True)
    t_pub.start()

    pub_seed_ready.wait(timeout=4.5)

    if late_delay > 0.0:
        time.sleep(late_delay)
        p_sub, t_sub = _start_sub()
        # Wait for late-joiner subscriber to receive historical TRANSIENT_LOCAL samples
        end_w = time.monotonic() + 1.4
        while time.monotonic() < end_w:
            if any('"event": "rx"' in ln for _, ln in sub_lines):
                time.sleep(0.15)
                break
            time.sleep(0.03)
    else:
        # Wait for DATA + ACKNACK/HEARTBEAT templates and seed delivery
        end_w = time.monotonic() + 1.1
        need_ack = target_dir in ("writer", "both")
        while time.monotonic() < end_w:
            with sniff_lock:
                has_d = len(data_templates) > 0
                has_a = len(ack_templates) > 0
            has_rx = any('"event": "rx"' in ln for _, ln in sub_lines)
            if has_d and has_rx and ((not need_ack) or has_a):
                break
            time.sleep(0.03)

    with sniff_lock:
        data_tpl = data_templates[-1] if data_templates else None
        ack_tpl = ack_templates[-1] if ack_templates else None
        hb_tpl = hb_templates[-1] if hb_templates else None

    sub_proc_pre = sample_proc(p_sub.pid if p_sub else None)
    pub_proc_pre = sample_proc(p_pub.pid)

    injected_records = []
    inject_ts = None
    inject_error = None

    # Switch sniffer into post-injection RTPS traffic counting mode
    counting_traffic.set()

    if target_dir == "qos_temporal":
        inject_ts = time.monotonic()
        # Run optional publisher burst or pause to trigger QoS timers / backpressure
        if spec.get("pub_burst_count"):
            if p_pub.stdin and p_pub.poll() is None:
                try:
                    p_pub.stdin.write(f"burst_pub {int(spec['pub_burst_count'])}\n")
                    p_pub.stdin.flush()
                except OSError:
                    pass
            time.sleep(0.5)
        elif spec.get("temporal_pause_sec"):
            if p_pub.stdin and p_pub.poll() is None:
                try:
                    p_pub.stdin.write(f"spin {float(spec['temporal_pause_sec'])}\n")
                    p_pub.stdin.flush()
                except OSError:
                    pass
            time.sleep(float(spec["temporal_pause_sec"]) + 0.15)
    elif data_tpl is not None:
        try:
            packets = materialize_s3_packets(
                data_tpl,
                ack_tpl,
                hb_tpl,
                mutation_spec,
            )
            inject_ts = time.monotonic()
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for idx, pkt_info in enumerate(packets):
                    raw_pkt = pkt_info["bytes"]
                    dst_role = pkt_info.get("dst", "reader")
                    if dst_role == "writer":
                        if ack_tpl is not None:
                            dst_port = ack_tpl.dst_port
                        else:
                            dst_port = data_tpl.src_port
                    else:
                        dst_port = data_tpl.dst_port
                    udp.sendto(raw_pkt, ("127.0.0.1", dst_port))
                    keep_hex = (len(packets) <= 24) or (idx < 6) or (idx >= len(packets) - 2)
                    rec = {
                        "index": idx,
                        "dst": dst_role,
                        "dst_port": dst_port,
                        "submessage_kind": pkt_info["submessage_kind"],
                        "size": len(raw_pkt),
                        "raw_sha256": hashlib.sha256(raw_pkt).hexdigest(),
                    }
                    if keep_hex:
                        rec["raw_hex"] = raw_pkt.hex()
                    injected_records.append(rec)
                    d_ms = float(pkt_info.get("delay_ms", 0.0))
                    if d_ms > 0:
                        time.sleep(d_ms / 1000.0)
            finally:
                udp.close()
        except Exception as exc:
            inject_error = f"{type(exc).__name__}: {exc}"

    time.sleep(0.55)
    sub_proc_post = sample_proc(p_sub.pid if p_sub else None)
    pub_proc_post = sample_proc(p_pub.pid)

    # Stop traffic counter before sending health probes so health packets don't inflate storm metrics
    counting_traffic.clear()
    stop_sniff.set()
    sniffer.join(timeout=1.0)

    health_ts = time.monotonic()
    if p_pub.stdin and p_pub.poll() is None:
        try:
            p_pub.stdin.write("health\nquit\n")
            p_pub.stdin.flush()
        except OSError:
            pass

    time.sleep(0.45)
    sub_proc_end = sample_proc(p_sub.pid if p_sub else None)
    pub_proc_end = sample_proc(p_pub.pid)

    sub_timed_out = False
    pub_timed_out = False
    if p_sub is not None:
        try:
            p_sub.wait(timeout=sub_dur + 3.0)
        except subprocess.TimeoutExpired:
            sub_timed_out = True
            p_sub.kill()
            p_sub.wait(timeout=2.0)

    try:
        p_pub.wait(timeout=3.5)
    except subprocess.TimeoutExpired:
        pub_timed_out = True
        p_pub.kill()
        p_pub.wait(timeout=2.0)

    if t_sub is not None:
        t_sub.join(timeout=1.0)
    t_pub.join(timeout=1.0)

    sub_stderr = p_sub.stderr.read() if (p_sub and p_sub.stderr) else ""
    pub_stderr = p_pub.stderr.read() if p_pub.stderr else ""

    rx_events = []
    sub_qos_events = []
    for ts, ln in sub_lines:
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if obj.get("event") == "rx":
            if inject_ts is None or ts < inject_ts:
                obj["phase"] = "seed"
            elif ts < health_ts:
                obj["phase"] = "post_inject"
            else:
                obj["phase"] = "health_window"
            rx_events.append(obj)
        elif obj.get("event") == "qos":
            sub_qos_events.append(obj)

    pub_qos_events = []
    for _, ln in pub_lines:
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if obj.get("event") == "qos":
            pub_qos_events.append(obj)

    def _deltas(pre, post):
        rss_d = (post["VmRSS"] - pre["VmRSS"]) if (pre and post and "VmRSS" in pre and "VmRSS" in post) else None
        fd_d = (post["fd_count"] - pre["fd_count"]) if (pre and post and "fd_count" in pre and "fd_count" in post) else None
        cpu_d = (post["cpu_ticks"] - pre["cpu_ticks"]) if (pre and post and "cpu_ticks" in pre and "cpu_ticks" in post) else None
        return {"pre_inject": pre, "post_inject": post, "rss_delta_kb": rss_d, "fd_delta": fd_d, "cpu_delta_ticks": cpu_d}

    sub_pm = _deltas(sub_proc_pre, sub_proc_post)
    sub_pm["pre_exit"] = sub_proc_end
    pub_pm = _deltas(pub_proc_pre, pub_proc_post)
    pub_pm["pre_exit"] = pub_proc_end

    # Subtract our own injected packets from total loopback traffic to measure SUT response traffic
    sut_response_packets = max(0, traffic["total_packets"] - len(injected_records))

    payload = {
        "schema": "r2f.s3-delivery-raw/v1",
        "topic": spec["topic"],
        "nonce": spec["nonce"],
        "rmw": rmw,
        "domain_id": int(os.environ.get("ROS_DOMAIN_ID", "0")),
        "target_direction": target_dir,
        "qos": {
            "reliability": spec.get("reliability", "reliable"),
            "durability": spec.get("durability", "volatile"),
            "history": spec.get("history", "keep_last"),
            "depth": spec.get("depth", 16),
            "deadline_ms": spec.get("deadline_ms"),
            "lifespan_ms": spec.get("lifespan_ms"),
            "liveliness": spec.get("liveliness"),
            "liveliness_lease_ms": spec.get("liveliness_lease_ms"),
            "late_joiner_delay_sec": late_delay,
        },
        "malloc_perturb": malloc_perturb,
        "sniff_error": sniff_error[0] if sniff_error else None,
        "inject_error": inject_error,
        "seed_info": seed_info,
        "data_template_captured": data_tpl is not None,
        "ack_template_captured": ack_tpl is not None,
        "hb_template_captured": hb_tpl is not None,
        "template": data_tpl.to_summary() if data_tpl else None,
        "ack_template": ack_tpl.to_summary() if ack_tpl else None,
        "injected_packets": injected_records,
        "wire_traffic": {**traffic, "sut_response_packets": sut_response_packets},
        "rx_events": rx_events,
        "sub_qos_events": sub_qos_events,
        "pub_qos_events": pub_qos_events,
        "sub_proc_metrics": sub_pm,
        "pub_proc_metrics": pub_pm,
        "subscriber_exit": {
            "returncode": p_sub.returncode if p_sub else None,
            "signal_name": _signal_name(p_sub.returncode) if p_sub else None,
            "timed_out": sub_timed_out,
            "stderr_tail": sub_stderr[-1000:],
        },
        "publisher_exit": {
            "returncode": p_pub.returncode,
            "signal_name": _signal_name(p_pub.returncode),
            "timed_out": pub_timed_out,
            "stderr_tail": pub_stderr[-1000:],
        },
    }
    result_path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

if __name__ == "__main__":
    main()
"""


class RtpsDeliveryCarrier:
    """Carrier implementation (`accepts` / `apply`) for S3 RTPS delivery & temporal fuzzing."""

    carrier_id = "rtps_delivery_loopback"

    def accepts(self, scenario) -> bool:
        target_id = getattr(scenario, "target_id", "")
        return isinstance(target_id, str) and target_id.startswith("delivery.")

    def apply(
        self,
        scenario,
        prepared: Mapping[str, Any],
        *,
        execution: Mapping[str, Any],
    ) -> dict[str, Any]:
        output_dir = Path(execution["output_dir"]).resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        rmw = str(execution["rmw"])
        domain_id = int(execution["domain_id"])
        ros_setup = str(execution.get("ros_setup", "/opt/ros/jazzy/setup.bash"))
        sub_duration = float(execution.get("sub_duration_sec", prepared.get("sub_duration_sec", 3.6)))
        malloc_perturb = execution.get("malloc_perturb", os.environ.get("MALLOC_PERTURB_"))

        nonce = str(prepared["nonce"])
        topic = str(prepared.get("topic", f"/r2f_s3_{nonce}"))
        src_root = str(Path(__file__).resolve().parents[2])

        spec_payload = {
            "topic": topic,
            "nonce": nonce,
            "rmw": rmw,
            "sub_duration_sec": sub_duration,
            "malloc_perturb": malloc_perturb,
            "target_direction": str(prepared.get("target_direction", "reader")),
            "reliability": str(prepared.get("reliability", "reliable")),
            "durability": str(prepared.get("durability", "volatile")),
            "history": str(prepared.get("history", "keep_last")),
            "depth": int(prepared.get("depth", 16)),
            "deadline_ms": prepared.get("deadline_ms"),
            "lifespan_ms": prepared.get("lifespan_ms"),
            "liveliness": prepared.get("liveliness"),
            "liveliness_lease_ms": prepared.get("liveliness_lease_ms"),
            "late_joiner_delay_sec": float(prepared.get("late_joiner_delay_sec", 0.0)),
            "seed_count": int(prepared.get("seed_count", 2)),
            "seed_payload_bytes": int(prepared.get("seed_payload_bytes", 0)),
            "pub_burst_count": prepared.get("pub_burst_count"),
            "temporal_pause_sec": prepared.get("temporal_pause_sec"),
            "mutation_spec": dict(prepared["mutation_spec"]),
        }

        with tempfile.TemporaryDirectory(prefix="r2f_s3_") as tmpdir:
            tmp = Path(tmpdir)
            spec_path = tmp / "spec.json"
            result_path = tmp / "result.json"
            harness_path = tmp / "s3_harness.py"
            fastdds_xml = tmp / "fastdds_udpv4.xml"

            spec_path.write_text(json.dumps(spec_payload, indent=2, sort_keys=True) + "\n")
            harness_path.write_text(_S3_NETNS_HARNESS)
            fastdds_xml.write_text(_FASTDDS_UDPV4_XML)

            env = dict(os.environ)
            env["RMW_IMPLEMENTATION"] = rmw
            env["ROS_DOMAIN_ID"] = str(domain_id)

            bash_cmd = (
                "ip link set lo up && "
                f"source {ros_setup} && "
                f"{sys.executable} {harness_path} {src_root} {spec_path} {result_path} {fastdds_xml}"
            )
            started = time.monotonic()
            proc = subprocess.run(
                ["unshare", "-Urn", "bash", "-c", bash_cmd],
                env=env,
                capture_output=True,
                text=True,
                timeout=max(20.0, sub_duration + 14.0),
                check=False,
            )
            elapsed = round(time.monotonic() - started, 4)

            if result_path.exists():
                raw_data = json.loads(result_path.read_text())
            else:
                raw_data = {
                    "schema": "r2f.s3-delivery-raw/v1",
                    "topic": topic,
                    "nonce": nonce,
                    "rmw": rmw,
                    "domain_id": domain_id,
                    "target_direction": spec_payload["target_direction"],
                    "data_template_captured": False,
                    "ack_template_captured": False,
                    "injected_packets": [],
                    "wire_traffic": {},
                    "rx_events": [],
                    "sub_qos_events": [],
                    "pub_qos_events": [],
                    "sub_proc_metrics": {},
                    "pub_proc_metrics": {},
                    "subscriber_exit": {"returncode": proc.returncode, "signal_name": _signal_name(proc.returncode), "timed_out": False, "stderr_tail": proc.stderr[-1000:]},
                    "publisher_exit": {"returncode": proc.returncode, "signal_name": _signal_name(proc.returncode), "timed_out": False, "stderr_tail": ""},
                    "harness_error": f"s3_harness_rc={proc.returncode}: {proc.stderr[-500:]}",
                }

        raw_data["elapsed_sec"] = elapsed
        raw_data["operator_id"] = prepared["operator_id"]
        raw_data["operator_chain"] = prepared.get("operator_chain", prepared["operator_id"])
        raw_data["family"] = prepared["family"]
        raw_data["capabilities"] = list(prepared.get("capabilities", []))
        raw_data["expect_callback"] = prepared.get("expect_callback")
        raw_data["expect_min_seeds"] = int(prepared.get("expect_min_seeds", 1))
        raw_data["allow_seq_collision"] = bool(prepared.get("allow_seq_collision", False))
        raw_data["target_id"] = getattr(scenario, "target_id", "delivery.rtps_control_sm.fuzz_v1")

        raw_path = output_dir / "raw.jsonl"
        raw_bytes = (json.dumps(raw_data, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        raw_path.write_bytes(raw_bytes)
        return {
            "raw_path": str(raw_path),
            "raw_sha256": _sha256_bytes(raw_bytes),
            "raw": raw_data,
        }
