"""Isolated loopback RTPS 2.x wire carrier for S5_WIRE_CDR_PAYLOAD fuzzing.

Strictly scoped to local sandboxed QA: spawns local ROS 2 rclpy publisher and
subscriber processes inside an isolated ``unshare -Urn`` network namespace
(loopback ``127.0.0.1`` only), captures an authentic RTPS ``DATA`` template
over ``lo``, injects mutated ``DATA`` or ``DATA_FRAG`` UDP datagrams (or runs
positive cross-RMW round-trip / stateful persistent-subscriber burst sessions),
samples ``/proc/<pid>`` RSS/FD/thread side-channels, and verifies post-mutation
health probes to detect crashes, DoS/hangs, corruption, and interop violations.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

RTPS_MAGIC = b"RTPS"
SUBMSG_PAD = 0x01
SUBMSG_ACKNACK = 0x06
SUBMSG_HEARTBEAT = 0x07
SUBMSG_GAP = 0x08
SUBMSG_INFO_TS = 0x09
SUBMSG_INFO_DST = 0x0E
SUBMSG_NACK_FRAG = 0x12
SUBMSG_HEARTBEAT_FRAG = 0x13
SUBMSG_DATA = 0x15
SUBMSG_DATA_FRAG = 0x16

# RTPS DATA / DATA_FRAG / Control flags
FLAG_ENDIAN_LE = 0x01
FLAG_INLINE_QOS = 0x02
FLAG_FINAL = 0x02  # HEARTBEAT / ACKNACK FinalFlag
FLAG_INFO_TS_INVALID = 0x02  # INFO_TS InvalidateFlag
FLAG_DATA_PRESENT = 0x04
FLAG_LIVELINESS = 0x04  # HEARTBEAT LivelinessFlag
FLAG_KEY_PRESENT = 0x08
FLAG_FRAG_KEY_PRESENT = 0x04  # In DATA_FRAG, bit 2 (0x04) is KeyFlag

# RTPS Inline QoS Parameter IDs
PID_SENTINEL = 0x0001
PID_KEY_HASH = 0x0070
PID_STATUS_INFO = 0x0071

# Standard CDR encapsulation kinds (big-endian 2-byte identifiers)
ENCAP_CDR_BE = b"\x00\x00"
ENCAP_CDR_LE = b"\x00\x01"
ENCAP_PL_CDR_BE = b"\x00\x02"
ENCAP_PL_CDR_LE = b"\x00\x03"
ENCAP_CDR2_BE = b"\x00\x06"
ENCAP_CDR2_LE = b"\x00\x07"
ENCAP_D_CDR2_BE = b"\x00\x08"
ENCAP_D_CDR2_LE = b"\x00\x09"
ENCAP_PL_CDR2_BE = b"\x00\x0A"
ENCAP_PL_CDR2_LE = b"\x00\x0B"

BUILTIN_MSG_TYPES = (
    "String",
    "Bool",
    "Float64",
    "UInt8MultiArray",
    "NodeEntitiesInfo",
    "FieldType",
    "SolidPrimitive",
    "ParameterDescriptor",
    "ParameterEvent",
    "DiagnosticArray",
)
OPTIONAL_CLIENT_IDL_MSG_TYPES = ("KeyedWString",)
SUPPORTED_MSG_TYPES = BUILTIN_MSG_TYPES + OPTIONAL_CLIENT_IDL_MSG_TYPES

_FASTDDS_UDPV4_XML = """<?xml version="1.0" encoding="UTF-8" ?>
<profiles xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles">
  <transport_descriptors>
    <transport_descriptor>
      <transport_id>r2f_s5_udpv4_only</transport_id>
      <type>UDPv4</type>
    </transport_descriptor>
  </transport_descriptors>
  <participant profile_name="r2f_s5_udp_only" is_default_profile="true">
    <rtps>
      <useBuiltinTransports>false</useBuiltinTransports>
      <userTransports>
        <transport_id>r2f_s5_udpv4_only</transport_id>
      </userTransports>
    </rtps>
  </participant>
</profiles>
"""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _signal_name(returncode: int | None) -> str | None:
    if returncode is None:
        return None
    if returncode < 0:
        sig = -returncode
    elif returncode >= 128:
        sig = returncode - 128
    else:
        return None
    try:
        return signal.Signals(sig).name
    except ValueError:
        return f"SIG{sig}"


def has_client_idl_overlay(overlay_setup: str | Path | None = None) -> bool:
    """Return True if optional client-only r2f_s5_msgs overlay is built and present."""
    if overlay_setup:
        return Path(overlay_setup).is_file()
    env_setup = os.environ.get("R2F_S5_IDL_OVERLAY_SETUP")
    if env_setup and Path(env_setup).is_file():
        return True
    default_setup = (
        Path(__file__).resolve().parents[3]
        / "config/s5_fuzz/idl_pkg/install/setup.bash"
    )
    return default_setup.is_file()


def build_inline_qos(
    params: list[tuple[int, bytes]],
    *,
    endian: str = "<",
    include_sentinel: bool = True,
    declared_len_override: int | None = None,
) -> bytes:
    """Encode an RTPS inline QoS ParameterList."""
    chunks: list[bytes] = []
    for pid, val in params:
        padded = val
        if len(padded) % 4:
            padded += b"\x00" * (4 - (len(padded) % 4))
        plen = len(padded) if declared_len_override is None else (declared_len_override & 0xFFFF)
        chunks.append(struct.pack(endian + "HH", pid & 0xFFFF, plen) + padded)
    if include_sentinel:
        chunks.append(struct.pack(endian + "HH", PID_SENTINEL, 0))
    return b"".join(chunks)


@dataclass(frozen=True)
class RtpsDataTemplate:
    """Parsed authentic RTPS DATA packet captured from local loopback."""

    raw_packet: bytes
    src_port: int
    dst_port: int
    header: bytes
    prefix_submessages: bytes
    data_offset: int
    data_flags: int
    extra_flags: int
    octets_to_inline_qos: int
    reader_entity_id: bytes
    writer_entity_id: bytes
    writer_seq_num: int
    inline_qos: bytes
    encapsulation_kind: bytes
    encapsulation_options: bytes
    cdr_payload: bytes

    def to_summary(self) -> dict[str, Any]:
        return {
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "reader_entity_id": self.reader_entity_id.hex(),
            "writer_entity_id": self.writer_entity_id.hex(),
            "writer_seq_num": self.writer_seq_num,
            "data_flags": self.data_flags,
            "encapsulation_kind": self.encapsulation_kind.hex(),
            "encapsulation_options": self.encapsulation_options.hex(),
            "cdr_payload_len": len(self.cdr_payload),
            "raw_len": len(self.raw_packet),
            "raw_hex": self.raw_packet.hex(),
            "raw_sha256": _sha256_bytes(self.raw_packet),
        }


def parse_rtps_data_packet(
    packet: bytes,
    *,
    src_port: int = 0,
    dst_port: int = 0,
    require_user_writer: bool = True,
) -> RtpsDataTemplate | None:
    """Parse an RTPS 2.x UDP payload and extract the first matching DATA submessage."""
    if len(packet) < 24 or not packet.startswith(RTPS_MAGIC):
        return None
    header = packet[:20]
    offset = 20
    while offset + 4 <= len(packet):
        sm_id, flags, raw_otn = struct.unpack("<BBH", packet[offset : offset + 4])
        little_endian = bool(flags & FLAG_ENDIAN_LE)
        endian = "<" if little_endian else ">"
        octets_to_next = raw_otn if little_endian else struct.unpack(">H", packet[offset + 2 : offset + 4])[0]
        sm_end = len(packet) if octets_to_next == 0 else offset + 4 + octets_to_next
        if sm_end > len(packet):
            return None

        if sm_id == SUBMSG_DATA:
            body = packet[offset + 4 : sm_end]
            if len(body) >= 20:
                extra_flags, octets_to_iqos = struct.unpack(endian + "HH", body[:4])
                reader_eid = body[4:8]
                writer_eid = body[8:12]
                sn_high, sn_low = struct.unpack(endian + "iI", body[12:20])
                seq_num = (sn_high << 32) | sn_low

                # User writers have entityKind 0x02 (with key) or 0x03 (no key).
                if not require_user_writer or writer_eid[3] in (0x02, 0x03):
                    cursor = 4 + octets_to_iqos
                    if cursor < 20 or cursor > len(body):
                        cursor = 20
                    inline_qos = b""
                    if flags & FLAG_INLINE_QOS:
                        iq_start = cursor
                        while cursor + 4 <= len(body):
                            pid, plen = struct.unpack(endian + "HH", body[cursor : cursor + 4])
                            cursor += 4
                            if pid == PID_SENTINEL:
                                break
                            cursor += plen
                        inline_qos = body[iq_start:cursor]
                    serialized = body[cursor:]
                    encap_kind = serialized[:2] if len(serialized) >= 2 else b""
                    encap_opts = serialized[2:4] if len(serialized) >= 4 else b""
                    cdr_payload = serialized[4:] if len(serialized) >= 4 else b""
                    return RtpsDataTemplate(
                        raw_packet=packet,
                        src_port=src_port,
                        dst_port=dst_port,
                        header=header,
                        prefix_submessages=packet[20:offset],
                        data_offset=offset,
                        data_flags=flags,
                        extra_flags=extra_flags,
                        octets_to_inline_qos=octets_to_iqos,
                        reader_entity_id=reader_eid,
                        writer_entity_id=writer_eid,
                        writer_seq_num=seq_num,
                        inline_qos=inline_qos,
                        encapsulation_kind=encap_kind,
                        encapsulation_options=encap_opts,
                        cdr_payload=cdr_payload,
                    )

        if octets_to_next == 0:
            break
        offset = sm_end
    return None


def _pack_seq_num(seq_num: int, endian: str = "<") -> bytes:
    high = (seq_num >> 32) & 0xFFFFFFFF
    if high >= 0x80000000:
        high -= 0x100000000
    low = seq_num & 0xFFFFFFFF
    return struct.pack(endian + "iI", high, low)


def build_rtps_data_packet(
    template: RtpsDataTemplate,
    *,
    seq_num: int,
    cdr_payload: bytes | None = None,
    encapsulation_kind: bytes | None = None,
    encapsulation_options: bytes | None = None,
    data_flags: int | None = None,
    raw_serialized_payload: bytes | None = None,
    extra_flags: int | None = None,
    octets_to_inline_qos: int | None = None,
    inline_qos: bytes | None = None,
    pad_to_4: bool = True,
    keep_prefix_submessages: bool = True,
) -> bytes:
    """Build an RTPS DATA UDP packet derived from an authentic captured template."""
    flags = (FLAG_ENDIAN_LE | FLAG_DATA_PRESENT) if data_flags is None else (data_flags & 0xFF)
    endian = "<" if (flags & FLAG_ENDIAN_LE) else ">"
    xflags = template.extra_flags if extra_flags is None else (extra_flags & 0xFFFF)
    iqos = b"" if inline_qos is None else inline_qos
    oct_iqos = 16 if octets_to_inline_qos is None else (octets_to_inline_qos & 0xFFFF)

    if raw_serialized_payload is not None:
        serialized = raw_serialized_payload
    else:
        ek = template.encapsulation_kind if encapsulation_kind is None else encapsulation_kind
        eo = template.encapsulation_options if encapsulation_options is None else encapsulation_options
        payload = template.cdr_payload if cdr_payload is None else cdr_payload
        serialized = ek + eo + payload

    body = (
        struct.pack(endian + "HH", xflags, oct_iqos)
        + template.reader_entity_id
        + template.writer_entity_id
        + _pack_seq_num(seq_num, endian)
        + iqos
        + serialized
    )
    if pad_to_4 and (len(body) % 4):
        body += b"\x00" * (4 - (len(body) % 4))

    octets_to_next = len(body) if len(body) <= 0xFFFF else 0
    sm_header = struct.pack(endian + "BBH", SUBMSG_DATA, flags, octets_to_next)
    prefix = template.prefix_submessages if keep_prefix_submessages else b""
    return template.header + prefix + sm_header + body


def build_rtps_data_frag_packets(
    template: RtpsDataTemplate,
    *,
    seq_num: int,
    fragments: list[bytes],
    sample_size: int,
    fragment_size: int,
    starting_nums: list[int] | None = None,
    fragments_in_submessage: list[int] | None = None,
    data_frag_flags: int | None = None,
    sample_sizes: list[int] | None = None,
    fragment_sizes: list[int] | None = None,
    seq_nums: list[int] | None = None,
    inline_qos: bytes | None = None,
    octets_to_inline_qos: int | None = None,
    pad_to_4: bool = True,
    keep_prefix_submessages: bool = True,
) -> list[bytes]:
    """Build one or more RTPS DATA_FRAG (0x16) packets derived from a template."""
    flags = FLAG_ENDIAN_LE if data_frag_flags is None else (data_frag_flags & 0xFF)
    endian = "<" if (flags & FLAG_ENDIAN_LE) else ">"
    prefix = template.prefix_submessages if keep_prefix_submessages else b""
    iqos = b"" if inline_qos is None else inline_qos
    oct_iqos = 28 if octets_to_inline_qos is None else (octets_to_inline_qos & 0xFFFF)
    packets: list[bytes] = []

    for idx, frag_bytes in enumerate(fragments):
        sn = seq_num if seq_nums is None else seq_nums[idx]
        frag_start = (idx + 1) if starting_nums is None else starting_nums[idx]
        frags_in_sm = 1 if fragments_in_submessage is None else fragments_in_submessage[idx]
        f_size = fragment_size if fragment_sizes is None else fragment_sizes[idx]
        s_size = sample_size if sample_sizes is None else sample_sizes[idx]
        body = (
            struct.pack(endian + "HH", 0, oct_iqos)
            + template.reader_entity_id
            + template.writer_entity_id
            + _pack_seq_num(sn, endian)
            + struct.pack(
                endian + "IHHI",
                frag_start & 0xFFFFFFFF,
                frags_in_sm & 0xFFFF,
                f_size & 0xFFFF,
                s_size & 0xFFFFFFFF,
            )
            + iqos
            + frag_bytes
        )
        if pad_to_4 and (len(body) % 4):
            body += b"\x00" * (4 - (len(body) % 4))
        octets_to_next = len(body) if len(body) <= 0xFFFF else 0
        sm_header = struct.pack(endian + "BBH", SUBMSG_DATA_FRAG, flags, octets_to_next)
        packets.append(template.header + prefix + sm_header + body)
    return packets


@dataclass(frozen=True)
class RtpsControlTemplate:
    """Parsed authentic RTPS control submessage (HEARTBEAT or ACKNACK) captured from loopback."""

    submsg_id: int
    raw_packet: bytes
    src_port: int
    dst_port: int
    header: bytes
    prefix_submessages: bytes
    flags: int
    reader_entity_id: bytes
    writer_entity_id: bytes
    count: int
    first_sn: int | None = None
    last_sn: int | None = None
    bitmap_base: int | None = None
    num_bits: int | None = None

    def to_summary(self) -> dict[str, Any]:
        return {
            "submsg_id": self.submsg_id,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "header_hex": self.header.hex(),
            "reader_entity_id": self.reader_entity_id.hex(),
            "writer_entity_id": self.writer_entity_id.hex(),
            "count": self.count,
            "first_sn": self.first_sn,
            "last_sn": self.last_sn,
            "bitmap_base": self.bitmap_base,
            "num_bits": self.num_bits,
            "raw_len": len(self.raw_packet),
            "raw_sha256": _sha256_bytes(self.raw_packet),
        }


def classify_rtps_submessages(packet: bytes) -> list[int]:
    """Return list of RTPS submessage IDs present in a UDP datagram."""
    if len(packet) < 24 or not packet.startswith(RTPS_MAGIC):
        return []
    ids: list[int] = []
    offset = 20
    while offset + 4 <= len(packet):
        sm_id, flags, raw_otn = struct.unpack("<BBH", packet[offset : offset + 4])
        little_endian = bool(flags & FLAG_ENDIAN_LE)
        octets_to_next = raw_otn if little_endian else struct.unpack(">H", packet[offset + 2 : offset + 4])[0]
        ids.append(sm_id)
        if octets_to_next == 0:
            break
        sm_end = offset + 4 + octets_to_next
        if sm_end > len(packet) or sm_end <= offset:
            break
        offset = sm_end
    return ids


def parse_rtps_control_packet(
    packet: bytes,
    *,
    src_port: int = 0,
    dst_port: int = 0,
    wanted_submsg_ids: tuple[int, ...] = (SUBMSG_ACKNACK, SUBMSG_HEARTBEAT),
    require_user_writer: bool = True,
) -> RtpsControlTemplate | None:
    """Parse an RTPS 2.x UDP payload and extract the first matching ACKNACK/HEARTBEAT submessage."""
    if len(packet) < 24 or not packet.startswith(RTPS_MAGIC):
        return None
    header = packet[:20]
    offset = 20
    while offset + 4 <= len(packet):
        sm_id, flags, raw_otn = struct.unpack("<BBH", packet[offset : offset + 4])
        little_endian = bool(flags & FLAG_ENDIAN_LE)
        endian = "<" if little_endian else ">"
        octets_to_next = raw_otn if little_endian else struct.unpack(">H", packet[offset + 2 : offset + 4])[0]
        sm_end = len(packet) if octets_to_next == 0 else offset + 4 + octets_to_next
        if sm_end > len(packet):
            return None

        if sm_id in wanted_submsg_ids:
            body = packet[offset + 4 : sm_end]
            if sm_id == SUBMSG_HEARTBEAT and len(body) >= 28:
                reader_eid = body[0:4]
                writer_eid = body[4:8]
                if not require_user_writer or writer_eid[3] in (0x02, 0x03):
                    f_hi, f_lo = struct.unpack(endian + "iI", body[8:16])
                    l_hi, l_lo = struct.unpack(endian + "iI", body[16:24])
                    count = struct.unpack(endian + "i", body[24:28])[0]
                    return RtpsControlTemplate(
                        submsg_id=sm_id,
                        raw_packet=packet,
                        src_port=src_port,
                        dst_port=dst_port,
                        header=header,
                        prefix_submessages=packet[20:offset],
                        flags=flags,
                        reader_entity_id=reader_eid,
                        writer_entity_id=writer_eid,
                        count=count,
                        first_sn=(f_hi << 32) | f_lo,
                        last_sn=(l_hi << 32) | l_lo,
                    )
            elif sm_id == SUBMSG_ACKNACK and len(body) >= 24:
                reader_eid = body[0:4]
                writer_eid = body[4:8]
                if not require_user_writer or writer_eid[3] in (0x02, 0x03):
                    b_hi, b_lo, num_bits = struct.unpack(endian + "iII", body[8:20])
                    n_words = (num_bits + 31) // 32
                    cnt_off = 20 + 4 * n_words
                    count = (
                        struct.unpack(endian + "i", body[cnt_off : cnt_off + 4])[0]
                        if cnt_off + 4 <= len(body)
                        else 0
                    )
                    return RtpsControlTemplate(
                        submsg_id=sm_id,
                        raw_packet=packet,
                        src_port=src_port,
                        dst_port=dst_port,
                        header=header,
                        prefix_submessages=packet[20:offset],
                        flags=flags,
                        reader_entity_id=reader_eid,
                        writer_entity_id=writer_eid,
                        count=count,
                        bitmap_base=(b_hi << 32) | b_lo,
                        num_bits=num_bits,
                    )

        if octets_to_next == 0:
            break
        offset = sm_end
    return None


def build_rtps_info_ts_submessage(
    *,
    seconds: int = 0,
    fraction: int = 0,
    invalid: bool = False,
    endian: str = "<",
) -> bytes:
    """Build an RTPS INFO_TS (0x09) submessage."""
    flags = (FLAG_ENDIAN_LE if endian == "<" else 0) | (FLAG_INFO_TS_INVALID if invalid else 0)
    if invalid:
        return struct.pack(endian + "BBH", SUBMSG_INFO_TS, flags, 0)
    body = struct.pack(endian + "iI", int(seconds), int(fraction) & 0xFFFFFFFF)
    return struct.pack(endian + "BBH", SUBMSG_INFO_TS, flags, len(body)) + body


def build_rtps_heartbeat_packet(
    template: RtpsDataTemplate | RtpsControlTemplate,
    *,
    first_sn: int,
    last_sn: int,
    count: int,
    flags: int | None = None,
    reader_entity_id: bytes | None = None,
    writer_entity_id: bytes | None = None,
    prefix_submessages: bytes | None = None,
    keep_prefix_submessages: bool = True,
) -> bytes:
    """Build an RTPS HEARTBEAT (0x07) packet (Pub -> Sub)."""
    fl = FLAG_ENDIAN_LE if flags is None else (flags & 0xFF)
    endian = "<" if (fl & FLAG_ENDIAN_LE) else ">"
    r_eid = template.reader_entity_id if reader_entity_id is None else reader_entity_id
    w_eid = template.writer_entity_id if writer_entity_id is None else writer_entity_id
    body = (
        r_eid
        + w_eid
        + _pack_seq_num(first_sn, endian)
        + _pack_seq_num(last_sn, endian)
        + struct.pack(endian + "i", int(count))
    )
    sm = struct.pack(endian + "BBH", SUBMSG_HEARTBEAT, fl, len(body)) + body
    prefix = (
        prefix_submessages
        if prefix_submessages is not None
        else (template.prefix_submessages if keep_prefix_submessages else b"")
    )
    return template.header + prefix + sm


def build_rtps_acknack_packet(
    template: RtpsControlTemplate | RtpsDataTemplate,
    *,
    bitmap_base: int,
    num_bits: int,
    bitmap_words: list[int] | None = None,
    count: int = 1,
    flags: int | None = None,
    reader_entity_id: bytes | None = None,
    writer_entity_id: bytes | None = None,
    header_override: bytes | None = None,
    include_count: bool = True,
    keep_prefix_submessages: bool = True,
) -> bytes:
    """Build an RTPS ACKNACK (0x06) packet (Sub -> Pub)."""
    fl = FLAG_ENDIAN_LE if flags is None else (flags & 0xFF)
    endian = "<" if (fl & FLAG_ENDIAN_LE) else ">"
    r_eid = template.reader_entity_id if reader_entity_id is None else reader_entity_id
    w_eid = template.writer_entity_id if writer_entity_id is None else writer_entity_id
    if bitmap_words is None:
        n_words = min(8, (max(0, int(num_bits)) + 31) // 32)
        words = [0x80000000] * n_words
    else:
        words = list(bitmap_words)
    bm_bytes = b"".join(struct.pack(endian + "I", w & 0xFFFFFFFF) for w in words)
    body = (
        r_eid
        + w_eid
        + _pack_seq_num(bitmap_base, endian)
        + struct.pack(endian + "I", int(num_bits) & 0xFFFFFFFF)
        + bm_bytes
        + (struct.pack(endian + "i", int(count)) if include_count else b"")
    )
    sm = struct.pack(endian + "BBH", SUBMSG_ACKNACK, fl, len(body)) + body
    hdr = template.header if header_override is None else header_override
    prefix = template.prefix_submessages if keep_prefix_submessages else b""
    return hdr + prefix + sm


def build_rtps_gap_packet(
    template: RtpsDataTemplate | RtpsControlTemplate,
    *,
    gap_start: int,
    bitmap_base: int,
    num_bits: int = 0,
    bitmap_words: list[int] | None = None,
    flags: int | None = None,
    reader_entity_id: bytes | None = None,
    writer_entity_id: bytes | None = None,
    keep_prefix_submessages: bool = True,
) -> bytes:
    """Build an RTPS GAP (0x08) packet (Pub -> Sub)."""
    fl = FLAG_ENDIAN_LE if flags is None else (flags & 0xFF)
    endian = "<" if (fl & FLAG_ENDIAN_LE) else ">"
    r_eid = template.reader_entity_id if reader_entity_id is None else reader_entity_id
    w_eid = template.writer_entity_id if writer_entity_id is None else writer_entity_id
    words = [] if bitmap_words is None else list(bitmap_words)
    bm_bytes = b"".join(struct.pack(endian + "I", w & 0xFFFFFFFF) for w in words)
    body = (
        r_eid
        + w_eid
        + _pack_seq_num(gap_start, endian)
        + _pack_seq_num(bitmap_base, endian)
        + struct.pack(endian + "I", int(num_bits) & 0xFFFFFFFF)
        + bm_bytes
    )
    sm = struct.pack(endian + "BBH", SUBMSG_GAP, fl, len(body)) + body
    prefix = template.prefix_submessages if keep_prefix_submessages else b""
    return template.header + prefix + sm


def build_rtps_nack_frag_packet(
    template: RtpsControlTemplate | RtpsDataTemplate,
    *,
    writer_sn: int,
    bitmap_base: int,
    num_bits: int,
    bitmap_words: list[int] | None = None,
    count: int = 1,
    flags: int | None = None,
    reader_entity_id: bytes | None = None,
    writer_entity_id: bytes | None = None,
    header_override: bytes | None = None,
    include_count: bool = True,
    keep_prefix_submessages: bool = True,
) -> bytes:
    """Build an RTPS NACK_FRAG (0x12) packet (Sub -> Pub)."""
    fl = FLAG_ENDIAN_LE if flags is None else (flags & 0xFF)
    endian = "<" if (fl & FLAG_ENDIAN_LE) else ">"
    r_eid = template.reader_entity_id if reader_entity_id is None else reader_entity_id
    w_eid = template.writer_entity_id if writer_entity_id is None else writer_entity_id
    if bitmap_words is None:
        n_words = min(8, (max(0, int(num_bits)) + 31) // 32)
        words = [0x80000000] * n_words
    else:
        words = list(bitmap_words)
    bm_bytes = b"".join(struct.pack(endian + "I", w & 0xFFFFFFFF) for w in words)
    body = (
        r_eid
        + w_eid
        + _pack_seq_num(writer_sn, endian)
        + struct.pack(endian + "II", int(bitmap_base) & 0xFFFFFFFF, int(num_bits) & 0xFFFFFFFF)
        + bm_bytes
        + (struct.pack(endian + "i", int(count)) if include_count else b"")
    )
    sm = struct.pack(endian + "BBH", SUBMSG_NACK_FRAG, fl, len(body)) + body
    hdr = template.header if header_override is None else header_override
    prefix = template.prefix_submessages if keep_prefix_submessages else b""
    return hdr + prefix + sm


def build_rtps_heartbeat_frag_packet(
    template: RtpsDataTemplate | RtpsControlTemplate,
    *,
    writer_sn: int,
    last_fragment_num: int,
    count: int = 1,
    flags: int | None = None,
    reader_entity_id: bytes | None = None,
    writer_entity_id: bytes | None = None,
    keep_prefix_submessages: bool = True,
) -> bytes:
    """Build an RTPS HEARTBEAT_FRAG (0x13) packet (Pub -> Sub)."""
    fl = FLAG_ENDIAN_LE if flags is None else (flags & 0xFF)
    endian = "<" if (fl & FLAG_ENDIAN_LE) else ">"
    r_eid = template.reader_entity_id if reader_entity_id is None else reader_entity_id
    w_eid = template.writer_entity_id if writer_entity_id is None else writer_entity_id
    body = (
        r_eid
        + w_eid
        + _pack_seq_num(writer_sn, endian)
        + struct.pack(endian + "Ii", int(last_fragment_num) & 0xFFFFFFFF, int(count))
    )
    sm = struct.pack(endian + "BBH", SUBMSG_HEARTBEAT_FRAG, fl, len(body)) + body
    prefix = template.prefix_submessages if keep_prefix_submessages else b""
    return template.header + prefix + sm


# Inline child worker code for isolated namespace execution.
_SUBSCRIBER_WORKER = r"""
import json, math, sys, time
import rclpy
from rclpy.node import Node
from rclpy.qos import QoSProfile, ReliabilityPolicy, HistoryPolicy
from std_msgs.msg import Bool, Float64, String, UInt8MultiArray
from rmw_dds_common.msg import NodeEntitiesInfo
from type_description_interfaces.msg import FieldType
from shape_msgs.msg import SolidPrimitive
from rcl_interfaces.msg import ParameterDescriptor, ParameterEvent
from diagnostic_msgs.msg import DiagnosticArray

MSG_MAP = {
    "String": String,
    "Bool": Bool,
    "Float64": Float64,
    "UInt8MultiArray": UInt8MultiArray,
    "NodeEntitiesInfo": NodeEntitiesInfo,
    "FieldType": FieldType,
    "SolidPrimitive": SolidPrimitive,
    "ParameterDescriptor": ParameterDescriptor,
    "ParameterEvent": ParameterEvent,
    "DiagnosticArray": DiagnosticArray,
}
try:
    from r2f_s5_msgs.msg import KeyedWString
    MSG_MAP["KeyedWString"] = KeyedWString
except Exception:
    pass

def _safe_float(val):
    val = float(val)
    if math.isnan(val):
        return "NaN"
    if math.isinf(val):
        return "Inf" if val > 0 else "-Inf"
    return val

def encode_msg(msg_type, msg):
    if msg_type == "String":
        val = msg.data
        return {
            "value": val,
            "length": len(val),
            "has_nul": ("\x00" in val),
            "bound_violated": False,
            "repr": repr(val[:256]),
        }
    if msg_type == "Bool":
        raw = msg.data
        return {"value": bool(raw), "raw_int": int(raw), "bound_violated": False, "repr": repr(raw)}
    if msg_type == "Float64":
        val = float(msg.data)
        return {
            "value": None if (math.isnan(val) or math.isinf(val)) else val,
            "is_nan": math.isnan(val),
            "is_inf": math.isinf(val),
            "bound_violated": False,
            "repr": repr(val),
        }
    if msg_type == "UInt8MultiArray":
        data = list(msg.data)
        return {
            "length": len(data),
            "head_hex": bytes(data[:32]).hex(),
            "bound_violated": False,
            "repr": f"bytes[{len(data)}]",
        }
    if msg_type == "NodeEntitiesInfo":
        ns = msg.node_namespace
        nm = msg.node_name
        violated = (len(ns) > 256) or (len(nm) > 256)
        return {
            "node_namespace": ns[:300],
            "node_namespace_len": len(ns),
            "node_name": nm[:300],
            "node_name_len": len(nm),
            "reader_gid_count": len(msg.reader_gid_seq),
            "writer_gid_count": len(msg.writer_gid_seq),
            "has_nul": ("\x00" in ns) or ("\x00" in nm),
            "bound_violated": violated,
            "bound_detail": (f"ns_len={len(ns)}>256 or name_len={len(nm)}>256" if violated else None),
            "repr": f"NodeEntitiesInfo(ns={ns[:64]!r}({len(ns)}), name={nm[:64]!r}({len(nm)}), r={len(msg.reader_gid_seq)}, w={len(msg.writer_gid_seq)})",
        }
    if msg_type == "FieldType":
        nt = msg.nested_type_name
        violated = len(nt) > 255
        return {
            "type_id": int(msg.type_id),
            "capacity": int(msg.capacity),
            "string_capacity": int(msg.string_capacity),
            "nested_type_name": nt[:300],
            "nested_type_name_len": len(nt),
            "has_nul": ("\x00" in nt),
            "bound_violated": violated,
            "bound_detail": (f"nested_type_name_len={len(nt)}>255" if violated else None),
            "repr": f"FieldType(id={msg.type_id}, cap={msg.capacity}, scap={msg.string_capacity}, name={nt[:64]!r}({len(nt)}))",
        }
    if msg_type == "SolidPrimitive":
        dims = [_safe_float(x) for x in list(msg.dimensions)[:16]]
        dlen = len(msg.dimensions)
        plen = len(msg.polygon.points)
        violated = dlen > 3
        return {
            "type": int(msg.type),
            "dimensions": dims,
            "dimensions_len": dlen,
            "polygon_points_len": plen,
            "bound_violated": violated,
            "bound_detail": (f"dimensions_len={dlen}>3" if violated else None),
            "repr": f"SolidPrimitive(type={msg.type}, dims={dims}(len={dlen}), pts={plen})",
        }
    if msg_type == "ParameterDescriptor":
        fp_len = len(msg.floating_point_range)
        int_len = len(msg.integer_range)
        violated = (fp_len > 1) or (int_len > 1)
        return {
            "name": msg.name[:256],
            "type": int(msg.type),
            "description": msg.description[:256],
            "read_only": bool(msg.read_only),
            "dynamic_typing": bool(msg.dynamic_typing),
            "fp_range_len": fp_len,
            "int_range_len": int_len,
            "has_nul": ("\x00" in msg.name) or ("\x00" in msg.description),
            "bound_violated": violated,
            "bound_detail": (f"fp_range={fp_len}>1 or int_range={int_len}>1" if violated else None),
            "repr": f"ParameterDescriptor(name={msg.name[:48]!r}, ro={msg.read_only}, fp={fp_len}, int={int_len})",
        }
    if msg_type == "ParameterEvent":
        first_p = None
        if msg.new_parameters:
            p = msg.new_parameters[0]
            first_p = {
                "name": p.name[:128],
                "type": int(p.value.type),
                "bool_value": bool(p.value.bool_value),
                "integer_value": int(p.value.integer_value),
                "double_value": _safe_float(p.value.double_value),
                "string_value": p.value.string_value[:128],
                "byte_array_len": len(p.value.byte_array_value),
                "string_array_len": len(p.value.string_array_value),
            }
        return {
            "node": msg.node[:256],
            "stamp_sec": int(msg.stamp.sec),
            "new_count": len(msg.new_parameters),
            "changed_count": len(msg.changed_parameters),
            "deleted_count": len(msg.deleted_parameters),
            "first_param": first_p,
            "has_nul": ("\x00" in msg.node),
            "bound_violated": False,
            "repr": f"ParameterEvent(node={msg.node[:48]!r}, new={len(msg.new_parameters)}, chg={len(msg.changed_parameters)})",
        }
    if msg_type == "DiagnosticArray":
        first_s = None
        if msg.status:
            st = msg.status[0]
            first_kv = (
                {"key": st.values[0].key[:64], "value": st.values[0].value[:64]}
                if st.values
                else None
            )
            first_s = {
                "name": st.name[:128],
                "message": st.message[:128],
                "values_count": len(st.values),
                "first_kv": first_kv,
            }
        return {
            "frame_id": msg.header.frame_id[:256],
            "status_count": len(msg.status),
            "first_status": first_s,
            "has_nul": ("\x00" in msg.header.frame_id),
            "bound_violated": False,
            "repr": f"DiagnosticArray(frame={msg.header.frame_id[:48]!r}, statuses={len(msg.status)})",
        }
    if msg_type == "KeyedWString":
        kt = msg.key_tag
        violated = len(kt) > 64
        return {
            "id": int(msg.id),
            "key_tag": kt[:128],
            "key_tag_len": len(kt),
            "wtext": msg.wtext[:128],
            "wtext_len": len(msg.wtext),
            "payload_len": len(msg.payload),
            "bound_violated": violated,
            "bound_detail": (f"key_tag_len={len(kt)}>64" if violated else None),
            "repr": f"KeyedWString(id={msg.id}, key={kt[:32]!r}({len(kt)}), wlen={len(msg.wtext)})",
        }
    return {"bound_violated": False, "repr": repr(msg)[:256]}

def main():
    topic = sys.argv[1]
    msg_type = sys.argv[2]
    reliability = sys.argv[3]
    duration = float(sys.argv[4])
    cls = MSG_MAP[msg_type]
    qos = QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=32,
        reliability=(ReliabilityPolicy.BEST_EFFORT if reliability == "best_effort" else ReliabilityPolicy.RELIABLE),
    )
    rclpy.init()
    node = Node("r2f_s5_sub", enable_rosout=False, start_parameter_services=False)
    def cb(msg):
        rec = {"event": "rx", "ts": round(time.monotonic(), 4), "msg_type": msg_type, **encode_msg(msg_type, msg)}
        print(json.dumps(rec, ensure_ascii=False), flush=True)
    node.create_subscription(cls, topic, cb, qos)
    health_topic = sys.argv[5] if len(sys.argv) > 5 else ""
    if health_topic:
        def hcb(msg):
            print(json.dumps({"event": "hb_rx", "ts": round(time.monotonic(), 4), "value": msg.data}), flush=True)
        node.create_subscription(String, health_topic, hcb, QoSProfile(history=HistoryPolicy.KEEP_LAST, depth=16, reliability=ReliabilityPolicy.RELIABLE))
    print(json.dumps({"event": "ready", "ts": round(time.monotonic(), 4)}), flush=True)
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        rclpy.spin_once(node, timeout_sec=0.04)
    print(json.dumps({"event": "done", "ts": round(time.monotonic(), 4)}), flush=True)
    node.destroy_node()
    rclpy.shutdown()

if __name__ == "__main__":
    main()
"""

_PUBLISHER_WORKER = r"""
import json, math, sys, time
import rclpy
from rclpy.node import Node
from rclpy.qos import QoSProfile, ReliabilityPolicy, HistoryPolicy
from std_msgs.msg import Bool, Float64, String, UInt8MultiArray
from rmw_dds_common.msg import NodeEntitiesInfo, Gid
from type_description_interfaces.msg import FieldType
from shape_msgs.msg import SolidPrimitive
from geometry_msgs.msg import Point32
from rcl_interfaces.msg import (
    FloatingPointRange,
    IntegerRange,
    Parameter,
    ParameterDescriptor,
    ParameterEvent,
    ParameterValue,
)
from diagnostic_msgs.msg import DiagnosticArray, DiagnosticStatus, KeyValue

MSG_MAP = {
    "String": String,
    "Bool": Bool,
    "Float64": Float64,
    "UInt8MultiArray": UInt8MultiArray,
    "NodeEntitiesInfo": NodeEntitiesInfo,
    "FieldType": FieldType,
    "SolidPrimitive": SolidPrimitive,
    "ParameterDescriptor": ParameterDescriptor,
    "ParameterEvent": ParameterEvent,
    "DiagnosticArray": DiagnosticArray,
}
try:
    from r2f_s5_msgs.msg import KeyedWString
    MSG_MAP["KeyedWString"] = KeyedWString
except Exception:
    pass

def make_msg(msg_type, phase, nonce, idx, variant="normal"):
    tag = f"{phase}_{nonce}_{idx}"
    if msg_type == "String":
        m = String()
        if variant == "boundary_255":
            m.data = f"{tag}_" + ("Z" * max(0, 255 - len(tag) - 1))
        else:
            m.data = tag
        return m
    if msg_type == "Bool":
        m = Bool()
        m.data = (phase == "HEALTH")
        return m
    if msg_type == "Float64":
        m = Float64()
        if variant == "extreme_float":
            m.data = -1.7976931348623157e+308 if idx == 0 else float("inf")
        else:
            m.data = 123.5 if phase == "SEED" else (777.25 + float(idx))
        return m
    if msg_type == "UInt8MultiArray":
        m = UInt8MultiArray()
        m.data = list(tag.encode("ascii"))
        return m
    if msg_type == "NodeEntitiesInfo":
        m = NodeEntitiesInfo()
        if variant == "max_bound":
            m.node_namespace = ("/" + tag + "_" + "N" * 256)[:256]
            m.node_name = (tag + "_" + "M" * 256)[:256]
        else:
            m.node_namespace = f"/{tag}"
            m.node_name = f"node_{tag}"
        g = Gid()
        g.data = [idx & 0xFF] * 16
        m.reader_gid_seq = [g]
        m.writer_gid_seq = [g]
        return m
    if msg_type == "FieldType":
        m = FieldType()
        m.type_id = 17 if phase == "SEED" else (30 + (idx % 10))
        m.capacity = 0x0102030405060708 if variant == "max_bound" else (1000 + idx)
        m.string_capacity = 255
        if variant == "max_bound":
            m.nested_type_name = (tag + "_" + "T" * 255)[:255]
        else:
            m.nested_type_name = tag[:255]
        return m
    if msg_type == "SolidPrimitive":
        m = SolidPrimitive()
        m.type = 1 if phase == "SEED" else 2
        if phase == "SEED":
            m.dimensions = [1.25, 2.5, 3.75]
        else:
            m.dimensions = [777.25 + float(idx), 2.0, 3.0]
        pt = Point32()
        pt.x, pt.y, pt.z = 1.0, 2.0, float(idx)
        m.polygon.points = [pt]
        return m
    if msg_type == "ParameterDescriptor":
        m = ParameterDescriptor()
        m.name = tag
        m.type = 4
        m.description = f"desc_{tag}"
        m.additional_constraints = "c0"
        m.read_only = (phase == "HEALTH")
        m.dynamic_typing = False
        fp = FloatingPointRange()
        fp.from_value, fp.to_value, fp.step = -10.5, 10.5, 0.5
        ir = IntegerRange()
        ir.from_value, ir.to_value, ir.step = -100, 100, 1
        m.floating_point_range = [fp]
        m.integer_range = [ir]
        return m
    if msg_type == "ParameterEvent":
        m = ParameterEvent()
        m.stamp.sec = 1700000000 + idx
        m.stamp.nanosec = 123456
        m.node = f"/{tag}"
        p = Parameter()
        p.name = f"p_{tag}"
        pv = ParameterValue()
        pv.type = 4
        pv.bool_value = (phase == "HEALTH")
        pv.integer_value = 42 + idx
        pv.double_value = 3.14159 + float(idx)
        pv.string_value = f"val_{tag}"
        pv.byte_array_value = [bytes([b]) for b in b"ABCD"]
        pv.bool_array_value = [True, False]
        pv.integer_array_value = [1, 2, 3]
        pv.double_array_value = [1.5, 2.5]
        pv.string_array_value = [f"s0_{tag}", "s1"]
        p.value = pv
        m.new_parameters = [p]
        m.changed_parameters = []
        m.deleted_parameters = []
        return m
    if msg_type == "DiagnosticArray":
        m = DiagnosticArray()
        m.header.frame_id = tag
        st = DiagnosticStatus()
        st.level = b"\x00"
        st.name = f"st_{tag}"
        st.message = f"msg_{tag}"
        st.hardware_id = "hw0"
        kv = KeyValue()
        kv.key = "k0"
        kv.value = f"v_{tag}"
        st.values = [kv]
        m.status = [st]
        return m
    if msg_type == "KeyedWString":
        m = KeyedWString()
        m.id = 1 if phase == "SEED" else (100 + idx)
        m.key_tag = tag[:64]
        m.wtext = f"W_{tag}"
        m.payload = list(b"KEYPAY")
        return m
    raise ValueError(msg_type)

def main():
    topic = sys.argv[1]
    msg_type = sys.argv[2]
    reliability = sys.argv[3]
    nonce = sys.argv[4]
    variant = sys.argv[5] if len(sys.argv) > 5 else "normal"
    cls = MSG_MAP[msg_type]
    qos = QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=32,
        reliability=(ReliabilityPolicy.BEST_EFFORT if reliability == "best_effort" else ReliabilityPolicy.RELIABLE),
    )
    rclpy.init()
    node = Node("r2f_s5_pub", enable_rosout=False, start_parameter_services=False)
    pub = node.create_publisher(cls, topic, qos)
    health_topic = sys.argv[6] if len(sys.argv) > 6 else ""
    hpub = (
        node.create_publisher(String, health_topic, QoSProfile(history=HistoryPolicy.KEEP_LAST, depth=16, reliability=ReliabilityPolicy.RELIABLE))
        if health_topic
        else None
    )
    deadline = time.monotonic() + 4.0
    while (pub.get_subscription_count() == 0 or (hpub is not None and hpub.get_subscription_count() == 0)) and time.monotonic() < deadline:
        rclpy.spin_once(node, timeout_sec=0.05)
    time.sleep(0.15)
    pub.publish(make_msg(msg_type, "SEED", nonce, 0, variant=variant))
    rclpy.spin_once(node, timeout_sec=0.05)
    print(json.dumps({"event": "seed_sent", "matched": pub.get_subscription_count()}), flush=True)
    for raw_cmd in sys.stdin:
        cmd = raw_cmd.strip()
        if cmd == "health":
            for i in range(5):
                pub.publish(make_msg(msg_type, "HEALTH", nonce, i, variant="normal"))
                rclpy.spin_once(node, timeout_sec=0.05)
                time.sleep(0.08)
            print(json.dumps({"event": "health_sent", "count": 5}), flush=True)
        elif cmd.startswith("health_one "):
            hidx = int(cmd.split(" ", 1)[1])
            if hpub is not None:
                hm = String()
                hm.data = f"HEALTH_{nonce}_{hidx}"
                hpub.publish(hm)
            else:
                pub.publish(make_msg(msg_type, "HEALTH", nonce, hidx, variant="normal"))
            rclpy.spin_once(node, timeout_sec=0.04)
            print(json.dumps({"event": "health_one_sent", "idx": hidx}), flush=True)
        elif cmd == "probe_variant":
            pub.publish(make_msg(msg_type, "PROBE", nonce, 0, variant=variant))
            rclpy.spin_once(node, timeout_sec=0.05)
            print(json.dumps({"event": "probe_sent"}), flush=True)
        elif cmd == "quit":
            break
    time.sleep(0.12)
    node.destroy_node()
    rclpy.shutdown()

if __name__ == "__main__":
    main()
"""

_NETNS_HARNESS = r"""
import hashlib, json, os, signal, socket, struct, subprocess, sys, threading, time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from r2f.runtime.rtps_wire_carrier import (
    _PUBLISHER_WORKER,
    _SUBSCRIBER_WORKER,
    _signal_name,
    parse_rtps_data_packet,
)
from r2f.modules.s5.mutators import materialize_wire_packets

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
    fastdds_xml_path = sys.argv[4]

    topic = spec["topic"]
    msg_type = spec["msg_type"]
    reliability = spec["reliability"]
    nonce = spec["nonce"]
    mode = spec.get("mode", "single_shot")
    sub_rmw = spec.get("sub_rmw") or os.environ.get("RMW_IMPLEMENTATION")
    pub_rmw = spec.get("pub_rmw") or sub_rmw
    sub_duration = float(spec.get("sub_duration_sec", 3.6))
    mutation_spec = spec["mutation_spec"]
    pub_variant = str(spec.get("pub_variant", "normal"))
    malloc_perturb = spec.get("malloc_perturb")

    captured = []
    stop_sniff = threading.Event()
    sniff_error = []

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
                tpl = parse_rtps_data_packet(pay, src_port=sp, dst_port=dp, require_user_writer=True)
                if tpl is not None:
                    captured.append(tpl)
        finally:
            sock.close()

    sniffer = threading.Thread(target=sniff_loop, daemon=True)
    sniffer.start()

    sub_env = _env_for_rmw(os.environ, sub_rmw, fastdds_xml_path, malloc_perturb=malloc_perturb)
    pub_env = _env_for_rmw(os.environ, pub_rmw, fastdds_xml_path, malloc_perturb=None)

    p_sub = subprocess.Popen(
        [sys.executable, "-c", _SUBSCRIBER_WORKER, topic, msg_type, reliability, str(sub_duration)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=sub_env,
    )
    p_pub = subprocess.Popen(
        [sys.executable, "-c", _PUBLISHER_WORKER, topic, msg_type, reliability, nonce, pub_variant],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=pub_env,
    )

    sub_lines = []
    def read_sub():
        assert p_sub.stdout is not None
        for line in p_sub.stdout:
            sub_lines.append((time.monotonic(), line.strip()))
    sub_reader = threading.Thread(target=read_sub, daemon=True)
    sub_reader.start()

    seed_info = {}
    if p_pub.stdout is not None:
        raw_line = p_pub.stdout.readline()
        if raw_line.strip():
            try:
                seed_info = json.loads(raw_line)
            except json.JSONDecodeError:
                seed_info = {"raw": raw_line.strip()}

    if not seed_info or seed_info.get("event") != "seed_sent":
        stop_sniff.set()
        sniffer.join(timeout=1.0)
        captured.clear()
    else:
        wait_end = time.monotonic() + 1.0
        while (not captured or not any('"event": "rx"' in ln for _, ln in sub_lines)) and time.monotonic() < wait_end:
            time.sleep(0.03)
        stop_sniff.set()
        sniffer.join(timeout=1.0)

    proc_pre = sample_proc(p_sub.pid)
    template = captured[-1] if captured else None
    injected_records = []
    inject_ts = None
    inject_error = None

    if mode == "cross_rmw_roundtrip":
        # Positive wire interoperability test: send variant probe directly between pub_rmw and sub_rmw.
        inject_ts = time.monotonic()
        if p_pub.stdin is not None and p_pub.poll() is None:
            try:
                p_pub.stdin.write("probe_variant\n")
                p_pub.stdin.flush()
            except OSError as exc:
                inject_error = f"probe_write_error: {exc}"
        time.sleep(0.35)
    elif template is not None:
        try:
            packets = materialize_wire_packets(template, mutation_spec)
            inject_ts = time.monotonic()
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for idx, pkt_info in enumerate(packets):
                    raw_pkt = pkt_info["bytes"]
                    udp.sendto(raw_pkt, ("127.0.0.1", template.dst_port))
                    # For large bursts (> 32 packets), keep hex for first 8 & last 2 packets to stay compact.
                    keep_hex = (len(packets) <= 32) or (idx < 8) or (idx >= len(packets) - 2)
                    rec = {
                        "index": idx,
                        "submessage_kind": pkt_info["submessage_kind"],
                        "seq_num": pkt_info["seq_num"],
                        "size": len(raw_pkt),
                        "raw_sha256": hashlib.sha256(raw_pkt).hexdigest(),
                    }
                    if keep_hex:
                        rec["raw_hex"] = raw_pkt.hex()
                    injected_records.append(rec)
                    delay_ms = float(pkt_info.get("delay_ms", 0.0))
                    if delay_ms > 0:
                        time.sleep(delay_ms / 1000.0)
            finally:
                udp.close()
        except Exception as exc:
            inject_error = f"{type(exc).__name__}: {exc}"

    time.sleep(0.55 if mode == "burst_stateful" else 0.45)
    proc_post = sample_proc(p_sub.pid)
    health_ts = time.monotonic()
    if p_pub.stdin is not None and p_pub.poll() is None:
        try:
            p_pub.stdin.write("health\nquit\n")
            p_pub.stdin.flush()
        except OSError:
            pass

    time.sleep(0.5)
    proc_pre_exit = sample_proc(p_sub.pid)

    sub_timed_out = False
    try:
        p_sub.wait(timeout=sub_duration + 3.0)
    except subprocess.TimeoutExpired:
        sub_timed_out = True
        p_sub.kill()
        p_sub.wait(timeout=2.0)

    try:
        p_pub.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        p_pub.kill()
        p_pub.wait(timeout=2.0)

    sub_reader.join(timeout=1.0)
    sub_stderr = p_sub.stderr.read() if p_sub.stderr is not None else ""
    pub_stderr = p_pub.stderr.read() if p_pub.stderr is not None else ""

    rx_events = []
    for ts, line in sub_lines:
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if parsed.get("event") == "rx":
            if inject_ts is None or ts < inject_ts:
                phase = "seed"
            elif ts < health_ts:
                phase = "post_inject"
            else:
                phase = "health_window"
            parsed["phase"] = phase
            rx_events.append(parsed)

    rss_delta_kb = None
    fd_delta = None
    if proc_pre and proc_post and "VmRSS" in proc_pre and "VmRSS" in proc_post:
        rss_delta_kb = int(proc_post["VmRSS"]) - int(proc_pre["VmRSS"])
    if proc_pre and proc_post and "fd_count" in proc_pre and "fd_count" in proc_post:
        fd_delta = int(proc_post["fd_count"]) - int(proc_pre["fd_count"])

    payload = {
        "schema": "r2f.s5-wire-raw/v2",
        "mode": mode,
        "topic": topic,
        "msg_type": msg_type,
        "reliability": reliability,
        "nonce": nonce,
        "rmw": sub_rmw,
        "pub_rmw": pub_rmw,
        "sub_rmw": sub_rmw,
        "pub_variant": pub_variant,
        "malloc_perturb": malloc_perturb,
        "domain_id": int(os.environ.get("ROS_DOMAIN_ID", "0")),
        "sniff_error": sniff_error[0] if sniff_error else None,
        "inject_error": inject_error,
        "seed_info": seed_info,
        "template_captured": template is not None,
        "template": template.to_summary() if template is not None else None,
        "injected_packets": injected_records,
        "rx_events": rx_events,
        "proc_metrics": {
            "pre_inject": proc_pre,
            "post_inject": proc_post,
            "pre_exit": proc_pre_exit,
            "rss_delta_kb": rss_delta_kb,
            "fd_delta": fd_delta,
        },
        "subscriber_exit": {
            "returncode": p_sub.returncode,
            "signal_name": _signal_name(p_sub.returncode),
            "timed_out": sub_timed_out,
            "stderr_tail": sub_stderr[-1000:],
        },
        "publisher_exit": {
            "returncode": p_pub.returncode,
            "stderr_tail": pub_stderr[-500:],
        },
    }
    result_path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

if __name__ == "__main__":
    main()
"""


class RtpsWireCarrier:
    """Carrier implementation (`accepts` / `apply`) for S5 wire RTPS/CDR fuzzing."""

    carrier_id = "rtps_wire_loopback"

    def accepts(self, scenario) -> bool:
        target_id = getattr(scenario, "target_id", "")
        return isinstance(target_id, str) and target_id.startswith("wire.")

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
        pub_rmw = str(prepared.get("pub_rmw") or execution.get("pub_rmw") or rmw)
        sub_rmw = str(prepared.get("sub_rmw") or execution.get("sub_rmw") or rmw)
        domain_id = int(execution["domain_id"])
        ros_setup = str(execution.get("ros_setup", "/opt/ros/jazzy/setup.bash"))
        overlay_setup = execution.get("idl_overlay_setup") or os.environ.get("R2F_S5_IDL_OVERLAY_SETUP")
        mode = str(prepared.get("mode", "single_shot"))
        default_dur = 4.4 if mode == "burst_stateful" else 3.6
        sub_duration = float(execution.get("sub_duration_sec", default_dur))
        malloc_perturb = execution.get("malloc_perturb", os.environ.get("MALLOC_PERTURB_"))

        msg_type = str(prepared["msg_type"])
        if msg_type not in SUPPORTED_MSG_TYPES:
            raise ValueError(f"unsupported S5 msg_type: {msg_type}")
        reliability = str(prepared.get("reliability", "reliable"))
        nonce = str(prepared["nonce"])
        topic = str(prepared.get("topic", f"/r2f_s5_{nonce}"))

        src_root = str(Path(__file__).resolve().parents[2])
        spec_payload = {
            "mode": mode,
            "topic": topic,
            "msg_type": msg_type,
            "reliability": reliability,
            "nonce": nonce,
            "sub_rmw": sub_rmw,
            "pub_rmw": pub_rmw,
            "pub_variant": str(prepared.get("pub_variant", "normal")),
            "sub_duration_sec": sub_duration,
            "malloc_perturb": malloc_perturb,
            "mutation_spec": dict(prepared["mutation_spec"]),
        }

        with tempfile.TemporaryDirectory(prefix="r2f_s5_") as tmpdir:
            tmp = Path(tmpdir)
            spec_path = tmp / "spec.json"
            result_path = tmp / "result.json"
            harness_path = tmp / "harness.py"
            fastdds_xml = tmp / "fastdds_udpv4.xml"

            spec_path.write_text(json.dumps(spec_payload, indent=2, sort_keys=True) + "\n")
            harness_path.write_text(_NETNS_HARNESS)
            fastdds_xml.write_text(_FASTDDS_UDPV4_XML)

            env = dict(os.environ)
            env["RMW_IMPLEMENTATION"] = sub_rmw
            env["ROS_DOMAIN_ID"] = str(domain_id)

            source_overlay_cmd = ""
            if overlay_setup and Path(str(overlay_setup)).is_file():
                source_overlay_cmd = f"source {overlay_setup} && "

            bash_cmd = (
                "ip link set lo up && "
                f"source {ros_setup} && "
                f"{source_overlay_cmd}"
                f"{sys.executable} {harness_path} {src_root} {spec_path} {result_path} {fastdds_xml}"
            )
            started = time.monotonic()
            proc = subprocess.run(
                ["unshare", "-Urn", "bash", "-c", bash_cmd],
                env=env,
                capture_output=True,
                text=True,
                timeout=max(18.0, sub_duration + 14.0),
                check=False,
            )
            elapsed = round(time.monotonic() - started, 4)

            if result_path.exists():
                raw_data = json.loads(result_path.read_text())
            else:
                raw_data = {
                    "schema": "r2f.s5-wire-raw/v2",
                    "mode": mode,
                    "topic": topic,
                    "msg_type": msg_type,
                    "reliability": reliability,
                    "nonce": nonce,
                    "rmw": sub_rmw,
                    "pub_rmw": pub_rmw,
                    "sub_rmw": sub_rmw,
                    "domain_id": domain_id,
                    "template_captured": False,
                    "template": None,
                    "injected_packets": [],
                    "rx_events": [],
                    "proc_metrics": {},
                    "subscriber_exit": {
                        "returncode": proc.returncode,
                        "signal_name": _signal_name(proc.returncode),
                        "timed_out": False,
                        "stderr_tail": proc.stderr[-1000:],
                    },
                    "harness_error": f"harness_rc={proc.returncode}: {proc.stderr[-500:]}",
                }

        raw_data["elapsed_sec"] = elapsed
        raw_data["operator_id"] = prepared["operator_id"]
        raw_data["operator_chain"] = prepared.get("operator_chain", prepared["operator_id"])
        raw_data["family"] = prepared["family"]
        raw_data["capabilities"] = list(prepared.get("capabilities", []))
        raw_data["expect_invalid"] = bool(prepared.get("expect_invalid", True))
        raw_data["target_id"] = getattr(scenario, "target_id", "wire.cdr_payload_bounds.fuzz_v1")

        raw_path = output_dir / "raw.jsonl"
        raw_bytes = (json.dumps(raw_data, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        raw_path.write_bytes(raw_bytes)

        return {
            "raw_path": str(raw_path),
            "raw_sha256": _sha256_bytes(raw_bytes),
            "raw": raw_data,
        }

    def apply_batch_turbo(
        self,
        items: list[Mapping[str, Any]],
        *,
        rmw: str,
        msg_type: str,
        domain_id: int,
        reliability: str = "reliable",
        ros_setup: str = "/opt/ros/jazzy/setup.bash",
        idl_overlay_setup: str | None = None,
        malloc_perturb: str | None = "42",
        step_wait_sec: float = 0.24,
    ) -> dict[str, Any]:
        """Persistent-session turbo batch execution for S5 Depth-2+ evolution (5-10x speedup).

        Reuses a single isolated ``unshare -Urn`` Pub+Sub pair across ``items``
        (all sharing the same ``msg_type`` and ``rmw``) with non-overlapping
        sequence offsets. Stops the batch immediately upon any crash, hang,
        RSS surge, bound violation, or unexpected malformed delivery so the
        caller can isolate the exact offending step into a standalone capsule.
        """
        if msg_type not in SUPPORTED_MSG_TYPES:
            raise ValueError(f"unsupported S5 msg_type: {msg_type}")
        src_root = str(Path(__file__).resolve().parents[2])
        batch_nonce = f"tb_{int(time.time() * 1000) % 1000000:06d}"
        topic = f"/r2f_s5_{batch_nonce}"
        max_dur = max(6.0, 2.5 + len(items) * (step_wait_sec + 0.25))

        spec_payload = {
            "topic": topic,
            "health_topic": f"{topic}_hb",
            "msg_type": msg_type,
            "reliability": str(reliability or "reliable"),
            "nonce": batch_nonce,
            "rmw": rmw,
            "sub_duration_sec": max_dur,
            "step_wait_sec": step_wait_sec,
            "malloc_perturb": malloc_perturb,
            "steps": [
                {
                    "step_index": i,
                    "operator_chain": it.get("operator_chain", it.get("operator_id")),
                    "expect_invalid": bool(it.get("expect_invalid", True)),
                    "mutation_spec": dict(it["mutation_spec"]),
                }
                for i, it in enumerate(items)
            ],
        }

        with tempfile.TemporaryDirectory(prefix="r2f_s5_turbo_") as tmpdir:
            tmp = Path(tmpdir)
            spec_path = tmp / "spec.json"
            result_path = tmp / "result.json"
            harness_path = tmp / "turbo_harness.py"
            fastdds_xml = tmp / "fastdds_udpv4.xml"

            spec_path.write_text(json.dumps(spec_payload, indent=2, sort_keys=True) + "\n")
            harness_path.write_text(_NETNS_TURBO_HARNESS)
            fastdds_xml.write_text(_FASTDDS_UDPV4_XML)

            env = dict(os.environ)
            env["RMW_IMPLEMENTATION"] = rmw
            env["ROS_DOMAIN_ID"] = str(domain_id)

            source_overlay_cmd = ""
            if idl_overlay_setup and Path(str(idl_overlay_setup)).is_file():
                source_overlay_cmd = f"source {idl_overlay_setup} && "

            bash_cmd = (
                "ip link set lo up && "
                f"source {ros_setup} && "
                f"{source_overlay_cmd}"
                f"{sys.executable} {harness_path} {src_root} {spec_path} {result_path} {fastdds_xml}"
            )
            started = time.monotonic()
            proc = subprocess.run(
                ["unshare", "-Urn", "bash", "-c", bash_cmd],
                env=env,
                capture_output=True,
                text=True,
                timeout=max(20.0, max_dur + 12.0),
                check=False,
            )
            elapsed = round(time.monotonic() - started, 4)

            if result_path.exists():
                out_data = json.loads(result_path.read_text())
            else:
                out_data = {
                    "schema": "r2f.s5-turbo-batch/v1",
                    "rmw": rmw,
                    "msg_type": msg_type,
                    "template_captured": False,
                    "steps": [],
                    "harness_error": f"turbo_rc={proc.returncode}: {proc.stderr[-500:]}",
                }
        out_data["elapsed_sec"] = elapsed
        return out_data


_NETNS_TURBO_HARNESS = r"""
import hashlib, json, os, socket, struct, subprocess, sys, threading, time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from r2f.runtime.rtps_wire_carrier import (
    _PUBLISHER_WORKER,
    _SUBSCRIBER_WORKER,
    _signal_name,
    parse_rtps_data_packet,
)
from r2f.modules.s5.facts import _is_health_event, _is_seed_event
from r2f.modules.s5.mutators import materialize_wire_packets

def sample_rss(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError:
        return None
    return None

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

    topic = spec["topic"]
    health_topic = spec.get("health_topic", f"{topic}_hb")
    msg_type = spec["msg_type"]
    reliability = spec["reliability"]
    nonce = spec["nonce"]
    rmw = spec["rmw"]
    sub_dur = float(spec["sub_duration_sec"])
    step_wait = float(spec.get("step_wait_sec", 0.24))
    malloc_perturb = spec.get("malloc_perturb")
    steps_spec = spec["steps"]

    captured = []
    stop_sniff = threading.Event()
    def sniff_loop():
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.bind(("lo", 0))
            sock.settimeout(0.05)
        except OSError:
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
                tpl = parse_rtps_data_packet(pay, src_port=sp, dst_port=dp, require_user_writer=True)
                if tpl is not None:
                    captured.append(tpl)
        finally:
            sock.close()

    sniffer = threading.Thread(target=sniff_loop, daemon=True)
    sniffer.start()

    p_sub = subprocess.Popen(
        [sys.executable, "-c", _SUBSCRIBER_WORKER, topic, msg_type, reliability, str(sub_dur), health_topic],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env=_env_for_rmw(os.environ, rmw, fastdds_xml, malloc_perturb=malloc_perturb),
    )
    p_pub = subprocess.Popen(
        [sys.executable, "-c", _PUBLISHER_WORKER, topic, msg_type, reliability, nonce, "normal", health_topic],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env=_env_for_rmw(os.environ, rmw, fastdds_xml, malloc_perturb=None),
    )

    rx_lock = threading.Lock()
    rx_all = []
    hb_all = []
    def read_sub():
        assert p_sub.stdout is not None
        for line in p_sub.stdout:
            try:
                obj = json.loads(line.strip())
            except json.JSONDecodeError:
                continue
            if obj.get("event") == "rx":
                with rx_lock:
                    rx_all.append(obj)
            elif obj.get("event") == "hb_rx":
                with rx_lock:
                    hb_all.append(obj)
    t_sub = threading.Thread(target=read_sub, daemon=True)
    t_sub.start()

    seed_line = p_pub.stdout.readline() if p_pub.stdout else ""
    seed_ok = '"seed_sent"' in seed_line
    if seed_ok:
        end_w = time.monotonic() + 1.0
        while time.monotonic() < end_w:
            with rx_lock:
                has_seed = any(_is_seed_event(e, msg_type, nonce) for e in rx_all)
            if captured and has_seed:
                break
            time.sleep(0.03)
    stop_sniff.set()
    sniffer.join(timeout=1.0)

    template = captured[-1] if captured else None
    step_results = []
    if template is not None:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            next_seq_offset = 1
            for st in steps_spec:
                sidx = int(st["step_index"])
                rss_before = sample_rss(p_sub.pid)
                with rx_lock:
                    rx_start = len(rx_all)
                    hb_start = len(hb_all)
                mspec = dict(st["mutation_spec"])
                # Monotonically advancing SN under BEST_EFFORT guarantees immediate rmw_deserialize()
                # on every step while the separate health_topic avoids any writerSN collision!
                mspec["seq_offset"] = next_seq_offset
                pkts = materialize_wire_packets(template, mspec)
                max_used = max((int(p["seq_num"]) - template.writer_seq_num) for p in pkts) if pkts else next_seq_offset
                next_seq_offset = max_used + 1
                for pkt in pkts:
                    udp.sendto(pkt["bytes"], ("127.0.0.1", template.dst_port))
                    d_ms = float(pkt.get("delay_ms", 0.0))
                    if d_ms > 0:
                        time.sleep(min(d_ms, 8.0) / 1000.0)
                time.sleep(step_wait)
                if p_pub.stdin and p_pub.poll() is None:
                    try:
                        p_pub.stdin.write(f"health_one {sidx}\n")
                        p_pub.stdin.flush()
                    except OSError:
                        pass
                h_deadline = time.monotonic() + 0.80
                health_hit = False
                injected_evs = []
                expected_hb = f"HEALTH_{nonce}_{sidx}"
                while time.monotonic() < h_deadline:
                    if p_sub.poll() is not None:
                        break
                    with rx_lock:
                        new_evs = rx_all[rx_start:]
                        new_hbs = hb_all[hb_start:]
                    injected_evs = [
                        e for e in new_evs
                        if (not _is_seed_event(e, msg_type, nonce)) and (not _is_health_event(e, msg_type, nonce))
                    ]
                    if any(h.get("value") == expected_hb for h in new_hbs):
                        health_hit = True
                        break
                    time.sleep(0.02)

                rss_after = sample_rss(p_sub.pid)
                rss_delta = (rss_after - rss_before) if (rss_before is not None and rss_after is not None) else 0
                crashed = p_sub.poll() is not None and (p_sub.returncode < 0 or p_sub.returncode >= 128)
                suspicious_reasons = []
                if crashed:
                    suspicious_reasons.append("crashed")
                if not health_hit:
                    suspicious_reasons.append("health_drop")
                if rss_delta >= 32768:
                    suspicious_reasons.append("rss_surge")
                if bool(st["expect_invalid"]) and len(injected_evs) > 0:
                    suspicious_reasons.append("malformed_delivery")
                if any(e.get("bound_violated") for e in injected_evs):
                    suspicious_reasons.append("bound_violated")
                suspicious = bool(suspicious_reasons)
                step_results.append({
                    "step_index": sidx,
                    "operator_chain": st["operator_chain"],
                    "packet_count": len(pkts),
                    "health_ok": health_hit,
                    "crashed": crashed,
                    "rss_delta_kb": rss_delta,
                    "injected_delivery_count": len(injected_evs),
                    "injected_sample_repr": (injected_evs[0].get("repr") if injected_evs else None),
                    "suspicious": suspicious,
                    "suspicious_reasons": suspicious_reasons,
                })
                if suspicious:
                    # Stop batch immediately so caller can isolate this exact step in single-shot mode!
                    break
        finally:
            udp.close()

    if p_pub.stdin and p_pub.poll() is None:
        try:
            p_pub.stdin.write("quit\n")
            p_pub.stdin.flush()
        except OSError:
            pass
    for p in (p_pub, p_sub):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=1.0)
    t_sub.join(timeout=1.0)

    result_path.write_text(json.dumps({
        "schema": "r2f.s5-turbo-batch/v1",
        "rmw": rmw,
        "msg_type": msg_type,
        "template_captured": template is not None,
        "steps_executed": len(step_results),
        "steps": step_results,
        "subscriber_returncode": p_sub.returncode,
        "subscriber_signal": _signal_name(p_sub.returncode),
    }, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

if __name__ == "__main__":
    main()
"""
