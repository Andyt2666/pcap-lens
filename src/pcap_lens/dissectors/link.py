"""Layer 2 link-layer dissectors (Ethernet II, 802.1Q/QinQ, Linux SLL, Loopback, Raw IP)."""

from __future__ import annotations

import struct

from pcap_lens.models import LinkLayerInfo

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_QINQ = 0x88A8


def format_mac(raw: bytes) -> str:
    """Format 6-byte MAC address as lowercase colon-separated hex."""
    return ":".join(f"{b:02x}" for b in raw[:6])


def dissect_link(data: bytes, link_type: int) -> LinkLayerInfo:
    """Dissect Layer 2 header and return payload offset + inferred EtherType."""
    if link_type == 1:  # LINKTYPE_ETHERNET
        if len(data) < 14:
            return LinkLayerInfo(link_type=link_type, protocol="ETHERNET_TRUNCATED", payload_offset=len(data))
        dst_mac = format_mac(data[0:6])
        src_mac = format_mac(data[6:12])
        ethertype = struct.unpack_from("!H", data, 12)[0]
        offset = 14
        vlans: list[int] = []
        while ethertype in (ETHERTYPE_VLAN, ETHERTYPE_QINQ) and offset + 4 <= len(data):
            tci, next_type = struct.unpack_from("!HH", data, offset)
            vlans.append(tci & 0x0FFF)
            ethertype = next_type
            offset += 4
        return LinkLayerInfo(
            link_type=link_type,
            protocol="ETHERNET",
            src_mac=src_mac,
            dst_mac=dst_mac,
            ethertype=ethertype,
            vlan_ids=tuple(vlans),
            payload_offset=offset,
        )

    if link_type in (0, 108):  # LINKTYPE_NULL / LINKTYPE_LOOP
        if len(data) < 4:
            return LinkLayerInfo(link_type=link_type, protocol="NULL_TRUNCATED", payload_offset=len(data))
        family = struct.unpack_from("<I" if link_type == 0 else "!I", data, 0)[0]
        if family > 0xFFFF:
            family = struct.unpack_from(">" + "I" if link_type == 0 else "<I", data, 0)[0]
        ethertype = ETHERTYPE_IPV4 if family == 2 else (ETHERTYPE_IPV6 if family in (10, 24, 28, 30) else None)
        return LinkLayerInfo(
            link_type=link_type,
            protocol="LOOPBACK",
            ethertype=ethertype,
            payload_offset=4,
        )

    if link_type in (12, 101):  # LINKTYPE_RAW / LINKTYPE_RAW_IP
        if not data:
            return LinkLayerInfo(link_type=link_type, protocol="RAW_EMPTY", payload_offset=0)
        ver = data[0] >> 4
        ethertype = ETHERTYPE_IPV4 if ver == 4 else (ETHERTYPE_IPV6 if ver == 6 else None)
        return LinkLayerInfo(
            link_type=link_type,
            protocol="RAW_IP",
            ethertype=ethertype,
            payload_offset=0,
        )

    if link_type == 113:  # LINKTYPE_LINUX_SLL
        if len(data) < 16:
            return LinkLayerInfo(link_type=link_type, protocol="LINUX_SLL_TRUNCATED", payload_offset=len(data))
        addr_len = struct.unpack_from("!H", data, 4)[0]
        src_mac = format_mac(data[6:12]) if addr_len >= 6 else None
        ethertype = struct.unpack_from("!H", data, 14)[0]
        return LinkLayerInfo(
            link_type=link_type,
            protocol="LINUX_SLL",
            src_mac=src_mac,
            ethertype=ethertype,
            payload_offset=16,
        )

    if link_type == 276:  # LINKTYPE_LINUX_SLL2
        if len(data) < 20:
            return LinkLayerInfo(link_type=link_type, protocol="LINUX_SLL2_TRUNCATED", payload_offset=len(data))
        ethertype = struct.unpack_from("!H", data, 0)[0]
        addr_len = data[11]
        src_mac = format_mac(data[12:18]) if addr_len >= 6 else None
        return LinkLayerInfo(
            link_type=link_type,
            protocol="LINUX_SLL2",
            src_mac=src_mac,
            ethertype=ethertype,
            payload_offset=20,
        )

    return LinkLayerInfo(
        link_type=link_type,
        protocol=f"LINKTYPE_{link_type}",
        payload_offset=0,
    )
