"""Wire-format invariants for every DCP request builder.

Every DCP request must satisfy two rules (IEC 61158-6-10, DCP block coding):
each block starts on an Unsigned16 boundary, so an odd-length block is
followed by exactly one zero pad byte, and DCPDataLength counts those pad
bytes. A builder that pads twice (send_hello before 0.6.8) or not at all
breaks the block walk below.
"""

import socket
import struct
import sys
from unittest.mock import MagicMock, patch

import pytest

from profinet import dcp
from profinet.protocol import EthernetHeader, PNDCPBlock, PNDCPHeader

SRC = b"\x00\x11\x22\x33\x44\x55"
TARGET = "aa:bb:cc:dd:ee:ff"


def _sent_dcp(mock_sock: MagicMock):
    frame = mock_sock.send.call_args[0][0]
    dcp_hdr = PNDCPHeader(EthernetHeader(frame).payload)
    # FrameID(2) ServiceID(1) ServiceType(1) Xid(4) ResponseDelay(2) DCPDataLength(2);
    # sliced by hand so the check does not depend on the parser under test
    return dcp_hdr, bytes(EthernetHeader(frame).payload)[12:]


def _walk_blocks(dcp_hdr, data: bytes) -> list[tuple[int, int, int, bytes]]:
    assert len(data) == dcp_hdr.length, "DCPDataLength must match the block bytes sent"
    blocks = []
    offset = 0
    while offset < dcp_hdr.length:
        assert offset % 2 == 0, f"block at offset {offset} is not 16-bit aligned"
        assert offset + 4 <= dcp_hdr.length, "truncated block header"
        opt, sub, blen = struct.unpack_from(">BBH", data, offset)
        end = offset + 4 + blen
        assert end <= dcp_hdr.length, "block runs past DCPDataLength"
        blocks.append((opt, sub, blen, data[offset + 4 : end]))
        if blen % 2:
            assert data[end : end + 1] == b"\x00", "odd block must be followed by a zero pad"
            end += 1
        offset = end
    assert offset == dcp_hdr.length, "pad bytes beyond the last block"
    return blocks


@pytest.fixture
def no_wait():
    with (
        patch.object(dcp, "_recv_set_response", return_value=dcp.DCP_BLOCK_ERROR_OK),
        patch.object(dcp.time, "sleep"),
    ):
        yield


@pytest.mark.parametrize("name", ["a", "ab", "abc", "plc-01", "station-odd"])
def test_send_hello_blocks(name):
    sock = MagicMock()
    dcp.send_hello(sock, SRC, name)
    hdr, data = _sent_dcp(sock)
    blocks = _walk_blocks(hdr, data)
    assert blocks[0][:3] == (*PNDCPBlock.NAME_OF_STATION, len(name))
    assert blocks[0][3] == name.encode()


@pytest.mark.parametrize("value", [b"a", b"ab", b"abc", b"abcd"])
def test_send_request_blocks(value):
    sock = MagicMock()
    dcp.send_request(sock, SRC, PNDCPBlock.NAME_OF_STATION, value)
    hdr, data = _sent_dcp(sock)
    assert _walk_blocks(hdr, data) == [(*PNDCPBlock.NAME_OF_STATION, len(value), value)]


def test_send_discover_blocks():
    sock = MagicMock()
    dcp.send_discover(sock, SRC)
    hdr, data = _sent_dcp(sock)
    assert _walk_blocks(hdr, data) == [(0xFF, 0xFF, 0, b"")]


@pytest.mark.parametrize("value", ["a", "ab", "abc", "plc-01", "station-odd"])
def test_set_param_name_blocks(no_wait, value):
    sock = MagicMock()
    assert dcp.set_param(sock, SRC, TARGET, "name", value)
    hdr, data = _sent_dcp(sock)
    blocks = _walk_blocks(hdr, data)
    # qualifier (2) + value
    assert blocks == [(*PNDCPBlock.NAME_OF_STATION, 2 + len(value), b"\x00\x00" + value.encode())]


@pytest.mark.parametrize("permanent", [False, True])
def test_set_ip_blocks(no_wait, permanent):
    sock = MagicMock()
    assert dcp.set_ip(sock, SRC, TARGET, "10.0.0.2", "255.255.255.0", "10.0.0.1", permanent)
    hdr, data = _sent_dcp(sock)
    blocks = _walk_blocks(hdr, data)
    assert len(blocks) == 1
    assert blocks[0][:3] == (*PNDCPBlock.IP_ADDRESS, 14)
    assert blocks[0][3][2:] == bytes([10, 0, 0, 2, 255, 255, 255, 0, 10, 0, 0, 1])


def test_signal_device_blocks(no_wait):
    sock = MagicMock()
    assert dcp.signal_device(sock, SRC, TARGET)
    hdr, data = _sent_dcp(sock)
    assert _walk_blocks(hdr, data) == [
        (dcp.DCP_OPTION_CONTROL, dcp.DCP_SUBOPTION_CONTROL_SIGNAL, 4, b"\x00\x00\x01\x00")
    ]


def test_reset_to_factory_blocks(no_wait):
    sock = MagicMock()
    assert dcp.reset_to_factory(sock, SRC, TARGET)
    hdr, data = _sent_dcp(sock)
    blocks = _walk_blocks(hdr, data)
    assert len(blocks) == 1
    assert blocks[0][2] == 2


@pytest.mark.parametrize("param", ["name", "ip"])
def test_get_param_blocks(param):
    sock = MagicMock()
    with patch.object(dcp, "read_response", return_value={}):
        dcp.get_param(sock, SRC, TARGET, param, timeout_sec=0)
    hdr, data = _sent_dcp(sock)
    # Get.req carries bare Option/Suboption pairs, no BlockLength (Wireshark
    # pn_dcp dissects GET requests with dissect_PNDCP_Option), so the block
    # walk does not apply; bytes past DCPDataLength are ignored by receivers.
    assert hdr.length == 2
    assert data[:2] == bytes(dcp.PARAMS[param])


@pytest.mark.skipif(sys.platform == "win32", reason="AF_PACKET wrapper is Linux-only")
def test_ethernet_socket_send_pads_short_frames():
    from profinet import util

    s = util._EthernetSocket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with patch.object(socket.socket, "send", return_value=60) as base_send:
            s.send(b"\x01" * 20)
            s.send(b"\x02" * 100)
        assert base_send.call_args_list[0].args[0] == b"\x01" * 20 + bytes(40)
        assert base_send.call_args_list[1].args[0] == b"\x02" * 100
    finally:
        s.close()


@pytest.mark.skipif(sys.platform == "win32", reason="AF_PACKET wrapper is Linux-only")
def test_ethernet_socket_factory_returns_padding_socket():
    from profinet import util

    created = MagicMock(spec=util._EthernetSocket)
    with patch.object(util, "_EthernetSocket", return_value=created) as cls:
        assert util.ethernet_socket("eth0") is created
    cls.assert_called_once()
