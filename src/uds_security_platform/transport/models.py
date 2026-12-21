"""Typed models for transport configuration and channel metadata.

These dataclasses capture all configuration needed to instantiate transport
layers and channels. They use frozen=False and slots=True for memory efficiency
and thread-safe sharing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

IsoTpAddressingMode = Literal["normal", "extended", "mixed"]


@dataclass(slots=True)
class CanConnectionConfig:
    """Configuration for creating a python-can Bus connection.

    This configuration specifies which physical or virtual CAN bus to connect to
    and how to configure it. Settings are backend-dependent; for example, SocketCAN
    requires a channel name like "can0", while PCAN uses "PCAN_USBBUS1".

    Attributes:
        interface: CAN backend interface name. Supported values: "socketcan", "pcan",
            "virtual". Backend availability depends on your python-can installation.
        channel: Interface channel name. Examples:
            - SocketCAN: "can0", "can1", etc.
            - PCAN: "PCAN_USBBUS1", "PCAN_USBBUS2", etc.
            - Virtual: "vcan0" or any name.
        bitrate: Nominal bus bitrate in bits per second. Common values: 250000, 500000,
            1000000. Must match the physical bus configuration.
        fd: Whether CAN FD (Flexible Data Rate) is enabled. If True, allows 64-byte
            frames instead of 8-byte frames. Defaults to False (classic CAN).
        data_bitrate: Data phase bitrate for CAN FD when fd=True. Typically 2-5x the
            nominal bitrate. Example: bitrate=500000, data_bitrate=2000000. Ignored
            if fd=False.
        receive_own_messages: Whether this connection will receive frames it sends.
            Defaults to False. Useful for testing and loopback verification.

    Example:
        >>> config = CanConnectionConfig(
        ...     interface="socketcan",
        ...     channel="can0",
        ...     bitrate=500000,
        ... )
    """

    interface: str
    channel: str
    bitrate: int
    fd: bool = False
    data_bitrate: int | None = None
    receive_own_messages: bool = False
    passive: bool = False


@dataclass(slots=True)
class IsoTpChannelConfig:
    """Configuration for a logical ISO-TP channel.

    An ISO-TP channel represents a bidirectional communication path between two
    nodes over CAN. Each channel uses a pair of CAN identifiers: one for sending,
    one for receiving. This asymmetry is intentional—it reflects real automotive
    diagnostic protocols like UDS.

    Attributes:
        tx_id: Arbitration ID used for outgoing CAN frames from this node. Typically
            0x700-0x7FF range or extended IDs.
        rx_id: Arbitration ID expected for incoming CAN frames from the remote node.
            The remote node must send to this ID and receive from tx_id.
        is_extended_id: Whether both tx_id and rx_id use 29-bit extended CAN IDs
            (0x00000000-0x1FFFFFFF). If False, uses 11-bit standard IDs. Defaults
            to False.
        block_size: Maximum number of consecutive ISO-TP frames sent per block
            before waiting for flow control. 0 = unlimited (sender won't wait for
            flow control). Common values: 0, 1, 4, 8. Default: 0.
        st_min_ms: Minimum inter-frame separation time in milliseconds for consecutive
            frames. Receiver uses this to tell sender to slow down. Range: 0-127 ms
            (also sub-millisecond encodings in 0xF1-0xF9 range, but typically 0-127).
            Default: 0 (no delay).
        timeout_s: Default operation timeout for send/receive operations in seconds.
            Used as default if timeout not specified in API calls. Typical range:
            0.5-5.0 seconds. Default: 1.0.
        max_payload_size: Maximum supported ISO-TP payload length in bytes.
            Standard ISO-TP supports up to 4095 bytes (12-bit length field).
            Some implementations may limit this. Default: 4095.
        n_bs_timeout_s: Optional maximum wait for each flow-control frame, including
            after a WAIT frame. The overall send timeout still applies.

    Note:
        The tx_id and rx_id are from the perspective of this node. For a node pair:
            Node A: tx_id=0x700, rx_id=0x708
            Node B: tx_id=0x708, rx_id=0x700

    Example:
        >>> config = IsoTpChannelConfig(
        ...     tx_id=0x700,
        ...     rx_id=0x708,
        ...     timeout_s=1.5,
        ...     block_size=0,
        ... )
    """

    tx_id: int
    rx_id: int
    is_extended_id: bool = False
    block_size: int = 0
    st_min_ms: int = 0
    timeout_s: float = 1.0
    max_payload_size: int = 4095
    max_wait_frames: int = 3
    tx_address: int | None = None
    rx_address: int | None = None
    n_cr_timeout_s: float | None = None
    addressing_mode: IsoTpAddressingMode | None = None
    n_bs_timeout_s: float | None = None
