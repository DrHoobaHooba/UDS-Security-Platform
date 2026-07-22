"""Transport-specific exception hierarchy.

These exceptions provide precise failure categories for the CAN and ISO-TP
stack while preserving a shared root in core.TransportError. Each exception
represents a specific category of failure that callers may want to handle
differently.

Exception Flow:
    Backend error → TransmitError/ReceiveError
    Config problem → TransportConfigurationError
    Connection needed → ConnectionStateError
    Channel lookup → ChannelNotFoundError/ChannelAlreadyExistsError
    ISO-TP protocol → IsoTpError
        ├─ Timeout → IsoTpTimeoutError
        └─ Flow control → IsoTpFlowControlError
    Frame format → FrameFormatError
"""

from __future__ import annotations

from uds_security_platform.core import TransportError


class TransportConfigurationError(TransportError):
    """Raised when transport configuration is invalid.

    Common causes:
        - Unsupported interface name
        - Invalid bitrate (≤0)
        - Empty channel name
        - Incompatible CAN FD settings
    """


class ConnectionStateError(TransportError):
    """Raised when connection state does not allow the requested operation.

    Common causes:
        - Attempting send/receive without calling connect()
        - Attempting connect on already-connected transport
        - Attempting to use a channel when underlying transport disconnects
    """


class ChannelError(TransportError):
    """Base class for channel registry and lookup failures."""


class ChannelAlreadyExistsError(ChannelError):
    """Raised when attempting to register an existing channel name.

    Indicates a duplicate channel creation attempt. Remove the existing
    channel first if replacement is intended.
    """


class ChannelNotFoundError(ChannelError):
    """Raised when channel lookup fails.

    Indicates use of a non-existent channel name. Create the channel first
    using ChannelManager.create_channel().
    """


class FrameFormatError(TransportError):
    """Raised when a CAN/ISO-TP frame format is invalid.

    Common causes:
        - Invalid PCI (Protocol Control Information) byte in ISO-TP
        - Sequence number mismatch in consecutive frames
        - Malformed frame structure
    """


class TransmitError(TransportError):
    """Raised when transmission fails.

    Common causes:
        - CAN bus error
        - Timeout while sending
        - Bus off (transient fault)
        - Hardware error
    """


class ReceiveError(TransportError):
    """Raised when reception fails.

    Common causes:
        - CAN bus error while receiving
        - Bus off
        - RX queue overflow
        - Hardware error
    """


class IsoTpError(TransportError):
    """Base class for ISO-TP protocol-level errors.

    These errors indicate violations of the ISO 15765-2 protocol.
    """


class IsoTpTimeoutError(IsoTpError):
    """Raised when an ISO-TP operation times out.

    Common causes for send:
        - No flow control frame received after first frame
        - No flow control for next block after block_size consecutive frames
        - Remote device not responding

    Common causes for receive:
        - No first frame arrives
        - Gap between consecutive frames exceeds timeout
        - Remote device stopped mid-transfer
    """


class IsoTpFlowControlError(IsoTpError):
    """Raised when ISO-TP flow control is invalid or rejected.

    Common causes:
        - Receiver sends WAIT (WT) status (not currently supported)
        - Receiver sends OVERFLOW/ABORT (OVFL) status
        - Malformed flow control frame
    """
