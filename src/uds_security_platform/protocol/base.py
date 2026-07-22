"""Base protocol abstractions for message encoding and session orchestration."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(slots=True)
class ProtocolMessage:
    """Protocol-neutral message model.

    Attributes:
        service_id: Primary service identifier (e.g., UDS SID).
        payload: Service payload bytes excluding outer transport envelope.
    """

    service_id: int
    payload: bytes


@dataclass(slots=True)
class ProtocolRequest:
    """Protocol-neutral request message.

    Attributes:
        service_id: Service identifier for the outgoing request.
        payload: Request payload bytes.
    """

    service_id: int
    payload: bytes


@dataclass(slots=True)
class ProtocolResponse:
    """Protocol-neutral response message.

    Attributes:
        service_id: Service identifier extracted from response when available.
        payload: Raw response payload bytes.
        is_positive: Whether the response indicates success.
    """

    service_id: int | None
    payload: bytes
    is_positive: bool


class ProtocolCodec(ABC):
    """Encodes and decodes protocol messages to/from raw bytes."""

    @abstractmethod
    def encode(self, message: ProtocolRequest) -> bytes:
        """Serialize a protocol message into bytes."""

    @abstractmethod
    def decode(self, payload: bytes) -> ProtocolResponse:
        """Deserialize raw bytes into a protocol message."""


class ProtocolSession(ABC):
    """Represents an abstract protocol session lifecycle."""

    @abstractmethod
    def open(self) -> None:
        """Open and initialize session state with a target endpoint."""

    @abstractmethod
    def close(self) -> None:
        """Close session and clear session-scoped state."""
