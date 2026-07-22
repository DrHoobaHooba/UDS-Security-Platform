"""UDS Security Manager - Security access workflow."""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from typing import Optional

from uds_security_platform.core import ProtocolError
from uds_security_platform.utils.logging import get_logger


logger = get_logger(__name__)


class SecurityAlgorithm(ABC):
    """Abstract base for security key algorithms."""

    @abstractmethod
    def calculate_key(self, seed: bytes) -> bytes:
        """Calculate security key from seed.

        Args:
            seed: Seed bytes from ECU.

        Returns:
            Calculated key bytes.
        """
        pass


class XORSecurityAlgorithm(SecurityAlgorithm):
    """Simple XOR-based security algorithm."""

    def __init__(self, xor_mask: bytes = b"\xAA"):
        """Initialize XOR algorithm.

        Args:
            xor_mask: XOR mask to apply to seed.
        """
        self.xor_mask = xor_mask

    def calculate_key(self, seed: bytes) -> bytes:
        """Calculate key by XORing seed with mask.

        Args:
            seed: Seed bytes.

        Returns:
            XOR'd key.
        """
        mask = self.xor_mask * (len(seed) // len(self.xor_mask) + 1)
        return bytes(s ^ m for s, m in zip(seed, mask[: len(seed)]))


class SecurityError(ProtocolError):
    """Raised when security operation fails."""

    pass


class SecurityAccessDeniedError(SecurityError):
    """Raised when security access is denied."""

    pass


class SecurityManager:
    """Manages UDS security access (seed/key) workflow."""

    def __init__(
        self,
        send_request: callable,
        algorithm: Optional[SecurityAlgorithm] = None,
    ) -> None:
        """Initialize security manager.

        Args:
            send_request: Async function to send UDS requests.
            algorithm: Security algorithm for key calculation.
        """
        self.send_request = send_request
        self.algorithm = algorithm or XORSecurityAlgorithm()
        self.is_unlocked = False
        self._lock = asyncio.Lock()

    async def unlock(
        self,
        security_level: int = 0x01,
    ) -> bool:
        """Perform security access unlock (seed/key).

        Args:
            security_level: Security level for 0x27 service (0x01-0x7E).

        Returns:
            True if unlock successful, False otherwise.

        Raises:
            SecurityError: If unlock fails.
        """
        async with self._lock:
            try:
                logger.info(
                    "Starting security access",
                    extra={"level": security_level},
                )

                # Step 1: Request seed (sub-function = odd)
                seed_sub_func = (security_level * 2) - 1
                seed_request = bytes([0x27, seed_sub_func])

                logger.debug(
                    "Requesting security seed",
                    extra={"sub_function": seed_sub_func},
                )

                seed_response = await asyncio.wait_for(
                    self.send_request(seed_request),
                    timeout=5.0,
                )

                # Parse seed response: [0x67, seed_bytes...]
                if len(seed_response) < 2 or seed_response[0] != 0x67:
                    raise SecurityError(f"Invalid seed response: {seed_response.hex()}")

                seed = seed_response[1:]
                logger.debug(
                    "Seed received",
                    extra={"seed_len": len(seed)},
                )

                # Step 2: Calculate key from seed
                key = self.algorithm.calculate_key(seed)
                logger.debug(
                    "Key calculated",
                    extra={"key_len": len(key)},
                )

                # Step 3: Send key (sub-function = even)
                key_sub_func = security_level * 2
                key_request = bytes([0x27, key_sub_func]) + key

                logger.debug(
                    "Sending security key",
                    extra={"sub_function": key_sub_func, "key_len": len(key)},
                )

                key_response = await asyncio.wait_for(
                    self.send_request(key_request),
                    timeout=5.0,
                )

                # Parse key response: [0x67] = success, or [0x7F, 0x27, error_code]
                if key_response[0] == 0x67:
                    self.is_unlocked = True
                    logger.info("Security access granted")
                    return True
                elif key_response[0] == 0x7F and len(key_response) >= 3:
                    error_code = key_response[2]
                    raise SecurityAccessDeniedError(
                        f"Security access denied (code: 0x{error_code:02X})"
                    )
                else:
                    raise SecurityError(f"Invalid key response: {key_response.hex()}")

            except asyncio.TimeoutError:
                raise SecurityError("Security access timeout")
            except SecurityAccessDeniedError:
                raise
            except Exception as exc:
                raise SecurityError(f"Security access failed: {exc}") from exc

    async def is_unlocked_check(self) -> bool:
        """Check if security is unlocked.

        Returns:
            True if unlocked.
        """
        async with self._lock:
            return self.is_unlocked

    def set_algorithm(self, algorithm: SecurityAlgorithm) -> None:
        """Set security algorithm.

        Args:
            algorithm: New security algorithm.
        """
        self.algorithm = algorithm
        logger.debug(
            "Security algorithm updated",
            extra={"algorithm": algorithm.__class__.__name__},
        )

    def reset(self) -> None:
        """Reset security state (e.g., on session close)."""
        self.is_unlocked = False
        logger.debug("Security state reset")
