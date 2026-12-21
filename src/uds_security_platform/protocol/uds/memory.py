"""Encoding and decoding of bounded ReadMemoryByAddress requests."""

from __future__ import annotations


def encode_memory_read(address: int, size: int) -> bytes:
    if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFFFFFFFF:
        raise ValueError("memory address must be in 0..0xFFFFFFFF")
    if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= 256:
        raise ValueError("memory read size must be in 1..256")
    if address + size - 1 > 0xFFFFFFFF:
        raise ValueError("memory read exceeds the 32-bit address space")
    address_bytes = address.to_bytes(max(1, (address.bit_length() + 7) // 8), "big")
    size_bytes = size.to_bytes(max(1, (size.bit_length() + 7) // 8), "big")
    return bytes([0x23, len(size_bytes) << 4 | len(address_bytes)]) + address_bytes + size_bytes


def decode_memory_read(request: bytes) -> tuple[int, int]:
    if len(request) < 4 or request[0] != 0x23:
        raise ValueError("invalid ReadMemoryByAddress request")
    address_length = request[1] & 0x0F
    size_length = request[1] >> 4
    if not 1 <= address_length <= 4 or not 1 <= size_length <= 4:
        raise ValueError("unsupported ReadMemoryByAddress address/size format")
    if len(request) != 2 + address_length + size_length:
        raise ValueError("invalid ReadMemoryByAddress request length")
    address = int.from_bytes(request[2:2 + address_length], "big")
    size = int.from_bytes(request[2 + address_length:], "big")
    if not size or address + size - 1 > 0xFFFFFFFF:
        raise ValueError("invalid ReadMemoryByAddress span")
    return address, size
