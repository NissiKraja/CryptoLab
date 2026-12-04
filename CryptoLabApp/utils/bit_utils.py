from __future__ import annotations

from typing import Iterable, List


def clean_binary_string(value: str) -> str:
    return "".join(ch for ch in value.strip() if ch in "01")


def is_binary_string(value: str, expected_len: int | None = None) -> bool:
    cleaned = clean_binary_string(value)
    if expected_len is not None:
        return len(cleaned) == expected_len and len(cleaned) == len(value.replace(" ", ""))
    return len(cleaned) > 0 and len(cleaned) == len(value.replace(" ", ""))


def xor_bits(a: str, b: str) -> str:
    if len(a) != len(b):
        raise ValueError("Bit strings must have the same length.")
    return "".join("1" if x != y else "0" for x, y in zip(a, b))


def xor_ints(a: int, b: int) -> int:
    return a ^ b


def bits_to_int(bits: str) -> int:
    bits = clean_binary_string(bits)
    return int(bits, 2) if bits else 0


def int_to_bits(value: int, width: int) -> str:
    return format(value & ((1 << width) - 1), f"0{width}b")


def chunk_string(value: str, chunk_size: int) -> List[str]:
    return [value[i:i + chunk_size] for i in range(0, len(value), chunk_size)]


def bytes_to_bits(data: bytes) -> str:
    return "".join(format(byte, "08b") for byte in data)


def bits_to_bytes(bits: str) -> bytes:
    bits = clean_binary_string(bits)
    if len(bits) % 8 != 0:
        raise ValueError("Bit length must be divisible by 8.")
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def text_to_bits(text: str) -> str:
    return bytes_to_bits(text.encode("utf-8"))


def bits_to_text(bits: str) -> str:
    try:
        return bits_to_bytes(bits).decode("utf-8", errors="replace")
    except Exception:
        return ""


def pad_bits(bits: str, block_size: int) -> tuple[str, int]:
    if block_size <= 0:
        raise ValueError("block_size must be positive")
    remainder = len(bits) % block_size
    if remainder == 0:
        return bits, 0
    pad_len = block_size - remainder
    return bits + ("0" * pad_len), pad_len


def unpad_bits(bits: str, pad_len: int) -> str:
    if pad_len < 0 or pad_len > len(bits):
        raise ValueError("Invalid pad length.")
    return bits[:-pad_len] if pad_len else bits


def pkcs7_pad_bits(bits: str, block_size: int = 16) -> str:
    """PKCS#7-style padding on whole bytes.

    Appends N bytes, each with value N, so the ciphertext itself records how much
    padding was added. A full padding block is added when the input is already
    aligned, so the padding can always be removed without knowing the plaintext.
    """
    if block_size <= 0 or block_size % 8 != 0:
        raise ValueError("block_size must be a positive multiple of 8 bits.")
    if len(bits) % 8 != 0:
        raise ValueError("Bit length must be divisible by 8 before padding.")
    block_bytes = block_size // 8
    pad_count = block_bytes - (len(bits) // 8) % block_bytes
    return bits + format(pad_count, "08b") * pad_count


def pkcs7_unpad_bits(bits: str, block_size: int = 16) -> str:
    """Removes padding added by pkcs7_pad_bits and rejects malformed padding."""
    if not bits or len(bits) % block_size != 0:
        raise ValueError("Padded data length must be a non-zero multiple of the block size.")
    pad_count = int(bits[-8:], 2)
    if pad_count < 1 or pad_count > block_size // 8:
        raise ValueError("Invalid padding (wrong key, IV or corrupted ciphertext?).")
    if bits[-8 * pad_count:] != format(pad_count, "08b") * pad_count:
        raise ValueError("Invalid padding (wrong key, IV or corrupted ciphertext?).")
    return bits[:-8 * pad_count]


def ensure_block_sized_binary(value: str, block_size: int, field_name: str) -> str:
    cleaned = clean_binary_string(value)
    if len(cleaned) != block_size:
        raise ValueError(f"{field_name} must be exactly {block_size} bits.")
    if cleaned != value.replace(" ", ""):
        raise ValueError(f"{field_name} must contain only 0 and 1.")
    return cleaned


def bits_to_hex(bits: str) -> str:
    bits = clean_binary_string(bits)
    if not bits:
        return ""
    if len(bits) % 4 != 0:
        bits = bits.zfill(len(bits) + (4 - len(bits) % 4))
    return "".join(format(int(bits[i:i + 4], 2), "X") for i in range(0, len(bits), 4))


def hex_to_bits(hex_str: str, width: int | None = None) -> str:
    cleaned = "".join(ch for ch in hex_str.strip().upper() if ch in "0123456789ABCDEF")
    bits = "".join(format(int(ch, 16), "04b") for ch in cleaned)
    if width is not None:
        bits = bits[-width:].zfill(width)
    return bits


def blocks_to_hex(blocks: Iterable[str]) -> str:
    return " ".join(bits_to_hex(block) for block in blocks)
