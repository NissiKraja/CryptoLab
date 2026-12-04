from __future__ import annotations

from dataclasses import dataclass

from algorithms.saes import SimplifiedAES
from utils.bit_utils import clean_binary_string, ensure_block_sized_binary


@dataclass
class MITMResult:
    matches: list[tuple[str, str]]
    brute_force_complexity: str
    mitm_complexity: str


class MeetInTheMiddleAttack:
    """
    Double S-AES with two 8-bit keys expanded into 16-bit keys by duplication.
    This matches the project PDF example where complexity drops from 2^16 to 2 * 2^8.
    """

    @staticmethod
    def _expand_8bit_key_to_16bit(key8: int) -> str:
        bits8 = format(key8, "08b")
        return bits8 + bits8

    @classmethod
    def _encrypt_with_8bit_key(cls, plaintext_bits: str, key8: int) -> str:
        key16 = cls._expand_8bit_key_to_16bit(key8)
        cipher = SimplifiedAES(key16)
        return cipher.encrypt_block(plaintext_bits)[0]

    @classmethod
    def _decrypt_with_8bit_key(cls, ciphertext_bits: str, key8: int) -> str:
        key16 = cls._expand_8bit_key_to_16bit(key8)
        cipher = SimplifiedAES(key16)
        return cipher.decrypt_block(ciphertext_bits)

    @classmethod
    def search(cls, plaintext_bits: str, ciphertext_bits: str) -> MITMResult:
        plaintext_bits = ensure_block_sized_binary(plaintext_bits, 16, "Plaintext")
        ciphertext_bits = ensure_block_sized_binary(ciphertext_bits, 16, "Ciphertext")

        forward_map: dict[str, list[int]] = {}
        for k1 in range(256):
            mid = cls._encrypt_with_8bit_key(plaintext_bits, k1)
            forward_map.setdefault(mid, []).append(k1)

        matches: list[tuple[str, str]] = []
        for k2 in range(256):
            mid = cls._decrypt_with_8bit_key(ciphertext_bits, k2)
            if mid in forward_map:
                for k1 in forward_map[mid]:
                    matches.append((format(k1, "08b"), format(k2, "08b")))

        return MITMResult(
            matches=matches,
            brute_force_complexity="2^16 key pairs",
            mitm_complexity="2 × 2^8 operations + table lookup",
        )
