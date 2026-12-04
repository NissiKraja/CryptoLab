from __future__ import annotations

from dataclasses import dataclass

from utils.bit_utils import bits_to_hex, clean_binary_string, text_to_bits, bits_to_text, xor_bits


@dataclass
class StreamCipherResult:
    plaintext_bits: str
    keystream_bits: str
    ciphertext_bits: str
    ciphertext_hex: str


class SimplifiedTrivium:
    """
    Educational stream cipher based directly on the uploaded NLFSR document:
    register A has 11 bits, register B has 15 bits, IV and K have 8 bits each.

    The key and the IV must be independent values. The IV is public and should
    change for every message; reusing the same (key, IV) pair reuses the keystream.
    """

    def __init__(self, iv_bits: str, key_bits: str):
        iv = clean_binary_string(iv_bits)
        key = clean_binary_string(key_bits)
        if len(iv) != 8:
            raise ValueError("IV must be exactly 8 bits.")
        if len(key) != 8:
            raise ValueError("Key seed must be exactly 8 bits.")

        self.iv = iv
        self.key = key

    @staticmethod
    def _shift_right(register: list[int], new_first_bit: int) -> list[int]:
        shifted = [0] * len(register)
        for i in range(1, len(register)):
            shifted[i] = register[i - 1]
        shifted[0] = new_first_bit
        return shifted

    def generate_keystream(self, n_bits: int) -> str:
        if n_bits < 0:
            raise ValueError("Number of bits must be non-negative.")

        A = [0] * 11
        B = [0] * 15

        for i, bit in enumerate(self.iv):
            A[i] = int(bit)
        for i, bit in enumerate(self.key):
            B[i] = int(bit)

        B[12] = B[13] = B[14] = 1

        stream: list[str] = []

        for _ in range(n_bits):
            b0 = A[9] & A[10]
            b1 = B[8] & B[14]
            s = A[4] ^ b0 ^ b1
            A1 = A[6] ^ B[3]
            B1 = b0 ^ B[5]

            A = self._shift_right(A, A1)
            B = self._shift_right(B, B1)

            stream.append(str(s))

        return "".join(stream)

    def encrypt_text(self, plaintext: str) -> StreamCipherResult:
        plaintext_bits = text_to_bits(plaintext)
        keystream = self.generate_keystream(len(plaintext_bits))
        ciphertext_bits = xor_bits(plaintext_bits, keystream)
        # bits_to_hex keeps leading zero nibbles (hex(int(...)) would drop them).
        ciphertext_hex = bits_to_hex(ciphertext_bits)
        return StreamCipherResult(
            plaintext_bits=plaintext_bits,
            keystream_bits=keystream,
            ciphertext_bits=ciphertext_bits,
            ciphertext_hex=ciphertext_hex,
        )

    def decrypt_bits_to_text(self, ciphertext_bits: str) -> str:
        ciphertext_bits = clean_binary_string(ciphertext_bits)
        keystream = self.generate_keystream(len(ciphertext_bits))
        plaintext_bits = xor_bits(ciphertext_bits, keystream)
        return bits_to_text(plaintext_bits)
