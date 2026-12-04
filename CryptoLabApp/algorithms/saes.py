from __future__ import annotations

from dataclasses import dataclass

from utils.gf16 import multiply
from utils.bit_utils import bits_to_hex, clean_binary_string


SBOX = [
    0x6, 0xB, 0x0, 0x4,
    0x7, 0xE, 0x2, 0xF,
    0x9, 0x8, 0xA, 0xC,
    0x3, 0x1, 0x5, 0xD,
]

INV_SBOX = [
    0x2, 0xD, 0x6, 0xC,
    0x3, 0xE, 0x0, 0x4,
    0x9, 0x8, 0xA, 0x1,
    0xB, 0xF, 0x5, 0x7,
]

RC = [0x1, 0x2, 0x4]
MIX_MATRIX = ((0x1, 0x1), (0x1, 0x2))
INV_MIX_MATRIX = ((0xF, 0xE), (0xE, 0xE))


@dataclass
class SAESSteps:
    round_keys: list[str]
    lines: list[str]


class SimplifiedAES:
    """
    Implements the 3-round Simplified AES from the uploaded PDF.
    State is stored in column-major order:
        [a0, a1, a2, a3] corresponds to [[a0, a2], [a1, a3]]
    """

    def __init__(self, key_bits: str):
        key_bits = clean_binary_string(key_bits)
        if len(key_bits) != 16:
            raise ValueError("S-AES key must be exactly 16 bits.")
        self.key_bits = key_bits
        self.round_keys = self._expand_key(key_bits)

    @staticmethod
    def _bits_to_state(bits: str) -> list[int]:
        chunks = [int(bits[i:i + 4], 2) for i in range(0, 16, 4)]
        # User enters the matrix row-wise: [top-left, top-right, bottom-left, bottom-right]
        # Internal state follows the PDF notation [[s0, s2], [s1, s3]].
        return [chunks[0], chunks[2], chunks[1], chunks[3]]

    @staticmethod
    def _state_to_bits(state: list[int]) -> str:
        ordered = [state[0], state[2], state[1], state[3]]
        return "".join(format(n & 0xF, "04b") for n in ordered)

    @staticmethod
    def _state_to_matrix_str(state: list[int]) -> str:
        return f"[[{state[0]:X}, {state[2]:X}], [{state[1]:X}, {state[3]:X}]]"

    @staticmethod
    def _sub_nibbles(state: list[int]) -> list[int]:
        return [SBOX[n] for n in state]

    @staticmethod
    def _inv_sub_nibbles(state: list[int]) -> list[int]:
        return [INV_SBOX[n] for n in state]

    @staticmethod
    def _shift_rows(state: list[int]) -> list[int]:
        return [state[0], state[3], state[2], state[1]]

    @staticmethod
    def _inv_shift_rows(state: list[int]) -> list[int]:
        return [state[0], state[3], state[2], state[1]]

    @staticmethod
    def _mix_columns(state: list[int], matrix: tuple[tuple[int, int], tuple[int, int]]) -> list[int]:
        c0, c1, c2, c3 = state
        out0 = multiply(matrix[0][0], c0) ^ multiply(matrix[0][1], c1)
        out1 = multiply(matrix[1][0], c0) ^ multiply(matrix[1][1], c1)
        out2 = multiply(matrix[0][0], c2) ^ multiply(matrix[0][1], c3)
        out3 = multiply(matrix[1][0], c2) ^ multiply(matrix[1][1], c3)
        return [out0, out1, out2, out3]

    @staticmethod
    def _xor_states(a: list[int], b: list[int]) -> list[int]:
        return [x ^ y for x, y in zip(a, b)]

    @staticmethod
    def _g(nibble: int, rc: int) -> int:
        rotated = ((nibble << 1) & 0xF) | ((nibble >> 3) & 0x1)
        return SBOX[rotated] ^ rc

    def _expand_key(self, key_bits: str) -> list[list[int]]:
        k0 = self._bits_to_state(key_bits)
        keys = [k0]
        for round_idx, rc in enumerate(RC, start=1):
            prev = keys[-1]
            n0, n1, n2, n3 = prev
            # Column-major recurrence from appendix B:
            # k4 = k0 xor g(k3), k5 = k1 xor k4, k6 = k2 xor k5, k7 = k3 xor k6
            x0 = n0 ^ self._g(n3, rc)
            x1 = n1 ^ x0
            x2 = n2 ^ x1
            x3 = n3 ^ x2
            keys.append([x0, x1, x2, x3])
        return keys

    def encrypt_block(self, plaintext_bits: str, capture_steps: bool = False) -> tuple[str, SAESSteps | None]:
        plaintext_bits = clean_binary_string(plaintext_bits)
        if len(plaintext_bits) != 16:
            raise ValueError("S-AES plaintext block must be exactly 16 bits.")

        state = self._bits_to_state(plaintext_bits)
        key_strings = [self._state_to_bits(k) for k in self.round_keys]
        lines: list[str] = []

        def log(label: str, current_state: list[int]) -> None:
            if capture_steps:
                lines.append(
                    f"{label}: {self._state_to_matrix_str(current_state)} | "
                    f"bits={self._state_to_bits(current_state)} | hex={bits_to_hex(self._state_to_bits(current_state))}"
                )

        log("Plaintext", state)
        log("K0", self.round_keys[0])

        state = self._xor_states(state, self.round_keys[0])
        log("After AddRoundKey K0", state)

        state = self._sub_nibbles(state)
        log("Round 1 - SBOX", state)
        state = self._shift_rows(state)
        log("Round 1 - ShiftRows", state)
        state = self._mix_columns(state, MIX_MATRIX)
        log("Round 1 - MixColumns", state)
        state = self._xor_states(state, self.round_keys[1])
        log("Round 1 - AddRoundKey K1", state)

        state = self._sub_nibbles(state)
        log("Round 2 - SBOX", state)
        state = self._shift_rows(state)
        log("Round 2 - ShiftRows", state)
        state = self._mix_columns(state, MIX_MATRIX)
        log("Round 2 - MixColumns", state)
        state = self._xor_states(state, self.round_keys[2])
        log("Round 2 - AddRoundKey K2", state)

        state = self._sub_nibbles(state)
        log("Round 3 - SBOX", state)
        state = self._shift_rows(state)
        log("Round 3 - ShiftRows", state)
        state = self._xor_states(state, self.round_keys[3])
        log("Round 3 - AddRoundKey K3 / Ciphertext", state)

        steps = SAESSteps(round_keys=key_strings, lines=lines) if capture_steps else None
        return self._state_to_bits(state), steps

    def decrypt_block(self, ciphertext_bits: str) -> str:
        ciphertext_bits = clean_binary_string(ciphertext_bits)
        if len(ciphertext_bits) != 16:
            raise ValueError("S-AES ciphertext block must be exactly 16 bits.")

        state = self._bits_to_state(ciphertext_bits)
        state = self._xor_states(state, self.round_keys[3])
        state = self._inv_shift_rows(state)
        state = self._inv_sub_nibbles(state)

        state = self._xor_states(state, self.round_keys[2])
        state = self._mix_columns(state, INV_MIX_MATRIX)
        state = self._inv_shift_rows(state)
        state = self._inv_sub_nibbles(state)

        state = self._xor_states(state, self.round_keys[1])
        state = self._mix_columns(state, INV_MIX_MATRIX)
        state = self._inv_shift_rows(state)
        state = self._inv_sub_nibbles(state)

        state = self._xor_states(state, self.round_keys[0])
        return self._state_to_bits(state)
