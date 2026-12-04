from __future__ import annotations


IRREDUCIBLE_GF16 = 0b10011  # x^4 + x + 1


def add(a: int, b: int) -> int:
    return a ^ b


def multiply(a: int, b: int, modulus: int = IRREDUCIBLE_GF16) -> int:
    result = 0
    for _ in range(4):
        if b & 1:
            result ^= a
        b >>= 1
        carry = a & 0b1000
        a = (a << 1) & 0b1111
        if carry:
            a ^= (modulus & 0b1111)
    return result & 0b1111
