from __future__ import annotations


def octal_polynomial_to_int(octal_str: str) -> int:
    return int(octal_str, 8)


def gf2n_multiply(a: int, b: int, modulus: int, n: int) -> int:
    result = 0
    mask = (1 << n) - 1
    top_bit = 1 << (n - 1)

    for _ in range(n * 2):
        if b & 1:
            result ^= a
        b >>= 1
        carry = a & top_bit
        a = (a << 1) & mask
        if carry:
            a ^= (modulus & mask)
        if b == 0:
            break
    return result & mask
