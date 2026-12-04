from __future__ import annotations

from dataclasses import dataclass

from algorithms.saes import SimplifiedAES
from utils.bit_utils import (
    bits_to_hex,
    bits_to_text,
    blocks_to_hex,
    chunk_string,
    clean_binary_string,
    ensure_block_sized_binary,
    int_to_bits,
    pad_bits,
    pkcs7_pad_bits,
    pkcs7_unpad_bits,
    text_to_bits,
    xor_bits,
)
from utils.gf2n import gf2n_multiply, octal_polynomial_to_int


@dataclass
class ModeResult:
    mode: str
    ciphertext_blocks: list[str]
    ciphertext_hex: str
    decrypted_text: str | None = None
    tag_hex: str | None = None


class BlockModeEngine:
    """Runs S-AES (16-bit blocks) in the ECB, CBC, CTR, OFB, CFB and GCM modes of operation.

    Plaintext is padded with PKCS#7-style byte padding, so every ciphertext can be
    decrypted from the ciphertext, key and IV alone.

    Encrypt methods return ``(ciphertext_blocks, pad_len)``, where ``pad_len`` is the
    number of padding bits that were added (informational only).
    """

    BLOCK_SIZE = 16
    DEFAULT_GCM_POLY_OCTAL = "210013"  # x^16 + x^12 + x^3 + x + 1 (irreducible over GF(2))

    def __init__(self, key_bits: str):
        self.key_bits = ensure_block_sized_binary(key_bits, self.BLOCK_SIZE, "Key")
        self.cipher = SimplifiedAES(self.key_bits)

    # ------------------------------------------------------------------ helpers

    def _prepare_plaintext_blocks(self, plaintext: str) -> tuple[list[str], int]:
        bits = text_to_bits(plaintext)
        padded_bits = pkcs7_pad_bits(bits, self.BLOCK_SIZE)
        return chunk_string(padded_bits, self.BLOCK_SIZE), len(padded_bits) - len(bits)

    def _recover_text(self, blocks: list[str]) -> str:
        return bits_to_text(pkcs7_unpad_bits("".join(blocks), self.BLOCK_SIZE))

    def _counter_keystream_xor(self, blocks: list[str], start_counter: int) -> list[str]:
        out: list[str] = []
        for i, block in enumerate(blocks):
            counter_block = int_to_bits((start_counter + i) & 0xFFFF, self.BLOCK_SIZE)
            stream, _ = self.cipher.encrypt_block(counter_block)
            out.append(xor_bits(block, stream))
        return out

    # ---------------------------------------------------------------------- ECB

    def ecb_encrypt(self, plaintext: str) -> tuple[list[str], int]:
        blocks, pad_len = self._prepare_plaintext_blocks(plaintext)
        return [self.cipher.encrypt_block(block)[0] for block in blocks], pad_len

    def ecb_decrypt(self, ciphertext_blocks: list[str]) -> str:
        blocks = [self.cipher.decrypt_block(block) for block in ciphertext_blocks]
        return self._recover_text(blocks)

    # ---------------------------------------------------------------------- CBC

    def cbc_encrypt(self, plaintext: str, iv_bits: str) -> tuple[list[str], int]:
        iv = ensure_block_sized_binary(iv_bits, self.BLOCK_SIZE, "IV")
        blocks, pad_len = self._prepare_plaintext_blocks(plaintext)
        prev = iv
        out: list[str] = []
        for block in blocks:
            enc, _ = self.cipher.encrypt_block(xor_bits(block, prev))
            out.append(enc)
            prev = enc
        return out, pad_len

    def cbc_decrypt(self, ciphertext_blocks: list[str], iv_bits: str) -> str:
        iv = ensure_block_sized_binary(iv_bits, self.BLOCK_SIZE, "IV")
        prev = iv
        out: list[str] = []
        for block in ciphertext_blocks:
            out.append(xor_bits(self.cipher.decrypt_block(block), prev))
            prev = block
        return self._recover_text(out)

    # ---------------------------------------------------------------------- CTR

    def ctr_encrypt(self, plaintext: str, nonce_bits: str) -> tuple[list[str], int]:
        nonce = ensure_block_sized_binary(nonce_bits, self.BLOCK_SIZE, "Nonce")
        blocks, pad_len = self._prepare_plaintext_blocks(plaintext)
        return self._counter_keystream_xor(blocks, int(nonce, 2)), pad_len

    def ctr_decrypt(self, ciphertext_blocks: list[str], nonce_bits: str) -> str:
        nonce = ensure_block_sized_binary(nonce_bits, self.BLOCK_SIZE, "Nonce")
        return self._recover_text(self._counter_keystream_xor(ciphertext_blocks, int(nonce, 2)))

    # ---------------------------------------------------------------------- OFB

    def ofb_encrypt(self, plaintext: str, iv_bits: str) -> tuple[list[str], int]:
        iv = ensure_block_sized_binary(iv_bits, self.BLOCK_SIZE, "IV")
        blocks, pad_len = self._prepare_plaintext_blocks(plaintext)
        s = iv
        out: list[str] = []
        for block in blocks:
            s, _ = self.cipher.encrypt_block(s)
            out.append(xor_bits(block, s))
        return out, pad_len

    def ofb_decrypt(self, ciphertext_blocks: list[str], iv_bits: str) -> str:
        iv = ensure_block_sized_binary(iv_bits, self.BLOCK_SIZE, "IV")
        s = iv
        out: list[str] = []
        for block in ciphertext_blocks:
            s, _ = self.cipher.encrypt_block(s)
            out.append(xor_bits(block, s))
        return self._recover_text(out)

    # ---------------------------------------------------------------------- CFB

    def cfb_encrypt(self, plaintext: str, iv_bits: str) -> tuple[list[str], int]:
        iv = ensure_block_sized_binary(iv_bits, self.BLOCK_SIZE, "IV")
        blocks, pad_len = self._prepare_plaintext_blocks(plaintext)
        prev = iv
        out: list[str] = []
        for block in blocks:
            enc_prev, _ = self.cipher.encrypt_block(prev)
            c = xor_bits(enc_prev, block)
            out.append(c)
            prev = c
        return out, pad_len

    def cfb_decrypt(self, ciphertext_blocks: list[str], iv_bits: str) -> str:
        iv = ensure_block_sized_binary(iv_bits, self.BLOCK_SIZE, "IV")
        prev = iv
        out: list[str] = []
        for block in ciphertext_blocks:
            enc_prev, _ = self.cipher.encrypt_block(prev)
            out.append(xor_bits(enc_prev, block))
            prev = block
        return self._recover_text(out)

    # ---------------------------------------------------------------------- GCM

    def _gcm_auth_tag(self, ciphertext_blocks: list[str], ctr0_bits: str, aad_bits: str = "", poly_octal: str = DEFAULT_GCM_POLY_OCTAL) -> str:
        """
        GCM-style authentication tag in GF(2^16):
        H = E_k(0), g_i = (g_{i-1} xor y_i) * H over the AAD and ciphertext blocks,
        T = (g_n * H) xor E_k(CTR0).

        CTR0 is reserved for masking the tag; the data itself is encrypted with
        CTR0 + 1, CTR0 + 2, ... (see gcm_encrypt), as in real GCM.
        """
        poly = octal_polynomial_to_int(poly_octal)
        H_bits, _ = self.cipher.encrypt_block("0" * 16)
        H = int(H_bits, 2)

        g = 0
        if aad_bits:
            aad_padded, _ = pad_bits(aad_bits, 16)
            for aad_block in chunk_string(aad_padded, 16):
                g ^= int(aad_block, 2)
                g = gf2n_multiply(g, H, poly, 16)

        for block in ciphertext_blocks:
            g ^= int(block, 2)
            g = gf2n_multiply(g, H, poly, 16)

        g = gf2n_multiply(g, H, poly, 16)
        e_ctr0_bits, _ = self.cipher.encrypt_block(ctr0_bits)
        return int_to_bits(g ^ int(e_ctr0_bits, 2), 16)

    def gcm_encrypt(self, plaintext: str, nonce_bits: str, aad_bits: str = "") -> tuple[list[str], int, str]:
        ctr0 = ensure_block_sized_binary(nonce_bits, self.BLOCK_SIZE, "CTR0 / Nonce")
        blocks, pad_len = self._prepare_plaintext_blocks(plaintext)
        # Data encryption starts at CTR0 + 1 so that E_k(CTR0), which masks the tag,
        # is never also used as keystream. Reusing it would let anyone who knows one
        # plaintext block recover the tag mask and forge tags.
        ciphertext = self._counter_keystream_xor(blocks, int(ctr0, 2) + 1)
        tag_bits = self._gcm_auth_tag(ciphertext, ctr0_bits=ctr0, aad_bits=aad_bits)
        return ciphertext, pad_len, tag_bits

    def gcm_decrypt(self, ciphertext_blocks: list[str], nonce_bits: str, tag_bits: str, aad_bits: str = "") -> tuple[str, bool]:
        """Verifies the tag first and only decrypts when it matches.

        Returns ``(plaintext, True)`` on success and ``("", False)`` when the tag is wrong.
        """
        ctr0 = ensure_block_sized_binary(nonce_bits, self.BLOCK_SIZE, "CTR0 / Nonce")
        tag = clean_binary_string(tag_bits or "")
        if len(tag) != 16:
            raise ValueError("GCM decryption requires the 16-bit authentication tag.")
        expected = self._gcm_auth_tag(ciphertext_blocks, ctr0_bits=ctr0, aad_bits=aad_bits)
        if expected != tag:
            return "", False
        plaintext_blocks = self._counter_keystream_xor(ciphertext_blocks, int(ctr0, 2) + 1)
        return self._recover_text(plaintext_blocks), True

    # --------------------------------------------------------------- comparison

    def compare_all_modes(self, plaintext: str, iv_or_nonce_bits: str) -> list[ModeResult]:
        results: list[ModeResult] = []

        ecb_blocks, _ = self.ecb_encrypt(plaintext)
        results.append(ModeResult("ECB", ecb_blocks, blocks_to_hex(ecb_blocks)))

        cbc_blocks, _ = self.cbc_encrypt(plaintext, iv_or_nonce_bits)
        results.append(ModeResult("CBC", cbc_blocks, blocks_to_hex(cbc_blocks)))

        ctr_blocks, _ = self.ctr_encrypt(plaintext, iv_or_nonce_bits)
        results.append(ModeResult("CTR", ctr_blocks, blocks_to_hex(ctr_blocks)))

        cfb_blocks, _ = self.cfb_encrypt(plaintext, iv_or_nonce_bits)
        results.append(ModeResult("CFB", cfb_blocks, blocks_to_hex(cfb_blocks)))

        ofb_blocks, _ = self.ofb_encrypt(plaintext, iv_or_nonce_bits)
        results.append(ModeResult("OFB", ofb_blocks, blocks_to_hex(ofb_blocks)))

        gcm_blocks, _, tag_bits = self.gcm_encrypt(plaintext, iv_or_nonce_bits)
        results.append(ModeResult("GCM", gcm_blocks, blocks_to_hex(gcm_blocks), tag_hex=bits_to_hex(tag_bits)))

        return results
