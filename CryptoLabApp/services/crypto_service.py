from __future__ import annotations

from dataclasses import dataclass

from algorithms.block_modes import BlockModeEngine
from algorithms.saes import SimplifiedAES
from algorithms.stream_cipher import SimplifiedTrivium
from attacks.meet_in_the_middle import MeetInTheMiddleAttack
from utils.bit_utils import (
    bits_to_hex,
    bits_to_text,
    chunk_string,
    clean_binary_string,
    ensure_block_sized_binary,
    hex_to_bits,
    pkcs7_pad_bits,
    pkcs7_unpad_bits,
    text_to_bits,
    xor_bits,
)


@dataclass
class EncryptionLabResult:
    ciphertext_display: str
    decrypted_text: str


class CryptoService:
    # ----------------------------------------------------------- stream cipher

    @staticmethod
    def run_stream_cipher(plaintext: str, key_bits: str, iv_bits: str):
        """Stream cipher page: separate 8-bit key and 8-bit IV."""
        cipher = SimplifiedTrivium(iv_bits=iv_bits, key_bits=key_bits)
        return cipher.encrypt_text(plaintext)

    @staticmethod
    def _stream_cipher_from_lab_inputs(key_bits: str, iv_bits: str) -> SimplifiedTrivium:
        """Encryption Lab: the stream key is the first 8 bits of the key field and the
        stream IV is the first 8 bits of the IV / nonce field, so key and IV stay independent."""
        key = clean_binary_string(key_bits)
        iv = clean_binary_string(iv_bits)
        if len(key) < 8:
            raise ValueError("Stream Cipher needs at least 8 key bits (the first 8 are used).")
        if len(iv) < 8:
            raise ValueError("Stream Cipher needs an IV / nonce of at least 8 bits (the first 8 are used).")
        return SimplifiedTrivium(iv_bits=iv[:8], key_bits=key[:8])

    @classmethod
    def _stream_cbc_encrypt(cls, plaintext: str, key_bits: str, iv_bits: str) -> list[str]:
        iv = ensure_block_sized_binary(iv_bits, 16, "IV")
        blocks = chunk_string(pkcs7_pad_bits(text_to_bits(plaintext), 16), 16)
        # One continuous keystream for the whole message. Restarting the generator
        # for every block would XOR every block with the same 16 keystream bits.
        keystream = chunk_string(cls._stream_cipher_from_lab_inputs(key_bits, iv).generate_keystream(16 * len(blocks)), 16)
        prev = iv
        out: list[str] = []
        for block, ks in zip(blocks, keystream):
            cipher_block = xor_bits(xor_bits(block, prev), ks)
            out.append(cipher_block)
            prev = cipher_block
        return out

    @classmethod
    def _stream_cbc_decrypt_to_text(cls, ciphertext_blocks: list[str], key_bits: str, iv_bits: str) -> str:
        iv = ensure_block_sized_binary(iv_bits, 16, "IV")
        keystream = chunk_string(cls._stream_cipher_from_lab_inputs(key_bits, iv).generate_keystream(16 * len(ciphertext_blocks)), 16)
        prev = iv
        plaintext_blocks: list[str] = []
        for block, ks in zip(ciphertext_blocks, keystream):
            plaintext_blocks.append(xor_bits(xor_bits(block, ks), prev))
            prev = block
        return bits_to_text(pkcs7_unpad_bits("".join(plaintext_blocks), 16))

    # ------------------------------------------------------------------- S-AES

    @staticmethod
    def run_saes(plaintext_bits: str, key_bits: str, with_steps: bool = False):
        plaintext_bits = ensure_block_sized_binary(plaintext_bits, 16, "Plaintext")
        saes = SimplifiedAES(key_bits)
        ciphertext_bits, steps = saes.encrypt_block(plaintext_bits, capture_steps=with_steps)
        return ciphertext_bits, steps

    @staticmethod
    def decrypt_saes(ciphertext_bits: str, key_bits: str) -> str:
        ciphertext_bits = ensure_block_sized_binary(ciphertext_bits, 16, "Ciphertext")
        saes = SimplifiedAES(key_bits)
        return saes.decrypt_block(ciphertext_bits)

    # ------------------------------------------------------------ formatting

    @staticmethod
    def _format_text_decryption_output(plaintext: str) -> str:
        bits = text_to_bits(plaintext)
        return f"text: {plaintext}\nbinary: {bits}\nhex: {bits_to_hex(bits)}"

    @staticmethod
    def _format_bits_decryption_output(bits: str) -> str:
        cleaned = clean_binary_string(bits)
        return f"binary: {cleaned}\nhex: {bits_to_hex(cleaned)}"

    @staticmethod
    def _extract_stream_bits(ciphertext_display: str) -> str:
        for line in ciphertext_display.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("bits:"):
                return clean_binary_string(stripped.split(":", 1)[1])
        return clean_binary_string(ciphertext_display)

    @staticmethod
    def _extract_hex_blocks_and_tag(ciphertext_display: str) -> tuple[list[str], str | None]:
        hex_section = (ciphertext_display or "").strip()
        tag_bits = None
        if "|" in hex_section:
            left, right = hex_section.split("|", 1)
            hex_section = left.strip()
            if "tag=" in right:
                tag_hex = right.split("tag=", 1)[1].split()[0]
                tag_bits = hex_to_bits(tag_hex, width=16)
        ciphertext_blocks = [hex_to_bits(part, width=16) for part in hex_section.split() if part.strip()]
        return ciphertext_blocks, tag_bits

    # ------------------------------------------------------------ Encryption Lab

    @staticmethod
    def run_encryption_lab(plaintext: str, key_bits: str, algorithm: str, mode: str, iv_nonce_bits: str) -> EncryptionLabResult:
        mode = mode.upper().strip()
        algorithm = algorithm.strip()

        if algorithm == "Stream Cipher" and mode == "STANDALONE":
            enc = CryptoService._stream_cipher_from_lab_inputs(key_bits, iv_nonce_bits).encrypt_text(plaintext)
            return EncryptionLabResult(
                ciphertext_display=f"bits: {enc.ciphertext_bits}\nhex: {enc.ciphertext_hex}",
                decrypted_text="",
            )

        if algorithm == "Stream Cipher" and mode == "CBC":
            blocks = CryptoService._stream_cbc_encrypt(plaintext, key_bits, iv_nonce_bits)
            return EncryptionLabResult(" ".join(bits_to_hex(b) for b in blocks), "")

        if algorithm == "Stream Cipher":
            raise ValueError("Stream Cipher supports the Standalone and CBC modes only.")

        if algorithm == "S-AES" and mode == "STANDALONE":
            plaintext_bits = ensure_block_sized_binary(plaintext, 16, "Plaintext")
            saes = SimplifiedAES(key_bits)
            ciphertext_bits, _ = saes.encrypt_block(plaintext_bits)
            return EncryptionLabResult(f"binary: {ciphertext_bits}\nhex: {bits_to_hex(ciphertext_bits)}", "")

        engine = BlockModeEngine(key_bits)
        if mode == "ECB":
            blocks, _ = engine.ecb_encrypt(plaintext)
        elif mode == "CBC":
            blocks, _ = engine.cbc_encrypt(plaintext, iv_nonce_bits)
        elif mode == "CTR":
            blocks, _ = engine.ctr_encrypt(plaintext, iv_nonce_bits)
        elif mode == "CFB":
            blocks, _ = engine.cfb_encrypt(plaintext, iv_nonce_bits)
        elif mode == "OFB":
            blocks, _ = engine.ofb_encrypt(plaintext, iv_nonce_bits)
        elif mode == "GCM":
            blocks, _, tag_bits = engine.gcm_encrypt(plaintext, iv_nonce_bits)
            return EncryptionLabResult(f"{' '.join(bits_to_hex(b) for b in blocks)} | tag={bits_to_hex(tag_bits)}", "")
        else:
            raise ValueError(f"Unsupported mode: {mode}")
        return EncryptionLabResult(" ".join(bits_to_hex(b) for b in blocks), "")

    @staticmethod
    def decrypt_encryption_lab(ciphertext_display: str, key_bits: str, algorithm: str, mode: str, iv_nonce_bits: str) -> str:
        """Decrypts from the ciphertext, key and IV only; the plaintext is never needed."""
        ciphertext_display = (ciphertext_display or "").strip()
        if not ciphertext_display:
            raise ValueError("Ciphertext output is empty.")

        mode = mode.upper().strip()
        algorithm = algorithm.strip()

        if algorithm == "Stream Cipher" and mode == "STANDALONE":
            bits = CryptoService._extract_stream_bits(ciphertext_display)
            if not bits:
                raise ValueError("Stream Cipher ciphertext must contain a valid bit string.")
            stream = CryptoService._stream_cipher_from_lab_inputs(key_bits, iv_nonce_bits)
            return CryptoService._format_text_decryption_output(stream.decrypt_bits_to_text(bits))

        if algorithm == "Stream Cipher" and mode == "CBC":
            ciphertext_blocks, _ = CryptoService._extract_hex_blocks_and_tag(ciphertext_display)
            if not ciphertext_blocks:
                raise ValueError("Ciphertext output must contain hexadecimal block values.")
            plaintext = CryptoService._stream_cbc_decrypt_to_text(ciphertext_blocks, key_bits, iv_nonce_bits)
            return CryptoService._format_text_decryption_output(plaintext)

        if algorithm == "Stream Cipher":
            raise ValueError("Stream Cipher supports the Standalone and CBC modes only.")

        if algorithm == "S-AES" and mode == "STANDALONE":
            bits = ""
            for line in ciphertext_display.splitlines():
                stripped = line.strip()
                if stripped.lower().startswith("binary:"):
                    bits = clean_binary_string(stripped.split(":", 1)[1])
                    break
            if not bits:
                bits = clean_binary_string(ciphertext_display)
            if not bits:
                raise ValueError("S-AES standalone ciphertext must contain valid bits.")
            plaintext_bits = CryptoService.decrypt_saes(bits, key_bits)
            return CryptoService._format_bits_decryption_output(plaintext_bits)

        engine = BlockModeEngine(key_bits)
        ciphertext_blocks, tag_bits = CryptoService._extract_hex_blocks_and_tag(ciphertext_display)
        if not ciphertext_blocks:
            raise ValueError("Ciphertext output must contain hexadecimal block values.")

        if mode == "ECB":
            decrypted = engine.ecb_decrypt(ciphertext_blocks)
        elif mode == "CBC":
            decrypted = engine.cbc_decrypt(ciphertext_blocks, iv_nonce_bits)
        elif mode == "CTR":
            decrypted = engine.ctr_decrypt(ciphertext_blocks, iv_nonce_bits)
        elif mode == "CFB":
            decrypted = engine.cfb_decrypt(ciphertext_blocks, iv_nonce_bits)
        elif mode == "OFB":
            decrypted = engine.ofb_decrypt(ciphertext_blocks, iv_nonce_bits)
        elif mode == "GCM":
            if tag_bits is None:
                raise ValueError("GCM ciphertext must include its tag, e.g. 'A1B2 C3D4 | tag=1F2E'.")
            decrypted, verified = engine.gcm_decrypt(ciphertext_blocks, iv_nonce_bits, tag_bits)
            if not verified:
                raise ValueError("GCM tag verification failed: the ciphertext, tag, key or nonce was changed.")
        else:
            raise ValueError(f"Unsupported mode: {mode}")

        return CryptoService._format_text_decryption_output(decrypted)

    # ------------------------------------------------------------ other pages

    @staticmethod
    def compare_block_modes(plaintext: str, key_bits: str, iv_nonce_bits: str):
        engine = BlockModeEngine(key_bits)
        return engine.compare_all_modes(plaintext, iv_nonce_bits)

    @staticmethod
    def run_mitm_attack(plaintext_bits: str, ciphertext_bits: str):
        return MeetInTheMiddleAttack.search(plaintext_bits, ciphertext_bits)
