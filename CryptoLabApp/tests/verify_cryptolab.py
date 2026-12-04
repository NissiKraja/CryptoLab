"""Tests for the CryptoLab algorithms (no GUI needed).

Run from the CryptoLabApp folder with either:
    python -m pytest
    python tests/verify_cryptolab.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from algorithms.saes import SBOX, INV_SBOX, SimplifiedAES
from algorithms.stream_cipher import SimplifiedTrivium
from algorithms.block_modes import BlockModeEngine
from attacks.meet_in_the_middle import MeetInTheMiddleAttack
from services.crypto_service import CryptoService
from utils.bit_utils import (
    bits_to_hex,
    hex_to_bits,
    pkcs7_pad_bits,
    pkcs7_unpad_bits,
    text_to_bits,
    xor_bits,
)

KEY = '1010011100101010'
IV = '1100101010101010'


def test_saes_reference_example():
    p = hex_to_bits('A2E4', 16)
    k = hex_to_bits('CFA1', 16)
    saes = SimplifiedAES(k)
    assert [bits_to_hex(saes._state_to_bits(rk)) for rk in saes.round_keys] == ['CFA1', 'D879', 'B4CD', '3BF6']
    c, _ = saes.encrypt_block(p, True)
    assert bits_to_hex(c) == '3722'
    assert bits_to_hex(saes.decrypt_block(c)) == 'A2E4'


def test_saes_sbox_is_a_permutation_and_inverse_matches():
    assert sorted(SBOX) == list(range(16))
    assert all(INV_SBOX[SBOX[i]] == i for i in range(16))


def test_saes_decrypt_inverts_encrypt_for_every_block():
    saes = SimplifiedAES(KEY)
    for value in range(0, 1 << 16, 97):
        block = format(value, '016b')
        assert saes.decrypt_block(saes.encrypt_block(block)[0]) == block


def test_stream_cipher_symmetry():
    triv = SimplifiedTrivium('11001110', '01110111')
    msg = 'HELLO'
    enc = triv.encrypt_text(msg)
    assert triv.decrypt_bits_to_text(enc.ciphertext_bits) == msg


def test_stream_cipher_hex_keeps_leading_zeros():
    for key in ('00000001', '10101010', '11110000'):
        enc = SimplifiedTrivium('11001110', key).encrypt_text('Hi')
        assert len(enc.ciphertext_hex) == len(enc.ciphertext_bits) // 4
        assert enc.ciphertext_hex == bits_to_hex(enc.ciphertext_bits)


def test_stream_cipher_iv_changes_keystream():
    a = SimplifiedTrivium('00000000', '10101010').generate_keystream(64)
    b = SimplifiedTrivium('11111111', '10101010').generate_keystream(64)
    assert a != b


def test_pkcs7_padding_roundtrip_for_all_lengths():
    for n in range(0, 9):
        bits = text_to_bits('A' * n)
        padded = pkcs7_pad_bits(bits, 16)
        assert len(padded) % 16 == 0 and len(padded) > len(bits)
        assert pkcs7_unpad_bits(padded, 16) == bits


def test_block_modes_roundtrip():
    engine = BlockModeEngine(KEY)
    for plaintext in ('THIS IS A SECRET MESSAGE', 'odd', 'ab', '', 'ends with nul\x00'):
        blocks, _ = engine.ecb_encrypt(plaintext)
        assert engine.ecb_decrypt(blocks) == plaintext

        blocks, _ = engine.cbc_encrypt(plaintext, IV)
        assert engine.cbc_decrypt(blocks, IV) == plaintext

        blocks, _ = engine.ctr_encrypt(plaintext, IV)
        assert engine.ctr_decrypt(blocks, IV) == plaintext

        blocks, _ = engine.cfb_encrypt(plaintext, IV)
        assert engine.cfb_decrypt(blocks, IV) == plaintext

        blocks, _ = engine.ofb_encrypt(plaintext, IV)
        assert engine.ofb_decrypt(blocks, IV) == plaintext

        blocks, _, tag = engine.gcm_encrypt(plaintext, IV)
        recovered, verified = engine.gcm_decrypt(blocks, IV, tag)
        assert recovered == plaintext
        assert verified is True


def test_gcm_tag_detects_modification():
    engine = BlockModeEngine(KEY)
    blocks, _, tag = engine.gcm_encrypt('GCM demo', IV)
    tampered = blocks.copy()
    first = tampered[0]
    tampered[0] = ('1' if first[0] == '0' else '0') + first[1:]
    recovered, verified = engine.gcm_decrypt(tampered, IV, tag)
    assert verified is False
    assert recovered == ''


def test_gcm_tag_mask_is_not_reused_as_keystream():
    engine = BlockModeEngine(KEY)
    plaintext = 'HI'
    blocks, _, _ = engine.gcm_encrypt(plaintext, IV)
    first_keystream_block = xor_bits(blocks[0], text_to_bits(plaintext))
    tag_mask, _ = engine.cipher.encrypt_block(IV)
    assert first_keystream_block != tag_mask


def test_encryption_lab_decrypts_without_the_plaintext():
    for algorithm, mode in [('S-AES', m) for m in ('ECB', 'CBC', 'CTR', 'CFB', 'OFB', 'GCM')] + [
        ('Stream Cipher', 'STANDALONE'),
        ('Stream Cipher', 'CBC'),
    ]:
        for message in ('HELLO', 'HELLO!', 'Përshëndetje'):
            result = CryptoService.run_encryption_lab(message, KEY, algorithm, mode, IV)
            output = CryptoService.decrypt_encryption_lab(result.ciphertext_display, KEY, algorithm, mode, IV)
            assert output.splitlines()[0] == f'text: {message}', (algorithm, mode, message)


def test_stream_cbc_does_not_repeat_for_repeated_plaintext():
    blocks = CryptoService._stream_cbc_encrypt('AAAAAAAAAAAA', KEY, IV)
    assert len(set(blocks)) == len(blocks)


def test_mitm_finds_the_real_key_pair():
    k1, k2 = 0x3C, 0xA5
    plaintext = '1010101010101010'
    middle = MeetInTheMiddleAttack._encrypt_with_8bit_key(plaintext, k1)
    ciphertext = MeetInTheMiddleAttack._encrypt_with_8bit_key(middle, k2)
    result = MeetInTheMiddleAttack.search(plaintext, ciphertext)
    assert (format(k1, '08b'), format(k2, '08b')) in result.matches
    assert result.brute_force_complexity == '2^16 key pairs'


if __name__ == '__main__':
    tests = [obj for name, obj in list(globals().items()) if name.startswith('test_')]
    for test in tests:
        test()
        print(f'PASS: {test.__name__}')
