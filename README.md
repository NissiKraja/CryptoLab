# CryptoLab

![Python](https://img.shields.io/badge/Python-3.10%2B-blue) ![GUI](https://img.shields.io/badge/GUI-Tkinter-informational) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Author:** Enis Kraja

CryptoLab is an interactive desktop app for learning symmetric cryptography by experimenting with it. It implements a Simplified AES block cipher, a Trivium-style stream cipher, six block-cipher modes of operation (including a GCM-style authenticated mode), and a meet-in-the-middle attack on double encryption. Each part comes with step-by-step views and animations.

Everything is written from scratch in pure Python using only the standard library.

## Features

| Module | What it does |
|---|---|
| **Encryption Lab** | Encrypt and decrypt text with S-AES or the stream cipher in Standalone, ECB, CBC, CTR, CFB, OFB or GCM mode. Decryption only needs the ciphertext, key and IV. |
| **Block Modes** | Encrypts the same message in all six modes side by side, so ECB's repeating patterns are easy to see next to the chained and counter modes. |
| **S-AES** | Encrypts one 16-bit block and shows every round: round keys, SubNibbles, ShiftRows, MixColumns and AddRoundKey. |
| **Stream Cipher** | Generates the keystream from an 8-bit key and an 8-bit IV with two nonlinear shift registers (11 and 15 bits), then XORs it with the plaintext. |
| **Attacks** | Meet-in-the-middle key search on double S-AES. It needs 2 × 2⁸ cipher operations instead of 2¹⁶ brute-force key pairs. |
| **Performance** | Small benchmarks of the cipher, the stream cipher and the mode engine. |
| **Educational Animations** | Step-by-step animated windows for S-AES and a 4-bit LFSR stream cipher. |

## Getting started

Requires Python 3.10 or newer with Tkinter. Tkinter is included with the standard Python installers for Windows and macOS. On Debian or Ubuntu, install it with `sudo apt install python3-tk`.

```bash
cd CryptoLabApp
python app.py
```

### Running the tests

The algorithms are tested without the GUI. There are 13 tests, including known-answer vectors, round trips for every mode, tamper detection for GCM and a check that the meet-in-the-middle attack recovers a planted key pair. They also run on GitHub Actions on Python 3.10, 3.12 and 3.13.

```bash
cd CryptoLabApp
pip install -r requirements-dev.txt
python -m pytest -v
```

## Design notes

**S-AES (`algorithms/saes.py`).** A three-round Simplified AES with a 16-bit block and key. The state is a 2×2 matrix of nibbles stored in column-major order. MixColumns uses the matrix `[[1,1],[1,2]]` over GF(2⁴) with the polynomial `x⁴ + x + 1`, and its inverse `[[F,E],[E,E]]`. The key schedule produces four round keys. Reference vector: plaintext `A2E4` with key `CFA1` gives ciphertext `3722`.

**Modes of operation (`algorithms/block_modes.py`).**
- Plaintext uses PKCS#7-style byte padding, so the ciphertext records its own padding length.
- CTR uses `nonce, nonce+1, …` as counter blocks.
- The GCM-style mode authenticates the ciphertext with a GHASH-like chain in GF(2¹⁶) (`x¹⁶ + x¹² + x³ + x + 1`, irreducible) with `H = E_k(0)`. The tag is masked with `E_k(CTR0)`, and the data is encrypted from `CTR0 + 1`, so the tag mask is never reused as keystream.
- During decryption the tag is checked before any plaintext is returned.

**Stream cipher (`algorithms/stream_cipher.py`).** A small Trivium-style generator. The IV loads register A (11 bits), the key loads register B (15 bits), and AND gates add nonlinearity to the output and feedback. The key and the IV are independent inputs. In CBC mode the keystream runs continuously across blocks.

**Meet-in-the-middle (`attacks/meet_in_the_middle.py`).** Double encryption `C = E_k2(E_k1(P))` with two 8-bit keys. The attack stores every `E_k1(P)` in a table, then looks up every `D_k2(C)`. Each match is a candidate key pair.

**Animations.** `saes_animation.py` animates the textbook two-round S-AES (known answer: `6F6B` with key `A73B` gives `0738`), which is the standard teaching version. The S-AES page uses the three-round variant above, so their outputs differ. `stream_cipher_animation.py` uses a 4-bit LFSR with the primitive polynomial `x⁴ + x + 1`, so every non-zero seed runs through all 15 states.

## Project structure

```text
.
├── CryptoLabApp/
│   ├── app.py                      entry point
│   ├── theme.py                    colours and fonts
│   ├── algorithms/                 S-AES, stream cipher, modes of operation
│   ├── attacks/                    meet-in-the-middle attack
│   ├── services/                   connects the GUI to the algorithms
│   ├── ui/                         Tkinter pages
│   ├── utils/                      bit strings, padding, GF(2^4) and GF(2^n) arithmetic
│   ├── saes_animation.py           S-AES animation window
│   ├── stream_cipher_animation.py  stream cipher animation window
│   └── tests/                      pytest suite
├── CryptoLab_App_Report.pdf        walkthrough of every screen
├── CryptoLabPresentation.pptx      project presentation
└── .github/workflows/tests.yml     CI
```

## Scope

CryptoLab is a teaching tool. The ciphers use 16-bit blocks and 8- or 16-bit keys so that every intermediate value can be shown and checked by hand. That also means any key can be brute-forced in moments, so nothing here is meant to protect real data.
