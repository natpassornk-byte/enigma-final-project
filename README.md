# Enigma Simulator — Phase 1

A text-based simulator of a three-rotor Enigma I (rotors I/II/III, reflector B, plugboard, historical double-stepping), written in Python with four cooperating classes: `Plugboard`, `Rotor`, `Reflector`, `EnigmaMachine`.

## Files

| File | What it is |
| --- | --- |
| `enigma.py` | Completed simulator (TODO 1–8), the submission copy of `enigma_starter_simplified.py` |
| `enigma_starter_simplified.py` | Same code under the starter name, because the public tests and Phase 2 import this name |
| `classical_ciphers.py` | Part A: Caesar, fixed substitution and Vigenère (encrypt + decrypt) |
| `test_enigma_public_simplified.py` | Lecturer's public tests (unchanged) |
| `test_enigma_student.py` | My own 13 tests |

Answers to the handout questions (Parts A–D) are submitted separately as a link to the answered handout.

## Requirements

Python 3.10 or newer. Standard library only, nothing to install.

## How to run

Interactive simulator:

```
python enigma.py
```

Example session:

```
Starting windows [AAA]: AAA
Plugboard pairs (e.g. AB CD):
Message: HELLOWORLD
Output: ILBDAAMTAZ
Final windows: AAK
```

To decrypt, run the program again with the **same** starting windows and plugboard pairs and type the ciphertext.

Classical cipher demo:

```
python classical_ciphers.py
```

## How to test

```
python -m unittest -v test_enigma_public_simplified.py test_enigma_student.py
python -m doctest -v enigma.py
python -m doctest -v classical_ciphers.py
```

Result: all 22 unit tests pass (9 public + 13 mine) and all doctests pass.

My tests cover invalid plugboard pairs, rotor-position validation, forward/backward inversion at every position, wrap-around and notches, invalid reflector wiring, double-stepping, dropping non-letters, the fresh-machine round trip, the reused-machine failure, no self-encryption, invalid machine settings, and the classical ciphers.

## Limitations

- All ring settings are fixed at A; there is no ring-setting option.
- Only rotors I, II, III and reflector B are available (no four-rotor naval M4).
- Input is uppercased and every character outside A–Z is discarded, and rotors step only for letters. Spaces and punctuation are not kept in the output.
- At most 10 plugboard pairs.
- No GUI, no historical message-key procedure, and no codebreaking in Phase 1 (that is Phase 2).
- This is an educational model of a historical cipher, not secure modern encryption.
