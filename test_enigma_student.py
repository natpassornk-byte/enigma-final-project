"""My own tests for the Phase 1 Enigma simulator (in addition to the public tests).

Run:
    python -m unittest -v test_enigma_student.py

Every test builds its OWN fresh objects, so the tests are independent and
can run in any order.
"""
import unittest

from enigma import (
    ALPHABET, REFLECTOR_B, ROTOR_SPECS,
    Plugboard, Rotor, Reflector, make_machine,
)
from classical_ciphers import (
    caesar_encrypt, caesar_decrypt, substitute, unsubstitute,
    vigenere_encrypt, vigenere_decrypt,
)

ROTOR_I = "EKMFLGDQVZNTOWYHXUSPAIBRCJ"


class TestPlugboard(unittest.TestCase):

    def test_01_invalid_plugboard_pairs_are_rejected(self):
        """Overlapping, self-paired, malformed and too many pairs raise ValueError."""
        bad_inputs = [
            ("AB", "BC"),          # B used twice
            ("AA",),               # letter paired with itself
            ("ABC",),              # not two letters
            ("A1",),               # not A-Z
            tuple(a + b for a, b in zip(ALPHABET[0:22:2], ALPHABET[1:22:2])),  # 11 pairs
        ]
        for pairs in bad_inputs:
            with self.subTest(pairs=pairs):
                with self.assertRaises(ValueError):
                    Plugboard(pairs)

    def test_02_plugboard_pairs_property_is_read_only(self):
        """pairs is a normalized tuple, so a caller cannot change the wiring."""
        board = Plugboard(("ba", "DC"))
        self.assertEqual(board.pairs, ("AB", "CD"))
        self.assertIsInstance(board.pairs, tuple)
        with self.assertRaises(AttributeError):
            board.pairs = ("EF",)


class TestRotorAndReflector(unittest.TestCase):

    def test_03_rotor_position_validation(self):
        """A valid letter (any case) sets the window; invalid input is rejected."""
        rotor = Rotor("I", ROTOR_I, notch="Q")
        rotor.position = "d"
        self.assertEqual(rotor.position, "D")
        for bad in ("", "AB", "1", "?"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    rotor.position = bad
        self.assertEqual(rotor.position, "D")  # unchanged after bad input

    def test_04_forward_backward_inverse_at_every_position(self):
        """backward(forward(x)) == x for all 26 positions of all 3 rotors."""
        for name, (wiring, notch) in ROTOR_SPECS.items():
            rotor = Rotor(name, wiring, notch)
            for pos in ALPHABET:
                rotor.position = pos
                for x in range(26):
                    self.assertEqual(rotor.backward(rotor.forward(x)), x,
                                     msg=f"rotor {name} at {pos}, x={x}")

    def test_05_advance_wraps_and_notches(self):
        """Z wraps to A; at_notch is True only at the turnover letter."""
        rotor = Rotor("III", *ROTOR_SPECS["III"], position="Z")
        rotor.advance()
        self.assertEqual(rotor.position, "A")
        rotor.position = "V"
        self.assertTrue(rotor.at_notch)
        rotor.advance()
        self.assertFalse(rotor.at_notch)

    def test_06_bad_reflector_wiring_is_rejected(self):
        """A reflector must be reciprocal and never map a letter to itself."""
        with self.assertRaises(ValueError):
            Reflector(ALPHABET)                       # every letter maps to itself
        with self.assertRaises(ValueError):
            Reflector("BCDEFGHIJKLMNOPQRSTUVWXYZA")   # not reciprocal
        self.assertEqual(Reflector(REFLECTOR_B).reflect(0), 24)  # A <-> Y


class TestMachine(unittest.TestCase):

    def test_07_double_step_in_the_middle_of_a_message(self):
        """ADU -> ADV -> AEW -> BFX -> BFY, also while encrypting text."""
        machine = make_machine(positions="ADU")
        seen = []
        for letter in "HELP":
            machine.encipher_letter(letter)
            seen.append(machine.positions)
        self.assertEqual(seen, ["ADV", "AEW", "BFX", "BFY"])

    def test_08_nonletters_are_dropped_and_do_not_step(self):
        """Spaces/digits/punctuation are removed and the rotors do not move for them."""
        plain = make_machine().process_text("HELLOWORLD")
        machine = make_machine()
        noisy = machine.process_text("hello, world! 123")
        self.assertEqual(noisy, plain)
        self.assertEqual(noisy, "ILBDAAMTAZ")
        self.assertEqual(machine.positions, "AAK")   # only 10 steps
        empty = make_machine()
        self.assertEqual(empty.process_text("!! 42 ??"), "")
        self.assertEqual(empty.positions, "AAA")

    def test_09_round_trip_with_plugboard_and_other_order(self):
        """Fresh machines with identical settings decrypt what was encrypted."""
        settings = dict(positions="MCK", pairs=("AB", "CD", "EF"), order=("III", "I", "II"))
        ciphertext = make_machine(**settings).process_text("ATTACK AT DAWN")
        self.assertEqual(make_machine(**settings).process_text(ciphertext), "ATTACKATDAWN")

    def test_10_reusing_a_machine_does_not_decrypt(self):
        """A machine that already moved is in a different state, so decryption fails."""
        machine = make_machine(positions="AAA")
        ciphertext = machine.process_text("ATTACKATDAWN")
        self.assertNotEqual(machine.process_text(ciphertext), "ATTACKATDAWN")

    def test_11_no_letter_encrypts_to_itself(self):
        """For many rotor states, output letter is never the input letter."""
        for start in ("AAA", "QEV", "ZZZ", "MCK"):
            for letter in ALPHABET:
                machine = make_machine(positions=start)
                self.assertNotEqual(machine.encipher_letter(letter), letter)

    def test_12_invalid_machine_settings(self):
        """Bad windows, repeated rotors and unknown rotor names raise ValueError."""
        for kwargs in (dict(positions="AA"), dict(positions="A1A"),
                       dict(order=("I", "I", "II")), dict(order=("I", "II", "IX"))):
            with self.subTest(**kwargs):
                with self.assertRaises(ValueError):
                    make_machine(**kwargs)


class TestClassicalCiphers(unittest.TestCase):

    def test_13_classical_ciphers_round_trip(self):
        """Caesar, substitution and Vigenere decrypt back to the plaintext."""
        alphabet = "QWERTYUIOPASDFGHJKLZXCVBNM"
        self.assertEqual(caesar_encrypt("HELLO", 3), "KHOOR")
        self.assertEqual(caesar_decrypt(caesar_encrypt("HI THERE", 7), 7), "HI THERE")
        self.assertEqual(unsubstitute(substitute("HELLO", alphabet), alphabet), "HELLO")
        self.assertEqual(vigenere_encrypt("HELLO", "KEY"), "RIJVS")
        self.assertEqual(vigenere_decrypt("RIJVS", "KEY"), "HELLO")


if __name__ == "__main__":
    unittest.main()
