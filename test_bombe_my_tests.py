"""My own extra tests for Phase 2 (written in addition to the 8 public tests).

Run: python -m unittest -v test_bombe_my_tests.py

These use the public practice fixture or messages I encrypt myself,
NOT the two graded intercepts.
"""
import unittest
from bombe_starter_simplified import (
    crib_alignments, CribMenu, BombeSimulator, CandidateChecker,
)
from enigma_starter_simplified import make_machine

PUBLIC_PLAINTEXT = 'CRYPTOGRAPHYANDCODING'
PUBLIC_CIPHERTEXT = 'ICXMSKDITVZQCTWTMBOYI'
ORDER = ('I', 'II', 'III')


class TestMyBombe(unittest.TestCase):

    def test_my_01_crib_edge_cases(self):
        # A crib longer than the ciphertext cannot fit anywhere.
        self.assertEqual(crib_alignments('ABC', 'ABCD'), [])
        # Every position collides, so no offset is allowed.
        self.assertEqual(crib_alignments('AAAA', 'A'), [])
        # CribMenu must refuse an offset that has a self-encryption collision.
        with self.assertRaises(ValueError):
            CribMenu('QAXD', 'AB', 1)      # 'A' would sit on top of 'A'

    def test_my_02_degree_counts_repeated_letters_and_ties(self):
        # Edges: (0,A,X) (1,B,X) (2,A,Y)  ->  A=2, X=2, B=1, Y=1
        menu = CribMenu('XXY', 'ABA', 0)
        self.assertEqual(menu.degrees(), {'A': 2, 'B': 1, 'X': 2, 'Y': 1})
        # A and X tie on 2 edges; the alphabetically first letter wins.
        self.assertEqual(menu.suggested_test_letter(), 'A')

    def test_my_03_too_many_pairs_is_rejected(self):
        # The correct hypothesis needs 3 pairs (AZ, BY, CM).
        attack = BombeSimulator(PUBLIC_CIPHERTEXT, PUBLIC_PLAINTEXT)
        info = attack.propagate(attack.menu(0), ORDER, 'ABC', 'C', 'M', max_pairs=3)
        self.assertEqual(len(info['pairs']), 3)
        # Allowing only 2 pairs must raise ValueError.
        with self.assertRaises(ValueError):
            attack.propagate(attack.menu(0), ORDER, 'ABC', 'C', 'M', max_pairs=2)

    def test_my_04_short_crib_gives_several_matches(self):
        # With a very short crib, many rotor windows fit by coincidence,
        # so search_no_plugboard must return ALL of them, not just one.
        ciphertext = make_machine(positions='ABC').process_text('HELLOWORLD')
        attack = BombeSimulator(ciphertext, 'HE')
        matches = attack.search_no_plugboard(orders=[ORDER], offsets=[0])
        self.assertIn((ORDER, 'ABC', 0), matches)
        self.assertGreater(len(matches), 1)

    def test_my_05_partial_stop_is_not_a_full_key(self):
        checker = CandidateChecker(PUBLIC_CIPHERTEXT, PUBLIC_PLAINTEXT, 0)
        # Only one of the three pairs: the crib should NOT fully match.
        partial = checker.check(ORDER, 'ABC', ('CM',))
        self.assertFalse(partial['matches_crib'])
        # All three pairs: the full plaintext comes back.
        full = checker.check(ORDER, 'ABC', ('AZ', 'BY', 'CM'))
        self.assertTrue(full['matches_crib'])
        self.assertEqual(full['plaintext'], PUBLIC_PLAINTEXT)


if __name__ == '__main__':
    unittest.main()