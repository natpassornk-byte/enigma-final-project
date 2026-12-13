"""Phase 1, Part A: classical ciphers (Caesar, substitution, Vigenere).

Convention used in this file (same as the handout):
    * A=0, B=1, ..., Z=25
    * letters are uppercased
    * spaces, digits and punctuation are kept as they are and do NOT use
      up a shift or a keyword letter

Run the examples:
    python -m doctest -v classical_ciphers.py
"""

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _shift_letter(letter, shift):
    """Shift one uppercase letter by ``shift`` places (wraps around Z->A)."""
    return ALPHABET[(ALPHABET.index(letter) + shift) % 26]


# ---------------------------------------------------------------- A1 Caesar
def caesar_encrypt(message, shift):
    """Encrypt with one constant shift. Nonletters are kept unchanged.

    >>> caesar_encrypt("HELLO", 3)
    'KHOOR'
    >>> caesar_encrypt("Hello, World!", 3)
    'KHOOR, ZRUOG!'
    >>> caesar_encrypt("HELLO", 26)      # A1.2: shift 26 changes nothing
    'HELLO'
    >>> caesar_encrypt("XYZ", 3)         # wraps around
    'ABC'
    """
    result = []
    for char in message.upper():
        if char in ALPHABET:
            result.append(_shift_letter(char, shift))
        else:
            result.append(char)
    return "".join(result)


def caesar_decrypt(message, shift):
    """Undo caesar_encrypt by shifting the other way.

    >>> caesar_decrypt("KHOOR", 3)
    'HELLO'
    """
    return caesar_encrypt(message, -shift)


def caesar_brute_force(ciphertext):
    """Return all 26 possible decryptions (A1.3: only 26 keys to try).

    >>> "HELLO" in caesar_brute_force("KHOOR")
    True
    >>> len(caesar_brute_force("KHOOR"))
    26
    """
    return [caesar_decrypt(ciphertext, k) for k in range(26)]


# ------------------------------------------------------ A2 Fixed substitution
def _check_alphabet(cipher_alphabet):
    cipher_alphabet = cipher_alphabet.upper()
    if sorted(cipher_alphabet) != list(ALPHABET):
        raise ValueError("Cipher alphabet must be a permutation of A-Z")
    return cipher_alphabet


def substitute(message, cipher_alphabet):
    """Encrypt with a fixed substitution alphabet (plain A..Z -> cipher).

    >>> substitute("HELLO", "QWERTYUIOPASDFGHJKLZXCVBNM")
    'ITSSG'
    >>> substitute("HI!", "QWERTYUIOPASDFGHJKLZXCVBNM")
    'IO!'
    >>> substitute("A", "AABCDEFGHIJKLMNOPQRSTUVWXY")
    Traceback (most recent call last):
    ...
    ValueError: Cipher alphabet must be a permutation of A-Z
    """
    cipher_alphabet = _check_alphabet(cipher_alphabet)
    result = []
    for char in message.upper():
        if char in ALPHABET:
            result.append(cipher_alphabet[ALPHABET.index(char)])
        else:
            result.append(char)
    return "".join(result)


def inverse_alphabet(cipher_alphabet):
    """Build the decryption alphabet (cipher letter -> plain letter).

    >>> inverse_alphabet("QWERTYUIOPASDFGHJKLZXCVBNM")[:5]
    'KXVMC'
    """
    cipher_alphabet = _check_alphabet(cipher_alphabet)
    inverse = [""] * 26
    for plain_index, cipher_letter in enumerate(cipher_alphabet):
        inverse[ALPHABET.index(cipher_letter)] = ALPHABET[plain_index]
    return "".join(inverse)


def unsubstitute(ciphertext, cipher_alphabet):
    """Decrypt a fixed substitution.

    >>> unsubstitute("ITSSG", "QWERTYUIOPASDFGHJKLZXCVBNM")
    'HELLO'
    """
    return substitute(ciphertext, inverse_alphabet(cipher_alphabet))


# --------------------------------------------------------------- A3 Vigenere
def _key_shifts(key):
    key = "".join(c for c in key.upper() if c in ALPHABET)
    if not key:
        raise ValueError("Key must contain at least one letter")
    return [ALPHABET.index(c) for c in key]


def _vigenere(message, key, direction):
    shifts = _key_shifts(key)
    result = []
    k = 0  # keyword position: advances ONLY on letters
    for char in message.upper():
        if char in ALPHABET:
            result.append(_shift_letter(char, direction * shifts[k % len(shifts)]))
            k += 1
        else:
            result.append(char)
    return "".join(result)


def vigenere_encrypt(message, key):
    """Encrypt with repeating keyword shifts.

    >>> vigenere_encrypt("HELLO", "KEY")
    'RIJVS'
    >>> vigenere_encrypt("HEL LO", "KEY")    # the space does not use a key letter
    'RIJ VS'
    """
    return _vigenere(message, key, +1)


def vigenere_decrypt(ciphertext, key):
    """Decrypt a Vigenere ciphertext.

    >>> vigenere_decrypt("RIJVS", "KEY")
    'HELLO'
    >>> vigenere_decrypt(vigenere_encrypt("ATTACK AT DAWN", "LEMON"), "LEMON")
    'ATTACK AT DAWN'
    """
    return _vigenere(ciphertext, key, -1)


if __name__ == "__main__":
    print("Caesar  HELLO, 3     ->", caesar_encrypt("HELLO", 3))
    print("Subst.  HELLO        ->", substitute("HELLO", "QWERTYUIOPASDFGHJKLZXCVBNM"))
    print("Vigenere HELLO, KEY  ->", vigenere_encrypt("HELLO", "KEY"))
