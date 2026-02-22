# Manual AES implementation: key schedule + encrypt/decrypt (single 16-byte block)
# Reference FIPS-197!

# --- AES constants -----------------------------------------------------------

# Rijndael S-box (forward)
S_BOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
    0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0,
    0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC,
    0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A,
    0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0,
    0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B,
    0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85,
    0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5,
    0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17,
    0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88,
    0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C,
    0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9,
    0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6,
    0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E,
    0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94,
    0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68,
    0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

# Inverse Rijndael S-box (for decryption)
INV_S_BOX = [
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38,
    0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87,
    0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D,
    0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2,
    0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16,
    0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA,
    0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A,
    0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02,
    0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA,
    0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85,
    0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89,
    0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20,
    0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31,
    0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D,
    0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0,
    0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26,
    0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
]

# Round constants for AES-128 key expansion
RCON = [
    0x00,  # Rcon[0] unused
    0x01, 0x02, 0x04, 0x08,
    0x10, 0x20, 0x40, 0x80,
    0x1B, 0x36,
]


# --- State representation - Section 3.4 -------------------------------------------

def bytes_to_state(block):
    """
    Convert 16-byte block -> 4x4 state matrix in AES column-major order.
    state[row][col] where row, col in 0..3.
    """

    state = [[0] * 4 for _ in range(4)]
    for col in range(4):
        for row in range(4):
            state[row][col] = block[4 * col + row]
    return state


def state_to_bytes(state):
    """
    Convert 4x4 state matrix -> 16-byte block in AES column-major order.
    """

    out = bytearray(16)
    for col in range(4):
        for row in range(4):
            out[4 * col + row] = state[row][col] & 0xFF
    return bytes(out)


# --- Core AES round transformations (encryption) ----------------------------

# Section 5.1.1
def sub_bytes(state):
    """Apply S-box substitution to each byte of the state."""

    for r in range(4):
        for c in range(4):
            state[r][c] = S_BOX[state[r][c]]

# Section 5.1.2
def shift_rows(state):
    """
    Cyclically shift rows to the left:
    """
    # Row 0 stays the same

    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]

# Section 4.2.1
def xtime(x):
    """
    Multiply by x in GF(2^8) with AES modulus x^8 + x^4 + x^3 + x + 1 (0x11B).
    """
    x <<= 1
    if x & 0x100:
        x ^= 0x11B
    return x & 0xFF


def mul_by_2(x):
    return xtime(x)


def mul_by_3(x):
    return xtime(x) ^ x

# Section 5.1.3
def mix_columns(state):

    for c in range(4):
        a0 = state[0][c]
        a1 = state[1][c]
        a2 = state[2][c]
        a3 = state[3][c]

        state[0][c] = mul_by_2(a0) ^ mul_by_3(a1) ^ a2 ^ a3
        state[1][c] = a0 ^ mul_by_2(a1) ^ mul_by_3(a2) ^ a3
        state[2][c] = a0 ^ a1 ^ mul_by_2(a2) ^ mul_by_3(a3)
        state[3][c] = mul_by_3(a0) ^ a1 ^ a2 ^ mul_by_2(a3)

# Section 5.1.4
def add_round_key(state, round_key):
    """
    XOR the state with a 16-byte round key
    """

    for c in range(4):
        for r in range(4):
            state[r][c] ^= round_key[4 * c + r]


# --- Inverse AES round transformations (decryption) -------------------------

# Section 5.3.2
def inv_sub_bytes(state):
    """Apply inverse S-box substitution to each byte of the state."""

    for r in range(4):
        for c in range(4):
            state[r][c] = INV_S_BOX[state[r][c]]

# Section 5.3.1
def inv_shift_rows(state):
    """
    Inverse of ShiftRows: cyclically shift rows to the right.
    """

    # Row 0 stays the same
    state[1] = state[1][-1:] + state[1][:-1]
    state[2] = state[2][-2:] + state[2][:-2]
    state[3] = state[3][-3:] + state[3][:-3]

# Section 5.3.3
def mul_by_9(x):
    # 9 * x = (2^3 * x) XOR x
    x2 = xtime(x)           # 2x
    x4 = xtime(x2)          # 4x
    x8 = xtime(x4)          # 8x
    return x8 ^ x


def mul_by_11(x):
    # 11 * x = (8x) XOR (2x) XOR x
    x2 = xtime(x)
    x4 = xtime(x2)
    x8 = xtime(x4)
    return x8 ^ x2 ^ x


def mul_by_13(x):
    # 13 * x = (8x) XOR (4x) XOR x
    x2 = xtime(x)
    x4 = xtime(x2)
    x8 = xtime(x4)
    return x8 ^ x4 ^ x


def mul_by_14(x):
    # 14 * x = (8x) XOR (4x) XOR (2x)
    x2 = xtime(x)
    x4 = xtime(x2)
    x8 = xtime(x4)
    return x8 ^ x4 ^ x2

def inv_mix_columns(state):
    """
    Inverse MixColumns step
    """
    for c in range(4):
        a0 = state[0][c]
        a1 = state[1][c]
        a2 = state[2][c]
        a3 = state[3][c]

        state[0][c] = mul_by_14(a0) ^ mul_by_11(a1) ^ mul_by_13(a2) ^ mul_by_9(a3)
        state[1][c] = mul_by_9(a0) ^ mul_by_14(a1) ^ mul_by_11(a2) ^ mul_by_13(a3)
        state[2][c] = mul_by_13(a0) ^ mul_by_9(a1) ^ mul_by_14(a2) ^ mul_by_11(a3)
        state[3][c] = mul_by_11(a0) ^ mul_by_13(a1) ^ mul_by_9(a2) ^ mul_by_14(a3)


# --- Key expansion - Section 5.2 -------------------------------------------

def rot_word(word):
    """Rotate a 4-byte word left by one byte."""
    return word[1:] + word[:1]


def sub_word(word):
    """Apply S-box to each byte in a 4-byte word."""
    return [S_BOX[b] for b in word]


def key_expansion_128(key):
    """
    Expand a 16-byte AES-128 key into 11 round keys (each 16 bytes).
    Returns a list of 11 round keys.
    """

    Nk = 4   # number of 32-bit words in the key
    Nb = 4   # block size in words
    Nr = 10  # number of rounds

    # Each word is 4 bytes; we need Nb*(Nr+1) = 4*11 = 44 words
    words = []

    # Initial key -> first 4 words
    for i in range(Nk):
        words.append([key[4 * i + 0], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]])

    # Generate remaining words
    for i in range(Nk, Nb * (Nr + 1)):
        temp = words[i - 1].copy()
        if i % Nk == 0:
            temp = sub_word(rot_word(temp))
            temp[0] ^= RCON[i // Nk]
        new_word = [
            words[i - Nk][0] ^ temp[0],
            words[i - Nk][1] ^ temp[1],
            words[i - Nk][2] ^ temp[2],
            words[i - Nk][3] ^ temp[3],
        ]
        words.append(new_word)

    # Group words into round keys (4 words per round key)
    round_keys = []
    for r in range(Nr + 1):
        rk_bytes = bytearray(16)
        for c in range(Nb):
            w = words[r * Nb + c]
            for row in range(4):
                rk_bytes[4 * c + row] = w[row]
        round_keys.append(bytes(rk_bytes))

    return round_keys


# --- AES-128 class - Section 5ish----------------------------------------------------------

class AES128:
    """
    AES-128 block cipher implementation for a single 16-byte block.
    """

    def __init__(self, key):
        self._round_keys = key_expansion_128(key)

    def encrypt_block(self, block):
        """
        Encrypt a single 16-byte block.
        """

        state = bytes_to_state(block)

        # Initial AddRoundKey
        add_round_key(state, self._round_keys[0])

        # 9 main rounds
        for rnd in range(1, 10):
            sub_bytes(state)
            shift_rows(state)
            mix_columns(state)
            add_round_key(state, self._round_keys[rnd])

        # Final round (no MixColumns)
        sub_bytes(state)
        shift_rows(state)
        add_round_key(state, self._round_keys[10])

        return state_to_bytes(state)

    def decrypt_block(self, block):
        """
        Decrypt a single 16-byte block.
        """

        state = bytes_to_state(block)

        # Initial AddRoundKey with last round key
        add_round_key(state, self._round_keys[10])

        # 9 main inverse rounds
        for rnd in range(9, 0, -1):
            inv_shift_rows(state)
            inv_sub_bytes(state)
            add_round_key(state, self._round_keys[rnd])
            inv_mix_columns(state)

        # Final round (no InvMixColumns)
        inv_shift_rows(state)
        inv_sub_bytes(state)
        add_round_key(state, self._round_keys[0])

        return state_to_bytes(state)


# --- Simple self-test using NIST AES-128 example ---------------------------

def _self_test():
    """
    Run a basic known-answer test from FIPS-197 for AES-128
    """
    # Values from C.1
    key_hex = "000102030405060708090a0b0c0d0e0f"
    pt_hex = "00112233445566778899aabbccddeeff"
    ct_expected_hex = "69c4e0d86a7b0430d8cdb78070b4c55a"

    key = bytes.fromhex(key_hex)
    pt = bytes.fromhex(pt_hex)
    expected_ct = bytes.fromhex(ct_expected_hex)

    # Encryption test
    cipher = AES128(key)
    ct = cipher.encrypt_block(pt)
    print("Key:       ", key_hex)
    print("Plaintext: ", pt_hex)
    print("Ciphertext:", ct.hex())
    print("Expected:  ", ct_expected_hex)
    assert ct == expected_ct, "AES-128 encryption self-test FAILED"

    # Decryption test
    dec = cipher.decrypt_block(ct)
    print("Decrypted: ", dec.hex())
    assert dec == pt, "AES-128 decryption self-test FAILED"

    print("[OK!] AES-128 encrypt/decrypt self-test PASSED")


if __name__ == "__main__":
    _self_test()
