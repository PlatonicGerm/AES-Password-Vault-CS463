# Reference NIST SP 800-38A for CBC mode!
# Primarily section 6.2

from aes_core import AES128


# --- Padding -----------------------------------------------

def pkcs7_pad(data, block_size = 16):
    """
    Apply PKCS#7 padding.
    Every block must be exactly block_size bytes!
    padding always adds at least one byte
    """

    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data, block_size = 16):
    """
    Remove PKCS#7 padding.
    """

    pad_len = data[-1]
    return data[:-pad_len]


# --- CBC Mode Encryption -------------------------------------------

def _xor_bytes(a, b):
    """XOR two equal-length byte strings."""
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_encrypt(aes, plaintext, iv):
    """
    Encrypt arbitrary-length plaintext in CBC mode
    Returns ciphertext as C1 || C2 || ... and so on...
    """

    # Pad plaintext to block boundaries
    padded = pkcs7_pad(plaintext, 16)

    ciphertext_blocks = []
    prev = iv

    # Process each 16-byte block
    for i in range(0, len(padded), 16):
        block = padded[i : i + 16]
        xored = _xor_bytes(block, prev)
        ct = aes.encrypt_block(xored)
        ciphertext_blocks.append(ct)
        prev = ct  # CBC chaining

    return b"".join(ciphertext_blocks)


# --- CBC Mode Decryption ---------------------------------------------------------

def cbc_decrypt(aes, ciphertext, iv):
    """
    Decrypt CBC-mode ciphertext
    Returns the raw decrypted plaintext (after unpadding).
    """

    plaintext_blocks = []
    prev = iv

    # Process each 16-byte block
    for i in range(0, len(ciphertext), 16):
        ct = ciphertext[i : i + 16]
        decrypted = aes.decrypt_block(ct)
        pt = _xor_bytes(decrypted, prev)
        plaintext_blocks.append(pt)
        prev = ct  # CBC chaining

    padded = b"".join(plaintext_blocks)

    # Remove padding
    return pkcs7_unpad(padded)


# --- Self-Test ---------------------------------------------------------

def _self_test():
    """
    Test CBC-mode encryption and decryption.
    Values taken from NIST SP 800-38A Section F.2.1.
    """
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    msg =bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    aes = AES128(key)
    ct = cbc_encrypt(aes, msg, iv)
    pt = cbc_decrypt(aes, ct, iv)

    print(f"msg:        {msg.hex()}")
    print(f"ciphertext: {ct.hex()}")  # This is going to return 16 bytes of ct + 16 bytes of padding!
    print(f"plaintext:  {pt.hex()}")

    expected_c1 = bytes.fromhex("7649abac8119b246cee98e9b12e9197d")
    first_block = ct[:16] # Compare ct without padding.

    assert first_block == expected_c1, (
        "[FAIL!]CBC test FAILED!\n"
        f"Expected: {expected_c1.hex()}\n"
        f"Got     : {first_block.hex()}"
    )

    print("[OK!] CBC self-test PASSED!")

if __name__ == "__main__":
    _self_test()
