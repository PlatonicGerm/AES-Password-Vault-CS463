# Encrypted password vault using AES-128 in CBC mode.
#   DATA STRUCTURE:
#   SALT
#   IV
#   CIPHERTEXT

import json
import os
import struct
from typing import Any, Dict

from kdf import derive_key
from aes_core import AES128
from cbc import cbc_encrypt, cbc_decrypt


SALT_SIZE = 16
IV_SIZE = 16
KEY_LEN = 16
HEADER_LEN = SALT_SIZE + IV_SIZE

class VaultError(Exception):
    """Generic vault error. :("""


# --- Header packing/unpacking ---------------------------
# Header is going to be SALT + IV. Ciphertext follows after

def pack_header(salt, iv):
    """Create vault header: SALT | IV"""

    # ! = big-endian
    # 16s    → 16-byte string (SALT)
    # 16s    → 16-byte string (IV)
    return struct.pack("!16s16s", salt, iv)


def unpack_header(data):
    """Extract salt, iv from header."""

    salt, iv = struct.unpack("!16s16s", data[:(HEADER_LEN)])
    return salt, iv


# --- Encryption/decryption of vault data -------------

def encrypt_vault_data(master_password, vault_obj):
    plaintext = json.dumps(vault_obj, separators=(",", ":")).encode("utf-8")

    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)

    key = derive_key(master_password, salt, KEY_LEN)

    aes = AES128(key)
    ciphertext = cbc_encrypt(aes, plaintext, iv)

    header = pack_header(salt, iv)
    return header + ciphertext


def decrypt_vault_data(master_password, data):

    salt, iv = unpack_header(data[:HEADER_LEN])
    ciphertext = data[HEADER_LEN:]

    key = derive_key(master_password, salt, KEY_LEN)

    aes = AES128(key)
    plaintext = cbc_decrypt(aes, ciphertext, iv)

    obj = json.loads(plaintext.decode("utf-8"))
    return obj


# --- Vault Management ---------------------------------------------------------

def create_empty_vault():
    """Return a new empty vault structure."""
    return {
        "accounts": []  # Empty vault
    }


def load_vault(path, master_password):
    with open(path, "rb") as f:
        data = f.read()
    return decrypt_vault_data(master_password, data)


def save_vault(path, master_password, vault_obj):
    blob = encrypt_vault_data(master_password, vault_obj)
    with open(path, "wb") as f:
        f.write(blob)


# --- Self-test ----------------------------------------

if __name__ == "__main__":
    pw = "test-password"
    vault = create_empty_vault()
    vault["accounts"].append({
        "name": "TEST TEST TEST",
        "username": "PlatonicGerm",
        "password": "SuperSecureP@55word!",
        "notes": "Test entry"
    })

    blob = encrypt_vault_data(pw, vault)
    print(f"[OK!] Encrypted {len(blob)} bytes...")

    restored = decrypt_vault_data(pw, blob)
    print("[OK!] Restored:", restored)
