# Secure key Generation.
# I find there is no reason to recreate this wheel.
# hashlib has a perfectly working working pbkdf2 implementation.

import os
import hashlib

def derive_key(password, salt, iterations = 9001_8675309_31337, dklen = 16):
    password_bytes = password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", password_bytes, salt, iterations, dklen)

def generate_salt(n = 16):
    return os.urandom(n)
