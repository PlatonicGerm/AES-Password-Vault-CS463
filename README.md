# AES-Password-Vault-CS463
CS463 final project demonstrating a manually implemented AES-128 encryption scheme for a password vault.

## ⚠️ Disclaimer

This project is an **academic proof of concept (PoC)** created to demonstrate the inner workings of cryptographic systems.

> 🚫 **DO NOT use this code in production.**

While this project implements real cryptographic algorithms, it **does not provide full production-grade security guarantees**, such as:

* Authenticated encryption (e.g., AES-GCM)
* Side-channel resistance
* Secure memory handling
* Comprehensive integrity protections

This project is intended strictly for **learning and demonstration purposes**.

---

## 📚 Project Overview

This project implements a **password vault** from the ground up using:

* **AES-128 encryption (manual implementation)**
* **CBC (Cipher Block Chaining) mode**
* **PKCS#7 padding**
* **PBKDF2 key derivation**
* **SQLite / JSON-based encrypted storage**
* **Command-line interface (CLI)**

The goal is to **demonstrate how cryptographic systems work internally**, rather than relying on high-level libraries.

---

## 🧱 Project Structure

```
Password Vault/
├── aes_core.py     # AES-128 block cipher implementation
├── cbc.py          # CBC mode + padding
├── kdf.py          # Key derivation (PBKDF2)
├── vault.py        # Encrypted vault logic
├── pass_vault.py   # CLI interface
```

---

## 🔐 Cryptographic Design

### 1. AES Implementation (`aes_core.py`)

* Manual implementation of **AES-128**
* Includes:

  * SubBytes (S-Box)
  * ShiftRows
  * MixColumns
  * AddRoundKey
  * Key expansion (Rijndael schedule)

> Based on **NIST FIPS-197**

This module operates on **single 16-byte blocks**.

---

### 2. CBC Mode (`cbc.py`)

Implements **Cipher Block Chaining (CBC)** mode.

#### Encryption Flow:

```
Plaintext Block ⊕ Previous Ciphertext → AES Encrypt → Ciphertext
```

#### Decryption Flow:

```
AES Decrypt → ⊕ Previous Ciphertext → Plaintext
```

#### Features:

* PKCS#7 padding
* Random IV per encryption
* Block chaining for multi-block data

> Based on **NIST SP 800-38A**

---

### 3. Key Derivation (`kdf.py`)

Derives a secure encryption key from a user password.

* Algorithm: **PBKDF2-HMAC-SHA256**
* Random **salt**
* High iteration count
* Configurable key length

```python
derive_key(password, salt, iterations, dklen)
```

Purpose:

* Protect against brute-force attacks
* Ensure unique keys even for identical passwords

---

### 4. Vault Format (`vault.py`)

Encrypted vault file structure:

```
[SALT (16 bytes)] [IV (16 bytes)] [CIPHERTEXT (variable)]
```

### Encryption Process:

1. Generate random **salt**
2. Derive key from password
3. Generate random **IV**
4. Serialize vault data (JSON)
5. Encrypt using AES-CBC
6. Store: `salt || iv || ciphertext`

---

### Decryption Process:

1. Extract **salt + IV**
2. Derive key using password
3. Decrypt ciphertext
4. Remove padding
5. Parse JSON

---

### Data Representation

Vault contents are stored as JSON:

```json
{
    "example.com": {
        "username": "user123",
        "password": "supersecret"
    }
}
```

---

### 5. CLI Interface (`pass_vault.py`)

Provides a user-friendly command-line interface.

#### Features:

* Create new vault
* Unlock existing vault
* Add entries
* Retrieve entries
* Save encrypted vault

#### Example Usage:

```bash
python pass_vault.py create vault.dat
python pass_vault.py add vault.dat
python pass_vault.py get vault.dat example.com
```

Passwords are securely entered using:

```python
getpass.getpass()
```

---

## 🔄 End-to-End Workflow

### 🔑 Vault Creation

1. User creates vault
2. Password is entered
3. Salt is generated
4. Key is derived
5. Empty vault is encrypted and saved

---

### 🔐 Adding an Entry

1. Vault is loaded
2. User authenticates with password
3. Vault is decrypted
4. Entry is added
5. Vault is re-encrypted and saved

---

### 🔓 Reading an Entry

1. Vault is loaded
2. Password is entered
3. Key is derived
4. Vault is decrypted
5. Entry is displayed

---

## 🛡️ Security Considerations

This project demonstrates important concepts, but has limitations:

### ✅ Implemented

* AES-128 encryption
* CBC mode
* Random IVs
* PBKDF2 key derivation
* Salted passwords

### ⚠️ Not Implemented

* Authentication (no HMAC / AEAD)
* Integrity verification
* Secure memory wiping
* Timing attack protections
* File tamper detection

---

## 🔍 Educational Goals

This project was built to:

* Understand **how AES works internally**
* Implement **block cipher modes**
* Learn **key derivation principles**
* Explore **secure storage design**
* Bridge theory → practical implementation

---

## 📖 References

* NIST FIPS-197 — Advanced Encryption Standard (AES)
* NIST SP 800-38A — Block Cipher Modes of Operation
* Python `hashlib` documentation (PBKDF2)
