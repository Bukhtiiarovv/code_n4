"""Доповнення PKCS#7, шифрування та розшифрування в режимі CBC, CBC-MAC та Encrypt-then-MAC."""

from __future__ import annotations

import hmac
import os
from .core import _process_block
from .keys import generate_subkeys

BLOCK_SIZE = 8
ZERO_IV = b"\x00" * BLOCK_SIZE

def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Побайтовий XOR для двох послідовностей однакової довжини."""
    return bytes(x ^ y for x, y in zip(a, b))

def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Застосувати доповнення PKCS#7."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len

def pkcs7_unpad(padded_data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Валідувати та видалити доповнення PKCS#7."""
    if not padded_data or len(padded_data) % block_size != 0:
        raise ValueError("Некоректна довжина даних для видалення доповнення PKCS#7.")
    pad_len = padded_data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Некоректне значення байта доповнення PKCS#7.")
    expected_suffix = bytes([pad_len]) * pad_len
    if not hmac.compare_digest(padded_data[-pad_len:], expected_suffix):
        raise ValueError("Некоректні байти доповнення PKCS#7.")
    return padded_data[:-pad_len]

def cbc_encrypt_raw(plaintext: bytes, key_bytes: bytes, iv: bytes) -> bytes:
    """Зашифрувати дані довільної довжини в режимі DES-CBC із доповненням PKCS#7 та переданим 8-байтовим IV."""
    if len(iv) != BLOCK_SIZE:
        raise ValueError(f"IV має містити рівно {BLOCK_SIZE} байтів.")
    subkeys = generate_subkeys(key_bytes)
    padded = pkcs7_pad(plaintext, BLOCK_SIZE)

    prev_block = iv
    ciphertext = bytearray()
    for offset in range(0, len(padded), BLOCK_SIZE):
        block = padded[offset : offset + BLOCK_SIZE]
        xored = xor_bytes(block, prev_block)
        encrypted = _process_block(xored, subkeys)
        ciphertext.extend(encrypted)
        prev_block = encrypted

    return bytes(ciphertext)

def cbc_decrypt_raw(ciphertext: bytes, key_bytes: bytes, iv: bytes) -> bytes:
    """Розшифрувати шифротекст DES-CBC та зняти доповнення PKCS#7."""
    if len(iv) != BLOCK_SIZE:
        raise ValueError(f"IV має містити рівно {BLOCK_SIZE} байтів.")
    if not ciphertext or len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Довжина шифротексту має бути ненульовою та кратною 8 байтам.")
    
    subkeys = generate_subkeys(key_bytes)[::-1]
    prev_block = iv
    padded_plain = bytearray()

    for offset in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[offset : offset + BLOCK_SIZE]
        decrypted = _process_block(block, subkeys)
        padded_plain.extend(xor_bytes(decrypted, prev_block))
        prev_block = block

    return pkcs7_unpad(bytes(padded_plain), BLOCK_SIZE)

def cbc_encrypt(plaintext: bytes, key_bytes: bytes, iv: bytes | None = None) -> bytes:
    """Зашифрувати дані в режимі CBC та додати на початок 8-байтовий IV: output = IV || ciphertext."""
    actual_iv = os.urandom(BLOCK_SIZE) if iv is None else iv
    ct = cbc_encrypt_raw(plaintext, key_bytes, actual_iv)
    return actual_iv + ct

def cbc_decrypt(iv_and_ciphertext: bytes, key_bytes: bytes) -> bytes:
    """Зчитати доданий на початок 8-байтовий IV та розшифрувати шифротекст CBC."""
    if len(iv_and_ciphertext) < BLOCK_SIZE * 2:
        raise ValueError("Вхідні дані занадто короткі: очікується щонайменше 8-байтовий IV + 8-байтовий шифротекст.")
    iv = iv_and_ciphertext[:BLOCK_SIZE]
    ciphertext = iv_and_ciphertext[BLOCK_SIZE:]
    return cbc_decrypt_raw(ciphertext, key_bytes, iv)

def cbc_mac(message: bytes, key_bytes: bytes) -> bytes:
    """Обчислити 8-байтовий CBC-MAC з нульовим IV та доповненням PKCS#7."""
    ct = cbc_encrypt_raw(message, key_bytes, ZERO_IV)
    return ct[-BLOCK_SIZE:]

def verify_mac(message: bytes, key_bytes: bytes, tag_hex: str) -> bool:
    """Перевірити 8-байтовий тег CBC-MAC за константний час."""
    cleaned = tag_hex.strip()
    if len(cleaned) != 16:
        return False
    try:
        expected_tag = bytes.fromhex(cleaned)
    except ValueError:
        return False
    actual_tag = cbc_mac(message, key_bytes)
    return hmac.compare_digest(actual_tag, expected_tag)

def encrypt_then_mac(plaintext: bytes, enc_key_bytes: bytes, mac_key_bytes: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt-then-MAC із використанням різних ключів для шифрування та MAC."""
    if enc_key_bytes == mac_key_bytes:
        raise ValueError("Ключі для шифрування та MAC мають бути різними.")
    ciphertext_with_iv = cbc_encrypt(plaintext, enc_key_bytes, iv=iv)
    tag = cbc_mac(ciphertext_with_iv, mac_key_bytes)
    return ciphertext_with_iv, tag

def verify_and_decrypt(ciphertext_with_iv: bytes, tag_hex: str, enc_key_bytes: bytes, mac_key_bytes: bytes) -> bytes:
    """Перевірити тег MAC та розшифрувати дані лише в разі успішної автентифікації."""
    if enc_key_bytes == mac_key_bytes:
        raise ValueError("Ключі для шифрування та MAC мають бути різними.")
    if not verify_mac(ciphertext_with_iv, mac_key_bytes, tag_hex):
        raise ValueError("Помилка перевірки MAC: відмова розшифровувати неавтентифікований шифротекст.")
    return cbc_decrypt(ciphertext_with_iv, enc_key_bytes)