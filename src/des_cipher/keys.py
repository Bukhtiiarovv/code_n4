"""Валідація ключа DES та генерація підключів."""

from __future__ import annotations

import sys
from .tables import PC1, PC2, SEMI_WEAK_KEYS, SHIFTS, WEAK_KEYS

# Вироджені 28-бітні значення половин C і D, які породжують слабкі або напівслабкі підключі
_DEGENERATE_28BIT_HALVES: frozenset[int] = frozenset({
    0x0000000, # всі нулі
    0xFFFFFFF, # всі одиниці
    0x5555555, # чергування 0101...
    0xAAAAAAA  # чергування 1010...
})

def permute_bits(value: int, table: tuple[int, ...], input_width: int) -> int:
    """Переставити біти цілого числа відповідно до таблиці (з нумерацією бітів з 1, від старшого до молодшого)."""
    result = 0
    for bit_pos in table:
        bit = (value >> (input_width - bit_pos)) & 1
        result = (result << 1) | bit
    return result

def _left_rotate_28(half: int, shift: int) -> int:
    """Циклічний лівий зсув 28-бітного півключа."""
    return ((half << shift) | (half >> (28 - shift))) & 0x0FFFFFFF

def check_odd_parity(key_bytes: bytes) -> list[int]:
    """Повернути індекси байтів (з нумерацією з 0), що порушують правило непарності ключа DES."""
    bad_indices: list[int] = []
    for idx, byte in enumerate(key_bytes):
        if bin(byte).count("1") % 2 == 0:
            bad_indices.append(idx)
    return bad_indices

def adjust_key_parity(key_bytes: bytes) -> bytes:
    """Скоригувати наймолодший біт кожного байта для забезпечення непарної ваги Геммінга."""
    if len(key_bytes) != 8:
        raise ValueError("Ключ DES має містити рівно 8 байтів.")
    adjusted = bytearray()
    for byte in key_bytes:
        upper_7 = byte & 0xFE
        parity_bit = 1 if (bin(upper_7).count("1") % 2 == 0) else 0
        adjusted.append(upper_7 | parity_bit)
    return bytes(adjusted)

def is_weak_or_semi_weak(key_bytes: bytes) -> tuple[bool, str]:
    """Визначити, чи належить 8-байтовий ключ до 4 слабких чи 12 напівслабких ключів DES."""
    hex_upper = key_bytes.hex().upper()
    if hex_upper in WEAK_KEYS:
        return True, "слабкий"
    if hex_upper in SEMI_WEAK_KEYS:
        return True, "напівслабкий"

    # Також перевірити 56-бітний стан після PC-1 (C0, D0) на випадок модифікації бітів парності
    key_int = int.from_bytes(key_bytes, "big")
    cd = permute_bits(key_int, PC1, 64)
    c0 = (cd >> 28) & 0x0FFFFFFF
    d0 = cd & 0x0FFFFFFF
    if c0 in _DEGENERATE_28BIT_HALVES and d0 in _DEGENERATE_28BIT_HALVES:
        kind = "слабкий" if c0 in (0x0000000, 0xFFFFFFF) and d0 in (0x0000000, 0xFFFFFFF) else "напівслабкий"
        return True, kind

    return False, ""

def validate_and_parse_key(key_hex: str, *, strict_parity: bool = False, warn_parity: bool = True) -> bytes:
    """Валідувати 16-символьний hex-ключ DES: формат, біти парності та захист від слабких і напівслабких ключів."""
    cleaned = key_hex.strip()
    if len(cleaned) != 16:
        raise ValueError(f"Ключ має містити 16 hex символів (отримано {len(cleaned)}).")
    try:
        key_bytes = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("Ключ має містити лише коректні шістнадцяткові символи (0-9, A-F).") from exc

    bad_parity_bytes = check_odd_parity(key_bytes)
    if bad_parity_bytes:
        msg = (
            f"Некоректний наймолодший біт парності у байтах ключа за індексами {bad_parity_bytes} "
            f"(кожен байт DES має містити непарну кількість одиниць)."
        )
        if strict_parity:
            raise ValueError(msg)
        if warn_parity:
            print(f"[ПОПЕРЕДЖЕННЯ] {msg}", file=sys.stderr)

    weak_flag, kind = is_weak_or_semi_weak(key_bytes)
    if weak_flag:
        raise ValueError(f"Відхилено {kind} ключ DES: {cleaned.upper()}")

    return key_bytes

def generate_subkeys(key_bytes: bytes, *, allow_weak: bool = False) -> list[int]:
    """Згенерувати шістнадцять 48-бітних раундових підключів K1..K16 з 8-байтового ключа DES."""
    if len(key_bytes) != 8:
        raise ValueError("Ключ DES має містити рівно 8 байтів.")

    if not allow_weak:
        weak_flag, kind = is_weak_or_semi_weak(key_bytes)
        if weak_flag:
            raise ValueError(f"Відхилено {kind} ключ DES: {key_bytes.hex().upper()}")

    key_int = int.from_bytes(key_bytes, "big")
    cd = permute_bits(key_int, PC1, 64)
    c = (cd >> 28) & 0x0FFFFFFF
    d = cd & 0x0FFFFFFF

    subkeys: list[int] = []
    for shift in SHIFTS:
        c = _left_rotate_28(c, shift)
        d = _left_rotate_28(d, shift)
        combined = (c << 28) | d
        subkeys.append(permute_bits(combined, PC2, 56))
    return subkeys