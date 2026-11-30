"""Реалізація ядра 64-бітного блокового шифру DES."""

from __future__ import annotations

from dataclasses import dataclass
from .keys import generate_subkeys, permute_bits
from .tables import E, FP, IP, P, S_BOXES

@dataclass(frozen=True)
class RoundTrace:
    """Стан після одного раунду Фейстеля (1..16)."""

    round_num: int
    subkey_48bit: int
    left_32bit: int
    right_32bit: int

def feistel(right_32: int, subkey_48: int) -> int:
    """Обчислити 32-бітну функцію Фейстеля f(R, K_i) для раунду DES."""
    expanded_48 = permute_bits(right_32, E, 32) ^ subkey_48
    sbox_output = 0
    for box_idx in range(8):
        # Виокремити 6-бітний блок у порядку від найстаршого біта до наймолодшого
        chunk = (expanded_48 >> (42 - 6 * box_idx)) & 0x3F
        row = ((chunk >> 4) & 0x2) | (chunk & 0x1)
        col = (chunk >> 1) & 0x0F
        val = S_BOXES[box_idx][row][col]
        sbox_output = (sbox_output << 4) | val
    return permute_bits(sbox_output, P, 32)

def _process_block(block: bytes, subkeys: list[int]) -> bytes:
    """Застосувати початкову перестановку, раунди Фейстеля із заданим порядком підключів та кінцеву перестановку."""
    if len(block) != 8:
        raise ValueError(f"Блок DES має містити рівно 8 байтів (отримано {len(block)}).")

    state = int.from_bytes(block, "big")
    permuted = permute_bits(state, IP, 64)
    left = (permuted >> 32) & 0xFFFFFFFF
    right = permuted & 0xFFFFFFFF

    for k_i in subkeys:
        left, right = right, left ^ feistel(right, k_i)

    # Передвихідний блок формується зі зміною половин місцями: R16 || L16
    preoutput = (right << 32) | left
    final_block = permute_bits(preoutput, FP, 64)
    return final_block.to_bytes(8, "big")

def encrypt_block(block: bytes, key_bytes: bytes, *, allow_weak: bool = False) -> bytes:
    """Зашифрувати один 8-байтовий блок за допомогою DES."""
    subkeys = generate_subkeys(key_bytes, allow_weak=allow_weak)
    return _process_block(block, subkeys)

def decrypt_block(block: bytes, key_bytes: bytes, *, allow_weak: bool = False) -> bytes:
    """Розшифрувати один 8-байтовий блок за допомогою DES."""
    subkeys = generate_subkeys(key_bytes, allow_weak=allow_weak)
    return _process_block(block, subkeys[::-1])

def trace_block(block: bytes, key_bytes: bytes, *, decrypt: bool = False, allow_weak: bool = False) -> tuple[bytes, list[RoundTrace]]:
    """Обробити один 8-байтовий блок та зафіксувати K_i, L_i, R_i для всіх 16 раундів."""
    if len(block) != 8:
        raise ValueError(f"Блок DES має містити рівно 8 байтів (отримано {len(block)}).")

    subkeys = generate_subkeys(key_bytes, allow_weak=allow_weak)
    ordered_keys = subkeys[::-1] if decrypt else subkeys

    state = int.from_bytes(block, "big")
    permuted = permute_bits(state, IP, 64)
    left = (permuted >> 32) & 0xFFFFFFFF
    right = permuted & 0xFFFFFFFF

    traces: list[RoundTrace] = []
    for idx, k_i in enumerate(ordered_keys, start=1):
        left, right = right, left ^ feistel(right, k_i)
        traces.append(
            RoundTrace(
                round_num=idx,
                subkey_48bit=k_i,
                left_32bit=left,
                right_32bit=right
            )
        )

    preoutput = (right << 32) | left
    final_block = permute_bits(preoutput, FP, 64).to_bytes(8, "big")
    return final_block, traces