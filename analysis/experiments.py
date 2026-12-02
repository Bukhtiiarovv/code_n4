"""Аналітичні експерименти."""

from __future__ import annotations

import os
import struct
import sys
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt # noqa: E402

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from des_cipher.core import _process_block, encrypt_block # noqa: E402
from des_cipher.keys import adjust_key_parity, generate_subkeys, validate_and_parse_key # noqa: E402
from des_cipher.modes import cbc_decrypt_raw, cbc_encrypt_raw, cbc_mac, pkcs7_pad, xor_bytes # noqa: E402

OUT_DIR = ROOT_DIR / "analysis" / "output"

def hamming_distance(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))

# Лавинний ефект
def run_avalanche_experiment(trials: int = 500) -> None:
    print("\nЛавинний ефект")
    pt_flips: list[int] = []
    key_flips: list[int] = []

    for _ in range(trials):
        pt = os.urandom(8)
        key = adjust_key_parity(os.urandom(8))
        try:
            subkeys = generate_subkeys(key)
        except ValueError:
            continue

        base_ct = _process_block(pt, subkeys)

        # Змінити 1 випадковий біт у відкритому тексті
        bit_idx = int.from_bytes(os.urandom(1), "big") % 64
        pt_mod = bytearray(pt)
        pt_mod[bit_idx // 8] ^= 1 << (bit_idx % 8)
        ct_pt_mod = _process_block(bytes(pt_mod), subkeys)
        pt_flips.append(hamming_distance(base_ct, ct_pt_mod))

        # Змінити 1 активний біт ключа
        byte_idx = int.from_bytes(os.urandom(1), "big") % 8
        active_bit = (int.from_bytes(os.urandom(1), "big") % 7) + 1
        key_mod = bytearray(key)
        key_mod[byte_idx] ^= 1 << active_bit
        subkeys_mod = generate_subkeys(bytes(key_mod), allow_weak=True)
        ct_key_mod = _process_block(pt, subkeys_mod)
        key_flips.append(hamming_distance(base_ct, ct_key_mod))

    print(f"Зміна одного біта відкритого тексту -> змінено бітів у середньому: {sum(pt_flips)/len(pt_flips):.2f} / 64")
    print(f"Зміна одного біта ключа             -> змінено бітів у середньому: {sum(key_flips)/len(key_flips):.2f} / 64")

    fig, axes = plt.subplots(1, 2, figsize=(10, 5))
    axes[0].hist(pt_flips, bins=range(16, 49), edgecolor="white")
    axes[0].axvline(32, color="black", label="Ідеально")
    axes[0].set_title("Лавина: зміна одного біта відкритого тексту")
    axes[0].set_xlabel("Змінено бітів шифротексту")
    axes[0].set_ylabel("Частота")
    axes[0].legend()

    axes[1].hist(key_flips, bins=range(16, 49), edgecolor="white")
    axes[1].axvline(32, color="black", label="Ідеально")
    axes[1].set_title("Лавина: зміна одного біта ключа")
    axes[1].set_xlabel("Змінено бітів шифротексту")
    axes[1].legend()

    plt.tight_layout()
    plot_path = OUT_DIR / "avalanche_histogram.png"
    plt.savefig(plot_path, dpi=150)
    plt.close(fig)
    print(f"Гістограму збережено -> {plot_path}")

# Поширення помилки в CBC
def run_cbc_error_propagation() -> None:
    print("\nПоширення помилки в CBC")
    key = validate_and_parse_key("133457799BBCDFF1")
    iv = bytes.fromhex("0102030405060708")
    blocks = [
        b"BLOCK_0_",
        b"BLOCK_1_",
        b"BLOCK_2_",
        b"BLOCK_3_"
    ]
    plaintext = b"".join(blocks)
    ciphertext = bytearray(cbc_encrypt_raw(plaintext, key, iv))

    # Інвертувати біт 0 у блоці шифротексту C1
    ciphertext[8] ^= 0x01
    decrypted = cbc_decrypt_raw(bytes(ciphertext), key, iv)

    for i in range(4):
        orig_b = plaintext[i * 8 : (i + 1) * 8]
        dec_b = decrypted[i * 8 : (i + 1) * 8]
        diff_bits = hamming_distance(orig_b, dec_b)
        print(f"Блок P{i}: orig={orig_b!r} | dec={dec_b!r:<29} | changed_bits={diff_bits}/64")

# ECB проти CBC
def _create_synthetic_bmp(width: int = 128, height: int = 128) -> bytes:
    """Створити 24-бітне нестиснуте BMP-зображення з контрастними геометричними фігурами."""
    row_size = (width * 3 + 3) & ~3
    pixel_array_size = row_size * height
    file_size = 54 + pixel_array_size

    bmp_header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib_header = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, pixel_array_size, 2835, 2835, 0, 0)

    pixels = bytearray()
    for y in range(height):
        row = bytearray(row_size)
        for x in range(width):
            dx, dy = x - width // 2, y - height // 2
            in_circle = (dx * dx + dy * dy) < (width // 3) ** 2
            in_border = x < 12 or x >= width - 12 or y < 12 or y >= height - 12
            if in_border:
                b, g, r = (40, 40, 200)
            elif in_circle:
                b, g, r = (220, 180, 30)
            else:
                b, g, r = (245, 245, 245)
            row[x * 3 : x * 3 + 3] = bytes((b, g, r))
        pixels.extend(row)

    return bmp_header + dib_header + bytes(pixels)

def run_ecb_vs_cbc_bmp() -> None:
    print("\nECB проти CBC")
    key = validate_and_parse_key("133457799BBCDFF1")
    iv = bytes.fromhex("1234567890ABCDEF")

    bmp_data = _create_synthetic_bmp(128, 128)
    header, body = bmp_data[:54], bmp_data[54:]

    # ECB: зашифрувати 8-байтові блоки незалежно без зв'язування
    ecb_body = bytearray()
    for offset in range(0, len(body), 8):
        ecb_body.extend(encrypt_block(body[offset : offset + 8], key))

    # CBC: ланцюг блоків з IV
    cbc_body = cbc_encrypt_raw(body, key, iv)[: len(body)]

    orig_path = OUT_DIR / "pattern_orig.bmp"
    ecb_path = OUT_DIR / "pattern_ecb.bmp"
    cbc_path = OUT_DIR / "pattern_cbc.bmp"

    orig_path.write_bytes(bmp_data)
    ecb_path.write_bytes(header + bytes(ecb_body))
    cbc_path.write_bytes(header + cbc_body)
    print(f"Збережено порівняння BMP: {orig_path.name}, {ecb_path.name}, {cbc_path.name}")

# Властивості ключа
def run_key_properties_and_benchmark() -> None:
    print("\nВластивості ключа")
    pt = bytes.fromhex("0123456789ABCDEF")

    # Інваріантність відносно парності: ключі, що відрізняються лише бітами парності, дають однаковий результат
    k_odd = bytes.fromhex("133457799BBCDFF1")
    k_flipped_parity = bytes(b ^ 0x01 for b in k_odd)
    c1 = _process_block(pt, generate_subkeys(k_odd, allow_weak=True))
    c2 = _process_block(pt, generate_subkeys(k_flipped_parity, allow_weak=True))
    assert c1 == c2
    print(f"[OK] Інваріантність відносно парності: E({k_odd.hex().upper()}, P) == E({k_flipped_parity.hex().upper()}, P)")

    # Інволюція слабкого ключа: E_K(E_K(P)) == P
    weak_k = bytes.fromhex("0101010101010101")
    weak_subkeys = generate_subkeys(weak_k, allow_weak=True)
    once = _process_block(pt, weak_subkeys)
    twice = _process_block(once, weak_subkeys)
    assert twice == pt
    print(f"[OK] Інволюція слабкого ключа: E_K(E_K(P)) == P для K={weak_k.hex().upper()}")

    # Властивість доповнення: E(~K, ~P) == ~E(K, P)
    inv_k = bytes(~b & 0xFF for b in k_odd)
    inv_pt = bytes(~b & 0xFF for b in pt)
    c_inv = _process_block(inv_pt, generate_subkeys(inv_k, allow_weak=True))
    not_c1 = bytes(~b & 0xFF for b in c1)
    assert c_inv == not_c1
    print("[OK] Властивість доповнення: E(~K, ~P) == ~E(K, P)")

    # Оцінка часу повного перебору
    iterations = 20_000
    subkeys = generate_subkeys(k_odd)
    start = time.perf_counter()
    block = pt
    for _ in range(iterations):
        block = _process_block(block, subkeys)
    elapsed = time.perf_counter() - start
    keys_per_sec = iterations / elapsed
    total_keys = 2**56
    years_my = total_keys / keys_per_sec / (60 * 60 * 24 * 365.25)
    # Спеціалізоване обладнання
    hours_asic = total_keys / 1e11 / 3600
    print(
        f"Моя швидкість на чистому Python: {keys_per_sec:,.0f} DES оп/с -> "
        f"повний перебір 2^56 ключів ~{years_my:,.0f} років"
    )
    print(
        f"Спеціалізоване обладнання (~10^11 ключів/с) -> "
        f"перебір 2^56 ключів ~{hours_asic:.1f} год (~{hours_asic/24:.1f} днів)"
    )

# Підробка CBC-MAC
def run_cbc_mac_forgery_demo() -> None:
    print("\nПідробка CBC-MAC")
    secret_key = validate_and_parse_key("0123456789ABCDEF")

    # Зловмисник перехоплює два коректні повідомлення з їхніми MAC-тегами для невідомого ключа:
    m1 = b"Transfer $100 to Alice"
    m2 = b"Pay $9999 to Mallory!"

    t1 = cbc_mac(m1, secret_key)
    t2 = cbc_mac(m2, secret_key)

    # Підроблене повідомлення: pad(m1) || (m2_first_block XOR t1) || m2_rest
    m1_padded = pkcs7_pad(m1, 8)
    m2_first_block = m2[:8]
    m2_rest = m2[8:]
    forged_msg = m1_padded + xor_bytes(m2_first_block, t1) + m2_rest

    t_forged = cbc_mac(forged_msg, secret_key)
    assert t_forged == t2
    print(f"T1 = {t1.hex().upper()}, T2 = {t2.hex().upper()}")
    print(f"MAC підробленого повідомлення = {t_forged.hex().upper()} == T2")

    # Закриття вразливості 1: EMAC
    k2 = validate_and_parse_key("133457799BBCDFF1")
    emac_m1 = encrypt_block(t1, k2)
    emac_m2 = encrypt_block(t2, k2)
    # Зловмисник перехоплює лише emac_m1 = E_K2(T1) і не може відновити внутрішній стан T1 без K2
    forged_using_emac_tag = m1_padded + xor_bytes(m2_first_block, emac_m1) + m2_rest
    assert encrypt_block(cbc_mac(forged_using_emac_tag, secret_key), k2) != emac_m2
    print("[ВРАЗЛИВІСТЬ ЗАКРИТО] EMAC блокує підробку склеюванням.")

    # Закриття вразливості 2: Додати 64-бітну довжину повідомлення першим блоком
    def length_prefixed_cbc_mac(msg: bytes, key: bytes) -> bytes:
        framed = len(msg).to_bytes(8, "big") + msg
        return cbc_mac(framed, key)

    lp_t2 = length_prefixed_cbc_mac(m2, secret_key)
    lp_forged = length_prefixed_cbc_mac(forged_msg, secret_key)
    assert lp_forged != lp_t2
    print("[ВРАЗЛИВІСТЬ ЗАКРИТО] Додавання 8-байтового префікса довжини блокує підробку подовженням.")

def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    run_avalanche_experiment()
    run_cbc_error_propagation()
    run_ecb_vs_cbc_bmp()
    run_key_properties_and_benchmark()
    run_cbc_mac_forgery_demo()

if __name__ == "__main__":
    main()