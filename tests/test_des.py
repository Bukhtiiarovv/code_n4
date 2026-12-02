"""Модульні та інтеграційні тести для DES, CBC, CBC-MAC і CLI."""

from __future__ import annotations

import hashlib
import struct
import subprocess
import sys
import zlib
from pathlib import Path
import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from des_cipher.core import decrypt_block, encrypt_block, trace_block # noqa: E402
from des_cipher.keys import adjust_key_parity, check_odd_parity, validate_and_parse_key # noqa: E402
from des_cipher.modes import cbc_decrypt, cbc_encrypt, cbc_mac, encrypt_then_mac, pkcs7_pad, pkcs7_unpad, verify_and_decrypt, verify_mac # noqa: E402
from des_cipher.tables import SEMI_WEAK_KEYS, WEAK_KEYS # noqa: E402

RUN_SH = ROOT_DIR / "run.sh"

def sha256_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def make_valid_png() -> bytes:
    """Згенерувати в пам'яті коректне RGB PNG-зображення 2x2."""
    signature = b"\x89PNG\r\n\x1a\n"

    def png_chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = png_chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
    # Два рядки по 2 RGB-пікселі, кожен із префіксом байта фільтрації 0x00
    raw_scanlines = b"\x00\xff\x00\x00\x00\xff\x00" + b"\x00\x00\x00\xff\xff\xff\xff"
    idat = png_chunk(b"IDAT", zlib.compress(raw_scanlines))
    iend = png_chunk(b"IEND", b"")
    return signature + ihdr + idat + iend

# Тестові вектори
def test_vector_1_single_block_rounds() -> None:
    key = validate_and_parse_key("133457799BBCDFF1")
    pt = bytes.fromhex("0123456789ABCDEF")
    ct, traces = trace_block(pt, key)

    assert ct.hex().upper() == "85E813540F0AB405"
    assert len(traces) == 16
    assert decrypt_block(ct, key) == pt

def test_vector_2_fips81_single_block() -> None:
    key = validate_and_parse_key("0123456789ABCDEF")
    pt = b"Now is t"
    ct = encrypt_block(pt, key)

    assert ct.hex().upper() == "3FA40E8A984D4815"
    assert decrypt_block(ct, key) == pt

def test_vector_3_fips81_cbc_chain() -> None:
    key = validate_and_parse_key("0123456789ABCDEF")
    iv = bytes.fromhex("1234567890ABCDEF")
    pt = b"Now is the time for all "
    iv_plus_ct = cbc_encrypt(pt, key, iv=iv)

    assert iv_plus_ct[:8] == iv
    assert iv_plus_ct[8:32].hex().upper() == "E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6"
    assert len(iv_plus_ct[8:]) == 32
    assert cbc_decrypt(iv_plus_ct, key) == pt

def test_vector_4_mac_standard_message() -> None:
    key = validate_and_parse_key("0123456789ABCDEF")
    msg = b"Now is the time for all "
    tag = cbc_mac(msg, key)

    assert tag.hex().upper() == "11B27D834A55577B"

def test_vector_5_mac_empty_file() -> None:
    key = validate_and_parse_key("0123456789ABCDEF")
    tag = cbc_mac(b"", key)

    assert tag.hex().upper() == "086F9A1D74C94D4E"

# Парність ключів та слабкі/напівслабкі ключі
def test_parity_detection_and_adjustment() -> None:
    bad_key = bytes.fromhex("0023456789ABCDEF")
    assert check_odd_parity(bad_key) == [0]

    fixed = adjust_key_parity(bad_key)
    assert check_odd_parity(fixed) == []
    assert fixed == bytes.fromhex("0123456789ABCDEF")

@pytest.mark.parametrize("weak_hex", sorted(WEAK_KEYS))
def test_rejects_all_4_weak_keys(weak_hex: str) -> None:
    with pytest.raises(ValueError, match="слабкий"):
        validate_and_parse_key(weak_hex)

@pytest.mark.parametrize("semi_weak_hex", sorted(SEMI_WEAK_KEYS))
def test_rejects_all_12_semi_weak_keys(semi_weak_hex: str) -> None:
    with pytest.raises(ValueError, match="напівслабкий"):
        validate_and_parse_key(semi_weak_hex)

# Обов'язкові тести циклу шифрування/розшифрування файлів із перевіркою SHA-256
@pytest.mark.parametrize(
    ("filename", "content"),
    [
        ("empty.bin", b""),
        ("one_byte.bin", b"A"),
        ("exact_block.bin", b"12345678"),
        ("block_plus_one.bin", b"B" * 25),
        ("sample.png", make_valid_png()),
        ("cyrillic.txt", "Привіт, криптографіє! Перевірка кирилиці та DES-CBC.".encode("utf-8"))
    ]
)
def test_mandatory_file_roundtrip_sha256(tmp_path: Path, filename: str, content: bytes) -> None:
    key_hex = "133457799BBCDFF1"
    src_file = tmp_path / filename
    enc_file = tmp_path / f"{filename}.enc"
    dec_file = tmp_path / f"{filename}.dec"

    src_file.write_bytes(content)

    res_enc = subprocess.run(
        ["sh", str(RUN_SH), "enc", key_hex, str(src_file), str(enc_file)],
        capture_output=True,
        text=True,
        check=False
    )
    assert res_enc.returncode == 0, res_enc.stderr

    # Перевірити доданий на початок 8-байтовий IV та довжину шифротексту з доповненням PKCS#7
    expected_ct_len = ((len(content) // 8) + 1) * 8
    assert len(enc_file.read_bytes()) == 8 + expected_ct_len

    res_dec = subprocess.run(
        ["sh", str(RUN_SH), "dec", key_hex, str(enc_file), str(dec_file)],
        capture_output=True,
        text=True,
        check=False
    )
    assert res_dec.returncode == 0, res_dec.stderr

    assert sha256_digest(dec_file.read_bytes()) == sha256_digest(content)

def test_cli_mac_and_verify_tampering(tmp_path: Path) -> None:
    key_hex = "0123456789ABCDEF"
    wrong_key_hex = "133457799BBCDFF1"
    msg_file = tmp_path / "message.txt"
    msg_file.write_bytes(b"Now is the time for all ")

    res_mac = subprocess.run(
        ["sh", str(RUN_SH), "mac", key_hex, str(msg_file)],
        capture_output=True,
        text=True,
        check=False
    )
    assert res_mac.returncode == 0
    tag = res_mac.stdout.strip()
    assert tag == "11B27D834A55577B"

    # Коректний ключ -> OK, вихід 0
    ok_res = subprocess.run(
        ["sh", str(RUN_SH), "verify", key_hex, str(msg_file), tag],
        capture_output=True,
        text=True,
        check=False
    )
    assert ok_res.returncode == 0
    assert ok_res.stdout.strip() == "OK"

    # Чужий ключ -> FAIL, вихід 1
    bad_key_res = subprocess.run(
        ["sh", str(RUN_SH), "verify", wrong_key_hex, str(msg_file), tag],
        capture_output=True,
        text=True,
        check=False
    )
    assert bad_key_res.returncode == 1
    assert bad_key_res.stdout.strip() == "FAIL"

    # Заміна одного байта -> FAIL, вихід 1
    tampered_file = tmp_path / "tampered.txt"
    tampered_data = bytearray(msg_file.read_bytes())
    tampered_data[5] ^= 0x01
    tampered_file.write_bytes(bytes(tampered_data))

    tamper_res = subprocess.run(
        ["sh", str(RUN_SH), "verify", key_hex, str(tampered_file), tag],
        capture_output=True,
        text=True,
        check=False
    )
    assert tamper_res.returncode == 1
    assert tamper_res.stdout.strip() == "FAIL"

def test_encrypt_then_mac_scenario() -> None:
    k_enc = validate_and_parse_key("133457799BBCDFF1")
    k_mac = validate_and_parse_key("0123456789ABCDEF")
    secret_msg = "Конфіденційне повідомлення для Encrypt-then-MAC".encode("utf-8")

    ct_with_iv, tag = encrypt_then_mac(secret_msg, k_enc, k_mac)
    recovered = verify_and_decrypt(ct_with_iv, tag.hex(), k_enc, k_mac)
    assert recovered == secret_msg

    # Однаковий ключ для шифрування та MAC має бути відхилено
    with pytest.raises(ValueError, match="різними"):
        encrypt_then_mac(secret_msg, k_enc, k_enc)

    # Пошкоджений шифротекст не має пройти перевірку MAC перед розшифруванням
    corrupted = bytearray(ct_with_iv)
    corrupted[-1] ^= 0x80
    with pytest.raises(ValueError, match="Помилка перевірки MAC"):
        verify_and_decrypt(bytes(corrupted), tag.hex(), k_enc, k_mac)

def test_pkcs7_exact_block_boundary() -> None:
    block = b"ABCDEFGH"
    padded = pkcs7_pad(block)
    assert padded == b"ABCDEFGH\x08\x08\x08\x08\x08\x08\x08\x08"
    assert pkcs7_unpad(padded) == block