"""Інтерфейс командного рядка для шифрування DES-CBC та автентифікації CBC-MAC."""

from __future__ import annotations

import getpass
import sys
from pathlib import Path
from .core import trace_block
from .keys import validate_and_parse_key
from .modes import cbc_decrypt, cbc_encrypt, cbc_mac, verify_mac

USAGE_TEXT = """Використання:
    sh run.sh enc    <KEYHEX|-> <input_file> <output_file>
    sh run.sh dec    <KEYHEX|-> <input_file> <output_file>
    sh run.sh mac    <KEYHEX|-> <input_file>
    sh run.sh verify <KEYHEX|-> <input_file> <TAGHEX>
    sh run.sh trace  <KEYHEX|-> <BLOCKHEX> [--decrypt]
    sh run.sh interactive
    
Примітка:
    - Передайте '-' замість KEYHEX, щоб ввести 16-символьний hex-ключ інтерактивно без відображення.
    - 'verify' виводить OK або FAIL.
"""

def _resolve_key(key_arg: str, *, strict_parity: bool = False) -> bytes:
    """Отримати ключ з аргументу CLI або через приховане інтерактивне введення."""
    if key_arg == "-":
        raw_key = getpass.getpass("Введіть 16-символьний hex-ключ DES: ")
    else:
        raw_key = key_arg
    return validate_and_parse_key(raw_key, strict_parity=strict_parity, warn_parity=True)

def _print_trace(key_bytes: bytes, block_hex: str, *, decrypt: bool = False) -> int:
    """Вивести в консоль раундові підключі K1..K16 та L_i, R_i після кожного раунду Фейстеля."""
    if len(block_hex) != 16:
        raise ValueError("Блок має містити рівно 16 шістнадцяткових символів.")
    block = bytes.fromhex(block_hex)
    result_block, traces = trace_block(block, key_bytes, decrypt=decrypt)

    mode_label = "РОЗШИФРУВАННЯ" if decrypt else "ШИФРУВАННЯ"
    print(f"Режим: {mode_label}")
    print(f"Ключ: {key_bytes.hex().upper()}")
    print(f"Вхідні дані: {block.hex().upper()}")
    print("-" * 42)
    print(f"Раунд | {'Підключ K_i':<12} | {'L_i':<8} | {'R_i':<8}")
    print("-" * 42)
    for t in traces:
        print(
            f"{t.round_num:<5d} | "
            f"{t.subkey_48bit:012X} | "
            f"{t.left_32bit:08X} | "
            f"{t.right_32bit:08X}"
        )
    print("-" * 42)
    print(f"Результат: {result_block.hex().upper()}")
    return 0

def _run_interactive() -> int:
    """Інтерактивний режим із прихованим введенням ключа через getpass."""
    print("Інтерактивний режим DES-CBC / CBC-MAC")
    mode = input("Оберіть операцію [enc / dec / mac / verify / trace]: ").strip().lower()
    if mode not in {"enc", "dec", "mac", "verify", "trace"}:
        print(f"Непідтримувана операція: {mode}", file=sys.stderr)
        return 2

    raw_key = getpass.getpass("Введіть 16-символьний hex-ключ DES: ")
    key_bytes = validate_and_parse_key(raw_key)

    if mode == "enc":
        in_path = Path(input("Шлях до вхідного файлу: ").strip())
        out_path = Path(input("Шлях до вихідного файлу: ").strip())
        out_path.write_bytes(cbc_encrypt(in_path.read_bytes(), key_bytes))
        print(f"Зашифровано -> {out_path}")
        return 0

    if mode == "dec":
        in_path = Path(input("Шлях до вхідного файлу: ").strip())
        out_path = Path(input("Шлях до вихідного файлу: ").strip())
        out_path.write_bytes(cbc_decrypt(in_path.read_bytes(), key_bytes))
        print(f"Розшифровано -> {out_path}")
        return 0

    if mode == "mac":
        in_path = Path(input("Шлях до вхідного файлу: ").strip())
        tag = cbc_mac(in_path.read_bytes(), key_bytes)
        print(tag.hex().upper())
        return 0

    if mode == "verify":
        in_path = Path(input("Шлях до вхідного файлу: ").strip())
        tag_hex = input("Очікуваний 16-символьний hex-тег MAC: ").strip()
        if verify_mac(in_path.read_bytes(), key_bytes, tag_hex):
            print("OK")
            return 0
        print("FAIL")
        return 1

    block_hex = input("Введіть 16-символьний hex-блок: ").strip()
    dir_choice = input("Режим [enc / dec] (за замовчуванням enc): ").strip().lower()
    return _print_trace(key_bytes, block_hex, decrypt=(dir_choice == "dec"))

def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in {"-h", "--help"}:
        print(USAGE_TEXT.strip())
        return 0 if args else 2

    cmd = args[0].lower()

    try:
        if cmd == "interactive":
            if len(args) != 1:
                raise ValueError("Використання: sh run.sh interactive")
            return _run_interactive()

        if cmd == "enc":
            if len(args) != 4:
                raise ValueError("Використання: sh run.sh enc <KEYHEX|-> <input_file> <output_file>")
            key_bytes = _resolve_key(args[1])
            data = Path(args[2]).read_bytes()
            encrypted = cbc_encrypt(data, key_bytes)
            Path(args[3]).write_bytes(encrypted)
            return 0

        if cmd == "dec":
            if len(args) != 4:
                raise ValueError("Використання: sh run.sh dec <KEYHEX|-> <input_file> <output_file>")
            key_bytes = _resolve_key(args[1])
            data = Path(args[2]).read_bytes()
            decrypted = cbc_decrypt(data, key_bytes)
            Path(args[3]).write_bytes(decrypted)
            return 0

        if cmd == "mac":
            if len(args) != 3:
                raise ValueError("Використання: sh run.sh mac <KEYHEX|-> <input_file>")
            key_bytes = _resolve_key(args[1])
            data = Path(args[2]).read_bytes()
            tag = cbc_mac(data, key_bytes)
            print(tag.hex().upper())
            return 0

        if cmd == "verify":
            if len(args) != 4:
                raise ValueError("Використання: sh run.sh verify <KEYHEX|-> <input_file> <TAGHEX>")
            key_bytes = _resolve_key(args[1])
            data = Path(args[2]).read_bytes()
            is_valid = verify_mac(data, key_bytes, args[3])
            if is_valid:
                print("OK")
                return 0
            print("FAIL")
            return 1

        if cmd == "trace":
            if len(args) not in {3, 4} or (len(args) == 4 and args[3] != "--decrypt"):
                raise ValueError("Використання: sh run.sh trace <KEYHEX|-> <BLOCKHEX> [--decrypt]")
            key_bytes = _resolve_key(args[1])
            return _print_trace(key_bytes, args[2], decrypt=(len(args) == 4))

        raise ValueError(f"Невідома команда '{cmd}'. Використайте --help для перегляду довідки.")

    except Exception as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())