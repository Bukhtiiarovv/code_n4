# Лабораторна робота №4: DES, режим CBC та CBC-MAC

Власна реалізація блокового шифру **DES (FIPS 46-3)**, режиму зчеплення блоків **CBC** із доповненням **PKCS#7** та коду автентичності повідомлень **CBC-MAC** (включно зі схемою **Encrypt-then-MAC**).

## Структура проєкту

* `run.sh` - точка входу CLI;
* `src/des_cipher/tables.py` - таблиці перестановок `IP`, `FP`, `E`, `P`, `PC-1`, `PC-2`, S-блоки `S1..S8`, слабкі та напівслабкі ключі;
* `src/des_cipher/keys.py` - валідація ключа (непарна парність, відхилення 4 слабких і 12 напівслабких ключів) та розклад ключів;
* `src/des_cipher/core.py` - 16-раундова мережа Фейстеля DES та покрокове трасування раундів;
* `src/des_cipher/modes.py` - доповнення PKCS#7, режим CBC, CBC-MAC, `verify` та Encrypt-then-MAC;
* `src/des_cipher/cli.py` - обробка аргументів CLI та інтерактивний режим (`getpass`);
* `tests/test_des.py` - юніт- та інтеграційні тести (вектори FIPS 81, SHA-256 перевірки файлів, підміна MAC);
* `analysis/experiments.py` - експерименти аналітичної частини (лавинний ефект, поширення помилки, ECB vs CBC на BMP, властивості ключів, підробка CBC-MAC).

## Використання

```sh
# Шифрування файлу (результат: 8-байтовий випадковий IV || шифротекст)
sh run.sh enc 133457799BBCDFF1 input.bin encrypted.bin

# Розшифрування файлу
sh run.sh dec 133457799BBCDFF1 encrypted.bin decrypted.bin

# Обчислення CBC-MAC (16 hex-символів)
sh run.sh mac 0123456789ABCDEF input.bin

# Перевірка CBC-MAC (OK -> код 0, FAIL -> код 1)
sh run.sh verify 0123456789ABCDEF input.bin 11B27D834A55577B

# Інтерактивне введення ключа без відображення на екрані (getpass)
sh run.sh enc - input.bin encrypted.bin
sh run.sh interactive

# Трасування 16 раундів DES (підключі K1..K16 та значення L_i, R_i)
sh run.sh trace 133457799BBCDFF1 0123456789ABCDEF
sh run.sh trace 133457799BBCDFF1 85E813540F0AB405 --decrypt
```