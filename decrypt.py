#!/usr/bin/env python3
"""decrypt.py — восстановление закрытого ключа ML-KEM из долей Шамира
и расшифровка файла.

Использование:
    python decrypt.py <зашифрованный_файл> <выходной_файл> <каталог_долей>

Каталог долей должен содержать ТОЛЬКО файлы долей (share_*.txt).
Любой посторонний или нечитаемый файл — ошибка.
"""
import sys
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from shamirs import interpolate, share
except ImportError:
    print("Сначала установите shamirs: pip install shamirs")
    sys.exit(1)

MAGIC = b"PQC1"
SHARE_PREFIX = "share_"      # ожидаемое имя файла доли
SHARE_SUFFIX = ".txt"        # ожидаемое расширение


def load_share(path: Path):
    """Читает файл доли и возвращает объект share и порог.

    Бросает ValueError, если файл не похож на долю.
    """
    try:
        text = path.read_text()
    except Exception as e:
        raise ValueError(f"Не удалось прочитать файл доли {path}: {e}")

    lines = text.strip().split("\n")
    d = {}
    for line in lines:
        if "=" not in line:
            raise ValueError(
                f"Файл {path} не похож на долю: строка без '=': {line!r}"
            )
        k, v = line.split("=", 1)
        k = k.strip()
        try:
            d[k] = int(v)
        except ValueError:
            raise ValueError(
                f"Файл {path} не похож на долю: не число в строке {line!r}"
            )

    required = {"index", "threshold", "modulus", "value"}
    missing = required - d.keys()
    if missing:
        raise ValueError(
            f"Файл {path} не похож на долю: отсутствуют поля {sorted(missing)}"
        )
    return share(d["index"], d["value"], d["modulus"]), d["threshold"]


def collect_share_paths(share_dir: Path) -> list:
    """Возвращает список путей к файлам долей в каталоге.

    Проверяет, что в каталоге нет посторонних файлов и подкаталогов.
    """
    if not share_dir.exists():
        raise ValueError(f"Каталог долей не существует: {share_dir}")
    if not share_dir.is_dir():
        raise ValueError(f"Это не каталог: {share_dir}")

    entries = sorted(share_dir.iterdir())
    if not entries:
        raise ValueError(f"Каталог долей пуст: {share_dir}")

    share_paths = []
    for entry in entries:
        if entry.is_dir():
            raise ValueError(
                f"В каталоге долей найден подкаталог: {entry}. "
                f"Разрешены только файлы долей."
            )
        name = entry.name
        if not (name.startswith(SHARE_PREFIX) and name.endswith(SHARE_SUFFIX)):
            raise ValueError(
                f"В каталоге долей найден посторонний файл: {entry}. "
                f"Ожидаются только файлы вида {SHARE_PREFIX}*.txt"
            )
        share_paths.append(entry)
    return share_paths


def recover_private_key(share_paths: list):
    """Восстанавливает зерно закрытого ключа ML-KEM из долей."""
    shares_objs = []
    threshold = None
    modulus = None
    for p in share_paths:
        s, t = load_share(p)
        shares_objs.append(s)
        threshold = t
        modulus = s.modulus
    if len(shares_objs) < threshold:
        raise ValueError(
            f"Нужно минимум {threshold} долей, а в каталоге {len(shares_objs)}"
        )
    secret_int = interpolate(shares_objs, threshold=threshold, modulus=modulus)
    priv_seed = secret_int.to_bytes(64, "big")
    return MLKEM768PrivateKey.from_seed_bytes(priv_seed)


def decrypt_file(input_path: str, output_path: str, share_dir: str):
    data = Path(input_path).read_bytes()
    if not data.startswith(MAGIC):
        raise ValueError("Это не корректный зашифрованный файл")

    off = len(MAGIC)
    kem_ct_len = struct.unpack(">H", data[off:off+2])[0]
    off += 2
    kem_ciphertext = data[off:off+kem_ct_len]
    off += kem_ct_len
    wrap_nonce = data[off:off+12]
    off += 12
    wrapped_aes_key = data[off:off+48]  # 32 байта ключа + 16 байт тега
    off += 48
    nonce = data[off:off+12]
    off += 12
    ciphertext = data[off:]

    share_paths = collect_share_paths(Path(share_dir))

    # 1. Восстанавливаем закрытый ключ ML-KEM из долей
    private_key = recover_private_key(share_paths)

    # 2. Деинкапсулируем общий секрет
    shared_secret = private_key.decapsulate(kem_ciphertext)

    # 3. Выводим ключ-обёртку и распаковываем ключ AES
    wrap_key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=b"ml-kem-file-wrap"
    ).derive(shared_secret)
    aes_key = AESGCM(wrap_key).decrypt(wrap_nonce, wrapped_aes_key, None)

    # 4. Расшифровываем файл
    plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, None)
    Path(output_path).write_bytes(plaintext)
    print(f"[+] Расшифровка завершена: {output_path}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(f"Использование: {sys.argv[0]} <зашифрованный_файл> "
              f"<выходной_файл> <каталог_долей>")
        sys.exit(1)
    try:
        decrypt_file(sys.argv[1], sys.argv[2], sys.argv[3])
    except ValueError as e:
        print(f"[!] Ошибка: {e}", file=sys.stderr)
        sys.exit(2)