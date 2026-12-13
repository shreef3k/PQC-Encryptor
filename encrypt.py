#!/usr/bin/env python3
"""encrypt.py — постквантовое шифрование файлов, закрытый ключ ML-KEM
разбивается на доли и сохраняется в отдельные файлы.
Пользовательский вклад в энтропию подмешивается к системному random
через HKDF (не заменяет его)."""
import os
import sys
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from shamirs import shares
except ImportError:
    print("Сначала установите shamirs: pip install shamirs")
    sys.exit(1)

# ---------- Параметры ----------
SHARE_COUNT = 5      # всего долей N
THRESHOLD = 3        # минимум долей k для восстановления
MAGIC = b"PQC1"      # сигнатура формата файла

# Пользовательский вклад в энтропию (не заменяет системный random,
# а подмешивается к нему через HKDF). Можно задать через переменную
# окружения FILE_ENC_USER_SEED или аргументом CLI.
USER_SEED = os.environ.get("FILE_ENC_USER_SEED", "").encode("utf-8")


def mix_entropy(system_bytes: bytes, user_bytes: bytes = USER_SEED,
                info: bytes = b"entropy-mix") -> bytes:
    """Смешивает системную случайность с пользовательским вкладом через HKDF.

    Системный random остаётся основным источником; пользовательский вклад
    добавляет независимую энтропию. Если user_bytes пуст — возвращается
    ровно system_bytes (обратная совместимость).
    """
    if not user_bytes:
        return system_bytes
    return HKDF(
        algorithm=hashes.SHA256(),
        length=len(system_bytes),
        salt=system_bytes,          # системная случайность как salt
        info=info,
    ).derive(user_bytes)            # пользовательский вклад как ikm


def split_private_key(priv_seed: bytes, n: int, k: int):
    """Разбивает зерно закрытого ключа ML-KEM (64 байта) на n долей Шамира."""
    secret_int = int.from_bytes(priv_seed, "big")
    modulus = (1 << 521) - 1
    shares_list = shares(secret_int, quantity=n, threshold=k, modulus=modulus)
    return shares_list, modulus


def encrypt_file(input_path: str, output_path: str, share_dir: str = "./key_shares"):
    plaintext = Path(input_path).read_bytes()

    # 1. Генерируем пару ключей ML-KEM, но зерно закрытого ключа
    #    смешиваем с пользовательским вкладом.
    private_key_tmp = MLKEM768PrivateKey.generate()
    priv_seed_system = private_key_tmp.private_bytes_raw()  # 64 байта от системы
    priv_seed = mix_entropy(priv_seed_system, USER_SEED, info=b"ml-kem-seed")
    private_key = MLKEM768PrivateKey.from_seed_bytes(priv_seed)
    public_key = private_key.public_key()

    # 2. Генерируем сессионный ключ AES и шифруем файл
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    # 3. Инкапсулируем ключ AES открытым ключом ML-KEM
    shared_secret, kem_ciphertext = public_key.encapsulate()
    wrap_key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=b"ml-kem-file-wrap"
    ).derive(shared_secret)
    wrap_nonce = os.urandom(12)
    wrapped_aes_key = AESGCM(wrap_key).encrypt(wrap_nonce, aes_key, None)

    # 4. Разбиваем зерно закрытого ключа ML-KEM на доли Шамира
    share_dir = Path(share_dir)
    share_dir.mkdir(parents=True, exist_ok=True)
    shares_list, modulus = split_private_key(priv_seed, SHARE_COUNT, THRESHOLD)
    for i, s in enumerate(shares_list, 1):
        data = {
            "index": int(s.index),
            "value": int(s.value),
            "modulus": int(s.modulus) if hasattr(s, 'modulus') and s.modulus else modulus,
        }
        share_file = share_dir / f"share_{i}.txt"
        share_file.write_text(
            f"index={data['index']}\n"
            f"threshold={THRESHOLD}\n"
            f"modulus={data['modulus']}\n"
            f"value={data['value']}\n"
        )
        print(f"[+] Доля записана: {share_file}")

    # 5. Собираем выходной файл
    out = bytearray()
    out += MAGIC
    out += struct.pack(">H", len(kem_ciphertext))
    out += kem_ciphertext
    out += wrap_nonce
    out += wrapped_aes_key
    out += nonce
    out += ciphertext
    Path(output_path).write_bytes(out)
    print(f"[+] Шифрование завершено: {output_path}")
    print(f"[+] Закрытый ключ ML-KEM разбит на {SHARE_COUNT} долей; "
          f"для расшифровки нужны любые {THRESHOLD}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Использование: {sys.argv[0]} <входной_файл> <выходной_файл> "
              f"[каталог_долей] [user_seed]")
        sys.exit(1)
    if len(sys.argv) > 4:
        USER_SEED = sys.argv[4].encode("utf-8")
    encrypt_file(sys.argv[1], sys.argv[2],
                 sys.argv[3] if len(sys.argv) > 3 else "./key_shares")