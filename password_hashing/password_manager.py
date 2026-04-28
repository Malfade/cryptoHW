"""
password_manager.py
===================
Тема 4: Хеширование паролей с солью (SHA-256)

Учебный пример. Демонстрирует:
  1. Почему одинаковые пароли без соли дают одинаковый хеш (уязвимость).
  2. Генерацию случайной соли + хеширование SHA-256.
  3. Проверку пароля при входе.

⚠️  PRODUCTION WARNING:
    SHA-256 — слишком быстрый для хранения паролей.
    В реальных системах используй:
      - argon2id  → pip install argon2-cffi
      - bcrypt    → pip install bcrypt
    Они специально медленные и memory-hard.
"""

import hashlib
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Optional


# ---------------------------------------------------------------------------
# Константы
# ---------------------------------------------------------------------------
SALT_BYTES = 32          # 256-bit соль
HASH_ITERATIONS = 100_000  # PBKDF2 итерации (замедляем SHA-256 до приемлемости)
HASH_ALGORITHM = "sha256"


# ---------------------------------------------------------------------------
# Модель хранимых данных
# ---------------------------------------------------------------------------
@dataclass
class UserCredential:
    """Запись в «базе данных» пользователей."""
    username: str
    salt_hex: str          # соль в hex-строке (хранится открыто, это нормально)
    password_hash_hex: str # итоговый хеш


# ---------------------------------------------------------------------------
# "База данных" (in-memory, имитация)
# ---------------------------------------------------------------------------
_user_db: dict[str, UserCredential] = {}


# ---------------------------------------------------------------------------
# Утилиты хеширования
# ---------------------------------------------------------------------------

def _generate_salt() -> bytes:
    """Криптографически безопасная случайная соль."""
    return secrets.token_bytes(SALT_BYTES)


def _hash_password(password: str, salt: bytes) -> str:
    """
    Хеширует пароль + соль через PBKDF2-HMAC-SHA256.

    PBKDF2 — это SHA-256, но с N итерациями, что делает brute-force
    в HASH_ITERATIONS раз дороже по времени.

    Args:
        password: открытый пароль
        salt:     случайные байты соли

    Returns:
        hex-строка финального хеша
    """
    dk = hashlib.pbkdf2_hmac(
        hash_name=HASH_ALGORITHM,
        password=password.encode("utf-8"),
        salt=salt,
        iterations=HASH_ITERATIONS,
    )
    return dk.hex()


def _hash_without_salt(password: str) -> str:
    """
    Хеш БЕЗ соли — только для демонстрации уязвимости.
    ❌ Никогда не используй в реальном коде!
    """
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Слой сервиса (бизнес-логика)
# ---------------------------------------------------------------------------

def register_user(username: str, password: str) -> None:
    """
    Регистрация нового пользователя.

    Шаги:
      1. Генерируем уникальную соль.
      2. Хешируем пароль + соль.
      3. Сохраняем (username, salt, hash) — пароль нигде не хранится.

    Args:
        username: имя пользователя
        password: открытый пароль

    Raises:
        ValueError: если пользователь уже существует
    """
    if username in _user_db:
        raise ValueError(f"Пользователь '{username}' уже существует.")

    salt = _generate_salt()
    password_hash = _hash_password(password, salt)

    _user_db[username] = UserCredential(
        username=username,
        salt_hex=salt.hex(),
        password_hash_hex=password_hash,
    )
    print(f"[+] Пользователь '{username}' зарегистрирован.")
    print(f"    Соль (hex): {salt.hex()[:16]}...  ({SALT_BYTES * 8} бит)")
    print(f"    Хеш:        {password_hash[:16]}...")


def login_user(username: str, password: str) -> bool:
    """
    Проверка пароля при входе.

    Шаги:
      1. Достаём запись пользователя из БД.
      2. Берём сохранённую соль.
      3. Хешируем введённый пароль + та же соль.
      4. Сравниваем хеши через secrets.compare_digest (защита от timing attack).

    Args:
        username: имя пользователя
        password: введённый пароль

    Returns:
        True если пароль верный, False — нет
    """
    credential: Optional[UserCredential] = _user_db.get(username)
    if credential is None:
        # Не раскрываем, существует ли пользователь (информационная безопасность)
        time.sleep(0.1)  # Фиксированная задержка против user enumeration
        print(f"[-] Вход отклонён для '{username}'.")
        return False

    salt = bytes.fromhex(credential.salt_hex)
    candidate_hash = _hash_password(password, salt)

    # secrets.compare_digest — константное время сравнения (timing-safe)
    is_valid = secrets.compare_digest(candidate_hash, credential.password_hash_hex)

    if is_valid:
        print(f"[+] Пользователь '{username}': вход выполнен успешно.")
    else:
        print(f"[-] Пользователь '{username}': неверный пароль.")

    return is_valid


# ---------------------------------------------------------------------------
# Демонстрации
# ---------------------------------------------------------------------------

def demo_without_salt() -> None:
    """
    Демонстрация уязвимости: одинаковые пароли → одинаковый хеш.

    Атакующий, получив БД, может:
      1. Построить rainbow table (заранее хешировать миллионы паролей).
      2. Сразу найти тех, у кого одинаковые хеши → одинаковые пароли.
    """
    print("\n" + "=" * 60)
    print("❌  УЯЗВИМОСТЬ: Хеш БЕЗ соли")
    print("=" * 60)

    passwords = ["qwerty123", "qwerty123", "password", "qwerty123"]
    users = ["alice", "bob", "charlie", "dave"]

    print(f"\n{'Пользователь':<12}  {'Пароль':<12}  {'SHA-256 хеш (первые 20 символов)'}")
    print("-" * 55)
    for user, pwd in zip(users, passwords):
        h = _hash_without_salt(pwd)
        print(f"{user:<12}  {pwd:<12}  {h[:20]}...")

    print()
    print("⚠️  Alice, Bob и Dave имеют ОДИНАКОВЫЙ хеш!")
    print("   Атакующий видит: 3 одинаковых хеша → 3 одинаковых пароля.")
    print("   Rainbow table: один раз посчитал 'qwerty123' → нашёл всех трёх.")


def demo_with_salt() -> None:
    """
    Демонстрация правильного подхода: уникальная соль для каждого пользователя.
    Даже одинаковые пароли дают РАЗНЫЕ хеши.
    """
    print("\n" + "=" * 60)
    print("✅  ПРАВИЛЬНО: Хеш С уникальной солью (PBKDF2-SHA256)")
    print("=" * 60)

    same_password = "qwerty123"
    users = ["alice", "bob", "dave"]

    print(f"\n{'Пользователь':<12}  {'Пароль':<12}  {'Соль (первые 8 hex)':<20}  {'Хеш (первые 20 символов)'}")
    print("-" * 75)
    for user in users:
        salt = _generate_salt()
        h = _hash_password(same_password, salt)
        print(f"{user:<12}  {same_password:<12}  {salt.hex()[:8]}...         {h[:20]}...")

    print()
    print("✅  Все три хеша РАЗНЫЕ, несмотря на одинаковый пароль!")
    print("   Rainbow table бесполезна: для каждой записи нужна отдельная атака.")
    print(f"   Сложность brute-force возрастает в {HASH_ITERATIONS:,} раз (итерации PBKDF2).")


def demo_registration_and_login() -> None:
    """Полный цикл: регистрация → верный вход → неверный вход."""
    print("\n" + "=" * 60)
    print("🔐  Полный цикл: регистрация и вход")
    print("=" * 60)

    print("\n--- Регистрация ---")
    register_user("alice", "MySecret!42")
    register_user("bob", "MySecret!42")   # тот же пароль — но хеши будут разными

    print("\n--- Вход (верные пароли) ---")
    login_user("alice", "MySecret!42")
    login_user("bob", "MySecret!42")

    print("\n--- Вход (неверный пароль) ---")
    login_user("alice", "wrongpassword")

    print("\n--- Вход (несуществующий пользователь) ---")
    login_user("mallory", "hack")

    print("\n--- Сравниваем хеши Alice и Bob (одинаковый пароль!) ---")
    alice = _user_db["alice"]
    bob   = _user_db["bob"]
    print(f"  Alice хеш: {alice.password_hash_hex[:24]}...")
    print(f"  Bob   хеш: {bob.password_hash_hex[:24]}...")
    are_equal = alice.password_hash_hex == bob.password_hash_hex
    print(f"  Хеши одинаковые? → {'ДА ❌' if are_equal else 'НЕТ ✅ (соль работает!)'}")


# ---------------------------------------------------------------------------
# Точка входа
# ---------------------------------------------------------------------------

def main() -> None:
    print("╔══════════════════════════════════════════════════════════╗")
    print("║   Тема 4: Хеширование паролей с солью (SHA-256/PBKDF2)  ║")
    print("╚══════════════════════════════════════════════════════════╝")

    demo_without_salt()
    demo_with_salt()
    demo_registration_and_login()

    print("\n" + "=" * 60)
    print("📌  Итоги:")
    print("  • Без соли:   rainbow table атака, видно совпадение паролей")
    print("  • С солью:    каждый хеш уникален, словари и rainbow tables не работают")
    print("  • PBKDF2:     итерации замедляют brute-force в 100 000 раз")
    print(f"  • Соль:       {SALT_BYTES * 8} бит — достаточно для практической уникальности")
    print()
    print("🚀  В production используй: argon2id (pip install argon2-cffi)")
    print("=" * 60)


if __name__ == "__main__":
    main()
