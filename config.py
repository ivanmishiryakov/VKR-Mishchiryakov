# config.py
import os
from cryptography.fernet import Fernet


# --- ПУТЬ К БАЗЕ ДАННЫХ В ЗАЩИЩЁННОЙ ПАПКЕ ---
DB_PATH = r"C:\Users\Admin\Desktop\прога диплом\secure_blockvote\blockvote.db"


# --- ПУТЬ К ФАЙЛУ С КЛЮЧОМ ШИФРОВАНИЯ ---
ENC_KEY_FILE = os.path.join(
    r"C:\Users\Admin\Desktop\прога диплом\secure_blockvote",
    "enc_key.key"
)


def load_enc_key() -> bytes:
    """
    Загружает ключ шифрования Fernet из файла.
    Если файла нет — генерирует новый и сохраняет.
    Делается ОДИН раз.
    """
    # файл уже существует → читаем
    if os.path.exists(ENC_KEY_FILE):
        with open(ENC_KEY_FILE, "rb") as f:
            return f.read().strip()

    # файла нет → генерируем ключ, сохраняем, возвращаем
    key = Fernet.generate_key()
    with open(ENC_KEY_FILE, "wb") as f:
        f.write(key)
    return key


class Config:
    # Основной ключ Flask (для cookie)
    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev_secret_key_change_me"

    # --- Подключение к SQLite ---
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{DB_PATH}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Сложность PoW для блокчейна ---
    POW_DIFFICULTY_PREFIX = "0000"

    # --- Ключ и объект Fernet для шифрования данных в БД ---
    ENC_KEY = load_enc_key()
    FERNET = Fernet(ENC_KEY)

    # HTTPS / Security
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True
