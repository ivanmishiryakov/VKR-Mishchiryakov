# models.py
from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from flask import current_app
import pyotp

db = SQLAlchemy()


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    wallet_id = db.Column(db.String(64), unique=True, nullable=False)

    # Роль: 'admin' или 'user'
    role = db.Column(db.String(20), nullable=False, default="user")

    # Заблокирован ли пользователь
    is_blocked = db.Column(db.Boolean, nullable=False, default=False)

    # Секрет зашифрованная версия
    two_factor_secret_enc = db.Column(db.String(255), nullable=False)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        # Гарантируем, что роль и флаг блокировки есть
        if not getattr(self, "role", None):
            self.role = "user"
        if getattr(self, "is_blocked", None) is None:
            self.is_blocked = False

        # Если шифрованного секрета нет — генерируем новый
        if not getattr(self, "two_factor_secret_enc", None):
            raw_secret = pyotp.random_base32()
            self.two_factor_secret = raw_secret

    # ---------------- Пароль ----------------
    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    # ---------------- 2FA (TOTP) с шифрованием ----------------
    @property
    def two_factor_secret(self) -> str:
        enc = self.two_factor_secret_enc
        if not enc:
            raw = pyotp.random_base32()
            self.two_factor_secret = raw
            db.session.commit()
            return raw

        f = current_app.config["FERNET"]
        try:
            return f.decrypt(enc.encode("utf-8")).decode("utf-8")
        except Exception:
            raw = pyotp.random_base32()
            self.two_factor_secret = raw
            db.session.commit()
            return raw

    @two_factor_secret.setter
    def two_factor_secret(self, raw: str) -> None:
        """
        При установке секрета сразу шифруем и сохраняем в two_factor_secret_enc.
        """
        if not raw:
            raw = pyotp.random_base32()
        f = current_app.config["FERNET"]
        token = f.encrypt(raw.encode("utf-8")).decode("utf-8")
        self.two_factor_secret_enc = token

    def get_two_factor_uri(self) -> str:
        issuer = "BlockVote"
        totp = pyotp.TOTP(self.two_factor_secret)
        return totp.provisioning_uri(
            name=f"{issuer}:{self.username}",
            issuer_name=issuer,
        )

    def verify_totp(self, token: str) -> bool:
        totp = pyotp.TOTP(self.two_factor_secret)
        try:
            return totp.verify(token, valid_window=1)
        except Exception:
            return False


class Voting(db.Model):
    __tablename__ = "votings"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    options = db.Column(db.Text, nullable=False)  # JSON-строка со списком вариантов
    creator_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    contract_address = db.Column(db.String(64), unique=True, nullable=True)


class Vote(db.Model):
    __tablename__ = "votes"

    id = db.Column(db.Integer, primary_key=True)
    voting_id = db.Column(db.Integer, db.ForeignKey("votings.id"), nullable=False)
    voter_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    choice = db.Column(db.String(200), nullable=False)
    tx_hash = db.Column(db.String(64), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    __table_args__ = (
        db.UniqueConstraint("voting_id", "voter_id", name="uix_vote_once"),
    )


class Block(db.Model):
    __tablename__ = "blocks"

    id = db.Column(db.Integer, primary_key=True)
    index = db.Column(db.Integer, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    transactions = db.Column(db.Text, nullable=False)
    previous_hash = db.Column(db.String(64), nullable=False)
    nonce = db.Column(db.Integer, nullable=False, default=0)
    hash = db.Column(db.String(64), nullable=False)


class ChatMessage(db.Model):
    __tablename__ = "chat_messages"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    content = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class SmartContract(db.Model):
    __tablename__ = "smart_contracts"

    id = db.Column(db.Integer, primary_key=True)
    contract_address = db.Column(db.String(64), unique=True, nullable=False)
    voting_id = db.Column(db.Integer, db.ForeignKey("votings.id"), nullable=False)
    creator_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    contract_code = db.Column(db.Text, nullable=False)  # JSON-представление состояния


class ContractState(db.Model):
    __tablename__ = "contract_states"

    id = db.Column(db.Integer, primary_key=True)
    contract_address = db.Column(db.String(64), nullable=False, index=True)
    voting_id = db.Column(db.Integer, nullable=False)
    state_data = db.Column(db.Text, nullable=False)  # JSON-снимок
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)
