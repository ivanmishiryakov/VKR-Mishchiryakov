# contracts.py
import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def generate_address(prefix: str = "ctr") -> str:
    base = f"{prefix}:{time.time()}"
    return sha256_hex(base)[:40]


@dataclass
class BaseVotingContract:
    """
    Базовый «смарт-контракт» голосования.
    — хранит варианты, голоса, кто за что голосовал
    — флаг активности (может быть закрыт вручную)
    """
    voting_id: int
    creator_id: int
    options: List[str]
    is_active: bool = True
    votes: Dict[str, int] = field(default_factory=dict)        # "Да" -> 10, "Нет" -> 3
    voters: Dict[int, str] = field(default_factory=dict)       #  user_id -> "Да"
    contract_address: str = field(default_factory=lambda: generate_address("ctr"))

    def __post_init__(self):
        if not self.options or not isinstance(self.options, list):
            raise ValueError("Список вариантов обязателен")
        # Инициализируем счётчики, если не были заданы
        if not self.votes:
            self.votes = {opt: 0 for opt in self.options}

    # ---------- Сериализация ----------
    def to_dict(self) -> dict:
        return {
            "type": self.__class__.__name__,
            "voting_id": self.voting_id,
            "creator_id": self.creator_id,
            "options": list(self.options),
            "is_active": bool(self.is_active),
            "votes": dict(self.votes),
            "voters": {int(k): str(v) for k, v in self.voters.items()},
            "contract_address": self.contract_address,
        }

    @classmethod
    def from_dict(cls, data: dict):
        obj = cls(
            voting_id=int(data["voting_id"]),
            creator_id=int(data["creator_id"]),
            options=list(data["options"]),
            is_active=bool(data.get("is_active", True)),
        )
        obj.votes = dict(data.get("votes", {opt: 0 for opt in obj.options}))
        obj.voters = {int(k): str(v) for k, v in data.get("voters", {}).items()}
        obj.contract_address = data.get("contract_address") or generate_address("ctr")
        return obj

    # ---------- Контрактные методы ----------
    def vote(self, voter_id: int, choice: str) -> str:
        if not self.is_active:
            raise ValueError("Голосование закрыто")
        if choice not in self.votes:
            raise ValueError("Неверный вариант")
        if voter_id in self.voters:
            raise ValueError("Пользователь уже голосовал")

        self.votes[choice] += 1
        self.voters[voter_id] = choice

        payload = json.dumps(
            {"voting_id": self.voting_id, "voter_id": voter_id, "choice": choice, "ts": time.time()},
            ensure_ascii=False
        )
        return sha256_hex(payload)

    def close_voting(self, caller_id: int) -> str:
        if caller_id != self.creator_id:
            raise PermissionError("Только создатель может закрыть голосование")
        if not self.is_active:
            return "already_closed"
        self.is_active = False
        return "closed"


@dataclass
class TimedVotingContract(BaseVotingContract):
    """
    Контракт с окном времени.
    """
    start_ts: float = 0.0
    end_ts: float = 0.0

    # ---------- Удобные свойства ----------
    @staticmethod
    def _now() -> float:
        return time.time()

    @property
    def has_started(self) -> bool:
        return (self.start_ts == 0) or (self._now() >= self.start_ts)

    @property
    def has_ended(self) -> bool:
        return (self.end_ts != 0) and (self._now() >= self.end_ts)

    @property
    def seconds_to_start(self) -> Optional[int]:
        if self.start_ts == 0:
            return None
        sec = int(self.start_ts - self._now())
        return max(sec, 0)

    @property
    def seconds_to_end(self) -> Optional[int]:
        if self.end_ts == 0:
            return None
        sec = int(self.end_ts - self._now())
        return max(sec, 0)

    def _within_window(self) -> bool:
        now = self._now()
        if self.start_ts and now < self.start_ts:
            return False
        if self.end_ts and now >= self.end_ts:
            return False
        return True

    # ---------- Сериализация ----------
    def to_dict(self) -> dict:
        d = super().to_dict()
        d.update({
            "start_ts": float(self.start_ts or 0),
            "end_ts": float(self.end_ts or 0),
        })
        return d

    @classmethod
    def from_dict(cls, data: dict):
        obj = cls(
            voting_id=int(data["voting_id"]),
            creator_id=int(data["creator_id"]),
            options=list(data["options"]),
            is_active=bool(data.get("is_active", True)),
            start_ts=float(data.get("start_ts", 0) or 0),
            end_ts=float(data.get("end_ts", 0) or 0),
        )
        obj.votes = dict(data.get("votes", {opt: 0 for opt in obj.options}))
        obj.voters = {int(k): str(v) for k, v in data.get("voters", {}).items()}
        obj.contract_address = data.get("contract_address") or generate_address("ctr")
        return obj

    # ---------- Контрактные методы ----------
    def vote(self, voter_id: int, choice: str) -> str:
        # Проверяем окно времени
        now = self._now()
        if self.start_ts and now < self.start_ts:
            raise ValueError("Голосование ещё не началось")
        if self.end_ts and now >= self.end_ts:
            # фиксируем состояние, чтобы UI и снапшот знали, что оно закрыто
            self.is_active = False
            raise ValueError("Голосование уже завершено")
        return super().vote(voter_id, choice)

    def close_voting(self, caller_id: int) -> str:
        # Разрешаем ручное закрытие в любой момент создателю
        return super().close_voting(caller_id)
