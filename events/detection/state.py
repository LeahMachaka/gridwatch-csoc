import time
from abc import ABC, abstractmethod
from collections import defaultdict
from typing import Any

import redis
from django.conf import settings


class WindowStore(ABC):
    @abstractmethod
    def add(self, key: str, member: str, score: float, ttl_seconds: int) -> None:
        raise NotImplementedError

    @abstractmethod
    def trim(self, key: str, min_score: float) -> None:
        raise NotImplementedError

    @abstractmethod
    def count(self, key: str) -> int:
        raise NotImplementedError

    @abstractmethod
    def members(self, key: str, limit: int) -> list[str]:
        raise NotImplementedError

    @abstractmethod
    def delete(self, key: str) -> None:
        raise NotImplementedError


class RedisWindowStore(WindowStore):
    prefix = "gw:det:"

    def __init__(self, client: Any = None) -> None:
        self.client = client or redis.Redis.from_url(settings.REDIS_URL)

    def _key(self, key: str) -> str:
        if key.startswith(self.prefix):
            return key
        return f"{self.prefix}{key}"

    def add(self, key: str, member: str, score: float, ttl_seconds: int) -> None:
        redis_key = self._key(key)
        self.client.zadd(redis_key, {member: score})
        self.client.expire(redis_key, ttl_seconds)

    def trim(self, key: str, min_score: float) -> None:
        self.client.zremrangebyscore(self._key(key), "-inf", f"({min_score}")

    def count(self, key: str) -> int:
        return int(self.client.zcard(self._key(key)))

    def members(self, key: str, limit: int) -> list[str]:
        if limit <= 0:
            return []
        return [
            member.decode("utf-8") if isinstance(member, bytes) else member
            for member in self.client.zrange(self._key(key), 0, limit - 1)
        ]

    def delete(self, key: str) -> None:
        self.client.delete(self._key(key))


class MemoryWindowStore(WindowStore):
    def __init__(self) -> None:
        self._data: dict[str, dict[str, float]] = defaultdict(dict)
        self._expires: dict[str, float] = {}

    def _expire_if_needed(self, key: str) -> None:
        expires_at = self._expires.get(key)
        if expires_at is not None and expires_at <= time.monotonic():
            self.delete(key)

    def add(self, key: str, member: str, score: float, ttl_seconds: int) -> None:
        self._expire_if_needed(key)
        self._data[key][member] = score
        self._expires[key] = time.monotonic() + ttl_seconds

    def trim(self, key: str, min_score: float) -> None:
        self._expire_if_needed(key)
        members_to_remove = [
            member
            for member, score in self._data.get(key, {}).items()
            if score < min_score
        ]
        for member in members_to_remove:
            del self._data[key][member]

    def count(self, key: str) -> int:
        self._expire_if_needed(key)
        return len(self._data.get(key, {}))

    def members(self, key: str, limit: int) -> list[str]:
        if limit <= 0:
            return []
        self._expire_if_needed(key)
        sorted_members = sorted(
            self._data.get(key, {}).items(),
            key=lambda item: (item[1], item[0]),
        )
        return [member for member, _ in sorted_members[:limit]]

    def delete(self, key: str) -> None:
        self._data.pop(key, None)
        self._expires.pop(key, None)

    def clear(self) -> None:
        self._data.clear()
        self._expires.clear()


_store_override: WindowStore | None = None


def get_store() -> WindowStore:
    if _store_override is not None:
        return _store_override
    return RedisWindowStore()
