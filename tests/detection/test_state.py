from events.detection.state import MemoryWindowStore, RedisWindowStore


def test_memory_store_trims_sliding_window():
    store = MemoryWindowStore()
    store.add("window", "old", 10, 60)
    store.add("window", "boundary", 20, 60)
    store.add("window", "new", 30, 60)

    store.trim("window", 20)

    assert store.members("window", 10) == ["boundary", "new"]
    assert store.count("window") == 2


def test_memory_store_counts_distinct_members():
    store = MemoryWindowStore()
    store.add("distinct", "203.0.113.1", 10, 60)
    store.add("distinct", "203.0.113.1", 20, 60)
    store.add("distinct", "203.0.113.2", 30, 60)

    assert store.count("distinct") == 2
    assert store.members("distinct", 10) == [
        "203.0.113.1",
        "203.0.113.2",
    ]


def test_memory_store_refreshes_and_expires_ttl(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr("events.detection.state.time.monotonic", lambda: clock[0])
    store = MemoryWindowStore()
    store.add("ttl", "event-1", 1, 10)
    clock[0] = 105.0
    store.add("ttl", "event-2", 2, 20)

    clock[0] = 111.0
    assert store.count("ttl") == 2
    clock[0] = 126.0
    assert store.count("ttl") == 0


class FakeRedis:
    def __init__(self):
        self.calls = []

    def zadd(self, *args):
        self.calls.append(("zadd", *args))

    def expire(self, *args):
        self.calls.append(("expire", *args))

    def zremrangebyscore(self, *args):
        self.calls.append(("trim", *args))

    def zcard(self, *args):
        self.calls.append(("count", *args))
        return 2

    def zrange(self, *args):
        self.calls.append(("members", *args))
        return [b"one", b"two"]

    def delete(self, *args):
        self.calls.append(("delete", *args))


def test_redis_store_prefixes_key_sets_ttl_and_reads_sorted_set():
    client = FakeRedis()
    store = RedisWindowStore(client)

    store.add("rule:group", "event-1", 123.0, 60)
    store.trim("rule:group", 100.0)
    assert store.count("rule:group") == 2
    assert store.members("rule:group", 2) == ["one", "two"]
    store.delete("rule:group")

    assert client.calls[0] == ("zadd", "gw:det:rule:group", {"event-1": 123.0})
    assert client.calls[1] == ("expire", "gw:det:rule:group", 60)
    assert client.calls[2] == (
        "trim",
        "gw:det:rule:group",
        "-inf",
        "(100.0",
    )
    assert client.calls[-1] == ("delete", "gw:det:rule:group")
