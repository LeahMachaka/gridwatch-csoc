import pytest


@pytest.fixture(autouse=True)
def celery_tasks_eager(settings):
    settings.CELERY_TASK_ALWAYS_EAGER = True


@pytest.fixture(autouse=True)
def memory_detection_store(monkeypatch):
    from events.detection import state
    from events.detection.engine import reset_engine

    store = state.MemoryWindowStore()
    monkeypatch.setattr(state, "_store_override", store)
    reset_engine()
    yield store
    store.clear()
    reset_engine()
