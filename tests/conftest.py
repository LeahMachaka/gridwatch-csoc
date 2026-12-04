import pytest


@pytest.fixture(autouse=True)
def celery_tasks_eager(settings):
    settings.CELERY_TASK_ALWAYS_EAGER = True


@pytest.fixture(autouse=True)
def memory_detection_store(monkeypatch):
    from events.detection import engine_loader, state

    store = state.MemoryWindowStore()
    monkeypatch.setattr(state, "_store_override", store)
    engine_loader.reset_engine()
    yield store
    store.clear()
    engine_loader.reset_engine()
