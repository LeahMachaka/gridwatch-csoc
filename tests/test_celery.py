from config.celery import app


def test_notification_task_is_registered_after_default_modules_load():
    app.loader.import_default_modules()

    assert "events.notifications.notify_alert" in app.tasks
