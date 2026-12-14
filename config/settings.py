from pathlib import Path

import environ

BASE_DIR = Path(__file__).resolve().parent.parent

env = environ.Env(
    DEBUG=(bool, False),
    EVENT_RETENTION_DAYS=(int, 30),
    SECURE_COOKIES=(bool, False),
    NOTIFY_MIN_SEVERITY=(int, 3),
    EMAIL_PORT=(int, 25),
    EMAIL_USE_TLS=(bool, False),
    DEVICE_CLOCK_DRIFT_SECONDS=(int, 120),
    DEVICE_MISSED_HEARTBEATS=(int, 3),
    SENSOR_MAX_BODY_BYTES=(int, 4096),
    STRUCTURED_MAX_EVENT_BYTES=(int, 16384),
    ATTACK_VERSION=(str, "18"),
    BASELINE_WINDOW_DAYS=(int, 14),
    BASELINE_MIN_LOGINS=(int, 20),
    BASELINE_MIN_DAYS=(int, 3),
    BASELINE_RARE_HOUR_FRACTION=(float, 0.02),
    BASELINE_VOLUME_BUCKET_MINUTES=(int, 5),
    BASELINE_VOLUME_SIGMA=(float, 6),
    BASELINE_VOLUME_MIN_COUNT=(int, 50),
    BASELINE_VOLUME_MIN_MEDIAN_FOR_DROP=(int, 5),
    QUEUE_BACKLOG_THRESHOLD=(int, 500),
    WORKER_LAG_SECONDS=(int, 60),
    WORKER_PING_STALE_SECONDS=(int, 120),
)
environ.Env.read_env(BASE_DIR / ".env")

SECRET_KEY = env("SECRET_KEY")
DEBUG = env("DEBUG")
ALLOWED_HOSTS = env.list(
    "ALLOWED_HOSTS", default=["localhost", "127.0.0.1"]
)

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "core",
    "events",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "events.context_processors.navigation_counts",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

DATABASES = {"default": env.db("DATABASE_URL")}

AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": (
            "django.contrib.auth.password_validation."
            "UserAttributeSimilarityValidator"
        ),
    },
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    },
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
WHITENOISE_USE_FINDERS = True

LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "login"
SESSION_COOKIE_AGE = 28800
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = env("SECURE_COOKIES")
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = env("SECURE_COOKIES")

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

RULES_DIR = BASE_DIR / "rules"
REDIS_URL = env("REDIS_URL")
EVENT_RETENTION_DAYS = env("EVENT_RETENTION_DAYS")
DEVICE_CLOCK_DRIFT_SECONDS = env("DEVICE_CLOCK_DRIFT_SECONDS")
DEVICE_MISSED_HEARTBEATS = env("DEVICE_MISSED_HEARTBEATS")
SENSOR_MAX_BODY_BYTES = env("SENSOR_MAX_BODY_BYTES")
WINDOWS_ALLOWED_EVENTS = env.list(
    "WINDOWS_ALLOWED_EVENTS",
    default=[
        "Security:4624",
        "Security:4625",
        "Security:4698",
        "Security:4720",
        "Security:4732",
        "Security:1102",
        "Microsoft-Windows-Sysmon/Operational:1",
    ],
)
STRUCTURED_MAX_EVENT_BYTES = env("STRUCTURED_MAX_EVENT_BYTES")
ATTACK_VERSION = env("ATTACK_VERSION")
BASELINE_WINDOW_DAYS = env("BASELINE_WINDOW_DAYS")
BASELINE_MIN_LOGINS = env("BASELINE_MIN_LOGINS")
BASELINE_MIN_DAYS = env("BASELINE_MIN_DAYS")
BASELINE_RARE_HOUR_FRACTION = env("BASELINE_RARE_HOUR_FRACTION")
BASELINE_VOLUME_BUCKET_MINUTES = env("BASELINE_VOLUME_BUCKET_MINUTES")
BASELINE_VOLUME_SIGMA = env("BASELINE_VOLUME_SIGMA")
BASELINE_VOLUME_MIN_COUNT = env("BASELINE_VOLUME_MIN_COUNT")
BASELINE_VOLUME_MIN_MEDIAN_FOR_DROP = env(
    "BASELINE_VOLUME_MIN_MEDIAN_FOR_DROP"
)
QUEUE_BACKLOG_THRESHOLD = env("QUEUE_BACKLOG_THRESHOLD")
WORKER_LAG_SECONDS = env("WORKER_LAG_SECONDS")
WORKER_PING_STALE_SECONDS = env("WORKER_PING_STALE_SECONDS")
NOTIFY_MIN_SEVERITY = env("NOTIFY_MIN_SEVERITY")
NOTIFY_EMAIL_TO = env.list("NOTIFY_EMAIL_TO", default=[])
WEBHOOK_URL = env("WEBHOOK_URL", default="")
WEBHOOK_SECRET = env("WEBHOOK_SECRET", default="")
SITE_URL = env("SITE_URL", default="http://localhost:8000")
EMAIL_BACKEND = env(
    "EMAIL_BACKEND",
    default="django.core.mail.backends.console.EmailBackend",
)
EMAIL_HOST = env("EMAIL_HOST", default="localhost")
EMAIL_PORT = env("EMAIL_PORT")
EMAIL_HOST_USER = env("EMAIL_HOST_USER", default="")
EMAIL_HOST_PASSWORD = env("EMAIL_HOST_PASSWORD", default="")
EMAIL_USE_TLS = env("EMAIL_USE_TLS")
DEFAULT_FROM_EMAIL = env("DEFAULT_FROM_EMAIL", default="gridwatch@localhost")
CELERY_BROKER_URL = REDIS_URL
CELERY_TASK_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_IGNORE_RESULT = True
CELERY_TIMEZONE = "UTC"
