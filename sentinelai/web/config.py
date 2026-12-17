"""Application configuration defaults for local and test environments."""

from sentinelai import __version__


class Config:
    """Configuration values that are independent of the Flask instance path."""

    TESTING = False
    APPLICATION_NAME = "SentinelAI"
    APPLICATION_VERSION = __version__
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    AUTH_LOGIN_FAILURE_LIMIT = 5
    AUTH_LOCKOUT_SECONDS = 300
    PERMANENT_SESSION_LIFETIME = 1800
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_REFRESH_EACH_REQUEST = True
    WTF_CSRF_ENABLED = True
    STATISTICAL_MINIMUM_BASELINE_EVENTS = 10
    STATISTICAL_CONTAMINATION = 0.1
    STATISTICAL_ANOMALY_THRESHOLD = -0.1
    STATISTICAL_RANDOM_STATE = 42
    INTEGRATION_PROVIDER = "disabled"
    ELASTICSEARCH_URL = None
    ELASTICSEARCH_INDEX = None
    ELASTICSEARCH_API_KEY = None
    INTEGRATION_TIMEOUT = 5.0
    INTEGRATION_BATCH_SIZE = 100
