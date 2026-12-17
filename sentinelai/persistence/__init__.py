"""Database extension and SQLAlchemy persistence models."""

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

__all__ = ["db"]
