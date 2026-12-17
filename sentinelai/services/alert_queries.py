"""Read-only query operations for the analyst alert interface."""

from dataclasses import dataclass
from math import ceil

from sentinelai.persistence.models import Alert


@dataclass(frozen=True)
class AlertPage:
    """A bounded page of alerts for presentation."""

    items: list[Alert]
    page: int
    per_page: int
    total: int
    pages: int


class AlertQueryService:
    """Query alerts without exposing SQL or persistence details to views."""

    MAX_PER_PAGE = 100

    def list_alerts(self, page: int = 1, per_page: int = 20) -> AlertPage:
        if page < 1:
            raise ValueError("page must be positive")
        if per_page < 1 or per_page > self.MAX_PER_PAGE:
            raise ValueError("per_page must be between 1 and 100")
        query = Alert.query.order_by(Alert.created_at.desc(), Alert.id.desc())
        total = query.count()
        items = query.offset((page - 1) * per_page).limit(per_page).all()
        return AlertPage(
            items=items,
            page=page,
            per_page=per_page,
            total=total,
            pages=ceil(total / per_page) if total else 0,
        )

    def get_alert(self, alert_id: int) -> Alert | None:
        return Alert.query.filter_by(id=alert_id).first()
