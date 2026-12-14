import logging
from unittest.mock import MagicMock, patch

from superagentx_handlers.google.calender import GoogleCalendarHandler

logger = logging.getLogger(__name__)

'''
  Run Pytest (no network or credentials needed; the Calendar API is mocked):

    pytest --log-cli-level=INFO tests/handlers/test_calendar_free_slots.py
'''


async def test_list_free_slots():
    service = MagicMock()
    service.freebusy.return_value.query.return_value.execute.return_value = {
        "calendars": {"primary": {"busy": [
            {"start": "2026-12-15T09:30:00Z", "end": "2026-12-15T10:00:00Z"},
            {"start": "2026-12-15T10:10:00Z", "end": "2026-12-15T11:00:00Z"},
        ]}}
    }
    with patch("superagentx_handlers.google.calender.build", return_value=service):
        handler = GoogleCalendarHandler(access_token="test-token")

    result = await handler.list_free_slots("2026-12-15T09:00:00Z", "2026-12-15T12:00:00Z", duration_minutes=30)

    body = service.freebusy.return_value.query.call_args.kwargs["body"]
    assert body["items"] == [{"id": "primary"}]
    assert result["status"] == "success"
    # 10:00-10:10 is shorter than 30 minutes and is left out.
    assert result["free_slots"] == [
        {"start": "2026-12-15T09:00:00+00:00", "end": "2026-12-15T09:30:00+00:00", "minutes": 30},
        {"start": "2026-12-15T11:00:00+00:00", "end": "2026-12-15T12:00:00+00:00", "minutes": 60},
    ]
