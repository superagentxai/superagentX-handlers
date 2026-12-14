import logging
from unittest.mock import MagicMock, patch

import pytest

from superagentx_handlers.zoho_help_desk import ZohoHelpDeskHandler

logger = logging.getLogger(__name__)

'''
  Run Pytest (no network or credentials needed; the Zoho Desk API is mocked):

    pytest --log-cli-level=INFO tests/handlers/test_zoho_help_desk_adapters.py
'''


@pytest.fixture
def zoho_handler() -> ZohoHelpDeskHandler:
    return ZohoHelpDeskHandler(org_id="123", auth_token="test-token", base_url="https://desk.zoho.com/api/v1")


def _response(body: dict) -> MagicMock:
    response = MagicMock()
    response.json.return_value = body
    response.raise_for_status.return_value = None
    return response


async def test_assign_ticket(zoho_handler: ZohoHelpDeskHandler):
    with patch("superagentx_handlers.zoho_help_desk.requests.patch",
               return_value=_response({"id": "1001", "assigneeId": "77", "status": "Open"})) as patched:
        result = await zoho_handler.assign_ticket("1001", "77")
    assert patched.call_args.args == ("https://desk.zoho.com/api/v1/tickets/1001",)
    assert patched.call_args.kwargs["json"] == {"assigneeId": "77"}
    assert patched.call_args.kwargs["headers"]["orgId"] == "123"
    assert result == {"ticket_id": "1001", "assignee_id": "77", "status": "Open"}


async def test_add_ticket_comment(zoho_handler: ZohoHelpDeskHandler):
    with patch("superagentx_handlers.zoho_help_desk.requests.post",
               return_value=_response({"id": "c-1", "isPublic": False,
                                       "commentedTime": "2026-12-14T10:00:00.000Z"})) as posted:
        result = await zoho_handler.add_ticket_comment("1001", "Checked with the warehouse.")
    assert posted.call_args.args == ("https://desk.zoho.com/api/v1/tickets/1001/comments",)
    assert posted.call_args.kwargs["json"] == {
        "content": "Checked with the warehouse.", "isPublic": False, "contentType": "plainText"
    }
    assert result["comment_id"] == "c-1" and result["is_public"] is False
