import logging
from unittest.mock import patch

import pytest

from superagentx_handlers.payments import StripeHandler

logger = logging.getLogger(__name__)

'''
  Run Pytest (no network; aiohttp is mocked):

    1.pytest --log-cli-level=INFO tests/handlers/test_stripe_handler.py::TestStripeHandler::test_get_subscription
    2.pytest --log-cli-level=INFO tests/handlers/test_stripe_handler.py::TestStripeHandler::test_change_subscription
    3.pytest --log-cli-level=INFO tests/handlers/test_stripe_handler.py::TestStripeHandler::test_pause_subscription
    4.pytest --log-cli-level=INFO tests/handlers/test_stripe_handler.py::TestStripeHandler::test_get_invoice
    5.pytest --log-cli-level=INFO tests/handlers/test_stripe_handler.py::TestStripeHandler::test_list_invoices
    6.pytest --log-cli-level=INFO tests/handlers/test_stripe_handler.py::TestStripeHandler::test_create_refund

'''

FAKE_KEY = "sk_test_fake"

SUBSCRIPTION = {
    "id": "sub_1",
    "object": "subscription",
    "status": "active",
    "customer": "cus_1",
    "currency": "usd",
    "created": 1700000000,
    "current_period_end": 1702592000,
    "cancel_at_period_end": False,
    "pause_collection": None,
    "latest_invoice": "in_1",
    "default_payment_method": "pm_secret_card",
    "items": {"data": [{
        "id": "si_1",
        "quantity": 1,
        "price": {"id": "price_basic", "product": "prod_1", "unit_amount": 1000,
                  "currency": "usd", "recurring": {"interval": "month"}},
    }]},
}

INVOICE = {
    "id": "in_1",
    "number": "A-0001",
    "status": "paid",
    "customer": "cus_1",
    "customer_email": "someone@example.com",
    "subscription": "sub_1",
    "currency": "usd",
    "total": 1000,
    "amount_due": 1000,
    "amount_paid": 1000,
    "amount_remaining": 0,
    "created": 1700000000,
    "hosted_invoice_url": "https://invoice.stripe.com/i/in_1",
}


class FakeResponse:
    def __init__(self, status: int, body: dict):
        self.status = status
        self._body = body

    async def json(self, content_type=None):
        return self._body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeSession:
    """Stands in for aiohttp.ClientSession: records each request and replays queued responses."""

    def __init__(self, responses: list[tuple[int, dict]]):
        self.responses = list(responses)
        self.calls: list[dict] = []

    def __call__(self, *args, **kwargs):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def request(self, method, url, params=None, data=None, headers=None):
        self.calls.append({"method": method, "url": url, "params": params, "data": data, "headers": headers})
        status, body = self.responses.pop(0)
        return FakeResponse(status, body)


def mock_stripe(*responses: tuple[int, dict]) -> tuple[FakeSession, object]:
    session = FakeSession(list(responses))
    return session, patch("superagentx_handlers.payments.stripe_handler.aiohttp.ClientSession", session)


@pytest.fixture
def stripe_handler() -> StripeHandler:
    return StripeHandler(api_key=FAKE_KEY)


class TestStripeHandler:

    async def test_get_subscription(self, stripe_handler: StripeHandler):
        session, patcher = mock_stripe((200, {"data": [SUBSCRIPTION], "has_more": False}))
        with patcher:
            res = await stripe_handler.get_subscription(customer_id="cus_1")
        logger.info(f"Result: {res}")
        call = session.calls[0]
        assert call["method"] == "GET" and call["url"] == "https://api.stripe.com/v1/subscriptions"
        assert ("customer", "cus_1") in call["params"]
        assert call["headers"]["Authorization"] == f"Bearer {FAKE_KEY}"
        sub = res["subscriptions"][0]
        assert sub["id"] == "sub_1" and sub["status"] == "active"
        assert sub["items"][0]["price_id"] == "price_basic"
        assert "default_payment_method" not in sub
        assert FAKE_KEY not in str(res)

    async def test_change_subscription(self, stripe_handler: StripeHandler):
        updated = {**SUBSCRIPTION, "items": {"data": [{
            "id": "si_1", "quantity": 1, "price": {"id": "price_pro", "unit_amount": 3000, "currency": "usd"},
        }]}}
        session, patcher = mock_stripe((200, SUBSCRIPTION), (200, updated))
        with patcher:
            res = await stripe_handler.change_subscription(
                subscription_id="sub_1", price_id="price_pro", proration_behavior="always_invoice"
            )
        logger.info(f"Result: {res}")
        post = session.calls[1]
        assert post["method"] == "POST" and post["url"].endswith("/subscriptions/sub_1")
        assert post["data"] == [
            ("items[0][id]", "si_1"),
            ("items[0][price]", "price_pro"),
            ("proration_behavior", "always_invoice"),
        ]
        assert res["subscription"]["items"][0]["price_id"] == "price_pro"

    async def test_pause_subscription(self, stripe_handler: StripeHandler):
        paused = {**SUBSCRIPTION, "pause_collection": {"behavior": "keep_as_draft", "resumes_at": 1710000000}}
        session, patcher = mock_stripe((200, paused))
        with patcher:
            res = await stripe_handler.pause_subscription(
                subscription_id="sub_1", behavior="keep_as_draft", resumes_at=1710000000
            )
        logger.info(f"Result: {res}")
        assert session.calls[0]["data"] == [
            ("pause_collection[behavior]", "keep_as_draft"),
            ("pause_collection[resumes_at]", "1710000000"),
        ]
        assert res["subscription"]["pause_collection"]["behavior"] == "keep_as_draft"

    async def test_get_invoice(self, stripe_handler: StripeHandler):
        session, patcher = mock_stripe((200, INVOICE))
        with patcher:
            res = await stripe_handler.get_invoice(invoice_id="in_1")
        logger.info(f"Result: {res}")
        assert session.calls[0]["url"].endswith("/invoices/in_1")
        assert res["invoice"]["status"] == "paid"
        assert res["invoice"]["hosted_invoice_url"] == "https://invoice.stripe.com/i/in_1"
        assert "customer_email" not in res["invoice"]

    async def test_list_invoices(self, stripe_handler: StripeHandler):
        error = {"error": {"type": "invalid_request_error", "code": "resource_missing",
                           "message": "No such customer: 'cus_x'"}}
        session, patcher = mock_stripe((404, error))
        with patcher:
            res = await stripe_handler.list_invoices(customer_id="cus_x", limit=5, status="open")
        logger.info(f"Result: {res}")
        assert ("status", "open") in session.calls[0]["params"]
        assert res == {"error": {"status": 404, "code": "resource_missing",
                                 "message": "No such customer: 'cus_x'"}}

    async def test_create_refund(self, stripe_handler: StripeHandler):
        refund = {"id": "re_1", "status": "succeeded", "amount": 500, "currency": "usd",
                  "payment_intent": "pi_1", "charge": "ch_1", "reason": "requested_by_customer",
                  "created": 1700000100}
        session, patcher = mock_stripe((200, refund))
        with patcher:
            res = await stripe_handler.create_refund(
                payment_intent_id="pi_1", amount=500, reason="requested_by_customer"
            )
        logger.info(f"Result: {res}")
        call = session.calls[0]
        assert call["method"] == "POST" and call["url"].endswith("/refunds")
        assert call["data"] == [("payment_intent", "pi_1"), ("amount", "500"), ("reason", "requested_by_customer")]
        assert call["headers"]["Idempotency-Key"] == res["idempotency_key"]
        assert res["refund"]["id"] == "re_1" and res["refund"]["amount"] == 500
