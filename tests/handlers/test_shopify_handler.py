import logging
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from superagentx_handlers.ecommerce.shopify import ShopifyHandler

logger = logging.getLogger(__name__)

'''
  Run Pytest (no network or credentials needed; the Shopify API is mocked):

    pytest --log-cli-level=INFO tests/handlers/test_shopify_handler.py
'''

ORDER = {
    "id": 450789469,
    "name": "#1001",
    "email": "jane.doe@example.com",
    "created_at": "2026-12-01T10:00:00-05:00",
    "financial_status": "paid",
    "fulfillment_status": None,
    "currency": "USD",
    "total_price": "59.00",
    "payment_details": {"credit_card_number": "•••• 4242"},
    "customer": {"id": 207119551, "first_name": "Jane", "email": "jane.doe@example.com", "phone": "+15551234567"},
    "line_items": [{"name": "T-shirt - M", "quantity": 2, "price": "29.50", "sku": "TS-M"}],
    "shipping_address": {"address1": "1 Main St", "city": "Ottawa", "province": "Ontario",
                         "zip": "K2P 1L4", "country_code": "CA", "phone": "+15551234567"},
}
PRODUCT = {
    "id": 632910392, "title": "T-shirt", "status": "active", "vendor": "Acme",
    "variants": [{"id": 808950810, "title": "M", "sku": "TS-M", "price": "29.50", "inventory_quantity": 12}],
}


@pytest.fixture
def shopify_handler() -> ShopifyHandler:
    return ShopifyHandler(shop_domain="test-shop.myshopify.com", access_token="shpat_test", api_version="2024-10")


def _fake_session(status: int, body: dict) -> MagicMock:
    response = MagicMock(status=status, reason="OK")
    response.json = AsyncMock(return_value=body)
    response_cm = MagicMock()
    response_cm.__aenter__ = AsyncMock(return_value=response)
    response_cm.__aexit__ = AsyncMock(return_value=False)
    session = MagicMock()
    session.request = MagicMock(return_value=response_cm)
    session_cm = MagicMock()
    session_cm.__aenter__ = AsyncMock(return_value=session)
    session_cm.__aexit__ = AsyncMock(return_value=False)
    return session_cm, session


class TestShopifyHandler:

    async def test_get_order(self, shopify_handler: ShopifyHandler):
        session_cm, session = _fake_session(200, {"order": ORDER})
        with patch("superagentx_handlers.ecommerce.shopify.aiohttp.ClientSession", return_value=session_cm):
            result = await shopify_handler.get_order("450789469")
        method, url = session.request.call_args.args
        assert method == "GET"
        assert url == "https://test-shop.myshopify.com/admin/api/2024-10/orders/450789469.json"
        assert session.request.call_args.kwargs["headers"]["X-Shopify-Access-Token"] == "shpat_test"
        order = result["order"]
        assert order["name"] == "#1001" and order["total_price"] == "59.00" and order["currency"] == "USD"
        assert order["line_items"] == [{"name": "T-shirt - M", "quantity": 2, "price": "29.50", "sku": "TS-M"}]
        assert order["customer"]["email"] == "***@example.com"
        assert order["shipping_address"]["phone"] == "***4567"
        assert "payment_details" not in order and "1 Main St" not in str(result) and "shpat_test" not in str(result)

    async def test_find_orders_by_customer(self, shopify_handler: ShopifyHandler):
        request = AsyncMock(side_effect=[({"customers": [{"id": 207119551}]}, None), ({"orders": [ORDER]}, None)])
        with patch.object(shopify_handler, "_request", request):
            result = await shopify_handler.find_orders_by_customer("jane.doe@example.com", limit=5, status="open")
        assert result["customer_id"] == 207119551
        assert [o["id"] for o in result["orders"]] == [450789469]
        assert request.await_args_list[1].args == ("GET", "customers/207119551/orders.json")
        assert request.await_args_list[1].kwargs["params"] == {"status": "open", "limit": 5}

    async def test_cancel_order(self, shopify_handler: ShopifyHandler):
        cancelled = {**ORDER, "cancelled_at": "2026-12-02T10:00:00-05:00", "cancel_reason": "customer"}
        request = AsyncMock(return_value=({"order": cancelled}, None))
        with patch.object(shopify_handler, "_request", request):
            result = await shopify_handler.cancel_order("450789469", reason="customer", restock=False)
        request.assert_awaited_once_with(
            "POST", "orders/450789469/cancel.json", json={"reason": "customer", "restock": False, "email": True}
        )
        assert result["order"]["cancel_reason"] == "customer"

    async def test_update_shipping_address(self, shopify_handler: ShopifyHandler):
        new_address = {"address1": "2 King St", "city": "Toronto", "zip": "M5H 1A1"}
        updated = {**ORDER, "shipping_address": {**ORDER["shipping_address"], **new_address}}
        request = AsyncMock(return_value=({"order": updated}, None))
        with patch.object(shopify_handler, "_request", request):
            result = await shopify_handler.update_shipping_address("450789469", new_address)
        request.assert_awaited_once_with(
            "PUT", "orders/450789469.json", json={"order": {"id": 450789469, "shipping_address": new_address}}
        )
        assert result["updated_fields"] == ["address1", "city", "zip"]
        assert result["shipping_address"]["city"] == "Toronto"

    async def test_get_product(self, shopify_handler: ShopifyHandler):
        request = AsyncMock(return_value=({"product": PRODUCT}, None))
        with patch.object(shopify_handler, "_request", request):
            result = await shopify_handler.get_product("632910392")
        request.assert_awaited_once_with("GET", "products/632910392.json")
        assert result["product"]["title"] == "T-shirt"
        assert result["product"]["variants"][0]["inventory_quantity"] == 12

    async def test_search_products(self, shopify_handler: ShopifyHandler):
        request = AsyncMock(return_value=({"products": [PRODUCT]}, None))
        with patch.object(shopify_handler, "_request", request):
            result = await shopify_handler.search_products("T-shirt", limit=3)
        request.assert_awaited_once_with("GET", "products.json", params={"title": "T-shirt", "limit": 3})
        assert [p["id"] for p in result["products"]] == [632910392]

    async def test_track_shipment(self, shopify_handler: ShopifyHandler):
        fulfillment = {
            "id": 255858046, "status": "success", "shipment_status": "in_transit",
            "tracking_company": "UPS", "tracking_number": "1Z2345", "tracking_numbers": ["1Z2345"],
            "tracking_url": "https://www.ups.com/track?tracknum=1Z2345", "tracking_urls": [],
            "line_items": [{"name": "T-shirt - M", "quantity": 2, "price": "29.50"}],
        }
        request = AsyncMock(return_value=({"fulfillments": [fulfillment]}, None))
        with patch.object(shopify_handler, "_request", request):
            result = await shopify_handler.track_shipment("450789469")
        request.assert_awaited_once_with("GET", "orders/450789469/fulfillments.json")
        shipment = result["fulfillments"][0]
        assert (shipment["tracking_company"], shipment["tracking_number"], shipment["shipment_status"]) == \
               ("UPS", "1Z2345", "in_transit")
        assert shipment["tracking_url"].startswith("https://www.ups.com/")
