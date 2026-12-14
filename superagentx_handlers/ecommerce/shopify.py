import logging
import os
import re
from typing import Any

import aiohttp
from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

logger = logging.getLogger(__name__)

DEFAULT_API_VERSION = "2024-10"
CANCEL_REASONS = ("customer", "inventory", "fraud", "declined", "other")
ORDER_STATUSES = ("open", "closed", "cancelled", "any")
ADDRESS_FIELDS = (
    "address1", "address2", "city", "province", "zip", "country_code",
    "phone", "first_name", "last_name", "company",
)
MAX_LIMIT = 50
_NUMERIC_ID = re.compile(r"^[0-9]{1,20}$")
_SHOP_DOMAIN = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")
_API_VERSION = re.compile(r"^(\d{4}-\d{2}|unstable)$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _error(status: int, message: str) -> dict:
    return {"error": {"status": status, "message": message}}


def _mask_email(email: Any) -> str | None:
    if not email or not isinstance(email, str) or "@" not in email:
        return None
    return "***@" + email.rsplit("@", 1)[1]


def _mask_phone(phone: Any) -> str | None:
    if not phone or not isinstance(phone, str):
        return None
    digits = phone.strip()
    return "***" + digits[-4:] if len(digits) > 4 else "***"


def _clamp_limit(limit: Any) -> int:
    try:
        value = int(limit)
    except (TypeError, ValueError):
        value = 10
    return max(1, min(value, MAX_LIMIT))


def _line_items(items: Any) -> list[dict]:
    return [
        {
            "name": item.get("name") or item.get("title"),
            "quantity": item.get("quantity"),
            "price": item.get("price"),
            "sku": item.get("sku"),
        }
        for item in (items or [])
        if isinstance(item, dict)
    ]


def _address_summary(address: Any) -> dict | None:
    """City-level shipping address; street lines, names and the full phone number are left out."""
    if not isinstance(address, dict):
        return None
    return {
        "city": address.get("city"),
        "province": address.get("province"),
        "zip": address.get("zip"),
        "country_code": address.get("country_code"),
        "phone": _mask_phone(address.get("phone")),
    }


def _order_summary(order: dict) -> dict:
    customer = order.get("customer") if isinstance(order.get("customer"), dict) else {}
    return {
        "id": order.get("id"),
        "name": order.get("name"),
        "created_at": order.get("created_at"),
        "updated_at": order.get("updated_at"),
        "cancelled_at": order.get("cancelled_at"),
        "cancel_reason": order.get("cancel_reason"),
        "closed_at": order.get("closed_at"),
        "financial_status": order.get("financial_status"),
        "fulfillment_status": order.get("fulfillment_status"),
        "currency": order.get("currency"),
        "subtotal_price": order.get("subtotal_price"),
        "total_tax": order.get("total_tax"),
        "total_discounts": order.get("total_discounts"),
        "total_price": order.get("total_price"),
        "customer": {
            "id": customer.get("id"),
            "first_name": customer.get("first_name"),
            "email": _mask_email(customer.get("email") or order.get("email")),
        } if customer or order.get("email") else None,
        "line_items": _line_items(order.get("line_items")),
        "shipping_address": _address_summary(order.get("shipping_address")),
    }


def _product_summary(product: dict) -> dict:
    return {
        "id": product.get("id"),
        "title": product.get("title"),
        "status": product.get("status"),
        "vendor": product.get("vendor"),
        "product_type": product.get("product_type"),
        "handle": product.get("handle"),
        "tags": product.get("tags"),
        "created_at": product.get("created_at"),
        "updated_at": product.get("updated_at"),
        "variants": [
            {
                "id": variant.get("id"),
                "title": variant.get("title"),
                "sku": variant.get("sku"),
                "price": variant.get("price"),
                "inventory_quantity": variant.get("inventory_quantity"),
            }
            for variant in (product.get("variants") or [])
            if isinstance(variant, dict)
        ],
    }


def _fulfillment_summary(fulfillment: dict) -> dict:
    return {
        "id": fulfillment.get("id"),
        "status": fulfillment.get("status"),
        "shipment_status": fulfillment.get("shipment_status"),
        "tracking_company": fulfillment.get("tracking_company"),
        "tracking_number": fulfillment.get("tracking_number"),
        "tracking_numbers": fulfillment.get("tracking_numbers") or [],
        "tracking_url": fulfillment.get("tracking_url"),
        "tracking_urls": fulfillment.get("tracking_urls") or [],
        "created_at": fulfillment.get("created_at"),
        "updated_at": fulfillment.get("updated_at"),
        "line_items": _line_items(fulfillment.get("line_items")),
    }


class ShopifyHandler(BaseHandler):
    """
    ShopifyHandler — orders, catalog and shipment tracking through the Shopify Admin REST API.

    Responses are compact: ids, names, statuses, totals, currency, line items and dates.
    Payment details and the access token are never returned; customer e-mail is reduced to
    its domain and phone numbers to their last 4 characters.

        - get_order:               read one order.
        - find_orders_by_customer: read the orders of the customer with an e-mail address.
        - cancel_order:            cancel an order (CHANGES DATA; only after approval).
        - update_shipping_address: change an order's shipping address (CHANGES DATA; only after approval).
        - get_product:             read one product with its variants.
        - search_products:         find products whose title matches a query.
        - track_shipment:          read an order's fulfillments with tracking company, number, URL and status.
    """

    def __init__(
            self,
            *,
            shop_domain: str | None = None,
            access_token: str | None = None,
            api_version: str | None = None,
            **kwargs
    ):
        """
        Initialize ShopifyHandler.

        Args:
            shop_domain: the shop's domain, e.g. "my-store.myshopify.com". Defaults to env SHOPIFY_SHOP_DOMAIN.
            access_token: an Admin API access token. Defaults to env SHOPIFY_ACCESS_TOKEN.
            api_version: Admin API version, e.g. "2024-10". Defaults to env SHOPIFY_API_VERSION, then "2024-10".
            An empty string is treated as unset.
        """
        super().__init__(**kwargs)
        domain = shop_domain or os.getenv("SHOPIFY_SHOP_DOMAIN") or ""
        domain = domain.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
        self.shop_domain = domain or None
        self._access_token = access_token or os.getenv("SHOPIFY_ACCESS_TOKEN") or None
        self.api_version = api_version or os.getenv("SHOPIFY_API_VERSION") or DEFAULT_API_VERSION

    def __repr__(self) -> str:
        return f"ShopifyHandler(shop_domain={self.shop_domain!r}, api_version={self.api_version!r})"

    def _config_error(self) -> dict | None:
        if not self.shop_domain or not self._access_token:
            return _error(400, "Shopify is not configured: set shop_domain and access_token "
                               "(or SHOPIFY_SHOP_DOMAIN and SHOPIFY_ACCESS_TOKEN).")
        if not _SHOP_DOMAIN.match(self.shop_domain):
            return _error(400, "Shopify shop_domain is not a valid host name.")
        if not _API_VERSION.match(self.api_version):
            return _error(400, "Shopify api_version must look like YYYY-MM.")
        return None

    async def _request(
            self,
            method: str,
            path: str,
            *,
            params: dict | None = None,
            json: dict | None = None
    ) -> tuple[dict | None, dict | None]:
        """Calls the Admin API. Returns (data, None) on success or (None, error dict) on failure."""
        config_error = self._config_error()
        if config_error:
            return None, config_error
        url = f"https://{self.shop_domain}/admin/api/{self.api_version}/{path}"
        headers = {
            "X-Shopify-Access-Token": self._access_token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
                async with session.request(method, url, headers=headers, params=params, json=json) as response:
                    try:
                        body = await response.json(content_type=None)
                    except Exception:
                        body = None
                    if response.status >= 400:
                        message = None
                        if isinstance(body, dict):
                            message = body.get("errors") or body.get("error")
                        message = str(message or response.reason or "Shopify request failed")[:500]
                        logger.error("Shopify %s %s failed: %s %s", method, path, response.status, message)
                        return None, _error(response.status, message)
                    return (body if isinstance(body, dict) else {}), None
        except Exception as ex:
            logger.error("Shopify %s %s failed: %s", method, path, type(ex).__name__)
            return None, _error(503, f"Could not reach Shopify: {type(ex).__name__}")

    @staticmethod
    def _check_id(value: Any, name: str) -> dict | None:
        if not _NUMERIC_ID.match(str(value or "").strip()):
            return _error(400, f"{name} must be a numeric Shopify id.")
        return None

    @tool
    async def get_order(self, order_id: str) -> dict:
        """
        Read one order. Read-only.

        Args:
            order_id: the numeric Shopify order id (not the "#1001" order name).

        Returns:
            {"order": {id, name, dates, financial_status, fulfillment_status, currency, totals,
            customer (masked e-mail), line_items [name, quantity, price, sku], shipping_address (city level)}}
            or {"error": {"status", "message"}}.
        """
        invalid = self._check_id(order_id, "order_id")
        if invalid:
            return invalid
        data, error = await self._request("GET", f"orders/{str(order_id).strip()}.json")
        if error:
            return error
        return {"order": _order_summary(data.get("order") or {})}

    @tool
    async def find_orders_by_customer(self, email: str, limit: int = 10, status: str = "any") -> dict:
        """
        Find the orders of the customer with this e-mail address. Read-only.

        Args:
            email: the customer's e-mail address.
            limit: maximum number of orders to return (1-50, default 10).
            status: "open", "closed", "cancelled" or "any" (default).

        Returns:
            {"customer_id", "orders": [order summaries]} ({"orders": []} when no customer has that e-mail)
            or {"error": {"status", "message"}}.
        """
        email = (email or "").strip()
        if not _EMAIL.match(email):
            return _error(400, "email must be a valid e-mail address.")
        status = (status or "any").strip().lower()
        if status not in ORDER_STATUSES:
            return _error(400, f"status must be one of {', '.join(ORDER_STATUSES)}.")
        limit = _clamp_limit(limit)

        data, error = await self._request(
            "GET", "customers/search.json", params={"query": f"email:{email}", "limit": 1}
        )
        if error:
            return error
        customers = data.get("customers") or []
        if not customers:
            return {"customer_id": None, "orders": []}
        customer_id = customers[0].get("id")

        data, error = await self._request(
            "GET", f"customers/{customer_id}/orders.json", params={"status": status, "limit": limit}
        )
        if error:
            return error
        orders = [_order_summary(order) for order in (data.get("orders") or [])[:limit]]
        return {"customer_id": customer_id, "orders": orders}

    @tool
    async def cancel_order(
            self,
            order_id: str,
            reason: str = "customer",
            restock: bool = True,
            notify_customer: bool = True
    ) -> dict:
        """
        Cancel an order. CHANGES DATA in the shop and may e-mail the customer: call it only after
        a human has approved the cancellation. It does not refund the payment.

        Args:
            order_id: the numeric Shopify order id.
            reason: one of "customer", "inventory", "fraud", "declined", "other".
            restock: put the items back into inventory (default True).
            notify_customer: send the customer a cancellation e-mail (default True).

        Returns:
            {"order": order summary after cancellation} or {"error": {"status", "message"}}.
        """
        invalid = self._check_id(order_id, "order_id")
        if invalid:
            return invalid
        reason = (reason or "").strip().lower()
        if reason not in CANCEL_REASONS:
            return _error(400, f"reason must be one of {', '.join(CANCEL_REASONS)}.")
        data, error = await self._request(
            "POST",
            f"orders/{str(order_id).strip()}/cancel.json",
            json={"reason": reason, "restock": bool(restock), "email": bool(notify_customer)},
        )
        if error:
            return error
        return {"order": _order_summary(data.get("order") or {})}

    @tool
    async def update_shipping_address(self, order_id: str, address: dict) -> dict:
        """
        Change an order's shipping address. CHANGES DATA in the shop: call it only after approval.

        Args:
            order_id: the numeric Shopify order id.
            address: the fields to change. Allowed keys: address1, address2, city, province, zip,
                country_code, phone, first_name, last_name, company. Any other key is rejected.

        Returns:
            {"order_id", "updated_fields": [keys], "shipping_address": city-level address}
            or {"error": {"status", "message"}}.
        """
        invalid = self._check_id(order_id, "order_id")
        if invalid:
            return invalid
        if not isinstance(address, dict) or not address:
            return _error(400, "address must be a non-empty object.")
        unknown = sorted(str(key) for key in address if key not in ADDRESS_FIELDS)
        if unknown:
            return _error(400, f"address has keys that are not allowed: {', '.join(unknown)}. "
                               f"Allowed: {', '.join(ADDRESS_FIELDS)}.")
        if any(value is not None and not isinstance(value, str) for value in address.values()):
            return _error(400, "address values must be strings.")
        clean_id = str(order_id).strip()
        data, error = await self._request(
            "PUT",
            f"orders/{clean_id}.json",
            json={"order": {"id": int(clean_id), "shipping_address": dict(address)}},
        )
        if error:
            return error
        order = data.get("order") or {}
        return {
            "order_id": order.get("id", int(clean_id)),
            "updated_fields": sorted(address),
            "shipping_address": _address_summary(order.get("shipping_address")),
        }

    @tool
    async def get_product(self, product_id: str) -> dict:
        """
        Read one product with its variants. Read-only.

        Args:
            product_id: the numeric Shopify product id.

        Returns:
            {"product": {id, title, status, vendor, product_type, handle, tags, dates,
            variants [id, title, sku, price, inventory_quantity]}} or {"error": {"status", "message"}}.
        """
        invalid = self._check_id(product_id, "product_id")
        if invalid:
            return invalid
        data, error = await self._request("GET", f"products/{str(product_id).strip()}.json")
        if error:
            return error
        return {"product": _product_summary(data.get("product") or {})}

    @tool
    async def search_products(self, query: str, limit: int = 10) -> dict:
        """
        Find products whose title matches the query. Read-only.

        Args:
            query: the product title (or part of it) to look for.
            limit: maximum number of products to return (1-50, default 10).

        Returns:
            {"products": [product summaries]} or {"error": {"status", "message"}}.
        """
        query = (query or "").strip()
        if not query:
            return _error(400, "query must not be empty.")
        limit = _clamp_limit(limit)
        data, error = await self._request("GET", "products.json", params={"title": query[:255], "limit": limit})
        if error:
            return error
        return {"products": [_product_summary(product) for product in (data.get("products") or [])[:limit]]}

    @tool
    async def track_shipment(self, order_id: str) -> dict:
        """
        Read an order's shipments (fulfillments) with tracking details. Read-only.

        Args:
            order_id: the numeric Shopify order id.

        Returns:
            {"order_id", "fulfillments": [{id, status, shipment_status, tracking_company, tracking_number,
            tracking_numbers, tracking_url, tracking_urls, dates, line_items}]} ([] when nothing has shipped)
            or {"error": {"status", "message"}}.
        """
        invalid = self._check_id(order_id, "order_id")
        if invalid:
            return invalid
        clean_id = str(order_id).strip()
        data, error = await self._request("GET", f"orders/{clean_id}/fulfillments.json")
        if error:
            return error
        return {
            "order_id": int(clean_id),
            "fulfillments": [_fulfillment_summary(item) for item in (data.get("fulfillments") or [])],
        }
