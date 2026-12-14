import logging
import os
import uuid
from typing import Any

import aiohttp
from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

logger = logging.getLogger(__name__)

DEFAULT_API_BASE_URL = "https://api.stripe.com/v1"
PRORATION_BEHAVIORS = ("create_prorations", "none", "always_invoice")
PAUSE_BEHAVIORS = ("void", "keep_as_draft", "mark_uncollectible")
REFUND_REASONS = ("duplicate", "fraudulent", "requested_by_customer")
INVOICE_STATUSES = ("draft", "open", "paid", "uncollectible", "void")


def _blank(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _invalid(message: str) -> dict:
    return {"error": {"status": None, "code": "invalid_request", "message": message}}


def _id_of(value: Any) -> Any:
    """Stripe returns either an id string or an expanded object; keep only the id."""
    if isinstance(value, dict):
        return value.get("id")
    return value


def _compact_subscription(sub: dict) -> dict:
    items = []
    for item in (sub.get("items") or {}).get("data") or []:
        price = item.get("price") or {}
        recurring = price.get("recurring") or {}
        items.append({
            "id": item.get("id"),
            "price_id": price.get("id"),
            "product": _id_of(price.get("product")),
            "quantity": item.get("quantity"),
            "unit_amount": price.get("unit_amount"),
            "currency": price.get("currency"),
            "interval": recurring.get("interval"),
            "current_period_start": item.get("current_period_start"),
            "current_period_end": item.get("current_period_end"),
        })
    return {
        "id": sub.get("id"),
        "status": sub.get("status"),
        "customer": _id_of(sub.get("customer")),
        "currency": sub.get("currency"),
        "created": sub.get("created"),
        "current_period_start": sub.get("current_period_start"),
        "current_period_end": sub.get("current_period_end"),
        "cancel_at_period_end": sub.get("cancel_at_period_end"),
        "cancel_at": sub.get("cancel_at"),
        "canceled_at": sub.get("canceled_at"),
        "trial_end": sub.get("trial_end"),
        "pause_collection": sub.get("pause_collection"),
        "latest_invoice": _id_of(sub.get("latest_invoice")),
        "items": items,
    }


def _compact_invoice(inv: dict) -> dict:
    return {
        "id": inv.get("id"),
        "number": inv.get("number"),
        "status": inv.get("status"),
        "customer": _id_of(inv.get("customer")),
        "subscription": _id_of(inv.get("subscription")),
        "currency": inv.get("currency"),
        "total": inv.get("total"),
        "amount_due": inv.get("amount_due"),
        "amount_paid": inv.get("amount_paid"),
        "amount_remaining": inv.get("amount_remaining"),
        "created": inv.get("created"),
        "due_date": inv.get("due_date"),
        "period_start": inv.get("period_start"),
        "period_end": inv.get("period_end"),
        "hosted_invoice_url": inv.get("hosted_invoice_url"),
        "invoice_pdf": inv.get("invoice_pdf"),
    }


def _compact_refund(ref: dict) -> dict:
    return {
        "id": ref.get("id"),
        "status": ref.get("status"),
        "amount": ref.get("amount"),
        "currency": ref.get("currency"),
        "payment_intent": _id_of(ref.get("payment_intent")),
        "charge": _id_of(ref.get("charge")),
        "reason": ref.get("reason"),
        "created": ref.get("created"),
    }


class StripeHandler(BaseHandler):
    """
    StripeHandler — billing and refunds through the Stripe REST API.

        - get_subscription:    read one subscription by id, or a customer's subscriptions (read-only).
        - change_subscription: switch a subscription to another price (CHANGES billing).
        - pause_subscription:  pause payment collection on a subscription (CHANGES billing).
        - get_invoice:         read one invoice (read-only).
        - list_invoices:       list a customer's invoices, optionally by status (read-only).
        - create_refund:       refund a payment intent (MOVES MONEY; run only after human approval).

    The secret key comes from the `api_key` argument or the STRIPE_API_KEY env var. Results are
    compact: ids, status, amounts (smallest currency unit), currency, dates (Unix seconds) and
    invoice URLs; customer objects and card details are never returned.
    """

    def __init__(
            self,
            *,
            api_key: str | None = None,
            api_base_url: str | None = None,
            **kwargs
    ):
        """
        Initialize StripeHandler.

        Args:
            api_key: Stripe secret key. Defaults to env STRIPE_API_KEY.
            api_base_url: API base URL. Defaults to env STRIPE_API_BASE_URL, then https://api.stripe.com/v1.
        """
        super().__init__(**kwargs)
        # Agent configs carry empty strings for unset values: treat "" as unset.
        self._api_key = (api_key or "").strip() or os.getenv("STRIPE_API_KEY") or None
        self.api_base_url = (
            (api_base_url or "").strip() or os.getenv("STRIPE_API_BASE_URL") or DEFAULT_API_BASE_URL
        ).rstrip("/")

    async def _request(
            self,
            method: str,
            path: str,
            *,
            params: list[tuple[str, Any]] | None = None,
            data: list[tuple[str, Any]] | None = None,
            idempotency_key: str | None = None,
    ) -> dict:
        """Calls the Stripe API and returns the JSON body, or {"error": {...}} on failure."""
        if not self._api_key:
            return {"error": {"status": None, "code": "missing_api_key",
                              "message": "Stripe API key is not configured (api_key or STRIPE_API_KEY)."}}
        headers = {"Authorization": f"Bearer {self._api_key}"}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        url = f"{self.api_base_url}{path}"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.request(method, url, params=params, data=data, headers=headers) as resp:
                    try:
                        body = await resp.json(content_type=None)
                    except ValueError:
                        body = None
                    if resp.status >= 400:
                        err = body.get("error") if isinstance(body, dict) else None
                        err = err if isinstance(err, dict) else {}
                        logger.error(
                            "Stripe %s %s failed: status=%s code=%s",
                            method, path, resp.status, err.get("code") or err.get("type"),
                        )
                        return {"error": {
                            "status": resp.status,
                            "code": err.get("code") or err.get("type"),
                            "message": err.get("message") or f"Stripe returned HTTP {resp.status}",
                        }}
                    return body if isinstance(body, dict) else {}
        except aiohttp.ClientError as ex:
            logger.error("Stripe %s %s network error: %s", method, path, type(ex).__name__)
            return {"error": {"status": None, "code": "network_error", "message": str(ex)}}

    @tool
    async def get_subscription(
            self,
            subscription_id: str | None = None,
            customer_id: str | None = None,
    ) -> dict:
        """
        Read a Stripe subscription by id, or list a customer's subscriptions. Read-only.

        Args:
            subscription_id: Stripe subscription id (sub_...). Takes precedence when given.
            customer_id: Stripe customer id (cus_...); used when subscription_id is not given.
                Returns up to 10 subscriptions of any status.

        Returns:
            With subscription_id: {"subscription": {...}}. With customer_id: {"customer_id", "subscriptions": [...]}.
            Each subscription has id, status, customer, currency, period dates (Unix seconds),
            cancel_at_period_end, pause_collection, latest_invoice and items (price_id, unit_amount, interval).
            On failure: {"error": {"status", "code", "message"}}.
        """
        if not _blank(subscription_id):
            res = await self._request("GET", f"/subscriptions/{subscription_id.strip()}")
            return res if "error" in res else {"subscription": _compact_subscription(res)}
        if not _blank(customer_id):
            res = await self._request(
                "GET", "/subscriptions",
                params=[("customer", customer_id.strip()), ("status", "all"), ("limit", "10")],
            )
            if "error" in res:
                return res
            return {
                "customer_id": customer_id.strip(),
                "subscriptions": [_compact_subscription(s) for s in res.get("data") or []],
            }
        return _invalid("Give subscription_id or customer_id.")

    @tool
    async def change_subscription(
            self,
            subscription_id: str,
            price_id: str,
            proration_behavior: str = "create_prorations",
    ) -> dict:
        """
        Switch a single-item subscription to another price (plan upgrade/downgrade).
        This CHANGES the customer's billing and may create prorated charges or an invoice.

        Args:
            subscription_id: Stripe subscription id (sub_...).
            price_id: the new Stripe price id (price_...).
            proration_behavior: "create_prorations" (default), "none" or "always_invoice"
                (invoices the proration immediately).

        Returns:
            {"subscription": {...}} with the updated subscription (same fields as get_subscription),
            or {"error": {"status", "code", "message"}}.
        """
        if _blank(subscription_id) or _blank(price_id):
            return _invalid("subscription_id and price_id are required.")
        if proration_behavior not in PRORATION_BEHAVIORS:
            return _invalid(f"proration_behavior must be one of {', '.join(PRORATION_BEHAVIORS)}.")
        sub_id = subscription_id.strip()
        current = await self._request("GET", f"/subscriptions/{sub_id}")
        if "error" in current:
            return current
        items = (current.get("items") or {}).get("data") or []
        if len(items) != 1:
            return _invalid(f"Subscription has {len(items)} items; only single-item subscriptions can be changed.")
        res = await self._request(
            "POST", f"/subscriptions/{sub_id}",
            data=[
                ("items[0][id]", items[0].get("id")),
                ("items[0][price]", price_id.strip()),
                ("proration_behavior", proration_behavior),
            ],
        )
        return res if "error" in res else {"subscription": _compact_subscription(res)}

    @tool
    async def pause_subscription(
            self,
            subscription_id: str,
            behavior: str = "void",
            resumes_at: int | None = None,
    ) -> dict:
        """
        Pause payment collection on a subscription. This CHANGES the customer's billing.

        Args:
            subscription_id: Stripe subscription id (sub_...).
            behavior: what happens to invoices while paused: "void" (default), "keep_as_draft"
                or "mark_uncollectible".
            resumes_at: optional Unix timestamp (seconds) when collection resumes automatically.

        Returns:
            {"subscription": {...}} with the updated subscription (pause_collection shows the pause),
            or {"error": {"status", "code", "message"}}.
        """
        if _blank(subscription_id):
            return _invalid("subscription_id is required.")
        if behavior not in PAUSE_BEHAVIORS:
            return _invalid(f"behavior must be one of {', '.join(PAUSE_BEHAVIORS)}.")
        data = [("pause_collection[behavior]", behavior)]
        if resumes_at not in (None, ""):
            try:
                resumes_at = int(resumes_at)
            except (TypeError, ValueError):
                return _invalid("resumes_at must be a Unix timestamp in seconds.")
            if resumes_at <= 0:
                return _invalid("resumes_at must be a Unix timestamp in seconds.")
            data.append(("pause_collection[resumes_at]", str(resumes_at)))
        res = await self._request("POST", f"/subscriptions/{subscription_id.strip()}", data=data)
        return res if "error" in res else {"subscription": _compact_subscription(res)}

    @tool
    async def get_invoice(self, invoice_id: str) -> dict:
        """
        Read one Stripe invoice. Read-only.

        Args:
            invoice_id: Stripe invoice id (in_...).

        Returns:
            {"invoice": {id, number, status, customer, subscription, currency, total, amount_due,
            amount_paid, amount_remaining, created, due_date, period_start, period_end,
            hosted_invoice_url, invoice_pdf}}. Amounts are in the smallest currency unit, dates in
            Unix seconds. On failure: {"error": {"status", "code", "message"}}.
        """
        if _blank(invoice_id):
            return _invalid("invoice_id is required.")
        res = await self._request("GET", f"/invoices/{invoice_id.strip()}")
        return res if "error" in res else {"invoice": _compact_invoice(res)}

    @tool
    async def list_invoices(
            self,
            customer_id: str,
            limit: int = 10,
            status: str | None = None,
    ) -> dict:
        """
        List a customer's invoices, newest first. Read-only.

        Args:
            customer_id: Stripe customer id (cus_...).
            limit: how many invoices to return, 1-100 (default 10).
            status: optional filter: "draft", "open", "paid", "uncollectible" or "void".

        Returns:
            {"customer_id", "invoices": [...], "has_more"}; each invoice has the same fields as get_invoice.
            On failure: {"error": {"status", "code", "message"}}.
        """
        if _blank(customer_id):
            return _invalid("customer_id is required.")
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            return _invalid("limit must be a number between 1 and 100.")
        if not 1 <= limit <= 100:
            return _invalid("limit must be a number between 1 and 100.")
        params = [("customer", customer_id.strip()), ("limit", str(limit))]
        if not _blank(status):
            if status not in INVOICE_STATUSES:
                return _invalid(f"status must be one of {', '.join(INVOICE_STATUSES)}.")
            params.append(("status", status))
        res = await self._request("GET", "/invoices", params=params)
        if "error" in res:
            return res
        return {
            "customer_id": customer_id.strip(),
            "invoices": [_compact_invoice(i) for i in res.get("data") or []],
            "has_more": bool(res.get("has_more")),
        }

    @tool
    async def create_refund(
            self,
            payment_intent_id: str,
            amount: int | None = None,
            reason: str | None = None,
            idempotency_key: str | None = None,
    ) -> dict:
        """
        Refund a payment. This MOVES MONEY back to the customer and cannot be undone.
        Only call this after a human has explicitly approved the refund (amount and payment).

        Args:
            payment_intent_id: Stripe payment intent id (pi_...) of the payment to refund.
            amount: amount to refund in the smallest currency unit (e.g. cents: 1250 = 12.50).
                Omit to refund the full remaining amount.
            reason: optional: "duplicate", "fraudulent" or "requested_by_customer".
            idempotency_key: optional key so a retried call does not refund twice. Generated when omitted;
                reuse the returned key when retrying the same refund.

        Returns:
            {"refund": {id, status, amount, currency, payment_intent, charge, reason, created},
            "idempotency_key"}, or {"error": {"status", "code", "message"}}.
        """
        if _blank(payment_intent_id):
            return _invalid("payment_intent_id is required.")
        data = [("payment_intent", payment_intent_id.strip())]
        if amount not in (None, ""):
            if isinstance(amount, bool):
                return _invalid("amount must be a positive whole number in the smallest currency unit.")
            try:
                amount = int(amount)
            except (TypeError, ValueError):
                return _invalid("amount must be a positive whole number in the smallest currency unit.")
            if amount <= 0:
                return _invalid("amount must be a positive whole number in the smallest currency unit.")
            data.append(("amount", str(amount)))
        if not _blank(reason):
            if reason not in REFUND_REASONS:
                return _invalid(f"reason must be one of {', '.join(REFUND_REASONS)}.")
            data.append(("reason", reason))
        key = (idempotency_key or "").strip() or f"refund-{uuid.uuid4()}"
        res = await self._request("POST", "/refunds", data=data, idempotency_key=key)
        if "error" in res:
            return res
        return {"refund": _compact_refund(res), "idempotency_key": key}
