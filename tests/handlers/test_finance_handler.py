import logging
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from superagentx_handlers.finance import FinanceHandler

logger = logging.getLogger(__name__)

'''
  Run Pytest (no network or database needed; the data source is mocked):

    1.pytest --log-cli-level=INFO tests/handlers/test_finance_handler.py::TestFinanceHandler::test_read_records
    2.pytest --log-cli-level=INFO tests/handlers/test_finance_handler.py::TestFinanceHandler::test_prepare_workpaper
    3.pytest --log-cli-level=INFO tests/handlers/test_finance_handler.py::TestFinanceHandler::test_validate_workpaper

'''

RECORDS = [
    {"invoice_number": "INV-1", "vendor": "Acme", "amount": "100.10", "tax": 10},
    {"invoice_number": "INV-2", "vendor": "Globex", "amount": 250.25, "tax": 25},
    {"invoice_number": "INV-2", "vendor": "", "amount": 20000, "tax": 0},
]


@pytest.fixture
def finance_handler() -> FinanceHandler:
    return FinanceHandler(
        source_type="sql",
        connection={"database_type": "sqlite", "database": ":memory:"},
        approval_threshold=50000,
    )


class TestFinanceHandler:

    async def test_read_records(self, finance_handler: FinanceHandler):
        sql_handler = MagicMock()
        sql_handler.select = AsyncMock(return_value=RECORDS)
        with patch("superagentx_handlers.sql.SQLHandler", return_value=sql_handler) as sql_cls:
            res = await finance_handler.read_records(source="invoices", limit=2)
        logger.info(f"Result: {res}")
        sql_cls.assert_called_once()
        sql_handler.select.assert_awaited_once_with(query="SELECT * FROM invoices")
        assert res == {"source": "invoices", "count": 2, "records": RECORDS[:2]}

    async def test_prepare_workpaper(self, finance_handler: FinanceHandler):
        res = await finance_handler.prepare_workpaper(
            title="AP review",
            records=RECORDS,
            checks=["three-way match"],
            notes="March close",
        )
        logger.info(f"Result: {res}")
        assert res["record_count"] == 3
        assert res["totals"] == {"amount": 20350.35, "tax": 35.0}
        assert res["checks"] == ["three-way match"]
        assert res["records"] == RECORDS
        assert res["prepared_at"]

    async def test_validate_workpaper(self, finance_handler: FinanceHandler):
        workpaper = {
            "title": "AP review",
            "record_count": 3,
            "totals": {"amount": 1.0, "tax": 35.0},
            "records": RECORDS,
        }
        res = await finance_handler.validate_workpaper(
            workpaper=workpaper,
            rules=[{"field": "amount", "op": "<=", "value": 10000}],
            required_fields=["vendor"],
        )
        logger.info(f"Result: {res}")
        messages = [issue["message"] for issue in res["issues"]]
        assert res["valid"] is False
        assert res["needs_approval"] is True
        assert any("Missing required field `vendor`" in m for m in messages)
        assert any("Total for `amount`" in m for m in messages)
        assert any("Duplicate invoice_number `INV-2`" in m for m in messages)
        assert any("Rule failed: amount <= 10000" in m for m in messages)


def test_registry_empty_attributes_fall_back_to_env(monkeypatch):
    # Registry agent configs pass "" for every unset attribute; those must mean "use the environment".
    monkeypatch.setenv("FINANCE_SOURCE_TYPE", "csv")
    monkeypatch.setenv("FINANCE_SOURCE_PATH", "/tmp/ledger.csv")
    monkeypatch.setenv("FINANCE_APPROVAL_THRESHOLD", "1000")
    handler = FinanceHandler(source_type="", connection="", approval_threshold="")
    assert handler.source_type == "csv"
    assert handler.connection == {"path": "/tmp/ledger.csv"}
    assert handler.approval_threshold == 1000.0
