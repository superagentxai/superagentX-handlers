import csv
import io
import logging
import operator
import json
import os
import re
import tempfile
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

logger = logging.getLogger(__name__)

SOURCE_TYPES = ("sql", "csv", "sheets", "s3_csv")
ENV_PREFIX = "FINANCE_SOURCE_"
ID_FIELDS = ("id", "invoice_number")
RULE_OPS = {
    ">": operator.gt,
    "<": operator.lt,
    ">=": operator.ge,
    "<=": operator.le,
    "==": operator.eq,
    "!=": operator.ne,
}
_SQL_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$")
_TOTAL_TOLERANCE = Decimal("0.005")


class FinanceSourceError(Exception):
    pass


def _to_decimal(value: Any) -> Decimal | None:
    """Returns the value as a Decimal when it is numeric (or a numeric string), else None."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float, Decimal)):
        try:
            return Decimal(str(value))
        except InvalidOperation:
            return None
    if isinstance(value, str):
        cleaned = value.strip().replace(",", "")
        if not cleaned:
            return None
        try:
            number = Decimal(cleaned)
        except InvalidOperation:
            return None
        return number if number.is_finite() else None
    return None


def _is_identifier_field(name: str) -> bool:
    lowered = name.lower()
    return lowered in ID_FIELDS or lowered.endswith("_id")


def _compute_totals(records: list[dict]) -> dict[str, float]:
    """Sums every field whose non-empty values are all numeric. Identifier fields are skipped."""
    sums: dict[str, Decimal] = {}
    non_numeric: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        for key, value in record.items():
            if key in non_numeric or _is_identifier_field(str(key)):
                continue
            if value is None or (isinstance(value, str) and not value.strip()):
                continue
            number = _to_decimal(value)
            if number is None:
                non_numeric.add(key)
                sums.pop(key, None)
                continue
            sums[key] = sums.get(key, Decimal(0)) + number
    return {key: float(total) for key, total in sorted(sums.items())}


def _jsonable(value: Any) -> Any:
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _normalise_records(rows: Any) -> list[dict]:
    if not isinstance(rows, list):
        raise FinanceSourceError(f"Data source returned an unexpected result: {rows!r}")
    return [
        {str(key): _jsonable(value) for key, value in dict(row).items()}
        for row in rows
    ]


def _parse_csv(text: str) -> list[dict]:
    return [dict(row) for row in csv.DictReader(io.StringIO(text))]


class FinanceHandler(BaseHandler):
    """
    FinanceHandler — read finance records and build/validate audit workpapers.

    One handler serves every finance agent (accounts payable, accounts receivable,
    general ledger, FP&A, treasury, tax, credit, ...). It exposes three tools:

        - read_records:       read finance records from the configured data source
                              (SQL database, local CSV file, Google Sheet or a CSV object in S3).
        - prepare_workpaper:  build a deterministic workpaper (totals, checks, notes) from records.
        - validate_workpaper: deterministically validate a workpaper and decide whether it
                              needs human approval.

    Data-source access reuses the existing handlers (SQLHandler, GoogleSheetsHandler,
    AWSS3Handler); they are created lazily on the first read. Credentials come only from the
    constructor `connection` argument or from FINANCE_SOURCE_* environment variables.
    """

    def __init__(
            self,
            *,
            source_type: str | None = None,
            connection: dict | None = None,
            approval_threshold: float | None = None,
            amount_field: str = "amount",
            **kwargs
    ):
        """
        Initialize FinanceHandler.

        Args:
            source_type: one of "sql", "csv", "sheets", "s3_csv". Defaults to env FINANCE_SOURCE_TYPE.
            connection: connection settings for the data source. When omitted, every env var named
                FINANCE_SOURCE_<KEY> (except FINANCE_SOURCE_TYPE) is used as `<key>`.
                - sql:    database_type, database, host, port, username, password
                          (same arguments as SQLHandler)
                - csv:    path
                - sheets: access_token, spreadsheet, worksheet
                - s3_csv: bucket, key, region_name, aws_access_key_id, aws_secret_access_key
                          (AWS credentials fall back to the standard AWS env vars)
            approval_threshold: workpapers whose total exceeds this value always need approval.
                Defaults to env FINANCE_APPROVAL_THRESHOLD; no threshold when unset.
            amount_field: the record field that holds the monetary amount (default "amount").
        """
        super().__init__(**kwargs)
        self.source_type = (source_type or os.getenv(f"{ENV_PREFIX}TYPE") or "").strip().lower() or None
        if self.source_type and self.source_type not in SOURCE_TYPES:
            raise FinanceSourceError(
                f"Invalid source_type `{self.source_type}`; expected one of {', '.join(SOURCE_TYPES)}"
            )
        # Agent configs carry empty strings for unset values (definitions never hold secrets): treat "" as unset.
        if isinstance(connection, str):
            connection = json.loads(connection) if connection.strip() else None
        self.connection = dict(connection) if connection else self._connection_from_env()
        if approval_threshold in (None, "") and os.getenv("FINANCE_APPROVAL_THRESHOLD"):
            approval_threshold = os.environ["FINANCE_APPROVAL_THRESHOLD"]
        self.approval_threshold = float(approval_threshold) if approval_threshold not in (None, "") else None
        self.amount_field = amount_field
        self._reader = None

    @staticmethod
    def _connection_from_env() -> dict:
        return {
            key[len(ENV_PREFIX):].lower(): value
            for key, value in os.environ.items()
            if key.startswith(ENV_PREFIX) and key != f"{ENV_PREFIX}TYPE"
        }

    def _get_reader(self):
        """Lazily creates the underlying data-source handler."""
        if self._reader is not None:
            return self._reader
        conn = self.connection
        match self.source_type:
            case "sql":
                from superagentx_handlers.sql import SQLHandler
                port = conn.get("port")
                self._reader = SQLHandler(
                    database_type=conn.get("database_type", "postgres"),
                    database=conn.get("database"),
                    host=conn.get("host"),
                    port=int(port) if port else None,
                    username=conn.get("username"),
                    password=conn.get("password"),
                )
            case "sheets":
                from superagentx_handlers.google.sheets import GoogleSheetsHandler
                self._reader = GoogleSheetsHandler(access_token=conn.get("access_token"))
            case "s3_csv":
                from superagentx_handlers.aws.s3 import AWSS3Handler
                self._reader = AWSS3Handler(
                    aws_access_key_id=conn.get("aws_access_key_id"),
                    aws_secret_access_key=conn.get("aws_secret_access_key"),
                    region_name=conn.get("region_name") or conn.get("region"),
                )
            case "csv":
                self._reader = "csv"
            case _:
                raise FinanceSourceError(
                    "No finance data source configured; set source_type or FINANCE_SOURCE_TYPE"
                )
        return self._reader

    async def _read_sql(self, source: str, query: str | None) -> list[dict]:
        if query:
            statement = query.strip().rstrip(";").strip()
            if not re.match(r"^(select|with)\b", statement, re.IGNORECASE) or ";" in statement:
                raise FinanceSourceError("Only a single read-only SELECT query is allowed")
        else:
            if not source or not _SQL_IDENTIFIER.match(source):
                raise FinanceSourceError(f"Invalid table name `{source}`")
            statement = f"SELECT * FROM {source}"
        return await self._get_reader().select(query=statement)

    async def _read_csv(self, source: str) -> list[dict]:
        path = source or self.connection.get("path")
        if not path:
            raise FinanceSourceError("No CSV path given")
        with open(path, newline="", encoding="utf-8-sig") as fh:
            return [dict(row) for row in csv.DictReader(fh)]

    async def _read_sheets(self, source: str, sheet: str | None) -> list[dict]:
        spreadsheet = source or self.connection.get("spreadsheet")
        worksheet = sheet or self.connection.get("worksheet") or "Sheet1"
        if not spreadsheet:
            raise FinanceSourceError("No spreadsheet name given")
        return await self._get_reader().read_all(
            spreadsheet_name=spreadsheet,
            worksheet_name=worksheet,
        )

    async def _read_s3_csv(self, source: str) -> list[dict]:
        bucket = self.connection.get("bucket")
        key = source or self.connection.get("key")
        if not bucket or not key:
            raise FinanceSourceError("S3 bucket and key are required")
        with tempfile.TemporaryDirectory() as tmp_dir:
            local_path = os.path.join(tmp_dir, "records.csv")
            await self._get_reader().download_file(
                object_name=key,
                bucket_name=bucket,
                file_name=local_path,
            )
            if not os.path.exists(local_path):
                raise FinanceSourceError(f"Could not download s3://{bucket}/{key}")
            with open(local_path, encoding="utf-8-sig") as fh:
                return _parse_csv(fh.read())

    @tool
    async def read_records(
            self,
            source: str,
            query: str | None = None,
            sheet: str | None = None,
            limit: int = 500
    ) -> dict:
        """
        Reads finance records (invoices, payments, journal entries, ledger lines, ...) from the
        configured finance data source.

        Args:
            source (str): what to read. SQL: the table name (used when no query is given).
                CSV: the file path (empty uses the configured path). Sheets: the spreadsheet name
                (empty uses the configured one). S3 CSV: the object key (empty uses the configured key).
            query (str, optional): SQL: a single read-only SELECT statement. Other sources: a
                case-insensitive text filter; only records with a value containing it are returned.
            sheet (str, optional): Google Sheets worksheet name (default "Sheet1").
            limit (int): maximum number of records to return (default 500).

        Returns:
            dict: {"source": str, "count": int, "records": [dict, ...]}
        """
        self._get_reader()
        match self.source_type:
            case "sql":
                rows = await self._read_sql(source, query)
            case "csv":
                rows = await self._read_csv(source)
            case "sheets":
                rows = await self._read_sheets(source, sheet)
            case "s3_csv":
                rows = await self._read_s3_csv(source)
        records = _normalise_records(rows)
        if query and self.source_type != "sql":
            needle = query.lower()
            records = [
                rec for rec in records
                if any(needle in str(value).lower() for value in rec.values())
            ]
        limit = max(int(limit), 0)
        records = records[:limit]
        return {"source": source, "count": len(records), "records": records}

    @tool
    async def prepare_workpaper(
            self,
            title: str,
            records: list[dict],
            checks: list[str] | None = None,
            notes: str | None = None
    ) -> dict:
        """
        Builds a finance workpaper from records. Deterministic: no AI is used, totals are
        computed exactly.

        Args:
            title (str): workpaper title, e.g. "AP accrual review - March".
            records (list[dict]): the records the workpaper covers (e.g. from read_records).
            checks (list[str], optional): checks performed or to perform, e.g. ["three-way match"].
            notes (str, optional): preparer notes.

        Returns:
            dict: {"title", "prepared_at" (UTC ISO-8601), "record_count", "totals" (sum of each
            numeric field; identifier fields such as id, invoice_number and *_id are skipped),
            "checks", "notes", "records"}
        """
        records = list(records or [])
        return {
            "title": title,
            "prepared_at": datetime.now(timezone.utc).isoformat(),
            "record_count": len(records),
            "totals": _compute_totals(records),
            "checks": list(checks or []),
            "notes": notes,
            "records": records,
        }

    @tool
    async def validate_workpaper(
            self,
            workpaper: dict,
            rules: list[dict] | None = None,
            required_fields: list[str] | None = None
    ) -> dict:
        """
        Validates a workpaper (from prepare_workpaper) deterministically.

        Checks: required fields are present and non-empty in every record; record_count and
        totals match a recomputation from the records; no duplicate `id` or `invoice_number`;
        optional rules.

        Args:
            workpaper (dict): the workpaper to validate.
            rules (list[dict], optional): simple rules applied to every record, each
                {"field": str, "op": one of ">", "<", ">=", "<=", "==", "!=", "value": any},
                e.g. {"field": "amount", "op": "<=", "value": 10000}.
            required_fields (list[str], optional): fields every record must have.

        Returns:
            dict: {"valid": bool (no error-severity issues), "issues": [{"severity": "error" |
            "warning", "message": str, "record_index": int | None}], "needs_approval": bool
            (true when there is any issue or the workpaper total exceeds the approval threshold)}
        """
        issues: list[dict] = []

        def add(severity: str, message: str, index: int | None = None):
            issues.append({"severity": severity, "message": message, "record_index": index})

        records = workpaper.get("records") if isinstance(workpaper, dict) else None
        if not isinstance(records, list):
            add("error", "Workpaper has no records list")
            return {"valid": False, "issues": issues, "needs_approval": True}

        for index, record in enumerate(records):
            if not isinstance(record, dict):
                add("error", "Record is not an object", index)
                continue
            for field in required_fields or []:
                value = record.get(field)
                if value is None or (isinstance(value, str) and not value.strip()):
                    add("error", f"Missing required field `{field}`", index)

        if "record_count" in workpaper and workpaper["record_count"] != len(records):
            add("error", f"record_count is {workpaper['record_count']} but there are {len(records)} records")

        recomputed = _compute_totals(records)
        stated = workpaper.get("totals") or {}
        for field in sorted(set(stated) | set(recomputed)):
            stated_value = _to_decimal(stated.get(field))
            actual_value = _to_decimal(recomputed.get(field))
            if stated_value is None and field in stated:
                add("error", f"Total for `{field}` is not numeric")
            elif stated_value is None:
                add("warning", f"Total for `{field}` is missing (recomputed {recomputed[field]})")
            elif actual_value is None:
                add("error", f"Total for `{field}` cannot be recomputed from the records")
            elif abs(stated_value - actual_value) > _TOTAL_TOLERANCE:
                add("error", f"Total for `{field}` is {stated[field]} but records sum to {recomputed[field]}")

        for id_field in ID_FIELDS:
            first_seen: dict[str, int] = {}
            for index, record in enumerate(records):
                if not isinstance(record, dict) or record.get(id_field) in (None, ""):
                    continue
                value = str(record[id_field])
                if value in first_seen:
                    add("error", f"Duplicate {id_field} `{value}` (first at record {first_seen[value]})", index)
                else:
                    first_seen[value] = index

        for rule in rules or []:
            field = rule.get("field") if isinstance(rule, dict) else None
            op = rule.get("op") if isinstance(rule, dict) else None
            if not field or op not in RULE_OPS:
                add("error", f"Invalid rule {rule!r}")
                continue
            expected = rule.get("value")
            for index, record in enumerate(records):
                if not isinstance(record, dict):
                    continue
                actual = record.get(field)
                left, right = _to_decimal(actual), _to_decimal(expected)
                if left is None or right is None:
                    if op in ("==", "!="):
                        left, right = str(actual), str(expected)
                    else:
                        add("warning", f"Rule {field} {op} {expected}: `{field}` is not numeric", index)
                        continue
                if not RULE_OPS[op](left, right):
                    add("warning", f"Rule failed: {field} {op} {expected} (value {actual})", index)

        total = _to_decimal(recomputed.get(self.amount_field))
        if total is None:
            total = sum((Decimal(str(v)) for v in recomputed.values()), Decimal(0))
        over_threshold = (
            self.approval_threshold is not None
            and total > Decimal(str(self.approval_threshold))
        )
        valid = not any(issue["severity"] == "error" for issue in issues)
        return {
            "valid": valid,
            "issues": issues,
            "needs_approval": bool(issues) or over_threshold,
        }
