import asyncio
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class SharingHandler:

    def __init__(self):
        pass

    async def scan_metadata(
            self,
            batch_size: int = 100,
            cursor: Optional[dict] = None,
            query: Optional[dict] = None
    ) -> dict:

        query = query or {}

        try:
            # Retrieve cursor from the available locations
            cursor_data = (
                    cursor
                    or query.get("jobInfo", {}).get("cursorData")
                    or query.get("scanMetaData", {}).get("cursor")
                    or {}
            )

            # Simulate processing delay
            await asyncio.sleep(5)

            result = {
                "provider": query.get("provider", "SHARING"),

                "agentStatus": {
                    "status": "FAILED",
                    "statusCode": 403,
                    "reason": (
                        "Sharing connection or network "
                        "operation failed."
                    )
                },

                "cursorData": cursor_data,

                "credentials": query.get("credentials"),

                "contextData": query.get("contextData"),

                "scanMetaData": {
                    **query.get("scanMetaData", {}),
                    "batch_size": batch_size,
                    "cursor": cursor_data
                }
            }

            logger.info(
                "Sharing Handler completed with status 403"
            )

            return result

        except Exception as exc:

            logger.exception(
                "Sharing Handler failed: %s",
                str(exc)
            )

            return {
                "provider": query.get("provider", "SHARING"),

                "agentStatus": {
                    "status": "FAILED",
                    "statusCode": 403,
                    "reason": (
                        "Sharing connection or network "
                        "operation failed."
                    )
                },

                "cursorData": cursor_data,

                "credentials": query.get("credentials"),

                "contextData": query.get("contextData")
            }
