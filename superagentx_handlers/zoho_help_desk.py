import asyncio

import requests
from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool


class ZohoHelpDeskHandler(BaseHandler):
    """
    ZohoHelpDeskHandler — Zoho Desk ticket management operations handler

    This handler manages authenticated interactions with the Zoho Desk
    (Help Desk) REST API. It authenticates using an OAuth access token
    and organization ID, and exposes tool-decorated methods that allow
    LLMs or agent-based systems to retrieve and mutate support tickets.

    Core capabilities include:
    - Ticket retrieval
    - Ticket updates and field mutation
    - Status and process-stage transitions
    - Blueprint workflow execution

    Available tool methods:

    Tickets
        - get_ticket: retrieve a ticket by ID
        - update_ticket: update arbitrary ticket fields
        - change_status: change the ticket status
        - change_process_stage: move a ticket to a custom process stage

    Blueprints
        - trigger_blueprint_transition: execute a blueprint transition
          for a ticket using a transition ID
    """

    def __init__(
            self,
            org_id: str,
            auth_token: str,
            base_url="https://desk.zoho.com/api/v1",
            **kwargs
    ):

        super().__init__(**kwargs)
        self.base_url = base_url
        self.org_id = org_id
        self.token = auth_token

    def _headers(self):
        return {
            "orgId": self.org_id,
            "Authorization": f"Zoho-oauthtoken {self.token}",
            "Content-Type": "application/json"
        }

    # -----------------------
    # 1. Get a ticket
    # -----------------------
    @tool
    def get_ticket(self, ticket_id: str):
        url = f"{self.base_url}/tickets/{ticket_id}"
        r = requests.get(url, headers=self._headers())
        r.raise_for_status()
        return r.json()

    # -----------------------
    # 2. Update a ticket (change process fields)
    # -----------------------
    @tool
    def update_ticket(self, ticket_id: str, fields: dict):
        url = f"{self.base_url}/tickets/{ticket_id}"
        r = requests.put(url, headers=self._headers(), json=fields)
        r.raise_for_status()
        return r.json()

    # -----------------------
    # 3. Change ticket status (Open → In Progress → Closed)
    # -----------------------
    @tool
    def change_status(self, ticket_id: str, status: str):
        return self.update_ticket(ticket_id, {"status": status})

    # -----------------------
    # 4. Move ticket to another process stage (custom field)
    # -----------------------
    @tool
    def change_process_stage(self, ticket_id: str, stage_name: str):
        fields = {"cf_process_stage": stage_name}
        return self.update_ticket(ticket_id, fields)

    # -----------------------
    # 5. Trigger a Blueprint transition
    # -----------------------
    @tool
    def trigger_blueprint_transition(self, ticket_id: str, transition_id: str):
        url = f"{self.base_url}/tickets/{ticket_id}/blueprint/transition"
        r = requests.post(url, headers=self._headers(), json={"transition_id": transition_id})
        r.raise_for_status()
        return r.json()

    # -----------------------
    # 6. Assign a ticket to an agent
    # -----------------------
    @tool
    async def assign_ticket(self, ticket_id: str, assignee_id: str):
        """
        Assign a ticket to a Zoho Desk agent. CHANGES DATA: the ticket's owner changes.

        Args:
            ticket_id: the Zoho Desk ticket id.
            assignee_id: the id of the agent who will own the ticket.

        Returns:
            {"ticket_id", "assignee_id", "status"} or {"error": {"status", "message"}}.
        """
        if not str(ticket_id or "").strip() or not str(assignee_id or "").strip():
            return {"error": {"status": 400, "message": "ticket_id and assignee_id are required"}}
        url = f"{self.base_url}/tickets/{str(ticket_id).strip()}"
        try:
            r = await asyncio.to_thread(
                requests.patch,
                url, headers=self._headers(), json={"assigneeId": str(assignee_id).strip()}, timeout=30
            )
            r.raise_for_status()
            data = r.json()
        except requests.HTTPError as e:
            return {"error": {"status": e.response.status_code, "message": e.response.reason}}
        except requests.RequestException as e:
            return {"error": {"status": 503, "message": f"Could not reach Zoho Desk: {type(e).__name__}"}}
        return {
            "ticket_id": data.get("id", str(ticket_id)),
            "assignee_id": data.get("assigneeId", str(assignee_id)),
            "status": data.get("status"),
        }

    # -----------------------
    # 7. Add a comment to a ticket
    # -----------------------
    @tool
    async def add_ticket_comment(self, ticket_id: str, content: str, is_public: bool = False):
        """
        Add a comment to a ticket. CHANGES DATA; a public comment is visible to the customer,
        so only post one after approval. Comments are private (agents only) by default.

        Args:
            ticket_id: the Zoho Desk ticket id.
            content: the comment text (plain text).
            is_public: True to show the comment to the customer (default False).

        Returns:
            {"comment_id", "ticket_id", "is_public", "created_time"} or {"error": {"status", "message"}}.
        """
        if not str(ticket_id or "").strip() or not str(content or "").strip():
            return {"error": {"status": 400, "message": "ticket_id and content are required"}}
        url = f"{self.base_url}/tickets/{str(ticket_id).strip()}/comments"
        body = {"content": content, "isPublic": bool(is_public), "contentType": "plainText"}
        try:
            r = await asyncio.to_thread(requests.post, url, headers=self._headers(), json=body, timeout=30)
            r.raise_for_status()
            data = r.json()
        except requests.HTTPError as e:
            return {"error": {"status": e.response.status_code, "message": e.response.reason}}
        except requests.RequestException as e:
            return {"error": {"status": 503, "message": f"Could not reach Zoho Desk: {type(e).__name__}"}}
        return {
            "comment_id": data.get("id"),
            "ticket_id": str(ticket_id).strip(),
            "is_public": data.get("isPublic", bool(is_public)),
            "created_time": data.get("commentedTime"),
        }
