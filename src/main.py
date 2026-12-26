"""
DEPRECATED MODULE — use entrypoint.py for Cloud Function adapters.

Business logic entry point: handlers.handle_event()
"""

from src.entrypoint import queue_processor, sa_compromise_responder, soar_responder, storage_exfil_responder
from src.integration_http import jira_handler, siem_forward, slack_notify

__all__ = [
    "slack_notify",
    "jira_handler",
    "siem_forward",
    "soar_responder",
    "sa_compromise_responder",
    "storage_exfil_responder",
    "queue_processor",
]
