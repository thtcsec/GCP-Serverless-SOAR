"""Authenticated Pub/Sub push targets. Cloud Run checks the OIDC invoker."""

import base64
import binascii
import json
import logging

import functions_framework

from src.integrations.jira_manager import JiraManager
from src.integrations.siem_forwarder import SIEMForwarder
from src.integrations.slack_notifier import SlackNotifier

MAX_BODY = 512 * 1024


def _push(request, deliver):
    if request.method != "POST":
        return "", 405
    if not request.is_json:
        return "", 415
    if (request.content_length or 0) > MAX_BODY or len(request.get_data()) > MAX_BODY:
        return "", 413
    try:
        envelope = request.get_json(silent=True)
        encoded = envelope["message"]["data"]
        incident = json.loads(base64.b64decode(encoded, validate=True))
        if not isinstance(incident, dict) or not isinstance(incident.get("incident_id"), str):
            return "", 400
        if not incident["incident_id"].strip():
            return "", 400
    except (KeyError, TypeError, ValueError, binascii.Error, RecursionError):
        return "", 400

    try:
        if deliver(incident) is True:
            return "", 204
    except Exception:
        logging.error("Integration delivery failed")
    return "", 503


@functions_framework.http
def slack_notify(request):
    return _push(request, lambda data: SlackNotifier().send_incident_alert(data)["notification_sent"])


@functions_framework.http
def jira_handler(request):
    return _push(request, lambda data: JiraManager().create_incident_ticket(data)["ticket_created"])


@functions_framework.http
def siem_forward(request):
    return _push(request, lambda data: SIEMForwarder().forward_incident_data(data)["forwarded"])
