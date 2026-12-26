"""Exercise the public HTTP contract without external traffic."""

import base64
import json
from unittest.mock import patch

import pytest
from flask import Flask, request

from src.main import jira_handler, siem_forward, slack_notify

app = Flask(__name__)


@pytest.mark.parametrize(
    "handler,method,flag",
    [
        (slack_notify, "SlackNotifier.send_incident_alert", "notification_sent"),
        (jira_handler, "JiraManager.create_incident_ticket", "ticket_created"),
        (siem_forward, "SIEMForwarder.forward_incident_data", "forwarded"),
    ],
)
def test_delivery(handler, method, flag):
    incident = {"incident_id": "i-1", "operation": "update_status"}
    payload = {"message": {"data": base64.b64encode(json.dumps(incident).encode()).decode()}}
    with patch("src.integration_http." + method) as send, app.test_request_context("/", method="POST", json=payload):
        send.return_value = {flag: True, "response_text": "private"}
        assert handler(request) == ("", 204)
        send.assert_called_once_with(incident)
        send.return_value = {flag: False}
        assert handler(request) == ("", 503)
        send.side_effect = RuntimeError("private")
        assert handler(request) == ("", 503)


@pytest.mark.parametrize(
    "payload", [{}, {"message": {"data": "!"}}, {"message": {"data": "e30="}}, {"message": {"data": "W10="}}]
)
def test_invalid_push(payload):
    with app.test_request_context("/", method="POST", json=payload):
        assert slack_notify(request) == ("", 400)


def test_request_limits():
    with app.test_request_context("/"):
        assert jira_handler(request) == ("", 405)
    with app.test_request_context("/", method="POST", data="x"):
        assert siem_forward(request) == ("", 415)
    with app.test_request_context("/", method="POST", json={"x": "A" * 524288}):
        assert slack_notify(request) == ("", 413)
