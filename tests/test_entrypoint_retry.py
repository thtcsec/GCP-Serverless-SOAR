"""Transport failures must reach the trigger's retry mechanism."""

import base64
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src import entrypoint


@pytest.mark.parametrize(
    "adapter",
    [
        "soar_responder",
        "sa_compromise_responder",
        "storage_exfil_responder",
        "queue_processor",
    ],
)
@pytest.mark.parametrize("failure", ["response", "exception"])
def test_adapter_propagates_pipeline_failures(adapter, failure):
    with (
        patch.object(entrypoint, "_decode_pubsub_cloud_event", return_value={}),
        patch.object(entrypoint, "_decode_audit_cloud_event", return_value={}),
        patch.object(entrypoint, "handle_event") as handle,
    ):
        if failure == "response":
            handle.return_value = {"statusCode": 500}
        else:
            handle.side_effect = RuntimeError("provider unavailable")
        with pytest.raises(RuntimeError):
            getattr(entrypoint, adapter)(object())


def test_successful_dispatch_is_not_retried():
    with patch.object(entrypoint, "handle_event", return_value={"statusCode": 200}):
        assert entrypoint._dispatch_event({}) == {"statusCode": 200}


@pytest.mark.parametrize("wrapped", [True, False])
def test_scc_notification_preserves_provider_identity(wrapped):
    finding = {
        "name": "organizations/1/sources/2/findings/3",
        "eventTime": "2026-01-01T00:00:00Z",
        "category": "Malware",
        "resourceName": "//compute.googleapis.com/projects/p/zones/z/instances/test",
    }
    payload = {"notificationConfigName": "test", "finding": finding} if wrapped else finding
    data = base64.b64encode(json.dumps(payload).encode()).decode()
    with patch.object(entrypoint, "handle_event", return_value={"statusCode": 200}) as handle:
        entrypoint.soar_responder(SimpleNamespace(data={"message": {"data": data}}))
        handle.assert_called_once_with(finding)


def test_malformed_scc_wrapper_never_dispatches():
    data = base64.b64encode(b'{"finding": null}').decode()
    with patch.object(entrypoint, "handle_event") as handle, pytest.raises(ValueError, match="Invalid SCC finding"):
        entrypoint.soar_responder(SimpleNamespace(data={"message": {"data": data}}))
    handle.assert_not_called()
