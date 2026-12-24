"""Unit tests for GCP Auto-Remediation Patching."""

from unittest.mock import MagicMock

import pytest

from src.core.auto_remediation import AutoRemediation


@pytest.fixture
def mock_client():
    client = MagicMock()
    client.submit_patch.return_value = None
    return client


@pytest.fixture
def remediation(mock_client):
    return AutoRemediation(client=mock_client, project_id="test-project", zone="us-central1-a")


class TestAutoRemediation:
    def test_patch_matching_packages(self, remediation, mock_client):
        result = remediation.patch_instance("vm-abc123", ["openssl vulnerability", "curl exploit"])
        assert result["status"] == "sent"
        assert "openssl" in result["packages_requested"]
        mock_client.submit_patch.assert_called_once()

    def test_patch_no_matching_packages(self, remediation):
        result = remediation.patch_instance("vm-abc123", ["unknown-vuln"])
        assert result["status"] == "skipped"
        assert "No matching packages" in result["reason"]

    def test_patch_deduplication(self, remediation, mock_client):
        result = remediation.patch_instance("vm-abc123", ["openssl", "OpenSSL CVE"])
        assert result["status"] == "sent"
        assert len(result["packages_requested"]) == len(set(result["packages_requested"]))

    def test_patch_gce_error(self):
        client = MagicMock()
        client.submit_patch.side_effect = Exception("Instance not found")
        remediation = AutoRemediation(client=client, project_id="test", zone="us-central1-a")
        result = remediation.patch_instance("vm-bad", ["openssl"])
        assert result["status"] == "error"
        assert "vm-bad" in result["instance_name"]


def test_unconfigured_patching_does_not_write_startup_metadata():
    result = AutoRemediation().patch_instance("vm", ["openssl"])
    assert result["status"] == "manual_review"
