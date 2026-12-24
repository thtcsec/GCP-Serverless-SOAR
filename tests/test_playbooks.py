"""
Comprehensive tests for GCP SOAR playbooks
"""

from unittest.mock import MagicMock, patch

import pytest

from src.core.event_normalizer import EventNormalizer, UnifiedIncident
from src.playbooks.gce_containment import GCEContainment
from src.playbooks.sa_compromise import SACompromise
from src.playbooks.storage_exfiltration import StorageExfiltration


def build_incident(raw_event: dict, **overrides) -> UnifiedIncident:
    incident = EventNormalizer.normalize(raw_event)
    if incident is None:
        incident = UnifiedIncident(raw_event_type="unknown", raw_event=raw_event)
    else:
        incident.raw_event = raw_event

    incident.pipeline_options = {
        key: raw_event[key] for key in ("dry_run", "preview_only", "execution_mode") if key in raw_event
    }
    for key, value in overrides.items():
        setattr(incident, key, value)
    return incident


class TestGCEContainmentPlaybook:
    """Test GCE Containment Playbook"""

    @pytest.fixture
    def playbook(self):
        return GCEContainment()

    @pytest.fixture
    def valid_scc_finding(self):
        return {
            "name": "organizations/123/sources/456/findings/789",
            "category": "Cryptocurrency mining",
            "severity": "HIGH",
            "resourceName": (
                "//compute.googleapis.com/projects/test-project/zones/us-central1-a/instances/test-instance"
            ),
            "state": "ACTIVE",
            "eventTime": "2026-03-10T00:00:00Z",
            "createTime": "2026-03-10T00:00:00Z",
            "sourceProperties": {},
            "resource": {
                "name": "test-instance",
                "projectDisplayName": "Test Project",
                "type": "compute.googleapis.com/Instance",
            },
        }

    def test_can_handle_high_severity_compute(self, playbook, valid_scc_finding):
        """Test playbook handles HIGH severity compute findings"""
        assert playbook.can_handle(build_incident(valid_scc_finding)) is True

    def test_can_handle_critical_severity(self, playbook, valid_scc_finding):
        """Test playbook handles CRITICAL severity"""
        valid_scc_finding["severity"] = "CRITICAL"
        assert playbook.can_handle(build_incident(valid_scc_finding)) is True

    def test_cannot_handle_low_severity(self, playbook, valid_scc_finding):
        """Test playbook rejects LOW severity"""
        valid_scc_finding["severity"] = "LOW"
        assert playbook.can_handle(build_incident(valid_scc_finding)) is False

    def test_cannot_handle_non_compute_resource(self, playbook, valid_scc_finding):
        """Test playbook rejects non-compute resources"""
        valid_scc_finding["resourceName"] = "//storage.googleapis.com/projects/test/buckets/test-bucket"
        assert playbook.can_handle(build_incident(valid_scc_finding)) is False

    def test_cannot_handle_malformed_event(self, playbook):
        """Test playbook rejects malformed events"""
        assert playbook.can_handle(build_incident({"invalid": "data"})) is False

    @patch("src.playbooks.gce_containment.get_instances_client")
    @patch("src.playbooks.gce_containment.get_disks_client")
    def test_execute_success(self, mock_get_disks, mock_get_instances, playbook, valid_scc_finding):
        """Test successful playbook execution"""
        # Set up mocks
        mock_instances = MagicMock()
        mock_get_instances.return_value = mock_instances
        mock_disks = MagicMock()
        mock_get_disks.return_value = mock_disks

        # Mock instance response
        mock_instance = MagicMock()
        mock_instance.tags.items = []
        mock_instance.disks = [MagicMock(boot=True, source="projects/test/zones/us-central1-a/disks/test-disk")]
        mock_instances.get.return_value = mock_instance

        # Mock operations
        mock_operation = MagicMock()
        mock_operation.result.return_value = None
        mock_instances.set_tags.return_value = mock_operation
        mock_instances.set_service_account.return_value = mock_operation
        mock_instances.set_metadata.return_value = mock_operation
        mock_instances.stop.return_value = mock_operation
        mock_disks.create_snapshot.return_value = mock_operation

        result = playbook.execute(build_incident(valid_scc_finding))

        assert result is True
        assert mock_instances.set_tags.called
        assert mock_instances.stop.called

    @patch("src.playbooks.gce_containment.get_instances_client")
    def test_execute_dry_run_preview(self, mock_get_instances, playbook, valid_scc_finding):
        """Test dry-run preview skips GCP API calls"""
        valid_scc_finding["dry_run"] = True

        result = playbook.execute(build_incident(valid_scc_finding))

        assert result["mode"] == "dry_run"
        assert result["playbook"] == "GCEContainment"
        assert len(result["planned_actions"]) == 5
        assert not mock_get_instances.called


class TestSACompromisePlaybook:
    """Test Service Account Compromise Playbook"""

    @pytest.fixture
    def playbook(self):
        return SACompromise()

    @pytest.fixture
    def valid_iam_event(self):
        return {
            "protoPayload": {
                "methodName": "CreateServiceAccountKey",
                "resourceName": "projects/test-project/serviceAccounts/test-sa@test-project.iam.gserviceaccount.com",
                "serviceName": "iam.googleapis.com",
                "authenticationInfo": {"principalEmail": "attacker@example.com"},
                "status": {},
                "request": {},
            },
            "timestamp": "2026-03-10T00:00:00Z",
            "resource": {"type": "service_account", "labels": {}},
        }

    def test_can_handle_risky_iam_action(self, playbook, valid_iam_event):
        """Test playbook handles risky IAM actions"""
        assert playbook.can_handle(build_incident(valid_iam_event)) is True

    def test_can_handle_set_iam_policy(self, playbook, valid_iam_event):
        """Test playbook handles SetIamPolicy"""
        valid_iam_event["protoPayload"]["methodName"] = "SetIamPolicy"
        assert playbook.can_handle(build_incident(valid_iam_event)) is True

    def test_cannot_handle_safe_action(self, playbook, valid_iam_event):
        """Test playbook rejects safe IAM actions"""
        valid_iam_event["protoPayload"]["methodName"] = "GetServiceAccount"
        assert playbook.can_handle(build_incident(valid_iam_event)) is False

    def test_cannot_handle_malformed_event(self, playbook):
        """Test playbook rejects malformed events"""
        assert playbook.can_handle(build_incident({"invalid": "data"})) is False

    @patch("src.playbooks.sa_compromise.SACompromise._notify_slack")
    @patch("src.playbooks.sa_compromise.SACompromise._send_alert")
    @patch("src.playbooks.sa_compromise.SACompromise._disable_keys")
    @patch("src.integrations.scoring.ScoringEngine")
    @patch("src.integrations.intel.ThreatIntelService")
    @patch("src.playbooks.sa_compromise.emit_metric")
    @patch("src.playbooks.sa_compromise.PlaybookTimer")
    def test_execute_auto_isolate(
        self,
        mock_timer,
        mock_emit,
        mock_intel,
        mock_scoring,
        mock_disable,
        mock_alert,
        mock_slack,
        playbook,
        valid_iam_event,
    ):
        """Test successful execution resulting in AUTO_ISOLATE"""
        mock_timer.return_value.__enter__ = MagicMock()
        mock_timer.return_value.__exit__ = MagicMock(return_value=False)

        # Mock high risk score
        mock_scoring_inst = mock_scoring.return_value
        mock_scoring_inst.calculate_risk_score.return_value = {
            "decision": "AUTO_ISOLATE",
            "risk_score": 90.0,
        }

        result = playbook.execute(build_incident(valid_iam_event, decision="AUTO_ISOLATE", risk_score=90.0))

        assert result is True
        assert mock_disable.called
        assert mock_alert.called
        assert mock_slack.called

    @patch("src.playbooks.sa_compromise.SACompromise._notify_slack")
    @patch("src.playbooks.sa_compromise.SACompromise._send_alert")
    @patch("src.playbooks.sa_compromise.SACompromise._disable_keys")
    @patch("src.integrations.scoring.ScoringEngine")
    @patch("src.integrations.intel.ThreatIntelService")
    @patch("src.playbooks.sa_compromise.PlaybookTimer")
    def test_execute_require_approval(
        self,
        mock_timer,
        mock_intel,
        mock_scoring,
        mock_disable,
        mock_alert,
        mock_slack,
        playbook,
        valid_iam_event,
    ):
        """Test successful execution resulting in REQUIRE_APPROVAL"""
        mock_timer.return_value.__enter__ = MagicMock()
        mock_timer.return_value.__exit__ = MagicMock(return_value=False)

        # Mock medium risk score
        mock_scoring_inst = mock_scoring.return_value
        mock_scoring_inst.calculate_risk_score.return_value = {
            "decision": "REQUIRE_APPROVAL",
            "risk_score": 50.0,
        }

        result = playbook.execute(build_incident(valid_iam_event, decision="REQUIRE_APPROVAL", risk_score=50.0))

        assert result is True
        assert not mock_disable.called
        assert not mock_alert.called
        assert mock_slack.called

    @patch("src.playbooks.sa_compromise.SACompromise._notify_slack")
    @patch("src.playbooks.sa_compromise.SACompromise._send_alert")
    @patch("src.playbooks.sa_compromise.SACompromise._disable_keys")
    @patch("src.integrations.scoring.ScoringEngine")
    @patch("src.integrations.intel.ThreatIntelService")
    @patch("src.playbooks.sa_compromise.PlaybookTimer")
    def test_execute_ignore(
        self,
        mock_timer,
        mock_intel,
        mock_scoring,
        mock_disable,
        mock_alert,
        mock_slack,
        playbook,
        valid_iam_event,
    ):
        """Test successful execution resulting in IGNORE"""
        mock_timer.return_value.__enter__ = MagicMock()
        mock_timer.return_value.__exit__ = MagicMock(return_value=False)

        mock_scoring_inst = mock_scoring.return_value
        mock_scoring_inst.calculate_risk_score.return_value = {
            "decision": "IGNORE",
            "risk_score": 10.0,
        }

        result = playbook.execute(build_incident(valid_iam_event, decision="IGNORE", risk_score=10.0))

        assert result is True
        assert not mock_disable.called
        assert not mock_alert.called
        assert not mock_slack.called

    @patch("src.playbooks.sa_compromise.SACompromise._notify_slack")
    @patch("src.playbooks.sa_compromise.SACompromise._send_alert")
    @patch("src.playbooks.sa_compromise.SACompromise._disable_keys")
    @patch("src.integrations.scoring.ScoringEngine")
    @patch("src.playbooks.sa_compromise.emit_metric")
    @patch("src.playbooks.sa_compromise.PlaybookTimer")
    def test_execute_internal_ip(
        self,
        mock_timer,
        mock_emit,
        mock_scoring,
        mock_disable,
        mock_alert,
        mock_slack,
        playbook,
        valid_iam_event,
    ):
        """Test successful execution resulting from internal IP local fallback calculation"""
        valid_iam_event["protoPayload"]["request"]["callerIp"] = "compute.google.com"

        mock_timer.return_value.__enter__ = MagicMock()
        mock_timer.return_value.__exit__ = MagicMock(return_value=False)

        mock_scoring_inst = mock_scoring.return_value
        mock_scoring_inst.calculate_risk_score.return_value = {
            "decision": "REQUIRE_APPROVAL",
            "risk_score": 60.0,
        }

        result = playbook.execute(build_incident(valid_iam_event, decision="REQUIRE_APPROVAL", risk_score=60.0))

        assert result is True
        assert not mock_disable.called
        assert not mock_alert.called
        assert mock_slack.called

    @patch("src.playbooks.sa_compromise.SACompromise._notify_slack")
    @patch("src.playbooks.sa_compromise.SACompromise._send_alert")
    @patch("src.playbooks.sa_compromise.SACompromise._disable_keys")
    @patch("src.playbooks.sa_compromise.PlaybookTimer")
    def test_execute_dry_run_preview(
        self,
        mock_timer,
        mock_disable,
        mock_alert,
        mock_slack,
        playbook,
        valid_iam_event,
    ):
        """Test dry-run preview skips SA remediation"""
        mock_timer.return_value.__enter__ = MagicMock()
        mock_timer.return_value.__exit__ = MagicMock(return_value=False)
        valid_iam_event["dry_run"] = True

        result = playbook.execute(build_incident(valid_iam_event, decision="AUTO_ISOLATE", risk_score=90.0))

        assert result["mode"] == "dry_run"
        assert result["playbook"] == "SACompromise"
        assert len(result["planned_actions"]) == 4
        assert not mock_disable.called
        assert not mock_alert.called
        assert not mock_slack.called


class TestStorageExfiltrationPlaybook:
    """Test Storage Exfiltration Playbook"""

    @pytest.fixture
    def playbook(self):
        return StorageExfiltration()

    @pytest.fixture
    def valid_storage_event(self):
        return {
            "protoPayload": {
                "methodName": "storage.objects.get",
                "resourceName": "projects/_/buckets/test-bucket/objects/sensitive-data.txt",
                "serviceName": "storage.googleapis.com",
                "authenticationInfo": {"principalEmail": "attacker@example.com"},
                "status": {},
                "request": {},
            },
            "timestamp": "2026-03-10T00:00:00Z",
        }

    def test_can_handle_get_object(self, playbook, valid_storage_event):
        """Test playbook handles storage.objects.get"""
        assert playbook.can_handle(build_incident(valid_storage_event)) is True

    def test_can_handle_list_objects(self, playbook, valid_storage_event):
        """Test playbook handles storage.objects.list"""
        valid_storage_event["protoPayload"]["methodName"] = "storage.objects.list"
        assert playbook.can_handle(build_incident(valid_storage_event)) is True

    def test_cannot_handle_write_operation(self, playbook, valid_storage_event):
        """Test playbook rejects write operations"""
        valid_storage_event["protoPayload"]["methodName"] = "storage.objects.create"
        assert playbook.can_handle(build_incident(valid_storage_event)) is False

    def test_cannot_handle_malformed_event(self, playbook):
        """Test playbook rejects malformed events"""
        assert playbook.can_handle(build_incident({"invalid": "data"})) is False

    @patch("src.playbooks.storage_exfiltration.PlaybookTimer")
    def test_execute_dry_run_preview(self, mock_timer, playbook, valid_storage_event):
        """Test dry-run preview skips storage remediation"""
        mock_timer.return_value.__enter__ = MagicMock()
        mock_timer.return_value.__exit__ = MagicMock(return_value=False)
        valid_storage_event["dry_run"] = True

        result = playbook.execute(build_incident(valid_storage_event, decision="EVALUATE"))

        assert result["mode"] == "dry_run"
        assert result["playbook"] == "StorageExfiltration"
        assert result["target_resource"] == "test-bucket"
        assert len(result["planned_actions"]) == 4

    def test_anomaly_waits_for_approval(self, playbook, valid_storage_event):
        incident = build_incident(valid_storage_event, decision="EVALUATE")
        with (
            patch.object(playbook, "_analyse_patterns", return_value={"is_exfiltration": True}),
            patch.object(playbook, "_block_user") as block,
        ):
            assert playbook.execute(incident)["status"] == "review_storage"
            block.assert_not_called()

    def test_log_failure_is_not_a_clean_verdict(self, playbook, valid_storage_event):
        incident = build_incident(valid_storage_event, decision="EVALUATE")
        with patch.object(playbook, "_get_recent_logs", side_effect=RuntimeError):
            assert playbook.execute(incident)["status"] == "failed"


class TestPlaybookIntegration:
    """Integration tests for playbook registry"""

    @patch("src.playbooks.gce_containment.get_instances_client")
    @patch("src.playbooks.gce_containment.get_disks_client")
    def test_registry_dispatches_to_correct_playbook(self, mock_get_disks, mock_get_instances):
        """Test registry dispatches events to correct playbook"""
        from src.playbooks.registry import PlaybookRegistry

        registry = PlaybookRegistry()
        registry.register(GCEContainment())
        registry.register(SACompromise())
        registry.register(StorageExfiltration())

        mock_instances = MagicMock()
        mock_get_instances.return_value = mock_instances

        # Mock compute client
        mock_instance = MagicMock()
        mock_instance.tags.items = []
        mock_instance.disks = []
        mock_instances.get.return_value = mock_instance

        mock_operation = MagicMock()
        mock_operation.result.return_value = None
        mock_instances.set_tags.return_value = mock_operation
        mock_instances.set_service_account.return_value = mock_operation
        mock_instances.set_metadata.return_value = mock_operation
        mock_instances.stop.return_value = mock_operation

        # Test GCE event
        gce_event = {
            "name": "test-finding",
            "category": "Malware",
            "severity": "HIGH",
            "resourceName": "//compute.googleapis.com/projects/test/zones/us-central1-a/instances/test-vm",
            "state": "ACTIVE",
            "resource": {"name": "test", "projectDisplayName": "test", "type": "compute"},
        }

        result = registry.dispatch(gce_event)
        assert result is True

    def test_registry_returns_none_for_unhandled_event(self):
        """Test registry returns None for unhandled events"""
        from src.playbooks.registry import PlaybookRegistry

        registry = PlaybookRegistry()
        registry.register(GCEContainment())

        unhandled_event = {"unknown": "event"}
        result = registry.dispatch(unhandled_event)
        assert result is None


class TestGKEPodIsolationDryRun:
    @pytest.fixture
    def playbook(self):
        from src.playbooks.gke_pod_isolation import GKEPodIsolationPlaybook

        return GKEPodIsolationPlaybook()

    @pytest.fixture
    def valid_gke_event(self):
        return {
            "name": "gke-finding",
            "category": "Execution: Malicious binary",
            "severity": "HIGH",
            "resourceName": "//container.googleapis.com/projects/test/locations/us-central1/clusters/my-cluster",
            "state": "ACTIVE",
            "resource": {"name": "my-cluster", "type": "google.container.Cluster"},
            "sourceProperties": {
                "cluster_name": "my-cluster",
                "namespace": "default",
                "pod": "compromised-pod",
            },
        }

    @patch("src.playbooks.gke_pod_isolation.PlaybookTimer")
    def test_execute_dry_run_preview(self, mock_timer, playbook, valid_gke_event):
        mock_timer.return_value.__enter__ = MagicMock()
        mock_timer.return_value.__exit__ = MagicMock(return_value=False)
        valid_gke_event["dry_run"] = True

        result = playbook.execute(build_incident(valid_gke_event))

        assert result["mode"] == "dry_run"
        assert result["playbook"] == "GKEPodIsolation"
        assert result["decision"] == "AUTO_ISOLATE"
        assert len(result["planned_actions"]) == 3


class TestCloudSQLCompromiseDryRun:
    @pytest.fixture
    def playbook(self):
        from src.playbooks.cloudsql_compromise import CloudSQLCompromisePlaybook

        return CloudSQLCompromisePlaybook()

    @pytest.fixture
    def valid_sql_event(self):
        return {
            "name": "sql-finding",
            "category": "SQL Injection",
            "severity": "HIGH",
            "resourceName": "//cloudsql.googleapis.com/projects/test/instances/my-db",
            "state": "ACTIVE",
            "resource": {"name": "my-db", "type": "google.cloudsql.DatabaseInstance"},
        }

    @patch("src.playbooks.cloudsql_compromise.PlaybookTimer")
    def test_execute_dry_run_preview(self, mock_timer, playbook, valid_sql_event):
        mock_timer.return_value.__enter__ = MagicMock()
        mock_timer.return_value.__exit__ = MagicMock(return_value=False)
        valid_sql_event["dry_run"] = True

        result = playbook.execute(build_incident(valid_sql_event, decision="AUTO_ISOLATE"))

        assert result["mode"] == "dry_run"
        assert result["playbook"] == "CloudSQLCompromise"
        assert result["target_resource"] == "my-db"
        assert len(result["planned_actions"]) == 2
