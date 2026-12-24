"""Prevent regressions in release permissions and high-impact runtime grants."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_workflows_use_pinned_actions_and_scoped_write():
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        workflow = path.read_text(encoding="utf8")
        for action in re.findall(r"uses:\s*([^\s]+)", workflow):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action), action
        assert "pull_request_target:" not in workflow
        assert "contents: write" not in workflow.partition("  publish:")[0]
        assert workflow.count("actions/checkout@") == workflow.count("persist-credentials: false")


def test_runtime_privileges():
    terraform = ROOT / "terraform"
    files = [p for p in terraform.rglob("*.tf") if ".terraform" not in p.parts and ".lambda_build" not in p.parts]
    bundle = "\n".join(p.read_text(encoding="utf8") for p in files)
    assert ":latest" not in bundle
    for role in [
        "roles/owner",
        "roles/editor",
        "roles/resourcemanager.projectIamAdmin",
        "roles/iam.serviceAccountAdmin",
        "roles/compute.instanceAdmin.v1",
        "roles/storage.admin",
        "roles/workflows.editor",
    ]:
        assert f'"{role}"' not in bundle
    assert bundle.count("service_account_name = google_service_account.") == 3
    assert "var.slack_webhook_url" not in bundle
