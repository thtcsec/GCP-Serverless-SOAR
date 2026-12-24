"""
GCP SOAR — Auto-Remediation Patching
Automatically patches vulnerable packages on compromised GCE instances
through a configured patch management adapter.
"""

import logging
import time
from typing import Any

logger = logging.getLogger(__name__)

# Known CVE → package mappings for auto-remediation
VULNERABILITY_PATCH_MAP: dict[str, list[str]] = {
    "openssl": ["openssl", "libssl-dev"],
    "log4j": ["liblog4j2-java"],
    "curl": ["curl", "libcurl4"],
    "sudo": ["sudo"],
    "polkit": ["policykit-1"],
    "apache": ["apache2"],
    "nginx": ["nginx"],
    "ssh": ["openssh-server", "openssh-client"],
}


class AutoRemediation:
    """Plan updates and submit them to an explicitly configured patch adapter."""

    def __init__(self, client: Any | None = None, project_id: str = "", zone: str = "us-central1-a"):
        self.project_id = project_id
        self.zone = zone
        self.client = client

    def patch_instance(
        self,
        instance_name: str,
        vulnerability_keywords: list[str],
    ) -> dict[str, Any]:
        """
        Patch a GCE instance by upgrading packages related to
        detected vulnerabilities.

        Args:
            instance_name: The GCE instance to patch.
            vulnerability_keywords: List of keywords from
                the vulnerability scan (e.g. ["openssl", "curl"]).

        Returns:
            Dict with patch results.
        """
        packages_to_patch: list[str] = []
        for keyword in vulnerability_keywords:
            kw = keyword.lower()
            for vuln_key, pkgs in VULNERABILITY_PATCH_MAP.items():
                if vuln_key in kw:
                    packages_to_patch.extend(pkgs)

        packages_to_patch = list(set(packages_to_patch))

        if not packages_to_patch:
            return {
                "status": "skipped",
                "instance_name": instance_name,
                "reason": "No matching packages found for given keywords.",
            }

        if self.client is None:
            return {"status": "manual_review", "instance_name": instance_name, "packages": sorted(packages_to_patch)}
        try:
            self.client.submit_patch(
                project=self.project_id, zone=self.zone, instance=instance_name, packages=sorted(packages_to_patch)
            )
            logger.info("Patch request submitted for %s", instance_name)
            return {
                "status": "sent",
                "instance_name": instance_name,
                "packages_requested": sorted(packages_to_patch),
                "timestamp": time.time(),
            }

        except Exception as exc:
            logger.error("GCE patch request failed (%s)", type(exc).__name__)
            return {
                "status": "error",
                "instance_name": instance_name,
                "error": type(exc).__name__,
            }
