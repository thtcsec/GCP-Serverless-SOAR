"""
GCP SOAR — Process-Level Containment via Compute Engine
Enables granular containment by listing and killing malicious processes
on GCE instances using an explicit one-shot transport,
instead of the coarse-grained Network isolation approach.

Containment Hierarchy: Function > Process > Permissions > Network
"""

from __future__ import annotations

import logging
import re
import shlex
from collections.abc import Callable
from typing import Any

logger = logging.getLogger("gcp-soar.process_containment")


class ProcessContainment:
    """Manage process-level containment on GCE instances via an injected one-shot transport."""

    def __init__(self, compute_client: Any, *, runner: Callable[[str, str, str, str], str] | None = None) -> None:
        self._runner = runner

    def list_processes(self, project: str, zone: str, instance: str) -> list[dict[str, str]]:
        """List running processes on the target GCE instance."""
        command = "ps aux --sort=-%cpu | head -50"
        output = self._run_command(project, zone, instance, command)
        if not output:
            return []

        processes: list[dict[str, str]] = []
        lines = output.strip().split("\n")
        for line in lines[1:]:  # Skip header
            parts = line.split(None, 10)
            if len(parts) >= 11:
                processes.append(
                    {
                        "user": parts[0],
                        "pid": parts[1],
                        "cpu": parts[2],
                        "mem": parts[3],
                        "command": parts[10],
                    }
                )
        return processes

    def kill_process(self, project: str, zone: str, instance: str, pid: str) -> bool:
        """Kill a specific process by PID on the target instance."""
        if not re.fullmatch(r"[1-9][0-9]{0,6}", pid) or int(pid) < 2:
            return False
        command = f"kill -9 {pid} && echo 'KILLED' || echo 'FAILED'"
        output = self._run_command(project, zone, instance, command)
        return output is not None and "KILLED" in output

    def kill_by_name(self, project: str, zone: str, instance: str, process_name: str) -> bool:
        """Kill all processes matching a name (e.g. 'xmrig', 'cryptominer')."""
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", process_name):
            return False
        pattern = shlex.quote(process_name.replace(".", "[.]"))
        command = f"pkill -9 -x -- {pattern} && echo 'KILLED' || echo 'NO_MATCH'"
        output = self._run_command(project, zone, instance, command)
        return output is not None and "KILLED" in output

    def quarantine_file(self, project: str, zone: str, instance: str, file_path: str) -> bool:
        """Move a suspicious file to a quarantine directory."""
        if not re.fullmatch(r"/(?:tmp|var/tmp)/[a-zA-Z0-9_][a-zA-Z0-9_.-]*", file_path):
            return False
        path = shlex.quote(file_path)
        commands = [
            f"test -f {path}",
            f"test ! -L {path}",
            "install -d -m 700 /var/quarantine",
            f'target=$(mktemp -d /var/quarantine/item.XXXXXXXX) && mv -- {path} "$target/file"',
            'test ! -L "$target/file" && chmod 000 "$target/file"',
        ]
        command = " && ".join(commands) + " && echo 'QUARANTINED'"
        output = self._run_command(project, zone, instance, command)
        return output is not None and "QUARANTINED" in output

    def get_containment_report(self, project: str, zone: str, instance: str) -> dict[str, Any]:
        """Generate a containment status report for the instance."""
        processes = self.list_processes(project, zone, instance)

        suspicious_keywords = [
            "xmrig",
            "cryptominer",
            "minerd",
            "coinhive",
            "kinsing",
            "kdevtmpfsi",
            "ld-linux",
        ]
        suspicious = [p for p in processes if any(kw in p.get("command", "").lower() for kw in suspicious_keywords)]

        return {
            "instance": instance,
            "project": project,
            "zone": zone,
            "total_processes": len(processes),
            "suspicious_processes": suspicious,
            "suspicious_count": len(suspicious),
            "top_cpu_processes": processes[:5],
        }

    def _run_command(self, project: str, zone: str, instance: str, command: str) -> str | None:
        """Only an explicitly supplied one-shot transport may execute a command."""
        if self._runner is None:
            return None
        try:
            return self._runner(project, zone, instance, command)
        except Exception as exc:
            logger.error("Containment transport failed (%s)", type(exc).__name__)
            return None
