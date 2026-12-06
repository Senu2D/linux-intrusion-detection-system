"""Read the allowlisted systemd units for the selected IDS pipeline."""

import subprocess
from datetime import datetime, timezone
from html import escape


SENSORS = {
    "networking-ids-ssh.service": "SSH collector",
    "networking-ids-tcp.service": "TCP collector",
    "networking-ids-incidents.timer": "Incident timer",
}
PREVIEW_SENSORS = {
    "networking-ids-ssh-preview.service": "SSH collector",
    "networking-ids-tcp-spool-capture.service": "TCP capture",
    "networking-ids-tcp-spool-drain.timer": "TCP spool drain timer",
    "networking-ids-receiver.timer": "Receipt receiver timer",
    "networking-ids-receipt-publication.timer": "Incident publication timer",
}
ALLOWED_SENSORS = {**SENSORS, **PREVIEW_SENSORS}
TIMER_JOBS = {
    unit: unit.removesuffix(".timer") + ".service"
    for unit in ALLOWED_SENSORS if unit.endswith(".timer")
}


def read_properties(unit, fields):
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", unit, "--no-pager",
             f"--property={fields}"],
            capture_output=True, text=True, timeout=2, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if result.returncode:
        return {}
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


def read_sensor(unit: str) -> dict:
    """Query only an allowlisted unit, with a short timeout and no shell."""
    if unit not in ALLOWED_SENSORS:
        raise ValueError("unknown IDS component")
    unknown = {"unit": unit, "name": ALLOWED_SENSORS[unit], "state": "unknown",
               "detail": "Status unavailable"}
    properties = read_properties(unit, "LoadState,ActiveState,SubState")
    if properties.get("LoadState") == "not-found":
        return dict(unknown, state="not-found", detail="Unit is not installed")
    if properties.get("LoadState") != "loaded":
        return unknown
    state = properties.get("ActiveState", "")
    detail = properties.get("SubState", "")
    if state not in {"active", "inactive", "failed", "activating", "deactivating", "reloading"}:
        return unknown
    return {"unit": unit, "name": ALLOWED_SENSORS[unit], "state": state, "detail": detail}


def job_outcome(timer):
    properties = read_properties(TIMER_JOBS[timer],
        "LoadState,ActiveState,Result,ExecMainCode,ExecMainStatus,ExecMainExitTimestampMonotonic")
    if properties.get("LoadState") != "loaded":
        return "unknown", "Job status unavailable"
    result = properties.get("Result")
    if properties.get("ActiveState") == "failed" or result not in (None, "", "success"):
        return "failed", f"Job failed ({result or 'unknown result'})"
    if properties.get("ActiveState") in ("activating", "active"):
        return "running", "Job running"
    if properties.get("ExecMainExitTimestampMonotonic", "0") in ("", "0"):
        return "unknown", "No completed job recorded"
    if properties.get("ExecMainCode") == "1":
        status = properties.get("ExecMainStatus")
        if status == "75":
            return "paused", "Job paused (retryable exit 75)"
        if result == "success" and status == "0":
            return "succeeded", "Last job succeeded"
        if status and status != "0":
            return "failed", f"Job exited with status {status}"
    return "unknown", "Job result unavailable"


def health_snapshot(*, receipt_pipeline: bool = False) -> dict:
    """Return the observed systemd state and separate timer-job outcomes."""
    sensors = []
    for unit in PREVIEW_SENSORS if receipt_pipeline else SENSORS:
        sensor = read_sensor(unit)
        if unit in TIMER_JOBS:
            if sensor["state"] == "unknown":
                outcome, detail = "unknown", "Job status unavailable"
            else:
                outcome, detail = job_outcome(unit)
            sensor["job"] = {"unit": TIMER_JOBS[unit], "outcome": outcome, "detail": detail}
        sensors.append(sensor)
    return {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "pipeline": "receipt" if receipt_pipeline else "legacy", "sensors": sensors}


def health_content(*, receipt_pipeline: bool = False) -> str:
    """Show a fresh process-state snapshot independently of the incident database."""
    snapshot = health_snapshot(receipt_pipeline=receipt_pipeline)
    cards = []
    for sensor in snapshot["sensors"]:
        unit = sensor["unit"]
        facts = "".join(
            f"<dt>{label}</dt><dd>{escape(sensor[field])}</dd>"
            for label, field in (("Unit", "unit"), ("Detail", "detail"))
        )
        state = sensor["state"]
        if (job := sensor.get("job")) is not None:
            facts = f"<dt>Timer state</dt><dd>{state}</dd>{facts}<dt>Job</dt><dd>{escape(job['detail'])}</dd>"
            if state == "active" and job["outcome"] in ("paused", "failed"):
                state = job["outcome"]
        cards.append(f'<section class="sensor-card" data-unit="{unit}" data-state="{state}">'
                     f'<h2>{sensor["name"]}</h2>'
                     f'<p class="status-label">{escape(state)}</p><dl>{facts}</dl></section>')
    checked = snapshot["checked_at"]
    return ('<h1>Sensor health</h1><p>Systemd service state at the time of this request.'
            '</p><p>An active unit reports that systemd is running it. '
            'Timer cards also report their job outcome. '
            'Data collection and detection results can be reviewed in the incident list.</p>'
            f'<div class="page-actions"><a class="button-link" href="/health">Refresh status</a>'
            f'<time>Checked at {checked}</time></div>'
            '<div class="monitor-grid sensor-grid">' + "".join(cards) + "</div>")
