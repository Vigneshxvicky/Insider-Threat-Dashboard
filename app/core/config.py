from __future__ import annotations

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "y", "on"}


@dataclass(frozen=True)
class Settings:
    demo_mode: bool = _env_bool("SOC_DEMO_MODE", False)
    log_file: str | None = os.getenv("SOC_LOG_FILE")
    windows_eventlogs: str = os.getenv(
        "SOC_WINDOWS_EVENTLOGS",
        "Security,System,Application,Microsoft-Windows-Sysmon/Operational,Windows PowerShell,Microsoft-Windows-PowerShell/Operational",
    )
    windows_event_poll_s: float = float(os.getenv("SOC_WINDOWS_EVENT_POLL_S", "1.0"))

    # Detection tuning
    sensitive_paths: str = os.getenv(
        "SOC_SENSITIVE_PATHS",
        "C:\\Users\\Public\\Documents,C:\\Users\\\\*\\Documents,C:\\Users\\\\*\\Desktop,C:\\Finance,C:\\HR",
    )
    business_start_hour: int = int(os.getenv("SOC_BUSINESS_START_HOUR", "8"))
    business_end_hour: int = int(os.getenv("SOC_BUSINESS_END_HOUR", "18"))
    failed_logon_burst_threshold: int = int(os.getenv("SOC_FAILED_LOGON_BURST", "6"))
    failed_logon_window_minutes: int = int(os.getenv("SOC_FAILED_LOGON_WINDOW_MIN", "5"))
    file_access_burst_threshold: int = int(os.getenv("SOC_FILE_ACCESS_BURST", "30"))
    file_access_window_minutes: int = int(os.getenv("SOC_FILE_ACCESS_WINDOW_MIN", "2"))

    max_alerts: int = int(os.getenv("SOC_MAX_ALERTS", "500"))
    max_log_lines: int = int(os.getenv("SOC_MAX_LOG_LINES", "2000"))
