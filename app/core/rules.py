from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re
import uuid

from app.core.models import InsiderAlert, Severity


@dataclass
class RuleHit:
    severity: Severity
    title: str
    rule: str
    technique: str | None
    risk_score: int


class RuleEngine:
    def __init__(
        self,
        *,
        sensitive_paths: list[str] | None = None,
        business_start_hour: int = 8,
        business_end_hour: int = 18,
        failed_logon_burst_threshold: int = 6,
        failed_logon_window_minutes: int = 5,
        file_access_burst_threshold: int = 30,
        file_access_window_minutes: int = 2,
    ) -> None:
        # user -> timestamps of failed logons
        self._failed_logons: dict[str, deque[datetime]] = defaultdict(deque)
        self._file_access: dict[str, deque[datetime]] = defaultdict(deque)

        # Simple cooldown buckets to avoid spamming low-signal baseline alerts.
        # key -> timestamps
        self._cooldowns: dict[str, deque[datetime]] = defaultdict(deque)

        self._sensitive_paths = sensitive_paths or []
        self._business_start_hour = business_start_hour
        self._business_end_hour = business_end_hour
        self._failed_logon_burst_threshold = failed_logon_burst_threshold
        self._failed_logon_window = timedelta(minutes=failed_logon_window_minutes)
        self._file_access_burst_threshold = file_access_burst_threshold
        self._file_access_window = timedelta(minutes=file_access_window_minutes)

        self._baseline_powershell_cooldown = timedelta(minutes=10)
        self._generic_error_cooldown = timedelta(minutes=5)

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    def _cleanup_window(self, q: deque[datetime], window: timedelta) -> None:
        cutoff = self._now() - window
        while q and q[0] < cutoff:
            q.popleft()

    def _allow_once_per_window(self, key: str, window: timedelta) -> bool:
        q = self._cooldowns[key]
        self._cleanup_window(q, window)
        if q:
            return False
        q.append(self._now())
        return True

    def evaluate_windows_event(self, ev: dict) -> list[InsiderAlert]:
        """Return 0..N alerts derived from a Windows event payload.

        Expected keys (best effort):
        - log, event_id, level, time, computer, provider, data (dict)
        """

        log_name = str(ev.get("log") or "")
        event_id = int(ev.get("event_id") or 0)
        level = int(ev.get("level") or 0)
        data = ev.get("data") or {}
        if not isinstance(data, dict):
            data = {}

        message = str(ev.get("message") or "")

        computer = str(ev.get("computer") or "unknown")
        provider = str(ev.get("provider") or "windows")

        # try to determine user and host context
        user = (
            data.get("TargetUserName")
            or data.get("SubjectUserName")
            or data.get("AccountName")
            or data.get("User")
            or "unknown"
        )
        host = computer if computer != "unknown" else (data.get("WorkstationName") or "unknown")
        source_ip = data.get("IpAddress") or data.get("SourceNetworkAddress")

        # event time
        ts = self._now()
        try:
            if ev.get("time"):
                # e.g. 2026-03-05T12:34:56.1234567Z
                raw = str(ev["time"]).replace("Z", "+00:00")
                ts = datetime.fromisoformat(raw)
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
        except Exception:
            ts = self._now()

        hits: list[RuleHit] = []

        def is_off_hours(dt: datetime) -> bool:
            local = dt.astimezone()
            hour = local.hour
            return hour < self._business_start_hour or hour >= self._business_end_hour

        def looks_like_usb(text: str) -> bool:
            t = (text or "").lower()
            return any(k in t for k in ["usbstor", "usb\\vid_", "removable", "usb mass storage", "device install", "vid_", "pid_"])

        def suspicious_ps(cmd: str) -> bool:
            c = (cmd or "").lower()
            if not c:
                return False
            indicators = ["-enc", "encodedcommand", "frombase64string", "iex", "invoke-expression", "invoke-webrequest", "iwr ", "wget ", "curl ", "bitsadmin", "certutil", "downloadstring", "new-object net.webclient"]
            return any(i in c for i in indicators)

        def path_is_sensitive(p: str) -> bool:
            if not p:
                return False
            pl = p.lower()
            for sp in self._sensitive_paths:
                s = sp.strip()
                if not s:
                    continue
                # allow '*' wildcard segments (very simple)
                if "*" in s:
                    pattern = "^" + re.escape(s.lower()).replace("\\*", ".*")
                    if re.match(pattern, pl):
                        return True
                else:
                    if pl.startswith(s.lower()):
                        return True
            return False

        # ===== Security log rules =====
        if log_name.lower() == "security":
            # 1102: The audit log was cleared
            if event_id == 1102:
                hits.append(
                    RuleHit(
                        severity=Severity.critical,
                        title="Security audit log cleared",
                        rule="win.security.audit_log_cleared",
                        technique="Defense Evasion",
                        risk_score=95,
                    )
                )

            # 4625: failed logon
            if event_id == 4625:
                q = self._failed_logons[str(user)]
                q.append(ts)
                self._cleanup_window(q, self._failed_logon_window)
                if len(q) >= self._failed_logon_burst_threshold:
                    hits.append(
                        RuleHit(
                            severity=Severity.high,
                            title="Multiple failed logons (possible brute force)",
                            rule="win.security.failed_logon_burst",
                            technique="Credential Access",
                            risk_score=80,
                        )
                    )

            # 4663: An attempt was made to access an object (requires Object Access auditing + SACL)
            if event_id == 4663:
                obj = str(data.get("ObjectName") or "")
                proc = str(data.get("ProcessName") or "")
                if path_is_sensitive(obj):
                    q2 = self._file_access[str(user)]
                    q2.append(ts)
                    self._cleanup_window(q2, self._file_access_window)

                    if is_off_hours(ts):
                        hits.append(
                            RuleHit(
                                severity=Severity.high,
                                title="Sensitive file accessed off-hours",
                                rule="win.security.sensitive_file_offhours",
                                technique="Collection",
                                risk_score=78,
                            )
                        )

                    if len(q2) >= self._file_access_burst_threshold:
                        hits.append(
                            RuleHit(
                                severity=Severity.critical,
                                title="Mass access to sensitive files",
                                rule="win.security.sensitive_file_burst",
                                technique="Collection",
                                risk_score=92,
                            )
                        )

                # crude "copy" heuristic (not perfect)
                if "\\" in obj and ("copy" in (message.lower()) or "read" in str(data.get("AccessList") or "").lower()):
                    pass

            # 4688: A new process has been created (requires Process Creation auditing)
            if event_id == 4688:
                new_proc = str(data.get("NewProcessName") or "")
                cmd = str(data.get("CommandLine") or "")
                if new_proc.lower().endswith("\\powershell.exe") or "powershell" in new_proc.lower():
                    if suspicious_ps(cmd):
                        hits.append(
                            RuleHit(
                                severity=Severity.high,
                                title="Suspicious PowerShell command line",
                                rule="win.security.powershell_suspicious",
                                technique="Execution",
                                risk_score=84,
                            )
                        )
                if new_proc.lower().endswith("\\rundll32.exe") and cmd:
                    hits.append(
                        RuleHit(
                            severity=Severity.medium,
                            title="rundll32 execution observed",
                            rule="win.security.rundll32_exec",
                            technique="Defense Evasion",
                            risk_score=60,
                        )
                    )

            # 4672: special privileges assigned to new logon
            if event_id == 4672:
                hits.append(
                    RuleHit(
                        severity=Severity.high,
                        title="Privileged logon (admin token) detected",
                        rule="win.security.privileged_logon",
                        technique="Privilege Escalation (indicator)",
                        risk_score=75,
                    )
                )

            # 4720 user created, 4722 user enabled, 4724 password reset, 4728/4732 added to group
            if event_id in {4720, 4722, 4724, 4728, 4732, 4756}:
                hits.append(
                    RuleHit(
                        severity=Severity.high,
                        title=f"Account or group change (Event {event_id})",
                        rule="win.security.account_or_group_change",
                        technique="Persistence",
                        risk_score=78,
                    )
                )

        # ===== System log rules =====
        if log_name.lower() == "system":
            # 7045: A service was installed in the system
            if event_id == 7045:
                hits.append(
                    RuleHit(
                        severity=Severity.high,
                        title="New Windows service installed",
                        rule="win.system.service_install",
                        technique="Persistence",
                        risk_score=78,
                    )
                )

            # 104: The event log was cleared
            if event_id == 104:
                hits.append(
                    RuleHit(
                        severity=Severity.high,
                        title="System event log cleared",
                        rule="win.system.log_cleared",
                        technique="Defense Evasion",
                        risk_score=82,
                    )
                )

            if looks_like_usb(message):
                hits.append(
                    RuleHit(
                        severity=Severity.medium,
                        title="USB / removable device activity",
                        rule="win.system.usb_activity",
                        technique="Collection",
                        risk_score=58,
                    )
                )

            # Generic: surface System critical/error events as medium alerts (rate-limited)
            if level in {1, 2}:
                key = f"sys_err:{provider}:{event_id}:{computer}"
                if self._allow_once_per_window(key, self._generic_error_cooldown):
                    hits.append(
                        RuleHit(
                            severity=Severity.medium,
                            title=f"System error event (Event {event_id})",
                            rule="win.system.error_event",
                            technique=None,
                            risk_score=55,
                        )
                    )

        # ===== Application (generic) =====
        if log_name.lower() == "application":
            # Keep low signal by default
            if event_id in {1000, 1001}:
                hits.append(
                    RuleHit(
                        severity=Severity.medium,
                        title="Application crash / error trend",
                        rule="win.application.error_trend",
                        technique=None,
                        risk_score=55,
                    )
                )

            # Generic: Application critical/error events (rate-limited)
            if level in {1, 2}:
                key = f"app_err:{provider}:{event_id}:{computer}"
                if self._allow_once_per_window(key, self._generic_error_cooldown):
                    hits.append(
                        RuleHit(
                            severity=Severity.medium,
                            title=f"Application error event (Event {event_id})",
                            rule="win.application.error_event",
                            technique=None,
                            risk_score=52,
                        )
                    )

        # ===== PowerShell logs =====
        if log_name.lower() in {"windows powershell", "microsoft-windows-powershell/operational"}:
            # Baseline: PowerShell engine/console startup is very common on dev boxes.
            # Emit a low severity alert occasionally so the dashboard isn't perpetually empty in live mode.
            if event_id == 40961:
                key = f"ps_start:{computer}"
                if self._allow_once_per_window(key, self._baseline_powershell_cooldown):
                    hits.append(
                        RuleHit(
                            severity=Severity.low,
                            title="PowerShell console started",
                            rule="win.powershell.console_start",
                            technique="Execution",
                            risk_score=30,
                        )
                    )

            # Common: 4104 (script block), 4103 (module logging)
            if event_id in {4103, 4104}:
                if suspicious_ps(message) or suspicious_ps(str(data.get("ScriptBlockText") or "")):
                    hits.append(
                        RuleHit(
                            severity=Severity.high,
                            title="Suspicious PowerShell activity",
                            rule="win.powershell.suspicious",
                            technique="Execution",
                            risk_score=85,
                        )
                    )

        # ===== Sysmon (if installed) =====
        if log_name.lower() == "microsoft-windows-sysmon/operational":
            # EventID 1: Process creation
            if event_id == 1:
                img = str(data.get("Image") or "")
                cmd = str(data.get("CommandLine") or "")
                if "powershell" in img.lower() and suspicious_ps(cmd):
                    hits.append(
                        RuleHit(
                            severity=Severity.critical,
                            title="Sysmon: suspicious PowerShell process",
                            rule="sysmon.process.powershell_suspicious",
                            technique="Execution",
                            risk_score=92,
                        )
                    )

            # EventID 11: File created
            if event_id == 11:
                tgt = str(data.get("TargetFilename") or "")
                if path_is_sensitive(tgt) and is_off_hours(ts):
                    hits.append(
                        RuleHit(
                            severity=Severity.high,
                            title="Sysmon: sensitive file created/modified off-hours",
                            rule="sysmon.file.sensitive_offhours",
                            technique="Collection",
                            risk_score=80,
                        )
                    )

            # Basic USB heuristic
            if looks_like_usb(message) or any(looks_like_usb(v) for v in data.values() if isinstance(v, str)):
                hits.append(
                    RuleHit(
                        severity=Severity.medium,
                        title="Sysmon: USB / removable activity",
                        rule="sysmon.usb_activity",
                        technique="Collection",
                        risk_score=60,
                    )
                )

            # Build alerts
        alerts: list[InsiderAlert] = []
        for hit in hits:
            action = f"{provider} EventID={event_id}"
            alerts.append(
                InsiderAlert(
                    id=str(uuid.uuid4()),
                    ts=ts,
                    severity=hit.severity,
                    title=hit.title,
                    rule=hit.rule,
                    user=str(user),
                    host=str(host),
                    source_ip=str(source_ip) if source_ip else None,
                    technique=hit.technique,
                    action=action,
                    status="open",
                    risk_score=hit.risk_score,
                )
            )

        return alerts
