"""Adapter dispatch registry for supported security log ingestion formats."""

from typing import List, Literal

from fastapi import HTTPException, status

from app.adapters.base import NormalizedEventData
from app.adapters.linux_auth_adapter import parse_linux_auth_logs
from app.adapters.snort_adapter import parse_snort_logs
from app.adapters.tabular_adapter import parse_csv_logs, parse_json_logs
from app.adapters.wazuh_adapter import parse_wazuh_logs
from app.adapters.windows_event_adapter import parse_windows_events

LogFormatType = Literal[
    "json",
    "csv",
    "windows_event",
    "linux_auth",
    "wazuh",
    "snort",
]


def parse_logs_by_format(
    fmt: LogFormatType, raw_content: str, max_records: int = 1000
) -> List[NormalizedEventData]:
    """Parse raw log text into normalized events using the matching adapter."""
    try:
        if fmt == "json":
            events = parse_json_logs(raw_content)
        elif fmt == "csv":
            events = parse_csv_logs(raw_content)
        elif fmt == "windows_event":
            events = parse_windows_events(raw_content)
        elif fmt == "linux_auth":
            events = parse_linux_auth_logs(raw_content)
        elif fmt == "wazuh":
            events = parse_wazuh_logs(raw_content)
        elif fmt == "snort":
            events = parse_snort_logs(raw_content)
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported log format: {fmt}",
            )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse {fmt} payload: {exc}",
        ) from exc

    if not events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"No valid {fmt} security events were found in the supplied payload.",
        )

    if len(events) > max_records:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Import exceeds maximum batch limit of {max_records} events.",
        )

    return events
