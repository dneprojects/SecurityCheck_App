"""Shared constants."""

VERSION = "0.8.10"
SIDES = ("outside", "inside")  # through the router, or from within the home network
SCHEMA_VERSION = "1.0"

SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("ok", "finding", "not_checked", "not_applicable")
EFFORTS = ("sofort", "woche", "quartal")

# Sources a run can provide; offline runs have only the first three.
SOURCES_OFFLINE = frozenset({"storage", "yaml", "files"})
SOURCES_ALL = SOURCES_OFFLINE | {"supervisor", "host_net", "lan", "router", "online"}

ADMIN_GROUP = "system-admin"

# Signed rule bundle of the latest release; only fetched with the option rules_update.
RULES_UPDATE_URL = "https://github.com/dneprojects/SecurityCheck_App/releases/latest/download/rules-bundle.tar.gz"
