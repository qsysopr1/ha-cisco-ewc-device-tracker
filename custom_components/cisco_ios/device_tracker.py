"""
Cisco EWC legacy device_tracker scanner via SSH.

Legacy device_tracker expects:
- scan_devices()
- get_device_name(device)
- get_extra_attributes(device)

Presence:
  show wireless client summary detail

Friendly name (cached/aged):
  show device classifier mac-address xxxx.xxxx.xxxx detail
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Any, Dict, Optional

import pexpect
import voluptuous as vol

from homeassistant.components.device_tracker import (
    DOMAIN as DEVICE_TRACKER_DOMAIN,
    PLATFORM_SCHEMA as DEVICE_TRACKER_PLATFORM_SCHEMA,
    DeviceScanner,
)
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.typing import ConfigType

_LOGGER = logging.getLogger(__name__)

# ---------------- DEBUG FLAG (must exist at import time) ----------------
_DEBUG = False
try:
    from . import DEBUG  # type: ignore
    _DEBUG = bool(DEBUG)
except Exception:
    pass


def _dt(msg: str) -> None:
    """Debug breadcrumb logs (only if DEBUG=True)."""
    if _DEBUG:
        logging.getLogger("homeassistant.components.device_tracker").warning(
            "DEVICE_TRACKER: %s", msg
        )


def _dte(msg: str) -> None:
    """Errors always log."""
    logging.getLogger("homeassistant.components.device_tracker").error(
        "DEVICE_TRACKER: %s", msg
    )


# ---------------- NAME CACHE AGE ----------------
DEFAULT_NAME_CACHE_DAYS = 7
try:
    from . import NAME_CACHE_MAX_AGE_DAYS  # type: ignore
    _NAME_CACHE_DAYS = int(NAME_CACHE_MAX_AGE_DAYS)
except Exception:
    _NAME_CACHE_DAYS = DEFAULT_NAME_CACHE_DAYS

_NAME_CACHE_SECONDS = _NAME_CACHE_DAYS * 86400


# ---------------- PLATFORM SCHEMA ----------------
PLATFORM_SCHEMA = DEVICE_TRACKER_PLATFORM_SCHEMA.extend(
    {
        vol.Required(CONF_HOST): cv.string,
        vol.Required(CONF_USERNAME): cv.string,
        vol.Optional(CONF_PASSWORD, default=""): cv.string,
        vol.Optional(CONF_PORT, default=22): cv.port,
    }
)

# ---------------- REGEX ----------------
_PROMPT_RE = re.compile(r"(?m)^[A-Za-z0-9_.()/-]+[>#]\s*$")

# MAC SSID AP State IPv4 DeviceType VLAN ...
_ROW_RE = re.compile(
    r"^(?P<mac>[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+"
    r"(?P<ssid>\S+)\s+"
    r"(?P<ap>\S+)\s+"
    r"(?P<state>\S+)\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(?P<dtype>.+?)\s+"
    r"(?P<vlan>\d+)\s+"
    r".*$"
)

_DEVICE_NAME_RE = re.compile(r"^\s*Device Name:\s*(?P<name>.+?)\s*$", re.IGNORECASE)


def get_scanner(hass: HomeAssistant, config: ConfigType) -> "CiscoEwcPresenceScanner | None":
    """Home Assistant legacy entrypoint.

    IMPORTANT: `config` here is the full HA config dict.
    Platform config for this scanner is in config[DEVICE_TRACKER_DOMAIN].
    """
    _dt("get_scanner() called")
    try:
        platform_cfg = config[DEVICE_TRACKER_DOMAIN]
        return CiscoEwcPresenceScanner(hass, platform_cfg)
    except Exception:
        _LOGGER.exception("Failed to initialize CiscoEwcPresenceScanner")
        return None


class CiscoEwcPresenceScanner(DeviceScanner):
    def __init__(self, hass: HomeAssistant, platform_cfg: Dict[str, Any]):
        self.hass = hass

        # platform_cfg is the per-platform dict with host/username/password/port
        self.host = platform_cfg[CONF_HOST]
        self.username = platform_cfg[CONF_USERNAME]
        self.password = platform_cfg.get(CONF_PASSWORD, "")
        self.port = int(platform_cfg.get(CONF_PORT, 22))

        self.cache_path = hass.config.path(".storage", "cisco_ios_device_name_cache.json")
        self.name_cache: Dict[str, Dict[str, Any]] = {}
        self.cache_loaded = False

        # last scan results
        self.last_seen: Dict[str, Dict[str, Any]] = {}

        _dt(f"__init__: name cache max age = {_NAME_CACHE_DAYS} days")
        _dt(f"__init__: host={self.host} port={self.port} user={self.username}")
        _dt(f"__init__: cache_path={self.cache_path}")

    # -------- legacy-required API --------

    def scan_devices(self):
        """Legacy: called in an executor thread. Must be blocking + thread-safe."""
        _dt("scan_devices() begin (blocking)")
        self._load_cache_sync_once()

        output = self._ssh_run_clients()
        if not output:
            _dte("client summary returned no output")
            self.last_seen = {}
            return []

        clients = self._parse_clients(output)

        present = {
            mac
            for mac, info in clients.items()
            if (info.get("state") or "").strip().lower().startswith("run")
        }

        self.last_seen = clients
        _dt(f"parsed clients total={len(clients)} present(run)={len(present)}")

        now = int(time.time())
        updated = False

        for mac in sorted(present):
            cached = self.name_cache.get(mac)
            if self._needs_name_refresh(cached, now):
                _dt(f"classifier lookup needed for {mac} (new/aged)")
                name = self._lookup_classifier_name(mac)
                if name:
                    self.name_cache[mac] = {"name": name, "ts": now}
                    updated = True
                    _dt(f"classifier cached for {mac}: name={name!r}")

        if updated:
            self._save_cache_sync()

        return sorted(present)

    def get_device_name(self, device: str) -> str:
        cached = self.name_cache.get(device)
        if isinstance(cached, dict):
            name = cached.get("name")
            if isinstance(name, str) and name.strip():
                return name
        return device

    def get_extra_attributes(self, device: str) -> Dict[str, Any]:
        info = self.last_seen.get(device, {})
        attrs = dict(info.get("attributes", {}))

        ips = info.get("ip_addresses", [])
        if ips:
            attrs["ip_addresses"] = ips
            attrs["ip_address"] = ips[0]

        return attrs

    # -------- cache (sync, because legacy uses threads) --------

    def _load_cache_sync_once(self) -> None:
        if self.cache_loaded:
            return
        _dt("loading .storage cache (sync)")
        try:
            os.makedirs(os.path.dirname(self.cache_path), exist_ok=True)
            if os.path.exists(self.cache_path):
                with open(self.cache_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self.name_cache = data if isinstance(data, dict) else {}
            else:
                self.name_cache = {}
            _dt(f"loaded cache entries={len(self.name_cache)}")
        except Exception:
            _LOGGER.exception("Failed loading name cache")
            self.name_cache = {}
        finally:
            self.cache_loaded = True

    def _save_cache_sync(self) -> None:
        _dt(f"saving .storage cache (entries={len(self.name_cache)})")
        try:
            os.makedirs(os.path.dirname(self.cache_path), exist_ok=True)
            tmp = self.cache_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.name_cache, f, indent=2, sort_keys=True)
            os.replace(tmp, self.cache_path)
            _dt("cache save OK")
        except Exception:
            _LOGGER.exception("Failed saving name cache")

    def _needs_name_refresh(self, cached: Optional[Dict[str, Any]], now: int) -> bool:
        if not isinstance(cached, dict):
            return True
        ts = cached.get("ts")
        name = cached.get("name")
        if not isinstance(name, str) or not name.strip() or not isinstance(ts, int):
            return True
        return (now - ts) > _NAME_CACHE_SECONDS

    # -------- SSH --------

    def _ssh_spawn(self) -> pexpect.spawn:
        cmd = (
            f"ssh -tt "
            f"-o StrictHostKeyChecking=no "
            f"-o UserKnownHostsFile=/dev/null "
            f"-o NumberOfPasswordPrompts=1 "
            f"-o PubkeyAuthentication=no "
            f"-o PreferredAuthentications=password "
            f"-p {self.port} "
            f"{self.username}@{self.host}"
        )
        child = pexpect.spawn(cmd, encoding="utf-8", timeout=30)

        for _ in range(6):
            i = child.expect(
                [
                    r"(?i)are you sure you want to continue connecting",
                    r"(?i)password:\s*",
                    _PROMPT_RE,
                    r"(?i)permission denied|authentication failed",
                    pexpect.EOF,
                    pexpect.TIMEOUT,
                ]
            )
            if i == 0:
                child.sendline("yes")
                continue
            if i == 1:
                child.sendline(self.password)
                continue
            if i == 2:
                return child
            if i == 3:
                raise RuntimeError(f"SSH auth failed: {child.before!r}")
            if i == 4:
                raise RuntimeError(f"SSH EOF before prompt: {child.before!r}")
            # TIMEOUT -> keep looping for banners

        raise RuntimeError(f"SSH prompt not reached. Last output: {child.before!r}")

    def _ssh_run_cmd(self, child: pexpect.spawn, cmd: str) -> str:
        child.sendline(cmd)
        child.expect(_PROMPT_RE, timeout=45)
        return child.before or ""

    def _ssh_run_clients(self) -> str | None:
        _dt("ssh collect begin")
        try:
            child = self._ssh_spawn()
            _ = self._ssh_run_cmd(child, "terminal length 0")
            out = self._ssh_run_cmd(child, "show wireless client summary detail")
            child.sendline("exit")
            child.close()
            return out
        except Exception:
            _LOGGER.exception("SSH client collection failed")
            return None

    def _lookup_classifier_name(self, mac_colon: str) -> Optional[str]:
        dotted = colon_to_dotted(mac_colon)
        _dt(f"classifier lookup mac={mac_colon} dotted={dotted}")
        try:
            child = self._ssh_spawn()
            _ = self._ssh_run_cmd(child, "terminal length 0")
            out = self._ssh_run_cmd(child, f"show device classifier mac-address {dotted} detail")
            child.sendline("exit")
            child.close()

            for line in out.replace("\r", "").splitlines():
                m = _DEVICE_NAME_RE.match(line)
                if m:
                    return m.group("name").strip()
        except Exception:
            _LOGGER.exception("Classifier lookup failed for %s", mac_colon)
        return None

    # -------- parsing --------

    def _parse_clients(self, output: str) -> Dict[str, Dict[str, Any]]:
        output = output.replace("\r", "")
        clients: Dict[str, Dict[str, Any]] = {}
        in_table = False
        current: Optional[str] = None

        for line in output.splitlines():
            if not in_table:
                if line.strip().startswith("---"):
                    in_table = True
                continue

            m = _ROW_RE.match(line.strip())
            if m:
                mac = dotted_to_colon(m.group("mac"))
                current = mac

                clients[mac] = {
                    "state": m.group("state").strip(),
                    "ip_addresses": [m.group("ip").strip()],
                    "attributes": {
                        "ssid": m.group("ssid").strip(),
                        "ap_name": m.group("ap").strip(),
                        "device_type": m.group("dtype").strip(),
                        "vlan": m.group("vlan").strip(),
                    },
                }
                continue

            # continuation lines: extra IPs (IPv6 etc)
            if current and line.startswith(" "):
                ip = line.strip()
                if ip and (":" in ip or "." in ip):
                    clients[current]["ip_addresses"].append(ip)

        return clients


def dotted_to_colon(dotted: str) -> str:
    s = dotted.replace(".", "")
    blocks = [s[i : i + 2] for i in range(0, len(s), 2)]
    return ":".join(blocks).upper()


def colon_to_dotted(colon_mac: str) -> str:
    s = colon_mac.replace(":", "").replace("-", "").lower()
    s = (s + "0" * 12)[:12]
    return f"{s[0:4]}.{s[4:8]}.{s[8:12]}"
