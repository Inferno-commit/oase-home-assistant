"""Live measurements of attached EGC devices, such as pumps and drum filters.

Devices describe their own sensors, so a sensor is recognised by the label it
reports rather than by article number. This module only reads.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
import logging
import struct

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from pyoase import Device, OaseAuthError, OaseError, OaseResponseError, rdm

from .coordinator import OaseDataUpdateCoordinator
from .parameter_scan import describe_sensor
from .rdm_read import async_rdm_read

_LOGGER = logging.getLogger(__name__)
MEASUREMENT_INTERVAL = timedelta(minutes=5)

WATER_TEMPERATURE = "water_temperature"
CLEANINGS_24H = "cleanings_24h"
CLEANINGS_TOTAL = "cleanings_total"
SPEED = "speed"
POWER = "power"
MOTOR_FAILURES = "motor_failures"
FLEECE_REMAINING = "fleece_remaining"
FLEECE_DAYS_LEFT = "fleece_days_left"
FLEECE_USED_24H = "fleece_used_24h"

#: Sensor labels as reported by ProfiClear drum and fleece filters and an AquaMax pump.
_LABELS = {
    "watertemperature": WATER_TEMPERATURE,
    "watertemp": WATER_TEMPERATURE,
    "watertemperaturec": WATER_TEMPERATURE,  # Fleece filters report °C and °F separately.
    "cleansin24h": CLEANINGS_24H,
    "actualspeed": SPEED,
    "power": POWER,
    "motorfailurecount": MOTOR_FAILURES,
}
_PID_SENSOR_DEFINITION = 0x0200
#: Lifetime cleaning cycles of a drum filter; equals the figure in the OASE app.
_PID_CLEANINGS_TOTAL = 0x802E
_FILTER_TYPE = "GardenFilter"
#: Only fleece filters have this sensor, so it tells them from drum filters.
_FLEECE_LABEL = "er23fleeceempty"
#: Metres left on the roll and metres on a full roll. Both read 200 on the new
#: roll these were identified with, so the lowest of the two is what is left.
_PIDS_FLEECE_LENGTH = (0x8054, 0x8055)
_PIDS_FLEECE = {FLEECE_DAYS_LEFT: 0x8056, FLEECE_USED_24H: 0x8057}
_SENSOR_COUNT_OFFSET = 18
_MAX_SENSORS = 32
_MAX_DISCOVERY_ATTEMPTS = 3
#: Keep the last reading through short hiccups, but never present it for long.
_MAX_MISSED_READS = 3
_BAD_REPLY = (OaseResponseError, ValueError, struct.error)

type DeviceKey = tuple[str, int]
type Measurements = dict[DeviceKey, dict[str, float]]


@dataclass
class _DeviceSensors:
    """The sensors found on one device, keyed by measurement."""

    definitions: dict[str, tuple[int, bytes]] = field(default_factory=dict)
    has_fleece: bool = False
    attempts: int = 0
    complete: bool = False


class OaseMeasurementCoordinator(DataUpdateCoordinator[Measurements]):
    """Poll device measurements separately from the cloud inventory."""

    def __init__(
        self,
        hass: HomeAssistant,
        inventory: OaseDataUpdateCoordinator,
        config_entry: ConfigEntry | None = None,
    ) -> None:
        super().__init__(
            hass,
            logger=_LOGGER,
            config_entry=config_entry,
            name="oase_control measurements",
            update_interval=MEASUREMENT_INTERVAL,
        )
        self._inventory = inventory
        self._sensors: dict[DeviceKey, _DeviceSensors] = {}
        self._missed: dict[tuple[DeviceKey, str], int] = {}

    async def _async_update_data(self) -> Measurements:
        result: Measurements = {}
        previous = self.data or {}
        for gateway in self._inventory.data.gateways:
            if not gateway.is_online:
                continue
            for device in gateway.devices:
                if device.device_number is None or not device.is_connected:
                    continue
                key = (gateway.id, device.device_number)
                try:
                    values = await self._async_read_device(key, device)
                except OaseAuthError as err:
                    # The inventory coordinator owns reauthentication.
                    raise UpdateFailed("OASE authentication failed") from err
                except OaseError as err:
                    _LOGGER.debug("Could not read device measurements: %s", err)
                    values = {}
                result[key] = self._with_recent_values(key, values, previous.get(key, {}))
        return result

    def _with_recent_values(
        self, key: DeviceKey, values: dict[str, float], previous: dict[str, float]
    ) -> dict[str, float]:
        """Bridge a few missed reads with the last known value."""
        merged = dict(values)
        for name in values:
            self._missed.pop((key, name), None)
        for name, value in previous.items():
            if name in values:
                continue
            missed = self._missed.get((key, name), 0) + 1
            self._missed[(key, name)] = missed
            if missed < _MAX_MISSED_READS:
                merged[name] = value
        return merged

    async def _async_read_device(self, key: DeviceKey, device: Device) -> dict[str, float]:
        gateway_id, device_number = key
        uid = rdm.Uid.for_device(device_number)
        sensors = self._sensors.setdefault(key, _DeviceSensors())
        if not sensors.complete:
            await self._async_discover(gateway_id, uid, sensors)
        values: dict[str, float] = {}
        for name, (number, definition) in sensors.definitions.items():
            try:
                raw = await async_rdm_read(
                    self._inventory.client, gateway_id, uid, rdm.Pid.SENSOR_VALUE, bytes([number])
                )
                value = describe_sensor(number, definition, raw).get("value")
            except _BAD_REPLY:
                continue
            if value is not None:
                values[name] = value
        if device.device_type == _FILTER_TYPE:
            try:
                raw = await async_rdm_read(
                    self._inventory.client, gateway_id, uid, _PID_CLEANINGS_TOTAL
                )
            except _BAD_REPLY:
                raw = b""
            if len(raw) == 4:
                values[CLEANINGS_TOTAL] = int.from_bytes(raw, "big")
        if sensors.has_fleece:
            values.update(await self._async_read_fleece(gateway_id, uid))
        return values

    async def _async_read_fleece(self, gateway_id: str, uid: rdm.Uid) -> dict[str, float]:
        """Read the roll figures that the OASE app shows for a fleece filter."""
        read: dict[int, int] = {}
        for pid in (*_PIDS_FLEECE_LENGTH, *_PIDS_FLEECE.values()):
            try:
                raw = await async_rdm_read(self._inventory.client, gateway_id, uid, pid)
            except _BAD_REPLY:
                continue
            if len(raw) == 2:
                read[pid] = int.from_bytes(raw, "big")
        values = {name: read[pid] for name, pid in _PIDS_FLEECE.items() if pid in read}
        if all(pid in read for pid in _PIDS_FLEECE_LENGTH):
            values[FLEECE_REMAINING] = min(read[pid] for pid in _PIDS_FLEECE_LENGTH)
        return values

    async def _async_discover(
        self, gateway_id: str, uid: rdm.Uid, sensors: _DeviceSensors
    ) -> None:
        """Find the known sensors of a device, retrying incomplete results."""
        sensors.attempts += 1
        failed = False
        try:
            info = await async_rdm_read(
                self._inventory.client, gateway_id, uid, rdm.Pid.DEVICE_INFO
            )
        except _BAD_REPLY:
            info = b""
            failed = True
        count = info[_SENSOR_COUNT_OFFSET] if len(info) > _SENSOR_COUNT_OFFSET else 0
        for number in range(min(count, _MAX_SENSORS)):
            try:
                definition = await async_rdm_read(
                    self._inventory.client, gateway_id, uid, _PID_SENSOR_DEFINITION, bytes([number])
                )
            except _BAD_REPLY:
                failed = True
                continue
            label = describe_sensor(number, definition, None).get("label", "")
            # A degree sign is not ASCII and does not survive decoding.
            label = label.encode("ascii", "ignore").decode().replace("_", "").lower()
            if label == _FLEECE_LABEL:
                sensors.has_fleece = True
            if name := _LABELS.get(label):
                sensors.definitions[name] = (number, definition)
        sensors.complete = not failed or sensors.attempts >= _MAX_DISCOVERY_ATTEMPTS
