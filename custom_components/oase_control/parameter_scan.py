"""Read-only scan of the parameters an attached EGC device declares.

Every request in this module is an RDM ``GET``. Nothing here can write to a
device, so a scan never changes a pump, a filter or an outlet.
"""

from __future__ import annotations

import struct
from typing import Any

from pyoase import Device, OaseAuthError, OaseCloudClient, OaseError, OaseResponseError, rdm

_PID_SENSOR_DEFINITION = 0x0200
_MANUFACTURER_PIDS = range(0x8000, 0xFFE0)
#: Descriptive standard parameters worth showing next to the manufacturer ones.
_STANDARD_PIDS = (0x0080, 0x00C0, 0x0400, 0x0405, 0x1010)
_DEVICE_INFO_SENSOR_COUNT = 18
_MAX_SENSORS = 16
_SENSOR_TYPE_TEMPERATURE = 0x00
#: E1.20 table A-14, limited to the prefixes a pond sensor can plausibly use.
_PREFIX_FACTORS = {0x00: 1.0, 0x01: 0.1, 0x02: 0.01, 0x03: 0.001, 0x11: 10.0, 0x12: 100.0}
_MAX_TRANSPORT_FAILURES = 3
#: What one failed read may raise; malformed frames surface as the last two.
_READ_ERRORS = (OaseError, ValueError, struct.error)


async def async_scan_device(
    client: OaseCloudClient,
    gateway_id: str,
    device: Device,
    *,
    find_value: int | None = None,
    tolerance: int = 0,
) -> dict[str, Any]:
    """Read every declared parameter and sensor of one device."""
    uid = rdm.Uid.for_device(device.device_number)
    result: dict[str, Any] = {
        "device_type": device.device_type,
        "device_number": device.device_number,
        "parameters": {},
        "sensors": [],
        "errors": {},
        "complete": True,
    }
    failures = 0

    async def _async_get(label: str, pid: int, data: bytes = b"") -> bytes | None:
        nonlocal failures
        try:
            reply = await client.async_rdm_request(
                gateway_id, uid, rdm.CommandClass.GET_COMMAND, pid, data
            )
        except OaseAuthError:
            raise  # Retrying every parameter would only repeat the failed login.
        except _READ_ERRORS as err:
            result["errors"][label] = f"{type(err).__name__}: {err}"
            # An unusable reply still proves the link works; anything else does not.
            if isinstance(err, OaseError) and not isinstance(err, OaseResponseError):
                failures += 1
            return None
        failures = 0
        return reply.data

    declared_raw = await _async_get("0x0050", rdm.Pid.SUPPORTED_PARAMETERS)
    declared = rdm.parse_supported_parameters(declared_raw or b"")
    result["declared"] = [f"0x{pid:04x}" for pid in declared]
    pids = sorted({*_STANDARD_PIDS, *(pid for pid in declared if pid in _MANUFACTURER_PIDS)})
    for pid in pids:
        if failures >= _MAX_TRANSPORT_FAILURES:
            result["complete"] = False
            return result
        data = await _async_get(f"0x{pid:04x}", pid)
        if data is not None:
            result["parameters"][f"0x{pid:04x}"] = describe(
                data, find_value=find_value, tolerance=tolerance
            )

    info = await _async_get("0x0060", rdm.Pid.DEVICE_INFO)
    count = info[_DEVICE_INFO_SENSOR_COUNT] if info and len(info) > _DEVICE_INFO_SENSOR_COUNT else 0
    for number in range(min(count, _MAX_SENSORS)):
        if failures >= _MAX_TRANSPORT_FAILURES:
            result["complete"] = False
            return result
        definition = await _async_get(
            f"sensor {number} definition", _PID_SENSOR_DEFINITION, bytes([number])
        )
        value = await _async_get(f"sensor {number} value", rdm.Pid.SENSOR_VALUE, bytes([number]))
        result["sensors"].append(describe_sensor(number, definition, value))
    return result


def describe(data: bytes, *, find_value: int | None = None, tolerance: int = 0) -> dict[str, Any]:
    """Show raw parameter data with its plausible interpretations."""
    item: dict[str, Any] = {"hex": data.hex(), "length": len(data)}
    if len(data) in (1, 2, 4):
        item["big_endian"] = int.from_bytes(data, "big")
        if len(data) > 1:
            item["little_endian"] = int.from_bytes(data, "little")
    text = data.rstrip(b"\0")
    if len(text) >= 3 and all(0x20 <= byte < 0x7F for byte in text):
        item["text"] = text.decode("ascii")
    if find_value is not None and (matches := find_matches(data, find_value, tolerance)):
        item["matches"] = matches
    return item


def find_matches(data: bytes, target: int, tolerance: int) -> list[dict[str, Any]]:
    """Find integers near ``target`` at any offset, in both byte orders."""
    matches: list[dict[str, Any]] = []
    for size in (4, 3, 2):
        for offset in range(len(data) - size + 1):
            for order in ("big", "little"):
                value = int.from_bytes(data[offset : offset + size], order)
                if abs(value - target) <= tolerance:
                    matches.append(
                        {"offset": offset, "size": size, "byte_order": order, "value": value}
                    )
    return matches


def describe_sensor(number: int, definition: bytes | None, value: bytes | None) -> dict[str, Any]:
    """Decode an E1.20 sensor definition and its current reading."""
    item: dict[str, Any] = {"number": number}
    factor: float | None = None
    if definition is not None:
        item["definition_hex"] = definition.hex()
        if len(definition) >= 4:
            item["type"] = f"0x{definition[1]:02x}"
            item["unit"] = f"0x{definition[2]:02x}"
            item["is_temperature"] = definition[1] == _SENSOR_TYPE_TEMPERATURE
            factor = _PREFIX_FACTORS.get(definition[3])
        if label := definition[13:].split(b"\0", 1)[0].decode("ascii", "replace").strip():
            item["label"] = label
    if value is not None:
        item["value_hex"] = value.hex()
        if len(value) >= 3:
            raw = struct.unpack_from(">h", value, 1)[0]
            item["raw"] = raw
            if factor is not None:
                item["value"] = round(raw * factor, 3)
    return item
