"""Tests for the read-only device parameter scan."""

import struct
from types import SimpleNamespace

import pytest

from pyoase import OaseAuthError, OaseGatewayOfflineError, OaseResponseError, rdm

from homeassistant.exceptions import HomeAssistantError

from custom_components.oase_control.const import DOMAIN
from custom_components.oase_control.parameter_scan import async_scan_device, find_matches
from custom_components.oase_control.services import async_setup_services

DEVICE = SimpleNamespace(device_number=1234567890, device_type="GardenFilter")
DEFINITION = bytes([0, 0x00, 0x01, 0x01]) + bytes(9) + b"Water"
REPLIES = {
    (0x0050, b""): struct.pack(">4H", 0x1001, 0x0201, 0x8020, 0x8021),
    (0x8020, b""): struct.pack(">I", 139320),
    (0x8021, b""): b"\x07",
    (0x0060, b""): bytes(18) + b"\x01",
    (0x0200, b"\x00"): DEFINITION,
    (0x0201, b"\x00"): b"\x00" + struct.pack(">hhhh", 63, 0, 0, 0),
}


class FakeClient:
    """Answers GET requests from a table and records every command class."""

    def __init__(self, replies=REPLIES, error=None):
        self.replies = replies
        self.error = error
        self.requests = []

    async def async_rdm_request(self, gateway_id, uid, command_class, pid, data=b""):
        self.requests.append((command_class, int(pid)))
        if self.error:
            raise self.error
        if (reply := self.replies.get((int(pid), data))) is None:
            raise OaseResponseError("not acknowledged")
        return SimpleNamespace(data=reply, pid=int(pid), source=uid)


async def test_scan_finds_counter_and_temperature():
    """The counter is marked and the temperature uses its declared prefix."""
    result = await async_scan_device(
        FakeClient(), "gateway", DEVICE, find_value=139249, tolerance=200
    )

    assert result["complete"]
    assert result["parameters"]["0x8020"]["big_endian"] == 139320
    assert result["parameters"]["0x8020"]["matches"] == [
        {"offset": 0, "size": 4, "byte_order": "big", "value": 139320},
        {"offset": 1, "size": 3, "byte_order": "big", "value": 139320},
    ]
    assert "matches" not in result["parameters"]["0x8021"]
    assert result["sensors"][0]["is_temperature"]
    assert result["sensors"][0]["value"] == 6.3
    assert result["sensors"][0]["label"] == "Water"


async def test_scan_only_reads_and_skips_reset():
    """No request may be a SET, and RESET_DEVICE is not touched at all."""
    client = FakeClient()
    await async_scan_device(client, "gateway", DEVICE)

    assert {command_class for command_class, _ in client.requests} == {
        rdm.CommandClass.GET_COMMAND
    }
    assert 0x1001 not in {pid for _, pid in client.requests}


async def test_scan_stops_when_the_gateway_is_offline():
    """An unreachable gateway ends the scan instead of timing out every read."""
    client = FakeClient(error=OaseGatewayOfflineError("offline"))
    result = await async_scan_device(client, "gateway", DEVICE)

    assert not result["complete"]
    assert len(client.requests) == 3


async def test_scan_does_not_retry_a_rejected_login():
    """An authentication failure surfaces at once."""
    client = FakeClient(error=OaseAuthError("rejected"))
    with pytest.raises(OaseAuthError):
        await async_scan_device(client, "gateway", DEVICE)
    assert len(client.requests) == 1


def test_find_matches_little_endian_at_an_offset():
    """Counters inside a longer record are found too."""
    data = b"\x01\xff" + struct.pack("<I", 139249)
    assert {"offset": 2, "size": 4, "byte_order": "little", "value": 139249} in find_matches(
        data, 139249, 0
    )


def _load_entry(hass, client):
    gateway = SimpleNamespace(id="gateway", devices=[DEVICE])
    coordinator = SimpleNamespace(client=client, data=SimpleNamespace(gateways=[gateway]))
    hass.config_entries.async_loaded_entries = lambda domain: [
        SimpleNamespace(runtime_data=coordinator)
    ]
    async_setup_services(hass)


async def _call(hass, **data):
    return await hass.services.async_call(
        DOMAIN, "read_device_parameters", data, blocking=True, return_response=True
    )


async def test_service_accepts_the_id_as_text(hass):
    """The app shows the network id, so it can be pasted as text."""
    _load_entry(hass, FakeClient())
    response = await _call(hass, device_number="1234567890", find_value=139320)
    assert response["parameters"]["0x8020"]["matches"]


async def test_service_reports_unknown_devices_and_failed_logins(hass):
    """Both problems produce an actionable error."""
    _load_entry(hass, FakeClient(error=OaseAuthError("rejected")))
    with pytest.raises(HomeAssistantError, match="has number 5"):
        await _call(hass, device_number=5)
    with pytest.raises(HomeAssistantError, match="parameter read failed"):
        await _call(hass, device_number=DEVICE.device_number)
