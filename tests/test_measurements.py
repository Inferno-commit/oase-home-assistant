"""Tests for the measurements that attached devices report."""

import asyncio
import struct
from types import SimpleNamespace

import pytest

from pyoase import Device, Gateway, Inventory, OaseGatewayOfflineError, OaseResponseError, rdm
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.oase_control.const import DOMAIN
from custom_components.oase_control.coordinator import OaseDataUpdateCoordinator
from custom_components.oase_control.measurements import OaseMeasurementCoordinator
from custom_components.oase_control.rdm_read import MismatchedReplyError, async_rdm_read
from custom_components.oase_control.sensor import OaseMeasurementSensor, async_setup_entry

FILTER, PUMP = 111, 222


def _definition(number, kind, unit, prefix, label):
    return bytes([number, kind, unit, prefix]) + bytes(9) + label.encode()


def _value(number, raw):
    return bytes([number]) + struct.pack(">hhhh", raw, 0, 0, 0)


def _replies():
    info = bytes(18)
    return {
        (FILTER, 0x0060, b""): info + b"\x03",
        (FILTER, 0x0200, b"\x00"): _definition(0, 0, 1, 0, "Electronic_Board_Temperature"),
        (FILTER, 0x0200, b"\x01"): _definition(1, 0, 1, 0, "Water_Temperature"),
        (FILTER, 0x0200, b"\x02"): _definition(2, 0x20, 0, 0, "Cleans_in_24h"),
        (FILTER, 0x0201, b"\x01"): _value(1, 8),
        (FILTER, 0x0201, b"\x02"): _value(2, 70),
        (FILTER, 0x802E, b""): struct.pack(">I", 139276),
        (PUMP, 0x0060, b""): info + b"\x02",
        (PUMP, 0x0200, b"\x00"): _definition(0, 0x0B, 0, 0, "ActualSpeed"),
        (PUMP, 0x0200, b"\x01"): _definition(1, 5, 10, 0, "Power"),
        (PUMP, 0x0201, b"\x00"): _value(0, 1446),
        (PUMP, 0x0201, b"\x01"): _value(1, 61),
    }


class FakeClient:
    """Answers reads from a table; anything but a GET fails the test."""

    def __init__(self):
        self.replies = _replies()
        self.error = None
        self.reads = []

    async def async_rdm_request(self, gateway_id, uid, command_class, pid, data=b""):
        assert command_class == rdm.CommandClass.GET_COMMAND
        await asyncio.sleep(0)  # A real relay never answers within the same step.
        self.reads.append((uid.device, int(pid)))
        if self.error:
            raise self.error
        if (reply := self.replies.get((uid.device, int(pid), data))) is None:
            raise OaseResponseError("not acknowledged")
        return SimpleNamespace(data=reply, pid=int(pid), source=uid)


def _device(number, kind, connected=True):
    return Device(
        id=str(number), device_number=number, article_number=None, device_type=kind,
        is_connected=connected, is_active=True, pump_state=None, has_rdm=True,
        custom_attributes=None, product_name=kind,
    )


def _setup(hass, connected=True):
    client = FakeClient()
    entry = MockConfigEntry(domain=DOMAIN)
    entry.add_to_hass(hass)
    inventory = OaseDataUpdateCoordinator(hass, client, config_entry=entry)
    inventory.data = Inventory(user=None, gateways=[Gateway(
        id="gw", serial_number="1", article_number=None, gateway_type="GatewayCloud",
        is_online=True, online_event_time=None, sockets=None,
        devices=[_device(FILTER, "GardenFilter", connected), _device(PUMP, "GardenPump", connected)],
    )])
    entry.runtime_data = inventory
    return client, entry, OaseMeasurementCoordinator(hass, inventory, entry)


async def test_reads_filter_and_pump(hass):
    """Known sensors are found by label; other sensors are left alone."""
    client, _, measurements = _setup(hass)
    await measurements.async_refresh()
    assert measurements.data == {
        ("gw", FILTER): {"water_temperature": 8.0, "cleanings_24h": 70.0, "cleanings_total": 139276},
        ("gw", PUMP): {"speed": 1446.0, "power": 61.0},
    }
    client.reads.clear()
    await measurements.async_refresh()
    assert len(client.reads) == 5, "definitions are only read once"


def _fleece_replies(remaining, first=0x8054):
    """Answers of a Fleece 750, whose temperature labels end in a degree sign."""
    second = 0x8055 if first == 0x8054 else 0x8054
    return {
        (FILTER, 0x0060, b""): bytes(18) + b"\x03",
        (FILTER, 0x0200, b"\x00"): _definition(0, 0, 1, 0, "Water_Temperature_")
        + b"\xb0C",
        (FILTER, 0x0200, b"\x01"): _definition(1, 0, 1, 0, "Water_Temperature_")
        + b"\xb0F",
        (FILTER, 0x0200, b"\x02"): _definition(2, 0x1C, 0, 0, "Er23_Fleece_empty"),
        (FILTER, 0x0201, b"\x00"): _value(0, 8),
        (FILTER, 0x0201, b"\x01"): _value(1, 46),
        (FILTER, 0x802E, b""): struct.pack(">I", 1000),
        (FILTER, first, b""): struct.pack(">H", remaining),
        (FILTER, second, b""): struct.pack(">H", 200),
        (FILTER, 0x8056, b""): struct.pack(">H", 16),
        (FILTER, 0x8057, b""): struct.pack(">H", 12),
    }


@pytest.mark.parametrize("first", [0x8054, 0x8055])
@pytest.mark.parametrize("remaining", [200, 150, 0])
async def test_fleece_filter(hass, remaining, first):
    """The roll figures match the app, whichever parameter holds the remainder."""
    client, _, measurements = _setup(hass)
    client.replies = _fleece_replies(remaining, first)
    await measurements.async_refresh()
    assert measurements.data[("gw", FILTER)] == {
        "water_temperature": 8.0,
        "cleanings_total": 1000,
        "fleece_remaining": remaining,
        "fleece_days_left": 16,
        "fleece_used_24h": 12,
    }


async def test_unread_roll_length_gives_no_remainder(hass):
    """Without both lengths it is unknown which one is the remainder."""
    client, _, measurements = _setup(hass)
    client.replies = _fleece_replies(150)
    del client.replies[(FILTER, 0x8054, b"")]
    await measurements.async_refresh()
    assert "fleece_remaining" not in measurements.data[("gw", FILTER)]


async def test_drum_filter_is_not_asked_for_fleece(hass):
    """Fleece parameters may mean something else on another filter."""
    client, _, measurements = _setup(hass)
    await measurements.async_refresh()
    assert not {pid for _, pid in client.reads} & {0x8054, 0x8055, 0x8056, 0x8057}


async def test_short_outage_keeps_the_last_value_but_not_for_long(hass):
    """Two missed reads are bridged; the third makes the value disappear."""
    client, _, measurements = _setup(hass)
    await measurements.async_refresh()
    client.error = OaseGatewayOfflineError("offline")
    for expected in (1446.0, 1446.0, None):
        await measurements.async_refresh()
        assert measurements.data[("gw", PUMP)].get("speed") == expected
    client.error = None
    await measurements.async_refresh()
    assert measurements.data[("gw", PUMP)]["speed"] == 1446.0


async def test_disconnected_devices_are_not_polled(hass):
    """A device that is off the bus has no measurements."""
    client, _, measurements = _setup(hass, connected=False)
    await measurements.async_refresh()
    assert measurements.data == {}
    assert client.reads == []


async def test_incomplete_discovery_is_retried(hass):
    """A definition that failed once is found on the next update."""
    client, _, measurements = _setup(hass)
    definition = client.replies.pop((FILTER, 0x0200, b"\x01"))
    await measurements.async_refresh()
    assert "water_temperature" not in measurements.data[("gw", FILTER)]
    client.replies[(FILTER, 0x0200, b"\x01")] = definition
    await measurements.async_refresh()
    assert measurements.data[("gw", FILTER)]["water_temperature"] == 8.0


@pytest.mark.parametrize(
    ("pid", "source", "data"),
    [(0x800D, PUMP, b"\x01\x00\x08"), (0x0201, FILTER, b"\x01\x00\x08"), (0x0201, PUMP, b"\x02\x00\x46")],
)
async def test_reply_to_another_request_is_rejected(pid, source, data):
    """Wrong parameter, wrong device and wrong sensor number are all refused."""
    class Client:
        async def async_rdm_request(self, *args):
            return SimpleNamespace(data=data, pid=pid, source=rdm.Uid.for_device(source))

    with pytest.raises(MismatchedReplyError):
        await async_rdm_read(Client(), "gw", rdm.Uid.for_device(PUMP), 0x0201, b"\x01")


async def test_sensors_are_added_in_the_background(hass):
    """Setup returns at once and the measurement sensors follow."""
    _, entry, _ = _setup(hass)
    added = []
    await async_setup_entry(hass, entry, added.extend)
    assert not [entity for entity in added if isinstance(entity, OaseMeasurementSensor)]
    await hass.async_block_till_done(wait_background_tasks=True)
    found = {
        entity.unique_id: entity.native_value
        for entity in added if isinstance(entity, OaseMeasurementSensor)
    }
    assert found["gw_device_111_cleanings_total"] == 139276
    assert found["gw_device_222_power"] == 61.0
    assert len(found) == 5
    await entry._async_process_on_unload(hass)
