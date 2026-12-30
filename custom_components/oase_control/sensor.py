"""Sensor entities for OASE cloud gateways."""

from __future__ import annotations

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import (
    REVOLUTIONS_PER_MINUTE,
    SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
    EntityCategory,
    UnitOfLength,
    UnitOfPower,
    UnitOfTemperature,
    UnitOfTime,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import OaseConfigEntry
from .entity import OaseDeviceEntity, OaseEntity
from .measurements import (
    CLEANINGS_24H,
    CLEANINGS_TOTAL,
    FLEECE_DAYS_LEFT,
    FLEECE_REMAINING,
    FLEECE_USED_24H,
    MOTOR_FAILURES,
    POWER,
    SPEED,
    WATER_TEMPERATURE,
    OaseMeasurementCoordinator,
)

MEASUREMENT_DESCRIPTIONS = {
    description.key: description
    for description in (
        SensorEntityDescription(
            key=WATER_TEMPERATURE,
            name="Water temperature",
            device_class=SensorDeviceClass.TEMPERATURE,
            native_unit_of_measurement=UnitOfTemperature.CELSIUS,
            state_class=SensorStateClass.MEASUREMENT,
        ),
        SensorEntityDescription(
            key=CLEANINGS_24H,
            name="Cleanings last 24 hours",
            icon="mdi:shower-head",
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=0,
        ),
        SensorEntityDescription(
            key=CLEANINGS_TOTAL,
            name="Cleanings total",
            icon="mdi:counter",
            state_class=SensorStateClass.TOTAL_INCREASING,
            suggested_display_precision=0,
        ),
        SensorEntityDescription(
            key=FLEECE_REMAINING,
            name="Fleece remaining",
            icon="mdi:paper-roll",
            native_unit_of_measurement=UnitOfLength.METERS,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=0,
        ),
        SensorEntityDescription(
            key=FLEECE_DAYS_LEFT,
            name="Fleece empty in",
            icon="mdi:calendar-clock",
            native_unit_of_measurement=UnitOfTime.DAYS,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=0,
        ),
        SensorEntityDescription(
            key=FLEECE_USED_24H,
            name="Fleece used last 24 hours",
            icon="mdi:paper-roll-outline",
            native_unit_of_measurement=UnitOfLength.METERS,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=0,
        ),
        SensorEntityDescription(
            key=SPEED,
            name="Speed",
            icon="mdi:fan",
            native_unit_of_measurement=REVOLUTIONS_PER_MINUTE,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=0,
        ),
        SensorEntityDescription(
            key=POWER,
            name="Power consumption",
            device_class=SensorDeviceClass.POWER,
            native_unit_of_measurement=UnitOfPower.WATT,
            state_class=SensorStateClass.MEASUREMENT,
            suggested_display_precision=0,
        ),
        SensorEntityDescription(
            key=MOTOR_FAILURES,
            name="Motor failures",
            icon="mdi:alert-circle-outline",
            entity_category=EntityCategory.DIAGNOSTIC,
            state_class=SensorStateClass.TOTAL_INCREASING,
            suggested_display_precision=0,
        ),
    )
}


async def async_setup_entry(
    hass: HomeAssistant, entry: OaseConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """Add gateway diagnostic sensors."""
    async_add_entities(
        entity
        for gateway in entry.runtime_data.data.gateways
        for entity in (
            OaseGatewayType(entry.runtime_data, gateway.id),
            OaseGatewayFirmwareVersion(entry.runtime_data, gateway.id),
            OaseGatewayWifiFirmwareVersion(entry.runtime_data, gateway.id),
            OaseGatewayWifiNetwork(entry.runtime_data, gateway.id),
            OaseGatewayWifiSignalStrength(entry.runtime_data, gateway.id),
            OaseGatewayWifiSignalQuality(entry.runtime_data, gateway.id),
            *(
                OaseOecNetworkId(entry.runtime_data, gateway.id, device)
                for device in gateway.devices
                if device.device_number is not None
            ),
            *(
                OaseOperatingHours(entry.runtime_data, gateway.id, device)
                for device in gateway.devices
                if device.device_number is not None
            ),
        )
    )
    _async_setup_measurements(hass, entry, async_add_entities)


@callback
def _async_setup_measurements(
    hass: HomeAssistant, entry: OaseConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """Add measurements as devices report them, without delaying startup."""
    inventory = entry.runtime_data
    measurements = OaseMeasurementCoordinator(hass, inventory, entry)
    known: set[tuple[str, int, str]] = set()

    @callback
    def _async_add_new() -> None:
        entities = []
        for (gateway_id, device_number), values in (measurements.data or {}).items():
            gateway = inventory.data.gateway(gateway_id)
            device = next(
                (item for item in gateway.devices if item.device_number == device_number), None
            ) if gateway else None
            if device is None:
                continue
            for key in values:
                if (gateway_id, device_number, key) in known:
                    continue
                known.add((gateway_id, device_number, key))
                entities.append(
                    OaseMeasurementSensor(
                        inventory, measurements, gateway_id, device, MEASUREMENT_DESCRIPTIONS[key]
                    )
                )
        if entities:
            async_add_entities(entities)

    entry.async_on_unload(measurements.async_add_listener(_async_add_new))
    entry.async_create_background_task(
        hass, measurements.async_refresh(), "oase_control_initial_measurements"
    )


class OaseMeasurementSensor(OaseDeviceEntity, SensorEntity):
    """A live reading that an attached device reports about itself."""

    def __init__(
        self,
        coordinator,
        measurements: OaseMeasurementCoordinator,
        gateway_id: str,
        device,
        description: SensorEntityDescription,
    ) -> None:
        super().__init__(coordinator, gateway_id, device)
        self.entity_description = description
        self._measurements = measurements
        self._attr_unique_id = f"{gateway_id}_device_{device.device_number}_{description.key}"

    async def async_added_to_hass(self) -> None:
        """Follow both the measurements and the device's reachability."""
        await super().async_added_to_hass()
        self.async_on_remove(
            self._measurements.async_add_listener(self._handle_coordinator_update)
        )

    @property
    def native_value(self) -> float | None:
        values = (self._measurements.data or {}).get((self.gateway_id, self.device_number), {})
        return values.get(self.entity_description.key)

    @property
    def available(self) -> bool:
        return (
            super().available
            and self._measurements.last_update_success
            and self.device_reachable
            and self.native_value is not None
        )


class OaseGatewayType(OaseEntity, SensorEntity):
    """Report the OASE cloud gateway type for diagnostics and automations."""

    _attr_name = "Gateway type"
    _attr_icon = "mdi:router-wireless"

    def __init__(self, coordinator, gateway_id: str) -> None:
        super().__init__(coordinator, gateway_id)
        self._attr_unique_id = f"{gateway_id}_gateway_type"

    @property
    def native_value(self) -> str | None:
        return self.gateway.gateway_type if self.gateway else None


class OaseGatewayFirmwareVersion(OaseEntity, SensorEntity):
    """Report the controller firmware supplied by the cloud inventory."""

    _attr_name = "Controller firmware"
    _attr_icon = "mdi:chip"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, gateway_id: str) -> None:
        super().__init__(coordinator, gateway_id)
        self._attr_unique_id = f"{gateway_id}_controller_firmware"

    @property
    def native_value(self) -> str | None:
        version = self.coordinator.gateway_firmware_versions.get(self.gateway_id)
        return version.controller if version else None


class OaseGatewayWifiFirmwareVersion(OaseEntity, SensorEntity):
    """Report the Wi-Fi module firmware supplied by the cloud inventory."""

    _attr_name = "Wi-Fi firmware"
    _attr_icon = "mdi:wifi"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, gateway_id: str) -> None:
        super().__init__(coordinator, gateway_id)
        self._attr_unique_id = f"{gateway_id}_wifi_firmware"

    @property
    def native_value(self) -> str | None:
        version = self.coordinator.gateway_firmware_versions.get(self.gateway_id)
        return version.wifi_module if version else None


class OaseGatewayWifiNetwork(OaseEntity, SensorEntity):
    """Report the locally configured router SSID without its password."""

    _attr_name = "Wi-Fi network"
    _attr_icon = "mdi:wifi"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, gateway_id: str) -> None:
        super().__init__(coordinator, gateway_id)
        self._attr_unique_id = f"{gateway_id}_wifi_network"

    @property
    def native_value(self) -> str | None:
        return self.coordinator.local_wifi_networks.get(self.gateway_id)


class OaseGatewayWifiSignalStrength(OaseEntity, SensorEntity):
    """Report the controller Wi-Fi RSSI supplied by its local ALIVE reply."""

    _attr_name = "Wi-Fi signal strength"
    _attr_device_class = SensorDeviceClass.SIGNAL_STRENGTH
    _attr_native_unit_of_measurement = SIGNAL_STRENGTH_DECIBELS_MILLIWATT
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_icon = "mdi:wifi"

    def __init__(self, coordinator, gateway_id: str) -> None:
        super().__init__(coordinator, gateway_id)
        self._attr_unique_id = f"{gateway_id}_wifi_signal_strength"

    @property
    def native_value(self) -> int | None:
        return self.coordinator.local_wifi_rssi.get(self.gateway_id)


class OaseGatewayWifiSignalQuality(OaseEntity, SensorEntity):
    """Report the app-compatible coarse Wi-Fi signal label."""

    _attr_name = "Wi-Fi signal quality"
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_icon = "mdi:wifi"

    def __init__(self, coordinator, gateway_id: str) -> None:
        super().__init__(coordinator, gateway_id)
        self._attr_unique_id = f"{gateway_id}_wifi_signal_quality"

    @property
    def native_value(self) -> str | None:
        rssi = self.coordinator.local_wifi_rssi.get(self.gateway_id)
        if rssi is None:
            return None
        if rssi <= -80:
            return "Weak"
        if rssi > -60:
            return "Strong"
        return "Medium"


class OaseOperatingHours(OaseDeviceEntity, SensorEntity):
    """Report an EGC device's accumulated operating hours."""

    _attr_name = "Operating hours"
    _attr_device_class = SensorDeviceClass.DURATION
    _attr_native_unit_of_measurement = UnitOfTime.HOURS
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_icon = "mdi:timer-outline"

    def __init__(self, coordinator, gateway_id: str, device) -> None:
        super().__init__(coordinator, gateway_id, device)
        self._attr_unique_id = f"{gateway_id}_device_{device.device_number}_operating_hours"

    @property
    def native_value(self) -> int | None:
        device = self.device
        return device.operating_hours if device else None


class OaseOecNetworkId(OaseDeviceEntity, SensorEntity):
    """Report the OASE Easy Control identifier of an EGC device."""

    _attr_name = "OEC network ID"
    _attr_icon = "mdi:identifier"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, gateway_id: str, device) -> None:
        super().__init__(coordinator, gateway_id, device)
        self._attr_unique_id = f"{gateway_id}_device_{device.device_number}_oec_network_id"

    @property
    def native_value(self) -> int | None:
        device = self.device
        return device.device_number if device else None
