"""Checked, read-only RDM requests through the OASE Cloud relay."""

from __future__ import annotations

from pyoase import OaseCloudClient, OaseResponseError, rdm

#: Parameters whose request and reply both start with an index byte.
_INDEXED_PIDS = (0x0200, rdm.Pid.SENSOR_VALUE)
_ATTEMPTS = 2


class MismatchedReplyError(OaseResponseError):
    """The relay returned the reply to a different, concurrent request."""


async def async_rdm_read(
    client: OaseCloudClient, gateway_id: str, uid: rdm.Uid, pid: int, data: bytes = b""
) -> bytes:
    """Read one parameter and verify that the reply answers this request.

    The controller relays one bus for every client, so overlapping requests can
    be handed each other's reply. Such a reply is well-formed and would
    otherwise show up as a plausible but wrong reading.
    """
    for _ in range(_ATTEMPTS):
        reply = await client.async_rdm_request(
            gateway_id, uid, rdm.CommandClass.GET_COMMAND, pid, data
        )
        same_index = pid not in _INDEXED_PIDS or reply.data[:1] == data[:1]
        if reply.pid == pid and reply.source == uid and same_index:
            return reply.data
    raise MismatchedReplyError(f"reply does not belong to PID 0x{int(pid):04x}")
