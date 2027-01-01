"""Read one Windows event log channel live, as rendered XML, through ``wevtapi.dll`` (ctypes, no third-party package).

Pull subscription: the records stay in the event log until they are asked for, so a busy agent loses nothing unless the
log itself wraps. Only records written after the channel was opened are returned: a restarted agent never reports old
activity again, and activity while it was stopped is not seen.
"""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Iterator

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

_SUBSCRIBE_TO_FUTURE_EVENTS = 1
_RENDER_EVENT_XML = 1
_INSUFFICIENT_BUFFER = 122
_NO_MORE_ITEMS = 259
_INVALID_OPERATION = 4317  # some Windows versions answer this for "nothing new yet"
_BATCH = 32
_WAIT_MS = 1000


class EventLogChannel:
    """Opens the channel at once (``OSError`` with ``winerror`` 5: not elevated, 15007: no such channel)."""

    def __init__(self, channel: str = SYSMON_CHANNEL) -> None:
        if sys.platform != "win32":
            raise OSError("the Windows event log exists only on Windows")
        from ctypes import wintypes as w

        handles = ctypes.POINTER(w.HANDLE)
        self._api = ctypes.WinDLL("wevtapi", use_last_error=True)
        self._kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        # Without declared types ctypes would cut 64-bit handles to 32 bits.
        self._api.EvtSubscribe.argtypes = [
            w.HANDLE, w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.HANDLE, w.LPVOID, w.LPVOID, w.DWORD,
        ]  # fmt: skip
        self._api.EvtSubscribe.restype = w.HANDLE
        self._api.EvtNext.argtypes = [w.HANDLE, w.DWORD, handles, w.DWORD, w.DWORD, w.LPDWORD]
        self._api.EvtNext.restype = w.BOOL
        self._api.EvtRender.argtypes = [
            w.HANDLE, w.HANDLE, w.DWORD, w.DWORD, w.LPVOID, w.LPDWORD, w.LPDWORD,
        ]  # fmt: skip
        self._api.EvtRender.restype = w.BOOL
        self._api.EvtClose.argtypes = [w.HANDLE]
        self._api.EvtClose.restype = w.BOOL
        self._kernel.CreateEventW.argtypes = [w.LPVOID, w.BOOL, w.BOOL, w.LPCWSTR]
        self._kernel.CreateEventW.restype = w.HANDLE
        self._kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
        self._kernel.WaitForSingleObject.restype = w.DWORD
        self._kernel.CloseHandle.argtypes = [w.HANDLE]
        self._kernel.CloseHandle.restype = w.BOOL

        self._subscription = None
        self._signal = self._kernel.CreateEventW(None, False, False, None)
        if not self._signal:
            raise ctypes.WinError(ctypes.get_last_error())
        self._subscription = self._api.EvtSubscribe(
            None, self._signal, channel, "*", None, None, None, _SUBSCRIBE_TO_FUTURE_EVENTS
        )
        if not self._subscription:
            error = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(error)

    def close(self) -> None:
        """Not to be called while another thread iterates ``records()``."""
        if self._subscription:
            self._api.EvtClose(self._subscription)
            self._subscription = None
        if self._signal:
            self._kernel.CloseHandle(self._signal)
            self._signal = None

    def records(self) -> Iterator[str]:
        """Every new record in log order, waiting forever for the next one. ``OSError`` when the channel fails."""
        while True:
            for handle in self._next():
                yield self._render(handle)
            self._kernel.WaitForSingleObject(self._signal, _WAIT_MS)

    def _next(self) -> Iterator[int]:
        """The handles available now; each is closed as soon as the consumer is done with it."""
        from ctypes import wintypes as w

        batch, count = (w.HANDLE * _BATCH)(), w.DWORD()
        while self._api.EvtNext(self._subscription, _BATCH, batch, 0, 0, ctypes.byref(count)):
            pending = list(batch[: count.value])
            try:
                while pending:
                    yield pending[0]
                    self._api.EvtClose(pending.pop(0))
            finally:
                for handle in pending:
                    self._api.EvtClose(handle)
        error = ctypes.get_last_error()
        if error not in (_NO_MORE_ITEMS, _INVALID_OPERATION):
            raise ctypes.WinError(error)

    def _render(self, handle: int) -> str:
        from ctypes import wintypes as w

        size, used, properties = 16 * 1024, w.DWORD(), w.DWORD()
        while True:
            buffer = ctypes.create_string_buffer(size)
            if self._api.EvtRender(
                None, handle, _RENDER_EVENT_XML, size, buffer, ctypes.byref(used), ctypes.byref(properties)
            ):
                return buffer.raw[: used.value].decode("utf-16-le", "surrogatepass").rstrip("\0")
            error = ctypes.get_last_error()
            if error != _INSUFFICIENT_BUFFER or used.value <= size:
                raise ctypes.WinError(error)
            size = used.value
