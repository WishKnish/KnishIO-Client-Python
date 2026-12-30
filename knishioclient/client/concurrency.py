# -*- coding: utf-8 -*-

import asyncio
import threading
from concurrent.futures import Future
from contextlib import asynccontextmanager
from typing import Any, Callable


async def settle(future: asyncio.Future, cancel: Callable[[], None]) -> Any:
    """The result of ``future``, which runs on another thread. When the waiting task is cancelled,
    ``cancel`` is called once and the cancellation is raised only after ``future`` has finished, so
    nothing keeps running behind the caller's back."""
    cancelled = None
    while not future.done():
        try:
            await asyncio.wait({future})
        except asyncio.CancelledError as error:
            if cancelled is None:
                cancelled = error
                cancel()
    if cancelled is not None:
        if not future.cancelled():
            future.exception()  # retrieved, so asyncio does not log it as lost
        raise cancelled
    return future.result()


class WriteGate(object):
    """Lets one asynchronous write at a time through, in arrival order, from any event loop."""

    def __init__(self):
        self._lock = threading.Lock()
        self._last = None

    def busy(self) -> bool:
        last = self._last
        return last is not None and not last.done()

    @asynccontextmanager
    async def turn(self):
        mine = Future()
        mine.set_running_or_notify_cancel()  # a cancelled waiter must not cancel the turn itself
        with self._lock:
            previous, self._last = self._last, mine
        try:
            if previous is not None:
                await asyncio.wrap_future(previous)
        except BaseException:
            previous.add_done_callback(lambda _: mine.set_result(None))
            raise
        try:
            yield
        finally:
            mine.set_result(None)
