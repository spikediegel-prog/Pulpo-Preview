"""Bounded, volatile TCP transport of opaque P3 frames.

No Pulpo imports, canonical owners, callbacks, credentials, authorization,
execution, P3 application acknowledgments or automatic retry. An independent host
must explicitly consume bytes and use its existing governed path.
"""
import asyncio
import math
from dataclasses import dataclass
from .framing import Frame, FrameError, HEADER, MAGIC, VERSION, MAX_PAYLOAD, encode_frame, decode_frame
from .flow import BoundedIngress, BackpressureError

@dataclass(frozen=True, slots=True)
class TCPSettings:
    host: str = "127.0.0.1"
    port: int = 0
    max_connections: int = 4
    max_frames: int = 128
    max_bytes: int = 1_048_576
    max_payload: int = 65_536
    frame_timeout: float = 5.0

    def __post_init__(self):
        if type(self.host) is not str or not self.host:
            raise ValueError("explicit bind host required")
        if type(self.port) is not int or not 0 <= self.port <= 65535:
            raise ValueError("invalid port")
        for name in ("max_connections", "max_frames", "max_bytes", "max_payload"):
            if type(getattr(self,name)) is not int or getattr(self,name) <= 0:
                raise ValueError(name + " must be positive")
        if self.max_payload > min(MAX_PAYLOAD, self.max_bytes):
            raise ValueError("payload must fit protocol and handoff byte budget")
        if type(self.frame_timeout) not in (int,float) or not math.isfinite(self.frame_timeout) or self.frame_timeout <= 0:
            raise ValueError("finite positive frame timeout required")

class TCPReceiver:
    """Transport bytes/counters only; no dispatch or governed capability.

    The receiver owns one volatile FIFO handoff, not a routing/scheduling policy.
    IDs remain untrusted metadata. Queue exhaustion closes that connection;
    no retry, receipt or P3 application success acknowledgment is sent to a peer.
    """
    __slots__=("settings","_handoff","_server","_tasks","_writers","_available","_closed","_counts")

    def __init__(self, settings: TCPSettings):
        if type(settings) is not TCPSettings:
            raise ValueError("trusted TCPSettings required")
        self.settings=settings
        self._handoff=BoundedIngress(settings.max_frames,max_bytes=settings.max_bytes)
        self._server=None;self._tasks=set();self._writers=set()
        self._available=asyncio.Event();self._closed=False
        self._counts=dict(received=0,invalid=0,truncated=0,timed_out=0,capacity_rejected=0,
                          connections_rejected=0,io_errors=0,internal_faults=0,discarded_on_close=0)

    async def start(self):
        if self._server is not None or self._closed:
            raise RuntimeError("receiver cannot be started twice")
        self._server=await asyncio.start_server(self._connected,self.settings.host,self.settings.port,
            limit=HEADER.size+self.settings.max_payload,backlog=self.settings.max_connections)
        return self

    @property
    def address(self):
        if self._server is None or not self._server.sockets:
            raise RuntimeError("receiver not listening")
        return self._server.sockets[0].getsockname()[:2]

    def _connected(self,reader,writer):
        if self._closed or len(self._writers)>=self.settings.max_connections:
            self._counts["connections_rejected"]+=1;writer.close();return
        self._writers.add(writer)
        task=asyncio.create_task(self._receive(reader,writer))
        self._tasks.add(task);task.add_done_callback(self._tasks.discard)

    async def _read_frame(self,reader):
        header=await reader.readexactly(HEADER.size)
        magic,version,flags,_,_,length,_=HEADER.unpack(header)
        if magic!=MAGIC or version!=VERSION or flags!=0 or length>self.settings.max_payload:
            raise FrameError("invalid or oversized TCP frame header")
        try:
            payload=await reader.readexactly(length)
        except asyncio.IncompleteReadError as exc:
            raise asyncio.IncompleteReadError(header+exc.partial,HEADER.size+length) from exc
        return decode_frame(header+payload)

    async def _receive(self,reader,writer):
        try:
            while not self._closed:
                frame=await asyncio.wait_for(self._read_frame(reader),self.settings.frame_timeout)
                self._handoff.offer(frame)
                self._counts["received"]+=1;self._available.set()
        except asyncio.IncompleteReadError as exc:
            if exc.partial:self._counts["truncated"]+=1
        except FrameError:
            self._counts["invalid"]+=1
        except BackpressureError:
            self._counts["capacity_rejected"]+=1
        except TimeoutError:
            self._counts["timed_out"]+=1
        except (ConnectionError,OSError):
            self._counts["io_errors"]+=1
        except asyncio.CancelledError:
            raise
        except Exception:
            self._counts["internal_faults"]+=1
        finally:
            self._writers.discard(writer);writer.close()
            try:await writer.wait_closed()
            except (ConnectionError,OSError):pass

    def take_for_existing_router(self) -> Frame | None:
        frame=self._handoff.take_for_existing_router()
        if not len(self._handoff):self._available.clear()
        return frame

    async def wait_for_frame(self, timeout: float) -> Frame:
        async def wait():
            while True:
                frame=self.take_for_existing_router()
                if frame is not None:return frame
                if self._closed:raise RuntimeError("receiver closed")
                await self._available.wait()
        return await asyncio.wait_for(wait(),timeout)

    def snapshot(self):
        return dict(self._counts,pending_frames=len(self._handoff),
                    retained_payload_bytes=self._handoff.retained_bytes,
                    active_connections=len(self._writers),closed=self._closed)

    async def close(self):
        self._closed=True
        if self._server is not None:self._server.close();await self._server.wait_closed()
        for writer in tuple(self._writers):writer.close()
        tasks=tuple(self._tasks)
        for task in tasks:task.cancel()
        if tasks:await asyncio.gather(*tasks,return_exceptions=True)
        while self._handoff.take_for_existing_router() is not None:
            self._counts["discarded_on_close"]+=1
        self._available.set()

    async def __aenter__(self):return await self.start()
    async def __aexit__(self,*args):await self.close()

async def send_frames(host: str, port: int, frames, *, timeout: float = 5.0) -> None:
    """One explicit send, no retry. drain() is local I/O, not remote acceptance.

    No receive/ACK parser, authorization result, permit or effect receipt.
    Caller provides its independently trusted network destination.
    """
    if type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("finite positive send timeout required")
    reader,writer=await asyncio.wait_for(asyncio.open_connection(host,port),timeout)
    try:
        for frame in frames:
            writer.write(encode_frame(frame))
            await asyncio.wait_for(writer.drain(),timeout)
    finally:
        writer.close()
        try:await asyncio.wait_for(writer.wait_closed(),timeout)
        except (ConnectionError,OSError):pass
