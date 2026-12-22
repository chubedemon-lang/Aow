"""Loopback-only TCP harness for synthetic transport integration tests.

This is not an AOW listener, production server, or APK-compatible adapter.
The caller supplies both the frame reader and request handler. Bind targets
are restricted to literal IPv4 loopback addresses; no payloads or peer
addresses are logged or persisted.
"""

import ipaddress
import math
import socket
import threading
import time
import weakref

from server.frame_reader import CallbackFrameReader
from server.runtime_safety import RuntimeSafetyError, validate_loopback_bind
from server.socket_channel import SocketFrameChannel


_MAX_CLIENTS = 256
_MAX_IO_CHUNK_BYTES = 1024 * 1024


class SyntheticTcpServer:
    """Serve caller-defined framed messages on IPv4 loopback only.

    reader_factory must create a fresh exact CallbackFrameReader per accepted
    connection. Reusing a live reader is rejected to prevent cross-client
    buffer contamination. Its probe determines the complete frame bytes
    returned to handler. The handler receives one frame and may return exact
    bytes to write back, or None for no response. Handlers may run concurrently.

    The server deliberately has no default framing, serializer, authentication
    or message dispatch. It is a local test harness for generic transport
    integration, not an implementation of the AOW wire protocol.
    """

    def __init__(
        self,
        reader_factory,
        handler,
        *,
        host="127.0.0.1",
        port=0,
        io_timeout_seconds=2.0,
        frame_timeout_seconds=5.0,
        max_clients=16,
        max_read_chunk_bytes=65536,
        max_write_bytes=1024 * 1024,
    ):
        normalized_host, _ = validate_loopback_bind(host, 1)
        if type(port) is not int or not 0 <= port <= 65535:
            raise RuntimeSafetyError(
                "port must be an integer from 0 to 65535"
            )
        if not callable(reader_factory):
            raise TypeError("reader_factory must be callable")
        if not callable(handler):
            raise TypeError("handler must be callable")
        if (
            type(io_timeout_seconds) is not float
            or not math.isfinite(io_timeout_seconds)
            or io_timeout_seconds <= 0
        ):
            raise ValueError("io_timeout_seconds must be a finite positive float")
        if frame_timeout_seconds is not None and (
            type(frame_timeout_seconds) is not float
            or not math.isfinite(frame_timeout_seconds)
            or frame_timeout_seconds <= 0
        ):
            raise ValueError(
                "frame_timeout_seconds must be None or a finite positive float"
            )
        if type(max_clients) is not int or not 1 <= max_clients <= _MAX_CLIENTS:
            raise ValueError("max_clients is outside the supported range")
        if (
            type(max_read_chunk_bytes) is not int
            or not 1 <= max_read_chunk_bytes <= _MAX_IO_CHUNK_BYTES
        ):
            raise ValueError("invalid max_read_chunk_bytes")
        if (
            type(max_write_bytes) is not int
            or not 1 <= max_write_bytes <= _MAX_IO_CHUNK_BYTES
        ):
            raise ValueError("invalid max_write_bytes")

        self._host = normalized_host
        self._port = port
        self._reader_factory = reader_factory
        self._handler = handler
        self._io_timeout_seconds = io_timeout_seconds
        self._frame_timeout_seconds = frame_timeout_seconds
        self._max_clients = max_clients
        self._max_read_chunk_bytes = max_read_chunk_bytes
        self._max_write_bytes = max_write_bytes

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._listener = None
        self._address = None
        self._accept_thread = None
        self._channels = set()
        self._workers = set()
        self._pending_clients = set()
        self._setup_workers = set()
        self._used_readers = weakref.WeakSet()
        self._started = False
        self._stopping = False

    @property
    def address(self):
        """Return the actual bound loopback address after start()."""
        with self._lock:
            if self._address is None:
                raise RuntimeError("server has not been started")
            return self._address

    @property
    def active_connections(self):
        with self._lock:
            return len(self._channels)

    @property
    def closed(self):
        with self._lock:
            return self._stopping

    def start(self):
        """Bind and start the accept loop; port zero requests an ephemeral port."""
        with self._lock:
            if self._started or self._stopping:
                raise RuntimeError("server cannot be started in its current state")

            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind((self._host, self._port))
                listener.listen(self._max_clients)
                listener.settimeout(0.2)
            except BaseException:
                listener.close()
                raise

            self._listener = listener
            self._address = listener.getsockname()
            self._started = True
            thread = threading.Thread(
                target=self._accept_loop,
                name="aow-synthetic-tcp-accept",
                daemon=True,
            )
            self._accept_thread = thread
            try:
                thread.start()
            except BaseException:
                self._listener = None
                self._started = False
                listener.close()
                raise
            return self._address

    def _accept_loop(self):
        listener = self._listener
        while not self._stop.is_set():
            try:
                client, peer = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if not self._stop.is_set():
                    self._stop.set()
                break

            if not ipaddress.ip_address(peer[0]).is_loopback:
                client.close()
                continue

            # Reserve capacity before caller code; factories may block.
            with self._lock:
                reject = (
                    self._stopping
                    or len(self._channels) + len(self._pending_clients)
                    >= self._max_clients
                )
                if not reject:
                    self._pending_clients.add(client)
                    setup_worker = threading.Thread(
                        target=self._initialize_connection,
                        args=(client,),
                        name="aow-synthetic-tcp-setup",
                        daemon=True,
                    )
                    self._setup_workers.add(setup_worker)
                    try:
                        setup_worker.start()
                    except BaseException:
                        self._setup_workers.discard(setup_worker)
                        self._pending_clients.discard(client)
                        reject = True
            if reject:
                try:
                    client.close()
                except OSError:
                    pass

    def _initialize_connection(self, client):
        channel = None
        try:
            reader = self._reader_factory()
            if type(reader) is not CallbackFrameReader:
                raise TypeError(
                    "reader_factory must return an exact CallbackFrameReader"
                )
            channel = SocketFrameChannel(
                client,
                reader,
                io_timeout_seconds=self._io_timeout_seconds,
                frame_timeout_seconds=self._frame_timeout_seconds,
                max_read_chunk_bytes=self._max_read_chunk_bytes,
                max_write_bytes=self._max_write_bytes,
            )
            with self._lock:
                self._pending_clients.discard(client)
                if self._stopping or reader in self._used_readers:
                    reject = True
                else:
                    reject = False
                    self._used_readers.add(reader)
                    worker = threading.Thread(
                        target=self._serve_connection,
                        args=(channel,),
                        name="aow-synthetic-tcp-client",
                        daemon=True,
                    )
                    self._channels.add(channel)
                    self._workers.add(worker)
                    try:
                        worker.start()
                    except BaseException:
                        self._channels.discard(channel)
                        self._workers.discard(worker)
                        reject = True
            if reject:
                channel.close()
                channel = None
        except Exception:
            pass
        finally:
            with self._lock:
                self._pending_clients.discard(client)
                self._setup_workers.discard(threading.current_thread())
            if channel is None:
                try:
                    client.close()
                except OSError:
                    pass

    def _serve_connection(self, channel):
        try:
            while not self._stop.is_set():
                frame = channel.receive_frame()
                if frame is None:
                    break
                response = self._handler(frame)
                if response is None:
                    continue
                if type(response) is not bytes:
                    raise TypeError("handler response must be exact bytes or None")
                channel.send_bytes(response)
        except Exception:
            # A malformed frame, handler failure, timeout or socket error closes
            # only this fixture connection. No payload or peer data is logged.
            pass
        finally:
            channel.close()
            with self._lock:
                self._channels.discard(channel)
                self._workers.discard(threading.current_thread())

    def close(self, timeout_seconds=2.0):
        """Stop accepting, close active channels and boundedly join workers.

        Returns False when an accept/worker thread is still alive after the join
        deadline, including while a caller-supplied factory or handler is
        blocked. Callbacks must be bounded for deterministic shutdown.
        """
        if (
            type(timeout_seconds) is not float
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a finite positive float")

        with self._lock:
            self._stopping = True
            self._stop.set()
            listener = self._listener
            self._listener = None
            accept_thread = self._accept_thread
            channels = tuple(self._channels)
            pending_clients = tuple(self._pending_clients)
            workers = tuple(self._workers)
            setup_workers = tuple(self._setup_workers)

        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        for channel in channels:
            channel.close()
        for client in pending_clients:
            try:
                client.close()
            except OSError:
                pass

        current = threading.current_thread()
        deadline = time.monotonic() + timeout_seconds
        if accept_thread is not None and accept_thread is not current:
            accept_thread.join(max(0.0, deadline - time.monotonic()))
        for worker in setup_workers + workers:
            if worker is not current:
                worker.join(max(0.0, deadline - time.monotonic()))

        threads = (() if accept_thread is None else (accept_thread,)) + setup_workers + workers
        return current not in threads and all(not thread.is_alive() for thread in threads)

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False
