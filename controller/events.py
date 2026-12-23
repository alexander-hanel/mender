"""Small, durable lifecycle records. Source and decompiler text stay in artifacts."""
import contextvars
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import threading
import time
import uuid

_session = contextvars.ContextVar('mender_events', default=None)
_lock = threading.Lock()


@contextmanager
def session(folder, run_id=None):
    folder = Path(folder).resolve()
    current = _session.get()
    if current and current['folder'] == folder and run_id is None:
        yield current['run_id']
        return
    value = {'folder': folder, 'run_id': run_id or uuid.uuid4().hex,
             'started': time.monotonic()}
    token = _session.set(value)
    try:
        yield value['run_id']
    finally:
        _session.reset(token)


def run_id():
    current = _session.get()
    return current['run_id'] if current else uuid.uuid4().hex


def emit(event, *, component='controller', **details):
    current = _session.get()
    if current is None:
        return False
    record = {'version': 1, 'event_id': uuid.uuid4().hex,
              'timestamp_utc': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
              'elapsed_ms': round((time.monotonic()-current['started'])*1000, 3),
              'run_id': current['run_id'], 'component': component, 'event': event,
              'pid': os.getpid(), 'tid': threading.get_native_id(), 'details': details}
    # One append per event; readers can tail complete JSON lines while work runs.
    # Failure to write diagnostics must not turn a valid repair into a failure.
    data = (json.dumps(record, ensure_ascii=True, separators=(',', ':'))+'\n').encode()
    try:
        with _lock:
            fd = os.open(current['folder']/'events.jsonl', os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                if os.write(fd, data) != len(data):
                    raise OSError('Incomplete lifecycle record')
            finally:
                os.close(fd)
        return True
    except OSError:
        logging.getLogger(__name__).warning('Could not append Mender lifecycle event %s', event)
        return False


def record(folder, event, **details):
    with session(folder):
        return emit(event, **details)


def page(folder, offset=0, limit=10, max_bytes=4096):
    """Byte cursor pagination; never read the whole growing timeline into context."""
    if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 25:
        raise ValueError('Invalid event page')
    path = Path(folder)/'events.jsonl'
    if not path.exists():
        if offset: raise ValueError('Event cursor is beyond the log')
        return {'events': [], 'next_offset': 0, 'at_end': True}
    rows = []
    with path.open('rb') as stream:
        size = stream.seek(0, 2)
        if offset > size: raise ValueError('Event cursor is beyond the log')
        if offset:
            stream.seek(offset-1)
            if stream.read(1) != b'\n': raise ValueError('Event cursor is not a line boundary')
        stream.seek(offset)
        while len(rows) < limit:
            start = stream.tell()
            line = stream.readline(65537)
            if not line or not line.endswith(b'\n'):
                stream.seek(start)
                break  # A writer may still be appending this line.
            item = json.loads(line)
            if len(json.dumps(rows+[item], ensure_ascii=True).encode()) > max_bytes:
                if not rows:
                    # Preserve progress for an unusually large diagnostic record.
                    item = {key: item.get(key) for key in
                            ('event_id', 'timestamp_utc', 'run_id', 'component', 'event')}
                    item.update(details_omitted=True, artifact_path=str(path), byte_offset=start)
                    rows.append(item)
                else: stream.seek(start)
                break
            rows.append(item)
        end = stream.tell()
    return {'events': rows, 'next_offset': end, 'at_end': end == size}
