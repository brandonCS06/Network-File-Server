import concurrent.futures
import os
from pathlib import Path
import queue
import socket
import test_tls
import subprocess
import sys
import tempfile
import threading
import time


def port_candidate():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Conn:
    def __init__(self, port, timeout=3, identity="writer"):
        self.sock = test_tls.connect(('127.0.0.1', port), timeout, identity)
        self.sock.settimeout(timeout)

    def send(self, content):
        self.sock.sendall(content)

    def _exact(self, count):
        parts = []
        while count:
            data = self.sock.recv(min(count, 65536))
            if not data:
                raise AssertionError('Server disconnected during frame')
            parts.append(data)
            count -= len(data)
        return b''.join(parts)

    def _field(self):
        data = bytearray()
        while True:
            b = self._exact(1)
            if b == b'|':
                return bytes(data)
            data.extend(b)
            assert len(data) < 100, 'Invalid/oversized frame header'

    def response(self):
        code = self._field()
        if code == b'OK':
            return (code, b'')
        if code == b'ER':
            return (code, self._field())
        if code == b'TX':
            number = self._field()
            assert number.isdigit(), f'Invalid TX length {number!r}'
            body = self._exact(int(number))
            assert self._exact(1) == b'|', 'Missing TX trailing |'
            return (code, body)
        raise AssertionError(f'Unexpected response code {code!r}')

    def request(self, payload):
        self.send(payload)
        return self.response()

    def close(self):
        self.sock.close()


def check(name, fn):
    fn()
    print(f'PASS {name}', flush=True)


def main():
    binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else './nfsd').resolve())
    if not Path(binary).is_file():
        sys.exit(f'No nfsd executable at {binary}')

    with tempfile.TemporaryDirectory(prefix='cs214-p4-phase65-') as directory:
        root = Path(directory)
        (root / 'shared.txt').write_bytes(b'hello world')
        (root / 'other.txt').write_bytes(b'ABCDE')
        (root / 'big.bin').write_bytes(b'z' * (4 * 1024 * 1024))
        port = port_candidate()
        proc = subprocess.Popen([binary, str(port), str(root), *test_tls.server_args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            # Wait only for local service startup. This is bounded by a short deadline.
            for _ in range(100):
                if proc.poll() is not None:
                    raise AssertionError(f'Server exited with status {proc.returncode}')
                try:
                    s = socket.create_connection(('127.0.0.1', port), timeout=.1)
                    s.close()
                    break
                except OSError:
                    time.sleep(.01)
            else:
                raise AssertionError('Server did not start')

            def idle_does_not_block():
                idle = Conn(port)
                b = Conn(port)
                try:
                    result = b.request(b'LI|')
                    assert result[0] == b'TX' and b'shared.txt' in result[1], result
                finally:
                    idle.close(); b.close()
            check('idle client does not block another', idle_does_not_block)

            def multi_open():
                a = Conn(port)
                try:
                    assert a.request(b'OP|R|1|shared.txt|') == (b'OK', b'')
                    assert a.request(b'OP|R|2|other.txt|') == (b'OK', b'')
                    assert a.request(b'RE|1|5|') == (b'TX', b'hello')
                    assert a.request(b'RE|2|3|') == (b'TX', b'ABC')
                    assert a.request(b'RE|1|6|') == (b'TX', b' world')
                    assert a.request(b'RE|2|4|') == (b'TX', b'DE')
                    assert a.request(b'CL|1|') == (b'OK', b'')
                    assert a.request(b'CL|2|') == (b'OK', b'')
                finally:
                    a.close()
            check('multiple open files and independent positions', multi_open)

            def readers_writer():
                a, b, c = Conn(port), Conn(port), Conn(port)
                try:
                    assert a.request(b'OP|R|1|shared.txt|') == (b'OK', b'')
                    assert b.request(b'OP|R|1|shared.txt|') == (b'OK', b'')
                    assert c.request(b'OP|W|1|shared.txt|') == (b'ER', b'13')
                    assert a.request(b'RE|1|5|') == (b'TX', b'hello')
                    assert b.request(b'RE|1|5|') == (b'TX', b'hello')
                    assert a.request(b'CL|1|') == (b'OK', b'')
                    assert b.request(b'CL|1|') == (b'OK', b'')
                    assert c.request(b'OP|W|1|shared.txt|') == (b'OK', b'')
                    assert a.request(b'OP|R|2|shared.txt|') == (b'ER', b'14')
                    assert c.request(b'CL|1|') == (b'OK', b'')
                finally:
                    a.close(); b.close(); c.close()
            check('multiple readers and exclusive writer', readers_writer)
            (root / 'shared.txt').write_bytes(b'hello world')

            def disconnect_release():
                a = Conn(port)
                assert a.request(b'OP|W|1|shared.txt|') == (b'OK', b'')
                a.close()
                b = Conn(port)
                try:
                    for _ in range(100):
                        r = b.request(b'OP|R|2|shared.txt|')
                        if r == (b'OK', b''):
                            assert b.request(b'CL|2|') == (b'OK', b'')
                            return
                        assert r == (b'ER', b'14'), r
                        time.sleep(.01)
                    raise AssertionError('Access claim persisted after disconnect')
                finally:
                    b.close()
            check('disconnect releases open-file claims', disconnect_release)
            (root / 'shared.txt').write_bytes(b'hello world')

            def frames_binary():
                a = Conn(port)
                try:
                    a.send(b'OP|W|3|binary.txt|OP|')
                    assert a.response() == (b'OK', b'')
                    a.send(b'R|')  # deliberately incomplete next message
                    a.send(b'4|other.txt|')
                    assert a.response() == (b'OK', b'')
                    payload = b'A|\x00B\nZ'
                    assert a.request(b'WR|3|6|' + payload + b'|') == (b'OK', b'')
                    assert a.request(b'CL|3|') == (b'OK', b'')
                    assert a.request(b'OP|R|5|binary.txt|') == (b'OK', b'')
                    assert a.request(b'RE|5|6|') == (b'TX', payload)
                    assert a.request(b'CL|5|') == (b'OK', b'')
                    assert a.request(b'CL|4|') == (b'OK', b'')
                finally:
                    a.close()
            check('coalesced/fragmented requests and binary payloads', frames_binary)


            def malformed_and_duplicate():
                a = Conn(port)
                try:
                    assert a.request(b'OP|R|1|other.txt|') == (b'OK', b'')
                    assert a.request(b'OP|R|1|shared.txt|') == (b'ER', b'01')
                    assert a.request(b'RE|1|1000|') == (b'TX', b'ABCDE')
                    assert a.request(b'RE|1|1|') == (b'TX', b'')  # EOF
                    assert a.request(b'CL|1|') == (b'OK', b'')
                    assert a.request(b'CL|1|') == (b'ER', b'12')
                finally:
                    a.close()
                bad = Conn(port)
                try:
                    bad.send(b'WR|1|2|AB!')  # Wrong trailing delimiter
                    assert bad.response() == (b'ER', b'01')
                finally:
                    bad.close()
            check('duplicate descriptor, EOF and malformed-frame handling', malformed_and_duplicate)

            def large_fragmented_payload():
                payload = (b'abc|\x00XYZ\n' * 500) + b'end'
                assert len(payload) > 4000
                a = Conn(port)
                try:
                    assert a.request(b'OP|W|5|large_data.bin|') == (b'OK', b'')
                    wire = b'WR|5|' + str(len(payload)).encode() + b'|' + payload + b'|'
                    # Send first 13 bytes in isolation, then the remainder
                    a.send(wire[:13])
                    a.send(wire[13:])
                    assert a.response() == (b'OK', b'')
                    assert a.request(b'CL|5|') == (b'OK', b'')
                    assert a.request(b'OP|R|6|large_data.bin|') == (b'OK', b'')
                    assert a.request(b'RE|6|' + str(len(payload)).encode() + b'|') == (b'TX', payload)
                    assert a.request(b'CL|6|') == (b'OK', b'')
                finally:
                    a.close()
            check('large fragmented WR (>1024 bytes)', large_fragmented_payload)

            def competing_writers():
                for trial in range(20):
                    results = queue.Queue()
                    ready = threading.Barrier(3)
                    release = threading.Event()
                    name = f'race_{trial}.txt'.encode()
                    def attempt():
                        a = Conn(port)
                        try:
                            ready.wait(timeout=4)
                            result = a.request(b'OP|W|1|' + name + b'|')
                            results.put(result)
                            release.wait(timeout=4)
                            if result[0] == b'OK':
                                assert a.request(b'CL|1|') == (b'OK', b'')
                        finally:
                            a.close()
                    threads = [threading.Thread(target=attempt) for _ in range(2)]
                    for t in threads: t.start()
                    try:
                        ready.wait(timeout=4)
                        outcome = [results.get(timeout=4), results.get(timeout=4)]
                        assert sorted(outcome) == sorted([(b'OK', b''), (b'ER', b'14')]), outcome
                    finally:
                        release.set()
                        for t in threads: t.join(timeout=4)
                        assert all(not t.is_alive() for t in threads)
            check('20 simultaneous competing-writer races', competing_writers)

            def slow_reader_isolation():
                a, b = Conn(port), Conn(port)
                try:
                    a.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                    assert a.request(b'OP|R|1|big.bin|') == (b'OK', b'')
                    # Stay within the per-request cap while creating backpressure.
                    a.send(b'RE|1|1048576|' * 4)
                    assert b.request(b'OP|R|2|other.txt|') == (b'OK', b'')
                    assert b.request(b'RE|2|5|') == (b'TX', b'ABCDE')
                    assert b.request(b'CL|2|') == (b'OK', b'')
                finally:
                    a.close(); b.close()
            check('slow client does not hold global mutex', slow_reader_isolation)

            def concurrent_sessions():
                def session(i):
                    a = Conn(port, timeout=5)
                    try:
                        assert a.request(b'OP|R|1|other.txt|') == (b'OK', b''), i
                        assert a.request(b'RE|1|5|') == (b'TX', b'ABCDE'), i
                        assert a.request(b'CL|1|') == (b'OK', b''), i
                    finally:
                        a.close()
                with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
                    list(pool.map(session, range(150)))
            check('150 concurrent reader sessions', concurrent_sessions)

            if os.path.isdir(f'/proc/{proc.pid}/fd'):
                # Subsequent connections can cause a transient fd count; allow cleanup to settle.
                for _ in range(100):
                    count = len(os.listdir(f'/proc/{proc.pid}/fd'))
                    if count <= 5: break
                    time.sleep(.01)
                assert count <= 5, f'Possible fd leak: {count} descriptors open'
                print(f'PASS file descriptor cleanup ({count} fds)', flush=True)

            print('ALL TESTS PASSED', flush=True)
        finally:
            proc.terminate()
            try:
                _, error_output = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, error_output = proc.communicate()
            if proc.returncode not in (-15, 0):
                print(f'Server exit status: {proc.returncode}', file=sys.stderr)
            if error_output:
                print('Server stderr:', error_output.decode(errors='replace')[-1200:], file=sys.stderr)


if __name__ == '__main__':
    main()
