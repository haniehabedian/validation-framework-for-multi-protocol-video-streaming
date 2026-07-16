import threading
import time
import logging
import asyncio
import shutil
import subprocess
import importlib.util

logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')

class StreamAnalyzer:
    _capture_disabled_logged = False

    def __init__(self, interface="lo", protocol="TCP", port=80):
        self.interface = interface
        self.bpf_filter = f"{protocol.lower()} port {port}"
        self.capture_data = []
        self._capture_thread = None
        self._capture_error = None
        self.capture_reason = None
        self.capture_available = self._check_capture_available()
        if not self.capture_available and not StreamAnalyzer._capture_disabled_logged:
            message = self.capture_reason or "pyshark/tshark unavailable or blocked."
            logging.info(
                "Packet capture disabled: %s Client side metrics only will be used.",
                message,
            )
            StreamAnalyzer._capture_disabled_logged = True

    def _check_capture_available(self):
        tshark_path = shutil.which('tshark')
        if tshark_path is None:
            self.capture_reason = 'tshark is not installed.'
            return False
        try:
            subprocess.run(
                [tshark_path, '-D'],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                timeout=5,
            )
        except subprocess.CalledProcessError as e:
            stderr = e.stderr.decode(errors='ignore').lower()
            if 'permission denied' in stderr or 'dumpcap' in stderr:
                self.capture_reason = (
                    'tshark is installed but cannot access dumpcap. '
                    'Run as root or grant capture permissions to dumpcap.'
                )
            else:
                self.capture_reason = f'tshark failed to run: {stderr.strip()}'
            return False
        except Exception as e:
            self.capture_reason = f'Failed to execute tshark: {e}'
            return False

        if importlib.util.find_spec('pyshark') is None:
            self.capture_reason = (
                'pyshark is not installed; falling back to tshark subprocess capture.'
            )
        else:
            self.capture_reason = None
        return True

    def start_capture(self, duration_sec=10):
        if not self.capture_available:
            self._capture_error = RuntimeError('Packet capture unavailable')
            self.capture_data = []
            return

        self.capture_data = []
        self._capture_error = None
        self._capture_thread = threading.Thread(
            target=self._capture_packets,
            args=(duration_sec,),
            daemon=True,
        )
        self._capture_thread.start()

    def wait_capture(self, timeout=None):
        if self._capture_thread:
            self._capture_thread.join(timeout=timeout)

    def _capture_packets(self, duration_sec):
        try:
            if importlib.util.find_spec('pyshark') is not None:
                import pyshark
                loop = asyncio.new_event_loop()
                try:
                    capture = pyshark.LiveCapture(
                        interface=self.interface,
                        bpf_filter=self.bpf_filter,
                        eventloop=loop,
                    )
                    capture.sniff(timeout=duration_sec)
                    self.capture_data = [pkt for pkt in capture]
                finally:
                    loop.close()
            else:
                self._capture_with_tshark_subprocess(duration_sec)
            logging.info(f"Capture complete. Captured {len(self.capture_data)} packets.")
        except Exception as e:
            self._capture_error = e
            logging.info(f"Packet capture unavailable or failed: {e}")
            self.capture_data = []

    def _capture_with_tshark_subprocess(self, duration_sec):
        tshark_path = shutil.which('tshark')
        if tshark_path is None:
            raise RuntimeError('tshark is not available for subprocess capture.')

        cmd = [
            tshark_path,
            '-i', self.interface,
            '-f', self.bpf_filter,
            '-a', f'duration:{duration_sec}',
            '-T', 'fields',
            '-e', 'frame.time_epoch',
            '-e', 'tcp.len',
            '-e', 'http.request.method',
            '-E', 'separator=|',
            '-E', 'occurrence=f',
        ]
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        stdout, stderr = process.communicate(timeout=duration_sec + 5)
        if process.returncode != 0:
            raise RuntimeError(f'tshark subprocess failed: {stderr.strip()}')

        packets = []
        for line in stdout.splitlines():
            fields = line.split('|')
            if len(fields) < 3:
                continue
            timestamp = fields[0].strip()
            tcp_len = fields[1].strip()
            http_method = fields[2].strip() or None
            if not timestamp:
                continue
            packet = {
                'sniff_timestamp': float(timestamp),
                'http_request_method': http_method,
                'tcp_len': int(tcp_len) if tcp_len.isdigit() else None,
            }
            packets.append(packet)
        self.capture_data = packets

    def calculate_startup_latency(self):
        if not self.capture_data:
            return None

        request_time = None
        first_data_time = None
        for pkt in self.capture_data:
            request_method = None
            tcp_len = None
            if isinstance(pkt, dict):
                request_method = (pkt.get('http_request_method') or '').upper()
                tcp_len = pkt.get('tcp_len')
            else:
                if hasattr(pkt, 'http') and hasattr(pkt.http, 'request_method'):
                    request_method = getattr(pkt.http, 'request_method', '').upper()
                if hasattr(pkt, 'tcp') and hasattr(pkt.tcp, 'len'):
                    try:
                        tcp_len = int(pkt.tcp.len)
                    except (ValueError, TypeError):
                        tcp_len = None

            if request_time is None and request_method == 'GET':
                request_time = float(pkt['sniff_timestamp'] if isinstance(pkt, dict) else pkt.sniff_timestamp)
            elif request_time is not None and first_data_time is None and tcp_len is not None and tcp_len > 1000:
                first_data_time = float(pkt['sniff_timestamp'] if isinstance(pkt, dict) else pkt.sniff_timestamp)
                break

        if request_time is not None and first_data_time is not None:
            latency_ms = (first_data_time - request_time) * 1000
            logging.info(f"--> Packet capture startup latency: {latency_ms:.2f} ms")
            return latency_ms
        return None

    def calculate_average_jitter(self):
        if len(self.capture_data) < 2:
            return 0.0

        jitters = []
        for i in range(1, len(self.capture_data)):
            prev_pkt = self.capture_data[i - 1]
            curr_pkt = self.capture_data[i]
            time_a = float(prev_pkt['sniff_timestamp'] if isinstance(prev_pkt, dict) else prev_pkt.sniff_timestamp)
            time_b = float(curr_pkt['sniff_timestamp'] if isinstance(curr_pkt, dict) else curr_pkt.sniff_timestamp)
            jitters.append((time_b - time_a) * 1000)

        avg_jitter = sum(jitters) / len(jitters)
        logging.info(f"--> Packet capture average jitter: {avg_jitter:.2f} ms")
        return avg_jitter

    def capture_error(self):
        return self._capture_error
