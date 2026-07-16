import os
import shutil
import time
import urllib.parse
import urllib.request
from pathlib import Path
import functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import socketserver
import threading


def command_exists(name):
    return shutil.which(name) is not None


def has_aiortc():
    try:
        import importlib.util
        return importlib.util.find_spec("aiortc") is not None
    except Exception:
        return False


FFMPEG_AVAILABLE = command_exists("ffmpeg")
GST_LAUNCH_AVAILABLE = command_exists("gst-launch-1.0")
AIORTC_AVAILABLE = has_aiortc()


def split_file(source_path, output_dir, segment_count=4, suffix='.ts'):
    output_dir.mkdir(parents=True, exist_ok=True)
    size = source_path.stat().st_size
    if size == 0:
        raise ValueError('Source file is empty')

    segment_size = max(1, size // segment_count)
    segments = []
    with source_path.open('rb') as source_file:
        for index in range(segment_count):
            part_name = f'segment{index}{suffix}'
            part_path = output_dir / part_name
            with part_path.open('wb') as part_file:
                if index < segment_count - 1:
                    part_file.write(source_file.read(segment_size))
                else:
                    part_file.write(source_file.read())
            if part_path.stat().st_size > 0:
                segments.append(part_name)
    return segments


def compute_metrics(request_time, first_byte_time, timestamps, total_bytes):
    metrics = {
        'startup_latency_ms': None,
        'average_jitter_ms': None,
        'throughput_mbps': None,
        'buffering_events': 0,
        'total_bytes': total_bytes,
        'duration_sec': None,
    }
    if request_time is None or first_byte_time is None:
        return metrics

    metrics['startup_latency_ms'] = (first_byte_time - request_time) * 1000
    if timestamps and len(timestamps) >= 2:
        deltas = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
        metrics['average_jitter_ms'] = sum(deltas) / len(deltas) * 1000
        metrics['buffering_events'] = sum(1 for delta in deltas if delta > 0.5)
        total_time = timestamps[-1] - request_time
        if total_time > 0:
            metrics['throughput_mbps'] = total_bytes * 8 / total_time / 1_000_000
            metrics['duration_sec'] = total_time
    else:
        metrics['average_jitter_ms'] = 0.0
        metrics['buffering_events'] = 0
        metrics['duration_sec'] = (timestamps[-1] - request_time) if timestamps else 0.0
        if metrics['duration_sec'] > 0:
            metrics['throughput_mbps'] = total_bytes * 8 / metrics['duration_sec'] / 1_000_000
    return metrics


class LocalHttpServer:
    def __init__(self, directory, port=8000):
        self.directory = os.fspath(directory)
        self.port = port
        self.httpd = None
        self.thread = None

    def start(self):
        handler = functools.partial(SimpleHTTPRequestHandler, directory=self.directory)
        self.httpd = ThreadingHTTPServer(('127.0.0.1', self.port), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2)

    @property
    def url(self):
        return f'http://127.0.0.1:{self.port}/'


class ProtocolTest:
    name = 'UNKNOWN'
    supported = True
    description = 'Generic protocol test'

    def __init__(self, workspace: Path, port: int):
        self.output_dir = workspace / self.name.lower()
        self.port = port
        self.server = None
        self.url = None

    def prepare(self, source_file: Path):
        raise NotImplementedError

    def start_server(self):
        self.server = LocalHttpServer(self.output_dir, port=self.port)
        self.server.start()
        return self.server

    def stop_server(self):
        if self.server:
            self.server.stop()
            self.server = None

    def run_client(self, duration_sec: int):
        raise NotImplementedError

    def if_supported(self):
        return self.supported


class HLSProtocol(ProtocolTest):
    name = 'HLS'
    description = 'HTTP Live Streaming using a master playlist and TS segments.'

    def prepare(self, source_file: Path):
        self.output_dir.mkdir(parents=True, exist_ok=True)
        segment_dir = self.output_dir / 'segments'
        segments = split_file(source_file, segment_dir, segment_count=4, suffix='.ts')

        self._write_playlist(segment_dir, segments, 'low.m3u8')
        self._write_playlist(segment_dir, segments, 'high.m3u8')
        self._write_master_playlist(segment_dir)
        self.url = f'http://127.0.0.1:{self.port}/segments/master.m3u8'

    def _write_playlist(self, segment_dir, segments, filename):
        lines = [
            '#EXTM3U',
            '#EXT-X-VERSION:3',
            '#EXT-X-TARGETDURATION:10',
            '#EXT-X-MEDIA-SEQUENCE:0',
        ]
        for segment in segments:
            lines.append('#EXTINF:10.0,')
            lines.append(segment)
        lines.append('#EXT-X-ENDLIST')
        with open(segment_dir / filename, 'w', encoding='utf-8') as manifest:
            manifest.write('\n'.join(lines) + '\n')

    def _write_master_playlist(self, segment_dir):
        lines = [
            '#EXTM3U',
            '#EXT-X-STREAM-INF:BANDWIDTH=500000,RESOLUTION=640x360',
            'low.m3u8',
            '#EXT-X-STREAM-INF:BANDWIDTH=1500000,RESOLUTION=1280x720',
            'high.m3u8',
        ]
        with open(segment_dir / 'master.m3u8', 'w', encoding='utf-8') as manifest:
            manifest.write('\n'.join(lines) + '\n')

    def run_client(self, duration_sec: int):
        master = self._fetch_text(self.url)
        variant_url = self._choose_variant(master)
        playlist = self._fetch_text(variant_url)
        segment_urls = self._parse_segment_urls(playlist, variant_url)
        return self._download_segments(segment_urls, duration_sec)

    def _choose_variant(self, master_text):
        lines = [line.strip() for line in master_text.splitlines() if line.strip()]
        variant_urls = [line for line in lines if not line.startswith('#')]
        return self._normalize_url(self.url, variant_urls[0])

    def _parse_segment_urls(self, playlist_text, playlist_url):
        lines = [line.strip() for line in playlist_text.splitlines() if line.strip()]
        segment_names = [line for line in lines if not line.startswith('#')]
        return [self._normalize_url(playlist_url, segment) for segment in segment_names]

    def _download_segments(self, urls, duration_sec):
        request_time = time.perf_counter()
        first_byte_time = None
        timestamps = []
        total_bytes = 0

        for url in urls:
            try:
                with urllib.request.urlopen(url, timeout=duration_sec) as response:
                    while True:
                        chunk = response.read(65536)
                        timestamp = time.perf_counter()
                        if chunk:
                            if first_byte_time is None:
                                first_byte_time = timestamp
                            timestamps.append(timestamp)
                            total_bytes += len(chunk)
                        if not chunk:
                            break
                        if timestamp - request_time > duration_sec:
                            break
            except Exception as e:
                raise RuntimeError(f'Failed to download HLS segment {url}: {e}')

        return compute_metrics(request_time, first_byte_time, timestamps, total_bytes)

    def _fetch_text(self, url):
        with urllib.request.urlopen(url, timeout=10) as response:
            return response.read().decode('utf-8')

    def _normalize_url(self, base_url, path):
        return urllib.parse.urljoin(base_url, path)


class DASHProtocol(ProtocolTest):
    name = 'DASH'
    description = 'Dynamic Adaptive Streaming over HTTP with MPD manifest.'

    def prepare(self, source_file: Path):
        self.output_dir.mkdir(parents=True, exist_ok=True)
        rep_dir = self.output_dir / 'representations'
        low_dir = rep_dir / 'low'
        low_dir.mkdir(parents=True, exist_ok=True)
        segments = split_file(source_file, low_dir, segment_count=4, suffix='.mp4')
        self._write_manifest(rep_dir, segments)
        self.url = f'http://127.0.0.1:{self.port}/representations/manifest.mpd'

    def _write_manifest(self, rep_dir, segments):
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<MPD type="static" mediaPresentationDuration="PT0H0M30S" minBufferTime="PT1.5S">',
            '  <Period id="1">',
            '    <AdaptationSet mimeType="video/mp4" segmentAlignment="true">',
            '      <Representation id="low" bandwidth="500000" codecs="avc1.4d401f" width="640" height="360">',
            '        <BaseURL>low/</BaseURL>',
            '        <SegmentList>',
        ]
        for segment in segments:
            lines.append(f'          <SegmentURL media="{segment}"/>')
        lines += [
            '        </SegmentList>',
            '      </Representation>',
            '    </AdaptationSet>',
            '  </Period>',
            '</MPD>',
        ]
        with open(rep_dir / 'manifest.mpd', 'w', encoding='utf-8') as manifest:
            manifest.write('\n'.join(lines) + '\n')

    def run_client(self, duration_sec: int):
        manifest = self._fetch_text(self.url)
        segment_urls = self._parse_segment_urls(manifest)
        return self._download_segments(segment_urls, duration_sec)

    def _parse_segment_urls(self, manifest_text):
        segment_urls = []
        for line in manifest_text.splitlines():
            line = line.strip()
            if line.startswith('<SegmentURL') and 'media="' in line:
                start = line.index('media="') + len('media="')
                end = line.index('"', start)
                segment = line[start:end]
                segment_urls.append(f'http://127.0.0.1:{self.port}/representations/low/{segment}')
        return segment_urls

    def _download_segments(self, urls, duration_sec):
        request_time = time.perf_counter()
        first_byte_time = None
        timestamps = []
        total_bytes = 0

        for url in urls:
            try:
                with urllib.request.urlopen(url, timeout=duration_sec) as response:
                    while True:
                        chunk = response.read(65536)
                        timestamp = time.perf_counter()
                        if chunk:
                            if first_byte_time is None:
                                first_byte_time = timestamp
                            timestamps.append(timestamp)
                            total_bytes += len(chunk)
                        if not chunk:
                            break
                        if timestamp - request_time > duration_sec:
                            break
            except Exception as e:
                raise RuntimeError(f'Failed to download DASH segment {url}: {e}')

        return compute_metrics(request_time, first_byte_time, timestamps, total_bytes)

    def _fetch_text(self, url):
        with urllib.request.urlopen(url, timeout=10) as response:
            return response.read().decode('utf-8')


class UnsupportedProtocol(ProtocolTest):
    supported = False

    def __init__(self, workspace: Path, port: int, reason: str):
        super().__init__(workspace, port)
        self.reason = reason

    def prepare(self, source_file: Path):
        pass

    def run_client(self, duration_sec: int):
        return {
            'startup_latency_ms': None,
            'average_jitter_ms': None,
            'throughput_mbps': None,
            'buffering_events': None,
            'total_bytes': 0,
            'duration_sec': 0,
            'supported': False,
            'reason': self.reason,
        }


class RTMPProtocol(UnsupportedProtocol):
    name = 'RTMP'
    description = 'Real-Time Messaging Protocol streaming (not implemented in this environment).'

    def __init__(self, workspace: Path, port: int):
        if not FFMPEG_AVAILABLE:
            reason = (
                'RTMP requires ffmpeg and a dedicated RTMP server. '
                'Install ffmpeg and an RTMP server such as nginx-rtmp or SRS.'
            )
        else:
            reason = (
                'RTMP requires a dedicated RTMP server in addition to ffmpeg-based stream generation. '
                'Install and configure an RTMP media server before retrying.'
            )
        super().__init__(workspace, port, reason)


class WebRTCProtocol(UnsupportedProtocol):
    name = 'WebRTC'
    description = 'WebRTC real-time media transport (not implemented in this environment).'

    def __init__(self, workspace: Path, port: int):
        if AIORTC_AVAILABLE:
            reason = (
                'WebRTC requires a full browser or aiortc-based client and a signaling implementation. '
                'This example does not include a complete WebRTC client/server stack.'
            )
        else:
            reason = (
                'WebRTC requires the Python package aiortc or another WebRTC-capable client environment. '
                'Install aiortc or use a browser-based WebRTC client to enable this protocol.'
            )
        super().__init__(workspace, port, reason)


class RTSPProtocol(UnsupportedProtocol):
    name = 'RTSP'
    description = 'RTSP streaming protocol (not implemented in this environment).'

    def __init__(self, workspace: Path, port: int):
        if GST_LAUNCH_AVAILABLE:
            reason = (
                'RTSP requires an RTSP media server or GStreamer RTSP server plugin. '
                'Install GStreamer RTSP server support and launch an RTSP server before retrying.'
            )
        else:
            reason = (
                'RTSP requires GStreamer tools and RTSP server support. '
                'Install gst-launch-1.0 and the GStreamer RTSP server plugin.'
            )
        super().__init__(workspace, port, reason)
