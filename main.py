import csv
import logging
import shutil
import time
from pathlib import Path

from network_shaper import NetworkShaper
from packet_sniffer import StreamAnalyzer
from streaming_protocols import (
    HLSProtocol,
    DASHProtocol,
    RTMPProtocol,
    RTSPProtocol,
    WebRTCProtocol,
)

logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')

VIDEO_FILE = Path("video5839329435609734492.mp4")  # test video
WORKSPACE = Path("protocol_results")
INTERFACE = "lo"
TEST_DURATION = 15  # seconds for each test run
BASE_HTTP_PORT = 8000

# Todo: add high latency and bandwidth only profiles when running on root enabled machine
NETWORK_PROFILES = [
    {"name": "baseline", "latency_ms": 0, "loss_pct": 0, "bandwidth_mbps": 50},
    {"name": "video_loss_5", "latency_ms": 50, "loss_pct": 5, "bandwidth_mbps": 10},
]

PROTOCOL_CLASSES = [HLSProtocol, DASHProtocol, RTMPProtocol, RTSPProtocol, WebRTCProtocol]


def merge_metrics(packet_metrics, client_metrics):
    # packet capture is more accurate when its available
    if packet_metrics and packet_metrics.get('startup_latency_ms') is not None:
        startup = packet_metrics['startup_latency_ms']
    else:
        startup = client_metrics.get('startup_latency_ms')

    if packet_metrics and packet_metrics.get('average_jitter_ms') is not None:
        jitter = packet_metrics['average_jitter_ms']
    else:
        jitter = client_metrics.get('average_jitter_ms')

    return {
        'startup_latency_ms': startup,
        'average_jitter_ms': jitter,
        'throughput_mbps': client_metrics.get('throughput_mbps'),
        'buffering_events': client_metrics.get('buffering_events'),
        'capture_supported': packet_metrics is not None and packet_metrics.get('startup_latency_ms') is not None,
        'client_supported': client_metrics.get('supported', True),
    }


def run_experiment():
    logging.info("--- STARTING THESIS EXPERIMENT ---")
    if not VIDEO_FILE.exists():
        raise FileNotFoundError(f"Video file not found: {VIDEO_FILE}")

    shutil.rmtree(WORKSPACE, ignore_errors=True)
    WORKSPACE.mkdir(exist_ok=True)

    shaper = NetworkShaper(interface=INTERFACE)
    results = []

    for profile in NETWORK_PROFILES:
        logging.info("\n=== Applying profile: %s ===", profile['name'])
        shaper.apply_profile(
            latency_ms=profile['latency_ms'],
            loss_percentage=profile['loss_pct'],
            bandwidth_mbps=profile['bandwidth_mbps'],
        )

        for index, protocol_cls in enumerate(PROTOCOL_CLASSES):
            port = BASE_HTTP_PORT + index
            protocol = protocol_cls(WORKSPACE, port)
            logging.info("Testing protocol: %s", protocol.name)
            if not protocol.if_supported():
                logging.warning("Protocol %s not supported: %s", protocol.name, protocol.description)
                results.append({
                    'profile': profile['name'],
                    'protocol': protocol.name,
                    'supported': False,
                    'reason': getattr(protocol, 'reason', 'unsupported'),
                })
                continue

            protocol.prepare(VIDEO_FILE)
            server = protocol.start_server()
            try:
                analyzer = StreamAnalyzer(interface=INTERFACE, protocol="TCP", port=port)
                analyzer.start_capture(duration_sec=TEST_DURATION)
                time.sleep(1)
                client_metrics = protocol.run_client(duration_sec=TEST_DURATION)
                analyzer.wait_capture(timeout=TEST_DURATION + 5)

                packet_metrics = {
                    'startup_latency_ms': analyzer.calculate_startup_latency(),
                    'average_jitter_ms': analyzer.calculate_average_jitter(),
                }
                merged = merge_metrics(packet_metrics, client_metrics)

                results.append({
                    'profile': profile['name'],
                    'protocol': protocol.name,
                    'supported': True,
                    'startup_latency_ms': merged['startup_latency_ms'],
                    'average_jitter_ms': merged['average_jitter_ms'],
                    'throughput_mbps': merged['throughput_mbps'],
                    'buffering_events': merged['buffering_events'],
                    'capture_supported': merged['capture_supported'],
                })
            except Exception as exc:
                logging.error("Protocol %s failed: %s", protocol.name, exc)
                results.append({
                    'profile': profile['name'],
                    'protocol': protocol.name,
                    'supported': False,
                    'reason': str(exc),
                })
            finally:
                protocol.stop_server()

        shaper.reset_network()

    logging.info("--- EXPERIMENT COMPLETE ---")
    print_results(results)
    save_results_csv(results)


def print_results(results):
    def fmt(val, unit=""):
        return f"{val:.2f}{unit}" if val is not None else "N/A"
    print("\nFINAL RESULTS")
    for row in results:
        if not row.get('supported', True):
            print(f"{row.get('profile')} | {row.get('protocol')} | unsupported: {row.get('reason')}")
            continue
        print(
            f"{row.get('profile')} | {row.get('protocol')} | "
            f"startup={fmt(row.get('startup_latency_ms'), 'ms')} "
            f"jitter={fmt(row.get('average_jitter_ms'), 'ms')} "
            f"throughput={fmt(row.get('throughput_mbps'), 'Mbps')} "
            f"buffers={row.get('buffering_events', 'N/A')}"
        )


def save_results_csv(results, filepath="results.csv"):
    fieldnames = ['profile', 'protocol', 'supported', 'startup_latency_ms',
                  'average_jitter_ms', 'throughput_mbps', 'buffering_events', 'reason']
    with open(filepath, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(results)
    logging.info("Results saved to %s", filepath)


if __name__ == "__main__":
    run_experiment()
