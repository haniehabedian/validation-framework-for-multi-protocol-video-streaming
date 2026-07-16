import os
import subprocess
import logging

logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')


class NetworkShaper:
    def __init__(self, interface="lo"):
        self.interface = interface
        self.can_modify_network = os.geteuid() == 0
        self.has_sudo = self.can_modify_network or self._check_sudo()
        if not self.has_sudo:
            logging.info(
                "Network shaping disabled: no root or passwordless sudo available. "
                "Network profiles will not be applied."
            )
        self.reset_network()

    def _check_sudo(self):
        try:
            subprocess.run(
                ["sudo", "-n", "true"],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
            )
            return True
        except subprocess.CalledProcessError:
            return False

    def run_command(self, command):
        if not self.has_sudo:
            return False

        args = command.split()
        if self.can_modify_network and args and args[0] == "sudo":
            args = args[1:]
        elif args and args[0] == "sudo":
            args.insert(1, "-n")

        try:
            subprocess.run(
                args,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
            )
            return True
        except subprocess.CalledProcessError as e:
            stderr = e.stderr.decode().strip()
            if "Cannot delete qdisc with handle of zero" in stderr or "No such file or directory" in stderr:
                logging.info(f"No qdisc to delete on {self.interface}.")
                return True
            logging.error(f"Command failed: {command}\nError: {stderr}")
            return False

    def reset_network(self):
        if not self.has_sudo:
            return True
        logging.info(f"Resetting network constraints on {self.interface}...")
        self.run_command(f"sudo tc qdisc del dev {self.interface} root")

    def apply_profile(self, latency_ms=0, loss_percentage=0, bandwidth_mbps=None):
        self.reset_network()

        if not self.has_sudo:
            return

        params = []
        if latency_ms > 0:
            params.append(f"delay {latency_ms}ms")
        if loss_percentage > 0:
            params.append(f"loss {loss_percentage}%")
        if bandwidth_mbps is not None and bandwidth_mbps > 0:
            params.append(f"rate {bandwidth_mbps}mbit")

        if params:
            cmd = f"sudo tc qdisc add dev {self.interface} root netem {' '.join(params)}"
            self.run_command(cmd)

    def inject_latency(self, delay_ms):
        logging.info(f"Applying High Latency: {delay_ms}ms on {self.interface}")
        self.apply_profile(latency_ms=delay_ms)

    def simulate_packet_loss(self, loss_percentage):
        logging.info(f"Applying Packet Loss: {loss_percentage}% drop on {self.interface}")
        self.apply_profile(loss_percentage=loss_percentage)

    def throttle_bandwidth(self, limit_mbps):
        logging.info(f"Applying Bandwidth Constraint: {limit_mbps} Mbps on {self.interface}")
        self.apply_profile(bandwidth_mbps=limit_mbps)
