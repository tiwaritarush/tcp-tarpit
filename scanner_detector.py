"""Track the most recent timestamp for each distinct port per source."""
from collections import OrderedDict
import threading
import time

from config import HIT_THRESHOLD, HIT_WINDOW, MAX_TRACKED_IPS


class ScannerDetector:
    def __init__(self, hit_window=HIT_WINDOW, threshold=HIT_THRESHOLD):
        self.hit_window = hit_window
        self.threshold = threshold
        self.hits = OrderedDict()
        self.lock = threading.Lock()

    def check(self, source_ip, destination_port, now=None):
        with self.lock:
            if now is None:
                now = time.monotonic()
            # Least recently active sources are at the front. Evict one
            # instead of searching the entire table on each new source.
            if source_ip in self.hits:
                self.hits.move_to_end(source_ip)
            else:
                if len(self.hits) >= MAX_TRACKED_IPS:
                    self.hits.popitem(last=False)
                self.hits[source_ip] = {}

            ports = self.hits[source_ip]
            ports[destination_port] = now
            for port, seen in list(ports.items()):
                if now - seen > self.hit_window:
                    del ports[port]

            count = len(ports)
            return ("scanner" if count >= self.threshold else "normal"), count
