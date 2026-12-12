import logging
import random
import threading
import time
from collections import deque

from scapy.all import IP, TCP, send

from banners import get_banner
from config import (
    DRIBBLE_INTERVAL,
    TIMER_TICK,
    MAX_DRIBBLES,
    MAX_STATES,
    MAX_TRACKED_IPS,
    NORMAL_CLOSE_DELAY,
    STATE_TIMEOUT,
    SYNACK_PER_MINUTE,
    TARPIT_WINDOW,
    TRAP_PORTS,
    TTL_PROFILES,
)


class PacketHandler:
    def __init__(self, database, detector, clock=time.monotonic):
        self.database = database
        self.detector = detector
        self.clock = clock
        self.closed = False
        self.states = {}
        self.lock = threading.Lock()
        self.synack_hits = {}
        self.ttl_cache = {}

    def _key(self, ip_packet, tcp_packet):
        return (ip_packet.src, tcp_packet.sport, tcp_packet.dport)

    def _spoof(self, client_ip):
        cached = self.ttl_cache.get(client_ip)
        if cached is not None:
            return cached
        if len(self.ttl_cache) >= MAX_TRACKED_IPS:
            self.ttl_cache.pop(next(iter(self.ttl_cache)), None)
        name = random.choice(list(TTL_PROFILES))
        profile = (name, TTL_PROFILES[name])
        self.ttl_cache[client_ip] = profile
        return profile

    def _send(self, state, flags, sequence, acknowledgement, window, data=b""):
        reply = (
            IP(src=state["server_ip"], dst=state["client_ip"], ttl=state["spoofed_ttl"])
            / TCP(
                sport=state["server_port"], dport=state["client_port"], flags=flags,
                seq=sequence, ack=acknowledgement, window=window,
            )
            / data
        )
        send(reply, verbose=False)

    def active_count(self):
        with self.lock:
            return sum(s["dribble_started"] for s in self.states.values())

    def _finish(self, keys, status):
        """Called under the state lock. Removing a state also cancels its timer."""
        if keys:
            self.database.finish_many([self.states[k]["id"] for k in keys], status)
            for key in keys:
                del self.states[key]

    def _prune_states(self, now):
        stale = [k for k, s in self.states.items() if now - s["last_seen"] >= STATE_TIMEOUT]
        self._finish(stale, "expired")

    def shutdown(self):
        with self.lock:
            self.closed = True
            self._finish(list(self.states), "shutdown")

    def run_timers(self, stop_event):
        """One loop handles all deadlines, including periods with no inbound traffic."""
        while not stop_event.wait(TIMER_TICK):
            try:
                self.tick()
            except Exception:
                logging.exception("timer maintenance failed")
                stop_event.set()

    def tick(self):
        with self.lock:
            now = self.clock()
            self._prune_states(now)
            due = [(key, s) for key, s in self.states.items()
                   if s["due"] is not None and s["due"] <= now]
        for key, state in due:
            with self.lock:
                if self.states.get(key) is not state:
                    continue
                if self.clock() - state["last_seen"] >= STATE_TIMEOUT:
                    self._finish([key], "expired")
                    continue
                closing = not state["dribble_started"]
                seq = state["next_server_sequence"]
                ack = state["client_acknowledgement"]
                banner = state["banner"]
                if closing:
                    args = ("FA", seq, ack, 64240, banner)
                else:
                    i = state["position"]
                    args = ("PA", seq, ack, TARPIT_WINDOW, banner[i:i + 1])

            # Never hold the state lock during a blocking send. A connection
            # may be released or replaced while this operation is in flight.
            try:
                self._send(state, *args)
            except Exception:
                logging.exception("scheduled output failed for %s", state["id"])
                self.release(key, state, "error")
                continue
            with self.lock:
                if self.states.get(key) is not state:
                    continue
                if closing:
                    self._finish([key], "closed")
                else:
                    state["next_server_sequence"] += 1
                    state["position"] = (i + 1) % len(banner)
                    state["due"] = self.clock() + DRIBBLE_INTERVAL

    def _synack_allowed(self, ip, now):
        if ip not in self.synack_hits and len(self.synack_hits) >= MAX_TRACKED_IPS:
            for old in list(self.synack_hits):
                if not self.synack_hits[old]:
                    del self.synack_hits[old]
                    break
            else:
                self.synack_hits.pop(next(iter(self.synack_hits)), None)
        dq = self.synack_hits.get(ip)
        if dq is None:
            dq = self.synack_hits[ip] = deque()
        while dq and now - dq[0] > 60:
            dq.popleft()
        if len(dq) >= SYNACK_PER_MINUTE:
            return False
        dq.append(now)
        return True

    def _send_synack(self, state):
        window = TARPIT_WINDOW if state["classification"] == "scanner" else 64240
        self._send(state, "SA", state["server_sequence"], state["client_sequence"], window)

    def _new_connection(self, ip_packet, tcp_packet):
        classification, hit_count = self.detector.check(ip_packet.src, tcp_packet.dport, now=self.clock())
        spoofed_os, spoofed_ttl = self._spoof(ip_packet.src)
        status = "trapped" if classification == "scanner" else "normal"
        connection_id = self.database.add_connection(
            ip_packet.src, tcp_packet.dport, tcp_packet.sport, ip_packet.ttl,
            tcp_packet.window, spoofed_os, classification, status,
        )
        state = {
            "id": connection_id,
            "client_ip": ip_packet.src,
            "server_ip": ip_packet.dst,
            "client_port": tcp_packet.sport,
            "server_port": tcp_packet.dport,
            "client_sequence": int(tcp_packet.seq) + 1,
            "server_sequence": random.randint(100000, 4000000000),
            "next_server_sequence": 0,
            "client_acknowledgement": int(tcp_packet.seq) + 1,
            "spoofed_os": spoofed_os,
            "spoofed_ttl": spoofed_ttl,
            "classification": classification,
            "banner": get_banner(tcp_packet.dport),
            "dribble_started": False,
            "position": 0,
            "due": None,
            "last_seen": self.clock(),
        }
        state["next_server_sequence"] = state["server_sequence"] + 1
        logging.info(
            "connection %s:%s -> %s classified as %s (%d distinct ports)",
            ip_packet.src, tcp_packet.sport, tcp_packet.dport, classification, hit_count,
        )
        return state

    def process_packet(self, queued_packet):
        try:
            packet = IP(queued_packet.get_payload())
            if not packet.haslayer(TCP) or packet[TCP].dport not in TRAP_PORTS:
                queued_packet.accept()
                return

            tcp_packet = packet[TCP]
            flags = int(tcp_packet.flags)
            key = self._key(packet, tcp_packet)

            self._handle(key, packet, tcp_packet, flags)
        except Exception:
            logging.exception("packet callback error")
        queued_packet.drop()

    def _handle(self, key, packet, tcp, flags):
        with self.lock:
            if self.closed:
                return
            now = self.clock()
            state = self.states.get(key)
            if state and now - state["last_seen"] >= STATE_TIMEOUT:
                self._finish([key], "expired")
                state = None
            if flags & 0x02 and not flags & 0x10:
                if state is None and len(self.states) >= MAX_STATES:
                    return
                if not self._synack_allowed(packet.src, now):
                    return
                if state and state["client_sequence"] != int(tcp.seq) + 1:
                    self._finish([key], "replaced")
                    state = None
                if state is None:
                    state = self._new_connection(packet, tcp)
                    self.states[key] = state
                state["last_seen"] = now
            else:
                if state is None:
                    return
                state["last_seen"] = now
                if flags & (0x01 | 0x04):
                    self._finish([key], "released")
                elif flags & 0x10:
                    self._schedule(state, now, int(tcp.seq))
                return
        try:
            self._send_synack(state)
        except Exception:
            self.release(key, state, "error")
            raise

    def _schedule(self, state, now, client_sequence):
        state["client_acknowledgement"] = client_sequence
        if state["due"] is not None:
            return
        if state["classification"] == "scanner":
            if sum(s["dribble_started"] for s in self.states.values()) >= MAX_DRIBBLES:
                return
            state["dribble_started"] = True
            state["due"] = now + DRIBBLE_INTERVAL
        else:
            state["due"] = now + NORMAL_CLOSE_DELAY

    def release(self, key, state, status="released"):
        with self.lock:
            if self.states.get(key) is state:
                self._finish([key], status)
