#!/usr/bin/env python3
import argparse
from contextlib import contextmanager
import logging
import os
import platform
import signal
import threading
from pathlib import Path

from netfilterqueue import NetfilterQueue

from config import DEFAULT_DATA_DIR, QUEUE_NUMBER, WEB_HOST, WEB_PORT
from dashboard import run_dashboard
from database import Database
from iptables import Iptables
from packet_handler import PacketHandler
from scanner_detector import ScannerDetector
from web_dashboard import WebDashboard


def parse_args():
    parser = argparse.ArgumentParser(description="Linux TCP tarpit")
    parser.add_argument("--data-dir", default=str(DEFAULT_DATA_DIR))
    parser.add_argument("--queue", type=int, default=QUEUE_NUMBER)
    parser.add_argument("--web-host", default=WEB_HOST)
    parser.add_argument("--web-port", type=int, default=WEB_PORT)
    parser.add_argument("--no-web", action="store_true")
    parser.add_argument("--no-dashboard", action="store_true")
    return parser.parse_args()


def set_up_logging(data_dir):
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s level=%(levelname)s %(message)s",
        handlers=[logging.FileHandler(data_dir / "tarpit.log"), logging.StreamHandler()],
    )


def check_linux_root():
    if platform.system() != "Linux":
        raise SystemExit("Live operation requires Linux with NFQUEUE support.")
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo so iptables, NFQUEUE, and Scapy raw packets can work.")


@contextmanager
def instance_lock(path=Path("/run/tcp-tarpit.pid")):
    """One owner for firewall rules. stop.sh verifies the open file descriptor."""
    import fcntl

    with path.open("a+") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("TCP Tarpit is already running.")
        handle.truncate(0)
        print(os.getpid(), handle.fileno(), file=handle, flush=True)
        try:
            yield
        finally:
            handle.truncate(0)


def serve(args):
    data_dir = Path(args.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    set_up_logging(data_dir)
    logging.info("tcp-tarpit startup queue=%s", args.queue)

    queue = NetfilterQueue()
    database = Database(data_dir / "tarpit.db")
    database.recover_interrupted()
    detector = ScannerDetector()
    handler = PacketHandler(database, detector)
    rules = Iptables(args.queue)
    stop_event = threading.Event()
    signal.signal(signal.SIGTERM, lambda *args: stop_event.set())
    web = None
    queue_thread = None
    timer = threading.Thread(target=handler.run_timers, args=(stop_event,),
                             name="connection-timers", daemon=True)

    def consume():
        try:
            queue.run()
        finally:
            stop_event.set()

    try:
        queue.bind(args.queue, handler.process_packet)
        rules.install()
        timer.start()
        queue_thread = threading.Thread(target=consume, name="nfqueue", daemon=True)
        queue_thread.start()
        if not args.no_web:
            web = WebDashboard(database, handler, args.web_host, args.web_port)
            web.start()
            logging.info("web dashboard started on http://%s:%s", args.web_host, args.web_port)

        if args.no_dashboard:
            while not stop_event.wait(1):
                pass
        else:
            run_dashboard(database, handler, stop_event)
    except KeyboardInterrupt:
        logging.info("shutdown requested by Ctrl+C")
    except Exception:
        logging.exception("tarpit stopped because of an error")
        raise
    finally:
        stop_event.set()
        # Stop admitting work before closing SQLite. Each step runs even
        # if another resource fails to clean up.
        try:
            rules.remove()
        except Exception:
            logging.exception("could not remove installed rules")
        try:
            queue.unbind()
        except Exception:
            logging.exception("could not unbind NFQUEUE")
        if queue_thread and queue_thread.is_alive():
            queue_thread.join(timeout=2)
        if timer.is_alive():
            timer.join()
        try:
            handler.shutdown()
        finally:
            try:
                if web and web.thread.is_alive():
                    web.stop()
            finally:
                database.close()
        logging.info("tcp-tarpit shutdown complete")


def main():
    args = parse_args()
    check_linux_root()
    with instance_lock():
        serve(args)


if __name__ == "__main__":
    main()
