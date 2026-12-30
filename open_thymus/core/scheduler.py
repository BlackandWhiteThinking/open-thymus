"""Always-on daemon scheduler for OPEN-THYMUS.

Turns the one-shot orchestrator cycle into a continuous purple-team service:

  * runs full/partial cycles on a fixed interval (default 6h)
  * exponential backoff on consecutive failures (never tighter than 5 min)
  * SIGHUP = reload config + RoE without restart, SIGTERM = clean shutdown
  * optional jitter so herd traffic doesn't synchronize across nodes

Usage:
    python main.py --mode daemon --targets example.com
"""

from __future__ import annotations

import asyncio
import logging
import random
import signal
from typing import List, Optional

logger = logging.getLogger(__name__)


class DaemonScheduler:
    def __init__(self, orchestrator, interval_seconds: int = 6 * 3600,
                 local_targets: Optional[List[str]] = None,
                 external_domains: Optional[List[str]] = None,
                 jitter_fraction: float = 0.1):
        self.orchestrator = orchestrator
        self.interval = max(300, int(interval_seconds))  # floor: 5 minutes
        self.jitter_fraction = jitter_fraction
        self.local_targets = local_targets or []
        self.external_domains = external_domains or []
        self._stop = asyncio.Event()
        self._reload = asyncio.Event()
        self.consecutive_failures = 0
        self.cycles_run = 0

    # ------------------------------------------------------------------ #
    def install_signal_handlers(self, loop: Optional[asyncio.AbstractEventLoop] = None):
        loop = loop or asyncio.get_running_loop()
        try:
            loop.add_signal_handler(signal.SIGTERM, self.stop)
            loop.add_signal_handler(signal.SIGINT, self.stop)
            loop.add_signal_handler(signal.SIGHUP, self.request_reload)
        except NotImplementedError:  # e.g. Windows
            logger.warning("Signal handlers unsupported on this platform; "
                           "use stop() programmatically.")

    def stop(self):
        logger.info("Shutdown requested")
        self._stop.set()

    def request_reload(self):
        logger.info("Config/RoE reload requested (SIGHUP)")
        self._reload.set()

    # ------------------------------------------------------------------ #
    async def _sleep(self, base: float):
        """Interruptible sleep with jitter."""
        delay = base * (1.0 + random.uniform(-self.jitter_fraction, self.jitter_fraction))
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=max(1.0, delay))
        except asyncio.TimeoutError:
            pass

    async def run_forever(self):
        self.install_signal_handlers()
        logger.info(f"Daemon started: cycle every ~{self.interval}s, "
                    f"targets={len(self.local_targets)}, domains={len(self.external_domains)}")
        while not self._stop.is_set():
            if self._reload.is_set():
                self._reload.clear()
                self.orchestrator.reload()
            try:
                await self.orchestrator.run_full_cycle(
                    self.local_targets, self.external_domains)
                self.consecutive_failures = 0
                self.cycles_run += 1
                await self._sleep(self.interval)
            except Exception as e:  # never let one bad cycle kill the daemon
                self.consecutive_failures += 1
                backoff = min(self.interval * (2 ** self.consecutive_failures),
                              24 * 3600)
                logger.error(f"Cycle failed ({e}); backing off {backoff}s "
                             f"(consecutive failures: {self.consecutive_failures})")
                await self._sleep(backoff)
        logger.info(f"Daemon stopped after {self.cycles_run} cycles")
