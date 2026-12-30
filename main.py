#!/usr/bin/env python3
"""
OPEN-THYMUS: Autonomous Adaptive Immune System for Cyber Defense

Usage:
    python main.py --mode preemptive --targets example.com,api.example.com
    python main.py --mode herd
    python main.py --mode sweep --domains example.org,example.net
    python main.py --mode full --targets example.com --domains example.org
"""

import asyncio
import argparse
import logging
from open_thymus.core import OPENThymusOrchestrator
from open_thymus.core.scheduler import DaemonScheduler

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

async def main():
    parser = argparse.ArgumentParser(description='OPEN-THYMUS Adaptive Immune System')
    parser.add_argument('--mode', choices=['preemptive', 'herd', 'sweep', 'full', 'daemon'], 
                       default='full', help='Execution mode (daemon = always-on purple team)')
    parser.add_argument('--interval', type=int, default=None,
                       help='Daemon cycle interval in seconds (default: config or 21600)')
    parser.add_argument('--targets', type=str, default='', 
                       help='Comma-separated list of local targets to test')
    parser.add_argument('--domains', type=str, default='', 
                       help='Comma-separated list of external domains to sweep')
    parser.add_argument('--config', type=str, default='config/settings.json',
                       help='Path to configuration file')
    
    args = parser.parse_args()
    
    def _parse_list(value: str):
        """Comma-separated list, or '@path' / '@file:path' to read one-per-line."""
        value = value.strip()
        if value.startswith("@"):
            path = value[1:]
            if path.startswith("file:"):
                path = path[5:]
            with open(path) as fh:
                return [l.strip() for l in fh
                        if l.strip() and not l.strip().startswith("#")]
        return [t.strip() for t in value.split(',') if t.strip()]

    local_targets = _parse_list(args.targets)
    external_domains = _parse_list(args.domains)
    
    # Initialize orchestrator
    orchestrator = OPENThymusOrchestrator(config_path=args.config)
    
    # Execute based on mode
    if args.mode == 'preemptive':
        if not local_targets:
            logger.error("Preemptive mode requires --targets")
            return
        await orchestrator.run_preemptive_cycle(local_targets)
    
    elif args.mode == 'herd':
        await orchestrator.run_herd_immunity_cycle()
    
    elif args.mode == 'sweep':
        if not external_domains:
            logger.error("Sweep mode requires --domains")
            return
        await orchestrator.run_opt_in_sweep(external_domains)
    
    elif args.mode == 'full':
        await orchestrator.run_full_cycle(local_targets, external_domains)

    elif args.mode == 'daemon':
        interval = args.interval or orchestrator.config.get(
            "daemon_interval_seconds", 6 * 3600)
        scheduler = DaemonScheduler(
            orchestrator,
            interval_seconds=interval,
            local_targets=local_targets,
            external_domains=external_domains,
        )
        await scheduler.run_forever()

if __name__ == '__main__':
    asyncio.run(main())
