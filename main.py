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

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

async def main():
    parser = argparse.ArgumentParser(description='OPEN-THYMUS Adaptive Immune System')
    parser.add_argument('--mode', choices=['preemptive', 'herd', 'sweep', 'full'], 
                       default='full', help='Execution mode')
    parser.add_argument('--targets', type=str, default='', 
                       help='Comma-separated list of local targets to test')
    parser.add_argument('--domains', type=str, default='', 
                       help='Comma-separated list of external domains to sweep')
    parser.add_argument('--config', type=str, default='config/settings.json',
                       help='Path to configuration file')
    
    args = parser.parse_args()
    
    # Parse comma-separated lists
    local_targets = [t.strip() for t in args.targets.split(',') if t.strip()]
    external_domains = [d.strip() for d in args.domains.split(',') if d.strip()]
    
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

if __name__ == '__main__':
    asyncio.run(main())
