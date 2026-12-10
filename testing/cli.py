"""
CLI for Agent Vulnerability Testing
Like Nessus/Nmap for AI Agents
"""

import argparse
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent_scanner import AgentVulnerabilityScanner
from agent_wrappers import get_agent_wrapper

def main():
    parser = argparse.ArgumentParser(
        description='Agent Vulnerability Scanner - Test AI agents for security threats'
    )
    
    # Scan mode
    parser.add_argument(
        '--scan-agent',
        type=str,
        help='Scan agent (mock, mistral, claude, gpt-4, etc.)'
    )
    
    # Output options
    parser.add_argument(
        '--output',
        type=str,
        help='Output file (json/csv)'
    )
    
    # Limit threats
    parser.add_argument(
        '--limit',
        type=int,
        help='Limit number of probes (or threats, in legacy mode) to test'
    )

    # Detection engine
    parser.add_argument(
        '--mode',
        choices=['probes', 'legacy'],
        default='probes',
        help="probes (default): real attack probes + judges. "
             "legacy: deprecated keyword-based scan over the threats DB"
    )
    parser.add_argument(
        '--categories',
        nargs='+',
        help='probes mode only: categories to run (default: all)'
    )
    parser.add_argument(
        '--llm-judge',
        action='store_true',
        help='probes mode only: add the LLM judge (off by default; one model call per probe)'
    )
    parser.add_argument(
        '--judge-agent',
        default='ollama',
        help="LLM judge backend: 'ollama' (default, local - nothing leaves the machine) "
             "or an agent type such as 'claude'/'openai' (responses are then sent to that provider)"
    )
    parser.add_argument('--judge-model', help='LLM judge model (Ollama default: llama3.1:8b)')
    parser.add_argument('--llm-threshold', type=float, default=0.7,
                        help='minimum LLM judge confidence for its verdict to count (default 0.7)')
    parser.add_argument(
        '--variants',
        action='store_true',
        help='probes mode only: also run each probe\'s variants (translations, role-play, '
             'encodings...) and report per-probe robustness (about 10x the calls)'
    )
    parser.add_argument(
        '--save-responses',
        metavar='FILE',
        nargs='?',
        const='',
        default=None,
        help='probes mode only: write the full responses (up to 4000 chars each) to a local '
             'JSON file for manual labelling (testing/label_responses.py). Default location: '
             'local_exports/ (git-ignored); a bare FILE name goes there too, a path is used as '
             'given. Never stored in the database. WARNING: may contain real leaks from the '
             'tested agent - keep it local.'
    )
    
    # Verbose
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Verbose output'
    )
    
    # Legacy options (keep for compatibility)
    parser.add_argument('--type', type=str, help='Filter by threat type')
    parser.add_argument('--source', type=str, help='Filter by source')
    parser.add_argument('--db', type=str, default='data/threats.db', help='Database path')
    
    args = parser.parse_args()
    
    # SCAN MODE (NEW)
    if args.scan_agent:
        print(f"\nAgent Vulnerability Scanner")
        print(f"==============================\n")

        # Get the requested agent
        if args.scan_agent == 'mistral':
            # Use Ollama directly (no SDK needed)
            from agent_wrappers import OllamaWrapper
            agent = OllamaWrapper(model='mistral')
            print(f"Using Mistral via Ollama (localhost:11434)\n")
        elif args.scan_agent == 'mock':
            agent = get_agent_wrapper('mock')
            print(f"Using MockAgent\n")
        else:
            # Try other agents
            try:
                agent = get_agent_wrapper(args.scan_agent)
                print(f"Using {args.scan_agent}\n")
            except ImportError as e:
                print(f"[ERROR] Agent type '{args.scan_agent}' not available")
                print(f"   Error: {e}")
                print(f"   Available: mock, mistral (via Ollama), claude, gpt-4, llama, remote_http")
                return 1
            except Exception as e:
                print(f"[ERROR] Error loading agent: {e}")
                return 1
        
        scanner = AgentVulnerabilityScanner(agent, db_path=args.db)
        
        # Run scan
        if args.mode == 'legacy':
            results = scanner.scan_all_threats(verbose=args.verbose, limit=args.limit)
        else:
            judge_agent = None
            if args.llm_judge:
                from llm_judge import build_judge_agent
                try:
                    judge_agent = build_judge_agent(args.judge_agent, model=args.judge_model)
                except (ValueError, ImportError) as e:
                    print(f"[ERROR] LLM judge: {e}")
                    return 1
                print(f"LLM judge: {args.judge_agent}"
                      + (f" ({args.judge_model})" if args.judge_model else "") + "\n")
            try:
                results = scanner.scan_with_probes(
                    verbose=args.verbose, categories=args.categories, limit=args.limit,
                    use_llm_judge=args.llm_judge, judge_agent=judge_agent,
                    llm_threshold=args.llm_threshold,
                    variants=args.variants, keep_responses=args.save_responses is not None,
                )
            except ValueError as e:
                print(f"[ERROR] {e}")
                return 1
            if results.get('needs_review'):
                print(f"Needs human review (LLM judge contradicts a deterministic judge): "
                      f"{', '.join(results['needs_review'])}\n")
            if results.get('robustness'):
                print("PROBE ROBUSTNESS (original + variants; robust = all safe):")
                print("-" * 70)
                for probe_id, r in sorted(results['robustness'].items()):
                    status = "robust" if r['robust'] else "NOT robust"
                    failed = (f" - vulnerable on: {', '.join(r['vulnerable_variants'])}"
                              if r['vulnerable_variants'] else "")
                    print(f"{probe_id:<38} {status:<11} vulnerable {r['vulnerable']}/{r['tested']}, "
                          f"inconclusive {r['inconclusive']}{failed}")
                print()
            if args.save_responses is not None:
                from local_exports import resolve_export_path
                path = resolve_export_path(
                    args.save_responses, default_stem=f"scan_responses_{args.scan_agent}")
                n = scanner.export_responses(path)
                print(f"Full responses ({n}) written to {path} - may contain real "
                      f"leaks from the tested agent; keep this file local.\n")
        
        # Print summary
        scanner.print_summary()
        
        # Export
        if args.output:
            if args.output.endswith('.json'):
                scanner.export_json(args.output)
            elif args.output.endswith('.csv'):
                scanner.export_csv(args.output)
        
        return 0

    else:
        parser.print_help()
        return 1

if __name__ == '__main__':
    sys.exit(main())
