"""
ShieldMail.AI - Command-Line Interface (CLI)
Analyze emails directly from your terminal using Python.
"""

import argparse
import sys
from ml_engine import engine, FEATURE_DESCRIPTIONS

def print_result(res):
    print("\n" + "=" * 60)
    print(f" SHIELDMAIL.AI VERIFICATION REPORT")
    print("=" * 60)
    print(f" Target Email    : {res['email']}")
    print(f" Domain Name     : {res['domain']}")
    print(f" Classification  : {res['classification']}")
    print(f" Risk Score      : {res['risk_score']}% ({res['risk_level']} Risk)")
    print(f" Disposable Match: {'YES (Blacklisted)' if res['is_disposable'] else 'NO (Clean)'}")
    print(f" MX / DNS Status : {'Active / Resolved' if res['has_mx'] else 'Failed / Missing'}")
    print(f" Shannon Entropy : {res['entropy']}")
    print(f" Recommendation  : {res['recommendation']}")
    print("-" * 60)
    print(" DETECTION REASONS & FLAGS:")
    for reason in res.get("reasons", []):
        print(f"   [!] {reason}")
    print("-" * 60)
    print(" EXTRACTED 17-DIMENSIONAL FEATURE VECTOR:")
    for k, v in res.get("features", {}).items():
        print(f"   - {k:<25}: {v}")
    print("=" * 60 + "\n")

def main():
    parser = argparse.ArgumentParser(description="ShieldMail.AI - Fake & Disposable Email Detection CLI")
    parser.add_argument("email", nargs="?", help="Email address to analyze")
    parser.add_argument("--batch", "-b", help="File containing list of emails to evaluate")
    parser.add_argument("--info", "-i", action="store_true", help="Display model benchmark statistics")
    parser.add_argument("--no-dns", action="store_true", help="Skip DNS/MX resolution check")

    args = parser.parse_args()

    if args.info:
        info = engine.get_model_info()
        print("\n" + "=" * 50)
        print(" SHIELDMAIL.AI MODEL BENCHMARKS")
        print("=" * 50)
        for k, v in info.get("metrics", {}).items():
            print(f"   {k.capitalize():<15}: {v}%")
        print("-" * 50)
        print(" TOP FEATURE IMPORTANCES:")
        importances = info.get("feature_importances", {})
        sorted_imp = sorted(importances.items(), key=lambda x: x[1], reverse=True)
        for f, imp in sorted_imp[:8]:
            print(f"   {f:<25}: {imp:.4f} ({imp*100:.1f}%)")
        print("=" * 50 + "\n")
        return

    if args.batch:
        try:
            with open(args.batch, "r", encoding="utf-8") as f:
                lines = [line.strip() for line in f if line.strip()]
            print(f"Processing batch of {len(lines)} emails...")
            for email in lines:
                res = engine.analyze(email, check_dns=not args.no_dns)
                print(f"[{res['classification']:<18}] {res['risk_score']:>3}% Risk | {res['email']}")
        except Exception as e:
            print(f"Error reading file {args.batch}: {e}")
        return

    if args.email:
        res = engine.analyze(args.email, check_dns=not args.no_dns)
        print_result(res)
        return

    # If no argument, interactive mode
    print("ShieldMail.AI Interactive Terminal. (Type 'quit' or 'exit' to exit)")
    while True:
        try:
            user_input = input("\nEnter email to verify > ").strip()
            if not user_input or user_input.lower() in ["quit", "exit"]:
                break
            res = engine.analyze(user_input, check_dns=not args.no_dns)
            print_result(res)
        except (KeyboardInterrupt, EOFError):
            break

if __name__ == "__main__":
    main()
