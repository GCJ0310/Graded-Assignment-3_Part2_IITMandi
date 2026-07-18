#!/usr/bin/env python3
"""
diffie_hellman_demo.py — Task 2: Diffie-Hellman key exchange.

Usage:
    python3 diffie_hellman_demo.py                          # runs both built-in test cases
    python3 diffie_hellman_demo.py --p 23 --alpha 5 --a 6 --b 15   # run a single custom case
"""

import argparse


# ------------------------------------------------------------------
# Validity helpers
# ------------------------------------------------------------------

def is_prime(n: int) -> bool:
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    i = 3
    while i * i <= n:
        if n % i == 0:
            return False
        i += 2
    return True


def prime_factors(n: int) -> set[int]:
    factors = set()
    d = 2
    while d * d <= n:
        while n % d == 0:
            factors.add(d)
            n //= d
        d += 1
    if n > 1:
        factors.add(n)
    return factors


def is_primitive_root(alpha: int, p: int) -> bool:
    """alpha is a primitive root mod p (p prime) iff for every prime
    factor f of (p-1), alpha^((p-1)/f) mod p != 1."""
    if not is_prime(p):
        raise ValueError(f"p = {p} must be prime")
    phi = p - 1
    for f in prime_factors(phi):
        if pow(alpha, phi // f, p) == 1:
            return False
    return True


# ------------------------------------------------------------------
# Core Diffie-Hellman exchange
# ------------------------------------------------------------------

def dh_run(p: int, alpha: int, a: int, b: int) -> dict:
    # --- Validity constraint: alpha must be a primitive root mod p ---
    if not is_primitive_root(alpha, p):
        raise ValueError(f"alpha = {alpha} is not a primitive root modulo p = {p}")

    # --- Validity constraint: 1 < a, b < p - 1 ---
    if not (1 < a < p - 1):
        raise ValueError(f"private key a = {a} must satisfy 1 < a < p-1 = {p - 1}")
    if not (1 < b < p - 1):
        raise ValueError(f"private key b = {b} must satisfy 1 < b < p-1 = {p - 1}")

    A = pow(alpha, a, p)  # Alice's public value
    B = pow(alpha, b, p)  # Bob's public value

    # A and B are exchanged over the public channel; each side now
    # computes the shared secret independently using their OWN private
    # key and the OTHER side's public value.
    K_alice = pow(B, a, p)
    K_bob = pow(A, b, p)

    return {
        "p": p, "alpha": alpha, "a": a, "b": b,
        "A": A, "B": B, "K_alice": K_alice, "K_bob": K_bob,
    }


def print_result(label: str, r: dict) -> None:
    print(f"--- {label} ---")
    print(f"  p (public prime)      = {r['p']}")
    print(f"  alpha (public base)   = {r['alpha']}")
    print(f"  a (Alice's private)   = {r['a']}")
    print(f"  b (Bob's private)     = {r['b']}")
    print(f"  A = alpha^a mod p     = {r['A']}   (sent Alice -> Bob)")
    print(f"  B = alpha^b mod p     = {r['B']}   (sent Bob -> Alice)")
    print(f"  K (Alice) = B^a mod p = {r['K_alice']}")
    print(f"  K (Bob)   = A^b mod p = {r['K_bob']}")
    match = r["K_alice"] == r["K_bob"]
    print(f"  MATCH: Alice's K == Bob's K -> {match}")
    if not match:
        raise AssertionError("Shared secrets do not match!")
    print()


def run_builtin_tests() -> None:
    # Test case (a): the worked example from the assignment.
    r_a = dh_run(p=29, alpha=2, a=5, b=12)
    print_result("Test case (a): p=29, alpha=2, a=5, b=12 (worked example)", r_a)

    # Test case (b): a different prime, primitive root, and private keys.
    # 5 is a primitive root mod 23 (23-1 = 22 = 2*11; 5^11 mod 23 = 22,
    # 5^2 mod 23 = 2, neither is 1, so the primitive-root check passes).
    r_b = dh_run(p=23, alpha=5, a=6, b=15)
    print_result("Test case (b): p=23, alpha=5, a=6, b=15", r_b)


# ------------------------------------------------------------------
# CLI
# ------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Diffie-Hellman key exchange demo.")
    parser.add_argument("--p", type=int, help="public prime")
    parser.add_argument("--alpha", type=int, help="public base (primitive root mod p)")
    parser.add_argument("--a", type=int, help="Alice's private key")
    parser.add_argument("--b", type=int, help="Bob's private key")
    args = parser.parse_args()

    if args.p is None and args.alpha is None and args.a is None and args.b is None:
        run_builtin_tests()
        return

    if None in (args.p, args.alpha, args.a, args.b):
        parser.error("--p, --alpha, --a, and --b must all be provided together for a custom run "
                      "(or omit all CLI args to run the two built-in test cases).")

    r = dh_run(p=args.p, alpha=args.alpha, a=args.a, b=args.b)
    print_result(f"Custom run: p={args.p}, alpha={args.alpha}, a={args.a}, b={args.b}", r)


if __name__ == "__main__":
    main()
