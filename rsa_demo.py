#!/usr/bin/env python3
"""
rsa_demo.py — Task 1: RSA key generation, encryption, and decryption.

Usage:
    python3 rsa_demo.py                       # runs both built-in test cases
    python3 rsa_demo.py --p 17 --q 23 --e 3 --m 10   # run a single custom case
"""

import argparse
import math
import sys


# ------------------------------------------------------------------
# Validity helpers
# ------------------------------------------------------------------

def is_prime(n: int) -> bool:
    """Simple deterministic trial-division primality test (fine for
    the small, textbook-scale primes this assignment uses)."""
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


def mod_inverse(e: int, phi: int) -> int:
    """Return the unique d in [0, phi) such that (d * e) mod phi == 1,
    using the extended Euclidean algorithm. Raises ValueError if e and
    phi are not coprime (no inverse exists)."""
    g, x, _ = extended_gcd(e, phi)
    if g != 1:
        raise ValueError(f"e={e} has no modular inverse mod phi={phi} "
                          f"(gcd(e, phi) = {g}, must be 1)")
    d = x % phi  # normalize into [0, phi) -- smallest non-negative solution
    return d


def extended_gcd(a: int, b: int):
    """Returns (g, x, y) such that a*x + b*y = g = gcd(a, b)."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    return old_r, old_s, old_t


def choose_public_exponent(phi: int, preferred: int | None = None) -> int:
    """Pick a valid e: 1 < e < phi, gcd(e, phi) == 1.
    If `preferred` is given and valid, use it; otherwise search upward
    from 3 for the smallest valid candidate."""
    if preferred is not None:
        if not (1 < preferred < phi):
            raise ValueError(f"e={preferred} must satisfy 1 < e < phi(n)={phi}")
        if math.gcd(preferred, phi) != 1:
            raise ValueError(f"e={preferred} is not coprime to phi(n)={phi}")
        return preferred
    e = 3
    while e < phi:
        if math.gcd(e, phi) == 1:
            return e
        e += 2
    raise ValueError("No valid e found (phi(n) too small)")


# ------------------------------------------------------------------
# Core RSA operations
# ------------------------------------------------------------------

def rsa_run(p: int, q: int, m: int, e_choice: int | None = None) -> dict:
    # --- Validity constraint: p and q must be distinct primes ---
    if p == q:
        raise ValueError(f"p and q must be distinct primes, got p = q = {p}")
    if not is_prime(p):
        raise ValueError(f"p = {p} is not prime")
    if not is_prime(q):
        raise ValueError(f"q = {q} is not prime")

    n = p * q
    phi = (p - 1) * (q - 1)

    # --- Validity constraint: 0 <= m < n ---
    if not (0 <= m < n):
        raise ValueError(f"message m = {m} must satisfy 0 <= m < n = {n}")

    e = choose_public_exponent(phi, e_choice)
    d = mod_inverse(e, phi)  # unique smallest non-negative solution, see mod_inverse()

    # sanity check on the key pair itself
    assert (d * e) % phi == 1, "Generated key pair failed d*e mod phi == 1 check"

    c = pow(m, e, n)          # encryption: c = m^e mod n
    recovered_m = pow(c, d, n)  # decryption: m = c^d mod n

    result = {
        "p": p, "q": q, "n": n, "phi": phi,
        "e": e, "d": d, "m": m, "c": c, "recovered_m": recovered_m,
    }
    return result


def print_result(label: str, r: dict) -> None:
    print(f"--- {label} ---")
    print(f"  p              = {r['p']}")
    print(f"  q              = {r['q']}")
    print(f"  n = p*q        = {r['n']}")
    print(f"  phi(n)         = {r['phi']}")
    print(f"  e (public)     = {r['e']}")
    print(f"  d (private)    = {r['d']}")
    print(f"  m (plaintext)  = {r['m']}")
    print(f"  c = m^e mod n  = {r['c']}")
    print(f"  recovered m    = c^d mod n = {r['recovered_m']}")
    ok = r["recovered_m"] == r["m"]
    print(f"  CORRECT: recovered m == original m -> {ok}")
    if not ok:
        sys.exit(1)
    print()


def run_builtin_tests() -> None:
    # Test case (a): the worked example from the assignment.
    r_a = rsa_run(p=3, q=11, m=4, e_choice=3)
    print_result("Test case (a): p=3, q=11, e=3, m=4 (worked example)", r_a)

    # Test case (b): a different prime pair and message, chosen to
    # confirm the implementation generalizes beyond the toy example.
    r_b = rsa_run(p=17, q=23, m=10, e_choice=3)
    print_result("Test case (b): p=17, q=23, e=3, m=10", r_b)


# ------------------------------------------------------------------
# CLI
# ------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="RSA key generation, encryption, decryption demo.")
    parser.add_argument("--p", type=int, help="first prime")
    parser.add_argument("--q", type=int, help="second prime")
    parser.add_argument("--e", type=int, help="public exponent (optional; auto-chosen if omitted)")
    parser.add_argument("--m", type=int, help="plaintext message (integer)")
    args = parser.parse_args()

    if args.p is None and args.q is None and args.m is None:
        # No custom inputs given -> run the two required built-in test cases.
        run_builtin_tests()
        return

    if args.p is None or args.q is None or args.m is None:
        parser.error("--p, --q, and --m must all be provided together for a custom run "
                      "(or omit all CLI args to run the two built-in test cases).")

    r = rsa_run(p=args.p, q=args.q, m=args.m, e_choice=args.e)
    print_result(f"Custom run: p={args.p}, q={args.q}, e={r['e']}, m={args.m}", r)


if __name__ == "__main__":
    main()
