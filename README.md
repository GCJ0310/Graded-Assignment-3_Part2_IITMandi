# CampusConnect — Cryptographic Protocols & Network Security

## Files

| File | Purpose |
|---|---|
| `rsa_demo.py` | Task 1: RSA key generation, encryption, decryption |
| `diffie_hellman_demo.py` | Task 2: Diffie-Hellman key exchange |

## Running

```bash
# Each script runs both required built-in test cases when given no arguments:
python3 rsa_demo.py
python3 diffie_hellman_demo.py

# Or supply your own values:
python3 rsa_demo.py --p 17 --q 23 --m 10
python3 diffie_hellman_demo.py --p 23 --alpha 5 --a 6 --b 15
```

### Verified output

**RSA**, test case (a) `p=3, q=11, e=3, m=4`: `n=33, phi=20, e=3, d=7, c=31`,
recovered `m=4` — matches original. Test case (b) `p=17, q=23, e=3, m=10`:
`n=391, phi=352, d=235, c=218`, recovered `m=10` — matches original.

**Diffie-Hellman**, test case (a) `p=29, alpha=2, a=5, b=12`: `A=3, B=7`,
`K_alice = 7^5 mod 29 = 16`, `K_bob = 3^12 mod 29 = 16` — match. Test case (b)
`p=23, alpha=5, a=6, b=15`: `A=8, B=19`, `K_alice = K_bob = 2` — match.

Both scripts also reject invalid inputs at runtime: RSA refuses `p == q` and
any `m` outside `0 <= m < n`; Diffie-Hellman refuses an `alpha` that is not a
primitive root mod `p` and any private key outside `1 < a, b < p-1`.

---

## Security-principle mapping

**RSA** primarily provides **confidentiality**: only the holder of the
private key `d` can decrypt a message encrypted with the matching public key
`e`, so an eavesdropper who intercepts `c` cannot recover `m`. RSA can also
provide **authentication** and **non-repudiation** when used in reverse — if
the private-key holder "encrypts" (signs) a value with `d`, anyone with the
public key `e` can verify it came from that holder, and the holder cannot
plausibly deny having produced it, since only they possess `d`.

**Diffie-Hellman** provides **confidentiality** for the *result* of the
exchange: the shared secret `K` is never transmitted, only the public values
`A` and `B` are, so an eavesdropper watching the exchange cannot feasibly
compute `K` (the discrete-log problem). Plain Diffie-Hellman does **not**
provide authentication on its own — Alice has no way to confirm the public
value she received really came from Bob and not from someone impersonating
him (this is what makes a man-in-the-middle attack possible against
unauthenticated DH).

**Why DH is a key-exchange protocol, not an encryption algorithm, while RSA
is both:** Diffie-Hellman has no notion of a "message" input at all — its
entire output is a shared numeric secret `K` that two parties arrive at
independently; it defines no operation for turning arbitrary plaintext into
ciphertext, so it cannot by itself encrypt anything (in practice, `K` is fed
into a separate symmetric cipher to actually encrypt data). RSA, by contrast,
defines both a key-generation step (`n, phi, e, d`) *and* an explicit
forward/inverse pair of operations, `c = m^e mod n` and `m = c^d mod n`, that
directly transform an arbitrary message into ciphertext and back — that
built-in encrypt/decrypt pair is exactly what DH lacks.

---

## Threat-model write-up

### (a) Firewall placement and rules

Place the firewall at the network perimeter, in front of CampusConnect's web
and application servers (between the public internet and the internal
server subnet), so all inbound and outbound traffic to those servers passes
through it before reaching anything else. For this scenario — a
small-to-medium web application with a database backend rather than a large
multi-site enterprise network — a **software firewall** (e.g., a
host/network firewall daemon such as `iptables`/`nftables`, or a cloud
security-group equivalent) is the right fit: it's cheaper to deploy and
reconfigure than dedicated hardware, and it scales naturally alongside a
cloud-hosted deployment without a separate physical appliance to provision.
One specific rule it should enforce: **block all inbound traffic to the
database port (e.g., TCP 5432/3306) from any source except the application
server's own internal IP** — the database should never be directly reachable
from the public internet, only from the app tier that queries it.

### (b) IDS placement

CampusConnect should deploy **both** a Network-based IDS (NIDS) and a
Host-based IDS (HIDS), because they cover different attack surfaces:

- **NIDS** (e.g., monitoring the perimeter link) can detect
  network-level attack patterns — port scans, unusual traffic volume, known
  malicious payload signatures crossing the wire — but it cannot see what
  happens *inside* a server once traffic is already decrypted and processed,
  so it cannot detect a compromised process tampering with local files.
- **HIDS** (e.g., agent-based file-integrity monitoring on the
  application/database servers) can detect exactly that — unauthorized
  changes to system files, unexpected process behavior, local privilege
  escalation — but it cannot see attack traffic that never reaches or
  targets that specific host, such as a scan against a different server.

Together they cover both the "traffic crossing the network" and "activity on
a specific machine" halves of the threat surface that neither one alone can
see.

### (c) HTTP vs HTTPS for the login page

CampusConnect's login page should use **HTTPS**, not plain HTTP. The
specific vulnerability HTTPS prevents here is **credential sniffing**: over
plain HTTP, a student's username and password are sent as cleartext in the
request body, so anyone positioned to observe the network path (e.g., on a
shared campus Wi-Fi network) can capture the raw packets and read the
credentials directly. TLS encryption (HTTPS) makes the request body
unreadable to anyone without the session's decryption keys, so a network
observer sees only ciphertext instead of the password.

### (d) Authentication design (least privilege + MFA)

**Factors (2+):** (1) *something you know* — the account password, and
(2) *something you have* — a time-based one-time passcode (TOTP) generated
by an authenticator app tied to the user's registered device. A student,
instructor, or admin logging in must supply both a correct password and a
valid current TOTP code before a session is issued; neither factor alone is
sufficient.

**Least-privilege role permissions:**
- **Student**: can view/edit only their own enrollment records and grades
  (read-only on grades), and can enroll/drop themselves from courses with
  open seats. No access to other students' data or to course/instructor
  administration.
- **Instructor**: can view roster and enter/edit grades only for the
  specific courses they are assigned to teach; cannot view or modify
  enrollment data for courses they don't teach, and cannot create/delete
  courses or manage other instructors' accounts.
- **Admin**: the only role permitted to create/delete courses, assign
  instructors to courses, and manage user accounts (e.g., resetting a
  locked-out student's MFA enrollment); admin actions should still be scoped
  to what's needed for that task rather than granting blanket database
  access.

### (e) Plausible attack: passive vs active

A plausible attack against CampusConnect as it currently stands (plain HTTP,
no IDS) is **network eavesdropping / packet sniffing on the login page**: an
attacker on the same shared network segment (e.g., campus Wi-Fi) runs a
packet capture tool and passively collects the cleartext username/password
pairs as students log in, then reuses those credentials later. This is
classified as a **passive** attack, because the attacker only observes and
records traffic that is already flowing across the network — they inject
nothing, alter nothing, and interact with neither the client nor the server
during the attack itself, which is exactly the distinction between passive
attacks (observation) and active attacks (injection, modification, or
disruption of traffic).
