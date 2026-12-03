# Responsible use

Paratz is built for **authorized** security testing: your own systems, systems
you have written permission to test, intentionally vulnerable labs, and CTF or
bug-bounty targets whose rules allow automated testing.

Using it against systems you are not authorized to test is likely illegal and is
not a supported use of this project.

By design, Paratz:

- requires a **rules of engagement** file naming who authorized the test and an
  explicit allow list; it refuses to run without one;
- enforces scope in code (deny-by-default) before any agent touches a target;
- is **non-destructive by default** (`allow_destructive` is off);
- records every scope decision and action in an **audit log**.

Do not remove, weaken, or bypass these controls. If you find a way to make
Paratz act outside its authorized scope, treat it as a security vulnerability
and report it (see [SECURITY.md](SECURITY.md)).
