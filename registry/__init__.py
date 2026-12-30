"""OPEN-THYMUS antibody registry — the central hub of the global immune network.

Nodes POST signed antibodies; the registry verifies Ed25519 signatures,
deduplicates by content hash, tracks reputation via signed confirmations,
quarantines reported-bad entries, and serves ranked feeds back to the herd.
"""
