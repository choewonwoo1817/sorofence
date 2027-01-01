"""GuardLint — static security analyzer for Stellar Soroban smart contracts.

GuardLint scans Rust contract sources for the vulnerability classes that show up
again and again in Soroban audits (missing authorization, arbitrary contract
calls, reinitialization, unchecked arithmetic, missing TTL extensions, panicking
unwraps, hardcoded secrets, ...). The default installation needs no third-party
runtime packages. The optional AST backend uses Tree-sitter.

Exit codes: 0 = clean at the configured failure threshold, 1 = findings at or
above the threshold, 2 = usage or input error.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
