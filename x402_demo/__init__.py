"""SoroFence x402 merchant and settlement verifier for Stellar Testnet.

The buyer sends a transaction hash. By default, the merchant checks the
vault's ``spend`` or ``spend_with_capability`` events through Soroban RPC.
An order-bound challenge requires a matching capability event. Other
challenges can accept a direct token transfer when that mode is enabled.
The merchant records each redemption to prevent reuse of the same proof.
"""

__version__ = "1.0.0"
