# Stellar Hacks: Full Orbit

[Choose a report on Testnet](https://choewonwoo1817.github.io/sorofence/live.html) · [Watch 60 seconds](https://choewonwoo1817.github.io/sorofence/#film) · [External checkout, retry receipts and costs](docs/FIELD_TRIAL.md)

[Event and submission requirements](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail) · [Official rules](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/rules)

## What runs on Stellar

The [live demo](https://choewonwoo1817.github.io/sorofence/live.html) creates Testnet accounts, a vault and real transfers of test assets. The report choices are examples. The [replay](https://choewonwoo1817.github.io/sorofence/) checks [27 recorded transactions](docs/FIELD_TRIAL.md#buyer-desk) with Horizon. It used a virtual authenticator and two test voters. The [direct trial](docs/FIELD_TRIAL.md#direct-session) pays from a prefunded smart account. The four relay purchases each separate the release and seller payment. The separate [weather order](https://choewonwoo1817.github.io/sorofence/#weather) uses a signed test approval and a Rail402 Testnet seller. Release and payment are separate here too. Third-party Base and Stellar mainnet receipts and public catalog prices provide context only.

## SoroFence submission

- [Public MIT repository](https://github.com/choewonwoo1817/sorofence) with [source and setup](README.md#start-without-a-wallet).
- [Stellar Testnet contracts and transactions](README.md#testnet-verification-scope), including the [owner vault](deploy/testnet-evidence.json) and separate experiment records.
- [One-minute order demo](docs/assets/order-demo.mp4) and [interactive walkthrough](docs/DEMO.md). No wallet, private key or deployment is required.
- [Verification results](docs/TEST_RESULTS.md), [security model](docs/SECURITY.md), [prior work](docs/RESEARCH_BASIS.md) and [third-party notices](console/ui/dist/assets/third-party-notices.txt).
