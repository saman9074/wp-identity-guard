# Documentation — WP Identity Guard (Free)

Welcome to the public technical and security documentation for **WP Identity Guard (Free)**.

| Document | Description |
|---|---|
| [../README.md](../README.md) | Overview, installation, configuration (`K1`/`K2` keys), development setup & roadmap |
| [security-and-architecture.md](security-and-architecture.md) | Database schema, `libsodium` AEAD & HMAC contracts, `C1`/`I2` data minimization, `D14` binding invariants, capabilities & privacy architecture |
| [p02/P02-A-verification-domain.md](p02/P02-A-verification-domain.md) | Phase P02-A verification domain, state machine, provider contracts, evidence persistence (`wpig_verifications`), `P01-REV-001` binding closure & OTP policy |
| [p02/P02-B-secure-otp-engine.md](p02/P02-B-secure-otp-engine.md) | Phase P02-B secure OTP challenge repository (`wpig_otp_challenges`), service lifecycle, two-phase delivery boundary, advisory-lock rate limiting & concurrency tests |
| [p02/P02-C-provider-adapters.md](p02/P02-C-provider-adapters.md) | Phase P02-C provider adapters (`API.ir` & `Zohal` Shahkar, `API.ir` SMS OTP), hardened WordPress HTTPS transport, `K1`/`K2` credentials & P02-B security regressions |
| [releases/v0.1.0-alpha.1-release-readiness.md](releases/v0.1.0-alpha.1-release-readiness.md) | `v0.1.0-alpha.1` public alpha release scope, license verification, security audit, CI status & ZIP verification |
| [../SECURITY.md](../SECURITY.md) | Responsible private vulnerability disclosure policy |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Contributor guidelines, synthetic-data rules & quality gates |
| [../CHANGELOG.md](../CHANGELOG.md) | Versioned release history |
