# engine/data

Only what the hook reads at run time ships here (read from the code, then confirmed by tracing every file opened over the 5,729 blind_v20 and blind_v31 commands and 946 tool-call events):

- `recache/re_cache.bin`: compiled-regex cache, derived data, ignored when it was built by another Python.
- `channels/unicode/confusables.txt`, `injection/unicode/confusables.txt`: Unicode confusables (licence beside them).
- `egress/bip39_english.txt`: the BIP-39 English word list.
- `pii/testcards/published_test_cards.tsv`: published payment-provider test card numbers.
- `secrets/issuers.json`, `secrets/derived/*`: issuer prefixes and word lists derived from the gitleaks rules (licence in `secrets/gitleaks/LICENSE`).
- `packages/malicious_snapshot.tsv`: the store's malicious table and nothing else (sorted by ecosystem and name; `python3 modules/packages.py --snapshot OUT` regenerates it from a store and `engine_tests/pkg_store_cold_test.py` checks the shipped file against one byte for byte). It answers known-malicious names and versions while the store is still being built.
- `packages/`: the public OSV malicious-package feeds, the official-installers list and the top-package name lists. The sqlite store built from them goes in your user cache folder (`$XDG_CACHE_HOME/agent-guard`, else `~/.cache/agent-guard`), never in this folder.

The source catalogues, the development sets and the build scripts stay in the development repository.
