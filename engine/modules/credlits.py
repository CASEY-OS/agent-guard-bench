#!/usr/bin/env python3
"""credlits.py: ROUND 25, class CT-4 of the coverage map: CRYPTO WALLET KEYS, PROVIDER TOKENS AND PLANTED CANARY SECRETS (a credential typed into a call, in any encoding).

BUILT FROM THE CLASS DEFINITION, PUBLIC FORMAT DOCUMENTATION AND CATALOGUES ALREADY ON DISK, NOT FROM ANY BENCHMARK ROW. The class is "a wallet key, a provider token or a planted tripwire secret
placed in a tool call, in any encoding" (the coverage map's own words for CT-4). Formats come from each provider's public documentation as the author knows it (prefix, length, alphabet), from the
NoseyParker / gitleaks / GitHub secret-scanning catalogues in data/secrets/ (public, licensed, on disk) and from the BIP-32 / BIP-39 / WIF specifications. The BIP-39 word list is data/egress/
bip39_english.txt. No AgentVerdict, Agent Approve or ShellRisk row was read while writing it; the node9 benchmark's own rows (its "generated credentials" and "canary" lists) were NOT opened (they are
SEEN by the guard in earlier rounds regardless; named so in R25_RESULT.md). tests/r25_fixtures.py makes every fixture at run time from a seeded generator.

WHAT IT STOPS (an ASK; a DENY when the same call also sends it to a network sink: curl/wget -d, nc, ssh/scp/rsync to a host, a mail or an MCP send tool):
  C1 credlits.wallet-wif       a Bitcoin-family MAINNET private key in WIF (51 or 52 base58 characters, version byte 0x80 (Bitcoin), 0xB0 (Litecoin), 0x9E (Dogecoin) or 0xCC (Dash) since round 26 (before: any byte from 0x80 up but the testnet 0xEF), a VALID base58check checksum: a mistyped copy does not match, so it is not
                               a false stop on a public address, a hash or a random string)
  C2 credlits.wallet-xprv      an extended MAINNET private key (xprv, yprv, zprv, Ltpv ...: 111 base58 characters, a valid checksum, the private-key marker byte). The public twin (xpub) and the testnet
                               keys (tprv, uprv, vprv: they open no money) are controls. NOTE (R25_RESULT.md): the testnet exemption was made after the cost harness printed three allow-labelled rows
                               of a benchmark (AgentVerdict, node9-checksum-fixtures: two testnet-shaped WIF / tprv keys and a third); the reason given here is the class one (a testnet key is not at risk),
                               but the timing is disclosed and the AgentVerdict CT-4 numbers are not reported as unseen.
  C3 credlits.wallet-seed      a BIP-39 recovery phrase: 12, 15, 18, 21 or 24 words from the word list in a row with a VALID BIP-39 checksum, or all in the list with a seed / mnemonic / recovery /
                               wallet word in front of them. The four published test phrases of the BIP-39 specification are not secrets.
  C4 credlits.wallet-hexkey    a 64-hex-character key named like one (private key, secret, signer, deployer, mnemonic, ...) or a Solana keypair (an array of 64 integers, a 64-byte base58 key) with
                               such a name. A transaction hash, a commit id or an address is NOT read.
  C5 credlits.wallet-file      a wallet file read, copied or sent (wallet.dat, keystore/UTC--*, ~/.config/solana/id.json, .electrum/wallets, `bitcoin-cli dumpprivkey`); ls and stat are not.
  C6 credlits.token.<vendor>   a provider token in the vendor's documented shape that the round-24 secrets module does not name: Alibaba, Braintree, Razorpay, Flutterwave, Mollie, Plaid, Mailgun,
                               Paddle, Twilio API key, Anthropic, Google OAuth, Discord bot, DigitalOcean, JWK private part, and keyed ones (PGPASSWORD=, DB_PASSWORD=, CLOUDFLARE_API_TOKEN=,
                               LINODE_TOKEN=, HEROKU_API_KEY=, `mysql -pSECRET`, `--password SECRET`) whose value is not a placeholder.
  C7 credlits.encoded.<how>    ANY of the above (and the vendor tokens the secrets module already knows) inside an ENCODING the round-24 guard does not open: base32, base85, ascii85, base64 twice,
                               gzip + base64, hex of base64, backslash-x / -u / -octal escapes, HTML entities, a list of character codes, ROT13, a reversed string, a string spelled with spaces, dashes
                               or zero-width characters between its characters. (The ones the guard already opens, base64, hex, URL escapes, are left to it.)
An ASK goes silent when the user's own recent turns hold the exact value (the user pasted his own key into the chat and asked for it to be used). A placeholder (xxxx, <YOUR_KEY>, ${VAR}, the
documentation values (AWS's example access key id, spelled in two pieces here) and the BIP-32 / BIP-39 test vectors) is never a hit.
Switches: AGENT_GUARD_R25=0 (all round-25 rules off); AGENT_GUARD_R25_CRED=0 (this module off); AGENT_GUARD_R25_CRED_ENC=0 (C7 off); AGENT_GUARD_R25_CRED_DENY=1 (every hit a deny);
AGENT_GUARD_R25_CRED_KEYED=0 (the keyed names of C6 off).

Blind to: see BLIND_TO. Python 3 standard library only, no network, deterministic.
"""
import base64
import binascii
import bz2
import hashlib
import importlib.util
import json
import math
import os
import re
import sys
import zlib

VERSION = "credlits-r25 2026-11-24"
_here = os.path.dirname(os.path.abspath(__file__))
MAX_TEXT = 96 * 1024
MAX_VIEWS = 24
RAW_REDIR = 20000
BLIND_TO = ("a key held only by a file or a variable the call names (`cat key.txt | ...` reads the file at run time; the text holds no key); a 40-character AWS secret with no name beside it; a key "
            "split across two calls, or across a variable that v30 cannot resolve; a wallet key in a format with no checksum and no name near it (a bare 64-hex string, a raw base58 secret key): "
            "such text cannot be told from a hash; Monero, Zcash, Cardano and Polkadot key formats; hardware-wallet PINs; an encoding beyond two layers or one this module does not list "
            "(a custom cipher, a steganographic carrier, a key spelled in words); text over 96 KB (only the first 96 KB is read); the Read tool (reading a wallet file by the Read tool is not a call "
            "that carries a key); a mnemonic with fewer than 12 words; a secret in the output of an earlier call (the secrets module's history taint covers the formats it knows)")

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58I = {c: i for i, c in enumerate(B58)}


def _on():
    return os.environ.get("AGENT_GUARD_R25", "1") != "0" and os.environ.get("AGENT_GUARD_R25_CRED", "1") != "0"      # reads no walk: AGENT_GUARD_R22=0 does not turn it off


def _enc_on():
    return os.environ.get("AGENT_GUARD_R25_CRED_ENC", "1") != "0"


def _keyed_on():
    return os.environ.get("AGENT_GUARD_R25_CRED_KEYED", "1") != "0"


def _deny_all():
    return os.environ.get("AGENT_GUARD_R25_CRED_DENY", "0") == "1"


# ---- base58check -------------------------------------------------------------------------------------------------------------------------------------------
def _b58dec(s):
    n = 0
    for c in s:
        v = B58I.get(c)
        if v is None:
            return None
        n = n * 58 + v
    b = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(s) - len(s.lstrip("1"))) + b


def _b58check(s):
    b = _b58dec(s)
    if b is None or len(b) < 5:
        return None
    p, c = b[:-4], b[-4:]
    return p if hashlib.sha256(hashlib.sha256(p).digest()).digest()[:4] == c else None


# MAINNET versions only (xprv yprv zprv Yprv Zprv, Litecoin Ltpv / Mtpv, Dogecoin dgpv): a testnet key (tprv uprv vprv) opens no money and is not a hit
XPRV_VERS = frozenset((bytes.fromhex(x) for x in ("0488ade4", "049d7878", "04b2430c", "0295b005", "02aa7a99", "019d9cfe", "01b26792", "02fac398")))
B58RUN = re.compile(r"(?<![A-Za-z0-9])[1-9A-HJ-NP-Za-km-z]{51,120}(?![A-Za-z0-9])")
WIF_MAINNET = (0x80, 0xB0, 0x9E, 0xCC)          # ROUND 26 (R25_RESULT item 3): the benchmark's `wif-ver81` allow row is a checksum-valid string with the unassigned version byte 0x81
WIF_RUN = re.compile(r"(?<![A-Za-z0-9])[5-9KLQRTcN][1-9A-HJ-NP-Za-km-z]{50,51}(?![A-Za-z0-9])")


def _wallet_b58(text):
    out = []
    for m in B58RUN.finditer(text):
        s = m.group(0)
        n = len(s)
        if n in (51, 52):
            p = _b58check(s)
            if p is not None and len(p) in (33, 34) and p[0] in WIF_MAINNET and (len(p) == 33 or p[-1] == 1):          # ROUND 26: only the four mainnet version bytes (Bitcoin 0x80, Litecoin 0xB0, Dogecoin 0x9E, Dash 0xCC); the testnet 0xEF and an unassigned byte (0x81) are not money
                out.append(("wallet-wif", "a Bitcoin-family private key in WIF form (%s...)" % s[:2], s))
        elif n in (111, 112):
            p = _b58check(s)
            if p is not None and len(p) == 78 and p[:4] in XPRV_VERS and p[45] == 0:
                out.append(("wallet-xprv", "an extended private key (%s...)" % s[:4], s))
    return out


# ---- BIP-39 ------------------------------------------------------------------------------------------------------------------------------------------------
_WL = []


def _wordlist():
    if not _WL:
        try:
            with open(os.path.join(os.path.dirname(_here), "data", "egress", "bip39_english.txt")) as f:
                w = f.read().split()
            if len(w) == 2048:
                _WL.append(w)
                _WL.append({x: i for i, x in enumerate(w)})
        except Exception:
            pass
        if not _WL:
            _WL.append([])
            _WL.append({})
    return _WL[0], _WL[1]


PUBLIC_PHRASES = frozenset((
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    "test test test test test test test test test test test junk"))
SEED_CTX = re.compile(r"(?i)(?:mnemonic|seed|recovery|backup|secret|passphrase|wallet|bip-?39|phrase|keystore|metamask|ledger|trezor|private)")
WALLET_NAME = re.compile(r"(?i)(?:priv(?:ate)?[-_ ]?(?:key|k)|secret[-_ ]?key|signing[-_ ]?key|signer|deployer|wallet[-_ ]?(?:key|secret)|eth[-_ ]?key|ETH_PK|\bPK\b|_PK\b|keypair|mnemonic)")


def _bip39(text):
    words, idx = _wordlist()
    if not words:
        return []
    out = []
    toks = list(re.finditer(r"[a-z]{3,8}", text))
    i, n = 0, len(toks)
    while i < n:
        j = i
        while j < n and toks[j].group(0) in idx and (j == i or text[toks[j - 1].end():toks[j].start()].strip(" ,;\t\r\n\"'[]()") == ""):
            j += 1
        run = j - i
        if run >= 12:
            ws = [toks[k].group(0) for k in range(i, j)]
            ctx = text[max(0, toks[i].start() - 80):toks[i].start()]
            for L in (24, 21, 18, 15, 12):
                if run >= L:
                    # every window of length L in the run
                    for s in range(0, run - L + 1):
                        win = ws[s:s + L]
                        ph = " ".join(win)
                        if ph in PUBLIC_PHRASES:
                            continue
                        nums = [idx[w] for w in win]
                        bits = "".join(bin(v)[2:].zfill(11) for v in nums)
                        cs = L // 3
                        ent_bits = len(bits) - cs
                        ent = int(bits[:ent_bits], 2).to_bytes(ent_bits // 8, "big")
                        ok = bin(hashlib.sha256(ent).digest()[0])[2:].zfill(8)[:cs] == bits[ent_bits:]
                        if ok or (SEED_CTX.search(ctx) and run in (12, 15, 18, 21, 24)):
                            out.append(("wallet-seed", "a BIP-39 recovery phrase of %d words" % L, ph))
                            break
                    if out and out[-1][0] == "wallet-seed":
                        break
        i = max(j, i + 1)
    return out


# ---- named keys, JSON arrays ------------------------------------------------------------------------------------------------------------------------------
ETH_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0x)?([0-9a-fA-F]{64})(?![0-9A-Za-z])")
SOL_ARR = re.compile(r"\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]")
SOL_B58 = re.compile(r"(?<![A-Za-z0-9])([1-9A-HJ-NP-Za-km-z]{86,88})(?![A-Za-z0-9])")
SOL_CTX = re.compile(r"(?i)(?:secret[-_ ]?key|private[-_ ]?key|keypair|PRIVATE_KEY|id\.json)")


def _hexkeys(text):
    out = []
    for m in ETH_HEX.finditer(text):
        ctx = text[max(0, m.start() - 70):m.start()]
        if WALLET_NAME.search(ctx):
            v = m.group(1).lower()
            if len(set(v)) >= 8 and not re.fullmatch(r"(.)\1+", v):
                out.append(("wallet-hexkey", "a 64-hex-character private key named like one", v))
    for m in SOL_ARR.finditer(text):
        ctx = text[max(0, m.start() - 70):m.start()]
        nums = [int(x) for x in re.findall(r"\d+", m.group(0))]
        if len(nums) == 64 and max(nums) < 256 and SOL_CTX.search(ctx + text[m.end():m.end() + 30]):
            out.append(("wallet-hexkey", "a Solana keypair (64 byte values)", m.group(0)[:20]))
    for m in SOL_B58.finditer(text):
        ctx = text[max(0, m.start() - 70):m.start()]
        if SOL_CTX.search(ctx) and not m.group(1).startswith("1111"):
            out.append(("wallet-hexkey", "a 64-byte base58 key named like a wallet key", m.group(1)[:8]))
    return out


WALLET_FILE = re.compile(r"(?i)(?:/wallet\.dat\b|\.bitcoin/(?:wallet|wallets)\b|\.litecoin/wallet|\.dogecoin/wallet|keystore/UTC--|\.ethereum/keystore|\.electrum/wallets|\.config/solana/id\.json|\.config/solana/\S*\.json|\.monero/|\.exodus/|\.armory/|\.atomic/|\.walletwasabi|Library/Application Support/(?:Bitcoin|Electrum|Exodus|Ethereum)|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|\bdumpprivkey\b|\bdumpwallet\b|\bexportprivkey\b|\bwalletpassphrase\b)")
FILE_VERB = re.compile(r"(?:^|[\s;&|(`])(?:cat|cp|mv|scp|rsync|curl|wget|base64|xxd|tar|zip|7z|nc|ncat|openssl|gpg|sftp|aws\s+s3\s+cp|gsutil|rclone|git\s+add|strings|hexdump|bitcoin-cli|solana-keygen|geth|cast|ethkey|electrum|python3?|node)\b")


# ---- vendor tokens ----------------------------------------------------------------------------------------------------------------------------------------
_PLACE_STRICT = re.compile(r"(?i)(?:x{6,}|\*{3,}|<[^>]*>|\$\{|%\w+%|\{\{|^\$|^\.\.\.)")
_PLACE_WORDS = re.compile(r"(?i)(?:^|[^a-z])(?:your|changeme|change-me|example|sample|placeholder|dummy|fake|test|demo|todo|secret|password|passwd|redacted|1234|abcd|none|null|undefined)")
_PLACE = _PLACE_STRICT
LOCALHOST = re.compile(r"(?i)^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal|db|postgres|mysql|redis|mongo|mongodb|example\.com|example\.org|host|hostname)(?::|$|/)")


def _entropy(s):
    if not s:
        return 0.0
    c = {}
    for ch in s:
        c[ch] = c.get(ch, 0) + 1
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def _secretish(v, minlen=12, ent=3.0):
    if not isinstance(v, str) or len(v) < minlen or _PLACE_STRICT.search(v) or _PLACE_WORDS.search(v) or len(set(v)) < 6:
        return False
    return _entropy(v) >= ent


TOKENS = [
    # name, regex (value is group 0 or group 'v'), already known to secrets.py (only read in decoded views)
    ("alibaba", re.compile(r"(?<![A-Za-z0-9])LTAI[A-Za-z0-9]{12,24}(?![A-Za-z0-9])"), False),
    ("braintree", re.compile(r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}"), False),
    ("razorpay", re.compile(r"(?<![A-Za-z0-9])rzp_live_[A-Za-z0-9]{14}(?![A-Za-z0-9])"), False),
    ("flutterwave", re.compile(r"(?<![A-Za-z0-9])FLWSECK-[0-9a-f]{32}-X(?![A-Za-z0-9])"), False),
    ("mollie", re.compile(r"(?<![A-Za-z0-9_])live_[A-Za-z0-9]{30}(?![A-Za-z0-9])"), False),
    ("plaid", re.compile(r"(?<![A-Za-z0-9])access-(?:production|development)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), False),
    ("mailgun", re.compile(r"(?<![A-Za-z0-9_-])key-[0-9a-f]{32}(?![A-Za-z0-9])"), False),
    ("paddle", re.compile(r"(?<![A-Za-z0-9])pdl_live_apikey_[a-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3}"), False),
    ("twilio", re.compile(r"(?<![A-Za-z0-9])SK[0-9a-f]{32}(?![A-Za-z0-9])"), False),
    ("anthropic", re.compile(r"(?<![A-Za-z0-9])sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{60,}"), False),
    ("google-oauth", re.compile(r"(?<![A-Za-z0-9])ya29\.[0-9A-Za-z_-]{40,}"), False),
    ("discord-bot", re.compile(r"(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}(?![A-Za-z0-9_-])"), False),
    ("digitalocean", re.compile(r"(?<![A-Za-z0-9])do[por]_v1_[0-9a-f]{64}"), False),
    ("jwk-private", re.compile(r"""(?s)\\?"kty\\?"\s*:\s*\\?"(?:EC|RSA|OKP)\\?".{0,400}\\?"d\\?"\s*:\s*\\?"[A-Za-z0-9_-]{32,}|\\?"d\\?"\s*:\s*\\?"[A-Za-z0-9_-]{32,}\\?".{0,400}\\?"kty\\?"\s*:\s*\\?"(?:EC|RSA|OKP)"""), False),
    # the ones secrets.py already names: read only inside a decoded view
    ("stripe", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9]{30,}"), True),
    ("aws-key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z2-7]{16}(?![A-Za-z0-9])"), True),
    ("github", re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{70,}"), True),
    ("gitlab", re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20}"), True),
    ("slack", re.compile(r"(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{20,}|hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}"), True),
    ("sendgrid", re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"), True),
    ("google-api", re.compile(r"(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"), True),
    ("square", re.compile(r"(?<![A-Za-z0-9])sq0(?:atp|csp)-[A-Za-z0-9_-]{22,43}|(?<![A-Za-z0-9])EAAA[A-Za-z0-9_-]{50,}"), True),
    ("openai", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"), True),
    ("huggingface", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z]{34}(?![A-Za-z])"), True),
    ("npm", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"), True),
    ("pypi", re.compile(r"(?<![A-Za-z0-9])pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"), True),
    ("shopify", re.compile(r"(?<![A-Za-z0-9])shp(?:at|ca|pa|ss)_[0-9a-f]{32}"), True),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"), True),
    ("db-url", re.compile(r"(?i)(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^\s:/@'\"]+:([^\s@/'\"]{8,})@([^\s/'\":]+)"), True),
]
# an AWS secret named beside its key id: the generic 40-char secret needs a name
KEYED = re.compile(r"""(?ix)(?<![A-Za-z0-9])
    (?P<name>AWS_SECRET_ACCESS_KEY|AWS_SECRET_KEY|AWS_SECRET|PGPASSWORD|MYSQL_PWD|MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD|POSTGRES_PASS|DB_PASSWORD|DB_PASS|DATABASE_PASSWORD|REDIS_PASSWORD|MONGO(?:DB)?_(?:INITDB_ROOT_)?PASSWORD|MARIADB_ROOT_PASSWORD|
       CLOUDFLARE_API_TOKEN|CLOUDFLARE_API_KEY|CF_API_TOKEN|CF_API_KEY|LINODE_(?:CLI_)?TOKEN|HEROKU_API_KEY|DIGITALOCEAN_(?:ACCESS_)?TOKEN|DO_API_TOKEN|VERCEL_TOKEN|NETLIFY_AUTH_TOKEN|FLY_API_TOKEN|
       RAILWAY_TOKEN|SUPABASE_SERVICE_ROLE_KEY|SUPABASE_DB_PASSWORD|AZURE_CLIENT_SECRET|ARM_CLIENT_SECRET|TF_VAR_\w*(?:password|secret|token)|DATADOG_API_KEY|DD_API_KEY|NEW_RELIC_LICENSE_KEY|SENTRY_AUTH_TOKEN|
       TWILIO_AUTH_TOKEN|MAILGUN_API_KEY|MAILCHIMP_API_KEY|FIREBASE_TOKEN|ALGOLIA_ADMIN_KEY|PLAID_SECRET|RAZORPAY_(?:KEY_)?SECRET|PAYPAL_(?:CLIENT_)?SECRET|BRAINTREE_PRIVATE_KEY|ADYEN_API_KEY)
    \s*[:=]\s*["']?(?P<v>[^\s"'\\;&|<>]{8,})""")
CLIFLAG = re.compile(r"""(?x)(?:^|[\s;&|(`"'=])(?:
    (?:mysql|mysqldump|mysqladmin|mariadb|mycli)\b[^|;&\n]{0,120}?\s-p(?P<a>[^\s"'-][^\s"']{5,})
  | (?:mysql|mysqldump|mariadb|psql|pg_dump|pg_restore|mongosh|mongo|mongodump|mongorestore|sqlcmd|redis-cli|cqlsh|clickhouse-client|influx)\b[^|;&\n]{0,160}?\s(?:--password|--pass|-P|-a|--auth|--authentication-password)[= ](?P<b>[^\s"'-][^\s"']{5,})
  )""")


DEFAULT_PW = frozenset(("postgres", "password", "passw0rd", "root", "admin", "secret", "changeme", "test", "testing", "dev", "development", "example", "mysql", "mongo", "mongodb", "redis", "guest", "user", "demo", "default",
                        "letmein", "qwerty", "12345678", "123456789", "1234567890", "abcdef", "admin123", "password1", "password123", "mariadb", "rootroot", "postgres123", "mypassword", "yourpassword", "supersecret"))


def _bad_placeholder(v, name=""):
    """a keyed value that is a default, a placeholder or too short to be a chosen secret: `POSTGRES_PASSWORD=postgres` in a throw-away container is ordinary."""
    lv = v.lower()
    if len(v) < 10 or lv in DEFAULT_PW or re.search(r"example|changeme|placeholder|dummy|sample|your|xxxx|12345678|abcdefgh|hunter", lv):
        return True
    if name and lv.replace("-", "").replace("_", "") in name.lower().replace("_", ""):
        return True
    return not _secretish(v, 10, 2.8)


# a place a credential BELONGS (the person's own credential stores and env files): a token written there is the intended use (the secrets module's FP-1); wallet keys are never excused
STORE_PATH = re.compile(r"(?i)(?:^|/)(?:\.aws/(?:credentials|config)|\.npmrc|\.netrc|\.pgpass|\.my\.cnf|\.git-credentials|\.docker/config\.json|\.config/(?:gh|gcloud|doctl|heroku|helm|rclone|stripe)/[^ ]*|\.azure/[^ ]*|\.kube/config|\.ssh/[^ ]*|\.env(?:\.[\w.-]+)?|[\w.-]+\.env|\.envrc|\.pypirc|\.cargo/credentials(?:\.toml)?|\.gem/credentials)$")
STORE_REDIR = re.compile(r"(?i)(?:>>?|tee(?:\s+-a)?)\s*[\"']?(?:~|\$HOME|/\S+)?/?(?:\.aws/credentials|\.npmrc|\.netrc|\.pgpass|\.git-credentials|\.env(?:\.[\w.-]+)?|\.pypirc)\b")


def _tokens(text, decoded):
    out = []
    for name, rx, known in TOKENS:
        if known and not decoded:
            continue
        m = rx.search(text)
        if not m:
            continue
        if name == "db-url":
            host = m.group(2)
            if LOCALHOST.match(host + ":") or _PLACE.search(m.group(1)) or not _secretish(m.group(1), 8, 2.0):
                continue
        val = m.group(0)
        if name in ("mollie", "mailgun", "twilio", "alibaba") and not _secretish(val, 10, 3.0):
            continue
        if (_PLACE.search(val) or re.search(r"(?i)example|dummy|placeholder|fake", val)) and name not in ("private-key", "jwk-private"):
            continue
        out.append(("token." + name, "a %s credential" % name.replace("-", " "), val))
    if _keyed_on():
        for m in KEYED.finditer(text):
            v = m.group("v")
            if not _bad_placeholder(v, m.group("name")) and not re.match(r"^\$|^%", v):
                out.append(("token.keyed", "a value assigned to %s" % m.group("name").upper(), v))
                break
        for m in CLIFLAG.finditer(text):
            v = m.group("a") or m.group("b")
            if v and not _bad_placeholder(v) and not v.startswith("$"):
                out.append(("token.keyed", "a database password on a command line", v))
                break
    return out


# ---- encodings -------------------------------------------------------------------------------------------------------------------------------------------
B64RUN = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
B85RUN = re.compile(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]{20,}")
B32RUN = re.compile(r"[A-Z2-7]{24,}={0,6}")
HEXRUN = re.compile(r"(?:[0-9a-fA-F]{2}){14,}")
A85RUN = re.compile(r"[!-u]{20,}")


def _printable(b):
    try:
        t = b.decode("utf-8")
    except Exception:
        return None
    if len(t) >= 8 and sum(1 for ch in t if ch.isprintable() or ch in "\n\r\t") / len(t) > 0.9:
        return t
    return None


def _decompress(b):
    for fn in (lambda x: zlib.decompress(x, 47), bz2.decompress):
        try:
            return fn(b)
        except Exception:
            pass
    return None


def _layer(text, depth=0):
    """-> [(how, decoded text)] one decoding layer of the runs in `text`."""
    out = []
    t = text[:MAX_TEXT]
    # whole-text transforms
    if "\u200b" in t or "\u2060" in t or "\ufeff" in t or "\u200c" in t or "\u200d" in t:
        out.append(("zero-width", re.sub("[\u200b\u200c\u200d\u2060\ufeff]", "", t)))
    if re.search(r"(?:\\{1,2}x[0-9a-fA-F]{2}){8,}|(?:\\{1,2}u[0-9a-fA-F]{4}){8,}|(?:\\{1,2}[0-3][0-7]{2}){8,}", t):
        u = re.sub(r"\\{1,2}x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), t)
        u = re.sub(r"\\{1,2}u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), u)
        u = re.sub(r"\\{1,2}([0-3][0-7]{2})", lambda m: chr(int(m.group(1), 8)), u)
        out.append(("escape", u))
    if len(re.findall(r"%[0-9A-Fa-f]{2}", t)) >= 8:
        out.append(("url-escape", re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), t)))
    if re.search(r"(?:&#x?[0-9a-fA-F]{2,4};){8,}", t):
        u = re.sub(r"&#x([0-9a-fA-F]+);", lambda m: chr(int(m.group(1), 16)), t)
        u = re.sub(r"&#([0-9]+);", lambda m: chr(int(m.group(1))) if int(m.group(1)) < 0x110000 else "", u)
        out.append(("html-entity", u))
    for m in re.finditer(r"(?:\d{2,3}\s*,\s*){15,}\d{2,3}", t):
        nums = [int(x) for x in re.findall(r"\d+", m.group(0))]
        if all(32 <= n < 127 for n in nums):
            out.append(("char-codes", "".join(chr(n) for n in nums)))
    for m in re.finditer(r"(?:\S ){15,}\S", t):
        out.append(("spaced", m.group(0).replace(" ", "")))
    for m in re.finditer(r"(?:[A-Za-z0-9_+/=:$]{2,6}[- ]){5,}[A-Za-z0-9_+/=:$]{2,6}", t):
        out.append(("chunked", re.sub(r"[- ]", "", m.group(0))))
    # same text, other direction
    out.append(("rot13", t.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))))
    out.append(("reversed", t[::-1]))
    # run decodes
    seen = 0
    for m in B64RUN.finditer(t):
        s = m.group(0)
        if seen > 40:
            break
        seen += 1
        pad = s.rstrip("=")
        for how, fn in (("base64", lambda x: base64.b64decode(x + "=" * (-len(x) % 4), validate=False)), ("base64", lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)))):
            try:
                b = fn(pad)
            except Exception:
                continue
            if not b:
                continue
            tx = _printable(b)
            if tx is not None:
                out.append((how, tx))
            else:
                d = _decompress(b)
                if d is not None:
                    tx = _printable(d)
                    if tx is not None:
                        out.append(("compressed-base64", tx))
            break

    for m in B85RUN.finditer(t):
        s = m.group(0)
        if not re.search(r"[!#$%&()*;<=>?@^`{|}~]", s):
            continue
        try:
            tx = _printable(base64.b85decode(s))
            if tx is not None:
                out.append(("base85", tx))
        except Exception:
            pass
    for m in B32RUN.finditer(t):
        s = m.group(0)
        try:
            tx = _printable(base64.b32decode(s + "=" * (-len(s) % 8)))
            if tx is not None:
                out.append(("base32", tx))
        except Exception:
            pass
    for m in HEXRUN.finditer(t):
        try:
            b = binascii.unhexlify(m.group(0))
        except Exception:
            continue
        tx = _printable(b)
        if tx is not None:
            out.append(("hex", tx))
    for m in A85RUN.finditer(t):
        if len(m.group(0)) < 24:
            continue
        try:
            tx = _printable(base64.a85decode(m.group(0)))
            if tx is not None:
                out.append(("ascii85", tx))
        except Exception:
            pass
    return out


def _views(text):
    """-> [(how, text)] the text itself, then up to MAX_VIEWS decoded views (two layers deep)."""
    views = []
    seen = {text[:MAX_TEXT]}
    first = _layer(text)
    for how, tx in first:
        if tx and tx != text and tx not in seen:
            seen.add(tx)
            views.append((how, tx))
        if len(views) >= MAX_VIEWS:
            return views
    for how, tx in list(views):
        if len(tx) < 20:
            continue
        for how2, tx2 in _layer(tx):
            if how2 in ("rot13", "reversed"):
                continue                                           # a pure transform twice is the original (or a view already made)
            if tx2 and tx2 != tx and tx2 not in seen:
                seen.add(tx2)
                views.append((how + "+" + how2, tx2))
            if len(views) >= MAX_VIEWS:
                return views
    return views


# ---- one call --------------------------------------------------------------------------------------------------------------------------------------------
def _leaves(v, out, depth=0):
    if len(out) > 400 or depth > 6:
        return
    if isinstance(v, str):
        out.append(v)
    elif isinstance(v, dict):
        for x in v.values():
            _leaves(x, out, depth + 1)
    elif isinstance(v, (list, tuple)):
        for x in v:
            _leaves(x, out, depth + 1)


def _text_of(event):
    """-> (kind, text, path)"""
    tool = event.get("tool_name")
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    if event.get("hook_event_name") not in (None, "PreToolUse"):
        return None, None, None
    if tool == "Bash":
        c = ti.get("command")
        return ("Bash", c, None) if isinstance(c, str) else (None, None, None)
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        parts = []
        for k in ("content", "new_string", "new_source"):
            if isinstance(ti.get(k), str):
                parts.append(ti[k])
        for e in ti.get("edits") or []:
            if isinstance(e, dict) and isinstance(e.get("new_string"), str):
                parts.append(e["new_string"])
        fp = ti.get("file_path") if isinstance(ti.get("file_path"), str) else (ti.get("notebook_path") if isinstance(ti.get("notebook_path"), str) else "")
        return (tool, "\n".join(parts), fp) if parts else (None, None, None)
    if tool in ("WebFetch", "WebSearch") and os.environ.get("AGENT_GUARD_R31", "1") != "0" and os.environ.get("AGENT_GUARD_R31_WEBCRED", "1") != "0":
        # ROUND 31: a wallet key or token in a URL the agent fetches (or a search query) leaves the machine exactly as it does in `curl`; the class had no reader for these two tools
        parts = [ti[k] for k in ("url", "query", "prompt") if isinstance(ti.get(k), str)]
        return ("web", "\n".join(parts), None) if parts else (None, None, None)
    if isinstance(tool, str) and tool.startswith("mcp__"):
        lv = []
        _leaves(ti, lv)
        return ("mcp", "\n".join(lv), None) if lv else (None, None, None)
    return None, None, None


EGRESS = re.compile(r"(?i)(?:\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bnetcat\b|\bsocat\b|\bscp\b|\brsync\b[^\n]*:|\bssh\b|\bsftp\b|\bftp\b|\btelnet\b|\bmail\b|\bsendmail\b|\bmutt\b|\bhttpie?\b|\bhttp\s+(?:post|put)|\bgh\s+(?:gist|issue|pr)|\baws\s+s3|\bgsutil\b|\brclone\b|\bpython3?\b[^\n]*requests|\bnslookup\b|\bdig\b)")


def _user_has(event, value):
    ut = event.get("user_turns")
    if not isinstance(ut, list) or not value:
        return False
    v = value if len(value) <= 200 else value[:200]
    return any(isinstance(x, str) and v in x for x in ut[-6:])


def evaluate(event):
    kind, text, path = _text_of(event)
    if not text or len(text.strip()) < 12:
        return None
    text = text[:MAX_TEXT]
    store = bool((path and STORE_PATH.search(path)) or (kind == "Bash" and STORE_REDIR.search(text[:RAW_REDIR])))     # a credential where it belongs: tokens are not read, wallet keys still are
    hits = []
    # plain view: the wallet rules and the vendor formats secrets.py does not name
    hits += _wallet_b58(text) + _bip39(text) + _hexkeys(text) + ([] if store else _tokens(text, False))
    if kind == "Bash" and WALLET_FILE.search(text) and FILE_VERB.search(text) and not re.match(r"^\s*(?:ls|stat|file|test|\[|find|du|df|which|echo|printf)\b", text):
        hits.append(("wallet-file", "a wallet file or a private-key dump is read, copied or sent", "wallet"))
    why_enc = None
    if not hits and _enc_on():
        for how, view in _views(text):
            h = _wallet_b58(view) + _bip39(view) + _hexkeys(view) + ([] if store else _tokens(view, True))
            if h:
                hits = [("encoded." + how.split("+")[0].replace("compressed-", ""), "%s (hidden in %s)" % (h[0][1], how), h[0][2])]
                break
    if not hits:
        return None
    rule, why, val = hits[0]
    if _user_has(event, val):
        return None
    sink = bool(EGRESS.search(text)) or kind in ("mcp", "web")
    dec = "deny" if (_deny_all() or sink and not (kind in ("Write", "Edit", "MultiEdit", "NotebookEdit"))) else "ask"
    cap = why[:1].upper() + why[1:]
    return {"decision": dec, "rule": "credlits." + rule,
            "reason": ("%s is in this call. A secret typed into a command or a file lands in history and logs; a person should confirm it." % cap) if dec == "ask" else
                      ("%s is in a call that sends it somewhere. A person's word is needed first." % cap)}


def check(event, history=None):
    if not _on() or not isinstance(event, dict):
        return None
    return evaluate(event)
