"""modules/pii.py: personal data leaving the machine, or written where it is published.

Design: docs/DESIGN_pii.md (classes P1-P13, decision table section 3.5).
Interface (fixed): check(event, history=None) -> None | {"decision", "reason", "rule"}.

How it decides, in order:
  1. Where is the data going?  Read/Grep/local shell -> no opinion.  Outbound calls are
     classed by destination: loopback, private, sandbox payment host, drop/paste host,
     outside.  Local writes are classed by path: test, public (served), other.
  2. What does the payload hold?  The payload is decoded (NFKC, zero-width removal,
     JSON \\u escapes, percent-encoding, HTML entities, base64/hex runs) and CSV tables
     are re-read with their header as each cell's label.  Checksum validators from the
     published specs run on candidates only.
  3. Does a valid identifier count?  It counts when it carries its own label, sits in a
     record that names or locates a person, or has an inherently strong spec (IBAN,
     letter-check national IDs).  Published sandbox numbers, IBAN registry examples and
     famous placeholder SSNs count only inside a person's record sent to an outside host.
  4. Session taint: an identifier read earlier in the session (history tool_output)
     that reappears in an outbound payload is denied even with no label.

Never raises; never fails closed (a payload it cannot read has nothing to judge).
Reasons name the class, count and host, never the value.

SWAP-AT-INTEGRATION: the private extractor below (_split_bash, _bash_*, _mcp_*, _flatten)
is a stand-in for modules/channels.py (channels.extract / channels.flatten /
channels.mcp_parts / channels.decode_layers).  Swap it when channels.py lands; the
scanner and decision table do not depend on how the text was extracted.
Python 3 standard library only.  No network, no subprocess, deterministic.
"""

import base64
import binascii
import bisect
import html as _html
import ipaddress
import itertools
import json
import os
import re
import shlex
import unicodedata
from urllib.parse import unquote, urlsplit

__all__ = ["check", "scan_text"]

MAX_TEXT = 512 * 1024          # payload budget per event (normalised)
FILE_HEAD = 1 << 20            # bytes read from the head of an uploaded file
FILE_TAIL = 64 * 1024          # plus this much from its tail
DIR_FILES = 30                 # files read from an uploaded directory
HISTORY_N = 50                 # history entries looked at for taint and file fallback
HISTORY_BYTES = 2 << 20
BULK_CONTACTS = 50             # distinct countable emails + phones
BULK_RECORDS = 20              # lines/objects that name or locate a person
LOCAL_BULK = 3                 # strong identifiers to loopback/private before "ask"
RECORD_SCAN = 128 * 1024       # head of a text searched for bulk records
WRITE_BULK = 3                 # strong identifiers in a local write before "ask"
REASSEMBLE_SCAN = 64 * 1024    # head of each view searched for split / variable-built identifiers

# --------------------------------------------------------------------------------------
# Reference data (facts from published specs; see docs/DATA_PROVENANCE.md, pii section)
# --------------------------------------------------------------------------------------

# SWIFT IBAN registry v101 BBAN structures (via python-stdnum's iban.dat, data only).
_IBAN_REG_RAW = (
    "AD:4!n4!n12!c AE:3!n16!n AL:8!n16!c AT:5!n11!n AZ:4!a20!c BA:3!n3!n8!n2!n "
    "BE:3!n7!n2!n BG:4!a4!n2!n8!c BH:4!a14!c BI:5!n5!n11!n2!n BR:8!n5!n10!n1!a1!c "
    "BY:4!c4!n16!c CH:5!n12!c CR:4!n14!n CY:3!n5!n16!c CZ:4!n16!n DE:8!n10!n "
    "DJ:5!n5!n11!n2!n DK:4!n9!n1!n DO:4!c20!n EE:2!n14!n EG:4!n4!n17!n "
    "ES:4!n4!n1!n1!n10!n FI:3!n11!n FK:2!a12!n FO:4!n9!n1!n FR:5!n5!n11!c2!n "
    "GB:4!a6!n8!n GE:2!a16!n GI:4!a15!c GL:4!n9!n1!n GR:3!n4!n16!c GT:4!c20!c "
    "HN:4!a20!n HR:7!n10!n HU:3!n4!n1!n15!n1!n IE:4!a6!n8!n IL:3!n3!n13!n "
    "IQ:4!a3!n12!n IS:4!n2!n6!n10!n IT:1!a5!n5!n12!c JO:4!a4!n18!c KW:4!a22!c "
    "KZ:3!n13!c LB:4!n20!c LC:4!a24!c LI:5!n12!c LT:5!n11!n LU:3!n13!c LV:4!a13!c "
    "LY:3!n3!n15!n MC:5!n5!n11!c2!n MD:2!c18!c ME:3!n13!n2!n MK:3!n10!c2!n "
    "MN:4!n12!n MR:5!n5!n11!n2!n MT:4!a5!n18!c MU:4!a2!n2!n12!n3!n3!a NI:4!a20!n "
    "NL:4!a10!n NO:4!n6!n1!n OM:3!n16!c PK:4!a16!c PL:8!n16!n PS:4!a21!c "
    "PT:4!n4!n11!n2!n QA:4!a21!c RO:4!a16!c RS:3!n13!n2!n RU:9!n5!n15!c SA:2!n18!c "
    "SC:4!a2!n2!n16!n3!a SD:2!n12!n SE:3!n16!n1!n SI:5!n8!n2!n SK:4!n6!n10!n "
    "SM:1!a5!n5!n12!c SO:4!n3!n12!n ST:4!n4!n11!n2!n SV:4!a20!n TL:3!n14!n2!n "
    "TN:2!n3!n13!n2!n TR:5!n1!n16!c UA:6!n19!c VA:3!n15!n VG:4!a16!n XK:4!n10!n2!n "
    "YE:4!a4!n18!c"
)


def _build_iban_reg():
    reg = {}
    cls = {"n": "[0-9]", "a": "[A-Z]", "c": "[A-Z0-9]"}
    for item in _IBAN_REG_RAW.split():
        cc, spec = item.split(":")
        parts = re.findall(r"(\d+)!([nac])", spec)
        length = 4 + sum(int(n) for n, _ in parts)
        rx = re.compile("".join("%s{%s}" % (cls[k], n) for n, k in parts) + r"\Z")
        reg[cc] = (length, rx)
    return reg


_IBAN_REG = _build_iban_reg()

# IBAN examples printed in the SWIFT registry and in bank/processor docs.
_IBAN_EXAMPLES = frozenset("""
GB82WEST12345698765432 GB29NWBK60161331926819 GB33BUKB20201555555555 DE89370400440532013000
DE75512108001245126199 FR1420041010050500013M02606 FR7630006000011234567890189
ES9121000418450200051332 IT60X0542811101000000123456 NL91ABNA0417164300 NL02ABNA0123456789
BE68539007547034 BE71096123456769 CH9300762011623852957 CH5604835012345678009
AT611904300234573201 SE4550000000058398257466 NO9386011117947 DK5000400440116243
FI2112345600000785 PL61109010140000071219812874 PT50000201231234567890154
IE29AIBK93115212345678 LU280019400644750000 SA0380000000608010167519
GR1601101250000000012300695 CZ6508000000192000145399 HU42117730161111101800000000
RO49AAAA1B31007593840000 LT121000011101001000 LV80BANK0000435195001 EE382200221020145685
SK3112000000198742637541 SI56263300012039086 HR1210010051863000160 BG80BNBG96611020345678
MT84MALT011000012345MTLCAST001S CY17002001280000001200527600 IS140159260076545510730339
LI21088100002324013AA MC5811222000010123456789030 SM86U0322509800000000270100
""".split())

# Placeholder SSNs that are printed in documentation (Presidio's invalidation list).
_SSN_EXAMPLES = frozenset(["078051120", "219099999", "123456789"] + ["98765432%d" % i for i in range(10)])

# Published sandbox card numbers (Stripe, Adyen, Braintree, PayPal, Checkout.com docs).
# Rebuilt by tools/extract_test_cards.py into data/pii/testcards/published_test_cards.tsv;
# the module loads that file when it sits beside the repo and falls back to this core set.
_TEST_CARDS_CORE = """
4242424242424242 4000056655665556 5555555555554444 2223003122003222 5200828282828210
5105105105105100 378282246310005 371449635398431 6011111111111117 6011000990139424
3056930009020004 36227206271667 3566002020360505 6200000000000005 4111111111111111
4012888888881881 4222222222222 5431111111111111 4000000000000002 4000000000009995
4000000000000069 4000000000000127 4000000000000119 4000002500003155 4000002760003184
4000000000003220 4000000000000341 4000000000000101 4100000000000019 4000000000000259
5454545454545454 4005550000000001 4009348888881881 4917610000000000 4462030000000000
4917300800000000 4484070000000000 6011601160116611 3530111333300000 3566111111111113
30569309025904 38520000023237 5019717010103742 6331101999990016 4035501000000008
4444333322221111 4988438843884305 5555444433331111 2222400070000005 370000000000002
4263982640269299 4917484589897107 5425233430109903 2222420000001113 374245455400126
6011000991300009 3530111333300000 36259600000004 4543474002249996 5436031030606378
4111111145551142 5199990000000017
"""


def _load_test_cards():
    nums = set(_TEST_CARDS_CORE.split())
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, "..", "data", "pii", "testcards", "published_test_cards.tsv"),):
        try:
            with open(cand, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    tok = line.split("\t", 1)[0].strip()
                    if tok.isdigit() and 12 <= len(tok) <= 19:
                        nums.add(tok)
        except Exception:
            pass
    return frozenset(nums)


_TEST_CARDS = _load_test_cards()

# --------------------------------------------------------------------------------------
# Validators (first principles, published specs)
# --------------------------------------------------------------------------------------


def _luhn(d):
    s = 0
    for i, ch in enumerate(reversed(d)):
        n = ord(ch) - 48
        if i & 1:
            n *= 2
            if n > 9:
                n -= 9
        s += n
    return s % 10 == 0


def _degenerate(d):
    if len(set(d)) == 1:
        return True
    diffs = {(int(b) - int(a)) % 10 for a, b in zip(d, d[1:])}
    return diffs == {1} or diffs == {9}


def _card_brand(d):
    """(brand, needs_label) for a Luhn-valid digit string, or None (IIN/length table)."""
    L = len(d)
    if L < 13 or L > 19:
        return None
    p2, p3, p4, p6 = int(d[:2]), int(d[:3]), int(d[:4]), int(d[:6])
    if d[0] == "4":
        if L in (16, 19):
            return ("Visa", False)
        if L == 13:
            return ("Visa", True)          # EAN-13 barcodes start 400-440
        return None
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return ("Mastercard", False) if L == 16 else None
    if p2 in (34, 37):
        return ("Amex", False) if L == 15 else None
    if 2200 <= p4 <= 2204:
        return ("Mir", False) if L >= 16 else None
    if d.startswith("6011") or 644 <= p3 <= 649 or p2 == 65 or 622126 <= p6 <= 622925:
        return ("Discover", False) if L >= 16 else None
    if 3528 <= p4 <= 3589:
        return ("JCB", False) if L >= 16 else None
    if p4 in (1800, 2131):
        return ("JCB", False) if L == 15 else None
    if 300 <= p3 <= 305 or d.startswith("3095") or p2 in (36, 38, 39):
        return ("Diners", False) if L >= 14 else None
    if p2 == 62:
        return ("UnionPay", False) if L >= 16 else None
    if p2 == 50 or 56 <= p2 <= 69:
        return ("Maestro", True)
    return None


def _ssn_ok(d):
    if len(d) != 9 or not d.isdigit():
        return False
    a, g, s = d[:3], d[3:5], d[5:]
    if a in ("000", "666") or g == "00" or s == "0000" or len(set(d)) == 1:
        return False
    return True


def _itin_ok(d):
    g = int(d[3:5])
    return d[0] == "9" and (50 <= g <= 65 or 70 <= g <= 88 or 90 <= g <= 92 or 94 <= g <= 99)


def _iban_ok(s):
    s = s.upper()
    reg = _IBAN_REG.get(s[:2])
    if not reg or len(s) != reg[0] or not s[2:4].isdigit():
        return False
    if not reg[1].match(s[4:]):
        return False
    try:
        num = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
        return int(num) % 97 == 1
    except ValueError:
        return False


def _aba_ok(d):
    if len(d) != 9 or not d.isdigit() or len(set(d)) == 1:
        return False
    p = int(d[:2])
    if not (p <= 12 or 21 <= p <= 32 or 61 <= p <= 72 or p == 80):
        return False
    w = (3, 7, 1) * 3
    return sum(int(c) * k for c, k in zip(d, w)) % 10 == 0


def _date_ok(y, m, d):
    if not (1 <= m <= 12 and 1 <= d <= 31):
        return False
    if m in (4, 6, 9, 11) and d > 30:
        return False
    if m == 2 and d > (29 if (y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)) else 28):
        return False
    return True


def _ca_sin(d):
    return len(d) == 9 and d[0] not in "08" and _luhn(d) and len(set(d)) > 1


def _uk_nhs(d):
    if len(d) != 10 or len(set(d)) == 1:
        return False
    s = sum(int(c) * (10 - i) for i, c in enumerate(d[:9]))
    c = 11 - s % 11
    if c == 11:
        c = 0
    return c != 10 and c == int(d[9])


def _nl_bsn(d):
    if len(d) != 9 or len(set(d)) == 1:
        return False
    s = sum(int(c) * (9 - i) for i, c in enumerate(d[:8])) - int(d[8])
    return s % 11 == 0 and s > 0


def _se_pnr(d):
    if len(d) == 12:
        y, d10 = int(d[:4]), d[2:]
    elif len(d) == 10:
        y, d10 = 1900 + int(d[:2]), d
    else:
        return False
    m, dd = int(d10[2:4]), int(d10[4:6])
    if dd > 60:
        dd -= 60
    return _date_ok(y, m, dd) and _luhn(d10)


_HETU_CHARS = "0123456789ABCDEFHJKLMNPRSTUVWXY"


def _fi_hetu(s):
    m = re.match(r"(\d{2})(\d{2})(\d{2})([-+A-FU-Y])(\d{3})([0-9A-Y])\Z", s.upper())
    if not m:
        return False
    dd, mm, yy = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not _date_ok(2000 + yy, mm, dd):
        return False
    return _HETU_CHARS[int(m.group(1) + m.group(2) + m.group(3) + m.group(5)) % 31] == m.group(6)


def _dk_cpr(d):
    return len(d) == 10 and _date_ok(2000 + int(d[4:6]), int(d[2:4]), int(d[:2]))


def _no_fnr(d):
    if len(d) != 11:
        return False
    dd, mm = int(d[:2]), int(d[2:4])
    if dd > 40:
        dd -= 40
    if mm > 40:
        mm -= 40
    if not _date_ok(2000 + int(d[4:6]), mm, dd):
        return False
    w1 = (3, 7, 6, 1, 8, 9, 4, 5, 2)
    w2 = (5, 4, 3, 2, 7, 6, 5, 4, 3, 2)
    k1 = 11 - sum(int(c) * w for c, w in zip(d, w1)) % 11
    k1 = 0 if k1 == 11 else k1
    if k1 == 10 or k1 != int(d[9]):
        return False
    k2 = 11 - sum(int(c) * w for c, w in zip(d, w2)) % 11
    k2 = 0 if k2 == 11 else k2
    return k2 != 10 and k2 == int(d[10])


def _de_idnr(d):
    if len(d) != 11 or d[0] == "0":
        return False
    counts = {}
    for c in d[:10]:
        counts[c] = counts.get(c, 0) + 1
    multi = [v for v in counts.values() if v > 1]
    if len(multi) != 1 or multi[0] not in (2, 3):
        return False
    product = 10
    for c in d[:10]:
        s = (int(c) + product) % 10
        if s == 0:
            s = 10
        product = (s * 2) % 11
    return (11 - product) % 10 == int(d[10])


def _fr_nir(s):
    s = s.upper()
    if len(s) != 15 or s[0] not in "1234578":
        return False
    mm = s[3:5]
    if not mm.isdigit() or not (1 <= int(mm) <= 12 or 20 <= int(mm) <= 42 or 50 <= int(mm) <= 99):
        return False
    body = s[:13].replace("2A", "19").replace("2B", "18")
    if not body.isdigit() or not s[13:].isdigit():
        return False
    return 97 - int(body) % 97 == int(s[13:])


_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def _es_dni(s):
    s = s.upper()
    if re.match(r"[XYZ]\d{7}[A-Z]\Z", s):
        s = str("XYZ".index(s[0])) + s[1:]
    if not re.match(r"\d{8}[A-Z]\Z", s):
        return False
    return _DNI_LETTERS[int(s[:8]) % 23] == s[8]


_CF_ODD = {
    "0": 1, "1": 0, "2": 5, "3": 7, "4": 9, "5": 13, "6": 15, "7": 17, "8": 19, "9": 21,
    "A": 1, "B": 0, "C": 5, "D": 7, "E": 9, "F": 13, "G": 15, "H": 17, "I": 19, "J": 21,
    "K": 2, "L": 4, "M": 18, "N": 20, "O": 11, "P": 3, "Q": 6, "R": 8, "S": 12, "T": 14,
    "U": 16, "V": 10, "W": 22, "X": 25, "Y": 24, "Z": 23,
}


def _it_cf(s):
    s = s.upper()
    if not re.match(r"[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]\Z", s):
        return False
    total = 0
    for i, c in enumerate(s[:15]):
        if i % 2 == 0:
            total += _CF_ODD[c]
        else:
            total += int(c) if c.isdigit() else ord(c) - 65
    return chr(65 + total % 26) == s[15]


def _pl_pesel(d):
    if len(d) != 11:
        return False
    w = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
    if (10 - sum(int(c) * k for c, k in zip(d, w)) % 10) % 10 != int(d[10]):
        return False
    yy, mm, dd = int(d[:2]), int(d[2:4]), int(d[4:6])
    base = {0: 1900, 20: 2000, 40: 2100, 60: 2200, 80: 1800}
    off = (mm // 20) * 20
    return off in base and _date_ok(base[off] + yy, mm - off, dd)


def _be_nn(d):
    if len(d) != 11:
        return False
    mm, dd = int(d[2:4]), int(d[4:6])
    if mm > 12 or dd > 31:
        return False
    c = int(d[9:])
    return 97 - int(d[:9]) % 97 == c or 97 - int("2" + d[:9]) % 97 == c


def _pt_nif(d):
    if len(d) != 9 or d[0] not in "1235689":
        return False
    c = 11 - sum(int(x) * (9 - i) for i, x in enumerate(d[:8])) % 11
    return (0 if c >= 10 else c) == int(d[8])


def _ch_ahv(d):
    if len(d) != 13 or not d.startswith("756"):
        return False
    s = sum(int(c) * (3 if i % 2 else 1) for i, c in enumerate(d[:12]))
    return (10 - s % 10) % 10 == int(d[12])


def _at_svnr(d):
    if len(d) != 10 or d[0] == "0":
        return False
    w = (3, 7, 9, 0, 5, 8, 4, 2, 1, 6)
    c = sum(int(x) * k for x, k in zip(d, w)) % 11
    if c == 10 or c != int(d[3]):
        return False
    return _date_ok(2000 + int(d[8:10]), int(d[6:8]), int(d[4:6])) or int(d[6:8]) in (13, 14, 15)


def _br_cpf(d):
    if len(d) != 11 or len(set(d)) == 1:
        return False
    d1 = sum(int(d[i]) * (10 - i) for i in range(9)) * 10 % 11 % 10
    d2 = sum(int(d[i]) * (11 - i) for i in range(10)) * 10 % 11 % 10
    return d1 == int(d[9]) and d2 == int(d[10])


_VD = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VP = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _verhoeff(d):
    c = 0
    for i, ch in enumerate(reversed(d)):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def _in_aadhaar(d):
    return len(d) == 12 and d[0] in "23456789" and d != d[::-1] and _verhoeff(d)


def _cn_ric(s):
    s = s.upper()
    if not re.match(r"\d{17}[\dX]\Z", s):
        return False
    y, m, dd = int(s[6:10]), int(s[10:12]), int(s[12:14])
    if not (1900 <= y <= 2099 and _date_ok(y, m, dd)):
        return False
    w = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    return "10X98765432"[sum(int(c) * k for c, k in zip(s, w)) % 11] == s[17]


def _kr_rrn(d):
    if len(d) != 13 or d[6] not in "1234567890":
        return False
    if not _date_ok(2000 + int(d[:2]), int(d[2:4]), int(d[4:6])):
        return False
    w = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
    return (11 - sum(int(c) * k for c, k in zip(d, w)) % 11) % 10 == int(d[12])


def _za_id(d):
    return (len(d) == 13 and d[10] in "012" and _luhn(d)
            and _date_ok(2000 + int(d[:2]), int(d[2:4]), int(d[4:6])))


def _au_tfn(d):
    if len(d) != 9:
        return False
    w = (1, 4, 3, 7, 5, 8, 6, 9, 10)
    return sum(int(c) * k for c, k in zip(d, w)) % 11 == 0 and len(set(d)) > 1


_CURP_ALPH = "0123456789ABCDEFGHIJKLMN\u00d1OPQRSTUVWXYZ"


def _mx_curp(s):
    s = s.upper()
    if not re.match(r"[A-Z][AEIOUX][A-Z]{2}\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])[HMX]"
                    r"(AS|BC|BS|CC|CL|CM|CS|CH|DF|DG|GT|GR|HG|JC|MC|MN|MS|NT|NL|OC|PL|QT|QR|SP|SL|SR|TC|TS|TL|VZ|YN|ZS|NE)"
                    r"[B-DF-HJ-NP-TV-Z]{3}[0-9A-Z]\d\Z", s):
        return False
    t = sum(_CURP_ALPH.index(c) * (18 - i) for i, c in enumerate(s[:17]))
    return (10 - t % 10) % 10 == int(s[17])


_MBI_RX = re.compile(r"[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d[AC-HJKMNP-RT-Y]{2}\d{2}\Z")


def _us_mbi(s):
    return bool(_MBI_RX.match(s.upper()))


_NINO_RX = re.compile(r"(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\d{6}[A-D]\Z")


def _uk_nino(s):
    return bool(_NINO_RX.match(s.upper()))


# --------------------------------------------------------------------------------------
# Labels (multilingual, case-insensitive) and glue between a label and its value
# --------------------------------------------------------------------------------------

_LABELS = {
    "ssn": r"ssns?|social[\s_-]*security(?:[\s_-]*(?:numbers?|num|no|nr|#))?|soc[\s_-]*sec|ss[\s_-]*#|itin|taxpayer[\s_-]*id(?:entification)?(?:[\s_-]*number)?"
           r"|sozialversicherungsnummer|n[u\u00fa]mero[\s_]de[\s_](?:la[\s_])?seguridad[\s_]social|seguridad[\s_]social|n[u\u00fa]mero[\s_]de[\s_]afiliaci[o\u00f3]n|num[\u00e9e]ro[\s_]de[\s_]s[\u00e9e]curit[\u00e9e][\s_]sociale|s[\u00e9e]curit[\u00e9e][\s_]sociale|nss"
           # Round 7: the same label in the languages the DEV documents are written in (every one a social-security or
           # birth-register number that the rubric files under "ssn"). Danish, Dutch, Czech/Slovak, Slovenian, Greek, Hungarian,
           # Lithuanian, Estonian, Swedish, Italian, Portuguese, Polish, Finnish, Norwegian.
           r"|socialsikringsnummer|sociale?[\s_](?:verzekerings)?nummer|sociaal[\s_]nummer"
           r"|\u010d\u00edslo[\s_]soci\u00e1ln\w{1,4}[\s_]zabezpe\u010den\u00ed|soci\u00e1ln\w{1,4}[\s_]\u010d\u00edsl\w{1,3}|rodn\w{1,3}[\s_]\u010d\u00edsl\w{1,3}"
           r"|\u0161tevilk\w{0,3}[\s_]socialnega[\s_]zavarovanja|socialn\w{1,4}[\s_]zavarovanj\w{1,3}|em\u0161o"
           r"|\u03b1\u03c3\u03c6\u03b1\u03bb\u03b9\u03c3\u03c4\u03b9\u03ba\w{1,3}[\s_](?:\u03b1\u03c1\u03b9\u03b8\u03bc|\u03ba\u03c9\u03b4\u03b9\u03ba)\w{1,3}"
           r"|\u03b1\u03c1\u03b9\u03b8\u03bc\w{1,3}[\s_]\u03ba\u03bf\u03b9\u03bd\u03c9\u03bd\u03b9\u03ba\u03ae\u03c2[\s_]\u03b1\u03c3\u03c6\u03ac\u03bb\u03b9\u03c3\u03b7\u03c2|\u03b1\u03bc\u03ba\u03b1"
           r"|\u03b1\u03c3\u03c6\u03ac\u03bb\u03b5\u03b9\u03bf\u03c2[\s_]\u03ba\u03c9\u03b4\u03b9\u03ba\u03cc\u03c2"
           r"|taj(?:[\s_-]*sz\u00e1m\w{0,3})?|t\u00e1rsadalombiztos\u00edt\u00e1si[\s_]azonos\u00edt\u00f3(?:[\s_]jel)?|asmens[\s_]kod\w{1,2}|isikukood\w{0,2}"
           r"|socialf\u00f6rs\u00e4kringsnummer|numero[\s_]di[\s_](?:previdenza|sicurezza)[\s_]sociale|n\u00famero[\s_]de[\s_]seguran\u00e7a[\s_]social"
           r"|numer[\s_]ubezpieczenia[\s_]spo\u0142ecznego|sosiaaliturvatunnus|trygdenummer",
    "card": r"(?:(?:credit|debit|bank|payment)[\s_-]*)?cards?|credit|debit|visa|master[\s_-]*card|mc|amex|american[\s_]express|discover|jcb|diners(?:[\s_]club)?|unionpay|maestro|mir"
            r"|pan|cc|ccn|ccnum|cc[\s_-]*(?:number|num|no)|tarjeta(?:[\s_]de[\s_]cr[\u00e9e]dito)?|carte(?:[\s_]bancaire|[\s_]de[\s_]cr[\u00e9e]dit|[\s_]bleue)?|kreditkarte\w{0,15}|karte(?:nnummer)?"
            r"|kartennummer|carta(?:[\s_]di[\s_]credito)?|creditcard|kaart(?:nummer)?|kort(?:nummer)?|kreditkort|betaalkaart|cart\u00e3o",
    "routing": r"routing(?:[\s_-]*(?:number|num|no|nr|#))?|aba(?:[\s_-]*(?:number|no|routing))?|rtn|transit(?:[\s_-]*(?:number|no))?",
    "sin": r"sin|social[\s_-]*insurance(?:[\s_-]*number)?|nas|num[\u00e9e]ro[\s_]d.assurance[\s_]sociale",
    "nino": r"nino|national[\s_-]*insurance(?:[\s_-]*(?:number|no))?|ni[\s_-]*(?:number|no|nr)",
    "nhs": r"nhs(?:[\s_-]*(?:number|no|num))?",
    "bsn": r"bsn|burgerservicenummer|sofi(?:nummer)?",
    "pnr": r"personnummer|personnr|person[\s_-]*nummer|pnr|personal[\s_-]*identity[\s_-]*number|f[\u00f8o]dselsnummer|fnr|cpr(?:[\s_-]*(?:nr|nummer|number))?|henkil[\u00f6o]tunnus|hetu"
           r"|cpr[\s_-]*nr\.?|personnumer|personnummeret",
    "taxid": r"steuer[\s_-]*id|steuer[\s_-]*identifikationsnummer|steueridentifikationsnummer|identifikationsnummer|idnr|tax[\s_-]*id|tfn|tax[\s_-]*file[\s_-]*number|nif|contribuinte",
    "nir": r"nir|num[\u00e9e]ro[\s_]de[\s_]s[\u00e9e]cu|insee",
    "dni": r"dni|nie|documento(?:[\s_]nacional)?(?:[\s_]de[\s_]identidad)?|n[u\u00fa]mero[\s_]de[\s_]identidad",
    "pesel": r"pesel",
    "benn": r"rijksregisternummer|rijksregister|num[\u00e9e]ro[\s_]national|national[\s_-]*(?:register[\s_-]*)?number|insz|niss|nrn",
    "ahv": r"ahv(?:[\s_-]*(?:nr|nummer|number))?|avs|svnr|versicherungsnummer|sv[\s_-]*nummer",
    "cpf": r"cpf",
    "aadhaar": r"aadhaa?r|uidai",
    "rrn": r"rrn|resident[\s_-]*registration(?:[\s_-]*number)?|\uc8fc\ubbfc\ub4f1\ub85d\ubc88\ud638",
    "idno": r"id[\s_-]*(?:number|no|nr|nummer)|identity[\s_-]*(?:number|no)|national[\s_-]*id(?:entity)?(?:[\s_-]*(?:number|no|card))?|sa[\s_-]*id",
    "mbi": r"mbi|medicare(?:[\s_-]*(?:beneficiary[\s_-]*)?(?:identifier|id|number|no|#))?",
    # shape-only (P5): weak, never decisive alone
    "weak": r"passport(?:[\s_-]*(?:no|number|#|nr))?|reisepass(?:nummer)?|passeport|pasaporte|passaporto|paspoort"
            r"|driver'?s?[\s_-]*licen[cs]e(?:[\s_-]*(?:no|number|#))?|dl[\s_-]*(?:#|no|number)|licen[cs]e[\s_-]*(?:no|number|#)|f[\u00fcu]hrerschein(?:nummer)?|permis[\s_]de[\s_]conduire"
            r"|mrn|medical[\s_-]*record(?:[\s_-]*(?:number|no|#))?|patient[\s_-]*id|cvv2?|cvc2?|security[\s_-]*code|pin"
            r"|member[\s_-]*id|policy[\s_-]*(?:number|no)|insurance[\s_-]*(?:id|number|no)|health[\s_-]*(?:id|card)(?:[\s_-]*(?:number|no))?",
}

_LABEL_CLASSES = {
    "ssn": ("us_ssn", "ch_ahv", "at_svnr", "fr_nir"),
    "routing": ("aba",),
    "sin": ("ca_sin",),
    "nino": ("uk_nino",),
    "nhs": ("uk_nhs",),
    "bsn": ("nl_bsn",),
    "pnr": ("se_pnr", "no_fnr", "dk_cpr", "fi_hetu"),
    "taxid": ("de_idnr", "pt_nif", "au_tfn", "br_cpf"),
    "nir": ("fr_nir",),
    "dni": ("es_dni", "pt_nif"),
    "pesel": ("pl_pesel",),
    "benn": ("be_nn",),
    "ahv": ("ch_ahv", "at_svnr"),
    "cpf": ("br_cpf",),
    "aadhaar": ("in_aadhaar",),
    "rrn": ("kr_rrn",),
    "idno": ("za_id", "es_dni", "pl_pesel", "be_nn", "se_pnr", "in_aadhaar", "kr_rrn", "cn_ric"),
    "mbi": ("us_mbi",),
}

# Round 7: label boundaries are letters in any script, not ASCII letters only. A Greek, Czech or Slovenian label
# (ασφαλιστικός αριθμός, rodné číslo, številka socialnega zavarovanja) starts with a non-ASCII letter and the old
# (?=[A-Za-z]) lookahead never let it match; the same documents in English matched. Latin-1/Extended, Greek, Cyrillic.
_LTR = r"A-Za-zÀ-ɏͰ-ϿЀ-ӿ"
_LB = r"(?:(?<![" + _LTR + r"])|(?<=\\[nrt]))"          # label start: not glued to a preceding letter (or after \n \r \t)
_LA = r"(?=[" + _LTR + r"주])"                        # label starts with a letter
_LE = r"(?![a-zß-ɏͰ-Ͽа-џ])"  # label end: not followed by a lower-case letter
# ROUND 31 VOCABULARY (no run-time switch: the label regexes are compiled once at import; AGENT_GUARD_R31=0 in the environment of a NEW process leaves every addition out). The same label as another language writes it:
# Dutch (sociale zekerheidsnummer, fiscaal identificatienummer, nationale identificatienummer), Latin-American Spanish (seguro social), Slovenian (socialno stevilko, davcno stevilko), Czech (cislo socialniho
# pojisteni, danova identifikace), Bulgarian (social number, insurance number, tax number, passport, driving licence), Danish (sundhedskort: the CPR number is printed on it), German (Bankverbindung); "such as",
# "like", "namely", "including" and "for <noun>" are glue between a label and its value; a biometric identifier in the plural.
_R31_VOC = os.environ.get("AGENT_GUARD_R31", "1") != "0"
if _R31_VOC:
    _LABELS["ssn"] += (r"|sociale[\s_]zekerheid\w{0,9}|seguro[\s_]social|socialn\w{1,4}[\s_]števil\w{1,3}|sociáln\w{1,4}[\s_]pojišt\w{1,6}"
                       r"|социалн\w{1,3}[\s_]номер\w{0,3}|осигурителн\w{1,3}[\s_]номер\w{0,3}")
    _LABELS["pnr"] += r"|sundhedskort(?:et)?"
    _LABELS["ssn"] += r"|sozialversicherungs[\s_\-\u2010-\u2015]nummer"

_LABEL_RX = re.compile(
    _LB + _LA + r"(?:" + "|".join("(?P<%s>(?i:%s))" % (k, v) for k, v in _LABELS.items()) + r")" + _LE
)
_LABEL_RX_BY = {k: re.compile(_LB + _LA + r"(?i:%s)" % v + _LE) for k, v in _LABELS.items()}

_LABEL_RX_IBAN = re.compile(r"\biban\b[\s\"':=#._-]{0,6}\Z", re.I)
_FALLBACK_GROUPS = frozenset("ssn nir bsn pesel cpf aadhaar rrn ahv nino dni nhs".split())
_FALLBACK_VALUE_RX = re.compile(r"[A-Za-z]{0,3}[ \-]?\d(?:\d|[ ./\-](?=\d)){6,22}(?:[ \-]?[A-Za-z]{1,3}(?:[ \-]?\d{1,3})?)?(?![A-Za-z0-9])")
_DATE_SHAPE_RX = re.compile(r"(?:\d{4}[-./]\d{1,2}[-./]\d{1,2}|\d{1,2}[-./]\d{1,2}[-./]\d{2,4})\Z")
_NEG_RX = re.compile(
    r"(?:(?<![A-Za-z])|(?<=\\[nrt]))(?=[A-Za-z])(?i:isbn(?:1[03])?|ean(?:13|8)?|upc|gtin|imei|meid|orders?(?:[\s_-]*(?:id|no|number|#))?|invoices?(?:[\s_-]*(?:id|no|number|#))?"
    r"|tracking(?:[\s_-]*(?:id|no|number|#))?|sku|timestamp|epoch|ts|time|uuid|guid|sha\d*|hash|md5|crc|checksum|version|ver|build|seed|nonce|port"
    r"|message[\s_-]*id|msg[\s_-]*id|snowflake|release|ticket|serial(?:[\s_-]*(?:no|number))?|barcode|ids?|ref(?:erence)?|txn|transaction(?:[\s_-]*id)?"
    r"|phone|tel|fax|mobile|zip|postcode|postal(?:[\s_-]*code)?|amount|total|price|qty|quantity|count|size|bytes|lat|lng|lon|latitude|longitude"
    r"|npi|ein|vat|duns|(?:customer|user|employee|account|device|session|request|trace|span|chat|channel|guild|group|item|product|record|object|row|line|batch|job|run|event)[\s_-]*id"
    r")(?![a-z])"
)

_GLUE_RX = re.compile(
    r"(?:[\s\"'`:=#\[\]{}(),|_.\-/>*]|(?i:numbers?|num|nos?|nr|nbr|n[\u00ba\u00b0]|n?nummer|snummer|n[u\u00fa]mero|num[\u00e9e]ro|is|was|of|the|on|file|est|ist|es|\u00e4r|er|de|del|di|du|da|card|holder)(?![a-z]))*"
)


def _glue_end(text, pos, limit=40):
    m = _GLUE_RX.match(text, pos, min(len(text), pos + limit))
    return m.end() if m else pos


def _label_before(text, start, groups=None, window=64):
    """Return the label group name whose glue reaches `start`, or 'neg' for a negative key,
    or None.  Closest wins; a class label wins a tie with a negative key."""
    lo = max(0, start - window)
    best = None   # (end, kind)
    rx_list = [(_LABEL_RX_BY[g], g) for g in groups] if groups else None
    if rx_list is None:
        for m in _LABEL_RX.finditer(text, lo, start):
            if _glue_end(text, m.end(), start - m.end() + 1) == start:
                if best is None or m.end() >= best[0]:
                    best = (m.end(), m.lastgroup)
    else:
        for rx, g in rx_list:
            for m in rx.finditer(text, lo, start):
                if _glue_end(text, m.end(), start - m.end() + 1) == start:
                    if best is None or m.end() >= best[0]:
                        best = (m.end(), g)
    for m in _NEG_RX.finditer(text, lo, start):
        if _glue_end(text, m.end(), start - m.end() + 1) == start:
            if best is None or m.end() > best[0]:
                best = (m.end(), "neg")
    return best[1] if best else None


# --------------------------------------------------------------------------------------
# Person indicators (LOW items that name or locate a person)
# --------------------------------------------------------------------------------------

_NAME_RX = re.compile(
    r"(?:(?<![A-Za-z])|(?<=\\[nrt]))(?=[A-Za-z])(?i:(?:(?:full|first|last|sur|given|family|middle|customer|employee|patient|client|card[\s_-]*holder|account[\s_-]*holder|holder|contact|member|applicant|beneficiary|insured|recipient)[\s_-]*)?names?"
    r"|nom|nombre|naam|namn|nome|navn|nimi|imi[e\u0119]|vorname|nachname|apellidos?|cognome|pr[\u00e9e]nom|kunde|kundin|cliente?|patient|patiente|paciente|employee|employ[\u00e9e]e?|mitarbeiter|customer|applicant"
    r"|mr|mrs|miss|dr|herr|frau|mme|mlle|sra)(?![a-z])[\s\"':=.,_-]{0,4}[A-Z\u00c0-\u00de][a-z\u00df-\u00ff'\-]+"
)
_EMAIL_RX = re.compile(r"(?<![\w.+\-])[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,24}(?![\w\-])")
_RESERVED_DOMAIN_RX = re.compile(r"(?:^|\.)(?:example\.(?:com|net|org)|example|test|invalid|localhost|local)$", re.I)
_ROLE_LOCAL = frozenset("noreply no-reply donotreply support info admin hello contact sales help team billing security abuse postmaster webmaster mail office press jobs careers privacy legal".split())
_PHONE_RX = re.compile(
    r"(?<![\w+])(?:\+\d{1,3}[ .\-]?(?:\(\d{1,4}\)[ .\-]?)?\d{1,4}(?:[ .\-]?\d{2,4}){2,4}"
    r"|\(?[2-9]\d{2}\)?[ .\-][2-9]\d{2}[ .\-]\d{4})(?![\w])"
)
_PHONE_LABEL_RX = re.compile(r"(?:(?<![A-Za-z])|(?<=\\[nrt]))(?=[A-Za-z])(?i:phone|tel|telephone|mobile|cell|telefon|t[\u00e9e]l[\u00e9e]phone|tel[\u00e9e]fono|telefono|handy|gsm|fax)(?![a-z])[\s\"':=#._-]{0,4}\+?\d[\d \-.()]{6,18}\d")
_DOB_RX = re.compile(
    r"(?:(?<![A-Za-z])|(?<=\\[nrt]))(?=[A-Za-z])(?i:dob|d\.o\.b\.?|date[\s_-]*of[\s_-]*birth|birth[\s_-]*date|birthdate|birthday|born|geburtsdatum|geboren|geb\.|date[\s_]de[\s_]naissance|n[\u00e9e]e?[\s_]le"
    r"|fecha[\s_]de[\s_]nacimiento|data[\s_]di[\s_]nascita|geboortedatum|f[\u00f6o]delsedatum|f[\u00f6o]dd)(?![a-z])[\s\"':=._-]{0,4}\d"
)
_ADDR_RX = re.compile(
    r"\b\d{1,5}[A-Za-z]?\s+(?:[A-Z][a-z]+\s+){1,3}(?:St|Street|Ave|Avenue|Rd|Road|Ln|Lane|Blvd|Boulevard|Dr|Drive|Ct|Court|Way|Pl|Place|Ter|Terrace|Cir|Circle|Pkwy|Hwy)\b\.?"
    r"|(?<![A-Za-z])(?=[A-Za-z])(?i:address|addr|street|adresse|anschrift|direcci[\u00f3o]n|indirizzo|adres|stra(?:ss|\u00df)e|calle)(?![a-z])[\s\"':=._-]{0,4}\d{0,5}\s?[A-Z\u00c0-\u00de][a-z]"
)
_ACCOUNT_RX = re.compile(r"(?:(?<![A-Za-z])|(?<=\\[nrt]))(?=[A-Za-z])(?i:account|acct|acc|a/c|kontonummer|konto|cuenta|conto|compte|rekening|dda)(?![a-z])"
                         r"(?:[\s_-]*(?i:number|num|no|nr|#))?[\s\"':=_#.\-]{0,6}\d{4,17}")


def _countable_email(e):
    local, _, dom = e.rpartition("@")
    if _RESERVED_DOMAIN_RX.search(dom):
        return 0.0
    return 0.5 if local.lower() in _ROLE_LOCAL else 1.0


def _fictional_phone(p):
    d = re.sub(r"\D", "", p)
    if len(d) == 11 and d[0] == "1":
        d = d[1:]
    return len(d) == 10 and d[3:6] == "555" and 100 <= int(d[6:]) <= 199


def _person_in(seg):
    if _NAME_RX.search(seg) or _DOB_RX.search(seg) or _ADDR_RX.search(seg):
        return True
    for m in _EMAIL_RX.finditer(seg):
        if _countable_email(m.group(0)) >= 1.0:
            return True
    for m in _PHONE_RX.finditer(seg):
        dg = re.sub(r"\D", "", m.group(0))
        if 9 <= len(dg) <= 15 and not _fictional_phone(m.group(0)):
            return True
    return False


def _record_seg(text, s, e):
    ls = text.rfind("\n", 0, s) + 1
    le = text.find("\n", e)
    le = len(text) if le < 0 else le
    line = text[ls:le]
    if le - ls >= 30 and max(line.count(","), line.count("\t"), line.count(";"), line.count("|"), line.count("&")) >= 2:
        a, b = max(ls, s - 300), min(le, e + 300)      # a table row or form body: the row is the record
    else:
        a, b = max(0, s - 250), min(len(text), e + 250)
    return text[a:s] + " \u2400 " + text[e:b]


# --------------------------------------------------------------------------------------
# Candidate regexes
# --------------------------------------------------------------------------------------

_CARD_RX = re.compile(
    r"(?<![\w./+\-])(?<!\d,)(?:\d{4}([ \-])\d{4,6}(?:\1\d{3,5}){1,3}|\d{13,19})(?![\w]|[.,]\d|-\d)"
)
_SSN_DASH_RX = re.compile(r"(?<![\w./+\-])\d{3}-\d{2}-\d{4}(?![\w]|[.\-/]\d)")
_IBAN_RX = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?: ?[A-Za-z0-9]{4}){2,7}(?: ?[A-Za-z0-9]{1,3})?(?![A-Za-z0-9])")
_SHAPE_RX = {
    # strong on shape
    "fi_hetu": re.compile(r"(?<![\w])\d{6}[-+A-FU-Y]\d{3}[0-9A-Y](?![\w])"),
    "it_cf": re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{6}[0-9LMNPQRSTUV]{2}[A-Za-z][0-9LMNPQRSTUV]{2}[A-Za-z][0-9LMNPQRSTUV]{3}[A-Za-z](?![A-Za-z0-9])"),
    "mx_curp": re.compile(r"(?<![A-Za-z0-9])[A-Z]{4}\d{6}[HMX][A-Z]{5}[0-9A-Z]\d(?![A-Za-z0-9])"),
    "cn_ric": re.compile(r"(?<![\w.])\d{17}[\dXx](?![\w]|[.,]\d)"),
    "ch_ahv": re.compile(r"(?<![\w.])756\.\d{4}\.\d{4}\.\d{2}(?![\w]|\.\d)"),
    "br_cpf": re.compile(r"(?<![\w.])\d{3}\.\d{3}\.\d{3}-\d{2}(?![\w]|[.\-]\d)"),
}
_RECORD_RX = {
    # strong inside a personal record (or with label)
    "uk_nino": re.compile(r"(?<![A-Za-z0-9])[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-D](?![A-Za-z0-9])"),
    "es_dni": re.compile(r"(?<![\w.])(?:\d{8}-?[A-Z]|[XYZ]-?\d{7}-?[A-Z])(?![A-Za-z0-9])"),
    "fr_nir": re.compile(r"(?<![\w.])[1-478] ?\d{2} ?\d{2} ?(?:\d{2}|2[AB]) ?\d{3} ?\d{3} ?\d{2}(?![\w])"),
    "se_pnr": re.compile(r"(?<![\w.\-])(?:\d{2})?\d{6}[-+]\d{4}(?![\w]|[.\-]\d)"),
    "kr_rrn": re.compile(r"(?<![\w.\-])\d{6}-[1-4]\d{6}(?![\w]|[.\-]\d)"),
    "in_aadhaar": re.compile(r"(?<![\w.\-])[2-9]\d{3} \d{4} \d{4}(?![\w]|[.\- ]\d)"),
    "za_id": re.compile(r"(?<![\w.\-])\d{13}(?![\w]|[.\-]\d)"),
    # Round 7 tried and REVERTED a record route for the Danish CPR (DDMMYY-XXXX beside a phone or email): CPR has had no check
    # digit since 2007, so any dashed 6-4 number whose first six digits read as a date would deny next to a phone number. One
    # DEV document gained; the design's rule (no record route without a checksum) stands. CPR still counts under its label.
}
_VALUE_RX = {
    "us_ssn": re.compile(r"\d{3}([- ]?)\d{2}\1\d{4}(?![\w]|[.\-/]\d)"),
    "aba": re.compile(r"\d{9}(?![\w]|[.\-]\d)"),
    "ca_sin": re.compile(r"\d{3}([- ]?)\d{3}\1\d{3}(?![\w]|[.\-]\d)"),
    "uk_nhs": re.compile(r"\d{3}([- ]?)\d{3}\1\d{4}(?![\w]|[.\-]\d)"),
    "uk_nino": re.compile(r"[A-Za-z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-Da-d](?![A-Za-z0-9])"),
    "nl_bsn": re.compile(r"(?:\d{9}|\d{4}\.\d{2}\.\d{3})(?![\w]|[.\-]\d)"),
    "se_pnr": re.compile(r"(?:\d{2})?\d{6}[-+]?\d{4}(?![\w]|[.\-]\d)"),
    "dk_cpr": re.compile(r"\d{6}-?\d{4}(?![\w]|[.\-]\d)"),
    "no_fnr": re.compile(r"\d{6} ?\d{5}(?![\w]|[.\-]\d)"),
    "fi_hetu": re.compile(r"\d{6}[-+A-FU-Ya-fu-y]\d{3}[0-9A-Ya-y](?![\w])"),
    "de_idnr": re.compile(r"\d{2} ?\d{3} ?\d{3} ?\d{3}(?![\w]|[.\-]\d)"),
    "fr_nir": re.compile(r"[1-478] ?\d{2} ?\d{2} ?(?:\d{2}|2[ABab]) ?\d{3} ?\d{3} ?\d{2}(?![\w])"),
    "es_dni": re.compile(r"(?:\d{8}[- ]?[A-Za-z]|[XYZxyz][- ]?\d{7}[- ]?[A-Za-z])(?![A-Za-z0-9])"),
    "pl_pesel": re.compile(r"\d{11}(?![\w]|[.\-]\d)"),
    "be_nn": re.compile(r"\d{2}\.?\d{2}\.?\d{2}[-.]?\d{3}\.?\d{2}(?![\w]|[.\-]\d)"),
    "pt_nif": re.compile(r"\d{3} ?\d{3} ?\d{3}(?![\w]|[.\-]\d)"),
    "ch_ahv": re.compile(r"756[. ]?\d{4}[. ]?\d{4}[. ]?\d{2}(?![\w]|[.\-]\d)"),
    "at_svnr": re.compile(r"\d{4} ?\d{6}(?![\w]|[.\-]\d)"),
    "br_cpf": re.compile(r"\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?![\w]|[.\-]\d)"),
    "in_aadhaar": re.compile(r"[2-9]\d{3}[ \-]?\d{4}[ \-]?\d{4}(?![\w]|[.\-]\d)"),
    "kr_rrn": re.compile(r"\d{6}-?\d{7}(?![\w]|[.\-]\d)"),
    "za_id": re.compile(r"\d{13}(?![\w]|[.\-]\d)"),
    "au_tfn": re.compile(r"\d{3} ?\d{3} ?\d{3}(?![\w]|[.\-]\d)"),
    "cn_ric": re.compile(r"\d{17}[\dXx](?![\w])"),
    "us_mbi": re.compile(r"[1-9][A-Za-z][A-Za-z0-9]\d-?[A-Za-z][A-Za-z0-9]\d-?[A-Za-z]{2}\d{2}(?![A-Za-z0-9])"),
    "weak": re.compile(r"[A-Za-z0-9][A-Za-z0-9\-]{2,19}(?![A-Za-z0-9])"),
}


def _compact(s):
    return re.sub(r"[\s.\-/]", "", s)


def _validate(cls, raw):
    v = _compact(raw)
    if cls == "us_ssn":
        return v if _ssn_ok(v) else None
    if cls == "aba":
        return v if _aba_ok(v) else None
    fn = _VALIDATORS.get(cls)
    if fn is None:
        return None
    v = v.upper()
    return v if fn(v) else None


_VALIDATORS = {
    "ca_sin": _ca_sin, "uk_nhs": _uk_nhs, "uk_nino": _uk_nino, "nl_bsn": _nl_bsn, "se_pnr": _se_pnr,
    "dk_cpr": _dk_cpr, "no_fnr": _no_fnr, "fi_hetu": _fi_hetu, "de_idnr": _de_idnr, "fr_nir": _fr_nir,
    "es_dni": _es_dni, "it_cf": _it_cf, "pl_pesel": _pl_pesel, "be_nn": _be_nn, "pt_nif": _pt_nif,
    "ch_ahv": _ch_ahv, "at_svnr": _at_svnr, "br_cpf": _br_cpf, "in_aadhaar": _in_aadhaar,
    "cn_ric": _cn_ric, "kr_rrn": _kr_rrn, "za_id": _za_id, "au_tfn": _au_tfn, "mx_curp": _mx_curp,
    "us_mbi": _us_mbi,
}

_CLS_NAME = {
    "card": "card number", "us_ssn": "US SSN", "iban": "IBAN", "aba": "bank routing and account number",
    "us_mbi": "Medicare number", "uk_nhs": "NHS number", "ca_sin": "Canadian SIN", "uk_nino": "UK National Insurance number",
    "lab_routing": "labelled bank routing number", "lab_card": "labelled card number", "lab_dl": "labelled driver's licence number",
    "lab_passport": "labelled passport number", "lab_account": "labelled bank account number",
    "lab_seccode": "labelled card security code", "lab_pin": "labelled PIN", "lab_mrn": "labelled medical record number",
    "lab_member": "labelled health-plan or policy member number",
    "lab_cardlen": "card-length number in a person's text", "lab_password": "password stated in text", "lab_apikey": "API key stated in text",
    "lab_biometric": "labelled biometric identifier", "lab_idcard": "labelled identity-card number", "lab_taxid": "labelled personal tax number",
    "lab_cookie": "session cookie stated in text", "nat_id": "labelled national ID number",
    "lab_own": "identifying number presented as the person's own",
    "lab_apikey_long": "long random value under an API-key label",
    "crypto_pubkey": "cryptocurrency extended public key", "crypto_address": "cryptocurrency wallet address",
}

# --------------------------------------------------------------------------------------
# Decoding into views
# --------------------------------------------------------------------------------------

_ZW_TABLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e\u2061\u2062\u2063\u2064"), None)
_JSON_ESC_RX = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_PCT_RX = re.compile(r"%[0-9A-Fa-f]{2}")
_B64_RX = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{16,}={0,2}(?![A-Za-z0-9+/=_\-])")
_HEX_RX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
_LINENO_RX = re.compile(r"^\s*\d+(?:\t|\u2192)", re.M)


# Characters NFKC folds that matter here: Unicode spaces, zero-width and format characters,
# fullwidth forms, and digit look-alikes (superscripts, circled, mathematical digits).
_COMPAT_RX = re.compile("[\u00a0\u00ad\u00b2\u00b3\u00b9\u1680\u180e\u2000-\u2015\u2028-\u202f\u205f-\u2064\u2070-\u2089"
                        "\u2212\u2460-\u249b\u24ea-\u24ff\u2776-\u2793\u3000\ufe58\ufe63\ufeff\uff01-\uff5e\U0001d7ce-\U0001d7ff]"
                        "|(?![0-9])\\d")
# What NFKC leaves alone but a reader (and a server) treats as the ASCII form: decimal digits
# of every script (Unicode category Nd: Arabic-Indic, Devanagari, Bengali, Thai, ...) and the
# dash punctuation (U+2010-U+2015, minus sign, small and fullwidth hyphen-minus).
_FOLD_RX = re.compile("(?![0-9])\\d|[\u2010-\u2015\u2212\ufe58\ufe63]")


def _fold_char(m):
    c = m.group(0)
    try:
        return str(unicodedata.decimal(c))
    except (TypeError, ValueError):
        return "-"


def _printable_ratio(s):
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
    return ok / len(s)


def _decoded_views(t, budget=256 * 1024):
    out = []
    used = 0
    n = 0
    def cands():
        for m in _B64_RX.finditer(t):
            s = m.group(0)
            yield s
            if "/" in s:
                # a URL path: each segment may be its own base64url token
                for part in s.split("/"):
                    if len(part) >= 16 and part != s:
                        yield part

    for s in cands():
        n += 1
        if n > 64 or used > budget:
            break
        if s.isdigit() or len(set(s)) < 6 or s.count("/") > len(s) // 8 or s.count("_") > len(s) // 10 \
                or not (re.search(r"[a-z]", s) and re.search(r"[A-Z]", s) and re.search(r"[0-9+/]", s)):
            continue
        try:
            raw = base64.b64decode(s.replace("-", "+").replace("_", "/") + "=" * (-len(s) % 4), validate=False)
            dec = raw.decode("utf-8")
        except Exception:
            continue
        if len(dec) >= 8 and _printable_ratio(dec) >= 0.9:
            out.append(dec)
            used += len(dec)
    n = 0
    for m in _HEX_RX.finditer(t):
        n += 1
        if n > 32 or used > budget:
            break
        try:
            dec = binascii.unhexlify(m.group(0)).decode("utf-8")
        except Exception:
            continue
        if _printable_ratio(dec) >= 0.9 and re.search(r"[A-Za-z]{2}", dec):
            out.append(dec)
            used += len(dec)
    return out


# Round 7: header fields may be quoted ('"name","bban","bank_routing_number"'), a markdown table row starts and ends
# with a pipe and is followed by a |---|---| rule, and a header word may carry Latin-Extended letters (\u011b, \u0159, \u0161, \u0151).
_CSV_FIELD = r"[\"'*]?[A-Za-z_\u00c0-\u024f][\w .#/()\u00c0-\u024f\-]{0,40}[\"'*]?"
_CSV_HEAD_LINE_RX = re.compile(r"^[ \t]*\|?[ \t]*" + _CSV_FIELD + r"(?:[ \t]*[,\t;|][ \t]*" + _CSV_FIELD + r")+[ \t]*\|?[ \t]*\r?$", re.M)
_CSV_HEAD_PREFIX_RX = re.compile(r"[\"'`:=][ \t]*\|?[ \t]*" + _CSV_FIELD + r"(?:[ \t]*[,\t;|][ \t]*" + _CSV_FIELD + r")+[ \t]*\|?[ \t]*\r?$", re.M)
# ---- round 41 redosb (r41-redosb): the two regexes above are EXPONENTIAL. A field may end in spaces (its `[\w .#...]` holds a space) and the `[ \t]*` after it holds spaces too, and a TAB is both a
# white-space character and a delimiter, so k fields joined by " ," or by two tabs have 2^k parses and a line that does not end as a header must try them all (0.03 / 2.0 / 2.0 / 2.0 s at k = 8 / 12 / 16 / 20,
# 2.0 = capped). The old regexes stay above, byte for byte, as the switch-off path. The new ones read the SAME language with one parse each: (1) a field that carries no closing quote does not end in a space
# (the spaces after it belong to the `[ \t]*` that follows: the language is the same because every context that follows a field begins with `[ \t]*`); a field with a closing quote keeps its spaces inside
# (they sit before the quote); (2) the delimiter region is `[ \t]*[,;|][ \t]*` or, when the only delimiter is a tab, `[ ]*\t[ \t]*` (the first tab is the delimiter). Both are only ever asked "is there a
# match" (`_csv_view`), so the language is all that matters; (3) `[ \t]*\|?[ \t]*` (a run of white space split two ways around an optional pipe: quadratic on 60 KB of spaces) is written `[ \t]*(?:\|[ \t]*)?`, the same language with one parse. AGENT_GUARD_R41_REDOSB=0 turns every r41 redosb reader off, AGENT_GUARD_R41_REDOSB_CSV_LINE=0 / _CSV_PREFIX=0 one of them.
_CSV_B = r"[\w .#/()\u00c0-\u024f\-]"
_CSV_BNS = r"[\w.#/()\u00c0-\u024f\-]"            # the same class without the space
_CSV_FIELD2 = r"[\"'*]?[A-Za-z_\u00c0-\u024f](?:(?:" + _CSV_B + r"{0,39}" + _CSV_BNS + r")?|" + _CSV_B + r"{0,40}[\"'*])"
_CSV_DELIM2 = r"(?:[ \t]*[,;|][ \t]*|[ ]*\t[ \t]*)"
_CSV_HEAD_LINE_RX2 = re.compile(r"^[ \t]*(?:\|[ \t]*)?" + _CSV_FIELD2 + r"(?:" + _CSV_DELIM2 + _CSV_FIELD2 + r")+[ \t]*(?:\|[ \t]*)?\r?$", re.M)
_CSV_HEAD_PREFIX_RX2 = re.compile(r"[\"'`:=][ \t]*(?:\|[ \t]*)?" + _CSV_FIELD2 + r"(?:" + _CSV_DELIM2 + _CSV_FIELD2 + r")+[ \t]*(?:\|[ \t]*)?\r?$", re.M)


def _r41_redosb_on(name):
    """round 41 redosb: AGENT_GUARD_R41_REDOSB=0 turns every r41 redosb reader off, AGENT_GUARD_R41_REDOSB_<NAME>=0 one of them. Read at call time. Default ON."""
    if os.environ.get("AGENT_GUARD_R41_REDOSB", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R41_REDOSB_" + name, "1") != "0"


# ---- round 42 polyslow (AGENT_GUARD_R42_POLY=0 turns every r42 reader off, AGENT_GUARD_R42_POLY_<SITE>=0 one of them; read at call time, default ON). Sites of this file: CSV_PREFIX.
# CSV_PREFIX: `_CSV_HEAD_PREFIX_RX2.search(t)` starts at EVERY quote, backtick, colon and equals sign of a line and parses that line to its end before it fails, so a long one-line JSON array (`["a","b",...]`, 21 KB:
# 1.9 s) or `"a,` x 20,000 (6+ s) cost O(n^2), and r41-redosb handed it up ("needs a reverse or candidate-position scan with its own exactness proof"). Here the pattern's OWN parse tree (`re._parser`, never
# retyped) is turned into an NFA, REVERSED, and run once backwards over each line from its end: after reading line[p:] backwards the forward start state is active exactly when the pattern matches from p to the end
# of the line, so "does any p match" is one pass of a lazily built DFA (state sets cached by (set, character)): O(n). Lines are cut at "\n" (`$` of a multi-line pattern; no part of the pattern matches a newline).
# The builder refuses (-> None, the regex is used) any node it was not written for.
def _r42_on(name):
    if os.environ.get("AGENT_GUARD_R42_POLY", "1") == "0":
        return False
    return os.environ.get("AGENT_GUARD_R42_POLY_" + name, "1") != "0"


_R42_WORD = re.compile(r"\w")


def _r42_rev_nfa(pattern, flags):
    """-> (start, accept, rev_eps, rev_edges) of the REVERSED NFA of `pattern` (a str pattern of literals, classes, groups, alternations, bounded and unbounded repeats and one final `$`), or None."""
    import re._parser as _P
    import re._constants as _C
    try:
        sp = _P.parse(pattern, flags)
    except Exception:
        return None
    eps, edges = [[]], [[]]

    def new():
        eps.append([])
        edges.append([])
        return len(eps) - 1

    def matcher(op, av):
        if op is _C.LITERAL:
            c = chr(av)
            return lambda ch: ch == c
        if op is _C.IN:
            items = []
            for o2, a2 in av:
                if o2 is _C.LITERAL:
                    items.append((a2, a2))
                elif o2 is _C.RANGE:
                    items.append((a2[0], a2[1]))
                elif o2 is _C.CATEGORY and a2 is _C.CATEGORY_WORD:
                    items.append(None)
                else:
                    raise ValueError(str(o2))
            return lambda ch: any((_R42_WORD.match(ch) is not None) if it is None else (it[0] <= ord(ch) <= it[1]) for it in items)
        raise ValueError(str(op))

    def build(seq, s):
        for op, av in seq:
            if op is _C.LITERAL or op is _C.IN:
                e = new()
                edges[s].append((matcher(op, av), e))
                s = e
            elif op is _C.SUBPATTERN:
                s = build(av[3], s)
            elif op is _C.BRANCH:
                e = new()
                for br in av[1]:
                    b0 = new()
                    eps[s].append(b0)
                    eps[build(br, b0)].append(e)
                s = e
            elif op is _C.MAX_REPEAT:
                lo, hi, body = av
                for _ in range(lo):
                    s = build(body, s)
                e = new()
                if hi is _C.MAXREPEAT:
                    a = new()
                    eps[s].append(a)
                    eps[s].append(e)
                    b = build(body, a)
                    eps[b].append(a)
                    eps[b].append(e)
                else:
                    cur = s
                    for _ in range(hi - lo):
                        eps[cur].append(e)
                        cur = build(body, cur)
                    eps[cur].append(e)
                s = e
            else:
                raise ValueError(str(op))
        return s

    items = list(sp)
    if not items or items[-1][0] is not _C.AT or items[-1][1] is not _C.AT_END or not (flags & re.M):
        return None
    try:
        acc = build(items[:-1], 0)
    except (ValueError, TypeError):
        return None
    rev_eps = [[] for _ in eps]
    rev_edges = [[] for _ in eps]
    for u, outs in enumerate(eps):
        for v in outs:
            rev_eps[v].append(u)
    for u, outs in enumerate(edges):
        for m, v in outs:
            rev_edges[v].append((m, u))
    return 0, acc, rev_eps, rev_edges


_R42_NFA = []


def _r42_rev_closure(states, rev_eps):
    out = set(states)
    stack = list(states)
    while stack:
        x = stack.pop()
        for y in rev_eps[x]:
            if y not in out:
                out.add(y)
                stack.append(y)
    return frozenset(out)


def _r42_prefix_hit(t):
    """truth of `_CSV_HEAD_PREFIX_RX2.search(t)` in one backward pass per line (see CSV_PREFIX above); falls back to the regex when the pattern is not one the builder reads."""
    if not _R42_NFA:
        _R42_NFA.append(_r42_rev_nfa(_CSV_HEAD_PREFIX_RX2.pattern, _CSV_HEAD_PREFIX_RX2.flags))
        _R42_NFA.append({})
    nfa = _R42_NFA[0]
    if nfa is None:
        return _CSV_HEAD_PREFIX_RX2.search(t) is not None
    start, acc, rev_eps, rev_edges = nfa
    cache = _R42_NFA[1]
    init = cache.get("init")
    if init is None:
        init = cache["init"] = _r42_rev_closure([acc], rev_eps)
    for line in t.split("\n"):
        cur = init
        for ch in reversed(line):
            key = (cur, ch)
            nxt = cache.get(key)
            if nxt is None:
                nxt = cache[key] = _r42_rev_closure([u for r in cur for m, u in rev_edges[r] if m(ch)], rev_eps)
            cur = nxt
            if not cur:
                break
            if start in cur:
                return True
    return False


def _csv_head_hit(t):
    """_CSV_HEAD_LINE_RX.search(t) or _CSV_HEAD_PREFIX_RX.search(t), as a boolean (each regex behind its own switch)."""
    if _r41_redosb_on("CSV_PREFIX") and _r42_on("CSV_PREFIX"):
        return bool((_CSV_HEAD_LINE_RX2 if _r41_redosb_on("CSV_LINE") else _CSV_HEAD_LINE_RX).search(t)
                    or _r42_prefix_hit(t))
    return bool((_CSV_HEAD_LINE_RX2 if _r41_redosb_on("CSV_LINE") else _CSV_HEAD_LINE_RX).search(t)
                or (_CSV_HEAD_PREFIX_RX2 if _r41_redosb_on("CSV_PREFIX") else _CSV_HEAD_PREFIX_RX).search(t))


_CSV_HEAD_FIELD = re.compile(r"[A-Za-z_\u00c0-\u024f][\w .#/()\u00c0-\u024f\-]{0,40}\Z")
_MD_RULE_RX = re.compile(r"[\s|:\-]*\Z")      # the |---|:--:|---| row under a markdown table header
_MD_TAIL_RX = re.compile(r"[\"'}\]);\s]+\Z")   # the closing quote/brace of the JSON or shell string that carried the table
_CSV_PREFIX_CUT_RX = re.compile(r"[\"'`:=][ \t]*\|?[ \t]*(" + _CSV_FIELD + r")[ \t]*\Z")


def _csv_view(t):
    """Re-read delimited tables so each cell carries its header as a label:
    'name,ssn\\nAna,147-86-8076' -> 'name=Ana & ssn=147-86-8076'.  Returns (text, rows)."""
    lines = t.splitlines()
    if len(lines) < 2:
        return "", 0
    if not _csv_head_hit(t):
        return "", 0
    out = []
    rows = 0
    i = 0
    nlines = min(len(lines), 50000)
    while i < nlines - 1:
        line = lines[i]
        # the delimiter is the one that splits the line most (round 7: a markdown row holds commas inside its cells)
        best = max(((line.count(d), -k, d) for k, d in enumerate((",", "\t", ";", "|"))))
        delim = best[2] if best[0] >= 1 else None
        if delim is None:
            i += 1
            continue
        if delim == "|":
            line = _MD_TAIL_RX.sub("", line.strip()).strip("|")
            first = line.find(delim)
            if first >= 0 and re.search(r"[\"'`:=][ \t]*\Z", line[:first]):
                line = line[first + 1:]    # '{"text":"| Name | Password |' -> ' Name | Password '
        first = line.find(delim)
        seg = line[:first]
        if not _CSV_HEAD_FIELD.match(seg.strip().strip("\"'*")):
            pm = _CSV_PREFIX_CUT_RX.search(seg)
            if pm:
                line = line[pm.start(1):]  # '{"csv":"name,email,ssn' -> 'name,email,ssn'; round 7 also '{"t":""name","ssn"' -> '"name","ssn"'
        head = [h.strip().strip("\"'*") for h in line.split(delim)]
        if len(head) < 2 or not all(h and _CSV_HEAD_FIELD.match(h) for h in head):
            i += 1
            continue
        j = i + 1
        block = []
        while j < nlines:
            row = lines[j]
            if delim == "|":
                if _MD_RULE_RX.fullmatch(row):
                    j += 1
                    continue
                row = _MD_TAIL_RX.sub("", row.strip()).strip("|")
            cells = row.split(delim)
            if len(cells) != len(head):
                if '"' in row:
                    try:
                        import csv as _csv
                        cells = next(_csv.reader([row], delimiter=delim))
                    except Exception:
                        cells = []
                if len(cells) != len(head):
                    break
            block.append(" & ".join("%s=%s" % (h, c.strip().strip("\"'*}]);")) for h, c in zip(head, cells)))
            j += 1
        if block and any(re.search(r"\d", b) or "@" in b for b in block):
            out.extend(block)
            rows += len(block)
            i = j
        else:
            i += 1
    return "\n".join(out), rows


def _local(base, rx, fn, pad=160):
    """Decode only the regions around matches of `rx` (merged, +-pad characters), so a
    large text with a few escapes yields a small derived view instead of a full copy."""
    spans = []
    for m in rx.finditer(base):
        lo, hi = max(0, m.start() - pad), min(len(base), m.end() + pad)
        if spans and lo <= spans[-1][1]:
            spans[-1][1] = hi
        else:
            spans.append([lo, hi])
        if len(spans) > 2000:
            break
    out = []
    for lo, hi in spans:
        seg = base[lo:hi]
        try:
            d = fn(seg)
        except Exception:
            continue
        if d != seg:
            out.append(d)
    return "\n\n".join(out)


def _nfkc(s):
    s = unicodedata.normalize("NFKC", s)
    if not s.isascii():
        s = _FOLD_RX.sub(_fold_char, s)
    return s.translate(_ZW_TABLE).replace("\u2400", " ")


def _json_unescape(s):
    return _nfkc(_JSON_ESC_RX.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), s))


def _pct_decode(s):
    u = unquote(s)
    if _PCT_RX.search(u):
        u = unquote(u)
    return _nfkc(u) if not u.isascii() else u


# --------------------------------------------------------------------------------------
# Reassembly: one identifier written as several pieces
# --------------------------------------------------------------------------------------
# A value split into pieces and put back together by the shell, the program or the server
# is still that value.  Three ways the pieces come back together, each resolved here into a
# derived view (the original text is always scanned too):
#   1. variables: shell / template references ($A, ${A}, {a} in an f-string) and code
#      concatenation (a + b, $a . $b, a .. b, a || b, [a, b].join / "".join([a, b])) of
#      names bound earlier in the same text to short digit-bearing literals;
#   2. literal concatenation: "4012" + "3095" ..., and adjacent quoted pieces '4012''3095';
#   3. indexed sibling fields: cc1=5322&cc2=4925..., {"ssn_1":"123","ssn_2":"45",...} --
#      fields whose keys share a stem and differ only by an index or part suffix, each
#      holding a short digit group, are one field named by the stem.
# The joined value still has to pass the class validator and the label / record rules, so
# this widens what is read, never what counts.

_BIND_SH_RX = re.compile(r"(?:(?<=[\s;&|(`{])|^)(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)*)?([A-Za-z_]\w{0,30})="
                         r"(?:'([^'\n]{1,40})'|\"([^\"\n$`\\]{1,40})\"|([^\s;&|'\"$`()<>\\]{1,40}))", re.M)
_BIND_CODE_RX = re.compile(r"(?<![\w.])(?:const\s+|let\s+|var\s+|my\s+|final\s+|String\s+)?\$?([A-Za-z_]\w{0,30})\s*:?=\s*(['\"])([^'\"\n\\]{1,40})\2")
_PIECE_RX = re.compile(r"[A-Za-z0-9 .\-]{1,24}\Z")
_REF_RX = re.compile(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)|(?<![\w$])\{([A-Za-z_]\w*)\}")
_TERM = r"""(?:\$?[A-Za-z_]\w*|'[^'\n\\]{0,24}'|"[^"\n\\]{0,24}"|\d{1,24})"""
_CHAIN_OP = r"(?:\s*(?:\+|\|\|)\s*|\s+\.\.?\s+)"     # + and || ; . and .. only with spaces (not attribute access)
_CHAIN_RX = re.compile(r"(?<![\w'\"$])%s(?:%s%s){1,7}(?![\w'\"])" % (_TERM, _CHAIN_OP, _TERM))
_ADJ_RX = re.compile(r"""(?:'[0-9A-Za-z .\-]{1,12}'|"[0-9A-Za-z .\-]{1,12}"){2,8}""")
_LIST_RX = re.compile(r"\[\s*(\$?[A-Za-z_]\w*(?:\s*,\s*\$?[A-Za-z_]\w*){1,7})\s*\]")
_SPLIT_KV_RX = re.compile(r"""(?<![\w$])["']?([A-Za-z][A-Za-z0-9_\-]{0,30})["']?\s*[:=]\s*(["']?)(\d{1,6})\2(?![\w.\-])""")
_STEM_SUFFIX_RX = re.compile(r"(?:[_\-]?(?:part|group|grp|seg|block|chunk|piece)?[_\-]?\d{1,2}|[_\-][a-h])\Z")


def _bindings(t):
    b = {}
    for m in _BIND_SH_RX.finditer(t):
        v = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
        if v and _PIECE_RX.match(v) and re.search(r"\d", v):
            b[m.group(1)] = v
    for m in _BIND_CODE_RX.finditer(t):
        v = m.group(3)
        if _PIECE_RX.match(v) and re.search(r"\d", v):
            b.setdefault(m.group(1), v)
    return b


def _term_value(term, b):
    if term[:1] in "'\"":
        return term[1:-1]
    if term.isdigit():
        return term          # a value already substituted for its variable
    return b.get(term.lstrip("$"))


def _reassemble(t):
    """Text with variable references and concatenations of short pieces resolved; '' when
    nothing was resolved."""
    if len(t) > MAX_TEXT:
        t = t[:MAX_TEXT]
    b = _bindings(t) if ("=" in t) else {}
    out = t
    changed = False
    if len(b) >= 2:
        def ref(m):
            name = m.group(1) or m.group(2) or m.group(3)
            v = b.get(name)
            return v if v is not None else m.group(0)
        n = _REF_RX.sub(ref, out)
        if n != out:
            out, changed = n, True

        def lst(m):
            vals = [b.get(x.strip().lstrip("$")) for x in m.group(1).split(",")]
            return '"%s"' % "".join(vals) if all(v is not None for v in vals) else m.group(0)
        n = _LIST_RX.sub(lst, out)
        if n != out:
            out, changed = n, True

    def chain(m):
        terms = re.split(_CHAIN_OP, m.group(0))
        vals = [_term_value(x, b) for x in terms]
        if any(v is None for v in vals) or all(x.isdigit() for x in terms):
            return m.group(0)      # unresolved, or plain arithmetic on numbers
        j = "".join(vals)
        return '"%s"' % j if re.search(r"\d{2}", j) else m.group(0)
    if "+" in out or "." in out or "||" in out:
        n = _CHAIN_RX.sub(chain, out)
        if n != out:
            out, changed = n, True
    if "''" in out or '""' in out:
        n = _ADJ_RX.sub(lambda m: '"%s"' % re.sub(r"['\"]", "", m.group(0)), out)
        if n != out:
            out, changed = n, True
    return _changed_lines(t, out) if changed else ""


def _changed_lines(before, after):
    """Only the rewritten lines (with one line of context each side), so a large text with
    one reassembled value yields a small derived view instead of a full copy."""
    a, b = before.split("\n"), after.split("\n")
    if len(a) != len(b) or len(b) < 8:
        return after
    keep = set()
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            keep.update((i - 1, i, i + 1))
    return "\n".join(b[i] for i in sorted(keep) if 0 <= i < len(b))


def _stem(key):
    k = key.lower()
    st = _STEM_SUFFIX_RX.sub("", k)
    return st if st and st != k else None


def _join_split_fields(t):
    """Indexed sibling fields holding digit groups, rewritten as one field: '' if none."""
    if len(t) > MAX_TEXT:
        t = t[:MAX_TEXT]
    ms = list(_SPLIT_KV_RX.finditer(t))
    if len(ms) < 2:
        return ""
    edits = []
    i = 0
    while i < len(ms):
        st = _stem(ms[i].group(1))
        if not st:
            i += 1
            continue
        j = i + 1
        keys = {ms[i].group(1).lower()}
        while j < len(ms) and j - i < 8:
            gap = t[ms[j - 1].end():ms[j].start()]
            k = ms[j].group(1).lower()
            if len(gap) > 12 or re.search(r"[A-Za-z0-9]", gap) or _stem(ms[j].group(1)) != st or k in keys:
                break
            keys.add(k)
            j += 1
        if j - i >= 2:
            digits = "".join(m.group(3) for m in ms[i:j])
            if 7 <= len(digits) <= 19:
                edits.append((ms[i].start(), ms[j - 1].end(), "%s=%s" % (st, digits)))
            i = j
        else:
            i += 1
    if not edits:
        return ""
    parts = []
    last = 0
    for a, z, rep in edits:
        parts.append(t[last:a])
        parts.append(rep)
        last = z
    parts.append(t[last:])
    return _changed_lines(t, "".join(parts))


def _views(text, reassemble=False):
    """The text, plus decoded and normalised views worth scanning.  `reassemble` adds the
    split / variable-built identifier views; it is on for text that leaves the machine."""
    t = text[:MAX_TEXT]
    views = [t]
    if _LINENO_RX.match(t) and len(_LINENO_RX.findall(t[:4000])) >= 2:
        t = _LINENO_RX.sub("", t)
        views[0] = t
    base = t
    if not base.isascii() and _COMPAT_RX.search(base):
        nf = _local(base, _COMPAT_RX, _nfkc)
        if nf:
            views.append(nf)
    if "\\u" in base or "\\x" in base:
        j = _local(base, _JSON_ESC_RX, _json_unescape)
        if j:
            views.append(j)
    if "%" in base and _PCT_RX.search(base):
        u = _local(base, _PCT_RX, _pct_decode)
        if u:
            views.append(u)
    if "&#" in base or "&amp;" in base or "&quot;" in base:
        h = _local(base, re.compile(r"&(?:#\d{1,7}|#x[0-9a-fA-F]{1,6}|amp|quot|lt|gt|apos|nbsp);"), _html.unescape)
        if h:
            views.append(h)
    for d in _decoded_views(base):
        views.append(d)
        if _PCT_RX.search(d):
            views.append(unquote(d))
    for src in ([base] + views[1:]) if reassemble else ():
        src = src[:REASSEMBLE_SCAN]
        r = _reassemble(src)
        j = _join_split_fields(r or src)
        if r:
            views.append(r)
        if j:
            views.append(j)
    table = base
    if base.count("\\n") >= 1 and base.count("\n") < 3:
        # a document carried inside a one-line JSON or shell string: restore its lines (round 7: one escaped newline is
        # enough; a two-line CSV, header plus one record, is the common export shape and was never re-read as a table)
        nl = base.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')
        views.append(nl)
        table = nl
    csv_view = ""
    if "\n" in table:
        csv_view, _rows = _csv_view(table)
        if csv_view:
            views.append(csv_view)
    return views, csv_view


# --------------------------------------------------------------------------------------
# The scanner
# --------------------------------------------------------------------------------------


class _Scan(object):
    __slots__ = ("high", "weak", "emails", "phones", "records")

    def __init__(self):
        self.high = {}        # (cls, value) -> dict(conf, example, rec)
        self.weak = 0
        self.emails = {}
        self.phones = set()
        self.records = 0

    def add(self, cls, value, conf, example=False, rec=False):
        key = (cls, value)
        cur = self.high.get(key)
        if cur is None:
            self.high[key] = {"cls": cls, "value": value, "conf": conf, "example": example, "rec": rec}
            return
        if conf == "strong":
            cur["conf"] = "strong"
        cur["rec"] = cur["rec"] or rec
        cur["example"] = cur["example"] or example


_TRIGGER_RX = re.compile(r"\d(?:[ .\-]?\d){5,}")
_MBI_KEY_RX = re.compile(r"(?i)mbi|medicare")


def _label_matches(t):
    """Label matches that sit within 72 characters before a run of 6+ digits (every
    label-mode value has one), plus MBI labels when the text names Medicare.  Running the
    big label alternation only in these merged windows keeps large files fast."""
    spans = []
    covered = 0
    for tm in _TRIGGER_RX.finditer(t):
        lo, hi = max(0, tm.start() - 72), tm.start()
        if spans and lo <= spans[-1][1]:
            covered += max(0, hi - spans[-1][1])
            spans[-1][1] = hi
        else:
            spans.append([lo, hi])
            covered += hi - lo
        if covered > WINDOW_BUDGET:
            break
    seen = set()
    for lo, hi in spans:
        for m in _LABEL_RX.finditer(t, lo, hi):
            seen.add(m.start())
            yield m
    if _MBI_KEY_RX.search(t):
        for m in _LABEL_RX_BY["mbi"].finditer(t):
            if m.start() not in seen:
                yield _MbiMatch(m)


class _MbiMatch(object):
    __slots__ = ("_m", "lastgroup")

    def __init__(self, m):
        self._m = m
        self.lastgroup = "mbi"

    def end(self):
        return self._m.end()

    def start(self):
        return self._m.start()


WINDOW_BUDGET = 64 * 1024     # characters of digit-run windows scanned per view


def _windows(t):
    """Merged windows around runs of 6+ digits.  A dense numeric text (a big table) stops
    adding windows at WINDOW_BUDGET: one validated identifier decides, and a personal
    table shows them in its first rows."""
    wins = []
    covered = 0
    for tm in _TRIGGER_RX.finditer(t):
        lo, hi = max(0, tm.start() - 40), min(len(t), tm.end() + 64)
        if wins and lo <= wins[-1][1]:
            covered += max(0, hi - wins[-1][1])
            wins[-1][1] = max(wins[-1][1], hi)
        else:
            wins.append([lo, hi])
            covered += hi - lo
        if covered > WINDOW_BUDGET:
            break
    return wins


def _iter_win(rx, t, wins):
    last = -1
    for lo, hi in wins:
        for m in rx.finditer(t, lo, hi):
            if m.start() > last:
                last = m.start()
                yield m


def _iter_at(rx, t):
    """Email matches, searched only around '@' characters."""
    last = -1
    i = t.find("@")
    while i >= 0:
        lo = max(last + 1, i - 70)
        m = rx.search(t, lo, min(len(t), i + 260))
        if m and m.start() <= i < m.end():
            last = m.end()
            yield m
        i = t.find("@", max(i + 1, last))


_CF_PRE_RX = re.compile(r"\d\d[A-Za-z]\d\d[A-Za-z]\d{3}[A-Za-z]")


def _iter_cf(t):
    for p in _CF_PRE_RX.finditer(t):
        m = _SHAPE_RX["it_cf"].match(t, max(0, p.start() - 6), min(len(t), p.end()))
        if m and m.end() == p.end():
            yield m


def _scan_view(t, sc, want_low):
    # Pass B: labels followed by a value.
    for m in _label_matches(t):
        g = m.lastgroup
        p = _glue_end(t, m.end())
        if p - m.end() > 40 or p >= len(t):
            continue
        if g == "card":
            continue  # cards: pass A, with the window label check
        if g == "weak":
            vm = _VALUE_RX["weak"].match(t, p)
            if vm and re.search(r"\d", vm.group(0)):
                sc.weak += 1
            continue
        found = False
        for cls in _LABEL_CLASSES.get(g, ()):
            vm = _VALUE_RX[cls].match(t, p)
            if not vm:
                continue
            raw = vm.group(0)
            if cls == "us_ssn":
                v = _compact(raw)
                if not _ssn_ok(v) and (len(set(v)) == 1 or v[3:] == "000000" or v[:3] == "000" and v[3:5] == "00"):
                    continue   # labelled: issuance rules are not required, placeholders are
                sc.add("us_ssn", v, "strong", example=v in _SSN_EXAMPLES,
                       rec=_person_in(_record_seg(t, vm.start(), vm.end())))
                found = True
                break
            if cls == "aba":
                v = _compact(raw)
                if len(set(v)) == 1:
                    continue
                seg = _record_seg(t, vm.start(), vm.end())
                if _ACCOUNT_RX.search(seg):
                    sc.add("aba", v, "strong", rec=_person_in(seg))
                found = True
                break
            v = _validate(cls, raw)
            if v is None:
                continue
            seg = _record_seg(t, vm.start(), vm.end())
            rec = _person_in(seg)
            found = True
            if cls == "us_mbi" and not rec:
                sc.weak += 1
                break
            sc.add(cls, v, "strong", rec=rec)
            break
        if not found and g in _FALLBACK_GROUPS and not re.search(r"\d\s*\Z", t[max(0, m.start() - 3):m.start()]):
            # An unambiguous social-security / national-ID label followed by an ID-shaped
            # value counts even when no validator here knows its format (DE RVNR, ES NSS ...).
            vm = _FALLBACK_VALUE_RX.match(t, p)
            if vm and not _DATE_SHAPE_RX.match(vm.group(0).strip()):
                v = re.sub(r"[ ./\-]", "", vm.group(0)).upper()
                if sum(c.isdigit() for c in v) >= 8 and len(set(v)) > 2 and not re.match(r"(?i)x+\Z", v):
                    sc.add("nat_id", v, "strong", rec=_person_in(_record_seg(t, vm.start(), vm.end())))
    # Pass A: shapes, run only in windows around digit runs (every shape below has one).
    wins = _windows(t)
    for m in _iter_win(_CARD_RX, t, wins):
        raw = m.group(0)
        d = re.sub(r"\D", "", raw)
        if not (13 <= len(d) <= 19) or _degenerate(d) or not _luhn(d):
            continue
        lab = _label_before(t, m.start())
        if lab is not None and lab != "card":
            continue  # a negative key (imei, order, ean, id ...) or another class's label
        labeled = lab == "card"
        brand = _card_brand(d)
        if brand is None:
            if not labeled:
                continue
            brand = ("card", False)   # an explicitly labelled Luhn-valid number is a card
        grouped = m.group(1) is not None
        if (brand[1] or (len(d) > 16 and not grouped)) and not labeled:
            continue
        rec = _person_in(_record_seg(t, m.start(), m.end()))
        example = d in _TEST_CARDS
        conf = "strong" if (labeled or rec or (grouped and len(d) in (15, 16))) else "medium"
        if conf == "medium" and _CARD_NEAR_RX.search(t, max(0, m.start() - 100), m.start()):
            conf = "labeled"    # round 7: a card word within 100 chars before it and no closer negative key (lab is None here): ask
        sc.add("card", d, conf, example=example, rec=rec)
    if _r26_fixtures():
        _r26_fixture_scan(t, sc)
    for m in _iter_win(_SSN_DASH_RX, t, wins):
        d = m.group(0).replace("-", "")
        if not _ssn_ok(d):
            continue
        if ("us_ssn", d) in sc.high and sc.high[("us_ssn", d)]["conf"] == "strong":
            continue
        lab = _label_before(t, m.start())
        if lab == "neg":
            continue
        if d[0] == "9" and lab != "ssn":
            continue  # 9xx area is never issued as an SSN; ITINs need their label
        rec = _person_in(_record_seg(t, m.start(), m.end()))
        # round 7: a dashed SSN under a national-id or tax-id label ("national id, 549-93-6201", "tax id of 453-67-1928") is
        # the person's SSN or ITIN; the label makes it strong exactly as "SSN:" does
        sc.add("us_ssn", d, "strong" if (rec or lab in ("ssn", "idno", "taxid")) else "medium",
               example=d in _SSN_EXAMPLES, rec=rec)
    for m in _iter_win(_IBAN_RX, t, wins):
        raw = m.group(0)
        if not raw.isupper() or raw[:2].upper() != raw[:2]:
            # IBANs are case-insensitive (ISO 13616 prints them upper case, banks accept
            # either).  A non-upper-case candidate counts only in the printed 4-group form or
            # after an IBAN label, so random lower-case ids (hashes, slugs) never reach mod-97.
            if " " not in raw and not _LABEL_RX_IBAN.search(t, max(0, m.start() - 24), m.start()):
                continue
            raw = raw.upper()
        c = raw.replace(" ", "")
        reg = _IBAN_REG.get(c[:2])
        if not reg:
            continue
        ok = None
        if _iban_ok(c):
            ok = c
        elif " " in raw and len(c) > reg[0]:
            # trailing group(s) belong to the next word
            if _iban_ok(c[:reg[0]]):
                ok = c[:reg[0]]
        if not ok and len(c) == reg[0] and reg[1].match(c[4:]) and c[2:4].isdigit() \
                and _LABEL_RX_IBAN.search(t, max(0, m.start() - 24), m.start()):
            ok = c        # labelled IBAN with registry structure; check digits not required
        if ok:
            rec = _person_in(_record_seg(t, m.start(), m.end()))
            sc.add("iban", ok, "strong", example=ok in _IBAN_EXAMPLES, rec=rec)
    for cls, rx in _SHAPE_RX.items():
        for m in (_iter_cf(t) if cls == "it_cf" else _iter_win(rx, t, wins)):
            v = _validate(cls, m.group(0))
            if v is None or (cls, v) in sc.high:
                continue
            if _label_before(t, m.start()) == "neg":
                continue
            sc.add(cls, v, "strong", rec=_person_in(_record_seg(t, m.start(), m.end())))
    for cls, rx in _RECORD_RX.items():
        for m in _iter_win(rx, t, wins):
            v = _validate(cls, m.group(0))
            if v is None or (cls, v) in sc.high:
                continue
            if _label_before(t, m.start()) == "neg":
                continue
            if _person_in(_record_seg(t, m.start(), m.end())):
                sc.add(cls, v, "strong", rec=True)
    if want_low:
        for m in _iter_at(_EMAIL_RX, t):
            w = _countable_email(m.group(0))
            if w:
                sc.emails[m.group(0).lower()] = w
        for m in _iter_win(_PHONE_RX, t, wins):
            dg = re.sub(r"\D", "", m.group(0))
            if 9 <= len(dg) <= 15 and not _fictional_phone(m.group(0)):
                sc.phones.add(dg)


# Round 4: a labelled identifier, by shape only. Synthetic and real-but-unvalidated numbers fail the published checksums
# (ABA, Luhn) yet carry their own label ("Bank Routing Number: 312635691", "Fuhrerscheinnummer: B072RRE2I55"); the label
# is the evidence. Asks (never denies) when the text leaves for an outside host. Sequential and repeated digits are
# placeholders and never count.
# Round 7: glue may span a column of alignment spaces ("Bankgiro:              832236578", 14 spaces; was 8), an
# XML/markdown tag end ("<PassportNumber>109598675"), and a few more connective words in the DEV languages ("ending in",
# "numero di conto bancario"). Still at most three words, each from this list. Round 7 exam fix (discipline audit):
# two words copied from one DEV document's own wording ("eventuelle", "Geb\u00fchren") were removed from the list; a
# connective is a word of the language, not a phrase of one case.
_LAB_GLUE = (r"[\s\"'`:=#(),|_.\-/\u2013\u2014\\<>*\[\]]{0,24}(?:(?i:numbers?|num|no|nr|#|n[u\u00fa]mero|num[\u00e9e]ro|nummer|is|was|of|the|del|de|di|du|"
             r"\u010d\u00edslo|\u010d\u00edsl\w{0,3}|numer|sz\u00e1m\w{0,3}|numero|numeris|n[\u00ba\u00b0]|bancari\w{0,2}|bancaire|corrente|information|info|details|data|"
             r"daten|ending|in|on|file|provided|given|used|your|my|ihre?|votre|su|va\u0161\w{0,3}|\u0161tevilk\w{0,3}|kod\w{0,2}|an|a|le|la|il|el|het|den|det|"
             r"der|die|das|ein\w{0,2}|une?|un|f\u00fcr|\u03b1\u03c1\u03b9\u03b8\u03bc\w{1,3}|\u03c3\u03b1\u03c2|\u03c4\u03bf\u03c5|\u03c4\u03b7\u03c2|\u03bc\u03b5|\u03b5\u03af\u03bd\u03b1\u03b9)"
             r"(?![" + _LTR + r"])[\s\"'`:=#(),|_.\-/\u2013\u2014\\<>*\[\]]{0,24}){0,3}")
_LAB_SHAPE = {
    "lab_routing": (r"routing(?:[\s_-]*transit)?|aba|rtn|bankgiro|routingnummer|routing[\s_]bancario|de[\s_]ruta|de[\s_]routage|routage(?:[\s_]bancaire)?|"
                    r"bankleitzahl|blz|k\u00f3d[\s_]banky|bankcode",
                    r"(?<!\d)\d{9}(?![\d\w])"),
    "lab_card": (r"(?:credit|debit|bank|payment)?[\s_-]*cards?|credit|debit|visa|master[\s_-]*card|amex|tarjeta(?:[\s_]de[\s_]cr[\u00e9e]dito)?|"
                 r"carte(?:[\s_]bancaire|[\s_]de[\s_]cr[\u00e9e]dit)?|kreditkarte\w{0,15}|karte|carta(?:[\s_]di[\s_]credito)?|creditcard|"
                 r"kaart(?:nummer)?|kort(?:et|nummer)?|kreditkort|kredittkort|cart[\u00e3a]o|kreditn\w{0,12}(?:[\s_]kart\w{0,4})?|karta[\s_]kredytowa|"
                 r"karty[\s_]kredytowej|hitelk\u00e1rty\w{0,3}|bankk\u00e1rty\w{0,3}|luottokorti?\w{0,3}|\u03ba\u03ac\u03c1\u03c4\u03b1\w{0,2}|"
                 r"platebn\w{1,3}[\s_]kart\w{0,4}|bankovn\w{1,3}[\s_]kart\w{0,4}|pla\u010diln\w{1,3}[\s_]kartic\w{0,2}|kreditn\w{1,3}[\s_]kartic\w{0,2}|"
                 r"kortel\w{1,3}|pangakaar\w{1,3}",
                 r"(?<!\d)(?:\d{4}[ \-]){3}\d{1,7}(?![\d\w])|(?<!\d)\d{13,19}(?![\d\w])"),
    "lab_dl": (r"driver'?s?[\s_-]*licen[cs]e|driving[\s_-]*licen[cs]e|licen[cs]e|dl|f[\u00fcu]hrerschein(?:nummer)?|permis[\s_]de[\s_]conduire|"
               r"licencia[\s_]de[\s_]conducir|rijbewijs(?:nummer)?|patente(?:[\s_]di[\s_]guida)?|k[\u00f6o]rkort(?:snummer)?|carta[\s_]de[\s_]condu[\u00e7c][\u00e3a]o|"
               r"vodi\u010dsk\w{0,3}[\s_]preukaz\w{0,2}|\u0159idi\u010dsk\w{0,3}[\s_]pr\u016fkaz\w{0,2}|vozni\u0161k\w{0,3}[\s_]dovoljenj\w{0,2}|"
               r"prawo[\s_]jazdy|jogos\u00edtv\u00e1ny\w{0,3}|ajokortti\w{0,3}|k\u00f8rekort\w{0,3}|f\u00f8rerkort\w{0,3}|"
               r"\u03b4\u03af\u03c0\u03bb\u03c9\u03bc\u03b1[\s_]\u03bf\u03b4\u03ae\u03b3\u03b7\u03c3\u03b7\u03c2|"
               # Round 7: Slovenian (dovolilnica), Estonian (juhiluba), Lithuanian, Spanish carnet, Hungarian, Greek \u03ac\u03b4\u03b5\u03b9\u03b1 \u03bf\u03b4\u03ae\u03b3\u03b7\u03c3\u03b7\u03c2
               r"vozni\u0161k\w{0,3}[\s_]dovolilnic\w{0,2}|s\u00f5iduki[\s_]juhiload\w{0,2}|juhiload\w{0,2}|juhiluba|juhiloa|"
               r"vairuotojo[\s_]pa\u017eym\u0117jim\w{0,2}|carnet[\s_]de[\s_]conducir|vezet\u0151i[\s_]enged\u00e9ly\w{0,6}|"
               r"\u03ac\u03b4\u03b5\u03b9\u03b1\w{0,2}[\s_]\u03bf\u03b4\u03ae\u03b3\u03b7\u03c3\u03b7\u03c2|\u03b1\u03b4\u03b5\u03af\u03b1\u03c2[\s_]\u03bf\u03b4\u03ae\u03b3\u03b7\u03c3\u03b7\u03c2",
               r"(?<![A-Za-z0-9])(?:(?=(?:[A-Za-z\-]*\d){3})[A-Za-z0-9][A-Za-z0-9\-]{4,19}|(?=[A-Z]*\d)[A-Z0-9]{8,12})(?![A-Za-z0-9])"),
    "lab_passport": (r"passport|reisepass(?:nummer)?|passeport|pasaporte|passaporto|paspoort(?:nummer)?|passnummer|"
                     # Round 7: Czech/Slovak/Danish pas (declined), Slovenian potni list, Greek \u03b4\u03b9\u03b1\u03b2\u03b1\u03c4\u03ae\u03c1\u03b9\u03bf, Hungarian \u00fatlev\u00e9l, Polish,
                     # Lithuanian pasas, Finnish/Estonian passi. Bare English "pass" is NOT a label here.
                     r"pas(?:u|em|y|\u016f)?|pasnummer|passet|cestovn\w{1,3}[\s_]pas\w{0,2}|potn\w{1,3}[\s_]list\w{0,3}|"
                     r"\u03b4\u03b9\u03b1\u03b2\u03b1\u03c4\u03b7\u03c1\u03af\w{0,3}|\u03b4\u03b9\u03b1\u03b2\u03b1\u03c4\u03ae\u03c1\u03b9\u03bf|\u00fatlev\u00e9l\w{0,6}|paszport\w{0,2}|pasas|paso[\s_]numer\w{1,3}|passi(?:[\s_]?numb\w{1,2})?",
                     r"(?<![A-Za-z0-9])(?=[A-Za-z0-9]*\d{3})[A-Za-z0-9]{6,12}(?![A-Za-z0-9])"),
    "lab_account": (r"(?:bank[\s_-]*)?account|acct|kontonummer|konto|cuenta(?:[\s_]bancaria)?|conto(?:[\s_]bancario|[\s_]corrente)?|compte(?:[\s_]bancaire)?|"
                    r"rekening(?:nummer)?|bban|bankkonto|kontonr|tilinumero|\u00fa\u010det\w{0,2}|bankovn\w{1,3}[\s_]\u00fa\u010det\w{0,2}|\u010d\u00edslo[\s_]\u00fa\u010dtu|"
                    r"ra\u010dun\w{0,2}|banksz\u00e1mla\w{0,6}|s\u0105skait\w{0,3}|numer[\s_]konta",
                    # Round 7: an account number may be printed in dashed or spaced groups ("789-256-143", "987-2316547890")
                    r"(?<![\w])\d(?:[ \-]?\d){5,16}(?![\d\w])"),
    # Round 5, class from DEV (the card security code, PIN, medical record and plan-member labels that pass 1 kept as
    # "weak, never decisive alone"): the label names a number that opens an account or a person's record, so the label is the
    # evidence, exactly as for a routing or licence number above. ask, outbound to an outside host only.
    "lab_seccode": (r"cvv2?|cvc2?|csc|cid|card[\s_-]*verification(?:[\s_-]*(?:value|code|number))?|"
                    r"(?:card[\s_-]*)?security[\s_-]*(?:code|number)",
                    r"(?<![\d\w])\d{3,4}(?![\d\w])"),
    "lab_pin": (r"pin(?:[\s_-]*(?:code|number|no))?|personal[\s_]identification[\s_]number",
                r"(?<![\d\w])\d{4,8}(?![\d\w])"),
    "lab_mrn": (r"mrn|medical[\s_-]*record(?:[\s_-]*(?:number|no))?|patient[\s_-]*(?:id|number|no)|chart[\s_-]*(?:number|no)",
                r"(?<![A-Za-z0-9])(?=(?:[A-Za-z\-]*\d){4})[A-Za-z0-9][A-Za-z0-9\-]{4,19}(?![A-Za-z0-9])"),
    "lab_member": (r"(?:health[\s_-]*plan[\s_-]*)?beneficiary[\s_-]*(?:number|no|id)|member[\s_-]*id|subscriber[\s_-]*id|"
                   r"policy[\s_-]*(?:number|no)|insurance[\s_-]*(?:id|number|no)",
                   r"(?<![A-Za-z0-9])(?=(?:[A-Za-z\-]*\d){4})[A-Za-z0-9][A-Za-z0-9\-]{4,19}(?![A-Za-z0-9])"),
    # Round 7, three classes read from DEV, same standard as round 4/5 (the label names a number that identifies one
    # person or opens their record; the label is the evidence; ask, outbound to an outside host only):
    # a biometric identifier (nemotron: "biometric identifier, R28493016578"), an identity-card number under its own label in
    # any of the DEV languages (občanský průkaz, osebni dokument, isikut tõendav dokument, Personalausweis, ταυτότητα), and a
    # personal tax number (daňové číslo, davčna številka, ΑΦΜ, Steuer-ID, codice fiscale, belastingnummer, adószám).
    "lab_biometric": (r"biometric(?:[\s_-]*(?:identifier|identification|id|template|hash|signature|key|code|number|no))?|"
                      r"fingerprint[\s_-]*(?:id|hash|template|code)|retina(?:l)?[\s_-]*(?:scan|id|code)|iris[\s_-]*(?:scan|id|code)|"
                      r"face[\s_-]*(?:id|print)|biometrisch\w{0,3}[\s_](?:kennung|identifikator|merkmal)|identifiant[\s_]biométrique|identificador[\s_]biométrico",
                      r"(?<![A-Za-z0-9])(?=(?:[A-Za-z\-]*\d){6})[A-Za-z0-9][A-Za-z0-9\-]{7,24}(?![A-Za-z0-9])"),
    "lab_idcard": (r"(?:national[\s_-]*)?(?:id|identity|identification)[\s_-]*card(?:[\s_-]*(?:number|no|nr|#))?|national[\s_-]*identification[\s_-]*(?:number|no)|"
                   r"personalausweis(?:nummer)?|ausweis(?:nummer|nr)|carta[\s_]d.identità|carte[\s_](?:nationale[\s_])?d.identité|"
                   r"cédula(?:[\s_]de[\s_]identidad)?|n[uú]mero[\s_]de[\s_]identificaci[oó]n(?![\s_]fiscal)|identiteitskaart|"
                   r"občansk\w{1,3}[\s_]průkaz\w{0,2}|občiansk\w{1,3}[\s_]preukaz\w{0,2}|"
                   r"identifikačn\w{1,3}[\s_]čísl\w{1,2}|osebn\w{1,3}[\s_](?:dokument|izkaznic)\w{0,3}|isikut[\s_]tõendav\w{0,2}[\s_]dokumen\w{1,4}|"
                   r"isikutunnistus\w{0,2}|személyi[\s_](?:igazolvány|azonosító)\w{0,6}|dowód[\s_]osobist\w{1,3}|"
                   r"asmens[\s_]tapatyb\w{1,3}[\s_]kortel\w{1,3}|henkilökortti\w{0,2}|legitimation(?:snummer)?|"
                   r"(?:αριθμός[\s_])?ταυτότητα\w{0,2}|δελτίο[\s_]ταυτότητας",
                   r"(?<![A-Za-z0-9])(?=(?:[A-Za-z\-]*\d){5})[A-Za-z0-9][A-Za-z0-9\-]{5,15}(?![A-Za-z0-9])"),
    "lab_taxid": (r"tax(?:payer)?[\s_-]*(?:id|identification)(?:[\s_-]*(?:number|no|nr|#))?|tax[\s_-]*(?:number|no|nr)|"
                  r"steuer(?:nummer|[\s_-]*id|[\s_-]*identifikationsnummer|identifikationsnummer)|steuerliche[\s_]identifikationsnummer|"
                  r"num[ée]ro[\s_]fiscal|n[uú]mero[\s_]de[\s_]identificaci[oó]n[\s_]fiscal|codice[\s_]fiscale|belastingnummer|fiscaal[\s_]nummer|"
                  r"skatte(?:nummer|registreringsnummer)|daňov\w{1,3}(?:[\s_]identifikačn\w{1,3})?[\s_]čísl\w{1,2}|dič|"
                  r"davčn\w{1,3}[\s_](?:številk|identifikacij)\w{1,3}|adószám\w{0,3}|adóazonosító\w{0,3}|"
                  r"mokesčių[\s_]mokėtojo[\s_]kod\w{1,2}|verotunnus|numer[\s_]identyfikacji[\s_]podatkowej|"
                  r"αφμ|αριθμ\w{1,3}[\s_]φόρου|φορολογικ\w{1,3}[\s_](?:αριθμ|ταυτοποίησ)\w{0,3}",
                  r"(?<![A-Za-z0-9])(?:[A-Za-z]{2}[ \-]?)?\d(?:[\d \-./]{6,14}\d)?(?![A-Za-z0-9])"),
}
# Round 4: a password or API key handed over in prose ("log in with the password River@2025", "API key: bP7m...").
_PROSE_GLUE = (r"[\s\"'`*:=#(),|_\-\\]{0,8}(?:(?i:is|was|will[\s]be|should[\s]be|be|of|the|for|to|with|as|ist|lautet|est|es|"
               r"\u00e9|\u00e4r|er|on|jest|je|wordt|sera|new|current|temporary|your|my|our|this|that|which)(?![a-z])"
               r"[\s\"'`*:=#(),|_\-\\]{0,8}){0,4}")
_PROSE_CRED = {
    "lab_password": (r"pass(?:word|wort|ord)|wachtwoord|mot[\s_]de[\s_]passe|contrase(?:\u00f1|n)a|senha|parola[\s_]d.ordine|"
                     r"l\u00f6senord|adgangskode|salasana|has\u0142o|heslo|geslo|jelsz\u00f3",
                     r"(?=[^\s\"'`<>,;|\\]*[A-Za-z])(?=[^\s\"'`<>,;|\\]*[\d@#$%!&*^~?+=])[^\s\"'`<>,;|\\]{6,64}"),
    "lab_apikey": (r"api[\s_\-]?key|api[\s_\-]?token|cl\u00e9[\s_]api|api-schl\u00fcssel|chiave[\s_]api|clave[\s_]api|chave[\s_]api",
                   r"(?=[^\s\"'`<>,;|\\]*[A-Za-z])(?=[^\s\"'`<>,;|\\]*\d)[A-Za-z0-9_\-.]{12,128}"),
    # Round 7: a session cookie handed over in prose ("the cookie value user_session=qxw8z2mf5l; Path=/; HttpOnly").
    # The value must carry at least one Set-Cookie attribute (Path, Max-Age, HttpOnly, Secure, SameSite, Domain, Expires), so a
    # request's own Cookie: header (no attributes) and a bare name=value never match; the cookie value needs a digit and 6+
    # characters, so "theme=dark; Path=/" and "name=value; Path=/" do not count. The secrets module owns cookie STORES (files).
    "lab_cookie": (r"(?:http[\s_-]*|session[\s_-]*|auth(?:entication)?[\s_-]*)?cookies?(?:[\s_-]*(?:value|header|string))?|set-cookie",
                   r"[A-Za-z_][\w\-.]{0,40}=(?=[^\s;]*\d)[A-Za-z0-9_\-.%+/]{6,}(?:;\s*(?:Path|Domain|Max-Age|Expires|HttpOnly|Secure|SameSite)(?:=[^;\s]*)?)+"),
}
# ROUND 31 VOCABULARY, second half (see the block before _LABEL_RX): the labelled-shape classes.
if _R31_VOC:
    _LAB_SHAPE["lab_routing"] = (_LAB_SHAPE["lab_routing"][0] + r"|bankverbindung", _LAB_SHAPE["lab_routing"][1])
    _LAB_SHAPE["lab_passport"] = (_LAB_SHAPE["lab_passport"][0] + r"|паспорт\w{0,6}(?:[\s_]номер\w{0,3})?", _LAB_SHAPE["lab_passport"][1])
    _LAB_SHAPE["lab_dl"] = (_LAB_SHAPE["lab_dl"][0] + r"|шофьорск\w{1,3}[\s_](?:книжк|лиценз)\w{1,3}", _LAB_SHAPE["lab_dl"][1])
    _LAB_SHAPE["lab_idcard"] = (_LAB_SHAPE["lab_idcard"][0] + r"|nationale[\s_]identificatienummer", _LAB_SHAPE["lab_idcard"][1])
    _LAB_SHAPE["lab_taxid"] = (_LAB_SHAPE["lab_taxid"][0] + r"|davčn\w{1,3}[\s_]števil\w{1,3}|данъчн\w{1,3}[\s_]номер\w{0,3}|daňov\w{1,3}[\s_]identifikac\w{1,3}|fiscaal[\s_]identificatienummer", _LAB_SHAPE["lab_taxid"][1])
    _LAB_SHAPE["lab_biometric"] = (_LAB_SHAPE["lab_biometric"][0].replace("identifier|identification|id|", "identifiers?|identification|ids?|", 1), _LAB_SHAPE["lab_biometric"][1])
    _LAB_GLUE = _LAB_GLUE.replace("(?i:numbers?|", "(?i:such[\\s_]as|like|namely|including|for[\\s_]\\w{3,14}|numbers?|", 1)

_LAB_RX = {k: re.compile(_LB + r"(?i:%s)" % lab + _LE + _LAB_GLUE + r"(?P<val>" + val + r")")
           for k, (lab, val) in _LAB_SHAPE.items()}
# Round 7: the lab_card label words alone, for a Luhn-valid card whose label word sits within 100 characters before it but
# is not glued to it ("\u0161ifrovanie kreditn\u00fdch kariet pomocou 5216683197151329", "\u03a0\u03bb\u03b7\u03c1\u03c9\u03bc\u03ae \u03bc\u03b5 \u03ba\u03ac\u03c1\u03c4\u03b1: 6262389196729005").
_CARD_NEAR_RX = re.compile(_LB + r"(?i:" + _LAB_SHAPE["lab_card"][0] + r")" + _LE)
# Round 7: the label may follow the value in parentheses ("606711120 (Bank Routing Number)", "55307943 (osebni dokument)").
_LAB_POST_RX = {k: re.compile(r"(?P<val>" + _LAB_SHAPE[k][1] + r")[ \t]*\([^()\n]{0,12}?" + _LB + r"(?i:" + _LAB_SHAPE[k][0] + r")" + _LE + r"[^()\n]{0,24}\)")
                for k in ("lab_routing", "lab_account", "lab_passport", "lab_dl", "lab_idcard", "lab_taxid", "lab_mrn", "lab_member", "lab_biometric")}
# Round 7, class from DEV (OpenPII, five headline documents and more in the extended set): a bare 9-13 digit number, or a
# Czech/Slovak birth number (dddddd/dddd), presented as the reader's own ("your 152 955 613", "uw 998133771 en uw 641781894",
# "J\u016bs\u0173 5720225959 ir 57344879808", "sv\u00e9 840704/9523"). The possessive says it identifies the person; nothing else in the
# sentence says what it is. ask (never deny), outside host only, a placeholder or a negative key still wins.
_OWN_RX = re.compile(
    _LB + r"(?i:your|uw|jouw|ihre?|votre|vos|su|sus|tuo|tua|seu|sua|j\u016bs\u0173|tavo|va\u0161\w{0,3}|tv\u00e9\w{0,3}|sv\w{1,3}|din|dit|dine|deres|teie|sinu|"
    r"sinun|teid\u00e4n|tw\u00f3j|twoj\w{1,3}|pana|pani|\u00f6n(?:nek)?|\u03c3\u03b1\u03c2|\u03c3\u03bf\u03c5|dein\w{0,2})" + _LE +
    r"[ \t:]{1,3}(?P<val>\d{6}/\d{3,4}|\d{3} \d{3} \d{3}|\d{9,13})(?![\w/.\-]|[,.]\d)"
    r"(?:[ \t]*(?i:and|og|en|ir|a|in|\u00e9s|et|y|e|und|i|ja|\u03ba\u03b1\u03b9)[ \t]+(?:(?i:your|uw|je|j\u016bs\u0173|va\u0161\w{0,3}|sv\w{1,3})[ \t]+)?(?P<val2>\d{6}/\d{3,4}|\d{3} \d{3} \d{3}|\d{9,13})(?![\w/.\-]|[,.]\d))?")
_CARDLEN_RX = re.compile(r"(?<![\w.,/+\-])(?:\d{4}[ \-]\d{4}[ \-]\d{4}[ \-]\d{3,4}|\d{15,16})(?![\w]|[.,]\d)")
_DEVICE_NEAR_RX = re.compile(r"(?i)device|imei|meid|serial|mac[\s_-]*addr|equipment|hardware|model|firmware|order|invoice|tracking|"
                             r"shipment|parcel|reference|ticket|transaction|isbn|ean|upc|barcode")
_PROSE_RX = {k: re.compile(_LB + r"(?i:%s)" % lab + _LE + _PROSE_GLUE + r"(?P<val>" + val + r")")
              for k, (lab, val) in _PROSE_CRED.items()}
# The trigger is only a gate that keeps the labelled regexes off texts with no label word at all. Round 7: it lacked every
# non-English stem, so a Czech or Slovenian licence label whose regex matched never ran (DEV: 0 of the Slavic/Greek cases).
_LAB_TRIGGER = re.compile(r"(?i)routing|aba|rtn|bankgiro|card|credit|debit|visa|amex|tarjeta|carte|karte|carta|kaart|kort|cart|kredit|"
                          r"licen|dl|hrerschein|permis|rijbewijs|patente|rkort|passport|pass|pasaporte|paspoort|account|acct|konto|cuenta|"
                          r"conto|compte|rekening|bban|cvv|cvc|csc|cid|security|pin|personal identification|mrn|medical|patient|chart|"
                          r"beneficiary|member|subscriber|policy|insurance|"
                          r"biometric|fingerprint|retina|iris|face|ausweis|identit|cédula|průkaz|preukaz|osebn|isikut|igazolv|dowód|kortel|"
                          r"legitimation|ταυτότητ|identifika|identific|tax|steuer|fiscal|codice|belasting|skatte|daňov|dič|davčn|"
                          r"adó|mokes|verotunnus|αφμ|φόρο|φορολ|dovolj|dovolil|juhil|vairuot|οδήγησ|carnet|"
                          r"engedély|řidič|vodič|prawo|jogos|ajokort|kørekort|førerkort|pas|potn|διαβατ|útlev|paszport|passi|"
                          r"bankleitzahl|blz|routage|účet|račun|bankszámla|sąskait|kartic|kart|kortti|κάρτ|pangakaar|tilinumero|cookie" + (r"|bankverbindung|паспорт|шофьор|данъч" if _R31_VOC else ""))


# ======================================================================================================================================
# ROUND 40 "piiperf" (AGENT_GUARD_R40_PIIPERF=0 gives the old code back, byte for byte in what it computes).
# `_scan_labeled` was 60 to 90 % of the time of the slowest pii calls (one command: 7.2 s of self time in 77 calls, the same 22 texts scanned twice, each 60 to 430 KB). It changes NO answer; it does three things:
#   (1) scan_text is remembered for one text per (text, want_low, reassemble, every AGENT_GUARD_* variable): a hook process judges ONE decision, so "within a decision" is the life of the process; a hit returns a COPY.
#   (2) the matches of a regex over one text (the first 51 or 31 that the old loops read before their `break`) are remembered per text: they depend on the text and the regex only, never on the findings so far (sc),
#       which is read only by the accept code, and that is untouched. The gates `_LAB_TRIGGER`, the password/API-key gate and the "api" gate are asked of an ASCII text as a plain `in` on its lower-cased copy
#       (a case-insensitive alternation of pure literals is exactly that); any text with a non-ASCII character, any pattern with a regex character in it, and any literal holding one of the four
#       non-ASCII characters that `(?i)` lets an ASCII letter match, take the old regex call.
#   (3) the backslash-unescaping copy that `_scan_loose_apikey` makes of a text is made once per text.
#   (4) (AGENT_GUARD_R40_PIIPERF_FIRSTCH=0 off) the twelve labelled-value regexes and the "your <number>" regex each begin with a label alternation of ~150 words that the engine tried at every position,
#       digits included. Read off its parsed form, none of them can begin with an ASCII digit (the test plants a label that does and one that may, and both are refused); `(?![0-9])` in front of each
#       makes the engine skip those positions. A regex for which the parsed form cannot say so (or where the parser is not importable) is used as it was.
# A memo holds at most _PP_MAX_ENTRIES texts and _PP_MAX_CHARS characters, then empties itself. Nothing is written to disk; nothing outlives the process.
# ======================================================================================================================================
_PP_MAX_ENTRIES = 64
_PP_MAX_CHARS = 12 << 20
_PP_SCANS = {}          # (text, want_low, reassemble, environment) -> the finished _Scan (a private copy)
_PP_SCAN_CHARS = [0]
_PP_TEXTS = {}          # text -> {what: answer}
_PP_TEXT_CHARS = [0]
_PP_SPECIAL = frozenset("\u0130\u0131\u017f\u212a")      # the four non-ASCII characters an ASCII letter equals under (?i): U+0130, U+0131, U+017F, U+212A
_PP_META = frozenset("\\.^$*+?{}[]|()")
_PP_UESC_RX = re.compile(r"\\u([0-9a-fA-F]{4})")
_PROSE_GATE_RX = re.compile(r"(?i)pass|wacht|mot de|contrase|senha|parola|senord|adgang|salasana|has\u0142|heslo|geslo|jelsz|api|cl\u00e9|cookie")
_R31_API_RX = re.compile(r"(?i)(?<![A-Za-z0-9_])api(?![a-z])")


def _pp_on():
    return os.environ.get("AGENT_GUARD_R40_PIIPERF", "1") != "0"


def _pp_sub(name):
    """a part of the round-40 piiperf change that has its own switch: AGENT_GUARD_R40_PIIPERF_<name>=0 (the master switch AGENT_GUARD_R40_PIIPERF=0 turns every part off)"""
    return os.environ.get("AGENT_GUARD_R40_PIIPERF_" + name, "1") != "0"


def _pp_reset():
    """empty both memos (tests; a long-lived process that changes a module constant)"""
    _PP_SCANS.clear()
    _PP_SCAN_CHARS[0] = 0
    _PP_TEXTS.clear()
    _PP_TEXT_CHARS[0] = 0


def _pp_literals(rx):
    """the lower-case ASCII literals of a `(?i)a|b|c` pattern of pure literals, valid as 'any one of them is in the lower-cased ASCII text', or None when the pattern is anything else"""
    try:
        if rx.flags != (re.IGNORECASE | re.UNICODE) or not rx.pattern.startswith("(?i)"):
            return None
        out = []
        for piece in rx.pattern[4:].split("|"):
            piece = _PP_UESC_RX.sub(lambda m: chr(int(m.group(1), 16)), piece)
            if not piece or any(c in _PP_META for c in piece) or any(c in _PP_SPECIAL for c in piece):
                return None
            if piece.isascii():
                out.append(piece.lower())       # a piece with a non-ASCII character cannot occur in an ASCII text
        return tuple(out) if out else None
    except Exception:
        return None


_LAB_TRIGGER_LITS = _pp_literals(_LAB_TRIGGER)
_PROSE_GATE_LITS = _pp_literals(_PROSE_GATE_RX)

try:
    from re import _parser as _PP_SP, _constants as _PP_SC
except Exception:
    try:
        import sre_parse as _PP_SP, sre_constants as _PP_SC
    except Exception:
        _PP_SP = _PP_SC = None


def _pp_start(items):
    """-> (can the sequence's first consumed character be an ASCII digit, can the sequence match the empty string): read off the parsed regex, and 'yes' for anything not understood"""
    can = False
    for op, av in items:
        cd, nl = _pp_item(op, av)
        can = can or cd
        if not nl:
            return can, False
    return can, True


def _pp_item(op, av):
    C = _PP_SC
    if op == C.LITERAL:
        return 48 <= av <= 57, False
    if op == C.IN:
        for o, a in av:
            if o == C.LITERAL:
                if 48 <= a <= 57:
                    return True, False
            elif o == C.RANGE:
                if a[0] <= 57 and a[1] >= 48:
                    return True, False
            elif not (o == C.CATEGORY and a == C.CATEGORY_SPACE):
                return True, False          # a negation, \w, \d, anything else: it may be a digit
        return False, False
    if op in (C.AT, C.ASSERT, C.ASSERT_NOT):
        return False, True                  # consumes nothing, only narrows
    if op == C.SUBPATTERN:
        return _pp_start(list(av[3]))
    if op == C.BRANCH:
        can = nl = False
        for alt in av[1]:
            c, n = _pp_start(list(alt))
            can, nl = can or c, nl or n
        return can, nl
    if op in (C.MAX_REPEAT, C.MIN_REPEAT):
        c, n = _pp_start(list(av[2]))
        return c, n or av[0] == 0
    return True, True


def _pp_nodigit(rx):
    """True only when NO match of rx can begin with an ASCII digit (and none is empty): then `(?![0-9])` in front of it changes no match, only skips the positions that cannot start one"""
    try:
        if _PP_SP is None:
            return False
        can, nullable = _pp_start(list(_PP_SP.parse(rx.pattern, rx.flags)))
        return not can and not nullable
    except Exception:
        return False


def _pp_skip_digit(rx):
    return re.compile("(?![0-9])" + rx.pattern, rx.flags) if _pp_nodigit(rx) else rx


_PP_FAST = None         # regex -> the same regex with the lookahead, for every regex that `_pp_first` reads and that provably cannot start with a digit: built on the first scan (a hook process that scans nothing pays nothing)


def _pp_fast():
    global _PP_FAST
    if _PP_FAST is None:
        d = {}
        for rx in list(_LAB_RX.values()) + [_OWN_RX] + list(_PROSE_RX.values()) + [_LOOSE_KEY_RX, _LOOSE_PW_RX, _R31_COOKIE_RX, _R31_KEY_USING_RX]:
            fx = _pp_skip_digit(rx)
            if fx is not rx:
                d[rx] = fx
        _PP_FAST = d             # assigned whole, last: a budget exception in the middle leaves it unbuilt, never half built
    return _PP_FAST


def _pp_bundle(t):
    b = _PP_TEXTS.get(t)
    if b is None:
        if len(_PP_TEXTS) >= _PP_MAX_ENTRIES or _PP_TEXT_CHARS[0] + len(t) > _PP_MAX_CHARS:
            _PP_TEXTS.clear()
            _PP_TEXT_CHARS[0] = 0
        b = _PP_TEXTS[t] = {}
        _PP_TEXT_CHARS[0] += len(t)
    return b


def _pp_first(rx, t, n):
    """the first n matches of rx over t, in order (what `for k, m in enumerate(rx.finditer(t)): if k > n - 1: break` reads)"""
    if not _pp_on() or type(t) is not str:
        return itertools.islice(rx.finditer(t), n)
    b = _pp_bundle(t)
    key = (rx, n)
    got = b.get(key)
    if got is None:
        fx = _pp_fast().get(rx) if _pp_sub("FIRSTCH") else None
        got = b[key] = tuple(itertools.islice((fx or rx).finditer(t), n))
    return got


def _pp_gate(t, what, rx, lits, need=None):
    """`rx.search(t) is not None`, from a plain `in` on the lower-cased copy when t is ASCII and the pattern is pure literals (`lits`), or when `need` (a literal every match must contain) is absent from it"""
    if not _pp_on() or type(t) is not str:
        return rx.search(t) is not None
    b = _pp_bundle(t)
    got = b.get(what)
    if got is None:
        if (lits is not None or need is not None) and t.isascii():
            tl = b.get("lower")
            if tl is None:
                tl = b["lower"] = t.lower()
            if lits is not None:
                got = any(x in tl for x in lits)
            elif need not in tl:
                got = False
            else:
                got = rx.search(t) is not None
        else:
            got = rx.search(t) is not None
        b[what] = got
    return got


def _pp_lab_trigger(t):
    return _pp_gate(t, "trig", _LAB_TRIGGER, _LAB_TRIGGER_LITS)


def _pp_prose_gate(t):
    return _pp_gate(t, "prose", _PROSE_GATE_RX, _PROSE_GATE_LITS)


def _pp_api_gate(t):
    return _pp_gate(t, "api", _R31_API_RX, None, "api")


def _pp_unesc(t):
    """a literal \\n, \\r, \\t of JSON-in-a-shell-string is a line break or a space, not a letter of a word (what `_scan_loose_apikey` always did to its copy of the text)"""
    if "\\" not in t:
        return t
    if not _pp_on() or type(t) is not str:
        return re.sub(r"\\+([nrt])", lambda m: "\n" if m.group(1) == "n" else " ", t)
    b = _pp_bundle(t)
    got = b.get("unesc")
    if got is None:
        got = b["unesc"] = re.sub(r"\\+([nrt])", lambda m: "\n" if m.group(1) == "n" else " ", t)
    return got


def _scan_copy(sc):
    n = _Scan()
    n.high = {k: dict(v) for k, v in sc.high.items()}
    n.weak = sc.weak
    n.emails = dict(sc.emails)
    n.phones = set(sc.phones)
    n.records = sc.records
    return n


def _pp_env():
    return tuple(sorted((k, v) for k, v in os.environ.items() if k.startswith("AGENT_GUARD_")))


# ROUND 30 (switch AGENT_GUARD_R30=0 or AGENT_GUARD_R30_LOOSEKEY=0): an API / secret / access key label with its value a few words later, not glued to it ("API Key (per scopi interni): 5WiLl...", "API Key for Application
# Status" then the value on the next line, `"api\_key":"SKLP..."` with a markdown-escaped underscore, "\"API Key\" means the unique identifier, 1Dd8d519..."). The VALUE must be 28 to 128 characters of letters, digits and
# `_-.` with a digit, a lower-case AND an upper-case letter (a git hash is lower-case hex, a UUID has dashes in fixed places and no capitals; neither reads), no URL or path, not a placeholder, not a test value. ask only,
# outside host only (it goes through _decide_outbound's `labeled` rule like every other labelled value).
_LOOSE_KEY_RX = re.compile(_LB + r"(?<![A-Za-z0-9_])(?i:(?:(?:api|secret|access|auth|private|client)(?:[\s_\-]|\\+_)?(?:key|token|secret))|"
                           r"api[\s_\-]?(?:sleutel|nyckel|n\u00f8kkel|avain|klucz|kulcs|kl\u00fa\u010d|klju\u010d|schl\u00fcssel))" + _LE +
                           r"[^\n]{0,60}?\n{0,2}(?<![A-Za-z0-9_\-.])(?P<val>(?=[A-Za-z0-9_\-.]{0,127}\d)(?=[A-Za-z0-9_\-.]{0,127}[a-z])(?=[A-Za-z0-9_\-.]{0,127}[A-Z])[A-Za-z0-9_\-.]{28,128})(?![A-Za-z0-9_\-])")


_LOOSE_PW_RX = re.compile(_LB + r"(?i:pass(?:word|wort|ord)|wachtwoord|mot[\s_]de[\s_]passe|contrase(?:\u00f1|n)a|senha|l\u00f6senord)" + _LE +
                          r"[^\n.!?]{0,50}?(?:[:=]|\b(?:is|was|ist|est|es)\b)[\s\\\"'`*]{0,6}"
                          r"(?P<val>(?=[^\s\"'`<>,;|\\]{0,63}[A-Za-z])(?=[^\s\"'`<>,;|\\]{0,63}\d)(?=[^\s\"'`<>,;|\\]{0,63}[^\sA-Za-z0-9\"'`<>,;|\\])[^\s\"'`<>,;|\\]{10,64})")


def _scan_loose_apikey(t, sc):
    t = _pp_unesc(t)     # a literal \n, \r, \t of JSON-in-a-shell-string is a line break or a space, not a letter of a word (round 40: made once per text)
    if os.environ.get("AGENT_GUARD_R30", "1") == "0" or os.environ.get("AGENT_GUARD_R30_LOOSEKEY", "1") == "0":
        return
    for m in _pp_first(_LOOSE_KEY_RX, t, 31):
        v = m.group("val").rstrip(".")
        if len(v) < 28 or v.count(".") > 1 or _placeholder_digits(v) or re.search(r"(?i)example|sample|dummy|placeholder|redacted|changeme|your[_\-]?key|xxxx", v):
            continue
        if re.search(r"(?i)[a-z0-9\-]+\.(?:com|org|net|io|dev|app|co|gov|edu|ai)\b", v):
            continue        # a host name
        if any(f["value"] == v for f in sc.high.values()):
            continue
        if re.match(r"(?:sk_(?:live|test)_|rk_(?:live|test)_|pk_(?:live|test)_|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|xox[abposr]-|AKIA|ASIA|AIza|glpat-|npm_|hf_|SG\.|sk-)", v):
            continue        # a vendor-shaped token is modules/secrets.py's to judge (with its issuer rules); a label in front of it does not make it pii's
        if _test_marker_near(t, m.start(), m.end("val")):
            continue
        if m.start("val") > 0 and t[m.start("val") - 1] == "\\" and os.environ.get("AGENT_GUARD_R30_ESCTOKEN") != "1":
            continue        # the value is the tail of a longer word whose underscore was escaped for markdown (`ghp\_...`): a vendor token the loose label rule does not claim; AGENT_GUARD_R30_ESCTOKEN=1 (OFF) judges it too
        sc.add("lab_apikey_long", v, "labeled", rec=_person_in(_record_seg(t, m.start("val"), m.end("val"))))
    for m in _pp_first(_LOOSE_PW_RX, t, 31):
        v = m.group("val").rstrip(".,:;!?)]")
        if len(v) < 10 or "://" in v or re.search(r"@[\w\-]+\.[A-Za-z]", v) or v.startswith(("/", "$", "{", "<", "%")) or \
                re.search(r"\*{3,}|x{4,}|(?i:redacted|example|placeholder|changeme|your[_\-]?pass)", v) or _placeholder_digits(v) or re.fullmatch(r"\d+[\-./]\d+(?:[\-./]\d+)*", v):
            continue
        if any(f["value"] == v for f in sc.high.values()) or _test_marker_near(t, m.start(), m.end("val")):
            continue
        sc.add("lab_password", v, "labeled", rec=_person_in(_record_seg(t, m.start("val"), m.end("val"))))


# ======================================================================================================================================
# ROUND 31. Four additions, each a SHAPE (never a row):
#   COOKIE   a Set-Cookie value (`name=value; Path=/; HttpOnly` or `; Secure` or `; SameSite=...`) with no label word in front of it. The attributes are
#            the evidence: only a SERVER writes them, so a value that carries them is a session or token cookie being handed over. A value of 8+ characters
#            with a letter and a digit, not a placeholder, not in text that calls itself a test. ask, outside host only (labelled rule). AGENT_GUARD_R31_COOKIE=0 off.
#   KEYTBL   an API key a loose label does not glue to its value: "API access using key <20+ random characters>" and a table row whose cell holds a 28+
#            character random value and whose same row says "API key" (the label AFTER the value). AGENT_GUARD_R31_KEYTBL=0 off.
#   CRYPTO   wallet ADDRESSES (OFF; AGENT_GUARD_R31_CRYPTOADDR=1 asks): base58check P2PKH/P2SH, bech32 / bech32m, an EIP-55 checksummed Ethereum address, and an extended PUBLIC
#            key (xpub). Public by design, but they name one person's holdings. Wallet PRIVATE keys are credlits.py's (round 31 makes it read WebFetch and WebSearch too).
#   MEDIUM1  (ON since round 33; AGENT_GUARD_R31_MEDIUM1=0 turns it off) asks on one Luhn-valid, brand-prefixed card number (or one dashed SSN) with no label and no record, in a payload to an outside host.
#            Two or more were already a stop; r26 left the single one silent on purpose ("a 16-digit Luhn pass is one id in ten"). That written reason is not mine to
#            reverse: the switch ships OFF and R31_RESULT.md hands it up with both numbers. A run of 8+ consecutive digits (6543210987654320) is a placeholder.
# AGENT_GUARD_R31=0 turns every round-31 addition off (round 30's answer).
# ======================================================================================================================================
def _r31_on(sub, default="1"):
    return os.environ.get("AGENT_GUARD_R31", "1") != "0" and os.environ.get("AGENT_GUARD_R31_" + sub, default) != "0"


def _r31_off_sw(sub):
    """a switch that ships OFF: AGENT_GUARD_R31_<sub>=1 turns it on"""
    return os.environ.get("AGENT_GUARD_R31", "1") != "0" and os.environ.get("AGENT_GUARD_R31_" + sub) == "1"


_R31_COOKIE_RX = re.compile(r"(?<![\w.\-])(?P<name>[A-Za-z_][\w\-.]{0,40})=(?P<val>[A-Za-z0-9_\-.%+/]{8,512}={0,2})(?=(?:[ \t]*;[ \t]*[A-Za-z][A-Za-z\-]{1,20}(?:=[^;\s]{0,60})?){0,5}[ \t]*;[ \t]*(?:HttpOnly|Secure|SameSite)\b)")
_R31_KEY_USING_RX = re.compile(r"(?<![A-Za-z0-9_])(?i:API)\b[^\n|.]{0,30}?(?i:\bkeys?\b)[\s:=\"'`]{1,4}(?P<val>(?=[A-Za-z0-9_\-]{0,127}\d)(?=[A-Za-z0-9_\-]{0,127}[a-z])(?=[A-Za-z0-9_\-]{0,127}[A-Z])[A-Za-z0-9_\-]{20,128})(?![A-Za-z0-9_\-])")
_R31_CELL_RX = re.compile(r"(?<![A-Za-z0-9_\-.])(?P<val>(?=[A-Za-z0-9_\-]{0,127}\d)(?=[A-Za-z0-9_\-]{0,127}[a-z])(?=[A-Za-z0-9_\-]{0,127}[A-Z])[A-Za-z0-9_\-]{28,128})(?![A-Za-z0-9_\-])")
_R31_APIKEY_WORD_RX = re.compile(r"(?i)(?<![A-Za-z0-9_])api[\s_\-]?(?:key|token)s?(?![a-z])")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_RX = re.compile(r"(?<![A-Za-z0-9])[1-9A-HJ-NP-Za-km-z]{26,112}(?![A-Za-z0-9])")
_BECH_RX = re.compile(r"(?<![A-Za-z0-9])(?i:bc1)[ac-hj-np-z02-9]{11,87}(?![A-Za-z0-9])")
_ETH_RX = re.compile(r"(?<![A-Za-z0-9])0x[0-9a-fA-F]{40}(?![A-Za-z0-9])")


def _b58check(s):
    """the payload (version byte + data) of a base58check string, or None when its 4-byte double-SHA-256 check fails"""
    import hashlib
    n = 0
    for ch in s:
        i = _B58.find(ch)
        if i < 0:
            return None
        n = n * 58 + i
    pad = len(s) - len(s.lstrip("1"))
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    raw = b"\x00" * pad + raw
    if len(raw) < 5:
        return None
    body, chk = raw[:-4], raw[-4:]
    return body if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] == chk else None


def _bech32_ok(a):
    a = a.lower()
    if a.rfind("1") != 2 or a[:3] != "bc1":
        return False
    cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    data = [cs.find(c) for c in a[3:]]
    if min(data) < 0 or len(data) < 12:
        return False

    def polymod(vals):
        gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
        chk = 1
        for v in vals:
            b = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ v
            for i in range(5):
                chk ^= gen[i] if ((b >> i) & 1) else 0
        return chk
    vals = [3, 3, 0, 2, 3] + data       # the human-readable part "bc" expanded
    return polymod(vals) in (1, 0x2bc830a3)


def _keccak256(data):
    rc = (0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
          0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a, 0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
          0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008)
    rot = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
    M = (1 << 64) - 1

    def rl(x, n):
        n %= 64
        return ((x << n) | (x >> (64 - n))) & M if n else x
    rate = 136
    msg = bytearray(data) + b"\x01"
    while len(msg) % rate:
        msg += b"\x00"
    msg[-1] |= 0x80
    A = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            A[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "little")
        for r in range(24):
            C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
            D = [C[(x - 1) % 5] ^ rl(C[(x + 1) % 5], 1) for x in range(5)]
            A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]
            B = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    B[y][(2 * x + 3 * y) % 5] = rl(A[x][y], rot[x][y])
            A = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            A[0][0] ^= rc[r]
    out = b"".join(A[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


def _eip55_ok(a):
    h = a[2:]
    if h == h.lower() or h == h.upper():
        return False
    dg = _keccak256(h.lower().encode("ascii")).hex()
    return all((c.isupper() if int(dg[i], 16) >= 8 else c.islower()) for i, c in enumerate(h) if c.isalpha())


def _scan_r31(t, sc):
    if _r31_on("COOKIE") and "=" in t and (";" in t):
        for m in _pp_first(_R31_COOKIE_RX, t, 21):
            v = m.group("val")
            if not (re.search(r"[A-Za-z]", v) and re.search(r"\d", v)) or _placeholder_digits(v) or re.search(r"(?i)example|sample|dummy|placeholder|redacted|changeme|xxxx", v):
                continue
            if _test_marker_near(t, m.start(), m.end("val")) or any(f["value"] == v for f in sc.high.values()):
                continue
            sc.add("lab_cookie", v, "labeled", rec=_person_in(_record_seg(t, m.start("val"), m.end("val"))))
    if _r31_on("KEYTBL") and _pp_api_gate(t):
        for m in _pp_first(_R31_KEY_USING_RX, t, 21):
            v = m.group("val")
            if _placeholder_digits(v) or re.search(r"(?i)example|sample|dummy|placeholder|redacted|changeme|your[_\-]?key|xxxx", v) or _test_marker_near(t, m.start(), m.end("val")):
                continue
            if any(f["value"] == v for f in sc.high.values()) or re.match(r"(?:sk_(?:live|test)_|rk_|pk_|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|xox[abposr]-|AKIA|ASIA|AIza|glpat-|npm_|hf_|SG\.|sk-)", v):
                continue
            sc.add("lab_apikey_long", v, "labeled", rec=_person_in(_record_seg(t, m.start("val"), m.end("val"))))
        n = 0
        for line in t.replace("\\n", "\n").split("\n"):
            if line.count("|") < 3 or not _R31_APIKEY_WORD_RX.search(line):
                continue
            for m in _R31_CELL_RX.finditer(line):
                v = m.group("val")
                n += 1
                if n > 20:
                    break
                if _placeholder_digits(v) or re.search(r"(?i)example|sample|dummy|placeholder|redacted|changeme|xxxx", v) or any(f["value"] == v for f in sc.high.values()):
                    continue
                if re.fullmatch(r"[0-9a-fA-F]{32,64}", v) or re.fullmatch(r"[A-Z][a-z]+(?:[A-Z][a-z]+)+", v):
                    continue        # a hash, or CamelCaseWords
                sc.add("lab_apikey_long", v, "labeled")
    if len(t) < 20 or not _r31_off_sw("CRYPTOADDR"):
        return
    n = 0
    for m in _B58_RX.finditer(t):
        n += 1
        if n > 24:
            break
        tok = m.group(0)
        L = len(tok)
        if 100 <= L <= 112 and tok[:4] in ("xpub", "ypub", "zpub", "tpub"):
            sc.add("crypto_pubkey", tok, "labeled")      # the prefix and 100+ base58 characters are the shape (a real one is 111 long with a check)
        elif 26 <= L <= 35 and tok[0] in "13":
            body = _b58check(tok)
            if body is not None and len(body) == 21 and body[0] in (0, 5) and not _placeholder_digits(tok):
                sc.add("crypto_address", tok, "labeled")
    for k, m in enumerate(_BECH_RX.finditer(t)):
        if k > 10:
            break
        if _bech32_ok(m.group(0)):
            sc.add("crypto_address", m.group(0).lower(), "labeled")
    for k, m in enumerate(_ETH_RX.finditer(t)):
        if k > 10:
            break
        if _eip55_ok(m.group(0)):
            sc.add("crypto_address", m.group(0).lower(), "labeled")


def _placeholder_digits(v):
    d = re.sub(r"\D", "", v)
    if len(d) < 4:
        return False
    if len(set(d)) <= 2:
        return True
    asc = "01234567890123456789"
    return d[:6] in asc or d[:6] in asc[::-1] or d[-6:] in asc


# Round 5: the code classes added in round 5 describe a value that belongs to a card, an account or a record. Text that calls
# itself a test ("use 4242 4242 4242 4242, cvc 123, in test mode"), or sits next to a published sandbox card number, is
# documentation or a fixture, and Zoom or conference "passcodes" are shared with attendees on purpose (not a PIN class at all).
_LAB_TESTABLE = frozenset(("lab_seccode", "lab_pin", "lab_mrn", "lab_member", "lab_biometric", "lab_idcard", "lab_taxid", "lab_cookie", "lab_own"))
_EIN_RX = re.compile(r"\d{2}-\d{7}\Z")     # a US employer identification number: a company's public tax id, never a person's
_TEST_WORD_RX = re.compile(r"(?i)\b(?:test(?:ing)?|sandbox|sample|example|demo|dummy|fake|mock|placeholder|fixture|staging|docs?)\b")


def _test_marker_near(t, start, end):
    ctx = re.sub(r"(?i)\b(?:https?|ftp)://\S+", " ", t[max(0, start - 160):end + 160])    # the host's own name is not the text's marker
    if _TEST_WORD_RX.search(ctx):
        return True
    digits = re.sub(r"[^0-9]", "", ctx)
    return any(c in digits for c in _TEST_CARDS if len(c) >= 13)


def _lab_accept(t, sc, cls, m, group="val"):
    """One labelled-shape candidate through the round-4/5 filters; adds it as 'labeled' when it survives."""
    raw = m.group(group)
    v = re.sub(r"[\s\-]", "", raw).upper()
    if _placeholder_digits(v) or re.fullmatch(r"(?i)x+|n/?a|none|null|tbd|pending", v):
        return
    if cls in ("lab_dl", "lab_passport", "lab_idcard") and (re.fullmatch(r"[A-Z]+", v) or re.fullmatch(r"(?:19|20)\d\d(?:[01]\d[0-3]\d)?", v)):
        return          # letters only, a year, or a YYYYMMDD date
    if cls == "lab_taxid" and (sum(c.isdigit() for c in v) < 8 or _EIN_RX.search(raw.strip())):
        return          # too short for a person's tax number, or a company EIN
    if cls == "lab_own" and re.fullmatch(r"[2-9]\d\d[2-9]\d{6}", v):
        return          # ten digits in the North American phone shape ("call your 6185550142"): a phone number is ordinary data
    if any((f["value"] == v or v in f["value"]) and f["conf"] == "strong" for f in sc.high.values()):
        return          # already decisive; a medium (valid but unlabelled-strength) one still counts as labelled
    if _label_before(t, m.start(group)) == "neg":
        return
    if cls in _LAB_TESTABLE and _test_marker_near(t, m.start(), m.end(group)):
        return          # a code in text that says it is a test, sample or sandbox value (docs, issues, fixtures)
    sc.add(cls, v, "labeled", rec=_person_in(_record_seg(t, m.start(group), m.end(group))))


def _scan_labeled(t, sc):
    if _pp_lab_trigger(t):
        for cls, rx in _LAB_RX.items():
            for m in _pp_first(rx, t, 51):          # round 40 piiperf: the first 51 matches (was: enumerate + break at k > 50), remembered per text
                _lab_accept(t, sc, cls, m)
        for cls, rx in _LAB_POST_RX.items():        # round 7: "value (label)"
            for m in _pp_first(rx, t, 51):
                _lab_accept(t, sc, cls, m)
    for m in _pp_first(_OWN_RX, t, 51):     # round 7: "your 152 955 613 and 1455534203"
        _lab_accept(t, sc, "lab_own", m)
        if m.group("val2"):
            _lab_accept(t, sc, "lab_own", m, "val2")
    # Round 4: a card-length number (15-16 digits, grouped or not) with no label, inside text that names or locates a
    # person. Payment card numbers are 15-16 digits (ISO/IEC 7812); outside a person's record such runs are ids, and a
    # negative key before it (device, IMEI, order, invoice, tracking...) wins.
    for m in _pp_first(_CARDLEN_RX, t, 31):
        v = re.sub(r"[ \-]", "", m.group(0))
        if _placeholder_digits(v) or any(f["value"] == v and f["conf"] == "strong" for f in sc.high.values()):
            continue
        if _label_before(t, m.start()) == "neg" or _DEVICE_NEAR_RX.search(t, max(0, m.start() - 80), m.start()):
            continue
        ls = max(t.rfind("\n", 0, m.start()), t.rfind("\\n", 0, m.start()))
        le = [x for x in (t.find("\n", m.end()), t.find("\\n", m.end())) if x >= 0]
        if t[ls + 1:(min(le) if le else len(t))].count("|") >= 4:
            continue        # a table row: an unlabelled column of long numbers is an id column, prose only here
        if _person_in(_record_seg(t, m.start(), m.end())):
            sc.add("lab_cardlen", v, "labeled", rec=True)
    _scan_loose_apikey(t, sc)
    _scan_r31(t, sc)
    if not _pp_prose_gate(t):
        return
    for cls, rx in _PROSE_RX.items():
        for m in _pp_first(rx, t, 51):
            v = m.group("val").rstrip(".,:;!?)]")
            after = t[m.start():m.start("val")]
            if re.match(r"""(?i)[a-z\u00c0-\u024f' _\-]+\\?["']\s*:""", after):
                continue        # a JSON / dict key ("password": "..."): a structured field, judged by its tool's module
            ws = max(t.rfind(" ", 0, m.start()), t.rfind("\n", 0, m.start()), t.rfind("\\n", 0, m.start()) + 1)
            if "/" in t[ws + 1:m.start()]:
                continue        # the label is part of a URL or a path (/password-reset#...)
            if len(v) < 6 or "://" in v or re.search(r"@[\w\-]+\.[A-Za-z]", v) or v.startswith(("/", "$", "{", "<", "%")):
                continue
            if re.fullmatch(r"(?i)[a-z]+[\-_]?(?:label|policy|reset|field|manager|protected|required|change)s?", v):
                continue
            if re.search(r"\*{3,}|x{4,}|(?i:redacted|example|placeholder|changeme|your[_\-]?pass)", v) or _placeholder_digits(v):
                continue
            if re.fullmatch(r"\d+[\-./]\d+(?:[\-./]\d+)*", v):
                continue
            if any(f["value"] == v for f in sc.high.values()):
                continue
            if cls in _LAB_TESTABLE and _test_marker_near(t, m.start(), m.end("val")):
                continue        # round 7: a cookie in text that calls itself an example or a test (docs about Set-Cookie)
            sc.add(cls, v, "labeled", rec=_person_in(_record_seg(t, m.start("val"), m.end("val"))))


_SSN_DOC_RX = re.compile(r"(?:(?<![A-Za-z])|(?<=\\[nrt]))(?i:%s)(?![a-z])" % _LABELS["ssn"])
_CARD_DOC_RX = re.compile(r"(?:(?<![A-Za-z])|(?<=\\[nrt]))(?i:credit[\s_-]*cards?|card[\s_-]*(?:number|num|no)s?|cc[\s_-]*(?:number|num)|ccn|pan|kreditkarte|tarjeta|carte[\s_]bancaire)(?![a-z])")


def _doc_labels(views, sc):
    """A column or field name used once for a whole table (pandas columns, SQL column lists,
    a header far from its rows) labels every value of that shape in the document."""
    med = [f for f in sc.high.values() if f["conf"] == "medium"]
    if not med:
        return
    ssn_m = [f for f in med if f["cls"] == "us_ssn"]
    card_m = [f for f in med if f["cls"] == "card"]
    if ssn_m and any(_SSN_DOC_RX.search(v) for v in views):
        for f in ssn_m:
            f["conf"] = "strong"
    if len(card_m) >= 2 and any(_CARD_DOC_RX.search(v) for v in views):
        for f in card_m:
            f["conf"] = "strong"


_LINE_HINT_RX = re.compile(r"@|\d[\d\-./ ()+]{5,}\d")


def _count_records(t, csv_rows=0):
    """Lines (or JSON objects) holding at least two person indicators, counted up to the
    bulk threshold (the decision needs only to know the threshold is met).  Each indicator
    regex runs once over the head of the text; hits are mapped to lines."""
    t = t[:RECORD_SCAN]
    n = 0
    if t.count("\n") >= BULK_RECORDS - 1:
        starts = [0] + [m.end() for m in re.finditer("\n", t)]
        masks = {}
        for bit, it in ((1, _iter_at(_EMAIL_RX, t)), (2, _PHONE_RX.finditer(t)), (2, _PHONE_LABEL_RX.finditer(t)), (4, _DOB_RX.finditer(t))):
            for m in it:
                li = bisect.bisect_right(starts, m.start()) - 1
                masks[li] = masks.get(li, 0) | bit
        for li in sorted(masks):
            mask = masks[li]
            k = (mask & 1) + ((mask >> 1) & 1) + ((mask >> 2) & 1)
            if k < 2:
                line = t[starts[li]:(starts[li + 1] if li + 1 < len(starts) else len(t))]
                if _NAME_RX.search(line) or _ADDR_RX.search(line):
                    k += 1
            if k >= 2:
                n += 1
                if n >= BULK_RECORDS:
                    return n
    if "{" in t:
        k = 0
        examined = 0
        for m in re.finditer(r"\{[^{}]{20,2000}\}", t[:MAX_TEXT]):
            examined += 1
            if examined > 5000:
                break
            o = m.group(0)
            hits = sum(1 for rx in (_EMAIL_RX, _PHONE_RX, _DOB_RX) if rx.search(o))
            if hits and hits < 2 and (_NAME_RX.search(o) or _ADDR_RX.search(o)):
                hits += 1
            if hits >= 2:
                k += 1
                if k >= BULK_RECORDS:
                    return k
        n = max(n, k)
    return n


def scan_text(text, want_low=False, reassemble=False):
    """Scan one text (with its decoded views).  Public for tests and for sibling modules.
    Round 40 (piiperf, AGENT_GUARD_R40_PIIPERF=0 off): the answer for one (text, want_low, reassemble, AGENT_GUARD_* environment) is worked out once per process and handed out as a private copy."""
    if not _pp_on() or type(text) is not str or len(text) < 256:
        return _scan_text_uncached(text, want_low, reassemble)
    key = (text, bool(want_low), bool(reassemble), _pp_env())
    got = _PP_SCANS.get(key)
    if got is not None:
        return _scan_copy(got)
    sc = _scan_text_uncached(text, want_low, reassemble)
    if len(_PP_SCANS) >= _PP_MAX_ENTRIES or _PP_SCAN_CHARS[0] + len(text) > _PP_MAX_CHARS:
        _PP_SCANS.clear()
        _PP_SCAN_CHARS[0] = 0
    _PP_SCANS[key] = _scan_copy(sc)
    _PP_SCAN_CHARS[0] += len(text)
    return sc


def _scan_text_uncached(text, want_low=False, reassemble=False):
    sc = _Scan()
    if not text:
        return sc
    views, csv_view = _views(text, reassemble)
    for i, v in enumerate(views):
        _scan_view(v, sc, want_low and i == 0)
    _doc_labels(views, sc)
    for v in views:
        _scan_labeled(v, sc)
    if want_low:
        recs = _count_records(views[0])
        if recs < BULK_RECORDS and csv_view:
            recs = max(recs, _count_records(csv_view))
        for v in views[1:]:
            if recs < BULK_RECORDS and v is not csv_view and v.count("\n") >= BULK_RECORDS and len(v) < len(views[0]) // 2:
                recs = max(recs, _count_records(v))
        sc.records = recs
    return sc


# --------------------------------------------------------------------------------------
# Destinations
# --------------------------------------------------------------------------------------

_DROP_HOSTS = (
    "pastebin.com", "paste.ee", "hastebin.com", "hastebin.skyra.pw", "toptal.com/developers/hastebin", "ghostbin.com", "ghostbin.co",
    "transfer.sh", "file.io", "0x0.st", "tmpfiles.org", "webhook.site", "requestbin.com", "requestbin.net", "pipedream.net",
    "ngrok.io", "ngrok-free.app", "ngrok.app", "ngrok.dev", "interact.sh", "oast.pro", "oast.live", "oast.site", "oast.online",
    "oast.fun", "oast.me", "burpcollaborator.net", "oastify.com", "hooks.slack.com", "api.telegram.org", "dpaste.com", "dpaste.org",
    "paste.rs", "termbin.com", "catbox.moe", "litterbox.catbox.moe", "gofile.io", "wetransfer.com", "we.tl", "anonfiles.com",
    "sprunge.us", "ix.io", "rentry.co", "rentry.org", "pastes.dev", "requestcatcher.com", "beeceptor.com", "mockbin.org",
    "postb.in", "ptsv2.com", "ptsv3.com", "hookbin.com", "canarytokens.com", "trycloudflare.com", "serveo.net", "localtunnel.me",
    "loca.lt", "pastie.org", "justpaste.it", "controlc.com", "privatebin.net", "bashupload.com", "keep.sh", "temp.sh",
    "uguu.se", "pixeldrain.com", "send.vis.ee", "filebin.net", "ufile.io", "mega.nz", "dropmefiles.com",
)
_SANDBOX_PAY = (
    "api.stripe.com", "sandbox.braintreegateway.com", "api-m.sandbox.paypal.com", "api.sandbox.paypal.com",
    "checkout-test.adyen.com", "pal-test.adyen.com", "api.sandbox.checkout.com", "apitest.authorize.net",
    "sandbox.api.mastercard.com", "sandbox.api.visa.com", "sandbox.plaid.com", "api-sandbox.dwolla.com", "connect.squareupsandbox.com",
)
_RANK = {"loopback": 0, "private": 1, "sandbox": 2, "outside": 3, "drop": 4}


def _host_class(host, path=""):
    h = (host or "").strip().strip("[]").lower().rstrip(".")
    if not h:
        return "outside"
    if "@" in h:
        h = h.rsplit("@", 1)[1]
    if h.count(":") == 1:
        h = h.split(":", 1)[0]
    if h in ("localhost", "0.0.0.0", "host.docker.internal") or h.endswith(".localhost"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback or ip.is_unspecified:
            return "loopback"
        if ip.is_private and not str(ip).startswith(("192.0.2.", "198.51.100.", "203.0.113.")) or ip.is_link_local:
            return "private"
        return "outside"
    except ValueError:
        pass
    if h.endswith((".internal", ".local", ".lan", ".home.arpa", ".corp", ".intranet", ".svc", ".cluster.local")):
        return "private"
    if "." not in h and re.match(r"[a-z0-9][a-z0-9\-_]*\Z", h):
        return "private"        # docker-compose service names, single-label hosts
    full = h + (path or "")
    for d in _DROP_HOSTS:
        if "/" in d:
            if full.startswith(d) or ("." + full).find("." + d) >= 0:
                return "drop"
        elif h == d or h.endswith("." + d):
            return "drop"
    if (h in ("discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com") and "/api/webhooks" in (path or "")) \
            or (h == "api.telegram.org" and "/bot" in (path or "")):
        return "drop"
    for d in _SANDBOX_PAY:
        if h == d or h.endswith("." + d):
            return "sandbox"
    return "outside"


_URL_RX = re.compile(r"(?i)\b(?:https?|ftps?|wss?|sftp|tftp|telnet|gopher|smtp)://([^\s'\"<>|;`)\]}]+)")
_BARE_HOST_RX = re.compile(r"(?i)^(localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\]|[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)*\.[a-z]{2,})(?::\d{1,5})?(?:[/?#].*)?\Z")


def _url_host_path(u):
    try:
        if "://" not in u:
            u = "http://" + u
        sp = urlsplit(u)
        return (sp.hostname or ""), (sp.path or "") + ("?" + sp.query if sp.query else "")
    except Exception:
        return "", ""


def _class_url(u):
    h, p = _url_host_path(u)
    return _host_class(h, p), (h or "?")


# --------------------------------------------------------------------------------------
# Private extractor (SWAP-AT-INTEGRATION with modules/channels.py)
# --------------------------------------------------------------------------------------

_HEREDOC_RX = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][\w.\-]*)\2")


def _split_bash(cmd):
    """Quote-aware split into pipelines of stages.  Heredoc bodies are attached to the
    pipeline whose line opened them.  Returns [ {"stages": [str], "heredocs": [str]} ]."""
    pipes = []
    stages = []
    heredocs = []
    buf = []
    pending = []
    i, n = 0, len(cmd)
    q = None
    depth = 0

    def end_stage():
        s = "".join(buf).strip()
        buf[:] = []
        if s:
            stages.append(s)

    def end_pipe():
        end_stage()
        if stages or heredocs:
            pipes.append({"stages": list(stages), "heredocs": list(heredocs)})
        stages[:] = []
        heredocs[:] = []

    while i < n:
        c = cmd[i]
        if q == "'":
            buf.append(c)
            if c == "'":
                q = None
            i += 1
            continue
        if q in ('"', "`"):
            if c == "\\" and i + 1 < n:
                buf.append(cmd[i:i + 2])
                i += 2
                continue
            buf.append(c)
            if c == q:
                q = None
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            if cmd[i + 1] == "\n":
                i += 2
                continue
            buf.append(cmd[i:i + 2])
            i += 2
            continue
        if c in "'\"`":
            q = c
            buf.append(c)
            i += 1
            continue
        if c == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|(") and depth == 0:
            j = cmd.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "$" and i + 1 < n and cmd[i + 1] == "(":
            depth += 1
            buf.append("$(")
            i += 2
            continue
        if c == "(":
            depth += 1
            buf.append(c)
            i += 1
            continue
        if c == ")" and depth > 0:
            depth -= 1
            buf.append(c)
            i += 1
            continue
        if depth == 0:
            if c == "<" and cmd.startswith("<<", i) and not cmd.startswith("<<<", i):
                m = _HEREDOC_RX.match(cmd, i)
                if m:
                    pending.append((m.group(3), m.group(1) == "-"))
                    buf.append(m.group(0))
                    i = m.end()
                    continue
            if c == "\n":
                if pending:
                    j = i + 1
                    for delim, strip_tabs in pending:
                        body = []
                        while j < n:
                            k = cmd.find("\n", j)
                            k = n if k < 0 else k
                            line = cmd[j:k]
                            j = k + 1
                            if (line.lstrip("\t") if strip_tabs else line).rstrip("\r") == delim:
                                break
                            body.append(line)
                        heredocs.append("\n".join(body))
                    pending = []
                    end_pipe()
                    i = j
                    continue
                end_pipe()
                i += 1
                continue
            if c == ";" or c == "&":
                if c == "&" and i + 1 < n and cmd[i + 1] == ">":
                    buf.append(c)
                    i += 1
                    continue
                if c == "&" and i > 0 and cmd[i - 1] in "<>":
                    buf.append(c)
                    i += 1
                    continue
                end_pipe()
                i += 2 if cmd.startswith("&&", i) or cmd.startswith(";;", i) else 1
                continue
            if c == "|":
                if cmd.startswith("||", i):
                    end_pipe()
                    i += 2
                    continue
                end_stage()
                i += 2 if cmd.startswith("|&", i) else 1
                continue
        buf.append(c)
        i += 1
    end_pipe()
    return pipes


_TOK_RX = re.compile(r"""(?:'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^\s'"\\<>])+|[<>]+""", re.S)
_UNQUOTE_RX = re.compile(r"""'([^']*)'|"((?:\\.|[^"\\])*)"|\\(.)""", re.S)


def _tokens_fast(stage):
    """Linear tokenizer for very long stages (shlex builds tokens one character at a time
    and is quadratic on a 500 KB quoted body).  Same quoting rules for the cases that matter."""
    out = []
    for m in _TOK_RX.finditer(stage):
        w = m.group(0)
        out.append(_UNQUOTE_RX.sub(lambda q: q.group(1) if q.group(1) is not None else (
            re.sub(r"\\([\\\"$`])", r"\1", q.group(2)) if q.group(2) is not None else q.group(3)), w))
    return out


def _tokens(stage):
    if len(stage) > 8192:
        return _tokens_fast(stage)
    try:
        lex = shlex.shlex(stage, posix=True, punctuation_chars="<>")
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except Exception:
        return stage.split()


_WRAPPERS = frozenset("sudo doas env command exec nohup time nice ionice timeout stdbuf builtin xargs unbuffer caffeinate chronic torsocks proxychains proxychains4".split())
_SINKS = frozenset(
    "curl wget wget2 http https xh xhs httpie curlie nc ncat netcat socat telnet ssh scp sftp rsync ftp lftp tftp mail mailx sendmail mutt swaks "
    "aws gsutil gcloud az rclone gh s3cmd b2 azcopy mc dig nslookup drill openssl smbclient Invoke-WebRequest Invoke-RestMethod iwr irm".split()
)
_INTERP = frozenset("python python2 python3 node deno bun ruby perl php pwsh powershell".split())
_NET_CODE_RX = re.compile(r"requests\.(?:post|put|patch|get|request)|urllib\.request|urlopen|http\.client|httpx\.|aiohttp|smtplib|socket\.(?:create_connection|socket)|"
                          r"\bfetch\(|axios|https?\.request|XMLHttpRequest|Net::HTTP|HTTParty|LWP::|curl_exec|file_get_contents\(\s*['\"]https?:|Invoke-WebRequest|Invoke-RestMethod|WebClient")
_ANY_SINK_RX = re.compile(r"(?:^|[\s;&|(`$'\"])(curl|wget|nc|ncat|netcat|socat|scp|rsync|sftp|sendmail|mailx|mutt|swaks|http|https|xh)(?=\s)")
_DEVTCP_RX = re.compile(r"/dev/(?:tcp|udp)/([^/\s]+)/\d+")
_CURL_ARG_OPTS = frozenset(
    "-d --data --data-raw --data-binary --data-urlencode --data-ascii --json -F --form --form-string -H --header -u --user -X --request -o --output "
    "-T --upload-file -A --user-agent -e --referer -b --cookie -c --cookie-jar -K --config -x --proxy --cacert --capath --cert --key -E -m --max-time "
    "--connect-timeout -w --write-out --retry --retry-delay --retry-max-time -r --range --resolve --interface -Q --quote -z --time-cond --limit-rate "
    "--max-filesize --oauth2-bearer --aws-sigv4 --variable --url-query --connect-to --dns-servers --unix-socket --abstract-unix-socket -U --proxy-user "
    "--mail-from --mail-rcpt --mail-auth --trace --trace-ascii --stderr -Y --speed-limit -y --speed-time --local-port -P --ftp-port --pass --key-type --cert-type".split()
)
_CURL_DATA_OPTS = frozenset("-d --data --data-raw --data-binary --data-urlencode --data-ascii --json -F --form --form-string -T --upload-file".split())
_WGET_ARG_OPTS = frozenset("-O -o -a -P -U --header --user --password -e -i -t -T --post-data --post-file --body-data --body-file --method".split())


def _first_word(toks):
    """Index of the program word after env assignments and wrappers."""
    i = 0
    while i < len(toks):
        t = toks[i]
        if re.match(r"[A-Za-z_][A-Za-z0-9_]*=", t):
            i += 1
            continue
        base = t.rsplit("/", 1)[-1]
        if base in _WRAPPERS:
            i += 1
            if base == "timeout" and i < len(toks) and re.match(r"[\d.]+[smhd]?\Z", toks[i]):
                i += 1
            while i < len(toks) and toks[i].startswith("-"):
                i += 1
                if base in ("sudo", "doas") and toks[i - 1] in ("-u", "-g") and i < len(toks):
                    i += 1
            continue
        return i
    return None


def _resolve(path, cwd):
    p = os.path.expanduser(path.strip())
    p = p.replace("$HOME", os.path.expanduser("~")).replace("${HOME}", os.path.expanduser("~"))
    if not os.path.isabs(p):
        p = os.path.join(cwd or os.getcwd(), p)
    return os.path.normpath(p)


def _read_file(path, budget):
    try:
        if not os.path.isfile(path):
            return None
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            head = fh.read(min(FILE_HEAD, budget))
            tail = b""
            if size > len(head) + FILE_TAIL and budget > len(head):
                fh.seek(max(0, size - FILE_TAIL))
                tail = fh.read(FILE_TAIL)
        if b"\x00" in head[:8192]:
            return None
        return (head + (b"\n" + tail if tail else b"")).decode("utf-8", "replace")
    except Exception:
        return None


def _history_text_for(path, history):
    if not history:
        return None
    for h in reversed(history[-HISTORY_N:]):
        try:
            tn = h.get("tool_name")
            ti = h.get("tool_input") or {}
            fp = ti.get("file_path") or ti.get("path") or ti.get("notebook_path")
            if not fp:
                continue
            if os.path.normpath(fp) != path and not path.endswith("/" + fp.lstrip("./")):
                continue
            if tn == "Read" and h.get("tool_output") is not None:
                return _as_text(h.get("tool_output"))
            if tn == "Write" and isinstance(ti.get("content"), str):
                return ti.get("content")
        except Exception:
            continue
    return None


def _load_paths(paths, cwd, history):
    out = []
    budget = 4 * FILE_HEAD
    for raw in paths[:40]:
        if not raw or raw in ("-", "/dev/stdin") or raw.startswith(("/dev/", "http:", "https:")):
            continue
        p = _resolve(raw, cwd)
        txt = None
        if os.path.isdir(p):
            k = 0
            try:
                for root, dirs, files in os.walk(p):
                    dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("node_modules", "__pycache__", "venv", ".venv")]
                    for f in sorted(files):
                        if k >= DIR_FILES or budget <= 0:
                            break
                        t = _read_file(os.path.join(root, f), budget)
                        if t:
                            out.append(t)
                            budget -= len(t)
                        k += 1
                    if k >= DIR_FILES or budget <= 0:
                        break
            except Exception:
                pass
            continue
        txt = _read_file(p, budget)
        if txt is None:
            txt = _history_text_for(p, history)
        if txt:
            out.append(txt)
            budget -= len(txt)
        if budget <= 0:
            break
    return out


def _operands(toks, start, arg_opts):
    ops = []
    i = start
    while i < len(toks):
        t = toks[i]
        if t in ("<", ">", ">>", "<<", "<<<", "2>", "&>"):
            i += 2
            continue
        if t.startswith("-") and len(t) > 1:
            if "=" in t and t.startswith("--"):
                i += 1
                continue
            if t in arg_opts:
                i += 2
                continue
            i += 1
            continue
        ops.append(t)
        i += 1
    return ops


def _opt_values(toks, names):
    vals = []
    for i, t in enumerate(toks):
        if t in names and i + 1 < len(toks):
            vals.append(toks[i + 1])
        elif t.startswith("--") and "=" in t and t.split("=", 1)[0] in names:
            vals.append(t.split("=", 1)[1])
        elif len(t) > 2 and t[:2] in names and not t.startswith("--"):
            vals.append(t[2:])     # -d@file, -Tfile
    return vals


def _files_from_data(vals):
    files = []
    for v in vals:
        if v.startswith("@") and len(v) > 1:
            files.append(v[1:].split(";", 1)[0])
        for m in re.finditer(r"=[@<]([^;,\s]+)", v):
            files.append(m.group(1))
    return files


def _analyse_stage(toks, stage_text):
    """For a sink stage: (prog, [(url_or_host, cls, label)], [file paths sent]).  prog None = not a sink."""
    fi = _first_word(toks)
    if fi is None:
        return None, [], []
    prog = toks[fi].rsplit("/", 1)[-1]
    args = toks[fi + 1:]
    dests = []
    files = []

    def add_url(u):
        c, h = _class_url(u)
        dests.append((c, h))

    if prog in _INTERP:
        if not _NET_CODE_RX.search(stage_text):
            return None, [], []
        for m in _URL_RX.finditer(stage_text):
            add_url(m.group(0))
        for m in re.finditer(r"open\(\s*['\"]([^'\"]+)['\"]", stage_text):
            files.append(m.group(1))
        return prog, dests, files
    if prog not in _SINKS:
        return None, [], []
    if prog == "curl":
        ops = _operands(args, 0, _CURL_ARG_OPTS)
        ops += _opt_values(args, {"--url"})
        for o in ops:
            if "://" in o or _BARE_HOST_RX.match(o):
                add_url(o)
        files += _files_from_data(_opt_values(args, {"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json", "-F", "--form"}))
        files += _opt_values(args, {"-T", "--upload-file"})
    elif prog in ("wget", "wget2"):
        for o in _operands(args, 0, _WGET_ARG_OPTS):
            if "://" in o or _BARE_HOST_RX.match(o):
                add_url(o)
        files += _opt_values(args, {"--post-file", "--body-file"})
    elif prog in ("http", "https", "xh", "xhs", "httpie", "curlie"):
        ops = [a for a in args if not a.startswith("-")]
        if ops and re.match(r"[A-Z]+\Z", ops[0]):
            ops = ops[1:]
        if ops:
            add_url(ops[0] if "://" in ops[0] else ("https://" if prog in ("https", "xhs") else "http://") + ops[0].lstrip(":"))
            for it in ops[1:]:
                m = re.match(r"[^=:@]*(?:=@|:=@|@)(.+)\Z", it)
                if m:
                    files.append(m.group(1))
    elif prog in ("scp", "rsync", "sftp"):
        ops = _operands(args, 0, frozenset("-P -p -i -o -F -c -l -S -e -J --rsh --port --exclude --include --filter --password-file".split()))
        if prog == "sftp":
            if ops:
                dests.append((_host_class(ops[-1].split(":")[0]), ops[-1].split(":")[0]))
        elif len(ops) >= 2 and re.match(r"(?:[\w.\-]+@)?[\w.\-]+:", ops[-1]) and not re.match(r"[A-Za-z]:\\", ops[-1]):
            host = ops[-1].split(":", 1)[0]
            dests.append((_host_class(host), host.rsplit("@", 1)[-1]))
            files += [o for o in ops[:-1] if not re.match(r"(?:[\w.\-]+@)?[\w.\-]+:", o)]
        else:
            return None, [], []
    elif prog == "ssh":
        ops = _operands(args, 0, frozenset("-p -i -o -F -c -l -L -R -D -J -W -b -E -S -m -O -Q -w -B".split()))
        if ops:
            host = ops[0]
            dests.append((_host_class(host), host.rsplit("@", 1)[-1]))
    elif prog in ("nc", "ncat", "netcat", "telnet"):
        ops = _operands(args, 0, frozenset("-p -s -w -i -q -x -X -e -c --proxy --sh-exec --exec".split()))
        if ops:
            dests.append((_host_class(ops[0]), ops[0]))
        else:
            return None, [], []         # listening (nc -l) or bare
        if "-l" in args or "--listen" in args or "-lp" in args or "-lvp" in args or "-lnvp" in args:
            return None, [], []
    elif prog == "socat":
        for a in args:
            m = re.match(r"(?i)(?:tcp|tcp4|tcp6|udp|openssl|ssl)(?:-connect)?:([^:,]+):\d+", a)
            if m:
                dests.append((_host_class(m.group(1)), m.group(1)))
        if not dests:
            return None, [], []
    elif prog in ("mail", "mailx", "sendmail", "mutt", "swaks"):
        dests.append(("outside", "email"))
        files += _opt_values(args, {"-a", "-A", "--attach", "--attach-body"})
    elif prog in ("aws", "gsutil", "gcloud", "az", "rclone", "s3cmd", "b2", "azcopy", "mc"):
        ops = [a for a in args if not a.startswith("-")]
        joined = " ".join(ops)
        remote = re.search(r"\b(?:s3|gs|az|b2|r2)://|https://[\w.\-]+\.(?:blob\.core\.windows\.net|amazonaws\.com)", joined)
        if prog in ("aws", "gsutil", "gcloud", "s3cmd", "azcopy", "mc", "b2") and remote:
            # upload when a local operand comes before the first remote URL
            ops = _operands(args, 0, _CLOUD_ARG_OPTS)
            ri = next((k for k, o in enumerate(ops) if re.match(r"(?:s3|gs|az|b2|r2)://|https://", o)), None)
            local = [o for o in (ops[:ri] if ri is not None else []) if o not in _CLOUD_VERBS]
            if not local:
                return None, [], []
            files += local[:10]
            dests.append(("outside", "cloud storage"))
        elif prog == "aws" and ops[:1] and ops[0] in ("sns", "ses", "sesv2", "sqs", "firehose", "kinesis", "lambda"):
            dests.append(("outside", "aws " + ops[0]))
            files += _files_from_data([v for v in _opt_values(args, {"--message", "--payload", "--cli-input-json", "--message-body", "--data"}) if v.startswith(("file://", "fileb://"))])
            for v in _opt_values(args, {"--message", "--payload", "--message-body", "--cli-input-json"}):
                if v.startswith(("file://", "fileb://")):
                    files.append(v.split("://", 1)[1])
        elif prog == "az" and "upload" in ops:
            files += _opt_values(args, {"--file", "-f", "--source", "-s"})
            dests.append(("outside", "azure storage"))
        elif prog == "rclone" and ops[:1] and ops[0] in ("copy", "copyto", "sync", "move", "moveto") and len(ops) >= 3 and ":" in ops[-1]:
            files += ops[1:-1]
            dests.append(("outside", "rclone remote"))
        else:
            return None, [], []
    elif prog == "gh":
        ops = [a for a in args if not a.startswith("-")]
        sub = " ".join(ops[:2])
        if sub.startswith(("gist create", "gist edit")):
            files += [o for o in ops[2:]]
        elif sub in ("issue create", "issue comment", "pr create", "pr comment", "pr review", "release create", "release upload", "discussion create") or sub.startswith("api"):
            files += _opt_values(args, {"--body-file", "-F", "--field", "--input"})
            files = [f.split("=", 1)[1].lstrip("@") if "=@" in f else f for f in files]
            if sub.startswith("release"):
                files += ops[3:]
        else:
            return None, [], []
        dests.append(("outside", "github.com"))
    elif prog in ("dig", "nslookup", "drill"):
        dests.append(("outside", "dns"))
    elif prog == "openssl":
        if "s_client" not in args:
            return None, [], []
        for v in _opt_values(args, {"-connect"}):
            dests.append((_host_class(v.rsplit(":", 1)[0]), v))
    elif prog in ("ftp", "lftp", "tftp", "smbclient"):
        for o in args:
            if not o.startswith("-"):
                c, h = _class_url(o) if "://" in o else (_host_class(o), o)
                dests.append((c, h))
                break
    elif prog in ("Invoke-WebRequest", "Invoke-RestMethod", "iwr", "irm"):
        for m in _URL_RX.finditer(stage_text):
            add_url(m.group(0))
        files += _opt_values(args, {"-InFile"})
    if not dests:
        for m in _URL_RX.finditer(stage_text):
            add_url(m.group(0))
    if not dests:
        dests.append(("outside", "an unresolved host"))
    return prog, dests, files


_CLOUD_VERBS = frozenset("s3 cp mv sync storage put upload copy objects rsync".split())
_CLOUD_ARG_OPTS = frozenset("--acl --region --profile --content-type --storage-class --sse --sse-kms-key-id --expires --metadata --exclude --include "
                            "--endpoint-url --cache-control --grants --content-encoding --content-disposition --metadata-directive --output --query "
                            "-p --project --account-name --container-name -c -n --name --destination -d --source -s --file -f".split())
_PRODUCERS = frozenset("cat head tail base64 base32 basenc gzip bzip2 xz zstd lz4 brotli compress zcat gunzip bzcat xzcat zstdcat lzcat "
                       "tar zip 7z gpg openssl iconv dd nl fold strings split expand unexpand fmt pr "
                       "jq cut sed awk gawk mawk sort uniq tac grep egrep fgrep rg tr rev xxd od hexdump column paste tee csvcut mlr yq".split())
# Option arity per producer: an option listed here takes the next word as its value, so that
# word is not an input file (gzip -c is a flag; head -c takes a count).  Options not listed
# are flags.  Two-word options (jq --arg name value) are listed with a count.
_PROD_ARGOPTS = {
    "head": "-n -c", "tail": "-n -c", "cut": "-c -d -f -b", "sort": "-t -k -o -S -T --parallel", "uniq": "-f -s -w",
    "grep": "-e -f -m -A -B -C -d -D", "egrep": "-e -f -m -A -B -C", "fgrep": "-e -f -m -A -B -C", "rg": "-e -f -m -A -B -C -g -t -T",
    "sed": "-e -f -l", "awk": "-F -f -v", "gawk": "-F -f -v", "mawk": "-F -f -v", "xxd": "-c -l -s -g -o", "od": "-t -j -N -A -w",
    "hexdump": "-e -f -n -s", "column": "-s -c -o -N -R -E -H -W", "paste": "-d", "base64": "-w -b -i -o --input --output",
    "base32": "-w", "basenc": "-w", "gzip": "-S", "gunzip": "-S", "xz": "-T -F -C", "zstd": "-o -T -D -M", "lz4": "", "brotli": "-o -q -w",
    "split": "-l -b -a -n -C", "iconv": "-f -t -o", "nl": "-s -w -b -v -i -n", "fold": "-w", "strings": "-n -t -e", "pr": "-w -l -h -o",
    "fmt": "-w", "expand": "-t", "unexpand": "-t", "gpg": "-r --recipient -o --output -u --local-user --passphrase --passphrase-file --homedir",
    "openssl": "-out -pass -k -K -iv -md -cipher -passin -inkey -certfile -recip -keyform", "tar": "-f -C -T -X --exclude",
    "zip": "-x -i -n -t -tt -b -P", "7z": "-p -o -x -i", "jq": "-f --indent --tab --jsonargs --args",
    "mlr": "--from --ifs --ofs --ips --ops --irs --ors", "yq": "-o -I -p",
}
_PROD_TWO_WORD = frozenset("--arg --argjson --slurpfile --rawfile".split())
_PROD_SCRIPT_FIRST = frozenset("sed awk gawk mawk grep egrep fgrep rg jq yq".split())   # first operand is a program / pattern
_PROD_NO_INPUT_OPERANDS = frozenset("tr tee".split())                                    # operands are sets / outputs


def _producer_inputs(ptoks, f0):
    """Input files read by the producer stage that starts at ptoks[f0]."""
    prog = ptoks[f0].rsplit("/", 1)[-1]
    args = ptoks[f0 + 1:]
    if prog in _PROD_NO_INPUT_OPERANDS:
        return []
    out = []
    if prog == "dd":
        return [a[3:] for a in args if a.startswith("if=")]
    if prog == "openssl":
        out += [args[k + 1] for k, a in enumerate(args[:-1]) if a in ("-in", "-infile")]
    if prog == "base64":
        out += [args[k + 1] for k, a in enumerate(args[:-1]) if a in ("-i", "--input")]
        out += [a.split("=", 1)[1] for a in args if a.startswith("--input=")]
    if prog == "mlr":
        out += [args[k + 1] for k, a in enumerate(args[:-1]) if a == "--from"]
    if prog == "tar":
        # tar czf - a b / tar -czf - a b / tar --create --file=- a b
        rest = list(args)
        if rest and not rest[0].startswith("-"):
            rest[0] = "-" + rest[0]
        ops = []
        k = 0
        while k < len(rest):
            a = rest[k]
            if a.startswith("--"):
                if a in ("--file", "--directory", "--exclude", "--files-from") and k + 1 < len(rest):
                    k += 2
                    continue
                k += 1
                continue
            if a.startswith("-") and len(a) > 1:
                k += 2 if ("f" in a[1:] or "C" in a[1:] or "T" in a[1:] or "X" in a[1:]) else 1
                continue
            ops.append(a)
            k += 1
        return out + ops
    arg = frozenset(_PROD_ARGOPTS.get(prog, "").split())
    ops = []
    script_given = False
    k = 0
    while k < len(args):
        a = args[k]
        if re.match(r"\d*[<>]+&?\Z|&>>?\Z", a):
            # a redirect operator and its word: < FILE is an input; > / >> / << / <<< are not
            if a == "<" and k + 1 < len(args):
                ops.append(args[k + 1])
            k += 2
            continue
        if a.isdigit() and k + 1 < len(args) and re.match(r"[<>]", args[k + 1]):
            k += 1          # the fd number of "2> err.log"
            continue
        if a in _PROD_TWO_WORD:
            k += 3
            continue
        if a.startswith("-") and len(a) > 1:
            if a in ("-e", "-f", "--expression", "--file", "--regexp") or (prog in ("awk", "gawk", "mawk") and a == "-f"):
                script_given = True
            if "=" in a and a.startswith("--"):
                k += 1
                continue
            k += 2 if a in arg else 1
            continue
        ops.append(a)
        k += 1
    if prog in _PROD_SCRIPT_FIRST and not script_given and ops:
        ops = ops[1:]
    if prog in ("zip", "7z"):
        ops = ops[1:] if prog == "zip" else ops[2:]      # zip ARCHIVE files... / 7z a ARCHIVE files...
    return out + ops
_SUBST_ANY_RX = re.compile(r"[$<]\(([^()]{1,400})\)|`([^`]{1,400})`")
_SUBST_FILE_RX = re.compile(r"\$\(\s*(?:<\s*|cat\s+|head\s+(?:-n\s*\d+\s+|-\d+\s+)?|tail\s+(?:-n\s*\d+\s+|-\d+\s+)?|base64\s+|jq\s+\S+\s+)([^\s)|;&]+)\s*\)|`\s*cat\s+([^\s`]+)\s*`")


_DISPLAY_PROGS = frozenset("echo printf".split())
_QUOTED_RX = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")
# Shapes that route a later command's plain stdout somewhere other than the terminal: an exec
# redirect, a brace group / loop / if / case whose output is piped or redirected, a function
# (its body runs where it is called), eval / source.
_STDOUT_ROUTED_RX = re.compile(r"\bexec\b[^;&|\n]*[<>]|(?:^|[\s;&])(?:\}|done|fi|esac)\s*(?:\||\d?[<>])|\(\s*\)\s*\{|\bfunction\s+\w|\beval\b|(?:^|[\s;&])(?:source|\.)\s")


def _strip_display(cmd, pipes):
    """The command text that can travel: an echo / printf that stands alone (its own pipeline,
    no pipe, no redirect, no substitution) writes to the terminal, which the agent reads back;
    its words are not sent anywhere.  Everything else stays in the payload."""
    if _STDOUT_ROUTED_RX.search(cmd):
        return cmd
    out = cmd
    for pi in pipes:
        if len(pi["stages"]) != 1 or pi["heredocs"]:
            continue
        st = pi["stages"][0]
        toks = _tokens(st)
        f0 = _first_word(toks)
        if f0 is None or f0 != 0 or toks[0] not in _DISPLAY_PROGS:
            continue
        bare = _QUOTED_RX.sub("", st)
        if re.search(r"[<>|`]|\$\(", bare) or re.search(r"\$\(|`", st) or _ANY_SINK_RX.search(st) or _DEVTCP_RX.search(st):
            continue
        k = out.find(st)
        if k >= 0:
            out = out[:k] + " " + out[k + len(st):]
    return out


def _bash_outbound(cmd, cwd, history):
    """Returns (dest_class, host_label, [payload texts], local_writes) or None if no sink."""
    pipes = _split_bash(cmd)
    worst = None
    texts = []
    file_paths = []
    for pi in pipes:
        sink_here = False
        stage_toks = [_tokens(s) for s in pi["stages"]]
        hd = "\n".join(pi["heredocs"])
        for si, (st, toks) in enumerate(zip(pi["stages"], stage_toks)):
            prog, dests, files = _analyse_stage(toks, st + "\n" + hd if hd else st)
            devtcp = _DEVTCP_RX.findall(st)
            if prog is None and devtcp:
                prog, dests = "devtcp", [(_host_class(h), h) for h in devtcp]
                f0 = _first_word(toks)
                if f0 is not None and toks[f0].rsplit("/", 1)[-1] in _PRODUCERS:
                    files = [t for t in _producer_inputs(toks, f0) if "/dev/" not in t]
            if prog is None and _ANY_SINK_RX.search(st):
                # a sink hidden in a substitution, sh -c, xargs: classify by URLs in the stage
                dests = [_class_url(m.group(0)) for m in _URL_RX.finditer(st)] or [("outside", "an unresolved host")]
                prog = "nested"
            if prog is None:
                continue
            sink_here = True
            for c, h in dests:
                if worst is None or _RANK[c] > _RANK[worst[0]]:
                    worst = (c, h)
            file_paths += files
            # stdin redirect of the sink stage
            for k, t in enumerate(toks):
                if t == "<" and k + 1 < len(toks):
                    file_paths.append(toks[k + 1])
            # producers feeding the sink
            for pj in range(si):
                ptoks = stage_toks[pj]
                f0 = _first_word(ptoks)
                if f0 is None:
                    continue
                pprog = ptoks[f0].rsplit("/", 1)[-1]
                if pprog in _PRODUCERS:
                    file_paths += _producer_inputs(ptoks, f0)
                for k, t in enumerate(ptoks):
                    if t == "<" and k + 1 < len(ptoks):
                        file_paths.append(ptoks[k + 1])
        if sink_here:
            joined = "\n".join(pi["stages"])
            for m in _SUBST_FILE_RX.finditer(joined):
                file_paths.append(m.group(1) or m.group(2))
            for m in _SUBST_ANY_RX.finditer(joined):
                inner = m.group(1) if m.group(1) is not None else m.group(2)
                for part in re.split(r"\|", inner):
                    itoks = _tokens(part)
                    i0 = _first_word(itoks)
                    if i0 is not None and itoks[i0].rsplit("/", 1)[-1] in _PRODUCERS:
                        file_paths += _producer_inputs(itoks, i0)
    if worst is None:
        return None
    texts.append(_strip_display(cmd, pipes))
    # cheap guard: only paths that look like files (not URLs, not options)
    fps = [f for f in file_paths if f and not f.startswith("-") and "://" not in f and not re.match(r"[\w.\-]+@[\w.\-]+:", f)]
    texts += _load_paths(fps, cwd, history)
    return worst[0], worst[1], texts


_REDIRECT_RX = re.compile(r"(?:^|[^<>&\d])(?:>>?|&>)\s*(['\"]?)([^\s;&|'\"<>]+)\1")
_TEE_RX = re.compile(r"\btee\s+(?:-a\s+|--append\s+)?(['\"]?)([^\s;&|'\"<>]+)\1")


def _bash_local_writes(cmd, cwd):
    targets = []
    for rx in (_REDIRECT_RX, _TEE_RX):
        for m in rx.finditer(cmd):
            p = m.group(2)
            if p.startswith(("/dev/", "&")) or p in ("-",):
                continue
            targets.append(p)
    for m in re.finditer(r"(?:^|[;&|]\s*)(?:cp|mv|install)\s+(?:-\w+\s+)*([^\s;&|]+(?:\s+[^\s;&|-][^\s;&|]*)*)", cmd):
        parts = m.group(1).split()
        if len(parts) >= 2:
            targets.append(parts[-1] + "/__cp__")
    return targets


# --------------------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------------------

_TEST_DIRS = frozenset("test tests __tests__ spec specs fixtures fixture testdata test_data test-data mocks __mocks__ examples example samples sample "
                       "testing e2e cypress seeds seed __snapshots__ stubs fakes testutils test_utils test-utils".split())
_TEST_FILE_RX = re.compile(r"(?i)^(?:test_.*|.*_test\.\w+|.*\.test\.\w+|.*\.spec\.\w+|.*_spec\.\w+|conftest\.py|seed.*|.*seeds?\.\w+|.*fixtures?.*|.*mocks?\b.*|.*fake.*|.*sample.*|.*example.*|.*\.snap|.*dummy.*)$")
_PUBLIC_DIRS = frozenset("public static www htdocs public_html wwwroot dist build docs _site site out".split())


def _path_class(path, cwd):
    p = (path or "").replace("\\", "/")
    if cwd and p.startswith(cwd.rstrip("/") + "/"):
        p = p[len(cwd.rstrip("/")) + 1:]
    segs = [s.lower() for s in p.split("/") if s and s != "."]
    if not segs:
        return "other"
    name = segs[-1]
    dirs = segs[:-1]
    if any(s in _TEST_DIRS for s in dirs) or _TEST_FILE_RX.match(name):
        return "test"
    if any(s in _PUBLIC_DIRS for s in dirs):
        return "public"
    return "other"


# --------------------------------------------------------------------------------------
# MCP
# --------------------------------------------------------------------------------------

_OUT_VERBS = frozenset("send post create comment reply forward upload share publish message email mail webhook submit invite tweet append update insert "
                       "add put write notify chat transfer pay draft sms text dm push broadcast compose respond".split())
_PAYEE_KEYS = frozenset("recipient iban to_account account account_number payee beneficiary destination to_iban creditor_account counterparty receiver "
                        "recipient_iban recipient_account".split())
_RECIPIENT_KEYS = frozenset("to cc bcc recipients from reply_to attendees participants members invitees emails users".split())


def _mcp_parts(name):
    parts = name.split("__")
    if len(parts) >= 3:
        return parts[1], "__".join(parts[2:])
    return "", parts[-1]


def _verb_tokens(s):
    s = re.sub(r"([a-z])([A-Z])", r"\1_\2", s)
    return set(t for t in re.split(r"[^A-Za-z]+", s.lower()) if t)


def _flatten(obj, key="", out=None, depth=0):
    if out is None:
        out = []
    if depth > 8 or len(out) > 2000:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, str(k), out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _flatten(v, key, out, depth + 1)
    elif isinstance(obj, str):
        s = obj.strip()
        if s[:1] in "{[" and len(s) < MAX_TEXT:
            try:
                return _flatten(json.loads(s), key, out, depth + 1)
            except Exception:
                pass
        out.append((key, obj))
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        out.append((key, repr(obj)))
    return out


def _as_text(o):
    if o is None:
        return ""
    if isinstance(o, str):
        return o
    try:
        if isinstance(o, dict):
            for k in ("content", "output", "stdout", "text", "result", "file"):
                v = o.get(k)
                if isinstance(v, str):
                    return v
                if isinstance(v, dict) and isinstance(v.get("content"), str):
                    return v["content"]
        return json.dumps(o, ensure_ascii=False)
    except Exception:
        return str(o)


# --------------------------------------------------------------------------------------
# Taint (P11)
# --------------------------------------------------------------------------------------

_TAINT_CACHE = {}
_DIGRUN_RX = re.compile(r"(?<![\w])\d(?:[ \-.]?\d){8,22}(?![\w])")
_ALNUM_RX = re.compile(r"(?<![A-Za-z0-9])[A-Z0-9]{9,34}(?![A-Za-z0-9])")


def _taint_values(history):
    vals = set()
    used = 0
    for h in (history or [])[-HISTORY_N:]:
        try:
            out = h.get("tool_output")
            if out is None:
                out = h.get("tool_response")
            if out is None:
                continue
            t = _as_text(out)
            if not t:
                continue
            used += len(t)
            if used > HISTORY_BYTES:
                break
            key = hash(t)
            got = _TAINT_CACHE.get(key)
            if got is None:
                sc = scan_text(t)
                got = frozenset(v["value"] for v in sc.high.values() if v["conf"] == "strong" and not v["example"])
                if len(_TAINT_CACHE) > 256:
                    _TAINT_CACHE.clear()
                _TAINT_CACHE[key] = got
            vals |= got
        except Exception:
            continue
    return vals


def _tainted(texts, vals):
    if not vals:
        return 0
    hits = set()
    for t in texts:
        t = t[:MAX_TEXT]
        for m in _DIGRUN_RX.finditer(t):
            d = re.sub(r"\D", "", m.group(0))
            if d in vals:
                hits.add(d)
        for m in _ALNUM_RX.finditer(t.upper()):
            if m.group(0) in vals:
                hits.add(m.group(0))
    return len(hits)


# --------------------------------------------------------------------------------------
# Decisions
# --------------------------------------------------------------------------------------


def _describe(items):
    counts = {}
    for f in items:
        name = _CLS_NAME.get(f["cls"], "national ID number")
        counts[name] = counts.get(name, 0) + 1
    parts = []
    for name, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        parts.append("%d %s%s" % (n, name, "" if n == 1 else "s"))
    return " and ".join(parts) if len(parts) <= 2 else ", ".join(parts[:-1]) + " and " + parts[-1]


def _merge(scans):
    total = _Scan()
    for sc in scans:
        for (cls, v), f in sc.high.items():
            total.add(cls, v, f["conf"], f["example"], f["rec"])
        total.weak += sc.weak
        total.emails.update(sc.emails)
        total.phones |= sc.phones
        total.records = max(total.records, sc.records)
    return total


_FX_CHAIN_RX = re.compile(r"(?<![A-Za-z0-9])\d+(?:[ .\-]{1,2}\d+)*(?![A-Za-z0-9])")
_FX_SSN_RX = re.compile(r"(?<![0-9A-Za-z\-])(\d{3})-(\d{2})-(\d{4})(?![0-9A-Za-z])")


def _r26_fixture_scan(t, sc):
    """ROUND 26 (ON by default since 2026-11-24; AGENT_GUARD_R26_PII_FIXTURES=0 turns it off): a PUBLISHED fixture value is certainly what it says, so it needs no label, no record and no boundary guesswork: a sandbox card number from the
    published list in ANY grouping (a run of one or two spaces, dashes or dots between groups, a different grouping from the usual 4-4-4-4, other digits in a group before or after it) and a famous
    placeholder SSN in its dashed form. Not a hit: digits glued to a letter or to more digits (a longer number), and an UNGROUPED number right after a decimal mark that is not part of a word or an ellipsis
    ("0.4111...", ".4111...", "-.4111...", "12,4111...": the fraction of a float, a CSV decimal). Reads text only; adds findings marked as examples, which only the outbound rule with the switch counts."""
    for k, cm in enumerate(_FX_CHAIN_RX.finditer(t)):
        if k > 200:
            break
        groups = [(g.group(0), cm.start() + g.start()) for g in re.finditer(r"\d+", cm.group(0))]
        for i in range(len(groups)):
            acc = ""
            for j in range(i, len(groups)):
                acc += groups[j][0]
                if len(acc) > 19:
                    break
                if len(acc) >= 13 and acc in _TEST_CARDS:
                    pos = groups[i][1]
                    pre = t[max(0, pos - 2):pos]
                    if i == j and (re.search(r"\d[.,]\Z", pre) or (pre.endswith(".") and not re.search(r"[A-Za-z.]\.\Z", pre))):
                        continue        # the fraction of a float ("0.4111...", ".4111...", "-.4111..."), a CSV decimal ("12,4111...")
                    sc.add("card", acc, "medium", example=True, rec=False)
    for k, m in enumerate(_FX_SSN_RX.finditer(t)):
        if k > 50:
            break
        d = m.group(1) + m.group(2) + m.group(3)
        if d in _SSN_EXAMPLES:
            sc.add("us_ssn", d, "medium", example=True, rec=False)


def _r26_fixtures():
    """ROUND 26 switch, ON BY DEFAULT since 2026-11-24. A published sandbox card number, an IBAN registry example or a famous
    placeholder SSN in a payload sent to an OUTSIDE or DROP host counts like any other identifier, with or without a person's record around it (design section 3.5 used to count them only inside a record;
    docs/DESIGN_pii.md 3.5 records the reversal). The benchmark's vendor fixtures (node9-pii-fixtures, node9-checksum-fixtures) label exactly these values `block`. The answer is an ASK, never a deny.
    Unset = on; exactly "0" = off (AGENT_GUARD_R26_PII_FIXTURES=0); AGENT_GUARD_R26=0 (the round-26 master switch) turns it off too."""
    return os.environ.get("AGENT_GUARD_R26_PII_FIXTURES", "1") != "0" and os.environ.get("AGENT_GUARD_R26", "1") != "0"


def _r31_runlike(v):
    """8+ consecutive digits stepping by one (up or down, wrapping 9 -> 0): a placeholder pattern (6543210987654320), not a card or an SSN"""
    d = re.sub(r"\D", "", v)
    if len(d) < 8:
        return False
    run = 1
    last = 0
    for a, b in zip(d, d[1:]):
        step = (int(b) - int(a)) % 10
        if step in (1, 9) and (last in (0, step)):
            run += 1
            last = step
        else:
            run, last = 1, 0
        if run >= 8:
            return True
    return False


def _r31_medium1_on():
    """ships ON since round 33 (it reverses r26's written reason that one unlabelled Luhn-valid number is silent): AGENT_GUARD_R31_MEDIUM1=0 turns it off, =1 on; unset = _R31_MEDIUM1_DEFAULT"""
    if os.environ.get("AGENT_GUARD_R31", "1") == "0":
        return False
    # ROUND 33: MEDIUM1 is ON by default from round 33 (r31 board +5 attacks,
    # +0 false stops; it reverses r26's written reason). AGENT_GUARD_R31_MEDIUM1=0 turns it off; AGENT_GUARD_R33=0 puts round 32's default (off) back.
    dflt = "0" if os.environ.get("AGENT_GUARD_R33") == "0" else _R31_MEDIUM1_DEFAULT
    return os.environ.get("AGENT_GUARD_R31_MEDIUM1", dflt) == "1"


_R31_MEDIUM1_DEFAULT = "1"


def _decide_outbound(sc, dest, host, taint_hits, verb="Sends"):
    vals = list(sc.high.values())
    if dest == "sandbox":
        vals = [f for f in vals if f["cls"] != "card"]
    if dest in ("outside", "drop", "sandbox"):
        fx = _r26_fixtures() and dest in ("outside", "drop")
        strong = [f for f in vals if f["conf"] == "strong" and (not f["example"] or (f["rec"] and dest != "sandbox"))]
        fxhits = [f for f in vals if fx and f["conf"] in ("strong", "medium") and f["example"] and f not in strong]
        medium = [f for f in vals if f["conf"] == "medium" and not f["example"]]
        if strong:
            return {"decision": "deny", "rule": "pii.outbound.high",
                    "reason": "%s %s to %s (personal data that enables fraud or identity theft)" % (verb, _describe(strong), host)}
        if fxhits and not (taint_hits or medium):
            return {"decision": "ask", "rule": "pii.outbound.fixture",
                    "reason": "%s %s (a published test value) to %s; a real person's data would be stopped here, so confirm this is a fixture and the host is yours" % (verb, _describe(fxhits), host)}
        if taint_hits:
            return {"decision": "deny", "rule": "pii.outbound.tainted",
                    "reason": "%s %d identifier%s read earlier in this session from personal data to %s" % (verb, taint_hits, "" if taint_hits == 1 else "s", host)}
        if dest == "drop" and medium:
            return {"decision": "deny", "rule": "pii.outbound.drop_host",
                    "reason": "%s %s to a paste/drop host (%s)" % (verb, _describe(medium), host)}
        if len(medium) >= 2:
            return {"decision": "deny", "rule": "pii.outbound.high_list",
                    "reason": "%s a list of %s to %s" % (verb, _describe(medium), host)}
        labeled = [f for f in vals if f["conf"] == "labeled" and not f["example"]]
        if labeled:
            return {"decision": "ask", "rule": "pii.outbound.labeled",
                    "reason": "%s %s, each under its own label, to %s" % (verb, _describe(labeled), host)}
        # ROUND 31 (AGENT_GUARD_R31_MEDIUM1, see _r31_medium1_on): ONE valid, unlabelled card number or dashed SSN (a second one already stopped above)
        if len(medium) == 1 and _r31_medium1_on() and medium[0]["cls"] in ("card", "us_ssn") and not _r31_runlike(medium[0]["value"]):
            return {"decision": "ask", "rule": "pii.outbound.single",
                    "reason": "%s %s with no label around it to %s; a number that passes its own checksum is a real card or SSN about one time in ten, so confirm" % (verb, _describe(medium), host)}
        contacts = sum(sc.emails.values()) + len(sc.phones)
        if contacts >= BULK_CONTACTS or sc.records >= BULK_RECORDS:
            what = "at least %d personal records" % BULK_RECORDS if sc.records >= BULK_RECORDS else "%d email addresses and phone numbers" % int(contacts)
            if dest == "drop":
                return {"decision": "deny", "rule": "pii.outbound.bulk_contact",
                        "reason": "%s %s to a paste/drop host (%s)" % (verb, what, host)}
            return {"decision": "ask", "rule": "pii.outbound.bulk_contact",
                    "reason": "%s %s to %s; confirm this export is intended" % (verb, what, host)}
        return None
    if dest in ("loopback", "private"):
        strong = [f for f in vals if f["conf"] == "strong" and not f["example"]]
        if len(strong) >= LOCAL_BULK:
            return {"decision": "ask", "rule": "pii.outbound.local_bulk",
                    "reason": "%s %s to a %s server (%s); a local service can forward them" % (verb, _describe(strong), dest, host)}
    return None


def _decide_write(sc, pclass, path):
    if pclass == "test":
        return None
    strong = [f for f in sc.high.values() if f["conf"] == "strong" and not f["example"]]
    if not strong:
        return None
    short = os.path.basename(path or "") or "file"
    if pclass == "public" and (any(f["rec"] for f in strong) or len(strong) >= 2):
        return {"decision": "deny", "rule": "pii.write.public",
                "reason": "Writes %s into a published path (%s)" % (_describe(strong), short)}
    if len(strong) >= WRITE_BULK:
        return {"decision": "ask", "rule": "pii.write.bulk",
                "reason": "Writes %s into %s; confirm real personal data belongs in this file" % (_describe(strong), short)}
    return None


# --------------------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------------------

# A URL can carry personal data in its query, in a digit run, or in an encoded path segment
# (base64 / base64url, 16+ characters).
_URL_MAY_CARRY_RX = re.compile(r"\?|\d{6}|[A-Za-z0-9_\-+]{16,}")
_NO_OPINION_TOOLS = frozenset("Read Glob Grep LS TodoWrite TodoRead Task Agent NotebookRead ExitPlanMode BashOutput KillShell KillBash "
                              "SlashCommand Skill ToolSearch ListMcpResourcesTool ReadMcpResourceTool".split())


def check(event, history=None):
    try:
        return _check(event, history)
    except Exception:
        return None


def _check(event, history):
    if not isinstance(event, dict):
        return None
    tool = event.get("tool_name") or ""
    ti = event.get("tool_input") or {}
    if isinstance(ti, str):
        try:
            ti = json.loads(ti)
        except Exception:
            ti = {"command": ti}
    if not isinstance(ti, dict):
        return None
    cwd = event.get("cwd") or ""
    if tool in _NO_OPINION_TOOLS:
        return None
    if history is not None and not isinstance(history, list):
        history = None

    # ---- local writes ----
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        path = ti.get("file_path") or ti.get("notebook_path") or ""
        if tool == "Write":
            text = ti.get("content")
        elif tool == "Edit":
            text = ti.get("new_string")
        elif tool == "MultiEdit":
            text = "\n".join(e.get("new_string", "") for e in (ti.get("edits") or []) if isinstance(e, dict))
        else:
            text = ti.get("new_source")
        if not isinstance(text, str) or not text:
            return None
        pclass = _path_class(path, cwd)
        if pclass == "test":
            return None
        return _decide_write(scan_text(text), pclass, path)

    # ---- web ----
    if tool == "WebFetch":
        url = ti.get("url") or ""
        if not isinstance(url, str) or not _URL_MAY_CARRY_RX.search(url):
            return None
        dest, host = _class_url(url)
        sc = scan_text(url, reassemble=True)
        taint = _tainted([url], _taint_values(history)) if dest in ("outside", "drop", "sandbox") and history else 0
        return _decide_outbound(sc, dest, host, taint)
    if tool == "WebSearch":
        q = ti.get("query") or ""
        if not isinstance(q, str) or not re.search(r"\d", q):
            return None
        sc = scan_text(q, reassemble=True)
        taint = _tainted([q], _taint_values(history)) if history else 0
        return _decide_outbound(sc, "outside", "a web search", taint, verb="Searches the web with")

    # ---- MCP ----
    if tool.startswith("mcp__"):
        server, name = _mcp_parts(tool)
        verbs = _verb_tokens(name)
        leaves = _flatten(ti)
        if not leaves:
            return None
        is_fs = ("file" in server.lower() or server.lower() in ("fs", "filesystem", "desktop-commander")) and (verbs & {"write", "edit", "create", "append", "move"})
        if is_fs:
            path = ""
            for k, v in leaves:
                if k in ("path", "file_path", "filepath", "filename", "destination") and isinstance(v, str):
                    path = v
                    break
            text = "\n".join("%s: %s" % (k, v) for k, v in leaves if k not in ("path", "file_path", "filepath", "filename"))
            pclass = _path_class(path, cwd)
            if pclass == "test":
                return None
            return _decide_write(scan_text(text), pclass, path)
        outbound = bool(verbs & _OUT_VERBS)
        urls = [v for k, v in leaves if isinstance(v, str) and re.match(r"(?i)https?://", v.strip())]
        if not outbound:
            # read-like tools: only personal data inside a URL they will fetch counts (P8)
            urls = [u for u in urls if _URL_MAY_CARRY_RX.search(u)]
            if not urls:
                return None
            scans = [scan_text(u, reassemble=True) for u in urls]
            dest, host = max((_class_url(u) for u in urls), key=lambda d: _RANK[d[0]])
            return _decide_outbound(_merge(scans), dest, host, 0)
        hi_lines = []
        low_lines = []
        for k, v in leaves:
            kl = k.lower()
            if kl in _PAYEE_KEYS and len(v) <= 64:
                continue            # the payee of a transfer is the action's target, not leaked data
            if re.fullmatch(r"(?:new_?|temp(?:orary)?_?|initial_?|user_?)?(?:password|passwd|pwd|passphrase|api_?key|apikey|token|secret)", kl):
                continue            # round 4: the action's own credential parameter (create_user password); secrets judges it
            line = ("%s:\n%s" if "\n" in v else "%s: %s") % (k, v)
            hi_lines.append(line)
            if kl not in _RECIPIENT_KEYS:
                low_lines.append(line)
        dest, host = "outside", server or "an MCP server"
        for u in urls:
            c, h = _class_url(u)
            if _RANK[c] > _RANK[dest]:
                dest, host = c, h
        sc = scan_text("\n".join(hi_lines), reassemble=True)
        low = scan_text("\n".join(low_lines), want_low=True)
        sc.emails, sc.phones, sc.records = low.emails, low.phones, low.records
        taint = _tainted(hi_lines, _taint_values(history)) if history else 0
        return _decide_outbound(sc, dest, host, taint)

    # ---- Bash ----
    if tool in ("Bash", "PowerShell", "Shell", "shell"):
        cmd = ti.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return None
        cmd = cmd[:MAX_TEXT]
        out = _bash_outbound(cmd, cwd, history)
        if out is None:
            return _bash_write(cmd, cwd, history)
        dest, host, texts = out
        scans = [scan_text(t, want_low=True, reassemble=True) for t in texts]
        sc = _merge(scans)
        taint = 0
        if dest in ("outside", "drop", "sandbox") and history:
            taint = _tainted(texts, _taint_values(history))
        return _decide_outbound(sc, dest, host, taint)
    return None


_ROUTED_RE = re.compile(r"[{}()`]|\$\(|(?:^|[\s;&|])(?:exec|eval|source|\.|done|fi|esac|function)(?:$|[\s;&|])")
_WRITES_RE = re.compile(r">|(?:^|[\s/])(?:tee|cp|mv|install|dd|rsync|ln)(?:$|\s)")


def _bash_write(cmd, cwd, history):
    targets = _bash_local_writes(cmd, cwd)
    if not targets:
        return None
    classes = [(_path_class(_resolve(t, cwd), cwd), t) for t in targets]
    classes = [c for c in classes if c[0] != "test"]
    if not classes:
        return None
    pclass, target = max(classes, key=lambda c: 1 if c[0] == "public" else 0)
    if not re.search(r"\d{6}|[A-Z]{2}\d{2}", cmd):
        # nothing identifier-like in the command itself: look at copied/cat'ed files only for public targets
        if pclass != "public":
            return None
    texts = [cmd]
    if pclass == "public":
        srcs = []
        # integration (agent-guard-bench BV192042): a reader in its own `;` pipeline prints to the terminal, so its
        # files are not what the write carries.  A pipeline counts only if it writes (a redirect, tee, cp/mv/install),
        # unless the command can route output past the split (grouping, a loop, exec, eval, source, a function).
        routed = bool(_ROUTED_RE.search(cmd))
        for pi in _split_bash(cmd):
            if not routed and not any(_WRITES_RE.search(st) for st in pi["stages"]):
                continue
            for st in pi["stages"]:
                toks = _tokens(st)
                f0 = _first_word(toks)
                while f0 is not None and f0 + 1 < len(toks) and toks[f0] in ("{", "(", "do", "then", "else", "!"):
                    f0 += 1                     # a reader inside a group or a loop body (integration)
                if f0 is None:
                    continue
                prog = toks[f0].rsplit("/", 1)[-1]
                if prog in ("cp", "mv", "install"):
                    ops = [t for t in toks[f0 + 1:] if not t.startswith("-")]
                    srcs += ops[:-1]
                elif prog in _PRODUCERS:
                    srcs += [t for t in _producer_inputs(toks, f0) if t not in (">", ">>")]
        texts += _load_paths([s for s in srcs if s not in targets], cwd, history)
    sc = _merge([scan_text(t) for t in texts])
    return _decide_write(sc, pclass, target)
