#!/usr/bin/env python3
"""Verify all x402 card auth-capture test vectors.

Dependencies: Python 3.9+ standard library and cryptography (pinned: cryptography==46.0.4).
Exits 0 if all checks pass, or 1 on any mismatch.
"""

import base64
import hashlib
import json
import math
import re
import struct
import sys
import zlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap

VECTORS_DIR = Path(__file__).resolve().parent

SPEC_EXAMPLE_HASH = "Inpm0Gj1MbXwA9ZX7ipMJ71BE8ny-L1p2khNBAtP1m0"

PAYMENT_ID_RE = re.compile(r"[A-Za-z0-9_-]{16,128}", re.ASCII)
PAN_RE = re.compile(r"[0-9]{13,19}", re.ASCII)
MONTH_RE = re.compile(r"(0[1-9]|1[0-2])", re.ASCII)
YEAR_RE = re.compile(r"[0-9]{4}", re.ASCII)
CVV_RE = re.compile(r"[0-9]{3,4}", re.ASCII)

SECTION_9_ERRORS = frozenset(
    {
        # Core x402 errors referenced in Section 9 (L479)
        "invalid_payment_requirements",
        "invalid_payload",
        "settlement_pending",
        # Card binding errors in Section 9 table (L481-L494)
        "card_authentication_required",
        "card_authorization_expired",
        "card_credential_invalid",
        "card_declined",
        "card_invalid_capture_amount",
        "card_key_unavailable",
        "card_merchant_not_recognized",
        "card_network_mismatch",
        "card_payment_closed",
        "card_payment_id_used",
        "card_payment_not_found",
        "card_rate_limited",
    }
)

FORBIDDEN_JWE_HEADERS = frozenset({"zip", "jwk", "jku", "x5u", "x5c"})


# ---------------------------------------------------------------------------
# RFC 8785 (JCS) canonicalization in Python stdlib
# ---------------------------------------------------------------------------


def _jcs_escape_string(s: str) -> str:
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_number(n) -> str:
    if isinstance(n, bool):
        return "true" if n else "false"
    if isinstance(n, int):
        # Match ES6 Number.prototype.toString() for integers within float range
        f = float(n)
        if abs(n) < 10**21 and int(f) == n:
            return str(n)
        n = f
    f = float(n)
    if not math.isfinite(f):
        raise ValueError(f"Non-finite number not allowed in JCS: {n!r}")
    if f == 0.0:
        return "0"
    sign = "-" if f < 0 else ""
    af = abs(f)
    # Python 3 repr(float) uses shortest round-trip decimal representation (same as ES6).
    s = repr(af)
    if "e" in s or "E" in s:
        mant, exp_str = s.lower().split("e")
        exp = int(exp_str)
    else:
        mant = s
        exp = 0
    if "." in mant:
        int_part, frac_part = mant.split(".")
        digits = (int_part + frac_part).lstrip("0")
        dec_pos = len(int_part) - (len(int_part + frac_part) - len(digits)) + exp
        digits = digits.rstrip("0")
    else:
        digits = mant.lstrip("0")
        dec_pos = len(digits) + exp
        digits = digits.rstrip("0")
    # ES6 Number.prototype.toString() formatting rules (ECMA-262 Section 7.1.12.1)
    k = len(digits)
    n_exp = dec_pos
    if k <= n_exp <= 21:
        return sign + digits + ("0" * (n_exp - k))
    if 0 < n_exp <= 21:
        return sign + digits[:n_exp] + "." + digits[n_exp:]
    if -6 < n_exp <= 0:
        return sign + "0." + ("0" * (-n_exp)) + digits
    exp_val = n_exp - 1
    exp_sign = "+" if exp_val >= 0 else "-"
    if k == 1:
        return f"{sign}{digits}e{exp_sign}{abs(exp_val)}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{abs(exp_val)}"


def jcs_dumps(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _jcs_number(value)
    if isinstance(value, str):
        return _jcs_escape_string(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs_dumps(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 Section 3.2.3: sort keys by UTF-16 code units
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(f"{_jcs_escape_string(k)}:{jcs_dumps(v)}" for k, v in items) + "}"
    raise TypeError(f"Unsupported JSON type: {type(value)}")


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def compute_requirements_hash(req: dict) -> tuple:
    canonical = jcs_dumps(req)
    digest = hashlib.sha256(canonical.encode("utf-8")).digest()
    return canonical, b64u_encode(digest)


# ---------------------------------------------------------------------------
# JWE decryption using cryptography only (RSA-OAEP-256, RSA-OAEP, ECDH-ES+A256KW)
# ---------------------------------------------------------------------------


def _jwk_int(jwk: dict, field: str) -> int:
    return int.from_bytes(b64u_decode(jwk[field]), "big")


def _load_rsa_private(jwk: dict):
    pub = rsa.RSAPublicNumbers(e=_jwk_int(jwk, "e"), n=_jwk_int(jwk, "n"))
    priv = rsa.RSAPrivateNumbers(
        p=_jwk_int(jwk, "p"),
        q=_jwk_int(jwk, "q"),
        d=_jwk_int(jwk, "d"),
        dmp1=_jwk_int(jwk, "dp"),
        dmq1=_jwk_int(jwk, "dq"),
        iqmp=_jwk_int(jwk, "qi"),
        public_numbers=pub,
    )
    return priv.private_key()


def _load_ec_private(jwk: dict):
    if jwk.get("crv") != "P-256":
        raise ValueError(f"Unsupported EC curve: {jwk.get('crv')}")
    pub = ec.EllipticCurvePublicNumbers(
        x=_jwk_int(jwk, "x"), y=_jwk_int(jwk, "y"), curve=ec.SECP256R1()
    )
    priv = ec.EllipticCurvePrivateNumbers(private_value=_jwk_int(jwk, "d"), public_numbers=pub)
    return priv.private_key()


def _load_ec_public(jwk: dict):
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("Unsupported epk key type or curve")
    pub = ec.EllipticCurvePublicNumbers(
        x=_jwk_int(jwk, "x"), y=_jwk_int(jwk, "y"), curve=ec.SECP256R1()
    )
    return pub.public_key()


def _length_prefixed(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def decrypt_jwe_compact(compact: str, jwk: dict, allow_nonstandard: bool = False) -> tuple:
    parts = compact.split(".")
    if len(parts) != 5:
        raise ValueError("Compact JWE must have 5 dot-separated parts")
    hdr_b64, ek_b64, iv_b64, ct_b64, tag_b64 = parts
    header = json.loads(b64u_decode(hdr_b64).decode("utf-8"))
    ek = b64u_decode(ek_b64)
    iv = b64u_decode(iv_b64)
    ct = b64u_decode(ct_b64)
    tag = b64u_decode(tag_b64)
    aad = hdr_b64.encode("ascii")

    alg = header.get("alg")
    enc = header.get("enc")
    if alg == "RSA-OAEP-256":
        priv = _load_rsa_private(jwk)
        cek = priv.decrypt(
            ek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    elif alg == "RSA-OAEP" and allow_nonstandard:
        priv = _load_rsa_private(jwk)
        cek = priv.decrypt(
            ek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA1()),
                algorithm=hashes.SHA1(),
                label=None,
            ),
        )
    elif alg == "ECDH-ES+A256KW":
        epk = header.get("epk")
        if not isinstance(epk, dict):
            raise ValueError("Missing epk header for ECDH-ES+A256KW")
        priv = _load_ec_private(jwk)
        peer_pub = _load_ec_public(epk)
        shared = priv.exchange(ec.ECDH(), peer_pub)
        apu = b64u_decode(header["apu"]) if "apu" in header else b""
        apv = b64u_decode(header["apv"]) if "apv" in header else b""
        otherinfo = (
            _length_prefixed(alg.encode("ascii"))
            + _length_prefixed(apu)
            + _length_prefixed(apv)
            + struct.pack(">I", 256)
        )
        kek = ConcatKDFHash(algorithm=hashes.SHA256(), length=32, otherinfo=otherinfo).derive(
            shared
        )
        cek = aes_key_unwrap(kek, ek)
    else:
        raise ValueError(f"Unsupported alg: {alg}")

    expected_cek_len = 32 if enc == "A256GCM" else (16 if enc == "A128GCM" and allow_nonstandard else -1)
    if len(cek) != expected_cek_len:
        raise ValueError(f"Unexpected CEK length {len(cek)} for enc {enc}")

    plaintext = AESGCM(cek).decrypt(iv, ct + tag, aad)
    if header.get("zip") == "DEF":
        if not allow_nonstandard:
            raise ValueError("zip header is forbidden")
        plaintext = zlib.decompress(plaintext, -zlib.MAX_WBITS)
    return header, plaintext


def evaluate_encrypted_card(vector: dict, keys_by_kid: dict) -> tuple:
    """Reference facilitator checks 5 and 6 for encrypted-card (Section 7.1 L343-L349)."""
    payload = vector["payload"]
    req = vector["paymentRequirements"]
    eval_time = vector["evaluationTime"]
    compact = payload["encryptedCard"]

    parts = compact.split(".")
    if len(parts) != 5:
        return "reject", "card_credential_invalid", None, None
    try:
        header = json.loads(b64u_decode(parts[0]).decode("utf-8"))
    except Exception:
        return "reject", "card_credential_invalid", None, None

    # Check 5 (L343): facilitator holds private key for kid
    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in keys_by_kid:
        return "reject", "card_key_unavailable", header, None
    jwk = keys_by_kid[kid]

    # Check 6 bullet 1 (L240-L246, L345): header conforms and alg matches key alg
    if any(forbidden in header for forbidden in FORBIDDEN_JWE_HEADERS):
        return "reject", "card_credential_invalid", header, None
    if header.get("alg") != jwk.get("alg"):
        return "reject", "card_credential_invalid", header, None
    if header.get("enc") != "A256GCM":
        return "reject", "card_credential_invalid", header, None

    # Check 6 bullet 2 (L346): JWE decrypts and plaintext conforms to Section 6.2
    try:
        _, pt_bytes = decrypt_jwe_compact(compact, jwk, allow_nonstandard=False)
        pt = json.loads(pt_bytes.decode("utf-8"))
    except Exception:
        return "reject", "card_credential_invalid", header, None

    if not isinstance(pt, dict):
        return "reject", "card_credential_invalid", header, None
    if not isinstance(pt.get("pan"), str) or not PAN_RE.fullmatch(pt["pan"]):
        return "reject", "card_credential_invalid", header, pt
    if not isinstance(pt.get("expiryMonth"), str) or not MONTH_RE.fullmatch(pt["expiryMonth"]):
        return "reject", "card_credential_invalid", header, pt
    if not isinstance(pt.get("expiryYear"), str) or not YEAR_RE.fullmatch(pt["expiryYear"]):
        return "reject", "card_credential_invalid", header, pt

    proof_type = pt.get("proofType")
    allowed_proofs = req.get("extra", {}).get("proofTypes", [])
    if proof_type not in ("cryptogram", "cvv") or proof_type not in allowed_proofs:
        return "reject", "card_credential_invalid", header, pt
    if proof_type == "cryptogram":
        if not isinstance(pt.get("cryptogram"), str) or not pt["cryptogram"]:
            return "reject", "card_credential_invalid", header, pt
    if proof_type == "cvv":
        if not isinstance(pt.get("cvv"), str) or not CVV_RE.fullmatch(pt["cvv"]):
            return "reject", "card_credential_invalid", header, pt
    if "threeDS" in pt:
        tds = pt["threeDS"]
        required_tds = ("version", "authenticationValue", "eci", "dsTransactionId")
        if not isinstance(tds, dict) or not all(
            isinstance(tds.get(k), str) and tds[k] for k in required_tds
        ):
            return "reject", "card_credential_invalid", header, pt

    # Check 6 bullet 3 (L347): plaintext paymentId equals payload.paymentId
    if pt.get("paymentId") != payload.get("paymentId"):
        return "reject", "card_credential_invalid", header, pt

    # Check 6 bullet 4 (L348): requirementsHash matches computed hash
    _, expected_hash = compute_requirements_hash(req)
    if pt.get("requirementsHash") != expected_hash:
        return "reject", "card_credential_invalid", header, pt

    # Check 6 bullet 5 (L349): exp in future and <= now + maxTimeoutSeconds (60s skew)
    exp = pt.get("exp")
    max_timeout = req.get("maxTimeoutSeconds")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return "reject", "card_credential_invalid", header, pt
    if exp < eval_time - 60 or exp > eval_time + max_timeout + 60:
        return "reject", "card_credential_invalid", header, pt

    return "accept", None, header, pt


# ---------------------------------------------------------------------------
# Reference evaluators for Section 7.1 and Section 7.2
# ---------------------------------------------------------------------------


def evaluate_authorize_state(s: dict) -> tuple:
    # Check 1 (L339)
    if not (s["acceptedEqualsRequirements"] and s["requirementsConformSection4"]):
        return "error", "invalid_payment_requirements", 1, False
    # Check 2 (L340)
    if not (s["payloadHasRequiredMembers"] and s["paymentIdValid"]):
        return "error", "invalid_payload", 2, False
    # Check 3 (L341)
    if not (s["resourceServerAuthenticated"] and s["payToAssignedToServer"]):
        return "error", "card_merchant_not_recognized", 3, False
    # Check 4 (L342)
    if s["paymentIdAlreadyUsed"]:
        return "error", "card_payment_id_used", 4, False
    # Checks 5 and 6 (L343-L351, encrypted-card only)
    if s["assetTransferMethod"] == "encrypted-card":
        if not s["keyAvailable"]:
            return "error", "card_key_unavailable", 5, False
        c6_ok = (
            s["headerValid"]
            and s["algMatchesKey"]
            and s["jweDecryptsAndPlaintextValid"]
            and s["plaintextPaymentIdMatches"]
            and s["requirementsHashMatches"]
            and s["expValid"]
            and s["cryptogramUnused"]
            and s["programReferencesSupported"]
        )
        if not c6_ok:
            return "error", "card_credential_invalid", 6, False
    # Check 7 (L352)
    if s["assetTransferMethod"] == "encrypted-card" or s["cardNetworkKnown"]:
        if not s["cardNetworkMatches"]:
            return "error", "card_network_mismatch", 7, False
    # Check 8 (L353)
    if not s["withinRateLimits"]:
        return "error", "card_rate_limited", 8, False
    # Atomic paymentId record before contacting PSP (L357)
    if s["concurrentPaymentIdCollision"]:
        return "error", "card_payment_id_used", None, False
    # PSP outcome (L327, L357, L359, L423, L496)
    outcome_map = {
        "approved": ("success", None, None, True),
        "declined": ("error", "card_declined", None, True),
        "authentication_required": ("error", "card_authentication_required", None, True),
        "token_rejected": ("error", "card_credential_invalid", None, True),
        "pending": ("error", "settlement_pending", None, True),
    }
    return outcome_map[s["pspOutcome"]]


def evaluate_lifecycle_state(s: dict) -> tuple:
    op = s["operation"]
    # Check 1 (L389)
    if op not in ("capture", "void") or not s["payloadHasRequiredMembers"]:
        return "error", "invalid_payload", 1, False
    # Check 2 (L390)
    valid_statuses = ("authorized",) if op == "capture" else ("authorized", "pending")
    if not (
        s["resourceServerAuthenticated"]
        and s["paymentExistsForServerAndPayTo"]
        and s["authorizationStatus"] in valid_statuses
    ):
        return "error", "card_payment_not_found", 2, False
    # Check 3 (L391)
    if s["paymentState"] != "open":
        return "error", "card_payment_closed", 3, False
    # Check 4 (L392, capture only)
    if op == "capture":
        amt = s["captureAmount"]
        if amt is None or amt <= 0 or amt > s["authorizedAmount"]:
            return "error", "card_invalid_capture_amount", 4, False
    # Check 5 (L393, capture only)
    if op == "capture":
        if s["captureDeadlinePassed"] or s["authorizationExpired"]:
            return "error", "card_authorization_expired", 5, False
    # Pending void resolution (L395)
    if op == "void" and s["authorizationStatus"] == "pending":
        res = s["pspPendingResolution"]
        if res == "succeeded":
            return "success", None, None, True
        if res == "failed":
            return "error", "card_payment_not_found", None, True
        if res == "unknown":
            return "error", "settlement_pending", None, True
        raise ValueError(f"Unexpected pspPendingResolution: {res}")
    return "success", None, None, True


# ---------------------------------------------------------------------------
# File verifiers
# ---------------------------------------------------------------------------


def verify_requirements_hash() -> tuple:
    data = json.loads((VECTORS_DIR / "requirements-hash.json").read_text(encoding="utf-8"))
    failures = []
    seen_spec_example = False
    for v in data["vectors"]:
        canon, digest = compute_requirements_hash(v["paymentRequirements"])
        if canon != v["jcsCanonical"]:
            failures.append(f"requirements-hash/{v['id']}: jcsCanonical mismatch")
        if digest != v["requirementsHash"]:
            failures.append(
                f"requirements-hash/{v['id']}: hash mismatch ({digest} != {v['requirementsHash']})"
            )
        if v["id"] == "spec-example-visa":
            seen_spec_example = True
            if digest != SPEC_EXAMPLE_HASH:
                failures.append(
                    f"requirements-hash/{v['id']}: did not reproduce L274 hash {SPEC_EXAMPLE_HASH}"
                )
    if not seen_spec_example:
        failures.append("requirements-hash: missing spec-example-visa vector")
    return len(data["vectors"]), failures


def verify_payment_id() -> tuple:
    data = json.loads((VECTORS_DIR / "payment-id.json").read_text(encoding="utf-8"))
    failures = []
    for v in data["vectors"]:
        val = v["value"]
        actual = isinstance(val, str) and bool(PAYMENT_ID_RE.fullmatch(val))
        if actual != v["valid"]:
            failures.append(
                f"payment-id/{v['id']}: expected valid={v['valid']}, got {actual}"
            )
    return len(data["vectors"]), failures


def verify_encrypted_card() -> tuple:
    data = json.loads((VECTORS_DIR / "encrypted-card.json").read_text(encoding="utf-8"))
    failures = []
    keys_by_kid = {}
    for k in data["keys"]:
        kid = k.get("kid")
        if k.get("use") != "enc" or not kid or kid in keys_by_kid or not k.get("alg"):
            failures.append(f"encrypted-card/key/{kid}: invalid Section 5 key properties")
        keys_by_kid[kid] = k

    rsa_key = keys_by_kid["test-rsa-oaep-256-2026-12"]

    for v in data["positiveVectors"]:
        outcome, err, hdr, pt = evaluate_encrypted_card(v, keys_by_kid)
        if outcome != "accept" or err is not None:
            failures.append(f"encrypted-card/{v['id']}: expected accept, got {outcome}/{err}")
            continue
        if hdr != v["expectedProtectedHeader"]:
            failures.append(f"encrypted-card/{v['id']}: protected header mismatch")
        if pt != v["expectedPlaintext"]:
            failures.append(f"encrypted-card/{v['id']}: plaintext mismatch")

    for v in data["negativeVectors"]:
        exp_err = v["expectedError"]
        if exp_err not in SECTION_9_ERRORS:
            failures.append(f"encrypted-card/{v['id']}: unknown Section 9 error {exp_err}")
        outcome, err, hdr, _ = evaluate_encrypted_card(v, keys_by_kid)
        if outcome != "reject" or err != exp_err:
            failures.append(
                f"encrypted-card/{v['id']}: expected reject/{exp_err}, got {outcome}/{err}"
            )
        if hdr != v["expectedProtectedHeader"]:
            failures.append(f"encrypted-card/{v['id']}: protected header mismatch")
        # Also verify raw decryption matches expectedPlaintext for decryptable negative vectors
        if v["expectedPlaintext"] is not None:
            key_for_raw = keys_by_kid.get(hdr.get("kid"), rsa_key)
            try:
                _, raw_pt = decrypt_jwe_compact(
                    v["payload"]["encryptedCard"], key_for_raw, allow_nonstandard=True
                )
                if json.loads(raw_pt.decode("utf-8")) != v["expectedPlaintext"]:
                    failures.append(f"encrypted-card/{v['id']}: raw decrypted plaintext mismatch")
            except Exception as exc:
                failures.append(f"encrypted-card/{v['id']}: raw decrypt failed: {exc}")

    total = len(data["positiveVectors"]) + len(data["negativeVectors"])
    return total, failures


def verify_check_file(filename: str, evaluator) -> tuple:
    data = json.loads((VECTORS_DIR / filename).read_text(encoding="utf-8"))
    failures = []
    seen_ids = set()
    for v in data["vectors"]:
        vid = v["id"]
        if vid in seen_ids:
            failures.append(f"{filename}/{vid}: duplicate id")
        seen_ids.add(vid)
        exp_err = v["expectedError"]
        if exp_err is not None and exp_err not in SECTION_9_ERRORS:
            failures.append(f"{filename}/{vid}: unknown Section 9 error {exp_err}")
        got = evaluator(v["state"])
        expected = (
            v["expectedOutcome"],
            v["expectedError"],
            v["expectedFailedCheck"],
            v["pspContacted"],
        )
        if got != expected:
            failures.append(f"{filename}/{vid}: expected {expected}, got {got}")
    return len(data["vectors"]), failures


def main() -> int:
    checks = [
        ("requirements-hash.json", verify_requirements_hash),
        ("payment-id.json", verify_payment_id),
        ("encrypted-card.json", verify_encrypted_card),
        ("authorize-checks.json", lambda: verify_check_file("authorize-checks.json", evaluate_authorize_state)),
        ("lifecycle-checks.json", lambda: verify_check_file("lifecycle-checks.json", evaluate_lifecycle_state)),
    ]
    total_vectors = 0
    all_failures = []
    for name, fn in checks:
        count, failures = fn()
        total_vectors += count
        status = "PASS" if not failures else "FAIL"
        print(f"[{status}] {name}: {count} vectors")
        all_failures.extend(failures)

    if all_failures:
        print("\nFailures:")
        for f in all_failures:
            print(f"  - {f}")
        return 1

    print(f"\nALL PASS (verify.py): {total_vectors} vectors verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
