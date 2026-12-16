#!/usr/bin/env node
/**
 * Independent Node.js verifier for all x402 card auth-capture test vectors.
 *
 * Dependencies (pinned): jose@6.3.1, canonicalize@5.1.0, Node.js >=22.
 * Exits 0 if all checks pass, or 1 on any mismatch.
 */

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { inflateRawSync } from "node:zlib";

async function loadEsmPackage(pkgName) {
  if (process.env.NODE_PATH) {
    for (const base of process.env.NODE_PATH.split(delimiter).filter(Boolean)) {
      const pkgJsonPath = join(base, pkgName, "package.json");
      if (existsSync(pkgJsonPath)) {
        const pkg = JSON.parse(readFileSync(pkgJsonPath, "utf8"));
        const dot = pkg.exports?.["."];
        const entry =
          (typeof dot === "string" ? dot : dot?.import ?? dot?.default) ?? pkg.main ?? "index.js";
        return import(pathToFileURL(join(base, pkgName, entry)).href);
      }
    }
  }
  return import(pkgName);
}

const canonicalizeMod = await loadEsmPackage("canonicalize");
const canonicalize =
  typeof canonicalizeMod === "function" ? canonicalizeMod : canonicalizeMod.default;
const jose = await loadEsmPackage("jose");

const VECTORS_DIR = dirname(fileURLToPath(import.meta.url));
const SPEC_EXAMPLE_HASH = "Inpm0Gj1MbXwA9ZX7ipMJ71BE8ny-L1p2khNBAtP1m0";

const PAYMENT_ID_RE = /^[A-Za-z0-9_-]{16,128}$/;
const PAN_RE = /^[0-9]{13,19}$/;
const MONTH_RE = /^(0[1-9]|1[0-2])$/;
const YEAR_RE = /^[0-9]{4}$/;
const CVV_RE = /^[0-9]{3,4}$/;

const SECTION_9_ERRORS = new Set([
  // Core x402 errors referenced in Section 9 (L479)
  "invalid_payment_requirements",
  "invalid_payload",
  "settlement_pending",
  // Card binding errors in Section 9 table (L481-L494)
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
]);

const FORBIDDEN_JWE_HEADERS = new Set(["zip", "jwk", "jku", "x5u", "x5c"]);

function readJson(filename) {
  return JSON.parse(readFileSync(join(VECTORS_DIR, filename), "utf8"));
}

function deepEqual(a, b) {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") {
    return false;
  }
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    if (a.length !== b.length) return false;
    return a.every((v, i) => deepEqual(v, b[i]));
  }
  const ka = Object.keys(a);
  const kb = Object.keys(b);
  if (ka.length !== kb.length) return false;
  return ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && deepEqual(a[k], b[k]));
}

function computeRequirementsHash(req) {
  const canonical = canonicalize(req);
  const hash = createHash("sha256").update(canonical, "utf8").digest("base64url");
  return { canonical, hash };
}

async function evaluateEncryptedCard(vector, keysByKid, importedKeys) {
  const { payload, paymentRequirements: req, evaluationTime: evalTime } = vector;
  const compact = payload.encryptedCard;

  let header;
  try {
    header = jose.decodeProtectedHeader(compact);
  } catch {
    return { outcome: "reject", error: "card_credential_invalid", header: null, plaintext: null };
  }

  // Check 5 (L343): facilitator holds private key for kid
  const kid = header.kid;
  if (typeof kid !== "string" || !keysByKid.has(kid)) {
    return { outcome: "reject", error: "card_key_unavailable", header, plaintext: null };
  }
  const jwk = keysByKid.get(kid);

  // Check 6 bullet 1 (L240-L246, L345)
  for (const forbidden of FORBIDDEN_JWE_HEADERS) {
    if (Object.prototype.hasOwnProperty.call(header, forbidden)) {
      return { outcome: "reject", error: "card_credential_invalid", header, plaintext: null };
    }
  }
  if (header.alg !== jwk.alg || header.enc !== "A256GCM") {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: null };
  }

  // Check 6 bullet 2 (L346): JWE decrypts and plaintext conforms to Section 6.2
  let pt;
  try {
    const { plaintext } = await jose.compactDecrypt(compact, importedKeys.get(kid), {
      keyManagementAlgorithms: [jwk.alg],
      contentEncryptionAlgorithms: ["A256GCM"],
    });
    pt = JSON.parse(Buffer.from(plaintext).toString("utf8"));
  } catch {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: null };
  }

  if (!pt || typeof pt !== "object" || Array.isArray(pt)) {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: null };
  }
  if (typeof pt.pan !== "string" || !PAN_RE.test(pt.pan)) {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: pt };
  }
  if (typeof pt.expiryMonth !== "string" || !MONTH_RE.test(pt.expiryMonth)) {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: pt };
  }
  if (typeof pt.expiryYear !== "string" || !YEAR_RE.test(pt.expiryYear)) {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: pt };
  }

  const allowedProofs = req?.extra?.proofTypes ?? [];
  if (
    (pt.proofType !== "cryptogram" && pt.proofType !== "cvv") ||
    !allowedProofs.includes(pt.proofType)
  ) {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: pt };
  }
  if (pt.proofType === "cryptogram" && (typeof pt.cryptogram !== "string" || !pt.cryptogram)) {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: pt };
  }
  if (pt.proofType === "cvv" && (typeof pt.cvv !== "string" || !CVV_RE.test(pt.cvv))) {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: pt };
  }
  if (pt.threeDS !== undefined) {
    const tds = pt.threeDS;
    const reqFields = ["version", "authenticationValue", "eci", "dsTransactionId"];
    if (
      !tds ||
      typeof tds !== "object" ||
      !reqFields.every((f) => typeof tds[f] === "string" && tds[f].length > 0)
    ) {
      return { outcome: "reject", error: "card_credential_invalid", header, plaintext: pt };
    }
  }

  // Check 6 bullet 3 (L347)
  if (pt.paymentId !== payload.paymentId) {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: pt };
  }

  // Check 6 bullet 4 (L348)
  const { hash: expectedHash } = computeRequirementsHash(req);
  if (pt.requirementsHash !== expectedHash) {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: pt };
  }

  // Check 6 bullet 5 (L349)
  if (
    typeof pt.exp !== "number" ||
    !Number.isFinite(pt.exp) ||
    pt.exp < evalTime - 60 ||
    pt.exp > evalTime + req.maxTimeoutSeconds + 60
  ) {
    return { outcome: "reject", error: "card_credential_invalid", header, plaintext: pt };
  }

  return { outcome: "accept", error: null, header, plaintext: pt };
}

function evaluateAuthorizeState(s) {
  if (!(s.acceptedEqualsRequirements && s.requirementsConformSection4)) {
    return ["error", "invalid_payment_requirements", 1, false];
  }
  if (!(s.payloadHasRequiredMembers && s.paymentIdValid)) {
    return ["error", "invalid_payload", 2, false];
  }
  if (!(s.resourceServerAuthenticated && s.payToAssignedToServer)) {
    return ["error", "card_merchant_not_recognized", 3, false];
  }
  if (s.paymentIdAlreadyUsed) {
    return ["error", "card_payment_id_used", 4, false];
  }
  if (s.assetTransferMethod === "encrypted-card") {
    if (!s.keyAvailable) {
      return ["error", "card_key_unavailable", 5, false];
    }
    const c6 =
      s.headerValid &&
      s.algMatchesKey &&
      s.jweDecryptsAndPlaintextValid &&
      s.plaintextPaymentIdMatches &&
      s.requirementsHashMatches &&
      s.expValid &&
      s.cryptogramUnused &&
      s.programReferencesSupported;
    if (!c6) {
      return ["error", "card_credential_invalid", 6, false];
    }
  }
  if (s.assetTransferMethod === "encrypted-card" || s.cardNetworkKnown) {
    if (!s.cardNetworkMatches) {
      return ["error", "card_network_mismatch", 7, false];
    }
  }
  if (!s.withinRateLimits) {
    return ["error", "card_rate_limited", 8, false];
  }
  if (s.concurrentPaymentIdCollision) {
    return ["error", "card_payment_id_used", null, false];
  }
  const map = {
    approved: ["success", null, null, true],
    declined: ["error", "card_declined", null, true],
    authentication_required: ["error", "card_authentication_required", null, true],
    token_rejected: ["error", "card_credential_invalid", null, true],
    pending: ["error", "settlement_pending", null, true],
  };
  return map[s.pspOutcome];
}

function evaluateLifecycleState(s) {
  const op = s.operation;
  if ((op !== "capture" && op !== "void") || !s.payloadHasRequiredMembers) {
    return ["error", "invalid_payload", 1, false];
  }
  const validStatuses = op === "capture" ? ["authorized"] : ["authorized", "pending"];
  if (
    !(
      s.resourceServerAuthenticated &&
      s.paymentExistsForServerAndPayTo &&
      validStatuses.includes(s.authorizationStatus)
    )
  ) {
    return ["error", "card_payment_not_found", 2, false];
  }
  if (s.paymentState !== "open") {
    return ["error", "card_payment_closed", 3, false];
  }
  if (op === "capture") {
    if (s.captureAmount === null || s.captureAmount <= 0 || s.captureAmount > s.authorizedAmount) {
      return ["error", "card_invalid_capture_amount", 4, false];
    }
    if (s.captureDeadlinePassed || s.authorizationExpired) {
      return ["error", "card_authorization_expired", 5, false];
    }
  }
  if (op === "void" && s.authorizationStatus === "pending") {
    if (s.pspPendingResolution === "succeeded") return ["success", null, null, true];
    if (s.pspPendingResolution === "failed") return ["error", "card_payment_not_found", null, true];
    if (s.pspPendingResolution === "unknown") return ["error", "settlement_pending", null, true];
    throw new Error(`Unexpected pspPendingResolution: ${s.pspPendingResolution}`);
  }
  return ["success", null, null, true];
}

function verifyRequirementsHash() {
  const data = readJson("requirements-hash.json");
  const failures = [];
  let seenSpec = false;
  for (const v of data.vectors) {
    const { canonical, hash } = computeRequirementsHash(v.paymentRequirements);
    if (canonical !== v.jcsCanonical) {
      failures.push(`requirements-hash/${v.id}: jcsCanonical mismatch`);
    }
    if (hash !== v.requirementsHash) {
      failures.push(`requirements-hash/${v.id}: hash mismatch (${hash} != ${v.requirementsHash})`);
    }
    if (v.id === "spec-example-visa") {
      seenSpec = true;
      if (hash !== SPEC_EXAMPLE_HASH) {
        failures.push(`requirements-hash/${v.id}: did not reproduce L274 hash`);
      }
    }
  }
  if (!seenSpec) failures.push("requirements-hash: missing spec-example-visa");
  return { count: data.vectors.length, failures };
}

function verifyPaymentId() {
  const data = readJson("payment-id.json");
  const failures = [];
  for (const v of data.vectors) {
    const actual = typeof v.value === "string" && PAYMENT_ID_RE.test(v.value);
    if (actual !== v.valid) {
      failures.push(`payment-id/${v.id}: expected valid=${v.valid}, got ${actual}`);
    }
  }
  return { count: data.vectors.length, failures };
}

async function verifyEncryptedCard() {
  const data = readJson("encrypted-card.json");
  const failures = [];
  const keysByKid = new Map();
  const importedKeys = new Map();

  for (const k of data.keys) {
    if (k.use !== "enc" || !k.kid || keysByKid.has(k.kid) || !k.alg) {
      failures.push(`encrypted-card/key/${k.kid}: invalid Section 5 key properties`);
    }
    keysByKid.set(k.kid, k);
    importedKeys.set(k.kid, await jose.importJWK(k, k.alg));
  }

  const rsaJwk = keysByKid.get("test-rsa-oaep-256-2026-12");

  for (const v of data.positiveVectors) {
    const res = await evaluateEncryptedCard(v, keysByKid, importedKeys);
    if (res.outcome !== "accept" || res.error !== null) {
      failures.push(`encrypted-card/${v.id}: expected accept, got ${res.outcome}/${res.error}`);
      continue;
    }
    if (!deepEqual(res.header, v.expectedProtectedHeader)) {
      failures.push(`encrypted-card/${v.id}: protected header mismatch`);
    }
    if (!deepEqual(res.plaintext, v.expectedPlaintext)) {
      failures.push(`encrypted-card/${v.id}: plaintext mismatch`);
    }
  }

  for (const v of data.negativeVectors) {
    if (!SECTION_9_ERRORS.has(v.expectedError)) {
      failures.push(`encrypted-card/${v.id}: unknown Section 9 error ${v.expectedError}`);
    }
    const res = await evaluateEncryptedCard(v, keysByKid, importedKeys);
    if (res.outcome !== "reject" || res.error !== v.expectedError) {
      failures.push(
        `encrypted-card/${v.id}: expected reject/${v.expectedError}, got ${res.outcome}/${res.error}`
      );
    }
    if (!deepEqual(res.header, v.expectedProtectedHeader)) {
      failures.push(`encrypted-card/${v.id}: protected header mismatch`);
    }
    if (v.expectedPlaintext !== null) {
      const rawJwk = keysByKid.get(res.header.kid) ?? rsaJwk;
      try {
        const keyObj = await jose.importJWK(rawJwk, res.header.alg);
        const { plaintext } = await jose.compactDecrypt(v.payload.encryptedCard, keyObj, {
          inflateRaw: async (b) => inflateRawSync(b),
        });
        const parsed = JSON.parse(Buffer.from(plaintext).toString("utf8"));
        if (!deepEqual(parsed, v.expectedPlaintext)) {
          failures.push(`encrypted-card/${v.id}: raw decrypted plaintext mismatch`);
        }
      } catch (err) {
        failures.push(`encrypted-card/${v.id}: raw decrypt failed: ${err.message}`);
      }
    }
  }

  return {
    count: data.positiveVectors.length + data.negativeVectors.length,
    failures,
  };
}

function verifyCheckFile(filename, evaluator) {
  const data = readJson(filename);
  const failures = [];
  const seen = new Set();
  for (const v of data.vectors) {
    if (seen.has(v.id)) failures.push(`${filename}/${v.id}: duplicate id`);
    seen.add(v.id);
    if (v.expectedError !== null && !SECTION_9_ERRORS.has(v.expectedError)) {
      failures.push(`${filename}/${v.id}: unknown Section 9 error ${v.expectedError}`);
    }
    const got = evaluator(v.state);
    const expected = [v.expectedOutcome, v.expectedError, v.expectedFailedCheck, v.pspContacted];
    if (!deepEqual(got, expected)) {
      failures.push(
        `${filename}/${v.id}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(got)}`
      );
    }
  }
  return { count: data.vectors.length, failures };
}

async function main() {
  const results = [
    ["requirements-hash.json", verifyRequirementsHash()],
    ["payment-id.json", verifyPaymentId()],
    ["encrypted-card.json", await verifyEncryptedCard()],
    ["authorize-checks.json", verifyCheckFile("authorize-checks.json", evaluateAuthorizeState)],
    ["lifecycle-checks.json", verifyCheckFile("lifecycle-checks.json", evaluateLifecycleState)],
  ];

  let total = 0;
  const allFailures = [];
  for (const [name, res] of results) {
    total += res.count;
    const status = res.failures.length === 0 ? "PASS" : "FAIL";
    console.log(`[${status}] ${name}: ${res.count} vectors`);
    allFailures.push(...res.failures);
  }

  if (allFailures.length > 0) {
    console.error("\nFailures:");
    for (const f of allFailures) console.error(`  - ${f}`);
    process.exit(1);
  }

  console.log(`\nALL PASS (verify.mjs): ${total} vectors verified.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
