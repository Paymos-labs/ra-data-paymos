import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import test from "node:test";

import {
  containsAnchoredSecretPrefix,
  maskKey,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
} from "../dist/esm/index.js";

test("redactor: Esc2Mode.All catches 2-byte alpha/underscore ESC inside control strings", () => {
  const dcsWithEscM = "\x1bPsk\x1bM_test_SECRET99\x1b\\";
  const r1 = redactSecrets(dcsWithEscM);
  assert.equal(r1.includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(dcsWithEscM).includes("SECRET99"), false);

  const apcWithEscD = "\x1b_sk\x1bD_test_SECRET88\x1b\\";
  assert.equal(redactSecrets(apcWithEscD).includes("SECRET88"), false);
});

test("redactor: Esc2Mode VT100/NonIdent/NonAlpha catches v1= and HMAC-SHA256 splits", () => {
  const sig = "a".repeat(64);
  const v1Split = `v\x1b7\x1b1=${sig}`;
  assert.equal(redactSecrets(v1Split).includes(sig), false);

  const hmacSplit = "HMAC-SHA\x1b7\x1b256 pk_test_key:AbCdEfGhIjKlMnOpQrStUvWxYz012345";
  assert.equal(redactSecrets(hmacSplit).includes("AbCdEfGhIjKlMnOpQrStUvWxYz012345"), false);
});

test("redactor: 5-bit selective control-string unwrap handles all 5 kinds + ident introducers", () => {
  const oscAndDcs = "\x1b]0;noise\x07\x1bPsk_test_SEL111\x1b\\";
  assert.equal(redactSecrets(oscAndDcs).includes("SEL111"), false);

  const oscAndApcBareUnderscore = "\x1b]0;noise\x07sk\x1b_test_SEL222\x1b\\";
  assert.equal(redactSecrets(oscAndApcBareUnderscore).includes("SEL222"), false);

  const pmAndSos = "\x1b^noise\x1b\\\x1bXpk_test_SEL333\x1b\\";
  assert.equal(redactSecrets(pmAndSos).includes("SEL333"), false);

  const dcsAndOsc = `\x1bPnoise\x1b\\\x1b]0;${["whsec", "SEL444"].join("_")}\x07`;
  assert.equal(redactSecrets(dcsAndOsc).includes("SEL444"), false);
});

test("redactor: no intermediate-pass skipping catches multi-layer percent + OSC evasions", () => {
  const vecA = "%2573k%1b]0;hi%07_test_%25252520SECRET99";
  assert.equal(redactSecrets(vecA).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(vecA).includes("SECRET99"), false);

  const vecB = "sk%1b]%250afoo%07_test_SECRET99";
  assert.equal(redactSecrets(vecB).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(vecB).includes("SECRET99"), false);

  const vecC = "%2573k\x1b]%0afoo\x07_test_SECRET99";
  assert.equal(redactSecrets(vecC).includes("SECRET99"), false);
});

test("redactor: bounded follow-up control-strip queue catches post-strip decoded ANSI", () => {
  const payload = ["s\x1b[31m%1\x1b[31mb[31mk", "live", "REALSECRET999"].join("_");
  assert.equal(redactSecrets(payload).includes("REALSECRET999"), false);
  assert.equal(sanitizeForDisplay(payload).includes("REALSECRET999"), false);
});

test("redactor: cumulative decodePass + seenRemPasses fails closed on 7..12-pass ANSI-split", () => {
  assert.equal(redactSecrets("%252525252525\x1b[31m61"), REDACTED);
  assert.equal(redactSecrets("%2525252525\x1b[31m2561"), REDACTED);
  assert.equal(redactSecrets("%\x1b[31m25252525252561"), REDACTED);
  assert.equal(redactSecrets("%252525252525\x1b[31m252525252561"), REDACTED);
});

test("redactor: zero \\x1b[R CSI fusion preserves [REDACTED] marker intact", () => {
  assert.equal(scrubControlChars("\x1b[REDACTED]"), REDACTED);
  const dynSecret = ["sk", "test", "fusion123456"].join("_");
  const out = sanitizeForDisplay(`\x1b${dynSecret}`);
  assert.equal(out, REDACTED);
  assert.equal(out.startsWith("[REDACTED]"), true);
});

test("redactor: UTF-8/Unicode strings preserved safely and maskKey edge cases", () => {
  const sample = "Über Straße 😀 Привет 支付 order-123";
  assert.equal(redactSecrets(sample), sample);
  assert.equal(sanitizeForDisplay(sample), sample);

  const truncated = redactAndTruncate("😀😀😀😀😀", 6);
  assert.equal(truncated.isWellFormed(), true);
  assert.ok(truncated.length <= 6);

  const withSecret = "Привет " + ["pk", "test", "abc12345"].join("_") + " 支付";
  assert.equal(sanitizeForDisplay(withSecret), `Привет ${REDACTED} 支付`);

  assert.equal(containsAnchoredSecretPrefix("inv_orders_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("orders_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("pk_"), true);
  assert.equal(containsAnchoredSecretPrefix("sk_"), true);
  assert.equal(containsAnchoredSecretPrefix("rk_"), true);
  assert.equal(containsAnchoredSecretPrefix("whsec_"), true);
  assert.equal(containsAnchoredSecretPrefix("wgt_"), true);

  assert.equal(maskKey("pk_test_1234567890"), "pk_test_****");
  assert.equal(maskKey("abcd"), "****");
  assert.equal(maskKey("supersecret1234"), "****");
  assert.equal(maskKey("bad\nkey"), "(invalid)");
  assert.equal(maskKey(""), "(not configured)");
});

test("redactor: [CRITICAL-2 & CRITICAL-3] Round-6 5 CSI/nF-ESC bypass classes + zero SGR FPs + maskKey", () => {
  // CRITICAL-3: maskKey never leaks leading chars of non-prefixed secrets
  assert.equal(maskKey("supersecret1234"), "****");
  assert.equal(maskKey("raw_unprefixed_token_9999"), "****");
  assert.equal(maskKey("sk_test_abc"), "sk_test_****");
  assert.equal(maskKey("whsec_abc"), "whsec_****");

  // Class 1: Mid-prefix CSI / nF ESC
  const midPrefixPocs = [
    ["sk_\x1b[t\x1b[mest_SECRET99", "SECRET99"],
    ["\x1b[s\x1b[k\x1b[m_test_SECRET99", "SECRET99"],
    ["wh\x1b[s\x1b[mec_SECRET99", "SECRET99"],
    ["Be\x1b[a\x1b[mrer REALTOKEN99", "REALTOKEN99"],
    ["HMAC-SH\x1b[A\x1b[m256 key:SIG123456", "SIG123456"],
    ["sk_\x1b t\x1b[mest_SECRET99", "SECRET99"],
  ];
  for (const [poc, leak] of midPrefixPocs) {
    assert.equal(redactSecrets(poc).includes(leak), false, `Class 1 redactSecrets leaked on ${JSON.stringify(poc)}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false, `Class 1 sanitizeForDisplay leaked on ${JSON.stringify(poc)}`);
  }
  assert.equal(redactSecrets("my\x1b[s\x1b[mecret123", ["mysecret123"]).includes("ecret123"), false);
  assert.equal(sanitizeForDisplay("my\x1b[s\x1b[mecret123", ["mysecret123"]), REDACTED);

  // Class 2: Digit-param CSI
  const digitParamPocs = [
    ["\x1b[1sk_test_SECRET99", "SECRET99"],
    ["\x1b[1Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"],
    ["\x1b[0Bearer eyJhbGciOiJIUzI1NiJ9.a.b", "eyJhbGciOiJIUzI1NiJ9"],
    ["\x1b[31v1=0123456789abcdef", "0123456789abcdef"],
    ["\u009b1sk_test_SECRET99", "SECRET99"],
    ["\x1b[1sk_\x1b[t\x1b[mest_SECRET99", "SECRET99"],
  ];
  for (const [poc, leak] of digitParamPocs) {
    assert.equal(redactSecrets(poc).includes(leak), false, `Class 2 redactSecrets leaked on ${JSON.stringify(poc)}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false, `Class 2 sanitizeForDisplay leaked on ${JSON.stringify(poc)}`);
  }

  // Class 3: Aborted CSI \x1b[ / \u009b before digits
  const abortedCsiPocs = [
    ["v1=\x1b[0123456789012345", "0123456789012345"],
    ["v1=\u009b0123456789012345", "0123456789012345"],
    ["sk_test_\x1b[0123456789012345", "0123456789012345"],
    ["Bearer \x1b[0123456789abcdef", "0123456789abcdef"],
  ];
  for (const [poc, leak] of abortedCsiPocs) {
    assert.equal(redactSecrets(poc).includes(leak), false, `Class 3 redactSecrets leaked on ${JSON.stringify(poc)}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false, `Class 3 sanitizeForDisplay leaked on ${JSON.stringify(poc)}`);
  }

  // Class 4: CSI numeric-param hex (standalone, semicolon/private-prefix, hex finals f/A, and combined with \x1b[K)
  const numericHexPocs = [
    ["v1=012345678\x1b[0123456789abcdef", "0123456789abcdef"],
    ["v1=012345678\x1b[0;0123456789abcdef", "0123456789abcdef"],
    ["v1=\x1b[?0123456789abcdef", "0123456789abcdef"],
    ["v1=012345678\x1b[0123456789f\x1b[Kbcdef", "0123456789f"],
    ["v1=012345678\x1b[0123456789A\x1b[Kbcdef", "0123456789A"],
    ["v1=012345678\x1b[0123456789a\x1b[Kbcdef", "0123456789a"],
    ["v1=012345678\x1b[0123456789a\x1b[Kbcdef", "bcdef"],
  ];
  for (const [poc, leak] of numericHexPocs) {
    assert.equal(redactSecrets(poc).includes(leak), false, `Class 4 redactSecrets leaked on ${JSON.stringify(poc)}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false, `Class 4 sanitizeForDisplay leaked on ${JSON.stringify(poc)}`);
  }

  // Class 5: CSI intermediate quote
  const quoteCsi = '\x1b["v1"\x1b[m:0123456789abcdef';
  assert.equal(redactSecrets(quoteCsi).includes("0123456789abcdef"), false);
  assert.equal(sanitizeForDisplay(quoteCsi).includes("0123456789abcdef"), false);

  // Zero SGR / cursor / prose false positives!
  assert.equal(redactSecrets("\x1b[31msk_test_SECRET99\x1b[0m done"), "\x1b[31m[REDACTED]\x1b[0m done");
  assert.equal(redactSecrets("\x1b[31mHello World\x1b[0m"), "\x1b[31mHello World\x1b[0m");
  assert.equal(redactSecrets("v1=0123456789abcde\x1b[0m"), "v1=0123456789abcde\x1b[0m");
  assert.equal(redactSecrets("v1=0123456789abcde\x1b[?25h"), "v1=0123456789abcde\x1b[?25h");
  assert.equal(redactSecrets("v1=0123456789abcde\x1b[K"), "v1=0123456789abcde\x1b[K");
  assert.equal(redactSecrets("v1=0123456789abcde\x1b[H"), "v1=0123456789abcde\x1b[H");
  assert.equal(redactSecrets("Hello\x1b[K World\x1b[2J\x1b[H"), "Hello\x1b[K World\x1b[2J\x1b[H");
  assert.equal(redactSecrets('WWW-Authenticate: Basic realm="Paymos"'), 'WWW-Authenticate: Basic realm="Paymos"');
});

test("redactor: [R2-CRITICAL-1] 0-param erase/cursor CSI combined with token-lead and digit-param CSI", () => {
  const r2Pocs = [
    ["\x1b[s\x1b[k\x1b[K_test_SECRET99", "SECRET99"],
    ["\x1b[s\x1b[k\x1b[J_test_SECRET99", "SECRET99"],
    ["\x1b[s\x1b[k\x1b[H_test_SECRET99", "SECRET99"],
    ["\x1b[s\x1b[k\x1b[A_test_SECRET99", "SECRET99"],
    ["\x1b[s\x1b[k\x1b[B_test_SECRET99", "SECRET99"],
    ["\x1b[s\x1b[k\x1b[?25l_test_SECRET99", "SECRET99"],
    ["\x1b[s\x1b[k\x1b[1;1H_test_SECRET99", "SECRET99"],
    ["\x1b[s\x1b[k\x1b[H\x1b[A_test_SECRET99", "SECRET99"],
    ["\u009bs\u009bk\u009bK_test_SECRET99", "SECRET99"],
    ["\x1b[B\x1b[e\x1b[Karer REALTOKEN99", "REALTOKEN99"],
    ["\x1b[1B\x1b[e\x1b[Karer REALTOKEN99", "REALTOKEN99"],
    ["\x1b[B\x1b[e\x1b[Harer REALTOKEN99", "REALTOKEN99"],
    ["\x1b[B\x1b[e\x1b[Aarer REALTOKEN99", "REALTOKEN99"],
    ["\x1b[B\x1b[e\x1b[2K\x1b[1;1Harer REALTOKEN99", "REALTOKEN99"],
    ["\x1b[H\x1b[M\x1b[KAC-SHA256 mykey:SIG123456", "SIG123456"],
    ["\x1b[H\x1b[M\x1b[AAC-SHA256 mykey:SIG123456", "SIG123456"],
    ["\x1b[H\x1b[M\x1b[BAC-SHA256 mykey:SIG123456", "SIG123456"],
    ["HMAC-SH\x1b[A\x1b[H256 mykey:SIG123456", "SIG123456"],
    ["HMAC-SH\x1b[A\x1b[K256 mykey:SIG123456", "SIG123456"],
    ["HMAC-SH\x1b[A\x1b[B256 mykey:SIG123456", "SIG123456"],
    ["HMAC-SH\u009bA\u009bB256 mykey:SIG123456", "SIG123456"],
    ["HMA\x1b[C\x1b[B-SHA256 mykey:SIG123456", "SIG123456"],
    ["HMA\u009bC\u009bB-SHA256 mykey:SIG123456", "SIG123456"],
    ["sk_\x1b[1t\x1b[Kest_SECRET99", "SECRET99"],
    ["sk_\x1b[1t\x1b[Hest_SECRET99", "SECRET99"],
    ["sk_\x1b[1t\x1b[Aest_SECRET99", "SECRET99"],
  ];
  for (const [poc, leak] of r2Pocs) {
    assert.equal(redactSecrets(poc).includes(leak), false, `R2 redactSecrets leaked on ${JSON.stringify(poc)}`);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false, `R2 sanitizeForDisplay leaked on ${JSON.stringify(poc)}`);
  }

  // Explicit caller secret with erase/cursor CSI
  for (const explicitPoc of [
    "\x1b[s\x1b[e\x1b[Kcret1234",
    "\x1b[s\x1b[e\x1b[Hcret1234",
    "\x1b[s\x1b[e\x1b[Acret1234",
    "\x1b[s\x1b[e\x1b[?25lcret1234",
  ]) {
    assert.equal(redactSecrets(explicitPoc, ["secret1234"]).includes("cret1234"), false);
    assert.equal(sanitizeForDisplay(explicitPoc, ["secret1234"]).includes("cret1234"), false);
  }
  for (const explicitR3 of [
    "\x1b[H\x1b[A\x1b[Bsecret1234",
    "\u009bH\u009bA\u009bBsecret1234",
  ]) {
    assert.equal(redactSecrets(explicitR3, ["HAsecret1234"]).includes("secret1234"), false);
    assert.equal(sanitizeForDisplay(explicitR3, ["HAsecret1234"]).includes("secret1234"), false);
  }
});

test("redactor: RFC 9110 challenge params vs real auth headers + quote nesting", () => {
  const challenge = 'WWW-Authenticate: Bearer realm="paymos", error="invalid_token"';
  assert.equal(redactSecrets(challenge), challenge);

  const authPrefix = ["Authorization", "Bearer"].join(": ");
  const realTokenHeader = `${authPrefix} eyJhbGciOiJIUzI1NiJ9.payload.sig`;
  assert.equal(redactSecrets(realTokenHeader), `${authPrefix} ${REDACTED}`);

  const contraction = "don't expose users' Bearer eyJhbGciOiJIUzI1NiJ9.abc.def at 5 o'clock";
  const redactedContraction = redactSecrets(contraction);
  assert.equal(redactedContraction.includes("eyJhbGciOiJIUzI1NiJ9"), false);
  assert.equal(redactedContraction.includes("don't"), true);
});

test("redactor: [CRITICAL-1] nF ESC & 0-param CSI preserve ident final and never truncate [REDACTED]", () => {
  const secretDyn = ["sk", "test", "SECRET99"].join("_");
  const whsecDyn = ["whsec", "MYWEBHOOK99"].join("_");

  const splitPocs = [
    `\x1b sk\x1b[31m_test_SECRET99`,
    `\x1b[sk\x1b[31m_test_SECRET99`,
    `\x1b whsec\x1b[31m_MYWEBHOOK99`,
    `\u009bsk\x1b[31m_test_SECRET99`,
    `\x1b !"#sk\x1b[31m_test_SECRET99`,
  ];
  for (const poc of splitPocs) {
    assert.equal(redactSecrets(poc).includes("SECRET99"), false);
    assert.equal(redactSecrets(poc).includes("MYWEBHOOK99"), false);
    assert.equal(sanitizeForDisplay(poc), REDACTED);
  }

  for (const poc of [
    `\x1b ${secretDyn}`,
    `\x1b[${secretDyn}`,
    `\u009b${secretDyn}`,
    `\x1b !"#${secretDyn}`,
    `\x1b ${whsecDyn}`,
    `\x1b[31${REDACTED}`,
  ]) {
    assert.equal(sanitizeForDisplay(poc), REDACTED);
  }
  assert.equal(scrubControlChars(`\x1b ${REDACTED}`), REDACTED);
  assert.equal(scrubControlChars(`\x1b[${REDACTED}`), REDACTED);
  assert.equal(scrubControlChars(`\u009b${REDACTED}`), REDACTED);
  assert.equal(scrubControlChars(`\x1b !"#${REDACTED}`), REDACTED);
});

test("redactor: [CRITICAL-2] braced Unicode escapes with 12+ leading zeros fail closed and redact", () => {
  const depthPoc = "%252525252525\\u{000000000000\x1b[31m61}";
  assert.equal(redactSecrets(depthPoc), REDACTED);
  assert.equal(sanitizeForDisplay(depthPoc), REDACTED);

  const bracedSingle = "s\\u{000000000000\x1b[31m6b}_test_SECRET99";
  assert.equal(redactSecrets(bracedSingle).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(bracedSingle).includes("SECRET99"), false);

  const bracedDouble = "s\\\\u{000000000000\x1b[31m6b}_test_SECRET99";
  assert.equal(redactSecrets(bracedDouble).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(bracedDouble).includes("SECRET99"), false);

  const bracedFollowUp = [
    "s\x1b[31m\\u{000000000000\x1b[31m1b}[31mk",
    "live",
    "REALSECRET999",
  ].join("_");
  assert.equal(redactSecrets(bracedFollowUp).includes("REALSECRET999"), false);
  assert.equal(sanitizeForDisplay(bracedFollowUp).includes("REALSECRET999"), false);
});

test("redactor: [CRITICAL-3] Basic auth credentials redacted cleanly before @, %40, %25252540, ?, ! with zero FPs", () => {
  for (const poc of [
    "%2542asic%1b[31m dXNlcjpwYXNz%25252540",
    "Basic dXNlcjpwYXNz@",
    "Basic dXNlcjpwYXNz%40",
    "Basic dXNlcjpwYXNz?x=1",
    "Basic dXNlcjpwYXNz!",
    'Basic "dXNlcjpwYXNz@"',
  ]) {
    const r = redactSecrets(poc);
    assert.equal(r.includes("dXNlcjpwYXNz"), false);
    assert.equal(r.includes(REDACTED), true);
    const d = sanitizeForDisplay(poc);
    assert.equal(d.includes("dXNlcjpwYXNz"), false);
    assert.equal(d.includes("\x1b"), false);
  }
  assert.equal(redactSecrets("Basic realm=Paymos"), "Basic realm=Paymos");
  assert.equal(redactSecrets("Basic 100%valid"), "Basic 100%valid");
});

test("redactor: [R2-CRITICAL-1] CSI intermediate/non-digit params, inner 0-param resets, and explicit CSI secrets", () => {
  for (const poc of [
    "\x1b[ sk\x1b[31m_test_SECRET99",
    '\x1b["sk\x1b[31m_test_SECRET99',
    "\x1b[!sk\x1b[31m_test_SECRET99",
    "\x1b[=sk\x1b[31m_test_SECRET99",
    "\x1b[:sk\x1b[31m_test_SECRET99",
    "\x1b[;sk\x1b[31m_test_SECRET99",
    "\x1b[?sk\x1b[31m_test_SECRET99",
    "\u009b sk\x1b[31m_test_SECRET99",
    "\u009b=sk\x1b[31m_test_SECRET99",
    "\x1b[31 sk\x1b[31m_test_SECRET99",
    "\x1b sk\x1b[m_test_SECRET99",
    "\x1b[sk\x1b[m_test_SECRET99",
    "\x1b[sk\x1b[K_test_SECRET99",
    "\x1b sk\x1b[K_test_SECRET99",
    "\x1b[sk\u009bm_test_SECRET99",
    "\x1b[=sk\x1b[m_test_SECRET99",
    "\x1b[s\x1b[mk_test_SECRET99",
  ]) {
    assert.equal(redactSecrets(poc).includes("SECRET99"), false);
    assert.equal(sanitizeForDisplay(poc), REDACTED);
  }

  for (const expPoc of ["\x1b[mysecret\x1b[31m123", "\x1b[mysecret\x1b[m123"]) {
    assert.equal(redactSecrets(expPoc, ["mysecret123"]).includes("mysecret"), false);
    assert.equal(sanitizeForDisplay(expPoc, ["mysecret123"]), REDACTED);
  }
});

test("redactor: [R3-CRITICAL-1 & R3-HIGH-1] TokenLead 1A/1B/1C + JSON-escaped quoted auth", () => {
  const cases = [
    ["\x1b[sk\x1b m_test_SECRET99", "SECRET99"],
    ["\x1b sk\x1b m_test_SECRET99", "SECRET99"],
    ["\x1b[whs\x1b aec_MYWEBHOOK99", "MYWEBHOOK99"],
    ["\x1b[Bas\x1b aic dXNlcjpwYXNz", "dXNlcjpwYXNz"],
    ["\x1b[HMAC\x1b a-SHA256 mykey:SIG123456", "SIG123456"],
    ["\x1b[s\x00k\x1b[m_test_SECRET99", "SECRET99"],
    ["\x1b[s\u0090noise\u009ck\x1b[m_test_SECRET99", "SECRET99"],
    ["\x1b[s%00k\x1b[m_test_SECRET99", "SECRET99"],
    ["\x1b[sk_t\x1b[best_SECRET99", "SECRET99"],
    ["\x1b[Be\x1b[barer SECRETTOKEN99", "SECRETTOKEN99"],
    ['{"h":"Bearer \\"REALTOKEN99\\""}', "REALTOKEN99"],
    ['{"h":"Basic \\"dXNlcjpwYXNz\\""}', "dXNlcjpwYXNz"],
    ['{"h":"Token \\"MYSECRET99\\""}', "MYSECRET99"],
    ['{"h":"HMAC-SHA256 \\"mykey:SIG123456\\""}', "SIG123456"],
  ];
  for (const [poc, leak] of cases) {
    assert.equal(redactSecrets(poc).includes(leak), false);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false);
  }

  for (const benign of [
    '{"a":"\\"Bearer \\"foo12345"}',
    '{"h":"Bearer realm=\\"paymos\\""}',
    '{"error":"missing Bearer ","code":"ERR_401"}',
    '{"msg":"expected Bearer \\"token\\" header"}',
  ]) {
    assert.equal(redactSecrets(benign), benign);
  }
});

test("redactor: [R4-CRITICAL-1, R4-HIGH-1, R4-LOW-1] scanStart watermarks, adjacent prefix, and v1 long whitespace", () => {
  for (const [poc, leak] of [
    ["\x1b[w\x1b[sk\u0090x\u009c_\x1b[mtest_SE\u0090CRET9999999999", "9999999999"],
    ["\x1b[w\x1b[sk\u009dx\x07_\x1b[mtest_SE\u009dCRET9999999999", "9999999999"],
    ["\x1b[s\x1b[wh\u009dx\x07s\x1b[mec_MYWEB\u009dHOOK999999999", "999999999"],
    ["prefix\x1b[sk\x1b[m_test_SECRET99", "SECRET99"],
    ["a\x1b[Bearer\x1b[m SECRETTOKEN99", "SECRETTOKEN99"],
    ["\x1b[v1" + " ".repeat(11) + "\x1b[m=0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"],
  ]) {
    assert.equal(redactSecrets(poc).includes(leak), false);
    assert.equal(sanitizeForDisplay(poc).includes(leak), false);
  }

  const giantOsc = "\x1b[s\u009dx\x07".repeat(2_000) + "\x1b]0;" + "a".repeat(20_000);
  const tOsc = performance.now();
  assert.equal(redactSecrets(giantOsc), giantOsc);
  assert.ok(performance.now() - tOsc < 200);
});

test("redactor: 26 KB / 100 KB stress, 1 MiB fail-closed budget, and linear O(N) scaling", () => {
  const p6 = "%252525252561";
  const block =
    '\x1b]0;osc\x07\x1bPdcs\x1b\\\x1bXsos\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\x1b7\x1b8\x1bM\x1b1\x1b[aWWW-Authenticate: Bearer realm="paymos", Basic realm="paymos" ';
  const stress26k = p6 + block.repeat(Math.ceil(26_000 / block.length));
  const stress100k = p6 + block.repeat(Math.ceil(100_000 / block.length));

  // Warm up V8 JIT so shared CI runners stay deterministic
  for (let w = 0; w < 3; w += 1) {
    redactSecrets(p6 + block.repeat(25));
  }

  const t26 = performance.now();
  assert.equal(redactSecrets(stress26k), stress26k);
  const dt26 = performance.now() - t26;
  assert.ok(dt26 < 800, `Expected 26 KB stress < 800 ms, got ${dt26.toFixed(1)} ms`);

  const t100 = performance.now();
  assert.equal(redactSecrets(stress100k), stress100k);
  const dt100 = performance.now() - t100;
  assert.ok(dt100 < 2500, `Expected 100 KB stress < 2500 ms, got ${dt100.toFixed(1)} ms`);

  // 1 MiB adversarial multi-mode input trips MAX_DERIVED_VIEW_CHARS -> fail closed
  const stress1mb = p6 + block.repeat(Math.ceil(1_048_576 / block.length));
  assert.equal(redactSecrets(stress1mb), REDACTED);

  // Plain 1 MiB benign text passes through untouched
  const plain1mb = "normal_invoice_log_entry_123456 ".repeat(32_768);
  assert.equal(redactSecrets(plain1mb), plain1mb);

  // Linear O(N) scaling check (81 KB / 27 KB < 5.5x using min-of-3)
  const scaleBlock =
    "\x1b]0;osc\x07\x1bPdcs\x1b\\\x1bXsos\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\x1b7\x1b8\x1bM\x1b1hello_world_0123456789";
  const stress27k = p6 + scaleBlock.repeat(Math.ceil(27_000 / scaleBlock.length));
  const stress81k = p6 + scaleBlock.repeat(Math.ceil(81_000 / scaleBlock.length));

  const measureMin = (input) => {
    let best = Infinity;
    for (let s = 0; s < 3; s += 1) {
      const start = performance.now();
      assert.equal(redactSecrets(input), input);
      const elapsed = performance.now() - start;
      if (elapsed < best) best = elapsed;
    }
    return best;
  };
  const dur27 = Math.max(1, measureMin(stress27k));
  const dur81 = measureMin(stress81k);
  const ratio = dur81 / dur27;
  assert.ok(
    ratio < 5.5,
    `Expected linear O(N) scaling (< 5.5x), got ${ratio.toFixed(2)}x (${dur27.toFixed(1)} ms vs ${dur81.toFixed(1)} ms)`,
  );
});
