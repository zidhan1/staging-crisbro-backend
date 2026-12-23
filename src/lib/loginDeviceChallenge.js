const crypto = require("node:crypto");
const { normalizePhone } = require("./phoneNumber");
const { PrismaRateLimitStore } = require("./rateLimit");

const LOGIN_VERIFICATION_KEYWORD = "VERIFIKASI LOGIN CRISBRO";
const DEFAULT_CHALLENGE_TTL_MINUTES = 5;
const MAX_DEVICE_ID_LENGTH = 128;

const stores = Object.fromEntries(
  ["issue", "verify"].map((action) => {
    const store = new PrismaRateLimitStore(`login_device:${action}`);
    store.init({ windowMs: 15 * 60 * 1000 });
    return [action, store];
  }),
);

function normalizeDeviceId(raw) {
  if (typeof raw !== "string") return "";
  return raw.trim().slice(0, MAX_DEVICE_ID_LENGTH);
}

function getChallengeTtlMs() {
  const configured = Number(process.env.LOGIN_DEVICE_CHALLENGE_TTL_MINUTES);
  const minutes =
    Number.isFinite(configured) && configured > 0
      ? configured
      : DEFAULT_CHALLENGE_TTL_MINUTES;
  return minutes * 60 * 1000;
}

function hashLoginCode(code, phone) {
  return crypto
    .createHash("sha256")
    .update(
      JSON.stringify([
        "login_device_verification",
        normalizePhone(phone),
        String(code || "").trim(),
      ]),
    )
    .digest("hex");
}

function hashChallengeSecret(secret) {
  return crypto
    .createHash("sha256")
    .update(JSON.stringify(["login_device_secret", String(secret || "")]))
    .digest("hex");
}

function createLoginChallengeTokens(phone) {
  const code = crypto.randomBytes(16).toString("hex");
  const secret = crypto.randomBytes(32).toString("hex");
  const expiresAt = new Date(Date.now() + getChallengeTtlMs());

  return {
    code,
    codeHash: hashLoginCode(code, phone),
    secret,
    secretHash: hashChallengeSecret(secret),
    expiresAt,
  };
}

function buildLoginVerificationText(code) {
  return `${LOGIN_VERIFICATION_KEYWORD}\nHarap kirim pesan ini tanpa merubah apapun.\nNo.ref:${code}`;
}

async function limitLoginDevice(action, identifiers) {
  const limit = action === "issue" ? 5 : 10;
  for (const id of identifiers) {
    if (!id) continue;
    const key = crypto.createHash("sha256").update(id).digest("hex");
    const { totalHits } = await stores[action].increment(key);
    if (totalHits > limit) {
      throw Object.assign(
        new Error("Terlalu banyak percobaan verifikasi perangkat. Coba lagi beberapa saat."),
        {
          statusCode: 429,
          code: "LOGIN_DEVICE_RATE_LIMITED",
          expose: true,
        },
      );
    }
  }
}

module.exports = {
  LOGIN_VERIFICATION_KEYWORD,
  normalizeDeviceId,
  hashLoginCode,
  hashChallengeSecret,
  createLoginChallengeTokens,
  buildLoginVerificationText,
  limitLoginDevice,
};
