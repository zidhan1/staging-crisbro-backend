const safeLogger = require("../lib/safeLogger");
const { createReference, checkReference, activationError } = require("../lib/activationReference");
const { limitActivation } = require("../lib/activationRateLimit");
const {
  normalizeDeviceId,
  hashLoginCode,
  hashChallengeSecret,
  createLoginChallengeTokens,
  buildLoginVerificationText,
  limitLoginDevice,
} = require("../lib/loginDeviceChallenge");
const { safeEqual } = require("../utils/safeEqual");
const crypto = require("node:crypto");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const prisma = require("../lib/prisma");
const getJwtSecret = require("../lib/jwtSecret");
const { normalizePhone, phoneVariants } = require("../lib/phoneNumber");
const { getSessionPolicy } = require("../lib/sessionPolicy");
const {
  sendReferralValidationEmail,
  sendResetPasswordEmail,
} = require("./email.service");
const {
  createEmailVerificationToken,
  deliverEmailVerificationSafely,
} = require("./emailVerification.service");
const {
  createSession,
  hasActiveOtherDeviceSession,
  revokeUserSessions,
} = require("./session.service");
const { findCustomerByPhone, createCustomer } = require("./runchise.service");
const {
  generateSaleTransactionsFromRunchise,
} = require("./saleTransaction.service");
const { notifyStaffSafely } = require("./push.service");
const { parseDate } = require("../utils/datetime");

const INVALID_CREDENTIALS_MESSAGE =
  "Email/nomor telepon atau password salah. Bila akun Anda belum pernah diaktivasi, hubungi Admin untuk menerima tautan aktivasi.";
const DUMMY_PASSWORD_HASH =
  "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";
const BCRYPT_ROUNDS = 10;
const DEFAULT_RESET_PASSWORD_URL =
  "https://crisbro-frontend.vercel.app/reset-password";
const DEFAULT_RESET_PASSWORD_TTL_MINUTES = 60;
const INVALID_RESET_TOKEN_MESSAGE =
  "Tautan reset password tidak valid atau sudah kedaluwarsa";

// User untuk respons login dan profile. Relasi customerAcquisition hanya
// dipakai sebagai penanda has_acquisition (lihat serializeAuthUser), jadi
// cukup ID-nya.
const AUTH_USER_INCLUDE = {
  customer: {
    include: {
      customerAcquisition: { select: { customer_acquisition_id: true } },
    },
  },
};

class AuthServiceError extends Error {
  constructor(statusCode, message, details) {
    super(message);
    this.name = "AuthServiceError";
    this.statusCode = statusCode;
    this.details = details;
  }
}

function hasUsablePassword(user) {
  return typeof user?.password_hash === "string" && user.password_hash !== "";
}

function getFazpassGatewayKey() {
  return process.env.FAZPASS_GATEWEY_KEY;
}

function buildLocalCustomerData(
  remoteCustomer,
  userId,
  fallbackPhone,
  status = "active",
) {
  const phoneNumber =
    remoteCustomer.phone_number ?? remoteCustomer.phoneNumber ?? fallbackPhone;

  return {
    user_id: userId,
    runchise_id: remoteCustomer.id,
    runchise_location_id: remoteCustomer.owner_location_id,
    name: remoteCustomer.name,
    phone_number: phoneNumber,
    normalized_phone_number: normalizePhone(phoneNumber),
    total_point: remoteCustomer.total_point ?? 0,
    available_point: remoteCustomer.available_point ?? 0,
    created_at: parseDate(remoteCustomer.created_at ?? Date.now()),
    updated_at: parseDate(remoteCustomer.updated_at),
    status: status,
  };
}

async function getReferralRegistrationData(referralCode, runchiseCustomer) {
  if (!referralCode) return null;

  const referrer = await prisma.user.findUnique({
    where: { referral_code: referralCode },
    select: {
      user_id: true,
      referral_program: {
        select: {
          referral_id: true,
          expires_at: true,
          point_reward: true,
          point_given: true,
        },
      },
    },
  });

  if (!referrer) {
    throw new AuthServiceError(404, "Referral code tidak ditemukan");
  }

  if (!referrer.referral_program) {
    throw new AuthServiceError(
      404,
      "Tidak ditemukan program referral tersebut",
    );
  }

  if (referrer.referral_program.expires_at < new Date()) {
    throw new AuthServiceError(400, "Referral code tersebut sudah kadaluwarsa");
  }

  // Kode divalidasi lebih dulu agar kode salah/kadaluwarsa tetap ditolak.
  // Customer yang sudah ada di Runchise tidak perlu referral dan tidak ada
  // reward untuk referrer. Reward hanya diberikan untuk customer baru.
  if (runchiseCustomer) return null;

  return {
    referrerId: referrer.user_id,
    programId: referrer.referral_program.referral_id,
    pointReward: referrer.referral_program.point_reward,
    pointGiven: referrer.referral_program.point_given,
  };
}

async function registerUser(data) {
  const existing = await prisma.user.findFirst({
    where: {
      OR: [
        { phone: data.phone },
        { email: data.email },
        { username: data.username },
      ],
    },
    select: { user_id: true },
  });

  if (existing) {
    throw new AuthServiceError(400, "Phone / email / username sudah terdaftar");
  }

  let remoteCustomer = await findCustomerByPhone({ phone: data.phone });
  const referralData = await getReferralRegistrationData(
    data.referral_code,
    remoteCustomer,
  );

  // Initialize point for new member
  let pointNewMember = 0;

  if (!remoteCustomer) {
    remoteCustomer = await createCustomer({
      name: data.name,
      phone_number: data.phone,
      email: data.email,
      owner_location_id: data.location_id,
      status: "active", // default status for new customer
    });
    pointNewMember = 1;
  }

  if (!remoteCustomer) {
    throw new AuthServiceError(502, "Gagal membuat customer di Runchise");
  }

  const passwordHash = await bcrypt.hash(data.password, BCRYPT_ROUNDS);
  const verification = createEmailVerificationToken();
  const { user, referral } = await prisma.$transaction(async (tx) => {
    // Public registration always creates a customer account. Privileged roles
    // must be provisioned through an authenticated administrative flow.
    const createdUser = await tx.user.create({
      data: {
        username: data.username,
        email: data.email,
        phone: data.phone,
        role: "customer",
        password_hash: passwordHash,
        status: "active", // default status for new user
        ...verification.fields,
      },
    });

    // Customer lokal bisa sudah ada dari sync Runchise (user_id masih null)
    // dengan format nomor berbeda, jadi dicari lewat runchise_id lalu semua
    // varian nomor. Customer yang ditemukan wajib dihubungkan ke user baru.
    const normalizedPhone = normalizePhone(data.phone);
    const customerLocal =
      (await tx.customer.findUnique({
        where: { runchise_id: remoteCustomer.id },
        select: { customer_id: true, user_id: true },
      })) ??
      (await tx.customer.findFirst({
        where: {
          OR: [
            { normalized_phone_number: normalizedPhone },
            { phone_number: { in: phoneVariants(normalizedPhone) } },
          ],
        },
        select: { customer_id: true, user_id: true },
        orderBy: { created_at: "asc" },
      }));

    if (customerLocal?.user_id) {
      throw new AuthServiceError(
        400,
        "Nomor telepon sudah terhubung dengan akun lain",
      );
    }

    const customerData = buildLocalCustomerData(
      remoteCustomer,
      createdUser.user_id,
      data.phone,
    );

    if (customerLocal) {
      const { created_at, ...linkData } = customerData;
      await tx.customer.update({
        where: { customer_id: customerLocal.customer_id },
        data: linkData,
      });
    } else {
      await tx.customer.create({ data: customerData });
    }

    let createdReferralRecord = [];
    if (referralData) {
      // For referred
      const referred = await tx.referral.create({
        data: {
          referral_program_id: referralData.programId,
          referrer_id: referralData.referrerId,
          referred_id: createdUser.user_id,
          // Referral row belongs to the newly referred user, so its stored
          // point value is the amount given to that user.
          point_awarded: referralData.pointGiven + pointNewMember,
          status: "pending",
        },
      });

      // For referrer
      const referrer = await tx.referral.create({
        data: {
          referral_program_id: referralData.programId,
          referrer_id: createdUser.user_id,
          referred_id: referralData.referrerId,
          point_awarded: referralData.pointReward,
          status: "pending",
        },
      });

      createdReferralRecord.push(referred, referrer);
    }

    const createdReferral =
      createdReferralRecord.length !== 0
        ? {
            ...createdReferralRecord,
            rewards: {
              referrer: {
                user_id: referralData.referrerId,
                point_reward: referralData.pointReward,
              },
              referred: {
                user_id: createdUser.user_id,
                point_given: referralData.pointGiven,
              },
            },
          }
        : null;

    return { user: createdUser, referral: createdReferral };
  });

  const issued = await sendUserReferenceCode(user.user_id);
  return { ...issued, referral };
}

async function sendUserReferenceCode(userId) {
  if (!userId) throw activationError();
  const user = await prisma.user.findUnique({ where: { user_id: userId } });
  if (!user || user.status !== "active" || user.phone_verified) throw activationError();
  await limitActivation("issue", [`user:${userId}`, `phone:${normalizePhone(user.phone)}`]);
  const reference = createReference(userId, user.phone);
  const changed = await prisma.user.updateMany({
    where: { user_id: userId, phone: user.phone, phone_verified: false, status: "active" },
    data: { no_referensi: reference.hash },
  });
  if (!changed.count) throw activationError();
  const { password_hash, email_verification_token, email_verification_expires, forgot_password_token, ...safeUser } = user;
  return { user: { ...safeUser, no_referensi: reference.token },
    text: `AKTIVASI CRISBRO\nHarap kirim pesan ini tanpa merubah apapun.\nNo.ref:${reference.token}` };
}

async function notifyMarketingAboutReferral(userId) {
  const referral = await prisma.referral.findFirst({
    where: { referred_id: userId, status: "pending" },
    include: { referrer: true, referred: true },
  });
  if (!referral) return;

  const recipients = await prisma.user.findMany({
    where: { role: "marketing", status: "active" },
    select: { email: true },
  });

  await Promise.allSettled([
    // Push ke admin & marketing yang mengaktifkan notifikasi di dashboard.
    // Tag per referral supaya beberapa referral baru tidak saling menimpa.
    notifyStaffSafely({
      title: "Referral baru perlu validasi",
      body: `${referral.referred.username} mendaftar dengan kode ${referral.referrer.referral_code} milik ${referral.referrer.username}.`,
      url: "/admin/referrals",
      tag: `referral-${referral.referral_id}`,
    }),
    ...recipients.map(({ email }) =>
      sendReferralValidationEmail({
        to: email,
        referrer: {
          name: referral.referrer.username,
          phone: referral.referrer.phone,
        },
        referred: {
          name: referral.referred.username,
          phone: referral.referred.phone,
        },
        referralCode: referral.referrer.referral_code,
        validationUrl:
          process.env.REFERRAL_VALIDATION_URL ||
          "https://crisbro-frontend.vercel.app",
      }),
    ),
  ]);
}

async function verifyUserPhone({ raw_phone, noRef }) {
  if (!raw_phone) throw new AuthServiceError(400, "phone is required");
  if (!noRef) throw new AuthServiceError(400, "noRef is required");

  const phone = normalizePhone(raw_phone);

  await limitActivation("verify", [`phone:${phone}`]);
  const user = await prisma.user.findFirst({ where: { phone: { in: phoneVariants(phone) } } });
  if (!user) throw activationError();
  await limitActivation("verify", [`user:${user.user_id}`]);
  const hash = checkReference(noRef, user.user_id, phone);
  const changed = await prisma.user.updateMany({
    where: { user_id: user.user_id, phone: user.phone, no_referensi: hash, phone_verified: false, status: "active" },
    data: { phone_verified: true, no_referensi: null },
  });
  if (!changed.count) throw activationError();
  const verifiedUser = { ...user, phone_verified: true, no_referensi: null };

  // NOTIFY TO ADMIN
  await notifyMarketingAboutReferral(user.user_id);

  // GENERATE OLD USER SALE TRANSACTION
  const customer = await prisma.customer.findUnique({
    where: { user_id: user.user_id },
    select: { customer_id: true },
  });

  try {
    await generateSaleTransactionsFromRunchise(customer?.customer_id);
  } catch (error) {
    throw new AuthServiceError(502, "Transaction synchronization failed");
  }

  return verifiedUser;
}

function parseLoginIdentity({ email: rawEmail, phone: rawPhone }) {
  const email =
    typeof rawEmail === "string" ? rawEmail.trim().toLowerCase() : "";
  const phone = normalizePhone(rawPhone);
  const isEmailLogin = email !== "";
  const isPhoneLogin = Boolean(phone);

  if (
    isEmailLogin === isPhoneLogin ||
    (isEmailLogin && !/^[^\s@]+@crisbar\.id$/i.test(email)) ||
    (isPhoneLogin && !phone.startsWith("8"))
  ) {
    throw new AuthServiceError(
      400,
      "Gunakan salah satu: nomor telepon yang diawali 8, atau email marketing @crisbar.id.",
    );
  }

  return { email, phone, isEmailLogin };
}

async function issueUserSession(user, { userAgent, ipAddress, deviceId } = {}) {
  const sessionPolicy = getSessionPolicy(user.role);
  // `jwtid` acak membuat setiap login menghasilkan token (dan token_hash)
  // berbeda walau dua login terjadi pada detik yang sama.
  const token = jwt.sign(
    { user_id: user.user_id, role: user.role },
    getJwtSecret(),
    { expiresIn: sessionPolicy.absoluteExpiresIn, jwtid: crypto.randomUUID() },
  );
  const decodedToken = jwt.decode(token);
  const tokenExpMs =
    decodedToken && typeof decodedToken.exp === "number"
      ? decodedToken.exp * 1000
      : Date.now() + sessionPolicy.idleMs;

  await createSession({
    userId: user.user_id,
    role: user.role,
    token,
    tokenExpMs,
    deviceId,
    userAgent,
    ipAddress,
  });

  return {
    token,
    expiresAt: new Date(tokenExpMs),
    expiresIn: sessionPolicy.absoluteExpiresIn,
    user,
  };
}

async function authenticateUser(
  { email, phone, password, device_id },
  { userAgent, ipAddress, deviceId } = {},
) {
  if (typeof password !== "string" || password.trim() === "") {
    throw new AuthServiceError(400, "Password wajib diisi");
  }

  const identity = parseLoginIdentity({ email, phone });
  const credentials = await prisma.user.findFirst({
    where: identity.isEmailLogin
      ? {
          email: { equals: identity.email, mode: "insensitive" },
          OR: [
            {
              role: "marketing",
            },
            {
              role: "admin",
            },
          ],
        }
      : { phone: { in: phoneVariants(identity.phone) } },
    orderBy: { user_id: "asc" },
    select: { user_id: true, password_hash: true },
  });

  const canAuthenticate = hasUsablePassword(credentials);
  const validPassword = await bcrypt.compare(
    password,
    canAuthenticate ? credentials.password_hash : DUMMY_PASSWORD_HASH,
  );

  if (!canAuthenticate || !validPassword) {
    throw new AuthServiceError(401, INVALID_CREDENTIALS_MESSAGE);
  }

  const user = await prisma.user.findUnique({
    where: { user_id: credentials.user_id },
    include: AUTH_USER_INCLUDE,
  });
  if (!user) throw new AuthServiceError(401, INVALID_CREDENTIALS_MESSAGE);

  if (!require("../lib/accountPolicy").isAccountActive(user)) {
    throw Object.assign(new AuthServiceError(
      403,
      "Akun Anda belum diaktifkan. Hubungi Admin untuk mengaktifkan akun.",
    ), { code: "ACCOUNT_INACTIVE" });
  }

  const resolvedDeviceId = normalizeDeviceId(deviceId ?? device_id);

  // Khusus customer dengan nomor telepon: bila akun masih punya sesi aktif di
  // perangkat lain, tahan login sampai customer mengonfirmasi via WhatsApp Qontak.
  if (user.role === "customer" && user.phone) {
    const loggedInElsewhere = await hasActiveOtherDeviceSession(user.user_id, {
      deviceId: resolvedDeviceId,
      userAgent,
    });

    if (loggedInElsewhere) {
      const normalizedPhone = normalizePhone(user.phone);
      await limitLoginDevice("issue", [
        `user:${user.user_id}`,
        `phone:${normalizedPhone}`,
      ]);

      const now = new Date();
      await prisma.loginDeviceChallenge.deleteMany({
        where: {
          user_id: user.user_id,
          OR: [{ status: "pending" }, { expires_at: { lte: now } }],
        },
      });

      const tokens = createLoginChallengeTokens(normalizedPhone);
      const challenge = await prisma.loginDeviceChallenge.create({
        data: {
          user_id: user.user_id,
          phone: normalizedPhone,
          device_id: resolvedDeviceId,
          code_hash: tokens.codeHash,
          secret_hash: tokens.secretHash,
          status: "pending",
          user_agent:
            typeof userAgent === "string" && userAgent !== ""
              ? userAgent.slice(0, 512)
              : null,
          ip_address:
            typeof ipAddress === "string" && ipAddress !== ""
              ? ipAddress.slice(0, 64)
              : null,
          expires_at: tokens.expiresAt,
        },
      });

      return {
        requires_device_verification: true,
        challenge_id: challenge.challenge_id,
        challenge_secret: tokens.secret,
        expires_at: challenge.expires_at,
        text: buildLoginVerificationText(tokens.code),
      };
    }
  }

  const sessionResult = await issueUserSession(user, {
    userAgent,
    ipAddress,
    deviceId: resolvedDeviceId,
  });

  return {
    requires_device_verification: false,
    ...sessionResult,
  };
}

/**
 * Dipanggil dari webhook Qontak saat customer mengirim pesan
 * `VERIFIKASI LOGIN CRISBRO` beserta `No.ref:<code>`.
 * Memverifikasi pengirim + kode, menandai challenge terverifikasi,
 * dan langsung mencabut sesi perangkat lama.
 */
async function verifyLoginDeviceViaWhatsApp({ raw_phone, noRef }) {
  const phone = normalizePhone(raw_phone);
  const code = typeof noRef === "string" ? noRef.trim() : "";
  if (!phone || !code) return null;

  await limitLoginDevice("verify", [`phone:${phone}`]);

  const now = new Date();
  const codeHash = hashLoginCode(code, phone);
  const challenge = await prisma.loginDeviceChallenge.findFirst({
    where: {
      code_hash: codeHash,
      phone,
      status: "pending",
      expires_at: { gt: now },
    },
    select: {
      challenge_id: true,
      user_id: true,
    },
  });

  if (!challenge) return null;

  const verified = await prisma.$transaction(async (tx) => {
    const { count } = await tx.loginDeviceChallenge.updateMany({
      where: {
        challenge_id: challenge.challenge_id,
        status: "pending",
        expires_at: { gt: now },
      },
      data: {
        status: "verified",
        verified_at: now,
      },
    });
    if (count === 0) return false;

    await revokeUserSessions(challenge.user_id, tx);
    return true;
  });

  return verified ? challenge : null;
}

/**
 * Dipanggil frontend (polling) setelah menerima `requires_device_verification`.
 * Jika status masih `pending`, mengembalikan `{ status: "pending" }`.
 * Jika sudah `verified` via WhatsApp Qontak, menandai challenge `consumed`
 * secara atomik dan menerbitkan sesi/JWT untuk perangkat baru.
 */
async function completeDeviceLogin(
  { challenge_id, challenge_secret, device_id },
  { userAgent, ipAddress, deviceId } = {},
) {
  if (
    typeof challenge_id !== "string" ||
    challenge_id.trim() === "" ||
    typeof challenge_secret !== "string" ||
    challenge_secret.trim() === ""
  ) {
    throw new AuthServiceError(
      400,
      "challenge_id dan challenge_secret wajib diisi",
    );
  }

  const now = new Date();
  const challenge = await prisma.loginDeviceChallenge.findUnique({
    where: { challenge_id: challenge_id.trim() },
  });

  if (
    !challenge ||
    challenge.status === "consumed" ||
    challenge.expires_at <= now
  ) {
    throw Object.assign(
      new AuthServiceError(
        400,
        "Sesi verifikasi login tidak valid atau sudah kedaluwarsa. Silakan login ulang.",
      ),
      { code: "LOGIN_CHALLENGE_EXPIRED" },
    );
  }

  const providedSecretHash = hashChallengeSecret(challenge_secret.trim());
  if (!safeEqual(providedSecretHash, challenge.secret_hash)) {
    throw Object.assign(
      new AuthServiceError(403, "Kredensial verifikasi login tidak valid"),
      { code: "LOGIN_CHALLENGE_INVALID" },
    );
  }

  const resolvedDeviceId = normalizeDeviceId(deviceId ?? device_id);
  if (challenge.device_id && resolvedDeviceId !== challenge.device_id) {
    throw Object.assign(
      new AuthServiceError(403, "Perangkat tidak cocok dengan permintaan login"),
      { code: "LOGIN_DEVICE_MISMATCH" },
    );
  }

  if (challenge.status === "pending") {
    return {
      status: "pending",
      expires_at: challenge.expires_at,
    };
  }

  if (challenge.status !== "verified") {
    throw Object.assign(
      new AuthServiceError(
        400,
        "Sesi verifikasi login tidak valid atau sudah kedaluwarsa. Silakan login ulang.",
      ),
      { code: "LOGIN_CHALLENGE_EXPIRED" },
    );
  }

  const { count } = await prisma.loginDeviceChallenge.updateMany({
    where: {
      challenge_id: challenge.challenge_id,
      status: "verified",
      expires_at: { gt: now },
    },
    data: { status: "consumed" },
  });

  if (count === 0) {
    throw Object.assign(
      new AuthServiceError(
        400,
        "Sesi verifikasi login sudah digunakan atau kedaluwarsa. Silakan login ulang.",
      ),
      { code: "LOGIN_CHALLENGE_EXPIRED" },
    );
  }

  const user = await prisma.user.findUnique({
    where: { user_id: challenge.user_id },
    include: AUTH_USER_INCLUDE,
  });
  if (!user || !require("../lib/accountPolicy").isAccountActive(user)) {
    throw Object.assign(
      new AuthServiceError(
        403,
        "Akun Anda belum diaktifkan. Hubungi Admin untuk mengaktifkan akun.",
      ),
      { code: "ACCOUNT_INACTIVE" },
    );
  }

  // Pastikan tidak ada sesi lama tersisa sebelum membuat sesi perangkat baru.
  await revokeUserSessions(user.user_id);

  const sessionResult = await issueUserSession(user, {
    userAgent: userAgent || challenge.user_agent,
    ipAddress: ipAddress || challenge.ip_address,
    deviceId: challenge.device_id || resolvedDeviceId,
  });

  return {
    status: "completed",
    ...sessionResult,
  };
}

async function getUserProfile(userId) {
  const user = await prisma.user.findUnique({
    where: { user_id: userId },
    include: AUTH_USER_INCLUDE,
  });
  if (!user) throw new AuthServiceError(404, "User tidak ditemukan");

  if (!user.customer) return { user, nextReward: null };
  return { user };
}

async function changeUserPassword(userId, currentPassword, newPassword) {
  const user = await prisma.user.findUnique({
    where: { user_id: userId },
    select: { user_id: true, password_hash: true },
  });
  if (!user) throw new AuthServiceError(404, "User tidak ditemukan");
  if (!hasUsablePassword(user)) {
    throw new AuthServiceError(409, "Akun belum memiliki password aktif");
  }

  const validPassword = await bcrypt.compare(
    currentPassword,
    user.password_hash,
  );
  if (!validPassword) throw new AuthServiceError(401, "Password lama salah");

  const passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
  // Semua sesi (termasuk sesi saat ini) dicabut bersamaan dengan pergantian
  // password, sehingga token yang mungkin bocor ikut tidak berlaku.
  await prisma.$transaction(async (tx) => {
    await tx.user.update({
      where: { user_id: user.user_id },
      data: { password_hash: passwordHash },
    });
    await revokeUserSessions(user.user_id, tx);
  });
}

// Hanya hash yang disimpan di database; token mentah hanya ada di link email,
// sehingga kebocoran isi tabel User tidak bisa dipakai untuk reset password.
function hashResetPasswordToken(token) {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

function getResetPasswordTtlMs() {
  const minutes = Number(process.env.RESET_PASSWORD_TTL_MINUTES);
  return (
    (Number.isFinite(minutes) && minutes > 0
      ? minutes
      : DEFAULT_RESET_PASSWORD_TTL_MINUTES) *
    60 *
    1000
  );
}

function buildResetPasswordUrl(token) {
  const base =
    process.env.RESET_PASSWORD_URL ||
    (process.env.FRONTEND_URL
      ? `${process.env.FRONTEND_URL.replace(/\/+$/, "")}/reset-password`
      : DEFAULT_RESET_PASSWORD_URL);
  const url = new URL(base);
  url.searchParams.set("token", token);
  return url.toString();
}

// Tabel User hanya punya kolom forgot_password_token, tanpa kolom kedaluwarsa,
// jadi batas waktunya dibawa di dalam token. Hash yang disimpan mencakup
// seluruh token, sehingga batas waktu tidak bisa diubah tanpa membuat token
// tidak cocok lagi dengan hash di database.
function createResetPasswordToken() {
  const expiresAt = new Date(Date.now() + getResetPasswordTtlMs());
  const token = `${crypto.randomBytes(32).toString("hex")}.${expiresAt
    .getTime()
    .toString(36)}`;

  return { token, expiresAt, tokenHash: hashResetPasswordToken(token) };
}

// Mengembalikan hash token, atau melempar error bila format salah/kedaluwarsa.
function parseResetPasswordToken(rawToken) {
  const token =
    typeof rawToken === "string" ? rawToken.trim().toLowerCase() : "";
  const match = /^[a-f0-9]{64}\.([a-z0-9]{1,11})$/.exec(token);
  const expiresAtMs = match ? parseInt(match[1], 36) : NaN;

  if (!(expiresAtMs > Date.now())) {
    throw new AuthServiceError(400, INVALID_RESET_TOKEN_MESSAGE);
  }

  return hashResetPasswordToken(token);
}

// Token baru menimpa token lama, sehingga hanya link terakhir yang berlaku.
async function issueResetPasswordLink(userId) {
  const reset = createResetPasswordToken();
  await prisma.user.update({
    where: { user_id: userId },
    data: { forgot_password_token: reset.tokenHash },
  });

  return {
    resetUrl: buildResetPasswordUrl(reset.token),
    expiresAt: reset.expiresAt,
  };
}

/**
 * Membuat token reset dan mengirim link-nya ke email user. Tidak melempar
 * error untuk email yang tidak terdaftar atau kegagalan SMTP: controller
 * selalu menjawab sama agar endpoint publik ini tidak bisa dipakai memetakan
 * email yang terdaftar.
 *
 * Syaratnya hanya status "active" untuk semua role. phone_verified sengaja
 * tidak diperiksa: customer yang belum verifikasi nomor tetap boleh reset.
 */
async function requestPasswordReset(rawEmail) {
  const email =
    typeof rawEmail === "string" ? rawEmail.trim().toLowerCase() : "";
  if (!email) throw new AuthServiceError(400, "Email wajib diisi");

  const user = await prisma.user.findFirst({
    where: { email: { equals: email, mode: "insensitive" }, status: "active" },
    orderBy: { user_id: "asc" },
    select: { user_id: true, email: true, username: true },
  });
  if (!user) return;

  const reset = await issueResetPasswordLink(user.user_id);

  try {
    const result = await sendResetPasswordEmail({
      to: user.email,
      name: user.username,
      resetUrl: reset.resetUrl,
      expiresAt: reset.expiresAt,
    });

    if (result?.skipped) {
      safeLogger.warn("services.auth.service:624");
    }
  } catch (error) {
    safeLogger.error("services.auth.service:629", error);
  }
}

/**
 * Versi WhatsApp untuk customer. Dipanggil webhook Qontak saat customer
 * mengirim pesan reset dari nomornya sendiri, jadi kepemilikan nomor sudah
 * dibuktikan oleh WhatsApp dan phone_verified tidak diperiksa. Mengembalikan
 * link untuk dibalas bot, atau null bila nomor bukan milik customer aktif.
 */
async function requestPasswordResetByPhone(rawPhone) {
  const phone = normalizePhone(rawPhone);
  if (!phone) return null;

  const user = await prisma.user.findFirst({
    where: {
      phone: { in: phoneVariants(phone) },
      role: "customer",
      status: "active",
    },
    orderBy: { user_id: "asc" },
    select: { user_id: true },
  });
  if (!user) return null;

  return issueResetPasswordLink(user.user_id);
}

async function resetUserPassword(rawToken, newPassword) {
  const tokenHash = parseResetPasswordToken(rawToken);
  const user = await prisma.user.findFirst({
    where: { forgot_password_token: tokenHash },
    select: { user_id: true },
  });
  if (!user) throw new AuthServiceError(400, INVALID_RESET_TOKEN_MESSAGE);

  const passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
  // Syarat token ikut di WHERE agar link hanya bisa dipakai sekali walau dua
  // request memakainya bersamaan. Semua sesi dicabut seperti pada ganti
  // password, sehingga sesi yang mungkin dikuasai orang lain ikut berakhir.
  await prisma.$transaction(async (tx) => {
    const { count } = await tx.user.updateMany({
      where: { user_id: user.user_id, forgot_password_token: tokenHash },
      data: { password_hash: passwordHash, forgot_password_token: null },
    });
    if (count === 0) {
      throw new AuthServiceError(400, INVALID_RESET_TOKEN_MESSAGE);
    }

    await revokeUserSessions(user.user_id, tx);
  });
}

module.exports = {
  AuthServiceError,
  registerUser,
  sendUserReferenceCode,
  verifyUserPhone,
  authenticateUser,
  verifyLoginDeviceViaWhatsApp,
  completeDeviceLogin,
  getUserProfile,
  changeUserPassword,
  requestPasswordReset,
  requestPasswordResetByPhone,
  resetUserPassword,
  buildLocalCustomerData,
};
