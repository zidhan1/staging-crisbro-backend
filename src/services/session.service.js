const safeLogger = require("../lib/safeLogger");
const prisma = require("../lib/prisma");
const { parseDate } = require("../utils/datetime");
const { hashSessionToken } = require("../lib/sessionToken");
const {
  computeSessionExpiry,
  computeSlidingSessionExpiry,
} = require("../lib/sessionPolicy");

const MAX_USER_AGENT_LENGTH = 512;
const MAX_DEVICE_ID_LENGTH = 128;

function truncate(value, max) {
  return typeof value === "string" && value !== "" ? value.slice(0, max) : null;
}

async function createSession({
  userId,
  role,
  token,
  tokenExpMs,
  deviceId,
  userAgent,
  ipAddress,
}) {
  const now = Date.now();

  // Tidak ada cron di serverless; login jadi titik bersih-bersih sesi
  // kedaluwarsa milik user yang sama supaya tabel tidak terus tumbuh.
  await prisma.session.deleteMany({
    where: { user_id: userId, expires_at: { lte: parseDate(now) } },
  });

  return prisma.session.create({
    data: {
      user_id: userId,
      token_hash: hashSessionToken(token),
      expires_at: computeSessionExpiry({ role, now, tokenExpMs }),
      device_id: truncate(
        typeof deviceId === "string" ? deviceId.trim() : null,
        MAX_DEVICE_ID_LENGTH,
      ),
      user_agent: truncate(userAgent, MAX_USER_AGENT_LENGTH),
      ip_address: truncate(ipAddress, 64),
    },
  });
}

/**
 * Mengecek apakah user masih memiliki sesi aktif di perangkat lain.
 * Bila `deviceId` dikirim, pembandingan menggunakan `device_id`;
 * bila tidak (klien lama), fallback membandingkan `user_agent`.
 */
async function hasActiveOtherDeviceSession(
  userId,
  { deviceId, userAgent } = {},
) {
  if (!userId) return false;

  const activeSessions = await prisma.session.findMany({
    where: {
      user_id: userId,
      expires_at: { gt: new Date() },
    },
    select: {
      session_id: true,
      device_id: true,
      user_agent: true,
    },
  });

  if (activeSessions.length === 0) return false;

  const normalizedDeviceId = truncate(
    typeof deviceId === "string" ? deviceId.trim() : null,
    MAX_DEVICE_ID_LENGTH,
  );
  if (normalizedDeviceId) {
    return activeSessions.some(
      (session) => session.device_id !== normalizedDeviceId,
    );
  }

  const normalizedUserAgent = truncate(userAgent, MAX_USER_AGENT_LENGTH);
  return activeSessions.some(
    (session) => (session.user_agent || null) !== normalizedUserAgent,
  );
}

/**
 * Sesi aktif milik token, beserta user-nya, atau `null` bila token sudah
 * di-revoke, kedaluwarsa idle, atau bukan milik `userId` dari JWT.
 */
async function findActiveSession(token, userId) {
  const session = await prisma.session.findUnique({
    where: { token_hash: hashSessionToken(token) },
    include: { user: { select: { user_id: true, role: true, status: true, customer: { select: { status: true } } } } },
  });

  if (!session || session.user_id !== userId) return null;

  if (!require("../lib/accountPolicy").isAccountActive(session.user) || session.expires_at.getTime() <= Date.now()) {
    await prisma.session
      .delete({ where: { session_id: session.session_id } })
      .catch(() => {});
    return null;
  }

  return session;
}

/**
 * Menggeser batas idle. Ditulis hanya bila selisihnya melewati ambang
 * SESSION_RENEW_INTERVAL_MINUTES agar tidak ada UPDATE di setiap request.
 */
async function touchSession(session, { role, tokenExpMs }) {
  const nextExpiry = computeSlidingSessionExpiry({
    role,
    now: Date.now(),
    tokenExpMs,
    currentExpiresAt: session.expires_at,
  });
  if (!nextExpiry) return;

  try {
    await prisma.session.updateMany({
      where: { session_id: session.session_id, expires_at: { gt: new Date() }, user: { status: "active", role } },
      data: { expires_at: nextExpiry, last_used_at: new Date() },
    });
  } catch (error) {
    // Sesi bisa saja baru di-logout oleh request paralel (P2025). Gagal
    // memperpanjang tidak boleh menggagalkan request yang sudah sah.
    if (error?.code !== "P2025") {
      safeLogger.error("services.session.service:86", error);
    }
  }
}

async function revokeSession(sessionId) {
  if (!sessionId) return 0;
  const { count } = await prisma.session.deleteMany({
    where: { session_id: sessionId },
  });
  return count;
}

async function revokeUserSessions(userId, client = prisma) {
  if (!userId) return 0;
  const { count } = await client.session.deleteMany({
    where: { user_id: userId },
  });
  return count;
}

module.exports = {
  createSession,
  hasActiveOtherDeviceSession,
  findActiveSession,
  touchSession,
  revokeSession,
  revokeUserSessions,
};
