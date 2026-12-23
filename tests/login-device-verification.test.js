process.env.JWT_SECRET =
  process.env.JWT_SECRET || "test-jwt-secret-key-for-device-verification-32b";

jest.mock("../src/lib/prisma", () => ({
  $transaction: jest.fn(),
  user: {
    findFirst: jest.fn(),
    findUnique: jest.fn(),
  },
  session: {
    findMany: jest.fn(),
    deleteMany: jest.fn(),
    create: jest.fn(),
  },
  loginDeviceChallenge: {
    deleteMany: jest.fn(),
    create: jest.fn(),
    findFirst: jest.fn(),
    findUnique: jest.fn(),
    updateMany: jest.fn(),
  },
}));

jest.mock("../src/lib/loginDeviceChallenge", () => {
  const actual = jest.requireActual("../src/lib/loginDeviceChallenge");
  return {
    ...actual,
    limitLoginDevice: jest.fn().mockResolvedValue(undefined),
  };
});

jest.mock("../src/integration/qontak/qontak.integration", () => ({
  sendMessageViaBot: jest.fn().mockResolvedValue({}),
}));

const bcrypt = require("bcrypt");
const prisma = require("../src/lib/prisma");
const { sendMessageViaBot } = require("../src/integration/qontak/qontak.integration");
const {
  authenticateUser,
  verifyLoginDeviceViaWhatsApp,
  completeDeviceLogin,
} = require("../src/services/auth.service");
const {
  receiveQontakMessageInteraction,
} = require("../src/controllers/qontak.controller");
const {
  hashLoginCode,
  hashChallengeSecret,
} = require("../src/lib/loginDeviceChallenge");

describe("Login device verification via Qontak WhatsApp", () => {
  let passwordHash;

  beforeAll(async () => {
    passwordHash = await bcrypt.hash("Secret123!", 4);
  });

  beforeEach(() => {
    jest.clearAllMocks();
    prisma.$transaction.mockImplementation((fn) => fn(prisma));
  });

  test("logs in directly when customer has no active session on another device", async () => {
    const user = {
      user_id: "user-1",
      role: "customer",
      status: "active",
      phone: "081234567890",
      customer: { status: "active" },
    };

    prisma.user.findFirst.mockResolvedValue({
      user_id: user.user_id,
      password_hash: passwordHash,
    });
    prisma.user.findUnique.mockResolvedValue(user);
    prisma.session.findMany.mockResolvedValue([]);
    prisma.session.deleteMany.mockResolvedValue({ count: 0 });
    prisma.session.create.mockResolvedValue({ session_id: "sess-1" });

    const result = await authenticateUser(
      { phone: "081234567890", password: "Secret123!", device_id: "dev-A" },
      { userAgent: "Mobile-A", ipAddress: "127.0.0.1" },
    );

    expect(result.requires_device_verification).toBe(false);
    expect(result.token).toBeTruthy();
    expect(prisma.session.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          user_id: "user-1",
          device_id: "dev-A",
        }),
      }),
    );
    expect(prisma.loginDeviceChallenge.create).not.toHaveBeenCalled();
  });

  test("logs in directly when active session belongs to the same device_id", async () => {
    const user = {
      user_id: "user-1",
      role: "customer",
      status: "active",
      phone: "081234567890",
      customer: { status: "active" },
    };

    prisma.user.findFirst.mockResolvedValue({
      user_id: user.user_id,
      password_hash: passwordHash,
    });
    prisma.user.findUnique.mockResolvedValue(user);
    prisma.session.findMany.mockResolvedValue([
      { session_id: "sess-old", device_id: "dev-A", user_agent: "Mobile-A" },
    ]);
    prisma.session.deleteMany.mockResolvedValue({ count: 0 });
    prisma.session.create.mockResolvedValue({ session_id: "sess-new" });

    const result = await authenticateUser(
      { phone: "081234567890", password: "Secret123!", device_id: "dev-A" },
      { userAgent: "Mobile-A", ipAddress: "127.0.0.1" },
    );

    expect(result.requires_device_verification).toBe(false);
    expect(prisma.loginDeviceChallenge.create).not.toHaveBeenCalled();
  });

  test("creates pending challenge and WhatsApp message when customer is logged in on another device", async () => {
    const user = {
      user_id: "user-1",
      role: "customer",
      status: "active",
      phone: "081234567890",
      customer: { status: "active" },
    };

    prisma.user.findFirst.mockResolvedValue({
      user_id: user.user_id,
      password_hash: passwordHash,
    });
    prisma.user.findUnique.mockResolvedValue(user);
    prisma.session.findMany.mockResolvedValue([
      { session_id: "sess-old", device_id: "dev-A", user_agent: "Mobile-A" },
    ]);
    prisma.loginDeviceChallenge.deleteMany.mockResolvedValue({ count: 0 });
    prisma.loginDeviceChallenge.create.mockImplementation(({ data }) =>
      Promise.resolve({
        challenge_id: "chal-1",
        ...data,
      }),
    );

    const result = await authenticateUser(
      { phone: "081234567890", password: "Secret123!", device_id: "dev-B" },
      { userAgent: "Mobile-B", ipAddress: "10.0.0.2" },
    );

    expect(result.requires_device_verification).toBe(true);
    expect(result.challenge_id).toBe("chal-1");
    expect(result.challenge_secret).toBeTruthy();
    expect(result.text).toContain("VERIFIKASI LOGIN CRISBRO");
    expect(result.text).toContain("No.ref:");
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  test("Qontak webhook verifies code, revokes old device sessions, and replies via bot", async () => {
    const code = "abcdef1234567890abcdef1234567890";
    prisma.loginDeviceChallenge.findFirst.mockResolvedValue({
      challenge_id: "chal-1",
      user_id: "user-1",
    });
    prisma.loginDeviceChallenge.updateMany.mockResolvedValue({ count: 1 });
    prisma.session.deleteMany.mockResolvedValue({ count: 1 });

    const req = {
      body: {
        room_id: "room-1",
        sender_id: "sender-1",
        text: `VERIFIKASI LOGIN CRISBRO\nHarap kirim pesan ini tanpa merubah apapun.\nNo.ref:${code}`,
        room: { account_uniq_id: "6281234567890" },
      },
    };
    const res = {
      status: jest.fn().mockReturnThis(),
      json: jest.fn(),
    };

    await receiveQontakMessageInteraction(req, res);

    expect(prisma.loginDeviceChallenge.findFirst).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          code_hash: hashLoginCode(code, "6281234567890"),
          phone: "81234567890",
          status: "pending",
        }),
      }),
    );
    expect(prisma.session.deleteMany).toHaveBeenCalledWith({
      where: { user_id: "user-1" },
    });
    expect(sendMessageViaBot).toHaveBeenCalledWith(
      expect.objectContaining({
        room_id: "room-1",
        text: expect.stringContaining("Verifikasi login akun *Crisbro* berhasil"),
      }),
    );
    expect(res.status).toHaveBeenCalledWith(200);
  });

  test("completeDeviceLogin returns pending before WA confirmation and issues session after verification", async () => {
    const secret = "super-secret-token";
    const expiresAt = new Date(Date.now() + 60_000);

    // 1) Pending state
    prisma.loginDeviceChallenge.findUnique.mockResolvedValue({
      challenge_id: "chal-1",
      user_id: "user-1",
      device_id: "dev-B",
      secret_hash: hashChallengeSecret(secret),
      status: "pending",
      expires_at: expiresAt,
    });

    const pendingResult = await completeDeviceLogin(
      { challenge_id: "chal-1", challenge_secret: secret, device_id: "dev-B" },
      { userAgent: "Mobile-B", ipAddress: "10.0.0.2" },
    );
    expect(pendingResult.status).toBe("pending");
    expect(prisma.session.create).not.toHaveBeenCalled();

    // 2) Verified state -> consumes challenge, revokes old sessions, creates new session
    prisma.loginDeviceChallenge.findUnique.mockResolvedValue({
      challenge_id: "chal-1",
      user_id: "user-1",
      device_id: "dev-B",
      secret_hash: hashChallengeSecret(secret),
      status: "verified",
      expires_at: expiresAt,
    });
    prisma.loginDeviceChallenge.updateMany.mockResolvedValue({ count: 1 });
    prisma.user.findUnique.mockResolvedValue({
      user_id: "user-1",
      role: "customer",
      status: "active",
      phone: "081234567890",
      customer: { status: "active" },
    });
    prisma.session.deleteMany.mockResolvedValue({ count: 0 });
    prisma.session.create.mockResolvedValue({ session_id: "sess-new" });

    const completedResult = await completeDeviceLogin(
      { challenge_id: "chal-1", challenge_secret: secret, device_id: "dev-B" },
      { userAgent: "Mobile-B", ipAddress: "10.0.0.2" },
    );

    expect(completedResult.status).toBe("completed");
    expect(completedResult.token).toBeTruthy();
    expect(prisma.loginDeviceChallenge.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          challenge_id: "chal-1",
          status: "verified",
        }),
        data: { status: "consumed" },
      }),
    );
    expect(prisma.session.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          user_id: "user-1",
          device_id: "dev-B",
        }),
      }),
    );
  });

  test("completeDeviceLogin rejects wrong device_id or wrong challenge_secret", async () => {
    const secret = "super-secret-token";
    prisma.loginDeviceChallenge.findUnique.mockResolvedValue({
      challenge_id: "chal-1",
      user_id: "user-1",
      device_id: "dev-B",
      secret_hash: hashChallengeSecret(secret),
      status: "verified",
      expires_at: new Date(Date.now() + 60_000),
    });

    await expect(
      completeDeviceLogin({
        challenge_id: "chal-1",
        challenge_secret: "wrong-secret",
        device_id: "dev-B",
      }),
    ).rejects.toMatchObject({ statusCode: 403, code: "LOGIN_CHALLENGE_INVALID" });

    await expect(
      completeDeviceLogin({
        challenge_id: "chal-1",
        challenge_secret: secret,
        device_id: "dev-C",
      }),
    ).rejects.toMatchObject({ statusCode: 403, code: "LOGIN_DEVICE_MISMATCH" });
  });

  test("verifyLoginDeviceViaWhatsApp returns null when code is missing or unmatched", async () => {
    prisma.loginDeviceChallenge.findFirst.mockResolvedValue(null);
    const result = await verifyLoginDeviceViaWhatsApp({
      raw_phone: "6281234567890",
      noRef: "invalid-code",
    });
    expect(result).toBeNull();
    expect(prisma.session.deleteMany).not.toHaveBeenCalled();
  });
});
