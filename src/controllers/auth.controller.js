const {
  respondWithServerError,
  badRequest,
  successRequest,
} = require("../utils/responseReuest");
const {
  setSessionCookie,
  clearSessionCookie,
} = require("../lib/sessionCookie");
const {
  registerSchemaValidation,
  forgotPasswordSchemaValidation,
  resetPasswordSchemaValidation,
} = require("../validation/auth/auth-validation");
const {
  AuthServiceError,
  registerUser,
  sendUserReferenceCode,
  verifyUserOtp,
  authenticateUser,
  completeDeviceLogin,
  getUserProfile,
  changeUserPassword,
  requestPasswordReset,
  resetUserPassword,
} = require("../services/auth.service");
const {
  EmailVerificationError,
  resendEmailVerification,
  verifyEmailToken,
} = require("../services/emailVerification.service");
const {
  revokeSession,
  revokeUserSessions,
} = require("../services/session.service");

function serializeAuthUser(user) {
  if (!user) return user;

  const {
    password_hash,
    email_verification_token,
    email_verification_expires,
    forgot_password_token,
    ...safeUser
  } = user;
  if (!/^[a-f0-9]{64}\.[a-z0-9]{1,11}$/.test(safeUser.no_referensi || "")) delete safeUser.no_referensi;
  if (safeUser.email === null) delete safeUser.email;
  if (safeUser.phone_number === null) delete safeUser.phone_number;

  if (safeUser.customer) {
    const { customerAcquisition, ...customer } = safeUser.customer;

    safeUser.customer = {
      ...customer,
      balance: Number(customer.balance ?? 0),
      // Penanda untuk modal "tahu Crisbar dari mana": cukup sudah/belum, isi
      // jawabannya tidak ikut dikirim. Hanya ada bila relasinya ikut dimuat
      // (login dan profile).
      ...(customerAcquisition !== undefined
        ? { has_acquisition: Boolean(customerAcquisition) }
        : {}),
    };
  }

  return safeUser;
}

function handleAuthError(res, error, context) {
  if (
    error instanceof AuthServiceError ||
    error instanceof EmailVerificationError ||
    (error.expose === true &&
      (error.code?.startsWith("ACTIVATION_") ||
        error.code?.startsWith("LOGIN_DEVICE_")))
  ) {
    return res.status(error.statusCode).json({
      success: false,
      message: error.message,
      ...(error.code ? { code: error.code } : {}),
      ...(error.details ? { errors: error.details } : {}),
    });
  }

  if (error.code === "JWT_SECRET_MISSING") {
    return res.status(500).json({
      message: "Authentication configuration error",
    });
  }

  return respondWithServerError(res, error, context);
}

async function register(req, res) {
  const validation = registerSchemaValidation.safeParse(req.body);
  if (!validation.success) {
    return res.status(400).json({
      success: false,
      errors: validation.error.flatten().fieldErrors,
    });
  }

  try {
    const result = await registerUser(validation.data);
    return res.status(201).json({
      success: true,
      data: {
        user: serializeAuthUser(result.user),
        referral: result.referral,
        text: result.text,
      },
      message: "Berhasil membuat user dan mengirim otp",
    });
  } catch (error) {
    return handleAuthError(res, error, "Registrasi user gagal");
  }
}

async function sendOnlyOtpCode(req, res) {
  try {
    const data = await sendUserReferenceCode(req.user?.user_id);
    return successRequest({
      res,
      code: 200,
      message: "Berhasil generate no.ref",
      data: data,
    });
  } catch (error) {
    return handleAuthError(res, error, "Pengiriman OTP gagal");
  }
}

async function otpCodeValidation(req, res) {
  try {
    const user = await verifyUserOtp(req.user?.user_id, req.body?.otp_code);
    return successRequest({
      res,
      code: 200,
      data: serializeAuthUser(user),
      message: "Berhasil melakukan validasi phone",
    });
  } catch (error) {
    return handleAuthError(res, error, "Validasi OTP gagal");
  }
}

async function sendEmailVerification(req, res) {
  try {
    const data = await resendEmailVerification(req.user?.user_id);
    return successRequest({
      res,
      code: 200,
      data,
      message: "Email verifikasi berhasil dikirim",
    });
  } catch (error) {
    return handleAuthError(res, error, "Pengiriman email verifikasi gagal");
  }
}

async function verifyEmail(req, res) {
  try {
    const user = await verifyEmailToken(req.body?.token);
    return successRequest({
      res,
      code: 200,
      data: serializeAuthUser(user),
      message: "Email berhasil diverifikasi",
    });
  } catch (error) {
    return handleAuthError(res, error, "Verifikasi email gagal");
  }
}

async function login(req, res) {
  try {
    const result = await authenticateUser(req.body ?? {}, {
      userAgent: req.get("user-agent"),
      ipAddress: req.ip,
      deviceId: req.get("x-device-id") || req.body?.device_id,
    });

    if (result.requires_device_verification) {
      return res.status(202).json({
        requires_device_verification: true,
        message:
          "Akun Anda sedang aktif di perangkat lain. Kirim pesan konfirmasi ke WhatsApp Crisbro untuk melanjutkan login.",
        data: {
          challenge_id: result.challenge_id,
          challenge_secret: result.challenge_secret,
          expires_at: result.expires_at,
          text: result.text,
        },
      });
    }

    setSessionCookie(res, result.token, result.expiresAt);

    return res.json({
      expiresIn: result.expiresIn,
      user: serializeAuthUser(result.user),
    });
  } catch (error) {
    return handleAuthError(res, error, "Login gagal");
  }
}

async function completeLoginDeviceVerification(req, res) {
  try {
    const result = await completeDeviceLogin(req.body ?? {}, {
      userAgent: req.get("user-agent"),
      ipAddress: req.ip,
      deviceId: req.get("x-device-id") || req.body?.device_id,
    });

    if (result.status === "pending") {
      return res.status(202).json({
        status: "pending",
        expires_at: result.expires_at,
        message: "Menunggu konfirmasi pesan WhatsApp dari perangkat Anda.",
      });
    }

    setSessionCookie(res, result.token, result.expiresAt);

    return res.json({
      status: "completed",
      expiresIn: result.expiresIn,
      user: serializeAuthUser(result.user),
    });
  } catch (error) {
    return handleAuthError(res, error, "Penyelesaian login perangkat gagal");
  }
}

async function profile(req, res) {
  try {
    const result = await getUserProfile(req.user?.user_id);
    const user = serializeAuthUser(result.user);

    if (user.customer && result.nextReward) {
      user.customer = { ...user.customer, ...result.nextReward };
    }

    return res.json(user);
  } catch (error) {
    return handleAuthError(res, error, "Pengambilan profil gagal");
  }
}

async function changePassword(req, res) {
  const currentPassword =
    typeof req.body?.current_password === "string"
      ? req.body.current_password
      : "";
  const newPassword =
    typeof req.body?.new_password === "string" ? req.body.new_password : "";

  if (!currentPassword || newPassword.trim().length < 8) {
    return badRequest({
      res,
      code: 400,
      error: "Password lama wajib diisi dan password baru minimal 8 karakter",
    });
  }

  if (currentPassword === newPassword) {
    return badRequest({
      res,
      code: 400,
      error: "Password baru harus berbeda dari password lama",
    });
  }

  try {
    await changeUserPassword(req.user?.user_id, currentPassword, newPassword);
    clearSessionCookie(res);
    return res.json({
      message: "Password berhasil diganti. Silakan login ulang.",
    });
  } catch (error) {
    return handleAuthError(res, error, "Perubahan password gagal");
  }
}

async function forgotPassword(req, res) {
  const validation = forgotPasswordSchemaValidation.safeParse(req.body ?? {});
  if (!validation.success) {
    return res.status(400).json({
      success: false,
      errors: validation.error.flatten().fieldErrors,
    });
  }

  try {
    await requestPasswordReset(validation.data.email);
    // Jawaban sama untuk email terdaftar maupun tidak.
    return successRequest({
      res,
      code: 200,
      message:
        "Jika email terdaftar, tautan reset password telah dikirim ke email tersebut",
    });
  } catch (error) {
    return handleAuthError(res, error, "Permintaan reset password gagal");
  }
}

async function resetPassword(req, res) {
  const validation = resetPasswordSchemaValidation.safeParse(req.body ?? {});
  if (!validation.success) {
    return res.status(400).json({
      success: false,
      errors: validation.error.flatten().fieldErrors,
    });
  }

  try {
    await resetUserPassword(
      validation.data.token,
      validation.data.new_password,
    );
    clearSessionCookie(res);
    return successRequest({
      res,
      code: 200,
      message: "Password berhasil direset. Silakan login dengan password baru.",
    });
  } catch (error) {
    return handleAuthError(res, error, "Reset password gagal");
  }
}

async function logout(req, res) {
  try {
    await revokeSession(req.user?.session_id);
    clearSessionCookie(res);
    return res.json({ message: "Berhasil keluar" });
  } catch (error) {
    return handleAuthError(res, error, "Logout gagal");
  }
}

async function logoutAllSessions(req, res) {
  try {
    const revoked = await revokeUserSessions(req.user?.user_id);
    clearSessionCookie(res);
    return res.json({
      message: "Berhasil keluar dari semua sesi",
      revoked_sessions: revoked,
    });
  } catch (error) {
    return handleAuthError(res, error, "Logout semua sesi gagal");
  }
}

module.exports = {
  register,
  sendOnlyOtpCode,
  otpCodeValidation,
  sendEmailVerification,
  verifyEmail,
  login,
  completeLoginDeviceVerification,
  logout,
  logoutAllSessions,
  profile,
  changePassword,
  forgotPassword,
  resetPassword,
  serializeAuthUser,
};
