// Mengimpor Express untuk membuat router
const express = require("express");
const router = express.Router();

// Mengimpor middleware autentikasi dan controller auth
const {
  auth,
  requireValidPhone,
  requireRole,
} = require("../middleware/authMiddleware");
const {
  authIpLimiter,
  loginAccountLimiter,
  emailVerificationUserLimiter,
  forgotPasswordEmailLimiter,
} = require("../lib/rateLimit");
const {
  register,
  login,
  completeLoginDeviceVerification,
  logout,
  logoutAllSessions,
  profile,
  changePassword,
  sendOnlyOtpCode,
  otpCodeValidation,
  sendEmailVerification,
  verifyEmail,
  forgotPassword,
  resetPassword,
} = require("../controllers/auth.controller");

// ===================== REGISTER =====================
// Register memicu pencarian customer ke Runchise + tulis DB, jadi dibatasi
// per-IP seperti endpoint autentikasi lain agar tidak bisa dibanjiri/enumerasi.
router.post("/register", authIpLimiter, register);

// ===================== LOGIN =====================
router.post("/login", authIpLimiter, loginAccountLimiter, login);
router.post("/login/complete", authIpLimiter, completeLoginDeviceVerification);

// ==================== SEND OTP ====================
router.post("/send-otp", authIpLimiter, auth, sendOnlyOtpCode);

// ===================== VERIFY OTP ===================
router.post("/verify-otp", authIpLimiter, auth, otpCodeValidation);

// ================= EMAIL VERIFICATION =================
router.post(
  "/send-email-verification",
  authIpLimiter,
  auth,
  emailVerificationUserLimiter,
  sendEmailVerification,
);
// Publik: token dari link email adalah buktinya, user belum tentu login.
router.post("/verify-email", authIpLimiter, verifyEmail);

// ===================== LOGOUT =====================
router.post("/logout", auth, logout);
router.post("/logout-all", auth, logoutAllSessions);

// ===================== PROFILE =====================
router.get("/profile", auth, requireValidPhone, profile);

// ============ ME (khusus marketing & admin, tanpa validasi phone) ============
router.get("/me", auth, requireRole("marketing", "admin"), profile);

// ===================== CHANGE PASSWORD =====================
router.post("/change-password", auth, authIpLimiter, changePassword);

// ===================== FORGOT PASSWORD =====================
// Publik: user yang lupa password tidak bisa login. Token dari link email
// adalah buktinya saat mengisi password baru.
router.post(
  "/forgot-password",
  authIpLimiter,
  forgotPasswordEmailLimiter,
  forgotPassword,
);
router.post("/reset-password", authIpLimiter, resetPassword);

module.exports = router;
