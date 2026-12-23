const safeLogger = require("../lib/safeLogger");
const {
  sendMessageViaBot,
} = require("../integration/qontak/qontak.integration");
const {
  verifyUserPhone,
  verifyLoginDeviceViaWhatsApp,
  requestPasswordResetByPhone,
} = require("../services/auth.service");
const { LOGIN_VERIFICATION_KEYWORD } = require("../lib/loginDeviceChallenge");
const { badRequest, successRequest } = require("../utils/responseReuest");


const failed_message = `Verifikasi akun *Crisbro* kamu belum berhasil. ❌\nDimohon untuk tidak merubah format pesan sebelum dikirim.\nSilahkan mengirim permintaan ulang melalui *Crisbro* app.`;

const success_message = `Yey, akun *Crisbro* kamu sudah aktif! 🎉\nSekarang kamu sudah resmi jadi bagian dari *Crisbro*. Yuk, langsung jelajahi dan nikmati semua fiturnya sekarang!\n\nhttps://app.crisbro.id`;

// Baris pertama pesan WhatsApp yang dikirim customer untuk meminta reset password.
const RESET_PASSWORD_KEYWORD = "RESET PASSWORD CRISBRO";

const reset_failed_message = `Reset password akun *Crisbro* kamu belum berhasil. ❌\nNomor WhatsApp ini belum terdaftar atau akunnya belum aktif.\nSilahkan hubungi Admin *Crisbro*.`;

const login_verify_failed_message = `Verifikasi login akun *Crisbro* kamu belum berhasil atau sudah kedaluwarsa. ❌\nDimohon untuk tidak merubah format pesan sebelum dikirim, lalu coba login ulang di aplikasi *Crisbro*.`;

const login_verify_success_message = `Verifikasi login akun *Crisbro* berhasil! ✅\nSesi pada perangkat lama telah dikeluarkan. Silakan kembali ke aplikasi *Crisbro* di perangkat baru kamu.`;

function resetPasswordMessage({ resetUrl, expiresAt }) {
  const expiryText = new Intl.DateTimeFormat("id-ID", {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: "Asia/Jakarta",
  }).format(expiresAt);

  return `Berikut tautan untuk mengatur ulang password akun *Crisbro* kamu:\n\n${resetUrl}\n\nTautan hanya bisa dipakai satu kali dan berlaku sampai ${expiryText} WIB.\nJika kamu tidak meminta reset password, abaikan pesan ini.`;
}

async function sendBotMessageSafely({ room_id, text }) {
  try {
    await sendMessageViaBot({ room_id, text });
  } catch (error) {
    // Delivery of the reply must not turn an already received webhook into a
    // failed request, otherwise Qontak will retry the same interaction.
    safeLogger.error("controllers.qontak.controller:46", error);
  }
}

// Nomor pengirim pesan menjadi identitasnya: link hanya dibalas ke room
// WhatsApp tempat permintaan itu datang.
async function replyResetPasswordLink({ res, room_id, phone }) {
  let text = reset_failed_message;

  try {
    const reset = await requestPasswordResetByPhone(phone);
    if (reset) text = resetPasswordMessage(reset);
  } catch (error) {
    safeLogger.error("controllers.qontak.controller:59", error);
  }

  await sendBotMessageSafely({ room_id, text });

  // Sama seperti aktivasi: selalu 200 agar Qontak tidak mengulang pesan ini.
  return successRequest({ res, code: 200, data: null });
}

async function handleLoginDeviceVerification({ res, room_id, phone, noRef }) {
  let verified = null;

  try {
    verified = await verifyLoginDeviceViaWhatsApp({ raw_phone: phone, noRef });
  } catch (error) {
    safeLogger.error("controllers.qontak.controller:login_verify", error);
  }

  if (!verified) {
    await sendBotMessageSafely({ room_id, text: login_verify_failed_message });
    safeLogger.info("login_device_verification.rejected");
    return successRequest({
      res,
      code: 200,
      data: null,
      message: "Webhook received; login device verification failed",
    });
  }

  await sendBotMessageSafely({ room_id, text: login_verify_success_message });
  safeLogger.info("login_device_verification.completed", {
    user_id: verified.user_id,
  });
  return successRequest({ res, code: 200, data: null });
}

async function receiveQontakMessageInteraction(req, res) {
  const payload = req.body;

  if (!payload)
    return badRequest({
      code: 400,
      res,
      error: "Failed receive message payload",
    });

  const room_id = payload.room_id ?? undefined;
  const sender_id = payload.sender_id ?? undefined;
  const text = payload.text ?? undefined;
  const phone = payload.room?.account_uniq_id ?? undefined;

  if (!room_id || !sender_id || !text || !phone) {
    return successRequest({
      code: 200,
      res,
      message: "room_id, sender_id, text, account_uniq_id must be required",
    });
  }

  safeLogger.log("controllers.qontak.controller:94", room_id);
  safeLogger.log("controllers.qontak.controller:95", phone);

  try {
    // Validate is crisbro validation message.
    const identifier = text.split("\n") ?? undefined;

    // Loloskan kalau tidak bisa di split
    // Karena pasti bukan aktivasi crisbro
    if (!identifier) return successRequest({ res, data: null, code: 200 });

    if (identifier[0].trim().toUpperCase() === RESET_PASSWORD_KEYWORD)
      return replyResetPasswordLink({ res, room_id, phone });

    if (identifier[0].trim().toUpperCase() === LOGIN_VERIFICATION_KEYWORD) {
      const noRef = identifier[2]?.startsWith("No.ref:")
        ? identifier[2].slice(7).trim()
        : undefined;
      return handleLoginDeviceVerification({ res, room_id, phone, noRef });
    }

    // Loloskan apabila bukan aktivasi crisbro
    if (identifier[0] !== "AKTIVASI CRISBRO")
      return successRequest({ res, data: null, code: 200 });

    const noRef = identifier[2]?.startsWith("No.ref:") ? identifier[2].slice(7) : undefined;

    // Verify phone
    const verify = await verifyUserPhone({ raw_phone: phone, noRef: noRef });

    if (!verify) {
      await sendBotMessageSafely({ room_id, text: failed_message });

      safeLogger.info("activation.rejected");
      return successRequest({
        res,
        code: 200,
        data: null,
        message: "Webhook received; phone verification failed",
      });
    }

    // Success and send message to customer
    await sendBotMessageSafely({ room_id, text: success_message });

    safeLogger.info("activation.completed", { user_id: verify.user_id });
    return successRequest({ res, code: 200, data: null });
  } catch (error) {
    safeLogger.error("controllers.qontak.controller:135", error);
    await sendBotMessageSafely({ room_id, text: failed_message });

    // A verification error is a processed webhook, not a transport failure.
    // Returning 200 prevents Qontak from retrying the same message.
    return successRequest({
      res,
      code: 200,
      data: null,
      message: "Webhook received; phone verification failed",
    });
  }
}

module.exports = { receiveQontakMessageInteraction };
