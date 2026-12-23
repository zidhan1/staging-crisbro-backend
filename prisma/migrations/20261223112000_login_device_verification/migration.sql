-- AlterTable
ALTER TABLE "Session" ADD COLUMN "device_id" TEXT;

-- CreateTable
CREATE TABLE "LoginDeviceChallenge" (
    "challenge_id" TEXT NOT NULL,
    "user_id" TEXT NOT NULL,
    "phone" TEXT NOT NULL,
    "device_id" TEXT NOT NULL,
    "code_hash" TEXT NOT NULL,
    "secret_hash" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'pending',
    "user_agent" TEXT,
    "ip_address" TEXT,
    "expires_at" TIMESTAMP(3) NOT NULL,
    "verified_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "LoginDeviceChallenge_pkey" PRIMARY KEY ("challenge_id")
);

-- CreateIndex
CREATE INDEX "Session_user_id_device_id_idx" ON "Session"("user_id", "device_id");

-- CreateIndex
CREATE UNIQUE INDEX "LoginDeviceChallenge_code_hash_key" ON "LoginDeviceChallenge"("code_hash");

-- CreateIndex
CREATE INDEX "LoginDeviceChallenge_user_id_status_idx" ON "LoginDeviceChallenge"("user_id", "status");

-- CreateIndex
CREATE INDEX "LoginDeviceChallenge_phone_status_idx" ON "LoginDeviceChallenge"("phone", "status");

-- CreateIndex
CREATE INDEX "LoginDeviceChallenge_expires_at_idx" ON "LoginDeviceChallenge"("expires_at");

-- AddForeignKey
ALTER TABLE "LoginDeviceChallenge" ADD CONSTRAINT "LoginDeviceChallenge_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "User"("user_id") ON DELETE CASCADE ON UPDATE CASCADE;
