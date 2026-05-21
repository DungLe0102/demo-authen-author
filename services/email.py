import os
import aiosmtplib
from email.message import EmailMessage
from dotenv import load_dotenv

load_dotenv()

SMTP_HOST = os.getenv("SMTP_HOST")
SMTP_PORT = int(os.getenv("SMTP_PORT", 465))
SMTP_USER = os.getenv("SMTP_USER")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")

async def send_otp_email(email_to: str, otp: str):
    message = EmailMessage()
    message["From"] = SMTP_USER
    message["To"] = email_to
    message["Subject"] = "Mã OTP Đăng Nhập Của Bạn"
    message.set_content(f"Mã OTP của bạn là: {otp}. Mã này sẽ hết hạn trong 5 phút.")

    await aiosmtplib.send(
        message,
        hostname=SMTP_HOST,
        port=SMTP_PORT,
        use_tls=True,
        username=SMTP_USER,
        password=SMTP_PASSWORD,
    )

async def send_reset_password_email(email_to: str, otp: str):
    message = EmailMessage()
    message["From"] = SMTP_USER
    message["To"] = email_to
    message["Subject"] = "Mã OTP Khôi Phục Mật Khẩu"
    message.set_content(f"Mã OTP để khôi phục mật khẩu của bạn là: {otp}. Mã này sẽ hết hạn trong 15 phút.")

    await aiosmtplib.send(
        message,
        hostname=SMTP_HOST,
        port=SMTP_PORT,
        use_tls=True,
        username=SMTP_USER,
        password=SMTP_PASSWORD,
    )
