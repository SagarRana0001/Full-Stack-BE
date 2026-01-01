const nodemailer = require("nodemailer");

// Check if email credentials are configured
const isEmailConfigured = () => {
  return !!(process.env.SMTP_USER && process.env.SMTP_PASS);
};

// Create reusable transporter object using SMTP transport
let transporter = null;

if (isEmailConfigured()) {
  transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST || "smtp.gmail.com",
    port: parseInt(process.env.SMTP_PORT) || 587,
    secure: false, // true for 465, false for other ports
    auth: {
      user: process.env.SMTP_USER,
      pass: process.env.SMTP_PASS,
    },
    tls: {
      rejectUnauthorized: false, // For development, set to true in production
    },
  });

  // Verify connection configuration
  transporter.verify(function (error, success) {
    if (error) {
      console.log("❌ Email service configuration error:", error.message);
      console.log("⚠️  Please check your SMTP credentials in .env file");
    } else {
      console.log("✅ Email service is ready to send messages");
    }
  });
} else {
  console.log("⚠️  Email service not configured. SMTP_USER and SMTP_PASS required in .env file");
}

/**
 * Send OTP email to user
 * @param {string} email - Recipient email address
 * @param {string} otp - 6-digit OTP code
 * @returns {Promise} - Promise that resolves when email is sent
 */
const sendOTPEmail = async (email, otp) => {
  // Check if email service is configured
  if (!isEmailConfigured()) {
    const error = new Error("Email service is not configured. Please set SMTP_USER and SMTP_PASS in .env file");
    error.code = "EMAIL_NOT_CONFIGURED";
    throw error;
  }

  if (!transporter) {
    const error = new Error("Email transporter is not initialized");
    error.code = "TRANSPORTER_NOT_INITIALIZED";
    throw error;
  }

  const mailOptions = {
    from: `"Password Reset" <${process.env.SMTP_USER}>`,
    to: email,
    subject: "Password Reset OTP",
    html: `
      <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
        <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 30px; text-align: center; border-radius: 10px 10px 0 0;">
          <h1 style="color: white; margin: 0;">Password Reset Request</h1>
        </div>
        <div style="background: #f9f9f9; padding: 30px; border-radius: 0 0 10px 10px;">
          <p style="color: #333; font-size: 16px; line-height: 1.6;">
            Hello,
          </p>
          <p style="color: #333; font-size: 16px; line-height: 1.6;">
            You have requested to reset your password. Please use the following OTP to verify your identity:
          </p>
          <div style="background: white; border: 2px dashed #667eea; border-radius: 8px; padding: 20px; text-align: center; margin: 20px 0;">
            <h2 style="color: #667eea; font-size: 32px; letter-spacing: 5px; margin: 0;">${otp}</h2>
          </div>
          <p style="color: #666; font-size: 14px; line-height: 1.6;">
            This OTP will expire in 15 minutes. If you didn't request this, please ignore this email.
          </p>
          <p style="color: #666; font-size: 14px; line-height: 1.6; margin-top: 20px;">
            Best regards,<br>
            Your App Team
          </p>
        </div>
      </div>
    `,
    text: `
      Password Reset Request
      
      Hello,
      
      You have requested to reset your password. Please use the following OTP to verify your identity:
      
      OTP: ${otp}
      
      This OTP will expire in 15 minutes. If you didn't request this, please ignore this email.
      
      Best regards,
      Your App Team
    `,
  };

  try {
    const info = await transporter.sendMail(mailOptions);
    console.log("✅ Email sent successfully to:", email);
    console.log("   Message ID:", info.messageId);
    console.log("   Response:", info.response);
    return { success: true, messageId: info.messageId };
  } catch (error) {
    console.error("❌ Error sending email to:", email);
    console.error("   Error code:", error.code);
    console.error("   Error message:", error.message);
    console.error("   Command:", error.command);
    if (error.response) {
      console.error("   SMTP Response:", error.response);
    }
    if (error.responseCode) {
      console.error("   Response Code:", error.responseCode);
    }
    throw error;
  }
};

module.exports = {
  sendOTPEmail,
  transporter,
  isEmailConfigured,
};

