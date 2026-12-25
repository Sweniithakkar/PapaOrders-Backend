const RESEND_API_ENDPOINT = 'https://api.resend.com/emails';
const RESEND_TIMEOUT_MS = 12_000;

function escapeHtml(text) {
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function isPlaceholder(val) {
  return !val || /REPLACE_WITH|YOUR_|yourdomain\.com/i.test(val);
}

function getResendConfig(env = process.env) {
  const apiKey = (env.RESEND_API_KEY ?? '').trim();
  const from = (env.EMAIL_FROM ?? '').trim();
  const hasRealKey = !isPlaceholder(apiKey);
  const hasRealFrom = !isPlaceholder(from);
  return {
    apiKey,
    from,
    hasRealKey,
    hasRealFrom,
    configured: Boolean(hasRealKey && hasRealFrom),
  };
}

export function getEmailProviderStatus(env = process.env) {
  const resend = getResendConfig(env);
  if (resend.configured) {
    return { configured: true, provider: 'resend', missing: [] };
  }
  const missing = [];
  if (!resend.hasRealKey) missing.push('RESEND_API_KEY');
  if (!resend.hasRealFrom) missing.push('EMAIL_FROM');
  return { configured: false, provider: null, missing };
}

export function isEmailServiceConfigured(options = {}) {
  if (options.resendApiKey !== undefined || options.emailFrom !== undefined) {
    return getResendConfig({
      RESEND_API_KEY: options.resendApiKey ?? '',
      EMAIL_FROM: options.emailFrom ?? '',
    }).configured;
  }
  return getResendConfig().configured;
}

function buildOtpEmailContent({ otp, fullName, purpose, role, expiresInMinutes }) {
  const roleLabel = role === 'admin' ? 'Admin' : 'Salesman';
  const isRegistration = purpose === 'registration';
  const subject = isRegistration
    ? `Verify your PapaOrders ${roleLabel} email`
    : 'Your PapaOrders password reset code';
  const heading = isRegistration
    ? `PapaOrders ${roleLabel} Email Verification`
    : 'PapaOrders Password Reset';
  const bodyText = isRegistration
    ? `Use the 6-digit verification code below to verify your email address and complete your ${roleLabel} registration:`
    : 'Use the 6-digit verification code below to reset your password:';
  const ignoreNote = isRegistration
    ? 'If you did not start a PapaOrders registration, you can safely ignore this email.'
    : 'If you did not request a password reset, you can safely ignore this email.';
  const greeting = fullName ? `Hi ${fullName},` : 'Hello,';

  const text = [
    greeting,
    '',
    bodyText,
    '',
    `Verification code: ${otp}`,
    '',
    `This code expires in ${expiresInMinutes} minutes and can only be used once.`,
    ignoreNote,
  ].join('\n');

  const html = `
    <div style="font-family: Arial, sans-serif; max-width: 480px; margin: 0 auto; padding: 24px; color: #101B36;">
      <h2 style="margin: 0 0 12px; color: #0A2670;">${escapeHtml(heading)}</h2>
      <p style="margin: 0 0 16px; font-size: 15px; line-height: 22px;">${escapeHtml(greeting)}</p>
      <p style="margin: 0 0 16px; font-size: 15px; line-height: 22px;">${escapeHtml(bodyText)}</p>
      <div style="background: #F3F6FC; border: 1px solid #DCE3F2; border-radius: 8px; padding: 18px; text-align: center; margin: 0 0 16px;">
        <span style="font-size: 32px; font-weight: 800; letter-spacing: 6px; color: #0A2670;">${escapeHtml(otp)}</span>
      </div>
      <p style="margin: 0 0 8px; font-size: 13px; color: #63708A;">
        This code expires in ${escapeHtml(expiresInMinutes)} minutes and can only be used once.
      </p>
      <p style="margin: 0; font-size: 13px; color: #63708A;">
        ${escapeHtml(ignoreNote)}
      </p>
    </div>
  `.trim();

  return { subject, text, html };
}

/**
 * Sends a real 6-digit OTP email via the Resend HTTPS API (https://api.resend.com/emails).
 * Fails closed with 503 if RESEND_API_KEY or EMAIL_FROM is missing or placeholder.
 * Never simulates email delivery, never logs API keys or OTPs.
 */
export async function sendVerificationOtpEmail({
  to,
  otp,
  fullName,
  purpose = 'password_reset',
  role = 'salesman',
  expiresInMinutes = 5,
  requestId = 'n/a',
  fetchImpl = fetch,
  env = process.env,
}) {
  const resend = getResendConfig(env);
  if (!resend.configured) {
    const error = new Error(
      'Email OTP service is not configured. Set RESEND_API_KEY and a verified EMAIL_FROM sender domain in backend/.env.'
    );
    error.statusCode = 503;
    throw error;
  }

  const content = buildOtpEmailContent({ otp, fullName, purpose, role, expiresInMinutes });
  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), RESEND_TIMEOUT_MS);

  console.log(`[email-service] [req=${requestId}] provider=resend request_start purpose=${purpose} role=${role}`);

  let response;
  try {
    response = await fetchImpl(RESEND_API_ENDPOINT, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${resend.apiKey}`,
        'content-type': 'application/json',
        accept: 'application/json',
      },
      body: JSON.stringify({
        from: resend.from,
        to: [to],
        subject: content.subject,
        text: content.text,
        html: content.html,
      }),
      signal: controller.signal,
    });
  } catch (err) {
    const durationMs = Date.now() - startedAt;
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    console.error(
      `[email-service] [req=${requestId}] provider=resend request_failed timeout=${isTimeout} durationMs=${durationMs} reason=${err instanceof Error ? err.message : 'unknown'}`
    );
    const error = new Error(
      isTimeout
        ? 'Email provider (Resend) timed out. Please try again.'
        : 'Could not connect to email provider (Resend). Check internet access on the backend PC.'
    );
    error.statusCode = isTimeout ? 504 : 502;
    throw error;
  } finally {
    clearTimeout(timer);
  }

  const durationMs = Date.now() - startedAt;
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const detail = typeof body?.message === 'string' ? body.message : `HTTP ${response.status}`;
    console.error(
      `[email-service] [req=${requestId}] provider=resend response_error status=${response.status} durationMs=${durationMs} detail=${detail}`
    );
    const error = new Error(`Resend email delivery failed: ${detail}`);
    error.statusCode = 502;
    throw error;
  }

  const data = await response.json().catch(() => ({}));
  const msgId = data?.id ?? 'unknown';
  console.log(
    `[email-service] [req=${requestId}] provider=resend response_ok status=${response.status} durationMs=${durationMs} id=${msgId}`
  );
  return { sent: true, provider: 'resend', id: msgId };
}

export async function sendPasswordResetOtpEmail(options) {
  return sendVerificationOtpEmail({ ...options, purpose: 'password_reset' });
}
