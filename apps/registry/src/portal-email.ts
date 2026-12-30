/** HTML + plain-text email template for Developer Portal one-time codes. */

export interface PortalOtpEmailInput {
  code: string;
  expiresInMinutes: number;
  publicUrl?: string;
}

export interface PortalOtpEmail {
  subject: string;
  text: string;
  html: string;
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function portalOtpEmail(input: PortalOtpEmailInput): PortalOtpEmail {
  const code = input.code.trim();
  const mins = Math.max(1, Math.floor(input.expiresInMinutes));
  const portalUrl = input.publicUrl ? `${input.publicUrl.replace(/\/+$/, '')}/portal` : '';
  const spaced = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;

  const subject = `Your Avow Developer Portal code: ${code}`;
  const text = [
    'Avow Developer Portal',
    '',
    `Your one-time sign-in code is: ${code}`,
    '',
    `This code expires in ${mins} minute${mins === 1 ? '' : 's'}.`,
    ...(portalUrl ? [`Portal: ${portalUrl}`] : []),
    '',
    'Never share this code with anyone. If you did not request this, you can safely ignore this email.',
  ].join('\n');

  const safeCode = escapeHtml(spaced);
  const safeUrl = portalUrl ? escapeHtml(portalUrl) : '';

  const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:24px 12px;background:#f5f7f6;color:#121715;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #dfe5e2;border-radius:12px">
    <tr>
      <td style="padding:24px 28px">
        <p style="margin:0 0 6px;font-size:13px;font-weight:600;color:#0f9d73;letter-spacing:.02em">AVOW DEVELOPER PORTAL</p>
        <h1 style="margin:0 0 12px;font-size:20px;line-height:1.3;color:#121715">Your sign-in code</h1>
        <p style="margin:0 0 18px;font-size:15px;line-height:1.5;color:#3d4743">Enter this 6-digit one-time code to sign in to your Avow Developer Portal account:</p>
        <div style="margin:0 0 18px;padding:14px 16px;background:#f5f7f6;border:1px solid #dfe5e2;border-radius:10px;text-align:center">
          <span style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:28px;font-weight:700;letter-spacing:.25em;color:#121715">${safeCode}</span>
        </div>
        <p style="margin:0 0 16px;font-size:13px;line-height:1.5;color:#5b6762">This code expires in <strong>${mins} minute${mins === 1 ? '' : 's'}</strong>.${safeUrl ? ` Sign in at <a href="${safeUrl}" style="color:#0f9d73;text-decoration:none">${safeUrl}</a>.` : ''}</p>
        <hr style="border:0;border-top:1px solid #dfe5e2;margin:18px 0">
        <p style="margin:0;font-size:12px;line-height:1.5;color:#5b6762">Never share this code with anyone. If you did not request this login, you can safely ignore this email.</p>
      </td>
    </tr>
  </table>
</body>
</html>`;

  return { subject, text, html };
}
