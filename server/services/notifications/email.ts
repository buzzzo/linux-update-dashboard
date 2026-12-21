import { readFileSync } from "node:fs";
import nodemailer from "nodemailer";
import { getServerTranslator } from "../i18n";
import { getAppLogoJpeg, getAppName } from "../branding-service";
import type { NotificationPayload, NotificationResult } from "./types";
import { getEncryptor } from "../../security";
import { createFlatProvider } from "./flat-provider";
import { decorateNotificationTitle } from "./presentation";
import { resolveNotificationLinkLabel, resolveNotificationLinkUrl } from "./link-target";

// Basic email format check (RFC 5322 simplified)
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const VALID_IMPORTANCE_OVERRIDES = ["auto", "normal", "important"] as const;
const VALID_TLS_MODES = ["plain", "starttls", "tls"] as const;
const VALID_EMAIL_FORMATS = ["html", "text"] as const;

export type EmailTlsMode = (typeof VALID_TLS_MODES)[number];

function validateEmails(raw: string): string | null {
  const addresses = raw.split(",").map((e) => e.trim()).filter(Boolean);
  if (addresses.length === 0) return "At least one email address is required";
  for (const addr of addresses) {
    if (!EMAIL_RE.test(addr)) return `Invalid email address: ${addr}`;
  }
  return null;
}

function resolveEmailImportance(
  payloadPriority: NotificationPayload["priority"],
  override: string | undefined,
): {
  mailPriority: "high" | "normal";
  importanceHeader: "high" | "normal";
  xPriorityHeader: "1" | "3";
} {
  const effective = override && override !== "auto"
    ? override
    : (payloadPriority === "high" || payloadPriority === "urgent" ? "important" : "normal");

  if (effective === "important") {
    return {
      mailPriority: "high",
      importanceHeader: "high",
      xPriorityHeader: "1",
    };
  }

  return {
    mailPriority: "normal",
    importanceHeader: "normal",
    xPriorityHeader: "3",
  };
}

export function resolveEmailTlsMode(config: Record<string, string>): EmailTlsMode {
  if (VALID_TLS_MODES.includes(config.smtpTlsMode as EmailTlsMode)) {
    return config.smtpTlsMode as EmailTlsMode;
  }

  if (config.smtpSecure === "false") return "plain";
  if (config.smtpSecure === "true") {
    const port = parseInt(config.smtpPort || "587", 10);
    return port === 465 ? "tls" : "starttls";
  }

  return "starttls";
}

export function shouldAllowInsecureTls(config: Record<string, string>): boolean {
  return config.allowInsecureTls === "true";
}

function normalizeEmailConfig(config: Record<string, string>): Record<string, string> {
  const normalized = { ...config };

  if ("smtpSecure" in normalized) {
    normalized.smtpTlsMode = resolveEmailTlsMode(normalized);
    delete normalized.smtpSecure;
  }

  return normalized;
}

export function buildEmailTransportOptions(
  config: Record<string, string>,
  password?: string,
): Record<string, unknown> {
  const port = parseInt(config.smtpPort || "587", 10);
  const tlsMode = resolveEmailTlsMode(config);
  const allowInsecureTls = shouldAllowInsecureTls(config);

  return {
    host: config.smtpHost,
    port,
    secure: tlsMode === "tls",
    ignoreTLS: tlsMode === "plain",
    requireTLS: tlsMode === "starttls",
    auth: config.smtpUser
      ? { user: config.smtpUser, pass: password }
      : undefined,
    tls: tlsMode === "plain"
      ? undefined
      : { rejectUnauthorized: !allowInsecureTls },
    connectionTimeout: 10_000,
    socketTimeout: 10_000,
  };
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

const BRAND = "#111827"; // LuDash default dark sidebar
const TH = "word-break:break-word;padding:8px 12px;text-align:left;background:#f3f4f6;border-bottom:2px solid #e5e7eb;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#6b7280;";
const TD = "word-break:break-word;padding:8px 12px;border-bottom:1px solid #e5e7eb;font-size:14px;";

function table(headers: string[], rows: string[][], numeric = false): string {
  const num = (i: number) => (numeric && i > 0 ? "text-align:right;" : "");
  return [
    "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"border-collapse:collapse;margin:0 0 24px;border:1px solid #e5e7eb;\">",
    `<tr>${headers.map((h, i) => `<th class="c h" style="${TH}${num(i)}">${h}</th>`).join("")}</tr>`,
    ...rows.map((r) => `<tr>${r.map((c, i) => `<td class="c" style="${TD}${num(i)}">${c}</td>`).join("")}</tr>`),
    "</table>",
  ].join("\n");
}

const heading = (text: string) =>
  `<h3 class="t" style="margin:0 0 8px;font-size:15px;color:#111827;">${text}</h3>`;

// Structured events render as tables; anything else (tests, plain bodies) as paragraphs.
function buildEmailBodySections(payload: NotificationPayload): string[] {
  const e = payload.event;
  const t = getServerTranslator();
  if ((e?.eventTypes.length ?? 0) === 0) {
    return payload.body
      .split(/\n\s*\n/)
      .map((section) => section.split("\n").map((l) => l.trim()).filter(Boolean))
      .filter((lines) => lines.length > 0)
      .map((lines) => `<p style="margin:0 0 20px;">${lines.map(escapeHtml).join("<br>\n")}</p>`);
  }

  const out: string[] = [];
  if (e.updates.length > 0) {
    // Two columns only: four don't fit a phone. Security / kept back go under the host name,
    // and the hosts with the most urgent updates come first.
    const sorted = [...e.updates].sort((x, y) =>
      y.securityCount - x.securityCount || y.updateCount - x.updateCount || x.systemName.localeCompare(y.systemName));
    out.push(heading(t("server.notifications.email.hostsToUpdate")), table(
      [t("server.notifications.email.host"), t("server.notifications.email.updates")],
      sorted.map((u) => {
        const details = [
          u.securityCount > 0
            ? `<span class="sec" style="color:#b91c1c;font-weight:bold;">${escapeHtml(t("server.notifications.email.security"))} ${u.securityCount}</span>`
            : "",
          u.keptBackCount > 0
            ? `<span class="mu" style="color:#6b7280;">${escapeHtml(t("server.notifications.email.keptBack"))} ${u.keptBackCount}</span>`
            : "",
        ].filter(Boolean).join(" &middot; ");
        return [
          `<strong>${escapeHtml(u.systemName)}</strong>${details ? `<br><span style="font-size:12px;">${details}</span>` : ""}`,
          `<strong style="font-size:16px;">${u.updateCount}</strong>`,
        ];
      }),
      true,
    ));
  }
  if (e.unreachable.length > 0) {
    out.push(heading(t("server.notifications.email.unreachableHosts")), table(
      [t("server.notifications.email.host")], e.unreachable.map((u) => [escapeHtml(u.systemName)]),
    ));
  }
  if (e.rebootRequired?.length) {
    out.push(heading(t("server.notifications.email.rebootRequired")), table(
      [t("server.notifications.email.host"), t("server.notifications.email.packages")],
      e.rebootRequired.map((r) => [escapeHtml(r.systemName), escapeHtml(r.packages.join(", ")) || "&ndash;"]),
    ));
  }
  if (e.appUpdate) {
    out.push(heading(t("server.notifications.email.appUpdate")), table(
      [t("server.notifications.email.current"), t("server.notifications.email.available")],
      [[escapeHtml(e.appUpdate.currentVersion ?? "-"), escapeHtml(e.appUpdate.remoteVersion)]],
    ));
  }
  return out;
}

const LOGO_CID = "app-logo@ludash";

// Mail clients don't render SVG: use the custom JPEG rendition, else the bundled PNG.
function loadEmailLogo(): { content: Buffer; contentType: string } | null {
  try {
    const custom = getAppLogoJpeg();
    if (custom) return { content: custom.data, contentType: "image/jpeg" };
  } catch {
    // no database: fall through to the bundled logo
  }
  try {
    return { content: readFileSync("assets/logo.png"), contentType: "image/png" };
  } catch {
    return null;
  }
}

function buildEmailHtmlBody(payload: NotificationPayload, hasLogo = false): string {
  const title = escapeHtml(decorateNotificationTitle(payload));
  const appName = escapeHtml(getAppName());
  const t = getServerTranslator();
  const actionUrl = escapeHtml(resolveNotificationLinkUrl(payload));
  const actionLabel = escapeHtml(resolveNotificationLinkLabel(payload));
  // White badge: the logo stays visible on the dark header.
  const logo = hasLogo
    ? `<td width="44" style="padding-right:12px;"><img src="cid:${LOGO_CID}" alt="" width="32" height="32" style="display:block;border:0;background:#ffffff;border-radius:6px;padding:4px;"></td>`
    : "";
  const font = "font-family:Arial,Helvetica,sans-serif;";

  // Attributes (bgcolor, color-scheme) as well as CSS: mobile clients in dark mode drop inline backgrounds.
  return [
    "<!DOCTYPE html><html><head><meta charset=\"utf-8\">",
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
    "<meta name=\"color-scheme\" content=\"light dark\"><meta name=\"supported-color-schemes\" content=\"light dark\">",
    "<style>@media only screen and (max-width:480px){.px{padding-left:16px!important;padding-right:16px!important}.c{padding:6px 8px!important;font-size:13px!important}.h{font-size:11px!important}}@media (prefers-color-scheme:dark){.o{background:#0b0f19!important}.k{background:#161b26!important;color:#f3f4f6!important}.hd{background:#000000!important}.ft{background:#111827!important;color:#9ca3af!important}.h{background:#1f2937!important;color:#9ca3af!important;border-color:#374151!important}.c{border-color:#374151!important}.t{color:#f3f4f6!important}.sec{color:#f87171!important}.mu{color:#9ca3af!important}.btn{background:#f3f4f6!important}.btn a{color:#111827!important}}</style>",
    "</head>",
    `<body style="margin:0;padding:0;background:#f3f4f6;${font}line-height:1.5;color:#111827;">`,
    "<table role=\"presentation\" class=\"o\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" bgcolor=\"#f3f4f6\" style=\"background:#f3f4f6;\"><tr><td align=\"center\" style=\"padding:16px 8px;\">",
    "<table role=\"presentation\" class=\"k\" width=\"640\" cellpadding=\"0\" cellspacing=\"0\" bgcolor=\"#ffffff\" style=\"width:100%;max-width:640px;background:#ffffff;\">",
    `<tr><td class="px hd" bgcolor="${BRAND}" style="background:${BRAND};padding:16px 24px;"><table role="presentation" cellpadding="0" cellspacing="0"><tr>${logo}<td style="${font}color:#ffffff;font-size:18px;font-weight:bold;">${appName}</td></tr></table></td></tr>`,
    "<tr><td class=\"px\" style=\"padding:24px;\">",
    `<p class="t" style="margin:0 0 20px;font-size:18px;"><strong>${title}</strong></p>`,
    ...buildEmailBodySections(payload),
    `<table role="presentation" cellpadding="0" cellspacing="0"><tr><td class="btn" bgcolor="${BRAND}" style="background:${BRAND};border-radius:6px;"><a href="${actionUrl}" style="display:inline-block;padding:12px 20px;color:#ffffff;text-decoration:none;${font}font-size:15px;">${actionLabel}</a></td></tr></table>`,
    "</td></tr>",
    `<tr><td class="px ft" bgcolor="#f9fafb" style="padding:12px 24px;background:#f9fafb;color:#6b7280;font-size:12px;">${escapeHtml(t("server.notifications.email.sentBy", { appName: getAppName() }))}</td></tr>`,
    "</table></td></tr></table></body></html>",
  ].join("\n");
}

export const emailProvider = createFlatProvider({
  name: "email",
  allowedKeys: [
    "smtpHost",
    "smtpPort",
    "smtpTlsMode",
    "allowInsecureTls",
    "smtpSecure",
    "smtpUser",
    "smtpPassword",
    "smtpFrom",
    "emailTo",
    "emailSubjectPrefix",
    "emailImportanceOverride",
    "emailFormat",
  ],
  sensitiveKeys: ["smtpPassword"],
  normalizeConfig: normalizeEmailConfig,

  validateConfig(config) {
    if (!config.smtpHost) return "SMTP host is required";
    if (!config.smtpFrom) return "Sender email address is required";
    if (!config.emailTo) return "Recipient email address is required";

    // Validate email formats
    if (!EMAIL_RE.test(config.smtpFrom)) return "Invalid sender email address";
    const toError = validateEmails(config.emailTo);
    if (toError) return toError;

    // Validate port range
    const port = parseInt(config.smtpPort || "587", 10);
    if (isNaN(port) || port < 1 || port > 65535) return "SMTP port must be between 1 and 65535";

    if (
      config.smtpTlsMode &&
      !VALID_TLS_MODES.includes(config.smtpTlsMode as EmailTlsMode)
    ) {
      return `smtp TLS mode must be one of: ${VALID_TLS_MODES.join(", ")}`;
    }

    if (
      config.allowInsecureTls &&
      config.allowInsecureTls !== "true" &&
      config.allowInsecureTls !== "false"
    ) {
      return "allowInsecureTls must be true or false";
    }

    const importanceOverride = config.emailImportanceOverride || "auto";
    if (!VALID_IMPORTANCE_OVERRIDES.includes(importanceOverride as (typeof VALID_IMPORTANCE_OVERRIDES)[number])) {
      return `email importance override must be one of: ${VALID_IMPORTANCE_OVERRIDES.join(", ")}`;
    }

    const emailFormat = config.emailFormat || "html";
    if (!VALID_EMAIL_FORMATS.includes(emailFormat as (typeof VALID_EMAIL_FORMATS)[number])) {
      return `email format must be one of: ${VALID_EMAIL_FORMATS.join(", ")}`;
    }

    return null;
  },

  async send(payload: NotificationPayload, config: Record<string, string>): Promise<NotificationResult> {
    let password: string | undefined;
    if (config.smtpPassword) {
      try {
        password = getEncryptor().decrypt(config.smtpPassword);
      } catch {
        password = config.smtpPassword;
      }
    }

    const transport = nodemailer.createTransport(buildEmailTransportOptions(config, password));

    const recipients = config.emailTo
      .split(",")
      .map((e) => e.trim())
      .filter(Boolean)
      .join(", ");
    const importance = resolveEmailImportance(payload.priority, config.emailImportanceOverride);
    const subjectPrefix = config.emailSubjectPrefix?.trim();
    const title = decorateNotificationTitle(payload);
    // Without HTML there is no link button, so the link goes into the text itself.
    const textOnly = config.emailFormat === "text";
    const text = textOnly
      ? `${payload.body}\n\n${resolveNotificationLinkLabel(payload)}: ${resolveNotificationLinkUrl(payload)}`
      : payload.body;

    const logo = textOnly ? null : loadEmailLogo();

    await transport.sendMail({
      from: config.smtpFrom,
      to: recipients,
      subject: subjectPrefix ? `${subjectPrefix} ${title}` : title,
      text,
      html: textOnly ? undefined : buildEmailHtmlBody(payload, !!logo),
      attachments: logo ? [{ ...logo, filename: "logo", cid: LOGO_CID }] : undefined,
      priority: importance.mailPriority,
      headers: {
        Importance: importance.importanceHeader,
        "X-Priority": importance.xPriorityHeader,
      },
    });

    return { success: true };
  },
});

export { resolveEmailImportance };
