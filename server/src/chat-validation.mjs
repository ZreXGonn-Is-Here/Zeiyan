const allowedTopLevel = new Set(["consent", "privacyNoticeVersion", "messages", "context"]);
const allowedMessageKeys = new Set(["role", "content"]);
const SUPPORTED_PRIVACY_NOTICE_VERSIONS = new Set(["2", "3"]);

function plainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function cleanText(value, maxLength, field) {
  if (typeof value !== "string") throw new Error("invalid_" + field);
  const clean = value.replace(/[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f]/g, "").trim();
  if (!clean || clean.length > maxLength) throw new Error("invalid_" + field);
  return clean;
}

export function normalizeChatRequest(body, { providerFailoverEnabled = false } = {}) {
  if (!plainObject(body) || Object.keys(body).some((key) => !allowedTopLevel.has(key))) {
    throw new Error("invalid_chat_request");
  }
  if (body.consent !== true ||
      !SUPPORTED_PRIVACY_NOTICE_VERSIONS.has(body.privacyNoticeVersion) ||
      (providerFailoverEnabled && body.privacyNoticeVersion !== "3")) {
    throw new Error("explicit_chat_consent_required");
  }
  if (!Array.isArray(body.messages) || body.messages.length < 1 || body.messages.length > 12) {
    throw new Error("invalid_chat_messages");
  }

  const messages = body.messages.map((item) => {
    if (!plainObject(item) || Object.keys(item).length !== 2 ||
        Object.keys(item).some((key) => !allowedMessageKeys.has(key))) {
      throw new Error("invalid_chat_message");
    }
    if (item.role !== "user" && item.role !== "assistant") {
      throw new Error("invalid_chat_role");
    }
    return {
      role: item.role,
      content: cleanText(item.content, 2000, "chat_message")
    };
  });

  if (messages.at(-1)?.role !== "user" ||
      !messages.some((item) => item.role === "user")) {
    throw new Error("last_chat_message_must_be_user");
  }

  let context = "";
  if (body.context !== undefined) {
    context = cleanText(body.context, 8000, "chat_context");
  }

  return { messages, context };
}
