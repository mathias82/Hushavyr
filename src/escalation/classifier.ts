export type Route = "local" | "cloud-eligible" | "blocked";
export type Sensitivity = "sensitive" | "uncertain" | "public";
export type Task = "coding" | "document" | "general";
export interface ContextPart {
  path: string;
  content?: string;
  label?: "public" | "internal" | "confidential";
}
export interface ClassificationInput {
  prompt: string;
  attachments?: readonly ContextPart[];
  selectedCode?: readonly ContextPart[];
  toolOutputs?: readonly ContextPart[];
  retrievedContext?: readonly ContextPart[];
  workspaceTrusted?: boolean;
  cloudEnabled?: boolean;
  cloudApproved?: boolean;
}
export interface Decision { route: Route; sensitivity: Sensitivity; task: Task; reasons: string[] }

const sensitive: Array<[string, RegExp]> = [
  ["private-key", /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/i],
  ["credential", /\b(?:api[_-]?key|password|passphrase|secret|account[_-]?key|shared[_-]?access[_-]?key|authorization|client[_-]?secret|access[_-]?token)\s*[:=]\s*["']?[^\s"']{1,}/i],
  ["token-pattern", /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})\b/],
  ["jwt-pattern", /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/],
  ["credential-uri", /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^@\s/]+:[^@\s/]+@/i],
  ["confidential-marker", /\b(?:confidential|strictly private|internal only)\b|εμπιστευτικ[όά]/iu],
  ["personal-data-hint", /\b(?:customer records|employee records|personal data|προσωπικά δεδομένα)\b/i],
];
const piiPatterns: Array<[string, RegExp]> = [
  ["email-address", /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i],
  ["greek-afm-labeled", /(?:ΑΦΜ|AFM|tax\s*id)\s*[:#=-]?\s*\d{9}\b/i],
  ["greek-amka-labeled", /(?:ΑΜΚΑ|AMKA)\s*[:#=-]?\s*\d{11}\b/i],
  ["iban", /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b/i],
  ["phone-labeled", /(?:phone|mobile|τηλέφωνο|κινητό)\s*[:#=-]?\s*\+?\d[\d\s()-]{7,}\d/i],
];
const restrictedPath = /(?:^|\/)(?:\.env(?:\..*)?|secrets?\b|credentials?\b)|\.(?:p12|pfx|pem|key)$/i;
const coding = /\b(?:java|spring|junit|unit tests?|refactor|debug|function|class|typescript|python|compile)\b/i;
const document = /\b(?:pdf|document|contract|invoice|report|σύμβαση|έγγραφο)\b/i;

/** An IBAN-shaped match counts only if its ISO 13616 check digits are right, so runs of words and identifiers ("id43 implements id42") are not flagged. */
function hasIban(text: string): boolean {
  const re = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b/gi;
  for (const m of text.matchAll(re)) {
    const iban = m[0].replace(/ /g, "").toUpperCase();
    const digits = (iban.slice(4) + iban.slice(0, 4)).replace(/[A-Z]/g, c => String(c.charCodeAt(0) - 55));
    let rest = 0;
    for (const d of digits) rest = (rest * 10 + Number(d)) % 97;
    if (rest === 1) return true;
  }
  return false;
}

/** Conservative classifier: absence of a match is not proof of public data. */
export function classifyInput(input: ClassificationInput): Decision {
  const reasons: string[] = [];
  const attachments = [...(input.attachments ?? []), ...(input.selectedCode ?? []),
    ...(input.toolOutputs ?? []), ...(input.retrievedContext ?? [])];
  const combined = [input.prompt, ...attachments.map(a => a.content ?? "")].join("\n");
  const task: Task = coding.test(input.prompt) ? "coding" : document.test(input.prompt) ? "document" : "general";
  for (const [name, regex] of [...sensitive, ...piiPatterns]) if (name === "iban" ? hasIban(combined) : regex.test(combined)) reasons.push(name);
  for (const attachment of attachments) {
    if (restrictedPath.test(attachment.path.replace(/\\/g, "/"))) reasons.push("restricted-path");
    if (attachment.label === "internal" || attachment.label === "confidential") reasons.push("restricted-label");
    if (typeof attachment.content !== "string") reasons.push("unscanned-attachment");
  }
  if (input.workspaceTrusted !== true) reasons.push("untrusted-workspace");
  if (!input.prompt.trim() && attachments.length === 0) reasons.push("empty-context");
  const definitelySensitive = reasons.some(r => !["untrusted-workspace", "empty-context", "unscanned-attachment"].includes(r));
  const sensitivity: Sensitivity = definitelySensitive ? "sensitive" : "uncertain";
  if (reasons.length === 0) reasons.push("unverified-sensitivity");
  // No input is classified as proven public in MVP; cloud eligibility
  // must never be inferred solely from user approval or workspace trust.
  return { route: "local", sensitivity, task, reasons };
}

/** Backward-compatible wrapper. */
export function classify(text: string): Decision {
  return classifyInput({ prompt: text });
}

