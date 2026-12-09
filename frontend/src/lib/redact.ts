// Deterministic PII redaction gate applied to every pasted trace before display or export.

const EMAIL = /([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
const PHONE = /\+?\d{1,2}[\s.-]?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g;
const SSN = /\b\d{3}-\d{2}-\d{4}\b/g;

export interface RedactionResult {
  text: string;
  count: number;
}

export function redactPii(input: string): RedactionResult {
  let count = 0;
  let text = input.replace(EMAIL, (_m, first: string, _rest: string, domain: string) => {
    count++;
    return `${first}***@${domain}`;
  });
  text = text.replace(SSN, () => {
    count++;
    return "***-**-****";
  });
  text = text.replace(PHONE, () => {
    count++;
    return "[redacted-phone]";
  });
  return { text, count };
}

const SAFE_DOMAIN = /\.(invalid|example)$/i;
const EMAIL_STRICT = /[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;

/** Counts addresses outside RFC 2606 reserved domains, plus raw phone/SSN patterns. */
export function countPiiLeaks(text: string): number {
  let leaks = 0;
  for (const m of text.matchAll(EMAIL_STRICT)) {
    if (!SAFE_DOMAIN.test(m[1] ?? "")) leaks++;
  }
  leaks += (text.match(SSN) ?? []).length;
  leaks += (text.match(PHONE) ?? []).length;
  return leaks;
}
