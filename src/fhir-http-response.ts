const fhirId = /^[A-Za-z0-9.\-]{1,64}$/u;
const maximumResponseBytes = 64 * 1024;

export function isFhirResourceId(input: unknown): input is string {
  return typeof input === 'string' && fhirId.test(input) && input !== '.' && input !== '..';
}

export function isFhirBearerToken(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 32_768 && /^[A-Za-z0-9._~+/\-]+=*$/u.test(value);
}

export async function readFhirJson(response: Response, error: string): Promise<unknown> {
  if (!response.body || Number(response.headers.get('content-length')) > maximumResponseBytes) {
    await response.body?.cancel();
    throw new TypeError(error);
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > maximumResponseBytes) {
        await reader.cancel();
        throw new TypeError(error);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new TypeError(error);
  }
}
