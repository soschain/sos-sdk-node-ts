const fhirId = /^[A-Za-z0-9.\-]{1,64}$/u;
const maximumResponseBytes = 64 * 1024;

export function linkedDeviceRecord(input: unknown): Record<string, unknown> | undefined {
  return input && typeof input === 'object' && !Array.isArray(input)
    ? input as Record<string, unknown> : undefined;
}

export function linkedDeviceFhirId(input: unknown): input is string {
  return typeof input === 'string' && fhirId.test(input) && input !== '.' && input !== '..';
}

export function linkedDeviceBearer(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 32_768 && /^[A-Za-z0-9._~+/\-]+=*$/u.test(value);
}

export function linkedDeviceFhirBase(value: string, error: string) {
  const base = new URL(value);
  const local = base.hostname === 'localhost' || base.hostname === '127.0.0.1';
  if ((base.protocol !== 'https:' && !(local && base.protocol === 'http:'))
    || base.username || base.password || base.search || base.hash) throw new TypeError(error);
  base.pathname = base.pathname.replace(/\/+$/u, '') + '/';
  return base;
}

export function linkedDeviceReferenceMatches(base: URL, input: unknown, relative: string) {
  const reference = linkedDeviceRecord(input)?.reference;
  return reference === relative || reference === new URL(relative, base).href;
}

export function requestLinkedDeviceFhir(request: typeof fetch, target: URL, accessToken: string) {
  return request(target, {
    cache: 'no-store', credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(5_000),
    headers: { accept: 'application/fhir+json', authorization: `Bearer ${accessToken}` },
  });
}

export async function readLinkedDeviceJson(response: Response, error: string): Promise<unknown> {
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

