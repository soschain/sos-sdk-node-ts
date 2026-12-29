export {isFhirResourceId as linkedDeviceFhirId, isFhirBearerToken as linkedDeviceBearer, readFhirJson as readLinkedDeviceJson} from './fhir-http-response.js';

export function linkedDeviceRecord(input: unknown): Record<string, unknown> | undefined {
  return input && typeof input === 'object' && !Array.isArray(input)
    ? input as Record<string, unknown> : undefined;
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

