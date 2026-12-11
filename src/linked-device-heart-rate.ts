import { ObservationStatuses } from 'fhir-data-utils-ts';
import { buildVitalSignObservation, VitalSignsCodes, VitalSignsUnits, type VitalSignObservationGraph }
  from 'fhir-data-utils-ts/vital-sign-observations';

const fhirId = /^[A-Za-z0-9.\-]{1,64}$/u;
const instant = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u;
const maximumResponseBytes = 64 * 1024;

type LinkedDeviceReadAuthorization = Readonly<{
  accessToken: string;
  patientId: string;
  deviceId: string;
  measuredSince: string;
}>;

type LinkedDeviceHeartRateSourceOptions = Readonly<{
  fhirBaseUrl: string;
  fetch?: typeof globalThis.fetch;
}>;

function record(input: unknown): Record<string, unknown> | undefined {
  return input && typeof input === 'object' && !Array.isArray(input)
    ? input as Record<string, unknown> : undefined;
}

function id(input: unknown): input is string {
  return typeof input === 'string' && fhirId.test(input) && input !== '.' && input !== '..';
}

function date(input: unknown): input is string {
  return typeof input === 'string' && instant.test(input) && Number.isFinite(Date.parse(input));
}

async function readSearchBundle(response: Response): Promise<unknown> {
  if (!response.body || Number(response.headers.get('content-length')) > maximumResponseBytes) {
    await response.body?.cancel();
    throw new TypeError('linked_device_heart_rate_response_invalid');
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
        throw new TypeError('linked_device_heart_rate_response_invalid');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

/**
 * FHIR R4 custodian transport. The trusted caller resolves the registered source
 * and obtains current read authority for the exact patient and linked device.
 * The adapter checks the returned resource before projecting it into flat claims.
 */
export class LinkedDeviceHeartRateSource {
  readonly #base: URL;
  readonly #fetch: typeof globalThis.fetch;

  constructor({ fhirBaseUrl, fetch = globalThis.fetch }: LinkedDeviceHeartRateSourceOptions) {
    const base = new URL(fhirBaseUrl);
    const local = base.hostname === 'localhost' || base.hostname === '127.0.0.1';
    if ((base.protocol !== 'https:' && !(local && base.protocol === 'http:'))
      || base.username || base.password || base.search || base.hash) {
      throw new TypeError('linked_device_heart_rate_source_invalid');
    }
    base.pathname = base.pathname.replace(/\/+$/u, '') + '/';
    this.#base = base;
    this.#fetch = fetch;
  }

  async readLatest(input: LinkedDeviceReadAuthorization): Promise<VitalSignObservationGraph | undefined> {
    if (!id(input.patientId) || !id(input.deviceId)) throw new TypeError('linked_device_heart_rate_reference_invalid');
    if (typeof input.accessToken !== 'string' || input.accessToken.length > 32_768
      || !/^[A-Za-z0-9._~+/\-]+=*$/u.test(input.accessToken) || !date(input.measuredSince)) {
      throw new TypeError('linked_device_heart_rate_authorization_invalid');
    }
    const subject = `Patient/${input.patientId}`;
    const device = `Device/${input.deviceId}`;
    const search = new URL('Observation', this.#base);
    search.search = new URLSearchParams({ subject, device, code: VitalSignsCodes.HeartRate.claim,
      date: `ge${input.measuredSince}`, _sort: '-date', _count: '1' }).toString();
    const response = await this.#fetch(search, {
      cache: 'no-store', credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(5_000),
      headers: { accept: 'application/fhir+json', authorization: `Bearer ${input.accessToken}` },
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`linked_device_heart_rate_http_${response.status}`);
    }
    const bundle = record(await readSearchBundle(response));
    const entries = bundle?.entry ?? [];
    if (bundle?.resourceType !== 'Bundle' || bundle.type !== 'searchset'
      || !Array.isArray(entries) || entries.length > 1) {
      throw new TypeError('linked_device_heart_rate_response_invalid');
    }
    if (!entries.length) return undefined;
    const value = record(record(entries[0])?.resource);
    const codings = record(value?.code)?.coding;
    const measuredAt = value?.effectiveDateTime;
    const status = value?.status;
    if (value?.resourceType !== 'Observation' || !id(value.id)
      || (status !== ObservationStatuses.Final && status !== ObservationStatuses.Preliminary)
      || !this.matchesReference(value.subject, subject) || !this.matchesReference(value.device, device)
      || !Array.isArray(codings) || !codings.some(coding => record(coding)?.system === VitalSignsCodes.HeartRate.system
        && record(coding)?.code === VitalSignsCodes.HeartRate.code)
      || !date(measuredAt) || Date.parse(measuredAt) < Date.parse(input.measuredSince) || Date.parse(measuredAt) > Date.now()) {
      throw new TypeError('linked_device_heart_rate_observation_invalid');
    }
    const quantity = record(value.valueQuantity);
    if (!quantity && record(value.dataAbsentReason)) return undefined;
    if (!quantity || quantity.system !== VitalSignsUnits.BeatsPerMinute.system
      || quantity.code !== VitalSignsUnits.BeatsPerMinute.code || quantity.comparator !== undefined
      || typeof quantity.value !== 'number' || !Number.isFinite(quantity.value) || quantity.value <= 0
      || value.dataAbsentReason !== undefined) {
      throw new TypeError('linked_device_heart_rate_observation_invalid');
    }
    return buildVitalSignObservation({ entryId: value.id, kind: 'heart-rate', measuredAt, status,
      subjectReference: subject, deviceReference: device, value: quantity.value });
  }

  private matchesReference(input: unknown, relative: string): boolean {
    const reference = record(input)?.reference;
    return reference === relative || reference === new URL(relative, this.#base).href;
  }
}
