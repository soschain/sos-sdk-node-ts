import { ResourceTypesFhirR4, type FhirBundle, type FhirResource } from 'fhir-data-utils-ts';
import { linkedDeviceBearer, linkedDeviceFhirBase, linkedDeviceFhirId, linkedDeviceRecord,
  linkedDeviceReferenceMatches, readLinkedDeviceJson, requestLinkedDeviceFhir } from './linked-device-fhir.js';

type LinkedDeviceBinding = Readonly<{
  accessToken: string;
  patientId: string;
  deviceId: string;
}>;

type LinkedDeviceObservationRead = LinkedDeviceBinding & Readonly<{ observationId: string }>;
type LinkedDeviceObservationSearch = LinkedDeviceBinding & Readonly<{
  from: string;
  until: string;
  codes: readonly Readonly<{ system: string; code: string }>[];
}>;

const invalidResponse = 'linked_device_observation_response_invalid';
const instant = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/u;

function instantTime(value: unknown): number {
  return typeof value === 'string' && instant.test(value) ? Date.parse(value) : NaN;
}

function hasCoding(value: unknown, tokens: ReadonlySet<string>) {
  const coding = linkedDeviceRecord(value)?.coding;
  return Array.isArray(coding) && coding.some(raw => {
    const item = linkedDeviceRecord(raw);
    return typeof item?.system === 'string' && typeof item.code === 'string' && tokens.has(`${item.system}|${item.code}`);
  });
}

function inInterval(value: FhirResource, from: number, until: number) {
  const period = linkedDeviceRecord(value.effectivePeriod);
  if (!period) {
    const measured = instantTime(value.effectiveDateTime);
    return measured >= from && measured < until;
  }
  const start = instantTime(period.start);
  const end = instantTime(period.end);
  return value.effectiveDateTime === undefined && start >= from && start < until && start <= end && end <= until;
}

/** Reads from an already verified FHIR service. The caller must obtain the
 * locator and provider-local patient and device IDs from trusted records.
 * The custodian verifies the current authorization on every read. */
export class LinkedDeviceObservationSource {
  readonly #base: URL;
  readonly #fetch: typeof globalThis.fetch;

  constructor({ fhirBaseUrl, fetch = globalThis.fetch }: Readonly<{
    fhirBaseUrl: string;
    fetch?: typeof globalThis.fetch;
  }>) {
    this.#base = linkedDeviceFhirBase(fhirBaseUrl, 'linked_device_observation_source_invalid');
    this.#fetch = fetch;
  }

  async read(input: LinkedDeviceObservationRead): Promise<FhirResource> {
    if (!linkedDeviceFhirId(input.observationId)) throw new TypeError('linked_device_observation_reference_invalid');
    const value = this.boundObservation(await this.get(new URL(`Observation/${input.observationId}`, this.#base), input), input);
    if (value.id !== input.observationId) throw new TypeError(invalidResponse);
    return value;
  }

  async search(input: LinkedDeviceObservationSearch): Promise<FhirBundle> {
    const from = instantTime(input.from);
    const until = instantTime(input.until);
    if (!(from < until) || !Array.isArray(input.codes) || !input.codes.length || input.codes.length > 20) {
      throw new TypeError('linked_device_observation_filter_invalid');
    }
    const tokens = new Set(input.codes.map(({ system, code }) => {
      if (typeof system !== 'string' || !/^https?:\/\/[^\s|,\\]{1,255}$/u.test(system)
        || typeof code !== 'string' || !/^[^\s|,\\]{1,64}$/u.test(code)) {
        throw new TypeError('linked_device_observation_filter_invalid');
      }
      return `${system}|${code}`;
    }));

    const url = new URL('Observation', this.#base);
    url.searchParams.set('patient', `Patient/${input.patientId}`);
    url.searchParams.set('device', `Device/${input.deviceId}`);
    url.searchParams.append('date', `ge${input.from}`);
    url.searchParams.append('date', `lt${input.until}`);
    url.searchParams.set('code', [...tokens].join(','));

    const bundle = linkedDeviceRecord(await this.get(url, input));
    const entries = bundle?.entry ?? [];
    const links = bundle?.link ?? [];
    if (!bundle || bundle.resourceType !== 'Bundle' || bundle.type !== 'searchset'
      || !Array.isArray(entries) || entries.length > 100 || !Array.isArray(links)
      || links.some(link => linkedDeviceRecord(link)?.relation === 'next')
      || (bundle.total !== undefined && bundle.total !== entries.length)) throw new TypeError(invalidResponse);
    const seen = new Set<string>();
    for (const raw of entries) {
      const entry = linkedDeviceRecord(raw);
      const mode = linkedDeviceRecord(entry?.search)?.mode;
      const observation = this.boundObservation(entry?.resource, input);
      if ((mode !== undefined && mode !== 'match') || seen.has(observation.id)
        || !hasCoding(observation.code, tokens) || !inInterval(observation, from, until)) throw new TypeError(invalidResponse);
      seen.add(observation.id);
    }
    return bundle as FhirBundle;
  }

  private async get(url: URL, { patientId, deviceId, accessToken }: LinkedDeviceBinding) {
    if (![patientId, deviceId].every(linkedDeviceFhirId)) throw new TypeError('linked_device_observation_reference_invalid');
    if (!linkedDeviceBearer(accessToken)) throw new TypeError('linked_device_observation_authorization_invalid');

    const response = await requestLinkedDeviceFhir(this.#fetch, url, accessToken);
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`linked_device_observation_http_${response.status}`);
    }
    return readLinkedDeviceJson(response, invalidResponse);
  }

  private boundObservation(raw: unknown, { patientId, deviceId }: LinkedDeviceBinding): FhirResource & { id: string } {
    const value = linkedDeviceRecord(raw);
    if (!value || value.resourceType !== ResourceTypesFhirR4.Observation || !linkedDeviceFhirId(value.id)
      || !linkedDeviceReferenceMatches(this.#base, value.subject, `Patient/${patientId}`)
      || !linkedDeviceReferenceMatches(this.#base, value.device, `Device/${deviceId}`)) {
      throw new TypeError(invalidResponse);
    }
    return { ...value, resourceType: value.resourceType, id: value.id };
  }
}
