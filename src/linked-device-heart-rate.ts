import { ObservationStatuses } from 'fhir-data-utils-ts';
import { buildVitalSignObservation, VitalSignsCodes, VitalSignsUnits, type VitalSignObservationGraph }
  from 'fhir-data-utils-ts/vital-sign-observations';

import { linkedDeviceBearer, linkedDeviceFhirBase, linkedDeviceFhirId as id,
  linkedDeviceRecord as record, linkedDeviceReferenceMatches, readLinkedDeviceJson, requestLinkedDeviceFhir }
  from './linked-device-fhir.js';

const instant = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u;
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

function date(input: unknown): input is string {
  return typeof input === 'string' && instant.test(input) && Number.isFinite(Date.parse(input));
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
    this.#base = linkedDeviceFhirBase(fhirBaseUrl, 'linked_device_heart_rate_source_invalid');
    this.#fetch = fetch;
  }

  async readLatest(input: LinkedDeviceReadAuthorization): Promise<VitalSignObservationGraph | undefined> {
    if (!id(input.patientId) || !id(input.deviceId)) throw new TypeError('linked_device_heart_rate_reference_invalid');
    if (!linkedDeviceBearer(input.accessToken) || !date(input.measuredSince)) {
      throw new TypeError('linked_device_heart_rate_authorization_invalid');
    }
    const subject = `Patient/${input.patientId}`;
    const device = `Device/${input.deviceId}`;
    const search = new URL('Observation', this.#base);
    search.search = new URLSearchParams({ subject, device, code: VitalSignsCodes.HeartRate.claim,
      date: `ge${input.measuredSince}`, _sort: '-date', _count: '1' }).toString();
    const response = await requestLinkedDeviceFhir(this.#fetch, search, input.accessToken);
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`linked_device_heart_rate_http_${response.status}`);
    }
    const bundle = record(await readLinkedDeviceJson(response, 'linked_device_heart_rate_response_invalid'));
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
      || !linkedDeviceReferenceMatches(this.#base, value.subject, subject) || !linkedDeviceReferenceMatches(this.#base, value.device, device)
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

}
