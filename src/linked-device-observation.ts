import { ResourceTypesFhirR4, type FhirResource } from 'fhir-data-utils-ts';
import { linkedDeviceBearer, linkedDeviceFhirBase, linkedDeviceFhirId, linkedDeviceRecord,
  linkedDeviceReferenceMatches, readLinkedDeviceJson, requestLinkedDeviceFhir } from './linked-device-fhir.js';

type LinkedDeviceObservationRead = Readonly<{
  accessToken: string;
  observationId: string;
  patientId: string;
  deviceId: string;
}>;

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
    const { accessToken, observationId, patientId, deviceId } = input;
    if (![observationId, patientId, deviceId].every(linkedDeviceFhirId)) {
      throw new TypeError('linked_device_observation_reference_invalid');
    }
    if (!linkedDeviceBearer(accessToken)) throw new TypeError('linked_device_observation_authorization_invalid');

    const response = await requestLinkedDeviceFhir(this.#fetch, new URL(`Observation/${observationId}`, this.#base), accessToken);
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`linked_device_observation_http_${response.status}`);
    }

    const invalid = 'linked_device_observation_response_invalid';
    const value = linkedDeviceRecord(await readLinkedDeviceJson(response, invalid));
    if (!value || value.resourceType !== ResourceTypesFhirR4.Observation || value.id !== observationId
      || !linkedDeviceReferenceMatches(this.#base, value.subject, `Patient/${patientId}`)
      || !linkedDeviceReferenceMatches(this.#base, value.device, `Device/${deviceId}`)) {
      throw new TypeError(invalid);
    }
    return { ...value, resourceType: value.resourceType, id: observationId };
  }
}
