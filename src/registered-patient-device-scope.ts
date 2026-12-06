import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes'
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections'
import { isPatientDeviceReference } from 'sos-sdk-core-ts/patient-device-association-directory'
import { parseAnimalCardDidWeb } from 'sos-data-utils-ts/animal-card-interoperability'
import { parsePrintedHumanCardLocator } from 'sos-data-utils-ts/printed-card-identity'

export function isPrintedPatientCardDid(did: string): boolean {
  return /^did:web:[^\s/?#]{1,1015}$/u.test(did)
    && Boolean(parseAnimalCardDidWeb(did) || parsePrintedHumanCardLocator(did))
}

export function buildPatientDeviceObservationScope(
  subjectDid: string, deviceReference: string, denied: () => Error, operation: 'read' | 'withdraw' = 'read',
) {
  if (!isPatientDeviceReference(deviceReference)) throw denied()
  const root = buildScopeSmartCompositionAccess({
    subjectDid, accessVerb: 'r', sections: [HealthcareCoreSections.MedicalDevices.attributeValue],
  })
  const device = `Device/${deviceReference.slice('urn:uuid:'.length)}`
  const permission = operation === 'withdraw' ? 'u' : 'r'
  return `${root} organization/Observation.${permission}?${new URLSearchParams({ subject: subjectDid, device })}`
}
