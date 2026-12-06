// Flow contract: a qualifying responder can reopen only the exact current, acknowledged emergency Consent.
import assert from 'node:assert/strict'
import test from 'node:test'
import { HealthcareActorRoles } from 'sos-data-utils-ts/healthcare-roles'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import { createBreakGlassAuthorizer, isCurrentBreakGlassConsent } from '../dist/emergency-access.js'

test('requires the notice before consent persistence and rechecks incident, scope and expiry', async () => {
  const subjectDid = example.subjectCardProviders.humanIndexDid
  const scope = 'organization/Composition.rs?' + new URLSearchParams({ subject: subjectDid, section: '*' })
  const input = {
    tenantId: example.tenantId, jurisdiction: 'CA-BC', routeSector: 'health-care',
    actorDid: example.didWeb + ':responder', actorOrganizationDid: example.didWeb + ':organization',
    requestingClientId: example.resourceUuid, tokenAudience: example.didWeb,
    professionalRole: HealthcareActorRoles.Paramedic, subjectDid, requestedScope: scope,
    request: { incidentId: example.resourceUuid, subjectKind: 'human', reasonCode: 'life-threatening',
      justification: 'Urgent access to monitoring is needed for treatment.' },
    professionalCredentialVerified: true, ledgerVerified: true, requestedLifetimeSeconds: 900,
  }
  const now = new Date(example.organizationScopedResources.slotStart)
  const events = []
  let record
  let acknowledge = false
  const authorizer = createBreakGlassAuthorizer({
    clock: () => now, matchesPatientKind: async () => true, canonicalize: JSON.stringify,
    async open() {
      return {
        async readConsent() { return record },
        async writeConsent(value) { events.push('persist'); record = value },
        async recordArtifact(_assetId, payload) { events.push(payload.type) },
      }
    },
    notifier: { async notify() {
      events.push('notify')
      if (!acknowledge) throw new Error('delivery_failed')
      return { notificationId: example.resourceUuid }
    } },
  })
  await assert.rejects(authorizer.authorize(input), /delivery_failed/u)
  assert.equal(record, undefined)
  acknowledge = true
  events.length = 0
  const grant = await authorizer.authorize(input)
  assert.deepEqual(events, ['BreakGlassEmergencyConsent', 'notify', 'BreakGlassControllerNotification',
    'persist', 'BreakGlassTokenAuthorization'])
  const query = { subjectDid, scope, actorDid: input.actorDid, incidentId: input.request.incidentId, consentId: grant.emergencyConsentId }
  assert.equal(isCurrentBreakGlassConsent(record, query, +now), true)
  assert.equal(isCurrentBreakGlassConsent(record, { ...query, incidentId: 'foreign-incident' }, +now), false)
  assert.equal(isCurrentBreakGlassConsent(record, { ...query, scope: 'other-scope' }, +now), false)
  assert.equal(isCurrentBreakGlassConsent(record, query, Date.parse(grant.consentExpiresAt)), false)
})
