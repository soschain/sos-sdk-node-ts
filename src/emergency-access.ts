import { createHash, randomUUID } from 'node:crypto';
import { ClaimConsent, ConsentDecisions, HealthcareConsentPurposes } from 'fhir-data-utils-ts';
import type { RecordBase } from 'sos-data-utils-ts/confidential-storage';
import { AnimalEmergencyProfile } from 'sos-data-utils-ts/gateway-profile-values';
import { evaluateBreakGlassPolicy, type BreakGlassReasonCode, type BreakGlassRequest } from 'sos-data-utils-ts/emergency-clinical-access';

export type BreakGlassAuthorizationInput = Readonly<{
  tenantId: string;
  jurisdiction: string;
  routeSector: string;
  actorDid: string;
  actorOrganizationDid: string;
  requestingClientId: string;
  tokenAudience: string;
  professionalRole: string;
  subjectDid: string;
  requestedScope: string;
  request: BreakGlassRequest;
  professionalCredentialVerified: boolean;
  ledgerVerified: boolean;
  requestedLifetimeSeconds: number;
}>;

export type BreakGlassAuthorization = Readonly<{
  emergencyConsentId: string;
  consentExpiresAt: string;
  authorizationId: string;
  issuedAt: string;
  expiresAt: string;
  lifetimeSeconds: number;
  auditAssetId: string;
  notificationId?: string;
}>;

export type EmergencyConsentRecord = RecordBase & Record<string, unknown> & { notificationIdHash: string };

export type BreakGlassConsentQuery = Readonly<{
  actorDid: string; subjectDid: string; incidentId: string; consentId: string; scope: string;
}>;

type BreakGlassStore = Readonly<{
  readConsent(id: string): Promise<EmergencyConsentRecord | undefined>;
  writeConsent(record: EmergencyConsentRecord): Promise<void>;
  recordArtifact(assetId: string, payload: Record<string, unknown>): Promise<void>;
}>;

type BreakGlassDependencies = Readonly<{
  open(input: BreakGlassAuthorizationInput): Promise<BreakGlassStore>;
  matchesPatientKind(input: BreakGlassAuthorizationInput): Promise<boolean>;
  canonicalize(value: Record<string, unknown>): string;
  notifier: BreakGlassControllerNotifier;
  clock?: () => Date;
  consentLifetimeSeconds?: number | string;
}>;

export interface BreakGlassAuthorizer {
  authorize(input: BreakGlassAuthorizationInput): Promise<BreakGlassAuthorization>;
}

export interface BreakGlassControllerNotifier {
  notify(input: Readonly<{
    authorizationId: string;
    incidentId: string;
    requesterOrganizationDid: string;
    jurisdiction: string;
    professionalActorHash: string;
    professionalRole: string;
    subjectDid: string;
    routeSector: string;
    reasonCode: BreakGlassReasonCode;
    issuedAt: string;
    expiresAt: string;
    consentLedgerAssetId: string;
    communication: Readonly<{
      resourceType: 'Communication'; status: 'in-progress';
      identifier: ReadonlyArray<Readonly<{ value: string }>>;
      subject: Readonly<{ reference: string }>;
      sender: Readonly<{ reference: string }>;
      sent: string;
      reasonCode: ReadonlyArray<Readonly<{ coding: ReadonlyArray<Readonly<{ code: string }>> }>>;
      payload: ReadonlyArray<Readonly<{ contentString: string }>>;
    }>;
  }>): Promise<{ notificationId: string }>;
}

function digest(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

export function emergencyConsentStorageId(tenantId: string, sector: string, actorDid: string, subjectDid: string, incidentId: string): string {
  return digest([tenantId, sector, actorDid, subjectDid, incidentId].join('|'));
}

/** The host verifies the signed permit and its expiry before looking up current consent. */
export function isCurrentBreakGlassConsent(
  consent: EmergencyConsentRecord | undefined,
  query: BreakGlassConsentQuery,
  now = Date.now(),
): boolean {
  return Boolean(consent && consent[ClaimConsent.identifier] === `urn:uuid:${query.consentId}`
    && consent[ClaimConsent.status] === 'active' && consent[ClaimConsent.decision] === ConsentDecisions.Permit
    && consent[ClaimConsent.subject] === query.subjectDid && consent[ClaimConsent.actorIdentifier] === query.actorDid
    && consent[ClaimConsent.eventBasedOn] === `urn:sha256:${digest(query.incidentId)}`
    && consent[ClaimConsent.purpose] === HealthcareConsentPurposes.EmergencyTreatment && consent[ClaimConsent.action] === query.scope
    && Date.parse(String(consent[ClaimConsent.periodStart])) <= now && now < Date.parse(String(consent[ClaimConsent.periodEnd]))
    && /^[0-9a-f]{64}$/u.test(consent.notificationIdHash));
}

function resolveConsentLifetimeSeconds(configured: number | string | undefined): number {
  const parsed = Number(configured ?? 86_400);
  if (!Number.isFinite(parsed)) return 86_400;
  return Math.max(AnimalEmergencyProfile.MaxLifetimeSeconds, Math.min(86_400, Math.floor(parsed)));
}

/** Consent, controller acknowledgement and grant audit shared by the provider runtimes. */
export function createBreakGlassAuthorizer({
  open, matchesPatientKind, canonicalize, notifier, clock = () => new Date(), consentLifetimeSeconds,
}: BreakGlassDependencies): BreakGlassAuthorizer {
  function artifact(assetId: string, payload: Record<string, unknown>): Record<string, unknown> {
    return { ...payload, artifactId: assetId, hash: digest(canonicalize(payload)), hashAlg: 'sha256' };
  }

  function consentClaimsHash(consent: EmergencyConsentRecord): string {
    return digest(canonicalize(Object.fromEntries(Object.entries(consent)
      .filter(([key]) => key === '@context' || key.startsWith('Consent.')))));
  }

  async function authorize(input: BreakGlassAuthorizationInput): Promise<BreakGlassAuthorization> {
    if (!input.professionalCredentialVerified || !input.ledgerVerified) throw new Error('verified_professional_credential_required');
    if (!String(input.actorOrganizationDid || '').trim()) throw new Error('requester_organization_required');
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(input.request.incidentId)) throw new Error('invalid_incident_id');
    const justification = input.request.justification.trim();
    if (justification.length < 10 || justification.length > 500) throw new Error('invalid_emergency_justification');
    const decision = evaluateBreakGlassPolicy({
      routeSector: input.routeSector,
      subjectKind: input.request.subjectKind,
      professionalRole: input.professionalRole,
      requestedScope: input.requestedScope,
      reasonCode: input.request.reasonCode,
    });
    if (!decision.allowed) throw new Error(decision.reason);
    if (!await matchesPatientKind(input)) throw new Error('subject_kind_mismatch');
    const issuedAtDate = clock();
    const lifetimeSeconds = Math.max(1, Math.min(decision.maxLifetimeSeconds, input.requestedLifetimeSeconds));
    const issuedAt = issuedAtDate.toISOString();
    const store = await open(input);

    const consentStorageId = emergencyConsentStorageId(input.tenantId, input.routeSector, input.actorDid, input.subjectDid, input.request.incidentId);
    let consent = await store.readConsent(consentStorageId);
    let notificationId: string | undefined;

    if (consent) {
      if (String(consent[ClaimConsent.status]) !== 'active' || String(consent[ClaimConsent.decision]) !== ConsentDecisions.Permit) {
        throw new Error('emergency_consent_not_active');
      }
      if (String(consent[ClaimConsent.actorIdentifier]) !== input.actorDid
        || String(consent[ClaimConsent.actorRole]) !== input.professionalRole
        || String(consent[ClaimConsent.subject]) !== input.subjectDid) throw new Error('emergency_consent_actor_mismatch');
      if (String(consent[ClaimConsent.action]) !== input.requestedScope) throw new Error('emergency_consent_scope_mismatch');
      if (Date.parse(String(consent[ClaimConsent.periodEnd] || '')) <= issuedAtDate.getTime()) throw new Error('emergency_consent_expired');
      if (!isCurrentBreakGlassConsent(consent, {
        actorDid: input.actorDid, subjectDid: input.subjectDid, incidentId: input.request.incidentId,
        scope: input.requestedScope, consentId: String(consent[ClaimConsent.identifier]).replace(/^urn:uuid:/u, ''),
      }, +issuedAtDate)) throw new Error('emergency_consent_invalid');
    } else {
      const consentLifetime = resolveConsentLifetimeSeconds(consentLifetimeSeconds);
      const emergencyConsentId = randomUUID();
      const consentExpiresAt = new Date(issuedAtDate.getTime() + consentLifetime * 1000).toISOString();
      consent = {
        id: consentStorageId, '@context': 'org.hl7.fhir.api',
        [ClaimConsent.identifier]: `urn:uuid:${emergencyConsentId}`,
        [ClaimConsent.status]: 'active', [ClaimConsent.decision]: ConsentDecisions.Permit,
        [ClaimConsent.subject]: input.subjectDid,
        [ClaimConsent.actorIdentifier]: input.actorDid,
        [ClaimConsent.actorRole]: input.professionalRole,
        [ClaimConsent.purpose]: HealthcareConsentPurposes.EmergencyTreatment,
        [ClaimConsent.action]: input.requestedScope,
        [ClaimConsent.date]: issuedAt, [ClaimConsent.periodStart]: issuedAt, [ClaimConsent.periodEnd]: consentExpiresAt,
        [ClaimConsent.eventBasedOn]: `urn:sha256:${digest(input.request.incidentId)}`,
        [ClaimConsent.provisionCode]: input.request.reasonCode,
        notificationIdHash: '',
      };

      const consentLedgerAssetId = `break-glass-consent:${emergencyConsentId}`;
      const consentAuditPayload = {
        type: 'BreakGlassEmergencyConsent', emergencyConsentId,
        consentClaimsHash: consentClaimsHash(consent),
        incidentIdHash: digest(input.request.incidentId), actorDidHash: digest(input.actorDid), subjectDidHash: digest(input.subjectDid),
        requesterOrganizationDid: input.actorOrganizationDid, jurisdiction: input.jurisdiction,
        professionalRole: input.professionalRole, routeSector: input.routeSector, subjectKind: input.request.subjectKind,
        reasonCode: input.request.reasonCode, authorizedScopeHash: digest(input.requestedScope),
        issuedAt, expiresAt: consentExpiresAt, controllerNotification: 'pending',
      };
      await store.recordArtifact(consentLedgerAssetId, artifact(consentLedgerAssetId, consentAuditPayload));

      const notification = await notifier.notify({
        authorizationId: emergencyConsentId, incidentId: input.request.incidentId,
        requesterOrganizationDid: input.actorOrganizationDid, jurisdiction: input.jurisdiction,
        professionalActorHash: digest(input.actorDid), professionalRole: input.professionalRole,
        subjectDid: input.subjectDid, routeSector: input.routeSector, reasonCode: input.request.reasonCode,
        issuedAt, expiresAt: consentExpiresAt,
        consentLedgerAssetId: `break-glass-consent:${emergencyConsentId}`,
        communication: {
          resourceType: 'Communication', status: 'in-progress', identifier: [{ value: `urn:uuid:${emergencyConsentId}` }],
          subject: { reference: input.subjectDid }, sender: { reference: input.actorOrganizationDid }, sent: issuedAt,
          reasonCode: [{ coding: [{ code: input.request.reasonCode }] }],
          payload: [{ contentString: JSON.stringify({ emergencyConsentId, consentLedgerAssetId: `break-glass-consent:${emergencyConsentId}`, requesterOrganizationDid: input.actorOrganizationDid, jurisdiction: input.jurisdiction, professionalActorHash: digest(input.actorDid), professionalRole: input.professionalRole, validFrom: issuedAt, validUntil: consentExpiresAt }) }],
        },
      });
      notificationId = notification.notificationId.trim();
      if (!notificationId) throw new Error('break_glass_notification_invalid');
      consent.notificationIdHash = digest(notification.notificationId);
      const notificationLedgerAssetId = `break-glass-consent:${emergencyConsentId}:notification:${digest(notification.notificationId).slice(0, 24)}`;
      const notificationAuditPayload = {
        type: 'BreakGlassControllerNotification', emergencyConsentId, requesterOrganizationDid: input.actorOrganizationDid,
        jurisdiction: input.jurisdiction, notificationIdHash: digest(notification.notificationId), acknowledgedAt: clock().toISOString(),
      };
      await store.recordArtifact(notificationLedgerAssetId, artifact(notificationLedgerAssetId, notificationAuditPayload));
      await store.writeConsent(consent);
    }

    const emergencyConsentId = String(consent[ClaimConsent.identifier]).replace(/^urn:uuid:/, '');
    const consentExpiresAt = String(consent[ClaimConsent.periodEnd]);
    const authorizationId = randomUUID();
    const auditAssetId = `break-glass:${authorizationId}`;
    const expiresAt = new Date(Math.min(issuedAtDate.getTime() + lifetimeSeconds * 1000, Date.parse(consentExpiresAt))).toISOString();

    await store.recordArtifact(auditAssetId, artifact(auditAssetId, {
        type: 'BreakGlassTokenAuthorization',
        emergencyConsentId,
        consentClaimsHash: consentClaimsHash(consent),
        authorizationId,
        incidentIdHash: digest(input.request.incidentId),
        actorDidHash: digest(input.actorDid),
        requesterOrganizationDid: input.actorOrganizationDid,
        jurisdiction: input.jurisdiction,
        subjectDidHash: digest(input.subjectDid),
        professionalRole: input.professionalRole,
        routeSector: input.routeSector,
        subjectKind: input.request.subjectKind,
        reasonCode: input.request.reasonCode,
        requestedScopeHash: digest(input.requestedScope),
        requestingClientIdHash: digest(input.requestingClientId),
        tokenAudienceHash: digest(input.tokenAudience),
        issuedAt,
        expiresAt,
        controllerNotification: 'acknowledged',
    }));
    return { emergencyConsentId, consentExpiresAt, authorizationId, issuedAt, expiresAt,
      lifetimeSeconds: Math.max(1, Math.floor((Date.parse(expiresAt) - issuedAtDate.getTime()) / 1000)), auditAssetId, notificationId };
  }

  return { authorize };
}
