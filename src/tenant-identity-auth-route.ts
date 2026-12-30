import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import type { RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { IdentityAuthActions } from 'sos-data-utils-ts/identity-auth-wire-contract'

type TenantIdentityAction = typeof IdentityAuthActions.Exchange | typeof IdentityAuthActions.Dcr
  | typeof IdentityAuthActions.Issue | typeof IdentityAuthActions.Revoke

/** Canonical host route for a known tenant provider. The path conveys no authority. */
export function buildTenantIdentityAuthPath({ jurisdiction, sector, tenantId }: RouteContext, action: TenantIdentityAction) {
  return buildTenantResourceActionPath({
    tenantId: 'host', jurisdiction: encodeURIComponent(jurisdiction), version: 'v1',
    sector: encodeURIComponent(sector), section: encodeURIComponent(tenantId),
    format: 'identity', resourceType: 'auth', action,
  })
}
